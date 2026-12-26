#pragma once

// certificates_delete.hpp -- the `delete` action (ADR-3010 D2): one certificate occurrence, named by the `occ_id` column of a
// `discover` row, removed from the place it sits, and nothing else.
//
// The core is pure. Every boundary it touches (a read of a source, a bounded file read, the unlink, the keychain command,
// the system-store delete) is handed in, so a unit test feeds scripted answers on every OS and no test of it opens a
// file, a store or a process.
//
// WHAT IT READS. `delete` reads the places itself, in the call, from the first position of each source it may act on
// (`DeleteTarget`): it never uses a cursor, a carry or any answer `discover` kept. The identity of an occurrence is the
// one `discover` computes (sc::occ_id of the object id and the place), recomputed here for every item the read delivers, so
// a match is the same bytes at the same place, read now.
//
// WHAT IT ANSWERS. One trailer row of kind `delete` per call. Statuses: `ok` (the occurrence was removed), `refused`
// (nothing changed), `failed` (the delete call answered an error or could not be verified), `invalid`, `busy`,
// `internal_error`. The reasons are closed (`kDeleteReasons`). Exit code 0 is `ok` alone.

#include "certificates_discover.hpp"
#include "certificates_discover_linux_plan.hpp"

#include <cert_budget.hpp>
#include <cert_object.hpp>
#include <cert_rows.hpp>
#include <cert_x509.hpp>
#include <fs_read.hpp>
#include <macos_console_user.hpp>

#include <yuzu/agent/confined_fs_rules.hpp>
#include <yuzu/agent/subprocess_runner.hpp>
#include <yuzu/agent/win_cert_store_delete.hpp>

#include <openssl/evp.h>

#ifndef _WIN32
#include <fs_walk_posix.hpp>

#include <yuzu/agent/confined_fs.hpp>

#include <fcntl.h>
#include <sys/stat.h>
#endif

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::certificates_delete {

namespace cd = ::yuzu::certificates_discover;
namespace sc = ::yuzu::shared::cert;

// ---- vocabulary ----

/// The reasons the trailer of a `delete` answer carries with a status other than `ok`, in the order the definition lists
/// them. `busy` carries the governor's two admission reasons and is not listed here.
inline constexpr std::array<std::string_view, 13> kDeleteReasons = {
    "bad_occurrence",
    "no_deletable_occurrence",
    "lookup_incomplete",
    "not_a_certificate",
    "multiple_objects",
    "other_content",
    "place_unreadable",
    "place_changed",
    "deadline_exceeded",
    "delete_failed",
    "delete_unverified",
    "still_present",
    "capture_orphaned",
};

/// What an act answers: a trailer status and reason, both fixed literals.
struct Answer {
    std::string_view status;
    std::string_view reason;
};

inline constexpr Answer kDeleted{"ok", ""};

// ---- the request ----

struct Request {
    std::string occurrence; ///< 32 lowercase hex digits: the `occ_id` column of a `discover` row
    std::string invalid;    ///< a closed token; empty when the request is valid
};

[[nodiscard]] inline Request parse_delete_request(const cd::ParamFn& param) {
    Request req;
    req.occurrence = param("occurrence");
    const bool hex = req.occurrence.size() == 32 &&
                     std::ranges::all_of(req.occurrence, [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
    if (!hex)
        req.invalid = "bad_occurrence";
    return req;
}

// ---- the lookup ----

/// One place `delete` may act on: the source that reads it and what removes one object of it.
struct DeleteTarget {
    cd::Source source;
    /// Removes `item` from the place, or answers why it did not. Run only for an item of this target's own source, after the
    /// action's stop was checked.
    std::function<Answer(const cd::Item&, const std::function<bool()>& stop)> act;
};

/// What a source may be asked for before the lookup gives it up as incomplete: reads of one source, and reads of one
/// position in a row that moved nothing. The action's own stop bounds the lookup in time.
inline constexpr std::size_t kLookupReadsPerSource = 4096;
inline constexpr std::size_t kLookupSamePositionRepeats = 3;

struct Lookup {
    std::optional<cd::Item> item; ///< the item whose occurrence id was asked, read in this call
    std::size_t target = 0;       ///< the index of the target that holds it (meaningful with `item`)
    bool whole = true;            ///< every source read so far was read to its end
    std::uint32_t incomplete_sources = 0;
};

/// Reads each target's source from its first position and returns the item whose `occ_id` is `occ`, recomputed here from
/// the item's own object id and place. A source is incomplete when a read of it was interrupted, did not answer, named a
/// gap, failed with a state other than `complete` (a store or location that is not there answers `complete`, and is whole;
/// a gap an earlier read named is not erased by it), returned a keyed page that moved even when read again at the same
/// position (the driver's own rule), or ran past the caps above; a source the action's stop reached before it was read is
/// incomplete too. A found occurrence wins whatever else the lookup saw; only a miss depends on the lookup being whole.
[[nodiscard]] inline Lookup find_occurrence(std::span<const DeleteTarget> targets, std::string_view occ,
                                            const std::function<bool()>& stop) {
    Lookup out;
    for (std::size_t t = 0; t < targets.size(); ++t) {
        if (stop && stop()) { // no source from here on is read
            out.incomplete_sources += static_cast<std::uint32_t>(targets.size() - t);
            out.whole = false;
            return out;
        }
        bool incomplete = false;
        std::string position;
        std::size_t reads = 0;
        std::size_t repeats = 0; // reads in a row that ended where they began
        const auto spent = [&] { return (stop && stop()) || reads == kLookupReadsPerSource; };
        const auto read_here = [&] {
            ++reads;
            return targets[t].source.read(position, cd::kChunkItems, cd::kChunkBytes);
        };
        for (;;) {
            if (spent()) {
                incomplete = true;
                break;
            }
            cd::Chunk chunk = read_here();
            if (chunk.ok && chunk.changed) { // a keyed page that moved is read once more at the same position, as the driver does
                if (spent()) {
                    incomplete = true;
                    break;
                }
                chunk = read_here();
                if (chunk.ok && chunk.changed) // still moving: no absence is proven from it
                    incomplete = true;
            }
            if (!chunk.ok) { // the source did not answer: a state of `complete` is a place that is not there
                incomplete = incomplete || chunk.failure.state != sc::CoverageState::complete;
                break;
            }
            incomplete = incomplete || chunk.interrupted || !chunk.unanswered.empty() || !chunk.gaps.empty();
            for (cd::Item& item : chunk.items) {
                if (item.row.empty() && sc::occ_id(item.id, item.occ) == occ) {
                    out.item = std::move(item);
                    out.target = t;
                    out.whole = out.incomplete_sources == 0 && !incomplete;
                    return out;
                }
            }
            if (chunk.interrupted || !chunk.unanswered.empty() || chunk.finished)
                break;
            repeats = chunk.end_position == position ? repeats + 1 : 0;
            if (repeats >= kLookupSamePositionRepeats) { // a read that never advances
                incomplete = true;
                break;
            }
            position = std::move(chunk.end_position);
        }
        if (incomplete) {
            ++out.incomplete_sources;
            out.whole = false;
        }
    }
    return out;
}

// ---- a file that holds one certificate and nothing else ----

namespace rd = ::yuzu::shared::fs_read;

/// What a file holds beside the certificate `parse_cert_file` found in it.
enum class Beside {
    nothing, ///< nothing but white space around the one block, or a file with no PEM marker (one DER certificate)
    blocks,  ///< another PEM block, whatever its label (a key, a CRL, a request, another certificate)
    bytes,   ///< a byte outside the one block that is not space, tab, CR or LF
    cut,     ///< the budget cut the framing: the file is not known to hold one certificate and nothing else
};

/// Frames `bytes` once more with the PEM framing `discover` uses (sc::scan_pem). The label of a block decides before a byte of
/// its body is read, so no body of another label is decoded or copied, and the view is never copied into a string. A file
/// with no PEM marker is `nothing`: `parse_cert_file` took it as one DER certificate of the file's whole length.
[[nodiscard]] inline Beside beside_one_certificate(std::string_view bytes, sc::Budget& budget) {
    if (bytes.find("-----BEGIN ") == std::string_view::npos)
        return Beside::nothing;
    const sc::PemScan scan = sc::scan_pem(bytes, budget);
    if (scan.cut)
        return Beside::cut;
    if (scan.blocks.size() + scan.other_blocks > 1)
        return Beside::blocks;
    if (scan.blocks.empty()) // the one marker is not a certificate block: the bytes are not one certificate and nothing else
        return Beside::bytes;
    const sc::PemBlock& block = scan.blocks.front();
    const auto blank = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
    const std::size_t end = block.offset + block.length;
    const bool clean = std::ranges::all_of(bytes.substr(0, block.offset), blank) &&
                       (end >= bytes.size() || std::ranges::all_of(bytes.substr(end), blank));
    return clean ? Beside::nothing : Beside::bytes;
}

/// A bounded read of one file at `path`: one chunk of `max_bytes` from `offset`. The same shape the POSIX file leg reads with.
using PathReadFn = std::function<rd::Chunk(const std::string& path, std::uint64_t offset, std::size_t max_bytes)>;

struct FileOps {
    PathReadFn read_chunk;
    /// Removes `name` of the directory `dir` when it is still the file whose stamp is `expect`.
    std::function<Answer(const std::string& dir, const std::string& name, const rd::FileStamp& expect)> unlink_unchanged;
    std::function<std::chrono::steady_clock::time_point()> now;
    std::function<bool()> stop;
};

inline constexpr Answer kMultipleObjects{"refused", "multiple_objects"};
inline constexpr Answer kOtherContent{"refused", "other_content"};
inline constexpr Answer kPlaceUnreadable{"refused", "place_unreadable"};
inline constexpr Answer kPlaceChanged{"refused", "place_changed"};
inline constexpr Answer kDeadlineExceeded{"refused", "deadline_exceeded"};

/// Removes the file `item` sits in, when the file holds that one certificate and nothing else. The file is read whole in
/// this call and its identity re-derived from the bytes read now: more than one object (counted as `discover` counts them)
/// is `multiple_objects`; a cut, failed or gapped read is `place_unreadable`; no object or another one is `place_changed`;
/// anything but white space beside the one block is `multiple_objects` (another block) or `other_content` (other bytes).
/// Every refusal leaves the file untouched; only then does the unlink run, against the stamp the read returned.
[[nodiscard]] inline Answer delete_file_object(const cd::Item& item, const FileOps& ops) {
    const std::string& path = item.occ.store_or_path;
    const std::size_t slash = path.rfind('/');
    if (slash == std::string::npos || slash + 1 == path.size())
        return kPlaceUnreadable;
    const std::string dir = slash == 0 ? "/" : path.substr(0, slash);
    const std::string name = path.substr(slash + 1);

    rd::ReadBudget budget;
    budget.max_bytes = cd::kFileWindowBytes;
    budget.chunk_bytes = cd::kFileChunkBytes;
    budget.deadline = ops.now() + cd::kFileReadDeadline;
    const rd::ReadResult read = rd::read_bounded(
        [&](std::uint64_t offset, std::size_t n) { return ops.read_chunk(path, offset, n); }, 0, budget, ops.now, ops.stop);
    if (read.stop != rd::ReadStop::complete) {
        if (ops.stop && ops.stop())
            return kDeadlineExceeded;
        return read.stop == rd::ReadStop::failed && read.status == rd::ReadStatus::not_found ? kPlaceChanged : kPlaceUnreadable;
    }
    if (!read.stamp)
        return kPlaceUnreadable;

    sc::Budget parse_budget = sc::production_budget(ops.stop); // the parse of the file
    const cd::ParsedFile parsed = cd::parse_cert_file(name, read.bytes.view(), parse_budget, false);
    if (parsed.objects.size() > 1)
        return kMultipleObjects;
    if (!parsed.gaps.empty())
        return kPlaceUnreadable;
    if (parsed.objects.empty())
        return kPlaceChanged;
    const cd::FileObject& object = parsed.objects.front();
    const std::string id = object.over_bound ? object.over_bound->id : sc::object_id(object.der.view());
    if (id != item.id)
        return kPlaceChanged;

    sc::Budget frame_budget = sc::production_budget(ops.stop); // the framing check reads the bytes once more
    switch (beside_one_certificate(read.bytes.view(), frame_budget)) {
    case Beside::nothing: break;
    case Beside::blocks: return kMultipleObjects;
    case Beside::bytes: return kOtherContent;
    case Beside::cut: return kPlaceUnreadable;
    }
    return ops.unlink_unchanged(dir, name, *read.stamp);
}

/// What the outcome of agent-core's confined unlink means. Removed is `ok`. An entry that was captured and put back (larger
/// than the file read, or not the file stamped) and a name that is gone are `place_changed`. An entry set aside and not put
/// back is `capture_orphaned`, the one answer that says the directory was changed; any other error is `delete_failed`.
[[nodiscard]] inline Answer unlink_answer(const ::yuzu::agent::confined_fs::UnlinkOutcome& out) {
    namespace cfs = ::yuzu::agent::confined_fs;
    if (out.status == cfs::EntryStatus::Deleted)
        return kDeleted;
    if (out.status == cfs::EntryStatus::Skipped)
        return kPlaceChanged;
    if (out.reason == cfs::Reason::CaptureOrphaned)
        return {"failed", "capture_orphaned"};
    if (out.os_error == ENOENT)
        return kPlaceChanged;
    return {"failed", "delete_failed"};
}

#ifndef _WIN32
// ---- the unlink: the file the read stamped, under a directory held open ----

/// Removes `name` of the directory `dir` when it is still the regular file whose stamp is `expect`: the directory is opened
/// once (a link or a missing directory is refused), the entry is judged from that descriptor without following a link (the
/// whole stamp must be equal), and agent-core's confined unlink then captures the entry under a name nothing can guess and
/// removes it only when the captured inode is again a regular file with that device, inode, size and modification time;
/// any other entry is put back under its name and the answer is `place_changed`.
///
/// SELECTION stays best-effort, as the confined unlink states: whoever can write the directory and watches it can still put
/// another file over the capture name between the unlink's own check and its removal, and a rewrite of the same inode that
/// keeps its size and modification time is not seen. Neither is closed here, so `ok` is not a proof that the bytes removed
/// are the bytes read.
[[nodiscard]] inline Answer unlink_unchanged(const std::string& dir, const std::string& name, const rd::FileStamp& expect) {
    namespace cfs = ::yuzu::agent::confined_fs;
    const cfs::OpenRootResult opened = cfs::open_root(dir);
    if (!opened.root)
        return opened.os_error == ENOENT ? kPlaceChanged : kPlaceUnreadable;
    const int dir_fd = opened.root->fd_.get();

    struct stat seen {};
    int stat_error = 0;
    // the directory's descriptor stands for the creation time the stamp also carries, which is information only
    const auto live = ::yuzu::shared::fs_walk::content_stamp_with(dir_fd, [&](struct stat& st) {
        const int rc = ::fstatat(dir_fd, name.c_str(), &st, AT_SYMLINK_NOFOLLOW);
        stat_error = rc == 0 ? 0 : errno;
        seen = st;
        return rc;
    });
    if (!live)
        return stat_error == ENOENT ? kPlaceChanged : kPlaceUnreadable;
    if (!S_ISREG(seen.st_mode) || !(*live == expect))
        return kPlaceChanged;

    const cfs::UnlinkOutcome out = cfs::unlink_at(dir_fd, name, cfs::UnlinkKind::File, expect.size, &expect);
    const Answer answer = unlink_answer(out);
    if (answer.status == "failed")
        spdlog::warn("certificates delete: the unlink did not complete ({}, errno {})", answer.reason, out.os_error);
    return answer;
}
#endif // !_WIN32

// ---- the System keychain: one `security delete-certificate` and a read that proves the answer ----

/// How the delete command ended, from the one fact that matters here: did it run to an exit code, never start, or end in a
/// way that leaves the keychain's state unknown (a signal, the deadline, a cancel: the command may have completed).
struct CommandEnd {
    enum class How { exited, not_started, uncertain };
    How how = How::uncertain;
    int exit_code = -1; ///< meaningful with `exited`
};

[[nodiscard]] inline CommandEnd command_end(::yuzu::agent::TerminationReason reason, int exit_code) {
    using R = ::yuzu::agent::TerminationReason;
    switch (reason) {
    case R::exited: return {CommandEnd::How::exited, exit_code};
    case R::spawn_error: return {CommandEnd::How::not_started, -1};
    case R::signaled:
    case R::deadline:
    case R::cancelled:
    case R::line_limit: break;
    }
    return {CommandEnd::How::uncertain, -1}; // a reason this build does not know fails to unknown, never to "did not run"
}

struct KeychainOps {
    /// Runs the delete of the certificate with this SHA-1 (40 upper-case hex digits) from this keychain.
    std::function<CommandEnd(const std::string& sha1_hex, const std::string& keychain_path)> run_delete;
    /// Reads the keychain again once the command exited 0: whether the certificate is still in it, or nothing when the
    /// keychain could not be read. Never asked for any other end of the command.
    std::function<std::optional<bool>()> still_present;
};

/// What a second lookup of the occurrence says about it: present when it was found, absent only when every source read was
/// whole and it was not found, and nothing (the place could not be read) otherwise. Never absent from a read that fell short.
[[nodiscard]] inline std::optional<bool> presence_in(const Lookup& again) {
    if (again.item)
        return true;
    return again.whole ? std::optional<bool>(false) : std::nullopt;
}

/// Removes the keychain item `item` names by the SHA-1 of its bytes. The item must be whole (a piece of a larger object, or
/// one over the object bound, has no digest to ask for). A command that ended in an unknown state answers `delete_unverified`
/// without a verify read; one that exited 0 is believed only when a read of the keychain does not find the certificate.
[[nodiscard]] inline Answer delete_keychain_item(const cd::Item& item, const KeychainOps& ops) {
    if (item.over_object_bound || item.pieced() || item.piece_offset != 0 || item.bytes.size() != item.der_len || item.bytes.size() == 0)
        return kPlaceUnreadable;
    auto sha1 = ::yuzu::cert_x509::digest_hex(EVP_sha1(), item.bytes.view());
    if (!sha1)
        return kPlaceUnreadable;
    for (char& c : *sha1)
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));

    const CommandEnd end = ops.run_delete(*sha1, item.occ.store_or_path);
    switch (end.how) {
    case CommandEnd::How::uncertain: return {"failed", "delete_unverified"};
    case CommandEnd::How::not_started: return {"failed", "delete_failed"};
    case CommandEnd::How::exited: break;
    }
    std::optional<bool> still;
    if (end.exit_code == 0 && ops.still_present)
        still = ops.still_present();
    switch (::yuzu::macos::classify_delete_verdict(end.exit_code, still)) {
    case ::yuzu::macos::DeleteVerdict::kCommandFailed: return {"failed", "delete_failed"};
    case ::yuzu::macos::DeleteVerdict::kVerifyUnreadable: return {"failed", "delete_unverified"};
    case ::yuzu::macos::DeleteVerdict::kStillPresent: return {"failed", "still_present"};
    case ::yuzu::macos::DeleteVerdict::kDeleted: return kDeleted;
    }
    return {"failed", "delete_unverified"};
}

// ---- a Windows system store: the answer of agent-core's one bounded delete ----

/// What the answer of the store delete means. A call that timed out or whose worker was abandoned may still complete, so the
/// certificate's state is unknown; a store that is not there or a certificate that is not in it is a place that
/// is not what the read showed; every other error is a failed delete.
[[nodiscard]] inline Answer store_delete_answer(const ::yuzu::agent::win::CertStoreDelete& r) {
    using ::yuzu::agent::BoundedStatus;
    namespace win = ::yuzu::agent::win;
    switch (r.status) {
    case BoundedStatus::Completed: break;
    case BoundedStatus::TimedOut:
    case BoundedStatus::Abandoned: return {"failed", "delete_unverified"};
    case BoundedStatus::Busy:
    case BoundedStatus::Rejected: return {"failed", "delete_failed"}; // no worker ran: nothing was asked of the store
    }
    if (r.open_error == win::kStoreAbsentError)
        return kPlaceChanged;
    if (r.open_error == win::kStoreNameRefusedError)
        return kPlaceUnreadable;
    if (r.open_error != 0)
        return {"failed", "delete_failed"};
    if (r.found)
        return r.deleted ? kDeleted : Answer{"failed", "delete_failed"};
    return r.enum_error != 0 ? Answer{"failed", "delete_failed"} : kPlaceChanged;
}

// ---- the action: admission, the request, the lookup, one act, one trailer ----

struct DeleteEnv {
    /// The governor's admission (slot first, then the device load): the `busy` reason, or empty when the call may run.
    std::function<std::string_view()> busy_reason;
    /// The places `delete` may act on, built after the call was admitted and the request was read.
    std::function<std::vector<DeleteTarget>()> make_targets;
    std::function<bool()> stop;
};

/// One call of `delete`. Admission comes first (a refused call reads and builds nothing), then the request, the lookup of
/// the occurrence in this call, the kind check, the stop, and the one act of the target that holds the occurrence. Every
/// call writes exactly one row, the trailer, whose status is the answer: `ok` (the occurrence was removed, exit 0),
/// `refused`, `failed`, `invalid` or `busy` (exit 1). Its counts say whether the places read before the occurrence was
/// found, or before the lookup ended, were all read to their end.
[[nodiscard]] inline cd::SliceResult run_delete(const Request& req, const DeleteEnv& env, const cd::RowWriter& write) {
    cd::SliceResult out;
    const std::string q8 = req.invalid.empty() ? req.occurrence.substr(0, 8) : std::string(8, '0');
    const auto finish = [&](std::string_view status, std::string_view reason, const sc::TrailerCounts& counts = {}) {
        write(sc::trailer_row("delete", status, reason, 0, q8, std::nullopt, counts));
        out.status = std::string(status);
        out.reason = std::string(reason);
        out.exit_code = status == kDeleted.status ? 0 : 1;
        return out;
    };

    if (env.busy_reason) {
        if (const std::string_view why = env.busy_reason(); !why.empty())
            return finish("busy", why);
    }
    if (!req.invalid.empty())
        return finish("invalid", req.invalid);

    const std::vector<DeleteTarget> targets = env.make_targets();
    const Lookup found = find_occurrence(targets, req.occurrence, env.stop);
    const sc::TrailerCounts counts{found.whole, found.incomplete_sources, 0};
    out.slice_gap = !found.whole;
    if (!found.item)
        return finish("refused", found.whole ? "no_deletable_occurrence" : "lookup_incomplete", counts);
    if (found.item->kind != sc::Kind::x509)
        return finish("refused", "not_a_certificate", counts);
    const DeleteTarget& target = targets[found.target];
    if (!target.act)
        return finish("refused", "no_deletable_occurrence", counts);
    if (env.stop && env.stop()) // the last look at the clock before the one act
        return finish(kDeadlineExceeded.status, kDeadlineExceeded.reason, counts);
    const Answer answer = target.act(*found.item, env.stop);
    return finish(answer.status, answer.reason, counts);
}

// ---- the places each OS lets `delete` act on ----

/// What an OS shell hands the one function that builds its targets (`build_delete_targets`).
struct DeleteCtx {
    std::function<bool()> stop; ///< the action's deadline; empty: never
    /// macOS: runs `security delete-certificate` for the SHA-1 and keychain it is given, through the bounded runner.
    std::function<CommandEnd(const std::string& sha1_hex, const std::string& keychain_path)> run_keychain_delete;
};

/// The targets of this OS, defined by the one shell compiled for it (certificates_discover_{win,linux,macos}.cpp). Builds
/// the sources the lookup reads from their first position and the one act each place has; reads no object.
[[nodiscard]] std::vector<DeleteTarget> build_delete_targets(const DeleteCtx& ctx);

/// Whether the source `id` is a trust root of the Linux plan (`linux:` and one of `kLinuxTrustRoots`): the one kind of place
/// `delete` removes a file from. The p11-kit, SSH and keyring sources, the firmware sources and the TPM are not.
[[nodiscard]] inline bool linux_trust_root_source(std::string_view id) {
    constexpr std::string_view prefix = "linux:";
    return id.starts_with(prefix) && std::ranges::find(cd::kLinuxTrustRoots, id.substr(prefix.size())) != cd::kLinuxTrustRoots.end();
}

/// The Linux targets: each source of `plan` that is a trust root, with the file act over `ops`. Every other source of the
/// plan is dropped here, so no occurrence that sits in one is ever found.
[[nodiscard]] inline std::vector<DeleteTarget> linux_delete_targets(std::vector<cd::Source> plan, const FileOps& ops) {
    std::vector<DeleteTarget> targets;
    for (cd::Source& source : plan) {
        if (!linux_trust_root_source(source.id))
            continue;
        DeleteTarget target;
        target.source = std::move(source);
        target.act = [ops](const cd::Item& item, const std::function<bool()>& stop) {
            FileOps call = ops;
            call.stop = stop;
            return delete_file_object(item, call);
        };
        targets.push_back(std::move(target));
    }
    return targets;
}

} // namespace yuzu::certificates_delete
