#pragma once

/// @file sqlite_quarantine.hpp
/// The one filesystem primitive for setting a SQLite database file aside as evidence: used by the
/// command-dedup store (a corrupt `command_dedup.db`), the Echo store (a corrupt `echo.db`), the
/// legacy-adoption step (a planted `echo.db`) and the agent's KvStore on Windows (a `kv_store.db`
/// that is not the agent's own, suffix `.planted-`, with its sidecars; its main file is moved by
/// one rename through `FsOps::claim`, so it is never under two names, and its sidecars go with it
/// or nothing moves, see that member). Header-only, no sqlite dependency, no logging and no
/// windows.h (agents/shared convention): every function RETURNS notes and the caller logs them.
///
/// GUARANTEE: nothing here ever overwrites an existing file at a quarantine name. A name is
/// CLAIMED with a hard link (except when `FsOps::claim` is set): `create_hard_link` fails with
/// EEXIST when the name is taken, where a check-then-`rename` would not (`rename` replaces its
/// destination on POSIX and Windows, so two recoveries in the same second could destroy each
/// other's evidence); then the original name is dropped. PRECONDITION: the directory's filesystem
/// supports hard links (NTFS, ReFS, ext4, xfs, APFS, tmpfs all do). Without hard links the claim
/// FAILS CLOSED (nullopt plus a note naming the directory): there is deliberately no
/// check-then-rename fallback, and callers refuse to proceed
/// rather than risk destroying evidence. Only the main file's name is claimed this way; a
/// sidecar's quarantine name is derived from that exclusively claimed name (`<claimed>-wal`), so
/// the plain exists-then-rename step used for sidecars cannot collide with another recovery.
/// A sidecar that cannot be renamed is copied only when no directory entry of any kind (a
/// dangling link included, examined without following it) is at its quarantine name. At a
/// quarantine name the sidecar step deletes only a partial copy it just wrote there, at a name
/// that was free when checked, subject to the by-name residual below: the removal acts on
/// whatever entry is at the name when it runs. (The rename itself replaces a dangling link found
/// at the name: such a link reads as absent to the exists check before the rename.)
/// An interruption between the link and the remove (a crash, or a failed undo) leaves the file
/// under both names: a POSIX open quarantines it again under the next free name, while the
/// Windows Echo open refuses until the `.corrupt-<epoch>` name is removed (the second link reads
/// as a planted file; never remove the original name, the file is corrupt and its -wal would be
/// stranded; docs/user-manual/upgrading.md gives the remedy). That Windows refusal is not yet
/// verified on a Windows host: unproven until the MSVC leg runs.
///
/// BINDING: a claim moves only the REGULAR FILE that was judged, never a name. `link(2)` follows
/// a symbolic link at the source on macOS (the claim would link the link's target) and moves the
/// link itself on Linux (a following chmod would then reach the target), and a second recovery
/// racing this one can replace the name with a fresh healthy file between the verdict and the
/// move. So the source is examined without following links before the claim (a link, a
/// directory or an absent name is refused), the claimed name is examined the same way after the
/// link and must be the same inode (POSIX: device + inode by `lstat`), the original name is
/// re-examined right before it is dropped, and every mode change is applied only to a regular
/// file and without following a link. A mismatch releases the claim, or keeps it when it is the
/// judged file's only remaining name, and fails closed. The identity the claim is held to is the
/// caller's `judged` when it passes one, else the name as read here at claim time: the Echo
/// caller reads it right after SQLite opened the file and before the integrity check, so the
/// move is bound to the file that was open when the verdict was taken (short of the gap between
/// that open and the read, a few instructions with no I/O between them); the command-dedup store
/// passes none, so there the binding starts at the claim. Windows has no `lstat`-style identity
/// here (this header includes no windows.h), so there only the no-follow regular-file checks bind
/// the claim: a replaced regular file is a recorded residual on that platform (SQLite holds its
/// files without FILE_SHARE_DELETE, so a live database another process has open cannot lose its
/// name there; unproven until the MSVC leg runs).
/// Five residuals remain on POSIX. The original is re-examined and then dropped by name, and
/// POSIX has no unlink-if-same-inode, so a second recovery that drops the name AND creates a new
/// file at it inside that gap loses its file (two agent processes on one data directory are
/// unsupported). The release of a claim that is not the judged file is also by name, so a file a
/// third party put at the claimed name between the re-check and the release loses that name.
/// The sidecar copy is by descriptor on POSIX: the sidecar is opened `O_NOFOLLOW` (a link
/// swapped in at its live name is refused, never copied through) and must be a regular file, and
/// the bytes go to a temporary beside the quarantine name (`<name>.partial-<pid>-<n>`, outside the
/// name grammar below, so it is never counted or pruned) and are linked into
/// place with `link(2)` only when complete: an entry of any kind that appears at the quarantine
/// name (a link included) is neither overwritten nor written through, and a process that dies
/// mid-copy leaves at most a stray temporary, never a truncated file at the quarantine name (the
/// stray is not swept, and it is not evidence: it never holds the whole sidecar. The one exception
/// is a publish refused by anything but an existing entry, which KEEPS the complete copy at its
/// temporary name and logs where). What stays by name is the publish (the `link(2)` from
/// the temporary to the quarantine name is by name at both ends, so a writer who replaces the
/// temporary between its creation and the link has their entry published, and on macOS `link(2)` follows a
/// link at its source), the removal of the temporary after a failed copy (a unique name this call
/// created; a third party who swaps a link or an empty directory in at it between the failure and
/// the removal loses it; a failed removal of the temporary after the link is not reported and leaves
/// a second, inert name for the same file) and the final drop of the original sidecar. On Windows
/// the copy is the standard library's `copy_file`, by name at both ends: it follows a link at the
/// source, and a file put at the destination inside the gap is not proven safe (unverified until
/// the Windows leg runs), and a crash mid-copy there can leave a truncated file at the quarantine
/// name. All of it needs write access to the data directory.
/// A HARD link planted at the name is a regular file with its target's identity,
/// so it is judged, claimed and secured as that target: the open that judged it had already used
/// it as the database (pre-existing; Linux protected_hardlinks refuses a link to a file the
/// planter does not own, and the packaged POSIX data directory is root-owned). And a name in the
/// quarantine set swapped for a hard link to a third file between the move and the mode change
/// (`secure` below) has that file's mode tightened to 0600: tighten-only, and it needs write
/// access to the data directory. The same holds for a hard link planted at a live sidecar name
/// (`<file>-wal`): it travels into the set as a regular file and its target's mode is tightened
/// the same way. The link count is deliberately not checked there, because an
/// interrupted earlier claim legitimately leaves the re-quarantined file under two names (above),
/// and skipping the change would leave that evidence at its live mode. With `FsOps::claim` set it
/// is checked, and a file with a second name keeps its mode.
///
/// Names have the exact form `<file><suffix><epoch>[-<n>]` (suffix `.corrupt-` or `.planted-`),
/// which `parse_quarantine_name` / `prune_old_quarantines` (below) rely on.

#include <algorithm>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <format>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#ifndef _WIN32
#include <fcntl.h>
#include <posix_secure_read.hpp> // yuzu::shared::ScopedFile: the fd owner (agents/shared has no core edge)
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <cerrno>
#endif

namespace yuzu::shared::sqlite_quarantine {

/// The sidecars SQLite keeps beside a database.
inline constexpr std::string_view kSidecars[] = {"-wal", "-shm", "-journal"};

/// How many `-<n>` names a claim tries before it gives up (fails rather than overwrite).
inline constexpr int kMaxClaimAttempts = 10'000;

/// Wall-clock seconds since the epoch: the `epoch_seconds` every caller passes to the functions
/// below.
inline std::int64_t now_epoch_seconds() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

/// The identity of a directory entry read WITHOUT following a link: device and inode on POSIX.
/// On Windows there is none (no `lstat` without windows.h): `file_identity` is nullopt there and
/// two nullopts compare equal, so the regular-file checks are the whole binding on that platform.
struct FileIdentity {
    std::uintmax_t device = 0;
    std::uintmax_t inode = 0;
    bool operator==(const FileIdentity&) const = default;
};

/// `lstat` identity of `p`, or nullopt when it cannot be read (absent, unreadable, or Windows).
inline std::optional<FileIdentity> file_identity(const std::filesystem::path& p) noexcept {
#ifdef _WIN32
    (void)p;
    return std::nullopt;
#else
    struct stat st {};
    if (::lstat(p.c_str(), &st) != 0)
        return std::nullopt;
    return FileIdentity{static_cast<std::uintmax_t>(st.st_dev),
                        static_cast<std::uintmax_t>(st.st_ino)};
#endif
}

/// True only for a regular file examined without following a link (a symlink, a directory, an
/// absent name or an unreadable one is false).
inline bool is_regular_file_no_follow(const std::filesystem::path& p) noexcept {
    std::error_code ec;
    const auto st = std::filesystem::symlink_status(p, ec);
    return !ec && std::filesystem::is_regular_file(st);
}

/// Seam for the filesystem steps. An empty member means the real `std::filesystem` call. Tests set
/// members to provoke failures; production sets none EXCEPT KvStore on Windows (kv_store.cpp),
/// which sets `claim`, `move` and `remove` so a file the account has no entry on can still be moved
/// and removed.
struct FsOps {
    /// Claim `to` as a new name for `from` (default: `std::filesystem::create_hard_link`).
    std::function<void(const std::filesystem::path& from, const std::filesystem::path& to,
                       std::error_code&)>
        link;
    /// Move a sidecar (default: `std::filesystem::rename`).
    std::function<void(const std::filesystem::path& from, const std::filesystem::path& to,
                       std::error_code&)>
        move;
    /// Drop a name: the original after a claim, or the claim itself when it is given back, or a
    /// live sidecar that is empty, cannot be examined or was copied (default:
    /// `std::filesystem::remove`).
    std::function<void(const std::filesystem::path& name, std::error_code&)> remove;
    /// Copy a sidecar when it could not be moved. Default on POSIX: a copy by descriptor (the source
    /// opened `O_NOFOLLOW`, the bytes written at mode 0600 to a temporary beside the destination,
    /// fsynced and linked into place only when complete; a failed read, write or publish removes the
    /// temporary, a failed flush keeps the complete copy and the note says so); default on Windows:
    /// `std::filesystem::copy_file` with `copy_options::none`, which fails rather than overwrite.
    /// When set it replaces the whole default. It is only called when no directory entry of any
    /// kind, a dangling link included, exists at `to`, and never when `claim` is set. When it fails
    /// with anything but `file_exists` and leaves a regular file at `to`, that partial file is
    /// removed, best effort, and the note says whether it was.
    std::function<void(const std::filesystem::path& from, const std::filesystem::path& to,
                       std::error_code&)>
        copy;
    /// When set, replaces the whole hard-link claim of the MAIN file: move `from` to `to` in one
    /// step and never replace. Fail with `std::errc::file_exists` when `to` is taken (the next name
    /// is then tried); fail with any other error when the file cannot be moved, leaving nothing at
    /// `to`. A candidate name also counts as taken, and is not passed to this, when an entry is
    /// known to exist at that name plus a sidecar ending (a status that cannot be read is not).
    /// The checks that follow a hard-link claim (the claimed name and the original must both
    /// still be the judged file) do not run, because after a rename there is no original name left
    /// to compare. Whoever sets it owns the binding (see BINDING above): KvStore on Windows, where
    /// `file_identity` is nullopt and the regular-file check is the whole binding anyway. A POSIX
    /// caller that sets it gets an unbound move and must bind it itself.
    /// A rename can be undone, so `quarantine_corrupt_db` also gives such a caller its sidecars ALL
    /// OR NOTHING: a sidecar that cannot be examined, or that is not empty and cannot be moved, is
    /// neither copied nor removed (`copy` is never called when `claim` is set). The sidecars
    /// already moved and then the main file are moved back (through `move` and `claim`) and `dest`
    /// is nullopt.
    std::function<void(const std::filesystem::path& from, const std::filesystem::path& to,
                       std::error_code&)>
        claim;
};

namespace detail {

/// The part of a failed-copy note that says what became of a partial copy at `where`.
inline std::string removal_note(const std::error_code& removal, const std::filesystem::path& where) {
    return removal ? std::format("; the partial copy could not be removed from {} ({})",
                                 where.string(), removal.message())
                   : std::string{"; the partial copy was removed"};
}

/// The note for a sidecar that could not be preserved. `kept_as` is non-empty when the copy was
/// complete and only its publish failed: that copy is kept under that name and the note says so.
inline std::string failed_copy_note(const std::filesystem::path& side,
                                    const std::filesystem::path& side_dest, const std::string& cause,
                                    const std::string& partial_note, const std::string& kept_as) {
    if (!kept_as.empty())
        return std::format("could not publish {} as {} ({}); the complete copy was kept as {}",
                           side.string(), side_dest.string(), cause, kept_as);
    return std::format("could not preserve {} as {} ({}); its content is not kept{}", side.string(),
                       side_dest.string(), cause, partial_note);
}

} // namespace detail

#ifndef _WIN32
namespace detail {

/// The infix of a copy's temporary name (`<destination>.partial-<pid>-<n>`); outside the quarantine
/// name grammar, so `parse_quarantine_name` never matches it.
inline constexpr std::string_view kPartialInfix = ".partial-";

/// What a descriptor copy left behind: `created` is true when THIS call made a file (the `O_EXCL`
/// create of the temporary succeeded; false again when the publish found an entry that is not
/// ours at the destination), and `removal` is the result of removing that temporary by name after
/// a failure. `unsynced` is true when every byte was written but flushing the file to disk
/// failed: the complete copy is KEPT (`sync_error` says why) and the call still succeeds.
struct PartialCopy {
    bool created = false;
    std::error_code removal;
    bool unsynced = false;
    std::error_code sync_error;
    std::filesystem::path temporary; // the temporary's path, set once it is created
    bool kept = false; // the copy is complete but its publish failed: it is KEPT at `temporary`
};

/// Removes the temporary of a descriptor copy when it leaves scope unless dismissed, and records the
/// result in `out`. Constructed right after the exclusive create (it neither throws nor allocates)
/// so that no path out of the copy, an exception included, can leave the temporary behind. The
/// armed rule: the create succeeded, so this call made the file.
class TemporaryRemoval {
public:
    TemporaryRemoval(const std::filesystem::path& path, std::error_code& out) noexcept
        : path_(path), out_(out) {}
    TemporaryRemoval(const TemporaryRemoval&) = delete;
    TemporaryRemoval& operator=(const TemporaryRemoval&) = delete;
    ~TemporaryRemoval() {
        if (armed_)
            std::filesystem::remove(path_, out_);
    }
    void dismiss() noexcept { armed_ = false; }

private:
    const std::filesystem::path& path_;
    std::error_code& out_;
    bool armed_ = true;
};

/// The default publish: a hard link, which fails with `file_exists` for any entry at `link`.
inline void hard_link(const std::filesystem::path& target, const std::filesystem::path& link,
                      std::error_code& ec) noexcept {
    std::filesystem::create_hard_link(target, link, ec);
}

/// Copy `from` to `to` by descriptor. `from` is opened `O_NOFOLLOW` (a link at the name fails with
/// ELOOP) and must be a regular file. The bytes go to a TEMPORARY file beside `to`
/// (`<to>.partial-<pid>-<n>`, created `O_EXCL|O_NOFOLLOW` at mode 0600; a name outside the
/// quarantine grammar, so `parse_quarantine_name` and `prune_old_quarantines` never count it) in
/// bounded chunks (EINTR retried, short writes continued), then the temporary is fsynced (EINTR
/// retried) and published with `link(2)`, which fails with `file_exists` for an entry of ANY kind at
/// `to`, a link included, and never follows one: nothing is overwritten or written through, and a
/// file appears at `to` only when it is COMPLETE, so a process that dies mid-copy leaves at most a
/// stray temporary, never a truncated file at the quarantine name. A failure to read, write or
/// publish removes the temporary, which this call provably made, by name and `partial` says so; a
/// failed fsync does NOT: the complete copy is kept and `partial.unsynced` reports it, because the
/// earlier `copy_file` never flushed and a finished copy is better evidence than none. The temporary's
/// create is by descriptor but the publish and the removals are by name (a writer of the data
/// directory could replace the temporary between its creation and the link; see the banner). A link
/// that fails with anything but `file_exists` keeps the complete copy (`partial.kept`).
/// `write_fn`, `fsync_fn` and `link_fn` are test seams.
inline void copy_sidecar_by_descriptor(const std::filesystem::path& from,
                                       const std::filesystem::path& to, std::error_code& ec,
                                       PartialCopy& partial,
                                       ssize_t (*write_fn)(int, const void*, std::size_t) = &::write,
                                       int (*fsync_fn)(int) = &::fsync,
                                       void (*link_fn)(const std::filesystem::path&,
                                                       const std::filesystem::path&,
                                                       std::error_code&) = &hard_link) {
    ec.clear();
    partial = {};
    // O_NONBLOCK: a FIFO swapped in at the name must fail the regular-file check, not block the open.
    const int in = ::open(from.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (in < 0) {
        ec.assign(errno, std::generic_category());
        return;
    }
    const yuzu::shared::ScopedFile src{in};
    struct stat st {};
    if (::fstat(src.fd(), &st) != 0) {
        ec.assign(errno, std::generic_category());
        return;
    }
    if (!S_ISREG(st.st_mode)) {
        ec = std::make_error_code(std::errc::not_supported); // not a regular file: nothing created
        return;
    }
    // Never create the file at its final name: a crash mid-copy would leave a truncated file there
    // that reads as the real evidence. A counter and the pid make the temporary's name unique; a
    // collision (a stale temporary of an earlier crash) just takes the next counter value.
    // The suffix adds 12 to 30 bytes to the name: a quarantine name within that many bytes of the
    // filesystem's component limit fails with ENAMETOOLONG here (the two callers' names are about
    // 30 to 43 bytes, so it is unreachable in tree).
    static std::atomic<unsigned> counter{0};
    std::filesystem::path tmp;
    int out = -1;
    for (int attempt = 0; attempt < 8 && out < 0; ++attempt) {
        tmp = to;
        tmp += std::format("{}{}-{}", kPartialInfix, ::getpid(), counter.fetch_add(1));
        out = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (out < 0 && errno != EEXIST)
            break;
    }
    if (out < 0) {
        ec.assign(errno, std::generic_category());
        return;
    }
    partial.created = true;
    TemporaryRemoval cleanup{tmp, partial.removal};
    bool ok = true;
    {
        const yuzu::shared::ScopedFile dst{out};
        partial.temporary = tmp; // allocates: after both owners exist, so nothing leaks on bad_alloc
        char buf[64 * 1024];
        for (;;) {
            const ssize_t n = ::read(src.fd(), buf, sizeof buf);
            if (n < 0 && errno == EINTR)
                continue;
            if (n < 0) {
                ec.assign(errno, std::generic_category());
                ok = false;
                break;
            }
            if (n == 0)
                break;
            for (ssize_t off = 0; off < n;) {
                const ssize_t w = write_fn(dst.fd(), buf + off, static_cast<std::size_t>(n - off));
                if (w < 0 && errno == EINTR)
                    continue;
                if (w <= 0) { // an error, or a write that made no progress
                    ec.assign(w < 0 ? errno : ENOSPC, std::generic_category());
                    ok = false;
                    break;
                }
                off += w;
            }
            if (!ok)
                break;
        }
        if (ok) {
            int rc = 0;
            do {
                rc = fsync_fn(dst.fd());
            } while (rc != 0 && errno == EINTR);
            if (rc != 0) { // keep the complete copy; the caller's note says it may not be durable
                partial.unsynced = true;
                partial.sync_error.assign(errno, std::generic_category());
            }
        }
    }
    if (!ok)
        return; // `cleanup` removes the temporary
    // Publish: a hard link fails with EEXIST for an entry of any kind at `to` and follows none.
    link_fn(tmp, to, ec);
    if (ec) {
        if (ec == std::errc::file_exists) {
            partial.created = false; // not ours: nothing of this call's is at the quarantine name
        } else {
            // The copy is complete and synced and the original sidecar is dropped next: keep it.
            cleanup.dismiss();
            partial.kept = true;
        }
    }
    // On success `cleanup` removes the temporary name; a failure there is not reported and
    // leaves a second, inert name for the same file (recorded in the banner).
}

} // namespace detail
#endif

struct QuarantineResult {
    /// The main file's new path, or nullopt when the main file was NOT quarantined (the caller
    /// must fail closed). The original is then untouched, except for the one keep outcome
    /// described at `claim_quarantine_name`: there the judged file stays under its claimed
    /// `.corrupt-` name with the mode it had, and whatever is now at the original name was left
    /// as found. With `FsOps::claim` set it is also nullopt when a sidecar could not go with the
    /// main file: the move was undone, or the notes say what stayed under the claimed name.
    std::optional<std::filesystem::path> dest;
    /// Everything the caller should log: a sidecar that was copied or dropped, a stray name left
    /// behind, why a claim failed.
    std::vector<std::string> notes;
};

/// Move ONE file (no sidecars) to `<file><suffix><epoch>[-<n>]`, never overwriting. Returns the
/// new path, or nullopt (original untouched) when no name could be claimed, the filesystem has no
/// hard links, the name is not a regular file, the claim did not land on the file that was judged
/// (see BINDING above), or the original name could not be dropped; `notes`, when given, receives
/// why and anything left behind. One of those refusals is NOT "original untouched": if the
/// original name is replaced or removed only AFTER the claim landed on the judged file, the
/// claimed name is that file's only remaining name, so it is KEPT (the file is not unlinked), the
/// note says so, and the result is still nullopt (fail closed: the name now holds a file nobody
/// judged). Only the MAIN file is kept: it keeps its previous mode (it is not secured), and its
/// `-wal`, `-shm` and `-journal` files are left where they were found, at the live names. The
/// next open may remove them (SQLite deletes a WAL beside an empty database) or replay them into
/// the file then at the name (the recorded two-process class); there is no copy and no second
/// quarantine. `judged`, when given, is the identity the caller read at the name right after it
/// opened the file (`file_identity`); otherwise the name is read here, just before the claim.
/// `epoch_seconds` is clamped to >= 0 (a pre-1970 clock would otherwise write `.corrupt--5`,
/// which the dedup prune parser rejects, so the file could never be pruned). With `FsOps::claim`
/// set, a candidate whose sidecar names are not all free (see that member) is passed over.
[[nodiscard]] inline std::optional<std::filesystem::path>
claim_quarantine_name(const std::filesystem::path& file, std::int64_t epoch_seconds,
                      std::string_view suffix, std::vector<std::string>* notes = nullptr,
                      const FsOps& ops = {},
                      const std::optional<FileIdentity>& judged = std::nullopt) {
    namespace fs = std::filesystem;
    const std::int64_t epoch = epoch_seconds < 0 ? 0 : epoch_seconds;
    const auto note = [&](std::string text) {
        if (notes)
            notes->push_back(std::move(text));
    };
    const auto rm = [&](const fs::path& name, std::error_code& ec) {
        if (ops.remove)
            ops.remove(name, ec);
        else
            fs::remove(name, ec);
    };
    // Only a regular file is ever claimed: a link here would be linked through (macOS) or carried
    // as a link and chmodded through (Linux); a directory cannot be hard-linked anyway.
    if (!is_regular_file_no_follow(file)) {
        note(std::format("{} is not a regular file (a link, a directory, or gone), so it was not "
                         "claimed and was left in place",
                         file.string()));
        return std::nullopt;
    }
    const std::optional<FileIdentity> expected = judged ? judged : file_identity(file);
    if (judged && file_identity(file) != judged) {
        note(std::format("{} is no longer the file that was judged (replaced between the check "
                         "and the move), so it was not claimed and was left in place",
                         file.string()));
        return std::nullopt;
    }
    // The claimed name, and the original right before it is dropped, must both still be the judged
    // regular file; otherwise the claim is released, unless it is the judged file's only name.
    const auto still_judged = [&](const fs::path& p) {
        return is_regular_file_no_follow(p) && file_identity(p) == expected;
    };
    for (int n = 0; n < kMaxClaimAttempts; ++n) {
        fs::path dest = file;
        dest += n == 0 ? std::format("{}{}", suffix, epoch)
                       : std::format("{}{}-{}", suffix, epoch, n);
        if (ops.claim) {
            const auto sidecar_name_in_use = [&](std::string_view sfx) {
                fs::path side = dest;
                side += sfx;
                std::error_code sec;
                // False for a status that cannot be read: the sidecar step decides that one.
                return fs::exists(fs::symlink_status(side, sec));
            };
            if (std::ranges::any_of(kSidecars, sidecar_name_in_use))
                continue; // taken too: try the next suffix
            std::error_code cec;
            ops.claim(file, dest, cec);
            if (cec == std::errc::file_exists)
                continue; // taken: try the next suffix
            if (cec) {
                note(std::format("could not move {} to {} ({}); the file was left in place",
                                 file.string(), dest.string(), cec.message()));
                return std::nullopt;
            }
            return dest;
        }
        std::error_code lec;
        if (ops.link)
            ops.link(file, dest, lec);
        else
            fs::create_hard_link(file, dest, lec);
        if (lec == std::errc::file_exists)
            continue; // taken: try the next suffix
        if (lec) {
            // No hard links on this filesystem, a permission rule, or the source is gone. Never
            // fall back to rename: that can overwrite an earlier quarantine.
            note(std::format("could not claim a quarantine name for {} ({}); the directory's "
                             "filesystem must support hard links, so the file was left in place",
                             file.string(), lec.message()));
            return std::nullopt;
        }
        // The name is ours, atomically. It must be the judged file (not a link's target, not a
        // link, not a fresh file another recovery put at the name), and so must the original at
        // the moment it is dropped. Four schedules reach a mismatch: A the original was replaced
        // (the claim IS the judged file), B the claim is not the judged file while the original
        // still is, C neither is, D the original was removed (the claim IS the judged file). In
        // B and C release the claim: it is our name for something that was not judged. In A and D
        // the claim is the judged file's only remaining name, so releasing it would free the
        // evidence: keep it and fail closed.
        const bool dest_ok = still_judged(dest);
        const bool file_ok = still_judged(file);
        if (dest_ok && !file_ok) {
            note(std::format("{} no longer holds the file that was judged (replaced or removed "
                             "after the claim); the judged file is kept at {}; the name {} and "
                             "any sidecars beside it were left as found",
                             file.string(), dest.string(), file.string()));
            return std::nullopt;
        }
        if (!dest_ok) {
            std::error_code undo;
            rm(dest, undo);
            note(std::format("{} is not the file that was judged (a link was swapped in, or "
                             "another recovery replaced it between the check and the move); the "
                             "claim {} was released and nothing was moved",
                             file.string(), dest.string()));
            if (undo) {
                note(std::format("could not release the claim {} ({}); the stray name is left in "
                                 "place",
                                 dest.string(), undo.message()));
            }
            return std::nullopt;
        }
        // Drop the original name; if that fails the file is still at `file` (also at `dest`), so
        // give the claim back and report "could not move".
        std::error_code rec;
        rm(file, rec);
        if (rec) {
            std::error_code undo;
            rm(dest, undo);
            note(std::format("could not drop {} after claiming {} ({})", file.string(),
                             dest.string(), rec.message()));
            if (undo) {
                note(std::format("could not release the claim {} ({}); the stray name is left in "
                                 "place",
                                 dest.string(), undo.message()));
            }
            return std::nullopt;
        }
        return dest;
    }
    note(std::format("every quarantine name for {} is taken ({} tried); the file was left in place",
                     file.string(), kMaxClaimAttempts));
    return std::nullopt;
}

/// Move a corrupt database aside to `<path><suffix><epoch>[-n]` (`suffix` defaults to `.corrupt-`;
/// KvStore passes `.planted-`) and carry its non-empty
/// -wal/-shm/-journal sidecars with it (`<that name>-wal`, ...). `dest` nullopt = the main file
/// was NOT quarantined and the caller MUST fail closed. In every case but two the original is
/// untouched. The first exception is `claim_quarantine_name`'s keep outcome (schedules A and D),
/// which leaves the judged file under the claimed `.corrupt-` name WITH THE MODE IT HAD (it is
/// not set owner-only), its -wal/-shm/-journal at the live names, and whatever is now at the
/// original name as found. The second, only with `FsOps::claim` set, is an undo that could not
/// finish: what was not moved back stays under its aside name, and the notes give each such file's
/// aside name and the live name it came from.
/// An EMPTY sidecar holds no evidence and is removed. A sidecar that
/// cannot be renamed is COPIED to its quarantine name (never over an existing file) and the
/// original then removed, so the fresh database can neither replay a stale WAL nor lose the
/// evidence; if even the copy fails the original is still removed (a note says the evidence was
/// lost) because replaying it is worse. The copy runs only when NO directory entry of any kind
/// (a dangling link included, examined without following it) exists at the quarantine name;
/// otherwise nothing is copied or removed there. A copy that ran and failed part-way has its
/// partial file at that name removed where possible (it was free when checked, so it is not
/// another recovery's evidence); the note says whether it was. If the removal of the original
/// also fails a stale sidecar survives beside the fresh file: the Echo caller's post-reopen
/// integrity check is the backstop. With `FsOps::claim` set there is no copy: a sidecar that
/// cannot be renamed is neither copied nor removed, and the whole move is undone (see that
/// member). Empty means a regular file of size 0, examined without following a link: a link is
/// never sized through. The moved files are then set owner-only, best effort (0600 on POSIX; a
/// read-only-attribute toggle on Windows); with `FsOps::claim` set, not a file that has a second
/// name or whose link count cannot be read.
/// Two recorded limits of the sidecar step. It is exists-then-rename on the derived name, so a
/// writer of the directory who squats `<claimed>-wal` ahead of time makes the rename and the copy
/// fail and the sidecar is removed under the rule above, its content not kept. And on Windows the
/// copy fallback creates its file with the directory's inherited ACL (`secure` there is only the
/// read-only attribute; a rename keeps the source's DACL), so a copied sidecar is as readable as
/// the directory's inherited ACL makes it. A caller that protects its database with its own DACL
/// re-applies it to the quarantine set itself, as the Echo and KvStore callers do
/// (win_owner_only_db_dacl.hpp, secure_quarantined_sidecars); this header does not. A sidecar that
/// is a link is never copied (its target is not the evidence): it is removed and its content not
/// kept, like a failed copy. `judged` is the main file's identity the caller read at the name right
/// after it opened the file (BINDING above); nullopt reads it here.
[[nodiscard]] inline QuarantineResult
quarantine_corrupt_db(const std::filesystem::path& path, std::int64_t epoch_seconds,
                      const FsOps& ops = {},
                      const std::optional<FileIdentity>& judged = std::nullopt,
                      std::string_view suffix = ".corrupt-") {
    namespace fs = std::filesystem;
    QuarantineResult result;
    result.dest = claim_quarantine_name(path, epoch_seconds, suffix, &result.notes, ops, judged);
    if (!result.dest)
        return result;
    const fs::path& dest = *result.dest;
    // The removal of a LIVE sidecar goes through ops.remove when set (KvStore on Windows: a file
    // the account has no entry on is removed by DeleteFileW, which std::filesystem::remove cannot
    // do), else std::filesystem::remove, as `rm` in claim_quarantine_name does.
    const auto rm_live = [&](const fs::path& name, std::error_code& rec) {
        if (ops.remove)
            ops.remove(name, rec);
        else
            fs::remove(name, rec);
    };
    // Only a regular file, examined and changed without following a link: a sidecar that was a
    // symlink travels as a link and its target's mode is never touched. POSIX opens the name
    // O_NOFOLLOW and changes the mode through that handle (fchmodat's AT_SYMLINK_NOFOLLOW is
    // ENOTSUP on glibc before 2.32, which would silently skip the change).
    const auto secure = [&](const fs::path& p) {
        if (!is_regular_file_no_follow(p))
            return;
        // A second name shares the file's mode and attributes: a rename claim leaves such a file.
        std::error_code links_ec;
        if (ops.claim && (fs::hard_link_count(p, links_ec) > 1 || links_ec))
            return;
#ifdef _WIN32
        std::error_code pec;
        fs::permissions(p, fs::perms::owner_read | fs::perms::owner_write,
                        fs::perm_options::replace | fs::perm_options::nofollow, pec);
#else
        const int fd = ::open(p.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0)
            return;
        struct FdCloser {
            int fd;
            ~FdCloser() { ::close(fd); }
        } closer{fd};
        struct stat st {};
        if (::fstat(fd, &st) == 0 && S_ISREG(st.st_mode))
            ::fchmod(fd, S_IRUSR | S_IWUSR);
#endif
    };
    secure(dest);

    // (live name, aside name) of every sidecar renamed into the set, for the undo that a rename
    // claim gets (FsOps::claim).
    std::vector<std::pair<fs::path, fs::path>> moved;
    bool undo = false;

    for (std::string_view sfx : kSidecars) {
        fs::path side = path;
        side += std::string{sfx};
        std::error_code ec;
        // symlink_status, not exists(): exists() follows a link, so a DANGLING link at the sidecar
        // name would read as absent and be left at the live name. It is present and travels into
        // the set as a link (it is not a regular file, so the empty-sidecar shortcut below is
        // skipped). The clear mirrors exists(p, ec): a name that is simply not there is a known
        // status, not an error, but libc++ leaves ec set to ENOENT for it.
        const auto side_status = fs::symlink_status(side, ec);
        if (fs::status_known(side_status))
            ec.clear();
        const bool present = fs::exists(side_status);
        if (ec) {
            if (ops.claim) {
                result.notes.push_back(
                    std::format("could not examine {} ({})", side.string(), ec.message()));
                undo = true;
                break;
            }
            // Cannot tell whether it is there: drop it rather than leave a possibly stale sidecar
            // beside the fresh database. Best effort, and the caller is told.
            std::error_code rm;
            rm_live(side, rm);
            result.notes.push_back(std::format(
                "could not examine {} ({}); removed best effort so the fresh database cannot "
                "replay it{}",
                side.string(), ec.message(),
                rm ? std::format(" (the remove failed too: {})", rm.message()) : std::string{}));
            continue;
        }
        if (!present)
            continue;
        std::error_code size_ec;
        // Only a regular file (side_status followed no link) is sized: file_size follows a link.
        if (fs::is_regular_file(side_status) && fs::file_size(side, size_ec) == 0 && !size_ec) {
            rm_live(side, ec);
            continue;
        }
        fs::path side_dest = dest;
        side_dest += std::string{sfx};
        // Never rename over an existing name (rename replaces its destination).
        std::error_code taken_ec;
        const bool taken = fs::exists(side_dest, taken_ec) || taken_ec;
        std::error_code mec = std::make_error_code(std::errc::file_exists);
        if (!taken) {
            mec.clear();
            if (ops.move)
                ops.move(side, side_dest, mec);
            else
                fs::rename(side, side_dest, mec);
        }
        if (!mec) {
            secure(side_dest);
            moved.emplace_back(side, side_dest);
            continue;
        }
        if (ops.claim) { // never copied, never removed: it stays where it is; the move is undone
            result.notes.push_back(std::format("could not move {} to {} ({})", side.string(),
                                               side_dest.string(), mec.message()));
            undo = true;
            break;
        }
        // Rename failed: preserve by copy (fails rather than overwrite), then drop the original.
        // Never through a link: a link's target is not the evidence.
        // The copy runs only when no entry of any kind (a dangling link included) is at the
        // destination, examined without following a link. That keeps a link out of an injected
        // copy and of Windows' copy_file (its own exists check follows one); the POSIX descriptor
        // copy also refuses it itself (its link(2) publish fails with EEXIST for any entry at the
        // name). A link's target is not ours to write.
        std::error_code cec = std::make_error_code(std::errc::not_supported);
        bool copy_ran = false;
#ifndef _WIN32
        detail::PartialCopy by_fd; // set only when the default (descriptor) copy ran
#endif
        if (is_regular_file_no_follow(side)) {
            std::error_code dec;
            const auto dest_status = fs::symlink_status(side_dest, dec);
            if (dest_status.type() != fs::file_type::not_found) {
                // Something is at the name, or it could not be examined: either way it is not
                // ours to write or remove. An examination that failed outright (type none) says
                // so rather than reporting a file that may not exist.
                cec = fs::status_known(dest_status)
                          ? std::make_error_code(std::errc::file_exists)
                          : (dec ? dec : std::make_error_code(std::errc::io_error));
            } else {
                cec.clear();
                copy_ran = true;
                if (ops.copy)
                    ops.copy(side, side_dest, cec);
#ifndef _WIN32
                else
                    detail::copy_sidecar_by_descriptor(side, side_dest, cec, by_fd);
#else
                else
                    fs::copy_file(side, side_dest, fs::copy_options::none, cec);
#endif
            }
        }
        if (cec) {
            std::string partial_note;
            std::string kept_as;
            // A copy that failed part-way (disk full) can leave a truncated file at the name that
            // was free when this call checked it; a truncated sidecar is not evidence and would
            // pass for the real one. file_exists means the entry is not ours: never removed.
#ifndef _WIN32
            if (copy_ran && !ops.copy) {
                // The descriptor copy cleaned up after itself, or kept the complete copy.
                if (by_fd.kept)
                    kept_as = by_fd.temporary.string();
                else if (by_fd.created)
                    partial_note = detail::removal_note(by_fd.removal, by_fd.temporary);
            } else
#endif
                if (copy_ran && cec != std::errc::file_exists &&
                    is_regular_file_no_follow(side_dest)) {
                std::error_code pec;
                fs::remove(side_dest, pec);
                partial_note = detail::removal_note(pec, side_dest);
            }
            result.notes.push_back(detail::failed_copy_note(side, side_dest, cec.message(),
                                                            partial_note, kept_as));
        } else {
            secure(side_dest);
            std::string sync_note;
#ifndef _WIN32
            if (copy_ran && !ops.copy && by_fd.unsynced)
                sync_note = std::format("; flushing it to disk failed ({}), so it may not be "
                                        "durable",
                                        by_fd.sync_error.message());
#endif
            result.notes.push_back(std::format("copied {} to {} because it could not be renamed "
                                               "({}){}",
                                               side.string(), side_dest.string(), mec.message(),
                                               sync_note));
        }
        std::error_code rm;
        rm_live(side, rm);
        if (rm) {
            result.notes.push_back(std::format("could not remove {} ({}); a stale sidecar may "
                                               "remain beside the fresh database",
                                               side.string(), rm.message()));
        }
    }
    if (undo) {
        // Sidecars first: if one cannot go back, the main file stays under its claimed name with
        // the sidecars still there.
        std::error_code back;
        auto stuck = moved.rbegin(); // from here to rend(): still under an aside name
        for (; stuck != moved.rend(); ++stuck) {
            if (ops.move)
                ops.move(stuck->second, stuck->first, back);
            else
                fs::rename(stuck->second, stuck->first, back);
            if (back)
                break;
        }
        if (!back)
            ops.claim(dest, path, back);
        if (!back) {
            result.notes.push_back(std::format(
                "{} was not moved aside, and no sidecar with content was removed", path.string()));
        } else {
            result.notes.push_back(std::format("the move of {} could not be undone ({})",
                                               path.string(), back.message()));
            const auto left_aside = [&](const fs::path& live, const fs::path& aside) {
                result.notes.push_back(std::format("the file from {} is still at {}",
                                                   live.string(), aside.string()));
            };
            for (; stuck != moved.rend(); ++stuck)
                left_aside(stuck->first, stuck->second);
            left_aside(path, dest); // the main file goes back last, so it is still aside too
        }
        result.dest.reset(); // `dest` refers into it: nothing below may use it
    }
    return result;
}

/// All of `s` is ASCII digits and fits a long long. `from_chars` alone is NOT enough: it accepts a
/// leading '-' (so "-0" would pass a `< 0` check).
inline bool parse_digits(std::string_view s, long long& out) {
    if (s.empty())
        return false;
    for (char c : s) {
        if (c < '0' || c > '9')
            return false;
    }
    const char* last = s.data() + s.size();
    auto r = std::from_chars(s.data(), last, out);
    return r.ec == std::errc{} && r.ptr == last;
}

/// `<stem><epoch>[-<n>]` with an optional -wal/-shm/-journal suffix -> (epoch, n); `stem` is
/// `<db filename><suffix>` (`.corrupt-` or `.planted-`). Digits only: no sign, no '+', no
/// whitespace, no overflow. Leading zeros are accepted and fold into the canonical key.
inline std::optional<std::pair<long long, long long>> parse_quarantine_name(std::string_view stem,
                                                                           std::string_view name) {
    if (!name.starts_with(stem))
        return std::nullopt;
    name.remove_prefix(stem.size());
    for (std::string_view sfx : kSidecars) {
        if (name.ends_with(sfx)) {
            name.remove_suffix(sfx.size());
            break;
        }
    }
    long long epoch = 0;
    long long n = 0;
    const auto dash = name.find('-');
    if (dash == std::string_view::npos)
        return parse_digits(name, epoch) ? std::optional{std::pair{epoch, 0LL}} : std::nullopt;
    if (!parse_digits(name.substr(0, dash), epoch) || !parse_digits(name.substr(dash + 1), n))
        return std::nullopt;
    return std::pair{epoch, n};
}

/// What `prune_old_quarantines` did, for the caller to log: the files it removed, and a note for
/// every problem (an unlistable directory, a file that could not be removed, an exception).
struct PruneResult {
    std::vector<std::filesystem::path> removed;
    std::vector<std::string> notes;
};

/// Keep only the newest `keep` quarantined groups of `db_path` (`<db filename>.corrupt-<epoch>[-n]`
/// plus sidecars) in the database's own directory. COUNT-based, not a wall-clock cutoff. Groups are
/// ordered by the (epoch, n) parsed from the NAME, which a backward clock step can mis-order, so
/// `just_created` (the file this very recovery made) is never a candidate. Only names of the exact
/// form `<db filename><suffix><digits>[-<digits>][-wal|-shm|-journal]` are touched (`suffix`
/// defaults to `.corrupt-`, so the default call leaves `.planted-` files and look-alikes alone;
/// KvStore passes `.planted-`). `remove`, when set, replaces `std::filesystem::remove` (KvStore on
/// Windows). `ignore_newer` (KvStore only) leaves every group whose name orders ABOVE
/// `just_created`'s neither counted nor removed, so a planted name up there cannot push an older
/// group out; the price is that a real group a clock step left up there is kept beyond `keep`.
/// A name ordered below still counts. Best effort and NEVER throws: removal is per file, so a file
/// that cannot be removed is a note and stays while the group's other files are still removed (a
/// group can be left partial; the stuck file still parses as its group, so the next recovery
/// counts it and tries again). An unlistable directory deletes nothing.
inline PruneResult prune_old_quarantines(const std::filesystem::path& db_path,
                                         const std::filesystem::path& just_created,
                                         std::size_t keep,
                                         std::string_view suffix = ".corrupt-",
                                         const std::function<void(const std::filesystem::path&,
                                                                  std::error_code&)>& remove = {},
                                         bool ignore_newer = false) noexcept {
    PruneResult result;
    try {
        const std::string stem = db_path.filename().string() + std::string{suffix};
        const auto keep_key = parse_quarantine_name(stem, just_created.filename().string());
        auto dir = db_path.parent_path();
        if (dir.empty())
            dir = ".";

        std::map<std::pair<long long, long long>, std::vector<std::filesystem::path>> groups;
        std::error_code ec;
        for (std::filesystem::directory_iterator it(dir, ec), end; !ec && it != end;
             it.increment(ec)) {
            const auto name = it->path().filename();
            // A quarantine name is ASCII by its grammar: any other is skipped, never narrowed.
            if (std::ranges::any_of(name.native(),
                                    [](auto c) { return static_cast<std::uint32_t>(c) >= 0x80; }))
                continue;
            if (auto key = parse_quarantine_name(stem, name.string()))
                groups[*key].push_back(it->path());
        }
        if (ec) {
            result.notes.push_back(std::format(
                "could not list {} to prune old quarantined stores: {}", dir.string(),
                ec.message()));
            return result;
        }
        if (ignore_newer && keep_key)
            groups.erase(groups.upper_bound(*keep_key), groups.end());
        if (groups.size() <= keep)
            return result;
        std::size_t excess = groups.size() - keep;
        for (const auto& [key, files] : groups) { // ascending: oldest name first
            if (excess == 0)
                break;
            if (keep_key && key == *keep_key)
                continue;
            for (const auto& f : files) {
                std::error_code rec;
                if (remove)
                    remove(f, rec);
                else
                    std::filesystem::remove(f, rec);
                if (rec) {
                    result.notes.push_back(std::format(
                        "could not remove old quarantined store {}: {}", f.string(),
                        rec.message()));
                } else {
                    result.removed.push_back(f);
                }
            }
            --excess;
        }
    } catch (const std::exception& e) {
        // Building the note allocates: under memory pressure that can throw out of a noexcept
        // function (terminate), so a note that cannot be made is dropped.
        try {
            result.notes.push_back(
                std::format("pruning old quarantined stores stopped early: {}", e.what()));
        } catch (...) {
        }
    } catch (...) {
        try {
            result.notes.push_back("pruning old quarantined stores stopped early");
        } catch (...) {
        }
    }
    return result;
}

} // namespace yuzu::shared::sqlite_quarantine
