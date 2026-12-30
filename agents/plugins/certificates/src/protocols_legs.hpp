#pragma once

// protocols_legs.hpp -- the pure decision seam of the protocol report: each OS's fixed ordered
// source plan, and collect_source, which reads ONE source at a time over injected boundaries and
// streams its rows to a sink. No OS header, no file, no registry, no process, no clock: unit tests
// feed fixture strings through the Boundaries and the OS shells (protocols_win.cpp,
// protocols_linux.cpp, protocols_macos.cpp) build the real ones.
//
// BOUNDS. One config file is read whole (the boundary's own bound, kMaxConfigBytes) and is a
// coverage reason (config_over_parse_bound) when larger; includes nest at most kMaxIncludeDepth
// deep, a listing returns at most kMaxListEntries names and a source reads at most kMaxSourceFiles
// files, each a coverage reason when hit. A path a config names through an include spends the file
// bound whether or not it exists, and so does the listing of an include glob and every candidate that came
// from a listing (a wildcard leaf), whether or not it is still there; a plan candidate that was never listed
// and is not there does not. An include glob's pattern is capped at kMaxGlobLeafBytes. Memory held by a leg is
// the row in hand plus one file buffer per include level; that buffer is a wiping buffer (SecretBytes), zeroed
// when it is released, on a parser exception too. The reader's chunk buffers are wiping buffers as well.
//
// STOP RULES. The leg asks out_of_time() before every boundary call; when it answers true, or the
// sink answers false, the leg makes no further call and returns `interrupted`. A call in flight is
// never interrupted: a read can run one chunk call past the slice deadline, and a listing is one walker
// call on the action thread with no deadline of its own (a dead mount nothing names can hold it). A read
// the slice clock cuts between chunks interrupts the source with no change of coverage. A bounded call
// that did not answer ends the source with the call's own cause (deadline_exceeded, call_in_progress or
// abandoned_call_pending) in SourceEnd::unanswered, no coverage status of its own and no further file or listing
// call: the driver asks the source again at the next slice.
//
// MOUNTS. The shells build the boundaries on the host's mount table. A table that cannot be read in
// full is not an empty host: every read and every listing then answers mount_table_unreadable
// (inaccessible) with no OS call. The leg compares no path with a mount: the reader judges the spelling
// and the mount of every path it is handed, for a file by its read and for a directory by the typing call
// that precedes its listing, and the mount list it is given is a test of spelling.
//
// PATHS. A path a config file names (an include, a certificate) is host data: it is read only through
// the boundary. A path with a `..` component, one that names a secret store (the spellings names_secret
// lists: ipsec.secrets, *.key and the keystore extensions, the private and key directories, ssh host keys) or, on Windows, a `:` past
// the drive prefix (a data stream: a config may not name one) is refused before any call
// (partial|include_path_refused). On macOS a path goes through the one alias table macos_private_alias()
// because the reader follows no link. A listing names every matching entry it does not enter (a link, a
// mount point, a special file) as a coverage reason (link_not_followed, refused_mount, not_regular).
// A file named only as a private key is never opened and a private-key directive (ssl_certificate_key,
// SSLCertificateKeyFile) is never followed: the parsers drop it. A combined certificate-and-key file named by
// ssl_certificate is read, and its key block is never decoded (protocols_action.hpp). Two things still put a key's PATH in a
// row, as written: ssh `HostKey` appears as a path reference (a binding whose resolve is unsupported_ref,
// never read), and a key path inside an `ssl_conf_command` or `SSLOpenSSLConfCmd` value is emitted as the
// value says (a value that names a PIN is `-`).
//
// ORDER. Rows reach the sink in file order; include matches in byte order of the entry name FOR A LISTING
// THAT WAS NOT CUT: a listing cut at kMaxListEntries holds whichever entries the OS returned first, so its
// set, and the rows from it, can differ from run to run (it is disclosed as include_entries). Registry
// children are in byte order of the key name (the leg sorts them: the OS enumerates in no promised order),
// and the same cut applies at the 256-child cap (registry_child_cap).

#include "protocols_model.hpp"
#include "protocols_parsers_ipsec.hpp"
#include "protocols_parsers_servers.hpp"
#include "protocols_parsers_ssh.hpp"
#include "protocols_parsers_tls.hpp"

#include <cert_rows.hpp>
#include <fs_read.hpp>
#include <fs_walk.hpp>
#include <secret_bytes.hpp>

#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/agent/win_cert_store_read.hpp>
#include <yuzu/agent/win_registry_read.hpp>

#include <sshd_config_lex.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::certificates_protocols {

inline constexpr std::size_t kMaxConfigBytes = 8 * 1024 * 1024; ///< one config file; the boundary enforces it
inline constexpr std::size_t kMaxObjectBytes = yuzu::shared::cert::kMaxObjectBytes; ///< one certificate file a binding names
inline constexpr std::size_t kMaxIncludeDepth = 4;
inline constexpr std::size_t kMaxListEntries = 256; ///< names one listing returns
inline constexpr std::size_t kMaxSourceFiles = 64;  ///< files one source reads
inline constexpr std::size_t kMaxGlobLeafBytes = 1024; ///< the pattern of one include glob; longer is refused
inline constexpr std::size_t kMaxSourceRows = 20000;   ///< rows one source offers its sink; one more ends it partial
inline constexpr std::size_t kMaxOversizeReads = 4;    ///< files over kMaxConfigBytes one source reads before it reads no more

// ---------------------------------------------------------------------------
// The injected boundaries
// ---------------------------------------------------------------------------

/// `permission_denied`: the OS refused the read (the agent may not read the file). `changed`: the file's stamp
/// moved while it was read, so none of it is used. Both are read failures, never an absent file.
/// `link`: the path is a link (or a link lies on it), which the reader never follows.
/// `invalid`: a spelling the reader refuses (a `.` component, a filesystem root).
/// `unanswered`: the bounded call did not complete (FileRead::answer says how); the source stops and names the cause
/// (SourceEnd::unanswered).
/// `out_of_time`: the slice clock ended the read between two chunks; the source is interrupted, not failed.
enum class ReadStatus {
    ok, absent, unreadable, refused_mount, mount_table_unreadable, over_bound, link, invalid, unanswered, out_of_time,
    permission_denied, changed
};

struct FileRead {
    ReadStatus status = ReadStatus::unreadable;
    yuzu::shared::SecretBytes text;
    yuzu::agent::BoundedStatus answer = yuzu::agent::BoundedStatus::Completed; ///< meaningful for `unanswered`
};
/// Reads one regular file whole, up to kMaxConfigBytes, following no link.
using ReadFileFn = std::function<FileRead(const std::string& path)>;

/// An entry the leg lists but never enters: a link, a mount point or anything that is not a file or a
/// directory. `why` is the coverage reason a matching one ends the source with.
struct SkippedEntry {
    std::string name;
    Reason why;
};
/// A directory answers in the reader's words too (ReadStatus), from the call that types it before it is listed;
/// `over_bound`, `out_of_time` and `changed` are never a listing's answer.
struct ListResult {
    ReadStatus status = ReadStatus::unreadable;
    std::vector<std::string> names;     ///< regular files, one level (no link, no directory)
    std::vector<std::string> dirs;      ///< subdirectories, one level (no link)
    std::vector<SkippedEntry> skipped;  ///< the other entries: never entered, never silent
    bool truncated = false;             ///< more than max_entries existed
    yuzu::agent::BoundedStatus answer = yuzu::agent::BoundedStatus::Completed; ///< meaningful for `unanswered`
};
using ListDirFn = std::function<ListResult(const std::string& dir, std::size_t max_entries)>;

using ReadRegFn = std::function<yuzu::agent::win::RegRead(const yuzu::agent::win::RegRequest&)>;

/// Reads ONE certificate file into the caller-owned `out` (at most kMaxObjectBytes, judged by the reader's
/// budget before the bytes are held; on any status but ok `out` holds nothing). The path has been judged by
/// path_refused already. `out` is a SecretBytes: it wipes its block when it is destroyed, and a certificate file can hold a private key block.
using ReadCertFileFn = std::function<ReadStatus(const std::string& path, yuzu::shared::SecretBytes& out)>;
/// Finds the certificate with SHA-1 thumbprint `sha1` in the machine system store `store`: one bounded
/// agent-core call that answers the SHA-256 identity only. Bound on Windows only.
using FindCertFn = std::function<yuzu::agent::win::CertStoreFind(const std::string& store,
                                                                 const std::array<std::uint8_t, 20>& sha1)>;

struct Boundaries {
    ReadFileFn read_file;
    ListDirFn list_dir;
    ReadRegFn read_reg;
    ReadCertFileFn read_cert_file; ///< unbound in a unit test that never resolves a reference
    FindCertFn find_cert;          ///< unbound off Windows
    std::function<bool()> out_of_time;
    /// Windows directories the shell resolved (empty elsewhere): `%windir%`, `%ProgramData%`,
    /// `%ProgramFiles%` in a source's path.
    std::string windir, program_data, program_files;
};

struct SourceEnd {
    ::yuzu::shared::cert::CoverageTally tally; ///< every status the source met, in first-met order
    bool interrupted = false;
    std::size_t rows = 0; ///< rows the sink ACCEPTED (a row it refused is not counted)
    /// The most file text bytes held at once by the sizes the leg saw: a floor, since the reader's chunk copies
    /// and a libxml2 document are not counted.
    std::size_t peak_buffer_bytes = 0;
    /// ParseEnd::unanswered: the cause of the boundary call that did not answer, empty when every call did.
    std::string_view unanswered{};

    [[nodiscard]] CoverageState state() const noexcept { return tally.state(); }
    /// The first reason the source met, empty when it met none.
    [[nodiscard]] Reason reason() const noexcept { return tally.first_reason(); }
};

/// A source that ended in one state for one reason.
[[nodiscard]] inline SourceEnd ended_in(CoverageState state, Reason why) {
    SourceEnd e;
    e.tally.add(state, why);
    return e;
}

using CollectFn = std::function<SourceEnd(const Boundaries&, const RowSink&)>;

/// How a file's bytes become text. `text`: a UTF-8 byte-order mark is stripped, and a file that starts with a
/// UTF-16 mark or holds a NUL byte is not parsed (a line walker cannot read it: `unsupported_encoding`).
/// `xml`: the bytes go to libxml2 as they are, which decodes its own encodings.
enum class Decode { text, xml };

/// What a file source's rows name as their locator. `file`: the file's path. `ordinal`: the directory the
/// file was listed in and its 1-based position among that directory's byte-ordered matches (`<dir>/#3`), for
/// the per-profile sources (NetworkManager, OpenVPN) whose file names are usually a Wi-Fi name, a VPN name or
/// a person. The parser still resolves a relative path against the real directory.
enum class Locator { file, ordinal };

struct SourceSpec {
    std::string_view id;
    Family family = Family::tls;
    std::string_view implementation;
    std::string_view source_kind; ///< file, registry or unsupported
    CollectFn collect;
};

// ---------------------------------------------------------------------------
// Pure helpers
// ---------------------------------------------------------------------------

/// `/etc`, `/var` and `/tmp` are links to `/private/...` on macOS and the reader follows no link, so
/// a path a config names is read at its real spelling. The first component folds ASCII case (a case-insensitive volume
/// resolves `/Etc` to the same link) and is written in its real, lower-case spelling. Any other path is unchanged.
[[nodiscard]] inline std::string macos_private_alias(std::string_view path) {
    for (const std::string_view root : {"/etc", "/var", "/tmp"}) {
        if (path.size() < root.size() || (path.size() > root.size() && path[root.size()] != '/'))
            continue;
        if (lower_ascii(path.substr(0, root.size())) == root)
            return "/private" + std::string(root) + std::string(path.substr(root.size()));
    }
    return std::string(path);
}

/// True when any component of the path is `..`: such a path is never handed to a reader.
[[nodiscard]] inline bool has_dotdot_component(std::string_view path) {
    std::size_t i = 0;
    while (i <= path.size()) {
        const auto j = path.find_first_of("/\\", i);
        const auto part = path.substr(i, j == std::string_view::npos ? std::string_view::npos : j - i);
        if (part == "..")
            return true;
        if (j == std::string_view::npos)
            break;
        i = j + 1;
    }
    return false;
}

/// True when any component of the path names a secret store the report never opens: `ipsec.secrets`, any
/// `*.key` file or key-file extension (`*.p12`, `*.pfx`, `*.pkcs12`, `*.p8`, `*.jks`, `*.keystore`: a keystore holds
/// private keys whatever certificate is also in it), a `private` directory under `swanctl`, `ssl`, `tls` or `ipsec.d` (so `/etc/swanctl/private`,
/// `/etc/ssl/private`, `/etc/pki/tls/private`, `/etc/ipsec.d/private` and their `/private/etc` and Homebrew
/// forms all match), the swanctl key directories (`rsa`, `ecdsa`, `bliss`, `pkcs8`, `pkcs12`), and a leaf
/// named `ssh_host_*_key` or `privkey*.pem`. Every component is judged, not only the leaf; `fold_case`
/// compares ASCII case-insensitively (macOS and Windows volumes); `windows` first drops each component's trailing
/// dots and spaces, which Windows ignores (`private.`, `x.key `).
///
/// This is a list of SPELLINGS, not a proof that no key is named: 8.3 short names, Unicode look-alikes and
/// any key store kept under another name are not caught. The control is each parser's allow-list, which
/// copies only named settings and follows no key directive, and the reader's refusals; this list only stops
/// the report from asking for the stores whose names give them away.
[[nodiscard]] inline bool names_secret(std::string_view path, bool fold_case, bool windows = false) {
    static constexpr std::array<std::string_view, 7> kKeyFileExtensions = {".key", ".p12", ".pfx", ".pkcs12", ".p8", ".jks", ".keystore"};
    std::string prev;
    std::size_t i = 0;
    while (i <= path.size()) {
        const auto j = path.find_first_of("/\\", i);
        const bool leaf = j == std::string_view::npos;
        auto raw = path.substr(i, leaf ? std::string_view::npos : j - i);
        if (windows)
            raw = raw.substr(0, raw.find_last_not_of(". ") + 1); // npos + 1 == 0: a component of only those is empty
        const auto part = fold_case ? lower_ascii(raw) : std::string(raw);
        const bool key_dir = prev == "swanctl" && (part == "rsa" || part == "ecdsa" || part == "bliss" || part == "pkcs8" || part == "pkcs12");
        const bool private_dir = part == "private" && (prev == "swanctl" || prev == "ssl" || prev == "tls" || prev == "ipsec.d");
        const bool key_leaf = leaf && ((part.starts_with("ssh_host_") && part.ends_with("_key")) ||
                                       (part.starts_with("privkey") && part.ends_with(".pem")));
        const bool key_file = std::ranges::any_of(kKeyFileExtensions, [&](std::string_view ext) { return part.ends_with(ext); });
        if (part == "ipsec.secrets" || key_file || private_dir || key_dir || key_leaf)
            return true;
        if (!part.empty() && part != ".")
            prev = part;
        if (j == std::string_view::npos)
            break;
        i = j + 1;
    }
    return false;
}

/// True when a Windows path names an alternate data stream: a `:` anywhere past the drive prefix (`X:`).
[[nodiscard]] inline bool names_stream(std::string_view path) {
    const bool drive = path.size() >= 2 && path[1] == ':' && std::isalpha(static_cast<unsigned char>(path[0])) != 0;
    return path.find(':', drive ? 2 : 0) != std::string_view::npos;
}

/// fnmatch for one path component: `*`, `?` and `[set]` (with `!` or `^` negation and ranges). A `[` with no
/// closing `]` is a literal character, as in glob(3). A name starting with `.` matches only a pattern that
/// starts with `.`.
[[nodiscard]] inline bool glob_match(std::string_view pattern, std::string_view name) {
    if (!name.empty() && name[0] == '.' && (pattern.empty() || pattern[0] != '.'))
        return false;
    std::size_t p = 0, n = 0, star = std::string_view::npos, mark = 0;
    const auto backtrack = [&] {
        if (star == std::string_view::npos)
            return false;
        p = star + 1;
        n = ++mark;
        return true;
    };
    while (n < name.size()) {
        if (p < pattern.size() && pattern[p] == '*') {
            star = p++;
            mark = n;
        } else if (p < pattern.size() && pattern[p] == '[' && pattern.find(']', p + 2) != std::string_view::npos) {
            const auto close = pattern.find(']', p + 2);
            auto set = pattern.substr(p + 1, close - p - 1);
            const bool neg = !set.empty() && (set[0] == '!' || set[0] == '^');
            if (neg)
                set.remove_prefix(1);
            bool hit = false;
            for (std::size_t k = 0; k < set.size(); ++k) {
                if (k + 2 < set.size() && set[k + 1] == '-') {
                    hit |= name[n] >= set[k] && name[n] <= set[k + 2];
                    k += 2;
                } else {
                    hit |= set[k] == name[n];
                }
            }
            if (hit != neg) {
                p = close + 1;
                ++n;
            } else if (!backtrack()) {
                return false;
            }
        } else if (p < pattern.size() && (pattern[p] == '?' || pattern[p] == name[n])) {
            ++p;
            ++n;
        } else if (!backtrack()) {
            return false;
        }
    }
    while (p < pattern.size() && pattern[p] == '*')
        ++p;
    return p == pattern.size();
}

/// True when a Windows path is spelled in a form the reader turns away without opening anything and that is no file of a
/// local drive: a UNC or device path (two separators first, `\\server\share`, `\\?\C:`), a rooted path with no drive
/// (`\Windows\x`, `/x`) and a drive-relative path (`C:x`, `C:`). A path with no leading separator and no drive is relative to
/// the directory the config sits in and is judged where it is joined.
[[nodiscard]] inline bool names_windows_unrooted(std::string_view path) {
    if (path.empty())
        return false;
    if (path[0] == '/' || path[0] == '\\')
        return true;
    const bool drive = path.size() >= 2 && path[1] == ':' && std::isalpha(static_cast<unsigned char>(path[0])) != 0;
    return drive && (path.size() == 2 || (path[2] != '/' && path[2] != '\\'));
}

/// True when a path a config names is never handed to a reader: a `..` component, a secret-store spelling
/// (names_secret) or, on Windows, a data stream (names_stream) or a UNC, rooted or drive-relative spelling
/// (names_windows_unrooted). The one refusal rule an include and a certificate reference share.
[[nodiscard]] inline bool path_refused(std::string_view path, bool macos, bool windows) {
    return has_dotdot_component(path) || names_secret(path, macos || windows, windows) ||
           (windows && (names_stream(path) || names_windows_unrooted(path)));
}

namespace detail {

[[nodiscard]] inline bool has_wild(std::string_view s) { return s.find_first_of("*?[") != std::string_view::npos; }

} // namespace detail

// ---------------------------------------------------------------------------
// The file and directory reads: pure decisions over an injected reader
// ---------------------------------------------------------------------------

/// One call of the bounded content reader, as the shell made it: the chunk it answered (an `unanswered`
/// chunk when the call did not complete) and how the call itself ended.
struct ReaderCall {
    yuzu::shared::fs_read::Chunk chunk;
    yuzu::agent::BoundedStatus call = yuzu::agent::BoundedStatus::Rejected;
};
/// The reader the shells bind (read_chunk_call): path, refused mounts, offset, bytes asked.
using ReaderFn = std::function<ReaderCall(const std::string& path, const std::vector<std::string>& refused_mounts,
                                          std::uint64_t offset, std::size_t max_bytes)>;
using Clock = std::function<std::chrono::steady_clock::time_point()>;

/// The network mounts the reader and the walker must refuse; nullopt when the host's mount table could not
/// be read in full. An unreadable table is NOT an empty host: nothing is read or listed without one.
using RefusedMounts = std::optional<std::vector<std::string>>;

/// One regular file, read whole through `reader` up to `max_bytes` (kMaxConfigBytes for a config file), every chunk against `deadline`;
/// the assembled bytes of a read that did not complete are dropped, their block wiped, never returned. Answers
/// mount_table_unreadable, with no call, when the mount table could not be read.
[[nodiscard]] inline FileRead read_config_file(const std::string& path, const RefusedMounts& refused_mounts,
                                               std::chrono::steady_clock::time_point deadline, const ReaderFn& reader,
                                               const Clock& now, std::size_t max_bytes = kMaxConfigBytes) {
    namespace fr = yuzu::shared::fs_read;
    FileRead out;
    if (!refused_mounts) { // no mount table, no call: the reader would judge the path against an empty host
        out.status = ReadStatus::mount_table_unreadable;
        return out;
    }
    yuzu::agent::BoundedStatus last_call = yuzu::agent::BoundedStatus::Completed;
    const fr::ReadChunkFn chunk = [&](std::uint64_t offset, std::size_t max_bytes) {
        auto c = reader(path, *refused_mounts, offset, max_bytes);
        last_call = c.call;
        return std::move(c.chunk);
    };
    fr::ReadBudget budget;
    budget.max_bytes = max_bytes + 1; // one byte more than allowed: its arrival is the proof of over-size
    budget.deadline = deadline;
    auto r = fr::read_bounded(chunk, 0, budget, now);
    switch (r.stop) {
    case fr::ReadStop::complete:
        if (r.bytes.size() > max_bytes) {
            out.status = ReadStatus::over_bound;
        } else {
            out.status = ReadStatus::ok;
            out.text = std::move(r.bytes);
        }
        break;
    case fr::ReadStop::budget_bytes:
        out.status = ReadStatus::over_bound;
        break;
    case fr::ReadStop::failed:
        out.status = r.status == fr::ReadStatus::not_found       ? ReadStatus::absent
                     : r.status == fr::ReadStatus::mount_refused ? ReadStatus::refused_mount
                     : r.status == fr::ReadStatus::link          ? ReadStatus::link
                     : r.status == fr::ReadStatus::invalid       ? ReadStatus::invalid
                     : r.status == fr::ReadStatus::permission_denied ? ReadStatus::permission_denied
                     : r.status == fr::ReadStatus::changed       ? ReadStatus::changed
                     : r.status == fr::ReadStatus::unanswered && last_call != yuzu::agent::BoundedStatus::Completed
                         ? ReadStatus::unanswered
                         : ReadStatus::unreadable;
        if (out.status == ReadStatus::unanswered)
            out.answer = last_call;
        break;
    case fr::ReadStop::budget_time:
    case fr::ReadStop::stopped: // no stop hook is passed: only the slice clock can end a read here
        out.status = ReadStatus::out_of_time;
        break;
    }
    return out;
}

/// ONE certificate file a binding names, read through `reader` into the caller-owned `out`, a wiping buffer:
/// at most kMaxObjectBytes, so a file one byte past it answers over_bound. The shells bind the OS reader and the
/// clock in make_cert_file_reader (protocols_reader.cpp); the bound is chosen here, where a test reaches it.
[[nodiscard]] inline ReadStatus read_cert_object(const std::string& path, const RefusedMounts& refused_mounts,
                                                 std::chrono::steady_clock::time_point deadline, const ReaderFn& reader,
                                                 const Clock& now, yuzu::shared::SecretBytes& out) {
    auto r = read_config_file(path, refused_mounts, deadline, reader, now, kMaxObjectBytes);
    out = std::move(r.text);
    return r.status;
}

/// One directory level. The directory is typed first by ONE bounded reader call on its path (one byte
/// asked), so the reader's own judgement of the spelling and of the mount decides before anything is opened
/// (this code compares no path with a mount itself):
/// not_found is `absent`; a refused mount, a link, a refused spelling and an unanswered call each answer
/// as themselves; a regular file there is `absent` (its byte is discarded); not_regular (POSIX) or refused
/// (Windows) means the directory exists and it is listed. Files and directories are returned; every other
/// entry (a link, a mount point, a special file) is named in `skipped` with its reason. A listing that
/// fails after the typing passed is `unreadable`, never `absent`. With no mount table nothing is called.
[[nodiscard]] inline ListResult list_config_dir(const yuzu::shared::fs_walk::FsOps& ops, const std::string& dir,
                                                std::size_t max_entries, const RefusedMounts& refused_mounts,
                                                const ReaderFn& reader) {
    namespace fr = yuzu::shared::fs_read;
    using yuzu::shared::fs_walk::DirEntry;
    ListResult out;
    if (!refused_mounts) {
        out.status = ReadStatus::mount_table_unreadable;
        return out;
    }
    auto typed = reader(dir, *refused_mounts, 0, 1);
    if (typed.call != yuzu::agent::BoundedStatus::Completed) {
        out.status = ReadStatus::unanswered;
        out.answer = typed.call;
        return out;
    }
    switch (typed.chunk.status) {
    case fr::ReadStatus::not_found:
    case fr::ReadStatus::ok:
        out.status = ReadStatus::absent;
        return out;
    case fr::ReadStatus::mount_refused:
        out.status = ReadStatus::refused_mount;
        return out;
    case fr::ReadStatus::link:
        out.status = ReadStatus::link;
        return out;
    case fr::ReadStatus::invalid:
        out.status = ReadStatus::invalid;
        return out;
    case fr::ReadStatus::not_regular:
    case fr::ReadStatus::refused:
        break;
    case fr::ReadStatus::permission_denied:
        out.status = ReadStatus::permission_denied;
        return out;
    case fr::ReadStatus::placeholder:
    case fr::ReadStatus::io:
    case fr::ReadStatus::busy: // a transient lack reads as its io answer here
    case fr::ReadStatus::partial: // never a chunk's answer (read_bounded refuses it as invalid)
    case fr::ReadStatus::unanswered:
    case fr::ReadStatus::changed:
        out.status = ReadStatus::unreadable;
        return out;
    }
    auto r = ops.list(dir, max_entries);
    if (r.error) {
        out.status = ReadStatus::unreadable;
        return out;
    }
    out.status = ReadStatus::ok;
    out.truncated = r.truncated;
    for (auto& e : r.entries) {
        switch (e.type) {
        case DirEntry::Type::file:
            out.names.push_back(std::move(e.name));
            break;
        case DirEntry::Type::dir:
            out.dirs.push_back(std::move(e.name));
            break;
        case DirEntry::Type::link:
            out.skipped.push_back({std::move(e.name), reason::link_not_followed});
            break;
        case DirEntry::Type::network_mount:
            out.skipped.push_back({std::move(e.name), reason::refused_mount});
            break;
        case DirEntry::Type::other:
            out.skipped.push_back({std::move(e.name), reason::not_regular});
            break;
        }
    }
    return out;
}

// ---------------------------------------------------------------------------
// One source being collected
// ---------------------------------------------------------------------------

class Src {
public:
    Src(const Boundaries& b, const RowSink& sink, const SourceSpec& spec, bool macos, bool windows)
        : b_(b), spec_(spec), macos_(macos), windows_(windows),
          counting_([this, &sink](const Row& r) {
              if (rows_ >= kMaxSourceRows) { // the row past the cap is never offered: the source ends here, partial
                  capped_ = true;
                  end_.partial(reason::source_row_cap);
                  return false;
              }
              if (!sink(r))
                  return false;
              ++rows_; // counted once the sink has accepted it
              return true;
          }),
          out_(counting_, end_) {}
    Src(const Src&) = delete;
    Src& operator=(const Src&) = delete;

    /// Apache's state, one for the source across its main files, so virtual hosts are numbered once. Each main file
    /// is its own server configuration, so whether it needs the default row is judged per file; the source writes
    /// ONE, at `apache_default_at`, the first main file that needs it (empty: none does).
    ApacheState apache;
    std::string apache_default_at;
    std::size_t nginx_servers = 0; ///< server blocks opened by the source's main files so far

    Emitter& out() { return out_; }
    ParseEnd& end() { return end_; }
    [[nodiscard]] bool windows() const { return windows_; }

    /// The identity every row of this source carries: the source's own id, implementation and family, so no
    /// source can emit a row outside its own identity.
    [[nodiscard]] FileCtx ctx(std::string path) const {
        return FileCtx{spec_.id, spec_.implementation, spec_.family, std::move(path)};
    }

    /// A path a config names is host data. It is refused, with no boundary call, when it has a `..`
    /// component, names a secret store (names_secret) or, on Windows, a data stream (names_stream); the
    /// source then ends partial with include_path_refused.
    [[nodiscard]] bool refuses(std::string_view path) {
        if (!path_refused(path, macos_, windows_))
            return false;
        end_.note(CoverageState::partial, reason::include_path_refused);
        return true;
    }

    /// Asked before every boundary call: false once the clock ran out or a sink refused a row.
    [[nodiscard]] bool alive() {
        if (end_.interrupted)
            return false;
        if (b_.out_of_time && b_.out_of_time()) {
            end_.interrupted = true;
            return false;
        }
        return true;
    }

    /// `%windir%`, `%ProgramData%` and `%ProgramFiles%` at the start of a path; false when the shell
    /// did not resolve it (the source is then not attempted).
    [[nodiscard]] bool resolve(std::string& path) {
        const std::array<std::pair<std::string_view, const std::string*>, 3> dirs = {{
            {"%windir%", &b_.windir}, {"%ProgramData%", &b_.program_data}, {"%ProgramFiles%", &b_.program_files}}};
        for (const auto& [token, dir] : dirs) {
            if (!path.starts_with(token))
                continue;
            if (dir->empty())
                return false;
            path = *dir + path.substr(token.size());
        }
        return true;
    }

    /// One file, held for the duration of `use(path, text)`: the dot-dot, file-count and clock checks
    /// run first and make no call when they refuse; the text is wiped when `use` returns or throws; with
    /// Decode::text its UTF-8 byte-order mark is stripped and UTF-16 or binary text is not given to `use`
    /// (partial, unsupported_encoding, so no parser adds a default row for it). Returns false
    /// when the collection must stop. An absent file is not an error (callers name their candidates). A
    /// read the bounded call did not answer ends the source with the call's own cause in SourceEnd::unanswered, and
    /// no further file call. `named`: a path a config file names (an include), or one a listing returned, spends
    /// the file bound whether or not it is there, and a file that is not there ends the source partial
    /// (named_file_absent); a plan candidate that was never listed does neither (the candidate list is its own
    /// bound, and its absence is the host not having the product).
    /// What a failed read or listing leaves in the source's coverage, for both: the closed reason of its status
    /// (a refusal, a read that failed, a path the reader refuses), and, for an unanswered call, the cause with the
    /// source's files ended (a dead mount or a held slot answers the next file the same way). True when `s` was such a
    /// failure and is noted; false for ok, absent, over_bound and out_of_time, which each caller decides.
    [[nodiscard]] bool note_unread(ReadStatus s, yuzu::agent::BoundedStatus answer) {
        switch (s) {
        case ReadStatus::ok:
        case ReadStatus::absent:
        case ReadStatus::over_bound:
        case ReadStatus::out_of_time:
            return false;
        case ReadStatus::unreadable:
            end_.note(CoverageState::inaccessible, reason::unreadable);
            return true;
        case ReadStatus::permission_denied:
            end_.note(CoverageState::inaccessible, reason::permission_denied);
            return true;
        case ReadStatus::changed:
            end_.note(CoverageState::inaccessible, reason::changed);
            return true;
        case ReadStatus::refused_mount:
            end_.note(CoverageState::inaccessible, reason::refused_mount);
            return true;
        case ReadStatus::mount_table_unreadable:
            end_.note(CoverageState::inaccessible, reason::mount_table_unreadable);
            return true;
        case ReadStatus::link: // a policy refusal: no link is followed (ADR-3008), and it is never silent
            end_.note(CoverageState::inaccessible, reason::link_not_followed);
            return true;
        case ReadStatus::invalid: // a spelling the reader refuses is a refused path, never an absent file
            end_.note(CoverageState::partial, reason::include_path_refused);
            return true;
        case ReadStatus::unanswered:
            files_dead_ = true;
            end_.unanswered = yuzu::agent::bounded_cause(answer);
            return true;
        }
        return false;
    }

    template <class F>
    bool with_file(std::string path, F&& use, bool named = false, Decode decode = Decode::text, bool absent_ok = false) {
        if (files_dead_ || !alive())
            return false;
        if (refuses(path))
            return true;
        if (files_read_ >= kMaxSourceFiles) {
            end_.partial(reason::include_files);
            return true;
        }
        if (oversize_ >= kMaxOversizeReads) { // each over-size file costs a read of kMaxConfigBytes: no more are read
            end_.partial(reason::config_over_parse_bound);
            return false;
        }
        if (macos_)
            path = macos_private_alias(path);
        if (named)
            ++files_read_;
        auto fr = b_.read_file(path);
        if (!named && fr.status != ReadStatus::absent)
            ++files_read_;
        if (note_unread(fr.status, fr.answer))
            return !files_dead_; // an unanswered read ends the source's files, and the parse with them
        switch (fr.status) {
        case ReadStatus::absent:
            // A file a config names, or a listing has just returned, that is not there is never silent: the
            // source is not complete. A plan candidate that was never listed may be absent (the host does not
            // have that product).
            if (named && !absent_ok)
                end_.partial(reason::named_file_absent);
            return true;
        case ReadStatus::over_bound:
            ++oversize_;
            end_.note(CoverageState::partial, reason::config_over_parse_bound);
            return true;
        case ReadStatus::out_of_time: // the slice ended mid-file: no coverage change, the source resumes later
            end_.interrupted = true;
            return false;
        default: // ok (the failures were noted above)
            break;
        }
        present_ = true;
        std::string_view text = fr.text.view(); // the buffer wipes itself when `fr` goes out of scope
        if (decode == Decode::text) {
            if (text.starts_with("\xEF\xBB\xBF")) // a UTF-8 byte-order mark is not part of the first line
                text.remove_prefix(3);
            const bool utf16_mark = text.starts_with("\xFF\xFE") || text.starts_with("\xFE\xFF");
            if (utf16_mark || text.find('\0') != std::string_view::npos) { // UTF-16 or binary: no line walker reads it
                end_.partial(reason::unsupported_encoding);
                return true;
            }
        }
        live_ += text.size();
        peak_ = (std::max)(peak_, live_); // parenthesised: a Windows header may define the max macro
        const bool more = use(std::as_const(path), text);
        live_ -= text.size();
        return more && !end_.interrupted;
    }

    /// The names under `dir` that match `leaf`, sorted by bytes; nullopt when the call was not made or
    /// failed (the reason is noted). A truncated listing is a coverage reason, and so is a matching entry
    /// the leg does not enter (a link, a mount point, anything that is not a file or a directory).
    [[nodiscard]] std::optional<std::vector<std::string>> list(const std::string& dir, std::string_view leaf,
                                                               bool want_dirs = false) {
        if (files_dead_ || !alive())
            return std::nullopt;
        if (leaf.size() > kMaxGlobLeafBytes) { // a pattern is host text: its match costs pattern x name, so it is capped
            end_.partial(reason::include_unsupported);
            return std::nullopt;
        }
        if (refuses(dir))
            return std::nullopt;
        const auto r = b_.list_dir(macos_ ? macos_private_alias(dir) : dir, kMaxListEntries);
        if (note_unread(r.status, r.answer))
            return std::nullopt;
        if (r.status != ReadStatus::ok) // absent: the directory is not there
            return std::nullopt;
        return entries(r, {leaf}, want_dirs);
    }

    /// The names of `r` that match one of `leaves`, sorted by bytes, with the coverage reasons of a cut listing and
    /// of a matching entry the leg does not enter.
    [[nodiscard]] std::vector<std::string> entries(const ListResult& r, std::initializer_list<std::string_view> leaves,
                                                   bool want_dirs) {
        if (r.truncated)
            end_.partial(reason::include_entries);
        // macOS and Windows volumes are case-insensitive by default, so a pattern and an entry name are compared
        // with ASCII case folded there (the same predicate names_secret uses); the names returned keep their case.
        const bool fold = macos_ || windows_;
        const auto matches = [&](const std::string& name) {
            return std::ranges::any_of(leaves, [&](std::string_view leaf) {
                return glob_match(fold ? lower_ascii(leaf) : std::string(leaf), fold ? lower_ascii(name) : name);
            });
        };
        for (const auto& k : r.skipped) // a matching entry that is not entered is a coverage reason, never silence
            if (matches(k.name))
                end_.partial(k.why);
        std::vector<std::string> names;
        for (const auto& n : want_dirs ? r.dirs : r.names)
            if (matches(n))
                names.push_back(n);
        std::sort(names.begin(), names.end());
        return names;
    }

    /// The `*.cnf` and `*.conf` files of `dir` when it lists as a directory, as OpenSSL reads an include of one
    /// (config(5); sub-directories are not entered); nullopt for anything else, which is then read as a file. A
    /// refused path, a dead source and a listing that did not answer are left to that read.
    [[nodiscard]] std::optional<std::vector<std::string>> directory_files(const std::string& dir) {
        if (files_dead_ || !alive() || path_refused(dir, macos_, windows_))
            return std::nullopt;
        const auto r = b_.list_dir(macos_ ? macos_private_alias(dir) : dir, kMaxListEntries);
        if (r.status == ReadStatus::unanswered)
            (void)note_unread(r.status, r.answer);
        if (r.status != ReadStatus::ok)
            return std::nullopt;
        return entries(r, {"*.cnf", "*.conf"}, false);
    }

    /// A path with `*` in any component (`/usr/lib/jvm/*/conf/x`, `...\Interfaces\*\*.xml`) -> the
    /// candidate paths, one directory listing per wildcard component, in byte order; a path with no
    /// wildcard is itself. Never more than kMaxSourceFiles candidates.
    [[nodiscard]] std::vector<std::string> expand(std::string pattern) {
        std::vector<std::string> paths{std::string{}};
        const char sep = windows_ ? '\\' : '/';
        std::size_t i = 0;
        bool first = true;
        while (i <= pattern.size() && !paths.empty()) {
            const auto j = pattern.find_first_of("/\\", i);
            const auto part = pattern.substr(i, j == std::string::npos ? std::string::npos : j - i);
            std::vector<std::string> next;
            for (const auto& base : paths) {
                if (!detail::has_wild(part)) {
                    next.push_back(first ? part : base + sep + part);
                } else if (const auto names = list(base.empty() ? std::string(1, sep) : base, part, j != std::string::npos)) {
                    for (const auto& n : *names)
                        next.push_back(base + sep + n);
                }
                if (next.size() > kMaxSourceFiles) {
                    end_.partial(reason::include_files);
                    next.resize(kMaxSourceFiles);
                    break;
                }
            }
            paths = std::move(next);
            first = false;
            if (j == std::string::npos)
                break;
            i = j + 1;
        }
        return paths;
    }

    /// The include seam a parser is handed: resolves the pattern against `ctx`, lists a glob leaf,
    /// reads each match in byte order of its name and calls the parser on it while its buffer is held.
    /// With `absent_ok` a target the config names that is not there is not a gap; it still spends the file bound.
    /// With `directories` a target that is a directory is read as its configuration files (directory_files).
    [[nodiscard]] IncludeFn include_fn(yuzu::shared::sshd_lex::IncludeContext ctx, bool absent_ok = false,
                                       bool directories = false) {
        return [this, ctx = std::move(ctx), absent_ok, directories](std::string_view pattern, const IncludeParse& one) -> bool {
            if (depth_ >= kMaxIncludeDepth) {
                end_.partial(reason::include_depth);
                return true;
            }
            const auto spec = yuzu::shared::sshd_lex::expand_include_pattern(pattern, ctx);
            using K = yuzu::shared::sshd_lex::IncludeSpec::Kind;
            if (spec.kind == K::unsupported) {
                end_.partial(reason::include_unsupported);
                return true;
            }
            std::vector<std::string> paths;
            std::string dir = spec.dir;
            std::optional<std::vector<std::string>> names;
            bool listing = spec.kind != K::single;
            // no include lists anything once the file bound is spent
            if ((listing || directories) && files_read_ >= kMaxSourceFiles) {
                end_.partial(reason::include_files);
                return true;
            }
            if (!listing && directories) {
                names = directory_files(spec.path);
                listing = names.has_value();
                dir = spec.path;
            }
            if (!listing) {
                paths.push_back(spec.path);
            } else {
                // A listing spends one unit of the file bound, whether or not the directory is there: a config of
                // many includes of absent directories ends at the bound, not at the clock.
                ++files_read_;
                if (spec.kind != K::single)
                    names = list(spec.dir, spec.leaf);
                if (names)
                    for (const auto& n : *names)
                        paths.push_back(dir + (dir.ends_with('/') ? "" : "/") + n);
            }
            for (auto& p : paths) {
                ++depth_;
                // a file a listing returned is never excused: only one the config itself names may be absent
                const bool more = with_file(
                    std::move(p), [&](const std::string& path, std::string_view text) { return one(text, path); }, true, Decode::text,
                    absent_ok && !listing);
                --depth_;
                if (!more)
                    return false;
            }
            return true;
        };
    }

    /// One registry call: nullopt when it was not made or did not answer (the call's own cause, bounded_cause, is
    /// SourceEnd::unanswered). A missing key (ERROR_FILE_NOT_FOUND 2, ERROR_PATH_NOT_FOUND 3) is an empty answer; any
    /// other error on the key is `unreadable`; a child cap is a reason. What a child or a value reports of
    /// itself is for the parser (detail::child_state, reg_probe): only error 2 there means absent.
    [[nodiscard]] std::optional<yuzu::agent::win::RegRead> reg(const yuzu::agent::win::RegRequest& req) {
        if (reg_dead_ || !b_.read_reg || !alive())
            return std::nullopt;
        auto r = b_.read_reg(req);
        if (r.status != yuzu::agent::BoundedStatus::Completed) {
            reg_dead_ = true; // an unanswered call: every later one would be refused the same way
            end_.unanswered = yuzu::agent::bounded_cause(r.status);
            return std::nullopt;
        }
        if (r.win_error == detail::kErrorFileNotFound || r.win_error == detail::kErrorPathNotFound)
            return yuzu::agent::win::RegRead{yuzu::agent::BoundedStatus::Completed, 0, false, {}};
        if (r.win_error != 0) {
            end_.note(CoverageState::inaccessible, detail::refusal_reason(r.win_error));
            return std::nullopt;
        }
        if (r.truncated)
            end_.partial(req.each_child ? reason::registry_child_cap : reason::value_over_bound);
        return r;
    }

    /// Closes the source: no candidate present and nothing else wrong is a complete source whose
    /// reason is `absent`.
    [[nodiscard]] SourceEnd finish(bool file_source) {
        // The row cap stops the parse through the sink's refusal, but it is a final end, not an interruption.
        const bool interrupted = end_.interrupted && !capped_;
        if (file_source && !present_ && end_.state() == CoverageState::complete && !interrupted && end_.unanswered.empty())
            end_.tally.add(CoverageState::complete, reason::absent);
        return SourceEnd{end_.tally, interrupted, rows_, peak_, end_.unanswered};
    }

private:
    const Boundaries& b_;
    const SourceSpec& spec_;
    bool macos_, windows_;
    ParseEnd end_;
    std::size_t rows_ = 0, files_read_ = 0, live_ = 0, peak_ = 0, depth_ = 0;
    std::size_t oversize_ = 0;
    bool present_ = false, reg_dead_ = false, files_dead_ = false, capped_ = false;
    RowSink counting_;
    Emitter out_;
};

// ---------------------------------------------------------------------------
// The sources
// ---------------------------------------------------------------------------

namespace detail {

using FileParse = std::function<bool(Src&, const std::string& path, std::string_view text)>;

[[nodiscard]] inline SourceSpec spec_of(std::string_view id, Family f, std::string_view impl, std::string_view kind) {
    SourceSpec s;
    s.id = id;
    s.family = f;
    s.implementation = impl;
    s.source_kind = kind;
    return s;
}

/// A file source: each pattern is expanded (wildcards allowed in any component), each candidate read
/// and handed to `parse` with its buffer held. `macos` selects the alias table, `windows` the path
/// spelling.
[[nodiscard]] inline SourceSpec file_source(std::string_view id, Family f, std::string_view impl,
                                            std::vector<std::string> patterns, FileParse parse, bool macos = false,
                                            bool windows = false, Decode decode = Decode::text,
                                            Locator locator = Locator::file) {
    auto s = spec_of(id, f, impl, "file");
    s.collect = [spec = s, patterns = std::move(patterns), parse = std::move(parse), macos, windows, decode, locator](
                    const Boundaries& b, const RowSink& sink) mutable {
        Src src(b, sink, spec, macos, windows);
        for (auto pattern : patterns) {
            if (!src.resolve(pattern)) {
                src.end().note(CoverageState::not_attempted, reason::path_unresolved);
                continue;
            }
            // A wildcard in the LEAF means each candidate came from a listing a moment ago: it is a named file.
            const bool listed = has_wild(std::string_view(pattern).substr(pattern.find_last_of("/\\") + 1));
            std::map<std::string, std::size_t> position; // per directory: how many of its matches came before
            for (auto& path : src.expand(std::move(pattern))) {
                const auto ordinal = ++position[dirname_of(path)];
                const char sep = windows ? '\\' : '/';
                if (!src.with_file(std::move(path),
                                   [&, ordinal](const std::string& p, std::string_view t) {
                                       return parse(src, locator == Locator::ordinal ? dirname_of(p) + sep + '#' + std::to_string(ordinal) : p, t);
                                   },
                                   listed, decode))
                    return src.finish(true);
            }
        }
        if (!src.apache_default_at.empty()) // false: the sink stopped, as below
            (void)emit_apache_default(src.ctx(src.apache_default_at), src.out());
        return src.finish(true);
    };
    return s;
}

[[nodiscard]] inline SourceSpec unsupported_source(std::string_view id, Family f, std::string_view impl,
                                                   Reason why) {
    auto s = spec_of(id, f, impl, "unsupported");
    s.collect = [why](const Boundaries&, const RowSink&) {
        return ended_in(CoverageState::unsupported, why);
    };
    return s;
}

// --- per-format file parsers ---------------------------------------------------------------

inline FileParse openssl_parse(std::string include_base) {
    return [include_base](Src& s, const std::string& path, std::string_view text) {
        const auto f = s.ctx(path);
        OpensslState st;
        const auto inc = s.include_fn({include_base, false}, /*absent_ok=*/true, /*directories=*/true);
        return parse_openssl_cnf(text, f, st, s.out(), inc) && finish_openssl_cnf(f, st, s.out());
    };
}

inline FileParse nginx_parse(std::string conf_prefix) {
    return [conf_prefix](Src& s, const std::string& path, std::string_view text) {
        NginxState st;
        st.conf_prefix = conf_prefix;
        st.servers_opened = s.nginx_servers; // a block's scope is its ordinal in the source
        const auto f = s.ctx(path);
        const bool more =
            parse_nginx_conf(text, f, st, s.out(), s.include_fn({conf_prefix, false})) && finish_nginx_conf(f, st, s.out());
        s.nginx_servers = st.servers_opened;
        return more;
    };
}

inline FileParse apache_parse(std::string server_root) {
    return [server_root](Src& s, const std::string& path, std::string_view text) {
        ApacheState& st = s.apache;
        st.server_root = server_root;
        st.vhost_without_protocols = st.global_protocols_set = false;
        const bool more = parse_apache_conf(text, s.ctx(path), st, s.out(), s.include_fn({server_root, false}),
                                            s.include_fn({server_root, false}, true));
        if (more && !st.sections.empty())
            s.out().end().partial(reason::malformed_config); // a section this main file left open
        st.sections.clear();
        if (more && s.apache_default_at.empty() && apache_needs_default(st))
            s.apache_default_at = path;
        return more;
    };
}

inline FileParse java_parse() {
    return [](Src& s, const std::string& path, std::string_view text) { return parse_java_security(text, s.ctx(path), s.out()); };
}

inline FileParse ssh_parse(SshDialect d, yuzu::shared::sshd_lex::IncludeContext ictx) {
    return [d, ictx](Src& s, const std::string& path, std::string_view text) {
        SshState st;
        st.dialect = d;
        const auto f = s.ctx(path);
        return parse_ssh_config(text, f, st, s.out(), s.include_fn(ictx)) && finish_ssh_config(f, st, s.out());
    };
}

inline FileParse swanctl_parse(std::string root) {
    return [root](Src& s, const std::string& path, std::string_view text) {
        SwanctlState st;
        st.root = root;
        const bool ok = parse_swanctl_conf(text, s.ctx(path), st, s.out(), s.include_fn({root + "/", false}));
        finish_swanctl_conf(st, s.end());
        return ok;
    };
}

inline FileParse ipsec_conf_parse() {
    return [](Src& s, const std::string& path, std::string_view text) {
        return parse_ipsec_conf(text, s.ctx(path), s.out(), s.include_fn({"/etc/", false}));
    };
}

inline FileParse openvpn_parse() {
    return [](Src& s, const std::string& path, std::string_view text) { return parse_openvpn_conf(text, s.ctx(path), s.out()); };
}

inline FileParse nm_parse() {
    return [](Src& s, const std::string& path, std::string_view text) { return parse_nm_keyfile(text, s.ctx(path), s.out()); };
}

inline FileParse wpa_parse() {
    return [](Src& s, const std::string& path, std::string_view text) { return parse_wpa_supplicant(text, s.ctx(path), s.out()); };
}

inline FileParse eap_xml_parse() {
    return [](Src& s, const std::string& path, std::string_view text) { return parse_eap_profile_xml(text, s.ctx(path), s.out()); };
}

/// crypto-policies, TLS: one parser per file, chosen by its name. A fragment is not a whole configuration, so no
/// default rows are added. The openssh and libreswan back-ends are two sources of their own (one family and one
/// implementation each, so a filter on either is exact; plan_linux binds their parsers).
inline FileParse crypto_policies_parse() {
    return [](Src& s, const std::string& path, std::string_view text) {
        const auto name = path.substr(path.find_last_of('/') + 1);
        if (path.ends_with("/config"))
            return parse_crypto_policy_name(text, s.ctx(path), "policy", s.out());
        if (path.ends_with("/state/current"))
            return parse_crypto_policy_name(text, s.ctx(path), "policy_current", s.out());
        if (name == "opensslcnf.config")
            return parse_crypto_policy_opensslcnf(text, s.ctx(path), s.out());
        if (name == "gnutls.config")
            return parse_gnutls_config(text, s.ctx(path), "crypto_policies.gnutls", s.out());
        if (name == "nss.config")
            return parse_crypto_policy_nss(text, s.ctx(path), s.out());
        if (name == "java.config")
            return parse_java_security(text, s.ctx(path), s.out(), JavaSource::fragment);
        return true;
    };
}

/// One crypto-policies source. Where crypto-policies is not installed there is no system policy file to read:
/// the absent source is `unsupported`, `no_system_policy_file`, not `complete`.
[[nodiscard]] inline SourceSpec crypto_policies_source(std::string_view id, Family f, std::string_view impl,
                                                       std::vector<std::string> patterns, FileParse parse) {
    auto s = file_source(id, f, impl, std::move(patterns), std::move(parse));
    s.collect = [inner = std::move(s.collect)](const Boundaries& b, const RowSink& sink) {
        auto e = inner(b, sink);
        if (e.state() == CoverageState::complete && e.reason() == reason::absent)
            e.tally = ended_in(CoverageState::unsupported, reason::no_system_policy_file).tally;
        return e;
    };
    return s;
}

} // namespace detail

// --- Windows registry sources -------------------------------------------------------------

namespace detail {

using yuzu::agent::win::RegRequest;
using yuzu::agent::win::RegRead;

inline constexpr std::string_view kSchannel = "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL";
inline constexpr std::array<std::string_view, 10> kSchannelProtocols = {
    "SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3", "DTLS 1.0", "DTLS 1.2", "PCT 1.0",
    "Multi-Protocol Unified Hello"};
inline constexpr std::string_view kSslConfig = "\\Cryptography\\Configuration\\SSL\\00010002";
inline constexpr std::string_view kSqlRoot = "SOFTWARE\\Microsoft\\Microsoft SQL Server";
/// Where the 32-bit view's kSqlRoot really lives (named in a row's locator; the request itself asks the view).
inline constexpr std::string_view kSqlRoot32 = "SOFTWARE\\WOW6432Node\\Microsoft\\Microsoft SQL Server";

inline SourceSpec registry_source(std::string_view id, std::string_view impl,
                                  std::function<void(Src&)> body) {
    auto s = spec_of(id, Family::tls, impl, "registry");
    s.collect = [spec = s, body = std::move(body)](const Boundaries& b, const RowSink& sink) {
        Src src(b, sink, spec, false, true);
        body(src);
        return src.finish(false);
    };
    return s;
}

/// `<subkey>` each_child with `names` as one call; the children (empty when the key is missing), sorted by
/// name bytes: the OS promises no enumeration order, so the leg gives one.
/// `cut` (when given) is true when the listing stopped at the child cap: what it does not name is not proven absent.
/// `wow64` asks the 32-bit registry view.
inline std::optional<std::vector<yuzu::agent::win::RegKeyValues>> children_of(Src& s, std::string subkey,
                                                                              std::vector<std::string> names,
                                                                              bool* cut = nullptr, bool wow64 = false) {
    auto r = s.reg(RegRequest{std::move(subkey), std::move(names), true, wow64});
    if (!r)
        return std::nullopt;
    if (cut)
        *cut = r->truncated;
    std::sort(r->keys.begin(), r->keys.end(),
              [](const auto& a, const auto& b) { return a.child < b.child; });
    return std::move(r->keys);
}

inline std::vector<std::string> sv_list(std::initializer_list<std::string_view> l) {
    return std::vector<std::string>(l.begin(), l.end());
}

inline SourceSpec schannel_protocols() {
    return registry_source("win.schannel.protocols", "schannel", [](Src& s) {
        for (const auto p : kSchannelProtocols) {
            const std::string key = std::string(kSchannel) + "\\Protocols\\" + std::string(p);
            bool cut = false;
            const auto kids = children_of(s, key, sv_list({"Enabled", "DisabledByDefault"}), &cut);
            if (!kids) // noted by Src::reg: a key that failed does not hide the protocols after it (once the registry is dead
                continue; // or the slice has ended, every later call answers with no OS call)
            if (!parse_schannel_protocol(s.ctx(key), p, *kids, s.out(), cut))
                return;
        }
    });
}

inline SourceSpec schannel_algorithms(std::string_view id, std::string_view branch, std::string_view kind) {
    return registry_source(id, "schannel", [branch, kind](Src& s) {
        const std::string key = std::string(kSchannel) + "\\" + std::string(branch);
        bool cut = false;
        if (const auto kids = children_of(s, key, sv_list({"Enabled"}), &cut))
            (void)parse_schannel_algorithms(s.ctx(key), kind, *kids, s.out(), cut);
    });
}

inline SourceSpec schannel_suite_order() {
    return registry_source("win.schannel.suite_order", "schannel", [](Src& s) {
        const std::pair<std::string, std::string_view> keys[] = {
            {"SOFTWARE\\Policies\\Microsoft" + std::string(kSslConfig), "policy"},
            {"SYSTEM\\CurrentControlSet\\Control\\Cryptography\\Configuration\\Local\\SSL\\00010002", "local"}};
        for (const auto& [key, scope] : keys) {
            auto r = s.reg(RegRequest{key, sv_list({"Functions"}), false, false});
            if (!r) // the policy key failing does not hide the local one
                continue;
            const yuzu::agent::win::RegKeyValues empty;
            if (!parse_schannel_suite_order(s.ctx(key), scope, r->keys.empty() ? empty : r->keys[0], s.out()))
                return;
        }
    });
}

inline std::optional<std::vector<HttpSysRecord>> httpsys_records(Src& s, std::string_view branch) {
    const auto kids = children_of(s, "SYSTEM\\CurrentControlSet\\Services\\HTTP\\Parameters\\" + std::string(branch),
                                  sv_list({"SslCertHash", "SslCertStoreName", "AppId"}));
    if (!kids)
        return std::nullopt;
    return read_httpsys_records(*kids);
}

inline SourceSpec httpsys() {
    return registry_source("win.httpsys", "schannel:httpsys", [](Src& s) {
        for (const std::string_view branch : {"SslBindingInfo", "SslSniBindingInfo"}) {
            const auto recs = httpsys_records(s, branch);
            if (!recs) // the IP bindings failing does not hide the SNI bindings
                continue;
            if (!parse_httpsys(s.ctx("SYSTEM\\CurrentControlSet\\Services\\HTTP\\Parameters\\" + std::string(branch)), *recs,
                               s.out()))
                return;
        }
    });
}

inline SourceSpec iis() {
    auto spec = spec_of("win.iis", Family::tls, "schannel:iis", "file");
    spec.collect = [spec](const Boundaries& b, const RowSink& sink) {
        Src s(b, sink, spec, false, true);
        std::string path = "%windir%\\System32\\inetsrv\\config\\applicationHost.config";
        if (!s.resolve(path)) {
            s.end().note(CoverageState::not_attempted, reason::path_unresolved);
            return s.finish(true);
        }
        (void)s.with_file(path, [&](const std::string& p, std::string_view text) {
            const auto ip = httpsys_records(s, "SslBindingInfo");
            const auto sni = ip ? httpsys_records(s, "SslSniBindingInfo") : std::nullopt;
            if (!ip || !sni)
                return !s.end().interrupted;
            return parse_iis_application_host(text, s.ctx(p), *ip, *sni, s.out());
        }, false, Decode::xml);
        return s.finish(true);
    };
    return spec;
}

inline SourceSpec rdp() {
    return registry_source("win.rdp", "schannel:rdp", [](Src& s) {
        const std::string key = "SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp";
        auto r = s.reg(RegRequest{key, sv_list({"SSLCertificateSHA1Hash", "SecurityLayer", "MinEncryptionLevel", "UserAuthentication"}),
                                  false, false});
        if (!r)
            return;
        const yuzu::agent::win::RegKeyValues empty;
        (void)parse_rdp(s.ctx(key), r->keys.empty() ? empty : r->keys[0], s.out());
    });
}

inline SourceSpec sqlserver() {
    return registry_source("win.sqlserver", "schannel:sqlserver", [](Src& s) {
        // The one host-derived subkey: instance names are the child names of the SQL Server key, taken only
        // through valid_sql_instance_key (ADR-3008 D5, whose one exception this is). A 32-bit SQL Server registers
        // under WOW6432Node, which only the 32-bit view shows as this key, so the instances are listed in BOTH
        // views, the names merged case-insensitively with the 64-bit view first, and each instance is read from
        // the view that listed it. A view that answers an error is noted by Src::reg (inaccessible) and the other is
        // still read; a call that did not answer (a timeout or a held slot) ends every later registry call of the
        // source, so the other view is then neither listed nor read; an absent 32-bit root is simply no instances.
        struct Instance {
            std::string name;
            bool wow64;
        };
        std::vector<Instance> instances;
        std::set<std::string> seen;
        for (const bool wow64 : {false, true}) {
            const auto listed = children_of(s, std::string(kSqlRoot), {}, nullptr, wow64);
            if (!listed)
                continue;
            for (const auto& child : *listed)
                if (seen.insert(lower_ascii(child.child)).second)
                    instances.push_back({child.child, wow64});
        }
        for (const auto& inst : instances) {
            if (!lower_ascii(inst.name).starts_with("mssql")) // the registry folds case: so does the merge above
                continue;
            if (!valid_sql_instance_key(inst.name)) { // an instance key the report will not put into a path
                s.end().partial(reason::malformed_config);
                continue;
            }
            const std::string tail = "\\" + inst.name + "\\MSSQLServer\\SuperSocketNetLib";
            auto r = s.reg(RegRequest{std::string(kSqlRoot) + tail, sv_list({"Certificate", "ForceEncryption"}), false, inst.wow64});
            if (!r) // already noted by Src::reg; one instance failing does not hide the next (once the registry is
                continue; // dead or the slice has ended, every later call answers with no OS call)
            if (r->keys.empty())
                continue;
            // the locator names the key where it really is: the 32-bit view's is under WOW6432Node
            if (!parse_sql_server(s.ctx(std::string(inst.wow64 ? kSqlRoot32 : kSqlRoot) + tail), inst.name, r->keys[0], s.out()))
                return;
        }
    });
}

} // namespace detail

// ---------------------------------------------------------------------------
// The three plans
// ---------------------------------------------------------------------------

/// The Windows plan: fixed order, reads nothing.
[[nodiscard]] inline std::span<const SourceSpec> plan_windows() {
    using namespace detail;
    using yuzu::shared::sshd_lex::IncludeContext;
    static const std::vector<SourceSpec> plan = [] {
        std::vector<SourceSpec> p;
        p.push_back(schannel_protocols());
        p.push_back(schannel_algorithms("win.schannel.ciphers", "Ciphers", "cipher"));
        p.push_back(schannel_algorithms("win.schannel.hashes", "Hashes", "hash"));
        p.push_back(schannel_algorithms("win.schannel.kex", "KeyExchangeAlgorithms", "kex"));
        p.push_back(schannel_suite_order());
        p.push_back(httpsys());
        p.push_back(iis());
        p.push_back(rdp());
        // The registry layout of a WinRM listener (its key name and certificate value) is unproven on a real host, so
        // the source is unsupported rather than read from documentation.
        p.push_back(unsupported_source("win.winrm", Family::tls, "schannel:winrm", reason::winrm_listener_format));
        p.push_back(sqlserver());
        p.push_back(file_source("win.wlan", Family::tls, "wlansvc",
                                {"%ProgramData%\\Microsoft\\Wlansvc\\Profiles\\Interfaces\\*\\*.xml"}, eap_xml_parse(),
                                false, true, Decode::xml));
        p.push_back(file_source("win.dot3", Family::tls, "dot3svc",
                                {"%ProgramData%\\Microsoft\\dot3svc\\Profiles\\Interfaces\\*\\*.xml"}, eap_xml_parse(),
                                false, true, Decode::xml));
        // The ProgramData ssh directory is the include base; the shell resolves it into program_data.
        p.push_back(file_source("win.sshd", Family::ssh, "sshd", {"%ProgramData%\\ssh\\sshd_config"},
                                [](Src& s, const std::string& path, std::string_view text) {
                                    return ssh_parse(SshDialect::server, IncludeContext{dirname_of(path), true})(s, path, text);
                                },
                                false, true));
        p.push_back(file_source("win.ssh", Family::ssh, "ssh", {"%ProgramData%\\ssh\\ssh_config"},
                                [](Src& s, const std::string& path, std::string_view text) {
                                    return ssh_parse(SshDialect::client, IncludeContext{dirname_of(path), true})(s, path, text);
                                },
                                false, true));
        p.push_back(file_source("win.openvpn", Family::tls, "openvpn",
                                {"%ProgramFiles%\\OpenVPN\\config\\*.ovpn", "%ProgramFiles%\\OpenVPN\\config-auto\\*.ovpn"},
                                openvpn_parse(), false, true, Decode::text, Locator::ordinal));
        p.push_back(file_source("win.java", Family::tls, "java",
                                {"%ProgramFiles%\\Java\\*\\conf\\security\\java.security",
                                 "%ProgramFiles%\\Java\\*\\lib\\security\\java.security",
                                 "%ProgramFiles%\\Eclipse Adoptium\\*\\conf\\security\\java.security",
                                 "%ProgramFiles%\\Eclipse Adoptium\\*\\lib\\security\\java.security"},
                                java_parse(), false, true));
        // Windows connection-security rules: no capture shows where they are stored or whether their stored text is a
        // form that holds across builds, and the registry read this report has (read_hklm_values: the named values of a
        // key, or of each immediate child; never every value of a key) cannot enumerate rules that are stored as values
        // named per rule. So the source is unsupported rather than parsed from documentation. Reading it needs a bounded
        // all-values registry read in agent-core first, and the parser after it.
        p.push_back(unsupported_source("win.ipsec", Family::ipsec, "ipsec", reason::ipsec_policy_format));
        p.push_back(unsupported_source("win.ldaps", Family::tls, "ldaps", reason::implicit_certificate_selection));
        p.push_back(unsupported_source("win.nginx", Family::tls, "nginx", reason::no_fixed_location));
        p.push_back(unsupported_source("win.apache", Family::tls, "apache", reason::no_fixed_location));
        return p;
    }();
    return plan;
}

/// The Linux plan: fixed order, reads nothing.
[[nodiscard]] inline std::span<const SourceSpec> plan_linux() {
    using namespace detail;
    static const std::vector<SourceSpec> plan = [] {
        std::vector<SourceSpec> p;
        p.push_back(file_source("linux.openssl", Family::tls, "openssl", {"/etc/ssl/openssl.cnf", "/etc/pki/tls/openssl.cnf"},
                                openssl_parse("/etc/ssl/")));
        p.push_back(crypto_policies_source("linux.crypto_policies", Family::tls, "crypto-policies",
                                           {"/etc/crypto-policies/config", "/etc/crypto-policies/state/current",
                                            "/etc/crypto-policies/back-ends/opensslcnf.config",
                                            "/etc/crypto-policies/back-ends/gnutls.config",
                                            "/etc/crypto-policies/back-ends/nss.config",
                                            "/etc/crypto-policies/back-ends/java.config"},
                                           crypto_policies_parse()));
        // the SSH back-ends: the client and server files, the dialect by file name
        p.push_back(crypto_policies_source("linux.crypto_policies_ssh", Family::ssh, "openssh",
                                           {"/etc/crypto-policies/back-ends/openssh.config",
                                            "/etc/crypto-policies/back-ends/opensshserver.config"},
                                           [](Src& s, const std::string& path, std::string_view text) {
                                               SshState st;
                                               st.dialect = path.substr(path.find_last_of('/') + 1) == "openssh.config"
                                                                ? SshDialect::client
                                                                : SshDialect::server;
                                               return parse_ssh_config(text, s.ctx(path), st, s.out(), nullptr);
                                           }));
        // the libreswan back-end
        p.push_back(crypto_policies_source("linux.crypto_policies_ipsec", Family::ipsec, "libreswan",
                                           {"/etc/crypto-policies/back-ends/libreswan.config"},
                                           [](Src& s, const std::string& path, std::string_view text) {
                                               return parse_ipsec_conf(text, s.ctx(path), s.out(), nullptr);
                                           }));
        p.push_back(file_source("linux.gnutls", Family::tls, "gnutls", {"/etc/gnutls/config"},
                                [](Src& s, const std::string& path, std::string_view text) {
                                    return parse_gnutls_config(text, s.ctx(path), "gnutls", s.out());
                                }));
        p.push_back(file_source("linux.nginx", Family::tls, "nginx", {"/etc/nginx/nginx.conf"}, nginx_parse("/etc/nginx")));
        p.push_back(file_source("linux.apache", Family::tls, "apache", {"/etc/apache2/apache2.conf", "/etc/httpd/conf/httpd.conf"},
                                [](Src& s, const std::string& path, std::string_view text) {
                                    return apache_parse(path.starts_with("/etc/httpd") ? "/etc/httpd" : "/etc/apache2")(s, path, text);
                                }));
        p.push_back(file_source("linux.java", Family::tls, "java",
                                {"/usr/lib/jvm/*/conf/security/java.security", "/usr/lib/jvm/*/lib/security/java.security"},
                                java_parse()));
        p.push_back(file_source("linux.sshd", Family::ssh, "sshd", {"/etc/ssh/sshd_config"}, ssh_parse(SshDialect::server, {"/etc/ssh/", false})));
        p.push_back(file_source("linux.ssh", Family::ssh, "ssh", {"/etc/ssh/ssh_config"}, ssh_parse(SshDialect::client, {"/etc/ssh/", false})));
        p.push_back(file_source("linux.strongswan", Family::ipsec, "strongswan", {"/etc/swanctl/swanctl.conf"}, swanctl_parse("/etc/swanctl")));
        p.push_back(file_source("linux.ipsec_conf", Family::ipsec, "ipsec.conf", {"/etc/ipsec.conf"}, ipsec_conf_parse()));
        p.push_back(file_source("linux.openvpn", Family::tls, "openvpn",
                                {"/etc/openvpn/*.conf", "/etc/openvpn/client/*.conf", "/etc/openvpn/server/*.conf"}, openvpn_parse(),
                                false, false, Decode::text, Locator::ordinal));
        p.push_back(file_source("linux.networkmanager", Family::tls, "networkmanager",
                                {"/etc/NetworkManager/system-connections/*.nmconnection"}, nm_parse(), false, false,
                                Decode::text, Locator::ordinal));
        p.push_back(file_source("linux.wpa_supplicant", Family::tls, "wpa_supplicant", {"/etc/wpa_supplicant/*.conf"}, wpa_parse()));
        return p;
    }();
    return plan;
}

/// The macOS plan: fixed order, reads nothing. Every path goes through macos_private_alias.
[[nodiscard]] inline std::span<const SourceSpec> plan_macos() {
    using namespace detail;
    static const std::vector<SourceSpec> plan = [] {
        std::vector<SourceSpec> p;
        p.push_back(file_source("mac.openssl", Family::tls, "openssl",
                                {"/private/etc/ssl/openssl.cnf", "/opt/homebrew/etc/openssl@3/openssl.cnf",
                                 "/usr/local/etc/openssl@3/openssl.cnf"},
                                openssl_parse("/private/etc/ssl/"), true));
        p.push_back(file_source("mac.nginx", Family::tls, "nginx",
                                {"/opt/homebrew/etc/nginx/nginx.conf", "/usr/local/etc/nginx/nginx.conf"},
                                [](Src& s, const std::string& path, std::string_view text) {
                                    return nginx_parse(dirname_of(path))(s, path, text);
                                },
                                true));
        p.push_back(file_source("mac.apache", Family::tls, "apache", {"/private/etc/apache2/httpd.conf"},
                                apache_parse("/private/etc/apache2"), true));
        p.push_back(file_source("mac.java", Family::tls, "java",
                                {"/Library/Java/JavaVirtualMachines/*/Contents/Home/conf/security/java.security",
                                 "/Library/Java/JavaVirtualMachines/*/Contents/Home/lib/security/java.security"},
                                java_parse(), true));
        p.push_back(file_source("mac.sshd", Family::ssh, "sshd", {"/private/etc/ssh/sshd_config"},
                                ssh_parse(SshDialect::server, {"/private/etc/ssh/", false}), true));
        p.push_back(file_source("mac.ssh", Family::ssh, "ssh", {"/private/etc/ssh/ssh_config"},
                                ssh_parse(SshDialect::client, {"/private/etc/ssh/", false}), true));
        p.push_back(file_source("mac.strongswan", Family::ipsec, "strongswan",
                                {"/opt/homebrew/etc/swanctl/swanctl.conf", "/usr/local/etc/swanctl/swanctl.conf"},
                                [](Src& s, const std::string& path, std::string_view text) {
                                    return swanctl_parse(dirname_of(path))(s, path, text);
                                },
                                true));
        p.push_back(file_source("mac.openvpn", Family::tls, "openvpn",
                                {"/opt/homebrew/etc/openvpn/*.conf", "/usr/local/etc/openvpn/*.conf"}, openvpn_parse(), true, false,
                                Decode::text, Locator::ordinal));
        // `profiles show` would be a spawned process on the agent: it has no capture showing it prints the device
        // profiles as the root daemon without a prompt, so the source is unsupported, no runner is bound and no spawn
        // is made.
        p.push_back(unsupported_source("mac.profiles", Family::tls, "profiles", reason::profiles_not_readable));
        // An MDM writes managed preferences as binary property lists, and no reader of one is built into this report
        // (it would be a parser of hostile bytes in the agent on every OS), so the source is unsupported and no file of
        // /Library/Managed Preferences is opened.
        p.push_back(unsupported_source("mac.managed_prefs", Family::tls, "managed_prefs", reason::binary_plist_unsupported));
        return p;
    }();
    return plan;
}

// ---------------------------------------------------------------------------
// The OS shells (protocols_linux.cpp, protocols_macos.cpp, protocols_win.cpp, protocols_reader.cpp)
// ---------------------------------------------------------------------------

/// One call of the bounded agent-core content reader (ADR-3008), the only OS read the file and directory
/// decisions above make. Defined once, in protocols_reader.cpp, for every OS.
[[nodiscard]] ReaderCall read_chunk_call(const std::string& path, const std::vector<std::string>& refused_mounts,
                                         std::uint64_t offset, std::size_t max_bytes);

/// The certificate-file read the shells bind (protocols_reader.cpp): one file of at most kMaxObjectBytes through
/// read_chunk_call into the caller's buffer, every chunk against `deadline`.
[[nodiscard]] ReadCertFileFn make_cert_file_reader(const RefusedMounts& refused_mounts,
                                                   std::chrono::steady_clock::time_point deadline);

/// The steady clock, for the shells: the pure functions above take it as a parameter.
[[nodiscard]] inline std::chrono::steady_clock::time_point steady_now() { return std::chrono::steady_clock::now(); }

/// The real boundaries of the OS this plugin is built for; `deadline` is the slice's work budget on
/// the steady clock: out_of_time() and every file read's budget use it. Exactly one of the three
/// shells defines it.
[[nodiscard]] Boundaries make_os_boundaries(std::chrono::steady_clock::time_point deadline);

/// The boundaries of a POSIX shell: the file, directory and certificate reads over its mount table (`mounts`, the
/// one thing a shell reads for itself) and the no-link walker leg `ops` it built from that table. Linux and macOS
/// differ in nothing else.
[[nodiscard]] inline Boundaries make_posix_boundaries(const RefusedMounts& mounts, yuzu::shared::fs_walk::FsOps ops,
                                                      std::chrono::steady_clock::time_point deadline) {
    const auto shared_ops = std::make_shared<const yuzu::shared::fs_walk::FsOps>(std::move(ops));
    Boundaries b;
    b.read_file = [mounts, deadline](const std::string& path) {
        return read_config_file(path, mounts, deadline, read_chunk_call, steady_now);
    };
    b.list_dir = [shared_ops, mounts](const std::string& dir, std::size_t max) {
        return list_config_dir(*shared_ops, dir, max, mounts, read_chunk_call);
    };
    b.read_cert_file = make_cert_file_reader(mounts, deadline);
    b.out_of_time = [deadline] { return steady_now() >= deadline; };
    return b;
}

/// Reads one source (and only that one), streaming its rows to the sink, and says how it ended.
[[nodiscard]] inline SourceEnd collect_source(const SourceSpec& spec, const Boundaries& b, const RowSink& sink) {
    if (!spec.collect)
        return ended_in(CoverageState::not_attempted, reason::unreadable);
    return spec.collect(b, sink);
}

} // namespace yuzu::certificates_protocols
