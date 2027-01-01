/**
 * fs_walk_posix.hpp -- the Linux and macOS leg of the filesystem seam (FsOps in fs_walk.hpp), shared by
 * the on-demand file search and the component inventory.
 *
 * Header-only (agents/shared is header-only by rule, docs/cpp-conventions.md): every function is inline,
 * the private helpers are in fs_walk::posix_detail, and the whole body is compiled out on Windows, whose
 * leg is fs_walk_win.hpp. The choice of what to walk (candidate roots, mount-table planning, the scan and
 * sweep targets) stays in the components plugin (component_legs.hpp, component_fs_posix.cpp).
 *
 * Read-only: no write, no subprocess, no network.
 *
 * NO LINK IS FOLLOWED AT ANY COMPONENT. The application trees walked here (/opt, /Applications,
 * /usr/local, ...) are writable by accounts other than the one the agent runs as, which may be root,
 * so a link planted anywhere on a path would make the agent read what the planter cannot. The shared
 * path forms guard the leaf only and follow intermediates (posix_secure_read.hpp), so the one
 * path-string open in this file is open_dir_no_follow("/"). Every other directory is reached one
 * component at a time with open_dir_no_follow_at from the descriptor of its parent, and a file is
 * opened under its parent's descriptor with open_file_no_follow_at. The chain is re-acquired for
 * every list and every open, so a directory swapped for a link after it was listed is refused
 * (ENOTDIR) when it is listed itself, and nothing under the link's target is returned. A root that is
 * a link, or that is reached through one, is dropped and counted (roots_link_skipped).
 *
 * NETWORK MOUNTS. The mount table is read once per scan (Linux /proc/<pid>/mountinfo, reached hop by
 * hop because /proc/self is itself a link; macOS getmntinfo_r_np). A root on or under a network mount
 * is dropped and counted. A mount point below a kept root is typed network_mount from its path alone:
 * it is never passed to stat or open, because a stat of a dead or automounted mount point can block
 * or trigger the mount, and the acquisition of any path refuses to open a hop that is one. An
 * unreadable table yields no roots (the walk would have no guard) and is reported, never read as an
 * empty host.
 *
 * RESIDUALS, stated plainly:
 *  - open, readdir and pread carry no deadline of their own (posix_secure_read.hpp, "Blocking"). The
 *    45 s wall budget in WalkLimits is checked between directories and between archives; it is NOT a
 *    hard bound on one call, and a call that blocks stays blocked.
 *  - The network-mount guard is a snapshot of a deny-list. It does not see a mount that appears after
 *    the table was read, a stacked filesystem (an overlay, ecryptfs or loop device) over a dead
 *    network mount, or a network filesystem type the deny-list does not name (network_fstype.hpp).
 *  - A hang on a local device (a failing disk, a stuck USB or FUSE daemon not on the deny-list) is not
 *    closed here.
 *  - Each acquisition is a series of independent openat calls, so a directory renamed mid-walk can be
 *    reached under a stale name; what is returned is always a real directory or file opened with no
 *    link followed, never the target of a link.
 *
 * THE SEARCH LEG (make_search_leg). The on-demand file search drives the same filesystem through a leg
 * built per searched mount. It differs from the scan's leg in four ways, none of which changes the scan:
 * (1) an opt-in descriptor stack keeps the directories of the current path open, so sibling and child
 * listings open only the hops they have not yet held (a cached directory is read again from its start,
 * and a hop that has gone is met only when something below it is opened: the stale-name residual above
 * already covers this); (2) the mount points it is given are never opened, stat'ed or listed and no
 * listing names them; (3) every lookup that may need a capability the caller holds (a whole path
 * acquisition, one directory's enumeration, one leaf open) runs inside one injected hook and nothing
 * else does; (4) it reports the facts the search needs: a listed directory's device and inode, a match's
 * size and time from the opened descriptor, and what a root path is.
 *
 * THE ONE OPEN CONFINEMENT (PosixFs::open_checked and open_checked_detail). Every consumer that opens a judged path
 * (the bounded content reader, the ioc and procfetch plugins, open_file) goes through it: open_file answers only
 * "not opened"; open_checked answers the reason as a fs_read::ReadStatus and open_checked_detail adds the descriptor
 * filesystem refusal and the errno behind it (OpenFailure). In order, and each step before any later one:
 *   1. the spelling: a path that is not absolute, has no leaf, holds a NUL, or has a "." or ".." component is
 *      `invalid` and nothing is opened; with OpenMode::refuse_pseudo_paths a path spelled on or under /proc, /sys or
 *      /dev is `mount_refused` (Refusal::pseudo_filesystem) here too;
 *   2. the refused mounts (REFUSED MOUNTS below): `mount_refused`;
 *   3. the hops: each directory from "/" is opened O_NOFOLLOW|O_DIRECTORY with kPathFlag (O_PATH on Linux, so a
 *      directory that may be searched but not read is passed through; read access on macOS), the access log noting
 *      each; a hop that probes as a link is `link`;
 *   4. the leaf is typed with fstatat(AT_SYMLINK_NOFOLLOW): a link is `link`; in the default mode a leaf that is not
 *      a regular file is `not_regular` and is not opened then (a device node can act on open: /dev/watchdog);
 *   5. the leaf is opened O_NOFOLLOW|O_NONBLOCK (OpenMode::path_only: any type, kPathFlag as in step 3, never read;
 *      a descriptor that fstat shows is a link, which O_PATH opens, is `link`).
 *      A FIFO, device node or directory swapped in between the typing and the open IS opened non-blocking and
 *      refused on its descriptor with no read; a socket's open fails and reads `io`. Each needs write access to the
 *      parent and a race;
 *   6. the filesystem of the OPEN file is judged on its descriptor (local_path::posix_fd_refusal): a network, FUSE or
 *      pseudo filesystem is `mount_refused`, an fstatfs that fails is `io`, whatever spelling reached it.
 * The reasons:
 *   mount_refused      step 2 or step 6
 *   link               a hop or the leaf is a link (step 3 or 4, or ELOOP on the open)
 *   not_found          ENOENT or ENOTDIR
 *   permission_denied  EACCES or EPERM
 *   placeholder        EDEADLK (macOS: a dataless file or directory with materialisation off)
 *   not_regular        step 4 or 5
 *   invalid            step 1, or EINVAL or ENAMETOOLONG from the kernel
 *   busy               EMFILE, ENFILE, ENOMEM, ESTALE, ETIMEDOUT, EBUSY, EAGAIN or EINTR: the OS could not serve the
 *                      call now (kReadStatusRows is the whole table)
 *   io                 anything else
 * content_stamp(fd) is the stamp of an open descriptor (fs_read::stamped_chunk): device, inode, size, mtime and
 * ctime (the status-change time: a write moves it, and an unprivileged writer cannot restore it). What a stamp
 * cannot see is stated in fs_read.hpp.
 *
 * REFUSED MOUNTS (open_checked). The mounts the leg was given are judged BEFORE anything is opened, on the path
 * rebuilt from its components (a doubled slash and "." collapse in the judged spelling), by component boundary,
 * with a "/" entry matching every path. The entries are collapsed the same way (a trailing slash goes), and an entry
 * spelled with ".." is judged as written and as the dots resolve (one that climbs above the root refuses every path).
 * On macOS both sides are folded by the NFC-plus-case-fold name rule (macos_name_fold.hpp) and an entry is also
 * judged in its /System/Volumes/Data spelling: a case-sensitive volume is over-refused, never under-refused.
 * Elsewhere a name is its bytes. This is a test of SPELLING; the descriptor check of step 6 is what refuses a
 * network, FUSE or pseudo filesystem that no spelling named. RESIDUAL, stated plainly: a mount nobody listed, or a
 * spelling the fold does not equate, is opened (its directory hops, and the leaf) before step 6 refuses the read:
 * a hang guard only, and a hang there holds the content read's single-flight slot until the OS returns (the ADR-3008
 * D7 residual, #3925). The walk's own hop and entry tests (acquire_*, list, match_facts) compare byte for byte, except
 * the spellings in PosixFsOptions::folded_mounts, which they compare in the judged spelling.
 *
 * No Windows code: the Windows leg of this seam is fs_walk_win.hpp (WinDirLeg), the one every consumer lists
 * through, the file search included.
 */
#pragma once

#if !defined(_WIN32)

#include <fs_walk.hpp>

#include <file_search_position.hpp>
#include <fs_read.hpp>
#include <local_path_policy.hpp>
#include <mount_table_read.hpp>
#include <network_fstype.hpp>
#if defined(__APPLE__)
#include <macos_name_fold.hpp>
#include <macos_network_mounts.hpp>
#endif
#include <posix_dir_walk.hpp>
#include <posix_secure_read.hpp>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

namespace yuzu::shared::fs_walk {

/// Test seam: called with the full path of every directory the leg opens and every entry it stats,
/// before the call is issued. A path under a network mount is never reported because it is never
/// issued.
using AccessLog = std::function<void(const std::string& path)>;

// ---- the on-demand file search leg ----

/// Runs `lookup` and returns when it is done. The leg wraps EXACTLY three kinds of work in it and puts
/// nothing else inside: the whole of one path acquisition (every directory open and the link probe of a
/// failed hop), the enumeration of one directory (readdir and the stat of an untyped entry) and the
/// open of a match's leaf. No visitor, matcher, clock or row code runs inside it, so what a caller
/// holds around a lookup (the Linux plugin raises one thread capability there) covers lookups only.
/// One exception in kind: a paged listing (list_page) asks its stop hook, which is the walker's clock and
/// row-cap code, inside the enumeration. The search leg, the only leg with a wrapper, does not page.
using AroundLookup = std::function<void(const std::function<void()>& lookup)>;

/// Called with the descriptor of a match's leaf and its fstat, while the leaf is open and after
/// around_lookup has ended. The leg never interprets what the caller records and reads no byte of the
/// file. No extent or capability code lives in this file.
using ExtentReader = std::function<void(int fd, const struct stat& st)>;

struct SearchHooks {
    AroundLookup around_lookup; // empty: lookups run bare
    ExtentReader read_extents;  // empty: no extents are read
    std::function<std::uint64_t(const std::string& path)> device{}; // test seam: PosixFsOptions::device
};

/// Test seam for the enumeration: replaces readdir(3). Production never sets it.
using ReadDirFn = std::function<struct dirent*(DIR*)>;

struct SearchLeg {
    /// list() fills the listed directory's identity (device and inode; a zero device is an error) and
    /// every entry's inode, never lists a pruned mount point and never reports one. open_file is a
    /// function that always refuses: the search never opens a file through FsOps.
    FsOps ops;
    /// Opens the match `name` of directory `dir` under the cached descriptor of `dir` with no link
    /// followed and the open non-blocking, reads size and time from the descriptor, hands the descriptor
    /// to the extent reader and closes it. Never reads the file.
    std::function<MatchFacts(const std::string& dir, const std::string& name)> facts;
    /// What `path` is when reached from "/" with no link followed at any component.
    std::function<RootState(const std::string& path)> root_state;
};

inline constexpr std::size_t kStopPollNames = 1024; // names between two asks of a paged listing's stop hook

namespace posix_detail {

inline constexpr std::size_t kMaxReadAt = 16u * 1024 * 1024; // per read_at call; more is refused, never cut

inline void note(const AccessLog& log, const std::string& path) {
    if (log)
        log(path);
}

// A hop that is a mount point the leg was told to avoid is refused with this: a value no open(2) of a
// directory yields, so it never reads as a permission refusal.
inline constexpr int kMountHopRefused = EXDEV;

// A device number as an unsigned 64-bit value. macOS's dev_t is a signed 32-bit integer: it is widened
// through its unsigned type, never sign-extended.
[[nodiscard]] inline std::uint64_t device_of(const struct stat& st) noexcept {
    return static_cast<std::uint64_t>(static_cast<std::make_unsigned_t<decltype(st.st_dev)>>(st.st_dev));
}

// One row of an errno table: the errno and what the leg calls it. A lookup that finds no row answers the table's own
// default; a table never holds one errno twice (static_assert below), so a row is the whole rule for its errno.
template <class V>
struct ErrnoRow {
    int err;
    V value;
};

template <class V, std::size_t N>
[[nodiscard]] constexpr V errno_lookup(const ErrnoRow<V> (&rows)[N], int err, V otherwise) noexcept {
    for (const auto& row : rows)
        if (row.err == err)
            return row.value;
    return otherwise;
}

template <class V, std::size_t N>
[[nodiscard]] constexpr bool errno_rows_unique(const ErrnoRow<V> (&rows)[N]) noexcept {
    for (std::size_t i = 0; i < N; ++i)
        for (std::size_t j = i + 1; j < N; ++j)
            if (rows[i].err == rows[j].err)
                return false;
    return true;
}

// Why a directory could not be listed (any other errno is `unreadable`). A transient errno is `unreadable` here too:
// a listing has no retry class.
inline constexpr ErrnoRow<ListError> kListCauseRows[] = {
    {EACCES, ListError::permission_denied},
    {EPERM, ListError::permission_denied},
#if defined(__APPLE__)
    {EDEADLK, ListError::dataless},
#endif
};
static_assert(errno_rows_unique(kListCauseRows));

// Why an open or a read failed, for a content read (PosixFs::open_checked); any other errno is `io`. See the reason
// table in the banner. `busy` is a call the OS could not serve right now and may serve later; ENAMETOOLONG is a
// spelling the OS refuses, so `invalid`, as EINVAL is.
inline constexpr ErrnoRow<fs_read::ReadStatus> kReadStatusRows[] = {
    {kMountHopRefused, fs_read::ReadStatus::mount_refused},
    {ENOENT, fs_read::ReadStatus::not_found},
    {ENOTDIR, fs_read::ReadStatus::not_found},
    {EACCES, fs_read::ReadStatus::permission_denied},
    {EPERM, fs_read::ReadStatus::permission_denied},
#if defined(__APPLE__)
    {EDEADLK, fs_read::ReadStatus::placeholder},
#endif
    {EINVAL, fs_read::ReadStatus::invalid},
    {ENAMETOOLONG, fs_read::ReadStatus::invalid},
    {EMFILE, fs_read::ReadStatus::busy},
    {ENFILE, fs_read::ReadStatus::busy},
    {ENOMEM, fs_read::ReadStatus::busy},
    {ESTALE, fs_read::ReadStatus::busy},
    {ETIMEDOUT, fs_read::ReadStatus::busy},
    {EBUSY, fs_read::ReadStatus::busy},
    {EAGAIN, fs_read::ReadStatus::busy},
    {EINTR, fs_read::ReadStatus::busy},
};
static_assert(errno_rows_unique(kReadStatusRows));

[[nodiscard]] constexpr ListError list_cause_of(int err) noexcept {
    return errno_lookup(kListCauseRows, err, ListError::unreadable);
}

[[nodiscard]] constexpr fs_read::ReadStatus read_status_of(int err) noexcept {
    return errno_lookup(kReadStatusRows, err, fs_read::ReadStatus::io);
}

// The one spelling a refused-mount judgement compares: on macOS the NFC-plus-case-fold name rule of the file search
// (macos_name_fold.hpp), whose default volumes are normalisation- and case-insensitive (`/volumes/nas` is
// `/Volumes/nas`, and an NFD spelling is the NFC one); unchanged elsewhere. On a case-sensitive volume the fold
// refuses a path that differs from a refused mount by case alone: it fails closed.
[[nodiscard]] inline std::string judged_spelling([[maybe_unused]] std::string path) {
#if defined(__APPLE__)
    return yuzu::shared::macos_canonical_name(path);
#else
    return path;
#endif
}

// A refused entry with a ".." in it, resolved: a kernel folds the dots away before the path reaches the mount, so the
// entry is judged as written AND in this form. An entry whose dots climb above the root names no mount at all, and
// refuses every path ("/"). nullopt for an entry with no ".." segment. `kept` is the entry in posix_spelling's form.
[[nodiscard]] inline std::optional<std::string> dotdot_resolved(const std::string& kept) {
    int depth = 0;
    bool any = false;
    for (std::size_t start = 1; start <= kept.size();) {
        const std::size_t slash = kept.find('/', start);
        const std::string_view seg = std::string_view{kept}.substr(
            start, slash == std::string::npos ? std::string_view::npos : slash - start);
        if (seg == "..") {
            any = true;
            if (--depth < 0)
                return std::string{"/"};
        } else if (!seg.empty()) {
            ++depth;
        }
        if (slash == std::string::npos)
            break;
        start = slash + 1;
    }
    return any ? std::optional<std::string>{local_path::posix_spelling(kept, {}, /*resolve_dotdot=*/true)}
               : std::nullopt;
}

// One refused mount in the spelling a path is compared in: collapsed (`//` and `.` go, a trailing slash goes, "/" stays).
// A relative entry can match no absolute path and is kept as given. The hop sets of PosixFs and judged_mounts store it.
[[nodiscard]] inline std::string kept_spelling(const std::string& mount) {
    const std::string spelled = local_path::posix_spelling(mount, {}, /*resolve_dotdot=*/false);
    return spelled.empty() ? mount : spelled;
}

// The refused mounts as open_checked judges them: each absolute entry in the same collapsed spelling as the path
// it is compared with (`//` and `.` collapse, a trailing slash goes, "/" stays), then folded as above, with the
// spelling its ".." resolve to (dotdot_resolved) and, on macOS, the Data volume's other spelling of each. A relative
// entry can match no absolute path and is kept as given.
[[nodiscard]] inline std::vector<std::string> judged_mounts(const std::vector<std::string>& mounts) {
    std::vector<std::string> out;
    out.reserve(mounts.size());
    const auto add = [&out](const std::string& form) {
        out.push_back(judged_spelling(form));
#if defined(__APPLE__)
        // The Data volume's firmlink spelling of the same mount, both ways (`/System/Volumes/Data/home` and `/home`),
        // in the folded spelling the entries and the path share. The extra entry only ever widens the refusal.
        const std::string data = judged_spelling(std::string{yuzu::shared::kMacosDataVolume});
        const std::string kept = out.back();
        if (kept.size() > data.size() && kept.starts_with(data) && kept[data.size()] == '/')
            out.push_back(kept.substr(data.size()));
        else if (kept.starts_with('/'))
            out.push_back(kept == "/" ? data : data + kept);
#endif
    };
    for (const auto& m : mounts) {
        const std::string kept = kept_spelling(m);
        add(kept);
        if (kept.starts_with('/')) // a relative entry names no mount
            if (const auto resolved = dotdot_resolved(kept))
                add(*resolved);
    }
    return out;
}

/// The refused mounts of a PosixFs, in the spellings it tests them in. Built once and shared by every PosixFs made from
/// it, so a caller that opens many files over one long mount list spells the list once.
struct PreparedMounts {
    std::unordered_set<std::string> hops; // network_mounts (and any respelled), collapsed: the hop and entry tests
    std::vector<std::string> judged;      // network_mounts alone, in the spelling open_checked judges a path in
};

[[nodiscard]] inline PreparedMounts prepare_mounts(const std::vector<std::string>& network_mounts) {
    PreparedMounts out;
    out.judged = judged_mounts(network_mounts);
    for (const auto& m : network_mounts)
        out.hops.insert(kept_spelling(m));
    return out;
}

} // namespace posix_detail

// What acquire() answers: the directory reached, or why not. With the descriptor stack on, `held` is a
// stream the stack owns, valid only until the next acquire() on the same PosixFs; otherwise `dir` owns it.
struct Acquired {
    shared::DirOpen dir;
    DIR* held{nullptr};
    int err{0};       // errno of the open that failed
    bool link{false}; // the hop that failed is a symlink

    [[nodiscard]] DIR* get() const noexcept { return held != nullptr ? held : dir.dir.get(); }
    [[nodiscard]] int fd() const noexcept { return get() != nullptr ? ::dirfd(get()) : -1; }
    [[nodiscard]] bool opened() const noexcept { return get() != nullptr; }
};

/// pread_range over an injected read: `read_once(offset, buf, len)` answers what ::pread answers (bytes read, 0 at
/// end of file, -1 with errno set). The seam a unit test drives with short reads, EINTR and errors.
template <class Buf = std::string, class ReadOnce>
[[nodiscard]] std::optional<Buf> pread_range_with(ReadOnce&& read_once, std::uint64_t offset, std::size_t len) {
    constexpr auto kMaxOffset = static_cast<std::uint64_t>(std::numeric_limits<off_t>::max());
    // A short answer means end of file to the caller, so an oversized request is refused, not cut.
    if (len > posix_detail::kMaxReadAt || offset > kMaxOffset || len > kMaxOffset - offset)
        return std::nullopt;
    Buf out(len, '\0');
    std::size_t got = 0;
    while (got < len) {
        const ssize_t n = read_once(static_cast<off_t>(offset + got), out.data() + got, len - got);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return std::nullopt;
        }
        if (n == 0)
            break;
        got += static_cast<std::size_t>(n);
    }
    out.resize(got);
    return std::optional<Buf>{std::move(out)};
}

template <class Buf = std::string>
[[nodiscard]] std::optional<Buf> pread_range(int fd, std::uint64_t offset, std::size_t len) {
    return pread_range_with<Buf>([fd](off_t at, char* buf, std::size_t n) { return ::pread(fd, buf, n, at); }, offset, len);
}

/// Types one entry of the directory `dir` (open as `dir_fd`). A path in `network_mounts` is
/// network_mount decided from the path alone, whatever d_type says: it is never passed to stat. DT_UNKNOWN
/// is otherwise resolved with fstatat(AT_SYMLINK_NOFOLLOW); nullopt when that fails for a reason other
/// than the entry having vanished (the caller then treats the listing as an error). Exposed so the
/// DT_UNKNOWN branch is tested: the filesystems a test can build always report d_type.
[[nodiscard]] inline std::optional<DirEntry::Type> classify_dirent(int dir_fd, const std::string& dir, const struct dirent& e,
                                                     const std::unordered_set<std::string>& network_mounts,
                                              const AccessLog& on_access) {
    using Type = DirEntry::Type;
    const std::string full = walk_detail::join(dir, e.d_name);
    if (network_mounts.contains(full))
        return Type::network_mount; // decided from the path alone: never stat'ed
    switch (e.d_type) {
    case DT_DIR: return Type::dir;
    case DT_REG: return Type::file;
    case DT_LNK: return Type::link;
    case DT_UNKNOWN: break;
    default: return Type::other;
    }
    posix_detail::note(on_access, full);
    struct stat st {};
    if (::fstatat(dir_fd, e.d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        if (errno != ENOENT)
            return std::nullopt;
        return Type::other;
    }
    if (S_ISDIR(st.st_mode))
        return Type::dir;
    if (S_ISREG(st.st_mode))
        return Type::file;
    return S_ISLNK(st.st_mode) ? Type::link : Type::other;
}

struct PosixFsOptions {
    bool descriptor_stack{false}; // keep the directories of the current path open (the search leg)
    AroundLookup around;          // wraps a path acquisition, one enumeration, one leaf open
    ReadDirFn read_dir;           // test seam; empty = readdir(3)
    // test seam: the creation stamp (microseconds, 0 = unknown) a directory opened for listing reports; empty = the
    // opened directory's own
    std::function<std::uint64_t(const std::string& dir)> birth;
    // test seam: the device of a listed entry, read for an `answered` entry only (0 = the read failed); empty = the
    // entry's own fstatat, no link followed
    std::function<std::uint64_t(const std::string& path)> device;
    // The byte budget of the names one paged pass keeps for the later pages of that directory (PageSet).
    std::size_t page_set_bytes{kPageSetBytes};
    // Opt-in device pin: a directory whose device differs from this one is refused (ListError::other_device) after it
    // is opened and its device read and before one name of it is read. 0 = off. It is the backstop for a mount the
    // caller's refused list did not name; the open and the fstat still reach the foreign filesystem.
    std::uint64_t only_device{0};
    // Judge the filesystem of a directory opened for listing (local_path::posix_fd_refusal) and refuse a
    // network, FUSE or pseudo one before a name is read: a mount that appeared after the caller's mount list.
    bool judge_listed_fs{false};
    // test seam: the refusal a directory opened for listing is judged as; empty = local_path::posix_fd_refusal
    std::function<local_path::Refusal(int fd)> listed_fs_judge;
    // Mount spellings no hop, listed entry or match may name, compared in the judged spelling (NFC and case folded on
    // macOS), on top of the `network_mounts`, which are compared in their collapsed spelling.
    std::vector<std::string> folded_mounts;
    // Mount spellings (file_search::Unit::respelled) the walk's hop and entry tests refuse whether or not
    // `network_mounts` names them. A listing takes such an entry as skipped_as says: a network_mount gap when a
    // folded mount names it, nothing when `answered` names it too and it is on another device (the mount itself), else
    // an other_device gap.
    std::vector<std::string> respelled;
    // The `respelled` entries whose mount is answered for elsewhere (file_search::Unit::answered).
    std::vector<std::string> answered;
};

/// The creation time of an open descriptor, where the OS reports one: macOS always does; Linux does through statx
/// when the filesystem records it (struct stat has no such field there). A time at or before the epoch is the OS
/// saying it does not know, and nothing else is ever put in its place.
struct BirthTime {
    std::int64_t sec{0};
    std::int64_t nsec{0};
};
[[nodiscard]] inline std::optional<BirthTime> birth_time(int fd, const struct stat& st) noexcept {
#if defined(__APPLE__)
    (void)fd;
    if (st.st_birthtimespec.tv_sec > 0)
        return BirthTime{static_cast<std::int64_t>(st.st_birthtimespec.tv_sec),
                         static_cast<std::int64_t>(st.st_birthtimespec.tv_nsec)};
#elif defined(__linux__)
    (void)st;
    struct statx sx {};
    if (::statx(fd, "", AT_EMPTY_PATH, STATX_BTIME, &sx) == 0 && (sx.stx_mask & STATX_BTIME) != 0 && sx.stx_btime.tv_sec > 0)
        return BirthTime{static_cast<std::int64_t>(sx.stx_btime.tv_sec), static_cast<std::int64_t>(sx.stx_btime.tv_nsec)};
#else
    (void)fd;
    (void)st;
#endif
    return std::nullopt;
}

/// The creation time in whole seconds (the stamp of a file read keeps this resolution).
[[nodiscard]] inline std::optional<std::int64_t> birth_seconds(int fd, const struct stat& st) noexcept {
    if (const auto t = birth_time(fd, st))
        return t->sec;
    return std::nullopt;
}

[[nodiscard]] inline std::uint64_t birth_micros(int fd, const struct stat& st) noexcept {
    const auto t = birth_time(fd, st);
    return t ? birth_micros_of(t->sec, t->nsec) : 0;
}

/// The stamp of an open descriptor, for fs_read::stamped_chunk: device, inode, size, modification time and
/// status-change time (ctime), and the creation time where the OS reports one, the owner (uid) and the hard-link
/// count of the open file, all from the one fstat (information only: they are out of the stamp's equality). What the
/// stamp cannot see is in fs_read.hpp. nullopt when fstat fails.
template <class StatOf>
[[nodiscard]] std::optional<fs_read::FileStamp> content_stamp_with(int fd, StatOf&& stat_of) {
    struct stat st {};
    if (stat_of(st) != 0)
        return std::nullopt;
    const struct timespec mt = shared::mtime_of(st);
    const struct timespec ct = shared::ctime_of(st);
    return fs_read::FileStamp{posix_detail::device_of(st), static_cast<std::uint64_t>(st.st_ino),
                              static_cast<std::uint64_t>(st.st_size), static_cast<std::int64_t>(mt.tv_sec),
                              static_cast<std::int64_t>(mt.tv_nsec), static_cast<std::int64_t>(ct.tv_sec),
                              static_cast<std::int64_t>(ct.tv_nsec), birth_seconds(fd, st),
                              static_cast<std::uint64_t>(st.st_uid), static_cast<std::uint64_t>(st.st_nlink)};
}

[[nodiscard]] inline std::optional<fs_read::FileStamp> content_stamp(int fd) {
    return content_stamp_with(fd, [fd](struct stat& st) { return ::fstat(fd, &st); });
}

// What open_checked_detail opens the leaf for. The default is a content read: a regular file, anything else refused. `path_only`
// opens the leaf of any type for its existence and size only (O_PATH where the OS has it, never read, never waited on):
// a directory, FIFO or device node answers opened. `refuse_pseudo_paths` refuses a path spelled on or under /proc, /sys
// or /dev before anything is opened (a lexical refusal, reported as the pseudo_filesystem refusal).
struct OpenMode {
    bool path_only{false};
    bool refuse_pseudo_paths{false};
};

// Why open_checked_detail refused: the status a content read reports, the descriptor filesystem refusal when that
// check is what refused (none otherwise), and the errno of the call that failed (0 when none did).
struct OpenFailure {
    fs_read::ReadStatus status{fs_read::ReadStatus::io};
    local_path::Refusal refusal{local_path::Refusal::none};
    int err{0};
};

/// The stop hook of one paged pass and how far it has polled: it is asked on the first name and then every
/// kStopPollNames names, counted over every call that continues the pass.
struct StopPoll {
    const std::function<bool()>* stop{nullptr};
    std::size_t names{0};
    bool interrupted{false};
};

/// What a POSIX pass the stop hook cut is read from: the stream it owns (closed with it) and how far its hook has
/// polled. Nothing of a stream the descriptor stack owns is kept.
struct PosixPassState {
    shared::DirOpen stream;
    StopPoll poll;
};

namespace posix_detail {

// The leaf opened for its existence and size only: no link followed, never waited on, no read right needed
// where the OS has O_PATH (macOS opens it for reading, as it opens a hop). Size and modification time come from
// the opened descriptor.
[[nodiscard]] inline shared::FileOpen open_leaf_path_only(int parent_fd, const std::string& leaf) {
    shared::FileOpen out;
    shared::ScopedFile file{::openat(parent_fd, leaf.c_str(),
                                     local_path::kPathFlag | O_NOFOLLOW | O_CLOEXEC | O_NOCTTY | O_NONBLOCK)};
    if (!file.valid()) {
        out.err = errno;
        out.error = out.err == ELOOP ? shared::ReadError::symlink_refused : shared::ReadError::io;
        return out;
    }
    struct stat st {};
    if (::fstat(file.fd(), &st) != 0) {
        out.err = errno;
        out.error = shared::ReadError::io;
        return out;
    }
    if (S_ISLNK(st.st_mode)) { // O_PATH|O_NOFOLLOW lands on a link where O_RDONLY|O_NOFOLLOW answers ELOOP
        out.error = shared::ReadError::symlink_refused;
        return out;
    }
    out.size = static_cast<std::uint64_t>(st.st_size);
    out.mtime = shared::mtime_of(st);
    out.file = std::move(file);
    return out;
}

} // namespace posix_detail

/// Names the PosixFs constructor over a prepared mount set, so that no braced argument of the other one can mean it.
struct FromPrepared {
    explicit FromPrepared() = default;
};

class PosixFs {
public:
    explicit PosixFs(const std::vector<std::string>& network_mounts = {}, AccessLog log = {},
                     PosixFsOptions opts = {})
        : log_(std::move(log)), opts_(std::move(opts)) {
        if (!opts_.read_dir)
            opts_.read_dir = [](DIR* d) { return ::readdir(d); };
        // The three sets keep their own input ranges; each stores the one collapsed spelling a path is compared in.
        auto refused = std::make_shared<posix_detail::PreparedMounts>(posix_detail::prepare_mounts(network_mounts));
        for (const auto& m : opts_.folded_mounts)
            folded_.insert(posix_detail::judged_spelling(posix_detail::kept_spelling(m)));
        for (const auto& m : opts_.respelled) {
            respelled_.insert(posix_detail::kept_spelling(m));
            refused->hops.insert(posix_detail::kept_spelling(m));
        }
        for (const auto& m : opts_.answered)
            answered_.insert(posix_detail::kept_spelling(m));
        refused_ = std::move(refused);
    }

    /// Over a set prepared once (never null), with the default options and no access log: nothing of the list is copied.
    PosixFs(FromPrepared, std::shared_ptr<const posix_detail::PreparedMounts> refused) : refused_(std::move(refused)) {
        opts_.read_dir = [](DIR* d) { return ::readdir(d); };
    }

    // Opens `path` (absolute) one component at a time from "/". Never a path-string open below "/".
    [[nodiscard]] Acquired acquire(const std::string& path) const {
        Acquired out;
        guarded([&] { out = opts_.descriptor_stack ? acquire_stacked(path) : acquire_plain(path); });
        return out;
    }

    [[nodiscard]] ListResult list(const std::string& dir, std::size_t cap) const {
        ListResult out;
        enumerate(dir, cap, out, [](std::string_view) { return true; },
                  [&out](DirEntry&& de) { out.entries.push_back(std::move(de)); });
        // Sorting makes the order the walk consumes a listing independent of readdir order, so the
        // scan-wide caps (entry budget, row quotas) cut the same rows on the same tree. It runs after the
        // per-directory cut, so a listing truncated at max_dir_entries still holds whichever entries
        // readdir returned first.
        std::ranges::sort(out.entries, {}, &DirEntry::name);
        return out;
    }

    /// One page of `dir` (FsOps::list_page): the `cap` entries that sort first above `floor`. The directory is
    /// acquired every time (hops, then the identity of the OPENED directory, which is never 0), and its names are
    /// streamed through a PageSet that keeps the smallest ones above `floor` within options.page_set_bytes, so
    /// memory is bounded by that budget and only the names that can still enter the set are typed (a name that
    /// cannot is never stat'ed). The set is kept: the next page of the same directory, of the same identity (device,
    /// file id and creation stamp, HeldPages::serves), whose floor the set covers and whose entries it still holds is
    /// served from it with no second pass (a pass is one readdir stream of the whole directory). A set cut for want
    /// of room, or a floor below the set's, takes a new pass, which replaces the set. A set is a snapshot of one
    /// pass: a name made after it is not in the later pages it serves, and the types are the pass's. The error rules
    /// are list()'s.
    ///
    /// `stop` (may be empty) is asked after the first name and then after every kStopPollNames names of a pass, wanted
    /// or not (a name that is not wanted costs no stat, so the poll is what bounds a long run of them). A true answer
    /// ends the call: the result is interrupted_page() (an error with the cause `interrupted`), nothing else, unless
    /// the pass had already failed (a name it could not type), when the call answers that error and keeps nothing. The
    /// pass is kept, with its stream and the names taken so far, and the next call for the same directory, the same
    /// opened directory and the same floor continues it at the next name; a call for a directory above it leaves it,
    /// any other call drops it (KEPT PASS on walk_ordered).
    /// A pass over the stream the descriptor stack owns is not kept. A non-empty directory is asked at least once; an
    /// empty one is never asked; a page served from the set asks nothing.
    [[nodiscard]] ListResult list_page(const std::string& dir, const ListFloor& floor, std::size_t cap,
                                       const std::function<bool()>& stop) const {
        ListResult out;
        Acquired a = open_listing(dir, out);
        if (out.error) {
            pages_.reset();
            kept_.drop();
            return out;
        }
        auto pass = kept_.take(dir, out, floor); // the cut pass of this directory continues; any other is dropped
        if (!pass) {
            if (pages_ && pages_->serves(dir, out, floor, cap)) {
                ListResult served = pages_->set.page(floor, cap);
                out.entries = std::move(served.entries);
                out.truncated = served.truncated;
                return out;
            }
            pages_.reset(); // a pass replaces the set; one that fails or is stopped leaves none
            pass.emplace(KeptPass<PosixPassState>{dir, out.dev, out.file_id, out.birth, floor,
                                                  PageSet(floor, opts_.page_set_bytes),
                                                  PosixPassState{std::move(a.dir), StopPoll{}}});
        }
        // A pass over the stream the descriptor stack owns cannot be kept (the next acquire may close or rewind it);
        // every other pass reads from the stream it owns.
        PosixPassState& state = pass->state;
        const bool owned = state.stream.opened();
        state.poll.stop = &stop;
        read_pass(owned ? state.stream.dir.get() : a.get(), !owned && a.held != nullptr, dir,
                  (std::numeric_limits<std::size_t>::max)(), out,
                  [&set = pass->set](std::string_view name) { return set.offer(name); },
                  [&set = pass->set](DirEntry&& de) { set.add(std::move(de)); }, &state.poll);
        // A pass that failed is never kept, though the stop hook cut it too (the name it could not type is the one it
        // was cut after): its continuation would never type that name again and the page would miss it.
        if (out.error)
            return out;
        if (state.poll.interrupted) {
            state.poll.interrupted = false;
            state.poll.stop = nullptr;
            if (owned)
                kept_.keep(std::move(*pass));
            return interrupted_page();
        }
        pass->set.seal();
        ListResult served = pass->set.page(floor, cap);
        out.entries = std::move(served.entries);
        out.truncated = served.truncated;
        pages_.emplace(HeldPages{dir, out.dev, out.file_id, out.birth, std::move(pass->set)});
        return out;
    }

    // Opens the regular file `path` (absolute) one component at a time from "/", no link followed at any
    // component, the leaf opened without blocking, and answers the reason when it does not open (the table
    // in the banner), with the refusal and errno behind it (OpenFailure).
    //
    // The refused mounts are judged BEFORE anything is opened, on the path rebuilt from its components (`//` and
    // `.` collapse in the judged spelling), by component boundary, with a "/" entry matching every path, and on
    // macOS in the NFC and case-folded spelling (judged_spelling) with the Data volume's other spelling of each
    // entry: one judgement for the leaf and every hop, however the caller spelled it.
    // The leaf is then typed with fstatat(AT_SYMLINK_NOFOLLOW) and a link or a non-regular leaf (a device node,
    // FIFO or socket) is refused without being opened; a FIFO, device node or directory swapped in between the typing
    // and the open is opened non-blocking and refused on its descriptor, with no read (a socket's open fails: `io`).
    [[nodiscard]] std::expected<shared::FileOpen, OpenFailure> open_checked_detail(const std::string& path,
                                                                                  OpenMode mode = {}) const {
        using fs_read::ReadStatus;
        const auto fail = [](ReadStatus status, int err = 0, local_path::Refusal refusal = local_path::Refusal::none) {
            return std::unexpected(OpenFailure{status, refusal, err});
        };
        const std::size_t slash = path.rfind('/');
        if (slash == std::string::npos || slash + 1 == path.size() || path.find('\0') != std::string::npos)
            return fail(ReadStatus::invalid);
        const std::string leaf = path.substr(slash + 1);
        if (leaf == "." || leaf == "..")
            return fail(ReadStatus::invalid);
        const std::string spelled = local_path::posix_spelling(path, {}, /*resolve_dotdot=*/false);
        if (spelled.empty()) // not absolute
            return fail(ReadStatus::invalid);
        // A ".." anywhere is refused before any hop is opened. The hop opener would stop at it anyway (it refuses a
        // "." or ".." hop with EINVAL), but only after opening the hops before it, and the mount judgement below
        // sees only the kept spelling; refusing here makes the answer deterministic and the access log empty.
        const auto parts = components_of(path);
        if (!parts || std::ranges::find(*parts, "..") != parts->end() || std::ranges::find(*parts, ".") != parts->end())
            return fail(ReadStatus::invalid);
        if (local_path::posix_under_mount(posix_detail::judged_spelling(spelled), refused_->judged))
            return fail(ReadStatus::mount_refused);
        if (mode.refuse_pseudo_paths && local_path::posix_pseudo_fs_path(spelled))
            return fail(ReadStatus::mount_refused, 0, local_path::Refusal::pseudo_filesystem);
        const HopOpen parent = open_hops(std::vector<std::string>(parts->begin(), parts->end() - 1));
        if (!parent.dir.valid())
            return fail(parent.link ? ReadStatus::link : posix_detail::read_status_of(parent.err), parent.err);
        posix_detail::note(log_, path);
        struct stat typed {};
        if (::fstatat(parent.dir.fd(), leaf.c_str(), &typed, AT_SYMLINK_NOFOLLOW) != 0)
            return fail(posix_detail::read_status_of(errno), errno);
        if (S_ISLNK(typed.st_mode))
            return fail(ReadStatus::link);
        if (!mode.path_only && !S_ISREG(typed.st_mode))
            return fail(ReadStatus::not_regular);
        shared::FileOpen f = mode.path_only ? posix_detail::open_leaf_path_only(parent.dir.fd(), leaf)
                                            : shared::open_file_no_follow_at(parent.dir.fd(), leaf.c_str());
        if (!f.opened()) {
            if (f.error == shared::ReadError::symlink_refused)
                return fail(ReadStatus::link);
            if (f.error == shared::ReadError::not_regular)
                return fail(ReadStatus::not_regular);
            return fail(posix_detail::read_status_of(f.err), f.err);
        }
        // The refused-mount list is a test of spelling. The filesystem the OPEN file lives on is judged too, before
        // any stamp or read: a network, FUSE or pseudo filesystem is refused whatever path text reached it.
        int fs_err = 0;
        if (const auto r = local_path::posix_fd_refusal(f.file.fd(), fs_err); r != local_path::Refusal::none)
            return fail(r == local_path::Refusal::unresolvable ? ReadStatus::io : ReadStatus::mount_refused, fs_err, r);
        return f;
    }

    // open_checked_detail, answering the reason alone: the one open both open_file and the bounded content
    // reader go through.
    [[nodiscard]] std::expected<shared::FileOpen, fs_read::ReadStatus> open_checked(const std::string& path) const {
        auto opened = open_checked_detail(path);
        if (!opened)
            return std::unexpected(opened.error().status);
        return std::move(*opened);
    }

    [[nodiscard]] std::optional<FileView> open_file(const std::string& path) const {
        auto opened = open_checked(path);
        if (!opened)
            return std::nullopt;

        const auto held = std::make_shared<shared::FileOpen>(std::move(*opened));

        FileView v;
        v.size = held->size;
        v.mtime = static_cast<std::int64_t>(held->mtime.tv_sec);
        v.read_at = [held](std::uint64_t offset, std::size_t len) { return pread_range(held->file.fd(), offset, len); };
        v.unchanged = [held] {
            struct stat st {};
            if (::fstat(held->file.fd(), &st) != 0)
                return false;
            const struct timespec mt = shared::mtime_of(st);
            return static_cast<std::uint64_t>(st.st_size) == held->size && mt.tv_sec == held->mtime.tv_sec &&
                   mt.tv_nsec == held->mtime.tv_nsec;
        };
        return v;
    }

    // The facts of the match `name` in `dir`: the leaf is opened under the (cached) descriptor of `dir`
    // with no link followed and without blocking, so a FIFO swapped in after the listing is refused
    // rather than waited on. Nothing is read from it.
    [[nodiscard]] MatchFacts match_facts(const std::string& dir, const std::string& name,
                                         const ExtentReader& read_extents) const {
        MatchFacts f;
        const std::string full = walk_detail::join(dir, name);
        if (refused_hop(full) || name.empty() || name.find('/') != std::string::npos ||
            name.find('\0') != std::string::npos)
            return f;
        const Acquired parent = acquire(dir);
        if (!parent.opened())
            return f;
        shared::FileOpen leaf;
        guarded([&] {
            posix_detail::note(log_, full);
            leaf = shared::open_file_no_follow_at(parent.fd(), name.c_str());
        });
        if (!leaf.opened())
            return f;
        f.opened = true;
        f.size = leaf.size;
        f.mtime = static_cast<std::int64_t>(leaf.mtime.tv_sec);
        if (read_extents) {
            struct stat st {};
            if (::fstat(leaf.file.fd(), &st) == 0)
                read_extents(leaf.file.fd(), st);
        }
        return f;
    }

    /// The device of the directory `path` reaches with no link followed, 0 when it does not open or cannot be read.
    [[nodiscard]] std::uint64_t device_of(const std::string& path) const {
        const Acquired a = acquire(path);
        struct stat st {};
        return a.opened() && ::fstat(a.fd(), &st) == 0 ? posix_detail::device_of(st) : 0;
    }

    /// The text of the link `name` of directory `dir`, read with readlinkat on the directory the hop-by-hop open holds:
    /// nothing is followed. nullopt for a directory that does not open, a name that is not a link or cannot be read,
    /// and a text over kMaxLinkTextBytes.
    [[nodiscard]] std::optional<std::string> read_link(const std::string& dir, const std::string& name) const {
        const Acquired a = acquire(dir);
        if (!a.opened())
            return std::nullopt;
        std::string text(kMaxLinkTextBytes + 1, '\0'); // one byte past the bound: its arrival proves the text is over it
        const ssize_t n = ::readlinkat(a.fd(), name.c_str(), text.data(), text.size());
        if (n < 0 || static_cast<std::size_t>(n) > kMaxLinkTextBytes)
            return std::nullopt;
        text.resize(static_cast<std::size_t>(n));
        return text;
    }

    [[nodiscard]] RootState root_state(const std::string& path) const {
        const Acquired a = acquire(path);
        if (a.opened())
            return RootState::ok;
        if (a.link)
            return RootState::is_link;
        if (a.err == ENOENT)
            return RootState::not_found;
        if (a.err == ENOTDIR)
            return RootState::not_a_directory;
        if (a.err == EXDEV) // the hop opener refuses a hop onto a network mount
            return RootState::network_mount;
        if (a.err == EACCES)
            return RootState::permission_denied;
        return RootState::other;
    }

private:
    // The listing both list() and list_page() are, in two parts. open_listing acquires `dir` hop by hop and reads
    // the identity of the opened directory (a listing without a device is not one) into `out`; a failure leaves
    // `out.error` set (and `out.cause` for an open that failed). read_pass types every entry `wanted` names and
    // hands it to `take`; a failure leaves `out.error` set and no entries. `stop` and `interrupted` come together
    // (list() passes neither): see list_page.
    [[nodiscard]] Acquired open_listing(const std::string& dir, ListResult& out) const {
        Acquired a = acquire(dir);
        if (!a.opened()) {
            out.error = true;
            out.cause = posix_detail::list_cause_of(a.err);
            return a;
        }
        struct stat st {};
        const std::uint64_t dev = ::fstat(a.fd(), &st) == 0 ? posix_detail::device_of(st) : 0;
        if (dev == 0) { // identity is part of the answer: a listing without a device is not one
            out.error = true;
            return a;
        }
        if (opts_.only_device != 0 && dev != opts_.only_device) { // fails closed: nothing of it is enumerated
            out.error = true;
            out.cause = ListError::other_device;
            return a;
        }
        int fs_err = 0;
        if (opts_.judge_listed_fs) {
            const auto refusal = opts_.listed_fs_judge ? opts_.listed_fs_judge(a.fd())
                                                       : local_path::posix_fd_refusal(a.fd(), fs_err);
            if (refusal != local_path::Refusal::none) {
                out.error = true;
                // A network mount is excluded by policy, not a fault; every other refusal reads as unreadable.
                if (refusal == local_path::Refusal::network_or_device)
                    out.cause = ListError::network_mount;
                return a;
            }
        }
        out.dev = dev;
        out.file_id = static_cast<std::uint64_t>(st.st_ino);
        out.birth = opts_.birth ? opts_.birth(dir) : birth_micros(a.fd(), st);
        out.owner = static_cast<std::uint64_t>(st.st_uid);
        return a;
    }

    template <class Wanted, class Take>
    void read_pass(DIR* stream, bool rewind, const std::string& dir, std::size_t cap, ListResult& out, Wanted&& wanted,
                   Take&& take, StopPoll* poll = nullptr) const {
        if (rewind)
            ::rewinddir(stream); // a cached stream was read before; this listing starts from the top
        const int fd = ::dirfd(stream);
        bool untyped = false;
        shared::DirWalkResult walked;
        guarded([&] {
            walked = shared::walk_dir_capped(stream, cap, [&](const struct dirent* e) {
                if (wanted(std::string_view{e->d_name})) {
                    if (const auto skip = skipped_as(fd, out.dev, dir, e->d_name)) { // never typed or entered
                        if (skip->gap) { // said to be skipped; without one the entry is left out
                            DirEntry de{e->d_name, DirEntry::Type::other};
                            de.gap = skip->gap;
                            take(std::move(de));
                        }
                    } else if (const auto type = classify_dirent(fd, dir, *e, refused_->hops, log_)) {
                        DirEntry de{e->d_name, *type};
                        de.file_id = static_cast<std::uint64_t>(e->d_ino);
                        take(std::move(de));
                    } else {
                        untyped = true;
                    }
                }
                // asked after the name is taken, so a pass that continues starts at the next name
                if (poll != nullptr && poll->stop != nullptr && *poll->stop && poll->names++ % kStopPollNames == 0 &&
                    (*poll->stop)()) {
                    poll->interrupted = true;
                    return false;
                }
                return true;
            }, opts_.read_dir);
        });
        out.truncated = walked.truncated;
        if (walked.enumeration_error || untyped) {
            out.error = true;
            out.entries.clear();
        }
    }

    template <class Wanted, class Take>
    void enumerate(const std::string& dir, std::size_t cap, ListResult& out, Wanted&& wanted, Take&& take) const {
        const Acquired a = open_listing(dir, out);
        if (!out.error)
            read_pass(a.get(), a.held != nullptr, dir, cap, out, std::forward<Wanted>(wanted), std::forward<Take>(take));
    }

    [[nodiscard]] static Acquired fail(int err) {
        Acquired a;
        a.err = err;
        return a;
    }

    /// The mount test of the walk: `path` is a mount the leg was told never to open.
    [[nodiscard]] bool refused_hop(const std::string& path) const {
        return refused_->hops.contains(path) || (!folded_.empty() && folded_.contains(posix_detail::judged_spelling(path)));
    }

    /// An entry the walk neither types nor enters: taken with the gap `gap`, or, with none, not taken at all.
    struct Skipped {
        std::optional<yuzu::shared::file_search::GapCause> gap;
    };

    /// What becomes of an entry that is a mount only in another spelling: a `respelled` entry, or one matching a
    /// folded mount only in the judged spelling (another case or normalisation). nullopt: classified as any entry. A
    /// folded mount is a network_mount gap, answered before anything of the entry is read. An `answered` entry has its
    /// device read in the listed directory: on another device it is the listed mount under this spelling, which its own
    /// tree or row answers for, and is left out; on the same device (a directory of its own, as on a case-sensitive
    /// volume), or when the read fails, it is an other_device gap. Any other respelled entry is an other_device gap and
    /// nothing of it is read.
    [[nodiscard]] std::optional<Skipped> skipped_as(int dir_fd, std::uint64_t dir_dev, const std::string& dir,
                                                    const char* name) const {
        using yuzu::shared::file_search::GapCause;
        if (folded_.empty() && respelled_.empty())
            return std::nullopt;
        const std::string full = walk_detail::join(dir, name);
        const bool respelled = respelled_.contains(full);
        if (!respelled && refused_->hops.contains(full))
            return std::nullopt;
        if (!folded_.empty() && folded_.contains(posix_detail::judged_spelling(full)))
            return Skipped{GapCause::network_mount};
        if (!respelled)
            return std::nullopt;
        if (answered_.contains(full)) {
            posix_detail::note(log_, full);
            std::uint64_t dev = 0;
            if (opts_.device)
                dev = opts_.device(full);
            else if (struct stat st{}; ::fstatat(dir_fd, name, &st, AT_SYMLINK_NOFOLLOW) == 0)
                dev = posix_detail::device_of(st);
            if (dev != 0 && dev != dir_dev)
                return Skipped{};
        }
        return Skipped{GapCause::other_device};
    }

    void guarded(const std::function<void()>& body) const {
        if (opts_.around)
            opts_.around(body);
        else
            body();
    }

    [[nodiscard]] bool is_link(int parent_fd, const std::string& name, const std::string& full) const {
        posix_detail::note(log_, full);
        struct stat st {};
        return ::fstatat(parent_fd, name.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(st.st_mode);
    }

    // The directory `parts` names, opened hop by hop from "/" with no link followed. Every hop is O_NOFOLLOW|O_DIRECTORY
    // opened with kPathFlag (O_PATH where the OS has it), so a directory that may be searched but not read is passed
    // through: the open of the leaf is the only one that needs a read right. `err` and `link` say why a hop did not open.
    struct HopOpen {
        shared::ScopedFile dir;
        int err{0};
        bool link{false};
    };

    [[nodiscard]] HopOpen open_hops(const std::vector<std::string>& parts) const {
        HopOpen out;
        guarded([&] {
            posix_detail::note(log_, "/");
            shared::ScopedFile cur{::open("/", local_path::kPathFlag | O_DIRECTORY | O_CLOEXEC)};
            if (!cur.valid()) {
                out.err = errno;
                return;
            }
            std::string prefix;
            for (const auto& comp : parts) {
                prefix += '/';
                prefix += comp;
                posix_detail::note(log_, prefix);
                shared::ScopedFile next{
                    ::openat(cur.fd(), comp.c_str(), local_path::kPathFlag | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)};
                if (!next.valid()) {
                    out.err = errno;
                    out.link = (out.err == ENOTDIR || out.err == ELOOP) && is_link(cur.fd(), comp, prefix);
                    return;
                }
                cur = std::move(next);
            }
            out.dir = std::move(cur);
        });
        return out;
    }

    // Splits `path` into its components; nullopt for a path that is not absolute or holds a NUL.
    [[nodiscard]] static std::optional<std::vector<std::string>> components_of(const std::string& path) {
        if (path.empty() || path.front() != '/' || path.find('\0') != std::string::npos)
            return std::nullopt;
        std::vector<std::string> parts;
        for (std::size_t pos = 1; pos < path.size();) {
            std::size_t end = path.find('/', pos);
            if (end == std::string::npos)
                end = path.size();
            if (end > pos)
                parts.push_back(path.substr(pos, end - pos));
            pos = end + 1;
        }
        return parts;
    }

    [[nodiscard]] Acquired failed_hop(shared::DirOpen next, int parent_fd, const std::string& comp,
                                      const std::string& prefix) const {
        const bool link = (next.err == ENOTDIR || next.err == ELOOP) && is_link(parent_fd, comp, prefix);
        Acquired a;
        a.err = next.err;
        a.link = link;
        return a;
    }

    [[nodiscard]] Acquired acquire_plain(const std::string& path) const {
        const auto parts = components_of(path);
        if (!parts)
            return fail(EINVAL);
        posix_detail::note(log_, "/");
        shared::DirOpen cur = shared::open_dir_no_follow("/");
        if (!cur.opened())
            return fail(cur.err);
        std::string prefix;
        for (const auto& comp : *parts) {
            prefix += '/';
            prefix += comp;
            if (refused_hop(prefix))
                return fail(posix_detail::kMountHopRefused);
            posix_detail::note(log_, prefix);
            shared::DirOpen next = shared::open_dir_no_follow_at(cur.dir.fd(), comp.c_str());
            if (!next.opened())
                return failed_hop(std::move(next), cur.dir.fd(), comp, prefix);
            cur = std::move(next);
        }
        Acquired a;
        a.dir = std::move(cur);
        return a;
    }

    // The same walk over a stack of held directories: the hops the new path shares with the previous one
    // are kept, the rest are closed, and only the missing ones are opened, each from the deepest held
    // descriptor. The mount check and the no-follow open run for every hop that is opened here; a held
    // hop passed them when it was opened. Past kMaxHeld the deepest hops roll through one spare slot.
    [[nodiscard]] Acquired acquire_stacked(const std::string& path) const {
        const auto parts = components_of(path);
        if (!parts)
            return fail(EINVAL);
        if (stack_.empty()) {
            posix_detail::note(log_, "/");
            shared::DirOpen root = shared::open_dir_no_follow("/");
            if (!root.opened())
                return fail(root.err);
            stack_.push_back({"/", std::move(root)});
        }
        spare_ = {};
        std::string prefix;
        std::size_t i = 0;
        for (; i < parts->size() && i + 1 < stack_.size(); ++i) {
            const std::string next = prefix + '/' + (*parts)[i];
            if (stack_[i + 1].path != next)
                break;
            prefix = next;
        }
        stack_.erase(stack_.begin() + static_cast<std::ptrdiff_t>(i + 1), stack_.end());

        int cur_fd = stack_.back().dir.dir.fd();
        for (; i < parts->size(); ++i) {
            const std::string& comp = (*parts)[i];
            prefix += '/';
            prefix += comp;
            if (refused_hop(prefix))
                return fail(posix_detail::kMountHopRefused);
            posix_detail::note(log_, prefix);
            shared::DirOpen next = shared::open_dir_no_follow_at(cur_fd, comp.c_str());
            if (!next.opened())
                return failed_hop(std::move(next), cur_fd, comp, prefix);
            if (stack_.size() < kMaxHeld) {
                stack_.push_back({prefix, std::move(next)});
                cur_fd = stack_.back().dir.dir.fd();
            } else {
                spare_ = std::move(next); // the previous spare closes only after this one was opened
                cur_fd = spare_.dir.fd();
            }
        }
        Acquired a;
        a.held = spare_.opened() ? spare_.dir.get() : stack_.back().dir.dir.get();
        return a;
    }

    struct Held {
        std::string path; // "/" for the root, else the absolute path of this directory
        shared::DirOpen dir;
    };
    // Descriptors held for the current path: kMaxHeld here plus the spare slot, so at most
    // kMaxPositionDepth + 1 in all (a Position names at most kMaxPositionDepth directories).
    static constexpr std::size_t kMaxHeld = yuzu::shared::file_search::kMaxPositionDepth;

    std::shared_ptr<const posix_detail::PreparedMounts> refused_; // network_mounts, with options.respelled in its hops
    std::unordered_set<std::string> folded_; // options.folded_mounts, judged: the hop and entry tests of the walk
    std::unordered_set<std::string> respelled_; // options.respelled: never entered (also a refused hop); see skipped_as
    std::unordered_set<std::string> answered_;  // options.answered: the respelled entries whose device is read
    AccessLog log_;
    PosixFsOptions opts_;
    mutable std::vector<Held> stack_;
    mutable shared::DirOpen spare_;
    mutable std::optional<HeldPages> pages_; // the last paged pass (list_page)
    mutable KeptPassSlot<PosixPassState> kept_; // the pass the stop hook cut, continued by the next matching list_page
};

/// The link-free filesystem over `network_mounts`: every path is acquired hop by hop from "/" and no link
/// is followed at any component; an entry named in `network_mounts` is typed network_mount without being
/// stat'ed or opened.
[[nodiscard]] inline FsOps make_fs_ops(const std::vector<std::string>& network_mounts, AccessLog on_access = {}) {
    const auto fs = std::make_shared<const PosixFs>(network_mounts, std::move(on_access));
    FsOps ops;
    ops.list = [fs](const std::string& dir, std::size_t cap) { return fs->list(dir, cap); };
    ops.list_page = [fs](const std::string& dir, const ListFloor& floor, std::size_t cap,
                         const std::function<bool()>& stop) {
        return fs->list_page(dir, floor, cap, stop);
    };
    ops.open_file = [fs](const std::string& path) { return fs->open_file(path); };
    ops.now = [] { return std::chrono::steady_clock::now(); };
    return ops;
}

/// `prune` is the mount points strictly BELOW the unit's walk root (never an ancestor: acquiring a root
/// beneath its own mount point must work). A pruned mount point is never stat'ed, opened or listed, and no
/// listing names it: the search plan reports each of them once.
///
/// `network` is the unit's network spellings (file_search::Unit::network): refused at every hop and entry in the
/// judged spelling, so a share is not reached by a path that spells it in another case or normalisation.
///
/// `respelled` is the unit's Unit::respelled: never entered, whether or not `prune` names it, and listed as
/// PosixFsOptions::respelled says. `answered` is the unit's Unit::answered.
///
/// The descriptor stack is on: sibling and child directories open only the components the previous one
/// did not already hold, at most file_search::kMaxPositionDepth + 1 descriptors in all. Not thread-safe:
/// one walk at a time per leg, which is how the search drives it.
[[nodiscard]] inline SearchLeg make_search_leg(std::vector<std::string> prune, AccessLog on_access = {},
                                               SearchHooks hooks = {}, ReadDirFn read_dir = {},
                                               std::vector<std::string> network = {},
                                               std::vector<std::string> respelled = {},
                                               std::vector<std::string> answered = {}) {
    PosixFsOptions opts;
    opts.descriptor_stack = true;
    opts.around = std::move(hooks.around_lookup);
    opts.read_dir = std::move(read_dir);
    opts.folded_mounts = std::move(network);
    opts.respelled = std::move(respelled);
    opts.answered = std::move(answered);
    opts.device = std::move(hooks.device);
    const auto fs = std::make_shared<const PosixFs>(prune, std::move(on_access), std::move(opts));

    SearchLeg leg;
    leg.ops.list = [fs](const std::string& dir, std::size_t cap) {
        ListResult r = fs->list(dir, cap);
        // A pruned mount point is typed network_mount from its path alone. It is the search plan's to
        // report, once, so it reaches neither the visitor nor the walker's gap and mount counters.
        std::erase_if(r.entries, [](const DirEntry& e) { return e.type == DirEntry::Type::network_mount; });
        return r;
    };
    leg.ops.open_file = [](const std::string&) -> std::optional<FileView> { return std::nullopt; };
    leg.ops.now = [] { return std::chrono::steady_clock::now(); };
    leg.facts = [fs, read = std::move(hooks.read_extents)](const std::string& dir, const std::string& name) {
        return fs->match_facts(dir, name, read);
    };
    leg.root_state = [fs](const std::string& path) { return fs->root_state(path); };
    return leg;
}

} // namespace yuzu::shared::fs_walk

#endif // !_WIN32
