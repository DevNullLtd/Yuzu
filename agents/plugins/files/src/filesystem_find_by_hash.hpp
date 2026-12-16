#pragma once

// filesystem_find_by_hash.hpp -- the bounded, symlink-safe walk behind the files plugin's search_dir
// action (walk_bounded), and the path helpers the path actions share (path_utf8, the network mount list).
//
// The walk reads directories and entry types itself; WalkEnv injects the rest: a clock, a cancel
// predicate, a directory-readability probe, the refusal predicate and the network mount list. The unit
// suites drive it with fakes -- no sleep, no real process, no network. The one process-state change the
// core makes itself is on macOS: walk_bounded switches the thread's dataless-file materialization
// policy off for the walk (DatalessMaterializationOff).
//
// Whichever of the wall clock, the entry count and the match count trips first ends the walk; search_dir
// passes its own numbers (filesystem_search_dir.hpp). The deadline is polled between system calls, so a
// single blocked directory listing is not interrupted (#4875).
//
// An entry below the search root is NEVER followed through a symlink, and the network-mount check runs
// on a path BEFORE any call that touches it. On Linux a directory on a pseudo-filesystem (/proc, /sys,
// ...) is never entered. Anything the walk could not examine, or stopped short of, is counted and
// reported by ONE trailing `truncated|...` row.

#include "filesystem_acl_parsers.hpp" // yuzu::filesystem::acl::row_field (row-field escaping)

#include <macos_dataless_off.hpp> // yuzu::shared::DatalessMaterializationOff (self-gated to __APPLE__)
#include <network_fstype.hpp>    // yuzu::shared::under_network_mount (the one path-on-a-mount matcher)

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <format>
#include <functional>
#include <string>
#include <string_view>
#include <system_error>
#include <type_traits>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <win_str.hpp>                // yuzu::win::from_wide (path_utf8)
#else
#include <spdlog/spdlog.h>

#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/syscall.h>
#include <sys/vfs.h> // fstatfs
// openat2 (Linux 5.6) is syscall 437 on x86, arm, arm64 and riscv. An old linux-libc-dev only lacks
// the SYS_ macro, not the kernel the agent runs on, so the whole-path no-follow must not depend on
// the build host's headers. Architectures with their own numbering (alpha, mips, ia64) are left
// undefined: they get the leaf-only fallback, never a wrong syscall.
#if !defined(SYS_openat2) && (defined(__x86_64__) || defined(__i386__) || defined(__aarch64__) ||  \
                              defined(__arm__) || defined(__riscv))
#define SYS_openat2 437
#endif
#endif
#include <yuzu/agent/scoped_fd.hpp> // yuzu::agent::ScopedFd
#endif

namespace yuzu::filesystem::find_by_hash {

namespace fs = std::filesystem;

// -- Bounds -------------------------------------------------------------------------------------

inline constexpr std::chrono::milliseconds kWalkDeadline{20'000};
inline constexpr std::size_t kMaxFilesVisited = 50'000;
inline constexpr int kMaxResults = 100;
/// Largest single file the plugin hashes (10 GB); file_hash shares it.
inline constexpr std::uintmax_t kMaxHashFileSize = 10ULL * 1024 * 1024 * 1024;
struct WalkLimits {
    std::chrono::milliseconds deadline{kWalkDeadline};
    std::size_t max_files_visited{kMaxFilesVisited};
    int max_results{kMaxResults};
};

// -- Outcome ------------------------------------------------------------------------------------

enum class StopReason { none, deadline, file_cap, cancelled, max_results };

[[nodiscard]] constexpr std::string_view stop_reason_token(StopReason r) noexcept {
    switch (r) {
    case StopReason::none:
        return "none";
    case StopReason::deadline:
        return "deadline";
    case StopReason::file_cap:
        return "file_cap";
    case StopReason::cancelled:
        return "cancelled";
    case StopReason::max_results:
        return "max_results";
    }
    return "none";
}

struct WalkCounters {
    std::size_t visited{0};
    std::uint64_t hashed_bytes{0};
    std::size_t skipped_unreadable{0};
    std::size_t skipped_symlink{0};
    std::size_t skipped_not_regular{0};
    std::size_t skipped_oversize{0};
    std::size_t skipped_network_mount{0};
};

struct WalkOutcome {
    int matches{0};
    StopReason stop{StopReason::none};
    WalkCounters c;
    /// The mount table could not be read in full, so the network-mount guard was off for the whole
    /// walk (WalkEnv::mount_table_complete). Not a skip counter: nothing was refused or counted.
    bool mount_table_incomplete{false};

    /// True when anything was skipped or the walk stopped early: the one case that writes the
    /// trailing `truncated|...` row. By-design exclusions (a symlink, a FIFO)
    /// are counted here, so the row is the operator's evidence that they were not examined.
    [[nodiscard]] bool trailer_needed() const noexcept {
        return stop != StopReason::none || c.skipped_unreadable > 0 || c.skipped_symlink > 0 ||
               c.skipped_not_regular > 0 || c.skipped_oversize > 0 || c.skipped_network_mount > 0;
    }
    /// True when something the operator would expect to be examined was not: a tripped bound, an
    /// entry that could not be read, a network mount that was refused, or a walk that ran without
    /// its mount guard. Drives CONSTRAINED/PARTIAL; a by-design exclusion alone (symlink, FIFO)
    /// does not.
    [[nodiscard]] bool constrained() const noexcept {
        return stop != StopReason::none || mount_table_incomplete || c.skipped_unreadable > 0 ||
               c.skipped_network_mount > 0;
    }
};

/// The CONSTRAINED result's provenance: `files:<first applicable reason>`.
[[nodiscard]] inline std::string constrained_reason(const WalkOutcome& o) {
    if (o.stop != StopReason::none)
        return "files:" + std::string{stop_reason_token(o.stop)};
    if (o.mount_table_incomplete)
        return "files:mount_table_unreadable";
    if (o.c.skipped_unreadable > 0)
        return "files:skipped_unreadable";
    return "files:skipped_network_mount";
}

/// `truncated|<stop token or none>|visited=N|hashed=N|skipped_unreadable=N|skipped_symlink=N|
/// skipped_not_regular=N|skipped_oversize=N|skipped_network_mount=N` (one line). `none` means no
/// bound tripped; the counters say what was skipped.
[[nodiscard]] inline std::string format_trailer(const WalkOutcome& o) {
    return std::format("truncated|{}|visited={}|hashed={}|skipped_unreadable={}|skipped_symlink={}|"
                       "skipped_not_regular={}|skipped_oversize={}|skipped_network_mount={}",
                       stop_reason_token(o.stop), o.c.visited, o.c.hashed_bytes,
                       o.c.skipped_unreadable, o.c.skipped_symlink, o.c.skipped_not_regular,
                       o.c.skipped_oversize, o.c.skipped_network_mount);
}

/// The row written when the mount table could not be read in full. It has two fields, not the
/// three of a match row, so it is never a data row to a column matcher; the status number alone is
/// not visible on REST, MCP or CSV, so this row is the operator-visible signal.
inline constexpr std::string_view kMountGuardUnavailableRow = "network_mount_guard|unavailable";

/// The rows that close a walk, in order: the guard-off row when the mount table was unreadable,
/// the `truncated|...` trailer when anything was skipped or stopped short, then `<count_label>|N`.
[[nodiscard]] inline std::vector<std::string>
format_outcome_rows(const WalkOutcome& o, std::string_view count_label) {
    std::vector<std::string> rows;
    if (o.mount_table_incomplete)
        rows.emplace_back(kMountGuardUnavailableRow);
    if (o.trailer_needed())
        rows.push_back(format_trailer(o));
    rows.push_back(std::format("{}|{}", count_label, o.matches));
    return rows;
}

/// The path as UTF-8 bytes, for a row and for search_dir's name predicate. On Windows
/// path::string() is the ANSI code page and throws for a name it cannot hold, and u8string() throws
/// for a name with an unpaired UTF-16 surrogate, which Windows allows. from_wide, the shared
/// converter, does neither: such a unit becomes U+FFFD and every other name gets the bytes
/// u8string() gave.
[[nodiscard]] inline std::string path_utf8(const fs::path& p) {
#ifdef _WIN32
    const std::wstring& wide = p.native();
    return yuzu::win::from_wide(wide.data(), static_cast<int>(wide.size()));
#else
    return p.string();
#endif
}

// -- Network mounts -----------------------------------------------------------------------------

/// The root as the pre-validation guard judges it: absolute (a lexical join with the working
/// directory; touches nothing) and lexically normalised, so "/mnt/nfs/", "/mnt//nfs",
/// "/mnt/./nfs", "/mnt/x/../nfs" and a relative spelling all name the mount. On failure `ec` is set
/// and the normalised spelling as given is returned.
[[nodiscard]] inline fs::path lexical_root(std::string_view raw_root, std::error_code& ec) {
    const fs::path raw{std::string{raw_root}};
    const fs::path absolute = fs::absolute(raw, ec);
    return (ec ? raw : absolute).lexically_normal();
}

/// The pre-validation refusal: the raw `directory` parameter, lexically resolved (see
/// lexical_root), under a network mount. It runs before validate_path's exists/canonical, which
/// would otherwise block on a dead hard mount.
[[nodiscard]] inline bool root_lexically_under_mount(std::string_view raw_root,
                                                     const std::vector<std::string>& mounts) {
    std::error_code ec;
    return yuzu::shared::under_network_mount(lexical_root(raw_root, ec).string(), mounts);
}

// -- Budget -------------------------------------------------------------------------------------

using Clock = std::chrono::steady_clock;

/// The wall-clock / cancel gate of one walk. The first bound to trip is remembered in stop() and every
/// later call answers false.
class HashBudget {
public:
    HashBudget(const WalkLimits& limits, std::function<Clock::time_point()> now, std::function<bool()> cancelled)
        : now_(std::move(now)), cancelled_(std::move(cancelled)), deadline_at_(now_() + limits.deadline) {}

    /// Cancel first, then the deadline. False once any bound has tripped.
    [[nodiscard]] bool check() {
        if (stop_ != StopReason::none)
            return false;
        if (cancelled_()) {
            stop_ = StopReason::cancelled;
            return false;
        }
        if (now_() >= deadline_at_) {
            stop_ = StopReason::deadline;
            return false;
        }
        return true;
    }

    [[nodiscard]] StopReason stop() const noexcept { return stop_; }

private:
    std::function<Clock::time_point()> now_;
    std::function<bool()> cancelled_;
    Clock::time_point deadline_at_;
    StopReason stop_{StopReason::none};
};

// -- Walk ---------------------------------------------------------------------------------------

/// The network mount points of this host and whether the table was read in full. `complete` is
/// false when it could not be (the list is then empty): the walk still runs, reported as
/// constrained, rather than looking like a clean unguarded success.
struct MountList {
    std::vector<std::string> mounts;
    bool complete{true};
};

/// The mount list for one table read. A failed read gives an EMPTY, incomplete list whatever
/// `mounts` holds (the platform glue passes what it parsed), so the walk reports CONSTRAINED
/// instead of looking like a clean unguarded success.
[[nodiscard]] inline MountList mount_list_from(bool read_ok, std::vector<std::string> mounts) {
    if (!read_ok)
        return {{}, false};
    return {std::move(mounts), true};
}

struct WalkEnv {
    std::function<Clock::time_point()> now = [] {
        return Clock::now();
    };
    std::function<bool()> cancelled = [] {
        return false;
    };
    /// Can the directory be listed? (access(R_OK|X_OK) / a directory_iterator probe.) Asked before
    /// the iterator opens a directory, so an unreadable one is counted, not silently skipped.
    std::function<bool(const fs::path&)> can_enter = [](const fs::path&) {
        return true;
    };
    /// WP06 F55: true = the entry is refused (a reserved agent path). It canonicalises, so it is
    /// asked only AFTER the mount check and the symlink_status classification: for a directory (before
    /// can_enter; a refused one is not descended into and not visited) and for a regular file (before
    /// the visitor). Never asked for a
    /// symlink, a junction, a FIFO, a device, a socket or an entry under a mount. A refused entry is
    /// counted as unreadable.
    std::function<bool(const fs::path&)> is_refused = [](const fs::path&) {
        return false;
    };
    /// Mount points whose subtrees are refused. Empty = no guard.
    std::vector<std::string> network_mounts;
    /// False when the mount table could not be read in full: the list above is then empty or
    /// partial and the walk runs unguarded, which the outcome reports.
    bool mount_table_complete{true};
    /// Adopt a table read: the list AND whether it was read in full.
    void set_mounts(MountList&& m) {
        network_mounts = std::move(m.mounts);
        mount_table_complete = m.complete;
    }
};

/// What the walk found at an entry it hands to a visitor.
enum class EntryKind { directory, regular };

/// A visitor's verdict: none (not a match), match (counts toward max_results, runs the one-entry
/// look-ahead), stop (the visitor's own budget tripped: the walk ends with budget.stop()). A
/// visitor returns stop only after the budget it was handed has tripped (otherwise the walk ends
/// early with reason `none`, as if not cut short), and its `entry` is valid only for that call.
enum class Visit { none, match, stop };

#ifdef __APPLE__
// The walk's dataless guard is the shared one (agents/shared/macos_dataless_off.hpp).
using yuzu::shared::DatalessMaterializationOff;
#endif

/// THE bounded, symlink-safe walker of the plugin: `root` to `max_depth` (root's children are
/// depth 1). The ORDER of the checks is the safety property: the mount check is a string
/// comparison that precedes every call touching the path, and `env.is_refused` (which
/// canonicalises, and so follows a link) is asked only for a directory or regular file that is
/// neither under a mount nor a link. `visit(entry, kind, budget, counters)` is called for a
/// directory AFTER its depth and can_enter decisions were applied (so it may be asked about one
/// that is never opened), and for a regular file; a symlink, junction, FIFO, device, socket or
/// refused entry is counted and never reaches it. search_dir is a thin visitor over this.
template <class VisitFn>
WalkOutcome walk_bounded(const std::string& root, int max_depth, const WalkLimits& limits,
                         const WalkEnv& env, VisitFn visit) {
#ifdef __APPLE__
    const DatalessMaterializationOff dataless_off; // first: it must span the root probe
#endif
    WalkOutcome out;
    out.mount_table_incomplete = !env.mount_table_complete;
    WalkCounters& c = out.c;
    HashBudget budget{limits, env.now, env.cancelled};

    // The root first: a root under a network mount is refused before any syscall names it, and an
    // unreadable root is counted -- skip_permission_denied would otherwise turn it into a clean,
    // empty end iterator.
    if (yuzu::shared::under_network_mount(root, env.network_mounts)) {
        c.skipped_network_mount = 1;
        return out;
    }
    if (!env.can_enter(fs::path{root})) {
        c.skipped_unreadable = 1;
        return out;
    }
    std::error_code ec;
    fs::recursive_directory_iterator it{fs::path{root},
                                        fs::directory_options::skip_permission_denied, ec};
    if (ec) {
        c.skipped_unreadable = 1;
        return out;
    }
    const fs::recursive_directory_iterator end;

    while (it != end) {
        if (!budget.check()) {
            out.stop = budget.stop();
            break;
        }
        if (c.visited >= limits.max_files_visited) {
            out.stop = StopReason::file_cap;
            break;
        }
        ++c.visited;

        const fs::directory_entry& entry = *it;
        const fs::path& path = entry.path();
        Visit verdict = Visit::none;

        // A mount point under a walked directory is refused BEFORE lstat can block on it. With no
        // mount list there is nothing to compare, so the path is not even converted to a string
        // (on MSVC path::string() can throw for a name the ANSI code page cannot hold).
        if (!env.network_mounts.empty() &&
            yuzu::shared::under_network_mount(path.string(), env.network_mounts)) {
            ++c.skipped_network_mount;
            it.disable_recursion_pending();
        } else if (const fs::file_status st = entry.symlink_status(ec); ec) {
            ++c.skipped_unreadable;
            it.disable_recursion_pending();
        } else if (fs::is_symlink(st)
#ifdef _WIN32
                   || st.type() == fs::file_type::junction
#endif
        ) {
            ++c.skipped_symlink;
            it.disable_recursion_pending();
        } else if (fs::is_directory(st)) {
            // The reserved decision (it canonicalises, so it follows links) is asked ONLY for an
            // entry that is neither under a mount nor a link, never before the mount check and the
            // symlink_status classification above. A refused directory is not descended into.
            bool refused_dir = false;
            if (env.is_refused(path)) {
                refused_dir = true;
                ++c.skipped_unreadable;
                it.disable_recursion_pending();
            } else if (it.depth() + 1 >= max_depth) {
                it.disable_recursion_pending();
            } else if (!env.can_enter(path)) {
                ++c.skipped_unreadable;
                it.disable_recursion_pending();
            }
            if (!refused_dir)
                verdict = visit(entry, EntryKind::directory, budget, c);
        } else if (st.type() != fs::file_type::regular) {
            // FIFO, device, socket: never opened (an open of a FIFO can block).
            ++c.skipped_not_regular;
        } else if (env.is_refused(path)) {
            // A refused file is counted as unreadable and never matched.
            ++c.skipped_unreadable;
        } else {
            verdict = visit(entry, EntryKind::regular, budget, c);
        }

        if (verdict == Visit::stop) {
            out.stop = budget.stop();
            break;
        }
        if (verdict == Visit::match && ++out.matches >= limits.max_results) {
            // Stopping at the cap is only honest if nothing is left to look at: look one entry
            // ahead, so exactly `max_results` matches in a fully walked tree is clean.
            it.increment(ec);
            if (ec)
                ++c.skipped_unreadable; // the entry that could not be looked at
            if (ec || it != end)
                out.stop = StopReason::max_results;
            break;
        }

        it.increment(ec);
        if (ec) { // an enumeration error ends the iterator on every STL
            ++c.skipped_unreadable;
            break;
        }
    }
    return out;
}

// -- POSIX directory probe -----------------------------------------------------------------------

#ifndef _WIN32

namespace detail {

/// Set once a Linux kernel (or seccomp profile) refuses openat2, so a host without it pays ONE
/// failed syscall per process rather than one per file. Exposed so a test can force the fallback.
inline std::atomic<bool>& openat2_unavailable() {
    static std::atomic<bool> unavailable{false};
    return unavailable;
}

/// Remember that openat2 cannot be used, and say so once: from here on the open is leaf-only
/// no-follow (a disclosed residual), which an operator debugging a symlink question needs to know.
inline void latch_openat2_unavailable() noexcept {
    // noexcept: the caller may hold a bare descriptor, and a logging failure must not leak it.
    try {
        if (!openat2_unavailable().exchange(true, std::memory_order_relaxed))
            spdlog::debug("files search_dir: openat2 is unavailable; the no-follow open is "
                          "leaf-only from here on");
    } catch (...) {
    }
}

/// open(2) that refuses a symlink in ANY path component where the OS offers that as one call:
/// macOS O_NOFOLLOW_ANY; Linux >= 5.6 openat2(RESOLVE_NO_SYMLINKS). Elsewhere (and on a kernel
/// without openat2) only the leaf is no-follow, so a directory swapped for a link between
/// enumeration and open is a disclosed residual there. A refused symlink is ELOOP.
inline int open_no_follow_any(const char* path, int flags) {
#if defined(__APPLE__)
    return ::open(path, flags | O_NOFOLLOW_ANY);
#elif defined(__linux__) && defined(SYS_openat2)
    if (!openat2_unavailable().load(std::memory_order_relaxed)) {
        // struct open_how, declared locally so an old linux-libc-dev still compiles.
        struct OpenHow {
            std::uint64_t flags;
            std::uint64_t mode;
            std::uint64_t resolve;
        } how{};
        constexpr std::uint64_t kResolveNoSymlinks = 0x04;
        how.flags = static_cast<std::uint64_t>(flags | O_NOFOLLOW);
#ifdef O_LARGEFILE
        // glibc adds O_LARGEFILE to open() only; the raw syscall must ask, or a file over 2 GiB is
        // EOVERFLOW on a 32-bit build.
        how.flags |= static_cast<std::uint64_t>(O_LARGEFILE);
#endif
        how.resolve = kResolveNoSymlinks;
        const long fd = ::syscall(SYS_openat2, AT_FDCWD, path, &how, sizeof(how));
        if (fd >= 0)
            return static_cast<int>(fd);
        // ENOSYS: kernel < 5.6. EINVAL / E2BIG: the how struct is not understood. These say the
        // SYSCALL is unusable. Anything else is a real open error.
        if (errno == EPERM) {
            // EPERM is ambiguous: a seccomp profile that does not know the syscall, or the FILE's
            // own refusal (/proc/kmsg without CAP_SYSLOG, a FUSE file). openat2 differs from open
            // only by RESOLVE_NO_SYMLINKS, whose refusal is ELOOP, so the plain open tells them
            // apart: latch only if it succeeds. A failure is the file's own and keeps its errno.
            const int plain = ::open(path, flags | O_NOFOLLOW);
            if (plain < 0)
                return -1;
            latch_openat2_unavailable();
            return plain;
        }
        if (errno != ENOSYS && errno != EINVAL && errno != E2BIG)
            return -1;
        latch_openat2_unavailable();
    }
    return ::open(path, flags | O_NOFOLLOW);
#else
    return ::open(path, flags | O_NOFOLLOW);
#endif
}

} // namespace detail

/// statfs f_type of a Linux pseudo-filesystem whose "files" are not data: reading one has side
/// effects (/proc/kmsg drains the kernel log), is endless (/proc/<pid>/pagemap) or is a control
/// surface (sysfs, debugfs, cgroups, ...). The values are linux/magic.h's ABI-stable constants as
/// plain numbers (no kernel header needed; the system_hardening plugin does the same).
[[nodiscard]] constexpr bool is_pseudo_fs_magic(std::uint64_t f_type) noexcept {
    switch (f_type) {
    case 0x9fa0:     // PROC_SUPER_MAGIC
    case 0x62656572: // SYSFS_MAGIC
    case 0x64626720: // DEBUGFS_MAGIC
    case 0x74726163: // TRACEFS_MAGIC
    case 0x73636673: // SECURITYFS_MAGIC
    case 0x62656570: // CONFIGFS_MAGIC
    case 0xcafe4a11: // BPF_FS_MAGIC
    case 0x27e0eb:   // CGROUP_SUPER_MAGIC
    case 0x63677270: // CGROUP2_SUPER_MAGIC
    case 0x1cd1:     // DEVPTS_SUPER_MAGIC
    case 0xde5e81e4: // EFIVARFS_MAGIC
    case 0x6165676c: // PSTOREFS_MAGIC
    case 0x6e736673: // NSFS_MAGIC
    case 0x42494e4d: // BINFMTFS_MAGIC
    case 0x19800202: // MQUEUE_MAGIC
        return true;
    default:
        return false;
    }
}

/// Can `dir` be listed? access() answers the permission bits; the no-follow directory open answers
/// everything else the directory iterator will meet -- a macOS TCC or SIP refusal is EPERM, which
/// skip_permission_denied does not swallow and which would end the whole walk at that directory.
/// On Linux a directory on a pseudo-filesystem is refused too (see is_pseudo_fs_magic): the check
/// is on the DIRECTORY, on the descriptor just opened, so it precedes the iterator naming a single
/// child and no file under it is ever opened. A filesystem that cannot be classified is refused
/// (fail-closed); either way the directory is counted unreadable, never silently skipped.
[[nodiscard]] inline bool can_enter_posix(const fs::path& dir) {
    if (::access(dir.c_str(), R_OK | X_OK) != 0)
        return false;
    const yuzu::agent::ScopedFd fd{
        detail::open_no_follow_any(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC)};
    if (!fd)
        return false;
#ifdef __linux__
    struct statfs info{};
    if (::fstatfs(fd.get(), &info) != 0)
        return false;
    // f_type is signed on some ABIs: widen from its unsigned twin so 0xcafe4a11 does not
    // sign-extend.
    using Raw = std::make_unsigned_t<decltype(info.f_type)>;
    if (is_pseudo_fs_magic(static_cast<std::uint64_t>(static_cast<Raw>(info.f_type))))
        return false;
#endif
    return true;
}

#else // _WIN32

/// A drive root this walk refuses before touching it: anything but a fixed disk. UNKNOWN fails
/// closed; REMOVABLE, CDROM, REMOTE and RAMDISK are refused (win_hive_file_guard.hpp refuses
/// `!= DRIVE_FIXED` the same way). NO_ROOT_DIR is the one other answer let through: no such drive
/// exists, so validate_path reports the honest `directory is not accessible` error instead of a
/// network-mount skip that never happened.
[[nodiscard]] inline bool win_root_drive_refused(UINT drive_type) noexcept {
    return drive_type != DRIVE_FIXED && drive_type != DRIVE_NO_ROOT_DIR;
}

#endif // _WIN32

} // namespace yuzu::filesystem::find_by_hash
