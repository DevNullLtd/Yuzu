#pragma once

/**
 * atomic_file_write.hpp — one shared atomic file replace (`yuzu::shared`).
 *
 * Promoted from asset_tags_store.hpp (#232) so every agent-side writer shares
 * one audited implementation. Header-only and logger-free: it returns
 * std::expected, so the lifecycle (create, replace, no leftover temp, mode
 * policy, failure path) is unit-testable without loading any plugin.
 *
 * Write path: sibling `<dest>.tmp.<16 hex>`, the suffix a process-unique
 * random value from `detail::temp_suffix()` (same salt scheme as
 * agents/shared/win_reg_handle.hpp's unique_hive_mount_name()). The temp is
 * created EXCLUSIVELY: POSIX opens it with O_CREAT|O_EXCL|O_NOFOLLOW directly (no
 * ofstream, no separate chmod-after-open window); Windows opens it with
 * `std::ios::noreplace` (C++23 P2467R1; CREATE_NEW semantics). Either way, a file already at the
 * exclusive-create temp path — planted or left over — makes the create FAIL,
 * rather than being followed or overwritten. The guard that removes the temp
 * on a later failure is armed only AFTER that exclusive create succeeds, so a
 * failed create never deletes a path this process did not create. Once
 * written, the temp is renamed over `dest`.
 * Missing parent directories of dest are created first (the asset_tags
 * contract; a no-op for callers that validate or create the parent themselves).
 *
 * Creation mode is policy-dependent (AtomicWriteOptions::owner_only_mode):
 *   - true  (default): POSIX creates the temp at 0600 — no umask window — and
 *     re-asserts 0600 via `fchmod` on the still-open fd (fd-bound, so it
 *     cannot race a writer that unlinked and replanted the temp's path), so
 *     the on-disk mode stays deterministic under an unusual umask. A failed
 *     fchmod is a WriteWarning{mode_reassert_failed}, not a write failure: the
 *     file cannot be wider than 0600 (created at 0600 & ~umask), only narrower.
 *   - false: POSIX creates the temp at 0666 (umask applies) — what the
 *     ofstream-based writers produced — and, when dest already exists as a
 *     regular file, carries its rwx bits (0777 mask) onto the open fd before the
 *     first byte is written, so replacing a file never changes its mode. Owner,
 *     group, ACLs, xattrs, hard links, setuid/setgid/sticky and a symlink at
 *     dest are NOT preserved: rename replaces the inode. A failed carry-over is
 *     a WriteWarning{mode_reassert_failed}.
 * On Windows owner_only_mode has no effect: the DACL is not tightened here
 * (documented follow-up).
 *
 * POSIX call order: [fchmod(fd) carry-over of an existing file's rwx bits, when
 * !owner_only_mode] -> write loop -> fchmod(fd) [owner_only_mode] -> fsync(fd)
 * (F_FULLFSYNC, then fsync, on macOS) -> close(fd) -> rename -> open/fsync/close
 * of the parent directory (same flush).
 *   - A failed file fsync is an IoError (#4727 decision: fsync adopted on
 *     POSIX); the temp is removed.
 *   - A failed parent-directory open, fsync or close is a
 *     WriteWarning{dir_fsync_failed}: the rename is complete but durable only
 *     after the next OS flush.
 * Windows has no flush-by-handle through ofstream. Documented residual: a
 * power loss immediately after a reported success can lose the write there.
 *
 * Orphan temps: the orphan sweep is DECLINED (#4727) — deleting `<dest>.tmp.*`
 * siblings this process did not create contradicts TempFileGuard's arming
 * rule. A leftover temp arises from (a) a write failure AND an unlink failure
 * in the same window, or (b) process death (crash, SIGKILL, power loss)
 * between the exclusive create and the rename — no destructor runs. Each such
 * event leaves at most one random-suffixed temp; there is no bound on
 * accumulation across repeated crashes, which is itself the operator signal.
 *
 * Residual: after the fd closes, the rename still addresses the temp by path,
 * so a writer already inside the destination directory can race it — unlink
 * the temp and replant something else before the rename resolves it. Bounded:
 * the payload this process wrote is never corrupted, no partially-written
 * file ever lands at `dest`, and the next successful write self-heals it.
 * #4723 decision: option 3 — accept and document, with ONE shared
 * implementation (asset_tags, agent_csr, filesystem, tags) so the shape cannot
 * diverge. Declined: O_TMPFILE+linkat (Linux-only) and a pre-write directory
 * ownership/mode check (an agents/core data_dir decision, deferred). The
 * Windows dangling-reparse-point CREATE_NEW question stays open under #4723.
 *
 * HELD-PARENT WRITES (`write_file_atomic_at` and its siblings) take a directory the caller holds open and one
 * leaf name in it, so no path is resolved here and a directory swapped after the caller judged it cannot move
 * the write. Nothing is written or renamed at or after `stop_at`, so a caller that stopped waiting is not
 * followed by a late commit. Their temps follow the orphan rule above.
 *
 * PosixFdOps / `forced_temp_suffix` are TEST SEAMS ONLY: production callers
 * pass neither. The suffix's unpredictability is not itself the security
 * boundary — the boundary is O_CREAT|O_EXCL|O_NOFOLLOW (or noreplace).
 */

#include <fs_read.hpp> // fs_read::FileStamp: the stamp a replace is expected to find

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio> // renameat
#include <expected>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <random>
#include <string>
#include <string_view>
#include <system_error>
#include <type_traits>
#include <utility>

#ifndef _WIN32
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <posix_secure_read.hpp> // mtime_of, ctime_of, detail::is_single_component
#else
#include <win_str.hpp> // NOMINMAX/WIN32_LEAN_AND_MEAN-sanitised <windows.h> (ReplaceFileW)
#include <win_no_reparse_open.hpp> // open_in_dir, rename_in_dir: the held-parent writes
#include <wtf8.hpp>                // a leaf name is WTF-8, as the walker spells it
#include <cstddef>
#include <memory>
#include <sddl.h>
#include <vector>
#endif

namespace yuzu::shared {

/// A failed write; `message` is human-readable and names the path.
struct IoError {
    std::string message;
};

/// A non-fatal condition attached to a SUCCESSFUL write (the file was
/// replaced). Both flags may be set; `message` joins the causes with "; ".
struct WriteWarning {
    std::string message;
    /// fchmod on the open fd failed: the 0600 re-assert (owner_only_mode=true: the file is
    /// never WIDER than 0600, only narrower, even unreadable by the owner) or the existing-dest
    /// mode carry-over (owner_only_mode=false: the file lands at 0666 & ~umask instead of
    /// dest's prior rwx bits)
    bool mode_reassert_failed = false;
    bool dir_fsync_failed = false; ///< rename durable only after the next OS flush
};

#ifndef _WIN32
/// fsync that reaches the medium: on Darwin plain fsync stops at the drive cache, so
/// F_FULLFSYNC is tried first and fsync is the fallback where the volume rejects it (same
/// shape as server/core/src/key_provider.cpp).
inline int durable_fsync(int fd) noexcept {
#ifdef __APPLE__
    if (::fcntl(fd, F_FULLFSYNC) == 0)
        return 0;
#endif
    return ::fsync(fd);
}

/// Syscall seam (#4726): lets a test observe call order and inject failures.
struct PosixFdOps {
    int (*open)(const char*, int, mode_t) = [](const char* p, int f, mode_t m) {
        return ::open(p, f, m);
    };
    int (*fsync)(int) = &durable_fsync;
    int (*fchmod)(int, mode_t) = &::fchmod;
    int (*close)(int) = &::close;
    // The held-parent writes only.
    int (*openat)(int, const char*, int, mode_t) = [](int d, const char* n, int f, mode_t m) {
        return ::openat(d, n, f, m);
    };
    int (*fstatat)(int, const char*, struct stat*, int) = [](int d, const char* n, struct stat* st,
                                                             int f) { return ::fstatat(d, n, st, f); };
    ssize_t (*write)(int, const void*, std::size_t) = &::write;
    int (*renameat)(int, const char*, int, const char*) = &::renameat;
    int (*unlinkat)(int, const char*, int) = &::unlinkat;
    int (*mkdirat)(int, const char*, mode_t) = &::mkdirat;
    std::chrono::steady_clock::time_point (*now)() = [] { return std::chrono::steady_clock::now(); };
};
inline constexpr PosixFdOps kRealFdOps{};
#else
struct PosixFdOps; // POSIX-only; the pointer in AtomicWriteOptions stays unused here
#endif

/// What a held-parent write did. Only `written` and `partial` changed the target.
enum class WriteOutcome : std::uint8_t {
    written,
    partial,
    not_committed,  ///< the stop point came first
    target_changed, ///< the target is not the file the caller read
    exists,
    not_found,
    link,
    not_regular,
    mount_refused,
    permission_denied,
    invalid,
    io,
    unsupported,
};

[[nodiscard]] constexpr std::string_view to_token(WriteOutcome o) noexcept {
    constexpr std::string_view kTokens[] = {
        "written",           "partial",   "not_committed", "target_changed", "exists",
        "not_found",         "link",      "not_regular",   "mount_refused",  "permission_denied",
        "invalid",           "io",        "unsupported"};
    static_assert(std::size(kTokens) == static_cast<std::size_t>(WriteOutcome::unsupported) + 1);
    return kTokens[static_cast<std::size_t>(o)];
}

struct HeldWriteOptions {
    /// Replace only: the stamp the leaf must still carry, compared before the temp is created and
    /// again before the rename.
    std::optional<fs_read::FileStamp> expect{};
    bool create{true}; ///< without `expect`: whether an absent leaf may be created
    std::chrono::steady_clock::time_point stop_at{std::chrono::steady_clock::time_point::max()};
    const PosixFdOps* fd_ops{nullptr}; ///< TEST SEAM; nullptr = real syscalls
#ifdef _WIN32
    /// The stamp of an open handle as the content read takes it (fs_walk_win.hpp, content_stamp).
    /// Without it an `expect` never matches.
    std::optional<fs_read::FileStamp> (*stamp)(void*){nullptr};
#endif
};

struct HeldWrite {
    WriteOutcome outcome{WriteOutcome::io};
    std::uint64_t bytes_written{0}; ///< how many bytes this call put in the target (append: its separator too)
    std::uint64_t size{0};          ///< the target's size after the write
    std::optional<WriteWarning> warning{};
    std::string name{}; ///< make_temp_at: the name it created
};

struct AtomicWriteOptions {
    bool owner_only_mode = true;           ///< POSIX 0600 (true) vs 0666 under umask (false)
    std::string_view forced_temp_suffix{}; ///< TEST SEAM, POSIX-tested only; empty = random
    const PosixFdOps* fd_ops = nullptr;    ///< TEST SEAM; nullptr = real syscalls
};

namespace detail {

/// A process-unique, cross-process-unpredictable 16-hex-digit suffix for a
/// staging temp name: a one-time random_device base XORed with a monotonic
/// atomic counter, so it is unique within the process and unpredictable
/// across processes without depending solely on random_device entropy.
inline std::string temp_suffix() {
    static constexpr char kHex[] = "0123456789abcdef";
    static const std::uint64_t base = [] {
        std::random_device rd;
        return (static_cast<std::uint64_t>(rd()) << 32) ^ rd();
    }();
    static std::atomic<std::uint64_t> counter{0};
    std::uint64_t v = base ^ counter.fetch_add(1, std::memory_order_relaxed);
    std::string s;
    for (int i = 0; i < 16; ++i) {
        s += kHex[v & 0xFU];
        v >>= 4;
    }
    return s;
}

/// Removes the staged temp file on every exit path until dismissed (after
/// the rename has consumed it). Constructed by the caller only AFTER the
/// exclusive create of that path has succeeded — never before: a failed
/// exclusive create means something is already at that path (planted or
/// left over) that this process did not create, and must never be deleted.
class TempFileGuard {
public:
    // Holds a reference, not a copy: constructing the guard right after the exclusive create
    // must not allocate, or a bad_alloc there would orphan the temp the create just made.
    // The caller's tmp outlives the guard.
    explicit TempFileGuard(const std::filesystem::path& p) noexcept : path_(p) {}
    TempFileGuard(const TempFileGuard&) = delete;
    TempFileGuard& operator=(const TempFileGuard&) = delete;
    ~TempFileGuard() {
        if (armed_) {
            std::error_code ec;
            std::filesystem::remove(path_, ec);
        }
    }
    void dismiss() noexcept { armed_ = false; }

private:
    const std::filesystem::path& path_;
    bool armed_{true};
};

#ifndef _WIN32
/// Owns an open descriptor so an allocation that throws between open and the
/// explicit close cannot leak it. close() routes through the injected seam and
/// disowns the fd (the destructor then does nothing).
/// Not yuzu::agent::ScopedFd: agents/shared is a zero-dependency leaf
/// (docs/cpp-conventions.md, 'What belongs in agents/shared/') and cannot
/// include agents/core, and close() must route through the injected PosixFdOps
/// seam so the #4726 ordering test can observe it.
class FdOwner {
public:
    FdOwner(const PosixFdOps& ops, int fd) noexcept : ops_(ops), fd_(fd) {}
    FdOwner(const FdOwner&) = delete;
    FdOwner& operator=(const FdOwner&) = delete;
    ~FdOwner() {
        if (fd_ >= 0)
            ops_.close(fd_);
    }
    [[nodiscard]] int get() const noexcept { return fd_; }
    [[nodiscard]] int close() noexcept {
        const int fd = fd_;
        fd_ = -1;
        return ops_.close(fd);
    }

private:
    const PosixFdOps& ops_;
    int fd_;
};
#endif

} // namespace detail

/// Atomically replace `dest` with `bytes` (exclusive-create temp + rename).
/// On success the value is an optional WriteWarning (engaged only when the
/// file was replaced but a hardening step failed — see the banner). The temp is
/// removed on every failure path this process survives (best effort: see the
/// banner for the unlink-failure and process-death orphan sources).
[[nodiscard]] inline std::expected<std::optional<WriteWarning>, IoError>
write_file_atomic(const std::filesystem::path& dest, std::string_view bytes,
                  const AtomicWriteOptions& opts = {}) {
    namespace fs = std::filesystem;

    std::error_code ec;
    const auto parent = dest.parent_path();
    if (!parent.empty()) {
        fs::create_directories(parent, ec);
        if (ec)
            return std::unexpected(
                IoError{"cannot create directory " + parent.string() + ": " + ec.message()});
        if (!fs::is_directory(parent, ec))
            return std::unexpected(IoError{"not a directory: " + parent.string()});
    }

    fs::path tmp = dest;
    tmp += ".tmp.";
    tmp += opts.forced_temp_suffix.empty() ? detail::temp_suffix()
                                           : std::string(opts.forced_temp_suffix);

    // Armed only once the exclusive create below has actually created this file.
    std::optional<detail::TempFileGuard> temp_guard;

    // Declared before the platform block so the POSIX block can set it on the
    // open fd, before the fd closes and the temp can only be addressed by path.
    std::optional<WriteWarning> warning;

#ifndef _WIN32
    const PosixFdOps& ops = opts.fd_ops ? *opts.fd_ops : kRealFdOps;
    {
        const int raw = ops.open(tmp.c_str(), O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC | O_NOFOLLOW,
                                 opts.owner_only_mode ? 0600 : 0666);
        if (raw < 0)
            return std::unexpected(
                IoError{"cannot create " + tmp.string() + ": " + std::strerror(errno)});
        detail::FdOwner file(ops, raw); // before any allocation that can throw
        const int fd = file.get();
        temp_guard.emplace(tmp);

        // owner_only_mode=false replacing an EXISTING regular file: carry its rwx bits onto the
        // temp (fd-bound, before any byte lands) so a 0755 script keeps +x and a 0600 file is not
        // widened to the umask default. See the banner for what is not preserved.
        if (!opts.owner_only_mode) {
            struct stat st{};
            if (::stat(dest.c_str(), &st) == 0 && S_ISREG(st.st_mode) &&
                ops.fchmod(fd, st.st_mode & 0777) != 0) {
                warning = WriteWarning{"could not carry the mode of " + dest.string() + " onto " +
                                           tmp.string() + ": " + std::strerror(errno),
                                       true, false};
            }
        }

        const char* p = bytes.data();
        std::size_t remaining = bytes.size();
        bool ok = true;
        std::string fail = "write to " + tmp.string() + " failed";
        while (remaining > 0) {
            const ssize_t n = ::write(fd, p, remaining);
            if (n < 0) {
                if (errno == EINTR)
                    continue; // interrupted before any byte written -- retry
                ok = false;
                break;
            }
            if (n == 0) {
                ok = false;
                break;
            }
            p += n;
            remaining -= static_cast<std::size_t>(n);
        }
        // Re-assert 0600 on the still-open fd BEFORE the fsync so the mode is persisted
        // with the data (fd-bound, see banner).
        if (ok && opts.owner_only_mode && ops.fchmod(fd, S_IRUSR | S_IWUSR) != 0) {
            warning = WriteWarning{
                "could not restrict " + tmp.string() + " to 0600: " + std::strerror(errno), true,
                false};
        }
        // Flush file data before the rename can publish it (#4727: adopted).
        if (ok && ops.fsync(fd) != 0) {
            ok = false;
            fail = "fsync of " + tmp.string() + " failed: " + std::strerror(errno);
        }
        if (file.close() != 0 && ok) {
            ok = false;
            fail = "close of " + tmp.string() + " failed: " + std::strerror(errno);
        }
        if (!ok)
            return std::unexpected(IoError{std::move(fail)});
    }
#else
    {
        // First use of std::ios::noreplace (P2467R1) in this codebase, and its
        // exclusive-create behavior on real MSVC is unverified from this host (no
        // Windows toolchain available here) -- tracked for real-hardware
        // verification alongside issue #4723's Windows dangling-symlink question.
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc | std::ios::noreplace);
        if (!out)
            return std::unexpected(IoError{"cannot create " + tmp.string() + " for writing"});
        temp_guard.emplace(tmp);

        out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
        out.flush();
        out.close();
        if (!out)
            return std::unexpected(IoError{"write to " + tmp.string() + " failed"});
    }
    // fs::rename can fail if dest is open; ReplaceFileW first when it exists (#1681).
    // path::c_str() is the native wchar_t* on Windows: no code-page round trip (XP-2).
    if (fs::exists(dest, ec) &&
        ReplaceFileW(dest.c_str(), tmp.c_str(), nullptr, 0, nullptr, nullptr)) {
        temp_guard->dismiss();
        return warning;
    }
#endif

    std::error_code rename_ec;
    fs::rename(tmp, dest, rename_ec);
    if (rename_ec)
        return std::unexpected(IoError{"cannot rename " + tmp.string() + " over " + dest.string() +
                                       ": " + rename_ec.message()});
    temp_guard->dismiss();

#ifndef _WIN32
    // Make the rename itself durable; failure is a warning, never an error.
    {
        const std::string dir = parent.empty() ? "." : parent.string();
        std::string why;
        const int draw = ops.open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
        if (draw < 0) {
            why = "cannot open " + dir + ": " + std::strerror(errno);
        } else {
            detail::FdOwner dfd(ops, draw);
            if (ops.fsync(dfd.get()) != 0)
                why = "fsync of " + dir + " failed: " + std::strerror(errno);
            if (dfd.close() != 0) {
                if (!why.empty())
                    why += "; ";
                why += "close of " + dir + " failed: " + std::strerror(errno);
            }
        }
        if (!why.empty()) {
            if (!warning)
                warning.emplace();
            if (!warning->message.empty())
                warning->message += "; ";
            warning->message += why;
            warning->dir_fsync_failed = true;
        }
    }
#endif
    return warning;
}

#ifndef _WIN32
namespace detail {

/// The outcome a failed call on the leaf or on a temp answers.
[[nodiscard]] inline WriteOutcome outcome_of_errno(int err) noexcept {
    switch (err) {
    case ENOENT:
        return WriteOutcome::not_found;
    case EACCES:
    case EPERM:
    case EROFS:
        return WriteOutcome::permission_denied;
    case ELOOP:
        return WriteOutcome::link;
    case EEXIST:
        return WriteOutcome::exists;
    case EISDIR:
    case ENXIO: // a FIFO opened for writing with no reader
        return WriteOutcome::not_regular;
    case EINVAL:
    case ENAMETOOLONG:
        return WriteOutcome::invalid;
    default:
        return WriteOutcome::io;
    }
}

[[nodiscard]] inline bool is_leaf_name(const std::string& leaf) noexcept {
    return leaf.find('\0') == std::string::npos && is_single_component(leaf.c_str());
}

/// The stamp a content read takes of an open descriptor (fs_walk_posix.hpp, content_stamp), from a
/// stat of the name.
[[nodiscard]] inline fs_read::FileStamp stamp_of(const struct stat& st) noexcept {
    const struct timespec mt = mtime_of(st);
    const struct timespec ct = ctime_of(st);
    return {static_cast<std::uint64_t>(
                static_cast<std::make_unsigned_t<decltype(st.st_dev)>>(st.st_dev)),
            static_cast<std::uint64_t>(st.st_ino),
            static_cast<std::uint64_t>(st.st_size),
            static_cast<std::int64_t>(mt.tv_sec),
            static_cast<std::int64_t>(mt.tv_nsec),
            static_cast<std::int64_t>(ct.tv_sec),
            static_cast<std::int64_t>(ct.tv_nsec)};
}

/// The leaf as the directory holds it against what the options allow: `written` means the write may
/// go on. `st` is filled when a leaf is there (`present`).
[[nodiscard]] inline WriteOutcome judge_leaf(const PosixFdOps& ops, int parent,
                                             const std::string& leaf, const HeldWriteOptions& opts,
                                             struct stat& st, bool& present) noexcept {
    present = ops.fstatat(parent, leaf.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0;
    if (!present) {
        if (errno != ENOENT)
            return outcome_of_errno(errno);
        if (opts.expect)
            return WriteOutcome::target_changed;
        return opts.create ? WriteOutcome::written : WriteOutcome::not_found;
    }
    if (opts.expect)
        return S_ISREG(st.st_mode) && stamp_of(st) == *opts.expect ? WriteOutcome::written
                                                                   : WriteOutcome::target_changed;
    if (S_ISLNK(st.st_mode))
        return WriteOutcome::link;
    return S_ISREG(st.st_mode) ? WriteOutcome::written : WriteOutcome::not_regular;
}

/// Writes `bytes` in chunks, the stop point read before each. `done` counts what reached the file.
[[nodiscard]] inline WriteOutcome write_chunks(const PosixFdOps& ops, int fd, std::string_view bytes,
                                               std::chrono::steady_clock::time_point stop_at,
                                               std::uint64_t& done) noexcept {
    constexpr std::size_t kChunk = std::size_t{1} << 20;
    while (done < bytes.size()) {
        if (ops.now() >= stop_at)
            return WriteOutcome::not_committed;
        const auto at = static_cast<std::size_t>(done);
        const ssize_t n = ops.write(fd, bytes.data() + at, std::min(kChunk, bytes.size() - at));
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return n < 0 ? outcome_of_errno(errno) : WriteOutcome::io;
        done += static_cast<std::uint64_t>(n);
    }
    return WriteOutcome::written;
}

/// Removes `name` from the held directory unless dismissed. Built only after this process's
/// exclusive create of that name succeeded (see TempFileGuard). `flags` are unlinkat's
/// (AT_REMOVEDIR for a directory); a removal that fails clears `*removed` when it is given.
class EntryGuard {
public:
    EntryGuard(const PosixFdOps& ops, int parent, const std::string& name, int flags = 0,
               bool* removed = nullptr) noexcept
        : ops_(ops), parent_(parent), name_(name), flags_(flags), removed_(removed) {}
    EntryGuard(const EntryGuard&) = delete;
    EntryGuard& operator=(const EntryGuard&) = delete;
    ~EntryGuard() {
        if (armed_ && ops_.unlinkat(parent_, name_.c_str(), flags_) != 0 && removed_ != nullptr)
            *removed_ = false;
    }
    void dismiss() noexcept { armed_ = false; }

private:
    const PosixFdOps& ops_;
    int parent_;
    const std::string& name_;
    int flags_;
    bool* removed_;
    bool armed_{true};
};

/// Makes a change of names in the held directory durable; a failure is a warning, never an error.
inline void flush_parent(const PosixFdOps& ops, int parent, std::optional<WriteWarning>& warning) {
    const int raw = ops.openat(parent, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    bool ok = raw >= 0;
    if (ok) {
        FdOwner dir(ops, raw);
        ok = ops.fsync(dir.get()) == 0;
        // floor-ok: FdOwner (close() result is the write's durability check)
        ok = dir.close() == 0 && ok;
    }
    if (ok)
        return;
    if (!warning)
        warning.emplace();
    warning->dir_fsync_failed = true;
}

} // namespace detail

/// Atomically replace, or create, `leaf` in the held directory `parent`: an exclusive temp beside
/// it, the bytes in chunks, a flush, the rename, a flush of the directory. A temp that replaces a
/// file is created owner-only and given that file's rwx bits before its first byte; bits that
/// cannot be set fail the write. Every failure up to and including the rename leaves the old file
/// whole and no temp. After the rename the answer is `written`, a directory flush that failed
/// being its warning.
[[nodiscard]] inline HeldWrite write_file_atomic_at(int parent, const std::string& leaf,
                                                    std::string_view bytes,
                                                    const HeldWriteOptions& opts = {}) {
    const PosixFdOps& ops = opts.fd_ops ? *opts.fd_ops : kRealFdOps;
    if (!detail::is_leaf_name(leaf))
        return {.outcome = WriteOutcome::invalid};
    struct stat st{};
    bool present = false;
    if (const auto o = detail::judge_leaf(ops, parent, leaf, opts, st, present);
        o != WriteOutcome::written)
        return {.outcome = o};
    if (ops.now() >= opts.stop_at)
        return {.outcome = WriteOutcome::not_committed};

    const std::string tmp = leaf + ".tmp." + detail::temp_suffix();
    std::optional<WriteWarning> warning;
    const int raw = ops.openat(parent, tmp.c_str(),
                               O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC | O_NOFOLLOW,
                               present ? 0600 : 0666);
    if (raw < 0)
        return {.outcome = detail::outcome_of_errno(errno)};
    detail::FdOwner file(ops, raw);
    detail::EntryGuard temp(ops, parent, tmp);
    if (present && ops.fchmod(file.get(), st.st_mode & 0777) != 0)
        return {.outcome = detail::outcome_of_errno(errno)};
    std::uint64_t done = 0;
    if (const auto o = detail::write_chunks(ops, file.get(), bytes, opts.stop_at, done);
        o != WriteOutcome::written)
        return {.outcome = o};
    // floor-ok: FdOwner (close() result is the write's durability check)
    if (ops.fsync(file.get()) != 0 || file.close() != 0)
        return {.outcome = WriteOutcome::io};
    if (const auto o = detail::judge_leaf(ops, parent, leaf, opts, st, present);
        o != WriteOutcome::written)
        return {.outcome = o};
    if (ops.now() >= opts.stop_at)
        return {.outcome = WriteOutcome::not_committed};
    if (ops.renameat(parent, tmp.c_str(), parent, leaf.c_str()) != 0)
        return {.outcome = detail::outcome_of_errno(errno)};
    temp.dismiss();
    detail::flush_parent(ops, parent, warning);
    return {.outcome = WriteOutcome::written,
            .bytes_written = bytes.size(),
            .size = bytes.size(),
            .warning = std::move(warning)};
}

/// Appends `bytes` to the existing regular file `leaf`, a '\n' first when `newline` is set and the
/// file is neither empty nor ends in one. Not atomic: the stop point is read once, before the first
/// byte, and a failure after a byte reached the file is `partial` with the count that did.
[[nodiscard]] inline HeldWrite append_at(int parent, const std::string& leaf,
                                         std::string_view bytes, bool newline,
                                         const HeldWriteOptions& opts = {}) {
    const PosixFdOps& ops = opts.fd_ops ? *opts.fd_ops : kRealFdOps;
    if (!detail::is_leaf_name(leaf))
        return {.outcome = WriteOutcome::invalid};
    // O_NONBLOCK: a FIFO swapped in at the name is answered, never waited on.
    const int raw = ops.openat(parent, leaf.c_str(),
                               (newline ? O_RDWR : O_WRONLY) | O_APPEND | O_NOFOLLOW | O_NONBLOCK |
                                   O_NOCTTY | O_CLOEXEC,
                               0);
    if (raw < 0)
        return {.outcome = detail::outcome_of_errno(errno)};
    detail::FdOwner file(ops, raw);
    struct stat st{};
    if (::fstat(raw, &st) != 0)
        return {.outcome = WriteOutcome::io};
    if (!S_ISREG(st.st_mode))
        return {.outcome = WriteOutcome::not_regular};
    char last = '\n';
    if (newline && st.st_size > 0 && ::pread(raw, &last, 1, st.st_size - 1) != 1)
        return {.outcome = WriteOutcome::io};
    if (ops.now() >= opts.stop_at)
        return {.outcome = WriteOutcome::not_committed};

    constexpr auto kNever = std::chrono::steady_clock::time_point::max();
    std::uint64_t separator = 0;
    std::uint64_t done = 0;
    WriteOutcome o = last == '\n' ? WriteOutcome::written
                                  : detail::write_chunks(ops, raw, "\n", kNever, separator);
    if (o == WriteOutcome::written)
        o = detail::write_chunks(ops, raw, bytes, kNever, done);
    // floor-ok: FdOwner (close() result is the write's durability check)
    if (o == WriteOutcome::written && (ops.fsync(raw) != 0 || file.close() != 0))
        o = WriteOutcome::io;
    if (o != WriteOutcome::written && separator + done > 0)
        o = WriteOutcome::partial;
    return {.outcome = o,
            .bytes_written = separator + done,
            .size = static_cast<std::uint64_t>(st.st_size) + separator + done};
}

/// Creates `leaf`, which must not exist, with `bytes`. The new file is removed again unless the
/// write and the flush completed. With `opts.create` false nothing is created: the answer is
/// `exists` or `not_found`.
[[nodiscard]] inline HeldWrite create_file_exclusive_at(int parent, const std::string& leaf,
                                                        std::string_view bytes,
                                                        const HeldWriteOptions& opts = {}) {
    const PosixFdOps& ops = opts.fd_ops ? *opts.fd_ops : kRealFdOps;
    if (!detail::is_leaf_name(leaf))
        return {.outcome = WriteOutcome::invalid};
    if (!opts.create) {
        struct stat st{};
        if (ops.fstatat(parent, leaf.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0)
            return {.outcome = WriteOutcome::exists};
        return {.outcome = detail::outcome_of_errno(errno)};
    }
    if (ops.now() >= opts.stop_at)
        return {.outcome = WriteOutcome::not_committed};
    const int raw = ops.openat(parent, leaf.c_str(),
                               O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC | O_NOFOLLOW, 0666);
    if (raw < 0)
        return {.outcome = detail::outcome_of_errno(errno)};
    detail::FdOwner file(ops, raw);
    detail::EntryGuard made(ops, parent, leaf);
    std::uint64_t done = 0;
    if (const auto o = detail::write_chunks(ops, raw, bytes, opts.stop_at, done);
        o != WriteOutcome::written)
        return {.outcome = o};
    // floor-ok: FdOwner (close() result is the write's durability check)
    if (ops.fsync(raw) != 0 || file.close() != 0)
        return {.outcome = WriteOutcome::io};
    made.dismiss();
    std::optional<WriteWarning> warning;
    detail::flush_parent(ops, parent, warning);
    return {.outcome = WriteOutcome::written,
            .bytes_written = bytes.size(),
            .size = bytes.size(),
            .warning = std::move(warning)};
}

/// Creates a new empty file (0600) or directory (0700) named `prefix`, a random part and `suffix`;
/// `name` carries it. With `keep` false it is removed again before the answer, and a removal that
/// fails is `io`.
[[nodiscard]] inline HeldWrite make_temp_at(int parent, const std::string& prefix,
                                            const std::string& suffix, bool directory, bool keep,
                                            const HeldWriteOptions& opts = {}) {
    const PosixFdOps& ops = opts.fd_ops ? *opts.fd_ops : kRealFdOps;
    std::string name = prefix + detail::temp_suffix() + suffix;
    if (!detail::is_leaf_name(name))
        return {.outcome = WriteOutcome::invalid};
    if (ops.now() >= opts.stop_at)
        return {.outcome = WriteOutcome::not_committed};
    bool removed = true;
    {
        const int raw = directory
                            ? ops.mkdirat(parent, name.c_str(), 0700)
                            : ops.openat(parent, name.c_str(),
                                         O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (raw < 0)
            return {.outcome = detail::outcome_of_errno(errno)};
        detail::EntryGuard made(ops, parent, name, directory ? AT_REMOVEDIR : 0, &removed);
        const detail::FdOwner file(ops, directory ? -1 : raw);
        if (keep)
            made.dismiss();
    }
    if (!removed)
        return {.outcome = WriteOutcome::io};
    return {.outcome = WriteOutcome::written, .name = std::move(name)};
}
#else
namespace detail {

[[nodiscard]] inline std::optional<std::wstring> wide_leaf(const std::string& leaf) {
    const auto units = wtf8::utf16_from_wtf8(leaf);
    if (!units)
        return std::nullopt;
    std::wstring out(units->begin(), units->end());
    if (!yuzu::win::is_single_name(out))
        return std::nullopt;
    return out;
}

/// The outcome a refused NT call on the leaf or on a temp answers.
[[nodiscard]] inline WriteOutcome outcome_of_status(NTSTATUS status) noexcept {
    switch (static_cast<unsigned long>(status)) {
    case 0xC0000034UL: // object name not found
    case 0xC000003AUL: // object path not found
        return WriteOutcome::not_found;
    case 0xC0000022UL: // access denied
    case 0xC0000043UL: // sharing violation
    case 0xC00000A2UL: // media write protected
    case 0xC0000121UL: // cannot delete
        return WriteOutcome::permission_denied;
    case 0xC000050BUL: // reparse point encountered
        return WriteOutcome::link;
    case 0xC0000035UL: // object name collision
        return WriteOutcome::exists;
    case 0xC00000BAUL: // file is a directory
        return WriteOutcome::not_regular;
    case 0xC0000033UL: // object name invalid
    case 0xC0000106UL: // name too long
        return WriteOutcome::invalid;
    default:
        return WriteOutcome::io;
    }
}

/// The POSIX judge_leaf rule. `held` keeps the attribute-only probe of a leaf that is there.
[[nodiscard]] inline WriteOutcome judge_leaf(HANDLE parent, const std::wstring& leaf,
                                             const HeldWriteOptions& opts,
                                             yuzu::win::NoReparseHandle& held) {
    using namespace yuzu::win;
    namespace nt = yuzu::win::no_reparse_detail;
    auto probe = open_in_dir(parent, leaf, FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                             FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nt::kFileOpen,
                             nt::kFileOpenReparsePoint | nt::kFileSynchronousIoNonalert);
    if (probe.status == NoReparseOpen::absent) {
        if (opts.expect)
            return WriteOutcome::target_changed;
        return opts.create ? WriteOutcome::written : WriteOutcome::not_found;
    }
    if (probe.status != NoReparseOpen::ok)
        return outcome_of_status(probe.nt_status);
    held = std::move(probe.file);
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(held.get(), &info))
        return WriteOutcome::io;
    const bool link = (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    const bool plain = !link && (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0;
    if (opts.expect)
        return plain && opts.stamp && opts.stamp(held.get()) == *opts.expect
                   ? WriteOutcome::written
                   : WriteOutcome::target_changed;
    if (link)
        return WriteOutcome::link;
    return plain ? WriteOutcome::written : WriteOutcome::not_regular;
}

/// Writes `bytes` in chunks, the stop point read before each. `done` counts what reached the file.
[[nodiscard]] inline WriteOutcome write_chunks(HANDLE file, std::string_view bytes,
                                               std::chrono::steady_clock::time_point stop_at,
                                               std::uint64_t& done) noexcept {
    constexpr std::size_t kChunk = std::size_t{1} << 20;
    while (done < bytes.size()) {
        if (std::chrono::steady_clock::now() >= stop_at)
            return WriteOutcome::not_committed;
        const auto at = static_cast<std::size_t>(done);
        DWORD n = 0;
        if (!WriteFile(file, bytes.data() + at,
                       static_cast<DWORD>(std::min(kChunk, bytes.size() - at)), &n, nullptr) ||
            n == 0)
            return WriteOutcome::io;
        done += n;
    }
    return WriteOutcome::written;
}

/// Deletes the file behind `file` (DELETE access) unless dismissed: by handle, no name resolved. A
/// delete that fails clears `*deleted` when it is given.
class DeleteGuard {
public:
    explicit DeleteGuard(HANDLE file, bool* deleted = nullptr) noexcept
        : file_(file), deleted_(deleted) {}
    DeleteGuard(const DeleteGuard&) = delete;
    DeleteGuard& operator=(const DeleteGuard&) = delete;
    ~DeleteGuard() {
        if (file_ != nullptr) {
            FILE_DISPOSITION_INFO gone{};
            gone.DeleteFile = TRUE;
            if (!SetFileInformationByHandle(file_, FileDispositionInfo, &gone, sizeof(gone)) &&
                deleted_ != nullptr)
                *deleted_ = false;
        }
    }
    void dismiss() noexcept { file_ = nullptr; }

private:
    HANDLE file_;
    bool* deleted_;
};

/// The Windows form of the mode carry-over: the DACL of `leaf` goes onto `to` (WRITE_DAC) as it
/// is. False when it could not be read or set.
[[nodiscard]] inline bool carry_dacl(HANDLE parent, const std::wstring& leaf, HANDLE to) {
    namespace nt = yuzu::win::no_reparse_detail;
    const auto from = yuzu::win::open_in_dir(
        parent, leaf, READ_CONTROL | SYNCHRONIZE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nt::kFileOpen,
        nt::kFileOpenReparsePoint | nt::kFileSynchronousIoNonalert);
    if (from.status != yuzu::win::NoReparseOpen::ok)
        return false;
    DWORD need = 0;
    GetKernelObjectSecurity(from.file.get(), DACL_SECURITY_INFORMATION, nullptr, 0, &need);
    if (need == 0)
        return false;
    std::vector<std::byte> sd(need);
    return GetKernelObjectSecurity(from.file.get(), DACL_SECURITY_INFORMATION, sd.data(), need,
                                   &need) &&
           SetKernelObjectSecurity(to, DACL_SECURITY_INFORMATION, sd.data());
}

} // namespace detail

/// The Windows leg of write_file_atomic_at: `parent` is a held directory HANDLE; the temp is
/// created, written, flushed and renamed relative to it, shared with no other open, and given the
/// DACL of the file it replaces before its first byte. The POSIX leg's outcomes and stop point.
[[nodiscard]] inline HeldWrite write_file_atomic_at(void* parent, const std::string& leaf,
                                                    std::string_view bytes,
                                                    const HeldWriteOptions& opts = {}) {
    namespace nt = yuzu::win::no_reparse_detail;
    const auto name = detail::wide_leaf(leaf);
    if (!name)
        return {.outcome = WriteOutcome::invalid};
    yuzu::win::NoReparseHandle old;
    if (const auto o = detail::judge_leaf(parent, *name, opts, old); o != WriteOutcome::written)
        return {.outcome = o};
    if (std::chrono::steady_clock::now() >= opts.stop_at)
        return {.outcome = WriteOutcome::not_committed};

    const std::string suffix = detail::temp_suffix();
    const std::wstring tmp = *name + L".tmp." + std::wstring(suffix.begin(), suffix.end());
    const auto created = yuzu::win::open_in_dir(
        parent, tmp, FILE_GENERIC_WRITE | DELETE | WRITE_DAC | SYNCHRONIZE, 0,
        nt::kFileCreate, nt::kFileNonDirectoryFile | nt::kFileSynchronousIoNonalert);
    if (created.status != yuzu::win::NoReparseOpen::ok)
        return {.outcome = detail::outcome_of_status(created.nt_status)};
    const HANDLE file = created.file.get();
    detail::DeleteGuard temp(file);
    std::optional<WriteWarning> warning;
    if (old.get() != INVALID_HANDLE_VALUE && !detail::carry_dacl(parent, *name, file))
        return {.outcome = WriteOutcome::io};
    std::uint64_t done = 0;
    if (const auto o = detail::write_chunks(file, bytes, opts.stop_at, done);
        o != WriteOutcome::written)
        return {.outcome = o};
    if (!FlushFileBuffers(file))
        return {.outcome = WriteOutcome::io};
    if (const auto o = detail::judge_leaf(parent, *name, opts, old); o != WriteOutcome::written)
        return {.outcome = o};
    old = {}; // a volume with no POSIX rename refuses to replace a file that is held open
    if (std::chrono::steady_clock::now() >= opts.stop_at)
        return {.outcome = WriteOutcome::not_committed};
    if (const NTSTATUS s = yuzu::win::rename_in_dir(file, parent, *name); s < 0)
        return {.outcome = detail::outcome_of_status(s)};
    temp.dismiss();
    if (!FlushFileBuffers(file)) // the renamed file's own metadata
        warning.emplace().dir_fsync_failed = true;
    return {.outcome = WriteOutcome::written,
            .bytes_written = bytes.size(),
            .size = bytes.size(),
            .warning = std::move(warning)};
}

/// The Windows leg of append_at.
[[nodiscard]] inline HeldWrite append_at(void* parent, const std::string& leaf,
                                         std::string_view bytes, bool newline,
                                         const HeldWriteOptions& opts = {}) {
    namespace nt = yuzu::win::no_reparse_detail;
    const auto name = detail::wide_leaf(leaf);
    if (!name)
        return {.outcome = WriteOutcome::invalid};
    // FILE_APPEND_DATA without FILE_WRITE_DATA: every write lands at the end of the file.
    const auto opened = yuzu::win::open_in_dir(
        parent, *name,
        FILE_APPEND_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE | (newline ? FILE_READ_DATA : 0),
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nt::kFileOpen,
        nt::kFileNonDirectoryFile | nt::kFileOpenReparsePoint | nt::kFileSynchronousIoNonalert);
    if (opened.status != yuzu::win::NoReparseOpen::ok)
        return {.outcome = detail::outcome_of_status(opened.nt_status)};
    const HANDLE file = opened.file.get();
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(file, &info))
        return {.outcome = WriteOutcome::io};
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
        return {.outcome = WriteOutcome::link};
    const std::uint64_t old =
        (static_cast<std::uint64_t>(info.nFileSizeHigh) << 32) | info.nFileSizeLow;
    char last = '\n';
    if (newline && old > 0) {
        OVERLAPPED at{};
        at.Offset = static_cast<DWORD>(old - 1);
        at.OffsetHigh = static_cast<DWORD>((old - 1) >> 32);
        DWORD n = 0;
        if (!ReadFile(file, &last, 1, &n, &at) || n != 1)
            return {.outcome = WriteOutcome::io};
    }
    if (std::chrono::steady_clock::now() >= opts.stop_at)
        return {.outcome = WriteOutcome::not_committed};

    constexpr auto kNever = (std::chrono::steady_clock::time_point::max)();
    std::uint64_t separator = 0;
    std::uint64_t done = 0;
    WriteOutcome o = last == '\n' ? WriteOutcome::written
                                  : detail::write_chunks(file, "\n", kNever, separator);
    if (o == WriteOutcome::written)
        o = detail::write_chunks(file, bytes, kNever, done);
    if (o == WriteOutcome::written && !FlushFileBuffers(file))
        o = WriteOutcome::io;
    if (o != WriteOutcome::written && separator + done > 0)
        o = WriteOutcome::partial;
    return {.outcome = o, .bytes_written = separator + done, .size = old + separator + done};
}

/// The Windows leg of create_file_exclusive_at.
[[nodiscard]] inline HeldWrite create_file_exclusive_at(void* parent, const std::string& leaf,
                                                        std::string_view bytes,
                                                        const HeldWriteOptions& opts = {}) {
    namespace nt = yuzu::win::no_reparse_detail;
    const auto name = detail::wide_leaf(leaf);
    if (!name)
        return {.outcome = WriteOutcome::invalid};
    if (!opts.create) {
        const auto probe = yuzu::win::open_in_dir(
            parent, *name, FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nt::kFileOpen,
            nt::kFileOpenReparsePoint | nt::kFileSynchronousIoNonalert);
        if (probe.status == yuzu::win::NoReparseOpen::ok)
            return {.outcome = WriteOutcome::exists};
        return {.outcome = detail::outcome_of_status(probe.nt_status)};
    }
    if (std::chrono::steady_clock::now() >= opts.stop_at)
        return {.outcome = WriteOutcome::not_committed};
    const auto created = yuzu::win::open_in_dir(
        parent, *name, FILE_GENERIC_WRITE | DELETE | SYNCHRONIZE, FILE_SHARE_READ, nt::kFileCreate,
        nt::kFileNonDirectoryFile | nt::kFileSynchronousIoNonalert);
    if (created.status != yuzu::win::NoReparseOpen::ok)
        return {.outcome = detail::outcome_of_status(created.nt_status)};
    const HANDLE file = created.file.get();
    detail::DeleteGuard made(file);
    std::uint64_t done = 0;
    if (const auto o = detail::write_chunks(file, bytes, opts.stop_at, done);
        o != WriteOutcome::written)
        return {.outcome = o};
    if (!FlushFileBuffers(file))
        return {.outcome = WriteOutcome::io};
    made.dismiss();
    return {.outcome = WriteOutcome::written, .bytes_written = done, .size = done};
}

/// The Windows leg of make_temp_at: the owner-only DACL goes on at the create, so the entry is at
/// no moment open to anyone else.
[[nodiscard]] inline HeldWrite make_temp_at(void* parent, const std::string& prefix,
                                            const std::string& suffix, bool directory, bool keep,
                                            const HeldWriteOptions& opts = {}) {
    namespace nt = yuzu::win::no_reparse_detail;
    std::string name = prefix + detail::temp_suffix() + suffix;
    const auto wide = detail::wide_leaf(name);
    if (!wide)
        return {.outcome = WriteOutcome::invalid};
    if (std::chrono::steady_clock::now() >= opts.stop_at)
        return {.outcome = WriteOutcome::not_committed};
    PSECURITY_DESCRIPTOR raw = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;GA;;;OW)", SDDL_REVISION_1,
                                                              &raw, nullptr))
        return {.outcome = WriteOutcome::io};
    const std::unique_ptr<void, decltype(&LocalFree)> owner_only(raw, &LocalFree);
    const auto created = yuzu::win::open_in_dir(
        parent, *wide,
        (directory ? FILE_LIST_DIRECTORY : FILE_GENERIC_WRITE) | DELETE | SYNCHRONIZE, 0,
        nt::kFileCreate,
        (directory ? nt::kFileDirectoryFile : nt::kFileNonDirectoryFile) |
            nt::kFileSynchronousIoNonalert,
        owner_only.get());
    if (created.status != yuzu::win::NoReparseOpen::ok)
        return {.outcome = detail::outcome_of_status(created.nt_status)};
    bool deleted = true;
    {
        detail::DeleteGuard made(created.file.get(), &deleted); // keep == false: deleted by handle here
        if (keep)
            made.dismiss();
    }
    if (!deleted)
        return {.outcome = WriteOutcome::io};
    return {.outcome = WriteOutcome::written, .name = std::move(name)};
}
#endif

} // namespace yuzu::shared
