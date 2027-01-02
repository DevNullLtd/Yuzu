#pragma once

/**
 * open_descriptors_hash.hpp -- the decisions of hashing the regular file behind a process's open
 * descriptor (ADR-3008 D6, ADR-3012): the outcomes and their cause tokens, which filesystems keep
 * a stamp that moves with every write, the errno and open-status maps, the names that are a file's
 * default data stream, the stable-read rules, and the flow over an injected source. Portable and
 * pure, so a unit test runs every decision with fixtures; the one binding of the POSIX read is
 * written at the end, and the agent-core operation that uses it is in
 * agents/core/src/open_descriptor_hash.cpp.
 */

#include <bounded_file_hash.hpp>
#include <fs_read.hpp>
#include <image_hash_cache.hpp>
#include <open_descriptors_win.hpp>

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

#ifndef _WIN32
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <sys/mount.h>
#else
#include <sys/vfs.h>
#endif
#endif

namespace yuzu::shared {

// ── outcomes ────────────────────────────────────────────────────────────────

/// Why a descriptor has a digest, or has none. Every outcome but `ok` is a refusal: the cause is
/// the whole answer, and a digest is never half of one.
enum class DescriptorHashOutcome : std::uint8_t {
    ok,
    exited,                  ///< the process is gone
    exited_or_hidden,        ///< the process is not visible: gone, or hidden from this account
    pid_reused,              ///< the pid belongs to another process than the listing's
    descriptor_closed,       ///< the descriptor is not open
    descriptor_reused,       ///< the descriptor names another object than the listing's
    permission_denied,       ///< the OS refused this account
    not_regular,             ///< a directory, pipe, socket or device
    memfd,                   ///< anonymous memory, never a file
    named_stream,            ///< a named stream or a named fork, not the file's default stream
    unverifiable_filesystem, ///< a filesystem whose stamp does not move with every write
    too_large,               ///< over the byte limit of the request
    changed,                 ///< the file changed while it was read
    timeout,                 ///< the deadline passed inside the read
    read_failed,             ///< a read of the file failed
    path_unavailable,        ///< no path names the file now
    sharing_violation,       ///< another holder of the file forbids this read
    stalled,                 ///< the probe on the descriptor did not answer, or a stuck one holds it
    placeholder,             ///< a cloud placeholder, never read
    unsupported,             ///< no leg for this OS or this kind of descriptor
    failed                   ///< anything else, with its error kept
};

/// The token a caller shows for an outcome: a closed set, never a path or an address.
[[nodiscard]] constexpr std::string_view descriptor_hash_cause(DescriptorHashOutcome o) noexcept {
    using enum DescriptorHashOutcome;
    switch (o) {
    case ok: return "ok";
    case exited: return "exited";
    case exited_or_hidden: return "exited_or_hidden";
    case pid_reused: return "pid_reused";
    case descriptor_closed: return "descriptor_closed";
    case descriptor_reused: return "descriptor_reused";
    case permission_denied: return "permission_denied";
    case not_regular: return "not_regular";
    case memfd: return "memfd";
    case named_stream: return "named_stream";
    case unverifiable_filesystem: return "unverifiable_filesystem";
    case too_large: return "too_large";
    case changed: return "changed";
    case timeout: return "timeout";
    case read_failed: return "read_failed";
    case path_unavailable: return "path_unavailable";
    case sharing_violation: return "sharing_violation";
    case stalled: return "stalled";
    case placeholder: return "placeholder";
    case unsupported: return "unsupported";
    case failed: return "failed";
    }
    return {};
}

// ── filesystems whose stamp is trusted ──────────────────────────────────────

/// A read is trusted to be stable only where a write always moves the change time. These are the
/// local filesystems that say so: ext2/3/4, xfs, btrfs, f2fs and zfs by their statfs magic.
/// overlayfs, tmpfs, FAT, every network and FUSE filesystem are not on it.
[[nodiscard]] constexpr bool stamp_trusted_fs_magic(std::uint64_t magic) noexcept {
    switch (magic & 0xFFFFFFFFu) {
    case 0xEF53u:     // ext2, ext3, ext4
    case 0x58465342u: // xfs
    case 0x9123683Eu: // btrfs
    case 0xF2F52010u: // f2fs
    case 0x2FC12FC1u: // zfs
        return true;
    default:
        return false;
    }
}

/// macOS: APFS keeps nanosecond times. HFS+ keeps whole seconds and stays off the list until it is
/// measured.
[[nodiscard]] constexpr bool stamp_trusted_fstypename(std::string_view name) noexcept {
    return name == "apfs";
}

/// Windows: NTFS, by the volume's own file system name. ReFS and FAT are not on the list.
[[nodiscard]] constexpr bool stamp_trusted_windows_volume(std::string_view name) noexcept {
    return name == "NTFS";
}

// ── errno and open status maps ──────────────────────────────────────────────

/// Where a POSIX call failed, since one errno means different things at each: ENOENT is a process
/// that is gone at the first, a descriptor that is gone at the second and a path that is gone at
/// the third.
enum class HashStage : std::uint8_t { process, pin, open, read };

/// The outcome of a failed call at `stage`. An errno with no named cause is `failed` (`read_failed`
/// at the read), and the caller keeps the errno beside it.
[[nodiscard]] constexpr DescriptorHashOutcome posix_hash_outcome(HashStage stage, int err) noexcept {
    using enum DescriptorHashOutcome;
    switch (err) {
    case ESRCH:
        return exited;
    case ENOENT:
        switch (stage) {
        case HashStage::process: return exited;
        case HashStage::pin: return descriptor_closed;
        case HashStage::open: return path_unavailable;
        case HashStage::read: break;
        }
        break;
    case EBADF:
        return descriptor_closed;
    case EPERM:
    case EACCES:
        return permission_denied;
    case ELOOP:
    case ENXIO:
        return not_regular;
    default:
        break;
    }
    return stage == HashStage::read ? read_failed : failed;
}

/// The outcome of a refused open by the checked opener. A status that is not a named refusal is
/// `failed`, and the caller keeps its errno. `ok` is not a refusal: a caller asks after a failure.
[[nodiscard]] constexpr DescriptorHashOutcome checked_open_outcome(fs_read::ReadStatus s) noexcept {
    using enum DescriptorHashOutcome;
    switch (s) {
    case fs_read::ReadStatus::mount_refused: return unverifiable_filesystem;
    case fs_read::ReadStatus::permission_denied: return permission_denied;
    case fs_read::ReadStatus::placeholder: return placeholder;
    case fs_read::ReadStatus::not_regular: return not_regular;
    case fs_read::ReadStatus::link:
    case fs_read::ReadStatus::not_found:
    case fs_read::ReadStatus::invalid: return path_unavailable;
    case fs_read::ReadStatus::ok:
    case fs_read::ReadStatus::refused:
    case fs_read::ReadStatus::io:
    case fs_read::ReadStatus::busy:
    case fs_read::ReadStatus::partial:
    case fs_read::ReadStatus::unanswered:
    case fs_read::ReadStatus::changed: return failed;
    }
    return failed;
}

/// The outcome of a failed Windows call on the way to the file: a refused right keeps its own cause, a
/// handle that is not open is a closed descriptor. Any other code is `failed`, and the caller keeps it.
[[nodiscard]] constexpr DescriptorHashOutcome windows_call_outcome(std::uint32_t win32) noexcept {
    using enum DescriptorHashOutcome;
    switch (win32) {
    case kWinAccessDenied: return permission_denied;
    case kWinInvalidHandle: return descriptor_closed;
    default: return failed;
    }
}

/// Why the file behind a duplicated Windows handle is not opened for a hash, from the device and the
/// standard information queries alone; nothing for a file on a local disk device. A query that failed is
/// `failed` (the caller keeps its code). A value that names an object of another type than a file is
/// `descriptor_reused`. A pipe, socket, mailslot, other device or directory is `not_regular`. A remote
/// device is `unverifiable_filesystem` whatever its volume calls itself: a share of an NTFS volume
/// answers "NTFS" too.
[[nodiscard]] constexpr std::optional<DescriptorHashOutcome>
windows_reopen_refusal(const WinFileFacts& facts) noexcept {
    using enum DescriptorHashOutcome;
    if (facts.device_status == kNtObjectTypeMismatch)
        return descriptor_reused;
    if (facts.device_status != 0)
        return failed;
    switch (win_kind_of(facts)) {
    case DescriptorKind::file:
        break;
    case DescriptorKind::other:
        return facts.device_type == kWinDevMailslot || facts.device_type == kWinDevNamedPipe ||
                       facts.device_type == kWinDevUnknown
                   ? not_regular
                   : failed;
    default:
        return not_regular;
    }
    if (facts.device_type == kWinDevNetworkFs || (facts.device_characteristics & kWinFileRemoteDevice) != 0)
        return unverifiable_filesystem;
    return std::nullopt;
}

/// Whether a file the listing named (`expected_id` and `expected_dev`, each 0 when not read) is the one a
/// handle names at hash time: an id the listing read must match, and so must the device or volume it read, since an
/// id is unique on one device only.
[[nodiscard]] constexpr bool same_listed_object(std::uint64_t id, std::uint64_t dev, std::uint64_t expected_id,
                                                std::uint64_t expected_dev) noexcept {
    return (expected_id == 0 || id == expected_id) && (expected_dev == 0 || dev == expected_dev);
}

/// The outcome of a refused descriptor once the listing's identity is weighed first. Hashing is asked only of
/// a row the listing named a file, so a descriptor that names an object of another type (a pipe, a
/// directory) is another object than the listing's, not a miss for the file: `not_regular` becomes
/// `descriptor_reused` when the listing read an identity (`expected_id` != 0).
[[nodiscard]] constexpr DescriptorHashOutcome identity_change_first(DescriptorHashOutcome outcome,
                                                                    std::uint64_t expected_id) noexcept {
    return outcome == DescriptorHashOutcome::not_regular && expected_id != 0
               ? DescriptorHashOutcome::descriptor_reused
               : outcome;
}

// ── names of other streams of one file ──────────────────────────────────────

namespace detail {
constexpr char ascii_lower(char c) noexcept {
    return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
}
} // namespace detail

/// Whether an NT name is a file's default data stream, from the last backslash on: no colon, or
/// exactly a trailing `::$DATA` (the stream type's own spelling of it, in any case). A colon in a
/// directory component is a directory's name, not a stream. An empty name is not a file's: false.
[[nodiscard]] constexpr bool names_default_stream(std::u16string_view name) noexcept {
    const auto slash = name.rfind(u'\\');
    const std::u16string_view leaf = slash == name.npos ? name : name.substr(slash + 1);
    if (leaf.empty())
        return false;
    const auto colon = leaf.find(u':');
    if (colon == leaf.npos)
        return true;
    constexpr std::string_view kDefault = "::$DATA";
    const std::u16string_view tail = leaf.substr(colon);
    if (tail.size() != kDefault.size())
        return false;
    for (std::size_t i = 0; i < kDefault.size(); ++i)
        if (tail[i] > 0x7F || detail::ascii_lower(static_cast<char>(tail[i])) !=
                                  detail::ascii_lower(kDefault[i]))
            return false;
    return colon > 0; // `::$DATA` alone names no file
}

/// Whether a macOS path has a `..namedfork` component: the resource fork or another fork of a file,
/// which is not the file's one byte stream (any case, as the OS reads it).
[[nodiscard]] constexpr bool names_named_fork(std::string_view path) noexcept {
    constexpr std::string_view kFork = "..namedfork";
    std::size_t begin = 0;
    while (begin <= path.size()) {
        auto end = path.find('/', begin);
        if (end == path.npos)
            end = path.size();
        const std::string_view part = path.substr(begin, end - begin);
        if (part.size() == kFork.size()) {
            bool same = true;
            for (std::size_t i = 0; i < part.size() && same; ++i)
                same = detail::ascii_lower(part[i]) == detail::ascii_lower(kFork[i]);
            if (same)
                return true;
        }
        begin = end + 1;
    }
    return false;
}

// ── a read that must not have raced a write ─────────────────────────────────

/// The ONE rule after a read: the file's state equals its state at the start of the read and the bytes
/// read are the size it had. Used by the descriptor hash, by the Linux and macOS image hashes and by the Windows
/// image leg, so the four share the check made after the read. The Windows image leg applies no trusted-volume
/// or whole-second rule before it.
[[nodiscard]] constexpr bool read_was_stable(bool same_state, std::uint64_t bytes,
                                             std::uint64_t size) noexcept {
    return same_state && bytes == size;
}

/// What fstat says of one open file. Plain values, so every host compiles it and a fixture builds
/// it; `err` is the errno of a call that failed (the other fields are then zero).
struct PosixFileFacts {
    int err{0};
    std::uint32_t mode{0};
    std::uint64_t dev{0}, ino{0}, size{0};
    std::int64_t mtime_s{0}, mtime_ns{0}, ctime_s{0}, ctime_ns{0};
};

[[nodiscard]] constexpr bool is_regular_file(const PosixFileFacts& f) noexcept {
    return (f.mode & 0170000u) == 0100000u; // S_IFMT, S_IFREG
}

/// Whether two stats are of one unchanged file: all eight values, so a rewrite that restores the
/// size and the modification time still moves the change time.
[[nodiscard]] constexpr bool same_file_state(const PosixFileFacts& a, const PosixFileFacts& b) noexcept {
    return a.mode == b.mode && a.dev == b.dev && a.ino == b.ino && a.size == b.size &&
           a.mtime_s == b.mtime_s && a.mtime_ns == b.mtime_ns && a.ctime_s == b.ctime_s &&
           a.ctime_ns == b.ctime_ns;
}

/// How many whole seconds a change time must be behind the clock before a stamp with no
/// sub-second part is believed. A filesystem that keeps whole seconds (ext2, ext3, an ext4 with
/// small inodes: the ext magic covers them all) leaves a second write inside the same second with
/// an equal stamp. Once the change time is two seconds old, every later write is stamped in a later
/// second, so it moves the change time and the check after the read sees it; the second of margin
/// covers the coarse clock the kernel stamps with.
inline constexpr std::int64_t kWholeSecondSettle = 2;

/// A file that gives up a refusal before any byte is read, or nothing when the read may start.
/// In this order: not regular; a filesystem whose stamp is not trusted; over the byte limit; a
/// stamp with no sub-second part that is too fresh (or dated after the clock) to be believed.
[[nodiscard]] constexpr std::optional<DescriptorHashOutcome>
stable_before(const PosixFileFacts& facts, bool fs_trusted, std::uint64_t max_bytes,
              std::int64_t wall_now_s) noexcept {
    if (!is_regular_file(facts))
        return DescriptorHashOutcome::not_regular;
    if (!fs_trusted)
        return DescriptorHashOutcome::unverifiable_filesystem;
    if (facts.size > max_bytes)
        return DescriptorHashOutcome::too_large;
    if (facts.mtime_ns == 0 && facts.ctime_ns == 0 &&
        (facts.ctime_s > wall_now_s || wall_now_s - facts.ctime_s < kWholeSecondSettle))
        return DescriptorHashOutcome::changed;
    return std::nullopt;
}

/// After the read: nothing when it was stable, else `changed` (the digest is then never given).
[[nodiscard]] constexpr std::optional<DescriptorHashOutcome>
stable_after(const PosixFileFacts& before, const PosixFileFacts& after, std::uint64_t bytes) noexcept {
    if (after.err == 0 && read_was_stable(same_file_state(before, after), bytes, before.size))
        return std::nullopt;
    return DescriptorHashOutcome::changed;
}

/// The cache key of an open file: its identity and the size and times a write moves, in the text
/// form of image_identity_key (dev, id, size, mtime, ctime), never a descriptor number or a path.
[[nodiscard]] inline std::string descriptor_identity_key(const fs_read::FileStamp& stamp) {
    return identity_key_text(stamp.dev, stamp.id, stamp.size, stamp.mtime_s, stamp.mtime_ns,
                             stamp.ctime_s, stamp.ctime_ns);
}

/// The same key from the facts of a stat: what the flow over a pinned descriptor keys its cache on.
[[nodiscard]] inline std::string descriptor_identity_key(const PosixFileFacts& f) {
    return identity_key_text(f.dev, f.ino, f.size, f.mtime_s, f.mtime_ns, f.ctime_s, f.ctime_ns);
}

/// The stamp of a file from the facts of a stat (the values stamps compare; the information-only fields are
/// left absent).
[[nodiscard]] inline fs_read::FileStamp file_stamp_of(const PosixFileFacts& f) noexcept {
    fs_read::FileStamp stamp;
    stamp.dev = f.dev;
    stamp.id = f.ino;
    stamp.size = f.size;
    stamp.mtime_s = f.mtime_s;
    stamp.mtime_ns = f.mtime_ns;
    stamp.ctime_s = f.ctime_s;
    stamp.ctime_ns = f.ctime_ns;
    return stamp;
}

/// One hash of an open file. `hex` is set only with `ok`; `err` is the errno of a call that failed.
/// `from_cache`: the digest is a cached one and nothing was read.
struct StableHash {
    DescriptorHashOutcome outcome{DescriptorHashOutcome::failed};
    int err{0};
    std::string hex;
    std::uint64_t bytes{0};
    PosixFileFacts facts; ///< the file as it was before the read
    bool from_cache{false};
};

/// The read and the check after it, for a file that passed every refusal before the read:
/// `out.facts` is its stat before, `facts()` stats it again and `read(buf, len)` reads (bytes, 0 at
/// the end, negative with errno set). A digest is given only when the stat after the read is the
/// stat before it and the bytes read are the size: one tail for every flow that reads a file.
template <class Facts, class Read>
[[nodiscard]] StableHash hash_then_check(StableHash out, Facts&& facts, Read&& read,
                                         std::uint64_t max_bytes, HashClock::time_point deadline) {
    std::uint64_t bytes = 0;
    int read_err = 0;
    const BoundedHash hashed = hash_stream_bounded(
        [&](unsigned char* buf, std::size_t len) -> long long {
            const long long n = read(buf, len);
            if (n < 0)
                read_err = errno;
            else
                bytes += static_cast<std::uint64_t>(n);
            return n;
        },
        max_bytes, deadline);
    out.bytes = bytes;
    switch (hashed.status) {
    case HashStatus::ok:
        break;
    case HashStatus::timeout:
        out.outcome = DescriptorHashOutcome::timeout;
        return out;
    case HashStatus::oversize:
        out.outcome = DescriptorHashOutcome::too_large;
        return out;
    default:
        out.outcome = posix_hash_outcome(HashStage::read, read_err);
        out.err = read_err;
        return out;
    }
    const PosixFileFacts after = facts();
    if (after.err != 0) {
        out.outcome = posix_hash_outcome(HashStage::read, after.err);
        out.err = after.err;
        return out;
    }
    if (const auto moved = stable_after(out.facts, after, bytes)) {
        out.outcome = *moved;
        return out;
    }
    out.outcome = DescriptorHashOutcome::ok;
    out.hex = hashed.hex;
    return out;
}

/// The flow over four injected calls: `facts()` stats the open file, `trusted()` says whether its
/// filesystem keeps a stamp every write moves, `wall_s()` is the clock in seconds and `read(buf,
/// len)` reads. Nothing is read before every refusal of stable_before was made.
template <class Facts, class Trusted, class Wall, class Read>
[[nodiscard]] StableHash hash_fd_stable_with(Facts&& facts, Trusted&& trusted, Wall&& wall_s,
                                             Read&& read, std::uint64_t max_bytes,
                                             HashClock::time_point deadline) {
    StableHash out;
    out.facts = facts();
    if (out.facts.err != 0) {
        out.outcome = posix_hash_outcome(HashStage::read, out.facts.err);
        out.err = out.facts.err;
        return out;
    }
    if (const auto refused = stable_before(out.facts, trusted(), max_bytes, wall_s())) {
        out.outcome = *refused;
        return out;
    }
    return hash_then_check(std::move(out), facts, read, max_bytes, deadline);
}

#ifndef _WIN32

/// The stat of the open descriptor `fd` as facts; `err` is the errno when it failed.
[[nodiscard]] inline PosixFileFacts posix_file_facts(int fd) noexcept {
    PosixFileFacts f;
    struct stat st{};
    if (::fstat(fd, &st) != 0) {
        f.err = errno;
        return f;
    }
    f.mode = static_cast<std::uint32_t>(st.st_mode);
    f.dev = static_cast<std::uint64_t>(st.st_dev);
    f.ino = static_cast<std::uint64_t>(st.st_ino);
    f.size = static_cast<std::uint64_t>(st.st_size);
#if defined(__APPLE__)
    f.mtime_s = st.st_mtimespec.tv_sec;
    f.mtime_ns = st.st_mtimespec.tv_nsec;
    f.ctime_s = st.st_ctimespec.tv_sec;
    f.ctime_ns = st.st_ctimespec.tv_nsec;
#else
    f.mtime_s = st.st_mtim.tv_sec;
    f.mtime_ns = st.st_mtim.tv_nsec;
    f.ctime_s = st.st_ctim.tv_sec;
    f.ctime_ns = st.st_ctim.tv_nsec;
#endif
    return f;
}

/// Whether the filesystem of `fd` keeps a stamp every write moves. An unreadable filesystem is not a trusted one.
[[nodiscard]] inline bool posix_fs_trusted(int fd) noexcept {
    struct statfs sf{};
    if (::fstatfs(fd, &sf) != 0)
        return false;
#if defined(__APPLE__)
    return stamp_trusted_fstypename(sf.f_fstypename);
#else
    return stamp_trusted_fs_magic(static_cast<std::uint64_t>(sf.f_type));
#endif
}

/// The realtime clock in whole seconds.
[[nodiscard]] inline std::int64_t wall_clock_seconds() noexcept {
    struct timespec now{};
    ::clock_gettime(CLOCK_REALTIME, &now);
    return static_cast<std::int64_t>(now.tv_sec);
}

/// One read of `fd` that retries EINTR: the bytes read, 0 at the end, negative with errno set.
[[nodiscard]] inline long long posix_read_retrying(int fd, unsigned char* buf, std::size_t len) noexcept {
    for (;;) {
        const ssize_t n = ::read(fd, buf, len);
        if (n >= 0 || errno != EINTR)
            return static_cast<long long>(n);
    }
}

/// hash_fd_stable_with over the open descriptor `fd` (not closed here): fstat, fstatfs, the
/// realtime clock and a read that retries EINTR.
[[nodiscard]] inline StableHash hash_fd_stable(int fd, std::uint64_t max_bytes,
                                               HashClock::time_point deadline) {
    return hash_fd_stable_with([fd] { return posix_file_facts(fd); }, [fd] { return posix_fs_trusted(fd); },
                               [] { return wall_clock_seconds(); },
                               [fd](unsigned char* buf, std::size_t len) { return posix_read_retrying(fd, buf, len); },
                               max_bytes, deadline);
}

#endif

// ── the flow over a pinned descriptor ───────────────────────────────────────

/// The calls the flow makes on the descriptor of another process, injected so a fixture answers
/// them. A real source asks the OS; none of these is made by the flow before the one above it
/// passed.
struct DescriptorHashSource {
    struct Token {
        int err{0};
        std::uint64_t token{0};
    };
    /// The descriptor held without the right to read it: its stat, its name (the link text), whether
    /// its filesystem keeps a trusted stamp, and whether its path names a fork of the file.
    struct Pin {
        int err{0};
        PosixFileFacts facts;
        std::string name;
        bool fs_trusted{false};
        bool named_fork{false};
    };
    struct Data {
        int err{0};
        PosixFileFacts facts;
        /// What the open itself decided when its errno does not say it (the checked opener's refusals): it
        /// wins over `err`, which is kept beside it.
        std::optional<DescriptorHashOutcome> refused;
    };
    std::function<Token()> start_token;                  ///< the process's start stamp, now
    std::function<Pin(std::uint64_t descriptor)> pin;
    std::function<std::int64_t()> wall_seconds;
    std::function<Data()> open_data;                     ///< a new open file description on the pin
    std::function<std::ptrdiff_t(std::span<unsigned char>)> read;
    std::function<PosixFileFacts()> restat;              ///< the data descriptor's stat, again
    /// A pin that carries only an identity (macOS: the device, inode and type of the vnode record). The flow
    /// then judges the pin's type and inode only, compares the data open with it by device and inode only, and
    /// takes the file's state, and its filesystem (`data_fs_trusted`), from the data open: the size, stamp and
    /// trust refusals follow the open and still come before the first read.
    bool pin_is_identity_only{false};
    std::function<bool()> data_fs_trusted; ///< the data descriptor's filesystem keeps a stamp every write moves
};

/// A digest cache keyed on the identity of the OPENED file (descriptor_identity_key of its data stat), never on
/// a descriptor number or a path. The flow asks it at one point: after every refusal and the data open's own
/// checks, before the first read, so a hit never skips an answer a read would have given. It stores only `ok`.
struct DescriptorHashCache {
    std::function<std::optional<std::string>(const PosixFileFacts& data)> lookup;
    std::function<void(const PosixFileFacts& data, const std::string& hex)> remember;
};

namespace detail {

/// The end of a flow that opened the file (`out.facts` is its stat): the cache, asked with that stat,
/// else the read with the check after it. Only `ok` is remembered.
template <class Reader, class Restat>
[[nodiscard]] StableHash hash_opened_file(StableHash out, const Reader& reader, const Restat& restat,
                                          const DescriptorHashCache* cache, std::uint64_t max_bytes,
                                          HashClock::time_point deadline) {
    const PosixFileFacts data = out.facts;
    if (cache && cache->lookup) {
        if (auto hit = cache->lookup(data)) {
            out.outcome = DescriptorHashOutcome::ok;
            out.hex = std::move(*hit);
            out.from_cache = true;
            return out;
        }
    }
    StableHash hashed = hash_then_check(
        std::move(out), [&restat] { return restat(); },
        [&reader](unsigned char* buf, std::size_t len) -> long long {
            return reader(std::span<unsigned char>{buf, len});
        },
        max_bytes, deadline);
    if (cache && cache->remember && hashed.outcome == DescriptorHashOutcome::ok)
        cache->remember(data, hashed.hex);
    return hashed;
}

} // namespace detail

/// What one request asks for, in the order the flow refuses it: the process is the one listed (a
/// differing start stamp is `pid_reused`, and nothing else is asked), the descriptor can be pinned,
/// it is the object the listing saw (`expected_object_id` is an inode and `expected_object_dev` its
/// device, each 0 for not checked; a different object is `descriptor_reused` whatever its type), its
/// name is not anonymous memory (`/memfd:`), it is not a fork of a file, it is a regular file, and
/// stable_before allows it. Only then is the data opened, and the data's stat must equal the pin's:
/// a swap between the two is `changed` (a pin that is only an identity: see DescriptorHashSource). A `cache` (may be null) is asked then, with the data stat, and a hit is
/// `ok` with no read. Every outcome but `ok` has no digest, and `ok` always has.
[[nodiscard]] inline StableHash
hash_pinned_descriptor(const DescriptorHashSource& source, std::uint64_t start_token,
                       std::uint64_t descriptor, std::uint64_t expected_object_id,
                       std::uint64_t max_bytes, HashClock::time_point deadline,
                       const DescriptorHashCache* cache = nullptr, std::uint64_t expected_object_dev = 0) {
    StableHash out;
    const auto refuse = [&out](DescriptorHashOutcome outcome, int err = 0) {
        out.outcome = outcome;
        out.err = err;
        return out;
    };
    const auto token = source.start_token();
    if (token.err != 0)
        return refuse(posix_hash_outcome(HashStage::process, token.err), token.err);
    if (token.token != start_token)
        return refuse(DescriptorHashOutcome::pid_reused);

    const auto pinned = source.pin(descriptor);
    if (pinned.err != 0)
        return refuse(posix_hash_outcome(HashStage::pin, pinned.err), pinned.err);
    out.facts = pinned.facts;
    // The listing's identity first: a file replaced by a memfd, a pipe or a directory is another object, not a miss.
    if (!same_listed_object(pinned.facts.ino, pinned.facts.dev, expected_object_id, expected_object_dev))
        return refuse(DescriptorHashOutcome::descriptor_reused);
    if (std::string_view{pinned.name}.starts_with("/memfd:"))
        return refuse(DescriptorHashOutcome::memfd);
    if (pinned.named_fork)
        return refuse(DescriptorHashOutcome::named_stream);
    if (!is_regular_file(pinned.facts))
        return refuse(DescriptorHashOutcome::not_regular);
    if (!source.pin_is_identity_only) {
        if (const auto refused = stable_before(pinned.facts, pinned.fs_trusted, max_bytes,
                                               source.wall_seconds()))
            return refuse(*refused);
    }

    const auto data = source.open_data();
    if (data.refused || data.err != 0)
        return refuse(data.refused.value_or(posix_hash_outcome(HashStage::open, data.err)), data.err);
    if (source.pin_is_identity_only) {
        if (pinned.facts.dev != data.facts.dev || pinned.facts.ino != data.facts.ino)
            return refuse(DescriptorHashOutcome::changed);
        out.facts = data.facts;
        if (const auto refused = stable_before(data.facts, source.data_fs_trusted && source.data_fs_trusted(),
                                               max_bytes, source.wall_seconds()))
            return refuse(*refused);
    } else if (!same_file_state(pinned.facts, data.facts)) {
        return refuse(DescriptorHashOutcome::changed);
    }
    return detail::hash_opened_file(std::move(out), source.read, source.restat, cache, max_bytes,
                                    deadline);
}

// ── the flow over a file a listing named ────────────────────────────────────

/// The calls of the hash of a file a listing named by its path and identity (a mapped file): nothing
/// of the process is asked.
struct ListedFileSource {
    /// Opens the listed path with no link followed; a refusal as DescriptorHashSource::Data says it.
    std::function<DescriptorHashSource::Data()> open;
    std::function<bool()> fs_trusted; ///< the opened file's filesystem keeps a stamp every write moves
    std::function<std::int64_t()> wall_seconds;
    std::function<std::ptrdiff_t(std::span<unsigned char>)> read;
    std::function<PosixFileFacts()> restat;
};

/// The hash of the file at a listed path, only when it is still the listed file. In this order: an
/// id or device of 0 names no file (`path_unavailable`, nothing opened); a named fork is not the
/// file's stream; a refused open keeps `permission_denied`, `placeholder` and
/// `unverifiable_filesystem`, and a path that is gone, a link or not a regular file is
/// `path_unavailable`; an opened file with another identity is `path_unavailable`, judged before its
/// type; then stable_before, the cache and the read.
[[nodiscard]] inline StableHash
hash_listed_file(const ListedFileSource& source, std::uint64_t expected_id,
                 std::uint64_t expected_dev, bool named_fork, std::uint64_t max_bytes,
                 HashClock::time_point deadline, const DescriptorHashCache* cache = nullptr) {
    StableHash out;
    const auto refuse = [&out](DescriptorHashOutcome outcome, int err = 0) {
        out.outcome = outcome;
        out.err = err;
        return out;
    };
    if (expected_id == 0 || expected_dev == 0)
        return refuse(DescriptorHashOutcome::path_unavailable);
    if (named_fork)
        return refuse(DescriptorHashOutcome::named_stream);
    const auto data = source.open();
    if (data.refused || data.err != 0) {
        const DescriptorHashOutcome why =
            data.refused.value_or(posix_hash_outcome(HashStage::open, data.err));
        return refuse(why == DescriptorHashOutcome::not_regular
                          ? DescriptorHashOutcome::path_unavailable
                          : why,
                      data.err);
    }
    out.facts = data.facts;
    if (!same_listed_object(data.facts.ino, data.facts.dev, expected_id, expected_dev))
        return refuse(DescriptorHashOutcome::path_unavailable);
    if (const auto refused =
            stable_before(data.facts, source.fs_trusted(), max_bytes, source.wall_seconds()))
        return refuse(*refused);
    return detail::hash_opened_file(std::move(out), source.read, source.restat, cache, max_bytes,
                                    deadline);
}

} // namespace yuzu::shared
