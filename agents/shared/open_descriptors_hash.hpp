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

#include <fs_read.hpp>

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace yuzu::shared {

// ── outcomes ────────────────────────────────────────────────────────────────

/// Why a descriptor has a digest, or has none. Every outcome but `ok` is a refusal: the cause is
/// the whole answer, and a digest is never half of one.
enum class DescriptorHashOutcome : std::uint8_t {
    ok,
    exited,                  ///< the process is gone
    exited_or_hidden,        ///< the process is not visible: gone, or hidden from this account
    pid_reused,              ///< the pid now names another process than the listing's
    descriptor_closed,       ///< the descriptor is no longer open
    descriptor_reused,       ///< the descriptor now names another object than the listing's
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

[[nodiscard]] constexpr bool every_descriptor_hash_outcome_is_named() noexcept {
    for (int i = 0; i <= static_cast<int>(DescriptorHashOutcome::failed); ++i)
        if (descriptor_hash_cause(static_cast<DescriptorHashOutcome>(i)).empty())
            return false;
    return true;
}
static_assert(every_descriptor_hash_outcome_is_named(), "an outcome without a cause token");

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

} // namespace yuzu::shared
