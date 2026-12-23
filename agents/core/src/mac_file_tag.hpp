#pragma once

/**
 * mac_file_tag.hpp -- the macOS file tag attribute (ADR-3019 D10, ADR-3008 D6) read over calls the caller injects.
 * Internal to agent-core: walk_read.cpp is the one includer under agents/ (tests/test_bounded_os_call_lexical.py
 * holds that), and it makes the calls only inside read_walk_stamp and hash_walk_file, on the worker that opened
 * the file.
 *
 * WHAT THE ATTRIBUTE IS. One extended attribute of a regular file on APFS, named kMacFileTagName and never a
 * parameter, of at most kBufferBytes bytes, on the descriptor the caller holds (fgetxattr, no path form, no
 * link-following flag). A read is ONE fgetxattr into a fixed buffer that is never resized; there is no size
 * probe. The attribute that does not exist is `absent`, one longer than the buffer is `oversize` and keeps no
 * bytes, and a count past the buffer is `failed`, never clamped. The stamp is taken after the get, so an answer
 * holds at the stamp the file had when the get returned.
 *
 * A WRITE sets the one attribute with ONE fsetxattr, and only over the file the caller's hash described: the
 * value is refused before any call when it is empty or longer than the buffer; the stamp must equal the hash's
 * stamp; the attribute is read and, when it already holds exactly these bytes, nothing is set (`kept`); the stamp
 * is taken again; and the stop point and then the stop flag are read immediately before the set. After the set
 * the stamp must still hold the hash's device, file id, size and modification time; the change time is the one
 * field a set moves, and the stamp the write returns is the post-set stamp.
 *
 * THE STOP POINT AND THE STOP FLAG DECIDE WHETHER THE ONE SET STARTS. They are not a completion guarantee: a set
 * already entered is not recalled, and it can land after the caller was told it timed out. A set that is made is
 * answered as made, and neither the clock nor the flag is read again after it. A late set moves the change time
 * only, and the caller records no digest from it, so the next hash of that file reads the stored bytes, finds
 * them equal and sets nothing (`kept`), or sets once when the bytes differ.
 *
 * WHAT THE FLOWS ARE. Pure functions over an `Ops` the caller supplies (get, set, stamp, now): no call is made
 * here, so every host tests them over fakes. Every flow is noexcept: a throw from an op answers `failed`.
 *
 * NO KEY, NO LOG. This unit names no key type and logs nothing: the key's rules are walk_tag.hpp's.
 */

#include <yuzu/agent/walk_read.hpp>
#include <yuzu/agent/walk_tag.hpp>
#include <yuzu/agent/win_file_ea.hpp> // kFileTagEaMaxValueBytes: the one cap of a tag's value, on every system

#include <fs_read.hpp>

#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#if defined(__APPLE__)
#include <bounded_file_hash.hpp> // HashClock: the clock a hash's deadline reads
#include <fs_walk_posix.hpp>     // content_stamp: the device number as fstat reports it

#include <sys/attr.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <type_traits>
#endif

namespace yuzu::agent::mac_tag {

/// The one attribute, never a parameter: reverse-DNS beside com.yuzu.agent, with no flag suffix.
inline constexpr std::string_view kMacFileTagName = "com.yuzu.imprint";

/// The fixed size of the buffer a read answers into, and the longest value a write sets: the cap of every system.
inline constexpr std::size_t kBufferBytes = win::kFileTagEaMaxValueBytes;

/// ENOATTR (the file has no attribute under the name). Spelled as the OS spells it where it has the name, so the
/// pure rows run on every host.
#if defined(ENOATTR)
inline constexpr int kErrnoNoAttr = ENOATTR;
#else
inline constexpr int kErrnoNoAttr = 93;
#endif

using Clock = std::chrono::steady_clock; // yuzu::shared::HashClock, the clock a hash's deadline reads

/// What one fgetxattr answered: its return value (the attribute's size, or -1) and, for -1, errno.
struct XattrGet {
    std::ptrdiff_t count = -1;
    int err = 0;
};

/// What the descriptor says about its volume: all of it from the held descriptor, none of it from a path.
struct MacTagVolume {
    bool read = false;     ///< every query answered (a failed fstat or fstatfs is not an answer)
    bool regular = false;  ///< the descriptor is a regular file
    std::string fs;        ///< f_fstypename
    bool read_only = false; ///< MNT_RDONLY
    std::uint64_t id = 0;  ///< the volume's identity (its UUID folded to 64 bits); 0: none
};

/// Why the descriptor's volume takes no tag call, or `none` when it takes one. A refusal makes no call: macOS
/// keeps the attributes of a filesystem without native ones in sidecar files, so only APFS is tagged. A volume
/// that cannot be read, or a file that is not regular, is `failed`; a filesystem other than APFS, or one with no
/// identity, is `unsupported`; a write on a read-only volume is `read_only`.
[[nodiscard]] inline WalkTagKind mac_tag_refusal_of(const MacTagVolume& volume, bool writing) noexcept {
    if (!volume.read || !volume.regular)
        return WalkTagKind::failed;
    if (volume.fs != "apfs" || volume.id == 0)
        return WalkTagKind::unsupported;
    if (writing && volume.read_only)
        return WalkTagKind::read_only;
    return WalkTagKind::none;
}

/// A volume's 16-byte UUID as the 64-bit identity a tag's binding carries: the two halves, each read big-endian,
/// xor-ed. 0 is never an identity (a volume with no UUID reads as 0 and is not tagged).
[[nodiscard]] constexpr std::uint64_t fold_volume_uuid(std::span<const unsigned char, 16> uuid) noexcept {
    std::uint64_t high = 0;
    std::uint64_t low = 0;
    for (std::size_t i = 0; i < 8; ++i) {
        high = (high << 8) | uuid[i];
        low = (low << 8) | uuid[8 + i];
    }
    return high ^ low;
}

/// The closed kind of the errno of a refused set: the account's rights (EACCES, EPERM), a read-only volume
/// (EROFS), a volume with no space left or a value too large for an attribute (ENOSPC, E2BIG), and a volume
/// that keeps no attribute (ENOTSUP). Any other errno is `failed`.
[[nodiscard]] constexpr WalkTagKind tag_kind_of_errno(int err) noexcept {
    switch (err) {
    case EACCES:
    case EPERM:
        return WalkTagKind::access_denied;
    case EROFS:
        return WalkTagKind::read_only;
    case ENOSPC:
    case E2BIG:
        return WalkTagKind::ea_limit;
    case ENOTSUP:
        return WalkTagKind::unsupported;
    default:
        break;
    }
    return WalkTagKind::failed;
}

/// The tag attribute of the file, over `ops`: `ops.get(buffer, size)` is the one fgetxattr, answering an
/// XattrGet, and `ops.stamp()` the file's stamp (an optional). Never throws.
template <class Ops>
[[nodiscard]] WalkTagAttr read_tag(Ops& ops) noexcept {
    try {
        std::array<unsigned char, kBufferBytes> buffer{};
        const XattrGet got = ops.get(buffer.data(), buffer.size());
        if (got.count < 0) {
            WalkTagAttr out;
            if (got.err == kErrnoNoAttr)
                out.state = WalkTagAttrState::absent;
            else if (got.err == ERANGE)
                out.state = WalkTagAttrState::oversize;
            if (out.state == WalkTagAttrState::oversize) {
                const auto stamp = ops.stamp();
                if (!stamp)
                    return {};
                out.stamp = *stamp;
            }
            return out;
        }
        if (static_cast<std::size_t>(got.count) > buffer.size())
            return {}; // a count past the buffer is a failure, never a clamp
        const auto stamp = ops.stamp();
        if (!stamp)
            return {};
        WalkTagAttr out;
        out.state = WalkTagAttrState::value;
        out.value.assign(reinterpret_cast<const char*>(buffer.data()), static_cast<std::size_t>(got.count));
        out.stamp = *stamp;
        return out;
    } catch (...) {
        return {};
    }
}

/// Sets the tag attribute to `value` over the file the hash described by `expected`, over `ops`: `ops.set(value)`
/// is the one fsetxattr (0, or its errno), `ops.stamp()` the file's stamp and `ops.now()` the clock a hash's
/// deadline reads. `stop_at` and `cancel` (null never cancels) are read once, immediately before the set, and
/// never after it. The answer is `written` with the post-set stamp, `kept` (the attribute held these bytes; no
/// set), `changed` (the file is not the one `expected` describes, before or after the set), `timeout` or
/// `interrupted` (no set was made), the kind of the errno of a refused set, or `failed`. Never throws.
template <class Ops>
[[nodiscard]] WalkTagWrite write_tag(Ops& ops, std::string_view value, const yuzu::shared::fs_read::FileStamp& expected,
                                     const std::atomic<bool>* cancel, Clock::time_point stop_at) noexcept {
    try {
        if (value.empty() || value.size() > kBufferBytes)
            return {}; // a zero-length set would delete the attribute; nothing is asked of the OS
        const auto before = ops.stamp();
        if (!before)
            return {};
        if (!(*before == expected))
            return {WalkTagKind::changed, {}};
        const WalkTagAttr current = read_tag(ops);
        if (current.state == WalkTagAttrState::failed)
            return {};
        if (current.state == WalkTagAttrState::value && current.value == value) {
            if (!(current.stamp == expected))
                return {WalkTagKind::changed, {}};
            return {WalkTagKind::kept, current.stamp};
        }
        const auto again = ops.stamp();
        if (!again)
            return {};
        if (!(*again == expected))
            return {WalkTagKind::changed, {}};
        if (ops.now() >= stop_at)
            return {WalkTagKind::timeout, {}};
        if (cancel != nullptr && cancel->load(std::memory_order_acquire))
            return {WalkTagKind::interrupted, {}};
        if (const int err = ops.set(value); err != 0) // the one set: no clock and no flag is read after it
            return {tag_kind_of_errno(err), {}};
        const auto after = ops.stamp();
        if (!after)
            return {};
        // the set moves the change time; a file that moved in any other way is not the one the hash described
        if (after->dev != expected.dev || after->id != expected.id || after->size != expected.size ||
            after->mtime_s != expected.mtime_s || after->mtime_ns != expected.mtime_ns)
            return {WalkTagKind::changed, {}};
        return {WalkTagKind::written, *after};
    } catch (...) {
        return {};
    }
}

#if defined(__APPLE__)

static_assert(std::is_same_v<Clock, yuzu::shared::HashClock>);

/// The real calls, on the descriptor the walk's worker holds: fgetxattr, fsetxattr, fstat, fstatfs and
/// fgetattrlist take the descriptor and never a path, and neither the name nor a flag is a parameter. The
/// descriptor is the caller's: this type owns nothing and closes nothing.
struct FdTagOps {
    int fd = -1;

    [[nodiscard]] XattrGet get(unsigned char* buffer, std::size_t size) const noexcept {
        const ssize_t n = ::fgetxattr(fd, kMacFileTagName.data(), buffer, size, 0, 0);
        return {static_cast<std::ptrdiff_t>(n), n < 0 ? errno : 0};
    }

    /// 0, or the errno of the refused set.
    [[nodiscard]] int set(std::string_view value) const noexcept {
        return ::fsetxattr(fd, kMacFileTagName.data(), value.data(), value.size(), 0, 0) == 0 ? 0 : errno;
    }

    [[nodiscard]] std::optional<yuzu::shared::fs_read::FileStamp> stamp() const {
        return yuzu::shared::fs_walk::content_stamp(fd);
    }

    [[nodiscard]] Clock::time_point now() const noexcept { return yuzu::shared::HashClock::now(); }

    /// What the descriptor says about its volume. `read` is false when fstat or fstatfs failed. `id` is the
    /// volume's UUID (fgetattrlist on the descriptor) folded to 64 bits, 0 when it cannot be read.
    [[nodiscard]] MacTagVolume volume() const noexcept {
        MacTagVolume out;
        struct stat st {};
        struct statfs fs {};
        if (::fstat(fd, &st) != 0 || ::fstatfs(fd, &fs) != 0)
            return out;
        out.read = true;
        out.regular = S_ISREG(st.st_mode);
        out.fs = fs.f_fstypename;
        out.read_only = (fs.f_flags & MNT_RDONLY) != 0;
        struct attrlist wanted {};
        wanted.bitmapcount = ATTR_BIT_MAP_COUNT;
        wanted.volattr = ATTR_VOL_INFO | ATTR_VOL_UUID;
        struct {
            std::uint32_t length;
            unsigned char uuid[16];
        } reply{};
        if (::fgetattrlist(fd, &wanted, &reply, sizeof reply, 0) == 0 && reply.length >= sizeof reply)
            out.id = fold_volume_uuid(std::span<const unsigned char, 16>{reply.uuid});
        return out;
    }
};

#endif // __APPLE__

} // namespace yuzu::agent::mac_tag
