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
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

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

} // namespace yuzu::agent::mac_tag
