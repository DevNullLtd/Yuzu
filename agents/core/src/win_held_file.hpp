#pragma once

/**
 * win_held_file.hpp -- the two steps every bounded call on a file the caller holds open starts with
 * (the handle hash and the tag attribute calls): a duplicate of the caller's handle, and what a handle says
 * about its file. Internal to agent-core; Windows only (no OS call is made off Windows).
 */

#ifdef _WIN32

#include <yuzu/agent/win_file_hash.hpp> // HandleHashFacts

#include <fs_walk_win.hpp>
#include <win_no_reparse_open.hpp> // NoReparseHandle: the owner of the duplicate

#include <cstdint>
#include <expected>
#include <optional>

namespace yuzu::agent::win::detail {

/// A duplicate of the caller's handle, made on the calling thread (the only thread on which the caller's handle
/// is known to be open): null or INVALID_HANDLE_VALUE is ERROR_INVALID_HANDLE, a failed DuplicateHandle is its
/// OS error. The owner is built only from a successful duplicate, so a failed one never leaves one to close.
[[nodiscard]] inline std::expected<yuzu::win::NoReparseHandle, std::uint32_t> duplicate_held(void* file_handle) {
    const auto handle = static_cast<HANDLE>(file_handle);
    if (handle == nullptr || handle == INVALID_HANDLE_VALUE)
        return std::unexpected(static_cast<std::uint32_t>(ERROR_INVALID_HANDLE));
    HANDLE raw = INVALID_HANDLE_VALUE;
    if (DuplicateHandle(GetCurrentProcess(), handle, GetCurrentProcess(), &raw, 0, FALSE, DUPLICATE_SAME_ACCESS) == FALSE)
        return std::unexpected(static_cast<std::uint32_t>(GetLastError()));
    return yuzu::win::NoReparseHandle{raw};
}

/// What `h` says about its file: the attribute query, then the stamp query. The OS error of whichever failed.
inline std::optional<HandleHashFacts> facts_of(HANDLE h, std::uint32_t& os_error) {
    namespace fsw = yuzu::shared::fs_walk;
    const auto attributes = fsw::win_detail::stamp_of(h);
    if (!attributes) {
        os_error = GetLastError();
        return std::nullopt;
    }
    const auto stamp = fsw::content_stamp(h);
    if (!stamp) {
        os_error = GetLastError();
        return std::nullopt;
    }
    return HandleHashFacts{static_cast<std::uint32_t>(attributes->attributes), GetFileType(h) == FILE_TYPE_DISK,
                           *stamp};
}

} // namespace yuzu::agent::win::detail

#endif // _WIN32
