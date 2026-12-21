// utf8_path.hpp -- the one conversion between a filesystem path and the UTF-8 text the plugin ABI carries.
//
// The agent hands plugins its settings as UTF-8 text (`agent.data_dir`) and a plugin hands paths on as UTF-8 text
// (the walk's spelling). `std::filesystem::path::string()` is the active code page on Windows, and `u8string()`
// throws for a name with an unpaired UTF-16 surrogate, so neither is the spelling to cross the ABI with. On Windows
// these two go through win_str.hpp, which never throws (an unpaired surrogate becomes U+FFFD); elsewhere a path is
// bytes and the text is those bytes.
//
// Header-only and free of I/O, so every plugin compiles its own copy (no symbol is shared across the plugin ABI).
#ifndef YUZU_SHARED_UTF8_PATH_HPP
#define YUZU_SHARED_UTF8_PATH_HPP

#include <filesystem>
#include <string>
#include <string_view>

#ifdef _WIN32
#include "win_str.hpp"
#endif

namespace yuzu::shared {

/// The UTF-8 spelling of `path`.
[[nodiscard]] inline std::string path_to_utf8(const std::filesystem::path& path) {
#ifdef _WIN32
    return yuzu::win::from_wide(path.c_str());
#else
    return path.string();
#endif
}

/// The path a UTF-8 spelling names. Empty text names an empty path.
[[nodiscard]] inline std::filesystem::path path_from_utf8(std::string_view utf8) {
#ifdef _WIN32
    return std::filesystem::path{yuzu::win::to_wide(utf8)};
#else
    return std::filesystem::path{std::string{utf8}};
#endif
}

} // namespace yuzu::shared

#endif // YUZU_SHARED_UTF8_PATH_HPP
