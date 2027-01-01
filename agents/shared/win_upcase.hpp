#pragma once

/**
 * win_upcase.hpp -- the one Windows name-folding rule: the invariant locale's upper-case of a UTF-8 name, as
 * the volume's own upcase table folds it. The file search and Imprint compare names under it, so a name the
 * one finds equal the other finds equal. Windows only.
 */

#ifdef _WIN32

#include <win_str.hpp>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <algorithm>
#include <string>
#include <string_view>

namespace yuzu::shared {

/// ASCII names fold by byte. Any other name goes UTF-8 to UTF-16 through win_str.hpp, the invariant locale's
/// upper-casing, and back. A name that does not convert back to its own bytes was not valid UTF-8 (the shared
/// conversion replaces an invalid sequence rather than failing), and one that cannot be folded compares as the
/// bytes it is.
[[nodiscard]] inline std::string windows_upcase(std::string_view name) {
    if (std::ranges::all_of(name, [](unsigned char c) { return c < 0x80; })) {
        std::string out(name);
        for (auto& c : out)
            if (c >= 'a' && c <= 'z')
                c = static_cast<char>(c - 'a' + 'A');
        return out;
    }
    const std::wstring wide = yuzu::win::to_wide(name);
    if (wide.empty() || yuzu::win::from_wide(wide.data(), static_cast<int>(wide.size())) != name)
        return std::string(name);
    const int wide_len = static_cast<int>(wide.size());
    const int up_len = ::LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_UPPERCASE, wide.data(), wide_len, nullptr, 0,
                                       nullptr, nullptr, 0);
    if (up_len <= 0)
        return std::string(name);
    std::wstring upper(static_cast<std::size_t>(up_len), L'\0');
    if (::LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_UPPERCASE, wide.data(), wide_len, upper.data(), up_len, nullptr,
                        nullptr, 0) != up_len)
        return std::string(name);
    std::string out = yuzu::win::from_wide(upper.data(), up_len);
    return out.empty() ? std::string(name) : out;
}

} // namespace yuzu::shared

#endif // _WIN32
