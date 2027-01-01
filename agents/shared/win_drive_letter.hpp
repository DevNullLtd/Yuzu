// win_drive_letter.hpp -- the one drive-letter rule of the Windows legs. Pure, no OS header, so the rules headers
// that state "no OS header" (fs_walk_win_rules.hpp, file_search_win_rules.hpp) and the opener share it.
#pragma once

namespace yuzu::win {

/// An ASCII drive letter, `A` to `Z` or `a` to `z`: the one letter rule of this opener.
[[nodiscard]] constexpr bool is_drive_letter(wchar_t c) noexcept {
    return (c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z');
}

} // namespace yuzu::win
