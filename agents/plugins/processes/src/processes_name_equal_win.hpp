/**
 * processes_name_equal_win.hpp -- how the processes plugin's `user` filter compares account names
 * on Windows: the OS's own ordinal comparison, ignoring case, so a name with a letter outside
 * ASCII is judged as Windows judges it. Windows only: the shell passes it to the filters, whose
 * default folds ASCII case alone.
 */
#pragma once

#ifdef _WIN32

#include <string>
#include <string_view>

#include <win_str.hpp> // yuzu::win::to_wide

namespace yuzu::processes {

/// Whether two UTF-8 names are equal ignoring case, by CompareStringOrdinal. A byte that is not
/// valid UTF-8 reads as U+FFFD (to_wide converts without MB_ERR_INVALID_CHARS), so two names that
/// differ only in such bytes are equal.
[[nodiscard]] inline bool win_name_equal(std::string_view a, std::string_view b) {
    if (a.empty() || b.empty())
        return a.empty() && b.empty();
    const std::wstring left = yuzu::win::to_wide(a), right = yuzu::win::to_wide(b);
    if (left.empty() || right.empty())
        return false;
    return ::CompareStringOrdinal(left.data(), static_cast<int>(left.size()), right.data(),
                                  static_cast<int>(right.size()), TRUE) == CSTR_EQUAL;
}

} // namespace yuzu::processes

#endif // _WIN32
