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

#include <win_str.hpp> // the Windows headers

namespace yuzu::processes {

/// A name that is not valid UTF-8 converts to nothing (MB_ERR_INVALID_CHARS), so it is equal to no
/// name, itself included: two accounts whose names differ only in bad bytes are never one account.
[[nodiscard]] inline std::wstring strict_wide(std::string_view s) {
    const int len = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(),
                                          static_cast<int>(s.size()), nullptr, 0);
    if (len <= 0)
        return {};
    std::wstring ws(static_cast<size_t>(len), L'\0');
    ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()),
                          ws.data(), len);
    return ws;
}

/// Whether two UTF-8 names are equal ignoring case, by CompareStringOrdinal. A name that is not
/// valid UTF-8 is equal to nothing.
[[nodiscard]] inline bool win_name_equal(std::string_view a, std::string_view b) {
    if (a.empty() || b.empty())
        return a.empty() && b.empty();
    const std::wstring left = strict_wide(a), right = strict_wide(b);
    if (left.empty() || right.empty())
        return false;
    return ::CompareStringOrdinal(left.data(), static_cast<int>(left.size()), right.data(),
                                  static_cast<int>(right.size()), TRUE) == CSTR_EQUAL;
}

} // namespace yuzu::processes

#endif // _WIN32
