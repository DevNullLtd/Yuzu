/**
 * imprint_fs_win.cpp -- the Windows shell of the baseline. See imprint_fs.hpp. Empty elsewhere.
 *
 * Listing, stamping and hashing are agent core's (yuzu/agent/walk_read.hpp): every directory is opened relative
 * to the handle of its parent under the cloud policy of the file search, a file is opened attributes-only and
 * judged on its handle, and the digest comes from the one bounded handle hash at background I/O priority, so
 * the pace is applied between files. STAMPING decides a placeholder from the listing's attributes before any
 * call: such a file is never opened.
 */

#ifdef _WIN32

#include "imprint_fs.hpp"

#include <fs_walk_win.hpp>
#include <win_str.hpp>

#include <yuzu/agent/win_volumes.hpp>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>

namespace yuzu::imprint {

namespace fsw = yuzu::shared::fs_walk;

std::string windows_upcase(std::string_view name) {
    if (std::ranges::all_of(name, [](unsigned char c) { return c < 0x80; })) {
        std::string out(name);
        for (auto& c : out)
            if (c >= 'a' && c <= 'z')
                c = static_cast<char>(c - 'a' + 'A');
        return out;
    }
    // Not ASCII: UTF-8 to UTF-16, the invariant locale's upper-casing, back to UTF-8. A name that does not
    // convert back to its own bytes was not valid UTF-8, and one that cannot be folded compares as the bytes
    // it is.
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

ImprintPlan plan_of_host(std::shared_ptr<std::atomic<bool>> /*cancel*/) {
    return plan_windows(yuzu::agent::win::read_volumes(yuzu::agent::win::kVolumesDeadline), &fsw::live_drive_class);
}

ScopeGuard make_fs_scope() {
    return yuzu::agent::walk_thread_scope();
}

UnitFs make_unit_fs(const ImprintUnit& unit, std::shared_ptr<std::atomic<bool>> cancel) {
    UnitFs fs = unit_fs_of({unit.walk_root, unit.prune, unit.fs_type}, std::move(cancel), false);
    fs.stamp = [stamp = std::move(fs.stamp)](const std::string& dir, const fsw::DirEntry& entry) {
        const auto attributes = static_cast<std::uint32_t>(entry.leg_hint >> 32);
        if (fsw::win_rules::has_recall(attributes)) { // decided from the listing: a placeholder is never opened
            StampAnswer answer;
            answer.kind = StampAnswer::Kind::placeholder;
            return answer;
        }
        return stamp(dir, entry);
    };
    return fs;
}

} // namespace yuzu::imprint

#endif // _WIN32
