/**
 * imprint_fs_win.cpp -- the Windows shell of the baseline. See imprint_fs.hpp. Empty elsewhere.
 *
 * Listing, stamping and hashing are agent core's (yuzu/agent/walk_read.hpp): every directory is opened relative
 * to the handle of its parent under the cloud policy of the file search, a file is opened attributes-only and
 * judged on its handle, and the digest comes from the one bounded handle hash at background I/O priority, its
 * reads paced by the device's load. STAMPING decides a placeholder from the listing's attributes before any
 * call: such a file is never opened.
 */

#ifdef _WIN32

#include "imprint_fs.hpp"

#include <fs_walk_win.hpp>
#include <win_str.hpp>
#include <win_upcase.hpp>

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

std::string windows_upcase(std::string_view name) { return yuzu::shared::windows_upcase(name); }

ImprintPlan plan_of_host(std::shared_ptr<std::atomic<bool>> /*cancel*/) {
    return plan_windows(yuzu::agent::win::read_volumes(yuzu::agent::win::kVolumesDeadline), &fsw::live_drive_class);
}

ScopeGuard make_fs_scope() {
    return yuzu::agent::walk_thread_scope();
}

UnitFs make_unit_fs(const ImprintUnit& unit, const UnitTags& tags, std::shared_ptr<std::atomic<bool>> cancel) {
    UnitFs fs = unit_fs_of({unit.walk_root, unit.prune, unit.fs_type, tags.key, tags.read}, std::move(cancel));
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
