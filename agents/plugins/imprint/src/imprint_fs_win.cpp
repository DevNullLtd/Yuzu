/**
 * imprint_fs_win.cpp -- the Windows shell of the baseline. See imprint_fs.hpp. Empty elsewhere.
 *
 * Listing, stamping and hashing are agent core's (yuzu/agent/walk_read.hpp): every directory is opened relative
 * to the handle of its parent under the cloud policy of the file search, a file is opened attributes-only and
 * judged on its handle, and the digest comes from the one bounded handle hash at background I/O priority, its
 * reads paced by the device's load. STAMPING decides a placeholder from the listing's attributes before any
 * call: such a file is never opened. The change journal is read through agent core's two bounded reads of
 * it and the names read; what their answers mean is imprint_notify.hpp's.
 */

#ifdef _WIN32

#include "imprint_fs.hpp"

#include <fs_walk_win.hpp>
#include <win_str.hpp>
#include <win_upcase.hpp>

#include <yuzu/agent/win_ntfs_enum.hpp>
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

NotifyCapture notify_capture_of_unit(const ImprintUnit& unit) {
    namespace win = yuzu::agent::win;
    const auto volume = notify_volume_of(unit.fs_type, unit.walk_root);
    if (!volume)
        return {NotifyCapture::Kind::unavailable, {}, kNotifyCauseVolume};
    return notify_capture_of(win::read_usn_journal_position(*volume, win::kUsnJournalDeadline));
}

NotifyBatch notify_read_of_unit(const ImprintUnit& unit, const std::string& position, const NotifyExcluded& excluded,
                                const std::function<bool()>& out_of_time) {
    namespace win = yuzu::agent::win;
    const auto volume = notify_volume_of(unit.fs_type, unit.walk_root);
    if (!volume) { // no position of such a volume is ever captured: one that is held cannot be read from
        NotifyBatch out;
        out.kind = NotifyBatch::Kind::gap;
        out.cause = kNotifyCauseVolume;
        return out;
    }
    return notify_read_of(
        position,
        [&](std::uint64_t journal, std::uint64_t usn) {
            return win::read_usn_journal(*volume, journal, usn, win::kUsnJournalDeadline);
        },
        [&](const std::vector<win::NtfsFileId>& ids) {
            return win::read_file_names_by_id(*volume, ids, win::kFileNamesDeadline);
        },
        excluded, out_of_time);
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
