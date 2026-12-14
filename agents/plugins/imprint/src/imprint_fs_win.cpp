/**
 * imprint_fs_win.cpp -- the Windows shell of the baseline. See imprint_fs.hpp. Empty elsewhere.
 *
 * LISTING goes through the shared Windows directory leg (fsw::WinDirLeg), one per unit, built for the unit's
 * drive root with the cloud policy of the file search: every directory is opened relative to the handle of
 * its parent, so no open resolves a path and a directory swapped for a junction after it was listed is still
 * the held handle's directory. A populated cloud folder is listed, a folder marked recall-on-open or offline
 * is answered by the leg as a dataless gap (an excluded `placeholder` row), and every link tag stays a link.
 * The leg's default volume legs are not used: they type every reparse entry a link, and the walker drops a
 * link with no gap.
 *
 * STAMPING decides a placeholder from the listing's attributes before any open: such a file is never opened.
 * Any other file is opened by confined_fs::open_file_attributes_at, which asks for no data right, so its
 * handle can neither read nor recall a file. The handle's own attributes and tag are judged again (it must
 * still be a file with no recall bit), and the stamp is read from the handle.
 *
 * THE SCOPE of a walk or hash is the thread environment of the file search worker: background priority for
 * the thread's CPU and I/O, no hard-error dialog for a volume that is not ready, and the cloud files shown as
 * they are (thread-scoped, never the process-wide switch). The worker thread outlives every walk, so the
 * guard gives each back.
 */

#ifdef _WIN32

#include "imprint_fs.hpp"

#include <fs_walk_win.hpp>
#include <win_placeholder_view.hpp>
#include <win_thread_error_mode.hpp>

#include <yuzu/agent/confined_fs.hpp>
#include <yuzu/agent/win_volumes.hpp>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace yuzu::imprint {

namespace {

namespace fsw = yuzu::shared::fs_walk;
namespace wr = yuzu::shared::fs_walk::win_rules;
namespace cfs = yuzu::agent::confined_fs;

/// What an opened handle says about its entry.
enum class Judgement { file, recalled, other };

[[nodiscard]] Judgement judge(const cfs::OpenFileResult& opened) noexcept {
    if (wr::has_recall(opened.attributes))
        return Judgement::recalled;
    const wr::Listed now = wr::classify(opened.attributes, opened.reparse_tag);
    return now.type == fsw::DirEntry::Type::file && !now.gap ? Judgement::file : Judgement::other;
}

/// One unit's filesystem: the shared Windows leg for the drive root. Not thread-safe: one walk at a time, as
/// the leg. Everything is opened lazily, on first use, on the thread that walks, and closed in the leg's
/// destructor.
class WinFs {
public:
    WinFs(char drive, std::string fs_type)
        : leg_(std::string{drive, ':', '\\'}, {},
               [drive](const std::string& dir) -> std::optional<std::vector<std::string>> {
                   if (fsw::drive_of_walk_path(dir) != drive)
                       return std::nullopt;
                   return fsw::walk_components(dir);
               },
               options_of(drive, std::move(fs_type))) {}

    [[nodiscard]] fsw::ListResult list(const std::string& dir, std::size_t cap) { return leg_.list(dir, cap); }

    [[nodiscard]] fsw::ListResult list_page(const std::string& dir, const fsw::ListFloor& floor, std::size_t cap,
                                            const std::function<bool()>& stop) {
        return leg_.list_page(dir, floor, cap, stop);
    }

    [[nodiscard]] StampAnswer stamp(const std::string& dir, const fsw::DirEntry& entry) {
        StampAnswer answer;
        const auto attributes = static_cast<std::uint32_t>(entry.leg_hint >> 32);
        if (wr::has_recall(attributes)) { // decided from the listing: a placeholder is never opened
            answer.kind = StampAnswer::Kind::placeholder;
            return answer;
        }
        const auto held = leg_.acquire(dir);
        if (held.failure)
            return answer;
        const cfs::OpenFileResult opened = cfs::open_file_attributes_at(held.handle, entry.name, leg_.identity());
        if (!opened.h.valid() || judge(opened) != Judgement::file)
            return answer; // unreadable for this slice
        const auto stamp = fsw::content_stamp(opened.h.get());
        if (!stamp)
            return answer;
        answer.kind = StampAnswer::Kind::stamped;
        answer.stamp = *stamp;
        return answer;
    }

private:
    [[nodiscard]] static fsw::WinDirLegOptions options_of(char drive, std::string fs_type) {
        fsw::WinDirLegOptions options;
        options.reparse = cfs::ReparseDirs::allow_populated_cloud;
        options.fs_name = std::move(fs_type);
        // Asked once, before the volume root is opened: a letter re-pointed at a removable or network drive
        // since the plan was made refuses every call of the leg.
        options.admit = [drive] { return drive != '\0' && fsw::live_drive_class(drive) == fsw::DriveClass::fixed; };
        return options;
    }

    fsw::WinDirLeg leg_;
};

/// The thread environment of a walk or a hash. Declaration order is the order each part is set; the
/// destructor ends background mode first and the members then put back the rest.
class FsScope {
public:
    FsScope() = default;
    ~FsScope() {
        if (background_)
            (void)::SetThreadPriority(::GetCurrentThread(), THREAD_MODE_BACKGROUND_END);
    }
    FsScope(const FsScope&) = delete; // a copy would end the mode twice
    FsScope& operator=(const FsScope&) = delete;

private:
    yuzu::win::ThreadErrorModeGuard errors_{SEM_FAILCRITICALERRORS};
    bool background_{::SetThreadPriority(::GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN) != 0};
    yuzu::win::ScopedExposedPlaceholderView view_;
};

} // namespace

ImprintPlan plan_of_host() {
    return plan_windows(yuzu::agent::win::read_volumes(yuzu::agent::win::kVolumesDeadline), &fsw::live_drive_class);
}

ScopeGuard make_fs_scope() {
    return std::make_shared<FsScope>();
}

UnitFs make_unit_fs(const ImprintUnit& unit, std::shared_ptr<std::atomic<bool>> /*cancel*/,
                    std::function<void(const std::string&)> /*on_access*/) {
    const auto fs = std::make_shared<WinFs>(fsw::drive_of_walk_path(unit.walk_root).value_or('\0'), unit.fs_type);
    UnitFs out;
    out.ops.list = [fs](const std::string& dir, std::size_t cap) { return fs->list(dir, cap); };
    out.ops.list_page = [fs](const std::string& dir, const fsw::ListFloor& floor, std::size_t cap,
                             const std::function<bool()>& stop) { return fs->list_page(dir, floor, cap, stop); };
    out.ops.open_file = [](const std::string&) -> std::optional<fsw::FileView> { return std::nullopt; }; // never read
    out.ops.now = [] { return std::chrono::steady_clock::now(); };
    out.stamp = [fs](const std::string& dir, const fsw::DirEntry& entry) { return fs->stamp(dir, entry); };
    return out;
}

} // namespace yuzu::imprint

#endif // _WIN32
