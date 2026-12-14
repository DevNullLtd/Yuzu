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
 * A HASH opens the file the same way (attributes only), judges the handle the same way (a recall attribute is
 * a placeholder and no hash call is made), and hands that held handle to agent core's bounded handle hash:
 * the one call that duplicates it, reads the file on its own worker with a deadline and a cancel flag, and
 * proves the stamp did not move. The call takes no callback, so the baseline's pacing acts between files on
 * Windows, the read runs in background I/O mode, and a stop reaches a running hash through the plugin's
 * cancel flag.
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
#include <win_str.hpp>
#include <win_thread_error_mode.hpp>

#include <yuzu/agent/confined_fs.hpp>
#include <yuzu/agent/win_file_hash.hpp>
#include <yuzu/agent/win_volumes.hpp>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::imprint {

namespace {

namespace fsw = yuzu::shared::fs_walk;
namespace wr = yuzu::shared::fs_walk::win_rules;
namespace cfs = yuzu::agent::confined_fs;

/// What an opened handle says about its entry.
enum class Judgement { file, recalled, link, other };

[[nodiscard]] Judgement judge(const cfs::OpenFileResult& opened) noexcept {
    if (wr::has_recall(opened.attributes))
        return Judgement::recalled;
    const wr::Listed now = wr::classify(opened.attributes, opened.reparse_tag);
    if (now.type == fsw::DirEntry::Type::file && !now.gap)
        return Judgement::file;
    return now.type == fsw::DirEntry::Type::link ? Judgement::link : Judgement::other;
}

} // namespace

/// What a bounded handle hash's answer means for the file's row (declared in imprint_fs.hpp for its test).
HashKind hash_kind_of(const yuzu::agent::win::HandleHashResult& r) noexcept {
    using yuzu::agent::BoundedStatus;
    using yuzu::agent::win::HandleHashOutcome;
    switch (r.status) {
    case BoundedStatus::Completed:
        break;
    case BoundedStatus::TimedOut:
        return HashKind::timeout;
    case BoundedStatus::Busy:
    case BoundedStatus::Abandoned:
    case BoundedStatus::Rejected:
        return HashKind::busy; // another hash is in flight or its worker has not returned: a later batch
    }
    switch (r.outcome) {
    case HandleHashOutcome::ok:
        return HashKind::ok;
    case HandleHashOutcome::cancelled:
        return HashKind::interrupted;
    case HandleHashOutcome::timeout:
        return HashKind::timeout;
    case HandleHashOutcome::not_regular:
        return HashKind::not_regular;
    case HandleHashOutcome::link:
        return HashKind::link;
    case HandleHashOutcome::placeholder:
        return HashKind::placeholder;
    case HandleHashOutcome::changed:
        return HashKind::changed;
    case HandleHashOutcome::sharing_violation:
        return HashKind::sharing_violation;
    case HandleHashOutcome::access_denied:
        return HashKind::access_denied;
    case HandleHashOutcome::oversize: // no cap is asked for
    case HandleHashOutcome::read_failed:
    case HandleHashOutcome::reopen_failed:
    case HandleHashOutcome::unsupported:
    case HandleHashOutcome::unknown:
        break;
    }
    return HashKind::read_failure;
}

namespace {

/// One unit's filesystem: the shared Windows leg for the drive root. Not thread-safe: one walk at a time, as
/// the leg. Everything is opened lazily, on first use, on the thread that walks, and closed in the leg's
/// destructor.
class WinFs {
public:
    WinFs(char drive, std::string fs_type, std::shared_ptr<const std::atomic<bool>> cancel)
        : cancel_(std::move(cancel)),
          leg_(std::string{drive, ':', '\\'}, {},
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

    /// The hash of the file at `path`, whose directory is the leg's current or a new directory of the drive. The
    /// stop hook is asked once, before anything is opened.
    [[nodiscard]] HashAnswer hash(const std::string& path, std::chrono::milliseconds deadline,
                                  const std::function<bool()>& between_reads) {
        HashAnswer answer; // read_failure until something better is known
        if (!between_reads()) {
            answer.kind = HashKind::interrupted;
            return answer;
        }
        const std::size_t slash = path.rfind('/');
        if (slash == std::string::npos || slash + 1 >= path.size())
            return answer;
        const std::string dir = path.substr(0, slash == 2 ? 3 : slash); // "X:/f" is the root's entry
        const auto held = leg_.acquire(dir);
        if (held.failure) {
            if (held.failure->list == fsw::ListError::permission_denied)
                answer.kind = HashKind::access_denied;
            else if (held.failure->list == fsw::ListError::dataless)
                answer.kind = HashKind::placeholder;
            return answer;
        }
        const cfs::OpenFileResult opened = cfs::open_file_attributes_at(held.handle, path.substr(slash + 1), leg_.identity());
        if (!opened.h.valid()) {
            if (wr::list_error_of(opened.reason, static_cast<std::uint32_t>(opened.os_error), opened.reparse_tag) ==
                fsw::ListError::permission_denied)
                answer.kind = HashKind::access_denied;
            return answer;
        }
        switch (judge(opened)) {
        case Judgement::file:
            break;
        case Judgement::recalled: // no hash call is made for a placeholder
            answer.kind = HashKind::placeholder;
            return answer;
        case Judgement::link:
            answer.kind = HashKind::link;
            return answer;
        case Judgement::other:
            answer.kind = HashKind::not_regular;
            return answer;
        }
        const yuzu::agent::win::HandleHashResult hashed = yuzu::agent::win::hash_file_handle_bounded(
            opened.h.get(), std::numeric_limits<std::uint64_t>::max(), deadline, cancel_,
            yuzu::agent::win::HashIoMode::background);
        answer.kind = hash_kind_of(hashed);
        if (answer.kind != HashKind::ok)
            return answer;
        const auto digest = digest_of_hex(hashed.hex);
        if (!digest)
            return HashAnswer{}; // digest text that is not 64 characters is a failed read
        answer.sha256 = *digest;
        answer.before = hashed.stamp; // the call proved the stamp equal before the first read and after the last
        answer.after = hashed.stamp;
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

    std::shared_ptr<const std::atomic<bool>> cancel_;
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

ImprintPlan plan_of_host() {
    return plan_windows(yuzu::agent::win::read_volumes(yuzu::agent::win::kVolumesDeadline), &fsw::live_drive_class);
}

ScopeGuard make_fs_scope() {
    return std::make_shared<FsScope>();
}

UnitFs make_unit_fs(const ImprintUnit& unit, std::shared_ptr<std::atomic<bool>> cancel,
                    std::function<void(const std::string&)> /*on_access*/) {
    const auto fs = std::make_shared<WinFs>(fsw::drive_of_walk_path(unit.walk_root).value_or('\0'), unit.fs_type,
                                            std::move(cancel));
    UnitFs out;
    out.ops.list = [fs](const std::string& dir, std::size_t cap) { return fs->list(dir, cap); };
    out.ops.list_page = [fs](const std::string& dir, const fsw::ListFloor& floor, std::size_t cap,
                             const std::function<bool()>& stop) { return fs->list_page(dir, floor, cap, stop); };
    out.ops.open_file = [](const std::string&) -> std::optional<fsw::FileView> { return std::nullopt; }; // never read
    out.ops.now = [] { return std::chrono::steady_clock::now(); };
    out.stamp = [fs](const std::string& dir, const fsw::DirEntry& entry) { return fs->stamp(dir, entry); };
    out.hash = [fs](const std::string& path, std::chrono::milliseconds deadline,
                    const std::function<bool()>& between_reads) { return fs->hash(path, deadline, between_reads); };
    return out;
}

} // namespace yuzu::imprint

#endif // _WIN32
