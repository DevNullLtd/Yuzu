/**
 * imprint_fs.hpp -- the operating system's half of the baseline: the one function that fills a Boundary.
 *
 * imprint_fs_posix.cpp defines it for Linux and macOS and imprint_fs_win.cpp for Windows; each file is empty
 * on the other family. Everything the baseline asks of the device goes through the Boundary this returns:
 * the volume plan, a unit's listings, stamps and hashes, the device load and the filesystem scope. Every
 * listing, stamp and hash is a bounded agent-core call (yuzu/agent/walk_read.hpp, ADR-3008): the plugin opens
 * nothing of the volumes it indexes, and a stalled disk holds no worker tick past the call's deadline, nor a
 * shutdown past the give-up grace.
 */
#pragma once

#include "imprint_baseline.hpp"

#include <device_load_read.hpp>

#include <yuzu/agent/walk_read.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace yuzu::imprint {

// ---- one unit, through agent core ----

/// The `tag_state` token of a tag call's outcome, from a closed set (a literal, never text from the OS). The
/// states with no stored digest (`changed`, `interrupted`) and the read-side kinds are `none`: the row's state
/// then reads "no tag written".
[[nodiscard]] constexpr std::string_view tag_state_of(yuzu::agent::WalkTagKind kind) noexcept {
    using K = yuzu::agent::WalkTagKind;
    switch (kind) {
    case K::written: return "written";
    case K::kept: return "kept";
    case K::timeout: return "timeout";
    case K::busy: return "busy";
    case K::access_denied: return "access_denied";
    case K::read_only: return "read_only";
    case K::ea_limit: return "ea_limit";
    case K::unsupported: return "unsupported";
    case K::failed: return "failed";
    case K::none:
    case K::changed:
    case K::interrupted:
    case K::lead:
    case K::absent:
    case K::mismatch: return "none";
    }
    return "none";
}

/// The filesystem of one volume through agent core's bounded reads. A listing or a stamp that did not complete
/// sets `unanswered`, and the listing reads as an error, never as an empty directory. A hash that did not
/// complete leaves its file pending.
[[nodiscard]] inline UnitFs unit_fs_of(yuzu::agent::WalkVolume volume, std::shared_ptr<std::atomic<bool>> cancel) {
    namespace fsw = yuzu::shared::fs_walk;
    namespace ya = yuzu::agent;
    const auto vol = std::make_shared<const ya::WalkVolume>(std::move(volume));
    const auto missed = std::make_shared<Unanswered>(Unanswered::none); // the calling thread only
    // The worst miss of the unit's reads stands: one past its deadline is not hidden by one that never started.
    const auto note_missed = [missed](ya::BoundedStatus status) {
        if (*missed != Unanswered::timed_out)
            *missed = status == ya::BoundedStatus::TimedOut ? Unanswered::timed_out : Unanswered::not_asked;
    };
    const auto page = [vol, cancel, note_missed](const std::string& dir, const fsw::ListFloor& floor, std::size_t cap) {
        ya::WalkPageRead r = ya::read_walk_page(*vol, dir, floor, cap, cancel, ya::kWalkPageDeadline);
        if (r.status != ya::BoundedStatus::Completed) {
            note_missed(r.status);
            r.list = {};
            r.list.error = true;
        }
        return std::move(r.list);
    };
    UnitFs fs;
    fs.ops.list = [page](const std::string& dir, std::size_t cap) { return page(dir, {}, cap); };
    fs.ops.list_page = [page](const std::string& dir, const fsw::ListFloor& floor, std::size_t cap,
                              const std::function<bool()>&) { return page(dir, floor, cap); };
    fs.ops.open_file = [](const std::string&) -> std::optional<fsw::FileView> { return std::nullopt; }; // never read
    fs.ops.now = [] { return std::chrono::steady_clock::now(); };
    fs.stamp = [vol, cancel, note_missed](const std::string& dir, const fsw::DirEntry& entry) {
        const ya::WalkStampRead r = ya::read_walk_stamp(*vol, dir, entry.name, cancel, ya::kWalkStampDeadline);
        StampAnswer answer;
        if (r.status != ya::BoundedStatus::Completed) {
            note_missed(r.status);
            return answer;
        }
        answer.kind = r.kind;
        answer.stamp = r.stamp;
        if (r.tag == ya::WalkTagKind::lead) // a lead is the 64 hex characters a verified tag named, or nothing
            answer.lead = digest_of_hex(r.lead);
        return answer;
    };
    fs.hash = [vol, cancel](const std::string& path, std::chrono::milliseconds deadline) {
        HashAnswer answer; // read_failure until something better is known
        const ya::WalkHashRead r =
            ya::hash_walk_file(*vol, path, pace_limits(), cancel, deadline);
        if (r.status != ya::BoundedStatus::Completed) {
            answer.kind = r.status == ya::BoundedStatus::TimedOut ? HashKind::timeout : HashKind::busy;
            return answer;
        }
        const auto digest = r.kind == HashKind::ok ? digest_of_hex(r.hex) : std::nullopt;
        if (r.kind == HashKind::ok && !digest)
            return answer; // digest text that is not 64 characters is a failed read
        answer.kind = r.kind;
        if (digest)
            answer.sha256 = *digest;
        answer.before = r.before;
        answer.after = r.after;
        answer.tag = tag_state_of(r.tag);
        return answer;
    };
    fs.unanswered = [missed] { return *missed; };
    return fs;
}

// ---- the three things each OS shell defines ----

/// The plan of this device: its mount table or volume list through plan_posix or plan_windows.
/// `cancel` ends the wait for the mount table (Linux and macOS; the Windows volume list has its own deadline).
[[nodiscard]] ImprintPlan plan_of_host(std::shared_ptr<std::atomic<bool>> cancel = nullptr);

/// The filesystem of one unit, for the length of one slice or batch. `tags` are the tag legs it carries (empty:
/// none; the walk shell hands them to agent core's hash and stamp reads). `cancel` is the step's flag, set by a
/// committed configure or by shutdown (null: none).
[[nodiscard]] UnitFs make_unit_fs(const ImprintUnit& unit, const UnitTags& tags, std::shared_ptr<std::atomic<bool>> cancel);

#ifdef _WIN32
/// The change journal of one unit's volume: agent core's bounded journal reads as imprint_notify.hpp maps them. An
/// NTFS volume walked from its drive letter has one; any other is answered unavailable.
[[nodiscard]] NotifyCapture notify_capture_of_unit(const ImprintUnit& unit);
[[nodiscard]] NotifyBatch notify_read_of_unit(const ImprintUnit& unit, const std::string& position,
                                              const NotifyExcluded& excluded, const std::function<bool()>& out_of_time);
#endif

/// The guard held around a walk or a hash: agent core's thread scope; null when work cannot be made safe.
[[nodiscard]] ScopeGuard make_fs_scope();

/// The Boundary of this device. `store_dirs` are the directory holding imprint.db in the walk's spelling,
/// once per spelling the store is reached by. `data_dir` is the agent's data directory, where the device tag key is
/// kept (opened only when tags are on).
/// `nap` waits (the worker passes a wait that a stop request ends), `free_disk` probes the volume holding the
/// store, and `cancel` is the step's flag, set by a committed configure or by shutdown: a hash in flight stops at
/// its next read and a read stalled in the OS is left behind.
/// Nothing here is held between ticks: each tick copies the load reader and takes a fresh device-load baseline.
[[nodiscard]] inline Boundary make_boundary(std::vector<std::string> store_dirs, std::filesystem::path data_dir,
                                            std::function<void(std::chrono::milliseconds)> nap,
                                            std::function<std::optional<int64_t>()> free_disk,
                                            std::shared_ptr<std::atomic<bool>> cancel) {
    Boundary b;
    b.plan = [cancel] { return plan_of_host(cancel); };
    b.open_tag_key = [data_dir = std::move(data_dir), cancel] {
        const yuzu::agent::WalkTagKeyRead r =
            yuzu::agent::open_walk_tag_key(data_dir, cancel, yuzu::agent::kWalkTagKeyDeadline);
        return TagKeyOpened{r.key, yuzu::agent::walk_tag_key_state_of(r)};
    };
    b.open_unit = [cancel = std::move(cancel)](const ImprintUnit& unit, const UnitTags& tags) {
        return make_unit_fs(unit, tags, cancel);
    };
#ifdef _WIN32
    b.notify_capture = &notify_capture_of_unit;
    b.notify_read = &notify_read_of_unit;
#endif
    b.load = [baseline = yuzu::agent::DeviceLoadBaseline{}]() mutable {
        return yuzu::agent::keep_load_read(
            baseline, yuzu::agent::read_device_load(baseline, yuzu::agent::kDeviceLoadDeadline));
    };
    b.now = [] { return yuzu::shared::file_search::Clock::now(); };
    b.nap = std::move(nap);
    b.free_disk = std::move(free_disk);
    b.fs_scope = &make_fs_scope;
    b.store_dirs = std::move(store_dirs);
    return b;
}

} // namespace yuzu::imprint
