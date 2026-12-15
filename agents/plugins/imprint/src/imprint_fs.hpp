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
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace yuzu::imprint {

/// The 32 bytes a 64-character hex digest names; nullopt when the text is not 64 characters long. The
/// callers pass a bounded hasher's own lower-case hex, so the characters themselves are not checked.
[[nodiscard]] inline std::optional<Sha256Digest> digest_of_hex(const std::string& hex) noexcept {
    if (hex.size() != 2 * std::tuple_size_v<Sha256Digest>)
        return std::nullopt;
    const auto nibble = [](char c) { return c >= 'a' ? c - 'a' + 10 : c - '0'; };
    Sha256Digest out{};
    for (std::size_t i = 0; i < out.size(); ++i)
        out[i] = static_cast<std::uint8_t>(nibble(hex[2 * i]) << 4 | nibble(hex[2 * i + 1]));
    return out;
}

// ---- one unit, through agent core ----

/// The filesystem of one volume through agent core's bounded reads. A listing or a stamp that did not complete
/// sets `unanswered`, and the listing reads as an error, never as an empty directory. A hash that did not
/// complete leaves its file pending. `paces_hash`: whether the hash worker naps between its reads (POSIX).
[[nodiscard]] inline UnitFs unit_fs_of(yuzu::agent::WalkVolume volume, std::shared_ptr<std::atomic<bool>> cancel,
                                       bool paces_hash) {
    namespace fsw = yuzu::shared::fs_walk;
    namespace ya = yuzu::agent;
    const auto vol = std::make_shared<const ya::WalkVolume>(std::move(volume));
    const auto missed = std::make_shared<Unanswered>(Unanswered::none); // the calling thread only
    const auto note_missed = [missed](ya::BoundedStatus status) {
        if (*missed == Unanswered::none)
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
        if (r.kind == ya::WalkStampKind::placeholder)
            answer.kind = StampAnswer::Kind::placeholder;
        else if (r.kind == ya::WalkStampKind::stamped)
            answer.kind = StampAnswer::Kind::stamped;
        answer.stamp = r.stamp;
        return answer;
    };
    fs.hash = [vol, cancel](const std::string& path, std::chrono::milliseconds deadline,
                            const std::function<bool()>& between_reads) {
        HashAnswer answer; // read_failure until something better is known
        if (!between_reads()) {
            answer.kind = HashKind::interrupted;
            return answer;
        }
        const ya::WalkHashRead r = ya::hash_walk_file(
            *vol, path, yuzu::shared::file_search::GovernorLimits{}.duty_percent, cancel, deadline);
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
        return answer;
    };
    fs.paces_hash = paces_hash;
    fs.unanswered = [missed] { return *missed; };
    return fs;
}

// ---- the three things each OS shell defines ----

/// The plan of this device: its mount table or volume list through plan_posix or plan_windows.
/// `cancel` ends the wait for the mount table (Linux and macOS; the Windows volume list has its own deadline).
[[nodiscard]] ImprintPlan plan_of_host(std::shared_ptr<std::atomic<bool>> cancel = nullptr);

/// The filesystem of one unit, for the length of one slice or batch. `cancel` is the plugin's flag that a
/// shutdown sets (null: none).
[[nodiscard]] UnitFs make_unit_fs(const ImprintUnit& unit, std::shared_ptr<std::atomic<bool>> cancel);

/// The guard held around a walk or a hash: agent core's thread scope; null when work cannot be made safe.
[[nodiscard]] ScopeGuard make_fs_scope();

/// The Boundary of this device. `store_dirs` are the directory holding imprint.db in the walk's spelling,
/// once per spelling the store is reached by.
/// `nap` waits (the worker passes a wait that a stop request ends), `free_disk` probes the volume holding the
/// store, and `cancel` is the plugin's flag that a shutdown sets: a hash in flight stops at its next read and
/// a read stalled in the OS is left behind.
/// Nothing here is held between ticks: each tick copies the load reader and takes a fresh device-load baseline.
[[nodiscard]] inline Boundary make_boundary(std::vector<std::string> store_dirs, std::function<void(std::chrono::milliseconds)> nap,
                                            std::function<std::optional<int64_t>()> free_disk,
                                            std::shared_ptr<std::atomic<bool>> cancel) {
    Boundary b;
    b.plan = [cancel] { return plan_of_host(cancel); };
    b.open_unit = [cancel = std::move(cancel)](const ImprintUnit& unit) { return make_unit_fs(unit, cancel); };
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
