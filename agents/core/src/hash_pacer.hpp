#pragma once

/**
 * hash_pacer.hpp -- the pace of a file hash on its worker: a SliceGovernor over the device's load, asked before
 * each read (the duty nap and the busy pause, ADR-3019 D6). Agent-core only.
 */

#include "device_load_read.hpp"

#include <file_search_governor.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <thread>

namespace yuzu::agent::detail {

class HashPacer {
public:
    /// No nap is taken at or past `deadline` from now. A set `cancel` (may be null) ends a nap.
    HashPacer(const yuzu::shared::file_search::GovernorLimits& limits, std::chrono::milliseconds deadline,
              const std::atomic<bool>* cancel)
        : load_(limits.load,
                [baseline = DeviceLoadBaseline{}]() mutable {
                    return keep_load_read(baseline, read_device_load(baseline, kDeviceLoadDeadline));
                },
                0),
          governor_(sliced(limits, deadline),
                    {[] { return yuzu::shared::file_search::Clock::now(); },
                     [cancel](std::chrono::milliseconds nap) {
                         using Clock = yuzu::shared::file_search::Clock;
                         const auto until = Clock::now() + nap;
                         while ((cancel == nullptr || !cancel->load(std::memory_order_acquire)) && Clock::now() < until)
                             std::this_thread::sleep_for(
                                 std::min<Clock::duration>(until - Clock::now(), std::chrono::milliseconds{100}));
                     }},
                    &load_) {}

    void pace() { governor_.pace(); }

private:
    [[nodiscard]] static yuzu::shared::file_search::GovernorLimits
    sliced(yuzu::shared::file_search::GovernorLimits limits, std::chrono::milliseconds deadline) {
        limits.slice = deadline;
        return limits;
    }

    yuzu::shared::file_search::LoadTracker load_; // before governor_, which holds its address
    yuzu::shared::file_search::SliceGovernor governor_;
};

} // namespace yuzu::agent::detail
