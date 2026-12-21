#pragma once

/**
 * busy_device_load.hpp -- a device-load reader that always reads busy and counts its readings. The walk reads
 * (test_walk_read.cpp) and the handle hash (test_win_file_hash.cpp) install it through set_device_load_for_test to
 * prove they ask the device before they read.
 */

#include "device_load_read.hpp" // agents/core/src

#include <atomic>

namespace yuzu::test {

inline std::atomic<int> busy_load_reads{0};

inline yuzu::shared::DeviceLoadReading counted_busy_reading(yuzu::agent::DeviceLoadBaseline&) {
    ++busy_load_reads;
    yuzu::shared::DeviceLoadReading r;
    r.cpu_pct = 99.0;
    return r;
}

} // namespace yuzu::test
