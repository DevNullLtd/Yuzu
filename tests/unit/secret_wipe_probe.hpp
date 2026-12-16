/**
 * secret_wipe_probe.hpp -- test observation of SecretBuffer's wipe (agents/shared/secret_bytes.hpp).
 *
 * A WipeProbe stores a recorder in the wipe hook of the test image and of agent core's image (a block destroyed
 * in agent core text reads that image's copy). The recorder runs inside a SecretBuffer
 * destructor after the block is zeroed and before it is freed, so it can read the block: it logs the block
 * address, the capacity and whether every byte was zero. The log lives for the whole process behind a mutex,
 * is cleared when a probe is armed, and is queried by block address, so an address reused by an earlier case
 * cannot match a later one.
 */
#pragma once

#include <secret_bytes.hpp>

#include <yuzu/agent/file_content_read.hpp>

#include <algorithm>
#include <cstddef>
#include <iterator>
#include <mutex>
#include <vector>

namespace yuzu::test {

struct WipeRecord {
    const void* block{nullptr};
    std::size_t capacity{0};
    bool all_zero{false};
};

namespace detail {

struct WipeLog {
    std::mutex mu;
    std::vector<WipeRecord> records;
};

inline WipeLog& wipe_log() {
    static WipeLog log;
    return log;
}

inline void record_wipe(const void* block, std::size_t capacity) noexcept {
    const auto* p = static_cast<const unsigned char*>(block);
    const bool zero = std::all_of(p, p + capacity, [](unsigned char b) { return b == 0; });
    try {
        auto& log = wipe_log();
        const std::lock_guard<std::mutex> lock(log.mu);
        log.records.push_back({block, capacity, zero});
    } catch (...) {
        // a failed push leaves the case without its record, which the case reports as a missing wipe
    }
}

} // namespace detail

class WipeProbe {
public:
    WipeProbe() {
        auto& log = detail::wipe_log();
        {
            const std::lock_guard<std::mutex> lock(log.mu);
            log.records.clear();
        }
        yuzu::shared::detail::wiped_hook.store(&detail::record_wipe);
        yuzu::agent::detail::set_secret_wipe_hook_for_test(&detail::record_wipe);
    }
    ~WipeProbe() {
        yuzu::shared::detail::wiped_hook.store(nullptr);
        yuzu::agent::detail::set_secret_wipe_hook_for_test(nullptr);
    }
    WipeProbe(const WipeProbe&) = delete;
    WipeProbe& operator=(const WipeProbe&) = delete;

    /// Every record of `block`, in the order the blocks were destroyed.
    [[nodiscard]] static std::vector<WipeRecord> records_of(const void* block) {
        auto& log = detail::wipe_log();
        const std::lock_guard<std::mutex> lock(log.mu);
        std::vector<WipeRecord> out;
        std::copy_if(log.records.begin(), log.records.end(), std::back_inserter(out),
                     [&](const WipeRecord& r) { return r.block == block; });
        return out;
    }

    /// True when `block` was destroyed exactly once, all zero, with capacity `capacity`.
    [[nodiscard]] static bool wiped_once(const void* block, std::size_t capacity) {
        const auto rs = records_of(block);
        return rs.size() == 1 && rs[0].capacity == capacity && rs[0].all_zero;
    }

    /// True when `block` was destroyed at least once and every record was all zero.
    [[nodiscard]] static bool wiped(const void* block) {
        const auto rs = records_of(block);
        return !rs.empty() && std::all_of(rs.begin(), rs.end(), [](const WipeRecord& r) { return r.all_zero; });
    }

    /// True when every block destroyed since the probe was armed was all zero when it was freed.
    [[nodiscard]] static bool every_record_zero() {
        auto& log = detail::wipe_log();
        const std::lock_guard<std::mutex> lock(log.mu);
        return std::all_of(log.records.begin(), log.records.end(), [](const WipeRecord& r) { return r.all_zero; });
    }

    [[nodiscard]] static std::size_t count() {
        auto& log = detail::wipe_log();
        const std::lock_guard<std::mutex> lock(log.mu);
        return log.records.size();
    }
};

} // namespace yuzu::test
