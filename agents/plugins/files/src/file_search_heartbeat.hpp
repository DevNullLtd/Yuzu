/**
 * file_search_heartbeat.hpp -- the files plugin's heartbeat counters: the eight keys, their totals since the last
 * start and the one call that stores a total, behind a quiesce with a bound. Portable and header-only; the store is
 * injected, so the unit suites drive it with no KV file.
 *
 * THE PROTOCOL. publish() holds the mutex for its whole call. For each non-zero count it adds to the total, then
 * ADMITS the store call by reading the stopping flag clear under the mutex, and makes the call. quiesce() sets the
 * flag first and then waits for the mutex until `give_up` at the latest:
 *   owned      the store is dropped and the answer is true: no store call is running and none starts until the next
 *              start();
 *   not owned  the answer is false and the store stays in place: the publish() that holds the mutex makes AT MOST ONE
 *              more store call, the one it admitted before it read the flag, which may begin after quiesce() has
 *              answered, and none after it.
 * start() takes the mutex, so it follows a call still admitted from an earlier run. The store is written only under
 * the mutex and read only by the thread that holds it.
 */
#pragma once

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>

namespace yuzu::file_search {

// The plugin's own KV namespace, read by the agent on every heartbeat (docs/observability-conventions.md,
// "Plugin heartbeat-tag bridge"): at most eight keys, each a bounded counter of what slices did since the
// agent started.
inline constexpr std::array<const char*, 8> kHeartbeatKeys = {
    "heartbeat.slices",    "heartbeat.budget_stops", "heartbeat.stalled", "heartbeat.unstable",
    "heartbeat.timed_out", "heartbeat.rejected",     "heartbeat.failed",  "heartbeat.gaps"};

class HeartbeatPublisher {
public:
    using Store = std::function<void(std::string_view key, const std::string& value)>;

    /// Stores through `store` from here on, with the totals at zero. `admitted` is a test seam: it runs between
    /// admitting a store call and making it.
    void start(Store store, std::function<void()> admitted = {}) {
        const std::lock_guard lock(mutex_);
        store_ = std::move(store);
        admitted_ = std::move(admitted);
        totals_.fill(0);
        stopping_.store(false);
    }

    /// Adds `delta` (kHeartbeatKeys order) to the totals and stores each total that moved.
    void publish(const std::array<std::uint64_t, 8>& delta) {
        const std::lock_guard lock(mutex_);
        for (std::size_t i = 0; i < delta.size(); ++i) {
            if (delta[i] == 0)
                continue;
            totals_[i] += delta[i];
            if (stopping_.load())
                continue;
            if (admitted_)
                admitted_();
            store_(kHeartbeatKeys[i], std::to_string(totals_[i]));
        }
    }

    /// Stops the storing, waiting for a publish() in progress until `give_up` at the latest. See THE PROTOCOL.
    [[nodiscard]] bool quiesce(std::chrono::steady_clock::time_point give_up) {
        stopping_.store(true);
        const std::unique_lock lock(mutex_, give_up);
        if (!lock.owns_lock())
            return false;
        store_ = nullptr;
        admitted_ = nullptr;
        return true;
    }

private:
    std::timed_mutex mutex_;
    std::atomic<bool> stopping_{true}; // set until the first start()
    std::array<std::uint64_t, 8> totals_{};
    Store store_;
    std::function<void()> admitted_;
};

} // namespace yuzu::file_search
