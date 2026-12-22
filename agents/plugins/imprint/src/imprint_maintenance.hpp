/**
 * imprint_maintenance.hpp -- the maintenance worker: the plugin's one thread, and the tick it runs.
 *
 * The worker owns a std::thread. Its destructor signals the thread and joins it, so no thread
 * outlives the plugin (ADR-3019 invariant 7). A tick is a bounded run of batches that checks the
 * stop request between batches, so a join returns within one batch of eviction or trim, or within
 * one coalesce of at most kMaxCoalesceNames names (the one step that deletes more than a batch).
 * run_tick reads the settings and enforces the byte budget; it reads no file. The plugin's tick then
 * runs one step of the baseline (imprint_baseline.hpp), which lists and hashes through the operating
 * system's side (imprint_fs.hpp) and waits only through TickEnv::nap, so a stop request ends a wait.
 */
#pragma once

#include "imprint_db.hpp"

#include <yuzu/plugin.hpp>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <utility>

namespace yuzu::imprint {

/// Batches one tick runs at most before it returns and lets the worker wait.
inline constexpr int kMaxBatchesPerTick = 8;
/// Names evicted and pages trimmed per batch.
inline constexpr int64_t kBatchRows = 500;
inline constexpr int64_t kBatchPages = 256;
/// How long an idle worker waits before its next tick unless it is woken.
inline constexpr std::chrono::seconds kTickInterval{60};

enum class TickOutcome {
    idle,        ///< nothing to do: the switch is off, or the store is within its budget
    more,        ///< a batch ran and the budget is not yet met: tick again at once
    store_error, ///< the settings or the store could not be read or written
};

/// How often a store that stays over its budget with nothing to evict logs that again.
inline constexpr int64_t kStuckLogIntervalSeconds = 3600;

/// What a tick says about a store that is over its budget with nothing left to evict: a line on entering the state,
/// one each kStuckLogIntervalSeconds while it holds and one on leaving it, never one per tick. The wall clock sets
/// the interval only; a clock that reads behind the last line logs again.
class StuckLog {
public:
    enum class Line { none, entered, still, cleared };
    [[nodiscard]] Line note(bool stuck, int64_t now_epoch_seconds) noexcept {
        if (!stuck) {
            const bool was = stuck_;
            stuck_ = false;
            return was ? Line::cleared : Line::none;
        }
        const bool entered = !stuck_;
        const bool due = now_epoch_seconds < last_ || now_epoch_seconds - last_ >= kStuckLogIntervalSeconds;
        if (!entered && !due)
            return Line::none;
        stuck_ = true;
        last_ = now_epoch_seconds;
        return entered ? Line::entered : Line::still;
    }

private:
    bool stuck_{false};
    int64_t last_{0};
};

/// One tick: up to kMaxBatchesPerTick batches, each reading the stored settings under the store lock
/// that runs it. Off means no index work and no store write: the settings are read and nothing else.
/// `stop_requested` is checked between batches. `stuck_log` decides which ticks write the stuck-store line.
[[nodiscard]] TickOutcome run_tick(ImprintDb& db, const std::function<bool()>& stop_requested,
                                   int64_t now_epoch_seconds, StuckLog& stuck_log);

/// The plugin's ABI containment, for every entry the agent calls: init and execute. Runs `leg` so that
/// no exception leaves it. A throw runs `on_throw` (itself contained: if it throws too, nothing
/// unwinds) and the call answers 1. A template, so the unit tests drive it with legs and handlers that
/// throw, and with an allocator that refuses.
template <class Leg, class OnThrow>
int contained(Leg&& leg, OnThrow&& on_throw) {
    try {
        return leg();
    } catch (...) {
        try {
            on_throw();
        } catch (...) {
        }
        return 1;
    }
}

/// An action body inside `contained`: a throw gets one `error|<token>` row and an UNAVAILABLE typed
/// status, and the action fails with 1.
template <class Leg>
int execute_contained(yuzu::CommandContext& ctx, std::string_view token, Leg&& leg) {
    return contained(std::forward<Leg>(leg), [&] {
        ctx.write_output(std::string{"error|"} + std::string{token});
        ctx.set_result_status(YUZU_RESULT_STATUS_UNAVAILABLE, YUZU_RESULT_COMPLETENESS_UNKNOWN,
                              std::string{token});
    });
}

/// What the worker gives a tick: the stop request, and a wait that a stop request or a wake ends. A tick that
/// has to wait (the baseline's governor naps between reads) waits through `nap`, so neither a join nor a
/// settings change sits out a nap.
struct TickEnv {
    std::function<bool()> stop_requested;
    /// Waits up to the given time; answers true when a stop request or a wake arrived, false when the time ran out.
    std::function<bool(std::chrono::milliseconds)> nap;
};

/// The cancel flag every bounded call of one step takes (agent core makes it: a worker can outlive the plugin).
using CancelFlag = std::shared_ptr<std::atomic<bool>>;

/// The cancel flags of the plugin's steps, shared by the plugin and the worker's tick. Every step runs under a flag
/// of its own, published BEFORE the step reads its settings, so a settings change committed after that read finds
/// the flag and ends the step. No flag is ever cleared: a hash worker that outlives its caller keeps the flag of the
/// step that started it, and reads nothing more once it is set.
class StepFlags {
public:
    /// `shutdown` (made by agent core) is the flag `latch` sets, for the calls that belong to no step.
    explicit StepFlags(CancelFlag shutdown) : shutdown_{std::move(shutdown)} {}
    /// Publishes `fresh` as the flag of the step that is about to begin and answers it. It is born set once `latch` ran.
    [[nodiscard]] CancelFlag begin(CancelFlag fresh);
    /// A committed settings change: ends the step in flight. A later step reads the new settings.
    void interrupt() noexcept;
    /// Shutdown: ends the step in flight, and every step after it begins ended.
    void latch() noexcept;
    /// The flag shutdown sets, for a bounded call made outside any step (the free-space probe of a configure).
    [[nodiscard]] const CancelFlag& shutdown_flag() const noexcept { return shutdown_; }

private:
    std::mutex mu_;
    CancelFlag current_;
    CancelFlag shutdown_;
    bool latched_{false};
};

/// The plugin's one worker thread. Runs `tick` at once, then again after each `interval` or sooner
/// when woken, and at once again while the tick answers `more`.
class MaintenanceWorker {
public:
    using Tick = std::function<TickOutcome(const TickEnv& env)>;

    MaintenanceWorker(Tick tick, std::chrono::milliseconds interval);
    /// Signals the thread and joins it.
    ~MaintenanceWorker();
    MaintenanceWorker(const MaintenanceWorker&) = delete;
    MaintenanceWorker& operator=(const MaintenanceWorker&) = delete;

    /// Runs a tick soon (the settings changed).
    void wake();
    /// Asks the thread to stop after its current batch; does not wait.
    void request_stop();
    /// Waits for the thread to end. Idempotent.
    void join();

private:
    void run();

    Tick tick_;
    std::chrono::milliseconds interval_;
    std::mutex mu_;
    std::condition_variable cv_;
    bool stop_{false};
    bool wake_{false};
    std::thread thread_;
};

} // namespace yuzu::imprint
