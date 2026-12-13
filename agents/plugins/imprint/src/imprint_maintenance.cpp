/**
 * imprint_maintenance.cpp -- the tick and the worker thread. See imprint_maintenance.hpp.
 */

#include "imprint_maintenance.hpp"

#include <spdlog/spdlog.h>

namespace yuzu::imprint {

TickOutcome run_tick(ImprintDb& db, const std::function<bool()>& stop_requested,
                     int64_t now_epoch_seconds) {
    const auto settings = db.settings();
    if (!settings) {
        spdlog::warn("Imprint: the settings could not be read: {}", settings.error());
        return TickOutcome::store_error;
    }
    if (!settings->enabled)
        return TickOutcome::idle; // off: the index is kept and inert, and nothing is written

    TickOutcome outcome = TickOutcome::idle;
    for (int batch = 0; batch < kMaxBatchesPerTick && !stop_requested(); ++batch) {
        const auto step =
            db.enforce_budget(*settings, kBatchRows, kBatchPages, now_epoch_seconds);
        if (!step) {
            spdlog::warn("Imprint: the budget could not be enforced: {}", step.error());
            return TickOutcome::store_error;
        }
        if (!step->pending)
            return TickOutcome::idle;
        if (step->stuck) {
            spdlog::warn("Imprint: the store is over its budget and has nothing left to evict");
            return TickOutcome::idle;
        }
        outcome = TickOutcome::more;
    }
    return outcome;
}

MaintenanceWorker::MaintenanceWorker(Tick tick, std::chrono::milliseconds interval)
    : tick_{std::move(tick)}, interval_{interval}, thread_{[this] { run(); }} {}

MaintenanceWorker::~MaintenanceWorker() {
    request_stop();
    join();
}

void MaintenanceWorker::wake() {
    {
        std::lock_guard lock(mu_);
        wake_ = true;
    }
    cv_.notify_all();
}

void MaintenanceWorker::request_stop() {
    {
        std::lock_guard lock(mu_);
        stop_ = true;
    }
    cv_.notify_all();
}

void MaintenanceWorker::join() {
    if (thread_.joinable())
        thread_.join();
}

void MaintenanceWorker::run() {
    const std::function<bool()> stop_requested = [this] {
        std::lock_guard lock(mu_);
        return stop_;
    };
    std::unique_lock lock(mu_);
    while (!stop_) {
        wake_ = false;
        lock.unlock();
        TickOutcome outcome = TickOutcome::store_error;
        try {
            outcome = tick_(stop_requested);
        } catch (const std::exception& e) {
            spdlog::warn("Imprint: a maintenance tick failed: {}", e.what());
        } catch (...) {
            spdlog::warn("Imprint: a maintenance tick failed");
        }
        lock.lock();
        if (stop_)
            break;
        if (outcome != TickOutcome::more)
            cv_.wait_for(lock, interval_, [this] { return stop_ || wake_; });
    }
}

} // namespace yuzu::imprint
