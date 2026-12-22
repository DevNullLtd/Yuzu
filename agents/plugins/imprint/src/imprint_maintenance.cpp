/**
 * imprint_maintenance.cpp -- the tick and the worker thread. See imprint_maintenance.hpp.
 */

#include "imprint_maintenance.hpp"

#include <spdlog/spdlog.h>

namespace yuzu::imprint {

TickOutcome run_tick(ImprintDb& db, const std::function<bool()>& stop_requested,
                     int64_t now_epoch_seconds, StuckLog& stuck_log) {
    TickOutcome outcome = TickOutcome::idle;
    for (int batch = 0; batch < kMaxBatchesPerTick && !stop_requested(); ++batch) {
        // Each batch reads the settings under the store lock it runs in: off, it does nothing, so no
        // batch starts after a configure that switched the index off has answered.
        const auto step = db.enforce_budget(kBatchRows, kBatchPages, now_epoch_seconds);
        if (!step) {
            spdlog::warn("Imprint: the budget could not be enforced: {}", step.error());
            return TickOutcome::store_error;
        }
        const auto line = stuck_log.note(step->pending && step->stuck, now_epoch_seconds);
        if (line == StuckLog::Line::cleared)
            spdlog::info("Imprint: the store has left the over-budget state: it is within its budget, "
                         "or the index is switched off");
        else if (line != StuckLog::Line::none)
            spdlog::warn("Imprint: the store is over its budget and has nothing left to evict");
        if (!step->pending)
            return TickOutcome::idle; // off, or within the budget
        if (step->stuck)
            return TickOutcome::idle;
        outcome = TickOutcome::more;
    }
    return outcome;
}

CancelFlag StepFlags::begin(CancelFlag fresh) {
    std::lock_guard lock(mu_);
    if (latched_)
        fresh->store(true);
    current_ = fresh;
    return fresh;
}

void StepFlags::interrupt() noexcept {
    std::lock_guard lock(mu_);
    if (current_)
        current_->store(true);
}

void StepFlags::latch() noexcept {
    std::lock_guard lock(mu_);
    latched_ = true;
    shutdown_->store(true);
    if (current_)
        current_->store(true);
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
    const TickEnv env{
        [this] {
            std::lock_guard lock(mu_);
            return stop_;
        },
        [this](std::chrono::milliseconds time) {
            std::unique_lock nap_lock(mu_);
            return cv_.wait_for(nap_lock, time, [this] { return stop_ || wake_; });
        }};
    std::unique_lock lock(mu_);
    while (!stop_) {
        wake_ = false;
        lock.unlock();
        TickOutcome outcome = TickOutcome::store_error;
        try {
            outcome = tick_(env);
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
