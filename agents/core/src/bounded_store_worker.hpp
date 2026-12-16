#pragma once

/**
 * bounded_store_worker.hpp -- the worker behind BoundedStore (ADR-3008): one detached agent-core
 * thread that owns a context and runs one job at a time.
 *
 * AGENT-CORE TUs AND TEST IMAGES ONLY: a detached thread in plugin text can outlive the plugin.
 *
 * The context is a local of the thread: constructed there, used there and destroyed there. A job
 * owns everything it touches, because it can outlive the caller's frame. A job that returns false
 * is the last one: the thread destroys the context, then answers. The mutex guards flags only and
 * is never held while a job or the context's destructor runs.
 *
 * A caller never waits past its deadline. A job the thread has not taken by then is withdrawn and
 * the worker stays as it was. One that gives up on a running job, or a job that throws,
 * ends the worker for good: later calls answer Abandoned, and the thread destroys the context when
 * the job returns. Completed or TimedOut is decided once, under the mutex. request_stop() answers
 * every waiting caller TimedOut at once and refuses later calls with Rejected; a worker ended
 * before the stop keeps answering Abandoned.
 */

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <utility>

#include <yuzu/agent/bounded_status.hpp>

namespace yuzu::agent::detail {

/// At this many workers a caller gave up on that have not exited yet, no new worker starts.
inline constexpr int kMaxAbandonedStoreWorkers = 4;
inline std::atomic<int> g_abandoned_store_workers{0};
/// Workers whose context is not destroyed yet, process-wide.
inline std::atomic<int> g_live_store_workers{0};

/// The launcher production uses.
inline constexpr auto kDetachedThread = [](auto body) {
    std::thread{std::move(body)}.detach();
};

template <typename Context> class StoreWorker {
public:
    /// Returns false when no further job follows. `abandoned` turns true when the caller has
    /// given up on this worker.
    using Job = std::function<bool(Context&, const std::atomic<bool>& abandoned)>;

    /// Starts the thread through `launch`, which runs the body it is given on a new thread. A
    /// setup that throws (allocation, thread start) is Rejected and leaves nothing behind. At the
    /// abandoned-worker cap the answer is Abandoned and nothing starts.
    template <typename Launch>
    [[nodiscard]] static BoundedStatus start(std::shared_ptr<StoreWorker>& out,
                                             Launch launch) noexcept {
#if defined(YUZU_AGENT_CORE_CONSUMER) && !defined(YUZU_BOUNDED_DRIVER_TEST_IMAGE)
        // A plugin image can be unloaded under the detached thread running its code.
        static_assert(sizeof(Launch) == 0, "the store worker is agent-core only: use BoundedStore");
#endif
        if (g_abandoned_store_workers.load() >= kMaxAbandonedStoreWorkers)
            return BoundedStatus::Abandoned;
        try {
            auto self = std::make_shared<StoreWorker>();
            launch([self, live = std::make_unique<Live>()]() mutable noexcept {
                self->serve(std::move(live));
            });
            out = std::move(self);
            return BoundedStatus::Completed;
        } catch (...) {
            return BoundedStatus::Rejected;
        }
    }

    /// Runs `job` on the worker, after any job already there; `until` bounds the wait for the turn
    /// and the job together. Busy: another caller held the turn until the deadline and nothing
    /// ran. Rejected: the worker takes no more jobs, and the job did not run. TimedOut: no answer
    /// (the deadline passed or was already spent, request_stop() was called while this caller
    /// waited, or the job threw). Abandoned: the worker was ended by an earlier call, so the job
    /// did not run.
    [[nodiscard]] BoundedStatus run(std::chrono::steady_clock::time_point until, Job job) {
        Job withdrawn; // destroyed after the lock is released
        std::unique_lock lock{mtx_};
        if (ended_)
            return BoundedStatus::Abandoned;
        if (stop_ || closed_)
            return BoundedStatus::Rejected;
        ++turn_waiters_;
        cv_.notify_all();
        cv_.wait_until(lock, until, [this] { return stop_ || ended_ || closed_ || !busy_; });
        --turn_waiters_;
        if (ended_)
            return BoundedStatus::Abandoned;
        if (stop_) // this caller was waiting when the stop came
            return BoundedStatus::TimedOut;
        if (closed_)
            return BoundedStatus::Rejected;
        if (busy_)
            return BoundedStatus::Busy;
        if (std::chrono::steady_clock::now() >= until) // spent: nothing starts
            return BoundedStatus::TimedOut;
        job_ = std::move(job);
        busy_ = true;
        done_ = false;
        cv_.notify_all();
        cv_.wait_until(lock, until, [this] { return done_ || stop_; });
        if (!done_) {
            if (job_) { // the thread has not taken it: nothing runs and nothing is stuck
                withdrawn = std::exchange(job_, nullptr);
                busy_ = false;
                cv_.notify_all();
                return BoundedStatus::TimedOut;
            }
            give_up_locked();
            return BoundedStatus::TimedOut;
        }
        busy_ = false;
        cv_.notify_all();
        // Set here only by a job that threw.
        return abandoned_ ? BoundedStatus::TimedOut : BoundedStatus::Completed;
    }

    /// Ends a waiting caller's wait, refuses later calls, and tells the worker to destroy its
    /// context and exit once any running job returns. Never waits.
    void request_stop() noexcept {
        const std::lock_guard lock{mtx_};
        stop_ = true;
        cv_.notify_all();
    }

    /// For tests: waits until a caller is waiting for the turn.
    [[nodiscard]] bool wait_queued(std::chrono::milliseconds limit) {
        std::unique_lock lock{mtx_};
        return cv_.wait_for(lock, limit, [this] { return turn_waiters_ > 0; });
    }

    /// For tests: waits until the context is destroyed and the thread has answered for the last
    /// time.
    [[nodiscard]] bool wait_exited(std::chrono::milliseconds limit) {
        std::unique_lock lock{mtx_};
        return cv_.wait_for(lock, limit, [this] { return exited_; });
    }

private:
    struct Live {
        Live() noexcept { ++g_live_store_workers; }
        ~Live() { --g_live_store_workers; }
        Live(const Live&) = delete;
        Live& operator=(const Live&) = delete;
    };

    void give_up_locked() noexcept {
        abandoned_ = true;
        ended_ = !stop_; // a give-up caused by the stop leaves later calls Rejected
        if (!exited_) {
            counted_ = true;
            ++g_abandoned_store_workers;
        }
        cv_.notify_all();
    }

    Job next_job() {
        std::unique_lock lock{mtx_};
        cv_.wait(lock, [this] { return job_ || stop_ || abandoned_; });
        if (stop_ || abandoned_)
            return nullptr;
        return std::exchange(job_, nullptr);
    }

    void serve(std::unique_ptr<Live> live) noexcept {
        bool last = false; // a job ended the worker: it is answered after the context is gone
        {
            const auto held = std::move(live); // destroyed after the context
            Context context{};
            while (Job job = next_job()) {
                bool keep = false;
                bool threw = false;
                try {
                    keep = job(context, abandoned_);
                } catch (...) {
                    threw = true;
                }
                const std::lock_guard lock{mtx_};
                if (threw) {
                    abandoned_ = true;
                    ended_ = !stop_;
                }
                if (!keep) {
                    last = true;
                    break;
                }
                done_ = true;
                cv_.notify_all();
            }
        }
        const std::lock_guard lock{mtx_};
        if (counted_)
            --g_abandoned_store_workers;
        if (last) {
            if (!abandoned_)
                closed_ = true; // a normal last job: later calls are Rejected
            done_ = true;
        }
        exited_ = true;
        cv_.notify_all();
    }

    std::mutex mtx_;
    std::condition_variable cv_;
    Job job_;
    bool busy_ = false;
    bool done_ = false;
    bool stop_ = false;   // request_stop()
    bool closed_ = false; // a last job finished
    bool ended_ = false;  // a give-up or a throw before any stop: later calls are Abandoned
    int turn_waiters_ = 0;
    std::atomic<bool> abandoned_{false}; // written under mtx_, read by the running job without it
    bool counted_ = false;
    bool exited_ = false;
};

} // namespace yuzu::agent::detail
