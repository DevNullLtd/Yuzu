#pragma once

/**
 * open_descriptor_probe_lane.hpp -- one probe thread for the queries on a duplicated File handle.
 * A query on a file opened for synchronous I/O waits for as long as another thread's operation on
 * it does, and cannot be cancelled. Internal to agent-core; std only, so it is tested on every
 * host.
 *
 * The job owns what it queries. It is a local of the lane thread, destroyed there after its last
 * use and before its answer is posted, so nothing is released under a running query and no other
 * thread releases it. A job no thread took stays with the caller. The thread is detached and never
 * joined, holds its own state, logs nothing and touches no object with static storage.
 */

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>
#include <type_traits>
#include <utility>

namespace yuzu::agent::detail {

/// What names the object one probe asks about.
struct ProbeKey {
    std::uint64_t object{0};  ///< kernel object address, 0 when the caller may not read it
    std::uint32_t pid{0};     ///< the process that holds the handle
    std::uint64_t created{0}; ///< that process's creation stamp
    std::uint64_t value{0};   ///< the handle value in that process
};

enum class ProbeMiss {
    stalled, ///< no answer inside the stall wait
    no_lane  ///< no thread took the job: it is still the caller's
};

/// Starts a thread that runs `body` and is never joined. Throws when the OS cannot start one.
using ProbeThreadStart = std::function<void(std::function<void()> body)>;

inline void start_detached_probe_thread(std::function<void()> body) {
    std::thread(std::move(body)).detach();
}

/// One job at a time, from one caller thread. `Job::run(const std::atomic<bool>& retired) noexcept`
/// answers; its destructor releases what the job owns. The thread starts at the first ask and ends
/// when the lane is destroyed.
template <class Job> class ProbeLane {
public:
    using Answer = std::invoke_result_t<decltype(&Job::run), Job&, const std::atomic<bool>&>;
    static_assert(std::is_nothrow_move_constructible_v<Job> &&
                      std::is_nothrow_move_constructible_v<Answer>,
                  "a throw on the detached thread ends the process");

    explicit ProbeLane(ProbeThreadStart start = start_detached_probe_thread)
        : start_(std::move(start)) {}
    ProbeLane(const ProbeLane&) = delete;
    ProbeLane& operator=(const ProbeLane&) = delete;

    ~ProbeLane() {
        if (!state_)
            return;
        const std::lock_guard lock{state_->mutex};
        state_->stop = true;
        state_->wake.notify_all();
    }

    /// Runs `job` on the lane thread. `job` is moved from only when a thread exists to take it.
    std::expected<Answer, ProbeMiss> ask(const ProbeKey& /*key*/, Job&& job,
                                         std::chrono::milliseconds /*stall*/) {
        if (!state_ && !start())
            return std::unexpected(ProbeMiss::no_lane);
        std::unique_lock lock{state_->mutex};
        state_->job.emplace(std::move(job));
        state_->wake.notify_all();
        state_->wake.wait(lock, [this] { return state_->answer.has_value(); });
        return *std::exchange(state_->answer, std::nullopt);
    }

private:
    /// Shared by the lane and its thread, so either may outlive the other.
    struct State {
        std::mutex mutex;
        std::condition_variable wake;
        std::optional<Job> job;       ///< handed over, not yet taken
        std::optional<Answer> answer; ///< posted, not yet read
        std::atomic<bool> retired{false};
        bool stop{false};
    };

    static void serve(State& state) {
        for (;;) {
            std::optional<Answer> answer;
            { // the job ends with this block, on this thread, before its answer is posted
                std::optional<Job> job;
                {
                    std::unique_lock lock{state.mutex};
                    state.wake.wait(lock, [&state] { return state.stop || state.job; });
                    if (!state.job)
                        return;
                    job.emplace(std::move(*state.job));
                    state.job = std::nullopt;
                }
                answer.emplace(job->run(state.retired));
            }
            const std::lock_guard lock{state.mutex};
            state.answer = std::move(answer);
            state.wake.notify_all();
        }
    }

    bool start() noexcept {
        try {
            auto state = std::make_shared<State>();
            start_([state] { serve(*state); });
            state_ = std::move(state);
            return true;
        } catch (...) {
            return false;
        }
    }

    ProbeThreadStart start_;
    std::shared_ptr<State> state_;
};

} // namespace yuzu::agent::detail
