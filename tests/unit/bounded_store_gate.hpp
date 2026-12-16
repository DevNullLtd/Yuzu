#pragma once

/**
 * bounded_store_gate.hpp -- the gate the BoundedStore tests block a worker on. A test declares the
 * GateOpener after the thread it unblocks, so the gate opens before that thread is joined.
 */

#include <chrono>
#include <condition_variable>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <utility>

namespace yuzu::test {

/// The deadline of a call that is meant to miss it while its job runs: long enough for an idle
/// worker on a loaded runner to take the job first.
inline constexpr std::chrono::milliseconds kMissed{1000};
/// A call whose return is under test goes through must_return_within with this bound, so a call
/// that stops returning ends the process with its name instead of hanging the run.
inline constexpr std::chrono::seconds kHung{30};

class Gate {
public:
    /// Marks the gate entered and waits for open().
    void block() {
        std::unique_lock lock{mtx_};
        entered_ = true;
        cv_.notify_all();
        cv_.wait(lock, [this] { return open_; });
    }
    /// Marks the gate entered and does not wait.
    void enter() {
        const std::lock_guard lock{mtx_};
        entered_ = true;
        cv_.notify_all();
    }
    [[nodiscard]] bool wait_entered() {
        std::unique_lock lock{mtx_};
        return cv_.wait_for(lock, std::chrono::seconds{30}, [this] { return entered_; });
    }
    void open() {
        const std::lock_guard lock{mtx_};
        open_ = true;
        cv_.notify_all();
    }

private:
    std::mutex mtx_;
    std::condition_variable cv_;
    bool entered_ = false;
    bool open_ = false;
};

struct GateOpener {
    std::shared_ptr<Gate> gate;
    ~GateOpener() { gate->open(); }
};

/// A thread joined when it leaves scope.
struct Joined {
    std::thread thread;
    explicit Joined(std::function<void()> body) : thread{std::move(body)} {}
    ~Joined() { thread.join(); }
    Joined(const Joined&) = delete;
    Joined& operator=(const Joined&) = delete;
};

} // namespace yuzu::test
