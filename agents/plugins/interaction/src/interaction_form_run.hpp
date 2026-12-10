#pragma once

// interaction_form_run.hpp -- the settle-once state of one form that is drawn on another thread (the
// macOS shell, interaction_form_mac.mm). One FormRun per show_form call, held by shared_ptr by the
// calling worker, by every block queued to the main thread and by the panel's controller, so a block
// that runs after the worker has returned still finds it alive. No OS type and no clock of its own: it
// is tested on every OS (test_interaction_form_model.cpp).
//
// How a form ends is decided here, once: a button or the close box (the main thread), the daemon's
// cancel (another thread), or the worker's one timed wait reaching its deadline. The first settle wins
// and every later one changes nothing. A panel is made only while the run is unsettled, so a create
// block that runs after the end makes none. The teardown is one more block, and its completion is
// marked here, so the worker can wait for it for a bounded time and return either way.

#include "interaction_form_model.hpp"

#include <chrono>
#include <condition_variable>
#include <mutex>
#include <optional>
#include <utility>

namespace yuzu::interaction {

class FormRun {
public:
    using Clock = std::chrono::steady_clock;

    /// End the run as `answers` says if it is not ended yet; either way, the answers the run ended with
    /// (these when this call was first, the earlier call's otherwise). Safe from any thread.
    FormAnswers settle(FormAnswers answers) {
        FormAnswers ended;
        {
            const std::lock_guard lock{mu_};
            if (!settled_)
                settled_ = std::move(answers);
            ended = *settled_;
        }
        cv_.notify_all();
        return ended;
    }

    /// False once the run has ended: a create block that finds it so makes no panel.
    [[nodiscard]] bool may_create() const {
        const std::lock_guard lock{mu_};
        return !settled_.has_value();
    }

    /// The answers the run ended with, waiting for the end until `until`; nullopt at the deadline.
    [[nodiscard]] std::optional<FormAnswers> wait_settled(Clock::time_point until) {
        std::unique_lock lock{mu_};
        if (!cv_.wait_until(lock, until, [&] { return settled_.has_value(); }))
            return std::nullopt;
        return settled_;
    }

    /// The teardown block has run. Idempotent.
    void mark_closed() {
        {
            const std::lock_guard lock{mu_};
            closed_ = true;
        }
        cv_.notify_all();
    }

    /// True once mark_closed() has run, waiting for it until `until`.
    [[nodiscard]] bool wait_closed(Clock::time_point until) {
        std::unique_lock lock{mu_};
        return cv_.wait_until(lock, until, [&] { return closed_; });
    }

private:
    mutable std::mutex mu_;
    std::condition_variable cv_;
    std::optional<FormAnswers> settled_;
    bool closed_{false};
};

} // namespace yuzu::interaction
