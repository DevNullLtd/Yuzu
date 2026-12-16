#pragma once

// workflow_four_eyes.hpp -- the workflow side of a four-eyes refusal at send time.
//
// Two pieces both workflow step dispatchers (the dashboard route and the shared REST v1 / MCP
// sequence) build their answer from. They live here, beside the workflow types, and not in
// `dispatch_denial.hpp`: that header is the dispatch layer's refusal vocabulary and must not
// depend on the workflow engine's types.

#include <optional>
#include <string>
#include <utility>

#include "dispatch_denial.hpp"
#include "workflow_types.hpp"

namespace yuzu::server {

/// The run-stopping `StepDispatchError` for a four-eyes refusal, or nullopt for any other reason.
/// The ONE place `StepDispatchError::stops_run` is set, and it is set under the same test
/// (`is_four_eyes_refusal`, dispatch_denial.hpp) the workflow surfaces audit by, so the predicate
/// and the stop flag cannot drift apart. `message` is the stored step text; `token` is the
/// refusal's token (`zero_reach_denial(reason).token`), recorded as the skip reason of the later
/// steps; `permanent` is false for `four_eyes_state_unknown`, so the step's own retries try again.
[[nodiscard]] inline std::optional<StepDispatchError>
four_eyes_stop_error(detail::DispatchDenialReason reason, std::string message, bool permanent,
                     std::string token) {
    if (!is_four_eyes_refusal(reason))
        return std::nullopt;
    StepDispatchError refused{std::move(message), permanent};
    refused.stops_run = true;
    refused.stop_reason = std::move(token);
    return refused;
}

/// The four-eyes refusal a dashboard-route run is standing on: the refusal the LAST attempt of the
/// current step ended on, as the engine's own `refusal_stop` is, except when a stop pre-empts a
/// retry. The engine resets its `refusal_stop` when it starts an attempt, before it asks whether
/// the run may go on, so a stop it catches at that point (`stop_before_attempt`: the deadline, or
/// a shutdown) leaves it with no refusal standing, and the REST v1 / MCP sequence, which judges by
/// the last announced attempt, answers the stop. A shutdown that lands DURING the retry wait is
/// different: the engine ends the run as a shutdown (`end_retry`, ahead of its `refusal_stop`
/// check) and announces no further attempt, so the refusal is still that sequence's last attempt
/// and it keeps it (`aborted`: reason `server_shutdown` when something was sent, the refusal's
/// token when nothing was). This tracker forgets later, deliberately: when a later attempt of a
/// step actually REACHES the dispatch callback, and not when the engine merely announces it. The
/// engine announces an attempt (`WorkflowRunControl::on_attempt`) before it asks whether the run
/// may go on, so an attempt that never sends has already been announced; clearing there would
/// forget a refusal no retry ever got past, and the dashboard route answers that refusal, with a
/// `(run stopped: ...)` note, in both timings, rather than the stop. A retry that does reach the
/// dispatch makes both forget the refusal before it. So the two differ only for a stop caught as
/// an attempt starts (the dashboard route answers the refusal, the sequence the stop).
///
/// Call order the route keeps: `on_attempt` from the control hook, `on_dispatch` first thing in
/// the dispatch callback, `refused` when that dispatch ended in a four-eyes refusal. Items of one
/// foreach attempt share its number, so only a changed (step, attempt) pair forgets. Within one
/// attempt the LAST refusal stands, as the engine's `refusal_stop` does. Single-threaded: the
/// engine drives the run synchronously on the calling thread.
class FourEyesRefusalTracker {
public:
    struct Refusal {
        detail::DispatchDenial denial;
        std::string instruction_id;
        std::string plugin;
        std::string action;
    };

    /// The engine announced (step, attempt). Remembers it; forgets nothing.
    void on_attempt(int step_index, int attempt) noexcept {
        announced_step_ = step_index;
        announced_attempt_ = attempt;
    }

    /// The dispatch callback was called. Forgets the standing refusal when this is the first
    /// dispatch of a (step, attempt) pair other than the one dispatched last.
    void on_dispatch() noexcept {
        if (announced_step_ == dispatched_step_ && announced_attempt_ == dispatched_attempt_)
            return;
        dispatched_step_ = announced_step_;
        dispatched_attempt_ = announced_attempt_;
        refusal_.reset();
    }

    /// A dispatch of the current attempt ended in a four-eyes refusal. The last one stands.
    void refused(Refusal r) { refusal_ = std::move(r); }

    /// The refusal that stands, or nullopt when none does.
    [[nodiscard]] const std::optional<Refusal>& standing() const noexcept { return refusal_; }

private:
    std::optional<Refusal> refusal_;
    int announced_step_{-1};
    int announced_attempt_{-1};
    int dispatched_step_{-1};
    int dispatched_attempt_{-1};
};

} // namespace yuzu::server
