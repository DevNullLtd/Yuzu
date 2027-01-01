#pragma once

// certificates_macos_parsers.hpp -- pure decision helpers of the certificates plugin's macOS shell.
//
// This header is the single source certificates_plugin.cpp and tests/unit/test_certificates_macos.cpp both
// #include, so a production change cannot drift from the vectors that protect it (the same "pure header both
// plugin and test include" pattern as filesystem_macos_sig.hpp and event_logs_macos.hpp).
//
// Everything here is pure: decisions over already-captured inputs. Nothing execs a process, touches the
// filesystem or reads the OS -- certificates_plugin.cpp owns all of that and hands these helpers the captured
// exit code and termination text. That is what makes them fixture-testable on every CI host, macOS box or
// not, and why the header is included unconditionally.

#include <chrono>
#include <format>
#include <string>
#include <string_view>

namespace yuzu::certificates_macos {

// ── Capture-usability gate ───────────────────────────────────────────────────

/**
 * Whether a completed run_bounded_subprocess call is trustworthy enough to
 * parse/trust at all: the process actually ran, was not killed at its
 * deadline, was not cut off by the runner's internal capture cap, and exited
 * 0. Takes the four SubprocessResult fields directly (rather than the struct)
 * so it is reachable from a plugin-side unit test where agent-core's real type
 * is not linkable -- the same boundary certificates_plugin.cpp injects at.
 */
inline bool is_usable_capture(bool tool_ran, bool timed_out, bool output_truncated,
                              int exit_code) {
    return tool_ran && !timed_out && !output_truncated && exit_code == 0;
}

/**
 * Clamp `per_call_cap` to whatever remains of the whole-action budget
 * (`action_deadline`) so a later subprocess can never receive its own full,
 * independent deadline regardless of how much of the action budget is already
 * spent. Returns std::chrono::milliseconds::zero() once the action budget is
 * already exhausted; callers MUST treat zero as "the budget is spent, do not
 * even attempt this subprocess" rather than issuing a call with a near-zero
 * deadline that spawns a child only to kill it almost immediately.
 */
inline std::chrono::milliseconds clamp_to_action_budget(
    std::chrono::steady_clock::time_point action_deadline,
    std::chrono::milliseconds per_call_cap) {
    auto remaining = action_deadline - std::chrono::steady_clock::now();
    if (remaining <= std::chrono::steady_clock::duration::zero())
        return std::chrono::milliseconds::zero();
    auto remaining_ms = std::chrono::duration_cast<std::chrono::milliseconds>(remaining);
    return remaining_ms < per_call_cap ? remaining_ms : per_call_cap;
}

// ── Capture detail ──────────────────────────────────────────────────────────

/**
 * Render a one-line reason a bounded subprocess capture is not usable
 * (is_usable_capture's negative case), for the WARN line
 * certificates_plugin.cpp logs. `termination` is the TerminationReason
 * name the plugin passes as text ("exited"/"signaled"/"deadline"/
 * "cancelled"/"line_limit"/"spawn_error", subprocess_runner.hpp:61-72).
 * Checked in priority order: a call that never spawned pre-empts every other
 * signal, and an explicit deadline/timeout pre-empts the raw termination
 * reason since `timed_out` can be set even when the runner's own reason text
 * lags. A capture for which is_usable_capture(tool_ran, timed_out,
 * output_truncated, exit_code) returns true -- i.e. tool_ran && !timed_out &&
 * !output_truncated && exit_code == 0, which also implies termination ==
 * "exited" -- returns "" here: a usable capture has no detail to report.
 */
inline std::string capture_failure_detail(bool tool_ran, bool timed_out, bool output_truncated,
                                          int exit_code, std::string_view termination) {
    if (!tool_ran)
        return "spawn failed";
    if (termination == "deadline" || timed_out)
        return "killed at deadline";
    if (termination == "cancelled")
        return "cancelled";
    if (termination == "line_limit")
        return "output truncated (line limit)";
    if (output_truncated)
        return "output truncated";
    if (termination == "signaled")
        return "killed by signal";
    if (exit_code != 0)
        return std::format("exit {}", exit_code);
    return "";
}

} // namespace yuzu::certificates_macos
