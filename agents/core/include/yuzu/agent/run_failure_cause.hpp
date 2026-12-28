/**
 * run_failure_cause.hpp -- why a finished bounded run cannot be used, as one cause token.
 *
 * Separate from runner_status.hpp on purpose: that header forwards a run's outcome through the
 * ABI4 result seam and defines the `subprocess_runner:*` provenance tokens, which the README
 * gate (tools/plugin-doc-gen) requires every includer to name. A plugin that only wants the
 * cause token for its own row text includes this one and carries no such tokens.
 */
#pragma once

#include <yuzu/agent/subprocess_runner.hpp>

#include <subprocess_degradation.hpp> // agents/shared; exported by yuzu_agent_core_dep

#include <string>
#include <string_view>

namespace yuzu::agent {

// Pure. Why a finished run cannot be used: "" for a usable run, else the one cause token
// (spawn_error, `timeout_token`, terminated, output_truncated, exit_<n>). A deadline or a
// cancel gives `timeout_token`; a caller whose daily record must be left standing passes a
// bounded cause (yuzu/agent/bounded_status.hpp).
[[nodiscard]] inline std::string
run_failure_cause(const SubprocessResult& r, std::string_view timeout_token = "timed_out") {
    const auto why = r.termination_reason;
    return yuzu::shared::subprocess_failure_cause(
        why == TerminationReason::spawn_error,
        why == TerminationReason::deadline || why == TerminationReason::cancelled,
        why == TerminationReason::exited, r.exit_code, r.output_truncated, timeout_token);
}

} // namespace yuzu::agent
