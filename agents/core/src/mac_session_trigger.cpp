// mac_session_trigger.cpp -- see mac_session_trigger.hpp.

#include "mac_session_trigger.hpp"

#include "session_bridge_mac_rules.hpp"

#include <yuzu/agent/subprocess_runner.hpp>

#include <filesystem>
#include <optional>
#include <string_view>
#include <system_error>
#include <vector>

namespace yuzu::agent {

namespace {

using Clock = std::chrono::steady_clock;

/// The runner options for one launchctl run: what is left of the call's deadline, stderr discarded and
/// stdout kept to a byte (the exit code is the answer). nullopt when no time is left.
std::optional<SubprocessOptions> options_until(Clock::time_point end) {
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(end - Clock::now());
    if (left <= std::chrono::milliseconds::zero())
        return std::nullopt;
    SubprocessOptions opts;
    opts.deadline = left;
    opts.output_cap_bytes = 1;
    return opts;
}

KickRun out_of_time() {
    return {TerminationReason::deadline, -1};
}

KickRun as_run(const SubprocessResult& r) {
    return {r.termination_reason, r.exit_code};
}

} // namespace

std::string kick_session_helper(std::uint32_t uid, std::chrono::milliseconds deadline) {
    // No LaunchAgent file, no start: say so before any launchctl run.
    std::error_code ec;
    if (!std::filesystem::exists(std::filesystem::symlink_status(std::string{kMacHelperPlist}, ec)))
        return std::string{kMacHelperNotInstalled};

    const auto end = Clock::now() + deadline;
    const KickRunner kick = [end](const std::vector<std::string>& argv) {
        const auto opts = options_until(end);
        if (!opts)
            return out_of_time();
        // sink: agent_core/kick_session_helper#1 -- `launchctl kickstart -k gui/<uid>/<label>`: kick_argv()
        // is an absolute path, a fixed label and a uid formatted from a uint32.
        return as_run(run_bounded_subprocess(argv, *opts));
    };
    const KickRunner bootstrap = [end](const std::vector<std::string>& argv) {
        const auto opts = options_until(end);
        if (!opts)
            return out_of_time();
        // sink: agent_core/kick_session_helper#2 -- `launchctl bootstrap gui/<uid> <plist>`: bootstrap_argv()
        // is an absolute path, a uid formatted from a uint32 and the fixed LaunchAgent path.
        return as_run(run_bounded_subprocess(argv, *opts));
    };
    return trigger_plan(uid, kick, bootstrap);
}

} // namespace yuzu::agent
