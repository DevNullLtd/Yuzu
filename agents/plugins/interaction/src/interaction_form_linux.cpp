// interaction_form_linux.cpp -- the Linux dialogs of the interaction plugin: message_box, input and survey
// run zenity, and notify runs notify-send, in the signed-in user's session. The plugin never runs in the
// agent daemon for these actions: the user-session bridge starts the helper in the user's session and the
// helper's loop calls them (docs/user-session-bridge.md), so the display the tool opens is the user's own.
//
// Everything a dialog decides is in interaction_form_tools.hpp, which takes the environment, the socket
// test, the runner and the clock as parameters. This file is the shell around it: getenv, lstat and the
// bounded argv runner. No shell is ever invoked, zenity and notify-send are plain binaries with no
// interpreter role, and every value is its own argv element.
//
// No thread is started here. A tool that does not return by its deadline is ended by the runner.

#if defined(__linux__)

#include "interaction_form_model.hpp"
#include "interaction_form_tools.hpp"

#include <yuzu/agent/subprocess_runner.hpp> // yuzu::agent::run_bounded_subprocess, probe_tool_path

#include <sys/stat.h>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace yuzu::interaction {

namespace {

// zenity and notify-send ship at one of these paths across the mainstream distributions the agent targets.
const std::vector<std::string> kZenityPaths = {"/usr/bin/zenity", "/usr/local/bin/zenity"};
const std::vector<std::string> kNotifySendPaths = {"/usr/bin/notify-send", "/usr/local/bin/notify-send"};

std::optional<std::string> env_value(std::string_view name) {
    const std::string key{name}; // getenv wants a terminated string
    const char* value = std::getenv(key.c_str());
    return value == nullptr ? std::nullopt : std::optional<std::string>{value};
}

/// A socket at `path`, looked at without following a link.
bool is_socket(const std::string& path) {
    struct stat st{};
    return ::lstat(path.c_str(), &st) == 0 && S_ISSOCK(st.st_mode);
}

std::chrono::steady_clock::time_point now() { return std::chrono::steady_clock::now(); }

/// The options of a tool run: the capture its dialog needs, the forwarded session environment, and the
/// time left to `deadline` (never below a millisecond, which the runner reads as no time at all).
yuzu::agent::SubprocessOptions options_for(std::chrono::steady_clock::time_point deadline, ToolCapture capture) {
    const auto shape = tool_run_options(capture);
    yuzu::agent::SubprocessOptions options;
    options.deadline = (std::max)(std::chrono::milliseconds{1},
                                  std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now()));
    options.merge_stderr = shape.merge_stderr;
    options.output_cap_bytes = shape.cap;
    options.extra_env = session_tool_env(env_value);
    return options;
}

ToolRun to_tool_run(yuzu::agent::SubprocessResult&& result) {
    ToolRun run;
    run.ran = result.tool_ran;
    run.deadline_hit = result.timed_out;
    run.exit_code = result.exit_code;
    run.output = std::move(result.output);
    run.truncated = result.output_truncated;
    return run;
}

ToolRun run_zenity(const std::vector<std::string>& argv, std::chrono::steady_clock::time_point deadline,
                   ToolCapture capture) {
    // sink: interaction/linux_zenity_form#1 -- zenity is a plain binary with no interpreter role; clean
    // argv, no shell (ADR-3002 Decision 1: rung 2). Runs in the user's session, in the helper.
    return to_tool_run(yuzu::agent::run_bounded_subprocess(argv, options_for(deadline, capture)));
}

ToolRun run_notify_send(const std::vector<std::string>& argv, std::chrono::steady_clock::time_point deadline,
                        ToolCapture capture) {
    // sink: interaction/linux_notify_send#1 -- notify-send is a plain binary with no interpreter role; clean
    // argv, no shell (ADR-3002 Decision 1: rung 2). Runs in the user's session, in the helper.
    return to_tool_run(yuzu::agent::run_bounded_subprocess(argv, options_for(deadline, capture)));
}

} // namespace

// FormWait::stream is unused here: there is no answer-later collector on Linux, so no daemon cancel closes
// a form (a form the daemon withdraws ends with the helper, and the tool with it).
FormAnswers show_form(const FormSpec& spec, const FormWait& wait) {
    try {
        return run_tool_form(spec, now() + wait.deadline, env_value, yuzu::agent::probe_tool_path(kZenityPaths),
                             is_socket, run_zenity, now);
    } catch (...) { // nothing may unwind through the plugin ABI
        return FormAnswers{FormEnd::unavailable, FormButton::none, {}, {}};
    }
}

NotifyToolEnd show_notify_tool(std::string_view title, std::string_view message, std::string_view type,
                               std::chrono::milliseconds hold) {
    try {
        return run_tool_notify(title, message, type, hold, yuzu::agent::probe_tool_path(kNotifySendPaths),
                               run_notify_send, now);
    } catch (...) {
        return NotifyToolEnd::failed;
    }
}

void release_form_resources() noexcept {} // a form here is a child process that ends with its call

} // namespace yuzu::interaction

#endif // __linux__
