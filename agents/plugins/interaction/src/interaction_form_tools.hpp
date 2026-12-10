#pragma once

/**
 * interaction_form_tools.hpp -- the pure rules of the Linux dialogs: the interaction plugin shows a form
 * or a notification on Linux by running zenity or notify-send in the signed-in user's session (the helper
 * the bridge starts there, docs/user-session-bridge.md). What to run, with what environment, whether the
 * session has a display to show it on, and what each way a tool can end means.
 *
 * No OS header and no OS call: the tool runner, the environment and the socket test are parameters, so
 * all of it is tested on every host (test_interaction_form_tools.cpp). The shell that runs the real tool
 * is interaction_form_linux.cpp.
 *
 * zenity's exit codes are 0 (the button), 1 (the other button, a close, or a display it could not open)
 * and 5 (its own --timeout). A dialog that has no answer but its button (a message, a yes/no question) is
 * run with stderr merged into the output, so a display failure can be told from a click; a dialog that
 * returns text (an entry, a list) is run with stdout alone, so no diagnostic line can become an answer,
 * and for those an exit 1 is read as a decline.
 */

#include "interaction_form_model.hpp"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <functional>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::interaction {

// ── Bounds ───────────────────────────────────────────────────────────────────

/// What a text answer's capture holds: more than the longest answer keeps, so a capture that hit this cap
/// cuts to the same answer as the whole text (one unit past the limit, and four bytes for a character the
/// cap may split).
inline constexpr std::size_t kToolAnswerCapBytes = 4096;
static_assert(kToolAnswerCapBytes >= (kMaxInputUnits + 1) * kUtf8BytesPerUnit + 4,
              "a capture that hit the cap must hold more than the longest answer keeps");
/// What a dialog with no text answer captures: enough diagnostic lines to find a display failure in.
inline constexpr std::size_t kToolDiagCapBytes = 65536;
/// How long past zenity's own timeout the runner waits for the tool to leave before it ends it.
inline constexpr std::chrono::seconds kToolKillGrace{5};
/// The time notify-send is given to return.
inline constexpr std::chrono::seconds kNotifyToolBound{10};

// ── The run of a tool ────────────────────────────────────────────────────────

enum class ToolCapture { answer_text, exit_only };

struct ToolRunOptions {
    bool merge_stderr{false};
    std::size_t cap{0};
};

[[nodiscard]] constexpr ToolRunOptions tool_run_options(ToolCapture capture) {
    return capture == ToolCapture::answer_text ? ToolRunOptions{false, kToolAnswerCapBytes}
                                               : ToolRunOptions{true, kToolDiagCapBytes};
}

/// What the runner reports of one tool run. `ran` is false when the tool never started.
struct ToolRun {
    bool ran{false};
    bool deadline_hit{false};
    int exit_code{-1};
    std::string output;
    bool truncated{false}; ///< the output was cut at the cap
};

using ToolRunner = std::function<ToolRun(const std::vector<std::string>& argv,
                                         std::chrono::steady_clock::time_point deadline, ToolCapture capture)>;
using ToolClock = std::function<std::chrono::steady_clock::time_point()>;
using EnvLookup = std::function<std::optional<std::string>(std::string_view name)>;
using SocketTest = std::function<bool(const std::string& path)>;

// ── The session's environment and display ────────────────────────────────────

/// The variables a tool needs to reach the user's display and bus, each forwarded when set and not empty,
/// and the locale that makes the tool's text UTF-8. Anything else the helper holds stays behind.
[[nodiscard]] inline std::vector<std::pair<std::string, std::string>> session_tool_env(const EnvLookup& lookup) {
    static constexpr std::string_view kForwarded[] = {
        "DISPLAY",        "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR",    "XAUTHORITY",
        "DBUS_SESSION_BUS_ADDRESS", "HOME",  "XDG_SESSION_TYPE",   "XDG_CURRENT_DESKTOP"};
    std::vector<std::pair<std::string, std::string>> env;
    for (const std::string_view name : kForwarded)
        if (const auto value = lookup(name); value && !value->empty())
            env.emplace_back(std::string{name}, *value);
    env.emplace_back("LC_ALL", "C.UTF-8");
    return env;
}

namespace detail {

[[nodiscard]] inline bool all_digits(std::string_view s) {
    return !s.empty() && s.size() <= 6 &&
           std::all_of(s.begin(), s.end(), [](char c) { return c >= '0' && c <= '9'; });
}

} // namespace detail

/// The socket of a local X11 display: `:N`, `:N.S`, `unix:N` and `unix:N.S` name /tmp/.X11-unix/XN. A name
/// with any other host is a network display, and any other text is no display: both give nothing.
[[nodiscard]] inline std::optional<std::string> x11_socket_of(std::string_view display) {
    const auto colon = display.find(':');
    if (colon == std::string_view::npos)
        return std::nullopt;
    const auto host = display.substr(0, colon);
    if (!host.empty() && host != "unix")
        return std::nullopt;
    auto rest = display.substr(colon + 1);
    if (const auto dot = rest.find('.'); dot != std::string_view::npos) {
        if (!detail::all_digits(rest.substr(dot + 1)))
            return std::nullopt;
        rest = rest.substr(0, dot);
    }
    if (!detail::all_digits(rest))
        return std::nullopt;
    return "/tmp/.X11-unix/X" + std::string{rest};
}

/// The socket of a Wayland display. The name is WAYLAND_DISPLAY, or `wayland-0` when that is unset or
/// empty; an absolute name is the path itself, a relative one is joined to an absolute XDG_RUNTIME_DIR, and
/// without one it names nothing.
[[nodiscard]] inline std::optional<std::string> wayland_socket_of(std::string_view wayland_display,
                                                                  std::string_view runtime_dir) {
    const std::string_view name = wayland_display.empty() ? std::string_view{"wayland-0"} : wayland_display;
    if (name.front() == '/')
        return std::string{name};
    if (runtime_dir.empty() || runtime_dir.front() != '/')
        return std::nullopt;
    std::string path{runtime_dir};
    if (path.back() != '/')
        path.push_back('/');
    path.append(name);
    return path;
}

/// A display the tool can open: the socket of the Wayland display or of the local X11 display exists.
[[nodiscard]] inline bool display_reachable(const EnvLookup& lookup, const SocketTest& is_socket) {
    const auto value = [&](std::string_view name) { return lookup(name).value_or(std::string{}); };
    if (const auto wayland = wayland_socket_of(value("WAYLAND_DISPLAY"), value("XDG_RUNTIME_DIR"));
        wayland && is_socket(*wayland))
        return true;
    const auto x11 = x11_socket_of(value("DISPLAY"));
    return x11 && is_socket(*x11);
}

// ── What to run ──────────────────────────────────────────────────────────────

enum class ToolDialog { info, ok_cancel, yes_no, entry, list };

[[nodiscard]] constexpr ToolCapture capture_of(ToolDialog dialog) {
    return dialog == ToolDialog::entry || dialog == ToolDialog::list ? ToolCapture::answer_text
                                                                     : ToolCapture::exit_only;
}

/// The dialog a message's buttons ask for.
[[nodiscard]] constexpr ToolDialog dialog_of(FormButtons buttons) {
    return buttons == FormButtons::yes_no ? ToolDialog::yes_no
           : buttons == FormButtons::ok_cancel ? ToolDialog::ok_cancel
                                               : ToolDialog::info;
}

/// The dialog a survey question asks for: a choice question with nothing to choose from is a text question.
[[nodiscard]] inline ToolDialog dialog_of(const FormQuestion& question) {
    switch (drawn_type(question)) {
    case QuestionType::yesno:
        return ToolDialog::yes_no;
    case QuestionType::choice:
        return ToolDialog::list;
    case QuestionType::text:
        break;
    }
    return ToolDialog::entry;
}

/// The command line of one dialog. Every value rides in its own `--option=value` element, so a value that
/// starts with a hyphen is still a value, and the list's choices follow a `--`. `timeout_seconds` is zenity's
/// own limit: it ends the dialog with exit 5.
[[nodiscard]] inline std::vector<std::string> zenity_argv(const std::string& zenity_path, const FormSpec& spec,
                                                          std::size_t question, long timeout_seconds) {
    std::vector<std::string> argv{zenity_path};
    const FormQuestion* asked = spec.kind == FormKind::survey && question < spec.questions.size()
                                    ? &spec.questions[question]
                                    : nullptr;
    const ToolDialog dialog = asked ? dialog_of(*asked)
                              : spec.kind == FormKind::input ? ToolDialog::entry
                                                             : dialog_of(spec.buttons);
    const std::string& text = asked ? asked->prompt : spec.body;
    switch (dialog) {
    case ToolDialog::info:
        argv.emplace_back("--info");
        break;
    case ToolDialog::ok_cancel:
    case ToolDialog::yes_no:
        argv.emplace_back("--question");
        break;
    case ToolDialog::entry:
        argv.emplace_back("--entry");
        break;
    case ToolDialog::list:
        argv.emplace_back("--list");
        break;
    }
    argv.push_back("--title=" + spec.title);
    argv.push_back("--text=" + text);
    if (dialog == ToolDialog::ok_cancel) {
        argv.emplace_back("--ok-label=OK");
        argv.emplace_back("--cancel-label=Cancel");
    }
    if (dialog == ToolDialog::entry && spec.kind == FormKind::input)
        argv.push_back("--entry-text=" + spec.default_value);
    if (dialog == ToolDialog::list)
        argv.emplace_back("--column=Option");
    argv.push_back("--timeout=" + std::to_string(timeout_seconds));
    if (dialog == ToolDialog::list) {
        argv.emplace_back("--");
        for (const auto& choice : asked->choices)
            argv.push_back(choice);
    }
    return argv;
}

/// The urgency notify-send is asked for: an error is critical, a warning normal and anything else low.
[[nodiscard]] constexpr std::string_view notify_urgency(std::string_view type) {
    return type == "error" ? "critical" : type == "warning" ? "normal" : "low";
}

/// The command line of a notification: the expire time is how long it stays up (never below a millisecond:
/// notify-send reads 0 as never expiring), and the title and the message follow a `--` so a leading hyphen
/// stays text.
[[nodiscard]] inline std::vector<std::string> notify_send_argv(const std::string& notify_send_path,
                                                               std::string_view title, std::string_view message,
                                                               std::string_view type,
                                                               std::chrono::milliseconds expire) {
    return {notify_send_path, "--urgency=" + std::string{notify_urgency(type)},
            "--expire-time=" + std::to_string((std::max)(std::chrono::milliseconds{1}, expire).count()), "--", std::string{title}, std::string{message}};
}

// ── What an ending means ─────────────────────────────────────────────────────

inline constexpr std::string_view kCauseZenityNotInstalled = "interaction:zenity_not_installed";
inline constexpr std::string_view kCauseNoDisplay = "interaction:no_display";
inline constexpr std::string_view kCauseZenityFailed = "interaction:zenity_failed";
inline constexpr std::string_view kCauseNotifySendNotInstalled = "interaction:notify_send_not_installed";
inline constexpr std::string_view kCauseNotifySendFailed = "interaction:notify_send_failed";

/// Whether a dialog's diagnostic text says the tool could not open a display (case folded, so the toolkit's
/// own spelling does not matter).
[[nodiscard]] inline bool shows_display_failure(std::string_view text) {
    std::string folded{text};
    for (auto& c : folded)
        c = c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
    static constexpr std::string_view kMarkers[] = {
        "cannot open display", "failed to open display", "unable to init server",
        "could not connect to display", "failed to connect to wayland", "no protocol specified"};
    return std::any_of(std::begin(kMarkers), std::end(kMarkers),
                       [&](std::string_view m) { return folded.find(m) != std::string::npos; });
}

struct ToolOutcome {
    enum class Kind { answered, declined, timed_out, unavailable } kind{Kind::unavailable};
    FormButton button{FormButton::none}; ///< a message's or a yes/no question's button
    std::string text;                    ///< an entry's or a list's answer, cut and cleaned
    std::string cause;                   ///< why an unavailable run was: the provenance token
};

/// What one run of `dialog` means. `answer_limit_units` is the longest answer the form keeps.
[[nodiscard]] inline ToolOutcome classify_tool_run(ToolDialog dialog, const ToolRun& run,
                                                   std::size_t answer_limit_units) {
    using Kind = ToolOutcome::Kind;
    const auto unavailable = [](std::string_view cause) {
        return ToolOutcome{Kind::unavailable, FormButton::none, {}, std::string{cause}};
    };
    if (!run.ran)
        return unavailable(kCauseZenityFailed);
    if (run.deadline_hit)
        return {Kind::timed_out, FormButton::none, {}, {}};
    const bool text_dialog = capture_of(dialog) == ToolCapture::answer_text;
    switch (run.exit_code) {
    case 0:
        if (text_dialog) {
            // The answer is the whole of stdout less its trailing newline: a line that looks like a toolkit
            // warning is answer text, because stderr was never merged in.
            std::string_view answer{run.output};
            if (answer.ends_with('\n'))
                answer.remove_suffix(1);
            if (dialog == ToolDialog::list && run.truncated)
                return unavailable(kCauseZenityFailed); // a choice that was cut is not a choice
            const auto cut = cut_to_utf16_units(answer, answer_limit_units);
            return {Kind::answered, FormButton::none,
                    clean_answer(cut, answer_limit_units * kUtf8BytesPerUnit), {}};
        }
        return {Kind::answered, dialog == ToolDialog::yes_no ? FormButton::yes : FormButton::ok, {}, {}};
    case 1:
        if (text_dialog)
            return {Kind::declined, FormButton::none, {}, {}};
        // Exit 1 of a dialog that has only buttons is also what a display failure gives: a decline is
        // proved only by a whole output with no such text.
        if (run.truncated)
            return unavailable(kCauseZenityFailed);
        if (shows_display_failure(run.output))
            return unavailable(kCauseNoDisplay);
        if (dialog == ToolDialog::yes_no) // zenity cannot tell a close from No
            return {Kind::answered, FormButton::no, {}, {}};
        return {Kind::declined, FormButton::none, {}, {}};
    case 5:
        return {Kind::timed_out, FormButton::none, {}, {}};
    default:
        break;
    }
    return unavailable(kCauseZenityFailed);
}

// ── A form, run ──────────────────────────────────────────────────────────────

namespace detail {

[[nodiscard]] inline FormAnswers unavailable_form(std::string_view cause) {
    FormAnswers answers;
    answers.end = FormEnd::unavailable;
    answers.unavailable_cause = std::string{cause};
    return answers;
}

/// Whole seconds left, never below one: zenity reads 0 as no limit.
[[nodiscard]] inline long seconds_left(std::chrono::steady_clock::duration left) {
    return (std::max)(1L, static_cast<long>(std::chrono::ceil<std::chrono::seconds>(left).count()));
}

} // namespace detail

namespace detail {

/// The runs of one form: see run_tool_form. Throws what the runner or the clock throws.
[[nodiscard]] inline FormAnswers run_form_runs(const FormSpec& spec, std::chrono::steady_clock::time_point deadline,
                                               const std::string& zenity_path, const ToolRunner& runner,
                                               const ToolClock& clock) {
    using Kind = ToolOutcome::Kind;
    const std::size_t runs = spec.kind == FormKind::survey ? spec.questions.size() : 1;
    FormAnswers answers;
    answers.end = FormEnd::submitted;
    for (std::size_t i = 0; i < runs; ++i) {
        const auto now = clock();
        if (now >= deadline)
            return FormAnswers{FormEnd::timed_out, FormButton::none, {}, {}};
        const long seconds = seconds_left(deadline - now);
        const ToolDialog dialog = spec.kind == FormKind::survey ? dialog_of(spec.questions[i])
                                  : spec.kind == FormKind::input ? ToolDialog::entry
                                                                 : dialog_of(spec.buttons);
        const auto run_deadline = now + std::chrono::seconds{seconds} + kToolKillGrace;
        const ToolRun run = runner(zenity_argv(zenity_path, spec, i, seconds), run_deadline, capture_of(dialog));
        const std::size_t limit = spec.kind == FormKind::input ? kMaxInputUnits : kMaxAnswerUnits;
        const ToolOutcome outcome = classify_tool_run(dialog, run, limit);
        switch (outcome.kind) {
        case Kind::unavailable:
            return unavailable_form(outcome.cause);
        case Kind::timed_out:
            return FormAnswers{FormEnd::timed_out, FormButton::none, {}, {}};
        case Kind::declined:
            return FormAnswers{FormEnd::dismissed, FormButton::none, {}, {}};
        case Kind::answered:
            break;
        }
        if (spec.kind == FormKind::message)
            answers.button = outcome.button;
        else if (dialog == ToolDialog::yes_no)
            answers.answers.emplace_back(outcome.button == FormButton::yes ? "yes" : "no");
        else
            answers.answers.push_back(outcome.text);
    }
    return answers;
}

} // namespace detail

/// Show `spec` with zenity, for as long as `deadline` allows. A message and an input are one run; a survey
/// is one run per question, with the time left at that point, and it stops at the first decline or timeout.
/// Nothing is run when there is no tool, no display or no time. A yes/no question that is closed answers no.
/// A runner or clock that throws ends the form `unavailable`, never an exception.
[[nodiscard]] inline FormAnswers run_tool_form(const FormSpec& spec, std::chrono::steady_clock::time_point deadline,
                                               const EnvLookup& env, const std::string& zenity_path,
                                               const SocketTest& is_socket, const ToolRunner& runner,
                                               const ToolClock& clock) {
    if (zenity_path.empty())
        return detail::unavailable_form(kCauseZenityNotInstalled);
    if (!display_reachable(env, is_socket))
        return detail::unavailable_form(kCauseNoDisplay);
    try {
        return detail::run_form_runs(spec, deadline, zenity_path, runner, clock);
    } catch (...) {
        return detail::unavailable_form(kCauseZenityFailed);
    }
}

// ── A notification, run ──────────────────────────────────────────────────────

enum class NotifyToolEnd { shown, not_installed, failed };

/// Show a notification with notify-send: no tool is `not_installed` and nothing is run; exit 0 is `shown`;
/// every other ending, a runner that throws included, is `failed`.
[[nodiscard]] inline NotifyToolEnd run_tool_notify(std::string_view title, std::string_view message,
                                                   std::string_view type, std::chrono::milliseconds hold,
                                                   const std::string& notify_send_path, const ToolRunner& runner,
                                                   const ToolClock& clock) {
    if (notify_send_path.empty())
        return NotifyToolEnd::not_installed;
    try {
        const ToolRun run = runner(notify_send_argv(notify_send_path, title, message, type, hold),
                                   clock() + kNotifyToolBound, ToolCapture::exit_only);
        return run.ran && !run.deadline_hit && run.exit_code == 0 ? NotifyToolEnd::shown : NotifyToolEnd::failed;
    } catch (...) {
        return NotifyToolEnd::failed;
    }
}

#if defined(__linux__)
/// Linux only (interaction_form_linux.cpp): show a notification with notify-send, found at its usual
/// paths, through run_tool_notify and the bounded runner. Never throws.
[[nodiscard]] NotifyToolEnd show_notify_tool(std::string_view title, std::string_view message,
                                             std::string_view type, std::chrono::milliseconds hold);
#endif

/// The provenance of a notification that was not shown.
[[nodiscard]] constexpr std::string_view notify_provenance(NotifyToolEnd end) {
    return end == NotifyToolEnd::not_installed ? kCauseNotifySendNotInstalled : kCauseNotifySendFailed;
}

} // namespace yuzu::interaction
