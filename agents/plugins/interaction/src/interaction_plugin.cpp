/**
 * interaction_plugin.cpp — Desktop user interaction plugin for Yuzu
 *
 * Actions:
 *   "notify"      — Show a desktop notification/toast.
 *   "message_box" — Show a modal message dialog, return button clicked.
 *   "input"       — Show a text input dialog, return entered text.
 *   "survey"      — Show a multi-question survey form, collect responses.
 *   "set_dnd"     — Enable/disable Do Not Disturb mode (suppress notifications).
 *   "survey_result", "survey_cancel" — read or withdraw an answer-later survey. The agent
 *                   core answers them from its store; they reach this plugin only where the
 *                   core did not (an OS with no answer-later survey), and answer an error.
 *
 * Output is pipe-delimited, one field per line via write_output():
 *   key|value
 *
 * Platform support:
 *   Windows — runs in the signed-in user's session, in the user-session helper, through the
 *             agent's user-session bridge (the tables below say which actions): a native
 *             Win32 form for message_box, input and survey (interaction_form_win.cpp, its
 *             rules in interaction_form_model.hpp), Shell_NotifyIconW for notify. No
 *             interpreter and no subprocess. A survey may be answered later (a collector).
 *   Linux   — notify-send, zenity
 *   macOS   — osascript (display notification, display dialog)
 *
 * Input validation: title/message/prompt fields are sanitized before being
 * embedded in an osascript script fragment or passed as a zenity/notify-send
 * argument (and, as ever, before they reach a Windows form). Every spawn goes
 * through the bounded argv runner (yuzu::agent::run_bounded_subprocess) with
 * clean argv end to end on every OS — no shell is ever invoked. On macOS,
 * osascript's own multi-statement `-e` form carries each AppleScript fragment
 * as its own argv element (ADR-3002 Decision 5: osascript is the deepest
 * interpreter intentionally invoked and sets the rung, but the outer spawn is
 * argv-clean). On Linux, zenity/notify-send are plain binaries with no
 * interpreter role at all — ordinary rung-2 argv candidates, each flag/value
 * its own argv element. Only alphanumeric, spaces, and safe punctuation are
 * allowed through sanitize().
 */

#include <yuzu/plugin.hpp>

#include "interaction_form_model.hpp"
#include "interaction_parsers.hpp"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <format>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <shellapi.h>
#include <win_str.hpp>  // shared yuzu::win wide<->UTF-8 helpers (#1681)
#else
#include <yuzu/agent/runner_status.hpp>     // yuzu::agent::forward_runner_failure (ABI4 result seam)
#include <yuzu/agent/subprocess_runner.hpp> // yuzu::agent::run_bounded_subprocess (arch-L1)
#endif

namespace {

// ── Input sanitization ────────────────────────────────────────────────────────

/**
 * Returns true if the character is safe for inclusion in a dialog title/
 * message/prompt. Blocks backticks, $, |, ;, &, <, >, (, ), {, }, [, ], \,
 * newlines, single quotes, double quotes, and other metacharacters.
 *
 * M13: Single and double quotes are blocked on macOS/Linux because
 * osascript's AppleScript fragments embed this text inside their own string
 * literal syntax (`"..."`) — an unescaped quote would break out of that
 * literal into the surrounding script, an AppleScript-syntax injection even
 * though the outer process spawn itself is clean argv with no shell involved.
 * Allowing quotes would enable exactly that break-out. On Windows the text
 * goes to a native form and Shell_NotifyIconW, where quotes are safe — but we
 * block them uniformly for defense-in-depth.
 */
bool is_safe_char(char c) {
    if (c >= 'a' && c <= 'z') return true;
    if (c >= 'A' && c <= 'Z') return true;
    if (c >= '0' && c <= '9') return true;
    // Safe punctuation: space, period, comma, hyphen, underscore, colon,
    // question mark, exclamation, slash, at, hash, percent, plus, equals.
    // Note: single quote and double quote are intentionally excluded (M13)
    // to prevent AppleScript string-literal injection into the script
    // fragments these values are embedded in.
    switch (c) {
    case ' ':  case '.':  case ',':  case '-':  case '_':
    case ':':  case '?':  case '!':  case '/':  case '@':
    case '#':  case '%':  case '+':  case '=':  case '\t':
        return true;
    default:
        return false;
    }
}

/**
 * Sanitize a string for safe inclusion in shell commands.
 * Replaces any unsafe character with an underscore.
 * Returns empty string if input is empty.
 */
std::string sanitize(std::string_view input) {
    std::string result{input};
    for (auto& c : result) {
        if (!is_safe_char(c)) {
            c = '_';
        }
    }
    return result;
}

/**
 * Validate that a required parameter is non-empty. Writes an error
 * to ctx and returns false if validation fails.
 */
bool require_param(yuzu::CommandContext& ctx, std::string_view value,
                   std::string_view param_name) {
    if (value.empty()) {
        ctx.write_output(std::format("status|error|missing required parameter: {}",
                                     param_name));
        return false;
    }
    return true;
}

#if !defined(_WIN32)
// A generous per-call wall-clock bound for the interaction dialog spawns.
// osascript/zenity/notify-send calls are interactive and can legitimately
// block on a user, so this is deliberately long — it only fires on a
// genuinely wedged invocation.
constexpr std::chrono::seconds kInteractionCmdDeadline{120};

#if defined(__APPLE__)
// The stable, well-known location of osascript -- the only candidate probed
// (ADR-3002 "tool path probing"): probe_tool_path() verifies it exists and
// is executable at call time rather than assuming a hardcoded path is safe
// to exec unchecked.
constexpr const char* kOsascriptPath = "/usr/bin/osascript";
#elif defined(__linux__)
// zenity/notify-send ship at one of these paths across the mainstream
// Linux distros this agent targets.
const std::vector<std::string> kZenityPaths = {"/usr/bin/zenity", "/usr/local/bin/zenity"};
const std::vector<std::string> kNotifySendPaths = {"/usr/bin/notify-send",
                                                   "/usr/local/bin/notify-send"};

/**
 * Whether this process has a plausible GUI session to talk to. zenity fails
 * to connect ("Failed to open display", exit 1) when neither an X11 DISPLAY
 * nor a Wayland WAYLAND_DISPLAY is set -- the normal state for a headless
 * daemon, which is the ordinary deployment posture for a Linux Yuzu agent
 * (docs/agent-privilege-model.md). zenity's own exit-code contract cannot
 * distinguish that delivery failure from a real user decline -- `--info`
 * has no decline at all, so ANY nonzero exit there is a delivery failure
 * with no legitimate alternate reading, and `--question`/`--entry` collapse
 * a real Cancel/No onto the exact same exit code a display failure produces
 * (verified live: `DISPLAY= zenity --question/--info/--entry ...` -> exit 1,
 * "Failed to open display", indistinguishable from rc=1 on a real display).
 * Checking this UPFRONT, before ever spawning zenity, closes that honest-
 * status gap at its root instead of trying to infer it from an ambiguous
 * exit code after the fact.
 */
bool has_linux_display_session() {
    const char* display = std::getenv("DISPLAY");
    const char* wayland = std::getenv("WAYLAND_DISPLAY");
    return (display && *display) || (wayland && *wayland);
}
#endif

/**
 * Result of run_tool(): the captured output plus the process exit code,
 * from a single run_bounded_subprocess round trip.
 */
struct CommandResult {
    std::string output;
    int exit_code = -1;
    // Full runner result, kept alongside output/exit_code so a caller can
    // forward a genuine runner-level failure (spawn error/deadline/cancel/
    // signal death) through the ABI4 result seam (runner_status.hpp) before
    // ever trusting exit_code/output as a real dialog outcome -- see
    // classify_posix_capture in interaction_parsers.hpp.
    yuzu::agent::SubprocessResult res;
};

/**
 * Run a tool via clean argv through the bounded, fork-lock-covered,
 * CLOEXEC-pipe runner (arch-L1) -- no shell involved, so there is nothing to
 * quote or escape. `merge_stderr` folds the tool's stderr into `output`
 * (the old shell string's `2>&1`); the default (false) discards it, the
 * runner's native equivalent of the old `2>/dev/null`.
 *
 * Captures output and exit status in ONE invocation (unlike calling two
 * separate runner calls, which would run an interactive dialog -- e.g. an
 * osascript dialog -- twice), so a caller can tell "the tool ran and
 * produced this text" apart from "the tool failed" (non-zero exit, e.g. no
 * reachable GUI session for the daemon to display a dialog on) without a
 * second round trip.
 *
 * An empty argv[0] (a probe_tool_path miss) is rejected before ever
 * attempting an OS call, reporting the same shape run_bounded_subprocess
 * uses for its own runtime-reject (tool_ran=false) -- the same idiom
 * users_plugin.cpp's run_tool() uses.
 */
CommandResult run_tool(std::vector<std::string> argv, bool merge_stderr = false) {
    if (argv.empty() || argv.front().empty()) {
        return CommandResult{};
    }
    auto res = yuzu::agent::run_bounded_subprocess(
        argv, yuzu::agent::SubprocessOptions{.deadline = kInteractionCmdDeadline,
                                             .merge_stderr = merge_stderr});
    CommandResult result;
    result.output = res.output;
    result.exit_code = res.exit_code;
    while (!result.output.empty() &&
           (result.output.back() == '\n' || result.output.back() == '\r')) {
        result.output.pop_back();
    }
    result.res = std::move(res);
    return result;
}
#endif // !_WIN32

// ── Platform: notify ──────────────────────────────────────────────────────────

#ifdef _WIN32

/// The hidden window the icon hangs on, destroyed on every path out.
struct NotifyWindow {
    explicit NotifyWindow(HWND window) : hwnd{window} {}
    ~NotifyWindow() {
        if (hwnd != nullptr)
            DestroyWindow(hwnd);
    }
    NotifyWindow(const NotifyWindow&) = delete;
    NotifyWindow& operator=(const NotifyWindow&) = delete;

    HWND hwnd;
};

/// The tray icon, taken down on every path out. Best effort: a failed delete leaves the icon until
/// the user points at it, and there is nothing more to do about it here.
struct NotifyIcon {
    NotifyIcon(NOTIFYICONDATAW* icon, bool was_added) : data{icon}, added{was_added} {}
    ~NotifyIcon() {
        if (added)
            Shell_NotifyIconW(NIM_DELETE, data);
    }
    NotifyIcon(const NotifyIcon&) = delete;
    NotifyIcon& operator=(const NotifyIcon&) = delete;

    NOTIFYICONDATAW* data;
    bool added;
};

// A tray balloon from a hidden top-level window of this thread, taken down again after a few
// seconds. The balloon stays for the shorter of kNotifyShow and what the call has left less the
// form return margin (never below 0), while this thread pumps its messages: no timer. An icon the
// shell did not accept shows nothing, and the answer says so.
int platform_notify(yuzu::CommandContext& ctx, const std::string& title,
                    const std::string& message, const std::string& type) {
    using yuzu::win::to_wide;
    constexpr std::chrono::seconds kNotifyShow{5};

    // to_wide keeps an embedded NUL; the buffers below are filled by wcsncpy_s, which stops at one.
    const std::wstring wtitle = to_wide(title);
    const std::wstring wmessage = to_wide(message);

    // A top-level window that is never shown: the shell wants a window to hang the icon on.
    HWND window = CreateWindowExW(WS_EX_TOOLWINDOW, L"STATIC", L"", WS_POPUP, 0, 0, 0, 0, nullptr,
                                  nullptr, GetModuleHandleW(nullptr), nullptr);
    const NotifyWindow window_guard{window}; // declared first: destroyed after the icon
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof(nid);
    nid.hWnd = window;
    nid.uID = 1;
    nid.uFlags = NIF_INFO | NIF_ICON | NIF_TIP;
    nid.dwInfoFlags = type == "warning" ? NIIF_WARNING : type == "error" ? NIIF_ERROR : NIIF_INFO;
    wcsncpy_s(nid.szInfoTitle, wtitle.c_str(), _TRUNCATE);
    wcsncpy_s(nid.szInfo, wmessage.c_str(), _TRUNCATE);
    wcsncpy_s(nid.szTip, L"Yuzu Agent", _TRUNCATE);
    nid.hIcon = LoadIconW(nullptr, MAKEINTRESOURCEW(32516)); // IDI_INFORMATION

    const bool added = window != nullptr && Shell_NotifyIconW(NIM_ADD, &nid) != FALSE;
    const NotifyIcon icon_guard{&nid, added};
    if (added) {
        const auto hold = yuzu::interaction::form_wait(kNotifyShow, ctx.time_left_ms());
        const ULONGLONG end = GetTickCount64() + static_cast<ULONGLONG>(hold.count());
        for (;;) {
            MSG msg;
            while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            const ULONGLONG now = GetTickCount64();
            if (now >= end)
                break;
            MsgWaitForMultipleObjectsEx(0, nullptr, static_cast<DWORD>(end - now), QS_ALLINPUT,
                                        MWMO_INPUTAVAILABLE);
        }
    }

    const auto decision = yuzu::interaction::classify_notify_add(added);
    if (decision.unavailable)
        ctx.set_result_status(YUZU_RESULT_STATUS_UNAVAILABLE, YUZU_RESULT_COMPLETENESS_PARTIAL,
                              "interaction:notify_icon_failed");
    ctx.write_output(decision.output_line);
    return decision.rc;
}

#elif defined(__APPLE__)

int platform_notify(yuzu::CommandContext& ctx, const std::string& title,
                    const std::string& message, const std::string& /*type*/) {
    std::string safe_title = sanitize(title);
    std::string safe_msg = sanitize(message);

    // sink: interaction/posix_osascript_notify#1 -- osascript given a
    // script fragment via -e; no shell is involved (ADR-3002 Decision 5:
    // rung-3 governed-interpreter site -- osascript is the deepest
    // interpreter intentionally invoked and sets the rung; the outer spawn
    // is argv-clean, not a Decision-7 shell exception -- see
    // docs/agent-spawn-sink-manifest.md).
    auto osascript_path = yuzu::agent::probe_tool_path({kOsascriptPath});
    auto result = run_tool(
        {osascript_path, "-e",
         std::format("display notification \"{}\" with title \"{}\"", safe_msg, safe_title)});

    if (result.exit_code == 0) {
        ctx.write_output("status|ok");
        return 0;
    }
    // Non-zero exit from osascript on a daemon most often means there is
    // no reachable GUI session to post the notification to. Report that
    // honestly rather than a bare "failed" (which reads like a bug in
    // this plugin rather than an environment limitation) — but still
    // return non-zero so the agent core records this command as a
    // terminal FAILURE rather than SUCCESS, since nothing was ever shown
    // to the user. forward_runner_failure is a no-op for a genuine
    // nonzero osascript exit (TerminationReason::exited) and only sets the
    // ABI4 typed status for an actual runner-level failure (spawn error,
    // deadline, signal death, or an empty probe_tool_path miss).
    yuzu::agent::forward_runner_failure(ctx, result.res);
    ctx.write_output("status|unavailable|no reachable GUI session");
    return 1;
}

#elif defined(__linux__)

int platform_notify(yuzu::CommandContext& ctx, const std::string& title,
                    const std::string& message, const std::string& type) {
    std::string safe_title = sanitize(title);
    std::string safe_msg = sanitize(message);

    // Map type to urgency
    std::string urgency = "normal";
    if (type == "error") urgency = "critical";
    else if (type == "warning") urgency = "normal";
    else urgency = "low";

    // sink: interaction/posix_notify_send#1 -- notify-send is a plain
    // binary with no interpreter role; clean argv, no shell (ADR-3002
    // Decision 1: rung-2 candidate).
    auto notify_send_path = yuzu::agent::probe_tool_path(kNotifySendPaths);
    // ADR-3002 Decision 6 argv hygiene: title/message are positional (no
    // preceding --summary/--body flag), so sanitize()'s allowed leading '-'
    // could otherwise be parsed as a notify-send option instead of data
    // (e.g. a title of "-i" reads as --icon) -- "--" ends option parsing.
    auto result = run_tool({notify_send_path, "-u", urgency, "--", safe_title, safe_msg});

    if (result.exit_code == 0) {
        ctx.write_output("status|ok");
        return 0;
    }
    // A consumer keying off the command's execution-level return code
    // (rather than parsing the status|error text) must not read a failed
    // notification as a successful command -- matches the macOS leg above.
    yuzu::agent::forward_runner_failure(ctx, result.res);
    ctx.write_output("status|error|notify-send not available or failed");
    return 1;
}

#else

int platform_notify(yuzu::CommandContext& ctx, const std::string& /*title*/,
                    const std::string& /*message*/, const std::string& /*type*/) {
    ctx.write_output("status|error|platform not supported");
    return 1;
}

#endif

// ── Platform: message_box ─────────────────────────────────────────────────────

#ifdef _WIN32

/// Show `spec` for at most `fixed` (or what the call has left, less the margin), and report how it
/// ended: the rows, the return code and the typed status come from the pure model.
int run_form_call(yuzu::CommandContext& ctx, const yuzu::interaction::FormSpec& spec,
                  std::chrono::seconds fixed) {
    using namespace yuzu::interaction;
    if (const auto refused = validate_form(spec)) {
        ctx.write_output(*refused);
        return 1;
    }
    const auto wait = form_wait(fixed, ctx.time_left_ms());
    FormAnswers answers;
    answers.end = FormEnd::timed_out; // a form with no time to show is a form that timed out
    if (form_may_show(wait))
        answers = show_form(spec, FormWait{wait, nullptr});
    const CallOutcome outcome = call_outcome(spec, answers);
    if (outcome.typed)
        ctx.set_result_status(outcome.status, outcome.completeness, outcome.provenance);
    for (const auto& row : outcome.rows)
        ctx.write_output(row);
    return outcome.rc;
}

int platform_message_box(yuzu::CommandContext& ctx, const std::string& title,
                         const std::string& message, const std::string& buttons) {
    yuzu::interaction::FormSpec spec;
    spec.kind = yuzu::interaction::FormKind::message;
    spec.title = title;
    spec.body = message;
    spec.buttons = buttons == "okcancel" ? yuzu::interaction::FormButtons::ok_cancel
                   : buttons == "yesno"  ? yuzu::interaction::FormButtons::yes_no
                                         : yuzu::interaction::FormButtons::ok;
    return run_form_call(ctx, spec, std::chrono::seconds{270});
}

#elif defined(__APPLE__)

int platform_message_box(yuzu::CommandContext& ctx, const std::string& title,
                         const std::string& message, const std::string& buttons) {
    std::string safe_title = sanitize(title);
    std::string safe_msg = sanitize(message);

    std::string btn_spec;
    if (buttons == "yesno") {
        btn_spec = "buttons {\"No\", \"Yes\"} default button \"Yes\"";
    } else if (buttons == "okcancel") {
        btn_spec = "buttons {\"Cancel\", \"OK\"} default button \"OK\"";
    } else {
        btn_spec = "buttons {\"OK\"} default button \"OK\"";
    }

    // Wrap the dialog in try/on-error and return a sentinel so an unreachable
    // display server (this agent is a root LaunchDaemon with no Aqua/GUI
    // session — see docs/agent-privilege-model.md) is reported honestly as
    // not_reachable instead of a false button. The bare substring match this
    // replaced fell through to "response|ok" for ANY unrecognised output,
    // claiming the user clicked OK on a dialog that was never shown. The
    // try/on-error idiom mirrors platform_input; capturing the error NUMBER
    // keeps a genuine user-cancel (-128) distinct from an undeliverable
    // session.
    //
    // sink: interaction/posix_osascript_message_box#1 -- osascript given a
    // multi-statement script via -e flags, clean argv, no shell (ADR-3002
    // Decision 5: rung-3 governed-interpreter site -- osascript is the
    // deepest interpreter intentionally invoked and sets the rung; the
    // outer spawn is argv-clean). safe_msg/safe_title are already
    // sanitize()d (unsafe chars replaced with '_'); btn_spec and every
    // sentinel/-e fragment are fixed compile-time literals — no
    // operator-supplied text controls the argv's shape.
    auto osascript_path = yuzu::agent::probe_tool_path({kOsascriptPath});
    std::vector<std::string> argv = {osascript_path};
    auto dialog_argv = yuzu::interaction::build_dialog_argv(safe_title, safe_msg, btn_spec);
    argv.insert(argv.end(), dialog_argv.begin(), dialog_argv.end());
    auto result = run_tool(argv, /*merge_stderr=*/true);

    switch (yuzu::interaction::parse_dialog_result(result.output)) {
    case yuzu::interaction::DialogOutcome::ok:
        ctx.write_output("response|ok");
        break;
    case yuzu::interaction::DialogOutcome::cancel:
        ctx.write_output("response|cancel");
        break;
    case yuzu::interaction::DialogOutcome::yes:
        ctx.write_output("response|yes");
        break;
    case yuzu::interaction::DialogOutcome::no:
        ctx.write_output("response|no");
        break;
    case yuzu::interaction::DialogOutcome::not_reachable:
        // No GUI session / TCC denial / osascript failure — honest status,
        // never a fabricated button. forward_runner_failure is a no-op for
        // a genuine AppleScript-level error (TerminationReason::exited,
        // e.g. a real non-(-128) osascript error number) and only sets the
        // ABI4 typed status for an actual runner-level failure. Rides the
        // new `status` result column AND returns terminal FAILURE so a
        // generic success/failure consumer (the executions drawer, retry/
        // automation logic) does not read a dialog that was never shown as
        // SUCCESS. This matches the sibling actions notify/input/survey,
        // which already return 1 for the identical undeliverable-session
        // condition.
        yuzu::agent::forward_runner_failure(ctx, result.res);
        ctx.write_output("status|not_reachable");
        return 1;
    }
    return 0;
}

#elif defined(__linux__)

int platform_message_box(yuzu::CommandContext& ctx, const std::string& title,
                         const std::string& message, const std::string& buttons) {
    if (!has_linux_display_session()) {
        // Closes the round-2 review blocker at its root: zenity's own exit
        // code cannot distinguish "no display" from a real button press
        // (--info has no legitimate nonzero reading at all), so check
        // upfront rather than spawn and guess.
        ctx.write_output("status|unavailable|no reachable GUI session");
        return 1;
    }

    std::string safe_title = sanitize(title);
    std::string safe_msg = sanitize(message);
    auto zenity_path = yuzu::agent::probe_tool_path(kZenityPaths);

    // sink: interaction/posix_zenity_message_box#1 -- zenity is a plain
    // binary with no interpreter role; clean argv, no shell (ADR-3002
    // Decision 1: rung-2 candidate).
    if (buttons == "yesno") {
        auto result = run_tool({zenity_path, "--question", "--title", safe_title, "--text",
                                safe_msg});
        // zenity's own contract: 0=Yes, 1=No, 5=timeout/ESC. -1 is the
        // runner's documented sentinel for a genuine spawn error/deadline/
        // signal death -- never to be misread as the user clicking No, the
        // same honest-status gap already closed on the input/survey legs.
        if (result.exit_code == -1) {
            yuzu::agent::forward_runner_failure(ctx, result.res);
            ctx.write_output("status|unavailable|zenity dialog failed to complete");
            return 1;
        }
        ctx.write_output(result.exit_code == 0 ? "response|yes" : "response|no");
    } else if (buttons == "okcancel") {
        auto result = run_tool({zenity_path, "--question", "--title", safe_title, "--text",
                                safe_msg, "--ok-label", "OK", "--cancel-label", "Cancel"});
        if (result.exit_code == -1) {
            yuzu::agent::forward_runner_failure(ctx, result.res);
            ctx.write_output("status|unavailable|zenity dialog failed to complete");
            return 1;
        }
        ctx.write_output(result.exit_code == 0 ? "response|ok" : "response|cancel");
    } else {
        auto result = run_tool({zenity_path, "--info", "--title", safe_title, "--text",
                                safe_msg});
        if (result.exit_code == -1) {
            yuzu::agent::forward_runner_failure(ctx, result.res);
            ctx.write_output("status|unavailable|zenity dialog failed to complete");
            return 1;
        }
        // `--info` has no button to decline -- there is no legitimate
        // reading of a nonzero exit here other than a delivery failure
        // (e.g. a DISPLAY that is set but stale/unreachable, since the
        // has_linux_display_session() check above only catches the unset
        // case). Never fabricate response|ok on a dialog that may never
        // have been shown.
        if (result.exit_code != 0) {
            ctx.write_output("status|unavailable|zenity dialog did not complete");
            return 1;
        }
        ctx.write_output("response|ok");
    }
    return 0;
}

#else

int platform_message_box(yuzu::CommandContext& ctx, const std::string& /*title*/,
                         const std::string& /*message*/, const std::string& /*buttons*/) {
    ctx.write_output("status|error|platform not supported");
    return 1;
}

#endif

// ── Platform: input ───────────────────────────────────────────────────────────

#ifdef _WIN32

int platform_input(yuzu::CommandContext& ctx, const std::string& title,
                   const std::string& prompt, const std::string& default_value) {
    yuzu::interaction::FormSpec spec;
    spec.kind = yuzu::interaction::FormKind::input;
    spec.title = title;
    spec.body = prompt;
    spec.default_value = default_value;
    return run_form_call(ctx, spec, std::chrono::seconds{120});
}

#elif defined(__APPLE__)

int platform_input(yuzu::CommandContext& ctx, const std::string& title,
                   const std::string& prompt, const std::string& default_value) {
    std::string safe_title = sanitize(title);
    std::string safe_prompt = sanitize(prompt);
    std::string safe_default = sanitize(default_value);

    // "on error number err_num" + re-raising every code other than -128
    // (the AppleScript "User canceled" error) ensures only a genuine Cancel
    // click is converted to the "##CANCELLED##" sentinel at exit 0; any
    // other failure (e.g. no reachable GUI session) propagates as a
    // non-zero osascript exit so it is never misreported as cancellation.
    //
    // sink: interaction/posix_osascript_input#1 -- osascript given a
    // multi-statement script via -e flags, clean argv, no shell (ADR-3002
    // Decision 5: rung-3 governed-interpreter site -- osascript is the
    // deepest interpreter intentionally invoked and sets the rung; the
    // outer spawn is argv-clean).
    auto osascript_path = yuzu::agent::probe_tool_path({kOsascriptPath});
    std::vector<std::string> argv = {
        osascript_path, "-e", "try",
        "-e",
        std::format("set result to text returned of (display dialog \"{}\" with title \"{}\" "
                    "default answer \"{}\")",
                    safe_prompt, safe_title, safe_default),
        "-e", "return result",
        "-e", "on error number err_num",
        "-e", "if err_num is -128 then return \"##CANCELLED##\"",
        "-e", "error number err_num",
        "-e", "end try",
    };
    auto result = run_tool(argv, /*merge_stderr=*/true);

    // The exit-code/output decision is the pure classify_input_capture (qe-L2,
    // unit-tested): a non-zero exit is a delivery failure reported as an honest
    // status|unavailable (never the error text wrapped as a response), the
    // ##CANCELLED## sentinel is a user cancel, everything else is real input.
    auto decision = yuzu::interaction::classify_input_capture(result.exit_code, result.output);
    if (decision.rc != 0) {
        // No-op for a genuine AppleScript-level error (TerminationReason::
        // exited); sets the ABI4 typed status only for an actual
        // runner-level failure, so a wedged/missing osascript is
        // distinguishable on the wire from an honest no-GUI-session exit.
        yuzu::agent::forward_runner_failure(ctx, result.res);
    }
    ctx.write_output(decision.output_line);
    return decision.rc;
}

#elif defined(__linux__)

int platform_input(yuzu::CommandContext& ctx, const std::string& title,
                   const std::string& prompt, const std::string& default_value) {
    if (!has_linux_display_session()) {
        ctx.write_output("status|unavailable|no reachable GUI session");
        return 1;
    }

    std::string safe_title = sanitize(title);
    std::string safe_prompt = sanitize(prompt);
    std::string safe_default = sanitize(default_value);

    // sink: interaction/posix_zenity_input#1 -- zenity is a plain binary
    // with no interpreter role; clean argv, no shell (ADR-3002 Decision 1:
    // rung-2 candidate).
    auto zenity_path = yuzu::agent::probe_tool_path(kZenityPaths);
    auto result = run_tool({zenity_path, "--entry", "--title", safe_title, "--text", safe_prompt,
                            "--entry-text", safe_default});

    switch (yuzu::interaction::classify_posix_capture(result.exit_code)) {
    case yuzu::interaction::PosixCaptureOutcome::runner_failure:
        // exit_code == -1: the runner itself never produced a real zenity
        // exit status (spawn error, deadline, or signal death) -- report it
        // honestly instead of misreading it as the user clicking Cancel.
        yuzu::agent::forward_runner_failure(ctx, result.res);
        ctx.write_output("status|unavailable|zenity dialog failed to complete");
        return 1;
    case yuzu::interaction::PosixCaptureOutcome::cancelled:
        // zenity's own contract: a real nonzero exit here is Cancel/dismiss.
        ctx.write_output("cancelled|true");
        break;
    case yuzu::interaction::PosixCaptureOutcome::real_output:
        ctx.write_output(std::format("response|{}", result.output));
        break;
    }
    return 0;
}

#else

int platform_input(yuzu::CommandContext& ctx, const std::string& /*title*/,
                   const std::string& /*prompt*/, const std::string& /*default_value*/) {
    ctx.write_output("status|error|platform not supported");
    return 1;
}

#endif

// ── Survey question types ─────────────────────────────────────────────────────

struct SurveyQuestion {
    std::string prompt;
    std::string type;  // "text", "yesno", "choice"
    std::vector<std::string> choices;
};

/**
 * Parse the questions JSON parameter.
 * Expected format: [{prompt:"...", type:"text|yesno|choice", choices:[...]}]
 *
 * Uses minimal manual parsing to avoid adding nlohmann_json as a plugin
 * dependency. The questions JSON is validated server-side before dispatch.
 */
std::vector<SurveyQuestion> parse_questions_json(std::string_view json) {
    std::vector<SurveyQuestion> result;
    // Minimal JSON array-of-objects parser
    // Find each {...} block inside the outer [...]
    size_t pos = json.find('[');
    if (pos == std::string_view::npos) return result;

    while (pos < json.size()) {
        auto obj_start = json.find('{', pos);
        if (obj_start == std::string_view::npos) break;
        auto obj_end = json.find('}', obj_start);
        if (obj_end == std::string_view::npos) break;

        auto obj = json.substr(obj_start, obj_end - obj_start + 1);
        SurveyQuestion q;

        // Extract "prompt":"..."
        auto extract_str = [&](std::string_view key) -> std::string {
            auto kpos = obj.find(key);
            if (kpos == std::string_view::npos) return {};
            auto colon = obj.find(':', kpos + key.size());
            if (colon == std::string_view::npos) return {};
            auto qstart = obj.find('"', colon + 1);
            if (qstart == std::string_view::npos) return {};
            auto qend = obj.find('"', qstart + 1);
            if (qend == std::string_view::npos) return {};
            return std::string{obj.substr(qstart + 1, qend - qstart - 1)};
        };

        q.prompt = extract_str("\"prompt\"");
        q.type = extract_str("\"type\"");
        if (q.type.empty()) q.type = "text";

        // Extract choices array if present
        if (q.type == "choice") {
            auto carr = obj.find("\"choices\"");
            if (carr != std::string_view::npos) {
                auto arr_start = obj.find('[', carr);
                auto arr_end = obj.find(']', arr_start);
                if (arr_start != std::string_view::npos && arr_end != std::string_view::npos) {
                    auto arr = obj.substr(arr_start, arr_end - arr_start + 1);
                    size_t cpos = 0;
                    while (cpos < arr.size()) {
                        auto cs = arr.find('"', cpos);
                        if (cs == std::string_view::npos) break;
                        auto ce = arr.find('"', cs + 1);
                        if (ce == std::string_view::npos) break;
                        q.choices.emplace_back(arr.substr(cs + 1, ce - cs - 1));
                        cpos = ce + 1;
                    }
                }
            }
        }

        if (!q.prompt.empty())
            result.push_back(std::move(q));

        pos = obj_end + 1;
    }
    return result;
}

// ── Platform: survey ──────────────────────────────────────────────────────────

#ifdef _WIN32

/// The form of a survey: the same sanitised text every leg shows.
yuzu::interaction::FormSpec survey_spec(const std::string& title,
                                        const std::vector<SurveyQuestion>& questions) {
    using namespace yuzu::interaction;
    FormSpec spec;
    spec.kind = FormKind::survey;
    spec.title = title;
    for (const auto& q : questions) {
        FormQuestion form_question;
        form_question.prompt = sanitize(q.prompt);
        form_question.type = q.type == "yesno"    ? QuestionType::yesno
                             : q.type == "choice" ? QuestionType::choice
                                                  : QuestionType::text;
        for (const auto& choice : q.choices)
            form_question.choices.push_back(sanitize(choice));
        spec.questions.push_back(std::move(form_question));
    }
    return spec;
}

int platform_survey(yuzu::CommandContext& ctx, const std::string& title,
                    const std::vector<SurveyQuestion>& questions) {
    return run_form_call(ctx, survey_spec(title, questions), std::chrono::seconds{600});
}

#elif defined(__APPLE__)

int platform_survey(yuzu::CommandContext& ctx, const std::string& title,
                    const std::vector<SurveyQuestion>& questions) {
    // macOS: sequential osascript dialogs for each question. "cancelled|false"
    // is emitted only after every question below has succeeded (see the tail
    // of this function) — emitting it up front here would contradict a later
    // "status|unavailable" or "cancelled|true" for the very same survey.
    auto osascript_path = yuzu::agent::probe_tool_path({kOsascriptPath});

    for (size_t i = 0; i < questions.size(); ++i) {
        const auto& q = questions[i];
        std::string safe_prompt = sanitize(q.prompt);
        std::string safe_title = sanitize(title);

        if (q.type == "yesno") {
            // sink: interaction/posix_osascript_survey_yesno#1 -- osascript
            // given a multi-statement script via -e flags, clean argv, no
            // shell (ADR-3002 Decision 5: rung-3 governed-interpreter
            // site -- osascript is the deepest interpreter intentionally
            // invoked and sets the rung; the outer spawn is argv-clean).
            std::vector<std::string> argv = {
                osascript_path, "-e", "try",
                "-e",
                std::format("set r to button returned of (display dialog \"{}\" with title "
                            "\"{}\" buttons {{\"No\", \"Yes\"}} default button \"Yes\")",
                            safe_prompt, safe_title),
                "-e", "return r",
                "-e", "on error number err_num",
                "-e", "if err_num is -128 then return \"##CANCELLED##\"",
                "-e", "error number err_num",
                "-e", "end try",
            };
            auto result = run_tool(argv, /*merge_stderr=*/true);
            if (result.exit_code != 0) {
                // osascript failed outright (not the AppleScript-level "on
                // error", which exits 0) — no reachable GUI session. Stop
                // the survey rather than fabricate an answer. Non-zero
                // return so the agent core records this command as a
                // terminal FAILURE rather than SUCCESS.
                yuzu::agent::forward_runner_failure(ctx, result.res);
                ctx.write_output("status|unavailable|no reachable GUI session");
                return 1;
            }
            if (result.output == "##CANCELLED##") {
                ctx.write_output("cancelled|true");
                return 0;
            }
            // The AppleScript's button set is exactly {"No", "Yes"}, so a
            // successful invocation should return exactly one of those two
            // labels. Match exactly rather than by substring — anything
            // else is unrecognized output, not a "no" answer, so it is
            // reported honestly (non-zero) instead of fabricated.
            if (result.output == "Yes") {
                ctx.write_output(std::format("answer_{}|yes", i));
            } else if (result.output == "No") {
                ctx.write_output(std::format("answer_{}|no", i));
            } else {
                ctx.write_output("status|unavailable|unrecognized osascript response");
                return 1;
            }

        } else if (q.type == "choice" && !q.choices.empty()) {
            // Build AppleScript choose from list
            std::string items;
            std::vector<std::string> safe_choices;
            safe_choices.reserve(q.choices.size());
            for (size_t ci = 0; ci < q.choices.size(); ++ci) {
                if (ci > 0) items += ", ";
                safe_choices.push_back(sanitize(q.choices[ci]));
                items += "\"" + safe_choices.back() + "\"";
            }
            // sink: interaction/posix_osascript_survey_choice#1 -- osascript
            // given a multi-statement script via -e flags, clean argv, no
            // shell (ADR-3002 Decision 5: rung-3 governed-interpreter
            // site -- osascript is the deepest interpreter intentionally
            // invoked and sets the rung; the outer spawn is argv-clean).
            std::vector<std::string> argv = {
                osascript_path, "-e", "try",
                "-e",
                "set r to choose from list {" + items + "} with title \"" + safe_title +
                    "\" with prompt \"" + safe_prompt + "\"",
                "-e", "if r is false then",
                "-e", "return \"##CANCELLED##\"",
                "-e", "else",
                "-e", "return item 1 of r",
                "-e", "end if",
                "-e", "on error number err_num",
                "-e", "if err_num is -128 then return \"##CANCELLED##\"",
                "-e", "error number err_num",
                "-e", "end try",
            };
            auto result = run_tool(argv, /*merge_stderr=*/true);
            if (result.exit_code != 0) {
                // Non-zero return so the agent core records this command
                // as a terminal FAILURE rather than SUCCESS.
                yuzu::agent::forward_runner_failure(ctx, result.res);
                ctx.write_output("status|unavailable|no reachable GUI session");
                return 1;
            }
            if (result.output == "##CANCELLED##") {
                ctx.write_output("cancelled|true");
                return 0;
            }
            // "choose from list" can only return an item from the list we
            // supplied. Confirm the output matches one of the sanitized
            // choices we offered rather than trusting it blindly — output
            // that matches none of them is unrecognized, not a genuine
            // selection, so it is reported honestly (non-zero) instead of
            // fabricated.
            bool recognized = std::find(safe_choices.begin(), safe_choices.end(),
                                        result.output) != safe_choices.end();
            if (!recognized) {
                ctx.write_output("status|unavailable|unrecognized osascript response");
                return 1;
            }
            ctx.write_output(std::format("answer_{}|{}", i, result.output));

        } else {
            // text input
            // sink: interaction/posix_osascript_survey_text#1 -- osascript
            // given a multi-statement script via -e flags, clean argv, no
            // shell (ADR-3002 Decision 5: rung-3 governed-interpreter
            // site -- osascript is the deepest interpreter intentionally
            // invoked and sets the rung; the outer spawn is argv-clean).
            std::vector<std::string> argv = {
                osascript_path, "-e", "try",
                "-e",
                std::format("set r to text returned of (display dialog \"{}\" with title \"{}\" "
                            "default answer \"\")",
                            safe_prompt, safe_title),
                "-e", "return r",
                "-e", "on error number err_num",
                "-e", "if err_num is -128 then return \"##CANCELLED##\"",
                "-e", "error number err_num",
                "-e", "end try",
            };
            auto result = run_tool(argv, /*merge_stderr=*/true);
            if (result.exit_code != 0) {
                // Non-zero return so the agent core records this command
                // as a terminal FAILURE rather than SUCCESS.
                yuzu::agent::forward_runner_failure(ctx, result.res);
                ctx.write_output("status|unavailable|no reachable GUI session");
                return 1;
            }
            if (result.output == "##CANCELLED##") {
                ctx.write_output("cancelled|true");
                return 0;
            }
            ctx.write_output(std::format("answer_{}|{}", i, result.output));
        }
    }
    // All questions completed without failure or cancellation — only now is
    // it accurate to report the survey as not cancelled.
    ctx.write_output("cancelled|false");
    ctx.write_output(std::format("question_count|{}", questions.size()));
    return 0;
}

#elif defined(__linux__)

int platform_survey(yuzu::CommandContext& ctx, const std::string& title,
                    const std::vector<SurveyQuestion>& questions) {
    // Linux: sequential zenity dialogs for each question. "cancelled|false"
    // is emitted only after every question below has succeeded (see the tail
    // of this function) — matching macOS/Windows; emitting it up front here
    // would contradict a later "status|unavailable" or "cancelled|true" for
    // the very same survey.
    if (!has_linux_display_session()) {
        ctx.write_output("status|unavailable|no reachable GUI session");
        return 1;
    }

    auto zenity_path = yuzu::agent::probe_tool_path(kZenityPaths);

    for (size_t i = 0; i < questions.size(); ++i) {
        const auto& q = questions[i];
        std::string safe_prompt = sanitize(q.prompt);
        std::string safe_title = sanitize(title);

        if (q.type == "yesno") {
            // sink: interaction/posix_zenity_survey_yesno#1 -- zenity is a
            // plain binary with no interpreter role; clean argv, no shell
            // (ADR-3002 Decision 1: rung-2 candidate).
            //
            // Not classify_posix_capture: zenity's yesno leg has a genuine
            // three-way exit-code contract (0=Yes, 1=No, 5=timeout/ESC) that
            // classifier's two-way real_output/cancelled split would collapse
            // (a real "No" click, rc=1, would misclassify as "cancelled").
            // The runner-failure sentinel is still checked explicitly first
            // -- without it, a genuine spawn/deadline failure (exit_code=-1)
            // fell into the rc!=0 branch and reported a fabricated "no" (the
            // same honest-status gap this PR closes on the sibling
            // choice/text legs below).
            auto result = run_tool({zenity_path, "--question", "--title", safe_title, "--text",
                                    safe_prompt});
            if (result.exit_code == -1) {
                yuzu::agent::forward_runner_failure(ctx, result.res);
                ctx.write_output("status|unavailable|zenity dialog failed to complete");
                return 1;
            }
            if (result.exit_code == 5) { // zenity returns 5 for timeout/ESC
                ctx.write_output("cancelled|true");
                return 0;
            }
            ctx.write_output(std::format("answer_{}|{}", i, result.exit_code == 0 ? "yes" : "no"));

        } else if (q.type == "choice" && !q.choices.empty()) {
            // sink: interaction/posix_zenity_survey_choice#1 -- zenity is a
            // plain binary with no interpreter role; clean argv, no shell
            // (ADR-3002 Decision 1: rung-2 candidate). Each choice is its own
            // trailing positional argv element (zenity --list's own contract)
            // rather than a space-joined, individually-quoted shell string.
            std::vector<std::string> argv = {zenity_path,  "--list", "--title",
                                             safe_title,   "--text", safe_prompt,
                                             "--column=Option"};
            // ADR-3002 Decision 6 argv hygiene: the choices are trailing
            // positional argv elements with no preceding flag, so a choice
            // starting with '-' (sanitize() allows a leading hyphen) could
            // otherwise be parsed as a zenity option instead of a list item
            // (e.g. "-timeout" -> "This option is not available") -- "--"
            // ends option parsing before the first positional element.
            argv.push_back("--");
            for (const auto& ch : q.choices) {
                argv.push_back(sanitize(ch));
            }
            auto result = run_tool(argv);

            switch (yuzu::interaction::classify_posix_capture(result.exit_code)) {
            case yuzu::interaction::PosixCaptureOutcome::runner_failure:
                yuzu::agent::forward_runner_failure(ctx, result.res);
                ctx.write_output("status|unavailable|zenity dialog failed to complete");
                return 1;
            case yuzu::interaction::PosixCaptureOutcome::cancelled:
                ctx.write_output("cancelled|true");
                return 0;
            case yuzu::interaction::PosixCaptureOutcome::real_output:
                ctx.write_output(std::format("answer_{}|{}", i, result.output));
                break;
            }

        } else {
            // text entry
            // sink: interaction/posix_zenity_survey_text#1 -- zenity is a
            // plain binary with no interpreter role; clean argv, no shell
            // (ADR-3002 Decision 1: rung-2 candidate).
            auto result = run_tool({zenity_path, "--entry", "--title", safe_title, "--text",
                                    safe_prompt});

            switch (yuzu::interaction::classify_posix_capture(result.exit_code)) {
            case yuzu::interaction::PosixCaptureOutcome::runner_failure:
                yuzu::agent::forward_runner_failure(ctx, result.res);
                ctx.write_output("status|unavailable|zenity dialog failed to complete");
                return 1;
            case yuzu::interaction::PosixCaptureOutcome::cancelled:
                ctx.write_output("cancelled|true");
                return 0;
            case yuzu::interaction::PosixCaptureOutcome::real_output:
                ctx.write_output(std::format("answer_{}|{}", i, result.output));
                break;
            }
        }
    }
    // All questions completed without failure or cancellation — only now is
    // it accurate to report the survey as not cancelled.
    ctx.write_output("cancelled|false");
    ctx.write_output(std::format("question_count|{}", questions.size()));
    return 0;
}

#else

int platform_survey(yuzu::CommandContext& ctx, const std::string& /*title*/,
                    const std::vector<SurveyQuestion>& /*questions*/) {
    ctx.write_output("status|error|platform not supported");
    return 1;
}

#endif

// ── ABI4 capability declarations (#2204) ────────────────────────────────────
//
// Per-OS rung split (docs/agent-spawn-sink-manifest.md is the authoritative
// evidence ledger; this table must stay consistent with it):
// linux: notify/message_box/input/survey spawn notify-send/zenity via clean
// argv through run_bounded_subprocess -- rung 2 (plain binaries, no
// interpreter role; ADR-3002 Decision 1). has_linux_display_session() checks
// DISPLAY/WAYLAND_DISPLAY upfront before ever spawning, but that is a
// runtime honest-degrade path, not a change to the platform's rung.
// macos: the same four actions spawn osascript via its own multi-`-e` argv
// form -- rung 3 (ADR-3002 Decision 5: osascript is the deepest interpreter
// intentionally invoked and sets the rung, even though the outer spawn is
// argv-clean). macOS additionally has no reachable Aqua/GUI session when
// running as a root LaunchDaemon (docs/agent-privilege-model.md); the code
// explicitly detects and reports that ("no reachable GUI session" /
// "not_reachable"), so those 4 legs are CONSTRAINED rather than SUPPORTED.
// windows: all four run in the signed-in user's session, in the user-session
// helper, reached through the agent's user-session bridge. message_box,
// input and survey are one native Win32 form (interaction_form_win.cpp) and
// notify is Shell_NotifyIconW: no interpreter and no subprocess, rung 1.
// survey_result and survey_cancel are answered by the agent core from its
// store on Windows; on Linux and macOS they are planned with the bridge.
// set_dnd is a pure in-process KV-store write on every OS (rung 1).
constexpr const char* kWindowsSessionNote =
    "runs in the signed-in user's session; not_reachable when nobody is signed in or the "
    "installer task is absent";
constexpr const char* kWindowsNotifyNote =
    "runs in the signed-in user's session; not_reachable when nobody is signed in or the "
    "installer task is absent; can be suppressed by the user's notification settings";

const YuzuActionDescriptor kActionDescriptors[] = {
    {"notify",
     /* linux   = */ {YUZU_SUPPORT_SUPPORTED, 2, "notify_send", nullptr},
     /* macos   = */
     {YUZU_SUPPORT_CONSTRAINED, 3, "osascript",
      "no reachable GUI session under a headless/root LaunchDaemon"},
     /* windows = */
     {YUZU_SUPPORT_SUPPORTED, 1, "user_session_bridge+shell_notifyicon", kWindowsNotifyNote}},
    {"message_box",
     /* linux   = */ {YUZU_SUPPORT_SUPPORTED, 2, "zenity", nullptr},
     /* macos   = */
     {YUZU_SUPPORT_CONSTRAINED, 3, "osascript",
      "no reachable GUI session under a headless/root LaunchDaemon"},
     /* windows = */
     {YUZU_SUPPORT_SUPPORTED, 1, "user_session_bridge+native_form", kWindowsSessionNote}},
    {"input",
     /* linux   = */ {YUZU_SUPPORT_SUPPORTED, 2, "zenity", nullptr},
     /* macos   = */
     {YUZU_SUPPORT_CONSTRAINED, 3, "osascript",
      "no reachable GUI session under a headless/root LaunchDaemon"},
     /* windows = */
     {YUZU_SUPPORT_SUPPORTED, 1, "user_session_bridge+native_form", kWindowsSessionNote}},
    {"survey",
     /* linux   = */ {YUZU_SUPPORT_SUPPORTED, 2, "zenity", nullptr},
     /* macos   = */
     {YUZU_SUPPORT_CONSTRAINED, 3, "osascript",
      "no reachable GUI session under a headless/root LaunchDaemon"},
     /* windows = */
     {YUZU_SUPPORT_SUPPORTED, 1, "user_session_bridge+native_form", kWindowsSessionNote}},
    {"set_dnd",
     /* linux   = */ {YUZU_SUPPORT_SUPPORTED, 1, "local_kv_store", nullptr},
     /* macos   = */ {YUZU_SUPPORT_SUPPORTED, 1, "local_kv_store", nullptr},
     /* windows = */ {YUZU_SUPPORT_SUPPORTED, 1, "local_kv_store", nullptr}},
    {"survey_result",
     /* linux   = */ {YUZU_SUPPORT_PLANNED, 1, "user_session_bridge", nullptr},
     /* macos   = */ {YUZU_SUPPORT_PLANNED, 1, "user_session_bridge", nullptr},
     /* windows = */ {YUZU_SUPPORT_SUPPORTED, 1, "agent_store", nullptr}},
    {"survey_cancel",
     /* linux   = */ {YUZU_SUPPORT_PLANNED, 1, "user_session_bridge", nullptr},
     /* macos   = */ {YUZU_SUPPORT_PLANNED, 1, "user_session_bridge", nullptr},
     /* windows = */ {YUZU_SUPPORT_SUPPORTED, 1, "agent_store", nullptr}},
};

// ── Session bridge declarations (ABI v5) ────────────────────────────────────
//
// Never #ifdef'd on the target OS: os_mask says where each entry applies. On Windows the four
// dialog actions run in the user's session, in the helper, never in the agent daemon; a survey may
// be answered later, by the `survey` collector, which the core serves through survey_result and
// survey_cancel. Linux and macOS declare nothing yet, so their legs are untouched. The longest one
// call may take is each action's form time (270 s, 120 s, 600 s) with room to return the answer.
// do-not-disturb is read from storage in the helper, so a change made in the daemon is seen there.

constexpr std::uint32_t kWindowsOnly = YUZU_SESSION_OS_WINDOWS;

int survey_collect(YuzuPluginContext* plugin, YuzuStreamContext* stream, const YuzuParam* params,
                   size_t count);

const YuzuSessionAction kSessionActions[] = {
    {"notify", kWindowsOnly, 30, nullptr},
    {"message_box", kWindowsOnly, 300, nullptr},
    {"input", kWindowsOnly, 150, nullptr},
    {"survey", kWindowsOnly, 630, "survey"},
};

const YuzuSessionCollector kSessionCollectors[] = {
    {"survey", kWindowsOnly, &survey_collect, "survey_result", "survey_cancel"},
};

const char* const kSessionStorageKeys[] = {yuzu::interaction::kDndStateKey, nullptr};

// ── Do not disturb ──────────────────────────────────────────────────────────

/// Read from storage on every call, not cached, so a toggle made in the daemon reaches a helper
/// that is already running. set_dnd is the only writer.
bool is_dnd_active(yuzu::PluginContext storage) {
    const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                         std::chrono::system_clock::now().time_since_epoch())
                         .count();
    return yuzu::interaction::dnd_active(storage.storage_get(yuzu::interaction::kDndStateKey),
                                         now);
}

// ── The survey collector ────────────────────────────────────────────────────

/// An answer-later survey, on the helper's worker thread for one user: shown as the same form a
/// call shows, for as long as the answer window lasts (the daemon's cancel closes it sooner).
/// Rows it emits are the rows of a call. It returns YUZU_COLLECT_DONE for an answer,
/// YUZU_COLLECT_DECLINED when the user closed it, YUZU_COLLECT_SUPPRESSED when nothing was shown
/// and nothing will be, and YUZU_COLLECT_RETRY otherwise (the daemon shows it again).
int survey_collect(YuzuPluginContext* plugin, YuzuStreamContext* stream, const YuzuParam* params,
                   size_t count) {
#ifdef _WIN32
    try {
        yuzu::StreamContext rows{stream};
        if (is_dnd_active(yuzu::PluginContext{plugin})) {
            rows.emit("status|suppressed|do not disturb is active");
            return YUZU_COLLECT_SUPPRESSED;
        }
        const yuzu::Params wanted{std::span<const YuzuParam>{params, count}};
        const std::string title = sanitize(wanted.get("title"));
        const auto spec = survey_spec(title, parse_questions_json(wanted.get("questions")));
        if (const auto refused = yuzu::interaction::validate_form(spec)) {
            rows.emit(*refused);
            return YUZU_COLLECT_SUPPRESSED; // nothing was shown, and a retry would be refused the same
        }
        // For as long as the window lasts, and a little more as a backstop: the daemon's cancel is
        // what normally ends it.
        const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                             std::chrono::system_clock::now().time_since_epoch())
                             .count();
        const std::chrono::milliseconds backstop{
            (std::max<std::int64_t>)(0, rows.expires_at() - now) * 1000 + 30'000};
        const auto answers =
            yuzu::interaction::show_form(spec, yuzu::interaction::FormWait{backstop, stream});
        for (const auto& row : yuzu::interaction::call_outcome(spec, answers).rows)
            rows.emit(row);
        return yuzu::interaction::collect_code(answers.end);
    } catch (...) { // nothing may unwind through the plugin ABI
        return YUZU_COLLECT_RETRY;
    }
#else
    (void)plugin;
    (void)stream;
    (void)params;
    (void)count;
    return YUZU_COLLECT_RETRY; // declared for Windows only: the host never runs it elsewhere
#endif
}

} // namespace

class InteractionPlugin final : public yuzu::Plugin {
public:
    std::string_view name() const noexcept override { return "interaction"; }
    std::string_view version() const noexcept override { return "0.4.0"; }
    std::string_view description() const noexcept override {
        return "Desktop user interaction — notifications, message boxes, input dialogs, surveys, DND";
    }

    const char* const* actions() const noexcept override {
        static const char* acts[] = {"notify",        "message_box",   "input",
                                     "survey",        "set_dnd",       "survey_result",
                                     "survey_cancel", nullptr};
        return acts;
    }

    const YuzuActionDescriptor* action_descriptors() const noexcept override {
        return kActionDescriptors;
    }
    size_t action_descriptor_count() const noexcept override {
        return sizeof(kActionDescriptors) / sizeof(kActionDescriptors[0]);
    }

    const YuzuSessionAction* session_actions() const noexcept override { return kSessionActions; }
    size_t session_action_count() const noexcept override {
        return sizeof(kSessionActions) / sizeof(kSessionActions[0]);
    }
    const YuzuSessionCollector* session_collectors() const noexcept override {
        return kSessionCollectors;
    }
    size_t session_collector_count() const noexcept override {
        return sizeof(kSessionCollectors) / sizeof(kSessionCollectors[0]);
    }
    const char* const* session_storage_keys() const noexcept override {
        return kSessionStorageKeys;
    }

    yuzu::Result<void> init(yuzu::PluginContext& ctx) override {
        plugin_ctx_ = ctx.raw();
        return {};
    }

    void shutdown(yuzu::PluginContext& /*ctx*/) noexcept override {
#ifdef _WIN32
        yuzu::interaction::release_form_resources();
#endif
    }

    int execute(yuzu::CommandContext& ctx, std::string_view action,
                yuzu::Params params) override {
        if (action == "notify")
            return do_notify(ctx, params);
        if (action == "message_box")
            return do_message_box(ctx, params);
        if (action == "input")
            return do_input(ctx, params);
        if (action == "survey")
            return do_survey(ctx, params);
        if (action == "set_dnd")
            return do_set_dnd(ctx, params);
        if (action == "survey_result" || action == "survey_cancel") {
            // The agent core answers these from its store. They reach the plugin only where the
            // core did not take them: an OS with no answer-later survey.
            ctx.write_output("status|error|answer-later surveys are not available on this OS");
            return 1;
        }

        ctx.write_output(std::format("status|error|unknown action: {}", action));
        return 1;
    }

private:
    int do_notify(yuzu::CommandContext& ctx, yuzu::Params params) {
        // Check DND — suppress notifications when active
        if (is_dnd_active(yuzu::PluginContext{plugin_ctx_})) {
            ctx.write_output("status|suppressed|do not disturb is active");
            return 0;
        }

        auto title = params.get("title");
        auto message = params.get("message");
        auto type = params.get("type", "info");

        if (!require_param(ctx, title, "title")) return 1;
        if (!require_param(ctx, message, "message")) return 1;

        // Validate type
        if (type != "info" && type != "warning" && type != "error") {
            ctx.write_output("status|error|invalid type: must be info, warning, or error");
            return 1;
        }

        return platform_notify(ctx, sanitize(title), sanitize(message),
                               std::string{type});
    }

    int do_message_box(yuzu::CommandContext& ctx, yuzu::Params params) {
        auto title = params.get("title");
        auto message = params.get("message");
        auto buttons = params.get("buttons", "ok");

        if (!require_param(ctx, title, "title")) return 1;
        if (!require_param(ctx, message, "message")) return 1;

        // Validate buttons
        if (buttons != "ok" && buttons != "okcancel" && buttons != "yesno") {
            ctx.write_output("status|error|invalid buttons: must be ok, okcancel, or yesno");
            return 1;
        }

        return platform_message_box(ctx, sanitize(title), sanitize(message),
                                    std::string{buttons});
    }

    int do_input(yuzu::CommandContext& ctx, yuzu::Params params) {
        auto title = params.get("title");
        auto prompt = params.get("prompt");
        auto default_value = params.get("default_value", "");

        if (!require_param(ctx, title, "title")) return 1;
        if (!require_param(ctx, prompt, "prompt")) return 1;

        return platform_input(ctx, sanitize(title), sanitize(prompt),
                              sanitize(default_value));
    }

    int do_survey(yuzu::CommandContext& ctx, yuzu::Params params) {
        // An answer window is the agent core's to serve, where it can: a survey that reaches the
        // plugin with one is on an OS that cannot defer it, and says so rather than asking now.
        if (params.has("answer_window_minutes")) {
            ctx.write_output("status|error|answer-later surveys are not available on this OS");
            return 1;
        }

        // Check DND
        if (is_dnd_active(yuzu::PluginContext{plugin_ctx_})) {
            ctx.write_output("status|suppressed|do not disturb is active");
            return 0;
        }

        auto title = params.get("title");
        auto questions_json = params.get("questions");

        if (!require_param(ctx, title, "title")) return 1;
        if (!require_param(ctx, questions_json, "questions")) return 1;

        auto questions = parse_questions_json(questions_json);
        if (questions.empty()) {
            ctx.write_output("status|error|no valid questions parsed from JSON");
            return 1;
        }

        return platform_survey(ctx, sanitize(title), questions);
    }

    int do_set_dnd(yuzu::CommandContext& ctx, yuzu::Params params) {
        auto enabled_str = params.get("enabled", "true");
        auto duration_str = params.get("duration_minutes", "0");

        bool enabled = (enabled_str == "true" || enabled_str == "1" || enabled_str == "yes");
        int duration_minutes = 0;
        if (!duration_str.empty()) {
            std::from_chars(duration_str.data(),
                            duration_str.data() + duration_str.size(),
                            duration_minutes);
        }

        std::int64_t expires_at = 0; // epoch seconds, 0 = indefinite
        if (enabled && duration_minutes > 0) {
            auto now = std::chrono::duration_cast<std::chrono::seconds>(
                           std::chrono::system_clock::now().time_since_epoch())
                           .count();
            expires_at = now + (static_cast<int64_t>(duration_minutes) * 60);
        }

        // Persist to KV store: the only copy. Every reader asks storage, so nothing is cached here,
        // and a setting that was not stored is an error, never an "ok" the next dialog would ignore.
        // One store call holds the flag and its expiry, so a call that fails changes nothing.
        const bool stored =
            plugin_ctx_ != nullptr &&
            yuzu::PluginContext{plugin_ctx_}.storage_set(
                yuzu::interaction::kDndStateKey,
                yuzu::interaction::dnd_state_value(enabled, expires_at));
        if (!stored) {
            ctx.write_output("status|error|do-not-disturb setting could not be stored");
            return 1;
        }

        ctx.write_output(std::format("dnd_enabled|{}", enabled ? "true" : "false"));
        if (enabled && duration_minutes > 0) {
            ctx.write_output(std::format("dnd_duration_minutes|{}", duration_minutes));
            ctx.write_output(std::format("dnd_expires_at|{}", expires_at));
        }
        ctx.write_output("status|ok");
        return 0;
    }

    YuzuPluginContext* plugin_ctx_{nullptr};
};

YUZU_PLUGIN_EXPORT(InteractionPlugin)
