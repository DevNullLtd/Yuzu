/**
 * test_interaction_form_tools.cpp -- the pure rules of the interaction plugin's Linux dialogs
 * (agents/plugins/interaction/src/interaction_form_tools.hpp): the environment and display test, the
 * command lines, what each ending of zenity and notify-send means, and a whole form or notification
 * run against a scripted runner. No process is started and no socket is looked at: the runner, the
 * environment, the socket test and the clock are all parameters, so every case runs on every OS.
 */

#include <catch2/catch_test_macros.hpp>

#include "interaction_form_model.hpp"
#include "interaction_form_tools.hpp"

#include <chrono>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace yuzu::interaction;
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

namespace {

EnvLookup env_of(std::map<std::string, std::string> values) {
    return [values = std::move(values)](std::string_view name) -> std::optional<std::string> {
        const auto it = values.find(std::string{name});
        return it == values.end() ? std::nullopt : std::optional<std::string>{it->second};
    };
}

SocketTest sockets_of(std::set<std::string> present) {
    return [present = std::move(present)](const std::string& path) { return present.contains(path); };
}

const EnvLookup kX11 = env_of({{"DISPLAY", ":0"}});
const SocketTest kX11Socket = sockets_of({"/tmp/.X11-unix/X0"});

ToolRun exited(int code, std::string output = {}, bool truncated = false) {
    return ToolRun{true, false, code, std::move(output), truncated};
}

/// A runner that answers the next scripted run and records every call.
struct Script {
    std::vector<ToolRun> runs;
    std::vector<std::vector<std::string>> argvs;
    std::vector<Clock::time_point> deadlines;
    std::vector<ToolCapture> captures;
    std::size_t next{0};
    bool throws{false};

    [[nodiscard]] ToolRunner runner() {
        return [this](const std::vector<std::string>& argv, Clock::time_point deadline, ToolCapture capture) {
            if (throws)
                throw std::runtime_error{"runner"};
            argvs.push_back(argv);
            deadlines.push_back(deadline);
            captures.push_back(capture);
            return next < runs.size() ? runs[next++] : ToolRun{};
        };
    }
};

const Clock::time_point kNow = Clock::time_point{} + 1000s;
const ToolClock kClock = [] { return kNow; };

FormSpec message(FormButtons buttons) {
    FormSpec spec;
    spec.kind = FormKind::message;
    spec.title = "Title";
    spec.body = "Body";
    spec.buttons = buttons;
    return spec;
}

FormSpec survey(std::vector<FormQuestion> questions) {
    FormSpec spec;
    spec.kind = FormKind::survey;
    spec.title = "Survey";
    spec.questions = std::move(questions);
    return spec;
}

FormAnswers run(const FormSpec& spec, Script& script, Clock::time_point deadline = kNow + 60s,
                const std::string& tool = "/usr/bin/zenity", const EnvLookup& env = kX11,
                const SocketTest& sockets = kX11Socket, const ToolClock& clock = kClock) {
    return run_tool_form(spec, deadline, env, tool, sockets, script.runner(), clock);
}

} // namespace

TEST_CASE("form tools: session_tool_env forwards only the named variables that are set and always sets LC_ALL",
          "[interaction][form_tools]") {
    const auto env = session_tool_env(env_of({{"DISPLAY", ":1"},
                                              {"WAYLAND_DISPLAY", ""},
                                              {"XDG_RUNTIME_DIR", "/run/user/1000"},
                                              {"PATH", "/evil"},
                                              {"LD_PRELOAD", "/evil.so"},
                                              {"HOME", "/home/u"}}));
    const std::vector<std::pair<std::string, std::string>> expected{{"DISPLAY", ":1"},
                                                                    {"XDG_RUNTIME_DIR", "/run/user/1000"},
                                                                    {"HOME", "/home/u"},
                                                                    {"LC_ALL", "C.UTF-8"}};
    CHECK(env == expected);
    CHECK(session_tool_env(env_of({})) == std::vector<std::pair<std::string, std::string>>{{"LC_ALL", "C.UTF-8"}});
}

TEST_CASE("form tools: x11_socket_of reads a local display and nothing else", "[interaction][form_tools]") {
    CHECK(x11_socket_of(":0") == "/tmp/.X11-unix/X0");
    CHECK(x11_socket_of(":12") == "/tmp/.X11-unix/X12");
    CHECK(x11_socket_of(":0.0") == "/tmp/.X11-unix/X0");
    CHECK(x11_socket_of("unix:1") == "/tmp/.X11-unix/X1");
    CHECK(x11_socket_of("unix:1.0") == "/tmp/.X11-unix/X1");
    for (const char* none : {"host:0", "localhost:10.0", ":", ":x", ":0.x", "0", "", ":0.", ":-1", ":1234567"})
        CHECK_FALSE(x11_socket_of(none).has_value());
}

TEST_CASE("form tools: wayland_socket_of joins a relative name to the runtime directory",
          "[interaction][form_tools]") {
    CHECK(wayland_socket_of("wayland-1", "/run/user/1000") == "/run/user/1000/wayland-1");
    CHECK(wayland_socket_of("wayland-1", "/run/user/1000/") == "/run/user/1000/wayland-1");
    CHECK(wayland_socket_of("/tmp/w.sock", "/run/user/1000") == "/tmp/w.sock"); // absolute: the path itself
    CHECK(wayland_socket_of("/tmp/w.sock", "") == "/tmp/w.sock");
    CHECK(wayland_socket_of("", "/run/user/1000") == "/run/user/1000/wayland-0"); // unset or empty
    CHECK_FALSE(wayland_socket_of("wayland-1", "").has_value());
    CHECK_FALSE(wayland_socket_of("wayland-1", "run/user").has_value()); // a relative runtime directory
    CHECK_FALSE(wayland_socket_of("", "").has_value());
}

TEST_CASE("form tools: display_reachable needs a socket of a display the environment names",
          "[interaction][form_tools]") {
    const auto wayland = env_of({{"WAYLAND_DISPLAY", "wayland-0"}, {"XDG_RUNTIME_DIR", "/run/user/7"}});
    CHECK(display_reachable(wayland, sockets_of({"/run/user/7/wayland-0"})));
    CHECK_FALSE(display_reachable(wayland, sockets_of({})));
    CHECK(display_reachable(env_of({{"DISPLAY", ":0.0"}}), kX11Socket));
    CHECK_FALSE(display_reachable(env_of({{"DISPLAY", ":0"}}), sockets_of({}))); // set, but no socket
    CHECK_FALSE(display_reachable(env_of({{"DISPLAY", "host:0"}}), sockets_of({"/tmp/.X11-unix/X0"}))); // a network display
    CHECK_FALSE(display_reachable(env_of({}), sockets_of({"/tmp/.X11-unix/X0", "/run/user/7/wayland-0"})));
}

TEST_CASE("form tools: zenity_argv has the four shapes in use, every value its own element",
          "[interaction][form_tools]") {
    const std::string zenity = "/usr/bin/zenity";
    using V = std::vector<std::string>;
    CHECK(zenity_argv(zenity, message(FormButtons::ok), 0, 30) ==
          V{zenity, "--info", "--title=Title", "--text=Body", "--timeout=30"});
    CHECK(zenity_argv(zenity, message(FormButtons::ok_cancel), 0, 30) ==
          V{zenity, "--question", "--title=Title", "--text=Body", "--ok-label=OK", "--cancel-label=Cancel",
            "--timeout=30"});
    CHECK(zenity_argv(zenity, message(FormButtons::yes_no), 0, 30) ==
          V{zenity, "--question", "--title=Title", "--text=Body", "--timeout=30"});

    FormSpec input;
    input.kind = FormKind::input;
    input.title = "Title";
    input.body = "Prompt";
    input.default_value = "-d";
    CHECK(zenity_argv(zenity, input, 0, 9) ==
          V{zenity, "--entry", "--title=Title", "--text=Prompt", "--entry-text=-d", "--timeout=9"});

    const auto asked = survey({{"Text?", QuestionType::text, {}},
                               {"Yes?", QuestionType::yesno, {}},
                               {"Pick", QuestionType::choice, {"-a", "b"}},
                               {"Pick none", QuestionType::choice, {}}});
    CHECK(zenity_argv(zenity, asked, 0, 5) == V{zenity, "--entry", "--title=Survey", "--text=Text?", "--timeout=5"});
    CHECK(zenity_argv(zenity, asked, 1, 5) == V{zenity, "--question", "--title=Survey", "--text=Yes?", "--timeout=5"});
    CHECK(zenity_argv(zenity, asked, 2, 5) ==
          V{zenity, "--list", "--title=Survey", "--text=Pick", "--column=Option", "--timeout=5", "--", "-a", "b"});
    // A choice question with nothing to choose from is a text question.
    CHECK(zenity_argv(zenity, asked, 3, 5) == V{zenity, "--entry", "--title=Survey", "--text=Pick none", "--timeout=5"});
}

TEST_CASE("form tools: a title or text that starts with a hyphen stays a value", "[interaction][form_tools]") {
    FormSpec spec = message(FormButtons::ok);
    spec.title = "-timeout";
    spec.body = "--version";
    const auto argv = zenity_argv("/usr/bin/zenity", spec, 0, 5);
    CHECK(argv[2] == "--title=-timeout");
    CHECK(argv[3] == "--text=--version");
}

TEST_CASE("form tools: notify_send_argv maps each type to its urgency and the hold to the expire time",
          "[interaction][form_tools]") {
    using V = std::vector<std::string>;
    const std::string tool = "/usr/bin/notify-send";
    CHECK(notify_send_argv(tool, "T", "M", "error", 5000ms) ==
          V{tool, "--urgency=critical", "--expire-time=5000", "--", "T", "M"});
    CHECK(notify_send_argv(tool, "-T", "-M", "warning", 1500ms) ==
          V{tool, "--urgency=normal", "--expire-time=1500", "--", "-T", "-M"});
    CHECK(notify_send_argv(tool, "T", "M", "info", 5000ms)[1] == "--urgency=low");
    CHECK(notify_send_argv(tool, "T", "M", "anything else", 5000ms)[1] == "--urgency=low");
}

TEST_CASE("form tools: notify_send_argv never asks for an expire time of zero, which notify-send reads as "
          "never expiring",
          "[interaction][form_tools]") {
    const std::string tool = "/usr/bin/notify-send";
    for (const auto hold : {0ms, -5ms})
        CHECK(notify_send_argv(tool, "T", "M", "info", hold)[2] == "--expire-time=1");
    CHECK(notify_send_argv(tool, "T", "M", "info", 1ms)[2] == "--expire-time=1");
}

TEST_CASE("form tools: capture_of and tool_run_options give a text dialog stdout alone and a button dialog "
          "its diagnostics",
          "[interaction][form_tools]") {
    for (const auto dialog : {ToolDialog::entry, ToolDialog::list}) {
        CHECK(capture_of(dialog) == ToolCapture::answer_text);
    }
    for (const auto dialog : {ToolDialog::info, ToolDialog::ok_cancel, ToolDialog::yes_no})
        CHECK(capture_of(dialog) == ToolCapture::exit_only);
    CHECK_FALSE(tool_run_options(ToolCapture::answer_text).merge_stderr);
    CHECK(tool_run_options(ToolCapture::answer_text).cap == kToolAnswerCapBytes);
    CHECK(tool_run_options(ToolCapture::exit_only).merge_stderr);
    CHECK(tool_run_options(ToolCapture::exit_only).cap == kToolDiagCapBytes);
}

TEST_CASE("form tools: classify_tool_run reads exit 0, 1 and 5 per dialog kind", "[interaction][form_tools]") {
    using Kind = ToolOutcome::Kind;
    const auto kind = [](ToolDialog d, int code) { return classify_tool_run(d, exited(code), kMaxInputUnits).kind; };
    CHECK(classify_tool_run(ToolDialog::info, exited(0), kMaxInputUnits).button == FormButton::ok);
    CHECK(classify_tool_run(ToolDialog::ok_cancel, exited(0), kMaxInputUnits).button == FormButton::ok);
    CHECK(classify_tool_run(ToolDialog::yes_no, exited(0), kMaxInputUnits).button == FormButton::yes);
    CHECK(kind(ToolDialog::info, 1) == Kind::declined);
    CHECK(kind(ToolDialog::ok_cancel, 1) == Kind::declined);
    const auto no = classify_tool_run(ToolDialog::yes_no, exited(1), kMaxInputUnits);
    CHECK(no.kind == Kind::answered); // zenity cannot tell a close from No
    CHECK(no.button == FormButton::no);
    CHECK(kind(ToolDialog::entry, 1) == Kind::declined);
    CHECK(kind(ToolDialog::list, 1) == Kind::declined);
    for (const auto dialog : {ToolDialog::info, ToolDialog::ok_cancel, ToolDialog::yes_no, ToolDialog::entry,
                              ToolDialog::list})
        CHECK(kind(dialog, 5) == Kind::timed_out);
}

TEST_CASE("form tools: classify_tool_run reads a run that did not end with a code, or with an unknown one, as "
          "unavailable",
          "[interaction][form_tools]") {
    using Kind = ToolOutcome::Kind;
    for (const auto dialog : {ToolDialog::info, ToolDialog::yes_no, ToolDialog::entry, ToolDialog::list}) {
        CHECK(classify_tool_run(dialog, ToolRun{}, kMaxInputUnits).kind == Kind::unavailable); // never started
        for (const int code : {-1, 2, 3, 4, 6, 127, 255})
            CHECK(classify_tool_run(dialog, exited(code), kMaxInputUnits).kind == Kind::unavailable);
        ToolRun deadline = exited(0);
        deadline.deadline_hit = true;
        CHECK(classify_tool_run(dialog, deadline, kMaxInputUnits).kind == Kind::timed_out);
    }
    CHECK(classify_tool_run(ToolDialog::info, ToolRun{}, kMaxInputUnits).cause == kCauseZenityFailed);
}

TEST_CASE("form tools: a button dialog that exits 1 with display-failure text is unavailable, not a decline",
          "[interaction][form_tools]") {
    using Kind = ToolOutcome::Kind;
    for (const auto dialog : {ToolDialog::info, ToolDialog::ok_cancel, ToolDialog::yes_no}) {
        for (const char* text : {"Unable to init server: Could not connect: Connection refused",
                                 "(zenity:12): Gtk-WARNING **: 10:00:00.000: cannot open display: :0",
                                 "Failed to open display", "No protocol specified\n"}) {
            const auto outcome = classify_tool_run(dialog, exited(1, text), kMaxInputUnits);
            CHECK(outcome.kind == Kind::unavailable);
            CHECK(outcome.cause == kCauseNoDisplay);
        }
        // Other diagnostic text, or none, is the user's answer.
        const auto other = classify_tool_run(dialog, exited(1, "(zenity:12): Gtk-WARNING **: theme parsing error"),
                                             kMaxInputUnits);
        CHECK(other.kind != Kind::unavailable);
    }
}

TEST_CASE("form tools: a button dialog that exits 0 is its button whatever the output holds",
          "[interaction][form_tools]") {
    for (const auto dialog : {ToolDialog::info, ToolDialog::ok_cancel, ToolDialog::yes_no}) {
        for (const char* text : {"", "(zenity:1): Gtk-WARNING **: cannot open display: :0\n",
                                 "Gtk-Message: x\nGtk-WARNING: y\n"}) {
            CHECK(classify_tool_run(dialog, exited(0, text), kMaxInputUnits).kind == ToolOutcome::Kind::answered);
        }
        CHECK(classify_tool_run(dialog, exited(0, "x", true), kMaxInputUnits).kind == ToolOutcome::Kind::answered);
    }
}

TEST_CASE("form tools: a truncated output on a non-zero exit of a button dialog is unavailable, never a decline",
          "[interaction][form_tools]") {
    for (const auto dialog : {ToolDialog::info, ToolDialog::ok_cancel, ToolDialog::yes_no})
        CHECK(classify_tool_run(dialog, exited(1, "no marker here", true), kMaxInputUnits).kind ==
              ToolOutcome::Kind::unavailable);
}

TEST_CASE("form tools: a text answer is the whole of stdout less its trailing newline", "[interaction][form_tools]") {
    const auto answer = [](std::string out) {
        return classify_tool_run(ToolDialog::entry, exited(0, std::move(out)), kMaxInputUnits);
    };
    CHECK(answer("hello\n").text == "hello");
    CHECK(answer("hello").text == "hello");
    CHECK(answer("").text.empty());   // an empty answer stays empty
    CHECK(answer("\n").text.empty());
    // A line shaped like a toolkit warning is answer text: stderr was never merged into this output.
    CHECK(answer("Gtk-WARNING **: cannot open display\n").text == "Gtk-WARNING **: cannot open display");
    CHECK(answer("a\nb\n").text == "a b"); // control bytes become spaces, so no answer is two rows
    CHECK(classify_tool_run(ToolDialog::list, exited(0, "two\n"), kMaxInputUnits).text == "two");
}

TEST_CASE("form tools: a typed answer over the limit is cut on a character boundary", "[interaction][form_tools]") {
    const std::string long_text(kMaxAnswerUnits + 40, 'a');
    CHECK(classify_tool_run(ToolDialog::entry, exited(0, long_text + "\n"), kMaxAnswerUnits).text.size() ==
          kMaxAnswerUnits);
    // Two-byte characters: 300 of them are 600 bytes and 300 units, so 250 units cut at 250 characters.
    std::string accents;
    for (int i = 0; i < 300; ++i)
        accents += "\xC3\xA9";
    CHECK(classify_tool_run(ToolDialog::entry, exited(0, accents), 250).text.size() == 500);
}

TEST_CASE("form tools: a text answer whose capture was truncated at the cap cuts to the same answer as the whole "
          "text",
          "[interaction][form_tools]") {
    // One-, two-, three- and four-byte characters sit at the cut the cap makes.
    for (const std::string character : {std::string{"a"}, std::string{"\xC3\xA9"}, std::string{"\xE2\x82\xAC"},
                                        std::string{"\xF0\x9F\x98\x80"}}) {
        std::string whole;
        while (whole.size() < kToolAnswerCapBytes + 16)
            whole += character;
        const std::string captured = whole.substr(0, kToolAnswerCapBytes); // the capture stops mid-character
        const auto from_whole = classify_tool_run(ToolDialog::entry, exited(0, whole + "\n"), kMaxInputUnits);
        const auto from_capture = classify_tool_run(ToolDialog::entry, exited(0, captured, true), kMaxInputUnits);
        CHECK(from_capture.kind == ToolOutcome::Kind::answered);
        CHECK(from_capture.text == from_whole.text);
        CHECK(utf16_units(from_capture.text) <= kMaxInputUnits);
    }
}

TEST_CASE("form tools: a truncated choice answer is unavailable", "[interaction][form_tools]") {
    CHECK(classify_tool_run(ToolDialog::list, exited(0, "a choice", true), kMaxInputUnits).kind ==
          ToolOutcome::Kind::unavailable);
    CHECK(classify_tool_run(ToolDialog::list, exited(0, "a choice"), kMaxInputUnits).kind ==
          ToolOutcome::Kind::answered);
}

TEST_CASE("form tools: run_tool_form with no tool path or no display ends unavailable with its cause and runs "
          "nothing",
          "[interaction][form_tools]") {
    Script script;
    auto answers = run(message(FormButtons::ok), script, kNow + 60s, "");
    CHECK(answers.end == FormEnd::unavailable);
    CHECK(answers.unavailable_cause == kCauseZenityNotInstalled);
    answers = run(message(FormButtons::ok), script, kNow + 60s, "/usr/bin/zenity", env_of({}), sockets_of({}));
    CHECK(answers.end == FormEnd::unavailable);
    CHECK(answers.unavailable_cause == kCauseNoDisplay);
    // With neither, the tool is named first.
    answers = run(message(FormButtons::ok), script, kNow + 60s, "", env_of({}), sockets_of({}));
    CHECK(answers.unavailable_cause == kCauseZenityNotInstalled);
    CHECK(script.argvs.empty());
}

TEST_CASE("form tools: run_tool_form runs a message and an input once", "[interaction][form_tools]") {
    Script script;
    script.runs = {exited(0)};
    auto answers = run(message(FormButtons::ok_cancel), script);
    CHECK(answers.end == FormEnd::submitted);
    CHECK(answers.button == FormButton::ok);
    CHECK(script.argvs.size() == 1);

    script.runs = {exited(1)};
    script.next = 0;
    CHECK(run(message(FormButtons::ok_cancel), script).end == FormEnd::dismissed);

    script.runs = {exited(1)};
    script.next = 0;
    answers = run(message(FormButtons::yes_no), script); // a closed yes/no question answers no
    CHECK(answers.end == FormEnd::submitted);
    CHECK(answers.button == FormButton::no);

    FormSpec input;
    input.kind = FormKind::input;
    input.title = "T";
    input.body = "P";
    script.runs = {exited(0, "typed\n")};
    script.next = 0;
    answers = run(input, script);
    CHECK(answers.end == FormEnd::submitted);
    CHECK(answers.answers == std::vector<std::string>{"typed"});
}

TEST_CASE("form tools: a survey stops at the first decline, at the first timeout, and gives every answer in "
          "order when all are answered",
          "[interaction][form_tools]") {
    const auto asked = survey({{"Text?", QuestionType::text, {}},
                               {"Yes?", QuestionType::yesno, {}},
                               {"Pick", QuestionType::choice, {"x", "y"}}});
    Script all;
    all.runs = {exited(0, "free text\n"), exited(1), exited(0, "y\n")};
    auto answers = run(asked, all);
    CHECK(answers.end == FormEnd::submitted);
    CHECK(answers.answers == std::vector<std::string>{"free text", "no", "y"});
    CHECK(all.argvs.size() == 3);

    Script declined;
    declined.runs = {exited(0, "free text\n"), exited(0), exited(1)};
    answers = run(asked, declined);
    CHECK(answers.end == FormEnd::dismissed);
    CHECK(declined.argvs.size() == 3);

    Script early;
    early.runs = {exited(1)};
    CHECK(run(asked, early).end == FormEnd::dismissed);
    CHECK(early.argvs.size() == 1); // the later questions are never asked

    Script timed;
    timed.runs = {exited(0, "a\n"), exited(5)};
    answers = run(asked, timed);
    CHECK(answers.end == FormEnd::timed_out);
    CHECK(timed.argvs.size() == 2);

    Script failed;
    failed.runs = {exited(0, "a\n"), exited(127)};
    answers = run(asked, failed);
    CHECK(answers.end == FormEnd::unavailable);
    CHECK(answers.unavailable_cause == kCauseZenityFailed);
}

TEST_CASE("form tools: each run is asked for with the capture of its dialog", "[interaction][form_tools]") {
    const auto asked = survey({{"Yes?", QuestionType::yesno, {}},
                               {"Pick", QuestionType::choice, {"x"}},
                               {"Text?", QuestionType::text, {}}});
    Script script;
    script.runs = {exited(0), exited(0, "x\n"), exited(0, "t\n")};
    (void)run(asked, script);
    CHECK(script.captures == std::vector<ToolCapture>{ToolCapture::exit_only, ToolCapture::answer_text,
                                                      ToolCapture::answer_text});
}

TEST_CASE("form tools: each question gets the time left, and none is asked with no time left",
          "[interaction][form_tools]") {
    const auto asked = survey({{"One", QuestionType::text, {}}, {"Two", QuestionType::text, {}}});
    Clock::time_point now = kNow;
    const ToolClock moving = [&now] { return now; };
    Script script;
    script.runs = {exited(0, "a\n"), exited(0, "b\n")};
    // The first run is asked at kNow with 40 s left; the second at kNow + 25 s with 15 s left.
    ToolRunner runner = [&](const std::vector<std::string>& argv, Clock::time_point deadline, ToolCapture capture) {
        auto result = script.runner()(argv, deadline, capture);
        now += 25s;
        return result;
    };
    const auto answers = run_tool_form(asked, kNow + 40s, kX11, "/usr/bin/zenity", kX11Socket, runner, moving);
    CHECK(answers.end == FormEnd::submitted);
    REQUIRE(script.argvs.size() == 2);
    CHECK(script.argvs[0].back() == "--timeout=40");
    CHECK(script.argvs[1].back() == "--timeout=15");
    CHECK(script.deadlines[0] == kNow + 40s + kToolKillGrace);

    // A deadline already past: nothing is asked and the form timed out.
    Script none;
    const auto late = run(asked, none, kNow - 1s);
    CHECK(late.end == FormEnd::timed_out);
    CHECK(none.argvs.empty());

    // The time left rounds up to whole seconds and is never below one.
    Script rounding;
    rounding.runs = {exited(0)};
    (void)run(message(FormButtons::ok), rounding, kNow + 1500ms);
    CHECK(rounding.argvs[0].back() == "--timeout=2");
    Script tiny;
    tiny.runs = {exited(0)};
    (void)run(message(FormButtons::ok), tiny, kNow + 10ms);
    CHECK(tiny.argvs[0].back() == "--timeout=1");
}

TEST_CASE("form tools: call_outcome reports an unavailable form by its cause", "[interaction][form_tools]") {
    FormAnswers answers;
    answers.end = FormEnd::unavailable;
    answers.unavailable_cause = std::string{kCauseNoDisplay};
    const auto outcome = call_outcome(message(FormButtons::ok), answers);
    CHECK(outcome.provenance == "interaction:no_display");
    CHECK(outcome.status == YUZU_RESULT_STATUS_UNAVAILABLE);
}

TEST_CASE("form tools: run_tool_notify shows on exit 0 and fails on every other ending",
          "[interaction][form_tools]") {
    Script script;
    CHECK(run_tool_notify("T", "M", "info", 5000ms, "", script.runner(), kClock) == NotifyToolEnd::not_installed);
    CHECK(script.argvs.empty()); // no tool: nothing is run

    script.runs = {exited(0)};
    CHECK(run_tool_notify("T", "M", "info", 5000ms, "/usr/bin/notify-send", script.runner(), kClock) ==
          NotifyToolEnd::shown);
    CHECK(script.deadlines[0] == kNow + kNotifyToolBound);

    for (const ToolRun& ending : {exited(1), exited(2), exited(127), ToolRun{}, [] {
                                      ToolRun r = exited(0);
                                      r.deadline_hit = true;
                                      return r;
                                  }()}) {
        Script other;
        other.runs = {ending};
        CHECK(run_tool_notify("T", "M", "info", 5000ms, "/usr/bin/notify-send", other.runner(), kClock) ==
              NotifyToolEnd::failed);
    }
}

TEST_CASE("form tools: notify_provenance names not_installed and failed apart", "[interaction][form_tools]") {
    CHECK(notify_provenance(NotifyToolEnd::not_installed) == "interaction:notify_send_not_installed");
    CHECK(notify_provenance(NotifyToolEnd::failed) == "interaction:notify_send_failed");
}

TEST_CASE("form tools: a runner that throws ends a form unavailable and a notification failed",
          "[interaction][form_tools]") {
    Script script;
    script.throws = true;
    const auto answers = run(message(FormButtons::ok), script);
    CHECK(answers.end == FormEnd::unavailable);
    CHECK(answers.unavailable_cause == kCauseZenityFailed);
    CHECK(run_tool_notify("T", "M", "info", 5000ms, "/usr/bin/notify-send", script.runner(), kClock) ==
          NotifyToolEnd::failed);
    // A clock that throws is the same.
    Script quiet;
    const ToolClock broken = []() -> Clock::time_point { throw std::runtime_error{"clock"}; };
    CHECK(run(message(FormButtons::ok), quiet, kNow + 60s, "/usr/bin/zenity", kX11, kX11Socket, broken).end ==
          FormEnd::unavailable);
}
