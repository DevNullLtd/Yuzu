#pragma once

/**
 * interaction_form_model.hpp -- the pure model of the form the interaction plugin shows on Windows,
 * macOS and Linux for message_box, input and survey: what a form may hold, how it is laid out at a
 * DPI and scrolled, how an answer is cleaned, how an ending becomes result rows, a return code and a
 * typed status, and how long a form may stay up.
 *
 * No OS header and no OS call, so all of it is tested on every host (test_interaction_form_model.cpp).
 * The window itself is interaction_form_win.cpp on Windows and interaction_form_mac.mm on macOS; on Linux
 * interaction_form_linux.cpp runs zenity. Each defines show_form() and release_form_resources() and holds
 * nothing the model decides.
 *
 * Limits (every operating system): 20 questions and 32 choices per question, 500 UTF-16 units per text answer, 1,024
 * for input, 255 per choice. A full survey always fits the budget of one collector run (see the
 * static_asserts): an answer is at most 3 bytes per UTF-16 unit once it is UTF-8.
 */

#include <yuzu/plugin.h> // YuzuStreamContext, YUZU_STREAM_MAX_*, YUZU_COLLECT_*, the typed status enums

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::interaction {

// ── Limits ───────────────────────────────────────────────────────────────────

inline constexpr std::size_t kMaxSurveyQuestions = 20;
inline constexpr std::size_t kMaxChoices = 32;
inline constexpr std::size_t kMaxAnswerUnits = 500;  ///< UTF-16 units, one text answer
inline constexpr std::size_t kMaxInputUnits = 1024;  ///< UTF-16 units, the input answer and default
inline constexpr std::size_t kMaxChoiceUnits = 255;  ///< UTF-16 units, one choice
inline constexpr std::size_t kMaxTitleUnits = 256;   ///< UTF-16 units, a form's title
inline constexpr std::size_t kMaxTextUnits = 4096;   ///< UTF-16 units, a message, an input's prompt, a question's prompt
inline constexpr std::size_t kUtf8BytesPerUnit = 3;  ///< most UTF-8 bytes one UTF-16 unit becomes

inline constexpr std::size_t kMaxAnswerBytes = kMaxAnswerUnits * kUtf8BytesPerUnit;
inline constexpr std::size_t kMaxInputBytes = kMaxInputUnits * kUtf8BytesPerUnit;

// The longest row: "answer_19|" and 1,500 bytes. A survey is the cancelled row, one row per question
// and the count row.
inline constexpr std::size_t kAnswerRowOverhead = 16;
static_assert(kMaxSurveyQuestions * (kMaxAnswerBytes + kAnswerRowOverhead) + 64 <=
                  YUZU_STREAM_MAX_BYTES,
              "a full survey must fit one collector run's bytes");
static_assert(kMaxSurveyQuestions + 2 <= YUZU_STREAM_MAX_ROWS,
              "a full survey must fit one collector run's rows");
static_assert(kMaxAnswerBytes + kAnswerRowOverhead <= YUZU_STREAM_MAX_ROW_BYTES,
              "a text answer must fit one row");
static_assert(kMaxInputBytes + kAnswerRowOverhead <= YUZU_STREAM_MAX_ROW_BYTES,
              "an input answer must fit one row");

// ── The form ─────────────────────────────────────────────────────────────────

enum class FormKind { message, input, survey };
enum class FormButtons { ok, ok_cancel, yes_no };
enum class QuestionType { text, yesno, choice };

struct FormQuestion {
    std::string prompt;
    QuestionType type{QuestionType::text};
    std::vector<std::string> choices;
};

struct FormSpec {
    FormKind kind{FormKind::message};
    std::string title;
    std::string body;          ///< the message, or the input's prompt
    std::string default_value; ///< the input's starting text
    FormButtons buttons{FormButtons::ok}; ///< a message's; an input and a survey are OK and Cancel
    std::vector<FormQuestion> questions;  ///< a survey's
};

/// Control ids. The four buttons share the values the system gives IDOK, IDCANCEL, IDYES and IDNO
/// (checked against the SDK in interaction_form_win.cpp), which is what IsDialogMessage keys on.
inline constexpr int kIdOk = 1;
inline constexpr int kIdCancel = 2;
inline constexpr int kIdYes = 6;
inline constexpr int kIdNo = 7;
inline constexpr int kIdFirstQuestion = 100;
[[nodiscard]] constexpr int label_id(int question) { return kIdFirstQuestion + 2 * question; }
[[nodiscard]] constexpr int control_id(int question) { return kIdFirstQuestion + 2 * question + 1; }

[[nodiscard]] inline FormButtons effective_buttons(const FormSpec& spec) {
    return spec.kind == FormKind::message ? spec.buttons : FormButtons::ok_cancel;
}

[[nodiscard]] inline std::vector<int> button_ids(const FormSpec& spec) {
    switch (effective_buttons(spec)) {
    case FormButtons::ok:
        return {kIdOk};
    case FormButtons::ok_cancel:
        return {kIdOk, kIdCancel};
    case FormButtons::yes_no:
        return {kIdYes, kIdNo};
    }
    return {kIdOk};
}

[[nodiscard]] inline int default_button_id(const FormSpec& spec) {
    return effective_buttons(spec) == FormButtons::yes_no ? kIdYes : kIdOk;
}

/// A yes/no form has no way out but its buttons: no close item, and a close request is ignored.
[[nodiscard]] inline bool form_is_closable(const FormSpec& spec) {
    return effective_buttons(spec) != FormButtons::yes_no;
}

/// How a question is drawn: a choice question with nothing to choose from is a text question.
[[nodiscard]] inline QuestionType drawn_type(const FormQuestion& q) {
    return q.type == QuestionType::choice && q.choices.empty() ? QuestionType::text : q.type;
}

/// UTF-16 code units of a UTF-8 text (a four-byte sequence is a surrogate pair).
[[nodiscard]] inline std::size_t utf16_units(std::string_view s) {
    std::size_t units = 0;
    for (const char c : s) {
        const auto b = static_cast<unsigned char>(c);
        if ((b & 0xC0u) != 0x80u) // a continuation byte adds nothing
            units += b >= 0xF0u ? 2 : 1;
    }
    return units;
}

/// `text` cut to at most `max_units` UTF-16 units, on a UTF-8 character boundary: a supplementary
/// character (two units) that does not fit goes whole, never half. Text within the limit comes back whole.
[[nodiscard]] inline std::string_view cut_to_utf16_units(std::string_view text, std::size_t max_units) {
    std::size_t units = 0;
    for (std::size_t i = 0; i < text.size(); ++i) {
        const auto b = static_cast<unsigned char>(text[i]);
        if ((b & 0xC0u) == 0x80u)
            continue; // a continuation byte adds nothing
        units += b >= 0xF0u ? 2 : 1;
        if (units > max_units)
            return text.substr(0, i);
    }
    return text;
}

/// What a limited edit control does with a text it was handed: `fits` lets the edit through; otherwise
/// it is refused, and `cut` (when there is one) is what to put in its place.
struct LimitVerdict {
    bool fits{false}; ///< refused unless the check says it fits
    std::optional<std::string> cut;
};

/// The verdict on the text `to_utf8` produces, against `limit` UTF-16 units. A check that throws refuses
/// the edit with no replacement: the answer to anything this function could not judge is no.
template <typename ToUtf8>
[[nodiscard]] LimitVerdict limit_verdict(ToUtf8&& to_utf8, std::size_t limit) noexcept {
    try {
        const std::string text = to_utf8();
        const std::string_view kept = cut_to_utf16_units(text, limit);
        if (kept.size() == text.size())
            return {true, std::nullopt};
        return {false, std::string{kept}};
    } catch (...) {
        return {};
    }
}

/// Why a form cannot be shown, as the status row to answer with, or nullopt. The text names the
/// limit and echoes nothing the caller supplied.
[[nodiscard]] inline std::optional<std::string> validate_form(const FormSpec& spec) {
    if (spec.title.empty())
        return "status|error|missing required parameter: title";
    if (utf16_units(spec.title) > kMaxTitleUnits)
        return "status|error|title is too long (limit 256)";
    switch (spec.kind) {
    case FormKind::message:
        if (spec.body.empty())
            return "status|error|missing required parameter: message";
        if (utf16_units(spec.body) > kMaxTextUnits)
            return "status|error|message is too long (limit 4096)";
        return std::nullopt;
    case FormKind::input:
        if (spec.body.empty())
            return "status|error|missing required parameter: prompt";
        if (utf16_units(spec.body) > kMaxTextUnits)
            return "status|error|prompt is too long (limit 4096)";
        if (utf16_units(spec.default_value) > kMaxInputUnits)
            return "status|error|default value is too long (limit 1024)";
        return std::nullopt;
    case FormKind::survey:
        break;
    }
    if (spec.questions.empty())
        return "status|error|no valid questions parsed from JSON";
    if (spec.questions.size() > kMaxSurveyQuestions)
        return "status|error|too many questions (limit 20)";
    for (const auto& q : spec.questions) {
        if (q.prompt.empty())
            return "status|error|a question has no prompt";
        if (utf16_units(q.prompt) > kMaxTextUnits)
            return "status|error|a question prompt is too long (limit 4096)";
        if (q.choices.size() > kMaxChoices)
            return "status|error|too many choices (limit 32)";
        for (const auto& choice : q.choices)
            if (utf16_units(choice) > kMaxChoiceUnits)
                return "status|error|a choice is too long (limit 255)";
    }
    return std::nullopt;
}

// ── Layout ───────────────────────────────────────────────────────────────────

/// Device-independent units: 96 per inch. One DIP is dpi/96 pixels.
inline constexpr int kColumnDip = 420;
inline constexpr int kMarginDip = 12;
inline constexpr int kLabelGapDip = 4;
inline constexpr int kQuestionGapDip = 10;
inline constexpr int kEditDip = 23;
inline constexpr int kMultiEditDip = 53; ///< a text answer: three lines
inline constexpr int kCheckDip = 20;
inline constexpr int kComboDip = 23;
inline constexpr int kButtonWidthDip = 75;
inline constexpr int kButtonHeightDip = 23;
inline constexpr int kButtonGapDip = 8;
inline constexpr int kButtonPadDip = 8; ///< above the button row
inline constexpr int kScrollBarDip = 17;
inline constexpr int kFrameAllowanceDip = 48; ///< title bar and borders, kept out of the client height
inline constexpr int kMinViewportDip = 100;
inline constexpr int kScrollLineDip = 15;

/// v DIPs in pixels at `dpi`, rounded half up.
[[nodiscard]] constexpr int scale_dip(int v, int dpi) { return (v * dpi + 48) / 96; }

struct FormRect {
    int x{0};
    int y{0};
    int w{0};
    int h{0};
    [[nodiscard]] constexpr int right() const { return x + w; }
    [[nodiscard]] constexpr int bottom() const { return y + h; }
};

enum class ItemKind { label, edit, check, combo, button };

struct FormItem {
    ItemKind kind{ItemKind::label};
    int id{0};
    /// In the scrolling panel's own coordinates, except a button: in the window's client area.
    FormRect rect;
    /// The question a label or control belongs to (a message and an input are question 0); -1 for
    /// a button.
    int question{-1};
};

struct FormLayout {
    int client_w{0};
    int client_h{0};
    std::vector<FormItem> items;
    int content_height{0};  ///< what the panel holds
    int viewport_height{0}; ///< what of it shows: the whole of it unless the form is scrollable
    bool scrollable{false};
};

/// The form at `dpi`: one column, each label above its control. `measure(text, width_px)` answers
/// the height of a wrapped label; the shell answers it with the real font. A form taller than the
/// work area scrolls, with the buttons fixed below the panel. A work area of 0 or less is no limit.
template <typename Measure>
[[nodiscard]] FormLayout layout_form(const FormSpec& spec, int dpi, Measure&& measure,
                                     int work_area_height_px) {
    const auto px = [dpi](int dip) { return scale_dip(dip, dpi); };
    const int margin = px(kMarginDip);
    const int column = px(kColumnDip);
    FormLayout out;
    int y = margin;

    const auto stack = [&](int question, std::string_view label, std::optional<ItemKind> control,
                           int control_h) {
        const int label_h = (std::max)(1, static_cast<int>(measure(label, column)));
        out.items.push_back({ItemKind::label, label_id(question), {margin, y, column, label_h}, question});
        y += label_h;
        if (control) {
            y += px(kLabelGapDip);
            out.items.push_back({*control, control_id(question), {margin, y, column, control_h}, question});
            y += control_h;
        }
        y += px(kQuestionGapDip);
    };

    switch (spec.kind) {
    case FormKind::message:
        stack(0, spec.body, std::nullopt, 0);
        break;
    case FormKind::input:
        stack(0, spec.body, ItemKind::edit, px(kEditDip));
        break;
    case FormKind::survey:
        for (std::size_t i = 0; i < spec.questions.size(); ++i) {
            const FormQuestion& q = spec.questions[i];
            const int index = static_cast<int>(i);
            switch (drawn_type(q)) {
            case QuestionType::text:
                stack(index, q.prompt, ItemKind::edit, px(kMultiEditDip));
                break;
            case QuestionType::yesno:
                stack(index, q.prompt, ItemKind::check, px(kCheckDip));
                break;
            case QuestionType::choice:
                stack(index, q.prompt, ItemKind::combo, px(kComboDip));
                break;
            }
        }
        break;
    }
    out.content_height = y - px(kQuestionGapDip) + margin;

    const int button_h = px(kButtonHeightDip);
    const int button_area = px(kButtonPadDip) + button_h + margin;
    int max_viewport = out.content_height;
    if (work_area_height_px > 0)
        max_viewport = (std::max)(px(kMinViewportDip),
                                  work_area_height_px - px(kFrameAllowanceDip) - button_area);
    out.scrollable = out.content_height > max_viewport;
    out.viewport_height = out.scrollable ? max_viewport : out.content_height;
    out.client_w = column + 2 * margin + (out.scrollable ? px(kScrollBarDip) : 0);
    out.client_h = out.viewport_height + button_area;

    const std::vector<int> ids = button_ids(spec);
    const int button_w = px(kButtonWidthDip);
    const int gap = px(kButtonGapDip);
    const int count = static_cast<int>(ids.size());
    int x = out.client_w - margin - (count * button_w + (count - 1) * gap);
    for (const int id : ids) {
        out.items.push_back(
            {ItemKind::button, id, {x, out.viewport_height + px(kButtonPadDip), button_w, button_h}, -1});
        x += button_w + gap;
    }
    return out;
}

/// The panel's scroll offset after `[top, bottom]` is brought into view: unchanged when it already
/// shows, the item's top when it is above or taller than the view, its bottom edge at the view's
/// bottom when it is below; never past the end of the content.
[[nodiscard]] constexpr int scroll_to_reveal(int offset, int viewport, int content, int top,
                                             int bottom) {
    const int max_offset = content > viewport ? content - viewport : 0;
    int result = offset;
    if (top < offset || bottom - top > viewport)
        result = top;
    else if (bottom > offset + viewport)
        result = bottom - viewport;
    return result < 0 ? 0 : (result > max_offset ? max_offset : result);
}

// ── Keys in a text answer ────────────────────────────────────────────────────

// The system's virtual-key codes for the three keys a dialog gives a meaning (interaction_form_win.cpp pins them to the system's VK_ constants with a static_assert).
inline constexpr unsigned kKeyTab = 0x09;
inline constexpr unsigned kKeyReturn = 0x0D;
inline constexpr unsigned kKeyEscape = 0x1B;

/// What a key does with the focus in a survey's multi-line text box. The form acts on these keys
/// itself, since IsDialogMessage does not answer Tab, Esc or Enter for that box.
enum class EditKeyAction { none, next_tab, previous_tab, decline, default_button };

/// Tab to the next tab stop, Shift+Tab to the previous, Esc declines, Enter is the default button's
/// (the box has no ES_WANTRETURN). Anything with Alt, and Ctrl+Tab or Ctrl+Enter, is left to the box.
[[nodiscard]] constexpr EditKeyAction multiline_edit_key(unsigned vk, bool shift, bool ctrl,
                                                         bool alt) {
    if (alt)
        return EditKeyAction::none;
    switch (vk) {
    case kKeyTab:
        return ctrl ? EditKeyAction::none
                    : (shift ? EditKeyAction::previous_tab : EditKeyAction::next_tab);
    case kKeyReturn:
        return ctrl ? EditKeyAction::none : EditKeyAction::default_button;
    case kKeyEscape:
        return EditKeyAction::decline;
    default:
        return EditKeyAction::none;
    }
}

/// The tab stop after (or before) `from` among `count` stops, wrapping at both ends.
[[nodiscard]] constexpr std::size_t tab_step(std::size_t count, std::size_t from, bool backwards) {
    if (count == 0)
        return 0;
    return backwards ? (from + count - 1) % count : (from + 1) % count;
}

// ── Answers ──────────────────────────────────────────────────────────────────

/// An answer as a row value: control bytes (a newline among them) become spaces, so it can never
/// start a row of its own; surrounding space is trimmed; and it is cut to `max_bytes` on a UTF-8
/// character boundary. A pipe is kept.
[[nodiscard]] inline std::string clean_answer(std::string_view utf8, std::size_t max_bytes) {
    std::string out;
    out.reserve((std::min)(utf8.size(), max_bytes));
    for (const char c : utf8) {
        const auto b = static_cast<unsigned char>(c);
        out.push_back(b < 0x20 || b == 0x7f ? ' ' : c);
    }
    const auto blank = [](char c) { return c == ' '; };
    const auto first = std::find_if_not(out.begin(), out.end(), blank);
    out.erase(out.begin(), first);
    if (out.size() > max_bytes) {
        std::size_t cut = max_bytes;
        while (cut > 0 && (static_cast<unsigned char>(out[cut]) & 0xC0u) == 0x80u)
            --cut; // not inside a multi-byte character
        out.resize(cut);
    }
    while (!out.empty() && out.back() == ' ')
        out.pop_back();
    return out;
}

// ── How a form ends ──────────────────────────────────────────────────────────

enum class FormEnd {
    submitted,      ///< OK, or a button of a message
    dismissed,      ///< Cancel, Esc or the close item: the user declined
    timed_out,      ///< the form's own deadline
    cancelled,      ///< the daemon withdrew it (the window ended, a cancel, the daemon stopping)
    session_ending, ///< the user is signing out
    unavailable,    ///< the window could not be made
};

enum class FormButton { none, ok, cancel, yes, no };

struct FormAnswers {
    FormEnd end{FormEnd::unavailable};
    FormButton button{FormButton::none}; ///< a message's button
    std::vector<std::string> answers;    ///< an input's one answer, or a survey's, one per question
    /// Why the form could not be shown, as the provenance token to report (`unavailable` only). Empty:
    /// the window could not be made.
    std::string unavailable_cause;
};

struct FormWait {
    std::chrono::milliseconds deadline{0}; ///< how long the form may stay up
    YuzuStreamContext* stream{nullptr};    ///< a collector's run: the daemon's cancel closes the form
};

/// Show the form and wait for it to end. A form that cannot be made ends `unavailable`.
/// Windows (interaction_form_win.cpp): runs entirely on the calling thread, which creates the window
/// and pumps its messages; starts no thread.
/// macOS (interaction_form_mac.mm): the calling thread queues every AppKit call to the main queue,
/// which the helper's main thread serves with [NSApp run], and waits for the form to end; it pumps no
/// events and starts no thread.
/// Linux (interaction_form_linux.cpp): runs zenity as a child process through the bounded runner and waits
/// for it; starts no thread.
[[nodiscard]] FormAnswers show_form(const FormSpec& spec, const FormWait& wait);

/// macOS only (interaction_form_mac.mm): show `title` and `message` in a transient panel that takes no
/// click and no key, for `hold`. True when the panel was shown.
[[nodiscard]] bool show_notify(std::string_view title, std::string_view message,
                               std::chrono::milliseconds hold);

/// Windows: unregister the window class. macOS: take down every panel still open, and wait for that a
/// bounded time (nothing is done in a process that never showed one). Linux: nothing, a form is a child
/// process that ends with its call. Called from the plugin's shutdown on all three.
void release_form_resources() noexcept;

// ── Deadlines ────────────────────────────────────────────────────────────────

/// What a form must leave of its caller's time, so the answer can still be returned.
inline constexpr std::chrono::milliseconds kFormReturnMargin{5000};
/// A form that would stay up less than this is not shown.
inline constexpr std::chrono::milliseconds kFormMinShow{2000};

/// How long a form may stay up: the fixed time for its kind, or the call's time left less
/// kFormReturnMargin when that is shorter. `time_left_ms` is -1 when the host set no deadline.
/// Never negative.
[[nodiscard]] inline std::chrono::milliseconds form_wait(std::chrono::milliseconds fixed,
                                                         std::int64_t time_left_ms) {
    if (time_left_ms < 0)
        return fixed;
    const auto left = std::chrono::milliseconds{time_left_ms} - kFormReturnMargin;
    return (std::max)(std::chrono::milliseconds::zero(), (std::min)(fixed, left));
}

[[nodiscard]] inline bool form_may_show(std::chrono::milliseconds wait) {
    return wait >= kFormMinShow;
}

// ── What an ending says ──────────────────────────────────────────────────────

struct CallOutcome {
    std::vector<std::string> rows;
    int rc{0};
    /// A typed status to report: false for an ordinary answer, which leaves the status undeclared.
    bool typed{false};
    YuzuResultStatus status{YUZU_RESULT_STATUS_UNDECLARED};
    YuzuResultCompleteness completeness{YUZU_RESULT_COMPLETENESS_UNKNOWN};
    std::string provenance;
};

namespace detail {

[[nodiscard]] inline CallOutcome not_answered(std::string row, YuzuResultStatus status,
                                              std::string provenance) {
    CallOutcome out;
    out.rows.push_back(std::move(row));
    out.rc = 1;
    out.typed = true;
    out.status = status;
    out.completeness = YUZU_RESULT_COMPLETENESS_PARTIAL;
    out.provenance = std::move(provenance);
    return out;
}

/// The answer for a form that could not be shown, however that came about. `cause` is the provenance
/// token of why, or empty when the window could not be made.
[[nodiscard]] inline CallOutcome could_not_show(std::string_view cause = {}) {
    return not_answered("status|unavailable|dialog could not be shown", YUZU_RESULT_STATUS_UNAVAILABLE,
                        cause.empty() ? std::string{"interaction:window_create_failed"} : std::string{cause});
}

[[nodiscard]] inline std::string_view button_word(FormButton b) {
    switch (b) {
    case FormButton::ok:
        return "ok";
    case FormButton::cancel:
        return "cancel";
    case FormButton::yes:
        return "yes";
    case FormButton::no:
        return "no";
    case FormButton::none:
        break;
    }
    return {};
}

} // namespace detail

/// The result rows, return code and typed status of a form that ended as `answers` says. An answer
/// is cleaned again here, so no answer can be more than a row of its own whatever the shell did.
[[nodiscard]] inline CallOutcome call_outcome(const FormSpec& spec, const FormAnswers& answers) {
    using detail::not_answered;
    switch (answers.end) {
    case FormEnd::timed_out:
        return not_answered("status|unavailable|dialog timed out", YUZU_RESULT_STATUS_CONSTRAINED,
                            "interaction:dialog_deadline");
    case FormEnd::session_ending:
        return not_answered("status|unavailable|session ended", YUZU_RESULT_STATUS_CONSTRAINED,
                            "interaction:session_ended");
    case FormEnd::cancelled:
        return not_answered("status|unavailable|dialog cancelled", YUZU_RESULT_STATUS_CONSTRAINED,
                            "interaction:dialog_cancelled");
    case FormEnd::unavailable:
        return detail::could_not_show(answers.unavailable_cause);
    case FormEnd::submitted:
    case FormEnd::dismissed:
        break;
    }

    const bool submitted = answers.end == FormEnd::submitted;
    CallOutcome out;
    switch (spec.kind) {
    case FormKind::message: {
        FormButton button = answers.button;
        if (!submitted) { // the close item: OK on an OK form, Cancel on an OK/Cancel form
            switch (spec.buttons) {
            case FormButtons::ok:
                button = FormButton::ok;
                break;
            case FormButtons::ok_cancel:
                button = FormButton::cancel;
                break;
            case FormButtons::yes_no: // has no close item: nothing the user did can end it so
                return detail::could_not_show();
            }
        }
        const std::string_view word = detail::button_word(button);
        if (word.empty())
            return detail::could_not_show();
        out.rows.push_back("response|" + std::string{word});
        return out;
    }
    case FormKind::input:
        if (!submitted) {
            out.rows.push_back("cancelled|true");
            return out;
        }
        // CHANGE: OK with no text is an answer (an empty response), not a cancel.
        out.rows.push_back(
            "response|" +
            clean_answer(answers.answers.empty() ? std::string_view{} : answers.answers.front(),
                         kMaxInputBytes));
        return out;
    case FormKind::survey:
        if (!submitted) {
            out.rows.push_back("cancelled|true");
            return out;
        }
        out.rows.push_back("cancelled|false");
        for (std::size_t i = 0; i < spec.questions.size(); ++i)
            out.rows.push_back("answer_" + std::to_string(i) + "|" +
                               clean_answer(i < answers.answers.size() ? std::string_view{answers.answers[i]}
                                                                       : std::string_view{},
                                            kMaxAnswerBytes));
        out.rows.push_back("question_count|" + std::to_string(spec.questions.size()));
        return out;
    }
    return detail::could_not_show();
}

/// What a collector run returns for a form that ended so.
[[nodiscard]] constexpr int collect_code(FormEnd end) {
    switch (end) {
    case FormEnd::submitted:
        return YUZU_COLLECT_DONE;
    case FormEnd::dismissed:
        return YUZU_COLLECT_DECLINED;
    case FormEnd::timed_out:
    case FormEnd::cancelled:
    case FormEnd::session_ending:
    case FormEnd::unavailable:
        break;
    }
    return YUZU_COLLECT_RETRY;
}

} // namespace yuzu::interaction
