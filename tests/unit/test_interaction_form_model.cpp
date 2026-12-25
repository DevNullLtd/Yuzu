/**
 * test_interaction_form_model.cpp -- the pure model of the interaction plugin's native form
 * (agents/plugins/interaction/src/interaction_form_model.hpp). No window, no OS call: every case
 * runs on every OS.
 */

#include <catch2/catch_test_macros.hpp>

#include "interaction_form_model.hpp"
#include "interaction_form_run.hpp"
#include "test_helpers.hpp"

#include <algorithm>
#include <chrono>
#include <future>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

using namespace yuzu::interaction;
using namespace std::chrono_literals;

namespace {

/// A label measures one 16 px line per 60 characters of its width in 7 px glyphs.
int fake_measure(std::string_view text, int width_px) {
    const int per_line = std::max(1, width_px / 7);
    const int lines = std::max(1, (static_cast<int>(text.size()) + per_line - 1) / per_line);
    return lines * 16;
}

FormSpec survey_of(std::size_t questions) {
    FormSpec spec;
    spec.kind = FormKind::survey;
    spec.title = "Survey";
    for (std::size_t i = 0; i < questions; ++i)
        spec.questions.push_back({"Question " + std::to_string(i), i % 3 == 0 ? QuestionType::text
                                                                 : i % 3 == 1 ? QuestionType::yesno
                                                                              : QuestionType::choice,
                                  {"one", "two", "three"}});
    return spec;
}

FormSpec message_of(FormButtons buttons) {
    FormSpec spec;
    spec.kind = FormKind::message;
    spec.title = "Notice";
    spec.body = "Something happened";
    spec.buttons = buttons;
    return spec;
}

FormSpec input_of(std::string default_value) {
    FormSpec spec;
    spec.kind = FormKind::input;
    spec.title = "Name";
    spec.body = "Your name";
    spec.default_value = std::move(default_value);
    return spec;
}

FormAnswers answered(FormEnd end, std::vector<std::string> answers = {},
                     FormButton button = FormButton::none) {
    FormAnswers a;
    a.end = end;
    a.answers = std::move(answers);
    a.button = button;
    return a;
}

bool overlap(const FormRect& a, const FormRect& b) {
    return a.x < b.right() && b.x < a.right() && a.y < b.bottom() && b.y < a.bottom();
}

} // namespace

TEST_CASE("validate_form names the limit it refuses on", "[interaction][form]") {
    SECTION("questions") {
        CHECK_FALSE(validate_form(survey_of(20)).has_value());
        CHECK(validate_form(survey_of(21)) == "status|error|too many questions (limit 20)");
        CHECK(validate_form(survey_of(0)) == "status|error|no valid questions parsed from JSON");
    }
    SECTION("choices") {
        auto spec = survey_of(1);
        spec.questions[0].type = QuestionType::choice;
        spec.questions[0].choices.assign(32, "x");
        CHECK_FALSE(validate_form(spec).has_value());
        spec.questions[0].choices.assign(33, "x");
        CHECK(validate_form(spec) == "status|error|too many choices (limit 32)");
        spec.questions[0].choices.assign(1, std::string(256, 'x'));
        CHECK(validate_form(spec) == "status|error|a choice is too long (limit 255)");
        spec.questions[0].choices.assign(1, std::string(255, 'x'));
        CHECK_FALSE(validate_form(spec).has_value());
    }
    SECTION("empty text") {
        auto spec = survey_of(2);
        spec.questions[1].prompt.clear();
        CHECK(validate_form(spec) == "status|error|a question has no prompt");
        spec = survey_of(1);
        spec.title.clear();
        CHECK(validate_form(spec) == "status|error|missing required parameter: title");
        auto message = message_of(FormButtons::ok);
        message.body.clear();
        CHECK(validate_form(message) == "status|error|missing required parameter: message");
        auto input = input_of("");
        input.body.clear();
        CHECK(validate_form(input) == "status|error|missing required parameter: prompt");
    }
    SECTION("an input's default is bounded in UTF-16 units") {
        CHECK_FALSE(validate_form(input_of(std::string(1024, 'x'))).has_value());
        CHECK(validate_form(input_of(std::string(1025, 'x'))) ==
              "status|error|default value is too long (limit 1024)");
        // 512 four-byte characters are 1,024 units; 513 are not.
        CHECK_FALSE(validate_form(input_of([] {
                        std::string s;
                        for (int i = 0; i < 512; ++i)
                            s += "\xF0\x9F\x98\x80";
                        return s;
                    }())).has_value());
        CHECK(validate_form(input_of([] {
                  std::string s;
                  for (int i = 0; i < 513; ++i)
                      s += "\xF0\x9F\x98\x80";
                  return s;
              }())).has_value());
    }
    SECTION("a title, a message and the prompts are bounded in UTF-16 units") {
        auto message = message_of(FormButtons::ok);
        message.title.assign(256, 'x');
        message.body.assign(4096, 'x');
        CHECK_FALSE(validate_form(message).has_value());
        message.title.assign(257, 'x');
        CHECK(validate_form(message) == "status|error|title is too long (limit 256)");
        message.title.assign(256, 'x');
        message.body.assign(4097, 'x');
        CHECK(validate_form(message) == "status|error|message is too long (limit 4096)");

        auto input = input_of("");
        input.body.assign(4096, 'x');
        CHECK_FALSE(validate_form(input).has_value());
        input.body.assign(4097, 'x');
        CHECK(validate_form(input) == "status|error|prompt is too long (limit 4096)");

        auto survey = survey_of(2);
        survey.questions[1].prompt.assign(4096, 'x');
        CHECK_FALSE(validate_form(survey).has_value());
        survey.questions[1].prompt.assign(4097, 'x');
        CHECK(validate_form(survey) == "status|error|a question prompt is too long (limit 4096)");

        // A four-byte character is two units: 128 of them fill a 256-unit title, 129 do not.
        auto wide = message_of(FormButtons::ok);
        wide.title.clear();
        for (int i = 0; i < 128; ++i)
            wide.title += "\xF0\x9F\x98\x80";
        CHECK_FALSE(validate_form(wide).has_value());
        wide.title += "\xF0\x9F\x98\x80";
        CHECK(validate_form(wide) == "status|error|title is too long (limit 256)");
    }
    SECTION("a choice question with no choices is drawn as text") {
        FormQuestion q{"Pick", QuestionType::choice, {}};
        CHECK(drawn_type(q) == QuestionType::text);
        q.choices = {"a"};
        CHECK(drawn_type(q) == QuestionType::choice);
        auto spec = survey_of(1);
        spec.questions[0] = {"Pick", QuestionType::choice, {}};
        const auto layout = layout_form(spec, 96, fake_measure, 0);
        const auto control = std::find_if(layout.items.begin(), layout.items.end(), [](const FormItem& i) {
            return i.id == control_id(0);
        });
        REQUIRE(control != layout.items.end());
        CHECK(control->kind == ItemKind::edit);
    }
}

TEST_CASE("a full survey fits the budget of one collector run", "[interaction][form]") {
    // The static_asserts in the header are the proof; this pins the numbers they use.
    CHECK(kMaxAnswerBytes == 1500);
    CHECK(kMaxSurveyQuestions * (kMaxAnswerBytes + kAnswerRowOverhead) + 64 <=
          static_cast<std::size_t>(YUZU_STREAM_MAX_BYTES));
}

TEST_CASE("layout: one column, each label above its control, no overlap, at two DPIs",
          "[interaction][form]") {
    const auto spec = survey_of(6);
    const auto at96 = layout_form(spec, 96, fake_measure, 0);
    const auto at144 = layout_form(spec, 144, fake_measure, 0);

    for (const auto* layout : {&at96, &at144}) {
        for (std::size_t i = 0; i < layout->items.size(); ++i)
            for (std::size_t j = i + 1; j < layout->items.size(); ++j)
                CHECK_FALSE(overlap(layout->items[i].rect, layout->items[j].rect));
        for (int q = 0; q < 6; ++q) {
            const auto label = std::find_if(layout->items.begin(), layout->items.end(),
                                            [q](const FormItem& i) { return i.id == label_id(q); });
            const auto control = std::find_if(layout->items.begin(), layout->items.end(),
                                              [q](const FormItem& i) { return i.id == control_id(q); });
            REQUIRE(label != layout->items.end());
            REQUIRE(control != layout->items.end());
            CHECK(label->kind == ItemKind::label);
            CHECK(label->rect.bottom() <= control->rect.y);
            CHECK(label->rect.x == control->rect.x);
            CHECK(label->question == q);
            CHECK(control->question == q);
        }
        CHECK_FALSE(layout->scrollable);
        CHECK(layout->viewport_height == layout->content_height);
    }
    // Controls: a text question is an edit, a yes/no question a check box, a choice a combo box.
    const auto kind_of = [&](int q) {
        return std::find_if(at96.items.begin(), at96.items.end(),
                            [q](const FormItem& i) { return i.id == control_id(q); })->kind;
    };
    CHECK(kind_of(0) == ItemKind::edit);
    CHECK(kind_of(1) == ItemKind::check);
    CHECK(kind_of(2) == ItemKind::combo);

    // The column is 420 units wide, and everything scales by 1.5 at 144 DPI.
    const auto first96 = std::find_if(at96.items.begin(), at96.items.end(),
                                      [](const FormItem& i) { return i.id == control_id(0); });
    const auto first144 = std::find_if(at144.items.begin(), at144.items.end(),
                                       [](const FormItem& i) { return i.id == control_id(0); });
    CHECK(first96->rect.w == 420);
    CHECK(first144->rect.w == 630);
    CHECK(at144.client_w == 666); // 630 + two margins of 18
    CHECK(at96.client_w == 444);
    CHECK(scale_dip(1, 96) == 1);
    CHECK(scale_dip(1, 144) == 2); // 1.5 rounds half up
    CHECK(scale_dip(5, 120) == 6);
}

TEST_CASE("layout: the buttons sit below the content, outside the scroll area",
          "[interaction][form]") {
    for (const auto buttons : {FormButtons::ok, FormButtons::ok_cancel, FormButtons::yes_no}) {
        const auto spec = message_of(buttons);
        const auto layout = layout_form(spec, 96, fake_measure, 0);
        std::vector<int> ids;
        for (const auto& item : layout.items)
            if (item.kind == ItemKind::button) {
                ids.push_back(item.id);
                CHECK(item.rect.y >= layout.viewport_height);
                CHECK(item.rect.bottom() <= layout.client_h);
                CHECK(item.rect.right() <= layout.client_w);
                CHECK(item.question == -1);
            }
        CHECK(ids == button_ids(spec));
        CHECK(ids.size() == (buttons == FormButtons::ok ? 1u : 2u));
        CHECK(default_button_id(spec) == (buttons == FormButtons::yes_no ? kIdYes : kIdOk));
        CHECK(form_is_closable(spec) == (buttons != FormButtons::yes_no));
    }
    // An input and a survey are OK and Cancel, with OK the default.
    CHECK(button_ids(input_of("")) == std::vector<int>{kIdOk, kIdCancel});
    CHECK(button_ids(survey_of(1)) == std::vector<int>{kIdOk, kIdCancel});
    CHECK(default_button_id(survey_of(1)) == kIdOk);
    CHECK(form_is_closable(survey_of(1)));
}

TEST_CASE("layout: a message is a label, an input a label and an edit", "[interaction][form]") {
    const auto message = layout_form(message_of(FormButtons::ok), 96, fake_measure, 0);
    CHECK(std::count_if(message.items.begin(), message.items.end(),
                        [](const FormItem& i) { return i.question == 0; }) == 1);

    const auto input = layout_form(input_of("Jo"), 96, fake_measure, 0);
    REQUIRE(std::count_if(input.items.begin(), input.items.end(),
                          [](const FormItem& i) { return i.kind == ItemKind::edit; }) == 1);
    CHECK(input_of("Jo").default_value == "Jo"); // the shell pre-fills the edit with it
}

TEST_CASE("layout: a form taller than the work area scrolls, a short one does not",
          "[interaction][form]") {
    const auto spec = survey_of(20);
    const auto roomy = layout_form(spec, 96, fake_measure, 5000);
    CHECK_FALSE(roomy.scrollable);

    const auto cramped = layout_form(spec, 96, fake_measure, 600);
    CHECK(cramped.scrollable);
    CHECK(cramped.viewport_height < cramped.content_height);
    CHECK(cramped.client_h <= 600 - kFrameAllowanceDip);
    CHECK(cramped.client_w == 444 + kScrollBarDip); // room for the scroll bar
    const auto button = std::find_if(cramped.items.begin(), cramped.items.end(),
                                     [](const FormItem& i) { return i.kind == ItemKind::button; });
    REQUIRE(button != cramped.items.end());
    CHECK(button->rect.y >= cramped.viewport_height);

    // A tiny work area never makes a viewport of nothing.
    const auto tiny = layout_form(spec, 96, fake_measure, 50);
    CHECK(tiny.viewport_height >= kMinViewportDip);

    const auto short_form = layout_form(survey_of(1), 96, fake_measure, 600);
    CHECK_FALSE(short_form.scrollable);
}

TEST_CASE("scroll_to_reveal brings an item into view and never past the content",
          "[interaction][form]") {
    // viewport 100 over content 400
    CHECK(scroll_to_reveal(100, 100, 400, 120, 160) == 100); // inside: unchanged
    CHECK(scroll_to_reveal(100, 100, 400, 40, 80) == 40);    // above: its top
    CHECK(scroll_to_reveal(100, 100, 400, 220, 260) == 160); // below: its bottom at the view's bottom
    CHECK(scroll_to_reveal(100, 100, 400, 150, 300) == 150); // taller than the view: its top
    CHECK(scroll_to_reveal(0, 100, 400, 390, 400) == 300);   // never past the end
    CHECK(scroll_to_reveal(300, 100, 400, -5, 10) == 0);     // never before the start
    CHECK(scroll_to_reveal(50, 400, 100, 10, 20) == 0);      // content shorter than the view
}

TEST_CASE("multiline_edit_key: Tab, Shift+Tab, Esc and Enter are the form's", "[interaction][form]") {
    CHECK(multiline_edit_key(kKeyTab, false, false, false) == EditKeyAction::next_tab);
    CHECK(multiline_edit_key(kKeyTab, true, false, false) == EditKeyAction::previous_tab);
    CHECK(multiline_edit_key(kKeyEscape, false, false, false) == EditKeyAction::decline);
    CHECK(multiline_edit_key(kKeyReturn, false, false, false) == EditKeyAction::default_button);
    CHECK(multiline_edit_key(kKeyReturn, true, false, false) == EditKeyAction::default_button);
    // Ctrl+Tab, Ctrl+Enter, anything with Alt, and every other key stay the box's own.
    CHECK(multiline_edit_key(kKeyTab, false, true, false) == EditKeyAction::none);
    CHECK(multiline_edit_key(kKeyReturn, false, true, false) == EditKeyAction::none);
    CHECK(multiline_edit_key(kKeyTab, false, false, true) == EditKeyAction::none);
    CHECK(multiline_edit_key(kKeyEscape, false, false, true) == EditKeyAction::none);
    CHECK(multiline_edit_key(kKeyEscape, false, true, false) == EditKeyAction::decline); // as in a dialog, Esc ignores Ctrl and Shift
    CHECK(multiline_edit_key(kKeyEscape, true, false, false) == EditKeyAction::decline);
    CHECK(multiline_edit_key('A', false, false, false) == EditKeyAction::none);
    CHECK(multiline_edit_key(0xE5, false, false, false) == EditKeyAction::none); // VK_PROCESSKEY: an IME is typing
    // The system's virtual-key codes, written out (the constants are not compared with themselves).
    CHECK(kKeyTab == 0x09);
    CHECK(kKeyReturn == 0x0D);
    CHECK(kKeyEscape == 0x1B);
}

TEST_CASE("tab_step wraps at both ends", "[interaction][form]") {
    CHECK(tab_step(3, 0, false) == 1);
    CHECK(tab_step(3, 2, false) == 0);
    CHECK(tab_step(3, 0, true) == 2);
    CHECK(tab_step(3, 2, true) == 1);
    CHECK(tab_step(1, 0, false) == 0); // a lone stop is its own neighbour
    CHECK(tab_step(1, 0, true) == 0);
    CHECK(tab_step(0, 0, false) == 0);
    CHECK(tab_step(3, 5, false) == 0); // a position past the end still lands on a stop
    CHECK(tab_step(3, 5, true) == 1);
}

TEST_CASE("clean_answer makes a value that cannot start a row", "[interaction][form]") {
    CHECK(clean_answer("plain", 100) == "plain");
    CHECK(clean_answer("a\nb\rc\x01" "d\x7f" "e", 100) == "a b c d e");
    CHECK(clean_answer("  padded \t ", 100) == "padded");
    CHECK(clean_answer("user|x", 100) == "user|x"); // a pipe is kept
    CHECK(clean_answer("", 100).empty());
    CHECK(clean_answer(" \n ", 100).empty());
    CHECK(clean_answer("abcdef", 3) == "abc");
    // Cut on a character boundary: three-byte characters, a byte limit that lands inside one.
    const std::string euro = "\xE2\x82\xAC\xE2\x82\xAC\xE2\x82\xAC"; // three euro signs, nine bytes
    CHECK(clean_answer(euro, 9) == euro);
    CHECK(clean_answer(euro, 8) == "\xE2\x82\xAC\xE2\x82\xAC");
    CHECK(clean_answer(euro, 7) == "\xE2\x82\xAC\xE2\x82\xAC");
    CHECK(clean_answer(euro, 6) == "\xE2\x82\xAC\xE2\x82\xAC");
    CHECK(clean_answer(euro, 2).empty());
    CHECK(clean_answer("ab cd", 3) == "ab"); // trimmed after the cut
}

TEST_CASE("call_outcome: a message", "[interaction][form]") {
    const auto row = [](FormButtons buttons, FormAnswers a) {
        return call_outcome(message_of(buttons), a).rows;
    };
    const std::vector<std::string> ok{"response|ok"}, cancel{"response|cancel"}, yes{"response|yes"},
        no{"response|no"};
    CHECK(row(FormButtons::ok, answered(FormEnd::submitted, {}, FormButton::ok)) == ok);
    CHECK(row(FormButtons::ok_cancel, answered(FormEnd::submitted, {}, FormButton::ok)) == ok);
    CHECK(row(FormButtons::ok_cancel, answered(FormEnd::submitted, {}, FormButton::cancel)) == cancel);
    CHECK(row(FormButtons::yes_no, answered(FormEnd::submitted, {}, FormButton::yes)) == yes);
    CHECK(row(FormButtons::yes_no, answered(FormEnd::submitted, {}, FormButton::no)) == no);
    // The close item: OK on an OK form, Cancel on an OK/Cancel form.
    CHECK(row(FormButtons::ok, answered(FormEnd::dismissed)) == ok);
    CHECK(row(FormButtons::ok_cancel, answered(FormEnd::dismissed)) == cancel);
    CHECK(call_outcome(message_of(FormButtons::ok), answered(FormEnd::submitted, {}, FormButton::ok)).rc == 0);
    CHECK_FALSE(call_outcome(message_of(FormButtons::ok), answered(FormEnd::submitted, {}, FormButton::ok)).typed);

    // A yes/no form has no close item and a submit with no button is no answer: neither is invented.
    for (const auto& impossible :
         {call_outcome(message_of(FormButtons::yes_no), answered(FormEnd::dismissed)),
          call_outcome(message_of(FormButtons::ok), answered(FormEnd::submitted))}) {
        CHECK(impossible.rc == 1);
        CHECK(impossible.rows == std::vector<std::string>{"status|unavailable|dialog could not be shown"});
    }
}

TEST_CASE("call_outcome: an input and a survey", "[interaction][form]") {
    const auto input = input_of("");
    const auto typed = call_outcome(input, answered(FormEnd::submitted, {"Jo Smith"}));
    CHECK(typed.rows == std::vector<std::string>{"response|Jo Smith"});
    CHECK(typed.rc == 0);
    // CHANGE: OK with no text is an empty response, not a cancel.
    CHECK(call_outcome(input, answered(FormEnd::submitted, {""})).rows ==
          std::vector<std::string>{"response|"});
    CHECK(call_outcome(input, answered(FormEnd::submitted)).rows == std::vector<std::string>{"response|"});
    CHECK(call_outcome(input, answered(FormEnd::dismissed)).rows ==
          std::vector<std::string>{"cancelled|true"});
    // Never more than a row of its own, whatever the shell passed.
    CHECK(call_outcome(input, answered(FormEnd::submitted, {"a\nstatus|ok"})).rows ==
          std::vector<std::string>{"response|a status|ok"});

    const auto survey = survey_of(3);
    const auto done = call_outcome(survey, answered(FormEnd::submitted, {"free text", "yes", "two"}));
    CHECK(done.rc == 0);
    CHECK_FALSE(done.typed);
    CHECK(done.rows == std::vector<std::string>{"cancelled|false", "answer_0|free text", "answer_1|yes",
                                                "answer_2|two", "question_count|3"});
    CHECK(call_outcome(survey, answered(FormEnd::dismissed)).rows ==
          std::vector<std::string>{"cancelled|true"});
    // A missing answer is an empty one, never a shifted one.
    CHECK(call_outcome(survey, answered(FormEnd::submitted, {"only"})).rows[2] == "answer_1|");
}

TEST_CASE("call_outcome: an ending that is not an answer is a typed status", "[interaction][form]") {
    const auto spec = survey_of(1);
    struct Case {
        FormEnd end;
        const char* row;
        YuzuResultStatus status;
        const char* provenance;
    };
    const Case cases[] = {
        {FormEnd::timed_out, "status|unavailable|dialog timed out", YUZU_RESULT_STATUS_CONSTRAINED,
         "interaction:dialog_deadline"},
        {FormEnd::session_ending, "status|unavailable|session ended", YUZU_RESULT_STATUS_CONSTRAINED,
         "interaction:session_ended"},
        {FormEnd::cancelled, "status|unavailable|dialog cancelled", YUZU_RESULT_STATUS_CONSTRAINED,
         "interaction:dialog_cancelled"},
        {FormEnd::unavailable, "status|unavailable|dialog could not be shown",
         YUZU_RESULT_STATUS_UNAVAILABLE, "interaction:window_create_failed"},
    };
    for (const auto& c : cases) {
        const auto out = call_outcome(spec, answered(c.end));
        CHECK(out.rows == std::vector<std::string>{c.row});
        CHECK(out.rc == 1);
        CHECK(out.typed);
        CHECK(out.status == c.status);
        CHECK(out.completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
        CHECK(out.provenance == c.provenance);
    }
}

TEST_CASE("call_outcome: an unavailable ending with a cause reports that cause as provenance",
          "[interaction][form]") {
    FormAnswers answers;
    answers.end = FormEnd::unavailable;
    answers.unavailable_cause = "interaction:zenity_not_installed";
    for (const auto& spec : {survey_of(1), message_of(FormButtons::ok)}) {
        const auto out = call_outcome(spec, answers);
        CHECK(out.rows == std::vector<std::string>{"status|unavailable|dialog could not be shown"});
        CHECK(out.rc == 1);
        CHECK(out.status == YUZU_RESULT_STATUS_UNAVAILABLE);
        CHECK(out.provenance == "interaction:zenity_not_installed");
    }
}

TEST_CASE("call_outcome: an unavailable ending with no cause keeps interaction:window_create_failed",
          "[interaction][form]") {
    FormAnswers answers;
    answers.end = FormEnd::unavailable;
    CHECK(call_outcome(survey_of(1), answers).provenance == "interaction:window_create_failed");
    // A cause on any other ending changes nothing.
    answers.end = FormEnd::timed_out;
    answers.unavailable_cause = "interaction:no_display";
    CHECK(call_outcome(survey_of(1), answers).provenance == "interaction:dialog_deadline");
}

TEST_CASE("collect_code: only a decision is final", "[interaction][form]") {
    CHECK(collect_code(FormEnd::submitted) == YUZU_COLLECT_DONE);
    CHECK(collect_code(FormEnd::dismissed) == YUZU_COLLECT_DECLINED);
    for (const auto end : {FormEnd::timed_out, FormEnd::cancelled, FormEnd::session_ending,
                           FormEnd::unavailable})
        CHECK(collect_code(end) == YUZU_COLLECT_RETRY);
}

TEST_CASE("every emitted row starts with a printable ASCII key and fits a row", "[interaction][form]") {
    const auto spec = survey_of(20);
    // Answers as long as the shell could ever pass, and then longer, with control bytes in them.
    const std::string huge(5000, 'x');
    const auto out = call_outcome(spec, answered(FormEnd::submitted, std::vector<std::string>(20, huge)));
    std::size_t total = 0;
    for (const auto& row : out.rows) {
        REQUIRE_FALSE(row.empty());
        CHECK(static_cast<unsigned char>(row.front()) >= 0x21);
        CHECK(static_cast<unsigned char>(row.front()) < 0x7f);
        CHECK(row.size() <= static_cast<std::size_t>(YUZU_STREAM_MAX_ROW_BYTES));
        CHECK(row.find('\n') == std::string::npos);
        total += row.size();
    }
    CHECK(out.rows.size() <= static_cast<std::size_t>(YUZU_STREAM_MAX_ROWS));
    CHECK(total <= static_cast<std::size_t>(YUZU_STREAM_MAX_BYTES));

    const auto text = call_outcome(input_of(""), answered(FormEnd::submitted, {std::string(9000, 'y')}));
    CHECK(text.rows[0].size() <= static_cast<std::size_t>(YUZU_STREAM_MAX_ROW_BYTES));
}

TEST_CASE("form_wait: the fixed time, or what the call has left less the margin",
          "[interaction][form]") {
    CHECK(form_wait(120s, -1) == 120s); // no host deadline
    CHECK(form_wait(120s, 600000) == 120s);
    CHECK(form_wait(120s, 125000) == 120s);
    CHECK(form_wait(120s, 8000) == 3000ms);
    CHECK(form_wait(120s, 5000) == 0ms);
    CHECK(form_wait(120s, 100) == 0ms); // never negative
    CHECK(form_wait(120s, 0) == 0ms);

    CHECK(form_may_show(form_wait(120s, 8000)));
    CHECK(form_may_show(form_wait(120s, 7000)));
    CHECK_FALSE(form_may_show(form_wait(120s, 6999)));
    CHECK_FALSE(form_may_show(form_wait(120s, 1000)));
    CHECK(form_may_show(form_wait(120s, -1)));
    CHECK(kFormReturnMargin + kFormMinShow == 7000ms);

    // A form that is not shown ends as a timeout, with its status row.
    const auto out = call_outcome(survey_of(1), answered(FormEnd::timed_out));
    CHECK(out.rows == std::vector<std::string>{"status|unavailable|dialog timed out"});
}

// ── FormRun: the settle-once state of a form drawn on another thread ─────────

namespace {
/// A bound no passing test reaches: a wait that runs to it has failed.
std::chrono::steady_clock::time_point test_bound() { return std::chrono::steady_clock::now() + 30s; }
/// A deadline a wait that nothing releases runs to: the deadline is the answer under test.
std::chrono::steady_clock::time_point soon() { return std::chrono::steady_clock::now() + 20ms; }
} // namespace

TEST_CASE("FormRun: the first settle wins and a later one changes nothing", "[interaction][form_run]") {
    FormRun run;
    const auto first = run.settle(answered(FormEnd::submitted, {"a"}, FormButton::ok));
    CHECK(first.end == FormEnd::submitted);
    // A later button, cancel or timeout settle answers what the run ended with, not what it was given.
    for (const auto end : {FormEnd::dismissed, FormEnd::cancelled, FormEnd::timed_out}) {
        const auto later = run.settle(answered(end));
        CHECK(later.end == FormEnd::submitted);
        CHECK(later.answers == std::vector<std::string>{"a"});
    }
    const auto seen = run.wait_settled(soon());
    REQUIRE(seen.has_value());
    CHECK(seen->end == FormEnd::submitted);
    CHECK(seen->button == FormButton::ok);
}

TEST_CASE("FormRun: may_create is false once settled, so a late create block makes no panel",
          "[interaction][form_run]") {
    FormRun run;
    CHECK(run.may_create());
    (void)run.settle(answered(FormEnd::timed_out));
    CHECK_FALSE(run.may_create());
    (void)run.settle(answered(FormEnd::submitted)); // nothing un-settles it
    CHECK_FALSE(run.may_create());
}

TEST_CASE("limit_verdict: text within the limit fits, over it is refused with its cut, and a check that throws refuses",
          "[interaction][form_model]") {
    SECTION("within the limit accepts") {
        const auto verdict = limit_verdict([] { return std::string{"hello"}; }, 5);
        CHECK(verdict.fits);
        CHECK_FALSE(verdict.cut.has_value());
    }
    SECTION("over the limit refuses and names the cut") {
        const auto verdict = limit_verdict([] { return std::string{"hello"}; }, 3);
        CHECK_FALSE(verdict.fits);
        REQUIRE(verdict.cut.has_value());
        CHECK(*verdict.cut == "hel");
    }
    SECTION("a throwing converter refuses with no replacement") {
        const auto verdict = limit_verdict([]() -> std::string { throw std::runtime_error{"boom"}; }, 5);
        CHECK_FALSE(verdict.fits);
        CHECK_FALSE(verdict.cut.has_value());
    }
}

TEST_CASE("cut_to_utf16_units cuts on a character boundary and never keeps half a supplementary character",
          "[interaction][form_model]") {
    SECTION("text within the limit is returned whole") {
        CHECK(cut_to_utf16_units("hello", 5) == "hello");
        CHECK(cut_to_utf16_units("hello", 99) == "hello");
        CHECK(cut_to_utf16_units("", 0).empty());
    }
    SECTION("ascii is cut at the unit count") {
        CHECK(cut_to_utf16_units("hello", 3) == "hel");
        CHECK(cut_to_utf16_units("hello", 0).empty());
    }
    SECTION("a character of the basic plane is one unit however many bytes it takes") {
        const std::string text = "a\xC3\xA9\xE2\x82\xAC" "b"; // a, e-acute (2 bytes), euro (3 bytes), b
        CHECK(cut_to_utf16_units(text, 3) == "a\xC3\xA9\xE2\x82\xAC");
        CHECK(cut_to_utf16_units(text, 2) == "a\xC3\xA9");
    }
    SECTION("a supplementary character is two units and goes whole when one unit is left") {
        const std::string text = "ab\xF0\x9F\x98\x80" "c"; // a, b, a grinning face (4 bytes, 2 units), c
        CHECK(cut_to_utf16_units(text, 4) == "ab\xF0\x9F\x98\x80");
        CHECK(cut_to_utf16_units(text, 3) == "ab");
        CHECK(cut_to_utf16_units(text, 2) == "ab");
        for (std::size_t limit = 0; limit <= 6; ++limit)
            CHECK(utf16_units(cut_to_utf16_units(text, limit)) <= limit);
    }
}

TEST_CASE("FormRun: wait_settled answers at the deadline, and a settle from another thread releases it",
          "[interaction][form_run]") {
    FormRun run;
    CHECK_FALSE(run.wait_settled(soon()).has_value()); // nothing settles: the deadline is the answer

    std::thread canceller{[&run] { (void)run.settle(answered(FormEnd::cancelled)); }};
    const auto seen = run.wait_settled(test_bound()); // a wait that reaches the bound is a failure
    canceller.join();
    REQUIRE(seen.has_value());
    CHECK(seen->end == FormEnd::cancelled);
}

TEST_CASE("FormRun: wait_closed answers after mark_closed and at its bound without it",
          "[interaction][form_run]") {
    FormRun run;
    CHECK_FALSE(run.wait_closed(soon()));
    run.mark_closed();
    run.mark_closed(); // idempotent
    CHECK(run.wait_closed(soon()));
}

TEST_CASE("FormRun: a block that runs after the worker has returned still owns the state",
          "[interaction][form_run]") {
    auto run = std::make_shared<FormRun>();
    const std::weak_ptr<FormRun> watcher = run;
    std::promise<void> go;
    std::shared_future<void> gate = go.get_future().share();
    std::promise<bool> settled_late;
    auto result = settled_late.get_future();
    // The queued block: it holds the run as the main-queue blocks do.
    std::thread block{[run, gate, &settled_late] {
        gate.wait();
        const auto ended = run->settle(answered(FormEnd::dismissed));
        run->mark_closed();
        settled_late.set_value(ended.end == FormEnd::dismissed);
    }};
    bool gate_open = false;
    const auto open_gate = [&] {
        if (!gate_open) {
            gate_open = true;
            go.set_value();
        }
    };
    // Declared after the thread, so it runs first on every exit: a failing REQUIRE below must neither
    // destroy a joinable thread nor leave the block waiting on the gate.
    yuzu::test::ScopeExit release_block{[&] {
        open_gate();
        if (block.joinable())
            block.join();
    }};
    run.reset(); // the worker returns: its reference goes
    CHECK_FALSE(watcher.expired()); // the block's reference keeps the state alive
    open_gate();
    REQUIRE(result.wait_until(test_bound()) == std::future_status::ready);
    CHECK(result.get());
    block.join();
    CHECK(watcher.expired()); // and releases it when the block is done
}
