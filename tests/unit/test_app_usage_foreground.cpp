/**
 * test_app_usage_foreground.cpp -- the pure half of the Windows foreground collector
 * (app_usage_foreground.hpp): the timeline of one slice, its per-slice bounds, the closed set of
 * unobserved reasons and the row grammar. No OS call and no clock: every time is a number the test
 * hands in.
 */

#include "app_usage_foreground.hpp"
#include "session_standing_state.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

using namespace yuzu::app_usage::foreground;
namespace standing = yuzu::agent::standing;

namespace {

std::uint64_t sum(const std::vector<Total>& totals) {
    std::uint64_t all = 0;
    for (const auto& t : totals)
        all += t.ms;
    return all;
}

std::uint64_t ms_of(const std::vector<Total>& totals, const Subject& subject) {
    for (const auto& t : totals)
        if (t.subject == subject)
            return t.ms;
    return 0;
}

Subject app(int i) { return application("app" + std::to_string(i) + ".exe"); }

constexpr std::uint64_t kStart = 5'000'000; // an arbitrary monotonic reading

} // namespace

TEST_CASE("foreground: the slice constants are the daemon's", "[app_usage][foreground]") {
    static_assert(kSliceRowsMax == standing::kMaxSliceRows);
    static_assert(kSliceMaxMs == static_cast<std::uint64_t>(standing::kSliceSeconds) * 1000);
    static_assert(kSliceMaxMs <= standing::kSliceCeilingMs);
    CHECK(kUnobservedCount == 6);
    CHECK(kSliceSubjects == 56);
}

TEST_CASE("foreground: every unobserved reason has its own name", "[app_usage][foreground]") {
    std::set<std::string_view> seen;
    for (std::size_t i = 0; i < kUnobservedCount; ++i) {
        const auto name = name_of(static_cast<Unobserved>(i));
        CHECK_FALSE(name.empty());
        seen.insert(name);
    }
    CHECK(seen.size() == kUnobservedCount);
    CHECK(name_of(Unobserved::no_foreground_window) == "no_foreground_window");
    CHECK(name_of(Unobserved::secure_desktop) == "secure_desktop");
    CHECK(name_of(Unobserved::access_denied) == "access_denied");
    CHECK(name_of(Unobserved::process_gone) == "process_gone");
    CHECK(name_of(Unobserved::immersive_host_unresolved) == "immersive_host_unresolved");
    CHECK(name_of(Unobserved::subject_cap) == "subject_cap");
}

TEST_CASE("foreground: an application and a reason of the same name are different subjects",
          "[app_usage][foreground]") {
    CHECK(application("secure_desktop") != unobserved(Unobserved::secure_desktop));
    CHECK(application("a.exe") == application("a.exe"));
    CHECK(unobserved(Unobserved::process_gone).name == "process_gone");
}

TEST_CASE("foreground: a timeline credits the time between changes", "[app_usage][foreground]") {
    Timeline timeline;

    SECTION("one subject holds the whole slice") {
        timeline.change(kStart, application("a.exe"));
        const auto totals = timeline.finish(kStart + 300'000);
        REQUIRE(totals.size() == 1);
        CHECK(totals[0].subject == application("a.exe"));
        CHECK(totals[0].ms == 300'000);
    }
    SECTION("alternation adds up per subject, in the order each first held the foreground") {
        timeline.change(kStart, application("a.exe"));
        timeline.change(kStart + 1'000, application("b.exe"));
        timeline.change(kStart + 4'000, application("a.exe"));
        timeline.change(kStart + 4'500, unobserved(Unobserved::secure_desktop));
        timeline.change(kStart + 5'000, application("b.exe"));
        const auto totals = timeline.finish(kStart + 10'000);
        REQUIRE(totals.size() == 3);
        CHECK(totals[0].subject == application("a.exe"));
        CHECK(totals[0].ms == 1'000 + 500);
        CHECK(totals[1].subject == application("b.exe"));
        CHECK(totals[1].ms == 3'000 + 5'000);
        CHECK(totals[2].subject == unobserved(Unobserved::secure_desktop));
        CHECK(totals[2].ms == 500);
        CHECK(sum(totals) == 10'000);
    }
    SECTION("a change at the same instant credits nothing and gives no row") {
        timeline.change(kStart, application("a.exe"));
        timeline.change(kStart, application("flash.exe"));
        timeline.change(kStart, application("b.exe"));
        const auto totals = timeline.finish(kStart + 2'000);
        REQUIRE(totals.size() == 1);
        CHECK(totals[0].subject == application("b.exe"));
        CHECK(totals[0].ms == 2'000);
    }
    SECTION("a time that goes backwards credits nothing and moves nothing") {
        timeline.change(kStart + 5'000, application("a.exe"));
        timeline.change(kStart + 7'000, application("b.exe"));
        timeline.change(kStart + 1'000, application("c.exe")); // earlier than the last change
        const auto totals = timeline.finish(kStart + 9'000);
        CHECK(ms_of(totals, application("a.exe")) == 2'000);
        CHECK(ms_of(totals, application("b.exe")) == 0); // c held the foreground from the last change
        CHECK(ms_of(totals, application("c.exe")) == 2'000);
        CHECK(sum(totals) == 4'000);
    }
    SECTION("a finish before the last change credits nothing more") {
        timeline.change(kStart, application("a.exe"));
        timeline.change(kStart + 3'000, application("b.exe"));
        const auto totals = timeline.finish(kStart + 1'000);
        REQUIRE(totals.size() == 1);
        CHECK(totals[0].subject == application("a.exe"));
        CHECK(totals[0].ms == 3'000);
    }
    SECTION("a slice never credits more than its length, however late it is finished") {
        timeline.change(kStart, application("a.exe"));
        const auto totals = timeline.finish(kStart + 10 * 300'000);
        CHECK(sum(totals) == kSliceMaxMs);
    }
    SECTION("a change past the slice length credits the slice's end and nothing after it") {
        timeline.change(kStart, application("a.exe"));
        timeline.change(kStart + 400'000, application("b.exe"));
        const auto totals = timeline.finish(kStart + 500'000);
        CHECK(ms_of(totals, application("a.exe")) == kSliceMaxMs);
        CHECK(ms_of(totals, application("b.exe")) == 0);
    }
    SECTION("finishing a slice that never started gives nothing") {
        CHECK(timeline.finish(kStart).empty());
    }
    SECTION("a finished timeline starts again from nothing") {
        timeline.change(kStart, application("a.exe"));
        (void)timeline.finish(kStart + 1'000);
        timeline.change(kStart + 50'000, application("b.exe"));
        const auto totals = timeline.finish(kStart + 52'000);
        REQUIRE(totals.size() == 1);
        CHECK(totals[0].subject == application("b.exe"));
        CHECK(totals[0].ms == 2'000);
    }
}

TEST_CASE("foreground: a slice has room for 56 applications and every reason, and no more",
          "[app_usage][foreground]") {
    Timeline timeline;
    std::uint64_t t = kStart;

    SECTION("the 56th application has a row and the 57th is credited as subject_cap") {
        for (int i = 0; i < 56; ++i) {
            timeline.change(t, app(i));
            t += 100;
        }
        timeline.change(t, app(56)); // the 57th
        t += 700;
        timeline.change(t, app(57)); // the 58th, and a second one past the limit
        t += 300;
        const auto totals = timeline.finish(t);
        CHECK(totals.size() == 57); // 56 applications and subject_cap
        CHECK(ms_of(totals, app(55)) == 100);
        CHECK(ms_of(totals, app(56)) == 0);
        CHECK(ms_of(totals, app(57)) == 0);
        CHECK(ms_of(totals, unobserved(Unobserved::subject_cap)) == 700 + 300);
        CHECK(sum(totals) == t - kStart);
    }
    SECTION("an application the slice already holds keeps being credited past the limit") {
        for (int i = 0; i < 56; ++i) {
            timeline.change(t, app(i));
            t += 100;
        }
        timeline.change(t, app(56)); // capped
        t += 500;
        timeline.change(t, app(3)); // held, so named again
        t += 400;
        const auto totals = timeline.finish(t);
        CHECK(ms_of(totals, app(3)) == 100 + 400);
        CHECK(ms_of(totals, unobserved(Unobserved::subject_cap)) == 500);
    }
    SECTION("an application that was capped stays capped when it comes back") {
        for (int i = 0; i < 56; ++i) {
            timeline.change(t, app(i));
            t += 100;
        }
        timeline.change(t, app(56));
        t += 100;
        timeline.change(t, app(0));
        t += 100;
        timeline.change(t, app(56));
        t += 100;
        const auto totals = timeline.finish(t);
        CHECK(ms_of(totals, app(56)) == 0);
        CHECK(ms_of(totals, unobserved(Unobserved::subject_cap)) == 200);
    }
    SECTION("56 applications and all six reasons are exactly 62 rows, and add up to the slice") {
        for (int i = 0; i < 56; ++i) {
            timeline.change(t, app(i));
            t += 1000;
        }
        for (std::size_t i = 0; i < kUnobservedCount; ++i) {
            timeline.change(t, unobserved(static_cast<Unobserved>(i)));
            t += 1000;
        }
        // a 57th application after every reason is in: it goes to subject_cap, which has its row
        timeline.change(t, app(56));
        t += 1000;
        const auto totals = timeline.finish(t);
        CHECK(totals.size() == kSliceRowsMax);
        CHECK(totals.size() == 62);
        CHECK(sum(totals) == t - kStart);
        CHECK(ms_of(totals, unobserved(Unobserved::subject_cap)) == 1000 + 1000);
    }
    SECTION("reasons never use up the room the applications have") {
        for (std::size_t i = 0; i < kUnobservedCount; ++i) {
            timeline.change(t, unobserved(static_cast<Unobserved>(i)));
            t += 10;
        }
        for (int i = 0; i < 56; ++i) {
            timeline.change(t, app(i));
            t += 10;
        }
        const auto totals = timeline.finish(t);
        CHECK(totals.size() == 62);
        for (int i = 0; i < 56; ++i)
            CHECK(ms_of(totals, app(i)) == 10);
    }
}

// ── classify ─────────────────────────────────────────────────────────────────

namespace {

ForegroundFacts facts_for(std::string image) {
    ForegroundFacts f;
    f.has_window = true;
    f.image_path = std::move(image);
    return f;
}

} // namespace

TEST_CASE("foreground: classify names the application, or says why it cannot",
          "[app_usage][foreground]") {
    SECTION("an executable path reduces to its normalised name") {
        CHECK(classify(facts_for(R"(C:\Program Files\Some App\Tool.EXE)")) == application("tool.exe"));
        CHECK(classify(facts_for("C:/Program Files/My App\\mixed/Slashes.exe")) ==
              application("slashes.exe"));
        CHECK(classify(facts_for("notepad.exe")) == application("notepad.exe"));
    }
    SECTION("no input desktop of ours is the secure desktop, whatever else was seen") {
        auto f = facts_for(R"(C:\Windows\system32\LogonUI.exe)");
        f.input_desktop_ours = false;
        CHECK(classify(f) == unobserved(Unobserved::secure_desktop));
    }
    SECTION("no foreground window") {
        ForegroundFacts f;
        f.has_window = false;
        f.image_path = "stale.exe"; // never read when there is no window
        CHECK(classify(f) == unobserved(Unobserved::no_foreground_window));
    }
    SECTION("a process that could not be opened") {
        auto f = facts_for("a.exe");
        f.open_error = OpenError::access_denied;
        CHECK(classify(f) == unobserved(Unobserved::access_denied));
        f.open_error = OpenError::process_gone;
        CHECK(classify(f) == unobserved(Unobserved::process_gone));
    }
    SECTION("an opened process whose image could not be read is access_denied") {
        CHECK(classify(facts_for("")) == unobserved(Unobserved::access_denied));
    }
    SECTION("an image path that names no file is never an application called (unknown)") {
        CHECK(classify(facts_for(R"(C:\Windows\)")) == unobserved(Unobserved::access_denied));
        CHECK(classify(facts_for("   ")) == unobserved(Unobserved::access_denied));
        auto f = facts_for(R"(C:\Windows\System32\ApplicationFrameHost.exe)");
        f.child_image_path = R"(C:\Program Files\WindowsApps\Calc\)";
        CHECK(classify(f) == unobserved(Unobserved::access_denied));
    }
    SECTION("a Store-app frame host is named by its child, or is unresolved") {
        auto f = facts_for(R"(C:\Windows\System32\ApplicationFrameHost.exe)");
        CHECK(classify(f) == unobserved(Unobserved::immersive_host_unresolved));
        f.child_image_path = R"(C:\Program Files\WindowsApps\Calc\CalculatorApp.exe)";
        CHECK(classify(f) == application("calculatorapp.exe"));
        f.child_image_path = R"(C:\Windows\System32\applicationframehost.exe)";
        CHECK(classify(f) == unobserved(Unobserved::immersive_host_unresolved));
    }
    SECTION("a child path is ignored for any other application") {
        auto f = facts_for("a.exe");
        f.child_image_path = "b.exe";
        CHECK(classify(f) == application("a.exe"));
    }
    SECTION("a name the row cannot carry is credited as subject_cap") {
        const std::string limit(standing::kMaxSubjectBytes, 'a');
        CHECK(fits_row(limit));
        CHECK_FALSE(fits_row(limit + "a"));
        CHECK(classify(facts_for(limit)) == application(limit));
        CHECK(classify(facts_for(limit + "a")) == unobserved(Unobserved::subject_cap));
        // an escaped pipe takes two bytes in the row
        CHECK(fits_row(std::string(standing::kMaxSubjectBytes - 1, 'a') + "|") == false);
        CHECK(fits_row(std::string(standing::kMaxSubjectBytes - 2, 'a') + "|"));
        CHECK(classify(facts_for(std::string("a\x01.exe"))) == unobserved(Unobserved::subject_cap));
        CHECK(classify(facts_for(std::string("a\x7f.exe"))) == unobserved(Unobserved::subject_cap));
    }
}

// ── rows ─────────────────────────────────────────────────────────────────────

namespace {

/// A row as the daemon takes it: one frame, sanitised, then parsed.
std::optional<standing::SliceRow> daemon_reads(const std::string& row) {
    const auto frame = standing::wire::sanitize_row(row);
    if (frame.dropped != 0 || frame.lines.size() != 1)
        return std::nullopt;
    return standing::parse_slice_row(frame.lines.front());
}

} // namespace

TEST_CASE("foreground: a row is one line of three fields, whatever the name holds",
          "[app_usage][foreground]") {
    CHECK(slice_row(application("a.exe"), 1234) == "foreground|a.exe|1234");
    CHECK(slice_row(unobserved(Unobserved::secure_desktop), 7) == "unobserved|secure_desktop|7");

    const std::vector<std::pair<std::string, std::string>> names{
        {"plain.exe", "plain.exe"},
        {"line\nbreak.exe", "line break.exe"},
        {"carriage\rreturn.exe", "carriage return.exe"},
        {"ends-with-backslash\\", "ends-with-backslash/"},
        {"back\\slash.exe", "back/slash.exe"},
        {"pi|pe.exe", "pi\\|pe.exe"},
        {"ends-with-pipe|", "ends-with-pipe\\|"},
        {"|", "\\|"},
        {"backslash-pipe\\|x", "backslash-pipe/\\|x"},
        {"\xe6\x97\xa5\xe6\x9c\xac.exe", "\xe6\x97\xa5\xe6\x9c\xac.exe"}, // UTF-8 passes through
    };
    for (const auto& [raw, expected] : names) {
        INFO("name: " << raw);
        const auto row = slice_row(application(raw), 4321);
        const auto parsed = daemon_reads(row);
        REQUIRE(parsed);
        CHECK(parsed->key == "foreground");
        CHECK(parsed->subject == expected);
        CHECK(parsed->ms == 4321);
    }
    for (std::size_t i = 0; i < kUnobservedCount; ++i) {
        const auto parsed = daemon_reads(slice_row(unobserved(static_cast<Unobserved>(i)), 1));
        REQUIRE(parsed);
        CHECK(parsed->key == "unobserved");
        CHECK(parsed->subject == name_of(static_cast<Unobserved>(i)));
    }
}

TEST_CASE("foreground: the daemon's list of reasons is the plugin's", "[app_usage][foreground]") {
    REQUIRE(standing::kForegroundReasons.size() == kUnobservedCount);
    for (std::size_t i = 0; i < kUnobservedCount; ++i)
        CHECK(standing::kForegroundReasons[i] == kUnobservedNames[i]);
}

TEST_CASE("foreground: the daemon refuses a row kind or subject the collector never writes",
          "[app_usage][foreground]") {
    const auto taken = [](std::string_view row) {
        standing::StagedSlice staged;
        standing::stage_frame(staged, standing::wire::sanitize_row(row), "app_usage.foreground");
        return !staged.poisoned;
    };
    CHECK(taken("foreground|notepad.exe|1000"));
    CHECK(taken("unobserved|secure_desktop|1000"));
    CHECK_FALSE(taken("keystrokes|notepad.exe|1000"));
    CHECK_FALSE(taken("unobserved|made_up|1000"));
    CHECK_FALSE(taken("foreground|c:/users/a/notepad.exe|1000"));
}

TEST_CASE("foreground: the slice clock", "[app_usage][foreground]") {
    constexpr std::int64_t kEndSeconds = 1'800'000'300;
    constexpr std::int64_t kEndMs = kEndSeconds * 1000;
    CHECK(time_left_ms(kEndSeconds, kEndMs) == 0);
    CHECK(time_left_ms(kEndSeconds, kEndMs - 1) == 1);
    CHECK(time_left_ms(kEndSeconds, kEndMs - 299'999) == 299'999);
    CHECK(time_left_ms(kEndSeconds, kEndMs - 300'000) == 300'000);
    CHECK(time_left_ms(kEndSeconds, kEndMs - 300'001) == 300'000); // never more than a slice
    CHECK(time_left_ms(kEndSeconds, kEndMs + 1) == 0);             // past: nothing left
    CHECK(time_left_ms(kEndSeconds, kEndMs - 1'500) == 1'500);     // not rounded to a second
    CHECK(time_left_ms(0, 1'000) == 0);
    CHECK(time_left_ms(-5, 1'000) == 0);
    CHECK(time_left_ms(INT64_MAX, 1'000) == 300'000);
    CHECK(time_left_ms(kEndSeconds, -1'000) == 300'000);
}

TEST_CASE("foreground: a full slice passes the daemon's checks", "[app_usage][foreground]") {
    Timeline timeline;
    std::uint64_t t = kStart;
    // 56 applications and the six reasons: 61 of them hold 4,800 ms, the last the rest of 300,000
    for (int i = 0; i < 56; ++i) {
        timeline.change(t, app(i));
        t += 4'800;
    }
    for (std::size_t i = 0; i < kUnobservedCount; ++i) {
        timeline.change(t, unobserved(static_cast<Unobserved>(i)));
        t += (i + 1 == kUnobservedCount) ? 7'200 : 4'800;
    }
    const auto totals = timeline.finish(t);
    REQUIRE(totals.size() == kSliceRowsMax);
    REQUIRE(sum(totals) == 300'000);

    standing::StagedSlice staged;
    for (const auto& total : totals)
        standing::stage_frame(staged, standing::wire::sanitize_row(slice_row(total.subject, total.ms)),
                              "app_usage.foreground");
    CHECK_FALSE(staged.poisoned);
    CHECK(staged.rows.size() == 62);
    CHECK(staged.total_ms == 300'000);
    CHECK(standing::acceptable(staged));
}
