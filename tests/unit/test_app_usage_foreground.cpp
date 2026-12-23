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
        const auto totals = timeline.close(kStart + 300'000);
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
        const auto totals = timeline.close(kStart + 10'000);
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
        const auto totals = timeline.close(kStart + 2'000);
        REQUIRE(totals.size() == 1);
        CHECK(totals[0].subject == application("b.exe"));
        CHECK(totals[0].ms == 2'000);
    }
    SECTION("a time that goes backwards credits nothing and moves nothing") {
        timeline.change(kStart + 5'000, application("a.exe"));
        timeline.change(kStart + 7'000, application("b.exe"));
        timeline.change(kStart + 1'000, application("c.exe")); // earlier than the last change
        const auto totals = timeline.close(kStart + 9'000);
        CHECK(ms_of(totals, application("a.exe")) == 2'000);
        CHECK(ms_of(totals, application("b.exe")) == 0); // c held the foreground from the last change
        CHECK(ms_of(totals, application("c.exe")) == 2'000);
        CHECK(sum(totals) == 4'000);
    }
    SECTION("a close before the last change credits nothing more") {
        timeline.change(kStart, application("a.exe"));
        timeline.change(kStart + 3'000, application("b.exe"));
        const auto totals = timeline.close(kStart + 1'000);
        REQUIRE(totals.size() == 1);
        CHECK(totals[0].subject == application("a.exe"));
        CHECK(totals[0].ms == 3'000);
    }
    SECTION("a slice never credits more than its length, however late it is closed") {
        timeline.change(kStart, application("a.exe"));
        const auto totals = timeline.close(kStart + 10 * 300'000);
        CHECK(sum(totals) == kSliceMaxMs);
    }
    SECTION("a change past the slice length credits the slice's end and nothing after it") {
        timeline.change(kStart, application("a.exe"));
        timeline.change(kStart + 400'000, application("b.exe"));
        const auto totals = timeline.close(kStart + 500'000);
        CHECK(ms_of(totals, application("a.exe")) == kSliceMaxMs);
        CHECK(ms_of(totals, application("b.exe")) == 0);
    }
    SECTION("closing a slice that never started gives nothing") {
        CHECK(timeline.close(kStart).empty());
    }
    SECTION("a closed timeline starts again from nothing") {
        timeline.change(kStart, application("a.exe"));
        (void)timeline.close(kStart + 1'000);
        timeline.change(kStart + 50'000, application("b.exe"));
        const auto totals = timeline.close(kStart + 52'000);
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
        const auto totals = timeline.close(t);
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
        const auto totals = timeline.close(t);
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
        const auto totals = timeline.close(t);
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
        const auto totals = timeline.close(t);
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
        const auto totals = timeline.close(t);
        CHECK(totals.size() == 62);
        for (int i = 0; i < 56; ++i)
            CHECK(ms_of(totals, app(i)) == 10);
    }
}
