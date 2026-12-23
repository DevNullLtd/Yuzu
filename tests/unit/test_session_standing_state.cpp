// test_session_standing_state.cpp -- the pure state of the user-session bridge's standing
// collectors: the slice row grammar and its bounds, frame staging, the day record with its caps and
// unsettled-slice markers, the switch record, store keys, the slice clock, the run plan, write
// admission and the rendering. No clock, no store, no thread: every time is an argument.

#include "session_standing_state.hpp"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>

namespace standing = yuzu::agent::standing;
namespace wire = yuzu::shared::session_wire;

namespace {

/// What the daemon's reader hands the stager for one frame.
wire::SanitizedRows frame(std::string_view text) { return wire::sanitize_row(text); }

standing::StagedSlice staged(std::initializer_list<std::string_view> frames) {
    standing::StagedSlice slice;
    for (const auto f : frames)
        standing::stage_frame(slice, frame(f));
    return slice;
}

} // namespace

TEST_CASE("slice row: three fields, key, subject, milliseconds", "[session_bridge][standing]") {
    const auto row = standing::parse_slice_row("foreground|notepad.exe|1500");
    REQUIRE(row);
    CHECK(row->key == "foreground");
    CHECK(row->subject == "notepad.exe");
    CHECK(row->ms == 1500);
    CHECK_FALSE(standing::parse_slice_row("foreground|notepad.exe"));
    CHECK_FALSE(standing::parse_slice_row("foreground|notepad.exe|1500|9"));
    CHECK_FALSE(standing::parse_slice_row("|notepad.exe|1500"));
    CHECK_FALSE(standing::parse_slice_row(""));
}

TEST_CASE("slice row: bare pipe refused, escaped pipe kept in the subject",
          "[session_bridge][standing]") {
    CHECK_FALSE(standing::parse_slice_row("foreground|a|b|1500"));
    const auto row = standing::parse_slice_row("foreground|a\\|b|1500");
    REQUIRE(row);
    CHECK(row->subject == "a\\|b");
    // A trailing backslash turns the next separator into an escape: two fields, refused.
    CHECK_FALSE(standing::parse_slice_row("foreground|abc\\|1500"));
}

TEST_CASE("slice row: reserved keys state, user, session, stream_id, expires_at, gap, trail refused",
          "[session_bridge][standing]") {
    for (const char* key : {"state", "user", "session", "stream_id", "expires_at", "gap", "trail",
                            "STATE", "Gap"})
        CHECK_FALSE(standing::parse_slice_row(std::string{key} + "|x|1"));
    CHECK(standing::parse_slice_row("unobserved|x|1"));
    // A key that is not printable ASCII, or that holds a backslash, is refused.
    CHECK_FALSE(standing::parse_slice_row("for eground|x|1"));
    CHECK_FALSE(standing::parse_slice_row("for\\eground|x|1"));
}

TEST_CASE("slice row: subject 128 bytes accepted, 129 refused, empty refused",
          "[session_bridge][standing]") {
    CHECK(standing::parse_slice_row("foreground|" + std::string(128, 'a') + "|1"));
    CHECK_FALSE(standing::parse_slice_row("foreground|" + std::string(129, 'a') + "|1"));
    CHECK_FALSE(standing::parse_slice_row("foreground||1"));
    CHECK(standing::parse_slice_row("k" + std::string(31, 'k') + "|x|1"));
    CHECK_FALSE(standing::parse_slice_row(std::string(33, 'k') + "|x|1"));
}

TEST_CASE("slice row: value 302000 accepted, 302001 refused, sign and non-digits refused",
          "[session_bridge][standing]") {
    CHECK(standing::parse_slice_row("foreground|x|302000"));
    CHECK_FALSE(standing::parse_slice_row("foreground|x|302001"));
    CHECK(standing::parse_slice_row("foreground|x|0"));
    CHECK_FALSE(standing::parse_slice_row("foreground|x|+5"));
    CHECK_FALSE(standing::parse_slice_row("foreground|x|-5"));
    CHECK_FALSE(standing::parse_slice_row("foreground|x|5.0"));
    CHECK_FALSE(standing::parse_slice_row("foreground|x|"));
    CHECK_FALSE(standing::parse_slice_row("foreground|x|1234567")); // seven digits, would overflow
    CHECK_FALSE(standing::parse_slice_row("foreground|x|99999999999999999999"));
}

TEST_CASE("frame: exactly one line with nothing dropped is staged", "[session_bridge][standing]") {
    const auto slice = staged({"foreground|a.exe|1000", "foreground|b.exe|2000"});
    CHECK(standing::acceptable(slice));
    CHECK(slice.rows.size() == 2);
    CHECK(slice.total_ms == 3000);
}

TEST_CASE("frame: an embedded newline giving two valid lines refuses the whole slice",
          "[session_bridge][standing]") {
    const auto slice =
        staged({"foreground|a.exe|1000", "foreground|b.exe|1\nforeground|c.exe|2",
                "foreground|d.exe|3000"});
    CHECK_FALSE(standing::acceptable(slice));
}

TEST_CASE("frame: a dropped line (reserved key behind a newline) refuses the whole slice, rows staged before and after included",
          "[session_bridge][standing]") {
    const auto slice = staged({"foreground|a.exe|1000", "foreground|b.exe|2\ngap|x|9",
                               "foreground|c.exe|3000"});
    CHECK_FALSE(standing::acceptable(slice));
    CHECK(slice.poisoned);
}

TEST_CASE("frame: an empty frame and a frame over 4096 bytes refuse the whole slice",
          "[session_bridge][standing]") {
    CHECK_FALSE(standing::acceptable(staged({"foreground|a.exe|1000", ""})));
    CHECK_FALSE(standing::acceptable(staged({"foreground|a.exe|1000", "\n"})));
    const std::string big = "foreground|" + std::string(4090, 'a') + "|1";
    CHECK_FALSE(standing::acceptable(staged({big, "foreground|a.exe|1000"})));
}

TEST_CASE("staged slice: one bad row refuses the whole slice", "[session_bridge][standing]") {
    CHECK_FALSE(standing::acceptable(staged({"foreground|a.exe|1000", "foreground|b|bad",
                                             "foreground|c.exe|1000"})));
    CHECK_FALSE(standing::acceptable(standing::StagedSlice{})); // no rows is not a slice
}

TEST_CASE("staged slice: 62 rows accepted, 63 refused; total over 302000 ms refused",
          "[session_bridge][standing]") {
    standing::StagedSlice slice;
    for (std::size_t i = 0; i < standing::kMaxSliceRows; ++i)
        standing::stage_frame(slice, frame("foreground|app" + std::to_string(i) + ".exe|1000"));
    CHECK(standing::acceptable(slice));
    standing::stage_frame(slice, frame("foreground|extra.exe|1"));
    CHECK_FALSE(standing::acceptable(slice));

    CHECK(standing::acceptable(staged({"foreground|a.exe|300000", "foreground|b.exe|2000"})));
    CHECK_FALSE(standing::acceptable(staged({"foreground|a.exe|300000", "foreground|b.exe|2001"})));
}

// ── The day record ───────────────────────────────────────────────────────────

namespace {

standing::StagedSlice slice_of(std::initializer_list<std::string_view> rows) {
    return staged(rows);
}

} // namespace

TEST_CASE("day record: fold is additive; 257th subject goes to gap subject_cap",
          "[session_bridge][standing]") {
    standing::DayRecord rec;
    standing::fold_slice(rec, slice_of({"foreground|a.exe|1000", "foreground|b.exe|2000"}));
    standing::fold_slice(rec, slice_of({"foreground|a.exe|500"}));
    CHECK(rec.ms.at("foreground|a.exe") == 1500);
    CHECK(rec.ms.at("foreground|b.exe") == 2000);

    standing::DayRecord full;
    for (std::size_t i = 0; i < standing::kMaxSubjectsPerUserDay; ++i)
        standing::fold_slice(full, slice_of({"foreground|app" + std::to_string(i) + "|1"}));
    REQUIRE(full.ms.size() == standing::kMaxSubjectsPerUserDay);
    standing::fold_slice(full, slice_of({"foreground|one_too_many|7"}));
    CHECK(full.ms.size() == standing::kMaxSubjectsPerUserDay);
    CHECK(full.gaps.at("subject_cap") == 7);
    // A subject already there keeps adding at the cap.
    standing::fold_slice(full, slice_of({"foreground|app0|9"}));
    CHECK(full.ms.at("foreground|app0") == 10);
}

TEST_CASE("day record: sums saturate at one day", "[session_bridge][standing]") {
    standing::DayRecord rec;
    rec.ms["foreground|a.exe"] = standing::kDayMs - 10;
    standing::fold_slice(rec, slice_of({"foreground|a.exe|300000"}));
    CHECK(rec.ms.at("foreground|a.exe") == standing::kDayMs);
    standing::add_gap(rec, standing::GapReason::slice_lost, standing::kDayMs);
    standing::add_gap(rec, standing::GapReason::slice_lost, standing::kDayMs);
    CHECK(rec.gaps.at("slice_lost") == standing::kDayMs);
}

TEST_CASE("day record: strict JSON, each malformed form unreadable, over the byte cap unreadable",
          "[session_bridge][standing]") {
    standing::DayRecord rec;
    standing::fold_slice(rec, slice_of({"foreground|a\\|b.exe|1000", "unobserved|secure_desktop|5"}));
    standing::add_gap(rec, standing::GapReason::not_collected, 12000);
    rec.open[3] = 1'800'000'000;
    const auto json = standing::day_record_to_json(rec);
    const auto back = standing::day_record_from_json(json);
    REQUIRE(back);
    CHECK(*back == rec);

    for (const std::string bad : {
             "", "[]", "{}", "null", "{\"v\":2,\"ms\":{},\"gaps\":{},\"open\":{}}",
             "{\"v\":1,\"ms\":[],\"gaps\":{},\"open\":{}}",
             "{\"v\":1,\"ms\":{},\"gaps\":{},\"open\":{},\"x\":1}",
             "{\"v\":1,\"ms\":{\"nopipe\":1},\"gaps\":{},\"open\":{}}",
             "{\"v\":1,\"ms\":{\"foreground|a\":-1},\"gaps\":{},\"open\":{}}",
             "{\"v\":1,\"ms\":{\"foreground|a\":86400001},\"gaps\":{},\"open\":{}}",
             "{\"v\":1,\"ms\":{\"foreground|a\":1.5},\"gaps\":{},\"open\":{}}",
             "{\"v\":1,\"ms\":{},\"gaps\":{\"made_up\":1},\"open\":{}}",
             "{\"v\":1,\"ms\":{},\"gaps\":{},\"open\":{\"x\":1}}",
             "{\"v\":1,\"ms\":{},\"gaps\":{},\"open\":{\"007\":1}}",
             "{\"v\":1,\"ms\":{},\"gaps\":{},\"open\":{\"3\":-1}}"})
        CHECK_FALSE(standing::day_record_from_json(bad));

    // Over the byte cap, though every value is fine.
    CHECK_FALSE(standing::day_record_from_json(
        std::string(standing::kMaxDayRecordBytes, ' ') + json));
}

TEST_CASE("day record: 256 largest subjects plus every gap and 32 markers serialise under the cap and read back",
          "[session_bridge][standing]") {
    standing::DayRecord rec;
    for (std::size_t i = 0; i < standing::kMaxSubjectsPerUserDay; ++i) {
        // 128 bytes of quote, the character that doubles in JSON; the index makes each unique.
        std::string subject(standing::kMaxSubjectBytes, '"');
        const std::string n = std::to_string(i);
        subject.replace(0, n.size(), n);
        rec.ms[std::string(standing::kMaxKeyBytes, 'k') + "|" + subject] = standing::kDayMs;
    }
    for (const auto r : {standing::GapReason::slice_lost, standing::GapReason::slice_refused,
                         standing::GapReason::subject_cap, standing::GapReason::not_collected})
        rec.gaps[std::string{standing::name_of(r)}] = standing::kDayMs;
    for (std::uint32_t id = 4'000'000'000u; rec.open.size() < standing::kMaxOpenPerRecord; ++id)
        rec.open[id] = 1'800'000'000;
    const auto json = standing::day_record_to_json(rec);
    CHECK(json.size() <= standing::kMaxDayRecordBytes);
    const auto back = standing::day_record_from_json(json);
    REQUIRE(back);
    CHECK(*back == rec);
}

TEST_CASE("day record: more entries than a cap is unreadable", "[session_bridge][standing]") {
    standing::DayRecord rec;
    for (std::size_t i = 0; i <= standing::kMaxSubjectsPerUserDay; ++i)
        rec.ms["k|s" + std::to_string(i)] = 1;
    CHECK_FALSE(standing::day_record_from_json(standing::day_record_to_json(rec)));
    standing::DayRecord open;
    for (std::uint32_t id = 1; id <= standing::kMaxOpenPerRecord + 1; ++id)
        open.open[id] = 1;
    CHECK_FALSE(standing::day_record_from_json(standing::day_record_to_json(open)));
}

// ── The switch, the keys and the slice clock ─────────────────────────────────

namespace {

std::optional<standing::Switch> switch_of(std::initializer_list<YuzuParam> params) {
    const std::vector<YuzuParam> v{params};
    return standing::parse_switch(v);
}

constexpr const char* kSid = "S-1-5-21-1111111111-2222222222-3333333333-1001";
constexpr std::int64_t kMidnight = 1'800'057'600; // a UTC midnight (2027-01-16T00:00:00Z)

} // namespace

TEST_CASE("switch param: only state=on and state=off", "[session_bridge][standing]") {
    CHECK(switch_of({{"state", "on"}}) == standing::Switch::on);
    CHECK(switch_of({{"state", "off"}}) == standing::Switch::off);
    CHECK_FALSE(switch_of({}));
    CHECK_FALSE(switch_of({{"state", "ON"}}));
    CHECK_FALSE(switch_of({{"state", ""}}));
    CHECK_FALSE(switch_of({{"state", nullptr}}));
    CHECK_FALSE(switch_of({{"state", "on"}, {"state", "off"}}));
    CHECK_FALSE(switch_of({{"state", "on"}, {"other", "1"}}));
    CHECK_FALSE(switch_of({{"mode", "on"}}));
}

TEST_CASE("switch record: strict JSON", "[session_bridge][standing]") {
    const auto w = standing::wanted_from_json(standing::wanted_to_json({1'800'000'000}));
    REQUIRE(w);
    CHECK(w->since == 1'800'000'000);
    for (const std::string bad : {"", "{}", "[]", "{\"v\":2,\"since\":1}", "{\"v\":1}",
                                  "{\"v\":1,\"since\":-1}", "{\"v\":1,\"since\":\"1\"}",
                                  "{\"v\":1,\"since\":1,\"x\":1}",
                                  "{\"v\":1,\"since\":253402300800}"})
        CHECK_FALSE(standing::wanted_from_json(bad));
}

TEST_CASE("store keys round trip; hostile user keys refused", "[session_bridge][standing]") {
    const auto name = standing::collector_name("app_usage", "foreground");
    CHECK(name == "app_usage.foreground");
    CHECK(standing::standing_key(name) == "standing/app_usage.foreground");
    for (const char* user : {kSid, "uid:501"}) {
        const auto key = standing::usage_key(name, "20261223", user);
        const auto parts = standing::parse_usage_key(key);
        REQUIRE(parts);
        CHECK(parts->name == name);
        CHECK(parts->day == "20261223");
        CHECK(parts->user_key == user);
    }
    for (const std::string& bad : std::vector<std::string>{
             "", "a/b", "a|b", "a\\b", "a b", std::string(129, 'a'), "a\nb", std::string("a\0b", 3)})
        CHECK_FALSE(standing::valid_user_key(bad));
    CHECK(standing::valid_user_key(std::string(128, 'a')));
    // A key that is not exactly usage/<name>/<day>/<user> names nothing.
    for (const char* bad : {"usage/", "usage/app_usage.foreground", "usage/app_usage.foreground/20261223",
                            "usage/app_usage.foreground/20261223/", "usage/app_usage/20261223/u",
                            "usage/a.b.c/20261223/u", "usage/app_usage.foreground/20261301/u",
                            "usage/app_usage.foreground/2026122/u",
                            "usage/app_usage.foreground/20261223/a/b", "stream/abc",
                            "usage/app usage.foreground/20261223/u"})
        CHECK_FALSE(standing::parse_usage_key(bad));
}

TEST_CASE("day_of and day_end_epoch: a UTC day, a leap day", "[session_bridge][standing]") {
    CHECK(standing::day_of(0) == "19700101");
    CHECK(standing::day_of(kMidnight - 1) == "20270115");
    CHECK(standing::day_of(kMidnight) == "20270116");
    CHECK(standing::day_of(-5) == "19700101");
    CHECK(standing::day_end_epoch("20270115") == kMidnight);
    CHECK(standing::day_end_epoch("19700101") == 86400);
    // 2028-02-29 exists and 2027-02-29 does not.
    const auto leap = standing::day_end_epoch("20280229");
    REQUIRE(leap);
    CHECK(standing::day_of(*leap) == "20280301");
    CHECK(standing::day_of(*leap - 1) == "20280229");
    CHECK_FALSE(standing::day_end_epoch("20270229"));
    CHECK_FALSE(standing::day_end_epoch("19691231"));
    CHECK_FALSE(standing::day_end_epoch("2027011"));
    CHECK_FALSE(standing::day_end_epoch("2027011a"));
}

TEST_CASE("slice_end at midnight minus 301, 300, 299, 1 and 0 seconds", "[session_bridge][standing]") {
    CHECK(standing::slice_end(kMidnight - 301) == kMidnight - 1);
    CHECK(standing::slice_end(kMidnight - 300) == kMidnight);
    CHECK(standing::slice_end(kMidnight - 299) == kMidnight);
    CHECK(standing::slice_end(kMidnight - 1) == kMidnight);
    // At midnight itself the slice runs the full 300 s into the new day.
    CHECK(standing::slice_end(kMidnight) == kMidnight + 300);
    CHECK(standing::slice_end(kMidnight + 5) == kMidnight + 305);
    // No slice crosses midnight, and none is longer than 300 s or empty.
    for (std::int64_t t = kMidnight - 400; t < kMidnight + 400; ++t) {
        const auto end = standing::slice_end(t);
        CHECK(end > t);
        CHECK(end - t <= standing::kSliceSeconds);
        CHECK(standing::day_of(end - 1) == standing::day_of(t));
    }
}

// ── Unsettled-slice markers ──────────────────────────────────────────────────

TEST_CASE("markers: mark then fold clears it; mark then lost records the elapsed time capped at the slice length",
          "[session_bridge][standing]") {
    const std::int64_t t = kMidnight - 7200;
    standing::DayRecord rec;
    REQUIRE(standing::mark_open(rec, 3, t));
    CHECK(rec.open.at(3) == t);
    standing::settle_folded(rec, 3, slice_of({"foreground|a.exe|1000"}));
    CHECK(rec.open.empty());
    CHECK(rec.ms.at("foreground|a.exe") == 1000);

    REQUIRE(standing::mark_open(rec, 4, t));
    standing::settle_lost(rec, 4, standing::GapReason::slice_lost, 42'000);
    CHECK(rec.open.empty());
    CHECK(rec.gaps.at("slice_lost") == 42'000);

    // The loss never counts more than the slice itself could have covered.
    REQUIRE(standing::mark_open(rec, 5, t));
    standing::settle_lost(rec, 5, standing::GapReason::slice_refused, 9'000'000);
    CHECK(rec.gaps.at("slice_refused") == 300'000);
}

TEST_CASE("markers: a stale marker becomes slice_lost of its slice length; a live one is left alone; a 33rd is refused",
          "[session_bridge][standing]") {
    standing::DayRecord rec;
    REQUIRE(standing::mark_open(rec, 1, kMidnight - 7200));
    REQUIRE(standing::mark_open(rec, 2, kMidnight - 1)); // a slice that may run one second only
    REQUIRE(standing::mark_open(rec, 3, kMidnight - 600));
    CHECK(standing::unsettled_ms(rec, {3}) == 301'000);
    CHECK(rec.open.size() == 3); // reading it changes nothing
    CHECK(standing::settle_stale(rec, {3}) == 2);
    CHECK(rec.gaps.at("slice_lost") == 301'000);
    CHECK(rec.open.size() == 1);
    CHECK(rec.open.contains(3));

    standing::DayRecord full;
    for (std::uint32_t id = 1; id <= standing::kMaxOpenPerRecord; ++id)
        REQUIRE(standing::mark_open(full, id, kMidnight - 7200));
    CHECK_FALSE(standing::mark_open(full, 99, kMidnight - 7200));
    CHECK(standing::mark_open(full, 5, kMidnight - 3600)); // the same session may mark again
    CHECK(full.open.size() == standing::kMaxOpenPerRecord);
}

TEST_CASE("owed_ms: 0, 1 s, a day, a clock that went back", "[session_bridge][standing]") {
    CHECK(standing::owed_ms(1000, 1000) == 0);
    CHECK(standing::owed_ms(1000, 1001) == 1000);
    CHECK(standing::owed_ms(1000, 1000 + 86400) == standing::kDayMs);
    CHECK(standing::owed_ms(1000, 1000 + 5 * 86400) == standing::kDayMs);
    CHECK(standing::owed_ms(1000, 900) == 0);
}
