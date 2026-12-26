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

TEST_CASE("slice row: reserved keys state, user, session, stream_id, expires_at, gap, trail and the daemon's listing refused",
          "[session_bridge][standing]") {
    for (const char* key : {"state", "user", "session", "stream_id", "expires_at", "gap", "trail",
                            "listing", "STATE", "Gap", "Listing"})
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
             "{\"v\":1,\"ms\":{},\"gaps\":{},\"open\":{\"3\":-1}}",
             // 2^32 + 1 is not version 1, whatever an int narrowing would make of it
             "{\"v\":4294967297,\"ms\":{},\"gaps\":{},\"open\":{}}"})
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
                                  "{\"v\":1,\"since\":253402300800}",
                                  "{\"v\":4294967297,\"since\":1}"})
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

TEST_CASE("row_allowed_for: a foreground subject is a name, never a path on either separator",
          "[session_bridge][standing]") {
    const auto allowed = [](std::string_view subject) {
        return standing::row_allowed_for("app_usage.foreground", {"foreground", std::string(subject), 1});
    };
    CHECK(allowed("notepad.exe"));
    CHECK_FALSE(allowed("dir/notepad.exe"));
    CHECK_FALSE(allowed("C:\\dir\\notepad.exe"));
}

TEST_CASE("markers: a slice that folds short of its length lists the rest as not_collected",
          "[session_bridge][standing]") {
    const std::int64_t t = kMidnight - 7200;
    const std::uint64_t own = standing::slice_ms(t);
    standing::DayRecord rec;
    REQUIRE(standing::mark_open(rec, 3, t));
    standing::settle_folded(rec, 3, slice_of({"foreground|a.exe|100000"}), own);
    CHECK(rec.gaps.at("not_collected") == own - 100'000);

    // Time the slice never ran is not counted here: 100 s of rows in 100 s is no gap.
    standing::DayRecord early;
    REQUIRE(standing::mark_open(early, 3, t));
    standing::settle_folded(early, 3, slice_of({"foreground|a.exe|100000"}), 100'000);
    CHECK_FALSE(early.gaps.contains("not_collected"));

    // Within the slack a collector needs to come up: no gap.
    standing::DayRecord whole;
    REQUIRE(standing::mark_open(whole, 3, t));
    standing::settle_folded(whole, 3, slice_of({"foreground|a.exe|" + std::to_string(own - 1500)}), own);
    CHECK_FALSE(whole.gaps.contains("not_collected"));
}

TEST_CASE("markers: mark then fold clears it; mark then lost records the elapsed time capped at the slice length",
          "[session_bridge][standing]") {
    const std::int64_t t = kMidnight - 7200;
    standing::DayRecord rec;
    REQUIRE(standing::mark_open(rec, 3, t));
    CHECK(rec.open.at(3) == t);
    standing::settle_folded(rec, 3, slice_of({"foreground|a.exe|1000"}), 1000);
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

// ── The run plan ─────────────────────────────────────────────────────────────

namespace {

constexpr std::int64_t kNowW = 1'800'000'000;
const std::string kTick = "app_usage.foreground";

yuzu::agent::SessionTarget target(std::uint32_t id, std::string user = kSid) {
    return {id, "CORP\\user" + std::to_string(id), std::move(user)};
}

standing::Wants on() { return {{kTick, standing::Wanted{kNowW - 10}}}; }

standing::RunKey run_key(std::uint32_t id) { return {kTick, id}; }

standing::SessionStatus status_in(const standing::Plan& plan, std::uint32_t id) {
    for (const auto& row : plan.sessions)
        if (row.run.session_id == id)
            return row.status;
    FAIL("a session was left out of the plan");
    return standing::SessionStatus::not_reachable;
}

} // namespace

TEST_CASE("plan: enable before sign-in starts nothing, then starts when a session appears",
          "[session_bridge][standing]") {
    const auto none = standing::plan_runs(on(), {}, {}, {}, {}, kNowW);
    CHECK(none.starts.empty());
    CHECK(none.sessions.empty());
    const auto one = standing::plan_runs(on(), {target(2)}, {}, {}, {}, kNowW);
    REQUIRE(one.starts.size() == 1);
    CHECK(one.starts[0] == run_key(2));
    // Not collecting until the start has gone through: the bridge plans again after its starts.
    CHECK(status_in(one, 2) == standing::SessionStatus::waiting);
}

TEST_CASE("plan: a start still to be made reads as the write result that refused the last one",
          "[session_bridge][standing]") {
    standing::Runs runs;
    runs[run_key(2)] = {.attempts = 1, .next_attempt_at = kNowW - 1}; // its backoff has ended
    runs[run_key(3)] = {.attempts = 1, .next_attempt_at = kNowW - 1};
    runs[run_key(4)] = {.live = true, .slice_end_w = kNowW + 100};
    standing::Writes writes{{run_key(2), standing::WriteResult::user_cap},
                            {run_key(3), standing::WriteResult::store_full}};
    const auto plan = standing::plan_runs(on(), {target(2), target(3), target(4), target(5)}, runs, {},
                                          writes, kNowW);
    CHECK(plan.starts == std::vector<standing::RunKey>{run_key(2), run_key(3), run_key(5)});
    CHECK(status_in(plan, 2) == standing::SessionStatus::user_cap);
    CHECK(status_in(plan, 3) == standing::SessionStatus::store_full);
    CHECK(status_in(plan, 4) == standing::SessionStatus::collecting); // a live run is the one that collects
    CHECK(status_in(plan, 5) == standing::SessionStatus::waiting);    // no write yet
}

TEST_CASE("plan: session gone stops its run; switch off stops all and restarts none",
          "[session_bridge][standing]") {
    standing::Runs runs;
    runs[run_key(2)].live = true;
    runs[run_key(3)].live = true;
    const auto gone = standing::plan_runs(on(), {target(2)}, runs, {}, {}, kNowW);
    CHECK(gone.stops == std::vector<standing::RunKey>{run_key(3)});
    CHECK(gone.starts.empty());

    const auto off = standing::plan_runs({}, {target(2), target(3)}, runs, {}, {}, kNowW);
    CHECK(off.stops.size() == 2);
    CHECK(off.starts.empty());
    CHECK(off.sessions.empty());

    // A run that was told to stop is not told again.
    runs[run_key(3)].cancel_sent = true;
    CHECK(standing::plan_runs({}, {target(2), target(3)}, runs, {}, {}, kNowW).stops.size() == 1);
}

TEST_CASE("plan: unresolved identity is not_reachable, never left out", "[session_bridge][standing]") {
    const auto plan = standing::plan_runs(on(), {target(2, ""), target(3, "a/b"), target(4)}, {}, {},
                                          {}, kNowW);
    CHECK(status_in(plan, 2) == standing::SessionStatus::not_reachable);
    CHECK(status_in(plan, 3) == standing::SessionStatus::not_reachable);
    CHECK(status_in(plan, 4) == standing::SessionStatus::waiting); // to start; collecting once it has
    CHECK(plan.starts == std::vector<standing::RunKey>{run_key(4)});
}

TEST_CASE("plan: a backoff holds a start and shows the last write result",
          "[session_bridge][standing]") {
    standing::Runs runs;
    runs[run_key(2)] = {.attempts = 1, .next_attempt_at = kNowW + 5};
    runs[run_key(3)] = {.attempts = 1, .next_attempt_at = kNowW + 5};
    standing::Writes writes{{run_key(3), standing::WriteResult::user_cap}};
    const auto plan = standing::plan_runs(on(), {target(2), target(3)}, runs, {}, writes, kNowW);
    CHECK(plan.starts.empty());
    CHECK(status_in(plan, 2) == standing::SessionStatus::waiting);
    CHECK(status_in(plan, 3) == standing::SessionStatus::user_cap);
    // Once the backoff ends both start.
    CHECK(standing::plan_runs(on(), {target(2), target(3)}, runs, {}, writes, kNowW + 5).starts.size() == 2);
    for (const auto [w, s] : {std::pair{standing::WriteResult::store_full, standing::SessionStatus::store_full},
                              std::pair{standing::WriteResult::store_failed, standing::SessionStatus::store_failed},
                              std::pair{standing::WriteResult::ok, standing::SessionStatus::waiting}})
        CHECK(standing::status_of(w) == s);
}

TEST_CASE("plan: a held fold blocks the next start for that session only", "[session_bridge][standing]") {
    standing::Held held{{run_key(2), {1, kNowW + 5}}};
    const auto plan = standing::plan_runs(on(), {target(2), target(3)}, {}, held, {}, kNowW);
    CHECK(plan.starts == std::vector<standing::RunKey>{run_key(3)});
    CHECK(status_in(plan, 2) == standing::SessionStatus::store_failed);
}

TEST_CASE("plan: wants_sessions is true with every run live; backoff_ended_since; next_wake picks the earliest",
          "[session_bridge][standing]") {
    standing::Runs runs;
    runs[run_key(2)] = {.live = true, .slice_end_w = kNowW + 200};
    CHECK(standing::wants_sessions(on()));
    CHECK_FALSE(standing::wants_sessions({}));
    CHECK(standing::plan_runs(on(), {target(2)}, runs, {}, {}, kNowW).starts.empty());

    // A backoff that ended after the listing is looked at; one already due at the listing is not.
    standing::Runs waiting;
    waiting[run_key(3)] = {.attempts = 1, .next_attempt_at = kNowW - 5};
    CHECK(standing::backoff_ended_since(waiting, kNowW - 20, kNowW));
    CHECK_FALSE(standing::backoff_ended_since(waiting, kNowW - 5, kNowW));
    CHECK_FALSE(standing::backoff_ended_since(runs, kNowW - 20, kNowW)); // a live run has no backoff

    runs[run_key(3)] = {.attempts = 2, .next_attempt_at = kNowW + 40};
    standing::Held held{{run_key(4), {1, kNowW + 25}}};
    CHECK(standing::next_wake(runs, held, kNowW, 10) == kNowW + 25);
    CHECK(standing::next_wake(runs, {}, kNowW, 10) == kNowW + 40);
    CHECK(standing::next_wake({{run_key(2), {.live = true, .slice_end_w = kNowW + 20}}}, {}, kNowW, 10) ==
          kNowW + 30);
    // A told-to-stop run is the overdue-run check's business, not a wake of its own.
    CHECK_FALSE(standing::next_wake({{run_key(2), {.live = true, .cancel_sent = true}}}, {}, kNowW, 10));
    CHECK_FALSE(standing::next_wake({}, {}, kNowW, 10));
}

TEST_CASE("plan: backoff steps follow the survey schedule and an early DONE counts as a failure",
          "[session_bridge][standing]") {
    CHECK(standing::next_attempt_at(1, kNowW) == kNowW + 5);
    CHECK(standing::next_attempt_at(2, kNowW) == kNowW + 15);
    CHECK(standing::next_attempt_at(4, kNowW) == kNowW + 135);
    CHECK(standing::next_attempt_at(5, kNowW) == kNowW + 300);
    CHECK(standing::next_attempt_at(9, kNowW) == kNowW + 300);
    CHECK_FALSE(standing::ended_early(kNowW + 300, kNowW + 298));
    CHECK(standing::ended_early(kNowW + 300, kNowW + 297));
    // A slice of two seconds or less is never early.
    CHECK_FALSE(standing::ended_early(kNowW + 2, kNowW));
    CHECK_FALSE(standing::ended_early(kNowW + 1, kNowW));
}

// ── Rendering ────────────────────────────────────────────────────────────────

namespace {

standing::StoredDay stored(std::string day, std::string user, std::optional<standing::DayRecord> rec) {
    return {{standing::collector_name("app_usage", "foreground"), std::move(day), std::move(user)},
            std::move(rec)};
}

standing::View view_on() {
    standing::View v;
    v.wanted = standing::Wanted{1'800'000'000};
    return v;
}

} // namespace

TEST_CASE("parse_days: 1 and 31 accepted, 0, 32 and text refused", "[session_bridge][standing]") {
    const auto days = [](std::initializer_list<YuzuParam> p) {
        const std::vector<YuzuParam> v{p};
        return standing::parse_days(v);
    };
    CHECK(days({}) == 1);
    CHECK(days({{"days", "1"}}) == 1);
    CHECK(days({{"days", "31"}}) == 31);
    for (const char* bad : {"0", "32", "-1", "+3", "3.5", "x", "", "1 ", "0x5"})
        CHECK_FALSE(days({{"days", bad}}));
    CHECK_FALSE(days({{"days", "2"}, {"days", "3"}}));
    CHECK_FALSE(days({{"other", "2"}}));
    CHECK_FALSE(days({{"days", nullptr}}));
    const auto window = standing::window_days(kMidnight + 5, 3);
    CHECK(window == std::vector<std::string>{"20270116", "20270115", "20270114"});
}

TEST_CASE("render: off and empty is state|off|0 with OK", "[session_bridge][standing]") {
    const auto reply = standing::render({}, {});
    CHECK(reply.lines == std::vector<std::string>{"state|off|0"});
    CHECK(reply.status == YUZU_RESULT_STATUS_OK);
    CHECK(reply.completeness == YUZU_RESULT_COMPLETENESS_FULL);
    CHECK(reply.rc == 0);
    CHECK(reply.provenance.empty());
}

TEST_CASE("render: two users, two days, newest first, seconds floored", "[session_bridge][standing]") {
    standing::DayRecord a, b, c;
    a.ms["foreground|notepad.exe"] = 61'999;
    b.ms["foreground|calc.exe"] = 1000;
    b.ms["unobserved|secure_desktop"] = 5000;
    c.ms["foreground|a\\|b.exe"] = 2000;
    auto view = view_on();
    view.sessions = {{{"app_usage.foreground", 2}, standing::SessionStatus::collecting},
                     {{"app_usage.foreground", 3}, standing::SessionStatus::waiting}};
    const auto reply = standing::render(
        view, {stored("20270114", "uid:502", c), stored("20270115", "uid:502", b),
               stored("20270115", "uid:501", a)});
    CHECK(reply.lines == std::vector<std::string>{
                             "state|on|1800000000",
                             "session|2|collecting",
                             "session|3|waiting",
                             "foreground|2027-01-15|uid:501|notepad.exe|61",
                             "foreground|2027-01-15|uid:502|calc.exe|1",
                             "unobserved|2027-01-15|uid:502|secure_desktop|5",
                             "foreground|2027-01-14|uid:502|a\\|b.exe|2"});
    CHECK(reply.status == YUZU_RESULT_STATUS_OK); // waiting alone does not constrain
    CHECK(reply.completeness == YUZU_RESULT_COMPLETENESS_FULL);
}

TEST_CASE("render: a gap, an unsettled marker, a failed listing or a not_reachable session gives CONSTRAINED/PARTIAL",
          "[session_bridge][standing]") {
    standing::DayRecord gap;
    gap.ms["foreground|a.exe"] = 1000;
    standing::add_gap(gap, standing::GapReason::slice_lost, 42'000);
    standing::add_gap(gap, standing::GapReason::not_collected, 7'000);
    auto reply = standing::render(view_on(), {stored("20270115", "uid:501", gap)});
    CHECK(reply.lines.back() == "gap|2027-01-15|uid:501|not_collected|7");
    CHECK(reply.lines[reply.lines.size() - 2] == "gap|2027-01-15|uid:501|slice_lost|42");
    CHECK(reply.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(reply.provenance == "bridge:rows_limited");

    // A marker with no live run adds its slice to slice_lost; a live one does not.
    standing::DayRecord marked;
    marked.open[4] = kMidnight - 7200;
    reply = standing::render(view_on(), {stored("20270115", "uid:501", marked)});
    CHECK(reply.lines.back() == "gap|2027-01-15|uid:501|slice_lost|300");
    CHECK(reply.status == YUZU_RESULT_STATUS_CONSTRAINED);
    auto live = view_on();
    live.live = {{"20270115", "uid:501", 4}};
    reply = standing::render(live, {stored("20270115", "uid:501", marked)});
    CHECK(reply.status == YUZU_RESULT_STATUS_OK);
    // A slice running for another user's record, or another day's, covers nothing here.
    live.live = {{"20270115", "uid:502", 4}, {"20270114", "uid:501", 4}};
    reply = standing::render(live, {stored("20270115", "uid:501", marked)});
    CHECK(reply.lines.back() == "gap|2027-01-15|uid:501|slice_lost|300");

    // An unreadable record, never an empty answer.
    reply = standing::render(view_on(), {stored("20270115", "uid:501", std::nullopt)});
    CHECK(reply.lines.back() == "gap|2027-01-15|uid:501|unreadable|0");
    CHECK(reply.status == YUZU_RESULT_STATUS_CONSTRAINED);

    // A failed listing, with the provenance the call path already answers.
    auto failed = view_on();
    failed.listing = yuzu::agent::ListingState::unavailable;
    reply = standing::render(failed, {});
    CHECK(reply.lines == std::vector<std::string>{"state|on|1800000000", "listing|unavailable"});
    CHECK(reply.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(reply.provenance == "bridge:sessions_unavailable");
    failed.listing = yuzu::agent::ListingState::too_many;
    reply = standing::render(failed, {});
    CHECK(reply.provenance == "bridge:too_many_sessions");
    CHECK(reply.lines.back() == "listing|too_many");

    // Each session status that means data is missing constrains the answer.
    for (const auto s : {standing::SessionStatus::not_reachable, standing::SessionStatus::user_cap,
                         standing::SessionStatus::store_full, standing::SessionStatus::store_failed}) {
        auto v = view_on();
        v.sessions = {{{"app_usage.foreground", 2}, s}};
        reply = standing::render(v, {});
        CHECK(reply.status == YUZU_RESULT_STATUS_CONSTRAINED);
        CHECK(reply.provenance == "bridge:rows_limited");
        CHECK(reply.lines.back() == "session|2|" + std::string{standing::name_of(s)});
    }
    // A switched-off collector shows no sessions.
    standing::View off;
    off.sessions = {{{"app_usage.foreground", 2}, standing::SessionStatus::not_reachable}};
    reply = standing::render(off, {});
    CHECK(reply.lines == std::vector<std::string>{"state|off|0"});
    CHECK(reply.status == YUZU_RESULT_STATUS_OK);
}

TEST_CASE("render: the 4097th row caps the answer", "[session_bridge][standing]") {
    // 16 users on one day, 256 subjects each, and the state row: 4097 rows, one over.
    std::vector<standing::StoredDay> days;
    for (int u = 0; u < 16; ++u) {
        standing::DayRecord rec;
        for (std::size_t i = 0; i < standing::kMaxSubjectsPerUserDay; ++i)
            rec.ms["foreground|app" + std::to_string(i)] = 1000;
        days.push_back(stored("20270115", "uid:" + std::to_string(500 + u), rec));
    }
    auto reply = standing::render(view_on(), days);
    CHECK(reply.lines.size() == standing::kMaxResultRows);
    CHECK(reply.status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(reply.provenance == "bridge:result_capped");
    CHECK(reply.lines.back() == "constrained|result_capped");
    // With one row fewer the state row and the rest are exactly 4096: whole, not capped.
    days.back().rec->ms.erase(days.back().rec->ms.begin());
    reply = standing::render(view_on(), days);
    CHECK(reply.lines.size() == standing::kMaxResultRows);
    CHECK(reply.status == YUZU_RESULT_STATUS_OK);
    days.back().rec->ms.erase(days.back().rec->ms.begin());
    reply = standing::render(view_on(), days);
    CHECK(reply.lines.size() == standing::kMaxResultRows - 1);
    CHECK(reply.status == YUZU_RESULT_STATUS_OK);
}

// ── Write admission ──────────────────────────────────────────────────────────

namespace {

const std::string kName = "app_usage.foreground";

std::string key_of(const std::string& day, const std::string& user) {
    return standing::usage_key(kName, day, user);
}

void put(standing::UsageIndex& index, std::uint64_t& total, const std::string& day,
         const std::string& user, std::size_t bytes) {
    const auto key = key_of(day, user);
    total = total - (index.contains(key) ? index.at(key).bytes : 0) + bytes;
    index[key] = {*standing::parse_usage_key(key), bytes};
}

standing::Admit admit(const standing::UsageIndex& index, std::uint64_t total, const std::string& day,
                      const std::string& user, std::size_t bytes) {
    const auto key = key_of(day, user);
    return standing::admit_write(index, total, *standing::parse_usage_key(key), key, bytes);
}

} // namespace

TEST_CASE("admit_write: record cap, 33rd user of a day and total over 16 MiB each refused",
          "[session_bridge][standing]") {
    standing::UsageIndex index;
    std::uint64_t total = 0;
    CHECK(admit(index, total, "20270115", "uid:501", 1000) == standing::Admit::ok);
    CHECK(admit(index, total, "20270115", "uid:501", standing::kMaxDayRecordBytes) == standing::Admit::ok);
    CHECK(admit(index, total, "20270115", "uid:501", standing::kMaxDayRecordBytes + 1) ==
          standing::Admit::record_cap);

    for (std::size_t u = 0; u < standing::kMaxUsersPerDay; ++u)
        put(index, total, "20270115", "uid:" + std::to_string(500 + u), 1000);
    CHECK(admit(index, total, "20270115", "uid:999", 1000) == standing::Admit::user_cap);
    // The 32 keep writing, another day is another count, and another collector is its own count.
    CHECK(admit(index, total, "20270115", "uid:500", 2000) == standing::Admit::ok);
    CHECK(admit(index, total, "20270116", "uid:999", 1000) == standing::Admit::ok);
    const auto other = standing::usage_key("app_usage.other", "20270115", "uid:999");
    CHECK(standing::admit_write(index, total, *standing::parse_usage_key(other), other, 1000) ==
          standing::Admit::ok);
}

TEST_CASE("admit_write: a write at the cap edge admitted and the next refused; a shrinking write always admitted",
          "[session_bridge][standing]") {
    standing::UsageIndex index;
    std::uint64_t total = 0;
    put(index, total, "20270115", "uid:501", 1000);
    // Bytes that are in the store but name nothing the index knows still count toward the total.
    total += standing::kMaxUsageBytes - 1000 - 5000;
    CHECK(admit(index, total, "20270115", "uid:501", 6000) == standing::Admit::ok); // total == cap
    CHECK(admit(index, total, "20270115", "uid:501", 6001) == standing::Admit::store_full);
    CHECK(admit(index, total, "20270115", "uid:502", 5000) == standing::Admit::ok);
    CHECK(admit(index, total, "20270115", "uid:502", 5001) == standing::Admit::store_full);

    // At the cap, a write that does not grow its record is still taken.
    put(index, total, "20270115", "uid:501", 6000);
    CHECK(total == standing::kMaxUsageBytes);
    CHECK(admit(index, total, "20270115", "uid:501", 6000) == standing::Admit::ok);
    CHECK(admit(index, total, "20270115", "uid:501", 10) == standing::Admit::ok);
    CHECK(admit(index, total, "20270115", "uid:501", 6001) == standing::Admit::store_full);
}

TEST_CASE("held folds: 64 at most, a run that already holds one replaces it", "[session_bridge][standing]") {
    standing::Held held;
    for (std::uint32_t i = 0; i < standing::kMaxHeldFolds; ++i) {
        const standing::RunKey key{"a.b", i};
        REQUIRE(standing::can_hold(held, key));
        held[key] = {1, 0};
    }
    CHECK_FALSE(standing::can_hold(held, {"a.b", 64})); // the 65th is dropped and counted
    CHECK_FALSE(standing::can_hold(held, {"c.d", 0}));  // one table for every collector
    CHECK(standing::can_hold(held, {"a.b", 5}));        // its own entry is replaced, not added
}

TEST_CASE("is_overdue: a live slice past its end by the grace and not yet told to stop",
          "[session_bridge][standing]") {
    standing::RunState run;
    run.live = true;
    run.slice_end_w = 1000;
    CHECK_FALSE(standing::is_overdue(run, 1009, 10));
    CHECK(standing::is_overdue(run, 1010, 10));
    run.cancel_sent = true; // already told: the stop grace is the bridge thread's to enforce
    CHECK_FALSE(standing::is_overdue(run, 5000, 10));
    run.cancel_sent = false;
    run.live = false;
    CHECK_FALSE(standing::is_overdue(run, 5000, 10));
}

TEST_CASE("add_gap: no time, no row", "[session_bridge][standing]") {
    standing::DayRecord rec;
    standing::add_gap(rec, standing::GapReason::slice_lost, 0);
    CHECK(rec.gaps.empty());
}

TEST_CASE("plan_runs: a collector that is switched off starts nothing, whatever its backoff",
          "[session_bridge][standing]") {
    standing::Runs runs;
    runs[{"a.b", 1}].next_attempt_at = 100; // a failed start, waiting
    const std::vector<yuzu::agent::SessionTarget> targets{{1, "CORP\\u", "S-1-5-21-1-2-3-1001"}};
    const auto plan = standing::plan_runs({}, targets, runs, {}, {}, 200);
    CHECK(plan.starts.empty());
    CHECK(plan.stops.empty()); // nothing live to stop
    CHECK(plan.sessions.empty());
}
