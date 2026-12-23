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
