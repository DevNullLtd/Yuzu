/**
 * test_file_search_job_rules.cpp -- fixture vectors for the pure rules of a fleet file-search job:
 * states and transitions, the job-creation confirmation, the trial cohort, admission, the
 * stored-answer reader and the device and trial steps. No process, clock or store.
 */

#include "file_search_job_rules.hpp"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <string_view>
#include <vector>

using namespace yuzu::server::file_search_job;

namespace {

const std::string kMatch = "match|/data/x.txt|file|-|1|2|user";

std::string trailer(std::string_view status, std::string_view reason = "none") {
    return "search|" + std::string(status) + "|" + std::string(reason) +
           "|-|seq=1|q=00000000|links_skipped=0";
}

SliceAnswer judge(std::vector<std::string> rows, bool terminal = true, bool saturated = false,
                  std::int64_t waited_ms = 0) {
    SliceRead read;
    read.rows = std::move(rows);
    read.transport_terminal = terminal;
    read.saturated = saturated;
    return read_slice_answer(read, waited_ms);
}

DeviceView in_flight(std::string cursor = {}, int stalls = 0, int restarts = 0,
                     std::string reason = {}, int busy = 0) {
    return {DeviceState::in_flight, std::move(cursor), stalls, restarts, std::move(reason), busy};
}

/// The view the store would hold after `step`.
DeviceView stored(const DeviceStep& s) {
    return {s.next_state, s.cursor, s.stalls, s.restarts, s.reason, s.busy};
}

SliceAnswer answer_of(SliceOutcome outcome, std::string reason = "none", std::string cursor = {}) {
    SliceAnswer a;
    a.outcome = outcome;
    a.reason = std::move(reason);
    a.cursor = std::move(cursor);
    return a;
}

/// The stored view of one device, nothing stored at first, after `answers` in order; it is claimed
/// before each one.
DeviceView view_after(const std::vector<SliceAnswer>& answers) {
    DeviceView view;
    for (const SliceAnswer& answer : answers) {
        if (view.state == DeviceState::pending)
            view.state = DeviceState::in_flight;
        const auto step = next_device_step(view, answer);
        REQUIRE(step);
        view = stored(*step);
    }
    return view;
}

std::vector<std::string> numbered(std::size_t n) {
    std::vector<std::string> ids;
    for (std::size_t i = 0; i < n; ++i)
        ids.push_back("agent-" + std::to_string(1000 + i));
    return ids;
}

void check_unknown(const SliceAnswer& a, std::string_view reason) {
    CHECK(a.outcome == SliceOutcome::unknown);
    CHECK(a.reason == reason);
    CHECK(a.matches.empty());
}

} // namespace

TEST_CASE("the tick budget is spent at its length and not before", "[file_search_job]") {
    // Zero is a valid reading of a monotonic clock, so a start of zero spends nothing early.
    CHECK_FALSE(tick_budget_spent(0, 0));
    CHECK_FALSE(tick_budget_spent(0, kTickBudgetMs - 1));
    CHECK(tick_budget_spent(0, kTickBudgetMs));
    CHECK(tick_budget_spent(0, kTickBudgetMs + 1));
    CHECK_FALSE(tick_budget_spent(7'000, 7'000 + kTickBudgetMs - 1));
    CHECK(tick_budget_spent(7'000, 7'000 + kTickBudgetMs));
}

TEST_CASE("state tokens round-trip and refuse anything else", "[file_search_job]") {
    // The store's status CHECK and the runner's string comparisons depend on these spellings.
    CHECK(to_token(JobStatus::canary) == "canary");
    CHECK(to_token(JobStatus::running) == "running");
    CHECK(to_token(JobStatus::complete) == "complete");
    CHECK(to_token(JobStatus::failed) == "failed");
    CHECK(to_token(JobStatus::cancelled) == "cancelled");
    const std::vector<std::string_view> devices{"pending", "in_flight", "done",
                                                "capped",  "unknown",   "failed"};
    for (std::size_t i = 0; i < devices.size(); ++i) {
        CHECK(to_token(kDeviceStates[i]) == devices[i]);
        CHECK(device_state_from_token(devices[i]) == kDeviceStates[i]);
    }
    CHECK_FALSE(device_state_from_token("Done").has_value());
}

TEST_CASE("a terminal device takes no step", "[file_search_job]") {
    for (const DeviceState from : kDeviceStates) {
        if (!is_terminal(from))
            continue;
        DeviceView view = in_flight();
        view.state = from;
        CHECK_FALSE(next_device_step(view, answer_of(SliceOutcome::ok)).has_value());
    }
}

TEST_CASE("job creation asks for confirmation only above the threshold", "[file_search_job]") {
    for (const bool confirm : {false, true}) {
        CHECK(decide_create(0, confirm) == CreateDecision::empty_targets);
        CHECK(decide_create(1, confirm) == CreateDecision::ok);
        CHECK(decide_create(100, confirm) == CreateDecision::ok);
    }
    CHECK(decide_create(101, false) == CreateDecision::confirmation_required);
    CHECK(decide_create(101, true) == CreateDecision::ok);
    CHECK(to_token(CreateDecision::empty_targets) == "empty_targets");
    CHECK(to_token(CreateDecision::confirmation_required) == "confirmation_required");
}

TEST_CASE("targets are sorted, de-duplicated and never empty", "[file_search_job]") {
    CHECK(normalize_targets({"c", "", "a", "c", "b", ""}) ==
          std::vector<std::string>{"a", "b", "c"});
    CHECK(normalize_targets({"", ""}).empty());

    auto ids = numbered(100);
    ids.push_back(ids.front());
    REQUIRE(ids.size() == 101);
    const auto targets = normalize_targets(ids);
    CHECK(targets.size() == 100);
    CHECK(decide_create(targets.size(), false) == CreateDecision::ok);
}

TEST_CASE("the trial cohort is the first five, and a small job starts running",
          "[file_search_job]") {
    const auto ids = numbered(8);
    CHECK(canary_cohort(ids) == std::vector<std::string>(ids.begin(), ids.begin() + 5));
    const auto few = numbered(3);
    CHECK(canary_cohort(few) == few);
    CHECK(initial_job_status(5) == JobStatus::running);
    CHECK(initial_job_status(6) == JobStatus::canary);
}

TEST_CASE("admission fills only what the budget has free", "[file_search_job]") {
    CHECK(slices_to_admit(0, 500, 100) == 100);
    CHECK(slices_to_admit(97, 500, 100) == 3);
    CHECK(slices_to_admit(10, 4, 100) == 4);
    CHECK(slices_to_admit(100, 4, 100) == 0);
    CHECK(slices_to_admit(130, 4, 100) == 0);
    CHECK(slice_execution_id("j1", "a1", 7) == "fsjob-j1-a1-7");
}

TEST_CASE("chunks assemble in id order, one row per line", "[file_search_job]") {
    const std::string tail = trailer("ok");
    const std::vector<StoredChunk> chunks{
        {30, 1, tail}, {10, 0, "match|a\nmatch|b\n\n"}, {20, 0, "match|c"}, {25, 0, ""}};
    const SliceRead read = assemble_answer(chunks, true, false);
    CHECK(read.rows == std::vector<std::string>{"match|a", "match|b", "match|c", tail});
    CHECK(read.transport_terminal);
    CHECK_FALSE(read.saturated);
    CHECK(assemble_answer({}, false, true).saturated);
}

TEST_CASE("a trailer-terminated answer is read whole, with no match cap", "[file_search_job]") {
    std::vector<std::string> rows;
    for (int i = 0; i < 75; ++i)
        rows.push_back("match|/f" + std::to_string(i) + "|file|-|1|2|system");
    const auto matches = rows;
    rows.push_back("coverage|complete|slices=1");
    rows.push_back("cursor|tok.en");
    rows.push_back(trailer("ok"));

    const SliceAnswer a = judge(rows);
    CHECK(a.outcome == SliceOutcome::ok);
    CHECK(a.reason == "none");
    CHECK(a.cursor == "tok.en");
    CHECK(a.matches == matches);
    CHECK(a.coverage_complete);

    CHECK_FALSE(judge({"coverage|partial|slices=1", trailer("ok")}).coverage_complete);
    CHECK(judge({trailer("busy", "device_busy")}).outcome == SliceOutcome::busy);
    CHECK(judge({trailer("invalid", "bad_cursor")}).reason == "bad_cursor");
    CHECK(judge({trailer("failed", "timed_out")}).outcome == SliceOutcome::failed);
}

TEST_CASE("stored matches with a terminal status and no trailer are unknown (#8470)",
          "[file_search_job]") {
    check_unknown(judge({kMatch, kMatch}), "no_search_row");
    check_unknown(judge({kMatch, "coverage|complete|slices=1", "cursor|t"}), "no_search_row");
    check_unknown(judge({}), "no_search_row");
    check_unknown(judge({"search|ok"}), "no_search_row");
    check_unknown(judge({"search|ok|none"}), "no_search_row");
    check_unknown(judge({trailer("sideways")}), "no_search_row");
}

TEST_CASE("a trailer that is not the last row is unknown", "[file_search_job]") {
    check_unknown(judge({trailer("ok"), kMatch}), "no_search_row");
}

TEST_CASE("an answer the server cut is unknown", "[file_search_job]") {
    for (const std::string_view marker : {kServerTruncationMarker, kServerRowCapMarker}) {
        // As the store appends it: on its own line after the cut or newest retained output.
        const std::string cut = kMatch + "\n" + std::string(marker);
        const std::string tail = trailer("ok");
        const std::vector<StoredChunk> before_trailer{{1, 0, cut}, {2, 1, tail}};
        check_unknown(read_slice_answer(assemble_answer(before_trailer, true, false), 0),
                      "answer_too_large");
        // The server's cut is judged before the trailer, so the marker as the last row, or as the
        // only row, is still the server's cut and not a missing trailer (#9240).
        check_unknown(judge({trailer("ok"), std::string(marker)}), "answer_too_large");
        check_unknown(judge({std::string(marker)}), "answer_too_large");
    }
    // A file merely named like a marker sits mid-row and changes nothing.
    const std::string named = "match|/tmp/" + std::string(kServerRowCapMarker) + "|file|-|1|2|user";
    CHECK(judge({named, trailer("ok")}).outcome == SliceOutcome::ok);
}

TEST_CASE("an answer still streaming is pending, then reads once complete (R9)",
          "[file_search_job]") {
    for (const auto& rows : {std::vector<std::string>{}, std::vector<std::string>{kMatch},
                             std::vector<std::string>{kMatch, trailer("ok")}}) {
        const SliceAnswer a = judge(rows, false, false, kSliceAnswerTimeoutMs - 1);
        CHECK(a.outcome == SliceOutcome::pending);
        CHECK_FALSE(next_device_step(in_flight("c", 2), a).has_value());
    }
    // Saturation does not judge a streaming answer early either.
    CHECK(judge({kMatch}, false, true, 0).outcome == SliceOutcome::pending);

    const SliceAnswer later = judge({kMatch, trailer("ok")}, true, false, 5'000);
    CHECK(later.outcome == SliceOutcome::ok);
    CHECK(later.matches == std::vector<std::string>{kMatch});
}

TEST_CASE("an answer unfinished after the wait is unknown", "[file_search_job]") {
    check_unknown(judge({kMatch, trailer("ok")}, false, false, kSliceAnswerTimeoutMs),
                  "answer_timeout");
    check_unknown(judge({}, false, true, kSliceAnswerTimeoutMs + 1), "answer_timeout");
}

TEST_CASE("a saturated read is unknown even with a trailer last (R3)", "[file_search_job]") {
    check_unknown(judge({kMatch, trailer("ok")}, true, true), "answer_too_large");
}

TEST_CASE("ok answers continue on a cursor and finish without one", "[file_search_job]") {
    const auto more =
        next_device_step(in_flight("old", 2, 1), answer_of(SliceOutcome::ok, "none", "new"));
    REQUIRE(more);
    CHECK(more->next_state == DeviceState::pending);
    CHECK(more->cursor == "new");
    CHECK(more->stalls == 0);
    CHECK(more->restarts == 1);

    for (const bool complete : {true, false}) {
        SliceAnswer last = answer_of(SliceOutcome::ok);
        last.coverage_complete = complete;
        const auto done = next_device_step(in_flight("old"), last);
        REQUIRE(done);
        CHECK(done->next_state == DeviceState::done);
        CHECK(done->cursor.empty());
        CHECK(done->coverage == (complete ? "complete" : "partial"));
    }
}

TEST_CASE("busy retries the same cursor without a stall", "[file_search_job]") {
    const auto step =
        next_device_step(in_flight("c", 2), answer_of(SliceOutcome::busy, "device_busy"));
    REQUIRE(step);
    CHECK(step->next_state == DeviceState::pending);
    CHECK(step->cursor == "c");
    CHECK(step->stalls == 2);
    CHECK(step->reason == "device_busy");
}

TEST_CASE("the 120th busy answer in a row ends the device, and any other answer resets the count",
          "[file_search_job]") {
    const SliceAnswer busy = answer_of(SliceOutcome::busy, "device_busy");
    DeviceView view = in_flight("c");
    for (int n = 1; n < kMaxDeviceBusy; ++n) {
        const auto step = next_device_step(view, busy);
        REQUIRE(step);
        REQUIRE(step->next_state == DeviceState::pending);
        CHECK(step->busy == n);
        CHECK(step->stalls == 0);
        CHECK(step->cursor == "c");
        view = stored(*step);
        view.state = DeviceState::in_flight;
    }
    REQUIRE(view.busy == kMaxDeviceBusy - 1);

    // The 119th busy answer left it pending; a different answer starts the count again.
    const auto other = next_device_step(view, answer_of(SliceOutcome::unknown, "answer_timeout"));
    REQUIRE(other);
    CHECK(other->busy == 0);
    CHECK(other->next_state == DeviceState::pending);
    const auto ok = next_device_step(view, answer_of(SliceOutcome::ok, "none", "d"));
    REQUIRE(ok);
    CHECK(ok->busy == 0);
    const auto restart = next_device_step(in_flight("c", 0, 0, "", 119),
                                          answer_of(SliceOutcome::invalid, "bad_cursor"));
    REQUIRE(restart);
    CHECK(restart->busy == 0);

    const auto last = next_device_step(view, busy);
    REQUIRE(last);
    CHECK(last->next_state == DeviceState::unknown);
    CHECK(last->reason == kReasonBusyLimit);
    CHECK(last->busy == kMaxDeviceBusy);
    CHECK(last->cursor == "c");
    CHECK(last->stalls == 0);
}

TEST_CASE("a match row over the byte bound makes the answer unknown, nothing read",
          "[file_search_job]") {
    // The bound and the token are the literals the column CHECK and the reader contract spell.
    CHECK(kMaxMatchRowBytes == 196'608u);
    CHECK(kReasonMatchRowTooLarge == "match_row_too_large");

    const std::string prefix = "match|";
    const auto row_of = [&](std::size_t bytes) {
        return prefix + std::string(bytes - prefix.size(), 'x');
    };
    const std::string over = row_of(kMaxMatchRowBytes + 1);
    const std::string exact = row_of(kMaxMatchRowBytes);

    // No match and no cursor is read out of an answer that holds one: the match and the cursor
    // rows sit before the over-bound row, so each is already read when the row is reached.
    const SliceAnswer refused = judge({kMatch, "cursor|c", over, trailer("ok")});
    check_unknown(refused, "match_row_too_large");
    CHECK(refused.cursor.empty());
    const SliceAnswer kept = judge({exact, "cursor|c", trailer("ok")});
    CHECK(kept.outcome == SliceOutcome::ok);
    CHECK(kept.matches == std::vector<std::string>{exact});
    CHECK(kept.cursor == "c");

    // Only a match row is judged: a long row of another kind changes nothing.
    const std::string gap = "gap|" + std::string(kMaxMatchRowBytes + 1, 'x');
    CHECK(judge({gap, trailer("ok")}).outcome == SliceOutcome::ok);

    // The server's cut and a missing trailer are judged first.
    check_unknown(judge({over, std::string(kServerTruncationMarker)}), "answer_too_large");
    check_unknown(judge({over, trailer("ok")}, true, true), "answer_too_large");
    check_unknown(judge({over}), "no_search_row");

    // The device counts a stall; the third ends it `unknown` with this reason.
    const SliceAnswer too_large = judge({over, trailer("ok")});
    DeviceView view = in_flight("c");
    for (int stall = 1; stall <= kMaxDeviceStalls; ++stall) {
        const auto step = next_device_step(view, too_large);
        REQUIRE(step);
        CHECK(step->stalls == stall);
        CHECK(step->next_state ==
              (stall < kMaxDeviceStalls ? DeviceState::pending : DeviceState::unknown));
        view = stored(*step);
        view.state = DeviceState::in_flight;
    }
    CHECK(view.reason == "match_row_too_large");
}

TEST_CASE("an ok answer that returns the cursor it was sent is a stall, not progress",
          "[file_search_job]") {
    const SliceAnswer same = answer_of(SliceOutcome::ok, "none", "c");
    DeviceView view = in_flight("c");
    for (int stall = 1; stall <= kMaxDeviceStalls; ++stall) {
        const auto step = next_device_step(view, same);
        REQUIRE(step);
        CHECK(step->stalls == stall);
        CHECK(step->cursor == "c");
        CHECK(step->reason == kReasonCursorNotAdvancing);
        CHECK(step->coverage.empty());
        CHECK(step->next_state ==
              (stall < kMaxDeviceStalls ? DeviceState::pending : DeviceState::unknown));
        view = stored(*step);
        view.state = DeviceState::in_flight;
    }

    // A cursor that moved is progress and resets the count; so is the first page, which was sent no
    // cursor, and a final answer, which carries none.
    const auto moved =
        next_device_step(in_flight("c", 2), answer_of(SliceOutcome::ok, "none", "d"));
    REQUIRE(moved);
    CHECK(moved->next_state == DeviceState::pending);
    CHECK(moved->stalls == 0);
    CHECK(moved->cursor == "d");
    const auto first = next_device_step(in_flight(), same);
    REQUIRE(first);
    CHECK(first->stalls == 0);
    CHECK(first->cursor == "c");
    const auto done = next_device_step(in_flight("c", 2), answer_of(SliceOutcome::ok));
    REQUIRE(done);
    CHECK(done->next_state == DeviceState::done);
}

TEST_CASE("the third stall ends the device, and progress resets the count", "[file_search_job]") {
    for (const SliceOutcome outcome : {SliceOutcome::unknown, SliceOutcome::failed}) {
        DeviceView view = in_flight("c");
        for (int stall = 1; stall <= kMaxDeviceStalls; ++stall) {
            const auto step = next_device_step(view, answer_of(outcome, "answer_timeout"));
            REQUIRE(step);
            CHECK(step->stalls == stall);
            CHECK(step->cursor == "c");
            if (stall < kMaxDeviceStalls) {
                CHECK(step->next_state == DeviceState::pending);
            } else {
                CHECK(step->next_state == (outcome == SliceOutcome::unknown ? DeviceState::unknown
                                                                            : DeviceState::failed));
                CHECK(step->reason == "answer_timeout");
            }
            view = stored(*step);
            view.state = DeviceState::in_flight;
        }
    }
    const auto progressed =
        next_device_step(in_flight("c", 2), answer_of(SliceOutcome::ok, "none", "d"));
    REQUIRE(progressed);
    CHECK(progressed->stalls == 0);
    const auto after = next_device_step(in_flight("d", progressed->stalls),
                                        answer_of(SliceOutcome::unknown, "no_search_row"));
    REQUIRE(after);
    CHECK(after->next_state == DeviceState::pending);
}

TEST_CASE("bad_cursor restarts once, then fails", "[file_search_job]") {
    const SliceAnswer bad = answer_of(SliceOutcome::invalid, "bad_cursor");
    const auto reset = next_device_step(in_flight("c"), bad);
    REQUIRE(reset);
    CHECK(reset->next_state == DeviceState::pending);
    CHECK(reset->cursor.empty());
    CHECK(reset->restarts == 1);

    const auto again = next_device_step(in_flight("d", 0, reset->restarts), bad);
    REQUIRE(again);
    CHECK(again->next_state == DeviceState::failed);
    CHECK(again->reason == "bad_cursor");

    const auto other =
        next_device_step(in_flight(), answer_of(SliceOutcome::invalid, "root_not_found"));
    REQUIRE(other);
    CHECK(other->next_state == DeviceState::failed);
    CHECK(other->reason == "root_not_found");

    // No cursor stored: nothing to clear, so no restart is counted and nothing reads as answered.
    const auto uncursored = next_device_step(in_flight(), bad);
    REQUIRE(uncursored);
    CHECK(uncursored->next_state == DeviceState::failed);
    CHECK(uncursored->reason == "bad_cursor");
    CHECK(uncursored->restarts == 0);
    CHECK_FALSE(has_answered(stored(*uncursored)));
}

TEST_CASE("the trial passes, fails or waits", "[file_search_job]") {
    const SliceAnswer page = answer_of(SliceOutcome::ok, "none", "c");
    const SliceAnswer busy = answer_of(SliceOutcome::busy, "device_busy");
    const SliceAnswer timeout = answer_of(SliceOutcome::unknown, "answer_timeout");
    const SliceAnswer bad = answer_of(SliceOutcome::invalid, "bad_cursor");
    const SliceAnswer crash = answer_of(SliceOutcome::failed, "internal_error");

    const DeviceView waiting{};
    const DeviceView paged = view_after({page});
    const DeviceView finished = view_after({answer_of(SliceOutcome::ok)});
    REQUIRE(finished.state == DeviceState::done);
    const DeviceView busy_only = view_after({busy});
    const DeviceView stalled_out = view_after({timeout, timeout, timeout});
    REQUIRE(stalled_out.state == DeviceState::unknown);
    const DeviceView refused = view_after({answer_of(SliceOutcome::invalid, "pattern_too_long")});
    REQUIRE(refused.state == DeviceState::failed);
    const DeviceView no_root = view_after({answer_of(SliceOutcome::invalid, "root_not_found")});
    REQUIRE(no_root.state == DeviceState::failed);
    REQUIRE_FALSE(has_answered(no_root));

    const CanaryVerdict hold{CanaryAction::hold, {}};
    const CanaryVerdict running{CanaryAction::running, {}};
    const CanaryVerdict silent{CanaryAction::fail, "canary_no_answer"};
    const CanaryVerdict too_long{CanaryAction::fail, "pattern_too_long"};
    const CanaryVerdict no_such_root{CanaryAction::fail, "root_not_found"};
    struct Row {
        std::vector<DeviceView> views;
        CanaryVerdict open;   ///< window not passed
        CanaryVerdict closed; ///< window passed
    };
    const std::vector<Row> table{
        {{finished, paged}, running, running},     {{}, hold, hold},
        {{finished, waiting}, hold, running},      {{waiting, waiting}, hold, silent},
        {{busy_only, busy_only}, hold, silent},    {{busy_only, finished}, hold, running},
        {{stalled_out, waiting}, hold, silent},    {{stalled_out, finished}, hold, running},
        {{finished, refused}, too_long, too_long}, {{waiting, refused}, too_long, too_long},
        // Owner ruling 2026-12-06 (#9235): a missing root fails its device, not the job, until
        // every trial device has it.
        {{finished, no_root}, running, running},   {{no_root, no_root}, no_such_root, no_such_root},
        {{waiting, no_root}, hold, silent},        {{busy_only, no_root}, hold, silent},
        {{paged, no_root, waiting}, hold, running},
        {{no_root, refused}, too_long, too_long},
    };
    for (std::size_t i = 0; i < table.size(); ++i) {
        for (const bool window_passed : {false, true}) {
            INFO("row " << i << ", window passed " << window_passed);
            const CanaryVerdict& want = window_passed ? table[i].closed : table[i].open;
            const CanaryVerdict got = canary_verdict(table[i].views, window_passed);
            CHECK(got.action == want.action);
            CHECK(got.reason == want.reason);
        }
    }

    const auto verdict = [](const DeviceView& only, bool window_passed) {
        return canary_verdict(std::vector<DeviceView>{only}, window_passed);
    };
    // Failing by stalls is not a refusal: the device's own reason does not fail the job.
    const DeviceView broken = view_after({crash, crash, crash});
    REQUIRE(broken.state == DeviceState::failed);
    CHECK(verdict(broken, true).action == CanaryAction::fail);
    CHECK(verdict(broken, true).reason == "canary_no_answer");

    // An ok answer still counts after the device ends by later stalls.
    const DeviceView went_quiet = view_after({page, timeout, timeout, timeout});
    REQUIRE(went_quiet.state == DeviceState::unknown);
    CHECK(verdict(went_quiet, false).action == CanaryAction::running);

    // A second refused cursor fails the device, not the job.
    const DeviceView twice_refused = view_after({page, bad, page, bad});
    REQUIRE(twice_refused.state == DeviceState::failed);
    CHECK(verdict(twice_refused, false).action == CanaryAction::running);
}

TEST_CASE("an answered device is told from the stored columns and never forgotten",
          "[file_search_job]") {
    const std::vector<SliceAnswer> answers{
        answer_of(SliceOutcome::ok),
        answer_of(SliceOutcome::ok, "none", "next"),
        answer_of(SliceOutcome::busy, "device_busy"),
        answer_of(SliceOutcome::unknown, "answer_timeout"),
        answer_of(SliceOutcome::failed, "timed_out"),
        answer_of(SliceOutcome::invalid, "bad_cursor"),
        answer_of(SliceOutcome::invalid, "root_not_found"),
    };
    constexpr int kDepth = 5;
    std::size_t sequences = 1;
    for (int i = 0; i < kDepth; ++i)
        sequences *= answers.size();

    for (std::size_t n = 0; n < sequences; ++n) {
        DeviceView view = in_flight();
        bool ok_seen = false;
        std::size_t pick = n;
        for (int depth = 0; depth < kDepth; ++depth, pick /= answers.size()) {
            const SliceAnswer& answer = answers[pick % answers.size()];
            const auto step = next_device_step(view, answer);
            if (!step)
                break; // terminal: nothing more is recorded
            ok_seen = ok_seen || answer.outcome == SliceOutcome::ok;
            view = stored(*step);
            INFO("sequence " << n << ", step " << depth);
            REQUIRE(has_answered(view) == ok_seen);
            if (view.state == DeviceState::pending)
                view.state = DeviceState::in_flight; // claimed again
        }
    }

    DeviceView capped = in_flight();
    capped.state = DeviceState::capped; // the store's decision, from rows the device returned
    CHECK(has_answered(capped));
}

TEST_CASE("validate_spec accepts the plugin's kinds tokens and an empty kinds, and refuses any other",
          "[file_search_job]") {
    for (const std::string_view kinds : {"", "files", "directories", "both"})
        CHECK(validate_spec("/srv", "*.log", kinds) == SpecDecision::ok);
    for (const std::string_view kinds : {"file", "Files", "all", " files", "files ", "directories,files"})
        CHECK(validate_spec("/srv", "*.log", kinds) == SpecDecision::invalid_kinds);
}

TEST_CASE("validate_spec bounds the root: non-empty, at most 4,096 bytes, plain text",
          "[file_search_job]") {
    CHECK(kMaxRootBytes == 4096);
    CHECK(validate_spec("", "*.log", "") == SpecDecision::invalid_root);
    CHECK(validate_spec(std::string(4096, 'a'), "*.log", "") == SpecDecision::ok);
    CHECK(validate_spec(std::string(4097, 'a'), "*.log", "") == SpecDecision::invalid_root);
    CHECK(validate_spec(std::string("/sr\0v", 5), "*.log", "") == SpecDecision::invalid_root);
    CHECK(validate_spec("/sr\x1f" "v", "*.log", "") == SpecDecision::invalid_root);
    CHECK(validate_spec("/sr\x7f" "v", "*.log", "") == SpecDecision::invalid_root);
    CHECK(validate_spec("/sr\nv", "*.log", "") == SpecDecision::invalid_root);
    // UTF-8 bytes (all above 0x7F) are plain text; the byte count is what the cap measures.
    CHECK(validate_spec("/srv/caf\xc3\xa9", "*.log", "") == SpecDecision::ok);
    CHECK(validate_spec(std::string(2049, '\xc3') + std::string(2048, 'a'), "*.log", "") ==
          SpecDecision::invalid_root);
}

TEST_CASE("validate_spec accepts the all-volumes root and a volume-label root", "[file_search_job]") {
    // The agent is the authority for what a root means; the server holds only the shape.
    CHECK(validate_spec("*", "*.log", "") == SpecDecision::ok);
    CHECK(validate_spec("*", "*.log", "files") == SpecDecision::ok);
    CHECK(validate_spec("/C:", "*.log", "") == SpecDecision::ok);
    CHECK(validate_spec("/", "*.log", "") == SpecDecision::ok);
}

TEST_CASE("validate_spec bounds the pattern: non-empty, at most 128 bytes, plain text",
          "[file_search_job]") {
    CHECK(kMaxPatternBytes == 128);
    CHECK(validate_spec("/srv", "", "") == SpecDecision::invalid_pattern);
    CHECK(validate_spec("/srv", std::string(128, 'a'), "") == SpecDecision::ok);
    CHECK(validate_spec("/srv", std::string(129, 'a'), "") == SpecDecision::invalid_pattern);
    CHECK(validate_spec("/srv", std::string("*.l\0g", 5), "") == SpecDecision::invalid_pattern);
    CHECK(validate_spec("/srv", "*.l\x01g", "") == SpecDecision::invalid_pattern);
}

TEST_CASE("validate_spec names the first defect in the order root, pattern, kinds",
          "[file_search_job]") {
    CHECK(validate_spec("", "", "nope") == SpecDecision::invalid_root);
    CHECK(validate_spec("/srv", "", "nope") == SpecDecision::invalid_pattern);
    CHECK(validate_spec("/srv", "*.log", "nope") == SpecDecision::invalid_kinds);
    CHECK(to_token(SpecDecision::invalid_root) == "invalid_root");
    CHECK(to_token(SpecDecision::invalid_pattern) == "invalid_pattern");
    CHECK(to_token(SpecDecision::invalid_kinds) == "invalid_kinds");
}

TEST_CASE("approval_subject is equal for equal inputs and differs when any input differs",
          "[file_search_job]") {
    const std::string digest(64, 'a');
    const std::string base = approval_subject("/srv", "*.log", "files", 3, digest);
    CHECK(base == approval_subject("/srv", "*.log", "files", 3, digest));
    CHECK(base != approval_subject("/srv2", "*.log", "files", 3, digest));
    CHECK(base != approval_subject("/srv", "*.txt", "files", 3, digest));
    CHECK(base != approval_subject("/srv", "*.log", "both", 3, digest));
    CHECK(base != approval_subject("/srv", "*.log", "files", 4, digest));
    CHECK(base != approval_subject("/srv", "*.log", "files", 3, std::string(64, 'b')));
}

TEST_CASE("approval_subject length prefixes keep one text split two ways distinct",
          "[file_search_job]") {
    const std::string digest(64, 'c');
    CHECK(approval_subject("a", "bc", "files", 1, digest) !=
          approval_subject("ab", "c", "files", 1, digest));
    CHECK(approval_subject("/s", "p", "", 1, digest) != approval_subject("/s", "", "p", 1, digest));
    // A value that holds the format's own separators cannot pass for the next field.
    CHECK(approval_subject("/s\npattern=1:p", "x", "files", 1, digest) !=
          approval_subject("/s", "p", "files", 1, digest));
}

TEST_CASE("the approval subject's window marker is the job window", "[file_search_job]") {
    const std::string subject = approval_subject("/srv", "*.log", "files", 3, std::string(64, 'a'));
    CHECK(subject.starts_with("file_search_job window_s=" + std::to_string(kJobWindowMs / 1000) + "\n"));
    CHECK(kJobWindowMs / 1000 == 86'400);
}

TEST_CASE("an approval id is a bounded token and its definition id is fixed", "[file_search_job]") {
    CHECK(kApprovalDefinitionId == "file_search_job.create");
    CHECK(kMaxApprovalIdBytes == 128);
    CHECK(is_valid_approval_id("a"));
    CHECK(is_valid_approval_id(std::string(128, 'x')));
    CHECK(is_valid_approval_id("~!ticket-1_ABC"));
    CHECK_FALSE(is_valid_approval_id(""));
    CHECK_FALSE(is_valid_approval_id(std::string(129, 'x')));
    CHECK_FALSE(is_valid_approval_id("with space"));
    CHECK_FALSE(is_valid_approval_id("tab\tid"));
    CHECK_FALSE(is_valid_approval_id(std::string("nul\0id", 6)));
    CHECK_FALSE(is_valid_approval_id("del\x7f"));
    CHECK_FALSE(is_valid_approval_id("caf\xc3\xa9"));
}

TEST_CASE("targets_digest_input ends every id with a newline", "[file_search_job]") {
    CHECK(targets_digest_input(std::vector<std::string>{}) == "");
    CHECK(targets_digest_input(std::vector<std::string>{"a"}) == "a\n");
    CHECK(targets_digest_input(std::vector<std::string>{"a", "bc"}) == "a\nbc\n");
}

TEST_CASE("a refusal asks only the question behind its reason", "[file_search_job]") {
    using yuzu::server::detail::DispatchDenialReason;
    using yuzu::server::detail::kAllDispatchDenialReasons;
    for (const DispatchDenialReason reason : kAllDispatchDenialReasons) {
        INFO("reason " << yuzu::server::detail::to_string(reason));
        RefusalAsk want = RefusalAsk::None;
        if (reason == DispatchDenialReason::Forbidden)
            want = RefusalAsk::SendPermission;
        else if (reason == DispatchDenialReason::AnonymousOperator)
            want = RefusalAsk::CreatorAccount;
        else if (reason == DispatchDenialReason::KillSwitched)
            want = RefusalAsk::KillSwitch;
        CHECK(refusal_ask(reason) == want);
    }
}

TEST_CASE("only a definite no ends a refused job", "[file_search_job]") {
    using Answer = std::expected<bool, std::string>;
    CHECK(refusal_verdict(RefusalAsk::SendPermission, Answer{false}) == "file_retrieval_read_denied");
    CHECK(refusal_verdict(RefusalAsk::CreatorAccount, Answer{false}) == "creator_account_not_found");
    CHECK(refusal_verdict(RefusalAsk::KillSwitch, Answer{false}) == "kill_switched");
    CHECK(refusal_verdict(RefusalAsk::None, Answer{false}).empty());
    const Answer unanswered{std::unexpected(std::string("not read"))};
    for (const RefusalAsk ask : {RefusalAsk::None, RefusalAsk::SendPermission,
                                 RefusalAsk::CreatorAccount, RefusalAsk::KillSwitch}) {
        CHECK(refusal_verdict(ask, Answer{true}).empty());
        CHECK(refusal_verdict(ask, unanswered).empty());
    }
}
