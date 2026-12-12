/**
 * test_subprocess_degradation.cpp -- subprocess_failure_cause, the shared "why is this bounded run
 * unusable" answer (agents/shared/subprocess_degradation.hpp). Pure: runs on every host.
 */
#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/bounded_status.hpp>

#include <subprocess_degradation.hpp>

#include <string>

using yuzu::shared::subprocess_failure_cause;

namespace {

// spawn_error, deadline-or-cancel, exited, exit_code, output_truncated
std::string spawn_failed() { return subprocess_failure_cause(true, false, false, -1, false); }
std::string deadline_hit() { return subprocess_failure_cause(false, true, false, -1, false); }

} // namespace

TEST_CASE("subprocess_failure_cause: a usable run has no cause", "[subprocess][degradation]") {
    CHECK(subprocess_failure_cause(false, false, true, 0, false).empty());
}

TEST_CASE("subprocess_failure_cause: a spawn_error reason", "[subprocess][degradation]") {
    CHECK(spawn_failed() == "spawn_error");
}

TEST_CASE("subprocess_failure_cause: a deadline or cancel reason", "[subprocess][degradation]") {
    CHECK(deadline_hit() == "timed_out");
    CHECK(subprocess_failure_cause(false, true, false, -1, false, "deadline_exceeded") ==
          "deadline_exceeded");
}

// The runner's answer for a child killed before exec was confirmed: tool_ran false, timed_out
// true, reason deadline, exit_code -1. Neither tool_ran nor timed_out is an input, so it reads as
// the timeout it is.
TEST_CASE("subprocess_failure_cause: a deadline before exec confirmation is a timeout",
          "[subprocess][degradation]") {
    const auto cause = subprocess_failure_cause(/*spawn=*/false, /*deadline=*/true,
                                                /*exited=*/false, -1, false, "deadline_exceeded");
    CHECK(cause == "deadline_exceeded");
    CHECK(cause != "spawn_error");
}

TEST_CASE("subprocess_failure_cause: signaled or line_limit is terminated",
          "[subprocess][degradation]") {
    CHECK(subprocess_failure_cause(false, false, false, -1, false) == "terminated");
}

TEST_CASE("subprocess_failure_cause: a truncated capture on a clean exit",
          "[subprocess][degradation]") {
    CHECK(subprocess_failure_cause(false, false, true, 0, true) == "output_truncated");
}

TEST_CASE("subprocess_failure_cause: a nonzero exit carries the code", "[subprocess][degradation]") {
    CHECK(subprocess_failure_cause(false, false, true, 1, false) == "exit_1");
    CHECK(subprocess_failure_cause(false, false, true, 127, false) == "exit_127");
}

TEST_CASE("subprocess_failure_cause: spawn_error outranks every later flag",
          "[subprocess][degradation]") {
    CHECK(subprocess_failure_cause(true, true, true, 3, true, "deadline_exceeded") ==
          "spawn_error");
}

TEST_CASE("subprocess_failure_cause: only the bounded timeout token reads as a bounded cause",
          "[subprocess][degradation]") {
    using yuzu::agent::bounded_cause;
    using yuzu::agent::BoundedStatus;
    using yuzu::agent::carries_bounded_cause;
    const std::string prefix = "macos:diskutil_list:";
    CHECK(carries_bounded_cause(
        prefix + subprocess_failure_cause(false, true, false, -1, false,
                                          bounded_cause(BoundedStatus::TimedOut))));
    CHECK_FALSE(carries_bounded_cause(prefix + deadline_hit()));
    CHECK_FALSE(carries_bounded_cause(prefix + spawn_failed()));
}
