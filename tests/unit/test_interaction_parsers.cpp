/**
 * test_interaction_parsers.cpp — pure interaction helpers
 * (interaction_parsers.hpp): the zenity capture classification, the
 * notification answer and the do-not-disturb rule, pinned on every host (the
 * licensing_parsers.hpp pattern). The runner-backed spawn in
 * interaction_plugin.cpp is the impure shell.
 */

#include "interaction_parsers.hpp"

#include <catch2/catch_test_macros.hpp>
#include <string_view>

using namespace yuzu::interaction;

TEST_CASE("classify_posix_capture: -1 is a genuine runner failure, "
          "never a fabricated zenity Cancel",
          "[interaction][runner_status]") {
    using yuzu::interaction::classify_posix_capture;
    using yuzu::interaction::PosixCaptureOutcome;

    // run_command_capture's documented sentinel for spawn error / deadline /
    // signal death -- the runner never produced a real zenity exit status.
    CHECK(classify_posix_capture(-1) == PosixCaptureOutcome::runner_failure);

    // zenity's own contract: 1 = Cancel/dismiss, 5 = ESC/timeout -- both are
    // real user outcomes, not runner failures.
    CHECK(classify_posix_capture(1) == PosixCaptureOutcome::cancelled);
    CHECK(classify_posix_capture(5) == PosixCaptureOutcome::cancelled);

    // A clean exit is genuine output the caller should parse.
    CHECK(classify_posix_capture(0) == PosixCaptureOutcome::real_output);
}

TEST_CASE("classify_notify_add: an icon that was not added is never reported as shown",
          "[interaction]") {
    const auto added = classify_notify_add(true);
    CHECK(added.output_line == "status|ok");
    CHECK(added.rc == 0);
    CHECK_FALSE(added.unavailable);

    const auto refused = classify_notify_add(false);
    CHECK(refused.output_line == "status|error|notification could not be shown");
    CHECK(refused.rc == 1);
    CHECK(refused.unavailable);
}

TEST_CASE("dnd_active: only a value the writer produces is on", "[interaction]") {
    constexpr std::int64_t now = 1'800'000'000;
    for (const char* off : {"", "false", "TRUE 0", "true", "true soon", "true 18000x", "true  0"})
        CHECK_FALSE(dnd_active(off, now));
    CHECK(dnd_active("true 0", now));            // 0 is no expiry
    CHECK(dnd_active("true -5", now));           // not after 0: no expiry
    CHECK(dnd_active("true 1800000001", now));   // on before the expiry
    CHECK_FALSE(dnd_active("true 1800000000", now)); // the expiry itself has passed
    CHECK_FALSE(dnd_active("true 1700000000", now)); // after the expiry: off

    CHECK(dnd_state_value(false, 0) == "false");
    CHECK(dnd_state_value(true, 0) == "true 0");
    CHECK(dnd_active(dnd_state_value(true, now + 60), now));
    CHECK_FALSE(dnd_active(dnd_state_value(true, now), now));
    CHECK_FALSE(dnd_active(dnd_state_value(false, now + 60), now));
}
