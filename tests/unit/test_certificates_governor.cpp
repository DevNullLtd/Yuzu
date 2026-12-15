/**
 * test_certificates_governor.cpp -- the admission rule the certificates actions share (certificates_governor.hpp):
 * the family slot first, the device-load check second. Pure: the slot answer is a bool or a real hold of the
 * production slot, and the load check is a counting lambda. No clock, thread, file or sleep. Portable.
 *
 * The log cases capture spdlog into a string: the governor is a header compiled into this image, so the capture reaches it.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - the load check asked of a call the slot refused, or before the slot is judged, fails the slot-first case;
 *  - a device that reads busy but is not refused, or refused with the slot's reason, fails the device case;
 *  - a load check asked when none was supplied, or a call that is not admitted, fails the admitted case;
 *  - a token that is not plain lower-case words logged as given, a failure not logged as a warning, or a start line at
 *    information level fails the log cases.
 */
#include <catch2/catch_test_macros.hpp>

#include "certificates_governor.hpp"

#include "test_log_capture.hpp"

#include <yuzu/agent/action_slot.hpp>

#include <string>

namespace cg = yuzu::certificates_governor;
using yuzu::agent::ActionSlotId;
using yuzu::agent::try_hold_action_slot;

TEST_CASE("governor admit: a refused slot answers call_in_progress before any load reading", "[certificates_governor]") {
    int load_readings = 0;
    const auto load = [&] {
        ++load_readings;
        return true;
    };
    CHECK(cg::admit(false, load) == "call_in_progress");
    CHECK(load_readings == 0);
    // the same through the production slot: the second hold of a family is the refused one
    const auto first = try_hold_action_slot(ActionSlotId::certificates_walk);
    REQUIRE(first);
    const auto second = try_hold_action_slot(ActionSlotId::certificates_walk);
    CHECK(cg::admit(static_cast<bool>(second), load) == "call_in_progress");
    CHECK(load_readings == 0);
    CHECK(cg::admit(static_cast<bool>(first), load) == "device_busy"); // the holder is admitted, then the load decides
    CHECK(load_readings == 1);
}

TEST_CASE("governor admit: a busy device answers device_busy once the slot admits", "[certificates_governor]") {
    int load_readings = 0;
    const auto busy = [&] {
        ++load_readings;
        return true;
    };
    CHECK(cg::admit(true, busy) == cg::busy::kDevice);
    CHECK(load_readings == 1);
}

TEST_CASE("governor admit: a call the slot and the load admit runs", "[certificates_governor]") {
    int load_readings = 0;
    const auto idle = [&] {
        ++load_readings;
        return false;
    };
    CHECK(cg::admit(true, idle).empty());
    CHECK(load_readings == 1);
    CHECK(cg::admit(true, {}).empty()); // no load check supplied: never busy
}

namespace {
/// What the governor logged while `fn` ran, at `level` and above.
template <class Fn> std::string logged_at(spdlog::level::level_enum level, Fn&& fn) {
    yuzu::test::LogCapture log(level);
    fn();
    log.stop();
    return log.text();
}
} // namespace

TEST_CASE("governor log: one fixed line per event, the action and the token only", "[certificates_governor][log]") {
    const std::string line = logged_at(spdlog::level::info, [] { cg::log_event("scan", "busy|call_in_progress"); });
    CHECK(line.find("certificates: scan busy|call_in_progress") != std::string::npos);
    // a reason is joined to its status, and "-" or nothing is no reason
    CHECK(logged_at(spdlog::level::info, [] { cg::log_answer("walk", "busy", "device_busy"); })
              .find("certificates: walk busy|device_busy") != std::string::npos);
    CHECK(logged_at(spdlog::level::info, [] { cg::log_answer("walk", "busy", "-"); }).find("certificates: walk busy\n") !=
          std::string::npos);
}

TEST_CASE("governor log: a path, a cursor, a row or an exception's text is never logged", "[certificates_governor][log]") {
    for (const char* text : {"/etc/ssl/certs/ca.pem", "cd1.AAAA.00000000000000000000000000000000", "cert|abcd|CN=Example|12",
                             "C:\\Users\\a\\b.pfx", "an exception what()", ""}) {
        INFO(text);
        const std::string out = logged_at(spdlog::level::trace, [&] {
            cg::log_event("discover", text);
            cg::log_answer("discover", "internal_error", text);
            cg::log_event(text, "start");
        });
        if (*text != '\0')
            CHECK(out.find(text) == std::string::npos);
        CHECK(out.find("certificates: discover unlisted") != std::string::npos);
    }
}

TEST_CASE("governor log: a failure and an undelivered secret are warnings, a busy answer information, a start a debug line",
          "[certificates_governor][log]") {
    const auto at_warn = [](auto&& event) { return logged_at(spdlog::level::warn, event); };
    CHECK(at_warn([] { cg::log_answer("walk", "internal_error", "slice_failed"); }).find("internal_error|slice_failed") !=
          std::string::npos);
    CHECK(at_warn([] { cg::log_answer("scan", "invalid", "secret_not_delivered"); }).find("invalid|secret_not_delivered") !=
          std::string::npos);
    CHECK(at_warn([] { cg::log_answer("scan", "invalid", "bad_cursor"); }).empty()); // the caller's own mistake
    CHECK(at_warn([] { cg::log_answer("walk", "busy", "call_in_progress"); }).empty());
    const auto at_info = [](auto&& event) { return logged_at(spdlog::level::info, event); };
    CHECK_FALSE(at_info([] { cg::log_answer("walk", "busy", "call_in_progress"); }).empty());
    CHECK(at_info([] { cg::log_event("walk", "start"); }).empty());
    CHECK(at_info([] { cg::log_answer("walk", "ok", ""); }).empty()); // a plain ok answer is a debug line
    CHECK_FALSE(logged_at(spdlog::level::debug, [] { cg::log_event("walk", "start"); }).empty());
}

TEST_CASE("governor log: a load check that refused or slowed a slice logs its signals, and a quiet one logs nothing",
          "[certificates_governor][log]") {
    namespace fsr = yuzu::shared::file_search;
    fsr::LoadReport busy;
    busy.refused = true;
    busy.busy = fsr::kLoadCpu;
    busy.last_busy = fsr::kLoadCpu;
    busy.last_busy_reading.cpu_pct = 95.0;
    const std::string line = logged_at(spdlog::level::info, [&] { cg::log_load("walk", busy, "busy"); });
    CHECK(line.find("certificates: walk device busy, not started, answered busy: cpu (cpu=95.0") != std::string::npos);
    CHECK(logged_at(spdlog::level::trace, [] { cg::log_load("walk", fsr::LoadReport{}, "ok"); }).empty());
}
