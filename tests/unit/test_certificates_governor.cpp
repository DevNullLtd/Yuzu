/**
 * test_certificates_governor.cpp -- the admission rule the certificates actions share (certificates_governor.hpp):
 * the family slot first, the device-load check second. Pure: the slot answer is a bool or a real hold of the
 * production slot, and the load check is a counting lambda. No clock, thread, file or sleep. Portable.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - the load check asked of a call the slot refused, or before the slot is judged, fails the slot-first case;
 *  - a device that reads busy but is not refused, or refused with the slot's reason, fails the device case;
 *  - a load check asked when none was supplied, or a call that is not admitted, fails the admitted case.
 */
#include <catch2/catch_test_macros.hpp>

#include "certificates_governor.hpp"

#include <yuzu/agent/action_slot.hpp>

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
