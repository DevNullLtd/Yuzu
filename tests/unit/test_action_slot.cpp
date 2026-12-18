/**
 * test_action_slot.cpp -- yuzu::agent::try_hold_action_slot (agent-core): the process-wide slot of each certificates
 * action family and the RAII hold that releases it.
 *
 * The slots are the production ones, shared by every case of the image, so each case lets go of every hold it takes
 * before it ends. No thread, clock or I/O: admission is one in-memory state change.
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/action_slot.hpp>

#include <array>
#include <optional>
#include <stdexcept>
#include <type_traits>
#include <utility>

using yuzu::agent::ActionSlotHold;
using yuzu::agent::ActionSlotId;
using yuzu::agent::try_hold_action_slot;

namespace {
constexpr std::array<ActionSlotId, 4> kFamilies{ActionSlotId::certificates_discover, ActionSlotId::certificates_scan,
                                                ActionSlotId::certificates_walk, ActionSlotId::certificates_protocols};
}

TEST_CASE("action slot: a held family refuses a second hold, and the refused one releases nothing", "[action_slot][agent]") {
    for (const ActionSlotId id : kFamilies) {
        ActionSlotHold first = try_hold_action_slot(id);
        REQUIRE(first);
        {
            ActionSlotHold second = try_hold_action_slot(id);
            CHECK_FALSE(second);
        } // the refused hold's destructor ran: the first still holds the slot
        ActionSlotHold third = try_hold_action_slot(id);
        CHECK_FALSE(third);
    }
}

TEST_CASE("action slot: a hold released on scope exit admits the next", "[action_slot][agent]") {
    for (const ActionSlotId id : kFamilies) {
        {
            const ActionSlotHold held = try_hold_action_slot(id);
            REQUIRE(held);
        }
        const ActionSlotHold next = try_hold_action_slot(id);
        CHECK(next);
    }
}

TEST_CASE("action slot: a hold is neither copied nor assigned over, and an exception that leaves its scope frees the slot",
          "[action_slot][agent]") {
    STATIC_REQUIRE_FALSE(std::is_copy_constructible_v<ActionSlotHold>);
    STATIC_REQUIRE_FALSE(std::is_copy_assignable_v<ActionSlotHold>);
    STATIC_REQUIRE_FALSE(std::is_move_assignable_v<ActionSlotHold>);
    CHECK_THROWS_AS(
        [] {
            const ActionSlotHold held = try_hold_action_slot(ActionSlotId::certificates_scan);
            REQUIRE(held);
            throw std::runtime_error("unwind");
        }(),
        std::runtime_error);
    const ActionSlotHold next = try_hold_action_slot(ActionSlotId::certificates_scan);
    CHECK(next);
}

TEST_CASE("action slot: the four families are independent", "[action_slot][agent]") {
    std::array<std::optional<ActionSlotHold>, 4> holds;
    for (std::size_t i = 0; i < kFamilies.size(); ++i) {
        holds[i].emplace(try_hold_action_slot(kFamilies[i]));
        REQUIRE(*holds[i]); // each family is admitted while the ones before it are held
    }
    for (std::size_t i = 0; i < kFamilies.size(); ++i) {
        holds[i].reset(); // letting go of one family frees that one only
        CHECK(try_hold_action_slot(kFamilies[i]));
        for (std::size_t other = i + 1; other < kFamilies.size(); ++other)
            CHECK_FALSE(try_hold_action_slot(kFamilies[other]));
    }
}

TEST_CASE("action slot: a moved hold keeps the slot until its new owner lets go", "[action_slot][agent]") {
    std::optional<ActionSlotHold> source;
    source.emplace(try_hold_action_slot(ActionSlotId::certificates_scan));
    REQUIRE(*source);
    std::optional<ActionSlotHold> target;
    target.emplace(std::move(*source));
    CHECK(*target);
    CHECK_FALSE(*source);
    source.reset(); // the moved-from hold's destructor frees nothing
    CHECK_FALSE(try_hold_action_slot(ActionSlotId::certificates_scan));
    target.reset();
    CHECK(try_hold_action_slot(ActionSlotId::certificates_scan));
}

TEST_CASE("action slot: a value outside the families is refused and releases nothing", "[action_slot][agent]") {
    const ActionSlotHold stranger = try_hold_action_slot(static_cast<ActionSlotId>(200));
    CHECK_FALSE(stranger);
    const ActionSlotHold real = try_hold_action_slot(ActionSlotId::certificates_walk);
    CHECK(real);
}
