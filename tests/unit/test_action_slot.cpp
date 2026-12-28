/**
 * test_action_slot.cpp -- yuzu::agent::try_hold_action_slot (agent-core): the process-wide slot of each certificates
 * action family, the RAII hold that releases it, and the token a release must name.
 *
 * The slots are the production ones, shared by every case of the image, so each case lets go of every hold it takes
 * before it ends. No thread, clock or I/O: admission is one in-memory state change.
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/action_slot.hpp>

#include <array>
#include <cstdint>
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

TEST_CASE("action slot: a release that names another token frees nothing", "[action_slot][agent]") {
    namespace detail = yuzu::agent::detail;
    for (const ActionSlotId id : kFamilies) {
        const std::uint64_t token = detail::acquire_action_slot(id);
        REQUIRE(token != 0);
        CHECK_FALSE(detail::release_action_slot(id, 0));
        CHECK_FALSE(detail::release_action_slot(id, token + 1));
        CHECK_FALSE(try_hold_action_slot(id)); // still held by the token's owner
        CHECK(detail::release_action_slot(id, token));
        CHECK_FALSE(detail::release_action_slot(id, token)); // a second release of the same hold is a stale one
        const ActionSlotHold next = try_hold_action_slot(id);
        CHECK(next);
    }
}

TEST_CASE("action slot: a stale token cannot free the hold that followed it", "[action_slot][agent]") {
    namespace detail = yuzu::agent::detail;
    const ActionSlotId id = ActionSlotId::certificates_walk;
    const std::uint64_t first = detail::acquire_action_slot(id);
    REQUIRE(first != 0);
    REQUIRE(detail::release_action_slot(id, first));
    const std::uint64_t second = detail::acquire_action_slot(id);
    REQUIRE(second != 0);
    CHECK(second != first);
    CHECK_FALSE(detail::release_action_slot(id, first)); // the first owner, late
    CHECK_FALSE(try_hold_action_slot(id));               // the second hold is intact
    CHECK(detail::release_action_slot(id, second));
}

TEST_CASE("action slot: a release for a slot nobody holds changes nothing", "[action_slot][agent]") {
    namespace detail = yuzu::agent::detail;
    for (const ActionSlotId id : kFamilies) {
        CHECK_FALSE(detail::release_action_slot(id, 1));
        const ActionSlotHold held = try_hold_action_slot(id);
        CHECK(held); // the free slot was admitted afterwards as it would have been before
    }
    CHECK(detail::acquire_action_slot(static_cast<ActionSlotId>(200)) == 0); // a value outside the enum
    CHECK_FALSE(detail::release_action_slot(static_cast<ActionSlotId>(200), 1));
}

TEST_CASE("action slot: a moved hold releases once, from its new owner", "[action_slot][agent]") {
    ActionSlotHold from = try_hold_action_slot(ActionSlotId::certificates_protocols);
    REQUIRE(from);
    {
        ActionSlotHold to = std::move(from);
        CHECK_FALSE(from); // NOLINT(bugprone-use-after-move): the moved-from hold is empty by contract
        CHECK(to);
    } // `to` ends: the slot is free
    const ActionSlotHold next = try_hold_action_slot(ActionSlotId::certificates_protocols);
    CHECK(next);
}
