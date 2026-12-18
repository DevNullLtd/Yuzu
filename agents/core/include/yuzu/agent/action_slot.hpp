#pragma once

/**
 * action_slot.hpp -- one slot per certificates action family, held by an action for the whole of its run.
 *
 * WHY THIS LIVES IN AGENT-CORE
 * ----------------------------
 * An action that runs for as long as a scan or a walk takes is admitted once, at its start, and a second
 * dispatch of the same family while it runs is told so at once and starts nothing. A flag or a mutex kept in the
 * plugin is a different object in every image of the plugin; the slot here is one object for the whole process,
 * built on the single-flight slot the bounded reads use (bounded_single_flight.hpp) and never destroyed, so it
 * outlives every plugin image that touches it. Plugins call the exported functions only.
 *
 * The hold is the slot's only way out: its destructor releases, so a return, a throw and a move all leave the
 * slot in the state its owner left it in. A hold that answers false was not admitted and releases nothing. No
 * worker thread is started here: the action runs on the thread that holds the slot, and a hold does not end by
 * itself, so an action that never returns keeps its family refused until the process ends. The families are
 * independent: a held scan does not refuse a discover.
 */

#include <cstdint>

#include <yuzu/plugin.h> // YUZU_EXPORT

namespace yuzu::agent {

/// The action families that take a slot, one slot each.
enum class ActionSlotId : std::uint8_t {
    certificates_discover,
    certificates_scan,
    certificates_walk,
    certificates_protocols,
};

namespace detail {
/// True when `id` was free and the caller holds it on return; false when it is held or `id` names no family.
/// Out-of-line (agent-core only). Reached through try_hold_action_slot, never directly.
YUZU_EXPORT bool acquire_action_slot(ActionSlotId id) noexcept;
/// Frees `id`. Only the hold's destructor calls it, once, for a slot its owner acquired.
YUZU_EXPORT void release_action_slot(ActionSlotId id) noexcept;
} // namespace detail

class ActionSlotHold;
[[nodiscard]] inline ActionSlotHold try_hold_action_slot(ActionSlotId id) noexcept;

/// The right to run one action of a family: true while this object holds the slot. Movable to a new owner, never
/// assigned over another hold; released in the destructor.
class ActionSlotHold {
public:
    ActionSlotHold() noexcept = default;
    ActionSlotHold(ActionSlotHold&& other) noexcept : id_(other.id_), held_(other.held_) { other.held_ = false; }
    ActionSlotHold(const ActionSlotHold&) = delete;
    ActionSlotHold& operator=(const ActionSlotHold&) = delete;
    ActionSlotHold& operator=(ActionSlotHold&&) = delete; // a hold is released only by its destructor
    ~ActionSlotHold() {
        if (held_)
            detail::release_action_slot(id_);
    }

    [[nodiscard]] explicit operator bool() const noexcept { return held_; }

private:
    friend ActionSlotHold try_hold_action_slot(ActionSlotId id) noexcept;
    explicit ActionSlotHold(ActionSlotId id) noexcept : id_(id), held_(true) {}

    ActionSlotId id_ = ActionSlotId::certificates_discover;
    bool held_ = false;
};

/// The hold of `id`'s slot, or an empty one (false) when the family already runs an action. Never blocks and never
/// throws. No default argument and no std::function (ADR-3008 D5).
[[nodiscard]] inline ActionSlotHold try_hold_action_slot(ActionSlotId id) noexcept {
    return detail::acquire_action_slot(id) ? ActionSlotHold(id) : ActionSlotHold();
}

} // namespace yuzu::agent
