// action_slot.cpp -- the process-wide slots of the action families. See yuzu/agent/action_slot.hpp.

#include <yuzu/agent/action_slot.hpp>

#include "win_bounded_run.hpp" // detail::new_slot (the slot is never destroyed)

namespace yuzu::agent {

namespace {

// One per family, in the order of ActionSlotId.
SingleFlightSlot& g_discover_slot = win::detail::new_slot();
SingleFlightSlot& g_scan_slot = win::detail::new_slot();
SingleFlightSlot& g_walk_slot = win::detail::new_slot();
SingleFlightSlot& g_protocols_slot = win::detail::new_slot();

SingleFlightSlot* slot_of(ActionSlotId id) noexcept {
    switch (id) {
    case ActionSlotId::certificates_discover:
        return &g_discover_slot;
    case ActionSlotId::certificates_scan:
        return &g_scan_slot;
    case ActionSlotId::certificates_walk:
        return &g_walk_slot;
    case ActionSlotId::certificates_protocols:
        return &g_protocols_slot;
    }
    return nullptr; // a value outside the enum
}

} // namespace

namespace detail {

bool acquire_action_slot(ActionSlotId id) noexcept {
    SingleFlightSlot* const slot = slot_of(id);
    return slot != nullptr && slot->try_acquire().result == SingleFlightSlot::Acquire::acquired;
}

void release_action_slot(ActionSlotId id) noexcept {
    if (SingleFlightSlot* const slot = slot_of(id))
        slot->release();
}

} // namespace detail

} // namespace yuzu::agent
