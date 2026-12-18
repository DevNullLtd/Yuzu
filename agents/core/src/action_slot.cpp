// action_slot.cpp -- the process-wide slots of the action families. See yuzu/agent/action_slot.hpp.

#include <yuzu/agent/action_slot.hpp>
#include <yuzu/agent/bounded_single_flight.hpp> // SingleFlightSlot

#include <cstdint>
#include <mutex>

namespace yuzu::agent {

namespace {

// One family's slot, and the token of the hold that took it. The token and the slot change together under `mtx`,
// so a release that names a stale token cannot land between an acquire and the store of its token.
struct Family {
    SingleFlightSlot slot;
    std::mutex mtx;
    std::uint64_t token = 0; ///< the current hold's; 0 while the slot is free
};

// One per family, in the order of ActionSlotId. Never destroyed: a hold's destructor can run after static teardown
// began, in a plugin image that outlives nothing here.
Family& g_discover = *new Family;
Family& g_scan = *new Family;
Family& g_walk = *new Family;
Family& g_protocols = *new Family;

Family* family_of(ActionSlotId id) noexcept {
    switch (id) {
    case ActionSlotId::certificates_discover:
        return &g_discover;
    case ActionSlotId::certificates_scan:
        return &g_scan;
    case ActionSlotId::certificates_walk:
        return &g_walk;
    case ActionSlotId::certificates_protocols:
        return &g_protocols;
    }
    return nullptr; // a value outside the enum
}

} // namespace

namespace detail {

std::uint64_t acquire_action_slot(ActionSlotId id) noexcept {
    Family* const family = family_of(id);
    if (family == nullptr)
        return 0;
    const std::lock_guard lock{family->mtx};
    const SingleFlightSlot::Ticket ticket = family->slot.try_acquire();
    if (ticket.result != SingleFlightSlot::Acquire::acquired)
        return 0;
    family->token = ticket.generation; // counts from 1, so 0 stays "no hold"
    return family->token;
}

bool release_action_slot(ActionSlotId id, std::uint64_t token) noexcept {
    Family* const family = family_of(id);
    if (family == nullptr || token == 0)
        return false;
    const std::lock_guard lock{family->mtx};
    if (family->token != token)
        return false;
    family->token = 0;
    family->slot.release(); // floor-ok: the hold's destructor is this function's only caller, once, for its own token
    return true;
}

} // namespace detail

} // namespace yuzu::agent
