// certificates_governor.hpp -- what the certificates actions share about running at all: whether a call is admitted,
// before any plan is built and before any read is made. Pure: STL only; the slot's answer and the device-load check are
// handed in, so no OS call, clock, lock or file lives here and every OS runs the same cases.
//
// ONE ADMISSION RULE, for `discover`, `scan`, `walk` and `protocols` alike: the action's family slot first (agent-core's
// action slot, yuzu/agent/action_slot.hpp: a family runs one action at a time per process), the device-load check
// second. A call the slot refuses reads no load, because the action that holds the slot is the one the load belongs to.
// A call the load check refuses reads nothing else. Either answer is `busy` with the cursor the call was given.
#pragma once

#include <functional>
#include <string_view>

namespace yuzu::certificates_governor {

/// The `busy` reasons of an admission, a closed pair: another action of the family holds the slot, or the device reads busy.
namespace busy {
inline constexpr std::string_view kCallInProgress = "call_in_progress";
inline constexpr std::string_view kDevice = "device_busy";
} // namespace busy

/// The admission of one call. `slot_admitted` is the family slot's answer (the hold is true); `device_busy` runs the load
/// check and answers true when it refuses the call, and is asked only of a call the slot admitted. Empty `device_busy`:
/// the load is never checked. Returns the `busy` reason, or empty when the call runs.
[[nodiscard]] inline std::string_view admit(bool slot_admitted, const std::function<bool()>& device_busy) {
    if (!slot_admitted)
        return busy::kCallInProgress;
    if (device_busy && device_busy())
        return busy::kDevice;
    return {};
}

} // namespace yuzu::certificates_governor
