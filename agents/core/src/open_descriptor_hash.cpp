/**
 * open_descriptor_hash.cpp -- hash_open_descriptor() (yuzu/agent/open_descriptor_hash.hpp): the bounded shell,
 * with its own single-flight slot, around the hash of the file behind one descriptor of another process. The
 * worker runs entirely on the agent-core thread: it owns copies of the request and every descriptor or handle it
 * opens, and returns copied values only.
 */

#include <yuzu/agent/open_descriptor_hash.hpp>

#include "open_descriptor_hash_seam.hpp"
#include "win_bounded_run.hpp"

#include <algorithm>
#include <chrono>
#include <utility>

namespace yuzu::agent {

namespace {

namespace sh = yuzu::shared;

// Process-wide: one hash in flight.
SingleFlightSlot& g_descriptor_hash_slot = win::detail::new_slot();

/// The worker's body on this OS, until `stop_at`: the one place an OS leg binds. A platform with no leg answers
/// `unsupported`, a refusal with its own cause, never an empty success.
[[nodiscard]] DescriptorHashRead hash_descriptor_os([[maybe_unused]] const DescriptorHashRequest& request,
                                                    [[maybe_unused]] std::chrono::steady_clock::time_point stop_at) {
    DescriptorHashRead out;
    out.outcome = sh::DescriptorHashOutcome::unsupported;
    return out;
}

// The driver is instantiated here so every byte the detached thread runs is agent-core text. The worker owns the
// request and the body; nothing of the caller's frame is touched after the call returns.
DescriptorHashRead run(SingleFlightSlot& slot, std::chrono::steady_clock::time_point started,
                       std::chrono::milliseconds deadline, DescriptorHashRequest request, DescriptorHashBody body) {
    // At most the longest deadline: the sum below cannot overflow the clock, whatever the caller passed.
    deadline = std::clamp(deadline, std::chrono::milliseconds{0}, kDescriptorHashDeadlineCeiling);
    request.max_bytes = (std::min)(request.max_bytes, kDescriptorHashByteCeiling);
    const auto stop_at = started + deadline;
    return win::detail::run_bounded_read<DescriptorHashRead>(
        slot, deadline, "descriptor_hash",
        [request, stop_at, owned = std::move(body)] { return owned(request, stop_at); });
}

} // namespace

DescriptorHashRead hash_open_descriptor(const DescriptorHashRequest& request, std::chrono::milliseconds deadline) {
    // Read here, before the driver and its slot wait, so the deadline counts that wait.
    const auto started = std::chrono::steady_clock::now();
    return run(g_descriptor_hash_slot, started, deadline, request, hash_descriptor_os);
}

DescriptorHashRead hash_open_descriptor_for_test(SingleFlightSlot& slot, const DescriptorHashBody& body,
                                                 const DescriptorHashRequest& request,
                                                 std::chrono::milliseconds deadline) {
    return run(slot, std::chrono::steady_clock::now(), deadline, request, body);
}

} // namespace yuzu::agent
