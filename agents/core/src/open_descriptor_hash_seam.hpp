#pragma once

/**
 * open_descriptor_hash_seam.hpp -- the test seam of hash_open_descriptor. No plugin may name it or the
 * operation: the lexical gate fails on any plugin text that does. Same driver, deadline clamp and request clamp
 * as the production function; the injected body replaces the worker's whole flow, and it must own everything it
 * touches (it runs on a worker that can outlive the call). The slot is the test's own and must outlive any
 * abandoned worker: never destroy it (bounded_run::new_slot()).
 */

#include <chrono>
#include <functional>

#include <yuzu/agent/bounded_single_flight.hpp>
#include <yuzu/agent/open_descriptor_hash.hpp>

namespace yuzu::agent {

/// What the worker runs: the clamped request and the time the call stops waiting.
using DescriptorHashBody =
    std::function<DescriptorHashRead(const DescriptorHashRequest&, std::chrono::steady_clock::time_point stop_at)>;

YUZU_EXPORT DescriptorHashRead hash_open_descriptor_for_test(SingleFlightSlot& slot, const DescriptorHashBody& body,
                                                              const DescriptorHashRequest& request,
                                                              std::chrono::milliseconds deadline);

/// The same driver and the real flow and cache of the OS legs, over an injected source: the source and every
/// closure in it are copied to the worker and must own what they touch. The cache is core's one, so a case gives
/// each action its own token.
YUZU_EXPORT DescriptorHashRead hash_pinned_source_for_test(SingleFlightSlot& slot,
                                                            const yuzu::shared::DescriptorHashSource& source,
                                                            const DescriptorHashRequest& request,
                                                            std::chrono::milliseconds deadline);

namespace detail {

/// TEST SEAM: makes the macOS worker behave as if switching dataless materialisation off had failed, which
/// `setiopolicy_np` cannot be made to do on a healthy host. A no-op on every other OS. It can only make the
/// hash refuse (`failed`, before anything is asked or opened).
YUZU_EXPORT void set_descriptor_hash_dataless_guard_failure_for_test(bool fail) noexcept;

} // namespace detail

} // namespace yuzu::agent
