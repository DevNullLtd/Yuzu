#pragma once

/**
 * bounded_store_seam.hpp -- what test binaries may see of a BoundedStore's worker. Agent-core
 * and test images only; tests/test_bounded_os_call_lexical.py refuses these names in a plugin.
 */

#include <yuzu/agent/bounded_store.hpp>

#include <chrono>
#include <functional>

namespace yuzu::agent::detail {

struct YUZU_EXPORT BoundedStoreSeam {
    /// Waits until this store's worker has destroyed its connection; usable after the store is gone.
    static std::function<bool(std::chrono::milliseconds)>
    exit_waiter_for_test(const BoundedStore& store);
    static int live_workers_for_test();
};

} // namespace yuzu::agent::detail
