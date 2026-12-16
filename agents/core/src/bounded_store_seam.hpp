#pragma once

/**
 * bounded_store_seam.hpp -- what test binaries may see of a BoundedStore's worker. Agent-core
 * and test images only; tests/test_bounded_os_call_lexical.py refuses these names in a plugin.
 */

#include <yuzu/agent/bounded_store.hpp>

#include <chrono>
#include <functional>

struct sqlite3_vfs;

namespace yuzu::agent::detail {

/// Run on the worker around each exec and wal_bytes of one store; `before`, `progress` and `busy`
/// run for close() too.
struct StoreHooks {
    /// Before the call's work. A call the caller gave up on during it does nothing.
    std::function<void()> before;
    /// From the progress handler, while a statement runs.
    std::function<void()> progress;
    /// From the busy handler, while another connection holds a lock the statement needs.
    std::function<void()> busy;
    /// After the work, with its SQLite result code.
    std::function<void(int)> after;
};

struct YUZU_EXPORT BoundedStoreSeam {
    static void set_hooks_for_test(BoundedStore& store, StoreHooks hooks);
    static int abandoned_workers_for_test();
    /// Waits until this store's worker has destroyed its connection; usable after the store is
    /// gone.
    static std::function<bool(std::chrono::milliseconds)>
    exit_waiter_for_test(const BoundedStore& store);
    static int live_workers_for_test();
    /// The VFS registry of the SQLite that agent-core calls, which a test image does not share on
    /// every platform.
    static sqlite3_vfs* default_vfs_for_test();
    static void register_default_vfs_for_test(sqlite3_vfs& vfs);
    static void unregister_vfs_for_test(sqlite3_vfs& vfs);
};

} // namespace yuzu::agent::detail
