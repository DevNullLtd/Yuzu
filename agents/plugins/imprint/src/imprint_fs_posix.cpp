/**
 * imprint_fs_posix.cpp -- the Linux and macOS shell of the baseline. See imprint_fs.hpp. Empty on Windows.
 *
 * Listing, stamping and hashing are agent core's (yuzu/agent/walk_read.hpp): no link followed at any hop, a
 * pruned mount never opened, a FIFO or device node refused on its descriptor, a dataless file (macOS) a
 * placeholder, and the digest read through one held descriptor that is stamped before and after. The hash
 * worker paces its reads by the device's load.
 */

#ifndef _WIN32

#include "imprint_fs.hpp"

#include <utility>

namespace yuzu::imprint {

/// Mounts are read whole: a table with more kept mounts than the reader's cap is a failed read, and a failed
/// read is a plan that is not ok (nothing detached).
ImprintPlan plan_of_host(std::shared_ptr<std::atomic<bool>> cancel) {
    // A read that did not complete holds no table: a plan that is not ok.
    const auto stop = [cancel] { return cancel && cancel->load(); };
    return plan_posix(yuzu::agent::read_walk_mounts(cancel, yuzu::agent::kWalkMountsDeadline).table, kHostOs, stop);
}

ScopeGuard make_fs_scope() {
    return yuzu::agent::walk_thread_scope();
}

UnitFs make_unit_fs(const ImprintUnit& unit, const UnitTags& tags, std::shared_ptr<std::atomic<bool>> cancel) {
    return unit_fs_of({unit.walk_root, unit.prune, unit.fs_type, tags.key, tags.read}, std::move(cancel));
}

} // namespace yuzu::imprint

#endif // !_WIN32
