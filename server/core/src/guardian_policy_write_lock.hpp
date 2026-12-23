#pragma once

// One lock over the Guardian writes that a ticket-free (audit-only) admission depends on.
//
// A supervised token may create a rule and create or edit a Baseline without a ticket because of
// what the stores hold (guardian_audit_only.hpp). The admission is judged before the route gate, so
// the ticket-free write judges it AGAIN while holding this lock, and every writer that can change
// that answer holds the lock around its own write: Baseline deploy, Baseline create and edit, and
// Guard update. A writer that skips it reopens the gap between the check and the write.
//
// Process-local: it orders writes within one server process only. A second active replica
// (ADR-2002) would need a database lock here.

#include <mutex>

namespace yuzu::server::guardian {

inline std::mutex& policy_write_mutex() {
    static std::mutex mu;
    return mu;
}

} // namespace yuzu::server::guardian
