#pragma once

// One lock over the Guardian writes that a ticket-free (audit-only) admission depends on.
//
// A supervised token may create a rule and create or edit a Baseline without a ticket because of
// what the stores hold (guardian_audit_only.hpp). The admission is judged before the route gate, so
// the ticket-free write judges it AGAIN while holding this lock. Baseline deploy, Baseline create
// and edit, and Guard update hold it around their own writes: skipping one of those reopens the gap
// between the check and the write. Guard create and delete and Baseline delete do not take it: none
// of them produces a result that running it just before or just after the ticket-free write would
// not also produce.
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
