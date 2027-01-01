#pragma once

// Owner admission to the approval reads (#4654, owner rulings R8 and R8a).
//
// A submitter who does NOT hold `Approval:Read` may read their OWN tickets: the single-ticket
// route (`GET /api/v1/approvals/{id}`, the A4 `status_url` target), the lists (legacy
// `GET /api/approvals`, v1 `GET /api/v1/approvals`, MCP `list_pending_approvals`) and the three
// pending-count routes. In that mode a list is filtered to the caller's own tickets IN THE QUERY
// and a count is the caller's own pending count.
//
// `admit_approval_read` is the ONE place that decision is made. Every one of those routes calls
// it INSTEAD of a bare `perm_fn(req, res, "Approval", "Read")`; no route copies the order below
// or tests ownership itself before this has answered `kOwner`. Extend this function, never fork it.
//
// ORDER (each step ends the function):
//   1. No session, no probe wired, or a SERVICE-SCOPED (non-empty `token_scope_service`) or
//      ENGINE session (`is_engine()`): `perm_fn` runs unchanged and its verdict is the answer
//      (`kGranted` or `kRefused`). The owner disjunct is NEVER reached for these sessions:
//      ownership is never keyed on a service-scoped session's username, which is the minting
//      account's (service-scoped confinement clause 7, docs/auth-architecture.md "Service-scoped
//      token fleet-wide confinement"; `execution_scope_rules.hpp` `execution_owner_key` is the
//      precedent). An unwired probe leaves the feature OFF, never a silent owner admission.
//   2. The non-auditing `Approval:Read` probe (`AuthRoutes::probe_permission_for_read_tier`):
//        kAllowed     -> `perm_fn` runs and its verdict is the answer. The probe is a projection
//                        choice, not a gate (its header says so); the route's own gate still
//                        decides, so a caller with the permission behaves exactly as before.
//        kUnavailable -> `write_unavailable` answers 503 and the answer is `kRefused`. An RBAC
//                        read that could not be completed, or a probe whose own session lookup
//                        found no session (the caller already authenticated: a 401 here is
//                        "could not confirm"), NEVER becomes an owner admission.
//        kDenied      -> step 3.
//   3. A caller the probe definitively refused: a non-empty username is `kOwner`; an empty one
//      cannot own anything, so `perm_fn` runs (the standard 403 and `auth.permission_required`
//      row) and its verdict is the answer.
//
// `kRefused` means the response has ALREADY been written. `kOwner` writes nothing: the route
// serves only the caller's own tickets and audits the read with `kOwnerAdmissionDetail`.
//
// Whatever an owner-mode route cannot serve (another caller's ticket, a missing id, a
// `submitted_by` filter naming someone else) is answered by `refuse_owner_request`, which is the
// standard `perm_fn` refusal, so an owner-mode caller cannot learn whether another ticket id
// exists.
//
// Pure decision code over caller-supplied closures: no store, no I/O of its own.

#include "approval_manager.hpp"

#include <yuzu/server/auth_types.hpp>

#include <httplib.h>

#include <expected>
#include <functional>
#include <string>
#include <string_view>
#include <utility>

namespace yuzu::server {

/// The answer of the `Approval:Read` probe. Mirrors `AuthRoutes::TierProbe`; wired in server.cpp
/// through `read_probe_from_probe` (`approval_probe_mapping.hpp`).
enum class ApprovalReadProbe { kAllowed, kDenied, kUnavailable };

/// How a surface learns the non-auditing `Approval:Read` answer for THIS request. Wired in
/// server.cpp next to `approval_tier_fn` as a call to `AuthRoutes::probe_permission_for_read_tier`.
/// An EMPTY function means owner admission is OFF for that surface (step 1): the route behaves as
/// it did before owner admission existed.
using ApprovalReadProbeFn = std::function<ApprovalReadProbe(const httplib::Request&)>;

/// The route's own permission gate (the same shape as `Deps::PermFn` / `RestApiV1::PermFn`).
using ApprovalReadPermFn = std::function<bool(const httplib::Request&, httplib::Response&,
                                              const std::string&, const std::string&)>;

/// Writes a surface's own 503 (REST A4 body, MCP error result, ...) onto the response.
using ApprovalReadResponder = std::function<void(httplib::Response&)>;

enum class ApprovalReadAdmission {
    kGranted, ///< the caller holds Approval:Read; serve exactly as before
    kOwner,   ///< serve only the caller's own tickets; audit with kOwnerAdmissionDetail
    kRefused, ///< the response is already written
};

/// Appended (with its leading space) to an `approval.read` audit detail, or to an MCP audit
/// detail, when the read was admitted as the owner.
inline constexpr std::string_view kOwnerAdmissionDetail = " admission=owner";

/// The top-level field an OWNER-admitted answer carries in its body, on every surface that has an
/// object body (legacy list and count, v1 list, count and detail, the MCP structuredContent of both
/// tools and the MCP count text): `"admission": "owner"`. A caller who holds Approval:Read gets no
/// such field, so a client can tell "your own tickets" from "the queue" (#4654 arch-1). A surface
/// whose body is a bare array has nowhere to put it and never changes shape for it.
inline constexpr std::string_view kAdmissionField = "admission";
inline constexpr std::string_view kAdmissionOwner = "owner";

/// Decides how `session` may read approval tickets. See the file header for the order.
[[nodiscard]] inline ApprovalReadAdmission
admit_approval_read(const httplib::Request& req, httplib::Response& res,
                    const auth::Session* session, const ApprovalReadPermFn& perm_fn,
                    const ApprovalReadProbeFn& probe_fn,
                    const ApprovalReadResponder& write_unavailable) {
    const auto standard_gate = [&]() {
        return perm_fn(req, res, "Approval", "Read") ? ApprovalReadAdmission::kGranted
                                                     : ApprovalReadAdmission::kRefused;
    };
    // Step 1.
    if (session == nullptr || !probe_fn || !session->token_scope_service.empty() ||
        session->is_engine())
        return standard_gate();
    // Step 2.
    switch (probe_fn(req)) {
    case ApprovalReadProbe::kAllowed:
        return standard_gate();
    case ApprovalReadProbe::kUnavailable:
        if (write_unavailable)
            write_unavailable(res);
        else
            res.status = 503;
        return ApprovalReadAdmission::kRefused;
    case ApprovalReadProbe::kDenied:
        break;
    }
    // Step 3.
    if (session->username.empty())
        return standard_gate();
    return ApprovalReadAdmission::kOwner;
}

/// The refusal for an owner-mode request the caller may not have: runs the route's own gate so the
/// caller gets the standard 403 and the standard `auth.permission_required` row. If the gate
/// disagrees with the probe and ADMITS the caller (it wrote nothing), `write_forbidden` answers
/// 403 instead: an owner-mode route never falls through to serving the request. Always ends the
/// request.
inline void refuse_owner_request(const httplib::Request& req, httplib::Response& res,
                                 const ApprovalReadPermFn& perm_fn,
                                 const ApprovalReadResponder& write_forbidden) {
    if (perm_fn(req, res, "Approval", "Read")) {
        if (write_forbidden)
            write_forbidden(res);
        else
            res.status = 403;
    }
}

/// An owner-mode caller's own pending count: `ApprovalManager::pending_count_by_submitter_checked`,
/// the fleet count's predicate (`pending_count_checked`, expired-but-unswept rows included)
/// narrowed to `submitted_by` = `username`, as a SQL `COUNT(*)` with no row cap. A store fault is
/// an error (the caller answers 503), never an undercount or a zero.
[[nodiscard]] inline std::expected<int, StoreReadError>
own_pending_count(const ApprovalManager& mgr, const std::string& username) {
    // An empty `submitted_by` is "no filter" to the store: never let it reach the query.
    if (username.empty())
        return std::unexpected(StoreReadError{"own pending approval count: empty username", ""});
    return mgr.pending_count_by_submitter_checked(username);
}

} // namespace yuzu::server
