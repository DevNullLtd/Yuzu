#pragma once

/// @file instruction_authority.hpp
/// The request principal's authority over ONE instruction id, shared by every surface that stores
/// a policy fragment (`POST /api/policy-fragments`, `POST /api/product-packs`). A fragment's
/// check / postCheck / fix instruction later runs through the evaluator as the SYSTEM caller: at
/// fire time the dispatch gate (G01) refuses every approval-gated, Destructive or reserved pair,
/// but nobody's per-action RBAC or per-device visibility is consulted.
/// The closure resolves the instruction id to its (plugin, action), runs the SHARED
/// `authorize_dispatch` dry run for the request's principal as a NON-system caller, and reports
/// the pair it resolved. server.cpp defines it ONCE and hands the same closure to every storing
/// surface; an unwired closure REFUSES (fail closed). A new route that stores a fragment must take
/// this closure and pass the resulting pairs to `PolicyStore::create_fragment`, which has no
/// default for them.
///
/// The pair is TWO fields, `plugin` and `action`, never one joined string: both parts may contain
/// '.', so `("a.b","c")` and `("a","b.c")` would join to the same text.
///
/// An outage is never a denial. When a store the decision depends on cannot be read (the
/// instruction store, the RBAC store behind a `forbidden` answer, the plugin-config store behind
/// a `kill_switched` answer), the closure answers 503, and every surface audits a 503 as an
/// `error` with reason `authorization_unavailable`, never as `denied`.

#include "authz_model.hpp"
#include "dispatch_denial.hpp"

#include <httplib.h>

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>

namespace yuzu::server {

struct InstructionAuthority {
    bool ok{false};
    int status{403};     ///< HTTP status to answer when !ok (400 unknown, 401, 403 refused, 503)
    std::string message; ///< operator-facing refusal text when !ok
    std::string plugin;  ///< the plugin the instruction id resolved to (when ok)
    std::string action;  ///< the action the instruction id resolved to (when ok)
    /// When `status` is 403 from the dispatch dry run: its reason token (`forbidden`,
    /// `kill_switched`, ...), for the audit row. Empty otherwise.
    std::string denial_reason;
};

/// How a surface audits a refused `InstructionAuthority`, decided by its status alone so every
/// surface (fragment create, re-approve, pack install, remediate) records the same thing.
struct AuthorityRefusalAudit {
    std::string_view result; ///< audit result: `error` for an outage, `denied` otherwise
    std::string_view reason; ///< audit reason token
    bool retryable{false};   ///< the answer may change on retry (an outage)
};

[[nodiscard]] constexpr AuthorityRefusalAudit classify_authority_refusal(int status) noexcept {
    switch (status) {
        case 503: return {"error", "authorization_unavailable", true};
        case 400: return {"denied", "instruction_unknown", false};
        case 401: return {"denied", "unauthenticated", false};
        default: return {"denied", "instruction_not_authorized", false};
    }
}

/// Whether a dispatch dry-run refusal is really an outage: a `forbidden` answer while the RBAC
/// read behind it could not be confirmed, or a `kill_switched` answer while the kill-switch read
/// could not be confirmed (the shared gate reads a degraded config store as "disabled"). Every
/// other reason is a definite answer.
[[nodiscard]] constexpr bool dispatch_denial_is_outage(detail::DispatchDenialReason reason,
                                                       bool rbac_read_unavailable,
                                                       bool kill_switch_read_unavailable) noexcept {
    switch (reason) {
        case detail::DispatchDenialReason::Forbidden: return rbac_read_unavailable;
        case detail::DispatchDenialReason::KillSwitched: return kill_switch_read_unavailable;
        case detail::DispatchDenialReason::Unclassified:
        case detail::DispatchDenialReason::Ambiguous:
        case detail::DispatchDenialReason::AnonymousOperator:
        case detail::DispatchDenialReason::ApprovalRequired: return false;
    }
    return false;
}

/// How long a client should wait before retrying an `authorization_unavailable` answer.
inline constexpr std::int64_t kAuthorizationRetryAfterMs = 5000;

using AuthorizeInstructionFn =
    std::function<InstructionAuthority(const httplib::Request&, const std::string& instruction_id)>;

/// The devices the request's principal may execute on (`derive_exec_visible`, through the same
/// `derive_dispatch_caller` the closure above uses). In `visible`, `nullopt` means unfiltered and
/// present-empty means none; a request with no principal resolves to NONE. `available` is false
/// when an RBAC read the answer depends on failed: `visible` is then deny-all, and the route
/// answers 503 rather than "outside your visible device scope". An UNWIRED function must never be
/// read as unfiltered: the operator remediation route substitutes deny-all for it.
struct CallerVisibility {
    bool available{false};
    authz::VisibleSet visible{authz::deny_all()};
};
using CallerVisibleFn = std::function<CallerVisibility(const httplib::Request&)>;

} // namespace yuzu::server
