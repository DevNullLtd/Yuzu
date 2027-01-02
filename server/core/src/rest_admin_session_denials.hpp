#pragma once

/// @file rest_admin_session_denials.hpp
/// The three credential-class refusals that run FIRST on a REST route gated by
/// `is_rbac_administrator` (rbac_admin_predicate.hpp), each answering its own specific audit reason
/// rather than the predicate's generic "caller is not a durable RBAC administrator":
///
///   * `deny_service_scoped_token`: a service-scoped API token (`token_scope_service` non-empty)
///     must never reach a fleet-wide administrator action.
///   * `deny_engine_session`: an engine principal must never mutate through a human admin route
///     (design doc auth-engine-principals-design.md section 9, keyed on `Session::is_engine()`).
///   * `deny_mcp_token_session`: an MCP-tier bearer of ANY tier must never reach a REST admin
///     route. `is_rbac_administrator(..., RbacAdminSurface::kRest)` also denies it structurally, but
///     the caller may well BE a durable administrator, so the denial must name the TRANSPORT, not
///     claim missing authority (CC7.2 audit-evidence accuracy; A2, PR #4985 round 2).
///
/// ONE copy of each (the MCP-tier decision and its audit detail text are `is_mcp_tier_session` and
/// `mcp_token_denial_audit_detail`, also taken by the dashboard route's own refusal).
/// `rest_api_v1.cpp` (the A2/A1 routes, the Guardian policy-generation raise, and, for
/// `deny_mcp_token_session` alone, the Guardian Baseline deploy and delete routes, which are
/// gated by a plain permission rather than the predicate) and `hardware_routes.cpp` (the removals
/// epoch bump) both call these; EXTEND them, never fork a
/// per-file copy (the A2/A1 row of `.claude/routed-concerns-access-control.md`). A route calls all
/// three, in this order, right after `auth_fn` and BEFORE the predicate. Each returns true (having
/// already written the 403 A4 body and a `denied` row) when the caller must stop.

#include <httplib.h>

#include "rest_a4_envelope_http.hpp"
#include "rest_audit.hpp"

#include <yuzu/server/auth_types.hpp>

#include <functional>
#include <string>
#include <string_view>

namespace yuzu::server::detail {

/// A service-scoped token's refusal. `count_fn` (may be empty) is told the securable the deny is
/// counted under (`yuzu_auth_service_scope_default_denied_total{path_class="rest"}`); `permission`
/// is the securable named in the 403 body ("" is counted as "unspecified").
template <class AuditFn>
[[nodiscard]] inline bool
deny_service_scoped_token(const auth::Session& s, const httplib::Request& req,
                          httplib::Response& res, const AuditFn& audit_fn,
                          const std::function<void(const std::string&)>& count_fn,
                          const std::string& action, const std::string& target_type,
                          const std::string& audit_detail, const std::string& message,
                          const std::string& target_id, const std::string& permission) {
    if (s.token_scope_service.empty())
        return false;
    if (count_fn)
        count_fn(permission.empty() ? std::string("unspecified") : permission);
    // The cid is minted BEFORE the audit call so the persisted row carries the id the response
    // header echoes (the A4 contract). Through try_persist_audit, not a bare audit_fn call: a
    // throwing sink must not turn the intended 403 into an uncaught-exception 500.
    const auto cid = make_correlation_id();
    (void)try_persist_audit(audit_fn, req, action, "denied", target_type, target_id,
                            audit_detail + "; cid=" + cid);
    // erase-then-set: httplib's Response::headers is a multimap and set_header alone is a bare
    // emplace, so a caller that already set X-Correlation-Id would ship BOTH values on the wire.
    res.headers.erase("X-Correlation-Id");
    res.set_header("X-Correlation-Id", cid);
    res.status = 403;
    res.set_content(error_json_a4(403, message, cid, A4ErrorOpts{.permission = permission}),
                    "application/json");
    return true;
}

/// An engine session's refusal. #2466/#2406: a dropped denial-audit surfaces via Sec-Audit-Failed
/// (the 403 stands; a denial commits no mutation, so it does not fail closed).
template <class AuditFn>
[[nodiscard]] inline bool deny_engine_session(const auth::Session& s, const httplib::Request& req,
                                              httplib::Response& res, const AuditFn& audit,
                                              const char* action, const char* target,
                                              const char* target_id = "") {
    if (!s.is_engine())
        return false;
    (void)emit_behavioral_audit(audit, req, res, action, "denied", target, target_id,
                                "engine_session_denied");
    res.status = 403;
    res.set_content(a4_error(res, "engine principals cannot access this endpoint"),
                    "application/json");
    return true;
}

/// The ONE decision that a session is an MCP-tier bearer a human-facing route refuses, and the ONE
/// spelling of its `denied` audit detail. `surface` names the route family in the text ("admin"
/// for a REST admin route, "dashboard" for a dashboard fragment). Every surface that refuses an
/// MCP-tier bearer takes both from here, so the audit evidence for the refusal reads the same
/// whichever transport it came through.
[[nodiscard]] inline bool is_mcp_tier_session(const auth::Session& s) {
    return !s.mcp_tier.empty();
}
[[nodiscard]] inline std::string mcp_token_denial_audit_detail(std::string_view surface,
                                                               std::string_view mcp_tier) {
    return "MCP token blocked from " + std::string(surface) + " route (mcp_tier='" +
           std::string(mcp_tier) + "')";
}

/// An MCP-tier bearer's refusal. `tool_names` is the MCP tool (or tools) the 403 body points at.
/// A route with no MCP tool to point at passes its own `message`, which then replaces that body
/// text.
template <class AuditFn>
[[nodiscard]] inline bool deny_mcp_token_session(
    const auth::Session& s, const httplib::Request& req, httplib::Response& res,
    const AuditFn& audit, const char* action, const char* target,
    const char* tool_names = "assign_rbac_role/unassign_rbac_role/set_rbac_enforcement",
    const char* target_id = "", const char* message = nullptr) {
    if (!is_mcp_tier_session(s))
        return false;
    (void)emit_behavioral_audit(audit, req, res, action, "denied", target, target_id,
                                mcp_token_denial_audit_detail("admin", s.mcp_tier));
    res.status = 403;
    res.set_content(a4_error(res, message != nullptr
                                      ? std::string(message)
                                      : std::string("MCP tokens cannot perform admin operations; "
                                                    "use the MCP tool ") +
                                            tool_names + " instead"),
                    "application/json");
    return true;
}

} // namespace yuzu::server::detail
