#pragma once

/// @file policy_admin_routes.hpp
/// Policy/fragment MUTATOR + dispatch routes, split out of
/// `compliance_routes.cpp` by ADR-0031 WS-A4 Task B: POST/DELETE
/// policy-fragments, POST/DELETE policies, enable/disable/invalidate(-all),
/// evaluate, remediate.
///
/// **DELIBERATELY OUTSIDE the seam-closure enforced set
/// (`scripts/ci/check-seam-closure.py`'s `compliance` family).** INV-31-4
/// ("no private core API") requires a seam method to mirror a public
/// REST/MCP resource 1:1 — these handlers have NO public v1 REST or MCP
/// twin (they are legacy `/api/...` dashboard-only routes), so wrapping them
/// behind `ComplianceApi` would itself mint a private core API rather than
/// close one. This is a WS-A3 gap for the compliance family (no public
/// mutator surface yet), tracked on the `/split` delivery matrix — not an
/// oversight of this split. `PolicyAdminRoutes` therefore keeps direct
/// `PolicyStore`/`PolicyEvaluator` access BY DESIGN, exactly as it did
/// inside `ComplianceRoutes` before this split — only the file moved.

#include <yuzu/server/auth_types.hpp>

#include "http_route_sink.hpp"
#include "instruction_authority.hpp"
#include "policy_dispatch.hpp"
#include "policy_store.hpp"

#include <yuzu/metrics.hpp>

#include <httplib.h>
#include <nlohmann/json.hpp>

#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace yuzu::server {

class PolicyEvaluator;

/// Policy/fragment mutator routes — POST/DELETE /api/policy-fragments*,
/// POST/DELETE/enable/disable/invalidate(-all)/evaluate/remediate
/// /api/policies*. See the file banner above for why this stays outside the
/// compliance family's seam-closure enforcement.
class PolicyAdminRoutes {
public:
    using AuthFn =
        std::function<std::optional<auth::Session>(const httplib::Request&, httplib::Response&)>;
    using PermFn =
        std::function<bool(const httplib::Request&, httplib::Response&,
                           const std::string& securable_type, const std::string& operation)>;
    using AuditFn = std::function<bool(const httplib::Request&, const std::string& action,
                                       const std::string& result, const std::string& target_type,
                                       const std::string& target_id, const std::string& detail)>;
    using EmitEventFn = std::function<void(const std::string& event_type,
                                           const httplib::Request& req,
                                           const nlohmann::json& attrs,
                                           const nlohmann::json& payload_data)>;

    /// WP06 F4: see `instruction_authority.hpp`. Unwired (or unresolvable) = REFUSED, fail closed:
    /// a fragment that names an instruction is not stored without it. A fragment that names none
    /// needs no authoriser.
    using InstructionAuthority = ::yuzu::server::InstructionAuthority;
    using AuthorizeInstructionFn = ::yuzu::server::AuthorizeInstructionFn;
    void set_authorize_instruction_fn(AuthorizeInstructionFn fn) {
        authorize_instruction_fn_ = std::move(fn);
    }

    /// #9402: asked before a policy is created on a fragment that has a pair snapshot. Unwired =
    /// REFUSED for such a fragment (fail closed).
    using PolicyBindingRefusalFn = ::yuzu::server::PolicyBindingRefusalFn;
    void set_policy_binding_refusal_fn(PolicyBindingRefusalFn fn) {
        policy_binding_refusal_fn_ = std::move(fn);
    }

    /// WP06 F4 (F1): the devices the operator of a manual remediation may execute on. The fix
    /// reaches only targets inside this set, decided before any claim is taken. UNWIRED = none
    /// (fail closed), never unfiltered.
    using CallerVisibleFn = ::yuzu::server::CallerVisibleFn;
    void set_caller_visible_fn(CallerVisibleFn fn) { caller_visible_fn_ = std::move(fn); }

    /// Register all policy/fragment mutator routes on the given server.
    ///
    /// Production overload — wraps `httplib::Server&` in an HttplibRouteSink
    /// and delegates to the sink-based overload below.
    void register_routes(httplib::Server& svr,
                         AuthFn auth_fn,
                         PermFn perm_fn,
                         AuditFn audit_fn,
                         EmitEventFn emit_event_fn,
                         PolicyStore* policy_store,
                         PolicyEvaluator* policy_evaluator = nullptr,
                         /// #2500 - counts a refused remediation target. nullptr = no metric;
                         /// the REFUSAL never depends on this being wired.
                         yuzu::MetricsRegistry* metrics = nullptr);

    /// Sink-based overload — used by tests. See `tests/unit/server/test_route_sink.hpp`.
    void register_routes(HttpRouteSink& sink,
                         AuthFn auth_fn,
                         PermFn perm_fn,
                         AuditFn audit_fn,
                         EmitEventFn emit_event_fn,
                         PolicyStore* policy_store,
                         PolicyEvaluator* policy_evaluator = nullptr,
                         yuzu::MetricsRegistry* metrics = nullptr);

private:
    /// Authoring-time check (G01), advisory: the dispatch seam is the control. For each
    /// instruction id a policy or fragment is about to use, ask the evaluator whether a policy
    /// may dispatch it. A refused pair answers 400 and writes a denied audit row carrying the
    /// reason token; a degraded lookup answers 503 (never an accept); an instruction that
    /// does not exist yet is allowed. Returns true when it wrote the response. A no-op when no
    /// evaluator is wired (nothing would be dispatched either).
    bool refuse_unusable_instructions(const httplib::Request& req, httplib::Response& res,
                                      const std::vector<std::string>& instruction_ids,
                                      const char* audit_verb, const char* target_type,
                                      const std::string& target_id);

    /// cpp-g8-2: answers 503 (no retry hint) and audits `error reason=session_unwired` when the
    /// routes were registered with no session lookup and an approver must be named.
    void refuse_session_unwired(const httplib::Request& req, httplib::Response& res,
                                const char* audit_verb, const std::string& audit_target);

    /// WP06 F4: authorise the request principal for every instruction a fragment's YAML names, in
    /// check, fix, postCheck order, and build the snapshot of what was authorised (D8: one
    /// `{"plugin","action"}` object per id, as JSON text in `instruction_pairs_out`). A fragment
    /// that names none is admitted with an empty snapshot. Writes the refusal and a denied audit
    /// row, and returns false, on the first refusal; an unwired authoriser refuses (503).
    /// `audit_verb` and `audit_target` name the denied audit row (`policy_fragment.create` for the
    /// fragment's name, `policy_fragment.reapprove` for its id).
    bool authorize_fragment_instructions(const httplib::Request& req, httplib::Response& res,
                                         const std::string& yaml_source,
                                         std::string& instruction_pairs_out,
                                         const char* audit_verb = "policy_fragment.create",
                                         const std::string& audit_target = {});

    /// The 409 for a refused dispatch on /evaluate and /remediate, through the shared A4
    /// builder. The reason token is in the remediation text.
    static void answer_dispatch_refused(httplib::Response& res, PolicyDispatchDenialReason reason,
                                        std::string_view fragment_id = {});
    /// The policy's fragment id, or "" when it cannot be read (er-2: named in a snapshot 409).
    [[nodiscard]] std::string fragment_of(const std::string& policy_id) const;

    AuthFn auth_fn_;
    PermFn perm_fn_;
    AuditFn audit_fn_;
    EmitEventFn emit_event_fn_;
    AuthorizeInstructionFn authorize_instruction_fn_;
    PolicyBindingRefusalFn policy_binding_refusal_fn_;
    CallerVisibleFn caller_visible_fn_;
    PolicyStore* policy_store_{};
    PolicyEvaluator* policy_evaluator_{};
    yuzu::MetricsRegistry* metrics_{};
};

} // namespace yuzu::server
