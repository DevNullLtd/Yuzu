#include "authz_gates.hpp"

#include "auth_routes.hpp"
#include "authz_model.hpp"
#include "authz_topology_floor.hpp" // #4031: topology_floor_applies — see this gate's floor-check block
#include "mcp_jsonrpc.hpp" // mcp::error_response: the MCP surface answers a gate refusal as a JSON-RPC error
#include "mcp_policy.hpp" // mcp::tier_allows — #3290 Phase 2 caller-class parity with require_permission/require_list_read
#include "rbac_store.hpp" // kRbacErr*: the store error strings ceiling_degrade_reason matches
#include "rest_a4_envelope_http.hpp"
#include "service_minter_authority.hpp" // authz::minter_account_state / MinterResult
#include "service_scope_policy.hpp" // authz::kServiceTagKey — #3289 single confinement-key definition

#include <yuzu/log_token.hpp>
#include <yuzu/metrics.hpp> // MetricsRegistry: #4031 topology-floor-denied counter

#include <nlohmann/json.hpp>
#include <spdlog/spdlog.h>

#include <cassert>
#include <expected>
#include <string>
#include <string_view>
#include <unordered_set>

namespace {
constexpr const char* kMinterRefusedMetric = "yuzu_auth_service_token_minter_refused_total";
constexpr const char* kMinterReachRefusedMetric =
    "yuzu_auth_service_token_minter_reach_refused_total";
} // namespace

namespace yuzu::server {

namespace {

/// A refusal a gate wrote into `res` as REST's A4 envelope, as the JSON-RPC error of the MCP
/// request it answers: the request's own id, `error.data` carrying the correlation id, the
/// nullable `retry_after_ms` and any remediation, permission or reason the gate named. The HTTP
/// status the gate set is kept. A body that is not the A4 envelope still answers, with the
/// status's own wording and a fresh correlation id.
std::string mcp_refusal_body(const httplib::Request& req, const httplib::Response& res) {
    nlohmann::json id = nullptr;
    const auto request = nlohmann::json::parse(req.body, nullptr, /*allow_exceptions=*/false);
    if (request.is_object()) {
        const auto it = request.find("id");
        if (it != request.end() && (it->is_string() || it->is_number_integer()))
            id = *it;
    }
    const auto rest = nlohmann::json::parse(res.body, nullptr, /*allow_exceptions=*/false);
    const nlohmann::json empty = nlohmann::json::object();
    const auto& err = (rest.is_object() && rest.contains("error") && rest["error"].is_object())
                          ? rest["error"]
                          : empty;
    const auto text = [&](const char* key) -> std::string {
        const auto it = err.find(key);
        return it != err.end() && it->is_string() ? it->get<std::string>() : std::string();
    };
    std::string cid = text("correlation_id");
    if (cid.empty())
        cid = res.get_header_value("X-Correlation-Id");
    if (cid.empty())
        cid = detail::make_correlation_id();
    nlohmann::json data = {{"correlation_id", cid}, {"retry_after_ms", nullptr}};
    if (const auto it = err.find("retry_after_ms"); it != err.end() && it->is_number_integer())
        data["retry_after_ms"] = *it;
    for (const char* key : {"remediation", "permission", "reason"})
        if (const auto value = text(key); !value.empty())
            data[key] = value;
    std::string message = text("message");
    if (message.empty())
        message = res.status == 401 ? "unauthorized"
                  : res.status == 403 ? "permission denied"
                                      : "authorization unavailable";
    const int code = (res.status == 401 || res.status == 403) ? mcp::kPermissionDenied
                                                              : mcp::kInternalError;
    return mcp::error_response(id, code, message, data.dump());
}

/// Built first in a gate that renders its own refusal: when the gate returns with a refusal in
/// `res` and the request is an MCP call, the refusal becomes the JSON-RPC error. A REST request
/// and an admit leave `res` as it is.
class McpRefusalAnswer {
public:
    McpRefusalAnswer(const httplib::Request& req, httplib::Response& res) noexcept
        : req_(req), res_(res) {}
    McpRefusalAnswer(const McpRefusalAnswer&) = delete;
    McpRefusalAnswer& operator=(const McpRefusalAnswer&) = delete;
    ~McpRefusalAnswer() {
        if (res_.status < 400 || !req_.path.starts_with("/mcp/v1"))
            return;
        try {
            res_.body = mcp_refusal_body(req_, res_);
            res_.set_header("Content-Type", "application/json");
        } catch (...) { // an answer that cannot be rewritten stays the gate's own refusal
        }
    }

private:
    const httplib::Request& req_;
    httplib::Response& res_;
};

} // namespace

void authz::seed_service_scope_unrestricted_refusal_metrics(yuzu::MetricsRegistry& metrics) {
    metrics.describe("yuzu_server_authz_service_scope_unrestricted_refused_total",
                     "Requests refused because a service-scoped session would have been handed "
                     "unrestricted list authority, by gate (fleet_read, list_read) and site "
                     "(engine_entry = a corrupted scope_service on an engine credential, "
                     "refused 403; postcondition = the admit would have been unrestricted, "
                     "refused 500). Any non-zero value is an authorization invariant violation: "
                     "investigate the audit trail for the principal.",
                     "counter");
    for (const char* gate : {"fleet_read", "list_read"})
        for (const char* site : {"engine_entry", "postcondition"})
            metrics.counter("yuzu_server_authz_service_scope_unrestricted_refused_total",
                            {{"gate", gate}, {"site", site}});

    // Seeded from the same boot call: the refusals on the account that minted the token.
    metrics.describe(kMinterRefusedMetric,
                     "Service-scoped token requests refused on the account that created the "
                     "token, by reason (grant_missing = the account does not hold the "
                     "permission at the per-device gate, account_inactive = the account is "
                     "deactivated or no longer exists, read_degraded = a read needed to answer "
                     "failed, refused with a retryable 503).",
                     "counter");
    for (const char* reason : {"grant_missing", "account_inactive", "read_degraded"})
        metrics.counter(kMinterRefusedMetric, {{"reason", reason}});

    metrics.describe(kMinterReachRefusedMetric,
                     "Dispatch-reach computations for a service-scoped token that found the "
                     "account that created it deactivated or removed (account_inactive) or "
                     "unreadable (read_degraded) and so reached no device. Counted once per "
                     "computation, with no audit row of its own; a request also refused at a "
                     "permission gate is counted there too, under the refusal counter.",
                     "counter");
    for (const char* reason : {"account_inactive", "read_degraded"})
        metrics.counter(kMinterReachRefusedMetric, {{"reason", reason}});
}

void authz::count_minter_reach_refused(yuzu::MetricsRegistry* metrics, const char* reason) {
    if (metrics)
        metrics->counter(kMinterReachRefusedMetric, {{"reason", reason}}).increment();
}

const char* authz::ceiling_degrade_reason(std::string_view read_error) noexcept {
    // Closed label set of yuzu_server_rbac_read_degrade_total for the ceiling read:
    // {pool_acquire_timeout, query_error}. The read is breaker-gated, so an open breaker
    // (kRbacErrCircuitBreakerOpen) is reported under the same label the hot authz path uses
    // for it (pool_acquire_timeout), as is a pool acquire that timed out
    // (kRbacErrPoolAcquireTimeout). Everything else, including kRbacErrStoreNotOpen and a
    // "query failed: ..." message, is a query error. The constants are the producers' own
    // (rbac_store.hpp); never re-type their text here.
    return (read_error.starts_with(kRbacErrPoolAcquireTimeout) ||
            read_error.starts_with(kRbacErrCircuitBreakerOpen))
               ? "pool_acquire_timeout"
               : "query_error";
}

authz::CeilingResult authz::service_ceiling_check(const RbacStore& store,
                                                  const std::string& securable_type,
                                                  const std::string& operation) {
    // The read lives in ONE place, RbacStore::role_permission_allowed_checked (the pair's one
    // row: `allow` admits, `deny`, another effect text or an absent pair refuses). Only a
    // failed read is mapped differently here: reported as Degraded, not folded into a deny.
    auto allowed = store.role_permission_allowed_checked("ITServiceOwner", securable_type,
                                                         operation);
    if (!allowed)
        return CeilingResult{CeilingVerdict::Degraded, ceiling_degrade_reason(allowed.error())};
    return CeilingResult{*allowed ? CeilingVerdict::Admit : CeilingVerdict::Deny, nullptr};
}

void AuthRoutes::respond_ceiling_degraded(const httplib::Request& req, httplib::Response& res,
                                          const std::string& audit_action,
                                          const std::string& audit_detail,
                                          const authz::CeilingResult& ceiling) {
    // A Degraded ITServiceOwner ceiling read, shared by require_fleet_read and
    // require_scoped_permission (and require_permission's dormant guard where its allow-list
    // would admit): counted under the closed yuzu_server_rbac_read_degrade_total label (the
    // ceiling read does not count itself), then answered by respond_authority_degraded. The
    // caller still refuses the request (fail CLOSED).
    // Precondition: every caller passes a Degraded verdict. A misuse is a programming error
    // caught in debug builds; in release the response below is still a refusal (fail CLOSED,
    // never an admit), with the counter label falling back to query_error.
    assert(ceiling.verdict == authz::CeilingVerdict::Degraded &&
           "respond_ceiling_degraded: caller must pass a Degraded ceiling verdict");
    if (auto* m = auth_mgr_.metrics_registry()) {
        m->counter("yuzu_server_rbac_read_degrade_total",
                   {{"reason", ceiling.degrade_reason ? ceiling.degrade_reason : "query_error"}})
            .increment();
    }
    respond_authority_degraded(req, res, audit_action, "", "", audit_detail,
                               "authorization store degraded, cannot verify the "
                               "service-token ceiling");
}

void AuthRoutes::respond_authority_degraded(const httplib::Request& req, httplib::Response& res,
                                            const std::string& audit_action,
                                            const std::string& target_type,
                                            const std::string& target_id,
                                            const std::string& audit_detail,
                                            const std::string& message) {
    // The ONE emission for a service-token authority read that failed: an outage is not a
    // missing grant, so it is a retryable 503 (never the 403 of a definitive deny) with an
    // audit detail the caller words truthfully. No `.permission`: an outage is not cured by
    // any grant (routed-concern clause 5).
    audit_log(req, audit_action, "denied", target_type, target_id, audit_detail);
    res.status = 503;
    res.set_content(
        detail::a4_denial(res, 503, message, detail::A4ErrorOpts{.retry_after_ms = 5000}),
        "application/json");
}

void AuthRoutes::refuse_service_minter(const httplib::Request& req, httplib::Response& res,
                                       const std::string& audit_action,
                                       const std::string& target_type, const std::string& target_id,
                                       const std::string& perm, const authz::MinterResult& minter,
                                       authz::MinterRefusalForm form, const std::string& token_id) {
    assert(minter.verdict != authz::MinterVerdict::Admit &&
           "refuse_service_minter: caller must pass a refusing verdict");
    const bool degraded = minter.verdict == authz::MinterVerdict::Degraded;
    const bool inactive = minter.verdict == authz::MinterVerdict::DenyInactive;
    if (auto* m = auth_mgr_.metrics_registry()) {
        m->counter(kMinterRefusedMetric, {{"reason", degraded   ? "read_degraded"
                                                     : inactive ? "account_inactive"
                                                                : "grant_missing"}})
            .increment();
    }
    // What every audit row for this refusal ends with: which token, and which pair. Both are
    // server-made values (a hex display id and a fixed securable:operation), neutralised anyway.
    const std::string subject = "; token=" + ::yuzu::log_token(token_id) +
                                "; permission=" + ::yuzu::log_token(perm);
    if (degraded) {
        // yuzu_server_rbac_read_degrade_total is NOT bumped here: unlike the ceiling read, the
        // RbacStore and ManagementGroupStore reads behind a minter verdict count their own
        // failures, and a local account read has its own counter (an SSO minter's SCIM read has
        // none).
        respond_authority_degraded(
            req, res, audit_action, target_type, target_id,
            std::string("service-scoped token blocked: read degraded resolving the minting "
                        "account's authority (source=") +
                (minter.degrade_source ? minter.degrade_source : "unknown") + ")" + subject,
            "authorization store degraded, cannot verify the token minter's authority");
        return;
    }

    const bool allow_list = form == authz::MinterRefusalForm::kAllowList;
    std::string detail_text = "service-scoped token blocked: minting account is not active";
    if (!inactive)
        detail_text = "service-scoped token blocked: minting account lacks " + perm +
                      (allow_list ? "" : " for this agent");
    audit_log(req, audit_action, "denied", target_type, target_id, detail_text + subject);

    // Fixed text: no username and no scope value. `.permission` is named only where granting
    // it to the minting account WOULD admit, unless an explicit deny applies (the per-device
    // gate, with the active account, ceiling and service tag already passed).
    detail::A4ErrorOpts opts;
    std::string message;
    if (allow_list) {
        message = "service-scoped token does not grant " + perm +
                  " (requires ITServiceOwner AND an explicit service-scope allow-list entry, "
                  "and an active minting account must hold it)";
    } else if (inactive) {
        message = "service-scoped token refused: the account that created it is deactivated, "
                  "no longer exists, or is a single-sign-on account with no account row yet "
                  "(its row is written when the person signs in). Revoke this token and create "
                  "a new one from an active account";
        opts.reason = "minter_account_inactive";
    } else {
        message = "service-scoped token does not grant " + perm +
                  " on this device: the account that created the token does not hold it for "
                  "this device";
        opts.permission = perm;
        opts.reason = "minter_grant_missing";
    }
    res.status = 403;
    res.set_content(detail::a4_denial(res, 403, message, opts), "application/json");
}

ScopedGateOutcome AuthRoutes::service_ceiling_pair(const httplib::Request& req,
                                                   httplib::Response& res,
                                                   const auth::Session& session,
                                                   const std::string& securable_type,
                                                   const std::string& operation,
                                                   bool write_response) {
    if (session.token_scope_service.empty())
        return ScopedGateOutcome::Admitted;
    const std::string perm = securable_type + ":" + operation;
    // No RBAC store is no verdict: refused as an unreadable ceiling, never admitted.
    const authz::CeilingResult ceiling =
        rbac_store_ ? authz::service_ceiling_check(*rbac_store_, securable_type, operation)
                    : authz::CeilingResult{authz::CeilingVerdict::Degraded, "query_error"};
    if (ceiling.verdict == authz::CeilingVerdict::Admit)
        return ScopedGateOutcome::Admitted;
    if (ceiling.verdict == authz::CeilingVerdict::Degraded) {
        if (write_response)
            respond_ceiling_degraded(req, res, "auth.scoped_permission_required",
                                     "service-scoped token blocked: RBAC read degraded resolving "
                                     "the ITServiceOwner ceiling for the live read's " + perm,
                                     ceiling);
        return ScopedGateOutcome::Unavailable;
    }
    // Everything that is not an explicit Admit is refused, an out-of-range value included.
    if (write_response) {
        audit_log(req, "auth.scoped_permission_required", "denied", "", "",
                  "service-scoped token blocked: lacks ITServiceOwner permission " + perm +
                      " for the live read");
        res.status = 403;
        // No `.permission` (routed-concern clause 5): no grant of the minter's would admit this
        // token, only a change to the ITServiceOwner ceiling.
        detail::A4ErrorOpts opts;
        opts.reason = "dispatch_denied";
        res.set_content(detail::a4_denial(res, 403,
                                          "service-scoped token does not grant " + perm +
                                              " (the ITServiceOwner ceiling does not hold it); "
                                              "nothing was sent",
                                          opts),
                        "application/json");
    }
    return ScopedGateOutcome::Denied;
}

void AuthRoutes::refuse_service_scoped_unrestricted(const httplib::Request& req,
                                                    httplib::Response& res,
                                                    const auth::Session& session,
                                                    const std::string& perm,
                                                    authz::UnrestrictedRefusalGate gate,
                                                    authz::UnrestrictedRefusalSite site) {
    // Shared by both list gates; each caller still refuses the request itself (fail CLOSED).
    // Fixed audit text: the scope value is never echoed. Not retryable, so no retry hint. The
    // postcondition site also covers an admit with no session to check; the audit text is the
    // same for that case.
    const bool entry = site == authz::UnrestrictedRefusalSite::kEngineEntry;
    const bool fleet = gate == authz::UnrestrictedRefusalGate::kFleetRead;
    if (auto* m = auth_mgr_.metrics_registry()) {
        m->counter("yuzu_server_authz_service_scope_unrestricted_refused_total",
                   {{"gate", fleet ? "fleet_read" : "list_read"},
                    {"site", entry ? "engine_entry" : "postcondition"}})
            .increment();
    }
    spdlog::log(entry ? spdlog::level::err : spdlog::level::critical,
                "{}: refused service-scoped session principal={} for {} ({})",
                fleet ? "fleet_read" : "list_read", ::yuzu::log_token(session.username), perm,
                entry ? "corrupted scope_service on an engine credential"
                      : "admit would have been unrestricted, or carried no session");
    audit_log(req, fleet ? "auth.fleet_read_required" : "auth.permission_required",
              entry ? "denied" : "failure", "", "",
              entry ? "engine principal denied: corrupted scope_service on engine session"
                    : "service-scoped session admitted with unrestricted authority: "
                      "authorization invariant violated");
    // No `.permission` (routed-concern clause 5): no grant of `perm` admits this caller.
    res.status = entry ? 403 : 500;
    res.set_content(detail::a4_denial(res, res.status,
                                      entry ? "permission denied: " + perm
                                            : std::string("authorization invariant violated")),
                    "application/json");
}

std::expected<authz::ListAuthority, authz::GateFailure>
AuthRoutes::admit_fleet_read(const httplib::Request& req, httplib::Response& res,
                             const auth::Session& session, const std::string& perm,
                             authz::VisibleSet scope) {
    // The ONLY ListAuthority construction in this gate, so a branch added later cannot hand a
    // service-scoped session unrestricted authority (the constructor is AuthRoutes-private).
    if (!authz::service_scope_authority_ok(session, scope)) {
        refuse_service_scoped_unrestricted(req, res, session, perm,
                                           authz::UnrestrictedRefusalGate::kFleetRead,
                                           authz::UnrestrictedRefusalSite::kPostcondition);
        return std::unexpected(authz::GateFailure::InvariantViolated);
    }
    return authz::ListAuthority(std::move(scope));
}

std::expected<authz::ListAuthority, authz::GateFailure>
AuthRoutes::require_fleet_read(const httplib::Request& req, httplib::Response& res,
                               const std::string& securable_type, const std::string& operation,
                               std::optional<auth::Session>* admitted_session) {
    const McpRefusalAnswer mcp_refusal_answer(req, res);
    auto session = require_auth(req, res);
    if (!session)
        // require_auth already wrote the 401 response (unaudited — matches
        // require_admin/require_permission's existing convention: audit
        // trail begins at the first post-authentication decision, not at
        // require_auth itself).
        return std::unexpected(authz::GateFailure::Unauthenticated);
    // Every decision below is about this one session. Meaningful only when the gate admits.
    if (admitted_session)
        *admitted_session = *session;

    const std::string perm = securable_type + ":" + operation;

    // Structurally Read-only (mirrors require_list_read): the legacy-open
    // AdmitAll branch below has no MCP approval-ticket check (that only
    // fires inside require_permission's own mcp_tier branch), so a mutation
    // must never reach it through this gate.
    if (operation != "Read") {
        audit_log(req, "auth.fleet_read_required", "denied", "", "",
                  "fleet read gate accepts Read operations only: " + perm);
        res.status = 403;
        res.set_content(detail::a4_denial(res, 403,
                                          "fleet read gate accepts Read operations only",
                                          detail::A4ErrorOpts{.permission = perm}),
                        "application/json");
        return std::unexpected(authz::GateFailure::Forbidden);
    }

    // #3290 Phase 2 — caller-class parity with require_permission/
    // require_list_read (this gate previously had none of the branches
    // below, which is a security regression once a route actually migrates
    // onto it: an engine principal under RBAC-off would otherwise fall
    // through to authorize_list_read's legacy-open AdmitAll, and a
    // JIT-elevated operator with no underlying RBAC grant would otherwise
    // 403 at the management-group axis below). Canon order (routed-concern
    // "Service-scoped API token confinement" clause 2): elevated -> engine
    // -> mcp_tier -> service -> RBAC.

    // JIT admin elevation: same semantics as require_permission/
    // require_list_read — full admin for the elevation window, no
    // underlying grant needed, and never reachable by a service-scoped
    // token (elevate_session never runs for MCP/service tokens). Do NOT
    // call authorize_list_read for an elevated session: it has no elevation
    // concept, so an elevated session with zero RBAC grants would otherwise
    // be denied (the regression the first #3038 fix attempt shipped,
    // closed in require_list_read and mirrored here).
    if (auth::is_elevated(*session) && session->token_scope_service.empty())
        return admit_fleet_read(req, res, *session, perm, std::nullopt); // TOP: unfiltered

    // Engine principals have NO legacy or service-scoped authority — their
    // only authority is an explicit RBAC assignment (design §4.2
    // default-deny). authorize_list_read's own legacy-open branch would
    // otherwise hand an engine credential fleet-wide read the moment RBAC
    // is disabled (the default) — resolve engine sessions here, RBAC-only,
    // or deny. Mirrors require_list_read's engine branch. A service-scoped
    // engine session (a corrupted row: minting refuses it) is refused FIRST,
    // before any store read, so grant and RBAC state do not matter; the
    // branch order is unchanged. A successful admit stays TOP ("current engine grants are
    // fleet-wide only", as in require_list_read: no per-tag scoping concept
    // applies to engine principals).
    if (session->is_engine()) {
        if (!session->token_scope_service.empty()) {
            refuse_service_scoped_unrestricted(req, res, *session, perm,
                                               authz::UnrestrictedRefusalGate::kFleetRead,
                                               authz::UnrestrictedRefusalSite::kEngineEntry);
            return std::unexpected(authz::GateFailure::Forbidden);
        }
        if (!rbac_store_ || !rbac_store_->is_open()) {
            audit_log(req, "auth.fleet_read_required", "denied", "", "",
                      "engine principal denied: RBAC store unavailable");
            res.status = 503;
            res.set_content(detail::a4_denial(res, 503, "authorization store unavailable",
                                              detail::A4ErrorOpts{.retry_after_ms = 5000,
                                                                  .permission = perm}),
                            "application/json");
            return std::unexpected(authz::GateFailure::Degraded);
        }
        // The checked read: a failed read is a retryable 503, not the 403 of "no grant".
        // `engine_grant_checked` also answers a retryable error, not a 403, when the enforcement
        // state itself cannot be confirmed (a stale cached-disabled view).
        const auto engine_grant =
            engine_grant_checked(rbac_store_, session->username, securable_type, operation);
        if (!engine_grant) {
            // A fixed token, never the error text (a failed read's text carries libpq output).
            audit_log(req, "auth.fleet_read_required", "failure", "", "",
                      (engine_grant.error() == kRbacErrEnforcementUnconfirmed
                           ? "engine principal: RBAC enforcement state unconfirmed for "
                           : "engine principal: authorization read failed for ") +
                          perm);
            res.status = 503;
            res.set_content(detail::a4_denial(res, 503, "authorization store unavailable",
                                              detail::A4ErrorOpts{.retry_after_ms = 5000}),
                            "application/json");
            return std::unexpected(authz::GateFailure::Degraded);
        }
        if (!*engine_grant) {
            audit_log(req, "auth.fleet_read_required", "denied", "", "",
                      "engine principal denied " + perm);
            res.status = 403;
            res.set_content(detail::a4_denial(res, 403, "permission denied: " + perm,
                                              detail::A4ErrorOpts{.permission = perm}),
                            "application/json");
            return std::unexpected(authz::GateFailure::Forbidden);
        }
        return admit_fleet_read(req, res, *session, perm, std::nullopt); // TOP: fleet-wide only
    }

    // MCP-tier tokens: tier policy precedes RBAC (matches
    // require_permission/require_list_read). Deny-or-fall-through ONLY — an
    // allowed tier continues below with its creator's role/authority, this
    // branch never admits on its own (routed-concern clause 2: a tier-admit
    // that bypasses the service check would reopen the flip on every route
    // at once).
    if (!session->mcp_tier.empty() &&
        !mcp::tier_allows(session->mcp_tier, securable_type, operation)) {
        audit_log(req, "auth.fleet_read_required", "denied", "", "",
                  "MCP token tier '" + session->mcp_tier + "' does not allow " + perm);
        res.status = 403;
        res.set_content(detail::a4_denial(res, 403, "MCP token tier does not allow " + perm,
                                          detail::A4ErrorOpts{.permission = perm}),
                        "application/json");
        return std::unexpected(authz::GateFailure::Forbidden);
    }

    // ── management-group axis: RbacStore::authorize_list_read (ADR-0017),
    // reused as the subordinate primitive — never rewritten. ──────────────
    if (!rbac_store_ || !rbac_store_->is_open()) {
        // Infrastructure unavailable, not a real authorization decision —
        // Degraded/503, aligned with the three sibling
        // "authorization store unavailable" sites in auth_routes.cpp (the
        // engine-principal RBAC-store-unavailable branches; grep the quoted
        // string): same wording, same status code. The 403/Forbidden this
        // used to return was the outlier — a caller doing exponential
        // backoff on 503 would never retry a transient RBAC-store hiccup
        // that surfaced as a permanent-looking 403 (fjarvis/Kimi K2.7, PR
        // #3216 follow-up review). retry_after_ms matches this function's
        // own two Degraded branches below (tag-store unavailable/degraded),
        // not the auth_routes.cpp siblings, which don't set it — this
        // branch is Degraded now, so it carries the same retry signal as
        // every other Degraded branch here. The in-query store errors of the
        // management-group axis below are Degraded too (`read_failed`).
        audit_log(req, "auth.fleet_read_required", "denied", "", "",
                  "fleet read blocked: RBAC store unavailable");
        res.status = 503;
        res.set_content(detail::a4_denial(res, 503, "authorization store unavailable",
                                          detail::A4ErrorOpts{.retry_after_ms = 5000,
                                                              .permission = perm}),
                        "application/json");
        return std::unexpected(authz::GateFailure::Degraded);
    }

    // Decision (#2298 PR 3, "the flip"): preserve `require_permission`'s
    // service branch hard-403 when RBAC enforcement is not in effect. The
    // service-tag axis below is RBAC-independent — without this check, a
    // disabled-RBAC service-scoped session would get a NARROWED (non-empty,
    // via the tag axis alone) result here, a capability that session never
    // had through `require_permission`. Same predicate
    // (`rbac_enforcement_in_effect`, not raw `is_rbac_enabled()`) as
    // `require_permission`'s service branch, so the two gates can never
    // disagree on a corrupt/degraded store. `rbac_store_` is known non-null
    // and open here (the check above already returned Degraded otherwise).
    if (!session->token_scope_service.empty() && !rbac_enforcement_in_effect(rbac_store_)) {
        audit_log(req, "auth.fleet_read_required", "denied", "", "",
                  "fleet read blocked: service-scoped token requires RBAC to be enabled");
        res.status = 403;
        // No `.permission` (#3290 D5, routed-concern clause 5): granting
        // `perm` does not fix "RBAC disabled" — same shape as
        // require_permission's identical branch.
        res.set_content(detail::a4_denial(res, 403,
                                          "service-scoped tokens require RBAC to be enabled"),
                        "application/json");
        return std::unexpected(authz::GateFailure::Forbidden);
    }

    // ITServiceOwner AUTHORITY CEILING (the same `authz::service_ceiling_check` that
    // require_permission and require_scoped_permission call): a service-scoped token can never
    // exceed what that role grants, regardless of what its minter holds. Without it this gate
    // admitted a service token on the minter's grant plus the tag meet alone, so a pair absent
    // from ITServiceOwner (never seeded, or removed through RbacStore::remove_permission, which
    // records it in `revoked_seed_defaults` so the next boot does not re-seed it) still saw
    // service tokens served on every fleet-read route.
    // Same answer as those two gates: a definitive deny (explicit deny row or an absent or
    // revoked pair) is a 403, and a FAILED ceiling read is a retryable 503 (bumping
    // yuzu_server_rbac_read_degrade_total) through the one shared respond_ceiling_degraded,
    // because an outage is not a missing grant and the caller can retry. Still fail CLOSED:
    // never an admit.
    // Deliberately NOT the second half of require_permission's service branch
    // (`service_scope_admits` / `kServiceScopeGlobalSafe`): that allow-list guards routes that
    // return fleet-wide data UNCONFINED, whereas this gate's service axis below always narrows
    // to the tagged set, so the allow-list is neither applied nor widened here.
    // Service axis only (non-service callers never reach it), after the elevated -> engine ->
    // mcp_tier branches and before the RBAC axis (branch order unchanged). No `.permission`
    // on the 403 (routed-concern clause 5): granting `perm` to the minter does not admit this
    // caller; only an ITServiceOwner grant does.
    if (!session->token_scope_service.empty()) {
        const auto ceiling = authz::service_ceiling_check(*rbac_store_, securable_type, operation);
        const auto verdict = ceiling.verdict;
        if (verdict == authz::CeilingVerdict::Degraded) {
            // The audit text deliberately does NOT say the role lacks the permission:
            // the read failed, the role's grants are unknown.
            respond_ceiling_degraded(req, res, "auth.fleet_read_required",
                                     "fleet read blocked: RBAC read degraded resolving the "
                                     "ITServiceOwner ceiling for " +
                                         perm,
                                     ceiling);
            return std::unexpected(authz::GateFailure::Degraded);
        }
        // Everything that is not an explicit Admit is refused: a Deny verdict, and any
        // out-of-range value, which must never fall through to the admit below.
        // This is an if chain, not a switch over CeilingVerdict, so -Wswitch will not flag a
        // new enumerator here: it would be refused with the 403 below. A new enumerator that
        // needs its own answer (as Degraded has) must be handled above this branch.
        if (verdict != authz::CeilingVerdict::Admit) {
            audit_log(req, "auth.fleet_read_required", "denied", "", "",
                      "fleet read blocked: service-scoped token lacks ITServiceOwner "
                      "permission " +
                          perm);
            res.status = 403;
            res.set_content(detail::a4_denial(res, 403,
                                              "service-scoped token does not grant " + perm +
                                                  " (the ITServiceOwner role does not hold "
                                                  "it)"),
                            "application/json");
            return std::unexpected(authz::GateFailure::Forbidden);
        }
        // The account that minted the token must still be active. Only the account state is
        // asked here: its GRANTS are already applied by authorize_list_read on the minter
        // below. After the ceiling, so a ceiling refusal keeps its own answer.
        const auto account = authz::minter_account_state(auth_mgr_, scim_store_, session->username);
        if (account != authz::MinterAccountState::Active) {
            const bool unavailable = account == authz::MinterAccountState::Unavailable;
            refuse_service_minter(
                req, res, "auth.fleet_read_required", "", "", perm,
                unavailable
                    ? authz::MinterResult{authz::MinterVerdict::Degraded, "account", nullptr}
                    : authz::MinterResult{authz::MinterVerdict::DenyInactive, nullptr, nullptr},
                authz::MinterRefusalForm::kGate, session->api_token_id);
            return std::unexpected(unavailable ? authz::GateFailure::Degraded
                                               : authz::GateFailure::Forbidden);
        }
    }

    // #4031 topology floor (authz_topology_floor.hpp): RbacStore::authorize_
    // list_read's own legacy-open branch (rbac_store.cpp) returns AdmitAll
    // UNCONDITIONALLY once RBAC enforcement is off, with no floor check of
    // its own — RbacStore is a data-layer primitive and must not depend on
    // Session, so it cannot apply a role-based floor itself (see
    // require_list_read's doc comment, auth_routes.hpp, which names this
    // exact gap and warns that a FUTURE floored securable routed through
    // that sibling gate "must re-apply the floor explicitly — do not assume
    // this wrapper inherits it for free"). This gate had the identical gap,
    // latent until now: every prior caller (Inventory/Execution/Response/
    // Schedule:Read) is unfloored, so nothing exercised it. #4031's
    // Enrollment:Read migration (docs/auth-architecture.md's "Fifth
    // migration") is the first floored securable ever routed through
    // require_fleet_read — without this check, a disabled-RBAC deployment
    // (the default) would silently widen GET /api/v1/enrollment/pending-agents
    // from admin-only back to any authenticated session, undoing exactly the
    // widening authz_topology_floor.hpp's (Enrollment, Read) entry (84cdfcc06)
    // was added to prevent. Mirrors require_permission's own legacy-branch
    // floor check (auth_routes.cpp) — same predicate, same audit-reason
    // prefix, same counter — but does not share code with it: the two
    // functions' surrounding control flow differs enough (this gate already
    // branched on `rbac_enforcement_in_effect` above for the service-scope
    // case) that a shared helper was judged higher-risk than a second,
    // narrowly-scoped copy of a five-line predicate. Placed after the
    // service-scope hard-403 above (a service-scoped session under RBAC-off
    // is already denied there, floored or not) and before the management-
    // group axis below, so it runs exactly once per request and only for the
    // ordinary (non-elevated, non-engine, tier-allowed, non-service) case a
    // floored securable can actually reach.
    if (!rbac_enforcement_in_effect(rbac_store_) && topology_floor_applies(securable_type, operation) &&
        auth::effective_role(*session) != auth::Role::admin) {
        const std::string reason = "topology floor: non-admin role denied " + perm +
                                   (session->mcp_tier.empty()
                                        ? ""
                                        : " (mcp_tier=" + session->mcp_tier + ")");
        audit_log(req, "auth.fleet_read_required", "denied", "", "", reason);
        if (auto* m = auth_mgr_.metrics_registry()) {
            m->counter("yuzu_auth_topology_floor_denied_total", {{"permission", perm}}).increment();
        }
        res.status = 403;
        res.set_content(
            detail::a4_denial(res, 403, "admin role required", detail::A4ErrorOpts{.permission = perm}),
            "application/json");
        return std::unexpected(authz::GateFailure::Forbidden);
    }

    // Null/not-yet-open management-group store: rbac_store_/tag_store_ each
    // get an explicit pre-check turning "store unavailable" into a retryable
    // 503 before any real decision is attempted; this axis had none.
    // authorize_list_read's own helpers (resolve_perm_groups/expand_visible_set) null-check
    // mgmt_group_store_ internally and fail closed to DenyAll - never a crash, never a partial
    // admit. A null/not-open store is answered here as a retryable 503 BEFORE the decision, so
    // a transient store-construction gap does not look like a permanent deny to a client doing
    // exponential backoff (unhappy-path finding UP-1, governance run 2026-08-20). A read that
    // fails MID-query (the store opens fine but a later read errors) is answered below from
    // `ListReadAuthorization::read_failed`, for the same reason and one more: a caller that read
    // the 403 as "no grant" could serve a list to someone the check never cleared.
    if (!mgmt_group_store_ || !mgmt_group_store_->is_open()) {
        audit_log(req, "auth.fleet_read_required", "denied", "", "",
                  "fleet read blocked: management-group store unavailable");
        res.status = 503;
        res.set_content(detail::a4_denial(res, 503, "authorization store unavailable",
                                          detail::A4ErrorOpts{.retry_after_ms = 5000,
                                                              .permission = perm}),
                        "application/json");
        return std::unexpected(authz::GateFailure::Degraded);
    }

    // Spelled via deny_all() rather than relying on the switch below to
    // always overwrite the implicit nullopt(TOP) default — defense-in-depth
    // against a future non-exhaustive edit to ListReadDecision's cases
    // (cpp-safety, governance run 2026-08-17).
    authz::VisibleSet mgmt_scope = authz::deny_all();
    auto mgmt_authz = rbac_store_->authorize_list_read(session->username, securable_type, operation,
                                                       mgmt_group_store_);
    if (mgmt_authz.read_failed) {
        // DenyAll because a READ failed, not because the caller holds no grant: retryable.
        // An outage is not cured by any grant, so the body names no `.permission`; and it is a
        // `failure`, not a `denied`: no authorization decision was made.
        audit_log(req, "auth.fleet_read_required", "failure", "", "",
                  "fleet read blocked: authorization read failed for " + perm);
        res.status = 503;
        res.set_content(detail::a4_denial(res, 503, "authorization store unavailable",
                                          detail::A4ErrorOpts{.retry_after_ms = 5000}),
                        "application/json");
        return std::unexpected(authz::GateFailure::Degraded);
    }
    switch (mgmt_authz.decision) {
    case ListReadDecision::DenyAll:
        audit_log(req, "auth.fleet_read_required", "denied", "", "",
                  "fleet read blocked: no management-group grant for " + perm);
        res.status = 403;
        res.set_content(detail::a4_denial(res, 403, "permission denied: " + perm,
                                          detail::A4ErrorOpts{.permission = perm}),
                        "application/json");
        return std::unexpected(authz::GateFailure::Forbidden);
    case ListReadDecision::AdmitAll:
        mgmt_scope = std::nullopt; // TOP — unfiltered
        break;
    case ListReadDecision::AdmitScoped:
        mgmt_scope = std::unordered_set<std::string>(mgmt_authz.visible_agents.begin(),
                                                     mgmt_authz.visible_agents.end());
        break;
    }

    // ── service-scope axis: TOP for a non-service session (so a non-service
    // caller's result is byte-identical to authorize_list_read alone). ────
    authz::VisibleSet service_scope;
    if (!session->token_scope_service.empty()) {
        if (!tag_store_) {
            audit_log(req, "auth.fleet_read_required", "denied", "", "",
                      "fleet read blocked: tag store unavailable");
            res.status = 503;
            res.set_content(detail::a4_denial(res, 503,
                                              "tag store unavailable, cannot verify scope",
                                              detail::A4ErrorOpts{.retry_after_ms = 5000}),
                            "application/json");
            return std::unexpected(authz::GateFailure::Degraded);
        }
        // agents_with_tag is the ADR-0050 typed read
        // (std::expected<…, TagReadError>) — it distinguishes "genuinely no
        // agents tagged" (engaged, possibly empty) from "the tag store
        // degraded" (unexpected), superseding the pre-migration
        // agents_with_tag_checked/B-2b split. The axis must fail closed to
        // GateFailure::Degraded on the latter — never read a degraded store
        // as an empty-but-legitimate service, and never collapse Degraded
        // into Forbidden (the 503-vs-403 distinction this gate exists for).
        auto tagged = tag_store_->agents_with_tag(std::string(authz::kServiceTagKey),
                                                  session->token_scope_service);
        if (!tagged) {
            audit_log(req, "auth.fleet_read_required", "denied", "", "",
                      "fleet read blocked: tag store degraded resolving service scope");
            res.status = 503;
            res.set_content(detail::a4_denial(res, 503, "tag store degraded, cannot verify scope",
                                              detail::A4ErrorOpts{.retry_after_ms = 5000}),
                            "application/json");
            return std::unexpected(authz::GateFailure::Degraded);
        }
        service_scope = std::unordered_set<std::string>(tagged->begin(), tagged->end());
    }

    return admit_fleet_read(req, res, *session, perm, authz::meet(mgmt_scope, service_scope));
}

bool AuthRoutes::confine_agent_target(const httplib::Request& req, httplib::Response& res,
                                      const std::string& securable_type,
                                      const std::string& operation, const std::string& agent_id) {
    auto session = require_auth(req, res);
    if (!session)
        return false;

    const std::string perm = securable_type + ":" + operation;

    // #2437/#2500 omitted-vs-empty rule: an empty agent_id is a caller bug
    // (a route that should have required the param but didn't), not "no
    // target to check" — never fall through to an admit for it.
    // `require_scoped_permission`'s service branch had this exact
    // degenerate shape (an empty agent_id skipped its only comparison and
    // fell through to `return true`); that was closed at #2298 PR 3 §3b
    // (auth_routes.cpp) — this gate was built to not repeat it, not to fix
    // a bug still live there.
    if (agent_id.empty()) {
        audit_log(req, "auth.agent_target_required", "denied", "", "",
                  "agent target blocked: empty agent_id");
        res.status = 400;
        res.set_content(detail::a4_denial(res, 400, "agent_id is required",
                                          detail::A4ErrorOpts{.permission = perm}),
                        "application/json");
        return false;
    }

    // Confinement-axis only (see the declaration's doc comment): a
    // non-service session has no service scope to confine against, so this
    // axis is TOP. The RBAC/ITServiceOwner decision is require_scoped_permission's
    // job (NOT require_permission's — that function never consults
    // mgmt_group_store_ and would incorrectly reject a management-group-
    // scoped-only caller; the identical defect class fjarvis's PR #3216
    // review blocked one level up, in auth_routes.hpp), not re-checked here.
    if (session->token_scope_service.empty())
        return true;

    if (!tag_store_) {
        audit_log(req, "auth.agent_target_required", "denied", "Agent", agent_id,
                  "agent target blocked: tag store unavailable");
        res.status = 503;
        res.set_content(detail::a4_denial(res, 503, "tag store unavailable, cannot verify scope",
                                          detail::A4ErrorOpts{.retry_after_ms = 5000}),
                        "application/json");
        return false;
    }
    // ADR-0050 typed read — degrade maps to the 503 branch below, never to
    // the not-in-service Forbidden (same reasoning as require_fleet_read).
    auto tagged = tag_store_->agents_with_tag(std::string(authz::kServiceTagKey),
                                              session->token_scope_service);
    if (!tagged) {
        audit_log(req, "auth.agent_target_required", "denied", "Agent", agent_id,
                  "agent target blocked: tag store degraded resolving service scope");
        res.status = 503;
        res.set_content(detail::a4_denial(res, 503, "tag store degraded, cannot verify scope",
                                          detail::A4ErrorOpts{.retry_after_ms = 5000}),
                        "application/json");
        return false;
    }
    const authz::VisibleSet service_scope{
        std::unordered_set<std::string>(tagged->begin(), tagged->end())};
    if (!authz::in_scope(service_scope, agent_id)) {
        audit_log(req, "auth.agent_target_required", "denied", "Agent", agent_id,
                  "agent is not in service '" + session->token_scope_service + "'");
        res.status = 403;
        res.set_content(
            detail::a4_denial(res, 403,
                              "agent is not in service '" + session->token_scope_service + "'",
                              detail::A4ErrorOpts{.permission = perm}),
            "application/json");
        return false;
    }
    return true;
}

} // namespace yuzu::server
