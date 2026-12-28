#pragma once

/// @file account_person_routes.hpp
/// `/api/v1/account-persons` - the administrator surface of the account-to-person mapping
/// (four-eyes P3): list, set and clear. The MCP twins (the three `*_account_person*` tools in
/// mcp_server.cpp) answer the same JSON views (account_person_types.hpp) over the same store.
///
///   GET  /api/v1/account-persons?limit=N   every principal with a person or a hand-set person
///   PUT  /api/v1/account-persons           {"principal": "...", "person_id": "..."}: set
///   POST /api/v1/account-persons/clear     {"principal": "..."}: clear the hand-set person
///
/// The principal travels in the body (or nowhere, for the list), never in the path: an `oidc:`
/// or `saml:` principal contains `#` and `/`.
///
/// GATE, in order, on every route (owner ruling 2026-12-25: ADMINISTRATOR ONLY in both RBAC
/// states, the list read included, because the list is authorization topology; there is no
/// securable, so nothing can grant it): `auth_fn`; the three credential-class refusals of
/// rest_admin_session_denials.hpp (a service-scoped token, an engine session, an MCP-tier bearer);
/// `admin_fn`, the durable administrator decision (`revocation_source::decide_admin` over
/// `is_rbac_administrator(kRest)`, with the regime re-check on the two writes); then, on the two
/// writes, MFA step-up (kRequired rows in step_up_policy.hpp, enforced by the pre-routing
/// chokepoint AND here) and the same-site rule for a cookie session. An unwired dependency or a
/// null store answers 503.
///
/// AUDIT: the list writes `account_person.list` and FAILS CLOSED (a row that does not persist
/// answers 503 with no data). A write's audit row (`account_person.set` / `.cleared`) is
/// written by the store INSIDE the write's transaction, so the change and its row commit
/// together or not at all (a lost row is a 503 and nothing changed). A write that fails for any
/// other store reason is a 503 whose outcome is UNKNOWN (a COMMIT whose answer was lost may have
/// taken effect): the answer says so and tells the caller to read the list before repeating.
/// A call that changes nothing writes no row. Refusals write a `denied` row through `audit_fn`.
///
/// Every response is per-caller and `Cache-Control: no-store, private`. Errors are the A4
/// envelope.

#include <yuzu/server/auth.hpp>

#include "audit_store.hpp" // AuditEvent
#include "audited_write.hpp" // WriteGate
#include "http_route_sink.hpp"
#include "revocation_source_service.hpp" // revocation_source::AdminDecision

#include <httplib.h>

#include <functional>
#include <optional>
#include <string>

namespace yuzu::server {

class AccountPersonStore;

/// The handler's own body bound; body_cap_policy.hpp's `account_persons` row mirrors it (a
/// static_assert in the routes TU pins the pair). A body holds two strings of at most 128 bytes
/// (the person id) and a principal of at most a few hundred.
inline constexpr std::size_t kAccountPersonBodyMaxBytes = 4096;

class AccountPersonRoutes {
public:
    using AuthFn =
        std::function<std::optional<auth::Session>(const httplib::Request&, httplib::Response&)>;
    using AuditFn = std::function<bool(const httplib::Request&, const std::string& action,
                                       const std::string& result, const std::string& target_type,
                                       const std::string& target_id, const std::string& detail)>;
    /// `AuthRoutes::audit_event_for_session_fn()`: the identity fields of the row the store
    /// writes inside its transaction.
    using AuditEventFn = std::function<AuditEvent(
        const httplib::Request&, const auth::Session&, const std::string& principal_role,
        const std::string& action, const std::string& result, const std::string& target_type,
        const std::string& target_id)>;
    using StepUpFn = std::function<bool(const httplib::Request&, httplib::Response&,
                                        const auth::Session&, const std::string& action_label)>;
    using AdminFn =
        std::function<revocation_source::AdminDecision(const auth::Session&, bool is_write)>;

    struct Deps {
        AuthFn auth_fn;
        AuditFn audit_fn;
        AuditEventFn audit_event_fn;
        AdminFn admin_fn;
        /// Counts a service-scoped refusal (may be empty).
        std::function<void(const std::string&)> service_scope_denied_fn;
        WriteGate write_gate;
        StepUpFn step_up_fn;
        /// Nullable: a null or closed store answers 503, never an empty result.
        AccountPersonStore* store{nullptr};
    };

    void register_routes(httplib::Server& svr, Deps deps);
    void register_routes(HttpRouteSink& sink, Deps deps);

    static constexpr const char* kListAction = "account_person.list";

private:
    Deps deps_;
};

} // namespace yuzu::server
