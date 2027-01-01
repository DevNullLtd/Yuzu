#pragma once

/// @file stream_attach.hpp
/// One credential for a whole stream attach (#7815).
///
/// A request can carry more than one credential (a session cookie, `Authorization: Bearer`,
/// `X-Yuzu-Token`) and `AuthRoutes::resolve_session` takes the first that still works. A route
/// that resolves twice can therefore be answered by two different credentials when the first one
/// dies in between. The stream routes take the session their fleet-read gate admitted
/// (`authz::FleetReadGate::session`) for ownership, the lease, the audit rows and the recheck, and
/// refuse the attach when another lookup on the way answers with a different credential.

#include <yuzu/server/auth_types.hpp>

#include <httplib.h>

#include <functional>
#include <string>

namespace yuzu::server::stream_attach {

/// Which credential `session` came from, as one comparable string. Two cookie sessions of one
/// user compare equal (a request carries only one session cookie); a cookie and an API token, two
/// tokens, an MCP tier, a service scope and a principal kind all differ. Each field is
/// length-prefixed, so no two distinct field sets give the same string. Role and elevation are
/// left out: they are authority, which the gate and the scope recheck judge.
[[nodiscard]] inline std::string credential_id(const auth::Session& session) {
    std::string out;
    for (const std::string* field :
         {&session.principal_kind, &session.auth_source, &session.api_token_id, &session.mcp_tier,
          &session.token_scope_service, &session.username}) {
        out += std::to_string(field->size());
        out += ':';
        out += *field;
    }
    return out;
}

[[nodiscard]] inline bool same_credential(const auth::Session& a, const auth::Session& b) {
    return credential_id(a) == credential_id(b);
}

/// What a stream lease is counted against. A service-scoped API token is its own principal for
/// the per-principal cap (`key`), and its creating account carries an overall ceiling across all
/// its tokens (`ceiling`); every other session is its username with no ceiling. ONLY the budget
/// key: the recheck and the audit rows keep naming `session.username`, so the stream's authority
/// identity does not change. The token key starts with a control character, which no account
/// name or federated principal id can contain, so it can never equal another principal's key.
/// A service-scoped session with no token id (it has none in production) keeps the username.
struct BudgetPrincipal {
    std::string key;
    std::string ceiling; ///< empty = no ceiling
};

[[nodiscard]] inline BudgetPrincipal budget_principal(const auth::Session& session) {
    if (session.token_scope_service.empty() || session.api_token_id.empty())
        return {session.username, {}};
    return {std::string("\x1f" "tok:") + session.api_token_id, session.username};
}

/// The session-bound audit writer a stream route takes (`AuthRoutes::audit_as_session_fn()`), so
/// a row names the admitted session and not whatever the request resolves to at write time.
using AuditAsSessionFn = std::function<bool(
    const httplib::Request& req, const auth::Session& session, const std::string& principal_role,
    const std::string& action, const std::string& result, const std::string& target_type,
    const std::string& target_id, const std::string& detail)>;

} // namespace yuzu::server::stream_attach
