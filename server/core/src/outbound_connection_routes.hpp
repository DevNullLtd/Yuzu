#pragma once

/// @file outbound_connection_routes.hpp
/// `/api/v1/outbound/connections`: list, get, create, replace, delete, pause and resume of outbound
/// connections, `POST .../{id}/credential/{stage,promote,discard}` (load a next credential, make
/// it the current one, drop it), `POST .../{id}/credential/test` (ask the token endpoint for one
/// token with the staged credential; it changes nothing stored) and the health read (`GET
/// .../connections/health`: per-connection queue depth, circuit state, paused flag and a derived
/// health word). MCP has the reads only (mcp_tools_outbound.cpp). Parsing, views, the destination
/// check and the error and audit text are outbound_connection_admin.hpp; the health view is
/// outbound_connection_health.hpp.
///
/// GATE, in order, on a mutating route: `auth_fn`; an MCP-tier token is refused (MCP never writes
/// a connection); `perm_fn` for `OutboundConnection:Write` (delete: `:Delete`); the same-site
/// check for a cookie session; MFA step-up (`step_up_fn`; kRequired rows in
/// step_up_policy.hpp); then the store (503 when it is not open). A read is `auth_fn` then
/// `perm_fn` for `OutboundConnection:Read`. An unwired `auth_fn` or `perm_fn` answers 503.
/// The health read is `auth_fn`, then `perm_fn` for `OutboundConnection:Read` and for
/// `OutboundRequestAll:Read` (its counts cover every submitter's requests), then `health_fn`; an
/// empty or failing `health_fn` answers 503.
///
/// AUDIT: reads write no row. A mutation writes `outbound.connection.<create|update|delete|
/// pause|resume>` or `outbound.connection.credential.<stage|promote|discard|test>`: an `attempted`
/// row first (no row, no change: 503), then the outcome row
/// (`success`, `denied` for a caller fault, `failure` otherwise). A request refused for its body,
/// values, destination or id before that writes one `denied` or `failure` row; the permission,
/// same-site and step-up gates write their own; a 413 and a store that is not open write none. A
/// lost success row keeps the 2xx, sets
/// `Sec-Audit-Failed` and `audit_persisted: false`. The success row of a replace that dropped a
/// staged credential ends with ` staged_credential=dropped`. A stage, promote or discard row names
/// the connection, the scheme and the numbers of the body (revision and next_revision, for a
/// discard next_revision only), never a user name or secret; those numbers are the ones the store
/// compares. The success row of those three ends with ` new_revision=<n> new_next_revision=<n>`,
/// the numbers the call committed.
///
/// CLIENT CERTIFICATE. A create or replace whose `tls` names one loads its key through
/// `client_identities` before the host is looked up and before the attempted row, then drops it: a
/// null source answers 503 `client_key_source_unavailable`, which does not occur in a running server
/// (the server always wires a source); a certificate out of date or a key that
/// cannot be used answers 400 `bad_client_key` with fixed text that says which. The refusal row
/// carries that reason. No path, key byte or library text is in the reply, the row or the log.
///
/// TEST (`credential/test`; oauth2_client_credentials connections only, paused or not). An
/// unwired `trial` answers 503 before any gate. After the gates and step-up the route asks for the
/// store, then reads the body (`revision` and `next_revision`, as for a promote), the connection
/// (404), the scheme (409 `test_not_supported`), the two numbers (409 `changed`) and the staged
/// value (409 `next_missing`). The trial then admits it (429 `test_too_soon`, 503 `test_busy`;
/// both carry the denial's own retry time in `Retry-After` and `retry_after_ms`), the `attempted`
/// row is written (no row, no call: 503) and the trial makes the one call. A refusal before the
/// `attempted` row writes one `denied` or `failure` row. An error from the trial after it
/// (`changed`, `next_missing`, `next_unusable`, a store error) writes the outcome row `denied` or
/// `failure` and answers as a promote does; an exception from the trial writes a `failure` row,
/// logs one warning with the connection id, and answers 503 `test_failed` with a retry time of one
/// minute (`Retry-After` and `retry_after_ms`), because the call may have been made. A test that
/// ran answers 200 with `id`, the two tested numbers, `result` (ok, refused, unavailable,
/// invalid_response) and `status_class` (2xx, 3xx, 4xx, 5xx, none), whatever the token endpoint
/// said. Its outcome row is `success` only for `ok`, otherwise `failure`, and ends with
/// ` test_result=<result> status_class=<class>`. The numbers in the reply are the ones in the
/// body, even when another call changed the connection meanwhile.
///
/// REPLY of a stage, promote or discard: the connection as read back after the commit when that
/// read succeeded and holds both committed numbers; otherwise `id`, `revision` and `next_revision`
/// alone, with the committed numbers. A reply never carries the numbers of another call's write.
/// Every error a handler here answers itself carries `error.reason`, the closed token that names
/// its cause, except the unwired 503. The answers of the gates (authentication, permission, MCP
/// tier, same-site, step-up, the pre-routing body cap) and of a lost attempted row are written
/// elsewhere.
///
/// Every response is `Cache-Control: no-store, private`. Errors are the A4 envelope.

#include <functional>
#include <memory>
#include <optional>
#include <string>

#include <httplib.h>
#include <yuzu/server/auth_types.hpp>

#include "audited_write.hpp" // WriteGate
#include "http_route_sink.hpp"
#include "outbound_connection_admin.hpp"
#include "outbound_connection_health.hpp" // outbound::HealthFn

namespace yuzu::server {

namespace outbound {
class OutboundConnectionStore;
class DefinitionCatalogue;
class CredentialTrial;
class ClientIdentitySource;
} // namespace outbound

class OutboundConnectionRoutes {
public:
    using AuthFn =
        std::function<std::optional<auth::Session>(const httplib::Request&, httplib::Response&)>;
    using AuditFn = std::function<bool(const httplib::Request&, const std::string& action,
                                       const std::string& result, const std::string& target_type,
                                       const std::string& target_id, const std::string& detail)>;
    /// The auditing permission gate (`require_permission`): writes 401/403/503 and returns false.
    using PermFn =
        std::function<bool(const httplib::Request&, httplib::Response&,
                           const std::string& securable_type, const std::string& operation)>;
    /// The MFA step-up gate: writes 401 and returns false when an enrolled caller's proof is
    /// stale. Empty = pass-through (a test seam; server.cpp always wires the shared closure).
    using StepUpFn = std::function<bool(const httplib::Request&, httplib::Response&,
                                        const auth::Session&, const std::string& action_label)>;

    struct Deps {
        AuthFn auth_fn;
        AuditFn audit_fn;
        PermFn perm_fn;
        /// Same-site gate of the mutations.
        WriteGate write_gate;
        StepUpFn step_up_fn;
        /// Nullable: a null or closed store, or a null catalogue, answers 503.
        outbound::OutboundConnectionStore* store{nullptr};
        const outbound::DefinitionCatalogue* catalogue{nullptr};
        /// Name lookup of the destination check. Empty = the system resolver.
        net::LookupFn lookup;
        /// Null = a pool of kHostLookupPoolSize of the routes' own.
        std::shared_ptr<net::ResolverPool> resolver_pool;
        /// Extra destination rules of the host check (the declared NAT64 prefixes and this
        /// server's own addresses). Null = none.
        std::shared_ptr<const AddressRules> address_rules;
        /// Builds the health report of the health read: connections, queue counts and the
        /// breaker's snapshot. Empty = not wired: the read answers 503.
        outbound::HealthFn health_fn;
        /// Tests a staged credential. Null = not wired: the test route answers 503.
        outbound::CredentialTrial* trial{nullptr};
        /// Loads the client key of a connection that names a client certificate. A create or
        /// replace of such a connection loads it once, drops it at once and stores nothing when
        /// that fails. Null = not wired: such a write answers 503.
        const outbound::ClientIdentitySource* client_identities{nullptr};
    };

    /// Production overload - wraps `httplib::Server&` in an HttplibRouteSink.
    void register_routes(httplib::Server& svr, Deps deps);

    /// Sink-based overload - used by tests (tests/unit/server/test_route_sink.hpp).
    void register_routes(HttpRouteSink& sink, Deps deps);

private:
    Deps deps_;
};

} // namespace yuzu::server
