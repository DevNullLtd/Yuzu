#pragma once

/// @file outbound_request_visibility.hpp
/// Which outbound requests a caller reads: every submitter's, or only their own.
///
/// A caller who passed the gate of a request read (`OutboundRequest:Read`, or
/// `OutboundRequest:Write` for the preview) reads the requests they submitted. A caller who also holds
/// `OutboundRequestAll:Read` reads every submitter's. The Administrator role holds both by
/// default, so the default is administrator-only. With RBAC enforcement off
/// `OutboundRequestAll:Read` is floored to administrators (`authz_topology_floor.hpp`), who then
/// read every submitter's requests.
///
/// `resolve_request_read_scope` is the ONE resolver behind the REST reads and the MCP reads. The
/// grant is read through `AuthRoutes::probe_permission_for_read_tier`, the gate's own decision
/// kept as an answer: an authorization read that could not be completed is `Unavailable` here,
/// never a narrower or wider scope. A service-scoped token never holds the grant, an MCP-tier
/// token holds it only as the tier policy allows, and an engine principal holds it only by an
/// RBAC grant, all decided inside that gate. An API token reads as the account that owns it: the
/// username passed is the session's.
///
/// The answer is `all` when the grant is held, `own(username)` only when the probe answers a
/// definitive refusal, and `Unavailable` for everything else: an authorization read that could
/// not be completed, and a second session lookup that could not confirm the caller (the route has
/// already authenticated the caller). A null `AuthRoutes` is `Unavailable`. The resolver counts
/// nothing and logs one throttled warning, with a closed reason (`unwired` or
/// `authority_unconfirmed`), that holds no principal and no path.
///
/// Audit rows: the scope check writes no row for the permission decision, for every credential
/// class, because the scope is a projection choice and not an access attempt. The gate of the
/// read itself is separate: a refused `OutboundRequest:Read` (or `OutboundRequest:Write`) writes
/// its denied `auth.permission_required` row.

#include <expected>
#include <functional>
#include <string>

#include "outbound_request.hpp"
#include "outbound_request_read_scope.hpp"

namespace httplib {
struct Request;
} // namespace httplib

namespace yuzu::server {

class AuthRoutes;

} // namespace yuzu::server

namespace yuzu::server::outbound {

/// Decides the scope of one read. `username` is the session's own, from the route's `auth_fn`.
/// Unavailable means the scope could not be decided; the read is refused.
using ReadScopeFn = std::function<std::expected<RequestReadScope, RequestError>(
    const httplib::Request&, const std::string& username)>;

/// The production resolver (see the file comment).
[[nodiscard]] std::expected<RequestReadScope, RequestError>
resolve_request_read_scope(AuthRoutes* auth, const httplib::Request& req,
                           const std::string& username);

} // namespace yuzu::server::outbound
