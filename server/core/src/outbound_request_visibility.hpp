#pragma once

/// @file outbound_request_visibility.hpp
/// Which outbound requests a caller reads: every submitter's, or only their own.
///
/// A caller who passed the `OutboundRequest:Read` gate of a request read reads the requests they
/// submitted. A caller who also holds `OutboundRequestAll:Read` reads every submitter's. The
/// Administrator role holds both by default, so the default stays administrator-only. With RBAC
/// enforcement off `OutboundRequestAll:Read` is floored to administrators
/// (`authz_topology_floor.hpp`), who then read every submitter's requests.
///
/// `resolve_request_read_scope` is the ONE resolver behind the REST reads and the MCP reads. The
/// grant is read through `AuthRoutes::probe_permission_unavailable_aware`, the gate's own decision
/// with its answer kept in a scratch response (the same use as `resolve_forensics_visible`): an
/// authorization read that could not be completed answers 503 there, and here it is `Unavailable`,
/// never a narrower or wider scope. A service-scoped token never holds the grant, an MCP-tier
/// token holds it only as the tier policy allows, and an engine principal holds it only by an
/// RBAC grant, all decided inside that gate. An API token reads as the account that owns it: the
/// username passed is the session's.
///
/// The answer is `all` when the grant is held, `Unavailable` when it could not be read, and
/// otherwise `own(username)`. A null `AuthRoutes` is `Unavailable`. The resolver counts nothing
/// and logs one throttled warning that holds no principal and no path.

#include <expected>
#include <functional>
#include <string>

#include <httplib.h>

#include "outbound_request.hpp"
#include "outbound_request_read_scope.hpp"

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
