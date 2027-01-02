#pragma once

/// @file outbound_pack_routes.hpp
/// `/api/v1/outbound/packs`: the stored versions of request packs (`GET /api/v1/outbound/packs`),
/// one version with its definitions (`GET .../packs/{id}`) and the exact bytes of one version
/// (`GET .../packs/{id}/content`, an attachment). The MCP twins of the first two are in
/// mcp_tools_outbound_packs.cpp; the content has no MCP twin. The views and the error texts are in
/// outbound_pack_admin.hpp.
///
/// GATE, in order, on every route: `Cache-Control: no-store, private`, `Vary` and the correlation
/// id; an unwired gate or read answers 503; `auth_fn`; `perm_fn` for `OutboundPack:Read`; then the
/// read. Nothing is read before the gates pass. A read changes nothing; a successful read writes no
/// audit row, and a caller refused `OutboundPack:Read` gets the permission gate's usual row.
/// A path id that is 0, or whose digits do not fit a 64-bit integer, answers 404 as an unknown id
/// does. Read errors are the A4 envelope, with `error.reason` from `pack_read_error_name`; the 503
/// of an unwired gate or read has no reason and no retry hint. A damaged version answers its error
/// and never its bytes. A version whose bytes the pack parser refuses is shown (`readable`
/// false) and served.

#include <functional>
#include <optional>
#include <string>

#include <httplib.h>
#include <yuzu/server/auth_types.hpp>

#include "http_route_sink.hpp"
#include "outbound_pack_admin.hpp"

namespace yuzu::server {

class OutboundPackRoutes {
public:
    using AuthFn =
        std::function<std::optional<auth::Session>(const httplib::Request&, httplib::Response&)>;
    /// The auditing permission gate (`require_permission`): writes 401/403/503 and returns false.
    using PermFn =
        std::function<bool(const httplib::Request&, httplib::Response&,
                           const std::string& securable_type, const std::string& operation)>;

    struct Deps {
        AuthFn auth_fn;
        PermFn perm_fn;
        /// The two reads of the pack store. An empty function answers 503.
        outbound::PackReads reads;
    };

    /// Production overload - wraps `httplib::Server&` in an HttplibRouteSink.
    void register_routes(httplib::Server& svr, Deps deps);

    /// Sink-based overload - used by tests (tests/unit/server/test_route_sink.hpp).
    void register_routes(HttpRouteSink& sink, Deps deps);

private:
    Deps deps_;
};

} // namespace yuzu::server
