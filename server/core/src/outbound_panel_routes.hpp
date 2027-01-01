#pragma once

/// @file outbound_panel_routes.hpp
/// The "Outbound connections" panel of the Integrations page: one read fragment and the page
/// script. Reads only. Every action the panel offers (pause, resume, resolve) is a call from the
/// browser to an existing REST route, which keeps its own permission, MFA step-up, same-site and
/// audit gates; this module adds no write route and no dispatch path.
///
/// GATE, in order, on the fragment: `admin_fn` (it writes its own refusal), then `perm_fn` for
/// `OutboundConnection:Read`, then `perm_fn` for `OutboundRequestAll:Read`, because the panel
/// shows every submitter's requests (each writes its own 403).
/// Nothing is read before all three pass. Every answer after the gate is 200 HTML, never cached:
/// a failed read is a failure box inside the body, never an empty list and never a 4xx/5xx that
/// htmx would not swap. The fragment writes no audit row.
///
/// Data arrives through injected closures, so route tests need no Postgres. `health_fn` is the
/// same closure the REST and MCP health reads use, so the three surfaces cannot disagree.
/// Registration throws when a closure is missing (fail closed).

#include "http_route_sink.hpp"
#include "outbound_connection_health.hpp"
#include "outbound_panel_render.hpp"

#include <httplib.h>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>

namespace yuzu::server::outbound {

struct PanelDeps {
    /// `require_admin`: writes the refusal and its audit row itself when it denies.
    using AdminFn = std::function<bool(const httplib::Request&, httplib::Response&)>;
    /// `perm_fn`-style securable check: writes the 403 itself when it denies.
    using PermFn = std::function<bool(const httplib::Request&, httplib::Response&,
                                      const std::string& securable, const std::string& operation)>;
    /// Up to `limit` requests in `needs_resolution`, oldest first. The route asks for one more
    /// than it shows so the renderer can say "more exist".
    using HeldFn = std::function<HeldResult(std::size_t limit)>;
    /// Milliseconds since the epoch.
    using NowFn = std::function<std::int64_t()>;

    AdminFn admin_fn;
    PermFn perm_fn;
    HealthFn health_fn;
    HeldFn held_fn;
    NowFn now_fn;
};

/// Registers `GET /fragments/settings/outbound` and `GET /static/yuzu-integrations-outbound.js`.
/// Throws std::invalid_argument when any closure of `deps` is empty.
void register_outbound_panel_routes(HttpRouteSink& sink, PanelDeps deps);

} // namespace yuzu::server::outbound
