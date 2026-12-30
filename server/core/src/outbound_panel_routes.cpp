#include "outbound_panel_routes.hpp"

#include <memory>
#include <stdexcept>

namespace yuzu::server {
extern const std::string kYuzuIntegrationsOutboundJs; // yuzu_integrations_outbound_js_bundle.cpp
} // namespace yuzu::server

namespace yuzu::server::outbound {

void register_outbound_panel_routes(HttpRouteSink& sink, PanelDeps deps) {
    // A fragment without its admin gate, either securable gate or a data source would be a
    // silent hole: refuse to register rather than serve one.
    if (!deps.admin_fn || !deps.perm_fn || !deps.health_fn || !deps.held_fn || !deps.now_fn) {
        throw std::invalid_argument("register_outbound_panel_routes: every closure is required");
    }
    const auto d = std::make_shared<const PanelDeps>(std::move(deps));

    sink.Get("/fragments/settings/outbound",
             [d](const httplib::Request& req, httplib::Response& res) {
                 if (!d->admin_fn(req, res)) {
                     return;
                 }
                 if (!d->perm_fn(req, res, "OutboundConnection", "Read")) {
                     return;
                 }
                 if (!d->perm_fn(req, res, "OutboundRequestAll", "Read")) {
                     return;
                 }
                 const HealthResult health = d->health_fn();
                 // One more than is shown, so the renderer can tell "exactly the cap" from "more
                 // exist".
                 const HeldResult held = d->held_fn(kHeldShown + 1);
                 res.set_header("Cache-Control", "no-store");
                 res.set_content(render_outbound_body(health, held, d->now_fn()),
                                 "text/html; charset=utf-8");
             });

    sink.Get("/static/yuzu-integrations-outbound.js",
             [](const httplib::Request&, httplib::Response& res) {
                 res.set_header("Cache-Control", "no-cache, no-store, must-revalidate");
                 res.set_content(yuzu::server::kYuzuIntegrationsOutboundJs,
                                 "application/javascript; charset=utf-8");
             });
}

} // namespace yuzu::server::outbound
