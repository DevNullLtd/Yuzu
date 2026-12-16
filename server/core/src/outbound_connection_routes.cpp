#include "outbound_connection_routes.hpp"

#include <utility>

// Declarations only for now: no route is registered.

namespace yuzu::server {

void OutboundConnectionRoutes::register_routes(httplib::Server& svr, Deps deps) {
    HttplibRouteSink sink(svr);
    register_routes(sink, std::move(deps));
}

void OutboundConnectionRoutes::register_routes(HttpRouteSink&, Deps deps) {
    deps_ = std::move(deps);
}

} // namespace yuzu::server
