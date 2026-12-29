#include "outbound_request_visibility.hpp"

#include <httplib.h>
#include <spdlog/spdlog.h>

#include "auth_routes.hpp"
#include "refusal_log_throttle.hpp"

namespace yuzu::server::outbound {

namespace {

/// The line names the reason only: never a principal or a path.
std::unexpected<RequestError> unavailable(const char* reason) {
    static RefusalLogThrottle throttle;
    if (throttle.should_warn(reason))
        spdlog::warn("outbound request read scope could not be resolved (reason={}); the read is "
                     "refused (at most one log per 60 s per reason)",
                     reason);
    return std::unexpected(RequestError::Unavailable);
}

} // namespace

std::expected<RequestReadScope, RequestError>
resolve_request_read_scope(AuthRoutes* auth, const httplib::Request& req,
                           const std::string& username) {
    if (auth == nullptr)
        return unavailable("unwired");
    // The gate's own decision with its response kept in a scratch object. Only a definitive
    // refusal (403) reads as own. The route has already authenticated the caller, so a 401 here
    // means this second session lookup could not confirm the caller (a session store fault, or a
    // session or token that ended between the two lookups), and a 503 means the authorization
    // read could not be completed. Neither says what the caller may read, so both are
    // `Unavailable`, as is any other status.
    httplib::Response gate_response;
    if (auth->probe_permission_unavailable_aware(req, gate_response, "OutboundRequestAll", "Read"))
        return RequestReadScope::all();
    if (gate_response.status == 403)
        return RequestReadScope::own(username);
    if (gate_response.status == 503)
        return unavailable("rbac_unavailable");
    return unavailable("session_unconfirmed");
}

} // namespace yuzu::server::outbound
