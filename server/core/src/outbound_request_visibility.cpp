#include "outbound_request_visibility.hpp"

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
    // The gate's own decision with its response kept in a scratch object, only to tell an
    // authorization read that could not be completed (503) from a refusal (401/403).
    httplib::Response gate_response;
    if (auth->probe_permission_unavailable_aware(req, gate_response, "OutboundRequestAll", "Read"))
        return RequestReadScope::all();
    if (gate_response.status == 503)
        return unavailable("rbac_unavailable");
    return RequestReadScope::own(username);
}

} // namespace yuzu::server::outbound
