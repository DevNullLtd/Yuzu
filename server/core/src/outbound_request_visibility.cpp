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
    // The gate's own decision, asked as a projection choice: `probe_permission_for_read_tier`
    // writes no row for the permission decision. Only a definitive refusal reads as own. The route
    // has already authenticated the caller, so an answer that could not be completed (an
    // authorization read that failed, or a second session lookup that could not confirm the
    // caller) says nothing about what the caller may read: it is `Unavailable`.
    switch (auth->probe_permission_for_read_tier(req, "OutboundRequestAll", "Read")) {
    case AuthRoutes::TierProbe::kAllowed:
        return RequestReadScope::all();
    case AuthRoutes::TierProbe::kDenied:
        return RequestReadScope::own(username);
    case AuthRoutes::TierProbe::kUnavailable:
        break;
    }
    return unavailable("authority_unconfirmed");
}

} // namespace yuzu::server::outbound
