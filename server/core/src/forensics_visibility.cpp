#include "forensics_visibility.hpp"

#include <string>

#include <spdlog/spdlog.h>

#include <yuzu/metrics.hpp>
#include <yuzu/server/auth.hpp>

#include "auth_routes.hpp"
#include "dispatch_destructive_gate.hpp" // kForensicsSecurable
#include "refusal_log_throttle.hpp"

namespace yuzu::server {

void seed_forensics_tier_metrics(yuzu::MetricsRegistry& metrics) {
    metrics.describe(kForensicsTierWithheldMetric,
                     "Reads whose Forensics-tier visibility could not be resolved, by reason "
                     "(rbac_unavailable = the authorization read answered unavailable; "
                     "unwired = a dependency of the resolver was never wired). The read is refused "
                     "with a retryable 503 or shows a notice, or the background job that asked is "
                     "held; no Forensics row is served. A definitive refusal is not counted.",
                     "counter");
    for (const auto reason : kForensicsUnknownReasons)
        metrics.counter(kForensicsTierWithheldMetric, {{"reason", std::string(to_string(reason))}});
}

/// The line names the reason only: never a principal, a path or a row.
std::unexpected<ForensicsUnknown> note_forensics_unknown(yuzu::MetricsRegistry* metrics,
                                                         ForensicsUnknown why) {
    const std::string reason{to_string(why)};
    if (metrics)
        metrics->counter(kForensicsTierWithheldMetric, {{"reason", reason}}).increment();
    static RefusalLogThrottle throttle;
    if (throttle.should_warn(reason))
        spdlog::warn("Forensics-tier visibility could not be resolved (reason={}); the read is "
                     "refused or shows a notice (a background job is held) and no Forensics row "
                     "is served "
                     "(at most one log per 60 s per reason; the counter records all)",
                     reason);
    return std::unexpected(why);
}

ForensicsVisibility resolve_forensics_visible(const ForensicsVisibilityDeps& deps,
                                              const httplib::Request& req) {
    if (!deps.auth_routes)
        return note_forensics_unknown(deps.metrics,
                                      ForensicsUnknown::Unwired); // nothing may be proven

    const std::string securable{kForensicsSecurable};
    // Global proof. Quiet (no cookie-session denial row), but it IS the gate's own decision:
    // elevation, engine principals, MCP tier, service scope, RBAC and the RBAC-off admin-only
    // floor are all decided inside it. The gate's response is kept in a scratch object only to
    // tell an unavailable authorization store (503) from a definitive refusal (401/403). The
    // unavailable-aware variant answers 503 for an RBAC read that could not be completed (breaker
    // open, pool timeout, a failed role or permission query), where `probe_permission` would
    // collapse it into the 403 of a definitive denial.
    httplib::Response gate_response;
    if (deps.auth_routes->probe_permission_unavailable_aware(req, gate_response, securable, "Read"))
        return ForensicsVisibility{std::in_place, std::nullopt}; // Granted, global
    if (gate_response.status == 503)
        return note_forensics_unknown(deps.metrics, ForensicsUnknown::RbacUnavailable);

    // Definitive refusal (401/403): Denied. No scoped grant is consulted for any caller class.
    return ForensicsVisibility{std::in_place, authz::deny_all()};
}

} // namespace yuzu::server
