#include "stream_authority_api.hpp"

#include "auth_routes.hpp"
#include "rest_audit.hpp"
#include "web_utils.hpp"

#include <spdlog/spdlog.h>
#include <yuzu/metrics.hpp>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <exception>
#include <format>
#include <random>
#include <utility>

namespace yuzu::server::stream_revalidate {

namespace {

// The three surfaces that use the seam; every other `SseSurface` is a different mechanism.
constexpr std::array<detail::SseSurface, 3> kSurfaces{detail::SseSurface::kApiEvents,
                                                      detail::SseSurface::kDashboardExec,
                                                      detail::SseSurface::kLegacyEvents};

constexpr std::array<StreamCloseReason, 4> kReasons{
    StreamCloseReason::kCredentialRevoked, StreamCloseReason::kAuthorityChanged,
    StreamCloseReason::kAuthUnavailable, StreamCloseReason::kLifetimeExpired};

/// A per-stream retry delay in [min, min + jitter_max] ms. A non-cryptographic thread_local RNG:
/// it only decorrelates reconnects, it guards nothing.
std::chrono::milliseconds pick_retry_after(const StreamAuthorityApi& api) {
    const std::int64_t base = std::max<std::int64_t>(api.retry_after_min.count(), 0);
    // One hour is plenty and keeps `span + 1` from overflowing.
    constexpr std::int64_t kMaxJitterMs = 3600 * 1000;
    const std::int64_t span =
        std::clamp<std::int64_t>(api.retry_after_jitter_max.count(), 0, kMaxJitterMs);
    if (span == 0)
        return std::chrono::milliseconds{base};
    static thread_local std::minstd_rand rng{static_cast<std::uint32_t>(
        std::chrono::steady_clock::now().time_since_epoch().count())};
    return std::chrono::milliseconds{base + static_cast<std::int64_t>(rng()) % (span + 1)};
}

ScopeRead to_scope_read(authz::VisibleSet&& admitted, bool stale_view) {
    ScopeRead r;
    r.answer = ScopeAnswer::kAdmitted;
    r.scope = std::move(admitted);
    r.stale_view = stale_view;
    return r;
}

ScopeRead to_scope_read(authz::GateFailure failure) {
    ScopeRead r;
    switch (failure) {
    case authz::GateFailure::Unauthenticated:
    case authz::GateFailure::Forbidden:
        r.answer = ScopeAnswer::kForbidden;
        break;
    case authz::GateFailure::Degraded:
        r.answer = ScopeAnswer::kDegraded;
        break;
    case authz::GateFailure::InvariantViolated:
        r.answer = ScopeAnswer::kInvariantViolated;
        break;
    }
    return r;  // an enumerator this switch does not know keeps the default: kDegraded, never an admit
}

}  // namespace

std::shared_ptr<const StreamAuthorityApi>
make_stream_authority_api(StreamAuthorityApi::RecheckFn recheck,
                          StreamAuthorityApi::PrincipalAuditFn audit_for_principal,
                          yuzu::MetricsRegistry* metrics, StreamAuthorityWatch::Clock clock,
                          StreamAuthorityWatch::Config watch) {
    if (!recheck)
        return nullptr;
    auto api = std::make_shared<StreamAuthorityApi>();
    api->recheck = std::move(recheck);
    api->audit_for_principal = std::move(audit_for_principal);
    api->clock = std::move(clock);
    api->watch = watch;
    api->metrics = metrics;
    return api;
}

namespace {

/// The shutdown predicate of the watch whose recheck is running on this thread, if any. Set and
/// restored by `make_stream_watch`'s closure, read between targets by the production recheck, so
/// that the seam's signature does not carry it.
thread_local const std::function<bool()>* g_recheck_closing = nullptr;

class RecheckClosingScope {
public:
    explicit RecheckClosingScope(const std::function<bool()>& closing)
        : previous_(g_recheck_closing) {
        g_recheck_closing = &closing;
    }
    ~RecheckClosingScope() { g_recheck_closing = previous_; }
    RecheckClosingScope(const RecheckClosingScope&) = delete;
    RecheckClosingScope& operator=(const RecheckClosingScope&) = delete;

private:
    const std::function<bool()>* previous_;
};

bool recheck_closing() {
    return g_recheck_closing && *g_recheck_closing && (*g_recheck_closing)();
}

} // namespace

StreamAuthorityApi::RecheckFn recheck_via_auth_routes(AuthRoutes& auth) {
    return [&auth](const httplib::Request& attach_request, const std::string& expected_principal,
                   const std::vector<ScopeTarget>& targets) -> StreamRecheck {
        if (targets.empty())
            return StreamRecheck{};  // indeterminate: nothing to ask is never an admit
        // One credential read for all the targets, so one verdict covers every scope: a refusal on
        // one pair cannot be hidden behind a different verdict read for another. Between pairs a
        // stopping server starts no further reads; an unread pair is Degraded.
        auto answers =
            auth.stream_authorities(attach_request, expected_principal, targets, recheck_closing);
        if (answers.size() != targets.size())
            return StreamRecheck{};
        std::vector<ScopeRead> scopes;
        scopes.reserve(answers.size());
        for (auto& answer : answers)
            scopes.push_back(answer.scope ? to_scope_read(std::move(*answer.scope),
                                                          answer.narrowed_on_stale_view)
                                          : to_scope_read(answer.scope.error()));
        StreamRecheck out{answers.front().credential, std::move(scopes)};
        out.confirmation_age = answers.front().confirmation_age;
        out.credential_id = std::move(answers.front().credential_id);
        out.unread_cookie_age = answers.front().unread_cookie_age;
        return out;
    };
}

StreamAuthorityApi::PrincipalAuditFn principal_audit_via_auth_routes(AuthRoutes& auth) {
    return [&auth](const httplib::Request& req, const std::string& action, const std::string& result,
                   const StreamClosePrincipal& principal, const std::string& target_type,
                   const std::string& target_id, const std::string& detail) -> bool {
        return auth.audit_log_for_principal(req, action, result, principal.id, principal.role,
                                            target_type, target_id, detail, principal.cls);
    };
}

void describe_and_seed_stream_close_metrics(yuzu::MetricsRegistry& metrics) {
    metrics.describe(
        kMetricStreamCloses,
        "Held-open SSE execution streams ended, by surface (api_events, "
        "dashboard_exec, legacy_events) and reason: credential_revoked, "
        "authority_changed, auth_unavailable and lifetime_expired are server "
        "initiated closes, counted before the final frame (stream-closed, or stream-renew for "
        "lifetime_expired and auth_unavailable) is written, so delivery is not implied; "
        "client_disconnect is a stream whose client left",
        "counter");
    metrics.describe(kMetricStreamCloseAuditFailed,
                     "Server-initiated stream closes whose audit row could not be saved, by "
                     "surface. The stream was closed anyway",
                     "counter");
    metrics.describe(kMetricStreamFramesDropped,
                     "Frames discarded at a connection's queue cap before they could be written, "
                     "by surface",
                     "counter");
    for (const auto surface : kSurfaces) {
        const std::string label = detail::to_string(surface);
        for (const auto reason : kReasons) {
            metrics.counter(kMetricStreamCloses,
                            {{"surface", label}, {"reason", close_reason_text(reason)}});
        }
        metrics.counter(kMetricStreamCloses,
                        {{"surface", label}, {"reason", kClientDisconnectReason}});
        metrics.counter(kMetricStreamCloseAuditFailed, {{"surface", label}});
        metrics.counter(kMetricStreamFramesDropped, {{"surface", label}});
    }
}

StreamAuthorityWatch make_stream_watch(std::shared_ptr<const StreamAuthorityApi> api,
                                       std::shared_ptr<const httplib::Request> attach_request,
                                       std::string principal, std::vector<ScopeTarget> targets,
                                       std::vector<ScopeSet> attach_scopes,
                                       std::function<bool()> closing,
                                       std::string attach_credential) {
    const auto cfg = api->watch;
    const auto clock = api->clock;
    std::string expected = principal;
    return StreamAuthorityWatch(
        std::move(principal), std::move(attach_scopes), cfg, clock,
        [api = std::move(api), req = std::move(attach_request), expected = std::move(expected),
         targets = std::move(targets), closing = std::move(closing),
         attach = std::move(attach_credential)]() -> StreamRecheck {
            const RecheckClosingScope scope{closing};
            auto out = api->recheck(*req, expected, targets);
            // The request is read again, so another credential of the same
            // user can answer for a dead one. That is not the credential
            // this stream was admitted on.
            if (!attach.empty() && !out.credential_id.empty() && out.credential_id != attach) {
                // The cookie could not be read, so nothing says it was
                // revoked. The other credential confirms nothing either:
                // unknown, on the stream's grace.
                if (out.unread_cookie_age) {
                    StreamRecheck unknown;
                    unknown.confirmation_age = *out.unread_cookie_age;
                    return unknown;
                }
                out.credential = auth::CredentialCheck::kRevoked;
            }
            return out;
        });
}

const char* close_event_name(StreamCloseReason reason) noexcept {
    const bool renew = reason == StreamCloseReason::kLifetimeExpired ||
                       reason == StreamCloseReason::kAuthUnavailable;
    return renew ? kRenewEventName : kClosedEventName;
}

bool close_reason_is_audited(StreamCloseReason reason) noexcept {
    return reason != StreamCloseReason::kLifetimeExpired;
}

const char* close_audit_action(detail::SseSurface surface) noexcept {
    switch (surface) {
    case detail::SseSurface::kApiEvents:
        return kAuditApiEventsClose;
    case detail::SseSurface::kDashboardExec:
        return kAuditDashboardExecClose;
    case detail::SseSurface::kLegacyEvents:
        return kAuditLegacyEventsClose;
    default:
        return "";
    }
}

std::string build_close_frame(const StreamCloseInfo& info, StreamCloseReason reason,
                              std::chrono::milliseconds retry_after) {
    // One place decides the event name (`close_event_name`): a lifetime or auth_unavailable
    // close asks the client to come back, the other two end its stream for good. The body's
    // `type` always equals the event name.
    const char* const event_name = close_event_name(reason);
    nlohmann::json body = {{"type", event_name},
                           {"reason", close_reason_text(reason)},
                           {"retry_after_ms", retry_after.count()},
                           {"correlation_id", info.correlation_id}};
    if (!info.execution_id.empty())
        body["execution_id"] = info.execution_id;
    std::string frame = std::string("event: ") + event_name +
                        std::format("\nretry: {}\ndata: ", retry_after.count()) +
                        body.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace) +
                        "\n\n";
    return frame;
}

bool close_stream(httplib::DataSink& sink, const StreamAuthorityApi& api,
                  const StreamCloseInfo& info,
                  const StreamAuthorityWatch::Decision& decision) noexcept {
    if (decision.action != StreamAuthorityWatch::Action::kClose)
        return false;
    try {
        const auto reason = decision.reason;
        const char* reason_text = close_reason_text(reason);
        const std::string surface_label = detail::to_string(info.surface);

        // 1. Audit first, only for a close that changes what the caller may see. A failed
        //    or throwing sink is counted and logged; the stream still closes.
        if (close_reason_is_audited(reason)) {
            bool persisted = true;
            const char* action = close_audit_action(info.surface);
            if (api.audit_for_principal) {
                // A wired sink with nothing to write to (no request copy, or a surface with no
                // verb) is a wiring defect, never an audit-off deployment: it counts as a row that
                // was not saved, so the evidence gap is visible instead of silent.
                if (info.request == nullptr || action[0] == '\0') {
                    persisted = false;
                } else {
                    const std::string audit_detail =
                        std::string("reason=") + reason_text +
                        " cause=" + close_cause_text(decision.cause) +
                        " cid=" + audit_token(info.correlation_id) + " role_as_of=attach";
                    persisted = detail::try_persist_audit_for_principal(
                        api.audit_for_principal, *info.request, action, "success", info.principal,
                        info.target_type, info.target_id, audit_detail);
                }
            }
            if (!persisted) {
                spdlog::warn("{}: close audit row not saved (surface={} reason={} cid={})",
                             action[0] != '\0' ? action : "stream.close", surface_label,
                             reason_text, audit_token(info.correlation_id));
                if (api.metrics)
                    api.metrics->counter(kMetricStreamCloseAuditFailed, {{"surface", surface_label}})
                        .increment();
            }
        }

        // 2. Count the close.
        if (api.metrics)
            api.metrics
                ->counter(kMetricStreamCloses, {{"surface", surface_label}, {"reason", reason_text}})
                .increment();
        spdlog::info("sse stream closed by the server (surface={} reason={} cause={} cid={})",
                     surface_label, reason_text, close_cause_text(decision.cause),
                     audit_token(info.correlation_id));

        // 3. The one final frame, then the clean end of the body.
        const std::string frame = build_close_frame(info, reason, pick_retry_after(api));
        if (!sink.write(frame.data(), frame.size()))
            return false;  // the peer is gone: nothing to end cleanly
        sink.done();
        return true;
    } catch (const std::exception& e) {
        spdlog::warn("close_stream: internal failure: {}", e.what());
    } catch (...) {
        spdlog::warn("close_stream: internal failure (non-std exception)");
    }
    return false;
}

void note_frames_dropped(const StreamAuthorityApi& api, detail::SseSurface surface,
                         std::uint64_t dropped) noexcept {
    if (!api.metrics || dropped == 0)
        return;
    try {
        api.metrics->counter(kMetricStreamFramesDropped, {{"surface", detail::to_string(surface)}})
            .increment(static_cast<double>(dropped));
    } catch (...) {
        // A counter that cannot be bumped is not worth a throw out of a provider.
    }
}

void note_client_disconnect(const StreamAuthorityApi& api, detail::SseSurface surface) noexcept {
    if (!api.metrics)
        return;
    try {
        api.metrics
            ->counter(kMetricStreamCloses, {{"surface", detail::to_string(surface)},
                                            {"reason", kClientDisconnectReason}})
            .increment();
    } catch (...) {
        // A counter that cannot be bumped is not worth a throw out of a releaser.
    }
}

}  // namespace yuzu::server::stream_revalidate
