#pragma once

/// @file stream_authority_api.hpp
/// The route seam of the SSE execution streams' authority recheck (#7815), and the ONE close
/// helper the three surfaces share.
///
/// Three held-open surfaces use it: `GET /api/v1/events` (`SseSurface::kApiEvents`),
/// `GET /sse/executions/{id}` (`kDashboardExec`) and the legacy `GET /events`
/// (`kLegacyEvents`). Each gets ONE `std::shared_ptr<const StreamAuthorityApi>` (a trailing
/// parameter of `RestApiV1::register_routes`, a field on `WorkflowRoutes::Deps` and on
/// `legacy_events::Deps`) and nothing else, so the three cannot drift on cadence, audit shape or
/// close frame.
///
/// Invariants this header owns (governance: security-guardian / cpp-safety):
///   * Fail CLOSED when unwired: a route whose seam is null answers 503 at attach, before it
///     takes a lease or a bus subscription. A null seam never means "no recheck".
///   * `close_stream` is the only writer of the final frame (`stream-closed`, or `stream-renew` for
///     a lifetime or auth_unavailable close: see `close_event_name`). The frame is a
///     route-level synthetic: it is never published on a bus, never passed through
///     `classify_execution_event_for_scope`, and carries NO `id:` line, so a client's
///     `Last-Event-ID` is not advanced past a frame the bus never numbered.
///   * Audit only the server-initiated closes that change what a caller may see
///     (`credential_revoked`, `authority_changed`, `auth_unavailable`; the last is audited even
///     though its frame is `stream-renew`). `lifetime_expired` and a
///     client disconnect are counted, not audited (volume; on the two execution routes a
///     reconnect writes a subscribe row, on the legacy stream nothing does). The row names the
///     ATTACH-TIME principal, role and class, because the credential that produced them may no
///     longer resolve.
///   * `close_stream` never throws, never holds a lock, and releases nothing: the lease and the
///     bus subscription go back through the provider's existing `noexcept` releaser.
///
/// The recheck is NOT a request: it writes no audit row of its own and slides no idle window
/// (see `AuthRoutes::stream_authority`). This header only carries the callable.

#include "stream_budget.hpp"
#include "stream_revalidate.hpp"

#include <httplib.h>

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace yuzu {
class MetricsRegistry;
}  // namespace yuzu

namespace yuzu::server {
class AuthRoutes;
}  // namespace yuzu::server

namespace yuzu::server::stream_revalidate {

/// The actor a close row names, captured at attach while the credential was still good.
struct StreamClosePrincipal {
    std::string id;    ///< the session's username, the stable authorization principal
    std::string role;  ///< the effective role AS OF ATTACH
    std::string cls;   ///< principal class (`engine` for an engine principal), else by credential
};

/// Audit verbs, one per surface, written beside the surface's subscribe verb.
inline constexpr char kAuditApiEventsClose[] = "api.v1.events.close";
inline constexpr char kAuditDashboardExecClose[] = "execution.live_close";
inline constexpr char kAuditLegacyEventsClose[] = "events.stream.close";

/// The close counter and the audit-failure counter. Labels: `surface` is
/// `detail::to_string(SseSurface)` for the three surfaces above; `reason` is
/// `close_reason_text(...)` or `kClientDisconnectReason`. Both are pre-seeded at zero by
/// `describe_and_seed_stream_close_metrics`.
inline constexpr char kMetricStreamCloses[] = "yuzu_server_sse_stream_closes_total";
inline constexpr char kMetricStreamCloseAuditFailed[] =
    "yuzu_server_sse_stream_close_audit_failed_total";
/// Frames the per-connection queue cap discarded before they could be written, by `surface`. The
/// client is told the same number in an `events-dropped` frame and has to read what it missed,
/// unless the same pass ends in an authority close: then the frames are counted here and no
/// `events-dropped` frame is written.
inline constexpr char kMetricStreamFramesDropped[] = "yuzu_server_sse_stream_frames_dropped_total";
/// The metric-only reason for a stream that ended because its client left (never a wire reason,
/// never audited).
inline constexpr char kClientDisconnectReason[] = "client_disconnect";

/// What the close frame's `retry_after_ms` (and its SSE `retry:` line) asks of the client: a
/// delay drawn per stream, uniformly from `[min, min + jitter_max]`, so streams closed together
/// do not reconnect together. The default is 1000 to 5000 ms.
inline constexpr std::chrono::milliseconds kCloseRetryAfterMin{1000};
inline constexpr std::chrono::milliseconds kCloseRetryAfterJitterMax{4000};

/// The seam. Immutable once built; shared by every stream of every surface.
struct StreamAuthorityApi {
    /// What a recheck needs to re-ask: the stream's OWN copy of the attach request (its
    /// credential headers), the principal it was admitted for, and the pairs to read. It must
    /// not throw (`AuthRoutes::stream_authority` never does); a throw is treated as an unreadable
    /// store by the watch.
    using RecheckFn = std::function<StreamRecheck(const httplib::Request& attach_request,
                                                  const std::string& expected_principal,
                                                  const std::vector<ScopeTarget>& targets)>;

    /// The explicit-principal audit sink (`AuthRoutes::audit_log_for_principal`): stamps the
    /// principal passed in, never re-derives it from the request. An EMPTY function is an
    /// audit-off test seam: the close proceeds and no failure is counted.
    using PrincipalAuditFn = std::function<bool(
        const httplib::Request&, const std::string& action, const std::string& result,
        const StreamClosePrincipal& principal, const std::string& target_type,
        const std::string& target_id, const std::string& detail)>;

    RecheckFn recheck;
    PrincipalAuditFn audit_for_principal;
    /// Empty = `steady_clock`. Tests inject a fake.
    StreamAuthorityWatch::Clock clock;
    /// Cadence, grace and lifetime. Defaults are the fixed constants in `stream_revalidate.hpp`;
    /// only a test changes them (zero tick for an immediate recheck).
    StreamAuthorityWatch::Config watch;
    std::chrono::milliseconds retry_after_min = kCloseRetryAfterMin;
    std::chrono::milliseconds retry_after_jitter_max = kCloseRetryAfterJitterMax;
    /// Null = no counters (a test that does not read them).
    yuzu::MetricsRegistry* metrics = nullptr;
};

/// The one constructor-style factory. A null `recheck` is refused by returning null, which every
/// route turns into its 503, so a half-built seam can never read as "wired".
[[nodiscard]] std::shared_ptr<const StreamAuthorityApi>
make_stream_authority_api(StreamAuthorityApi::RecheckFn recheck,
                          StreamAuthorityApi::PrincipalAuditFn audit_for_principal,
                          yuzu::MetricsRegistry* metrics, StreamAuthorityWatch::Clock clock = {},
                          StreamAuthorityWatch::Config watch = {});

/// The production recheck: one `AuthRoutes::stream_authorities` call, so ONE credential read and
/// one fleet-read gate per target (none when the credential is not valid), packed into one
/// `StreamRecheck`. The gate's failure kinds map as: Forbidden and Unauthenticated -> `kForbidden`,
/// Degraded -> `kDegraded`, InvariantViolated -> `kInvariantViolated`. `auth` must outlive the
/// returned callable.
[[nodiscard]] StreamAuthorityApi::RecheckFn recheck_via_auth_routes(AuthRoutes& auth);

/// The production audit sink: `AuthRoutes::audit_log_for_principal` with the attach-time
/// principal, role and class. `auth` must outlive the returned callable.
[[nodiscard]] StreamAuthorityApi::PrincipalAuditFn principal_audit_via_auth_routes(AuthRoutes& auth);

/// `describe` the three counters and create every (surface, reason) series at zero, so the series
/// exist before the first close (a rate() over an absent series reads as no data, not zero).
/// Surfaces: `api_events`, `dashboard_exec`, `legacy_events`. Reasons: the four
/// `close_reason_text` values and `kClientDisconnectReason`. The audit-failure and
/// dropped-frame counters are seeded per surface.
void describe_and_seed_stream_close_metrics(yuzu::MetricsRegistry& metrics);

/// The watch a stream's provider owns: its recheck calls `api->recheck(*attach_request,
/// principal, targets)` with the stream's own copy of the request. `attach_scopes[i]` is the
/// scope the stream was admitted with on `targets[i]`. `api` is kept alive by the callable.
/// `attach_credential` is `stream_attach::credential_id` of the admitted session; a recheck
/// answered by another credential reads as revoked, or as unknown when a cookie on the request
/// could not be read. Every route passes it (a lexical test pins this); empty compares nothing.
/// `api` must be non-null (a null seam is refused at attach, before this is reached).
[[nodiscard]] StreamAuthorityWatch
make_stream_watch(std::shared_ptr<const StreamAuthorityApi> api,
                  std::shared_ptr<const httplib::Request> attach_request, std::string principal,
                  std::vector<ScopeTarget> targets, std::vector<ScopeSet> attach_scopes,
                  std::function<bool()> closing, std::string attach_credential = {});

/// What a close names. `request` is the stream's own copy of the attach request (the audit sink
/// is handed it). It is shared, so it lives as long as this value does. A provider must set it:
/// null with a wired audit sink counts as a failed audit row.
struct StreamCloseInfo {
    detail::SseSurface surface = detail::SseSurface::kApiEvents;
    std::shared_ptr<const httplib::Request> request;
    StreamClosePrincipal principal;  ///< attach-time
    /// The audit row's target: `Execution` and the execution id on the two execution routes,
    /// both empty on the legacy stream.
    std::string target_type;
    std::string target_id;
    /// The attach request's correlation id: in the frame and in the audit detail.
    std::string correlation_id;
    /// Placed in the frame only when non-empty (`/api/v1/events`, whose every envelope names
    /// its execution).
    std::string execution_id;
};

/// The two final-frame event names. `stream-closed` is sent only when the server KNOWS the
/// caller's authority is gone or different (`credential_revoked`, `authority_changed`). The htmx
/// SSE extension's `sse-close="stream-closed"` stops its reconnect on it; a client that reads the
/// reason may attach again after `authority_changed` (the execution drawer does), which is a fresh
/// request, authorised again. `stream-renew` is sent for the lifetime close and for
/// `auth_unavailable` (authority could not be confirmed, which is not a finding about the
/// caller): no markup names it and the client reconnects (a fresh request is authenticated and
/// authorised again, and may be refused while the outage lasts).
inline constexpr char kClosedEventName[] = "stream-closed";
inline constexpr char kRenewEventName[] = "stream-renew";

/// The final frame's event name (and its JSON `type`) for a reason: `stream-renew` for
/// `lifetime_expired` and `auth_unavailable`, `stream-closed` for `credential_revoked` and
/// `authority_changed`. Total over the enum; an unknown value reads as `stream-closed` (fail
/// toward stopping the client).
[[nodiscard]] const char* close_event_name(StreamCloseReason reason) noexcept;

/// Whether `reason` is a close that writes an audit row (all but `lifetime_expired`).
[[nodiscard]] bool close_reason_is_audited(StreamCloseReason reason) noexcept;

/// The audit verb for a surface; empty for a surface that has none.
[[nodiscard]] const char* close_audit_action(detail::SseSurface surface) noexcept;

/// The exact bytes of the final frame: `event: <close_event_name(reason)>` (`stream-closed`, or
/// `stream-renew` for `lifetime_expired` and `auth_unavailable`), a `retry:` line, then one `data:`
/// line of JSON
/// `{"type":<same name>,"reason":...,"retry_after_ms":N,"correlation_id":...}` plus
/// `"execution_id"` when `info.execution_id` is non-empty. No `id:` line. Pure.
[[nodiscard]] std::string build_close_frame(const StreamCloseInfo& info, StreamCloseReason reason,
                                            std::chrono::milliseconds retry_after);

/// End a stream on a server-initiated decision. In this order: write the audit row (only for an
/// audited reason; a failed or throwing sink is logged, counted in
/// `kMetricStreamCloseAuditFailed` and does not stop the close; a wired sink with nothing to write
/// to, i.e. a null `info.request` or a surface that has no audit verb, counts the same way, so a
/// wiring defect is never a silent skip; an EMPTY sink is an audit-off seam and counts nothing),
/// bump `kMetricStreamCloses`,
/// write the one final frame, call `sink.done()`.
///
/// Returns what the chunked content provider must return: `true` after `done()` (the body ends
/// with a clean chunked terminator; the response must carry `Connection: close`, set at attach,
/// so the socket closes with it), and `false` when the frame could not be written (the peer is
/// gone, there is nothing to end cleanly). It does not touch the provider's queue: the caller
/// drops the frames it had swapped out BEFORE calling it. Never throws; an internal failure
/// returns `false`.
///
/// `decision.action` must be `kClose`; a `kContinue` decision is a caller bug and returns `false`
/// having written nothing.
[[nodiscard]] bool close_stream(httplib::DataSink& sink, const StreamAuthorityApi& api,
                                const StreamCloseInfo& info,
                                const StreamAuthorityWatch::Decision& decision) noexcept;

/// Count `dropped` frames a stream's queue cap discarded. A null `api.metrics` or zero is a no-op.
void note_frames_dropped(const StreamAuthorityApi& api, detail::SseSurface surface,
                         std::uint64_t dropped) noexcept;

/// Count a stream that ended because its client left. Metric only: never audited, never a frame.
/// A null `api.metrics` is a no-op.
void note_client_disconnect(const StreamAuthorityApi& api, detail::SseSurface surface) noexcept;

}  // namespace yuzu::server::stream_revalidate
