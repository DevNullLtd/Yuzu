#include "legacy_events_routes.hpp"

#include "event_bus.hpp"
#include "http_route_sink.hpp"
#include "principal_quota_gate.hpp" // adopt_quota_slot_into_stream
#include "rest_a4_envelope.hpp"
#include "rest_a4_envelope_http.hpp" // a4_denial: body + X-Correlation-Id header together
#include "stream_attach.hpp"
#include "stream_authority_api.hpp" // #7815: the stream authority seam of GET /events
#include "stream_budget.hpp"

#include <httplib.h>
#include <spdlog/spdlog.h>

#include <chrono>
#include <cstddef>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace yuzu::server::legacy_events {

namespace {

/// Everything one `GET /events` stream's authority recheck owns: the watch and what the close
/// names (which holds the stream's own copy of the attach request). Shared between the provider's
/// hooks and nothing else; the provider runs one pass at a time on one httplib worker, so no lock
/// is needed.
struct StreamWatchState {
    explicit StreamWatchState(stream_revalidate::StreamAuthorityWatch w) : watch(std::move(w)) {}

    stream_revalidate::StreamAuthorityWatch watch;
    stream_revalidate::StreamCloseInfo close_info;
    /// Set once the closing frame has been attempted. A later pass (httplib does not make one
    /// after `done()`, but nothing here relies on that) writes, audits and counts nothing.
    bool ended = false;
};

} // namespace

void register_legacy_events_routes(HttpRouteSink& sink, Deps deps) {
    // SSE endpoint
    sink.Get("/events", [deps](const httplib::Request& req, httplib::Response& res) {
        // ADMISSION CONTROL (ADR-0034). Every connection holds an httplib worker for
        // its whole life, so it takes a lease like every other streaming surface.
        // This route IS session-gated: `/events` is not in `is_login_exempt_path`,
        // and the pre-routing chokepoint 401s a caller with no session by name
        // (alongside `/api/` and `/mcp/`), so the handler only ever runs for an
        // authenticated operator. What the lease bounds here is therefore an
        // AUTHENTICATED thread-pinning path, not a pre-auth one.
        // A session that no longer resolves after the gates admitted it is refused
        // (503) below, never served as "anonymous". The per-connection queue is
        // bounded by count and bytes (`enqueue_bounded`, drop-oldest with an
        // `events-dropped` frame), so a slow reader loses frames instead of growing
        // the server's memory without bound; the lease bounds how many streams are
        // open — see ADR-0034 Decision 1.
        // guardian-confinement-2298 PR3 §3e: this legacy stream has NO
        // in-handler auth at all beyond the pre-routing 401 (see the
        // block comment above) — `event_bus_.subscribe` below fans out
        // raw agent ids, pending-agent ids, live command result rows,
        // and command status/timing with no per-agent scoping. Deny a
        // service-scoped session BEFORE the admission-control lease and
        // BEFORE subscribe, so a denied caller never pins a worker or a
        // bus subscription slot.
        if (deps.deny_service_scoped_fn(
                req, res, "events.stream.access_denied",
                "service-scoped tokens may not open the fleet-wide legacy event stream", "", ""))
            return;

        // WP06 F11: authorization. The bus carries every non-Forensics command
        // output row, status/timing and agent / pending-agent ids with NO
        // per-agent tagging, so it cannot be narrowed to a caller's visible
        // set (and `execution_event_scope.hpp` is for the ExecutionEventBus,
        // not this bus). Admit ONLY unrestricted (TOP) authority on both
        // Response:Read and Execution:Read via the shared admit-then-filter
        // chokepoint (`require_fleet_read`: engine principals RBAC-only
        // default-deny, fail CLOSED on an RBAC degrade). A scoped-but-admitted
        // caller is refused, never given a partial stream. Checked BEFORE the
        // lease and the subscribe so a refused caller pins nothing.
        if (!deps.fleet_read_fn) {
            spdlog::error("/events: fleet_read_fn unwired -- misconfigured call site; "
                          "failing closed");
            res.status = 503;
            res.set_content(detail::a4_denial(res, 503, "service unavailable"),
                            "application/json");
            return;
        }
        // #7815: the stream authority seam is the only thing that ends this stream when the
        // caller's authority changes. An unwired seam must not mean "never rechecked": refuse
        // before the gate, the lease and the subscribe (a lexical test pins this check).
        if (!deps.stream_authority_api) {
            spdlog::error("/events: stream_authority_api unwired -- misconfigured call site; "
                          "failing closed");
            res.status = 503;
            res.set_content(detail::a4_denial(res, 503, "service unavailable"),
                            "application/json");
            return;
        }
        // The two reads this stream is admitted on, in the order the recheck re-asks them, and the
        // scope each gate returned (always unrestricted here: an engaged scope is refused below).
        std::vector<stream_revalidate::ScopeTarget> watch_targets;
        std::vector<stream_revalidate::ScopeSet> attach_scopes;
        // One credential for the whole attach: the session the first gate admitted. Every later
        // lookup must answer with the same one, or the attach is refused before the lease and the
        // bus subscription (a credential that died in between must not be replaced by another).
        std::optional<auth::Session> session;
        const auto refuse_retryably = [&res] {
            res.status = 503;
            res.set_header("Retry-After", "5");
            res.set_content(detail::a4_denial(res, 503, "service unavailable",
                                              detail::A4ErrorOpts{.retry_after_ms = 5000}),
                            "application/json");
        };
        for (const char* type : {"Response", "Execution"}) {
            const auto gate = deps.fleet_read_fn(req, res, type, "Read");
            if (!gate.admitted)
                return; // the gate rendered its own 401/403/503 and audit row
            if (!gate.session ||
                (session && !stream_attach::same_credential(*session, *gate.session))) {
                spdlog::warn("/events: the credential changed during attach; refusing the stream");
                refuse_retryably();
                return;
            }
            session = gate.session;
            if (gate.scope.has_value()) {
                // Audited like every sibling refusal; the 403 does not depend on the write.
                const std::string detail_text =
                    std::string("reason=scoped_authority securable=") + type;
                if (deps.audit_as_session_fn)
                    (void)deps.audit_as_session_fn(
                        req, *session, auth::role_to_string(auth::effective_role(*session)),
                        "events.stream.access_denied", "denied", "", "", detail_text);
                else if (deps.audit_fn)
                    (void)deps.audit_fn(req, "events.stream.access_denied", "denied", "", "",
                                        detail_text);
                res.status = 403;
                res.set_content(
                    detail::a4_denial(res, 403, std::string("permission denied: ") + type + ":Read",
                                      detail::A4ErrorOpts{.permission = std::string(type) + ":Read"}),
                    "application/json");
                return;
            }
            watch_targets.push_back({type, "Read"});
            attach_scopes.push_back(gate.scope);
        }

        if (deps.resolve_session_fn) {
            const auto confirmed = deps.resolve_session_fn(req);
            if (!confirmed || !stream_attach::same_credential(*session, *confirmed)) {
                // Both gates admitted this caller a moment ago, so this is a sign-out, a revoke
                // or a store failure between the reads.
                spdlog::warn("/events: the credential changed during attach; refusing the stream");
                refuse_retryably();
                return;
            }
        }
        const std::string principal = session->username;
        const std::size_t per_principal = detail::kPerPrincipalDashboard;
        // Who the close audit row names, captured now while the credential is good (the row is
        // written after it may have been revoked).
        const stream_revalidate::StreamClosePrincipal close_principal{
            session->username, auth::role_to_string(auth::effective_role(*session)),
            session->is_engine() ? "engine" : ""};
        auto lease = std::make_shared<detail::StreamBudget::Lease>();
        if (deps.stream_budget) {
            auto admitted = deps.stream_budget->try_acquire(detail::SseSurface::kLegacyEvents,
                                                             principal, per_principal);
            if (!admitted.lease) {
                res.status = 429;
                res.set_header("Retry-After", "5");
                res.set_content("too many live streams open", "text/plain; charset=utf-8");
                return;
            }
            *lease = std::move(admitted.lease);
        }

        res.set_header("Cache-Control", "no-cache");
        res.set_header("X-Accel-Buffering", "no");
        // A stream ended by the server writes its closing frame, a clean chunked terminator, and
        // then must close the socket: without this the connection would sit in keep-alive holding
        // an httplib worker that no lease counts (#7815).
        res.set_header("Connection", "close");

        // #7815: the stream lives only while a fresh request carrying the same credential would
        // still be admitted as the same principal with the same (unrestricted) scope on both
        // reads. The watch is built once, here, after the gate and the lease and BEFORE the bus
        // subscription, so none of these allocations sits between the subscribe and the provider
        // registration that installs its releaser; the provider ticks it on its own worker. The
        // principal is the string the lease was taken for, so the recheck and the lease name one
        // identity.
        auto attach_request = std::make_shared<const httplib::Request>(req);
        auto watch_state = std::make_shared<StreamWatchState>(stream_revalidate::make_stream_watch(
            deps.stream_authority_api, attach_request, principal, std::move(watch_targets),
            std::move(attach_scopes),
            [budget = deps.stream_budget] { return budget && budget->closing(); },
            stream_attach::credential_id(*session)));
        watch_state->close_info.surface = detail::SseSurface::kLegacyEvents;
        watch_state->close_info.request = std::move(attach_request);
        watch_state->close_info.principal = std::move(close_principal);
        // Both target fields stay empty and there is no execution id: this stream is fleet-wide.
        watch_state->close_info.correlation_id = detail::ensure_correlation_id(res);

        detail::SseProviderWatch provider_watch;
        provider_watch.wait_cap = [watch_state](std::chrono::milliseconds cap) {
            return watch_state->watch.wait_hint(cap);
        };
        provider_watch.frames_due = [watch_state] {
            return watch_state->watch.due();
        };
        provider_watch.end_if_due = [watch_state, api = deps.stream_authority_api](
                                        httplib::DataSink& out,
                                        const detail::SseProviderWatch::Flush& flush,
                                        std::size_t batch_size) -> std::optional<bool> {
            if (watch_state->ended)
                return false;
            const auto decision = watch_state->watch.on_pass();
            if (decision.action != stream_revalidate::StreamAuthorityWatch::Action::kClose)
                return std::nullopt;
            watch_state->ended = true;
            // Branch on the REASON, not the event name: an auth_unavailable close is also a
            // stream-renew, and like the authority closes it writes none of the batch. A
            // lifetime close found nothing wrong with the caller and this bus has no replay,
            // so what was swapped out goes first, for as long as no recheck falls due; what
            // does not fit is reported as dropped. A failed write is close_stream's to see.
            if (decision.reason == stream_revalidate::StreamCloseReason::kLifetimeExpired) {
                const auto done = flush([&] { return watch_state->watch.authority_due(); });
                if (done.ok && done.next < batch_size)
                    (void)detail::write_sse_slices(
                        out, detail::format_dropped_marker(
                                 batch_size - done.next, {},
                                 "stream renewed before these events were written"));
            }
            return stream_revalidate::close_stream(out, *api, watch_state->close_info, decision);
        };
        provider_watch.on_dropped = [api = deps.stream_authority_api](std::uint64_t dropped) {
            stream_revalidate::note_frames_dropped(*api, detail::SseSurface::kLegacyEvents,
                                                   dropped);
        };
        provider_watch.on_client_gone = [api = deps.stream_authority_api] {
            stream_revalidate::note_client_disconnect(*api, detail::SseSurface::kLegacyEvents);
        };

        auto sink_state = std::make_shared<detail::SseSinkState>();
        // Bounded, drop-oldest. The provider writes with the connection mutex released, so
        // a client that reads slowly does not hold a publisher; its queue grows, and this
        // cap bounds it. The provider reports a drop with an `events-dropped` frame.
        detail::EventBus* bus = deps.event_bus;
        sink_state->sub_id = bus->subscribe([sink_state](const detail::SseEvent& ev) {
            detail::enqueue_bounded(sink_state, ev);
            sink_state->cv.notify_one();
        });
        // Until the releaser below is installed, a throw must not leave the listener on the bus.
        detail::UnwindGuard undo_subscribe{[bus, &sink_state]() noexcept {
            try {
                bus->unsubscribe(sink_state->sub_id);
            } catch (...) {}
        }};
        // Use chunked content provider so httplib sends each sink.write()
        // as a complete HTTP chunk in a single send() call.  The browser
        // processes each chunk eagerly (no buffering of raw streams).
        // Note: httplib's chunked loop sets data_available = (l > 0) on
        // every write.  Our provider never writes 0 bytes (always at
        // least a 14-byte keepalive), so the loop runs indefinitely.
        // UP-1: adopt any pending engine QuotaSlot into this stream's
        // resource-releaser (see is_streaming_path/adopt_quota_slot_
        // into_stream in principal_quota_gate.hpp) so the concurrency
        // reservation survives for the stream's actual lifetime instead
        // of releasing early at post-routing.
        res.set_chunked_content_provider(
            "text/event-stream",
            [sink_state, budget = deps.stream_budget,
             provider_watch](size_t offset, httplib::DataSink& sink) -> bool {
                return detail::sse_content_provider(sink_state, offset, sink, budget,
                                                    &provider_watch);
            },
            detail::adopt_quota_slot_into_stream(
                [sink_state, bus, lease](bool success) noexcept {
                    // noexcept for parity with the three sibling releasers: this runs
                    // from ~Response, and sse_resource_release is now noexcept at source
                    // (event_bus.hpp), so the whole chain is terminate-safe.
                    detail::sse_resource_release(sink_state, *bus, success);
                    // `lease` dies here — the worker returns to the one shared budget.
                }));
        undo_subscribe.dismiss();
    });
}

} // namespace yuzu::server::legacy_events
