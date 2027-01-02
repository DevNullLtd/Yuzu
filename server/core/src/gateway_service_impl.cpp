#include "gateway_service_impl.hpp"

#include "agent_reregistration_apply.hpp"

#include <algorithm>
#include <cstdint>
#include <array>
#include <atomic>
#include <chrono>
#include <string_view>

#include <nlohmann/json.hpp>

#include "agent_service_impl.hpp"
#include "analytics_event_store.hpp"
#include "audit_store.hpp"
#include "enrollment_token_rejection.hpp"
#include "fleet_topology_store.hpp"
#include "gateway_mgmt_stub_pool.hpp" // kUnknownGatewayClusterLabel
#include "grpc_audit_signal.hpp"
#include "grpc_on_behalf_enforce.hpp"
#include "guaranteed_state_store.hpp"
#include "app_perf_daily_store.hpp"
#include "app_perf_ingestion.hpp"
#include "device_ci_ingestion.hpp"
#include "typed_inventory_sources.hpp"
#include "guardian_ingest.hpp"
#include "heartbeat_ingestion.hpp"
#include "offline_endpoint_store.hpp" // HA WS-5: presence session clear on disconnect
#include "presence_departure.hpp"
#include "inventory_ingestion.hpp"
#include "inventory_store.hpp"
#include "management_group_store.hpp"
#include "mcp_jsonrpc.hpp" // mcp::json_exceeds_depth / kMcpMaxJsonDepth: shared #2437 depth guard
#include "on_behalf_guard.hpp" // onbehalf::sanitize_for_log
#include "software_inventory_store.hpp"
#include "software_licensing_ingestion.hpp"
#include "software_licensing_store.hpp"
#include "app_usage_ingestion.hpp"
#include "app_usage_store.hpp"
#include "protection_ingestion.hpp"
#include "protection_store.hpp"
#include "os_support_ingestion.hpp"
#include "software_lifecycle_store.hpp"
#include "certificate_inventory_ingestion.hpp"
#include "certificate_inventory_store.hpp"
#include "peer_ip.hpp"

#include <yuzu/log_token.hpp>
#include <yuzu/server/auth.hpp>

namespace yuzu::server::detail {

namespace {

// HA WS-4 slice 4.1: lease TTL for GatewayRouteStore rows. The gateway's own
// heartbeat-forwarding cadence batches on a ~1s flush interval
// (gateway/config/sys.config's heartbeat_batch_interval_ms), but the
// underlying signal this lease must survive is the AGENT's own heartbeat
// interval — default 30s (agents/core/include/yuzu/agent/agent.hpp,
// Config::heartbeat_interval) — since BatchHeartbeat's renew_leases call
// below only fires once per agent heartbeat. 3x that (90s) tolerates a
// couple of missed heartbeats without the route reading stale; INERT this
// slice (nothing reads is_stale yet) but the margin is chosen now so a
// future reader doesn't inherit an accidentally-tight TTL.
constexpr int kGatewayRouteLeaseTtlSecs = 90;

// PR #4299 review (MINOR): pin this against GatewayRouteStore's own
// duplicate of the same value (gateway_route_store.hpp::kKnownLeaseTtlSecs;
// see that header's doc comment and gateway_route_store.cpp's
// reap_stale_routes() constants comment for why the value is duplicated
// rather than shared via a cross-store include). The reap grace window
// (kStaleLeaseGraceSecs = 2x kKnownLeaseTtlSecs) is only a safe margin over
// THIS constant if the two never drift — following the kNetTag*
// static_assert precedent (test_network_perf_model.cpp) of pinning two
// deliberately-duplicated constants at the one point they are BOTH visible,
// so a future bump to one alone is a build failure, not a silent margin
// erosion.
static_assert(kGatewayRouteLeaseTtlSecs == yuzu::server::kKnownLeaseTtlSecs,
             "gateway_service_impl.cpp's kGatewayRouteLeaseTtlSecs and "
             "gateway_route_store.hpp's kKnownLeaseTtlSecs are a deliberately "
             "duplicated pair (see both files' comments) — they must be bumped "
             "together or the reap grace window (>= 1x this TTL) silently erodes");

// HA WS-4 #4324: `StreamStatusNotification.stream_home_id` is gateway-
// asserted, untrusted input like every other field on this message. The
// gateway mints it as `string:lowercase(binary:encode_hex(crypto:
// strong_rand_bytes(16)))` — 32 hex chars (yuzu_gw_agent.erl) — so 64 bytes
// gives headroom for a future longer id without leaving the value unbounded.
// An oversized incoming value is treated as MALFORMED and clamped to empty
// (legacy/no-fence for that call) rather than rejecting the whole RPC or
// comparing/storing the oversized value — see the CONNECTED/DISCONNECTED
// branches below.
constexpr std::size_t kMaxStreamHomeIdLen = 64;

// The exact shape ProxyRegister mints below; the gateway only stores and replays it.
bool is_server_minted_session_id(std::string_view id) {
    constexpr std::string_view kPrefix = "gw-session-";
    if (id.size() != kPrefix.size() + 32 || !id.starts_with(kPrefix))
        return false;
    return std::ranges::all_of(id.substr(kPrefix.size()), [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}

// HA WS-4 4.3: kMaxClusterIdLen is declared in gateway_service_impl.hpp, not
// here — see that declaration's comment for why (main.cpp's CLI parser needs
// it too).

// HA WS-4 slice 4.1 / 4.2b Task B: shared log+metric helper for a degraded
// GatewayRouteStore write (gateway_route_store.hpp). This function ONLY logs
// and counts — it never decides proceed-vs-refuse. What each CALLER does next
// is PER-SITE, not uniform (Task B's per-site fail-closed contract): as of
// 4.2b Task C the directory IS read for dispatch (fallback-only, on a local
// registry miss), so the reader's trust predicate — not the write posture —
// is the integrity backstop for most sites. Only a write whose LOSS is
// otherwise unrecoverable, OR a READ whose wrong answer is more dangerous
// than a refusal, is worth refusing the RPC over:
//   - register_fresh (the ProxyRegister fresh-registration branch) — it
//     CREATES the row, and a missed create persists until reconnect with no
//     other write on the path able to fill in a first row, so its caller
//     returns UNAVAILABLE right after this call (mirrors the existing #3401
//     register_agent-failure precedent).
//   - HA WS-4 4.4 round-2 review fix (UP-4/COMP-6): the replay-ADOPT
//     decision's OWN renew_leases and reclaim_tombstoned_session calls (in
//     ProxyRegister's presented-session branch, BEFORE register_agent runs)
//     are ALSO fail-CLOSED — a degraded read here can't tell "still valid,
//     adopt" from "superseded, refuse" any better than we can, and a wrong
//     ADOPT installs a placement that may belong to a genuine zombie
//     session, unconditionally overwriting a healthy replica's correct one.
//     This is a stronger failure mode than register_fresh's own (a missed
//     CREATE is merely absent; a wrong ADOPT actively clobbers), so it gets
//     the same fail-closed treatment.
//   - Every OTHER site stays fail-OPEN on a DEGRADED READ (store_unavailable/
//     db_error — this function's two `reason`s) and proceeds — see each call
//     site's own comment for why that site specifically tolerates it:
//     announce_connected (the CONNECTED notify is a droppable gen_server:cast
//     on the gateway side; a Postgres blip must not refuse every gateway
//     CONNECTED fleet-wide), BatchHeartbeat's OWN renew_leases call (a renew
//     failure only yields premature lease-staleness, which the reader's
//     `routable` predicate already treats as not-routable — a fundamentally
//     different risk than the decision-phase renew above, which decides
//     ADOPT vs REFUSE rather than merely extending an already-adopted
//     lease), and deregister (bounded by the 90s lease TTL regardless).
//   - #4669 CARVE-OUT (narrower than the above, NOT a degraded-read case): a
//     NEW, SEPARATE READ-ONLY pre-check (`has_cluster_affinity_conflict`)
//     runs BEFORE registry_.set_gateway_route in NotifyStreamStatus's
//     CONNECTED handling — see that call site's own comment for why it is a
//     distinct call rather than a reorder of announce_connected's own write.
//     When that pre-check SUCCEEDS with a definitive conflict, that IS
//     fail-closed — the whole CONNECTED is refused, nothing is published to
//     the in-memory registry either. This is not a "can't tell" degraded
//     answer (a DEGRADED pre-check read stays fail-OPEN, still routed
//     through THIS function with op="announce_connected" — see that call
//     site); it is an affirmative "no" from the durable store, and an
//     affirmative "no" is always honored, never downgraded to fail-open.
//     announce_connected's OWN later write (unchanged position/posture) also
//     independently re-checks the same affinity atomically — see
//     `AnnounceResult::cluster_affinity_violation` and its call site's
//     comment for the narrow race the pre-check alone cannot close.
// One WARN per 5s per key: a counter carries the magnitude, so a store outage must
// not turn into one log line per heartbeat batch. Per-key slots so a heartbeat-path
// degrade cannot mask a fail-closed register/adopt one; unlisted keys share the last.
constexpr std::array<std::string_view, 10> kWarnSlotKeys{
    "register_fresh",         "announce_connected",
    "deregister",             "renew_leases",
    "reclaim_tombstoned_session", "cluster_affinity_check",
    "session_lookup",         "ambiguous_session",
    "connected_unverified",   "presence_upsert_skipped"};

bool warn_slot_due(std::string_view key) {
    static std::array<std::atomic<std::int64_t>, kWarnSlotKeys.size() + 1> last_warn_ms{};
    auto& slot = last_warn_ms[static_cast<std::size_t>(std::ranges::find(kWarnSlotKeys, key) -
                                                       kWarnSlotKeys.begin())];
    const auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now().time_since_epoch())
                            .count();
    auto prev = slot.load(std::memory_order_relaxed);
    return now_ms - prev >= 5000 &&
           slot.compare_exchange_strong(prev, now_ms, std::memory_order_relaxed);
}

void record_route_store_failure(yuzu::MetricsRegistry* metrics, std::string_view op,
                                GatewayRouteStoreError err) {
    const char* reason =
        err == GatewayRouteStoreError::store_unavailable ? "store_unavailable" : "db_error";
    if (warn_slot_due(op)) {
        spdlog::warn("[gateway] GatewayRouteStore {} degraded ({}) — see call site for fail-open "
                     "vs fail-closed handling (logged at most once per 5s; see "
                     "yuzu_server_gateway_route_write_failed_total)",
                     op, reason);
    }
    if (metrics) {
        metrics
            ->counter("yuzu_server_gateway_route_write_failed_total",
                      {{"op", std::string(op)}, {"reason", reason}})
            .increment();
    }
}

// WS-4 4.2a #8 — guard-no-op / directory-desync visibility. A guard (the
// session-scoped WHERE clauses in announce_connected/deregister/renew_leases,
// and NotifyStreamStatus's own gateway_sessions_ lookup) rejecting a write is
// NOT a store failure — the call succeeded, the store correctly refused to
// touch a row it doesn't own. That refusal is exactly the "systemic desync"
// signal an operator needs visibility into (in-memory gateway_sessions_ vs.
// the durable directory row disagreeing about which session currently owns
// an agent's route), separate from record_route_store_failure's degraded-I/O
// signal above. `count` lets a batched caller (renew_leases' shortfall)
// report magnitude in one increment instead of one call per missing row.
//
// Deliberately EXCLUDED from this counter: a `register_fresh` epoch-race
// loss (RegisterFreshResult::won == false). That is an expected, benign
// outcome of concurrent connects for the SAME agent — see the ProxyRegister
// `lost_race_sessions_` bookkeeping below, which skips the FOLLOW-UP
// announce_connected call entirely for a losing session so it never reaches
// this counter as a false "session_mismatch" desync.
void record_directory_desync(yuzu::MetricsRegistry* metrics, std::string_view op,
                             std::string_view outcome, double count = 1.0) {
    if (op == "batch_heartbeat" && outcome == "malformed_session_id") {
        // No store write is attempted for this outcome, so the guard-rejection
        // wording below would mislead. The offending id is deliberately not
        // logged (it is externally supplied and unbounded in content).
        spdlog::warn("[gateway] BatchHeartbeat: {} entries carried an over-length session_id "
                     "this replica does not hold (outcome={}); no write was attempted. Likely a "
                     "buggy gateway or an agent sending a malformed session_id",
                     count, outcome);
    } else if (op == "batch_heartbeat" && outcome == "replay_no_delivery_path") {
        // #5649: an expected, self-healing event, not a guard rejection; counter only, so a
        // fleet re-announce does not become one warning per session.
    } else if (op == "proxy_register" || op == "session_lookup" ||
               (op == "notify_stream_status" && outcome == "connected_unverified") ||
               (op == "announce_connected" && outcome == "session_held_by_other_agent")) {
        // The call site logs these itself, naming the sanitized id.
    } else if (op == "proxy_inventory" && outcome == "unknown_session") {
        spdlog::warn("[gateway] ProxyInventory: presented session matched no directory row and no "
                     "local hint (outcome={}); report refused, the agent will retry", outcome);
    } else {
        spdlog::warn("[gateway] GatewayRouteStore {} guard rejected the write (outcome={}, "
                     "count={}) — directory may be out of sync with the in-memory session map",
                     op, outcome, count);
    }
    if (metrics) {
        metrics
            ->counter("yuzu_server_gateway_route_desync_total",
                      {{"op", std::string(op)}, {"outcome", std::string(outcome)}})
            .increment(count);
    }
}

} // namespace

// -- Constructor --------------------------------------------------------------

GatewayUpstreamServiceImpl::GatewayUpstreamServiceImpl(AgentRegistry& registry, EventBus& bus,
                                                       auth::AuthManager& auth_mgr,
                                                       auth::AutoApproveEngine& auto_approve,
                                                       yuzu::MetricsRegistry* metrics,
                                                       AgentHealthStore* health_store)
    : registry_(registry), bus_(bus), auth_mgr_(auth_mgr), auto_approve_(auto_approve),
      metrics_(metrics), health_store_(health_store) {
    if (metrics_) {
        metrics_->describe(
            "yuzu_server_gateway_route_write_failed_total",
            "HA WS-4: GatewayRouteStore directory writes/reads (register_fresh/"
            "announce_connected/deregister/renew_leases/reclaim_tombstoned_session) "
            "that degraded instead of succeeding, by op and reason. PER-SITE posture "
            "(4.2b, extended 4.4 round-2 review UP-4/COMP-6): register_fresh, and the "
            "replay-ADOPT decision's own renew_leases/reclaim_tombstoned_session calls, "
            "are fail-CLOSED (the ProxyRegister RPC returns UNAVAILABLE); every other "
            "writer (announce_connected, BatchHeartbeat's own renew_leases, deregister) "
            "stays fail-OPEN (the RPC proceeds, integrity living at the fallback-only "
            "dispatch reader's trust predicate) - so for the fail-open writers this "
            "counter is the only signal a systemic write failure would otherwise leave "
            "invisible. #4669: op=\"cluster_affinity_check\" is a SEPARATE READ (the "
            "pre-check ahead of set_gateway_route) - also fail-OPEN on a degraded read, "
            "deliberately counted under its OWN op label rather than folded into "
            "\"announce_connected\", which stays the write's own count. HA WS-5: "
            "op=\"session_lookup\" is the batched session_id -> agent_id directory READ behind "
            "BatchHeartbeat/ProxyInventory/NotifyStreamStatus; a degrade there is handled "
            "per-site without ever listing a session as unknown (BatchHeartbeat ingests and "
            "still renews only what the local hint map knows and answers OK; ProxyInventory "
            "answers received=false for a session with no local hint, so the agent retries; "
            "NotifyStreamStatus acknowledges a CONNECTED only when this replica holds the "
            "matching local session).",
            "counter");
        // Post-merge review #4344 follow-up (MEDIUM finding 2, docs/observability-conventions.md):
        // pre-seed every (op,reason) combo this counter can ACTUALLY emit (record_route_store_failure
        // is called for all four ops above with only these two GatewayRouteStoreError reasons —
        // gateway_route_store.hpp). Lazy-created-on-first-increment means a single isolated
        // incident never crosses `rate()>0`/`increase()>0` — the first sample IS the incident, and
        // there is no second sample within the window to diff against — so the very alert meant to
        // catch a lone failure stays silent on it. Mirrors the desync counter's own pre-seed block
        // immediately below.
        for (const char* op :
            {"register_fresh", "announce_connected", "deregister", "renew_leases",
             "reclaim_tombstoned_session",
             // #4669: the read-only pre-check ahead of set_gateway_route —
             // see that call site's comment for why it is a distinct op from
             // "announce_connected".
             "cluster_affinity_check",
             // HA WS-5: the batched session_id -> agent_id directory read
             // behind BatchHeartbeat / ProxyInventory (a READ, like
             // cluster_affinity_check).
             "session_lookup"}) {
            for (const char* reason : {"store_unavailable", "db_error"}) {
                metrics_->counter("yuzu_server_gateway_route_write_failed_total",
                                  {{"op", op}, {"reason", reason}});
            }
        }
        metrics_->describe(
            "yuzu_server_gateway_route_degraded_renewal_total",
            "HA WS-5: BatchHeartbeat batches whose batched session_id directory READ was "
            "degraded and whose lease renewal of locally-hinted (agent,session) pairs then "
            "succeeded and renewed at least one row; counted once per batch, after the write. "
            "The write is correlated on agent_id AND session_id so it cannot renew a foreign "
            "row; a rise alongside "
            "yuzu_server_gateway_route_write_failed_total{op=\"session_lookup\"} means the read "
            "path is failing while hinted renewals still land.",
            "counter");
        metrics_->counter("yuzu_server_gateway_route_degraded_renewal_total",
                          {{"op", "batch_heartbeat"}});
        metrics_->describe(
            "yuzu_server_gateway_batch_heartbeat_duration_seconds",
            "#5686: BatchHeartbeat handler duration in seconds, from after the on-behalf "
            "check to the response, by outcome. outcome=\"degraded\" means at least one "
            "Postgres-backed step of the batch degraded: the session_id directory read, the "
            "lease renewal, or a presence upsert; outcome=\"ok\" otherwise. The directory read "
            "and the renewal each bound their pool acquire at 500 ms and a failing presence "
            "upsert at 250 ms. After a failed presence upsert later upserts in that batch are "
            "skipped EXCEPT probes: the entry right after the first failure is attempted and "
            "the spacing doubles on each further consecutive failure, so under total "
            "saturation (every attempt fails) a batch makes at most floor(log2 N)+1 attempts "
            "(N = batch size), each waiting at most its 250 ms pool acquire (an attempt "
            "stalled on a row lock is bounded by the pool lock_timeout instead); a "
            "success resets the spacing. A batch "
            "that waited out one or both 500 ms acquires lands just above 0.5 s or 1 s.",
            "histogram");
        for (const char* outcome : {"ok", "degraded"})
            metrics_->histogram("yuzu_server_gateway_batch_heartbeat_duration_seconds",
                                {{"outcome", outcome}});
        metrics_->describe(
            "yuzu_server_agent_presence_upsert_skipped_total",
            "#5686: BatchHeartbeat entries whose presence upsert was skipped because an earlier "
            "presence upsert in the same batch had failed (skipped except for probes: the entry "
            "right after the first failure is attempted and the spacing doubles on each "
            "further consecutive failure; attempts that fail are counted in "
            "yuzu_server_agent_presence_store_failed_total{op=\"upsert\"}). The heartbeat is "
            "still acknowledged and its lease renewed; once the presence store recovers (a "
            "later probe in the same batch or the next batch then refreshes the row) the row "
            "is current again. Under total saturation (every attempt fails) a batch makes at "
            "most floor(log2 N)+1 attempts, each waiting at most its 250 ms pool acquire (an "
            "attempt stalled on a row lock is bounded by the pool lock_timeout instead); a "
            "success resets the spacing.",
            "counter");
        metrics_->counter("yuzu_server_agent_presence_upsert_skipped_total");
        metrics_->describe(
            "yuzu_server_gateway_route_desync_total",
            "HA WS-4 4.2a: GatewayRouteStore session-guard writes (announce_connected/"
            "deregister/renew_leases) that succeeded but matched/renewed zero rows for the "
            "presented session, plus NotifyStreamStatus's own unknown-session reject, by op "
            "and outcome. A guard rejection is EXPECTED at a low background rate (stale/"
            "superseded-session notifications the guards exist to no-op on) - a sustained rise "
            "is the signal that the in-memory session map and the durable directory have gone "
            "out of sync. A register_fresh epoch-race LOSS is deliberately excluded (see the "
            "lost_race_sessions_ bookkeeping) so a benign concurrent-connect race never inflates "
            "this counter. Two benign contributors not to page on: a post-restart/failover "
            "baseline rise (a replica that lost its in-memory session map until agents "
            "re-announce), and a redelivered/duplicate DISCONNECTED notification. #4669: "
            "outcome=\"cluster_affinity_violation\" (op=\"announce_connected\") is the ONE "
            "exception to \"benign, don't page\" above - a session-matched CONNECTED claiming a "
            "DIFFERENT cluster_id than the agent's durably-bound home affinity, refused "
            "fail-closed. ANY non-zero rate is worth investigating (a misconfigured/renamed "
            "gateway cluster_id, or a genuine rogue-gateway claim attempt), not a background rate "
            "to tolerate like the others. HA WS-5: op=\"proxy_register\" outcome "
            "\"session_superseded\" is a stale/zombie replay whose agent's own row now holds a "
            "different live session (a low rate after a reconnect storm is expected); "
            "\"malformed_session_id\" is a replayed id that is not the gw-session- plus 32 "
            "lowercase hex shape this server mints, and \"session_held_by_other_agent\" is a "
            "replayed id another agent's row already holds (a forged or colliding id); both are "
            "refused and both expect zero, so any increase is actionable. #5683: "
            "op=\"announce_connected\" outcome \"session_held_by_other_agent\" is the same "
            "condition caught on the CONNECTED path when the presenting agent has no directory "
            "row (the unique session index refused the fallback insert); the placement is "
            "unpublished and the same alert covers it. "
            "op=\"notify_stream_status\" outcome \"connected_unverified\" is a CONNECTED refused "
            "because the directory read degraded, regardless of any session this replica holds "
            "locally (a gateway that includes #5695 resends it and it is accepted once the "
            "directory reads; an older gateway leaves the agent undispatchable until it "
            "reconnects). HA WS-5 lookups: "
            "op=\"session_lookup\" outcome=\"ambiguous_session\" means one presented "
            "session_id matched more than one directory row (never trusted; expected zero), "
            "and outcome=\"unknown_session\" under op=\"renew_leases\" or "
            "\"proxy_inventory\" is a presented id the directory does not know (a "
            "rise after a restart is the replay working). #1197: op=\"batch_heartbeat\", "
            "outcome=\"malformed_session_id\" counts BatchHeartbeat entries whose session_id "
            "is over-length and not held by this replica, counted per entry and not deduped "
            "(no write is attempted and the id is never echoed in unknown_session_ids); the "
            "expected rate is zero, so a sustained rate means a buggy gateway, or an agent "
            "sending a malformed session_id (the gateway forwards agent heartbeats "
            "verbatim). #5649: op=\"proxy_register\" outcome \"replay_noop\" counts a replay of a "
            "session this replica already held, answered without touching its placement, and "
            "op=\"batch_heartbeat\" outcome \"replay_no_delivery_path\" counts a session a "
            "BatchHeartbeat listed for replay because this replica holds it with no delivery "
            "path; neither is a rejection, both are expected while a second server replica "
            "converges, and a rise in the second with no rise in outcome \"unknown_session\" "
            "is the case the renew_leases/unknown_session gate metric cannot see.",
            "counter");
        // PR #4299 review (SHOULD 1, observability-conventions.md:12): seed
        // only the (op,outcome) pairs this file ACTUALLY emits (see the
        // record_directory_desync call sites below) — never the full
        // op x outcome cross-product, most of which no code path can
        // produce. Without this, a healthy server that never once hits a
        // guard rejection reads identically to one where the desync signal
        // itself is broken.
        metrics_->counter("yuzu_server_gateway_route_desync_total",
                          {{"op", "renew_leases"}, {"outcome", "shortfall"}});
        // Task B (4.2b, #4246 #10): BatchHeartbeat's renew now excludes a
        // session this replica's gateway_sessions_ doesn't recognize (no
        // agent_id to correlate against) rather than silently dropping it —
        // see that call site's comment.
        metrics_->counter("yuzu_server_gateway_route_desync_total",
                          {{"op", "renew_leases"}, {"outcome", "unknown_session"}});
        metrics_->counter("yuzu_server_gateway_route_desync_total",
                          {{"op", "announce_connected"}, {"outcome", "session_mismatch"}});
        metrics_->counter("yuzu_server_gateway_route_desync_total",
                          {{"op", "deregister"}, {"outcome", "session_mismatch"}});
        // HA WS-4 #4324: the per-home stream-generation fence's two new
        // outcomes — a genuine stale-home mismatch (the case this fence
        // exists to catch) and a malformed (oversized) incoming
        // stream_home_id on either notification kind.
        metrics_->counter("yuzu_server_gateway_route_desync_total",
                          {{"op", "deregister"}, {"outcome", "stale_home"}});
        metrics_->counter("yuzu_server_gateway_route_desync_total",
                          {{"op", "announce_connected"}, {"outcome", "malformed_home_id"}});
        metrics_->counter("yuzu_server_gateway_route_desync_total",
                          {{"op", "deregister"}, {"outcome", "malformed_home_id"}});
        // HA WS-4 4.3: cluster_id ingest clamp, same shape as stream_home_id
        // above.
        metrics_->counter("yuzu_server_gateway_route_desync_total",
                          {{"op", "announce_connected"}, {"outcome", "malformed_cluster_id"}});
        // #4669: a session-matched CONNECTED claiming a DIFFERENT cluster_id
        // than the agent's durably-bound home affinity — refused outright
        // (fail-closed), distinct from an ordinary session_mismatch desync.
        // See gateway_route_store.hpp's "AGENT<->CLUSTER AFFINITY" note.
        metrics_->counter("yuzu_server_gateway_route_desync_total",
                          {{"op", "announce_connected"}, {"outcome", "cluster_affinity_violation"}});
        // #5683: a CONNECTED whose session id another agent's row already holds
        // (the unique index refused the fallback INSERT), refused fail-closed.
        metrics_->counter("yuzu_server_gateway_route_desync_total",
                          {{"op", "announce_connected"}, {"outcome", "session_held_by_other_agent"}});
        metrics_->counter("yuzu_server_gateway_route_desync_total",
                          {{"op", "notify_stream_status"}, {"outcome", "unknown_session"}});
        // HA WS-4 4.4 post-build adversarial review (PR #4636 FortitudeEtc,
        // BLOCKER 2): a CONNECTED whose session_id passed the session check
        // above (directory row, lost-race id, or local hint) but is no longer the
        // CURRENTLY-installed session for this agent in the in-memory
        // registry, or whose directory row names a different session — a
        // delayed/superseded reannounce arriving after a genuine newer
        // registration has already installed. Rejected rather than clobbering
        // the newer session's placement.
        metrics_->counter("yuzu_server_gateway_route_desync_total",
                          {{"op", "notify_stream_status"}, {"outcome", "stale_connected_session"}});
        // HA WS-4 4.4 (`#4246` #6): a replay's presented session belonged to
        // a DIFFERENT, LIVE session by the time reclaim_tombstoned_session
        // ran — a genuine stale/zombie replay, refused outright (see
        // ProxyRegister's adopt/refuse decision above).
        metrics_->counter("yuzu_server_gateway_route_desync_total",
                          {{"op", "proxy_register"}, {"outcome", "session_superseded"}});
        // HA WS-5 adopt hardening: ProxyRegister's replay-adopt refusals.
        metrics_->counter("yuzu_server_gateway_route_desync_total",
                          {{"op", "proxy_register"}, {"outcome", "malformed_session_id"}});
        metrics_->counter("yuzu_server_gateway_route_desync_total",
                          {{"op", "proxy_register"}, {"outcome", "session_held_by_other_agent"}});
        // HA WS-5: CONNECTED refused on every degraded directory read (a locally held session does not change this).
        metrics_->counter("yuzu_server_gateway_route_desync_total",
                          {{"op", "notify_stream_status"}, {"outcome", "connected_unverified"}});
        // #1197: BatchHeartbeat's over-length unknown session_id, same shape
        // as malformed_home_id / malformed_cluster_id above.
        metrics_->counter("yuzu_server_gateway_route_desync_total",
                          {{"op", "batch_heartbeat"}, {"outcome", "malformed_session_id"}});
        // #5649: not a rejection. replay_noop counts a ProxyRegister replay of a session this
        // replica already held (answered without touching placement); replay_no_delivery_path
        // counts a session a BatchHeartbeat listed for replay because this replica holds it with
        // no delivery path. A rise in the second with no rise in unknown_session is exactly the
        // case the unknown_session gate metric cannot see.
        metrics_->counter("yuzu_server_gateway_route_desync_total",
                          {{"op", "proxy_register"}, {"outcome", "replay_noop"}});
        metrics_->counter("yuzu_server_gateway_route_desync_total",
                          {{"op", "batch_heartbeat"}, {"outcome", "replay_no_delivery_path"}});
        // HA WS-5: session-keyed RPCs now resolve against the DIRECTORY.
        // `unknown_session` under op=session_lookup/proxy_inventory means
        // unknown to the directory; `ambiguous_session` is a session_id that
        // more than one directory row carries (unique since v5, #5683, so this
        // fires only after a hand-dropped index; every match is still returned).
        metrics_->counter("yuzu_server_gateway_route_desync_total",
                          {{"op", "session_lookup"}, {"outcome", "ambiguous_session"}});
        // #6339: the local session map and the directory row name different agents.
        metrics_->counter("yuzu_server_gateway_route_desync_total",
                          {{"op", "session_lookup"}, {"outcome", "agent_mismatch"}});
        metrics_->counter("yuzu_server_gateway_route_desync_total",
                          {{"op", "proxy_inventory"}, {"outcome", "unknown_session"}});
    }
}

std::shared_ptr<std::mutex>
GatewayUpstreamServiceImpl::registration_lock_for(const std::string& agent_id) {
    std::lock_guard lock(registration_locks_mu_);
    auto& slot = registration_locks_[agent_id];
    if (!slot) slot = std::make_shared<std::mutex>();
    return slot;
}

// -- Session resolution (HA WS-5) ----------------------------------------------

GatewayUpstreamServiceImpl::SessionResolution
GatewayUpstreamServiceImpl::resolve_sessions(const std::vector<std::string>& session_ids) {
    SessionResolution out;
    std::vector<std::string> ids;
    ids.reserve(session_ids.size());
    for (const auto& id : session_ids)
        if (!id.empty())
            ids.push_back(id);
    if (ids.empty())
        return out;

    const auto resolve_from_local_map = [&](const std::string& id) -> bool {
        std::lock_guard lock(sessions_mu_);
        auto it = gateway_sessions_.find(id);
        if (it == gateway_sessions_.end())
            return false;
        out.resolved.emplace(id, it->second);
        return true;
    };

    if (!gateway_route_store_) {
        for (const auto& id : ids)
            resolve_from_local_map(id);
        return out;
    }

    // One lease, chunked statements (see lookup_by_sessions), no lock held
    // (lock order: PG calls stay outside sessions_mu_).
    auto rows = gateway_route_store_->lookup_by_sessions(ids);
    if (!rows) {
        record_route_store_failure(metrics_, "session_lookup", rows.error());
        out.degraded = true;
        for (const auto& id : ids)
            if (!resolve_from_local_map(id))
                out.unresolved_degraded.insert(id);
        return out;
    }

    std::unordered_map<std::string, std::vector<const RoutableRoute*>> by_session;
    for (const auto& rr : *rows)
        if (rr.route.session_id)
            by_session[*rr.route.session_id].push_back(&rr);

    std::size_t ambiguous = 0;
    std::size_t agent_mismatch = 0;
    std::unordered_set<std::string> lost_race_ids;
    // session_id -> the agent THIS replica's hint map names for it.
    std::unordered_map<std::string, std::string> local_agent;
    {
        std::lock_guard lock(sessions_mu_);
        for (const auto& id : ids) {
            if (lost_race_sessions_.contains(id))
                lost_race_ids.insert(id);
            if (auto lit = gateway_sessions_.find(id); lit != gateway_sessions_.end())
                local_agent.emplace(id, lit->second);
        }
    }
    for (const auto& id : ids) {
        auto it = by_session.find(id);
        if (it == by_session.end()) {
            // No directory row. A session that lost its register_fresh epoch
            // race never has one under its own id and keeps the pre-WS-5
            // local-map behaviour; anything else is unknown to the directory.
            if (lost_race_ids.contains(id))
                resolve_from_local_map(id);
            continue;
        }
        if (it->second.size() != 1) {
            if (out.ambiguous.insert(id).second)
                ++ambiguous;
            continue;
        }
        const auto& row_agent = it->second.front()->route.agent_id;
        const auto lit = local_agent.find(id);
        // #6339 (ADR-2002 7f): the local hint map must not name a DIFFERENT agent than the
        // directory row for the same session id. Believing the row alone would attribute a
        // heartbeat or inventory report to the row's agent while this replica holds the id for
        // another, which is how an agent that presents a victim's session id gets the victim's
        // heartbeat. Refuse it (not resolved, not acted on) and let it fall through to the
        // callers' unknown handling, which lists it so the gateway replays ProxyRegister and the
        // register path decides who holds the id.
        if (lit != local_agent.end() && lit->second != row_agent) {
            if (out.agent_mismatch.insert(id).second)
                ++agent_mismatch;
            continue;
        }
        out.resolved.emplace(id, row_agent);
        out.from_store.insert(id);
        if (lit == local_agent.end())
            out.store_only.insert(id);
    }
    if (agent_mismatch > 0) {
        if (warn_slot_due("session_agent_mismatch"))
            spdlog::warn("[gateway] GatewayRouteStore session lookup: {} session id(s) name a "
                         "different agent in this replica's session map than in the directory; "
                         "refused and listed for replay (logged at most once per 5s)",
                         agent_mismatch);
        record_directory_desync(metrics_, "session_lookup", "agent_mismatch",
                                static_cast<double>(agent_mismatch));
    }
    if (ambiguous > 0) {
        if (warn_slot_due("ambiguous_session")) {
            std::string sample;
            std::size_t named = 0;
            for (auto it = out.ambiguous.begin(); it != out.ambiguous.end() && named < 4;
                 ++it, ++named)
                sample.append(named ? ", " : "").append(onbehalf::sanitize_for_log(*it, 64));
            spdlog::warn("[gateway] GatewayRouteStore session lookup: {} session id(s) matched "
                         "more than one directory row; refused, nothing acted on (logged at most "
                         "once per 5s). First {}: {}",
                         ambiguous, named, sample);
        }
        record_directory_desync(metrics_, "session_lookup", "ambiguous_session",
                                static_cast<double>(ambiguous));
    }
    return out;
}

// -- ProxyRegister ------------------------------------------------------------

grpc::Status GatewayUpstreamServiceImpl::ProxyRegister(grpc::ServerContext* context,
                                                       const pb::RegisterRequest* request,
                                                       pb::RegisterResponse* response) {
    // ADR-1005 enforceable seam — see grpc_on_behalf_enforce.hpp. Must run
    // before any side effect below (audit, auth-mgr lookup, registry write).
    if (auto s = onbehalf::enforce(context); !s.ok()) return s;

    const auto& info = request->info();

    // #1064: on this path the transport peer is the GATEWAY's IP, not the
    // agent's — so an audit row keyed on `context->peer()` mis-attributes the
    // source (SOC 2 IR-2; SIEM "race-loss IP must equal winner IP" false
    // negatives). Prefer the gateway-observed agent origin IP carried in the
    // RegisterRequest (a bare IP the gateway fills; empty under transports that
    // can't observe the agent peer — see the proto field comment), validated
    // through the same strict parser as direct peers. Fall back to the gateway
    // IP when absent, recording origin_observed=false so an auditor knows the
    // source_ip is the relay, not the agent. Both IPs go in `detail`.
    const std::string gateway_ip = context ? extract_peer_ip(context->peer()) : std::string{};
    const std::string observed_origin =
        ::yuzu::server::detail::normalize_bare_ip(request->gateway_observed_peer());
    const std::string agent_source_ip = observed_origin.empty() ? gateway_ip : observed_origin;
    // Capture by value (gov Hermes SEC-07): defensive against a future refactor
    // that stores/returns the lambda — the captured strings then can't dangle.
    const auto append_origin_detail = [gateway_ip, observed_origin](std::string& detail) {
        detail.append(" gateway_ip=").append(gateway_ip);
        if (observed_origin.empty())
            detail.append(" origin_observed=false");
    };

    // -- W1.4 R2 / UP-H1 agent_id length bound (mirror of direct Register) ----
    // Same rationale as the direct-connect path in AgentServiceImpl::Register
    // — cap before any audit emission, auth-mgr lookup, or SHA-256. Source
    // label on the metric is `gateway_proxy` so SRE can see attacks coming
    // through the gateway vs direct-connect agents.
    if (info.agent_id().empty() || info.agent_id().size() > auth::kMaxAgentIdLength) {
        // The id is neutralised and capped at 256 bytes by log_id_token, so an over-length id
        // cannot inflate the line; `size` carries the real length.
        spdlog::warn("[gateway] ProxyRegister rejected: agent_id length {} (max {}, empty "
                     "disallowed) for agent {}",
                     info.agent_id().size(), auth::kMaxAgentIdLength,
                     ::yuzu::log_id_token(info.agent_id()));
        if (metrics_) {
            metrics_
                ->counter("yuzu_register_invalid_agent_id_total",
                          {{"reason", "length"}, {"source", "gateway_proxy"}})
                .increment();
        }
        return grpc::Status(grpc::StatusCode::INVALID_ARGUMENT,
                            "agent_id length exceeds 256 chars or empty");
    }
    // Embedded NUL: same rejection as the direct Register (see AgentServiceImpl::Register).
    if (info.agent_id().find('\0') != std::string::npos) {
        spdlog::warn("[gateway] ProxyRegister rejected: agent_id contains an embedded NUL for "
                     "agent {}",
                     ::yuzu::log_id_token(info.agent_id()));
        if (metrics_) {
            metrics_
                ->counter("yuzu_register_invalid_agent_id_total",
                          {{"reason", "nul"}, {"source", "gateway_proxy"}})
                .increment();
        }
        return grpc::Status(grpc::StatusCode::INVALID_ARGUMENT,
                            "agent_id contains an embedded NUL");
    }
    // As in AgentServiceImpl::Register: log the id neutralised, never raw.
    const std::string safe_agent_id = ::yuzu::log_id_token(info.agent_id());

    // The refusal of a NEW agent_id outside the charset, shared by the early gate below and
    // by the row-creating writes (which re-check at creation, see the notes there).
    const auto reject_new_agent_id_charset = [&]() {
        spdlog::warn("[gateway] ProxyRegister rejected: agent_id has characters outside "
                     "[A-Za-z0-9._:-] (or is only dots) for agent {}",
                     safe_agent_id);
        if (metrics_) {
            metrics_
                ->counter("yuzu_register_invalid_agent_id_total",
                          {{"reason", "charset"}, {"source", "gateway_proxy"}})
                .increment();
        }
        return grpc::Status(grpc::StatusCode::INVALID_ARGUMENT,
                            "agent_id may only contain letters, digits, '.', '_', ':' and '-'");
    };

    // -- Tiered enrollment (same logic as AgentServiceImpl::Register) ----------
    //
    // W1.3 R2 / UP-7 / sec-G MEDIUM-1: trusted-peer noting moved to the
    // success path below (after `gw_enrolled:`). The prior implementation
    // recorded the peer BEFORE the enrollment branches with the rationale
    // that denied enrollments still contribute to gateway-trust discovery.
    // That inverts the trust model: any peer that can reach :50055 with
    // ANY ProxyRegister payload (forged enrollment token, garbage agent_id,
    // anything that fails token validation or admin denial) would become
    // trusted for the rest of the process lifetime.
    //
    // The trusted-set is now populated ONLY when the proxy enrollment
    // succeeds. The set still assumes the caller on the gateway-upstream
    // listener (:50055) is an authorized gateway. With TLS on, that listener
    // requires a client certificate and GatewayPeerGuardedService enforces an
    // SPKI-pinned gateway peer (boot refuses an unpinned config). Only the
    // acknowledged --insecure-gateway-peer dev mode disables pinning:
    // plaintext under --no-tls; with TLS, any CA-signed peer is admitted
    // (any peer at all if --insecure-skip-client-verify). In those modes an
    // attacker who reaches the port AND knows a valid enrollment token could
    // still add themselves. Per-gateway agent_id
    // scoping/attestation is #1292 (design: #5578, ADR-0066).

    // WP01: an already-enrolled id whose live leaf is not proven re-enrols through the token block
    // below, as a re-enrolment (single-use token required, older leaf superseded). See
    // agent_reregistration_gate.hpp; this is the mirror of the direct Register path.
    bool reenrol_via_token = false;
    bool reenrolled_with_token = false;
    // A gRPC status, NEVER accepted=false (a permanent rejection to the agent): the agent keeps
    // retrying until it holds a good token.
    const auto reenrol_token_refusal = [&](std::string_view reason) {
        if (metrics_) {
            metrics_
                ->counter("yuzu_register_reenrol_token_refused_total",
                          {{"reason", std::string(reason)}})
                .increment();
        }
        spdlog::warn("[gateway] Register: re-enrolment token refused for agent {} ({})",
                     safe_agent_id, reason);
        return grpc::Status(grpc::StatusCode::UNAUTHENTICATED,
                            std::string(yuzu::server::kReregistrationRefusalPublicMessage));
    };

    // Both fields are gateway-authoritative (overwritten unconditionally by the gateway),
    // so they are read ONLY here; the direct Register ignores them. `attests` is true only when
    // the gateway's listener can witness a client certificate; a plaintext
    // listener and TLS without witness_client_cert all report false (no proof can exist).
    const auto run_reregistration_gate = [&]() {
        const bool attests = request->gateway_attests_peer_cert();
        bool cert_proves = false;
        if (attests && agent_identity_hooks_ && agent_identity_hooks_->attested_leaf_proves &&
            reregistration_mode_ != yuzu::server::ReregistrationProofMode::Off) {
            try {
                cert_proves = agent_identity_hooks_->attested_leaf_proves(
                    request->gateway_attested_peer_cert_pem(), info.agent_id());
            } catch (...) {
                cert_proves = false; // a throw is no proof
            }
        }
        return yuzu::server::apply_reregistration_gate(
            reregistration_mode_, agent_identity_hooks_.get(), "gateway_proxy", info.agent_id(),
            safe_agent_id,
            yuzu::server::ReregistrationEvidence{
                .cert_proves_identity = cert_proves,
                .token_presented = !request->enrollment_token().empty(),
                .transport_can_prove = attests},
            request->csr_pem(), metrics_,
            yuzu::server::make_reregistration_audit_sink(
                audit_store_, "gateway_proxy", info.agent_id(), agent_source_ip,
                [&](std::string& d) { append_origin_detail(d); /* #1064 */ },
                /*on_write_failure=*/nullptr, metrics_),
            agent_source_ip);
    };

    // Fast path: agent already enrolled from a prior connection
    {
        // WS-6 6.2: five-state read — a store ERROR fails closed with UNAVAILABLE,
        // never falls through as "absent" (mirror of the direct Register path).
        auto prior_result = auth_mgr_.get_pending_status(info.agent_id());
        if (!prior_result) {
            if (prior_result.error() == StoreError::InvalidInput) {
                // The enrollment store refused the id itself (a control byte other than NUL, or
                // ','): caller input, not a store outage. Warn and count it like the door
                // rejections above; the wire status is unchanged (INVALID_ARGUMENT).
                spdlog::warn("[gateway] ProxyRegister rejected: agent_id refused by the "
                             "enrollment store (control byte or ',') for agent {}",
                             safe_agent_id);
                if (metrics_) {
                    metrics_
                        ->counter("yuzu_register_invalid_agent_id_total",
                                  {{"reason", "control"}, {"source", "gateway_proxy"}})
                        .increment();
                }
                return enrollment_store_status(prior_result.error());
            }
            spdlog::error("[gateway] Register: enrollment status read failed for agent {}",
                          safe_agent_id);
            return enrollment_store_status(prior_result.error());
        }
        const auto& prior = *prior_result;
        if (prior && *prior == auth::PendingStatus::approved) {
            spdlog::info("[gateway] Agent {} re-registering (already enrolled)", safe_agent_id);
            // WP01: the approved row is not proof of WHO is calling (the agent listener is
            // verify-none by design, so the gateway relayed an unauthenticated claim). The proof
            // is the leaf the gateway WITNESSED in the agent's TLS handshake; see
            // run_reregistration_gate below.
            const auto verdict = run_reregistration_gate();
            if (verdict.route == yuzu::server::ReregistrationVerdict::Route::Refuse)
                return *verdict.refusal;
            if (verdict.route == yuzu::server::ReregistrationVerdict::Route::Resend) {
                yuzu::server::answer_with_recorded_leaf(*response, verdict);
                return grpc::Status::OK;
            }
            if (verdict.route == yuzu::server::ReregistrationVerdict::Route::TokenReenrol)
                reenrol_via_token = true; // fall through to the token block
            else
                goto gw_enrolled;
        }
        // WP01 / UP-2: the gate keys on the LEAF STATE, not the pending row (see the direct path):
        // an absent OR pending row runs it; a pending row with no leaf proceeds unchanged.
        if (!prior || *prior == auth::PendingStatus::pending) {
            const auto verdict = run_reregistration_gate();
            if (verdict.route == yuzu::server::ReregistrationVerdict::Route::Refuse)
                return *verdict.refusal;
            if (verdict.route == yuzu::server::ReregistrationVerdict::Route::Resend) {
                yuzu::server::answer_with_recorded_leaf(*response, verdict);
                return grpc::Status::OK;
            }
            if (verdict.route == yuzu::server::ReregistrationVerdict::Route::TokenReenrol)
                reenrol_via_token = true;
        }
        // #1067: reject an admin-DENIED agent BEFORE consuming any enrollment
        // token — same token-depletion DoS as the direct-connect path (W1.4
        // UP-M3). The gateway proxies the agent's RegisterRequest unmodified, so
        // this path is equally reachable; mirror the direct fix here.
        if (prior && *prior == auth::PendingStatus::denied) {
            // gov #1134: bounded denied-attempt signal (mirror of the direct
            // Register path). A counter, not an audit row (DoS-safe under a
            // denied flood). event=security routes it to the SIEM. metrics_ is
            // null-guarded (optional on this service).
            if (metrics_) {
                metrics_
                    ->counter("yuzu_register_denied_total",
                              {{"source", "gateway_proxy"}, {"event", "security"}})
                    .increment();
            }
            spdlog::warn(
                "[gateway] Register rejected: agent {} is admin-denied (no token consumed)",
                safe_agent_id);
            response->set_accepted(false);
            response->set_reject_reason("enrollment denied by administrator");
            response->set_enrollment_status("denied");
            return grpc::Status::OK;
        }
        // Mirror of the direct Register gate: a NEW agent_id (no enrollment row)
        // must use the agent's own identifier charset; existing rows are exempt. This is the
        // fast path only: it rests on the single status read above, so each row-creating write
        // below also passes enforce_new_id_charset and refuses to CREATE a row for such an id
        // (a legacy row removed after this read would otherwise be re-created).
        if (!prior && !auth::is_valid_new_agent_id(info.agent_id()))
            return reject_new_agent_id_charset();
    }

    {
        const auto& enrollment_token = request->enrollment_token();

        if (!enrollment_token.empty()) {
            // -- W1.1 UP-H2 length bound (mirrored from the direct path) ------
            if (enrollment_token.size() > auth::kMaxEnrollmentTokenLength) {
                spdlog::warn(
                    "[gateway] Agent {} presented oversize enrollment token ({} chars > {})",
                    safe_agent_id, enrollment_token.size(), auth::kMaxEnrollmentTokenLength);
                if (metrics_) {
                    metrics_
                        ->counter("yuzu_enrollment_token_rejected_total",
                                  {{"variant", "invalid_input_length"}})
                        .increment();
                }
                if (auto analytics_store = analytics_store_.lock()) {
                    AnalyticsEvent ae;
                    ae.event_type = "agent.enrollment_denied";
                    ae.agent_id = info.agent_id();
                    ae.hostname = info.hostname();
                    ae.os = info.platform().os();
                    ae.arch = info.platform().arch();
                    ae.severity = Severity::kWarn;
                    ae.attributes = {{"reason", "invalid_input_length"},
                                     {"token_length", enrollment_token.size()},
                                     {"source", "gateway_proxy"}};
                    analytics_store->emit(std::move(ae));
                }
                if (reenrol_via_token)
                    return reenrol_token_refusal("invalid_input_length");
                response->set_accepted(false);
                response->set_reject_reason(
                    std::string(yuzu::server::kEnrollmentTokenRejectionPublicMessage));
                response->set_enrollment_status("denied");
                return grpc::Status::OK;
            }

            // -- W1.4 / #827 atomic consume (mirror of AgentServiceImpl) ------
            // WS-6 6.2: shape pre-check BEFORE the consume (pre-auth Postgres
            // amplification: a caller-supplied junk token must not cost a write
            // txn). A shape-invalid token cannot exist, so it is answered exactly
            // like a well-formed token that matched nothing: a synthetic
            // `not_found` flows through the SAME rejection block below (same
            // metric, audit row, analytics event and uniform public message), and
            // is therefore not an oracle. Descriptive fields are sanitised, not
            // rejected (see sanitize_enrollment_text).
            std::expected<auth::ConsumeEnrollResult, StoreError> consumed =
                yuzu::server::enrollment_token_shape_valid(enrollment_token)
                    ? auth_mgr_.consume_and_enroll(
                          enrollment_token, info.agent_id(),
                          yuzu::server::sanitize_enrollment_text(info.hostname()),
                          yuzu::server::sanitize_enrollment_text(info.platform().os()),
                          yuzu::server::sanitize_enrollment_text(info.platform().arch()),
                          yuzu::server::sanitize_enrollment_text(info.agent_version()),
                          /*enforce_new_id_charset=*/true,
                          /*require_single_use=*/reenrol_via_token)
                    : std::expected<auth::ConsumeEnrollResult, StoreError>{
                          auth::ConsumeEnrollResult{
                              .kind = auth::ConsumeEnrollResult::Kind::token_rejected,
                              .token_error = auth::EnrollmentTokenError::not_found,
                              .already_consumed_by = {}}};
            if (!consumed) {
                spdlog::error("[gateway] Register: enrollment consume failed for agent {}",
                              safe_agent_id);
                return enrollment_store_status(consumed.error());
            }
            if (consumed->kind == auth::ConsumeEnrollResult::Kind::admin_denied) {
                // Valid token, admin-denied agent: the store rolled the use back.
                if (metrics_) {
                    metrics_
                        ->counter("yuzu_register_denied_total",
                                  {{"source", "gateway_proxy"}, {"event", "security"}})
                        .increment();
                }
                response->set_accepted(false);
                response->set_reject_reason("enrollment denied by administrator");
                response->set_enrollment_status("denied");
                return grpc::Status::OK;
            }
            if (consumed->kind == auth::ConsumeEnrollResult::Kind::charset_refused) {
                // The store rolled the token use back and created no row.
                return reject_new_agent_id_charset();
            }
            if (consumed->kind == auth::ConsumeEnrollResult::Kind::token_rejected) {
                auto err = consumed->token_error;
                auto variant = yuzu::server::enrollment_rejection_variant_name(err);
                auto metric_name = yuzu::server::enrollment_rejection_metric_name(err);
                spdlog::warn("[gateway] Agent {} enrollment-token consume rejected: variant={}",
                             safe_agent_id, variant);
                if (metrics_) {
                    if (err == auth::EnrollmentTokenError::already_consumed) {
                        metrics_->counter(std::string(metric_name), {}).increment();
                    } else {
                        metrics_
                            ->counter(std::string(metric_name), {{"variant", std::string(variant)}})
                            .increment();
                    }
                }

                // WS-6 6.2: classified + last consumer returned by the store txn.
                const std::string already_consumed_by = consumed->already_consumed_by;

                bool audit_ok = true;
                if (audit_store_ && audit_store_->is_open()) {
                    AuditEvent ev;
                    ev.timestamp = std::chrono::duration_cast<std::chrono::seconds>(
                                       std::chrono::system_clock::now().time_since_epoch())
                                       .count();
                    ev.principal = "agent:" + info.agent_id();
                    ev.principal_role = "agent";
                    ev.action = std::string(yuzu::server::enrollment_event_action());
                    ev.target_type = "enrollment_token";
                    auto hash_for_audit = auth::AuthManager::sha256_hex(enrollment_token);
                    ev.target_id = hash_for_audit.substr(0, 8);
                    std::string detail = std::string("variant=")
                                             .append(variant)
                                             .append(" presenter=")
                                             .append(info.agent_id())
                                             .append(" source=gateway_proxy");
                    if (!already_consumed_by.empty()) {
                        detail.append(" already_consumed_by=").append(already_consumed_by);
                    }
                    append_origin_detail(detail); // #1064: gateway_ip + origin_observed
                    ev.detail = std::move(detail);
                    ev.source_ip = agent_source_ip; // #1064: agent origin, not gateway IP
                    ev.result = "failure";
                    audit_ok = audit_store_->log(ev);
                }

                // #1063: surface a dropped audit row on the wire (mirror REST
                // Sec-Audit-Failed) so the operator sees the evidence-chain gap.
                if (!audit_ok)
                    signal_grpc_audit_failed(context);

                if (auto analytics_store = analytics_store_.lock()) {
                    AnalyticsEvent ae;
                    ae.event_type = "agent.enrollment_denied";
                    ae.agent_id = info.agent_id();
                    ae.hostname = info.hostname();
                    ae.os = info.platform().os();
                    ae.arch = info.platform().arch();
                    if (err == auth::EnrollmentTokenError::already_consumed || !audit_ok) {
                        ae.severity = Severity::kError;
                    } else {
                        ae.severity = Severity::kWarn;
                    }
                    nlohmann::json attrs = {{"reason", std::string(variant)},
                                            {"audit_emitted", audit_ok},
                                            {"source", "gateway_proxy"}};
                    if (!already_consumed_by.empty()) {
                        attrs["already_consumed_by"] = already_consumed_by;
                    }
                    ae.attributes = std::move(attrs);
                    analytics_store->emit(std::move(ae));
                }

                if (reenrol_via_token)
                    return reenrol_token_refusal(consumed->not_single_use ? std::string_view{"multi_use_token"}
                                                                      : std::string_view{variant});
                response->set_accepted(false);
                response->set_reject_reason(
                    std::string(yuzu::server::kEnrollmentTokenRejectionPublicMessage));
                response->set_enrollment_status("denied");
                return grpc::Status::OK;
            }
            // The token use was counted AND the agent enrolled in ONE store
            // transaction, so the success audit row below only describes a
            // completed enrollment.
            const auto& claim = consumed->claim;
            if (reenrol_via_token) {
                // WP01 / D5: only a SINGLE-USE token (max_uses == 1) is proof of an existing
                // identity; a multi-use fleet token is shared by every holder.
                if (claim.max_uses != 1)
                    return reenrol_token_refusal("multi_use_token");
                reenrolled_with_token = true;
            }
            spdlog::info("[gateway] Agent {} auto-enrolled via enrollment token id={} ({}/{})",
                         safe_agent_id, claim.token_id, claim.use_count_after,
                         claim.max_uses == 0 ? -1 : claim.max_uses);

            bool enroll_audit_ok = true;
            if (audit_store_ && audit_store_->is_open()) {
                AuditEvent ev;
                ev.timestamp = std::chrono::duration_cast<std::chrono::seconds>(
                                   std::chrono::system_clock::now().time_since_epoch())
                                   .count();
                ev.principal = "agent:" + info.agent_id();
                ev.principal_role = "agent";
                ev.action = std::string(yuzu::server::enrollment_event_action());
                ev.target_type = "enrollment_token";
                ev.target_id = claim.token_id;
                std::string detail =
                    std::string("variant=success source=gateway_proxy use_count=")
                        .append(std::to_string(claim.use_count_after))
                        .append("/")
                        .append(claim.max_uses == 0 ? std::string{"unlimited"}
                                                    : std::to_string(claim.max_uses));
                append_origin_detail(detail); // #1064: gateway_ip + origin_observed
                ev.detail = std::move(detail);
                ev.source_ip = agent_source_ip; // #1064: agent origin, not gateway IP
                ev.result = "success";
                enroll_audit_ok = audit_store_->log(ev);
                if (reenrolled_with_token) {
                    AuditEvent re = ev;
                    re.action = "agent.reenrolled_with_token";
                    re.target_type = "Agent";
                    re.target_id = info.agent_id();
                    re.detail = "token_id=" + claim.token_id + " via=gateway_proxy";
                    enroll_audit_ok = audit_store_->log(re) && enroll_audit_ok;
                }
            } else if (audit_store_) {
                // A wired but closed store cannot record the enrolment (nor the re-enrolment row):
                // that is the same dropped-evidence degradation as a failed write, never silence.
                enroll_audit_ok = false;
            }
            // #1065 / #1063: a dropped SUCCESS audit row is the same
            // evidence-chain degradation as a dropped failure row — was
            // fire-and-forget. Surface on the wire and escalate analytics,
            // mirroring the denial path's audit_ok handling. SOC 2 CC7.2.
            if (!enroll_audit_ok) {
                signal_grpc_audit_failed(context);
                if (auto analytics_store = analytics_store_.lock()) {
                    AnalyticsEvent ae;
                    ae.event_type = "agent.enrollment_audit_dropped";
                    ae.agent_id = info.agent_id();
                    ae.hostname = info.hostname();
                    ae.os = info.platform().os();
                    ae.arch = info.platform().arch();
                    ae.severity = Severity::kError;
                    ae.attributes = {{"result", "success"},
                                     {"audit_emitted", false},
                                     {"source", "gateway_proxy"}};
                    analytics_store->emit(std::move(ae));
                }
            }

            // (Enrollment was persisted by consume_and_enroll above.)
        } else {
            // Auto-approve policies (no peer IP available from gateway yet)
            auth::ApprovalContext approval_ctx;
            approval_ctx.hostname = info.hostname();
            approval_ctx.attestation_provider = request->attestation_provider();

            auto matched_rule = auto_approve_.evaluate(approval_ctx);
            if (!matched_rule.empty()) {
                spdlog::info("[gateway] Agent {} auto-approved by policy: {}", safe_agent_id,
                             matched_rule);
                auto enrolled_auto = auth_mgr_.ensure_enrolled(
                    info.agent_id(), yuzu::server::sanitize_enrollment_text(info.hostname()),
                    yuzu::server::sanitize_enrollment_text(info.platform().os()),
                    yuzu::server::sanitize_enrollment_text(info.platform().arch()),
                    yuzu::server::sanitize_enrollment_text(info.agent_version()),
                    yuzu::server::sanitize_enrollment_text("auto-approve:" + matched_rule),
                    /*enforce_new_id_charset=*/true);
                if (!enrolled_auto && enrolled_auto.error() == StoreError::CharsetRefused)
                    return reject_new_agent_id_charset();
                if (!enrolled_auto) {
                    spdlog::error("[gateway] Register: auto-approve enroll failed for agent {}",
                                  safe_agent_id);
                    return enrollment_store_status(enrolled_auto.error());
                }
                if (!*enrolled_auto) {
                    response->set_accepted(false);
                    response->set_reject_reason("enrollment denied by administrator");
                    response->set_enrollment_status("denied");
                    return grpc::Status::OK;
                }
            } else {
                // Tier 1: pending queue
                auto pending_result = auth_mgr_.get_pending_status(info.agent_id());
                if (!pending_result) {
                    spdlog::error("[gateway] Register: pending-status read failed for agent {}",
                                  safe_agent_id);
                    return enrollment_store_status(pending_result.error());
                }
                const auto& pending_status = *pending_result;

                if (!pending_status) {
                    auto added = auth_mgr_.add_pending_agent(
                        info.agent_id(), yuzu::server::sanitize_enrollment_text(info.hostname()),
                        yuzu::server::sanitize_enrollment_text(info.platform().os()),
                        yuzu::server::sanitize_enrollment_text(info.platform().arch()),
                        yuzu::server::sanitize_enrollment_text(info.agent_version()),
                        /*enforce_new_id_charset=*/true);
                    if (!added && added.error() == StoreError::CharsetRefused)
                        return reject_new_agent_id_charset();
                    if (!added) {
                        spdlog::error("[gateway] Register: add_pending failed for agent {}",
                                      safe_agent_id);
                        return enrollment_store_status(added.error());
                    }

                    response->set_accepted(false);
                    response->set_reject_reason("awaiting admin approval");
                    response->set_enrollment_status("pending");
                    if (!*added)
                        return grpc::Status::OK; // queued concurrently: the winner publishes
                    bus_.publish("pending-agent", info.agent_id());
                    spdlog::info("[gateway] Agent {} placed in pending queue", safe_agent_id);
                    return grpc::Status::OK;
                }

                switch (*pending_status) {
                case auth::PendingStatus::pending:
                    response->set_accepted(false);
                    response->set_reject_reason("still awaiting admin approval");
                    response->set_enrollment_status("pending");
                    return grpc::Status::OK;
                case auth::PendingStatus::denied:
                    response->set_accepted(false);
                    response->set_reject_reason("enrollment denied by administrator");
                    response->set_enrollment_status("denied");
                    return grpc::Status::OK;
                case auth::PendingStatus::approved:
                    spdlog::info("[gateway] Agent {} enrolled (admin-approved)", safe_agent_id);
                    break;
                }
            }
        }
    } // end enrollment checks

gw_enrolled:
    // -- Enrolled -- register the agent ----------------------------------------
    //
    // W1.3 R2 / UP-7: trust-after-auth. Only record the gateway's peer IP
    // in the trusted set AFTER enrollment succeeds. Re-registration (fast
    // path at the top of the function) also lands here, so a gateway that
    // re-proxies an already-enrolled agent keeps refreshing the trust
    // entry — exactly the lifetime the TTL eviction (UP-2 / UP-3) expects.
    if (context) {
        registry_.note_trusted_gateway_peer(extract_peer_ip(context->peer()));
    }

    // HA WS-4 4.4 (`#4246` #6 / ADR-2002 §7 finding 6b's design review):
    // decide the registration branch — fresh vs. replay-ADOPTING an existing
    // session — BEFORE calling register_agent below. The pre-4.4 code called
    // register_agent unconditionally first, then decided; register_agent
    // ALWAYS installs a brand-new AgentSession over any prior one (see that
    // struct's IMMUTABILITY CONTRACT comment, agent_registry.hpp), which
    // means the "re-announce" branch's own gateway_node/wire_capabilities/
    // stream_home_id were being wiped by the very same call that "won" the
    // re-announce — a live, reachable bug on a single replica (no core
    // restart needed), not just a multi-replica one. Deciding first lets a
    // genuine stale/zombie replay be refused OUTRIGHT, before anything is
    // installed, instead of installing then rolling back.
    //
    // gateway_route_store.hpp's FORWARD NOTE states the binding rule this
    // block implements (docs-writer Gate 2 finding doc-S1: keep this quote
    // in sync with that comment rather than restating an earlier draft of
    // it — the reclaim_tombstoned_session clause below is NOT an
    // undocumented deviation from the rule, it's the rule's second ADOPT
    // path): "mechanism (c) must ADOPT the presented session into
    // gateway_sessions_/registry only if the directory renew_leases call
    // matched >= 1 row (a store-side CAS proving the row still belongs to
    // that session) OR the guarded CAS reclaim_tombstoned_session re-arms a
    // row this session's row was TOMBSTONED under — NEVER write back a
    // server-minted session to a gateway whose agent still holds the
    // original." register_fresh must NEVER run for an adopted session: it
    // mints a fresh epoch and unconditionally wins the guarded upsert,
    // which would clobber a route a NEWER
    // connection already holds.
    // HA WS-4 4.4 post-build adversarial review (PR #4636 FortitudeEtc,
    // BLOCKER 1): held for the ENTIRE remainder of this function — every
    // return path from here on releases it via RAII. See
    // registration_locks_'s header comment for the exact interleaving this
    // closes (a concurrent fresh registration for this SAME agent_id
    // completing its own decide+install between THIS call's decide and its
    // own register_agent/register_fresh/map_session install).
    auto reg_lock_ptr = registration_lock_for(info.agent_id());
    std::lock_guard<std::mutex> reg_lock(*reg_lock_ptr);

    std::string presented_session;
    if (context) {
        presented_session = AgentServiceImpl::client_metadata_value(
            *context, AgentServiceImpl::kSessionMetadataKey);
    }

    std::string session_id; // non-empty here means "adopting an existing session"
    bool store_confirmed_adopt = false; // did renew_leases/reclaim actually touch a row?
    // #5244 / #5649: true only when the adopt rests on a LIVE row this replica just renewed
    // (`renew_leases` >= 1), or, with no directory configured, on this replica's own
    // gateway_sessions_ entry. A reclaim of a tombstoned or absent row is NOT this: it re-arms a
    // row for a session the registry may hold nothing for, so it must still install one.
    bool adopt_of_live_session = false;
    if (!presented_session.empty()) {
        if (!is_server_minted_session_id(presented_session)) {
            record_directory_desync(metrics_, "proxy_register", "malformed_session_id");
            spdlog::warn("[gateway] ProxyRegister: presented session id {} for agent {} is not a "
                         "server-minted session id — refusing the replay so the gateway forces the "
                         "agent to reconnect fresh",
                         onbehalf::sanitize_for_log(presented_session, 64), safe_agent_id);
            return grpc::Status(grpc::StatusCode::FAILED_PRECONDITION,
                                "invalid session id; reconnect");
        }
        bool adopt;
        bool held_by_other_agent = false;
        if (gateway_route_store_) {
            // HA WS-4 4.4 review fix (F1): the DIRECTORY governs this
            // decision whenever it is configured — an in-memory
            // `gateway_sessions_` hit is NEVER trusted on its own to
            // override it. `gateway_sessions_` is erased ONLY by a
            // DISCONNECTED (NotifyStreamStatus), so a replica whose
            // gateway uplink partitions for longer than the reap grace
            // window (270s) with core itself still UP keeps a session
            // "known in memory" long after `reap_stale_routes` has
            // tombstoned (and later hard-deleted) its row — adopting on
            // memory alone in that window would install a fresh
            // AgentSession (wiping placement) and then have
            // `announce_connected`'s fallback INSERT no-op against the
            // still-tombstoned row (`ON CONFLICT DO NOTHING`), leaving the
            // route permanently unrepaired. Worse, the same short-circuit
            // let a genuine ZOMBIE through: an agent that reconnected to a
            // DIFFERENT gateway node under a new session S2 (a fresh,
            // correct directory row) while this node's stale local ETS
            // entry for the OLD session S1 was still intact would ADOPT S1
            // on memory alone and overwrite S2's live placement. Always
            // consulting the store first closes both: the store already
            // knows the right answer in every case memory could get wrong.
            std::vector<std::string> renew_agents{info.agent_id()};
            std::vector<std::string> renew_ids{presented_session};
            auto renew_res = gateway_route_store_->renew_leases(renew_agents, renew_ids,
                                                                 kGatewayRouteLeaseTtlSecs);
            if (!renew_res) {
                // HA WS-4 4.4 review fix (round-2, UP-4/COMP-6): FAIL-CLOSED,
                // deliberately breaking with this file's usual per-site
                // fail-open convention (record_route_store_failure's header
                // comment). Every OTHER fail-open site in this file degrades
                // to "the lease looks slightly staler than it is" — bounded,
                // low-consequence. THIS decision is different in kind: a
                // wrong ADOPT here doesn't just accept a redundant write, it
                // INSTALLS a placement that may belong to a genuine zombie
                // session, unconditionally overwriting whatever a healthy
                // replica correctly holds — the exact failure register_fresh
                // is already fail-closed to prevent for a fresh registration.
                // A degraded store can't distinguish "still valid, adopt" from
                // "superseded, refuse" any better than we can, so refuse
                // rather than gamble on the more dangerous of the two wrong
                // answers. UNAVAILABLE (not FAILED_PRECONDITION): this is "we
                // can't tell right now", not "we checked and it's stale" — the
                // gateway's do_rpc/do_rpc_replay treats it as an ordinary
                // transport-shaped failure (record_result_no_replay counts it
                // against the breaker), not the FAILED_PRECONDITION-specific
                // disconnect-and-force-reconnect path.
                record_route_store_failure(metrics_, "renew_leases", renew_res.error());
                spdlog::warn("[gateway] ProxyRegister: degraded renew_leases during replay-adopt "
                             "decision for agent {} — refusing (fail-closed) rather than adopting "
                             "an unverified session",
                             safe_agent_id);
                return grpc::Status(grpc::StatusCode::UNAVAILABLE,
                                    "routing directory unavailable");
            } else if (*renew_res >= 1) {
                // The durable directory still owns this session for this
                // agent (this replica's in-memory map may or may not have
                // known it — either way the store just confirmed it).
                adopt = true;
                store_confirmed_adopt = true;
                adopt_of_live_session = true;
            } else {
                // Zero rows: no LIVE row under this session. Try to reclaim a
                // TOMBSTONED (or entirely absent) row — a guarded CAS that
                // can NEVER win against a row a DIFFERENT, LIVE session
                // holds (gateway_route_store.hpp's reclaim_tombstoned_session
                // doc comment).
                auto reclaim_res = gateway_route_store_->reclaim_tombstoned_session(
                    info.agent_id(), presented_session, kGatewayRouteLeaseTtlSecs);
                if (!reclaim_res) {
                    // Same fail-CLOSED rationale as the renew_leases degraded
                    // branch above — see that comment.
                    record_route_store_failure(metrics_, "reclaim_tombstoned_session",
                                               reclaim_res.error());
                    spdlog::warn("[gateway] ProxyRegister: degraded reclaim_tombstoned_session "
                                 "during replay-adopt decision for agent {} — refusing "
                                 "(fail-closed) rather than adopting an unverified session",
                                 safe_agent_id);
                    return grpc::Status(grpc::StatusCode::UNAVAILABLE,
                                        "routing directory unavailable");
                } else {
                    // `superseded`: the row belongs to a DIFFERENT, LIVE
                    // session — a genuine stale/zombie replay (including the
                    // zombie case above: THIS node's memory says S1, the store
                    // says S2 owns the row). `held_by_other_agent`: another
                    // agent's row carries the presented id — a forged or
                    // colliding id. Either way adopt stays false regardless of
                    // what gateway_sessions_ believes.
                    adopt = *reclaim_res == ReclaimOutcome::adopted;
                    store_confirmed_adopt = adopt;
                    held_by_other_agent = *reclaim_res == ReclaimOutcome::held_by_other_agent;
                }
            }
        } else {
            // No directory configured to check against — trust the
            // presented session IFF this replica's own memory still knows
            // it, matching pre-4.1 behavior (nothing to fence with, so
            // memory is the only signal there is).
            std::lock_guard lock(sessions_mu_);
            auto it = gateway_sessions_.find(presented_session);
            adopt = it != gateway_sessions_.end() && it->second == info.agent_id();
            adopt_of_live_session = adopt;
        }

        if (held_by_other_agent) {
            record_directory_desync(metrics_, "proxy_register", "session_held_by_other_agent");
            spdlog::warn(
                "[gateway] ProxyRegister: presented session {} for agent {} is already "
                "held by a different agent's directory row — refusing the replay (a forged "
                "or colliding session id; expected never)",
                onbehalf::sanitize_for_log(presented_session, 64), safe_agent_id);
            return grpc::Status(grpc::StatusCode::FAILED_PRECONDITION,
                                "session held by another agent; reconnect");
        }
        if (!adopt) {
            record_directory_desync(metrics_, "proxy_register", "session_superseded");
            spdlog::warn("[gateway] ProxyRegister: presented session {} for agent {} is "
                         "superseded by a different live session — refusing the replay so the "
                         "gateway forces the agent to reconnect fresh",
                         onbehalf::sanitize_for_log(presented_session, 64), safe_agent_id);
            return grpc::Status(grpc::StatusCode::FAILED_PRECONDITION,
                                "session superseded; reconnect");
        }
        session_id = presented_session;
    }

    // Test-only interleave seam (HA WS-4 4.4 post-build review, PR #4636
    // FortitudeEtc BLOCKER 1 regression test): fires once, synchronously,
    // in the EXACT window the finding cited — after the decide-phase above,
    // before register_agent installs anything. A test callback that itself
    // dispatches a competing ProxyRegister for the SAME agent_id from here
    // deterministically proves registration_lock_for's serialization (that
    // competing call blocks on the same per-agent mutex this call already
    // holds, rather than racing to install ahead of it). No-op (nullptr) in
    // production. Mirrors AgentRegistry::register_agent's own
    // register_agent_interleave_hook_for_test_ seam (Gate 5 CH-1a).
    if (proxy_register_interleave_hook_for_test_) {
        auto hook = std::move(proxy_register_interleave_hook_for_test_);
        proxy_register_interleave_hook_for_test_ = nullptr;
        hook();
    }

    // #5244 / #5649: a replay of a session this replica ALREADY HOLDS is idempotent. The decision
    // above confirmed the session (a live directory row just renewed, or, with no directory
    // configured, this replica's own gateway_sessions_ memory), and the registry's current session
    // for this agent is that very session, so there is nothing to install: register_agent would
    // build a fresh AgentSession and empty its placement (gateway_node, wire capabilities, stream
    // home) until a re-announce reaches THIS replica, which with several upstream servers it may
    // not. `session_is` compares under the registry lock and is checked after the interleave hook,
    // which covers registrations that do not take this agent's registration lock (a direct
    // Register); same-agent ProxyRegister calls are already serialised by it. Not taken when:
    //   - the adopt came from a reclaim (the registry may hold nothing for that session);
    //   - the registry's current session is a different one (a stale replay; the install below
    //     and the directory decision above already govern that case);
    //   - a single-use enrolment token was consumed to re-enrol the id, because the leaf issue,
    //     the older-leaf supersede and the no-leaf count below must still run.
    // Deliberately skipped, because a same-session replay needs none of them: the #823
    // device-token revoke sweep (the identity did not change; it does NOT mean the sweep already
    // ran, since a first-ever registration skips it, and a token minted since is kept: #9199),
    // the root-group add (idempotent, but a failed first add is no longer repaired by a replay),
    // the agent-online publish, and the client-leaf signer. The replay carries the stored
    // RegisterRequest verbatim, so the signer would mint and record a leaf the gateway discards.
    if (adopt_of_live_session && !reenrolled_with_token &&
        registry_.session_is(info.agent_id(), session_id)) {
        response->set_session_id(session_id);
        response->set_accepted(true);
        response->set_enrollment_status("enrolled");
        record_directory_desync(metrics_, "proxy_register", "replay_noop");
        spdlog::debug("[gateway] ProxyRegister: replay of held session {} for agent {} is a "
                      "no-op (placement kept)",
                      ::yuzu::log_key_token(session_id), safe_agent_id);
        return grpc::Status::OK;
    }

    // #3401 Gap 2: register_agent fails closed if the W1.5/#823 device-token revoke sweep
    // itself errors. Note the peer trust note above already ran — a store fault does not
    // un-trust the gateway peer (that entry has its own TTL eviction, UP-2/UP-3); only the
    // agent's own registration is refused. UNAVAILABLE, not accepted=false (the agent's
    // PERMANENT-rejection signal, agent.cpp:1649-1657), so the agent retries on its normal
    // reconnect backoff.
    auto reg_result = registry_.register_agent(info);
    if (!reg_result) {
        spdlog::error("ProxyRegister: register_agent failed for '{}': {}", safe_agent_id,
                      ::yuzu::log_key_token(reg_result.error()));
        return grpc::Status(grpc::StatusCode::UNAVAILABLE,
                            "registration temporarily unavailable");
    }
    // HA WS-4 4.2b follow-up (post-merge review #4344, MEDIUM finding 1): the just-installed
    // session, held by pointer identity so a later rollback below (if register_fresh fails) can
    // tell "still ours" apart from "already superseded by a concurrent registration" without
    // relying on session_id (still empty at this point — mapped later by map_session).
    auto installed = *reg_result;
    // Auto-add to root management group
    if (mgmt_group_store_ && mgmt_group_store_->is_open())
        mgmt_group_store_->add_member(ManagementGroupStore::kRootGroupId, info.agent_id());

    bool lost_epoch_race = false;
    if (!session_id.empty()) {
        // -- Adopted an existing session (replay path) -------------------------
        //
        // Reached for a reclaim, a re-enrol, a stale or different-session replay, or when this
        // replica did not hold the session: a same-session replay of a held live session returned
        // above. register_agent just installed a brand-new AgentSession, so
        // this session's gateway_node/wire_capabilities/stream_home_id are
        // EMPTY again regardless of what they held a moment ago — that trio
        // is deliberately NOT carried forward here (it would risk publishing
        // a stale placement past a concurrent teardown). Convergence is the
        // gateway's job: `yuzu_gw_upstream`'s replay handler re-sends this
        // agent's own CONNECTED notification once it sees this adoption
        // succeed (HA WS-4 4.4, `yuzu_gw_agent.erl`'s `upstream_reannounced`
        // handling), which republishes the trio through the existing,
        // session-guarded `NotifyStreamStatus` → `set_gateway_route` path —
        // the same mechanism every fresh connection already relies on.
        // No further store write here (HA WS-4 4.4 review fix, F1): the
        // decision block above already renewed or reclaimed the row via
        // `renew_leases`/`reclaim_tombstoned_session` whenever
        // `gateway_route_store_` is configured (`store_confirmed_adopt`) —
        // a second renew here would be a redundant round trip, and doing
        // it AGAIN with only `session_id` (no `store_confirmed_adopt`
        // signal) is exactly the in-memory-trusts-itself shape that let a
        // tombstoned/zombie row go unnoticed. When no store is configured
        // there is nothing to renew.
        spdlog::debug("[gateway] ProxyRegister: adopted presented session {} for agent {} "
                      "(store-confirmed={})",
                      ::yuzu::log_key_token(session_id), safe_agent_id, store_confirmed_adopt);
    } else {
        // -- Fresh registration (unchanged behavior) --------------------------
        session_id =
            "gw-session-" + auth::AuthManager::bytes_to_hex(auth::AuthManager::random_bytes(16));
        if (gateway_route_store_) {
            if (auto res = gateway_route_store_->register_fresh(info.agent_id(), session_id);
                !res) {
                record_route_store_failure(metrics_, "register_fresh", res.error());
                // Task B (4.2b): register_fresh is the ONE fail-CLOSED
                // record_route_store_failure call site — every other site
                // stays fail-open (see that function's header comment for the
                // per-site contract). register_fresh CREATES the row; a
                // missed create here persists until reconnect/4.4 (no other
                // write on this path fills in a first row for this agent), so
                // an agent whose route cannot be durably recorded must be
                // refused rather than allowed to connect unrouteable.
                // Same STATUS shape as the #3401 register_agent refusal earlier
                // in this handler: UNAVAILABLE, not accepted=false, so the agent
                // retries on its normal reconnect backoff. UNLIKE that
                // refusal, though, THIS one runs AFTER register_agent has
                // already installed the session (connected gauge, agent-online
                // publish, root-group membership) — so refusing here without
                // rollback would leave a contextless "ghost" session behind
                // forever: reap_stale_sessions only TryCancels sessions that
                // carry a server_context, and a gateway-proxied session never
                // has one. Ghost-session rollback (post-merge review #4344,
                // MEDIUM finding 1): tear the just-installed session back down
                // by POINTER identity — remove_agent_if_same is a no-op if a
                // concurrent registration has already superseded `installed`,
                // so this never clobbers a newer session that won the race in
                // between. Root-group membership above is deliberately LEFT —
                // it's an idempotent (ON CONFLICT DO NOTHING), durable
                // fleet-membership fact, not a liveness signal, and removing
                // it would hide a re-registering agent's data from
                // root-confined operators.
                registry_.remove_agent_if_same(info.agent_id(), installed);
                return grpc::Status(grpc::StatusCode::UNAVAILABLE,
                                    "routing directory unavailable");
            } else if (!res->won) {
                // A newer connection's register_fresh already won the epoch race
                // (out-of-order delivery, gateway_route_store.hpp). Inert this
                // slice — nothing dispatches through this store yet — so just
                // note it; this session still enrolls and connects normally.
                // 4.2a #8: recorded in lost_race_sessions_ below so the
                // FOLLOW-UP NotifyStreamStatus CONNECTED for this session
                // skips announce_connected instead of reporting a false
                // "session_mismatch" desync (see record_directory_desync's
                // header comment).
                lost_epoch_race = true;
                spdlog::debug("[gateway] ProxyRegister: register_fresh for agent {} session {} "
                              "lost the epoch race to a newer connection",
                              safe_agent_id, ::yuzu::log_key_token(session_id));
            }
        }
    }

    response->set_session_id(session_id);
    response->set_accepted(true);
    response->set_enrollment_status("enrolled");

    // PR5d: mirror the direct Register path — if the agent sent a CSR and the
    // signer is wired (CA active), sign a per-agent client leaf bound to agent_id
    // and return it. Before this, a gateway-enrolled agent registered fine but
    // never received a per-agent cert (only the direct AgentServiceImpl::Register
    // signed), so it retried then degraded to one-way TLS. The agent↔gateway hop
    // is one-way TLS in M1 (PR5c) — the leaf is presented to a non-verifying
    // listener for now — but issuing it completes per-agent-mTLS-day-one (D4),
    // records the cert in ca_issued for inventory/revocation, and future-proofs
    // gateway mTLS. The Erlang gateway relays the RegisterResponse verbatim
    // (yuzu_gw_agent_service:register/2), so issued_certificate flows to the agent
    // (gateway_pb/agent_pb carry the fields since PR5). Signing failure is
    // non-fatal — the agent stays on the bootstrap posture and retries.
    //
    // Gate parity with the direct path (intentional): we only reach gw_enrolled
    // after enrollment succeeded (denied/pending agents returned early above; the
    // re-register fast-path reaches here only for an already-APPROVED agent). Like
    // the direct path, issuance is NOT gated on cert revocation — revoke is
    // serial-scoped (it invalidates a presented leaf); DENYING the agent is what
    // stops re-enrollment/re-issuance (checked above). The shared signer
    // (sign_agent_csr) carries the per-agent rate-limit + CSR-size cap, so both
    // paths share one issuance chokepoint and cannot drift.
    std::string_view no_leaf_reason; // set only when NO new leaf is issued below
    if (request->csr_pem().empty())
        no_leaf_reason = yuzu::server::kReenrolNoLeafNoCsr;
    else if (!agent_cert_signer_)
        no_leaf_reason = yuzu::server::kReenrolNoLeafNoSigner;
    if (!request->csr_pem().empty() && agent_cert_signer_) {
        // #1273 B-2: the signer (sign_agent_csr) runs INSIDE this synchronous gRPC
        // handler and is now reachable over the one-way-TLS gateway edge. An
        // exception out of it (OpenSSL error, bad_alloc, …) would propagate out of
        // the sync handler and terminate the server. Contain it and degrade to
        // no-cert (identical to a nullopt return — the agent stays on bootstrap).
        std::optional<std::pair<std::string, std::string>> issued;
        try {
            issued = agent_cert_signer_(request->csr_pem(), info.agent_id(),
                                        CertIssuanceSource::GatewayProxy);
        } catch (const std::exception& e) {
            no_leaf_reason = yuzu::server::kReenrolNoLeafSignerThrew;
            spdlog::error("[gateway] ProxyRegister: signer threw for agent {}: {}", safe_agent_id,
                          e.what());
        } catch (...) {
            no_leaf_reason = yuzu::server::kReenrolNoLeafSignerThrew;
            // Non-std throw (foreign exception across a plugin/.so boundary, etc.)
            // must not escape the sync handler either (gov #1273 Hermes).
            spdlog::error("[gateway] ProxyRegister: signer threw a non-std exception for agent {}",
                          safe_agent_id);
        }
        if (issued) {
            response->set_issued_certificate(issued->first);
            response->set_issued_ca_chain(issued->second);
            spdlog::info("[gateway] Issued per-agent client cert for {}", safe_agent_id);
            // WP01 / D4: see the direct path. After the new leaf exists, never before.
            if (reenrolled_with_token && agent_identity_hooks_ &&
                agent_identity_hooks_->supersede_older_leaves) {
                try {
                    if (!agent_identity_hooks_->supersede_older_leaves(info.agent_id(),
                                                                       issued->first))
                        spdlog::warn("agent {}: older leaves not superseded (see "
                                     "ca.cert.supersede_failed)",
                                     safe_agent_id);
                } catch (...) {
                    spdlog::error("[gateway] ProxyRegister: superseding older leaves threw for "
                                  "agent {}",
                                  safe_agent_id);
                    if (metrics_)
                        metrics_->counter("yuzu_server_ca_supersede_failed_total").increment();
                }
            }
        } else {
            spdlog::warn("[gateway] ProxyRegister: client-cert signing failed for agent {}",
                         safe_agent_id);
            if (no_leaf_reason.empty())
                no_leaf_reason = yuzu::server::kReenrolNoLeafSignerFailed;
        }
    }
    // WP01: a single-use token was consumed to re-enrol a live-leaf id but NO leaf was issued: the
    // token is spent and the old leaf stays. Count it (alert YuzuAgentReenrolTokenNoLeaf).
    if (reenrolled_with_token && !no_leaf_reason.empty()) {
        yuzu::server::count_reenrol_token_no_leaf(metrics_, no_leaf_reason);
        spdlog::warn("[gateway] agent {}: re-enrolment token consumed but no leaf issued ({})", safe_agent_id,
                     no_leaf_reason);
    }

    // Store session_id on the AgentSession so session-aware cleanup works.
    // Without this, remove_agent_if_session would always no-op for gateway agents.
    registry_.map_session(session_id, info.agent_id());

    {
        std::lock_guard lock(sessions_mu_);
        gateway_sessions_[session_id] = info.agent_id();
        // 4.2a #8: remember a register_fresh epoch-race loss against ITS
        // session_id so the follow-up NotifyStreamStatus CONNECTED can skip
        // announce_connected instead of reporting a benign race-loss as a
        // desync (see record_directory_desync's header comment). A session
        // that reaches this line via the re-announce or unknown-session
        // branches never had lost_epoch_race set, so this is a plain insert,
        // never a stale leftover from a prior session reusing this id (a
        // freshly-minted random 128-bit session_id does not collide with an
        // old entry still needing eviction).
        if (lost_epoch_race) {
            // Clear-at-bound: see lost_race_sessions_'s header comment for the
            // one forced reconnect this can cost a still-live lost-race session.
            if (lost_race_sessions_.size() >= max_lost_race_sessions_)
                lost_race_sessions_.clear();
            lost_race_sessions_.insert(session_id);
        }
    }

    spdlog::info("[gateway] ProxyRegister succeeded: agent={}, session={}", safe_agent_id,
                 ::yuzu::log_key_token(session_id));
    return grpc::Status::OK;
}

// -- BatchHeartbeat -----------------------------------------------------------

grpc::Status GatewayUpstreamServiceImpl::BatchHeartbeat(grpc::ServerContext* context,
                                                        const gw::BatchHeartbeatRequest* request,
                                                        gw::BatchHeartbeatResponse* response) {
    // ADR-1005 enforceable seam — see grpc_on_behalf_enforce.hpp.
    if (auto s = onbehalf::enforce(context); !s.ok()) return s;
    const auto started = std::chrono::steady_clock::now();

    // Gateway contract (yuzu_gw_heartbeat_buffer, #1197): the gateway treats the
    // gRPC statuses RESOURCE_EXHAUSTED and INVALID_ARGUMENT on BatchHeartbeat as
    // "drop this heartbeat": a chunk of one heartbeat rejected with either is
    // dropped and counted, never retried. Every other status is transient and
    // the chunk is retried on the next flush cycle. So this handler must not
    // return those two codes for a transient capacity condition.
    int acked = 0;
    // #1197: distinct session ids this replica does not hold, reported back to
    // the gateway in the response, plus a count of over-length unknown ids.
    // ORDER IS LOAD-BEARING: the session resolution (directory, then local
    // hint) runs FIRST and the length cap here applies only to the unknown-id
    // listing on a MISS, so an id the local hint resolves is never dropped by
    // it. The directory lookup itself drops ids over the same 64 bytes, so a
    // legacy over-length directory row no longer resolves (counted malformed
    // here); ids this server mints are 43 bytes.
    std::unordered_set<std::string> unknown_ids;
    // Directory-known ids this replica holds no local session for: listed so the
    // gateway replays ProxyRegister, but NOT a desync (see store_only).
    std::unordered_set<std::string> replay_ids;
    std::size_t malformed_session_ids = 0;
    // HA WS-5 (#4246 #3): resolve every distinct session id in the batch with
    // one directory read (one lease, chunked statements) BEFORE the ingest
    // loop, so a replica that did not register a session can still serve its
    // heartbeats. See resolve_sessions for the semantics.
    SessionResolution resolution;
    {
        std::vector<std::string> ids;
        std::unordered_set<std::string> seen;
        ids.reserve(static_cast<std::size_t>(request->heartbeats_size()));
        for (const auto& hb : request->heartbeats())
            if (!hb.session_id().empty() && seen.insert(hb.session_id()).second)
                ids.push_back(hb.session_id());
        resolution = resolve_sessions(ids);
    }
    bool store_degraded = resolution.degraded;
    // #5686: a failed presence upsert trips the batch; later upserts are skipped except
    // for half-open probes (the entry right after the first failure, then doubling spacing).
    HeartbeatIngestion::PresenceBatch presence_batch;
    for (const auto& hb : request->heartbeats()) {
        std::string agent_id;
        bool store_resolved = false;
        if (auto it = resolution.resolved.find(hb.session_id()); it != resolution.resolved.end()) {
            agent_id = it->second;
            store_resolved = resolution.from_store.contains(hb.session_id());
            if (resolution.store_only.contains(hb.session_id()) &&
                hb.session_id().size() <= kMaxGatewaySessionIdLen)
                replay_ids.insert(hb.session_id());
            // #5649: a replica that holds the session LOCALLY but never received its CONNECTED
            // (the replay reached this replica, the re-announce another) has a session with no
            // placement and nothing else will tell it so. List it so the gateway replays, which is
            // safe: a replay of a held session is idempotent (ProxyRegister) and triggers a
            // re-announce. Convergence is probabilistic, not bounded: each round's CONNECTED lands
            // on a replica the gateway picks. Not done while the directory read is degraded (the
            // replay's own renew would refuse and the gateway would retry each round), and a
            // lost-race session is skipped, as in the other branches of this loop.
            else if (!store_degraded && !resolution.store_only.contains(hb.session_id()) &&
                     hb.session_id().size() <= kMaxGatewaySessionIdLen &&
                     registry_.session_is(agent_id, hb.session_id()) &&
                     registry_.lacks_local_delivery_path(agent_id)) {
                bool listed = false;
                {
                    std::lock_guard lock(sessions_mu_);
                    if (!lost_race_sessions_.contains(hb.session_id()))
                        listed = replay_ids.insert(hb.session_id()).second;
                }
                if (listed)
                    record_directory_desync(metrics_, "batch_heartbeat", "replay_no_delivery_path");
            }
        } else {
            const auto& sid = hb.session_id();
            if (sid.empty()) {
                // neither acked nor listed
            } else if (resolution.ambiguous.contains(sid) ||
                       resolution.unresolved_degraded.contains(sid)) {
                // Cannot tell (directory degraded) or refused (ambiguous):
                // NOT unknown. Listing it would make the gateway re-register
                // a healthy session — a fleet-wide storm on a Postgres blip.
            } else if (resolution.agent_mismatch.contains(sid)) {
                // #6339: refused, and listed so the gateway replays ProxyRegister, but NOT an
                // unknown session (already counted as session_lookup/agent_mismatch), so it goes
                // to the replay set and is left out of the renew_leases/unknown_session count.
                if (sid.size() <= kMaxGatewaySessionIdLen)
                    replay_ids.insert(sid);
            } else if (sid.size() > kMaxGatewaySessionIdLen) {
                ++malformed_session_ids; // counted below; never echoed or logged in full
            } else {
                unknown_ids.insert(sid);
            }
        }
        if (agent_id.empty()) {
            spdlog::debug("[gateway] BatchHeartbeat: session {} not resolved (unknown, ambiguous, "
                          "malformed, or unverifiable on a degraded read) — not acked",
                          onbehalf::sanitize_for_log(hb.session_id(), kMaxGatewaySessionIdLen));
            continue;
        }
        // #1000 / arch-S2: shared HeartbeatIngestion keeps the per-heartbeat
        // work (health upsert, metrics, fleet_snapshot push) identical to
        // the direct-heartbeat path so the two cannot drift.
        //
        // Gate 7 UP-10 — per-entry try/catch. A gateway BatchHeartbeat can
        // carry thousands of agents' heartbeats in one RPC; if ingest()
        // throws on a single entry (std::bad_alloc on a near-cap map walk,
        // a malformed payload that slips past the parser's own guard, an
        // exception out of health_store_/metrics_), an unhandled throw
        // would abort the whole RPC handler and silently drop every
        // remaining heartbeat in the batch — a single bad agent could
        // blank a gateway's entire fleet. Isolate each entry.
        if (heartbeat_ingestion_) {
            try {
                heartbeat_ingestion_->ingest(hb, agent_id, "gateway",
                                             store_resolved ? std::string_view{hb.session_id()}
                                                            : std::string_view{},
                                             &presence_batch);
            } catch (const std::exception& ex) {
                spdlog::warn("[gateway] BatchHeartbeat: ingest threw for agent {} — "
                             "skipping entry, batch continues: {}",
                             agent_id, ex.what());
                continue;
            } catch (...) {
                spdlog::warn("[gateway] BatchHeartbeat: ingest threw unknown exception for "
                             "agent {} — skipping entry, batch continues",
                             agent_id);
                continue;
            }
        }
        ++acked;
    }

    // HA WS-4 4.1: batch-renew the route lease for every session in this
    // heartbeat batch, in ONE call (gateway_route_store.hpp's renew_leases is
    // itself a single batched statement) — matches BatchHeartbeat's own
    // batching rather than one write per agent per interval.
    //
    // #4246 #10: renew_leases correlates BOTH agent_id AND session_id, so
    // every session collected here needs its resolved agent_id — the SAME
    // resolution the ingest loop above used (`resolution.resolved`). The
    // agent_id is never taken from the wire (HeartbeatRequest carries only
    // session_id): the renew's trust anchor is the DURABLE (agent_id,
    // session_id) binding in the directory, so a buggy gateway asserting the
    // wrong pairing matches zero rows (counted below) rather than renewing a
    // foreign agent's lease.
    //
    // HA WS-5 (#4246 #3): resolution is directory-authoritative, so a replica
    // that did not register a session still renews and ingests it. A session
    // the directory does not know (and this replica holds no lost-race hint
    // for) is unknown: excluded from the renewal batch and listed back to the
    // gateway. A degraded directory read lists nothing and still renews the
    // locally-hinted pairs (see resolve_sessions). Re-deriving via `session_to_agent` (rather than
    // the ingest loop's per-iteration `agent_id`) keeps renewal independent of
    // whether ingest threw on that entry, matching the prior "not gated on
    // ingest success" property.
    if (gateway_route_store_) {
        std::unordered_map<std::string, std::string> session_to_agent; // session_id -> agent_id
        // Sessions the route directory does not know (and no local hint covers)
        // have nothing to correlate, so they are excluded from the renew batch
        // but surfaced via the desync counter below: a gateway heartbeating
        // sessions the cluster has no record of must stay visible (#4246 #8).
        // The unknown set is NOT recomputed here; it is the first loop's
        // `unknown_ids`, which also feeds the response verdict. It is a
        // snapshot, not atomic with this block's lookup: an id that registers in
        // between is renewed AND listed/counted unknown for that batch.
        // Directory-known ids that merely lack a LOCAL session (`store_only`)
        // are renewed and listed for replay but not counted here. Over-length
        // ids are counted as batch_heartbeat/malformed_session_id and never
        // listed; ids this server mints are 43 bytes.
        {
            // HA WS-5: the renew set is the batch's RESOLVED sessions (directory
            // or local hint — see resolve_sessions), not the per-replica map.
            session_to_agent.reserve(resolution.resolved.size());
            for (const auto& [sid, aid] : resolution.resolved)
                session_to_agent.emplace(sid, aid);
            std::lock_guard lock(sessions_mu_);
            // PR #4299 review (SHOULD 2): a session that lost its
            // register_fresh epoch race (lost_race_sessions_) is EXPECTED to
            // never match a row again — it is excluded from desync on its own
            // CONNECTED (see record_directory_desync's header comment) but
            // was previously still counted here on every SUBSEQUENT
            // heartbeat. Drop known race-losers BEFORE comparing against
            // rows_updated.
            //
            // PR #4299 round-2 external review (LOW, disputed between the two
            // reviewers — VERIFIED against the code): a lost-race session's
            // agent_routes row is claimed to be "renewed by heartbeats but
            // excluded from this eligible set", undercounting the shortfall
            // by one. Not reachable: a lost-race session's CONNECTED handler
            // (this file, NotifyStreamStatus) checks `lost_race_sessions_`
            // and skips the `announce_connected` call ENTIRELY for that
            // session_id — including its fallback `ON CONFLICT DO NOTHING`
            // insert — so no agent_routes row is ever created under a
            // lost-race session_id. renew_leases() (gateway_route_store.cpp)
            // now correlates agent_id AND session_id, so it can never touch a
            // row that doesn't exist under that pair either. There is
            // therefore nothing for a subsequent heartbeat to "renew" for a
            // lost-race session in the first place; excluding it from
            // `eligible` here removes a permanent false shortfall, not a real
            // row from the count.
            for (auto it = session_to_agent.begin(); it != session_to_agent.end();) {
                if (lost_race_sessions_.contains(it->first))
                    it = session_to_agent.erase(it);
                else
                    ++it;
            }
        }
        // Distinct (deduped) count — a retried batch repeating the same
        // unknown session id must not inflate this beyond the actual number
        // of un-correlatable sessions, matching the dedup already applied to
        // the eligible/shortfall accounting below.
        if (!unknown_ids.empty()) {
            record_directory_desync(metrics_, "renew_leases", "unknown_session",
                                    static_cast<double>(unknown_ids.size()));
        }
        // A degraded READ does not imply a failing WRITE (a pool-timeout on the
        // read leaves the writer fine): locally-hinted pairs still renew, since
        // the write is correlated on agent_id AND session_id.
        if (!session_to_agent.empty()) {
            // A `std::unordered_map` keyed on session_id already collapses a
            // repeated session id to one entry. The Erlang buffer
            // (gateway/apps/yuzu_gw/src/yuzu_gw_heartbeat_buffer.erl) keeps one
            // heartbeat per session (the newest fields, and the newest
            // non-empty snapshot) and splits a flush into chunks under 3 MiB,
            // so a batch normally lists a session once; a chunk resent after a
            // lost response can still repeat one. Either way the two parallel
            // arrays below are already the distinct, race-loser-filtered
            // eligible set, so no separate sort/unique pass is needed
            // (PR #4299 review SHOULD 2).
            std::vector<std::string> renew_agents;
            std::vector<std::string> renew_sessions;
            renew_agents.reserve(session_to_agent.size());
            renew_sessions.reserve(session_to_agent.size());
            for (const auto& [session_id, agent_id] : session_to_agent) {
                renew_sessions.push_back(session_id);
                renew_agents.push_back(agent_id);
            }
            if (auto res = gateway_route_store_->renew_leases(renew_agents, renew_sessions,
                                                              kGatewayRouteLeaseTtlSecs);
                !res) {
                // Task B (4.2b): fail-OPEN, deliberately — same rationale as
                // the ProxyRegister renew sites above: this call only extends
                // an EXISTING row's lease, never creates one, so a degraded
                // batch at worst leaves rows stale, which a future reader
                // already treats as not-routable. Refusing the whole batch
                // (thousands of agents) over one renew failure would be a
                // much larger blast radius than the staleness it avoids.
                record_route_store_failure(metrics_, "renew_leases", res.error());
                store_degraded = true;
            } else {
                if (resolution.degraded && *res > 0 && metrics_) {
                    metrics_->counter("yuzu_server_gateway_route_degraded_renewal_total",
                                      {{"op", "batch_heartbeat"}})
                        .increment();
                }
                const int eligible = static_cast<int>(renew_sessions.size());
                const int shortfall = eligible - *res; // clamp >= 0 via the guard below
                if (shortfall > 0) {
                    record_directory_desync(metrics_, "renew_leases", "shortfall",
                                            static_cast<double>(shortfall));
                }
            }
        }
    }

    // #1197: the verdict. Reported regardless of whether a route store is
    // wired (with a store it reflects the directory; without one, only this
    // replica's in-memory gateway_sessions_).
    // The listed subset under truncation is arbitrary (unordered_set order,
    // deliberately not sorted); omitted ids are typically reported again when
    // those agents next heartbeat (not guaranteed when a batch carries a very
    // large number of distinct unknown ids). No presence marker by design.
    // #9214: only the directory-unknown ids are evidence that this server lost its state. The
    // replay-only ids (a session the directory knows, listed so the gateway replays ProxyRegister
    // for it) are routine with several upstream servers: counting them would make the gateway
    // replay every agent each heartbeat round. Counted before the listing cap.
    response->set_directory_unknown_session_count(
        static_cast<std::uint32_t>(std::min<std::size_t>(unknown_ids.size(), UINT32_MAX)));
    if (!unknown_ids.empty() || !replay_ids.empty()) {
        const auto total = unknown_ids.size() + replay_ids.size();
        const auto cap = static_cast<std::size_t>(kMaxUnknownSessionIdsPerResponse);
        response->mutable_unknown_session_ids()->Reserve(static_cast<int>(std::min(total, cap)));
        std::size_t listed = 0;
        for (const auto* set : {&unknown_ids, &replay_ids}) {
            for (const auto& id : *set) {
                if (listed == cap)
                    break;
                response->add_unknown_session_ids(id);
                ++listed;
            }
        }
        if (total > cap) {
            response->set_unknown_session_ids_truncated(true);
            // Directory-unknown ids list first, so overflow of the replay-only tail is routine.
            if (unknown_ids.size() > cap) {
                spdlog::warn("[gateway] BatchHeartbeat from node '{}': unknown-session verdict "
                             "truncated, listed {} of {} distinct unknown ids",
                             onbehalf::sanitize_for_log(request->gateway_node(), 64), listed,
                             total);
            } else {
                spdlog::info("[gateway] BatchHeartbeat from node '{}': re-register verdict "
                             "truncated (directory-known ids lacking a local session), listed "
                             "{} of {}",
                             onbehalf::sanitize_for_log(request->gateway_node(), 64), listed,
                             total);
            }
        }
    }
    if (malformed_session_ids > 0) {
        // One call per batch with count = N, mirroring malformed_home_id /
        // malformed_cluster_id, so the warn line fires at most once per flush.
        record_directory_desync(metrics_, "batch_heartbeat", "malformed_session_id",
                                static_cast<double>(malformed_session_ids));
    }
    if (presence_batch.skipped > 0 && metrics_) {
        metrics_->counter("yuzu_server_agent_presence_upsert_skipped_total")
            .increment(static_cast<double>(presence_batch.skipped));
    }
    // #5686: trigger on any failed attempt (not only a trip still open at the
    // end), so a failure on the last entry, or one a later probe recovered
    // from, is also logged.
    if (presence_batch.failed > 0 && warn_slot_due("presence_upsert_skipped")) {
        spdlog::warn("[gateway] BatchHeartbeat from node '{}': presence store degraded: {} of {} "
                     "heartbeats not persisted this batch ({} upsert attempts failed, {} "
                     "skipped); heartbeats still acked, leases renewed (logged at most once per "
                     "5s; see yuzu_server_agent_presence_store_failed_total{{op=\"upsert\"}} and "
                     "yuzu_server_agent_presence_upsert_skipped_total)",
                     onbehalf::sanitize_for_log(request->gateway_node(), 64),
                     presence_batch.failed + presence_batch.skipped, request->heartbeats_size(),
                     presence_batch.failed, presence_batch.skipped);
    }

    response->set_acknowledged_count(acked);
    spdlog::debug("[gateway] BatchHeartbeat from node '{}': {}/{} acked",
                  onbehalf::sanitize_for_log(request->gateway_node(), 64), acked,
                  request->heartbeats_size());
    if (metrics_) {
        const bool degraded = store_degraded || presence_batch.failed > 0;
        metrics_
            ->histogram("yuzu_server_gateway_batch_heartbeat_duration_seconds",
                        {{"outcome", degraded ? "degraded" : "ok"}})
            .observe(
                std::chrono::duration<double>(std::chrono::steady_clock::now() - started).count());
    }
    return grpc::Status::OK;
}

// -- ProxyInventory -----------------------------------------------------------

grpc::Status GatewayUpstreamServiceImpl::ProxyInventory(grpc::ServerContext* context,
                                                        const pb::InventoryReport* request,
                                                        pb::InventoryAck* response) {
    // ADR-1005 enforceable seam — see grpc_on_behalf_enforce.hpp.
    if (auto s = onbehalf::enforce(context); !s.ok()) return s;

    // HA WS-5: the DIRECTORY resolves the session, not this replica's local
    // map — the gateway may have routed this call to a replica that did not
    // handle the agent's ProxyRegister. `received=false` is the agent's retry
    // nack. A degraded read with a local hint still resolves (and ingests);
    // an unknown, ambiguous or unhinted-degraded id is nacked. Only `unknown`
    // is counted as a desync here: ambiguous, agent-mismatch and degraded were already
    // counted by resolve_sessions under their own labels.
    std::string agent_id;
    {
        const auto resolution = resolve_sessions({request->session_id()});
        if (auto it = resolution.resolved.find(request->session_id());
            it != resolution.resolved.end()) {
            agent_id = it->second;
        } else if (resolution.degraded) {
            spdlog::warn("[gateway] ProxyInventory: session {} unresolvable while the route "
                         "directory is degraded; agent will retry",
                         onbehalf::sanitize_for_log(request->session_id(), 64));
        } else if (resolution.ambiguous.contains(request->session_id())) {
            spdlog::warn("[gateway] ProxyInventory: session {} is ambiguous in the route "
                         "directory; refusing",
                         onbehalf::sanitize_for_log(request->session_id(), 64));
        } else if (resolution.agent_mismatch.contains(request->session_id())) {
            // Counted as agent_mismatch by resolve_sessions; not an unknown session.
            spdlog::warn("[gateway] ProxyInventory: session {} names a different agent here than "
                         "in the route directory; refusing",
                         onbehalf::sanitize_for_log(request->session_id(), 64));
        } else {
            record_directory_desync(metrics_, "proxy_inventory", "unknown_session");
        }
    }
    if (agent_id.empty()) {
        response->set_received(false);
        return grpc::Status::OK;
    }

    // The generic loop runs before the typed seams, so enforce the shared
    // whole-report cap here before any store write or pool acquisition.
    if (!validate_inventory_report_source_count(agent_id, *request, metrics_)) {
        response->set_received(true);
        return grpc::Status::OK;
    }

    // Generic per-source blob persistence (sync-framework baseline; backs the
    // kInventoryQuery scope source + the inventory eval engine). The TYPED sources
    // (kTypedInventorySources, typed_inventory_sources.hpp) are persisted via their
    // own normalized stores + shared seams below — skip them here, or they
    // double-store into the generic InventoryStore. That generic store is read on
    // Inventory:Read (query_inventory/get_agent_inventory), so a typed source
    // leaking into it bypasses its own securable AND breaks direct/gateway parity
    // (the direct ReportInventory path has no generic loop). is_typed_inventory_source
    // is the single skip-list — a new typed source registers there (ADR-0016 §5).
    if (inventory_store_ && inventory_store_->is_open()) {
        int64_t collected_epoch = 0;
        if (request->has_collected_at()) {
            collected_epoch = request->collected_at().millis_epoch() / 1000;
        }
        for (const auto& [plugin_name, data_bytes] : request->plugin_data()) {
            if (is_typed_inventory_source(plugin_name))
                continue; // typed projections, handled by their seams below
            std::string json_str(data_bytes.begin(), data_bytes.end());
            // #2437-class guard: this is the ONLY call site of InventoryStore::upsert
            // in the tree, and this blob is raw wire bytes off an agent (relayed via
            // the gateway) with no prior validation - not even a confirmed parse,
            // let alone a depth check. dump() on data_json is unboundedly recursive
            // (mcp_jsonrpc.hpp), so a poisoned blob stored here would SIGSEGV the
            // whole process on the next read (data_inventory_routes.cpp,
            // inventory_eval.cpp). Reject the raw text BEFORE parse/store - this one
            // chokepoint retroactively protects every reader for FUTURE rows, but
            // does not heal rows already written before this guard shipped (the
            // three read-side guards cover those). Skip only this one source; still
            // ack the overall report. Log identifiers only, never the payload.
            if (mcp::json_exceeds_depth(json_str, mcp::kMcpMaxJsonDepth)) {
                spdlog::warn("[gateway] ProxyInventory: rejecting '{}' blob from agent={} - "
                            "nests too deeply (#2437-class)",
                            onbehalf::sanitize_for_log(plugin_name, 128), agent_id);
                if (metrics_)
                    // Fixed sentinel, not plugin_name: this map's KEYS are raw,
                    // agent-supplied strings for the generic (non-typed) source
                    // family, so using plugin_name as a label here would let a
                    // single agent mint unbounded metric series just by
                    // submitting over-depth blobs under different made-up
                    // names. Matches validate_inventory_report_source_count's
                    // own "__report__" sentinel a few lines above for the
                    // same reason. outcome is its OWN "rejected_depth" value,
                    // not the existing "rejected" - that value is documented
                    // (docs/user-manual/inventory.md) and alerted on
                    // (YuzuInventoryReportRejected) as meaning specifically a
                    // whole report rejected at the source-map cap; reusing it
                    // here would make a single over-depth blob page an
                    // operator with the wrong runbook (gov consistency, same
                    // reasoning as validate_inventory_report_source_count's
                    // own rejected-vs-dropped distinction in
                    // inventory_ingestion.cpp).
                    metrics_
                        ->counter("yuzu_inventory_ingest_total",
                                 {{"source", "__generic__"}, {"outcome", "rejected_depth"}})
                        .increment();
                continue;
            }
            inventory_store_->upsert(agent_id, plugin_name, json_str, collected_epoch);
        }
    }
    // Typed installed_software via the shared seam (ADR-0016 §5) — byte-identical
    // to the direct ReportInventory path; fills response->need_full for any
    // source needing a cold-cache resync.
    if (software_inventory_store_ && software_inventory_store_->is_open()) {
        // Isolate ingest failures, identical to the direct ReportInventory path
        // — otherwise an exception escapes as gRPC UNKNOWN (UP-9 / parity).
        try {
            ingest_inventory_report(*software_inventory_store_, agent_id, *request, *response,
                                    metrics_);
        } catch (const std::exception& ex) {
            spdlog::warn("[gateway] ProxyInventory: inventory ingest threw for agent={} — acked: {}",
                         agent_id, ex.what());
        } catch (...) {
            spdlog::warn("[gateway] ProxyInventory: inventory ingest threw (unknown) for agent={} "
                         "— acked",
                         agent_id);
        }
    }
    // Typed app_perf via its shared seam (DEX app-perf-over-time B1) — byte-identical
    // to the direct ReportInventory path, independently guarded + isolated.
    if (app_perf_daily_store_ && app_perf_daily_store_->is_open()) {
        try {
            ingest_app_perf_report(*app_perf_daily_store_, agent_id, *request, *response, metrics_);
        } catch (const std::exception& ex) {
            spdlog::warn("[gateway] ProxyInventory: app_perf ingest threw for agent={} — acked: {}",
                         agent_id, ex.what());
        } catch (...) {
            spdlog::warn("[gateway] ProxyInventory: app_perf ingest threw (unknown) for agent={} "
                         "— acked",
                         agent_id);
        }
    }
    // Typed device_ci via its shared seam (ADR-0016) — byte-identical to the direct
    // ReportInventory path, independently guarded + isolated.
    if (device_inventory_store_ && device_inventory_store_->is_open()) {
        try {
            ingest_device_ci_report(*device_inventory_store_, agent_id, *request, *response,
                                    metrics_);
        } catch (const std::exception& ex) {
            spdlog::warn("[gateway] ProxyInventory: device_ci ingest threw for agent={} — acked: {}",
                         agent_id, ex.what());
        } catch (...) {
            spdlog::warn("[gateway] ProxyInventory: device_ci ingest threw (unknown) for agent={} "
                         "— acked",
                         agent_id);
        }
    }
    // Typed software_licensing via its shared seam (ADR-3018 Decision 5) —
    // byte-identical to the direct ReportInventory path, independently guarded
    // + isolated.
    if (software_licensing_store_ && software_licensing_store_->is_open()) {
        try {
            ingest_software_licensing_report(*software_licensing_store_, agent_id, *request,
                                             *response, metrics_);
        } catch (const std::exception& ex) {
            spdlog::warn("[gateway] ProxyInventory: software_licensing ingest threw for agent={} "
                         "— acked: {}",
                         agent_id, ex.what());
        } catch (...) {
            spdlog::warn("[gateway] ProxyInventory: software_licensing ingest threw (unknown) for "
                         "agent={} — acked",
                         agent_id);
        }
    }
    // Typed app_usage via its shared seam (Wave 7 PR7.2) — byte-identical to
    // the direct ReportInventory path, independently guarded + isolated.
    if (app_usage_store_ && app_usage_store_->is_open()) {
        try {
            ingest_app_usage_report(*app_usage_store_, agent_id, *request, *response, metrics_);
        } catch (const std::exception& ex) {
            // P11: unlike the sibling blocks above, a swallowed throw here with no
            // nack lets the agent's SyncScheduler advance last_hash and go
            // hash-only for a day with nothing persisted — the nack forces a full
            // resend next cycle. Follow-up issue filed at delivery to retrofit the
            // four sibling blocks (installed_software/app_perf/device_ci/
            // software_licensing) with the same nack; do not do it here.
            response->add_need_full("app_usage");
            spdlog::warn("[gateway] ProxyInventory: app_usage ingest threw for agent={} — "
                         "nacked: {}",
                         agent_id, ex.what());
        } catch (...) {
            response->add_need_full("app_usage");
            spdlog::warn("[gateway] ProxyInventory: app_usage ingest threw (unknown) for "
                         "agent={} — nacked",
                         agent_id);
        }
    }
    // Typed fleet certificate inventory via its shared seam (slice-2 PR 2a-2a) — byte-identical
    // to the direct ReportInventory path; the generic loop above skips the source.
    if (certificate_inventory_store_ && certificate_inventory_store_->is_open()) {
        try {
            ingest_certificate_inventory_report(*certificate_inventory_store_, agent_id, *request,
                                                *response, metrics_);
        } catch (const std::exception& ex) {
            cert_ingest_metric::handle_exception(*request, *response, metrics_);
            spdlog::warn("[gateway] ProxyInventory: certificate_inventory ingest threw for "
                         "agent={} — nacked: {}",
                         agent_id, ex.what());
        } catch (...) {
            cert_ingest_metric::handle_exception(*request, *response, metrics_);
            spdlog::warn("[gateway] ProxyInventory: certificate_inventory ingest threw (unknown) "
                         "for agent={} — nacked",
                         agent_id);
        }
    }
    // Typed endpoint protection and disk encryption state (AM-12) via its shared seam —
    // byte-identical to the direct ReportInventory path; the generic loop above skips the source.
    if (protection_store_ && protection_store_->is_open()) {
        try {
            ingest_protection_report(*protection_store_, agent_id, *request, *response, metrics_);
        } catch (const std::exception& ex) {
            response->add_need_full("protection");
            spdlog::warn("[gateway] ProxyInventory: protection ingest threw for agent={} — "
                         "nacked: {}",
                         agent_id, ex.what());
        } catch (...) {
            response->add_need_full("protection");
            spdlog::warn("[gateway] ProxyInventory: protection ingest threw (unknown) for "
                         "agent={} — nacked",
                         agent_id);
        }
    }
    // The support-end date the device's OS declares (AM-48) — the same seam and the same
    // authenticated agent_id as the direct ReportInventory path.
    if (software_lifecycle_store_ && software_lifecycle_store_->is_open()) {
        try {
            ingest_os_support_report(*software_lifecycle_store_, agent_id, *request, *response,
                                     metrics_);
        } catch (const std::exception& ex) {
            response->add_need_full("os_support");
            spdlog::warn("[gateway] ProxyInventory: os_support ingest threw for agent={} — "
                         "nacked: {}",
                         agent_id, ex.what());
        } catch (...) {
            response->add_need_full("os_support");
            spdlog::warn("[gateway] ProxyInventory: os_support ingest threw (unknown) for "
                         "agent={} — nacked",
                         agent_id);
        }
    }
    response->set_received(true);
    return grpc::Status::OK;
}

// -- NotifyStreamStatus -------------------------------------------------------

grpc::Status
GatewayUpstreamServiceImpl::NotifyStreamStatus(grpc::ServerContext* context,
                                               const gw::StreamStatusNotification* request,
                                               gw::StreamStatusAck* response) {
    // ADR-1005 enforceable seam — see grpc_on_behalf_enforce.hpp.
    if (auto s = onbehalf::enforce(context); !s.ok()) return s;

    // The identifiers below are asserted by the gateway and are compared and stored as text.
    // A value with an embedded NUL cannot be stored faithfully (the database sees only its
    // prefix), so the whole notification is refused here, before any lookup, check, publish or
    // write. Only the field name is logged: the value is externally supplied.
    for (const auto& [field, value] :
         {std::pair<std::string_view, const std::string*>{"agent_id", &request->agent_id()},
          {"session_id", &request->session_id()},
          {"cluster_id", &request->cluster_id()},
          {"stream_home_id", &request->stream_home_id()}}) {
        if (value->find('\0') != std::string::npos) {
            spdlog::warn("[gateway] NotifyStreamStatus rejected: {} contains an embedded NUL",
                         field);
            return grpc::Status(grpc::StatusCode::INVALID_ARGUMENT,
                                "identifier contains an embedded NUL");
        }
    }

    const auto& agent_id = request->agent_id();
    const auto& session_id = request->session_id();

    // Verify session. The durable directory is the cross-replica truth. The local
    // map is a fallback for a missing/tombstoned row, a lost-race session (which
    // never owns a row under its own id); a CONNECTED never takes it over a row
    // that names a DIFFERENT session, and on a DEGRADED read a CONNECTED is always
    // refused (no local fallback, #5685 (ii)). The map is never consulted then.
    const bool is_connected = request->event() == gw::StreamStatusNotification::CONNECTED;
    bool session_in_directory = false;
    bool directory_names_other_session = false;
    if (gateway_route_store_) {
        auto row = gateway_route_store_->lookup_route(agent_id);
        if (!row) {
            record_route_store_failure(metrics_, "session_lookup", row.error());
            if (is_connected) {
                // HA WS-5 (#5685 (ii), ADR-2002 7f Update 2026-11-13): a CONNECTED on a
                // degraded directory read is ALWAYS refused. This replica's own session
                // map is not evidence of the current placement once a second replica can
                // supersede the session, and nothing exists to tell a one-replica
                // deployment from a two-replica one, so there is deliberately no
                // local-hint branch here. The gateway keeps a refused CONNECTED and sends
                // it again (#5695), so the cost is a delay, not a loss. Do not
                // reintroduce an acceptance for "the session this replica holds".
                if (warn_slot_due("connected_unverified")) {
                    spdlog::warn(
                        "[gateway] NotifyStreamStatus: CONNECTED for session {} (agent {}) "
                        "refused — the directory read degraded; the gateway sends the notice "
                        "again and it is accepted once the directory reads (logged at most "
                        "once per 5s; see yuzu_server_gateway_route_desync_total)",
                        onbehalf::sanitize_for_log(session_id, 64), ::yuzu::log_id_token(agent_id));
                }
                record_directory_desync(metrics_, "notify_stream_status", "connected_unverified");
                response->set_acknowledged(false);
                return grpc::Status::OK;
            }
        } else {
            const bool has_sid = row->has_value() && (*row)->session_id.has_value();
            session_in_directory = has_sid && *(*row)->session_id == session_id;
            directory_names_other_session = has_sid && !session_in_directory;
        }
    }
    if (!session_in_directory) {
        bool stale_connected = false;
        {
            std::lock_guard lock(sessions_mu_);
            auto it = gateway_sessions_.find(session_id);
            if (it == gateway_sessions_.end() || it->second != agent_id) {
                spdlog::warn("[gateway] NotifyStreamStatus: unknown session {} for agent {}",
                             onbehalf::sanitize_for_log(session_id, 64),
                             ::yuzu::log_id_token(agent_id));
                // 4.2a #8: systemic desync visibility for a replica that lost its
                // gateway_sessions_ map or never saw this session's ProxyRegister.
                record_directory_desync(metrics_, "notify_stream_status", "unknown_session");
                response->set_acknowledged(false);
                return grpc::Status::OK;
            }
            stale_connected = is_connected && directory_names_other_session &&
                              !lost_race_sessions_.contains(session_id);
        }
        if (stale_connected) {
            spdlog::warn("[gateway] NotifyStreamStatus: CONNECTED for session {} (agent {}) but "
                         "the directory names a different session — rejecting",
                         onbehalf::sanitize_for_log(session_id, 64),
                         ::yuzu::log_id_token(agent_id));
            record_directory_desync(metrics_, "notify_stream_status", "stale_connected_session");
            response->set_acknowledged(false);
            return grpc::Status::OK;
        }
    }

    switch (request->event()) {
    case gw::StreamStatusNotification::CONNECTED: {
        // PLAN item 5 (CC-03, peer finding PLAN-007): `wire_capabilities` was
        // read off the wire and dropped on the floor here — p3's advertised
        // capability set never reached the registry, so the dispatch
        // chokepoint's routed-path gateway-capability check (agent_registry.cpp)
        // had nothing to consult and every gateway session looked
        // capability-less. Record the FULL set exactly as advertised; a
        // reconnect (a fresh CONNECTED, which this branch always is —
        // `wire_capabilities` is sent with EVERY CONNECTED notification, not
        // only the first) REPLACES it, never merges.
        //
        // M1 (review finding, post-merge round): node + capabilities publish
        // through ONE call, `set_gateway_route` — they used to be two calls,
        // which both raced `send_to`/`send_to_all`'s reads on `gateway_node`
        // (a C++ data race: written under a different lock than it was read
        // under) and exposed an observable intermediate state (node set,
        // capabilities not yet replaced) that could false-deny a dispatch.
        std::vector<std::string> wire_capabilities(request->wire_capabilities().begin(),
                                                    request->wire_capabilities().end());
        // Only the replica that handled ProxyRegister holds an AgentSession;
        // a non-owning replica validated this session via the directory and
        // must not publish into (or revert) a local registry entry it lacks.
        // When the directory holds this session, publish only if it is also the
        // local one. A session the directory does not hold always reaches
        // set_gateway_route, whose rejection handles a superseded local session.
        const bool has_local_session =
            !session_in_directory || registry_.session_is(agent_id, session_id);
        // HA WS-4 #4324: stream_home_id is gateway-asserted, untrusted input
        // (see kMaxStreamHomeIdLen's comment) — bound it once, here, before
        // publishing it into the registry or the directory below. An
        // oversized value is malformed: clamp to empty (legacy/no-fence for
        // this call) rather than rejecting the whole RPC or using it
        // unbounded downstream.
        std::string stream_home_id = request->stream_home_id();
        if (stream_home_id.size() > kMaxStreamHomeIdLen) {
            record_directory_desync(metrics_, "announce_connected", "malformed_home_id");
            stream_home_id.clear();
        }
        // HA WS-4 4.3: cluster_id is gateway-asserted, untrusted input, same
        // as stream_home_id above — see kMaxClusterIdLen's comment. Clamp
        // once, here, before it reaches set_gateway_route/announce_connected
        // (Fable pre-implementation review, 4.3 plan) — it is later used as
        // a Prometheus metric label's resolution key in
        // forward_gateway_pending (server.cpp), so an unbounded value is
        // both a routing-correctness and a metrics-cardinality risk.
        std::string cluster_id = request->cluster_id();
        if (cluster_id.size() > kMaxClusterIdLen) {
            record_directory_desync(metrics_, "announce_connected", "malformed_cluster_id");
            // pr-rev finding (FortitudeEtc/Codex+Kimi, SHOULD 2): clamping
            // to EMPTY made a malformed value indistinguishable from
            // "legitimately never set" — empty resolves to the "default"
            // cluster in GatewayMgmtStubPool::resolve() (the correct
            // behavior for the real "gateway never announced one" case),
            // so an oversized/malformed cluster_id was silently routed to
            // whatever cluster "default" happens to be, contradicting
            // "never a silent fallback to the wrong cluster". Clamp to the
            // reserved kUnknownGatewayClusterLabel sentinel instead — in
            // multi-cluster mode this can never match a real configured
            // key (parse_gateway_cluster_addrs rejects it as a config
            // value, see main.cpp/gateway_mgmt_stub_pool.hpp), so it
            // resolves to the genuine unknown_cluster/unmapped_cluster_seen
            // path instead of a silent default.
            cluster_id = std::string(yuzu::server::kUnknownGatewayClusterLabel);
        }
        // #4669: a READ-ONLY, non-mutating pre-check, BEFORE publishing
        // anything — refuses EARLY (before set_gateway_route's in-memory
        // write, the PRIMARY dispatch path: `AgentSession::cluster_id`, read
        // by `send_to`/`send_to_all`) if the durable store shows THIS SAME
        // session already durably bound to a DIFFERENT cluster
        // (gateway_route_store.hpp's "AGENT<->CLUSTER AFFINITY" note). Kept
        // as a SEPARATE check rather than reordering `announce_connected`'s
        // own WRITE ahead of `set_gateway_route`, specifically so an
        // ORDINARY stale/superseded CONNECTED (a DIFFERENT session than the
        // one the row currently holds — set_gateway_route's own
        // `stale_connected_session` check below, unrelated to affinity)
        // keeps its EXISTING short-circuit shape unchanged: this pre-check
        // can only ever fire true for a SESSION-MATCHED, CLUSTER-MISMATCHED
        // row, the one case `set_gateway_route`'s own session-only check
        // cannot see. A DEGRADED read stays fail-OPEN (proceed), matching
        // every other `announce_connected`-adjacent site's per-site
        // contract (Task B) — only a DEFINITIVE conflict is fail-closed.
        // `announce_connected` (below, in its ORIGINAL position/logic)
        // remains the enforcement OF RECORD — its own guarded UPDATE
        // independently re-checks the SAME affinity atomically at write
        // time, so a mismatched cluster_id can never persist DURABLY; it can
        // only let this pre-check miss a violation the write then still
        // refuses. Gate 2 security-guardian correction (2026-09-21): this
        // is NOT bounded to a microsecond race margin — a rogue's claimed
        // placement CAN reach the in-memory dispatch registry
        // (set_gateway_route, read by send_to/send_to_all) before the
        // durable store gets a chance to refuse it. pr-rev fix (FortitudeEtc/
        // Codex+Kimi, BLOCKER, 2026-09-22): the window this describes used
        // to be open-ended — a definitive refusal on the WRITE only emitted a
        // metric+audit, never rolling back the already-published in-memory
        // entry, so it persisted with NO reconciliation until process
        // restart. The write-time branch below now calls
        // `registry_.unpublish_gateway_route` on a definitive violation,
        // closing the window down to the time between this pre-check's
        // fail-open and that write actually completing — for the ORDINARY
        // case (pre-check degrades, write succeeds and correctly refuses),
        // this is now a narrow race again, not open-ended. ONE compound case
        // remains genuinely open-ended: this pre-check AND
        // announce_connected's own write BOTH degrading simultaneously (same
        // Postgres pool) — then the write never reaches the
        // `cluster_affinity_violation` branch at all (it reports
        // `db_error`/`store_unavailable` instead), so there is nothing to
        // revert, and the rogue's placement persists for as long as BOTH
        // stay degraded. `YuzuGatewayClusterAffinityCheckDegradedDuringWrite`
        // (docs/prometheus/yuzu-alerts.yml) exists specifically to make THAT
        // compound window observable. See #4697 for the still-missing
        // regression test covering both cases.
        if (gateway_route_store_) {
            bool skip = false;
            {
                std::lock_guard lock(sessions_mu_);
                skip = lost_race_sessions_.contains(session_id);
            }
            if (!skip) {
                if (auto conflict = gateway_route_store_->has_cluster_affinity_conflict(
                        agent_id, session_id, cluster_id);
                    !conflict) {
                    // A DISTINCT op label from "announce_connected" (never
                    // conflated with it): this is a separate READ, and a
                    // pre-existing test pins the ONE write-failure increment
                    // announce_connected's OWN degraded call below produces
                    // per CONNECTED — doubling that under the same label
                    // would also make an SRE dashboard misread "one degraded
                    // write" as "two", conflating a read failure with a
                    // write failure.
                    record_route_store_failure(metrics_, "cluster_affinity_check", conflict.error());
                    // fail-OPEN (per-site contract, unchanged): fall through.
                } else if (*conflict) {
                    spdlog::warn(
                        "[gateway] NotifyStreamStatus: CONNECTED for agent {} (session {}) "
                        "claims cluster_id '{}', which differs from this agent's already-bound "
                        "cluster affinity — REFUSING as a likely cross-cluster identity claim "
                        "(#4669), not publishing this placement anywhere",
                        ::yuzu::log_id_token(agent_id), ::yuzu::log_key_token(session_id),
                        onbehalf::sanitize_for_log(cluster_id, 64));
                    record_directory_desync(metrics_, "announce_connected",
                                            "cluster_affinity_violation");
                    if (audit_store_ && audit_store_->is_open()) {
                        AuditEvent ev;
                        ev.timestamp = std::chrono::duration_cast<std::chrono::seconds>(
                                           std::chrono::system_clock::now().time_since_epoch())
                                           .count();
                        ev.principal = "gateway_cluster:" + cluster_id;
                        ev.principal_role = "gateway";
                        ev.action = "gateway.cluster_affinity_violation";
                        ev.target_type = "agent";
                        ev.target_id = agent_id;
                        ev.detail = std::string("session=")
                                        .append(session_id)
                                        .append(" claimed_cluster_id=")
                                        .append(cluster_id)
                                        .append(" detected_at=pre_check");
                        ev.result = "failure";
                        if (!audit_store_->log(ev))
                            signal_grpc_audit_failed(context);
                    }
                    response->set_acknowledged(false);
                    return grpc::Status::OK;
                }
            }
        }
        // HA WS-4 4.4 post-build adversarial review (PR #4636 FortitudeEtc,
        // BLOCKER 2): the session check just above (gateway_sessions_) only
        // proves `session_id` is SOME live entry for this agent — multiple
        // sessions can coexist there until each is individually torn down by
        // its own DISCONNECTED — not that it is the CURRENT one. Without this
        // check, set_gateway_route would publish a delayed/superseded
        // session's placement over a genuinely newer registration's, ahead of
        // the durable store even getting a chance to reject the corresponding
        // announce_connected write below. A `false` return means a different,
        // now-current session is installed for this agent — reject this
        // CONNECTED outright rather than publishing a stale route or
        // continuing to the (now-meaningless) announce_connected write.
        if (has_local_session &&
            !registry_.set_gateway_route(agent_id, session_id, request->gateway_node(),
                                         std::move(wire_capabilities), stream_home_id,
                                         cluster_id)) {
            spdlog::warn("[gateway] NotifyStreamStatus: CONNECTED for session {} (agent {}) is "
                        "no longer the currently-installed session — rejecting the publish "
                        "rather than clobbering a newer registration's placement",
                        ::yuzu::log_key_token(session_id), ::yuzu::log_id_token(agent_id));
            record_directory_desync(metrics_, "notify_stream_status", "stale_connected_session");
            response->set_acknowledged(false);
            return grpc::Status::OK;
        }
        // HA WS-5 #5685 follow-up: the arrival mirror. This runs on whichever replica receives the
        // CONNECTED (it need not own the session), and drops plugin lists other sessions of this
        // agent published: hygiene, since a plugin-absence verdict is confirmed against the
        // directory row and no longer depends on this write. It runs BEFORE
        // announce_connected, so a CONNECTED the durable write then refuses has still
        // cleared them (fail-open only: the agent reads as unknown). It is skipped for a session
        // recorded as having LOST its register_fresh epoch race: the durable row belongs to a
        // NEWER session, and this session's id would make `session_id <> $2` delete THAT
        // session's published list.
        bool lost_race_session = false;
        {
            std::lock_guard lock(sessions_mu_);
            lost_race_session = lost_race_sessions_.contains(session_id);
        }
        if (!lost_race_session)
            mirror_arrival_to_presence(
                heartbeat_ingestion_ ? heartbeat_ingestion_->offline_endpoint_store() : nullptr,
                agent_id, session_id);
        // HA WS-4 4.1: mirror the same CONNECTED fact into the durable,
        // cross-replica routing directory (gateway_route_store.hpp). As of
        // 4.2b Task C the directory IS read for dispatch (fallback-only, on a
        // local-registry miss). announce_connected nonetheless stays fail-OPEN
        // deliberately (Task B per-site contract) — this NotifyStreamStatus
        // CONNECTED is itself a droppable gen_server:cast on the gateway side
        // (the erlang caller does not block on it), and registry_.set_gateway_route
        // just above has ALREADY published the in-memory route — failing this
        // RPC now would split the two (memory says connected, directory does
        // not) and risk a routing black hole for no correctness gain. The
        // reader's `routable` trust predicate, not this write, is the integrity
        // backstop. #4669: the exceptions are `cluster_affinity_violation` and
        // (#5683) `session_held_by_other_agent`, both fail-closed arms
        // below. They differ in how they are reached. For the AFFINITY arm the
        // #4669 pre-check ABOVE has already refused the common case, so
        // reaching it HERE is only the narrow race window that comment
        // describes (that race's accepted cost: `set_gateway_route` has already
        // run by then; see the pre-check's own comment). The pre-check does NOT
        // look at session ownership, so for `session_held_by_other_agent` the
        // refused no-row fallback insert is the ORDINARY outcome, not a race:
        // that arm reverts the placement itself (`unpublish_gateway_route`).
        if (gateway_route_store_) {
            // 4.2a #8: a session recorded in lost_race_sessions_ lost its
            // register_fresh epoch race — the durable row already belongs to
            // a NEWER connection, so calling announce_connected here would
            // only report matched=false and pollute the desync counter with
            // an expected, benign race loss (see record_directory_desync's
            // header comment). Skip the directory write entirely; registry_
            // .set_gateway_route above is unaffected (legacy in-memory
            // routing is not gated on the epoch race).
            bool skip_announce = false;
            {
                std::lock_guard lock(sessions_mu_);
                skip_announce = lost_race_sessions_.contains(session_id);
            }
            if (skip_announce) {
                spdlog::debug("[gateway] NotifyStreamStatus CONNECTED: session {} lost its "
                             "register_fresh epoch race — skipping directory announce_connected",
                             ::yuzu::log_key_token(session_id));
            } else if (auto res = gateway_route_store_->announce_connected(
                           agent_id, session_id, cluster_id, request->gateway_node(),
                           kGatewayRouteLeaseTtlSecs, stream_home_id);
                       !res) {
                record_route_store_failure(metrics_, "announce_connected", res.error());
            } else if (res->cluster_affinity_violation) {
                // Gate 4 consistency-auditor SHOULD (2026-09-21): this is the
                // SECOND of the two `cluster_affinity_violation` detection
                // sites (the pre-check above catches the common case; this
                // one is reached only in the narrow race window that
                // pre-check's own comment describes — a definitive conflict
                // the pre-check missed, e.g. on a degraded read). The pre-
                // check site emits BOTH the metric and an AuditEvent; before
                // this fix, this site emitted only the metric, so an operator
                // correlating the desync counter against the audit log could
                // see an increment here with no matching audit row. Emit the
                // same audit event here too — best-effort, matching the
                // pre-check site's pattern, since `set_gateway_route` has
                // already run by this point (the pre-check's own "accepted
                // cost" for this race) and this audit row is the only
                // durable record of which agent/session/cluster hit it.
                record_directory_desync(metrics_, "announce_connected", "cluster_affinity_violation");
                // pr-rev finding (FortitudeEtc/Codex+Kimi, BLOCKER, 2026-09-22,
                // empirically confirmed): this is a DEFINITIVE violation --
                // the durable store correctly refused to record the claimed
                // placement -- but `registry_.set_gateway_route` ABOVE (this
                // same call sequence, before this write ran) already
                // published it to the in-memory dispatch registry that
                // send_to/send_to_all actually read. Without this call, the
                // rogue's cluster_id/gateway_node/wire_capabilities/
                // stream_home_id would persist as the LIVE in-memory dispatch
                // target indefinitely, with no reconciliation ever bringing
                // it back in line with the durable (correctly-refused) state
                // -- a degraded pre-check read followed by a successful,
                // definitively-refused write left the rogue's placement live.
                // Revert exactly what that publish just installed for THIS
                // session; a `false` return means the session was already
                // superseded by something newer in the interim, in which
                // case there is nothing of THIS call's to revert (the newer
                // publish is not touched).
                if (has_local_session &&
                    !registry_.unpublish_gateway_route(agent_id, session_id)) {
                    spdlog::debug(
                        "[gateway] NotifyStreamStatus: cluster_affinity_violation revert "
                        "no-op for agent {} session {} — session already superseded",
                        ::yuzu::log_id_token(agent_id), ::yuzu::log_key_token(session_id));
                }
                if (audit_store_ && audit_store_->is_open()) {
                    AuditEvent ev;
                    ev.timestamp = std::chrono::duration_cast<std::chrono::seconds>(
                                       std::chrono::system_clock::now().time_since_epoch())
                                       .count();
                    ev.principal = "gateway_cluster:" + cluster_id;
                    ev.principal_role = "gateway";
                    ev.action = "gateway.cluster_affinity_violation";
                    ev.target_type = "agent";
                    ev.target_id = agent_id;
                    ev.detail = std::string("session=")
                                    .append(session_id)
                                    .append(" claimed_cluster_id=")
                                    .append(cluster_id)
                                    .append(" detected_at=announce_connected_write");
                    ev.result = "failure";
                    if (!audit_store_->log(ev))
                        signal_grpc_audit_failed(context);
                }
            } else if (res->session_held_by_other_agent) {
                // #5683: the unique session index refused the fallback INSERT:
                // another agent's row holds this id. Same shape as the affinity
                // branch above: set_gateway_route already published the
                // placement in memory, so revert it, and leave a best-effort
                // audit row.
                //
                // Scope: this arm fires only when the presenting agent has NO
                // directory row (the fallback insert is what the unique index
                // refuses). An agent that still has a row, including a
                // tombstone, is not covered: its CONNECTED lands as
                // session_mismatch and does not unpublish (the tombstoned-victim
                // residual recorded in ADR-2002 7f "Still open", #5685 area).
                spdlog::warn("[gateway] NotifyStreamStatus: CONNECTED for agent {} presents "
                             "session {} that another agent's route already holds (#5683) — "
                             "refusing, not publishing this placement",
                             ::yuzu::log_id_token(agent_id), ::yuzu::log_key_token(session_id));
                record_directory_desync(metrics_, "announce_connected",
                                        "session_held_by_other_agent");
                if (has_local_session && !registry_.unpublish_gateway_route(agent_id, session_id)) {
                    spdlog::debug("[gateway] NotifyStreamStatus: session_held_by_other_agent "
                                  "revert no-op for agent {} session {} — session already "
                                  "superseded",
                                  ::yuzu::log_id_token(agent_id), ::yuzu::log_key_token(session_id));
                }
                if (audit_store_ && audit_store_->is_open()) {
                    AuditEvent ev;
                    ev.timestamp = std::chrono::duration_cast<std::chrono::seconds>(
                                       std::chrono::system_clock::now().time_since_epoch())
                                       .count();
                    ev.principal = "gateway_cluster:" + cluster_id;
                    ev.principal_role = "gateway";
                    ev.action = "gateway.session_held_by_other_agent";
                    ev.target_type = "agent";
                    ev.target_id = agent_id;
                    // The presented id may be another agent's LIVE session: never
                    // written into the audit row.
                    ev.detail = "detected_at=announce_connected_write";
                    ev.result = "failure";
                    if (!audit_store_->log(ev))
                        signal_grpc_audit_failed(context);
                }
                // Refused, so say so: not acknowledged, and return before the
                // common tail logs "stream CONNECTED" for a stream we just
                // refused (mirrors the pre-check affinity refusal above). The
                // sibling cluster_affinity_violation arm is #5977's scope.
                response->set_acknowledged(false);
                return grpc::Status::OK;
            } else if (!res->matched) {
                record_directory_desync(metrics_, "announce_connected", "session_mismatch");
            }
        }
        // HA WS-4 4.3 (Fable pre-implementation review, finding 3): in
        // multi-cluster mode (known_gateway_clusters_ set), warn once per
        // unmapped cluster_id so an operator learns a session accepted with
        // an unroutable cluster BEFORE the first dispatch to it silently
        // drops, rather than only from the drop itself. nullptr
        // (single-cluster mode, the default) skips this entirely — every
        // cluster_id resolves to the legacy stub regardless of its value.
        if (known_gateway_clusters_ && !cluster_id.empty() &&
            !known_gateway_clusters_->contains(cluster_id)) {
            bool first_warning = false;
            bool cap_reached_transition = false;
            {
                std::lock_guard lock(unmapped_clusters_warned_mu_);
                // sre Gate 3: unmapped_clusters_warned_ is per-entry bounded
                // (kMaxClusterIdLen) but was previously unbounded in COUNT — a
                // session cycling through many distinct malformed/misconfigured
                // cluster_id values grew it indefinitely. Capped the entry
                // count (below kMaxUnmappedClustersWarned).
                //
                // unhappy-path Gate 4 finding (UP-6): the FIRST version of this
                // cap fix bounded memory correctly but let LOGGING degrade to
                // unbounded — past the cap, every occurrence of any distinct
                // id not already in the set re-warned (never inserted, so
                // "first" every time). A gateway peer already past the
                // mgmt-plane's mTLS+peer-pin auth (#1422) but varying its
                // announced cluster_id across reconnects — compromised,
                // misconfigured, or simply buggy — could still drive an
                // unbounded per-connect WARN rate (a log/disk-pressure DoS,
                // distinct from the memory growth the cap already fixed).
                // Fixed: past the cap, do NOT log per-occurrence at all — only
                // the metric below (unconditional, every occurrence) keeps
                // counting. `cap_reached_transition` fires the ONE explicit
                // "we've stopped logging individually" notice, exactly once,
                // at the moment the cap is first reached.
                if (unmapped_clusters_warned_.size() >= kMaxUnmappedClustersWarned) {
                    first_warning = false;
                } else {
                    auto [_, inserted] = unmapped_clusters_warned_.insert(cluster_id);
                    first_warning = inserted;
                    cap_reached_transition =
                        inserted && unmapped_clusters_warned_.size() == kMaxUnmappedClustersWarned;
                }
            }
            if (first_warning) {
                spdlog::warn("[gateway] Agent {} connected announcing cluster_id '{}', which is "
                             "not in --gateway-cluster-addr's configured map — commands for this "
                             "agent (and any other agent on this cluster) will be dropped as "
                             "unknown_cluster until it is added",
                             ::yuzu::log_id_token(agent_id),
                             onbehalf::sanitize_for_log(cluster_id, 64));
            }
            if (cap_reached_transition) {
                spdlog::warn("[gateway] unmapped cluster_id tracking reached its cap ({} "
                             "distinct ids) — further distinct unmapped cluster_id values will "
                             "still be counted (yuzu_server_gateway_forward_total{{status="
                             "\"unmapped_cluster_seen\"}}) but no longer individually logged",
                             kMaxUnmappedClustersWarned);
            }
            if (metrics_) {
                metrics_->counter("yuzu_server_gateway_forward_total",
                                  {{"cluster_id", std::string(yuzu::server::kUnknownGatewayClusterLabel)},
                                   {"status", "unmapped_cluster_seen"}})
                    .increment();
            }
        }
        spdlog::info("[gateway] Agent {} stream CONNECTED at gateway node '{}' ({} wire "
                     "capabilit{})",
                     ::yuzu::log_id_token(agent_id),
                     onbehalf::sanitize_for_log(request->gateway_node(), 64),
                     request->wire_capabilities_size(),
                     request->wire_capabilities_size() == 1 ? "y" : "ies");
        break;
    }

    case gw::StreamStatusNotification::DISCONNECTED: {
        // HA WS-4 #4324: stream_home_id is gateway-asserted, untrusted input
        // — bound it once, here, before the fence comparison and everything
        // downstream in this branch reuses the (possibly-clamped) value.
        std::string stream_home_id = request->stream_home_id();
        if (stream_home_id.size() > kMaxStreamHomeIdLen) {
            record_directory_desync(metrics_, "deregister", "malformed_home_id");
            stream_home_id.clear();
        }

        // HA WS-4 #4324 — the per-home stream-generation fence. Resolved
        // ONCE, HERE, before ANY of the three DISCONNECTED effects below
        // (registry clear_stream_if_session/remove_agent_if_session, the
        // durable directory deregister, and the gateway_sessions_/
        // lost_race_sessions_ erase) run. This is a design-review-mandated
        // structural fix, not a style choice: fencing only a SUBSET of the
        // three (e.g. the registry+store writes but not the session-map
        // erase) is WORSE than the pre-#4324 unfenced behavior — a stale
        // DISCONNECTED(home1) for a session re-homed to home2 would then
        // correctly no-op the registry/store teardown, but STILL erase
        // gateway_sessions_[session_id], so the very NEXT genuine
        // notification for that live re-homed session (its real
        // DISCONNECTED, or a CONNECTED) fails this handler's own "Verify
        // session" gate above as `unknown_session` — the live session can
        // never again be torn down by its own real events, a stale-
        // placement trap bounded only by the 90s lease TTL, plus an
        // unknown_session desync storm. So: proceed with all three, or skip
        // all three — never split them.
        //
        // `stored_home` is `nullopt` when the registry has no session
        // matching (agent_id, session_id) AT ALL (already gone via an
        // earlier disconnect, or this session_id belongs to a different
        // agent/was superseded) — that case has nothing for THIS fence to
        // protect and is already handled correctly and independently by the
        // legacy session_id guards below (clear_stream_if_session/
        // remove_agent_if_session/deregister's own session-scoped
        // predicate). Only a MATCHING session_id with a DIFFERING home id is
        // this fence's concern.
        if (auto stored_home = registry_.gateway_stream_home_id(agent_id, session_id);
            stored_home.has_value()) {
            // Mirrors gateway_route_store.cpp's deregister predicate
            // byte-for-byte (`stream_home_id IS NULL OR stream_home_id = $3`)
            // — never diverge the two: an EMPTY stored home ADMITS ANY
            // incoming value, stamped or not.
            //
            // PREDICATE FIX (PR #4492 review, HIGH): the prior form also
            // required `stream_home_id.empty()` on the incoming side for the
            // empty-stored branch to admit. A stored-empty home never
            // represents a live placement worth protecting — under the
            // single-producer invariant it means ONLY "this session's own
            // CONNECTED (which calls set_gateway_route) hasn't run yet" or
            // "legacy, never stamped." The gateway dispatches CONNECTED and
            // DISCONNECTED as two independently `spawn_monitor`'d RPC
            // workers with NO ordering guarantee between them, so an
            // ordinary (no re-home) DISCONNECTED can reach this handler
            // BEFORE its own paired CONNECTED — the old both-empty
            // requirement misclassified that stamped-but-legitimate
            // DISCONNECTED as `stale_home`, skipped all three teardown
            // effects, and let the delayed CONNECTED publish a route for an
            // already-dead stream (a regression vs. the pre-#4324 unfenced
            // behavior, where the same reordering self-corrected).
            const bool home_matches = stored_home->empty() || (*stored_home == stream_home_id);
            if (!home_matches) {
                record_directory_desync(metrics_, "deregister", "stale_home");
                response->set_acknowledged(true);
                return grpc::Status::OK;
            }
        }

        // `clear_stream_if_session` also clears the advertised-capability set
        // (agent_registry.cpp) — a session whose stream is gone has nothing
        // live to route a dispatch-tagged command through, so no separate
        // clear call is needed here.
        registry_.clear_stream_if_session(agent_id, session_id);
        const bool removed_current_session =
            registry_.remove_agent_if_session(agent_id, session_id);
        // Parity with the direct path's evict_pushed (agent_service_impl.cpp), but
        // gated: a gateway DISCONNECTED can be stale/reordered (#4324 fence above).
        // Before the presence DB write so no DB wait sits between the registry
        // decision and the evict. Residual: an S2 that pushed in that gap loses
        // its slot until its next heartbeat re-pushes (same on the direct path).
        if (removed_current_session && fleet_topology_store_)
            fleet_topology_store_->evict_pushed(agent_id);
        // HA WS-4 4.1: mirror the DISCONNECTED fact into the durable routing
        // directory too — session-guarded (gateway_route_store.hpp), so a
        // DIFFERENT, superseded session's DISCONNECTED can't tear down a newer
        // re-home. A SAME-session late DISCONNECTED is now ALSO fenced — see
        // the #4324 fence resolved at the top of this branch, above, which
        // covers this write (via the passed-through `stream_home_id`), the
        // legacy in-memory teardown just above, AND the session-map erase
        // below — CLOSED under today's shipped-gateway single-producer
        // invariant, was #4246 #4 / #4324 (see gateway_route_store.hpp's
        // "SCOPE OF CLOSED" note: the fence is check-then-act, not atomic
        // with these effects, which is safe only because no producer of a
        // genuinely concurrent same-session CONNECTED exists today — 4.3/4.4
        // must close that gap before live re-home ships). Task B (4.2b): fail-OPEN,
        // deliberately — a degraded tombstone write here leaves a stale row
        // behind, but that row is bounded by the 90s lease TTL regardless
        // (kGatewayRouteLeaseTtlSecs): once the lease expires, a future
        // routable-aware reader (`lookup_routes`' `routable` computation)
        // already treats it as not-routable without needing the tombstone,
        // and `reap_stale_routes` eventually cleans it up. Failing the
        // registry cleanup above over this would be a needless correctness
        // regression for no equivalent safety gain.
        bool store_removed = false;
        if (gateway_route_store_) {
            if (auto res = gateway_route_store_->deregister(agent_id, session_id, stream_home_id);
                !res) {
                record_route_store_failure(metrics_, "deregister", res.error());
            } else if (!res->removed) {
                record_directory_desync(metrics_, "deregister", "session_mismatch");
            } else {
                store_removed = true;
            }
        }
        // HA WS-5 (ADR-2002 §7a) + #5678: session-guarded presence CLEAR (row kept
        // for the offline roster) via the shared helper. Gated on
        // `removed_current_session` (this replica held the session) OR
        // `store_removed` (this session owned the gateway directory entry — a
        // non-owning replica removes no local session, so that is its only
        // proof). An ungated clear could drop a LIVE agent from presence on a
        // reconnect. `store_removed` proves directory ownership, NOT the
        // absence of a newer DIRECT local session: a gateway-S1 -> direct-S2
        // re-home followed by a late DISCONNECTED(S1) can clear the row's S1
        // before S2's first heartbeat. Under-inclusion only, bounded by one
        // heartbeat interval (the next heartbeat re-writes S2), dispatch-inert,
        // and inherited unchanged from the #5694 delete gate.
        mirror_departure_to_presence(
            removed_current_session || store_removed,
            heartbeat_ingestion_ ? heartbeat_ingestion_->offline_endpoint_store() : nullptr,
            agent_id, session_id);
        {
            std::lock_guard lock(sessions_mu_);
            gateway_sessions_.erase(session_id);
            lost_race_sessions_.erase(session_id);
        }
        spdlog::info("[gateway] Agent {} stream DISCONNECTED at gateway node '{}'",
                     ::yuzu::log_id_token(agent_id),
                     onbehalf::sanitize_for_log(request->gateway_node(), 64));
        break;
    }

    default:
        spdlog::warn("[gateway] NotifyStreamStatus: unknown event {} for agent {}",
                     static_cast<int>(request->event()), ::yuzu::log_id_token(agent_id));
        response->set_acknowledged(false);
        return grpc::Status::OK;
    }

    response->set_acknowledged(true);
    return grpc::Status::OK;
}

// -- ForwardGuardianMessage ---------------------------------------------------

grpc::Status
GatewayUpstreamServiceImpl::ForwardGuardianMessage(grpc::ServerContext* context,
                                                   const gw::ForwardGuardianRequest* request,
                                                   gw::ForwardGuardianAck* response) {
    // ADR-1005 enforceable seam — see grpc_on_behalf_enforce.hpp.
    if (auto s = onbehalf::enforce(context); !s.ok()) return s;

    const auto& agent_id = request->agent_id();

    // agent_id is gateway-asserted (the gateway stamps the agent's bound
    // Subscribe-stream identity, not a value from the frame). Do a cheap
    // diagnostic lookup, but LOG-AND-ACCEPT on a miss rather than reject: the
    // registry's gateway view is populated by best-effort NotifyStreamStatus
    // (dropped while the upstream circuit is open), so a strict "must be
    // registered" gate would silently lose real drift events during exactly
    // the reconnect storms Guardian most needs to report. Accept matches the
    // best-effort durability posture (durable buffering is Guardian A3). Debug
    // level so the happy path (agent always registered via ProxyRegister) does
    // not spam logs at fleet scale.
    if (!registry_.get_session(agent_id)) {
        spdlog::debug("[gateway] ForwardGuardianMessage: agent {} not in registry "
                      "(accepting anyway — best-effort)",
                      ::yuzu::log_id_token(agent_id));
    }

    const auto& resp = request->response();
    // The answer is decided in ONE place (the single return below). `acknowledged=false` is the
    // gateway's counted retry, so it is sent ONLY for a fault no device can cause (a store or pool
    // failure, no store wired): a frame a device can make unstorable is acknowledged, or the
    // device could keep the gateway retrying it. No gRPC error status is ever returned for the
    // frame, INVALID_ARGUMENT included (docs/yuzu-guardian-design-v1.1.md 7.4).
    bool acknowledged = true;
    const char* answer = kGuardianAnswerAcknowledged;
    if (resp.plugin() != "__guard__" || !resp.command_id().empty()) {
        // Defence-in-depth: the gateway only forwards UNSOLICITED "__guard__" events
        // (no command_id) here; a mislabelled frame, or a SOLICITED reply that should
        // have gone through normal command correlation (command_id set — H2 / #1209),
        // must not be ingested as a Guardian event. Drop it (still ack — we consumed
        // the RPC). A solicited reply reaching this path is a gateway routing bug.
        spdlog::warn("[gateway] ForwardGuardianMessage: not an unsolicited guardian event "
                     "(plugin='{}', command_id='{}') from agent {} — dropping",
                     ::yuzu::log_id_token(resp.plugin()), ::yuzu::log_id_token(resp.command_id()),
                     ::yuzu::log_id_token(agent_id));
        answer = kGuardianAnswerAcknowledgedRefused;
    } else if (guaranteed_state_store_) {
        // Shared one-true-path ingest (same fn the direct Subscribe loop uses).
        // No `default:` on purpose, so -Wswitch flags a new GuardianIngestOutcome enumerator here.
        // An out-of-range value falls through with the initial `acknowledged = true`, the safe
        // direction: it never starts a retry loop.
        switch (ingest_guardian_response(*guaranteed_state_store_, agent_id, resp,
                                         blast_radius_detector_, dex_alert_router_, metrics_)) {
        case GuardianIngestOutcome::Stored:
        case GuardianIngestOutcome::Redelivered:
            break;
        case GuardianIngestOutcome::Conflict:
        case GuardianIngestOutcome::Refused:
        case GuardianIngestOutcome::Ignored:
            answer = kGuardianAnswerAcknowledgedRefused;
            break;
        case GuardianIngestOutcome::StoreFault:
            acknowledged = false;
            answer = kGuardianAnswerStoreFault;
            break;
        }
    } else {
        spdlog::warn("[gateway] ForwardGuardianMessage: no guaranteed-state store wired — "
                     "not acknowledging the event from agent {}",
                     ::yuzu::log_id_token(agent_id));
        acknowledged = false;
        answer = kGuardianAnswerNoStore;
    }

    if (metrics_) {
        try { // best-effort: never propagate onto the gRPC thread (no catch-all above it)
            metrics_->counter(kGuardianForwardAnswersMetric, {{"result", answer}}).increment();
        } catch (...) {
        }
    }
    response->set_acknowledged(acknowledged);
    return grpc::Status::OK;
}

void preseed_guardian_forward_answers_metric(yuzu::MetricsRegistry& metrics) {
    for (const char* answer : kGuardianForwardAnswers)
        metrics.counter(kGuardianForwardAnswersMetric, {{"result", answer}});
}

// -- session_count ------------------------------------------------------------

std::size_t GatewayUpstreamServiceImpl::session_count() const {
    std::lock_guard lock(sessions_mu_);
    return gateway_sessions_.size();
}

} // namespace yuzu::server::detail
