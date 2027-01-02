#pragma once

/// @file agent_service_impl.hpp
/// gRPC AgentService implementation: Register, Heartbeat, Subscribe, OTA updates.

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <fstream>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include <grpcpp/grpcpp.h>
#include <nlohmann/json.hpp>
#include <spdlog/spdlog.h>

#include <yuzu/metrics.hpp>
#include <yuzu/server/auth_types.hpp>
#include <yuzu/server/auto_approve.hpp>
#include "agent.grpc.pb.h"
#include "agent_registry.hpp"
#include "agent_reregistration_gate.hpp"
#include "bounded_audit_budget.hpp"
#include "cert_issuance_source.hpp"
#include "event_bus.hpp"
#include "ota_transfer_watchdog.hpp"
#include "ota_total_admission.hpp"
#include "principal_quota.hpp"
#include "rate_limiter.hpp"
#include "gateway_delivery_failure.hpp"
#include "response_frame_budget.hpp"
#include "response_ingest_gate.hpp"
#include "response_provenance.hpp"
#include "rundown_gate.hpp"
#include "unverified_frame_registry.hpp"

namespace yuzu::server::auth {
class AuthManager;
}

namespace yuzu::server {

/// The closed `reason` label set of `yuzu_register_invalid_agent_id_total`. Register and
/// ProxyRegister emit exactly these four (the latter with an extra `source="gateway_proxy"`
/// label); ServerImpl pre-seeds every combination to 0 from this one list.
inline constexpr std::array<const char*, 4> kRegisterInvalidAgentIdReasons = {
    "length", "nul", "control", "charset"};

/// Describe `yuzu_register_invalid_agent_id_total` and create every closed-set series at 0
/// (the direct Register series carries only `reason`; the gateway path adds
/// source="gateway_proxy"), per docs/observability-conventions.md so absent() alerts stay
/// meaningful. ServerImpl calls this once at construction; the unit test calls the same function.
inline void seed_register_invalid_agent_id_series(yuzu::MetricsRegistry& metrics) {
    metrics.describe("yuzu_register_invalid_agent_id_total",
                     "Register/ProxyRegister requests refused because of the shape of "
                     "the agent id (reason: length/nul/control/charset; source "
                     "gateway_proxy for the gateway path)",
                     "counter");
    for (auto reason : kRegisterInvalidAgentIdReasons) {
        metrics.counter("yuzu_register_invalid_agent_id_total", {{"reason", reason}});
        metrics.counter("yuzu_register_invalid_agent_id_total",
                        {{"reason", reason}, {"source", "gateway_proxy"}});
    }
}

// Forward declarations to avoid pulling in full store headers
class ResponseStore;
class ForensicsPluginSet; // #4990 (response_tier_filter.hpp)
class TagStore;
class AnalyticsEventStore;
class AuditStore;
class ManagementGroupStore;
class NotificationStore;
class WebhookStore;
class OffloadTargetStore;
class InventoryStore;
class SoftwareInventoryStore;
class AppPerfDailyStore;
class DeviceInventoryStore;
class SoftwareLicensingStore;
class AppUsageStore;
class CertificateInventoryStore;
class ProtectionStore;
class SoftwareLifecycleStore;
class UpdateRegistry;
class ExecutionTracker;
class DispatchRecordLatch; // dispatch_record_policy.hpp (#4990)
class FleetTopologyStore;
class HeartbeatIngestion;
class GuaranteedStateStore;
class BlastRadiusDetector;
class DexAlertRouter;
struct UpdatePackage;
struct StoredResponse;
struct AnalyticsEvent;
enum class Severity;
} // namespace yuzu::server

namespace yuzu::server::detail {

namespace pb = ::yuzu::agent::v1;

class AgentServiceImpl : public pb::AgentService::Service {
public:
    AgentServiceImpl(AgentRegistry& registry, EventBus& bus, bool require_client_identity,
                     auth::AuthManager& auth_mgr, auth::AutoApproveEngine& auto_approve,
                     yuzu::MetricsRegistry& metrics, bool gateway_mode = false,
                     UpdateRegistry* update_registry = nullptr);

    void set_update_registry(UpdateRegistry* reg) { update_registry_ = reg; }

    /// Bounds on the agent OTA pull path (issue #913 + #911). Defaults are the
    /// SHIPPED defaults, not placeholders: the path is bounded even when an
    /// operator configures nothing and when a test constructs this service
    /// without calling the setter below.
    ///
    /// The CONCURRENCY cap is the primary defence and the rate bucket is
    /// deliberately loose. #913's attack is N parallel streams, which a
    /// per-peer semaphore stops exactly; a tight bucket would instead meter
    /// RETRIES, which is what produced the lockout pathologies recorded on
    /// #934 (7.5h) and #941 (75min). At capacity 20 / refill 1-per-minute a
    /// flapping mobile agent reconnecting five times spends five tokens and
    /// recovers them in five minutes, so neither lockout is reachable.
    struct OtaBoundConfig {
        int max_concurrent_per_peer{2};
        double rate_capacity{20.0};
        double rate_refill_per_min{1.0};
        /// Whole-transfer bound, enforced by cancelling the RPC from the
        /// watchdog thread — the only thing that unblocks a `ServerWriter::Write`
        /// stalled on a zero receive window (#911 UP-101).
        std::chrono::seconds transfer_deadline{900};
        /// Per-chunk bound. Catches the slow-drip peer, whose every Write
        /// completes but slowly, before the whole-transfer deadline would.
        std::chrono::seconds chunk_stall_deadline{30};
        /// #935: the admission key falls back to peer IP when no client
        /// certificate is presented, so the key space is attacker-influenced
        /// and MUST be capped.
        ///
        /// FLOOR, deliberately: a value below `kMinPeersTracked` is clamped up.
        /// Setting it near or below the live peer count does not merely shrink a
        /// cache — every insert then evicts, and `locate_locked` mints a FULL
        /// burst for the re-inserted key, so the rate dimension silently stops
        /// limiting anything (at 1 it is off entirely). A cap that disables the
        /// limiter it exists to protect is worse than no cap.
        std::size_t max_peers_tracked{50000};

        /// Server-wide ceiling on concurrent transfers across ALL peers. The
        /// per-peer cap bounds one identity; where the identity gate is inert the
        /// key falls back to source IP, so that bound scales with the caller's
        /// address space. This one does not.
        int max_concurrent_total{64};

        /// Percentage of `max_concurrent_total` reserved for CERTIFICATE-keyed
        /// peers. A flat shared ceiling is itself exhaustible: a handful of source
        /// addresses holding slow transfers to the transfer deadline can occupy
        /// every slot and deny the fleet — cheaper than the address-space scaling
        /// the flat cap was added to prevent. IP-keyed peers may therefore occupy
        /// at most `(100 - this)%` of the cap; enrolled peers may use all of it,
        /// so an unauthenticated flood cannot starve an enrolled fleet.
        int cert_reserve_pct{50};
    };

    /// Reconfigure the OTA bounds. SET BEFORE TRAFFIC — call it before
    /// `BuildAndStart`, which is what every current caller does.
    ///
    /// The QUOTA half is safe at any time: `PrincipalQuota::set_config`
    /// reconfigures in place under its own mutex and never replaces the object, so
    /// an in-flight `DownloadUpdate` holding a `QuotaSlot` keeps a valid owner. (An
    /// earlier revision rebuilt the quota through a `unique_ptr`, orphaning exactly
    /// that back-pointer — a use-after-free that only the absence of a mid-flight
    /// caller kept unreachable.)
    ///
    /// `ota_cfg_` ITSELF IS NOT. It is a plain struct with no synchronisation, and
    /// the handler reads `chunk_stall_deadline` once per chunk and
    /// `transfer_deadline` once per transfer. A concurrent write is a data race, so
    /// an earlier version of this comment ("safe to call at any time") was an
    /// invitation to write one. Making it safe means an atomic snapshot or a
    /// seqlock, which is unwarranted while no runtime caller exists — but a future
    /// caller must add it rather than trust this comment.
    void set_ota_bound_config(const OtaBoundConfig& cfg);

    /// #416: require a POSITIVE peer identity on the two agent-initiated OTA
    /// RPCs, and bind the client-supplied `agent_id` to the certificate.
    ///
    /// Gated on the LISTENER being strict (`tls_enabled && !using_default_agent_certs`),
    /// NOT on `require_client_identity_`. The two differ exactly where it matters:
    /// on default agent certs the listener deliberately relaxes to
    /// request-but-do-not-require so an unenrolled agent can bootstrap
    /// (see server.cpp's agent-listener credential block), while
    /// `require_client_identity_` is `tls_enabled && !tls_ca_cert.empty()` and is
    /// TRUE there. Gating on the latter would reject every bootstrapping agent's
    /// OTA pull. Default false = inert, which is also what a plain-TLS or
    /// no-TLS deployment gets.
    void set_require_positive_ota_identity(bool v) { require_positive_ota_identity_ = v; }
    /// #1128: operator-declared multi-egress NAT/proxy CIDRs for the NAT-aware
    /// Subscribe binding relaxation. Empty (default) keeps strict exact-match.
    void set_trusted_nat_cidrs(std::vector<std::string> cidrs) {
        trusted_nat_cidrs_ = std::move(cidrs);
    }
    /// #1128 / gov UP-2: opt-in to the mTLS-identity NAT accommodation. Default
    /// false; only safe with per-agent client certs (see Config doc).
    void set_nat_trust_mtls_identity(bool enabled) { nat_trust_mtls_identity_ = enabled; }
    void set_response_store(ResponseStore* store) { response_store_ = store; }
    /// Admission bound on response-frame ingest (response_ingest_gate.hpp): at most this many
    /// frames, direct and gateway, run their store/tracker writes at once; the others wait on
    /// their reading thread (backpressure), never dropped. 0 = unbounded. Set at boot.
    void set_response_ingest_capacity(std::size_t capacity) { ingest_gate_.set_capacity(capacity); }
    void set_response_ingest_wait_budget(std::chrono::milliseconds budget) {
        ingest_gate_.set_wait_budget(budget);
    }
    void set_response_ingest_wait_observer(ResponseIngestGate::WaitObserver obs) {
        ingest_gate_.set_wait_observer(std::move(obs));
    }
    [[nodiscard]] ResponseIngestGate& response_ingest_gate() noexcept { return ingest_gate_; }
    /// The per-agent response frame budget (response_frame_budget.hpp), checked before the ingest
    /// gate on both paths. `output_frames` is the response store's `--response-max-rows-per-agent`,
    /// so no frame the store would keep is dropped. Set at boot, before the listener starts.
    void set_response_frame_cap(std::uint32_t output_frames) {
        frame_cap_.output_frames = output_frames == 0 ? 1 : output_frames;
    }
    [[nodiscard]] const FrameCapLimits& response_frame_cap() const noexcept { return frame_cap_; }
    /// A frame the frame budget dropped (both paths; the gateway executor calls it through
    /// `GatewayForwardIo::capped`). No response database work and no ingest-gate wait: a dropped
    /// output frame is counted on `yuzu_server_response_ingest_dropped_total{reason=
    /// "per_agent_cap"}` and its pair recorded once as not fully stored (the unverified-frame
    /// record); a dropped control frame on `yuzu_server_response_control_frames_capped_total{kind}`.
    /// Owed registry audit rows are written past the gate within the pair's allowance
    /// (`audit_registry_frame_past_gate`, never waiting for a slot). False when owed rows were not
    /// written (the Subscribe site turns it into the audit-failed trailer).
    [[nodiscard]] bool note_capped_frame(const std::string& agent_id,
                                         const pb::CommandResponse& resp, FrameCapVerdict verdict,
                                         PairFrameBudget& budget);
    /// Whether the in-memory record reports (command, agent) as possibly not fully stored.
    [[nodiscard]] bool response_recorded_unverified(const std::string& command_id,
                                                    const std::string& agent_id) {
        return unverified_frame_seen(command_id, agent_id);
    }
    /// #4990: the Forensics plugin set. The live `/events` `output` stream is shared by every
    /// dashboard session, so rows of a Forensics-tier plugin are never published to it. Borrowed;
    /// set before the listener starts. Unset (nullptr) FAILS CLOSED: no output row is published,
    /// because without the set a Forensics row cannot be told apart from an ordinary one.
    void set_forensics_plugin_set(const ForensicsPluginSet* plugins) {
        forensics_plugins_ = plugins;
    }
    void set_tag_store(TagStore* store) { tag_store_ = store; }
    void set_analytics_store(std::weak_ptr<AnalyticsEventStore> store) {
        analytics_store_ = std::move(store);
    }
    /// W1.4 / #827: AuditStore wired for enrollment-token consume rows.
    /// SOC 2 CC7.2/CC7.3 require attributable credential-rejection logs;
    /// the Register handler emits one audit row per successful consume AND
    /// one per lost-race rejection (with `already_consumed_by=<agent_id>`
    /// detail naming the race winner). nullptr disables emission — used
    /// by the existing test harness that doesn't construct an AuditStore.
    /// W1.1 audit_log → bool: the handler observes the return so a
    /// dropped audit row surfaces as a counter increment plus an
    /// analytics-event severity escalation, never a silent loss.
    void set_audit_store(AuditStore* store) { audit_store_ = store; }
    /// The store the `registry.write` audit hook writes to (plugin_result_audit.hpp). Held WEAKLY
    /// and locked per frame, unlike the raw `audit_store_` above, because the gateway-ingress hook
    /// runs inside `process_gateway_response`, which is called from detached
    /// `forward_gateway_pending` threads that outlive the gRPC drain (#3279). A forwarder that
    /// locks the store keeps the OBJECT alive for exactly its own call, whatever `stop()` does,
    /// the way `analytics_store_` closed it in #3350. That does NOT cover the `pg::PgPool&` the
    /// store borrows: the hook holds the store across up to 300 writes, each of which leases the
    /// pool, so a forwarder between two rows would lease a pool `stop()` is destroying. The hook
    /// therefore runs inside the rundown gate below, and the gate (not this weak_ptr) is what holds
    /// `stop()` back until the hook has left; the weak_ptr stays because it costs nothing and
    /// keeps the object lifetime correct on its own if the gate goes when #3279 joins the
    /// forwarders. This member is written ONCE, before any
    /// concurrent reader exists, and is never cleared: clearing a weak_ptr concurrently with
    /// `lock()` is a data race.
    void set_registry_audit_store(std::weak_ptr<AuditStore> store) {
        registry_audit_store_ = std::move(store);
    }
    /// Shutdown, step 1 (ServerImpl::stop(), immediately before it resets the audit store): refuse
    /// every later `registry.write` hook, and make one already running stop before its next row.
    /// Never waits, so it is safe to call from inside the hook (the tests do, from the budget's
    /// clock). Idempotent. A frame that arrives afterwards records and counts nothing, like a
    /// frame that arrives after the store is released.
    void close_registry_audit() noexcept { registry_audit_gate_.close(); }
    /// Shutdown, step 2: wait up to `bound` for the hooks that are inside to finish their current
    /// row and leave. True when none is left; false at the deadline, in which case the caller must
    /// NOT reset the store or the pool (stop() force-exits). See rundown_gate.hpp.
    [[nodiscard]] bool wait_registry_audit_idle(std::chrono::milliseconds bound) noexcept {
        return registry_audit_gate_.wait_idle(bound);
    }
    /// Replaces the per-agent `registry.write` row budget (tests inject a small one with a fake
    /// clock). Call before the service is shared; the default is make_registry_audit_budget() in
    /// plugin_result_audit.hpp.
    void set_registry_audit_budget(std::unique_ptr<DenialAuditBudget> budget) {
        registry_audit_budget_ = std::move(budget);
    }
    /// Test seam: the number of frames that may write registry audit rows outside an ingest
    /// permit at once (0 = none: every such frame's rows are counted as not recorded), and how
    /// long one waits for a slot. Call before the service is shared.
    void set_registry_audit_bypass_slots(std::size_t cap, std::chrono::milliseconds wait) {
        std::lock_guard lock(registry_audit_bypass_mu_);
        registry_audit_bypass_cap_ = cap;
        registry_audit_bypass_wait_ = wait;
    }
    void set_health_store(AgentHealthStore* store) { health_store_ = store; }
    void set_mgmt_group_store(ManagementGroupStore* store) { mgmt_group_store_ = store; }
    void set_notification_store(NotificationStore* store) { notification_store_ = store; }
    void set_webhook_store(WebhookStore* store) { webhook_store_ = store; }
    void set_offload_target_store(OffloadTargetStore* store) { offload_target_store_ = store; }
    /// Typed software-inventory projection (ADR-0016) — receives the
    /// installed_software daily-sync source via ReportInventory.
    void set_software_inventory_store(SoftwareInventoryStore* store) {
        software_inventory_store_ = store;
    }
    /// Typed per-device app-perf daily projection (DEX app-perf-over-time B1) —
    /// receives the app_perf daily-sync source via ReportInventory.
    void set_app_perf_daily_store(AppPerfDailyStore* store) { app_perf_daily_store_ = store; }
    /// Typed device-CI projection (ADR-0016) — receives the device_ci daily-sync
    /// source via ReportInventory.
    void set_device_inventory_store(DeviceInventoryStore* store) {
        device_inventory_store_ = store;
    }
    /// Typed detected-licence projection (ADR-3018) — receives the
    /// software_licensing daily-sync source via ReportInventory.
    void set_software_licensing_store(SoftwareLicensingStore* store) {
        software_licensing_store_ = store;
    }
    /// Typed per-agent last-used app-usage projection (Wave 7 PR7.2, ADR-0016
    /// §5) — receives the app_usage daily-sync source via ReportInventory.
    void set_app_usage_store(AppUsageStore* store) { app_usage_store_ = store; }
    /// Typed fleet certificate inventory (slice-2 PR 2a-2a, ADR-0016 §5, ADR-0070 D12) —
    /// receives the certificate_inventory daily-sync source via ReportInventory.
    void set_certificate_inventory_store(CertificateInventoryStore* store) {
        certificate_inventory_store_ = store;
    }
    /// Typed endpoint protection and disk encryption state (AM-12, ADR-0016 §5) — receives the
    /// protection daily-sync source via ReportInventory.
    void set_protection_store(ProtectionStore* store) { protection_store_ = store; }
    /// The `os_support` daily-sync source records the OS's declared support-end date here (AM-48).
    void set_software_lifecycle_store(SoftwareLifecycleStore* store) {
        software_lifecycle_store_ = store;
    }
    /// Guardian (Guaranteed State) store — receives drift/remediation events
    /// ingested from the agent `__guard__` side-channel on the Subscribe stream
    /// (contract G2/step 5). nullptr disables ingest — used by tests that don't
    /// build a Guardian store.
    void set_guaranteed_state_store(GuaranteedStateStore* store) {
        guaranteed_state_store_ = store;
    }
    /// Fleet-wide DEX incident detector (blast radius, coverage-map D3) — the
    /// shared Guardian ingest feeds it each ruleless observation. nullptr
    /// disables detection. Set-before-traffic, like the store setters above.
    void set_blast_radius_detector(BlastRadiusDetector* detector) {
        blast_radius_detector_ = detector;
    }
    /// Operator-routed per-signal alerting (coverage-map F1) — fed alongside
    /// the blast-radius detector at the same ingest chokepoint. nullptr
    /// disables routing. Set-before-traffic.
    void set_dex_alert_router(DexAlertRouter* router) { dex_alert_router_ = router; }

    /// UAT 2026-05-12: after a fresh agent registers, the next
    /// `/api/v1/viz/fleet/topology` call must not return a snapshot
    /// computed before this agent was on the dispatch list. Without
    /// this hook the cube renders as `stale, ts=0, procs=[]` for the
    /// remainder of the 60 s TTL window, which UAT flagged as a
    /// "this should not happen" state. nullptr disables the wiring —
    /// used by tests that don't build a topology store.
    ///
    /// Plain raw pointer (not atomic): registration runs on the gRPC
    /// dispatcher; setter runs once during server bring-up before the
    /// dispatcher accepts traffic.
    void set_fleet_topology_store(FleetTopologyStore* store) { fleet_topology_store_ = store; }

    /// #1000 / arch-S2: HeartbeatIngestion encapsulates the shared
    /// per-heartbeat work (health upsert, metrics, fleet_snapshot push)
    /// so both this service and GatewayUpstreamServiceImpl funnel
    /// through one entry point. Set after bring-up alongside the stores.
    void set_heartbeat_ingestion(HeartbeatIngestion* hi) { heartbeat_ingestion_ = hi; }

    /// UAT 2026-05-06 #8: when set, response-receipt paths (Subscribe +
    /// process_gateway_response) call `update_agent_status` so the
    /// executions detail drawer's per-agent KPI table populates as
    /// responses arrive, and the SSE `agent-transition` event fires
    /// (which the drawer client listens to for live updates without
    /// page reload). nullptr disables the wiring — used by tests that
    /// don't exercise the executions ladder.
    ///
    /// Stored atomically because `process_gateway_response` is invoked
    /// from detached `std::thread` workers spawned by `forward_gateway
    /// _pending` in server.cpp; those threads outlive the gRPC server's
    /// Shutdown drain (gateway-forward is a *client* of the gateway,
    /// not a server-side handler). Setting nullptr at shutdown lets
    /// in-flight forwarders observe the null and short-circuit
    /// `notify_exec_tracker` instead of dereferencing a destroyed
    /// `ExecutionTracker` (governance UAT 2026-05-06 Gate 7 re-review).
    void set_execution_tracker(ExecutionTracker* tracker) {
        execution_tracker_.store(tracker, std::memory_order_release);
    }

    /// PR3: per-agent mTLS issuance + enforcement. The signer (wired by ServerImpl
    /// after the default-cert bootstrap, when a CA issuing key is available) signs a
    /// client leaf bound to agent_id from the agent's CSR, returning
    /// {leaf_pem, ca_chain_pem}; nullopt = signing unavailable/failed. The revocation
    /// checker returns true iff a presented peer leaf PEM is revoked (checked against
    /// ca_store). set_require_client_identity recomputes the mTLS-identity-required
    /// posture AFTER bootstrap — require_client_identity_ is otherwise baked at ctor,
    /// before the default CA exists. All set once during bring-up, before the gRPC
    /// dispatcher accepts traffic.
    /// `src` records whether issuance entered via the direct Register path or the
    /// gateway proxy, threaded into the ca.cert.issued audit (#1290).
    using AgentCertSigner = std::function<std::optional<std::pair<std::string, std::string>>(
        const std::string& csr_pem, const std::string& agent_id, CertIssuanceSource src)>;
    void set_agent_cert_signer(AgentCertSigner signer) { agent_cert_signer_ = std::move(signer); }
    void set_revocation_checker(std::function<bool(const std::string& peer_cert_pem)> checker) {
        revocation_checker_ = std::move(checker);
    }
    /// Recognizer returning true iff a presented client leaf was issued by our
    /// internal CA (signature-verified). When set, the Register re-auth gate
    /// enforces identity/revocation ONLY for Yuzu-issued certs — a foreign cert in
    /// a multi-CA trust bundle falls through to bootstrap rather than being trusted
    /// as an agent identity (Hermes CRITICAL-1). Null = single-trust-root
    /// deployment: every authenticated cert is treated as an agent (legacy).
    void set_peer_cert_recognizer(std::function<bool(const std::string& peer_cert_pem)> r) {
        peer_cert_recognizer_ = std::move(r);
    }
    void set_require_client_identity(bool v) { require_client_identity_ = v; }

    /// WP01: proof of identity when an already-enrolled agent id re-registers (see
    /// agent_reregistration_gate.hpp). `hooks` is wired by ServerImpl only when this install has
    /// its own issuing CA (null = the gate is inert); `mode` is `--agent-reregistration-proof`.
    /// Both are set once during bring-up, before the dispatcher accepts traffic, and cleared at
    /// shutdown, exactly like `set_agent_cert_signer`.
    void set_agent_identity_hooks(std::shared_ptr<const AgentIdentityHooks> hooks) {
        agent_identity_hooks_ = std::move(hooks);
    }
    void set_reregistration_proof_mode(ReregistrationProofMode m) { reregistration_mode_ = m; }
    /// TEST SEAM (empty in production, like `override_command_record_lookup`): a unit test cannot
    /// build a gRPC auth context carrying a peer certificate, so it supplies the verdict "the
    /// presented client certificate proves this agent id" directly.
    void override_cert_proof_for_test(std::function<bool(const std::string& agent_id)> fn) {
        cert_proof_override_for_test_ = std::move(fn);
    }

    grpc::Status Register(grpc::ServerContext* context, const pb::RegisterRequest* request,
                          pb::RegisterResponse* response) override;

    grpc::Status Heartbeat(grpc::ServerContext* context, const pb::HeartbeatRequest* request,
                           pb::HeartbeatResponse* response) override;

    grpc::Status
    Subscribe(grpc::ServerContext* context,
              grpc::ServerReaderWriter<pb::CommandRequest, pb::CommandResponse>* stream) override;

    // Record send time for latency measurement.
    void record_send_time(const std::string& command_id);

    /// #2557: drops the send-time record for a fan-out that reached nobody
    /// (`sent == 0`) or a dispatch that never completed (an exception unwound
    /// before any agent response arrived). Without this, `record_send_time`'s
    /// entry survives until SOME LATER agent response happens to carry the
    /// same `command_id` (which, for a dispatch that reached nobody, never
    /// happens) — a slow, unbounded leak of `cmd_send_times_` entries on every
    /// refused/zero-reach `/api/command` dispatch. Safe to call from a
    /// destructor/RAII guard: it does not throw except on a mutex-lock
    /// failure (`std::system_error`, `std::lock_guard`'s constructor), which
    /// every caller's own `catch` already absorbs. Deliberately NOT marked
    /// `noexcept` (governance round 1, CPPX-2) — a `noexcept` violation
    /// calls `std::terminate()` before any caller's `catch` runs, which
    /// would be strictly worse than letting that vanishingly rare failure
    /// propagate to a guard that already handles it.
    /// @return true if an entry was actually removed.
    bool discard_send_time(const std::string& command_id);

    /// #4990 (UP-7): records the SERVER's dispatch record for one command id: the plugin and the
    /// action (#9219; may be empty, meaning unknown) it was dispatched as, and the tracked
    /// execution (if any) its responses belong to. Called at the one dispatch chokepoint
    /// (`ServerImpl::build_classified_command`), after the command is classified and authorized
    /// and BEFORE any frame is sent. Both ingest paths resolve it
    /// (`resolve_response_provenance`): the stored `plugin`, the read tier and every derived sink
    /// take the RECORDED plugin, never one parsed from the id the agent echoes, and every
    /// StoredResponse is stamped with the recorded execution id so the executions detail drawer can
    /// correlate exactly via `query_by_execution`. Best-effort: a failed write is counted
    /// (`yuzu_exec_correlation_write_degrade_total`), never propagated, and means this command's
    /// responses are labelled unverified. A null tracker records nothing (the same unverified
    /// outcome). An empty `execution_id` records "no execution" and never clears one already
    /// recorded for the same command id. The dashboard live result polls are readers of the
    /// record: the Echo, hardware, DEX perf and device card polls bind the record, its plugin
    /// and action, and (for an owner-bound poll) the dispatching operator.
    ///
    /// `latch` is for a loop that writes ONE record PER TARGET (see dispatch_record_policy.hpp):
    /// with it the write uses the short fan-out lease budget and, after the loop's first failed
    /// write, the remaining writes are skipped and counted as degrades (the commands are still
    /// dispatched). Null for every other caller: the ordinary budget, never skipped.
    ///
    /// `owner_key` (#9163) is the owner recorded with the dispatch; empty (the default) records no
    /// owner. A write refused because the id is already recorded for a different non-empty owner
    /// (an owner conflict) is NOT a store degrade: it does not trip `latch`, is not counted in
    /// `yuzu_exec_correlation_write_degrade_total`, and is logged by the tracker at ERROR
    /// (throttled, command id only). The FIRST record still exists unchanged, so replies to the id
    /// are not stored `~unverified`: they attach to the first record's plugin and execution id.
    /// Only this execution id's silent targets read `unknown` (`mark_correlation_lost`), and the
    /// unrecorded count widens the outbox redelivery horizon.
    void record_command_dispatch(const std::string& command_id, const std::string& plugin,
                                 const std::string& action, const std::string& execution_id,
                                 DispatchRecordLatch* latch = nullptr,
                                 const std::string& owner_key = {});

    /// Replaces the production command-record lookup (the execution tracker's) with `fn`. FOR UNIT
    /// HARNESSES THAT HAVE NO POSTGRES ONLY: a service without a tracker and without this override
    /// resolves every response as unverified (the safe production default), so a harness that wants
    /// ordinary-plugin behaviour installs a fake record source here. `ServerImpl` MUST NEVER call
    /// this (tests/test_forensics_tier_wiring_lexical.py pins its absence from server.cpp): it
    /// would let a non-server record source decide the read tier. Not thread-safe against
    /// in-flight frames; set before the first response is processed. Passing an empty function
    /// restores the tracker-backed lookup.
    void override_command_record_lookup(CommandRecordLookupFn fn) {
        command_record_lookup_override_ = std::move(fn);
    }

    // Process a CommandResponse forwarded from the gateway. `protective_terminal`: the caller (the
    // gateway forwarder) decided from the batch's own command that this is the terminal answer of
    // a protective command, so it is admitted on the ingest gate's protective route
    // (response_ingest_gate.hpp, governance F2). Never derived from the frame.
    void process_gateway_response(const std::string& agent_id, const pb::CommandResponse& resp,
                                  bool protective_terminal = false);

    /// The gateway forwarder's synthetic terminal outcomes of one batch end, in order (governance
    /// F3; `GatewayForwardIo::apply_synthetic`). An ingest permit, taken with
    /// `ResponseIngestGate::enter_until_admitted` on the protective route when `protective`,
    /// else the gateway path, covers up to `kSyntheticOutcomesPerPermit` outcomes; it is then
    /// given back and taken again (Gate 3 F5), so a 1000-agent batch end cannot keep one of the
    /// protective route's few permits for its whole set, and none is dropped by the per-frame
    /// deadline (also re-taken if a store retry lost it). Once `abandon` is set (shutdown) the
    /// permit held is kept for the rest and a new wait is bounded by one wait budget; outcomes
    /// left unadmitted then take the counted drop path. Each outcome is applied under its own
    /// guard. On the protective route these server-made outcomes hold at most
    /// `kProtectiveSyntheticPermits` and never borrow shared permits (Gate 5 D2). `mode` is
    /// `SyntheticApply` below; the bounded mode takes one permit for the whole set instead.
    static constexpr std::size_t kSyntheticOutcomesPerPermit = 32;
    /// Gate 4 UP-4: once `abandon` is first seen, all calls together apply outcomes for at most
    /// this long; the rest are counted (`reason="stop_budget"`) and not recorded.
    static constexpr std::chrono::seconds kStopApplyBudget{20};
    /// Tests: as if the shutdown apply budget had already run out.
    void spend_stop_budget_for_test() noexcept { stop_apply_deadline_.store(1); }
    /// Tests: replaces the per-outcome apply of `process_gateway_synthetic_outcomes` (the
    /// `process_gateway_response` call), so a test can drive the permit loop (for example a
    /// store's retry yield losing the slot) without database work. Never set in production.
    void set_synthetic_apply_for_test(std::function<void(const GatewaySyntheticOutcome&)> fn) {
        synthetic_apply_for_test_ = std::move(fn);
    }
    /// How `process_gateway_synthetic_outcomes` waits for its ingest permit. `kUntilAdmitted`
    /// (the forwarding executor's batch ends): waits until admitted, never dropped before
    /// shutdown. `kBounded` (Gate 5 M2: `forward_gateway_pending`, which runs on the dispatching
    /// request thread): ONE permit for the whole set, waited for at most one ingest wait budget
    /// (10 s); if it is not admitted, every outcome is dropped on the counted path
    /// (`reason="ingest_gate_timeout"`, reported as not fully stored) and logged. A slot lost in
    /// a store's retry yield is never re-entered with a fresh budget (re-review G8-S1): the
    /// outcomes not yet applied take the same counted drop, so the caller waits at most the one
    /// budget (plus the database work of the outcomes applied inside it).
    enum class SyntheticApply { kUntilAdmitted, kBounded };
    void process_gateway_synthetic_outcomes(const std::vector<GatewaySyntheticOutcome>& outcomes,
                                            bool protective, const std::atomic<bool>& abandon,
                                            SyntheticApply mode = SyntheticApply::kUntilAdmitted);

    // -- Server-rendered SSE row helpers ----------------------------------------
    // Parsing utilities (columns_for_plugin, split_fields, etc.) are in
    // result_parsing.hpp.  Only rendering helpers that depend on AgentServiceImpl
    // state remain here.

    static std::string thead_for_plugin(const std::string& plugin);
    static std::string render_row(const std::string& agent_name, const std::string& plugin,
                                  const std::string& line,
                                  const std::vector<std::string>& col_names);

    /// #826: extract the bare IP from a gRPC peer string. gRPC encodes
    /// peer as `ipv4:1.2.3.4:5678` (and `ipv6:[::1]:5678`, `unix:/tmp/s`,
    /// etc.). Subscribe's peer-mismatch check operates on IPs because the
    /// port differs across the Register and Subscribe RPCs from the same
    /// agent — the meaningful security check is "same network endpoint",
    /// not "same TCP four-tuple". Returns an empty string for unparseable
    /// inputs; the caller MUST treat empty as a mismatch (never as a wild
    /// match) to avoid recreating the #826 skip.
    ///
    /// Public for unit testability — exercised in test_agent_service_impl.cpp.
    static std::string extract_peer_ip(std::string_view peer);

    /// #1128 — NAT-aware per-session peer-binding decision (pure). `exact_ok` is
    /// the strict result (Subscribe IP == Register IP, or a trusted-gateway IP
    /// under gateway-mode). When that fails, a mismatch is DOWNGRADED to advisory
    /// iff a stronger accommodation applies: a matching mTLS client identity
    /// (`client_identity_matches`), or both IPs sharing one operator-declared
    /// trusted NAT CIDR. Anything else is reject. An empty `register_ip` or
    /// `subscribe_ip` is always reject (#826: empty is a mismatch, never a
    /// wildcard) regardless of accommodation. Pure + static for unit testability.
    enum class PeerBindingOutcome { exact_ok, advisory_mtls, advisory_nat_cidr, reject };
    static PeerBindingOutcome evaluate_peer_binding(bool exact_ok, std::string_view register_ip,
                                                    std::string_view subscribe_ip,
                                                    bool client_identity_matches,
                                                    const std::vector<std::string>& trusted_nat_cidrs);

    /// ADR-3011 D3 — does THIS Subscribe call's TLS peer prove the agent (pure)? True only when the
    /// peer is authenticated and presented a client certificate (`identities`, from
    /// `extract_peer_identities`, is empty for a plaintext listener and for a TLS peer with no
    /// certificate), one of its identities equals the session's `agent_id`, and, where a certificate
    /// authority recognizer is wired (`recognizer_wired`), it accepted the leaf (`recognised`). An
    /// empty `agent_id` is never bound. A direct route is not proof of identity: Subscribe keeps
    /// certificate-less and legacy sessions on purpose, so the secret-delivery gate computes this
    /// fact itself, from the call that opens the stream. Pure + static for unit testability.
    static bool stream_identity_bound(const std::vector<std::string>& identities,
                                      std::string_view agent_id, bool recognizer_wired,
                                      bool recognised);

    /// The metadata key carrying the session id on the direct Subscribe path
    /// (see Subscribe's own use below). Public — HA WS-4 4.1's
    /// GatewayUpstreamServiceImpl::ProxyRegister reuses this SAME key + reader
    /// to recognise a gateway circuit-recovery replay, so the two paths cannot
    /// silently drift onto different metadata keys.
    static constexpr std::string_view kSessionMetadataKey = "x-yuzu-session-id";

    /// Read a single gRPC client-metadata value by key, or empty if absent.
    /// Public for the same reason as `kSessionMetadataKey` above.
    static std::string client_metadata_value(const grpc::ServerContext& context,
                                             std::string_view key);

    void reset_echo_header(const std::string& command_id);
    void publish_output_rows(const std::string& command_id, const std::string& agent_id, const std::string& plugin,
                             const std::string& raw_output) noexcept;

    // -- OTA Update RPCs -------------------------------------------------------

    grpc::Status CheckForUpdate(grpc::ServerContext* context,
                                const pb::CheckForUpdateRequest* request,
                                pb::CheckForUpdateResponse* response) override;

    grpc::Status DownloadUpdate(grpc::ServerContext* context,
                                const pb::DownloadUpdateRequest* request,
                                grpc::ServerWriter<pb::DownloadUpdateChunk>* writer) override;

    // Direct daily-sync push (ADR-0016). Validates the session, resolves the
    // agent_id, and persists via the shared inventory ingest seam (identical to
    // the gateway ProxyInventory path).
    grpc::Status ReportInventory(grpc::ServerContext* context, const pb::InventoryReport* request,
                                 pb::InventoryAck* response) override;

private:
    AgentRegistry& registry_;
    EventBus& bus_;
    auth::AuthManager& auth_mgr_;
    auth::AutoApproveEngine& auto_approve_;
    yuzu::MetricsRegistry& metrics_;

    static constexpr auto kPendingRegistrationTtl = std::chrono::seconds(60);

    // -- PendingRegistration (must be complete before use in unordered_map) -----
    struct PendingRegistration {
        std::string agent_id;
        std::string register_peer;
        std::vector<std::string> peer_identities;
        std::chrono::steady_clock::time_point created_at;
    };

    // Pending Register calls waiting for the corresponding Subscribe.
    std::mutex pending_mu_;
    std::unordered_map<std::string, PendingRegistration> pending_by_session_id_;

    // Command timing instrumentation
    std::mutex cmd_times_mu_;
    std::unordered_map<std::string, std::chrono::steady_clock::time_point> cmd_send_times_;
    std::unordered_set<std::string> cmd_first_seen_;

    /// #2557: the ONE place `cmd_send_times_` is erased. Every mutation site
    /// (a completed round-trip, `discard_send_time`) goes through this so the
    /// `yuzu_cmd_send_times_pending` gauge can never drift from the map's true
    /// size — a bare `.erase(it)` at a new call site would be exactly that
    /// drift. Caller holds `cmd_times_mu_`.
    void erase_send_time_locked(
        std::unordered_map<std::string, std::chrono::steady_clock::time_point>::iterator it);
    /// Publishes the current `cmd_send_times_.size()` to the pending-count
    /// gauge. Caller holds `cmd_times_mu_`.
    void publish_send_times_gauge_locked();

    /// Answers that may be missing from the response store (a non-terminal frame whose provenance
    /// lookup failed, or a frame the store did not keep whose tracker row could not be written),
    /// per (command id, agent id), until a tracker row of the same pair records them as a lost
    /// answer (`response_dropped`). Bounded, fails closed, self-locking
    /// (unverified_frame_registry.hpp); lives and dies with this service.
    UnverifiedFrameRegistry unverified_frames_;
    /// Records such a pair; counts an eviction as
    /// `yuzu_server_response_ingest_dropped_total{reason="unverified_registry_overflow"}`.
    void note_unverified_frame(const std::string& command_id, const std::string& agent_id);
    /// True when the pair's answer must be reported as not fully stored. Erases nothing:
    /// `notify_exec_tracker` forgets the pair once a tracker row has recorded the flag.
    [[nodiscard]] bool unverified_frame_seen(const std::string& command_id,
                                             const std::string& agent_id);
    // The former in-process `cmd_execution_ids_` map (command_id ->
    // execution_id) moved to Postgres (HA WS-1(1b), ADR-2002 section 5) —
    // see ExecutionTracker::record_command_dispatch /
    // ::lookup_command_record. It was replica-local: a response landing on a
    // DIFFERENT gateway-fronted replica than the one that dispatched found
    // no mapping and silently dropped the correlation. The PG-backed
    // version is shared across replicas and carries its own clock-guarded
    // retention sweep (execution_tracker.cpp's reap_command_execution_
    // mappings), closing the unbounded-growth risk the map's doc comment
    // used to flag here (sec-M1 / perf-S1).
    std::atomic<size_t> output_row_count_{0};
    void select_echo_command_locked(const std::string& command_id);
    std::mutex echo_output_mu_;
    std::string echo_schema_command_;
    std::vector<std::string> echo_dynamic_columns_;
    bool require_client_identity_{false};
    bool gateway_mode_{false};
    // #1128: operator-declared multi-egress NAT/proxy ranges (see Config). Empty
    // = strict exact-match peer binding (default). Set once at wiring time via
    // set_trusted_nat_cidrs; read-only on the Subscribe path thereafter.
    std::vector<std::string> trusted_nat_cidrs_;
    // #1128 / gov UP-2: gate for the mTLS-identity NAT accommodation. Default
    // false — identity-match relaxes the IP binding ONLY when the operator
    // affirms per-agent certs. See Config::nat_trust_mtls_identity.
    bool nat_trust_mtls_identity_{false};
    UpdateRegistry* update_registry_{nullptr};

    // ── OTA pull bounds (#913 / #911 / #416) ────────────────────────────────
    OtaBoundConfig ota_cfg_{};
    // A DIRECT member, deliberately not a unique_ptr. PrincipalQuota holds a
    // mutex so it is neither movable nor assignable, but it never needs to be
    // replaced: `set_config` reconfigures it in place. Holding it by value makes
    // the lifetime hazard structurally impossible rather than merely documented —
    // there is no pointer to reseat, so no live QuotaSlot can be orphaned.
    PrincipalQuota ota_quota_;
    OtaTransferWatchdog ota_watchdog_;
    bool require_positive_ota_identity_{false};

    /// Bounds the identity-deny AUDIT write. The write is synchronous and
    /// Postgres-backed and sits ahead of every admission bound, so an enrolled peer
    /// looping a mismatched CheckForUpdate would otherwise pin a server thread per
    /// call on the audit path. A few per second per key is far above any legitimate
    /// rate (an agent checks every 6h by default) and far below a flood. The metric
    /// counts every rejection regardless, so suppression shows as a gap between the
    /// counter and the row count, never as a missing signal.
    ///
    /// KEYED ON THE PEER AND THE REASON, NEVER ON THE CLAIM. The key is built by
    /// `ota_identity_audit_key` (ota_audit_key.hpp), which carries the full
    /// history of what went wrong here twice; the short version is that keying on
    /// the caller's `claimed_agent_id` did not bound anything, and keying on the
    /// peer alone let a foreign-CA holder squat a victim's bucket.
    ///
    /// WHAT THIS DOES AND DOES NOT BOUND. A new bucket now costs a certificate
    /// the listener accepts plus a TLS handshake, so it is no longer free to mint
    /// — but it is not impossible either, and this is deliberately not described
    /// as a value the caller cannot influence. The map itself is still unbounded:
    /// `RateLimiter::purge_stale()` has no production caller, so entries live for
    /// the process lifetime. That is tolerable only because the handshake cost
    /// dominates: nobody exhausts memory here more cheaply than they exhaust the
    /// TLS path. `kMaxAuditKeyIdentity` clamps the per-entry cost. Wiring an
    /// eviction sweep is tracked separately.
    ///
    /// Every path reaching this limiter has already presented a certificate: the
    /// certless case is `no_client_identity`, which short-circuits above. So the
    /// key's mode is "cert" in practice, and the peer_ip arm exists for the
    /// composer's completeness rather than as a reachable branch here.
    RateLimiter ota_identity_audit_limiter_{2};

    /// One in this many admission rejections is logged (the first always is).
    /// See should_log_ota_rejection for why the log is sampled but the metric is not.
    static constexpr std::uint64_t kOtaRejectionLogSample = 100;
    std::atomic<std::uint64_t> ota_rejection_log_seq_{0};

    /// Rate-samples the admission-rejection log line. Not const: it advances a
    /// counter.
    bool should_log_ota_rejection();

    /// Server-wide transfer gate (OtaBoundConfig::max_concurrent_total plus the
    /// certificate reserve). Lives in its own header because the counter is the
    /// one part of this gate a live-wire test cannot observe — see
    /// ota_total_admission.hpp.
    OtaTotalAdmission ota_total_admission_;

    /// The admission key for one OTA call, plus which keying produced it.
    ///
    /// Certificate identity when the peer presented one, else the peer IP. The
    /// fallback is load-bearing, not a convenience: the agent listener does not
    /// always require a client certificate, and keying every certless peer on a
    /// single empty string would collapse the whole unenrolled fleet onto ONE
    /// bucket, where one agent's pulls lock out every other (issue #935). Peer
    /// IP is the same keying the HTTP-side RateLimiter already uses.
    struct AdmissionKey {
        std::string key;   ///< the value the per-peer quota is bucketed on
        const char* mode;  ///< "cert" | "peer_ip" | "unknown" — the metric label
    };
    AdmissionKey ota_admission_key(const grpc::ServerContext& ctx) const;

    /// #416 — see set_require_positive_ota_identity. Returns OK when the gate is
    /// off. `claimed_agent_id` is the request-body value, which is unverified
    /// until this binds it to the certificate.
    grpc::Status require_positive_ota_identity(grpc::ServerContext* context, std::string_view rpc,
                                               const std::string& claimed_agent_id);
    ResponseStore* response_store_{nullptr};
    ResponseIngestGate ingest_gate_; // see set_response_ingest_capacity
    // A frame whose permit wait ran out: counted drop + in-memory unverified record, no DB work.
    void note_ingest_gate_timeout(const std::string& command_id, const std::string& agent_id);
    /// Gate 4 UP-4: the shared shutdown apply budget (see kStopApplyBudget).
    [[nodiscard]] bool stop_budget_spent() noexcept;
    void note_stop_budget_drop(const std::string& command_id, const std::string& agent_id);
    /// steady_clock ticks; 0 until shutdown is first seen by process_gateway_synthetic_outcomes.
    std::atomic<std::chrono::steady_clock::rep> stop_apply_deadline_{0};
    std::function<void(const GatewaySyntheticOutcome&)> synthetic_apply_for_test_;
    FrameCapLimits frame_cap_{}; // see set_response_frame_cap
    const ForensicsPluginSet* forensics_plugins_{nullptr}; // #4990, borrowed
    TagStore* tag_store_{nullptr};
    std::weak_ptr<AnalyticsEventStore> analytics_store_;
    AuditStore* audit_store_{nullptr};
    /// See set_registry_audit_store: weak, locked per frame, write-once, never cleared.
    std::weak_ptr<AuditStore> registry_audit_store_;
    /// The hook enters before it locks the store and leaves after it releases it; stop() closes
    /// the gate and waits for the hooks inside before it resets the store and the pool.
    RundownGate registry_audit_gate_;
    /// Per-agent row budget for the `registry.write` hook; built in the constructor.
    std::unique_ptr<DenialAuditBudget> registry_audit_budget_;
    /// Registry audit OUTSIDE an ingest permit (a frame the gate did not admit, or one whose store
    /// lost its slot): the rows are still written, but at most `registry_audit_bypass_cap_` such
    /// frames do database work at once, and a frame waits at most `registry_audit_bypass_wait_`
    /// for one of those slots. A frame that gets none has its owed rows counted
    /// (`yuzu_server_registry_audit_dropped_total{reason="ingest_gate_timeout"}`) and its audit
    /// reported failed. The cap is what keeps audit-bearing frames from reopening the pool
    /// starvation the ingest gate closes; the per-agent row budget still applies inside it.
    static constexpr std::size_t kRegistryAuditBypassSlots = 2;
    static constexpr std::chrono::milliseconds kRegistryAuditBypassWait{1000};
    class RegistryAuditBypassSlot {
    public:
        RegistryAuditBypassSlot() = default;
        RegistryAuditBypassSlot(RegistryAuditBypassSlot&& o) noexcept
            : owner_(std::exchange(o.owner_, nullptr)), admitted_(o.admitted_) {}
        RegistryAuditBypassSlot& operator=(RegistryAuditBypassSlot&&) = delete;
        RegistryAuditBypassSlot(const RegistryAuditBypassSlot&) = delete;
        RegistryAuditBypassSlot& operator=(const RegistryAuditBypassSlot&) = delete;
        ~RegistryAuditBypassSlot();
        [[nodiscard]] bool admitted() const noexcept { return admitted_; }

    private:
        friend class AgentServiceImpl;
        RegistryAuditBypassSlot(AgentServiceImpl* owner, bool admitted) noexcept
            : owner_(owner), admitted_(admitted) {}
        AgentServiceImpl* owner_ = nullptr; // set only when this object took a slot
        bool admitted_ = false;
    };
    /// Re-entrant on one thread (the drop path takes a slot for its provenance read and the hook
    /// it then calls reuses it).
    /// `wait` false: take a slot only if one is free now (the frame-budget drop path, which must
    /// not hold its reading thread).
    [[nodiscard]] RegistryAuditBypassSlot enter_registry_audit_bypass(bool wait = true);
    std::mutex registry_audit_bypass_mu_;
    std::condition_variable registry_audit_bypass_cv_;
    std::size_t registry_audit_bypass_in_use_ = 0;
    std::size_t registry_audit_bypass_cap_ = kRegistryAuditBypassSlots;
    std::chrono::milliseconds registry_audit_bypass_wait_ = kRegistryAuditBypassWait;
    /// Counts `rows` owed by a frame that could not be audited past the ingest gate, and logs.
    void book_registry_audit_ingest_timeout(const std::string& agent_id,
                                            const std::string& command_id, std::size_t rows);
    /// The registry audit of a frame the ingest gate DROPPED (both ingest paths): bounded by the
    /// bypass slots, it resolves the frame's provenance and runs audit_registry_frame. Pure
    /// pre-filter first, so a frame that cannot owe a row (no output, a non-mutating action, an id
    /// that is not a minted registry id) does no work at all. Returns false when owed rows were
    /// not written (counted), true otherwise; the Subscribe drop site turns false into the
    /// audit-failed trailer. `capped` is set for a frame the frame budget dropped
    /// (note_capped_frame): the pair's allowance is charged first (spent: the rows are counted on
    /// `reason="frame_cap"`) and no slot is waited for.
    [[nodiscard]] bool audit_registry_frame_past_gate(const std::string& agent_id,
                                                      const pb::CommandResponse& resp,
                                                      PairFrameBudget* capped = nullptr);
    AgentHealthStore* health_store_{nullptr};
    ManagementGroupStore* mgmt_group_store_{nullptr};
    NotificationStore* notification_store_{nullptr};
    WebhookStore* webhook_store_{nullptr};
    OffloadTargetStore* offload_target_store_{nullptr};
    SoftwareInventoryStore* software_inventory_store_{nullptr};
    AppPerfDailyStore* app_perf_daily_store_{nullptr};
    DeviceInventoryStore* device_inventory_store_{nullptr};
    SoftwareLicensingStore* software_licensing_store_{nullptr};
    AppUsageStore* app_usage_store_{nullptr};
    CertificateInventoryStore* certificate_inventory_store_{nullptr};
    ProtectionStore* protection_store_{nullptr};
    SoftwareLifecycleStore* software_lifecycle_store_{nullptr};
    GuaranteedStateStore* guaranteed_state_store_{nullptr};
    BlastRadiusDetector* blast_radius_detector_{nullptr};
    DexAlertRouter* dex_alert_router_{nullptr};
    FleetTopologyStore* fleet_topology_store_{nullptr};
    HeartbeatIngestion* heartbeat_ingestion_{nullptr};
    /// Atomic — see `set_execution_tracker` doc for why detached
    /// gateway-forward threads require the lock-free release/acquire
    /// pair instead of a plain raw pointer.
    std::atomic<ExecutionTracker*> execution_tracker_{nullptr};
    /// Unit-harness-only replacement for the tracker-backed command-record lookup; see
    /// `override_command_record_lookup`. Empty in production.
    CommandRecordLookupFn command_record_lookup_override_;

    // PR3 per-agent mTLS (set post-bootstrap; empty = disabled / legacy path).
    AgentCertSigner agent_cert_signer_;
    std::shared_ptr<const AgentIdentityHooks> agent_identity_hooks_;
    ReregistrationProofMode reregistration_mode_{ReregistrationProofMode::Audit};
    std::function<bool(const std::string&)> cert_proof_override_for_test_;
    std::function<bool(const std::string&)> revocation_checker_;
    std::function<bool(const std::string&)> peer_cert_recognizer_;

    static std::vector<std::string> extract_peer_identities(const grpc::ServerContext& context);
    /// PR3: the presented client leaf PEM from the gRPC auth context (the
    /// x509_pem_cert property), or empty if no client cert was presented.
    static std::string extract_peer_cert_pem(const grpc::ServerContext& context);
    static bool peer_identity_matches_agent_id(const grpc::ServerContext& context,
                                               const std::string& agent_id);
    static bool has_identity_overlap(const std::vector<std::string>& lhs,
                                     const std::vector<std::string>& rhs);

    void prune_expired_pending_locked();

    /// PR3: if a Yuzu-issued client leaf is presented and revoked, return a
    /// non-OK status to send back; otherwise grpc::Status::OK. Lets the
    /// agent-initiated RPCs (Heartbeat, DownloadUpdate) lock out a revoked agent
    /// from liveness + OTA, not just the command channel — `Subscribe` keeps its
    /// own richer audited gate. No-op when no checker is wired or no/foreign cert
    /// is presented (the checker is issuer-scoped). `rpc` labels the metric/log.
    grpc::Status reject_revoked_peer(grpc::ServerContext* context, std::string_view rpc);

    /// UAT 2026-05-06 #8: notify the executions tracker of a per-agent
    /// state change for the given command_id. The execution id comes from
    /// the frame's already-resolved `prov` (`resolve_response_provenance`:
    /// the server's PG-backed dispatch record, shared across replicas; this
    /// function does no lookup of its own) and calls `ExecutionTracker::update_agent_status`
    /// with a synthesised
    /// `AgentExecStatus` (status, exit_code, error_detail, timestamps).
    /// Each call publishes an `agent-transition` SSE event the drawer's
    /// client listens to for live-updates without a page reload.
    ///
    /// No-op on the executions-drawer/SSE side if the tracker isn't wired
    /// or the dispatch record carries no execution id — ordinary out-of-band
    /// dispatch, a workflow-step dispatch (CONSIST-2/sec-M2, which never
    /// records one), a genuine degrade on the correlation table's own
    /// write/read side, or the correlation table's own bounded (24h)
    /// retention aging a mapping out from under a still-legitimately-
    /// running command (ADR-1007, originally UP-1, unhappy-path Gate 4
    /// finding, PR #3784 fix round — reconciled onto HA WS-1(1b) above,
    /// which closed this fallback's ORIGINAL restart-survival case by
    /// persisting the correlation itself). Those remaining cases are NOT a
    /// full no-op, though: per-device concurrency-claim release/renewal is
    /// routed around the unresolved correlation via
    /// `ExecutionTracker::release_concurrency_claim_by_command`/
    /// `renew_concurrency_claim_by_command`, keyed on `command_id` alone
    /// (rides the wire response independent of the correlation table). See
    /// those methods' doc comments.
    ///
    /// `response_dropped` is true when the frame the response store was given for this response
    /// was not kept (a failed write, a lost terminal answer, or a cap-refused non-terminal frame);
    /// the tracker records it with the agent's status (same upsert) and never clears it, so the
    /// fill of a result set can count that agent as unanswered. A terminal frame also reports an
    /// earlier non-terminal frame of the same agent whose provenance lookup failed (stored under
    /// the unverified label, so absent from the fill's read); once the tracker row has recorded a
    /// true flag, the record of that frame is forgotten (never earlier, and never on an early
    /// return or a failed upsert). Keepalive callers pass false.
    void notify_exec_tracker(const std::string& command_id, const std::string& agent_id,
                             const pb::CommandResponse& resp, const ResponseProvenance& prov,
                             bool response_dropped);

    /// #4990: the failure text of a terminal frame in the form the server's own derived sinks may
    /// carry: the execution tracker (and through it the drawer, the event stream and the outbox),
    /// the notification store, the analytics event, and the webhook / offload payload. Those sinks
    /// are read below the Forensics tier of the plugin's own rows, so a Forensics-tier plugin keeps
    /// only a bounded failure token (`sanitize_forensics_error_detail`); an unwired plugin set
    /// cannot tell the plugins apart and sanitizes every plugin's message. Any other plugin keeps
    /// its full text. Empty when the frame carries no error. Each ingest branch computes it once
    /// per terminal response and feeds that value to the notification, the analytics event and the
    /// webhook / offload payload; `notify_exec_tracker` applies this same function for the tracker.
    /// A new sink of the failure text takes it from here, never from `resp.error().message()`.
    /// `plugin` is the frame's RESOLVED plugin label (`ResponseProvenance::plugin`), never one
    /// parsed from the command id; an unverified frame carries `kUnverifiedProvenanceLabel`, which
    /// is in the Forensics set, so its text is reduced too.
    [[nodiscard]] std::string failure_text_for_sinks(const std::string& plugin,
                                                     const pb::CommandResponse& resp) const;

    /// Persists the `registry.write` audit rows one stored output frame owes (see
    /// plugin_result_audit.hpp for the binding). Called at every site that stores an
    /// output-carrying frame, immediately before `notify_exec_tracker`, so the row exists before the
    /// execution advances. Returns false when a row failed to persist (or the hook threw, or
    /// shutdown closed it mid-frame); true when nothing was owed, shutdown had already closed the
    /// hook, no store is wired, or the rows were written or refused by the budget. The hook logs
    /// every failure itself and counts every failure whose rows it knows, so a caller only needs
    /// the signal: the Subscribe sites add the audit-failed trailer once per stream, and the
    /// gateway sites, which have none, ignore it.
    /// `plugin` is the frame's resolved plugin label: only a frame whose recorded plugin is the
    /// registry plugin owes rows, so an unrecorded `registry-<hex>` id mints none.
    [[nodiscard]] bool audit_registry_frame(const std::string& agent_id,
                                            const pb::CommandResponse& resp,
                                            const std::string& plugin);

    /// #4990 (UP-7), on top of HA WS-1(1b) / ADR-2002 section 5: the ONE chokepoint every
    /// response frame's provenance is decided at. Called exactly once per frame on each ingest
    /// path (direct Subscribe and gateway proxy), and its result is passed to every consumer of
    /// the frame (stored row, live output, failure text, analytics, tracker, registry audit). It
    /// reads the server's dispatch record (`ExecutionTracker::lookup_command_record`, or the
    /// harness override), applies `resolve_response_provenance` (response_provenance.hpp: one
    /// bounded retry on a degraded read, then unverified) and counts the outcome
    /// (`yuzu_server_response_provenance_total`) and any read degrade
    /// (`yuzu_exec_correlation_read_degrade_total`). A second hand-rolled lookup, or a plugin
    /// parsed from the command id, at a new call site is the defect this function exists to
    /// prevent (the wiring gate pins both). `keepalive` is true only for a `__keepalive__`
    /// heartbeat frame: it is resolved (the claim renewal needs the recorded execution id) but
    /// labels no response, so it is not counted in the outcome metric and raises no unverified line.
    [[nodiscard]] ResponseProvenance resolve_response_provenance(const std::string& command_id,
                                                                 bool keepalive = false) const;
};

} // namespace yuzu::server::detail
