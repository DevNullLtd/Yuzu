#pragma once

// Typed dependencies a registry tool handler may reach (mcp_tool_registry.hpp,
// ToolCallContext::deps).
//
// Every member is a PROVIDER CLOSURE, not a store pointer: the hardware members are the
// very same instances HardwareRoutes::Deps receives (server.cpp wires one closure into
// both), and the /crypto members forward to the same CryptoApi instance CryptoRoutes
// serves. A
// handler that held a raw store would re-implement the join the REST route
// already composes (build_hw_roster, hw_ci_detail_fn) and drift from it, which
// is the failure docs/api-twin-recipe.md section 1 exists to prevent.
//
// ToolDeps holds provider closures and no store instance. The closures are not
// all reads: audit_fn and audit_as_session_fn write audit rows,
// `crypto_set_dashboard_layout_fn` writes the CALLER'S OWN /crypto dashboard layout,
// `dex_score_policy_apply_fn` writes the fleet-wide DEX score policy,
// `removals_epoch_bump_fn` bumps the removals feed's database epoch (shape (i)), and the others
// compose read-only views. A
// write-capable closure is admitted only when it is a pure forward of the very same
// code the REST twin calls (so the two cannot drift), the gate stays central (the
// record's securable / operation / ServiceScopeClass drive the generic tier and C8
// checks, and the closure never re-decides it), and the pre-mutation "attempted" audit
// row is guaranteed. Two shapes meet that:
//   (i)  a pure forward of the REST twin's `*Api` method, where the HANDLER writes its
//        "attempted" audit row BEFORE calling the closure and refuses to run without an
//        audit sink ("no audit row, no mutation");
//   (ii) a pure forward of the REST twin's shared audit-first apply function (today
//        `apply_dex_score_policy`, and `guardian::create_baseline` / `update_baseline`
//        for the Guardian Baseline write closure), which itself writes "attempted"
//        before touching the store and fails closed when that row is refused. The audit
//        sink is injected per request by the handler, which refuses to call the closure
//        without one; the Baseline closure also answers AuditRefused itself when it is
//        handed an empty attempt hook, so a caller that forgot it changes nothing. These
//        closures are this shape, not literally (i): the guarantee is kept, the handler
//        is just not the one writing the row.
// Either way there is one write path and one audit-row shape shared with REST. Nothing
// else here dispatches, pushes a tag or mutates a store.
//
// What a handler must not reach: any store, AgentRegistry, AuthDB, RbacStore, an
// McpServer member, or any write-capable callable beyond audit_fn, audit_as_session_fn and
// a closure admitted under that criterion. The
// file-level half of that rule is a lexical test (test_mcp_dispatch_coverage.cpp):
// an mcp_tools_*.cpp includes none of *_store.hpp, agent_registry.hpp,
// mcp_server.hpp, auth_db* or pg/. That test checks DIRECT includes only; a
// header reached transitively through an allowed include is not caught by it, so
// that denylist is a tripwire for the first reach for a store, not a proof. The
// transitive include closure of every mcp_tools_*.cpp and of this header is held
// store-free by scripts/ci/check-seam-closure.py's MCP registry lane (#6558),
// against that script's store-header patterns. The collation gate value that
// ci_collation_gate points at comes from the store-free collation_gate_types.hpp,
// which that lane enrols by name, never from a pg/ header.
//
// Ownership: McpServer holds one ToolDeps by value (set once via
// McpServer::set_tool_deps before build_handler) and the tools/call lookup site
// passes its address as ToolCallContext::deps. The lifetime is the McpServer's,
// which outlives every request. A closure is empty when ServerImpl did not wire
// it; a handler must null-check `ctx.deps` and each closure it uses and answer
// an internal error rather than an empty result.
//
// The type aliases are pinned to their HardwareRoutes / McpServer / AuthRoutes
// twins by static_assert in mcp_server.cpp, so a signature change on either side
// is a build failure, not a silent copy that drifted. The one alias with no twin
// to pin is SessionFn: it is wired from the member function
// `AuthRoutes::resolve_session`, which has no alias of its own.

#include "authz_gates.hpp"        // authz::FleetReadGate
#include "crypto_api.hpp"         // CryptoApi's query / result types (the abstract seam, no store)
#include "crypto_widget_catalogue.hpp" // crypto_widgets::Access / WidgetGate
#include "dex_api.hpp"            // DexApi's usage types (the abstract seam, no store)
#include "dex_score_policy_writer.hpp"  // DexScorePolicyProvider::ReadFn, the write request / result / audit hook
#include "guardian_baseline_ops_types.hpp" // BaselineWriteMode / BaselineWriteInput / BaselineOpResult / BaselineView (store-free)
#include "hardware_ci_page_model.hpp" // hardware_ci_page::Reader
#include "device_removals_epoch_bump.hpp" // device_removals_epoch_bump::EpochBumpFn (store-free)
#include "device_removals_page_model.hpp" // device_removals_page::Reader (the removals feed)
#include "hardware_list_model.hpp" // HardwareCiDetail
#include "inventory_types.hpp"    // InventoryDevicesResult
#include "outbound_connection.hpp" // outbound::Connection / ConnectionError (store-free)
#include "outbound_replay_preview.hpp" // outbound::ReplayPreview
#include "outbound_connection_health.hpp" // outbound::HealthFn (pure, store-free)
#include "outbound_pack_admin.hpp" // outbound::PackReads (closures only, store-free)
#include "outbound_resolution_service.hpp" // outbound::ResolutionService's result and argument types
#include "outbound_submit_ticket.hpp" // outbound::OutboundRequestPorts (closures only, store-free)
#include "quarantine_visible.hpp" // QuarantineListFn

#include <httplib.h>
#include <yuzu/server/auth_types.hpp> // auth::Session (the session a session-bound audit writer stamps)

#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::server::mcp {

struct ToolDeps {
    // The ADR-0017 admit-then-filter chokepoint (authz::AuthRoutes::require_fleet_read
    // behind a conversion lambda). For a confined-read twin this is the SOLE gate:
    // never stack tier_allows or ctx.perm_fn on the same (securable, operation).
    using FleetReadFn =
        std::function<authz::FleetReadGate(const httplib::Request&, httplib::Response&,
                                           const std::string& securable_type,
                                           const std::string& operation)>;
    // Domain-verb audit rows (ctx.audit writes only the generic mcp.<tool> row).
    // Returns false when the row did not persist.
    using AuditFn = std::function<bool(const httplib::Request&, const std::string& action,
                                       const std::string& result, const std::string& target_type,
                                       const std::string& target_id, const std::string& detail)>;
    using RosterFn = std::function<InventoryDevicesResult()>;
    using CiDetailFn = std::function<HardwareCiDetail(const std::string& agent_id, CiRead read)>;
    using DexScoreFn = std::function<int(const std::string& agent_id)>;

    FleetReadFn fleet_read_fn;
    AuditFn audit_fn;
    RosterFn roster_fn;      // build_hw_roster: UNFILTERED, the gate's scope is the sole filter
    CiDetailFn ci_detail_fn; // hw_ci_detail_fn: the full per-device CI record composition
    hardware_ci_page::Reader ci_page_reader; // hw_ci_page_reader: the keyset read of the stored CI rows
    // The collation gate the bulk read consults before the store (device_ci_read_gate.hpp);
    // production wires &collation_gate_, null (tests) serves.
    const std::atomic<pg::CollationGate>* ci_collation_gate{nullptr};
    // The bulk-read concurrency cap (bulk_read_slots.hpp, store-free), the SAME instance REST's
    // `Deps::ci_read_slots` points at; production wires hardware_ci_read_slots_.get(), null
    // (tests) means no cap. `ci_read_busy_fn` counts one refusal as busy (empty = not counted).
    BulkReadSlots* ci_read_slots{nullptr};
    std::function<void(hardware_ci_page::Surface)> ci_read_busy_fn;
    // The `changed_since` watermark the FIRST response of a walk carries (next_changed_since; a
    // cursor page or an agent_id point read neither calls it nor carries the key): production binds
    // DeviceInventoryStore::device_ci_watermark, the SAME closure as REST's `Deps::ci_watermark_fn`.
    // Empty (unwired) fails a first page closed (hardware_ci_page::with_watermark).
    hardware_ci_page::Watermark ci_watermark_fn;
    // The device removals feed's four providers (list_device_removals): the SAME closures as
    // REST's `Deps::removals_*`. Any empty is unwired and the tool answers unavailable. The tool
    // shares `ci_read_slots` and `ci_read_busy_fn` above and takes no collation gate.
    device_removals_page::Reader removals_reader;
    device_removals_page::CompleteSince removals_complete_since_fn;
    device_removals_page::Watermark removals_watermark_fn;
    // `DeviceInventoryStore::database_epoch`, the SAME closure as REST's `Deps::removals_epoch_fn`.
    // Empty (unwired) answers every page request unavailable (device_removals_page::EpochProvider).
    device_removals_page::EpochProvider removals_epoch_fn;
    // `DeviceInventoryStore::bump_removals_epoch`, the SAME closure as REST's
    // `Deps::removals_epoch_bump_fn`: the operator epoch bump (bump_device_removals_epoch). A write
    // closure of shape (i) above: the tool is a LEGACY-path tool in mcp_server.cpp (the registry record
    // cannot reach AuthDB or RbacStore, which the administrator predicate needs), its handler writes
    // the "attempted" audit row BEFORE calling this and refuses to run without an audit sink, and the
    // gate (tier, approval ticket, the administrator predicate) stays in the handler. Empty (unwired)
    // answers unavailable.
    device_removals_epoch_bump::EpochBumpFn removals_epoch_bump_fn;
    DexScoreFn dex_score_fn; // page rows only, never the whole roster (one query per call)
    QuarantineListFn quarantine_list_fn;
    // Records ended by force whose device still owes a release (include=release_owed, #7624);
    // same shape and scope-in-query contract as quarantine_list_fn. Empty = the include option is
    // refused as unwired, never read as "nothing owed".
    QuarantineListFn quarantine_owed_list_fn;

    // ── /crypto (mcp_tools_crypto.cpp) ──────────────────────────────────────────────────
    // One closure per CryptoApi method the seven /crypto tools call, each a thin forward to
    // the SAME CryptoApi instance CryptoRoutes serves (server.cpp builds them from
    // `crypto_api_`), so an MCP twin cannot read a different answer than the REST route or the
    // page. The CryptoApi object itself is deliberately NOT a member: ToolDeps holds provider
    // closures, never a seam object. All five are EMPTY when the deployment has no CryptoApi
    // (no inventory store), and a handler then answers an internal error, never an empty
    // result. The Yuzu-issued reads take no scope: the handler gates them (Inventory:Read,
    // withheld from a confined caller), see handle_get_crypto_ca_stats.
    using CryptoSummaryFn = std::function<std::expected<CryptoSummary, CryptoReadError>(
        const CryptoSummaryQuery&, const authz::VisibleSet&)>;
    using CryptoDevicesFn = std::function<std::expected<CryptoDevicesPage, CryptoReadError>(
        const CryptoDevicesQuery&, const authz::VisibleSet&)>;
    using CryptoCaStatsFn = std::function<std::expected<CaCertStats, CryptoReadError>(
        std::optional<std::int64_t> as_of)>;
    using CryptoLayoutFn = std::function<std::expected<CryptoDashboardLayout, CryptoReadError>(
        const std::string& username)>;
    using CryptoSetLayoutFn = std::function<std::expected<CryptoDashboardLayout, CryptoReadError>(
        const std::string& username, const std::vector<std::string>& widgets,
        std::optional<std::int64_t> expected_version)>;
    // The ONE /crypto availability callback (server.cpp's crypto_access): what the caller may
    // DRAW, never a grant. Pinned to McpServer::CryptoAccessFn by static_assert in
    // mcp_server.cpp. Empty means unwired.
    using CryptoAccessFn = std::function<crypto_widgets::Access(
        const httplib::Request&, crypto_widgets::WidgetGate, const std::string& securable_type,
        const std::string& operation)>;
    // The calling principal's username, re-resolved from the request (the registry path
    // carries no session; the two dashboard-layout tools key the caller's OWN layout on it).
    // nullopt means the session could not be resolved: the handler fails closed.
    using UsernameFn = std::function<std::optional<std::string>(const httplib::Request&)>;

    CryptoSummaryFn crypto_library_summary_fn;
    CryptoDevicesFn crypto_library_devices_fn;
    CryptoCaStatsFn crypto_ca_stats_fn;
    CryptoLayoutFn crypto_dashboard_layout_fn;
    CryptoSetLayoutFn crypto_set_dashboard_layout_fn;
    CryptoAccessFn crypto_access_fn;
    UsernameFn username_fn;

    // ── DEX score policy (mcp_tools_dex.cpp) ────────────────────────────────────────────
    // The OBSERVED store text (what GET /api/v1/dex/score-policy serves) and the ONE write
    // path (apply_dex_score_policy) with the REST route's store closures, provider and clock
    // already bound; only the per-request audit sink is passed in. Both are EMPTY when the
    // deployment has no runtime-config store, and a handler then answers an internal error.
    using DexScorePolicyReadFn = DexScorePolicyProvider::ReadFn;
    using DexScorePolicyAuditFn = decltype(DexScorePolicyWriteDeps::audit);
    using DexScorePolicyApplyFn = std::function<DexScorePolicyWriteResult(
        const DexScorePolicyWriteRequest&, DexScorePolicyAuditFn)>;
    DexScorePolicyReadFn dex_score_policy_read_fn;
    DexScorePolicyApplyFn dex_score_policy_apply_fn;
    // The caller's session, resolved ONCE per write, and the session-bound audit writer the
    // domain rows go through (`AuthRoutes::audit_as_session_fn()`, the same std::function type
    // as `RestApiV1::AuditAsSessionFn`): REST binds every row to the session its route resolved
    // (#6065 PR-Q), so a credential that lapses mid-request cannot leave a row naming no one
    // while the write proceeds. `audit_fn` above re-resolves the caller per row.
    // A handler passes ONLY the session session_fn returned to audit_as_session_fn; the writer
    // stamps whatever session it is given.
    // AuditAsSessionFn is pinned to `AuthRoutes::AuditAsSessionFn` by static_assert in
    // mcp_server.cpp; SessionFn is wired from `AuthRoutes::resolve_session` (a member function,
    // so there is no alias to pin it to).
    using SessionFn = std::function<std::optional<auth::Session>(const httplib::Request&)>;
    using AuditAsSessionFn = std::function<bool(
        const httplib::Request&, const auth::Session&, const std::string& principal_role,
        const std::string& action, const std::string& result, const std::string& target_type,
        const std::string& target_id, const std::string& detail)>;
    SessionFn session_fn;
    AuditAsSessionFn audit_as_session_fn;

    // ── DEX fleet application usage (mcp_tools_dex.cpp) ─────────────────────────────────
    // A pure forward of DexApi::apps_usage on the SAME DexApi instance GET
    // /api/v1/dex/apps/usage calls (server.cpp), so the tool cannot read a different answer.
    // It applies no permission or audit rule: the handler gates and audits. `visible` is the
    // Forensics:Read gate's scope. EMPTY when the deployment has no DexApi, and the handler
    // then answers an internal error. Like SessionFn it has no alias twin to static_assert
    // against.
    using DexAppsUsageFn = std::function<std::expected<DexAppsUsageModel, DexUsageRefusal>(
        const std::string& window, const std::string& platform_scope, const DexUsageSlice& slice,
        std::int64_t floor, const authz::VisibleSet& visible)>;
    DexAppsUsageFn dex_apps_usage_fn;

    // Outbound connections (mcp_tools_outbound.cpp): the two reads of the connection store that
    // REST GET /api/v1/outbound/connections[/{id}] makes, and the health read that REST GET
    // /api/v1/outbound/connections/health makes. Read-only. Empty when the store is not wired.
    using OutboundListFn = std::function<
        std::expected<std::vector<outbound::Connection>, outbound::ConnectionError>()>;
    using OutboundGetFn =
        std::function<std::expected<outbound::Connection, outbound::ConnectionError>(
            std::int64_t id)>;
    OutboundListFn outbound_list_fn;
    OutboundGetFn outbound_get_fn;
    using OutboundHealthFn = outbound::HealthFn;
    OutboundHealthFn outbound_health_fn;

    // Stored request packs (mcp_tools_outbound_packs.cpp): the two reads of the pack store that
    // REST GET /api/v1/outbound/packs[/{id}] makes. Read-only. An empty closure is not wired.
    outbound::PackReads outbound_pack_reads;

    // Outbound requests (mcp_tools_outbound.cpp, and the approval gate in mcp_server.cpp): the
    // closures of the enqueue service and the request store that REST /api/v1/outbound/requests
    // uses. Unset members mean "not wired": every user answers an internal error.
    outbound::OutboundRequestPorts outbound_request_ports;

    // Outbound request resolution (PR 1.9; mcp_tools_outbound.cpp): the two closures of the
    // ResolutionService that REST POST /api/v1/outbound/requests/{id}/cancel and .../resolve use.
    // The service writes the audit rows and makes the one store change; the tools only adapt the
    // arguments and the answer. An unset closure means "not wired": the tool answers an internal
    // error and changes nothing.
    using OutboundCancelFn =
        std::function<outbound::ResolutionService::Result<outbound::ResolutionResult>(
            const outbound::Actor&, std::string_view id, const std::optional<std::string>& note)>;
    using OutboundResolveFn =
        std::function<outbound::ResolutionService::Result<outbound::ResolutionResult>(
            const outbound::Actor&, const outbound::ResolveCommand&)>;
    OutboundCancelFn outbound_cancel_fn;
    OutboundResolveFn outbound_resolve_fn;

    // Guardian Baseline create / update (mcp_tools_guardian_baseline.cpp): shape (ii) above. The
    // write closure is a pure forward of guardian::create_baseline / update_baseline, the same
    // functions the REST twin and the dashboard form call, with the stores already bound; the
    // handler passes the caller's username as the actor and the per-request writer of the
    // `attempted` audit row as `attempt` (the operation calls it after its reads and before its
    // first write, and a false answer means nothing was written). The handler refuses to call it
    // without an audit sink. The read closure is guardian::read_baseline_view over the same
    // stores. Both are EMPTY when the deployment has no Baseline store, and a handler then answers
    // an internal error.
    using GuardianBaselineWriteFn = std::function<guardian::BaselineOpResult(
        guardian::BaselineWriteMode mode, const std::string& baseline_id,
        const guardian::BaselineWriteInput& input, const std::string& actor,
        std::function<bool()> attempt)>;
    using GuardianBaselineReadFn =
        std::function<std::expected<std::optional<guardian::BaselineView>, std::string>(
            const std::string& baseline_id)>;
    GuardianBaselineWriteFn guardian_baseline_write_fn;
    GuardianBaselineReadFn guardian_baseline_read_fn;
    // Guardian Baseline deploy / delete (mcp_tools_guardian_baseline.cpp): the same shape (ii) as
    // the write closure above, a pure forward of guardian::deploy_baseline / delete_baseline with
    // the stores and the fleet push bound. A call that carries no `attempt` hook changes nothing.
    // The precheck closure is guardian::precheck_baseline_lifecycle over the same stores: every
    // refusal the operation gives before its hooks and its first write, with no write; the
    // approval gate of the two tools calls it so that a refused call mints and spends no ticket.
    // Both are EMPTY when the deployment has no Baseline store.
    using GuardianBaselineLifecycleFn = std::function<guardian::BaselineOpResult(
        guardian::BaselineLifecycleAction action, const std::string& baseline_id,
        const guardian::BaselineLifecycleInput& input, const std::string& actor,
        std::function<bool()> attempt)>;
    using GuardianBaselinePrecheckFn =
        std::function<std::expected<guardian::BaselineLifecyclePrecheck, guardian::BaselineOpResult>(
            guardian::BaselineLifecycleAction action, const std::string& baseline_id,
            const guardian::BaselineLifecycleInput& input)>;
    GuardianBaselineLifecycleFn guardian_baseline_lifecycle_fn;
    GuardianBaselinePrecheckFn guardian_baseline_precheck_fn;
    // Replay and preview of an outbound request (PR 2.4; mcp_tools_outbound.cpp): the two closures
    // of the same ResolutionService that REST POST .../replay and GET .../preview use. The preview
    // opens no credential and sends nothing, and reads with the caller's read scope
    // (`outbound_request_ports.read_scope`). Unset means "not wired", as above.
    using OutboundReplayFn =
        std::function<outbound::ResolutionService::Result<outbound::ResolutionResult>(
            const outbound::Actor&, const outbound::ReplayCommand&)>;
    using OutboundPreviewFn =
        std::function<outbound::ResolutionService::Result<outbound::ReplayPreview>(
            const outbound::Actor&, std::string_view id, const outbound::RequestReadScope&)>;
    OutboundReplayFn outbound_replay_fn;
    OutboundPreviewFn outbound_preview_fn;
};

} // namespace yuzu::server::mcp
