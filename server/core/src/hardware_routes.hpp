#pragma once

/// @file hardware_routes.hpp
/// /hardware — the ServiceNow-style Configuration-Item (CI) surface: a searchable,
/// filterable, sortable, paginated CI list and a per-device CI record with lens
/// tabs (Installed software, Tags). Package A (nav split + read surface) only —
/// the Actions lens (generic action runner) is added on top of this `Deps` struct
/// by feat/hardware-ci-actions without touching the routes registered here.
///
/// `InventoryDeviceRow`/`InventoryDevicesResult` are declared in `inventory_types.hpp`
/// (re-included by `inventory_routes.hpp`) and shared with
/// `hardware_list_model`/`inventory_ci_join` (the roster's PRODUCTION
/// source is the `build_hw_roster` body in server.cpp, handed to this module as its
/// unfiltered RosterFn). Query/sort/paginate/JSON logic lives in
/// `hardware_list_model.hpp` (PURE, no httplib) — this class only wires HTTP semantics
/// (auth, gates, audit) around it.
///
/// AUTH: the list and REST twin gate SOLELY on `FleetReadFn` (admit-then-filter,
/// ADR-0017 — never stacked with a second permission check for the same
/// securable:operation, the BLOCKING defect `FleetReadFn`'s own contract exists to
/// avoid). The CI record and its lenses gate on `scoped_perm_fn(Inventory,Read,id)`
/// — the tier + management-group chokepoint.

#include "authz_gates.hpp"           // authz::FleetReadGate
#include "command_capability.hpp"    // CommandCapability, ClassificationError
#include "device_containment_render.hpp" // kContainmentUi
#include "dex_routes.hpp"            // DexAgentResponse (ResponsesFn return type)
#include "execution_tracker.hpp"     // Execution (the sync status read)
#include "forensics_visibility.hpp"  // ForensicsVisibilityFn (#4990)
#include "hardware_action_form.hpp"  // ActionFormSpec
#include "hardware_ci_page_model.hpp" // hardware_ci_page::Reader (the bulk CI page)
#include "device_removals_epoch_bump.hpp" // EpochBumpFn + the shared bump body/audit/result text
#include "device_removals_page_model.hpp" // device_removals_page::Reader (the removals feed)
#include "hardware_list_model.hpp"
#include "inventory_routes.hpp"      // InventoryDeviceRow / InventoryDevicesResult reuse
#include "live_outcome.hpp"          // live::PollRecordDegradeFn (a callback type; no metrics header)
#include "quarantine_visible.hpp"    // QuarantineListFn (list pill)
#include "response_provenance.hpp" // CommandRecordLookupFn, SessionRecordOwnerAdmitsFn (#9163)
#include "revocation_source_service.hpp" // revocation_source::AdminDecision (the shared administrator verdict)
#include "audited_write.hpp"         // WriteGate (same-site gate for the sync POSTs)
#include "software_sync_decision.hpp" // software_sync::{Selector, Resolved, DispatchResult}
#include "software_sync_runner.hpp"   // software_sync::Runner (the shared fleet-run sequence)
#include "software_sync_status.hpp"   // software_sync::{StatusReadFn, UnfilteredFn, sync_status}

#include <atomic>
#include <cstdint>
#include <expected>
#include <mutex>
#include <unordered_map>

#include <httplib.h>

#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::server {

class HttpRouteSink;

// ── PURE renderers (implemented in hardware_ui.cpp) ──────────────────────────────
// Each returns a self-contained fragment. A degraded read renders an honest banner,
// never an empty table (ADR-0016 §7) — the same contract InventoryRoutes' renderers
// keep for the Software tab.

/// The CI list: KPI strip, search box, OS/status chips, breadcrumb, sortable table,
/// pagination. `roster_unavailable` = the RosterFn itself is unwired/failed (distinct
/// from `ci_degraded`, which only means the CI *columns* are blank on live rows).
std::string render_hardware_list_fragment(const HardwareListPage& page, bool ci_degraded,
                                          bool roster_unavailable, bool results_only = false,
                                          bool tags_degraded = false);

/// What the CI record may OFFER the caller beyond reading — computed by the route
/// (online state, agent version floor, Execute / Tag:Write probes) and passed to
/// the PURE renderers, so a renderer never decides authorization itself.
struct HwSyncAffordance {
    enum class State { Ready, Offline, Unsupported, NoExecute } state{State::Offline};
    std::string agent_version; // for the Unsupported note
};
struct HwCiAffordances {
    HwSyncAffordance sync;
    bool can_write_tags{false}; // Tag:Write probe passed → Add tag control renders
    // Tag:Delete is a different permission from Tag:Write; probed only when the Tags
    // lens is the active one (so a record view on another lens pays no extra probe).
    bool can_delete_tags{false};
    // Round-3 merge: the DEX/Guardian/Live lenses reuse device_routes.cpp's existing
    // fragments verbatim, which gate on scoped GuaranteedState:Read — a STRICTER
    // check than the Inventory:Read the CI record itself already passed. htmx does
    // not swap a 403, so the lens body checks this first and renders an honest note
    // instead of an hx-get a caller without the permission could never see resolve.
    bool can_read_guaranteed_state{false};
    /// Render the record banner placeholder, the Containment tab and the Containment lens body.
    /// Copied from HardwareRoutes::Deps; the default is the compile-time kContainmentUi.
    bool containment_ui{kContainmentUi};
};

/// The lens tab bar alone, id="hw-lens-bar" — factored out so a lens-only response
/// can prepend it as an out-of-band swap (round-2 item 6: without this the `on`
/// class only ever moves on a full record render, so clicking a tab never visibly
/// changes which tab looks active). `oob=true` emits `hx-swap-oob="true"` on the
/// wrapping div; the full record render uses `oob=false` since the bar is already
/// in the right place in the DOM.
std::string render_hardware_lens_bar(const std::string& agent_id, const std::string& active, bool oob,
                                     bool containment_ui = kContainmentUi);

/// The CI record: back link + header (hostname/OS/online/last-seen/agent id/Sync now)
/// + lens tabs + the active lens's body. `lens` in {"overview","software","tags","actions"}.
std::string render_hardware_ci_fragment(const std::string& agent_id, const HardwareCiDetail& detail,
                                        const std::string& lens, std::int64_t now_secs,
                                        const HwCiAffordances& aff);

/// ONLY the active lens's body (what the lens tabs and the sync poll swap into
/// `#hw-ci-lens`) — never the header, so a tab click can't nest a second one.
///
/// `digest` is the section-verdict seam (`served_section_verdict`): nullptr = `sha256_hex`; only a
/// test passes anything else, to drive the "server could not check the digest" state.
std::string render_hardware_lens_body(const std::string& agent_id, const HardwareCiDetail& detail,
                                      const std::string& lens, std::int64_t now_secs,
                                      const HwCiAffordances& aff, DigestFn digest = nullptr);

/// Sync-now poll: re-fetches the lens body every 2 s until the store's freshness
/// stamp passes `await_since` (the server clock at request time) or `n` reaches 30.
std::string render_hardware_sync_pending(const std::string& agent_id, const std::string& lens,
                                         std::int64_t await_since, int next_attempt,
                                         const std::string& command_id);
/// Terminal states of that poll: the agent refused (its own message, escaped), or
/// the wait budget ran out.
std::string render_hardware_sync_terminal(const std::string& agent_id, const std::string& lens,
                                          const std::string& refusal_output, bool timed_out);

std::string render_hardware_software_lens(const std::string& agent_id,
                                          const std::optional<std::vector<SoftwareEntry>>& software,
                                          bool truncated, bool online, const HwSyncAffordance& sync,
                                          std::optional<std::int64_t> software_last_seen = std::nullopt);

/// Tag dialog wording, shared by the tags lens, the bulk bar and their tests.
/// The environment value set is closed and exact-case (TagStore::set_tag_checked).
inline constexpr std::string_view kHwTagKeyHint =
    "Common keys: role, environment (Dev, UAT or Production, exact case), location, service.";
inline constexpr std::string_view kHwServiceTagSetNote =
    "Setting it creates no management group. The service "
    "tag decides which service-scoped API tokens can reach this device.";
inline constexpr std::string_view kHwServiceTagRemoveNote =
    "The service tag decides which service-scoped API tokens can reach this device. Removing it "
    "takes the device out of that service's scope.";

std::string render_hardware_tags_lens(const std::string& agent_id,
                                      const std::optional<std::vector<DeviceTag>>& tags,
                                      bool can_write, bool can_delete = false);

std::string render_hardware_not_found(const std::string& agent_id);

/// #5531: the roster read FAILED and nothing else about the device is readable —
/// distinct from `render_hardware_not_found`.
std::string render_hardware_roster_unreadable(const std::string& agent_id);

/// One plugin's advertised actions, as reported by a connected agent — a light
/// mirror of `AgentRegistry::PluginMeta` that keeps gRPC/registry headers out of
/// this header (only the .cpp wiring in server.cpp touches `AgentRegistry`
/// directly). Populated by `Deps::ActionsFn`.
struct HwPluginActions {
    std::string name;
    std::string version;
    std::vector<std::string> actions;
};

/// One row of the Actions lens's generic action runner. `cap` is `nullopt` when
/// `plugin.action` fails `CommandCapabilityRegistry::classify` (Unclassified —
/// not in the compile-time catalogue — or Ambiguous, two fragments claiming the
/// same pair) — POST /api/command would 400 either case, so the row renders
/// disabled rather than offering a Run button that can only fail.
struct HwActionRow {
    std::string plugin;
    std::string action;
    std::string description;
    std::optional<CommandCapability> cap;
    bool ambiguous{false};
    bool bad_ident{false};
    ActionFormSpec form;
};

enum class HwActionsState { Ready, Offline, NoExecute, Unavailable };

/// The Actions lens: every `plugin.action` the connected agent reports, grouped by
/// plugin, class-badged, each with its parameter form (or a free-form key=value
/// textarea when no schema is published). `Offline` = the agent has no live
/// session (actions dispatch to a connected agent only); `NoExecute` = the caller
/// lacks Execution:Execute for this device (the list/CI-record Read gate already
/// passed — this is a stricter probe, same idiom as the Live-info panel).
std::string render_hardware_actions_lens(const std::string& agent_id, const std::string& hostname,
                                         const std::vector<HwActionRow>& rows, HwActionsState state);

/// The Run button's dispatch result panel. Ordering here matches
/// `device_routes.cpp`'s live-info result idiom: Pending polls again via
/// `hx-trigger="load delay:700ms"`; a terminal state renders once and stops.
struct HwActionResultView {
    /// `NeedsForensicsRead` / `PermissionUnconfirmed` (#4990) end the poll with a notice: the caller
    /// cannot read this Forensics-tier plugin's reply for this device (a permission, not a timeout),
    /// or the permission check itself could not be completed (the notice points to the execution
    /// results; running the action again starts a new collection). Appended last: the phase
    /// number is part of the `hardware.action.result` audit detail.
    enum class Phase {
        Pending,
        Rendered,
        RenderedEmpty,
        Failed,
        TimedOut,
        NeedsForensicsRead,
        PermissionUnconfirmed
    } phase{Phase::Pending};
    std::string output;
    std::string error_detail;
    int attempt{1};
};

std::string render_hardware_result_pending(const std::string& agent_id, const std::string& command_id,
                                           const std::string& plugin, int next_attempt);

std::string render_hardware_action_result(const std::string& plugin, const std::string& action,
                                          const HwActionResultView& view);

/// /hardware route registration. Providers are injected closures (store-decoupled)
/// so every handler is unit-testable via `TestRouteSink` without a live Postgres —
/// same discipline as `InventoryRoutes`.
class HardwareRoutes {
public:
    using AuthFn = InventoryRoutes::AuthFn;
    /// Per-device tier + management-group scope gate (wraps require_scoped_permission).
    using ScopedPermFn =
        std::function<bool(const httplib::Request&, httplib::Response&,
                           const std::string& securable_type, const std::string& operation,
                           const std::string& agent_id)>;
    using AuditFn = InventoryRoutes::AuditFn;

    /// The route's SOLE authorization gate for the fleet-wide list + its REST twin.
    /// Same contract as `RestApiV1::FleetReadFn` / `authz::AuthRoutes::require_fleet_read`:
    /// `admitted == false` means the response is already fully rendered (401/403/503).
    using FleetReadFn =
        std::function<authz::FleetReadGate(const httplib::Request&, httplib::Response&,
                                           const std::string& securable_type,
                                           const std::string& operation)>;

    /// The UNFILTERED CI roster (all agents seen in the last 30 days, every scope) —
    /// `FleetReadFn`'s returned scope is the SOLE filter, applied by the route via
    /// `authz::in_scope`. Never pre-filter this closure's output; that would double
    /// up on `FleetReadFn`'s own scope (silently reconciling two different scope
    /// predicates is exactly the class of bug `FleetReadFn`'s doc comment warns
    /// about). Empty closure = route renders "unavailable" and 503s on the REST twin.
    /// A FAILED roster read (#5531) returns `roster_degraded = true` with empty
    /// rows: the fragment renders the roster-unavailable banner (still 200, htmx
    /// does not swap a 5xx) and the REST twin 503s — never an empty page.
    using RosterFn = std::function<InventoryDevicesResult()>;

    /// The full per-device CI record composition (identity + CI blob + software +
    /// tags — see `HardwareCiDetail`) — ONE closure shared verbatim by the dashboard
    /// fragment and the REST twin, so the two can never disagree on what "the CI
    /// record" contains. The Installed-software and Tags lenses render straight off
    /// this same struct rather than issuing a second per-lens fetch. The MCP twin
    /// `get_hardware_ci` (mcp_tools_hardware.cpp) calls this same closure through
    /// `mcp::ToolDeps`, so the REST and MCP records cannot diverge.
    /// `CiRead::WithSections` asks for the v2 per-section statuses and rows (read in the SAME
    /// snapshot as the record: no extra lease, one more set of statements in the same single-lease
    /// transaction): the REST record route, the MCP tool and the dashboard fragment's overview lens
    /// pass it; a sync-now poll tick passes it once, when its record proves newer and the overview
    /// page renders. Every other lens, a poll tick whose record is not newer and the actions lens
    /// pass `CiRead::RecordOnly` and get `ci_sections` NOT READ (`std::nullopt`), so they never pay
    /// for rows they do not render.
    using CiDetailFn = std::function<HardwareCiDetail(const std::string& agent_id, CiRead read)>;

    /// One connected agent's advertised plugins/actions — `nullopt` when the agent
    /// has no live session (actions are dispatch-to-a-connected-agent only, unlike
    /// the CI record which is offline-survivable).
    using ActionsFn = std::function<std::optional<std::vector<HwPluginActions>>(const std::string& agent_id)>;

    using ClassifyFn = std::function<std::expected<CommandCapability, ClassificationError>(
        std::string_view plugin, std::string_view action)>;

    /// Enabled `InstructionDefinition`s' `parameter_schema` for one plugin, keyed by
    /// action name (object-shaped schemas only — the same filter
    /// `discover_routes.cpp`'s catalogue join applies). An action with no entry
    /// renders the free-form key=value textarea.
    using SchemaFn =
        std::function<std::unordered_map<std::string, std::string>(const std::string& plugin)>;

    /// Reads the replies to `command_id` from `agent_id`. The `ResponseTierFilter` is REQUIRED
    /// (#4990): the caller names what it may read with respect to the Forensics tier, the store
    /// applies it in SQL.
    using ResponsesFn = std::function<std::vector<DexAgentResponse>(
        const std::string& command_id, const ResponseTierFilter& tier, const std::string& agent_id)>;

    /// True when `plugin` is a plugin of the composed capability catalogue (case-insensitive).
    /// Wired from `CommandCapabilityRegistry::knows_plugin`, never a hand-kept list. Unwired
    /// answers "not known": the Actions-lens result poll then refuses every command id.
    using KnownPluginFn = std::function<bool(const std::string& plugin)>;

    /// Per-device permission PROBE — a stricter check than the Read gate the
    /// record/list already passed, run against a throwaway `Response` so it never
    /// itself writes to the real one (the `dashboard_routes.cpp` permission-probe
    /// idiom). Used for `Execution:Execute` (actions, sync) and `Tag:Write` (tag
    /// controls). `true` = the caller holds `type:op` for this agent.
    using ScopedProbeFn = std::function<bool(const httplib::Request&, const std::string& securable_type,
                                             const std::string& operation, const std::string& agent_id)>;

    struct HwSyncDispatchResult {
        bool sent{false};
        std::string command_id;
    };
    /// Dispatch `__sync__.now {source}` to ONE connected agent as a system-reserved
    /// push (server.cpp: build_classified_command(system) + send_system_reserved +
    /// forward_gateway_pending — the Guardian-push path, never dispatch_confined,
    /// which would withhold `__sync__` as an unknown plugin). `sent=false` == the
    /// registry refused (no live session / stream write failed).
    using SyncDispatchFn = std::function<HwSyncDispatchResult(const std::string& agent_id,
                                                              const std::string& source)>;
    /// The live session's self-reported agent_version; nullopt == no session on THIS server
    /// process (sessions are per process, so a device attached to another replica reads the same
    /// as a disconnected one).
    using AgentVersionFn = std::function<std::optional<std::string>(const std::string& agent_id)>;
    /// One plugin's pre-serialised plugin-docs manifest JSON (`plugin_docs_manifest`),
    /// nullopt when no manifest documents that plugin.
    using ManifestFn = std::function<std::optional<std::string>(const std::string& plugin)>;

    /// DEX experience score 0-100 for one device (`dex_device_score`, one GROUP-BY
    /// query); -1 = not scored / store unwired. Called ONLY on the page's rendered
    /// rows (post filter/sort/paginate), never the whole roster — same discipline
    /// `device_routes.cpp`'s list already follows.
    using DexScoreFn = std::function<int(const std::string& agent_id)>;

    /// Type-level (not per-device) permission gate: same contract as `ScopedPermFn` minus
    /// the agent id — false means the response is already written.
    using SyncPermFn = std::function<bool(const httplib::Request&, httplib::Response&,
                                          const std::string& securable_type,
                                          const std::string& operation)>;
    /// The MFA step-up gate (`mfa_step_up.hpp`'s `StepUpFn`, restated so this header needs not
    /// include it): writes 401 and returns false when an enrolled caller's proof is stale. Empty =
    /// pass-through (a test seam; server.cpp always wires the shared closure).
    using StepUpFn = std::function<bool(const httplib::Request&, httplib::Response&,
                                        const auth::Session&, const std::string& action_label)>;
    /// The durable-administrator decision for the session (`revocation_source::decide_admin`, which
    /// composes `is_rbac_administrator` with `kRest` and, for a write, the regime re-check); the
    /// bump is a write. EMPTY refuses: the route answers 503, never an open gate.
    using AdminFn = std::function<revocation_source::AdminDecision(const auth::Session&, bool is_write)>;
    /// Counts one service-scoped token refused on the bump route (the securable it is counted under;
    /// `yuzu_auth_service_scope_default_denied_total{path_class="rest"}`). Empty = not counted.
    using ServiceScopeDeniedFn = std::function<void(const std::string& permission)>;
    /// One tracker row by id for `GET /api/v1/hardware/sync/{execution_id}`: `unexpected` = the read
    /// degraded (the route answers a retryable 503); an empty optional = no such execution.
    /// The MCP tool `get_software_sync_status` reads through the same two types.
    using SyncStatusFn = software_sync::StatusReadFn;
    /// Does the session hold an unfiltered Execution:Execute (it may read any sync run, not only
    /// its own)? Empty answers no.
    using SyncUnfilteredFn = software_sync::UnfilteredFn;
    struct Deps {
        AuthFn auth_fn;
        ScopedPermFn scoped_perm_fn;
        FleetReadFn fleet_read_fn;
        AuditFn audit_fn;
        RosterFn roster_fn;
        CiDetailFn ci_detail_fn;
        /// GET /api/v1/hardware-ci: the keyset read of the stored CI rows (production binds
        /// `DeviceInventoryStore::list_device_ci_after`). Reads the CI table directly, never
        /// the roster, in byte order of agent_id. Empty == the route answers 503.
        hardware_ci_page::Reader ci_page_reader;
        /// The collation gate the bulk read consults before it asks the store (see
        /// `device_ci_read_gate.hpp`). Production wires `&collation_gate_`; null means no gate
        /// (serves) and is for tests that build a Deps by hand.
        const std::atomic<pg::CollationGate>* ci_collation_gate{nullptr};
        /// The bulk-read concurrency cap (`bulk_read_slots.hpp`), shared with the MCP twin.
        /// Production wires `hardware_ci_read_slots_.get()`; null means no cap (serves) and is for
        /// tests that build a Deps by hand.
        BulkReadSlots* ci_read_slots{nullptr};
        /// Counts one bulk read refused as busy (`yuzu_hardware_ci_read_busy_total{surface}`).
        /// Empty = not counted (tests that do not look).
        std::function<void(hardware_ci_page::Surface)> ci_read_busy_fn;
        /// The `changed_since` watermark the FIRST response of a walk carries
        /// (`data.next_changed_since`; no cursor, no agent_id; a cursor page or a point read omits
        /// the key and never calls this): production binds
        /// `DeviceInventoryStore::device_ci_watermark` (the database clock minus the margin,
        /// `nullopt` on any failure). Empty is an UNWIRED provider and a first page answers 503,
        /// never a first response without the field (`hardware_ci_page::with_watermark`).
        hardware_ci_page::Watermark ci_watermark_fn;
        /// GET /api/v1/inventory/removals: the keyset read of the removal tombstones (production
        /// binds `DeviceInventoryStore::list_device_removals`), the epoch second the feed is complete
        /// from (`removals_complete_since`) and the watermark the FIRST response carries
        /// (`removals_watermark`); the database epoch every request reads is `removals_epoch_fn`
        /// below. Any of the four empty is an UNWIRED provider and the route
        /// answers 503, never an empty page. The route shares `ci_read_slots` and `ci_read_busy_fn`
        /// with the bulk CI read and takes no collation gate (it never orders by `agent_id`).
        device_removals_page::Reader removals_reader;
        device_removals_page::CompleteSince removals_complete_since_fn;
        device_removals_page::Watermark removals_watermark_fn;
        /// The database epoch the feed reads on EVERY request (production binds
        /// `DeviceInventoryStore::database_epoch`; `nullopt` = a failed read). Empty is an UNWIRED
        /// provider and the route answers 503, never a page without an epoch.
        device_removals_page::EpochProvider removals_epoch_fn;
        /// POST /api/v1/inventory/removals/epoch-bump: the operator bump (production binds
        /// `DeviceInventoryStore::bump_removals_epoch`). Empty answers 503. `removals_epoch_fn` above
        /// reads the epoch the `attempted` and `failure` rows name; the `success` row and the
        /// response take `previous_epoch` from the bump itself (read inside its transaction).
        device_removals_epoch_bump::EpochBumpFn removals_epoch_bump_fn;
        /// The durable-administrator gate of the bump, INSTEAD OF a securable (the Guardian policy
        /// generation raise's shape). Empty answers 503.
        AdminFn admin_fn;
        /// The service-scoped-token refusal's counter (`ServiceScopeDeniedFn`); optional.
        ServiceScopeDeniedFn service_scope_denied_fn;
        /// The MFA step-up of the bump, with the label `step_up_policy.hpp` carries for it.
        StepUpFn step_up_fn;
        ActionsFn actions_fn;
        ClassifyFn classify_fn;
        SchemaFn schema_fn;
        ResponsesFn responses_fn;
        /// #4990: the catalogue plugin lookup the result poll validates the command id's plugin
        /// prefix against (see `KnownPluginFn`).
        KnownPluginFn known_plugin_fn;
        ScopedProbeFn scoped_probe_fn;
        const std::unordered_map<std::string, std::string>* action_descriptions{nullptr};
        ManifestFn manifest_fn;           // parameter hints (R2.5)
        SyncDispatchFn sync_dispatch_fn;  // Sync now (R2.3)
        AgentVersionFn agent_version_fn;  // Sync now version floor (R2.3)
        DexScoreFn dex_score_fn;          // Devices-page merge (round 3)
        /// The authoritative active-quarantine read, for the list's Quarantined pill. Empty
        /// = no pill and no banner (the panel and lens have their own routes).
        QuarantineListFn quarantine_list_fn;
        /// Show every quarantine/containment control on the Hardware pages. False: no pill,
        /// row link, banner, panel, tab or lens, no list-time quarantine read, and the quarantine
        /// plugin's rows are left out of the Actions lens. The default is kContainmentUi.
        bool containment_ui{kContainmentUi};
        /// POST /api/v1/hardware/sync — the Software page's fleet/group/scope "Sync now".
        /// `sync_perm_fn` is the type-level Execution:Execute gate (it writes the 401/403).
        /// `sync_runner` is the run (confirmation, key state and join, resolve, pacing admission,
        /// cooldown, audit, send).
        /// `sync_perm_fn`, `auth_fn` or `sync_runner` empty == the route answers an AUDITED 500
        /// (result=failure, nothing sent): a missing derivation is a misconfiguration, not an
        /// outage.
        SyncPermFn sync_perm_fn;
        /// Shared with the MCP tool `sync_hardware_software` so the run keys, the joins, the
        /// cooldown and the pacing ledger bind BOTH surfaces: production wires one instance into
        /// both.
        std::shared_ptr<software_sync::Runner> sync_runner;
        /// GET /api/v1/hardware/sync/{execution_id}: the tracker read and the "may this caller read
        /// every sync run" answer. An empty `sync_status_fn` == 503 (never an empty 200); an empty
        /// `sync_unfiltered_fn` == nobody is unfiltered (a caller reads only the runs it started).
        SyncStatusFn sync_status_fn;
        SyncUnfilteredFn sync_unfiltered_fn;
        /// #9163: the Actions-lens result poll (`/fragments/hardware/ci/result`) reads a stored row
        /// only for a command id whose SERVER dispatch record names the plugin the id derives
        /// (`<plugin>-<hex>`) AND is owned by the polling session. Hardware actions are dispatched
        /// by `/api/command` (the `hwRunAction` page helper), never by this class, so the record
        /// owner is the operator who pressed Run. All three must be wired for any poll to render a
        /// result: an unwired lookup or owner closure reads no row and renders the same pending
        /// card as for a command with no rows yet (fail CLOSED, no oracle for which ids exist). The
        /// owner closure is the ONE built in server.cpp and shared with the Echo polls; a lookup
        /// degrade is reported under the surface `hardware_ci`, a miss and a refusal never.
        /// The `__sync__-` poll is out of this binding (a fixed system command, design ruling 5).
        CommandRecordLookupFn command_record_fn;
        SessionRecordOwnerAdmitsFn record_owner_admits_fn;
        live::PollRecordDegradeFn poll_record_degrade_fn;
        /// Same-site gate for the cookie-authorised sync POSTs (both the fleet and the
        /// per-device route). Unwired fails closed: a header-less request is refused.
        WriteGate write_gate;
        /// #4990: who may read Forensics-plugin rows out of the response store (see
        /// `forensics_visibility.hpp`). Unwired (empty) resolves to present-empty at the use site.
        ForensicsVisibilityFn forensics_visibility_fn;
        /// #4990: `ServerImpl::forensics_plugin_set_` (borrowed). Unwired (nullptr) refuses every
        /// row on the result poll, see `tier_filter_for`.
        const ForensicsPluginSet* forensics_plugins{nullptr};
    };

    void register_routes(httplib::Server& svr, Deps deps);
    void register_routes(HttpRouteSink& sink, Deps deps);

private:
    /// True iff the result poll for `command_id` may read stored rows: the dispatch record names
    /// `plugin` (the plugin the id derives) and the polling session owns it
    /// (`decide_poll_record_bind`, no fixed action: the operator chose it). False, with no lookup,
    /// for an unwired lookup or owner closure and for a command id that is not `[A-Za-z0-9_-]`.
    /// Counts a lookup DEGRADE (only) on `hardware_ci`.
    [[nodiscard]] bool poll_binds_(const auth::Session& session, const std::string& command_id,
                                   const std::string& plugin) const;

    /// What the CI record may offer THIS caller for THIS device (sync button state,
    /// tag controls) — probes run here, in the route layer, never in a renderer.
    HwCiAffordances affordances_for(const httplib::Request& req, const std::string& id,
                                    const HardwareCiDetail& detail) const;

    Deps deps_;

};

} // namespace yuzu::server
