/**
 * test_workflow_routes.cpp — coverage for `/fragments/executions` and
 * `/fragments/executions/{id}/detail`.
 *
 * Pattern matches test_rest_visualization.cpp + test_settings_routes_users.cpp:
 * register WorkflowRoutes against an in-process TestRouteSink and dispatch
 * synthesised requests directly into the captured handlers. No real socket →
 * no #438 TSan trap.
 *
 * Information-design contract being validated:
 *   - List filters by `definition_id` query param (PR 1.3).
 *   - List substitutes definition name when known; falls back to id stub.
 *   - List shows relative time + ISO-8601 UTC in title (no local time).
 *   - Sparkbar renders aria-label that summarises four counts.
 *   - Failed rows surface a UTF-8-safe truncation of the most recent error.
 *   - Detail returns 404 for unknown id; 403 when perm_fn denies.
 *   - Detail KPI strip: succeeded/failed counts + p50/p95 fall back to "—"
 *     when any agent is still running.
 *   - Detail agent grid switches to decile bucketing above 1024 agents.
 */

#include "command_capability.hpp" // BR-001: CommandCapability / CommandCapabilityRegistry fixture
#include "execution_event_bus.hpp"
#include "stream_budget.hpp"
#include "execution_tracker.hpp"
#include "instruction_authority.hpp" // restricted_binding_refusal
#include "instruction_param_schema.hpp" // ParamValidatorCache (Deps injection)
#include "instruction_schema_test_util.hpp"
#include "instruction_referrers.hpp"
#include "instruction_store.hpp"
#include "mcp_jsonrpc.hpp" // mcp::json_exceeds_depth / kMcpMaxJsonDepth
#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "policy_store.hpp"
#include "schedule_api_local.hpp" // ADR-0031 WS-A4 (seventh family): make_local_schedule_api
#include "schedule_engine.hpp" // full ScheduleEngine definition -- this harness constructs a real one (with_schedule_engine)
#include "test_schedule_api_double.hpp" // ADR-0031 WS-A4 (seventh family): FnScheduleApi
#include "test_workflow_api_double.hpp" // ADR-0031 WS-A4 (eighth family): FnWorkflowApi
#include "store_errors.hpp" // kDbErrorPrefix
#include "product_pack_store.hpp"
#include "response_store.hpp"
#include "test_forensics_tier_fixture.hpp"
#include "test_principal_lock_gate.hpp" // SqlFault: a REAL table moved aside in the throwaway DB
#include "test_instruction_store_faults.hpp" // WriteFault: every write to one table fails
#include "test_route_sink.hpp"
#include "test_stream_authority_api_helpers.hpp" // #7815: inert stream authority seam
#include "test_response_execution_authz_pg_helper.hpp"
#include "workflow_api_local.hpp" // ADR-0031 WS-A4 (eighth family): make_local_workflow_api
#include "workflow_engine.hpp"
#include "workflow_four_eyes.hpp" // FourEyesRefusalTracker
#include "workflow_model.hpp" // kStoredAgentIdsMax
#include "workflow_routes.hpp"

#include <catch2/catch_test_macros.hpp>
#include <libpq-fe.h>
#include <nlohmann/json.hpp>

#include "../test_helpers.hpp"
#include "../test_log_capture.hpp"
#include "test_policy_fragment_helper.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_set>
#include <utility>

namespace fs = std::filesystem;
using namespace yuzu::server;

// #4990: reads in this file are test oracles, not an operator surface, so they take no tier
// restriction (the tier itself is pinned in test_response_store.cpp / test_response_tier_filter.cpp).
namespace {
const auto kAllRows = yuzu::server::ResponseTierFilter::unrestricted_internal_consumer();
} // namespace
using yuzu::server::pg::PgConn;
using yuzu::server::pg::PgPool;
using yuzu::server::pg::PgResult;

namespace {

// BR-001 — a small, independent fixture (never the real catalogue — that is
// test_command_capability.cpp's job), mirroring test_command_routes.cpp's
// kFixture: one Forensics row (byte-identical to the real
// app_usage.summary row, capability_decls/plugin_action_catalogue_app_usage.hpp)
// for the single-target gate, one Destructive row (byte-identical to
// test_command_routes.cpp's echo.purge_source row) proving the same gate also
// covers Destructive rows reached through this route, and the pre-existing
// "test"/"list" pair used by every other test in this file deliberately stays
// OUT of this fixture so it keeps classifying as Unclassified (ClassifyMiss),
// pinning that an unclassified instruction's dispatch is untouched by this fix.
inline constexpr std::array<CommandCapability, 3> kBr001Fixture{{
    {
        .plugin = "app_usage",
        .action = "summary",
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "Forensics",
        .operation = yuzu::server::authz::Operation::Read,
        .risk_tier = yuzu::server::authz::RiskTier::Medium,
        .system_reserved = false,
        .execute_gate = ExecuteGate::AdminOrApproval,
    },
    {
        .plugin = "echo",
        .action = "purge_source",
        .dispatch_class = DispatchClass::Destructive,
        .mutability = Mutability::Irreversible,
        .securable = "Infrastructure",
        .operation = yuzu::server::authz::Operation::Delete,
        .risk_tier = yuzu::server::authz::RiskTier::High,
        .system_reserved = false,
        .execute_gate = ExecuteGate::None,
    },
    // A row that takes a delivered secret by reference (ADR-3011): the legacy execute judges the
    // reference before any record is written.
    {
        .plugin = "test",
        .action = "secret_scan",
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "Security",
        .operation = yuzu::server::authz::Operation::Read,
        .risk_tier = yuzu::server::authz::RiskTier::Medium,
        .system_reserved = false,
        .execute_gate = ExecuteGate::AdminOrApproval,
        .param_escalation_key = "secret_ref",
        .param_escalation_securable = "PluginSecret",
        .secret_param = "secret_ref",
    },
}};

// ResponseStore is now a migrated Postgres store (ADR-0039) — shares the
// "responsestore" template key with test_response_store.cpp (identical setup).
yuzu::test::PgTestTemplate responsestore_tpl{"responsestore", [](const std::string& dsn) {
    PgPool pool{{.conninfo = dsn, .size = 1}};
    ResponseStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("responsestore template: store failed to migrate");
}};

fs::path uniq(const std::string& prefix) {
    return yuzu::test::unique_temp_path(prefix + "-");
}

// Fault-injection helper for the #2146 A2-R1 Gate 8 degrade tests below: runs
// a raw statement over a fresh side connection (never the harness's own
// pool, so the tracker's `open_`/pool state stays otherwise healthy -- only
// the ONE targeted query fails). Mirrors test_rest_executions_v1_twins.cpp's
// identical `exec_sql` idiom.
void exec_sql(const std::string& dsn, const std::string& sql) {
    PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    PgResult r{PQexec(conn.get(), sql.c_str())};
    INFO(PQresultErrorMessage(r.get()));
    REQUIRE(r.ok());
}

struct ExecHarness {
    /// Declared BEFORE `sink`, so it destructs AFTER it. `sink` — not `routes` —
    /// owns the route lambdas that capture `&metrics`, so this ordering is what
    /// keeps the borrowed pointer valid for as long as a handler could run. An
    /// earlier revision declared it after `sink` and asserted the wrong
    /// invariant in a comment; structure, not prose (governance, cpp-safety).
    yuzu::MetricsRegistry metrics;
    /// BR-001 — the SAME capability_registry `command_routes.hpp`'s Deps
    /// carries, wired unconditionally (production never leaves it null; see
    /// `WorkflowRoutes::Deps::capability_registry`'s doc comment). Declared
    /// before `sink` for the same borrowed-pointer-lifetime reason as
    /// `metrics`/`registry` in `CommandHarness` (test_command_routes.cpp).
    CommandCapabilityRegistry capability_registry{std::span<const CommandCapability>(kBr001Fixture)};
    /// Four-eyes P2: what the legacy execute route's pre-check seam answers; unset = not refused.
    yuzu::server::FourEyesRefusalFn four_eyes_hook;
    /// The shared dispatch dry run (`Deps::authorize_dispatch`), wired only when the constructor
    /// is asked to (`wire_authorize_dispatch`); a test sets it before its request.
    yuzu::server::WorkflowAuthorizeFn authorize_hook;
    yuzu::server::test::TestRouteSink sink;

    /// Optional shared admission budget (ADR-0034). Default nullptr keeps every
    /// pre-existing test on the unmetered path; the admission tests pass one in.
    yuzu::server::detail::StreamBudget* stream_budget{nullptr};
    /// The server's draining state, read by the synchronous workflow-run routes (unset = never).
    std::function<bool()> draining;
    /// WP06 F4: the authorise-an-instruction closure a pack's PolicyFragment install asks, set by a
    /// test after construction. Only reached when the harness was built with
    /// `wire_authorize_instruction`; left unwired (the default) the route refuses a pack whose
    /// fragment names an instruction, as production does without the closure.
    yuzu::server::AuthorizeInstructionFn authorize_instruction_fn;
    /// #9402: the binding decision a pack's Policy document asks, set by a test after
    /// construction. Wired with the authoriser; the default admits.
    yuzu::server::PolicyBindingRefusalFn policy_binding_refusal_fn;

    fs::path instr_db, wf_db;
    std::unique_ptr<ExecutionTracker> tracker;
    std::unique_ptr<InstructionStore> instructions;
    std::unique_ptr<ResponseStore> responses;
    /// CDX-FV-03: opt-in WorkflowEngine so POST /api/workflows/:id/execute is
    /// reachable. Opt-in rather than always-on because every other test in this
    /// file leaves it nullptr, and a fourth SQLite file per harness would be
    /// unpaid cost on ~60 constructions (CLAUDE.md test-efficiency discipline).
    std::unique_ptr<WorkflowEngine> workflows;
    /// ADR-0031 WS-A4 (eighth family): the seam wrapping `workflows` above,
    /// wired into `wf_deps.workflow_api` below whenever `workflows` is
    /// constructed -- mirrors the production `workflow_engine_`-gated
    /// `workflow_api` construction in server.cpp exactly (no separate
    /// "is_open" gate — the seam's own calls surface that degrade).
    std::shared_ptr<WorkflowApi> workflow_api;
    /// #2146 A2-R1: opt-in real ScheduleEngine, same rationale as `workflows`
    /// above -- unpaid cost on every other test in this file, which is
    /// content with the pre-existing schedule_api==nullptr path.
    std::unique_ptr<ScheduleEngine> schedule_engine;
    /// ADR-0031 WS-A4 (seventh family): the seam wrapping `schedule_engine`
    /// above, wired into `wf_deps.schedule_api` below when
    /// `with_schedule_engine` is true -- mirrors the production
    /// `schedule_engine_`-gated `schedule_api` construction in server.cpp.
    std::shared_ptr<ScheduleApi> schedule_api;
    /// Opt-in `ProductPackStore` so `/api/product-packs*` (install/uninstall fan-out into
    /// InstructionStore/PolicyStore/WorkflowEngine, ADR-0064) is reachable. Opt-in for the same
    /// reason as `workflows` above — unpaid cost on every other test in this file.
    std::unique_ptr<ProductPackStore> product_pack_store;
    /// PR 3: per-execution SSE bus. Constructed BEFORE the tracker (see
    /// member-order comment) so the tracker can attach. Pointer is also
    /// passed into WorkflowRoutes::Deps so the SSE handler is registered.
    /// Defaults to non-null in the harness so SSE-route tests do not
    /// silently 503; tests that want to exercise the no-bus path build
    /// the deps inline.
    std::unique_ptr<ExecutionEventBus> event_bus;
    std::unique_ptr<ApprovalManager> approvals; ///< #7110: wired only with `with_approval_manager`

    bool perm_grant{true};
    /// #4990: the executions drawer serves its responses section only to a caller who also holds
    /// Response:Read, decided by the QUIET fleet-read probe (`response_probe`, the render-time
    /// probe: a 503 on its scratch response is "could not be checked", distinct from a refusal),
    /// and then only the rows the Forensics filter permits (`forensics`). Both default permissive
    /// so every pre-existing case keeps its meaning; the tier cases flip them. `probe_perm_fn` (the
    /// LOUD probe that writes a denial row per refused cookie session) answers true for everything
    /// and records every call in `loud_probe_log`, so a test can prove the drawer never uses it for
    /// Response:Read.
    enum class ResponseProbe { kAdmit, kDeny, kUnavailable };
    ResponseProbe response_probe{ResponseProbe::kAdmit};
    yuzu::server::authz::VisibleSet response_probe_scope{std::nullopt}; ///< Response:Read scope
    int response_probe_calls{0};
    std::vector<std::string> loud_probe_log;
    yuzu::server::test::ForensicsCaller forensics;
    /// #1712 / #3290 Phase 2 — the executions-drawer detail route's fake
    /// twin of require_fleet_read. Defaults to admit-unfiltered (nullopt
    /// scope) so every pre-existing detail test keeps the full-fleet path;
    /// a confinement test sets fleet_read_grant=false (403) or
    /// fleet_read_scope to a specific set.
    bool fleet_read_grant{true};
    yuzu::server::authz::VisibleSet fleet_read_scope{std::nullopt};
    /// guardian-confinement-2298: empty by default (an ordinary session);
    /// a test sets this to prove the /fragments/schedules service-scoped
    /// deny fires independently of perm_grant.
    std::string mock_token_scope_service;
    /// PR 2 hardening regression net: captures the execution_id passed to
    /// cmd_dispatch so a test can prove the FAST-agent race fix (mapping
    /// registered BEFORE dispatch). Empty when the dispatch path has no
    /// tracker context.
    std::string last_dispatch_execution_id;
    /// #1088 — override the (command_id, sent) pair the dispatch stub
    /// returns. Default keeps the legacy stub behavior (`"", 0`) so the
    /// route hits its 503 "no agents reached" branch (the PR-2 UP2-4
    /// regression-net path that does not exercise the response builder).
    /// Tests that need to reach the 200 response builder — e.g. asserting
    /// the new `execution_id` field in the response body — set these to
    /// non-default values.
    std::string dispatch_cmd_override;
    int dispatch_sent_override{0};
    /// BR4-001 regression net: fires synchronously from inside cmd_dispatch,
    /// after that step's dispatch is captured, so a test can mutate an
    /// instruction definition BETWEEN one step's dispatch and the NEXT step's
    /// dispatch_fn re-read of it — reproducing, deterministically and on one
    /// thread, the same "definition changed after the route's preflight but
    /// before dispatch_fn's own re-read" window a genuine concurrent editor
    /// would race into. Default empty (no-op) so no pre-existing test using
    /// cmd_dispatch is affected.
    std::function<void()> dispatch_side_effect;
    /// #3424/#3511 Gate 8 round-4 (quality-engineer): override the zero-reach
    /// discriminator fields the stub's ConfinedDispatchOutcome carries, so a
    /// test can exercise each of the 4-way 503 split's branches instead of
    /// only the generic catch-all every prior test here left at defaults.
    bool dispatch_containment_unreadable_override{false};
    // WS-4 4.2b Task D: mirrors dispatch_containment_unreadable_override --
    // the exact sibling (a degraded gateway routing-directory read).
    bool dispatch_route_unreadable_override{false};
    std::size_t dispatch_denied_quarantined_count_override{0};
    std::size_t dispatch_unknown_plugin_count_override{0};
    // #5294: the per-OS kill-switch discriminators.
    std::size_t dispatch_kill_switched_os_count_override{0};
    bool dispatch_os_gate_unreadable_override{false};
    /// PR #3939 review fix round: exercises the new scope_parse_error ->
    /// invalid_scope branch this route gained.
    std::optional<std::string> dispatch_scope_parse_error_override;
    /// ADR-3011: a build-time chokepoint refusal the stub's outcome carries (`denied`).
    std::optional<yuzu::server::detail::DispatchDenial> dispatch_denied_override;
    /// PR 4 audit-coverage regression net: captures every audit_fn call
    /// the routes layer makes so tests can assert the SSE handler's
    /// audit-on-success / audit-absence-on-denied policy (qe-S4).
    struct AuditCall {
        std::string action, result, target_type, target_id, detail;
    };
    std::vector<AuditCall> audit_calls;
    /// #4990: the one audit verb whose row does NOT persist through `persist_audit_fn`.
    std::string persist_fail_action;
    /// #2500 targeting-widening regression net. `dispatch_calls` is the
    /// load-bearing one: a refusal that still dispatched would be no fix at
    /// all, and the pre-#2500 bug was precisely a 200-with-dispatch. The
    /// captured targeting lets a test assert WHAT the sink was asked to reach
    /// rather than only that it was reached.
    int dispatch_calls{0};
    std::vector<std::string> last_dispatch_agent_ids;
    std::string last_dispatch_scope;
    /// K-R7-02: the exec_visible set the execute handler derived and threaded
    /// into the dispatch stub (the confinement the production dispatch_confined
    /// seam then applies). Mirrors test_mcp_server.cpp's last_dispatch_exec_visible.
    yuzu::server::authz::VisibleSet last_dispatch_exec_visible;
    /// #3136 blocker regression net: the RAW params map cmd_dispatch actually
    /// received, so a test can assert it still carries a sensitive value
    /// (e.g. grant_secret) even though the PERSISTED execution row's
    /// parameter_values must not.
    std::unordered_map<std::string, std::string> last_dispatch_params;
    /// PLAN-006: the full DispatchCaller (identity + exec_visible) the execute
    /// handler threaded into the dispatch stub, so a test can assert the
    /// principal half independently of last_dispatch_exec_visible above.
    yuzu::server::DispatchCaller last_dispatch_caller;
    /// K-R7-02 / PLAN-006: the reassignable per-request DispatchCaller
    /// derivation. Default returns a DispatchCaller whose exec_visible is
    /// nullopt (UNFILTERED) so every pre-existing workflow test keeps the
    /// full-fleet path; a confinement test overrides it with a specific set.
    WorkflowRoutes::CallerFn caller_fn{[](const httplib::Request&) -> yuzu::server::DispatchCaller {
        return yuzu::server::DispatchCaller{.exec_visible = yuzu::server::authz::VisibleSet{}};
    }};
    WorkflowRoutes routes;

    /// Per-process monotonic counter for execution IDs. Replaces the prior
    /// `std::hash<std::string>(...)` which violates the CLAUDE.md test rule
    /// against hash-of-thread-id / clock as uniqueness salt — the same
    /// principle applies to hash-of-string under MSVC's hash, which has had
    /// collision edge cases. Atomic so parallel test workers cannot collide.
    static inline std::atomic<int> exec_counter{0};

    /// `with_bus = false` opts out of constructing the per-execution event
    /// bus so SSE-handler 503-on-no-bus tests can exercise the path where
    /// the route is registered but the underlying bus is intentionally
    /// not wired (governance qe-S1).
    /// `wire_exec_visible = false` registers with an EMPTY CallerFn so the
    /// production execute handler's own fail-closed branch (unwired → present-
    /// empty deny-all) is exercised (K-R7-02).
    bool wire_exec_visible{true};

    /// #3565: `fleet_read_fn` is captured BY VALUE into the detail route's
    /// lambda at `register_routes` time (unlike DashboardRoutes' live
    /// per-request member read), so a test wanting the genuinely-unwired
    /// (empty std::function) contract must opt out HERE, at construction --
    /// setting `fleet_read_grant`/`fleet_read_scope` after the fact can't
    /// reach it, the closure is already captured.
    bool wire_fleet_read_fn{true};

    explicit ExecHarness(pg::PgPool& pool, bool with_bus = true,
                         yuzu::server::detail::StreamBudget* budget = nullptr,
                         bool wire_exec_visible_arg = true,
                         bool with_workflow_engine = false,
                         bool wire_fleet_read_fn_arg = true,
                         bool with_product_pack_store = false,
                         WorkflowRoutes::AuthFn auth_override = {},
                         WorkflowRoutes::FleetReadFn fleet_read_override = {},
                         // #2146 A2-R1: opt-in real ScheduleEngine so
                         // GET /api/v1/schedules' definition_id/enabled_only
                         // filters can be exercised end-to-end. Opt-in for
                         // the same reason as with_workflow_engine above --
                         // unpaid cost on every other test in this file,
                         // which is content with the pre-existing
                         // schedule_api==nullptr "Not available" path.
                         bool with_schedule_engine = false,
                         // ADR-0031 WS-A4 (seventh family): a test-supplied
                         // ScheduleApi (typically FnScheduleApi, see
                         // test_schedule_api_double.hpp) -- takes precedence
                         // over with_schedule_engine above, letting a test
                         // inject an arbitrary list_schedules result
                         // (including a store failure) without a real
                         // ScheduleEngine/Postgres connection. Same
                         // captured-by-value-at-construction contract as
                         // auth_override/fleet_read_override above.
                         std::shared_ptr<ScheduleApi> schedule_api_override = {},
                         // ADR-0031 WS-A4 (eighth family): a test-supplied
                         // WorkflowApi (typically FnWorkflowApi, see
                         // test_workflow_api_double.hpp) -- takes precedence
                         // over with_workflow_engine above, letting a test
                         // inject an arbitrary list_workflows/get_workflow/
                         // get_workflow_execution result (including a store
                         // failure) without a real WorkflowEngine/Postgres
                         // connection. Same captured-by-value-at-construction
                         // contract as schedule_api_override above.
                         std::shared_ptr<WorkflowApi> workflow_api_override = {},
                         // #5562: the shared parameter_schema validator cache
                         // ServerImpl owns. Empty = register_routes builds its own.
                         std::shared_ptr<instr::ParamValidatorCache> param_validators_override = {},
                         // The legacy execute route's run bound (unset = the production 60 s).
                         std::optional<std::chrono::milliseconds> workflow_run_budget_arg = {},
                         // M2: the definition-referrer lookup the pack uninstall consults for
                         // every InstructionDefinition item (unset = unwired, a fail-closed 503
                         // for such a pack).
                         yuzu::server::DefinitionReferrersFn referrers_arg = {},
                         // The PolicyStore a pack's PolicyFragment items are installed into and
                         // uninstalled from (unset = none, as every other test in this file).
                         yuzu::server::PolicyStore* policy_store_arg = nullptr,
                         // #7110: opt-in real ApprovalManager so a `role-gated` definition
                         // reaches the legacy execute handler's post-row approval-mode recheck
                         // (with none wired, any non-auto definition is 503 at entry).
                         bool with_approval_manager = false,
                         // WP06 F4: hand the route the authorise-an-instruction closure (the
                         // member `authorize_instruction_fn`, which a test sets).
                         bool wire_authorize_instruction = false,
                         // Four-eyes P2: hand the route the dispatch dry run (`authorize_hook`).
                         bool wire_authorize_dispatch = false)
        : stream_budget(budget),
          instr_db(uniq("wf-routes-inst")),
          wf_db(uniq("wf-routes-wf")) {
        wire_exec_visible = wire_exec_visible_arg;
        wire_fleet_read_fn = wire_fleet_read_fn_arg;
        for (auto& p : {instr_db, wf_db})
            fs::remove(p);

        // PR 3: bus must outlive the tracker (the tracker borrows the
        // bus pointer). Build the bus first when wanted; the no-bus
        // harness leaves event_bus as nullptr so the route registration
        // takes the 503 path.
        if (with_bus) {
            event_bus = std::make_unique<ExecutionEventBus>();
        }
        tracker = std::make_unique<ExecutionTracker>(pool);
        REQUIRE(tracker->is_open());
        if (event_bus) {
            tracker->set_event_bus(event_bus.get());
        }

        // ADR-0058: InstructionStore is now a migrated Postgres store — shares
        // the same pool/database as ResponseStore below (schema-per-store,
        // ADR-0008). instr_db (the old SQLite path) is now unused dead weight
        // in the fs::remove cleanup loops below, harmless (removing a path
        // nothing ever creates is a silent no-op).
        instructions = std::make_unique<InstructionStore>(pool);
        REQUIRE(instructions->is_open());
        responses = std::make_unique<ResponseStore>(pool, /*retention_days=*/0);
        REQUIRE(responses->is_open());
        if (with_approval_manager)
            approvals = std::make_unique<ApprovalManager>(pool);

        // ADR-0064: WorkflowEngine is now Postgres-backed — shares this harness's `pool`
        // (schema-per-store, ADR-0008), same as InstructionStore/ResponseStore above. wf_db (the
        // old SQLite path) is unused dead weight in the fs::remove cleanup loops below, harmless.
        if (with_workflow_engine) {
            workflows = std::make_unique<WorkflowEngine>(pool);
            REQUIRE(workflows->is_open());
        }
        // ADR-0031 WS-A4 (eighth family): an injected test double takes
        // precedence over the seam wrapping the real engine constructed
        // above (see workflow_api_override's own doc comment) -- the seam,
        // not the raw engine, is what Deps actually takes now for the read
        // triad.
        if (workflow_api_override) {
            workflow_api = workflow_api_override;
        } else if (workflows) {
            workflow_api = make_local_workflow_api(*workflows);
        }

        if (with_product_pack_store) {
            product_pack_store = std::make_unique<ProductPackStore>(pool);
            REQUIRE(product_pack_store->is_open());
            product_pack_store->set_require_signed_packs(false); // unsigned test bundles
        }

        // ADR-0031 WS-A4 (seventh family): an injected test double takes
        // precedence over constructing a real engine (see
        // schedule_api_override's own doc comment above).
        if (schedule_api_override) {
            schedule_api = schedule_api_override;
        } else if (with_schedule_engine) {
            // #2146 A2-R1: ScheduleEngine is Postgres-backed (ADR-0065) --
            // shares this harness's `pool` (schema-per-store, ADR-0008), same
            // as WorkflowEngine/InstructionStore/ResponseStore above.
            schedule_engine = std::make_unique<ScheduleEngine>(pool);
            REQUIRE(schedule_engine->is_open());
            // ADR-0031 WS-A4 (seventh family): the seam, not the raw engine,
            // is what Deps actually takes now.
            schedule_api = make_local_schedule_api(*schedule_engine);
        }

        WorkflowRoutes::AuthFn auth_fn =
            [this](const httplib::Request&,
                   httplib::Response&) -> std::optional<auth::Session> {
            auth::Session s;
            s.username = "tester";
            s.role = auth::Role::admin;
            s.token_scope_service = mock_token_scope_service;
            return s;
        };
        if (auth_override)
            auth_fn = std::move(auth_override);
        auto perm_fn = [this](const httplib::Request&, httplib::Response& res, const std::string&,
                              const std::string&) -> bool {
            if (!perm_grant) {
                res.status = 403;
                return false;
            }
            return true;
        };
        // #1712 / #3290 Phase 2 — the executions-drawer detail route's SOLE
        // gate. Fails 403 when fleet_read_grant is false (mirrors perm_fn's
        // deny shape); admits with fleet_read_scope otherwise (nullopt =
        // unfiltered, the default).
        WorkflowRoutes::FleetReadFn fleet_read_fn =
            [this](const httplib::Request&, httplib::Response& res, const std::string&,
                   const std::string&) -> yuzu::server::authz::FleetReadGate {
            if (!fleet_read_grant) {
                res.status = 403;
                return {false, yuzu::server::authz::deny_all()};
            }
            auth::Session s; // the session `auth_fn` above resolves
            s.username = "tester";
            s.role = auth::Role::admin;
            s.token_scope_service = mock_token_scope_service;
            return {true, fleet_read_scope, s};
        };
        if (fleet_read_override)
            fleet_read_fn = std::move(fleet_read_override);
        auto audit_fn = [this](const httplib::Request&, const std::string& action,
                               const std::string& result, const std::string& target_type,
                               const std::string& target_id, const std::string& detail) -> bool {
            audit_calls.push_back({action, result, target_type, target_id, detail});
            return true;
        };
        auto emit_fn = [](const std::string&, const httplib::Request&) {
        };
        auto scope_fn = [](const std::string&,
                           const std::string&) -> std::pair<std::size_t, std::size_t> {
            return {0, 0};
        };
        // PR 2: cmd_dispatch signature gained `execution_id` parameter so
        // the dispatch path can register the command_id→execution_id
        // mapping with AgentServiceImpl BEFORE any RPC is sent (UP2-4
        // race close). The test stub captures the last (command_id,
        // execution_id) pair for assertion.
        auto cmd_dispatch = [this](const std::string&, const std::string&,
                                   const std::vector<std::string>& agent_ids,
                                   const std::string& scope_expr,
                                   const std::unordered_map<std::string, std::string>& params,
                                   const std::string& execution_id,
                                   const yuzu::server::DispatchCaller& caller)
            -> yuzu::server::ConfinedDispatchOutcome {
            last_dispatch_execution_id = execution_id;
            // #2500: capture what the sink was actually asked to target.
            ++dispatch_calls;
            last_dispatch_agent_ids = agent_ids;
            last_dispatch_scope = scope_expr;
            last_dispatch_params = params;
            // K-R7-02 / PLAN-006: capture the confinement + identity threaded
            // into dispatch.
            last_dispatch_exec_visible = caller.exec_visible;
            last_dispatch_caller = caller;
            if (dispatch_side_effect)
                dispatch_side_effect();
            return {.sent = dispatch_sent_override,
                   .scope_parse_error = dispatch_scope_parse_error_override,
                   .denied_quarantined_count = dispatch_denied_quarantined_count_override,
                   .command_id = dispatch_cmd_override,
                   .containment_unreadable = dispatch_containment_unreadable_override,
                   .unknown_plugin_count = dispatch_unknown_plugin_count_override,
                   .kill_switched_os_count = dispatch_kill_switched_os_count_override,
                   .os_gate_unreadable = dispatch_os_gate_unreadable_override,
                   .route_unreadable = dispatch_route_unreadable_override,
                   .denied = dispatch_denied_override};
        };

        // PR 2.5 (#670): deps-struct refactor. WorkflowRoutes::register_routes
        // takes a single `Deps` aggregate so PR 3's SSE bus addition is a
        // single new field, not a 17th parameter.
        WorkflowRoutes::Deps wf_deps;
        wf_deps.auth_fn = auth_fn;
        wf_deps.perm_fn = perm_fn;
        if (wire_fleet_read_fn)
            wf_deps.fleet_read_fn = fleet_read_fn;
        // else: leave genuinely default-constructed (empty std::function) --
        // production's own unwired-misconfiguration contract (#3565).
        wf_deps.audit_fn = audit_fn;
        // #4990: the persist-reporting twin the drawer's response.forensics.read row goes through.
        wf_deps.persist_audit_fn = [this](const httplib::Request&, const std::string& action,
                                          const std::string& result,
                                          const std::string& target_type,
                                          const std::string& target_id,
                                          const std::string& detail) -> bool {
            audit_calls.push_back({action, result, target_type, target_id, detail});
            return action != persist_fail_action;
        };
        wf_deps.emit_fn = emit_fn;
        wf_deps.scope_fn = scope_fn;
        wf_deps.execution_tracker = tracker.get();
        wf_deps.instruction_store = instructions.get();
        wf_deps.approval_manager = approvals.get();
        wf_deps.command_dispatch_fn = cmd_dispatch;
        // K-R7-02 / PLAN-006: wire the DispatchCaller derivation (or leave it
        // EMPTY so the handler's own fail-closed path runs). The wired form
        // delegates to the reassignable member so a test can override it after
        // construction.
        if (wire_exec_visible) {
            wf_deps.caller_fn = [this](const httplib::Request& req) -> yuzu::server::DispatchCaller {
                return caller_fn ? caller_fn(req) : yuzu::server::DispatchCaller{};
            };
        }
        wf_deps.response_store = responses.get();
        wf_deps.forensics_plugins = &yuzu::server::test::forensics_plugin_set();
        wf_deps.forensics_visibility_fn = forensics.fn();
        wf_deps.probe_perm_fn = [this](const httplib::Request&, const std::string& type,
                                       const std::string& op) {
            loud_probe_log.push_back(type + ":" + op);
            return true;
        };
        wf_deps.response_probe_fn = [this](const httplib::Request&, httplib::Response& res,
                                           const std::string& type, const std::string& op)
            -> yuzu::server::authz::FleetReadGate {
            ++response_probe_calls;
            CHECK(type == "Response");
            CHECK(op == "Read");
            switch (response_probe) {
            case ResponseProbe::kAdmit:
                return {true, response_probe_scope};
            case ResponseProbe::kUnavailable:
                res.status = 503;
                return {false, yuzu::server::authz::deny_all()};
            case ResponseProbe::kDeny:
                break;
            }
            res.status = 403;
            return {false, yuzu::server::authz::deny_all()};
        };
        // CDX-FV-03: nullptr unless opted in, so /api/workflows/* keeps its 503
        // path for every pre-existing test.
        wf_deps.workflow_engine = workflows.get();
        // ADR-0031 WS-A4 (eighth family), was CDX-FV-03's raw engine — nullptr
        // unless opted in, so /api/v1/workflows[/{id}] and
        // /api/v1/workflow-executions/{id} keep their 503 path for every
        // pre-existing test that leaves with_workflow_engine=false.
        wf_deps.workflow_api = workflow_api;
        wf_deps.product_pack_store = product_pack_store.get();
        wf_deps.referrers_fn = std::move(referrers_arg);
        wf_deps.policy_store = policy_store_arg;
        wf_deps.schedule_api = schedule_api; // ADR-0031 WS-A4 (seventh family), was #2146 A2-R1's raw engine
        // PR 3 — wire the per-execution event bus. The SSE handler at
        // /sse/executions/{id} returns 503 at request time when this is
        // nullptr but is still registered, which is the qe-S1 path.
        wf_deps.execution_event_bus = event_bus.get();
        wf_deps.stream_budget = stream_budget; // ADR-0034 admission (nullptr = unmetered)
        // #7815: a null seam answers 503 at attach; an inert one never rechecks inside a test.
        // The unwired case is pinned in test_stream_executions_sse.cpp.
        wf_deps.stream_authority_api = yuzu::test::inert_stream_authority_api();
        wf_deps.draining = [this] { return draining && draining(); };
        wf_deps.workflow_run_budget = workflow_run_budget_arg;
        wf_deps.metrics = &metrics;            // #2500 targeting-refusal counter
        wf_deps.capability_registry = &capability_registry; // BR-001 targeting gate
        wf_deps.four_eyes_refusal = [this](const std::string& plugin, const std::string& action) {
            return four_eyes_hook ? four_eyes_hook(plugin, action)
                                  : std::optional<yuzu::server::detail::DispatchDenialReason>{};
        };
        wf_deps.param_validators = std::move(param_validators_override);
        if (wire_authorize_dispatch)
            wf_deps.authorize_dispatch = [this](const yuzu::server::DispatchCaller& caller,
                                                std::string_view plugin, std::string_view action) {
                return authorize_hook(caller, plugin, action);
            };
        if (wire_authorize_instruction) {
            wf_deps.authorize_instruction_fn =
                [this](const httplib::Request& req,
                       const std::string& id) -> yuzu::server::InstructionAuthority {
                if (authorize_instruction_fn)
                    return authorize_instruction_fn(req, id);
                yuzu::server::InstructionAuthority unset;
                unset.status = 503;
                unset.message = "test authoriser not set";
                return unset;
            };
            wf_deps.policy_binding_refusal_fn =
                [this](const httplib::Request& req,
                       const std::string& pairs) -> std::optional<yuzu::server::InstructionAuthority> {
                if (policy_binding_refusal_fn)
                    return policy_binding_refusal_fn(req, pairs);
                return std::nullopt;
            };
        }
        routes.register_routes(sink, std::move(wf_deps));
        // A browser sends these on every same-origin write; execute refuses a cookie-session
        // dispatch without them (the cross-site tests clear or override them).
        sink.default_headers = {{"Host", "yuzu.test"}, {"Origin", "https://yuzu.test"}};
    }

    ~ExecHarness() {
        workflows.reset();
        responses.reset();
        instructions.reset();
        // PR 3: drop tracker BEFORE the bus — tracker borrows event_bus_,
        // so the bus must outlive the tracker through its destructor.
        tracker.reset();
        event_bus.reset();
        // Use the noexcept overload — destructors must not throw even if
        // a separate remove failure (e.g. file already gone, parent dir
        // missing) happens.
        std::error_code ec;
        for (auto& p : {instr_db, wf_db}) {
            fs::remove(p, ec);
            fs::remove(p.string() + "-wal", ec);
            fs::remove(p.string() + "-shm", ec);
        }
    }

    /// Insert a definition by id with a friendly display name. `plugin`/
    /// `action` default to the pre-existing "test"/"list" pair every other
    /// test in this file relies on (deliberately absent from
    /// `kBr001Fixture`, so it classifies Unclassified/ClassifyMiss); BR-001
    /// tests pass a pair present in that fixture instead.
    void make_def(const std::string& id, const std::string& name,
                  const std::string& plugin = "test", const std::string& action = "list") {
        InstructionDefinition d;
        d.id = id;
        d.name = name;
        d.type = "question";
        d.plugin = plugin;
        d.action = action;
        auto created = instructions->create_definition(d);
        REQUIRE(created.has_value());
    }

    /// CDX-FV-03: single-step workflow whose one step runs `instruction_id`.
    /// Returns the engine-minted workflow id for the execute URL.
    std::string make_workflow(const std::string& display_name, const std::string& instruction_id) {
        REQUIRE(workflows); // constructed with with_workflow_engine=true
        const std::string yaml = "kind: Workflow\n"
                                 "metadata:\n"
                                 "  displayName: " +
                                 display_name +
                                 "\n"
                                 "spec:\n"
                                 "  steps:\n"
                                 "    - instruction: " +
                                 instruction_id + "\n";
        auto id = workflows->create_workflow(yaml);
        REQUIRE(id.has_value());
        return *id;
    }

    /// BR4-001: two-step workflow, one step per instruction id, both
    /// executed in order — needed to reproduce the late-mutation race
    /// (mutate the SECOND step's instruction from a dispatch_side_effect
    /// fired while dispatching the FIRST).
    std::string make_workflow2(const std::string& display_name,
                                const std::string& instruction_id_1,
                                const std::string& instruction_id_2) {
        REQUIRE(workflows);
        const std::string yaml = "kind: Workflow\n"
                                 "metadata:\n"
                                 "  displayName: " +
                                 display_name +
                                 "\n"
                                 "spec:\n"
                                 "  steps:\n"
                                 "    - instruction: " +
                                 instruction_id_1 +
                                 "\n"
                                 "    - instruction: " +
                                 instruction_id_2 + "\n";
        auto id = workflows->create_workflow(yaml);
        REQUIRE(id.has_value());
        return *id;
    }

    /// Create an execution row and return its id.
    std::string make_exec(const std::string& definition_id, const std::string& status,
                          int agents_targeted, int agents_success, int agents_failure,
                          int64_t dispatched_at = 1735689600 /* 2025-01-01 */,
                          const std::string& dispatched_by = "tester") {
        Execution e;
        // Atomic counter, not std::hash, per CLAUDE.md test isolation rules.
        e.id = "exec-" + std::to_string(exec_counter.fetch_add(1));
        e.definition_id = definition_id;
        e.status = status;
        e.dispatched_by = dispatched_by;
        e.dispatched_at = dispatched_at;
        e.agents_targeted = agents_targeted;
        e.agents_success = agents_success;
        e.agents_failure = agents_failure;
        e.agents_responded = agents_success + agents_failure;
        e.completed_at =
            (agents_targeted == agents_success + agents_failure) ? dispatched_at + 60 : 0;
        auto id = tracker->create_execution(e);
        REQUIRE(id.has_value());
        return *id;
    }

    /// Insert a response into the response store. PR 2: callers can stamp
    /// execution_id directly to exercise query_by_execution; leaving it
    /// empty exercises the legacy timestamp-window fallback path.
    void store_response(const std::string& command_id, const std::string& agent_id,
                        const std::string& output, const std::string& execution_id = "",
                        int64_t timestamp = 1735689610, const std::string& plugin = "") {
        StoredResponse r;
        r.plugin = plugin;
        r.instruction_id = command_id;
        r.agent_id = agent_id;
        r.status = 1;
        r.output = output;
        r.timestamp = timestamp;
        r.execution_id = execution_id;
        responses->store(r);
    }

    /// Stamp a per-agent status row.
    void agent_status(const std::string& exec_id, const std::string& agent_id,
                      const std::string& status, int exit_code = 0, const std::string& error = {},
                      int64_t completed_at = 1735689660) {
        AgentExecStatus s;
        s.agent_id = agent_id;
        s.status = status;
        s.dispatched_at = 1735689600;
        s.first_response_at = 1735689610;
        s.completed_at = completed_at;
        s.exit_code = exit_code;
        s.error_detail = error;
        tracker->update_agent_status(exec_id, s);
    }
};

} // namespace

// ── List handler ────────────────────────────────────────────────────────────

TEST_CASE("executions list: empty state", "[pg][workflow][executions][list]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    auto res = h.sink.Get("/fragments/executions");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("No executions yet") != std::string::npos);
}

TEST_CASE("executions list: renders definition name not bare id", "[pg][workflow][executions][list]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-known", "Inspect Service");
    h.make_exec("def-known", "completed", 5, 5, 0);

    auto res = h.sink.Get("/fragments/executions");
    REQUIRE(res);
    CHECK(res->status == 200);
    // Friendly definition name is present.
    CHECK(res->body.find("Inspect Service") != std::string::npos);
    // id-prefix fallback is NOT what's shown when a name is known.
    CHECK(res->body.find(">def-known<") == std::string::npos);
}

TEST_CASE("executions list: id stub fallback when definition is unknown",
          "[pg][workflow][executions][list]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_exec("def-orphan-12345-rest", "completed", 5, 5, 0);

    auto res = h.sink.Get("/fragments/executions");
    REQUIRE(res);
    CHECK(res->status == 200);
    // First 12 chars of the id should appear.
    CHECK(res->body.find("def-orphan-1") != std::string::npos);
}

TEST_CASE("executions list: definition_id query filter", "[pg][workflow][executions][list]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-A", "Definition A");
    h.make_def("def-B", "Definition B");
    h.make_exec("def-A", "completed", 3, 3, 0);
    h.make_exec("def-B", "completed", 4, 4, 0);

    auto filtered = h.sink.Get("/fragments/executions?definition_id=def-A");
    REQUIRE(filtered);
    CHECK(filtered->status == 200);
    CHECK(filtered->body.find("Definition A") != std::string::npos);
    CHECK(filtered->body.find("Definition B") == std::string::npos);
}

TEST_CASE("executions list: failed row carries first-error preview + stripe class",
          "[pg][workflow][executions][list]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-flake", "Flaky");
    auto eid = h.make_exec("def-flake", "completed", 2, 1, 1);
    // The exec is "completed" with 1 failure; populate the agent error so the
    // correlated subquery in query_executions surfaces it.
    h.agent_status(eid, "ok-agent", "success");
    h.agent_status(eid, "bad-agent", "failure", 1, "EACCES: permission denied");

    auto res = h.sink.Get("/fragments/executions");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("EACCES: permission denied") != std::string::npos);
    // Failed row class — the row is marked exec-row--completed because agg
    // status is "completed" with at least one failure; the stripe is governed
    // by agents_failure > 0 → exec-row--failed when status itself is "failed".
    // Here we just check the error preview surfaces; row-class behaviour is
    // covered separately for status == "failed".
}

TEST_CASE("executions list: status=failed gets exec-row--failed class",
          "[pg][workflow][executions][list]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-X", "X");
    h.make_exec("def-X", "failed", 1, 0, 1);

    auto res = h.sink.Get("/fragments/executions");
    REQUIRE(res);
    CHECK(res->body.find("exec-row--failed") != std::string::npos);
}

TEST_CASE("executions list: time cell carries ISO-8601 UTC in title",
          "[pg][workflow][executions][list]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-T", "Time");
    h.make_exec("def-T", "completed", 1, 1, 0, /*dispatched_at=*/1735689600);

    auto res = h.sink.Get("/fragments/executions");
    REQUIRE(res);
    // ISO appears in title= for forensic copy/paste.
    CHECK(res->body.find("2025-01-01T00:00:00Z") != std::string::npos);
}

TEST_CASE("executions list: sparkbar aria-label summarises counts",
          "[pg][workflow][executions][list]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-K", "K");
    h.make_exec("def-K", "completed", 50, 47, 3);

    auto res = h.sink.Get("/fragments/executions");
    REQUIRE(res);
    CHECK(res->body.find("47 succeeded, 3 failed, 0 running, 0 pending of 50") !=
          std::string::npos);
}

TEST_CASE("executions list: zero-agent execution renders empty-state sparkbar",
          "[pg][workflow][executions][list]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-Z", "Zero");
    h.make_exec("def-Z", "completed", 0, 0, 0);

    auto res = h.sink.Get("/fragments/executions");
    REQUIRE(res);
    CHECK(res->body.find("no agents matched scope") != std::string::npos);
}

// ── Operate Executions page: `view=page` list ──────────────────────────────

namespace {
/// The `data-execution-id` values of a page-view body, in order.
std::vector<std::string> page_ids(const std::string& body) {
    std::vector<std::string> out;
    const std::string needle = "data-execution-id=\"";
    for (auto at = body.find(needle); at != std::string::npos; at = body.find(needle, at)) {
        at += needle.size();
        out.push_back(body.substr(at, body.find('"', at) - at));
    }
    return out;
}
std::size_t occurrences(const std::string& hay, const std::string& needle) {
    std::size_t n = 0;
    for (auto at = hay.find(needle); at != std::string::npos; at = hay.find(needle, at + needle.size()))
        ++n;
    return n;
}
} // namespace

TEST_CASE("executions page list: the status filter returns exactly the matching ids",
          "[pg][workflow][executions][list][page]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-P", "Page def");
    const auto running = h.make_exec("def-P", "running", 3, 0, 0);
    const auto done = h.make_exec("def-P", "succeeded", 3, 3, 0);
    const auto failed = h.make_exec("def-P", "completed", 3, 1, 2);

    auto only = h.sink.Get("/fragments/executions?view=page&status=succeeded");
    REQUIRE(only);
    CHECK(only->status == 200);
    CHECK(page_ids(only->body) == std::vector<std::string>{done});

    auto all = h.sink.Get("/fragments/executions?view=page");
    REQUIRE(all);
    auto ids = page_ids(all->body);
    std::sort(ids.begin(), ids.end());
    auto want = std::vector<std::string>{running, done, failed};
    std::sort(want.begin(), want.end());
    CHECK(ids == want);
    CHECK(all->body.find("data-count=\"3\"") != std::string::npos);
    // Unconfined page view: the fleet strip comes first, counting finished executions only.
    CHECK(all->body.rfind("<section class=\"readout stats\"", 0) == 0);
    CHECK(all->body.find("<div class=\"v\">2</div><div class=\"l\">Finished, all time") !=
          std::string::npos);
    auto plain = h.sink.Get("/fragments/executions");
    REQUIRE(plain);
    CHECK(plain->body.find("readout stats") == std::string::npos);
    CHECK(all->body.find("Page def") != std::string::npos);
    // The page view is NOT the drawer markup, and the drawer view is not the page markup.
    CHECK(all->body.find("onclick=") == std::string::npos);
    auto drawer = h.sink.Get("/fragments/executions");
    REQUIRE(drawer);
    CHECK(drawer->body.find("ops-list") == std::string::npos);
    CHECK(drawer->body.find("data-slot") == std::string::npos);
}

TEST_CASE("executions page list: an unknown filter is a 200 note, not an empty list",
          "[pg][workflow][executions][list][page]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-I", "I");
    h.make_exec("def-I", "completed", 1, 1, 0);

    for (const char* path :
         {"/fragments/executions?view=page&status=bogus",
          "/fragments/executions?status=bogus", // the drawer view validates too
          "/fragments/executions?view=page&definition_id=a%20b",
          "/fragments/executions?definition_id=%3Cscript%3E"}) {
        INFO(path);
        auto res = h.sink.Get(path);
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(res->body.find("data-invalid=\"") != std::string::npos);
        CHECK(res->body.find("Unknown filter.") != std::string::npos);
        CHECK(res->body.find("data-execution-id") == std::string::npos);
        CHECK(res->body.find("No executions") == std::string::npos);
    }
    // A definition_id past the 128-character bound is invalid too.
    auto longid = h.sink.Get("/fragments/executions?view=page&definition_id=" + std::string(129, 'a'));
    REQUIRE(longid);
    CHECK(longid->body.find("data-invalid=\"definition_id\"") != std::string::npos);
}

TEST_CASE("executions page list: an unknown filter is answered before the tracker is read",
          "[pg][workflow][executions][list][page]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-O", "O");
    h.make_exec("def-O", "completed", 1, 1, 0);

    // With the tracker table hidden a read degrades; an invalid filter must still be named
    // as invalid, which only holds when validation runs before the read.
    exec_sql(db.dsn(), "ALTER TABLE execution_tracker.executions RENAME TO executions_hidden_order");
    auto res = h.sink.Get("/fragments/executions?view=page&status=bogus");
    exec_sql(db.dsn(), "ALTER TABLE execution_tracker.executions_hidden_order RENAME TO executions");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("data-invalid=\"status\"") != std::string::npos);
    CHECK(res->body.find("data-degraded") == std::string::npos);
}

TEST_CASE("executions page list: empty filter values mean no filter",
          "[pg][workflow][executions][list][page]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-E", "E");
    const auto a = h.make_exec("def-E", "completed", 1, 1, 0);
    const auto b = h.make_exec("def-E", "running", 1, 0, 0);

    auto res = h.sink.Get("/fragments/executions?view=page&status=&definition_id=");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("data-invalid") == std::string::npos);
    auto ids = page_ids(res->body);
    std::sort(ids.begin(), ids.end());
    auto want = std::vector<std::string>{a, b};
    std::sort(want.begin(), want.end());
    CHECK(ids == want);
}

TEST_CASE("executions page list: truncation is known, not guessed",
          "[pg][workflow][executions][list][page]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-T50", "T");
    for (int i = 0; i < 50; ++i)
        h.make_exec("def-T50", "completed", 1, 1, 0, 1735689600 + i);

    auto exact = h.sink.Get("/fragments/executions?view=page");
    REQUIRE(exact);
    CHECK(exact->body.find("data-truncated=\"0\"") != std::string::npos);
    CHECK(occurrences(exact->body, "<tr class=\"row\"") == 50);
    CHECK(exact->body.find("Older executions are not listed") == std::string::npos);

    h.make_exec("def-T50", "completed", 1, 1, 0, 1735689600 + 50);
    auto over = h.sink.Get("/fragments/executions?view=page");
    REQUIRE(over);
    CHECK(over->body.find("data-truncated=\"1\"") != std::string::npos);
    CHECK(occurrences(over->body, "<tr class=\"row\"") == 50);
    CHECK(over->body.find("Showing the 50 most recent. Older executions are not listed.") !=
          std::string::npos);
    // The default view still returns its 50 and no page markup.
    auto drawer = h.sink.Get("/fragments/executions");
    REQUIRE(drawer);
    CHECK(occurrences(drawer->body, "data-execution-id=\"") == 50);
}

TEST_CASE("executions page list: empty copy follows the filter and links only when true",
          "[pg][workflow][executions][list][page]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);

    auto none = h.sink.Get("/fragments/executions?view=page");
    REQUIRE(none);
    CHECK(none->body.find("data-state=\"empty\"") != std::string::npos);
    CHECK(none->body.find("No executions yet.") != std::string::npos);
    CHECK(none->body.find("href=\"/instructions\"") != std::string::npos);

    auto filtered = h.sink.Get("/fragments/executions?view=page&status=running");
    REQUIRE(filtered);
    CHECK(filtered->body.find("No executions match these filters.") != std::string::npos);
    CHECK(filtered->body.find("No executions yet.") == std::string::npos);
    CHECK(filtered->body.find("href=\"/instructions\"") == std::string::npos);

    // A confined caller gets the scope-truthful copy and no link.
    h.fleet_read_scope = yuzu::server::authz::VisibleSet{std::unordered_set<std::string>{"nobody"}};
    auto confined = h.sink.Get("/fragments/executions?view=page");
    REQUIRE(confined);
    CHECK(confined->body.find("data-confined=\"1\"") != std::string::npos);
    CHECK(confined->body.find("No executions visible in your scope.") != std::string::npos);
    CHECK(confined->body.find("href=\"/instructions\"") == std::string::npos);
}

TEST_CASE("executions page list: a confined page view serves exactly the confined rows",
          "[pg][workflow][executions][list][page][confinement]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-C", "C");
    const auto mixed = h.make_exec("def-C", "completed", 2, 1, 1, 1735689600, "carol");
    h.agent_status(mixed, "agent-in", "success");
    h.agent_status(mixed, "agent-out", "failure", 1, "SECRET-OUT-ERR");
    const auto hidden = h.make_exec("def-C", "completed", 1, 0, 1, 1735689601, "carol");
    h.agent_status(hidden, "agent-out", "failure", 1, "SECRET-OUT-ONLY");

    h.fleet_read_scope = yuzu::server::authz::VisibleSet{std::unordered_set<std::string>{"agent-in"}};
    auto res = h.sink.Get("/fragments/executions?view=page");
    REQUIRE(res);
    CHECK(page_ids(res->body) == std::vector<std::string>{mixed});
    CHECK(res->body.find("data-confined=\"1\"") != std::string::npos);
    CHECK(res->body.find("SECRET-OUT") == std::string::npos);
    CHECK(res->body.find("agent-out") == std::string::npos);
    // Counters recomputed from the in-scope device only: 1 of 1, no failure.
    CHECK(res->body.find("1 of 1</span>") != std::string::npos);
    CHECK(res->body.find("1 failed") == std::string::npos);
}

TEST_CASE("executions page list: the page view writes no audit row",
          "[pg][workflow][executions][list][page]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-A1", "A1");
    h.make_exec("def-A1", "completed", 1, 1, 0);
    auto res = h.sink.Get("/fragments/executions?view=page");
    REQUIRE(res);
    CHECK(res->body.find("data-execution-id") != std::string::npos);
    CHECK(h.audit_calls.empty());
}

// ── Detail handler ──────────────────────────────────────────────────────────

TEST_CASE("executions detail: 404 on unknown id", "[pg][workflow][executions][detail]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    auto res = h.sink.Get("/fragments/executions/exec-does-not-exist/detail");
    REQUIRE(res);
    CHECK(res->status == 404);
}

// ── Operate Executions page: `view=page` detail ────────────────────────────

TEST_CASE("executions page detail: the selected panel and exactly one audit row",
          "[pg][workflow][executions][detail][page]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-S", "Selected def");
    const auto eid = h.make_exec("def-S", "running", 4, 1, 1);

    auto res = h.sink.Get("/fragments/executions/" + eid + "/detail?view=page");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("data-slot=\"selected\"") != std::string::npos);
    CHECK(res->body.find("data-execution-id=\"" + eid + "\"") != std::string::npos);
    CHECK(res->body.find("Selected def") != std::string::npos);
    CHECK(res->body.find("2 of 4 responded") != std::string::npos);
    // The drawer's markup is not part of the page view.
    CHECK(res->body.find("exec-detail-grid") == std::string::npos);

    int views = 0;
    for (const auto& a : h.audit_calls)
        if (a.action == "execution.detail.view" && a.result == "success" && a.target_id == eid)
            ++views;
    CHECK(views == 1);
}

TEST_CASE("executions page detail: hidden and unknown ids are indistinguishable",
          "[pg][workflow][executions][detail][page][confinement]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-H", "H");
    const auto hidden = h.make_exec("def-H", "completed", 1, 0, 1, 1735689600, "carol");
    h.agent_status(hidden, "agent-out", "failure", 1, "SECRET-HIDDEN-ERR");
    h.fleet_read_scope = yuzu::server::authz::VisibleSet{std::unordered_set<std::string>{"agent-in"}};

    auto a = h.sink.Get("/fragments/executions/" + hidden + "/detail?view=page");
    auto b = h.sink.Get("/fragments/executions/exec-does-not-exist/detail?view=page");
    REQUIRE(a);
    REQUIRE(b);
    CHECK(a->status == 404);
    CHECK(b->status == 404);
    CHECK(a->body == b->body);
    CHECK(a->body.find("SECRET-HIDDEN") == std::string::npos);
    // Each refusal is one denied row with the same non-distinguishing detail text.
    std::vector<std::string> details;
    for (const auto& c : h.audit_calls) {
        CHECK(c.result == "denied");
        details.push_back(c.detail);
    }
    REQUIRE(details.size() == 2);
    CHECK(details[0] == details[1]);
}

TEST_CASE("executions page detail: a confined panel redacts and recomputes",
          "[pg][workflow][executions][detail][page][confinement]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-R", "R");
    const auto eid = h.make_exec("def-R", "completed", 3, 2, 1, 1735689600, "carol");
    h.agent_status(eid, "agent-in", "success");
    h.agent_status(eid, "agent-out-1", "success");
    h.agent_status(eid, "agent-out-2", "failure", 1, "SECRET-PANEL-ERR");
    h.fleet_read_scope = yuzu::server::authz::VisibleSet{std::unordered_set<std::string>{"agent-in"}};

    auto res = h.sink.Get("/fragments/executions/" + eid + "/detail?view=page");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("data-confined=\"1\"") != std::string::npos);
    // Scope and parameters: the redaction constant, twice, and nothing else.
    CHECK(occurrences(res->body, "(redacted - confined view)") == 2);
    // Recomputed from the one in-scope device: 1 of 1, never the stored 3.
    CHECK(res->body.find("1 of 1 responded") != std::string::npos);
    CHECK(res->body.find("of 3 responded") == std::string::npos);
    CHECK(res->body.find("agent-out") == std::string::npos);
    CHECK(res->body.find("SECRET-PANEL") == std::string::npos);
}

TEST_CASE("executions page detail: the devices slot follows the selected slot and the drawer is "
          "unchanged",
          "[pg][workflow][executions][detail][page][devices]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-V", "V def");
    const auto eid = h.make_exec("def-V", "running", 3, 2, 1);
    h.agent_status(eid, "agent-ok", "success");
    h.agent_status(eid, "agent-bad", "failure", 1, "boom");

    auto page = h.sink.Get("/fragments/executions/" + eid + "/detail?view=page");
    REQUIRE(page);
    REQUIRE(page->status == 200);
    const auto sel = page->body.find("data-slot=\"selected\"");
    const auto dev = page->body.find("data-slot=\"devices\"");
    REQUIRE(sel != std::string::npos);
    REQUIRE(dev != std::string::npos);
    CHECK(sel < dev);
    for (const char* stamp : {"id=\"exec-kpi-", "exec-kpi-value", "data-agent-id=\"agent-bad\"",
                              "per-agent-row-", "per-agent-status", "per-agent-exit-code"})
        CHECK(page->body.find(stamp) != std::string::npos);
    CHECK(page->body.find("2 reported, <b>1</b> not yet") != std::string::npos);
    CHECK(page->body.find("exec-detail-sidebar") == std::string::npos);

    // The drawer keeps its sidebar and carries no slot wrapper at all.
    auto drawer = h.sink.Get("/fragments/executions/" + eid + "/detail");
    REQUIRE(drawer);
    CHECK(drawer->body.find("exec-detail-sidebar") != std::string::npos);
    CHECK(drawer->body.find("data-slot") == std::string::npos);
    CHECK(drawer->body.find("exec-detail-grid") != std::string::npos);
}

TEST_CASE("executions page detail: the per-device table is capped in page view only",
          "[pg][workflow][executions][detail][page][devices]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-C", "C def");
    const auto eid = h.make_exec("def-C", "completed", 501, 501, 0);
    for (int i = 0; i < 501; ++i)
        h.agent_status(eid, "agent-" + std::to_string(i), "success");

    auto page = h.sink.Get("/fragments/executions/" + eid + "/detail?view=page");
    REQUIRE(page);
    CHECK(occurrences(page->body, "id=\"per-agent-row-") == 500);
    CHECK(page->body.find("Showing 500 of 501 reporting devices, failures first.") !=
          std::string::npos);

    auto drawer = h.sink.Get("/fragments/executions/" + eid + "/detail");
    REQUIRE(drawer);
    CHECK(occurrences(drawer->body, "id=\"per-agent-row-") == 501);
    CHECK(drawer->body.find("Showing 500 of") == std::string::npos);
}

TEST_CASE("executions page detail: a confined devices slot hides the dispatched count and "
          "out-of-scope devices",
          "[pg][workflow][executions][detail][page][devices][confinement]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-X", "X def");
    const auto eid = h.make_exec("def-X", "running", 3, 1, 0, 1735689600, "carol");
    h.agent_status(eid, "agent-in", "success");
    h.agent_status(eid, "agent-out-1", "success");
    h.agent_status(eid, "agent-out-2", "failure", 1, "SECRET-DEV-ERR");
    h.fleet_read_scope = yuzu::server::authz::VisibleSet{std::unordered_set<std::string>{"agent-in"}};

    auto res = h.sink.Get("/fragments/executions/" + eid + "/detail?view=page");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    CHECK(res->body.find("data-slot=\"devices\"") != std::string::npos);
    CHECK(res->body.find("not yet") == std::string::npos);
    CHECK(res->body.find("1 reported") != std::string::npos);
    CHECK(res->body.find("agent-out") == std::string::npos);
    CHECK(res->body.find("SECRET-DEV") == std::string::npos);
    // Total is the visible count (1), never the stored targeted 3.
    CHECK(res->body.find("<div class=\"v exec-kpi-value\">1</div><div class=\"l\">Total</div>") !=
          std::string::npos);
}

TEST_CASE("executions drawer: a device the server gave up on is counted and listed as failed "
          "(#3844)",
          "[pg][workflow][executions][detail][confinement]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-G", "G def");
    const auto eid = h.make_exec("def-G", "completed", 3, 1, 0, 1735689600, "carol");
    h.agent_status(eid, "agent-in", "success");
    h.agent_status(eid, "agent-running", "running");
    REQUIRE(h.tracker->record_dispatch_targets(
        eid,
        {{"agent-in", yuzu::server::TargetDisposition::Contacted},
         {"agent-silent", yuzu::server::TargetDisposition::Contacted},
         {"agent-lost", yuzu::server::TargetDisposition::Contacted},
         {"agent-running", yuzu::server::TargetDisposition::Contacted},
         {"agent-out", yuzu::server::TargetDisposition::Contacted}},
        /*connected_only=*/false));
    // What the deadline sweep stores for a device it gives up on: an outcome on the target,
    // with no agent row (silent, lost, out) or over a stored `running` one.
    exec_sql(db.dsn(), "UPDATE execution_tracker.execution_target SET outcome = 'timed_out' "
                       "WHERE agent_id IN ('agent-silent', 'agent-running', 'agent-out')");
    exec_sql(db.dsn(), "UPDATE execution_tracker.execution_target SET outcome = 'unknown' "
                       "WHERE agent_id = 'agent-lost'");

    const auto failed_kpi = [](int n) {
        return "exec-kpi-value--err\">" + std::to_string(n) + "</div>";
    };
    auto all = h.sink.Get("/fragments/executions/" + eid + "/detail");
    REQUIRE(all);
    REQUIRE(all->status == 200);
    CHECK(all->body.find(failed_kpi(4)) != std::string::npos);
    CHECK(occurrences(all->body, "status-failed\">timed_out</span>") == 3);
    CHECK(occurrences(all->body, "status-failed\">unknown</span>") == 1);
    // Exit code and duration are both dashed, also over the stored running row.
    CHECK(occurrences(all->body, "<td class=\"per-agent-exit-code\">—</td><td>—</td>") == 4);
    CHECK(occurrences(all->body, "agent-cell agent-cell--failed") == 4);
    CHECK(all->body.find("data-given-up-unread") == std::string::npos);

    // Confined: only the in-scope silent device is added, and the total counts what is shown.
    h.fleet_read_scope = yuzu::server::authz::VisibleSet{
        std::unordered_set<std::string>{"agent-in", "agent-silent"}};
    auto scoped = h.sink.Get("/fragments/executions/" + eid + "/detail");
    REQUIRE(scoped);
    REQUIRE(scoped->status == 200);
    CHECK(scoped->body.find(failed_kpi(1)) != std::string::npos);
    CHECK(scoped->body.find("exec-kpi-value\">2</div><div class=\"exec-kpi-label\">Total</div>") !=
          std::string::npos);
    CHECK(occurrences(scoped->body, "status-failed\">timed_out</span>") == 1);
    CHECK(scoped->body.find("agent-out") == std::string::npos);

    // The extra read fails: the stored rows are still served, with a notice, not a 503.
    h.fleet_read_scope = std::nullopt;
    exec_sql(db.dsn(),
             "ALTER TABLE execution_tracker.execution_target RENAME TO target_hidden_3844");
    auto degraded = h.sink.Get("/fragments/executions/" + eid + "/detail");
    exec_sql(db.dsn(),
             "ALTER TABLE execution_tracker.target_hidden_3844 RENAME TO execution_target");
    REQUIRE(degraded);
    CHECK(degraded->status == 200);
    CHECK(degraded->body.find("data-given-up-unread=\"true\"") != std::string::npos);
    CHECK(degraded->body.find("agent-in") != std::string::npos);
    CHECK(degraded->body.find("agent-silent") == std::string::npos);

    // The same failure for a confined viewer: the notice, and still only in-scope rows.
    h.fleet_read_scope = yuzu::server::authz::VisibleSet{
        std::unordered_set<std::string>{"agent-in", "agent-silent"}};
    exec_sql(db.dsn(),
             "ALTER TABLE execution_tracker.execution_target RENAME TO target_hidden_3844");
    auto confined = h.sink.Get("/fragments/executions/" + eid + "/detail");
    exec_sql(db.dsn(),
             "ALTER TABLE execution_tracker.target_hidden_3844 RENAME TO execution_target");
    REQUIRE(confined);
    CHECK(confined->status == 200);
    CHECK(confined->body.find("data-given-up-unread=\"true\"") != std::string::npos);
    CHECK(confined->body.find("agent-in") != std::string::npos);
    CHECK(confined->body.find("agent-running") == std::string::npos);
}

TEST_CASE("executions drawer: a given-up device sorts as failed, stays out of the duration "
          "figures and adds no response rows (#3844)",
          "[pg][workflow][executions][detail]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-D", "D def");
    const auto eid = h.make_exec("def-D", "completed", 5, 1, 1, 1735689600, "carol");
    h.agent_status(eid, "agent-ok", "success");                        // 60 s
    h.agent_status(eid, "agent-failed", "failure", 1, {}, 1735689610); // 10 s
    // Answered an hour after dispatch, after the server had given up on it.
    h.agent_status(eid, "agent-late", "success", 0, {}, 1735693200);
    // The server's UNKNOWN outcome with a stored finish time (30 s): it is a given-up device too.
    h.agent_status(eid, "agent-unknown", "success", 0, {}, 1735689630);
    REQUIRE(h.tracker->record_dispatch_targets(
        eid,
        {{"agent-ok", yuzu::server::TargetDisposition::Contacted},
         {"agent-failed", yuzu::server::TargetDisposition::Contacted},
         {"agent-late", yuzu::server::TargetDisposition::Contacted},
         {"agent-unknown", yuzu::server::TargetDisposition::Contacted},
         {"agent-silent", yuzu::server::TargetDisposition::Contacted}},
        /*connected_only=*/false));
    exec_sql(db.dsn(), "UPDATE execution_tracker.execution_target SET outcome = 'timed_out' "
                       "WHERE agent_id IN ('agent-late', 'agent-silent')");
    exec_sql(db.dsn(), "UPDATE execution_tracker.execution_target SET outcome = 'unknown' "
                       "WHERE agent_id = 'agent-unknown'");
    // Untagged rows are joined on the devices that reported a status: agent-silent never
    // reported, so its stored response is left out.
    h.store_response("def-D", "agent-ok", "from-ok", "", 1735689610, "os_info");
    h.store_response("def-D", "agent-silent", "from-silent", "", 1735689610, "os_info");

    auto res = h.sink.Get("/fragments/executions/" + eid + "/detail");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    const auto& body = res->body;
    const auto row = [&](const std::string& agent) {
        return body.find("per-agent-row-" + eid + "-" + agent);
    };
    REQUIRE(row("agent-ok") != std::string::npos);
    CHECK(row("agent-late") < row("agent-ok"));
    CHECK(row("agent-silent") < row("agent-ok"));
    CHECK(row("agent-unknown") < row("agent-ok"));
    // Among the failed, a shown duration sorts ahead of the given-up device's hour.
    CHECK(row("agent-failed") < row("agent-late"));
    CHECK(row("agent-failed") < row("agent-unknown"));
    // Counted by the server's outcome, not the stored answer: the unknown device is failed, so
    // the one success is agent-ok and the four failures are failed, late, unknown and silent.
    CHECK(body.find("exec-kpi-value--ok\">1</div><div class=\"exec-kpi-label\">Succeeded") !=
          std::string::npos);
    CHECK(body.find("exec-kpi-value--err\">4</div><div class=\"exec-kpi-label\">Failed") !=
          std::string::npos);
    // Only the 10 s and 60 s rows count: with the hour included both figures would read 1m 0s,
    // and with the unknown device's 30 s included both would read 30.0 s.
    CHECK(body.find("exec-kpi-value\">10.0 s</div><div class=\"exec-kpi-label\">p50 duration") !=
          std::string::npos);
    CHECK(body.find("exec-kpi-value\">10.0 s</div><div class=\"exec-kpi-label\">p95 duration") !=
          std::string::npos);
    // The 60 s row fills the bar scale.
    CHECK(body.find("duration-bar--succeeded\" style=\"width:100%\" role=\"img\" "
                    "aria-label=\"60000 ms\"") != std::string::npos);
    CHECK(body.find("title=\"agent-late · timed_out\"") != std::string::npos);
    // No duration is shown for it, though its stored finish time would give 30000 ms.
    CHECK(body.find("title=\"agent-unknown · unknown\"") != std::string::npos);
    CHECK(body.find("30000 ms") == std::string::npos);
    CHECK(body.find("title=\"agent-ok · success · 60000 ms\"") != std::string::npos);
    CHECK(body.find("Show responses (1)") != std::string::npos);
    CHECK(body.find("from-silent") == std::string::npos);
}

TEST_CASE("executions drawer: given-up devices count as failed in the over-1024 buckets (#3844)",
          "[pg][workflow][executions][detail]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-B", "B def");
    const auto eid = h.make_exec("def-B", "completed", 1100, 0, 0, 1735689600, "carol");
    std::vector<yuzu::server::DispatchTarget> targets;
    for (int i = 0; i < 1100; ++i)
        targets.push_back({"agent-" + std::to_string(10000 + i),
                           yuzu::server::TargetDisposition::Contacted});
    REQUIRE(h.tracker->record_dispatch_targets(eid, targets, /*connected_only=*/false));
    exec_sql(db.dsn(), "UPDATE execution_tracker.execution_target SET outcome = 'timed_out'");

    auto res = h.sink.Get("/fragments/executions/" + eid + "/detail");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    CHECK(occurrences(res->body, "agent-cell agent-cell--bucket agent-cell--failed") == 10);
    CHECK(res->body.find("Decile 1: 0 succeeded / 110 failed / 0 running / 0 pending") !=
          std::string::npos);
}

TEST_CASE("executions list: Enter or Space clicks the row, so the drawer loads (#3844)",
          "[pg][workflow][executions][list]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-K", "K def");
    h.make_exec("def-K", "succeeded", 1, 1, 0);
    auto res = h.sink.Get("/fragments/executions");
    REQUIRE(res);
    // The load is `hx-trigger="click once"`: calling the toggle alone would never fetch it.
    // A held key repeats keydown: only the first one may click, or the drawer flickers open and
    // shut (tests/test_exec_drawer_behaviour.py runs this handler).
    CHECK(res->body.find("{event.preventDefault();if(!event.repeat)this.click();}") !=
          std::string::npos);
    CHECK(res->body.find("preventDefault();toggleExecDetail(this)") == std::string::npos);
}

TEST_CASE("executions page detail: the responses list is scope-filtered before the total and "
          "capped at 50 rows",
          "[pg][workflow][executions][detail][page][devices][confinement]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-R", "R def");
    const auto eid = h.make_exec("def-R", "completed", 53, 53, 0);
    std::unordered_set<std::string> visible;
    for (int i = 0; i < 52; ++i) {
        const auto agent = "agent-" + std::to_string(i);
        visible.insert(agent);
        h.store_response("def-R", agent, "visible-output-" + std::to_string(i), eid);
    }
    h.store_response("def-R", "agent-hidden", "HIDDEN-OUTPUT", eid);

    // Unconfined: every stored row is counted, 50 are shown, and the cap note says so.
    auto all = h.sink.Get("/fragments/executions/" + eid + "/detail?view=page");
    REQUIRE(all);
    REQUIRE(all->status == 200);
    CHECK(all->body.find("Show responses (53)") != std::string::npos);
    CHECK(all->body.find("Showing 50 of 53.") != std::string::npos);

    // Confined: the out-of-scope row is neither shown nor counted.
    h.fleet_read_scope = yuzu::server::authz::VisibleSet{visible};
    auto scoped = h.sink.Get("/fragments/executions/" + eid + "/detail?view=page");
    REQUIRE(scoped);
    REQUIRE(scoped->status == 200);
    CHECK(scoped->body.find("Show responses (52)") != std::string::npos);
    CHECK(scoped->body.find("Showing 50 of 52.") != std::string::npos);
    CHECK(scoped->body.find("HIDDEN-OUTPUT") == std::string::npos);
    CHECK(scoped->body.find("agent-hidden") == std::string::npos);
}

// ── #4990: the Forensics tier and the Response:Read probe on the executions drawer ─────────────────
//
// The drawer gates on Execution:Read, a lower tier than the Response:Read the stored output needs.
// Real PG-backed store and the exact rendered HTML, with an ordinary-plugin control row throughout.
namespace {
using yuzu::server::test::kForensicsPlugin;
using yuzu::server::test::kOrdinaryPlugin;

std::string seed_tier_exec(ExecHarness& h) {
    h.make_def("def-T", "T def");
    const auto eid = h.make_exec("def-T", "completed", 3, 3, 0);
    h.store_response("def-T", "agent-A", "TOKEN-FORENSICS-A", eid, 1735689610, kForensicsPlugin);
    h.store_response("def-T", "agent-B", "TOKEN-FORENSICS-B", eid, 1735689611, kForensicsPlugin);
    h.store_response("def-T", "agent-A", "TOKEN-ORDINARY-A", eid, 1735689612, kOrdinaryPlugin);
    h.store_response("def-T", "agent-C", "TOKEN-ORDINARY-C", eid, 1735689613, kOrdinaryPlugin);
    return eid;
}
bool has(const std::string& hay, const char* needle) { return hay.find(needle) != std::string::npos; }
} // namespace

TEST_CASE("executions drawer: Forensics rows follow the caller's Forensics visibility",
          "[pg][workflow][executions][detail][drawer][security][forensics]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    const auto eid = seed_tier_exec(h);
    const auto url = "/fragments/executions/" + eid + "/detail";

    h.forensics.viewer();
    auto viewer = h.sink.Get(url);
    REQUIRE(viewer);
    REQUIRE(viewer->status == 200);
    CHECK(has(viewer->body, "TOKEN-ORDINARY-A"));
    CHECK(has(viewer->body, "TOKEN-ORDINARY-C"));
    CHECK_FALSE(has(viewer->body, "TOKEN-FORENSICS"));
    CHECK(has(viewer->body, "Show responses (2)"));

    h.forensics.admin();
    auto admin = h.sink.Get(url);
    REQUIRE(admin);
    CHECK(has(admin->body, "TOKEN-FORENSICS-A"));
    CHECK(has(admin->body, "TOKEN-FORENSICS-B"));
    CHECK(has(admin->body, "Show responses (4)"));

    h.forensics.unsupported_subset({"agent-B"}); // unsupported: fails closed like a viewer
    auto scoped = h.sink.Get(url);
    REQUIRE(scoped);
    CHECK_FALSE(has(scoped->body, "TOKEN-FORENSICS"));
    CHECK(has(scoped->body, "Show responses (2)"));
}

TEST_CASE("executions page detail: Forensics rows follow the caller's Forensics visibility, and the "
          "count is the permitted count",
          "[pg][workflow][executions][detail][page][devices][security][forensics]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    const auto eid = seed_tier_exec(h);
    const auto url = "/fragments/executions/" + eid + "/detail?view=page";

    h.forensics.viewer();
    auto viewer = h.sink.Get(url);
    REQUIRE(viewer);
    REQUIRE(viewer->status == 200);
    CHECK(has(viewer->body, "TOKEN-ORDINARY-A"));
    CHECK_FALSE(has(viewer->body, "TOKEN-FORENSICS"));
    CHECK(has(viewer->body, "Show responses (2)"));

    h.forensics.admin();
    auto admin = h.sink.Get(url);
    REQUIRE(admin);
    CHECK(has(admin->body, "TOKEN-FORENSICS-A"));
    CHECK(has(admin->body, "Show responses (4)"));
}

TEST_CASE("executions drawer and page detail: response.forensics.read is written only when Forensics "
          "rows are rendered, and a persist failure never blanks the view",
          "[pg][workflow][executions][detail][drawer][page][audit][security][forensics]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    const auto eid = seed_tier_exec(h);

    auto verb_rows = [&] {
        std::vector<ExecHarness::AuditCall> out;
        for (const auto& a : h.audit_calls)
            if (a.action == "response.forensics.read")
                out.push_back(a);
        return out;
    };

    for (const char* suffix : {"", "?view=page"}) {
        INFO(suffix);
        const auto url = "/fragments/executions/" + eid + "/detail" + suffix;
        // The two renderings name themselves: the inline drawer and the Operate Executions page.
        const std::string surface = std::string(suffix).empty() ? "drawer" : "executions_page";
        h.persist_fail_action.clear();

        h.forensics.viewer();
        h.audit_calls.clear();
        {
            auto res = h.sink.Get(url);
            REQUIRE(res);
            CHECK(res->status == 200);
            CHECK(verb_rows().empty());
        }

        h.forensics.admin();
        h.audit_calls.clear();
        {
            auto res = h.sink.Get(url);
            REQUIRE(res);
            CHECK(res->status == 200);
            const auto rows = verb_rows();
            REQUIRE(rows.size() == 1);
            CHECK(rows[0].result == "success");
            CHECK(rows[0].target_type == "Execution");
            CHECK(rows[0].target_id == eid);
            CHECK(rows[0].detail == "forensics_rows=2 plugins=browser_inventory surface=" + surface);
        }

        h.forensics.unsupported_subset({"agent-B"}); // unsupported: fails closed like a viewer
        h.audit_calls.clear();
        {
            auto res = h.sink.Get(url);
            REQUIRE(res);
            CHECK(verb_rows().empty());
        }

        // The drawer proceeds on a persist failure and says so in the header.
        h.forensics.admin();
        h.audit_calls.clear();
        h.persist_fail_action = "response.forensics.read";
        {
            auto res = h.sink.Get(url);
            REQUIRE(res);
            CHECK(res->status == 200);
            CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
            CHECK(has(res->body, "TOKEN-FORENSICS-A"));
            CHECK(verb_rows().size() == 1);
        }
    }

    SECTION("without Response:Read nothing is rendered, so nothing is audited") {
        h.response_probe = ExecHarness::ResponseProbe::kDeny;
        h.forensics.admin();
        h.audit_calls.clear();
        auto res = h.sink.Get("/fragments/executions/" + eid + "/detail");
        REQUIRE(res);
        CHECK(verb_rows().empty());
    }
}

TEST_CASE("executions drawer: without Response:Read the responses section carries no rows and no "
          "count, the grid still renders, and the store is not read",
          "[pg][workflow][executions][detail][drawer][page][security][forensics]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    const auto eid = seed_tier_exec(h);
    h.agent_status(eid, "agent-A", "success");
    h.response_probe = ExecHarness::ResponseProbe::kDeny;
    h.forensics.admin(); // even a global Forensics:Read does not lift the Response:Read requirement

    for (const char* suffix : {"", "?view=page"}) {
        INFO(suffix);
        auto res = h.sink.Get("/fragments/executions/" + eid + "/detail" + suffix);
        REQUIRE(res);
        REQUIRE(res->status == 200);
        CHECK(has(res->body, "Response:Read"));
        CHECK_FALSE(has(res->body, "TOKEN-"));
        CHECK_FALSE(has(res->body, "Show responses"));
        CHECK_FALSE(has(res->body, "No responses recorded"));
        // The rest of the drawer is the Execution:Read view and is unchanged.
        CHECK(has(res->body, "agent-A"));
    }

    // No store read happened: with the response table unreadable the section still names the
    // permission rather than reporting a degraded store.
    exec_sql(db.dsn(), "ALTER TABLE response_store.responses RENAME TO responses_hidden_drawer");
    auto res = h.sink.Get("/fragments/executions/" + eid + "/detail");
    auto page = h.sink.Get("/fragments/executions/" + eid + "/detail?view=page");
    exec_sql(db.dsn(), "ALTER TABLE response_store.responses_hidden_drawer RENAME TO responses");
    REQUIRE(res);
    REQUIRE(page);
    for (const auto* r : {res.get(), page.get()}) {
        CHECK(has(r->body, "Response:Read"));
        CHECK_FALSE(has(r->body, "Responses unavailable"));
    }
}

TEST_CASE("executions drawer: an unconfirmed Response:Read check says so, with no rows, no count and no "
          "store read, in both renderings",
          "[pg][workflow][executions][detail][drawer][page][security][forensics]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    const auto eid = seed_tier_exec(h);
    h.agent_status(eid, "agent-A", "success");
    h.forensics.admin();
    h.response_probe = ExecHarness::ResponseProbe::kUnavailable;

    // The response table is made unreadable: a store read would show the store-degraded banner.
    exec_sql(db.dsn(), "ALTER TABLE response_store.responses RENAME TO responses_hidden_unconf");
    auto drawer = h.sink.Get("/fragments/executions/" + eid + "/detail");
    auto page = h.sink.Get("/fragments/executions/" + eid + "/detail?view=page");
    exec_sql(db.dsn(), "ALTER TABLE response_store.responses_hidden_unconf RENAME TO responses");
    REQUIRE(drawer);
    REQUIRE(page);
    for (const auto* r : {drawer.get(), page.get()}) {
        REQUIRE(r->status == 200);
        // The right sentence: the check could not be completed, try again.
        CHECK(has(r->body, "data-responses-permission-unconfirmed"));
        CHECK(has(r->body, "permission check for this view could not be completed"));
        CHECK(has(r->body, "try again"));
        // Neither the refusal sentence nor the store-failure sentence, no count, no rows.
        CHECK_FALSE(has(r->body, "requires the"));
        CHECK_FALSE(has(r->body, "response store could not be read"));
        CHECK_FALSE(has(r->body, "Show responses"));
        CHECK_FALSE(has(r->body, "No responses recorded"));
        CHECK_FALSE(has(r->body, "TOKEN-"));
        // The rest of the drawer is the Execution:Read view and is unchanged.
        CHECK(has(r->body, "agent-A"));
    }
    // Nothing was rendered, so nothing is audited as a Forensics read.
    for (const auto& a : h.audit_calls)
        CHECK(a.action != "response.forensics.read");
}

TEST_CASE("executions drawer: an Unknown Forensics decision shows the same unconfirmed notice, never rows",
          "[pg][workflow][executions][detail][drawer][page][security][forensics]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    const auto eid = seed_tier_exec(h);
    h.forensics.unknown();

    exec_sql(db.dsn(), "ALTER TABLE response_store.responses RENAME TO responses_hidden_unk");
    auto drawer = h.sink.Get("/fragments/executions/" + eid + "/detail");
    auto page = h.sink.Get("/fragments/executions/" + eid + "/detail?view=page");
    exec_sql(db.dsn(), "ALTER TABLE response_store.responses_hidden_unk RENAME TO responses");
    REQUIRE(drawer);
    REQUIRE(page);
    for (const auto* r : {drawer.get(), page.get()}) {
        REQUIRE(r->status == 200);
        CHECK(has(r->body, "data-responses-permission-unconfirmed"));
        CHECK_FALSE(has(r->body, "response store could not be read")); // not read at all
        CHECK_FALSE(has(r->body, "Show responses"));
        CHECK_FALSE(has(r->body, "TOKEN-"));
    }
    for (const auto& a : h.audit_calls)
        CHECK(a.action != "response.forensics.read");
}

TEST_CASE("executions drawer: the Response:Read probe is the quiet one and a scoped holder is admitted over "
          "the meet of both scopes",
          "[pg][workflow][executions][detail][drawer][page][security][forensics]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    const auto eid = seed_tier_exec(h);
    h.forensics.admin();

    // Never the loud probe for Response:Read: it writes one denial row per refused cookie session.
    for (const char* suffix : {"", "?view=page"}) {
        h.loud_probe_log.clear();
        h.response_probe_calls = 0;
        auto res = h.sink.Get("/fragments/executions/" + eid + "/detail" + suffix);
        REQUIRE(res);
        REQUIRE(res->status == 200);
        CHECK(h.response_probe_calls == 1); // one quiet probe per render
        for (const auto& call : h.loud_probe_log)
            CHECK(call != "Response:Read");
    }

    // A caller whose Response:Read is scoped (never a global grant) still gets the section, over the
    // meet of the Execution:Read scope {A,C} and the Response:Read scope {C,B} = {C}.
    h.response_probe_scope =
        yuzu::server::authz::VisibleSet{std::unordered_set<std::string>{"agent-C", "agent-B"}};
    h.fleet_read_scope =
        yuzu::server::authz::VisibleSet{std::unordered_set<std::string>{"agent-A", "agent-C"}};
    for (const char* suffix : {"", "?view=page"}) {
        INFO(suffix);
        auto res = h.sink.Get("/fragments/executions/" + eid + "/detail" + suffix);
        REQUIRE(res);
        REQUIRE(res->status == 200);
        CHECK(has(res->body, "TOKEN-ORDINARY-C"));
        CHECK_FALSE(has(res->body, "TOKEN-ORDINARY-A")); // outside the Response:Read scope
        CHECK_FALSE(has(res->body, "TOKEN-FORENSICS-B")); // outside the Execution:Read scope
        CHECK_FALSE(has(res->body, "TOKEN-FORENSICS-A"));
    }
}

TEST_CASE("executions page detail: a degraded read leaves no response.forensics.read row for rows it did "
          "not render",
          "[pg][workflow][executions][detail][page][audit][security][forensics]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-T", "T def");
    const auto eid = h.make_exec("def-T", "completed", 1, 1, 0);
    h.agent_status(eid, "agent-A", "success");
    // The primary (execution-id) read finds only a row whose plugin makes the read fail; the
    // fallback (instruction-id) read then succeeds and returns legacy rows with no execution id,
    // one of them Forensics-tier. A degraded read renders the degraded notice, not those rows.
    //
    // PLANNER-DEPENDENT: the injected fault is a function in the view's WHERE clause that raises
    // for one plugin value. It fires only if the planner evaluates that function on the boom row
    // (COST 100000 asks for it to run after the cheaper predicates, and the boom row is the one
    // row the primary read selects). A planner that evaluated it on no row, or on the legacy rows
    // too, would change what this exercises. The "Responses unavailable." check below is the guard:
    // it fails if the fault did not happen, so such a change shows up as a red test, never a
    // silent pass.
    h.store_response("def-other", "agent-B", "TOKEN-BOOM", eid, 1735689610, "boom_b5");
    h.store_response("def-T", "agent-A", "TOKEN-FORENSICS-LEGACY", "", 1735689611,
                     yuzu::server::test::kForensicsPlugin);
    h.store_response("def-T", "agent-A", "TOKEN-ORDINARY-LEGACY", "", 1735689612,
                     yuzu::server::test::kOrdinaryPlugin);
    h.forensics.admin();

    exec_sql(db.dsn(), "ALTER TABLE response_store.responses RENAME TO responses_real_b5");
    exec_sql(db.dsn(),
             "CREATE FUNCTION response_store.boom_b5(p text) RETURNS boolean LANGUAGE plpgsql "
             "COST 100000 AS $$ BEGIN IF p = 'boom_b5' THEN RAISE EXCEPTION 'injected'; END IF; "
             "RETURN true; END $$");
    exec_sql(db.dsn(),
             "CREATE VIEW response_store.responses AS SELECT * FROM "
             "response_store.responses_real_b5 WHERE response_store.boom_b5(plugin)");
    h.audit_calls.clear();
    auto page = h.sink.Get("/fragments/executions/" + eid + "/detail?view=page");
    exec_sql(db.dsn(), "DROP VIEW response_store.responses");
    exec_sql(db.dsn(), "DROP FUNCTION response_store.boom_b5(text)");
    exec_sql(db.dsn(), "ALTER TABLE response_store.responses_real_b5 RENAME TO responses");

    REQUIRE(page);
    REQUIRE(page->status == 200);
    // The degraded notice is what rendered (the fault really happened) and no row text did.
    CHECK(has(page->body, "Responses unavailable."));
    CHECK_FALSE(has(page->body, "TOKEN-FORENSICS-LEGACY"));
    CHECK_FALSE(has(page->body, "TOKEN-ORDINARY-LEGACY"));
    // So nothing was served from the Forensics tier, and nothing is audited as such.
    for (const auto& a : h.audit_calls)
        CHECK(a.action != "response.forensics.read");
}

TEST_CASE("executions drawer: the confined-projection redaction is unchanged by the tier and the "
          "probe",
          "[pg][workflow][executions][detail][drawer][confinement][forensics]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    const auto eid = seed_tier_exec(h);
    h.forensics.admin();
    // An Execution:Read grant scoped to agent-C only: rows outside it stay hidden, and the
    // redaction of the scope/parameters is the same as before this change.
    h.fleet_read_scope = yuzu::server::authz::VisibleSet{std::unordered_set<std::string>{"agent-C"}};
    auto res = h.sink.Get("/fragments/executions/" + eid + "/detail");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    CHECK(has(res->body, "TOKEN-ORDINARY-C"));
    CHECK_FALSE(has(res->body, "TOKEN-ORDINARY-A"));
    CHECK_FALSE(has(res->body, "TOKEN-FORENSICS"));
    CHECK(has(res->body, "Show responses (1)"));
}

TEST_CASE("executions page detail: gate denial stays 403 and a tracker degrade stays 503",
          "[pg][workflow][executions][detail][page][rbac]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-D", "D");
    const auto eid = h.make_exec("def-D", "completed", 1, 1, 0);

    h.fleet_read_grant = false;
    auto denied = h.sink.Get("/fragments/executions/" + eid + "/detail?view=page");
    REQUIRE(denied);
    CHECK(denied->status == 403);
    CHECK(denied->body.find("data-slot") == std::string::npos);
    h.fleet_read_grant = true;

    exec_sql(db.dsn(),
             "ALTER TABLE execution_tracker.executions RENAME TO executions_hidden_page");
    auto degraded = h.sink.Get("/fragments/executions/" + eid + "/detail?view=page");
    exec_sql(db.dsn(), "ALTER TABLE execution_tracker.executions_hidden_page RENAME TO executions");
    REQUIRE(degraded);
    CHECK(degraded->status == 503);
    CHECK(degraded->body.find("Execution tracker degraded") != std::string::npos);
    CHECK(degraded->body.find("data-slot") == std::string::npos);
    for (const auto& c : h.audit_calls)
        CHECK(c.target_id != eid);
}

// #1712 / #3290 Phase 2: this route migrated from perm_fn onto
// require_fleet_read (fleet_read_fn) as its SOLE gate — perm_grant no
// longer has any effect here (it still gates the LIST route above and the
// SSE route below, both unmigrated); fleet_read_grant is the deny knob now.
TEST_CASE("executions detail: 403 when fleet_read_fn denies",
          "[pg][workflow][executions][detail][rbac]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-X", "X");
    auto eid = h.make_exec("def-X", "completed", 1, 1, 0);
    h.fleet_read_grant = false;
    auto res = h.sink.Get("/fragments/executions/" + eid + "/detail");
    REQUIRE(res);
    CHECK(res->status == 403);
}

// #3565: the dashboard (/fragments/results) and MCP (get_agent_details)
// siblings both have an unwired-fleet_read_fn -> 503 fail-closed test; this
// route's own equivalent contract (workflow_routes.cpp's own
// `if (!fleet_read_fn) {...503...}` branch) had no test at all.
TEST_CASE("executions detail: unwired fleet_read_fn -> 503, fail closed",
          "[pg][workflow][executions][detail][rbac]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                 /*with_workflow_engine=*/false, /*wire_fleet_read_fn=*/false);
    h.make_def("def-U", "U");
    auto eid = h.make_exec("def-U", "completed", 1, 1, 0);
    auto res = h.sink.Get("/fragments/executions/" + eid + "/detail");
    REQUIRE(res);
    CHECK(res->status == 503);
    // Gate 8 re-review (this round), quality-engineer finding: this route has
    // TWO distinct 503 branches -- unwired fleet_read_fn ("Service
    // unavailable") and a null execution_tracker ("Tracker not available").
    // Asserting only the status lets a harness defect that leaves the
    // tracker null (instead of, or in addition to, the gate) false-green on
    // the wrong branch. Match the dashboard sibling's body-substring check
    // (test_dashboard_results_fragment.cpp) to pin the actual branch.
    CHECK(res->body.find("Service unavailable") != std::string::npos);
}

// Governance fix (#2146 A2-R1 Gate 8 re-review): this route used the plain
// get_execution(), which collapses "execution genuinely absent" and "read
// degraded" (a transient pool/query failure) to the same nullopt -- a
// degrade fell through to the SAME not-found + denial-audit branch a
// genuine absence takes, producing a FALSE 404 for a legitimate owner and a
// permanently wrong CC7.2 denial audit row for a confined caller whose only
// "fault" was hitting a transient outage. get_execution_checked's outer
// std::expected now distinguishes the two; the degrade branch returns
// BEFORE any denial audit is recorded.
TEST_CASE("executions detail: a transient tracker degrade is 503 (not a false 404) "
          "and records no denial audit (#2146 A2-R1 Gate 8 fix)",
          "[pg][workflow][executions][detail]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-2146b", "2146b");
    auto eid = h.make_exec("def-2146b", "completed", 1, 1, 0);
    // Engage a confined scope so the OLD code's denial-audit branch would
    // have fired on the false 404 this fix closes -- an unconfined caller
    // never reaches that branch at all.
    h.fleet_read_scope = yuzu::server::authz::VisibleSet{std::unordered_set<std::string>{"agent-0"}};

    // Break ONLY the get_execution_checked query -- a raw statement over a
    // side connection, never the harness's own pool, so the tracker stays
    // "open" and this is a genuine single-call fault.
    exec_sql(db.dsn(),
             "ALTER TABLE execution_tracker.executions RENAME TO executions_hidden_2146b");
    auto res = h.sink.Get("/fragments/executions/" + eid + "/detail");
    exec_sql(db.dsn(),
             "ALTER TABLE execution_tracker.executions_hidden_2146b RENAME TO executions");

    REQUIRE(res);
    // (a) 503, never the old false 404.
    CHECK(res->status == 503);
    CHECK(res->body.find("Execution tracker degraded") != std::string::npos);

    // (b) no denial audit row for this execution -- pre-fix, this recorded
    // execution.detail.view/denied here.
    for (const auto& c : h.audit_calls)
        CHECK(c.target_id != eid);
}

// #3565: this codebase has a documented prior incident (authz_model.hpp's
// own doc comment on VisibleSet{}) of an engaged-empty scope (deny_all())
// being mishandled as unfiltered/nullopt, serving the whole fleet to a
// caller with no grants at all. Pin the distinction directly for this route.
TEST_CASE("executions detail: admitted-but-deny_all() non-owner gets collapsed 404",
          "[pg][workflow][executions][detail][rbac]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-Y2", "Y2");
    auto eid = h.make_exec("def-Y2", "completed", 1, 1, 0, 1735689600, "alice");
    h.agent_status(eid, "agent-should-not-appear", "success", 0, "", 1735689601);
    h.store_response("def-Y2", "agent-should-not-appear", "should never render", eid);

    h.fleet_read_scope = yuzu::server::authz::deny_all();
    auto res = h.sink.Get("/fragments/executions/" + eid + "/detail");
    auto missing = h.sink.Get("/fragments/executions/does-not-exist/detail");
    REQUIRE(res);
    REQUIRE(missing);
    CHECK(res->status == 404);
    CHECK(missing->status == 404);
    CHECK(res->body == missing->body);
    CHECK(res->body.find("agent-should-not-appear") == std::string::npos);
    CHECK(res->body.find("should never render") == std::string::npos);
    // #1634 (governance Gate 6/Gate 8 compliance-officer finding): a
    // suppressed cross-operator read now DOES get a distinct `denied` audit
    // row (CC7.2 evidence, parity with the REST twin) — never the
    // `success`-shaped row a genuine admit gets.
    bool saw_denied = false;
    for (const auto& a : h.audit_calls) {
        CHECK(a.result != "success");
        if (a.action == "execution.detail.view" && a.result == "denied")
            saw_denied = true;
    }
    CHECK(saw_denied);
}

// #1712 / #3290 Phase 2: the "Responses" section must drop rows for agents
// outside the caller's scope (both the primary execution_id-correlated fetch
// and the legacy timestamp-window fallback merge into `filtered` before this
// filter runs, so one assertion covers both paths).
TEST_CASE("executions detail: responses section drops out-of-scope agents",
          "[pg][workflow][executions][detail][rbac]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-Y", "Y");
    auto eid = h.make_exec("def-Y", "completed", 2, 2, 0);
    h.store_response("def-Y", "agent-in", "in-scope output", eid);
    h.store_response("def-Y", "agent-out", "out-of-scope output", eid);

    h.fleet_read_scope = yuzu::server::authz::VisibleSet{
        std::unordered_set<std::string>{"agent-in"}};
    auto res = h.sink.Get("/fragments/executions/" + eid + "/detail");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("in-scope output") != std::string::npos);
    CHECK(res->body.find("out-of-scope output") == std::string::npos);
}

TEST_CASE("executions detail: confined-but-admitted caller gets scope/parameter redaction "
          "(Doomgoose review, blocking)",
          "[pg][workflow][executions][detail][rbac][scope]") {
    // This route's sidebar previously rendered exec.scope_expression/
    // parameter_values verbatim with no gate.scope conditional at all,
    // unlike the REST twin (GET /api/v1/executions/{id}) and MCP
    // get_execution_status, which both replace these fields with
    // "(redacted - confined view)" whenever the caller is confined —
    // dispatcher included. A confined caller admitted via one visible
    // agent could read the full scope DSL of an execution naming
    // out-of-scope agent ids/hostnames. This test admits (200, not 404)
    // via a narrow-but-nonempty scope and asserts the real scope
    // expression/parameters never appear.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-REDACT", "Redact");

    Execution e;
    e.id = "exec-redact-test";
    e.definition_id = "def-REDACT";
    e.status = "completed";
    e.dispatched_by = "someone-else";
    e.dispatched_at = 1735689600;
    e.completed_at = 1735689660;
    e.agents_targeted = 1;
    e.agents_success = 1;
    e.agents_responded = 1;
    e.scope_expression = "tag:secret-project-out-of-scope-hostname";
    e.parameter_values = R"({"admin_password":"should-never-leak"})";
    auto created = h.tracker->create_execution(e);
    REQUIRE(created.has_value());
    const auto eid = *created;
    h.agent_status(eid, "agent-in", "success", 0, "", 1735689601);

    // Narrow-but-nonempty scope: caller sees "agent-in" (admits, 200) but
    // is still confined (not the deny_all/full-visibility cases already
    // covered by sibling tests).
    h.fleet_read_scope =
        yuzu::server::authz::VisibleSet{std::unordered_set<std::string>{"agent-in"}};
    auto res = h.sink.Get("/fragments/executions/" + eid + "/detail");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("redacted - confined view") != std::string::npos);
    CHECK(res->body.find("secret-project-out-of-scope-hostname") == std::string::npos);
    CHECK(res->body.find("should-never-leak") == std::string::npos);
}

TEST_CASE("executions detail: KPI strip shows counts + p50/p95", "[pg][workflow][executions][detail]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-K", "K");
    auto eid = h.make_exec("def-K", "completed", 3, 2, 1);
    // 3 agents with deterministic durations: 1s, 2s, 5s.
    h.agent_status(eid, "a1", "success", 0, "", /*completed_at=*/1735689601);
    h.agent_status(eid, "a2", "success", 0, "", /*completed_at=*/1735689602);
    h.agent_status(eid, "a3", "failure", 1, "boom", /*completed_at=*/1735689605);

    auto res = h.sink.Get("/fragments/executions/" + eid + "/detail");
    REQUIRE(res);
    CHECK(res->status == 200);
    // KPI label sections.
    CHECK(res->body.find("Total") != std::string::npos);
    CHECK(res->body.find("Succeeded") != std::string::npos);
    CHECK(res->body.find("Failed") != std::string::npos);
    CHECK(res->body.find("p50 duration") != std::string::npos);
    CHECK(res->body.find("p95 duration") != std::string::npos);
    // p50/p95 should NOT be "—" when every agent is terminal.
    // We only assert the dash sentinel does NOT appear in the KPI value
    // positions (it might still appear elsewhere — e.g. completed_at sentinel
    // for unfinished runs, but we set completed_at on all agents).
    CHECK(res->body.find("exec-kpi-value\">—") == std::string::npos);
}

TEST_CASE("executions detail: p50/p95 fall back to dash when any agent is running",
          "[pg][workflow][executions][detail]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-R", "R");
    auto eid = h.make_exec("def-R", "running", 2, 1, 0);
    h.agent_status(eid, "done", "success", 0, "", 1735689601);
    // Running agent has completed_at = 0 (sentinel for "still running").
    h.agent_status(eid, "running", "running", 0, "", /*completed_at=*/0);

    auto res = h.sink.Get("/fragments/executions/" + eid + "/detail");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("exec-kpi-value\">—") != std::string::npos);
}

// Adversarial-review blocker (#1712): migrating this route's gate onto
// require_fleet_read admits a caller class the OLD flat perm_fn gate denied
// outright (confined-only via the #1715(a) additive grant) -- so the status
// grid/table must be scoped too, not just the Responses section, or the gate
// migration itself widens disclosure for a newly-admitted caller instead of
// narrowing it.
TEST_CASE("executions detail: status grid + per-agent table drop out-of-scope "
          "agents, and counts reflect only in-scope agents",
          "[pg][workflow][executions][detail][rbac]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-Z", "Z");
    auto eid = h.make_exec("def-Z", "completed", 2, 2, 0);
    h.agent_status(eid, "agent-in", "success", 0, "", 1735689601);
    h.agent_status(eid, "agent-out", "failure", 1, "boom", 1735689602);

    h.fleet_read_scope =
        yuzu::server::authz::VisibleSet{std::unordered_set<std::string>{"agent-in"}};
    auto res = h.sink.Get("/fragments/executions/" + eid + "/detail");
    REQUIRE(res);
    CHECK(res->status == 200);
    // Out-of-scope agent id must not appear anywhere in the response --
    // not the status grid cell, not the per-agent table row, not its error
    // detail (a distinct, more sensitive string than the bare id).
    CHECK(res->body.find("agent-out") == std::string::npos);
    CHECK(res->body.find("boom") == std::string::npos);
    CHECK(res->body.find("agent-in") != std::string::npos);
    // "Succeeded" KPI is derived from the (now-filtered) agents vector, so it
    // must count only the in-scope agent, not both.
    CHECK(res->body.find("exec-kpi-value exec-kpi-value--ok\">1<") != std::string::npos);
    CHECK(res->body.find("exec-kpi-value exec-kpi-value--ok\">2<") == std::string::npos);
    // Gate 4 unhappy-path finding UP-1: the "Total" KPI must ALSO recompute
    // from the filtered set for a scoped caller -- exec.agents_targeted is 2
    // (dispatch-time), but only 1 agent is in scope. Total staying at 2 while
    // the grid/table show only 1 agent would disclose that an out-of-scope
    // agent exists by simple subtraction, even with its identity hidden.
    // (exact match: the Total cell's class is plain "exec-kpi-value" with no
    // --ok/--err modifier, so this substring is unique to it.)
    CHECK(res->body.find("exec-kpi-value\">1<") != std::string::npos);
    CHECK(res->body.find("exec-kpi-value\">2<") == std::string::npos);
}

TEST_CASE("executions detail: per-agent table sorts failed first",
          "[pg][workflow][executions][detail]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-S", "S");
    auto eid = h.make_exec("def-S", "completed", 3, 2, 1);
    h.agent_status(eid, "alpha-success", "success", 0, "", 1735689601);
    h.agent_status(eid, "beta-failure", "failure", 1, "alpha-error", 1735689602);
    h.agent_status(eid, "gamma-success", "success", 0, "", 1735689603);

    auto res = h.sink.Get("/fragments/executions/" + eid + "/detail");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto pos_failure = res->body.find("beta-failure");
    auto pos_first_success = res->body.find("alpha-success");
    auto pos_second_success = res->body.find("gamma-success");
    REQUIRE(pos_failure != std::string::npos);
    REQUIRE(pos_first_success != std::string::npos);
    REQUIRE(pos_second_success != std::string::npos);
    // Failure comes before either success row. The grid renders agent_ids
    // earlier in document order than the table, so we look at the *table*
    // section by anchoring after the per-agent table heading.
    auto table_start = res->body.find("Agent results");
    REQUIRE(table_start != std::string::npos);
    auto tail = res->body.substr(table_start);
    auto tail_failure = tail.find("beta-failure");
    auto tail_success_a = tail.find("alpha-success");
    auto tail_success_g = tail.find("gamma-success");
    REQUIRE(tail_failure != std::string::npos);
    REQUIRE(tail_success_a != std::string::npos);
    REQUIRE(tail_success_g != std::string::npos);
    CHECK(tail_failure < tail_success_a);
    CHECK(tail_failure < tail_success_g);
}

TEST_CASE("executions detail: agent grid uses decile bucketing above 1024 agents",
          "[pg][workflow][executions][detail]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-Big", "Big");
    auto eid = h.make_exec("def-Big", "completed", 1500, 1500, 0);
    for (int i = 0; i < 1500; ++i) {
        h.agent_status(eid, "agent-" + std::to_string(i), "success", 0, "", 1735689601);
    }

    auto res = h.sink.Get("/fragments/executions/" + eid + "/detail");
    REQUIRE(res);
    CHECK(res->status == 200);
    // Bucketed view marker.
    CHECK(res->body.find("agent-cell--bucket") != std::string::npos);
    CHECK(res->body.find("Decile 1") != std::string::npos);
    CHECK(res->body.find("Decile 10") != std::string::npos);
}

TEST_CASE("executions detail: error_detail truncates without tearing UTF-8",
          "[pg][workflow][executions][detail]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-U", "U");
    auto eid = h.make_exec("def-U", "completed", 1, 0, 1);
    // 130-byte UTF-8 string mixing ASCII + 4-byte emoji at the boundary.
    std::string err =
        std::string(118, 'x') + std::string("\xF0\x9F\x94\xA5") + std::string("\xF0\x9F\x94\xA5");
    h.agent_status(eid, "a1", "failure", 1, err, 1735689601);

    auto res = h.sink.Get("/fragments/executions/" + eid + "/detail");
    REQUIRE(res);
    CHECK(res->status == 200);
    // The truncated form ends with the U+2026 ellipsis. Look for its UTF-8
    // bytes directly so we don't depend on HTML-escaping for a non-special
    // character.
    CHECK(res->body.find("\xE2\x80\xA6") != std::string::npos);
}

TEST_CASE("executions detail: sidebar carries dispatched_by + ISO timestamps",
          "[pg][workflow][executions][detail]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-M", "M");
    auto eid = h.make_exec("def-M", "completed", 1, 1, 0,
                           /*dispatched_at=*/1735689600);
    h.agent_status(eid, "a1", "success", 0, "", 1735689660);

    auto res = h.sink.Get("/fragments/executions/" + eid + "/detail");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("tester") != std::string::npos);
    CHECK(res->body.find("2025-01-01T00:00:00Z") != std::string::npos);
}

// ── ExecutionTracker last_error_detail correlated subquery ─────────────────

// ── arch-B2: opt-out is the default ────────────────────────────────────────

TEST_CASE("ExecutionTracker.query_executions: include_error_detail default "
          "false leaves the field empty (arch-B2 hot-path)",
          "[pg][workflow][executions][tracker]") {
    // server.cpp:1727 calls query_executions({.limit = 1000}) on every
    // metrics tick; that path must NOT pay the correlated-subquery cost.
    // Default-constructed ExecutionQuery leaves include_error_detail == false.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-OPTOUT", "OPTOUT");
    auto eid = h.make_exec("def-OPTOUT", "completed", 1, 0, 1);
    h.agent_status(eid, "a", "failure", 1, "should not appear", 1735689602);

    ExecutionQuery q; // include_error_detail defaults to false
    auto execs = h.tracker->query_executions(q);
    REQUIRE(execs.size() == 1);
    CHECK(execs[0].last_error_detail.empty());
}

TEST_CASE("ExecutionTracker.get_execution: always populates last_error_detail "
          "(single-row read is rare, opts in unconditionally)",
          "[pg][workflow][executions][tracker]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-GE", "GE");
    auto eid = h.make_exec("def-GE", "completed", 1, 0, 1);
    h.agent_status(eid, "a", "failure", 1, "single-row read sees this", 1735689602);

    auto exec = h.tracker->get_execution(eid);
    REQUIRE(exec.has_value());
    CHECK(exec->last_error_detail == "single-row read sees this");
}

// ── qa-S4: failure with empty error_detail ─────────────────────────────────

TEST_CASE("ExecutionTracker.query_executions: agents_failure>0 with empty "
          "error_detail yields empty last_error_detail (qa-S4)",
          "[pg][workflow][executions][tracker]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-NE", "NoError");
    auto eid = h.make_exec("def-NE", "completed", 1, 0, 1);
    // Failure status but empty error_detail — exit code only.
    h.agent_status(eid, "a", "failure", 99, "", 1735689601);

    ExecutionQuery q;
    q.include_error_detail = true;
    auto execs = h.tracker->query_executions(q);
    REQUIRE(execs.size() == 1);
    // Subquery WHERE clause filters out empty error_detail; SELECT returns
    // no rows; `col_text` returns empty. Pin the silent contract.
    CHECK(execs[0].last_error_detail.empty());
}

// ── sec-M1: LIST handler gates on Execution:Read ───────────────────────────
// The LIST route's SOLE gate is require_fleet_read (fleet_read_fn), like the
// detail route above: perm_grant no longer participates, fleet_read_grant is
// the deny knob.

TEST_CASE("executions list: 403 when fleet_read_fn denies (sec-M1)",
          "[pg][workflow][executions][list][rbac]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.fleet_read_grant = false;
    h.make_def("def-denied", "DeniedDef");
    h.make_exec("def-denied", "completed", 1, 1, 0);
    auto res = h.sink.Get("/fragments/executions");
    REQUIRE(res);
    // The gate's 403 is rewritten to a 200 note: the htmx config drops 4xx/5xx bodies, so a
    // 403 left the panel on "Loading..." forever. The denial is the absence of any row.
    CHECK(res->status == 200);
    CHECK(res->body.find("data-denied=\"true\"") != std::string::npos);
    CHECK(res->body.find("data-execution-id") == std::string::npos);
    CHECK(res->body.find("DeniedDef") == std::string::npos);
}

TEST_CASE("executions list: perm_fn is not a second gate on the (Execution Read) pair",
          "[pg][workflow][executions][list][rbac]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.perm_grant = false; // would 403 if the route still stacked perm_fn
    h.make_def("def-solegate", "SoleGate");
    h.make_exec("def-solegate", "completed", 1, 1, 0);
    auto res = h.sink.Get("/fragments/executions");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("SoleGate") != std::string::npos);
}

TEST_CASE("executions list: unwired fleet_read_fn renders a 200 degrade note and fails closed",
          "[pg][workflow][executions][list][rbac]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/false, /*wire_fleet_read_fn=*/false);
    h.make_def("def-unwired", "Unwired");
    h.make_exec("def-unwired", "completed", 1, 1, 0);
    auto res = h.sink.Get("/fragments/executions");
    REQUIRE(res);
    // 200, not 503: the dashboard htmx config drops 4xx/5xx bodies, so a 503 would leave the
    // panel on "Loading..." forever. Fail-closed is the absence of any row, not the status.
    CHECK(res->status == 200);
    CHECK(res->body.find("data-degraded=\"unavailable\"") != std::string::npos);
    CHECK(res->body.find("No executions yet") == std::string::npos);
    CHECK(res->body.find("Unwired") == std::string::npos);
    CHECK(res->body.find("data-execution-id") == std::string::npos);
}

// The gate's refusal is rewritten by status: 503 -> 200 degrade note (data-degraded="gate"),
// 403 -> 200 generic denied note (data-denied="true"), anything else (401) untouched. Each
// fake gate writes an A4-shaped body carrying markers that must NOT reach the fragment. No
// Postgres needed: the gate refuses before the tracker is read.
namespace {
httplib::Response list_fragment_through_gate(int gate_status, bool set_retry_after) {
    yuzu::server::test::TestRouteSink sink;
    WorkflowRoutes routes;
    WorkflowRoutes::Deps d;
    d.auth_fn = [](const httplib::Request&,
                   httplib::Response&) -> std::optional<yuzu::server::auth::Session> {
        yuzu::server::auth::Session s;
        s.username = "tester";
        return s;
    };
    d.perm_fn = [](const httplib::Request&, httplib::Response&, const std::string&,
                   const std::string&) { return true; };
    d.fleet_read_fn = [gate_status, set_retry_after](
                          const httplib::Request&, httplib::Response& res, const std::string&,
                          const std::string&) -> yuzu::server::authz::FleetReadGate {
        res.status = gate_status;
        if (set_retry_after)
            res.set_header("Retry-After", "5");
        res.set_content("{\"error\":{\"code\":\"GATE-MARKER\",\"message\":\"role Foo does "
                        "not grant Execution:Read\",\"retry_after_ms\":5000},"
                        "\"permission\":\"Execution:Read\"}",
                        "application/json");
        return {false, yuzu::server::authz::deny_all()};
    };
    d.audit_fn = [](const httplib::Request&, const std::string&, const std::string&,
                    const std::string&, const std::string&, const std::string&) {};
    d.execution_tracker = nullptr;
    routes.register_routes(sink, std::move(d));
    auto res = sink.Get("/fragments/executions");
    REQUIRE(res);
    return *res;
}
bool leaks_gate_body(const std::string& body) {
    for (const char* m : {"GATE-MARKER", "\"error\"", "retry_after_ms", "does not grant",
                          "\"permission\"", "Execution:Read", "Foo"})
        if (body.find(m) != std::string::npos)
            return true;
    return false;
}
} // namespace

TEST_CASE("executions list: a gate 503 is rewritten to a 200 degrade note without A4 residue",
          "[workflow][executions][list][rbac]") {
    auto res = list_fragment_through_gate(503, /*set_retry_after=*/true);
    CHECK(res.status == 200);
    CHECK(res.get_header_value("Content-Type").find("text/html") != std::string::npos);
    CHECK(res.body.find("data-degraded=\"gate\"") != std::string::npos);
    CHECK(res.body.find("Retry shortly.") != std::string::npos);
    CHECK(res.body.find("No executions yet") == std::string::npos);
    CHECK_FALSE(res.has_header("Retry-After"));
    CHECK_FALSE(leaks_gate_body(res.body));
    CHECK(res.body.find("data-execution-id") == std::string::npos);
}

TEST_CASE("executions list: a gate 403 is rewritten to a generic 200 note that leaks nothing",
          "[workflow][executions][list][rbac]") {
    auto res = list_fragment_through_gate(403, /*set_retry_after=*/false);
    CHECK(res.status == 200);
    CHECK(res.get_header_value("Content-Type").find("text/html") != std::string::npos);
    CHECK(res.body.find("data-denied=\"true\"") != std::string::npos);
    CHECK(res.body.find("You do not have permission to view executions.") != std::string::npos);
    CHECK_FALSE(leaks_gate_body(res.body));
    CHECK(res.body.find("data-execution-id") == std::string::npos);
}

TEST_CASE("executions list: a gate 401 is passed through unchanged",
          "[workflow][executions][list][rbac]") {
    auto res = list_fragment_through_gate(401, /*set_retry_after=*/false);
    CHECK(res.status == 401);
    CHECK(res.body.find("GATE-MARKER") != std::string::npos);
    CHECK(res.body.find("data-denied") == std::string::npos);
    CHECK(res.body.find("data-degraded") == std::string::npos);
}

// ── Confinement of the LIST fragment (ADR-0017; mirrors GET /api/v1/executions)

namespace {
// Execution ids served by a list fragment body, in render order.
std::vector<std::string> served_ids(const std::string& body) {
    std::vector<std::string> ids;
    const std::string needle = "data-execution-id=\"";
    for (auto at = body.find(needle); at != std::string::npos; at = body.find(needle, at)) {
        at += needle.size();
        ids.push_back(body.substr(at, body.find('"', at) - at));
    }
    return ids;
}
using VS = yuzu::server::authz::VisibleSet;
} // namespace

TEST_CASE("executions list: confined scope serves exactly the owner-or-visible set",
          "[pg][workflow][executions][list][confinement]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-c", "Confined");
    // E_in: carol dispatched, targets in-scope agent only.
    auto e_in = h.make_exec("def-c", "completed", 1, 1, 0, 1735689600, "carol");
    h.agent_status(e_in, "agent-in", "success");
    // E_mixed: fans out to in-scope AND out-of-scope agents.
    auto e_mixed = h.make_exec("def-c", "completed", 2, 1, 1, 1735689601, "carol");
    h.agent_status(e_mixed, "agent-in", "success");
    h.agent_status(e_mixed, "agent-out", "failure", 1, "SECRET-OUT-ERR-MIXED", 1735689670);
    // E_out: out-of-scope agent only, someone else's.
    auto e_out = h.make_exec("def-c", "completed", 1, 0, 1, 1735689602, "carol");
    h.agent_status(e_out, "agent-out", "failure", 1, "SECRET-OUT-ERR-ONLY", 1735689671);
    // E_own: dispatched by the caller ("tester", the harness principal), but every
    // agent is out of scope: visible through ownership.
    auto e_own = h.make_exec("def-c", "completed", 1, 0, 1, 1735689603, "tester");
    h.agent_status(e_own, "agent-out", "failure", 1, "SECRET-OUT-ERR-OWN", 1735689672);
    // E_nostatus: no status rows yet, someone else's: not visible.
    auto e_none = h.make_exec("def-c", "running", 1, 0, 0, 1735689604, "carol");

    h.fleet_read_scope = VS{std::unordered_set<std::string>{"agent-in"}};
    auto res = h.sink.Get("/fragments/executions");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto ids = served_ids(res->body);
    std::sort(ids.begin(), ids.end());
    std::vector<std::string> want{e_in, e_mixed, e_own};
    std::sort(want.begin(), want.end());
    CHECK(ids == want);
    CHECK(std::find(ids.begin(), ids.end(), e_out) == ids.end());
    CHECK(std::find(ids.begin(), ids.end(), e_none) == ids.end());
    // Out-of-scope error text must not appear ANYWHERE in the body: not in the
    // inline preview and not in the title= attribute.
    CHECK(res->body.find("SECRET-OUT") == std::string::npos);

    // E_mixed's counters are the in-scope projection (1 targeted, 1 success), not the
    // stored row's 2 targeted / 1 failure.
    const auto row_at = res->body.find("data-execution-id=\"" + e_mixed + "\"");
    REQUIRE(row_at != std::string::npos);
    const auto row_end = res->body.find("</tr>", row_at);
    const auto row = res->body.substr(row_at, row_end - row_at);
    CHECK(row.find("1/0 of 1") != std::string::npos);
    // E_own: ownership admits the row but the projection shows zero visible agents.
    const auto own_at = res->body.find("data-execution-id=\"" + e_own + "\"");
    REQUIRE(own_at != std::string::npos);
    const auto own_row = res->body.substr(own_at, res->body.find("</tr>", own_at) - own_at);
    CHECK(own_row.find("0/0 of 0") != std::string::npos);
}

TEST_CASE("executions list: confined error preview and title= carry only the in-scope error",
          "[pg][workflow][executions][list][confinement]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-lk", "Leak");
    auto eid = h.make_exec("def-lk", "completed", 2, 0, 2, 1735689600, "carol");
    h.agent_status(eid, "agent-in", "failure", 1, "IN-SCOPE-ERR", 1735689650);
    // Newer than the in-scope failure: the UNSCOPED correlated subquery picks this one.
    h.agent_status(eid, "agent-out", "failure", 1, "SECRET-OUT-ERR-NEWER", 1735689690);

    // Unconfined caller sees the newest error (control: the secret is in the data).
    auto open_res = h.sink.Get("/fragments/executions");
    REQUIRE(open_res);
    CHECK(open_res->body.find("SECRET-OUT-ERR-NEWER") != std::string::npos);

    h.fleet_read_scope = VS{std::unordered_set<std::string>{"agent-in"}};
    auto res = h.sink.Get("/fragments/executions");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("SECRET-OUT") == std::string::npos);
    // The in-scope error shows up in BOTH the preview cell text and the title= attribute.
    CHECK(res->body.find("title=\"IN-SCOPE-ERR\">IN-SCOPE-ERR</td>") != std::string::npos);
}

TEST_CASE("executions list: engaged-empty (deny_all) scope serves only the caller's own rows",
          "[pg][workflow][executions][list][confinement]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-da", "DenyAll");
    auto other = h.make_exec("def-da", "completed", 1, 1, 0, 1735689600, "carol");
    h.agent_status(other, "agent-x", "success");
    auto own = h.make_exec("def-da", "completed", 1, 1, 0, 1735689601, "tester");
    h.agent_status(own, "agent-x", "success");

    h.fleet_read_scope = yuzu::server::authz::deny_all();
    auto res = h.sink.Get("/fragments/executions");
    REQUIRE(res);
    CHECK(res->status == 200);
    // present-empty is deny-all, NOT unfiltered: the fleet row must not be served.
    CHECK(served_ids(res->body) == std::vector<std::string>{own});
}

TEST_CASE("executions list: deny_all scope with nothing owned renders the empty state",
          "[pg][workflow][executions][list][confinement]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-da2", "DenyAll2");
    auto other = h.make_exec("def-da2", "completed", 1, 1, 0, 1735689600, "carol");
    h.agent_status(other, "agent-x", "success");
    h.fleet_read_scope = yuzu::server::authz::deny_all();
    auto res = h.sink.Get("/fragments/executions");
    REQUIRE(res);
    CHECK(res->status == 200);
    // A confined caller's empty page must not claim the fleet has no executions: the
    // out-of-scope one above exists.
    CHECK(res->body.find("No executions yet") == std::string::npos);
    CHECK(res->body.find("No executions visible in your scope.") != std::string::npos);
    CHECK(served_ids(res->body).empty());
}

// ADR-0017 INV-3: the admission predicate runs in SQL BEFORE the LIMIT. 60
// newer invisible rows must not push the one older visible row off a 50-row page.
TEST_CASE("executions list: 60 newer invisible rows do not starve an older visible one",
          "[pg][workflow][executions][list][confinement]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-lim", "Limit");
    auto visible = h.make_exec("def-lim", "completed", 1, 1, 0, 1735680000, "carol");
    h.agent_status(visible, "agent-in", "success");
    for (int i = 0; i < 60; ++i) {
        auto id = h.make_exec("def-lim", "completed", 1, 1, 0, 1735690000 + i, "carol");
        h.agent_status(id, "agent-out", "success");
    }
    h.fleet_read_scope = VS{std::unordered_set<std::string>{"agent-in"}};
    auto res = h.sink.Get("/fragments/executions");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(served_ids(res->body) == std::vector<std::string>{visible});

    // Control: unconfined sees the newest 50 only (the visible row is past the LIMIT).
    h.fleet_read_scope = std::nullopt;
    auto open_res = h.sink.Get("/fragments/executions");
    REQUIRE(open_res);
    const auto open_ids = served_ids(open_res->body);
    CHECK(open_ids.size() == 50);
    CHECK(std::find(open_ids.begin(), open_ids.end(), visible) == open_ids.end());
}

TEST_CASE("executions list: a tracker degrade is a 200 degrade note and never reads as no executions",
          "[pg][workflow][executions][list][confinement]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-dg", "Degrade");
    h.make_exec("def-dg", "completed", 1, 1, 0);

    for (bool confined : {false, true}) {
        INFO("confined=" << confined);
        if (confined)
            h.fleet_read_scope = VS{std::unordered_set<std::string>{"agent-in"}};
        exec_sql(db.dsn(),
                 "ALTER TABLE execution_tracker.executions RENAME TO executions_hidden_list");
        auto res = h.sink.Get("/fragments/executions");
        exec_sql(db.dsn(),
                 "ALTER TABLE execution_tracker.executions_hidden_list RENAME TO executions");
        REQUIRE(res);
        // 200 so the htmx swap happens (4xx/5xx bodies are dropped by the dashboard config).
        CHECK(res->status == 200);
        CHECK(res->body.find("data-degraded=\"tracker\"") != std::string::npos);
        CHECK(res->body.find("Execution tracker degraded") != std::string::npos);
        CHECK(res->body.find("No executions yet") == std::string::npos);
        CHECK(res->body.find("No executions visible") == std::string::npos);
        CHECK(served_ids(res->body).empty());
    }
}

TEST_CASE("executions list: a status-read degrade under a confined scope is a 200 degrade note",
          "[pg][workflow][executions][list][confinement]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-dg2", "Degrade2");
    auto eid = h.make_exec("def-dg2", "completed", 1, 1, 0, 1735689600, "tester");
    h.agent_status(eid, "agent-in", "success");
    h.fleet_read_scope = VS{std::unordered_set<std::string>{"agent-in"}};

    // Break ONLY the per-execution status read: plugin_result_status is selected by
    // get_agent_statuses_for_executions_checked but not by the list query (its scope
    // predicate and error-preview subquery touch other columns), so the list step succeeds
    // and the degrade lands on the status step. A degrade there must be a degrade note,
    // never an unfiltered or empty render.
    exec_sql(db.dsn(), "ALTER TABLE execution_tracker.agent_exec_status RENAME COLUMN "
                       "plugin_result_status TO plugin_result_status_hidden");
    auto res = h.sink.Get("/fragments/executions");
    exec_sql(db.dsn(), "ALTER TABLE execution_tracker.agent_exec_status RENAME COLUMN "
                       "plugin_result_status_hidden TO plugin_result_status");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("data-degraded=\"tracker\"") != std::string::npos);
    CHECK(res->body.find("No executions yet") == std::string::npos);
    CHECK(res->body.find("No executions visible") == std::string::npos);
    CHECK(served_ids(res->body).empty());
}

TEST_CASE("executions list: empty principal under a confined scope fails closed (200 note)",
          "[pg][workflow][executions][list][confinement]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    auto empty_user = [](const httplib::Request&,
                         httplib::Response&) -> std::optional<yuzu::server::auth::Session> {
        yuzu::server::auth::Session s;
        s.username = "";
        return s;
    };
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/false, /*wire_fleet_read_fn=*/true,
                  /*with_product_pack_store=*/false, empty_user);
    h.make_def("def-eu", "EmptyUser");
    h.make_exec("def-eu", "completed", 1, 1, 0, 1735689600, "");
    h.fleet_read_scope = VS{std::unordered_set<std::string>{"agent-in"}};
    auto res = h.sink.Get("/fragments/executions");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("data-degraded=\"unavailable\"") != std::string::npos);
    CHECK(res->body.find("No executions yet") == std::string::npos);
    CHECK(served_ids(res->body).empty());
}

// No tracker wired (a misconfigured call site): the fragment fails closed with the 200
// degrade note, never the "No executions yet" empty state and never a row. No Postgres needed.
TEST_CASE("executions list: a null execution tracker renders a 200 degrade note and no rows",
          "[workflow][executions][list]") {
    yuzu::server::test::TestRouteSink sink;
    WorkflowRoutes routes;
    WorkflowRoutes::Deps d;
    d.auth_fn = [](const httplib::Request&,
                   httplib::Response&) -> std::optional<yuzu::server::auth::Session> {
        yuzu::server::auth::Session s;
        s.username = "tester";
        return s;
    };
    d.perm_fn = [](const httplib::Request&, httplib::Response&, const std::string&,
                   const std::string&) { return true; };
    d.fleet_read_fn = [](const httplib::Request&, httplib::Response&, const std::string&,
                         const std::string&) -> yuzu::server::authz::FleetReadGate {
        return {true, VS{std::nullopt}};
    };
    d.audit_fn = [](const httplib::Request&, const std::string&, const std::string&,
                    const std::string&, const std::string&, const std::string&) {};
    d.execution_tracker = nullptr;
    routes.register_routes(sink, std::move(d));
    auto res = sink.Get("/fragments/executions");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("data-degraded=\"unavailable\"") != std::string::npos);
    CHECK(res->body.find("No executions yet") == std::string::npos);
    CHECK(res->body.find("data-execution-id") == std::string::npos);
}

// Unconfined stays on its old shape: when a confined scope happens to cover every agent
// of every row (and the stored counters agree with the status rows), the confined render
// is byte-equal to the unconfined render, so the projection only ever changes what it
// must.
TEST_CASE("executions list: full-cover scope renders the same bytes as unconfined",
          "[pg][workflow][executions][list][confinement]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-eq", "Equal");
    auto a = h.make_exec("def-eq", "completed", 2, 1, 1, 1735689600, "tester");
    h.agent_status(a, "agent-1", "success");
    h.agent_status(a, "agent-2", "failure", 1, "boom", 1735689650);
    auto b = h.make_exec("def-eq", "completed", 1, 1, 0, 1735689601, "tester");
    h.agent_status(b, "agent-1", "success");

    auto open_res = h.sink.Get("/fragments/executions");
    h.fleet_read_scope = VS{std::unordered_set<std::string>{"agent-1", "agent-2"}};
    auto confined = h.sink.Get("/fragments/executions");
    REQUIRE(open_res);
    REQUIRE(confined);
    CHECK(open_res->status == 200);
    CHECK(confined->body == open_res->body);
    CHECK(served_ids(open_res->body).size() == 2);
}

// Item: the confined branch must still honour ?definition_id= (the filter runs in the same
// SQL as the scope predicate; dropping it from the confined branch serves other definitions).
TEST_CASE("executions list: confined scope combined with a definition_id filter serves the exact set",
          "[pg][workflow][executions][list][confinement]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-fa", "FilterA");
    h.make_def("def-fb", "FilterB");
    // In scope, requested definition.
    auto a_in = h.make_exec("def-fa", "completed", 1, 1, 0, 1735689600, "carol");
    h.agent_status(a_in, "agent-in", "success");
    // In scope, a DIFFERENT definition: must not appear under the filter.
    auto b_in = h.make_exec("def-fb", "completed", 1, 1, 0, 1735689601, "carol");
    h.agent_status(b_in, "agent-in", "success");
    // Out of scope, requested definition, someone else's: must not appear.
    auto a_out = h.make_exec("def-fa", "completed", 1, 0, 1, 1735689602, "carol");
    h.agent_status(a_out, "agent-out", "failure", 1, "SECRET-OUT-ERR-FILTER", 1735689670);
    // Caller-owned, requested definition, every agent out of scope: visible via ownership.
    auto a_own = h.make_exec("def-fa", "completed", 1, 0, 1, 1735689603, "tester");
    h.agent_status(a_own, "agent-out", "failure", 1, "SECRET-OUT-ERR-FILTER-OWN", 1735689671);

    h.fleet_read_scope = VS{std::unordered_set<std::string>{"agent-in"}};
    auto res = h.sink.Get("/fragments/executions?definition_id=def-fa");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto ids = served_ids(res->body);
    std::sort(ids.begin(), ids.end());
    std::vector<std::string> want{a_in, a_own};
    std::sort(want.begin(), want.end());
    CHECK(ids == want);
    CHECK(std::find(ids.begin(), ids.end(), b_in) == ids.end());
    CHECK(std::find(ids.begin(), ids.end(), a_out) == ids.end());
    CHECK(res->body.find("SECRET-OUT") == std::string::npos);

    // Control: without the filter the other in-scope definition is served too.
    auto all = h.sink.Get("/fragments/executions");
    REQUIRE(all);
    auto all_ids = served_ids(all->body);
    CHECK(std::find(all_ids.begin(), all_ids.end(), b_in) != all_ids.end());
}

// HTML escaping on every attacker-influenced slot of the list fragment: the error detail
// (title= attribute AND inline preview), dispatched_by, and the definition name. All three
// values originate off-server (agent error text, a principal name, a definition's name).
namespace {
const std::string kXssPayload = "\"><script>alert(1)</script> & '";
const std::string kXssEscaped = "&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt; &amp; &#39;";

void check_list_body_escaped(const std::string& body) {
    // No raw script element anywhere, and no attribute break-out sequence.
    CHECK(body.find("<script") == std::string::npos);
    CHECK(body.find("\"><script") == std::string::npos);
    CHECK(body.find("alert(1)</script>") == std::string::npos);
    // title= attribute carries the escaped error detail whole.
    CHECK(body.find("title=\"" + kXssEscaped + "\"") != std::string::npos);
    // The definition-name cell and the dispatched-by cell carry the escaped forms.
    CHECK(body.find(">" + kXssEscaped + "</span>") != std::string::npos);
    CHECK(body.find("<td>" + kXssEscaped + "</td>") != std::string::npos);
}
} // namespace

TEST_CASE("executions list: markup in error detail and dispatched_by and definition name is escaped "
          "for an unconfined caller",
          "[pg][workflow][executions][list][xss]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-xss-list", kXssPayload);
    auto eid = h.make_exec("def-xss-list", "completed", 1, 0, 1, 1735689600, kXssPayload);
    h.agent_status(eid, "agent-in", "failure", 1, kXssPayload, 1735689650);

    auto res = h.sink.Get("/fragments/executions");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(served_ids(res->body).size() == 1);
    check_list_body_escaped(res->body);
}

TEST_CASE("executions list: markup in error detail and dispatched_by and definition name is escaped "
          "for a confined caller",
          "[pg][workflow][executions][list][confinement][xss]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-xss-list", kXssPayload);
    auto eid = h.make_exec("def-xss-list", "completed", 1, 0, 1, 1735689600, kXssPayload);
    h.agent_status(eid, "agent-in", "failure", 1, kXssPayload, 1735689650);

    h.fleet_read_scope = VS{std::unordered_set<std::string>{"agent-in"}};
    auto res = h.sink.Get("/fragments/executions");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(served_ids(res->body).size() == 1);
    check_list_body_escaped(res->body);
}

// ── UP-1 / qa-S1: agent_id with single-quote does not produce JS injection ─

TEST_CASE("executions detail: agent_id containing single-quote is bound via "
          "data-* attrs, not interpolated into JS (UP-1)",
          "[pg][workflow][executions][detail][xss]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-XSS", "XSS-safe");
    auto eid = h.make_exec("def-XSS", "completed", 1, 1, 0);
    // Agent emerges with a single quote in its id — wire-provided, no
    // intake validation today. The detail handler must NOT interpolate
    // this into `onclick="scrollToAgentRow('AGENT-ID')"` style.
    h.agent_status(eid, "agent'with'quote", "success", 0, "", 1735689601);

    auto res = h.sink.Get("/fragments/executions/" + eid + "/detail");
    REQUIRE(res);
    CHECK(res->status == 200);
    // The dangerous pattern: agent_id quoted-and-interpolated into a JS
    // string literal. The mitigation is to use data-agent-id="..." and
    // bind via addEventListener client-side; the rendered HTML must NOT
    // contain `scrollToAgentRow(` followed by an interpolated agent_id.
    CHECK(res->body.find("scrollToAgentRow(") == std::string::npos);
    // The agent_id must appear as a data-agent-id attribute value (with
    // its single quote escaped to &#39; for HTML attribute context).
    CHECK(res->body.find("data-agent-id=\"agent&#39;with&#39;quote\"") != std::string::npos);
}

TEST_CASE("ExecutionTracker.query_executions: last_error_detail opt-in default "
          "is empty for fully-successful run",
          "[pg][workflow][executions][tracker]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-L", "L");
    auto eid = h.make_exec("def-L", "completed", 2, 2, 0);
    h.agent_status(eid, "a", "success", 0, "", 1735689601);
    h.agent_status(eid, "b", "success", 0, "", 1735689602);

    ExecutionQuery q;
    q.include_error_detail = true;
    auto execs = h.tracker->query_executions(q);
    REQUIRE(execs.size() == 1);
    CHECK(execs[0].last_error_detail.empty());
}

TEST_CASE("ExecutionTracker.query_executions: last_error_detail surfaces "
          "most recent failure when caller opts in",
          "[pg][workflow][executions][tracker]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-LE", "LE");
    auto eid = h.make_exec("def-LE", "completed", 3, 1, 2);
    h.agent_status(eid, "a", "success", 0, "", 1735689601);
    // Two failures; expect the one with the larger completed_at to win.
    h.agent_status(eid, "b", "failure", 1, "OLDER ERROR", 1735689602);
    h.agent_status(eid, "c", "failure", 1, "NEWER ERROR", 1735689610);

    ExecutionQuery q;
    q.include_error_detail = true;
    auto execs = h.tracker->query_executions(q);
    REQUIRE(execs.size() == 1);
    CHECK(execs[0].last_error_detail == "NEWER ERROR");
}

// ── PR 2: detail handler responses correlation ─────────────────────────────

TEST_CASE("executions detail PR2: responses correlated by exact execution_id "
          "(no cross-contamination)",
          "[pg][workflow][executions][detail][pr2]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-X", "X");
    auto exec_a = h.make_exec("def-X", "completed", 1, 1, 0,
                              /*dispatched_at=*/1735689600);
    auto exec_b = h.make_exec("def-X", "completed", 1, 1, 0,
                              /*dispatched_at=*/1735689600);
    h.agent_status(exec_a, "agent-shared", "success", 0, "", 1735689601);
    h.agent_status(exec_b, "agent-shared", "success", 0, "", 1735689602);
    // Both executions used the same definition + same agent + overlapping
    // timestamp window — pre-PR-2 the timestamp-window join would conflate
    // them. PR 2 stamps execution_id directly, so each detail drawer sees
    // only its own response.
    h.store_response("cmd-A", "agent-shared", "from-A",
                     /*execution_id=*/exec_a, 1735689601);
    h.store_response("cmd-B", "agent-shared", "from-B",
                     /*execution_id=*/exec_b, 1735689602);

    auto res_a = h.sink.Get("/fragments/executions/" + exec_a + "/detail");
    REQUIRE(res_a);
    CHECK(res_a->status == 200);
    CHECK(res_a->body.find("from-A") != std::string::npos);
    CHECK(res_a->body.find("from-B") == std::string::npos);

    auto res_b = h.sink.Get("/fragments/executions/" + exec_b + "/detail");
    REQUIRE(res_b);
    CHECK(res_b->status == 200);
    CHECK(res_b->body.find("from-B") != std::string::npos);
    CHECK(res_b->body.find("from-A") == std::string::npos);
}

TEST_CASE("executions detail PR2: legacy timestamp-window fallback when no "
          "PR-2 rows exist",
          "[pg][workflow][executions][detail][pr2]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-Y", "Y");
    auto eid = h.make_exec("def-Y", "completed", 1, 1, 0,
                           /*dispatched_at=*/1735689600);
    h.agent_status(eid, "agent-1", "success", 0, "", 1735689601);
    // Store a legacy response: execution_id is empty (pre-PR-2 path), and
    // instruction_id MATCHES the definition_id so the legacy fallback's
    // query() finds it. The detail handler must include it.
    h.store_response(/*command_id=*/"def-Y", "agent-1", "legacy-output",
                     /*execution_id=*/"", 1735689601);

    auto res = h.sink.Get("/fragments/executions/" + eid + "/detail");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("legacy-output") != std::string::npos);
}

TEST_CASE("executions detail PR2: PR-2 rows are NOT diluted by legacy fallback",
          "[pg][workflow][executions][detail][pr2]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-Z", "Z");
    auto eid = h.make_exec("def-Z", "completed", 1, 1, 0,
                           /*dispatched_at=*/1735689600);
    h.agent_status(eid, "agent-1", "success", 0, "", 1735689601);
    // PR-2 row tagged correctly.
    h.store_response("cmd-real", "agent-1", "tagged-row",
                     /*execution_id=*/eid, 1735689601);
    // A legacy row that would have matched via the timestamp-window join,
    // but now that PR-2 rows exist for this execution_id the fallback
    // branch is skipped — the legacy row must NOT appear in the drawer.
    h.store_response(/*command_id=*/"def-Z", "agent-1", "legacy-leak",
                     /*execution_id=*/"", 1735689602);

    auto res = h.sink.Get("/fragments/executions/" + eid + "/detail");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("tagged-row") != std::string::npos);
    CHECK(res->body.find("legacy-leak") == std::string::npos);
}

// ── Gate-7 hardening regression net for PR 2 ──────────────────────────────

TEST_CASE("PR2 hardening — UP2-4: cmd_dispatch receives non-empty execution_id "
          "when create_execution succeeds (FAST-agent race fix)",
          "[pg][workflow][executions][pr2][hardening]") {
    // The execute handler now creates the execution row BEFORE calling
    // cmd_dispatch and threads execution_id INTO cmd_dispatch as the 6th
    // parameter. The test stub captures the value passed in
    // last_dispatch_execution_id; we assert it's non-empty after a
    // successful execute. This proves the FAST-agent race is closed:
    // by the time cmd_dispatch returns, the execution_id is known to
    // the dispatch closure and the mapping is registered before any
    // RPC goes out.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-FAST", "FAST");
    auto res = h.sink.Post("/api/instructions/def-FAST/execute",
                           R"({"params":{},"agent_ids":["agent-1"]})");
    // The cmd_dispatch stub returns sent=0 so the route returns 503, but
    // that fires AFTER cmd_dispatch is called with the execution_id —
    // which is what we're pinning here.
    REQUIRE(res);
    CHECK(!h.last_dispatch_execution_id.empty());
}

TEST_CASE("#1088 — POST /api/instructions/:id/execute response includes execution_id",
          "[pg][workflow][executions][execute][issue-1088][agentic]") {
    // The agentic-first workflow shipped in W5.1 (#1094) is:
    //   1. dispatch via POST /api/instructions/:id/execute OR MCP execute_instruction
    //   2. subscribe to live events via GET /api/v1/events?execution_id=<id>
    // The handoff was broken: dispatch returned only command_id, but the
    // SSE endpoint requires execution_id with no public bridge. #1088
    // closes the gap by adding execution_id to the dispatch response.
    // This test pins the contract: dispatch response body MUST contain a
    // non-empty execution_id that can be used immediately with the SSE
    // endpoint.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-AGENTIC", "Agentic");
    // Override the dispatch stub to return sent>0 so the route reaches
    // the response-build path (default stub returns 0 → 503).
    h.dispatch_cmd_override = "cmd-agentic-abc";
    h.dispatch_sent_override = 3;

    auto res = h.sink.Post("/api/instructions/def-AGENTIC/execute",
                           R"({"params":{},"agent_ids":["a1","a2","a3"]})");
    REQUIRE(res);
    REQUIRE(res->status == 200);

    auto body = nlohmann::json::parse(res->body);
    REQUIRE(body.contains("execution_id"));
    REQUIRE(body["execution_id"].is_string());
    CHECK(!body["execution_id"].get<std::string>().empty());
    // The execution_id returned MUST be the same one threaded into the
    // dispatch closure — proves the response and the agent-side mapping
    // see the same id.
    CHECK(body["execution_id"].get<std::string>() == h.last_dispatch_execution_id);
    // Backwards-compat: command_id, agents_reached, definition_id are
    // still present.
    CHECK(body["command_id"] == "cmd-agentic-abc");
    CHECK(body["agents_reached"] == 3);
    CHECK(body["definition_id"] == "def-AGENTIC");
}

TEST_CASE("#3136 blocker: grant_secret reaches cmd_dispatch but is redacted from the "
         "persisted execution row",
         "[pg][workflow][executions][security]") {
    // The concrete attack this closes: an execution row created BEFORE
    // dispatch (create-before-dispatch, UP2-4) used to carry the FULL
    // caller-supplied params JSON — including a one-time upload-grant
    // secret — into executions.parameter_values, readable by any principal
    // holding the broadly-granted Execution:Read permission within the
    // grant's TTL. See sensitive_instruction_params.hpp.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-UPLOAD", "Upload File");
    h.dispatch_cmd_override = "cmd-upload-abc";
    h.dispatch_sent_override = 1;

    auto res = h.sink.Post(
        "/api/instructions/def-UPLOAD/execute",
        R"({"params":{"grant_id":"deadbeef","grant_secret":"topsecret","path":"/tmp/x"},)"
        R"("agent_ids":["agent-1"]})");
    REQUIRE(res);
    REQUIRE(res->status == 200);

    // The LIVE dispatch still got the raw secret — otherwise the upload
    // could never actually authenticate against the server.
    REQUIRE(h.dispatch_calls == 1);
    CHECK(h.last_dispatch_params.at("grant_secret") == "topsecret");
    CHECK(h.last_dispatch_params.at("grant_id") == "deadbeef");

    // The PERSISTED row must not carry either sensitive key.
    auto body = nlohmann::json::parse(res->body);
    auto exec = h.tracker->get_execution(body["execution_id"].get<std::string>());
    REQUIRE(exec.has_value());
    auto stored = nlohmann::json::parse(exec->parameter_values);
    CHECK_FALSE(stored.contains("grant_secret"));
    CHECK_FALSE(stored.contains("grant_id"));
    // Ordinary, non-sensitive parameters survive untouched.
    REQUIRE(stored.contains("path"));
    CHECK(stored["path"] == "/tmp/x");
}

TEST_CASE("PR2 hardening — query_by_execution includes the partial-index "
          "predicate `execution_id != ''` in its SQL (perf-B1 fix)",
          "[pg][workflow][executions][pr2][hardening][perf]") {
    // SQLite's planner refuses to use a partial index unless the WHERE
    // clause syntactically subsumes the partial-index predicate. The
    // perf-B1 fix added `AND execution_id != ''` to query_by_execution's
    // SELECT. We can't easily inspect SQLite's plan from a Catch2 test,
    // but we CAN prove the function still returns the right rows when
    // both PR-2-tagged and legacy rows coexist — which exercises the
    // index path and would surface a regression where the predicate is
    // dropped or rewritten.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    StoredResponse pr2;
    pr2.instruction_id = "cmd-A";
    pr2.agent_id = "agent-1";
    pr2.status = 1;
    pr2.output = "tagged";
    pr2.execution_id = "exec-pr2";
    store.store(pr2);
    StoredResponse legacy;
    legacy.instruction_id = "cmd-A";
    legacy.agent_id = "agent-2";
    legacy.status = 1;
    legacy.output = "untagged";
    legacy.execution_id = "";
    store.store(legacy);

    auto rows = store.query_by_execution("exec-pr2", kAllRows);
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1);
    CHECK((*rows)[0].output == "tagged");
}

TEST_CASE("PR2 hardening — multi-agent fan-out: terminal-branch does NOT erase "
          "the mapping so agents 2..N stamp correctly (HF-1 fix)",
          "[pg][workflow][executions][pr2][hardening]") {
    // Pre-fix: terminal-status branches in agent_service_impl.cpp erased
    // cmd_execution_ids_ on first response, causing agents 2..N to stamp
    // empty execution_id. The fix removes the erase. We can't drive
    // process_gateway_response from this test (no AgentServiceImpl in
    // ExecHarness), but we CAN prove the response store handles two
    // consecutive stores under the same execution_id — which is what
    // the fix enables. The integration coverage is deferred to a UAT
    // round-trip in PR 2.8.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    StoredResponse a1;
    a1.instruction_id = "cmd-fan";
    a1.agent_id = "agent-1";
    a1.status = 1;
    a1.output = "agent1-done";
    a1.execution_id = "exec-fan";
    store.store(a1);
    StoredResponse a2;
    a2.instruction_id = "cmd-fan";
    a2.agent_id = "agent-2";
    a2.status = 1;
    a2.output = "agent2-done";
    a2.execution_id = "exec-fan";
    store.store(a2);

    auto rows_opt = store.query_by_execution("exec-fan", kAllRows);
    REQUIRE(rows_opt.has_value());
    const auto& rows = *rows_opt;
    REQUIRE(rows.size() == 2);
    // Both agents present — HF-1 regression would drop one.
    bool saw_a1 = false, saw_a2 = false;
    for (const auto& r : rows) {
        if (r.output == "agent1-done")
            saw_a1 = true;
        if (r.output == "agent2-done")
            saw_a2 = true;
    }
    CHECK(saw_a1);
    CHECK(saw_a2);
}

TEST_CASE("PR2 hardening — failed dispatch does NOT orphan a phantom 'running' "
          "execution row (Pattern-C regression close)",
          "[pg][workflow][executions][pr2][hardening]") {
    // Reorder of create_execution BEFORE cmd_dispatch (UP2-4 fix) introduced
    // a Pattern-C regression: if dispatch returns sent=0 OR throws, the
    // pre-created execution row was left at status='running' forever, showing
    // as a phantom in-flight run in the LIST handler. The fix calls
    // mark_cancelled on both failure paths. Pin the contract.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-FAIL", "FAIL");
    auto res = h.sink.Post("/api/instructions/def-FAIL/execute",
                           R"({"params":{},"agent_ids":["agent-1"]})");
    REQUIRE(res);
    CHECK(res->status == 503); // sent=0 from cmd_dispatch stub

    // Find the orphan row. Should be cancelled, not running.
    ExecutionQuery q;
    q.definition_id = "def-FAIL";
    auto execs = h.tracker->query_executions(q);
    REQUIRE(execs.size() == 1);
    CHECK(execs[0].status == "cancelled");
}

// #4982 fix round 2 (Fix 5): the identical swallowed-mark_cancelled-failure
// pattern this issue's own metric was built to observe (REST/MCP, Part A)
// also existed, uninstrumented, at this route's own three call sites. This
// test is the sibling above's own scenario (sent=0 from the dispatch stub)
// but ALSO forces the mark_cancelled UPDATE itself to genuinely FAIL — a
// short lock_timeout_ms on the harness's own pool plus a raw LOCK TABLE from
// a second connection, matching test_rest_result_sets_async.cpp's established
// #4982 technique — and asserts the new
// yuzu_exec_tracker_bookkeeping_failed_total{op=mark_cancelled,surface=workflow}
// series increments.
TEST_CASE("instruction execute: mark_cancelled failing on a sent=0 dispatch is now "
          "observable via yuzu_exec_tracker_bookkeeping_failed_total{op=mark_cancelled,"
          "surface=workflow} (#4982 fix round 2, Fix 5)",
          "[pg][workflow][executions][4982]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4, .lock_timeout_ms = 100}};
    ExecHarness h(pool);
    h.make_def("def-FAIL-METRIC", "FM");

    // Lock the table from WITHIN cmd_dispatch (dispatch_side_effect fires
    // synchronously there, per its own doc comment above) -- AFTER the route's
    // own create_execution has already committed the pre-created row, and
    // BEFORE the post-dispatch mark_cancelled this test targets. Locking any
    // earlier (before the POST) would also fail create_execution itself,
    // leaving execution_id empty and mark_cancelled never attempted.
    pg::PgConn locker{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(locker.get()) == CONNECTION_OK);
    h.dispatch_side_effect = [&] {
        REQUIRE(pg::exec_params(locker.get(), "BEGIN", std::vector<std::string>{}).status() ==
                PGRES_COMMAND_OK);
        REQUIRE(pg::exec_params(locker.get(),
                                "LOCK TABLE execution_tracker.executions IN ACCESS "
                                "EXCLUSIVE MODE",
                                std::vector<std::string>{})
                    .status() == PGRES_COMMAND_OK);
    };

    auto res = h.sink.Post("/api/instructions/def-FAIL-METRIC/execute",
                           R"({"params":{},"agent_ids":["agent-1"]})");
    REQUIRE(res);
    CHECK(res->status == 503); // unchanged -- mark_cancelled's own failure is silent to the caller

    REQUIRE(pg::exec_params(locker.get(), "ROLLBACK", std::vector<std::string>{}).status() ==
            PGRES_COMMAND_OK);

    CHECK(h.metrics
              .counter("yuzu_exec_tracker_bookkeeping_failed_total",
                       {{"op", "mark_cancelled"}, {"surface", "workflow"}})
              .value() == 1.0);

    // The orphan row is still 'running' -- mark_cancelled genuinely failed,
    // not merely was skipped (distinguishes this from the sibling test above).
    ExecutionQuery q;
    q.definition_id = "def-FAIL-METRIC";
    auto execs = h.tracker->query_executions(q);
    REQUIRE(execs.size() == 1);
    CHECK(execs[0].status == "running");
}

// governance Gate 3 fix (quality-engineer, SHOULD): the sibling above only
// exercises mark_cancelled{workflow} (a sent=0 dispatch) — set_agents_targeted's
// own distinct call site at this surface (workflow_routes.cpp, after a REAL
// dispatch reaching >=1 agent) had zero test coverage, unlike its REST and MCP
// twins. Mirrors test_rest_result_sets_async.cpp's established #4982 technique
// exactly: dispatch_sent_override>0 so the route reaches the
// set_agents_targeted call instead of mark_cancelled's sent=0 branch, then
// lock execution_tracker.executions from WITHIN the dispatch side-effect so
// the post-dispatch set_agents_targeted UPDATE itself fails on lock_timeout.
TEST_CASE("instruction execute: set_agents_targeted failing after a real dispatch "
          "is now observable via yuzu_exec_tracker_bookkeeping_failed_total{"
          "op=set_agents_targeted,surface=workflow} (governance Gate 3 fix)",
          "[pg][workflow][executions][4982]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4, .lock_timeout_ms = 100}};
    ExecHarness h(pool);
    h.make_def("def-FAIL-TARGETED", "FT");
    h.dispatch_cmd_override = "cmd-fail-targeted-abc";
    h.dispatch_sent_override = 1; // a REAL dispatch -- reaches set_agents_targeted, not mark_cancelled

    pg::PgConn locker{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(locker.get()) == CONNECTION_OK);
    h.dispatch_side_effect = [&] {
        REQUIRE(pg::exec_params(locker.get(), "BEGIN", std::vector<std::string>{}).status() ==
                PGRES_COMMAND_OK);
        REQUIRE(pg::exec_params(locker.get(),
                                "LOCK TABLE execution_tracker.executions IN ACCESS "
                                "EXCLUSIVE MODE",
                                std::vector<std::string>{})
                    .status() == PGRES_COMMAND_OK);
    };

    auto res = h.sink.Post("/api/instructions/def-FAIL-TARGETED/execute",
                           R"({"params":{},"agent_ids":["agent-1"]})");
    REQUIRE(res);
    // set_agents_targeted's own failure is swallowed to the caller too -- the
    // route already committed to 200 once dispatch itself succeeded.
    CHECK(res->status == 200);

    REQUIRE(pg::exec_params(locker.get(), "ROLLBACK", std::vector<std::string>{}).status() ==
            PGRES_COMMAND_OK);

    CHECK(h.metrics
              .counter("yuzu_exec_tracker_bookkeeping_failed_total",
                       {{"op", "set_agents_targeted"}, {"surface", "workflow"}})
              .value() == 1.0);
    CHECK(h.metrics
              .counter("yuzu_exec_tracker_bookkeeping_failed_total",
                       {{"op", "mark_cancelled"}, {"surface", "workflow"}})
              .value() == 0.0);

    // agents_targeted never got set -- the row stays at its pre-dispatch 0,
    // exactly the orphan population #4982 Part B's reap sweep exists to
    // recover (and, as of the governance Gate 2 BLOCKING fix, correctly
    // leaves alone once a real agent_exec_status response lands).
    ExecutionQuery q;
    q.definition_id = "def-FAIL-TARGETED";
    auto execs = h.tracker->query_executions(q);
    REQUIRE(execs.size() == 1);
    CHECK(execs[0].agents_targeted == 0);
    CHECK(execs[0].status == "running");
}

// #3424/#3511 Gate 8 round-4 (quality-engineer): the sibling above only
// exercises the generic catch-all zero-reach branch (stub defaults). These
// three pin the other branches of the same 4-way split, matching the
// discrimination /api/command and MCP execute_instruction already had tests
// for — this route's contract was documented in rest-api.md this same fix
// round with no test coverage to back it.
TEST_CASE("instruction execute: a malformed scope expression reports reason=invalid_scope, "
          "400 (not 503), non-retryable (PR #3939 review, architect finding: this route "
          "reaches ConfinedDispatchOutcome::scope_parse_error via a caller scope expression "
          "but never read it, silently falling into the generic no_agents_reached catch-all)",
          "[pg][workflow][executions][execute][3424][3511]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-IS", "IS");
    h.dispatch_scope_parse_error_override = "unexpected token at offset 4";
    auto res = h.sink.Post("/api/instructions/def-IS/execute", R"({"scope":"tag:(("})");
    REQUIRE(res);
    CHECK(res->status == 400);
    auto body = nlohmann::json::parse(res->body);
    // Structured shape (Gate 4 consistency-auditor finding F1): matches this
    // handler's own local convention (the containment_unreadable/quarantined/
    // plugin_not_found siblings just below), not a bare string.
    CHECK(body["error"]["code"] == 400);
    CHECK(body["error"]["reason"] == "invalid_scope");
    CHECK(body["error"]["retry_after_ms"].is_null());
    CHECK(body["error"]["message"].get<std::string>().find("unexpected token at offset 4") !=
          std::string::npos);
    CHECK(body["meta"]["api_version"] == "v1");
}

TEST_CASE("instruction execute: a fail-closed containment gate reports "
          "reason=containment_unreadable, retryable after 5000ms",
          "[pg][workflow][executions][execute][3424][3511]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-CU", "CU");
    h.dispatch_containment_unreadable_override = true;
    auto res = h.sink.Post("/api/instructions/def-CU/execute", R"({"agent_ids":["agent-1"]})");
    REQUIRE(res);
    CHECK(res->status == 503);
    auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["reason"] == "containment_unreadable");
    CHECK(body["error"]["retry_after_ms"] == 5000);
}

TEST_CASE("instruction execute: a degraded gateway routing-directory read reports "
          "reason=route_unreadable, retryable after 5000ms (WS-4 4.2b Task D — the exact "
          "sibling of containment_unreadable)",
          "[pg][workflow][executions][execute][3424][3511]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-RU", "RU");
    h.dispatch_route_unreadable_override = true;
    auto res = h.sink.Post("/api/instructions/def-RU/execute", R"({"agent_ids":["agent-1"]})");
    REQUIRE(res);
    CHECK(res->status == 503);
    auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["reason"] == "route_unreadable");
    CHECK(body["error"]["retry_after_ms"] == 5000);
}

TEST_CASE("instruction execute: every target quarantined reports "
          "reason=quarantined, non-retryable",
          "[pg][workflow][executions][execute][3424][3511]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-QT", "QT");
    h.dispatch_denied_quarantined_count_override = 1;
    auto res = h.sink.Post("/api/instructions/def-QT/execute", R"({"agent_ids":["agent-1"]})");
    REQUIRE(res);
    CHECK(res->status == 503);
    auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["reason"] == "quarantined");
    CHECK(body["error"]["retry_after_ms"].is_null());
}

TEST_CASE("instruction execute: a plugin absent from every target's inventory reports "
          "reason=plugin_not_found, non-retryable",
          "[pg][workflow][executions][execute][3424][3511]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-UP", "UP");
    h.dispatch_unknown_plugin_count_override = 1;
    auto res = h.sink.Post("/api/instructions/def-UP/execute", R"({"agent_ids":["agent-1"]})");
    REQUIRE(res);
    CHECK(res->status == 503);
    auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["reason"] == "plugin_not_found");
    CHECK(body["error"]["retry_after_ms"].is_null());
}

// ADR-3011: a build-time refusal (a secret reference that is not configured) is answered with its
// denial's reason and the shared wording, not as the generic no-agents 503.
TEST_CASE("instruction execute: a build-time secret denial answers its own reason and the shared "
          "text, not the generic no-agents 503",
          "[pg][workflow][executions][execute][dispatch_secrets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-SD", "SD");
    h.dispatch_denied_override = yuzu::server::detail::DispatchDenial{
        yuzu::server::detail::DispatchDenialReason::SecretNotConfigured, "PluginSecret",
        yuzu::server::authz::Operation::Read};
    auto res = h.sink.Post("/api/instructions/def-SD/execute", R"({"agent_ids":["agent-1"]})");
    REQUIRE(res);
    CHECK(res->status == 400);
    auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["reason"] == "secret_not_configured");
    CHECK(body["error"]["retry_after_ms"].is_null());
    CHECK(body["error"]["message"].get<std::string>().find("no deliverable secret is configured") !=
          std::string::npos);
    CHECK(res->body.find("no agents reached") == std::string::npos);

    h.dispatch_denied_override = yuzu::server::detail::DispatchDenial{
        yuzu::server::detail::DispatchDenialReason::SecretUnavailable, "PluginSecret",
        yuzu::server::authz::Operation::Read};
    auto res2 = h.sink.Post("/api/instructions/def-SD/execute", R"({"agent_ids":["agent-1"]})");
    REQUIRE(res2);
    CHECK(res2->status == 500);
    auto body2 = nlohmann::json::parse(res2->body);
    CHECK(body2["error"]["reason"] == "secret_unavailable");
    CHECK(body2["error"]["retry_after_ms"] == 5000);
}

TEST_CASE("instruction execute: every target on a switched-off OS reports "
          "reason=kill_switched_os, non-retryable",
          "[pg][workflow][executions][execute][5294]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-KO", "KO");
    h.dispatch_kill_switched_os_count_override = 1;
    auto res = h.sink.Post("/api/instructions/def-KO/execute", R"({"agent_ids":["agent-1"]})");
    REQUIRE(res);
    CHECK(res->status == 503);
    auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["reason"] == "kill_switched_os");
    CHECK(body["error"]["retry_after_ms"].is_null());
}

TEST_CASE("instruction execute: an unreadable per-OS gate reports "
          "reason=os_gate_unreadable, retryable after 5000 ms",
          "[pg][workflow][executions][execute][5294]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-OG", "OG");
    h.dispatch_os_gate_unreadable_override = true;
    auto res = h.sink.Post("/api/instructions/def-OG/execute", R"({"agent_ids":["agent-1"]})");
    REQUIRE(res);
    CHECK(res->status == 503);
    auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["reason"] == "os_gate_unreadable");
    CHECK(body["error"]["retry_after_ms"] == 5000);
}

// ─────────────────────────────────────────────────────────────────────────────
// PR 3 — /sse/executions/{id} live updates handler
//
// The TestRouteSink dispatch path returns the response object after the
// handler runs. For the SSE route, that means we can verify the
// auth/RBAC/404/410/503 short-circuit logic AND confirm the chunked
// content provider is attached when the path is happy. We do NOT exercise
// the actual streaming body here — that is covered by the bus-level tests
// in test_execution_event_bus.cpp plus the puppeteer smoke. The bus → DOM
// integration is the seam these tests pin.
// ─────────────────────────────────────────────────────────────────────────────

TEST_CASE("SSE handler: 404 for unknown execution", "[pg][workflow][executions][pr3]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    auto res = h.sink.Get("/sse/executions/does-not-exist");
    REQUIRE(res);
    CHECK(res->status == 404);
}

TEST_CASE("SSE handler: 410 Gone for terminal execution", "[pg][workflow][executions][pr3]") {
    // Already-terminal executions must not open an SSE channel — the client
    // should fall back to the static detail fragment. 410 tells EventSource
    // to stop reconnecting (vs 503 which it would retry).
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-DONE", "Done");
    auto exec_id = h.make_exec("def-DONE", "succeeded", 3, 3, 0);
    auto res = h.sink.Get("/sse/executions/" + exec_id);
    REQUIRE(res);
    CHECK(res->status == 410);
}

// #4644: the Last-Event-ID wiring of THIS route (the one that has no gap probe and no
// `?since`). The sink hands back the real httplib::Response, so the chunked provider is driven once with
// a capturing DataSink and the frames the route queued are counted. A route that mapped a malformed header
// to cursor 0 (replay the whole ring) or dropped the strict cursor goes red.
TEST_CASE("SSE handler: Last-Event-ID wiring replays exactly the tail and a malformed one is live only",
          "[pg][workflow][executions][pr3][numeric_params]") {
    auto frames = [](const std::string& wire) {
        int n = 0;
        for (auto at = wire.find("event: agent-transition"); at != std::string::npos;
             at = wire.find("event: agent-transition", at + 1))
            ++n;
        return n;
    };
    struct Case {
        const char* header;
        int expected_replayed;
    };
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-SSE-CURSOR", "SseCursor");
    for (const Case c : {Case{"0", 3}, Case{"1", 2}, Case{"002", 1}, Case{"3", 0}, Case{"5abc", 0},
                         Case{"-1", 0}, Case{"99999999999999999999", 0}}) {
        INFO("Last-Event-ID=" << c.header);
        auto exec_id = h.make_exec("def-SSE-CURSOR", "running", 1, 0, 0);
        for (int i = 0; i < 3; ++i)
            h.event_bus->publish(exec_id, "agent-transition", R"({"agent_id":"a"})", false);
        auto res = h.sink.Get("/sse/executions/" + exec_id, {{"Last-Event-ID", c.header}});
        REQUIRE(res);
        REQUIRE(res->status == 200);
        // One live event so the provider never idles; it is counted with the replayed ones.
        h.event_bus->publish(exec_id, "agent-transition", R"({"agent_id":"live"})", false);
        REQUIRE(res->content_provider_);
        const auto wire = yuzu::server::test::drain_chunked_provider_once(*res);
        CHECK(frames(wire) == c.expected_replayed + 1);
        CHECK(wire.find("live") != std::string::npos);
    }
}

// Governance fix (#2146 A2-R1 Gate 8 re-review): this route used the plain
// get_execution(), which collapses "execution genuinely absent" and "read
// degraded" (a transient pool/query failure) to the same nullopt -- a
// degrade fell through to the SAME not-found + denial-audit branch a
// genuine absence takes, producing a FALSE 404 for a legitimate owner and a
// permanently wrong CC7.2 denial audit row for a confined caller whose only
// "fault" was hitting a transient outage. get_execution_checked's outer
// std::expected now distinguishes the two; the degrade branch returns
// BEFORE any denial audit is recorded.
TEST_CASE("SSE handler: a transient tracker degrade is 503 (not a false 404) and "
          "records no denial audit (#2146 A2-R1 Gate 8 fix)",
          "[pg][workflow][executions][pr3]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-2146c", "2146c");
    auto exec_id = h.make_exec("def-2146c", "running", 1, 0, 0);
    // Engage a confined scope so the OLD code's denial-audit branch would
    // have fired on the false 404 this fix closes.
    h.fleet_read_scope = yuzu::server::authz::VisibleSet{std::unordered_set<std::string>{"agent-0"}};

    // Break ONLY the get_execution_checked query -- a raw statement over a
    // side connection, never the harness's own pool, so the tracker stays
    // "open" and this is a genuine single-call fault.
    exec_sql(db.dsn(),
             "ALTER TABLE execution_tracker.executions RENAME TO executions_hidden_2146c");
    auto res = h.sink.Get("/sse/executions/" + exec_id);
    exec_sql(db.dsn(),
             "ALTER TABLE execution_tracker.executions_hidden_2146c RENAME TO executions");

    REQUIRE(res);
    // (a) 503, never the old false 404.
    CHECK(res->status == 503);
    CHECK(res->body.find("tracker degraded") != std::string::npos);

    // (b) no denial audit row for this execution -- pre-fix, this recorded
    // execution.live_subscribe/denied here.
    for (const auto& c : h.audit_calls)
        CHECK(c.target_id != exec_id);
}

TEST_CASE("SSE handler: invisible terminal execution collapses to the missing-id 404",
          "[pg][workflow][executions][pr3][scope][notfound]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    yuzu::test::ResponseExecutionAuthzPgRig authz_rig{db.dsn()};
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr,
                  /*wire_exec_visible=*/true, /*with_workflow_engine=*/false,
                  /*wire_fleet_read_fn=*/true, /*with_product_pack_store=*/false,
                  authz_rig.auth_fn(), authz_rig.fleet_read_fn());
    h.make_def("def-HIDDEN", "Hidden");
    auto exec_id =
        h.make_exec("def-HIDDEN", "succeeded", 1, 1, 0, 1735689600, "alice");
    h.agent_status(exec_id, "alice-agent", "success");

    const auto token = authz_rig.mint_bob();
    const auto headers = yuzu::test::ResponseExecutionAuthzPgRig::bearer(token);
    auto invisible = h.sink.Get("/sse/executions/" + exec_id, headers);
    auto missing = h.sink.Get("/sse/executions/does-not-exist", headers);
    REQUIRE(invisible);
    REQUIRE(missing);
    CHECK(invisible->status == 404);
    CHECK(missing->status == 404);
    CHECK(invisible->body == missing->body);
    CHECK(h.event_bus->subscriber_count(exec_id) == 0);
    // #1634 (governance Gate 6 compliance-officer fix): a suppressed
    // cross-operator subscribe attempt now DOES get a distinct `denied` audit
    // row (CC7.2 evidence, parity with the REST twin) — it must never be the
    // `success`-shaped row a genuine admit gets.
    bool saw_denied = false;
    for (const auto& a : h.audit_calls) {
        CHECK(a.result != "success");
        if (a.action == "execution.live_subscribe" && a.result == "denied")
            saw_denied = true;
    }
    CHECK(saw_denied);
}

// ── ADR-0034 shared-budget admission (governance regression guards) ─────────
//
// These exist because the two blockers this route shipped were BOTH invisible to
// the whole suite: the budget was never wired into production at all, and the
// lease was taken after bus->subscribe so a rejection leaked the listener. Neither
// is reachable by a sanitizer — an admission reject is single-threaded and
// allocation-free — so an assertion-based handler test is the only instrument.

TEST_CASE("SSE handler: 429 once the shared stream budget is exhausted",
          "[pg][workflow][executions][pr3][sse][admission]") {
    // Capacity 1: the first attach consumes the only slot, so the second is refused.
    yuzu::server::detail::StreamBudget budget{
        yuzu::server::detail::StreamBudget::Config{/*global_cap=*/1}};
    // Pre-consume the slot on the SAME surface so the route hits the global cap.
    auto held = budget.try_acquire(yuzu::server::detail::SseSurface::kDashboardExec, "someone-else",
                                   yuzu::server::detail::kPerPrincipalDashboard);
    REQUIRE(held.lease);
    REQUIRE(budget.active() == 1);

    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, &budget);
    h.make_def("def-CAP", "Cap");
    auto exec_id = h.make_exec("def-CAP", "running", 5, 0, 0);

    auto res = h.sink.Get("/sse/executions/" + exec_id);
    REQUIRE(res);
    CHECK(res->status == 429);
    // Honest retry hint (the platform 429 convention), not a bare status.
    CHECK(res->get_header_value("Retry-After") == "5");
    // A live stream is NEVER evicted to admit a newcomer.
    CHECK(budget.active() == 1);
}

TEST_CASE("SSE handler: a budget rejection leaves NO bus subscriber behind",
          "[pg][workflow][executions][pr3][sse][admission]") {
    // THE regression guard for the listener leak. The lease used to be taken AFTER
    // bus->subscribe, and the 429 path returns without unsubscribing — and
    // gc_terminal_channels only reaps channels whose listener set is empty, so every
    // rejection pinned a channel plus its event buffer for the life of the process.
    // Worse, this route's listener enqueues UNCAPPED, so the abandoned queue grew on
    // every later publish. An unbounded leak introduced by the control that exists to
    // bound resources.
    yuzu::server::detail::StreamBudget budget{
        yuzu::server::detail::StreamBudget::Config{/*global_cap=*/1}};
    auto held = budget.try_acquire(yuzu::server::detail::SseSurface::kDashboardExec, "someone-else",
                                   yuzu::server::detail::kPerPrincipalDashboard);
    REQUIRE(held.lease);

    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, &budget);
    h.make_def("def-LEAK", "Leak");
    auto exec_id = h.make_exec("def-LEAK", "running", 5, 0, 0);

    const auto before = h.event_bus->subscribers_total();
    for (int i = 0; i < 5; ++i) {
        auto res = h.sink.Get("/sse/executions/" + exec_id);
        REQUIRE(res);
        REQUIRE(res->status == 429);
    }
    // Five refusals, zero subscribers gained. Before the fix this was `before + 5`,
    // and none of them was ever reclaimable.
    CHECK(h.event_bus->subscribers_total() == before);
    CHECK(h.event_bus->subscriber_count(exec_id) == 0);
}

TEST_CASE("SSE handler: an unmetered route still serves (nullptr budget is a test seam)",
          "[pg][workflow][executions][pr3][sse][admission]") {
    // The budget parameter is nullable for harnesses. Assert that nullability is a
    // pass-through and not an accidental deny, so the guard above cannot pass for
    // the wrong reason.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool); // no budget
    h.make_def("def-FREE", "Free");
    auto exec_id = h.make_exec("def-FREE", "running", 5, 0, 0);
    auto res = h.sink.Get("/sse/executions/" + exec_id);
    REQUIRE(res);
    CHECK(res->status == 200);
}

TEST_CASE("SSE handler: 403 when fleet_read_fn denies Read on Execution",
          "[pg][workflow][executions][pr3]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-FORBID", "Forbid");
    auto exec_id = h.make_exec("def-FORBID", "running", 5, 0, 0);
    h.fleet_read_grant = false;
    auto res = h.sink.Get("/sse/executions/" + exec_id);
    REQUIRE(res);
    CHECK(res->status == 403);
}

TEST_CASE("SSE handler: 200 on running execution attaches event-stream",
          "[pg][workflow][executions][pr3]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-RUN", "Run");
    auto exec_id = h.make_exec("def-RUN", "running", 5, 1, 0);
    auto res = h.sink.Get("/sse/executions/" + exec_id);
    REQUIRE(res);
    CHECK(res->status == 200);
    // Cache + buffering headers are mandatory for SSE — without them
    // intermediaries (nginx, browser bfcache) buffer the stream and the
    // client never receives transitions until the connection closes.
    CHECK(res->get_header_value("Cache-Control") == "no-cache");
    CHECK(res->get_header_value("X-Accel-Buffering") == "no");
}

TEST_CASE("SSE handler: ExecutionTracker.update_agent_status publishes "
          "agent-transition onto the bus",
          "[pg][workflow][executions][pr3]") {
    // This is the bus integration the SSE handler depends on — the
    // streaming body trusts that update_agent_status feeds the channel.
    // Subscribe directly to the bus so we don't need a real socket.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-INT", "Integration");
    auto exec_id = h.make_exec("def-INT", "running", 3, 0, 0);

    std::vector<ExecutionEvent> seen;
    auto sub =
        h.event_bus->subscribe(exec_id, [&](const ExecutionEvent& ev) { seen.push_back(ev); });

    h.agent_status(exec_id, "agent-1", "running");
    h.agent_status(exec_id, "agent-1", "success");

    h.event_bus->unsubscribe(exec_id, sub);

    // UAT 2026-05-06: each update_agent_status now chains refresh_counts
    // so a state change publishes BOTH agent-transition AND
    // execution-progress in that order. With agents_targeted=3 and only
    // 1 agent responding, no terminal threshold is crossed — no
    // execution-completed events. Total = 4 (2 transitions + 2 progress).
    REQUIRE(seen.size() >= 4);
    CHECK(seen[0].event_type == "agent-transition");
    CHECK(seen[0].data.find("agent-1") != std::string::npos);
    CHECK(seen[1].event_type == "execution-progress");
    CHECK(seen[2].event_type == "agent-transition");
    CHECK(seen[3].event_type == "execution-progress");
    // Per-execution monotonic ids; first event of a fresh channel is id=1.
    CHECK(seen[0].id == 1);
    CHECK(seen.back().id >= seen[0].id);
}

TEST_CASE("SSE handler: refresh_counts on terminal threshold publishes "
          "execution-progress + execution-completed",
          "[pg][workflow][executions][pr3]") {
    // When refresh_counts crosses the all-agents-responded threshold, the
    // tracker must publish BOTH a progress event (so KPI strip updates)
    // AND a terminal event (so the SSE client closes its EventSource).
    // Verify both, in order, on the bus.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-TERM", "Terminal");
    auto exec_id = h.make_exec("def-TERM", "running", 2, 0, 0);
    REQUIRE(h.tracker->set_agents_targeted(exec_id, 2));

    std::vector<ExecutionEvent> seen;
    h.event_bus->subscribe(exec_id, [&](const ExecutionEvent& ev) { seen.push_back(ev); });

    // UAT 2026-05-06: update_agent_status now chains refresh_counts, so
    // explicit refresh_counts() calls are redundant and would publish a
    // duplicate progress event AFTER the terminal-completed event,
    // violating the documented "progress before completed" ordering.
    h.agent_status(exec_id, "agent-1", "success");
    h.agent_status(exec_id, "agent-2", "success");

    // Filter out per-agent transitions, keep progress+completed only.
    std::vector<std::string> kinds;
    for (const auto& ev : seen)
        kinds.push_back(ev.event_type);
    auto count = [&](const std::string& k) {
        return static_cast<int>(std::count(kinds.begin(), kinds.end(), k));
    };
    // #872 — exact counts (was `>= 1`): 2 agent_status calls, each chaining
    // refresh_counts via update_agent_status, so we expect exactly 2
    // agent-transition + 2 execution-progress, and the second refresh_counts
    // crosses the terminal threshold → 1 execution-completed. A regression
    // that publishes a stray progress event AFTER the completed event would
    // bump count("execution-progress") to 3 and fail this assertion (the
    // old `>= 1` would still pass it).
    CHECK(count("agent-transition") == 2);
    CHECK(count("execution-progress") == 2);
    CHECK(count("execution-completed") == 1);

    // execution-completed must come AFTER the FINAL execution-progress so
    // a client receiving them in order sees counts THEN status. The loop
    // tracks last_progress_idx (not first_progress_idx) so a regression
    // that publishes progress→completed→progress would fail here too —
    // last_progress_idx would land AFTER completed_idx.
    auto last_progress_idx = -1;
    auto completed_idx = -1;
    for (std::size_t i = 0; i < seen.size(); ++i) {
        if (seen[i].event_type == "execution-progress")
            last_progress_idx = static_cast<int>(i);
        if (seen[i].event_type == "execution-completed")
            completed_idx = static_cast<int>(i);
    }
    REQUIRE(last_progress_idx >= 0);
    REQUIRE(completed_idx >= 0);
    CHECK(completed_idx > last_progress_idx);
}

TEST_CASE("SSE handler: mark_cancelled publishes terminal execution-completed",
          "[pg][workflow][executions][pr3]") {
    // mark_cancelled is the cancel-on-dispatch-failure path (PR 2 Pattern-C
    // close). PR 3 must emit a terminal event so an open SSE drawer
    // closes its EventSource cleanly instead of waiting for a heartbeat
    // timeout.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-CANCEL", "Cancel");
    auto exec_id = h.make_exec("def-CANCEL", "running", 5, 0, 0);

    std::vector<ExecutionEvent> seen;
    h.event_bus->subscribe(exec_id, [&](const ExecutionEvent& ev) { seen.push_back(ev); });

    REQUIRE(h.tracker->mark_cancelled(exec_id, "tester"));

    REQUIRE(seen.size() == 1);
    CHECK(seen[0].event_type == "execution-completed");
    CHECK(seen[0].data.find("cancelled") != std::string::npos);
}

TEST_CASE("SSE handler: ring buffer holds events for late-connecting client",
          "[pg][workflow][executions][pr3]") {
    // The SSE handler replays the ring buffer to a client that connects
    // mid-execution (with Last-Event-ID=0 → all). Pin the buffer
    // contents the replay would walk.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-LATE", "Late");
    auto exec_id = h.make_exec("def-LATE", "running", 5, 0, 0);

    h.agent_status(exec_id, "agent-1", "running");
    h.agent_status(exec_id, "agent-2", "success");
    h.agent_status(exec_id, "agent-3", "failure");

    // UAT 2026-05-06: each update_agent_status chains refresh_counts, so
    // every state change publishes 2 events (agent-transition +
    // execution-progress). 3 calls -> 6 events. agents_targeted=5 so no
    // terminal threshold crossed. Ids are 1..6 in publish order.
    auto snap = h.event_bus->snapshot(exec_id);
    REQUIRE(snap.size() == 6);
    CHECK(snap[0].id == 1);
    CHECK(snap[1].id == 2);
    CHECK(snap[2].id == 3);
    CHECK(snap[5].id == 6);
}

TEST_CASE("SSE handler: per-execution channel partitioning under the routes layer",
          "[pg][workflow][executions][pr3]") {
    // Two concurrent executions of the same definition; each agent
    // transition must land on the correct channel. This is the contract
    // the SSE handler depends on to keep one drawer's events from
    // bleeding into another.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-PARTITION", "Partition");
    auto a = h.make_exec("def-PARTITION", "running", 2, 0, 0);
    auto b = h.make_exec("def-PARTITION", "running", 2, 0, 0);

    h.agent_status(a, "agent-1", "success");
    h.agent_status(b, "agent-9", "failure");

    // UAT 2026-05-06: each update_agent_status chains refresh_counts, so
    // each agent_status call publishes 2 events on its channel
    // (agent-transition + execution-progress). agents_targeted=2 so the
    // single response doesn't cross the terminal threshold.
    auto snap_a = h.event_bus->snapshot(a);
    auto snap_b = h.event_bus->snapshot(b);
    REQUIRE(snap_a.size() == 2);
    REQUIRE(snap_b.size() == 2);
    CHECK(snap_a[0].event_type == "agent-transition");
    CHECK(snap_a[0].data.find("agent-1") != std::string::npos);
    CHECK(snap_b[0].event_type == "agent-transition");
    CHECK(snap_b[0].data.find("agent-9") != std::string::npos);
    // No cross-leak: agent-9 must not appear in exec A's channel.
    CHECK(snap_a[0].data.find("agent-9") == std::string::npos);
    CHECK(snap_b[0].data.find("agent-1") == std::string::npos);
}

TEST_CASE("SSE handler: list view stamps data-execution-id and "
          "data-execution-status for client SSE bootstrap",
          "[pg][workflow][executions][pr3]") {
    // The drawer opens an EventSource only when the row was rendered with
    // status=running OR pending. PR 3 added the data-* attributes to the
    // list row markup; verify they are present and round-trip the status
    // we created the execution with.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-LIST", "List");
    auto exec_id = h.make_exec("def-LIST", "running", 3, 0, 0);

    auto res = h.sink.Get("/fragments/executions");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto& body = res->body;
    CHECK(body.find("data-execution-id=\"" + exec_id + "\"") != std::string::npos);
    CHECK(body.find("data-execution-status=\"running\"") != std::string::npos);
}

TEST_CASE("SSE handler: detail KPI strip carries id=exec-kpi-{id} for partial swaps",
          "[pg][workflow][executions][pr3]") {
    // Client SSE listener finds the KPI strip via #exec-kpi-{id} so it
    // can update Total / Succeeded / Failed without re-rendering the
    // whole drawer. Pin the id stamp.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-KPI", "KPI");
    auto exec_id = h.make_exec("def-KPI", "running", 3, 0, 0);
    auto res = h.sink.Get("/fragments/executions/" + exec_id + "/detail");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("id=\"exec-kpi-" + exec_id + "\"") != std::string::npos);
}

TEST_CASE("SSE handler: per-agent status badge has .per-agent-status class for partial swaps",
          "[pg][workflow][executions][pr3]") {
    // Client SSE listener swaps the status badge in place via
    // .per-agent-status. Pin the class stamp.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-BADGE", "Badge");
    auto exec_id = h.make_exec("def-BADGE", "running", 1, 0, 0);
    h.agent_status(exec_id, "a-1", "running");
    auto res = h.sink.Get("/fragments/executions/" + exec_id + "/detail");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("per-agent-status") != std::string::npos);
    CHECK(res->body.find("per-agent-exit-code") != std::string::npos);
}

// ─────────────────────────────────────────────────────────────────────────────
// PR 4 — SSE handler audit + no-bus 503 contracts
// ─────────────────────────────────────────────────────────────────────────────

TEST_CASE("SSE handler: 503 when execution_event_bus is null (no-bus path)",
          "[pg][workflow][executions][pr3][pr4]") {
    // qe-S1: the route is registered even when the bus is intentionally
    // not wired (test harness opt-out, configuration path that omits the
    // bus). Hitting it must return 503, not 200 — opening an EventSource
    // against a missing bus would freeze the drawer waiting for events
    // that will never publish.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/false);
    h.make_def("def-NO-BUS", "NoBus");
    auto exec_id = h.make_exec("def-NO-BUS", "running", 3, 0, 0);

    auto res = h.sink.Get("/sse/executions/" + exec_id);
    REQUIRE(res);
    CHECK(res->status == 503);
    // Audit must NOT fire on the no-bus path — the request never reached
    // the live-subscribe success branch.
    bool saw_subscribe = false;
    for (const auto& a : h.audit_calls) {
        if (a.action == "execution.live_subscribe")
            saw_subscribe = true;
    }
    CHECK_FALSE(saw_subscribe);
}

TEST_CASE("SSE handler: 200 path emits execution.live_subscribe audit",
          "[pg][workflow][executions][pr3][pr4]") {
    // Positive control for the audit-absence test below: the happy path
    // DOES emit the audit. Without this pin, a refactor that drops the
    // emit entirely would silently pass the absence test.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-SUB", "Sub");
    auto exec_id = h.make_exec("def-SUB", "running", 1, 0, 0);

    auto res = h.sink.Get("/sse/executions/" + exec_id);
    REQUIRE(res);
    CHECK(res->status == 200);

    bool saw = false;
    for (const auto& a : h.audit_calls) {
        if (a.action == "execution.live_subscribe" && a.result == "success" &&
            a.target_type == "Execution" && a.target_id == exec_id) {
            saw = true;
            break;
        }
    }
    CHECK(saw);
}

TEST_CASE("SSE handler: 403 fleet-read denial does NOT emit live_subscribe audit",
          "[pg][workflow][executions][pr3][pr4]") {
    // qe-S4: a denied subscribe must not leave a forensic ghost row in
    // audit_store — the success-shaped audit only fires after perm_fn
    // approves. Pin this so a future refactor that hoists the audit
    // ahead of perm_fn (the kind of "log first, check later" pattern
    // that surfaces in compliance reviews) is caught.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-DENY", "Deny");
    auto exec_id = h.make_exec("def-DENY", "running", 1, 0, 0);
    h.fleet_read_grant = false;

    auto res = h.sink.Get("/sse/executions/" + exec_id);
    REQUIRE(res);
    CHECK(res->status == 403);

    for (const auto& a : h.audit_calls) {
        CHECK_FALSE(a.action == "execution.live_subscribe");
    }
}

// ── #2500: supplied-but-names-nothing targeting must never widen ──────────
//
// The REST twin of #2492. Before this, POST /api/instructions/{id}/execute
// dispatched to the ENTIRE FLEET when `agent_ids` was `[]`, when `agent_ids`
// was not an array, or when `scope` was not a string — the parser dropped what
// it could not use and the sink's `agent_ids.empty()` branch read the result as
// "no target named". `[1,2,3]` did 400, but only because `get<std::string>()`
// threw into a generic catch; that was an accident of parse order, not a check.
//
// `dispatch_calls` is the assertion that matters in every rejecting section: a
// 400 that still dispatched would leave the defect intact behind a nicer
// status code, and the original bug returned a SUCCESS response.

TEST_CASE("#2500 — supplied-but-empty agent_ids is refused, not widened to the fleet",
          "[pg][workflow][executions][execute][targeting][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-T1", "T1");

    auto res = h.sink.Post("/api/instructions/def-T1/execute", R"({"agent_ids":[]})");
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(h.dispatch_calls == 0);

    auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["code"] == 400);
    // The message must name the field and the deliberate way to broadcast —
    // an operator whose device filter matched nothing needs to be told the
    // difference between "no devices" and "every device".
    CHECK(body["error"]["message"].get<std::string>().find("agent_ids") != std::string::npos);
    CHECK(body["meta"]["api_version"] == "v1");

    CHECK(h.metrics
              .counter("yuzu_server_dispatch_target_rejected_total",
                       {{"route", "instruction_execute"}, {"reason", "agent_ids_empty"}})
              .value() == 1.0);
}

TEST_CASE("#2500 — non-array agent_ids and non-string scope are refused, not ignored",
          "[pg][workflow][executions][execute][targeting][security]") {
    // Both were SILENTLY SKIPPED by the `is_array()` / `is_string()` guards and
    // fell through to broadcast. Neither ever produced an error before.
    SECTION("non-array agent_ids") {
        YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        ExecHarness h(pool);
        h.make_def("def-T2", "T2");
        auto res = h.sink.Post("/api/instructions/def-T2/execute", R"({"agent_ids":"agent-1"})");
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(h.dispatch_calls == 0);
        CHECK(h.metrics
                  .counter("yuzu_server_dispatch_target_rejected_total",
                           {{"route", "instruction_execute"}, {"reason", "agent_ids_type"}})
                  .value() == 1.0);
    }
    SECTION("non-string scope") {
        YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        ExecHarness h(pool);
        h.make_def("def-T3", "T3");
        auto res = h.sink.Post("/api/instructions/def-T3/execute", R"({"scope":123})");
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(h.dispatch_calls == 0);
        CHECK(h.metrics
                  .counter("yuzu_server_dispatch_target_rejected_total",
                           {{"route", "instruction_execute"}, {"reason", "scope_type"}})
                  .value() == 1.0);
    }
    SECTION("supplied-but-empty scope") {
        YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        ExecHarness h(pool);
        h.make_def("def-T4", "T4");
        auto res = h.sink.Post("/api/instructions/def-T4/execute", R"({"scope":""})");
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(h.dispatch_calls == 0);
        CHECK(h.metrics
                  .counter("yuzu_server_dispatch_target_rejected_total",
                           {{"route", "instruction_execute"}, {"reason", "scope_empty"}})
                  .value() == 1.0);
    }
}

TEST_CASE("#2500 — numeric agent_ids entries are refused DELIBERATELY, with a targeting reason",
          "[pg][workflow][executions][execute][targeting][security]") {
    // This shape already 400'd before the fix — via `get<std::string>()`
    // throwing `type_error` into the body-parse catch, which reported
    // "invalid request body", emitted no metric and no audit row, and would
    // have vanished the moment anyone made that loop tolerant. Pin that it is
    // now refused BY THE TARGETING RULE: the reason label is the proof, because
    // only the deliberate path can produce it.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-T5", "T5");

    auto res = h.sink.Post("/api/instructions/def-T5/execute", R"({"agent_ids":[1,2,3]})");
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(h.dispatch_calls == 0);
    CHECK(h.metrics
              .counter("yuzu_server_dispatch_target_rejected_total",
                       {{"route", "instruction_execute"}, {"reason", "agent_id_type"}})
              .value() == 1.0);

    bool denied_audit = false;
    for (const auto& a : h.audit_calls) {
        if (a.action == "instruction.execute" && a.result == "denied" &&
            a.detail == "reason=agent_id_type" && a.target_id == "def-T5")
            denied_audit = true;
    }
    CHECK(denied_audit);
}

// json-dump-depth-guard fix (#2437-class): nlohmann::json::dump() is
// unboundedly recursive. This body is an otherwise-VALID, otherwise-ACCEPTED
// request (a real single target) with one extra deeply-nested field inside
// "params" - the exact field this handler's params-building loop calls
// .dump() on for non-string values - so on unguarded code the request
// proceeds all the way to dispatch, and only the new depth check tells
// fixed and unfixed code apart. depth 40 is trivially safe to build/dump
// directly in this test process; the real attack depth this guard exists
// for is many orders of magnitude higher (~100,000 levels).
TEST_CASE("POST /api/instructions/:id/execute: a body nested past the depth limit is "
          "rejected before dispatch",
          "[pg][workflow][executions][execute][security][depth]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-DEPTH", "DEPTH");

    const std::string deep_array = std::string(40, '[') + std::string(40, ']');
    const std::string body = R"({"agent_ids":["agent-1"],"params":{"deep":)" + deep_array + "}}";
    auto res = h.sink.Post("/api/instructions/def-DEPTH/execute", body);
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(h.dispatch_calls == 0);
}

// -- #7110: post-row recheck on the legacy POST /api/instructions/{id}/execute --
//
// The execution row is the handler's last own write before the send. The route gate and the
// definition's approval_mode were decided on the entry session; both are decided again on the
// fresh caller right before the dispatch is built. `caller_fn` runs in exactly that window, so a
// test moves the gate from inside it. Kills: deleting either recheck arm (the dispatch would run).

namespace {

/// A definition with the given approval mode (the harness's make_def has no mode parameter).
void make_mode_def(ExecHarness& h, const std::string& id, const std::string& approval_mode) {
    InstructionDefinition d;
    d.id = id;
    d.name = id;
    d.type = "question";
    d.plugin = "test";
    d.action = "list";
    d.approval_mode = approval_mode;
    REQUIRE(h.instructions->create_definition(d).has_value());
}

std::string execution_id_of(const std::string& detail) {
    const auto pos = detail.find("execution_id=");
    REQUIRE(pos != std::string::npos);
    return detail.substr(pos + std::string("execution_id=").size());
}

} // namespace

TEST_CASE("legacy instruction execute: Execution:Execute withdrawn inside the execution-row write "
          "dispatches nothing; 403, denied row reason=permission_revoked gate=route, row cancelled "
          "(#7110)",
          "[pg][workflow][executions][execute][security][7110]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-RECHECK-ROUTE", "rr");
    h.dispatch_cmd_override = "cmd-never";
    h.dispatch_sent_override = 1;
    h.caller_fn = [&h](const httplib::Request&) -> yuzu::server::DispatchCaller {
        h.perm_grant = false; // withdrawn AFTER the execution row, BEFORE the send
        return yuzu::server::DispatchCaller{.principal = "tester", .principal_is_admin = true};
    };
    auto res = h.sink.Post("/api/instructions/def-RECHECK-ROUTE/execute", R"({"agent_ids":["a1"]})");
    REQUIRE(res);
    CHECK(res->status == 403);
    // The body is the route's own refusal (rest-api.md documents the message), not the gate's.
    CHECK(res->body.find("permission revoked after the request was recorded") != std::string::npos);
    CHECK(h.dispatch_calls == 0);
    REQUIRE_FALSE(h.audit_calls.empty());
    const auto& row = h.audit_calls.back();
    CHECK(row.action == "instruction.execute");
    CHECK(row.result == "denied");
    CHECK(row.detail.rfind("reason=permission_revoked gate=route execution_id=", 0) == 0);
    auto exec = h.tracker->get_execution(execution_id_of(row.detail));
    REQUIRE(exec.has_value());
    CHECK(exec->status == "cancelled"); // the row the route created is closed, not left running
}

TEST_CASE("legacy instruction execute: the administrator standing a role-gated definition needs, "
          "lapsed inside the execution-row write, dispatches nothing and queues no approval; 403, "
          "denied row gate=approval_mode, row cancelled (#7110)",
          "[pg][workflow][executions][execute][security][7110]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/false, /*wire_fleet_read_fn=*/true,
                  /*with_product_pack_store=*/false, /*auth_override=*/{},
                  /*fleet_read_override=*/{}, /*with_schedule_engine=*/false,
                  /*schedule_api_override=*/{}, /*workflow_api_override=*/{},
                  /*param_validators_override=*/{}, /*workflow_run_budget=*/{},
                  /*referrers=*/{}, /*policy_store=*/nullptr,
                  /*with_approval_manager=*/true);
    make_mode_def(h, "def-RECHECK-MODE", "role-gated");
    h.dispatch_cmd_override = "cmd-never";
    h.dispatch_sent_override = 1;
    // The entry session is an administrator (the harness auth_fn), so step one admits the
    // definition without a ticket; the caller derived after the row is no longer one.
    h.caller_fn = [](const httplib::Request&) -> yuzu::server::DispatchCaller {
        return yuzu::server::DispatchCaller{.principal = "tester", .principal_is_admin = false};
    };
    const int pending_before = h.approvals->pending_count();
    auto res = h.sink.Post("/api/instructions/def-RECHECK-MODE/execute", R"({"agent_ids":["a1"]})");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(res->body.find("permission revoked after the request was recorded") != std::string::npos);
    CHECK(h.dispatch_calls == 0);
    CHECK(h.approvals->pending_count() == pending_before); // a refusal, never a pending approval
    REQUIRE_FALSE(h.audit_calls.empty());
    const auto& row = h.audit_calls.back();
    CHECK(row.result == "denied");
    CHECK(row.detail.rfind("reason=permission_revoked gate=approval_mode mode=role-gated execution_id=",
                           0) == 0);
    auto exec = h.tracker->get_execution(execution_id_of(row.detail));
    REQUIRE(exec.has_value());
    CHECK(exec->status == "cancelled");
    // Control: an administrator still is one after the row, so the same definition dispatches.
    h.caller_fn = [](const httplib::Request&) -> yuzu::server::DispatchCaller {
        return yuzu::server::DispatchCaller{.principal = "tester", .principal_is_admin = true};
    };
    res = h.sink.Post("/api/instructions/def-RECHECK-MODE/execute", R"({"agent_ids":["a1"]})");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(h.dispatch_calls == 1);
}

TEST_CASE("legacy instruction execute: a recheck that throws after the execution row is refused "
          "like a withdrawn permission; 403, denied row gate=exception, row cancelled, nothing "
          "dispatched (#7110)",
          "[pg][workflow][executions][execute][security][7110]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-RECHECK-THROW", "rt");
    h.dispatch_cmd_override = "cmd-never";
    h.dispatch_sent_override = 1;
    // The fresh-caller derivation is the first step of the recheck; a store fault there used to
    // fall to the dispatch catch (500, row cancelled, NO audit row). Kills: dropping the recheck's
    // own catch (the outer catch answers 500 and writes no row).
    h.caller_fn = [](const httplib::Request&) -> yuzu::server::DispatchCaller {
        throw std::runtime_error("caller store unavailable");
    };
    auto res = h.sink.Post("/api/instructions/def-RECHECK-THROW/execute", R"({"agent_ids":["a1"]})");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(res->body.find("permission revoked after the request was recorded") != std::string::npos);
    CHECK(h.dispatch_calls == 0);
    REQUIRE_FALSE(h.audit_calls.empty());
    const auto& row = h.audit_calls.back();
    CHECK(row.action == "instruction.execute");
    CHECK(row.result == "denied");
    CHECK(row.detail.rfind("reason=permission_revoked gate=exception execution_id=", 0) == 0);
    auto exec = h.tracker->get_execution(execution_id_of(row.detail));
    REQUIRE(exec.has_value());
    CHECK(exec->status == "cancelled");
}

// -- Stored parameter_schema enforcement on POST /api/instructions/{id}/execute --

namespace {

void make_schema_def(ExecHarness& h, const std::string& id, const std::string& schema,
                     const std::string& approval_mode = "auto") {
    InstructionDefinition d;
    d.id = id;
    d.name = id;
    d.type = "question";
    d.plugin = "test";
    d.action = "list";
    d.parameter_schema = schema;
    d.approval_mode = approval_mode;
    REQUIRE(h.instructions->create_definition(d).has_value());
}

constexpr const char* kLevelSchema =
    R"({"type":"object","properties":{"level":{"type":"string","enum":["info","debug"]},
        "n":{"type":"int32","default":5}},"required":["level"]})";

double rejected(ExecHarness& h, const char* reason) {
    return h.metrics
        .counter("yuzu_server_instruction_param_rejected_total",
                 {{"route", "instruction_execute"}, {"reason", reason}})
        .value();
}

} // namespace

TEST_CASE("instruction execute: invalid params 400 BEFORE the approval gate, with no execution "
          "row, no dispatch, a denied audit row and the counter",
          "[pg][workflow][executions][execute][param-schema]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    // approval_mode "always" with no ApprovalManager in the harness: a call that reaches the
    // approval gate answers 503, so a 400 proves validation ran first.
    make_schema_def(h, "def-PS1", kLevelSchema, "always");

    auto res = h.sink.Post("/api/instructions/def-PS1/execute",
                           R"({"agent_ids":["agent-1"],"params":{"level":"SECRET-VALUE"}})");
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(res->body.find("invalid params: /level: ") != std::string::npos);
    CHECK(res->body.find("SECRET-VALUE") == std::string::npos);
    CHECK(h.dispatch_calls == 0);
    CHECK(h.tracker->query_executions(ExecutionQuery{}).empty());
    REQUIRE_FALSE(h.audit_calls.empty());
    CHECK(h.audit_calls.back().action == "instruction.execute");
    CHECK(h.audit_calls.back().result == "denied");
    CHECK(h.audit_calls.back().target_id == "def-PS1");
    CHECK(h.audit_calls.back().detail == "reason=param_schema path=/level");
    CHECK(rejected(h, "violation") == 1.0);

    // The same definition with valid params reaches the approval gate (503 here): validation
    // admits it, it does not bypass the gate.
    auto ok = h.sink.Post("/api/instructions/def-PS1/execute",
                          R"({"agent_ids":["agent-1"],"params":{"level":"info"}})");
    REQUIRE(ok);
    CHECK(ok->status == 503);
    CHECK(h.dispatch_calls == 0);
    CHECK(rejected(h, "violation") == 1.0);
}

TEST_CASE("legacy instruction execute: a malformed secret reference is refused before the "
          "approval gate and the execution row, and the literal is stored nowhere",
          "[pg][workflow][executions][execute][dispatch_secrets][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    // approval_mode "always" with no ApprovalManager in the harness: a call that reaches the
    // approval gate answers 503, so a 400 proves the reference was judged first.
    {
        InstructionDefinition d;
        d.id = "def-SR1";
        d.name = "def-SR1";
        d.type = "question";
        d.plugin = "test";
        d.action = "secret_scan";
        d.approval_mode = "always";
        REQUIRE(h.instructions->create_definition(d).has_value());
    }

    yuzu::test::LogCapture cap;
    auto res = h.sink.Post("/api/instructions/def-SR1/execute",
                           R"({"agent_ids":["agent-1"],"params":{"secret_ref":"Hunter2 Sentinel-LITERAL"}})");
    cap.stop();
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(nlohmann::json::parse(res->body)["error"]["reason"] == "secret_not_configured");
    CHECK(res->body.find("Hunter2") == std::string::npos);
    CHECK(res->body.find("Sentinel-LITERAL") == std::string::npos);
    // The refusal is counted and logged like a chokepoint denial, and the line never carries the value.
    CHECK(h.metrics.counter("yuzu_server_dispatch_denied_total", {{"reason", "secret_not_configured"}})
              .value() == 1.0);
    CHECK(cap.text().find("dispatch denied: test:secret_scan reason=secret_not_configured") !=
          std::string::npos);
    CHECK(cap.text().find("Hunter2") == std::string::npos);
    CHECK(cap.text().find("Sentinel-LITERAL") == std::string::npos);
    CHECK(h.dispatch_calls == 0);
    CHECK(h.tracker->query_executions(ExecutionQuery{}).empty()); // no Execution was created
    REQUIRE_FALSE(h.audit_calls.empty());
    for (const auto& a : h.audit_calls) {
        CHECK(a.detail.find("Hunter2") == std::string::npos);
        CHECK(a.detail.find("Sentinel-LITERAL") == std::string::npos);
    }
    CHECK(h.audit_calls.back().result == "denied");
    CHECK(h.audit_calls.back().detail == "reason=secret_not_configured");

    // A well-formed reference passes the check and reaches the approval gate (503 here).
    auto ok = h.sink.Post("/api/instructions/def-SR1/execute",
                          R"({"agent_ids":["agent-1"],"params":{"secret_ref":"it_ks"}})");
    REQUIRE(ok);
    CHECK(ok->status == 503);
    CHECK(h.dispatch_calls == 0);
}

TEST_CASE("instruction execute: undeclared names, a missing required param and a non-object "
          "params are refused, each counted under its own reason",
          "[pg][workflow][executions][execute][param-schema]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    make_schema_def(h, "def-PS2", kLevelSchema);

    auto undeclared = h.sink.Post("/api/instructions/def-PS2/execute",
                                  R"({"agent_ids":["agent-1"],"params":{"level":"info","SECRET-KEY":1}})");
    REQUIRE(undeclared);
    CHECK(undeclared->status == 400);
    CHECK(undeclared->body.find("invalid params: /*: ") != std::string::npos);
    CHECK(undeclared->body.find("SECRET-KEY") == std::string::npos);
    CHECK(h.audit_calls.back().detail == "reason=param_schema path=/*");

    for (const char* body : {R"({"agent_ids":["agent-1"]})",
                             R"({"agent_ids":["agent-1"],"params":null})"}) {
        auto missing = h.sink.Post("/api/instructions/def-PS2/execute", body);
        REQUIRE(missing);
        CHECK(missing->status == 400);  // null and omitted are the same: `level` is required
        CHECK(missing->body.find("invalid params: (root): ") != std::string::npos);
        CHECK(missing->body.find("'level'") != std::string::npos);
    }
    CHECK(rejected(h, "violation") == 3.0);

    auto shape = h.sink.Post("/api/instructions/def-PS2/execute",
                             R"({"agent_ids":["agent-1"],"params":["SECRET"]})");
    REQUIRE(shape);
    CHECK(shape->status == 400);
    CHECK(shape->body.find("invalid params: (root): ") != std::string::npos);
    CHECK(shape->body.find("SECRET") == std::string::npos);
    CHECK(h.audit_calls.back().detail == "reason=param_schema path=(root)");
    CHECK(rejected(h, "shape") == 1.0);
    CHECK(h.dispatch_calls == 0);
}

TEST_CASE("instruction execute: an uncompilable stored schema fails closed with a 500",
          "[pg][workflow][executions][execute][param-schema]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    make_schema_def(h, "def-PS3", "{}");
    // No store write path can now create this row: write it at the data layer.
    yuzu::server::test::force_parameter_schema(
        pool, "def-PS3",
        R"({"type":"object","properties":{"SECRET-PROP":{"type":"number","SECRET-KW":1}}})");

    auto res = h.sink.Post("/api/instructions/def-PS3/execute",
                           R"({"agent_ids":["agent-1"],"params":{}})");
    REQUIRE(res);
    CHECK(res->status == 500);
    const auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["message"] == "stored parameter schema for this instruction is invalid");
    CHECK(body["error"]["remediation"] ==
          "An administrator must export the definition, delete it and import it again with a "
          "corrected parameter_schema (signed, unless the server allows unsigned definitions); "
          "see \"Replacing a stored parameter schema\" in the Instructions documentation.");
    CHECK(res->body.find("SECRET") == std::string::npos);
    CHECK(h.dispatch_calls == 0);
    CHECK(h.tracker->query_executions(ExecutionQuery{}).empty());
    CHECK(h.audit_calls.back().result == "failure");
    CHECK(h.audit_calls.back().detail == "reason=param_schema_invalid");
    CHECK(rejected(h, "schema_invalid") == 1.0);
    CHECK(rejected(h, "violation") == 0.0);
}

TEST_CASE("instruction execute: a definition with no stored schema skips validation, and a "
          "valid call dispatches the params unchanged (no default injected)",
          "[pg][workflow][executions][execute][param-schema]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.dispatch_cmd_override = "cmd-ps";
    h.dispatch_sent_override = 1;
    make_schema_def(h, "def-PS4", "{}");
    make_schema_def(h, "def-PS5", "  ");
    make_schema_def(h, "def-PS6", kLevelSchema);

    for (const char* id : {"def-PS4", "def-PS5"}) {
        auto res = h.sink.Post(std::string("/api/instructions/") + id + "/execute",
                               R"({"agent_ids":["agent-1"],"params":{"anything":1,"x":["y"]}})");
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(h.last_dispatch_params.at("anything") == "1");
    }
    CHECK(rejected(h, "violation") + rejected(h, "shape") + rejected(h, "schema_invalid") == 0.0);

    auto ok = h.sink.Post("/api/instructions/def-PS6/execute",
                          R"({"agent_ids":["agent-1"],"params":{"level":"debug"}})");
    REQUIRE(ok);
    CHECK(ok->status == 200);
    CHECK(h.last_dispatch_params.size() == 1);  // `n` has a default: it is validated, not injected
    CHECK(h.last_dispatch_params.at("level") == "debug");
}

TEST_CASE("instruction execute: the validator cache comes from Deps, and a null one falls back "
          "to a private cache",
          "[pg][workflow][executions][execute][param-schema]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    constexpr const char* kBad = R"({"agent_ids":["agent-1"],"params":{"level":"SECRET-VALUE"}})";

    auto injected = std::make_shared<instr::ParamValidatorCache>();
    {
        ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                      /*with_workflow_engine=*/false, /*wire_fleet_read_fn=*/true,
                      /*with_product_pack_store=*/false, /*auth_override=*/{},
                      /*fleet_read_override=*/{}, /*with_schedule_engine=*/false,
                      /*schedule_api_override=*/{}, /*workflow_api_override=*/{}, injected);
        make_schema_def(h, "def-PS7", kLevelSchema);
        REQUIRE(injected->size() == 0);
        auto res = h.sink.Post("/api/instructions/def-PS7/execute", kBad);
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(injected->size() == 1);  // the route compiled into the cache it was handed
        CHECK(injected->bytes() > 0);
    }
    // No cache wired: the route still validates, through a private fallback cache.
    {
        ExecHarness h(pool);
        make_schema_def(h, "def-PS8", kLevelSchema);
        auto res = h.sink.Post("/api/instructions/def-PS8/execute", kBad);
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(res->body.find("invalid params: /level: ") != std::string::npos);
        CHECK(injected->size() == 1);  // the earlier harness's cache is not shared implicitly
    }
}

TEST_CASE("instruction execute: seeding creates every (route, reason) series at 0",
          "[workflow][param-schema]") {
    yuzu::MetricsRegistry metrics;
    seed_instruction_param_rejected_metrics(metrics);
    const auto text = metrics.serialize();
    for (const char* reason : {"shape", "violation", "schema_invalid"})
        CHECK(text.find(std::string("yuzu_server_instruction_param_rejected_total{route=\"") +
                        "instruction_execute\",reason=\"" + reason + "\"} 0") != std::string::npos);
    for (const unsigned char c : text)
        CHECK(c < 0x80);  // HELP and series text are ASCII
}

TEST_CASE("#2500 — a genuinely omitted target still broadcasts (the over-broadness guard)",
          "[pg][workflow][executions][execute][targeting]") {
    // The half of the rule that is NOT a refusal, and the one a careless fix
    // breaks: omitting both fields is how a caller deliberately says "the whole
    // fleet", and it must keep working. Without this section a fix that
    // rejected every untargeted execute would pass every test above.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-T6", "T6");
    h.dispatch_cmd_override = "cmd-1";
    h.dispatch_sent_override = 3;

    auto res = h.sink.Post("/api/instructions/def-T6/execute", R"({"params":{}})");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(h.dispatch_calls == 1);
    CHECK(h.last_dispatch_agent_ids.empty());
    // The broadcast is NAMED, not inferred from two empty fields. The shared
    // sink now reaches nobody on empty+empty, so this assertion is the whole
    // difference between "deliberately the entire fleet" and "reached no one" —
    // relaxing it back to `.empty()` would silently turn every untargeted
    // execute into a no-op that still answers 200.
    CHECK(h.last_dispatch_scope == "__all__");
}

TEST_CASE("#2500 — an explicit non-empty target is unaffected",
          "[pg][workflow][executions][execute][targeting]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-T7", "T7");
    h.dispatch_cmd_override = "cmd-2";
    h.dispatch_sent_override = 1;

    auto res = h.sink.Post("/api/instructions/def-T7/execute", R"({"agent_ids":["agent-1"]})");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(h.dispatch_calls == 1);
    REQUIRE(h.last_dispatch_agent_ids.size() == 1);
    CHECK(h.last_dispatch_agent_ids[0] == "agent-1");
}

TEST_CASE("#2500 — a non-object body is refused, not read as an unnamed target",
          "[pg][workflow][executions][execute][targeting][security]") {
    // `check_targeting_shape` asks the body whether it CONTAINS targeting keys,
    // and nlohmann's contains() answers false for an array or a scalar. So
    // before the route rejected non-objects, `["dev-1","dev-2"]` — a plausible
    // shape from a client that forgot the envelope — looked identical to a body
    // that named no target at all, and "named no target" means the whole fleet.
    // The guard the fix installs would have widened through its own front door.
    //
    // Found independently by three Gate-3 reviewers; the precondition is
    // enforced at the route and pinned here rather than left as a header
    // comment, because a comment is not a check.
    for (const char* body : {R"(["dev-1","dev-2"])", "5", "null", R"("dev-1")"}) {
        YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        ExecHarness h(pool);
        h.make_def("def-T8", "T8");
        auto res = h.sink.Post("/api/instructions/def-T8/execute", body);
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(h.dispatch_calls == 0);
        // Counted and audited like its four sibling refusals. An uncounted
        // refusal cannot reach the alert this change ships — the argument the
        // fold used to call an invisible refusal blocking, applied to itself.
        CHECK(h.metrics
                  .counter("yuzu_server_dispatch_target_rejected_total",
                           {{"route", "instruction_execute"}, {"reason", "body_type"}})
                  .value() == 1.0);
        bool denied_audit = false;
        for (const auto& a : h.audit_calls)
            if (a.action == "instruction.execute" && a.result == "denied" &&
                a.detail == "reason=body_type")
                denied_audit = true;
        CHECK(denied_audit);
    }
}

TEST_CASE("#2500 — an explicit scope of __all__ broadcasts by name",
          "[pg][workflow][executions][execute][targeting]") {
    // The vocabulary this fix introduces at the dispatch sink, exercised from
    // the outside. `__all__` is a PUBLISHED ground scope kind — advertised by
    // /discover/scope-kinds and named in the MCP execute_instruction schema —
    // so a caller may legitimately send it, and the dashboard's "All agents"
    // option does exactly that. It must reach the sink intact rather than being
    // refused as a scope that resolves to no devices.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-T9", "T9");
    h.dispatch_cmd_override = "cmd-3";
    h.dispatch_sent_override = 2;

    auto res = h.sink.Post("/api/instructions/def-T9/execute", R"({"scope":"__all__"})");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(h.dispatch_calls == 1);
    CHECK(h.last_dispatch_scope == "__all__");
    CHECK(h.last_dispatch_agent_ids.empty());
}

TEST_CASE("#2500 — an explicit agent_ids list wins over a broadcast request",
          "[pg][workflow][executions][execute][targeting][security]") {
    // This pins that the ROUTE forwards both fields intact. The precedence
    // DECISION itself lives in the dispatch sink, which this harness cannot
    // reach (it stubs the dispatch closure) — that is covered by
    // classify_dispatch_arm's own tests in test_dispatch_target_shape.cpp.
    // Saying so explicitly rather than letting the case name imply it proves
    // the sink: getting precedence wrong is how the first attempt at the sink
    // inversion introduced a NEW widening.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-T10", "T10");
    h.dispatch_cmd_override = "cmd-4";
    h.dispatch_sent_override = 1;

    auto res = h.sink.Post("/api/instructions/def-T10/execute",
                           R"({"agent_ids":["agent-1"],"scope":"__all__"})");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(h.dispatch_calls == 1);
    REQUIRE(h.last_dispatch_agent_ids.size() == 1);
    CHECK(h.last_dispatch_agent_ids[0] == "agent-1");
}

// ═══════════════════════════════════════════════════════════════════════════
// BR-001 (branch review) — this route is a FOURTH real CommandRequest/
// dispatch producer (`/api/command`, MCP `execute_instruction`, and the exec
// console are the other three) that never called
// `dispatch_destructive_gate.hpp`'s Forensics single-target rule /
// Destructive broadcast refusal. `kBr001Fixture` classifies "app_usage"/
// "summary" as Forensics and "echo"/"purge_source" as Destructive; the
// pre-existing "test"/"list" default stays unclassified so every test above
// this section is unaffected.
// ═══════════════════════════════════════════════════════════════════════════

TEST_CASE("BR-001 — a Forensics action with 0 agent_ids is refused",
          "[pg][workflow][executions][execute][targeting][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-BR1", "Forensics read", "app_usage", "summary");

    auto res = h.sink.Post("/api/instructions/def-BR1/execute", R"({"params":{}})");
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(h.dispatch_calls == 0);

    auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["code"] == 400);
    CHECK(body["error"]["message"].get<std::string>().find("forensic read") !=
          std::string::npos);
    CHECK(body["meta"]["api_version"] == "v1");

    CHECK(h.metrics
              .counter("yuzu_server_dispatch_target_rejected_total",
                       {{"route", "instruction_execute"}, {"reason", "forensic_untargeted"}})
              .value() == 1.0);

    bool denied_audit = false;
    for (const auto& a : h.audit_calls)
        if (a.action == "instruction.execute" && a.result == "denied" &&
            a.detail == "reason=forensic_untargeted" && a.target_id == "def-BR1")
            denied_audit = true;
    CHECK(denied_audit);
}

TEST_CASE("BR-001 — a Forensics action with 2 agent_ids is refused",
          "[pg][workflow][executions][execute][targeting][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-BR2", "Forensics read", "app_usage", "summary");

    auto res = h.sink.Post("/api/instructions/def-BR2/execute",
                           R"({"agent_ids":["agent-1","agent-2"]})");
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(h.dispatch_calls == 0);
    CHECK(h.metrics
              .counter("yuzu_server_dispatch_target_rejected_total",
                       {{"route", "instruction_execute"}, {"reason", "forensic_untargeted"}})
              .value() == 1.0);
}

TEST_CASE("BR-001 — a Forensics action with a scope key is refused",
          "[pg][workflow][executions][execute][targeting][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-BR3", "Forensics read", "app_usage", "summary");

    // A single explicit agent_id ALONGSIDE a scope key must still refuse —
    // the Forensics rule (like the Destructive one) rejects broadcast/scope
    // fan-out even when a well-formed agent_ids list is also present.
    auto res = h.sink.Post("/api/instructions/def-BR3/execute",
                           R"({"agent_ids":["agent-1"],"scope":"__all__"})");
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(h.dispatch_calls == 0);
    CHECK(h.metrics
              .counter("yuzu_server_dispatch_target_rejected_total",
                       {{"route", "instruction_execute"}, {"reason", "forensic_untargeted"}})
              .value() == 1.0);
}

TEST_CASE("BR-001 — a Forensics action with exactly 1 agent_id and no scope dispatches",
          "[pg][workflow][executions][execute][targeting][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-BR4", "Forensics read", "app_usage", "summary");
    h.dispatch_cmd_override = "cmd-br4";
    h.dispatch_sent_override = 1;

    auto res = h.sink.Post("/api/instructions/def-BR4/execute", R"({"agent_ids":["agent-1"]})");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(h.dispatch_calls == 1);
    REQUIRE(h.last_dispatch_agent_ids.size() == 1);
    CHECK(h.last_dispatch_agent_ids[0] == "agent-1");
    CHECK(h.metrics
              .counter("yuzu_server_dispatch_target_rejected_total",
                       {{"route", "instruction_execute"}, {"reason", "forensic_untargeted"}})
              .value() == 0.0);
}

TEST_CASE("BR-001 — a Destructive action with 0 agent_ids is refused (same gate, not just Forensics)",
          "[pg][workflow][executions][execute][targeting][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-BR5", "Purge source", "echo", "purge_source");

    auto res = h.sink.Post("/api/instructions/def-BR5/execute", R"({"params":{}})");
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(h.dispatch_calls == 0);
    auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["message"].get<std::string>().find("destructive action") !=
          std::string::npos);
    CHECK(h.metrics
              .counter("yuzu_server_dispatch_target_rejected_total",
                       {{"route", "instruction_execute"},
                        {"reason", "destructive_untargeted"}})
              .value() == 1.0);
}

TEST_CASE("BR-001 — a non-Forensics/non-Destructive (unclassified) instruction is unaffected",
          "[pg][workflow][executions][execute][targeting]") {
    // The regression net: this is the SAME "test"/"list" default already
    // used by every pre-existing test in this file, exercised through the
    // exact "genuinely omitted target still broadcasts" shape #2500 pins
    // above, to prove BR-001's fix changes nothing for an unclassified
    // instruction.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-BR6", "Unclassified");
    h.dispatch_cmd_override = "cmd-br6";
    h.dispatch_sent_override = 3;

    auto res = h.sink.Post("/api/instructions/def-BR6/execute", R"({"params":{}})");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(h.dispatch_calls == 1);
    CHECK(h.last_dispatch_agent_ids.empty());
    CHECK(h.last_dispatch_scope == "__all__");
    CHECK(h.metrics
              .counter("yuzu_server_dispatch_target_rejected_total",
                       {{"route", "instruction_execute"}, {"reason", "forensic_untargeted"}})
              .value() == 0.0);
    CHECK(h.metrics
              .counter("yuzu_server_dispatch_target_rejected_total",
                       {{"route", "instruction_execute"},
                        {"reason", "destructive_untargeted"}})
              .value() == 0.0);
}

// ═══════════════════════════════════════════════════════════════════════════
// BR2-001 (round-2 branch review) — the workflow execute route's OWN step
// dispatcher is a second real CommandRequest producer, distinct from
// /api/instructions/:id/execute (BR-001 above): a workflow can wrap the same
// Forensics-classified instruction and reach cmd_dispatch_concurrency/
// cmd_dispatch directly via dispatch_fn, bypassing BR-001's route-level gate
// entirely. These pin that the SAME evaluate_destructive_targeting call now
// runs inside dispatch_fn itself, so no sibling route can rediscover this gap.
//
// BR3-001 (round-3 branch review): BR2-001's per-step gate genuinely refuses
// dispatch, but dispatch_fn has no metrics/audit_fn/req/res of its own, so the
// refusal was silently absorbed into that ONE step's failed-step result while
// the outer route still unconditionally audited "workflow.execute"/"success"
// once WorkflowEngine::execute() returned. The fix preflights every step
// against the SAME evaluate_destructive_targeting call BEFORE execute() is
// ever invoked, so a would-be-refused step now refuses the WHOLE request up
// front — audited, metered, 400 — rather than becoming a quietly-swallowed
// per-step failure inside a 202. The first test below is updated in place to
// assert the new outer-refusal shape; it previously asserted 202 (the
// per-step-only refusal BR2-001 shipped).
// ═══════════════════════════════════════════════════════════════════════════

TEST_CASE("BR3-001 — a workflow step naming a Forensics instruction with 2 agent_ids is refused "
          "up front, audited and metered, before WorkflowEngine::execute runs",
          "[pg][workflow][executions][execute][targeting][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true);
    h.make_def("def-BR2-1", "Forensics read", "app_usage", "summary");
    auto wf_id = h.make_workflow("wf-br2-1", "def-BR2-1");
    h.dispatch_cmd_override = "cmd-br2-1";
    h.dispatch_sent_override = 2;

    auto res =
        h.sink.Post("/api/workflows/" + wf_id + "/execute", R"({"agent_ids":["agent-A","agent-B"]})");
    REQUIRE(res);
    // BR3-001: the preflight now refuses the WHOLE request (400) before
    // WorkflowEngine::execute() is ever called — dispatch_calls == 0 because
    // the per-step dispatch_fn closure (BR2-001's own gate) is never reached
    // at all this time, not merely because it refused internally.
    CHECK(res->status == 400);
    CHECK(h.dispatch_calls == 0);
    CHECK(h.last_dispatch_agent_ids.empty());

    // An audit row for the denial — this is the whole point of BR3-001: a
    // security-relevant refusal must not be silently absorbed into a 202.
    bool found_denied_audit = false;
    for (const auto& call : h.audit_calls) {
        if (call.action == "workflow.execute" && call.result == "denied") {
            found_denied_audit = true;
            CHECK(call.target_type == "workflow");
            CHECK(call.target_id == wf_id);
            CHECK(call.detail == "reason=forensic_untargeted");
        }
    }
    CHECK(found_denied_audit);

    // The rejection metric fired on the NEW `route="workflow"` series — a new
    // emission point, distinct from `route="instruction_execute"`.
    CHECK(h.metrics
              .counter("yuzu_server_dispatch_target_rejected_total",
                       {{"route", "workflow"}, {"reason", "forensic_untargeted"}})
              .value() == 1.0);
}

TEST_CASE("BR2-001 — a workflow step naming a Forensics instruction with exactly 1 agent_id dispatches",
          "[pg][workflow][executions][execute][targeting][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true);
    h.make_def("def-BR2-2", "Forensics read", "app_usage", "summary");
    auto wf_id = h.make_workflow("wf-br2-2", "def-BR2-2");
    h.dispatch_cmd_override = "cmd-br2-2";
    h.dispatch_sent_override = 1;

    auto res = h.sink.Post("/api/workflows/" + wf_id + "/execute", R"({"agent_ids":["agent-A"]})");
    REQUIRE(res);
    CHECK(res->status == 202);
    CHECK(h.dispatch_calls == 1);
    REQUIRE(h.last_dispatch_agent_ids.size() == 1);
    CHECK(h.last_dispatch_agent_ids[0] == "agent-A");
}

TEST_CASE("legacy workflow execute (#6065 C5): a step whose instruction requires approval is "
          "refused 403 with error.reason approval_required and a denied workflow.execute row",
          "[pg][workflow][executions][execute][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    // The approval check runs only with an approval manager wired (rest-api.md).
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true, /*wire_fleet_read_fn=*/true,
                  /*with_product_pack_store=*/false, /*auth_override=*/{},
                  /*fleet_read_override=*/{}, /*with_schedule_engine=*/false,
                  /*schedule_api_override=*/{}, /*workflow_api_override=*/{},
                  /*param_validators_override=*/{}, /*workflow_run_budget=*/{},
                  /*referrers=*/{}, /*policy_store=*/nullptr,
                  /*with_approval_manager=*/true);
    make_mode_def(h, "def-C5", "always");
    auto wf_id = h.make_workflow("wf-c5", "def-C5");
    h.audit_calls.clear();

    auto res = h.sink.Post("/api/workflows/" + wf_id + "/execute", R"({"agent_ids":["agent-A"]})");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(nlohmann::json::parse(res->body).at("error").value("reason", "") == "approval_required");
    CHECK(h.dispatch_calls == 0);
    const ExecHarness::AuditCall* row = nullptr;
    int rows = 0;
    for (const auto& c : h.audit_calls)
        if (c.action == "workflow.execute") {
            row = &c;
            ++rows;
        }
    REQUIRE(rows == 1); // one refusal row, nothing after it
    REQUIRE(row != nullptr);
    CHECK(row->result == "denied");
    CHECK(row->detail == "reason=approval_required step=def-C5 action=test.list sent=none");
}

TEST_CASE("BR2-001 — a workflow step naming a Destructive instruction with 0 agent_ids is refused",
          "[pg][workflow][executions][execute][targeting][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true);
    h.make_def("def-BR2-3", "Destructive purge", "echo", "purge_source");
    auto wf_id = h.make_workflow("wf-br2-3", "def-BR2-3");
    h.dispatch_cmd_override = "cmd-br2-3";
    h.dispatch_sent_override = 5;

    // NOTE: the OUTER route (POST /api/workflows/:id/execute) already refuses
    // an empty `agent_ids` array with 400 BEFORE any step ever reaches
    // dispatch_fn (pre-existing "agent_ids array is required" check) — so this
    // case pins that pre-existing defense-in-depth layer, not BR2-001's new
    // per-step gate itself (BR2-001's own multi-agent/scope cases above DO
    // reach and are refused by the new gate, since the outer check only
    // rejects an EMPTY list, not a list of size > 1). The safety property that
    // matters either way: dispatch_calls stays 0.
    auto res = h.sink.Post("/api/workflows/" + wf_id + "/execute", R"({"agent_ids":[]})");
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(h.dispatch_calls == 0);
}

TEST_CASE("BR2-001 — a workflow step naming an unclassified instruction is unaffected",
          "[pg][workflow][executions][execute][targeting]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true);
    h.make_def("def-BR2-4", "Unclassified");
    auto wf_id = h.make_workflow("wf-br2-4", "def-BR2-4");
    h.dispatch_cmd_override = "cmd-br2-4";
    h.dispatch_sent_override = 3;

    auto res = h.sink.Post("/api/workflows/" + wf_id + "/execute", R"({"agent_ids":["agent-A","agent-B"]})");
    REQUIRE(res);
    CHECK(res->status == 202);
    CHECK(h.dispatch_calls == 1);
    REQUIRE(h.last_dispatch_agent_ids.size() == 2);
}

// BR4-001 (round-4 branch review): BR3-001's preflight (above) reads each
// step's instruction definition ONCE, before WorkflowEngine::execute() runs
// at all. If a definition changes AFTER that read but BEFORE dispatch_fn's
// own re-read of the SAME instruction — a concurrent PATCH to the
// instruction landing mid-execution — the preflight's classification is
// stale. dispatch_fn's per-step gate (BR2-001) still correctly refuses the
// actual dispatch on its fresh re-read, so no forbidden send ever reaches an
// agent; the gap was purely in the route's own audit/metric: it still
// unconditionally logged "workflow.execute"/"success" and returned 202,
// because WorkflowEngine::execute() reports a per-step dispatch refusal as
// an ordinary failed step, not as a targeting denial. This reproduces the
// race deterministically, single-threaded, via dispatch_side_effect: step 1
// dispatches successfully, and AS PART OF that dispatch the test mutates
// step 2's instruction from unclassified to Forensics — a change the
// preflight (which ran before either step dispatched) could never have
// seen.
TEST_CASE("BR4-001 — a step mutated to Forensics between preflight and its own dispatch is "
          "denied with an audit event and the rejection metric, not a bare success/202",
          "[pg][workflow][executions][execute][targeting][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true);
    h.make_def("def-BR4-1a", "Step one (unclassified)");
    h.make_def("def-BR4-1b", "Step two (unclassified at preflight time)");
    auto wf_id = h.make_workflow2("wf-br4-1", "def-BR4-1a", "def-BR4-1b");
    h.dispatch_cmd_override = "cmd-br4-1";
    h.dispatch_sent_override = 2;

    h.dispatch_side_effect = [&h]() {
        // Only step 1 (def-BR4-1a, still "test"/"list") should ever reach
        // cmd_dispatch — step 2 must be refused by dispatch_fn's own gate
        // before it gets this far. Mutate step 2's definition here, exactly
        // between step 1's dispatch and step 2's dispatch_fn re-read.
        auto current = h.instructions->get_definition("def-BR4-1b");
        REQUIRE(current.has_value());
        REQUIRE(current->has_value());
        auto def = **current;
        def.plugin = "app_usage";
        def.action = "summary"; // Forensics — single-target rule
        auto updated = h.instructions->update_definition(def);
        REQUIRE(updated.has_value());
    };

    auto res =
        h.sink.Post("/api/workflows/" + wf_id + "/execute", R"({"agent_ids":["agent-A","agent-B"]})");
    REQUIRE(res);
    // The request was admitted and an execution was created — this is an
    // async-accepted endpoint, and the underlying dispatch was genuinely
    // blocked, so 202 stands; what must change is the audit/metric record of
    // WHAT happened inside.
    CHECK(res->status == 202);
    // Exactly one real dispatch (step 1) — step 2 never reaches cmd_dispatch.
    CHECK(h.dispatch_calls == 1);

    bool found_success_audit = false;
    bool found_denied_audit = false;
    for (const auto& call : h.audit_calls) {
        if (call.action != "workflow.execute")
            continue;
        if (call.result == "success")
            found_success_audit = true;
        if (call.result == "denied") {
            found_denied_audit = true;
            CHECK(call.target_type == "workflow");
            CHECK(call.target_id == wf_id);
            CHECK(call.detail.find("reason=forensic_untargeted") != std::string::npos);
        }
    }
    // The whole point of BR4-001: the late refusal is audited as "denied",
    // and the route does NOT ALSO claim "success" for the same request.
    CHECK(found_denied_audit);
    CHECK_FALSE(found_success_audit);

    CHECK(h.metrics
              .counter("yuzu_server_dispatch_target_rejected_total",
                       {{"route", "workflow"}, {"reason", "forensic_untargeted"}})
              .value() == 1.0);
}

// Four-eyes P1 (CDX-03): the chokepoint's two four-eyes refusals reach this route through
// `ConfinedDispatchOutcome::denied` (sent == 0). The step's dispatch_fn used to fold that into
// "no agents reached", so the route audited workflow.execute "success" and answered 202 with a
// "Workflow execution started" toast for a run whose step was refused. It now answers the refusal
// and writes one denied row naming the reason.
TEST_CASE("workflow execute: a four-eyes refusal at send time is audited denied and answered with "
          "its reason, never success/202",
          "[pg][workflow][executions][execute][four_eyes]") {
    struct Row {
        yuzu::server::detail::DispatchDenialReason reason;
        const char* token;
        int status;
        bool retryable;
    };
    const Row rows[] = {
        {yuzu::server::detail::DispatchDenialReason::SecondPersonRequired, "second_person_required",
         403, false},
        {yuzu::server::detail::DispatchDenialReason::FourEyesStateUnknown, "four_eyes_state_unknown",
         500, true},
    };
    for (const auto& row : rows) {
        CAPTURE(row.token);
        YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                      /*with_workflow_engine=*/true);
        h.make_def("def-FE", "Four-eyes step");
        auto wf_id = h.make_workflow("wf-fe", "def-FE");
        h.dispatch_sent_override = 0;
        h.dispatch_denied_override = yuzu::server::detail::DispatchDenial{
            row.reason, "Execution", yuzu::server::authz::Operation::Execute};

        auto res = h.sink.Post("/api/workflows/" + wf_id + "/execute", R"({"agent_ids":["agent-A"]})");
        REQUIRE(res);
        CHECK(res->status == row.status);
        CHECK(h.dispatch_calls == 1);
        const auto body = nlohmann::json::parse(res->body);
        CHECK(body["error"]["reason"] == row.token);
        CHECK(body["error"]["code"] == row.status);
        CHECK(body["error"]["execution_id"].is_string());
        CHECK_FALSE(body["error"]["execution_id"].get<std::string>().empty());
        if (row.retryable)
            CHECK(body["error"]["retry_after_ms"] == 5000);
        else
            CHECK(body["error"]["retry_after_ms"].is_null());
        // An error toast, never the started-run one.
        const auto toast = res->get_header_value("HX-Trigger");
        CHECK(toast.find("\"level\":\"error\"") != std::string::npos);
        CHECK(toast.find("Workflow execution started") == std::string::npos);

        int denied_rows = 0;
        for (const auto& call : h.audit_calls) {
            if (call.action != "workflow.execute")
                continue;
            CHECK(call.result != "success");
            if (call.result == "denied") {
                ++denied_rows;
                CHECK(call.target_id == wf_id);
                CHECK(call.detail.find(std::string("reason=") + row.token) != std::string::npos);
                CHECK(call.detail.find("execution_id=") != std::string::npos);
                // Names the step and the action, as the twins' per-step row does; nothing had
                // been sent, so no run_outcome.
                CHECK(call.detail.find(" step=def-FE ") != std::string::npos);
                CHECK(call.detail.find(" action=test.list ") != std::string::npos);
                CHECK(call.detail.find("run_outcome=") == std::string::npos);
            }
        }
        CHECK(denied_rows == 1);
    }
}

// CDX-06 on this route: a refused step ends the run whatever its onFailure says, so the step after
// it is never dispatched; the step before it stays sent. Because that step WAS sent, the answer
// must not invite a blind retry (a retry sends it again): 202 with status "aborted" (the word and
// the status the v1 twin uses for the same outcome), the reason, `retryable:false`, no retry hint,
// the remediation, a warning toast, and still exactly one denied row and no success row.
TEST_CASE("workflow execute: a four-eyes refusal after a sent step stops the run and answers "
          "aborted, not a retryable refusal",
          "[pg][workflow][executions][execute][four_eyes]") {
    struct Row {
        yuzu::server::detail::DispatchDenialReason reason;
        const char* token;
    };
    const Row rows[] = {
        {yuzu::server::detail::DispatchDenialReason::SecondPersonRequired, "second_person_required"},
        {yuzu::server::detail::DispatchDenialReason::FourEyesStateUnknown, "four_eyes_state_unknown"},
    };
    for (const auto& row : rows) {
        CAPTURE(row.token);
        YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                      /*with_workflow_engine=*/true);
        h.make_def("def-S1", "Step one");
        h.make_def("def-S2", "Step two");
        h.make_def("def-S3", "Step three");
        const std::string yaml = "kind: Workflow\nmetadata:\n  displayName: wf-stop\nspec:\n  steps:\n"
                                 "    - instruction: def-S1\n"
                                 "    - instruction: def-S2\n"
                                 "      onFailure: continue\n"
                                 "    - instruction: def-S3\n";
        auto wf = h.workflows->create_workflow(yaml);
        REQUIRE(wf.has_value());
        h.dispatch_sent_override = 1;
        h.dispatch_side_effect = [&h, &row] {
            if (h.dispatch_calls == 2) { // step two: four-eyes turned on since step one
                h.dispatch_sent_override = 0;
                h.dispatch_denied_override = yuzu::server::detail::DispatchDenial{
                    row.reason, "Execution", yuzu::server::authz::Operation::Execute};
            }
        };

        auto res = h.sink.Post("/api/workflows/" + *wf + "/execute", R"({"agent_ids":["agent-A"]})");
        REQUIRE(res);
        CHECK(res->status == 202);
        CHECK(h.dispatch_calls == 2); // step three was never dispatched
        const auto body = nlohmann::json::parse(res->body);
        CHECK(body["status"] == "aborted");
        CHECK(body["reason"] == row.token);
        CHECK(body["retryable"] == false);
        CHECK(body["remediation"].is_string());
        CHECK_FALSE(body.contains("retry_after_ms"));
        CHECK_FALSE(body.contains("error"));
        const auto message = body["message"].get<std::string>();
        CHECK(message.find("already sent") != std::string::npos);
        CHECK(message.find("were skipped") != std::string::npos);
        CHECK(message.find("repeats the sent steps") != std::string::npos);
        const auto toast = res->get_header_value("HX-Trigger");
        CHECK(toast.find("\"level\":\"warning\"") != std::string::npos);
        CHECK(toast.find("Workflow execution started") == std::string::npos);

        int denied_rows = 0;
        for (const auto& call : h.audit_calls) {
            if (call.action != "workflow.execute")
                continue;
            CHECK(call.result != "success");
            if (call.result == "denied") {
                ++denied_rows;
                CHECK(call.detail.find(std::string("reason=") + row.token) != std::string::npos);
                CHECK(call.detail.find("execution_id=" + body["execution_id"].get<std::string>()) !=
                      std::string::npos);
                // The refused step (step two) and its action, and that something was sent first.
                CHECK(call.detail.find(" step=def-S2 ") != std::string::npos);
                CHECK(call.detail.find(" action=test.list ") != std::string::npos);
                CHECK(call.detail.find(" run_outcome=partial ") != std::string::npos);
            }
        }
        CHECK(denied_rows == 1);

        auto exec = h.workflows->get_execution(body["execution_id"].get<std::string>());
        REQUIRE(exec.has_value());
        REQUIRE(exec->has_value());
        CHECK((*exec)->status == "failed");
        REQUIRE((*exec)->step_results.size() == 3);
        CHECK((*exec)->step_results[0].status == "success");
        CHECK((*exec)->step_results[1].status == "failed");
        CHECK((*exec)->step_results[2].status == "skipped");
    }
}

// The same stop with NOTHING sent first (the refused step is the first one): the answer keeps the
// refusal's class status and, for the retryable one, its retry hint. A foreach step cannot be
// driven through this route with more than one item (its dispatch result carries no array), so
// the foreach case is covered at the engine (test_workflow_engine.cpp); what is pinned here is that
// the route's answer follows the engine's attempts.
TEST_CASE("workflow execute: a refusal in the run's first step answers the class status",
          "[pg][workflow][executions][execute][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true);
    h.make_def("def-S1", "Step one");
    h.make_def("def-S2", "Step two");
    auto wf_id = h.make_workflow2("wf-first", "def-S1", "def-S2");
    h.dispatch_sent_override = 0;
    h.dispatch_denied_override = yuzu::server::detail::DispatchDenial{
        yuzu::server::detail::DispatchDenialReason::SecondPersonRequired, "Execution",
        yuzu::server::authz::Operation::Execute};
    auto res = h.sink.Post("/api/workflows/" + wf_id + "/execute", R"({"agent_ids":["agent-A"]})");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.dispatch_calls == 1);
    const auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["reason"] == "second_person_required");
    CHECK(body["error"]["execution_id"].is_string());
}

// Case (c) then a standing refusal: step one is refused once (unreadable state) and a retry gets
// past it, so its refusal is forgotten; step two is then refused for good. The route answers the
// refusal that stood (step two's), and writes ONE denied row naming it.
TEST_CASE("workflow execute: a refusal a retry got past is forgotten when a later step is refused",
          "[pg][workflow][executions][execute][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true);
    h.make_def("def-S1", "Retried step");
    h.make_def("def-S2", "Refused step");
    const std::string yaml = "kind: Workflow\nmetadata:\n  displayName: wf-two\nspec:\n  steps:\n"
                             "    - instruction: def-S1\n"
                             "      retryCount: 1\n"
                             "      retryDelay: 0\n"
                             "    - instruction: def-S2\n";
    auto wf = h.workflows->create_workflow(yaml);
    REQUIRE(wf.has_value());
    h.dispatch_sent_override = 0;
    h.dispatch_denied_override = yuzu::server::detail::DispatchDenial{
        yuzu::server::detail::DispatchDenialReason::FourEyesStateUnknown, "Execution",
        yuzu::server::authz::Operation::Execute};
    h.dispatch_side_effect = [&h] {
        if (h.dispatch_calls == 2) { // the retry of step one: the state is readable again
            h.dispatch_denied_override.reset();
            h.dispatch_sent_override = 1;
        } else if (h.dispatch_calls == 3) { // step two: four-eyes is enforcing
            h.dispatch_sent_override = 0;
            h.dispatch_denied_override = yuzu::server::detail::DispatchDenial{
                yuzu::server::detail::DispatchDenialReason::SecondPersonRequired, "Execution",
                yuzu::server::authz::Operation::Execute};
        }
    };

    auto res = h.sink.Post("/api/workflows/" + *wf + "/execute", R"({"agent_ids":["agent-A"]})");
    REQUIRE(res);
    CHECK(res->status == 202); // step one was sent
    CHECK(h.dispatch_calls == 3);
    const auto body = nlohmann::json::parse(res->body);
    CHECK(body["status"] == "aborted");
    CHECK(body["reason"] == "second_person_required");
    int denied_rows = 0;
    for (const auto& call : h.audit_calls) {
        if (call.action != "workflow.execute")
            continue;
        CHECK(call.result != "success");
        if (call.result == "denied") {
            ++denied_rows;
            CHECK(call.detail.find("reason=second_person_required") != std::string::npos);
        }
    }
    CHECK(denied_rows == 1);
}

// Case (d): a refusal in attempt one, then attempt two fails for another reason. The engine's run
// outcome is a plain failed step, not a four-eyes stop, so the route must not claim one.
TEST_CASE("workflow execute: a refused attempt followed by a non-four-eyes failure is not answered "
          "as a four-eyes refusal",
          "[pg][workflow][executions][execute][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true);
    h.make_def("def-S1", "Retried step");
    const std::string yaml = "kind: Workflow\nmetadata:\n  displayName: wf-d\nspec:\n  steps:\n"
                             "    - instruction: def-S1\n"
                             "      retryCount: 1\n"
                             "      retryDelay: 0\n";
    auto wf = h.workflows->create_workflow(yaml);
    REQUIRE(wf.has_value());
    h.dispatch_sent_override = 0;
    h.dispatch_denied_override = yuzu::server::detail::DispatchDenial{
        yuzu::server::detail::DispatchDenialReason::FourEyesStateUnknown, "Execution",
        yuzu::server::authz::Operation::Execute};
    h.dispatch_side_effect = [&h] {
        if (h.dispatch_calls == 2) // the retry: no refusal, but nobody reached
            h.dispatch_denied_override.reset();
    };

    auto res = h.sink.Post("/api/workflows/" + *wf + "/execute", R"({"agent_ids":["agent-A"]})");
    REQUIRE(res);
    CHECK(res->status == 202); // the ordinary answer for a run the engine closed failed
    CHECK(h.dispatch_calls == 2);
    for (const auto& call : h.audit_calls)
        CHECK(call.result != "denied");
    const auto body = nlohmann::json::parse(res->body);
    auto exec = h.workflows->get_execution(body["execution_id"].get<std::string>());
    REQUIRE(exec.has_value());
    REQUIRE(exec->has_value());
    CHECK((*exec)->status == "failed");
}

// UP-1: the run's deadline ends the retries of a refused step. Attempt one is refused
// four_eyes_state_unknown (a failed state read, retried by the step's policy); the deadline passes
// before attempt two is made, and the engine stops the run at that attempt. No retry ever got past
// the refusal, so it stands: the route answers it (never a 202 "started" nor a success row), writes
// ONE denied row, and that row also says the deadline stopped the run, so audit agrees with the
// stored run. Not drivable without a real wait: the run's bound is set by the harness and the
// attempt-one dispatch sleeps past it.
TEST_CASE(
    "workflow execute: a refusal the run's deadline stopped the retry of still stands, and the "
    "denied row says the deadline stopped the run",
    "[pg][workflow][executions][execute][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true, /*wire_fleet_read_fn_arg=*/true,
                  /*with_product_pack_store=*/false, /*auth_override=*/{},
                  /*fleet_read_override=*/{}, /*with_schedule_engine=*/false,
                  /*schedule_api_override=*/{}, /*workflow_api_override=*/{},
                  /*param_validators_override=*/{}, std::chrono::milliseconds{2500});
    h.make_def("def-DL", "Retried step");
    const std::string yaml = "kind: Workflow\nmetadata:\n  displayName: wf-dl\nspec:\n  steps:\n"
                             "    - instruction: def-DL\n"
                             "      retryCount: 1\n"
                             "      retryDelay: 0\n";
    auto wf = h.workflows->create_workflow(yaml);
    REQUIRE(wf.has_value());
    h.dispatch_sent_override = 0;
    h.dispatch_denied_override = yuzu::server::detail::DispatchDenial{
        yuzu::server::detail::DispatchDenialReason::FourEyesStateUnknown, "Execution",
        yuzu::server::authz::Operation::Execute};
    h.dispatch_side_effect = [&h] {
        // Attempt one is dispatched inside the bound and then outlasts it, so the engine's check
        // before attempt two finds the deadline passed.
        if (h.dispatch_calls == 1)
            std::this_thread::sleep_for(std::chrono::milliseconds{2700});
    };

    auto res = h.sink.Post("/api/workflows/" + *wf + "/execute", R"({"agent_ids":["agent-A"]})");
    REQUIRE(res);
    CHECK(h.dispatch_calls == 1); // attempt two was never made
    CHECK(res->status == 500);    // nothing was sent: the refusal's class status
    const auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["reason"] == "four_eyes_state_unknown");
    int denied_rows = 0;
    for (const auto& call : h.audit_calls) {
        if (call.action != "workflow.execute")
            continue;
        CHECK(call.result != "success");
        if (call.result == "denied") {
            ++denied_rows;
            CHECK(call.detail.find("reason=four_eyes_state_unknown") != std::string::npos);
            CHECK(call.detail.find("execution_id=") != std::string::npos);
            CHECK(call.detail.find("(run stopped: deadline_exceeded)") != std::string::npos);
        }
    }
    CHECK(denied_rows == 1);
    auto exec = h.workflows->get_execution(body["error"]["execution_id"].get<std::string>());
    REQUIRE(exec.has_value());
    REQUIRE(exec->has_value());
    CHECK((*exec)->status == "failed");
}

// G8R6-UP-3: the server stops while a retry is pending. The stop is raised through the engine's own
// production seam (`WorkflowEngine::set_should_stop`, the level the server wires to its stop flag), by
// the first dispatch, so the engine finds it when it decides about the retry and ends the run through
// `on_interrupted`, as it does on a real shutdown. Nothing needs a real wait.
TEST_CASE(
    "workflow execute: a refusal a server shutdown stopped the retry of still stands, and the "
    "denied row says the shutdown stopped the run",
    "[pg][workflow][executions][execute][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true);
    h.make_def("def-SD", "Retried step");
    const std::string yaml = "kind: Workflow\nmetadata:\n  displayName: wf-sd\nspec:\n  steps:\n"
                             "    - instruction: def-SD\n"
                             "      retryCount: 1\n"
                             "      retryDelay: 0\n";
    auto wf = h.workflows->create_workflow(yaml);
    REQUIRE(wf.has_value());
    h.dispatch_sent_override = 0;
    h.dispatch_denied_override = yuzu::server::detail::DispatchDenial{
        yuzu::server::detail::DispatchDenialReason::FourEyesStateUnknown, "Execution",
        yuzu::server::authz::Operation::Execute};
    // Shared ownership: h's closures hold the flag, so it outlives them whatever the declaration order.
    auto server_stopping = std::make_shared<std::atomic<bool>>(false);
    h.workflows->set_should_stop([server_stopping] {
        return server_stopping->load() ? yuzu::server::WorkflowStopLevel::kStop
                                      : yuzu::server::WorkflowStopLevel::kNone;
    });
    // The server begins stopping while attempt one is in flight; the engine then finds it when it
    // decides whether to make the retry.
    h.dispatch_side_effect = [server_stopping] { server_stopping->store(true); };

    auto res = h.sink.Post("/api/workflows/" + *wf + "/execute", R"({"agent_ids":["agent-A"]})");
    REQUIRE(res);
    CHECK(h.dispatch_calls == 1); // the retry was never made
    CHECK(res->status == 500);    // nothing was sent: the refusal's class status, as for a deadline
    const auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["reason"] == "four_eyes_state_unknown");
    int denied_rows = 0;
    for (const auto& call : h.audit_calls) {
        if (call.action != "workflow.execute")
            continue;
        CHECK(call.result != "success");
        if (call.result == "denied") {
            ++denied_rows;
            CHECK(call.detail.find("reason=four_eyes_state_unknown") != std::string::npos);
            CHECK(call.detail.find("execution_id=") != std::string::npos);
            CHECK(call.detail.ends_with(" (run stopped: server_shutdown)"));
            CHECK(call.detail.find("deadline_exceeded") == std::string::npos);
        }
    }
    CHECK(denied_rows == 1);
    auto exec = h.workflows->get_execution(body["error"]["execution_id"].get<std::string>());
    REQUIRE(exec.has_value());
    REQUIRE(exec->has_value());
    CHECK((*exec)->status == "failed");
}

// The per-(step, attempt) tracking behind the route's answer, driven in the order the engine calls
// it. The engine announces an attempt (`on_attempt`) BEFORE it asks whether the run may go on, so a
// refusal is forgotten by the first DISPATCH of a later attempt, never by the announcement alone.
TEST_CASE("four-eyes refusal tracker: a refusal is forgotten only by a later attempt that is "
          "dispatched",
          "[workflow][four_eyes]") {
    using yuzu::server::FourEyesRefusalTracker;
    using yuzu::server::detail::DispatchDenial;
    using yuzu::server::detail::DispatchDenialReason;
    const auto refusal = [](DispatchDenialReason r, const char* instruction) {
        return FourEyesRefusalTracker::Refusal{
            DispatchDenial{r, "Execution", yuzu::server::authz::Operation::Execute}, instruction,
            "test", "list"};
    };

    SECTION("an attempt announced but never dispatched leaves the refusal standing") {
        FourEyesRefusalTracker t;
        t.on_attempt(0, 1);
        t.on_dispatch();
        t.refused(refusal(DispatchDenialReason::FourEyesStateUnknown, "i-1"));
        t.on_attempt(0, 2); // announced; the deadline stops the run before it is dispatched
        REQUIRE(t.standing().has_value());
        CHECK(t.standing()->denial.reason == DispatchDenialReason::FourEyesStateUnknown);
        CHECK(t.standing()->instruction_id == "i-1");
    }
    SECTION("a later attempt that is dispatched forgets it, even when it ends in no refusal") {
        FourEyesRefusalTracker t;
        t.on_attempt(0, 1);
        t.on_dispatch();
        t.refused(refusal(DispatchDenialReason::FourEyesStateUnknown, "i-1"));
        t.on_attempt(0, 2);
        t.on_dispatch(); // attempt two reaches the dispatch callback and is not refused
        CHECK_FALSE(t.standing().has_value());
    }
    SECTION("the next step's first dispatch forgets the earlier step's refusal") {
        FourEyesRefusalTracker t;
        t.on_attempt(0, 1);
        t.on_dispatch();
        t.refused(refusal(DispatchDenialReason::FourEyesStateUnknown, "i-1"));
        t.on_attempt(1, 1);
        t.on_dispatch();
        CHECK_FALSE(t.standing().has_value());
    }
    SECTION("items of one attempt share its number: a later item keeps the refusal, and the last "
            "refusal of the attempt wins") {
        FourEyesRefusalTracker t;
        t.on_attempt(0, 1);
        t.on_dispatch();
        t.refused(refusal(DispatchDenialReason::FourEyesStateUnknown, "i-1"));
        t.on_attempt(0, 1); // the next foreach item: same step, same attempt
        t.on_dispatch();    // does not forget
        REQUIRE(t.standing().has_value());
        CHECK(t.standing()->denial.reason == DispatchDenialReason::FourEyesStateUnknown);
        t.refused(refusal(DispatchDenialReason::SecondPersonRequired, "i-1"));
        REQUIRE(t.standing().has_value());
        CHECK(t.standing()->denial.reason == DispatchDenialReason::SecondPersonRequired);
    }
    SECTION(
        "a refusal made before any attempt was announced stands (a port that never announces)") {
        FourEyesRefusalTracker t;
        t.on_dispatch();
        t.refused(refusal(DispatchDenialReason::SecondPersonRequired, "i-1"));
        t.on_dispatch();
        REQUIRE(t.standing().has_value());
    }
}

// A four_eyes_state_unknown that the step's retry gets past stops nothing: the run completes, and the
// route answers and audits it as any other success.
TEST_CASE("workflow execute: a four-eyes refusal that a retry gets past is a normal run",
          "[pg][workflow][executions][execute][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true);
    h.make_def("def-FR", "Retried step");
    const std::string yaml = "kind: Workflow\nmetadata:\n  displayName: wf-fr\nspec:\n  steps:\n"
                             "    - instruction: def-FR\n"
                             "      retryCount: 1\n"
                             "      retryDelay: 0\n";
    auto wf = h.workflows->create_workflow(yaml);
    REQUIRE(wf.has_value());
    h.dispatch_sent_override = 0;
    h.dispatch_denied_override = yuzu::server::detail::DispatchDenial{
        yuzu::server::detail::DispatchDenialReason::FourEyesStateUnknown, "Execution",
        yuzu::server::authz::Operation::Execute};
    h.dispatch_side_effect = [&h] {
        if (h.dispatch_calls == 2) { // the retry: the four-eyes state is readable again
            h.dispatch_denied_override.reset();
            h.dispatch_sent_override = 1;
        }
    };

    auto res = h.sink.Post("/api/workflows/" + *wf + "/execute", R"({"agent_ids":["agent-A"]})");
    REQUIRE(res);
    CHECK(res->status == 202);
    CHECK(h.dispatch_calls == 2);
    bool success = false;
    for (const auto& call : h.audit_calls) {
        if (call.action != "workflow.execute")
            continue;
        CHECK(call.result != "denied");
        success = success || call.result == "success";
    }
    CHECK(success);
}

TEST_CASE("workflow execute: a secret refusal at send time still reads as generic zero reach "
          "(only the two four-eyes reasons are read by this route)",
          "[pg][workflow][executions][execute][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true);
    h.make_def("def-SE", "Secret step");
    auto wf_id = h.make_workflow("wf-se", "def-SE");
    h.dispatch_sent_override = 0;
    h.dispatch_denied_override = yuzu::server::detail::DispatchDenial{
        yuzu::server::detail::DispatchDenialReason::SecretNotConfigured, "PluginSecret",
        yuzu::server::authz::Operation::Read};

    auto res = h.sink.Post("/api/workflows/" + wf_id + "/execute", R"({"agent_ids":["agent-A"]})");
    REQUIRE(res);
    CHECK(res->status == 202); // unchanged: the route is not widened beyond the four-eyes reasons
    for (const auto& call : h.audit_calls)
        CHECK(call.result != "denied");
}

// ═══════════════════════════════════════════════════════════════════════════
// K-R7-02 — instruction execute dispatch confinement handoff
//
// POST /api/instructions/:id/execute now routes through the shared
// `dispatch_confined` seam via the CONFINED 7-param command_dispatch_fn,
// narrowing every arm to the operator's Execution:Execute visible set. As with
// the MCP (CDX-R5-02) and dashboard (CDX-R7-02) handoff tests, this route-level
// harness wires a MOCK dispatch, so it asserts the HANDOFF — the handler
// derived the caller's visible set and threaded it in — while the per-arm
// narrowing (filter_to_scope / in_scope) is pinned by the authz_model unit
// tests and the single shared dispatch_confined seam.
//
// The sibling POST /api/workflows/:id/execute path threads the SAME
// per-request `exec_visible` (derived once at the top of the handler) into its
// inner step-dispatch lambda, and is covered by the CDX-FV-03 cases at the
// bottom of this file. An earlier revision waived that route as
// "disproportionate scaffolding"; it was not — WorkflowEngine's ctor is a
// single sqlite3_open_v2 (workflow_engine.hpp:104), so the waiver is gone and
// the route is tested, not asserted by inspection.
// ═══════════════════════════════════════════════════════════════════════════

TEST_CASE("K-R7-02 — instruction execute threads the caller's exec_visible into dispatch",
          "[pg][workflow][executions][execute][scope]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-CONF1", "conf1");
    h.dispatch_cmd_override = "cmd-x";
    h.dispatch_sent_override = 1;
    // Service-scoped confinement: the caller can see only agent-A.
    h.caller_fn = [](const httplib::Request&) -> yuzu::server::DispatchCaller {
        return yuzu::server::DispatchCaller{
            .exec_visible = yuzu::server::authz::VisibleSet{std::unordered_set<std::string>{"agent-A"}}};
    };
    // Target agent-B (an id-list arm), OUTSIDE the caller's visible set.
    auto res = h.sink.Post("/api/instructions/def-CONF1/execute", R"({"agent_ids":["agent-B"]})");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(h.dispatch_calls == 1);
    REQUIRE(h.last_dispatch_agent_ids == std::vector<std::string>{"agent-B"});
    // The handoff: a PRESENT (confined) set, agent-A in / agent-B out. The
    // production dispatch_confined then drops agent-B via filter_to_scope.
    REQUIRE(h.last_dispatch_exec_visible.has_value());
    CHECK(h.last_dispatch_exec_visible->count("agent-A") == 1);
    CHECK(h.last_dispatch_exec_visible->count("agent-B") == 0);
}

TEST_CASE("K-R7-02 — instruction execute broadcast still carries the caller's exec_visible",
          "[pg][workflow][executions][execute][scope]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-CONF3", "conf3");
    h.dispatch_cmd_override = "cmd-z";
    h.dispatch_sent_override = 1;
    h.caller_fn = [](const httplib::Request&) -> yuzu::server::DispatchCaller {
        return yuzu::server::DispatchCaller{
            .exec_visible = yuzu::server::authz::VisibleSet{std::unordered_set<std::string>{"agent-A"}}};
    };
    // Omitted target → the handler names __all__ (broadcast). Even that composes
    // with the visible set.
    auto res = h.sink.Post("/api/instructions/def-CONF3/execute", R"({})");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(h.dispatch_calls == 1);
    CHECK(h.last_dispatch_scope == "__all__");
    REQUIRE(h.last_dispatch_exec_visible.has_value());
    CHECK(h.last_dispatch_exec_visible->count("agent-A") == 1);
}

TEST_CASE("K-R7-02 — instruction execute FAILS CLOSED when the exec-visible derivation is unwired",
          "[pg][workflow][executions][execute][scope][security]") {
    // Genuinely UNWIRED CallerFn: the production handler must hand dispatch
    // a PRESENT EMPTY visible set (deny all), never nullopt (unfiltered).
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/false);
    h.make_def("def-CONF2", "conf2");
    h.dispatch_cmd_override = "cmd-fc";
    h.dispatch_sent_override = 1;
    auto res = h.sink.Post("/api/instructions/def-CONF2/execute", R"({"agent_ids":["agent-A"]})");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(h.dispatch_calls == 1);
    REQUIRE(h.last_dispatch_exec_visible.has_value()); // PRESENT (deny), not nullopt
    CHECK(h.last_dispatch_exec_visible->empty());       // EMPTY → production sink reaches no one
}

// PLAN-006: the sibling of the confinement handoff test above, asserting the
// IDENTITY half of DispatchCaller — a wired CallerFn's principal must reach
// the dispatch seam, not just its exec_visible.
TEST_CASE("PLAN-006 — instruction execute threads the caller's principal into dispatch",
          "[pg][workflow][executions][execute][scope]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-CONF4", "conf4");
    h.dispatch_cmd_override = "cmd-p";
    h.dispatch_sent_override = 1;
    h.caller_fn = [](const httplib::Request&) -> yuzu::server::DispatchCaller {
        return yuzu::server::DispatchCaller{.principal = "wf-operator", .principal_role = "admin"};
    };
    auto res = h.sink.Post("/api/instructions/def-CONF4/execute", R"({"agent_ids":["agent-A"]})");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(h.dispatch_calls == 1);
    CHECK(h.last_dispatch_caller.principal == "wf-operator");
    CHECK(h.last_dispatch_caller.principal_role == "admin");
    CHECK_FALSE(h.last_dispatch_caller.system);
}

TEST_CASE("PLAN-006 — instruction execute FAILS CLOSED on an empty principal when unwired",
          "[pg][workflow][executions][execute][scope][security]") {
    // Genuinely UNWIRED CallerFn: the production handler must hand dispatch an
    // EMPTY principal alongside a present-empty exec_visible.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/false);
    h.make_def("def-CONF5", "conf5");
    h.dispatch_cmd_override = "cmd-pfc";
    h.dispatch_sent_override = 1;
    auto res = h.sink.Post("/api/instructions/def-CONF5/execute", R"({"agent_ids":["agent-A"]})");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(h.dispatch_calls == 1);
    CHECK(h.last_dispatch_caller.principal.empty());
}

// ═══════════════════════════════════════════════════════════════════════════
// CDX-FV-03 — workflow execute dispatch confinement handoff
//
// POST /api/workflows/:id/execute is the primary operator dispatch surface and
// was the only one with no automated confinement test: loss of the `exec_visible`
// value capture on the step-dispatch lambda, or of the seventh dispatch argument,
// would have been unobserved. These cases pin the handoff at the route — the
// per-arm narrowing itself stays with the shared `dispatch_confined` seam, as in
// the K-R7-02 instruction cases above.
// ═══════════════════════════════════════════════════════════════════════════

TEST_CASE("CDX-FV-03 — workflow execute threads the caller's exec_visible into step dispatch",
          "[pg][workflow][executions][execute][scope]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true);
    h.make_def("def-WF1", "wf1");
    auto wf_id = h.make_workflow("wf-conf-1", "def-WF1");
    h.dispatch_cmd_override = "cmd-wf1";
    h.dispatch_sent_override = 1;
    // Service-scoped confinement: the caller can see only agent-A.
    h.caller_fn = [](const httplib::Request&) -> yuzu::server::DispatchCaller {
        return yuzu::server::DispatchCaller{
            .exec_visible = yuzu::server::authz::VisibleSet{std::unordered_set<std::string>{"agent-A"}}};
    };

    // Target agent-B — an id-list arm OUTSIDE the caller's visible set. The
    // route still forwards it; the production dispatch_confined drops it.
    auto res = h.sink.Post("/api/workflows/" + wf_id + "/execute", R"({"agent_ids":["agent-B"]})");
    REQUIRE(res);
    CHECK(res->status == 202);
    CHECK(h.dispatch_calls == 1);
    REQUIRE(h.last_dispatch_agent_ids == std::vector<std::string>{"agent-B"});
    // The handoff: a PRESENT (confined) set, agent-A in / agent-B out.
    REQUIRE(h.last_dispatch_exec_visible.has_value());
    CHECK(h.last_dispatch_exec_visible->count("agent-A") == 1);
    CHECK(h.last_dispatch_exec_visible->count("agent-B") == 0);
}

TEST_CASE("POST /api/workflows/:id/execute: a list over the stored-id cap dispatches to every id "
          "and stores a bounded copy that keeps the caller's own device (#2146 g8-sre-1)",
          "[pg][workflow][executions][execute][scope][stored_ids]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true);
    h.make_def("def-WFCAP", "wfcap");
    auto wf_id = h.make_workflow("wf-cap", "def-WFCAP");
    h.dispatch_cmd_override = "cmd-wfcap";
    h.dispatch_sent_override = 1;

    const std::size_t count = yuzu::server::kStoredAgentIdsMax + 500;
    const std::string mine = "agent-" + std::to_string(count - 1);
    h.caller_fn = [mine](const httplib::Request&) -> yuzu::server::DispatchCaller {
        return yuzu::server::DispatchCaller{
            .exec_visible =
                yuzu::server::authz::VisibleSet{std::unordered_set<std::string>{mine}}};
    };
    nlohmann::json body{{"agent_ids", nlohmann::json::array()}};
    for (std::size_t i = 0; i < count; ++i)
        body["agent_ids"].push_back("agent-" + std::to_string(i));

    auto res = h.sink.Post("/api/workflows/" + wf_id + "/execute", body.dump());
    REQUIRE(res);
    REQUIRE(res->status == 202);
    const auto exec_id = nlohmann::json::parse(res->body)["execution_id"].get<std::string>();
    CHECK(h.dispatch_calls == 1);
    CHECK(h.last_dispatch_agent_ids.size() == count); // the step reached the FULL list

    pg::PgConn conn{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    pg::PgResult len{PQexec(conn.get(), "SELECT length(agent_ids_json) FROM "
                                        "workflow_engine.workflow_executions")};
    REQUIRE(len.status() == PGRES_TUPLES_OK);
    REQUIRE(PQntuples(len.get()) == 1);
    CHECK(std::strtoll(PQgetvalue(len.get(), 0, 0), nullptr, 10) < 140000);

    // The confined caller's own device was stored first, so the run is still readable to it.
    h.fleet_read_scope = yuzu::server::authz::VisibleSet{std::unordered_set<std::string>{mine}};
    auto got = h.sink.Get("/api/v1/workflow-executions/" + exec_id);
    REQUIRE(got);
    REQUIRE(got->status == 200);
    const auto detail = nlohmann::json::parse(got->body)["data"];
    CHECK(detail["agent_ids"] == nlohmann::json::array({mine}));
    CHECK(detail["agent_ids_truncated"] == true);
    CHECK_FALSE(detail.contains("agent_ids_total"));

    // An unconfined reader sees the bounded list and the true count.
    h.fleet_read_scope = std::nullopt;
    auto open = h.sink.Get("/api/v1/workflow-executions/" + exec_id);
    REQUIRE(open);
    REQUIRE(open->status == 200);
    const auto all = nlohmann::json::parse(open->body)["data"];
    CHECK(all["agent_ids"].size() == yuzu::server::kStoredAgentIdsMax);
    CHECK(all["agent_ids_total"] == static_cast<std::int64_t>(count));

    // The legacy detail route applies the same disclosure bound: a confined reader is told the
    // list was cut but not how many devices the run named beyond its scope.
    h.fleet_read_scope = yuzu::server::authz::VisibleSet{std::unordered_set<std::string>{mine}};
    auto legacy = h.sink.Get("/api/workflow-executions/" + exec_id);
    REQUIRE(legacy);
    REQUIRE(legacy->status == 200);
    const auto legacy_detail = nlohmann::json::parse(legacy->body);
    CHECK(legacy_detail["agent_ids"] == nlohmann::json::array({mine}));
    CHECK(legacy_detail["agent_ids_truncated"] == true);
    CHECK_FALSE(legacy_detail.contains("agent_ids_total"));
    h.fleet_read_scope = std::nullopt;
    auto legacy_open = h.sink.Get("/api/workflow-executions/" + exec_id);
    REQUIRE(legacy_open);
    REQUIRE(legacy_open->status == 200);
    CHECK(nlohmann::json::parse(legacy_open->body)["agent_ids_total"] ==
          static_cast<std::int64_t>(count));
}

TEST_CASE("POST /api/workflows/:id/execute: ids of several KB each dispatch in full and the stored "
          "column stays under the byte budget (#2146)",
          "[pg][workflow][executions][execute][stored_ids]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true);
    h.make_def("def-WFKB", "wfkb");
    auto wf_id = h.make_workflow("wf-kb", "def-WFKB");
    h.dispatch_cmd_override = "cmd-wfkb";
    h.dispatch_sent_override = 1;

    nlohmann::json body{{"agent_ids", nlohmann::json::array({"agent-mine"})}};
    for (std::size_t i = 0; i < 1000; ++i)
        body["agent_ids"].push_back(std::string(3000, 'w') + std::to_string(i));
    SECTION("over-long ids") {
        auto res = h.sink.Post("/api/workflows/" + wf_id + "/execute", body.dump());
        REQUIRE(res);
        REQUIRE(res->status == 202);
        CHECK(h.last_dispatch_agent_ids.size() == 1001); // the step reached every id as sent
    }
    SECTION("ids at the longest an agent can have") {
        body["agent_ids"] = nlohmann::json::array({"agent-mine"});
        for (std::size_t i = 0; i < 1000; ++i)
            body["agent_ids"].push_back(std::string(250, 'w') + std::to_string(100 + i));
        auto res = h.sink.Post("/api/workflows/" + wf_id + "/execute", body.dump());
        REQUIRE(res);
        REQUIRE(res->status == 202);
        CHECK(h.last_dispatch_agent_ids.size() == 1001);
    }

    pg::PgConn conn{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    pg::PgResult len{PQexec(conn.get(), "SELECT octet_length(agent_ids_json) FROM "
                                        "workflow_engine.workflow_executions")};
    REQUIRE(len.status() == PGRES_TUPLES_OK);
    REQUIRE(PQntuples(len.get()) == 1);
    CHECK(std::strtoll(PQgetvalue(len.get(), 0, 0), nullptr, 10) < 140000);
}

TEST_CASE("CDX-FV-03 — workflow execute FAILS CLOSED when the exec-visible derivation is unwired",
          "[pg][workflow][executions][execute][scope][security]") {
    // Genuinely UNWIRED CallerFn. ADR-0033 §1: the handler must hand step
    // dispatch a PRESENT EMPTY visible set (deny all), never nullopt — nullopt
    // means UNFILTERED at the shared seam, i.e. the whole fleet.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/false,
                  /*with_workflow_engine=*/true);
    h.make_def("def-WF2", "wf2");
    auto wf_id = h.make_workflow("wf-conf-2", "def-WF2");
    h.dispatch_cmd_override = "cmd-wf2";
    h.dispatch_sent_override = 1;

    auto res = h.sink.Post("/api/workflows/" + wf_id + "/execute", R"({"agent_ids":["agent-A"]})");
    REQUIRE(res);
    CHECK(res->status == 202);
    CHECK(h.dispatch_calls == 1);
    REQUIRE(h.last_dispatch_exec_visible.has_value()); // PRESENT (deny), not nullopt
    CHECK(h.last_dispatch_exec_visible->empty());      // EMPTY → production sink reaches no one
}

// ═══════════════════════════════════════════════════════════════════════════
// Legacy POST /api/workflows/:id/execute: the held-open lease (#2146 op-3)
//
// The legacy handler holds a worker for the whole synchronous run, so it takes the SAME
// kWorkflowRun lease through the SAME admit_workflow_run() as POST /api/v1/workflows/{id}/execute
// and MCP execute_workflow. Without it, a twin's 429 is escaped by walking to this route.
// ═══════════════════════════════════════════════════════════════════════════

namespace {
yuzu::server::DispatchCaller legacy_run_caller(const std::string& principal) {
    return yuzu::server::DispatchCaller{.principal = principal,
                                        .exec_visible = yuzu::server::authz::VisibleSet{}};
}
double legacy_run_refused(ExecHarness& h, const std::string& reason) {
    return h.metrics
        .counter("yuzu_server_workflow_run_refused_total", {{"reason", reason}})
        .value();
}
constexpr const char* kLegacyBody = R"({"agent_ids":["agent-A"]})";
} // namespace

TEST_CASE("legacy workflow execute: the per-principal run cap answers 429 with Retry-After before "
          "anything is read or sent; another principal is unaffected; a slot freed is reusable",
          "[pg][workflow][executions][execute][cap][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    yuzu::server::detail::StreamBudget budget{{.global_cap = 16}};
    ExecHarness h(pool, /*with_bus=*/true, &budget, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true);
    h.make_def("def-LC1", "lc1");
    auto wf_id = h.make_workflow("wf-lc1", "def-LC1");
    h.dispatch_cmd_override = "cmd-lc1";
    h.dispatch_sent_override = 1;
    h.caller_fn = [](const httplib::Request& req) {
        return legacy_run_caller(req.get_header_value("X-Test-User"));
    };

    // alice already has the two runs a principal may hold (e.g. a v1 run and an MCP run).
    const std::function<bool()> never = [] { return false; };
    auto held1 = admit_workflow_run(&budget, never, "alice", &h.metrics);
    auto held2 = admit_workflow_run(&budget, never, "alice", &h.metrics);
    REQUIRE(held1.lease);
    REQUIRE(held2.lease);

    h.sink.default_headers["X-Test-User"] = "alice";
    auto res = h.sink.Post("/api/workflows/" + wf_id + "/execute", kLegacyBody);
    REQUIRE(res);
    CHECK(res->status == 429);
    CHECK(res->get_header_value("Retry-After") == "5");
    const auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["code"] == 429);
    CHECK(body["error"]["retry_after_ms"] == 5000);
    CHECK(body["error"]["message"].get<std::string>().find("workflow runs") != std::string::npos);
    CHECK_FALSE(body["error"]["remediation"].get<std::string>().empty());
    // Nothing sent, no audit row (the counter is the record), no execution row.
    CHECK(h.dispatch_calls == 0);
    CHECK(h.audit_calls.empty());
    auto rows = h.workflows->list_executions(wf_id, 10);
    REQUIRE(rows.has_value());
    CHECK(rows->empty());
    CHECK(legacy_run_refused(h, "per_principal_stream_cap") == 1.0);
    CHECK(legacy_run_refused(h, "global_stream_cap") == 0.0);
    CHECK(budget.active_for_surface(yuzu::server::detail::SseSurface::kWorkflowRun) == 2);

    // A different principal is unaffected.
    h.sink.default_headers["X-Test-User"] = "bob";
    auto other = h.sink.Post("/api/workflows/" + wf_id + "/execute", kLegacyBody);
    REQUIRE(other);
    CHECK(other->status == 202);
    CHECK(h.dispatch_calls == 1);

    // One of alice's slots frees: her next legacy run is admitted.
    held1.lease.release();
    h.sink.default_headers["X-Test-User"] = "alice";
    auto again = h.sink.Post("/api/workflows/" + wf_id + "/execute", kLegacyBody);
    REQUIRE(again);
    CHECK(again->status == 202);
    CHECK(h.dispatch_calls == 2);
}

TEST_CASE("legacy workflow execute: the global held-open cap answers 429, a draining server 503, "
          "both with nothing sent and the one shared refusal counter",
          "[pg][workflow][executions][execute][cap][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    yuzu::server::detail::StreamBudget budget{{.global_cap = 1}};
    ExecHarness h(pool, /*with_bus=*/true, &budget, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true);
    h.make_def("def-LC2", "lc2");
    auto wf_id = h.make_workflow("wf-lc2", "def-LC2");
    h.dispatch_cmd_override = "cmd-lc2";
    h.dispatch_sent_override = 1;
    h.caller_fn = [](const httplib::Request&) { return legacy_run_caller("alice"); };

    // One held-open response of ANY surface fills the global cap.
    auto held = budget.try_acquire(yuzu::server::detail::SseSurface::kDashboardExec, "someone-else",
                                   yuzu::server::detail::kPerPrincipalDashboard);
    REQUIRE(held.lease);
    auto res = h.sink.Post("/api/workflows/" + wf_id + "/execute", kLegacyBody);
    REQUIRE(res);
    CHECK(res->status == 429);
    CHECK(res->get_header_value("Retry-After") == "5");
    CHECK(nlohmann::json::parse(res->body)["error"]["retry_after_ms"] == 5000);
    CHECK(h.dispatch_calls == 0);
    CHECK(h.audit_calls.empty());
    CHECK(legacy_run_refused(h, "global_stream_cap") == 1.0);

    // Draining wins over a budget with room, and takes no lease.
    held.lease.release();
    h.draining = [] { return true; };
    auto drain = h.sink.Post("/api/workflows/" + wf_id + "/execute", kLegacyBody);
    REQUIRE(drain);
    CHECK(drain->status == 503);
    CHECK(drain->get_header_value("Retry-After") == "5");
    CHECK(nlohmann::json::parse(drain->body)["error"]["retry_after_ms"] == 5000);
    CHECK(h.dispatch_calls == 0);
    CHECK(h.audit_calls.empty());
    CHECK(legacy_run_refused(h, "draining") == 1.0);
    CHECK(budget.active() == 0);

    // Not draining and room again: the run goes ahead.
    h.draining = [] { return false; };
    auto ok = h.sink.Post("/api/workflows/" + wf_id + "/execute", kLegacyBody);
    REQUIRE(ok);
    CHECK(ok->status == 202);
    CHECK(h.dispatch_calls == 1);
}

TEST_CASE("legacy workflow execute: the lease is held for exactly the run and released on success, "
          "on a refusal after admission and on a throw",
          "[pg][workflow][executions][execute][cap][security]") {
    using yuzu::server::detail::SseSurface;
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    yuzu::server::detail::StreamBudget budget{{.global_cap = 16}};
    ExecHarness h(pool, /*with_bus=*/true, &budget, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true);
    h.make_def("def-LC3", "lc3");
    auto wf_id = h.make_workflow("wf-lc3", "def-LC3");
    h.dispatch_cmd_override = "cmd-lc3";
    h.dispatch_sent_override = 1;
    h.caller_fn = [](const httplib::Request&) { return legacy_run_caller("alice"); };

    std::size_t during = 99;
    h.dispatch_side_effect = [&] { during = budget.active_for_surface(SseSurface::kWorkflowRun); };

    SECTION("success") {
        auto res = h.sink.Post("/api/workflows/" + wf_id + "/execute", kLegacyBody);
        REQUIRE(res);
        CHECK(res->status == 202);
        CHECK(during == 1);
    }
    SECTION("a refusal after admission (unknown workflow)") {
        auto res = h.sink.Post("/api/workflows/no-such-workflow/execute", kLegacyBody);
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(h.dispatch_calls == 0);
    }
    SECTION("a throw out of a step") {
        h.dispatch_side_effect = [&] {
            during = budget.active_for_surface(SseSurface::kWorkflowRun);
            throw std::runtime_error("dispatch blew up");
        };
        CHECK_THROWS_AS(h.sink.Post("/api/workflows/" + wf_id + "/execute", kLegacyBody),
                        std::runtime_error);
        CHECK(during == 1);
    }
    CHECK(budget.active_for_surface(SseSurface::kWorkflowRun) == 0);
    CHECK(budget.active() == 0);
}

TEST_CASE("legacy workflow execute shares the per-principal run budget with the v1 twin: a held "
          "slot on either route refuses the other (the bypass test)",
          "[pg][workflow][executions][execute][cap][security]") {
    using yuzu::server::detail::SseSurface;
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    yuzu::server::detail::StreamBudget budget{{.global_cap = 16}};
    ExecHarness h(pool, /*with_bus=*/true, &budget, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true);
    h.make_def("def-LC4", "lc4");
    auto wf_id = h.make_workflow("wf-lc4", "def-LC4");
    h.dispatch_cmd_override = "cmd-lc4";
    h.dispatch_sent_override = 1;
    h.caller_fn = [](const httplib::Request&) { return legacy_run_caller("alice"); };

    // A v1/MCP run of alice's is in flight: it holds one of her two slots.
    const std::function<bool()> never = [] { return false; };
    auto twin_run = admit_workflow_run(&budget, never, "alice", &h.metrics);
    REQUIRE(twin_run.lease);

    // The legacy run takes the second slot; while it runs, the v1 twin AND a nested legacy
    // request of the same principal are both refused on the per-principal cap.
    int twin_status = 0;
    int legacy_status = 0;
    bool probed = false; // once: a nested run that WAS admitted must not recurse into this hook
    h.dispatch_side_effect = [&] {
        if (std::exchange(probed, true))
            return;
        auto v1 = h.sink.Post("/api/v1/workflows/" + wf_id + "/execute", kLegacyBody);
        twin_status = v1 ? v1->status : -1;
        auto nested = h.sink.Post("/api/workflows/" + wf_id + "/execute", kLegacyBody);
        legacy_status = nested ? nested->status : -1;
    };
    auto res = h.sink.Post("/api/workflows/" + wf_id + "/execute", kLegacyBody);
    REQUIRE(res);
    CHECK(res->status == 202);
    CHECK(twin_status == 429);
    CHECK(legacy_status == 429);
    CHECK(legacy_run_refused(h, "per_principal_stream_cap") == 2.0);
    CHECK(h.dispatch_calls == 1); // only the outer legacy run sent anything
    CHECK(budget.active_for_surface(SseSurface::kWorkflowRun) == 1); // the twin's slot is untouched

    // With the legacy run over, the twin is no longer refused for capacity.
    h.dispatch_side_effect = nullptr;
    auto v1 = h.sink.Post("/api/v1/workflows/" + wf_id + "/execute", kLegacyBody);
    REQUIRE(v1);
    CHECK(v1->status != 429);
}

TEST_CASE("legacy workflow execute: a run past its bound stops dispatching, the execution closes "
          "failed and the audit row says why; the success path and 202 body are unchanged",
          "[pg][workflow][executions][execute][cap]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};

    SECTION("an exhausted bound: no step is sent, the row is failed") {
        ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                      /*with_workflow_engine=*/true, /*wire_fleet_read_fn_arg=*/true,
                      /*with_product_pack_store=*/false, /*auth_override=*/{},
                      /*fleet_read_override=*/{}, /*with_schedule_engine=*/false,
                      /*schedule_api_override=*/{}, /*workflow_api_override=*/{},
                      /*param_validators_override=*/{}, std::chrono::milliseconds{0});
        h.make_def("def-LC5", "lc5");
        auto wf_id = h.make_workflow("wf-lc5", "def-LC5");
        h.dispatch_cmd_override = "cmd-lc5";
        h.dispatch_sent_override = 1;
        auto res = h.sink.Post("/api/workflows/" + wf_id + "/execute", kLegacyBody);
        REQUIRE(res);
        CHECK(res->status == 202); // the legacy answer shape is unchanged
        CHECK(h.dispatch_calls == 0);
        const auto exec_id = nlohmann::json::parse(res->body)["execution_id"].get<std::string>();
        auto exec = h.workflows->get_execution(exec_id);
        REQUIRE(exec.has_value());
        REQUIRE(exec->has_value());
        CHECK((*exec)->status == "failed");
        REQUIRE_FALSE(h.audit_calls.empty());
        CHECK(h.audit_calls.back().action == "workflow.execute");
        CHECK(h.audit_calls.back().detail.find("deadline_exceeded") != std::string::npos);
    }
    SECTION("the production bound leaves a normal run alone") {
        ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                      /*with_workflow_engine=*/true);
        h.make_def("def-LC6", "lc6");
        auto wf_id = h.make_workflow("wf-lc6", "def-LC6");
        h.dispatch_cmd_override = "cmd-lc6";
        h.dispatch_sent_override = 1;
        auto res = h.sink.Post("/api/workflows/" + wf_id + "/execute", kLegacyBody);
        REQUIRE(res);
        CHECK(res->status == 202);
        CHECK(h.dispatch_calls == 1);
        const auto body = nlohmann::json::parse(res->body);
        CHECK(body["status"] == "running");
        const auto exec_id = body["execution_id"].get<std::string>();
        REQUIRE_FALSE(h.audit_calls.empty());
        CHECK(h.audit_calls.back().result == "success");
        CHECK(h.audit_calls.back().detail == "execution_id=" + exec_id);
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// GET /api/workflows?limit= — reject non-positive limit rather than silently
// clamping to 1 row (WorkflowQuery's std::max(limit, 1) floor would otherwise
// turn `limit=0` into "1 row", a behavior delta from the pre-migration SQLite
// `LIMIT 0` semantics of "0 rows").
// ═══════════════════════════════════════════════════════════════════════════

TEST_CASE("GET /api/workflows rejects limit=0 with 400", "[pg][workflow][list]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true);
    h.make_def("def-lim0", "lim0");
    h.make_workflow("wf-lim0", "def-lim0");

    auto res = h.sink.Get("/api/workflows?limit=0");
    REQUIRE(res);
    CHECK(res->status == 400);
    auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["code"] == 400);
}

TEST_CASE("GET /api/workflows rejects a negative limit with 400", "[pg][workflow][list]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true);

    auto res = h.sink.Get("/api/workflows?limit=-1");
    REQUIRE(res);
    CHECK(res->status == 400);
}

TEST_CASE("GET /api/workflows accepts a positive limit and returns the workflow", "[pg][workflow][list]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true);
    h.make_def("def-lim1", "lim1");
    h.make_workflow("wf-lim1", "def-lim1");

    auto res = h.sink.Get("/api/workflows?limit=5");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto body = nlohmann::json::parse(res->body);
    REQUIRE(body["count"] == 1);
    CHECK(body["workflows"][0]["name"] == "wf-lim1");
}

TEST_CASE("GET /api/workflows applies limit to the returned row count", "[pg][workflow][list]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true);
    h.make_def("def-lim2", "lim2");
    h.make_workflow("wf-lim2-a", "def-lim2");
    h.make_workflow("wf-lim2-b", "def-lim2");

    auto res = h.sink.Get("/api/workflows?limit=1");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto body = nlohmann::json::parse(res->body);
    CHECK(body["count"] == 1);
    CHECK(body["workflows"].size() == 1);
}

// ═══════════════════════════════════════════════════════════════════════════
// ADR-0064 — ProductPackStore install/uninstall fan-out into WorkflowEngine,
// exercised through the REAL production install_fn/uninstall_fn (workflow_routes.cpp),
// not a hand-rolled stub. No prior test anywhere covered the Workflow arm of either
// callback through the actual REST wiring — this closes that gap for the migration.
// ═══════════════════════════════════════════════════════════════════════════

TEST_CASE("ADR-0064: POST/DELETE /api/product-packs installs and uninstalls a Workflow item "
          "via the real install_fn/uninstall_fn", "[pg][workflow][workflow_engine][product_pack]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true, /*wire_fleet_read_fn_arg=*/true,
                  /*with_product_pack_store=*/true);

    const std::string bundle = "apiVersion: yuzu.io/v1alpha1\n"
                               "kind: ProductPack\n"
                               "name: test-workflow-pack\n"
                               "version: 1.0.0\n"
                               "description: pack containing one workflow\n"
                               "---\n"
                               "apiVersion: yuzu.io/v1alpha1\n"
                               "kind: Workflow\n"
                               "metadata:\n"
                               "  displayName: pack-workflow\n"
                               "spec:\n"
                               "  steps:\n"
                               "    - instruction: inst-1\n";

    auto install_res = h.sink.Post("/api/product-packs", bundle, "text/x-yaml");
    REQUIRE(install_res);
    REQUIRE(install_res->status == 201);
    auto install_body = nlohmann::json::parse(install_res->body);
    const auto pack_id = install_body.at("id").get<std::string>();

    // The workflow was really created via WorkflowEngine — not just recorded as a
    // ProductPackItem row.
    auto listed = h.workflows->list_workflows();
    REQUIRE(listed.has_value());
    REQUIRE(listed->size() == 1);
    CHECK((*listed)[0].name == "pack-workflow");
    const auto workflow_id = (*listed)[0].id;

    auto uninstall_res = h.sink.Delete("/api/product-packs/" + pack_id);
    REQUIRE(uninstall_res);
    CHECK(uninstall_res->status == 200);

    // Uninstall really called delete_workflow() (soft-delete) via the fixed uninstall_fn arm —
    // absent from ordinary reads afterward.
    auto listed_after = h.workflows->list_workflows();
    REQUIRE(listed_after.has_value());
    CHECK(listed_after->empty());
    auto got = h.workflows->get_workflow(workflow_id);
    REQUIRE(got.has_value());
    CHECK_FALSE(got->has_value());
}

TEST_CASE("ADR-0064: uninstalling a pack whose Workflow item was already deleted directly "
          "reports a not_found item, not a crash", "[pg][workflow][workflow_engine][product_pack]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true, /*wire_fleet_read_fn_arg=*/true,
                  /*with_product_pack_store=*/true);

    const std::string bundle = "apiVersion: yuzu.io/v1alpha1\n"
                               "kind: ProductPack\n"
                               "name: test-workflow-pack-2\n"
                               "version: 1.0.0\n"
                               "description: pack containing one workflow\n"
                               "---\n"
                               "apiVersion: yuzu.io/v1alpha1\n"
                               "kind: Workflow\n"
                               "metadata:\n"
                               "  displayName: pack-workflow-2\n"
                               "spec:\n"
                               "  steps:\n"
                               "    - instruction: inst-1\n";

    auto install_res = h.sink.Post("/api/product-packs", bundle, "text/x-yaml");
    REQUIRE(install_res);
    REQUIRE(install_res->status == 201);
    const auto pack_id = nlohmann::json::parse(install_res->body).at("id").get<std::string>();

    auto listed = h.workflows->list_workflows();
    REQUIRE(listed.has_value());
    REQUIRE(listed->size() == 1);
    // Delete the workflow directly (bypassing the pack), simulating drift between the pack's
    // item row and the underlying store — the uninstall_fn Workflow arm must report this as an
    // ordinary not_found item (via delete_workflow()'s own "not_found:" prefix), not crash or
    // silently succeed.
    REQUIRE(h.workflows->delete_workflow((*listed)[0].id).has_value());

    auto uninstall_res = h.sink.Delete("/api/product-packs/" + pack_id);
    REQUIRE(uninstall_res);
    // ProductPackStore::uninstall's own tolerated-not_found handling — the pack itself still
    // uninstalls cleanly even though the workflow item was already gone.
    CHECK(uninstall_res->status == 200);
}

// adversarial-review CDX-P1-002/WF-4: a genuine WorkflowEngine DB failure during
// POST /api/product-packs must classify as 503, not fall through ProductPackStore::install()'s
// per-item error aggregation as a 400 validation rejection. Forces a REAL query failure (drops
// the child table create_workflow's transaction writes into) rather than a mock, and proves
// nothing gets persisted.
TEST_CASE("ADR-0064: a genuine WorkflowEngine DB failure during pack install 503s, not 400s, "
          "and persists no pack row", "[pg][workflow][workflow_engine][product_pack]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true, /*wire_fleet_read_fn_arg=*/true,
                  /*with_product_pack_store=*/true);

    PgConn conn{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    PgResult drop = yuzu::server::pg::exec_params(
        conn.get(), "DROP TABLE workflow_engine.workflow_steps", std::vector<std::string>{});
    REQUIRE(drop.status() == PGRES_COMMAND_OK);

    const std::string bundle = "apiVersion: yuzu.io/v1alpha1\n"
                               "kind: ProductPack\n"
                               "name: test-workflow-pack-3\n"
                               "version: 1.0.0\n"
                               "description: pack whose workflow item fails to install\n"
                               "---\n"
                               "apiVersion: yuzu.io/v1alpha1\n"
                               "kind: Workflow\n"
                               "metadata:\n"
                               "  displayName: pack-workflow-3\n"
                               "spec:\n"
                               "  steps:\n"
                               "    - instruction: inst-1\n";

    auto install_res = h.sink.Post("/api/product-packs", bundle, "text/x-yaml");
    REQUIRE(install_res);
    CHECK(install_res->status == 503); // NOT 400 — a genuine store failure, not validation

    auto list_res = h.sink.Get("/api/product-packs");
    REQUIRE(list_res);
    REQUIRE(list_res->status == 200);
    auto listed = nlohmann::json::parse(list_res->body);
    CHECK(listed.at("product_packs").empty()); // nothing persisted
}

// Gate 8 v (G8V-CA-1): a database error after a stored item keeps the undo count, and only it,
// in both the 503 body and the product_pack.install audit detail.
TEST_CASE("POST /api/product-packs: a database error after a stored item answers 503 with the "
          "undo count in the body and the audit detail",
          "[pg][workflow][workflow_engine][product_pack]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true, /*wire_fleet_read_fn_arg=*/true,
                  /*with_product_pack_store=*/true);
    PgConn conn{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    PgResult drop = yuzu::server::pg::exec_params(
        conn.get(), "DROP TABLE workflow_engine.workflow_steps", std::vector<std::string>{});
    REQUIRE(drop.status() == PGRES_COMMAND_OK);

    const std::string bundle = "apiVersion: yuzu.io/v1alpha1\n"
                               "kind: ProductPack\n"
                               "name: test-db-error-after-store\n"
                               "version: 1.0.0\n"
                               "description: a definition is stored, then the workflow fails\n"
                               "---\n"
                               "apiVersion: yuzu.io/v1alpha1\n"
                               "kind: InstructionDefinition\n"
                               "name: undo-count-def\n"
                               "plugin: os_info\n"
                               "action: os_name\n"
                               "---\n"
                               "apiVersion: yuzu.io/v1alpha1\n"
                               "kind: Workflow\n"
                               "metadata:\n"
                               "  displayName: undo-count-workflow\n"
                               "spec:\n"
                               "  steps:\n"
                               "    - instruction: inst-1\n";
    h.audit_calls.clear();
    auto res = h.sink.Post("/api/product-packs", bundle, "text/x-yaml");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->body.find("service unavailable (compensated 1/1 item(s))") != std::string::npos);
    CHECK(res->body.find("db_error") == std::string::npos);
    const decltype(h.audit_calls)::value_type* pack = nullptr;
    for (const auto& c : h.audit_calls)
        if (c.action == "product_pack.install")
            pack = &c;
    REQUIRE(pack != nullptr);
    CHECK(pack->result == "error");
    CHECK(pack->detail == "service unavailable (compensated 1/1 item(s))");
    auto defs = h.instructions->query_definitions({.name_filter = "undo-count-def"});
    REQUIRE(defs.has_value());
    CHECK(defs->empty()); // the stored definition was removed
}

// ── /fragments/schedules confinement (guardian-confinement-2298) ──────────
//
// Previously reachable by ANY authenticated session with no RBAC check at
// all, and — even with a Schedule:Read gate — ITServiceOwner grants full
// CRUD on Schedule with no owner/service filter anywhere in the query, so a
// service-scoped token could enumerate every schedule from every other
// service. schedule_api stays nullptr in ExecHarness (never wired) —
// the deny fires before the null-check, so these tests need no real store.

TEST_CASE("/fragments/schedules: an ordinary session is now gated on Schedule:Read",
          "[pg][workflow][schedules][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.perm_grant = false; // simulates a session lacking Schedule:Read

    auto res = h.sink.Get("/fragments/schedules");
    REQUIRE(res);
    CHECK(res->status == 403);
}

TEST_CASE("/fragments/schedules: a service-scoped token is denied even holding Schedule:Read",
          "[pg][workflow][schedules][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.perm_grant = true; // the stub perm_fn would otherwise let this through
    h.mock_token_scope_service = "printers";

    auto res = h.sink.Get("/fragments/schedules");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(res->body.find("service-scoped") != std::string::npos);

    bool saw_denied = false;
    for (const auto& c : h.audit_calls) {
        if (c.action == "schedule.list.access_denied" && c.result == "denied")
            saw_denied = true;
    }
    CHECK(saw_denied);
}

TEST_CASE("/fragments/schedules: an ordinary session with Schedule:Read reaches the list",
          "[pg][workflow][schedules][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.perm_grant = true;

    auto res = h.sink.Get("/fragments/schedules");
    REQUIRE(res);
    CHECK(res->status == 200);
    // schedule_api is nullptr in this harness — the "Not available" branch,
    // not a denial. Confirms the deny/gate above didn't also block the
    // legitimate path.
    CHECK(res->body.find("Not available") != std::string::npos);
}

// ADR-0031 WS-A4 (seventh family): before this seam, the fragment called the
// unchecked ScheduleEngine::query_schedules(), which had no way to signal a
// store FAILURE distinct from a genuinely empty table — no existing test
// harness could inject that distinction at all. FnScheduleApi (see
// test_schedule_api_double.hpp) makes it directly testable: a `list_schedules`
// std::unexpected must render a distinct degraded state, never the "No
// schedules configured" empty-state string, and must never echo the
// (internal-only) error string into the HTML.
TEST_CASE("/fragments/schedules: a store failure renders a distinct degraded state, "
          "not \"No schedules configured\"",
          "[pg][workflow][schedules][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    auto failing_api = std::make_shared<yuzu::server::test::FnScheduleApi>(
        [](const ScheduleQuery&) -> std::expected<ScheduleListResult, std::string> {
            return std::unexpected(std::string{"pool exhausted (internal, must not render)"});
        });
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                 /*with_workflow_engine=*/false, /*wire_fleet_read_fn_arg=*/true,
                 /*with_product_pack_store=*/false, /*auth_override=*/{},
                 /*fleet_read_override=*/{}, /*with_schedule_engine=*/false,
                 /*schedule_api_override=*/failing_api);
    h.perm_grant = true;

    auto res = h.sink.Get("/fragments/schedules");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("No schedules configured") == std::string::npos);
    CHECK(res->body.find("pool exhausted") == std::string::npos);
    CHECK(res->body.find("temporarily unavailable") != std::string::npos);
}

// adversarial-review-kimi pre-push round (Codex C1 / Kimi K1, cross-confirmed):
// schedule_api.hpp's own contract says "every caller (REST, MCP, and the
// fragment) must surface this [truncated], never present the capped count as
// the fleet's true total" -- the fragment shipped in the same commit that
// wrote that contract without honouring it for its own case. This proves the
// fix: a truncated result renders a partial-list notice, not a table that
// silently looks complete.
TEST_CASE("/fragments/schedules: a truncated result renders a partial-list notice",
          "[pg][workflow][schedules][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    auto truncated_api = std::make_shared<yuzu::server::test::FnScheduleApi>(
        [](const ScheduleQuery&) -> std::expected<ScheduleListResult, std::string> {
            ScheduleListResult r;
            InstructionSchedule s;
            s.id = "sched-1";
            s.name = "capped-schedule";
            s.frequency_type = "once";
            s.enabled = true;
            r.schedules.push_back(s);
            r.truncated = true;
            return r;
        });
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                 /*with_workflow_engine=*/false, /*wire_fleet_read_fn_arg=*/true,
                 /*with_product_pack_store=*/false, /*auth_override=*/{},
                 /*fleet_read_override=*/{}, /*with_schedule_engine=*/false,
                 /*schedule_api_override=*/truncated_api);
    h.perm_grant = true;

    auto res = h.sink.Get("/fragments/schedules");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("capped-schedule") != std::string::npos);
    CHECK(res->body.find("partial list") != std::string::npos);
}

// guardian-confinement-2298 PR3 §3e: POST /api/scope/estimate is auth_fn-only
// (no perm_fn at all) and probes scope_fn(expression, session->username) —
// the caller's own visible fleet, which for a service-scoped token is still
// the minter's full-CRUD-visible set. Same test shape as the schedule-list
// pair above.

TEST_CASE("POST /api/scope/estimate: a service-scoped token is denied",
          "[pg][workflow][scope][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.mock_token_scope_service = "printers";

    auto res = h.sink.Post("/api/scope/estimate", R"({"expression":"ostype == \"Windows\""})",
                           "application/json");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(res->body.find("service-scoped") != std::string::npos);
    // Header/body correlation-id parity (consistency-auditor, Gate 4): a
    // hand-built id used to land in the body only, never the header.
    auto j = nlohmann::json::parse(res->body);
    CHECK_FALSE(j["error"]["correlation_id"].get<std::string>().empty());
    CHECK(res->get_header_value("X-Correlation-Id") ==
          j["error"]["correlation_id"].get<std::string>());

    bool saw_denied = false;
    for (const auto& c : h.audit_calls) {
        if (c.action == "scope.estimate.access_denied" && c.result == "denied") {
            saw_denied = true;
            // PascalCase convention (consistency-auditor, Gate 4): was
            // "scope_expression".
            CHECK(c.target_type == "ScopeExpression");
        }
    }
    CHECK(saw_denied);
}

TEST_CASE("POST /api/scope/estimate: an ordinary session reaches the estimator",
          "[pg][workflow][scope][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);

    auto res = h.sink.Post("/api/scope/estimate", R"({"expression":"ostype == \"Windows\""})",
                           "application/json");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto body = nlohmann::json::parse(res->body);
    CHECK(body.contains("matched"));
    CHECK(body.contains("total"));

    for (const auto& c : h.audit_calls) {
        CHECK(c.action != "scope.estimate.access_denied");
    }
}

// #3503 review finding: WorkflowEngine::create_workflow()'s wrong-kind path routes through the
// shared kind_mismatch_error() helper — pinned in test_workflow_engine.cpp (ADR-0064: moved
// there since it's a store-behaviour test, and the plain YUZU_REQUIRE_PG_DB (no _TPL) this test
// used to use is reserved for migration/fresh-DB tests; ordinary store CRUD belongs on the
// PgTestTemplate-backed YUZU_REQUIRE_PG_DB_TPL, per-test migration DDL being exactly what drove
// the 2026-07-12 Windows server-suite timeout).

// ═══════════════════════════════════════════════════════════════════════════
// #4030 — REST v1 twins: /api/v1/workflows, /api/v1/workflows/{id},
// /api/v1/workflow-executions/{id}, /api/v1/schedules. Shared-builder parity
// with the legacy routes above is asserted by comparing response bodies.
// ═══════════════════════════════════════════════════════════════════════════

TEST_CASE("GET /api/v1/workflows: lists workflows via the shared builder",
          "[pg][workflow][v1][twins]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true);
    h.make_def("def-V1WF", "v1wf");
    h.make_workflow("v1-list-workflow", "def-V1WF");

    auto res = h.sink.Get("/api/v1/workflows");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto body = nlohmann::json::parse(res->body);
    REQUIRE(body.contains("data"));
    REQUIRE(body["data"].is_array());
    bool found = false;
    for (const auto& w : body["data"]) {
        REQUIRE(w.contains("id"));
        REQUIRE(w.contains("step_count"));
        if (w["name"] == "v1-list-workflow")
            found = true;
    }
    CHECK(found);
    CHECK(body["meta"]["api_version"] == "v1");
}

// ADR-0031 WS-A4 (eighth family), adversarial-review round finding: the
// pre-existing "store failure" test below guards this route only by
// SIGSEGV on a revert-to-raw-engine mutation (a null-engine deref), not by a
// clean CHECK -- this test closes that with a positive, non-crashing
// tripwire: a REAL WorkflowEngine holding a genuine workflow AND a
// DISTINGUISHING FnWorkflowApi override at once, so a revert flips this
// specific test from pass to fail cleanly, matching the sibling tests above.
TEST_CASE("GET /api/v1/workflows: answers via the WorkflowApi seam, not the raw engine, "
          "when both are wired",
          "[pg][workflow][v1][twins]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};

    Workflow seam_only;
    seam_only.id = "seam-wf-only";
    seam_only.name = "seam-double-name";
    auto seam_api = std::make_shared<yuzu::server::test::FnWorkflowApi>(
        [seam_only](const WorkflowQuery&) -> std::expected<std::vector<Workflow>, std::string> {
            return std::vector<Workflow>{seam_only};
        },
        yuzu::server::test::FnWorkflowApi::GetFn{},
        yuzu::server::test::FnWorkflowApi::GetExecutionFn{});

    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                 /*with_workflow_engine=*/true, /*wire_fleet_read_fn_arg=*/true,
                 /*with_product_pack_store=*/false, /*auth_override=*/{},
                 /*fleet_read_override=*/{}, /*with_schedule_engine=*/false,
                 /*schedule_api_override=*/{}, /*workflow_api_override=*/seam_api);
    h.make_def("def-SEAM-LIST", "seam-list");
    h.make_workflow("engine-real-name", "def-SEAM-LIST");

    auto res = h.sink.Get("/api/v1/workflows");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto body = nlohmann::json::parse(res->body);
    REQUIRE(body["data"].is_array());
    REQUIRE(body["data"].size() == 1);
    CHECK(body["data"][0]["name"] == "seam-double-name");
}

TEST_CASE("GET /api/v1/workflows/:id: full detail including yaml_source",
          "[pg][workflow][v1][twins]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true);
    h.make_def("def-V1WF2", "v1wf2");
    auto wf_id = h.make_workflow("v1-detail-workflow", "def-V1WF2");

    auto res = h.sink.Get("/api/v1/workflows/" + wf_id);
    REQUIRE(res);
    CHECK(res->status == 200);
    auto body = nlohmann::json::parse(res->body);
    CHECK(body["data"]["id"] == wf_id);
    CHECK(body["data"]["name"] == "v1-detail-workflow");
    CHECK(body["data"].contains("yaml_source"));
    REQUIRE(body["data"]["steps"].is_array());
    REQUIRE(body["data"]["steps"].size() == 1);
    CHECK(body["data"]["steps"][0]["instruction_id"] == "def-V1WF2");
}

TEST_CASE("GET /api/v1/workflows/:id: 404 for an unknown id", "[pg][workflow][v1][twins]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true);

    auto res = h.sink.Get("/api/v1/workflows/does-not-exist");
    REQUIRE(res);
    CHECK(res->status == 404);
}

// ADR-0031 WS-A4 (eighth family), adversarial-review round finding: a
// mutation run reverting this route (and get_workflow_execution below) to
// call `workflow_engine` directly passed every pre-existing test unchanged
// -- `workflow_routes.cpp` is INSPECTED-NOT-ENFORCED by
// check-seam-closure.py, so nothing else caught it. This test wires a REAL
// WorkflowEngine (so a revert-to-raw-engine still finds a live, answerable
// store at the SAME id) AND a DISTINGUISHING FnWorkflowApi override at once,
// so the two doors answer DIFFERENTLY -- a revert flips this from pass to
// fail.
TEST_CASE("GET /api/v1/workflows/:id: answers via the WorkflowApi seam, not the raw engine, "
          "even for a valid real-engine id",
          "[pg][workflow][v1][twins]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};

    // The double ignores its `id` argument and always answers with a
    // distinguishable name -- proving the response came from THIS double,
    // not the real engine below, regardless of which real id is queried.
    Workflow seam_only;
    seam_only.name = "seam-double-detail";
    auto seam_api = std::make_shared<yuzu::server::test::FnWorkflowApi>(
        yuzu::server::test::FnWorkflowApi::ListFn{},
        [seam_only](const std::string&) -> std::expected<std::optional<Workflow>, std::string> {
            return seam_only;
        },
        yuzu::server::test::FnWorkflowApi::GetExecutionFn{});

    // Built with a REAL WorkflowEngine (so a revert-to-raw-engine still finds
    // a live, answerable store at the SAME id) AND the distinguishing double
    // above, passed to the constructor directly since register_routes
    // captures workflow_api BY VALUE at construction time.
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                 /*with_workflow_engine=*/true, /*wire_fleet_read_fn_arg=*/true,
                 /*with_product_pack_store=*/false, /*auth_override=*/{},
                 /*fleet_read_override=*/{}, /*with_schedule_engine=*/false,
                 /*schedule_api_override=*/{}, /*workflow_api_override=*/seam_api);
    h.make_def("def-SEAM-WF", "seam-wf");
    auto real_id = h.make_workflow("engine-real-detail", "def-SEAM-WF");

    auto res = h.sink.Get("/api/v1/workflows/" + real_id);
    REQUIRE(res);
    CHECK(res->status == 200);
    auto body = nlohmann::json::parse(res->body);
    CHECK(body["data"]["name"] == "seam-double-detail");
}

TEST_CASE("GET /api/v1/workflows: 403 when Workflow:Read is denied", "[pg][workflow][v1][twins]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true);
    h.perm_grant = false;

    auto res = h.sink.Get("/api/v1/workflows");
    REQUIRE(res);
    CHECK(res->status == 403);
}

// ADR-0031 WS-A4 (eighth family): unlike `schedule`'s own seam, `WorkflowApi`
// already returned a checked std::expected to its pre-seam callers, so a
// real Postgres failure injection (DROP TABLE, see test_workflow_engine.cpp)
// already proved this degrade path end-to-end. FnWorkflowApi (see
// test_workflow_api_double.hpp) proves the SAME behaviour without a live
// Postgres connection — a genuine store failure must 503 via
// genericize_db_error, never leak the internal (`kDbErrorPrefix`-prefixed)
// error string, and never be presented as an empty list.
TEST_CASE("GET /api/v1/workflows: a store failure 503s via genericize_db_error, never as an "
          "empty list",
          "[pg][workflow][v1][twins]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    auto failing_api = std::make_shared<yuzu::server::test::FnWorkflowApi>(
        [](const WorkflowQuery&) -> std::expected<std::vector<Workflow>, std::string> {
            return std::unexpected(std::string(yuzu::server::kDbErrorPrefix) +
                                   "pool exhausted (internal, must not render)");
        },
        yuzu::server::test::FnWorkflowApi::GetFn{},
        yuzu::server::test::FnWorkflowApi::GetExecutionFn{});
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                 /*with_workflow_engine=*/false, /*wire_fleet_read_fn_arg=*/true,
                 /*with_product_pack_store=*/false, /*auth_override=*/{},
                 /*fleet_read_override=*/{}, /*with_schedule_engine=*/false,
                 /*schedule_api_override=*/{}, /*workflow_api_override=*/failing_api);
    h.perm_grant = true;

    auto res = h.sink.Get("/api/v1/workflows");
    REQUIRE(res);
    CHECK(res->status == 503);
    auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["retry_after_ms"] == 5000);
    CHECK(body["error"]["message"].get<std::string>().find("pool exhausted") == std::string::npos);
}

TEST_CASE("GET /api/v1/workflow-executions/:id: confines agent_ids to the caller's fleet-read "
          "scope (#4030 scoping decision)",
          "[pg][workflow][v1][twins][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true);
    h.make_def("def-V1WFX", "v1wfx");
    auto wf_id = h.make_workflow("v1-exec-workflow", "def-V1WFX");
    h.dispatch_cmd_override = "cmd-v1wfx";
    h.dispatch_sent_override = 1;

    auto exec_res = h.sink.Post("/api/workflows/" + wf_id + "/execute",
                                R"({"agent_ids":["agent-A","agent-B"]})");
    REQUIRE(exec_res);
    REQUIRE(exec_res->status == 202);
    auto exec_body = nlohmann::json::parse(exec_res->body);
    auto exec_id = exec_body["execution_id"].get<std::string>();

    // Confine the caller to agent-A only.
    h.fleet_read_scope = yuzu::server::authz::VisibleSet{std::unordered_set<std::string>{"agent-A"}};

    auto res = h.sink.Get("/api/v1/workflow-executions/" + exec_id);
    REQUIRE(res);
    CHECK(res->status == 200);
    auto body = nlohmann::json::parse(res->body);
    CHECK(body["data"]["id"] == exec_id);
    REQUIRE(body["data"]["agent_ids"].is_array());
    std::vector<std::string> ids;
    for (const auto& a : body["data"]["agent_ids"])
        ids.push_back(a.get<std::string>());
    CHECK(std::find(ids.begin(), ids.end(), "agent-A") != ids.end());
    CHECK(std::find(ids.begin(), ids.end(), "agent-B") == ids.end());

    // #4030 Gate 8 fix: `agents_reached` is the raw fleet-wide dispatch
    // count for the step's FULL target-agent list, not the confined
    // caller's visible subset (agent-A only, 1 of 2 targets) -- must be
    // stripped, not emitted verbatim (would disclose the true out-of-scope
    // agent count by simple arithmetic).
    REQUIRE(body["data"]["steps"].is_array());
    REQUIRE(body["data"]["steps"].size() == 1);
    CHECK_FALSE(body["data"]["steps"][0]["result"].contains("agents_reached"));

    // #4030: audited (workflow_execution.detail.fetch) — operator-supplied
    // step parameters/output are worth the same posture as instruction
    // executions.
    bool audited_success = false;
    for (const auto& c : h.audit_calls) {
        if (c.action == "workflow_execution.detail.fetch" && c.target_id == exec_id &&
            c.result == "success")
            audited_success = true;
    }
    CHECK(audited_success);
}

// ADR-0031 WS-A4 (eighth family), adversarial-review round finding: same
// mutation-testing shape as the sibling test on GET /api/v1/workflows/:id
// above -- wires a REAL WorkflowEngine holding a genuine execution AND a
// DISTINGUISHING FnWorkflowApi override at the same id, so a revert of this
// route to call `workflow_engine` directly flips the test from pass to fail.
TEST_CASE("GET /api/v1/workflow-executions/:id: answers via the WorkflowApi seam, not the "
          "raw engine, even for a valid real-engine id",
          "[pg][workflow][v1][twins]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};

    // Ignores its `id` argument; unconfined (nullopt scope in the test) so
    // its empty agent_ids_json still passes workflow_execution_visible().
    WorkflowExecution seam_only;
    seam_only.status = "seam-double-status";
    seam_only.agent_ids_json = "[]";
    auto seam_api = std::make_shared<yuzu::server::test::FnWorkflowApi>(
        yuzu::server::test::FnWorkflowApi::ListFn{},
        yuzu::server::test::FnWorkflowApi::GetFn{},
        [seam_only](const std::string&)
            -> std::expected<std::optional<WorkflowExecution>, std::string> {
            return seam_only;
        });

    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                 /*with_workflow_engine=*/true, /*wire_fleet_read_fn_arg=*/true,
                 /*with_product_pack_store=*/false, /*auth_override=*/{},
                 /*fleet_read_override=*/{}, /*with_schedule_engine=*/false,
                 /*schedule_api_override=*/{}, /*workflow_api_override=*/seam_api);
    h.make_def("def-SEAM-WFX", "seam-wfx");
    auto wf_id = h.make_workflow("engine-real-exec-workflow", "def-SEAM-WFX");
    auto dispatch_fn = [](const std::string&, const std::string&,
                          const std::string&) -> std::expected<std::string, std::string> {
        return std::string(R"({"status":"dispatched","command_id":"cmd-seam-wfx"})");
    };
    auto real_exec_id = h.workflows->execute(wf_id, {"agent-Q"}, dispatch_fn);
    REQUIRE(real_exec_id.has_value());

    auto res = h.sink.Get("/api/v1/workflow-executions/" + *real_exec_id);
    REQUIRE(res);
    CHECK(res->status == 200);
    auto body = nlohmann::json::parse(res->body);
    CHECK(body["data"]["status"] == "seam-double-status");
}

TEST_CASE("GET /api/v1/workflow-executions/:id: zero-overlap confined caller "
          "gets the same not-found body as a nonexistent id (#4030 Gate 8 fix)",
          "[pg][workflow][v1][twins][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true);
    h.make_def("def-V1WFX0", "v1wfx0");
    auto wf_id = h.make_workflow("v1-exec-workflow-zero", "def-V1WFX0");
    h.dispatch_cmd_override = "cmd-v1wfx0";
    h.dispatch_sent_override = 1;

    auto exec_res = h.sink.Post("/api/workflows/" + wf_id + "/execute",
                                R"({"agent_ids":["agent-A"]})");
    REQUIRE(exec_res);
    REQUIRE(exec_res->status == 202);
    auto exec_body = nlohmann::json::parse(exec_res->body);
    auto exec_id = exec_body["execution_id"].get<std::string>();

    // Confine the caller to agent-Z -- disjoint from the execution's only
    // target agent (agent-A).
    h.fleet_read_scope = yuzu::server::authz::VisibleSet{std::unordered_set<std::string>{"agent-Z"}};

    auto invisible = h.sink.Get("/api/v1/workflow-executions/" + exec_id);
    auto missing = h.sink.Get("/api/v1/workflow-executions/wfexec-does-not-exist-at-all");
    REQUIRE(invisible);
    REQUIRE(missing);
    // PRE-fix this returned 200 with the full unfiltered record (status/
    // steps/results) and an empty agent_ids array as the only outward sign
    // of "confinement" (security-guardian, Gate 2 HIGH).
    CHECK(invisible->status == 404);
    CHECK(missing->status == 404);
    // Byte-identical EXCEPT correlation_id (freshly minted per call, per
    // rest_a4_envelope.hpp -- no code path echoes an incoming request's own
    // X-Correlation-Id header, confirmed by grep) -- anti-enumeration is
    // about the rest of the shape, not the cid (chaos-injector, chaos_test 1).
    auto invisible_json = nlohmann::json::parse(invisible->body);
    auto missing_json = nlohmann::json::parse(missing->body);
    // correlation_id lives under "error" (error_json_a4's actual shape:
    // {"error":{code,message,correlation_id,...},"meta":{...}}).
    invisible_json["error"].erase("correlation_id");
    missing_json["error"].erase("correlation_id");
    CHECK(invisible_json == missing_json);

    // Denied distinctly from success -- never folded into "success" (Gate 4
    // unhappy-path finding UP-1 / chaos_test 2): no success row for this
    // exec_id, and a denied row exists.
    bool denied = false, success = false;
    for (const auto& c : h.audit_calls) {
        if (c.action != "workflow_execution.detail.fetch" || c.target_id != exec_id)
            continue;
        if (c.result == "denied")
            denied = true;
        if (c.result == "success")
            success = true;
    }
    CHECK(denied);
    CHECK_FALSE(success);
}

// Legacy sibling of the two tests above: predates "Workflow" existing as a
// cataloged RBAC securable at all (this PR's own rbac_store.cpp seeding
// commit is what makes it reachable to confined, non-admin roles for the
// first time, security-guardian Gate 2 finding #2) and, unlike the v1 twin,
// had NO scope filtering whatsoever before this fix -- not even the
// field-level agent_ids redaction.
TEST_CASE("GET /api/workflow-executions/:id (legacy): zero-overlap confined "
          "caller gets the same 404 as a nonexistent id (#4030 Gate 8 fix)",
          "[pg][workflow][legacy][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true);
    h.make_def("def-LEGWFX0", "legwfx0");
    auto wf_id = h.make_workflow("legacy-exec-workflow-zero", "def-LEGWFX0");
    h.dispatch_cmd_override = "cmd-legwfx0";
    h.dispatch_sent_override = 1;

    auto exec_res = h.sink.Post("/api/workflows/" + wf_id + "/execute",
                                R"({"agent_ids":["agent-A"]})");
    REQUIRE(exec_res);
    REQUIRE(exec_res->status == 202);
    auto exec_body = nlohmann::json::parse(exec_res->body);
    auto exec_id = exec_body["execution_id"].get<std::string>();

    h.fleet_read_scope = yuzu::server::authz::VisibleSet{std::unordered_set<std::string>{"agent-Z"}};

    auto invisible = h.sink.Get("/api/workflow-executions/" + exec_id);
    auto missing = h.sink.Get("/api/workflow-executions/wfexec-does-not-exist-at-all");
    REQUIRE(invisible);
    REQUIRE(missing);
    // PRE-fix this returned 200 with the FULL unfiltered record AND the
    // full, unfiltered agent_ids array (this route did not even do the
    // v1 twin's field-level filtering) -- the worst case of the Gate 2
    // finding.
    CHECK(invisible->status == 404);
    CHECK(missing->status == 404);
    // The legacy route's not-found body is a static literal string (no
    // correlation_id or other per-call-varying field) -- true byte
    // equality is directly assertable here, unlike the v1/A4 sibling.
    CHECK(invisible->body == missing->body);
}

TEST_CASE("GET /api/workflow-executions/:id (legacy): malformed result_json "
          "does not leak the <discarded> sentinel into the response body "
          "(#4030 Gate 8 fix)",
          "[pg][workflow][legacy]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true);
    h.make_def("def-LEGWFXM", "legwfxm");
    auto wf_id = h.make_workflow("legacy-exec-workflow-malformed", "def-LEGWFXM");
    h.dispatch_cmd_override = "cmd-legwfxm";
    h.dispatch_sent_override = 1;

    auto exec_res = h.sink.Post("/api/workflows/" + wf_id + "/execute",
                                R"({"agent_ids":["agent-A"]})");
    REQUIRE(exec_res);
    REQUIRE(exec_res->status == 202);
    auto exec_body = nlohmann::json::parse(exec_res->body);
    auto exec_id = exec_body["execution_id"].get<std::string>();

    // Corrupt the stored result_json from a second connection -- simulates
    // a legacy/pre-migration row or a partial write, not something the
    // live dispatch path can itself produce (Gate 4 unhappy-path finding
    // UP-2's reachability caveat).
    {
        PgConn saboteur{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(saboteur.get()) == CONNECTION_OK);
        std::string sql =
            "UPDATE workflow_engine.workflow_step_results SET result_json = 'not json{{{' "
            "WHERE execution_id = '" +
            exec_id + "'";
        PgResult upd{PQexec(saboteur.get(), sql.c_str())};
        REQUIRE(upd.ok());
    }

    auto res = h.sink.Get("/api/workflow-executions/" + exec_id);
    REQUIRE(res);
    CHECK(res->status == 200);
    // The literal defect this test pins: an un-guarded
    // nlohmann::json::parse(..., false) embeds the discarded sentinel as
    // literal, invalid-JSON text when dump()'d.
    CHECK(res->body.find("<discarded>") == std::string::npos);
    auto parsed = nlohmann::json::parse(res->body, nullptr, /*allow_exceptions=*/false);
    CHECK_FALSE(parsed.is_discarded());
    REQUIRE(parsed.contains("steps"));
    REQUIRE(parsed["steps"].is_array());
    REQUIRE(parsed["steps"].size() == 1);
    CHECK(parsed["steps"][0]["result"].is_null());
}

TEST_CASE("GET /api/workflow-executions/:id: a stored result_json nested past the depth guard "
          "is excluded, never dumped raw (#2437-class)",
          "[pg][workflow][legacy][security]") {
    // Same setup as the malformed-JSON corruption test above, but the row is
    // STRUCTURALLY VALID JSON that nests past kMcpMaxJsonDepth - not what
    // json::parse(..., false) rejects, but what nlohmann::json::dump() would
    // SIGSEGV on. WorkflowEngine's own write-side guard (workflow_engine.cpp)
    // closes the live dispatch path; this proves the matching read-side guard
    // in confined_workflow_step_result_json closes the row-predates-the-fix /
    // direct-DB-write case too.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true);
    h.make_def("def-DEPTHWFXM", "depthwfxm");
    auto wf_id = h.make_workflow("legacy-exec-workflow-depth-poisoned", "def-DEPTHWFXM");
    h.dispatch_cmd_override = "cmd-depthwfxm";
    h.dispatch_sent_override = 1;

    auto exec_res = h.sink.Post("/api/workflows/" + wf_id + "/execute",
                                R"({"agent_ids":["agent-A"]})");
    REQUIRE(exec_res);
    REQUIRE(exec_res->status == 202);
    auto exec_body = nlohmann::json::parse(exec_res->body);
    auto exec_id = exec_body["execution_id"].get<std::string>();

    // Reachability-proxy depth (35 > kMcpMaxJsonDepth's 32) - never the real
    // ~100,000-level attack depth in a test.
    const std::string poisoned = std::string(35, '[') + std::string(35, ']');
    REQUIRE_FALSE(yuzu::server::mcp::json_exceeds_depth(poisoned, 40)); // sanity: valid JSON
    REQUIRE(yuzu::server::mcp::json_exceeds_depth(poisoned, yuzu::server::mcp::kMcpMaxJsonDepth));
    {
        PgConn saboteur{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(saboteur.get()) == CONNECTION_OK);
        std::string sql = "UPDATE workflow_engine.workflow_step_results SET result_json = '" +
                          poisoned + "' WHERE execution_id = '" + exec_id + "'";
        PgResult upd{PQexec(saboteur.get(), sql.c_str())};
        REQUIRE(upd.ok());
    }

    auto res = h.sink.Get("/api/workflow-executions/" + exec_id);
    REQUIRE(res); // no crash
    CHECK(res->status == 200);
    auto parsed = nlohmann::json::parse(res->body, nullptr, /*allow_exceptions=*/false);
    CHECK_FALSE(parsed.is_discarded());
    REQUIRE(parsed.contains("steps"));
    REQUIRE(parsed["steps"].is_array());
    REQUIRE(parsed["steps"].size() == 1);
    // Excluded as the fixed safe placeholder, never the poisoned tree itself.
    CHECK(parsed["steps"][0]["result"]["error"] ==
          "stored result exceeded maximum JSON nesting depth");
}

TEST_CASE("GET /api/v1/workflow-executions/:id: 403 when fleet_read_fn denies",
          "[pg][workflow][v1][twins][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true);
    h.fleet_read_grant = false;

    auto res = h.sink.Get("/api/v1/workflow-executions/anything");
    REQUIRE(res);
    CHECK(res->status == 403);
}

TEST_CASE("GET /api/v1/schedules: reaches the same two-stage gate as the fragment twin",
          "[pg][workflow][v1][twins][schedules]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.perm_grant = true;

    auto res = h.sink.Get("/api/v1/schedules");
    REQUIRE(res);
    // schedule_api is nullptr in this harness (matches the fragment twin's
    // own "Not available" test above) — 503, not a denial.
    CHECK(res->status == 503);
}

TEST_CASE("GET /api/v1/schedules: a service-scoped token is denied the fleet-wide list",
          "[pg][workflow][v1][twins][schedules][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.mock_token_scope_service = "svc-a";

    auto res = h.sink.Get("/api/v1/schedules");
    REQUIRE(res);
    CHECK(res->status == 403);
}

// #2146 A2-R1: definition_id/enabled_only query params, threaded into the
// same ScheduleQuery the legacy GET /api/schedules route already populates.
// Real ScheduleEngine (with_schedule_engine=true) so the filters are proven
// to actually narrow the result set, not just be accepted and ignored.

TEST_CASE("GET /api/v1/schedules: definition_id narrows the result set",
          "[pg][workflow][v1][twins][schedules]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/false, /*wire_fleet_read_fn_arg=*/true,
                  /*with_product_pack_store=*/false, /*auth_override=*/{},
                  /*fleet_read_override=*/{}, /*with_schedule_engine=*/true);
    h.perm_grant = true;

    InstructionSchedule matching;
    matching.name = "sched-match";
    matching.definition_id = "def-2146-a2r1";
    matching.frequency_type = "once";
    matching.created_by = "admin";
    auto matching_id = h.schedule_engine->create_schedule(matching);
    REQUIRE(matching_id.has_value());

    InstructionSchedule other;
    other.name = "sched-other";
    other.definition_id = "def-2146-other";
    other.frequency_type = "once";
    other.created_by = "admin";
    auto other_id = h.schedule_engine->create_schedule(other);
    REQUIRE(other_id.has_value());

    auto res = h.sink.Get("/api/v1/schedules?definition_id=def-2146-a2r1");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto body = nlohmann::json::parse(res->body);
    REQUIRE(body["data"].is_array());
    bool found_matching = false, found_other = false;
    for (const auto& row : body["data"]) {
        if (row["id"] == *matching_id)
            found_matching = true;
        if (row["id"] == *other_id)
            found_other = true;
    }
    CHECK(found_matching);
    CHECK_FALSE(found_other);
}

TEST_CASE("GET /api/v1/schedules: enabled_only narrows the result set",
          "[pg][workflow][v1][twins][schedules]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/false, /*wire_fleet_read_fn_arg=*/true,
                  /*with_product_pack_store=*/false, /*auth_override=*/{},
                  /*fleet_read_override=*/{}, /*with_schedule_engine=*/true);
    h.perm_grant = true;

    InstructionSchedule enabled_sched;
    enabled_sched.name = "sched-enabled";
    enabled_sched.definition_id = "def-2146-enabled";
    enabled_sched.frequency_type = "once";
    enabled_sched.enabled = true;
    enabled_sched.created_by = "admin";
    auto enabled_id = h.schedule_engine->create_schedule(enabled_sched);
    REQUIRE(enabled_id.has_value());

    InstructionSchedule disabled_sched;
    disabled_sched.name = "sched-disabled";
    disabled_sched.definition_id = "def-2146-disabled";
    disabled_sched.frequency_type = "once";
    disabled_sched.enabled = false;
    disabled_sched.created_by = "admin";
    auto disabled_id = h.schedule_engine->create_schedule(disabled_sched);
    REQUIRE(disabled_id.has_value());

    auto res = h.sink.Get("/api/v1/schedules?enabled_only=true");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto body = nlohmann::json::parse(res->body);
    REQUIRE(body["data"].is_array());
    bool found_enabled = false, found_disabled = false;
    for (const auto& row : body["data"]) {
        if (row["id"] == *enabled_id)
            found_enabled = true;
        if (row["id"] == *disabled_id)
            found_disabled = true;
    }
    CHECK(found_enabled);
    CHECK_FALSE(found_disabled);
}

// gov docs-writer/cpp-expert fix round: enabled_only=false must NOT behave
// like enabled_only=true (the #4034-class presence-only defect). No prior
// test exercised this value on either surface, so the initial parse's
// `if (req.has_param("enabled_only")) q.enabled_only = true;` bug (any
// presence, regardless of value, filtered to enabled-only) would have shipped
// silently.
TEST_CASE("GET /api/v1/schedules: enabled_only=false does NOT filter to enabled-only "
          "(presence-only defect regression)",
          "[pg][workflow][v1][twins][schedules]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/false, /*wire_fleet_read_fn_arg=*/true,
                  /*with_product_pack_store=*/false, /*auth_override=*/{},
                  /*fleet_read_override=*/{}, /*with_schedule_engine=*/true);
    h.perm_grant = true;

    InstructionSchedule enabled_sched;
    enabled_sched.name = "sched-enabled-2";
    enabled_sched.definition_id = "def-2146-enabled-2";
    enabled_sched.frequency_type = "once";
    enabled_sched.enabled = true;
    enabled_sched.created_by = "admin";
    auto enabled_id = h.schedule_engine->create_schedule(enabled_sched);
    REQUIRE(enabled_id.has_value());

    InstructionSchedule disabled_sched;
    disabled_sched.name = "sched-disabled-2";
    disabled_sched.definition_id = "def-2146-disabled-2";
    disabled_sched.frequency_type = "once";
    disabled_sched.enabled = false;
    disabled_sched.created_by = "admin";
    auto disabled_id = h.schedule_engine->create_schedule(disabled_sched);
    REQUIRE(disabled_id.has_value());

    auto res = h.sink.Get("/api/v1/schedules?enabled_only=false");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto body = nlohmann::json::parse(res->body);
    REQUIRE(body["data"].is_array());
    bool found_enabled = false, found_disabled = false;
    for (const auto& row : body["data"]) {
        if (row["id"] == *enabled_id)
            found_enabled = true;
        if (row["id"] == *disabled_id)
            found_disabled = true;
    }
    CHECK(found_enabled);
    CHECK(found_disabled); // must NOT be filtered out by enabled_only=false
}

TEST_CASE("GET /api/v1/schedules: an unrecognized enabled_only value answers 400",
          "[pg][workflow][v1][twins][schedules]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/false, /*wire_fleet_read_fn_arg=*/true,
                  /*with_product_pack_store=*/false, /*auth_override=*/{},
                  /*fleet_read_override=*/{}, /*with_schedule_engine=*/true);
    h.perm_grant = true;

    auto res = h.sink.Get("/api/v1/schedules?enabled_only=maybe");
    REQUIRE(res);
    CHECK(res->status == 400);
}

// #4644: the workflow list routes read `limit` strictly.
TEST_CASE("GET /api/workflows and /api/v1/workflows: a trailing-garbage or overflowing limit is "
          "a 400 not its numeric prefix",
          "[pg][workflow][list]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true);
    for (const char* route : {"/api/workflows", "/api/v1/workflows"}) {
        for (const char* bad : {"limit=100abc", "limit=1e3", "limit=0x10", "limit=4294967296"}) {
            INFO(route << "?" << bad);
            auto res = h.sink.Get(std::string(route) + "?" + bad);
            REQUIRE(res);
            CHECK(res->status == 400);
        }
    }
}

// The legacy product-pack list reads `limit` strictly too (a malformed value used to be its numeric
// prefix). It answers 503 before the parse when no pack store is wired, so wire one.
TEST_CASE("GET /api/product-packs: a trailing-garbage or overflowing limit is a 400 a clean one "
          "is served",
          "[pg][workflow][list][product_pack]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true, /*wire_fleet_read_fn_arg=*/true,
                  /*with_product_pack_store=*/true);
    for (const char* bad : {"limit=100abc", "limit=1e3", "limit=0x10", "limit=", "limit=4294967296"}) {
        INFO(bad);
        auto res = h.sink.Get(std::string("/api/product-packs?") + bad);
        REQUIRE(res);
        CHECK(res->status == 400);
    }
    for (const char* ok : {"limit=10", "limit=007", ""}) {
        INFO(ok);
        auto res = h.sink.Get(std::string("/api/product-packs?") + ok);
        REQUIRE(res);
        CHECK(res->status == 200);
    }
}

TEST_CASE("instruction execute: a cookie-session dispatch that is cross-site or header-less is "
          "refused with 403 before anything is dispatched",
          "[pg][workflow][executions][execute][csrf]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-CSRF", "CSRF");
    const std::unordered_map<std::string, std::string> hostile[] = {
        {{"Host", "yuzu.test"}, {"Origin", "https://evil.test"}},
        {{"Host", "yuzu.test"}}, // neither Origin nor Referer
    };
    for (const auto& hdrs : hostile) {
        h.sink.default_headers = hdrs;
        auto res = h.sink.Post("/api/instructions/def-CSRF/execute", R"({"agent_ids":["agent-1"]})");
        REQUIRE(res);
        CHECK(res->status == 403);
    }
    // ... and the same-site request is not refused for that reason.
    h.sink.default_headers = {{"Host", "yuzu.test"}, {"Origin", "https://yuzu.test"}};
    auto ok = h.sink.Post("/api/instructions/def-CSRF/execute", R"({"agent_ids":["agent-1"]})");
    REQUIRE(ok);
    CHECK(ok->status != 403);
}

// ═══════════════════════════════════════════════════════════════════════════
// M2-2: DELETE /api/product-packs/{id} asks the shared definition-referrer lookup about every
// InstructionDefinition item BEFORE it deletes anything. Real stores behind the lookup; the route
// is reached through the real install/uninstall callbacks.
// ═══════════════════════════════════════════════════════════════════════════

namespace {

/// The real referrer lookup over `schedules`, the workflow engine `wf` points at (the harness
/// creates its own, so the pointer is read per call, after the harness exists) and `policies`,
/// with BOTH call forms forwarded: the pack uninstall asks `lookup_many`, which a plain
/// single-id wrapper would answer by looping over the one-id form and so never reach the batched
/// SQL these tests are meant to guard.
yuzu::server::DefinitionReferrersFn real_referrers(ScheduleEngine& schedules, WorkflowEngine*& wf,
                                                   PolicyStore& policies) {
    using yuzu::server::DefinitionReferrerExclusions;
    using yuzu::server::DefinitionReferrersFn;
    return DefinitionReferrersFn::with_batch(
        DefinitionReferrersFn{[&](const std::string& id, const DefinitionReferrerExclusions& ex) {
            return yuzu::server::make_definition_referrers_fn(&schedules, wf, &policies)(id, ex);
        }},
        [&](const std::vector<std::string>& ids, const DefinitionReferrerExclusions& ex,
            std::size_t limit) {
            return yuzu::server::make_definition_referrers_fn(&schedules, wf, &policies)
                .lookup_many(ids, ex, limit);
        });
}

} // namespace

namespace {

constexpr const char* kPackWithDefinition = "apiVersion: yuzu.io/v1alpha1\n"
                                            "kind: ProductPack\n"
                                            "name: pack-with-definition\n"
                                            "version: 1.0.0\n"
                                            "description: pack containing one definition\n"
                                            "---\n"
                                            "apiVersion: yuzu.io/v1alpha1\n"
                                            "kind: InstructionDefinition\n"
                                            "name: pack-definition\n"
                                            "plugin: os_info\n"
                                            "action: os_name\n";

/// The one InstructionDefinition item id of an installed pack.
std::string pack_definition_id(ProductPackStore& packs, const std::string& pack_id) {
    auto pack = packs.get(pack_id);
    REQUIRE(pack.has_value());
    REQUIRE(pack->has_value());
    for (const auto& item : (*pack)->items)
        if (item.kind == "InstructionDefinition")
            return item.item_id;
    FAIL("pack has no InstructionDefinition item");
    return {};
}

InstructionSchedule schedule_naming(const std::string& definition_id) {
    InstructionSchedule sched;
    sched.name = "nightly";
    sched.definition_id = definition_id;
    sched.frequency_type = "interval";
    sched.interval_minutes = 60;
    sched.scope_expression = "ostype = 'linux'";
    sched.created_by = "alice";
    return sched;
}

} // namespace

// Turns red if the referrer block in the DELETE /api/product-packs/{id} handler is removed: the
// uninstall would then delete the definition under the schedule and answer 200.
TEST_CASE("M2-2: uninstalling a pack whose definition a schedule names is refused 409 and deletes "
          "nothing and audits it; removing the schedule lets it through",
          "[pg][workflow][product_pack]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ScheduleEngine schedules{pool};
    WorkflowEngine other_workflows{pool};
    PolicyStore policies{pool};
    REQUIRE(schedules.is_open());
    REQUIRE(policies.is_open());
    ExecHarness h(pool, true, nullptr, true, /*with_workflow_engine=*/true, true,
                  /*with_product_pack_store=*/true, {}, {}, false, {}, {}, {}, {},
                  yuzu::server::make_definition_referrers_fn(&schedules, &other_workflows,
                                                             &policies));

    auto install = h.sink.Post("/api/product-packs", kPackWithDefinition, "text/x-yaml");
    REQUIRE(install);
    REQUIRE(install->status == 201);
    const auto pack_id = nlohmann::json::parse(install->body).at("id").get<std::string>();
    const auto def_id = pack_definition_id(*h.product_pack_store, pack_id);
    auto sid = schedules.create_schedule(schedule_naming(def_id));
    REQUIRE(sid.has_value());
    h.audit_calls.clear();

    auto del = h.sink.Delete("/api/product-packs/" + pack_id);
    REQUIRE(del);
    CHECK(del->status == 409);
    const auto msg = nlohmann::json::parse(del->body).at("error").at("message").get<std::string>();
    CHECK(msg.find("schedule " + *sid) != std::string::npos);
    CHECK(msg.find("pack was NOT uninstalled") != std::string::npos);
    // Nothing was deleted: the pack row and the definition are both still there.
    auto still_pack = h.product_pack_store->get(pack_id);
    REQUIRE(still_pack.has_value());
    CHECK(still_pack->has_value());
    auto still_def = h.instructions->get_definition(def_id);
    REQUIRE(still_def.has_value());
    CHECK(still_def->has_value());
    REQUIRE(h.audit_calls.size() == 1);
    CHECK(h.audit_calls[0].action == "product_pack.uninstall");
    CHECK(h.audit_calls[0].result == "denied");
    CHECK(h.audit_calls[0].detail == "referenced");

    REQUIRE(schedules.delete_schedule(*sid, "alice"));
    auto ok = h.sink.Delete("/api/product-packs/" + pack_id);
    REQUIRE(ok);
    CHECK(ok->status == 200);
    auto gone = h.instructions->get_definition(def_id);
    REQUIRE(gone.has_value());
    CHECK_FALSE(gone->has_value());
}

// The pack's OWN workflow that names the pack's own definition does not block: both go in the
// same uninstall (otherwise such a pack could never be removed). A workflow outside the pack that
// names the same definition does block. Turns red if the own-item exclusion is dropped (the first
// half) or widened to every workflow (the second).
TEST_CASE("M2-2: a pack's own workflow referencing its own definition does not block the "
          "uninstall; a foreign workflow referencing it does",
          "[pg][workflow][product_pack]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ScheduleEngine schedules{pool};
    PolicyStore policies{pool};
    REQUIRE(schedules.is_open());
    REQUIRE(policies.is_open());
    // The harness's own WorkflowEngine is the one the pack installs into and the referrer lookup reads.
    WorkflowEngine* wf_for_lookup = nullptr;
    auto lookup = real_referrers(schedules, wf_for_lookup, policies);
    ExecHarness h(pool, true, nullptr, true, /*with_workflow_engine=*/true, true,
                  /*with_product_pack_store=*/true, {}, {}, false, {}, {}, {}, {}, lookup);
    wf_for_lookup = h.workflows.get();

    // Install through the store with callbacks that wire the workflow to the freshly created
    // definition id (a bundle cannot know it in advance).
    std::string def_id;
    auto install_fn = [&](const std::string& kind,
                          const std::string& yaml) -> std::expected<std::string, std::string> {
        if (kind == "InstructionDefinition") {
            InstructionDefinition d;
            d.name = "own-def";
            d.type = "question";
            d.plugin = "os_info";
            d.action = "os_name";
            auto id = h.instructions->create_definition(d);
            if (id)
                def_id = *id;
            return id;
        }
        (void)yaml;
        return h.workflows->create_workflow("apiVersion: yuzu.io/v1alpha1\nkind: Workflow\n"
                                            "metadata:\n  displayName: own-wf\nspec:\n  steps:\n"
                                            "    - instruction: " + def_id + "\n");
    };
    const std::string bundle = "apiVersion: yuzu.io/v1alpha1\nkind: ProductPack\n"
                               "name: self-contained\nversion: 1.0.0\ndescription: d\n---\n"
                               "apiVersion: yuzu.io/v1alpha1\nkind: InstructionDefinition\n"
                               "name: own-def\n---\n"
                               "apiVersion: yuzu.io/v1alpha1\nkind: Workflow\nname: own-wf\n";
    auto installed = h.product_pack_store->install(bundle, install_fn);
    REQUIRE(installed.has_value());
    const auto pack_id = *installed;
    REQUIRE_FALSE(def_id.empty());

    // A workflow that is NOT a pack item names the same definition.
    auto foreign = h.workflows->create_workflow(
        "apiVersion: yuzu.io/v1alpha1\nkind: Workflow\nmetadata:\n  displayName: foreign-wf\n"
        "spec:\n  steps:\n    - instruction: " + def_id + "\n");
    REQUIRE(foreign.has_value());
    h.audit_calls.clear();

    auto blocked = h.sink.Delete("/api/product-packs/" + pack_id);
    REQUIRE(blocked);
    CHECK(blocked->status == 409);
    const auto msg = nlohmann::json::parse(blocked->body).at("error").at("message").get<std::string>();
    CHECK(msg.find("workflow " + *foreign) != std::string::npos);
    CHECK(msg.find("1 item still uses one of its definitions") != std::string::npos); // the pack's own workflow is excluded
    CHECK(msg.find("then retry the uninstall") != std::string::npos);
    auto still = h.product_pack_store->get(pack_id);
    REQUIRE(still.has_value());
    CHECK(still->has_value());

    REQUIRE(h.workflows->delete_workflow(*foreign).has_value());
    auto ok = h.sink.Delete("/api/product-packs/" + pack_id);
    REQUIRE(ok);
    CHECK(ok->status == 200);
}

namespace {

/// A bundle of one InstructionDefinition, `workflows` Workflow documents and `fragments`
/// PolicyFragment documents, plus the install callback that creates the definition first and then
/// wires every workflow and fragment to its (server-assigned) id, so each of the pack's own items
/// names the pack's own definition.
struct OwnItemsBundle {
    std::string yaml;
    std::string def_id;
    std::vector<std::string> fragment_ids;
};

OwnItemsBundle own_items_bundle(int workflows, int fragments) {
    OwnItemsBundle b;
    b.yaml = "apiVersion: yuzu.io/v1alpha1\nkind: ProductPack\nname: own-items\nversion: 1.0.0\n"
             "description: d\n---\napiVersion: yuzu.io/v1alpha1\nkind: InstructionDefinition\n"
             "name: own-def\n";
    for (int i = 0; i < workflows; ++i)
        b.yaml += "---\napiVersion: yuzu.io/v1alpha1\nkind: Workflow\nname: own-wf-" +
                  std::to_string(i) + "\n";
    for (int i = 0; i < fragments; ++i)
        b.yaml += "---\napiVersion: yuzu.io/v1alpha1\nkind: PolicyFragment\nname: own-frag-" +
                  std::to_string(i) + "\n";
    return b;
}

std::string workflow_naming(const std::string& definition_id, const std::string& name) {
    return "apiVersion: yuzu.io/v1alpha1\nkind: Workflow\nmetadata:\n  displayName: " + name +
           "\nspec:\n  steps:\n    - instruction: " + definition_id + "\n";
}

std::string fragment_naming(const std::string& definition_id, const std::string& id) {
    return "apiVersion: yuzu.io/v1alpha1\nkind: PolicyFragment\nid: " + id + "\ndisplayName: " + id +
           "\nspec:\n  check:\n    instruction: " + definition_id + "\n    compliance: \"true\"\n";
}

std::string policy_using(const std::string& fragment_id) {
    return "apiVersion: yuzu.io/v1alpha1\nkind: Policy\ndisplayName: uses-" + fragment_id +
           "\ndescription: d\nfragment: " + fragment_id + "\nscope: \"tags.env == 'production'\"\n"
           "triggers:\n  - type: interval\n    interval_seconds: 300\n";
}

} // namespace

// N1-1: the pack's own workflows are left out INSIDE the capped query. A filter applied to the
// capped answer lets a pack with more own workflows than the per-source window (21 rows) fill the
// window with its own rows and hide a foreign referrer that sorts after them. Turns red if the
// route stops passing the exclusions to the lookup (or the lookup stops applying them in SQL): the
// uninstall would then answer 200 and delete the definition under the foreign workflow.
TEST_CASE("M2-2: a pack with more own workflows than the referrer window cannot hide a foreign "
          "workflow that names its definition",
          "[pg][workflow][product_pack]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ScheduleEngine schedules{pool};
    PolicyStore policies{pool};
    REQUIRE(schedules.is_open());
    REQUIRE(policies.is_open());
    WorkflowEngine* wf_for_lookup = nullptr;
    auto lookup = real_referrers(schedules, wf_for_lookup, policies);
    ExecHarness h(pool, true, nullptr, true, /*with_workflow_engine=*/true, true,
                  /*with_product_pack_store=*/true, {}, {}, false, {}, {}, {}, {}, lookup);
    wf_for_lookup = h.workflows.get();

    // One more than the kMaxReferrersListed + 1 rows the lookup asks each source for.
    constexpr int kOwn = static_cast<int>(yuzu::server::kMaxReferrersListed) + 2;
    auto bundle = own_items_bundle(kOwn, 0);
    std::string def_id;
    int made = 0;
    auto install_fn = [&](const std::string& kind,
                          const std::string&) -> std::expected<std::string, std::string> {
        if (kind == "InstructionDefinition") {
            InstructionDefinition d;
            d.name = "own-def";
            d.type = "question";
            d.plugin = "os_info";
            d.action = "os_name";
            auto id = h.instructions->create_definition(d);
            if (id)
                def_id = *id;
            return id;
        }
        return h.workflows->create_workflow(workflow_naming(def_id, "own-" + std::to_string(made++)));
    };
    auto installed = h.product_pack_store->install(bundle.yaml, install_fn);
    REQUIRE(installed.has_value());
    REQUIRE(made == kOwn);

    // The foreign workflow is created AFTER the pack's, and pushed later still, so it sorts behind
    // every own row in the lookup's `created_at ASC` order and a post-cap filter would lose it.
    auto foreign = h.workflows->create_workflow(workflow_naming(def_id, "foreign-wf"));
    REQUIRE(foreign.has_value());
    {
        pg::PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        REQUIRE(pg::exec_params(conn.get(),
                                "UPDATE workflow_engine.workflows SET created_at = created_at + "
                                "100000 WHERE id = $1",
                                std::vector<std::string>{*foreign})
                    .status() == PGRES_COMMAND_OK);
    }
    h.audit_calls.clear();

    auto blocked = h.sink.Delete("/api/product-packs/" + *installed);
    REQUIRE(blocked);
    CHECK(blocked->status == 409);
    const auto msg = nlohmann::json::parse(blocked->body).at("error").at("message").get<std::string>();
    CHECK(msg.find("workflow " + *foreign) != std::string::npos);
    CHECK(msg.find("1 item still uses one of its definitions") != std::string::npos);
    auto still_pack = h.product_pack_store->get(*installed);
    REQUIRE(still_pack.has_value());
    CHECK(still_pack->has_value());
    auto still_def = h.instructions->get_definition(def_id);
    REQUIRE(still_def.has_value());
    CHECK(still_def->has_value());
    REQUIRE(h.audit_calls.size() == 1);
    CHECK(h.audit_calls[0].result == "denied");
    CHECK(h.audit_calls[0].detail == "referenced");

    REQUIRE(h.workflows->delete_workflow(*foreign).has_value());
    auto ok = h.sink.Delete("/api/product-packs/" + *installed);
    REQUIRE(ok);
    CHECK(ok->status == 200);
}

// N1-2: PolicyStore::delete_fragment refuses a fragment a policy still uses and the uninstall
// tolerates that, so such an own fragment SURVIVES the uninstall; excluding it from the referrer
// check would delete the definition it names and leave it dangling. An own fragment no policy uses
// goes in the same uninstall and is excluded. Turns red if the own-fragment exclusion is dropped
// (the second half: 409 on a fragment that would be removed) or widened to every own fragment (the
// first half: 200 and a dangling fragment).
TEST_CASE("M2-2: a pack's own policy fragment still used by a policy blocks the uninstall; an "
          "unused one is removed with it",
          "[pg][workflow][product_pack]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ScheduleEngine schedules{pool};
    PolicyStore policies{pool};
    REQUIRE(schedules.is_open());
    REQUIRE(policies.is_open());
    WorkflowEngine* wf_for_lookup = nullptr;
    auto lookup = real_referrers(schedules, wf_for_lookup, policies);
    ExecHarness h(pool, true, nullptr, true, /*with_workflow_engine=*/true, true,
                  /*with_product_pack_store=*/true, {}, {}, false, {}, {}, {}, {}, lookup, &policies);
    wf_for_lookup = h.workflows.get();

    auto bundle = own_items_bundle(0, 1);
    std::string def_id;
    auto install_fn = [&](const std::string& kind,
                          const std::string&) -> std::expected<std::string, std::string> {
        if (kind == "InstructionDefinition") {
            InstructionDefinition d;
            d.name = "own-def";
            d.type = "question";
            d.plugin = "os_info";
            d.action = "os_name";
            auto id = h.instructions->create_definition(d);
            if (id)
                def_id = *id;
            return id;
        }
        return yuzu::test::create_fragment_for_test(policies, fragment_naming(def_id, "own-frag-used"));
    };
    auto installed = h.product_pack_store->install(bundle.yaml, install_fn);
    REQUIRE(installed.has_value());
    const std::string frag_id = "own-frag-used";
    auto policy_id = policies.create_policy(policy_using(frag_id));
    REQUIRE(policy_id.has_value());
    h.audit_calls.clear();

    auto blocked = h.sink.Delete("/api/product-packs/" + *installed);
    REQUIRE(blocked);
    CHECK(blocked->status == 409);
    const auto msg = nlohmann::json::parse(blocked->body).at("error").at("message").get<std::string>();
    CHECK(msg.find("policy fragment " + frag_id + " (used by policy " + *policy_id + " (uses-" +
                   frag_id + "))") != std::string::npos);
    CHECK(msg.find("delete that policy, then retry") != std::string::npos);
    CHECK(msg.find("then retry the uninstall") != std::string::npos);
    // Nothing was deleted: the pack, the definition and the fragment are all still there.
    auto still_pack = h.product_pack_store->get(*installed);
    REQUIRE(still_pack.has_value());
    CHECK(still_pack->has_value());
    auto still_def = h.instructions->get_definition(def_id);
    REQUIRE(still_def.has_value());
    CHECK(still_def->has_value());
    auto still_frag = policies.get_fragment(frag_id);
    REQUIRE(still_frag.has_value());
    CHECK(still_frag->has_value());
    REQUIRE(h.audit_calls.size() == 1);
    CHECK(h.audit_calls[0].result == "denied");
    CHECK(h.audit_calls[0].detail == "referenced");

    // The policy goes: the fragment is now unused, so it is the pack's own item and is removed by
    // the same uninstall together with the definition it names.
    REQUIRE(policies.delete_policy(*policy_id));
    auto ok = h.sink.Delete("/api/product-packs/" + *installed);
    REQUIRE(ok);
    CHECK(ok->status == 200);
    auto gone_frag = policies.get_fragment(frag_id);
    REQUIRE(gone_frag.has_value());
    CHECK_FALSE(gone_frag->has_value());
    auto gone_def = h.instructions->get_definition(def_id);
    REQUIRE(gone_def.has_value());
    CHECK_FALSE(gone_def->has_value());
}

namespace {

/// A pack of one InstructionDefinition and one PolicyFragment (named `fragment_id`) that names it,
/// plus, when `with_policy_item`, a Policy item that uses the fragment. Installed through the
/// store so every item is the pack's own. Fills `def_id` and `policy_id`.
std::string install_def_fragment_pack(ExecHarness& h, PolicyStore& policies,
                                      const std::string& fragment_id, bool with_policy_item,
                                      std::string& def_id, std::string& policy_id) {
    std::string yaml = own_items_bundle(0, 1).yaml;
    if (with_policy_item)
        yaml += "---\napiVersion: yuzu.io/v1alpha1\nkind: Policy\nname: own-policy\n";
    auto install_fn = [&](const std::string& kind,
                          const std::string&) -> std::expected<std::string, std::string> {
        if (kind == "InstructionDefinition") {
            InstructionDefinition d;
            d.name = "own-def";
            d.type = "question";
            d.plugin = "os_info";
            d.action = "os_name";
            auto id = h.instructions->create_definition(d);
            if (id)
                def_id = *id;
            return id;
        }
        if (kind == "PolicyFragment")
            return yuzu::test::create_fragment_for_test(policies, fragment_naming(def_id, fragment_id));
        auto pid = policies.create_policy(policy_using(fragment_id));
        if (pid)
            policy_id = *pid;
        return pid;
    };
    auto installed = h.product_pack_store->install(yaml, install_fn);
    REQUIRE(installed.has_value());
    return *installed;
}

} // namespace

// N2-3(a): the owner design call, pinned in both directions. A pack whose OWN Policy item uses its
// OWN fragment, which names its OWN definition, stays refused (409, the policy is named) until the
// operator deletes that policy; then the same uninstall goes through. Turns red if the fragment is
// excluded whenever it belongs to the pack (the first half would answer 200 and leave a dangling
// fragment) or if the policy is never named (the message check).
TEST_CASE("N2-3: a pack's own policy using its own fragment keeps the uninstall refused and names "
          "the policy until the policy is deleted",
          "[pg][workflow][product_pack]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ScheduleEngine schedules{pool};
    PolicyStore policies{pool};
    REQUIRE(schedules.is_open());
    REQUIRE(policies.is_open());
    WorkflowEngine* wf_for_lookup = nullptr;
    auto lookup = real_referrers(schedules, wf_for_lookup, policies);
    ExecHarness h(pool, true, nullptr, true, /*with_workflow_engine=*/true, true,
                  /*with_product_pack_store=*/true, {}, {}, false, {}, {}, {}, {}, lookup, &policies);
    wf_for_lookup = h.workflows.get();
    std::string def_id, policy_id;
    const std::string pack_id =
        install_def_fragment_pack(h, policies, "own-frag-pol", /*with_policy_item=*/true, def_id,
                                  policy_id);
    REQUIRE_FALSE(policy_id.empty());
    h.audit_calls.clear();

    auto blocked = h.sink.Delete("/api/product-packs/" + pack_id);
    REQUIRE(blocked);
    CHECK(blocked->status == 409);
    const auto msg = nlohmann::json::parse(blocked->body).at("error").at("message").get<std::string>();
    CHECK(msg.find("policy fragment own-frag-pol (used by policy " + policy_id +
                   " (uses-own-frag-pol))") != std::string::npos);
    CHECK(msg.find("1 item still uses one of its definitions") != std::string::npos);
    CHECK(msg.find("delete that policy, then retry") != std::string::npos);
    auto still_pack = h.product_pack_store->get(pack_id);
    REQUIRE(still_pack.has_value());
    CHECK(still_pack->has_value());
    auto still_def = h.instructions->get_definition(def_id);
    REQUIRE(still_def.has_value());
    CHECK(still_def->has_value());
    REQUIRE(h.audit_calls.size() == 1);
    CHECK(h.audit_calls[0].result == "denied");
    CHECK(h.audit_calls[0].detail == "referenced");

    REQUIRE(policies.delete_policy(policy_id));
    auto ok = h.sink.Delete("/api/product-packs/" + pack_id);
    REQUIRE(ok);
    CHECK(ok->status == 200);
    auto gone_def = h.instructions->get_definition(def_id);
    REQUIRE(gone_def.has_value());
    CHECK_FALSE(gone_def->has_value());
}

// N2-3(b): a pack that carries a definition AND an own fragment needs the policy store to tell
// whether a policy holds the fragment. With none wired the answer is a 503 (referrer_check_unwired)
// and nothing is deleted. Turns red if `!policy_store` is read as "no policy uses it".
TEST_CASE("N2-3: an unwired policy store 503s the uninstall of a pack with a definition and an own "
          "fragment and deletes nothing",
          "[pg][workflow][product_pack]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ScheduleEngine schedules{pool};
    PolicyStore policies{pool};
    REQUIRE(schedules.is_open());
    REQUIRE(policies.is_open());
    WorkflowEngine* wf_for_lookup = nullptr;
    auto lookup = real_referrers(schedules, wf_for_lookup, policies);
    // The harness gets NO policy store (the last argument), the pack's items are still created in
    // `policies` by the install callback.
    ExecHarness h(pool, true, nullptr, true, /*with_workflow_engine=*/true, true,
                  /*with_product_pack_store=*/true, {}, {}, false, {}, {}, {}, {}, lookup);
    wf_for_lookup = h.workflows.get();
    std::string def_id, policy_id;
    const std::string pack_id = install_def_fragment_pack(h, policies, "own-frag-unwired",
                                                          /*with_policy_item=*/false, def_id,
                                                          policy_id);
    h.audit_calls.clear();

    auto del = h.sink.Delete("/api/product-packs/" + pack_id);
    REQUIRE(del);
    CHECK(del->status == 503);
    CHECK(del->body.find("the pack was not uninstalled") != std::string::npos);
    // #7921: a wiring fault is not transient, so it carries no retry hint.
    CHECK(nlohmann::json::parse(del->body)["error"]["retry_after_ms"].is_null());
    REQUIRE(h.audit_calls.size() == 1);
    CHECK(h.audit_calls[0].result == "error");
    CHECK(h.audit_calls[0].detail == "referrer_check_unwired");
    auto still_pack = h.product_pack_store->get(pack_id);
    REQUIRE(still_pack.has_value());
    CHECK(still_pack->has_value());
    auto still_def = h.instructions->get_definition(def_id);
    REQUIRE(still_def.has_value());
    CHECK(still_def->has_value());
    auto still_frag = policies.get_fragment("own-frag-unwired");
    REQUIRE(still_frag.has_value());
    CHECK(still_frag->has_value());
}

// N2-3(c): a policy read that FAILS is a 503 (referrer_check_unavailable), never "no policy uses
// it". `policy_store.policies` is moved aside, so policies_using_fragments fails while the fragment
// reads the referrer lookup makes keep working. Turns red if a failed policies_using_fragments is
// read as empty.
TEST_CASE("N2-3: a failing policy read 503s the uninstall of a pack with a definition and an own "
          "fragment and deletes nothing",
          "[pg][workflow][product_pack]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ScheduleEngine schedules{pool};
    PolicyStore policies{pool};
    REQUIRE(schedules.is_open());
    REQUIRE(policies.is_open());
    WorkflowEngine* wf_for_lookup = nullptr;
    auto lookup = real_referrers(schedules, wf_for_lookup, policies);
    ExecHarness h(pool, true, nullptr, true, /*with_workflow_engine=*/true, true,
                  /*with_product_pack_store=*/true, {}, {}, false, {}, {}, {}, {}, lookup, &policies);
    wf_for_lookup = h.workflows.get();
    std::string def_id, policy_id;
    const std::string pack_id = install_def_fragment_pack(h, policies, "own-frag-broken",
                                                          /*with_policy_item=*/false, def_id,
                                                          policy_id);
    h.audit_calls.clear();

    yuzu::test::SqlFault broken(
        pool, "ALTER TABLE policy_store.policies RENAME TO policies_gone",
        "ALTER TABLE policy_store.policies_gone RENAME TO policies");
    broken.arm();
    auto del = h.sink.Delete("/api/product-packs/" + pack_id);
    broken.repair();
    REQUIRE(del);
    CHECK(del->status == 503);
    CHECK(del->body.find("the pack was not uninstalled") != std::string::npos);
    // #7921: a failed read is transient: nothing was deleted and the answer carries the hint.
    CHECK(nlohmann::json::parse(del->body)["error"]["retry_after_ms"] == 5000);
    REQUIRE(h.audit_calls.size() == 1);
    CHECK(h.audit_calls[0].result == "error");
    CHECK(h.audit_calls[0].detail == "referrer_check_unavailable");
    auto still_pack = h.product_pack_store->get(pack_id);
    REQUIRE(still_pack.has_value());
    CHECK(still_pack->has_value());
    auto still_def = h.instructions->get_definition(def_id);
    REQUIRE(still_def.has_value());
    CHECK(still_def->has_value());
    auto still_frag = policies.get_fragment("own-frag-broken");
    REQUIRE(still_frag.has_value());
    CHECK(still_frag->has_value());
}

// The JSON form of POST /api/workflows and POST /api/product-packs is `{"yaml_source": ...}`; the
// central body-cap stage does not scan these classes (their other form is raw YAML), so each handler
// bounds the JSON form at kYamlEnvelopeMaxJsonValues = 1000 counted values. A VALID JSON body with a
// padding array makes the guard the only reason for the 400 text. Turns red if either guard is
// removed (the over-budget body is then parsed and answered by the create instead).
TEST_CASE("the JSON form of a workflow and a product pack create is bounded at 1000 values",
          "[pg][workflow][product_pack]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, true, nullptr, true, /*with_workflow_engine=*/true, true,
                  /*with_product_pack_store=*/true);
    // `{`, the comma between the two fields and `[` count 3; every further `,1` adds one.
    const auto body_with = [](std::size_t counted) {
        std::string pad = "1";
        for (std::size_t i = 3; i < counted; ++i)
            pad += ",1";
        return R"({"yaml_source":"x","pad":[)" + pad + "]}";
    };
    for (const char* route : {"/api/workflows", "/api/product-packs"}) {
        INFO(route);
        auto at = h.sink.Post(route, body_with(1'000), "application/json");
        REQUIRE(at);
        CHECK(at->body.find("invalid request body") == std::string::npos); // reached the create
        auto over = h.sink.Post(route, body_with(1'001), "application/json");
        REQUIRE(over);
        CHECK(over->status == 400);
        CHECK(over->body.find("invalid request body") != std::string::npos);
    }
}

// N4-1: UP-1. PolicyStore::delete_fragment answers a bare false for a database fault as well as for
// "absent" and "a policy still uses it", and the uninstall used to read every such false as a
// tolerated not_found: it answered 200 and tombstoned the pack over a fragment that still named the
// deleted definition. The false is now read back, so a fault aborts the uninstall (the pack stays
// listed and the retry finishes it). Turns red if the read-back in make_item_delete_fn is removed.
TEST_CASE("N4-1: a failed delete of a pack's own fragment aborts the uninstall and the retry "
          "finishes it",
          "[pg][workflow][product_pack]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ScheduleEngine schedules{pool};
    PolicyStore policies{pool};
    REQUIRE(schedules.is_open());
    REQUIRE(policies.is_open());
    WorkflowEngine* wf_for_lookup = nullptr;
    auto lookup = real_referrers(schedules, wf_for_lookup, policies);
    ExecHarness h(pool, true, nullptr, true, /*with_workflow_engine=*/true, true,
                  /*with_product_pack_store=*/true, {}, {}, false, {}, {}, {}, {}, lookup, &policies);
    wf_for_lookup = h.workflows.get();
    std::string def_id, policy_id;
    const std::string pack_id = install_def_fragment_pack(h, policies, "own-frag-lost",
                                                          /*with_policy_item=*/false, def_id,
                                                          policy_id);
    h.audit_calls.clear();

    yuzu::test::WriteFault fault(pool, "policy_store.policy_fragments", "n41");
    fault.arm();
    auto failed = h.sink.Delete("/api/product-packs/" + pack_id);
    fault.repair();
    REQUIRE(failed);
    CHECK(failed->status == 503);
    // Not tombstoned: the pack is still listed and the fragment is still there.
    auto still_pack = h.product_pack_store->get(pack_id);
    REQUIRE(still_pack.has_value());
    CHECK(still_pack->has_value());
    auto still_frag = policies.get_fragment("own-frag-lost");
    REQUIRE(still_frag.has_value());
    CHECK(still_frag->has_value());
    REQUIRE(h.audit_calls.size() == 1);
    CHECK(h.audit_calls[0].action == "product_pack.uninstall");
    CHECK(h.audit_calls[0].result == "denied");

    // The retry (the fault is repaired) removes everything that is left.
    auto ok = h.sink.Delete("/api/product-packs/" + pack_id);
    REQUIRE(ok);
    CHECK(ok->status == 200);
    auto gone_frag = policies.get_fragment("own-frag-lost");
    REQUIRE(gone_frag.has_value());
    CHECK_FALSE(gone_frag->has_value());
    auto gone_def = h.instructions->get_definition(def_id);
    REQUIRE(gone_def.has_value());
    CHECK_FALSE(gone_def->has_value());
    auto gone_pack = h.product_pack_store->get(pack_id);
    REQUIRE(gone_pack.has_value());
    CHECK_FALSE(gone_pack->has_value());
}

// N4-2: the read-back in N4-1 must not turn the documented refusal into an abort. A pack with NO
// definition skips the pre-check; its fragment a policy uses is refused by delete_fragment and the
// uninstall tolerates that (the fragment stays, the pack goes). Turns red if a policy-held fragment
// is read as a database fault.
TEST_CASE("N4-2: a policy-held fragment of a pack with no definition is still tolerated by the "
          "uninstall",
          "[pg][workflow][product_pack]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    PolicyStore policies{pool};
    REQUIRE(policies.is_open());
    ExecHarness h(pool, true, nullptr, true, /*with_workflow_engine=*/true, true,
                  /*with_product_pack_store=*/true, {}, {}, false, {}, {}, {}, {}, {}, &policies);
    const std::string bundle = "apiVersion: yuzu.io/v1alpha1\nkind: ProductPack\nname: frag-only\n"
                               "version: 1.0.0\ndescription: d\n---\n"
                               "apiVersion: yuzu.io/v1alpha1\nkind: PolicyFragment\n"
                               "name: held-frag\n";
    auto install_fn = [&](const std::string&,
                          const std::string&) -> std::expected<std::string, std::string> {
        return yuzu::test::create_fragment_for_test(policies, fragment_naming("no-such-definition", "held-frag"));
    };
    auto installed = h.product_pack_store->install(bundle, install_fn);
    REQUIRE(installed.has_value());
    REQUIRE(policies.create_policy(policy_using("held-frag")).has_value());

    auto ok = h.sink.Delete("/api/product-packs/" + *installed);
    REQUIRE(ok);
    CHECK(ok->status == 200);
    auto gone_pack = h.product_pack_store->get(*installed);
    REQUIRE(gone_pack.has_value());
    CHECK_FALSE(gone_pack->has_value());
    auto kept = policies.get_fragment("held-frag");
    REQUIRE(kept.has_value());
    CHECK(kept->has_value());
}

// N4-2b: the Policy branch of the same read-back. delete_policy answers a bare false for a database
// fault too, and a policy that is still there after the false is a db_error that aborts the
// uninstall (the pack stays listed, the retry removes the policy and the pack). Turns red if a
// failed policy delete is read as the tolerated not_found (200, pack gone, policy left behind).
TEST_CASE("N4-2b: a failed delete of a pack's own policy aborts the uninstall and the retry "
          "finishes it",
          "[pg][workflow][product_pack]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    PolicyStore policies{pool};
    REQUIRE(policies.is_open());
    ExecHarness h(pool, true, nullptr, true, /*with_workflow_engine=*/true, true,
                  /*with_product_pack_store=*/true, {}, {}, false, {}, {}, {}, {}, {}, &policies);
    REQUIRE(yuzu::test::create_fragment_for_test(policies, fragment_naming("no-such-definition", "frag-for-pol"))
                .has_value());
    std::string policy_id;
    const std::string bundle = "apiVersion: yuzu.io/v1alpha1\nkind: ProductPack\nname: policy-only\n"
                               "version: 1.0.0\ndescription: d\n---\n"
                               "apiVersion: yuzu.io/v1alpha1\nkind: Policy\nname: own-policy\n";
    auto install_fn = [&](const std::string&,
                          const std::string&) -> std::expected<std::string, std::string> {
        auto id = policies.create_policy(policy_using("frag-for-pol"));
        if (id)
            policy_id = *id;
        return id;
    };
    auto installed = h.product_pack_store->install(bundle, install_fn);
    REQUIRE(installed.has_value());
    REQUIRE_FALSE(policy_id.empty());

    yuzu::test::WriteFault fault(pool, "policy_store.policies", "n42");
    fault.arm();
    auto failed = h.sink.Delete("/api/product-packs/" + *installed);
    fault.repair();
    REQUIRE(failed);
    CHECK(failed->status == 503);
    REQUIRE(h.audit_calls.size() == 1);
    CHECK(h.audit_calls[0].action == "product_pack.uninstall");
    CHECK(h.audit_calls[0].result == "denied");
    auto still_pack = h.product_pack_store->get(*installed);
    REQUIRE(still_pack.has_value());
    CHECK(still_pack->has_value());
    auto still_policy = policies.get_policy(policy_id);
    REQUIRE(still_policy.has_value());
    CHECK(still_policy->has_value());

    auto ok = h.sink.Delete("/api/product-packs/" + *installed);
    REQUIRE(ok);
    CHECK(ok->status == 200);
    auto gone_policy = policies.get_policy(policy_id);
    REQUIRE(gone_policy.has_value());
    CHECK_FALSE(gone_policy->has_value());
    auto gone_pack = h.product_pack_store->get(*installed);
    REQUIRE(gone_pack.has_value());
    CHECK_FALSE(gone_pack->has_value());
}

// N4-3: UP-7. The referrer sources read an empty definition id as "no filter" and would answer
// unrelated schedules, so a corrupt empty-id item of a pack would refuse its uninstall forever. The
// empty id is left out of the lookup. Turns red if it reaches referrers_fn (409 over the unrelated
// schedule).
TEST_CASE("N4-3: a pack item with an empty id does not make unrelated schedules block the uninstall",
          "[pg][workflow][product_pack]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ScheduleEngine schedules{pool};
    WorkflowEngine other_workflows{pool};
    PolicyStore policies{pool};
    REQUIRE(schedules.is_open());
    REQUIRE(policies.is_open());
    ExecHarness h(pool, true, nullptr, true, /*with_workflow_engine=*/true, true,
                  /*with_product_pack_store=*/true, {}, {}, false, {}, {}, {}, {},
                  yuzu::server::make_definition_referrers_fn(&schedules, &other_workflows,
                                                             &policies),
                  &policies);
    auto install = h.sink.Post("/api/product-packs", kPackWithDefinition, "text/x-yaml");
    REQUIRE(install);
    REQUIRE(install->status == 201);
    const auto pack_id = nlohmann::json::parse(install->body).at("id").get<std::string>();
    REQUIRE(schedules.create_schedule(schedule_naming("some-other-definition")).has_value());
    pg::PgConn writer{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(writer.get()) == CONNECTION_OK);
    REQUIRE(pg::exec_params(writer.get(),
                            "INSERT INTO product_pack_store.product_pack_items "
                            "(pack_id, kind, item_id, name) VALUES ($1, 'InstructionDefinition', '', '')",
                            std::vector<std::string>{pack_id})
                .status() == PGRES_COMMAND_OK);

    auto del = h.sink.Delete("/api/product-packs/" + pack_id);
    REQUIRE(del);
    CHECK(del->status == 200);
}

// N4-4: a pack of TWO definitions where only the SECOND is named by a foreign workflow is refused.
// Turns red if the pre-check stops after the first InstructionDefinition item.
TEST_CASE("N4-4: a foreign referrer of only a pack's second definition still blocks the uninstall",
          "[pg][workflow][product_pack]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ScheduleEngine schedules{pool};
    PolicyStore policies{pool};
    REQUIRE(schedules.is_open());
    REQUIRE(policies.is_open());
    WorkflowEngine* wf_for_lookup = nullptr;
    auto lookup = real_referrers(schedules, wf_for_lookup, policies);
    ExecHarness h(pool, true, nullptr, true, /*with_workflow_engine=*/true, true,
                  /*with_product_pack_store=*/true, {}, {}, false, {}, {}, {}, {}, lookup);
    wf_for_lookup = h.workflows.get();
    std::vector<std::string> def_ids;
    auto install_fn = [&](const std::string&,
                          const std::string&) -> std::expected<std::string, std::string> {
        InstructionDefinition d;
        d.name = "own-def-" + std::to_string(def_ids.size());
        d.type = "question";
        d.plugin = "os_info";
        d.action = "os_name";
        auto id = h.instructions->create_definition(d);
        if (id)
            def_ids.push_back(*id);
        return id;
    };
    const std::string bundle = "apiVersion: yuzu.io/v1alpha1\nkind: ProductPack\nname: two-defs\n"
                               "version: 1.0.0\ndescription: d\n---\n"
                               "apiVersion: yuzu.io/v1alpha1\nkind: InstructionDefinition\n"
                               "name: own-def-0\n---\n"
                               "apiVersion: yuzu.io/v1alpha1\nkind: InstructionDefinition\n"
                               "name: own-def-1\n";
    auto installed = h.product_pack_store->install(bundle, install_fn);
    REQUIRE(installed.has_value());
    REQUIRE(def_ids.size() == 2);
    auto foreign = h.workflows->create_workflow(workflow_naming(def_ids[1], "second-only"));
    REQUIRE(foreign.has_value());

    auto blocked = h.sink.Delete("/api/product-packs/" + *installed);
    REQUIRE(blocked);
    CHECK(blocked->status == 409);
    const auto msg = nlohmann::json::parse(blocked->body).at("error").at("message").get<std::string>();
    CHECK(msg.find("workflow " + *foreign) != std::string::npos);
    for (const auto& def_id : def_ids) {
        auto still_def = h.instructions->get_definition(def_id);
        REQUIRE(still_def.has_value());
        CHECK(still_def->has_value());
    }
}

// N4-5: the pre-check's own pack read. An unknown pack id falls through to the uninstall's 404 with
// the `denied` audit row; a pack read that FAILS is a classified 503 (`denied`, the uninstall's own
// vocabulary) and deletes nothing. Turns red if either branch stops auditing or the failure is read
// as "no such pack".
TEST_CASE("N4-5: the pack DELETE answers 404 for an unknown pack and 503 when the pack read fails",
          "[pg][workflow][product_pack]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ScheduleEngine schedules{pool};
    WorkflowEngine other_workflows{pool};
    PolicyStore policies{pool};
    REQUIRE(schedules.is_open());
    REQUIRE(policies.is_open());
    ExecHarness h(pool, true, nullptr, true, /*with_workflow_engine=*/true, true,
                  /*with_product_pack_store=*/true, {}, {}, false, {}, {}, {}, {},
                  yuzu::server::make_definition_referrers_fn(&schedules, &other_workflows,
                                                             &policies),
                  &policies);
    auto install = h.sink.Post("/api/product-packs", kPackWithDefinition, "text/x-yaml");
    REQUIRE(install);
    REQUIRE(install->status == 201);
    const auto pack_id = nlohmann::json::parse(install->body).at("id").get<std::string>();
    h.audit_calls.clear();

    auto missing = h.sink.Delete("/api/product-packs/no-such-pack");
    REQUIRE(missing);
    CHECK(missing->status == 404);
    REQUIRE(h.audit_calls.size() == 1);
    CHECK(h.audit_calls[0].action == "product_pack.uninstall");
    CHECK(h.audit_calls[0].result == "denied");

    h.audit_calls.clear();
    yuzu::test::SqlFault broken(
        pool, "ALTER TABLE product_pack_store.product_packs RENAME TO product_packs_gone",
        "ALTER TABLE product_pack_store.product_packs_gone RENAME TO product_packs");
    broken.arm();
    auto failed = h.sink.Delete("/api/product-packs/" + pack_id);
    broken.repair();
    REQUIRE(failed);
    CHECK(failed->status == 503);
    // #7921: the pre-check's own pack read failed before anything was deleted, so the 503 is a
    // transient a caller can retry: it carries the hint (the 404 above never does).
    CHECK(nlohmann::json::parse(failed->body)["error"]["retry_after_ms"] == 5000);
    CHECK(nlohmann::json::parse(missing->body)["error"]["retry_after_ms"].is_null());
    REQUIRE(h.audit_calls.size() == 1);
    CHECK(h.audit_calls[0].result == "denied");
    auto still_pack = h.product_pack_store->get(pack_id);
    REQUIRE(still_pack.has_value());
    CHECK(still_pack->has_value());
}

// N2-7: a foreign workflow whose steps use TWO of the pack's definitions is one blocker, listed and
// counted once. Turns red if the handler stops de-duplicating by (kind, id): the message would say
// "2 items" and list the workflow twice.
TEST_CASE("N2-7: a foreign referrer that uses two of a pack's definitions is listed and counted "
          "once",
          "[pg][workflow][product_pack]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ScheduleEngine schedules{pool};
    PolicyStore policies{pool};
    REQUIRE(schedules.is_open());
    REQUIRE(policies.is_open());
    WorkflowEngine* wf_for_lookup = nullptr;
    auto lookup = real_referrers(schedules, wf_for_lookup, policies);
    ExecHarness h(pool, true, nullptr, true, /*with_workflow_engine=*/true, true,
                  /*with_product_pack_store=*/true, {}, {}, false, {}, {}, {}, {}, lookup);
    wf_for_lookup = h.workflows.get();

    std::vector<std::string> def_ids;
    auto install_fn = [&](const std::string&,
                          const std::string&) -> std::expected<std::string, std::string> {
        InstructionDefinition d;
        d.name = "own-def-" + std::to_string(def_ids.size());
        d.type = "question";
        d.plugin = "os_info";
        d.action = "os_name";
        auto id = h.instructions->create_definition(d);
        if (id)
            def_ids.push_back(*id);
        return id;
    };
    const std::string bundle = "apiVersion: yuzu.io/v1alpha1\nkind: ProductPack\nname: two-defs\n"
                               "version: 1.0.0\ndescription: d\n---\n"
                               "apiVersion: yuzu.io/v1alpha1\nkind: InstructionDefinition\n"
                               "name: own-def-0\n---\n"
                               "apiVersion: yuzu.io/v1alpha1\nkind: InstructionDefinition\n"
                               "name: own-def-1\n";
    auto installed = h.product_pack_store->install(bundle, install_fn);
    REQUIRE(installed.has_value());
    REQUIRE(def_ids.size() == 2);
    auto foreign = h.workflows->create_workflow(
        "apiVersion: yuzu.io/v1alpha1\nkind: Workflow\nmetadata:\n  displayName: two-step\n"
        "spec:\n  steps:\n    - instruction: " + def_ids[0] + "\n    - instruction: " + def_ids[1] +
        "\n");
    REQUIRE(foreign.has_value());

    auto blocked = h.sink.Delete("/api/product-packs/" + *installed);
    REQUIRE(blocked);
    CHECK(blocked->status == 409);
    const auto msg = nlohmann::json::parse(blocked->body).at("error").at("message").get<std::string>();
    CHECK(msg.find("1 item still uses one of its definitions") != std::string::npos);
    const auto first = msg.find("workflow " + *foreign);
    REQUIRE(first != std::string::npos);
    CHECK(msg.find("workflow " + *foreign, first + 1) == std::string::npos);
}

namespace {
yuzu::server::DefinitionReferrersFn::Result null_fn_target(const std::string&) {
    return std::vector<yuzu::server::DefinitionReferrer>{};
}
yuzu::server::DefinitionReferrersFn::Result null_fn_target2(
    const std::string&, const yuzu::server::DefinitionReferrerExclusions&) {
    return std::vector<yuzu::server::DefinitionReferrer>{};
}
// Functors whose explicit operator bool says "empty" (or "wired"), one per call arity.
template <bool Wired> struct FlagOne {
    explicit operator bool() const { return Wired; }
    yuzu::server::DefinitionReferrersFn::Result operator()(const std::string&) const {
        return std::vector<yuzu::server::DefinitionReferrer>{};
    }
};
template <bool Wired> struct FlagTwo {
    explicit operator bool() const { return Wired; }
    yuzu::server::DefinitionReferrersFn::Result
    operator()(const std::string&, const yuzu::server::DefinitionReferrerExclusions&) const {
        return std::vector<yuzu::server::DefinitionReferrer>{};
    }
};
} // namespace

// N2-6: wrapping an EMPTY callable must leave the lookup unwired (`!fn`), not a truthy wrapper that
// throws bad_function_call when a handler calls it. Both converting constructors (one-argument and
// two-argument) are covered for every kind of empty callable. Turns red if either constructor goes
// back to wrapping unconditionally (an unwired lookup would read as wired and the handlers would
// skip their fail-closed 503), or if its guard stops recognising a null function pointer, an empty
// std::function or a functor whose explicit operator bool is false.
TEST_CASE("N2-6: a DefinitionReferrersFn built from an empty callable is unwired",
          "[referrers][workflow]") {
    using Fn = yuzu::server::DefinitionReferrersFn;
    using One = std::function<Fn::Result(const std::string&)>;
    using Two = std::function<Fn::Result(const std::string&, const Fn::Exclusions&)>;
    CHECK_FALSE(Fn(One{}));
    CHECK_FALSE(Fn(Two{}));
    Fn::Result (*null_one)(const std::string&) = nullptr;
    Fn::Result (*null_two)(const std::string&, const Fn::Exclusions&) = nullptr;
    CHECK_FALSE(Fn(null_one));
    CHECK_FALSE(Fn(null_two));
    CHECK_FALSE(Fn(FlagOne<false>{}));
    CHECK_FALSE(Fn(FlagTwo<false>{}));
    // A real callable stays wired and is called.
    CHECK(Fn(One{null_fn_target}));
    CHECK(Fn(Two{null_fn_target2}));
    CHECK(Fn(&null_fn_target));
    CHECK(Fn(&null_fn_target2));
    CHECK(Fn(FlagOne<true>{}));
    CHECK(Fn(FlagTwo<true>{}));
    CHECK(Fn([](const std::string&) { return Fn::Result{std::vector<yuzu::server::DefinitionReferrer>{}}; }));
    CHECK(Fn([](const std::string&, const Fn::Exclusions&) {
        return Fn::Result{std::vector<yuzu::server::DefinitionReferrer>{}};
    }));
    CHECK(Fn(&null_fn_target)("x").has_value());
    CHECK(Fn(&null_fn_target2)("x").has_value());
}

// N3-5: describe_pack_uninstall_blockers pinned directly (no store): the three-policy boundary and
// the lower-bound overflow, id-and-name naming with the empty-name fallback, the CWE-117 fold of a
// hostile policy id or name, the delete-the-policy sentence only when a policy holds a fragment, and
// the singular and plural count wording. Each CHECK turns red on deleting its production line: the
// `shown` cap or the `, +N` tail in held_by_suffix, the `name.empty()` branch, the log_token folds,
// the `policy_held` ternary and the `== 1` wording in describe_pack_uninstall_blockers.
TEST_CASE("N3-5: describe_pack_uninstall_blockers names holding policies and states the rest",
          "[referrers][workflow]") {
    using yuzu::server::DefinitionReferrer;
    using yuzu::server::HeldByPolicy;
    using yuzu::server::describe_pack_uninstall_blockers;
    const auto frag = [](std::vector<HeldByPolicy> held) {
        DefinitionReferrer r;
        r.kind = "policy fragment";
        r.id = "frag-1";
        r.held_by = std::move(held);
        return r;
    };

    SECTION("exactly three policies are all named, no overflow tail") {
        const auto m = describe_pack_uninstall_blockers(
            {frag({{"p1", "Alpha"}, {"p2", "Beta"}, {"p3", "Gamma"}})});
        CHECK(m.find("policy fragment frag-1 (used by policy p1 (Alpha), p2 (Beta), p3 (Gamma))") !=
              std::string::npos);
        CHECK(m.find("+") == std::string::npos);
    }
    SECTION("a fourth policy is counted, not named") {
        const auto m = describe_pack_uninstall_blockers(
            {frag({{"p1", "Alpha"}, {"p2", "Beta"}, {"p3", "Gamma"}, {"p4", "Delta"}})});
        CHECK(m.find("(used by policy p1 (Alpha), p2 (Beta), p3 (Gamma), +1)") != std::string::npos);
        CHECK(m.find("p4") == std::string::npos);
        CHECK(m.find("Delta") == std::string::npos);
    }
    SECTION("an empty name falls back to the id alone") {
        const auto m = describe_pack_uninstall_blockers({frag({{"p1", ""}, {"p2", "Beta"}})});
        CHECK(m.find("(used by policy p1, p2 (Beta))") != std::string::npos);
        CHECK(m.find("p1 (") == std::string::npos);
    }
    SECTION("a hostile policy id or name is folded") {
        const auto m = describe_pack_uninstall_blockers(
            {frag({{"p 1,x=y\nz", "na me,a=b\nresult=ok"}})});
        CHECK(m.find('\n') == std::string::npos);
        CHECK(m.find("p 1") == std::string::npos);
        CHECK(m.find("na me") == std::string::npos);
        CHECK(m.find("a=b") == std::string::npos);
        CHECK(m.find("x=y") == std::string::npos);
    }
    SECTION("the delete-the-policy sentence appears only when a policy holds a fragment") {
        DefinitionReferrer wf;
        wf.kind = "workflow";
        wf.id = "wf-1";
        const auto without = describe_pack_uninstall_blockers({wf});
        CHECK(without.find("delete that policy, then retry") == std::string::npos);
        CHECK(without.find("used by policy") == std::string::npos);
        const auto with = describe_pack_uninstall_blockers({wf, frag({{"p1", "Alpha"}})});
        CHECK(with.find("delete that policy, then retry") != std::string::npos);
        // A fragment referrer with no holding policy is a plain referrer: no sentence either.
        CHECK(describe_pack_uninstall_blockers({frag({})}).find("delete that policy") ==
              std::string::npos);
    }
    SECTION("singular and plural counts") {
        DefinitionReferrer a;
        a.kind = "schedule";
        a.id = "s1";
        DefinitionReferrer b = a;
        b.id = "s2";
        const auto one = describe_pack_uninstall_blockers({a});
        CHECK(one.find("1 item still uses one of its definitions") != std::string::npos);
        const auto two = describe_pack_uninstall_blockers({a, b});
        CHECK(two.find("2 items still use one of its definitions") != std::string::npos);
        CHECK(two.find("the pack was NOT uninstalled; ") == 0);
    }
}

// Fail closed: a failing or unwired lookup is a 503 and nothing is deleted, but only for a pack that
// carries an InstructionDefinition (a workflow-only pack never consults it, so the ADR-0064 tests
// above run unwired). Turns red if the handler reads an error or an unset function as "no referrers".
TEST_CASE("M2-2: a failing or unwired referrer lookup 503s the uninstall of a pack with a "
          "definition and deletes nothing",
          "[pg][workflow][product_pack]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    yuzu::server::DefinitionReferrersFn lookup;
    SECTION("failing") {
        lookup = [](const std::string&)
            -> std::expected<std::vector<yuzu::server::DefinitionReferrer>, std::string> {
            return std::unexpected(std::string("schedule read failed"));
        };
    }
    SECTION("unwired") {}
    ExecHarness h(pool, true, nullptr, true, true, true, /*with_product_pack_store=*/true, {}, {},
                  false, {}, {}, {}, {}, lookup);
    auto install = h.sink.Post("/api/product-packs", kPackWithDefinition, "text/x-yaml");
    REQUIRE(install);
    REQUIRE(install->status == 201);
    const auto pack_id = nlohmann::json::parse(install->body).at("id").get<std::string>();
    const auto def_id = pack_definition_id(*h.product_pack_store, pack_id);
    h.audit_calls.clear();

    auto del = h.sink.Delete("/api/product-packs/" + pack_id);
    REQUIRE(del);
    CHECK(del->status == 503);
    CHECK(del->body.find("the pack was not uninstalled") != std::string::npos);
    auto still_def = h.instructions->get_definition(def_id);
    REQUIRE(still_def.has_value());
    CHECK(still_def->has_value());
    // The pack record survives too (N1-6c): a half-uninstalled pack would lose its row.
    auto still_pack = h.product_pack_store->get(pack_id);
    REQUIRE(still_pack.has_value());
    CHECK(still_pack->has_value());
    REQUIRE(h.audit_calls.size() == 1);
    CHECK(h.audit_calls[0].result == "error");
}

// An unreferenced pack uninstalls exactly as before (the no-change half of M2-2).
TEST_CASE("M2-2: a pack whose definition nothing references uninstalls unchanged",
          "[pg][workflow][product_pack]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, true, nullptr, true, true, true, /*with_product_pack_store=*/true, {}, {},
                  false, {}, {}, {}, {},
                  [](const std::string&)
                      -> std::expected<std::vector<yuzu::server::DefinitionReferrer>, std::string> {
                      return std::vector<yuzu::server::DefinitionReferrer>{};
                  });
    auto install = h.sink.Post("/api/product-packs", kPackWithDefinition, "text/x-yaml");
    REQUIRE(install);
    REQUIRE(install->status == 201);
    const auto pack_id = nlohmann::json::parse(install->body).at("id").get<std::string>();
    auto del = h.sink.Delete("/api/product-packs/" + pack_id);
    REQUIRE(del);
    CHECK(del->status == 200);
}

// ═══════════════════════════════════════════════════════════════════════════
// #7921 item 1 -- the pack uninstall pre-check is BOUNDED work
// ═══════════════════════════════════════════════════════════════════════════

namespace {

/// A ProductPack bundle of `definitions` InstructionDefinition items (`own-def-<n>`).
std::string many_definitions_bundle(int definitions, const std::string& pack_name = "many-defs") {
    std::string bundle = "apiVersion: yuzu.io/v1alpha1\nkind: ProductPack\nname: " + pack_name +
                         "\nversion: 1.0.0\ndescription: d\n";
    for (int i = 0; i < definitions; ++i)
        bundle += "---\napiVersion: yuzu.io/v1alpha1\nkind: InstructionDefinition\nname: own-def-" +
                  std::to_string(i) + "\n";
    return bundle;
}

/// An install callback that records an id per definition WITHOUT creating the definition: the
/// pre-check only reads the pack's own item rows, and the uninstall tolerates an absent definition.
auto fake_definition_installer(std::vector<std::string>& ids, std::string prefix = "fake-def-") {
    return [&ids, prefix = std::move(prefix)](
               const std::string&, const std::string&) -> std::expected<std::string, std::string> {
        ids.push_back(prefix + std::to_string(ids.size()));
        return ids.back();
    };
}

std::size_t count_of(const std::string& haystack, const std::string& needle) {
    std::size_t n = 0;
    for (auto pos = haystack.find(needle); pos != std::string::npos;
         pos = haystack.find(needle, pos + needle.size()))
        ++n;
    return n;
}

} // namespace

// What this observes is CLOSURE CALLS, not store statements: the route asks the referrer lookup
// ONE batched question for a 500-definition pack (never one per item), whether it finds nothing or
// the referrer of only the LAST item, and the batch is answered by the real stores. The counting
// double sits in front of the real closure and counts both call forms: the single-id form is what
// cost 3 reads per item (1500 reads for this pack). The bound on real pooled leases is pinned by
// the lease-count test below ("7921: lease counts ..."). Turns red if the handler goes back to
// asking per definition: `single_calls` becomes 500.
TEST_CASE("7921: the route asks the referrer lookup one batched question for a 500-definition pack",
          "[pg][workflow][product_pack][7921]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ScheduleEngine schedules{pool};
    PolicyStore policies{pool};
    REQUIRE(schedules.is_open());
    REQUIRE(policies.is_open());
    WorkflowEngine* wf_for_lookup = nullptr;
    const auto real = real_referrers(schedules, wf_for_lookup, policies);
    int single_calls = 0, batch_calls = 0;
    std::size_t batch_ids = 0;
    auto counting = yuzu::server::DefinitionReferrersFn::with_batch(
        yuzu::server::DefinitionReferrersFn{
            [&](const std::string& id, const yuzu::server::DefinitionReferrerExclusions& ex) {
                ++single_calls;
                return real(id, ex);
            }},
        [&](const std::vector<std::string>& ids, const yuzu::server::DefinitionReferrerExclusions& ex,
            std::size_t limit) {
            ++batch_calls;
            batch_ids = ids.size();
            return real.lookup_many(ids, ex, limit);
        });
    ExecHarness h(pool, true, nullptr, true, /*with_workflow_engine=*/true, true,
                  /*with_product_pack_store=*/true, {}, {}, false, {}, {}, {}, {}, counting);
    wf_for_lookup = h.workflows.get();

    constexpr int kDefs = 500;
    std::vector<std::string> def_ids;
    auto install_fn = [&](const std::string&,
                          const std::string&) -> std::expected<std::string, std::string> {
        InstructionDefinition d;
        d.name = "own-def-" + std::to_string(def_ids.size());
        d.type = "question";
        d.plugin = "os_info";
        d.action = "os_name";
        auto id = h.instructions->create_definition(d);
        if (id)
            def_ids.push_back(*id);
        return id;
    };
    auto installed = h.product_pack_store->install(many_definitions_bundle(kDefs), install_fn);
    REQUIRE(installed.has_value());
    REQUIRE(def_ids.size() == static_cast<std::size_t>(kDefs));

    // A foreign workflow that names ONE definition of the pack: whichever item row the pack store
    // lists last, the batched lookup must see it (the whole id list is in one read).
    auto foreign = h.workflows->create_workflow(workflow_naming(def_ids.back(), "only-the-last"));
    REQUIRE(foreign.has_value());
    auto blocked = h.sink.Delete("/api/product-packs/" + *installed);
    REQUIRE(blocked);
    CHECK(blocked->status == 409);
    const auto msg =
        nlohmann::json::parse(blocked->body).at("error").at("message").get<std::string>();
    CHECK(msg.find("workflow " + *foreign) != std::string::npos);
    CHECK(msg.find("1 item still uses one of its definitions") != std::string::npos);
    CHECK(single_calls == 0);
    CHECK(batch_calls == 1);
    CHECK(batch_ids == static_cast<std::size_t>(kDefs));

    // All clear: still one batched call, and the uninstall goes through.
    REQUIRE(h.workflows->delete_workflow(*foreign));
    single_calls = batch_calls = 0;
    auto ok = h.sink.Delete("/api/product-packs/" + *installed);
    REQUIRE(ok);
    CHECK(ok->status == 200);
    CHECK(single_calls == 0);
    CHECK(batch_calls == 1);
    CHECK(batch_ids == static_cast<std::size_t>(kDefs));
}

// Without a batch form the lookup falls back to one call per id, and it STOPS once the list is
// longer than the refusal shows (kMaxReferrersListed + 1 referrers): a pack of 500 definitions each
// named by its own schedule costs 21 calls, not 500, and the 409 body is the usual capped list.
// Turns red if the early exit is dropped (`calls` becomes 500).
TEST_CASE("7921: the one-id fallback stops reading once the blocker list passes the cap",
          "[pg][workflow][product_pack][7921]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    int calls = 0;
    yuzu::server::DefinitionReferrersFn lookup{
        [&](const std::string& id) -> yuzu::server::DefinitionReferrersFn::Result {
            ++calls;
            return std::vector<yuzu::server::DefinitionReferrer>{{"schedule", "sched-" + id}};
        }};
    ExecHarness h(pool, true, nullptr, true, /*with_workflow_engine=*/true, true,
                  /*with_product_pack_store=*/true, {}, {}, false, {}, {}, {}, {}, lookup);
    std::vector<std::string> def_ids;
    auto installed =
        h.product_pack_store->install(many_definitions_bundle(500), fake_definition_installer(def_ids));
    REQUIRE(installed.has_value());
    h.audit_calls.clear();

    auto del = h.sink.Delete("/api/product-packs/" + *installed);
    REQUIRE(del);
    CHECK(del->status == 409);
    const std::size_t cap = yuzu::server::kMaxReferrersListed;
    CHECK(calls == static_cast<int>(cap) + 1);
    const auto msg = nlohmann::json::parse(del->body).at("error").at("message").get<std::string>();
    CHECK(msg.find(std::to_string(cap + 1) + " items still use one of its definitions") !=
          std::string::npos);
    CHECK(count_of(msg, "schedule sched-fake-def-") == cap);
    CHECK(msg.find(", and 1 more") != std::string::npos);
    REQUIRE(h.audit_calls.size() == 1);
    CHECK(h.audit_calls[0].result == "denied");
    CHECK(h.audit_calls[0].detail == "referenced");
}

// De-duplication across items does not depend on how many items there are: a referrer that names
// EVERY one of 500 definitions is listed and counted once, and every item is still read (one
// distinct referrer never reaches the cap). Turns red if the de-dup is dropped (the count reads
// "21 items" and the workflow is listed twenty times).
TEST_CASE("7921: a referrer of every one of 500 definitions is listed and counted once",
          "[pg][workflow][product_pack][7921]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    int calls = 0;
    yuzu::server::DefinitionReferrersFn lookup{
        [&](const std::string&) -> yuzu::server::DefinitionReferrersFn::Result {
            ++calls;
            return std::vector<yuzu::server::DefinitionReferrer>{{"workflow", "shared-wf"}};
        }};
    ExecHarness h(pool, true, nullptr, true, /*with_workflow_engine=*/true, true,
                  /*with_product_pack_store=*/true, {}, {}, false, {}, {}, {}, {}, lookup);
    std::vector<std::string> def_ids;
    auto installed =
        h.product_pack_store->install(many_definitions_bundle(500), fake_definition_installer(def_ids));
    REQUIRE(installed.has_value());

    auto del = h.sink.Delete("/api/product-packs/" + *installed);
    REQUIRE(del);
    CHECK(del->status == 409);
    CHECK(calls == 500);
    const auto msg = nlohmann::json::parse(del->body).at("error").at("message").get<std::string>();
    CHECK(msg.find("1 item still uses one of its definitions") != std::string::npos);
    CHECK(count_of(msg, "workflow shared-wf") == 1);
}

// A failed lookup is a transient 503 with the retry hint, named `referrer_check_unavailable`, and
// the pack and its audit row say nothing was uninstalled. Turns red if the hint is dropped.
TEST_CASE("7921: a failing referrer lookup answers 503 with retry_after_ms and uninstalls nothing",
          "[pg][workflow][product_pack][7921]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    yuzu::server::DefinitionReferrersFn lookup{
        [](const std::string&) -> yuzu::server::DefinitionReferrersFn::Result {
            return std::unexpected(std::string("schedule read failed"));
        }};
    ExecHarness h(pool, true, nullptr, true, /*with_workflow_engine=*/true, true,
                  /*with_product_pack_store=*/true, {}, {}, false, {}, {}, {}, {}, lookup);
    std::vector<std::string> def_ids;
    auto installed =
        h.product_pack_store->install(many_definitions_bundle(3), fake_definition_installer(def_ids));
    REQUIRE(installed.has_value());
    h.audit_calls.clear();

    auto del = h.sink.Delete("/api/product-packs/" + *installed);
    REQUIRE(del);
    CHECK(del->status == 503);
    const auto body = nlohmann::json::parse(del->body);
    CHECK(body["error"]["retry_after_ms"] == 5000);
    CHECK(body["error"]["message"].get<std::string>().find("the pack was not uninstalled") !=
          std::string::npos);
    REQUIRE(h.audit_calls.size() == 1);
    CHECK(h.audit_calls[0].result == "error");
    CHECK(h.audit_calls[0].detail == "referrer_check_unavailable");
    auto still_pack = h.product_pack_store->get(*installed);
    REQUIRE(still_pack.has_value());
    CHECK(still_pack->has_value());
}

// The held-by answer for a pack of 60 own fragments, one of which four policies use: the 409 names
// that fragment and its first three policies (`+1` for the rest) and none of the 59 unused ones.
// This pins the CONTENT of the batched held-by read (per-fragment cap, grouping, exclusion of the
// unused fragments). That the STORE METHOD is one lease is pinned by the lease-count test below, and
// that the ROUTE uses it once for all own fragments (not once per fragment) by the route-level
// own-fragment lease comparison after it. Turns red if the batched read loses the per-fragment cap,
// the grouping, or the exclusion.
TEST_CASE("7921: sixty own fragments: the used one names its first three policies and +1",
          "[pg][workflow][product_pack][7921]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ScheduleEngine schedules{pool};
    PolicyStore policies{pool};
    REQUIRE(schedules.is_open());
    REQUIRE(policies.is_open());
    WorkflowEngine* wf_for_lookup = nullptr;
    auto lookup = real_referrers(schedules, wf_for_lookup, policies);
    ExecHarness h(pool, true, nullptr, true, /*with_workflow_engine=*/true, true,
                  /*with_product_pack_store=*/true, {}, {}, false, {}, {}, {}, {}, lookup, &policies);
    wf_for_lookup = h.workflows.get();

    constexpr int kFragments = 60;
    constexpr int kUsed = 37;
    std::string yaml = own_items_bundle(0, kFragments).yaml;
    std::string def_id;
    int fragment_n = 0;
    auto install_fn = [&](const std::string& kind,
                          const std::string&) -> std::expected<std::string, std::string> {
        if (kind == "InstructionDefinition") {
            InstructionDefinition d;
            d.name = "own-def";
            d.type = "question";
            d.plugin = "os_info";
            d.action = "os_name";
            auto id = h.instructions->create_definition(d);
            if (id)
                def_id = *id;
            return id;
        }
        return yuzu::test::create_fragment_for_test(policies, fragment_naming(def_id, "frag-" + std::to_string(fragment_n++)));
    };
    auto installed = h.product_pack_store->install(yaml, install_fn);
    REQUIRE(installed.has_value());
    REQUIRE(fragment_n == kFragments);
    std::vector<std::string> policy_ids;
    for (int i = 0; i < 4; ++i) {
        auto pid = policies.create_policy(policy_using("frag-" + std::to_string(kUsed)));
        REQUIRE(pid.has_value());
        policy_ids.push_back(*pid);
    }
    h.audit_calls.clear();

    auto del = h.sink.Delete("/api/product-packs/" + *installed);
    REQUIRE(del);
    CHECK(del->status == 409);
    const auto msg = nlohmann::json::parse(del->body).at("error").at("message").get<std::string>();
    CHECK(msg.find("1 item still uses one of its definitions") != std::string::npos);
    CHECK(msg.find("policy fragment frag-" + std::to_string(kUsed) + " (used by policy ") !=
          std::string::npos);
    CHECK(msg.find(", +1)") != std::string::npos);
    CHECK(count_of(msg, "policy fragment frag-") == 1);
    CHECK(count_of(msg, "(uses-frag-37)") == 3);
    REQUIRE(h.audit_calls.size() == 1);
    CHECK(h.audit_calls[0].detail == "referenced");
}

// The batched store reads, against real tables: every id of a list is matched (not just the first),
// each referrer is listed once however many of the ids it names, an exclusion is applied inside the
// query, and the limit and an empty list behave. `policies_using_fragments` caps PER FRAGMENT.
TEST_CASE("7921: the batched referrer reads match any id of the list, once, and honour limit and "
          "exclusions",
          "[pg][workflow][product_pack][referrers][7921]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ScheduleEngine schedules{pool};
    WorkflowEngine workflows{pool};
    PolicyStore policies{pool};
    REQUIRE(schedules.is_open());
    REQUIRE(policies.is_open());

    // schedules: one on "a", one on "b", one on "other"
    auto sa = schedules.create_schedule(schedule_naming("def-a"));
    auto sb = schedules.create_schedule(schedule_naming("def-b"));
    auto so = schedules.create_schedule(schedule_naming("def-other"));
    REQUIRE((sa && sb && so));
    // a workflow whose steps run BOTH "a" and "b", one running only "c", one running "other"
    const auto two_steps = [](const std::string& x, const std::string& y, const std::string& name) {
        return "apiVersion: yuzu.io/v1alpha1\nkind: Workflow\nmetadata:\n  displayName: " + name +
               "\nspec:\n  steps:\n    - instruction: " + x + "\n    - instruction: " + y + "\n";
    };
    auto w_ab = workflows.create_workflow(two_steps("def-a", "def-b", "w-ab"));
    auto w_c = workflows.create_workflow(workflow_naming("def-c", "w-c"));
    auto w_o = workflows.create_workflow(workflow_naming("def-other", "w-other"));
    REQUIRE((w_ab && w_c && w_o));
    // a fragment naming "a" and "b" (check and fix), one naming "c"
    auto f_ab = yuzu::test::create_fragment_for_test(policies,
        "apiVersion: yuzu.io/v1alpha1\nkind: PolicyFragment\nid: frag-ab\ndisplayName: frag-ab\n"
        "spec:\n  check:\n    instruction: def-a\n    compliance: \"true\"\n"
        "  fix:\n    instruction: def-b\n");
    auto f_c = yuzu::test::create_fragment_for_test(policies, fragment_naming("def-c", "frag-c"));
    REQUIRE((f_ab && f_c));

    const std::vector<std::string> ids{"def-a", "def-b", "def-c"};

    auto sched = schedules.schedules_referencing_definitions(ids, 10);
    REQUIRE(sched.has_value());
    REQUIRE(sched->size() == 2); // the "other" schedule is not among them
    CHECK(((*sched)[0] == *sa || (*sched)[1] == *sa));
    CHECK(((*sched)[0] == *sb || (*sched)[1] == *sb));
    auto sched_capped = schedules.schedules_referencing_definitions(ids, 1);
    REQUIRE(sched_capped.has_value());
    CHECK(sched_capped->size() == 1);
    auto sched_none = schedules.schedules_referencing_definitions({}, 10);
    REQUIRE(sched_none.has_value());
    CHECK(sched_none->empty());

    auto wf = workflows.workflows_referencing_instructions(ids, 10);
    REQUIRE(wf.has_value());
    CHECK(wf->size() == 2); // w-ab ONCE (it runs two of the ids) and w-c; not w-other
    CHECK(std::count(wf->begin(), wf->end(), *w_ab) == 1);
    CHECK(std::count(wf->begin(), wf->end(), *w_c) == 1);
    auto wf_excl = workflows.workflows_referencing_instructions(ids, 10, {*w_ab});
    REQUIRE(wf_excl.has_value());
    REQUIRE(wf_excl->size() == 1);
    CHECK((*wf_excl)[0] == *w_c);
    // the one-id method is the one-element call of the batch
    auto wf_one = workflows.workflows_referencing_instruction("def-c", 10);
    REQUIRE(wf_one.has_value());
    CHECK(*wf_one == std::vector<std::string>{*w_c});
    auto wf_none = workflows.workflows_referencing_instructions({}, 10);
    REQUIRE(wf_none.has_value());
    CHECK(wf_none->empty());

    auto fr = policies.fragments_referencing_instructions(ids, 10);
    REQUIRE(fr.has_value());
    CHECK(*fr == std::vector<std::string>{*f_ab, *f_c}); // frag-ab ONCE, ordered by id
    auto fr_excl = policies.fragments_referencing_instructions(ids, 10, {*f_ab});
    REQUIRE(fr_excl.has_value());
    CHECK(*fr_excl == std::vector<std::string>{*f_c});
    auto fr_one = policies.fragments_referencing_instruction("def-b", 10);
    REQUIRE(fr_one.has_value());
    CHECK(*fr_one == std::vector<std::string>{*f_ab});
    auto fr_none = policies.fragments_referencing_instructions({}, 10);
    REQUIRE(fr_none.has_value());
    CHECK(fr_none->empty());

    // held-by: three policies on frag-ab, one on frag-c; per-fragment cap 2
    for (int i = 0; i < 3; ++i)
        REQUIRE(policies.create_policy(policy_using(*f_ab)).has_value());
    REQUIRE(policies.create_policy(policy_using(*f_c)).has_value());
    auto uses = policies.policies_using_fragments({*f_ab, *f_c, "frag-unused"}, 2);
    REQUIRE(uses.has_value());
    CHECK(uses->size() == 3); // 2 for frag-ab (the cap), 1 for frag-c, none for the unused one
    CHECK(std::count_if(uses->begin(), uses->end(),
                        [&](const auto& u) { return u.fragment_id == *f_ab; }) == 2);
    CHECK(std::count_if(uses->begin(), uses->end(),
                        [&](const auto& u) { return u.fragment_id == *f_c; }) == 1);
    for (const auto& u : *uses) {
        CHECK_FALSE(u.policy_id.empty());
        CHECK(u.policy_name == "uses-" + u.fragment_id);
    }
    auto uses_none = policies.policies_using_fragments({}, 2);
    REQUIRE(uses_none.has_value());
    CHECK(uses_none->empty());
}

// `lookup_many` without a store (pure): empty ids are left out and cost no call, the answer is cut
// to `limit`, a failing id fails the whole answer (never "none found"), and an unwired function is
// an error rather than a throw.
TEST_CASE("7921: lookup_many skips empty ids, honours the limit and fails closed",
          "[workflow][referrers][7921]") {
    using yuzu::server::DefinitionReferrer;
    using yuzu::server::DefinitionReferrersFn;
    int calls = 0;
    std::vector<std::string> asked;
    DefinitionReferrersFn fn{[&](const std::string& id) -> DefinitionReferrersFn::Result {
        ++calls;
        asked.push_back(id);
        if (id == "boom")
            return std::unexpected(std::string("source failed"));
        return std::vector<DefinitionReferrer>{{"schedule", "s-" + id}, {"workflow", "w-" + id}};
    }};
    {
        auto r = fn.lookup_many({"", ""}, {}, 5);
        REQUIRE(r.has_value());
        CHECK(r->empty());
        CHECK(calls == 0);
    }
    {
        auto r = fn.lookup_many({"", "a", "", "b"}, {}, 100);
        REQUIRE(r.has_value());
        CHECK(r->size() == 4);
        CHECK(asked == std::vector<std::string>{"a", "b"});
    }
    {
        calls = 0;
        auto r = fn.lookup_many({"a", "b", "c", "d"}, {}, 3);
        REQUIRE(r.has_value());
        CHECK(r->size() == 3);
        CHECK(calls == 2); // 2 ids give 4 referrers, past the limit of 3: the rest are never asked
    }
    {
        auto r = fn.lookup_many({"a", "boom", "c"}, {}, 100);
        CHECK_FALSE(r.has_value());
    }
    {
        auto r = DefinitionReferrersFn{}.lookup_many({"a"}, {}, 5);
        CHECK_FALSE(r.has_value());
    }
}

// The production closure's batch form, with NO double in front: 22 schedules over two definitions
// fill the limit of 21 on the first source, so the workflow source is never read and a fault there
// cannot matter; with room to spare (a larger limit) the same fault fails the whole answer, closed.
// Turns red if `make_definition_referrers_fn` loses its batch form (the one-id fallback reads the
// workflow source for the first id and fails) or stops skipping later sources once the limit is full.
TEST_CASE("7921: the real batched lookup stops at the limit before it reads a later source",
          "[pg][workflow][referrers][7921]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ScheduleEngine schedules{pool};
    WorkflowEngine workflows{pool};
    PolicyStore policies{pool};
    REQUIRE(schedules.is_open());
    REQUIRE(policies.is_open());
    const auto fn = yuzu::server::make_definition_referrers_fn(&schedules, &workflows, &policies);

    for (int i = 0; i < 22; ++i)
        REQUIRE(schedules.create_schedule(schedule_naming(i % 2 == 0 ? "def-a" : "def-b")).has_value());
    const std::vector<std::string> ids{"def-a", "def-b"};
    const std::size_t limit = yuzu::server::kMaxReferrersListed + 1;

    yuzu::test::SqlFault broken(
        pool, "ALTER TABLE workflow_engine.workflows RENAME TO workflows_gone",
        "ALTER TABLE workflow_engine.workflows_gone RENAME TO workflows");
    broken.arm();
    auto full = fn.lookup_many(ids, {}, limit);
    auto roomy = fn.lookup_many(ids, {}, 100);
    broken.repair();
    REQUIRE(full.has_value());
    CHECK(full->size() == limit);
    for (const auto& r : *full)
        CHECK(r.kind == "schedule");
    CHECK_FALSE(roomy.has_value()); // 22 < 100: the workflow source is read, fails, and fails closed

    auto healthy = fn.lookup_many(ids, {}, 100);
    REQUIRE(healthy.has_value());
    CHECK(healthy->size() == 22);
}

// ═══════════════════════════════════════════════════════════════════════════
// #7921 item 1, fix round: lease counts, hostile ids, closure parity, wiring, degraded sources
// ═══════════════════════════════════════════════════════════════════════════

namespace {

/// A pool whose every successful checkout bumps `leases` (the acquire-wait observer fires once per
/// lease, including the idle-hit fast path). Reset `leases` after the stores are constructed: their
/// migrations lease too.
PgPool::Options counting_pool_options(const std::string& dsn, std::atomic<int>& leases) {
    PgPool::Options opts;
    opts.conninfo = dsn;
    opts.size = 4;
    opts.observer.on_acquire_wait_seconds = [&leases](double) { leases.fetch_add(1); };
    return opts;
}

using ReferrerKey = std::set<std::pair<std::string, std::string>>;

ReferrerKey referrer_keys(const yuzu::server::DefinitionReferrersFn::Result& r) {
    REQUIRE(r.has_value());
    ReferrerKey keys;
    for (const auto& x : *r)
        keys.emplace(x.kind, x.id);
    return keys;
}

std::string workflow_naming_quoted(const std::string& definition_id, const std::string& name) {
    // single-quoted YAML scalar: backslash and double quote are literal, only ' needs doubling
    return "apiVersion: yuzu.io/v1alpha1\nkind: Workflow\nmetadata:\n  displayName: " + name +
           "\nspec:\n  steps:\n    - instruction: '" + definition_id + "'\n";
}

std::string fragment_naming_quoted(const std::string& definition_id, const std::string& id) {
    return "apiVersion: yuzu.io/v1alpha1\nkind: PolicyFragment\nid: " + id + "\ndisplayName: " + id +
           "\nspec:\n  check:\n    instruction: '" + definition_id + "'\n    compliance: \"true\"\n";
}

} // namespace

// THE bound evidence: counted in pooled LEASES (each store read is one lease), through the
// production closure with no double in front. The batched lookup over 500 ids costs exactly the
// three source reads, the held-by read over 60 fragments costs one, and a blocked 409 DELETE costs
// the same number of leases for a 5-definition pack as for a 500-definition one. Turns red if the
// batch form is lost (1500 leases), `policies_using_fragments` goes back to one read per fragment
// (60), a store takes a lease per id, or the route stops using `lookup_many`. It counts leases, not
// statements: a store that looped per id on ONE lease would not turn it red (the single
// `= ANY($1::text[])` statement in each store method is what rules that out).
TEST_CASE("7921: lease counts: the lookup, the held-by read and the blocked route cost a fixed "
          "number of pooled leases",
          "[pg][workflow][product_pack][referrers][7921]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    std::atomic<int> leases{0};
    PgPool pool{counting_pool_options(db.dsn(), leases)};
    ScheduleEngine schedules{pool};
    WorkflowEngine workflows{pool};
    PolicyStore policies{pool};
    REQUIRE(schedules.is_open());
    REQUIRE(policies.is_open());
    const auto fn = yuzu::server::make_definition_referrers_fn(&schedules, &workflows, &policies);
    REQUIRE(fn.has_batch());

    std::vector<std::string> ids;
    for (int i = 0; i < 500; ++i)
        ids.push_back("lease-def-" + std::to_string(i));
    leases = 0;
    auto clear = fn.lookup_many(ids, {}, yuzu::server::kMaxReferrersListed + 1);
    REQUIRE(clear.has_value());
    CHECK(clear->empty());
    CHECK(leases.load() == 3); // schedule, workflow, policy fragment: one read each

    std::vector<std::string> fragments;
    for (int i = 0; i < 60; ++i)
        fragments.push_back("lease-frag-" + std::to_string(i));
    leases = 0;
    auto held = policies.policies_using_fragments(fragments, 4);
    REQUIRE(held.has_value());
    CHECK(leases.load() == 1);

    // Route level: the blocked 409 costs the same for a small and a large pack.
    ExecHarness h(pool, true, nullptr, true, /*with_workflow_engine=*/true, true,
                  /*with_product_pack_store=*/true, {}, {}, false, {}, {}, {}, {}, fn, &policies);
    std::vector<std::string> small_ids, big_ids;
    auto small = h.product_pack_store->install(many_definitions_bundle(5, "small-pack"),
                                               fake_definition_installer(small_ids, "small-def-"));
    auto big = h.product_pack_store->install(many_definitions_bundle(500, "big-pack"),
                                             fake_definition_installer(big_ids, "big-def-"));
    REQUIRE((small.has_value() && big.has_value()));
    REQUIRE(schedules.create_schedule(schedule_naming("small-def-1")).has_value());
    REQUIRE(schedules.create_schedule(schedule_naming("big-def-1")).has_value());

    const auto blocked_leases = [&](const std::string& pack_id) {
        leases = 0;
        auto del = h.sink.Delete("/api/product-packs/" + pack_id);
        REQUIRE(del);
        CHECK(del->status == 409);
        return leases.load();
    };
    const int small_cost = blocked_leases(*small);
    const int big_cost = blocked_leases(*big);
    CHECK(small_cost >= 3);
    CHECK(big_cost == small_cost);
}

// Ids that would break a hand-built array literal or an unescaped filter (a space, a double quote,
// a comma, braces, a backslash) are matched EXACTLY through all three batch reads, never split, and
// never an invalid-text-representation error (22P02); decoys that are pieces of the id are not
// matched.
TEST_CASE("7921: hostile definition ids are matched exactly by the batched reads",
          "[pg][workflow][referrers][7921]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ScheduleEngine schedules{pool};
    WorkflowEngine workflows{pool};
    PolicyStore policies{pool};
    REQUIRE(schedules.is_open());
    REQUIRE(policies.is_open());
    const auto fn = yuzu::server::make_definition_referrers_fn(&schedules, &workflows, &policies);

    const std::string hostile = "a b\"c,d{e}f\\g";
    auto s = schedules.create_schedule(schedule_naming(hostile));
    auto w = workflows.create_workflow(workflow_naming_quoted(hostile, "hostile-wf"));
    auto f = yuzu::test::create_fragment_for_test(policies, fragment_naming_quoted(hostile, "frag-hostile"));
    REQUIRE((s && w && f));
    // decoys: the pieces a naive split would produce
    REQUIRE(schedules.create_schedule(schedule_naming("a b")).has_value());
    REQUIRE(schedules.create_schedule(schedule_naming("c")).has_value());
    REQUIRE(workflows.create_workflow(workflow_naming_quoted("d{e}f\\g", "decoy-wf")).has_value());
    REQUIRE(yuzu::test::create_fragment_for_test(policies, fragment_naming_quoted("c,d", "frag-decoy")).has_value());

    auto many = fn.lookup_many({hostile, "plain-id"}, {}, 100);
    CHECK(referrer_keys(many) == ReferrerKey{{"schedule", *s}, {"workflow", *w},
                                             {"policy fragment", *f}});
    // and the same through the single-id form (a parameter, never an array)
    CHECK(referrer_keys(fn(hostile)) == referrer_keys(many));
    // exclusions with hostile ids are exact too
    yuzu::server::DefinitionReferrerExclusions ex;
    ex.workflow_ids = {*w};
    CHECK(referrer_keys(fn.lookup_many({hostile}, ex, 100)) ==
          ReferrerKey{{"schedule", *s}, {"policy fragment", *f}});
}

// The single-id and batch closures are two SQL shapes of one question (the schedule source reads
// full rows capped at 5000 in one, ids with a LIMIT in the other): they must answer the same set
// for the same id, with and without exclusions, for an id with every kind of referrer, one with
// some, and one with none.
TEST_CASE("7921: the one-id and batch forms of the production closure answer the same set",
          "[pg][workflow][referrers][7921]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ScheduleEngine schedules{pool};
    WorkflowEngine workflows{pool};
    PolicyStore policies{pool};
    REQUIRE(schedules.is_open());
    REQUIRE(policies.is_open());
    const auto fn = yuzu::server::make_definition_referrers_fn(&schedules, &workflows, &policies);

    auto s1 = schedules.create_schedule(schedule_naming("def-a"));
    auto s2 = schedules.create_schedule(schedule_naming("def-a"));
    auto w1 = workflows.create_workflow(workflow_naming("def-a", "wf-a"));
    auto w2 = workflows.create_workflow(workflow_naming("def-b", "wf-b"));
    auto f1 = yuzu::test::create_fragment_for_test(policies, fragment_naming("def-a", "frag-a"));
    auto f2 = yuzu::test::create_fragment_for_test(policies, fragment_naming("def-b", "frag-b"));
    REQUIRE((s1 && s2 && w1 && w2 && f1 && f2));

    yuzu::server::DefinitionReferrerExclusions none, exclude_some;
    exclude_some.workflow_ids = {*w1};
    exclude_some.fragment_ids = {*f2};
    for (const char* id : {"def-a", "def-b", "def-none"}) {
        INFO("definition " << id);
        for (const auto* ex : {&none, &exclude_some}) {
            const auto single = referrer_keys(fn(id, *ex));
            const auto batch = referrer_keys(fn.lookup_many({id}, *ex, 100));
            CHECK(single == batch);
        }
    }
    // the fixture is not vacuous
    CHECK(referrer_keys(fn("def-a", none)).size() == 4);
    CHECK(referrer_keys(fn("def-a", exclude_some)).size() == 3);
    CHECK(referrer_keys(fn("def-none", none)).empty());
}

// has_batch() tells the production closure from one rebuilt around it: wrapping it in a lambda (as
// the tests' helpers once did) silently drops the batch form, and `lookup_many` then asks per id.
TEST_CASE("7921: has_batch is true for the production closure and false for a wrapped one",
          "[workflow][referrers][7921]") {
    using yuzu::server::DefinitionReferrersFn;
    const auto production = yuzu::server::make_definition_referrers_fn(nullptr, nullptr, nullptr);
    CHECK(production.has_batch());
    CHECK(static_cast<bool>(production));
    const DefinitionReferrersFn wrapped{
        [&](const std::string& id, const yuzu::server::DefinitionReferrerExclusions& ex) {
            return production(id, ex);
        }};
    CHECK(static_cast<bool>(wrapped));
    CHECK_FALSE(wrapped.has_batch());
    CHECK_FALSE(DefinitionReferrersFn{}.has_batch());
    CHECK_FALSE(DefinitionReferrersFn::with_batch(DefinitionReferrersFn{}, {}).has_batch());
    CHECK(DefinitionReferrersFn::with_batch(
              wrapped,
              [](const std::vector<std::string>&, const yuzu::server::DefinitionReferrerExclusions&,
                 std::size_t) { return DefinitionReferrersFn::Result{}; })
              .has_batch());
}

// A referrer source that cannot be read (here each of the three tables in turn is moved aside) is a
// 503 with the retry hint, never a 409 or a 200, and the pack and its definition stay: the check
// fails closed in front of the PRODUCTION closure.
TEST_CASE("7921: an unreadable referrer source answers 503 with retry_after_ms and uninstalls "
          "nothing",
          "[pg][workflow][product_pack][7921]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ScheduleEngine schedules{pool};
    WorkflowEngine workflows{pool};
    PolicyStore policies{pool};
    REQUIRE(schedules.is_open());
    REQUIRE(policies.is_open());
    ExecHarness h(pool, true, nullptr, true, /*with_workflow_engine=*/true, true,
                  /*with_product_pack_store=*/true, {}, {}, false, {}, {}, {}, {},
                  yuzu::server::make_definition_referrers_fn(&schedules, &workflows, &policies),
                  &policies);
    auto install = h.sink.Post("/api/product-packs", kPackWithDefinition, "text/x-yaml");
    REQUIRE(install);
    REQUIRE(install->status == 201);
    const auto pack_id = nlohmann::json::parse(install->body).at("id").get<std::string>();
    const auto def_id = pack_definition_id(*h.product_pack_store, pack_id);

    struct Source {
        const char* table;
        const char* moved;
    };
    for (const Source src : {Source{"schedule_engine.schedules", "schedules_gone"},
                             Source{"workflow_engine.workflows", "workflows_gone"},
                             Source{"policy_store.policy_fragments", "policy_fragments_gone"}}) {
        INFO("source " << src.table);
        h.audit_calls.clear();
        const std::string schema = std::string(src.table).substr(0, std::string(src.table).find('.'));
        const std::string name = std::string(src.table).substr(schema.size() + 1);
        yuzu::test::SqlFault broken(pool,
                                    "ALTER TABLE " + std::string(src.table) + " RENAME TO " + src.moved,
                                    "ALTER TABLE " + schema + "." + src.moved + " RENAME TO " + name);
        broken.arm();
        auto del = h.sink.Delete("/api/product-packs/" + pack_id);
        broken.repair();
        REQUIRE(del);
        CHECK(del->status == 503);
        CHECK(nlohmann::json::parse(del->body)["error"]["retry_after_ms"] == 5000);
        REQUIRE(h.audit_calls.size() == 1);
        CHECK(h.audit_calls[0].result == "error");
        CHECK(h.audit_calls[0].detail == "referrer_check_unavailable");
        auto still_pack = h.product_pack_store->get(pack_id);
        REQUIRE(still_pack.has_value());
        CHECK(still_pack->has_value());
        auto still_def = h.instructions->get_definition(def_id);
        REQUIRE(still_def.has_value());
        CHECK(still_def->has_value());
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// #7921 item 1, adversarial-review round: route-level held-by leases, detail-row tolerance, order
// ═══════════════════════════════════════════════════════════════════════════

// The held-by read THROUGH THE ROUTE: otherwise-equivalent packs (one definition, one own fragment a
// policy holds, the rest unheld, a schedule naming the definition so each DELETE is a 409) with 5
// and with 60 own fragments cost the same number of pooled leases. Turns red if the route goes back
// to one `policies_using_fragments` (or `query_policies`) per own fragment: the 60-fragment pack
// would then cost 55 more leases.
TEST_CASE("7921: the blocked DELETE costs the same leases for 5 and for 60 own fragments",
          "[pg][workflow][product_pack][7921]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    std::atomic<int> leases{0};
    PgPool pool{counting_pool_options(db.dsn(), leases)};
    ScheduleEngine schedules{pool};
    WorkflowEngine workflows{pool};
    PolicyStore policies{pool};
    REQUIRE(schedules.is_open());
    REQUIRE(policies.is_open());
    ExecHarness h(pool, true, nullptr, true, /*with_workflow_engine=*/true, true,
                  /*with_product_pack_store=*/true, {}, {}, false, {}, {}, {}, {},
                  yuzu::server::make_definition_referrers_fn(&schedules, &workflows, &policies),
                  &policies);

    // Installs a pack named `prefix`pack of one real definition and `fragments` own fragments that
    // name it, holds fragment 0 with a policy and puts a schedule on the definition.
    const auto install_pack = [&](const std::string& prefix, int fragments) {
        std::string yaml = own_items_bundle(0, fragments).yaml;
        yaml.replace(yaml.find("name: own-items"), std::string("name: own-items").size(),
                     "name: " + prefix + "pack");
        std::string def_id;
        int n = 0;
        auto install_fn = [&](const std::string& kind,
                              const std::string&) -> std::expected<std::string, std::string> {
            if (kind == "InstructionDefinition") {
                InstructionDefinition d;
                d.name = prefix + "def";
                d.type = "question";
                d.plugin = "os_info";
                d.action = "os_name";
                auto id = h.instructions->create_definition(d);
                if (id)
                    def_id = *id;
                return id;
            }
            return yuzu::test::create_fragment_for_test(policies,
                fragment_naming(def_id, prefix + "frag-" + std::to_string(n++)));
        };
        auto installed = h.product_pack_store->install(yaml, install_fn);
        REQUIRE(installed.has_value());
        REQUIRE(n == fragments);
        REQUIRE(policies.create_policy(policy_using(prefix + "frag-0")).has_value());
        REQUIRE(schedules.create_schedule(schedule_naming(def_id)).has_value());
        return *installed;
    };
    const std::string small = install_pack("s-", 5);
    const std::string big = install_pack("b-", 60);

    const auto blocked_leases = [&](const std::string& pack_id) {
        leases = 0;
        auto del = h.sink.Delete("/api/product-packs/" + pack_id);
        REQUIRE(del);
        CHECK(del->status == 409);
        return leases.load();
    };
    const int small_cost = blocked_leases(small);
    const int big_cost = blocked_leases(big);
    CHECK(small_cost >= 4); // pack read, held-by read, three sources
    CHECK(big_cost == small_cost);
}

// The held-by read needs only each holding policy's id and name, so a policy whose DETAIL rows
// cannot be loaded (here `policy_triggers` is moved aside, which `load_policy_details` reads) still
// refuses the uninstall with a 409 that names the policy, and does not turn it into a 503. Turns red
// if the held-by read goes back to `query_policies` (which loads the details and fails the read).
TEST_CASE("7921: a policy whose detail rows cannot load still blocks the uninstall with a 409",
          "[pg][workflow][product_pack][7921]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ScheduleEngine schedules{pool};
    WorkflowEngine workflows{pool};
    PolicyStore policies{pool};
    REQUIRE(schedules.is_open());
    REQUIRE(policies.is_open());
    ExecHarness h(pool, true, nullptr, true, /*with_workflow_engine=*/true, true,
                  /*with_product_pack_store=*/true, {}, {}, false, {}, {}, {}, {},
                  yuzu::server::make_definition_referrers_fn(&schedules, &workflows, &policies),
                  &policies);
    std::string def_id, own_policy_id;
    const std::string pack_id = install_def_fragment_pack(h, policies, "frag-detail",
                                                          /*with_policy_item=*/false, def_id,
                                                          own_policy_id);
    auto holder = policies.create_policy(policy_using("frag-detail"));
    REQUIRE(holder.has_value());
    h.audit_calls.clear();

    yuzu::test::SqlFault broken(pool,
                                "ALTER TABLE policy_store.policy_triggers RENAME TO policy_triggers_gone",
                                "ALTER TABLE policy_store.policy_triggers_gone RENAME TO policy_triggers");
    broken.arm();
    // the detail load really does fail while the table is aside
    CHECK_FALSE(policies.query_policies(PolicyQuery{.fragment_filter = "frag-detail", .limit = 4})
                    .has_value());
    auto del = h.sink.Delete("/api/product-packs/" + pack_id);
    broken.repair();
    REQUIRE(del);
    CHECK(del->status == 409);
    const auto msg = nlohmann::json::parse(del->body).at("error").at("message").get<std::string>();
    CHECK(msg.find("policy fragment frag-detail (used by policy " + *holder) != std::string::npos);
    REQUIRE(h.audit_calls.size() == 1);
    CHECK(h.audit_calls[0].detail == "referenced");
    auto still_pack = h.product_pack_store->get(pack_id);
    REQUIRE(still_pack.has_value());
    CHECK(still_pack->has_value());
}

namespace {

/// Installs the one-definition pack and returns its pack id and definition id (the route-order tests).
std::pair<std::string, std::string> install_one_definition_pack(ExecHarness& h) {
    auto install = h.sink.Post("/api/product-packs", kPackWithDefinition, "text/x-yaml");
    REQUIRE(install);
    REQUIRE(install->status == 201);
    const auto pack_id = nlohmann::json::parse(install->body).at("id").get<std::string>();
    return {pack_id, pack_definition_id(*h.product_pack_store, pack_id)};
}

} // namespace

// The batch route's 409 lists the referrer KINDS in a fixed order: schedules, then workflows, then
// policy fragments (the order the sources are read). Turns red if the sources are reordered.
TEST_CASE("7921: the batch route lists schedule, then workflow, then policy fragment",
          "[pg][workflow][product_pack][7921]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ScheduleEngine schedules{pool};
    WorkflowEngine workflows{pool};
    PolicyStore policies{pool};
    REQUIRE(schedules.is_open());
    REQUIRE(policies.is_open());
    ExecHarness h(pool, true, nullptr, true, /*with_workflow_engine=*/true, true,
                  /*with_product_pack_store=*/true, {}, {}, false, {}, {}, {}, {},
                  yuzu::server::make_definition_referrers_fn(&schedules, &workflows, &policies),
                  &policies);
    const auto [pack_id, def_id] = install_one_definition_pack(h);
    auto frag = yuzu::test::create_fragment_for_test(policies, fragment_naming(def_id, "foreign-frag"));
    auto wf = workflows.create_workflow(workflow_naming(def_id, "foreign-wf"));
    auto sched = schedules.create_schedule(schedule_naming(def_id));
    REQUIRE((frag && wf && sched));

    auto del = h.sink.Delete("/api/product-packs/" + pack_id);
    REQUIRE(del);
    CHECK(del->status == 409);
    const auto msg = nlohmann::json::parse(del->body).at("error").at("message").get<std::string>();
    CHECK(msg.find("3 items still use one of its definitions: schedule " + *sched + ", workflow " +
                   *wf + ", policy fragment foreign-frag.") != std::string::npos);
}

// 22 referrers of ONE kind: the batch stops at the cap of 21, so the 409 counts 21, lists 20 and
// ends ", and 1 more". Turns red if the cap, the listed count or the suffix changes.
TEST_CASE("7921: the batch route with 22 referrers of one kind counts 21 and lists 20",
          "[pg][workflow][product_pack][7921]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ScheduleEngine schedules{pool};
    WorkflowEngine workflows{pool};
    PolicyStore policies{pool};
    REQUIRE(schedules.is_open());
    REQUIRE(policies.is_open());
    ExecHarness h(pool, true, nullptr, true, /*with_workflow_engine=*/true, true,
                  /*with_product_pack_store=*/true, {}, {}, false, {}, {}, {}, {},
                  yuzu::server::make_definition_referrers_fn(&schedules, &workflows, &policies),
                  &policies);
    const auto [pack_id, def_id] = install_one_definition_pack(h);
    for (int i = 0; i < 22; ++i)
        REQUIRE(schedules.create_schedule(schedule_naming(def_id)).has_value());

    auto del = h.sink.Delete("/api/product-packs/" + pack_id);
    REQUIRE(del);
    CHECK(del->status == 409);
    const auto msg = nlohmann::json::parse(del->body).at("error").at("message").get<std::string>();
    CHECK(msg.find("21 items still use one of its definitions: schedule ") != std::string::npos);
    CHECK(count_of(msg, "schedule ") == 20);
    CHECK(msg.find(", and 1 more. Remove each of them") != std::string::npos);
}

// sg10 / UP-1: the legacy execute route refuses a params key the agent would truncate with a 400
// before the execution row, the approval or the dispatch.
TEST_CASE("POST /api/instructions/:id/execute: a params key with a NUL or control byte is refused 400 "
          "(sg10)",
          "[pg][workflow][execute][security][sg10]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool);
    h.make_def("def-SG10", "Sg10");
    h.dispatch_cmd_override = "cmd-sg10";
    h.dispatch_sent_override = 3;
    for (const char* key : {"targets\\u0000x", "a\\u0007b"}) {
        auto res = h.sink.Post("/api/instructions/def-SG10/execute",
                               std::string(R"({"agent_ids":["a1"],"params":{")") + key + R"(":"h"}})");
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(res->body.find("param_key_invalid") != std::string::npos);
    }
    CHECK(h.last_dispatch_execution_id.empty());
    int denied = 0;
    for (const auto& a : h.audit_calls)
        if (a.action == "instruction.execute" && a.result == "denied" &&
            a.detail.find("reason=param_key_invalid") != std::string::npos)
            ++denied;
    CHECK(denied == 2);
    CHECK(h.metrics
              .counter("yuzu_server_dispatch_target_rejected_total",
                       {{"route", "instruction_execute"}, {"reason", "param_key_invalid"}})
              .value() == 2.0);
}

// ── WP06 F4 on G01 (D5, D8): pack install authorises a fragment's instructions ───────────────────
//
// A pack's PolicyFragment is stored through the same authoriser as POST /api/policy-fragments: the
// installing principal must be authorised for every instruction it names, and the answers are
// stored as the snapshot (two fields each). Unwired refuses (503). The refusal keeps its class
// through the pack's string-typed error: 403 refused, 503 unavailable, and an UNKNOWN instruction
// stays a plain 400 (a validation error, not an authorisation one).

namespace {

constexpr const char* kPackFragmentNamingPreExisting =
    "apiVersion: yuzu.io/v1alpha1\n"
    "kind: ProductPack\n"
    "name: pack-fragment-only\n"
    "version: 1.0.0\n"
    "description: pack containing one policy fragment\n"
    "---\n"
    "apiVersion: yuzu.io/v1alpha1\n"
    "kind: PolicyFragment\n"
    "id: pack-frag\n"
    "displayName: pack-frag\n"
    "spec:\n"
    "  check:\n"
    "    instruction: pre.existing\n"
    "    compliance: \"true\"\n";

constexpr const char* kPackFragmentNamingNothing =
    "apiVersion: yuzu.io/v1alpha1\n"
    "kind: ProductPack\n"
    "name: pack-fragment-none\n"
    "version: 1.0.0\n"
    "description: pack containing a fragment that names no instruction\n"
    "---\n"
    "apiVersion: yuzu.io/v1alpha1\n"
    "kind: PolicyFragment\n"
    "id: pack-frag-none\n"
    "displayName: pack-frag-none\n";

// An instruction that exists before the pack: a pack cannot name its OWN definition (the pack's
// InstructionDefinition arm never sets an id, so the store generates one).
void define_pre_existing(ExecHarness& h) {
    InstructionDefinition d;
    d.id = "pre.existing";
    d.name = d.id;
    d.version = "1.0.0";
    d.type = "question";
    d.plugin = "os_info";
    d.action = "os_name";
    d.enabled = true;
    REQUIRE(h.instructions->create_definition(d).has_value());
}

yuzu::server::InstructionAuthority pack_authority_refused(int status, std::string message) {
    yuzu::server::InstructionAuthority a;
    a.ok = false;
    a.status = status;
    a.message = std::move(message);
    return a;
}

} // namespace

#define WP06_PACK_FRAGMENT_HARNESS(h, policies)                                                   \
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);                                                \
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};                                               \
    PolicyStore policies{pool};                                                                   \
    REQUIRE(policies.is_open());                                                                  \
    ExecHarness h(pool, true, nullptr, true, /*with_workflow_engine=*/false, true,                \
                  /*with_product_pack_store=*/true, {}, {}, false, {}, {}, {}, {}, {}, &policies, \
                  false, /*wire_authorize_instruction=*/true);                                    \
    define_pre_existing(h)

TEST_CASE("POST /api/product-packs (D5): a fragment naming an unknown instruction is a 400, not a "
          "403, and nothing is stored",
          "[pg][workflow][product_pack][authoring][d5]") {
    WP06_PACK_FRAGMENT_HARNESS(h, policies);
    h.authorize_instruction_fn = [](const httplib::Request&, const std::string& id) {
        return pack_authority_refused(400, "unknown instruction (or one with no plugin.action): " + id);
    };
    auto res = h.sink.Post("/api/product-packs", kPackFragmentNamingPreExisting, "text/x-yaml");
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(res->body.find("unknown instruction") != std::string::npos);
    auto frag = policies.get_fragment("pack-frag");
    REQUIRE(frag.has_value());
    CHECK_FALSE(frag->has_value());
}

TEST_CASE("POST /api/product-packs (D5): a principal the authoriser refuses gets 403 and nothing "
          "is stored",
          "[pg][workflow][product_pack][authoring][d5]") {
    WP06_PACK_FRAGMENT_HARNESS(h, policies);
    h.authorize_instruction_fn = [](const httplib::Request&, const std::string&) {
        return pack_authority_refused(403, "instruction pre.existing (os_info.os_name): refused");
    };
    auto res = h.sink.Post("/api/product-packs", kPackFragmentNamingPreExisting, "text/x-yaml");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(res->body.find("refused") != std::string::npos);
    CHECK(res->body.find("authz_denied") == std::string::npos); // the marker is never shown
    auto frag = policies.get_fragment("pack-frag");
    REQUIRE(frag.has_value());
    CHECK_FALSE(frag->has_value());
}

TEST_CASE("POST /api/product-packs (fjarvis-3): a refusal by the dispatch gate is worded by its "
          "reason, never as the installer lacking authority",
          "[pg][workflow][product_pack][authoring][d5]") {
    const auto post_refused = [](std::string reason) {
        WP06_PACK_FRAGMENT_HARNESS(h, policies);
        h.authorize_instruction_fn = [reason](const httplib::Request&, const std::string&) {
            auto a = pack_authority_refused(403, "instruction pre.existing (os_info.os_name): gate");
            a.denial_reason = reason;
            return a;
        };
        auto res = h.sink.Post("/api/product-packs", kPackFragmentNamingPreExisting, "text/x-yaml");
        REQUIRE(res);
        CHECK(res->status == 403);
        // The refusal's own token reaches the caller in error.reason (CDX-07), not only in the text.
        CHECK(nlohmann::json::parse(res->body).at("error").value("reason", "") == reason);
        return res->body;
    };
    constexpr std::string_view kGrantWording = "is not authorized for the installing principal";
    SECTION("approval_required") {
        const auto body = post_refused("approval_required");
        CHECK(body.find(kGrantWording) == std::string::npos);
        CHECK(body.find("needs an approval") != std::string::npos);
    }
    SECTION("kill_switched") {
        const auto body = post_refused("kill_switched");
        CHECK(body.find(kGrantWording) == std::string::npos);
        CHECK(body.find("switched off") != std::string::npos);
    }
    SECTION("second_person_required") {
        const auto body = post_refused("second_person_required");
        CHECK(body.find(kGrantWording) == std::string::npos);
        CHECK(body.find("needs a second person's approval") != std::string::npos);
        CHECK(body.find("four-eyes is enforcing") != std::string::npos);
    }
    SECTION("unclassified") {
        const auto body = post_refused("unclassified");
        CHECK(body.find(kGrantWording) == std::string::npos);
        CHECK(body.find("not an action policy evaluation can dispatch") != std::string::npos);
    }
    SECTION("forbidden keeps the authority wording") {
        CHECK(post_refused("forbidden").find(kGrantWording) != std::string::npos);
    }
}

TEST_CASE("POST /api/product-packs (D5): an authoriser that cannot answer is a 503",
          "[pg][workflow][product_pack][authoring][d5]") {
    WP06_PACK_FRAGMENT_HARNESS(h, policies);
    h.authorize_instruction_fn = [](const httplib::Request&, const std::string&) {
        return pack_authority_refused(503, "instruction store degraded, try again");
    };
    auto res = h.sink.Post("/api/product-packs", kPackFragmentNamingPreExisting, "text/x-yaml");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->body.find("authz_unavailable") == std::string::npos);
    // The token four-eyes.md publishes for an authoring outage (CDX-07), the marker never shown.
    CHECK(nlohmann::json::parse(res->body).at("error").value("reason", "") ==
          "authorization_unavailable");
}

TEST_CASE("POST /api/product-packs (C-g8-4): a 503 a retry cannot clear (an answer with no pair, or "
          "no authoriser wired) carries no retry hint",
          "[pg][workflow][product_pack][authoring][outage]") {
    {
        WP06_PACK_FRAGMENT_HARNESS(h, policies);
        h.authorize_instruction_fn = [](const httplib::Request&, const std::string&) {
            yuzu::server::InstructionAuthority a;
            a.ok = true;
            a.status = 200;
            a.plugin = "os_info"; // no action
            return a;
        };
        auto res = h.sink.Post("/api/product-packs", kPackFragmentNamingPreExisting, "text/x-yaml");
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(nlohmann::json::parse(res->body).at("error").at("retry_after_ms").is_null());
        CHECK(res->body.find("authz_") == std::string::npos); // no marker is ever shown
        // A server defect is not an outage a retry clears: no reason token is invented for it.
        CHECK_FALSE(nlohmann::json::parse(res->body).at("error").contains("reason"));
    }
    {
        YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        PolicyStore policies{pool};
        REQUIRE(policies.is_open());
        ExecHarness h(pool, true, nullptr, true, /*with_workflow_engine=*/false, true,
                      /*with_product_pack_store=*/true, {}, {}, false, {}, {}, {}, {}, {}, &policies,
                      false, /*wire_authorize_instruction=*/false);
        define_pre_existing(h);
        auto res = h.sink.Post("/api/product-packs", kPackFragmentNamingPreExisting, "text/x-yaml");
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(nlohmann::json::parse(res->body).at("error").at("retry_after_ms").is_null());
    }
}

namespace {

const ExecHarness::AuditCall* find_audit(const std::vector<ExecHarness::AuditCall>& calls,
                                         const std::string& action) {
    for (const auto& c : calls)
        if (c.action == action)
            return &c;
    return nullptr;
}

} // namespace

// ── #9402: a pack's Policy document is asked the Forensics:Read decision before it is stored ─────
namespace {

// A pack of one Policy document that uses a stored fragment whose snapshot names `plugin.action`.
struct PackPolicyOnFragment {
    std::string fragment_id;
    std::string yaml;
};

PackPolicyOnFragment pack_policy_on_fragment(PolicyStore& policies, const std::string& plugin,
                                             const std::string& action) {
    const nlohmann::json pairs = {{"pre.existing", {{"plugin", plugin}, {"action", action}}}};
    auto fid = policies.create_fragment(fragment_naming("pre.existing", "pack-pol-frag"), pairs.dump(),
                                        "test-approver");
    REQUIRE(fid.has_value());
    return {*fid,
            "apiVersion: yuzu.io/v1alpha1\nkind: ProductPack\nname: pack-policy-only\nversion: 1.0.0\n"
            "description: pack containing one policy\n---\n" +
                policy_using(*fid)};
}

size_t stored_policies(PolicyStore& policies) {
    auto all = policies.query_policies();
    REQUIRE(all.has_value());
    return all->size();
}

const yuzu::server::ForensicsVisibility kBindDenied{yuzu::server::authz::deny_all()};
const yuzu::server::ForensicsVisibility kBindUnavailable{
    std::unexpected(yuzu::server::ForensicsUnknown::RbacUnavailable)};

} // namespace

TEST_CASE("POST /api/product-packs (#9402): a Policy document on a restricted fragment is refused 403 for a "
          "principal without Forensics:Read, audited, and nothing is stored",
          "[pg][workflow][product_pack][authoring]") {
    WP06_PACK_FRAGMENT_HARNESS(h, policies);
    const auto pack = pack_policy_on_fragment(policies, "certificates", "discover");
    std::string seen;
    h.policy_binding_refusal_fn =
        [&](const httplib::Request&, const std::string& pairs) -> std::optional<yuzu::server::InstructionAuthority> {
        seen = pairs;
        return yuzu::server::restricted_binding_refusal(&yuzu::server::test::forensics_plugin_set(),
                                                        pairs, [] { return kBindDenied; });
    };
    auto res = h.sink.Post("/api/product-packs", pack.yaml, "text/x-yaml");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(res->body.find("Forensics:Read") != std::string::npos);
    CHECK(res->body.find("authz_denied") == std::string::npos); // the marker is never shown
    // The refusal's own token reaches the caller as `error.reason`, as the fragment arm's does.
    CHECK(nlohmann::json::parse(res->body).at("error").value("reason", "") ==
          "forensics_read_required");
    CHECK(seen.find("certificates") != std::string::npos);     // the stored snapshot
    CHECK(stored_policies(policies) == 0);
    const auto* row = find_audit(h.audit_calls, "policy.create");
    REQUIRE(row != nullptr);
    CHECK(row->result == "denied");
    CHECK(row->detail ==
          "reason=instruction_not_authorized dispatch_reason=forensics_read_required source=product_pack");
}

TEST_CASE("POST /api/product-packs (#9402): a Forensics:Read answer that could not be had is a retryable 503, "
          "audited as an error",
          "[pg][workflow][product_pack][authoring][outage]") {
    WP06_PACK_FRAGMENT_HARNESS(h, policies);
    const auto pack = pack_policy_on_fragment(policies, "certificates", "discover");
    h.policy_binding_refusal_fn = [](const httplib::Request&, const std::string& pairs) {
        return yuzu::server::restricted_binding_refusal(&yuzu::server::test::forensics_plugin_set(),
                                                        pairs, [] { return kBindUnavailable; });
    };
    auto res = h.sink.Post("/api/product-packs", pack.yaml, "text/x-yaml");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(nlohmann::json::parse(res->body).at("error").at("retry_after_ms") == 5000);
    CHECK(stored_policies(policies) == 0);
    const auto* row = find_audit(h.audit_calls, "policy.create");
    REQUIRE(row != nullptr);
    CHECK(row->result == "error");
    CHECK(row->detail.find("reason=authorization_unavailable") != std::string::npos);
}

TEST_CASE("POST /api/product-packs (#9402): with no binding decision wired, a Policy document on a fragment "
          "that has a snapshot is refused 503 and nothing is stored",
          "[pg][workflow][product_pack][authoring]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    PolicyStore policies{pool};
    REQUIRE(policies.is_open());
    ExecHarness h(pool, true, nullptr, true, false, true, /*with_product_pack_store=*/true, {}, {},
                  false, {}, {}, {}, {}, {}, &policies, false,
                  /*wire_authorize_instruction=*/false);
    define_pre_existing(h);
    const auto pack = pack_policy_on_fragment(policies, "shellexec", "run");
    auto res = h.sink.Post("/api/product-packs", pack.yaml, "text/x-yaml");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(stored_policies(policies) == 0);
    const auto* row = find_audit(h.audit_calls, "policy.create");
    REQUIRE(row != nullptr);
    CHECK(row->detail.find("reason=authorize_unwired") != std::string::npos);
}

TEST_CASE("POST /api/product-packs (#9402): a Policy document on an unknown fragment is a 400 as the store "
          "words it, nothing is stored and the binding decision is not asked",
          "[pg][workflow][product_pack][authoring]") {
    WP06_PACK_FRAGMENT_HARNESS(h, policies);
    bool asked = false;
    h.policy_binding_refusal_fn =
        [&](const httplib::Request&, const std::string&) -> std::optional<yuzu::server::InstructionAuthority> {
        asked = true;
        return std::nullopt;
    };
    const std::string yaml =
        "apiVersion: yuzu.io/v1alpha1\nkind: ProductPack\nname: pack-policy-only\nversion: 1.0.0\n"
        "description: pack containing one policy\n---\n" +
        policy_using("no-such-fragment");
    auto res = h.sink.Post("/api/product-packs", yaml, "text/x-yaml");
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(res->body.find("fragment 'no-such-fragment' not found") != std::string::npos);
    CHECK_FALSE(asked);
    CHECK(stored_policies(policies) == 0);
    CHECK(find_audit(h.audit_calls, "policy.create") == nullptr); // a validation failure leaves no row
}

TEST_CASE("POST /api/product-packs (#9402): an admitted principal installs the Policy document",
          "[pg][workflow][product_pack][authoring]") {
    WP06_PACK_FRAGMENT_HARNESS(h, policies);
    const auto pack = pack_policy_on_fragment(policies, "certificates", "discover");
    h.policy_binding_refusal_fn = [](const httplib::Request&, const std::string& pairs) {
        return yuzu::server::restricted_binding_refusal(
            &yuzu::server::test::forensics_plugin_set(), pairs,
            [] { return yuzu::server::ForensicsVisibility{std::nullopt}; });
    };
    auto res = h.sink.Post("/api/product-packs", pack.yaml, "text/x-yaml");
    REQUIRE(res);
    CHECK(res->status == 201);
    CHECK(stored_policies(policies) == 1);
}

// ── #10614: a pack an item of which is refused by authorization is refused whole ─────────────────
namespace {

// A definition the pack ships (stored first, by kind order) beside its refusable documents.
constexpr const char* kPackOwnDefinition =
    "apiVersion: yuzu.io/v1alpha1\nkind: InstructionDefinition\n"
    "name: pack-own-def\nplugin: os_info\naction: os_name\n";

std::string pack_of(const std::vector<std::string>& documents) {
    std::string yaml = "apiVersion: yuzu.io/v1alpha1\nkind: ProductPack\nname: pack-10614\n"
                       "version: 1.0.0\ndescription: d\n";
    for (const auto& d : documents)
        yaml += "---\n" + d;
    return yaml;
}

size_t stored_own_definitions(ExecHarness& h) {
    auto defs = h.instructions->query_definitions({.name_filter = "pack-own-def"});
    REQUIRE(defs.has_value());
    return defs->size();
}

size_t audit_count(const std::vector<ExecHarness::AuditCall>& calls, const std::string& action) {
    return static_cast<size_t>(std::count_if(calls.begin(), calls.end(),
                                             [&](const auto& c) { return c.action == action; }));
}

} // namespace

TEST_CASE("POST /api/product-packs (#10614): a refused fragment refuses the whole pack before "
          "anything is stored",
          "[pg][workflow][product_pack][authoring][four_eyes]") {
    WP06_PACK_FRAGMENT_HARNESS(h, policies);
    int asks = 0;
    h.authorize_instruction_fn = [&asks](const httplib::Request&, const std::string&) {
        ++asks;
        auto a = pack_authority_refused(403, "instruction pre.existing (os_info.os_name): gate");
        a.denial_reason = "second_person_required";
        return a;
    };
    auto res = h.sink.Post(
        "/api/product-packs",
        pack_of({kPackOwnDefinition, fragment_naming("pre.existing", "pack-frag")}), "text/x-yaml");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(nlohmann::json::parse(res->body).at("error").value("reason", "") ==
          "second_person_required");
    CHECK(res->body.find("compensated") == std::string::npos); // nothing was stored to undo
    // The definition the pack ships was never stored, and neither was the fragment.
    CHECK(stored_own_definitions(h) == 0);
    auto frag = policies.get_fragment("pack-frag");
    REQUIRE(frag.has_value());
    CHECK_FALSE(frag->has_value());
    CHECK(asks == 1); // asked by the pre-check only: the store loop never ran
    CHECK(audit_count(h.audit_calls, "policy_fragment.create") == 1);
    const auto* pack = find_audit(h.audit_calls, "product_pack.install");
    REQUIRE(pack != nullptr);
    CHECK(pack->result == "denied");
    CHECK(pack->detail.find("pack refused, nothing stored: PolicyFragment: ") != std::string::npos);
}

TEST_CASE("POST /api/product-packs (#10614): an authoriser outage at the pre-check is a retryable "
          "503 and stores nothing",
          "[pg][workflow][product_pack][authoring][outage]") {
    WP06_PACK_FRAGMENT_HARNESS(h, policies);
    int asks = 0;
    h.authorize_instruction_fn = [&asks](const httplib::Request&, const std::string&) {
        ++asks;
        return pack_authority_refused(503, "instruction store degraded, try again");
    };
    auto res = h.sink.Post(
        "/api/product-packs",
        pack_of({kPackOwnDefinition, fragment_naming("pre.existing", "pack-frag")}), "text/x-yaml");
    REQUIRE(res);
    CHECK(res->status == 503);
    const auto err = nlohmann::json::parse(res->body).at("error");
    CHECK(err.at("retry_after_ms") == 5000);
    CHECK(err.value("reason", "") == "authorization_unavailable");
    CHECK(res->body.find("compensated") == std::string::npos);
    CHECK(asks == 1);
    CHECK(stored_own_definitions(h) == 0);
    const auto* pack = find_audit(h.audit_calls, "product_pack.install");
    REQUIRE(pack != nullptr);
    CHECK(pack->result == "error");
}

TEST_CASE("POST /api/product-packs (#10614): a Policy's binding outage at the pre-check is a "
          "retryable 503 and stores nothing",
          "[pg][workflow][product_pack][authoring][outage]") {
    WP06_PACK_FRAGMENT_HARNESS(h, policies);
    const auto stored = pack_policy_on_fragment(policies, "certificates", "discover");
    int asks = 0;
    h.policy_binding_refusal_fn = [&asks](const httplib::Request&, const std::string& pairs) {
        ++asks;
        return yuzu::server::restricted_binding_refusal(&yuzu::server::test::forensics_plugin_set(),
                                                        pairs, [] { return kBindUnavailable; });
    };
    auto res =
        h.sink.Post("/api/product-packs",
                    pack_of({kPackOwnDefinition, policy_using(stored.fragment_id)}), "text/x-yaml");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(asks == 1); // the pre-check only
    CHECK(nlohmann::json::parse(res->body).at("error").at("retry_after_ms") == 5000);
    CHECK(res->body.find("compensated") == std::string::npos);
    CHECK(stored_own_definitions(h) == 0);
    CHECK(stored_policies(policies) == 0);
}

TEST_CASE("POST /api/product-packs (#10614): a stored fragment the pre-check cannot read is a "
          "retryable 503 before anything is stored",
          "[pg][workflow][product_pack][authoring][outage]") {
    WP06_PACK_FRAGMENT_HARNESS(h, policies);
    const auto stored = pack_policy_on_fragment(policies, "certificates", "discover");
    int asks = 0;
    h.policy_binding_refusal_fn =
        [&asks](const httplib::Request&,
                const std::string&) -> std::optional<yuzu::server::InstructionAuthority> {
        ++asks;
        return std::nullopt;
    };
    // The fragment read fails from here on (the table is gone); the instruction store is untouched.
    PgConn conn{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    PgResult drop = yuzu::server::pg::exec_params(
        conn.get(), "ALTER TABLE policy_store.policy_fragments RENAME TO policy_fragments_gone",
        std::vector<std::string>{});
    REQUIRE(drop.status() == PGRES_COMMAND_OK);
    h.audit_calls.clear();

    auto res =
        h.sink.Post("/api/product-packs",
                    pack_of({kPackOwnDefinition, policy_using(stored.fragment_id)}), "text/x-yaml");
    REQUIRE(res);
    CHECK(res->status == 503);
    const auto err = nlohmann::json::parse(res->body).at("error");
    CHECK(err.value("reason", "") == "authorization_unavailable");
    CHECK(err.at("retry_after_ms") == 5000);
    CHECK(res->body.find("compensated") == std::string::npos); // nothing was stored to undo
    CHECK(asks == 0);
    CHECK(stored_own_definitions(h) == 0);
    const auto* row = find_audit(h.audit_calls, "policy.create");
    REQUIRE(row != nullptr);
    CHECK(row->result == "error");
    CHECK(row->detail == "reason=authorization_unavailable source=product_pack");
}

TEST_CASE("POST /api/product-packs (#10614): a Policy on a stored fragment is asked by the "
          "pre-check over the stored pairs, and its refusal stores nothing",
          "[pg][workflow][product_pack][authoring]") {
    WP06_PACK_FRAGMENT_HARNESS(h, policies);
    const auto stored = pack_policy_on_fragment(policies, "certificates", "discover");
    std::vector<std::string> seen;
    h.policy_binding_refusal_fn =
        [&](const httplib::Request&,
            const std::string& pairs) -> std::optional<yuzu::server::InstructionAuthority> {
        seen.push_back(pairs);
        return yuzu::server::restricted_binding_refusal(&yuzu::server::test::forensics_plugin_set(),
                                                        pairs, [] { return kBindDenied; });
    };
    auto res =
        h.sink.Post("/api/product-packs",
                    pack_of({kPackOwnDefinition, policy_using(stored.fragment_id)}), "text/x-yaml");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(nlohmann::json::parse(res->body).at("error").value("reason", "") ==
          "forensics_read_required");
    REQUIRE(seen.size() == 1); // the pre-check only: the definition was never stored
    CHECK(seen.front().find("certificates") != std::string::npos);
    CHECK(res->body.find("compensated") == std::string::npos);
    CHECK(stored_own_definitions(h) == 0);
    CHECK(stored_policies(policies) == 0);
}

TEST_CASE("POST /api/product-packs (#10614): a pack fragment reusing a stored fragment's id does "
          "not let its Policy bind the stored fragment on the pack's pairs",
          "[pg][workflow][product_pack][authoring]") {
    WP06_PACK_FRAGMENT_HARNESS(h, policies);
    // Stored: fragment "pack-pol-frag" whose snapshot names a Forensics plugin.
    const auto stored = pack_policy_on_fragment(policies, "certificates", "discover");
    h.authorize_instruction_fn = [](const httplib::Request&, const std::string&) {
        yuzu::server::InstructionAuthority a;
        a.ok = true;
        a.status = 200;
        a.plugin = "os_info";
        a.action = "os_name";
        return a;
    };
    std::vector<std::string> seen;
    h.policy_binding_refusal_fn =
        [&](const httplib::Request&,
            const std::string& pairs) -> std::optional<yuzu::server::InstructionAuthority> {
        seen.push_back(pairs);
        return yuzu::server::restricted_binding_refusal(&yuzu::server::test::forensics_plugin_set(),
                                                        pairs, [] { return kBindDenied; });
    };
    // The pack carries its own fragment under the same id (pairs os_info, which the pre-check
    // allows) and a Policy naming that id.
    auto res = h.sink.Post(
        "/api/product-packs",
        pack_of({kPackOwnDefinition, fragment_naming("pre.existing", stored.fragment_id),
                 policy_using(stored.fragment_id)}),
        "text/x-yaml");
    REQUIRE(res);
    // The pack's fragment is not stored (its id is taken), and the Policy is asked again over the
    // fragment it would really bind, the stored one: refused, and what was stored is removed.
    CHECK(res->status == 403);
    CHECK(nlohmann::json::parse(res->body).at("error").value("reason", "") ==
          "forensics_read_required");
    REQUIRE(seen.size() == 2);
    CHECK(seen[0].find("os_info") != std::string::npos);      // pre-check: the pack's pairs
    CHECK(seen[1].find("certificates") != std::string::npos); // install: the stored pairs
    CHECK(stored_own_definitions(h) == 0);
    CHECK(stored_policies(policies) == 0);
    auto still = policies.get_fragment(stored.fragment_id);
    REQUIRE(still.has_value());
    REQUIRE(still->has_value()); // the stored fragment is untouched, its snapshot too
    CHECK((*still)->instruction_pairs.find("certificates") != std::string::npos);
    const auto* pack = find_audit(h.audit_calls, "product_pack.install");
    REQUIRE(pack != nullptr);
    CHECK(pack->detail.find("compensated 1/1") != std::string::npos);
}

TEST_CASE("POST /api/product-packs (#10614): a Policy on the pack's own fragment is asked over the "
          "pairs the pre-check authorized, and its refusal stores nothing",
          "[pg][workflow][product_pack][authoring][four_eyes]") {
    WP06_PACK_FRAGMENT_HARNESS(h, policies);
    h.authorize_instruction_fn = [](const httplib::Request&, const std::string&) {
        yuzu::server::InstructionAuthority a;
        a.ok = true;
        a.status = 200;
        a.plugin = "certificates";
        a.action = "discover";
        return a;
    };
    std::vector<std::string> seen;
    h.policy_binding_refusal_fn =
        [&](const httplib::Request&,
            const std::string& pairs) -> std::optional<yuzu::server::InstructionAuthority> {
        seen.push_back(pairs);
        return yuzu::server::restricted_binding_refusal(&yuzu::server::test::forensics_plugin_set(),
                                                        pairs, [] { return kBindDenied; });
    };
    auto res = h.sink.Post("/api/product-packs",
                           pack_of({kPackOwnDefinition, fragment_naming("pre.existing", "own-frag"),
                                    policy_using("own-frag")}),
                           "text/x-yaml");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(nlohmann::json::parse(res->body).at("error").value("reason", "") ==
          "forensics_read_required");
    REQUIRE(seen.size() == 1); // the pre-check asked, before the fragment existed in the store
    CHECK(seen.front().find("certificates") != std::string::npos);
    // Refused by the pre-check over the pack's own pairs, not stored and then undone: without the
    // in-pack lookup the pre-check would find no stored fragment and pass, and the loop would
    // store the definition and the fragment and then compensate them.
    CHECK(res->body.find("compensated") == std::string::npos);
    const auto* pack_row = find_audit(h.audit_calls, "product_pack.install");
    REQUIRE(pack_row != nullptr);
    CHECK(pack_row->detail.find("compensated") == std::string::npos);
    CHECK(pack_row->detail.find("pack refused, nothing stored: Policy: ") != std::string::npos);
    CHECK(stored_own_definitions(h) == 0);
    auto frag = policies.get_fragment("own-frag");
    REQUIRE(frag.has_value());
    CHECK_FALSE(frag->has_value());
    CHECK(stored_policies(policies) == 0);
    CHECK(audit_count(h.audit_calls, "policy.create") == 1);
}

TEST_CASE("POST /api/product-packs (#10614): an answer that changes after the pre-check stops the "
          "install and removes what it stored",
          "[pg][workflow][product_pack][authoring][four_eyes]") {
    WP06_PACK_FRAGMENT_HARNESS(h, policies);
    int asks = 0;
    h.authorize_instruction_fn = [&asks](const httplib::Request&, const std::string&) {
        if (++asks == 1) { // the pre-check: allowed
            yuzu::server::InstructionAuthority a;
            a.ok = true;
            a.status = 200;
            a.plugin = "os_info";
            a.action = "os_name";
            return a;
        }
        auto a = pack_authority_refused(403, "instruction pre.existing (os_info.os_name): gate");
        a.denial_reason = "second_person_required";
        return a;
    };
    auto res = h.sink.Post(
        "/api/product-packs",
        pack_of({kPackOwnDefinition, fragment_naming("pre.existing", "pack-frag")}), "text/x-yaml");
    REQUIRE(res);
    CHECK(asks == 2);
    CHECK(res->status == 403);
    CHECK(nlohmann::json::parse(res->body).at("error").value("reason", "") ==
          "second_person_required");
    // The definition stored before the refused fragment was removed again.
    CHECK(stored_own_definitions(h) == 0);
    auto frag = policies.get_fragment("pack-frag");
    REQUIRE(frag.has_value());
    CHECK_FALSE(frag->has_value());
    const auto* pack = find_audit(h.audit_calls, "product_pack.install");
    REQUIRE(pack != nullptr);
    CHECK(pack->result == "denied");
    CHECK(pack->detail.find("compensated 1/1") != std::string::npos);
    CHECK(audit_count(h.audit_calls, "policy_fragment.create") == 1);
}

TEST_CASE("POST /api/product-packs (#10614): a document error that is not an authorization answer "
          "still installs the rest (#3479)",
          "[pg][workflow][product_pack][authoring]") {
    WP06_PACK_FRAGMENT_HARNESS(h, policies);
    h.authorize_instruction_fn = [](const httplib::Request&, const std::string& id) {
        return pack_authority_refused(400,
                                      "unknown instruction (or one with no plugin.action): " + id);
    };
    auto res = h.sink.Post(
        "/api/product-packs",
        pack_of({kPackOwnDefinition, fragment_naming("pre.existing", "pack-frag")}), "text/x-yaml");
    REQUIRE(res);
    CHECK(res->status == 201);
    const auto body = nlohmann::json::parse(res->body);
    CHECK(body.at("installed_count") == 1);
    CHECK(body.at("total_items") == 2);
    CHECK(stored_own_definitions(h) == 1);
    // The unknown instruction is audited once, by the store loop, not again by the pre-check.
    CHECK(audit_count(h.audit_calls, "policy_fragment.create") == 1);
}

TEST_CASE("POST /api/product-packs (WP06 F4, C-1): an authoriser that cannot answer is an error in "
          "the audit, never a denial, and the 503 carries a retry hint",
          "[pg][workflow][product_pack][authoring][outage]") {
    WP06_PACK_FRAGMENT_HARNESS(h, policies);
    h.authorize_instruction_fn = [](const httplib::Request&, const std::string&) {
        return pack_authority_refused(503, "authorization could not be checked, try again");
    };
    auto res = h.sink.Post("/api/product-packs", kPackFragmentNamingPreExisting, "text/x-yaml");
    REQUIRE(res);
    CHECK(res->status == 503);
    const auto body = nlohmann::json::parse(res->body);
    CHECK(body.at("error").at("retry_after_ms") == 5000);

    const auto* pack = find_audit(h.audit_calls, "product_pack.install");
    REQUIRE(pack != nullptr);
    CHECK(pack->result == "error");
    // The refused fragment has its own row, named by the fragment, with the fragment route's token.
    const auto* frag = find_audit(h.audit_calls, "policy_fragment.create");
    REQUIRE(frag != nullptr);
    CHECK(frag->result == "error");
    CHECK(frag->target_id == "pack-frag");
    CHECK(frag->detail.find("reason=authorization_unavailable") != std::string::npos);
    CHECK(frag->detail.find("source=product_pack") != std::string::npos);
}

TEST_CASE("POST /api/product-packs (WP06 F4, comp-3): each refused fragment is audited by name "
          "with the denial reason, and an unknown instruction is told apart from a refusal",
          "[pg][workflow][product_pack][authoring][audit]") {
    WP06_PACK_FRAGMENT_HARNESS(h, policies);
    h.authorize_instruction_fn = [](const httplib::Request&, const std::string&) {
        auto a = pack_authority_refused(403, "instruction pre.existing (os_info.os_name): refused");
        a.denial_reason = "forbidden";
        return a;
    };
    auto res = h.sink.Post("/api/product-packs", kPackFragmentNamingPreExisting, "text/x-yaml");
    REQUIRE(res);
    CHECK(res->status == 403);
    {
        const auto* frag = find_audit(h.audit_calls, "policy_fragment.create");
        REQUIRE(frag != nullptr);
        CHECK(frag->result == "denied");
        CHECK(frag->target_id == "pack-frag");
        CHECK(frag->detail ==
              "reason=instruction_not_authorized role=check dispatch_reason=forbidden "
              "source=product_pack");
        const auto* pack = find_audit(h.audit_calls, "product_pack.install");
        REQUIRE(pack != nullptr);
        CHECK(pack->result == "denied");
    }

    h.audit_calls.clear();
    h.authorize_instruction_fn = [](const httplib::Request&, const std::string& id) {
        return pack_authority_refused(400, "unknown instruction: " + id);
    };
    auto unknown = h.sink.Post("/api/product-packs", kPackFragmentNamingPreExisting, "text/x-yaml");
    REQUIRE(unknown);
    CHECK(unknown->status == 400);
    const auto* frag = find_audit(h.audit_calls, "policy_fragment.create");
    REQUIRE(frag != nullptr);
    CHECK(frag->result == "denied");
    CHECK(frag->detail == "reason=instruction_unknown role=check source=product_pack");
}

TEST_CASE("POST /api/product-packs (D5): with no authoriser wired, a fragment that names an "
          "instruction is refused 503, never admitted",
          "[pg][workflow][product_pack][authoring][d5]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    PolicyStore policies{pool};
    REQUIRE(policies.is_open());
    ExecHarness h(pool, true, nullptr, true, false, true, /*with_product_pack_store=*/true, {}, {},
                  false, {}, {}, {}, {}, {}, &policies, false,
                  /*wire_authorize_instruction=*/false);
    define_pre_existing(h);
    auto res = h.sink.Post("/api/product-packs", kPackFragmentNamingPreExisting, "text/x-yaml");
    REQUIRE(res);
    CHECK(res->status == 503);
    auto frag = policies.get_fragment("pack-frag");
    REQUIRE(frag.has_value());
    CHECK_FALSE(frag->has_value());
}

TEST_CASE("POST /api/product-packs (D5, D8): an authorised fragment installs and its snapshot is "
          "the pair the instruction resolves to, two fields",
          "[pg][workflow][product_pack][authoring][d5][d8]") {
    WP06_PACK_FRAGMENT_HARNESS(h, policies);
    h.authorize_instruction_fn = [&h](const httplib::Request&, const std::string& id) {
        yuzu::server::InstructionAuthority a;
        auto def = h.instructions->get_definition(id);
        if (!def || !*def)
            return pack_authority_refused(400, "unknown instruction: " + id);
        a.ok = true;
        a.status = 200;
        a.plugin = (*def)->plugin;
        a.action = (*def)->action;
        return a;
    };
    auto res = h.sink.Post("/api/product-packs", kPackFragmentNamingPreExisting, "text/x-yaml");
    REQUIRE(res);
    REQUIRE(res->status == 201);
    auto frag = policies.get_fragment("pack-frag");
    REQUIRE(frag.has_value());
    REQUIRE(frag->has_value());
    const auto snapshot = nlohmann::json::parse((*frag)->instruction_pairs, nullptr, false);
    CHECK(snapshot ==
          nlohmann::json{{"pre.existing", {{"plugin", "os_info"}, {"action", "os_name"}}}});
    // comp-2: stored in the name of the installing principal.
    CHECK((*frag)->approved_by == "tester");
    CHECK((*frag)->approved_at > 0);
}

TEST_CASE("POST /api/product-packs (D5): a fragment that names no instruction installs with no "
          "authoriser and no snapshot",
          "[pg][workflow][product_pack][authoring][d5]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    PolicyStore policies{pool};
    REQUIRE(policies.is_open());
    ExecHarness h(pool, true, nullptr, true, false, true, /*with_product_pack_store=*/true, {}, {},
                  false, {}, {}, {}, {}, {}, &policies, false,
                  /*wire_authorize_instruction=*/false);
    auto res = h.sink.Post("/api/product-packs", kPackFragmentNamingNothing, "text/x-yaml");
    REQUIRE(res);
    CHECK(res->status == 201);
    auto frag = policies.get_fragment("pack-frag-none");
    REQUIRE(frag.has_value());
    REQUIRE(frag->has_value());
    CHECK((*frag)->instruction_pairs.empty());
}

// Four-eyes P2 (ADR-1009, owner ruling D2 A): the legacy route refuses a workflow with ANY step
// four-eyes refuses BEFORE step one and before the execution row, as the v1 and MCP twins do.
TEST_CASE("workflow execute (four-eyes P2): a three-step workflow whose third step four-eyes "
          "refuses sends nothing for steps one and two and creates no execution",
          "[pg][workflow][executions][execute][four_eyes]") {
    using Reason = yuzu::server::detail::DispatchDenialReason;
    for (const auto reason : {Reason::SecondPersonRequired, Reason::FourEyesStateUnknown}) {
        const std::string token(yuzu::server::detail::to_string(reason));
        INFO(token);
        YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                      /*with_workflow_engine=*/true);
        h.make_def("def-S1", "Step one");
        h.make_def("def-S2", "Step two");
        h.make_def("def-S3", "Step three", "test", "change");
        const std::string yaml = "kind: Workflow\nmetadata:\n  displayName: wf-three\nspec:\n"
                                 "  steps:\n"
                                 "    - instruction: def-S1\n"
                                 "    - instruction: def-S2\n"
                                 "    - instruction: def-S3\n";
        auto wf = h.workflows->create_workflow(yaml);
        REQUIRE(wf.has_value());
        h.four_eyes_hook = [reason](const std::string& plugin,
                                    const std::string& action) -> std::optional<Reason> {
            if (plugin == "test" && action == "change")
                return reason;
            return std::nullopt;
        };
        auto res =
            h.sink.Post("/api/workflows/" + *wf + "/execute", R"({"agent_ids":["agent-A"]})");
        REQUIRE(res);
        CHECK(res->status == (reason == Reason::SecondPersonRequired ? 403 : 500));
        CHECK(h.dispatch_calls == 0); // steps one and two were never sent
        const auto body = nlohmann::json::parse(res->body);
        CHECK(body["error"]["reason"] == token);
        CHECK_FALSE(body["error"].contains("execution_id")); // no execution row was created
        if (reason == Reason::FourEyesStateUnknown)
            CHECK(body["error"]["retry_after_ms"].is_number());
        else
            CHECK(body["error"]["retry_after_ms"].is_null());
        int denied_rows = 0;
        for (const auto& call : h.audit_calls) {
            if (call.action != "workflow.execute")
                continue;
            CHECK(call.result == "denied");
            ++denied_rows;
            CHECK(call.detail.find("reason=" + token) != std::string::npos);
            CHECK(call.detail.find(" step=def-S3 ") != std::string::npos);
            CHECK(call.detail.find("sent=none") != std::string::npos);
        }
        CHECK(denied_rows == 1);
    }
}

TEST_CASE("workflow execute (four-eyes P2): with the pre-check not refusing, the same workflow "
          "runs as before",
          "[pg][workflow][executions][execute][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                  /*with_workflow_engine=*/true);
    h.make_def("def-S1", "Step one");
    h.make_def("def-S2", "Step two");
    auto wf_id = h.make_workflow2("wf-two", "def-S1", "def-S2");
    h.dispatch_sent_override = 1; // each step reaches its one agent
    int asked = 0;
    h.four_eyes_hook = [&asked](const std::string&, const std::string&) {
        ++asked;
        return std::optional<yuzu::server::detail::DispatchDenialReason>{};
    };
    auto res = h.sink.Post("/api/workflows/" + wf_id + "/execute", R"({"agent_ids":["agent-A"]})");
    REQUIRE(res);
    CHECK(res->status == 202);
    CHECK(asked == 2);
    CHECK(h.dispatch_calls == 2);
}

// Four-eyes P2 adversarial review (C4/K3): the legacy pre-check asks the caller's own dispatch
// answer for a step four-eyes refuses, so a caller who may not run the step is told that (and it
// is counted), as the shared chokepoint and the v1/MCP pre-check order it.
TEST_CASE("workflow execute (four-eyes P2, C4): a step the caller may not run is refused for the "
          "caller, not for four-eyes, and the refusal is counted",
          "[pg][workflow][executions][execute][four_eyes]") {
    using Reason = yuzu::server::detail::DispatchDenialReason;
    for (const bool caller_refused : {true, false}) {
        INFO((caller_refused ? "caller lacks the grant" : "caller holds the grant"));
        YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        ExecHarness h(pool, /*with_bus=*/true, /*budget=*/nullptr, /*wire_exec_visible=*/true,
                      /*with_workflow_engine=*/true, true, false, {}, {}, false, {}, {}, {}, {}, {},
                      nullptr, false, /*wire_authorize_instruction=*/false,
                      /*wire_authorize_dispatch=*/true);
        h.make_def("def-S1", "Step one", "test", "change");
        const std::string yaml = "kind: Workflow\nmetadata:\n  displayName: wf-one\nspec:\n"
                                 "  steps:\n"
                                 "    - instruction: def-S1\n";
        auto wf = h.workflows->create_workflow(yaml);
        REQUIRE(wf.has_value());
        h.four_eyes_hook = [](const std::string&, const std::string&) {
            return std::optional<Reason>{Reason::SecondPersonRequired};
        };
        int asked = 0;
        h.authorize_hook = [&](const yuzu::server::DispatchCaller&, std::string_view,
                               std::string_view)
            -> std::expected<CommandCapability, yuzu::server::detail::DispatchDenial> {
            ++asked;
            // Production order: permission first, then four-eyes.
            return std::unexpected(yuzu::server::detail::DispatchDenial{
                caller_refused ? Reason::Forbidden : Reason::SecondPersonRequired, "Test",
                yuzu::server::authz::Operation::Execute});
        };
        auto res =
            h.sink.Post("/api/workflows/" + *wf + "/execute", R"({"agent_ids":["agent-A"]})");
        REQUIRE(res);
        CHECK(asked == 1);
        CHECK(res->status == 403);
        CHECK(h.dispatch_calls == 0);
        const std::string token = caller_refused ? "forbidden" : "second_person_required";
        const auto body = nlohmann::json::parse(res->body);
        CHECK(body["error"]["reason"] == token);
        CHECK(body["error"]["retry_after_ms"].is_null());
        CHECK(h.metrics.counter("yuzu_server_dispatch_denied_total", {{"reason", token}}).value() ==
              1.0);
        int denied_rows = 0;
        for (const auto& call : h.audit_calls)
            if (call.action == "workflow.execute" && call.result == "denied") {
                ++denied_rows;
                CHECK(call.detail.find("reason=" + token) != std::string::npos);
            }
        CHECK(denied_rows == 1);
    }
}
