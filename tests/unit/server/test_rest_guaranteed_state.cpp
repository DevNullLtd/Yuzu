/**
 * test_rest_guaranteed_state.cpp — HTTP-level coverage for the
 * /api/v1/guaranteed-state/ surface added in Guardian PR 2.
 *
 * Pattern matches test_rest_api_tokens.cpp: register RestApiV1 routes
 * against an in-process TestRouteSink and dispatch synthesised
 * httplib::Request objects through the captured handlers. No real HTTP
 * server, no acceptor thread, no #438 TSan trap.
 *
 * Coverage focuses on the wire contract that downstream tooling
 * (dashboard, MCP, CLI) will exercise:
 *   - 201 on create, with rule_id echoed in `data.rule_id`
 *   - 409 (kConflictPrefix mapping) on duplicate name / rule_id
 *   - 200 round-trip GET / list / PUT / DELETE
 *   - 202 on push (PR 2 placeholder; real fan-out is PR 3)
 *   - audit_fn fires for every mutating endpoint
 *
 * Not covered here: agent-side dispatch (test_guardian_engine.cpp), the
 * scope expansion that PR 3 wires into /push.
 */

#include "agent_decommission.hpp"
#include "agent_registry.hpp" // classify_and_authorize_dispatch: the real chokepoint over the real registry
#include "auth_routes.hpp"
#include "baseline_store.hpp"
#include "guardian_audit_only.hpp"
#include "mcp_policy.hpp"
#include "dex_app_perf_model.hpp" // the app-perf read types (slice-2)
#include "dex_perf_model.hpp"     // kDexPerfSql: the canned SQL the perf-live read must send
#include "dispatch_caller.hpp"    // the caller both dispatches of a two-command read must carry
#include "dispatch_denial.hpp"    // #7114: the chokepoint refusal the live stub can return
#include "guaranteed_state_store.hpp"
#include "guardian_push_builder.hpp" // kKnownGuardPairs: the refusal remediation names every pair
#include "guardian_rule_body_shape.hpp" // SG-5: the refusal texts the handlers answer with
#include "management_group_store.hpp"
#include "mfa_step_up.hpp"
#include "oidc_provider.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "rbac_store.hpp"
#include "response_store.hpp"
#include "device_api.hpp"   // the device-OS seam the live route reads for services
#include "dex_api_local.hpp" // ADR-0031 WS-A4: wire the real DexApi seam so the DEX REST cases exercise it
#include "guardian_order_json.hpp" // UP-14 A5a: the shared rendering of the ordering block
#include "guardian_api_local.hpp" // ADR-0031 WS-A4 (ninth family): wire the real GuardianApi seam
#include "mcp_retry.hpp" // kGuardianCensusDeviceTimeoutMessage/Remedy: the 57014 response wording (#7217)
#include "live_outcome.hpp" // the closed outcome vocabulary the pre-seeding walks
#include "live_model.hpp" // kMaxLiveRows: the parser bound the cap-hit test crosses
#include "rest_api_v1.hpp"
#include "request_credential_pin.hpp"
#include "test_dex_perf_api_double.hpp"
#include "test_events_table_lock.hpp"
#include "test_forensics_tier_fixture.hpp" // #4990
#include "test_guardian_api_double.hpp" // ADR-0031 WS-A4 (ninth family): FnGuardianApi
#include "test_network_api_double.hpp"
#include "test_principal_lock_gate.hpp" // yuzu::test::SqlFault: a REAL store fault for the live read degrade
#include "test_real_capability_registry.hpp" // the production capability registry, for the echo/sql row
#include "test_route_sink.hpp"
#include "../test_log_capture.hpp" // LogCapture: the secondary-dispatch WARN line
#include "live_service_ceiling.hpp" // CeilingWrite: the harness's service-ceiling seam
#include "test_verify_api_double.hpp"
#include "web_utils.hpp" // normalise_trusted_origins

#include <catch2/catch_approx.hpp>
#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <httplib.h>
#include <libpq-fe.h>
#include <nlohmann/json.hpp>

#include <yuzu/server/auth.hpp>
#include <yuzu/server/server.hpp> // Config's full definition (auth_routes.hpp only forward-declares it)

#include "../test_helpers.hpp"
#include "test_api_token_pg_helper.hpp" // ApiTokenStorePg — real tokens for the ADR-0017 list-read gate ladder
#include "test_mgmt_group_pg_helper.hpp"
#include "test_rbac_store_pg_helper.hpp" // RbacStorePg — RbacStore is PG-only (ADR-0041)

#include <algorithm>
#include <atomic>
#include <chrono>
#include <expected>
#include <filesystem>
#include <format>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <shared_mutex>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace fs = std::filesystem;
using namespace yuzu::server;
using yuzu::server::pg::PgPool;

namespace {

// ResponseStore is now a migrated Postgres store (ADR-0039) — shares the
// "responsestore" template key with test_response_store.cpp (identical setup).
yuzu::test::PgTestTemplate responsestore_tpl{"responsestore", [](const std::string& dsn) {
    PgPool pool{{.conninfo = dsn, .size = 1}};
    ResponseStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("responsestore template: store failed to migrate");
}};

struct AuditRecord {
    std::string action;
    std::string result;
    std::string target_type;
    std::string target_id;
    std::string detail;
};

std::int64_t now_epoch() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

// Pre-migrated template (see PgTestTemplate in test_helpers.hpp): every
// RestGsHarness below constructs its own GuaranteedStateStore against a clone
// of this schema (ADR-0038 migration). Shared key "guardianstate" — SAME
// spelling as every other GuaranteedStateStore test file's template, so the
// shared-key REPLAY verification (test_helpers.hpp) passes rather than
// failing on a divergent setup callback for the same key.
yuzu::test::PgTestTemplate guardianstate_tpl{"guardianstate", [](const std::string& dsn) {
    yuzu::server::pg::PgPool pool{{.conninfo = dsn, .size = 1}};
    GuaranteedStateStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("guardianstate template: store failed to migrate");
}};

// Shared key "baselinestore" — SAME setup-callback shape as
// test_baseline_store.cpp's own template (ADR-0055 migration), so the
// shared-key replay verification (test_helpers.hpp) passes.
yuzu::test::PgTestTemplate baselinestore_tpl{"baselinestore", [](const std::string& dsn) {
    yuzu::server::pg::PgPool pool{{.conninfo = dsn, .size = 1}};
    BaselineStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("baselinestore template: store failed to migrate");
}};

// A structured spec an agent can arm (a spark and an assertion, each typed): the default for a
// seeded rule, so a full_sync push counts it. Pass spec_json explicitly for a header-only state.
constexpr const char* kArmableSpecJson =
    R"({"spark":{"type":"registry-change","params":{"hive":"HKLM"}},)"
    R"("assertion":{"type":"registry-value-equals","params":{"value_name":"Start","expected":"4"}},)"
    R"("remediation":{"type":"alert-only"}})";

// The device-OS seam of the live route (a kind whose columns depend on the device OS: services). One
// shared object the harness wires into register_routes; a test sets what the lookup answers.
// `lookups` counts the calls, so a test can prove the route reads the OS only after the gates.
struct LiveOsApi final : yuzu::server::DeviceApi {
    std::string os{"linux"};
    bool miss{false};    ///< the device is not in the registry
    bool degrade{false}; ///< the detail read (it also reads the tag store) is degraded
    mutable int lookups{0};
    mutable std::vector<std::string> looked_up;

    [[nodiscard]] std::vector<yuzu::server::DeviceListRow> list_devices() const override { return {}; }
    [[nodiscard]] std::expected<std::optional<yuzu::server::DeviceDetail>,
                                yuzu::server::DeviceReadError>
    lookup_device(const std::string& agent_id) const override {
        ++lookups;
        looked_up.push_back(agent_id);
        if (degrade)
            return std::unexpected(yuzu::server::DeviceReadError::kDegraded);
        if (miss)
            return std::optional<yuzu::server::DeviceDetail>{std::nullopt};
        yuzu::server::DeviceDetail d;
        d.row.agent_id = agent_id;
        d.row.os = os;
        return std::optional<yuzu::server::DeviceDetail>{std::move(d)};
    }
};

struct RestGsHarness {
    // #7553: what the GuardianApi's online-agent provider answers. A test that expects an errored
    // count names its online agents here; `presence_degraded` answers "could not read".
    std::vector<std::string> online_agents;
    bool presence_degraded{false};
    // The live route's device-OS lookup (see LiveOsApi): "linux" for every device unless a test says
    // otherwise.
    std::shared_ptr<LiveOsApi> live_os_api = std::make_shared<LiveOsApi>();

    // Each TempDbFile sits ABOVE its store unique_ptr: members destruct in
    // reverse order, so the store closes its SQLite handle before the backing
    // file (+ -wal/-shm) is removed. RAII replaces the old manual dtor and
    // also covers a ctor REQUIRE throwing mid-construction, which previously
    // leaked all three DBs (#486 / qe-B1).
    //
    // GuaranteedStateStore is migrated to Postgres (ADR-0038): `gs_db_pg` /
    // `gs_pool` replace the old TempDbFile for this store specifically and
    // sit ABOVE `store` for the same reverse-destruction-order reason. Mirrors
    // AuthDbPg's shape (test_auth_db_pg_helper.hpp) — `gs_db_pg` stays
    // `std::optional` and is `.emplace()`d only after the ctor's own SKIP
    // check, so PostgresTestDb is never touched when PG isn't configured.
    std::optional<yuzu::test::PostgresTestDb> gs_db_pg;
    std::optional<yuzu::server::pg::PgPool> gs_pool;
    std::unique_ptr<GuaranteedStateStore> store;

    // Live-info dispatch/poll deps. resp_store is a real ResponseStore (ADR-0039:
    // Postgres-backed) the live endpoint polls, constructed only when the caller
    // supplies a pool (see the constructor's `resp_pool` param); the dispatch stub
    // returns a deterministic command_id so a test can pre-insert the matching
    // response row. live_sent toggles the offline path.
    std::unique_ptr<ResponseStore> resp_store;
    int live_sent{1};
    /// #7114: when set, the dispatch stub answers as the chokepoint does for a refused pair (sent 0,
    /// the denial on the outcome); `live_dispatches` counts the dispatches the route made.
    std::optional<yuzu::server::detail::DispatchDenial> live_denied;
    /// A zero-reach shape: when set, the stub answers `sent == 0` with this applied to the outcome
    /// (a quarantined, unknown-plugin or kill-switched target, or an unreadable gate), the way the
    /// confined dispatch reports why nothing was sent.
    std::function<void(yuzu::server::ConfinedDispatchOutcome&)> live_zero_reach;
    int live_dispatches{0};
    /// A two-command kind (process_tree): every dispatch the route made, in order, with the caller
    /// fields the chokepoint decides on, and per-plugin shapes so ONE of the two commands can be
    /// refused, unreached or throw while the other is answered normally.
    struct LiveCall {
        std::string plugin, action, principal;
        bool principal_is_admin{false};
        yuzu::server::ApprovalProvenance provenance{yuzu::server::ApprovalProvenance::None};
        yuzu::server::authz::VisibleSet exec_visible;
        int leases_held{0}; ///< the live-read leases held at the moment of the dispatch
        std::vector<std::string> ids; ///< the exact send set the dispatch named
    };
    std::vector<LiveCall> live_calls;
    std::map<std::string, yuzu::server::detail::DispatchDenial> live_denied_by_plugin;
    std::map<std::string, std::function<void(yuzu::server::ConfinedDispatchOutcome&)>>
        live_zero_reach_by_plugin;
    std::set<std::string> live_throw_plugins;
    std::string last_live_plugin, last_live_action;
    /// The parameters of the last dispatch (the perf and procperf reads send `sql` and nothing else).
    std::unordered_map<std::string, std::string> last_live_params;
    /// #1788: the confinement set the /live handler derived and threaded into
    /// dispatch. The per-device scoped_perm_fn gate remains this route's
    /// PRIMARY authorization; this is the second, independent check.
    yuzu::server::authz::VisibleSet last_live_exec_visible;
    /// What the wired derivation answers; nullopt = unfiltered.
    yuzu::server::authz::VisibleSet exec_visible_override{};

    // BaselineStore for the baseline-anchored per-device status route.
    // Migrated to Postgres (ADR-0055) — separate clone/pool from gs_db_pg/
    // gs_pool above (its own "baselinestore" template; independent schema).
    std::optional<yuzu::test::PostgresTestDb> bl_db_pg;
    std::optional<yuzu::server::pg::PgPool> bl_pool;
    std::unique_ptr<BaselineStore> baseline_store;
    // A Baseline store whose pool cannot connect, so it constructs CLOSED (is_open() false). Wired
    // into the push route instead of `baseline_store` when closed_baseline_store_arg is set (#5718).
    std::optional<yuzu::server::pg::PgPool> closed_bl_pool;
    std::unique_ptr<BaselineStore> closed_baseline_store;
    bool wire_closed_baseline_store{false};

    // ADR-0017 authorize_list_read confinement for the fleet /guaranteed-state/status
    // route. `rbac_` is a FRESH store with RBAC left disabled (the
    // constructor default, never toggled unless a test calls set_rbac_enabled(true)) —
    // rbac_enforcement_in_effect() then reads legacy-open, so authorize_list_read
    // unconditionally returns AdmitAll and every EXISTING test's happy-path behavior is
    // unchanged by this pair existing. RbacStore is PG-only (ADR-0041) and
    // mgmt_bundle_ is PG-backed (ADR-0042), but this harness already
    // unconditionally requires Postgres for GuaranteedStateStore (the ctor's
    // own SKIP check above), so adding either introduces no new skip condition.
    yuzu::test::RbacStorePg rbac_bundle_;
    RbacStore& rbac_ = *rbac_bundle_;
    yuzu::test::ManagementGroupStorePg mgmt_bundle_;
    ManagementGroupStore& mgmt_ = *mgmt_bundle_;

    // Real AuthRoutes for the fleet /status route's SOLE gate
    // (AuthRoutes::require_list_read, ADR-0017/#3038 fix) — the composition
    // bug this replaces shipped BECAUSE the stub auth_fn/perm_fn below
    // unconditionally granted, so it never exercised the real
    // require_permission/authorize_list_read interaction. Every OTHER route
    // in this harness still uses the stub auth_fn/perm_fn/scoped_perm_fn —
    // this pair is additional, not a replacement. ApiTokenStorePg mints real
    // service-scoped/MCP-tier tokens for the fleet route's ladder tests; this
    // harness already unconditionally requires Postgres (the ctor's own SKIP
    // check above), so this introduces no new skip condition. Declared AFTER
    // rbac_/mgmt_bundle_/api_tokens_ (destroyed BEFORE them, in reverse
    // declaration order) since auth_routes_ holds raw pointers into them.
    Config auth_cfg_{};
    auth::AuthManager auth_mgr_{};
    yuzu::test::ApiTokenStorePg api_tokens_;
    std::shared_mutex oidc_mu_;
    std::unique_ptr<oidc::OidcProvider> oidc_provider_; // empty
    std::unique_ptr<AuthRoutes> auth_routes_;

    std::string session_user{"alice"};
    /// The MCP tier of the token the stub session carries ("" = a cookie session). With
    /// `mirror_supervised_gate` the stub perm_fn applies the supervised ticket rule exactly as the
    /// production mirror does (requires_approval, then the audit-only admission).
    std::string session_mcp_tier;
    bool mirror_supervised_gate{false};
    /// The stub auth_fn holds the request to one credential, as `resolve_session` does.
    bool pinned_auth{false};
    auth::Role session_role{auth::Role::admin};
    // Non-empty simulates a service-scoped API token session (SEC-3: the
    // fleet-wide /guaranteed-state/events branch denies these outright, since
    // require_permission's service-token branch checks only the ITServiceOwner
    // role and never the token's own service-tag scope). Default empty
    // preserves every other test's ordinary-operator session. NOT dead code:
    // still live and used by many tests below (the events-route tests, and —
    // before the fleet /status route migrated to real tokens via
    // service_scoped_token_headers() — its own service-token-denial test).
    std::string session_token_scope_service;
    // The resolved session's auth_source. "local" is a cookie session, which the same-site
    // gate on POST /push applies to; "api_token" is a bearer caller, which it exempts.
    std::string session_auth_source{"local"};
    // Calls the wired guardian_push_fn received (POST /push's fan-out), so a test can prove a
    // refused request never reached it.
    int guardian_push_calls{0};
    // The arguments of the LAST guardian_push_fn call (#5718), so a test can prove the route
    // handed the fan-out the values the request carried, in the right positions.
    std::string last_push_scope;
    bool last_push_full_sync{false};
    bool last_push_emit_verdicts{false};
    // What the wired guardian_push_fn returns: an agent count, -1 for an unparseable scope or
    // -2 for a degraded store the fan-out reads.
    int guardian_push_result{0};
    // The target list the wired fan-out reports to the route's push-intent hook (#5718), in the
    // order the real fan-out would send in. Empty by default: an empty resolved set.
    std::vector<std::string> push_targets;
    // MFA step-up seam, wired into every route that takes one. Unset = permissive. A test sets
    // it to stand in for a failed or stale step-up: a gate returning false has already written
    // its own response and the route stops. `step_up_actions` records every action label the
    // routes passed.
    yuzu::server::StepUpFn step_up;
    std::vector<std::string> step_up_actions;

    // When false, perm_fn denies (403) — lets a test prove the permission gate
    // runs BEFORE any audit emission on the DEX read surface (default grants,
    // preserving every other test's behaviour).
    bool grant_perms{true};

    // When non-empty, the scoped per-device gate denies (403) this agent_id — lets a
    // test prove the per-device scope is enforced on /api/v1/dex/devices/{id}.
    std::string deny_scoped_agent;

    // When non-empty, the scoped gate denies (403) only this operation (e.g.
    // "Execute") — lets a test isolate the Execute floor on /live from the Read
    // floor (#1549 review LOW: the gaps didn't isolate Execute-denied-but-Read-OK).
    std::string deny_scoped_op;

    // When false, audit_fn returns false (simulating a dropped evidence row) so a
    // test can prove audit-on-open fails CLOSED on the REST PII / dispatch surface
    // (#1549 review HIGH). Default true preserves every other test's behaviour.
    bool audit_succeeds{true};

    // When true, audit_fn THROWS (a bad_alloc-class failure) so a test can prove
    // the shared #1647 helper catches it (the throw arm was previously silent) and
    // still fails closed with Sec-Audit-Failed rather than letting it escape.
    bool audit_throws{false};

    // Runs inside every audit write with its result: the window in which production lets a
    // grant, an elevation or a session move between the route's first decision and its dispatch
    // (#7110).
    std::function<void(const std::string& result)> on_audit;

    // When false, the live deps (response_store + command_dispatch_fn) are left
    // unwired so a test can prove /live → 503 when the substrate is unavailable.
    bool wire_live_deps{true};

    // The ONE held-open budget the /live route leases from (`SseSurface::kLiveRead`: per principal 2,
    // across principals 4). Owned here, registered with the routes, so a test can pre-hold leases to
    // reach each cap and read `active()` to prove a lease was returned. `live_global_cap` (a ctor
    // argument) of 0 makes every acquire a global-cap rejection.
    yuzu::server::detail::StreamBudget live_budget;
    /// True = the server is draining or stopping, as the route set reads it (`set_draining_fn`).
    bool live_draining{false};
    /// When set, the TYPED scoped gate (what the live route's #7110 re-decision reads) refuses with
    /// this class, writing the status that class has in production: a definitive denial and a
    /// degraded authorization read both answer 403 (ADR-0041), "could not evaluate" answers 503, a
    /// lapsed session 401. The bool gate the route's FIRST decision reads is not affected, so a
    /// test arms this inside the `requested` audit write to model a store that degrades BETWEEN
    /// the two decisions.
    std::optional<yuzu::server::ScopedGateOutcome> typed_gate_refusal;
    /// The service-token ceiling the live route holds (`set_service_ceiling_fn`): by default the
    /// REAL `AuthRoutes::service_ceiling_pair` over this harness's real RbacStore. `ceiling_calls`
    /// records every pair asked as "Securable:Op" (with `!` after it for a verdict-only call);
    /// `ceiling_forced` answers instead of the real reader for the pair named in
    /// `ceiling_forced_pair` (empty = every pair), writing the status the real reader writes.
    std::vector<std::string> ceiling_calls;
    std::optional<yuzu::server::ScopedGateOutcome> ceiling_forced;
    std::string ceiling_forced_pair;
    /// The principal each `audit_log` row was stamped with: the session's username for a row
    /// written through the session-bound writer, empty for one written through the re-resolving
    /// `audit_fn` (which names whoever the request resolves to NOW). Parallel to `audit_log`.
    std::vector<std::string> audit_principals;

    // Per-device scoped-permission simulation for the baseline-anchored route.
    // scoped_deny_agent (when non-empty) is treated as OUT OF SCOPE → 403; every
    // other agent is in scope. last_scoped_agent_id records the agent_id the route
    // handed the scoped check (proves the route scopes by the right device).
    std::string scoped_deny_agent;
    std::string last_scoped_agent_id;
    /// Every scoped-gate decision the stub made, in order, as `securable:operation:agent_id`.
    std::vector<std::string> scoped_gate_log;

    // When true, a "GuaranteedState" scoped_perm_fn call delegates to the real
    // AuthRoutes::require_scoped_permission instead of the local stand-in above —
    // see scoped_perm_fn's own comment. Default false: every pre-existing test in
    // this file is unaffected.
    bool wire_real_gs_scoped_perm_{false};

    // sec8r3-2: when true, a bare `perm_fn(req, res, "GuaranteedState", "Read")`
    // call from GET /api/v1/dex/app or GET /api/v1/dex/overview (the ONLY two
    // routes this checks by `req.path` — every other one of this file's ~35
    // other GuaranteedState-securable call sites is unaffected, so the
    // hundreds of pre-existing `grant_perms`-stub tests elsewhere keep their
    // meaning) delegates to the REAL `AuthRoutes::require_permission` instead
    // of the plain `grant_perms` stand-in below. Mirrors
    // `wire_real_gs_scoped_perm_`'s pattern: the stub's `grant_perms` bool
    // cannot distinguish "admitted via elevation" from "admitted via a stub
    // that always says yes", which is exactly what let the three "elevated
    // session is admitted unfiltered" tests below pass for the wrong reason
    // (the stub, not elevation) — see those tests' own comments. Default
    // false: every pre-existing test in this file is unaffected.
    bool wire_real_dex_perm_{false};

    // GET /api/v1/dex/apps/usage: what the usage read returns, read lazily at request time like
    // dex_fleet_override_ (empty = an engaged empty read). `usage_reads` counts the reads that
    // reached it, so a refused request can prove the read never ran; `last_usage_query` is the
    // query the model built.
    std::function<std::expected<yuzu::server::DexUsageRead, std::string>(
        const yuzu::server::DexUsageQuery&)>
        usage_read_for_test;
    int usage_reads{0};
    yuzu::server::DexUsageQuery last_usage_query;

    std::vector<AuditRecord> audit_log;

    yuzu::MetricsRegistry metrics;
    RestApiV1 api;

    // Slice-2 DEX app-perf read seams. Wired with present-but-empty doubles by
    // default (so the audit/scope/render paths are reachable); left empty when
    // wire_app_perf is false so a test can prove the provider-absent → 503 branch.
    yuzu::server::test::FnDexPerfApi::Providers app_perf_providers_;
    // ADR-0031 WS-A4 #4250: the shared VerifyApi seam backing GET
    // /api/v1/dex/perf/compare (replaces the retired AppPerfCohortFn-in-
    // AppPerfProviders ad-hoc cohort provider). Left null when wire_app_perf is
    // false — same "provider absent → 503" branch every other app-perf seam
    // above exercises.
    std::shared_ptr<const yuzu::server::VerifyApi> verify_api_;
    // Rows the wired fleet provider returns (default empty). A test sets this before
    // calling /perf/app to drive the suppression-serialization path (the wired fleet
    // lambda reads it lazily at request time).
    std::vector<yuzu::server::AppPerfFleetRow> fleet_rows_;
    // Per-version crash and hang rows the wired failure provider returns, and a
    // switch that makes it report the owner's typed degrade (nullopt) instead.
    std::vector<yuzu::server::AppPerfVersionFailureRow> failure_rows_;
    bool failures_degraded_{false};
    // Rows the wired tag-cohort provider returns (default empty), same lazy-read
    // pattern as fleet_rows_ above — lets a test drive GET /dex/perf/tag's
    // suppression-serialization path (sub-floor cohort) without a harness rebuild.
    std::vector<yuzu::server::AppPerfFleetRow> tag_cohort_rows_;

    // GET /dex/perf/devices and GET /network/devices read seams — always wired
    // present-but-empty (unlike app_perf_providers_ above, no test here needs
    // the provider-absent → 503 branch for these two routes, so no toggle).
    // Reaches these routes' audit/deny paths without seeding fleet rows.
    yuzu::server::DexPerfFn dex_perf_fn_ = [](const std::string&) {
        return yuzu::server::DexPerfSnapshot{};
    };
    std::shared_ptr<const yuzu::server::NetworkApi> net_perf_fn_ =
        std::make_shared<yuzu::server::test::FnNetworkApi>(
            [](const std::string&) { return yuzu::server::NetPerfSnapshot{}; });

    // #4035: the DexFleet provider for GET /dex/{health,trends,overview,
    // catalogue/group}. Default DexFleet{} (all-zero: no online agents) so
    // every EXISTING test in this file is unaffected; a test targeting these
    // 4 new routes' fleet-dependent shape sets dex_fleet_override_ before
    // constructing the harness is not possible (register_routes captures the
    // lambda at construction) — so instead the lambda reads this field LIVE
    // at request time, letting a test mutate it after construction.
    yuzu::server::DexFleet dex_fleet_override_;

    // The score policy for GET /dex/apps, read at request time like
    // dex_fleet_override_. Empty = the shipped defaults, as the factory's empty
    // function; a test sets it to return an error to drive the policy-unreadable 503.
    yuzu::server::DexScorePolicyFn dex_policy_fn_for_test;

    // #4035 hardening (governance)'s bespoke DexVisibleFn resolver + its
    // `dex_visible_override_`/`wire_dex_visible_fn_` test knobs, and the
    // WS-A4 PR-1 first/second fix rounds' attempt to migrate GET
    // /api/v1/dex/app, GET /api/v1/dex/overview, and GET
    // /api/v1/dex/signals/{obs_type} onto `fleet_read_fn` as their sole
    // gate, are ALL RETIRED (reverted to
    // base gating — bare `perm_fn` + `deny_fleet_wide_service_scoped`, no
    // per-caller `visible` resolver at all). A test proving confinement/
    // elevation now drives the REAL rbac_/mgmt_ bundles +
    // `status_route_headers()` family exactly like the /status route's own
    // [adr0017] tests. `fleet_read_fn` below is still real production
    // plumbing this harness wires — GET /dex/perf/devices, GET
    // /executions, GET /responses/*, and several others gate on it — the
    // three DEX routes above simply no longer are among its callers.

    // What the wired VERIFY cohort provider returns (default = present-but-empty
    // CohortRead → the compare reads "insufficient"). A test sets member_count +
    // rows to drive the paired-compare path, or sets it to nullopt to prove the
    // AUTHORITATIVE degrade → 503 branch.
    std::optional<yuzu::server::CohortRead> cohort_read_{yuzu::server::CohortRead{}};

    // live_deps=false leaves the live substrate (response_store + command_dispatch_fn)
    // unwired so a test can prove /live → 503. wire_scoped_perm=false registers the
    // device-compliance route with an EMPTY ScopedPermFn, exercising its fail-closed-503
    // path. Both default true so every existing test is unchanged.
    /// false → register with an EMPTY `exec_visible_fn`, modelling a deployment
    /// that never wired the #1788 derivation. Not a synonym for
    /// `exec_visible_override` being nullopt: that is a callback ANSWERING
    /// "unfiltered".
    bool wire_exec_visible{true};

    /// false → register the fleet /status route with an EMPTY ListReadFn,
    /// exercising its fail-closed-503 path (mirrors wire_scoped_perm above).
    bool wire_list_read_fn_{true};

    /// ADR-0031 WS-A4 PR-1: false → leave `dex_api_local` null even when the
    /// store is open, exercising GET /api/v1/dex/catalogue's (and every
    /// sibling DEX route's) "!dex_api -> 503" guard — the SAME guard a null
    /// store already exercises in test_dex_api.cpp at the seam level; this
    /// toggle proves the REST handler's OWN null check, independent of that.
    bool wire_dex_api_{true};

    /// false → the routes were registered with a NULL Baseline store (an unwired deployment); the
    /// store object still exists for seeding. Set by the constructor, read at registration.
    bool wire_baseline_store{true};

    /// false -> `wire_scoped_perm` still wires the bool gate but the typed `scoped_gate_fn` is left
    /// unwired, the state the live route's re-decision must refuse (never fall back to the bool).
    bool wire_typed_gate{true};

    /// false -> the live route's service-token ceiling function is never wired (a permanent
    /// misconfiguration the route must refuse for a service-scoped session with a non-retryable 500).
    bool wire_service_ceiling{true};

    /// false -> the routes register with an EMPTY authenticator: the live route can then not know
    /// whether the caller is service-scoped, so it refuses (500, not configured) rather than skip
    /// the ceiling.
    bool wire_auth_fn{true};

    // Declared LAST (was first): sink's registered handlers capture `this` and
    // dereference owner members (auth_routes_, rbac_/mgmt_ bundles, api, ...)
    // declared above — CLAUDE.md's test-conventions rule ("fixtures must
    // declare the sink AFTER the route owner it registers") means sink must be
    // destroyed FIRST, before any of those owners. Moved here per cpp-safety
    // scoped review during the PR #3175 review-response round (verified: no
    // member's construction depends on sink already existing, and no
    // registered handler is ever invoked outside a live harness's own
    // synchronous sink.Get/Post calls, so this was latent, not a live UAF).
    yuzu::server::test::TestRouteSink sink;

    // ADR-0039: ResponseStore is now a migrated Postgres store, so it needs a
    // live `pg::PgPool&` — but only the handful of `/live`-exercising
    // TEST_CASEs in this file actually touch it. `resp_pool` is nullable
    // (default nullptr) so the ~100 other RestGsHarness call sites in this
    // file (Guard rule CRUD / DEX aggregations / …) stay PG-independent and
    // untagged; only callers that pass a real pool get a real (open)
    // resp_store — everyone else gets the same "substrate absent" shape the
    // explicit `live_deps=false` case already exercised.
    explicit RestGsHarness(bool live_deps = true, bool wire_scoped_perm = true,
                           bool wire_app_perf = true, bool with_exec_visible = true,
                           pg::PgPool* resp_pool = nullptr, bool wire_list_read_fn = true,
                           // ADR-0031 WS-A4 (ninth family), seam-bypass tripwire: when
                           // set, this DISTINGUISHING GuardianApi double is wired
                           // INSTEAD of the seam this harness otherwise derives from its
                           // own live store/baseline_store below — the real stores are
                           // still constructed and REQUIRE'd open either way, so a
                           // revert-to-raw-store still finds a live, answerable store at
                           // the SAME id but a DIFFERENT answer than the double gives.
                           std::shared_ptr<yuzu::server::GuardianApi> guardian_api_override = nullptr,
                           // ADR-0031 WS-A4 PR-1: false -> dex_api_local stays null even
                           // with a live store, exercising every DEX REST route's own
                           // "!dex_api -> 503" guard (see wire_dex_api_'s doc comment).
                           bool wire_dex_api = true,
                           // handed to RestApiV1::set_csrf_trusted_origins BEFORE the routes
                           // register (a route captures the list by value); empty keeps the
                           // same-host-only behaviour every other test here relies on.
                           std::vector<std::string> csrf_trusted_origins = {},
                           // false -> the routes get a NULL Baseline store (#5718: POST /push
                           // with full_sync must then refuse with a 503).
                           bool wire_baseline_store_arg = true,
                           // true -> the push route gets a CLOSED Baseline store (a pool that
                           // cannot connect), the transient twin of the unwired case above.
                           bool closed_baseline_store_arg = false,
                           // The global cap of `live_budget` (0: every acquire is refused).
                           std::size_t live_global_cap =
                               yuzu::server::detail::kTargetHeldOpenStreamsDefault,
                           // false: the Forensics plugin set is never wired, the state the live
                           // route must refuse up front (the poll would refuse every row).
                           bool wire_forensics_set = true,
                           // false: the typed per-device gate is never wired (see the member).
                           bool wire_typed_gate_arg = true,
                           // false: the service-token ceiling function is never wired.
                           bool wire_service_ceiling_arg = true,
                           // false: the authenticator is never wired.
                           bool wire_auth_fn_arg = true)
        : wire_live_deps(live_deps),
          live_budget(yuzu::server::detail::StreamBudget::Config{.global_cap = live_global_cap}),
          wire_exec_visible(with_exec_visible),
          wire_list_read_fn_(wire_list_read_fn), wire_dex_api_(wire_dex_api),
          wire_baseline_store(wire_baseline_store_arg),
          wire_closed_baseline_store(closed_baseline_store_arg),
          wire_typed_gate(wire_typed_gate_arg), wire_service_ceiling(wire_service_ceiling_arg),
          wire_auth_fn(wire_auth_fn_arg) {
        if (yuzu::test::pg_admin_dsn_env() == nullptr) {
            SKIP("YUZU_TEST_POSTGRES_DSN not set - Postgres test skipped");
        }
        gs_db_pg.emplace(guardianstate_tpl);
        INFO("[RestGsHarness] guaranteed-state fixture status (blank == database came up OK): "
             << gs_db_pg->error());
        REQUIRE(gs_db_pg->available());
        gs_pool.emplace(yuzu::server::pg::PgPool::Options{.conninfo = gs_db_pg->dsn(), .size = 4});
        REQUIRE(gs_pool->valid());
        // retention=0 keeps the reaper out of the way for ingest tests (reap_expired()
        // is now called on-demand from the maintenance tick, not a background thread —
        // retention_days=0 makes compute_ttl_epoch() return the "never expire" sentinel).
        store = std::make_unique<GuaranteedStateStore>(*gs_pool, /*retention_days=*/0);
        REQUIRE(store->is_open());
        bl_db_pg.emplace(baselinestore_tpl);
        INFO("[RestGsHarness] baseline fixture status (blank == database came up OK): "
             << bl_db_pg->error());
        REQUIRE(bl_db_pg->available());
        bl_pool.emplace(yuzu::server::pg::PgPool::Options{.conninfo = bl_db_pg->dsn(), .size = 4});
        REQUIRE(bl_pool->valid());
        baseline_store = std::make_unique<BaselineStore>(*bl_pool);
        REQUIRE(baseline_store->is_open());
        if (wire_closed_baseline_store) {
            closed_bl_pool.emplace(yuzu::server::pg::PgPool::Options{
                .conninfo = "host=192.0.2.1 port=1 connect_timeout=1", .size = 1});
            closed_baseline_store = std::make_unique<BaselineStore>(*closed_bl_pool);
            REQUIRE_FALSE(closed_baseline_store->is_open());
        }

        auth_routes_ =
            std::make_unique<AuthRoutes>(auth_cfg_, auth_mgr_, &rbac_, api_tokens_.get(),
                                         /*audit_store=*/nullptr, &mgmt_, /*tag_store=*/nullptr,
                                         /*analytics_store=*/nullptr, oidc_mu_, oidc_provider_);

        if (wire_live_deps && resp_pool) {
            resp_store = std::make_unique<ResponseStore>(*resp_pool, /*retention_days=*/0);
            REQUIRE(resp_store->is_open());
        }

        // Deterministic dispatch stub: command_id = "<plugin>-live" so a test can
        // pre-insert the matching response row; live_sent toggles offline (0).
        auto command_dispatch_fn =
            [this](const std::string& plugin, const std::string& action,
                   const std::vector<std::string>& ids, const std::string&,
                   const std::unordered_map<std::string, std::string>& params, const std::string&,
                   const yuzu::server::DispatchCaller& caller)
            -> yuzu::server::ConfinedDispatchOutcome {
            ++live_dispatches;
            last_live_plugin = plugin;
            last_live_action = action;
            last_live_params = params;
            last_live_exec_visible = caller.exec_visible;
            live_calls.push_back({plugin, action, caller.principal, caller.principal_is_admin,
                                  caller.approval_provenance, caller.exec_visible,
                                  static_cast<int>(live_budget.active()), ids});
            if (live_throw_plugins.contains(plugin))
                throw std::runtime_error("dispatch threw");
            if (const auto it = live_denied_by_plugin.find(plugin); it != live_denied_by_plugin.end())
                return {.command_id = plugin + "-live", .denied = it->second};
            if (const auto it = live_zero_reach_by_plugin.find(plugin);
                it != live_zero_reach_by_plugin.end()) {
                yuzu::server::ConfinedDispatchOutcome o;
                o.command_id = plugin + "-live";
                it->second(o);
                return o;
            }
            if (live_denied)
                return {.command_id = plugin + "-live", .denied = live_denied};
            if (live_zero_reach) {
                yuzu::server::ConfinedDispatchOutcome o;
                o.command_id = plugin + "-live";
                live_zero_reach(o);
                return o;
            }
            // Model what the production seam does to the Ids arm rather than
            // ignoring the set the route just derived — otherwise this fake
            // reports a successful dispatch whatever confinement decided, which
            // is how the handoff went unasserted. nullopt admits everything, so
            // every pre-existing case here is unaffected.
            const bool admitted =
                std::all_of(ids.begin(), ids.end(), [&](const std::string& id) {
                    return yuzu::server::authz::in_scope(caller.exec_visible, id);
                });
            return {.sent = admitted ? live_sent : 0, .command_id = plugin + "-live"};
        };
        // When wire_live_deps is off, leave the dispatch closure empty so the /live
        // handler hits its "substrate unavailable → 503" branch.
        RestApiV1::CommandDispatchFn dispatch_arg =
            wire_live_deps ? RestApiV1::CommandDispatchFn{command_dispatch_fn}
                           : RestApiV1::CommandDispatchFn{};

        auto auth_fn = [this](const httplib::Request&,
                              httplib::Response& res) -> std::optional<auth::Session> {
            if (session_user.empty())
                return std::nullopt;
            auth::Session s;
            s.username = session_user;
            s.role = session_role;
            s.token_scope_service = session_token_scope_service;
            s.auth_source = session_auth_source;
            s.mcp_tier = session_mcp_tier;
            if (pinned_auth && !yuzu::server::request_pin::admits(s)) {
                res.status = 401;
                res.set_content(R"({"error":{"code":401,"retry_after_ms":null}})",
                                "application/json");
                return std::nullopt;
            }
            return s;
        };

        // perm_fn grants unless grant_perms is flipped off (then 403, mirroring
        // the production perm_fn) — RBAC proper is exercised in test_rbac_store.cpp.
        // sec8r3-2: EXCEPT for GET /api/v1/dex/app / GET /api/v1/dex/overview when
        // wire_real_dex_perm_ is set (see that field's own comment) — those two
        // delegate to the REAL AuthRoutes::require_permission so a test can
        // actually observe elevation/RBAC composition, not just this stub.
        auto perm_fn = [this](const httplib::Request& req, httplib::Response& res,
                              const std::string& securable_type,
                              const std::string& operation) -> bool {
            if (wire_real_dex_perm_ && securable_type == "GuaranteedState" &&
                operation == "Read" &&
                (req.path == "/api/v1/dex/app" || req.path == "/api/v1/dex/overview" ||
                 req.path == "/api/v1/dex/apps/usage"))
                return auth_routes_->require_permission(req, res, securable_type, operation);
            if (mirror_supervised_gate && session_mcp_tier == "supervised" &&
                mcp::requires_approval(session_mcp_tier, securable_type, operation) &&
                !guardian::rest_audit_only_admits(session_mcp_tier, securable_type, operation,
                                                  req.method, req.path)) {
                res.status = guardian::admission_unreadable() ? 503 : 403; // as the mirror
                return false;
            }
            if (grant_perms)
                return true;
            res.status = 403;
            return false;
        };

        // Scoped per-device permission (require_scoped_permission stand-in): records
        // the agent_id, then denies (403) when grant_perms is off OR the agent matches
        // either deny knob (deny_scoped_agent / dev's scoped_deny_agent) OR the
        // operation matches deny_scoped_op (Execute-vs-Read isolation, #1549). Mirrors
        // require_scoped_permission's contract (global passes; otherwise in-scope);
        // last_scoped_agent_id proves the route scopes by the right device.
        //
        // wire_real_gs_scoped_perm_ (default false, every existing test unaffected):
        // when a test flips it on, a GuaranteedState-securable call delegates to the
        // REAL AuthRoutes::require_scoped_permission (same auth_routes_ instance the
        // fleet route's list_read_fn already uses) instead of this stand-in — closes
        // the gap a review on PR #3175 raised: the per-agent status route's cross-
        // management-group denial test previously only proved THIS local string-match
        // stub denies, never that the real RBAC/ManagementGroupStore composition does.
        // Scoped to "GuaranteedState" only (that securable is shared by 5 routes in
        // this file — /status/{agent_id}, /device-compliance, /events, /dex/devices/*
        // — so a test using this toggle must call only the one route it means to
        // exercise; every other route's tests never flip the toggle, so they are
        // unaffected regardless).
        auto scoped_perm_fn = [this](const httplib::Request& req, httplib::Response& res,
                                     const std::string& securable_type,
                                     const std::string& operation,
                                     const std::string& agent_id) -> bool {
            last_scoped_agent_id = agent_id;
            scoped_gate_log.push_back(securable_type + ":" + operation + ":" + agent_id);
            if (wire_real_gs_scoped_perm_ && securable_type == "GuaranteedState")
                return auth_routes_->require_scoped_permission(req, res, securable_type, operation,
                                                                agent_id);
            if (!grant_perms || (!deny_scoped_agent.empty() && agent_id == deny_scoped_agent) ||
                (!scoped_deny_agent.empty() && agent_id == scoped_deny_agent) ||
                (!deny_scoped_op.empty() && operation == deny_scoped_op)) {
                res.status = 403;
                return false;
            }
            return true;
        };

        // The live route's service-token ceiling: the real reader unless a test forces an answer.
        if (wire_service_ceiling)
        api.set_service_ceiling_fn(
            [this](const httplib::Request& req, httplib::Response& res, const auth::Session& session,
                   const std::string& securable, const std::string& operation,
                   yuzu::server::live::CeilingWrite write) -> yuzu::server::ScopedGateOutcome {
                const std::string pair = securable + ":" + operation;
                ceiling_calls.push_back(
                    pair + (write == yuzu::server::live::CeilingWrite::kVerdictOnly ? "!" : ""));
                if (ceiling_forced && (ceiling_forced_pair.empty() || ceiling_forced_pair == pair)) {
                    if (write == yuzu::server::live::CeilingWrite::kWriteResponse)
                        res.status = *ceiling_forced == yuzu::server::ScopedGateOutcome::Unavailable
                                         ? 503
                                         : 403;
                    return *ceiling_forced;
                }
                return auth_routes_->service_ceiling_pair(
                    req, res, session, securable, operation,
                    write == yuzu::server::live::CeilingWrite::kWriteResponse);
            });
        // The typed twin of the stub above, the one the live route's #7110 re-decision reads: the
        // same decision, as a refusal class, unless `typed_gate_refusal` arms a specific one.
        if (wire_scoped_perm && wire_typed_gate) {
            api.set_scoped_gate_fn(
                [this, scoped_perm_fn](const httplib::Request& req, httplib::Response& res,
                                       const std::string& securable_type,
                                       const std::string& operation, const std::string& agent_id)
                    -> yuzu::server::ScopedGateOutcome {
                    using yuzu::server::ScopedGateOutcome;
                    if (typed_gate_refusal) {
                        const auto refusal = *typed_gate_refusal;
                        res.status = refusal == ScopedGateOutcome::Unauthenticated ? 401
                                     : refusal == ScopedGateOutcome::Unavailable   ? 503
                                                                                   : 403;
                        return refusal;
                    }
                    return scoped_perm_fn(req, res, securable_type, operation, agent_id)
                               ? ScopedGateOutcome::Admitted
                               : ScopedGateOutcome::Denied;
                });
        }

        // ADR-0017: the fleet /status route's SOLE gate — a REAL
        // AuthRoutes::require_list_read call, not a stub (see the
        // auth_routes_ member comment above for why).
        auto list_read_fn = [this](const httplib::Request& req, httplib::Response& res,
                                   const std::string& type,
                                   const std::string& op) -> yuzu::server::ListReadGate {
            return auth_routes_->require_list_read(req, res, type, op);
        };

        // WS-A4 PR-1 fix round: GET /api/v1/dex/app, GET
        // /api/v1/dex/overview, and GET /api/v1/dex/signals/{obs_type}'s
        // SOLE gate — a REAL AuthRoutes::require_fleet_read call (same
        // auth_routes_ instance the fleet /status route's list_read_fn
        // already uses), mirroring ServerImpl::require_fleet_read's own
        // std::expected -> FleetReadGate translation exactly (server.cpp).
        auto fleet_read_fn = [this](const httplib::Request& req, httplib::Response& res,
                                    const std::string& type,
                                    const std::string& op) -> yuzu::server::authz::FleetReadGate {
            auto result = auth_routes_->require_fleet_read(req, res, type, op);
            if (!result)
                return {}; // admitted=false, res already written
            return {true, result->visible_for_query()};
        };

        // PR W1.1 UP-H1: AuditFn typedef → std::function<bool(...)>. Returns
        // audit_succeeds so a test can simulate a dropped evidence row (#1549).
        // One recorder behind BOTH audit writers (the re-resolving `audit_fn` and the session-bound
        // writer below), so every failure-injection switch answers the same on either path.
        // `principal` is empty for a row the re-resolving writer stamped.
        auto record_audit_row = [this](const std::string& principal, const std::string& action,
                                       const std::string& result, const std::string& target_type,
                                       const std::string& target_id,
                                       const std::string& detail) -> bool {
            // Throw BEFORE recording, so a throwing audit_fn leaves audit_log empty —
            // a test can then assert audit_log.empty() to prove the handler's catch arm
            // (not the return-false arm) fired. (The merge that adopted #1647's harness
            // left a second, unreachable post-push_back throw here; removed — qe-1.)
            if (audit_throws)
                throw std::runtime_error("audit store unavailable (test)");
            audit_log.push_back({action, result, target_type, target_id, detail});
            audit_principals.push_back(principal);
            if (on_audit)
                on_audit(result);
            return audit_succeeds;
        };
        auto audit_fn = [record_audit_row](const httplib::Request&, const std::string& action,
                                           const std::string& result,
                                           const std::string& target_type,
                                           const std::string& target_id,
                                           const std::string& detail) -> bool {
            return record_audit_row("", action, result, target_type, target_id, detail);
        };
        // The session-bound writer production wires from AuthRoutes::audit_as_session_fn(): it
        // stamps the SESSION it is handed, however the request resolves later. The live route
        // writes every row of a call through it.
        api.set_audit_as_session_fn(
            [record_audit_row](const httplib::Request&, const auth::Session& session,
                               const std::string&, const std::string& action,
                               const std::string& result, const std::string& target_type,
                               const std::string& target_id, const std::string& detail) -> bool {
                return record_audit_row(session.username, action, result, target_type, target_id,
                                        detail);
            });
        api.set_draining_fn([this] { return live_draining; });

        // Present-but-empty app-perf doubles (reach the audit/scope/render paths
        // without seeding rows). Left empty when wire_app_perf is false so a test
        // can hit the provider-absent → 503 branch.
        if (wire_app_perf) {
            app_perf_providers_.failures =
                [this](std::string_view, const std::vector<std::string>&, std::int64_t,
                       std::int64_t, std::string_view)
                -> std::optional<std::vector<yuzu::server::AppPerfVersionFailureRow>> {
                if (failures_degraded_)
                    return std::nullopt;
                return failure_rows_;
            };
            app_perf_providers_.fleet =
                [this](std::string_view, std::string_view)
                -> std::optional<std::vector<yuzu::server::AppPerfFleetRow>> {
                return fleet_rows_; // settable by a test (default empty)
            };
            app_perf_providers_.apps =
                [](bool& truncated) -> std::optional<std::vector<yuzu::server::AppPerfAppSummary>> {
                truncated = false;
                return std::vector<yuzu::server::AppPerfAppSummary>{};
            };
            app_perf_providers_.device =
                [](std::string_view)
                -> std::optional<std::vector<yuzu::server::AppPerfDailyRow>> {
                return std::vector<yuzu::server::AppPerfDailyRow>{};
            };
            app_perf_providers_.group =
                [](std::string_view, std::string_view, std::string_view)
                -> std::optional<std::vector<yuzu::server::AppPerfFleetRow>> {
                return std::vector<yuzu::server::AppPerfFleetRow>{};
            };
            app_perf_providers_.tag_cohort =
                [this](std::string_view, std::string_view, std::string_view, std::string_view)
                -> std::optional<std::vector<yuzu::server::AppPerfFleetRow>> {
                return tag_cohort_rows_; // settable by a test (default empty)
            };
            // ADR-0031 WS-A4 #4250: the shared VerifyApi seam (replaces the
            // retired AppPerfCohortFn-in-AppPerfProviders ad-hoc cohort
            // provider) — a FnVerifyApi wraps the SAME `cohort_read_` fixture
            // so every existing test in this file keeps its meaning
            // unchanged. Left null (see the member's doc comment) when
            // wire_app_perf is false, same "provider absent → 503" branch.
            verify_api_ = std::make_shared<yuzu::server::test::FnVerifyApi>(
                [this](std::string_view, std::string_view, std::string_view, std::string_view,
                      int) -> std::optional<yuzu::server::CohortRead> { return cohort_read_; });
        }

        // ADR-0031 WS-A4: the REAL DexApi seam over this harness's live
        // GuaranteedStateStore + fleet override, so the DEX signal REST cases
        // exercise the SEAM path (production wires it identically). Gated on
        // store presence exactly like server.cpp — null store → null api → 503.
        std::shared_ptr<yuzu::server::DexApi> dex_api_local;
        if (store && wire_dex_api_) {
            // The usage reads behind GET /api/v1/dex/apps/usage. group_members mirrors server.cpp's
            // closure over this harness's management group store, in the same order (members
            // first, then the group's existence): unknown_group (no such group) is told apart from
            // group_unavailable (a failed read).
            yuzu::server::DexUsageWiring usage;
            usage.read = [this](const yuzu::server::DexUsageQuery& q)
                -> std::expected<yuzu::server::DexUsageRead, std::string> {
                ++usage_reads;
                last_usage_query = q;
                if (usage_read_for_test)
                    return usage_read_for_test(q);
                return yuzu::server::DexUsageRead{};
            };
            usage.group_members = [this](const std::string& id)
                -> std::expected<std::vector<std::string>, std::string> {
                const auto members = mgmt_.get_members_checked(id);
                if (!members)
                    return std::unexpected(std::string("group_unavailable"));
                const auto group = mgmt_.get_group_checked(id);
                if (!group)
                    return std::unexpected(std::string("group_unavailable"));
                if (!*group)
                    return std::unexpected(std::string("unknown_group"));
                std::vector<std::string> ids;
                for (const auto& m : *members)
                    ids.push_back(m.agent_id);
                return ids;
            };
            usage.tag_values = [](const std::string&)
                -> std::optional<std::unordered_map<std::string, std::string>> {
                return std::unordered_map<std::string, std::string>{};
            };
            usage.observation_retention_days = 30;
            dex_api_local = yuzu::server::make_local_dex_api(
                store.get(), [this]() { return dex_fleet_override_; },
                [this]() -> std::expected<yuzu::server::DexPolicyInForce, std::string> {
                    if (dex_policy_fn_for_test)
                        return dex_policy_fn_for_test();
                    return yuzu::server::DexPolicyInForce{};
                },
                /*observer_fn=*/{}, std::move(usage));
        }

        // ADR-0031 WS-A4 (sixth family): the REAL DexPerfApi seam wrapping
        // this harness's existing dex_perf_fn_/app_perf_providers_ function
        // doubles (FnDexPerfApi — mirrors FnVerifyApi's own "wrap the
        // pre-seam fn-shaped test double" pattern) — always wired, since
        // dex_perf_fn_ is always present-but-empty here (see its own doc
        // comment) and every over-time method individually degrades to
        // nullopt when its own app_perf_providers_ field is unset, exactly
        // matching this file's pre-rewire per-route provider-absent checks.
        auto dex_perf_api_local =
            std::make_shared<yuzu::server::test::FnDexPerfApi>(dex_perf_fn_, app_perf_providers_);

        // ADR-0031 WS-A4 (ninth family): the REAL GuardianApi seam over this
        // harness's live GuaranteedStateStore + BaselineStore, so the
        // guaranteed-state REST cases exercise the SEAM path (production
        // wires it identically). Constructed unconditionally, mirroring
        // server.cpp — this harness's constructor already REQUIREs both
        // stores open before reaching here, so both pointers are always
        // non-null in practice; each method still degrades individually if
        // either were absent (guardian_api.cpp). guardian_api_override (an
        // injected test double) takes precedence when set — see the
        // constructor param's own doc comment (seam-bypass tripwire testing).
        std::shared_ptr<yuzu::server::GuardianApi> guardian_api_local =
            guardian_api_override ? guardian_api_override
                                  : yuzu::server::make_local_guardian_api(
                                      store.get(), baseline_store.get(),
                                      [this]() -> std::optional<std::vector<std::string>> {
                                          if (presence_degraded)
                                              return std::nullopt;
                                          return online_agents;
                                      });

        // A cookie session's write must name this site in Origin or Referer (POST /push
        // enforces it), so every request carries a same-site Host and Origin as a browser's
        // does. A test varies the cross-site cases by assigning `sink.default_headers`.
        sink.default_headers = {{"Host", "yuzu.test"}, {"Origin", "https://yuzu.test"}};

        api.set_csrf_trusted_origins(std::move(csrf_trusted_origins));
        // #4990: the live-snapshot polls read back with a fixed-plugin tier filter, and an unwired
        // plugin set refuses every row.
        if (wire_forensics_set)
            api.set_forensics_plugin_set(&yuzu::server::test::forensics_plugin_set());
        api.register_routes(sink,
                            wire_auth_fn ? RestApiV1::AuthFn{auth_fn} : RestApiV1::AuthFn{},
                            perm_fn, audit_fn,
                            /*rbac_store=*/&rbac_,
                            /*mgmt_store=*/&mgmt_,
                            /*token_store=*/nullptr,
                            /*quarantine_store=*/nullptr,
                            resp_store.get(), // null unless wire_live_deps && a pool was supplied
                            /*instruction_store=*/nullptr,
                            /*execution_tracker=*/nullptr,
                            /*schedule_engine=*/nullptr,
                            /*approval_manager=*/nullptr,
                            /*tag_store=*/nullptr,
                            /*audit_store=*/nullptr,
                            /*tag_push_fn=*/{},
                            /*inventory_store=*/nullptr,
                            /*product_pack_store=*/nullptr,
                            /*sw_deploy_store=*/nullptr,
                            /*device_token_store=*/nullptr,
                            /*license_store=*/nullptr, store.get(),
                            /*metrics_registry=*/&metrics,
                            /*session_revoke_fn=*/{},
                            /*execution_event_bus=*/nullptr,
                            /*result_set_store=*/nullptr,
                            dispatch_arg,
                            /*step_up_fn=*/
                            [this](const httplib::Request& req, httplib::Response& res,
                                   const auth::Session& session, const std::string& action) -> bool {
                                step_up_actions.push_back(action);
                                return !step_up || step_up(req, res, session, action);
                            },
                            /*guardian_push_fn=*/
                            [this](const std::string& scope, bool full_sync, bool emit_verdicts,
                                   const yuzu::server::guardian::PushIntentFn& on_intent) {
                                last_push_scope = scope;
                                last_push_full_sync = full_sync;
                                last_push_emit_verdicts = emit_verdicts;
                                // What the real fan-out does with the hook (server.cpp): once the
                                // targets have resolved, and before the first send, hand them to
                                // the route; a false return means nothing was sent. A -1/-2 answer
                                // is decided before that point and never calls the hook.
                                if (guardian_push_result >= 0 && on_intent &&
                                    !on_intent(push_targets))
                                    return yuzu::server::guardian::kPushAuditRefused;
                                ++guardian_push_calls; // a fan-out that sent (or answered an error)
                                return guardian_push_result;
                            },
                            dex_perf_fn_,
                            net_perf_fn_,
                            /*lockout_clear_fn=*/{},
                            wire_baseline_store ? (wire_closed_baseline_store
                                                       ? closed_baseline_store.get()
                                                       : baseline_store.get())
                                                : nullptr,
                            wire_scoped_perm ? RestApiV1::ScopedPermFn{scoped_perm_fn}
                                             : RestApiV1::ScopedPermFn{},
                            /*software_inventory_store=*/nullptr,
                            /*response_scope_fn=*/{},
                            /*engine_principal_store=*/nullptr, /*access_review_store=*/nullptr,
                            /*auth_db=*/nullptr, /*directory_sync=*/nullptr,
                            &live_budget,
                            // #1788: by default a derivation that ANSWERS
                            // (nullopt = unfiltered), so this file's existing
                            // /live dispatch assertions keep their meaning;
                            // `wire_exec_visible=false` models the genuinely
                            // unwired deployment, which fails closed.
                            wire_exec_visible
                                ? RestApiV1::ExecVisibleFn{[this](const auth::Session&)
                                                               -> yuzu::server::authz::VisibleSet {
                                      return exec_visible_override;
                                  }}
                                : RestApiV1::ExecVisibleFn{},
                            wire_list_read_fn_ ? RestApiV1::ListReadFn{list_read_fn}
                                               : RestApiV1::ListReadFn{},
                            // Always wired: several routes gate on this in
                            // production (GET /dex/perf/devices, GET
                            // /executions, GET /responses/*, ...) — see this
                            // struct's own comment on why the DEX routes are
                            // NOT among its callers.
                            RestApiV1::FleetReadFn{fleet_read_fn},
                            // #4033: this harness doesn't exercise GET
                            // /api/v1/devices or the agent-count preview —
                            // unwired defaults (fail-closed / legacy-open
                            // respectively) are correct no-ops here.
                            /*agents_fn=*/{}, /*response_visible_set_fn=*/{},
                            // ADR-0031 WS-A4 (fifth family): the dex_fleet_fn
                            // register_routes param is retired — the DEX handlers
                            // get the fleet via the DexApi seam (dex_api_local
                            // above, wired with dex_fleet_override_).
                            // ADR-0031 WS-A4 #4250: the shared VerifyApi seam backing
                            // GET /api/v1/dex/perf/compare (see verify_api_'s doc
                            // comment above).
                            verify_api_,
                            // The device seam is read only by the live route (services needs the
                            // device OS); dex_api_local is the real DEX signals seam (above).
                            live_os_api, dex_api_local, dex_perf_api_local,
                            // ADR-0031 WS-A4 (ninth family): the real Guardian-read
                            // seam (guardian_api_local above).
                            guardian_api_local);
    }

    // The fleet /status route's real AuthRoutes::require_list_read gate (and,
    // since the WS-A4 PR-1 fix round, GET /api/v1/dex/app, GET
    // /api/v1/dex/overview, and GET /api/v1/dex/signals/{obs_type}'s real
    // AuthRoutes::require_fleet_read gate) needs an actual authenticated
    // request — unlike every other route in this harness, still gated by the
    // stub auth_fn/perm_fn above (the session_user stub field does NOT reach
    // either gate). Mints a cookie session for the CURRENT
    // session_user/session_role and returns headers carrying it; a test that
    // reassigns session_user before calling this (the DenyAll/AdmitAll/
    // AdmitScoped [adr0017] cases) gets a session for the new principal.
    std::unordered_map<std::string, std::string> status_route_headers() {
        REQUIRE(!session_user.empty());
        REQUIRE(auth_mgr_.upsert_user(session_user, "password1234", session_role));
        auto token =
            auth_mgr_.create_local_session_for_test(session_user, session_role, /*mfa_verified=*/true);
        return {{"Cookie", "yuzu_session=" + token}};
    }

    // A JIT-elevated session (mirrors the production /api/v1/elevate route)
    // for the route-level elevated-admits-unfiltered regression test — pins
    // the SEC-7 regression (an elevated session with zero RBAC grants
    // getting denied) at the surface where it actually shipped.
    std::unordered_map<std::string, std::string> elevated_status_route_headers() {
        REQUIRE(!session_user.empty());
        REQUIRE(auth_mgr_.upsert_user(session_user, "password1234", auth::Role::user));
        auto token = auth_mgr_.create_local_session_for_test(session_user, auth::Role::user,
                                                     /*mfa_verified=*/true);
        REQUIRE(auth_mgr_.elevate_session(token, std::chrono::seconds(300)).has_value());
        return {{"Cookie", "yuzu_session=" + token}};
    }

    // A real service-scoped API token (Bearer) for the fleet route's
    // service-scoped-token denial test — this route resolves its own
    // session from headers via list_read_fn, so a stub session has no way
    // to carry a service scope onto it.
    std::unordered_map<std::string, std::string>
    service_scoped_token_headers(const std::string& service) {
        REQUIRE(!session_user.empty());
        REQUIRE(auth_mgr_.upsert_user(session_user, "password1234", session_role));
        auto raw = api_tokens_->create_token("svc-token-" + service, session_user,
                                             now_epoch() + 3600, service, "");
        REQUIRE(raw.has_value());
        return {{"Authorization", "Bearer " + *raw}};
    }

    // Seed a Guard rule (name resolves in the route's list_rules() lookup).
    void seed_rule(const std::string& rule_id, const std::string& name, bool enabled = true,
                   const std::string& spec_json = kArmableSpecJson) {
        GuaranteedStateRuleRow r;
        r.rule_id = rule_id;
        r.name = name;
        r.enabled = enabled;
        r.spec_json = spec_json;
        REQUIRE(store->create_rule(r).has_value());
    }

    // Seed one device's reported verdict for a Guard via the status feed
    // (insert_event → project_rule_status). event_type maps to state per
    // event_state_from_type: guard.compliant/drift.remediated→compliant,
    // drift.detected→drifted, remediation.failed/guard.unhealthy/guard.errored→errored.
    // NOTE: the census keeps the verdict with the greatest ordering key, and the key is the
    // agent stamp this helper derives from `ts` (whole seconds). Re-seeding the same (agent,
    // rule_id) with an EARLIER ts leaves the verdict and flags the row order_uncertain; an EQUAL
    // ts is a tie that the later arrival wins; use strictly increasing ts to overwrite a verdict
    // and keep the row unflagged.
    void seed_status(const std::string& event_id, const std::string& agent,
                     const std::string& rule_id, const std::string& event_type,
                     const std::string& ts) {
        GuaranteedStateEventRow e;
        e.event_id = event_id;
        e.rule_id = rule_id;
        e.agent_id = agent;
        e.event_type = event_type;
        e.severity = "info";
        e.timestamp = ts;
        e.agent_ns = yuzu::test::iso8601_to_ns(ts);
        REQUIRE(store->insert_event(e).has_value());
    }

    // Write a RAW guardian_agent_rule_status row (arbitrary `state`) directly via
    // a second Postgres connection — the public ingest path (insert_event →
    // event_state_from_type) can only ever write "compliant"/"drifted"/"errored",
    // so this is the only way to exercise the handler's defensive "unrecognized
    // state → pending" fallthrough (e.g. a corrupt DB or a future state token).
    // Ported from a raw sqlite3 connection (ADR-0038): unconditional
    // INSERT ... ON CONFLICT DO UPDATE (no updated_at guard) — this helper
    // wants to FORCE the state regardless, unlike the store's own
    // project_rule_status, which only advances on a newer timestamp.
    void seed_raw_status(const std::string& agent, const std::string& rule_id,
                         const std::string& state, const std::string& ts) {
        yuzu::server::pg::PgConn conn{PQconnectdb(gs_db_pg->dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult res = yuzu::server::pg::exec_params(
            conn.get(),
            "INSERT INTO guaranteed_state_store.guardian_agent_rule_status "
            "(agent_id, rule_id, state, updated_at) VALUES ($1,$2,$3,$4) "
            "ON CONFLICT (agent_id, rule_id) DO UPDATE SET state = EXCLUDED.state, "
            "updated_at = EXCLUDED.updated_at",
            std::vector<std::string>{agent, rule_id, state, ts});
        INFO(PQresultErrorMessage(res.get()));
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    }

    // Create + deploy a Baseline with the given member Guards (snapshot = members,
    // lifecycle = deployed). Returns the generated baseline_id.
    std::string seed_deployed_baseline(const std::string& name,
                                       const std::vector<std::string>& member_rule_ids) {
        Baseline b;
        b.name = name;
        auto bid = baseline_store->create_baseline(b);
        REQUIRE(bid.has_value());
        REQUIRE(baseline_store->set_members(*bid, member_rule_ids).has_value());
        Baseline deployed = *baseline_store->get_baseline(*bid);
        deployed.deployed_snapshot = nlohmann::json(member_rule_ids).dump();
        deployed.lifecycle = kBaselineDeployed;
        REQUIRE(baseline_store->update_baseline(deployed).has_value());
        return *bid;
    }

    // Seed one ruleless DEX observation (the __observation__ projection the DEX
    // aggregations read — matches seed_signal in test_dex_routes.cpp). subject +
    // platform land in detail_json so dex_signal_subjects / _by_os pick them up.
    void seed_obs(const std::string& id, const std::string& agent, const std::string& obs_type,
                  const std::string& subject, const std::string& platform, const std::string& ts) {
        GuaranteedStateEventRow e;
        e.event_id = id;
        e.rule_id = "__observation__";
        e.agent_id = agent;
        e.event_type = obs_type;
        e.severity = "info";
        e.detail_json =
            "{\"subject\":\"" + subject + "\",\"platform\":\"" + platform + "\"}";
        e.timestamp = ts;
        REQUIRE(store->insert_event(e).has_value());
    }

    static std::string make_rule_body(const std::string& rule_id, const std::string& name,
                                      const std::string& yaml = "name: example\n") {
        nlohmann::json j;
        j["rule_id"] = rule_id;
        j["name"] = name;
        j["yaml_source"] = yaml;
        j["enabled"] = true;
        j["enforcement_mode"] = "enforce";
        j["severity"] = "high";
        j["os_target"] = "windows";
        j["scope_expr"] = "tag:env == \"prod\"";
        return j.dump();
    }
};

} // namespace

TEST_CASE("REST gs.rules: create returns 201 and echoes rule_id",
          "[pg][rest][guaranteed_state][create]") {
    RestGsHarness h;
    auto res = h.sink.Post("/api/v1/guaranteed-state/rules",
                           RestGsHarness::make_rule_body("r-001", "block-rdp"));
    REQUIRE(res);
    CHECK(res->status == 201);
    CHECK(res->body.find("\"rule_id\":\"r-001\"") != std::string::npos);

    // get_rule is three-state (ADR-0038): REQUIRE the outer expected (not
    // degraded), then the inner optional (genuinely found).
    auto stored = h.store->get_rule("r-001");
    REQUIRE(stored.has_value());
    REQUIRE(stored->has_value());
    CHECK((*stored)->name == "block-rdp");
    CHECK((*stored)->severity == "high");
    CHECK((*stored)->os_target == "windows");
    CHECK((*stored)->created_by == "alice");
    CHECK((*stored)->updated_by == "alice");

    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == "guaranteed_state.rule.create");
    CHECK(h.audit_log[0].result == "success");
    CHECK(h.audit_log[0].target_id == "r-001");
}

TEST_CASE("REST gs.rules: missing required fields → 400",
          "[pg][rest][guaranteed_state][create][validation]") {
    RestGsHarness h;
    nlohmann::json bad;
    bad["rule_id"] = "r-bad";
    // name + yaml_source missing
    auto res = h.sink.Post("/api/v1/guaranteed-state/rules", bad.dump());
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(res->body.find("required") != std::string::npos);
    // #4665: this combined validation reject now audits (previously it was the
    // one create-reject branch that didn't, an asymmetric-audit-coverage gap
    // matching the UP-R1 PUT-malformed-body precedent above).
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == "guaranteed_state.rule.create");
    CHECK(h.audit_log[0].result == "denied");
    CHECK(h.audit_log[0].target_id == "r-bad");
}

TEST_CASE("REST gs.rules: charset-invalid rule_id → 400 with the updated error message (#4665)",
          "[pg][rest][guaranteed_state][create][validation]") {
    RestGsHarness h;
    for (const std::string& bad_id :
         {std::string("has space"), std::string("has=eq"), std::string("has\nnewline"),
          std::string("has\xC3\xA9" "byte")}) {
        INFO("bad_id = " << bad_id);
        auto res = h.sink.Post("/api/v1/guaranteed-state/rules",
                               RestGsHarness::make_rule_body(bad_id, "n"));
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(res->body.find("[A-Za-z0-9._-]+") != std::string::npos);
    }
    REQUIRE(h.audit_log.size() == 4);
    for (const auto& rec : h.audit_log)
        CHECK(rec.result == "denied");
}

TEST_CASE("REST gs.rules: rule_id at the 256-byte boundary (#4665)",
          "[pg][rest][guaranteed_state][create][validation]") {
    RestGsHarness h;
    const std::string id256(256, 'a');
    auto ok = h.sink.Post("/api/v1/guaranteed-state/rules",
                          RestGsHarness::make_rule_body(id256, "n256"));
    REQUIRE(ok);
    CHECK(ok->status == 201);
    CHECK(ok->body.find("\"rule_id\":\"" + id256 + "\"") != std::string::npos);

    const std::string id257(257, 'a');
    auto bad = h.sink.Post("/api/v1/guaranteed-state/rules",
                           RestGsHarness::make_rule_body(id257, "n257"));
    REQUIRE(bad);
    CHECK(bad->status == 400);
}

TEST_CASE("REST gs.rules: duplicate name → 409 via kConflictPrefix",
          "[pg][rest][guaranteed_state][conflict]") {
    RestGsHarness h;
    REQUIRE(h.sink
                .Post("/api/v1/guaranteed-state/rules",
                      RestGsHarness::make_rule_body("r-001", "dup-name"))
                ->status == 201);
    auto res = h.sink.Post("/api/v1/guaranteed-state/rules",
                           RestGsHarness::make_rule_body("r-002", "dup-name"));
    REQUIRE(res);
    CHECK(res->status == 409);
    // Body must NOT carry the kConflictPrefix marker — that's an internal
    // wire convention; the operator-facing message is the cleaned form.
    CHECK(res->body.find("conflict:") == std::string::npos);
    CHECK(res->body.find("dup-name") != std::string::npos);

    REQUIRE(h.audit_log.size() == 2);
    // A conflict is a refused write, not a refused input: a failure row with the fixed token.
    CHECK(h.audit_log[1].result == "failure");
    CHECK(h.audit_log[1].detail == "conflict");
}

TEST_CASE("REST gs.rules: create bounds version to 1..2147483647 with a denied audit",
          "[pg][rest][guaranteed_state][create]") {
    RestGsHarness h;
    int n = 0;
    // The last group is the #4644 strict-read probes: a float (5.5 was truncated to 5, 1e3 to
    // 1000), a string, bool, null or array threw out of `body.value` (a bare 500), and a value
    // above INT64_MAX wrapped.
    for (const char* bad : {"0", "-1", "2147483648", "9223372036854775807", "4294967297",
                            "9223372036854775808", "18446744073709551615", "5.5", "1e3", "\"7\"",
                            "\"\"", "null", "true", "[]"}) {
        INFO("version=" << bad);
        auto body = nlohmann::json::parse(
            RestGsHarness::make_rule_body("r-v" + std::to_string(++n), "name-v" + std::to_string(n)));
        body["version"] = nlohmann::json::parse(bad);
        auto res = h.sink.Post("/api/v1/guaranteed-state/rules", body.dump());
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(res->body.find("1 to 2147483647") != std::string::npos);
        REQUIRE_FALSE(h.audit_log.empty());
        CHECK(h.audit_log.back().action == "guaranteed_state.rule.create");
        CHECK(h.audit_log.back().result == "denied");
        CHECK(h.audit_log.back().detail == "version out of range"); // the documented SIEM string
    }
    CHECK(h.store->rule_count() == 0);

    auto ok = nlohmann::json::parse(RestGsHarness::make_rule_body("r-edge", "name-edge"));
    ok["version"] = 2147483647;
    auto res = h.sink.Post("/api/v1/guaranteed-state/rules", ok.dump());
    REQUIRE(res);
    CHECK(res->status == 201);
}

// The denied rows are written BEFORE is_valid_rule_id runs, so a hostile rule_id (CR/LF, space)
// must be neutralised by audit_token before it becomes the audit target (CWE-117 log forging).
TEST_CASE("REST gs.rules: create denied audit rows neutralise a hostile rule_id",
          "[pg][rest][guaranteed_state][create][audit]") {
    RestGsHarness h;
    const std::string hostile = "evil\r\nforged=1 x";
    for (const char* mode : {"version", "enforcement_mode"}) {
        INFO(mode);
        auto body = nlohmann::json::parse(RestGsHarness::make_rule_body("r-h", "name-h"));
        body["rule_id"] = hostile;
        if (std::string(mode) == "version")
            body["version"] = 0;
        else
            body["enforcement_mode"] = "bogus";
        auto res = h.sink.Post("/api/v1/guaranteed-state/rules", body.dump());
        REQUIRE(res);
        CHECK(res->status == 400);
        REQUIRE_FALSE(h.audit_log.empty());
        const auto& row = h.audit_log.back();
        CHECK(row.result == "denied");
        CHECK(row.target_id == "evil__forged_1_x");
        CHECK(row.target_id.find_first_of("\r\n =") == std::string::npos);
    }
}

// An update bumps the version by one. A row at (or past) the bound could only be stored
// before the bound existed, so the test writes it directly and expects a clean 409 instead
// of the signed-overflow increment.
TEST_CASE("REST gs.rules: update refuses an exhausted version counter with 409",
          "[pg][rest][guaranteed_state][update]") {
    RestGsHarness h;
    REQUIRE(h.sink
                .Post("/api/v1/guaranteed-state/rules",
                      RestGsHarness::make_rule_body("r-x", "rule-x"))
                ->status == 201);
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.gs_db_pg->dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        auto r = yuzu::server::pg::exec_params(
            conn.get(),
            "UPDATE guaranteed_state_store.guaranteed_state_rules SET version = "
            "9223372036854775807 WHERE rule_id = 'r-x'",
            std::vector<std::string>{});
        REQUIRE(r.status() == PGRES_COMMAND_OK);
    }
    nlohmann::json patch;
    patch["severity"] = "critical";
    auto upd = h.sink.Put("/api/v1/guaranteed-state/rules/r-x", patch.dump());
    REQUIRE(upd);
    CHECK(upd->status == 409);
    CHECK(upd->body.find("counter exhausted") != std::string::npos);
    REQUIRE_FALSE(h.audit_log.empty());
    CHECK(h.audit_log.back().action == "guaranteed_state.rule.update");
    CHECK(h.audit_log.back().result == "denied");
    auto stored = h.store->get_rule("r-x");
    REQUIRE(stored.has_value());
    REQUIRE(stored->has_value());
    CHECK((*stored)->severity != "critical"); // the refused update wrote nothing
}

TEST_CASE("REST gs.rules: list, get, update, delete round-trip", "[pg][rest][guaranteed_state][crud]") {
    RestGsHarness h;
    REQUIRE(h.sink
                .Post("/api/v1/guaranteed-state/rules",
                      RestGsHarness::make_rule_body("r-001", "rule-a"))
                ->status == 201);
    REQUIRE(h.sink
                .Post("/api/v1/guaranteed-state/rules",
                      RestGsHarness::make_rule_body("r-002", "rule-b"))
                ->status == 201);

    auto list = h.sink.Get("/api/v1/guaranteed-state/rules");
    REQUIRE(list);
    CHECK(list->status == 200);
    auto list_json = nlohmann::json::parse(list->body);
    REQUIRE(list_json["data"].is_array());
    CHECK(list_json["data"].size() == 2);
    CHECK(list_json["pagination"]["total"].get<int>() == 2);

    auto got = h.sink.Get("/api/v1/guaranteed-state/rules/r-001");
    REQUIRE(got);
    CHECK(got->status == 200);
    auto got_json = nlohmann::json::parse(got->body);
    CHECK(got_json["data"]["name"].get<std::string>() == "rule-a");
    CHECK(got_json["data"]["version"].get<int>() == 1);

    nlohmann::json patch;
    patch["enabled"] = false;
    patch["severity"] = "critical";
    auto upd = h.sink.Put("/api/v1/guaranteed-state/rules/r-001", patch.dump());
    REQUIRE(upd);
    CHECK(upd->status == 200);

    auto refetched = h.store->get_rule("r-001");
    REQUIRE(refetched.has_value());
    REQUIRE(refetched->has_value());
    CHECK_FALSE((*refetched)->enabled);
    CHECK((*refetched)->severity == "critical");
    CHECK((*refetched)->version == 2); // bumped by handler

    auto del = h.sink.Delete("/api/v1/guaranteed-state/rules/r-001");
    REQUIRE(del);
    CHECK(del->status == 200);
    // Three-state (ADR-0038): the outer expected still has_value() (the read
    // itself succeeded) — genuinely-absent is the INNER optional being empty.
    auto after_delete = h.store->get_rule("r-001");
    REQUIRE(after_delete.has_value());
    CHECK_FALSE(after_delete->has_value());
}

TEST_CASE("REST gs.rules: get unknown id → 404", "[pg][rest][guaranteed_state][not_found]") {
    RestGsHarness h;
    auto got = h.sink.Get("/api/v1/guaranteed-state/rules/nope");
    REQUIRE(got);
    CHECK(got->status == 404);
}

TEST_CASE("REST gs.rules: PUT with malformed body → 400 + denied audit",
          "[pg][rest][guaranteed_state][crud]") {
    // UP-R1 regression guard. The PUT invalid-body 400 branch must emit a
    // denied audit, matching the sibling /push 400 branch. Asymmetric audit
    // coverage across sibling rejection paths was the original finding.
    RestGsHarness h;
    REQUIRE(h.sink
                .Post("/api/v1/guaranteed-state/rules",
                      RestGsHarness::make_rule_body("r-001", "rule-a"))
                ->status == 201);
    // Non-object body (top-level array) — body.is_object() is false.
    auto upd = h.sink.Put("/api/v1/guaranteed-state/rules/r-001", "[1,2,3]");
    REQUIRE(upd);
    CHECK(upd->status == 400);

    // Audit log: [0] create, [1] denied update.
    REQUIRE(h.audit_log.size() == 2);
    const auto& denied = h.audit_log[1];
    CHECK(denied.action == "guaranteed_state.rule.update");
    CHECK(denied.result == "denied");
    CHECK(denied.target_type == "GuaranteedState");
    CHECK(denied.target_id == "r-001");
    CHECK(denied.detail.find("invalid JSON") != std::string::npos);
}

// ── SG-5: wrong-typed top-level rule fields, out-of-set values, unused fields ───────────────────
//
// `body.value("<k>", default)` THROWS on a present member of another JSON type. TestRouteSink calls
// the handler directly and does not catch, so the red run of these cases is an uncaught exception
// (in production httplib answers an empty 500); green is a 400 with exactly one `denied` row and no
// rule written.

namespace {

nlohmann::json sg5_wrong_value(const std::string& field, int variant) {
    const bool is_string = field != "enabled" && field != "spark" && field != "assertion" &&
                           field != "remediation";
    const bool is_bool = field == "enabled";
    const nlohmann::json all[] = {nlohmann::json(5), nlohmann::json(nullptr), nlohmann::json(true),
                                  nlohmann::json::array({"x"}), nlohmann::json("s"),
                                  nlohmann::json::object({{"a", 1}})};
    int seen = 0;
    for (const auto& v : all) {
        const bool right = (is_string && v.is_string()) || (is_bool && v.is_boolean()) ||
                           (!is_string && !is_bool && v.is_object());
        if (right)
            continue;
        if (seen++ == variant)
            return v;
    }
    return nlohmann::json(nullptr);
}

const char* const kSg5Fields[] = {"rule_id",     "name",      "enforcement_mode", "severity",
                                  "os_target",   "scope_expr", "scope",            "yaml_source",
                                  "enabled",     "spark",     "assertion",        "remediation"};

} // namespace

TEST_CASE("REST gs.rules: create refuses every wrong-typed top-level field with a 400, one denied "
          "row and nothing written",
          "[pg][rest][guaranteed_state][create][sg5]") {
    RestGsHarness h;
    int n = 0;
    for (const char* field : kSg5Fields) {
        for (int variant = 0; variant < 5; ++variant) {
            INFO(field << " variant " << variant);
            auto body = nlohmann::json::parse(RestGsHarness::make_rule_body(
                "r-t" + std::to_string(++n), "name-t" + std::to_string(n)));
            body[field] = sg5_wrong_value(field, variant);
            const auto rows_before = h.audit_log.size();
            auto res = h.sink.Post("/api/v1/guaranteed-state/rules", body.dump());
            REQUIRE(res);
            CHECK(res->status == 400);
            CHECK(res->body.find(std::string(field) + " must be a JSON") != std::string::npos);
            REQUIRE(h.audit_log.size() == rows_before + 1);
            CHECK(h.audit_log.back().action == "guaranteed_state.rule.create");
            CHECK(h.audit_log.back().result == "denied");
            CHECK(h.audit_log.back().detail == std::string("invalid ") + field + " type");
        }
    }
    CHECK(h.store->rule_count() == 0);
}

TEST_CASE("REST gs.rules: create refuses a severity or os_target outside its set and a scope over "
          "2048 bytes; the exact tokens and the scope alias are accepted",
          "[pg][rest][guaranteed_state][create][sg5]") {
    RestGsHarness h;
    int n = 0;
    // A parseable scope of exactly the 2048-byte bound: `tag:env == "<a...>"`.
    const std::string edge_scope = "tag:env == \"" + std::string(2048 - 13, 'a') + "\"";
    REQUIRE(edge_scope.size() == 2048);
    const auto post = [&](const std::string& key, const nlohmann::json& value) {
        auto body = nlohmann::json::parse(RestGsHarness::make_rule_body(
            "r-v" + std::to_string(++n), "name-v" + std::to_string(n)));
        if (key == "scope") // the alias: drop scope_expr so the alias is the effective scope
            body.erase("scope_expr");
        body[key] = value;
        return h.sink.Post("/api/v1/guaranteed-state/rules", body.dump());
    };
    for (const char* bad : {"Critical", "HIGH", "", "info", " low"}) {
        INFO("severity=" << bad);
        auto res = post("severity", bad);
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(res->body.find("severity must be one of critical, high, medium, low") !=
              std::string::npos);
        CHECK(h.audit_log.back().detail == "invalid severity value");
    }
    for (const char* bad : {"Windows", "darwin", "all", "macOS"}) {
        INFO("os_target=" << bad);
        auto res = post("os_target", bad);
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(res->body.find("os_target must be windows, linux, macos or empty") !=
              std::string::npos);
    }
    {
        auto res = post("scope_expr", std::string(2049, 'a'));
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(res->body.find("scope_expr must be at most 2048 bytes") != std::string::npos);
        auto alias = post("scope", std::string(2049, 'a')); // the alias is bounded too
        REQUIRE(alias);
        CHECK(alias->status == 400);
    }
    CHECK(h.store->rule_count() == 0);
    for (const char* sev : {"critical", "high", "medium", "low"}) {
        auto res = post("severity", sev);
        REQUIRE(res);
        CHECK(res->status == 201);
    }
    for (const char* os : {"windows", "linux", "macos", ""}) {
        auto res = post("os_target", os);
        REQUIRE(res);
        CHECK(res->status == 201);
    }
    auto edge = post("scope_expr", edge_scope);
    REQUIRE(edge);
    CHECK(edge->status == 201);
    auto alias_ok = post("scope", "tag:env == \"prod\"");
    REQUIRE(alias_ok);
    CHECK(alias_ok->status == 201);
}

TEST_CASE("REST gs.rules: update refuses a wrong-typed field, an unused scope, a mismatched body "
          "rule_id and an out-of-set value, each with one denied row; nothing is written",
          "[pg][rest][guaranteed_state][update][sg5]") {
    RestGsHarness h;
    REQUIRE(h.sink
                .Post("/api/v1/guaranteed-state/rules",
                      RestGsHarness::make_rule_body("r-u", "rule-u"))
                ->status == 201);
    h.audit_log.clear();

    const std::string edge_scope = "tag:env == \"" + std::string(2048 - 13, 'a') + "\"";
    const auto put = [&](const nlohmann::json& body) {
        const auto before = h.audit_log.size();
        auto res = h.sink.Put("/api/v1/guaranteed-state/rules/r-u", body.dump());
        REQUIRE(res);
        const auto rows = h.audit_log.size() - before;
        return std::pair{std::move(res), rows};
    };

    SECTION("every wrong-typed top-level field") {
        for (const char* field : kSg5Fields) {
            if (std::string(field) == "scope")
                continue; // refused as an unused field below
            for (int variant = 0; variant < 5; ++variant) {
                INFO(field << " variant " << variant);
                auto [res, rows] = put({{field, sg5_wrong_value(field, variant)}});
                CHECK(res->status == 400);
                CHECK(rows == 1);
                CHECK(h.audit_log.back().action == "guaranteed_state.rule.update");
                CHECK(h.audit_log.back().result == "denied");
                CHECK(h.audit_log.back().target_id == "r-u");
                CHECK(h.audit_log.back().detail == std::string("invalid ") + field + " type");
            }
        }
    }
    SECTION("a present scope of any type is refused; scope_expr is the field") {
        for (const nlohmann::json& v :
             {nlohmann::json("tag:x=y"), nlohmann::json(""), nlohmann::json(5)}) {
            auto [res, rows] = put({{"scope", v}});
            CHECK(res->status == 400);
            CHECK(rows == 1);
        }
        auto [res, rows] = put({{"scope", "tag:x=y"}});
        CHECK(res->body.find("scope is not accepted here; use scope_expr") != std::string::npos);
    }
    SECTION("a body rule_id that names another rule is refused; the same id or none is accepted") {
        auto [bad, rows] = put({{"rule_id", "another-rule"}});
        CHECK(bad->status == 400);
        CHECK(rows == 1);
        CHECK(bad->body.find("rule_id in the body must match the URL, or be omitted") !=
              std::string::npos);
        auto [same, r2] = put({{"rule_id", "r-u"}, {"severity", "low"}});
        CHECK(same->status == 200);
        auto [none, r3] = put({{"severity", "medium"}});
        CHECK(none->status == 200);
    }
    SECTION("severity, os_target and scope_expr values") {
        auto [s, r1] = put({{"severity", "Critical"}});
        CHECK(s->status == 400);
        auto [o, r2] = put({{"os_target", "darwin"}});
        CHECK(o->status == 400);
        auto [e, r3] = put({{"scope_expr", std::string(2049, 'a')}});
        CHECK(e->status == 400);
        CHECK(r1 == 1);
        CHECK(r2 == 1);
        CHECK(r3 == 1);
        auto [ok, r4] = put({{"scope_expr", edge_scope}, {"os_target", "macos"}});
        CHECK(ok->status == 200);
    }
    auto stored = h.store->get_rule("r-u");
    REQUIRE(stored.has_value());
    REQUIRE(stored->has_value());
    // The refusals wrote nothing: only the accepted calls of the sections that ran may have bumped it.
    CHECK((*stored)->name == "rule-u");
}

TEST_CASE("REST gs.rules: a stored rule holding a legacy severity or os_target stays editable by an "
          "update that omits the field",
          "[pg][rest][guaranteed_state][update][sg5]") {
    RestGsHarness h;
    REQUIRE(h.sink
                .Post("/api/v1/guaranteed-state/rules",
                      RestGsHarness::make_rule_body("r-legacy", "rule-legacy"))
                ->status == 201);
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.gs_db_pg->dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        auto r = yuzu::server::pg::exec_params(
            conn.get(),
            "UPDATE guaranteed_state_store.guaranteed_state_rules SET severity = 'Critical', "
            "os_target = 'Windows' WHERE rule_id = 'r-legacy'",
            std::vector<std::string>{});
        REQUIRE(r.status() == PGRES_COMMAND_OK);
    }
    auto res = h.sink.Put("/api/v1/guaranteed-state/rules/r-legacy", R"({"enabled":false})");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto stored = h.store->get_rule("r-legacy");
    REQUIRE(stored.has_value());
    REQUIRE(stored->has_value());
    CHECK((*stored)->severity == "Critical"); // the legacy value is kept
    CHECK((*stored)->os_target == "Windows");
    CHECK((*stored)->enabled == false);
}

TEST_CASE("REST gs.rules: a stored legacy severity sent back unchanged is accepted, a different bad "
          "one is refused",
          "[pg][rest][guaranteed_state][update][sg5]") {
    RestGsHarness h;
    REQUIRE(h.sink
                .Post("/api/v1/guaranteed-state/rules",
                      RestGsHarness::make_rule_body("r-echo", "rule-echo"))
                ->status == 201);
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.gs_db_pg->dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        auto r = yuzu::server::pg::exec_params(
            conn.get(),
            "UPDATE guaranteed_state_store.guaranteed_state_rules SET severity = 'Critical' "
            "WHERE rule_id = 'r-echo'",
            std::vector<std::string>{});
        REQUIRE(r.status() == PGRES_COMMAND_OK);
    }
    auto same = h.sink.Put("/api/v1/guaranteed-state/rules/r-echo",
                           R"({"severity":"Critical","enabled":false})");
    REQUIRE(same);
    CHECK(same->status == 200);
    auto other = h.sink.Put("/api/v1/guaranteed-state/rules/r-echo", R"({"severity":"Urgent"})");
    REQUIRE(other);
    CHECK(other->status == 400);
    CHECK(other->body.find("correct severity and re-send") != std::string::npos);
    auto stored = h.store->get_rule("r-echo");
    REQUIRE(stored.has_value());
    REQUIRE(stored->has_value());
    CHECK((*stored)->severity == "Critical");
}

TEST_CASE("REST gs.rules: delete unknown id → 404 + denied audit",
          "[pg][rest][guaranteed_state][not_found]") {
    RestGsHarness h;
    auto del = h.sink.Delete("/api/v1/guaranteed-state/rules/nope");
    REQUIRE(del);
    CHECK(del->status == 404);
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].result == "denied");
}

namespace {
// The value of ` key=` in an audit detail, up to the next space ("" when absent). Used for the
// #5718 push-correlation keys, whose values (a random id, a digest, counts) have no spaces.
std::string detail_token(const std::string& detail, const std::string& key) {
    const std::string needle = " " + key + "=";
    const auto at = detail.find(needle);
    if (at == std::string::npos)
        return {};
    const auto from = at + needle.size();
    return detail.substr(from, detail.find(' ', from) - from);
}
// The digest of the sorted ids `agent-a`, `agent-b`, `agent-c`, each followed by one newline:
//   printf 'agent-a\nagent-b\nagent-c\n' | sha256sum
// Pinned as a literal produced by that command, never by calling the production helper.
constexpr const char* kThreeAgentDigest =
    "c87a51148622a8731975c2a8aec2e4c0df5991d3653430087ea2ed99d72aa4d2";
// The digest of the empty string (`printf '' | sha256sum`): an empty resolved set.
constexpr const char* kEmptySetDigest =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
} // namespace

TEST_CASE("REST gs.push: returns 202 + audits the operator action",
          "[pg][rest][guaranteed_state][push]") {
    RestGsHarness h;
    REQUIRE(h.sink
                .Post("/api/v1/guaranteed-state/rules",
                      RestGsHarness::make_rule_body("r-001", "rule-a"))
                ->status == 201);
    nlohmann::json push;
    push["scope"] = "tag:env == \"prod\"";
    push["full_sync"] = true;
    push["acknowledge_empty_rule_set"] = true;
    auto res = h.sink.Post("/api/v1/guaranteed-state/push", push.dump());
    REQUIRE(res);
    CHECK(res->status == 202);
    CHECK(res->body.find("\"queued\":true") != std::string::npos);
    // Real fan-out landed: the body reports the rule count and the number of
    // in-scope agents the push was dispatched to (direct + gateway transports).
    // The old "agent delivery is asynchronous / deferred" phrasing is gone —
    // see docs/user-manual/guaranteed-state.md.
    CHECK(res->body.find("\"rules\":1") != std::string::npos);
    CHECK(res->body.find("\"agents\":") != std::string::npos);

    // create, then the push's `attempted` row (written before the fan-out, #5718), then its
    // outcome row.
    REQUIRE(h.audit_log.size() == 3);
    const auto& attempted_audit = h.audit_log[1];
    CHECK(attempted_audit.action == "guaranteed_state.push");
    CHECK(attempted_audit.result == "attempted");
    CHECK(attempted_audit.target_type == "GuaranteedState");
    CHECK(attempted_audit.target_id == "");
    // The attempted row records the INTENT: the push id, how many agents the push resolved to
    // (none here: the harness resolves an empty set) and the digest of that set.
    const std::string attempted_push_id = detail_token(attempted_audit.detail, "push_id");
    CHECK(attempted_push_id.rfind("push-", 0) == 0);
    // A rule is stored but no Baseline is deployed, so the empty-rule-set acknowledgement is what
    // admitted this push and the attempted row records it between emit_verdicts and push_id.
    CHECK(attempted_audit.detail ==
          "rules=1 full_sync=true scope=\"tag:env == \\\"prod\\\"\" emit_verdicts=false "
          "ack_empty_rule_set=true push_id=" +
              attempted_push_id + " targets=0 targets_sha256=" + kEmptySetDigest);
    const auto& push_audit = h.audit_log[2];
    CHECK(push_audit.action == "guaranteed_state.push");
    // Vocabulary matches sibling handlers: "success" (not the prior novel
    // "accepted"), target_id is empty because a push is fleet-level rather
    // than per-entity, and the scope expression lives in detail alongside the
    // agents=<count> fan-out result so SIEM correlation rules can filter on it.
    CHECK(push_audit.result == "success");
    CHECK(push_audit.target_id == "");
    CHECK(push_audit.target_type == "GuaranteedState");
    CHECK(push_audit.detail.find("rules=1") != std::string::npos);
    CHECK(push_audit.detail.find("full_sync=true") != std::string::npos);
    CHECK(push_audit.detail.find("scope=\"tag:env == \\\"prod\\\"\"") != std::string::npos);
    // Audit detail records the dispatched agent count, not the retired
    // fan_out_deferred_pr3 marker (push now actually delivers).
    CHECK(push_audit.detail.find("agents=") != std::string::npos);
    // The outcome row repeats the push id and adds reached=; the 202 body carries the same id.
    CHECK(detail_token(push_audit.detail, "push_id") == attempted_push_id);
    CHECK(detail_token(push_audit.detail, "reached") == "0");
    const auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    CHECK(body["data"]["push_id"] == attempted_push_id);
}

TEST_CASE("REST gs.push: sanitizes scope before embedding in audit detail",
          "[pg][rest][guaranteed_state][push][security]") {
    // UP-R3 regression guard. A scope containing raw quotes, control bytes,
    // or backslashes must not corrupt the audit detail string that SIEM
    // parsers consume. Attacker with GuaranteedState:Push could otherwise
    // forge audit fragments by injecting `" result="denied" fake="`.
    RestGsHarness h;
    nlohmann::json push;
    // Adversarial scope: embedded quote + CR + LF + NUL + backslash + tab.
    // Built by append so there is no risk of buffer-size mismatch with
    // std::string(const char*, size_t) and the embedded NUL.
    std::string adversarial;
    adversarial += "evil\" result=\"denied\" injected=\"yes\"";
    adversarial += "\r\n\t";
    adversarial += "foo";
    adversarial.push_back('\0');
    adversarial += "bar\\";
    push["scope"] = adversarial;
    push["full_sync"] = false;
    auto res = h.sink.Post("/api/v1/guaranteed-state/push", push.dump());
    REQUIRE(res);
    CHECK(res->status == 202);

    // The attempted row (#5718) and the outcome row both embed the scope, so both are checked.
    REQUIRE(h.audit_log.size() == 2);
    CHECK(h.audit_log[0].action == "guaranteed_state.push");
    CHECK(h.audit_log[0].result == "attempted");
    for (const auto& row : h.audit_log) {
        CHECK(row.detail.find('\r') == std::string::npos);
        CHECK(row.detail.find('\n') == std::string::npos);
        CHECK(row.detail.find('\0') == std::string::npos);
        CHECK(row.detail.find(" result=\"denied\"") == std::string::npos);
        CHECK(row.detail.find("bar\\\\") != std::string::npos);
    }
    // The new keys sit after the sanitised scope and emit_verdicts, so an injected fragment
    // inside the scope cannot stand in for them.
    CHECK(h.audit_log[0].detail.find(" emit_verdicts=false push_id=push-") != std::string::npos);
    CHECK(h.audit_log[0].detail.find(" targets=0 targets_sha256=") != std::string::npos);
    const auto& push_audit = h.audit_log[1];
    CHECK(push_audit.action == "guaranteed_state.push");
    CHECK(push_audit.result == "success");
    // Control bytes (CR/LF/NUL/TAB and the rest of C0) are dropped entirely
    // so no visual line-split survives the round-trip.
    const auto& d = push_audit.detail;
    CHECK(d.find("\r") == std::string::npos);
    CHECK(d.find("\n") == std::string::npos);
    CHECK(d.find("\t") == std::string::npos);
    CHECK(d.find('\0') == std::string::npos);
    // Quotes inside the attacker-controlled value are backslash-escaped so
    // SIEM parsers that tokenise on quoted strings see them inside the
    // scope value, not as delimiters.
    CHECK(d.find("\\\"") != std::string::npos);
    // Backslashes are doubled so they cannot escape the closing scope
    // delimiter.
    CHECK(d.find("bar\\\\") != std::string::npos);
    // The original adversarial payload's injected fields do not appear as
    // unescaped top-level tokens in the detail string.
    CHECK(d.find(" result=\"denied\"") == std::string::npos);
    CHECK(d.find(" injected=\"yes\"") == std::string::npos);
    // The structural frame of the detail is intact.
    CHECK(d.find("rules=0") != std::string::npos);
    CHECK(d.find("full_sync=false") != std::string::npos);
    CHECK(d.find("agents=") != std::string::npos);
    // #5718: the new suffix sits at the very end, after the sanitised scope, so an injected
    // fragment inside the scope cannot stand in for it.
    CHECK(d.find(" emit_verdicts=false push_id=push-") != std::string::npos);
    CHECK(d.ends_with(" reached=0"));
}

TEST_CASE("REST gs.events: filter + limit pagination", "[pg][rest][guaranteed_state][events]") {
    RestGsHarness h;
    GuaranteedStateEventRow ev;
    ev.event_id = "e-1";
    ev.rule_id = "r-001";
    ev.agent_id = "agent-A";
    ev.event_type = "drift.detected";
    ev.severity = "high";
    ev.guard_type = "registry";
    ev.guard_category = "event";
    ev.detected_value = "0";
    ev.expected_value = "1";
    ev.timestamp = "2026-04-21T00:00:00Z";
    REQUIRE(h.store->insert_event(ev).has_value());

    auto res = h.sink.Get("/api/v1/guaranteed-state/events?rule_id=r-001&limit=10");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    REQUIRE(j["data"].is_array());
    CHECK(j["data"].size() == 1);
    CHECK(j["data"][0]["event_id"].get<std::string>() == "e-1");
}

TEST_CASE("REST gs.events: invalid limit → 400", "[pg][rest][guaranteed_state][events][validation]") {
    RestGsHarness h;
    auto res = h.sink.Get("/api/v1/guaranteed-state/events?limit=-7");
    REQUIRE(res);
    CHECK(res->status == 400);
}

// from_chars alone accepted `10abc` as 10 (the handler checked `ec` but never the end pointer).
TEST_CASE("REST gs.events: a trailing-garbage limit or offset is a 400 not its prefix (#4644)",
          "[pg][rest][guaranteed_state][events][validation][numeric_params]") {
    RestGsHarness h;
    for (const char* q : {"limit=10abc", "limit=1e1", "limit=0x10", "limit=", "offset=5x",
                          "offset=", "offset=1.5"}) {
        INFO(q);
        auto res = h.sink.Get(std::string("/api/v1/guaranteed-state/events?") + q);
        REQUIRE(res);
        CHECK(res->status == 400);
    }
    // A rejected request serves no device data, so it must leave no dex.device.view access row.
    CHECK(h.audit_log.empty());

    // Control: the same route with a clean limit/offset is a 200, so the 400s above are the
    // value's doing and not a broken route.
    auto ok = h.sink.Get("/api/v1/guaranteed-state/events?limit=10&offset=0");
    REQUIRE(ok);
    CHECK(ok->status == 200);
}

// ── SEC-3 regression coverage: agent_id present → scoped_perm_fn, agent_id
// absent → global perm_fn + explicit service-token deny, always audited. ──

TEST_CASE("REST gs.events: agent_id present routes through scoped_perm_fn (right agent, "
          "out-of-scope → 403)",
          "[pg][rest][guaranteed_state][events][rbac]") {
    RestGsHarness h;
    h.deny_scoped_agent = "WS-9";
    auto res = h.sink.Get("/api/v1/guaranteed-state/events?agent_id=WS-9");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.last_scoped_agent_id == "WS-9"); // scoped by the queried device
    CHECK(h.audit_log.empty());              // denied before any audit
}

TEST_CASE("REST gs.events: agent_id present + in-scope → 200, audited dex.device.view",
          "[pg][rest][guaranteed_state][events]") {
    RestGsHarness h;
    auto res = h.sink.Get("/api/v1/guaranteed-state/events?agent_id=WS-1");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(h.last_scoped_agent_id == "WS-1");
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == "dex.device.view");
    CHECK(h.audit_log[0].target_type == "Agent"); // unchanged from before this fix
    CHECK(h.audit_log[0].target_id == "WS-1");
}

TEST_CASE("REST gs.events: unwired scoped_perm_fn on an agent_id query → fail-closed 503 (A4)",
          "[pg][rest][guaranteed_state][events][rbac]") {
    RestGsHarness h{/*live_deps=*/true, /*wire_scoped_perm=*/false};
    auto res = h.sink.Get("/api/v1/guaranteed-state/events?agent_id=WS-1");
    REQUIRE(res);
    CHECK(res->status == 503);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["code"].get<int>() == 503);
    CHECK(j["error"].contains("correlation_id"));
    CHECK(h.audit_log.empty());
}

TEST_CASE("REST gs.events: agent_id too long (>256) → 400, no gate reached",
          "[pg][rest][guaranteed_state][events][validation]") {
    RestGsHarness h;
    const std::string long_id(300, 'a');
    auto res = h.sink.Get("/api/v1/guaranteed-state/events?agent_id=" + long_id);
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(h.last_scoped_agent_id.empty());
}

TEST_CASE("REST gs.events: agent_id with a control character → 400",
          "[pg][rest][guaranteed_state][events][validation]") {
    RestGsHarness h;
    // %0D%0A → CR LF, closes the audit-log-line-forging hazard the
    // device-compliance route already guards against.
    auto res = h.sink.Get("/api/v1/guaranteed-state/events?agent_id=WS-1%0D%0Aforged");
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(h.last_scoped_agent_id.empty()); // rejected before the gate, like the too-long case
}

TEST_CASE("REST gs.events: NO agent_id (fleet) → 200 for an ordinary global session, NOW audited "
          "(previously silently un-audited — the disclosure-adjacent SEC-3 gap)",
          "[pg][rest][guaranteed_state][events]") {
    RestGsHarness h;
    GuaranteedStateEventRow ev;
    ev.event_id = "e-fleet-1";
    ev.rule_id = "r-001";
    ev.agent_id = "agent-A";
    ev.event_type = "drift.detected";
    ev.severity = "high";
    ev.timestamp = "2026-04-21T00:00:00Z";
    REQUIRE(h.store->insert_event(ev).has_value());

    auto res = h.sink.Get("/api/v1/guaranteed-state/events");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    REQUIRE(j["data"].is_array());
    CHECK(j["data"].size() == 1); // global session still sees the fleet-wide fan-out
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == "dex.device.view");
    CHECK(h.audit_log[0].target_type == "GuaranteedState"); // fleet shape, not "Agent"
    CHECK(h.audit_log[0].target_id.empty()); // no single agent — fleet-shaped audit
}

TEST_CASE("REST gs.events: NO agent_id + service-scoped token → 403, no data, not reached the "
          "global perm_fn (SEC-3: require_permission's service branch checks only the "
          "ITServiceOwner role, never the token's own service-tag scope)",
          "[pg][rest][guaranteed_state][events][rbac]") {
    RestGsHarness h;
    h.session_token_scope_service = "printers"; // any non-empty service scope
    GuaranteedStateEventRow ev;
    ev.event_id = "e-fleet-2";
    ev.rule_id = "r-001";
    ev.agent_id = "agent-A";
    ev.event_type = "drift.detected";
    ev.severity = "high";
    ev.timestamp = "2026-04-21T00:00:00Z";
    REQUIRE(h.store->insert_event(ev).has_value());

    auto res = h.sink.Get("/api/v1/guaranteed-state/events");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(res->body.find("agent-A") == std::string::npos); // no PII in the denial body
    CHECK(res->body.find("e-fleet-2") == std::string::npos);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["code"].get<int>() == 403);
    // No PII was served, but the denial itself IS recorded — a probing service
    // token leaves a trace, not silence (this deny bypasses perm_fn, which
    // would otherwise leave its own auth.permission_required denial row).
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == "dex.device.view");
    CHECK(h.audit_log[0].result == "denied");
    CHECK(h.audit_log[0].target_type == "GuaranteedState");
    // This route sets its own X-Correlation-Id before the deny check runs;
    // deny_fleet_wide_service_scoped mints and sets its own on the deny path
    // too. Gate 8 finding (guardian-confinement-2298 branch): confirm the
    // shared helper's erase-then-set actually closes this instance, not just
    // the one that surfaced it.
    CHECK(res->headers.count("X-Correlation-Id") == 1);
}

TEST_CASE("REST gs.events: a service-scoped token MAY still read its own agent via agent_id "
          "(scoped_perm_fn, not the fleet deny, gates the per-device branch)",
          "[pg][rest][guaranteed_state][events]") {
    RestGsHarness h;
    h.session_token_scope_service = "printers";
    auto res = h.sink.Get("/api/v1/guaranteed-state/events?agent_id=WS-1");
    REQUIRE(res);
    CHECK(res->status == 200); // the test double's scoped_perm_fn grants; real
                                // confinement (tag match) is auth_routes' own contract
    CHECK(h.last_scoped_agent_id == "WS-1");
}

// ── Sibling-gap coverage: same vulnerability class as SEC-3, found by
// governance on this branch — /dex/signals/{obs_type}, /dex/perf/devices, and
// /network/devices all served fleet-wide identity-linked per-agent rows under
// a bare global gate, confining nothing for a service-scoped token. ──────────

// WS-A4 PR-1 Gate 7 fix round: the route's OWN `deny_fleet_wide_service_scoped` call is the
// gate here, reading the harness's stub `auth_fn` (which answers from
// `session_token_scope_service`, not real request headers) — same pattern
// as the sibling GET /api/v1/dex/perf/devices test right below this one, NOT
// `service_scoped_token_headers()` (that helper is for routes resolving
// their session through the REAL `AuthRoutes` instance, which this route no
// longer does).
TEST_CASE("REST dex/signals/{obs_type}: service-scoped token → 403, no data",
          "[pg][rest][dex][signals][rbac]") {
    RestGsHarness h;
    h.session_token_scope_service = "printers";
    auto res = h.sink.Get("/api/v1/dex/signals/process.crashed");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(res->body.find("devices") == std::string::npos);
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == "dex.signal.view");
    CHECK(h.audit_log[0].result == "denied");
}

TEST_CASE("REST dex/signals/{obs_type}: ordinary session still reaches the route",
          "[pg][rest][dex][signals]") {
    RestGsHarness h;
    auto res = h.sink.Get("/api/v1/dex/signals/process.crashed", h.status_route_headers());
    REQUIRE(res);
    CHECK(res->status == 200);
}

// WS-A4 PR-1 Gate 7 fix round: the route gates SOLELY on a bare `perm_fn`. Production's
// `AuthRoutes::require_permission` resolves a caller's role through DIRECT
// user grants and RBAC-native "group" grants ONLY (rbac_store.cpp's
// `roles_for_user`) — a `ManagementGroup`-scoped role assignment (a
// DIFFERENT table, `management_group_store.management_group_roles`) is
// invisible to it entirely, so in production a management-group-confined-
// only operator is denied before the handler body ever runs. THIS harness's
// `perm_fn` is a plain `grant_perms` stand-in (line ~441's own comment:
// "RBAC proper is exercised in test_rbac_store.cpp") that cannot
// distinguish a global grant from a management-group-scoped one — driving
// real `rbac_`/`mgmt_` composition through it, as the retired
// `fleet_read_fn`-gated design allowed, is no longer possible for this
// route (`fleet_read_fn` still exists in this harness, but is no longer one
// of this route's callers — see the struct's own comment). The closest
// available proof of the denial path is `grant_perms = false`, the SAME
// stand-in the sibling GET /api/v1/dex/catalogue "permission denied" test
// uses. (sec8r3-2: unlike GET /api/v1/dex/app / GET /api/v1/dex/overview,
// this route's `perm_fn` call sits behind a REGEX path registration —
// `/api/v1/dex/signals/([^/]+)` — so wiring it through the real
// `AuthRoutes::require_permission` the way `wire_real_dex_perm_` does for
// the other two needs a prefix match on `req.path` instead of an exact one;
// left as a follow-up rather than folded into this round, so the test right
// below states plainly what it does and does NOT prove.)
TEST_CASE("REST dex/signals/{obs_type}: permission denied -> 403 before any audit",
          "[pg][rest][dex][signals][scope]") {
    RestGsHarness h;
    h.grant_perms = false;
    auto res = h.sink.Get("/api/v1/dex/signals/process.crashed");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.audit_log.empty());
}

// sec8r3-2: this test's name previously claimed to prove elevation admits a
// zero-RBAC-grant caller. It does not — `perm_fn` here is still the plain
// `grant_perms` stand-in (default true), which admits this request
// regardless of whether the session is elevated, so the 200 below is
// unconditional on `grant_perms`, not on the `elevated_status_route_headers()`
// cookie. What this DOES prove: an admitted caller gets the SAME unfiltered
// device list every other admitted caller on this route gets — a structural
// fact (DexApi::signal_detail has no `visible` parameter to filter on at
// all, per the WS-A4 PR-1 Gate 7 fix round), not an elevation-specific one.
// GET /api/v1/dex/app and GET /api/v1/dex/overview have the real,
// elevation-observing version of this coverage (`wire_real_dex_perm_`,
// see their own tests) — this route's equivalent is the follow-up noted on
// the sibling "permission denied" test just above.
TEST_CASE("REST dex/signals/{obs_type}: an admitted caller sees the unfiltered device list "
          "(no per-caller visible filter to observe; NOT an elevation-specific proof)",
          "[pg][rest][dex][signals][scope]") {
    RestGsHarness h;
    h.rbac_.set_rbac_enabled(true);
    h.session_user = "elevated_user";
    h.seed_obs("e1", "WS-1", "process.crashed", "chrome.exe", "windows", "2026-06-10T10:00:00Z");
    h.seed_obs("e2", "WS-2", "process.crashed", "chrome.exe", "windows", "2026-06-10T11:00:00Z");

    auto res = h.sink.Get("/api/v1/dex/signals/process.crashed?window=all",
                          h.elevated_status_route_headers());
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    REQUIRE(j["data"]["devices"].is_array());
    CHECK(j["data"]["devices"].size() == 2);
}

TEST_CASE("REST dex/perf/devices: service-scoped token → 403, denial audited",
          "[pg][rest][dex][perf][rbac]") {
    RestGsHarness h;
    h.session_token_scope_service = "printers";
    auto res = h.sink.Get("/api/v1/dex/perf/devices");
    REQUIRE(res);
    CHECK(res->status == 403);
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == "dex.perf.device.view");
    CHECK(h.audit_log[0].result == "denied");
    CHECK(h.audit_log[0].target_type == "GuaranteedState");
    // Same shared-helper erase-then-set fix as gs.events above — this route
    // also pre-sets its own X-Correlation-Id before reaching the deny.
    CHECK(res->headers.count("X-Correlation-Id") == 1);
}

TEST_CASE("REST dex/perf/devices: ordinary session reaches the route, audited success",
          "[pg][rest][dex][perf]") {
    RestGsHarness h;
    auto res = h.sink.Get("/api/v1/dex/perf/devices");
    REQUIRE(res);
    CHECK(res->status == 200);
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == "dex.perf.device.view");
    CHECK(h.audit_log[0].result == "success");
}

TEST_CASE("REST dex/perf/devices: audit-persist failure → 503, no data",
          "[pg][rest][dex][perf]") {
    RestGsHarness h;
    h.audit_succeeds = false;
    auto res = h.sink.Get("/api/v1/dex/perf/devices");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->has_header("Sec-Audit-Failed"));
}

TEST_CASE("REST network/devices: service-scoped token → 403, denial audited",
          "[pg][rest][network][rbac]") {
    RestGsHarness h;
    h.session_token_scope_service = "printers";
    auto res = h.sink.Get("/api/v1/network/devices");
    REQUIRE(res);
    CHECK(res->status == 403);
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == "network.device.view");
    CHECK(h.audit_log[0].result == "denied");
    CHECK(h.audit_log[0].target_type == "GuaranteedState");
}

TEST_CASE("REST network/devices: ordinary session reaches the route, audited success",
          "[pg][rest][network]") {
    RestGsHarness h;
    auto res = h.sink.Get("/api/v1/network/devices");
    REQUIRE(res);
    CHECK(res->status == 200);
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == "network.device.view");
    CHECK(h.audit_log[0].result == "success");
}

TEST_CASE("REST network/devices: audit-persist failure → 503, no data",
          "[pg][rest][network]") {
    RestGsHarness h;
    h.audit_succeeds = false;
    auto res = h.sink.Get("/api/v1/network/devices");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->has_header("Sec-Audit-Failed"));
}

// ── BLOCKING finding, external review (PR #3156): Guardian rule CRUD +
// push carried no service-scoped deny at all - ITServiceOwner holds full
// CRUD on GuaranteedState plus an explicit Push grant, so a service-scoped
// token could read/author/delete rules and push the active rule set
// (full_sync) fleet-wide, outside its own service. Push is the single most
// severe instance of the guardian-confinement-2298 class: it mutates what
// every OTHER service's agents enforce. ──────────────────────────────────

TEST_CASE("REST gs.rules list: service-scoped token → 403, denial audited",
          "[pg][rest][guaranteed_state][rules][rbac]") {
    RestGsHarness h;
    h.session_token_scope_service = "printers";
    auto res = h.sink.Get("/api/v1/guaranteed-state/rules");
    REQUIRE(res);
    CHECK(res->status == 403);
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == "guaranteed_state.rule.read");
    CHECK(h.audit_log[0].result == "denied");
    CHECK(h.audit_log[0].target_type == "GuaranteedState");
    CHECK(h.audit_log[0].target_id.empty());
}

TEST_CASE("REST gs.rules list: ordinary session still reaches the route",
          "[pg][rest][guaranteed_state][rules]") {
    RestGsHarness h;
    auto res = h.sink.Get("/api/v1/guaranteed-state/rules");
    REQUIRE(res);
    CHECK(res->status == 200);
}

TEST_CASE("REST gs.rules detail: service-scoped token → 403, denial audited with the rule id",
          "[pg][rest][guaranteed_state][rules][rbac]") {
    RestGsHarness h;
    h.session_token_scope_service = "printers";
    auto res = h.sink.Get("/api/v1/guaranteed-state/rules/r-001");
    REQUIRE(res);
    CHECK(res->status == 403);
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == "guaranteed_state.rule.read");
    CHECK(h.audit_log[0].result == "denied");
    CHECK(h.audit_log[0].target_id == "r-001");
}

TEST_CASE("REST gs.rules create: service-scoped token → 403, .permission names Write",
          "[pg][rest][guaranteed_state][rules][rbac]") {
    RestGsHarness h;
    h.session_token_scope_service = "printers";
    auto res = h.sink.Post("/api/v1/guaranteed-state/rules",
                           R"({"rule_id":"r-svc","name":"svc"})");
    REQUIRE(res);
    CHECK(res->status == 403);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["permission"] == "GuaranteedState:Write");
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == "guaranteed_state.rule.create");
    CHECK(h.audit_log[0].result == "denied");
}

TEST_CASE("REST gs.rules update: service-scoped token → 403, .permission names Write, "
          "target_id is the rule",
          "[pg][rest][guaranteed_state][rules][rbac]") {
    RestGsHarness h;
    h.session_token_scope_service = "printers";
    auto res = h.sink.Put("/api/v1/guaranteed-state/rules/r-001", R"({"name":"x"})");
    REQUIRE(res);
    CHECK(res->status == 403);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["permission"] == "GuaranteedState:Write");
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == "guaranteed_state.rule.update");
    CHECK(h.audit_log[0].result == "denied");
    CHECK(h.audit_log[0].target_id == "r-001");
}

TEST_CASE("REST gs.rules delete: service-scoped token → 403, .permission names Delete",
          "[pg][rest][guaranteed_state][rules][rbac]") {
    RestGsHarness h;
    h.session_token_scope_service = "printers";
    auto res = h.sink.Delete("/api/v1/guaranteed-state/rules/r-001");
    REQUIRE(res);
    CHECK(res->status == 403);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["permission"] == "GuaranteedState:Delete");
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == "guaranteed_state.rule.delete");
    CHECK(h.audit_log[0].result == "denied");
    CHECK(h.audit_log[0].target_id == "r-001");
}

TEST_CASE("REST gs.push: service-scoped token → 403, .permission names Push (the most severe "
          "instance of this class - a fleet-wide full_sync push)",
          "[pg][rest][guaranteed_state][push][rbac]") {
    RestGsHarness h;
    h.session_token_scope_service = "printers";
    auto res = h.sink.Post("/api/v1/guaranteed-state/push", R"({})");
    REQUIRE(res);
    CHECK(res->status == 403);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["permission"] == "GuaranteedState:Push");
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == "guaranteed_state.push");
    CHECK(h.audit_log[0].result == "denied");
}

namespace {
std::size_t push_csrf_denied_rows(const RestGsHarness& h) {
    std::size_t n = 0;
    for (const auto& a : h.audit_log)
        if (a.action == "csrf.denied" && a.result == "denied" && a.target_type == "Endpoint" &&
            a.target_id == "guaranteed_state_push")
            ++n;
    return n;
}
std::size_t push_rows(const RestGsHarness& h) {
    std::size_t n = 0;
    for (const auto& a : h.audit_log)
        if (a.action == "guaranteed_state.push")
            ++n;
    return n;
}
} // namespace

TEST_CASE("REST gs.push: a cookie session with a cross-site Origin is refused 403 with a "
          "csrf.denied row and no fan-out",
          "[pg][rest][guaranteed_state][push][csrf]") {
    RestGsHarness h;
    h.sink.default_headers = {{"Host", "yuzu.test"}, {"Origin", "https://evil.example"}};
    // Unacknowledged on purpose: a guard placed ahead of the CSRF gate would answer 400 here.
    auto res = h.sink.Post("/api/v1/guaranteed-state/push", R"({"full_sync":true})");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(nlohmann::json::parse(res->body)["error"]["message"] == "cross-site request refused");
    CHECK(push_csrf_denied_rows(h) == 1);
    CHECK(push_rows(h) == 0);
    CHECK(h.guardian_push_calls == 0);
}

TEST_CASE("REST gs.push: a cookie session with no Origin and no Referer is refused, a same-site "
          "Origin or Referer alone proceeds",
          "[pg][rest][guaranteed_state][push][csrf]") {
    RestGsHarness h;

    SECTION("neither header") {
        h.sink.default_headers = {{"Host", "yuzu.test"}};
        auto res = h.sink.Post("/api/v1/guaranteed-state/push", R"({})");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(push_csrf_denied_rows(h) == 1);
        CHECK(h.guardian_push_calls == 0);
    }
    SECTION("same-site Origin only") {
        h.sink.default_headers = {{"Host", "yuzu.test"}, {"Origin", "https://yuzu.test"}};
        auto res = h.sink.Post("/api/v1/guaranteed-state/push", R"({})");
        REQUIRE(res);
        CHECK(res->status == 202);
        CHECK(push_csrf_denied_rows(h) == 0);
        CHECK(h.guardian_push_calls == 1);
    }
    SECTION("same-site Referer only") {
        h.sink.default_headers = {{"Host", "yuzu.test"},
                                  {"Referer", "https://yuzu.test/guardian"}};
        auto res = h.sink.Post("/api/v1/guaranteed-state/push", R"({})");
        REQUIRE(res);
        CHECK(res->status == 202);
        CHECK(push_csrf_denied_rows(h) == 0);
        CHECK(h.guardian_push_calls == 1);
    }
}

TEST_CASE("REST gs.push: an api_token session is exempt from the same-site gate even with a "
          "foreign Origin",
          "[pg][rest][guaranteed_state][push][csrf]") {
    RestGsHarness h;
    h.session_auth_source = "api_token";
    h.sink.default_headers = {{"Host", "yuzu.test"}, {"Origin", "https://evil.example"}};
    auto res = h.sink.Post("/api/v1/guaranteed-state/push", R"({})");
    REQUIRE(res);
    CHECK(res->status == 202);
    CHECK(push_csrf_denied_rows(h) == 0);
    CHECK(h.guardian_push_calls == 1);
}

TEST_CASE("REST gs.push: the degraded-store sentinel is a retryable 503 whose message names every "
          "store the push depends on, and the audit row keeps its fixed prefix",
          "[pg][rest][guaranteed_state][push]") {
    RestGsHarness h;
    h.guardian_push_result = -2;
    auto res =
        h.sink.Post("/api/v1/guaranteed-state/push", R"({"scope":"tag:role == \"printer\""})");
    REQUIRE(res);
    CHECK(res->status == 503);
    const auto j = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(j.is_discarded());
    REQUIRE(j.contains("error"));
    REQUIRE(j["error"].contains("message"));
    const auto message = j["error"]["message"].get<std::string>();
    CHECK(message.rfind("guaranteed-state store degraded", 0) == 0);
    for (const char* cause : {"Baseline", "tag", "custom-property", "management-group"})
        CHECK(message.find(cause) != std::string::npos);
    CHECK(j["error"]["retry_after_ms"] == 5000);
    // A degraded read is decided while the targets are being resolved, before anything was about
    // to be sent, so only the denied row is written (#5718); it carries the push id.
    REQUIRE(push_rows(h) == 1);
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].result == "denied");
    CHECK(h.audit_log[0].detail.rfind("store degraded scope=", 0) == 0);
    CHECK(detail_token(h.audit_log[0].detail, "push_id").rfind("push-", 0) == 0);
}

TEST_CASE("REST gs.push: the same-site gate runs before the body is read, so a cross-site request "
          "with a malformed body is 403, not 400",
          "[pg][rest][guaranteed_state][push][csrf]") {
    RestGsHarness h;
    h.sink.default_headers = {{"Host", "yuzu.test"}, {"Origin", "https://evil.example"}};
    auto res = h.sink.Post("/api/v1/guaranteed-state/push", "not json");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(push_csrf_denied_rows(h) == 1);
    CHECK(push_rows(h) == 0);
}

TEST_CASE("REST gs.push: a caller without GuaranteedState:Push with a cross-site Origin learns "
          "only the permission denial",
          "[pg][rest][guaranteed_state][push][csrf]") {
    RestGsHarness h;
    h.grant_perms = false;
    h.sink.default_headers = {{"Host", "yuzu.test"}, {"Origin", "https://evil.example"}};
    auto res = h.sink.Post("/api/v1/guaranteed-state/push", R"({})");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(res->body.find("cross-site request refused") == std::string::npos);
    CHECK(push_csrf_denied_rows(h) == 0);
    CHECK(h.guardian_push_calls == 0);
}

TEST_CASE("REST gs.push: a foreign Origin proceeds only when it is a configured trusted origin",
          "[pg][rest][guaranteed_state][push][csrf]") {
    const std::vector<std::string> configured =
        normalise_trusted_origins(std::vector<std::string>{"https://proxy.example"});
    const std::unordered_map<std::string, std::string> proxied = {
        {"Host", "internal.test:8080"}, {"Origin", "https://proxy.example"}};

    SECTION("a configured trusted origin behind a Host-rewriting proxy proceeds") {
        // The trailing argument is the trusted-origins list; the rest are the defaults.
        RestGsHarness h(true, true, true, true, nullptr, true, nullptr, true, configured);
        h.sink.default_headers = proxied;
        auto res = h.sink.Post("/api/v1/guaranteed-state/push", R"({})");
        REQUIRE(res);
        CHECK(res->status == 202);
        CHECK(push_csrf_denied_rows(h) == 0);
        CHECK(h.guardian_push_calls == 1);
    }
    SECTION("the same origin is refused when no trusted origin is configured") {
        RestGsHarness h;
        h.sink.default_headers = proxied;
        auto res = h.sink.Post("/api/v1/guaranteed-state/push", R"({})");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(push_csrf_denied_rows(h) == 1);
        CHECK(h.guardian_push_calls == 0);
    }
}

TEST_CASE("REST gs.push: a cross-site refusal whose csrf.denied row cannot persist is still 403 "
          "with Sec-Audit-Failed and no fan-out",
          "[pg][rest][guaranteed_state][push][csrf]") {
    RestGsHarness h;
    h.audit_succeeds = false;
    h.sink.default_headers = {{"Host", "yuzu.test"}, {"Origin", "https://evil.example"}};
    // Unacknowledged on purpose: a guard placed ahead of the CSRF gate would answer 400 here.
    auto res = h.sink.Post("/api/v1/guaranteed-state/push", R"({"full_sync":true})");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(nlohmann::json::parse(res->body)["error"]["message"] == "cross-site request refused");
    CHECK(push_csrf_denied_rows(h) == 1); // attempted, not persisted
    CHECK(push_rows(h) == 0);
    CHECK(h.guardian_push_calls == 0);
}

TEST_CASE("REST gs.push: a failing step-up with a cross-site Origin is the step-up's own "
          "response and writes no csrf.denied row",
          "[pg][rest][guaranteed_state][push][csrf]") {
    RestGsHarness h;
    h.sink.default_headers = {{"Host", "yuzu.test"}, {"Origin", "https://evil.example"}};
    h.step_up = [](const httplib::Request&, httplib::Response& res, const auth::Session&,
                   const std::string&) {
        res.status = 401;
        res.set_content(R"({"error":{"code":401,"message":"step-up required"}})",
                        "application/json");
        return false;
    };
    auto res = h.sink.Post("/api/v1/guaranteed-state/push", R"({})");
    REQUIRE(res);
    CHECK(res->status == 401);
    CHECK(nlohmann::json::parse(res->body)["error"]["message"] == "step-up required");
    CHECK(push_csrf_denied_rows(h) == 0);
    REQUIRE(h.step_up_actions.size() == 1);
    CHECK(h.step_up_actions[0] == "POST /api/v1/guaranteed-state/push");
    CHECK(h.guardian_push_calls == 0);
}

// ---- #5718: emit_verdicts on POST /api/v1/guaranteed-state/push -------------------------------

TEST_CASE("REST gs.push: emit_verdicts and full_sync reach the fan-out in their own positions",
          "[pg][rest][guaranteed_state][push][5718]") {
    RestGsHarness h;

    SECTION("emit_verdicts true with full_sync false") {
        auto res = h.sink.Post(
            "/api/v1/guaranteed-state/push",
            R"({"scope":"tag:env == \"prod\"","full_sync":false,"emit_verdicts":true})");
        REQUIRE(res);
        CHECK(res->status == 202);
        REQUIRE(h.guardian_push_calls == 1);
        CHECK(h.last_push_scope == "tag:env == \"prod\"");
        CHECK_FALSE(h.last_push_full_sync);
        CHECK(h.last_push_emit_verdicts);
    }
    SECTION("full_sync true with emit_verdicts omitted") {
        auto res = h.sink.Post("/api/v1/guaranteed-state/push", R"({"full_sync":true,"acknowledge_empty_rule_set":true})");
        REQUIRE(res);
        CHECK(res->status == 202);
        REQUIRE(h.guardian_push_calls == 1);
        CHECK(h.last_push_full_sync);
        CHECK_FALSE(h.last_push_emit_verdicts);
    }
    SECTION("both true") {
        auto res = h.sink.Post("/api/v1/guaranteed-state/push",
                               R"({"full_sync":true,"emit_verdicts":true,"acknowledge_empty_rule_set":true,"acknowledge_fleet_wide":true})");
        REQUIRE(res);
        CHECK(res->status == 202);
        REQUIRE(h.guardian_push_calls == 1);
        CHECK(h.last_push_full_sync);
        CHECK(h.last_push_emit_verdicts);
    }
    SECTION("an explicit false is read as false, and an empty body defaults both to false") {
        auto res = h.sink.Post("/api/v1/guaranteed-state/push", R"({"emit_verdicts":false})");
        REQUIRE(res);
        CHECK(res->status == 202);
        REQUIRE(h.guardian_push_calls == 1);
        CHECK_FALSE(h.last_push_emit_verdicts);

        auto res2 = h.sink.Post("/api/v1/guaranteed-state/push", R"({})");
        REQUIRE(res2);
        CHECK(res2->status == 202);
        REQUIRE(h.guardian_push_calls == 2);
        CHECK_FALSE(h.last_push_full_sync);
        CHECK_FALSE(h.last_push_emit_verdicts);
    }
}

TEST_CASE("REST gs.push: a present emit_verdicts that is not a JSON boolean is 400 with one "
          "denied audit row and no fan-out",
          "[pg][rest][guaranteed_state][push][5718]") {
    RestGsHarness h;
    const auto bad = GENERATE(as<std::string>{}, R"("true")", "1", "0", "null", "[true]",
                              R"({"v":true})", R"("")");
    INFO("emit_verdicts = " << bad);
    auto res = h.sink.Post("/api/v1/guaranteed-state/push",
                           R"({"full_sync":true,"emit_verdicts":)" + bad + "}");
    REQUIRE(res);
    CHECK(res->status == 400);
    const auto j = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(j.is_discarded());
    CHECK(j["error"]["message"] == "emit_verdicts must be a JSON boolean");
    CHECK(h.guardian_push_calls == 0);
    REQUIRE(push_rows(h) == 1);
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].result == "denied");
    CHECK(h.audit_log[0].detail == "invalid emit_verdicts");
}

TEST_CASE("REST gs.push: the audit detail keeps emit_verdicts before the push id and the 202 body "
          "echoes both flags",
          "[pg][rest][guaranteed_state][push][5718]") {
    RestGsHarness h;
    for (const bool emit : {true, false}) {
        INFO("emit_verdicts " << emit);
        h.audit_log.clear();
        nlohmann::json push;
        push["scope"] = "tag:env == \"prod\"";
        push["full_sync"] = !emit; // asymmetric, so a swap of the two flags is caught
        push["acknowledge_empty_rule_set"] = true;
        push["emit_verdicts"] = emit;
        auto res = h.sink.Post("/api/v1/guaranteed-state/push", push.dump());
        REQUIRE(res);
        CHECK(res->status == 202);

        // The attempted row (#5718) precedes the outcome row; the outcome row is the last.
        REQUIRE(push_rows(h) == 2);
        REQUIRE(h.audit_log.back().result == "success");
        const auto& d = h.audit_log.back().detail;
        // The prefix SIEM parsers already read is unchanged: agents=<N> still precedes the
        // emit_verdicts key, and the #5718 correlation keys (push_id, reached) follow it.
        CHECK(d.find(std::string{" emit_verdicts="} + (emit ? "true" : "false") +
                     " push_id=push-") != std::string::npos);
        CHECK(d.ends_with(" reached=0"));
        CHECK(d.find("agents=0 emit_verdicts=") != std::string::npos);
        CHECK(d.find(std::string{"full_sync="} + (!emit ? "true" : "false")) != std::string::npos);

        const auto j = nlohmann::json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(j.is_discarded());
        const auto& data = j["data"];
        REQUIRE(data.contains("full_sync"));
        REQUIRE(data.contains("emit_verdicts"));
        CHECK(data["full_sync"].is_boolean());
        CHECK(data["emit_verdicts"].is_boolean());
        CHECK(data["full_sync"].get<bool>() == !emit);
        CHECK(data["emit_verdicts"].get<bool>() == emit);
    }
}

TEST_CASE("REST gs.push: the 202 body carries the Spark-only note exactly when emit_verdicts is "
          "true",
          "[pg][rest][guaranteed_state][push][5718]") {
    // The literal text is the contract: an operator reads agents=N as "N honoured the request"
    // unless the response itself says that N counts dispatches (no released agent runs the
    // Spark detection path, so each ignores the flag).
    const std::string expected =
        "agents counts dispatches, not honoured requests: an agent that does not run the Spark "
        "detection path (every released agent today) ignores emit_verdicts. Verify per rule with "
        "the rule-status route.";
    RestGsHarness h;

    SECTION("flagged: note present, exactly the contract text, and the other fields unchanged") {
        auto res = h.sink.Post("/api/v1/guaranteed-state/push",
                               R"({"full_sync":true,"emit_verdicts":true,"acknowledge_empty_rule_set":true,"acknowledge_fleet_wide":true})");
        REQUIRE(res);
        CHECK(res->status == 202);
        const auto j = nlohmann::json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(j.is_discarded());
        const auto& data = j["data"];
        REQUIRE(data.contains("note"));
        REQUIRE(data["note"].is_string());
        CHECK(data["note"].get<std::string>() == expected);
        CHECK(data["queued"] == true);
        CHECK(data["emit_verdicts"] == true);
    }
    SECTION("unflagged: the note key is absent, not empty") {
        for (const char* body : {R"({"full_sync":true,"acknowledge_empty_rule_set":true})", R"({"emit_verdicts":false})", R"({})"}) {
            INFO(body);
            auto res = h.sink.Post("/api/v1/guaranteed-state/push", body);
            REQUIRE(res);
            CHECK(res->status == 202);
            const auto j = nlohmann::json::parse(res->body, nullptr, false);
            REQUIRE_FALSE(j.is_discarded());
            CHECK_FALSE(j["data"].contains("note"));
            CHECK(res->body.find("\"note\"") == std::string::npos);
        }
    }
}

// #5718: "no audit row, no mutation" for the fleet-wide push, the same posture as the sibling
// policy-generation raise route. The attempted row is written before the fan-out is asked; the
// outcome row follows; a failure to persist the attempted row refuses with 503 and no dispatch.
TEST_CASE("REST gs.push: the attempted audit row is written before the fan-out and the outcome "
          "row follows it",
          "[pg][rest][guaranteed_state][push][5718]") {
    RestGsHarness h;
    // (result, fan-out calls so far) at each row write, in order.
    std::vector<std::pair<std::string, int>> order;
    h.on_audit = [&](const std::string& result) {
        order.emplace_back(result, h.guardian_push_calls);
    };
    h.guardian_push_result = 4;
    for (const bool emit : {true, false}) {
        INFO("emit_verdicts " << emit);
        order.clear();
        h.audit_log.clear();
        h.guardian_push_calls = 0;
        auto res = h.sink.Post(
            "/api/v1/guaranteed-state/push",
            std::string(R"({"scope":"tag:env == \"prod\"","full_sync":true,"acknowledge_empty_rule_set":true,"emit_verdicts":)") +
                (emit ? "true" : "false") + "}");
        REQUIRE(res);
        CHECK(res->status == 202);
        REQUIRE(order.size() == 2);
        CHECK(order[0].first == "attempted");
        CHECK(order[0].second == 0); // no fan-out yet when the attempted row is written
        CHECK(order[1].first == "success");
        CHECK(order[1].second == 1); // the outcome row follows the fan-out
        REQUIRE(h.audit_log.size() == 2);
        const std::string flag = std::string("emit_verdicts=") + (emit ? "true" : "false");
        CHECK(h.audit_log[0].action == "guaranteed_state.push");
        CHECK(h.audit_log[0].target_type == "GuaranteedState");
        CHECK(h.audit_log[0].target_id == "");
        const std::string id = detail_token(h.audit_log[0].detail, "push_id");
        CHECK(id.rfind("push-", 0) == 0);
        // The empty-rule-set acknowledgement is what admitted this push (nothing is stored), so the
        // attempted row records it between emit_verdicts and push_id; the outcome row does not.
        CHECK(h.audit_log[0].detail ==
              "rules=0 full_sync=true scope=\"tag:env == \\\"prod\\\"\" " + flag +
                  " ack_empty_rule_set=true push_id=" + id +
                  " targets=0 targets_sha256=" + kEmptySetDigest);
        CHECK(h.audit_log[1].detail ==
              "rules=0 full_sync=true scope=\"tag:env == \\\"prod\\\"\" agents=4 " + flag +
                  " push_id=" + id + " reached=4");
    }
}

TEST_CASE("REST gs.push: an attempted row that cannot persist refuses with 503 and no fan-out",
          "[pg][rest][guaranteed_state][push][5718]") {
    RestGsHarness h;
    h.on_audit = [&](const std::string& result) {
        if (result == "attempted")
            h.audit_succeeds = false; // the evidence row cannot be stored
    };
    auto res =
        h.sink.Post("/api/v1/guaranteed-state/push",
                    R"({"scope":"tag:env == \"prod\"","full_sync":true,"emit_verdicts":true,"acknowledge_empty_rule_set":true})");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    const auto j = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(j.is_discarded());
    CHECK(j["error"]["message"] == "audit log unavailable; the change was not made");
    CHECK(j["error"]["retry_after_ms"] == 5000);
    CHECK(h.guardian_push_calls == 0); // nothing was dispatched
    REQUIRE(h.audit_log.size() == 1);  // and no outcome row was written
    CHECK(h.audit_log[0].result == "attempted");
}

// Current behaviour, pinned as the code does it: the route does not read the outcome row's result,
// so a lost closing row does not change the response. The push was dispatched; the 202 reports it
// and carries no audit_persisted signal, and the attempted row stands as the evidence that the
// push started. (Signalling a lost outcome row on REST is a separate follow-up, not changed here.)
TEST_CASE("REST gs.push: an outcome row that cannot persist after a stored attempted row still "
          "answers 202 with the dispatch result",
          "[pg][rest][guaranteed_state][push][5718]") {
    RestGsHarness h;
    h.guardian_push_result = 4;
    h.on_audit = [&](const std::string& result) {
        if (result == "success")
            h.audit_succeeds = false; // the closing evidence row cannot be stored
    };
    auto res =
        h.sink.Post("/api/v1/guaranteed-state/push",
                    R"({"scope":"tag:env == \"prod\"","full_sync":true,"emit_verdicts":true,"acknowledge_empty_rule_set":true})");
    REQUIRE(res);
    CHECK(res->status == 202);
    CHECK(res->get_header_value("Sec-Audit-Failed").empty());
    const auto j = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(j.is_discarded());
    CHECK(j["data"]["queued"] == true);
    CHECK(j["data"]["agents"] == 4);
    CHECK(j["data"]["emit_verdicts"] == true);
    CHECK_FALSE(j["data"].contains("audit_persisted"));
    CHECK(h.guardian_push_calls == 1); // dispatched exactly once
    REQUIRE(h.audit_log.size() == 2);
    CHECK(h.audit_log[0].result == "attempted"); // the stored attempted row stands
    CHECK(h.audit_log[1].result == "success");   // the write that was lost
}

TEST_CASE("REST gs.push: an unparseable scope leaves only the denied row (with the push id), and "
          "a wrong-typed field still writes only its denied row",
          "[pg][rest][guaranteed_state][push][5718]") {
    RestGsHarness h;
    SECTION("the fan-out answers -1 (unparseable scope expression)") {
        h.guardian_push_result = -1;
        auto res = h.sink.Post("/api/v1/guaranteed-state/push", R"({"scope":"((bad"})");
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(nlohmann::json::parse(res->body)["error"]["message"] == "invalid scope expression");
        // Decided while resolving the targets, before anything was about to be sent: only the
        // denied row, which carries the push id.
        REQUIRE(h.audit_log.size() == 1);
        CHECK(h.audit_log[0].result == "denied");
        CHECK(h.audit_log[0].detail ==
              "invalid scope=\"((bad\" push_id=" + detail_token(h.audit_log[0].detail, "push_id"));
        CHECK(detail_token(h.audit_log[0].detail, "push_id").rfind("push-", 0) == 0);
        CHECK(h.guardian_push_calls == 1);
    }
    SECTION("a wrong-typed scope is refused before the attempted row") {
        auto res = h.sink.Post("/api/v1/guaranteed-state/push", R"({"scope":7})");
        REQUIRE(res);
        CHECK(res->status == 400);
        REQUIRE(h.audit_log.size() == 1);
        CHECK(h.audit_log[0].result == "denied");
        CHECK(h.guardian_push_calls == 0);
    }
}

// #5718 (G8-CO-B): the attempted row records the INTENDED target set and the push id, so a server
// that stops partway through the send loop still leaves a correlatable trace.
TEST_CASE("REST gs.push: the attempted row carries the push id, the target count and the digest of "
          "the sorted ids, and the outcome row and the 202 body carry the same id",
          "[pg][rest][guaranteed_state][push][5718]") {
    RestGsHarness h;
    // Not in sorted order: the digest is over the sorted ids.
    h.push_targets = {"agent-c", "agent-a", "agent-b"};
    h.guardian_push_result = 2; // fewer dispatched than intended: reached is NOT the target count
    auto res = h.sink.Post("/api/v1/guaranteed-state/push",
                           R"({"scope":"tag:env == \"prod\"","full_sync":true,"acknowledge_empty_rule_set":true})");
    REQUIRE(res);
    CHECK(res->status == 202);

    REQUIRE(h.audit_log.size() == 2);
    const auto& attempted = h.audit_log[0];
    const auto& outcome = h.audit_log[1];
    REQUIRE(attempted.result == "attempted");
    REQUIRE(outcome.result == "success");
    const std::string id = detail_token(attempted.detail, "push_id");
    CHECK(id.rfind("push-", 0) == 0);
    CHECK(id.size() == 5 + 32); // "push-" and 16 random bytes as lowercase hex
    CHECK(id.find_first_not_of("0123456789abcdef", 5) == std::string::npos);
    CHECK(detail_token(attempted.detail, "targets") == "3");
    CHECK(detail_token(attempted.detail, "targets_sha256") == kThreeAgentDigest);
    // The digest names no agent.
    CHECK(attempted.detail.find("agent-") == std::string::npos);

    // The outcome row repeats the id; reached= is the same number as agents= and the 202 body's
    // `agents` (dispatches handed to the send path), not the intended count.
    CHECK(detail_token(outcome.detail, "push_id") == id);
    CHECK(detail_token(outcome.detail, "agents") == "2");
    CHECK(detail_token(outcome.detail, "reached") == "2");
    const auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    CHECK(body["data"]["push_id"] == id);
    CHECK(body["data"]["agents"] == 2);
}

TEST_CASE("REST gs.push: the digest does not depend on the order the targets resolved in, and "
          "two pushes get different ids",
          "[pg][rest][guaranteed_state][push][5718]") {
    RestGsHarness h;
    const auto push = [&](std::vector<std::string> targets) {
        h.audit_log.clear();
        h.push_targets = std::move(targets);
        auto res = h.sink.Post("/api/v1/guaranteed-state/push", R"({})");
        REQUIRE(res);
        REQUIRE(res->status == 202);
        REQUIRE(h.audit_log.size() == 2);
        return std::pair{h.audit_log[0].detail, nlohmann::json::parse(res->body)["data"]["push_id"]
                                                    .get<std::string>()};
    };
    const auto [d1, id1] = push({"agent-a", "agent-b", "agent-c"});
    const auto [d2, id2] = push({"agent-c", "agent-b", "agent-a"});
    const auto [d3, id3] = push({"agent-b", "agent-c", "agent-a"});
    for (const auto& d : {d1, d2, d3})
        CHECK(detail_token(d, "targets_sha256") == kThreeAgentDigest);
    CHECK(id1 != id2);
    CHECK(id2 != id3);
    CHECK(id1 != id3);
    CHECK(detail_token(d1, "push_id") == id1);
    CHECK(detail_token(d2, "push_id") == id2);
    CHECK(detail_token(d3, "push_id") == id3);

    // A different set digests differently (the digest is not a constant).
    const auto [d4, id4] = push({"agent-a", "agent-b"});
    CHECK(detail_token(d4, "targets") == "2");
    CHECK(detail_token(d4, "targets_sha256") != kThreeAgentDigest);
}

TEST_CASE("REST gs.push: an empty resolved target set still writes the attempted row, with "
          "targets=0 and the digest of the empty string",
          "[pg][rest][guaranteed_state][push][5718]") {
    RestGsHarness h;
    h.push_targets = {};
    auto res = h.sink.Post("/api/v1/guaranteed-state/push", R"({"scope":"tag:none == \"x\""})");
    REQUIRE(res);
    CHECK(res->status == 202); // the existing behaviour for an empty set is unchanged
    REQUIRE(h.audit_log.size() == 2);
    CHECK(h.audit_log[0].result == "attempted");
    CHECK(detail_token(h.audit_log[0].detail, "targets") == "0");
    CHECK(detail_token(h.audit_log[0].detail, "targets_sha256") == kEmptySetDigest);
    CHECK(detail_token(h.audit_log[1].detail, "reached") == "0");
}

TEST_CASE("REST gs.push: a refused attempted row writes no outcome row and returns no push id",
          "[pg][rest][guaranteed_state][push][5718]") {
    RestGsHarness h;
    h.push_targets = {"agent-a", "agent-b", "agent-c"};
    h.on_audit = [&](const std::string& result) {
        if (result == "attempted")
            h.audit_succeeds = false;
    };
    auto res = h.sink.Post("/api/v1/guaranteed-state/push", R"({"full_sync":true,"acknowledge_empty_rule_set":true})");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(res->body.find("push_id") == std::string::npos);
    CHECK(h.guardian_push_calls == 0); // nothing was sent
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].result == "attempted");
}

// #5718 (kimi/codex adversarial review K2): a lost `denied` row for an unacknowledged fleet-wide or
// empty-rule-set refusal does not change the refusal, but the response says so with
// Sec-Audit-Failed, the REST counterpart of the MCP twin's audit_persisted:false.
namespace {
void exec_side_sql(const std::string& dsn, const std::string& sql) {
    yuzu::server::pg::PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    yuzu::server::pg::PgResult res =
        yuzu::server::pg::exec_params(conn.get(), sql.c_str(), std::vector<std::string>{});
    INFO(PQresultErrorMessage(res.get()));
    REQUIRE(res.status() == PGRES_COMMAND_OK);
}
} // namespace

TEST_CASE("REST gs.push: a refusal whose denied row cannot be stored still refuses and flags it",
          "[pg][rest][guaranteed_state][push][5718]") {
    RestGsHarness h;
    h.push_targets = {"agent-a"};
    const auto refused = [&](const char* body, const std::string& message) {
        h.audit_log.clear();
        h.guardian_push_calls = 0;
        auto res = h.sink.Post("/api/v1/guaranteed-state/push", body);
        REQUIRE(res);
        CHECK(res->status == 400);
        const auto j = nlohmann::json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(j.is_discarded());
        CHECK(j["error"]["message"] == message);
        CHECK(h.guardian_push_calls == 0);
        return res;
    };
    SECTION("the fleet-wide verdicts refusal") {
        h.audit_succeeds = true;
        CHECK(refused(R"({"emit_verdicts":true})", yuzu::server::guardian::kPushFleetWideVerdictsRefusal)
                  ->get_header_value("Sec-Audit-Failed")
                  .empty());
        h.audit_succeeds = false;
        const auto res =
            refused(R"({"emit_verdicts":true})", yuzu::server::guardian::kPushFleetWideVerdictsRefusal);
        CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    }
    SECTION("the empty rule set refusal") {
        h.audit_succeeds = true;
        CHECK(refused(R"({"full_sync":true})", yuzu::server::guardian::kPushEmptyRuleSetRefusal)
                  ->get_header_value("Sec-Audit-Failed")
                  .empty());
        h.audit_succeeds = false;
        const auto res =
            refused(R"({"full_sync":true})", yuzu::server::guardian::kPushEmptyRuleSetRefusal);
        CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    }
    // Every other denied row on this route flags a lost row the same way, with the status and body
    // of the refusal unchanged: with the audit row stored the header is absent, with it lost the
    // header is "true" and nothing else differs.
    // `calls` is the fan-out's call count: 0 for a refusal decided before it, 1 for the -1/-2
    // answers it gives itself (the harness counts a fan-out that answered an error).
    const auto flagged = [&](RestGsHarness& hh, const std::string& body, int status,
                             const std::string& message, int calls = 0) {
        INFO(body);
        std::string first_body;
        for (const bool stored : {true, false}) {
            hh.audit_succeeds = stored;
            hh.audit_log.clear();
            hh.guardian_push_calls = 0;
            auto res = hh.sink.Post("/api/v1/guaranteed-state/push", body);
            REQUIRE(res);
            CHECK(res->status == status);
            const auto j = nlohmann::json::parse(res->body, nullptr, false);
            REQUIRE_FALSE(j.is_discarded());
            CHECK(j["error"]["message"] == message);
            CHECK(hh.guardian_push_calls == calls);
            CHECK(res->get_header_value("Sec-Audit-Failed") == (stored ? "" : "true"));
            // The correlation id differs per response; compare the rest of the body.
            auto stripped = j;
            stripped["error"].erase("correlation_id");
            stripped.erase("meta");
            if (stored)
                first_body = stripped.dump();
            else
                CHECK(stripped.dump() == first_body);
            REQUIRE(hh.audit_log.size() == 1);
            CHECK(hh.audit_log[0].result == "denied");
        }
    };
    SECTION("an invalid JSON body") { flagged(h, "{not json", 400, "invalid JSON"); }
    SECTION("a wrong-typed field") {
        flagged(h, R"({"scope":7})", 400, "scope must be a JSON string");
    }
    SECTION("an unparseable scope expression") {
        h.guardian_push_result = -1;
        flagged(h, R"({"scope":"((("})", 400, "invalid scope expression", /*calls=*/1);
    }
    SECTION("a degraded store behind the fan-out") {
        h.guardian_push_result = -2;
        flagged(h, R"({})", 503,
                "guaranteed-state store degraded: a store the push depends on is degraded "
                "(guaranteed-state, Baseline, tag, custom-property or management-group)",
                /*calls=*/1);
    }
    SECTION("a push id that cannot be minted") {
        const yuzu::server::guardian::ScopedPushIntentFaultForTest fault(/*fail_mint=*/true,
                                                                         /*fail_digest=*/false);
        flagged(h, R"({})", 503, "push id unavailable; nothing was sent");
    }
    SECTION("a target digest that cannot be produced") {
        const yuzu::server::guardian::ScopedPushIntentFaultForTest fault(/*fail_mint=*/false,
                                                                         /*fail_digest=*/true);
        flagged(h, R"({})", 503, "target digest unavailable; nothing was sent");
    }
    SECTION("the Baseline store is not wired") {
        RestGsHarness h2(/*live_deps=*/true, /*wire_scoped_perm=*/true, /*wire_app_perf=*/true,
                         /*with_exec_visible=*/true, /*resp_pool=*/nullptr,
                         /*wire_list_read_fn=*/true, /*guardian_api_override=*/nullptr,
                         /*wire_dex_api=*/true, /*csrf_trusted_origins=*/{},
                         /*wire_baseline_store_arg=*/false);
        h2.push_targets = {"agent-a"};
        flagged(h2, R"({"full_sync":true})", 503, "Baseline store unavailable; nothing was sent");
    }
    SECTION("the Baseline store is closed") {
        RestGsHarness h2(/*live_deps=*/true, /*wire_scoped_perm=*/true, /*wire_app_perf=*/true,
                         /*with_exec_visible=*/true, /*resp_pool=*/nullptr,
                         /*wire_list_read_fn=*/true, /*guardian_api_override=*/nullptr,
                         /*wire_dex_api=*/true, /*csrf_trusted_origins=*/{},
                         /*wire_baseline_store_arg=*/true, /*closed_baseline_store_arg=*/true);
        h2.push_targets = {"agent-a"};
        flagged(h2, R"({"full_sync":true})", 503, "Guardian store degraded; nothing was sent");
    }
    SECTION("the rule rows cannot be read") {
        exec_side_sql(h.gs_db_pg->dsn(), "ALTER TABLE guaranteed_state_store.guaranteed_state_rules "
                                         "RENAME TO guaranteed_state_rules_gone");
        flagged(h, R"({"full_sync":true})", 503, "Guardian store degraded; nothing was sent");
        exec_side_sql(h.gs_db_pg->dsn(), "ALTER TABLE guaranteed_state_store.guaranteed_state_rules_gone "
                                         "RENAME TO guaranteed_state_rules");
    }
}

// #5718 (G8-CO-B): the two ways the push-intent record itself can fail. Both refuse the push with
// a retryable 503, send nothing, and leave one `denied` row (never an `attempted` row, because
// there is nothing to record an intent for). The failures are injected through the test seam
// ScopedPushIntentFaultForTest (guardian_push_intent.hpp), which makes the two helpers answer
// nullopt exactly as a failed CSPRNG or digest provider does.
TEST_CASE("REST gs.push: a push id that cannot be minted refuses with 503, sends nothing and "
          "writes one denied row",
          "[pg][rest][guaranteed_state][push][5718]") {
    RestGsHarness h;
    h.push_targets = {"agent-a", "agent-b"};
    const yuzu::server::guardian::ScopedPushIntentFaultForTest fault(/*fail_mint=*/true,
                                                                     /*fail_digest=*/false);
    auto res = h.sink.Post("/api/v1/guaranteed-state/push", R"({"full_sync":true,"acknowledge_empty_rule_set":true})");
    REQUIRE(res);
    CHECK(res->status == 503);
    const auto j = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(j.is_discarded());
    CHECK(j["error"]["message"] == "push id unavailable; nothing was sent");
    CHECK(j["error"]["retry_after_ms"] == 5000);
    CHECK(res->body.find("push_id") == std::string::npos); // no id was ever issued
    CHECK(h.guardian_push_calls == 0);                     // the fan-out never ran
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].result == "denied");
    CHECK(h.audit_log[0].detail == "push id unavailable");
}

TEST_CASE("REST gs.push: a target digest that cannot be produced refuses with 503, sends nothing "
          "and writes one denied row carrying the push id",
          "[pg][rest][guaranteed_state][push][5718]") {
    RestGsHarness h;
    h.push_targets = {"agent-a", "agent-b"};
    const yuzu::server::guardian::ScopedPushIntentFaultForTest fault(/*fail_mint=*/false,
                                                                     /*fail_digest=*/true);
    auto res = h.sink.Post("/api/v1/guaranteed-state/push", R"({"full_sync":true,"acknowledge_empty_rule_set":true})");
    REQUIRE(res);
    CHECK(res->status == 503);
    const auto j = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(j.is_discarded());
    CHECK(j["error"]["message"] == "target digest unavailable; nothing was sent");
    CHECK(j["error"]["retry_after_ms"] == 5000);
    CHECK(res->body.find("push_id") == std::string::npos); // the 202 body was never built
    CHECK(h.guardian_push_calls == 0);                     // refused before the first send
    REQUIRE(h.audit_log.size() == 1);                      // no attempted row, no outcome row
    CHECK(h.audit_log[0].result == "denied");
    const auto id = detail_token(h.audit_log[0].detail, "push_id");
    CHECK(id.rfind("push-", 0) == 0);
    CHECK(h.audit_log[0].detail == "target digest unavailable push_id=" + id);
}

// #5718 (UP-103, UP-10): two pushes that reach furthest need an acknowledgement. Both are decided
// from the request (and, for the second, two checked store counts) before the push id is minted:
// 400, one `denied` row, no `attempted` row, no push id, no fan-out call.
TEST_CASE("REST gs.push: emit_verdicts with no scope is refused unless acknowledged, with one "
          "denied row and nothing sent",
          "[pg][rest][guaranteed_state][push][5718]") {
    RestGsHarness h;
    h.push_targets = {"agent-a", "agent-b"};
    const auto refused = [&](const std::string& body) {
        INFO(body);
        h.audit_log.clear();
        h.guardian_push_calls = 0;
        auto res = h.sink.Post("/api/v1/guaranteed-state/push", body);
        REQUIRE(res);
        CHECK(res->status == 400);
        const auto j = nlohmann::json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(j.is_discarded());
        CHECK(j["error"]["message"] == yuzu::server::guardian::kPushFleetWideVerdictsRefusal);
        REQUIRE(j["error"]["remediation"].is_string());
        CHECK_FALSE(j["error"]["remediation"].get<std::string>().empty());
        CHECK(res->body.find("push_id") == std::string::npos); // no id was minted
        CHECK(h.guardian_push_calls == 0);                     // the fan-out never ran
        REQUIRE(h.audit_log.size() == 1);                      // one denied row, no attempted row
        CHECK(h.audit_log[0].result == "denied");
        CHECK(h.audit_log[0].detail == yuzu::server::guardian::kPushFleetWideVerdictsDeniedDetail);
    };
    SECTION("an omitted scope") { refused(R"({"emit_verdicts":true})"); }
    SECTION("an empty scope") { refused(R"({"scope":"","emit_verdicts":true})"); }
    SECTION("an explicit false acknowledgement") {
        refused(R"({"emit_verdicts":true,"acknowledge_fleet_wide":false})");
    }
    SECTION("a full_sync flagged push too, and the empty-rule-set acknowledgement does not count") {
        refused(R"({"full_sync":true,"emit_verdicts":true,"acknowledge_empty_rule_set":true})");
    }
    SECTION("acknowledged: the push proceeds with its attempted and success rows") {
        auto res = h.sink.Post("/api/v1/guaranteed-state/push",
                               R"({"emit_verdicts":true,"acknowledge_fleet_wide":true})");
        REQUIRE(res);
        CHECK(res->status == 202);
        CHECK(h.guardian_push_calls == 1);
        CHECK(h.last_push_scope.empty());
        CHECK(h.last_push_emit_verdicts);
        REQUIRE(h.audit_log.size() == 2);
        CHECK(h.audit_log[0].result == "attempted");
        CHECK(h.audit_log[1].result == "success");
        CHECK(nlohmann::json::parse(res->body)["data"].contains("push_id"));
    }
    SECTION("a named scope needs no acknowledgement") {
        auto res = h.sink.Post("/api/v1/guaranteed-state/push",
                               R"({"scope":"tag:env == \"prod\"","emit_verdicts":true})");
        REQUIRE(res);
        CHECK(res->status == 202);
        CHECK(h.guardian_push_calls == 1);
    }
    SECTION("an unflagged push with no scope is not affected") {
        for (const char* body : {R"({})", R"({"emit_verdicts":false})"}) {
            INFO(body);
            auto res = h.sink.Post("/api/v1/guaranteed-state/push", body);
            REQUIRE(res);
            CHECK(res->status == 202);
        }
        CHECK(h.guardian_push_calls == 2);
    }
    SECTION("a wrong-typed acknowledgement is a 400 with its own denied row") {
        for (const char* bad : {R"("true")", "1", "null", "[true]"}) {
            INFO(bad);
            h.audit_log.clear();
            h.guardian_push_calls = 0;
            auto res = h.sink.Post(
                "/api/v1/guaranteed-state/push",
                std::string(R"({"emit_verdicts":true,"acknowledge_fleet_wide":)") + bad + "}");
            REQUIRE(res);
            CHECK(res->status == 400);
            CHECK(nlohmann::json::parse(res->body)["error"]["message"] ==
                  "acknowledge_fleet_wide must be a JSON boolean");
            CHECK(h.guardian_push_calls == 0);
            REQUIRE(h.audit_log.size() == 1);
            CHECK(h.audit_log[0].result == "denied");
            CHECK(h.audit_log[0].detail == "invalid acknowledge_fleet_wide");
        }
    }
}

namespace {
// A spec_json nested past the push depth cap (kMcpMaxJsonDepth = 32); the builder drops such a row.
std::string deep_spec_json() {
    return R"({"spark":{"type":"registry-change","params":{}},)"
           R"("assertion":{"type":"registry-value-equals","params":{"hive":"HKLM","nested":)" +
           std::string(40, '[') + std::string(40, ']') +
           R"(}},"remediation":{"type":"alert-only"}})";
}

// The part of a push audit detail after the scope's closing unescaped quote. The detail embeds the
// scope as scope="..." with quote and backslash escaped, so anything the caller put in the scope
// stays inside the quotes; the tokens the server appends are all after the closing quote.
std::string detail_after_scope(const std::string& detail) {
    const std::string open = "scope=\"";
    const auto at = detail.find(open);
    if (at == std::string::npos)
        return {};
    for (std::size_t i = at + open.size(); i < detail.size(); ++i) {
        if (detail[i] == '\\')
            ++i; // an escaped character
        else if (detail[i] == '"')
            return detail.substr(i + 1);
    }
    return {};
}
} // namespace

TEST_CASE("REST gs.push: a full_sync push that would send no enabled deployed rule is refused "
          "unless acknowledged, and an unreadable read is a 503",
          "[pg][rest][guaranteed_state][push][5718]") {
    RestGsHarness h;
    h.push_targets = {"agent-a", "agent-b"};
    const auto refused = [&](const std::string& body, std::size_t rules, std::size_t effective,
                             std::size_t members) {
        INFO(body);
        h.audit_log.clear();
        h.guardian_push_calls = 0;
        auto res = h.sink.Post("/api/v1/guaranteed-state/push", body);
        REQUIRE(res);
        CHECK(res->status == 400);
        const auto j = nlohmann::json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(j.is_discarded());
        CHECK(j["error"]["message"] == yuzu::server::guardian::kPushEmptyRuleSetRefusal);
        REQUIRE(j["error"]["remediation"].is_string());
        CHECK_FALSE(j["error"]["remediation"].get<std::string>().empty());
        // The cure for a member that carries no structured spec is named, not only a re-deploy.
        CHECK(j["error"]["remediation"].get<std::string>().find("structured spec") !=
              std::string::npos);
        // The pairing is stated in the text itself (the schema catalog lists types only and
        // records no pairing), and every pair in kKnownGuardPairs is named.
        const auto remediation = j["error"]["remediation"].get<std::string>();
        CHECK(remediation.find(
                  "both types must be ones the server publishes, which GET "
                  "/api/v1/guaranteed-state/schemas lists, and the assertion must belong to its "
                  "spark: registry-change takes registry-value-equals, file-change takes "
                  "file-exists or file-hash-equals, service-status-change takes service-running "
                  "or service-stopped)") != std::string::npos);
        for (const auto& pair : yuzu::server::guardian::kKnownGuardPairs) {
            INFO(pair.spark_type << " + " << pair.assertion_type);
            CHECK(remediation.find(pair.spark_type) != std::string::npos);
            CHECK(remediation.find(pair.assertion_type) != std::string::npos);
        }
        CHECK(res->body.find("push_id") == std::string::npos);
        CHECK(h.guardian_push_calls == 0);
        REQUIRE(h.audit_log.size() == 1);
        CHECK(h.audit_log[0].result == "denied");
        CHECK(h.audit_log[0].detail ==
              "empty rule set not acknowledged; rules=" + std::to_string(rules) +
                  "; effective_rules=" + std::to_string(effective) +
                  "; members=" + std::to_string(members));
    };
    // What the guard reads is the set the fan-out would send: ENABLED rules that are members of a
    // deployed Baseline, not the raw row counts. Each state below leaves rows in the store and
    // still converges every agent to zero guards.
    const auto acknowledged_proceeds = [&](std::size_t rules) {
        h.audit_log.clear();
        h.guardian_push_calls = 0;
        auto res = h.sink.Post("/api/v1/guaranteed-state/push",
                               R"({"full_sync":true,"acknowledge_empty_rule_set":true})");
        REQUIRE(res);
        CHECK(res->status == 202);
        CHECK(h.guardian_push_calls == 1);
        REQUIRE(h.audit_log.size() == 2);
        CHECK(h.audit_log[0].result == "attempted");
        // The acknowledgement was decisive, so the attempted row records it, after emit_verdicts
        // and before the push id.
        CHECK(h.audit_log[0].detail.rfind("rules=" + std::to_string(rules) +
                                              " full_sync=true scope=\"\" emit_verdicts=false "
                                              "ack_empty_rule_set=true push_id=push-",
                                          0) == 0);
        CHECK(h.audit_log[1].result == "success");
        CHECK(h.audit_log[1].detail.find("ack_") == std::string::npos);
    };
    SECTION("nothing stored") { refused(R"({"full_sync":true})", 0, 0, 0); }
    SECTION("a rule but no deployed Baseline") {
        h.seed_rule("r1", "rule-one");
        refused(R"({"full_sync":true})", 1, 0, 0);
        refused(R"({"full_sync":true,"acknowledge_empty_rule_set":false})", 1, 0, 0);
        acknowledged_proceeds(1);
    }
    SECTION("a deployed Baseline whose snapshot is empty") {
        h.seed_rule("r1", "rule-one");
        h.seed_deployed_baseline("deployed", {});
        refused(R"({"full_sync":true})", 1, 0, 0);
        acknowledged_proceeds(1);
    }
    SECTION("a rule that is not a member of the deployed Baseline") {
        h.seed_rule("r1", "rule-one");
        h.seed_deployed_baseline("deployed", {"some-other-rule"});
        refused(R"({"full_sync":true})", 1, 0, 0);
        acknowledged_proceeds(1);
    }
    SECTION("every member rule of the deployed Baseline is disabled") {
        h.seed_rule("r1", "rule-one", /*enabled=*/false);
        h.seed_deployed_baseline("deployed", {"r1"});
        refused(R"({"full_sync":true})", 1, 0, 0);
        acknowledged_proceeds(1);
    }
    // The builder drops an enabled member whose rule_id fails the charset check or whose spec_json
    // nests past the depth cap, so a push whose only enabled members are such rows sends nothing
    // and needs the acknowledgement like any other empty set (guardian_push_builder.hpp).
    SECTION("the only enabled member has a rule_id the builder drops") {
        h.seed_rule("legacy bad id", "legacy-one");
        h.seed_deployed_baseline("deployed", {"legacy bad id"});
        refused(R"({"full_sync":true})", 1, 0, 0);
        acknowledged_proceeds(1);
    }
    SECTION("the only enabled member has a spec_json nested past the depth cap") {
        h.seed_rule("deep", "deep-one", /*enabled=*/true, deep_spec_json());
        h.seed_deployed_baseline("deployed", {"deep"});
        refused(R"({"full_sync":true})", 1, 0, 0);
        acknowledged_proceeds(1);
    }
    // A member with no structured spec is sent header-only and the agent arms nothing, so the
    // guard does not count it: the push needs the acknowledgement like an empty set.
    SECTION("the only enabled member has an empty spec_json (header-only)") {
        h.seed_rule("meta", "metadata-only", /*enabled=*/true, "");
        h.seed_deployed_baseline("deployed", {"meta"});
        refused(R"({"full_sync":true})", 1, 0, 1);
        acknowledged_proceeds(1);
    }
    SECTION("the only enabled member has a non-object spec_json (header-only)") {
        h.seed_rule("arr", "array-spec", /*enabled=*/true, "[1,2,3]");
        h.seed_deployed_baseline("deployed", {"arr"});
        refused(R"({"full_sync":true})", 1, 0, 1);
        acknowledged_proceeds(1);
    }
    // A spark type the agent does not know arms nothing either (a typo, or a different case).
    SECTION("the only enabled member has an unrecognised spark type") {
        h.seed_rule("bogus", "bogus-spark", /*enabled=*/true,
                    R"({"spark":{"type":"bogus"},"assertion":{"type":"registry-value-equals"}})");
        h.seed_deployed_baseline("deployed", {"bogus"});
        refused(R"({"full_sync":true})", 1, 0, 1);
        acknowledged_proceeds(1);
    }
    // An assertion type the server does not publish arms nothing either: authoring rejects an
    // unknown type only in the `service-` family, so the guard is where other typos are caught.
    SECTION("the only enabled member has an unrecognised assertion type") {
        h.seed_rule("typo", "typo-assertion", /*enabled=*/true,
                    R"({"spark":{"type":"registry-change"},"assertion":{"type":"registry-value-equal"}})");
        h.seed_deployed_baseline("deployed", {"typo"});
        refused(R"({"full_sync":true})", 1, 0, 1);
        acknowledged_proceeds(1);
    }
    // A recognised spark type and a recognised assertion type that do not fit arm nothing on the
    // agent (file-change takes only the file assertions, service-status-change the service ones,
    // registry-change the registry one), so the guard does not count such a member.
    SECTION("the only enabled member has a spark and assertion that do not fit") {
        h.seed_rule("cross", "cross-pair", /*enabled=*/true,
                    R"({"spark":{"type":"file-change"},"assertion":{"type":"service-running"}})");
        h.seed_deployed_baseline("deployed", {"cross"});
        refused(R"({"full_sync":true})", 1, 0, 1);
        acknowledged_proceeds(1);
    }
    // members counts the deliverable members before the armable-spec test, so two header-only
    // members and a disabled one read members=2, effective_rules=0.
    SECTION("two header-only members and a disabled one: members counts the sendable two") {
        h.seed_rule("meta", "metadata-only", /*enabled=*/true, "");
        h.seed_rule("bogus", "bogus-spark", /*enabled=*/true,
                    R"({"spark":{"type":"bogus"},"assertion":{"type":"registry-value-equals"}})");
        h.seed_rule("off", "disabled-one", /*enabled=*/false);
        h.seed_deployed_baseline("deployed", {"meta", "bogus", "off"});
        refused(R"({"full_sync":true})", 3, 0, 2);
        acknowledged_proceeds(3);
    }
    SECTION("an unrecognised spark type beside an armable member: no acknowledgement is needed") {
        h.seed_rule("bogus", "bogus-spark", /*enabled=*/true,
                    R"({"spark":{"type":"bogus"},"assertion":{"type":"registry-value-equals"}})");
        h.seed_rule("r2", "rule-two");
        h.seed_deployed_baseline("deployed", {"bogus", "r2"});
        auto res = h.sink.Post("/api/v1/guaranteed-state/push", R"({"full_sync":true})");
        REQUIRE(res);
        CHECK(res->status == 202);
        CHECK(h.guardian_push_calls == 1);
    }
    SECTION("an unrecognised assertion type beside an armable member: no acknowledgement is "
            "needed") {
        h.seed_rule("typo", "typo-assertion", /*enabled=*/true,
                    R"({"spark":{"type":"registry-change"},"assertion":{"type":"registry-value-equal"}})");
        h.seed_rule("r2", "rule-two");
        h.seed_deployed_baseline("deployed", {"typo", "r2"});
        auto res = h.sink.Post("/api/v1/guaranteed-state/push", R"({"full_sync":true})");
        REQUIRE(res);
        CHECK(res->status == 202);
        CHECK(h.guardian_push_calls == 1);
    }
    SECTION("a spark and assertion that do not fit beside an armable member: no acknowledgement "
            "is needed") {
        h.seed_rule("cross", "cross-pair", /*enabled=*/true,
                    R"({"spark":{"type":"registry-change"},"assertion":{"type":"file-exists"}})");
        h.seed_rule("r2", "rule-two");
        h.seed_deployed_baseline("deployed", {"cross", "r2"});
        auto res = h.sink.Post("/api/v1/guaranteed-state/push", R"({"full_sync":true})");
        REQUIRE(res);
        CHECK(res->status == 202);
        CHECK(h.guardian_push_calls == 1);
    }
    SECTION("a header-only member beside an armable one: no acknowledgement is needed") {
        h.seed_rule("meta", "metadata-only", /*enabled=*/true, "");
        h.seed_rule("r2", "rule-two");
        h.seed_deployed_baseline("deployed", {"meta", "r2"});
        auto res = h.sink.Post("/api/v1/guaranteed-state/push", R"({"full_sync":true})");
        REQUIRE(res);
        CHECK(res->status == 202);
        CHECK(h.guardian_push_calls == 1);
    }
    SECTION("a valid enabled member beside a dropped one is enough: no acknowledgement is needed") {
        h.seed_rule("legacy bad id", "legacy-one");
        h.seed_rule("r2", "rule-two");
        h.seed_deployed_baseline("deployed", {"legacy bad id", "r2"});
        auto res = h.sink.Post("/api/v1/guaranteed-state/push", R"({"full_sync":true})");
        REQUIRE(res);
        CHECK(res->status == 202);
        CHECK(h.guardian_push_calls == 1);
        REQUIRE(h.audit_log.size() == 2);
        CHECK(h.audit_log[0].detail.find("ack_") == std::string::npos);
    }
    SECTION("one enabled member among disabled ones is enough: no acknowledgement is needed") {
        h.seed_rule("r1", "rule-one", /*enabled=*/false);
        h.seed_rule("r2", "rule-two");
        h.seed_deployed_baseline("deployed", {"r1", "r2"});
        auto res = h.sink.Post("/api/v1/guaranteed-state/push", R"({"full_sync":true})");
        REQUIRE(res);
        CHECK(res->status == 202);
        CHECK(h.guardian_push_calls == 1);
        REQUIRE(h.audit_log.size() == 2);
        // No acknowledgement was needed, so no token is recorded even when one is sent.
        CHECK(h.audit_log[0].detail.find("ack_") == std::string::npos);
    }
    SECTION("an acknowledgement that was not needed leaves no token") {
        h.seed_rule("r1", "rule-one");
        h.seed_deployed_baseline("deployed", {"r1"});
        auto res = h.sink.Post("/api/v1/guaranteed-state/push",
                               R"({"full_sync":true,"acknowledge_empty_rule_set":true})");
        REQUIRE(res);
        CHECK(res->status == 202);
        REQUIRE(h.audit_log.size() == 2);
        CHECK(h.audit_log[0].detail.find("ack_") == std::string::npos);
    }
    SECTION("the fleet-wide acknowledgement does not stand in for this one") {
        refused(R"({"full_sync":true,"emit_verdicts":true,"acknowledge_fleet_wide":true})", 0, 0, 0);
    }
    SECTION("acknowledged: the push proceeds with its attempted and success rows") {
        auto res = h.sink.Post("/api/v1/guaranteed-state/push",
                               R"({"full_sync":true,"acknowledge_empty_rule_set":true})");
        REQUIRE(res);
        CHECK(res->status == 202);
        CHECK(h.guardian_push_calls == 1);
        CHECK(h.last_push_full_sync);
        REQUIRE(h.audit_log.size() == 2);
        CHECK(h.audit_log[0].result == "attempted");
        CHECK(h.audit_log[1].result == "success");
    }
    SECTION("a rule and a deployed Baseline: no acknowledgement is needed") {
        h.seed_rule("r1", "rule-one");
        h.seed_deployed_baseline("deployed", {"r1"});
        auto res = h.sink.Post("/api/v1/guaranteed-state/push", R"({"full_sync":true})");
        REQUIRE(res);
        CHECK(res->status == 202);
        CHECK(h.guardian_push_calls == 1);
    }
    SECTION("a delta push is not affected and reads neither count") {
        for (const char* body : {R"({})", R"({"full_sync":false})"}) {
            INFO(body);
            auto res = h.sink.Post("/api/v1/guaranteed-state/push", body);
            REQUIRE(res);
            CHECK(res->status == 202);
        }
        CHECK(h.guardian_push_calls == 2);
    }
    SECTION("a wrong-typed acknowledgement is a 400 with its own denied row") {
        for (const char* bad : {R"("true")", "1", "null"}) {
            INFO(bad);
            h.audit_log.clear();
            h.guardian_push_calls = 0;
            auto res = h.sink.Post(
                "/api/v1/guaranteed-state/push",
                std::string(R"({"full_sync":true,"acknowledge_empty_rule_set":)") + bad + "}");
            REQUIRE(res);
            CHECK(res->status == 400);
            CHECK(nlohmann::json::parse(res->body)["error"]["message"] ==
                  "acknowledge_empty_rule_set must be a JSON boolean");
            CHECK(h.guardian_push_calls == 0);
            REQUIRE(h.audit_log.size() == 1);
            CHECK(h.audit_log[0].detail == "invalid acknowledge_empty_rule_set");
        }
    }
    // A degraded read is never read as an empty set and never waved through, even with the
    // acknowledgement.
    const auto unreadable = [&] {
        h.audit_log.clear();
        h.guardian_push_calls = 0;
        auto res = h.sink.Post("/api/v1/guaranteed-state/push",
                               R"({"full_sync":true,"acknowledge_empty_rule_set":true})");
        REQUIRE(res);
        CHECK(res->status == 503);
        const auto j = nlohmann::json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(j.is_discarded());
        CHECK(j["error"]["message"] == "Guardian store degraded; nothing was sent");
        CHECK(j["error"]["retry_after_ms"] == 5000);
        CHECK(res->body.find("push_id") == std::string::npos);
        CHECK(h.guardian_push_calls == 0);
        REQUIRE(h.audit_log.size() == 1);
        CHECK(h.audit_log[0].result == "denied");
        CHECK(h.audit_log[0].detail ==
              yuzu::server::guardian::kPushEmptyRuleSetCountsUnreadableDetail);
    };
    SECTION("the rule rows cannot be read") {
        exec_side_sql(h.gs_db_pg->dsn(), "ALTER TABLE guaranteed_state_store.guaranteed_state_rules "
                                         "RENAME TO guaranteed_state_rules_gone");
        unreadable();
        exec_side_sql(h.gs_db_pg->dsn(), "ALTER TABLE guaranteed_state_store.guaranteed_state_rules_gone "
                                         "RENAME TO guaranteed_state_rules");
    }
    SECTION("the deployed member ids cannot be read") {
        exec_side_sql(h.bl_db_pg->dsn(),
                      "ALTER TABLE baseline_store.baselines RENAME TO baselines_gone");
        unreadable();
        exec_side_sql(h.bl_db_pg->dsn(),
                      "ALTER TABLE baseline_store.baselines_gone RENAME TO baselines");
    }
}

// #5718: the two guards together, and what the attempted row records when an acknowledgement was
// the thing that admitted the push.
TEST_CASE("REST gs.push: with neither acknowledgement the fleet-wide guard answers first, each "
          "acknowledgement unlocks only its own guard, and the attempted row records both",
          "[pg][rest][guaranteed_state][push][5718]") {
    RestGsHarness h;
    h.push_targets = {"agent-a", "agent-b"};
    const auto post = [&](const std::string& body) {
        h.audit_log.clear();
        h.guardian_push_calls = 0;
        auto res = h.sink.Post("/api/v1/guaranteed-state/push", body);
        REQUIRE(res);
        return res;
    };
    SECTION("neither acknowledged: Guard A (fleet-wide verdicts) refuses first") {
        auto res = post(R"({"full_sync":true,"emit_verdicts":true})");
        CHECK(res->status == 400);
        CHECK(nlohmann::json::parse(res->body)["error"]["message"] ==
              yuzu::server::guardian::kPushFleetWideVerdictsRefusal);
        REQUIRE(h.audit_log.size() == 1);
        CHECK(h.audit_log[0].detail == yuzu::server::guardian::kPushFleetWideVerdictsDeniedDetail);
    }
    SECTION("only the fleet-wide acknowledgement: Guard B (empty set) refuses next") {
        auto res = post(R"({"full_sync":true,"emit_verdicts":true,"acknowledge_fleet_wide":true})");
        CHECK(res->status == 400);
        CHECK(nlohmann::json::parse(res->body)["error"]["message"] ==
              yuzu::server::guardian::kPushEmptyRuleSetRefusal);
        REQUIRE(h.audit_log.size() == 1);
        CHECK(h.audit_log[0].detail ==
              "empty rule set not acknowledged; rules=0; effective_rules=0; members=0");
        CHECK(h.guardian_push_calls == 0);
    }
    SECTION("both acknowledged: the push proceeds and the attempted row carries both tokens") {
        auto res = post(R"({"full_sync":true,"emit_verdicts":true,"acknowledge_fleet_wide":true,)"
                        R"("acknowledge_empty_rule_set":true})");
        CHECK(res->status == 202);
        REQUIRE(h.audit_log.size() == 2);
        CHECK(h.audit_log[0].result == "attempted");
        CHECK(h.audit_log[0].detail.rfind("rules=0 full_sync=true scope=\"\" emit_verdicts=true "
                                          "ack_fleet_wide=true ack_empty_rule_set=true push_id=push-",
                                          0) == 0);
    }
    SECTION("a named scope needs no fleet-wide acknowledgement and records no token for it") {
        auto res = post(R"({"scope":"tag:role == \"printer\"","emit_verdicts":true,)"
                        R"("acknowledge_fleet_wide":true})");
        CHECK(res->status == 202);
        REQUIRE(h.audit_log.size() == 2);
        CHECK(h.audit_log[0].detail.find("ack_fleet_wide") == std::string::npos);
    }
}

// A scope that names everything with an expression is a NAMED scope. Guard A stops the accident of
// omitting the scope; it does not try to recognise every expression that matches the whole fleet.
TEST_CASE("REST gs.push: a tautology scope is not fleet-wide and is not caught by the "
          "fleet-wide guard (documented limit)",
          "[pg][rest][guaranteed_state][push][5718]") {
    RestGsHarness h;
    h.push_targets = {"agent-a"};
    auto res = h.sink.Post("/api/v1/guaranteed-state/push",
                           R"({"scope":"ostype != \"no-such-os\"","emit_verdicts":true})");
    REQUIRE(res);
    CHECK(res->status == 202);
    CHECK(h.guardian_push_calls == 1);
    REQUIRE(h.audit_log.size() == 2);
    CHECK(h.audit_log[0].detail.find("ack_fleet_wide") == std::string::npos);
}

TEST_CASE("REST gs.push: a full_sync push with no Baseline store wired refuses with a 503, no "
          "retry advice and one denied row, and a delta push is unaffected",
          "[pg][rest][guaranteed_state][push][5718]") {
    RestGsHarness h(/*live_deps=*/true, /*wire_scoped_perm=*/true, /*wire_app_perf=*/true,
                    /*with_exec_visible=*/true, /*resp_pool=*/nullptr,
                    /*wire_list_read_fn=*/true, /*guardian_api_override=*/nullptr,
                    /*wire_dex_api=*/true, /*csrf_trusted_origins=*/{},
                    /*wire_baseline_store_arg=*/false);
    h.push_targets = {"agent-a"};
    SECTION("full_sync, even acknowledged") {
        auto res = h.sink.Post("/api/v1/guaranteed-state/push",
                               R"({"full_sync":true,"acknowledge_empty_rule_set":true})");
        REQUIRE(res);
        CHECK(res->status == 503);
        const auto j = nlohmann::json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(j.is_discarded());
        CHECK(j["error"]["message"] == "Baseline store unavailable; nothing was sent");
        // An unwired store is a boot-time configuration fault: no retry is advertised.
        CHECK(j["error"]["retry_after_ms"].is_null());
        CHECK(res->get_header_value("Retry-After").empty());
        CHECK(h.guardian_push_calls == 0);
        REQUIRE(h.audit_log.size() == 1);
        CHECK(h.audit_log[0].result == "denied");
        CHECK(h.audit_log[0].detail ==
              yuzu::server::guardian::kPushEmptyRuleSetCountsUnreadableDetail);
    }
    SECTION("a delta push never reads the Baseline store") {
        auto res = h.sink.Post("/api/v1/guaranteed-state/push", R"({"full_sync":false})");
        REQUIRE(res);
        CHECK(res->status == 202);
        CHECK(h.guardian_push_calls == 1);
    }
}

// A CLOSED Baseline store (its pool could not connect) is a transient degradation, unlike an unwired
// one: it answers with the degraded text and the retry advice, the same as an unreadable read.
TEST_CASE("REST gs.push: a full_sync push with a closed Baseline store refuses with a retryable "
          "503 and one denied row, and a delta push is unaffected",
          "[pg][rest][guaranteed_state][push][5718]") {
    RestGsHarness h(/*live_deps=*/true, /*wire_scoped_perm=*/true, /*wire_app_perf=*/true,
                    /*with_exec_visible=*/true, /*resp_pool=*/nullptr,
                    /*wire_list_read_fn=*/true, /*guardian_api_override=*/nullptr,
                    /*wire_dex_api=*/true, /*csrf_trusted_origins=*/{},
                    /*wire_baseline_store_arg=*/true, /*closed_baseline_store_arg=*/true);
    h.push_targets = {"agent-a"};
    SECTION("full_sync, even acknowledged") {
        auto res = h.sink.Post("/api/v1/guaranteed-state/push",
                               R"({"full_sync":true,"acknowledge_empty_rule_set":true})");
        REQUIRE(res);
        CHECK(res->status == 503);
        const auto j = nlohmann::json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(j.is_discarded());
        CHECK(j["error"]["message"] == "Guardian store degraded; nothing was sent");
        CHECK(j["error"]["retry_after_ms"] == 5000);
        CHECK(res->body.find("push_id") == std::string::npos);
        CHECK(h.guardian_push_calls == 0);
        REQUIRE(h.audit_log.size() == 1);
        CHECK(h.audit_log[0].result == "denied");
        CHECK(h.audit_log[0].detail ==
              yuzu::server::guardian::kPushEmptyRuleSetCountsUnreadableDetail);
    }
    SECTION("a delta push never reads the Baseline store") {
        auto res = h.sink.Post("/api/v1/guaranteed-state/push", R"({"full_sync":false})");
        REQUIRE(res);
        CHECK(res->status == 202);
        CHECK(h.guardian_push_calls == 1);
    }
}

// The scope is caller text embedded in the attempted row. A scope that contains the text of an
// acknowledgement token stays inside scope="..." (quote and backslash escaped), so a consumer that
// parses the tokens after the scope's closing unescaped quote reads only the server's own.
TEST_CASE("REST gs.push: scope text that looks like an acknowledgement token stays inside the "
          "quoted scope, and the real token is found after the closing quote",
          "[pg][rest][guaranteed_state][push][5718]") {
    RestGsHarness h;
    h.push_targets = {"agent-a"};
    const std::string scope_text = R"(tag:role == \"x ack_empty_rule_set=true ack_fleet_wide=true\")";
    const std::string body_head = R"({"full_sync":true,"scope":")" + scope_text + R"(")";
    SECTION("no acknowledgement was decisive: no token after the scope, the look-alike stays inside") {
        h.seed_rule("r1", "rule-one");
        h.seed_deployed_baseline("deployed", {"r1"});
        auto res = h.sink.Post("/api/v1/guaranteed-state/push", body_head + "}");
        REQUIRE(res);
        CHECK(res->status == 202);
        REQUIRE(h.audit_log.size() == 2);
        const auto& detail = h.audit_log[0].detail;
        CHECK(detail.find(" ack_empty_rule_set=true") != std::string::npos); // inside the scope
        CHECK(detail.find("scope=\"tag:role == \\\"x ack_empty_rule_set=true") !=
              std::string::npos); // the quote around x is escaped
        const auto tail = detail_after_scope(detail);
        REQUIRE_FALSE(tail.empty());
        CHECK(tail.find("ack_") == std::string::npos);
    }
    SECTION("the acknowledgement was decisive: the real token follows the closing quote") {
        auto res = h.sink.Post("/api/v1/guaranteed-state/push",
                               body_head + R"(,"acknowledge_empty_rule_set":true})");
        REQUIRE(res);
        CHECK(res->status == 202);
        REQUIRE(h.audit_log.size() == 2);
        const auto tail = detail_after_scope(h.audit_log[0].detail);
        CHECK(tail.rfind(" emit_verdicts=false ack_empty_rule_set=true push_id=push-", 0) == 0);
        CHECK(tail.find("ack_fleet_wide") == std::string::npos);
    }
}

// A whitespace-only scope is not an empty one, so it is not caught by the fleet-wide guard and goes to
// the fan-out as written; the real scope parser refuses it there (test_scope_engine.cpp), which the
// fan-out reports as -1. This pins what the ROUTE does with that answer for an emit_verdicts push.
TEST_CASE("REST gs.push: a whitespace-only scope with emit_verdicts is not fleet-wide, reaches the "
          "fan-out as written and is refused as an invalid scope",
          "[pg][rest][guaranteed_state][push][5718]") {
    RestGsHarness h;
    h.push_targets = {"agent-a"};
    h.guardian_push_result = -1; // what the fan-out answers for a scope the parser refuses
    auto res = h.sink.Post("/api/v1/guaranteed-state/push",
                           R"({"scope":"   ","emit_verdicts":true})");
    REQUIRE(res);
    CHECK(res->status == 400);
    const auto j = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(j.is_discarded());
    CHECK(j["error"]["message"] == "invalid scope expression");
    CHECK(res->body.find("push_id") == std::string::npos);
    CHECK(h.guardian_push_calls == 1);  // it reached the fan-out: Guard A did not intercept it
    CHECK(h.last_push_scope == "   ");
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].result == "denied");
    CHECK(h.audit_log[0].detail.rfind("invalid scope=\"   \"", 0) == 0);
    CHECK(h.audit_log[0].detail.find("ack_fleet_wide") == std::string::npos);
}

TEST_CASE("REST gs.push: a service-scoped token is still 403 with emit_verdicts set, and the "
          "fan-out never runs",
          "[pg][rest][guaranteed_state][push][rbac][5718]") {
    RestGsHarness h;
    h.session_token_scope_service = "printers";
    // Unacknowledged on purpose: a guard placed ahead of the service-scope deny would answer 400.
    auto res = h.sink.Post("/api/v1/guaranteed-state/push", R"({"emit_verdicts":true})");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(nlohmann::json::parse(res->body)["error"]["permission"] == "GuaranteedState:Push");
    CHECK(h.guardian_push_calls == 0);
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].result == "denied");
}

// Characterisation of the sibling fields (#5718). Before this change a present, wrong-typed
// `full_sync` or `scope` made nlohmann's value() throw out of the handler. The route now answers
// a clean 400 with a denied audit row and no fan-out, the same as emit_verdicts.
TEST_CASE("REST gs.push: a wrong-typed full_sync or scope is a clean 400, not an exception",
          "[pg][rest][guaranteed_state][push][5718]") {
    RestGsHarness h;
    std::string body;
    std::string message;
    SECTION("full_sync as a string") {
        body = R"({"full_sync":"yes"})";
        message = "full_sync must be a JSON boolean";
    }
    SECTION("full_sync as a number") {
        body = R"({"full_sync":1})";
        message = "full_sync must be a JSON boolean";
    }
    SECTION("full_sync as null") {
        body = R"({"full_sync":null})";
        message = "full_sync must be a JSON boolean";
    }
    SECTION("scope as a number") {
        body = R"({"scope":7})";
        message = "scope must be a JSON string";
    }
    SECTION("scope as null") {
        body = R"({"scope":null})";
        message = "scope must be a JSON string";
    }
    SECTION("scope as an array") {
        body = R"({"scope":["tag:a"]})";
        message = "scope must be a JSON string";
    }
    INFO("body = " << body);

    // TestRouteSink runs the handler with no exception handler of its own, so a throw out of
    // the handler surfaces here as `threw` (production's httplib handler would turn it into a
    // generic server error instead).
    std::unique_ptr<httplib::Response> res;
    bool threw = false;
    try {
        res = h.sink.Post("/api/v1/guaranteed-state/push", body);
    } catch (...) {
        threw = true;
    }
    REQUIRE_FALSE(threw);
    REQUIRE(res);
    CHECK(res->status == 400);
    const auto j = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(j.is_discarded());
    CHECK(j["error"]["message"] == message);
    CHECK(h.guardian_push_calls == 0);
    REQUIRE(push_rows(h) == 1);
    CHECK(h.audit_log[0].result == "denied");
}

TEST_CASE("REST gs.status: returns store rule_count rollup", "[pg][rest][guaranteed_state][status]") {
    RestGsHarness h;
    REQUIRE(h.sink
                .Post("/api/v1/guaranteed-state/rules",
                      RestGsHarness::make_rule_body("r-001", "rule-a"))
                ->status == 201);

    auto res = h.sink.Get("/api/v1/guaranteed-state/status", h.status_route_headers());
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["data"]["total_rules"].get<int>() == 1);
    // Field names match the agent-side proto GuaranteedStateStatus so REST and
    // proto schemas don't diverge when PR 4 wires real aggregation (BL-7 /
    // consistency-auditor F1). Previously emitted `compliant`/`drifted`/`errored`.
    CHECK(j["data"].contains("compliant_rules"));
    CHECK(j["data"].contains("drifted_rules"));
    CHECK(j["data"].contains("errored_rules"));
    CHECK_FALSE(j["data"].contains("compliant"));
    CHECK_FALSE(j["data"].contains("drifted"));
    CHECK_FALSE(j["data"].contains("errored"));
    // No census rows yet — the M1 census-derived count (#2298 item 6d) is honestly 0,
    // not a placeholder 0.
    CHECK(j["data"]["errored_rules"].get<int>() == 0);
}

TEST_CASE("REST gs.status: errored_rules is real, census-derived and DISTINCT-rule counted",
          "[pg][rest][guaranteed_state][status]") {
    // #2298 item 6d. Two agents share one errored rule (counted ONCE — distinct
    // rule_ids, not devices/rows); a second rule is errored on only one agent; a
    // third rule is compliant and must not contribute. compliant_rules/drifted_rules
    // stay the documented placeholder 0. Rules seeded first — errored_rules is
    // intersected against the live catalogue (adversarial-review finding).
    RestGsHarness h;
    h.online_agents = {"WS-1", "WS-2"}; // #7553: errored_rules counts online agents
    REQUIRE(h.sink.Post("/api/v1/guaranteed-state/rules", RestGsHarness::make_rule_body("r1", "rule-1"))
                ->status == 201);
    REQUIRE(h.sink.Post("/api/v1/guaranteed-state/rules", RestGsHarness::make_rule_body("r2", "rule-2"))
                ->status == 201);
    REQUIRE(h.sink.Post("/api/v1/guaranteed-state/rules", RestGsHarness::make_rule_body("r3", "rule-3"))
                ->status == 201);
    h.seed_status("e1", "WS-1", "r1", "guard.unhealthy", "2026-06-20T10:00:00Z");
    h.seed_status("e2", "WS-2", "r1", "guard.unhealthy", "2026-06-20T10:00:00Z");
    h.seed_status("e3", "WS-1", "r2", "guard.unhealthy", "2026-06-20T10:00:00Z");
    h.seed_status("e4", "WS-1", "r3", "guard.compliant", "2026-06-20T10:00:00Z");

    auto res = h.sink.Get("/api/v1/guaranteed-state/status", h.status_route_headers());
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["data"]["errored_rules"].get<int>() == 2); // r1 (once) + r2
    CHECK(j["data"]["compliant_rules"].get<int>() == 0);
    CHECK(j["data"]["drifted_rules"].get<int>() == 0);
    CHECK(j["data"]["total_rules"].get<int>() == 3);
}

TEST_CASE("REST gs.status: an event for a rule that does not exist adds no census row (not counted)",
          "[pg][rest][guaranteed_state][status]") {
    // Schema v3: guardian_agent_rule_status has a foreign key to
    // guaranteed_state_rules, so a census row for a missing rule is refused and
    // cannot be arranged. This pins the observable result (errored_rules counts the
    // live rule only); the live-catalogue intersection in the route remains as
    // defense in depth.
    RestGsHarness h;
    h.online_agents = {"WS-1"}; // #7553: errored_rules counts online agents
    REQUIRE(h.sink.Post("/api/v1/guaranteed-state/rules", RestGsHarness::make_rule_body("r-live", "live"))
                ->status == 201);
    h.seed_status("e1", "WS-1", "r-live", "guard.unhealthy", "2026-06-20T10:00:00Z");
    // r-orphan was NEVER created as a rule: the event is stored, its census write
    // is refused by the foreign key.
    h.seed_status("e2", "WS-1", "r-orphan", "guard.unhealthy", "2026-06-20T10:00:00Z");

    auto res = h.sink.Get("/api/v1/guaranteed-state/status", h.status_route_headers());
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["data"]["errored_rules"].get<int>() == 1); // r-live only
    CHECK(j["data"]["total_rules"].get<int>() == 1);
}

TEST_CASE("REST gs.status: with the foreign key removed, an errored census row for a deleted rule "
          "is still excluded",
          "[pg][rest][guaranteed_state][status]") {
    // The route intersects the census with the live rule catalogue as defense in depth in
    // case the schema v3 foreign key is ever missing. The key is dropped here so an orphan
    // census row can be arranged and that intersection observed; with the key in place the
    // test above cannot reach it.
    RestGsHarness h;
    h.online_agents = {"WS-1"}; // #7553: errored_rules counts online agents
    REQUIRE(h.sink.Post("/api/v1/guaranteed-state/rules", RestGsHarness::make_rule_body("r-live", "live"))
                ->status == 201);
    h.seed_status("e1", "WS-1", "r-live", "guard.unhealthy", "2026-06-20T10:00:00Z");
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.gs_db_pg->dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult res = yuzu::server::pg::exec_params(
            conn.get(),
            "ALTER TABLE guaranteed_state_store.guardian_agent_rule_status "
            "DROP CONSTRAINT guardian_agent_rule_status_rule_fk",
            std::vector<std::string>{});
        REQUIRE(PQresultStatus(res.get()) == PGRES_COMMAND_OK);
    }
    h.seed_raw_status("WS-1", "r-orphan", "errored", "2026-06-20T10:00:00Z");

    auto res = h.sink.Get("/api/v1/guaranteed-state/status", h.status_route_headers());
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["data"]["errored_rules"].get<int>() == 1); // r-live only; r-orphan intersected out
    CHECK(j["data"]["total_rules"].get<int>() == 1);
}

TEST_CASE("REST gs.status: an unwired list_read_fn fails closed (503, mirrors "
          "wire_scoped_perm=false on the per-device route)",
          "[pg][rest][guaranteed_state][status]") {
    RestGsHarness h(/*live_deps=*/true, /*wire_scoped_perm=*/true, /*wire_app_perf=*/true,
                    /*with_exec_visible=*/true, /*resp_pool=*/nullptr,
                    /*wire_list_read_fn=*/false);
    auto res = h.sink.Get("/api/v1/guaranteed-state/status", h.status_route_headers());
    REQUIRE(res);
    CHECK(res->status == 503);
}

TEST_CASE("REST gs.status: a service-scoped token is denied outright (World-A / ADR-0017)",
          "[pg][rest][guaranteed_state][status]") {
    // Adversarial-review finding: require_permission's service-scoped-token branch
    // checks only the ITServiceOwner role, never the token's own service tag scope —
    // so a bare perm_fn pass alone would let a token scoped to one service read the
    // fleet-wide aggregate. require_list_read (the route's SOLE gate since the #3038
    // fix) denies a service-scoped token outright, regardless of role. A REAL token
    // now — this route resolves its own session from headers via list_read_fn, so a
    // stub session has no way to carry a service scope onto it.
    RestGsHarness h;
    auto res = h.sink.Get("/api/v1/guaranteed-state/status",
                          h.service_scoped_token_headers("printers"));
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(res->body.find("errored_rules") == std::string::npos);
    // KNOWN GAP, stated honestly rather than cited against coverage that
    // doesn't exist: this test does NOT assert on require_list_read's own
    // audit row (AuthRoutes::audit_log, action "auth.permission_required")
    // — this harness's audit_log vector is fed by a SEPARATE stub audit_fn
    // used by every OTHER route, which the fleet route no longer calls.
    // test_auth_list_read_gate.cpp's ladder tests ALSO don't assert audit
    // content (they construct AuthRoutes with audit_store=nullptr, a no-op
    // audit sink) — asserting real audit-row content here would need a
    // real PG-backed AuditStore wired into this harness's auth_routes_
    // (mirrors test_authz_topology_floor.cpp's FloorFixture), not yet done.
}

// ── ADR-0017 authorize_list_read confinement on the fleet route (adversarial-
// review + second-opinion finding: this was previously a bare perm_fn gate, a
// policy-floor violation of the routed-concern MUST/never clause, independent
// of exploitability — CLAUDE.md severity rule 2). Rewritten (#3038 correction)
// to route through the REAL AuthRoutes::require_list_read gate via
// list_read_fn — the composition bug in the first fix attempt (perm_fn
// stacked with a direct authorize_list_read call) shipped BECAUSE the stub
// perm_fn used elsewhere in this harness unconditionally granted, so it never
// exercised the actual require_permission/authorize_list_read interaction.
// See status_route_headers()'s doc comment. ─────────────────────────────────

TEST_CASE("REST gs.status: no GuaranteedState:Read grant anywhere denies with 403 (DenyAll)",
          "[pg][rest][guaranteed_state][status][adr0017]") {
    RestGsHarness h;
    h.rbac_.set_rbac_enabled(true); // enforcement in effect; no roles/grants created
    h.session_user = "nobody";

    auto res = h.sink.Get("/api/v1/guaranteed-state/status", h.status_route_headers());
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(res->body.find("errored_rules") == std::string::npos);
}

TEST_CASE("REST gs.status: an elevated session is admitted unfiltered without any RBAC grant "
          "(SEC-7 regression pinned at the route surface where it shipped)",
          "[pg][rest][guaranteed_state][status][adr0017]") {
    RestGsHarness h;
    h.online_agents = {"WS-1"}; // #7553: errored_rules counts online agents
    h.rbac_.set_rbac_enabled(true); // enforcement in effect; no roles/grants created
    h.session_user = "elevated_user";

    REQUIRE(h.sink.Post("/api/v1/guaranteed-state/rules", RestGsHarness::make_rule_body("r1", "rule-1"))
                ->status == 201);
    h.seed_status("e1", "WS-1", "r1", "guard.unhealthy", "2026-06-20T10:00:00Z");

    auto res = h.sink.Get("/api/v1/guaranteed-state/status", h.elevated_status_route_headers());
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    // Elevation is unfiltered fleet-wide, despite zero RBAC grants.
    CHECK(j["data"]["errored_rules"].get<int>() == 1);
    CHECK(j["data"]["total_rules"].get<int>() == 1);
}

TEST_CASE("REST gs.status: a global GuaranteedState:Read grant sees the unfiltered fleet count "
          "(AdmitAll)",
          "[pg][rest][guaranteed_state][status][adr0017]") {
    RestGsHarness h;
    h.online_agents = {"WS-1", "WS-2"}; // #7553: errored_rules counts online agents
    h.rbac_.set_rbac_enabled(true);
    REQUIRE(h.rbac_.create_role({"GsReader", "", false, 0}).has_value());
    REQUIRE(h.rbac_.set_permission({"GsReader", "GuaranteedState", "Read", "allow"}).has_value());
    REQUIRE(h.rbac_.assign_role({"user", "alice", "GsReader"}).has_value()); // GLOBAL grant
    h.session_user = "alice";

    REQUIRE(h.sink.Post("/api/v1/guaranteed-state/rules", RestGsHarness::make_rule_body("r1", "rule-1"))
                ->status == 201);
    REQUIRE(h.sink.Post("/api/v1/guaranteed-state/rules", RestGsHarness::make_rule_body("r2", "rule-2"))
                ->status == 201);
    h.seed_status("e1", "WS-1", "r1", "guard.unhealthy", "2026-06-20T10:00:00Z");
    h.seed_status("e2", "WS-2", "r2", "guard.unhealthy", "2026-06-20T10:00:00Z");

    auto res = h.sink.Get("/api/v1/guaranteed-state/status", h.status_route_headers());
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    // A global grant is unfiltered fleet-wide - both agents' errored rules count.
    CHECK(j["data"]["errored_rules"].get<int>() == 2);
    CHECK(j["data"]["total_rules"].get<int>() == 2);
}

TEST_CASE("REST gs.status: a management-group-confined grant scopes errored_rules to visible "
          "agents only (AdmitScoped) — proves the two gates now COMPOSE, the exact bug the "
          "first #3038 fix attempt shipped (a confined caller was 403'd by perm_fn before "
          "authorize_list_read was ever reached)",
          "[pg][rest][guaranteed_state][status][adr0017]") {
    RestGsHarness h;
    h.online_agents = {"WS-1", "WS-2"}; // #7553: errored_rules counts online agents
    h.rbac_.set_rbac_enabled(true);
    REQUIRE(h.rbac_.create_role({"GsReader", "", false, 0}).has_value());
    REQUIRE(h.rbac_.set_permission({"GsReader", "GuaranteedState", "Read", "allow"}).has_value());

    ManagementGroup g;
    g.name = "RegionA";
    g.membership_type = "static";
    auto gid = h.mgmt_.create_group(g);
    REQUIRE(gid.has_value());
    REQUIRE(h.mgmt_.add_member(*gid, "WS-1").has_value()); // WS-1 visible; WS-2 is not
    // Group-SCOPED grant, deliberately NOT a global RbacStore::assign_role - carol
    // can see only what RegionA can see. carol has NO global grant of any kind, so
    // the old (broken) perm_fn-stacked-with-authorize_list_read shape would have
    // denied her 403 before authorize_list_read ever ran.
    REQUIRE(h.mgmt_.assign_role({*gid, "user", "carol", "GsReader"}).has_value());
    h.session_user = "carol";

    REQUIRE(h.sink.Post("/api/v1/guaranteed-state/rules", RestGsHarness::make_rule_body("r1", "rule-1"))
                ->status == 201);
    REQUIRE(h.sink.Post("/api/v1/guaranteed-state/rules", RestGsHarness::make_rule_body("r2", "rule-2"))
                ->status == 201);
    h.seed_status("e1", "WS-1", "r1", "guard.unhealthy", "2026-06-20T10:00:00Z"); // visible
    h.seed_status("e2", "WS-2", "r2", "guard.unhealthy", "2026-06-20T10:00:00Z"); // NOT visible

    auto res = h.sink.Get("/api/v1/guaranteed-state/status", h.status_route_headers());
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    // Only r1 (reported by the visible agent WS-1) counts - WS-2's r2 is out of scope.
    CHECK(j["data"]["errored_rules"].get<int>() == 1);
    // total_rules is NEVER confined - it is the global rule-catalogue size, which has
    // no agent/management-group dimension (a rule isn't owned by a group).
    CHECK(j["data"]["total_rules"].get<int>() == 2);
}

TEST_CASE("REST gs.status: AdmitScoped with zero visible agents contributes nothing (INV-2)",
          "[pg][rest][guaranteed_state][status][adr0017]") {
    RestGsHarness h;
    h.rbac_.set_rbac_enabled(true);
    REQUIRE(h.rbac_.create_role({"GsReader", "", false, 0}).has_value());
    REQUIRE(h.rbac_.set_permission({"GsReader", "GuaranteedState", "Read", "allow"}).has_value());

    ManagementGroup g;
    g.name = "EmptyRegion";
    g.membership_type = "static";
    auto gid = h.mgmt_.create_group(g);
    REQUIRE(gid.has_value());
    // No members added - dana's group is real and her grant is real, but it contains
    // no agents.
    REQUIRE(h.mgmt_.assign_role({*gid, "user", "dana", "GsReader"}).has_value());
    h.session_user = "dana";
    h.online_agents = {"WS-1"}; // online, so only confinement can give 0

    REQUIRE(h.sink.Post("/api/v1/guaranteed-state/rules", RestGsHarness::make_rule_body("r1", "rule-1"))
                ->status == 201);
    h.seed_status("e1", "WS-1", "r1", "guard.unhealthy", "2026-06-20T10:00:00Z");

    auto res = h.sink.Get("/api/v1/guaranteed-state/status", h.status_route_headers());
    REQUIRE(res);
    // AdmitScoped with an empty visible set is 200 + zero, not a 403 - the caller has a
    // real grant, it simply resolves to no visible agents (INV-2).
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["data"]["errored_rules"].get<int>() == 0);
    CHECK(j["data"]["offline_errored_rules"].get<int>() == 0);
    CHECK(j["data"]["total_rules"].get<int>() == 1); // unaffected - global catalogue size
}

// ── #2298 item 6d: per-agent status route (previously untested at REST level) ──

TEST_CASE("REST gs.status/{agent_id}: errored_rules is real, scoped to this agent's census",
          "[pg][rest][guaranteed_state][status]") {
    RestGsHarness h;
    REQUIRE(h.sink.Post("/api/v1/guaranteed-state/rules", RestGsHarness::make_rule_body("r1", "rule-1"))
                ->status == 201);
    REQUIRE(h.sink.Post("/api/v1/guaranteed-state/rules", RestGsHarness::make_rule_body("r2", "rule-2"))
                ->status == 201);
    REQUIRE(h.sink.Post("/api/v1/guaranteed-state/rules", RestGsHarness::make_rule_body("r3", "rule-3"))
                ->status == 201);
    h.seed_status("e1", "WS-1", "r1", "guard.unhealthy", "2026-06-20T10:00:00Z");
    h.seed_status("e2", "WS-1", "r2", "guard.compliant", "2026-06-20T10:00:00Z");
    // A different agent's errored rule must NOT leak into WS-1's count.
    h.seed_status("e3", "WS-2", "r3", "guard.unhealthy", "2026-06-20T10:00:00Z");
    h.audit_log.clear(); // drop the 3 rule.create audit rows from setup above

    auto res = h.sink.Get("/api/v1/guaranteed-state/status/WS-1");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["data"]["agent_id"].get<std::string>() == "WS-1");
    // total_rules = census rows for THIS agent (r1 + r2), not the fleet catalogue.
    CHECK(j["data"]["total_rules"].get<int>() == 2);
    CHECK(j["data"]["errored_rules"].get<int>() == 1);
    CHECK(j["data"]["compliant_rules"].get<int>() == 0);
    CHECK(j["data"]["drifted_rules"].get<int>() == 0);
    CHECK_FALSE(res->get_header_value("X-Correlation-Id").empty());
    // Audited as guardian.device.view — same verb as GET /guaranteed-state/device-
    // compliance and GET /dex/devices/{id}, so a works-council evidence review finds
    // one verb per read pattern, not a fork.
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == "guardian.device.view");
    CHECK(h.audit_log[0].result == "success");
    CHECK(h.audit_log[0].target_id == "WS-1");
}

TEST_CASE("REST gs.status: a guard.errored lifecycle event counts as an errored rule (C-1)",
          "[pg][rest][guaranteed_state][status]") {
    // guard.errored (the #2818 spark subscription-death detach) must reach errored_rules
    // on both the fleet and the per-agent status routes, exactly like guard.unhealthy.
    RestGsHarness h;
    h.online_agents = {"WS-1"}; // #7553: errored_rules counts online agents
    REQUIRE(h.sink.Post("/api/v1/guaranteed-state/rules", RestGsHarness::make_rule_body("r1", "rule-1"))
                ->status == 201);
    h.seed_status("e1", "WS-1", "r1", "guard.errored", "2026-06-20T10:00:00Z");

    auto fleet = h.sink.Get("/api/v1/guaranteed-state/status", h.status_route_headers());
    REQUIRE(fleet);
    CHECK(fleet->status == 200);
    CHECK(nlohmann::json::parse(fleet->body)["data"]["errored_rules"].get<int>() == 1);

    auto agent = h.sink.Get("/api/v1/guaranteed-state/status/WS-1");
    REQUIRE(agent);
    CHECK(agent->status == 200);
    auto j = nlohmann::json::parse(agent->body);
    CHECK(j["data"]["errored_rules"].get<int>() == 1);
    CHECK(j["data"]["compliant_rules"].get<int>() == 0);
}

TEST_CASE("REST gs.status/{agent_id}: an event for a rule that does not exist adds no census row",
          "[pg][rest][guaranteed_state][status]") {
    // Schema v3: the foreign key refuses the census row for the missing rule.
    RestGsHarness h;
    REQUIRE(h.sink.Post("/api/v1/guaranteed-state/rules", RestGsHarness::make_rule_body("r-live", "live"))
                ->status == 201);
    h.seed_status("e1", "WS-1", "r-live", "guard.unhealthy", "2026-06-20T10:00:00Z");
    h.seed_status("e2", "WS-1", "r-orphan", "guard.unhealthy", "2026-06-20T10:00:00Z");

    auto res = h.sink.Get("/api/v1/guaranteed-state/status/WS-1");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["data"]["total_rules"].get<int>() == 1);
    CHECK(j["data"]["errored_rules"].get<int>() == 1);
}

TEST_CASE("REST gs.status/{agent_id}: per-device scope denies an out-of-scope caller",
          "[pg][rest][guaranteed_state][status]") {
    // World-A / ADR-0017: this route now serves real per-agent data, so it must be
    // confined the same way GET /guaranteed-state/device-compliance is — a bare
    // global perm_fn would be exactly the confinement gap that concern forbids.
    // NOTE: this proves the ROUTE calls scoped_perm_fn with the right agent_id and
    // honors its denial — it does NOT exercise the real RBAC/ManagementGroupStore
    // composition (see the two [adr0017] tests below for that).
    RestGsHarness h;
    h.deny_scoped_agent = "WS-9";
    h.seed_status("e1", "WS-9", "r1", "guard.unhealthy", "2026-06-20T10:00:00Z");

    auto res = h.sink.Get("/api/v1/guaranteed-state/status/WS-9");
    REQUIRE(res);
    CHECK(res->status == 403);
    // The route scoped by the right device before denying.
    CHECK(h.last_scoped_agent_id == "WS-9");
    // No data leaked in a denial.
    CHECK(res->body.find("errored_rules") == std::string::npos);
}

TEST_CASE("REST gs.status/{agent_id}: a management-group-confined grant that does NOT cover "
          "the target device is denied by the REAL scoped gate (not a stand-in) — PR #3175 "
          "review gap: this route's cross-management-group denial was previously only proven "
          "against a local string-match stub, never AuthRoutes::require_scoped_permission",
          "[pg][rest][guaranteed_state][status][adr0017]") {
    // WS-9 is a member of a REAL group carol has no grant on (RegionB), not of
    // NO group at all — a security-guardian re-review of the original version
    // of this test (WS-9 in zero groups) found it denied via
    // check_scoped_permission's empty-membership early-return
    // (rbac_store.cpp's `reachable.empty()` short-circuit) WITHOUT ever
    // reaching the allow/deny-group intersection that is the actual
    // cross-group boundary this test exists to prove — a regression in that
    // intersection logic (e.g. an inverted contains() check) would have left
    // this test exactly as green. Giving WS-9 a real, resolvable, but
    // unauthorized group membership forces the denial through the
    // intersection path instead.
    RestGsHarness h;
    h.wire_real_gs_scoped_perm_ = true;
    // Ordinary (non-admin) role — the point is to prove the RBAC/management-
    // group grant itself is what's evaluated, not the harness's default
    // legacy-admin session_role (which would pass independently of RBAC).
    h.session_role = auth::Role::user;
    h.rbac_.set_rbac_enabled(true);
    REQUIRE(h.rbac_.create_role({"GsReader", "", false, 0}).has_value());
    REQUIRE(h.rbac_.set_permission({"GsReader", "GuaranteedState", "Read", "allow"}).has_value());

    ManagementGroup ga;
    ga.name = "RegionA";
    ga.membership_type = "static";
    auto gida = h.mgmt_.create_group(ga);
    REQUIRE(gida.has_value());
    REQUIRE(h.mgmt_.add_member(*gida, "WS-1").has_value());
    REQUIRE(h.mgmt_.assign_role({*gida, "user", "carol", "GsReader"}).has_value());

    ManagementGroup gb;
    gb.name = "RegionB";
    gb.membership_type = "static";
    auto gidb = h.mgmt_.create_group(gb);
    REQUIRE(gidb.has_value());
    REQUIRE(h.mgmt_.add_member(*gidb, "WS-9").has_value()); // real membership, no grant on it
    h.session_user = "carol";
    h.seed_status("e1", "WS-9", "r1", "guard.unhealthy", "2026-06-20T10:00:00Z");

    auto res = h.sink.Get("/api/v1/guaranteed-state/status/WS-9", h.status_route_headers());
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(res->body.find("errored_rules") == std::string::npos);
    // The route scoped by the right device before the real gate denied.
    CHECK(h.last_scoped_agent_id == "WS-9");
}

TEST_CASE("REST gs.status/{agent_id}: a management-group-confined grant that DOES cover the "
          "target device is admitted by the REAL scoped gate",
          "[pg][rest][guaranteed_state][status][adr0017]") {
    RestGsHarness h;
    h.wire_real_gs_scoped_perm_ = true;
    h.session_role = auth::Role::user; // see the negative test above for why
    h.rbac_.set_rbac_enabled(true);
    REQUIRE(h.rbac_.create_role({"GsReader", "", false, 0}).has_value());
    REQUIRE(h.rbac_.set_permission({"GsReader", "GuaranteedState", "Read", "allow"}).has_value());

    ManagementGroup g;
    g.name = "RegionA";
    g.membership_type = "static";
    auto gid = h.mgmt_.create_group(g);
    REQUIRE(gid.has_value());
    REQUIRE(h.mgmt_.add_member(*gid, "WS-1").has_value()); // WS-1 IS a member
    REQUIRE(h.mgmt_.assign_role({*gid, "user", "carol", "GsReader"}).has_value());
    h.session_user = "carol";
    REQUIRE(h.sink.Post("/api/v1/guaranteed-state/rules", RestGsHarness::make_rule_body("r1", "rule-1"))
                ->status == 201);
    h.seed_status("e1", "WS-1", "r1", "guard.unhealthy", "2026-06-20T10:00:00Z");

    auto res = h.sink.Get("/api/v1/guaranteed-state/status/WS-1", h.status_route_headers());
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["data"]["errored_rules"].get<int>() == 1);
    CHECK(h.last_scoped_agent_id == "WS-1");
}

TEST_CASE("REST gs.status/{agent_id}: audit persistence failure -> 503, no data served, "
          "Sec-Audit-Failed",
          "[pg][rest][guaranteed_state][status][audit]") {
    RestGsHarness h;
    h.seed_status("e1", "WS-1", "r1", "guard.unhealthy", "2026-06-20T10:00:00Z");
    h.audit_succeeds = false; // the audit row cannot persist (DB locked/full/corrupt)

    auto res = h.sink.Get("/api/v1/guaranteed-state/status/WS-1");
    REQUIRE(res);
    // FAIL-CLOSED: per-device Guardian state must not be served when the evidence row
    // is known to have been lost (SOC 2 CC7.2 / works-council) — same posture as GET
    // /guaranteed-state/device-compliance and GET /dex/devices/{id}.
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    CHECK_FALSE(res->get_header_value("X-Correlation-Id").empty());
    CHECK(res->body.find("errored_rules") == std::string::npos);
}

TEST_CASE("REST gs.alerts: empty list placeholder", "[pg][rest][guaranteed_state][alerts]") {
    RestGsHarness h;
    auto res = h.sink.Get("/api/v1/guaranteed-state/alerts");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    REQUIRE(j["data"].is_array());
    CHECK(j["data"].empty());
}

// ── C3b: structured authoring + resilience validation + schema discovery ─────

namespace {
// A full structured Guard body (spark + assertion + remediation). `resilience`
// is the remediation.params object carrying the C3b resilience policy.
std::string make_structured_body(const std::string& rule_id, const std::string& name,
                                 const std::string& remediation_type, nlohmann::json resilience) {
    nlohmann::json j;
    j["rule_id"] = rule_id;
    j["name"] = name;
    j["enforcement_mode"] = "enforce";
    j["severity"] = "high";
    j["spark"] = {{"type", "registry-change"}, {"params", nlohmann::json::object()}};
    j["assertion"] = {{"type", "registry-value-equals"},
                      {"params",
                       {{"hive", "HKLM"},
                        {"key", "SOFTWARE\\YuzuTest"},
                        {"value_name", "Flag"},
                        {"value_type", "REG_DWORD"},
                        {"expected", "1"}}}};
    j["remediation"] = {{"type", remediation_type}, {"params", std::move(resilience)}};
    return j.dump();
}
} // namespace

TEST_CASE("REST gs.rules: structured create validates + canonicalises resilience params",
          "[pg][rest][guaranteed_state][create][resilience]") {
    RestGsHarness h;
    auto res = h.sink.Post(
        "/api/v1/guaranteed-state/rules",
        make_structured_body("r-res", "bounded-guard", "enforce",
                             {{"mode", "BOUNDED"}, {"max_attempts", 3}}));
    REQUIRE(res);
    CHECK(res->status == 201);

    auto stored = h.store->get_rule("r-res");
    REQUIRE(stored.has_value());
    REQUIRE(stored->has_value());
    REQUIRE_FALSE((*stored)->spec_json.empty());
    auto spec = nlohmann::json::parse((*stored)->spec_json);
    const auto& params = spec["remediation"]["params"];
    // Canonical-out: mode lowercased, numeric stored as a decimal string.
    CHECK(params["mode"].get<std::string>() == "bounded");
    CHECK(params["max_attempts"].get<std::string>() == "3");
}

TEST_CASE("REST gs.rules: invalid resilience params → 400 A4 envelope + denied audit",
          "[pg][rest][guaranteed_state][create][resilience][validation]") {
    RestGsHarness h;
    auto res = h.sink.Post(
        "/api/v1/guaranteed-state/rules",
        make_structured_body("r-bad", "bad-guard", "enforce",
                             {{"mode", "bounded"}, {"max_attempts", 0}})); // 0 invalid
    REQUIRE(res);
    CHECK(res->status == 400);
    auto j = nlohmann::json::parse(res->body);
    // A4 envelope shape (contract decision 3).
    REQUIRE(j.contains("error"));
    CHECK(j["error"]["code"].get<int>() == 400);
    CHECK(j["error"].contains("correlation_id"));
    CHECK(j["error"].contains("remediation"));
    CHECK(j["meta"]["api_version"].get<std::string>() == "v1");
    // Rule not persisted; reject audited. Three-state (ADR-0038): the outer
    // expected still has_value() (the read succeeded) — not-persisted is the
    // INNER optional being empty.
    auto not_persisted = h.store->get_rule("r-bad");
    REQUIRE(not_persisted.has_value());
    CHECK_FALSE(not_persisted->has_value());
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == "guaranteed_state.rule.create");
    CHECK(h.audit_log[0].result == "denied");
}

TEST_CASE("REST gs.rules: PUT re-authors structured spec (no silent drop)",
          "[pg][rest][guaranteed_state][crud][resilience]") {
    RestGsHarness h;
    REQUIRE(h.sink
                .Post("/api/v1/guaranteed-state/rules",
                      make_structured_body("r-edit", "edit-guard", "enforce",
                                           {{"mode", "persist"}}))
                ->status == 201);

    // Tune the resilience policy via PUT — the pre-C3b PUT returned 200 but
    // silently dropped structured blocks. Now it must re-derive the spec.
    auto upd = h.sink.Put("/api/v1/guaranteed-state/rules/r-edit",
                          make_structured_body("r-edit", "edit-guard", "enforce",
                                               {{"mode", "bounded"}, {"max_attempts", 2}}));
    REQUIRE(upd);
    CHECK(upd->status == 200);

    auto stored = h.store->get_rule("r-edit");
    REQUIRE(stored.has_value());
    REQUIRE(stored->has_value());
    auto spec = nlohmann::json::parse((*stored)->spec_json);
    CHECK(spec["remediation"]["params"]["mode"].get<std::string>() == "bounded");
    CHECK(spec["remediation"]["params"]["max_attempts"].get<std::string>() == "2");
    CHECK((*stored)->version == 2);
}

// #10159. A structured body re-authors the Guard, so it is re-checked; a metadata-only body keeps
// the stored spec, so a rule stored by an older build can still be edited.
TEST_CASE("REST gs.rules: unwritable DWORD expected is refused on create and re-authoring, a stored "
          "one stays editable",
          "[pg][rest][guaranteed_state][crud][validation]") {
    RestGsHarness h;
    auto body = [](const std::string& id, const std::string& expected) {
        auto j = nlohmann::json::parse(make_structured_body(id, id + "-guard", "enforce", {{"mode", "persist"}}));
        j["assertion"]["params"]["expected"] = expected;
        return j.dump();
    };

    auto refused = h.sink.Post("/api/v1/guaranteed-state/rules", body("r-hex", "0x10"));
    REQUIRE(refused);
    CHECK(refused->status == 400);
    CHECK(refused->body.find("assertion.params.expected") != std::string::npos);
    auto none = h.store->get_rule("r-hex");
    REQUIRE(none.has_value());
    CHECK_FALSE(none->has_value());

    REQUIRE(h.sink.Post("/api/v1/guaranteed-state/rules", body("r-dec", "16"))->status == 201);
    auto upd = h.sink.Put("/api/v1/guaranteed-state/rules/r-dec", body("r-dec", "0x10"));
    REQUIRE(upd);
    CHECK(upd->status == 400);
    auto kept = h.store->get_rule("r-dec");
    REQUIRE(kept.has_value());
    REQUIRE(kept->has_value());
    CHECK((*kept)->version == 1);

    GuaranteedStateRuleRow row;
    row.rule_id = "r-old";
    row.name = "old-guard";
    row.yaml_source = "name: example\n";
    row.enforcement_mode = "audit";
    row.severity = "high";
    row.spec_json =
        R"({"spark":{"type":"registry-change"},"assertion":{"type":"registry-value-equals",)"
        R"("params":{"value_type":"REG_DWORD","expected":"0x10"}}})";
    REQUIRE(h.store->create_rule(row).has_value());
    auto meta = h.sink.Put("/api/v1/guaranteed-state/rules/r-old",
                           nlohmann::json{{"name", "old-guard-renamed"}}.dump());
    REQUIRE(meta);
    CHECK(meta->status == 200);
}

TEST_CASE("REST gs.rules: PUT with an incomplete structured body → 400 (not silently dropped)",
          "[pg][rest][guaranteed_state][crud][resilience]") {
    RestGsHarness h;
    REQUIRE(h.sink
                .Post("/api/v1/guaranteed-state/rules",
                      RestGsHarness::make_rule_body("r-meta", "meta-guard"))
                ->status == 201);
    // A remediation block with no spark/assertion is an incomplete structured
    // edit — rejected explicitly rather than 200-and-drop.
    nlohmann::json partial;
    partial["remediation"] = {{"type", "enforce"}, {"params", {{"mode", "bounded"}}}};
    auto upd = h.sink.Put("/api/v1/guaranteed-state/rules/r-meta", partial.dump());
    REQUIRE(upd);
    CHECK(upd->status == 400);
    auto j = nlohmann::json::parse(upd->body);
    CHECK(j["error"]["message"].get<std::string>().find("spark") != std::string::npos);
}

TEST_CASE("REST gs.rules: metadata-only PUT preserves the existing structured spec",
          "[pg][rest][guaranteed_state][crud][resilience]") {
    RestGsHarness h;
    REQUIRE(h.sink
                .Post("/api/v1/guaranteed-state/rules",
                      make_structured_body("r-keep", "keep-guard", "enforce",
                                           {{"mode", "backoff"}, {"backoff_initial_ms", 500}}))
                ->status == 201);
    // Toggle enabled only — must not wipe spec_json.
    nlohmann::json meta;
    meta["enabled"] = false;
    auto upd = h.sink.Put("/api/v1/guaranteed-state/rules/r-keep", meta.dump());
    REQUIRE(upd);
    CHECK(upd->status == 200);
    auto stored = h.store->get_rule("r-keep");
    REQUIRE(stored.has_value());
    REQUIRE(stored->has_value());
    REQUIRE_FALSE((*stored)->spec_json.empty());
    auto spec = nlohmann::json::parse((*stored)->spec_json);
    CHECK(spec["remediation"]["params"]["mode"].get<std::string>() == "backoff");
}

// json-dump-depth-guard fix (#2437-class): derive_rule_spec's spec.dump() has
// no depth guard on the raw caller-supplied spark/assertion/remediation
// blocks it copies verbatim. Both the create and update handlers now check
// the raw request body text before any parse. A raw string, never
// materialised as a live nlohmann::json object at this depth: kMcpMaxJsonDepth
// is 32, the 35-deep bracket chain below is comfortably past it and still
// trivially safe to construct/parse directly in this test process, orders of
// magnitude short of the ~100,000-level depth that actually SIGSEGVs the real
// spec.dump() call this guard exists to prevent.
TEST_CASE("REST gs.rules: create rejects a request body nested past the depth "
          "guard, no row created",
          "[pg][rest][guaranteed_state][create][security][depth]") {
    RestGsHarness h;
    const std::string body =
        R"({"rule_id":"r-deep","name":"deep-guard","enforcement_mode":"enforce",)"
        R"("severity":"high","spark":{"type":"registry-change","params":{}},)"
        R"("assertion":{"type":"registry-value-equals","params":{"hive":"HKLM",)"
        R"("key":"SOFTWARE\\YuzuTest","value_name":"Flag","value_type":"REG_DWORD",)"
        R"("expected":"1","nested":)" +
        std::string(35, '[') + std::string(35, ']') +
        R"(}},"remediation":{"type":"alert-only","params":{}}})";
    auto res = h.sink.Post("/api/v1/guaranteed-state/rules", body);
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(res->body.find("nests too deeply") != std::string::npos);

    // Three-state (ADR-0038): the outer expected still has_value() (the read
    // succeeded); not-created is the INNER optional being empty.
    auto not_persisted = h.store->get_rule("r-deep");
    REQUIRE(not_persisted.has_value());
    CHECK_FALSE(not_persisted->has_value());
    // Pre-parse rejection: rule_id is not yet known, so this mirrors the
    // create handler's own "invalid JSON" sibling branch (no audit call),
    // not the enforcement_mode/spec.error branches (which do audit).
    CHECK(h.audit_log.empty());
}

TEST_CASE("REST gs.rules: create with a normal, safely-nested structured body "
          "still succeeds (happy path unaffected)",
          "[pg][rest][guaranteed_state][create][security][depth]") {
    RestGsHarness h;
    auto res = h.sink.Post(
        "/api/v1/guaranteed-state/rules",
        make_structured_body("r-safe", "safe-guard", "enforce", {{"mode", "persist"}}));
    REQUIRE(res);
    CHECK(res->status == 201);
    auto stored = h.store->get_rule("r-safe");
    REQUIRE(stored.has_value());
    REQUIRE(stored->has_value());
    CHECK_FALSE((*stored)->spec_json.empty());
}

TEST_CASE("REST gs.rules: PUT rejects a request body nested past the depth "
          "guard, existing row unchanged",
          "[pg][rest][guaranteed_state][crud][security][depth]") {
    RestGsHarness h;
    REQUIRE(h.sink
                .Post("/api/v1/guaranteed-state/rules",
                      make_structured_body("r-edit-deep", "edit-deep-guard", "enforce",
                                           {{"mode", "persist"}}))
                ->status == 201);
    auto before = h.store->get_rule("r-edit-deep");
    REQUIRE(before.has_value());
    REQUIRE(before->has_value());
    const auto version_before = (*before)->version;
    const auto spec_before = (*before)->spec_json;

    const std::string body =
        R"({"name":"edit-deep-guard","spark":{"type":"registry-change","params":{}},)"
        R"("assertion":{"type":"registry-value-equals","params":{"hive":"HKLM",)"
        R"("key":"SOFTWARE\\YuzuTest","value_name":"Flag","value_type":"REG_DWORD",)"
        R"("expected":"1","nested":)" +
        std::string(35, '[') + std::string(35, ']') +
        R"(}},"remediation":{"type":"alert-only","params":{}}})";
    auto upd = h.sink.Put("/api/v1/guaranteed-state/rules/r-edit-deep", body);
    REQUIRE(upd);
    CHECK(upd->status == 400);
    CHECK(upd->body.find("nests too deeply") != std::string::npos);

    auto after = h.store->get_rule("r-edit-deep");
    REQUIRE(after.has_value());
    REQUIRE(after->has_value());
    CHECK((*after)->version == version_before);
    CHECK((*after)->spec_json == spec_before);

    // Update's invalid-body sibling branch DOES audit (UP-R1 parity), so the
    // depth-guard rejection matches that, not the create handler's silent one.
    REQUIRE(h.audit_log.size() == 2); // create + denied update
    CHECK(h.audit_log[1].action == "guaranteed_state.rule.update");
    CHECK(h.audit_log[1].result == "denied");
    CHECK(h.audit_log[1].target_id == "r-edit-deep");
    CHECK(h.audit_log[1].detail.find("nests too deeply") != std::string::npos);
}

TEST_CASE("REST gs.rules: PUT with a normal, safely-nested structured body "
          "still succeeds (happy path unaffected)",
          "[pg][rest][guaranteed_state][crud][security][depth]") {
    RestGsHarness h;
    REQUIRE(h.sink
                .Post("/api/v1/guaranteed-state/rules",
                      make_structured_body("r-edit-safe", "edit-safe-guard", "enforce",
                                           {{"mode", "persist"}}))
                ->status == 201);
    auto upd = h.sink.Put("/api/v1/guaranteed-state/rules/r-edit-safe",
                          make_structured_body("r-edit-safe", "edit-safe-guard", "enforce",
                                               {{"mode", "bounded"}, {"max_attempts", 2}}));
    REQUIRE(upd);
    CHECK(upd->status == 200);
    auto stored = h.store->get_rule("r-edit-safe");
    REQUIRE(stored.has_value());
    REQUIRE(stored->has_value());
    CHECK((*stored)->version == 2);
}

TEST_CASE("REST gs.schemas: catalog + ETag revalidation", "[pg][rest][guaranteed_state][schemas]") {
    RestGsHarness h;
    auto res = h.sink.Get("/api/v1/guaranteed-state/schemas");
    REQUIRE(res);
    CHECK(res->status == 200);
    const std::string etag = res->get_header_value("ETag");
    CHECK_FALSE(etag.empty());
    auto j = nlohmann::json::parse(res->body);
    REQUIRE(j.contains("schemas"));
    CHECK(j["schemas"].is_array());

    // Conditional GET with the matching ETag → 304 Not Modified.
    auto cached = h.sink.Get("/api/v1/guaranteed-state/schemas",
                             {{"If-None-Match", etag}});
    REQUIRE(cached);
    CHECK(cached->status == 304);
}

// ── DEX read-model aggregation surface (/api/v1/dex/*) — ar-S1 agentic parity ─
//
// The audit BOUNDARY is the load-bearing contract: the catalogue rollup and the
// per-OS scope are fleet aggregates and must NOT audit; the per-signal drill-down
// returns a most-affected DEVICES list (agent_ids — behavioral) and MUST emit the
// same dex.signal.view verb the dashboard fragment does. Both halves are asserted.

TEST_CASE("REST dex.signals: catalogue rollup returns seeded signals, NOT audited",
          "[pg][rest][dex][signals]") {
    RestGsHarness h;
    h.seed_obs("o1", "WS-1", "process.crashed", "chrome.exe", "windows", "2026-06-10T10:00:00Z");
    h.seed_obs("o2", "WS-2", "process.crashed", "chrome.exe", "windows", "2026-06-10T11:00:00Z");
    h.seed_obs("o3", "WS-1", "os.boot", "boot", "windows", "2026-06-10T08:00:00Z");

    auto res = h.sink.Get("/api/v1/dex/signals?window=all");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    REQUIRE(j["data"].is_array());

    int64_t crashed_count = -1, crashed_devices = -1;
    bool saw_boot = false;
    for (const auto& row : j["data"]) {
        if (row["obs_type"].get<std::string>() == "process.crashed") {
            crashed_count = row["count"].get<int64_t>();
            crashed_devices = row["distinct_devices"].get<int64_t>();
        }
        if (row["obs_type"].get<std::string>() == "os.boot")
            saw_boot = true;
    }
    CHECK(crashed_count == 2);
    CHECK(crashed_devices == 2);
    CHECK(saw_boot);
    // Fleet aggregate — no individual-identifying access, so no audit.
    CHECK(h.audit_log.empty());
}

TEST_CASE("REST dex.signals: os filter scopes the catalogue rollup to one OS (A1 parity)",
          "[pg][rest][dex][signals]") {
    RestGsHarness h;
    h.seed_obs("w1", "WS-1", "process.crashed", "chrome.exe", "windows", "2026-06-10T10:00:00Z");
    h.seed_obs("m1", "MAC-1", "storage.low", "disk", "macos", "2026-06-10T11:00:00Z");

    // macOS lens: only the macOS-sourced signal type.
    auto mac = h.sink.Get("/api/v1/dex/signals?window=all&os=macos");
    REQUIRE(mac);
    auto jm = nlohmann::json::parse(mac->body);
    bool mac_has_storage = false, mac_has_crashed = false;
    for (const auto& r : jm["data"]) {
        const auto t = r["obs_type"].get<std::string>();
        if (t == "storage.low") mac_has_storage = true;
        if (t == "process.crashed") mac_has_crashed = true;
    }
    CHECK(mac_has_storage);
    CHECK_FALSE(mac_has_crashed); // Windows-sourced signal scoped out

    // No os param = all-OS: both signals present.
    auto all = h.sink.Get("/api/v1/dex/signals?window=all");
    REQUIRE(all);
    auto ja = nlohmann::json::parse(all->body);
    bool all_has_storage = false, all_has_crashed = false;
    for (const auto& r : ja["data"]) {
        const auto t = r["obs_type"].get<std::string>();
        if (t == "storage.low") all_has_storage = true;
        if (t == "process.crashed") all_has_crashed = true;
    }
    CHECK(all_has_storage);
    CHECK(all_has_crashed);
}

TEST_CASE("REST dex/devices/{id}: per-device read model — score + THIS device's signals, audited",
          "[pg][rest][dex][device]") {
    RestGsHarness h;
    h.seed_obs("o1", "WS-1", "process.crashed", "chrome.exe", "windows", "2026-06-10T10:00:00Z");
    h.seed_obs("o2", "WS-1", "process.crashed", "chrome.exe", "windows", "2026-06-10T11:00:00Z");
    h.seed_obs("o3", "WS-2", "os.boot", "boot", "windows", "2026-06-10T08:00:00Z"); // other device

    auto res = h.sink.Get("/api/v1/dex/devices/WS-1?window=all");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["data"]["agent_id"].get<std::string>() == "WS-1");
    REQUIRE(j["data"]["signals"].is_array());
    bool saw_crashed = false, saw_other = false;
    int64_t crashed_count = -1;
    for (const auto& s : j["data"]["signals"]) {
        if (s["obs_type"].get<std::string>() == "process.crashed") {
            saw_crashed = true;
            crashed_count = s["count"].get<int64_t>();
        }
        if (s["obs_type"].get<std::string>() == "os.boot")
            saw_other = true; // belongs to WS-2
    }
    CHECK(saw_crashed);
    CHECK(crashed_count == 2);
    CHECK_FALSE(saw_other); // WS-2's signal must not leak into WS-1's per-device summary
    // Per-device behavioral read → audited dex.device.view (parity with the lens).
    bool audited = false;
    for (const auto& a : h.audit_log)
        if (a.action == "dex.device.view" && a.target_id == "WS-1")
            audited = true;
    CHECK(audited);
}

// #4855: a degraded signal-summary read must 503, never render a fabricated
// healthy score of 100 with no signals. DROP TABLE on a second connection
// forces a genuine query-level failure while the store stays open (same
// technique the guard/baseline degrade tests in test_guardian_routes.cpp
// use). The audit fires BEFORE the read (unchanged fail-closed ordering), so
// it still records "success" here.
TEST_CASE("REST dex/devices/{id}: a degraded signal-summary read → 503, never a fabricated "
          "healthy score",
          "[pg][rest][dex][device][degraded]") {
    RestGsHarness h;
    h.seed_obs("o1", "WS-1", "process.crashed", "chrome.exe", "windows", "2026-06-10T10:00:00Z");

    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.gs_db_pg->dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{
            PQexec(conn.get(), "DROP TABLE guaranteed_state_store.guardian_observations")};
        REQUIRE(d.ok());
    }

    auto res = h.sink.Get("/api/v1/dex/devices/WS-1?window=all");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->body.find("\"score\"") == std::string::npos); // never a score at all
    bool audited = false;
    for (const auto& a : h.audit_log)
        if (a.action == "dex.device.view" && a.target_id == "WS-1")
            audited = true;
    CHECK(audited);
}

TEST_CASE("OpenAPI lists /dex/devices/{id} and the whole spec still parses",
          "[pg][rest][dex][device][a2]") {
    RestGsHarness h;
    auto res = h.sink.Get("/api/v1/openapi.json");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    // A2 discovery: the per-device DEX endpoint is enumerable from the live server.
    REQUIRE(res->body.find(R"("/dex/devices/{id}":)") != std::string::npos);
    // And the embedded spec remains valid JSON after the insertion.
    nlohmann::json spec;
    REQUIRE_NOTHROW(spec = nlohmann::json::parse(res->body));
    // The Apps list is enumerable with its success shape and its degrade response.
    REQUIRE(spec["paths"].contains("/dex/apps"));
    const auto& apps_rsp = spec["paths"]["/dex/apps"]["get"]["responses"];
    REQUIRE(apps_rsp.contains("200"));
    REQUIRE(apps_rsp.contains("400"));
    REQUIRE(apps_rsp.contains("503"));
    const auto desc = apps_rsp["200"]["description"].get<std::string>();
    CHECK(desc.find("versions_truncated") != std::string::npos);
    CHECK(desc.find("population_basis") != std::string::npos);
    CHECK(desc.find("data.policy") != std::string::npos);
    CHECK(desc.find("profile") != std::string::npos);
    // The operation description names the policy block, the profile marker, the
    // refused-policy fault and the 60 s staleness bound behind the 503.
    const auto op_desc = spec["paths"]["/dex/apps"]["get"]["description"].get<std::string>();
    for (const char* concept_word : {"data.policy", "profile", "fault", "staleness bound (60 s)",
                                     "observer_state", "statement_timeout", "interval_confidence"})
        CHECK(op_desc.find(concept_word) != std::string::npos);
    // The schemas the payload keys belong to describe them (#7504, #7519, #7537).
    const auto& schemas = spec["components"]["schemas"];
    CHECK(schemas["DexAppsList"]["properties"].contains("observer_state"));
    CHECK(schemas["DexAppsList"]["properties"]["policy"]["properties"].contains("interval_confidence"));
    CHECK(schemas["DexAppsStabilityScore"]["properties"].contains("tier"));
    const auto withheld = schemas["DexAppsStabilityScore"]["properties"]["withheld"]["description"].get<std::string>();
    for (const char* token : {"no_population", "invalid_weights", "invalid_edges", "invalid_model", "inconsistent",
                              "below_floor", "offline_affected"})
        CHECK(withheld.find(token) != std::string::npos);
    CHECK(schemas["DexAppPerfInterval"]["properties"]["reliable"]["description"].get<std::string>().find(
              "affected online devices") != std::string::npos);
}

// ═══ #4035 (api-parity #2146 Batch A): the 8 genuinely-new DEX REST twins ═══

TEST_CASE("REST dex/app: blast-radius drill, audited, service-scoped token denied",
          "[pg][rest][dex][app]") {
    RestGsHarness h;
    h.seed_obs("a1", "WS-1", "process.crashed", "chrome.exe", "windows", "2026-06-10T10:00:00Z");
    h.seed_obs("a2", "WS-2", "process.crashed", "chrome.exe", "windows", "2026-06-10T11:00:00Z");

    auto res =
        h.sink.Get("/api/v1/dex/app?name=chrome.exe&window=all", h.status_route_headers());
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["data"]["process_name"].get<std::string>() == "chrome.exe");
    CHECK(j["data"]["crashes"].get<int64_t>() == 2);
    CHECK(j["data"]["distinct_devices"].get<int64_t>() == 2);
    REQUIRE(j["data"]["devices"].is_array());
    CHECK(j["data"]["devices"].size() == 2);
    bool audited = false;
    for (const auto& a : h.audit_log)
        if (a.action == "dex.app.view" && a.result == "success")
            audited = true;
    CHECK(audited);

    // missing required name -> 400
    auto missing = h.sink.Get("/api/v1/dex/app?window=all", h.status_route_headers());
    REQUIRE(missing);
    CHECK(missing->status == 400);

    // WS-A4 PR-1 Gate 7 fix round: the route's OWN
    // `deny_fleet_wide_service_scoped` call is the gate — see GET
    // /api/v1/dex/signals/{obs_type}'s equivalent test for why this is
    // `session_token_scope_service`, not `service_scoped_token_headers()`.
    RestGsHarness h2;
    h2.session_token_scope_service = "printers";
    auto denied = h2.sink.Get("/api/v1/dex/app?name=chrome.exe");
    REQUIRE(denied);
    CHECK(denied->status == 403);
}

// WS-A4 PR-1 Gate 7 fix round — see GET /api/v1/dex/signals/{obs_type}'s equivalent test
// for the full rationale: this harness's `perm_fn` cannot distinguish a
// global grant from a management-group-scoped one, so the closest
// available proof of the denial path is `grant_perms = false`.
TEST_CASE("REST dex/app: permission denied -> 403 before any audit",
          "[pg][rest][dex][app][scope]") {
    RestGsHarness h;
    h.grant_perms = false;
    auto res = h.sink.Get("/api/v1/dex/app?name=chrome.exe");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.audit_log.empty());
}

// sec8r3-2: `wire_real_dex_perm_` routes this route's `perm_fn` through the
// REAL `AuthRoutes::require_permission` so this actually OBSERVES elevation
// — the previous version of this test passed with `perm_fn` still the plain
// `grant_perms` stub (default true), which admits every request regardless
// of the session's elevation state; it proved "an admitted caller gets the
// unfiltered device list" (DexApi::app has no `visible` param to filter on,
// so that much was never in doubt — that closure is structural, not this
// test) but NOT that elevation is what admitted a caller holding zero RBAC
// grants. With the real gate wired, RBAC enabled and zero grants anywhere,
// elevation is the ONLY thing that can admit this session — see the sibling
// negative tests directly below for the same session with RBAC on but not
// elevated (403) and with an RBAC grant but only management-group-scoped
// (still 403, since `require_permission` never consults
// `ManagementGroupStore` — N-3).
TEST_CASE("REST dex/app: an elevated session is admitted unfiltered without any RBAC grant",
          "[pg][rest][dex][app][scope][adr0017]") {
    RestGsHarness h;
    h.wire_real_dex_perm_ = true;
    h.rbac_.set_rbac_enabled(true);
    h.session_user = "elevated_user";
    h.seed_obs("e1", "WS-1", "process.crashed", "chrome.exe", "windows", "2026-06-10T10:00:00Z");
    h.seed_obs("e2", "WS-2", "process.crashed", "chrome.exe", "windows", "2026-06-10T11:00:00Z");
    auto res = h.sink.Get("/api/v1/dex/app?name=chrome.exe&window=all",
                          h.elevated_status_route_headers());
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    // Elevation is unfiltered fleet-wide, despite zero RBAC grants — ALL
    // seeded devices are present, none dropped by any confinement.
    CHECK(j["data"]["devices"].size() == 2);
}

// sec8r3-2: the same session as above (real `require_permission`, RBAC
// enabled, zero grants anywhere) but WITHOUT elevation -> denied. Proves
// the previous test's 200 genuinely depends on elevation, not on a stub
// that always grants.
TEST_CASE("REST dex/app: RBAC on, no grant, not elevated -> 403 (real require_permission)",
          "[pg][rest][dex][app][scope][adr0017]") {
    RestGsHarness h;
    h.wire_real_dex_perm_ = true;
    h.rbac_.set_rbac_enabled(true);
    h.session_user = "plain_user";
    auto res = h.sink.Get("/api/v1/dex/app?name=chrome.exe", h.status_route_headers());
    REQUIRE(res);
    CHECK(res->status == 403);
}

// sec8r3-2 / N-3: a management-group-SCOPED grant (never a global
// RbacStore::assign_role) is not elevation and does not admit here — this
// route's `perm_fn` is a bare `AuthRoutes::require_permission` call, which
// (unlike `require_list_read`/`require_fleet_read`) never consults
// `ManagementGroupStore`; a group-only grantee is denied exactly like a
// grant-less caller. Pins the regression `dispatch_confined_arms`/
// `authz_topology_floor`'s own "never assume a narrower-looking gate
// composes with confinement" lesson applies to THIS gate too.
TEST_CASE("REST dex/app: a management-group-scoped grant (not global, not elevated) -> 403",
          "[pg][rest][dex][app][scope][adr0017]") {
    RestGsHarness h;
    h.wire_real_dex_perm_ = true;
    h.rbac_.set_rbac_enabled(true);
    REQUIRE(h.rbac_.create_role({"DexReader", "", false, 0}).has_value());
    REQUIRE(
        h.rbac_.set_permission({"DexReader", "GuaranteedState", "Read", "allow"}).has_value());
    ManagementGroup g;
    g.name = "RegionA";
    g.membership_type = "static";
    auto gid = h.mgmt_.create_group(g);
    REQUIRE(gid.has_value());
    REQUIRE(h.mgmt_.add_member(*gid, "WS-1").has_value());
    REQUIRE(h.mgmt_.assign_role({*gid, "user", "carol", "DexReader"}).has_value());
    h.session_user = "carol";
    auto res = h.sink.Get("/api/v1/dex/app?name=chrome.exe", h.status_route_headers());
    REQUIRE(res);
    CHECK(res->status == 403);
}

TEST_CASE("REST dex/apps: app-centric stability list, no audit (aggregate)",
          "[pg][rest][dex][apps]") {
    RestGsHarness h;
    h.seed_obs("b1", "WS-1", "process.crashed", "chrome.exe", "windows", "2026-06-10T10:00:00Z");
    h.seed_obs("b2", "WS-2", "process.hung", "notepad.exe", "windows", "2026-06-10T11:00:00Z");

    auto res = h.sink.Get("/api/v1/dex/apps?window=all");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    REQUIRE(j["data"]["apps"].is_array());
    bool saw_chrome = false;
    for (const auto& a : j["data"]["apps"])
        if (a["subject"].get<std::string>() == "chrome.exe")
            saw_chrome = true;
    CHECK(saw_chrome);
    CHECK(h.audit_log.empty()); // fleet aggregate — no per-agent identity

    // Additive per-application and per-version figures.
    CHECK(j["data"]["population"].is_number_integer());
    CHECK(j["data"]["population_basis"] == "all_online"); // the default scope
    CHECK(j["data"]["apps_total"] == 2);
    CHECK(j["data"]["apps_truncated"] == false);
    CHECK_FALSE(j["data"].contains("stat_failures"));
    const auto& first = j["data"]["apps"][0];
    for (const char* k : {"share_affected", "rate_per_1000", "score", "version_count", "versions_truncated",
                          "profile"})
        CHECK(first.contains(k));
    CHECK(first["profile"] == "default");
    CHECK(first["versions"].is_array());
    CHECK(j["data"]["crash_source_coverage"].size() == 3);
    for (const char* k : {"windows", "linux", "macos"})
        CHECK(j["data"]["crash_source_coverage"].contains(k));
    CHECK(res->body.find("below_floor") == std::string::npos);

    // The policy every figure was scored under is named on the payload.
    const auto& policy = j["data"]["policy"];
    CHECK(policy["source"] == "default");
    CHECK(policy["revision"] == "default");
    CHECK(policy["fault"].is_null());
    for (const char* t : {"excellent", "good", "fair", "poor"}) {
        CHECK(policy["tiers"][t]["edge"].is_number());
        CHECK(policy["tiers"][t]["name"].is_string());
    }
    // #7504, #7519: the interval level, the resolved tier name per score, the live observer split.
    CHECK(policy["interval_confidence"].get<double>() == Catch::Approx(0.95));
    REQUIRE(j["data"].contains("observer_state"));
    CHECK(j["data"]["observer_state"].is_null()); // no observer source in this harness
    for (const auto& a : j["data"]["apps"]) {
        REQUIRE(a["score"].contains("tier"));
        CHECK((a["score"]["tier"].is_string() == !a["score"]["score"].is_null()));
        for (const auto& v : a["versions"])
            CHECK(v["score"].contains("tier"));
    }
}

TEST_CASE("REST dex/apps: an intact empty store is a 200 with an empty list, not a 503",
          "[pg][rest][dex][apps]") {
    RestGsHarness h;
    auto res = h.sink.Get("/api/v1/dex/apps?window=all");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    REQUIRE(j["data"]["apps"].is_array());
    CHECK(j["data"]["apps"].empty());
    CHECK(j["data"]["population_basis"] == "all_online"); // the default scope
    CHECK(res->body.find("retry_after_ms") == std::string::npos);
}

TEST_CASE("REST dex/apps: a degraded store read -> 503 with retry_after_ms, never an empty list",
          "[pg][rest][dex][apps][degraded]") {
    RestGsHarness h;
    h.seed_obs("b1", "WS-1", "process.crashed", "chrome.exe", "windows", "2026-06-10T10:00:00Z");
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.gs_db_pg->dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{
            PQexec(conn.get(), "DROP TABLE guaranteed_state_store.guardian_observations")};
        REQUIRE(d.ok());
    }
    auto res = h.sink.Get("/api/v1/dex/apps?window=all");
    REQUIRE(res);
    CHECK(res->status == 503);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["code"] == 503);
    CHECK(j["error"]["retry_after_ms"] == 2000);
    CHECK(res->body.find("\"apps\"") == std::string::npos);
    // The message names the cause (#7520): a dropped table is a query error.
    CHECK(j["error"]["message"].get<std::string>().find("(query_error)") != std::string::npos);
}

TEST_CASE("REST dex/apps: an unreadable score policy -> 503 naming the reason and never an empty list",
          "[pg][rest][dex][apps][degraded]") {
    RestGsHarness h;
    h.dex_policy_fn_for_test = []() -> std::expected<yuzu::server::DexPolicyInForce, std::string> {
        return std::unexpected(std::string("store down"));
    };
    auto res = h.sink.Get("/api/v1/dex/apps?window=all");
    REQUIRE(res);
    CHECK(res->status == 503);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["code"] == 503);
    CHECK(j["error"]["message"] == "DEX store read degraded (score_policy_unavailable)");
    CHECK(j["error"]["retry_after_ms"] == 2000);
    CHECK(res->body.find("\"apps\"") == std::string::npos);
}

// The builder's own re-check (defence in depth behind the provider, which hands over only
// validated policies): a policy that fails validation is refused, never scored under.
TEST_CASE("REST dex/apps: a policy that fails validation is a 503 naming score_policy_invalid",
          "[pg][rest][dex][apps][degraded]") {
    RestGsHarness h;
    h.dex_policy_fn_for_test = []() -> std::expected<yuzu::server::DexPolicyInForce, std::string> {
        yuzu::server::DexPolicyInForce f;
        f.policy.tiers.edges.good = f.policy.tiers.edges.excellent; // edges must descend
        return f;
    };
    auto res = h.sink.Get("/api/v1/dex/apps?window=all");
    REQUIRE(res);
    CHECK(res->status == 503);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["message"] == "DEX store read degraded (score_policy_invalid)");
    CHECK(j["error"]["retry_after_ms"] == 2000);
    CHECK(res->body.find("\"apps\"") == std::string::npos);
}

TEST_CASE("REST dex/apps: an off-enum window is a 400, never a silent default",
          "[pg][rest][dex][apps]") {
    RestGsHarness h;
    auto res = h.sink.Get("/api/v1/dex/apps?window=bogus");
    REQUIRE(res);
    CHECK(res->status == 400);
}

TEST_CASE("REST dex/apps: an unknown platform is a 400 with no retry hint",
          "[pg][rest][dex][apps]") {
    RestGsHarness h;
    // The token match is exact: an unshipped spelling, empty and any non-lowercase form all refuse.
    for (const char* bad : {"darwin", "", "Windows", "ALL"}) {
        CAPTURE(bad);
        auto res = h.sink.Get(std::string{"/api/v1/dex/apps?platform="} + bad);
        REQUIRE(res);
        CHECK(res->status == 400);
        auto j = nlohmann::json::parse(res->body);
        CHECK(j["error"]["message"] == "invalid platform (expected all|windows|macos|linux)");
        CHECK(j["error"]["retry_after_ms"].is_null());
        CHECK(res->get_header_value("Retry-After").empty());
    }
}

// ── GET /api/v1/dex/apps/usage ───────────────────────────────────────────────
//
// Gate 1 is perm_fn(GuaranteedState, Read) and gate 2 is the REAL require_fleet_read(Forensics,
// Read), so every request below carries a real session (status_route_headers()). The harness
// stub grants gate 1 unless a case flips grant_perms or wire_real_dex_perm_.

namespace {

constexpr const char* kUsageRoute = "/api/v1/dex/apps/usage";

// One application (chrome.exe) with crash observations on two online devices.
void seed_usage_fixture(RestGsHarness& h) {
    h.seed_obs("u1", "WS-1", "process.crashed", "chrome.exe", "windows", "2026-06-10T10:00:00Z");
    h.seed_obs("u2", "WS-2", "process.crashed", "chrome.exe", "windows", "2026-06-10T11:00:00Z");
    h.dex_fleet_override_.connected_agents = {{"WS-1", "windows"}, {"WS-2", "windows"}};
    h.dex_fleet_override_.total_online = 2;
    h.usage_read_for_test = [](const yuzu::server::DexUsageQuery&)
        -> std::expected<yuzu::server::DexUsageRead, std::string> {
        yuzu::server::DexUsageRead r;
        r.cells.push_back({0, 0, 2, 2, 0, 10, 7200});
        r.events.push_back({0, 2, 0});
        r.reporting_devices = 2;
        r.stale_devices = 0;
        return r;
    };
}

} // namespace

TEST_CASE("REST dex/apps/usage: an administrator gets the aggregate, one audit row, no agent id",
          "[pg][rest][dex][apps][usage]") {
    RestGsHarness h;
    seed_usage_fixture(h);
    const auto apps_before = h.sink.Get("/api/v1/dex/apps?window=all");
    REQUIRE(apps_before);

    auto res = h.sink.Get(std::string(kUsageRoute) + "?window=all", h.status_route_headers());
    REQUIRE(res);
    REQUIRE(res->status == 200);
    CHECK_FALSE(res->get_header_value("X-Correlation-Id").empty());
    const auto j = nlohmann::json::parse(res->body);
    const auto& d = j["data"];
    CHECK(d["window"] == "all");
    CHECK(d["platform_scope"] == "all");
    CHECK(d["slice"]["kind"] == "fleet");
    CHECK(d["slice"]["key"].is_null());
    CHECK(d["basis"] == "estimated_from_30_day_usage");
    CHECK(d["freshness_window_hours"] == 48);
    CHECK(d["floor"] == 1);
    CHECK(d["floor_scope"] == "per_table");
    CHECK(d["population"] == 2);
    CHECK(d["reporting_devices"] == 2);
    CHECK(d["stale_devices"] == 0);
    CHECK(d["as_of"].is_string());
    REQUIRE(d["apps"].size() == 1);
    CHECK(d["apps"][0]["subject"] == "chrome.exe");
    CHECK(d["apps"][0]["state"] == "matched");
    CHECK(d["apps"][0]["devices"] == 2);
    CHECK(d["apps"][0]["run_seconds_30d"] == 7200);
    CHECK(d["apps"][0]["launches_30d"] == 10);
    // Window all has no length, so the rate is withheld by name, never reported as zero.
    CHECK(d["apps"][0]["exposure_rate"].is_null());
    CHECK(d["apps"][0]["rate_withheld"] == "unbounded_window");
    // No agent id anywhere in the body.
    CHECK(res->body.find("WS-1") == std::string::npos);
    CHECK(res->body.find("WS-2") == std::string::npos);

    // The rows are the Apps rows, in order.
    const auto apps = nlohmann::json::parse(apps_before->body)["data"]["apps"];
    REQUIRE(apps.size() == d["apps"].size());
    for (std::size_t i = 0; i < apps.size(); ++i)
        CHECK(apps[i]["subject"] == d["apps"][i]["subject"]);

    // Exactly one audit row, before the read, naming the request shape and no agent.
    REQUIRE(h.audit_log.size() == 1);
    const auto& a = h.audit_log[0];
    CHECK(a.action == "dex.apps.usage.view");
    CHECK(a.result == "success");
    CHECK(a.target_type == "Forensics");
    CHECK(a.target_id.empty());
    CHECK(a.detail.find("cid=") != std::string::npos);
    CHECK(a.detail.find("window=all") != std::string::npos);
    CHECK(a.detail.find("platform=all") != std::string::npos);
    CHECK(a.detail.find("slice=fleet") != std::string::npos);
    CHECK(a.detail.find("floor=1") != std::string::npos);
    CHECK(a.detail.find("WS-") == std::string::npos);
    CHECK(h.usage_reads == 1);

    // The Apps list itself is unchanged by the new route, and still unaudited.
    const auto apps_after = h.sink.Get("/api/v1/dex/apps?window=all");
    REQUIRE(apps_after);
    CHECK(apps_after->body == apps_before->body);
    CHECK(h.audit_log.size() == 1);
}

TEST_CASE("REST dex/apps/usage: zero devices online is a 200 of no usage, not a refusal",
          "[pg][rest][dex][apps][usage]") {
    RestGsHarness h;
    h.seed_obs("u1", "WS-1", "process.crashed", "chrome.exe", "windows", "2026-06-10T10:00:00Z");
    // dex_fleet_override_ stays empty: nothing is online.
    auto res = h.sink.Get(std::string(kUsageRoute) + "?window=all", h.status_route_headers());
    REQUIRE(res);
    REQUIRE(res->status == 200);
    const auto d = nlohmann::json::parse(res->body)["data"];
    CHECK(d["population"] == 0);
    REQUIRE_FALSE(d["apps"].empty());
    for (const auto& a : d["apps"]) {
        CHECK(a["state"] == "no_usage");
        CHECK(a["run_seconds_30d"].is_null());
    }
}

TEST_CASE("REST dex/apps/usage: a non-administrator is refused by the Forensics floor, with no audit and no read",
          "[pg][rest][dex][apps][usage]") {
    RestGsHarness h;
    seed_usage_fixture(h);
    h.session_user = "plain_user";
    h.session_role = auth::Role::user;
    auto res = h.sink.Get(std::string(kUsageRoute) + "?window=all", h.status_route_headers());
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.audit_log.empty());
    CHECK(h.usage_reads == 0);
    CHECK(res->body.find("chrome.exe") == std::string::npos);
}

TEST_CASE("REST dex/apps/usage: a caller without GuaranteedState:Read is refused before the Forensics gate",
          "[pg][rest][dex][apps][usage]") {
    RestGsHarness h;
    seed_usage_fixture(h);
    h.grant_perms = false; // gate 1 (the stub) refuses
    auto res = h.sink.Get(std::string(kUsageRoute) + "?window=all", h.status_route_headers());
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.audit_log.empty());
    CHECK(h.usage_reads == 0);
}

// Gate composition with the REAL require_permission at gate 1 (wire_real_dex_perm_) and RBAC on:
// both gates must pass. The positive control comes first so the refusals below are not a stub.
TEST_CASE("REST dex/apps/usage: RBAC on needs BOTH GuaranteedState:Read and Forensics:Read",
          "[pg][rest][dex][apps][usage][adr0017]") {
    RestGsHarness h;
    seed_usage_fixture(h);
    h.wire_real_dex_perm_ = true;
    h.rbac_.set_rbac_enabled(true);
    h.session_role = auth::Role::user;

    REQUIRE(h.rbac_.create_role({"UsageBoth", "", false, 0}).has_value());
    REQUIRE(h.rbac_.set_permission({"UsageBoth", "GuaranteedState", "Read", "allow"}).has_value());
    REQUIRE(h.rbac_.set_permission({"UsageBoth", "Forensics", "Read", "allow"}).has_value());
    REQUIRE(h.rbac_.assign_role({"user", "both_user", "UsageBoth"}).has_value());
    h.session_user = "both_user";
    auto ok = h.sink.Get(std::string(kUsageRoute) + "?window=all", h.status_route_headers());
    REQUIRE(ok);
    CHECK(ok->status == 200);
    CHECK(h.audit_log.size() == 1);
    CHECK(h.usage_reads == 1);

    // Viewer-shaped: GuaranteedState:Read only. Gate 2 refuses; no audit row, no read.
    REQUIRE(h.rbac_.create_role({"UsageViewer", "", false, 0}).has_value());
    REQUIRE(h.rbac_.set_permission({"UsageViewer", "GuaranteedState", "Read", "allow"}).has_value());
    REQUIRE(h.rbac_.assign_role({"user", "viewer_user", "UsageViewer"}).has_value());
    h.session_user = "viewer_user";
    auto viewer = h.sink.Get(std::string(kUsageRoute) + "?window=all", h.status_route_headers());
    REQUIRE(viewer);
    CHECK(viewer->status == 403);

    // ForensicsAnalyst-shaped: Forensics:Read without GuaranteedState:Read. Gate 1 refuses.
    REQUIRE(h.rbac_.create_role({"UsageForensics", "", false, 0}).has_value());
    REQUIRE(h.rbac_.set_permission({"UsageForensics", "Forensics", "Read", "allow"}).has_value());
    REQUIRE(h.rbac_.assign_role({"user", "forensics_user", "UsageForensics"}).has_value());
    h.session_user = "forensics_user";
    auto forensics = h.sink.Get(std::string(kUsageRoute) + "?window=all", h.status_route_headers());
    REQUIRE(forensics);
    CHECK(forensics->status == 403);

    CHECK(h.audit_log.size() == 1); // only the admitted request left a row
    CHECK(h.usage_reads == 1);      // and only it reached the read
}

TEST_CASE("REST dex/apps/usage: a service-scoped token is refused with no audit row",
          "[pg][rest][dex][apps][usage][adr0017]") {
    RestGsHarness h;
    seed_usage_fixture(h);
    h.wire_real_dex_perm_ = true;
    h.rbac_.set_rbac_enabled(true);
    auto res = h.sink.Get(std::string(kUsageRoute) + "?window=all",
                          h.service_scoped_token_headers("printers"));
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.audit_log.empty());
    CHECK(h.usage_reads == 0);
}

TEST_CASE("REST dex/apps/usage: a failed audit write is a 503 and the read never runs",
          "[pg][rest][dex][apps][usage]") {
    RestGsHarness h;
    seed_usage_fixture(h);
    h.audit_succeeds = false;
    auto res = h.sink.Get(std::string(kUsageRoute) + "?window=all", h.status_route_headers());
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    const auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["retry_after_ms"] == 5000);
    CHECK(res->body.find("chrome.exe") == std::string::npos);
    CHECK(h.usage_reads == 0);
}

// The audit row is written before the read, so a model already cached from an earlier request
// cannot be served once the audit sink is down.
TEST_CASE("REST dex/apps/usage: a failed audit write refuses even a request the cache could answer",
          "[pg][rest][dex][apps][usage]") {
    RestGsHarness h;
    seed_usage_fixture(h);
    const auto url = std::string(kUsageRoute) + "?window=all";
    auto warm = h.sink.Get(url, h.status_route_headers());
    REQUIRE(warm);
    REQUIRE(warm->status == 200);
    REQUIRE(h.usage_reads == 1);
    REQUIRE(h.audit_log.size() == 1);

    h.audit_succeeds = false;
    auto res = h.sink.Get(url, h.status_route_headers());
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(res->body.find("chrome.exe") == std::string::npos);
    CHECK(res->body.find("\"apps\"") == std::string::npos);
    CHECK(h.audit_log.size() == 2); // the write was attempted, before anything was served
    CHECK(h.usage_reads == 1);
}

TEST_CASE("REST dex/apps/usage: omitted parameters reach the model and the audit row as their defaults",
          "[pg][rest][dex][apps][usage]") {
    RestGsHarness h;
    seed_usage_fixture(h);
    // The fixture's crashes are older than the 7d default window, and the fixture's read names
    // subject 0; this one is inside the window, so the Apps list has that subject.
    h.seed_obs("u3", "WS-1", "process.crashed", "fresh.exe", "windows",
               yuzu::server::dex_iso_since(2));
    auto res = h.sink.Get(kUsageRoute, h.status_route_headers());
    REQUIRE(res);
    REQUIRE(res->status == 200);
    const auto d = nlohmann::json::parse(res->body)["data"];
    CHECK(d["window"] == "7d");
    CHECK(d["platform_scope"] == "all");
    CHECK(d["slice"]["kind"] == "fleet");
    CHECK(d["floor"] == 1);
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].detail.find("window=7d") != std::string::npos);
    CHECK(h.audit_log[0].detail.find("platform=all") != std::string::npos);
    CHECK(h.audit_log[0].detail.find("slice=fleet") != std::string::npos);
    CHECK(h.audit_log[0].detail.find("floor=1") != std::string::npos);

    // A tag slice with no tag_key is the default cohort key.
    auto tagged = h.sink.Get(std::string(kUsageRoute) + "?slice=tag", h.status_route_headers());
    REQUIRE(tagged);
    REQUIRE(tagged->status == 200);
    const auto t = nlohmann::json::parse(tagged->body)["data"];
    CHECK(t["slice"]["kind"] == "tag");
    CHECK(t["slice"]["key"] == yuzu::server::kDexDefaultCohortKey);
    REQUIRE(h.audit_log.size() == 2);
    CHECK(h.audit_log[1].detail.find(std::string("key=") + yuzu::server::kDexDefaultCohortKey) !=
          std::string::npos);
}

TEST_CASE("REST dex/apps/usage: a failed read is a retryable 503 that names the reason, never zero figures",
          "[pg][rest][dex][apps][usage]") {
    RestGsHarness h;
    seed_usage_fixture(h);
    const auto get = [&] {
        auto res = h.sink.Get(std::string(kUsageRoute) + "?window=all", h.status_route_headers());
        REQUIRE(res);
        return res;
    };

    h.usage_read_for_test = [](const yuzu::server::DexUsageQuery&)
        -> std::expected<yuzu::server::DexUsageRead, std::string> {
        return std::unexpected(std::string("statement_timeout"));
    };
    auto timeout = get();
    CHECK(timeout->status == 503);
    auto j = nlohmann::json::parse(timeout->body);
    CHECK(j["error"]["retry_after_ms"] == 2000);
    CHECK(j["error"]["message"] ==
          "fleet application usage unavailable (usage_unavailable: statement_timeout)");
    CHECK(timeout->body.find("\"apps\"") == std::string::npos);

    // Sustained timeouts: no retry hint, and a remediation that says retrying does not help.
    h.usage_read_for_test = [](const yuzu::server::DexUsageQuery&)
        -> std::expected<yuzu::server::DexUsageRead, std::string> {
        return std::unexpected(std::string("fleet_too_large"));
    };
    auto too_large = get();
    CHECK(too_large->status == 503);
    j = nlohmann::json::parse(too_large->body);
    CHECK(j["error"]["retry_after_ms"].is_null());
    CHECK(j["error"]["message"] ==
          "fleet application usage unavailable (usage_unavailable: fleet_too_large)");
    CHECK(j["error"]["remediation"].get<std::string>().find("retrying does not help") != std::string::npos);
    CHECK(j["error"]["remediation"].get<std::string>().find("index") == std::string::npos);
    CHECK(too_large->body.find("\"apps\"") == std::string::npos);

    // An Apps read that cannot be had is a retryable 503 too.
    h.usage_read_for_test = nullptr;
    h.dex_policy_fn_for_test = []() -> std::expected<yuzu::server::DexPolicyInForce, std::string> {
        return std::unexpected(std::string("store down"));
    };
    auto policy = get();
    CHECK(policy->status == 503);
    j = nlohmann::json::parse(policy->body);
    CHECK(j["error"]["retry_after_ms"] == 2000);
    CHECK(j["error"]["message"] ==
          "fleet application usage unavailable (apps_degraded: score_policy_unavailable)");

    // Every refusal above was an admitted request that left its audit row.
    CHECK(h.audit_log.size() == 3);
}

TEST_CASE("REST dex/apps/usage: the group slice is a 400 for an unknown group and a cell for a real one",
          "[pg][rest][dex][apps][usage]") {
    RestGsHarness h;
    seed_usage_fixture(h);
    ManagementGroup g;
    g.name = "RegionA";
    g.membership_type = "static";
    const auto gid = h.mgmt_.create_group(g);
    REQUIRE(gid.has_value());
    REQUIRE(h.mgmt_.add_member(*gid, "WS-1").has_value());

    // An unknown group is never a 200 with the whole population in `other`.
    auto unknown = h.sink.Get(std::string(kUsageRoute) + "?window=all&slice=group&group=no-such-group",
                              h.status_route_headers());
    REQUIRE(unknown);
    CHECK(unknown->status == 400);
    const auto j = nlohmann::json::parse(unknown->body);
    CHECK(j["error"]["message"] == "unknown management group");
    CHECK(unknown->body.find("\"apps\"") == std::string::npos);
    CHECK(h.audit_log.size() == 1); // the request was admitted; the row records that

    // A 256-byte id is within the documented bound: validation accepts it, so it reaches the
    // group lookup and is the same unknown-group 400, with its audit row (a 257-byte id is refused
    // by validation instead, with no row: see the parameter case below).
    auto longest = h.sink.Get(std::string(kUsageRoute) + "?window=all&slice=group&group=" +
                                  std::string(256, 'g'),
                              h.status_route_headers());
    REQUIRE(longest);
    CHECK(longest->status == 400);
    CHECK(nlohmann::json::parse(longest->body)["error"]["message"] == "unknown management group");
    CHECK(h.audit_log.size() == 2);

    auto ok = h.sink.Get(std::string(kUsageRoute) + "?window=all&slice=group&group=" + *gid,
                         h.status_route_headers());
    REQUIRE(ok);
    REQUIRE(ok->status == 200);
    const auto d = nlohmann::json::parse(ok->body)["data"];
    CHECK(d["slice"]["kind"] == "group");
    CHECK(d["slice"]["key"] == *gid);
    // WS-1 is in the group (cell 0), WS-2 is not (the residual cell).
    int in_group = 0;
    for (const auto& dev : h.last_usage_query.devices)
        in_group += dev.cell == 0 ? 1 : 0;
    CHECK(in_group == 1);
    REQUIRE(d["apps"][0]["cells"].size() == 1);
    CHECK(d["apps"][0]["cells"][0]["kind"] == "named");
    CHECK(d["apps"][0]["cells"][0]["label"] == *gid);
}

TEST_CASE("REST dex/apps/usage: every off-enum, out-of-range or out-of-slice parameter is a 400",
          "[pg][rest][dex][apps][usage]") {
    RestGsHarness h;
    seed_usage_fixture(h);
    const std::string too_long_group(257, 'g');
    const std::string too_long_key(65, 'k');
    for (const std::string& q : {
             std::string("window=bogus"), std::string("window="), std::string("platform=darwin"),
             std::string("platform="), std::string("slice=bogus"), std::string("slice="),
             std::string("floor=0"), std::string("floor=-3"), std::string("floor=10001"),
             std::string("floor=abc"), std::string("floor="), std::string("floor=1.5"),
             std::string("floor=5x"),
             // A parameter outside its slice.
             std::string("group=g1"), std::string("slice=platform&group=g1"),
             std::string("tag_key=ring"), std::string("slice=group&group=g1&tag_key=ring"),
             // The slice's own parameter is required, bounded and valid.
             std::string("slice=group"), std::string("slice=group&group="),
             std::string("slice=group&group=") + too_long_group,
             // A group id that cannot name a group is refused here, before the audit row and the
             // read (not a retryable 503 from the store): NUL, a newline, DEL, bytes that are not
             // UTF-8 (a lone 0xFF, an overlong 0xC0 0x80, a truncated sequence).
             std::string("slice=group&group=%00"), std::string("slice=group&group=a%00b"),
             std::string("slice=group&group=a%0Ab"), std::string("slice=group&group=%7F"),
             std::string("slice=group&group=%FF"), std::string("slice=group&group=%C0%80"),
             std::string("slice=group&group=ab%C3"),
             std::string("slice=tag&tag_key=bad$key"), std::string("slice=tag&tag_key=") + too_long_key,
             std::string("slice=tag&tag_key=")}) {
        CAPTURE(q);
        auto res = h.sink.Get(std::string(kUsageRoute) + "?" + q, h.status_route_headers());
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(res->body.find("\"apps\"") == std::string::npos);
    }
    // Validation precedes the audit row and the read: nothing was admitted.
    CHECK(h.audit_log.empty());
    CHECK(h.usage_reads == 0);
}

TEST_CASE("REST dex/apps/usage: valid parameters reach the model", "[pg][rest][dex][apps][usage]") {
    RestGsHarness h;
    seed_usage_fixture(h);
    // The fixture's crashes are old; this one is inside a 30-day window.
    h.seed_obs("u3", "WS-1", "process.crashed", "fresh.exe", "windows",
               yuzu::server::dex_iso_since(2));
    auto res = h.sink.Get(std::string(kUsageRoute) + "?window=30d&platform=windows&slice=tag&tag_key=ring&floor=2",
                          h.status_route_headers());
    REQUIRE(res);
    REQUIRE(res->status == 200);
    const auto d = nlohmann::json::parse(res->body)["data"];
    CHECK(d["window"] == "30d");
    CHECK(d["platform_scope"] == "windows");
    CHECK(d["slice"]["kind"] == "tag");
    CHECK(d["slice"]["key"] == "ring");
    CHECK(d["floor"] == 2);
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].detail.find("slice=tag") != std::string::npos);
    CHECK(h.audit_log[0].detail.find("key=ring") != std::string::npos);
    CHECK(h.audit_log[0].detail.find("floor=2") != std::string::npos);
    // A 30-day window on a 30-day retention is bounded, so the rate is reported: 7,200 run
    // seconds over a 30-day basis is 2 process-hours, and the fixture's read holds 2 crashes.
    REQUIRE(d["apps"].size() == 1);
    CHECK(d["apps"][0]["subject"] == "fresh.exe");
    CHECK(d["apps"][0]["rate_withheld"].is_null());
    CHECK(d["apps"][0]["exposure_rate"]["crashes"] == 2);
    CHECK(d["apps"][0]["exposure_rate"]["hours"].get<double>() == Catch::Approx(2.0));

    // The documented maxima are accepted: floor 10000 and a 64-byte tag key.
    auto top_floor = h.sink.Get(std::string(kUsageRoute) + "?window=all&floor=10000", h.status_route_headers());
    REQUIRE(top_floor);
    REQUIRE(top_floor->status == 200);
    CHECK(nlohmann::json::parse(top_floor->body)["data"]["floor"] == 10000);
    auto long_key = h.sink.Get(std::string(kUsageRoute) + "?window=all&slice=tag&tag_key=" + std::string(64, 'k'),
                               h.status_route_headers());
    REQUIRE(long_key);
    REQUIRE(long_key->status == 200);
    CHECK(nlohmann::json::parse(long_key->body)["data"]["slice"]["key"] == std::string(64, 'k'));
    CHECK(h.audit_log.size() == 3);
}

TEST_CASE("REST dex/apps: the platform scope selects the population and the coverage",
          "[pg][rest][dex][apps]") {
    RestGsHarness h;
    h.dex_fleet_override_.connected_agents = {{"w1", "windows"}, {"w2", "windows"}, {"l1", "linux"},
                                              {"m1", "macos"}};
    h.dex_fleet_override_.total_online = 4;
    // The same subject on two operating systems: one merged row under `all`, one row per scope otherwise.
    h.seed_obs("b1", "w1", "process.crashed", "chrome.exe", "windows", "2026-06-10T10:00:00Z");
    h.seed_obs("b2", "l1", "process.crashed", "chrome.exe", "linux", "2026-06-10T10:00:00Z");
    const auto get = [&](const char* q) {
        auto res = h.sink.Get(q);
        REQUIRE(res);
        REQUIRE(res->status == 200);
        return nlohmann::json::parse(res->body)["data"];
    };
    const auto none = get("/api/v1/dex/apps?window=all");
    CHECK(none["population_basis"] == "all_online");
    CHECK(none["population"] == 4);
    REQUIRE(none["apps"].size() == 1);
    CHECK(none["apps"][0]["subject"] == "chrome.exe");
    CHECK(none["apps"][0]["crashes"] == 2);
    CHECK(none["apps"][0]["distinct_devices"] == 2);
    // The per-version rows merge across operating systems the same way (one unversioned bucket).
    REQUIRE(none["apps"][0]["versions"].size() == 1);
    CHECK(none["apps"][0]["versions"][0]["version"] == "");
    CHECK(none["apps"][0]["versions"][0]["crashes"] == 2);
    CHECK(none["apps"][0]["versions"][0]["distinct_devices"] == 2);
    const auto win = get("/api/v1/dex/apps?window=all&platform=windows");
    CHECK(win["population_basis"] == "windows_online");
    CHECK(win["population"] == 2);
    REQUIRE(win["apps"].size() == 1);
    CHECK(win["apps"][0]["crashes"] == 1);
    CHECK(win["apps"][0]["distinct_devices"] == 1);
    CHECK(win["crash_source_coverage"] == nlohmann::json{{"windows", "complete"}});
    const auto lin = get("/api/v1/dex/apps?window=all&platform=linux");
    CHECK(lin["population_basis"] == "linux_online");
    CHECK(lin["population"] == 1);
    REQUIRE(lin["apps"].size() == 1);
    CHECK(lin["apps"][0]["crashes"] == 1);
    CHECK(lin["apps"][0]["distinct_devices"] == 1);
    CHECK(lin["crash_source_coverage"] == nlohmann::json{{"linux", "partial"}});
    // The two published values the cases above do not send: an explicit `all` is the default, and
    // `macos` selects the macOS population (one online device, no observation seeded for it).
    CHECK(get("/api/v1/dex/apps?window=all&platform=all") == none);
    const auto mac = get("/api/v1/dex/apps?window=all&platform=macos");
    CHECK(mac["population_basis"] == "macos_online");
    CHECK(mac["population"] == 1);
    CHECK(mac["apps"].empty());
    CHECK(mac["crash_source_coverage"] == nlohmann::json{{"macos", "partial"}});
}

TEST_CASE("REST dex/catalogue/group: family drill, unknown family -> 404, no audit",
          "[pg][rest][dex][catalogue][group]") {
    RestGsHarness h;
    h.seed_obs("c1", "WS-1", "process.crashed", "chrome.exe", "windows", "2026-06-10T10:00:00Z");

    auto res = h.sink.Get("/api/v1/dex/catalogue/group?name=" +
                          std::string("App%20reliability") + "&window=all");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["data"]["group_name"].get<std::string>() == "App reliability");
    CHECK(j["data"]["total_type_count"].get<int64_t>() > 0);
    CHECK(h.audit_log.empty());

    auto unknown = h.sink.Get("/api/v1/dex/catalogue/group?name=NoSuchFamily");
    REQUIRE(unknown);
    CHECK(unknown->status == 404);

    auto missing = h.sink.Get("/api/v1/dex/catalogue/group");
    REQUIRE(missing);
    CHECK(missing->status == 400);
}

// ADR-0031 WS-A4 PR-1: GET /api/v1/dex/catalogue -- the
// Catalogue View 1 family cards. Same aggregate posture as apps/catalogue-
// group/health/trends above (no audit, no per-device confinement -- it emits
// no agent_ids at all, asserted below).
TEST_CASE("REST dex/catalogue: family cards, 200 shape, no agent_id anywhere, no audit",
          "[pg][rest][dex][catalogue]") {
    RestGsHarness h;
    h.seed_obs("e1", "WS-1", "process.crashed", "chrome.exe", "windows", "2026-06-10T10:00:00Z");
    h.dex_fleet_override_.windows_online = 1;
    h.dex_fleet_override_.connected_os = {"windows"};

    auto res = h.sink.Get("/api/v1/dex/catalogue?window=all");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["data"]["os"].get<std::string>() == "all");
    CHECK(j["data"]["window"].get<std::string>() == "all");
    CHECK(j["data"]["total_types"].get<int>() > 0);
    REQUIRE(j["data"]["families"].is_array());
    bool saw_app_reliability = false;
    for (const auto& f : j["data"]["families"])
        if (f["name"].get<std::string>() == "App reliability") {
            saw_app_reliability = true;
            CHECK(f["events"].get<int64_t>() >= 1);
        }
    CHECK(saw_app_reliability);
    // Aggregate exemption: no per-agent identity anywhere in the response.
    CHECK(res->body.find("agent_id") == std::string::npos);
    CHECK(res->body.find("WS-1") == std::string::npos);
    CHECK(h.audit_log.empty());
}

TEST_CASE("REST dex/catalogue: invalid os / window -> 400, missing dex_api -> 503",
          "[pg][rest][dex][catalogue]") {
    {
        RestGsHarness h;
        auto bad_os = h.sink.Get("/api/v1/dex/catalogue?os=solaris");
        REQUIRE(bad_os);
        CHECK(bad_os->status == 400);

        auto bad_window = h.sink.Get("/api/v1/dex/catalogue?window=banana");
        REQUIRE(bad_window);
        CHECK(bad_window->status == 400);
    }
    {
        // wire_dex_api=false -- dex_api_local stays null even with a live store.
        RestGsHarness h(/*live_deps=*/true, /*wire_scoped_perm=*/true, /*wire_app_perf=*/true,
                        /*with_exec_visible=*/true, /*resp_pool=*/nullptr,
                        /*wire_list_read_fn=*/true, /*guardian_api_override=*/nullptr,
                        /*wire_dex_api=*/false);
        auto res = h.sink.Get("/api/v1/dex/catalogue");
        REQUIRE(res);
        CHECK(res->status == 503);
        auto apps = h.sink.Get("/api/v1/dex/apps");
        REQUIRE(apps);
        CHECK(apps->status == 503);
    }
}

TEST_CASE("REST dex/catalogue: permission denied -> 403 before any audit",
          "[pg][rest][dex][catalogue]") {
    RestGsHarness h;
    h.grant_perms = false;
    auto res = h.sink.Get("/api/v1/dex/catalogue");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.audit_log.empty());
}

// Fix 2 (WS-A4 PR-1 fix round, sec-5): a degraded fleet signal-summary read
// must never render as a healthy, zero-event catalogue (health 100) -- 503,
// mirroring GET /api/v1/dex/devices/{id}'s #4855 degrade posture. DROP TABLE
// forces the fleet-wide read to degrade while the store itself stays open.
TEST_CASE("REST dex/catalogue: degraded fleet signal-summary read -> 503, never a "
          "healthy zero-event catalogue",
          "[pg][rest][dex][catalogue][degraded]") {
    RestGsHarness h;
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.gs_db_pg->dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{
            PQexec(conn.get(), "DROP TABLE guaranteed_state_store.guardian_observations")};
        REQUIRE(d.ok());
    }
    auto res = h.sink.Get("/api/v1/dex/catalogue");
    REQUIRE(res);
    CHECK(res->status == 503);
}

TEST_CASE("REST dex/health: composite score suppressed with no reporting agents, no audit",
          "[pg][rest][dex][health]") {
    RestGsHarness h;
    h.seed_obs("d1", "WS-1", "process.crashed", "chrome.exe", "windows", "2026-06-10T10:00:00Z");
    // No dex_fleet_override_ set -> windows_online stays 0 -> suppressed.
    auto res = h.sink.Get("/api/v1/dex/health?window=all");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["data"]["score"].is_null());
    CHECK(j["data"]["reporting"].get<int64_t>() == 0);
    CHECK(h.audit_log.empty());

    // With a reporting fleet, the score is a real number.
    h.dex_fleet_override_.windows_online = 5;
    auto res2 = h.sink.Get("/api/v1/dex/health?window=all");
    REQUIRE(res2);
    auto j2 = nlohmann::json::parse(res2->body);
    CHECK_FALSE(j2["data"]["score"].is_null());
}

TEST_CASE("REST dex/trends: cross-OS + per-family day counts, no audit",
          "[pg][rest][dex][trends]") {
    RestGsHarness h;
    h.seed_obs("e1", "WS-1", "process.crashed", "chrome.exe", "windows", "2026-06-10T10:00:00Z");
    auto res = h.sink.Get("/api/v1/dex/trends?window=all");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    REQUIRE(j["data"]["families"].is_array());
    REQUIRE(j["data"]["days"].is_array());
    CHECK(h.audit_log.empty());
}

TEST_CASE("REST dex/overview: fleet summary, audited, service-scoped token denied",
          "[pg][rest][dex][overview]") {
    RestGsHarness h;
    h.seed_obs("f1", "WS-1", "process.crashed", "chrome.exe", "windows", "2026-06-10T10:00:00Z");
    h.seed_obs("f2", "WS-2", "process.crashed", "chrome.exe", "windows", "2026-06-10T11:00:00Z");

    auto res = h.sink.Get("/api/v1/dex/overview?window=all", h.status_route_headers());
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    REQUIRE(j["data"]["top_apps"].is_array());
    bool saw_chrome = false;
    for (const auto& a : j["data"]["top_apps"])
        if (a["subject"].get<std::string>() == "chrome.exe")
            saw_chrome = true;
    CHECK(saw_chrome);
    bool audited = false;
    for (const auto& a : h.audit_log)
        if (a.action == "dex.overview.view" && a.result == "success")
            audited = true;
    CHECK(audited);

    // WS-A4 PR-1 Gate 7 fix round: the route's OWN
    // `deny_fleet_wide_service_scoped` call is the gate — see GET
    // /api/v1/dex/signals/{obs_type}'s equivalent test for why this is
    // `session_token_scope_service`, not `service_scoped_token_headers()`.
    RestGsHarness h2;
    h2.session_token_scope_service = "printers";
    auto denied = h2.sink.Get("/api/v1/dex/overview");
    REQUIRE(denied);
    CHECK(denied->status == 403);
}

// WS-A4 PR-1 Gate 7 fix round — see GET /api/v1/dex/app's equivalent test for the full
// rationale: this harness's `perm_fn` cannot distinguish a global grant
// from a management-group-scoped one, so the closest available proof of
// the denial path is `grant_perms = false`.
TEST_CASE("REST dex/overview: permission denied -> 403 before any audit",
          "[pg][rest][dex][overview][scope]") {
    RestGsHarness h;
    h.grant_perms = false;
    auto res = h.sink.Get("/api/v1/dex/overview");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.audit_log.empty());
}

// sec8r3-2: `wire_real_dex_perm_` routes this route's `perm_fn` through the
// REAL `AuthRoutes::require_permission` so this actually OBSERVES elevation
// — see GET /api/v1/dex/app's identical-shape test above for the full
// rationale (DexApi::overview also has no `visible` param, so the
// unfiltered-list closure is structural; this test's job is proving
// elevation is what admitted a zero-grant caller). Sibling negative tests
// directly below cover RBAC-on-not-elevated (403) and management-group-
// scoped-only (403, N-3).
TEST_CASE("REST dex/overview: an elevated session is admitted unfiltered without any RBAC grant",
          "[pg][rest][dex][overview][scope][adr0017]") {
    RestGsHarness h;
    h.wire_real_dex_perm_ = true;
    h.rbac_.set_rbac_enabled(true);
    h.session_user = "elevated_user";
    h.seed_obs("e1", "WS-1", "process.crashed", "chrome.exe", "windows", "2026-06-10T10:00:00Z");
    h.seed_obs("e2", "WS-2", "process.crashed", "chrome.exe", "windows", "2026-06-10T11:00:00Z");
    auto res = h.sink.Get("/api/v1/dex/overview?window=all", h.elevated_status_route_headers());
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    // Elevation is unfiltered fleet-wide, despite zero RBAC grants — ALL
    // seeded devices are present, none dropped by any confinement.
    CHECK(j["data"]["top_devices"].size() == 2);
}

// sec8r3-2: the same session as above (real `require_permission`, RBAC
// enabled, zero grants anywhere) but WITHOUT elevation -> denied.
TEST_CASE("REST dex/overview: RBAC on, no grant, not elevated -> 403 (real require_permission)",
          "[pg][rest][dex][overview][scope][adr0017]") {
    RestGsHarness h;
    h.wire_real_dex_perm_ = true;
    h.rbac_.set_rbac_enabled(true);
    h.session_user = "plain_user";
    auto res = h.sink.Get("/api/v1/dex/overview", h.status_route_headers());
    REQUIRE(res);
    CHECK(res->status == 403);
}

// sec8r3-2 / N-3: a management-group-SCOPED grant (never a global
// RbacStore::assign_role) is not elevation and does not admit here — see
// GET /api/v1/dex/app's identical-shape test above for the full rationale.
TEST_CASE("REST dex/overview: a management-group-scoped grant (not global, not elevated) -> 403",
          "[pg][rest][dex][overview][scope][adr0017]") {
    RestGsHarness h;
    h.wire_real_dex_perm_ = true;
    h.rbac_.set_rbac_enabled(true);
    REQUIRE(h.rbac_.create_role({"DexReader", "", false, 0}).has_value());
    REQUIRE(
        h.rbac_.set_permission({"DexReader", "GuaranteedState", "Read", "allow"}).has_value());
    ManagementGroup g;
    g.name = "RegionA";
    g.membership_type = "static";
    auto gid = h.mgmt_.create_group(g);
    REQUIRE(gid.has_value());
    REQUIRE(h.mgmt_.add_member(*gid, "WS-1").has_value());
    REQUIRE(h.mgmt_.assign_role({*gid, "user", "carol", "DexReader"}).has_value());
    h.session_user = "carol";
    auto res = h.sink.Get("/api/v1/dex/overview", h.status_route_headers());
    REQUIRE(res);
    CHECK(res->status == 403);
}

TEST_CASE("REST dex/devices/{id}/history: per-device signal history, audited dex.device.view "
          "(same verb the score-only route uses), out-of-scope device -> 403",
          "[pg][rest][dex][device][history]") {
    RestGsHarness h;
    h.seed_obs("g1", "WS-1", "process.crashed", "chrome.exe", "windows", "2026-06-10T10:00:00Z");
    h.seed_obs("g2", "WS-2", "os.boot", "boot", "windows", "2026-06-10T08:00:00Z");

    auto res = h.sink.Get("/api/v1/dex/devices/WS-1/history?window=all");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["data"]["agent_id"].get<std::string>() == "WS-1");
    REQUIRE(j["data"]["history"].is_array());
    bool saw_it = false, saw_other = false;
    for (const auto& r : j["data"]["history"]) {
        if (r["obs_type"].get<std::string>() == "process.crashed")
            saw_it = true;
        if (r["subject"].get<std::string>() == "boot")
            saw_other = true; // WS-2's row must never leak into WS-1's history
    }
    CHECK(saw_it);
    CHECK_FALSE(saw_other);
    bool audited = false;
    for (const auto& a : h.audit_log)
        if (a.action == "dex.device.view" && a.target_id == "WS-1")
            audited = true;
    CHECK(audited);

    h.deny_scoped_agent = "WS-9";
    auto denied = h.sink.Get("/api/v1/dex/devices/WS-9/history");
    REQUIRE(denied);
    CHECK(denied->status == 403);
}

// #7811: the device id reaches the scoped gate's denial audit and `target_id` on every per-device
// DEX row, so an over-long or control-byte id is refused with a 400 before the gate and any audit
// row, on all five routes. The gate admits every device, so a 400 with the gate never asked proves
// the id check runs first. The live route is covered too: nothing is dispatched.
TEST_CASE("REST dex/devices/{id}: an unsafe device id is a 400 before the scoped gate or any "
          "audit row, on every per-device route",
          "[pg][rest][dex][device][audit]") {
    RestGsHarness h;
    const std::vector<std::string> bad = {std::string(257, 'a'), std::string("dev\0A", 5),
                                          "dev\r\nA", "dev\nA", "dev\tA"};
    for (const auto& id : bad) {
        INFO(id.substr(0, 16));
        const std::string base = "/api/v1/dex/devices/" + id;
        auto score = h.sink.Get(base);
        auto perf = h.sink.Get(base + "/app-perf");
        auto history = h.sink.Get(base + "/history");
        auto obs = h.sink.Get(base + "/observations/o1");
        auto live = h.sink.Post(base + "/live?kind=uptime", "");
        for (const auto* res : {&score, &perf, &history, &obs, &live}) {
            REQUIRE(*res);
            CHECK((*res)->status == 400);
            CHECK(nlohmann::json::parse((*res)->body)["error"]["message"] == "Invalid device id.");
        }
    }
    CHECK(h.last_scoped_agent_id.empty());
    CHECK(h.audit_log.empty());
    CHECK(h.last_live_plugin.empty());

    // A 256-byte printable id is safe and reaches the scoped gate.
    h.sink.Get("/api/v1/dex/devices/" + std::string(256, 'a') + "?window=all");
    CHECK(h.last_scoped_agent_id.size() == 256);
}

TEST_CASE("REST dex/devices/{id}/observations/{event_id}: single-observation detail, audited, "
          "foreign event_id -> 404 (same as genuinely-absent, no oracle)",
          "[pg][rest][dex][device][observation]") {
    RestGsHarness h;
    h.seed_obs("h1", "WS-1", "process.crashed", "chrome.exe", "windows", "2026-06-10T10:00:00Z");
    h.seed_obs("h2", "WS-2", "os.boot", "boot", "windows", "2026-06-10T08:00:00Z");

    auto res = h.sink.Get("/api/v1/dex/devices/WS-1/observations/h1");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["data"]["event_id"].get<std::string>() == "h1");
    CHECK(j["data"]["agent_id"].get<std::string>() == "WS-1");
    CHECK(j["data"]["obs_type"].get<std::string>() == "process.crashed");
    bool audited = false;
    for (const auto& a : h.audit_log)
        if (a.action == "dex.observation.view" && a.target_id == "WS-1")
            audited = true;
    CHECK(audited);

    // h2 belongs to WS-2, not WS-1 -- same 404 as a genuinely-absent event.
    auto foreign = h.sink.Get("/api/v1/dex/devices/WS-1/observations/h2");
    REQUIRE(foreign);
    CHECK(foreign->status == 404);
    auto absent = h.sink.Get("/api/v1/dex/devices/WS-1/observations/no-such-event");
    REQUIRE(absent);
    CHECK(absent->status == 404);
}

TEST_CASE("REST dex/devices/{id}: out-of-scope device → 403, no data leak, no audit",
          "[pg][rest][dex][device][scope]") {
    RestGsHarness h;
    h.seed_obs("o1", "WS-9", "process.crashed", "chrome.exe", "windows", "2026-06-10T10:00:00Z");
    h.deny_scoped_agent = "WS-9"; // the per-device scope gate denies this agent
    auto res = h.sink.Get("/api/v1/dex/devices/WS-9?window=all");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.audit_log.empty()); // the scope gate runs BEFORE any audit emission
}

namespace {
// The REST /live request counter for one {kind, outcome} pair. The surface label is always `rest`
// here; the MCP tool counts under `mcp`. Reading creates the series at 0, which is fine for an
// assertion on a count.
double rest_live_count(RestGsHarness& h, const std::string& kind, const std::string& outcome) {
    return h.metrics
        .counter("yuzu_server_live_requests_total",
                 {{"surface", "rest"}, {"kind", kind}, {"outcome", outcome}})
        .value();
}

// #9221: the ceiling-no-verdict counter of one surface (the REST route counts under `rest`).
double ceiling_no_verdict_count(RestGsHarness& h, const std::string& surface) {
    return h.metrics
        .counter("yuzu_server_live_ceiling_no_verdict_total", {{"surface", surface}})
        .value();
}
} // namespace

// ── #1788 per-device dispatch confinement on /live ───────────────────────
// The per-device `scoped_perm_fn` gate remains this route's PRIMARY
// authorization; the derived VisibleSet is a SECOND, independent check at the
// dispatch seam. These exist because the handoff was added with nothing reading
// it — a review confirmed empirically that forcing the route to pass `nullopt`
// left this whole suite green, so the layer could not be verified at all.

TEST_CASE("REST dex/devices/{id}/live: the caller's confined VisibleSet reaches dispatch",
          "[pg][rest][dex][device][live][scope][1788]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    h.exec_visible_override = std::unordered_set<std::string>{"WS-1"};
    StoredResponse r;
    r.instruction_id = "os_info-live";
    r.agent_id = "WS-1";
    r.status = 1; // a terminal row: the poll answers only a finished answer
    r.output = "uptime_seconds|1\nuptime_display|1s";
    h.resp_store->store(r);

    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
    REQUIRE(res);
    CHECK(res->status == 200);
    REQUIRE(h.last_live_exec_visible.has_value()); // CONFINED, not unfiltered
    CHECK(h.last_live_exec_visible->count("WS-1") == 1);
    CHECK(h.last_live_exec_visible->count("WS-9") == 0);
}

TEST_CASE("REST dex/devices/{id}/live: a device the caller cannot see is not reached, even though "
          "the per-device gate admitted it",
          "[pg][rest][dex][device][live][scope][1788]") {
    // The scope gate is left ADMITTING on purpose, so the confinement layer is
    // the only thing that can refuse this dispatch.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    h.exec_visible_override = std::unordered_set<std::string>{"WS-OTHER"};
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
    REQUIRE(res);
    CHECK(res->status == 503); // "device offline" — deliberately indistinguishable
    REQUIRE(h.last_live_exec_visible.has_value());
    CHECK(h.last_live_exec_visible->count("WS-1") == 0);
}

TEST_CASE("REST dex/devices/{id}/live: an UNWIRED ExecVisibleFn fails CLOSED (present-empty)",
          "[pg][rest][dex][device][live][scope][fail-closed][1788]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(/*live_deps=*/true, /*wire_scoped_perm=*/true, /*wire_app_perf=*/true,
                    /*with_exec_visible=*/false, /*resp_pool=*/&pool);
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
    REQUIRE(res);
    CHECK(res->status == 503);
    REQUIRE(h.last_live_exec_visible.has_value()); // PRESENT (deny-all), never nullopt
    CHECK(h.last_live_exec_visible->empty());
}

TEST_CASE("REST dex/devices/{id}/live uptime: dispatches + returns parsed JSON, audited",
          "[pg][rest][dex][device][live]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    // Pre-insert the agent's response for the deterministic command_id the stub mints.
    StoredResponse r;
    r.instruction_id = "os_info-live";
    r.agent_id = "WS-1";
    r.status = 1; // a terminal row carries the output
    r.output = "uptime_seconds|181740\nuptime_display|2d 2h 29m";
    h.resp_store->store(r);

    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(h.last_live_plugin == "os_info");
    CHECK(h.last_live_action == "uptime");
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["data"]["kind"].get<std::string>() == "uptime");
    CHECK(j["data"]["uptime_display"].get<std::string>() == "2d 2h 29m");
    CHECK(j["data"]["uptime_seconds"].get<int64_t>() == 181740);
    // #1549 audit-on-open: the audit fires BEFORE dispatch with result "requested"
    // (the works-council event = operator asked for live data), not the old
    // post-dispatch "dispatched". Lock it so a revert to post-dispatch auditing
    // (which would dispatch before durable evidence) fails.
    bool audited = false;
    for (const auto& a : h.audit_log)
        if (a.action == "device.live.uptime" && a.result == "requested" && a.target_id == "WS-1")
            audited = true;
    CHECK(audited);
}

TEST_CASE("REST dex/devices/{id}/live processes: parses proc|pid|name|sha256|path rows",
          "[pg][rest][dex][device][live]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    StoredResponse r;
    r.instruction_id = "processes-live";
    r.agent_id = "WS-1";
    r.status = 1; // a terminal row: the poll answers only a finished answer
    r.output =
        "proc|0|[System Process]||\n"
        "proc|123|sh|deadbeefcafe0000111122223333444455556666777788889999aaaabbbbccccdddd|/bin/sh";
    h.resp_store->store(r);

    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=processes", "");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(h.last_live_action == "list_hashed"); // the hashed variant
    auto j = nlohmann::json::parse(res->body);
    REQUIRE(j["data"]["processes"].is_array());
    REQUIRE(j["data"]["processes"].size() == 2);
    const auto& sh = j["data"]["processes"][1];
    CHECK(sh["pid"].get<int64_t>() == 123);
    CHECK(sh["name"].get<std::string>() == "sh");
    CHECK(sh["sha256"].get<std::string>().rfind("deadbeefcafe0000", 0) == 0);
    CHECK(sh["path"].get<std::string>() == "/bin/sh");
    bool audited = false; // #1549: pre-dispatch audit, result "requested"
    for (const auto& a : h.audit_log)
        if (a.action == "device.live.processes" && a.result == "requested")
            audited = true;
    CHECK(audited);
}

// The kinds added after uptime and processes (C1: nine, C2: ten more): each dispatches its own pair, audits its own
// per-kind verb and answers its own shape (generic columns/rows, or disk's filesystems), notes
// always present.
namespace {
// The kinds C1 and C2 added to the REST surface: the dispatched pair, one well-formed data row and a
// cell of it, and an answer that is a status line only (what the plugin writes when it read nothing)
// with the per-kind rule for it: a 200 with count 0 and the line as a note, or a 502 device_error.
struct LiveKindCase {
    const char* kind;
    const char* plugin;
    const char* action;
    const char* normal;
    const char* cell_pointer; // JSON pointer into `data` of a cell of the first data row
    const char* cell_value;
    const char* status_only;
    bool empty_is_normal;
};
const LiveKindCase kLiveKindCases[] = {
    {"disk", "disk_space", "free", "disk|/|500107862016|123456789|75", "/filesystems/0/path", "/",
     "warning|disk unreadable", false},
    {"hw_disks", "hardware", "disks", "disk|0|Samsung SSD 980|931|nvme|nvme", "/rows/0/1",
     "Samsung SSD 980", "disk|0|unknown|0|unknown|unknown", false},
    {"hw_memory", "hardware", "memory", "dimm|DIMM0|16384|DDR4|3200|-|-|-", "/rows/0/0", "DIMM0",
     "dimm|unknown|0|unknown|0|-|-|-", false},
    {"hw_processors", "hardware", "processors", "cpu|0|Intel i7|8|16|3600|-|-", "/rows/0/1",
     "Intel i7", "cpu|0|unknown|0|0|0|-|-", false},
    {"hw_drivers", "hardware", "drivers", "driver|0|nvme|1.0|2024-01-01|MS|SCSIAdapter",
     "/rows/0/1", "nvme", "driver|0|unknown", true},
    {"battery", "power_health", "battery", "battery|1|charging|83|-1|312|91", "/rows/0/1",
     "charging", "battery|0|unknown|-1|-1|-1|-1", true},
    {"thermal", "power_health", "thermal", "thermal|ok|acpitz|41.0", "/rows/0/1", "acpitz",
     "thermal|constrained|no_thermal_zones_exposed", true},
    {"smart", "disk_actions", "smart", "smart|PhysicalDrive0|Samsung|nvme|ssd|ok|5|100|-",
     "/rows/0/1", "Samsung",
     "smart|-|-|unknown|unknown|unsupported|-|-|drive health is not implemented", true},
    {"volumes", "disk_actions", "volumes", "volume|C:|C:/|PhysicalDrive0|NTFS|248158093312|-",
     "/rows/0/0", "C:", "volume|-|-|-|-|-|not implemented", true},
    // C2: services (the table's default device OS is linux), then the eight kinds served on the
    // Infrastructure:Read and UserManagement:Read pairs.
    {"services", "services", "list", "svc|sshd.service|running|OpenSSH server daemon", "/rows/0/2",
     "OpenSSH server daemon", "svc|__truncated__|-|512|-", false},
    {"users", "users", "logged_on", "user|alice|HOST-A|console|1", "/rows/0/0", "alice",
     "warning|no sessions", true},
    {"netconfig", "network_config", "ip_addresses", "ip|eth0|10.0.0.5|24|10.0.0.1", "/rows/0/1",
     "10.0.0.5", "warning|gateway unresolved", true},
    {"arp", "network_config", "arp", "arp|eth0|10.0.0.1|aa:bb:cc:dd:ee:ff|dynamic", "/rows/0/2",
     "aa:bb:cc:dd:ee:ff", "warning|arp row cap reached", true},
    {"dns_cache", "network_config", "dns_cache", "cache_entry|example.com|A|0|", "/rows/0/0",
     "example.com", "dns_cache|empty", true},
    {"listening", "network_diag", "listening", "listen|tcp|0.0.0.0|22|1234", "/rows/0/2", "22",
     "warning|nothing listening", true},
    {"connections", "network_diag", "connections", "conn|tcp|10.0.0.5|51234|93.184.216.34|443|4321",
     "/rows/0/3", "93.184.216.34", "warning|nothing established", true},
    {"adapters", "network_config", "adapters", "adapter|eth0|aa:bb:cc:dd:ee:ff|1000|up|ethernet", "/rows/0/0",
     "eth0", "adapter|No adapters found|-|0|unknown|-", false},
    {"wifi", "wifi", "connected", "connected|Home|-52|WPA2|AA:BB:CC:DD:EE:FF|Intel AX201", "/rows/0/0",
     "Home", "connected|none|Not connected|0|none|none", true},
};

// One answered read: the chunk rows (status 0) and the terminal row (status 1) for the command id
// the harness stub mints (`<plugin>-live`). A fresh harness (and, because a test case re-runs per
// DYNAMIC_SECTION, a fresh database) per call keeps one case from reading another's rows.
void store_live_answer(RestGsHarness& h, const std::string& plugin, const std::vector<std::string>& chunks,
                       int terminal_wire_status = 0) {
    for (const auto& c : chunks) {
        StoredResponse r;
        r.instruction_id = plugin + "-live";
        r.agent_id = "WS-1";
        r.status = 0;
        r.output = c;
        h.resp_store->store(r);
    }
    StoredResponse t;
    t.instruction_id = plugin + "-live";
    t.agent_id = "WS-1";
    t.status = 1;
    t.plugin_result_status = terminal_wire_status;
    h.resp_store->store(t);
}
} // namespace

TEST_CASE("REST dex/devices/{id}/live: every served kind but uptime and processes dispatches its own pair, "
          "audits its own verb and answers its own shape",
          "[pg][rest][dex][device][live][kinds]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    for (const auto& c : kLiveKindCases) {
        DYNAMIC_SECTION(c.kind) {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            store_live_answer(h, c.plugin, {c.normal});
            auto res = h.sink.Post(std::string("/api/v1/dex/devices/WS-1/live?kind=") + c.kind, "");
            REQUIRE(res);
            CHECK(res->status == 200);
            CHECK(h.last_live_plugin == c.plugin);
            CHECK(h.last_live_action == c.action);
            const auto j = nlohmann::json::parse(res->body);
            const auto& d = j["data"];
            CHECK(d["kind"] == c.kind);
            CHECK(d["count"] == 1);
            REQUIRE(d["notes"].is_array());
            CHECK(d["notes"].empty()); // a data row is not a note
            CHECK(d.at(nlohmann::json::json_pointer(c.cell_pointer)) == c.cell_value);
            if (std::string_view(c.kind) == "disk") {
                CHECK(d["filesystems"][0]["percent_used"] == 75);
            } else {
                CHECK(d["columns"].is_array());
                CHECK(d["rows"].size() == 1);
                CHECK(d["raw_rows"].empty());
            }
            bool audited = false;
            for (const auto& a : h.audit_log)
                if (a.action == std::string("device.live.") + c.kind && a.result == "requested" &&
                    a.target_id == "WS-1")
                    audited = true;
            CHECK(audited);
            CHECK(rest_live_count(h, c.kind, "ok") == 1.0);
        }
    }
}

TEST_CASE("REST dex/devices/{id}/live: an answer of a status line only is a 200 with the line as a note where "
          "no data row is normal, and a 502 device_error elsewhere",
          "[pg][rest][dex][device][live][kinds]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    for (const auto& c : kLiveKindCases) {
        DYNAMIC_SECTION(c.kind << (c.empty_is_normal ? " 200 count 0" : " 502 device_error")) {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            // The expected rule is the table's own flag, so a flipped flag fails here.
            CHECK(yuzu::server::live::resolve_rest_kind(c.kind)->empty_is_normal == c.empty_is_normal);
            store_live_answer(h, c.plugin, {std::string(c.status_only) + "\n"});
            auto res = h.sink.Post(std::string("/api/v1/dex/devices/WS-1/live?kind=") + c.kind, "");
            REQUIRE(res);
            const auto j = nlohmann::json::parse(res->body);
            if (c.empty_is_normal) {
                CHECK(res->status == 200);
                CHECK(j["data"]["count"] == 0);
                CHECK(j["data"]["rows"].empty());
                CHECK(j["data"]["notes"] == nlohmann::json::array({c.status_only}));
                CHECK(rest_live_count(h, c.kind, "ok") == 1.0);
            } else {
                CHECK(res->status == 502);
                CHECK(j["error"]["reason"] == "device_error");
                CHECK(j.contains("data") == false);
                CHECK(rest_live_count(h, c.kind, "device_error") == 1.0);
                CHECK(rest_live_count(h, c.kind, "ok") == 0.0);
            }
        }
    }
}

TEST_CASE("REST dex/devices/{id}/live: the driver list's own truncation marker is a note, and the list keeps "
          "its rows",
          "[pg][rest][dex][device][live][kinds]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    store_live_answer(h, "hardware",
                      {"driver|0|nvme|1.0|2024-01-01|MS|SCSIAdapter\ndriver|1|__truncated__||||\n"});
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=hw_drivers", "");
    REQUIRE(res);
    CHECK(res->status == 200);
    const auto d = nlohmann::json::parse(res->body)["data"];
    CHECK(d["count"] == 1);
    CHECK(d["rows"][0][1] == "nvme");
    CHECK(d["notes"] == nlohmann::json::array({"driver|1|__truncated__"}));
    // The marker means the list is incomplete; the REST body does not carry a `truncated` field, so
    // the note is how a caller learns it.
    CHECK_FALSE(d.contains("truncated"));
}

TEST_CASE("REST dex/devices/{id}/live: a generic answer of CRLF lines and invalid bytes renders valid JSON with "
          "no carriage return in any cell",
          "[pg][rest][dex][device][live][kinds]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    store_live_answer(h, "hardware",
                      {"disk|0|Bad\xff\xfe Name|10|ssd|nvme\r\ndisk|1|Second|20|hdd|sata\r\n"});
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=hw_disks", "");
    REQUIRE(res);
    CHECK(res->status == 200);
    nlohmann::json j;
    REQUIRE_NOTHROW(j = nlohmann::json::parse(res->body));
    const auto& d = j["data"];
    CHECK(d["count"] == 2);
    CHECK(d["rows"][1][1] == "Second");
    CHECK(d["rows"][1][4] == "sata"); // the CRLF terminator is not part of the last cell
    for (const auto& row : d["rows"])
        for (const auto& cell : row)
            CHECK(cell.get<std::string>().find('\r') == std::string::npos);
}

TEST_CASE("REST dex/devices/{id}/live: a generic answer spread over several stored rows is read whole and in order",
          "[pg][rest][dex][device][live][kinds]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    store_live_answer(h, "hardware",
                      {"disk|0|First|10|ssd|nvme\n", "disk|1|Second|20|ssd|sata\n",
                       "disk|2|Third|30|hdd|sata"});
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=hw_disks", "");
    REQUIRE(res);
    CHECK(res->status == 200);
    const auto d = nlohmann::json::parse(res->body)["data"];
    CHECK(d["count"] == 3);
    CHECK(d["rows"][0][1] == "First");
    CHECK(d["rows"][1][1] == "Second");
    CHECK(d["rows"][2][1] == "Third");
    CHECK(d["notes"].empty());
}

TEST_CASE("REST dex/devices/{id}/live: the 400 for an unknown kind lists exactly the served kinds",
          "[pg][rest][dex][device][live][kinds]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=bogus", "");
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(nlohmann::json::parse(res->body)["error"]["message"].get<std::string>() ==
          "unknown kind (expected " + yuzu::server::live::rest_kind_list("|") + ")");
    CHECK(nlohmann::json::parse(res->body)["error"]["message"].get<std::string>() ==
          "unknown kind (expected uptime|processes|process_tree|services|users|netconfig|arp|dns_cache|"
          "listening|connections|capture_sources|disk|hw_disks|hw_memory|hw_processors|hw_drivers|"
          "battery|thermal|smart|volumes|adapters|wifi)");
    CHECK(h.last_live_plugin.empty());
}

TEST_CASE("REST dex/devices/{id}/live: a status line is a note, an empty-is-normal kind answers 200 count 0, "
          "any other kind with no data row is 502 device_error",
          "[pg][rest][dex][device][live][kinds]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    StoredResponse r;
    r.instruction_id = "power_health-live";
    r.agent_id = "WS-1";
    r.status = 1;
    r.output = "thermal|unavailable|pdh_open_failed";
    h.resp_store->store(r);
    auto ok = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=thermal", "");
    REQUIRE(ok);
    CHECK(ok->status == 200);
    const auto j = nlohmann::json::parse(ok->body);
    CHECK(j["data"]["count"] == 0);
    CHECK(j["data"]["rows"].empty());
    CHECK(j["data"]["notes"] == nlohmann::json::array({"thermal|unavailable|pdh_open_failed"}));

    StoredResponse h2;
    h2.instruction_id = "hardware-live";
    h2.agent_id = "WS-1";
    h2.status = 1;
    h2.output = "cpu|0|unknown|0|0|0|-|-";
    h.resp_store->store(h2);
    auto bad = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=hw_processors", "");
    REQUIRE(bad);
    CHECK(bad->status == 502);
    CHECK(nlohmann::json::parse(bad->body)["error"]["reason"] == "device_error");
    CHECK(rest_live_count(h, "hw_processors", "device_error") == 1.0);
}

TEST_CASE("REST dex/devices/{id}/live: every answer carries the plugin's typed result_status, the worst over the rows read",
          "[pg][rest][dex][device][live][kinds][status]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    struct Case {
        const char* kind;
        const char* plugin;
        const char* output;
        int wire;
        const char* expected;
    };
    // The wire values are agent.proto PluginResultStatus: 1 ok, 2 unavailable, 3 permission_denied,
    // 4 constrained.
    const Case cases[] = {
        {"uptime", "os_info", "uptime_seconds|5", 1, "ok"},
        {"processes", "processes", "proc|1|init", 4, "constrained"},
        {"disk", "disk_space", "disk|/|10|5|50", 0, "undeclared"},
        {"battery", "power_health", "battery|0|unknown|-1|-1|-1|-1", 2, "unavailable"},
        {"thermal", "power_health", "thermal|unavailable|pdh_open_failed", 3, "permission_denied"},
        {"hw_drivers", "hardware", "driver|0|unknown||||", 2, "unavailable"},
        {"smart", "disk_actions", "smart|-|-|unknown|unknown|unsupported|-|-|x", 4, "constrained"},
        {"volumes", "disk_actions", "volume|C:|C:/|PhysicalDrive0|NTFS|1|-", 1, "ok"},
        {"hw_disks", "hardware", "disk|0|Samsung SSD 980|931|nvme|nvme", 0, "undeclared"},
        // C2: a Linux DNS cache that cannot be read is a 200 count 0 carrying `unavailable`, never a
        // clean empty answer (the sentinel is a note); a Wi-Fi state that could not be determined too.
        {"dns_cache", "network_config", "dns_cache|not_available|no systemd-resolved", 2, "unavailable"},
        {"wifi", "wifi",
         "connected|unknown|Wi-Fi connection state could not be determined (x)|0|none|none", 2,
         "unavailable"},
        {"listening", "network_diag", "listen|tcp|0.0.0.0|22|1234", 1, "ok"},
    };
    for (const auto& c : cases) {
        // A fresh harness and database per case: the dispatch stub mints `<plugin>-live`, so cases
        // that share a plugin would otherwise read each other's rows.
        DYNAMIC_SECTION(c.kind << " " << c.expected) {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            StoredResponse chunk;
            chunk.instruction_id = std::string(c.plugin) + "-live";
            chunk.agent_id = "WS-1";
            chunk.status = 0; // an untyped chunk row, then the typed terminal row
            chunk.output = c.output;
            h.resp_store->store(chunk);
            StoredResponse term;
            term.instruction_id = chunk.instruction_id;
            term.agent_id = "WS-1";
            term.status = 1;
            term.plugin_result_status = c.wire;
            h.resp_store->store(term);
            auto res = h.sink.Post(std::string("/api/v1/dex/devices/WS-1/live?kind=") + c.kind, "");
            REQUIRE(res);
            CHECK(res->status == 200);
            const auto d = nlohmann::json::parse(res->body)["data"];
            CHECK(d["kind"] == c.kind);
            CHECK(d["result_status"] == c.expected);
            // Position: second key of the body, straight after `kind`.
            CHECK(res->body.find(std::string(R"("data":{"kind":")") + c.kind + R"(","result_status":")") !=
                  std::string::npos);
            CHECK(rest_live_count(h, c.kind, "ok") == 1.0);
        }
    }
}

TEST_CASE("REST dex/devices/{id}/live: a kind where no data row is normal still answers 502 device_error "
          "when the device wrote no line at all, unless the kind's plugin writes none on an empty device",
          "[pg][rest][dex][device][live][kinds][status]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    struct Case {
        const char* kind;
        const char* plugin;
    };
    const Case cases[] = {{"hw_drivers", "hardware"}, {"battery", "power_health"},
                          {"thermal", "power_health"}, {"smart", "disk_actions"},
                          {"volumes", "disk_actions"}, {"wifi", "wifi"},
                          {"dns_cache", "network_config"}, {"adapters", "network_config"}};
    for (const auto& c : cases) {
        DYNAMIC_SECTION(c.kind) {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            StoredResponse term;
            term.instruction_id = std::string(c.plugin) + "-live";
            term.agent_id = "WS-1";
            term.status = 1; // a terminal success with no output rows
            term.plugin_result_status = 1;
            h.resp_store->store(term);
            auto res = h.sink.Post(std::string("/api/v1/dex/devices/WS-1/live?kind=") + c.kind, "");
            REQUIRE(res);
            CHECK(res->status == 502);
            const auto j = nlohmann::json::parse(res->body);
            CHECK(j["error"]["reason"] == "device_error");
            CHECK(j["error"]["message"].get<std::string>() == "the device returned no usable live data");
            CHECK(j.contains("data") == false);
            CHECK(rest_live_count(h, c.kind, "device_error") == 1.0);
            CHECK(rest_live_count(h, c.kind, "ok") == 0.0);
        }
    }
}

// C2 ruling 2: users, netconfig, arp, listening and connections write NO line on a device with nothing
// to report, so a terminal success with no output is a normal 200 count 0 there. The residual (a read
// that failed silently reads the same) is why `result_status` stays on the body.
TEST_CASE("REST dex/devices/{id}/live: a no-output kind answers 200 count 0 when the device wrote no line at all",
          "[pg][rest][dex][device][live][kinds][no_output]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    struct Case {
        const char* kind;
        const char* plugin;
    };
    const Case cases[] = {{"users", "users"},
                          {"netconfig", "network_config"},
                          {"arp", "network_config"},
                          {"listening", "network_diag"},
                          {"connections", "network_diag"}};
    for (const auto& c : cases) {
        DYNAMIC_SECTION(c.kind) {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            CHECK(yuzu::server::live::resolve_rest_kind(c.kind)->no_output_is_normal);
            StoredResponse term;
            term.instruction_id = std::string(c.plugin) + "-live";
            term.agent_id = "WS-1";
            term.status = 1;
            term.plugin_result_status = 1;
            h.resp_store->store(term);
            auto res = h.sink.Post(std::string("/api/v1/dex/devices/WS-1/live?kind=") + c.kind, "");
            REQUIRE(res);
            CHECK(res->status == 200);
            const auto d = nlohmann::json::parse(res->body)["data"];
            CHECK(d["kind"] == c.kind);
            CHECK(d["count"] == 0);
            CHECK(d["rows"].empty());
            CHECK(d["notes"].empty());
            CHECK(d["result_status"] == "ok");
            CHECK(rest_live_count(h, c.kind, "ok") == 1.0);
            CHECK(rest_live_count(h, c.kind, "device_error") == 0.0);
        }
    }
}

TEST_CASE("REST dex/devices/{id}/live: a generic answer past the parser bound is refused 502 output_too_large, never a 200 cut short",
          "[pg][rest][dex][device][live][kinds]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    StoredResponse r;
    r.instruction_id = "power_health-live";
    r.agent_id = "WS-1";
    r.status = 1;
    for (std::size_t i = 0; i < yuzu::server::live::kMaxLiveRows + 1; ++i)
        r.output += "battery|1|ok|1|-1|-1|-1\n";
    h.resp_store->store(r);
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=battery", "");
    REQUIRE(res);
    CHECK(res->status == 502);
    CHECK(nlohmann::json::parse(res->body)["error"]["reason"] == "output_too_large");
}

TEST_CASE("REST dex/devices/{id}/live: a flood of non-data lines past the parser bound is 502 output_too_large, for the bespoke kinds and a generic kind",
          "[pg][rest][dex][device][live][kinds]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    const struct {
        const char* kind;
        const char* instruction;
        const char* valid; // one valid data row
        const char* body_key; // a key the 200 body would carry
    } cases[] = {{"processes", "processes-live", "proc|1|p\n", "\"processes\""},
                 {"uptime", "os_info-live", "uptime_display|1d\n", "\"uptime_display\""},
                 {"disk", "disk_space-live", "disk|/|10|5|50\n", "\"filesystems\""},
                 {"battery", "power_health-live", "battery|1|ok|50|-1|-1|-1\n", "\"columns\""}};
    for (const auto& c : cases) {
        DYNAMIC_SECTION(c.kind) {
            RestGsHarness h(true, true, true, true, &pool);
            StoredResponse r;
            r.instruction_id = c.instruction;
            r.agent_id = "WS-1";
            r.status = 1;
            for (std::size_t i = 0; i < yuzu::server::live::kMaxLiveRows + 3; ++i)
                r.output += "z\n";
            r.output += c.valid;
            h.resp_store->store(r);
            auto res = h.sink.Post(std::string("/api/v1/dex/devices/WS-1/live?kind=") + c.kind, "");
            REQUIRE(res);
            CHECK(res->status == 502);
            CHECK(nlohmann::json::parse(res->body)["error"]["reason"] == "output_too_large");
            CHECK(res->body.find(c.body_key) == std::string::npos);
        }
    }
}

TEST_CASE("REST dex/devices/{id}/live: offline device (sent=0) → 503, audited requested",
          "[pg][rest][dex][device][live]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    h.live_sent = 0; // dispatch reaches no connected agent
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
    REQUIRE(res);
    CHECK(res->status == 503);
    // #1549: the audit fires "requested" BEFORE dispatch — the works-council event
    // is the operator's request, recorded regardless of whether an agent was reached
    // (the 503 carries the no-agent outcome). The dispatch still happened (audit
    // persisted), so the evidence row exists.
    bool audited = false;
    for (const auto& a : h.audit_log)
        if (a.action == "device.live.uptime" && a.result == "requested")
            audited = true;
    CHECK(audited);
}

TEST_CASE("REST dex/devices/{id}/live: unknown kind → 400, no dispatch",
          "[pg][rest][dex][device][live]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=bogus", "");
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(h.last_live_plugin.empty()); // never dispatched
    // The metric label is the closed set: an unresolved kind is counted as `unknown`, never as
    // the caller's own text (one series per distinct string a caller sends).
    CHECK(rest_live_count(h, "unknown", "bad_kind") == 1.0);
    CHECK(rest_live_count(h, "bogus", "bad_kind") == 0.0);
}

// A device id the floor refuses (control byte or over 256 bytes) is counted `bad_device_id` under
// the kind the call asked for, never as `internal` (the word for an unexpected exception), and
// before the scoped gate, any audit row or any dispatch.
TEST_CASE("REST dex/devices/{id}/live: an unsafe device id is counted bad_device_id, not internal",
          "[pg][rest][dex][device][live]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    auto res = h.sink.Post("/api/v1/dex/devices/dev\nA/live?kind=uptime", "");
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(h.last_live_plugin.empty());
    CHECK(h.audit_log.empty());
    CHECK(rest_live_count(h, "uptime", "bad_device_id") == 1.0);
    CHECK(rest_live_count(h, "uptime", "internal") == 0.0);
    auto res2 = h.sink.Post("/api/v1/dex/devices/dev\nA/live?kind=bogus", "");
    REQUIRE(res2);
    CHECK(res2->status == 400);
    CHECK(rest_live_count(h, "unknown", "bad_device_id") == 1.0); // a text that is none of the 22 kind names is `unknown`
    // The over-long arm (257 bytes) is counted the same way, and the scoped gate was never asked.
    auto res3 = h.sink.Post("/api/v1/dex/devices/" + std::string(257, 'a') + "/live?kind=processes", "");
    REQUIRE(res3);
    CHECK(res3->status == 400);
    CHECK(rest_live_count(h, "processes", "bad_device_id") == 1.0);
    CHECK(h.last_scoped_agent_id.empty());
    CHECK(h.last_live_plugin.empty());
}

// QE-1: an unknown kind is refused with a 400, no dispatch and no audit row, and counted under the
// `unknown` kind label, never under the raw text. (Every one of the 22 kinds of the table is served
// now, so there is no dashboard-only row left to prove the resolver is `resolve_rest_kind`; the
// table-wide pins in test_live_model.cpp are what would catch a kind that should not be served.)
// The route is POST only (it dispatches a command).
TEST_CASE("REST dex/devices/{id}/live: an unknown kind → 400, no dispatch, counted `unknown`",
          "[pg][rest][dex][device][live]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    for (const char* kind : {"bogus", "Process_Tree", "process_tree/", ""}) {
        CAPTURE(kind);
        auto res = h.sink.Post(std::string("/api/v1/dex/devices/WS-1/live?kind=") + kind, "");
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(h.last_live_plugin.empty()); // never dispatched
    }
    CHECK(rest_live_count(h, "unknown", "bad_kind") == 4.0);
    CHECK(rest_live_count(h, "process_tree", "bad_kind") == 0.0);
    // Nothing was audited for a refused kind (no audit row without a dispatchable kind).
    for (const auto& a : h.audit_log)
        CHECK(a.action.rfind("device.live.", 0) != 0);
}

TEST_CASE("REST dex/devices/{id}/live: out-of-scope device → 403, no dispatch",
          "[pg][rest][dex][device][live][scope]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    h.deny_scoped_agent = "WS-9";
    auto res = h.sink.Post("/api/v1/dex/devices/WS-9/live?kind=uptime", "");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.last_live_plugin.empty()); // gate denied before any dispatch
}

// ── Governance hardening-round coverage (R1) ──────────────────────────────

namespace {
// StoredResponse::status mirrors CommandResponse::Status; name the values the /live
// poll branches on so a proto enum shuffle breaks these tests loudly (quality S4).
constexpr int kStatusPending = 0;
constexpr int kStatusSuccess = 1;
constexpr int kStatusFailure = 2;
constexpr int kStatusFatal = 3;

// Exception-safe save/restore for a process-global test-seam atomic: restores in the
// dtor so a throwing REQUIRE between mutate and restore can't poison later tests
// (quality S1 / cpp-safety SHOULD).
struct AtomicSave {
    std::atomic<int>& ref;
    int saved;
    explicit AtomicSave(std::atomic<int>& a) : ref(a), saved(a.load()) {}
    ~AtomicSave() { ref.store(saved); }
    AtomicSave(const AtomicSave&) = delete;
    AtomicSave& operator=(const AtomicSave&) = delete;
};

} // namespace


TEST_CASE("REST dex/devices/{id}: off-enum window → 400, no audit, no data",
          "[pg][rest][dex][device]") {
    RestGsHarness h;
    h.seed_obs("o1", "WS-1", "process.crashed", "chrome.exe", "windows", "2026-06-10T10:00:00Z");
    auto res = h.sink.Get("/api/v1/dex/devices/WS-1?window=banana");
    REQUIRE(res);
    CHECK(res->status == 400);          // not a silent default to 7d
    CHECK(h.audit_log.empty());         // validated before any audit emission
}

TEST_CASE("REST dex/devices/{id}/live: terminal failure WINS over a partial-output row → 502",
          "[pg][rest][dex][device][live]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    // A single frame that carries BOTH partial output AND a failure status — the
    // pre-fix poll returned 200 with the partial data (UP-4). Failure must 502.
    StoredResponse r;
    r.instruction_id = "os_info-live";
    r.agent_id = "WS-1";
    r.status = kStatusFailure;
    r.output = "uptime_display|2d 2h"; // partial output present alongside the failure
    r.error_detail = "agent aborted";
    h.resp_store->store(r);
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
    REQUIRE(res);
    CHECK(res->status == 502);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["code"].get<int>() == 502);
    CHECK(j["error"]["message"].get<std::string>().find("device query failed") != std::string::npos);
}

TEST_CASE("REST dex/devices/{id}/live: device error| output → 502",
          "[pg][rest][dex][device][live]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    StoredResponse r;
    r.instruction_id = "os_info-live";
    r.agent_id = "WS-1";
    r.status = kStatusSuccess;
    r.output = "error|disk subsystem offline";
    h.resp_store->store(r);
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
    REQUIRE(res);
    CHECK(res->status == 502);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["code"].get<int>() == 502);
    CHECK(j["error"]["message"].get<std::string>().find("device reported an error") !=
          std::string::npos);
}

TEST_CASE("REST dex/devices/{id}/live: terminal failure, no output → 502",
          "[pg][rest][dex][device][live]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    StoredResponse r;
    r.instruction_id = "os_info-live";
    r.agent_id = "WS-1";
    r.status = kStatusFatal; // FAILURE, no output
    r.error_detail = "plugin crashed";
    h.resp_store->store(r);
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
    REQUIRE(res);
    CHECK(res->status == 502);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["code"].get<int>() == 502);
}

TEST_CASE("REST dex/devices/{id}/live: success terminal, no output → 502 device_error (UP-9), "
          "never a 200 and never a 504",
          "[pg][rest][dex][device][live]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    StoredResponse r;
    r.instruction_id = "processes-live";
    r.agent_id = "WS-1";
    r.status = kStatusSuccess; // no output rows
    h.resp_store->store(r);
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=processes", "");
    REQUIRE(res);
    // A device that finished and said nothing did not answer the question: not a success.
    CHECK(res->status == 502);
    const auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["message"].get<std::string>() == "the device returned no usable live data");
    CHECK(j["error"]["reason"].get<std::string>() == "device_error");
    CHECK(j.contains("data") == false);
    CHECK(rest_live_count(h, "processes", "device_error") == 1.0);
    CHECK(rest_live_count(h, "processes", "ok") == 0.0);
}

TEST_CASE("REST dex/devices/{id}/live: agent never responds → 504",
          "[pg][rest][dex][device][live]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    AtomicSave mp_save{yuzu::server::detail::live_poll_max_polls()};
    AtomicSave iv_save{yuzu::server::detail::live_poll_interval_ms()};
    yuzu::server::detail::live_poll_max_polls().store(2);
    yuzu::server::detail::live_poll_interval_ms().store(1); // ~2ms not ~20s; no row inserted
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
    REQUIRE(res);
    CHECK(res->status == 504);
}

TEST_CASE("REST dex/devices/{id}/live: GET is not routed (POST-only side effect)",
          "[pg][rest][dex][device][live]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    // The endpoint is POST-only (it dispatches a command). A GET must NOT reach the
    // handler — the TestRouteSink returns nullptr when no route matches the method,
    // mirroring httplib's 404. Locks the GET->POST migration (architect B1).
    auto res = h.sink.Get("/api/v1/dex/devices/WS-1/live?kind=uptime");
    CHECK(res == nullptr);
    CHECK(h.last_live_plugin.empty()); // never dispatched
}

TEST_CASE("REST dex/devices/{id}/live: emits the {surface, kind, outcome} counter and the in-flight "
          "gauge",
          "[pg][rest][dex][device][live][metrics]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    StoredResponse r;
    r.instruction_id = "os_info-live";
    r.agent_id = "WS-1";
    r.status = kStatusSuccess;
    r.output = "uptime_display|1d";
    h.resp_store->store(r);

    // The gauge reads the live_read surface of the budget WHILE the request holds its lease: the
    // `requested` audit write happens inside the lease, so sample it there.
    double gauge_during = -1.0;
    std::size_t budget_during = 99;
    h.on_audit = [&](const std::string& result) {
        if (result == "requested") {
            gauge_during = h.metrics.gauge("yuzu_server_live_in_flight").value();
            budget_during =
                h.live_budget.active_for_surface(yuzu::server::detail::SseSurface::kLiveRead);
        }
    };
    auto ok = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
    REQUIRE(ok);
    CHECK(ok->status == 200);
    // One uptime/ok counted; the in-flight gauge was 1 inside the call and returns to 0 after it.
    CHECK(rest_live_count(h, "uptime", "ok") == 1.0);
    CHECK(budget_during == 1);
    CHECK(gauge_during == 1.0);
    CHECK(h.metrics.gauge("yuzu_server_live_in_flight").value() == 0.0);
    CHECK(h.live_budget.active() == 0);
}

// SRE-1: the counter's closed label set (2 surfaces x 23 kind labels x every outcome) is pre-seeded at 0
// when the routes register, and the gauge exists at 0, so an `increase()` or `absent()` rule sees
// the series before the first read. Nothing has been requested here.
TEST_CASE("REST dex/devices/{id}/live: every {surface, kind, outcome} series and the in-flight gauge "
          "exist at 0 from registration",
          "[pg][rest][dex][device][live][metrics]") {
    RestGsHarness h;
    const std::string text = h.metrics.serialize();
    std::size_t series = 0;
    for (std::size_t at = text.find("\nyuzu_server_live_requests_total{"); at != std::string::npos;
         at = text.find("\nyuzu_server_live_requests_total{", at + 1))
        ++series;
    constexpr std::size_t kExpected = yuzu::server::live::kAllLiveSurfaces.size() *
                                      yuzu::server::live::kAllKindLabels.size() *
                                      yuzu::server::live::kAllLiveOutcomes.size();
    static_assert(kExpected == 2 * 23 * 34, "the closed set the docs state");
    CHECK(series == kExpected);
    // Every outcome token, both surfaces, every kind label, each at exactly 0.
    for (const auto surface : yuzu::server::live::kAllLiveSurfaces)
        for (const auto kind : yuzu::server::live::kAllKindLabels)
            for (const auto o : yuzu::server::live::kAllLiveOutcomes) {
                // Labels render in the order the handlers add them: surface, kind, outcome.
                const std::string line =
                    std::string("yuzu_server_live_requests_total{surface=\"") +
                    std::string(yuzu::server::live::to_token(surface)) + "\",kind=\"" +
                    std::string(kind) + "\",outcome=\"" +
                    std::string(yuzu::server::live::to_token(o)) + "\"} 0\n";
                INFO(line);
                CHECK(text.find(line) != std::string::npos);
            }
    CHECK(text.find("\nyuzu_server_live_in_flight 0") != std::string::npos);
    CHECK(text.find("yuzu_server_live_inflight") == std::string::npos); // the old name is gone
    // #9221: the two live-card counters, every closed-set label value at 0 and nothing else.
    const auto series_count = [&](const std::string& name) {
        std::size_t n = 0;
        for (std::size_t at = text.find("\n" + name + "{"); at != std::string::npos;
             at = text.find("\n" + name + "{", at + 1))
            ++n;
        return n;
    };
    CHECK(series_count("yuzu_server_live_ceiling_no_verdict_total") == 3);
    for (const char* surface : {"dashboard", "rest", "mcp"})
        CHECK(text.find(std::string("yuzu_server_live_ceiling_no_verdict_total{surface=\"") +
                        surface + "\"} 0\n") != std::string::npos);
    CHECK(series_count("yuzu_server_live_result_record_lookup_degraded_total") == 4);
    for (const char* reason : {"pool_exhausted", "query_failed", "tracker_unavailable", "other"})
        CHECK(text.find(std::string("yuzu_server_live_result_record_lookup_degraded_total{reason=\"") +
                        reason + "\"} 0\n") != std::string::npos);
    // #9163: the second degraded-record counter (the Echo tree / hardware CI polls), every
    // {surface, reason} of its closed sets at 0 and nothing else.
    CHECK(series_count("yuzu_server_poll_record_lookup_degraded_total") ==
          yuzu::server::live::kPollRecordDegradeSurfaces.size() *
              yuzu::server::live::kRecordLookupDegradeReasons.size());
    for (const auto surface : yuzu::server::live::kPollRecordDegradeSurfaces)
        for (const auto reason : yuzu::server::live::kRecordLookupDegradeReasons)
            CHECK(text.find("yuzu_server_poll_record_lookup_degraded_total{surface=\"" +
                            std::string(surface) + "\",reason=\"" + std::string(reason) +
                            "\"} 0\n") != std::string::npos);
}

// ── #1549 review hardening: audit-on-open fail-closed, A4 denials, headers ──

TEST_CASE("REST dex/devices/{id}: audit persistence failure → 503, no PII served, Sec-Audit-Failed",
          "[pg][rest][dex][device][audit]") {
    RestGsHarness h;
    h.seed_obs("o1", "WS-1", "process.crashed", "chrome.exe", "windows", "2026-06-10T10:00:00Z");
    h.audit_succeeds = false; // the audit row cannot persist (DB locked/full/corrupt)
    auto res = h.sink.Get("/api/v1/dex/devices/WS-1?window=all");
    REQUIRE(res);
    // FAIL-CLOSED: behavioral PII must not be served when the evidence row is known
    // to have been lost (SOC 2 CC7.2 / works-council).
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    CHECK_FALSE(res->get_header_value("X-Correlation-Id").empty()); // echoed on the error path too
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["code"].get<int>() == 503);
    // No device data leaked onto the body — assert the structural keys AND the actual
    // seeded PII content (an app-identity leak under a different key would harm the
    // works-council/SOC 2 evidence review).
    CHECK(res->body.find("\"signals\"") == std::string::npos);
    CHECK(res->body.find("\"score\"") == std::string::npos);
    CHECK(res->body.find("chrome.exe") == std::string::npos);
}

TEST_CASE("REST dex/devices/{id}: success echoes X-Correlation-Id header",
          "[pg][rest][dex][device][a3]") {
    RestGsHarness h;
    h.seed_obs("o1", "WS-1", "process.crashed", "chrome.exe", "windows", "2026-06-10T10:00:00Z");
    auto res = h.sink.Get("/api/v1/dex/devices/WS-1?window=all");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK_FALSE(res->get_header_value("X-Correlation-Id").empty());
}

// ── Slice-2 DEX app-perf read surface: route-level control flow ──────────────
// Model math (test_dex_app_perf_model.cpp) + the group SQL (test_app_perf_group_
// reader.cpp) are covered separately; these pin the HANDLER control flow the
// dex-perf family already tests — the gate, the provider-absent degrade, the
// required-param 400s, and the security-relevant device audit-fail-closed.

TEST_CASE("REST dex/perf/apps: provider absent → 503 + A4 correlation id",
          "[pg][rest][dex][app_perf][route]") {
    RestGsHarness h(/*live_deps=*/true, /*wire_scoped_perm=*/true, /*wire_app_perf=*/false);
    auto res = h.sink.Get("/api/v1/dex/perf/apps");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK_FALSE(res->get_header_value("X-Correlation-Id").empty());
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["code"].get<int>() == 503);
    CHECK_FALSE(j["error"]["correlation_id"].get<std::string>().empty());
}

TEST_CASE("REST dex/perf/app: missing app → 400; provider absent → 503; present → 200",
          "[pg][rest][dex][app_perf][route]") {
    SECTION("missing required app → 400") {
        RestGsHarness h;
        auto res = h.sink.Get("/api/v1/dex/perf/app");
        REQUIRE(res);
        CHECK(res->status == 400);
    }
    SECTION("provider absent → 503") {
        RestGsHarness h(true, true, false);
        auto res = h.sink.Get("/api/v1/dex/perf/app?app=chrome.exe");
        REQUIRE(res);
        CHECK(res->status == 503);
    }
    SECTION("present provider, valid app → 200 with the app echoed") {
        RestGsHarness h;
        auto res = h.sink.Get("/api/v1/dex/perf/app?app=chrome.exe");
        REQUIRE(res);
        CHECK(res->status == 200);
        auto j = nlohmann::json::parse(res->body);
        CHECK(j["data"]["app"].get<std::string>() == "chrome.exe");
        CHECK(j["data"]["points"].is_array());
        // The additive per-version join: present and empty with no points, the
        // window and exposure basis echoed, nothing counted as a failure.
        CHECK(j["data"]["versions"].is_array());
        CHECK(j["data"]["versions"].empty());
        CHECK(j["data"]["versions_truncated"] == false);
        CHECK(j["data"]["failure_window_days"] == 30);
        CHECK(j["data"]["exposure_basis"].get<std::string>() == "resource_significant");
        CHECK(j["data"]["stat_failures"] == 0);
    }
    SECTION("two versions: points unchanged, versions[] joined with the failure rows") {
        // The exact pre-change bytes of app, version and points[] for the fixture below.
        const std::string kGoldenPrefix =
            R"("app":"chrome.exe","version":"","points":[)"
            R"({"version":"124.0.0.0","day":1700000000,"device_count":12,"suppressed":false,)"
            R"("cpu_mean":5.00,"cpu_max":9.00,"cpu_p50":null,"cpu_p95":null,"ws_mean":100,)"
            R"("ws_max":200,"ws_p50":null,"ws_p95":null,"hist_stale":false},)"
            R"({"version":"125.0.0.0","day":1700000000,"device_count":15,"suppressed":false,)"
            R"("cpu_mean":5.00,"cpu_max":9.00,"cpu_p50":null,"cpu_p95":null,"ws_mean":100,)"
            R"("ws_max":200,"ws_p50":null,"ws_p95":null,"hist_stale":false}])";
        RestGsHarness h;
        auto mk = [](const char* v, std::int64_t devices) {
            yuzu::server::AppPerfFleetRow r;
            r.app_name = "chrome.exe";
            r.version = v;
            r.day = 1'700'000'000;
            r.device_count = devices;
            r.cpu_sum = 5.0 * static_cast<double>(devices);
            r.cpu_max = 9.0;
            r.ws_sum = 100 * devices;
            r.ws_max = 200;
            r.hist_version = yuzu::server::kAppPerfHistVersion;
            r.cpu_hist.assign(yuzu::server::app_perf_cpu_buckets().size() + 1, 0);
            r.ws_hist.assign(yuzu::server::app_perf_ws_buckets().size() + 1, 0);
            return r;
        };
        h.fleet_rows_ = {mk("124.0.0.0", 12), mk("125.0.0.0", 15)};
        yuzu::server::AppPerfVersionFailureRow f124;
        f124.version = "124.0.0.0";
        f124.exposure_devices = 9; // under the old device floor: published all the same
        f124.crashes = 7;
        f124.hangs = 1;
        f124.affected_devices = 5;
        f124.exposed_crashes = 4;
        f124.exposed_hangs = 1;
        yuzu::server::AppPerfVersionFailureRow f125;
        f125.version = "125.0.0.0";
        f125.exposure_devices = 15;
        f125.crashes = 10;
        f125.hangs = 2;
        f125.affected_devices = 14;
        f125.exposed_crashes = 10;
        f125.exposed_hangs = 2;
        h.failure_rows_ = {f124, f125};
        auto res = h.sink.Get("/api/v1/dex/perf/app?app=chrome.exe");
        REQUIRE(res);
        CHECK(res->status == 200);
        auto j = nlohmann::json::parse(res->body);
        // points[] keeps its existing shape and its two-decimal means.
        // The bytes ahead of versions[] are the unchanged fleet-trend body: app, version
        // and the points, with two-decimal means.
        {
            const auto from = res->body.find("\"app\":");
            const auto to = res->body.find(",\"versions\":");
            REQUIRE(from != std::string::npos);
            REQUIRE(to != std::string::npos);
            CHECK(res->body.substr(from, to - from) == kGoldenPrefix);
        }
        REQUIRE(j["data"]["points"].size() == 2);
        CHECK(j["data"]["points"][0]["version"].get<std::string>() == "124.0.0.0");
        CHECK(j["data"]["points"][0]["device_count"] == 12);
        CHECK(j["data"]["points"][0]["cpu_mean"].get<double>() == 5.0);
        REQUIRE(j["data"]["versions"].size() == 2);
        const auto& v125 = j["data"]["versions"][0];
        CHECK(v125["version"].get<std::string>() == "125.0.0.0");
        CHECK(v125["previous_version"].get<std::string>() == "124.0.0.0");
        CHECK_FALSE(v125.contains("below_floor"));
        CHECK_FALSE(v125.contains("exposure_below_floor"));
        CHECK(v125["crashes"] == 10);
        CHECK(v125["exposure_devices"] == 15);
        CHECK(v125["failure_rate"]["estimate"].get<double>() == Catch::Approx(0.8));
        // (12/15) / (5/9): the 9-device arm is published, not withheld.
        CHECK(v125["failure_rate_ratio"]["estimate"].get<double>() == Catch::Approx(1.44));
        CHECK(v125["failure_rate_ratio"]["unbounded"] == false);
        const auto& v124 = j["data"]["versions"][1];
        CHECK_FALSE(v124.contains("below_floor"));
        CHECK(v124["affected_devices"] == 5);
        CHECK(v124["crashes"] == 7);
        CHECK(v124["hangs"] == 1); // one hanging device, still published
        CHECK(v124["exposure_devices"] == 9);
        CHECK(v124["exposed_crashes"] == 4);
        CHECK(v124["exposed_hangs"] == 1);
        CHECK(v124["failure_rate"]["estimate"].get<double>() == Catch::Approx(5.0 / 9.0));
        CHECK(v124["previous_version"].is_null());
        CHECK(v124["failure_rate_ratio"].is_null());
    }
    SECTION("failure read degraded → 503 with the A4 envelope, never a 200 without versions") {
        RestGsHarness h;
        h.failures_degraded_ = true;
        auto res = h.sink.Get("/api/v1/dex/perf/app?app=chrome.exe");
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK_FALSE(res->get_header_value("X-Correlation-Id").empty());
        auto j = nlohmann::json::parse(res->body);
        CHECK(j["error"]["code"].get<int>() == 503);
    }
    SECTION("three-device fleet point serializes published at the one-device floor") {
        // The fleet path floors through the ONE constant, which is one device
        // (maintainer ruling 2026-10-14): a three-device point carries its exact
        // stats with suppressed=false (it was suppressed at the old floor of 10).
        RestGsHarness h;
        yuzu::server::AppPerfFleetRow r;
        r.app_name = "niche.exe";
        r.version = "1.0";
        r.day = 1'700'000'000;
        r.device_count = 3; // >= kDexCohortFloor (1)
        r.cpu_sum = 30.0;
        r.cpu_max = 10.0;
        r.ws_sum = 300;
        r.ws_max = 100;
        r.hist_version = yuzu::server::kAppPerfHistVersion;
        r.cpu_hist.assign(yuzu::server::app_perf_cpu_buckets().size() + 1, 0);
        r.ws_hist.assign(yuzu::server::app_perf_ws_buckets().size() + 1, 0);
        h.fleet_rows_ = {r};
        auto res = h.sink.Get("/api/v1/dex/perf/app?app=niche.exe");
        REQUIRE(res);
        CHECK(res->status == 200);
        auto j = nlohmann::json::parse(res->body);
        REQUIRE(j["data"]["points"].size() == 1);
        const auto& pt = j["data"]["points"][0];
        CHECK(pt["suppressed"] == false);
        CHECK(pt["device_count"] == 3);
        REQUIRE(pt.contains("cpu_mean"));
        CHECK(pt["cpu_mean"].get<double>() == Catch::Approx(10.0)); // 30.0 / 3
    }
}

// ── CRITICAL finding, this branch's own governance review (PR #3156, while
// re-verifying the external review's separate findings on this same file):
// /dex/perf/group and /dex/perf/compare gated only on the GLOBAL perm_fn -
// their own comments
// reasoned about RBAC management-group-scoped grants (a different axis) and
// never considered a service-scoped API token, which holds a GLOBAL
// GuaranteedState:Read via ITServiceOwner and so could supply any group_id/
// group, including one outside its own service. ──────────────────────────

TEST_CASE("REST dex/perf/group: service-scoped token → 403, denial audited",
          "[pg][rest][dex][app_perf][rbac]") {
    RestGsHarness h;
    h.session_token_scope_service = "printers";
    auto res = h.sink.Get("/api/v1/dex/perf/group?group_id=g1&app=chrome.exe");
    REQUIRE(res);
    CHECK(res->status == 403);
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == "dex.perf.group.view");
    CHECK(h.audit_log[0].result == "denied");
    CHECK(h.audit_log[0].target_type == "GuaranteedState");
}

TEST_CASE("REST dex/perf/group: ordinary session still reaches the route",
          "[pg][rest][dex][app_perf]") {
    RestGsHarness h;
    auto res = h.sink.Get("/api/v1/dex/perf/group?group_id=g1&app=chrome.exe");
    REQUIRE(res);
    CHECK(res->status != 403);
}

TEST_CASE("REST dex/perf/tag: service-scoped token → 403, denial audited",
          "[pg][rest][dex][app_perf][rbac]") {
    RestGsHarness h;
    h.session_token_scope_service = "printers";
    auto res = h.sink.Get("/api/v1/dex/perf/tag?value=Latitude+5420&app=chrome.exe");
    REQUIRE(res);
    CHECK(res->status == 403);
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == "dex.perf.tag.view");
    CHECK(h.audit_log[0].result == "denied");
    CHECK(h.audit_log[0].target_type == "GuaranteedState");
}

TEST_CASE("REST dex/perf/tag: ordinary session still reaches the route",
          "[pg][rest][dex][app_perf]") {
    RestGsHarness h;
    auto res = h.sink.Get("/api/v1/dex/perf/tag?value=Latitude+5420&app=chrome.exe");
    REQUIRE(res);
    CHECK(res->status != 403);
}

TEST_CASE("REST dex/perf/tag: missing params, invalid key, provider absent, floor "
          "echoed, key defaults to model",
          "[pg][rest][dex][app_perf][route]") {
    SECTION("missing value → 400") {
        RestGsHarness h;
        auto res = h.sink.Get("/api/v1/dex/perf/tag?app=chrome.exe");
        REQUIRE(res);
        CHECK(res->status == 400);
    }
    SECTION("missing app → 400") {
        RestGsHarness h;
        auto res = h.sink.Get("/api/v1/dex/perf/tag?value=Latitude+5420");
        REQUIRE(res);
        CHECK(res->status == 400);
    }
    SECTION("invalid key → 400") {
        RestGsHarness h;
        auto res =
            h.sink.Get("/api/v1/dex/perf/tag?key=bad%20key%21&value=x&app=chrome.exe");
        REQUIRE(res);
        CHECK(res->status == 400);
    }
    SECTION("present-but-empty value → 400, not treated as 'every value' (sec-M1)") {
        RestGsHarness h;
        auto res = h.sink.Get("/api/v1/dex/perf/tag?value=&app=chrome.exe");
        REQUIRE(res);
        CHECK(res->status == 400);
    }
    SECTION("present-but-empty key → 400, not silently defaulted (sec-M1)") {
        RestGsHarness h;
        auto res = h.sink.Get("/api/v1/dex/perf/tag?key=&value=Latitude+5420&app=chrome.exe");
        REQUIRE(res);
        CHECK(res->status == 400);
    }
    SECTION("provider absent → 503") {
        RestGsHarness h(true, true, false);
        auto res = h.sink.Get("/api/v1/dex/perf/tag?value=Latitude+5420&app=chrome.exe");
        REQUIRE(res);
        CHECK(res->status == 503);
    }
    SECTION("present provider, key omitted → 200, floor echoed, key defaults to model") {
        RestGsHarness h;
        auto res = h.sink.Get("/api/v1/dex/perf/tag?value=Latitude+5420&app=chrome.exe");
        REQUIRE(res);
        CHECK(res->status == 200);
        auto j = nlohmann::json::parse(res->body);
        // The one-device floor as a literal: deliberately not kDexCohortFloor, so a
        // constant change breaks this wire pin.
        CHECK(j["data"]["floor"].get<int64_t>() == 1);
        CHECK(j["data"]["key"].get<std::string>() == "model");
        CHECK(j["data"]["value"].get<std::string>() == "Latitude 5420");
    }
    SECTION("sub-floor tag-cohort point serializes suppressed, stats omitted") {
        // Same wiring (app_perf_group_trend) and same floor as the fleet/group
        // routes' own sub-floor tests — this proves the ROUTE composes it
        // correctly for a tag-value cohort, not just that the shared model
        // function floors correctly in isolation (already covered at
        // test_dex_app_perf_model.cpp's "app_perf_group_trend: sub-floor points
        // suppress stats, keep device_count").
        RestGsHarness h;
        yuzu::server::AppPerfFleetRow r;
        r.app_name = "niche.exe";
        r.version = "1.0";
        r.day = 1'700'000'000;
        r.device_count = 3; // >= kDexCohortFloor (1); was sub-floor at 10
        r.cpu_sum = 30.0;
        r.cpu_max = 10.0;
        r.ws_sum = 300;
        r.ws_max = 100;
        r.hist_version = yuzu::server::kAppPerfHistVersion;
        r.cpu_hist.assign(yuzu::server::app_perf_cpu_buckets().size() + 1, 0);
        r.ws_hist.assign(yuzu::server::app_perf_ws_buckets().size() + 1, 0);
        h.tag_cohort_rows_ = {r};
        auto res =
            h.sink.Get("/api/v1/dex/perf/tag?value=RareModel&app=niche.exe");
        REQUIRE(res);
        CHECK(res->status == 200);
        auto j = nlohmann::json::parse(res->body);
        REQUIRE(j["data"]["points"].size() == 1);
        const auto& pt = j["data"]["points"][0];
        CHECK(pt["suppressed"] == false);
        CHECK(pt["device_count"] == 3);
        REQUIRE(pt.contains("cpu_mean"));
        CHECK(pt["cpu_mean"].get<double>() == Catch::Approx(10.0));
    }
}

TEST_CASE("REST dex/perf/compare: service-scoped token → 403, denied under the "
          "existing dex.app_perf.compare verb",
          "[pg][rest][dex][app_perf][rbac]") {
    RestGsHarness h;
    h.session_token_scope_service = "printers";
    auto res = h.sink.Get(
        "/api/v1/dex/perf/compare?app=AcmeVPN.exe&group=g1&baseline=4.2.0.0&candidate=4.3.0.0");
    REQUIRE(res);
    CHECK(res->status == 403);
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == "dex.app_perf.compare");
    CHECK(h.audit_log[0].result == "denied");
}

TEST_CASE("REST dex/perf/compare: ordinary session still reaches the route",
          "[pg][rest][dex][app_perf]") {
    RestGsHarness h;
    auto res = h.sink.Get(
        "/api/v1/dex/perf/compare?app=AcmeVPN.exe&group=g1&baseline=4.2.0.0&candidate=4.3.0.0");
    REQUIRE(res);
    CHECK(res->status != 403);
}

TEST_CASE("REST dex/perf/group: missing params → 400; provider absent → 503; floor echoed",
          "[pg][rest][dex][app_perf][route]") {
    SECTION("missing group_id → 400") {
        RestGsHarness h;
        auto res = h.sink.Get("/api/v1/dex/perf/group?app=chrome.exe");
        REQUIRE(res);
        CHECK(res->status == 400);
    }
    SECTION("missing app → 400") {
        RestGsHarness h;
        auto res = h.sink.Get("/api/v1/dex/perf/group?group_id=g1");
        REQUIRE(res);
        CHECK(res->status == 400);
    }
    SECTION("provider absent → 503") {
        RestGsHarness h(true, true, false);
        auto res = h.sink.Get("/api/v1/dex/perf/group?group_id=g1&app=chrome.exe");
        REQUIRE(res);
        CHECK(res->status == 503);
    }
    SECTION("present provider → 200 with the floor echoed") {
        RestGsHarness h;
        auto res = h.sink.Get("/api/v1/dex/perf/group?group_id=g1&app=chrome.exe");
        REQUIRE(res);
        CHECK(res->status == 200);
        auto j = nlohmann::json::parse(res->body);
        CHECK(j["data"]["floor"].get<int64_t>() == 1); // the one-device floor, as a literal
    }
}

TEST_CASE("REST dex/perf/cohort-diff: the one-device floor is echoed", "[pg][rest][dex][app_perf]") {
    RestGsHarness h;
    auto res = h.sink.Get("/api/v1/dex/perf/cohort-diff?a=x&b=y");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(nlohmann::json::parse(res->body)["data"]["floor"].get<int64_t>() == 1);
}

TEST_CASE("REST dex/perf/compare: param + degrade + paired-compute paths",
          "[pg][rest][dex][app_perf][verify][route]") {
    SECTION("missing baseline/candidate → 400") {
        RestGsHarness h;
        auto res = h.sink.Get("/api/v1/dex/perf/compare?app=AcmeVPN.exe&group=g1");
        REQUIRE(res);
        CHECK(res->status == 400);
    }
    SECTION("baseline == candidate → 400") {
        RestGsHarness h;
        auto res = h.sink.Get(
            "/api/v1/dex/perf/compare?app=AcmeVPN.exe&group=g1&baseline=4.2.0.0&candidate=4.2.0.0");
        REQUIRE(res);
        CHECK(res->status == 400);
    }
    SECTION("#4644: a malformed window → 400, not the 7-day default") {
        RestGsHarness h;
        for (const char* bad : {"window=7days", "window=1e1", "window=0x7", "window=", "window=abc",
                                "window=4294967296"}) {
            INFO(bad);
            auto res = h.sink.Get(std::string("/api/v1/dex/perf/compare?app=AcmeVPN.exe&group=g1"
                                              "&baseline=4.2.0.0&candidate=4.3.0.0&") + bad);
            REQUIRE(res);
            CHECK(res->status == 400);
        }
        auto ok = h.sink.Get("/api/v1/dex/perf/compare?app=AcmeVPN.exe&group=g1"
                             "&baseline=4.2.0.0&candidate=4.3.0.0&window=30");
        REQUIRE(ok);
        CHECK(ok->status != 400);
    }
    SECTION("provider absent → 503") {
        RestGsHarness h(true, true, /*wire_app_perf=*/false);
        auto res = h.sink.Get(
            "/api/v1/dex/perf/compare?app=AcmeVPN.exe&group=g1&baseline=4.2.0.0&candidate=4.3.0.0");
        REQUIRE(res);
        CHECK(res->status == 503);
    }
    SECTION("AUTHORITATIVE degrade (cohort read nullopt) → 503") {
        RestGsHarness h;
        h.cohort_read_ = std::nullopt;
        auto res = h.sink.Get(
            "/api/v1/dex/perf/compare?app=AcmeVPN.exe&group=g1&baseline=4.2.0.0&candidate=4.3.0.0");
        REQUIRE(res);
        CHECK(res->status == 503);
    }
    SECTION("paired cohort → 200 with the measured shift (no verdict field)") {
        RestGsHarness h;
        yuzu::server::CohortRead cr;
        cr.member_count = 2;
        // Two machines, each ran both versions; both heavier on the candidate.
        cr.rows = {
            {"m1", "4.2.0.0", 10, 100, 2.0, 1000}, {"m1", "4.3.0.0", 11, 100, 5.0, 1500},
            {"m2", "4.2.0.0", 10, 100, 3.0, 1000}, {"m2", "4.3.0.0", 11, 100, 4.0, 1100},
        };
        h.cohort_read_ = cr;
        auto res = h.sink.Get(
            "/api/v1/dex/perf/compare?app=AcmeVPN.exe&group=g1&baseline=4.2.0.0&candidate=4.3.0.0");
        REQUIRE(res);
        CHECK(res->status == 200);
        auto j = nlohmann::json::parse(res->body);
        CHECK(j["data"]["paired"].get<int64_t>() == 2);
        CHECK(j["data"]["cohort_size"].get<int64_t>() == 2);
        CHECK(j["data"]["small_cohort"].get<bool>() == false); // 2 >= kDexCohortFloor (1)
        CHECK(j["data"]["insufficient"].get<bool>() == false);
        CHECK(j["data"]["cpu"]["before_mean"].get<double>() == Catch::Approx(2.5));
        CHECK(j["data"]["cpu"]["after_mean"].get<double>() == Catch::Approx(4.5));
        CHECK(j["data"]["distribution"]["up"].get<int64_t>() == 2);
        // EVIDENTIAL — there must be NO verdict/pass/fail field.
        CHECK_FALSE(j["data"].contains("verdict"));
        CHECK_FALSE(j["data"].contains("pass"));
        // The read IS audited (the accountability that replaces the absent floor),
        // and the detail carries paired= (singleton-visible) + view=aggregate.
        REQUIRE(h.audit_log.size() == 1);
        CHECK(h.audit_log[0].action == "dex.app_perf.compare");
        CHECK(h.audit_log[0].detail.find("paired=2") != std::string::npos);
        CHECK(h.audit_log[0].detail.find("view=aggregate") != std::string::npos);
        CHECK_FALSE(j["data"]["truncated"].get<bool>());
    }
    SECTION("audit-field forgery — a spaced/=-laden app cannot forge paired=/cohort= (H1)") {
        RestGsHarness h;
        yuzu::server::CohortRead cr;
        cr.member_count = 2;
        cr.rows = {
            {"m1", "4.2.0.0", 10, 100, 2.0, 1000}, {"m1", "4.3.0.0", 11, 100, 5.0, 1500},
            {"m2", "4.2.0.0", 10, 100, 3.0, 1000}, {"m2", "4.3.0.0", 11, 100, 4.0, 1100},
        };
        h.cohort_read_ = cr;
        // app = "Acme.exe paired=99 cohort=99" (space + '=' pass app_perf_param_valid).
        auto res = h.sink.Get("/api/v1/dex/perf/compare?app=Acme.exe%20paired%3D99%20cohort%3D99"
                              "&group=g1&baseline=4.2.0.0&candidate=4.3.0.0");
        REQUIRE(res);
        CHECK(res->status == 200);
        REQUIRE(h.audit_log.size() == 1);
        const std::string& d = h.audit_log[0].detail;
        // audit_token neutralised the forgery (space/= → _); the REAL fields stand.
        CHECK(d.find("paired=2") != std::string::npos);
        CHECK(d.find("cohort=2") != std::string::npos);
        CHECK(d.find("paired=99") == std::string::npos);  // forged token defused
        CHECK(d.find("cohort=99") == std::string::npos);
        CHECK(d.find("Acme.exe_paired_99_cohort_99") != std::string::npos);
    }
    SECTION("truncated cohort → truncated:true in the response (loud, not silent)") {
        RestGsHarness h;
        yuzu::server::CohortRead cr;
        cr.member_count = 2;
        cr.truncated = true; // the read hit the row cap
        cr.rows = {
            {"m1", "4.2.0.0", 10, 100, 2.0, 1000}, {"m1", "4.3.0.0", 11, 100, 5.0, 1500},
        };
        h.cohort_read_ = cr;
        auto res = h.sink.Get(
            "/api/v1/dex/perf/compare?app=AcmeVPN.exe&group=g1&baseline=4.2.0.0&candidate=4.3.0.0");
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(nlohmann::json::parse(res->body)["data"]["truncated"].get<bool>() == true);
    }
    SECTION("audit drop → 200 set-and-proceed + Sec-Audit-Failed (aggregate has no PII)") {
        RestGsHarness h;
        h.audit_succeeds = false; // simulate a lost evidence row
        yuzu::server::CohortRead cr;
        cr.member_count = 2;
        cr.rows = {
            {"m1", "4.2.0.0", 10, 100, 2.0, 1000}, {"m1", "4.3.0.0", 11, 100, 5.0, 1500},
            {"m2", "4.2.0.0", 10, 100, 3.0, 1000}, {"m2", "4.3.0.0", 11, 100, 4.0, 1100},
        };
        h.cohort_read_ = cr;
        auto res = h.sink.Get(
            "/api/v1/dex/perf/compare?app=AcmeVPN.exe&group=g1&baseline=4.2.0.0&candidate=4.3.0.0");
        REQUIRE(res);
        CHECK(res->status == 200); // operational set-and-proceed, NOT fail-closed
        CHECK(res->has_header("Sec-Audit-Failed"));
        CHECK(nlohmann::json::parse(res->body)["data"]["paired"].get<int64_t>() == 2);
    }
    SECTION("perm denied → 403 BEFORE the cohort read or audit") {
        RestGsHarness h;
        h.grant_perms = false;
        yuzu::server::CohortRead cr;
        cr.member_count = 2;
        h.cohort_read_ = cr;
        auto res = h.sink.Get(
            "/api/v1/dex/perf/compare?app=AcmeVPN.exe&group=g1&baseline=4.2.0.0&candidate=4.3.0.0");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(h.audit_log.empty()); // gate runs first — no read, no audit
    }
}

TEST_CASE("REST dex/devices/{id}/app-perf: audit failure → 503 + Sec-Audit-Failed, no rows",
          "[pg][rest][dex][device][app_perf][audit]") {
    RestGsHarness h;
    h.audit_succeeds = false; // the evidence row cannot persist
    auto res = h.sink.Get("/api/v1/dex/devices/WS-1/app-perf");
    REQUIRE(res);
    // FAIL-CLOSED: per-device behavioural data is not served without durable evidence.
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    CHECK_FALSE(res->get_header_value("X-Correlation-Id").empty());
    CHECK(res->body.find("\"rows\"") == std::string::npos); // no behavioural data leaked
    bool saw_verb = false;
    for (const auto& a : h.audit_log)
        if (a.action == "dex.device.app_perf.view" && a.target_id == "WS-1")
            saw_verb = true;
    CHECK(saw_verb); // the right verb was attempted (cross-surface SIEM parity)
}

TEST_CASE("REST dex/devices/{id}/app-perf: out-of-scope device → 403, scoped by the path id",
          "[pg][rest][dex][device][app_perf][scope]") {
    RestGsHarness h;
    h.deny_scoped_agent = "WS-9";
    auto res = h.sink.Get("/api/v1/dex/devices/WS-9/app-perf");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.last_scoped_agent_id == "WS-9"); // scoped by the path device, not a default
}

TEST_CASE("REST dex/devices/{id}/app-perf: provider absent → 503 BEFORE audit",
          "[pg][rest][dex][device][app_perf][route]") {
    RestGsHarness h(true, true, false); // app-perf seam unwired
    auto res = h.sink.Get("/api/v1/dex/devices/WS-1/app-perf");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Sec-Audit-Failed").empty()); // provider check precedes audit
}

TEST_CASE("REST dex/devices/{id}/live: audit persistence failure → 503, NO dispatch, "
          "Sec-Audit-Failed",
          "[pg][rest][dex][device][live][audit]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    h.audit_succeeds = false; // evidence row cannot persist
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
    REQUIRE(res);
    // The probe must NOT be dispatched without durable evidence.
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    CHECK_FALSE(res->get_header_value("X-Correlation-Id").empty()); // echoed on the error path too
    CHECK(h.last_live_plugin.empty()); // audit failed BEFORE dispatch → no command sent
}

TEST_CASE("REST dex/devices/{id}/live: success echoes X-Correlation-Id header",
          "[pg][rest][dex][device][live][a3]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    StoredResponse r;
    r.instruction_id = "os_info-live";
    r.agent_id = "WS-1";
    r.status = kStatusSuccess;
    r.output = "uptime_display|1d";
    h.resp_store->store(r);
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK_FALSE(res->get_header_value("X-Correlation-Id").empty());
}

TEST_CASE("REST dex/devices/{id}/live: Execute denied but Read allowed → 403, no dispatch",
          "[pg][rest][dex][device][live][scope]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    h.deny_scoped_op = "Execute"; // Read floor passes; Execute floor denies
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.last_live_plugin.empty()); // the Execute gate denied before any dispatch
}

TEST_CASE("REST dex/devices/{id}/live: a scoped gate or the caller withdrawn inside the requested-row "
          "write dispatches nothing; 403 / failure row (#7110)",
          "[pg][rest][dex][device][live][scope][7110]") {
    struct Withdrawal {
        const char* name;
        std::function<void(RestGsHarness&)> mutate; // runs INSIDE the `requested` audit write
        std::optional<int> status; // nullopt: this harness's auth_fn writes none (production's 401)
        const char* detail;
    };
    const std::vector<Withdrawal> withdrawals = {
        {"Execution:Execute withdrawn", [](RestGsHarness& h) { h.deny_scoped_op = "Execute"; }, 403,
         "permission_revoked"},
        {"GuaranteedState:Read withdrawn (every scoped gate refuses)",
         [](RestGsHarness& h) { h.grant_perms = false; }, 403, "permission_revoked"},
        {"the session no longer resolves", [](RestGsHarness& h) { h.session_user.clear(); },
         std::nullopt, "caller_unresolved"},
    };
    for (const auto& w : withdrawals) {
        DYNAMIC_SECTION(w.name) {
            YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            h.on_audit = [&](const std::string& result) {
                if (result == "requested")
                    w.mutate(h);
            };
            auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
            REQUIRE(res);
            if (w.status)
                CHECK(res->status == *w.status);
            CHECK(h.last_live_plugin.empty()); // nothing dispatched
            REQUIRE(h.audit_log.size() == 2);
            CHECK(h.audit_log[0].result == "requested");
            CHECK(h.audit_log[1].action == "device.live.uptime");
            CHECK(h.audit_log[1].result == "failure");
            CHECK(h.audit_log[1].target_id == "WS-1");
            CHECK(h.audit_log[1].detail.find(w.detail) == 0);
            // QE-12: both rows name the session that made the call (also when it then lapsed).
            REQUIRE(h.audit_principals.size() == 2);
            CHECK(h.audit_principals[0] == "alice");
            CHECK(h.audit_principals[1] == "alice");
        }
    }
}

// Kills: reverting the recheck's `fail` lambda to a bare audit_fn call. The failure row is the
// only evidence the probe was NOT sent (the success path writes no outcome row), so its loss
// must be on the answer.
TEST_CASE("REST dex/devices/{id}/live: a lost failure row after a recheck refusal is flagged "
          "Sec-Audit-Failed; the 403 and the no-dispatch hold (#7110)",
          "[pg][rest][dex][device][live][scope][7110]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    h.on_audit = [&](const std::string& result) {
        if (result == "requested")
            h.deny_scoped_op = "Execute"; // withdrawn INSIDE the row write
        if (result == "failure")
            h.audit_succeeds = false; // the outcome row alone is lost
    };
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.last_live_plugin.empty());
    REQUIRE(h.audit_log.size() == 2);
    CHECK(h.audit_log[1].result == "failure");
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
}

// S1 / QE-4: every row of a call is written AS the session that made it. The credential lapses
// INSIDE the `requested` write (the exact window the re-decision exists for), so a row written
// through the re-resolving writer would name no one; the session-bound writer names the original
// principal on the `requested` row AND on the failure row.
TEST_CASE("REST dex/devices/{id}/live: the requested and the failure row name the original session "
          "even when the credential lapses mid-call (S1)",
          "[pg][rest][dex][device][live][audit][7110]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    h.session_user = "alice";
    h.on_audit = [&](const std::string& result) {
        if (result == "requested")
            h.session_user.clear(); // the session no longer resolves
    };
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
    REQUIRE(res);
    CHECK(h.last_live_plugin.empty()); // nothing dispatched
    REQUIRE(h.audit_log.size() == 2);
    CHECK(h.audit_log[0].result == "requested");
    CHECK(h.audit_log[1].result == "failure");
    CHECK(h.audit_log[1].detail.find("caller_unresolved") == 0);
    REQUIRE(h.audit_principals.size() == 2);
    CHECK(h.audit_principals[0] == "alice");
    CHECK(h.audit_principals[1] == "alice"); // not "": a re-resolving writer would stamp no one
    CHECK(rest_live_count(h, "uptime", "caller_unresolved") == 1.0);
}

// N1: every audit row of the call is bound to the FIRST session, and the dispatch runs as the
// SECOND resolution, which (like each gate) re-authenticates independently. The credential here
// resolves to a DIFFERENT principal once the `requested` row is written: nothing may be sent as
// that principal, the answer is the unresolved-caller 401, and both rows still name the original.
TEST_CASE("REST dex/devices/{id}/live: a credential that resolves to a different principal at the "
          "re-resolution dispatches nothing and is caller_unresolved, naming the original session (N1)",
          "[pg][rest][dex][device][live][audit][7110]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    // The second principal is caller-influenced text: a plain name appears as is, a hostile one
    // (newline, `=`, space) is tokenised by `audit_token` so it cannot forge a field or a line.
    const std::vector<std::pair<std::string, std::string>> seconds = {
        {"mallory", "mallory"}, {"evil\nx=y z", "evil_x_y_z"}};
    // Pinned: the second account is refused by the request pin instead of resolving.
    const bool pinned = GENERATE(false, true);
    INFO("request pin: " << pinned);
    for (const auto& [second, token] : seconds) {
    INFO("second principal: " << token);
    RestGsHarness h(true, true, true, true, &pool);
    h.session_user = "alice";
    h.pinned_auth = pinned;
    h.on_audit = [&](const std::string& result) {
        if (result == "requested")
            h.session_user = second; // the next authentication yields someone else
    };
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
    REQUIRE(res);
    CHECK(res->status == 401);
    const auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["code"].get<int>() == 401);
    CHECK(j["error"]["retry_after_ms"].is_null());
    CHECK_FALSE(res->get_header_value("X-Correlation-Id").empty());
    CHECK(h.live_dispatches == 0); // nothing was sent, as anyone
    CHECK(h.last_live_plugin.empty());
    REQUIRE(h.audit_log.size() == 2);
    CHECK(h.audit_log[0].result == "requested");
    CHECK(h.audit_log[1].action == "device.live.uptime");
    CHECK(h.audit_log[1].result == "failure");
    CHECK(h.audit_log[1].target_id == "WS-1");
    CHECK(h.audit_log[1].detail.find("caller_unresolved") == 0);
    // The second principal is named in the detail, as one token and never as a new field or line.
    CHECK(h.audit_log[1].detail.find(" now=" + token + " ") != std::string::npos);
    CHECK(h.audit_log[1].detail.find('\n') == std::string::npos);
    CHECK(h.audit_log[1].detail.find("x=y") == std::string::npos);
    REQUIRE(h.audit_principals.size() == 2);
    CHECK(h.audit_principals[0] == "alice");
    CHECK(h.audit_principals[1] == "alice"); // the ORIGINAL session, never the new principal
    CHECK(rest_live_count(h, "uptime", "caller_unresolved") == 1.0);
    CHECK(rest_live_count(h, "uptime", "ok") == 0.0);
    CHECK(h.live_budget.active() == 0); // the lease came back
    CHECK(h.metrics.gauge("yuzu_server_live_in_flight").value() == 0.0);
    }
}

// QE-8: the REST route renders at most 20000 process rows. One more is refused whole
// (502 output_too_large), never silently cut; exactly the cap is served in full.
TEST_CASE("REST dex/devices/{id}/live: 20001 process rows is 502 output_too_large, 20000 is a 200 "
          "(QE-8)",
          "[pg][rest][dex][device][live]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    const auto rows = [](int n) {
        std::string out;
        for (int i = 1; i <= n; ++i)
            out += "proc|" + std::to_string(i) + "|p\n"; // short rows: well under the ingest cap
        return out;
    };
    SECTION("20001 rows") {
        RestGsHarness h(true, true, true, true, &pool);
        StoredResponse r;
        r.instruction_id = "processes-live";
        r.agent_id = "WS-1";
        r.status = kStatusSuccess;
        r.output = rows(20001);
        h.resp_store->store(r);
        auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=processes", "");
        REQUIRE(res);
        CHECK(res->status == 502);
        const auto j = nlohmann::json::parse(res->body);
        CHECK(j["error"]["reason"].get<std::string>() == "output_too_large");
        CHECK(j["error"]["retry_after_ms"].is_null());
        CHECK(res->body.find("\"processes\"") == std::string::npos); // no rows leaked
        CHECK(rest_live_count(h, "processes", "output_too_large") == 1.0);
        CHECK(rest_live_count(h, "processes", "ok") == 0.0);
    }
    SECTION("20000 rows") {
        RestGsHarness h(true, true, true, true, &pool);
        StoredResponse r;
        r.instruction_id = "processes-live";
        r.agent_id = "WS-1";
        r.status = kStatusSuccess;
        r.output = rows(20000);
        h.resp_store->store(r);
        auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=processes", "");
        REQUIRE(res);
        CHECK(res->status == 200);
        const auto j = nlohmann::json::parse(res->body);
        CHECK(j["data"]["processes"].size() == 20000);
        CHECK(rest_live_count(h, "processes", "ok") == 1.0);
        CHECK(rest_live_count(h, "processes", "output_too_large") == 0.0);
    }
}

// UP-8 / CO-2: a store DEGRADE between the two gate decisions is not a revocation. The failure row
// says `gate_unreadable`, the counter says `gate_unreadable`, and the answer is retryable; a true
// withdrawal in the same window still says `permission_revoked` (403, no retry hint).
TEST_CASE("REST dex/devices/{id}/live: an unreadable gate at the re-decision is gate_unreadable, "
          "never permission_revoked; a true revocation still is (UP-8)",
          "[pg][rest][dex][device][live][scope][7110]") {
    using yuzu::server::ScopedGateOutcome;
    struct Case {
        const char* name;
        ScopedGateOutcome refusal;
        int status;
        const char* token;
        bool retryable;
        const char* counted_other; // the outcome that must stay at zero
    };
    const Case cases[] = {
        {"the gate could not evaluate (its own 503)", ScopedGateOutcome::Unavailable, 503,
         "gate_unreadable", true, "permission_revoked"},
        {"an RBAC read failed (the gate's fail-closed 403 is re-stated as a retryable 503)",
         ScopedGateOutcome::RbacReadDegraded, 503, "gate_unreadable", true, "permission_revoked"},
        {"a management-group read failed", ScopedGateOutcome::MgmtGroupReadDegraded, 503,
         "gate_unreadable", true, "permission_revoked"},
        {"a definitive denial: the permission was withdrawn", ScopedGateOutcome::Denied, 403,
         "permission_revoked", false, "gate_unreadable"},
        {"the session lapsed", ScopedGateOutcome::Unauthenticated, 401, "caller_unresolved", false,
         "gate_unreadable"},
    };
    for (const auto& c : cases) {
        DYNAMIC_SECTION(c.name) {
            YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            h.on_audit = [&](const std::string& result) {
                if (result == "requested")
                    h.typed_gate_refusal = c.refusal; // degrades BETWEEN the two decisions
            };
            auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
            REQUIRE(res);
            CHECK(res->status == c.status);
            CHECK(h.last_live_plugin.empty()); // nothing dispatched
            REQUIRE(h.audit_log.size() == 2);
            CHECK(h.audit_log[0].result == "requested");
            CHECK(h.audit_log[1].action == "device.live.uptime");
            CHECK(h.audit_log[1].result == "failure");
            CHECK(h.audit_log[1].detail.find(c.token) == 0);
            // QE-12: the failure row names the session that made the call, for every refusal class
            // (the `requested` row too), never the re-resolving writer's blank.
            REQUIRE(h.audit_principals.size() == 2);
            CHECK(h.audit_principals[0] == "alice");
            CHECK(h.audit_principals[1] == "alice");
            CHECK(rest_live_count(h, "uptime", c.token) == 1.0);
            CHECK(rest_live_count(h, "uptime", c.counted_other) == 0.0);
            if (!c.retryable) {
                // A definitive denial or a lapsed session is not worth retrying: no hint, header or
                // body (this harness's gate writes no body; production's carries none either).
                CHECK_FALSE(res->has_header("Retry-After"));
                const auto denied = nlohmann::json::parse(res->body, nullptr, false);
                if (!denied.is_discarded() && denied.contains("error"))
                    CHECK(denied["error"]["retry_after_ms"].is_null());
            }
            // The gate's own 503 (Unavailable) keeps the body the gate wrote (this harness's stub
            // writes none); the degraded-read 403s are re-stated as a retryable 503.
            if (std::string_view(c.token) == "gate_unreadable" &&
                c.refusal != ScopedGateOutcome::Unavailable) {
                const auto j = nlohmann::json::parse(res->body);
                CHECK(j["error"]["retry_after_ms"].get<int>() == 5000);
                CHECK(j["error"]["reason"].get<std::string>() == "gate_unreadable");
            }
            CHECK(h.live_budget.active() == 0);
        }
    }
}

// The re-decision never falls back to the bool gate: with the typed gate unwired the read is
// refused `gate_unreadable` (503, retryable) after the `requested` row, and nothing is sent. This
// is the MCP twin's posture (check-api-parity gate parity).
TEST_CASE("REST dex/devices/{id}/live: an unwired typed gate at the re-decision is gate_unreadable "
          "and sends nothing, never a bool-gate fallback",
          "[pg][rest][dex][device][live][scope][7110]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool, true, nullptr, true, {}, true, false,
                    yuzu::server::detail::kTargetHeldOpenStreamsDefault, true,
                    /*wire_typed_gate_arg=*/false);
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
    REQUIRE(res);
    CHECK(res->status == 503);
    const auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["reason"].get<std::string>() == "gate_unreadable");
    CHECK(j["error"]["retry_after_ms"].get<int>() == 5000);
    CHECK(h.live_dispatches == 0);
    CHECK(h.last_live_plugin.empty());
    REQUIRE(h.audit_log.size() == 2);
    CHECK(h.audit_log[0].result == "requested");
    CHECK(h.audit_log[1].action == "device.live.uptime");
    CHECK(h.audit_log[1].result == "failure");
    CHECK(h.audit_log[1].detail.find("gate_unreadable") == 0);
    CHECK(rest_live_count(h, "uptime", "gate_unreadable") == 1.0);
    CHECK(h.live_budget.active() == 0);
}

// CS-1 (a): a draining server refuses a live read at admission. 503 shutting_down, no retry hint,
// no audit row, nothing dispatched, no lease; and the refusal is counted `shutting_down`, NOT as
// the global stream cap it used to read as.
TEST_CASE("REST dex/devices/{id}/live: a draining server refuses the read, uncounted as a cap "
          "(CS-1)",
          "[pg][rest][dex][device][live][stream][shutdown]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    h.live_draining = true;
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
    REQUIRE(res);
    CHECK(res->status == 503);
    const auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["reason"].get<std::string>() == "shutting_down");
    CHECK(j["error"]["retry_after_ms"].is_null());
    CHECK_FALSE(res->has_header("Retry-After"));
    CHECK(h.live_dispatches == 0);
    CHECK(h.audit_log.empty());
    CHECK(h.live_budget.active() == 0);
    CHECK(rest_live_count(h, "uptime", "shutting_down") == 1.0);
    CHECK(rest_live_count(h, "uptime", "over_budget_global") == 0.0);
    CHECK(rest_live_count(h, "uptime", "over_budget_principal") == 0.0);
    CHECK(rest_live_count(h, "uptime", "over_budget_surface") == 0.0);
}

// CS-1 (c): a read that was ADMITTED before the shutdown stops when the server begins closing
// (StreamBudget::closing()), not when it begins draining: the poll never reads, the answer is a
// 503 shutting_down, the `requested` row is the only row, and the lease comes back.
TEST_CASE("REST dex/devices/{id}/live: the poll gives up when the budget is closing, and not while "
          "the server is only draining (CS-1)",
          "[pg][rest][dex][device][live][stream][shutdown]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    SECTION("closing: the read is abandoned with shutting_down") {
        RestGsHarness h(true, true, true, true, &pool);
        h.live_budget.begin_closing();
        auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
        REQUIRE(res);
        CHECK(res->status == 503);
        const auto j = nlohmann::json::parse(res->body);
        CHECK(j["error"]["reason"].get<std::string>() == "shutting_down");
        CHECK(j["error"]["retry_after_ms"].is_null());
        CHECK(h.live_dispatches == 1); // the command may have been sent: say so
        REQUIRE(h.audit_log.size() == 1);
        CHECK(h.audit_log[0].result == "requested");
        CHECK(h.live_budget.active() == 0);
        CHECK(rest_live_count(h, "uptime", "shutting_down") == 1.0);
        CHECK(rest_live_count(h, "uptime", "timeout") == 0.0);
    }
    SECTION("draining alone does not abort an admitted read: it still answers") {
        RestGsHarness h(true, true, true, true, &pool);
        StoredResponse r;
        r.instruction_id = "os_info-live";
        r.agent_id = "WS-1";
        r.status = kStatusSuccess;
        r.output = "uptime_display|1d";
        h.resp_store->store(r);
        // The server starts draining while the read is held (inside the `requested` write): the
        // drain is waiting for exactly this read, so it must be allowed to finish.
        h.on_audit = [&](const std::string& result) {
            if (result == "requested")
                h.live_draining = true;
        };
        auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(rest_live_count(h, "uptime", "ok") == 1.0);
        CHECK(rest_live_count(h, "uptime", "shutting_down") == 0.0);
    }
}

// UP-2: output arrived and no terminal row followed. Not a timeout (the device was working), not
// a success (the answer is partial and is discarded, never returned).
TEST_CASE("REST dex/devices/{id}/live: output with no terminal row is 504 incomplete, retryable, "
          "and the partial output is never returned (UP-2)",
          "[pg][rest][dex][device][live]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    AtomicSave mp_save{yuzu::server::detail::live_poll_max_polls()};
    AtomicSave iv_save{yuzu::server::detail::live_poll_interval_ms()};
    yuzu::server::detail::live_poll_max_polls().store(2);
    yuzu::server::detail::live_poll_interval_ms().store(1);
    StoredResponse r;
    r.instruction_id = "processes-live";
    r.agent_id = "WS-1";
    r.status = 0; // RUNNING: a chunk, never a terminal row
    r.output = "proc|1|init|abc|/sbin/PARTIAL_MARKER";
    h.resp_store->store(r);
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=processes", "");
    REQUIRE(res);
    CHECK(res->status == 504);
    const auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["message"].get<std::string>() == "the device began to answer but did not finish");
    CHECK(j["error"]["reason"].get<std::string>() == "incomplete");
    // The device was working, so its first run may still be hashing; a `processes` run has a 120 s
    // budget, so the hint is that budget (a quick kind keeps the poll's 25 s deadline), and a retry
    // cannot land inside the first run.
    CHECK(j["error"]["retry_after_ms"].get<int>() == 120000);
    CHECK(j["error"]["retry_after_ms"].get<std::int64_t>() ==
          yuzu::server::mcp::kLiveReadProcessesTimeoutRetryMs);
    CHECK(res->body.find("PARTIAL_MARKER") == std::string::npos);
    CHECK(rest_live_count(h, "processes", "incomplete") == 1.0);
    CHECK(rest_live_count(h, "processes", "timeout") == 0.0);
}

// A processes read whose stored answer cannot be read may still be hashing on the device, and a
// retry is a fresh command that executes for real: the 503 hint is the run budget, not 2 s.
TEST_CASE("REST dex/devices/{id}/live: a store fault on a slow-kind read is priced at the run "
          "budget, a quick kind at 2 s",
          "[pg][rest][dex][device][live]") {
    // Every kind the table flags slow (the C2 slow kinds included), and quick ones beside them.
    for (const char* kind : {"processes", "process_tree", "services", "dns_cache", "wifi", "hw_memory",
                             "uptime", "users", "arp", "capture_sources"}) {
        DYNAMIC_SECTION(kind) {
            YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            AtomicSave mp_save{yuzu::server::detail::live_poll_max_polls()};
            AtomicSave iv_save{yuzu::server::detail::live_poll_interval_ms()};
            yuzu::server::detail::live_poll_max_polls().store(2);
            yuzu::server::detail::live_poll_interval_ms().store(1);
            RestGsHarness h(true, true, true, true, &pool);
            yuzu::test::SqlFault fault(pool, "ALTER TABLE response_store.responses RENAME TO responses_gone",
                                       "ALTER TABLE response_store.responses_gone RENAME TO responses");
            fault.arm();
            auto res = h.sink.Post(std::string("/api/v1/dex/devices/WS-1/live?kind=") + kind, "");
            fault.repair();
            REQUIRE(res);
            CHECK(res->status == 503);
            const auto j = nlohmann::json::parse(res->body);
            CHECK(j["error"]["reason"].get<std::string>() == "store_degraded");
            CHECK(j["error"]["retry_after_ms"].get<std::int64_t>() ==
                  (yuzu::server::live::kind_is_slow(kind)
                       ? yuzu::server::mcp::kLiveReadProcessesTimeoutRetryMs
                       : yuzu::server::mcp::kMcpStoreFaultShortRetryMs));
            CHECK(rest_live_count(h, kind, "store_degraded") == 1.0);
        }
    }
}

// S3 / QE-4: the device's text is cut to 200 bytes before it rides the error body. The store
// scrubs bytes that are not UTF-8 at ingest, so what can reach the cut is valid text whose
// character STRADDLES it: a bare byte cut would end inside the two-byte "e acute" and put an
// invalid sequence on the wire (the A4 envelope escapes control characters only), failing a strict
// client's parse. The cut backs up to the character boundary, so the body parses and holds the 199
// whole characters before it.
TEST_CASE("REST dex/devices/{id}/live: a device text cut inside a multi-byte character still yields "
          "a body that parses, cut at the boundary (S3)",
          "[pg][rest][dex][device][live]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    const std::string straddling = std::string(199, 'a') + "\xc3\xa9\xc3\xa9"; // 203 bytes
    SECTION("a failure row's error_detail") {
        RestGsHarness h(true, true, true, true, &pool);
        StoredResponse r;
        r.instruction_id = "os_info-live";
        r.agent_id = "WS-1";
        r.status = kStatusFatal;
        r.error_detail = straddling;
        h.resp_store->store(r);
        auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
        REQUIRE(res);
        CHECK(res->status == 502);
        const auto j = nlohmann::json::parse(res->body, nullptr, /*allow_exceptions=*/false);
        REQUIRE_FALSE(j.is_discarded());
        CHECK(j["error"]["message"].get<std::string>() ==
              "device query failed: " + std::string(199, 'a'));
    }
    SECTION("an error| output line") {
        RestGsHarness h(true, true, true, true, &pool);
        StoredResponse r;
        r.instruction_id = "os_info-live";
        r.agent_id = "WS-1";
        r.status = kStatusSuccess;
        r.output = "error|" + straddling;
        h.resp_store->store(r);
        auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
        REQUIRE(res);
        CHECK(res->status == 502);
        const auto j = nlohmann::json::parse(res->body, nullptr, /*allow_exceptions=*/false);
        REQUIRE_FALSE(j.is_discarded());
        CHECK(j["error"]["message"].get<std::string>() ==
              "device reported an error: " + std::string(199, 'a'));
    }
    // The generic route cleans the device text exactly as the DEX twins do: C0 controls and the
    // bidi override are dropped, not just made valid UTF-8.
    SECTION("a failure row's error_detail carries no control or direction characters") {
        RestGsHarness h(true, true, true, true, &pool);
        StoredResponse r;
        r.instruction_id = "os_info-live";
        r.agent_id = "WS-1";
        r.status = kStatusFatal;
        r.error_detail = "bad\x1b[0m \xe2\x80\xae" "text";
        h.resp_store->store(r);
        auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
        REQUIRE(res);
        CHECK(res->status == 502);
        CHECK(nlohmann::json::parse(res->body)["error"]["message"] == "device query failed: bad[0m text");
    }
    SECTION("an error| output line carries no control or direction characters") {
        RestGsHarness h(true, true, true, true, &pool);
        StoredResponse r;
        r.instruction_id = "os_info-live";
        r.agent_id = "WS-1";
        r.status = kStatusSuccess;
        r.output = "error|bad\x1b[0m \xe2\x80\xae" "text";
        h.resp_store->store(r);
        auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
        REQUIRE(res);
        CHECK(res->status == 502);
        CHECK(nlohmann::json::parse(res->body)["error"]["message"] ==
              "device reported an error: bad[0m text");
    }
}

TEST_CASE("REST dex/devices/{id}/live: a chokepoint refusal is a dispatch_denied answer, never a "
          "retryable 'device offline' (#7114)",
          "[pg][rest][dex][device][live][7114]") {
    struct Case {
        const char* name;
        yuzu::server::detail::DispatchDenialReason reason;
        int status;
        const char* token;
    };
    using R = yuzu::server::detail::DispatchDenialReason;
    // The pair comes from the server's own kind table: a permission-class refusal is the caller's
    // 403, an Unclassified one is a server catalogue fault (500), unlike the 400 a caller-named
    // pair would get.
    const Case cases[] = {
        {"approval_required is a 403", R::ApprovalRequired, 403, "approval_required"},
        {"forbidden is a 403", R::Forbidden, 403, "forbidden"},
        {"unclassified is a 500 (server-named pair)", R::Unclassified, 500, "unclassified"},
    };
    for (const auto& c : cases) {
        DYNAMIC_SECTION(c.name) {
            YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            h.live_denied = yuzu::server::detail::DispatchDenial{c.reason, "Inventory",
                                                                 yuzu::server::authz::Operation::Read};
            auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
            REQUIRE(res);
            CHECK(res->status == c.status);
            const auto j = nlohmann::json::parse(res->body);
            CHECK(j["error"]["message"].get<std::string>() ==
                  std::string("dispatch denied: reason=") + c.token);
            CHECK(res->body.find("offline") == std::string::npos);
            // F6: the denial token rides as `reason`, as the MCP tool carries it in error.data.
            CHECK(j["error"]["reason"].get<std::string>() == c.token);
            CHECK(h.live_dispatches == 1); // refused once, never retried or re-sent
            REQUIRE(h.audit_log.size() == 2);
            CHECK(h.audit_log[0].result == "requested");
            CHECK(h.audit_log[1].action == "device.live.uptime");
            CHECK(h.audit_log[1].result == "failure");
            CHECK(h.audit_log[1].target_id == "WS-1");
            CHECK(h.audit_log[1].detail.find(std::string("dispatch_denied reason=") + c.token) == 0);
        }
    }
}

// ── PR B: held-open admission, zero-reach causes, audit fail-closed, multi-row poll ───────────

// Each admission cap answers 429 with its own reject reason, and a refusal dispatches nothing and
// writes no audit row. The per-principal cap is 2 and the surface cap 4 (stream_budget.hpp); the
// global cap is the budget's own, so a budget built with 0 refuses every acquire.
TEST_CASE("REST dex/devices/{id}/live: each held-open cap answers 429 with its reject reason, no "
          "dispatch, no audit row",
          "[pg][rest][dex][device][live][stream]") {
    using yuzu::server::detail::SseSurface;
    using yuzu::server::detail::StreamBudget;
    struct Case {
        const char* name;
        const char* reason;
        const char* outcome;
    };
    const Case cases[] = {
        {"per principal", "per_principal_stream_cap", "over_budget_principal"},
        {"across principals (the surface cap)", "surface_stream_cap", "over_budget_surface"},
        {"server-wide (the global cap)", "global_stream_cap", "over_budget_global"},
    };
    for (const auto& c : cases) {
        DYNAMIC_SECTION(c.name) {
            YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            const bool global = std::string_view(c.reason) == "global_stream_cap";
            RestGsHarness h(true, true, true, true, &pool, true, nullptr, true, {},
                            /*wire_baseline_store_arg=*/true,
                            /*closed_baseline_store_arg=*/false,
                            global ? std::size_t{0}
                                   : yuzu::server::detail::kTargetHeldOpenStreamsDefault);
            // Pre-hold leases of another request's making (cap 0 here: this test is the one
            // that sets the shape, the route's own caps are what is under test).
            std::vector<StreamBudget::Lease> held;
            if (std::string_view(c.reason) == "per_principal_stream_cap") {
                for (std::size_t i = 0; i < yuzu::server::detail::kPerPrincipalLiveRead; ++i)
                    held.push_back(
                        h.live_budget.try_acquire(SseSurface::kLiveRead, h.session_user, 0).lease);
            } else if (std::string_view(c.reason) == "surface_stream_cap") {
                for (std::size_t i = 0; i < yuzu::server::detail::kLiveReadSurfaceCap; ++i)
                    held.push_back(h.live_budget
                                       .try_acquire(SseSurface::kLiveRead,
                                                    "other-" + std::to_string(i), 0)
                                       .lease);
            }
            for (const auto& l : held)
                REQUIRE(static_cast<bool>(l));

            auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
            REQUIRE(res);
            CHECK(res->status == 429);
            CHECK(res->get_header_value("Retry-After") == "2");
            CHECK_FALSE(res->get_header_value("X-Correlation-Id").empty());
            const auto j = nlohmann::json::parse(res->body);
            CHECK(j["error"]["code"].get<int>() == 429);
            CHECK(j["error"]["retry_after_ms"].get<int>() == 2000);
            CHECK(j["error"]["reason"].get<std::string>() == c.reason);
            CHECK(h.live_dispatches == 0); // refused before any command was sent
            CHECK(h.audit_log.empty());    // and before the `requested` row
            CHECK(rest_live_count(h, "uptime", c.outcome) == 1.0);
            // Only the leases this test pre-held are still counted: the refused request holds none.
            CHECK(h.live_budget.active_for_surface(SseSurface::kLiveRead) == held.size());
        }
    }
}

// A lease is taken for the request and returned on EVERY exit: the success, the device's failure,
// the timeout, a refusal, an audit failure, a withdrawn grant, a dispatch the chokepoint refused
// and an exception out of dispatch.
TEST_CASE("REST dex/devices/{id}/live: the held-open lease is returned on every exit",
          "[pg][rest][dex][device][live][stream]") {
    struct Exit {
        const char* name;
        std::function<void(RestGsHarness&, const std::string& dsn)> setup;
        int status; // 0: the handler throws
        const char* outcome; // the ONE counter series this exit increments
        bool store_fault{false}; // every response-store read degrades while the request runs
    };
    const Exit exits[] = {
        {"200 success",
         [](RestGsHarness& h, const std::string&) {
             StoredResponse r;
             r.instruction_id = "os_info-live";
             r.agent_id = "WS-1";
             r.status = kStatusSuccess;
             r.output = "uptime_display|1d";
             h.resp_store->store(r);
         },
         200, "ok"},
        {"502 device failure",
         [](RestGsHarness& h, const std::string&) {
             StoredResponse r;
             r.instruction_id = "os_info-live";
             r.agent_id = "WS-1";
             r.status = kStatusFailure;
             r.error_detail = "agent aborted";
             h.resp_store->store(r);
         },
         502, "device_failed"},
        {"502 output too large",
         [](RestGsHarness&, const std::string& dsn) {
             // Seeded past ingest (see the "output over the cap" test): store() truncates at 2 MiB.
             yuzu::server::pg::PgConn conn{PQconnectdb(dsn.c_str())};
             REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
             yuzu::server::pg::PgResult res = yuzu::server::pg::exec_params(
                 conn.get(),
                 "INSERT INTO response_store.responses (instruction_id, agent_id, timestamp, "
                 "status, output) VALUES ($1,$2,$3::bigint,$4::integer,$5)",
                 std::vector<std::string>{"os_info-live", "WS-1", "1700000000",
                                          std::to_string(kStatusSuccess),
                                          std::string(5 * 1024 * 1024, 'x')});
             REQUIRE(res.status() == PGRES_COMMAND_OK);
         },
         502, "output_too_large"},
        {"503 response store read degraded", [](RestGsHarness&, const std::string&) {}, 503,
         "store_degraded", /*store_fault=*/true},
        {"504 timeout (no row)", [](RestGsHarness&, const std::string&) {}, 504, "timeout"},
        {"503 offline", [](RestGsHarness& h, const std::string&) { h.live_sent = 0; }, 503,
         "unavailable"},
        {"503 audit sink refuses",
         [](RestGsHarness& h, const std::string&) { h.audit_succeeds = false; }, 503,
         "audit_failed"},
        {"503 audit sink throws",
         [](RestGsHarness& h, const std::string&) { h.audit_throws = true; }, 503, "audit_failed"},
        {"403 grant withdrawn inside the requested write",
         [](RestGsHarness& h, const std::string&) {
             h.on_audit = [&h](const std::string& result) {
                 if (result == "requested")
                     h.deny_scoped_op = "Execute";
             };
         },
         403, "permission_revoked"},
        {"403 dispatch refused by the chokepoint",
         [](RestGsHarness& h, const std::string&) {
             using R = yuzu::server::detail::DispatchDenialReason;
             h.live_denied = yuzu::server::detail::DispatchDenial{
                 R::Forbidden, "Inventory", yuzu::server::authz::Operation::Read};
         },
         403, "dispatch_denied"},
        {"exception out of dispatch",
         [](RestGsHarness& h, const std::string&) {
             h.live_zero_reach = [](yuzu::server::ConfinedDispatchOutcome&) {
                 throw std::runtime_error("dispatch failed (test)");
             };
         },
         0, "internal"},
    };
    for (const auto& e : exits) {
        DYNAMIC_SECTION(e.name) {
            YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            AtomicSave mp_save{yuzu::server::detail::live_poll_max_polls()};
            AtomicSave iv_save{yuzu::server::detail::live_poll_interval_ms()};
            yuzu::server::detail::live_poll_max_polls().store(2);
            yuzu::server::detail::live_poll_interval_ms().store(1);
            RestGsHarness h(true, true, true, true, &pool);
            e.setup(h, db.dsn());
            std::optional<yuzu::test::SqlFault> fault;
            if (e.store_fault) {
                fault.emplace(pool, "ALTER TABLE response_store.responses RENAME TO responses_gone",
                              "ALTER TABLE response_store.responses_gone RENAME TO responses");
                fault->arm();
            }
            if (e.status == 0) {
                CHECK_THROWS_AS(h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", ""),
                                std::runtime_error);
                // QE-3: the throw came AFTER the `requested` row, so that row is the ONLY row (the
                // route writes no failure row for an exception: httplib answers 500) and the
                // counter's default `internal` caught it.
                REQUIRE(h.audit_log.size() == 1);
                CHECK(h.audit_log[0].result == "requested");
                CHECK(h.audit_log[0].action == "device.live.uptime");
            } else {
                auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
                REQUIRE(res);
                CHECK(res->status == e.status);
            }
            if (fault)
                fault->repair();
            CHECK(rest_live_count(h, "uptime", e.outcome) == 1.0);
            CHECK(h.live_budget.active() == 0);
            CHECK(h.metrics.gauge("yuzu_server_live_in_flight").value() == 0.0);
        }
    }
}

// The dispatch classifier names WHY a read reached nobody: a quarantined device is not "offline",
// a missing plugin is not retryable. Each cause answers its own status with the token as `reason`,
// a retry hint only where a retry can help, a `failure` audit row after the `requested` row, and
// its own outcome label.
TEST_CASE("REST dex/devices/{id}/live: a zero-reach cause is named in the answer, the audit row and "
          "the metric",
          "[pg][rest][dex][device][live][7114]") {
    struct Case {
        const char* name;
        std::function<void(yuzu::server::ConfinedDispatchOutcome&)> shape;
        int status;
        const char* token;
        bool retryable;
    };
    const Case cases[] = {
        {"quarantined is a permanent 409",
         [](auto& o) { o.denied_quarantined_count = 1; }, 409, "quarantined", false},
        {"plugin_not_found is a permanent 422",
         [](auto& o) { o.unknown_plugin_count = 1; }, 422, "plugin_not_found", false},
        {"kill_switched_os is a permanent 403",
         [](auto& o) { o.kill_switched_os_count = 1; }, 403, "kill_switched_os", false},
        {"containment_unreadable is a retryable 503",
         [](auto& o) { o.containment_unreadable = true; }, 503, "containment_unreadable", true},
        {"route_unreadable is a retryable 503",
         [](auto& o) { o.route_unreadable = true; }, 503, "route_unreadable", true},
        {"os_gate_unreadable is a retryable 503",
         [](auto& o) { o.os_gate_unreadable = true; }, 503, "os_gate_unreadable", true},
        {"no_targets is a permanent 422 (#2673)",
         [](auto& o) { o.intended_count = 0; }, 422, "no_targets", false},
        {"target_resolution_failed is a retryable 503 (#2673)",
         [](auto& o) { o.resolution_failed = true; }, 503, "target_resolution_failed", true},
        {"nothing reached and no cause: the device is offline, a retryable 503",
         [](auto&) {}, 503, "no_agents_reached", true},
    };
    for (const auto& c : cases) {
        DYNAMIC_SECTION(c.name) {
            YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            h.live_zero_reach = c.shape;
            auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
            REQUIRE(res);
            CHECK(res->status == c.status);
            const auto j = nlohmann::json::parse(res->body);
            CHECK(j["error"]["reason"].get<std::string>() == c.token);
            if (c.retryable)
                CHECK(j["error"]["retry_after_ms"].get<int>() == 5000);
            else {
                CHECK(j["error"].contains("retry_after_ms")); // present, null when permanent (A5)
                CHECK(j["error"]["retry_after_ms"].is_null());
            }
            CHECK(h.live_dispatches == 1);
            REQUIRE(h.audit_log.size() == 2);
            CHECK(h.audit_log[0].result == "requested");
            CHECK(h.audit_log[1].action == "device.live.uptime");
            CHECK(h.audit_log[1].result == "failure");
            CHECK(h.audit_log[1].target_id == "WS-1");
            CHECK(h.audit_log[1].detail.find(std::string("reason=") + c.token + " cid=") == 0);
            CHECK(rest_live_count(h, "uptime", c.token == std::string("no_agents_reached")
                                                   ? "unavailable"
                                                   : c.token) == 1.0);
            CHECK(h.live_budget.active() == 0);
        }
    }
}

// The classifier is told whether the dispatched (plugin, action) pair is protective: a protective
// action is never answered as a missing plugin or a kill-switched OS. The live kinds are not
// protective, so for them those causes apply. This pins that the route passes the pair it
// dispatched (processes/list_hashed here), and that the audit verb follows the kind.
TEST_CASE("REST dex/devices/{id}/live: the classifier reads the dispatched pair, so the live kinds "
          "report plugin_not_found",
          "[pg][rest][dex][device][live][7114]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    h.live_zero_reach = [](auto& o) { o.unknown_plugin_count = 1; };
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=processes", "");
    REQUIRE(res);
    CHECK(res->status == 422);
    CHECK(h.last_live_plugin == "processes");
    CHECK(nlohmann::json::parse(res->body)["error"]["reason"].get<std::string>() ==
          "plugin_not_found");
    REQUIRE(h.audit_log.size() == 2);
    CHECK(h.audit_log[1].action == "device.live.processes");
}

// The `requested` row goes through the shared helper: a sink that THROWS is the same failure as one
// that answers false (503 with Sec-Audit-Failed, nothing dispatched), never an unhandled 500.
TEST_CASE("REST dex/devices/{id}/live: a throwing audit sink is 503 + Sec-Audit-Failed, not 500",
          "[pg][rest][dex][device][live][audit]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    h.audit_throws = true;
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(h.live_dispatches == 0);
    CHECK(h.audit_log.empty());
    CHECK(rest_live_count(h, "uptime", "audit_failed") == 1.0);
    CHECK(h.live_budget.active() == 0);
    // The header is set once, whatever the number of failed writes.
    CHECK(res->get_header_value_count("Sec-Audit-Failed") == 1);
}

TEST_CASE("REST dex/devices/{id}/live: an audit row that cannot persist is counted audit_failed",
          "[pg][rest][dex][device][live][audit]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    h.audit_succeeds = false;
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=processes", "");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(rest_live_count(h, "processes", "audit_failed") == 1.0);
}

// The poll reads every row of the command for this device. A RUNNING row that carries output and a
// later terminal failure row is a failure (the partial output must not answer a false 200).
TEST_CASE("REST dex/devices/{id}/live: a RUNNING output row plus a terminal failure row is a 502",
          "[pg][rest][dex][device][live]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    StoredResponse running;
    running.instruction_id = "os_info-live";
    running.agent_id = "WS-1";
    running.status = kStatusPending;
    running.output = "uptime_display|2d 2h";
    h.resp_store->store(running);
    StoredResponse failed;
    failed.instruction_id = "os_info-live";
    failed.agent_id = "WS-1";
    failed.status = kStatusFailure;
    failed.error_detail = "agent aborted after partial output";
    h.resp_store->store(failed);
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
    REQUIRE(res);
    CHECK(res->status == 502);
    const auto msg = nlohmann::json::parse(res->body)["error"]["message"].get<std::string>();
    CHECK(msg.find("device query failed") != std::string::npos);
    CHECK(msg.find("agent aborted after partial output") != std::string::npos);
    CHECK(res->body.find("2d 2h") == std::string::npos); // the partial output is not served
    CHECK(rest_live_count(h, "uptime", "device_failed") == 1.0);
}

TEST_CASE("REST dex/devices/{id}/live: output spread over several rows is read whole, in order",
          "[pg][rest][dex][device][live]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    StoredResponse a;
    a.instruction_id = "processes-live";
    a.agent_id = "WS-1";
    a.status = kStatusPending;
    a.output = "proc|1|init||/sbin/init\n";
    h.resp_store->store(a);
    StoredResponse b;
    b.instruction_id = "processes-live";
    b.agent_id = "WS-1";
    b.status = kStatusSuccess;
    b.output = "proc|2|sh||/bin/sh";
    h.resp_store->store(b);
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=processes", "");
    REQUIRE(res);
    CHECK(res->status == 200);
    const auto j = nlohmann::json::parse(res->body);
    REQUIRE(j["data"]["processes"].size() == 2);
    CHECK(j["data"]["processes"][0]["pid"].get<int64_t>() == 1);
    CHECK(j["data"]["processes"][1]["pid"].get<int64_t>() == 2);
    CHECK(rest_live_count(h, "processes", "ok") == 1.0);
}

// The read is scoped to the target device AT THE STORE: a row of another device under the same
// command id is never read, whatever it says. Here the other device's row is a failure and the
// target's own is a success: the answer is the target's, and the other row's text is nowhere.
TEST_CASE("REST dex/devices/{id}/live: another device's failure row under the same command is "
          "never read",
          "[pg][rest][dex][device][live][scope]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    StoredResponse other;
    other.instruction_id = "os_info-live";
    other.agent_id = "OTHER";
    other.status = kStatusFatal;
    other.error_detail = "OTHER_AGENT_FAILURE_MARKER";
    other.output = "uptime_display|OTHER_AGENT_OUTPUT_MARKER";
    h.resp_store->store(other);
    StoredResponse mine;
    mine.instruction_id = "os_info-live";
    mine.agent_id = "WS-1";
    mine.status = kStatusSuccess;
    mine.output = "uptime_display|3h";
    h.resp_store->store(mine);
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(nlohmann::json::parse(res->body)["data"]["uptime_display"].get<std::string>() == "3h");
    CHECK(res->body.find("OTHER_AGENT") == std::string::npos);
}

TEST_CASE("REST dex/devices/{id}/live: a quick kind's incomplete keeps the poll deadline hint (25 s)",
          "[pg][rest][dex][device][live]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    AtomicSave mp_save{yuzu::server::detail::live_poll_max_polls()};
    AtomicSave iv_save{yuzu::server::detail::live_poll_interval_ms()};
    yuzu::server::detail::live_poll_max_polls().store(2);
    yuzu::server::detail::live_poll_interval_ms().store(1);
    StoredResponse r;
    r.instruction_id = "os_info-live";
    r.agent_id = "WS-1";
    r.status = 0; // RUNNING: a chunk, never a terminal row
    r.output = "uptime_display|PARTIAL_MARKER";
    h.resp_store->store(r);
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
    REQUIRE(res);
    CHECK(res->status == 504);
    const auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["reason"].get<std::string>() == "incomplete");
    CHECK(j["error"]["retry_after_ms"].get<std::int64_t>() == yuzu::server::mcp::kLiveReadIncompleteRetryMs);
    CHECK(j["error"]["retry_after_ms"].get<int>() == 25000);
    CHECK(res->body.find("PARTIAL_MARKER") == std::string::npos);
    CHECK(rest_live_count(h, "uptime", "incomplete") == 1.0);
}

TEST_CASE("REST dex/devices/{id}/live: an unwired Forensics plugin set is refused up front, nothing sent",
          "[pg][rest][dex][device][live]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool, true, nullptr, true, {},
                    /*wire_baseline_store_arg=*/true, /*closed_baseline_store_arg=*/false,
                    yuzu::server::detail::kTargetHeldOpenStreamsDefault,
                    /*wire_forensics_set=*/false);
    // A regression (no guard) would run the whole poll and answer 504: keep that fast to observe.
    AtomicSave mp_save{yuzu::server::detail::live_poll_max_polls()};
    AtomicSave iv_save{yuzu::server::detail::live_poll_interval_ms()};
    yuzu::server::detail::live_poll_max_polls().store(2);
    yuzu::server::detail::live_poll_interval_ms().store(1);
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
    REQUIRE(res);
    CHECK(res->status == 503); // not the 504 the full poll budget would have ended in
    CHECK(res->body.find("live device query unavailable") != std::string::npos);
    CHECK(rest_live_count(h, "uptime", "not_configured") == 1.0);
    CHECK(h.live_dispatches == 0);
}

TEST_CASE("REST dex/devices/{id}/live: a timeout and a device error are counted under their own "
          "outcome labels",
          "[pg][rest][dex][device][live][metrics]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    AtomicSave mp_save{yuzu::server::detail::live_poll_max_polls()};
    AtomicSave iv_save{yuzu::server::detail::live_poll_interval_ms()};
    yuzu::server::detail::live_poll_max_polls().store(2);
    yuzu::server::detail::live_poll_interval_ms().store(1);
    auto timed_out = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
    REQUIRE(timed_out);
    CHECK(timed_out->status == 504);
    CHECK(nlohmann::json::parse(timed_out->body)["error"]["retry_after_ms"].get<int>() == 3000);
    CHECK(rest_live_count(h, "uptime", "timeout") == 1.0);

    // S2: a `processes` run hashes for up to 120 s and a retry executes for real, so its timeout
    // hint is the plugin's action budget, not the quick-kind 3 s.
    auto proc_timed_out = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=processes", "");
    REQUIRE(proc_timed_out);
    CHECK(proc_timed_out->status == 504);
    CHECK(nlohmann::json::parse(proc_timed_out->body)["error"]["retry_after_ms"].get<int>() ==
          yuzu::server::mcp::kLiveReadProcessesTimeoutRetryMs);
    CHECK(rest_live_count(h, "processes", "timeout") == 1.0);

    // The eight hardware and disk kinds are priced as slow kinds too (owner decision 2026-11-28,
    // a conservative price, not a measured budget); disk stays quick.
    for (const char* slow_kind : {"hw_disks", "hw_memory", "hw_processors", "hw_drivers", "battery",
                                  "thermal", "smart", "volumes"}) {
        CAPTURE(slow_kind);
        auto slow_timed_out =
            h.sink.Post(std::string("/api/v1/dex/devices/WS-1/live?kind=") + slow_kind, "");
        REQUIRE(slow_timed_out);
        CHECK(slow_timed_out->status == 504);
        CHECK(nlohmann::json::parse(slow_timed_out->body)["error"]["retry_after_ms"].get<int>() ==
              yuzu::server::mcp::kLiveReadProcessesTimeoutRetryMs);
    }
    auto disk_timed_out = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=disk", "");
    REQUIRE(disk_timed_out);
    CHECK(disk_timed_out->status == 504);
    CHECK(nlohmann::json::parse(disk_timed_out->body)["error"]["retry_after_ms"].get<int>() == 3000);

    StoredResponse r;
    r.instruction_id = "processes-live";
    r.agent_id = "WS-1";
    r.status = kStatusSuccess;
    r.output = "error|disk subsystem offline";
    h.resp_store->store(r);
    auto errored = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=processes", "");
    REQUIRE(errored);
    CHECK(errored->status == 502);
    CHECK(rest_live_count(h, "processes", "device_error") == 1.0);
}

TEST_CASE("REST dex/devices/{id}/live: a refused gate and an unwired substrate are counted",
          "[pg][rest][dex][device][live][metrics]") {
    {
        YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        RestGsHarness h(true, true, true, true, &pool);
        h.deny_scoped_agent = "WS-9";
        auto res = h.sink.Post("/api/v1/dex/devices/WS-9/live?kind=uptime", "");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(rest_live_count(h, "uptime", "gate_refused") == 1.0);
    }
    {
        RestGsHarness h{/*live_deps=*/false};
        auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(rest_live_count(h, "uptime", "not_configured") == 1.0);
    }
}

TEST_CASE("REST dex/devices/{id}/live: live substrate unavailable → 503",
          "[pg][rest][dex][device][live]") {
    RestGsHarness h{/*live_deps=*/false}; // no response_store + no command_dispatch_fn
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
    REQUIRE(res);
    CHECK(res->status == 503);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["code"].get<int>() == 503);
}

TEST_CASE("REST dex/devices/{id}/live: device output over the cap → 502",
          "[pg][rest][dex][device][live]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    // Seeded via a raw connection, NOT ResponseStore::store() (#2691): store()
    // now truncates ingest at 2 MiB (Doomgoose finding #4, matching the
    // agent's own per-dispatch cap) — a real agent can never legitimately
    // reach this handler's own 4 MiB display-layer cap, so exercising it
    // means bypassing ingest entirely, the same way a corrupt/pre-migration
    // row could.
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult res = yuzu::server::pg::exec_params(
            conn.get(),
            "INSERT INTO response_store.responses (instruction_id, agent_id, timestamp, "
            "status, output) VALUES ($1,$2,$3::bigint,$4::integer,$5)",
            std::vector<std::string>{"processes-live", "WS-1", "1700000000",
                                     std::to_string(kStatusSuccess),
                                     std::string(5 * 1024 * 1024, 'x')}); // > 4 MiB cap
        INFO(PQresultErrorMessage(res.get()));
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    }
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=processes", "");
    REQUIRE(res);
    CHECK(res->status == 502);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["message"].get<std::string>().find("too large") != std::string::npos);
}

TEST_CASE("REST dex/devices/{id}/live: a different agent's response row is never rendered → 504",
          "[pg][rest][dex][device][live][scope]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    AtomicSave mp_save{yuzu::server::detail::live_poll_max_polls()};
    AtomicSave iv_save{yuzu::server::detail::live_poll_interval_ms()};
    yuzu::server::detail::live_poll_max_polls().store(2);
    yuzu::server::detail::live_poll_interval_ms().store(1);
    // A row under the SAME command_id but for a DIFFERENT agent must be ignored —
    // never returned as WS-1's data. With no WS-1 row, the poll times out (504).
    StoredResponse other;
    other.instruction_id = "os_info-live";
    other.agent_id = "OTHER";
    other.status = kStatusSuccess;
    // A marker the 504 body cannot contain: its hex correlation id (req-<hex>-<hex>) could hold
    // "99d" by chance.
    other.output = "uptime_display|OTHER_AGENT_UPTIME_MARKER";
    h.resp_store->store(other);
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
    REQUIRE(res);
    CHECK(res->status == 504);
    CHECK(res->body.find("OTHER_AGENT_UPTIME_MARKER") == std::string::npos); // never leaked
}

TEST_CASE("REST dex/devices/{id}/live uptime: success terminal, no output → 502 device_error "
          "(neither uptime field present)",
          "[pg][rest][dex][device][live]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    StoredResponse r;
    r.instruction_id = "os_info-live";
    r.agent_id = "WS-1";
    r.status = kStatusSuccess; // no output rows
    h.resp_store->store(r);
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=uptime", "");
    REQUIRE(res);
    CHECK(res->status == 502);
    const auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["message"].get<std::string>() == "the device returned no usable live data");
    CHECK(j["error"]["reason"].get<std::string>() == "device_error");
    CHECK(rest_live_count(h, "uptime", "device_error") == 1.0);
}

TEST_CASE("REST dex/devices/{id}: scoped denial carries the A4 envelope (correlation_id + "
          "permission)",
          "[pg][rest][dex][device][scope][a4]") {
    // The scoped gate is wired in production to require_scoped_permission, whose
    // denial now emits the A4 envelope. Here the harness's scoped_perm_fn stands in
    // for the gate and writes only a 403 status — so this test asserts the handler
    // surfaces the gate's status untouched (no data leak); the A4 *body* shape is
    // pinned at the helper level in test_auth_routes.cpp.
    // KNOWN GAP (governance #1549 QE-SHOULD): this test does NOT prove the
    // /api/v1/dex/devices/{id} handler is wired to the A4-emitting
    // require_scoped_permission — that binding is accepted as untested at this unit
    // boundary (the harness stub stands in for the gate).
    RestGsHarness h;
    h.deny_scoped_agent = "WS-9";
    auto res = h.sink.Get("/api/v1/dex/devices/WS-9?window=all");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.audit_log.empty());
}

// #1549 governance consistency-B1: the per-device PII REST siblings must fail closed
// on a dropped audit row, same as GET /dex/devices/{id}.

TEST_CASE("REST guaranteed-state/events: agent-scoped audit failure → 503, no PII, Sec-Audit-Failed",
          "[pg][rest][dex][events][audit]") {
    RestGsHarness h;
    h.seed_obs("o1", "WS-1", "process.crashed", "chrome.exe", "windows", "2026-06-10T10:00:00Z");
    h.audit_succeeds = false;
    // agent_id filter = individual-identifying behavioral PII → audited + fail-closed.
    auto res = h.sink.Get("/api/v1/guaranteed-state/events?agent_id=WS-1");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(res->body.find("chrome.exe") == std::string::npos); // no PII leaked
    // A4 envelope on the fail-closed body (#1651 review K2): correlation_id + retry_after_ms,
    // parity with the /dex/devices/{id} + baseline siblings.
    CHECK_FALSE(res->get_header_value("X-Correlation-Id").empty());
    auto j = nlohmann::json::parse(res->body);
    CHECK_FALSE(j["error"]["correlation_id"].get<std::string>().empty());
    CHECK(j["error"]["retry_after_ms"].get<int>() == 5000);
}

// #1651 review K5: the converted route's catch arm (a throwing audit_fn) was only
// covered by the helper unit test, not end-to-end here. Pin it at the route level.
TEST_CASE("REST guaranteed-state/events: agent-scoped throwing audit → 503, A4, Sec-Audit-Failed",
          "[pg][rest][dex][events][audit]") {
    RestGsHarness h;
    h.seed_obs("o1", "WS-1", "process.crashed", "chrome.exe", "windows", "2026-06-10T10:00:00Z");
    h.audit_throws = true; // bad_alloc-class throw — caught by the shared helper
    auto res = h.sink.Get("/api/v1/guaranteed-state/events?agent_id=WS-1");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(res->body.find("chrome.exe") == std::string::npos);
}

// SEC-3: was "NO agent_id filter is a bulk query — not gated by audit" — that
// was the disclosure-adjacent gap (an un-audited fleet-wide fan-out of
// identity-linked agent_id + detail_json rows). The fleet shape is now
// audited and fails closed exactly like the agent-scoped shape above.
TEST_CASE("REST guaranteed-state/events: NO agent_id (fleet) query is now audited, fail-closed on "
          "a persist failure",
          "[pg][rest][dex][events][audit]") {
    RestGsHarness h;
    h.seed_obs("o1", "WS-1", "process.crashed", "chrome.exe", "windows", "2026-06-10T10:00:00Z");
    h.audit_succeeds = false;
    auto res = h.sink.Get("/api/v1/guaranteed-state/events");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(res->body.find("chrome.exe") == std::string::npos);
}

TEST_CASE("REST dex/signals/{obs_type}: audit failure → 503, no device list, Sec-Audit-Failed",
          "[pg][rest][dex][signals][audit]") {
    RestGsHarness h;
    h.seed_obs("o1", "WS-1", "process.crashed", "chrome.exe", "windows", "2026-06-10T10:00:00Z");
    h.audit_succeeds = false;
    auto res = h.sink.Get("/api/v1/dex/signals/process.crashed?window=all",
                          h.status_route_headers());
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(res->body.find("WS-1") == std::string::npos); // the agent_id list must not leak
    // A4 envelope on the fail-closed body (#1651 review K2).
    CHECK_FALSE(res->get_header_value("X-Correlation-Id").empty());
    auto j = nlohmann::json::parse(res->body);
    CHECK_FALSE(j["error"]["correlation_id"].get<std::string>().empty());
    CHECK(j["error"]["retry_after_ms"].get<int>() == 5000);
}

// #1651 review K5: route-level catch-arm coverage for the converted dex.signal route.
TEST_CASE("REST dex/signals/{obs_type}: throwing audit → 503, A4, Sec-Audit-Failed",
          "[pg][rest][dex][signals][audit]") {
    RestGsHarness h;
    h.seed_obs("o1", "WS-1", "process.crashed", "chrome.exe", "windows", "2026-06-10T10:00:00Z");
    h.audit_throws = true; // caught by the shared helper, must still fail closed
    auto res = h.sink.Get("/api/v1/dex/signals/process.crashed?window=all",
                          h.status_route_headers());
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(res->body.find("WS-1") == std::string::npos);
}

TEST_CASE("REST dex.scope: per-OS coverage returned, NOT audited", "[pg][rest][dex][scope]") {
    RestGsHarness h;
    h.seed_obs("o1", "WS-1", "process.crashed", "chrome.exe", "windows", "2026-06-10T10:00:00Z");
    h.seed_obs("o2", "MB-1", "process.crashed", "Safari", "macos", "2026-06-10T11:00:00Z");
    h.seed_obs("o3", "MB-1", "storage.low", "disk", "macos", "2026-06-10T12:00:00Z");

    auto res = h.sink.Get("/api/v1/dex/scope?window=all");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    REQUIRE(j["data"].is_array());

    int64_t macos_types = -1;
    for (const auto& row : j["data"]) {
        if (row["platform"].get<std::string>() == "macos")
            macos_types = row["distinct_types"].get<int64_t>();
    }
    CHECK(macos_types == 2); // process.crashed + storage.low
    CHECK(h.audit_log.empty());
}

TEST_CASE("REST dex.signals/{type}: drill-down fires dex.signal.view audit + returns the shape",
          "[pg][rest][dex][signals][audit]") {
    RestGsHarness h;
    h.seed_obs("o1", "WS-1", "process.crashed", "chrome.exe", "windows", "2026-06-10T10:00:00Z");
    h.seed_obs("o2", "WS-2", "process.crashed", "chrome.exe", "windows", "2026-06-10T11:00:00Z");

    auto res = h.sink.Get("/api/v1/dex/signals/process.crashed?window=all",
                          h.status_route_headers());
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    REQUIRE(j["data"]["obs_type"].get<std::string>() == "process.crashed");
    REQUIRE(j["data"]["subjects"].is_array());
    REQUIRE(j["data"]["by_os"].is_array());
    REQUIRE(j["data"]["devices"].is_array());
    REQUIRE(j["data"]["by_day"].is_array());
    CHECK(j["data"]["devices"].size() == 2); // WS-1 + WS-2
    CHECK(j["data"]["subjects"][0]["subject"].get<std::string>() == "chrome.exe");

    // Behavioral-PII access → exactly one dex.signal.view, same target shape as
    // the /fragments/dex/catalogue/signal route (governance B4).
    REQUIRE(h.audit_log.size() == 1);
    const auto& a = h.audit_log[0];
    CHECK(a.action == "dex.signal.view");
    CHECK(a.result == "success");
    CHECK(a.target_type == "ObsType");
    CHECK(a.target_id == "process.crashed");
}

TEST_CASE("REST dex.signals/{type}: os filter scopes subjects/devices/by_day (A1 parity)",
          "[pg][rest][dex][signals]") {
    RestGsHarness h;
    h.seed_obs("w1", "WS-1", "process.crashed", "chrome.exe", "windows", "2026-06-10T10:00:00Z");
    h.seed_obs("w2", "WS-2", "process.crashed", "outlook.exe", "windows", "2026-06-10T11:00:00Z");
    h.seed_obs("m1", "MAC-1", "process.crashed", "Safari", "macos", "2026-06-10T12:00:00Z");

    // Windows lens: subjects/devices/by_day all Windows-only, never MAC-1/Safari.
    auto win = h.sink.Get("/api/v1/dex/signals/process.crashed?window=all&os=windows",
                          h.status_route_headers());
    REQUIRE(win);
    CHECK(win->status == 200);
    auto jw = nlohmann::json::parse(win->body);
    CHECK(jw["data"]["os"].get<std::string>() == "windows");
    REQUIRE(jw["data"]["devices"].size() == 2);
    for (const auto& d : jw["data"]["devices"])
        CHECK(d["agent_id"].get<std::string>() != "MAC-1");
    bool win_has_safari = false;
    for (const auto& s : jw["data"]["subjects"])
        if (s["subject"].get<std::string>() == "Safari") win_has_safari = true;
    CHECK_FALSE(win_has_safari);                 // subjects scoped
    REQUIRE(jw["data"]["by_day"].size() == 1);   // all on 06-10
    CHECK(jw["data"]["by_day"][0]["count"].get<int64_t>() == 2); // 2 Windows events, not 3
    CHECK(jw["data"]["by_os"].size() == 2);      // by_os stays cross-OS even under a filter

    // macOS lens: subjects/devices/by_day all macOS-only.
    auto mac = h.sink.Get("/api/v1/dex/signals/process.crashed?window=all&os=macos",
                          h.status_route_headers());
    REQUIRE(mac);
    auto jm = nlohmann::json::parse(mac->body);
    CHECK(jm["data"]["os"].get<std::string>() == "macos");
    REQUIRE(jm["data"]["devices"].size() == 1);
    CHECK(jm["data"]["devices"][0]["agent_id"].get<std::string>() == "MAC-1");
    REQUIRE(jm["data"]["subjects"].size() == 1);
    CHECK(jm["data"]["subjects"][0]["subject"].get<std::string>() == "Safari");
    REQUIRE(jm["data"]["by_day"].size() == 1);
    CHECK(jm["data"]["by_day"][0]["count"].get<int64_t>() == 1);

    // No os param = all-OS (backward compatible).
    auto all = h.sink.Get("/api/v1/dex/signals/process.crashed?window=all",
                          h.status_route_headers());
    REQUIRE(all);
    auto ja = nlohmann::json::parse(all->body);
    CHECK(ja["data"]["os"].get<std::string>() == "all");
    CHECK(ja["data"]["devices"].size() == 3);
}

TEST_CASE("REST dex.signals/{type}: well-formed but absent type → 200 empty arrays (still audited)",
          "[pg][rest][dex][signals]") {
    RestGsHarness h; // empty store
    auto res = h.sink.Get("/api/v1/dex/signals/process.crashed?window=all",
                          h.status_route_headers());
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["data"]["subjects"].empty());
    CHECK(j["data"]["devices"].empty());
    // The operator requested an individual-identifying view; audit the access
    // regardless of whether the read-model happened to hold matching rows.
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == "dex.signal.view");
}

TEST_CASE("REST dex.signals/{type}: malformed obs_type → 400, no audit", "[pg][rest][dex][signals]") {
    RestGsHarness h;
    // require_fleet_read runs BEFORE the obs_type charset/length validation
    // (WS-A4 PR-1 fix round) — a real session is needed to reach that 400
    // at all now, exactly like the fleet /status route's own gate.
    auto res = h.sink.Get("/api/v1/dex/signals/foo!bar?window=all", h.status_route_headers());
    REQUIRE(res);
    CHECK(res->status == 400);
    // Validation precedes audit — a rejected malformed request leaves no trace
    // of a behavioral-view access that never happened.
    CHECK(h.audit_log.empty());
}

TEST_CASE("REST dex.signals/{type}: invalid limit → 400", "[pg][rest][dex][signals]") {
    RestGsHarness h;
    auto res = h.sink.Get("/api/v1/dex/signals/process.crashed?limit=-3",
                          h.status_route_headers());
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(h.audit_log.empty());
}

TEST_CASE("REST dex.signals/{type}: a trailing-garbage limit is a 400 not its prefix (#4644)",
          "[pg][rest][dex][signals][numeric_params]") {
    RestGsHarness h;
    for (const char* q : {"limit=10abc", "limit=1e1", "limit=0x10", "limit="}) {
        INFO(q);
        auto res = h.sink.Get(std::string("/api/v1/dex/signals/process.crashed?") + q,
                              h.status_route_headers());
        REQUIRE(res);
        CHECK(res->status == 400);
    }
    CHECK(h.audit_log.empty());
}

// WS-A4 PR-1 Gate 7 fix round: superseded by "REST
// dex/signals/{obs_type}: permission denied -> 403 before any audit" above
// — this route reverted off `require_fleet_read`/real RBAC gating back onto
// the harness's bare `perm_fn` stand-in (`grant_perms`), so the real
// `rbac_.set_rbac_enabled` composition this test exercised no longer
// applies to it.

// ── Name-anchored, device-applicable Guardian compliance ─────────────────────
// GET /api/v1/guaranteed-state/device-compliance?baseline={name}&agent_id={id}

TEST_CASE("REST gs.device-compliance: applicable subset — only reported guards, keyed by name",
          "[pg][rest][guaranteed_state][baseline]") {
    RestGsHarness h;
    h.seed_rule("r1", "Firewall on");
    h.seed_rule("r2", "RDP NLA");
    h.seed_rule("r3", "BitLocker");
    // One shared "ServiceNow Compliance" Baseline carrying a SUPERSET of 3 guards.
    h.seed_deployed_baseline("ServiceNow Compliance", {"r1", "r2", "r3"});
    // WS-1 only ever armed/reported r1 + r2 (r3's scope_expr excludes WS-1) — so r3
    // is out of scope for WS-1 and must be ABSENT, not pending.
    h.seed_status("e1", "WS-1", "r1", "guard.compliant", "2026-06-20T10:00:00Z");
    h.seed_status("e2", "WS-1", "r2", "drift.detected", "2026-06-20T11:00:00Z");

    // Name keyed via query param; the space is percent-encoded (parse_query_text decodes).
    auto res = h.sink.Get("/api/v1/guaranteed-state/device-compliance"
                          "?baseline=ServiceNow%20Compliance&agent_id=WS-1");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    // A1 envelope: ok_json() wraps the payload as {data:..., meta:...}.
    CHECK(j.contains("data"));
    CHECK(j.contains("meta"));
    auto& d = j["data"];
    CHECK(d["baseline"]["name"].get<std::string>() == "ServiceNow Compliance");
    CHECK(d["deployed"].get<bool>() == true);
    CHECK(d["agent_id"].get<std::string>() == "WS-1");
    // Applicable subset = the 2 guards WS-1 reported; r3 (out of scope) is absent.
    CHECK(d["total_guards"].get<int>() == 2);
    CHECK(d["compliant"].get<int>() == 1);
    CHECK(d["drifted"].get<int>() == 1);
    CHECK(d["errored"].get<int>() == 0);
    CHECK(d["pending"].get<int>() == 0);
    CHECK(d["total_guards"].get<int>() == d["compliant"].get<int>() + d["drifted"].get<int>()
                                             + d["errored"].get<int>() + d["pending"].get<int>());
    CHECK(d["last_updated"].get<std::string>() == "2026-06-20T11:00:00Z");
    REQUIRE(d["guards"].is_array());
    CHECK(d["guards"].size() == 2);
    bool saw_r3 = false, saw_named = false;
    for (auto& g : d["guards"]) {
        if (g["rule_id"].get<std::string>() == "r3")
            saw_r3 = true;
        if (g["rule_id"].get<std::string>() == "r1")
            saw_named = g["name"].get<std::string>() == "Firewall on"
                        && g["status"].get<std::string>() == "compliant"
                        && !g["updated_at"].is_null();
    }
    CHECK_FALSE(saw_r3); // out-of-scope guard absent (not pending)
    CHECK(saw_named);
    bool audited = false;
    for (auto& a : h.audit_log)
        if (a.action == "guardian.device.view" && a.target_id == "WS-1")
            audited = true;
    CHECK(audited);
}

TEST_CASE("REST gs.device-compliance: per-machine variation from one shared baseline",
          "[pg][rest][guaranteed_state][baseline]") {
    RestGsHarness h;
    h.seed_rule("r1", "G1");
    h.seed_rule("r2", "G2");
    h.seed_rule("r3", "G3");
    // Same Baseline, same NAME; each device armed a DIFFERENT subset (per-guard scope_expr)
    // and so reported a different subset — the heart of "different machines, different guards".
    h.seed_deployed_baseline("ServiceNow Compliance", {"r1", "r2", "r3"});
    h.seed_status("a1", "WS-1", "r1", "guard.compliant", "2026-06-20T10:00:00Z");
    h.seed_status("b1", "WS-2", "r1", "guard.compliant", "2026-06-20T10:00:00Z");
    h.seed_status("b2", "WS-2", "r2", "guard.compliant", "2026-06-20T10:00:00Z");
    h.seed_status("b3", "WS-2", "r3", "drift.detected", "2026-06-20T10:00:00Z");

    auto j1 = nlohmann::json::parse(
        h.sink
            .Get("/api/v1/guaranteed-state/device-compliance"
                 "?baseline=ServiceNow%20Compliance&agent_id=WS-1")
            ->body);
    CHECK(j1["data"]["total_guards"].get<int>() == 1); // only r1 applies to WS-1
    // Identity, not just count: WS-1's applicable set is EXACTLY {r1} — a route that
    // returned the wrong guard (r2/r3) would pass a count-only check.
    {
        bool ws1_r1 = false, ws1_other = false;
        for (auto& g : j1["data"]["guards"]) {
            if (g["rule_id"].get<std::string>() == "r1") ws1_r1 = true;
            else ws1_other = true;
        }
        CHECK(ws1_r1);
        CHECK_FALSE(ws1_other);
    }

    auto j2 = nlohmann::json::parse(
        h.sink
            .Get("/api/v1/guaranteed-state/device-compliance"
                 "?baseline=ServiceNow%20Compliance&agent_id=WS-2")
            ->body);
    CHECK(j2["data"]["total_guards"].get<int>() == 3); // all three apply to WS-2
    CHECK(j2["data"]["drifted"].get<int>() == 1);
    // Identity: WS-2 sees {r1,r2,r3} and r3 specifically is the drifted one.
    {
        std::string s_r1, s_r2, s_r3;
        for (auto& g : j2["data"]["guards"]) {
            const auto id = g["rule_id"].get<std::string>();
            if (id == "r1") s_r1 = g["status"].get<std::string>();
            else if (id == "r2") s_r2 = g["status"].get<std::string>();
            else if (id == "r3") s_r3 = g["status"].get<std::string>();
        }
        CHECK(s_r1 == "compliant");
        CHECK(s_r2 == "compliant");
        CHECK(s_r3 == "drifted");
    }
}

TEST_CASE("REST gs.device-compliance: verdicts are isolated per agent (WHERE agent_id)",
          "[pg][rest][guaranteed_state][baseline]") {
    RestGsHarness h;
    h.seed_rule("r1", "G1");
    h.seed_rule("r2", "G2");
    h.seed_deployed_baseline("B", {"r1", "r2"});
    // WS-1 all compliant; WS-2 all errored — the WS-2 rows must not bleed into WS-1.
    h.seed_status("a1", "WS-1", "r1", "guard.compliant", "2026-06-20T10:00:00Z");
    h.seed_status("a2", "WS-1", "r2", "guard.compliant", "2026-06-20T10:00:00Z");
    h.seed_status("b1", "WS-2", "r1", "guard.unhealthy", "2026-06-20T10:00:00Z");
    h.seed_status("b2", "WS-2", "r2", "guard.unhealthy", "2026-06-20T10:00:00Z");

    auto res = h.sink.Get("/api/v1/guaranteed-state/device-compliance?baseline=B&agent_id=WS-1");
    REQUIRE(res);
    auto j = nlohmann::json::parse(res->body);
    auto& d = j["data"];
    CHECK(d["compliant"].get<int>() == 2);
    CHECK(d["errored"].get<int>() == 0); // WS-2's errored verdicts must not leak here
    CHECK(d["pending"].get<int>() == 0);

    // The same data, queried for WS-2, positively exercises the errored bucket
    // (guard.unhealthy -> "errored" via event_state_from_type) and confirms the
    // counts are isolated in both directions.
    auto res2 = h.sink.Get("/api/v1/guaranteed-state/device-compliance?baseline=B&agent_id=WS-2");
    REQUIRE(res2);
    auto j2 = nlohmann::json::parse(res2->body);
    auto& d2 = j2["data"];
    CHECK(d2["errored"].get<int>() == 2);
    CHECK(d2["compliant"].get<int>() == 0);
    CHECK(d2["pending"].get<int>() == 0);
}

TEST_CASE("REST gs.device-compliance: a guard.errored lifecycle event reports the guard as errored (C-1)",
          "[pg][rest][guaranteed_state][baseline]") {
    RestGsHarness h;
    h.seed_rule("r1", "Firewall on");
    h.seed_deployed_baseline("B", {"r1"});
    // WS-1: compliant, then the guard itself errors (guard.errored, NOT guard.unhealthy).
    // The census must keep the LATER errored verdict, not the earlier compliant one.
    h.seed_status("e1", "WS-1", "r1", "guard.compliant", "2026-06-20T10:00:00Z");
    h.seed_status("e2", "WS-1", "r1", "guard.errored", "2026-06-20T10:01:00Z");
    // WS-2: compliant only -- must stay compliant (per-agent isolation).
    h.seed_status("e3", "WS-2", "r1", "guard.compliant", "2026-06-20T10:00:00Z");

    auto res = h.sink.Get("/api/v1/guaranteed-state/device-compliance?baseline=B&agent_id=WS-1");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto d = nlohmann::json::parse(res->body)["data"];
    CHECK(d["total_guards"].get<int>() == 1);
    CHECK(d["errored"].get<int>() == 1);
    CHECK(d["compliant"].get<int>() == 0);
    CHECK(d["drifted"].get<int>() == 0);
    CHECK(d["pending"].get<int>() == 0);
    REQUIRE(d["guards"].is_array());
    REQUIRE(d["guards"].size() == 1);
    CHECK(d["guards"][0]["rule_id"].get<std::string>() == "r1");
    CHECK(d["guards"][0]["status"].get<std::string>() == "errored");
    CHECK(d["guards"][0]["updated_at"].get<std::string>() == "2026-06-20T10:01:00Z");

    auto res2 = h.sink.Get("/api/v1/guaranteed-state/device-compliance?baseline=B&agent_id=WS-2");
    REQUIRE(res2);
    auto d2 = nlohmann::json::parse(res2->body)["data"];
    CHECK(d2["total_guards"].get<int>() == 1);
    CHECK(d2["errored"].get<int>() == 0);
    CHECK(d2["compliant"].get<int>() == 1);
    REQUIRE(d2["guards"].size() == 1);
    CHECK(d2["guards"][0]["status"].get<std::string>() == "compliant");
}

TEST_CASE("REST gs.device-compliance: a reported guard NOT in the deployed snapshot is excluded",
          "[pg][rest][guaranteed_state][baseline]") {
    // The denominator is deployed_snapshot ∩ reported. This exercises the OTHER side
    // of the intersection: a guard the device REPORTED but that is NOT a member of the
    // deployed Baseline (left over from a prior Baseline, or retired post-deploy) must
    // be excluded. An implementation that filtered only by agent_id — forgetting the
    // snapshot filter — would wrongly include r-extra and pass every other test here.
    RestGsHarness h;
    h.seed_rule("r1", "In snapshot");
    h.seed_rule("r-extra", "Reported but not a member");
    h.seed_deployed_baseline("B", {"r1"}); // snapshot = {r1} ONLY
    h.seed_status("a1", "WS-1", "r1", "guard.compliant", "2026-06-20T10:00:00Z");
    h.seed_status("a2", "WS-1", "r-extra", "guard.compliant", "2026-06-20T11:00:00Z");

    auto res = h.sink.Get("/api/v1/guaranteed-state/device-compliance?baseline=B&agent_id=WS-1");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    auto& d = j["data"];
    CHECK(d["total_guards"].get<int>() == 1); // only r1 — the snapshot bounds it
    CHECK(d["compliant"].get<int>() == 1);
    bool saw_extra = false;
    for (auto& g : d["guards"])
        if (g["rule_id"].get<std::string>() == "r-extra")
            saw_extra = true;
    CHECK_FALSE(saw_extra); // reported-but-not-a-member guard is excluded
}

TEST_CASE("REST gs.device-compliance: unknown agent on a deployed baseline → empty applicable set",
          "[pg][rest][guaranteed_state][baseline]") {
    RestGsHarness h;
    h.seed_rule("r1", "G1");
    h.seed_rule("r2", "G2");
    h.seed_deployed_baseline("B", {"r1", "r2"});
    // A device that has reported nothing has no applicable guards (report-driven):
    // existence-oracle-safe — 200 with an empty set, never a per-guard enumeration.
    auto res = h.sink.Get("/api/v1/guaranteed-state/device-compliance?baseline=B&agent_id=ghost");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    auto& d = j["data"];
    CHECK(d["deployed"].get<bool>() == true);
    CHECK(d["total_guards"].get<int>() == 0);
    CHECK(d["pending"].get<int>() == 0);
    REQUIRE(d["guards"].is_array());
    CHECK(d["guards"].empty());
    CHECK(d["last_updated"].is_null());
}

TEST_CASE("REST gs.device-compliance: draft baseline → deployed:false, no guards",
          "[pg][rest][guaranteed_state][baseline]") {
    RestGsHarness h;
    h.seed_rule("r1", "G1");
    // Members set but never deployed → empty deployed_snapshot.
    Baseline b;
    b.name = "Draft B";
    auto bid = h.baseline_store->create_baseline(b);
    REQUIRE(bid.has_value());
    REQUIRE(h.baseline_store->set_members(*bid, {"r1"}).has_value());

    auto res = h.sink.Get("/api/v1/guaranteed-state/device-compliance?baseline=Draft%20B&agent_id=WS-1");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    auto& d = j["data"];
    CHECK(d["deployed"].get<bool>() == false);
    CHECK(d["total_guards"].get<int>() == 0);
    REQUIRE(d["guards"].is_array());
    CHECK(d["guards"].empty());
}

TEST_CASE("REST gs.device-compliance: unknown baseline name → 404 + not_found audit",
          "[pg][rest][guaranteed_state][baseline]") {
    RestGsHarness h;
    auto res = h.sink.Get(
        "/api/v1/guaranteed-state/device-compliance?baseline=NoSuchBaseline&agent_id=WS-1");
    REQUIRE(res);
    CHECK(res->status == 404);
    // The attempt is still audited (enumeration trail), but result reflects the
    // miss — not "success" — so a 404 probe stream stays distinguishable.
    bool not_found_audited = false;
    for (auto& a : h.audit_log)
        if (a.action == "guardian.device.view" && a.target_id == "WS-1" &&
            a.result == "not_found")
            not_found_audited = true;
    CHECK(not_found_audited);
}

// #2146 Batch B1 review fix, REST-side symmetry - mirrors the two MCP
// fault-injection tests pinning guardian_device_compliance_rollup's
// pii_access_began split (test_mcp_server.cpp, "MCP Guardian:
// get_guardian_device_compliance leaves NO audit row.../audits FAILURE...")
// - this route calls the SAME shared model function, and a symmetric REST-
// side regression test was missing (Gate 4/6 finding).

TEST_CASE("REST gs.device-compliance: leaves NO audit row on a pre-PII "
          "baseline-lookup degrade",
          "[pg][rest][guaranteed_state][baseline]") {
    RestGsHarness h;
    // Degrade BEFORE any lookup - the baseline itself can never be found.
    {
        auto lease = h.bl_pool->try_acquire_for(std::chrono::seconds{5});
        REQUIRE(lease);
        yuzu::server::pg::PgResult drop = yuzu::server::pg::exec_params(
            lease.get(), "DROP SCHEMA baseline_store CASCADE", std::vector<std::string>{});
        REQUIRE(drop.status() == PGRES_COMMAND_OK);
    }
    auto res = h.sink.Get(
        "/api/v1/guaranteed-state/device-compliance?baseline=ServiceNow%20Compliance&agent_id=WS-1");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(h.audit_log.empty()); // no PII was looked up - no audit row owed
}

TEST_CASE("REST gs.device-compliance: audits FAILURE on a post-baseline-found "
          "degrade (PII already touched)",
          "[pg][rest][guaranteed_state][baseline]") {
    RestGsHarness h;
    h.seed_rule("r1", "guard-one");
    h.seed_deployed_baseline("ServiceNow Compliance", {"r1"});

    // Degrade AFTER the baseline is real and deployed - the baseline lookup
    // and deployed_member_rule_ids (both BaselineStore) still succeed;
    // rule_names_for/agent_rule_statuses_for_agent (GuaranteedStateStore) fail.
    {
        auto lease = h.gs_pool->try_acquire_for(std::chrono::seconds{5});
        REQUIRE(lease);
        yuzu::server::pg::PgResult drop = yuzu::server::pg::exec_params(
            lease.get(), "DROP SCHEMA guaranteed_state_store CASCADE",
            std::vector<std::string>{});
        REQUIRE(drop.status() == PGRES_COMMAND_OK);
    }
    auto res = h.sink.Get(
        "/api/v1/guaranteed-state/device-compliance?baseline=ServiceNow%20Compliance&agent_id=WS-1");
    REQUIRE(res);
    CHECK(res->status == 503);
    bool failure_audited = false;
    for (auto& a : h.audit_log)
        if (a.action == "guardian.device.view" && a.target_id == "WS-1" &&
            a.result == "failure")
            failure_audited = true;
    CHECK(failure_audited);
}

TEST_CASE("REST gs.device-compliance: deployed-but-empty baseline → deployed:true, no guards",
          "[pg][rest][guaranteed_state][baseline]") {
    RestGsHarness h;
    // A genuinely deployed Baseline with zero members (snapshot "[]") — distinct
    // from a draft (deployed:false). A consumer must branch on `deployed`, not on
    // total_guards, to decide "No Baseline Deployed".
    h.seed_deployed_baseline("Empty Deployed", {});
    auto res = h.sink.Get(
        "/api/v1/guaranteed-state/device-compliance?baseline=Empty%20Deployed&agent_id=WS-1");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    auto& d = j["data"];
    CHECK(d["deployed"].get<bool>() == true);
    CHECK(d["total_guards"].get<int>() == 0);
    REQUIRE(d["guards"].is_array());
    CHECK(d["guards"].empty());
    // UP-2/comp-1/er-1: deployed but zero applicable Guards reported → NOT assessable.
    // A consumer MUST read assessable:false and refuse to compute a 0/0 compliance %
    // (the green-wash this flag exists to prevent). snapshot_total is the deployed
    // member count (0 here).
    CHECK(d["assessable"].get<bool>() == false);
    CHECK(d["snapshot_total"].get<int>() == 0);
}

TEST_CASE("REST gs.device-compliance: permission gate runs before audit",
          "[pg][rest][guaranteed_state][baseline][rbac]") {
    RestGsHarness h;
    h.seed_rule("r1", "G1");
    h.seed_deployed_baseline("B", {"r1"});
    h.grant_perms = false; // scoped_perm_fn denies → 403
    auto res = h.sink.Get("/api/v1/guaranteed-state/device-compliance?baseline=B&agent_id=WS-1");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.audit_log.empty());
}

TEST_CASE("REST gs.device-compliance: per-device scope — out-of-scope agent 403, in-scope 200",
          "[pg][rest][guaranteed_state][baseline][rbac]") {
    RestGsHarness h;
    h.seed_rule("r1", "G1");
    h.seed_deployed_baseline("B", {"r1"});
    h.seed_status("e1", "WS-1", "r1", "guard.compliant", "2026-06-20T10:00:00Z");
    h.seed_status("e2", "WS-2", "r1", "guard.compliant", "2026-06-20T10:00:00Z");

    // WS-1 is outside the caller's management-group scope → 403, and the gate runs
    // before the store read + audit (no leak, no audit row). Also proves the route
    // hands the scoped check the RIGHT device id (regression net vs flat perm_fn).
    h.scoped_deny_agent = "WS-1";
    auto denied =
        h.sink.Get("/api/v1/guaranteed-state/device-compliance?baseline=B&agent_id=WS-1");
    REQUIRE(denied);
    CHECK(denied->status == 403);
    CHECK(h.last_scoped_agent_id == "WS-1");
    CHECK(h.audit_log.empty());

    // WS-2 is in scope → 200.
    auto ok = h.sink.Get("/api/v1/guaranteed-state/device-compliance?baseline=B&agent_id=WS-2");
    REQUIRE(ok);
    CHECK(ok->status == 200);
    CHECK(h.last_scoped_agent_id == "WS-2");
}

TEST_CASE("REST gs.device-compliance: unwired scoped_perm_fn → fail-closed 503 (A4)",
          "[pg][rest][guaranteed_state][baseline][rbac]") {
    RestGsHarness h{/*live_deps=*/true, /*wire_scoped_perm=*/false};
    h.seed_rule("r1", "G1");
    h.seed_deployed_baseline("B", {"r1"});
    // With no scoped_perm_fn wired the route MUST fail closed (503) — never silently
    // fall back to the flat gate that would re-introduce the group-scoped lockout.
    auto res = h.sink.Get("/api/v1/guaranteed-state/device-compliance?baseline=B&agent_id=WS-1");
    REQUIRE(res);
    CHECK(res->status == 503);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["code"].get<int>() == 503);
    CHECK(j["error"].contains("correlation_id"));
    CHECK(j["meta"]["api_version"] == "v1");
    CHECK(h.audit_log.empty()); // fail-closed before any audit
}

TEST_CASE("REST gs.device-compliance: query-param validation — required + length cap (256)",
          "[pg][rest][guaranteed_state][baseline]") {
    RestGsHarness h;
    h.seed_rule("r1", "G1");
    h.seed_deployed_baseline("B", {"r1"});

    // Missing baseline → 400 A4.
    auto miss_b = h.sink.Get("/api/v1/guaranteed-state/device-compliance?agent_id=WS-1");
    REQUIRE(miss_b);
    CHECK(miss_b->status == 400);
    // Missing agent_id → 400 A4.
    auto miss_a = h.sink.Get("/api/v1/guaranteed-state/device-compliance?baseline=B");
    REQUIRE(miss_a);
    CHECK(miss_a->status == 400);

    // 256-char baseline name is AT the cap → passes length → reaches the store →
    // 404 (unknown name), proving the cap did not bite a valid-length value.
    const std::string n256(256, 'x');
    auto ok_b = h.sink.Get(
        "/api/v1/guaranteed-state/device-compliance?baseline=" + n256 + "&agent_id=WS-1");
    REQUIRE(ok_b);
    CHECK(ok_b->status == 404);

    // 257-char baseline name is past the cap → 400 A4.
    const std::string n257(257, 'x');
    auto bad_b = h.sink.Get(
        "/api/v1/guaranteed-state/device-compliance?baseline=" + n257 + "&agent_id=WS-1");
    REQUIRE(bad_b);
    CHECK(bad_b->status == 400);
    auto jb = nlohmann::json::parse(bad_b->body);
    CHECK(jb["error"]["code"].get<int>() == 400);
    CHECK(jb["error"].contains("correlation_id"));

    // 257-char agent_id is independently capped → 400 A4 (baseline is a valid name).
    const std::string a257(257, 'a');
    auto bad_a =
        h.sink.Get("/api/v1/guaranteed-state/device-compliance?baseline=B&agent_id=" + a257);
    REQUIRE(bad_a);
    CHECK(bad_a->status == 400);
    CHECK(nlohmann::json::parse(bad_a->body)["error"].contains("correlation_id"));

    // 256-char agent_id is AT the cap → passes → deployed baseline → 200 (empty set).
    const std::string a256(256, 'a');
    auto ok_a =
        h.sink.Get("/api/v1/guaranteed-state/device-compliance?baseline=B&agent_id=" + a256);
    REQUIRE(ok_a);
    CHECK(ok_a->status == 200);
}

TEST_CASE("REST gs.device-compliance: control characters in a param → 400, no audit",
          "[pg][rest][guaranteed_state][baseline]") {
    RestGsHarness h;
    h.seed_rule("r1", "G1");
    h.seed_deployed_baseline("B", {"r1"});

    // A newline (%0A) in the name would forge lines in the guardian.device.view audit
    // detail; the route swapped a charset-restricted path regex for arbitrary query
    // bytes, so control bytes (< 0x20) are re-rejected before the scope gate / store.
    auto crlf = h.sink.Get(
        "/api/v1/guaranteed-state/device-compliance?baseline=ok%0Aevil&agent_id=WS-1");
    REQUIRE(crlf);
    CHECK(crlf->status == 400);
    auto j = nlohmann::json::parse(crlf->body);
    CHECK(j["error"]["code"].get<int>() == 400);
    CHECK(j["error"].contains("correlation_id"));
    // Rejected before the scoped-perm gate and the audit emit → no audit row.
    CHECK(h.audit_log.empty());

    // A NUL (%00) in agent_id — would truncate the SQL bind while the audit logged the
    // full string; also rejected.
    auto nul = h.sink.Get(
        "/api/v1/guaranteed-state/device-compliance?baseline=B&agent_id=WS%00x");
    REQUIRE(nul);
    CHECK(nul->status == 400);
}

TEST_CASE("REST gs.device-compliance: audit-persist failure → 503 fail-closed, withholds data",
          "[pg][rest][guaranteed_state][baseline][audit]") {
    RestGsHarness h;
    h.seed_rule("r1", "G1");
    h.seed_deployed_baseline("B", {"r1"});
    h.seed_status("e1", "WS-1", "r1", "guard.compliant", "2026-06-20T10:00:00Z");
    h.audit_succeeds = false; // guardian.device.view row fails to persist

    auto res = h.sink.Get("/api/v1/guaranteed-state/device-compliance?baseline=B&agent_id=WS-1");
    REQUIRE(res);
    // FAIL-CLOSED (parity with GET /dex/devices/{id}, governance #1549): a behavioral-PII
    // read refuses to serve when the evidence row is known-lost — 503 + Sec-Audit-Failed,
    // the compliance body is WITHHELD (A4 envelope, no `data`), with a retry hint.
    CHECK(res->status == 503);
    REQUIRE(res->has_header("Sec-Audit-Failed"));
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["code"].get<int>() == 503);
    CHECK(j["error"].contains("correlation_id"));
    CHECK_FALSE(j.contains("data")); // PII withheld, not served with a degraded flag
    CHECK(h.audit_log.size() == 1);  // the access attempt fired (then failed to persist)
    // cons-1: X-Correlation-Id is set on EVERY path and equals the A4 body cid (the
    // header and body never diverge — parity with the dex.device.view sibling).
    REQUIRE(res->has_header("X-Correlation-Id"));
    CHECK(res->get_header_value("X-Correlation-Id") ==
          j["error"]["correlation_id"].get<std::string>());
}

TEST_CASE("REST gs.device-compliance: a throwing audit_fn → 503 fail-closed, not 500",
          "[pg][rest][guaranteed_state][baseline][audit]") {
    RestGsHarness h;
    h.seed_rule("r1", "G1");
    h.seed_deployed_baseline("B", {"r1"});
    h.seed_status("e1", "WS-1", "r1", "guard.compliant", "2026-06-20T10:00:00Z");
    h.audit_throws = true; // audit store raises mid-call

    auto res = h.sink.Get("/api/v1/guaranteed-state/device-compliance?baseline=B&agent_id=WS-1");
    REQUIRE(res);
    // A throw is mapped to a persist failure (try/catch) → 503, NOT an uncaught 500
    // (the bare #1549 template would 500; our try/catch closes that).
    CHECK(res->status == 503);
    REQUIRE(res->has_header("Sec-Audit-Failed"));
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["code"].get<int>() == 503);
    CHECK_FALSE(j.contains("data")); // qe-2: PII withheld on the throw path too
    CHECK(h.audit_log.empty()); // throw exits before the record → proves the catch arm
    REQUIRE(res->has_header("X-Correlation-Id")); // cons-1
    CHECK(res->get_header_value("X-Correlation-Id") ==
          j["error"]["correlation_id"].get<std::string>());
}

TEST_CASE("REST gs.device-compliance: audit success → 200, no header, serves compliance",
          "[pg][rest][guaranteed_state][baseline][audit]") {
    RestGsHarness h; // default audit_succeeds == true
    h.seed_rule("r1", "G1");
    h.seed_deployed_baseline("B", {"r1"});
    h.seed_status("e1", "WS-1", "r1", "guard.compliant", "2026-06-20T10:00:00Z");

    auto res = h.sink.Get("/api/v1/guaranteed-state/device-compliance?baseline=B&agent_id=WS-1");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
    CHECK(res->has_header("X-Correlation-Id")); // cons-1: set on the success path too
    // Data is served only when the audit row landed.
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["data"]["total_guards"].get<int>() == 1);
    // assessable + snapshot_total are on the wire (UP-2/comp-1/er-1): a deployed
    // Baseline with a reported applicable Guard is assessable; snapshot_total is the
    // deployed-member count.
    CHECK(j["data"]["assessable"].get<bool>() == true);
    CHECK(j["data"]["snapshot_total"].get<int>() == 1);
}

TEST_CASE("REST gs.device-compliance: audit-fail + unknown baseline → 503 (fail-closed precedes 404)",
          "[pg][rest][guaranteed_state][baseline][audit]") {
    // The audit-fail 503 returns BEFORE the 404 branch, so an audit outage never reveals
    // baseline existence without durable evidence (anti-enumeration — deliberate).
    RestGsHarness h;
    h.audit_succeeds = false;
    auto res =
        h.sink.Get("/api/v1/guaranteed-state/device-compliance?baseline=NoSuch&agent_id=WS-1");
    REQUIRE(res);
    CHECK(res->status == 503); // NOT 404 — audit-fail wins
    REQUIRE(res->has_header("Sec-Audit-Failed"));
    CHECK(h.audit_log.size() == 1); // the not_found audit attempt fired
}

TEST_CASE("GuaranteedStateStore::rule_names_for resolves ONLY the requested ids",
          "[pg][guaranteed_state][store][rule_names]") {
    // Backs the perf fix: the device-compliance handler resolves guard names with
    // rule_names_for(guard_ids) instead of the full-catalogue rule_names(). Confirm
    // the bounded WHERE rule_id IN (...) returns names for exactly the requested ids.
    RestGsHarness h;
    h.seed_rule("r1", "Name One");
    h.seed_rule("r2", "Name Two");
    h.seed_rule("r3", "Name Three");

    // rule_names_for is now type-distinguishable (ADR-0038 catastrophic-read
    // set): std::expected<unordered_map<...>, std::string>. Not double-wrapped
    // like get_rule (the value type here IS the map, not an optional-of-map),
    // so a single REQUIRE(...has_value()) + arrow/deref suffices.
    auto m = h.store->rule_names_for({"r1", "r3"});
    REQUIRE(m.has_value());
    CHECK(m->size() == 2);
    CHECK((*m)["r1"] == "Name One");
    CHECK((*m)["r3"] == "Name Three");
    CHECK(m->find("r2") == m->end()); // r2 not requested → absent (scoped, not full read)

    auto empty_result = h.store->rule_names_for({});
    REQUIRE(empty_result.has_value());
    CHECK(empty_result->empty()); // empty input → empty map (success, not degrade), no query

    // An unknown id simply has no row — the map omits it (the handler then falls
    // back to rendering the rule_id).
    auto m2 = h.store->rule_names_for({"r1", "nope"});
    REQUIRE(m2.has_value());
    CHECK(m2->size() == 1);
    CHECK((*m2)["r1"] == "Name One");
}

TEST_CASE("REST gs.device-compliance: 404 uses the A4 envelope (code + correlation_id)",
          "[pg][rest][guaranteed_state][baseline]") {
    RestGsHarness h;
    auto res = h.sink.Get(
        "/api/v1/guaranteed-state/device-compliance?baseline=does-not-exist&agent_id=WS-1");
    REQUIRE(res);
    CHECK(res->status == 404);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["code"].get<int>() == 404);
    CHECK(j["error"].contains("correlation_id"));
    CHECK(j["error"]["message"].get<std::string>() == "baseline not found");
    CHECK(j["meta"]["api_version"] == "v1");
}

TEST_CASE("REST gs.device-compliance: route + schema are in the OpenAPI spec (A1 discoverability)",
          "[pg][rest][guaranteed_state][baseline][discovery]") {
    RestGsHarness h;
    auto res = h.sink.Get("/api/v1/openapi.json");
    REQUIRE(res);
    CHECK(res->status == 200);
    nlohmann::json spec;
    // Parsing validates the spec survived the C2026 string-literal split.
    REQUIRE_NOTHROW(spec = nlohmann::json::parse(res->body));
    REQUIRE(spec.contains("paths"));
    CHECK(spec["paths"].contains("/guaranteed-state/device-compliance"));
    REQUIRE(spec.contains("components"));
    REQUIRE(spec["components"].contains("schemas"));
    CHECK(spec["components"]["schemas"].contains("GuaranteedStateDeviceComplianceStatus"));
}

TEST_CASE("REST gs.device-compliance: unrecognized stored state folds into pending (invariant holds)",
          "[pg][rest][guaranteed_state][baseline]") {
    RestGsHarness h;
    h.seed_rule("r1", "G1");
    h.seed_deployed_baseline("B", {"r1"});
    // A corrupt/future state token the public ingest path can never write. The device
    // DID report r1 (so it is applicable), just with an unrecognized verdict.
    h.seed_raw_status("WS-1", "r1", "weird-future-state", "2026-06-20T10:00:00Z");

    auto res = h.sink.Get("/api/v1/guaranteed-state/device-compliance?baseline=B&agent_id=WS-1");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    auto& d = j["data"];
    CHECK(d["total_guards"].get<int>() == 1);
    CHECK(d["compliant"].get<int>() == 0);
    CHECK(d["drifted"].get<int>() == 0);
    CHECK(d["errored"].get<int>() == 0);
    CHECK(d["pending"].get<int>() == 1); // unrecognized state -> pending LABEL
    CHECK(d["total_guards"].get<int>() == d["compliant"].get<int>() + d["drifted"].get<int>()
                                             + d["errored"].get<int>() + d["pending"].get<int>());
    // hp-1: the device DID report (the row exists with a real timestamp), so the
    // timestamp is preserved INDEPENDENT of the unrecognized status label — both the
    // per-guard updated_at and the rolled-up last_updated carry it. (Previously these
    // were suppressed to null, conflating "reported, unknown token" with "never
    // reported" — a consumer watching last_updated could not tell them apart.)
    CHECK(d["last_updated"].get<std::string>() == "2026-06-20T10:00:00Z");
    REQUIRE(d["guards"].is_array());
    CHECK(d["guards"].size() == 1);
    CHECK(d["guards"][0]["status"].get<std::string>() == "pending");
    CHECK(d["guards"][0]["updated_at"].get<std::string>() == "2026-06-20T10:00:00Z");
}

TEST_CASE("REST gs.device-compliance: a snapshot guard whose rule was deleted drops out with its census row",
          "[pg][rest][guaranteed_state][baseline]") {
    RestGsHarness h;
    h.seed_rule("r1", "Real Guard");
    h.seed_rule("r-gone", "Doomed Guard");
    // r-gone is in the deployed snapshot and the device reported it, then the Guard was
    // deleted after deploy. The census row has a foreign key to the rule (schema v3,
    // #5674), so deleting the rule removes it and the device no longer reports r-gone; a
    // census row with no rule row, which this test used to arrange to exercise the
    // rule_id name fallback, can no longer exist.
    h.seed_deployed_baseline("B", {"r1", "r-gone"});
    h.seed_status("e1", "WS-1", "r1", "guard.compliant", "2026-06-20T10:00:00Z");
    h.seed_status("e2", "WS-1", "r-gone", "drift.detected", "2026-06-20T10:00:00Z");
    REQUIRE(h.store->delete_rule("r-gone"));

    auto res = h.sink.Get("/api/v1/guaranteed-state/device-compliance?baseline=B&agent_id=WS-1");
    REQUIRE(res);
    auto j = nlohmann::json::parse(res->body);
    auto& d = j["data"];
    CHECK(d["total_guards"].get<int>() == 1);
    for (auto& g : d["guards"])
        CHECK(g["rule_id"].get<std::string>() != "r-gone");
}

TEST_CASE("REST gs.device-compliance: rule_names_for chunks the IN-list past 500 (perf-2/UP-6)",
          "[pg][rest][guaranteed_state][baseline]") {
    // A Baseline whose deployed snapshot exceeds the 500-id chunk (and a pre-3.32
    // SQLite's SQLITE_MAX_VARIABLE_NUMBER of 999) must STILL resolve every guard name.
    // An un-chunked IN-list would prepare-fail past the limit and silently drop ALL
    // names to the rule_id fallback fleet-wide; chunking at 500 keeps every name
    // resolved. 600 crosses the boundary (chunk 1 = r0..r499, chunk 2 = r500..r599).
    RestGsHarness h;
    std::vector<std::string> ids;
    for (int i = 0; i < 600; ++i) {
        const std::string rid = "r" + std::to_string(i);
        ids.push_back(rid);
        h.seed_rule(rid, "G" + std::to_string(i));
        h.seed_status("e" + std::to_string(i), "WS-1", rid, "guard.compliant",
                      "2026-06-20T10:00:00Z");
    }
    h.seed_deployed_baseline("Big", ids);

    auto res = h.sink.Get("/api/v1/guaranteed-state/device-compliance?baseline=Big&agent_id=WS-1");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    auto& d = j["data"];
    CHECK(d["total_guards"].get<int>() == 600);
    CHECK(d["snapshot_total"].get<int>() == 600);
    CHECK(d["compliant"].get<int>() == 600);
    // Every name resolved (name "G<n>" matches rule_id "r<n>"), across BOTH chunks —
    // none fell back to the rule_id, which is what a prepare-fail would have caused.
    int resolved = 0;
    for (auto& g : d["guards"]) {
        const auto rid = g["rule_id"].get<std::string>();
        CHECK(g["name"].get<std::string>() == "G" + rid.substr(1));
        ++resolved;
    }
    CHECK(resolved == 600);
}

// ═════════════════════════════════════════════════════════════════════════
// #4037 — per-guard fleet-wide agent-status drilldown
// (GET /api/v1/guaranteed-state/rules/{rule_id}/status)
// ═════════════════════════════════════════════════════════════════════════

TEST_CASE("REST gs.rule-status: returns agent_id/state/updated_at for every reporting agent",
          "[pg][rest][guaranteed_state][rule_status]") {
    RestGsHarness h;
    h.seed_rule("r1", "rule-one");
    h.seed_status("e1", "WS-1", "r1", "guard.unhealthy", "2026-06-20T10:00:00Z");
    h.seed_status("e2", "WS-2", "r1", "guard.compliant", "2026-06-20T10:00:00Z");

    auto res = h.sink.Get("/api/v1/guaranteed-state/rules/r1/status", h.status_route_headers());
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    REQUIRE(j["data"].is_array());
    CHECK(j["data"].size() == 2);
    CHECK(j["pagination"]["total"].get<int>() == 2);
    std::unordered_map<std::string, std::string> by_agent;
    for (auto& row : j["data"])
        by_agent[row["agent_id"].get<std::string>()] = row["state"].get<std::string>();
    CHECK(by_agent["WS-1"] == "errored");
    CHECK(by_agent["WS-2"] == "compliant");
}

TEST_CASE("REST gs.rule-status: unknown rule_id → 404 (not a store degrade)",
          "[pg][rest][guaranteed_state][rule_status]") {
    RestGsHarness h;
    auto res = h.sink.Get("/api/v1/guaranteed-state/rules/no-such-rule/status",
                          h.status_route_headers());
    REQUIRE(res);
    CHECK(res->status == 404);
}

TEST_CASE("REST gs.rule-status: an unwired list_read_fn fails closed (503)",
          "[pg][rest][guaranteed_state][rule_status]") {
    RestGsHarness h(/*live_deps=*/true, /*wire_scoped_perm=*/true, /*wire_app_perf=*/true,
                    /*with_exec_visible=*/true, /*resp_pool=*/nullptr,
                    /*wire_list_read_fn=*/false);
    h.seed_rule("r1", "rule-one");
    auto res = h.sink.Get("/api/v1/guaranteed-state/rules/r1/status");
    REQUIRE(res);
    CHECK(res->status == 503);
}

TEST_CASE("REST gs.rule-status: a service-scoped token is denied outright (same posture as "
          "the fleet /status route)",
          "[pg][rest][guaranteed_state][rule_status]") {
    RestGsHarness h;
    h.seed_rule("r1", "rule-one");
    auto res = h.sink.Get("/api/v1/guaranteed-state/rules/r1/status",
                          h.service_scoped_token_headers("printers"));
    REQUIRE(res);
    CHECK(res->status == 403);
}

TEST_CASE("REST gs.rule-status: a management-group-confined grant sees only visible agents "
          "(AdmitScoped) — same require_list_read composition proof as the fleet /status "
          "route's own [adr0017] test above, pinned here because this route's C++ post-filter "
          "(agent_rule_statuses(rule_id) has no scope parameter of its own) is a genuinely "
          "different code path from /status's SQL-pushed errored_rule_count(agent_scope)",
          "[pg][rest][guaranteed_state][rule_status][adr0017]") {
    RestGsHarness h;
    h.rbac_.set_rbac_enabled(true);
    REQUIRE(h.rbac_.create_role({"GsReader", "", false, 0}).has_value());
    REQUIRE(h.rbac_.set_permission({"GsReader", "GuaranteedState", "Read", "allow"}).has_value());

    ManagementGroup g;
    g.name = "RegionA";
    g.membership_type = "static";
    auto gid = h.mgmt_.create_group(g);
    REQUIRE(gid.has_value());
    REQUIRE(h.mgmt_.add_member(*gid, "WS-1").has_value()); // WS-1 visible; WS-2 is not
    // Group-SCOPED grant, deliberately NOT a global RbacStore::assign_role — carol
    // can see only what RegionA can see, exactly the AdmitScoped fixture shape used
    // by the fleet /status route's own [adr0017] tests above.
    REQUIRE(h.mgmt_.assign_role({*gid, "user", "carol", "GsReader"}).has_value());
    h.session_user = "carol";

    h.seed_rule("r1", "rule-one");
    h.seed_status("e1", "WS-1", "r1", "guard.unhealthy", "2026-06-20T10:00:00Z"); // visible
    h.seed_status("e2", "WS-2", "r1", "guard.compliant", "2026-06-20T10:00:00Z"); // NOT visible

    auto res = h.sink.Get("/api/v1/guaranteed-state/rules/r1/status", h.status_route_headers());
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    REQUIRE(j["data"].is_array());
    // Only WS-1's row is returned — WS-2 is out of carol's management-group scope.
    CHECK(j["data"].size() == 1);
    CHECK(j["data"][0]["agent_id"].get<std::string>() == "WS-1");
    CHECK(j["pagination"]["total"].get<int>() == 1);
}

TEST_CASE("REST gs.rule-status: AdmitScoped with zero visible agents returns an empty list, "
          "not a 403 (INV-2) — the caller has a real grant, it simply resolves to no visible "
          "agents",
          "[pg][rest][guaranteed_state][rule_status][adr0017]") {
    RestGsHarness h;
    h.rbac_.set_rbac_enabled(true);
    REQUIRE(h.rbac_.create_role({"GsReader", "", false, 0}).has_value());
    REQUIRE(h.rbac_.set_permission({"GsReader", "GuaranteedState", "Read", "allow"}).has_value());

    ManagementGroup g;
    g.name = "EmptyRegion";
    g.membership_type = "static";
    auto gid = h.mgmt_.create_group(g);
    REQUIRE(gid.has_value());
    // No members added — dana's group is real and her grant is real, but it
    // contains no agents.
    REQUIRE(h.mgmt_.assign_role({*gid, "user", "dana", "GsReader"}).has_value());
    h.session_user = "dana";

    h.seed_rule("r1", "rule-one");
    h.seed_status("e1", "WS-1", "r1", "guard.unhealthy", "2026-06-20T10:00:00Z");

    auto res = h.sink.Get("/api/v1/guaranteed-state/rules/r1/status", h.status_route_headers());
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    REQUIRE(j["data"].is_array());
    CHECK(j["data"].empty());
    CHECK(j["pagination"]["total"].get<int>() == 0);
}

// ═════════════════════════════════════════════════════════════════════════
// #4037 — per-device all-guards view
// (GET /api/v1/guaranteed-state/agents/{agent_id}/rules)
// ═════════════════════════════════════════════════════════════════════════

TEST_CASE("REST gs.device-all-guards: every guard's state for one device, unscoped to any "
          "Baseline",
          "[pg][rest][guaranteed_state][device_guards]") {
    RestGsHarness h;
    h.seed_rule("r1", "guard-one");
    h.seed_rule("r2", "guard-two");
    h.seed_status("e1", "WS-1", "r1", "guard.unhealthy", "2026-06-20T10:00:00Z");
    h.seed_status("e2", "WS-1", "r2", "guard.compliant", "2026-06-20T10:00:00Z");
    // Different device — must NOT appear in WS-1's response.
    h.seed_status("e3", "WS-2", "r1", "guard.compliant", "2026-06-20T10:00:00Z");

    auto res = h.sink.Get("/api/v1/guaranteed-state/agents/WS-1/rules");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["data"]["agent_id"].get<std::string>() == "WS-1");
    CHECK(j["data"]["total_guards"].get<int>() == 2);
    REQUIRE(j["data"]["guards"].is_array());
    CHECK(j["data"]["guards"].size() == 2);
    std::unordered_map<std::string, std::string> by_rule;
    for (auto& g : j["data"]["guards"])
        by_rule[g["rule_id"].get<std::string>()] = g["state"].get<std::string>();
    CHECK(by_rule["r1"] == "errored");
    CHECK(by_rule["r2"] == "compliant");
}

TEST_CASE("REST gs.device-all-guards: a device with no reported guards returns an empty list, "
          "not an error",
          "[pg][rest][guaranteed_state][device_guards]") {
    RestGsHarness h;
    auto res = h.sink.Get("/api/v1/guaranteed-state/agents/never-seen/rules");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["data"]["total_guards"].get<int>() == 0);
    CHECK(j["data"]["guards"].empty());
}

TEST_CASE("REST gs.device-all-guards: scoped_perm_fn denies the queried device → 403",
          "[pg][rest][guaranteed_state][device_guards]") {
    RestGsHarness h;
    h.deny_scoped_agent = "WS-9";
    auto res = h.sink.Get("/api/v1/guaranteed-state/agents/WS-9/rules");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.last_scoped_agent_id == "WS-9"); // scoped by the queried device
}

TEST_CASE("REST gs.device-all-guards: an unwired scoped_perm_fn fails closed (503)",
          "[pg][rest][guaranteed_state][device_guards]") {
    RestGsHarness h(/*live_deps=*/true, /*wire_scoped_perm=*/false);
    auto res = h.sink.Get("/api/v1/guaranteed-state/agents/WS-1/rules");
    REQUIRE(res);
    CHECK(res->status == 503);
}

// ── ADR-0031 WS-A4 (ninth family) — seam-bypass tripwires ───────────────────
//
// Gate 3 quality-engineer finding on this seam's own governance round: every
// prior WS-A4 family (network/verify/device/compliance/dex_perf/schedule/
// workflow) shipped a positive, non-crashing tripwire proving each rewired
// handler answers via the family's *Api seam and not a silently-reverted raw
// store call — `rest_api_v1.cpp`/`mcp_server.cpp` are INSPECTED-NOT-ENFORCED
// by check-seam-closure.py (both already #include guaranteed_state_store.hpp
// for the mutators this seam doesn't cover), so a revert compiles clean and
// the static check stays green; only a DYNAMIC test with a real store AND a
// DISTINGUISHING FnGuardianApi double wired at once can catch it (the two
// doors must answer DIFFERENTLY, so a revert flips the test from pass to
// fail). `guardian` shipped with none; these eight close that gap, one per
// rewired REST resource (`test_mcp_server.cpp` carries the MCP-side twins).
//
// Each test seeds REAL, separately-answerable data via the harness's normal
// (mutator, unaffected by this seam) helpers, then wires a `guardian_api_override`
// double that answers the SAME query differently — so a revert-to-raw-store
// would show the REAL data, not the double's.

TEST_CASE("REST gs.rules (seam-bypass tripwire): answers via GuardianApi, not the raw store",
          "[pg][rest][guaranteed_state][twins]") {
    auto seam_api = std::make_shared<yuzu::server::test::FnGuardianApi>(
        []() -> std::expected<std::vector<GuaranteedStateRuleRow>, std::string> {
            GuaranteedStateRuleRow r;
            r.rule_id = "seam-only-id";
            r.name = "seam-only-name";
            return std::vector<GuaranteedStateRuleRow>{r};
        });
    RestGsHarness h(true, true, true, true, nullptr, true, seam_api);
    REQUIRE(h.sink.Post("/api/v1/guaranteed-state/rules",
                        RestGsHarness::make_rule_body("real-id", "real-name"))
                ->status == 201);

    auto res = h.sink.Get("/api/v1/guaranteed-state/rules");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    REQUIRE(j["data"].is_array());
    REQUIRE(j["data"].size() == 1);
    CHECK(j["data"][0]["name"] == "seam-only-name");
    CHECK(j["pagination"]["total"].get<int>() == 1);
}

TEST_CASE("REST gs.rules/{id} (seam-bypass tripwire): answers via GuardianApi, not the raw store",
          "[pg][rest][guaranteed_state][twins]") {
    // Nothing seeded in the real store at "seam-id" — a revert to the raw
    // store would 404; the double answers 200 with a distinguishing name.
    GuaranteedStateRuleRow seam_row;
    seam_row.rule_id = "seam-id";
    seam_row.name = "seam-only-detail";
    auto seam_api = std::make_shared<yuzu::server::test::FnGuardianApi>(
        yuzu::server::test::FnGuardianApi::ListRulesFn{},
        [seam_row](const std::string& id)
            -> std::expected<std::optional<GuaranteedStateRuleRow>, GuaranteedStateReadError> {
            if (id != "seam-id")
                return std::optional<GuaranteedStateRuleRow>{};
            return std::optional<GuaranteedStateRuleRow>{seam_row};
        });
    RestGsHarness h(true, true, true, true, nullptr, true, seam_api);

    auto res = h.sink.Get("/api/v1/guaranteed-state/rules/seam-id");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["data"]["name"] == "seam-only-detail");
}

TEST_CASE("REST gs.status (fleet, seam-bypass tripwire): answers via GuardianApi, not the raw "
          "store",
          "[pg][rest][guaranteed_state][twins]") {
    GuardianStatusRollup seam_rollup;
    seam_rollup.total_rules = 999;
    seam_rollup.errored_rules = 888;
    auto seam_api = std::make_shared<yuzu::server::test::FnGuardianApi>(
        yuzu::server::test::FnGuardianApi::ListRulesFn{},
        yuzu::server::test::FnGuardianApi::GetRuleFn{},
        [seam_rollup](const std::optional<std::vector<std::string>>&)
            -> std::optional<GuardianStatusRollup> { return seam_rollup; });
    RestGsHarness h(true, true, true, true, nullptr, true, seam_api);
    // Real store has genuinely different (small) data, proving the response
    // is NOT derived from it.
    h.seed_rule("r1", "real-rule");

    auto res = h.sink.Get("/api/v1/guaranteed-state/status", h.status_route_headers());
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["data"]["total_rules"].get<int>() == 999);
    CHECK(j["data"]["errored_rules"].get<int>() == 888);
}

TEST_CASE("REST gs.status/{agent_id} (seam-bypass tripwire): answers via GuardianApi, not the "
          "raw store",
          "[pg][rest][guaranteed_state][twins]") {
    GuardianAgentStatusRollup seam_rollup;
    seam_rollup.total_rules = 777;
    seam_rollup.errored_rules = 666;
    auto seam_api = std::make_shared<yuzu::server::test::FnGuardianApi>(
        yuzu::server::test::FnGuardianApi::ListRulesFn{},
        yuzu::server::test::FnGuardianApi::GetRuleFn{},
        yuzu::server::test::FnGuardianApi::StatusFn{},
        [seam_rollup](const std::string&) -> std::optional<GuardianAgentStatusRollup> {
            return seam_rollup;
        });
    RestGsHarness h(true, true, true, true, nullptr, true, seam_api);
    h.seed_rule("r1", "real-rule");
    h.seed_status("e1", "WS-1", "r1", "guard.unhealthy", "2026-06-20T10:00:00Z");

    auto res = h.sink.Get("/api/v1/guaranteed-state/status/WS-1");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["data"]["total_rules"].get<int>() == 777);
    CHECK(j["data"]["errored_rules"].get<int>() == 666);
}

TEST_CASE("REST gs.rules/{id}/status (seam-bypass tripwire): answers via GuardianApi, not the "
          "raw store",
          "[pg][rest][guaranteed_state][twins]") {
    // The handler makes TWO seam calls — the get_rule() existence pre-check,
    // then rule_status() — and each must be independently revert-sensitive.
    // "seam-rule" exists ONLY in the double: reverting the pre-check to the
    // raw store 404s; reverting rule_status() answers no WS-SEAM row. The
    // real store's r1 is noise that must not surface.
    GuaranteedStateRuleRow found;
    found.rule_id = "seam-rule";
    found.name = "seam-rule-name";
    GuardianRuleAgentStatusRow seam_row;
    seam_row.agent_id = "WS-SEAM";
    seam_row.state = "drifted";
    seam_row.updated_at = "2026-06-20T10:00:00Z";
    auto seam_api = std::make_shared<yuzu::server::test::FnGuardianApi>(
        yuzu::server::test::FnGuardianApi::ListRulesFn{},
        [found](const std::string& id)
            -> std::expected<std::optional<GuaranteedStateRuleRow>, GuaranteedStateReadError> {
            if (id != "seam-rule")
                return std::optional<GuaranteedStateRuleRow>{};
            return std::optional<GuaranteedStateRuleRow>{found};
        },
        yuzu::server::test::FnGuardianApi::StatusFn{},
        yuzu::server::test::FnGuardianApi::AgentStatusFn{},
        [seam_row](const std::string&) -> std::optional<std::vector<GuardianRuleAgentStatusRow>> {
            return std::vector<GuardianRuleAgentStatusRow>{seam_row};
        });
    RestGsHarness h(true, true, true, true, nullptr, true, seam_api);
    h.seed_rule("r1", "rule-one");

    auto res =
        h.sink.Get("/api/v1/guaranteed-state/rules/seam-rule/status", h.status_route_headers());
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    REQUIRE(j["data"].is_array());
    REQUIRE(j["data"].size() == 1);
    CHECK(j["data"][0]["agent_id"] == "WS-SEAM");
}

TEST_CASE("REST gs.agents/{id}/rules (seam-bypass tripwire): answers via GuardianApi, not the "
          "raw store",
          "[pg][rest][guaranteed_state][twins]") {
    GuardianDeviceGuardRow seam_row;
    seam_row.rule_id = "r-seam";
    seam_row.name = "seam-guard";
    seam_row.state = "compliant";
    seam_row.updated_at = "2026-06-20T10:00:00Z";
    auto seam_api = std::make_shared<yuzu::server::test::FnGuardianApi>(
        yuzu::server::test::FnGuardianApi::ListRulesFn{},
        yuzu::server::test::FnGuardianApi::GetRuleFn{},
        yuzu::server::test::FnGuardianApi::StatusFn{},
        yuzu::server::test::FnGuardianApi::AgentStatusFn{},
        yuzu::server::test::FnGuardianApi::RuleStatusFn{},
        [seam_row](const std::string&, GuardianReadFault*) -> std::optional<GuardianDeviceGuardsReport> {
            GuardianDeviceGuardsReport report;
            report.guards = {seam_row};
            return report;
        });
    RestGsHarness h(true, true, true, true, nullptr, true, seam_api);
    // Real store has NO guards reported for WS-1 — a revert would answer an
    // empty list.

    auto res = h.sink.Get("/api/v1/guaranteed-state/agents/WS-1/rules");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    REQUIRE(j["data"]["guards"].is_array());
    REQUIRE(j["data"]["guards"].size() == 1);
    CHECK(j["data"]["guards"][0]["name"] == "seam-guard");
}

TEST_CASE("REST gs.device-compliance (seam-bypass tripwire): answers via GuardianApi, not the "
          "raw store",
          "[pg][rest][guaranteed_state][twins]") {
    GuardianDeviceComplianceRollup seam_rollup;
    seam_rollup.baseline_id = "seam-baseline-id";
    seam_rollup.baseline_name = "SEAM-BASELINE";
    seam_rollup.baseline_lifecycle = "deployed";
    seam_rollup.deployed = true;
    seam_rollup.total_guards = 1;
    auto seam_api = std::make_shared<yuzu::server::test::FnGuardianApi>(
        yuzu::server::test::FnGuardianApi::ListRulesFn{},
        yuzu::server::test::FnGuardianApi::GetRuleFn{},
        yuzu::server::test::FnGuardianApi::StatusFn{},
        yuzu::server::test::FnGuardianApi::AgentStatusFn{},
        yuzu::server::test::FnGuardianApi::RuleStatusFn{},
        yuzu::server::test::FnGuardianApi::DeviceGuardsFn{},
        [seam_rollup](const std::string&, const std::string&, bool* store_degraded,
                     bool* pii_access_began,
                     GuardianReadFault*) -> std::optional<GuardianDeviceComplianceRollup> {
            *store_degraded = false;
            *pii_access_began = true;
            return seam_rollup;
        });
    RestGsHarness h(true, true, true, true, nullptr, true, seam_api);
    // No real Baseline named "B" exists — a revert to the raw store would
    // answer 404 (baseline name not found).

    auto res = h.sink.Get("/api/v1/guaranteed-state/device-compliance?baseline=B&agent_id=WS-1");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["data"]["baseline"]["name"] == "SEAM-BASELINE");
}

TEST_CASE("REST gs.events (seam-bypass tripwire): answers via GuardianApi, not the raw store",
          "[pg][rest][guaranteed_state][twins]") {
    GuaranteedStateEventRow seam_event;
    seam_event.event_id = "seam-event";
    seam_event.rule_id = "r-seam";
    seam_event.agent_id = "WS-SEAM";
    seam_event.event_type = "drift.detected";
    seam_event.severity = "high";
    seam_event.timestamp = "2026-06-20T10:00:00Z";
    auto seam_api = std::make_shared<yuzu::server::test::FnGuardianApi>(
        yuzu::server::test::FnGuardianApi::ListRulesFn{},
        yuzu::server::test::FnGuardianApi::GetRuleFn{},
        yuzu::server::test::FnGuardianApi::StatusFn{},
        yuzu::server::test::FnGuardianApi::AgentStatusFn{},
        yuzu::server::test::FnGuardianApi::RuleStatusFn{},
        yuzu::server::test::FnGuardianApi::DeviceGuardsFn{},
        yuzu::server::test::FnGuardianApi::DeviceComplianceFn{},
        [seam_event](const GuaranteedStateEventQuery&) -> std::vector<GuaranteedStateEventRow> {
            return {seam_event};
        });
    RestGsHarness h(true, true, true, true, nullptr, true, seam_api);
    // No real events exist — a revert to the raw store would answer an
    // empty list.

    auto res = h.sink.Get("/api/v1/guaranteed-state/events");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    REQUIRE(j["data"].is_array());
    REQUIRE(j["data"].size() == 1);
    CHECK(j["data"][0]["event_id"] == "seam-event");
}

// #4644: `window` on dex/signals, dex/scope and dex/signals/{obs_type} was passed raw to a
// resolver that maps anything unknown to 7d, so `window=90d` or `window=30` answered with 7 days
// of data under a label the caller never chose. The eleven sibling routes already 400 it, an empty
// `?window=` included: only an ABSENT window keeps the 7d default.
TEST_CASE("REST dex/signals, dex/scope and dex/signals/{obs_type}: a window outside "
          "24h|7d|30d|all, an empty one included, is a 400; an absent one keeps the 7d default "
          "(#4644)",
          "[pg][rest][dex][signals][numeric_params]") {
    RestGsHarness h;
    h.seed_obs("w1", "WS-1", "process.crashed", "chrome.exe", "windows", "2026-06-10T10:00:00Z");

    for (const char* base : {"/api/v1/dex/signals", "/api/v1/dex/scope",
                             "/api/v1/dex/signals/process.crashed"}) {
        for (const char* bad : {"", "90d", "7D", "30", "1y", "junk", "4294967297", "-1", "5.5",
                                "24h%20", "7d%0A"}) {
            const std::string url = std::string(base) + "?window=" + bad;
            INFO(url);
            auto res = h.sink.Get(url);
            REQUIRE(res);
            CHECK(res->status == 400);
            CHECK(res->body.find("invalid window") != std::string::npos);
        }
        for (const char* ok : {"", "?window=24h", "?window=7d", "?window=30d", "?window=all"}) {
            const std::string url = std::string(base) + ok;
            INFO(url);
            auto res = h.sink.Get(url);
            REQUIRE(res);
            CHECK(res->status == 200);
        }
    }
}

TEST_CASE("REST guaranteed-state: order_uncertain and projection_pending on the row routes and "
          "uncertain_rules on the rollups (#5690)",
          "[pg][rest][guaranteed_state][ordering]") {
    RestGsHarness h;
    h.seed_rule("r1", "rule-1");
    h.seed_rule("r2", "rule-2");
    h.seed_rule("r3", "rule-3");
    // A census trigger that refuses the projection of one verdict (identified by its timestamp)
    // leaves that event stored with pending evidence and the row at its previous state.
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.gs_db_pg->dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult r{PQexec(
            conn.get(),
            "CREATE FUNCTION guaranteed_state_store.yuzu_test_fail_marked() RETURNS trigger "
            "LANGUAGE plpgsql AS $$ BEGIN IF NEW.updated_at = '2026-06-20T10:02:00Z' THEN "
            "RAISE EXCEPTION 'forced census failure' USING ERRCODE = 'XX000'; END IF; "
            "RETURN NEW; END $$; "
            "CREATE TRIGGER yuzu_test_fail_marked BEFORE INSERT OR UPDATE ON "
            "guaranteed_state_store.guardian_agent_rule_status FOR EACH ROW EXECUTE FUNCTION "
            "guaranteed_state_store.yuzu_test_fail_marked()")};
        REQUIRE(r.ok());
    }
    h.seed_status("a1", "WS-1", "r1", "guard.compliant", "2026-06-20T10:01:00Z");
    h.seed_status("a2", "WS-1", "r1", "drift.detected",
                  "2026-06-20T10:00:00Z"); // older key, later arrival
    h.seed_status("b1", "WS-1", "r2", "guard.compliant", "2026-06-20T10:01:00Z");
    h.seed_status("b2", "WS-2", "r2", "guard.compliant", "2026-06-20T10:01:00Z");
    h.seed_status("b3", "WS-2", "r2", "drift.detected",
                  "2026-06-20T10:02:00Z"); // projection fails: pending
    h.seed_status("c1", "WS-1", "r3", "guard.compliant", "2026-06-20T10:01:00Z");

    const auto get = [&](const std::string& path, bool with_headers) {
        auto res = with_headers ? h.sink.Get(path, h.status_route_headers()) : h.sink.Get(path);
        REQUIRE(res);
        REQUIRE(res->status == 200);
        return nlohmann::json::parse(res->body);
    };
    const auto row_for = [](const nlohmann::json& rows, const char* agent) {
        for (const auto& x : rows)
            if (x["agent_id"].get<std::string>() == agent)
                return x;
        FAIL("no row for " << agent);
        return nlohmann::json{};
    };

    const auto r1 = get("/api/v1/guaranteed-state/rules/r1/status", true);
    const auto r1_ws1 = row_for(r1["data"], "WS-1");
    CHECK(r1_ws1["order_uncertain"].get<bool>());
    CHECK_FALSE(r1_ws1["projection_pending"].get<bool>());
    CHECK(r1_ws1["state"].get<std::string>() == "compliant"); // the older verdict did not win

    const auto r2 = get("/api/v1/guaranteed-state/rules/r2/status", true);
    CHECK_FALSE(row_for(r2["data"], "WS-1")["projection_pending"].get<bool>());
    CHECK(row_for(r2["data"], "WS-2")["projection_pending"].get<bool>());
    CHECK_FALSE(row_for(r2["data"], "WS-2")["order_uncertain"].get<bool>());

    const auto fleet = get("/api/v1/guaranteed-state/status", true);
    CHECK(fleet["data"]["total_rules"].get<int>() == 3);
    CHECK(fleet["data"]["uncertain_rules"].get<int>() == 2); // r1 (flag) and r2 (pending); r3 clean
    // The notes say what uncertain_rules counts (reverting the wording must turn this red).
    CHECK(fleet["data"]["note"].get<std::string>().find("uncertain_rules counts live rules") !=
          std::string::npos);
    CHECK(
        get("/api/v1/guaranteed-state/status/WS-1", false)["data"]["note"].get<std::string>().find(
            "uncertain_rules counts this device's rules") != std::string::npos);
    CHECK(
        get("/api/v1/guaranteed-state/status/WS-1", false)["data"]["uncertain_rules"].get<int>() ==
        1);
    CHECK(
        get("/api/v1/guaranteed-state/status/WS-2", false)["data"]["uncertain_rules"].get<int>() ==
        1);

    CHECK(get("/api/v1/guaranteed-state/agents/WS-2/rules",
              false)["data"]["guards"][0]["projection_pending"]
              .get<bool>());
    int uncertain_guards = 0;
    for (const auto& g : get("/api/v1/guaranteed-state/agents/WS-1/rules", false)["data"]["guards"])
        if (g["order_uncertain"].get<bool>())
            ++uncertain_guards;
    CHECK(uncertain_guards == 1);

    // A later verdict that dominates the pending event retires it: only r1 stays uncertain.
    h.seed_status("b4", "WS-2", "r2", "guard.compliant", "2026-06-20T10:05:00Z");
    CHECK(get("/api/v1/guaranteed-state/status", true)["data"]["uncertain_rules"].get<int>() == 1);
}

// ── #7217: ordering uncertainty and unrepresented pending pairs on the two per-device reads ──
//
// The census flags (order_uncertain / projection_pending) already travel on the row routes. These
// cases pin the two per-device reads: device-compliance gains the flags per guard, `uncertain_guards`
// and the unrepresented summary; the per-device all-guards read gains the unrepresented summary.
// An UNREPRESENTED pair is a (device, rule) with retained projection-pending evidence and no census
// row: it is not a guard, so it is excluded from guards[], total_guards and every verdict count.
namespace {

// The trigger the #5690 case uses: it refuses the census write of any verdict stamped with the marker
// timestamp, leaving that event stored with pending evidence. When the refused write is the FIRST
// delivery of a pair there is no census row at all, which is the unrepresented shape.
constexpr const char* kFailMarkedTs = "2026-06-20T10:02:00Z";

void install_fail_marked_trigger(RestGsHarness& h) {
    yuzu::server::pg::PgConn conn{PQconnectdb(h.gs_db_pg->dsn().c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    yuzu::server::pg::PgResult r{PQexec(
        conn.get(),
        "CREATE FUNCTION guaranteed_state_store.yuzu_test_fail_marked() RETURNS trigger "
        "LANGUAGE plpgsql AS $$ BEGIN IF NEW.updated_at = '2026-06-20T10:02:00Z' THEN "
        "RAISE EXCEPTION 'forced census failure' USING ERRCODE = 'XX000'; END IF; "
        "RETURN NEW; END $$; "
        "CREATE TRIGGER yuzu_test_fail_marked BEFORE INSERT OR UPDATE ON "
        "guaranteed_state_store.guardian_agent_rule_status FOR EACH ROW EXECUTE FUNCTION "
        "guaranteed_state_store.yuzu_test_fail_marked()")};
    REQUIRE(r.ok());
}

constexpr const char* kOrderingBaseline = "Ordering B";
constexpr const char* kComplianceUrl =
    "/api/v1/guaranteed-state/device-compliance?baseline=Ordering%20B&agent_id=WS-1";
constexpr const char* kAllGuardsUrl = "/api/v1/guaranteed-state/agents/WS-1/rules";

// WS-1 against the Baseline snapshot {r1, r2, r3, r4}:
//   r1  compliant at 10:01, then an OLDER-key drift arrives later: order_uncertain, still compliant
//   r2  compliant at 10:01 (represented), then a 10:02 drift the trigger refuses: projection_pending
//   r3  clean
//   r4  first delivery refused by the trigger: pending evidence, NO census row (unrepresented)
//   r5  as r4 but not a snapshot member (unrepresented on the all-guards read only)
// WS-3 holds only an r4 pending event (no census row of any kind).
void seed_ordering_uncertainty(RestGsHarness& h) {
    h.seed_rule("r1", "guard-one");
    h.seed_rule("r2", "guard-two");
    h.seed_rule("r3", "guard-three");
    h.seed_rule("r4", "guard-four");
    h.seed_rule("r5", "guard-five");
    install_fail_marked_trigger(h);
    h.seed_deployed_baseline(kOrderingBaseline, {"r1", "r2", "r3", "r4"});
    h.seed_status("a1", "WS-1", "r1", "guard.compliant", "2026-06-20T10:01:00Z");
    h.seed_status("a2", "WS-1", "r1", "drift.detected", "2026-06-20T10:00:00Z");
    h.seed_status("b1", "WS-1", "r2", "guard.compliant", "2026-06-20T10:01:00Z");
    h.seed_status("b2", "WS-1", "r2", "drift.detected", kFailMarkedTs);
    h.seed_status("c1", "WS-1", "r3", "guard.compliant", "2026-06-20T10:01:00Z");
    h.seed_status("d1", "WS-1", "r4", "guard.compliant", kFailMarkedTs);
    h.seed_status("f1", "WS-1", "r5", "guard.compliant", kFailMarkedTs);
    h.seed_status("p1", "WS-3", "r4", "guard.compliant", kFailMarkedTs);
}

nlohmann::json get_ok_json(RestGsHarness& h, const std::string& url) {
    auto res = h.sink.Get(url);
    REQUIRE(res);
    INFO(res->body);
    REQUIRE(res->status == 200);
    return nlohmann::json::parse(res->body);
}

const nlohmann::json& guard_row(const nlohmann::json& guards, const char* rule_id) {
    for (const auto& g : guards)
        if (g["rule_id"].get<std::string>() == rule_id)
            return g;
    FAIL("no guard row for " << rule_id);
    return guards;
}

std::vector<std::string> string_array(const nlohmann::json& a) {
    REQUIRE(a.is_array());
    std::vector<std::string> out;
    for (const auto& x : a)
        out.push_back(x.get<std::string>());
    return out;
}

// ── #7217 fault-injection helpers ──

// What a fault-seam closure shares with its test. The closure captures the shared_ptr BY VALUE, so
// it can never dangle, and a test turns the fault off by clearing `fail` instead of replacing the
// std::function while the store may still read it.
struct PendingFaultSeam {
    std::atomic<int> calls{0};
    std::atomic<bool> fail{true};
};

std::shared_ptr<PendingFaultSeam> install_pending_fault(GuaranteedStateStore& store) {
    auto seam = std::make_shared<PendingFaultSeam>();
    store.set_unrepresented_pending_fault_for_test([seam] {
        seam->calls.fetch_add(1);
        return seam->fail.load();
    });
    return seam;
}

// yuzu_server_guardian_read_degrade_total{source, reason}. counter() creates the series on first use,
// so an absent series reads 0.
double degrade_count(yuzu::MetricsRegistry& m, const char* source, const char* reason) {
    return m.counter("yuzu_server_guardian_read_degrade_total",
                     {{"reason", reason}, {"source", source}})
        .value();
}

// guardian.device.view rows with this result for THIS device: the target_id check keeps a row for
// the wrong device from satisfying a fault test.
int device_view_audits(const RestGsHarness& h, const char* result, const char* agent_id) {
    return static_cast<int>(std::count_if(
        h.audit_log.begin(), h.audit_log.end(), [result, agent_id](const AuditRecord& a) {
            return a.action == "guardian.device.view" && a.result == result &&
                   a.target_id == agent_id;
        }));
}

} // namespace

TEST_CASE("REST gs.device-compliance: the old verdict counts stay put while the flags, "
          "uncertain_guards and the unrepresented summary are reported (#7217)",
          "[pg][rest][guaranteed_state][ordering][baseline]") {
    RestGsHarness h;
    seed_ordering_uncertainty(h);

    const auto j = get_ok_json(h, kComplianceUrl);
    const auto& d = j["data"];
    // OLD fields: unchanged by the new evidence (only represented pairs are counted).
    CHECK(d["total_guards"].get<int>() == 3);
    CHECK(d["compliant"].get<int>() == 3);
    CHECK(d["drifted"].get<int>() == 0);
    CHECK(d["errored"].get<int>() == 0);
    CHECK(d["pending"].get<int>() == 0);
    CHECK(d["snapshot_total"].get<int>() == 4);
    CHECK(d["assessable"].get<bool>());

    REQUIRE(d["guards"].is_array());
    CHECK(d["guards"].size() == 3);
    const auto& r1 = guard_row(d["guards"], "r1");
    CHECK(r1["status"].get<std::string>() == "compliant"); // the older drift did not win
    CHECK(r1["order_uncertain"].get<bool>());
    CHECK_FALSE(r1["projection_pending"].get<bool>());
    const auto& r2 = guard_row(d["guards"], "r2");
    CHECK(r2["status"].get<std::string>() == "compliant"); // the refused drift did not land
    CHECK_FALSE(r2["order_uncertain"].get<bool>());
    CHECK(r2["projection_pending"].get<bool>());
    const auto& r3 = guard_row(d["guards"], "r3");
    CHECK_FALSE(r3["order_uncertain"].get<bool>());
    CHECK_FALSE(r3["projection_pending"].get<bool>());

    // r4 (pending-only, in the snapshot) and r5 (pending-only, outside it) are not guards.
    for (const auto& g : d["guards"]) {
        CHECK(g["rule_id"].get<std::string>() != "r4");
        CHECK(g["rule_id"].get<std::string>() != "r5");
    }

    CHECK(d["uncertain_guards"].get<int>() == 2); // r1 and r2; r3 is clean
    CHECK(d["unrepresented_pending_guards"].get<int>() == 1);
    CHECK(string_array(d["unrepresented_pending_rule_ids"]) == std::vector<std::string>{"r4"});
}

TEST_CASE("REST gs.device-compliance: a guard with both flags is counted once in uncertain_guards "
          "(#7217)",
          "[pg][rest][guaranteed_state][ordering][baseline]") {
    RestGsHarness h;
    h.seed_rule("r1", "guard-one");
    install_fail_marked_trigger(h);
    h.seed_deployed_baseline(kOrderingBaseline, {"r1"});
    h.seed_status("a1", "WS-1", "r1", "guard.compliant", "2026-06-20T10:01:00Z");
    h.seed_status("a2", "WS-1", "r1", "drift.detected", "2026-06-20T10:00:00Z"); // order_uncertain
    h.seed_status("a3", "WS-1", "r1", "drift.detected", kFailMarkedTs);          // projection_pending

    const auto j = get_ok_json(h, kComplianceUrl);
    const auto& d = j["data"];
    REQUIRE(d["guards"].size() == 1);
    CHECK(d["guards"][0]["order_uncertain"].get<bool>());
    CHECK(d["guards"][0]["projection_pending"].get<bool>());
    CHECK(d["uncertain_guards"].get<int>() == 1);
    CHECK(d["unrepresented_pending_guards"].get<int>() == 0);
    CHECK(d["unrepresented_pending_rule_ids"].empty());
}

TEST_CASE("REST gs.device-compliance: a draft Baseline reports zeros for the new summary and never "
          "reads the store for it (#7217)",
          "[pg][rest][guaranteed_state][ordering][baseline]") {
    RestGsHarness h;
    h.seed_rule("r1", "guard-one");
    install_fail_marked_trigger(h);
    Baseline b;
    b.name = kOrderingBaseline;
    auto bid = h.baseline_store->create_baseline(b);
    REQUIRE(bid.has_value());
    REQUIRE(h.baseline_store->set_members(*bid, {"r1"}).has_value());
    // Pending-only evidence exists for the device, but a draft Baseline has no snapshot to
    // intersect it with.
    h.seed_status("d1", "WS-1", "r1", "guard.compliant", kFailMarkedTs);

    auto seam = install_pending_fault(*h.store);
    seam->fail = false;
    const auto j = get_ok_json(h, kComplianceUrl);
    const auto& d = j["data"];
    CHECK_FALSE(d["deployed"].get<bool>());
    CHECK_FALSE(d["assessable"].get<bool>());
    CHECK(d["total_guards"].get<int>() == 0);
    CHECK(d["uncertain_guards"].get<int>() == 0);
    CHECK(d["unrepresented_pending_guards"].get<int>() == 0);
    CHECK(d["unrepresented_pending_rule_ids"].is_array());
    CHECK(d["unrepresented_pending_rule_ids"].empty());
    CHECK(seam->calls.load() == 0);
}

TEST_CASE("REST gs.device-compliance and all-guards: a device with ONLY pending evidence has no "
          "guards and is not assessable, but the evidence is reported (#7217)",
          "[pg][rest][guaranteed_state][ordering][baseline]") {
    RestGsHarness h;
    seed_ordering_uncertainty(h);

    const auto c = get_ok_json(
        h, "/api/v1/guaranteed-state/device-compliance?baseline=Ordering%20B&agent_id=WS-3");
    const auto& cd = c["data"];
    CHECK(cd["deployed"].get<bool>());
    CHECK(cd["total_guards"].get<int>() == 0);
    CHECK_FALSE(cd["assessable"].get<bool>());
    CHECK(cd["snapshot_total"].get<int>() == 4);
    CHECK(cd["guards"].empty());
    CHECK(cd["uncertain_guards"].get<int>() == 0);
    CHECK(cd["unrepresented_pending_guards"].get<int>() == 1);
    CHECK(string_array(cd["unrepresented_pending_rule_ids"]) == std::vector<std::string>{"r4"});

    const auto g = get_ok_json(h, "/api/v1/guaranteed-state/agents/WS-3/rules");
    const auto& gd = g["data"];
    CHECK(gd["guards"].empty());
    CHECK(gd["total_guards"].get<int>() == 0);
    CHECK(gd["unrepresented_pending_guards"].get<int>() == 1);
    CHECK(string_array(gd["unrepresented_pending_rule_ids"]) == std::vector<std::string>{"r4"});
}

TEST_CASE("REST gs.device-all-guards: unrepresented pending pairs are reported for any rule, "
          "sorted, and total_guards stays the length of guards[] (#7217)",
          "[pg][rest][guaranteed_state][ordering][device_guards]") {
    RestGsHarness h;
    seed_ordering_uncertainty(h);

    const auto j = get_ok_json(h, kAllGuardsUrl);
    const auto& d = j["data"];
    REQUIRE(d["guards"].is_array());
    CHECK(d["guards"].size() == 3); // r1, r2, r3; r4 and r5 have no census row
    CHECK(d["total_guards"].get<std::size_t>() == d["guards"].size());
    CHECK(guard_row(d["guards"], "r1")["order_uncertain"].get<bool>());
    CHECK(guard_row(d["guards"], "r2")["projection_pending"].get<bool>());
    // Not limited to a Baseline: r5 is reported here although no Baseline names it.
    CHECK(d["unrepresented_pending_guards"].get<int>() == 2);
    CHECK(string_array(d["unrepresented_pending_rule_ids"]) ==
          std::vector<std::string>{"r4", "r5"});
}

TEST_CASE("REST gs.device-all-guards: a device with no evidence reports zero unrepresented pairs "
          "(#7217)",
          "[pg][rest][guaranteed_state][ordering][device_guards]") {
    RestGsHarness h;
    h.seed_rule("r1", "guard-one");
    h.seed_status("e1", "WS-1", "r1", "guard.compliant", "2026-06-20T10:00:00Z");

    const auto j = get_ok_json(h, kAllGuardsUrl);
    const auto& d = j["data"];
    CHECK(d["total_guards"].get<int>() == 1);
    CHECK(d["unrepresented_pending_guards"].get<int>() == 0);
    REQUIRE(d["unrepresented_pending_rule_ids"].is_array());
    CHECK(d["unrepresented_pending_rule_ids"].empty());
}


// The existing DROP SCHEMA degrade cases fail an EARLIER read (rule_names_for) first, so they prove
// nothing about the new read. The store seam fails ONLY the unrepresented-pending read while every
// other read keeps working, so a 503 here can only come from that read.
TEST_CASE("REST gs.device-compliance: a failed unrepresented-pending read is a retryable 503 with a "
          "failure audit, never zeros, and the route recovers (#7217)",
          "[pg][rest][guaranteed_state][ordering][baseline]") {
    yuzu::MetricsRegistry m; // before the harness: the store holds a raw pointer to it
    RestGsHarness h;
    h.store->set_metrics(&m);
    seed_ordering_uncertainty(h);

    auto seam = install_pending_fault(*h.store);
    auto res = h.sink.Get(kComplianceUrl);
    REQUIRE(res);
    CHECK(res->status == 503);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["retry_after_ms"] == 5000);
    CHECK_FALSE(j.contains("data"));
    CHECK(res->body.find("unrepresented_pending") == std::string::npos);
    CHECK(seam->calls.load() == 1);
    CHECK(device_view_audits(h, "failure", "WS-1") == 1);
    CHECK(device_view_audits(h, "success", "WS-1") == 0); // the failed read is never audited as served
    // Counted on the per-device source with the generic reason; the gauge-count source never moved.
    CHECK(degrade_count(m, "guardian_census_device", "query_error") == 1.0);
    CHECK(degrade_count(m, "guardian_census_device", "statement_timeout") == 0.0);
    CHECK(degrade_count(m, "guardian_census", "query_error") == 0.0);
    // The fault arm leaked no pool lease.
    CHECK(h.gs_pool->in_use() == 0);

    seam->fail = false;
    h.audit_log.clear();
    const auto ok = get_ok_json(h, kComplianceUrl);
    CHECK(ok["data"]["unrepresented_pending_guards"].get<int>() == 1);
    CHECK(seam->calls.load() == 2); // consulted on the second request, answered "no fault"
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].result == "success");
    // The pool still serves a read (above) and a write.
    h.seed_status("w1", "WS-9", "r3", "guard.compliant", "2026-06-20T10:05:00Z");
    CHECK(h.gs_pool->in_use() == 0);
}

TEST_CASE("REST gs.device-all-guards: a failed unrepresented-pending read is a retryable 503 with a "
          "failure audit, never zeros, and the route recovers (#7217)",
          "[pg][rest][guaranteed_state][ordering][device_guards]") {
    yuzu::MetricsRegistry m;
    RestGsHarness h;
    h.store->set_metrics(&m);
    seed_ordering_uncertainty(h);

    auto seam = install_pending_fault(*h.store);
    auto res = h.sink.Get(kAllGuardsUrl);
    REQUIRE(res);
    CHECK(res->status == 503);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["retry_after_ms"] == 5000);
    CHECK_FALSE(j.contains("data"));
    CHECK(res->body.find("unrepresented_pending") == std::string::npos);
    CHECK(seam->calls.load() == 1);
    CHECK(device_view_audits(h, "failure", "WS-1") == 1);
    CHECK(device_view_audits(h, "success", "WS-1") == 0);
    CHECK(degrade_count(m, "guardian_census_device", "query_error") == 1.0);
    CHECK(degrade_count(m, "guardian_census", "query_error") == 0.0);
    CHECK(h.gs_pool->in_use() == 0);

    seam->fail = false;
    h.audit_log.clear();
    const auto ok = get_ok_json(h, kAllGuardsUrl);
    CHECK(ok["data"]["unrepresented_pending_guards"].get<int>() == 2);
    CHECK(seam->calls.load() == 2);
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].result == "success");
    h.seed_status("w1", "WS-9", "r3", "guard.compliant", "2026-06-20T10:05:00Z");
    CHECK(h.gs_pool->in_use() == 0);
}

// The store fails AND the failure-audit row cannot persist. The audit outage supersedes the
// data fault (REST fails closed with Sec-Audit-Failed): no data, no zeros, on either route.
TEST_CASE("REST gs.device-compliance and all-guards: a store fault with a failing audit write is "
          "an audit-unavailable 503, never data or zeros (#7217)",
          "[pg][rest][guaranteed_state][ordering][baseline][device_guards]") {
    RestGsHarness h;
    seed_ordering_uncertainty(h);
    auto seam = install_pending_fault(*h.store);
    h.audit_succeeds = false;

    for (const char* url : {kComplianceUrl, kAllGuardsUrl}) {
        INFO(url);
        auto res = h.sink.Get(url);
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
        CHECK(res->body.find("audit subsystem unavailable") != std::string::npos);
        CHECK_FALSE(nlohmann::json::parse(res->body).contains("data"));
        CHECK(res->body.find("unrepresented_pending") == std::string::npos);
        CHECK(h.gs_pool->in_use() == 0);
    }
    CHECK(seam->calls.load() == 2);
}

// The route-level shape of a statement timeout, driven through the GuardianApi double (the real
// 57014 path is the next case). Both routes: 503, retry_after_ms null, the shared wording, the
// failure audit written exactly as for any degrade.
TEST_CASE("REST gs.device-compliance and all-guards: a pending-read statement timeout is a "
          "non-retryable 503 with the same failure audit, and a transient degrade keeps its hint "
          "(#7217)",
          "[pg][rest][guaranteed_state][ordering][baseline][device_guards]") {
    // 0 = answer the statement timeout, 1 = answer a transient degrade (the fault stays kNone, which
    // the double documents as an unnamed degrade and the handlers treat as transient).
    auto mode = std::make_shared<std::atomic<int>>(0);
    auto seam_api = std::make_shared<yuzu::server::test::FnGuardianApi>(
        yuzu::server::test::FnGuardianApi::ListRulesFn{},
        yuzu::server::test::FnGuardianApi::GetRuleFn{},
        yuzu::server::test::FnGuardianApi::StatusFn{},
        yuzu::server::test::FnGuardianApi::AgentStatusFn{},
        yuzu::server::test::FnGuardianApi::RuleStatusFn{},
        [mode](const std::string&, GuardianReadFault* fault)
            -> std::optional<GuardianDeviceGuardsReport> {
            if (mode->load() == 0)
                *fault = GuardianReadFault::kStatementTimeout;
            return std::nullopt;
        },
        [mode](const std::string&, const std::string&, bool* store_degraded,
               bool* pii_access_began, GuardianReadFault* fault)
            -> std::optional<GuardianDeviceComplianceRollup> {
            *store_degraded = true;
            *pii_access_began = true;
            if (mode->load() == 0)
                *fault = GuardianReadFault::kStatementTimeout;
            return std::nullopt;
        });
    RestGsHarness h(true, true, true, true, nullptr, true, seam_api);

    for (const char* url : {kComplianceUrl, kAllGuardsUrl}) {
        INFO(url);
        mode->store(0);
        h.audit_log.clear();
        auto res = h.sink.Get(url);
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
        const auto j = nlohmann::json::parse(res->body);
        CHECK_FALSE(j.contains("data"));
        CHECK(j["error"]["retry_after_ms"].is_null());
        CHECK(j["error"]["message"].get<std::string>() ==
              std::string(yuzu::server::mcp::kGuardianCensusDeviceTimeoutMessage));
        CHECK(j["error"]["remediation"].get<std::string>() ==
              std::string(yuzu::server::mcp::kGuardianCensusDeviceTimeoutRemedy));
        CHECK(j["error"]["remediation"].get<std::string>().find("statement_timeout") !=
              std::string::npos);
        CHECK(device_view_audits(h, "failure", "WS-1") == 1);
        CHECK(device_view_audits(h, "success", "WS-1") == 0);

        // The same route on an ordinary degrade: the retry hint is back.
        mode->store(1);
        h.audit_log.clear();
        auto transient = h.sink.Get(url);
        REQUIRE(transient);
        CHECK(transient->status == 503);
        CHECK(nlohmann::json::parse(transient->body)["error"]["retry_after_ms"] == 5000);
        CHECK(device_view_audits(h, "failure", "WS-1") == 1);
    }
}

// With the audit write failing too, the audit outage supersedes the timeout answer on both routes.
TEST_CASE("REST gs.device-compliance and all-guards: a pending-read statement timeout with a "
          "failing audit write is an audit-unavailable 503 (#7217)",
          "[pg][rest][guaranteed_state][ordering][baseline][device_guards]") {
    auto seam_api = std::make_shared<yuzu::server::test::FnGuardianApi>(
        yuzu::server::test::FnGuardianApi::ListRulesFn{},
        yuzu::server::test::FnGuardianApi::GetRuleFn{},
        yuzu::server::test::FnGuardianApi::StatusFn{},
        yuzu::server::test::FnGuardianApi::AgentStatusFn{},
        yuzu::server::test::FnGuardianApi::RuleStatusFn{},
        [](const std::string&, GuardianReadFault* fault) -> std::optional<GuardianDeviceGuardsReport> {
            *fault = GuardianReadFault::kStatementTimeout;
            return std::nullopt;
        },
        [](const std::string&, const std::string&, bool* store_degraded, bool* pii_access_began,
           GuardianReadFault* fault) -> std::optional<GuardianDeviceComplianceRollup> {
            *store_degraded = true;
            *pii_access_began = true;
            *fault = GuardianReadFault::kStatementTimeout;
            return std::nullopt;
        });
    RestGsHarness h(true, true, true, true, nullptr, true, seam_api);
    h.audit_succeeds = false;
    for (const char* url : {kComplianceUrl, kAllGuardsUrl}) {
        INFO(url);
        auto res = h.sink.Get(url);
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
        CHECK(res->body.find("audit subsystem unavailable") != std::string::npos);
        CHECK_FALSE(nlohmann::json::parse(res->body).contains("data"));
    }
}

// SQLSTATE 57014 end to end: a real backlog-shaped timeout (a lock held on the events table, a 50 ms
// budget) through the store, the model and both REST routes.
TEST_CASE("REST gs.device-compliance and all-guards: a real statement timeout on the pending read "
          "is a non-retryable 503 counted as statement_timeout, and the routes recover (#7217)",
          "[pg][rest][guaranteed_state][ordering][baseline][device_guards]") {
    yuzu::MetricsRegistry m;
    RestGsHarness h;
    h.store->set_metrics(&m);
    seed_ordering_uncertainty(h);
    h.store->set_unrepresented_pending_timeout_ms_for_test(50);

    yuzu::test::EventsTableLock lock(h.gs_db_pg->dsn());
    int requests = 0;
    for (const char* url : {kComplianceUrl, kAllGuardsUrl}) {
        INFO(url);
        h.audit_log.clear();
        auto res = h.sink.Get(url);
        REQUIRE(res);
        ++requests;
        CHECK(res->status == 503);
        const auto j = nlohmann::json::parse(res->body);
        CHECK_FALSE(j.contains("data"));
        CHECK(j["error"]["retry_after_ms"].is_null());
        CHECK(j["error"]["message"].get<std::string>() ==
              std::string(yuzu::server::mcp::kGuardianCensusDeviceTimeoutMessage));
        CHECK(j["error"]["remediation"].get<std::string>() ==
              std::string(yuzu::server::mcp::kGuardianCensusDeviceTimeoutRemedy));
        CHECK(res->body.find("unrepresented_pending") == std::string::npos);
        CHECK(device_view_audits(h, "failure", "WS-1") == 1);
        CHECK(device_view_audits(h, "success", "WS-1") == 0);
        CHECK(h.gs_pool->in_use() == 0); // the timed-out read returned its lease
    }
    CHECK(degrade_count(m, "guardian_census_device", "statement_timeout") ==
          static_cast<double>(requests));
    CHECK(degrade_count(m, "guardian_census_device", "query_error") == 0.0);
    CHECK(degrade_count(m, "guardian_census", "statement_timeout") == 0.0);

    // Release the lock: the same routes answer with the evidence, and a write succeeds.
    lock.release();
    h.store->set_unrepresented_pending_timeout_ms_for_test(5000);
    h.audit_log.clear();
    CHECK(get_ok_json(h, kComplianceUrl)["data"]["unrepresented_pending_guards"].get<int>() == 1);
    CHECK(get_ok_json(h, kAllGuardsUrl)["data"]["unrepresented_pending_guards"].get<int>() == 2);
    h.seed_status("w1", "WS-9", "r3", "guard.compliant", "2026-06-20T10:05:00Z");
    CHECK(h.gs_pool->in_use() == 0);
}

// A builder that reported ids.size() as the count, or an unbounded id list, or ids in a
// locale-dependent order, survives every case with at most 50 pending-only pairs.
TEST_CASE("REST gs.device-compliance and all-guards: more than 50 pending-only pairs are counted "
          "exactly, the id list is capped at 50 and in ascending byte order (#7217)",
          "[pg][rest][guaranteed_state][ordering][baseline][device_guards]") {
    RestGsHarness h;
    install_fail_marked_trigger(h);
    // 'P' sorts before 'p' in byte order but after the lowercase ids in most locales.
    std::vector<std::string> pending_ids{"P-upper"};
    for (int i = 0; i < 55; ++i)
        pending_ids.push_back(std::format("p-{:02d}", i));
    std::vector<std::string> snapshot = pending_ids;
    snapshot.push_back("r-clean");
    for (const auto& id : snapshot)
        h.seed_rule(id, "guard " + id);
    h.seed_deployed_baseline(kOrderingBaseline, snapshot);
    h.seed_status("ok1", "WS-1", "r-clean", "guard.compliant", "2026-06-20T10:01:00Z");
    for (const auto& id : pending_ids)
        h.seed_status("pend-" + id, "WS-1", id, "guard.compliant", kFailMarkedTs);

    // std::string orders by unsigned byte value: the expected list IS byte order.
    auto expected = pending_ids;
    std::sort(expected.begin(), expected.end());
    expected.resize(kUnrepresentedPendingIdCap);
    REQUIRE(expected.front() == "P-upper");

    for (const char* url : {kComplianceUrl, kAllGuardsUrl}) {
        INFO(url);
        const auto j = get_ok_json(h, url);
        const auto& d = j["data"];
        CHECK(d["unrepresented_pending_guards"].get<int>() == 56); // exact, not the list length
        const auto ids = string_array(d["unrepresented_pending_rule_ids"]);
        CHECK(ids.size() == kUnrepresentedPendingIdCap);
        CHECK(ids == expected);
        CHECK(d["total_guards"].get<int>() == 1); // r-clean only: the pending-only pairs are no guards
    }
}

// uncertain_guards counts the EMITTED guards. A flagged represented pair outside the Baseline
// snapshot is not one of them (it appears on the all-guards read, not here).
TEST_CASE("REST gs.device-compliance: a flagged represented pair outside the snapshot is not counted "
          "in uncertain_guards (#7217)",
          "[pg][rest][guaranteed_state][ordering][baseline]") {
    RestGsHarness h;
    h.seed_rule("r1", "guard-one");
    h.seed_rule("r9", "guard-nine");
    h.seed_deployed_baseline(kOrderingBaseline, {"r1"});
    h.seed_status("a1", "WS-1", "r1", "guard.compliant", "2026-06-20T10:01:00Z");
    h.seed_status("z1", "WS-1", "r9", "guard.compliant", "2026-06-20T10:01:00Z");
    h.seed_status("z2", "WS-1", "r9", "drift.detected", "2026-06-20T10:00:00Z"); // order_uncertain

    const auto c = get_ok_json(h, kComplianceUrl)["data"];
    CHECK(c["total_guards"].get<int>() == 1);
    CHECK(c["uncertain_guards"].get<int>() == 0);
    const auto g = get_ok_json(h, kAllGuardsUrl)["data"];
    REQUIRE(g["guards"].size() == 2);
    CHECK(guard_row(g["guards"], "r9")["order_uncertain"].get<bool>());
}

// The pair repaired while a request is in flight. The fault seam is consulted at the START of
// the unrepresented read, which is issued BEFORE the census read; a hook that returns false and adds
// the missing census row at that moment therefore lands before both reads: the pair is a guard and
// is not reported unrepresented. Under the reverse read order (census first) the same hook would fire
// after the census read and the pair would be in neither. A hook BETWEEN the two reads does not exist
// in the store; the over-report direction (the pair in both lists) is therefore not reachable here.
TEST_CASE("REST gs.device-compliance and all-guards: a pair that gains a census row as the pending "
          "read starts is reported as a guard, never lost (#7217)",
          "[pg][rest][guaranteed_state][ordering][baseline][device_guards]") {
    RestGsHarness h;
    h.seed_rule("q1", "guard-q1");
    install_fail_marked_trigger(h);
    h.seed_deployed_baseline(kOrderingBaseline, {"q1"});
    h.seed_status("d1", "WS-1", "q1", "guard.compliant", kFailMarkedTs); // pending-only

    // Before the hook: the pair is unrepresented.
    CHECK(get_ok_json(h, kComplianceUrl)["data"]["unrepresented_pending_guards"].get<int>() == 1);

    auto fired = std::make_shared<std::atomic<bool>>(false);
    h.store->set_unrepresented_pending_fault_for_test([&h, fired] {
        if (!fired->exchange(true))
            h.seed_raw_status("WS-1", "q1", "compliant", "2026-06-20T10:03:00Z");
        return false; // no injected failure: only the side effect
    });

    const auto d = get_ok_json(h, kComplianceUrl)["data"];
    CHECK(fired->load());
    CHECK(d["unrepresented_pending_guards"].get<int>() == 0);
    REQUIRE(d["guards"].size() == 1);
    CHECK(d["guards"][0]["rule_id"].get<std::string>() == "q1");
    CHECK(d["total_guards"].get<int>() == 1);
    // The pair is on the all-guards read as a guard too (the row is permanent now).
    const auto g = get_ok_json(h, kAllGuardsUrl)["data"];
    CHECK(g["unrepresented_pending_guards"].get<int>() == 0);
    REQUIRE(g["guards"].size() == 1);
}

TEST_CASE("REST gs.rules: a store fault on delete answers 503 and is audited as failure (#5690, #8952)",
          "[pg][rest][guaranteed_state][ordering]") {
    RestGsHarness h;
    h.seed_rule("r1", "rule-1");
    // A trigger that refuses the rule delete makes the store return "delete failed: ...", which is
    // not the "not found" refusal the audit classifier maps to `denied`.
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.gs_db_pg->dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult r{PQexec(
            conn.get(),
            "CREATE FUNCTION guaranteed_state_store.yuzu_test_refuse_delete() RETURNS trigger "
            "LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'forced delete failure' USING ERRCODE = "
            "'XX000'; END $$; "
            "CREATE TRIGGER yuzu_test_refuse_delete BEFORE DELETE ON "
            "guaranteed_state_store.guaranteed_state_rules FOR EACH ROW EXECUTE FUNCTION "
            "guaranteed_state_store.yuzu_test_refuse_delete()")};
        REQUIRE(r.ok());
    }
    auto del = h.sink.Delete("/api/v1/guaranteed-state/rules/r1");
    REQUIRE(del);
    CHECK(del->status == 503); // a store fault is retryable, not "not found"
    CHECK(del->body.find("retry_after_ms") != std::string::npos);
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].result == "failure");
}

// -- #5675: a decommission erases the census, and every census read agrees afterwards --
//
// The census is read by the fleet rollup, the per-device rollup, the per-device guard list and (for
// an agent that registers again under the same id) the next projection. Each of those is RE-READ
// after the cascade ran: asserting only the cascade outcome would pass with an empty-bodied
// `delete_agent`.
TEST_CASE("REST gs.status: a decommission erases the device's census and pending evidence, and "
          "a re-registered device starts clean (#5675)",
          "[pg][rest][guaranteed_state][decommission]") {
    RestGsHarness h;
    h.online_agents = {"WS-1", "WS-2"}; // #7553: errored_rules counts online agents
    h.seed_rule("r1", "rule-1");
    h.seed_rule("r2", "rule-2");
    h.seed_rule("r3", "rule-3");
    install_fail_marked_trigger(h);

    // WS-1: errored on r1 and r2; a later r1 verdict the trigger refuses (pending evidence on a
    // represented pair); a first r3 verdict the trigger refuses (pending evidence, no census row).
    // WS-2: errored on r1 only, and it stays untouched.
    h.seed_status("a1", "WS-1", "r1", "guard.unhealthy", "2026-06-20T10:01:00Z");
    h.seed_status("a2", "WS-1", "r2", "guard.unhealthy", "2026-06-20T10:01:00Z");
    h.seed_status("a3", "WS-2", "r1", "guard.unhealthy", "2026-06-20T10:01:00Z");
    h.seed_status("p1", "WS-1", "r1", "guard.unhealthy", kFailMarkedTs);
    h.seed_status("p2", "WS-1", "r3", "guard.compliant", kFailMarkedTs);

    const auto get = [&](const std::string& path, bool with_headers) {
        auto res = with_headers ? h.sink.Get(path, h.status_route_headers()) : h.sink.Get(path);
        REQUIRE(res);
        INFO(res->body);
        REQUIRE(res->status == 200);
        return nlohmann::json::parse(res->body)["data"];
    };
    const auto fleet = [&] {
        return get("/api/v1/guaranteed-state/status", true);
    };
    const auto device = [&](const char* id) {
        return get(std::string("/api/v1/guaranteed-state/status/") + id, false);
    };
    const auto device_guards = [&](const char* id) {
        return get(std::string("/api/v1/guaranteed-state/agents/") + id + "/rules", false);
    };

    // Before: the state the cascade has to remove.
    {
        const auto f = fleet();
        CHECK(f["errored_rules"].get<int>() == 2);   // r1 and r2
        CHECK(f["uncertain_rules"].get<int>() == 1); // r1, through WS-1's pending evidence
        const auto d = device("WS-1");
        CHECK(d["total_rules"].get<int>() == 2);
        CHECK(d["errored_rules"].get<int>() == 2);
        CHECK(d["uncertain_rules"].get<int>() == 1);
        const auto g = device_guards("WS-1");
        CHECK(g["unrepresented_pending_guards"].get<int>() == 1);
        CHECK(string_array(g["unrepresented_pending_rule_ids"]) == std::vector<std::string>{"r3"});
        REQUIRE(h.store->pending_projection_count_checked().has_value());
        CHECK(*h.store->pending_projection_count_checked() == 2);
    }

    // Decommission through the real cascade, so the registration path (store name, deleter) runs.
    AgentDecommission cascade{AgentDecommissionStores{.guaranteed_state = h.store.get()}};
    const DecommissionResult result = cascade.decommission("WS-1");
    CHECK(result.ok());
    CHECK(result.deleted == 1);
    const auto line = std::find_if(result.stores.begin(), result.stores.end(),
                                   [](const auto& s) { return s.store == "guaranteed_state"; });
    REQUIRE(line != result.stores.end());
    CHECK(line->outcome == DecommissionOutcome::Deleted);

    // After: every read agrees that WS-1 is gone and WS-2 is untouched.
    {
        const auto f = fleet();
        CHECK(f["errored_rules"].get<int>() == 1); // WS-2's r1 only
        CHECK(f["uncertain_rules"].get<int>() == 0);
        const auto d = device("WS-1");
        CHECK(d["total_rules"].get<int>() == 0);
        CHECK(d["errored_rules"].get<int>() == 0);
        CHECK(d["uncertain_rules"].get<int>() == 0);
        const auto g = device_guards("WS-1");
        CHECK(g["guards"].empty());
        CHECK(g["unrepresented_pending_guards"].get<int>() == 0);
        CHECK(g["unrepresented_pending_rule_ids"].empty());
        CHECK(device("WS-2")["errored_rules"].get<int>() == 1);
        const auto rows = h.store->agent_rule_statuses_for_agent("WS-1");
        REQUIRE(rows.has_value());
        CHECK(rows->empty());
        const auto other = h.store->agent_rule_statuses_for_agent("WS-2");
        REQUIRE(other.has_value());
        CHECK(other->size() == 1);
        REQUIRE(h.store->pending_projection_count_checked().has_value());
        CHECK(*h.store->pending_projection_count_checked() == 0);
    }

    // Re-registration under the same id: a verdict that is older than the retired evidence's
    // ordering key creates a clean row, not one folded together with the erased evidence.
    h.seed_status("n1", "WS-1", "r1", "guard.compliant", "2026-06-20T10:01:30Z");
    {
        const auto f = fleet();
        CHECK(f["errored_rules"].get<int>() == 1); // still only WS-2's r1
        CHECK(f["uncertain_rules"].get<int>() == 0);
        const auto d = device("WS-1");
        CHECK(d["total_rules"].get<int>() == 1);
        CHECK(d["errored_rules"].get<int>() == 0);
        CHECK(d["uncertain_rules"].get<int>() == 0);
        const auto g = device_guards("WS-1");
        REQUIRE(g["guards"].size() == 1);
        CHECK(g["guards"][0]["state"].get<std::string>() == "compliant");
        CHECK_FALSE(g["guards"][0]["order_uncertain"].get<bool>());
        CHECK_FALSE(g["guards"][0]["projection_pending"].get<bool>());
        CHECK(g["unrepresented_pending_guards"].get<int>() == 0);
    }
}

// ── UP-14 server PR A5a: the stored per-agent ordering state on the fleet rollup and the per-device
// all-guards read. The verdicts the pair decides are pinned in test_census_pair_order.cpp. ──
namespace {

// One census-bearing event for (agent, rule) through the real store. `pair` set = a paired event.
// `n` makes the event id and the agent stamp unique, so every call is a first delivery.
void rest_send_event(RestGsHarness& h, int n, const std::string& agent, const std::string& rule,
                     std::optional<std::pair<std::int64_t, std::int64_t>> pair = std::nullopt) {
    GuaranteedStateEventRow e;
    e.event_id = "ord-" + std::to_string(n);
    e.rule_id = rule;
    e.agent_id = agent;
    e.event_type = "guard.compliant";
    e.severity = "info";
    e.timestamp = "2026-06-20T10:00:00Z";
    e.agent_ns = yuzu::test::iso8601_to_ns(e.timestamp) + n * 1'000'000'000LL;
    if (pair) {
        e.boot_epoch = pair->first;
        e.emit_seq = pair->second;
    }
    REQUIRE(h.store->insert_event(e).has_value());
}

std::vector<std::string> rest_id_array(const nlohmann::json& a) {
    REQUIRE(a.is_array());
    std::vector<std::string> out;
    for (const auto& x : a)
        out.push_back(x.get<std::string>());
    return out;
}

} // namespace

TEST_CASE("REST gs.status: unordered_agents and unordered_agent_ids report the agents whose latest "
          "unpaired event is later than their pair clock",
          "[pg][rest][guaranteed_state][status][ordering][pair]") {
    RestGsHarness h;
    h.seed_rule("r1", "rule-1");
    rest_send_event(h, 1, "U2", "r1");
    rest_send_event(h, 2, "U1", "r1");
    rest_send_event(h, 3, "P", "r1", std::pair<std::int64_t, std::int64_t>{5, 10});
    rest_send_event(h, 4, "M", "r1", std::pair<std::int64_t, std::int64_t>{5, 10});
    rest_send_event(h, 5, "M", "r1"); // unpaired after the clock: unordered again

    auto res = h.sink.Get("/api/v1/guaranteed-state/status", h.status_route_headers());
    REQUIRE(res);
    INFO(res->body);
    REQUIRE(res->status == 200);
    const auto d = nlohmann::json::parse(res->body)["data"];
    CHECK(d["unordered_agents"].get<int>() == 3);
    CHECK(rest_id_array(d["unordered_agent_ids"]) == std::vector<std::string>{"M", "U1", "U2"});
    // The note says the server orders a verdict by the pair (reverting the wording must turn this
    // red).
    const auto note = d["note"].get<std::string>();
    CHECK(note.find("unordered_agents counts agents") != std::string::npos);
    CHECK(note.find("orders a census verdict by the emit-order pair") != std::string::npos);
    CHECK(note.find("not yet compared") == std::string::npos); // the pre-B wording is gone
}

TEST_CASE("REST gs.status: the unordered ids are capped at 50 and the count is exact",
          "[pg][rest][guaranteed_state][status][ordering][pair]") {
    RestGsHarness h;
    h.seed_rule("r1", "rule-1");
    constexpr int kAgents = 55;
    for (int i = kAgents - 1; i >= 0; --i)
        rest_send_event(h, i + 1, std::format("ag{:03}", i), "r1");
    auto res = h.sink.Get("/api/v1/guaranteed-state/status", h.status_route_headers());
    REQUIRE(res);
    REQUIRE(res->status == 200);
    const auto d = nlohmann::json::parse(res->body)["data"];
    CHECK(d["unordered_agents"].get<int>() == kAgents);
    const auto ids = rest_id_array(d["unordered_agent_ids"]);
    REQUIRE(ids.size() == yuzu::server::kUnorderedAgentIdCap);
    CHECK(ids.front() == "ag000");
    CHECK(ids.back() == "ag049");
}

TEST_CASE("REST gs.status: a management-group-confined caller sees only visible unordered agents "
          "and a count that excludes the hidden ones (AdmitScoped)",
          "[pg][rest][guaranteed_state][status][ordering][pair][adr0017]") {
    RestGsHarness h;
    h.rbac_.set_rbac_enabled(true);
    REQUIRE(h.rbac_.create_role({"GsReader", "", false, 0}).has_value());
    REQUIRE(h.rbac_.set_permission({"GsReader", "GuaranteedState", "Read", "allow"}).has_value());
    ManagementGroup g;
    g.name = "RegionA";
    g.membership_type = "static";
    auto gid = h.mgmt_.create_group(g);
    REQUIRE(gid.has_value());
    REQUIRE(h.mgmt_.add_member(*gid, "VIS").has_value());
    REQUIRE(h.mgmt_.add_member(*gid, "VIS-PAIRED").has_value());
    REQUIRE(h.mgmt_.assign_role({*gid, "user", "carol", "GsReader"}).has_value());
    h.session_user = "carol";

    REQUIRE(h.sink.Post("/api/v1/guaranteed-state/rules", RestGsHarness::make_rule_body("r1", "rule-1"))
                ->status == 201);
    rest_send_event(h, 1, "VIS", "r1");
    rest_send_event(h, 2, "HIDDEN-1", "r1"); // unordered, but outside carol's scope
    rest_send_event(h, 3, "HIDDEN-2", "r1");
    rest_send_event(h, 4, "VIS-PAIRED", "r1", std::pair<std::int64_t, std::int64_t>{5, 10});

    auto res = h.sink.Get("/api/v1/guaranteed-state/status", h.status_route_headers());
    REQUIRE(res);
    INFO(res->body);
    REQUIRE(res->status == 200);
    const auto d = nlohmann::json::parse(res->body)["data"];
    CHECK(d["unordered_agents"].get<int>() == 1);
    CHECK(rest_id_array(d["unordered_agent_ids"]) == std::vector<std::string>{"VIS"});
    // A hidden agent's id is nowhere in the body.
    CHECK(res->body.find("HIDDEN") == std::string::npos);
}

TEST_CASE("REST gs.status: a confined caller with zero visible agents gets zero unordered agents "
          "(INV-2), not the fleet's",
          "[pg][rest][guaranteed_state][status][ordering][pair][adr0017]") {
    RestGsHarness h;
    h.rbac_.set_rbac_enabled(true);
    REQUIRE(h.rbac_.create_role({"GsReader", "", false, 0}).has_value());
    REQUIRE(h.rbac_.set_permission({"GsReader", "GuaranteedState", "Read", "allow"}).has_value());
    ManagementGroup g;
    g.name = "EmptyRegion";
    g.membership_type = "static";
    auto gid = h.mgmt_.create_group(g);
    REQUIRE(gid.has_value());
    REQUIRE(h.mgmt_.assign_role({*gid, "user", "dana", "GsReader"}).has_value());
    h.session_user = "dana";
    REQUIRE(h.sink.Post("/api/v1/guaranteed-state/rules", RestGsHarness::make_rule_body("r1", "rule-1"))
                ->status == 201);
    rest_send_event(h, 1, "WS-1", "r1");

    auto res = h.sink.Get("/api/v1/guaranteed-state/status", h.status_route_headers());
    REQUIRE(res);
    REQUIRE(res->status == 200);
    const auto d = nlohmann::json::parse(res->body)["data"];
    CHECK(d["unordered_agents"].get<int>() == 0);
    REQUIRE(d["unordered_agent_ids"].is_array());
    CHECK(d["unordered_agent_ids"].empty());
}

TEST_CASE("REST gs.agents/{id}/rules: ordering is the agent's order row, null for an agent with none",
          "[pg][rest][guaranteed_state][ordering][pair]") {
    RestGsHarness h;
    h.seed_rule("r1", "rule-1");
    rest_send_event(h, 1, "U", "r1");
    rest_send_event(h, 2, "P", "r1", std::pair<std::int64_t, std::int64_t>{5, 10});
    rest_send_event(h, 3, "M", "r1", std::pair<std::int64_t, std::int64_t>{5, 10});
    rest_send_event(h, 4, "M", "r1");

    const auto data = [&](const char* id) {
        auto res = h.sink.Get(std::string("/api/v1/guaranteed-state/agents/") + id + "/rules");
        REQUIRE(res);
        INFO(res->body);
        REQUIRE(res->status == 200);
        return nlohmann::json::parse(res->body)["data"];
    };

    SECTION("an unpaired agent is currently unordered") {
        const auto o = data("U")["ordering"];
        REQUIRE(o.is_object());
        CHECK(o["currently_unordered"] == true);
        CHECK(o["epoch"].is_null());
        CHECK(o["epoch_recv_ns"].is_null());
        CHECK(o["unpaired_events"] == 1);
    }
    SECTION("a paired agent is not") {
        const auto o = data("P")["ordering"];
        REQUIRE(o.is_object());
        CHECK(o["currently_unordered"] == false);
        CHECK(o["epoch"] == 5);
        CHECK(o["emit_seq_hwm"] == 10);
        CHECK(o["unpaired_recv_ns"].is_null());
        CHECK(o["unpaired_events"] == 0);
    }
    SECTION("a paired agent with a later unpaired event is again") {
        const auto o = data("M")["ordering"];
        REQUIRE(o.is_object());
        CHECK(o["currently_unordered"] == true);
        CHECK(o["epoch"] == 5);
        CHECK(o["unpaired_events"] == 1);
    }
    SECTION("an agent with no order row has ordering null, the key still present") {
        const auto d = data("nobody");
        REQUIRE(d.contains("ordering"));
        CHECK(d["ordering"].is_null());
        CHECK(d["guards"].empty());
    }
    SECTION("the block is exactly the shared rendering of the store row") {
        const auto row = h.store->agent_order_for_agent("M");
        REQUIRE(row.has_value());
        REQUIRE(row->has_value());
        CHECK(data("M")["ordering"] ==
              nlohmann::json::parse(yuzu::server::render_guardian_agent_order_json(**row)));
    }
}

TEST_CASE("REST gs: a failed order read is a 503, never a zero or a null ordering",
          "[pg][rest][guaranteed_state][status][ordering][pair]") {
    RestGsHarness h;
    h.seed_rule("r1", "rule-1");
    rest_send_event(h, 1, "U", "r1");
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.gs_db_pg->dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult r{PQexec(
            conn.get(), "DROP TABLE guaranteed_state_store.guardian_agent_order CASCADE")};
        REQUIRE(r.ok());
    }

    auto fleet = h.sink.Get("/api/v1/guaranteed-state/status", h.status_route_headers());
    REQUIRE(fleet);
    CHECK(fleet->status == 503);
    CHECK(fleet->body.find("unordered_agents") == std::string::npos);
    CHECK(nlohmann::json::parse(fleet->body)["error"]["retry_after_ms"] == 5000);

    auto dev = h.sink.Get("/api/v1/guaranteed-state/agents/U/rules");
    REQUIRE(dev);
    CHECK(dev->status == 503);
    CHECK(dev->body.find("\"ordering\"") == std::string::npos);
    CHECK(nlohmann::json::parse(dev->body)["error"]["retry_after_ms"] == 5000);
}


// ── services (the columns follow the device OS) and capture_sources ──────────────────────────────

namespace {
// The live-read lease and its gauge mirror are both back to zero: the budget holds no lease and the
// published gauge says so. Asserted on every early exit, since each one leaves the handler by a path
// the happy path never takes.
bool lease_returned(RestGsHarness& h) {
    return h.live_budget.active() == 0 &&
           h.metrics.gauge(std::string(yuzu::server::live::kLiveInFlightMetric)).value() == 0.0;
}

// One answered services read for `os`: the harness seam answers the OS, the store holds the rows.
nlohmann::json rest_services(RestGsHarness& h, const char* os, const std::string& rows) {
    h.live_os_api->os = os;
    store_live_answer(h, "services", {rows});
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=services", "");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    return nlohmann::json::parse(res->body)["data"];
}
} // namespace

TEST_CASE("REST dex/devices/{id}/live services: the answer follows the device OS and echoes it, pipes stay in their column",
          "[pg][rest][dex][device][live][services]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    SECTION("windows: display names with pipes") {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        RestGsHarness h(true, true, true, true, &pool);
        const auto d = rest_services(h, "windows",
                                     "svc|wuauserv|Windows Update|running|automatic\n"
                                     "svc|Fabrikam|Fab|rikam Sync | Service|stopped|manual\n");
        CHECK(d["os"] == "windows");
        CHECK(d["columns"] == nlohmann::json::array({"name", "display_name", "status", "startup"}));
        CHECK(d["rows"][1] == nlohmann::json::array({"Fabrikam", "Fab|rikam Sync | Service", "stopped", "manual"}));
        CHECK(d["count"] == 2);
        CHECK(h.last_live_plugin == "services");
        CHECK(h.last_live_action == "list");
        CHECK(h.live_os_api->lookups == 1);
        CHECK(h.live_os_api->looked_up == std::vector<std::string>{"WS-1"});
    }
    SECTION("linux: descriptions with pipes") {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        RestGsHarness h(true, true, true, true, &pool);
        const auto d = rest_services(h, "linux",
                                     "svc|sshd.service|running|OpenSSH server daemon\n"
                                     "svc|odd.service|exited|a | b | c\n");
        CHECK(d["os"] == "linux");
        CHECK(d["columns"] == nlohmann::json::array({"name", "status", "description"}));
        CHECK(d["rows"][1] == nlohmann::json::array({"odd.service", "exited", "a | b | c"}));
    }
    SECTION("darwin: pid and last_exit_status, never a state") {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        RestGsHarness h(true, true, true, true, &pool);
        const auto d = rest_services(h, "darwin",
                                     "svc|com.apple.Finder|421|0|automatic\n"
                                     "svc|com.vendor.job|-|-9|disabled\n"
                                     "svc|__truncated__|-|512|-\n");
        CHECK(d["os"] == "darwin");
        CHECK(d["columns"] == nlohmann::json::array({"label", "pid", "last_exit_status", "startup"}));
        CHECK(d["rows"][1] == nlohmann::json::array({"com.vendor.job", "-", "-9", "disabled"}));
        CHECK(d["count"] == 2);
        CHECK(d["notes"] == nlohmann::json::array({"svc|__truncated__|-|512|-"})); // a note, not a cut
        for (const auto& c : d["columns"])
            CHECK(c != "status");
    }
}

TEST_CASE("REST dex/devices/{id}/live services: an offline device, a failed OS read and an unsupported OS are told apart, nothing sent, audited",
          "[pg][rest][dex][device][live][services]") {
    // Three causes that used to read as one `os_unknown`. The outcome label stays `unavailable` for
    // all three (the metric series are unchanged); the body reason, the status, the retry hint and
    // the audit `reason=` differ. The permanent one has its own reason, `os_unsupported`, apart from
    // the retryable `unavailable`.
    struct Case {
        const char* name;
        std::function<void(LiveOsApi&)> shape;
        int status;
        const char* reason;       ///< the A4 body's reason
        bool retryable;           ///< retry_after_ms 5000, else null
        const char* audit_reason; ///< the failure row's reason=
    };
    const Case cases[] = {
        {"the device is not connected: answered as every other kind answers an unreachable device",
         [](LiveOsApi& a) { a.miss = true; }, 503, "no_agents_reached", true, "os_offline"},
        {"the detail read is degraded: a failed lookup, retryable",
         [](LiveOsApi& a) { a.degrade = true; }, 503, "unavailable", true, "os_lookup_failed"},
        {"the OS is empty: permanent, its own reason", [](LiveOsApi& a) { a.os = ""; }, 422,
         "os_unsupported", false, "os_unsupported"},
        {"the OS is the unknown marker: permanent", [](LiveOsApi& a) { a.os = "?"; }, 422,
         "os_unsupported", false, "os_unsupported"},
        {"the OS is outside the agent's vocabulary: permanent", [](LiveOsApi& a) { a.os = "freebsd"; },
         422, "os_unsupported", false, "os_unsupported"},
        {"the OS is spelled macos (the agent registers darwin): permanent",
         [](LiveOsApi& a) { a.os = "macos"; }, 422, "os_unsupported", false, "os_unsupported"},
    };
    for (const auto& c : cases) {
        DYNAMIC_SECTION(c.name) {
            YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            c.shape(*h.live_os_api);
            auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=services", "");
            REQUIRE(res);
            CHECK(res->status == c.status);
            const auto j = nlohmann::json::parse(res->body);
            CHECK(j["error"]["reason"].get<std::string>() == c.reason);
            if (c.retryable)
                CHECK(j["error"]["retry_after_ms"].get<int>() == 5000);
            else
                CHECK(j["error"]["retry_after_ms"].is_null()); // permanent: no hint (X5)
            CHECK_FALSE(j.contains("data"));
            // Nothing was sent, and the evidence is a requested row then a failure row.
            CHECK(h.live_dispatches == 0);
            CHECK(h.last_live_plugin.empty());
            REQUIRE(h.audit_log.size() == 2);
            CHECK(h.audit_log[0].action == "device.live.services");
            CHECK(h.audit_log[0].result == "requested");
            CHECK(h.audit_log[1].action == "device.live.services");
            CHECK(h.audit_log[1].result == "failure");
            CHECK(h.audit_log[1].target_id == "WS-1");
            CHECK(h.audit_log[1].detail.find(std::string("reason=") + c.audit_reason + " cid=") == 0);
            CHECK(rest_live_count(h, "services", "unavailable") == 1.0);
            CHECK(rest_live_count(h, "services", "ok") == 0.0);
            CHECK(h.live_os_api->lookups == 1);
            CHECK(lease_returned(h)); // the lease and the gauge are returned on this exit too
        }
    }
}

TEST_CASE("REST dex/devices/{id}/live services: the OS is read only after the gates, the audit row and the re-decision",
          "[pg][rest][dex][device][live][services]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    SECTION("a gate-refused caller never triggers the lookup") {
        for (const char* op : {"Read", "Execute"}) {
            DYNAMIC_SECTION(op) {
                PgPool pool{{.conninfo = db.dsn(), .size = 4}};
                RestGsHarness h(true, true, true, true, &pool);
                h.deny_scoped_op = op;
                auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=services", "");
                REQUIRE(res);
                CHECK(res->status == 403);
                CHECK(h.live_os_api->lookups == 0);
                CHECK(h.live_dispatches == 0);
            }
        }
    }
    SECTION("an out-of-scope device never triggers the lookup") {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        RestGsHarness h(true, true, true, true, &pool);
        h.deny_scoped_agent = "WS-1";
        auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=services", "");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(h.live_os_api->lookups == 0);
    }
    SECTION("a lost requested row (fail closed) never triggers the lookup") {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        RestGsHarness h(true, true, true, true, &pool);
        h.audit_succeeds = false;
        auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=services", "");
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(h.live_os_api->lookups == 0);
        CHECK(h.live_dispatches == 0);
    }
    SECTION("a grant withdrawn while the requested row is written never triggers the lookup") {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        RestGsHarness h(true, true, true, true, &pool);
        h.on_audit = [&](const std::string& result) {
            if (result == "requested")
                h.deny_scoped_op = "Execute";
        };
        auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=services", "");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(h.live_os_api->lookups == 0);
        CHECK(h.live_dispatches == 0);
    }
    SECTION("a kind that does not need the OS never reads it") {
        for (const char* kind : {"uptime", "users", "capture_sources", "hw_memory", "wifi"}) {
            DYNAMIC_SECTION(kind) {
                PgPool pool{{.conninfo = db.dsn(), .size = 4}};
                RestGsHarness h(true, true, true, true, &pool);
                AtomicSave mp_save{yuzu::server::detail::live_poll_max_polls()};
                AtomicSave iv_save{yuzu::server::detail::live_poll_interval_ms()};
                yuzu::server::detail::live_poll_max_polls().store(2);
                yuzu::server::detail::live_poll_interval_ms().store(1); // no row stored: a quick 504
                (void)h.sink.Post(std::string("/api/v1/dex/devices/WS-1/live?kind=") + kind, "");
                CHECK(h.live_dispatches == 1);
                CHECK(h.live_os_api->lookups == 0);
            }
        }
    }
}

TEST_CASE("REST dex/devices/{id}/live capture_sources: dispatches echo/status and reports the agent's tri-state",
          "[pg][rest][dex][device][live][capture]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    store_live_answer(h, "echo",
                      {"storage_state|ok\nconfig|process_enabled|true\nconfig|process_rows|120\n"
                       "config|dns_enabled|errored\nconfig|dns_rows|7\nconfig|usage_enabled|false\n"},
                      /*terminal_wire_status=*/1);
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=capture_sources", "");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(h.last_live_plugin == "echo");
    CHECK(h.last_live_action == "status");
    const auto d = nlohmann::json::parse(res->body)["data"];
    CHECK(d["kind"] == "capture_sources");
    CHECK(d["result_status"] == "ok");
    CHECK(d["count"] == 3);
    REQUIRE(d["sources"].size() == 3);
    CHECK(d["sources"][0] == nlohmann::json({{"name", "process"}, {"enabled", "true"}, {"rows", 120}}));
    // `errored` is the real state; the dashboard card shows it as off, the API does not.
    CHECK(d["sources"][1]["enabled"] == "errored");
    CHECK(d["sources"][2]["rows"].is_null());
    CHECK_FALSE(d.contains("columns"));
    CHECK_FALSE(d.contains("os"));
    bool audited = false;
    for (const auto& a : h.audit_log)
        if (a.action == "device.live.capture_sources" && a.result == "requested" && a.target_id == "WS-1")
            audited = true;
    CHECK(audited);
    CHECK(h.live_os_api->lookups == 0);
    CHECK(rest_live_count(h, "capture_sources", "ok") == 1.0);
}

TEST_CASE("REST dex/devices/{id}/live capture_sources: no source is a 502 device_error, an offline store is the agent's error line",
          "[pg][rest][dex][device][live][capture]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    SECTION("an agent that reports no source") {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        RestGsHarness h(true, true, true, true, &pool);
        store_live_answer(h, "echo", {"storage_state|ok\nrecord_count|3\n"});
        auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=capture_sources", "");
        REQUIRE(res);
        CHECK(res->status == 502);
        CHECK(nlohmann::json::parse(res->body)["error"]["reason"] == "device_error");
        CHECK(rest_live_count(h, "capture_sources", "device_error") == 1.0);
    }
    SECTION("an offline echo store answers an error line first") {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        RestGsHarness h(true, true, true, true, &pool);
        store_live_answer(h, "echo", {"error|echo store unavailable\nstorage_state|offline\n"});
        auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=capture_sources", "");
        REQUIRE(res);
        CHECK(res->status == 502);
        CHECK(rest_live_count(h, "capture_sources", "ok") == 0.0);
    }
}

// ── process_tree: the tree, plus a SECOND command (network_diag/connections) joined by pid ─────────
//
// One request, one lease, one slot. The tree (processes/list_tree, Inventory:Read) governs the
// answer; the connections (Infrastructure:Read, decided by the dispatch chokepoint and nowhere
// else) are dispatched only on Windows and macOS, as the SAME caller, and a refusal, a missing
// plugin, a late answer or any other secondary failure omits them without failing the request.

namespace {
const char* const kTreeRows =
    "proc|1|0|init|h1|/sbin/init\n"
    "proc|420|1|svc|h2|/usr/bin/svc\n"
    "proc|900|420|child|h3|/usr/bin/child\n";
const char* const kConnRows =
    "conn|tcp|10.0.0.5|51000|93.184.216.34|443|420\n"
    "conn|tcp|10.0.0.5|51001|93.184.216.35|80|420\n"
    "conn|tcp|10.0.0.5|51002|1.1.1.1|53|4242\n";

// One process_tree read on `os`: the harness seam answers the OS, the store holds the rows of both
// commands (the connections only when `conns` is non-null).
auto rest_tree_post(RestGsHarness& h, const char* os, const char* tree = kTreeRows,
                    const char* conns = kConnRows) {
    h.live_os_api->os = os;
    store_live_answer(h, "processes", {tree});
    if (conns != nullptr)
        store_live_answer(h, "network_diag", {conns});
    return h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=process_tree", "");
}

template <class Res>
nlohmann::json tree_data(const Res& res) {
    REQUIRE(res);
    REQUIRE(res->status == 200);
    return nlohmann::json::parse(res->body)["data"];
}

// The result of every audit row of the kind's verb, in order.
std::vector<std::string> tree_audit_results(const RestGsHarness& h) {
    std::vector<std::string> v;
    for (const auto& a : h.audit_log)
        if (a.action == "device.live.process_tree")
            v.push_back(a.result);
    return v;
}
} // namespace

TEST_CASE("REST dex/devices/{id}/live process_tree: Windows and macOS dispatch both commands in order, as one request, and join by pid",
          "[pg][rest][dex][device][live][tree]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    for (const char* os : {"windows", "darwin"}) {
        DYNAMIC_SECTION(os) {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            const auto d = tree_data(rest_tree_post(h, os));
            REQUIRE(h.live_calls.size() == 2);
            CHECK(h.live_calls[0].plugin == "processes");
            CHECK(h.live_calls[0].action == "list_tree");
            CHECK(h.live_calls[1].plugin == "network_diag");
            CHECK(h.live_calls[1].action == "connections");
            // One lease for the whole request, held at both dispatches and returned at the end.
            CHECK(h.live_calls[0].leases_held == 1);
            CHECK(h.live_calls[1].leases_held == 1);
            CHECK(h.live_budget.active() == 0);
            CHECK(d["kind"] == "process_tree");
            CHECK(d["count"] == 3);
            CHECK(d["connections_omitted"] == false);
            CHECK(d["connections_unattributed"] == 1); // pid 4242 is no listed process
            CHECK(d["processes"][1]["pid"] == 420);
            CHECK(d["processes"][1]["connections"].size() == 2);
            CHECK(d["processes"][1]["connections"][0]["remote_addr"] == "93.184.216.34");
            CHECK(d["processes"][1]["connections_total"] == 2);
            CHECK(d["processes"][2]["depth"] == 2);
            // One verb, both pairs named in the one `requested` row; no failure and no partial row.
            REQUIRE(h.audit_log.size() == 1);
            CHECK(h.audit_log[0].action == "device.live.process_tree");
            CHECK(h.audit_log[0].result == "requested");
            CHECK(h.audit_log[0].detail.find("REST live processes/list_tree + network_diag/connections cid=") == 0);
            CHECK(rest_live_count(h, "process_tree", "ok") == 1.0);
            CHECK(h.live_os_api->lookups == 1);
        }
    }
}

TEST_CASE("REST dex/devices/{id}/live process_tree: both dispatches carry the identical caller",
          "[pg][rest][dex][device][live][tree]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    for (const bool admin : {true, false}) {
        DYNAMIC_SECTION(std::string(admin ? "an administrator" : "a confined operator")) {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            h.session_user = "tree-caller";
            h.session_role = admin ? auth::Role::admin : auth::Role::user;
            if (!admin)
                h.exec_visible_override = std::unordered_set<std::string>{"WS-1", "WS-2"};
            (void)tree_data(rest_tree_post(h, "windows"));
            REQUIRE(h.live_calls.size() == 2);
            const auto& a = h.live_calls[0];
            const auto& b = h.live_calls[1];
            CHECK(a.principal == "tree-caller");
            CHECK(a.principal_is_admin == admin); // the FIRST caller's bit is pinned, not only the pair's equality
            CHECK(b.principal == a.principal);
            CHECK(b.principal_is_admin == a.principal_is_admin);
            CHECK(b.provenance == a.provenance);
            CHECK(b.provenance == yuzu::server::ApprovalProvenance::None);
            CHECK(b.exec_visible == a.exec_visible);
            if (!admin) {
                REQUIRE(b.exec_visible.has_value());
                CHECK(b.exec_visible->count("WS-2") == 1);
            }
        }
    }
}

TEST_CASE("REST dex/devices/{id}/live process_tree: Linux never dispatches the second command and says why",
          "[pg][rest][dex][device][live][tree]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    // A connections answer IS stored: it would join by an inode that equals pid 420 if it were read.
    const auto d = tree_data(rest_tree_post(h, "linux"));
    REQUIRE(h.live_calls.size() == 1);
    CHECK(h.live_calls[0].plugin == "processes");
    CHECK(d["count"] == 3);
    CHECK(d["connections_omitted"] == true);
    CHECK(d["connections_omitted_reason"] == "no_pid_attribution");
    for (const auto& p : d["processes"])
        CHECK_FALSE(p.contains("connections"));
    // Still an `ok` request. The requested row names both pairs; a partial row carries the reason.
    CHECK(rest_live_count(h, "process_tree", "ok") == 1.0);
    REQUIRE(h.audit_log.size() == 2);
    CHECK(h.audit_log[0].result == "requested");
    CHECK(h.audit_log[0].detail.find("REST live processes/list_tree + network_diag/connections cid=") == 0);
    CHECK(h.audit_log[1].action == "device.live.process_tree");
    CHECK(h.audit_log[1].result == "partial");
    CHECK(h.audit_log[1].target_id == "WS-1");
    CHECK(h.audit_log[1].detail.find("connections_omitted reason=no_pid_attribution cid=") == 0);
}

TEST_CASE("REST dex/devices/{id}/live process_tree: an unreadable device OS serves the tree without connections, never a 503",
          "[pg][rest][dex][device][live][tree]") {
    struct Case {
        const char* name;
        std::function<void(LiveOsApi&)> shape;
        const char* os_cause; ///< the partial row's os_cause=
    };
    const Case cases[] = {
        {"the device is not in the registry", [](LiveOsApi& a) { a.miss = true; }, "os_offline"},
        {"the detail read is degraded", [](LiveOsApi& a) { a.degrade = true; }, "os_lookup_failed"},
        {"the OS is empty", [](LiveOsApi& a) { a.os = ""; }, "os_unsupported"},
        {"the OS is the unknown marker", [](LiveOsApi& a) { a.os = "?"; }, "os_unsupported"},
        {"the OS is outside the agent's vocabulary", [](LiveOsApi& a) { a.os = "freebsd"; },
         "os_unsupported"},
        {"the OS is spelled macos", [](LiveOsApi& a) { a.os = "macos"; }, "os_unsupported"},
    };
    for (const auto& c : cases) {
        DYNAMIC_SECTION(c.name) {
            YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            c.shape(*h.live_os_api);
            store_live_answer(h, "processes", {kTreeRows});
            const auto d = tree_data(h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=process_tree", ""));
            CHECK(d["connections_omitted"] == true);
            // The body's vocabulary is unchanged; the audit row names the cause.
            CHECK(d["connections_omitted_reason"] == "os_unknown");
            CHECK(h.live_calls.size() == 1); // the second command was never sent
            CHECK(h.live_os_api->lookups == 1);
            REQUIRE(h.audit_log.size() == 2);
            CHECK(h.audit_log[1].result == "partial");
            CHECK(h.audit_log[1].detail.find(std::string("connections_omitted reason=os_unknown os_cause=") +
                                              c.os_cause + " cid=") == 0);
            CHECK(rest_live_count(h, "process_tree", "ok") == 1.0);
            CHECK(lease_returned(h));
        }
    }
}

TEST_CASE("REST dex/devices/{id}/live process_tree: the OS is read only after the gates, the audit row and the re-decision",
          "[pg][rest][dex][device][live][tree]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    SECTION("a gate-refused caller never triggers the lookup") {
        for (const char* op : {"Read", "Execute"}) {
            DYNAMIC_SECTION(op) {
                PgPool pool{{.conninfo = db.dsn(), .size = 4}};
                RestGsHarness h(true, true, true, true, &pool);
                h.deny_scoped_op = op;
                auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=process_tree", "");
                REQUIRE(res);
                CHECK(res->status == 403);
                CHECK(h.live_os_api->lookups == 0);
                CHECK(h.live_calls.empty());
            }
        }
    }
    SECTION("an out-of-scope device never triggers the lookup") {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        RestGsHarness h(true, true, true, true, &pool);
        h.deny_scoped_agent = "WS-1";
        auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=process_tree", "");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(h.live_os_api->lookups == 0);
    }
    SECTION("a lost requested row (fail closed) dispatches neither command and never looks up the OS") {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        RestGsHarness h(true, true, true, true, &pool);
        h.audit_succeeds = false;
        auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=process_tree", "");
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(res->has_header("Sec-Audit-Failed"));
        CHECK(h.live_os_api->lookups == 0);
        CHECK(h.live_calls.empty());
    }
    SECTION("a grant withdrawn while the requested row is written dispatches neither command") {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        RestGsHarness h(true, true, true, true, &pool);
        h.on_audit = [&](const std::string& result) {
            if (result == "requested")
                h.deny_scoped_op = "Execute";
        };
        auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=process_tree", "");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(h.live_os_api->lookups == 0);
        CHECK(h.live_calls.empty());
    }
}

TEST_CASE("REST dex/devices/{id}/live process_tree: a refused second pair serves the tree with connections omitted, as an ok request",
          "[pg][rest][dex][device][live][tree]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    // The chokepoint refuses network_diag/connections for this caller (no Infrastructure:Read);
    // the tree's own Inventory:Read pair is admitted. No literal gate call decides this.
    h.live_denied_by_plugin["network_diag"] = yuzu::server::detail::DispatchDenial{
        yuzu::server::detail::DispatchDenialReason::Forbidden, "Infrastructure",
        yuzu::server::authz::Operation::Read};
    const auto d = tree_data(rest_tree_post(h, "windows", kTreeRows, nullptr));
    CHECK(d["count"] == 3);
    CHECK(d["connections_omitted"] == true);
    CHECK(d["connections_omitted_reason"] == "dispatch_denied");
    CHECK(h.live_calls.size() == 2); // both were tried, once
    CHECK(tree_audit_results(h) == std::vector<std::string>{"requested", "partial"});
    // The chokepoint's own closed reason rides in the partial row, not only the bare word (SRE-8).
    CHECK(h.audit_log[1].detail.find("connections_omitted reason=dispatch_denied denial=forbidden cid=") == 0);
    CHECK(rest_live_count(h, "process_tree", "ok") == 1.0);
    CHECK(rest_live_count(h, "process_tree", "dispatch_denied") == 0.0);
    CHECK(lease_returned(h));
}

TEST_CASE("REST dex/devices/{id}/live process_tree: a second command that reaches no device names its cause, the request stays ok",
          "[pg][rest][dex][device][live][tree]") {
    struct Case {
        const char* name;
        std::function<void(yuzu::server::ConfinedDispatchOutcome&)> shape;
        const char* token;
    };
    const Case cases[] = {
        {"plugin_not_found", [](auto& o) { o.unknown_plugin_count = 1; }, "plugin_not_found"},
        {"kill_switched_os", [](auto& o) { o.kill_switched_os_count = 1; }, "kill_switched_os"},
        {"quarantined", [](auto& o) { o.denied_quarantined_count = 1; }, "quarantined"},
        {"route_unreadable", [](auto& o) { o.route_unreadable = true; }, "route_unreadable"},
        {"offline", [](auto&) {}, "unavailable"},
    };
    for (const auto& c : cases) {
        DYNAMIC_SECTION(c.name) {
            YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            h.live_zero_reach_by_plugin["network_diag"] = c.shape;
            const auto d = tree_data(rest_tree_post(h, "windows", kTreeRows, nullptr));
            CHECK(d["connections_omitted"] == true);
            CHECK(d["connections_omitted_reason"] == c.token);
            CHECK(d["count"] == 3);
            CHECK(tree_audit_results(h) == std::vector<std::string>{"requested", "partial"});
            CHECK(h.audit_log[1].detail.find(std::string("connections_omitted reason=") + c.token +
                                              " cid=") == 0);
            CHECK(rest_live_count(h, "process_tree", "ok") == 1.0);
            CHECK(lease_returned(h));
        }
    }
}

TEST_CASE("REST dex/devices/{id}/live process_tree: a second dispatch that throws omits the connections, the tree is served, and the WARN says it is the secondary",
          "[pg][rest][dex][device][live][tree]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    h.live_throw_plugins.insert("network_diag");
    yuzu::test::LogCapture capture;
    const auto d = tree_data(rest_tree_post(h, "windows", kTreeRows, nullptr));
    capture.stop();
    CHECK(d["connections_omitted"] == true);
    CHECK(d["connections_omitted_reason"] == "internal");
    CHECK(rest_live_count(h, "process_tree", "ok") == 1.0);
    CHECK(lease_returned(h));
    // CPP-6 / SRE-2: the swallowed exception is logged once, as the secondary, through log_token.
    const auto text = capture.text();
    CHECK(text.find("[warning] live read: secondary dispatch threw role=secondary kind=process_tree "
                    "agent_id=WS-1 what=dispatch_threw") != std::string::npos);
    std::size_t lines = 0;
    for (auto at = text.find("secondary dispatch threw"); at != std::string::npos;
         at = text.find("secondary dispatch threw", at + 1))
        ++lines;
    CHECK(lines == 1);
}

TEST_CASE("REST dex/devices/{id}/live process_tree: a first pair that is refused or reaches nothing is the request's refusal, the second is never sent",
          "[pg][rest][dex][device][live][tree]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    SECTION("the tree's pair is refused: 403, one dispatch") {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        RestGsHarness h(true, true, true, true, &pool);
        h.live_os_api->os = "windows";
        h.live_denied_by_plugin["processes"] = yuzu::server::detail::DispatchDenial{
            yuzu::server::detail::DispatchDenialReason::Forbidden, "Inventory",
            yuzu::server::authz::Operation::Read};
        auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=process_tree", "");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(nlohmann::json::parse(res->body)["error"]["message"].get<std::string>() ==
              "dispatch denied: reason=forbidden");
        CHECK(h.live_calls.size() == 1);
        CHECK(tree_audit_results(h) == std::vector<std::string>{"requested", "failure"});
        CHECK(rest_live_count(h, "process_tree", "dispatch_denied") == 1.0);
        CHECK(lease_returned(h));
    }
    SECTION("the tree's pair reaches nothing: 503, one dispatch") {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        RestGsHarness h(true, true, true, true, &pool);
        h.live_os_api->os = "windows";
        h.live_sent = 0;
        auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=process_tree", "");
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(h.live_calls.size() == 1);
        CHECK(tree_audit_results(h) == std::vector<std::string>{"requested", "failure"});
        CHECK(lease_returned(h));
    }
}

TEST_CASE("REST dex/devices/{id}/live process_tree: the second command is late, partial or failed, and the tree is still served",
          "[pg][rest][dex][device][live][tree]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    using yuzu::server::detail::live_pair_grace_ms;
    using yuzu::server::detail::live_poll_interval_ms;
    using yuzu::server::detail::live_poll_max_polls;
    AtomicSave mp_save{live_poll_max_polls()};
    AtomicSave iv_save{live_poll_interval_ms()};
    AtomicSave gr_save{live_pair_grace_ms()};
    live_poll_max_polls().store(4);
    live_poll_interval_ms().store(1);
    live_pair_grace_ms().store(5);
    SECTION("no connections row ever lands: timeout") {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        RestGsHarness h(true, true, true, true, &pool);
        const auto d = tree_data(rest_tree_post(h, "windows", kTreeRows, nullptr));
        CHECK(d["connections_omitted_reason"] == "timeout");
        CHECK(d["count"] == 3);
        CHECK(h.live_calls.size() == 2);
    }
    SECTION("connections output with no terminal row: incomplete, the partial text is never joined") {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        RestGsHarness h(true, true, true, true, &pool);
        h.live_os_api->os = "windows";
        store_live_answer(h, "processes", {kTreeRows});
        StoredResponse r;
        r.instruction_id = "network_diag-live";
        r.agent_id = "WS-1";
        r.status = 0;
        r.output = kConnRows;
        h.resp_store->store(r);
        const auto d = tree_data(h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=process_tree", ""));
        CHECK(d["connections_omitted_reason"] == "incomplete");
        CHECK_FALSE(d["processes"][1].contains("connections"));
    }
    SECTION("the connections command failed on the device: device_failed") {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        RestGsHarness h(true, true, true, true, &pool);
        h.live_os_api->os = "windows";
        store_live_answer(h, "processes", {kTreeRows});
        StoredResponse r;
        r.instruction_id = "network_diag-live";
        r.agent_id = "WS-1";
        r.status = 2;
        r.error_detail = "access denied";
        h.resp_store->store(r);
        const auto d = tree_data(h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=process_tree", ""));
        CHECK(d["connections_omitted_reason"] == "device_failed");
        CHECK(d["count"] == 3);
    }
    SECTION("the connections command answered error|: device_error") {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        RestGsHarness h(true, true, true, true, &pool);
        const auto d = tree_data(rest_tree_post(h, "windows", kTreeRows, "error|socket table unreadable\n"));
        CHECK(d["connections_omitted_reason"] == "device_error");
    }
    SECTION("the connections answer is empty: connections were read, none exist") {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        RestGsHarness h(true, true, true, true, &pool);
        const auto d = tree_data(rest_tree_post(h, "windows", kTreeRows, ""));
        CHECK(d["connections_omitted"] == false);
        CHECK(d["connections_unattributed"] == 0);
        CHECK_FALSE(d["processes"][1].contains("connections"));
        REQUIRE(h.audit_log.size() == 1); // nothing was omitted: no partial row
    }
}

TEST_CASE("REST dex/devices/{id}/live process_tree: a failed tree is the request's answer whatever the connections say",
          "[pg][rest][dex][device][live][tree]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    h.live_os_api->os = "windows";
    StoredResponse t;
    t.instruction_id = "processes-live";
    t.agent_id = "WS-1";
    t.status = 2;
    t.error_detail = "list_tree failed";
    h.resp_store->store(t);
    store_live_answer(h, "network_diag", {kConnRows});
    auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=process_tree", "");
    REQUIRE(res);
    CHECK(res->status == 502);
    CHECK(nlohmann::json::parse(res->body)["error"]["reason"] == "device_failed");
    CHECK(rest_live_count(h, "process_tree", "device_failed") == 1.0);
    CHECK(tree_audit_results(h) == std::vector<std::string>{"requested"}); // no partial row for a failed request
    CHECK(lease_returned(h));
}

TEST_CASE("REST dex/devices/{id}/live process_tree: a lost partial row flags the answer and withholds nothing",
          "[pg][rest][dex][device][live][tree][audit]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    h.on_audit = [&](const std::string& result) { h.audit_succeeds = result != "partial"; };
    auto res = rest_tree_post(h, "linux", kTreeRows, nullptr);
    REQUIRE(res);
    CHECK(res->status == 200); // the data was already decided: set-and-proceed
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(nlohmann::json::parse(res->body)["data"]["count"] == 3);
    CHECK(rest_live_count(h, "process_tree", "ok") == 1.0);
    CHECK(lease_returned(h));
}

TEST_CASE("REST dex/devices/{id}/live process_tree: the tree and its parsers are bounded; a cut tree is output_too_large",
          "[pg][rest][dex][device][live][tree]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    SECTION("20001 process rows: 502, exactly 20000: 200") {
        for (const std::size_t n : {live::kMaxLiveRows, live::kMaxLiveRows + 1}) {
            DYNAMIC_SECTION(n) {
                PgPool pool{{.conninfo = db.dsn(), .size = 4}};
                RestGsHarness h(true, true, true, true, &pool);
                std::string rows;
                for (std::size_t i = 0; i < n; ++i)
                    rows += "proc|" + std::to_string(i + 1) + "|0|n|\n";
                h.live_os_api->os = "linux";
                store_live_answer(h, "processes", {rows});
                auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=process_tree", "");
                REQUIRE(res);
                if (n > live::kMaxLiveRows) {
                    CHECK(res->status == 502);
                    CHECK(nlohmann::json::parse(res->body)["error"]["reason"] == "output_too_large");
                    CHECK(rest_live_count(h, "process_tree", "output_too_large") == 1.0);
                } else {
                    CHECK(res->status == 200);
                }
                CHECK(lease_returned(h));
            }
        }
    }
    SECTION("more non-data lines than the parser keeps: 502 output_too_large") {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        RestGsHarness h(true, true, true, true, &pool);
        std::string rows = "proc|1|0|a|\n";
        for (std::size_t i = 0; i < live::kMaxLiveRows + 2; ++i)
            rows += "noise\n";
        h.live_os_api->os = "linux";
        store_live_answer(h, "processes", {rows});
        auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=process_tree", "");
        REQUIRE(res);
        CHECK(res->status == 502);
        CHECK(lease_returned(h));
    }
    SECTION("a connections list past the parser bound omits the connections, the tree stays a 200") {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        RestGsHarness h(true, true, true, true, &pool);
        std::string conns;
        for (std::size_t i = 0; i < live::kMaxLiveRows + 1; ++i)
            conns += "conn|tcp|1.1.1.1|1|2.2.2.2|2|420\n";
        const auto d = tree_data(rest_tree_post(h, "windows", kTreeRows, conns.c_str()));
        CHECK(d["connections_omitted"] == true);
        CHECK(d["connections_omitted_reason"] == "output_too_large");
    }
}

TEST_CASE("REST dex/devices/{id}/live process_tree: a draining server refuses before any dispatch; a served tree holds one lease and returns it",
          "[pg][rest][dex][device][live][tree][stream]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    SECTION("draining: 503, nothing sent, no row, no lease taken") {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        RestGsHarness h(true, true, true, true, &pool);
        h.live_draining = true;
        auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=process_tree", "");
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(h.live_calls.empty());
        CHECK(h.audit_log.empty());
        CHECK(lease_returned(h));
    }
    SECTION("a served tree: one lease is held across both dispatches (the budget saw it), then returned") {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        RestGsHarness h(true, true, true, true, &pool);
        (void)tree_data(rest_tree_post(h, "windows"));
        REQUIRE(h.live_calls.size() == 2);
        CHECK(h.live_calls[0].leases_held == 1);
        CHECK(h.live_calls[1].leases_held == 1);
        CHECK(lease_returned(h));
    }
    SECTION("a global cap of zero refuses before the lease: nothing held, nothing sent") {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        RestGsHarness h(true, true, true, true, &pool, true, nullptr, true, {},
                        /*wire_baseline_store_arg=*/true, /*closed_baseline_store_arg=*/false,
                        /*live_global_cap=*/std::size_t{0});
        auto res = h.sink.Post("/api/v1/dex/devices/WS-1/live?kind=process_tree", "");
        REQUIRE(res);
        CHECK(res->status == 429);
        CHECK(h.live_calls.empty());
        CHECK(lease_returned(h));
    }
}

// ── the service-token ceiling over the pairs a kind dispatches (UP-10 / CH-4) ───────────────────────
//
// The dispatch chokepoint decides a kind's own pair on the MINTER's grant and never sees the token's
// scope, so the route runs the ITServiceOwner ceiling over every pair the kind dispatches, for a
// service-scoped session only: before the lease and the `requested` row, and again at the #7110
// re-decision. The reader is the REAL `AuthRoutes::service_ceiling_pair` over this harness's real
// RbacStore (the seeded ITServiceOwner role); only the first scoped gates are the harness stub.

namespace {
std::string live_ceiling_path(const char* kind) {
    return std::string("/api/v1/dex/devices/WS-1/live?kind=") + kind;
}
// The pairs `kind` asks the ceiling about at ONE decision, as the harness records them.
std::vector<std::string> ceiling_pairs_of(const char* kind) {
    std::vector<std::string> v;
    bool first = true;
    for (const auto& p : yuzu::server::live::kind_grant_pairs(kind)) {
        v.push_back(std::string(p.securable) + ":" + std::string(p.operation) + (first ? "" : "!"));
        first = false;
    }
    return v;
}
std::vector<std::string> twice(std::vector<std::string> v) {
    auto w = v;
    v.insert(v.end(), w.begin(), w.end());
    return v;
}
bool has_live_row(const RestGsHarness& h, const char* kind) {
    for (const auto& a : h.audit_log)
        if (a.action == std::string("device.live.") + kind)
            return true;
    return false;
}
} // namespace

TEST_CASE("REST dex/devices/{id}/live: a service-scoped session cannot read `users` through its minter's grant: 403 before the requested row, nothing dispatched",
          "[pg][rest][dex][device][live][ceiling]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    SECTION("users: refused by the ceiling (UserManagement is not an ITServiceOwner pair)") {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        RestGsHarness h(true, true, true, true, &pool);
        h.session_token_scope_service = "A";
        auto res = h.sink.Post(live_ceiling_path("users"), "");
        REQUIRE(res);
        CHECK(res->status == 403);
        const auto j = nlohmann::json::parse(res->body);
        // Routed-concern clause 5: no `.permission` (no grant of the minter's would admit it), a
        // closed reason token from the existing outcome vocabulary.
        CHECK(res->body.find("\"permission\"") == std::string::npos);
        CHECK(j["error"]["reason"].get<std::string>() == "dispatch_denied");
        CHECK(j["error"]["retry_after_ms"].is_null());
        CHECK(h.live_dispatches == 0);
        CHECK_FALSE(has_live_row(h, "users")); // no `requested` row: the refusal precedes it
        CHECK(h.ceiling_calls == std::vector<std::string>{"UserManagement:Read"}); // one decision
        CHECK(rest_live_count(h, "users", "dispatch_denied") == 1.0);
        CHECK(rest_live_count(h, "users", "ok") == 0.0);
        CHECK(lease_returned(h));
    }
    SECTION("control: the same caller as a non-service session reaches the dispatch for users") {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        RestGsHarness h(true, true, true, true, &pool);
        store_live_answer(h, "users", {"user|alice|HOST-A|console|1"});
        auto res = h.sink.Post(live_ceiling_path("users"), "");
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(h.live_dispatches == 1);
        CHECK(h.ceiling_calls.empty()); // no ceiling applies to a session that is not service-scoped
    }
    SECTION("control: a service-scoped uptime is admitted (Inventory:Read is an ITServiceOwner pair)") {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        RestGsHarness h(true, true, true, true, &pool);
        h.session_token_scope_service = "A";
        store_live_answer(h, "os_info", {"uptime_display|9d"});
        auto res = h.sink.Post(live_ceiling_path("uptime"), "");
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(h.live_dispatches == 1);
        CHECK(h.ceiling_calls == twice({"Inventory:Read"})); // before the row and again at the re-decision
    }
}

TEST_CASE("REST dex/devices/{id}/live: every kind's pairs are held to the ceiling, and only users is outside the seeded ITServiceOwner role",
          "[pg][rest][dex][device][live][ceiling]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    // Adding a kind whose pair is outside the ceiling fails here until it is listed deliberately.
    const std::set<std::string> kRefused{"users"};
    for (const auto& kind : yuzu::server::live::dashboard_kind_tokens()) {
        DYNAMIC_SECTION(kind) {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            AtomicSave mp_save{yuzu::server::detail::live_poll_max_polls()};
            AtomicSave iv_save{yuzu::server::detail::live_poll_interval_ms()};
            yuzu::server::detail::live_poll_max_polls().store(2);
            yuzu::server::detail::live_poll_interval_ms().store(1); // no row stored: a quick 504
            h.session_token_scope_service = "A";
            auto res = h.sink.Post(live_ceiling_path(kind.c_str()), "");
            REQUIRE(res);
            if (kRefused.count(kind)) {
                CHECK(res->status == 403);
                CHECK(h.live_dispatches == 0);
            } else {
                CHECK(res->status != 403);
                CHECK(h.live_dispatches >= 1); // the first pair reached its dispatch
                // Both decisions asked the ceiling about every pair of the kind, in order.
                CHECK(h.ceiling_calls == twice(ceiling_pairs_of(kind.c_str())));
            }
            CHECK(lease_returned(h));
        }
    }
}

TEST_CASE("REST dex/devices/{id}/live: a ceiling pair revoked from ITServiceOwner refuses a service-scoped read though the minter keeps the grant; an unreadable ceiling is a retryable 503",
          "[pg][rest][dex][device][live][ceiling]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    SECTION("before the requested row: arp is refused after remove_permission(ITServiceOwner, Infrastructure, Read)") {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        RestGsHarness h(true, true, true, true, &pool);
        REQUIRE(h.rbac_.remove_permission("ITServiceOwner", "Infrastructure", "Read").has_value());
        h.session_token_scope_service = "A";
        auto res = h.sink.Post(live_ceiling_path("arp"), "");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(nlohmann::json::parse(res->body)["error"]["reason"] == "dispatch_denied");
        CHECK(h.live_dispatches == 0);
        CHECK_FALSE(has_live_row(h, "arp"));
        // The same minter, as a non-service session, still reaches the dispatch.
        h.session_token_scope_service.clear();
        store_live_answer(h, "network_config", {"arp|eth0|10.0.0.1|aa:bb:cc:dd:ee:ff|dynamic"});
        auto control = h.sink.Post(live_ceiling_path("arp"), "");
        REQUIRE(control);
        CHECK(control->status == 200);
        CHECK(h.live_dispatches == 1);
    }
    SECTION("at the re-decision: a pair revoked while the requested row is written dispatches nothing") {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        RestGsHarness h(true, true, true, true, &pool);
        h.session_token_scope_service = "A";
        h.on_audit = [&](const std::string& result) {
            if (result == "requested")
                REQUIRE(h.rbac_.remove_permission("ITServiceOwner", "Infrastructure", "Read")
                            .has_value());
        };
        auto res = h.sink.Post(live_ceiling_path("arp"), "");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(nlohmann::json::parse(res->body)["error"]["reason"] == "dispatch_denied");
        CHECK(h.live_dispatches == 0);
        CHECK(h.ceiling_calls == twice({"Infrastructure:Read"})); // admitted first, refused second
        // The `requested` row exists, so the refusal is recorded against it.
        std::vector<std::string> results;
        for (const auto& a : h.audit_log)
            if (a.action == "device.live.arp")
                results.push_back(a.result);
        CHECK(results == std::vector<std::string>{"requested", "failure"});
        CHECK(h.audit_log.back().detail.find("dispatch_denied cid=") == 0);
        CHECK(rest_live_count(h, "arp", "dispatch_denied") == 1.0);
        CHECK(lease_returned(h)); // the lease was HELD at the re-decision and is returned on this exit
    }
    SECTION("a ceiling that cannot be read before the row: 503 with retry_after_ms, nothing dispatched, no row") {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        RestGsHarness h(true, true, true, true, &pool);
        h.session_token_scope_service = "A";
        h.ceiling_forced = yuzu::server::ScopedGateOutcome::Unavailable;
        auto res = h.sink.Post(live_ceiling_path("arp"), "");
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(h.live_dispatches == 0);
        CHECK_FALSE(has_live_row(h, "arp"));
        CHECK(rest_live_count(h, "arp", "gate_unreadable") == 1.0);
        CHECK(lease_returned(h));
    }
    SECTION("a ceiling that cannot be read at the re-decision: a gate_unreadable failure row, nothing dispatched") {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        RestGsHarness h(true, true, true, true, &pool);
        h.session_token_scope_service = "A";
        h.on_audit = [&](const std::string& result) {
            if (result == "requested")
                h.ceiling_forced = yuzu::server::ScopedGateOutcome::Unavailable;
        };
        auto res = h.sink.Post(live_ceiling_path("arp"), "");
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(h.live_dispatches == 0);
        CHECK(h.audit_log.back().result == "failure");
        CHECK(h.audit_log.back().detail.find("gate_unreadable cid=") == 0);
        CHECK(rest_live_count(h, "arp", "gate_unreadable") == 1.0);
        CHECK(lease_returned(h));
    }
}

TEST_CASE("live ceiling decision: no function wired, or a kind with no pair, is no verdict for a service-scoped session, never an admit",
          "[rest][dex][device][live][ceiling]") {
    httplib::Request req;
    httplib::Response res;
    auth::Session session;
    session.username = "minter";
    session.token_scope_service = "A";
    // The decision both handlers call: an unwired function is no verdict (the handler refuses).
    const auto none = yuzu::server::live::decide_live_service_ceiling({}, session, "arp", req, res);
    CHECK(none.result == yuzu::server::live::LiveCeilingDecision::Result::kNoVerdict);
    CHECK_FALSE(none.admitted());
    // A kind with no pair in the table has no verdict either, whatever the function says.
    const auto unknown = yuzu::server::live::decide_live_service_ceiling(
        [](const httplib::Request&, httplib::Response&, const auth::Session&, const std::string&,
           const std::string&, yuzu::server::live::CeilingWrite) {
            return yuzu::server::ScopedGateOutcome::Admitted;
        },
        session, "not_a_kind", req, res);
    CHECK(unknown.result == yuzu::server::live::LiveCeilingDecision::Result::kNoVerdict);
    // A value-initialised decision refuses.
    CHECK(yuzu::server::live::LiveCeilingDecision{}.result ==
          yuzu::server::live::LiveCeilingDecision::Result::kRefused);
    // A session that is not service-scoped is admitted without asking.
    session.token_scope_service.clear();
    CHECK(yuzu::server::live::decide_live_service_ceiling({}, session, "arp", req, res).admitted());
}

namespace {
// The harness with the live route's wiring varied: the global held-open cap, the service-token
// ceiling function and the authenticator. Everything else is the default the live tests use.
struct CeilingWiring {
    std::size_t global_cap = yuzu::server::detail::kTargetHeldOpenStreamsDefault;
    bool ceiling = true;
    bool auth = true;
};
} // namespace

TEST_CASE("REST dex/devices/{id}/live: an unwired ceiling function is a non-retryable 500 for a service-scoped session; an unwired authenticator is the same refusal",
          "[pg][rest][dex][device][live][ceiling]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    const auto harness_for = [&](PgPool& pool, const CeilingWiring& w) {
        return std::make_unique<RestGsHarness>(
            true, true, true, true, &pool, true, nullptr, true, std::vector<std::string>{}, true,
            false, w.global_cap, true, true, w.ceiling, w.auth);
    };
    SECTION("no ceiling function: a service-scoped session gets the 500 an unwired scope gate gets, never a retryable 503") {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        auto h = harness_for(pool, {.ceiling = false});
        h->session_token_scope_service = "A";
        auto res = h->sink.Post(live_ceiling_path("uptime"), "");
        REQUIRE(res);
        CHECK(res->status == 500);
        const auto j = nlohmann::json::parse(res->body);
        CHECK(j["error"]["message"].get<std::string>().find("ceiling not configured") != std::string::npos);
        CHECK(j["error"]["retry_after_ms"].is_null());
        CHECK(h->live_dispatches == 0);
        CHECK_FALSE(has_live_row(*h, "uptime")); // the refusal precedes the `requested` row
        CHECK(rest_live_count(*h, "uptime", "not_configured") == 1.0);
        CHECK(rest_live_count(*h, "uptime", "gate_unreadable") == 0.0);
        // #9221: the same refusal is counted once as a ceiling no-verdict, on the REST surface only.
        CHECK(ceiling_no_verdict_count(*h, "rest") == 1.0);
        CHECK(ceiling_no_verdict_count(*h, "dashboard") == 0.0);
        CHECK(ceiling_no_verdict_count(*h, "mcp") == 0.0);
        CHECK(lease_returned(*h));
    }
    SECTION("control: a session that is not service-scoped never reaches the ceiling, wired or not") {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        auto h = harness_for(pool, {.ceiling = false});
        store_live_answer(*h, "os_info", {"uptime_display|9d"});
        auto res = h->sink.Post(live_ceiling_path("uptime"), "");
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(h->live_dispatches == 1);
        CHECK(ceiling_no_verdict_count(*h, "rest") == 0.0);
    }
    SECTION("no authenticator: whether the caller is service-scoped cannot be known, so the read is refused, not run without the ceiling") {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        auto h = harness_for(pool, {.auth = false});
        auto res = h->sink.Post(live_ceiling_path("uptime"), "");
        REQUIRE(res);
        CHECK(res->status == 500);
        CHECK(nlohmann::json::parse(res->body)["error"]["message"].get<std::string>().find(
                  "authenticator not configured") != std::string::npos);
        CHECK(h->live_dispatches == 0);
        CHECK(h->audit_log.empty());
        CHECK(h->ceiling_calls.empty());
        CHECK(rest_live_count(*h, "uptime", "not_configured") == 1.0);
        // An unwired authenticator is also `not_configured`, but it is not a ceiling no-verdict.
        CHECK(ceiling_no_verdict_count(*h, "rest") == 0.0);
        CHECK(lease_returned(*h));
    }
}

TEST_CASE("REST dex/devices/{id}/live: the ceiling runs before the held-open lease, so a denied service-scoped read is a 403 even with the global cap at zero",
          "[pg][rest][dex][device][live][ceiling]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool, true, nullptr, true, {},
                    /*wire_baseline_store_arg=*/true, /*closed_baseline_store_arg=*/false,
                    /*live_global_cap=*/std::size_t{0});
    h.session_token_scope_service = "A";
    SECTION("users is outside the ceiling: 403 dispatch_denied, not the 429 the cap would give") {
        auto res = h.sink.Post(live_ceiling_path("users"), "");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(nlohmann::json::parse(res->body)["error"]["reason"] == "dispatch_denied");
        CHECK(rest_live_count(h, "users", "dispatch_denied") == 1.0);
        CHECK(rest_live_count(h, "users", "over_budget_global") == 0.0);
        CHECK(h.live_dispatches == 0);
        CHECK(lease_returned(h));
    }
    SECTION("control: a pair the ceiling admits reaches the lease and is refused by the cap (429)") {
        auto res = h.sink.Post(live_ceiling_path("uptime"), "");
        REQUIRE(res);
        CHECK(res->status == 429);
        CHECK(h.live_dispatches == 0);
    }
}

TEST_CASE("REST dex/devices/{id}/live process_tree: the connections pair is optional data under the ceiling, the tree's own pair is not",
          "[pg][rest][dex][device][live][ceiling][tree]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    SECTION("the second pair refused: the tree is served with connections_omitted dispatch_denied, one dispatch") {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        RestGsHarness h(true, true, true, true, &pool);
        REQUIRE(h.rbac_.remove_permission("ITServiceOwner", "Infrastructure", "Read").has_value());
        h.session_token_scope_service = "A";
        const auto d = tree_data(rest_tree_post(h, "windows", kTreeRows, nullptr));
        CHECK(d["count"] == 3);
        CHECK(d["connections_omitted"] == true);
        CHECK(d["connections_omitted_reason"] == "dispatch_denied");
        REQUIRE(h.live_calls.size() == 1); // the second command was never sent
        CHECK(h.live_calls[0].plugin == "processes");
        CHECK(h.ceiling_calls == twice({"Inventory:Read", "Infrastructure:Read!"}));
        CHECK(tree_audit_results(h) == std::vector<std::string>{"requested", "partial"});
        CHECK(rest_live_count(h, "process_tree", "ok") == 1.0);
        CHECK(lease_returned(h));
    }
    SECTION("the second pair's ceiling unreadable: the tree is served, connections_omitted gate_unreadable") {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        RestGsHarness h(true, true, true, true, &pool);
        h.session_token_scope_service = "A";
        h.ceiling_forced = yuzu::server::ScopedGateOutcome::Unavailable;
        h.ceiling_forced_pair = "Infrastructure:Read";
        const auto d = tree_data(rest_tree_post(h, "windows", kTreeRows, nullptr));
        CHECK(d["connections_omitted"] == true);
        CHECK(d["connections_omitted_reason"] == "gate_unreadable");
        CHECK(h.live_calls.size() == 1);
    }
    SECTION("the tree's own pair refused: the request fails, nothing is dispatched") {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        RestGsHarness h(true, true, true, true, &pool);
        REQUIRE(h.rbac_.remove_permission("ITServiceOwner", "Inventory", "Read").has_value());
        h.session_token_scope_service = "A";
        auto res = rest_tree_post(h, "windows", kTreeRows, nullptr);
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(h.live_calls.empty());
        CHECK(h.ceiling_calls == std::vector<std::string>{"Inventory:Read"}); // the second is not asked
        CHECK_FALSE(has_live_row(h, "process_tree"));
    }
    SECTION("Linux keeps its own reason: a refused second pair does not replace no_pid_attribution") {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        RestGsHarness h(true, true, true, true, &pool);
        REQUIRE(h.rbac_.remove_permission("ITServiceOwner", "Infrastructure", "Read").has_value());
        h.session_token_scope_service = "A";
        const auto d = tree_data(rest_tree_post(h, "linux", kTreeRows, nullptr));
        CHECK(d["connections_omitted_reason"] == "no_pid_attribution");
    }
}

TEST_CASE("REST dex/devices/{id}/live: with RBAC off a service-scoped token is refused before any kind is evaluated (regression pin: the scoped gate's own refusal)",
          "[pg][rest][dex][device][live][ceiling]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    RestGsHarness h(true, true, true, true, &pool);
    h.wire_real_gs_scoped_perm_ = true; // the REAL scoped gate answers GuaranteedState:Read
    REQUIRE_FALSE(h.rbac_.is_rbac_enabled());
    const auto headers = h.service_scoped_token_headers("A");
    for (const char* kind : {"users", "uptime", "arp"}) {
        INFO(kind);
        auto res = h.sink.dispatch("POST", live_ceiling_path(kind), "", "application/json", headers);
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(h.live_dispatches == 0);
        CHECK(h.ceiling_calls.empty()); // refused before the kind's pairs were ever asked about
        CHECK_FALSE(has_live_row(h, kind));
    }
}

// ── G8-ch-3: a Guardian rule write whose success row cannot be stored is surfaced, not hidden ──
//
// The rule is stored (or changed, or removed) before its success row is written, so the answer
// keeps its 2xx; what changes is that the response says the row is missing: the
// `Sec-Audit-Failed: true` header and `audit_persisted:false` in the body (the MCP twin's shape).
// With the row stored, neither appears.
TEST_CASE("REST gs.rules: create, update and delete surface a success row that cannot be stored",
          "[pg][rest][guaranteed_state][audit][g8ch3]") {
    RestGsHarness h;

    // Control: the audit store works, so no header and no body field.
    {
        auto res = h.sink.Post("/api/v1/guaranteed-state/rules",
                               RestGsHarness::make_rule_body("g8ch3-ok", "ok"));
        REQUIRE(res);
        CHECK(res->status == 201);
        CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
        CHECK_FALSE(nlohmann::json::parse(res->body)["data"].contains("audit_persisted"));
    }

    h.audit_succeeds = false; // every audit write now reports "not stored"

    {
        auto res = h.sink.Post("/api/v1/guaranteed-state/rules",
                               RestGsHarness::make_rule_body("g8ch3-a", "a"));
        REQUIRE(res);
        CHECK(res->status == 201); // the rule exists: the answer is not turned into an error
        CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
        const auto body = nlohmann::json::parse(res->body);
        CHECK(body["data"]["rule_id"] == "g8ch3-a");
        CHECK(body["data"]["audit_persisted"] == false);
        auto stored = h.store->get_rule("g8ch3-a");
        REQUIRE(stored.has_value());
        CHECK(stored->has_value());
    }
    {
        auto res = h.sink.Put("/api/v1/guaranteed-state/rules/g8ch3-a",
                              R"({"name": "a-renamed"})", "application/json");
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
        const auto body = nlohmann::json::parse(res->body);
        CHECK(body["data"]["updated"] == true);
        CHECK(body["data"]["audit_persisted"] == false);
        auto stored = h.store->get_rule("g8ch3-a");
        REQUIRE(stored.has_value());
        REQUIRE(stored->has_value());
        CHECK((*stored)->name == "a-renamed");
    }
    {
        auto res = h.sink.Delete("/api/v1/guaranteed-state/rules/g8ch3-a");
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
        const auto body = nlohmann::json::parse(res->body);
        CHECK(body["data"]["deleted"] == true);
        CHECK(body["data"]["audit_persisted"] == false);
        auto stored = h.store->get_rule("g8ch3-a");
        REQUIRE(stored.has_value());
        CHECK_FALSE(stored->has_value());
    }
}

// G8-ch-3 follow-up (G8 governance, 2026-12-09): the same helper now covers the `denied` and
// `failure` rows of the three routes, update and delete have their own control, and a throwing
// audit hook is answered like a lost row instead of escaping after the change was made.
TEST_CASE("REST gs.rules: a refusal row, and a throwing audit hook, are surfaced like a lost row",
          "[pg][rest][guaranteed_state][audit][g8ch3]") {
    RestGsHarness h;
    REQUIRE(h.sink.Post("/api/v1/guaranteed-state/rules",
                        RestGsHarness::make_rule_body("g8ch3-b", "b"))
                ->status == 201);

    // Control for update: the audit store works, so no header and no field.
    {
        auto res = h.sink.Put("/api/v1/guaranteed-state/rules/g8ch3-b", R"({"name": "b1"})",
                              "application/json");
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
        CHECK_FALSE(nlohmann::json::parse(res->body)["data"].contains("audit_persisted"));
    }

    h.audit_succeeds = false;
    {
        // A duplicate create is refused (409); its refusal row cannot be stored either.
        auto res = h.sink.Post("/api/v1/guaranteed-state/rules",
                               RestGsHarness::make_rule_body("g8ch3-b", "dup"));
        REQUIRE(res);
        CHECK(res->status == 409);
        CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    }
    {
        // A delete of an absent rule is refused (404); the same holds for its refusal row.
        auto res = h.sink.Delete("/api/v1/guaranteed-state/rules/g8ch3-absent");
        REQUIRE(res);
        CHECK(res->status == 404);
        CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    }

    // A throwing audit hook: the change stands and is answered with the lost-row shape.
    h.audit_succeeds = true;
    h.audit_throws = true;
    {
        auto res = h.sink.Delete("/api/v1/guaranteed-state/rules/g8ch3-b");
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
        const auto body = nlohmann::json::parse(res->body);
        CHECK(body["data"]["deleted"] == true);
        CHECK(body["data"]["audit_persisted"] == false);
        auto stored = h.store->get_rule("g8ch3-b");
        REQUIRE(stored.has_value());
        CHECK_FALSE(stored->has_value());
    }
}

TEST_CASE("REST gs.rules: the create body-check, version and rule-id refusals name the rule by an id "
          "capped at 256 bytes",
          "[pg][rest][guaranteed_state][create][validation][sg5]") {
    RestGsHarness h;
    const std::string huge(5000, 'x');
    const std::size_t cap = 256;
    // Three refusal sites of the create handler are reached here: the body-shape check
    // (check_rule_body, rest_api_v1.cpp ~19404; reached twice, by a bad severity and by an
    // unparseable scope_expr), the version bound (~19442) and the invalid-rule_id check (~19505;
    // the last body is otherwise valid, so only its over-long id fails). The enforcement_mode
    // site (~19463) and the derive_rule_spec site (~19481) are covered by the two cases after
    // the sg5g helpers below.
    auto body = [&](const char* key, nlohmann::json value) {
        auto j = nlohmann::json::parse(RestGsHarness::make_rule_body(huge, "n"));
        j[key] = std::move(value);
        return j.dump();
    };
    for (const std::string& b : {body("severity", "nope"), body("version", "x"),
                                 body("scope_expr", "(("), RestGsHarness::make_rule_body(huge, "n")}) {
        const auto before = h.audit_log.size();
        auto res = h.sink.Post("/api/v1/guaranteed-state/rules", b);
        REQUIRE(res);
        CHECK(res->status == 400);
        REQUIRE(h.audit_log.size() == before + 1);
        CHECK(h.audit_log.back().result == "denied");
        CHECK(h.audit_log.back().target_id.size() <= cap);
        CHECK(h.audit_log.back().target_id.rfind("xxx", 0) == 0);
    }
    // Nothing was stored.
    auto rules = h.store->list_rules();
    REQUIRE(rules.has_value());
    CHECK(rules->empty());
}

// ── SG-5: the new Guardian authoring refusals through the REST handlers ─────────────────────
//
// An unparseable or unresolvable scope_expr (and scope alias), a name over 256 bytes, a
// yaml_source over 65536 bytes, an unpublished spark or assertion type, a pair that cannot be
// armed together and a derived spec over 65536 bytes are each ONE 400 with the exact fixed text,
// ONE `denied` row whose detail is the closed literal (the body check) or the refusal message
// (derive_rule_spec), and nothing stored. One violation per case, plus accepted twins.

namespace {

nlohmann::json sg5g_structured_body(const std::string& rule_id, const std::string& name) {
    // The body the resilience tests call good_body("file-exists"), in audit mode (a structured
    // enforce body is held to the dangerous-key denylist, which is not what these cases exercise).
    return {{"rule_id", rule_id},
            {"name", name},
            {"enforcement_mode", "audit"},
            {"spark", {{"type", "file-change"}, {"params", nlohmann::json::object()}}},
            {"assertion",
             {{"type", "file-exists"}, {"params", {{"path", "/etc/x"}, {"expected", "present"}}}}},
            {"remediation", {{"type", "alert-only"}, {"params", nlohmann::json::object()}}}};
}

struct Sg5gCase {
    const char* label;
    std::function<void(nlohmann::json&)> mutate;
    std::string message; // the 400's error.message, exactly
    std::string detail;  // the denied row's detail, exactly
};

const char* const kSg5gSpecTooBigText =
    "the structured spark, assertion and remediation blocks are too large: the compact spec and its generated yaml_source may each be at most 65536 bytes";

// Every refusal that applies to BOTH create and update (the scope alias is create-only).
std::vector<Sg5gCase> sg5g_shared_cases() {
    namespace g = yuzu::server::guardian;
    return {
        {"unparseable scope_expr", [](auto& b) { b["scope_expr"] = "(("; },
         std::string(g::kRuleScopeExprInvalidText), "invalid scope_expr value"},
        {"unresolvable scope_expr attribute",
         [](auto& b) { b["scope_expr"] = "ostyp != \"windows\""; },
         std::string(g::kRuleScopeExprInvalidText), "invalid scope_expr value"},
        {"unresolvable ostype value", [](auto& b) { b["scope_expr"] = "ostype == \"plan9\""; },
         std::string(g::kRuleScopeExprInvalidText), "invalid scope_expr value"},
        {"scope_expr over 2048 bytes", [](auto& b) { b["scope_expr"] = std::string(2049, 'a'); },
         std::string(g::kRuleScopeExprText), "invalid scope_expr value"},
        {"name over 256 bytes", [](auto& b) { b["name"] = std::string(257, 'n'); },
         std::string(g::kRuleNameText), "invalid name value"},
        {"yaml_source over 65536 bytes",
         [](auto& b) { b["yaml_source"] = std::string(65537, 'y'); },
         std::string(g::kRuleYamlSourceText), "invalid yaml_source value"},
        {"unpublished spark type", [](auto& b) { b["spark"]["type"] = "registry-changed"; },
         "unsupported spark type", "unsupported spark type"},
        {"unpublished assertion type", [](auto& b) { b["assertion"]["type"] = "file-existz"; },
         "unsupported assertion type", "unsupported assertion type"},
        {"a pair that cannot be armed together",
         [](auto& b) { b["spark"]["type"] = "registry-change"; },
         "this spark type and assertion type cannot be armed together",
         "this spark type and assertion type cannot be armed together"},
        {"derived spec over 65536 bytes",
         [](auto& b) { b["spark"]["params"] = {{"note", std::string(65536, 'a')}}; },
         kSg5gSpecTooBigText, kSg5gSpecTooBigText},
    };
}

std::string sg5g_error_message(const std::string& body) {
    const auto j = nlohmann::json::parse(body, nullptr, false);
    if (j.is_discarded() || !j.contains("error") || !j["error"].contains("message"))
        return {};
    return j["error"]["message"].get<std::string>();
}

} // namespace

TEST_CASE("REST gs.rules: create answers each new authoring refusal with its fixed text, one "
          "denied row and nothing stored; the same body at the edge is accepted",
          "[pg][rest][guaranteed_state][create][sg5]") {
    RestGsHarness h;
    int n = 0;
    auto cases = sg5g_shared_cases();
    // Create only: the `scope` alias is held to the same resolvability rule.
    cases.push_back({"unparseable scope alias",
                     [](auto& b) {
                         b["scope"] = "((";
                         b.erase("scope_expr");
                     },
                     std::string(yuzu::server::guardian::kRuleScopeExprInvalidText),
                     "invalid scope_expr value"});

    for (const auto& c : cases) {
        INFO(c.label);
        const std::string rid = "sg5g-c" + std::to_string(++n);
        auto body = sg5g_structured_body(rid, "name-" + rid);
        c.mutate(body);
        const auto rows_before = h.audit_log.size();
        auto res = h.sink.Post("/api/v1/guaranteed-state/rules", body.dump());
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(sg5g_error_message(res->body) == c.message);
        REQUIRE(h.audit_log.size() == rows_before + 1);
        CHECK(h.audit_log.back().action == "guaranteed_state.rule.create");
        CHECK(h.audit_log.back().result == "denied");
        CHECK(h.audit_log.back().target_id == rid);
        CHECK(h.audit_log.back().detail == c.detail);
    }
    const auto count = h.store->rule_count_checked();
    REQUIRE(count.has_value());
    CHECK(*count == 0);

    // Accepted twins: the unmodified body, each bound at its edge, a resolvable scope.
    const auto accepted = [&](const char* label,
                              const std::function<void(nlohmann::json&)>& mutate) {
        INFO(label);
        const std::string rid = "sg5g-ok" + std::to_string(++n);
        auto body = sg5g_structured_body(rid, "name-" + rid);
        mutate(body);
        auto res = h.sink.Post("/api/v1/guaranteed-state/rules", body.dump());
        REQUIRE(res);
        CHECK(res->status == 201);
    };
    accepted("unmodified", [](auto&) {});
    accepted("name of 256 bytes", [](auto& b) { b["name"] = std::string(256, 'n'); });
    accepted("resolvable scope_expr", [](auto& b) { b["scope_expr"] = "ostype != \"windows\""; });
    accepted("resolvable scope alias", [](auto& b) { b["scope"] = "tag:env == \"prod\""; });
    const auto after = h.store->rule_count_checked();
    REQUIRE(after.has_value());
    CHECK(*after == 4);
}

// The audit target of a create refusal is the caller's rule_id cut to its first 256 bytes
// (rest_api_v1.cpp: `audit_rid`, built from guardian::kRuleAuditTargetMaxBytes before the
// enforcement_mode check). The older case above reaches the body-check, version and rule-id sites;
// these two reach the enforcement_mode refusal and the derive_rule_spec refusal, which it does not.
TEST_CASE("REST gs.rules: the enforcement_mode and derive_rule_spec create refusals name a "
          "5000-byte rule id by its first 256 bytes",
          "[pg][rest][guaranteed_state][create][sg5]") {
    RestGsHarness h;
    const std::string huge(5000, 'x');
    const std::string capped = std::string(255, 'x') + "~"; // capped_audit_target of a 5000-byte id
    REQUIRE(huge.size() > capped.size());

    SECTION("enforcement_mode outside enforce|audit") {
        auto body = nlohmann::json::parse(RestGsHarness::make_rule_body(huge, "n-em"));
        body["enforcement_mode"] = "bogus";
        const auto rows_before = h.audit_log.size();
        auto res = h.sink.Post("/api/v1/guaranteed-state/rules", body.dump());
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(sg5g_error_message(res->body) == "enforcement_mode must be 'enforce' or 'audit'");
        REQUIRE(h.audit_log.size() == rows_before + 1);
        CHECK(h.audit_log.back().action == "guaranteed_state.rule.create");
        CHECK(h.audit_log.back().result == "denied");
        CHECK(h.audit_log.back().detail == "invalid enforcement_mode");
        CHECK(h.audit_log.back().target_id == capped);
        // Accepted twin: the one valid mode a step away, with an id inside the bound.
        auto twin = nlohmann::json::parse(RestGsHarness::make_rule_body("sg5g-em-ok", "n-em-ok"));
        twin["enforcement_mode"] = "audit";
        auto ok = h.sink.Post("/api/v1/guaranteed-state/rules", twin.dump());
        REQUIRE(ok);
        CHECK(ok->status == 201);
    }

    SECTION("a spark and assertion type that cannot be armed together") {
        auto body = sg5g_structured_body(huge, "n-pair");
        body["spark"]["type"] = "registry-change"; // file-exists does not arm with it
        const auto rows_before = h.audit_log.size();
        auto res = h.sink.Post("/api/v1/guaranteed-state/rules", body.dump());
        REQUIRE(res);
        CHECK(res->status == 400);
        const std::string pair_text = "this spark type and assertion type cannot be armed together";
        CHECK(sg5g_error_message(res->body) == pair_text);
        REQUIRE(h.audit_log.size() == rows_before + 1);
        CHECK(h.audit_log.back().action == "guaranteed_state.rule.create");
        CHECK(h.audit_log.back().result == "denied");
        CHECK(h.audit_log.back().detail == pair_text);
        CHECK(h.audit_log.back().target_id == capped);
        // Accepted twin of the pair: the same body with the pair restored passes derive_rule_spec,
        // so the next refusal is the rule-id check (a 5000-byte id), with a different detail and
        // the same capped target. That separates this site from the id-check site.
        auto fixed = sg5g_structured_body(huge, "n-pair");
        const auto rows_mid = h.audit_log.size();
        auto res2 = h.sink.Post("/api/v1/guaranteed-state/rules", fixed.dump());
        REQUIRE(res2);
        CHECK(res2->status == 400);
        REQUIRE(h.audit_log.size() == rows_mid + 1);
        CHECK(h.audit_log.back().detail == "invalid rule_id, missing name, or missing yaml_source");
        CHECK(h.audit_log.back().target_id == capped);
        // And with an id inside the bound the whole body is accepted.
        auto ok = h.sink.Post("/api/v1/guaranteed-state/rules",
                              sg5g_structured_body("sg5g-pair-ok", "n-pair-ok").dump());
        REQUIRE(ok);
        CHECK(ok->status == 201);
    }

    // Neither refusal stored anything beyond the accepted twins.
    const auto count = h.store->rule_count_checked();
    REQUIRE(count.has_value());
    CHECK(*count == 1);
}

TEST_CASE("REST gs.rules: create accepts a legacy yaml_source of exactly 65536 bytes and "
          "refuses one byte more",
          "[pg][rest][guaranteed_state][create][sg5]") {
    RestGsHarness h;
    auto ok = h.sink.Post("/api/v1/guaranteed-state/rules",
                          RestGsHarness::make_rule_body("sg5g-y1", "y1", std::string(65536, 'y')));
    REQUIRE(ok);
    CHECK(ok->status == 201);
    auto big = h.sink.Post("/api/v1/guaranteed-state/rules",
                           RestGsHarness::make_rule_body("sg5g-y2", "y2", std::string(65537, 'y')));
    REQUIRE(big);
    CHECK(big->status == 400);
    CHECK(sg5g_error_message(big->body) ==
          std::string(yuzu::server::guardian::kRuleYamlSourceText));
    const auto count = h.store->rule_count_checked();
    REQUIRE(count.has_value());
    CHECK(*count == 1);
}

TEST_CASE("REST gs.rules: update answers each new authoring refusal with its fixed text, one "
          "denied row and the stored rule unchanged; a valid structured update is accepted",
          "[pg][rest][guaranteed_state][update][sg5]") {
    RestGsHarness h;
    const std::string rid = "sg5g-u";
    auto created = sg5g_structured_body(rid, "name-u");
    REQUIRE(h.sink.Post("/api/v1/guaranteed-state/rules", created.dump())->status == 201);
    const auto before = h.store->get_rule(rid);
    REQUIRE(before.has_value());
    REQUIRE(before->has_value());
    const auto original = **before;
    h.audit_log.clear();

    for (const auto& c : sg5g_shared_cases()) {
        INFO(c.label);
        // The PUT body is the structured blocks plus the one field the case breaks. rule_id and
        // enforcement_mode are left out: the first must match the URL and the second is immutable.
        auto body = sg5g_structured_body(rid, "name-u");
        body.erase("rule_id");
        body.erase("enforcement_mode");
        body.erase("name");
        c.mutate(body);
        const auto rows_before = h.audit_log.size();
        auto res = h.sink.Put("/api/v1/guaranteed-state/rules/" + rid, body.dump());
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(sg5g_error_message(res->body) == c.message);
        REQUIRE(h.audit_log.size() == rows_before + 1);
        CHECK(h.audit_log.back().action == "guaranteed_state.rule.update");
        CHECK(h.audit_log.back().result == "denied");
        CHECK(h.audit_log.back().target_id == rid);
        CHECK(h.audit_log.back().detail == c.detail);
    }
    const auto after = h.store->get_rule(rid);
    REQUIRE(after.has_value());
    REQUIRE(after->has_value());
    CHECK((*after)->version == original.version); // no refusal bumped it
    CHECK((*after)->name == original.name);
    CHECK((*after)->spec_json == original.spec_json);
    CHECK((*after)->scope_expr == original.scope_expr);

    // Accepted twin: the unmodified structured blocks plus a resolvable scope re-author the rule.
    auto ok = sg5g_structured_body(rid, "name-u");
    ok.erase("rule_id");
    ok.erase("enforcement_mode");
    ok.erase("name");
    ok["scope_expr"] = "ostype != \"windows\"";
    auto res = h.sink.Put("/api/v1/guaranteed-state/rules/" + rid, ok.dump());
    REQUIRE(res);
    CHECK(res->status == 200);
    const auto updated = h.store->get_rule(rid);
    REQUIRE(updated.has_value());
    REQUIRE(updated->has_value());
    CHECK((*updated)->version == original.version + 1);
    CHECK((*updated)->scope_expr == "ostype != \"windows\"");
}

// A rule stored before the resolvability check existed may carry an unresolvable scope. An update
// that does not send scope_expr must not be held to it: check_rule_body reads scope_expr only when
// the member is present (guardian_rule_body_shape.hpp: `str("scope_expr")` is null when absent),
// the handler keeps `updated.scope_expr` as stored (rest_api_v1.cpp ~19808) and update_rule
// writes it back without validating it. Sending the same bad scope is still refused.
TEST_CASE("REST gs.rules: update that omits scope_expr succeeds on a stored rule whose scope is "
          "unresolvable; sending that scope back unchanged is accepted, a different bad one is refused",
          "[pg][rest][guaranteed_state][update][sg5]") {
    RestGsHarness h;
    const std::string rid = "sg5g-stale-scope";
    const std::string stale = "ostyp != \"windows\"";
    REQUIRE_FALSE(yuzu::server::guardian::rule_scope_expr_resolvable(stale));
    GuaranteedStateRuleRow row;
    row.rule_id = rid;
    row.name = "stale-scope";
    row.yaml_source = "name: example\n";
    row.enforcement_mode = "audit";
    row.severity = "high";
    row.scope_expr = stale;
    REQUIRE(h.store->create_rule(row).has_value());
    h.audit_log.clear();

    // A DIFFERENT unresolvable scope is refused, and nothing changes.
    auto refused = h.sink.Put("/api/v1/guaranteed-state/rules/" + rid,
                              nlohmann::json{{"scope_expr", "ostyp != \"linux\""}}.dump());
    REQUIRE(refused);
    CHECK(refused->status == 400);
    CHECK(sg5g_error_message(refused->body) ==
          std::string(yuzu::server::guardian::kRuleScopeExprInvalidText));
    {
        const auto got = h.store->get_rule(rid);
        REQUIRE(got.has_value());
        REQUIRE(got->has_value());
        CHECK((*got)->version == 1);
        CHECK((*got)->name == "stale-scope");
    }

    // Omitting it, or sending it back unchanged: the update succeeds and the stored scope is
    // carried through.
    auto ok = h.sink.Put(
        "/api/v1/guaranteed-state/rules/" + rid,
        nlohmann::json{{"name", "stale-scope-renamed"}, {"scope_expr", stale}}.dump());
    REQUIRE(ok);
    CHECK(ok->status == 200);
    const auto after = h.store->get_rule(rid);
    REQUIRE(after.has_value());
    REQUIRE(after->has_value());
    CHECK((*after)->name == "stale-scope-renamed");
    CHECK((*after)->version == 2);
    CHECK((*after)->scope_expr == stale);
    REQUIRE(h.audit_log.size() == 2);
    CHECK(h.audit_log.back().action == "guaranteed_state.rule.update");
    CHECK(h.audit_log.back().result == "success");
}

// ── POST /api/v1/dex/devices/{id}/perf-live and /procperf-live ───────────────────────────────────
// The REST twins of the dashboard device perf and per-application cards. Each runs one canned Echo
// query (`echo`/`sql`, the SQL a server constant) through the live route's own order of checks,
// and every case runs for BOTH reads, since the two share one registration helper.

namespace {
struct DexEchoRead {
    const char* name;     // the `read` label and the JSON `read` field
    const char* suffix;   // the path segment after the device id
    const char* verb;     // the audit verb (the dashboard's own)
    const char* array;    // the JSON array the rows are in
    const char* good;     // an answer with two usable rows
    const char* no_rows;  // a valid schema and no row
    std::size_t row_count;
};

const std::vector<DexEchoRead>& dex_echo_reads() {
    static const std::vector<DexEchoRead> reads = {
        {"perf", "perf-live", "dex.device.perf.query", "points",
         "__schema__|hour_ts|cpu_avg|mem_avg|read_lat_us_avg|write_lat_us_avg\n"
         "7200|20|50|1000|500\n3600|10.5|40|2000|3000\n__total__|2",
         "__schema__|hour_ts|cpu_avg|mem_avg|read_lat_us_avg|write_lat_us_avg\n", 2},
        {"procperf", "procperf-live", "dex.device.procperf.query", "apps",
         "__schema__|name|samples|instances_max|cpu_avg|cpu_max|ws_avg|ws_max|hours\n"
         "chrome.exe|100|5|12.5|40|1000000|2000000|20\nsvc|10|1|1|2|100|200|3\n",
         "__schema__|name|samples|instances_max|cpu_avg|cpu_max|ws_avg|ws_max|hours\n", 2},
    };
    return reads;
}

std::string dex_echo_path(const DexEchoRead& r, const std::string& id = "WS-1") {
    return "/api/v1/dex/devices/" + id + "/" + r.suffix;
}

double dex_echo_count(RestGsHarness& h, const DexEchoRead& r, const std::string& outcome) {
    return h.metrics
        .counter("yuzu_server_dex_device_read_requests_total",
                 {{"surface", "rest"}, {"read", r.name}, {"outcome", outcome}})
        .value();
}

// The `requested` row of this read, the only row a served read writes.
bool dex_echo_has_row(RestGsHarness& h, const DexEchoRead& r, const std::string& result) {
    for (const auto& a : h.audit_log)
        if (a.action == r.verb && a.result == result && a.target_id == "WS-1")
            return true;
    return false;
}

// Quick poll budget for a case that waits the poll out; restored on scope exit.
struct QuickPoll {
    AtomicSave mp{yuzu::server::detail::live_poll_max_polls()};
    AtomicSave iv{yuzu::server::detail::live_poll_interval_ms()};
    QuickPoll() {
        yuzu::server::detail::live_poll_max_polls().store(2);
        yuzu::server::detail::live_poll_interval_ms().store(1);
    }
};
} // namespace

TEST_CASE("REST dex perf-live and procperf-live: a served read dispatches echo/sql as the caller with the "
          "canned SQL only, writes the requested row, and answers the typed JSON",
          "[pg][rest][dex][device][live][perfread]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    for (const auto& r : dex_echo_reads()) {
        DYNAMIC_SECTION(r.name) {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            h.exec_visible_override = std::unordered_set<std::string>{"WS-1"};
            const auto before = std::chrono::duration_cast<std::chrono::seconds>(
                                    std::chrono::system_clock::now().time_since_epoch())
                                    .count();
            store_live_answer(h, "echo", {r.good}, /*terminal_wire_status=*/1);
            auto res = h.sink.Post(dex_echo_path(r), "");
            const auto after = std::chrono::duration_cast<std::chrono::seconds>(
                                   std::chrono::system_clock::now().time_since_epoch())
                                   .count();
            REQUIRE(res);
            CHECK(res->status == 200);
            CHECK_FALSE(res->get_header_value("X-Correlation-Id").empty());
            CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
            // Echo's `sql` action with the canned SQL as the ONLY parameter.
            CHECK(h.last_live_plugin == "echo");
            CHECK(h.last_live_action == "sql");
            REQUIRE(h.last_live_params.size() == 1);
            REQUIRE(h.last_live_params.contains("sql"));
            const std::string& sent_sql = h.last_live_params.at("sql");
            if (std::string_view(r.name) == "perf") {
                CHECK(sent_sql == yuzu::server::kDexPerfSql);
            } else {
                // The exact canned text for the cutoff the server embedded: its clock reading is
                // the only thing that varies, so recover it and compare the whole string.
                const std::string key = "hour_ts >= ";
                const auto at = sent_sql.find(key);
                REQUIRE(at != std::string::npos);
                const auto cutoff = std::stoll(sent_sql.substr(at + key.size()));
                CHECK(cutoff >= before - 86400);
                CHECK(cutoff <= after - 86400);
                CHECK(sent_sql == yuzu::server::dex_procperf_sql_at(cutoff + 86400));
            }
            // The exact send set: this device and no other, never an empty or broadcast list.
            REQUIRE(h.live_calls.size() == 1);
            CHECK(h.live_calls[0].ids == std::vector<std::string>{"WS-1"});
            // The scoped decisions, in order, over the one device: Read then Execute at the first
            // decision, and the same two again at the re-decision after the requested row.
            CHECK(h.scoped_gate_log ==
                  std::vector<std::string>{"GuaranteedState:Read:WS-1", "Execution:Execute:WS-1",
                                           "GuaranteedState:Read:WS-1", "Execution:Execute:WS-1"});
            // AS THE CALLER: the caller's own name and confined set, never a system caller.
            CHECK(h.live_calls[0].principal == "alice");
            REQUIRE(h.live_calls[0].exec_visible.has_value());
            CHECK(h.live_calls[0].exec_visible->count("WS-1") == 1);
            CHECK(h.live_calls[0].leases_held == 1); // the held-open lease covers the dispatch
            // The typed body.
            const auto j = nlohmann::json::parse(res->body);
            CHECK(j["meta"]["api_version"] == "v1");
            const auto& d = j["data"];
            CHECK(d["read"] == r.name);
            CHECK(d["status"] == "ok");
            CHECK(d["plugin_result_status"] == "ok");
            CHECK(d["count"].get<std::size_t>() == r.row_count);
            REQUIRE(d[r.array].size() == r.row_count);
            CHECK(d["device_error"].is_null());
            CHECK_FALSE(d.contains("window"));
            if (std::string_view(r.name) == "perf") {
                CHECK(d["query_limit"] == 48);
                CHECK(d["row_cap"] == 200);
                // Ascending by hour whatever order the device sent.
                CHECK(d["points"][0]["hour_ts"] == 3600);
                CHECK(d["points"][0]["cpu_avg_pct"] == Catch::Approx(10.5));
                CHECK(d["points"][0]["disk_latency_ms"] == Catch::Approx(3.0));
                CHECK(d["points"][1]["hour_ts"] == 7200);
            } else {
                CHECK(d["query_limit"] == 25);
                CHECK(d["row_cap"] == 100);
                CHECK(d["apps"][0]["name"] == "chrome.exe");
                CHECK(d["apps"][0]["hours"] == 20);
            }
            // Audit-on-open: one `requested` row, nothing after it, written before the dispatch.
            REQUIRE(h.audit_log.size() == 1);
            CHECK(h.audit_log[0].action == r.verb);
            CHECK(h.audit_log[0].result == "requested");
            CHECK(h.audit_log[0].target_type == "Agent");
            CHECK(h.audit_log[0].target_id == "WS-1");
            CHECK(h.audit_log[0].detail.find(std::string("REST ") + r.suffix) == 0);
            if (std::string_view(r.name) == "procperf")
                CHECK(h.audit_log[0].detail.find("usage-class") != std::string::npos);
            CHECK(dex_echo_count(h, r, "ok") == 1.0);
            CHECK(lease_returned(h));
            // The ceiling is a live-kind concept: never consulted by these reads.
            CHECK(h.ceiling_calls.empty());
        }
    }
}

TEST_CASE("REST dex perf-live and procperf-live: the typed plugin status rides the answer, and a "
          "degraded status over no rows is unavailable, never no history",
          "[pg][rest][dex][device][live][perfread][status]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    struct Wire {
        int wire;
        const char* token;
    };
    for (const auto& r : dex_echo_reads()) {
        for (const Wire w : {Wire{0, "undeclared"}, Wire{1, "ok"}, Wire{2, "unavailable"},
                             Wire{3, "permission_denied"}, Wire{4, "constrained"}}) {
            DYNAMIC_SECTION(r.name << " rows under " << w.token) {
                PgPool pool{{.conninfo = db.dsn(), .size = 4}};
                RestGsHarness h(true, true, true, true, &pool);
                store_live_answer(h, "echo", {r.good}, w.wire);
                auto res = h.sink.Post(dex_echo_path(r), "");
                REQUIRE(res);
                REQUIRE(res->status == 200);
                const auto d = nlohmann::json::parse(res->body)["data"];
                CHECK(d["plugin_result_status"] == w.token);
                CHECK(d["status"] == "ok"); // rows were read, so the rows are reported
            }
            DYNAMIC_SECTION(r.name << " no rows under " << w.token) {
                PgPool pool{{.conninfo = db.dsn(), .size = 4}};
                RestGsHarness h(true, true, true, true, &pool);
                store_live_answer(h, "echo", {r.no_rows}, w.wire);
                auto res = h.sink.Post(dex_echo_path(r), "");
                REQUIRE(res);
                REQUIRE(res->status == 200);
                const auto d = nlohmann::json::parse(res->body)["data"];
                const bool degraded = w.wire >= 2;
                CHECK(d["status"] == (degraded ? "unavailable" : "no_history"));
                CHECK(d["count"] == 0);
            }
        }
    }
}

TEST_CASE("REST dex perf-live and procperf-live: a device error and an unreadable answer are a 502 "
          "device_error, a no-history answer is a 200",
          "[pg][rest][dex][device][live][perfread]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    for (const auto& r : dex_echo_reads()) {
        DYNAMIC_SECTION(r.name << " device error") {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            store_live_answer(h, "echo", {"error|no such table: $Perf_Hourly"}, 1);
            auto res = h.sink.Post(dex_echo_path(r), "");
            REQUIRE(res);
            // The live route's own answer for an agent error line: a client that checks only the
            // HTTP status must not read a failed read as a success.
            CHECK(res->status == 502);
            const auto j = nlohmann::json::parse(res->body);
            CHECK_FALSE(j.contains("data"));
            CHECK(j["error"]["reason"] == "device_error");
            CHECK(j["error"]["message"] == "device reported an error: no such table: $Perf_Hourly");
            CHECK_FALSE(res->get_header_value("X-Correlation-Id").empty());
            CHECK(dex_echo_count(h, r, "device_error") == 1.0);
            CHECK(dex_echo_count(h, r, "ok") == 0.0);
            REQUIRE(h.audit_log.size() == 1); // the requested row alone
        }
        for (const auto& shape : std::vector<std::pair<std::string, std::vector<std::string>>>{
                 {"an error line behind other output", {"x\nerror|y"}},
                 {"an error line behind blank lines", {"\n\nerror|y"}},
                 {"an error line in a second chunk", {"x\n", "error|y"}},
                 {"an error line after the schema", {std::string(r.no_rows) + "error|y"}},
             }) {
            DYNAMIC_SECTION(r.name << " device error: " << shape.first) {
                PgPool pool{{.conninfo = db.dsn(), .size = 4}};
                RestGsHarness h(true, true, true, true, &pool);
                store_live_answer(h, "echo", shape.second, 1);
                auto res = h.sink.Post(dex_echo_path(r), "");
                REQUIRE(res);
                // The poll catches an error line only at the head of the output; the rest is the
                // builder's verdict, and it must be a 502 too, never a 200 carrying device_error.
                CHECK(res->status == 502);
                const auto j = nlohmann::json::parse(res->body);
                CHECK_FALSE(j.contains("data"));
                CHECK(j["error"]["reason"] == "device_error");
                CHECK(j["error"]["message"] == "device reported an error: y");
                CHECK(dex_echo_count(h, r, "device_error") == 1.0);
                CHECK(dex_echo_count(h, r, "ok") == 0.0);
                REQUIRE(h.audit_log.size() == 1); // the requested row alone
                CHECK(h.audit_log[0].result == "requested");
                CHECK(lease_returned(h));
            }
        }
        // The shape the agent really sends: a RUNNING frame carrying `error|<text>` and a terminal
        // FAILURE frame with NO error field (status 2, empty error_detail). The device's own text
        // must reach the reason, so bad SQL and an offline store read differently.
        DYNAMIC_SECTION(r.name << " a failure frame with no error text carries the device's error| line") {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            StoredResponse chunk;
            chunk.instruction_id = "echo-live";
            chunk.agent_id = "WS-1";
            chunk.status = 0;
            chunk.output = "error|bad sql\n";
            h.resp_store->store(chunk);
            StoredResponse fin;
            fin.instruction_id = "echo-live";
            fin.agent_id = "WS-1";
            fin.status = 2;
            h.resp_store->store(fin);
            auto res = h.sink.Post(dex_echo_path(r), "");
            REQUIRE(res);
            CHECK(res->status == 502);
            const auto j = nlohmann::json::parse(res->body);
            CHECK_FALSE(j.contains("data"));
            CHECK(j["error"]["reason"] == "device_failed");
            CHECK(j["error"]["message"] == "device query failed: bad sql");
            CHECK(dex_echo_count(h, r, "device_failed") == 1.0);
            CHECK(dex_echo_count(h, r, "ok") == 0.0);
            REQUIRE(h.audit_log.size() == 1); // the requested row alone
            CHECK(h.audit_log[0].result == "requested");
            CHECK(lease_returned(h));
        }
        DYNAMIC_SECTION(r.name << " device failure text carries no control or direction characters") {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            StoredResponse chunk;
            chunk.instruction_id = "echo-live";
            chunk.agent_id = "WS-1";
            chunk.status = 0;
            chunk.output = "error|bad\x1b[0m \xe2\x80\xae" "text\n";
            h.resp_store->store(chunk);
            StoredResponse fin;
            fin.instruction_id = "echo-live";
            fin.agent_id = "WS-1";
            fin.status = 2;
            h.resp_store->store(fin);
            auto res = h.sink.Post(dex_echo_path(r), "");
            REQUIRE(res);
            REQUIRE(res->status == 502);
            const auto j = nlohmann::json::parse(res->body);
            CHECK(j["error"]["reason"] == "device_failed");
            CHECK(j["error"]["message"] == "device query failed: bad[0m text");
            REQUIRE(h.audit_log.size() == 1);
            CHECK(h.audit_log[0].detail.find("bad") == std::string::npos); // device text never enters an audit row
        }
        DYNAMIC_SECTION(r.name << " device error text carries no control or direction characters") {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            store_live_answer(h, "echo", {"x\nerror|bad\x1b[0m \xe2\x80\xae" "text"}, 1);
            auto res = h.sink.Post(dex_echo_path(r), "");
            REQUIRE(res);
            REQUIRE(res->status == 502);
            CHECK(nlohmann::json::parse(res->body)["error"]["message"] ==
                  "device reported an error: bad[0m text");
        }
        DYNAMIC_SECTION(r.name << " a degraded plugin status with no output reads unavailable, a 200") {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            store_live_answer(h, "echo", {}, /*terminal_wire_status=*/4); // constrained, no output
            auto res = h.sink.Post(dex_echo_path(r), "");
            REQUIRE(res);
            CHECK(res->status == 200);
            const auto d = nlohmann::json::parse(res->body)["data"];
            CHECK(d["status"] == "unavailable");
            CHECK(d["plugin_result_status"] == "constrained");
            CHECK(dex_echo_count(h, r, "ok") == 1.0);
        }
        DYNAMIC_SECTION(r.name << " device error text cut inside a multi-byte character") {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            store_live_answer(h, "echo", {"error|" + std::string(199, 'a') + "\xc3\xa9\xc3\xa9"}, 1);
            auto res = h.sink.Post(dex_echo_path(r), "");
            REQUIRE(res);
            REQUIRE(res->status == 502);
            const auto j = nlohmann::json::parse(res->body, nullptr, /*allow_exceptions=*/false);
            REQUIRE_FALSE(j.is_discarded());
            // Cut at 200 bytes on a character boundary, never inside the two-byte letter.
            CHECK(j["error"]["message"].get<std::string>() ==
                  "device reported an error: " + std::string(199, 'a'));
        }
        DYNAMIC_SECTION(r.name << " valid schema, no row") {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            store_live_answer(h, "echo", {r.no_rows}, 1);
            auto res = h.sink.Post(dex_echo_path(r), "");
            REQUIRE(res);
            CHECK(res->status == 200);
            const auto d = nlohmann::json::parse(res->body)["data"];
            CHECK(d["status"] == "no_history");
            CHECK(d["device_error"].is_null());
            CHECK(dex_echo_count(h, r, "ok") == 1.0); // an answered read
            CHECK(dex_echo_count(h, r, "device_error") == 0.0);
        }
        DYNAMIC_SECTION(r.name << " output of the wrong shape") {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            store_live_answer(h, "echo", {"__schema__|bogus|columns\n1|2\n"}, 1);
            auto res = h.sink.Post(dex_echo_path(r), "");
            REQUIRE(res);
            CHECK(res->status == 502);
            const auto j = nlohmann::json::parse(res->body);
            CHECK(j["error"]["reason"] == "device_error");
            CHECK(j["error"]["message"] == "the device returned no usable live data");
            CHECK(dex_echo_count(h, r, "device_error") == 1.0);
            CHECK(dex_echo_count(h, r, "ok") == 0.0);
        }
        DYNAMIC_SECTION(r.name << " a finished answer with no output at all") {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            store_live_answer(h, "echo", {}, 1); // a terminal row, no output
            auto res = h.sink.Post(dex_echo_path(r), "");
            REQUIRE(res);
            CHECK(res->status == 502); // never no_history
            CHECK(nlohmann::json::parse(res->body)["error"]["reason"] == "device_error");
        }
        DYNAMIC_SECTION(r.name << " device-controlled bytes still render valid JSON") {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            const std::string bad = std::string(r.name) == "procperf"
                                        ? "__schema__|name|samples|instances_max|cpu_avg|cpu_max|ws_avg|"
                                          "ws_max|hours\nbad\xff\xfe.exe|1|1|1|1|1|1|1\n"
                                        : r.good;
            store_live_answer(h, "echo", {bad}, 1);
            auto res = h.sink.Post(dex_echo_path(r), "");
            REQUIRE(res);
            CHECK(res->status == 200);
            const auto j = nlohmann::json::parse(res->body, nullptr, /*allow_exceptions=*/false);
            CHECK_FALSE(j.is_discarded());
        }
    }
}

TEST_CASE("REST dex perf-live and procperf-live: refusals before any gate, and POST only",
          "[pg][rest][dex][device][live][perfread]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    for (const auto& r : dex_echo_reads()) {
        DYNAMIC_SECTION(r.name) {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            // The control byte and the over-long id are refused by the audit floor; the literal
            // `__all__` and a DEL byte by the one-device rule the MCP twins apply the same way.
            for (const std::string& id : {std::string("dev\nA"), std::string(257, 'a'),
                                          std::string("__all__"), std::string("dev\x7f" "A")}) {
                auto res = h.sink.Post(dex_echo_path(r, id), "");
                REQUIRE(res);
                CHECK(res->status == 400);
            }
            CHECK(h.last_scoped_agent_id.empty()); // the scoped gate was never asked
            CHECK(h.scoped_gate_log.empty());
            CHECK(h.live_dispatches == 0);
            CHECK(h.audit_log.empty());
            CHECK(dex_echo_count(h, r, "bad_device_id") == 4.0);
            CHECK(dex_echo_count(h, r, "internal") == 0.0);
            // POST only: the read dispatches a command, so a GET is not routed.
            CHECK(h.sink.Get(dex_echo_path(r)) == nullptr);
            CHECK(h.live_dispatches == 0);
        }
    }
}

TEST_CASE("REST dex perf-live and procperf-live: the scoped Read and Execute gates refuse before any "
          "slot, row or dispatch",
          "[pg][rest][dex][device][live][perfread][scope]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    struct Case {
        const char* name;
        std::function<void(RestGsHarness&)> arm;
    };
    const Case cases[] = {
        {"Execute denied, Read allowed", [](RestGsHarness& h) { h.deny_scoped_op = "Execute"; }},
        {"Read denied", [](RestGsHarness& h) { h.deny_scoped_op = "Read"; }},
        {"every grant denied", [](RestGsHarness& h) { h.grant_perms = false; }},
        {"a device outside the caller's scope", [](RestGsHarness& h) { h.deny_scoped_agent = "WS-1"; }},
    };
    for (const auto& r : dex_echo_reads())
        for (const auto& c : cases) {
            DYNAMIC_SECTION(r.name << ": " << c.name) {
                PgPool pool{{.conninfo = db.dsn(), .size = 4}};
                RestGsHarness h(true, true, true, true, &pool);
                c.arm(h);
                auto res = h.sink.Post(dex_echo_path(r), "");
                REQUIRE(res);
                CHECK(res->status == 403);
                CHECK(h.live_dispatches == 0);
                CHECK(h.audit_log.empty());
                CHECK(dex_echo_count(h, r, "gate_refused") == 1.0);
                CHECK(lease_returned(h));
            }
        }
}

TEST_CASE("REST dex perf-live and procperf-live: an unwired substrate is refused up front, nothing sent",
          "[pg][rest][dex][device][live][perfread]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    for (const auto& r : dex_echo_reads()) {
        DYNAMIC_SECTION(r.name << " no dispatch or response store") {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(/*live_deps=*/false, true, true, true, &pool);
            auto res = h.sink.Post(dex_echo_path(r), "");
            REQUIRE(res);
            CHECK(res->status == 503);
            CHECK(h.audit_log.empty());
            CHECK(dex_echo_count(h, r, "not_configured") == 1.0);
        }
        DYNAMIC_SECTION(r.name << " no Forensics plugin set") {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            QuickPoll quick;
            RestGsHarness h(true, true, true, true, &pool, true, nullptr, true, {},
                            /*wire_baseline_store_arg=*/true, /*closed_baseline_store_arg=*/false,
                            yuzu::server::detail::kTargetHeldOpenStreamsDefault,
                            /*wire_forensics_set=*/false);
            auto res = h.sink.Post(dex_echo_path(r), "");
            REQUIRE(res);
            CHECK(res->status == 503); // not the 504 the whole poll budget would end in
            CHECK(h.live_dispatches == 0);
            CHECK(dex_echo_count(h, r, "not_configured") == 1.0);
        }
        DYNAMIC_SECTION(r.name << " no scoped permission gate") {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, /*wire_scoped_perm=*/false, true, true, &pool);
            auto res = h.sink.Post(dex_echo_path(r), "");
            REQUIRE(res);
            CHECK(res->status == 500); // fail CLOSED, never widened to the global gate
            CHECK(h.live_dispatches == 0);
            CHECK(dex_echo_count(h, r, "not_configured") == 1.0);
        }
        DYNAMIC_SECTION(r.name << " no authenticator") {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool, true, nullptr, true,
                            std::vector<std::string>{}, true, false,
                            yuzu::server::detail::kTargetHeldOpenStreamsDefault, true, true, true,
                            /*wire_auth_fn_arg=*/false);
            auto res = h.sink.Post(dex_echo_path(r), "");
            REQUIRE(res);
            CHECK(res->status == 500);
            CHECK(h.live_dispatches == 0);
            CHECK(h.audit_log.empty());
            CHECK(dex_echo_count(h, r, "not_configured") == 1.0);
        }
    }
}

TEST_CASE("REST dex perf-live and procperf-live: a service-scoped token is refused 403 with one failure "
          "row, before the lease and the requested row, and the ceiling is never asked",
          "[pg][rest][dex][device][live][perfread][ceiling]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    for (const auto& r : dex_echo_reads()) {
        DYNAMIC_SECTION(r.name << " service-scoped") {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            h.session_token_scope_service = "A";
            auto res = h.sink.Post(dex_echo_path(r), "");
            REQUIRE(res);
            CHECK(res->status == 403);
            const auto j = nlohmann::json::parse(res->body);
            CHECK(j["error"]["reason"] == "service_scoped_refused");
            CHECK(j["error"]["retry_after_ms"].is_null());
            CHECK(res->body.find("\"permission\"") == std::string::npos); // no grant would admit it
            CHECK_FALSE(res->get_header_value("X-Correlation-Id").empty());
            CHECK(h.live_dispatches == 0);
            REQUIRE(h.audit_log.size() == 1);
            CHECK(h.audit_log[0].action == r.verb);
            CHECK(h.audit_log[0].result == "failure");
            CHECK(h.audit_log[0].target_id == "WS-1");
            CHECK(h.audit_log[0].detail.find("service_scoped_refused cid=") == 0);
            CHECK_FALSE(dex_echo_has_row(h, r, "requested"));
            CHECK(h.ceiling_calls.empty());
            CHECK(dex_echo_count(h, r, "gate_refused") == 1.0);
            CHECK(lease_returned(h));
        }
        DYNAMIC_SECTION(r.name << " service-scoped, refused before the lease even at a zero cap") {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool, true, nullptr, true,
                            std::vector<std::string>{}, true, false, /*live_global_cap=*/0);
            h.session_token_scope_service = "A";
            auto res = h.sink.Post(dex_echo_path(r), "");
            REQUIRE(res);
            CHECK(res->status == 403); // not a 429
            CHECK(nlohmann::json::parse(res->body)["error"]["reason"] == "service_scoped_refused");
        }
        DYNAMIC_SECTION(r.name << " a service-scoped token outside the device's scope is the plain 403") {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            h.session_token_scope_service = "A";
            h.deny_scoped_agent = "WS-1";
            auto res = h.sink.Post(dex_echo_path(r), "");
            REQUIRE(res);
            CHECK(res->status == 403);
            CHECK(h.audit_log.empty()); // the scoped gate came first: no service-scope row
        }
        DYNAMIC_SECTION(r.name << " control: the same session without a service scope is served") {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            store_live_answer(h, "echo", {r.good}, 1);
            auto res = h.sink.Post(dex_echo_path(r), "");
            REQUIRE(res);
            CHECK(res->status == 200);
            CHECK(h.live_dispatches == 1);
        }
    }
}

TEST_CASE("REST dex perf-live and procperf-live: an audit row that cannot persist is 503 + "
          "Sec-Audit-Failed, nothing dispatched, the lease returned",
          "[pg][rest][dex][device][live][perfread][audit]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    for (const auto& r : dex_echo_reads()) {
        DYNAMIC_SECTION(r.name << " refuses to persist") {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            h.audit_succeeds = false;
            auto res = h.sink.Post(dex_echo_path(r), "");
            REQUIRE(res);
            CHECK(res->status == 503);
            CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
            CHECK_FALSE(res->get_header_value("X-Correlation-Id").empty());
            CHECK(h.live_dispatches == 0);
            CHECK(dex_echo_count(h, r, "audit_failed") == 1.0);
            CHECK(lease_returned(h));
        }
        DYNAMIC_SECTION(r.name << " throws") {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            h.audit_throws = true;
            auto res = h.sink.Post(dex_echo_path(r), "");
            REQUIRE(res); // a 503, not an unhandled 500
            CHECK(res->status == 503);
            CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
            CHECK(h.live_dispatches == 0);
            CHECK(dex_echo_count(h, r, "audit_failed") == 1.0);
        }
    }
}

TEST_CASE("REST dex perf-live and procperf-live: a gate or the caller withdrawn inside the requested-row "
          "write dispatches nothing and leaves a failure row",
          "[pg][rest][dex][device][live][perfread][scope][7110]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    struct Withdrawal {
        const char* name;
        std::function<void(RestGsHarness&)> mutate; // runs INSIDE the `requested` audit write
        std::optional<int> status;
        const char* detail;
    };
    const std::vector<Withdrawal> withdrawals = {
        {"Execution:Execute withdrawn", [](RestGsHarness& h) { h.deny_scoped_op = "Execute"; }, 403,
         "permission_revoked"},
        {"GuaranteedState:Read withdrawn", [](RestGsHarness& h) { h.grant_perms = false; }, 403,
         "permission_revoked"},
        {"the session no longer resolves", [](RestGsHarness& h) { h.session_user.clear(); },
         std::nullopt, "caller_unresolved"},
    };
    for (const auto& r : dex_echo_reads())
        for (const auto& w : withdrawals) {
            DYNAMIC_SECTION(r.name << ": " << w.name) {
                PgPool pool{{.conninfo = db.dsn(), .size = 4}};
                RestGsHarness h(true, true, true, true, &pool);
                h.on_audit = [&](const std::string& result) {
                    if (result == "requested")
                        w.mutate(h);
                };
                auto res = h.sink.Post(dex_echo_path(r), "");
                REQUIRE(res);
                if (w.status)
                    CHECK(res->status == *w.status);
                CHECK(h.live_dispatches == 0);
                REQUIRE(h.audit_log.size() == 2);
                CHECK(h.audit_log[0].result == "requested");
                CHECK(h.audit_log[1].action == r.verb);
                CHECK(h.audit_log[1].result == "failure");
                CHECK(h.audit_log[1].detail.find(w.detail) == 0);
                REQUIRE(h.audit_principals.size() == 2);
                CHECK(h.audit_principals[0] == "alice");
                CHECK(h.audit_principals[1] == "alice"); // both rows name the original session
                CHECK(lease_returned(h));
            }
        }
}

TEST_CASE("REST dex perf-live and procperf-live: an unreadable gate at the re-decision is gate_unreadable, "
          "never permission_revoked; an unwired typed gate is the same; a lost failure row is flagged",
          "[pg][rest][dex][device][live][perfread][scope][7110]") {
    using yuzu::server::ScopedGateOutcome;
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    struct Case {
        const char* name;
        ScopedGateOutcome refusal;
        int status;
        const char* token;
    };
    const Case cases[] = {
        {"the gate could not evaluate", ScopedGateOutcome::Unavailable, 503, "gate_unreadable"},
        {"an RBAC read failed", ScopedGateOutcome::RbacReadDegraded, 503, "gate_unreadable"},
        {"a definitive denial", ScopedGateOutcome::Denied, 403, "permission_revoked"},
        {"the session lapsed", ScopedGateOutcome::Unauthenticated, 401, "caller_unresolved"},
    };
    for (const auto& r : dex_echo_reads()) {
        for (const auto& c : cases) {
            DYNAMIC_SECTION(r.name << ": " << c.name) {
                PgPool pool{{.conninfo = db.dsn(), .size = 4}};
                RestGsHarness h(true, true, true, true, &pool);
                h.on_audit = [&](const std::string& result) {
                    if (result == "requested")
                        h.typed_gate_refusal = c.refusal;
                };
                auto res = h.sink.Post(dex_echo_path(r), "");
                REQUIRE(res);
                CHECK(res->status == c.status);
                CHECK(h.live_dispatches == 0);
                REQUIRE(h.audit_log.size() == 2);
                CHECK(h.audit_log[1].result == "failure");
                CHECK(h.audit_log[1].detail.find(c.token) == 0);
                CHECK(dex_echo_count(h, r, c.token) == 1.0);
                CHECK(lease_returned(h));
            }
        }
        DYNAMIC_SECTION(r.name << " unwired typed gate") {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool, true, nullptr, true, {}, true, false,
                            yuzu::server::detail::kTargetHeldOpenStreamsDefault, true,
                            /*wire_typed_gate_arg=*/false);
            auto res = h.sink.Post(dex_echo_path(r), "");
            REQUIRE(res);
            CHECK(res->status == 503);
            const auto j = nlohmann::json::parse(res->body);
            CHECK(j["error"]["reason"] == "gate_unreadable");
            CHECK(j["error"]["retry_after_ms"] == 5000);
            CHECK(h.live_dispatches == 0);
            REQUIRE(h.audit_log.size() == 2);
            CHECK(h.audit_log[1].detail.find("gate_unreadable") == 0);
        }
        DYNAMIC_SECTION(r.name << " a lost failure row after a refusal is flagged") {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            h.on_audit = [&](const std::string& result) {
                if (result == "requested")
                    h.deny_scoped_op = "Execute";
                if (result == "failure")
                    h.audit_succeeds = false;
            };
            auto res = h.sink.Post(dex_echo_path(r), "");
            REQUIRE(res);
            CHECK(res->status == 403);
            CHECK(h.live_dispatches == 0);
            CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
        }
        for (const bool pinned : {false, true})
            DYNAMIC_SECTION(r.name
                            << " a credential that resolves to a different principal, pinned="
                            << pinned) {
                PgPool pool{{.conninfo = db.dsn(), .size = 4}};
                RestGsHarness h(true, true, true, true, &pool);
                h.pinned_auth = pinned;
                h.on_audit = [&](const std::string& result) {
                    if (result == "requested")
                        h.session_user = "evil\nx=y z";
                };
                auto res = h.sink.Post(dex_echo_path(r), "");
                REQUIRE(res);
                CHECK(res->status == 401);
                CHECK(h.live_dispatches == 0);
                REQUIRE(h.audit_log.size() == 2);
                CHECK(h.audit_log[1].detail.find("caller_unresolved now=evil_x_y_z") == 0);
                CHECK(h.audit_log[1].detail.find('\n') == std::string::npos);
                CHECK(h.audit_principals[1] == "alice");
            }
    }
}

TEST_CASE("REST dex perf-live and procperf-live: a chokepoint refusal is dispatch_denied, never an "
          "offline device; a zero-reach cause is named in the answer, the audit row and the metric",
          "[pg][rest][dex][device][live][perfread][7114]") {
    using R = yuzu::server::detail::DispatchDenialReason;
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    struct Denied {
        const char* name;
        R reason;
        int status;
        const char* token;
    };
    const Denied denials[] = {
        {"forbidden (the caller lacks Infrastructure:Read)", R::Forbidden, 403, "forbidden"},
        {"approval_required", R::ApprovalRequired, 403, "approval_required"},
        {"unclassified is a server fault", R::Unclassified, 500, "unclassified"},
    };
    struct Reach {
        const char* name;
        std::function<void(yuzu::server::ConfinedDispatchOutcome&)> shape;
        int status;
        const char* token;
        bool retryable;
    };
    const Reach reaches[] = {
        {"quarantined", [](auto& o) { o.denied_quarantined_count = 1; }, 409, "quarantined", false},
        {"plugin_not_found", [](auto& o) { o.unknown_plugin_count = 1; }, 422, "plugin_not_found", false},
        {"kill_switched_os", [](auto& o) { o.kill_switched_os_count = 1; }, 403, "kill_switched_os", false},
        {"containment_unreadable", [](auto& o) { o.containment_unreadable = true; }, 503,
         "containment_unreadable", true},
        {"route_unreadable", [](auto& o) { o.route_unreadable = true; }, 503, "route_unreadable", true},
        {"os_gate_unreadable", [](auto& o) { o.os_gate_unreadable = true; }, 503, "os_gate_unreadable", true},
        {"no_targets", [](auto& o) { o.intended_count = 0; }, 422, "no_targets", false},
        {"target_resolution_failed", [](auto& o) { o.resolution_failed = true; }, 503,
         "target_resolution_failed", true},
        {"offline: nothing reached and no cause", [](auto&) {}, 503, "no_agents_reached", true},
    };
    for (const auto& r : dex_echo_reads()) {
        for (const auto& d : denials) {
            DYNAMIC_SECTION(r.name << ": " << d.name) {
                PgPool pool{{.conninfo = db.dsn(), .size = 4}};
                RestGsHarness h(true, true, true, true, &pool);
                h.live_denied = yuzu::server::detail::DispatchDenial{
                    d.reason, "Infrastructure", yuzu::server::authz::Operation::Read};
                auto res = h.sink.Post(dex_echo_path(r), "");
                REQUIRE(res);
                CHECK(res->status == d.status);
                const auto j = nlohmann::json::parse(res->body);
                CHECK(j["error"]["message"] == std::string("dispatch denied: reason=") + d.token);
                CHECK(j["error"]["reason"] == d.token);
                CHECK(res->body.find("offline") == std::string::npos);
                CHECK(h.live_dispatches == 1);
                REQUIRE(h.audit_log.size() == 2);
                CHECK(h.audit_log[1].result == "failure");
                CHECK(h.audit_log[1].detail.find(std::string("dispatch_denied reason=") + d.token) == 0);
                CHECK(dex_echo_count(h, r, "dispatch_denied") == 1.0);
            }
        }
        for (const auto& z : reaches) {
            DYNAMIC_SECTION(r.name << ": " << z.name) {
                PgPool pool{{.conninfo = db.dsn(), .size = 4}};
                RestGsHarness h(true, true, true, true, &pool);
                h.live_zero_reach = z.shape;
                auto res = h.sink.Post(dex_echo_path(r), "");
                REQUIRE(res);
                CHECK(res->status == z.status);
                const auto j = nlohmann::json::parse(res->body);
                CHECK(j["error"]["reason"] == z.token);
                if (z.retryable)
                    CHECK(j["error"]["retry_after_ms"].get<int>() == 5000);
                else
                    CHECK(j["error"]["retry_after_ms"].is_null());
                REQUIRE(h.audit_log.size() == 2);
                CHECK(h.audit_log[1].result == "failure");
                CHECK(h.audit_log[1].detail.find(std::string("reason=") + z.token + " cid=") == 0);
                CHECK(dex_echo_count(h, r,
                                     std::string_view(z.token) == "no_agents_reached" ? "unavailable"
                                                                                       : z.token) == 1.0);
                CHECK(lease_returned(h));
            }
        }
    }
}

TEST_CASE("REST dex perf-live and procperf-live: each held-open cap answers 429 with its reject reason, "
          "no dispatch, no audit row; a draining server refuses as shutting_down",
          "[pg][rest][dex][device][live][perfread][stream]") {
    using yuzu::server::detail::SseSurface;
    using yuzu::server::detail::StreamBudget;
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    struct Case {
        const char* name;
        const char* reason;
        const char* outcome;
    };
    const Case cases[] = {
        {"per principal", "per_principal_stream_cap", "over_budget_principal"},
        {"across principals", "surface_stream_cap", "over_budget_surface"},
        {"server-wide", "global_stream_cap", "over_budget_global"},
    };
    for (const auto& r : dex_echo_reads()) {
        for (const auto& c : cases) {
            DYNAMIC_SECTION(r.name << ": " << c.name) {
                PgPool pool{{.conninfo = db.dsn(), .size = 4}};
                const bool global = std::string_view(c.reason) == "global_stream_cap";
                RestGsHarness h(true, true, true, true, &pool, true, nullptr, true, {}, true, false,
                                global ? std::size_t{0}
                                       : yuzu::server::detail::kTargetHeldOpenStreamsDefault);
                std::vector<StreamBudget::Lease> held;
                if (std::string_view(c.reason) == "per_principal_stream_cap") {
                    for (std::size_t i = 0; i < yuzu::server::detail::kPerPrincipalLiveRead; ++i)
                        held.push_back(
                            h.live_budget.try_acquire(SseSurface::kLiveRead, h.session_user, 0).lease);
                } else if (std::string_view(c.reason) == "surface_stream_cap") {
                    for (std::size_t i = 0; i < yuzu::server::detail::kLiveReadSurfaceCap; ++i)
                        held.push_back(h.live_budget
                                           .try_acquire(SseSurface::kLiveRead,
                                                        "other-" + std::to_string(i), 0)
                                           .lease);
                }
                for (const auto& l : held)
                    REQUIRE(static_cast<bool>(l));
                auto res = h.sink.Post(dex_echo_path(r), "");
                REQUIRE(res);
                CHECK(res->status == 429);
                CHECK(res->get_header_value("Retry-After") == "2");
                const auto j = nlohmann::json::parse(res->body);
                CHECK(j["error"]["retry_after_ms"] == 2000);
                CHECK(j["error"]["reason"] == c.reason);
                CHECK(h.live_dispatches == 0);
                CHECK(h.audit_log.empty());
                CHECK(dex_echo_count(h, r, c.outcome) == 1.0);
                CHECK(h.live_budget.active_for_surface(SseSurface::kLiveRead) == held.size());
            }
        }
        DYNAMIC_SECTION(r.name << ": draining") {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            h.live_draining = true;
            auto res = h.sink.Post(dex_echo_path(r), "");
            REQUIRE(res);
            CHECK(res->status == 503);
            const auto j = nlohmann::json::parse(res->body);
            CHECK(j["error"]["reason"] == "shutting_down");
            CHECK(j["error"]["retry_after_ms"].is_null());
            CHECK_FALSE(res->has_header("Retry-After"));
            CHECK(h.live_dispatches == 0);
            CHECK(h.audit_log.empty());
            CHECK(dex_echo_count(h, r, "shutting_down") == 1.0);
            CHECK(dex_echo_count(h, r, "over_budget_global") == 0.0);
        }
        DYNAMIC_SECTION(r.name << ": a read abandoned when the budget closes") {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            h.live_budget.begin_closing();
            auto res = h.sink.Post(dex_echo_path(r), "");
            REQUIRE(res);
            CHECK(res->status == 503);
            CHECK(nlohmann::json::parse(res->body)["error"]["reason"] == "shutting_down");
            CHECK(h.live_dispatches == 1); // the command may have been sent: the remediation says so
            REQUIRE(h.audit_log.size() == 1);
            CHECK(lease_returned(h));
        }
        DYNAMIC_SECTION(r.name << ": the lease is held through the dispatch and the gauge reads 1") {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            double gauge_during = -1;
            h.on_audit = [&](const std::string& result) {
                if (result == "requested")
                    gauge_during = h.metrics.gauge("yuzu_server_live_in_flight").value();
            };
            store_live_answer(h, "echo", {r.good}, 1);
            auto res = h.sink.Post(dex_echo_path(r), "");
            REQUIRE(res);
            CHECK(res->status == 200);
            CHECK(gauge_during == 1.0);
            CHECK(lease_returned(h));
        }
    }
}

TEST_CASE("REST dex perf-live and procperf-live: the poll's outcomes are 502 / 503 / 504 with a closed "
          "reason, a hint where a retry can help, and the lease back",
          "[pg][rest][dex][device][live][perfread][poll]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    for (const auto& r : dex_echo_reads()) {
        DYNAMIC_SECTION(r.name << " terminal failure wins over a partial row") {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            StoredResponse part;
            part.instruction_id = "echo-live";
            part.agent_id = "WS-1";
            part.status = 0;
            part.output = r.good;
            h.resp_store->store(part);
            StoredResponse fail;
            fail.instruction_id = "echo-live";
            fail.agent_id = "WS-1";
            fail.status = kStatusFailure;
            fail.error_detail = "agent aborted";
            h.resp_store->store(fail);
            auto res = h.sink.Post(dex_echo_path(r), "");
            REQUIRE(res);
            CHECK(res->status == 502);
            const auto j = nlohmann::json::parse(res->body);
            CHECK(j["error"]["message"] == "device query failed: agent aborted");
            CHECK(j["error"]["reason"] == "device_failed");
            CHECK(res->body.find("chrome.exe") == std::string::npos);
            CHECK(dex_echo_count(h, r, "device_failed") == 1.0);
            CHECK(lease_returned(h));
        }
        DYNAMIC_SECTION(r.name << " output with no terminal row is incomplete and never returned") {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            QuickPoll quick;
            RestGsHarness h(true, true, true, true, &pool);
            StoredResponse part;
            part.instruction_id = "echo-live";
            part.agent_id = "WS-1";
            part.status = 0;
            part.output = std::string(r.good) + "PARTIAL_MARKER";
            h.resp_store->store(part);
            auto res = h.sink.Post(dex_echo_path(r), "");
            REQUIRE(res);
            CHECK(res->status == 504);
            const auto j = nlohmann::json::parse(res->body);
            CHECK(j["error"]["reason"] == "incomplete");
            CHECK(j["error"]["retry_after_ms"].get<std::int64_t>() ==
                  yuzu::server::mcp::kLiveReadIncompleteRetryMs);
            CHECK(res->body.find("PARTIAL_MARKER") == std::string::npos);
            CHECK(dex_echo_count(h, r, "incomplete") == 1.0);
            CHECK(lease_returned(h));
        }
        DYNAMIC_SECTION(r.name << " no row at all is a timeout with the quick hint") {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            QuickPoll quick;
            RestGsHarness h(true, true, true, true, &pool);
            auto res = h.sink.Post(dex_echo_path(r), "");
            REQUIRE(res);
            CHECK(res->status == 504);
            const auto j = nlohmann::json::parse(res->body);
            CHECK(j["error"]["reason"] == "timeout");
            CHECK(j["error"]["retry_after_ms"].get<std::int64_t>() ==
                  yuzu::server::mcp::kMcpLiveReadDeviceTimeoutRetryMs);
            CHECK(dex_echo_count(h, r, "timeout") == 1.0);
            CHECK(lease_returned(h));
        }
        DYNAMIC_SECTION(r.name << " a degraded response store is a retryable 503, not a timeout") {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            QuickPoll quick;
            RestGsHarness h(true, true, true, true, &pool);
            yuzu::test::SqlFault fault(pool,
                                       "ALTER TABLE response_store.responses RENAME TO responses_gone",
                                       "ALTER TABLE response_store.responses_gone RENAME TO responses");
            fault.arm();
            auto res = h.sink.Post(dex_echo_path(r), "");
            fault.repair();
            REQUIRE(res);
            CHECK(res->status == 503);
            const auto j = nlohmann::json::parse(res->body);
            CHECK(j["error"]["reason"] == "store_degraded");
            CHECK(j["error"]["retry_after_ms"].get<std::int64_t>() ==
                  yuzu::server::mcp::kMcpStoreFaultShortRetryMs);
            CHECK(dex_echo_count(h, r, "store_degraded") == 1.0);
            CHECK(lease_returned(h));
        }
        DYNAMIC_SECTION(r.name << " output past the 4 MiB cap is refused, never cut") {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            {
                yuzu::server::pg::PgConn conn{PQconnectdb(db.dsn().c_str())};
                REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
                yuzu::server::pg::PgResult ins = yuzu::server::pg::exec_params(
                    conn.get(),
                    "INSERT INTO response_store.responses (instruction_id, agent_id, timestamp, "
                    "status, output) VALUES ($1,$2,$3::bigint,$4::integer,$5)",
                    std::vector<std::string>{"echo-live", "WS-1", "1700000000",
                                             std::to_string(kStatusSuccess),
                                             std::string(5 * 1024 * 1024, 'x')});
                REQUIRE(ins.status() == PGRES_COMMAND_OK);
            }
            auto res = h.sink.Post(dex_echo_path(r), "");
            REQUIRE(res);
            CHECK(res->status == 502);
            const auto j = nlohmann::json::parse(res->body);
            CHECK(j["error"]["reason"] == "output_too_large");
            CHECK(dex_echo_count(h, r, "output_too_large") == 1.0);
            CHECK(lease_returned(h));
        }
        DYNAMIC_SECTION(r.name << " another device's rows under the same command are never read") {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            QuickPoll quick;
            RestGsHarness h(true, true, true, true, &pool);
            StoredResponse other;
            other.instruction_id = "echo-live";
            other.agent_id = "WS-OTHER";
            other.status = 1;
            other.output = r.good;
            h.resp_store->store(other);
            auto res = h.sink.Post(dex_echo_path(r), "");
            REQUIRE(res);
            CHECK(res->status == 504); // WS-1 never answered
            CHECK(res->body.find("chrome.exe") == std::string::npos);
        }
        DYNAMIC_SECTION(r.name << " output spread over several rows is read whole, in order") {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            const std::string whole = r.good;
            const auto cut = whole.find('\n', whole.find('\n') + 1) + 1; // schema + first data row
            store_live_answer(h, "echo", {whole.substr(0, cut), whole.substr(cut)}, 1);
            auto res = h.sink.Post(dex_echo_path(r), "");
            REQUIRE(res);
            CHECK(res->status == 200);
            const auto d = nlohmann::json::parse(res->body)["data"];
            CHECK(d["status"] == "ok");
            CHECK(d["count"].get<std::size_t>() == r.row_count);
        }
        DYNAMIC_SECTION(r.name << " an exception out of the dispatch is a 500 with one failure row, "
                                  "counted internal, and everything is released") {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            h.live_zero_reach = [](yuzu::server::ConfinedDispatchOutcome&) {
                throw std::runtime_error("dispatch failed (test)");
            };
            auto res = h.sink.Post(dex_echo_path(r), "");
            REQUIRE(res); // answered, not an unhandled throw
            CHECK(res->status == 500);
            const auto j = nlohmann::json::parse(res->body);
            CHECK(j["error"]["reason"] == "internal");
            CHECK(j["error"]["message"] == "device read failed");
            CHECK(j["error"]["retry_after_ms"].is_null()); // whether anything was sent is not known
            CHECK_FALSE(res->get_header_value("X-Correlation-Id").empty());
            CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
            REQUIRE(h.audit_log.size() == 2); // the requested row, then exactly one failure row
            CHECK(h.audit_log[0].result == "requested");
            CHECK(h.audit_log[1].action == r.verb);
            CHECK(h.audit_log[1].result == "failure");
            CHECK(h.audit_log[1].target_id == "WS-1");
            CHECK(h.audit_log[1].detail.find("reason=exception cid=") == 0);
            CHECK(dex_echo_count(h, r, "internal") == 1.0);
            CHECK(dex_echo_count(h, r, "ok") == 0.0);
            CHECK(lease_returned(h));
            CHECK(h.metrics.gauge("yuzu_server_live_in_flight").value() == 0.0);
        }
        DYNAMIC_SECTION(r.name << " a lost failure row after an exception is flagged on the answer") {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            h.live_zero_reach = [](yuzu::server::ConfinedDispatchOutcome&) {
                throw std::runtime_error("dispatch failed (test)");
            };
            h.on_audit = [&](const std::string& result) {
                if (result == "failure")
                    h.audit_succeeds = false;
            };
            auto res = h.sink.Post(dex_echo_path(r), "");
            REQUIRE(res);
            CHECK(res->status == 500);
            CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
        }
    }
}

TEST_CASE("REST dex perf-live and procperf-live: a non-admin caller is dispatched as itself, never as an "
          "administrator and never with approval provenance",
          "[pg][rest][dex][device][live][perfread]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    for (const auto& r : dex_echo_reads()) {
        DYNAMIC_SECTION(r.name) {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            h.session_role = auth::Role::user;
            h.exec_visible_override = std::unordered_set<std::string>{"WS-1"};
            store_live_answer(h, "echo", {r.good}, 1);
            auto res = h.sink.Post(dex_echo_path(r), "");
            REQUIRE(res);
            CHECK(res->status == 200);
            REQUIRE(h.live_calls.size() == 1);
            CHECK(h.live_calls[0].principal == "alice");
            CHECK_FALSE(h.live_calls[0].principal_is_admin);
            CHECK(h.live_calls[0].provenance == yuzu::server::ApprovalProvenance::None);
            REQUIRE(h.live_calls[0].exec_visible.has_value());
            CHECK(h.live_calls[0].exec_visible->count("WS-1") == 1);
            CHECK(h.live_calls[0].ids == std::vector<std::string>{"WS-1"});
        }
        DYNAMIC_SECTION(r.name << " control: an administrator session is dispatched as one") {
            PgPool pool{{.conninfo = db.dsn(), .size = 4}};
            RestGsHarness h(true, true, true, true, &pool);
            store_live_answer(h, "echo", {r.good}, 1);
            auto res = h.sink.Post(dex_echo_path(r), "");
            REQUIRE(res);
            REQUIRE(h.live_calls.size() == 1);
            CHECK(h.live_calls[0].principal_is_admin);
            CHECK(h.live_calls[0].provenance == yuzu::server::ApprovalProvenance::None);
        }
    }
}

TEST_CASE("the echo/sql pair both device reads dispatch is classified Infrastructure Read with no gate, no "
          "stored-row tier, and the real chokepoint refuses a caller without that grant",
          "[rest][dex][device][live][perfread][capability]") {
    using yuzu::server::DispatchCaller;
    using yuzu::server::detail::DispatchDenialReason;
    using yuzu::server::ExecuteGate;
    using yuzu::server::StoredRowTier;
    const auto& registry = yuzu::test::real_capability_registry();
    const auto row = registry.classify("echo", "sql");
    REQUIRE(row.has_value());
    CHECK(row->securable == "Infrastructure");
    CHECK(row->operation == yuzu::server::authz::Operation::Read);
    CHECK(row->execute_gate == ExecuteGate::None);
    CHECK(row->stored_rows == StoredRowTier::Ordinary); // not in the Forensics read tier
    CHECK_FALSE(row->system_reserved);

    DispatchCaller caller{.principal = "alice", .principal_role = "operator"};
    std::vector<std::string> asked;
    SECTION("a caller without Infrastructure:Read is refused Forbidden under that securable") {
        const auto refused = yuzu::server::detail::classify_and_authorize_dispatch(
            registry, caller, "echo", "sql",
            [&](std::string_view principal, std::string_view securable, yuzu::server::authz::Operation op) {
                asked.push_back(std::string(principal) + ":" + std::string(securable) + ":" +
                                (op == yuzu::server::authz::Operation::Read ? "Read" : "other"));
                return false;
            },
            nullptr);
        REQUIRE_FALSE(refused.has_value());
        CHECK(refused.error().reason == DispatchDenialReason::Forbidden);
        CHECK(refused.error().securable == "Infrastructure");
        CHECK(asked == std::vector<std::string>{"alice:Infrastructure:Read"});
    }
    SECTION("a caller holding it is admitted with no approval step") {
        const auto admitted = yuzu::server::detail::classify_and_authorize_dispatch(
            registry, caller, "echo", "sql",
            [](std::string_view, std::string_view securable, yuzu::server::authz::Operation) {
                return securable == "Infrastructure";
            },
            nullptr);
        REQUIRE(admitted.has_value());
        CHECK(admitted->execute_gate == ExecuteGate::None);
    }
}

TEST_CASE("REST dex perf-live and procperf-live: every {surface, read, outcome} series exists at 0 from "
          "registration, and the live kind counter is untouched",
          "[pg][rest][dex][device][live][perfread][metrics]") {
    RestGsHarness h;
    const std::string text = h.metrics.serialize();
    const auto count_series = [&](const std::string& name) {
        std::size_t n = 0;
        for (std::size_t at = text.find("\n" + name + "{"); at != std::string::npos;
             at = text.find("\n" + name + "{", at + 1))
            ++n;
        return n;
    };
    constexpr std::size_t kExpected = yuzu::server::live::kAllLiveSurfaces.size() *
                                      yuzu::server::live::kAllDexEchoReads.size() *
                                      yuzu::server::live::kAllLiveOutcomes.size();
    static_assert(kExpected == 2 * 2 * 34, "the closed set the docs state");
    CHECK(count_series("yuzu_server_dex_device_read_requests_total") == kExpected);
    for (const auto surface : yuzu::server::live::kAllLiveSurfaces)
        for (const auto read : yuzu::server::live::kAllDexEchoReads)
            for (const auto o : yuzu::server::live::kAllLiveOutcomes) {
                const std::string line =
                    std::string("yuzu_server_dex_device_read_requests_total{surface=\"") +
                    std::string(yuzu::server::live::to_token(surface)) + "\",read=\"" +
                    std::string(read) + "\",outcome=\"" +
                    std::string(yuzu::server::live::to_token(o)) + "\"} 0\n";
                INFO(line);
                CHECK(text.find(line) != std::string::npos);
            }
    // The 22-kind counter keeps its own series count and gains no dex label.
    CHECK(count_series("yuzu_server_live_requests_total") ==
          yuzu::server::live::kAllLiveSurfaces.size() * yuzu::server::live::kAllKindLabels.size() *
              yuzu::server::live::kAllLiveOutcomes.size());
    CHECK(text.find("kind=\"perf\"") == std::string::npos);
    CHECK(text.find("kind=\"procperf\"") == std::string::npos);
}

// ═════════════════════════════════════════════════════════════════════════
// Guardian Baseline reads
// (GET /api/v1/guaranteed-state/baselines and .../baselines/{baseline_id})
// The real-gate authz cases (a group-confined caller, a real service-scoped token, RBAC off)
// live in test_rest_guardian_baselines_real_gate_authz.cpp; this harness stands a stub gate.
// ═════════════════════════════════════════════════════════════════════════

namespace {

constexpr const char* kBlSpecMarker = "BL-SPEC-MARKER";
constexpr const char* kBlEventMarker = "BL-EVENT-MARKER";

// A deployed Baseline whose live members have drifted from its snapshot, an assignment, and a
// raw census over two members. Returns the baseline id.
std::string seed_drift_baseline(RestGsHarness& h) {
    h.seed_rule("bl-r1", "guard-one", true,
                std::string(R"({"spark":{"type":"registry-change","params":{"hive":"HKLM"}},)") +
                    R"("assertion":{"type":"registry-value-equals","params":{"value_name":"Start",)" +
                    R"("expected":")" + kBlSpecMarker + R"("}},"remediation":{"type":"alert-only"}})");
    h.seed_rule("bl-r2", "guard-two");
    // Snapshot = {bl-r1}; live members = {bl-r1, bl-r2}: drifted.
    const auto bid = h.seed_deployed_baseline("Drifted Baseline", {"bl-r1"});
    REQUIRE(h.baseline_store->set_members(bid, {"bl-r1", "bl-r2"}).has_value());
    REQUIRE(h.baseline_store
                ->set_assignment(bid, {{"g-prod", kAssignInclude}, {"g-jump", kAssignExclude}})
                .has_value());
    h.seed_status("bl-e1", "WS-1", "bl-r1", "drift.detected", "2026-06-20T10:00:00Z");
    h.seed_status("bl-e2", "WS-2", "bl-r1", "guard.compliant", "2026-06-20T10:00:00Z");
    h.seed_status("bl-e3", "WS-1", "bl-r2", "guard.unhealthy", "2026-06-20T10:00:00Z");
    // An event whose text must never reach a Baseline read.
    GuaranteedStateEventRow e;
    e.event_id = "bl-ev";
    e.rule_id = "bl-r1";
    e.agent_id = "WS-3";
    e.event_type = "guard.compliant";
    e.severity = "info";
    e.detail_json = std::string("{\"note\":\"") + kBlEventMarker + "\"}";
    e.timestamp = "2026-06-21T10:00:00Z";
    e.agent_ns = yuzu::test::iso8601_to_ns(e.timestamp);
    REQUIRE(h.store->insert_event(e).has_value());
    return bid;
}

} // namespace

TEST_CASE("REST gs.baselines: the list returns configuration rows with the drift flag and group "
          "counts, and writes no audit row",
          "[pg][rest][guaranteed_state][baselines]") {
    RestGsHarness h;
    const auto drifted = seed_drift_baseline(h);
    Baseline draft;
    draft.name = "A Draft Baseline";
    REQUIRE(h.baseline_store->create_baseline(draft).has_value());

    auto res = h.sink.Get("/api/v1/guaranteed-state/baselines");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    REQUIRE(j["data"].is_array());
    REQUIRE(j["data"].size() == 2);
    // Ordered by name.
    CHECK(j["data"][0]["name"] == "A Draft Baseline");
    CHECK(j["data"][0]["lifecycle"] == "draft");
    CHECK(j["data"][0]["drifted"] == false);
    CHECK(j["data"][0]["member_count"] == 0);
    CHECK(j["data"][1]["baseline_id"] == drifted);
    CHECK(j["data"][1]["lifecycle"] == "deployed");
    CHECK(j["data"][1]["drifted"] == true);
    CHECK(j["data"][1]["snapshot_state"] == "ok");
    CHECK(j["data"][0]["snapshot_state"] == "none");
    CHECK(j["data"][1]["member_count"] == 2);
    CHECK(j["data"][1]["include_group_count"] == 1);
    CHECK(j["data"][1]["exclude_group_count"] == 1);
    CHECK(j["pagination"]["total"] == 2);
    CHECK(j["pagination"]["page_size"] == 2);
    CHECK(j["pagination"]["truncated"] == false);
    CHECK(j["meta"]["api_version"] == "v1");
    // Configuration only: no census, no rule spec, no event text.
    for (const char* leak : {"census", kBlSpecMarker, kBlEventMarker, "spec_json", "WS-1"})
        CHECK(res->body.find(leak) == std::string::npos);
    CHECK(h.audit_log.empty());
}

TEST_CASE("REST gs.baselines: an empty catalogue is a 200 with an empty list",
          "[pg][rest][guaranteed_state][baselines]") {
    RestGsHarness h;
    auto res = h.sink.Get("/api/v1/guaranteed-state/baselines");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    REQUIRE(j["data"].is_array());
    CHECK(j["data"].empty());
    CHECK(j["pagination"]["total"] == 0);
    CHECK(j["pagination"]["truncated"] == false);
}

TEST_CASE("REST gs.baselines: a list cut at the cap reports the true total and truncated",
          "[pg][rest][guaranteed_state][baselines]") {
    auto seam_api = std::make_shared<yuzu::server::test::FnGuardianApi>(
        yuzu::server::test::FnGuardianApi::ListRulesFn{},
        yuzu::server::test::FnGuardianApi::GetRuleFn{},
        yuzu::server::test::FnGuardianApi::StatusFn{},
        yuzu::server::test::FnGuardianApi::AgentStatusFn{},
        yuzu::server::test::FnGuardianApi::RuleStatusFn{},
        yuzu::server::test::FnGuardianApi::DeviceGuardsFn{},
        yuzu::server::test::FnGuardianApi::DeviceComplianceFn{},
        yuzu::server::test::FnGuardianApi::ListEventsFn{},
        []() -> std::expected<yuzu::server::BaselineList, std::string> {
            yuzu::server::BaselineList l;
            for (int i = 0; i < 3; ++i) {
                yuzu::server::BaselineSummary s;
                s.baseline_id = "00000000000" + std::to_string(i);
                s.name = "seam-" + std::to_string(i);
                l.items.push_back(s);
            }
            l.total = 501;
            l.truncated = true;
            return l;
        });
    RestGsHarness h(true, true, true, true, nullptr, true, seam_api);
    auto res = h.sink.Get("/api/v1/guaranteed-state/baselines");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["data"].size() == 3);
    CHECK(j["pagination"]["total"] == 501);
    CHECK(j["pagination"]["page_size"] == 3);
    CHECK(j["pagination"]["truncated"] == true);
    CHECK(j["data"][0]["name"] == "seam-0");
}

TEST_CASE("REST gs.baselines: a degraded list read is a retryable 503, never an empty list",
          "[pg][rest][guaranteed_state][baselines]") {
    // The double's list is unwired, which it reports as a degrade.
    auto seam_api = std::make_shared<yuzu::server::test::FnGuardianApi>();
    RestGsHarness h(true, true, true, true, nullptr, true, seam_api);
    auto res = h.sink.Get("/api/v1/guaranteed-state/baselines");
    REQUIRE(res);
    CHECK(res->status == 503);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["retry_after_ms"] == 5000);
    CHECK_FALSE(j.contains("data"));
    CHECK(res->body.find("FnGuardianApi") == std::string::npos); // the internal error text
}

TEST_CASE("REST gs.baselines: a real store fault under the list is a 503",
          "[pg][rest][guaranteed_state][baselines]") {
    RestGsHarness h;
    seed_drift_baseline(h);
    yuzu::server::pg::PgConn conn{PQconnectdb(h.bl_db_pg->dsn().c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    yuzu::server::pg::PgResult drop{PQexec(conn.get(), "DROP SCHEMA baseline_store CASCADE")};
    REQUIRE(drop.ok());
    auto res = h.sink.Get("/api/v1/guaranteed-state/baselines");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK_FALSE(nlohmann::json::parse(res->body).contains("data"));
    auto detail_res = h.sink.Get("/api/v1/guaranteed-state/baselines/abcdefabcdef");
    REQUIRE(detail_res);
    CHECK(detail_res->status == 503); // a degrade is never a 404
    CHECK(h.audit_log.empty());
}

TEST_CASE("REST gs.baselines/{id}: the detail carries the live members, the enforced snapshot, "
          "the drift flag, the assignment and a raw per-member census",
          "[pg][rest][guaranteed_state][baselines]") {
    RestGsHarness h;
    const auto bid = seed_drift_baseline(h);

    auto res = h.sink.Get("/api/v1/guaranteed-state/baselines/" + bid);
    REQUIRE(res);
    CHECK(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    const auto& d = j["data"];
    CHECK(d["baseline_id"] == bid);
    CHECK(d["name"] == "Drifted Baseline");
    CHECK(d["lifecycle"] == "deployed");
    CHECK(d["drifted"] == true);
    CHECK(d["member_count"] == 2);
    CHECK(d["census_basis"] == "raw");
    CHECK(d["census_member_set"] == "live");
    CHECK(d["deployed_snapshot_members"] == nlohmann::json::array({"bl-r1"}));
    CHECK(d["assignment"]["include_groups"] == nlohmann::json::array({"g-prod"}));
    CHECK(d["assignment"]["exclude_groups"] == nlohmann::json::array({"g-jump"}));
    REQUIRE(d["members"].size() == 2);
    CHECK(d["members"][0]["rule_id"] == "bl-r1");
    CHECK(d["members"][0]["name"] == "guard-one");
    CHECK(d["members"][0]["rule_resolved"] == true);
    CHECK(d["members"][0]["census"]["compliant"] == 2); // WS-2 and WS-3 reported compliant
    CHECK(d["members"][0]["census"]["drifted"] == 1);
    CHECK(d["members"][0]["census"]["total"] == 3);
    CHECK(d["members"][1]["rule_id"] == "bl-r2");
    CHECK(d["members"][1]["census"]["errored"] == 1);
    CHECK(d["census"]["total"] == 4);
    CHECK(d["census"]["compliant"] == 2);
    CHECK(d["census"]["drifted"] == 1);
    CHECK(d["census"]["errored"] == 1);
    // No rule definition and no event text.
    for (const char* leak : {kBlSpecMarker, kBlEventMarker, "spec_json", "yaml_source",
                             "detail_json"})
        CHECK(res->body.find(leak) == std::string::npos);
    // The device ids behind the census are not named.
    CHECK(res->body.find("WS-1") == std::string::npos);

    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == "guaranteed_state.baseline.view");
    CHECK(h.audit_log[0].result == "success");
    CHECK(h.audit_log[0].target_type == "GuaranteedState");
    CHECK(h.audit_log[0].target_id == bid);
}

TEST_CASE("REST gs.baselines/{id}: a deployed Baseline in sync with its snapshot is not drifted",
          "[pg][rest][guaranteed_state][baselines]") {
    RestGsHarness h;
    h.seed_rule("bl-r1", "guard-one");
    h.seed_rule("bl-r2", "guard-two");
    const auto bid = h.seed_deployed_baseline("In Sync Baseline", {"bl-r1", "bl-r2"});

    auto res = h.sink.Get("/api/v1/guaranteed-state/baselines/" + bid);
    REQUIRE(res);
    REQUIRE(res->status == 200);
    const auto d = nlohmann::json::parse(res->body)["data"];
    CHECK(d["lifecycle"] == "deployed");
    CHECK(d["drifted"] == false);
    CHECK(d["snapshot_state"] == "ok");
    CHECK(d["deployed_snapshot_members"] == nlohmann::json::array({"bl-r1", "bl-r2"}));
    CHECK(d["members"].size() == 2);
    CHECK(d["member_count"] == 2);
}

TEST_CASE("REST gs.baselines/{id}: a draft Baseline has an empty snapshot, snapshot_state none and "
          "an empty assignment",
          "[pg][rest][guaranteed_state][baselines]") {
    RestGsHarness h;
    h.seed_rule("bl-r1", "guard-one");
    Baseline draft;
    draft.name = "Draft Baseline";
    auto bid = h.baseline_store->create_baseline(draft);
    REQUIRE(bid.has_value());
    REQUIRE(h.baseline_store->set_members(*bid, {"bl-r1"}).has_value());

    auto res = h.sink.Get("/api/v1/guaranteed-state/baselines/" + *bid);
    REQUIRE(res);
    REQUIRE(res->status == 200);
    const auto d = nlohmann::json::parse(res->body)["data"];
    CHECK(d["lifecycle"] == "draft");
    CHECK(d["drifted"] == false);
    CHECK(d["snapshot_state"] == "none");
    CHECK(d["deployed_snapshot_members"] == nlohmann::json::array());
    CHECK(d["assignment"]["include_groups"] == nlohmann::json::array());
    CHECK(d["assignment"]["exclude_groups"] == nlohmann::json::array());
    CHECK(d["members"].size() == 1);
}

TEST_CASE("REST gs.baselines/{id}: an unreadable deployed snapshot is drifted with snapshot_state "
          "unreadable, never a quiet in-sync empty",
          "[pg][rest][guaranteed_state][baselines]") {
    RestGsHarness h;
    h.seed_rule("bl-r1", "guard-one");
    const auto bid = h.seed_deployed_baseline("Unreadable Baseline", {"bl-r1"});
    // Empty snapshot text is unreadable too: enforcement reads it as zero guards.
    for (const char* bad : {"this is not json", ""}) {
        INFO("snapshot text: '" << bad << "'");
        Baseline b = *h.baseline_store->get_baseline(bid);
        b.deployed_snapshot = bad;
        REQUIRE(h.baseline_store->update_baseline(b).has_value());

        auto res = h.sink.Get("/api/v1/guaranteed-state/baselines/" + bid);
        REQUIRE(res);
        REQUIRE(res->status == 200);
        const auto d = nlohmann::json::parse(res->body)["data"];
        CHECK(d["lifecycle"] == "deployed");
        CHECK(d["drifted"] == true);
        CHECK(d["snapshot_state"] == "unreadable");
        CHECK(d["deployed_snapshot_members"] == nlohmann::json::array());

        // The list row agrees.
        auto list = h.sink.Get("/api/v1/guaranteed-state/baselines");
        REQUIRE(list);
        const auto lj = nlohmann::json::parse(list->body);
        REQUIRE(lj["data"].size() == 1);
        CHECK(lj["data"][0]["snapshot_state"] == "unreadable");
        CHECK(lj["data"][0]["drifted"] == true);
    }
}

TEST_CASE("REST gs.baselines/{id}: an order-uncertain pair and an unrecognised state reach the "
          "census as uncertain and unknown, and uncertain stays out of the total",
          "[pg][rest][guaranteed_state][baselines]") {
    RestGsHarness h;
    h.seed_rule("bl-r1", "guard-one");
    const auto bid = h.seed_deployed_baseline("Census Baseline", {"bl-r1"});
    // A verdict first seen at 10:00:10, then an EARLIER-stamped one: the row keeps the verdict
    // and is flagged order_uncertain.
    h.seed_status("cu-1", "WS-9", "bl-r1", "guard.compliant", "2026-06-20T10:00:10Z");
    h.seed_status("cu-2", "WS-9", "bl-r1", "drift.detected", "2026-06-20T10:00:00Z");
    // A stored state the census does not recognise.
    h.seed_raw_status("WS-8", "bl-r1", "weird-state", "t");

    auto res = h.sink.Get("/api/v1/guaranteed-state/baselines/" + bid);
    REQUIRE(res);
    REQUIRE(res->status == 200);
    const auto d = nlohmann::json::parse(res->body)["data"];
    REQUIRE(d["members"].size() == 1);
    const auto& m = d["members"][0]["census"];
    CHECK(m["compliant"] == 1);
    CHECK(m["unknown"] == 1);
    CHECK(m["uncertain"] == 1);
    CHECK(m["total"] == 2); // uncertain is not a bucket
    CHECK(d["census"]["compliant"] == 1);
    CHECK(d["census"]["unknown"] == 1);
    CHECK(d["census"]["uncertain"] == 1);
    CHECK(d["census"]["total"] == 2);
}

TEST_CASE("REST gs.baselines/{id}: a member whose rule left the catalogue is flagged unresolved",
          "[pg][rest][guaranteed_state][baselines]") {
    RestGsHarness h;
    h.seed_rule("bl-live", "live-guard");
    const auto bid = h.seed_deployed_baseline("Orphan Baseline", {"bl-live"});
    // A member id with no catalogue row (deleted behind the Baseline).
    REQUIRE(h.baseline_store->set_members(bid, {"bl-live", "bl-gone"}).has_value());

    auto res = h.sink.Get("/api/v1/guaranteed-state/baselines/" + bid);
    REQUIRE(res);
    REQUIRE(res->status == 200);
    const auto d = nlohmann::json::parse(res->body)["data"];
    REQUIRE(d["members"].size() == 2);
    CHECK(d["members"][0]["rule_id"] == "bl-gone");
    CHECK(d["members"][0]["rule_resolved"] == false);
    CHECK(d["members"][0]["name"] == "bl-gone");
    CHECK(d["members"][1]["rule_resolved"] == true);
}

TEST_CASE("REST gs.baselines/{id}: an unknown id is a 404 and the audit row exists",
          "[pg][rest][guaranteed_state][baselines]") {
    RestGsHarness h;
    auto res = h.sink.Get("/api/v1/guaranteed-state/baselines/ffffffffffff");
    REQUIRE(res);
    CHECK(res->status == 404);
    CHECK(nlohmann::json::parse(res->body)["error"]["message"] == "baseline not found");
    // Audited BEFORE the 404: existence is never revealed without a durable row.
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == "guaranteed_state.baseline.view");
    CHECK(h.audit_log[0].result == "not_found");
    CHECK(h.audit_log[0].target_id == "ffffffffffff");
}

TEST_CASE("REST gs.baselines/{id}: a malformed id is a 400 with no audit row",
          "[pg][rest][guaranteed_state][baselines]") {
    RestGsHarness h;
    for (const char* bad : {"short", "A1B2C3D4E5F6", "a1b2c3d4e5f6a", "a1b2c3d4e5fg", "bl-s3"}) {
        INFO(bad);
        auto res = h.sink.Get(std::string("/api/v1/guaranteed-state/baselines/") + bad);
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(nlohmann::json::parse(res->body)["error"]["code"] == 400);
    }
    CHECK(h.audit_log.empty());
}

TEST_CASE("REST gs.baselines/{id}: a degraded detail read is a 503, never a 404, and writes no "
          "audit row",
          "[pg][rest][guaranteed_state][baselines]") {
    // The double's detail read is unwired, which it reports as a degrade.
    auto seam_api = std::make_shared<yuzu::server::test::FnGuardianApi>();
    RestGsHarness h(true, true, true, true, nullptr, true, seam_api);
    auto res = h.sink.Get("/api/v1/guaranteed-state/baselines/abcdefabcdef");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(nlohmann::json::parse(res->body)["error"]["retry_after_ms"] == 5000);
    CHECK(h.audit_log.empty());
}

TEST_CASE("REST gs.baselines/{id}: an audit write failure is a 503 with Sec-Audit-Failed and no "
          "body data",
          "[pg][rest][guaranteed_state][baselines]") {
    RestGsHarness h;
    const auto bid = seed_drift_baseline(h);
    h.audit_succeeds = false;

    auto res = h.sink.Get("/api/v1/guaranteed-state/baselines/" + bid);
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->has_header("Sec-Audit-Failed"));
    CHECK(res->body.find("Drifted Baseline") == std::string::npos);
    CHECK_FALSE(nlohmann::json::parse(res->body).contains("data"));

    // An unknown id fails the same way, so an outage never reveals existence.
    auto miss = h.sink.Get("/api/v1/guaranteed-state/baselines/ffffffffffff");
    REQUIRE(miss);
    CHECK(miss->status == 503);
    CHECK(miss->has_header("Sec-Audit-Failed"));

    // The list writes no audit row, so the outage does not touch it.
    auto list = h.sink.Get("/api/v1/guaranteed-state/baselines");
    REQUIRE(list);
    CHECK(list->status == 200);
    CHECK_FALSE(list->has_header("Sec-Audit-Failed"));
}

TEST_CASE("REST gs.baselines: a service-scoped token is refused 403 with no permission named",
          "[pg][rest][guaranteed_state][baselines][rbac]") {
    RestGsHarness h;
    const auto bid = seed_drift_baseline(h);
    h.session_token_scope_service = "printers";

    for (const std::string path :
         {std::string("/api/v1/guaranteed-state/baselines"),
          "/api/v1/guaranteed-state/baselines/" + bid}) {
        INFO(path);
        h.audit_log.clear();
        auto res = h.sink.Get(path);
        REQUIRE(res);
        CHECK(res->status == 403);
        const auto j = nlohmann::json::parse(res->body);
        CHECK_FALSE(j["error"].contains("permission"));
        CHECK(res->body.find("Drifted Baseline") == std::string::npos);
        REQUIRE(h.audit_log.size() == 1);
        CHECK(h.audit_log[0].action == "guaranteed_state.baseline.read");
        CHECK(h.audit_log[0].result == "denied");
        CHECK(h.audit_log[0].target_type == "GuaranteedState");
    }
}

TEST_CASE("REST gs.baselines: a caller without GuaranteedState:Read is refused before any read or "
          "audit",
          "[pg][rest][guaranteed_state][baselines][rbac]") {
    RestGsHarness h;
    const auto bid = seed_drift_baseline(h);
    h.grant_perms = false;

    CHECK(h.sink.Get("/api/v1/guaranteed-state/baselines")->status == 403);
    auto res = h.sink.Get("/api/v1/guaranteed-state/baselines/" + bid);
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(res->body.find("Drifted Baseline") == std::string::npos);
    CHECK(h.audit_log.empty());
}

TEST_CASE("REST gs.baselines (seam-bypass tripwire): both routes answer via GuardianApi, not the "
          "raw store",
          "[pg][rest][guaranteed_state][baselines][twins]") {
    yuzu::server::BaselineDetail seam_detail;
    seam_detail.summary.baseline_id = "abcdefabcdef";
    seam_detail.summary.name = "seam-only-baseline";
    auto seam_api = std::make_shared<yuzu::server::test::FnGuardianApi>(
        yuzu::server::test::FnGuardianApi::ListRulesFn{},
        yuzu::server::test::FnGuardianApi::GetRuleFn{},
        yuzu::server::test::FnGuardianApi::StatusFn{},
        yuzu::server::test::FnGuardianApi::AgentStatusFn{},
        yuzu::server::test::FnGuardianApi::RuleStatusFn{},
        yuzu::server::test::FnGuardianApi::DeviceGuardsFn{},
        yuzu::server::test::FnGuardianApi::DeviceComplianceFn{},
        yuzu::server::test::FnGuardianApi::ListEventsFn{},
        []() -> std::expected<yuzu::server::BaselineList, std::string> {
            yuzu::server::BaselineList l;
            yuzu::server::BaselineSummary s;
            s.baseline_id = "abcdefabcdef";
            s.name = "seam-only-baseline";
            l.items.push_back(s);
            l.total = 1;
            return l;
        },
        [seam_detail](const std::string& id)
            -> std::expected<std::optional<yuzu::server::BaselineDetail>,
                             yuzu::server::GuaranteedStateReadError> {
            if (id == "abcdefabcdef")
                return seam_detail;
            return std::optional<yuzu::server::BaselineDetail>{};
        });
    RestGsHarness h(true, true, true, true, nullptr, true, seam_api);
    // Nothing in the real store: a revert to the raw store would answer an empty list and a 404.
    auto list = h.sink.Get("/api/v1/guaranteed-state/baselines");
    REQUIRE(list);
    CHECK(list->status == 200);
    CHECK(nlohmann::json::parse(list->body)["data"][0]["name"] == "seam-only-baseline");
    auto one = h.sink.Get("/api/v1/guaranteed-state/baselines/abcdefabcdef");
    REQUIRE(one);
    CHECK(one->status == 200);
    CHECK(nlohmann::json::parse(one->body)["data"]["name"] == "seam-only-baseline");
}

// ── #7553: errored_rules counts online agents only ──

TEST_CASE("REST gs.status: an offline agent's errored rule moves to offline_errored_rules, and the "
          "per-agent route keeps its counts with agent_online false",
          "[pg][rest][guaranteed_state][status]") {
    RestGsHarness h;
    REQUIRE(h.sink.Post("/api/v1/guaranteed-state/rules", RestGsHarness::make_rule_body("r1", "rule-1"))
                ->status == 201);
    h.seed_status("e1", "WS-1", "r1", "guard.unhealthy", "2026-06-20T10:00:00Z");

    const auto data = [&](const char* path) {
        auto res = h.sink.Get(path, h.status_route_headers());
        REQUIRE(res);
        REQUIRE(res->status == 200);
        return nlohmann::json::parse(res->body)["data"];
    };
    auto fleet = data("/api/v1/guaranteed-state/status");
    CHECK(fleet["errored_rules"].get<int>() == 0);
    CHECK(fleet["offline_errored_rules"].get<int>() == 1);
    auto device = data("/api/v1/guaranteed-state/status/WS-1");
    CHECK(device["errored_rules"].get<int>() == 1);
    CHECK_FALSE(device["agent_online"].get<bool>());

    h.online_agents = {"WS-1"};
    fleet = data("/api/v1/guaranteed-state/status");
    CHECK(fleet["errored_rules"].get<int>() == 1);
    CHECK(fleet["offline_errored_rules"].get<int>() == 0);
    CHECK(data("/api/v1/guaranteed-state/status/WS-1")["agent_online"].get<bool>());

    h.presence_degraded = true;
    for (const char* path :
         {"/api/v1/guaranteed-state/status", "/api/v1/guaranteed-state/status/WS-1"}) {
        auto res = h.sink.Get(path, h.status_route_headers());
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(res->body.find("errored_rules") == std::string::npos);
        const auto error = nlohmann::json::parse(res->body)["error"];
        CHECK(error["message"] == "guaranteed-state or agent presence read degraded");
        CHECK(error["retry_after_ms"] == 5000);
    }
}

TEST_CASE("REST gs.status: a confined caller counts neither offline nor out-of-scope agents",
          "[pg][rest][guaranteed_state][status][adr0017]") {
    RestGsHarness h;
    h.rbac_.set_rbac_enabled(true);
    REQUIRE(h.rbac_.create_role({"GsReader", "", false, 0}).has_value());
    REQUIRE(h.rbac_.set_permission({"GsReader", "GuaranteedState", "Read", "allow"}).has_value());
    ManagementGroup g;
    g.name = "RegionA";
    g.membership_type = "static";
    auto gid = h.mgmt_.create_group(g);
    REQUIRE(gid.has_value());
    REQUIRE(h.mgmt_.add_member(*gid, "WS-1").has_value());
    REQUIRE(h.mgmt_.assign_role({*gid, "user", "carol", "GsReader"}).has_value());
    h.session_user = "carol";

    REQUIRE(h.sink.Post("/api/v1/guaranteed-state/rules", RestGsHarness::make_rule_body("r1", "rule-1"))
                ->status == 201);
    REQUIRE(h.sink.Post("/api/v1/guaranteed-state/rules", RestGsHarness::make_rule_body("r2", "rule-2"))
                ->status == 201);
    h.seed_status("e1", "WS-1", "r1", "guard.unhealthy", "2026-06-20T10:00:00Z"); // visible
    h.seed_status("e2", "WS-2", "r2", "guard.unhealthy", "2026-06-20T10:00:00Z"); // hidden
    h.online_agents = {"WS-2"}; // the only online agent is out of scope

    const auto fleet = [&] {
        auto res = h.sink.Get("/api/v1/guaranteed-state/status", h.status_route_headers());
        REQUIRE(res);
        REQUIRE(res->status == 200);
        return nlohmann::json::parse(res->body)["data"];
    };
    auto j = fleet();
    CHECK(j["errored_rules"].get<int>() == 0);         // empty intersection: 0, not the fleet
    CHECK(j["offline_errored_rules"].get<int>() == 1); // WS-1's r1 only

    h.online_agents = {"WS-1", "WS-2"};
    j = fleet();
    CHECK(j["errored_rules"].get<int>() == 1);
    CHECK(j["offline_errored_rules"].get<int>() == 0);
}


// ── the audit-only admission (guardian_audit_only.hpp) on the REST rule create and push ──────────

namespace {

nlohmann::json audit_rule_body(const std::string& rule_id, const std::string& name,
                               const std::string& key = "SYSTEM\\CurrentControlSet\\Control\\Lsa",
                               const std::string& value = "RunAsPPL") {
    return {{"rule_id", rule_id},
            {"name", name},
            {"enforcement_mode", "audit"},
            {"spark", {{"type", "registry-change"}}},
            {"assertion", {{"type", "registry-value-equals"},
                           {"params", {{"hive", "HKLM"},
                                       {"key", key},
                                       {"value_name", value},
                                       {"value_type", "REG_DWORD"},
                                       {"expected", "1"}}}}},
            {"remediation", {{"type", "alert-only"}}}};
}

} // namespace

TEST_CASE("REST gs.rules create: a supervised token needs no ticket for an explicit audit rule on an "
          "allow-listed target, and is refused for everything else",
          "[pg][rest][guaranteed_state][create][audit_only][security]") {
    RestGsHarness h;
    h.mirror_supervised_gate = true;
    h.session_mcp_tier = "supervised";

    auto ok = h.sink.Post("/api/v1/guaranteed-state/rules", audit_rule_body("r-audit", "AuditRule").dump());
    REQUIRE(ok);
    CHECK(ok->status == 201);
    auto stored = h.store->get_rule("r-audit");
    REQUIRE(stored.has_value());
    REQUIRE(stored->has_value());
    CHECK((*stored)->enforcement_mode == "audit");

    struct Case {
        const char* what;
        nlohmann::json body;
    };
    auto enforce = audit_rule_body("r-enf", "EnforceRule");
    enforce["enforcement_mode"] = "enforce";
    auto omitted = audit_rule_body("r-omit", "OmittedMode");
    omitted.erase("enforcement_mode"); // an omitted mode defaults to enforce
    auto upper = audit_rule_body("r-up", "UpperMode");
    upper["enforcement_mode"] = "AUDIT";
    auto sam = audit_rule_body("r-sam", "SamRule", "SAM\\SAM\\Domains", "F");
    auto hash = audit_rule_body("r-hash", "HashRule");
    hash["spark"] = {{"type", "file-change"}};
    hash["assertion"] = {{"type", "file-hash-equals"},
                         {"params", {{"path", "C:\\Windows\\notepad.exe"}, {"expected_hash", std::string(64, 'a')}}}};
    auto legacy = nlohmann::json{{"rule_id", "r-yaml"}, {"name", "Yaml"}, {"enforcement_mode", "audit"},
                                 {"yaml_source", "name: x\n"}};
    for (const auto& c : {Case{"enforce", enforce}, Case{"omitted mode", omitted},
                          Case{"upper-case mode", upper}, Case{"credential target", sam},
                          Case{"file hash", hash}, Case{"legacy yaml only", legacy}}) {
        INFO(c.what);
        auto res = h.sink.Post("/api/v1/guaranteed-state/rules", c.body.dump());
        REQUIRE(res);
        CHECK(res->status == 403);
        const std::string rid = c.body["rule_id"];
        auto row = h.store->get_rule(rid);
        REQUIRE(row.has_value());
        CHECK_FALSE(row->has_value()); // nothing was stored
    }

    // Unchanged for every other caller: an untiered session still creates an enforce rule, and a
    // supervised token gets no pre-authorization parse of a body it would be refused anyway.
    h.session_mcp_tier.clear();
    auto cookie = h.sink.Post("/api/v1/guaranteed-state/rules", enforce.dump());
    REQUIRE(cookie);
    CHECK(cookie->status == 201);
}

TEST_CASE("REST gs.push: a supervised token is ticketed even when every deployed rule is "
          "audit-only",
          "[pg][rest][guaranteed_state][push][audit_only][security]") {
    RestGsHarness h;
    h.mirror_supervised_gate = true;
    REQUIRE(h.baseline_store != nullptr);

    const auto deploy = [&](const std::string& id, const std::vector<std::string>& members) {
        Baseline b;
        b.baseline_id = id;
        b.name = id;
        REQUIRE(h.baseline_store->create_baseline(b));
        REQUIRE(h.baseline_store->set_members(id, members));
        auto got = h.baseline_store->get_baseline(id);
        REQUIRE(got.has_value());
        got->lifecycle = kBaselineDeployed;
        got->deployed_snapshot = nlohmann::json(members).dump();
        REQUIRE(h.baseline_store->update_baseline(*got));
    };

    // Rules authored by an untiered session (an administrator), one audit and one enforce.
    REQUIRE(h.sink.Post("/api/v1/guaranteed-state/rules", audit_rule_body("r-a", "A").dump())->status == 201);
    auto enforce = audit_rule_body("r-e", "E");
    enforce["enforcement_mode"] = "enforce";
    REQUIRE(h.sink.Post("/api/v1/guaranteed-state/rules", enforce.dump())->status == 201);

    nlohmann::json push = {{"full_sync", true}};
    h.session_mcp_tier = "supervised";

    deploy("bl-audit", {"r-a"});
    auto refused = h.sink.Post("/api/v1/guaranteed-state/push", push.dump());
    REQUIRE(refused);
    CHECK(refused->status == 403);

    // The same push by an untiered session is unchanged by the admission.
    h.session_mcp_tier.clear();
    auto cookie = h.sink.Post("/api/v1/guaranteed-state/push", push.dump());
    REQUIRE(cookie);
    CHECK(cookie->status == 202);
}

TEST_CASE("REST gs.rules create: an admitted ticket-free call writes its attempted row with the "
          "admission marker first and is refused when that row cannot be stored",
          "[pg][rest][guaranteed_state][create][audit_only][security]") {
    RestGsHarness h;
    h.mirror_supervised_gate = true;
    REQUIRE(h.baseline_store != nullptr);
    const auto marked = [&](const char* action) {
        for (const auto& r : h.audit_log)
            if (r.action == action && r.result == "attempted" &&
                r.detail.find("admission=audit_only_no_ticket") != std::string::npos)
                return true;
        return false;
    };

    // Create: the marker row is written, and the rule is stored.
    h.session_mcp_tier = "supervised";
    auto ok = h.sink.Post("/api/v1/guaranteed-state/rules", audit_rule_body("r-a", "A").dump());
    REQUIRE(ok);
    CHECK(ok->status == 201);
    CHECK(marked("guaranteed_state.rule.create"));

    // Create with a failing audit store: 503 and nothing stored.
    h.audit_succeeds = false;
    auto refused = h.sink.Post("/api/v1/guaranteed-state/rules", audit_rule_body("r-b", "B").dump());
    REQUIRE(refused);
    CHECK(refused->status == 503);
    auto none = h.store->get_rule("r-b");
    REQUIRE(none.has_value());
    CHECK_FALSE(none->has_value());
    h.audit_succeeds = true;

    // An untiered caller writes no marker row.
    h.audit_log.clear();
    h.session_mcp_tier.clear();
    auto cookie = h.sink.Post("/api/v1/guaranteed-state/rules", audit_rule_body("r-c", "C").dump());
    REQUIRE(cookie);
    CHECK(cookie->status == 201);
    CHECK_FALSE(marked("guaranteed_state.rule.create"));
}

TEST_CASE("REST gs.rules create: a supervised token cannot re-use a rule id a deployed Baseline "
          "still lists",
          "[pg][rest][guaranteed_state][create][audit_only][security]") {
    RestGsHarness h;
    h.mirror_supervised_gate = true;
    REQUIRE(h.baseline_store != nullptr);
    Baseline b;
    b.baseline_id = "bl-old";
    b.name = "bl-old";
    REQUIRE(h.baseline_store->create_baseline(b));
    auto got = h.baseline_store->get_baseline("bl-old");
    REQUIRE(got.has_value());
    got->lifecycle = kBaselineDeployed;
    got->deployed_snapshot = nlohmann::json(std::vector<std::string>{"r-gone"}).dump();
    REQUIRE(h.baseline_store->update_baseline(*got));

    h.session_mcp_tier = "supervised";
    auto reused = h.sink.Post("/api/v1/guaranteed-state/rules", audit_rule_body("r-gone", "Back").dump());
    REQUIRE(reused);
    CHECK(reused->status == 403);
    auto row = h.store->get_rule("r-gone");
    REQUIRE(row.has_value());
    CHECK_FALSE(row->has_value());
    auto fresh = h.sink.Post("/api/v1/guaranteed-state/rules", audit_rule_body("r-new", "New").dump());
    REQUIRE(fresh);
    CHECK(fresh->status == 201);
}

TEST_CASE("REST gs.rules create: a deploy that lists the rule id after the admission is seen "
          "before the write",
          "[pg][rest][guaranteed_state][create][audit_only][security]") {
    RestGsHarness h;
    h.mirror_supervised_gate = true;
    h.session_mcp_tier = "supervised";
    REQUIRE(h.baseline_store != nullptr);
    Baseline b;
    b.baseline_id = "bl-late";
    b.name = "bl-late";
    REQUIRE(h.baseline_store->create_baseline(b));
    // The `attempted` row is written between the admission and the write.
    h.on_audit = [&](const std::string& result) {
        if (result != "attempted")
            return;
        auto got = h.baseline_store->get_baseline("bl-late");
        REQUIRE(got.has_value());
        got->lifecycle = kBaselineDeployed;
        got->deployed_snapshot = nlohmann::json(std::vector<std::string>{"r-late"}).dump();
        REQUIRE(h.baseline_store->update_baseline(*got));
    };

    auto res = h.sink.Post("/api/v1/guaranteed-state/rules", audit_rule_body("r-late", "L").dump());
    REQUIRE(res);
    CHECK(res->status == 403);
    bool rechecked = false;
    for (const auto& r : h.audit_log)
        rechecked = rechecked || r.detail == "rule id deployed since admission";
    CHECK(rechecked);
    auto none = h.store->get_rule("r-late");
    REQUIRE(none.has_value());
    CHECK_FALSE(none->has_value());
}
