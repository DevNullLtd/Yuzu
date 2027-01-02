/**
 * test_rest_result_sets_async.cpp — HTTP-level coverage for the async
 * result-set producers added in scope-walking PR-D:
 *
 *   POST /api/v1/result-sets/from-echo-query
 *   POST /api/v1/result-sets/from-instruction-result
 *   POST /api/v1/result-sets/{id}/re-eval
 *
 * Exercised via the TestRouteSink in-process dispatch pattern (#438) with a
 * REAL ResultSetStore + ExecutionTracker and a FAKE command-dispatch closure
 * that records its arguments and returns a configurable (command_id, sent).
 * The maintenance thread is NOT run here — materialisation is covered by the
 * matcher unit tests; this file asserts the synchronous handler contract:
 * create-before-dispatch ordering, the dispatched scope expression (including
 * alias pre-resolution), the 202 pending shape, the matcher persisted on the
 * row, the no-agents / no-dispatch error paths, and the re-eval sibling rule.
 */

#include "../../../agents/core/src/command_frames.hpp"
#include "agent_registry.hpp"
#include "agent_service_impl.hpp"
#include "command_capability.hpp"
#include "event_bus.hpp"
#include "execution_tracker.hpp"
#include "instruction_store.hpp"
#include "inventory_store.hpp"
#include "mcp_input_bounds.hpp" // kResultSetParentIdMaxLen / kResultSetNameMaxLen
#include "mcp_retry.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "response_store.hpp"
#include "rest_api_v1.hpp"
#include "result_set_members.hpp"
#include "result_set_store.hpp"
#include "result_set_matcher.hpp"
#include "scope_engine.hpp"
#include "test_forensics_tier_fixture.hpp"
#include "test_result_set_store_pg_helper.hpp"
#include "test_route_sink.hpp"

#include <yuzu/metrics.hpp>

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <libpq-fe.h>
#include <nlohmann/json.hpp>
#include <yuzu/server/auth.hpp>

#include <algorithm>
#include <expected>
#include <format>
#include <fstream>
#include <memory>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unordered_set>
#include <vector>

#include "../test_helpers.hpp"
#include "../test_log_capture.hpp"

using namespace yuzu::server;
using yuzu::server::pg::PgConn;
using yuzu::server::pg::PgPool;
using yuzu::server::pg::PgResult;

namespace {

// Run a raw SQL statement against the test database on a second connection --
// same idiom as test_result_set_store.cpp's own helper -- lets a test install
// a trigger that simulates a concurrent delete racing heal_poisoned_payload's
// own SELECT/UPDATE pair (#4540).
void exec_sql(const std::string& dsn, const std::string& sql) {
    PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    PgResult r{PQexec(conn.get(), sql.c_str())};
    INFO(PQresultErrorMessage(r.get()));
    REQUIRE(r.ok());
}

// ResultSetStore is now a migrated Postgres store (ADR-0036) — shares the
// "resultset" template key with test_result_set_store.cpp (identical setup).
yuzu::test::PgTestTemplate result_set_tpl{
    "resultset", [](const std::string& dsn) {
        PgPool pool{{.conninfo = dsn, .size = 1}};
        ResultSetStore store{pool};
        if (!store.is_open())
            throw std::runtime_error("resultset template: store failed to migrate");
    }};

// A catalogue row with no secret parameter: what the fake dry run answers by default.
constexpr CommandCapability kPlainRow{
    .plugin = "filehash",
    .action = "check",
    .dispatch_class = DispatchClass::ReadOnly,
    .mutability = Mutability::None,
    .securable = "Infrastructure",
    .operation = yuzu::server::authz::Operation::Read,
    .risk_tier = yuzu::server::authz::RiskTier::Low,
    .system_reserved = false,
    .execute_gate = ExecuteGate::None,
};
// A row that takes a delivered secret by reference (ADR-3011), shaped as `secret_row_well_formed`
// requires.
constexpr CommandCapability kSecretRefRow{
    .plugin = "filehash",
    .action = "check",
    .dispatch_class = DispatchClass::ReadOnly,
    .mutability = Mutability::None,
    .securable = "Infrastructure",
    .operation = yuzu::server::authz::Operation::Read,
    .risk_tier = yuzu::server::authz::RiskTier::Medium,
    .system_reserved = false,
    .execute_gate = ExecuteGate::AdminOrApproval,
    .param_escalation_key = "secret_ref",
    .param_escalation_securable = "PluginSecret",
    .secret_param = "secret_ref",
};

struct DispatchCall {
    std::string plugin, action, scope_expr;
    std::vector<std::string> agent_ids;
    std::unordered_map<std::string, std::string> params;
    std::string execution_id;
    /// #1788: the confinement set the handler derived and handed to dispatch.
    ///
    /// Its ABSENCE from this struct is why the fleet-wide escape on these three
    /// routes survived eleven review rounds and an eight-gate governance pass.
    /// The recorder captured plugin/action/scope/ids and nothing about WHO the
    /// caller was allowed to reach, so every assertion in this file stayed
    /// green while the routes dispatched through the system closure with
    /// exec_visible hardcoded to nullopt (unfiltered). A test that cannot
    /// observe the confinement decision cannot fail when it is absent.
    yuzu::server::authz::VisibleSet exec_visible;
};

struct AsyncHarness {
    yuzu::server::test::TestRouteSink sink;

    std::unique_ptr<ResultSetStore> store;
    std::unique_ptr<ExecutionTracker> tracker;
    std::unique_ptr<InstructionStore> instr;
    /// #2500: from-inventory-query is the FOURTH instance of the targeting
    /// widening and has its own code path. Its handler 503s before any input
    /// validation when the store is unwired (dependency-before-validation is
    /// the convention on these routes), so reaching its parent_id guard at all
    /// requires a real store. Post-ADR-0037 that store is Postgres-backed, so
    /// the one section that needs it injects a borrowed pointer. The caller
    /// owns the store and must keep it alive longer than this harness.
    InventoryStore* inventory{nullptr};
    yuzu::MetricsRegistry metrics;
    RestApiV1 api;

    /// Recorded audit events (verb, result, detail) — the unwired-gate refusal
    /// must leave durable evidence, not just a status code.
    struct AuditCall {
        std::string action, result, detail, target_id;
    };
    std::vector<AuditCall> audits;
    /// AuditFn return value. false models a lost evidence row, which must
    /// surface as `Sec-Audit-Failed: true` on the response rather than being
    /// swallowed — a refusal nobody can prove happened is not fail-closed.
    bool audit_ok{true};
    std::string throw_on_audit_action;

    // Fake-dispatch knobs / recording.
    std::vector<DispatchCall> calls;
    int dispatch_sent{2}; // agents "reached" by each dispatch
    bool dispatch_throws{false};
    bool wire_dispatch{true}; // false → leave the callback empty (503 path)
    /// #4306 fold-in B: fires INSIDE the fake dispatch closure, between the
    /// (already-passed) pre-dispatch quota check and create_pending's own
    /// INSERT below it — the one point in the request lifecycle where a test
    /// can inject a real Postgres fault that lands strictly AFTER a real
    /// dispatch already fired. A test sets this to take a table lock on a
    /// second raw connection.
    std::function<void()> on_dispatch;
    /// CWE-862: these producers DISPATCH, so they must gate on
    /// Execution:Execute. Set false to model an authenticated caller who
    /// holds no such grant — the case that previously reached the fleet.
    static inline bool permit_exec{true};
    /// guardian-confinement-2298 PR3 §3e: empty ⇒ an ordinary session; a test
    /// sets this to prove a service-scoped token is denied fleet-wide result-
    /// set reach (session->username-keyed, i.e. the MINTER's identity).
    std::string mock_token_scope_service;

    /// #1788: the VisibleSet the wired `exec_visible_fn` returns.
    ///
    /// Default nullopt = genuinely unfiltered authority (a global admin), which
    /// is what the pre-existing cases in this file model. Set to a present set
    /// to model a confined caller — e.g. a service-scoped token.
    yuzu::server::authz::VisibleSet exec_visible_override{};
    /// Leave `exec_visible_fn` EMPTY at registration, modelling a server whose
    /// visibility derivation was never wired. That is NOT a synonym for the
    /// nullopt default above: unwired is a misconfiguration and must be refused
    /// (audited 500), whereas a callback returning nullopt is a real answer
    /// meaning "this caller sees the whole fleet".
    bool wire_exec_visible{true};

    /// #2146 Batch B2 Gate 4 fix: the VisibleSet from-inventory-query's own
    /// `fleet_read_fn` gate returns, independent of `exec_visible_override`
    /// above (a different gate, same shape). Default nullopt = unconfined,
    /// matching every pre-existing test in this file; set to a present set to
    /// prove the confinement fix actually narrows which agents' inventory
    /// rows are visible, not just that the gate is called. #4983: this SAME
    /// gate/field is now also consulted by the generic POST /api/v1/result-sets
    /// create route whenever its own device_ids is non-empty.
    yuzu::server::authz::VisibleSet fleet_read_scope_override{};

    /// #4983: set true the moment fleet_read_fn actually runs — proves a
    /// device_ids-absent/empty POST /api/v1/result-sets request never reaches
    /// the gate at all (same idiom as ScopeV1Harness's fleet_read_fn_reached
    /// in test_rest_scope_v1_routes.cpp).
    bool fleet_read_fn_reached{false};
    std::function<void()> on_fleet_read;

    /// #4983: the presence-merged agent-id universe `POST /api/v1/result-sets`
    /// checks a non-empty device_ids against, via `set_all_agent_ids_fn`.
    /// Populate before constructing the harness if a test needs specific ids
    /// to "exist" (default already covers "dev-1"/"dev-2"/"dev-3", the three
    /// ids this file's existing tests already reference).
    std::vector<std::string> all_agent_ids_override{"dev-1", "dev-2", "dev-3"};

    /// #4983 (Fix 10 round): leave `fleet_read_fn`/`all_agent_ids_fn` UNWIRED
    /// at registration -- models a misconfigured call site (the same "unwired
    /// gate" contract `wire_exec_visible` above already exercises for a
    /// different gate). Only affects POST /api/v1/result-sets' device_ids
    /// check and from-inventory-query's own fleet_read_fn use; every other
    /// route in this harness is unaffected either way.
    bool wire_fleet_read_fn{true};
    bool wire_all_agent_ids_fn{true};

    /// The dispatch dry run the producers consult before any record is written (ADR-3011).
    /// Default: every pair is admitted and carries no secret parameter. A test sets `authorize_row`
    /// to the catalogue row the dry run answers (static storage: its names are string_views).
    const CommandCapability* authorize_row{nullptr};
    int authorize_calls{0};
    bool wire_authorize{true}; ///< false: left unwired at registration (constructor argument)

    explicit AsyncHarness(pg::PgPool& pool, bool with_dispatch = true,
                          InventoryStore* inv = nullptr, bool with_exec_visible = true,
                          bool with_fleet_read_fn = true, bool with_all_agent_ids_fn = true,
                          bool with_forensics_set = false, bool with_instruction_store = true,
                          bool with_authorize = true)
        : inventory(inv), wire_authorize(with_authorize), wire_dispatch(with_dispatch), wire_exec_visible(with_exec_visible),
          wire_fleet_read_fn(with_fleet_read_fn), wire_all_agent_ids_fn(with_all_agent_ids_fn) {
        permit_exec = true; // each harness starts permissive

        store = std::make_unique<ResultSetStore>(pool);
        REQUIRE(store->is_open());

        tracker = std::make_unique<ExecutionTracker>(pool);
        REQUIRE(tracker->is_open());

        // ADR-0058: InstructionStore is now a migrated Postgres store — shares
        // the same pool/database as the store constructed above it (schema-per-store).
        instr = std::make_unique<InstructionStore>(pool);
        REQUIRE(instr->is_open());

        auto auth_fn = [this](const httplib::Request&,
                              httplib::Response&) -> std::optional<auth::Session> {
            auth::Session s;
            s.username = "operator-1";
            s.role = auth::Role::admin;
            s.token_scope_service = mock_token_scope_service;
            return s;
        };
        auto perm_fn = [](const httplib::Request&, httplib::Response& r, const std::string&,
                          const std::string&) -> bool {
            if (!permit_exec) {
                r.status = 403;
                return false;
            }
            return true;
        };
        // #2146 Batch B2 review: from-inventory-query moved from a bare perm_fn to the
        // admit-then-filter fleet_read_fn chokepoint. RestApiV1::FleetReadFn defaults to
        // empty ({}), and calling an empty std::function throws bad_function_call - this
        // fake models the same permit_exec-gated denial/admit shape as perm_fn above, so
        // the two from-inventory-query tests below keep their original meaning rather
        // than universally 503ing on an unwired gate.
        RestApiV1::FleetReadFn fleet_read_fn;
        if (wire_fleet_read_fn) {
            fleet_read_fn = [this](const httplib::Request&, httplib::Response& r,
                                   const std::string&,
                                   const std::string&) -> yuzu::server::authz::FleetReadGate {
                fleet_read_fn_reached = true;
                if (!permit_exec) {
                    r.status = 403;
                    return {};
                }
                if (on_fleet_read)
                    on_fleet_read();
                return {.admitted = true, .scope = fleet_read_scope_override};
            };
        }
        auto audit_fn = [this](const httplib::Request&, const std::string& action,
                               const std::string& result, const std::string&,
                               const std::string& target_id, const std::string& detail) -> bool {
            audits.push_back({action, result, detail, target_id});
            if (!throw_on_audit_action.empty() && action == throw_on_audit_action)
                throw std::runtime_error("injected audit failure");
            return audit_ok;
        };

        RestApiV1::CommandDispatchFn dispatch_fn;
        if (wire_dispatch) {
            dispatch_fn = [this](const std::string& plugin, const std::string& action,
                                 const std::vector<std::string>& agent_ids,
                                 const std::string& scope_expr,
                                 const std::unordered_map<std::string, std::string>& params,
                                 const std::string& exec_id,
                                 const yuzu::server::DispatchCaller& caller)
                -> yuzu::server::ConfinedDispatchOutcome {
                calls.push_back(
                    {plugin, action, scope_expr, agent_ids, params, exec_id, caller.exec_visible});
                if (dispatch_throws)
                    throw std::runtime_error("simulated dispatch failure");
                if (on_dispatch)
                    on_dispatch();
                return {.sent = dispatch_sent, .command_id = "cmd-" + std::to_string(calls.size())};
            };
        }

        RestApiV1::AuthorizeDispatchFn authorize_fn;
        if (wire_authorize) {
            authorize_fn = [this](const yuzu::server::DispatchCaller&, std::string_view,
                                  std::string_view)
                -> std::expected<CommandCapability, yuzu::server::detail::DispatchDenial> {
                ++authorize_calls;
                return authorize_row ? *authorize_row : kPlainRow;
            };
        }

        RestApiV1::ExecVisibleFn exec_visible_fn;
        if (wire_exec_visible) {
            exec_visible_fn = [this](const auth::Session&) -> yuzu::server::authz::VisibleSet {
                return exec_visible_override;
            };
        }

        // #4983: POST /api/v1/result-sets' device_ids[] existence check. Read
        // LIVE (captured `this`) so a test can mutate all_agent_ids_override
        // after construction, same idiom as fleet_read_scope_override above.
        // Left unwired (default {}) when wire_all_agent_ids_fn is false --
        // models a misconfigured call site, same contract as
        // wire_exec_visible above.
        if (wire_all_agent_ids_fn) {
            api.set_all_agent_ids_fn(
                [this]() -> std::vector<std::string> { return all_agent_ids_override; });
        }

        // The real catalogue-derived Forensics set, as the server wires it before the routes. Off by
        // default: only the Forensics-source refusal cases need it.
        if (with_forensics_set)
            api.set_forensics_plugin_set(&yuzu::server::test::forensics_plugin_set());

        api.register_routes(sink, auth_fn, perm_fn, audit_fn,
                            /*rbac_store=*/nullptr, /*mgmt_store=*/nullptr, /*token_store=*/nullptr,
                            /*quarantine_store=*/nullptr, /*response_store=*/nullptr,
                            with_instruction_store ? instr.get() : nullptr,
                            tracker.get(), /*schedule_engine=*/nullptr,
                            /*approval_manager=*/nullptr,
                            /*tag_store=*/nullptr, /*audit_store=*/nullptr,
                            /*tag_push_fn=*/{}, inventory,
                            /*product_pack_store=*/nullptr, /*sw_deploy_store=*/nullptr,
                            /*device_token_store=*/nullptr, /*license_store=*/nullptr,
                            /*guaranteed_state_store=*/nullptr, &metrics, /*session_revoke_fn=*/{},
                            /*execution_event_bus=*/nullptr, store.get(), dispatch_fn,
                            /*step_up_fn=*/{}, /*guardian_push_fn=*/{}, /*dex_perf_fn=*/{},
                            /*network_api=*/{}, /*lockout_clear_fn=*/{},
                            /*baseline_store=*/nullptr, /*scoped_perm_fn=*/{},
                            /*software_inventory_store=*/nullptr,
                            /*response_scope_fn=*/{},
                            /*engine_principal_store=*/nullptr, /*access_review_store=*/nullptr,
                            /*auth_db=*/nullptr, /*directory_sync=*/nullptr,
                            /*stream_budget=*/nullptr, exec_visible_fn,
                            /*list_read_fn=*/{}, fleet_read_fn, /*agents_fn=*/{},
                            /*response_visible_set_fn=*/{}, /*verify_api=*/nullptr,
                            /*device_api=*/nullptr, /*dex_api=*/nullptr, /*dex_perf_api=*/nullptr,
                            /*guardian_api=*/nullptr, /*tier_policy_fn=*/{}, authorize_fn);
    }

    /// Header value from the most recent `post`, "" if absent. Kept so a test
    /// can assert `Sec-Audit-Failed` without every call site switching to the
    /// raw response.
    std::string last_sec_audit_failed;

    nlohmann::json post(const std::string& path, const std::string& body, int& status) {
        auto res = sink.dispatch("POST", path, body);
        REQUIRE(res != nullptr);
        status = res->status;
        last_sec_audit_failed = res->get_header_value("Sec-Audit-Failed");
        return nlohmann::json::parse(res->body, nullptr, false);
    }

    // Seed a materialized set directly in the store (a "ground" set to parent
    // off / re-eval alias targets).
    std::string seed_materialized(const std::string& name,
                                  const std::vector<std::string>& members) {
        CreateRequest cr;
        cr.owner_principal = "operator-1";
        cr.name = name;
        cr.source_kind = std::string(source_kind::kManualCurate);
        cr.source_payload = "{}";
        auto r = store->create_materialized(cr, members);
        REQUIRE(r.has_value());
        return r->id;
    }
};

// Unwrap ResultSetStore::get's std::expected<optional<...>,...> (ADR-0036) —
// every call below hits a live, healthy Postgres, so a DbError here is a
// genuine test-infrastructure failure; REQUIRE it away and hand back the
// plain optional these tests were written against.
std::optional<ResultSet> get_ok(ResultSetStore& s, const std::string& id) {
    auto r = s.get(id);
    REQUIRE(r.has_value());
    return *r;
}

// A definition whose result_schema declares plain pipe-row columns. The plugin is one outside the Forensics
// tier: a Forensics plugin (certificates among them) cannot seed a result set on a real server.
std::string make_cert_instruction(InstructionStore& s) {
    InstructionDefinition def;
    def.name = "OS version";
    def.version = "1.0";
    def.plugin = "os_info";
    def.action = "version";
    def.type = "question";
    def.description = "os version rows";
    def.result_schema =
        R"([{"name":"subject","type":"string"},{"name":"issuer","type":"string"},{"name":"thumbprint","type":"string"}])";
    def.enabled = true;
    auto id = s.create_definition(def);
    REQUIRE(id.has_value());
    return *id;
}
std::string make_instruction(InstructionStore& s, const char* plugin = "filehash") {
    InstructionDefinition def;
    def.name = "Chrome hash check";
    def.version = "1.0";
    def.plugin = plugin;
    def.action = "check";
    def.type = "action";
    def.description = "hash check";
    def.enabled = true;
    auto id = s.create_definition(def);
    REQUIRE(id.has_value());
    return *id;
}

// A valid JSON value nested `depth` levels deep, built as a flat bracket
// chain ("[[[...]]]") rather than a constructed nlohmann::json object.
// json-dump-depth-guard fix: kMcpMaxJsonDepth is 32, and the REAL attack
// depth this guard exists for is roughly 100,000 levels - many orders of
// magnitude past what any test here should ever build. depth values in the
// tens (as used below) are trivially safe to construct and dump() directly
// in this test process; this helper exists so no test accidentally reaches
// for a constructed nlohmann::json object at a dangerous depth instead.
std::string nested_array(int depth) {
    return std::string(static_cast<std::size_t>(depth), '[') +
          std::string(static_cast<std::size_t>(depth), ']');
}

} // namespace

TEST_CASE("from-echo-query: 202 pending, dispatch to __all__ when no parent",
          "[pg][result_set][async][echo]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    int status = 0;
    auto j = h.post("/api/v1/result-sets/from-echo-query",
                    R"({"sql":"SELECT name FROM $Process_Hourly","name":"chrome-procs"})", status);
    REQUIRE(status == 202);
    auto data = j["data"];
    REQUIRE(data["status"] == "pending");
    REQUIRE(data["source_kind"] == "echo_query");
    REQUIRE_FALSE(data["source_execution_id"].get<std::string>().empty());

    // Dispatch happened with echo/sql, an EXPLICIT `__all__` scope, sql param.
    // This case's name always said `__all__`; the assertion used to be
    // `scope_expr.empty()`, because empty was the proxy for broadcast at the
    // dispatch sink. #2500 inverted that default — empty now reaches nobody —
    // so the producer names the broadcast and the assertion finally matches
    // the name it has had all along.
    REQUIRE(h.calls.size() == 1);
    REQUIRE(h.calls[0].plugin == "echo");
    REQUIRE(h.calls[0].action == "sql");
    REQUIRE(h.calls[0].scope_expr == "__all__");
    REQUIRE(h.calls[0].params.at("sql") == "SELECT name FROM $Process_Hourly");
    // execution_id was minted BEFORE dispatch (create-before-dispatch).
    REQUIRE(h.calls[0].execution_id == data["source_execution_id"].get<std::string>());

    // The row landed pending with the default echo matcher.
    auto row = get_ok(*h.store, data["id"].get<std::string>());
    REQUIRE(row.has_value());
    REQUIRE(row->status == ResultSetStatus::Pending);
    REQUIRE(row->matcher.find("echo_rows_ge") != std::string::npos);
}

namespace {
constexpr const char* kFirstAttempt = "9d8dd3d6-e276-4617-97e5-81e6bf09f122";
constexpr const char* kRetryAttempt = "3996ee4d-9aba-4214-a4c9-a4d9b7e58b00";

// Same RUNNING -> terminal sequence as the direct and relayed ingest paths.
void put_echo_frame(ResponseStore& store, const std::string& exec, const std::string& agent,
                    const std::string& output, uint64_t position,
                    std::optional<uint64_t> terminal_count = {}, int completeness = 1,
                    const char* attempt = kFirstAttempt) {
    StoredResponse r;
    r.instruction_id = "echo-1";
    r.execution_id = exec;
    r.agent_id = agent;
    r.plugin = yuzu::server::test::kOrdinaryPlugin;
    r.response_attempt_id = attempt;
    r.response_frame_position = position;
    r.output = output;
    REQUIRE(store.store(r) == yuzu::server::StoreOutcome::Stored);
    if (terminal_count) {
        REQUIRE(store.finalize_terminal_status(r.instruction_id, agent, 1, "", exec, 1, attempt,
                                               terminal_count, completeness) ==
                ResponseStore::FinalizeResult::Updated);
    }
}

void put_exec_row(ResponseStore& store, const std::string& execution_id, const std::string& agent,
                  int status, const std::string& output, int64_t ts, int plugin_status);
}

TEST_CASE("from-echo-query: a row quantifier selects only definite matches",
          "[pg][result_set][async][echo][quantified]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    AsyncHarness h(pool);
    int status{};
    const auto created = h.post("/api/v1/result-sets/from-echo-query",
        R"({"sql":"SELECT name FROM $Process_Hourly","matcher":{"kind":"none","where":{"column":"name","op":"eq","value":"alpha"}}})", status);
    REQUIRE(status == 202);
    REQUIRE(h.calls.size() == 1);
    const auto row = get_ok(*h.store, created["data"]["id"].get<std::string>());
    REQUIRE(row.has_value());
    const auto pending = h.store->list_pending();
    REQUIRE(pending.size() == 1);
    ResponseStore responses(pool);
    REQUIRE(responses.is_open());
    const auto& exec = pending.front().source_execution_id;
    put_echo_frame(responses, exec, "empty", "__schema__|name", 1);
    put_echo_frame(responses, exec, "empty", "__total__|0", 2, 2);
    put_exec_row(responses, exec, "legacy", 1, "__schema__|name\n__total__|0", 100, 0);
    put_echo_frame(responses, exec, "missing", "__schema__|other\nbeta\n__total__|1", 1, 1);
    // Carry the agent's real output and final frames over protobuf to the gateway ingest
    // entry point. All three devices claim the same total of two equal data rows.
    yuzu::server::detail::EventBus bus;
    yuzu::server::detail::AgentRegistry registry(bus, h.metrics);
    yuzu::server::auth::AuthManager auth;
    yuzu::server::auth::AutoApproveEngine approval;
    yuzu::server::detail::AgentServiceImpl service(registry, bus, false, auth, approval, h.metrics);
    service.set_response_store(&responses);
    service.set_execution_tracker(h.tracker.get());
    service.set_forensics_plugin_set(&yuzu::server::test::forensics_plugin_set());
    const std::string command = "cmd-1";
    service.record_command_dispatch(command, "echo", "sql", exec);
    using Frame = yuzu::agent::v1::CommandResponse;
    auto deliver = [&](const std::string& device, const Frame& frame) {
        Frame received;
        REQUIRE(received.ParseFromString(frame.SerializeAsString()));
        service.process_gateway_response(device, received);
    };
    auto make_answer = [&](const char* attempt) {
        yuzu::agent::ResponseFrameSequence seq{attempt};
        std::vector<Frame> frames;
        for (auto line : {"__schema__|name", "beta", "beta", "__total__|2"}) {
            auto frame = yuzu::agent::make_output_frame(command, "query", line);
            seq.stamp_output(frame);
            frames.push_back(std::move(frame));
        }
        auto terminal = yuzu::agent::make_final_frame(command, "query", 0);
        terminal.set_plugin_result_status(Frame::PLUGIN_RESULT_OK);
        seq.stamp_terminal(terminal, Frame::RESPONSE_COMPLETENESS_FULL);
        frames.push_back(std::move(terminal));
        return frames;
    };
    const auto first = make_answer(kFirstAttempt);
    const auto retry = make_answer(kRetryAttempt);
    for (int i : {0, 1, 1, 3, 4})
        deliver("gap", first[i]);
    for (int i : {0, 1})
        deliver("mixed", first[i]);
    for (int i : {2, 3, 4})
        deliver("mixed", retry[i]);
    for (int i : {0, 1, 1, 2, 3, 4, 4})
        deliver("repeat", first[i]);
    auto changed = first;
    changed[1].set_output("alpha"); // replacement text displayed to the operator
    changed[1].set_response_frame_repaired(true);
    changed.back().set_response_completeness(Frame::RESPONSE_COMPLETENESS_PARTIAL);
    for (const auto& frame : changed)
        deliver("repaired", frame);
    auto replay = changed[1];
    replay.set_response_frame_repaired(false);
    deliver("repaired", replay); // Replaying a repaired ordinal as clean cannot resurrect it.
    // An incomplete retry actually saw alpha. Its witness contradicts the complete
    // answer from the first attempt and must prevent a NONE membership.
    put_echo_frame(responses, exec, "partial-conflict", "__schema__|name\nbeta\n__total__|1", 1, 1);
    put_echo_frame(responses, exec, "partial-conflict", "__schema__|name\nalpha\n__total__|1",
                   1, 1, 2, kRetryAttempt);
    // A complete retry can resolve an incomplete predecessor. Two fully evidenced
    // attempts with opposite verdicts leave this device unresolved.
    put_echo_frame(responses, exec, "recover", "__schema__|name", 1);
    put_echo_frame(responses, exec, "recover", "__schema__|name\n__total__|0", 1, 1, 1, kRetryAttempt);
    put_echo_frame(responses, exec, "disagree", "__schema__|name\nbeta\nbeta\n__total__|2", 1, 1);
    put_echo_frame(responses, exec, "disagree", "__schema__|name\nalpha\n__total__|1", 1, 1, 1,
                   kRetryAttempt);
    put_echo_frame(responses, exec, "partial", "__schema__|name\nbeta\n__total__|1", 1, 1, 2);
    put_echo_frame(responses, exec, "no-terminal", "__schema__|name\nbeta\n__total__|1", 1);
    put_echo_frame(responses, exec, "literal", "__schema__|name", 1);
    put_echo_frame(responses, exec, "literal", "duplicate command still in flight", 2);
    put_echo_frame(responses, exec, "literal", "__total__|1", 3, 3);
    const auto members = result_set_members(
        responses, &yuzu::server::test::forensics_plugin_set(), pending.front());
    REQUIRE(members);
    CHECK(members->agents_failed == 9);
    REQUIRE(h.store->materialize(row->id, *members, members->agents_failed).has_value());
    const auto read = h.sink.dispatch("GET", "/api/v1/result-sets/" + row->id + "/members", "");
    REQUIRE(read);
    REQUIRE(read->status == 200);
    CHECK(nlohmann::json::parse(read->body).at("data").at("device_ids") ==
          std::vector<std::string>{"empty", "literal", "recover", "repeat"});
    auto verify_count = [&](const char* op, std::vector<std::string> expected) {
        auto counted = pending.front();
        counted.matcher = nlohmann::json{{"kind", "count_where"}, {"op", op}, {"n", 2},
                          {"where", {{"column", "name"}, {"op", "eq"}, {"value", "beta"}}}}.dump();
        const auto found = result_set_members(responses, &yuzu::server::test::forensics_plugin_set(),
                                              counted, 1, 100);
        REQUIRE(found);
        CHECK(static_cast<const std::vector<std::string>&>(*found) == expected);
    };
    verify_count("eq", {"repeat"});
    verify_count("ge", {"repeat"});
    auto witnessed = pending.front();
    witnessed.matcher = R"({"kind":"any","where":{"column":"name","op":"eq","value":"beta"}})";
    const auto found = result_set_members(responses, &yuzu::server::test::forensics_plugin_set(),
                                          witnessed, 1, 100);
    REQUIRE(found);
    CHECK(std::ranges::find(*found, "gap") != found->end());
    CHECK(std::ranges::find(*found, "mixed") != found->end());
    CHECK(std::ranges::find(*found, "no-terminal") != found->end());
    CHECK(std::ranges::find(*found, "repaired") != found->end());
    witnessed.matcher = R"({"kind":"any","where":{"column":"name","op":"eq","value":"alpha"}})";
    const auto alpha = result_set_members(responses, &yuzu::server::test::forensics_plugin_set(),
                                          witnessed, 1, 100);
    REQUIRE(alpha);
    CHECK(std::ranges::find(*alpha, "repaired") == alpha->end());
    CHECK(std::ranges::find(*alpha, "partial-conflict") == alpha->end());
    h.post("/api/v1/result-sets/from-echo-query",
        R"({"sql":"SELECT 1","matcher":{"kind":"none","where":{"and":[]}}})", status);
    CHECK(status == 400);
    CHECK(h.calls.size() == 1);
}

TEST_CASE("from-echo-query: parent_id scopes dispatch via from_result_set:",
          "[pg][result_set][async][echo]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    auto parent = h.seed_materialized("win-fleet", {"a1", "a2"});
    int status = 0;
    auto j = h.post("/api/v1/result-sets/from-echo-query",
                    R"({"sql":"SELECT 1","parent_id":")" + parent + R"("})", status);
    REQUIRE(status == 202);
    REQUIRE(h.calls.size() == 1);
    REQUIRE(h.calls[0].scope_expr == "from_result_set:" + parent);
    // Lineage: the new set's parent is the seeded set.
    auto row = get_ok(*h.store, j["data"]["id"].get<std::string>());
    REQUIRE(row->parent_id.has_value());
    REQUIRE(*row->parent_id == parent);
}

TEST_CASE("from-echo-query: parent alias is pre-resolved to canonical id",
          "[pg][result_set][async][echo][alias]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    auto canonical = h.seed_materialized("my-alias", {"a1"});
    int status = 0;
    // parent_id given as the human alias, not the rs_ id.
    auto j = h.post("/api/v1/result-sets/from-echo-query",
                    R"({"sql":"SELECT 1","parent_id":"my-alias"})", status);
    REQUIRE(status == 202);
    REQUIRE(h.calls[0].scope_expr == "from_result_set:" + canonical);
    REQUIRE(*get_ok(*h.store, j["data"]["id"].get<std::string>())->parent_id == canonical);
}

TEST_CASE("from-echo-query: unknown parent alias 404s, no dispatch",
          "[pg][result_set][async][echo][alias]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    int status = 0;
    h.post("/api/v1/result-sets/from-echo-query",
           R"({"sql":"SELECT 1","parent_id":"nonexistent-alias"})", status);
    REQUIRE(status == 404);
    REQUIRE(h.calls.empty());
}

TEST_CASE("from-echo-query: include_empty selects the any_response matcher",
          "[pg][result_set][async][echo]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    int status = 0;
    auto j = h.post("/api/v1/result-sets/from-echo-query",
                    R"({"sql":"SELECT 1","include_empty":true})", status);
    REQUIRE(status == 202);
    REQUIRE(get_ok(*h.store, j["data"]["id"].get<std::string>())->matcher.find("any_response") !=
            std::string::npos);
}

// #2146 Batch B2 Gate 4 unhappy-path fix: .value() throws nlohmann::json::
// type_error on a type mismatch rather than coercing - a non-boolean
// include_empty must be a clean 400, never an uncaught exception (matches
// MCP's identical fix on the same field, same handler shape).
TEST_CASE("from-echo-query: a non-boolean include_empty is refused with 400, never an "
          "uncaught nlohmann::json::type_error",
          "[pg][result_set][async][echo]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    int status = 0;
    h.post("/api/v1/result-sets/from-echo-query",
           R"({"sql":"SELECT 1","include_empty":"yes"})", status);
    CHECK(status == 400);
    CHECK(h.calls.empty());
}

TEST_CASE("from-echo-query: missing sql is 400, no dispatch", "[pg][result_set][async][echo]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    int status = 0;
    h.post("/api/v1/result-sets/from-echo-query", R"({"name":"x"})", status);
    REQUIRE(status == 400);
    REQUIRE(h.calls.empty());
}

TEST_CASE("from-echo-query: a type-mismatched sql is refused with 400, never an "
          "uncaught nlohmann::json::type_error",
          "[pg][result_set][async][echo][security][4406]") {
    // #4406 fix: body.value("sql", "") threw on a non-string sql rather than
    // coercing. Same guard shape as the pre-existing include_empty check
    // above, now applied to sql too.
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    int status = 0;
    auto j = h.post("/api/v1/result-sets/from-echo-query", R"({"sql":12345})", status);
    CHECK(status == 400);
    CHECK(h.calls.empty());
    CHECK(j["error"]["message"].get<std::string>().find("'sql' is required") != std::string::npos);
}

TEST_CASE("from-echo-query: a type-mismatched name is refused with 400, never an "
          "uncaught nlohmann::json::type_error",
          "[pg][result_set][async][echo][security][4406]") {
    // Adversarial-review finding: body.value("name", "") at the run_async call
    // site threw the same way sql/instruction_id did before #4406's fix -
    // missed in the first pass because name is passed inline as an argument,
    // not extracted into a named local like the other guarded fields.
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    int status = 0;
    auto j =
        h.post("/api/v1/result-sets/from-echo-query", R"({"sql":"SELECT 1","name":123})", status);
    CHECK(status == 400);
    CHECK(h.calls.empty());
    CHECK(j["error"]["message"].get<std::string>().find("name must be a JSON string") !=
          std::string::npos);
}

TEST_CASE("from-echo-query: an oversized name is refused with 400, never dispatched",
          "[pg][result_set][async][echo][security]") {
    // PR review finding: same missing kResultSetNameMaxLen length cap as
    // the generic create route's own oversized-name test.
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    nlohmann::json body;
    body["sql"] = "SELECT 1";
    body["name"] = std::string(257, 'n');
    int status = 0;
    auto j = h.post("/api/v1/result-sets/from-echo-query", body.dump(), status);
    CHECK(status == 400);
    CHECK(h.calls.empty());
    CHECK(j["error"]["message"].get<std::string>().find("name must be at most 256 bytes") !=
          std::string::npos);
}

TEST_CASE("#2500 — a supplied parent_id that names no parent is refused, not widened",
          "[pg][result_set][async][echo][targeting][security]") {
    // PG-port note (merge of #2500's dev-side case into the ADR-0036 branch):
    // the harness is now Postgres-backed, so the fixture preamble matches the
    // sibling cases and the case carries [pg] (shard-partition invariant —
    // it SKIPs without a DSN via YUZU_REQUIRE_PG_DB_TPL).
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    // parent_id IS the targeting argument on this route: present and non-empty
    // scopes the dispatch to that set's members via `from_result_set:`, absent
    // broadcasts to every connected agent. The guard used to be
    // `contains && is_string && !empty`, so a SUPPLIED parent_id that was
    // numeric or empty fell through to the untargeted arm — a caller who
    // believed it was narrowing to one result set dispatched to the whole
    // fleet instead. Same shape as the agent_ids defect on the two routes
    // #2500 names; found while auditing this call site for that fix.
    //
    // `h.calls.empty()` is the assertion that matters: a 400 that still
    // dispatched would leave the widening intact behind a better status code.
    SECTION("numeric parent_id") {
        AsyncHarness h(pool);
        int status = 0;
        h.post("/api/v1/result-sets/from-echo-query", R"({"sql":"SELECT 1","parent_id":123})",
               status);
        REQUIRE(status == 400);
        REQUIRE(h.calls.empty());
    }
    SECTION("empty-string parent_id") {
        AsyncHarness h(pool);
        int status = 0;
        h.post("/api/v1/result-sets/from-echo-query", R"({"sql":"SELECT 1","parent_id":""})",
               status);
        REQUIRE(status == 400);
        REQUIRE(h.calls.empty());
    }
    SECTION("explicit null parent_id") {
        // Rejected rather than read as "absent". A client that serialises an
        // unset field as null and one whose parent lookup returned nothing are
        // indistinguishable here, and only one of them wants the entire fleet.
        AsyncHarness h(pool);
        int status = 0;
        h.post("/api/v1/result-sets/from-echo-query", R"({"sql":"SELECT 1","parent_id":null})",
               status);
        REQUIRE(status == 400);
        REQUIRE(h.calls.empty());
    }
    SECTION("the refusal is counted and audited, not just returned") {
        // Governance found the first version of this guard emitted neither, so
        // the third and fourth instances of the defect class were invisible to
        // the alert the change ships. The reason label names the field that was
        // actually wrong: an earlier version reused `scope_empty`, which put a
        // field the caller never sent into the audit trail.
        AsyncHarness h(pool);
        int status = 0;
        h.post("/api/v1/result-sets/from-echo-query", R"({"sql":"SELECT 1","parent_id":123})",
               status);
        REQUIRE(status == 400);
        CHECK(h.metrics
                  .counter("yuzu_server_dispatch_target_rejected_total",
                           {{"route", "result_set_parent"}, {"reason", "parent_id_type"}})
                  .value() == 1.0);
    }
    SECTION("from-inventory-query — the fourth instance, its own code path") {
        // Not covered by the run_async guard: this producer has its own
        // parent_id block and was missed by the first round of the fix. It is
        // synchronous, so the consequence was a READ across every device rather
        // than a dispatch — narrower blast radius, same defect. Construct the
        // inventory dependency only in this section; the invalid parent is
        // rejected before the handler performs an inventory query.
        InventoryStore inventory{pool};
        REQUIRE(inventory.is_open());
        AsyncHarness h(pool, /*with_dispatch=*/true, &inventory);
        int status = 0;
        h.post("/api/v1/result-sets/from-inventory-query", R"({"query":"os=linux","parent_id":""})",
               status);
        REQUIRE(status == 400);
        CHECK(h.metrics
                  .counter("yuzu_server_dispatch_target_rejected_total",
                           {{"route", "result_set_parent"}, {"reason", "parent_id_empty"}})
                  .value() == 1.0);
    }
    SECTION("v1 inventory query: since and until are presence-tracked, until of zero and malformed "
            "bounds are a 400 (#4644)") {
        InventoryStore inventory{pool};
        REQUIRE(inventory.is_open());
        inventory.upsert("bound-agent-1", "bound_src", R"({"n":1})", 100);
        inventory.upsert("bound-agent-2", "bound_src", R"({"n":2})", 200);
        inventory.upsert("bound-agent-3", "bound_src", R"({"n":3})", 300);
        AsyncHarness h(pool, /*with_dispatch=*/true, &inventory);
        int status = 0;
        const auto rows = [&](const std::string& extra) -> std::size_t {
            auto j = h.post("/api/v1/inventory/query", R"({"plugin":"bound_src")" + extra + "}",
                            status);
            REQUIRE(status == 200);
            return j["data"].size();
        };
        CHECK(rows("") == 3);
        CHECK(rows(R"(,"since":0)") == 3);
        CHECK(rows(R"(,"since":200)") == 2);
        CHECK(rows(R"(,"until":200)") == 2);
        CHECK(rows(R"(,"since":200,"until":200)") == 1);
        for (const char* bad : {R"({"until":0})", R"({"until":-5})", R"({"since":-1})",
                                R"({"since":"1"})", R"({"until":null})", R"({"since":1.5})",
                                R"({"since":0,"until":0})",
                                R"({"until":18446744073709551615})"}) {
            INFO(bad);
            h.post("/api/v1/inventory/query", bad, status);
            CHECK(status == 400);
        }
        // Valid JSON that is not an object used to reach body.value() and answer a bare 500.
        for (const char* bad : {"[]", "null", "5", R"("x")", "true"}) {
            INFO(bad);
            h.post("/api/v1/inventory/query", bad, status);
            CHECK(status == 400);
        }
    }
    SECTION("v1 inventory query: limit is read as 64 bits, clamps above 1000 and a zero, negative "
            "or non-integer value is a 400 (#4644)") {
        InventoryStore inventory{pool};
        REQUIRE(inventory.is_open());
        inventory.upsert("limit-agent-1", "limit_src", R"({"n":1})", 100);
        inventory.upsert("limit-agent-2", "limit_src", R"({"n":2})", 200);
        inventory.upsert("limit-agent-3", "limit_src", R"({"n":3})", 300);
        AsyncHarness h(pool, /*with_dispatch=*/true, &inventory);
        int status = 0;
        const auto rows = [&](const std::string& limit) -> std::size_t {
            const std::string extra = limit.empty() ? "" : R"(,"limit":)" + limit;
            auto j = h.post("/api/v1/inventory/query", R"({"plugin":"limit_src")" + extra + "}",
                            status);
            REQUIRE(status == 200);
            return j["data"].size();
        };
        CHECK(rows("") == 3); // absent: the default of 100
        CHECK(rows("2") == 2);
        CHECK(rows("1") == 1);
        // 4294967297 wrapped to 1 through the int read and answered one row.
        CHECK(rows("4294967297") == 3);
        CHECK(rows("18446744073709551615") == 3);
        CHECK(rows("1000") == 3);
        CHECK(rows("1001") == 3); // above the cap clamps, it is not a 400
        for (const char* bad : {R"({"limit":0})", R"({"limit":-1})", R"({"limit":"5"})",
                                R"({"limit":5.5})", R"({"limit":null})", R"({"limit":true})"}) {
            INFO(bad);
            h.post("/api/v1/inventory/query", bad, status);
            CHECK(status == 400);
        }
    }
    SECTION("from-inventory-query refuses a byte-capped read without creating a set") {
        InventoryStore inventory{pool};
        REQUIRE(inventory.is_open());
        auto lease = pool.acquire();
        REQUIRE(lease);
        // Nine devices, each under the per-device limit, together over the 8 MiB budget.
        auto seeded = yuzu::server::pg::exec_params(
            lease.get(),
            "INSERT INTO inventory_store.inventory_data "
            "(agent_id, plugin, data_json, collected_at) "
            "SELECT 'byte-' || g, 'custom_large', repeat('x', 1000000), 1 "
            "FROM generate_series(1, 9) AS g",
            std::vector<std::string>{});
        REQUIRE(seeded.status() == PGRES_COMMAND_OK);
        lease.reset();

        AsyncHarness h(pool, /*with_dispatch=*/true, &inventory);
        int status = 0;
        auto query = h.post("/api/v1/inventory/query", R"({"limit":10})", status);
        REQUIRE(status == 200);
        CHECK(query["result_truncated_by_cap"] == true);
        REQUIRE(query["data"].is_array());
        CHECK(query["data"].size() == 8);

        auto refused = h.post("/api/v1/result-sets/from-inventory-query",
                              R"({"name":"must-not-exist"})", status);
        REQUIRE(status == 503);
        // UP-9: the refusal names WHICH cap cut the read, and a retry will not change it.
        const auto message = refused["error"]["message"].get<std::string>();
        CHECK(message.starts_with("INVENTORY_QUERY_TRUNCATED: byte_cap."));
        CHECK(message.find("row cap") == std::string::npos);
        CHECK(refused["error"]["retry_after_ms"].is_null());
        const auto remediation = refused["error"]["remediation"].get<std::string>();
        CHECK(remediation.starts_with("no change to this request"));
        CHECK(remediation.find("POST /api/v1/result-sets (device_ids)") != std::string::npos);
        REQUIRE_FALSE(h.audits.empty());
        CHECK(h.audits.back().result == "failure");
        CHECK(h.audits.back().detail ==
              "reason=query_truncated source_kind=inventory_query cap=byte_cap");
        std::string next;
        CHECK(h.store->list_by_owner("operator-1", "", 50, next).empty());

        // evaluate over the same read says byte_cap, not row_cap, and is not an empty "all clear".
        auto evaluated = h.post(
            "/api/v1/inventory/evaluate",
            R"({"conditions":[{"plugin":"custom_large","field":"f","op":"exists","value":""}]})",
            status);
        REQUIRE(status == 200);
        CHECK(evaluated["truncated"] == true);
        CHECK(evaluated["truncated_reason"] == "byte_cap");
        CHECK(evaluated["result_truncated_by_cap"] == true);
    }
    SECTION("from-inventory-query rejects an oversized conditions[] array before "
            "evaluating it, never creates a set") {
        // Gate 8 fix (#2146 Batch B2 follow-up): the kMaxInventoryConditions
        // pre-check itself had no red->green coverage - only the underlying
        // evaluate_inventory() backstop was implicitly reachable. This proves
        // the REST twin's own 400 fires, not merely that a huge array doesn't
        // crash the process.
        InventoryStore inventory{pool};
        REQUIRE(inventory.is_open());
        AsyncHarness h(pool, /*with_dispatch=*/true, &inventory);
        nlohmann::json conditions = nlohmann::json::array();
        for (int i = 0; i < 501; ++i)
            conditions.push_back({{"plugin", "p"}, {"field", "f"}, {"op", "eq"}, {"value", "v"}});
        nlohmann::json body;
        body["name"] = "must-not-exist";
        body["conditions"] = conditions;
        int status = 0;
        h.post("/api/v1/result-sets/from-inventory-query", body.dump(), status);
        REQUIRE(status == 400);
        std::string next;
        CHECK(h.store->list_by_owner("operator-1", "", 50, next).empty());
    }
    SECTION("a non-object body is refused, not read as an absent parent_id") {
        AsyncHarness h(pool);
        int status = 0;
        h.post("/api/v1/result-sets/from-echo-query", R"(["sql"])", status);
        REQUIRE(status == 400);
        CHECK(h.calls.empty());
    }
    SECTION("omitting parent_id still broadcasts — the over-broadness guard") {
        AsyncHarness h(pool);
        int status = 0;
        h.post("/api/v1/result-sets/from-echo-query", R"({"sql":"SELECT 1"})", status);
        REQUIRE(status == 202);
        REQUIRE(h.calls.size() == 1);
        REQUIRE(h.calls[0].scope_expr == "__all__");
    }
}

// #4734: the shared run_async engine had no length bound on parent_id at
// all -- an oversized value was copied verbatim into the persisted
// source_payload's scope_input_id (both producer routes' own
// payload["scope_input_id"] = ... lines) with no cap, and the request
// otherwise proceeded through resolve_owned_parent/dispatch. Both producers
// funnel through the same run_async closure, so one fix covers both -
// exercised here on both routes to pin that.
TEST_CASE("#4734 — an oversized parent_id is refused before dispatch, on all three "
          "affected routes",
          "[pg][result_set][async][security][4734]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    const std::string big(65, 'p');
    const std::string exact(yuzu::server::mcp::kResultSetParentIdMaxLen, 'p');

    SECTION("from-echo-query") {
        AsyncHarness h(pool);
        int status = 0;
        nlohmann::json body;
        body["sql"] = "SELECT 1";
        body["parent_id"] = big;
        auto j = h.post("/api/v1/result-sets/from-echo-query", body.dump(), status);
        REQUIRE(status == 400);
        CHECK(j["error"]["message"].get<std::string>().find(
                  "parent_id must be at most 64 bytes") != std::string::npos);
        REQUIRE(h.calls.empty());
    }
    SECTION("from-echo-query -- exactly 64 bytes clears the length cap (boundary, "
            "404s on ownership since it's a random unowned id, but never the "
            "length-cap 400)") {
        AsyncHarness h(pool);
        int status = 0;
        nlohmann::json body;
        body["sql"] = "SELECT 1";
        body["parent_id"] = exact;
        auto j = h.post("/api/v1/result-sets/from-echo-query", body.dump(), status);
        REQUIRE(status == 404);
        CHECK(j["error"]["message"].get<std::string>().find(
                  "parent_id must be at most 64 bytes") == std::string::npos);
        REQUIRE(h.calls.empty());
    }
    SECTION("from-instruction-result") {
        AsyncHarness h(pool);
        auto iid = make_instruction(*h.instr);
        int status = 0;
        nlohmann::json body;
        body["instruction_id"] = iid;
        body["parent_id"] = big;
        auto j = h.post("/api/v1/result-sets/from-instruction-result", body.dump(), status);
        REQUIRE(status == 400);
        CHECK(j["error"]["message"].get<std::string>().find(
                  "parent_id must be at most 64 bytes") != std::string::npos);
        REQUIRE(h.calls.empty());
    }
    SECTION("from-instruction-result -- exactly 64 bytes clears the length cap "
            "(boundary)") {
        AsyncHarness h(pool);
        auto iid = make_instruction(*h.instr);
        int status = 0;
        nlohmann::json body;
        body["instruction_id"] = iid;
        body["parent_id"] = exact;
        auto j = h.post("/api/v1/result-sets/from-instruction-result", body.dump(), status);
        REQUIRE(status == 404);
        CHECK(j["error"]["message"].get<std::string>().find(
                  "parent_id must be at most 64 bytes") == std::string::npos);
        REQUIRE(h.calls.empty());
    }
    SECTION("from-inventory-query -- a fifth site the #4307 brief didn't name, found "
            "while verifying the other four: this REST route had no parent_id length "
            "bound at all (its MCP twin already checks it), so an oversized value was "
            "copied verbatim into the persisted body[\"scope_input_id\"]") {
        InventoryStore inventory{pool};
        REQUIRE(inventory.is_open());
        AsyncHarness h(pool, /*with_dispatch=*/true, &inventory);
        int status = 0;
        nlohmann::json body;
        body["name"] = "must-not-exist";
        body["conditions"] = nlohmann::json::array(
            {{{"plugin", "os_info"}, {"field", "platform"}, {"op", "=="}, {"value", "linux"}}});
        body["parent_id"] = big;
        auto j = h.post("/api/v1/result-sets/from-inventory-query", body.dump(), status);
        REQUIRE(status == 400);
        CHECK(j["error"]["message"].get<std::string>().find(
                  "parent_id must be at most 64 bytes") != std::string::npos);
        std::string next;
        CHECK(h.store->list_by_owner("operator-1", "", 50, next).empty());
    }
    SECTION("from-inventory-query -- exactly 64 bytes clears the length cap "
            "(boundary, 404s on ownership)") {
        InventoryStore inventory{pool};
        REQUIRE(inventory.is_open());
        AsyncHarness h(pool, /*with_dispatch=*/true, &inventory);
        int status = 0;
        nlohmann::json body;
        body["name"] = "must-not-exist";
        body["conditions"] = nlohmann::json::array(
            {{{"plugin", "os_info"}, {"field", "platform"}, {"op", "=="}, {"value", "linux"}}});
        body["parent_id"] = exact;
        auto j = h.post("/api/v1/result-sets/from-inventory-query", body.dump(), status);
        REQUIRE(status == 404);
        CHECK(j["error"]["message"].get<std::string>().find(
                  "parent_id must be at most 64 bytes") == std::string::npos);
        std::string next;
        CHECK(h.store->list_by_owner("operator-1", "", 50, next).empty());
    }
}

// #4734 alias-length regression: `parent_id` accepts either a canonical
// `rs_...` id or a per-operator alias (the set's own `name`, valid up to
// kResultSetNameMaxLen == 256 bytes). The new 64-byte kResultSetParentIdMaxLen
// bound is checked BEFORE alias resolution is attempted, so a real,
// previously-working alias between 65 and 256 bytes is now refused rather
// than resolved. This is the actual behaviour-changing case the fix
// introduces (see changelog.d and docs/user-manual/server-admin.md's vNEXT
// entry) -- it had zero test coverage until now.
TEST_CASE("from-echo-query: a real alias longer than 64 bytes is refused before "
          "resolution is attempted (the #4734 alias-length regression)",
          "[pg][result_set][async][echo][alias][4734]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    const std::string long_alias(100, 'n');
    h.seed_materialized(long_alias, {"a1"});

    int status = 0;
    nlohmann::json body;
    body["sql"] = "SELECT 1";
    body["parent_id"] = long_alias;
    auto j = h.post("/api/v1/result-sets/from-echo-query", body.dump(), status);
    REQUIRE(status == 400);
    CHECK(j["error"]["message"].get<std::string>().find("parent_id must be at most 64 bytes") !=
          std::string::npos);
    REQUIRE(h.calls.empty());
}

TEST_CASE("from-echo-query: zero agents reached is 503, execution cancelled, no pending row",
          "[pg][result_set][async][echo]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    h.dispatch_sent = 0; // dispatch reaches nobody
    int status = 0;
    h.post("/api/v1/result-sets/from-echo-query", R"({"sql":"SELECT 1"})", status);
    REQUIRE(status == 503);
    REQUIRE(h.calls.size() == 1); // dispatch was attempted
    // No pending set persisted (the operator gets a clean failure, not a row
    // that idles to the timeout).
    std::string next;
    REQUIRE(h.store->list_by_owner("operator-1", "", 50, next).empty());
}

TEST_CASE("from-echo-query: dispatch throw is 500, execution cancelled",
          "[pg][result_set][async][echo]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    h.dispatch_throws = true;
    int status = 0;
    h.post("/api/v1/result-sets/from-echo-query", R"({"sql":"SELECT 1"})", status);
    REQUIRE(status == 500);
    std::string next;
    REQUIRE(h.store->list_by_owner("operator-1", "", 50, next).empty());
}

// #4982: mark_cancelled / set_agents_targeted were log-only on failure at
// every call site. These two tests force each call to fail deterministically
// (the established LOCK TABLE + short lock_timeout_ms technique, against
// execution_tracker.executions this time — a different table/store than the
// result_set_store.* locks every other test in this file uses) and assert
// the new yuzu_exec_tracker_bookkeeping_failed_total{op,surface="rest"}
// counter.
TEST_CASE("from-echo-query: zero agents reached AND mark_cancelled itself failing counts "
          "yuzu_exec_tracker_bookkeeping_failed_total{op=mark_cancelled,surface=rest} (#4982)",
          "[pg][result_set][async][echo][4982]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4, .lock_timeout_ms = 100}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    h.dispatch_sent = 0; // dispatch reaches nobody -> handler calls mark_cancelled

    // Lock execution_tracker.executions from a second connection INSIDE the
    // fake dispatch closure -- fires after the (already-passed) quota check,
    // strictly before the handler's own mark_cancelled UPDATE runs.
    PgConn locker{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(locker.get()) == CONNECTION_OK);
    h.on_dispatch = [&] {
        REQUIRE(pg::exec_params(locker.get(), "BEGIN", std::vector<std::string>{}).status() ==
                PGRES_COMMAND_OK);
        REQUIRE(pg::exec_params(locker.get(),
                                "LOCK TABLE execution_tracker.executions IN ACCESS "
                                "EXCLUSIVE MODE",
                                std::vector<std::string>{})
                    .status() == PGRES_COMMAND_OK);
    };

    int status = 0;
    h.post("/api/v1/result-sets/from-echo-query", R"({"sql":"SELECT 1"})", status);
    REQUIRE(status == 503); // unchanged -- mark_cancelled's own failure is silent to the caller

    REQUIRE(pg::exec_params(locker.get(), "ROLLBACK", std::vector<std::string>{}).status() ==
            PGRES_COMMAND_OK);

    CHECK(h.metrics
              .counter("yuzu_exec_tracker_bookkeeping_failed_total",
                       {{"op", "mark_cancelled"}, {"surface", "rest"}})
              .value() == 1.0);
    CHECK(h.metrics
              .counter("yuzu_exec_tracker_bookkeeping_failed_total",
                       {{"op", "set_agents_targeted"}, {"surface", "rest"}})
              .value() == 0.0);
}

TEST_CASE("from-echo-query: set_agents_targeted failing after a real dispatch counts "
          "yuzu_exec_tracker_bookkeeping_failed_total{op=set_agents_targeted,surface=rest} "
          "(#4982)",
          "[pg][result_set][async][echo][4982]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4, .lock_timeout_ms = 100}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool); // default dispatch_sent = 2 (a real dispatch)

    PgConn locker{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(locker.get()) == CONNECTION_OK);
    h.on_dispatch = [&] {
        REQUIRE(pg::exec_params(locker.get(), "BEGIN", std::vector<std::string>{}).status() ==
                PGRES_COMMAND_OK);
        REQUIRE(pg::exec_params(locker.get(),
                                "LOCK TABLE execution_tracker.executions IN ACCESS "
                                "EXCLUSIVE MODE",
                                std::vector<std::string>{})
                    .status() == PGRES_COMMAND_OK);
    };

    int status = 0;
    h.post("/api/v1/result-sets/from-echo-query",
          R"({"sql":"SELECT 1","name":"targetedfail"})", status);
    // set_agents_targeted's own failure is swallowed to the caller too -- the
    // row still lands pending (create_pending only touches result_set_store's
    // own, unlocked, schema).
    REQUIRE(status == 202);

    REQUIRE(pg::exec_params(locker.get(), "ROLLBACK", std::vector<std::string>{}).status() ==
            PGRES_COMMAND_OK);

    CHECK(h.metrics
              .counter("yuzu_exec_tracker_bookkeeping_failed_total",
                       {{"op", "set_agents_targeted"}, {"surface", "rest"}})
              .value() == 1.0);
    CHECK(h.metrics
              .counter("yuzu_exec_tracker_bookkeeping_failed_total",
                       {{"op", "mark_cancelled"}, {"surface", "rest"}})
              .value() == 0.0);
}

TEST_CASE("from-echo-query: 503 when command dispatch is unwired", "[pg][result_set][async][echo]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool, /*with_dispatch=*/false);
    int status = 0;
    h.post("/api/v1/result-sets/from-echo-query", R"({"sql":"SELECT 1"})", status);
    REQUIRE(status == 503);
}

TEST_CASE("from-instruction-result: 202 pending with operator matcher persisted",
          "[pg][result_set][async][instruction]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    auto iid = make_instruction(*h.instr);
    int status = 0;
    std::string body =
        R"({"instruction_id":")" + iid +
        R"(","params":{"path":"/x"},"matcher":{"column":"sha256","op":"in","value_set":["bad"]}})";
    auto j = h.post("/api/v1/result-sets/from-instruction-result", body, status);
    REQUIRE(status == 202);
    REQUIRE(j["data"]["source_kind"] == "instruction_result");
    // Dispatch used the definition's plugin/action and the params.
    REQUIRE(h.calls.size() == 1);
    REQUIRE(h.calls[0].plugin == "filehash");
    REQUIRE(h.calls[0].action == "check");
    REQUIRE(h.calls[0].params.at("path") == "/x");
    // The operator's column matcher is stored verbatim on the pending row.
    auto row = get_ok(*h.store, j["data"]["id"].get<std::string>());
    REQUIRE(row->matcher.find("sha256") != std::string::npos);
    REQUIRE(row->matcher.find("value_set") != std::string::npos);
}

TEST_CASE("from-instruction-result: a Forensics-tier plugin is refused before any execution "
          "row or dispatch and an ordinary plugin proceeds",
          "[pg][result_set][async][instruction][forensics]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool, true, nullptr, true, true, true, /*with_forensics_set=*/true);
    const auto forensics_id = make_instruction(*h.instr, yuzu::server::test::kForensicsPlugin);
    int status = 0;
    auto j = h.post("/api/v1/result-sets/from-instruction-result",
                    R"({"instruction_id":")" + forensics_id + R"("})", status);
    REQUIRE(status == 400);
    CHECK(j["error"]["message"].get<std::string>().find(
              std::string(yuzu::server::kSourceNotSupportedMessage)) != std::string::npos);
    CHECK(h.calls.empty());                         // nothing was sent
    CHECK(h.tracker->query_executions({}).empty()); // and no execution row was created
    REQUIRE_FALSE(h.audits.empty());
    CHECK(h.audits.back().result == "denied");
    CHECK(h.audits.back().detail.find("reason=forensics_source") != std::string::npos);

    // The control: an ordinary plugin on the same harness is dispatched.
    const auto ordinary_id = make_instruction(*h.instr, yuzu::server::test::kOrdinaryPlugin);
    j = h.post("/api/v1/result-sets/from-instruction-result",
               R"({"instruction_id":")" + ordinary_id + R"("})", status);
    REQUIRE(status == 202);
    CHECK(h.calls.size() == 1);
}

TEST_CASE("from-instruction-result: a column matcher is bound to the declared columns; "
          "caller-supplied server-authored keys are refused",
          "[pg][result_set][async][instruction]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    auto iid = make_cert_instruction(*h.instr);
    int status = 0;
    auto j = h.post("/api/v1/result-sets/from-instruction-result",
                    R"({"instruction_id":")" + iid +
                        R"(","matcher":{"column":"issuer","op":"contains","value":"eMudhra"}})",
                    status);
    REQUIRE(status == 202);
    auto row = get_ok(*h.store, j["data"]["id"].get<std::string>());
    auto stored = nlohmann::json::parse(row->matcher);
    CHECK(stored["declared_columns"] ==
          nlohmann::json::array({"subject", "issuer", "thumbprint"}));
    CHECK(stored["plugin"] == "os_info");
    CHECK(stored["column"] == "issuer");

    // A column the definition does not declare: stored unchanged.
    j = h.post("/api/v1/result-sets/from-instruction-result",
               R"({"instruction_id":")" + iid + R"(","matcher":{"column":"nope","op":"exists"}})",
               status);
    REQUIRE(status == 202);
    stored = nlohmann::json::parse(get_ok(*h.store, j["data"]["id"].get<std::string>())->matcher);
    CHECK_FALSE(stored.contains("declared_columns"));
    CHECK_FALSE(stored.contains("plugin"));

    const auto calls_before = h.calls.size();
    for (const char* key : {"declared_columns", "plugin"}) {
        const std::string val = std::string(key) == "plugin" ? "\"x\"" : "[\"issuer\"]";
        j = h.post("/api/v1/result-sets/from-instruction-result",
                   R"({"instruction_id":")" + iid +
                       R"(","matcher":{"column":"issuer","op":"exists",")" + key + R"(":)" + val +
                       "}}",
                   status);
        CHECK(status == 400);
        CHECK(j["error"]["message"].get<std::string>().find(key) != std::string::npos);
    }
    CHECK(h.calls.size() == calls_before); // nothing dispatched
}

// #4644: an echo_rows_ge matcher's `n` is stored on the pending row and read by the maintenance
// tick. A wrong-typed n used to throw out of that tick on every pass; -1 admitted every responder.
// It is now refused here, before anything is dispatched or stored.
TEST_CASE("from-instruction-result: a malformed or oversized matcher is refused with 400 and "
          "dispatches nothing (#4644, #6478)",
          "[pg][result_set][async][instruction][numeric_params]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    {
        // The matcher is refused ahead of the instruction store as well: with none wired a field
        // over its bound is still the permanent 400, and a well-formed request gets the 503.
        AsyncHarness unwired(pool, true, nullptr, true, true, true, false,
                             /*with_instruction_store=*/false);
        const std::string route = "/api/v1/result-sets/from-instruction-result";
        int status = 0;
        unwired.post(route,
                     R"({"instruction_id":"x","matcher":{"op":")" +
                         std::string(rs_matcher::kMatcherOpMaxBytes + 1, 'x') + R"("}})",
                     status);
        CHECK(status == 400);
        unwired.post(route, R"({"instruction_id":"x","matcher":{"op":"eq"}})", status);
        CHECK(status == 503);
    }
    AsyncHarness h(pool);
    auto iid = make_instruction(*h.instr);
    for (const char* n :
         {"4294967297", "9223372036854775808", "18446744073709551615", "-1", "0", "1e3", "5.5",
          "\"7\"", "\"\"", "null", "true", "[]", "{}"}) {
        const std::string body = R"({"instruction_id":")" + iid +
                                 R"(","matcher":{"kind":"echo_rows_ge","n":)" + n + "}}";
        INFO(body);
        int status = 0;
        auto j = h.post("/api/v1/result-sets/from-instruction-result", body, status);
        CHECK(status == 400);
        CHECK(j["error"]["message"].get<std::string>().find("matcher.n") != std::string::npos);
    }
    // A PRESENT matcher that is not a JSON object, or whose kind is not a string, used to be
    // dropped silently, i.e. "accept every responder". Both are refused now.
    for (const char* m : {"\"x\"", "5", "[]", "null", "true", "{\"kind\":1}", "{\"kind\":null}",
                          "{\"column\":5,\"op\":\"eq\"}", "{\"column\":\"c\",\"op\":[]}",
                          "{\"column\":\"c\",\"op\":\"eq\",\"value\":5}"}) {
        const std::string body =
            R"({"instruction_id":")" + iid + R"(","matcher":)" + m + "}";
        INFO(body);
        int status = 0;
        auto j = h.post("/api/v1/result-sets/from-instruction-result", body, status);
        CHECK(status == 400);
        CHECK(j["error"]["message"].get<std::string>().find("matcher") != std::string::npos);
    }
    // A matcher over the size bound is refused with the one text the MCP twin also sends: a
    // permanent input error, answered before the definition is looked up (an unknown id too).
    for (const std::string& id : {iid, std::string("no-such-instruction")}) {
        INFO(id);
        const std::string body = R"({"instruction_id":")" + id +
                                 R"(","matcher":{"column":"c","op":"in","value_set":[")" +
                                 std::string(rs_matcher::kMatcherMaxBytes, 'v') + R"("]}})";
        int status = 0;
        auto j = h.post("/api/v1/result-sets/from-instruction-result", body, status);
        CHECK(status == 400);
        CHECK(j["error"]["message"] ==
              "RESULT_SET_BAD_REQUEST: matcher exceeds 65536 bytes as compact JSON");
        CHECK_FALSE(j["error"]["correlation_id"].get<std::string>().empty());
        CHECK(j["error"].at("retry_after_ms").is_null());
    }
    // A column, op or value over its byte bound is refused the same way, with the MCP tool's
    // text behind this route's prefix. Exactly at the bound the matcher is admitted, so the
    // unknown id is what answers (404).
    struct Field {
        const char* key;
        std::size_t bound;
    };
    for (const Field& f : {Field{"column", rs_matcher::kMatcherColumnMaxBytes},
                           Field{"op", rs_matcher::kMatcherOpMaxBytes},
                           Field{"value", rs_matcher::kMatcherValueMaxBytes}}) {
        INFO(f.key);
        nlohmann::json body{{"instruction_id", "no-such-instruction"},
                            {"matcher", {{"column", "c"}, {"op", "eq"}, {"value", "v"}}}};
        body["matcher"][f.key] = std::string(f.bound, 'x');
        int status = 0;
        h.post("/api/v1/result-sets/from-instruction-result", body.dump(), status);
        CHECK(status == 404);
        body["matcher"][f.key] = std::string(f.bound + 1, 'x');
        for (const std::string& id : {iid, std::string("no-such-instruction")}) {
            INFO(id);
            body["instruction_id"] = id;
            auto j = h.post("/api/v1/result-sets/from-instruction-result", body.dump(), status);
            CHECK(status == 400);
            CHECK(j["error"]["message"] ==
                  "RESULT_SET_BAD_REQUEST: a matcher field exceeds its bound "
                  "(column<=128, op<=32, value<=512 bytes)");
            CHECK_FALSE(j["error"]["correlation_id"].get<std::string>().empty());
            CHECK(j["error"].at("retry_after_ms").is_null());
        }
    }
    CHECK(h.calls.empty());
    CHECK(h.store->list_pending().empty());

    // A well-formed threshold still admits and is stored verbatim.
    int status = 0;
    auto j = h.post("/api/v1/result-sets/from-instruction-result",
                    R"({"instruction_id":")" + iid + R"(","matcher":{"kind":"echo_rows_ge","n":2}})",
                    status);
    REQUIRE(status == 202);
    CHECK(h.calls.size() == 1);
    auto row = get_ok(*h.store, j["data"]["id"].get<std::string>());
    CHECK(row->matcher.find("\"n\":2") != std::string::npos);
}

TEST_CASE("from-instruction-result: unknown instruction_id 404s",
          "[pg][result_set][async][instruction]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    int status = 0;
    h.post("/api/v1/result-sets/from-instruction-result", R"({"instruction_id":"does-not-exist"})",
           status);
    REQUIRE(status == 404);
    REQUIRE(h.calls.empty());
}

TEST_CASE("from-instruction-result: a type-mismatched instruction_id is refused with "
          "400, never an uncaught nlohmann::json::type_error",
          "[pg][result_set][async][instruction][security][4406]") {
    // #4406 fix: body.value("instruction_id", "") threw on a non-string
    // instruction_id rather than coercing - it now falls through to the
    // pre-existing "is required" 400, same as an absent field.
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    int status = 0;
    auto j =
        h.post("/api/v1/result-sets/from-instruction-result", R"({"instruction_id":12345})", status);
    CHECK(status == 400);
    CHECK(h.calls.empty());
    CHECK(j["error"]["message"].get<std::string>().find("'instruction_id' is required") !=
          std::string::npos);
}

TEST_CASE("from-instruction-result: a type-mismatched name is refused with 400, "
          "never an uncaught nlohmann::json::type_error",
          "[pg][result_set][async][instruction][security][4406]") {
    // Adversarial-review finding, same as from-echo-query's sibling test above.
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    auto iid = make_instruction(*h.instr);
    nlohmann::json body;
    body["instruction_id"] = iid;
    body["name"] = 123;
    int status = 0;
    auto j = h.post("/api/v1/result-sets/from-instruction-result", body.dump(), status);
    CHECK(status == 400);
    CHECK(h.calls.empty());
    CHECK(j["error"]["message"].get<std::string>().find("name must be a JSON string") !=
          std::string::npos);
}

TEST_CASE("from-instruction-result: an oversized name is refused with 400, never "
          "dispatched",
          "[pg][result_set][async][instruction][security]") {
    // PR review finding: same missing kResultSetNameMaxLen length cap as
    // the generic create route's own oversized-name test.
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    auto iid = make_instruction(*h.instr);
    nlohmann::json body;
    body["instruction_id"] = iid;
    body["name"] = std::string(257, 'n');
    int status = 0;
    auto j = h.post("/api/v1/result-sets/from-instruction-result", body.dump(), status);
    CHECK(status == 400);
    CHECK(h.calls.empty());
    CHECK(j["error"]["message"].get<std::string>().find("name must be at most 256 bytes") !=
          std::string::npos);
}

TEST_CASE("from-instruction-result: a non-object params is refused with 400, not "
          "silently dispatched with an empty params map",
          "[pg][result_set][async][instruction][security][4373]") {
    // Gate 4 unhappy-path fix: params gated on is_object() skipped every
    // bound check AND the params-map-build loop, so a string/array/number
    // params silently dispatched with an EMPTY map while persisting the
    // wrong-shaped value verbatim and unbounded.
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    auto iid = make_instruction(*h.instr);
    nlohmann::json body;
    body["instruction_id"] = iid;
    body["params"] = std::string(4 * 1024 * 1024 - 100, 'A');
    int status = 0;
    auto j = h.post("/api/v1/result-sets/from-instruction-result", body.dump(), status);
    REQUIRE(status == 400);
    REQUIRE(h.calls.empty());
    REQUIRE(j["error"]["message"].get<std::string>().find("'params' must be a JSON object") !=
            std::string::npos);
}

// #4373-class fix, sibling-handler closure (flagged by governance Gate 2's
// mandatory sibling-handler sweep, PR#4373 follow-on): from-instruction-result
// had NO bound at all on instruction_id/params at creation time, unlike
// re-eval which this PR bounds against a stored payload - closing that
// smuggle-then-reeval path left the DIRECT one-step path open. These four
// mirror re-eval's own bound-check coverage; each asserts the specific
// message, since a bare 400+no-dispatch alone doesn't distinguish the NEW
// bound check from the pre-existing "unknown instruction_id" 404 fallback's
// neighbouring 400 paths (missing/empty instruction_id, invalid JSON).

TEST_CASE("from-instruction-result: an oversized instruction_id is refused, "
          "never dispatched",
          "[pg][result_set][async][instruction][security][4373]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    nlohmann::json body;
    body["instruction_id"] = std::string(257, 'q');
    int status = 0;
    auto j = h.post("/api/v1/result-sets/from-instruction-result", body.dump(), status);
    REQUIRE(status == 400);
    REQUIRE(h.calls.empty());
    REQUIRE(j["error"]["message"].get<std::string>().find("must be at most 256 bytes") !=
            std::string::npos);
}

TEST_CASE("from-instruction-result: a 256-byte instruction_id passes the "
          "length guard and reaches the not-found fallback",
          "[pg][result_set][async][instruction][security][4373]") {
    // The 256-byte boundary itself must be ACCEPTED (only >256 is rejected,
    // per kInstructionIdMaxLen) - but InstructionStore caps a real
    // definition id at 128 characters, so no registered instruction can
    // ever be 256 bytes long. Proving acceptance-at-the-boundary therefore
    // means proving the length check did NOT fire (no "must be at most 256
    // bytes" message) and the request instead reaches the pre-existing
    // INSTRUCTION_NOT_FOUND 404, not that it dispatched.
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    nlohmann::json body;
    body["instruction_id"] = std::string(256, 'q');
    int status = 0;
    auto j = h.post("/api/v1/result-sets/from-instruction-result", body.dump(), status);
    REQUIRE(status == 404);
    REQUIRE(h.calls.empty());
    REQUIRE(j["error"]["message"].get<std::string>().find("must be at most 256 bytes") ==
            std::string::npos);
    REQUIRE(j["error"]["message"].get<std::string>().find("INSTRUCTION_NOT_FOUND") !=
            std::string::npos);
}

TEST_CASE("from-instruction-result: an over-keyed params object is refused, "
          "never dispatched",
          "[pg][result_set][async][instruction][security][4373]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    auto iid = make_instruction(*h.instr);
    nlohmann::json body;
    body["instruction_id"] = iid;
    nlohmann::json params = nlohmann::json::object();
    for (int i = 0; i < 33; ++i)
        params[std::format("k{}", i)] = "v";
    body["params"] = params;
    int status = 0;
    auto j = h.post("/api/v1/result-sets/from-instruction-result", body.dump(), status);
    REQUIRE(status == 400);
    REQUIRE(h.calls.empty());
    REQUIRE(j["error"]["message"].get<std::string>().find("params must have at most 32 keys") !=
            std::string::npos);
}

TEST_CASE("from-instruction-result: an oversized params key is refused, "
          "never dispatched",
          "[pg][result_set][async][instruction][security][4373]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    auto iid = make_instruction(*h.instr);
    nlohmann::json body;
    body["instruction_id"] = iid;
    body["params"] = {{std::string(257, 'k'), "v"}};
    int status = 0;
    auto j = h.post("/api/v1/result-sets/from-instruction-result", body.dump(), status);
    REQUIRE(status == 400);
    REQUIRE(h.calls.empty());
    REQUIRE(j["error"]["message"].get<std::string>().find("a params key exceeds 256 bytes") !=
            std::string::npos);
}

TEST_CASE("from-instruction-result: an oversized params value is refused, "
          "never dispatched",
          "[pg][result_set][async][instruction][security][4373]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    auto iid = make_instruction(*h.instr);
    nlohmann::json body;
    body["instruction_id"] = iid;
    body["params"] = {{"path", std::string(65537, 'z')}};
    int status = 0;
    auto j = h.post("/api/v1/result-sets/from-instruction-result", body.dump(), status);
    REQUIRE(status == 400);
    REQUIRE(h.calls.empty());
    REQUIRE(j["error"]["message"].get<std::string>().find("a params value exceeds 65536 bytes") !=
            std::string::npos);
}

TEST_CASE("from-instruction-result: exact-boundary params are accepted and dispatched",
          "[pg][result_set][async][instruction][security][4373]") {
    // Scoped to params (32 keys, each key/value padded to its exact byte
    // cap) - a real registered instruction_id is a short generated string,
    // never anywhere near the 256-byte instruction_id cap, so that
    // boundary isn't exercisable on the accept side without a test-only
    // custom-id seam InstructionStore doesn't have. The reject side
    // (257 bytes, above) plus the `>` (never `>=`) comparator already
    // prove that boundary.
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    auto iid = make_instruction(*h.instr);
    nlohmann::json body;
    body["instruction_id"] = iid;
    nlohmann::json params = nlohmann::json::object();
    for (int i = 0; i < 32; ++i)
        // Fixed-width numeric prefix ("k000".."k031") keeps every key unique
        // before the 'x' fill pads it to the exact 256-byte cap - a '0' fill
        // on a bare "k{}" would collide (e.g. "k1"+zeros == "k10"+zeros),
        // silently shrinking this to fewer than 32 distinct keys.
        params[std::format("{:x<256}", std::format("k{:03d}", i))] = std::string(65536, 'v');
    REQUIRE(params.size() == 32);
    body["params"] = params;
    int status = 0;
    h.post("/api/v1/result-sets/from-instruction-result", body.dump(), status);
    REQUIRE(status == 202);
    REQUIRE(h.calls.size() == 1);
}

TEST_CASE("re-eval: echo_query set re-dispatches as a sibling (shares parent)",
          "[pg][result_set][async][reeval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    auto grandparent = h.seed_materialized("ground", {"a1", "a2"});
    int status = 0;
    // Original echo_query parented at `grandparent`.
    auto orig = h.post("/api/v1/result-sets/from-echo-query",
                       R"({"sql":"SELECT 7","parent_id":")" + grandparent + R"("})", status);
    REQUIRE(status == 202);
    auto orig_id = orig["data"]["id"].get<std::string>();
    h.calls.clear();

    int rstat = 0;
    auto re = h.post("/api/v1/result-sets/" + orig_id + "/re-eval", "", rstat);
    REQUIRE(rstat == 202);
    auto new_id = re["data"]["id"].get<std::string>();
    REQUIRE(new_id != orig_id);
    // Re-dispatched the original SQL.
    REQUIRE(h.calls.size() == 1);
    REQUIRE(h.calls[0].params.at("sql") == "SELECT 7");
    // #4306: the still-live parent narrows the re-dispatch, not a broadcast.
    REQUIRE(h.calls[0].scope_expr == "from_result_set:" + grandparent);
    // Sibling: new set's parent == original's parent (NOT the original).
    auto row = get_ok(*h.store, new_id);
    REQUIRE(row->parent_id.has_value());
    REQUIRE(*row->parent_id == grandparent);
}

TEST_CASE("re-eval: a genuinely parentless original still broadcasts (no regression)",
          "[pg][result_set][async][reeval][4306]") {
    // Positive control for the #4306 fix: an original that was NEVER narrowed
    // at creation (no parent_id supplied, so no scope_input_id was ever
    // persisted) must still broadcast on re-eval, unchanged. Omitting a
    // parent_id is deliberately "the whole fleet" everywhere else on this
    // route family; the parent-gone refusal must not widen to cover this case.
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    int status = 0;
    auto orig = h.post("/api/v1/result-sets/from-echo-query", R"({"sql":"SELECT 1"})", status);
    REQUIRE(status == 202);
    auto orig_id = orig["data"]["id"].get<std::string>();
    REQUIRE_FALSE(get_ok(*h.store, orig_id)->parent_id.has_value());
    h.calls.clear();

    int rstat = 0;
    h.post("/api/v1/result-sets/" + orig_id + "/re-eval", "", rstat);
    REQUIRE(rstat == 202);
    REQUIRE(h.calls.size() == 1);
    REQUIRE(h.calls[0].scope_expr == "__all__");
}

TEST_CASE("re-eval: refused when the original's live parent was deleted, "
          "never falls back to broadcast (#4306 target erasure)",
          "[pg][result_set][async][reeval][security][4306]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    auto parent = h.seed_materialized("narrow-target", {"a1"});
    int status = 0;
    auto orig = h.post("/api/v1/result-sets/from-echo-query",
                       R"({"sql":"SELECT 1","parent_id":")" + parent + R"("})", status);
    REQUIRE(status == 202);
    auto orig_id = orig["data"]["id"].get<std::string>();
    h.calls.clear();
    h.audits.clear();

    // Delete the parent -- exercise ON DELETE SET NULL rather than assume it.
    REQUIRE(h.store->delete_set(parent).has_value());
    auto orig_row = get_ok(*h.store, orig_id);
    REQUIRE(orig_row.has_value());
    REQUIRE_FALSE(orig_row->parent_id.has_value());

    int rstat = 0;
    auto re = h.post("/api/v1/result-sets/" + orig_id + "/re-eval", "", rstat);
    REQUIRE(rstat == 400);
    CHECK(re["error"]["message"].get<std::string>().find("parent set no longer exists") !=
          std::string::npos);
    // THE assertion: nothing was ever dispatched.
    REQUIRE(h.calls.empty());
    // No new pending/materialized row landed -- only the original remains.
    std::string next;
    auto rows = h.store->list_by_owner("operator-1", "", 50, next);
    REQUIRE(rows.size() == 1);
    REQUIRE(rows[0].id == orig_id);
    // Denied and audited with reason=parent_gone.
    bool found = false;
    for (auto& a : h.audits)
        if (a.action == "result_set.create" && a.result == "denied" &&
            a.detail.find("reason=parent_gone") != std::string::npos)
            found = true;
    CHECK(found);
}

TEST_CASE("re-eval: the parent-gone refusal surfaces a dropped audit row via "
          "Sec-Audit-Failed, not silently",
          "[pg][result_set][async][reeval][security][4306]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    auto parent = h.seed_materialized("narrow-target-2", {"a1"});
    int status = 0;
    auto orig = h.post("/api/v1/result-sets/from-echo-query",
                       R"({"sql":"SELECT 1","parent_id":")" + parent + R"("})", status);
    REQUIRE(status == 202);
    auto orig_id = orig["data"]["id"].get<std::string>();
    REQUIRE(h.store->delete_set(parent).has_value());

    h.audit_ok = false; // models a dropped audit row (#1647 posture)
    int rstat = 0;
    h.post("/api/v1/result-sets/" + orig_id + "/re-eval", "", rstat);
    REQUIRE(rstat == 400);
    CHECK(h.last_sec_audit_failed == "true");
}

TEST_CASE("re-eval: an alias-referenced parent is refused after deletion, never "
          "silently re-resolved to a newer set bound to the same alias (#4306)",
          "[pg][result_set][async][reeval][security][4306][alias]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    auto parent = h.seed_materialized("my-alias", {"a1"});
    int status = 0;
    // Original parented via the ALIAS, not the canonical rs_ id.
    auto orig = h.post("/api/v1/result-sets/from-echo-query",
                       R"({"sql":"SELECT 1","parent_id":"my-alias"})", status);
    REQUIRE(status == 202);
    auto orig_id = orig["data"]["id"].get<std::string>();
    // The alias was pre-resolved to the canonical id at creation time.
    REQUIRE(*get_ok(*h.store, orig_id)->parent_id == parent);
    h.calls.clear();

    REQUIRE(h.store->delete_set(parent).has_value());
    REQUIRE_FALSE(get_ok(*h.store, orig_id)->parent_id.has_value());

    // Re-bind the alias to a DIFFERENT, newer set. If the fix silently
    // re-resolved scope_input_id as a fresh alias lookup, THIS is the set it
    // would wrongly retarget to.
    h.seed_materialized("my-alias", {"b1", "b2"});

    int rstat = 0;
    h.post("/api/v1/result-sets/" + orig_id + "/re-eval", "", rstat);
    REQUIRE(rstat == 400);
    REQUIRE(h.calls.empty());
}

TEST_CASE("re-eval: refused when a GENERIC-create original's live parent was "
          "deleted, never falls back to broadcast (#4306 follow-up: the "
          "generic POST /api/v1/result-sets route persists scope_input_id too)",
          "[pg][result_set][async][reeval][security][4306]") {
    // Adversarial review (Kimi + Codex) of the #4306 fix found that
    // scope_input_id was ONLY persisted by the two dedicated producer routes
    // (from-echo-query / from-instruction-result). This route accepts an
    // UNRESTRICTED source_kind/source_payload (no allowlist) plus a
    // caller-supplied, owner-checked parent_id -- a row minted here with a
    // crafted echo_query-shaped payload was indistinguishable at re-eval time
    // from a genuinely parentless original once its parent was deleted, and
    // would have silently broadcast to __all__ (the same #2500 shape #4306
    // itself closed for the producer routes).
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    auto parent = h.seed_materialized("narrow-target-generic", {"a1"});
    int status = 0;
    auto orig = h.post("/api/v1/result-sets",
                       R"({"source_kind":"echo_query","source_payload":{"sql":"SELECT 1"},)"
                       R"("parent_id":")" + parent + R"("})",
                       status);
    REQUIRE(status == 201);
    auto orig_id = orig["data"]["id"].get<std::string>();

    // Positive control: the generic route now records scope_input_id, the
    // same as the dedicated producers do.
    auto orig_row = get_ok(*h.store, orig_id);
    REQUIRE(orig_row.has_value());
    auto sp = nlohmann::json::parse(orig_row->source_payload, nullptr, false);
    REQUIRE(sp.is_object());
    REQUIRE(sp.value("scope_input_id", "") == parent);

    // Delete the parent -- exercise ON DELETE SET NULL rather than assume it.
    REQUIRE(h.store->delete_set(parent).has_value());
    orig_row = get_ok(*h.store, orig_id);
    REQUIRE(orig_row.has_value());
    REQUIRE_FALSE(orig_row->parent_id.has_value());

    int rstat = 0;
    auto re = h.post("/api/v1/result-sets/" + orig_id + "/re-eval", "", rstat);
    REQUIRE(rstat == 400);
    CHECK(re["error"]["message"].get<std::string>().find("parent set no longer exists") !=
          std::string::npos);
    // THE assertion: nothing was ever dispatched -- before this fix, a
    // generic-create original with no recorded scope_input_id would have
    // fallen through to the genuinely-parentless branch and broadcast to
    // __all__ here.
    REQUIRE(h.calls.empty());
}

TEST_CASE("re-eval: the parent-gone audit detail neutralises a delimiter-bearing "
          "scope_input_id instead of forging adjacent k=v tokens (Gate 8 governance "
          "follow-up, #4306)",
          "[pg][result_set][async][reeval][security][4306]") {
    // scope_input_id is the raw caller-supplied parent_id/alias at creation time
    // and can be an arbitrary string (an alias, not just a canonical rs_ id).
    // Craft one containing a space and '=' -- the exact shape that could forge
    // an adjacent k=v token or split the audit line if not neutralised. This
    // reaches the vulnerable branch WITHOUT ever supplying a real parent_id: the
    // generic create route stores source_payload verbatim when parent_id is
    // absent, so a caller can hand-craft scope_input_id directly.
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    int status = 0;
    auto orig = h.post("/api/v1/result-sets",
                       R"({"source_kind":"echo_query",)"
                       R"("source_payload":{"sql":"SELECT 1","scope_input_id":)"
                       R"("evil target_id=rs_other"}})",
                       status);
    REQUIRE(status == 201);
    auto orig_id = orig["data"]["id"].get<std::string>();
    h.audits.clear();

    int rstat = 0;
    auto re = h.post("/api/v1/result-sets/" + orig_id + "/re-eval", "", rstat);
    REQUIRE(rstat == 400);
    REQUIRE(h.calls.empty());

    bool found = false;
    for (const auto& a : h.audits) {
        if (a.action == "result_set.create" && a.result == "denied" &&
            a.detail.find("reason=parent_gone") != std::string::npos) {
            found = true;
            // The raw delimiter-bearing value must NOT survive verbatim.
            CHECK(a.detail.find("evil target_id=rs_other") == std::string::npos);
            // The neutralised form (log_token: space and '=' -> '_') must be
            // present exactly.
            CHECK(a.detail.find("scope_input_id=evil_target_id_rs_other") !=
                  std::string::npos);
        }
    }
    REQUIRE(found);
}

TEST_CASE("re-eval: a non-object source_payload on a GENERIC-create original with a "
          "real parent_id never reaches dispatch after the parent is deleted (#4306 "
          "governance follow-up -- locks the is_object() joint invariant between the "
          "create-time scope_input_id merge and the re-eval-time sql/instruction_id "
          "extraction, currently a coincidence rather than a documented contract)",
          "[pg][result_set][async][reeval][security][4306]") {
    // Both the create-time scope_input_id merge (generic create routes) and the
    // re-eval-time sql/instruction_id extraction independently gate on
    // source_payload.is_object() -- a caller supplying a non-object source_payload
    // (a bare JSON string here) alongside a real, owned parent_id skips the
    // scope_input_id merge at creation, but the SAME predicate also blocks the
    // sql/instruction_id extraction at re-eval time, so the row 400s "no
    // re-runnable source" before ever reaching dispatch. Currently safe only by
    // this coincidence (Gate 4/5 governance) -- this test locks it down.
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    auto parent = h.seed_materialized("narrow-target-nonobject", {"a1"});
    int status = 0;
    // source_payload is a bare JSON STRING, not an object.
    auto orig = h.post("/api/v1/result-sets",
                       R"({"source_kind":"echo_query","source_payload":"not-an-object",)"
                       R"("parent_id":")" + parent + R"("})",
                       status);
    REQUIRE(status == 201);
    auto orig_id = orig["data"]["id"].get<std::string>();

    // Confirm the marker was NOT recorded (is_object() gate skipped the merge).
    auto orig_row = get_ok(*h.store, orig_id);
    REQUIRE(orig_row.has_value());
    auto sp = nlohmann::json::parse(orig_row->source_payload, nullptr, false);
    REQUIRE_FALSE(sp.is_object());

    REQUIRE(h.store->delete_set(parent).has_value());
    orig_row = get_ok(*h.store, orig_id);
    REQUIRE(orig_row.has_value());
    REQUIRE_FALSE(orig_row->parent_id.has_value());

    int rstat = 0;
    auto re = h.post("/api/v1/result-sets/" + orig_id + "/re-eval", "", rstat);
    REQUIRE(rstat == 400);
    // Refused for lack of a re-runnable "sql" field (the coincidental gate),
    // NOT the parent_gone message -- confirms it fell into the "genuinely
    // parentless" branch (no scope_input_id found) and was THEN stopped by the
    // separate sql-presence check, never reaching run_async.
    CHECK(re["error"]["message"].get<std::string>().find("no SQL") != std::string::npos);
    REQUIRE(h.calls.empty());
}

TEST_CASE("re-eval: unsupported source_kind is 400", "[pg][result_set][async][reeval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    auto manual = h.seed_materialized("hand-curated", {"a1"});
    int status = 0;
    h.post("/api/v1/result-sets/" + manual + "/re-eval", "", status);
    REQUIRE(status == 400);
}

TEST_CASE("re-eval: an unsupported source_kind is refused as RESULT_SET_REEVAL_UNSUPPORTED "
          "even when a crafted scope_input_id would otherwise trip the parent-gone guard "
          "(#4306 follow-up misclassification fix)",
          "[pg][result_set][async][reeval][security][4306]") {
    // Adversarial review (Kimi + Codex) of the #4306 fix found that a
    // manual_curate (or any other unsupported-source_kind) row minted via
    // the generic create route with a crafted
    // source_payload={"scope_input_id":"..."} but NO real parent_id reached
    // the scope_input_id / parent-gone guard BEFORE the source_kind check,
    // so it was misclassified as RESULT_SET_BAD_REQUEST (reason=parent_gone)
    // instead of the correct RESULT_SET_REEVAL_UNSUPPORTED. Both outcomes
    // were already 400 refusals with nothing dispatched either way (not a
    // dispatch-safety bug) -- this proves the reorder fixed the
    // classification, not merely that both still 400.
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    int status = 0;
    // No parent_id supplied at all -- source_payload's scope_input_id is
    // entirely caller-crafted and points at an id that never existed, never
    // exercising the real parent_id owner-check/merge path.
    auto orig = h.post("/api/v1/result-sets",
                       R"({"source_kind":"manual_curate",)"
                       R"("source_payload":{"scope_input_id":"rs_deadbeefdeadbeef"}})",
                       status);
    REQUIRE(status == 201);
    auto orig_id = orig["data"]["id"].get<std::string>();
    REQUIRE_FALSE(get_ok(*h.store, orig_id)->parent_id.has_value());

    int rstat = 0;
    auto re = h.post("/api/v1/result-sets/" + orig_id + "/re-eval", "", rstat);
    REQUIRE(rstat == 400);
    const auto msg = re["error"]["message"].get<std::string>();
    CHECK(msg.find("RESULT_SET_REEVAL_UNSUPPORTED") != std::string::npos);
    CHECK(msg.find("parent set no longer exists") == std::string::npos);
    REQUIRE(h.calls.empty());
}

TEST_CASE("re-eval: not-owned / missing set is 404", "[pg][result_set][async][reeval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    int status = 0;
    h.post("/api/v1/result-sets/rs_00000000000deadbeef/re-eval", "", status);
    REQUIRE(status == 404);
}

TEST_CASE("re-eval: an oversized SQL smuggled onto an existing row is refused, "
          "never re-dispatched",
          "[pg][result_set][async][reeval]") {
    // Gate 8 fix (#2146 Batch B2 follow-up): the re-eval route re-applies the
    // 100 KiB echo_query cap because the ORIGINAL row may predate the cap (or
    // was minted through a path that never enforced it) - this test proves
    // that guard actually fires, rather than trusting the comment at the
    // call site. Seeded directly in the store (never through
    // /from-echo-query, which enforces the cap at creation and would itself
    // reject this payload).
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    CreateRequest cr;
    cr.owner_principal = "operator-1";
    cr.name = "legacy-oversized";
    cr.source_kind = std::string(source_kind::kEchoQuery);
    nlohmann::json payload;
    payload["sql"] = std::string(100001, 'x');
    cr.source_payload = payload.dump();
    auto seeded = h.store->create_materialized(cr, {});
    REQUIRE(seeded.has_value());

    int status = 0;
    h.post("/api/v1/result-sets/" + seeded->id + "/re-eval", "", status);
    REQUIRE(status == 400);
    REQUIRE(h.calls.empty());
}

// #4373: the kInstructionResult branch was missing the equivalent recheck
// entirely - a row minted via the uncapped POST /api/v1/result-sets (no
// source_kind allowlist there) could carry an over-keyed or oversized
// params object straight past MCP's own bounds (mcp_input_bounds.hpp) and
// into a fleet-wide dispatch, or an oversized instruction_id straight into
// instruction_store's lookup unbounded. The seven cases below (four bound
// cases, two type-confusion cases, and one unparseable-payload case) cover
// the ones reevaluate_result_set's own fix (PR #4394) already has plus one
// more (cpp-safety Gate 3 finding on this PR), seeded directly in the
// store the same way the SQL-cap test above is (never through
// /from-instruction-result, which has no per-field bound of its own to
// enforce the smuggled shape at creation time).

TEST_CASE("re-eval: an over-keyed params object smuggled onto an existing "
          "instruction_result row is refused, never re-dispatched",
          "[pg][result_set][async][reeval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    // A REAL, registered instruction_id (never a made-up one): without the
    // params bound this fix adds, the lookup below succeeds and the old
    // code reaches run_async, so this proves the bound is what stops the
    // dispatch, not merely that an unrelated "instruction unavailable" path
    // happens to also 400.
    auto iid = make_instruction(*h.instr);
    nlohmann::json payload;
    payload["instruction_id"] = iid;
    nlohmann::json params = nlohmann::json::object();
    for (int i = 0; i < 33; ++i)
        params["k" + std::to_string(i)] = "v";
    payload["params"] = params;

    CreateRequest cr;
    cr.owner_principal = "operator-1";
    cr.name = "legacy-overkeyed";
    cr.source_kind = std::string(source_kind::kInstructionResult);
    cr.source_payload = payload.dump();
    auto seeded = h.store->create_materialized(cr, {});
    REQUIRE(seeded.has_value());

    int status = 0;
    // #4478's stored-payload depth guard 400s+no-dispatches this same route
    // before parse, so status==400 + h.calls.empty() alone does not
    // distinguish this fix's params-count bound from that unrelated guard -
    // the message is what proves THIS check fired.
    auto j = h.post("/api/v1/result-sets/" + seeded->id + "/re-eval", "", status);
    REQUIRE(status == 400);
    REQUIRE(h.calls.empty());
    REQUIRE(j["error"]["message"].get<std::string>().find("params must have at most 32 keys") !=
            std::string::npos);
}

TEST_CASE("re-eval: a non-object params smuggled onto an existing instruction_result "
          "row is refused, not silently re-dispatched with an empty params map",
          "[pg][result_set][async][reeval][security][4373]") {
    // Gate 4 unhappy-path fix: the pre-fix code gated every params bound
    // check (and the params-map-build loop) on is_object(), so a
    // string/array/number params silently re-dispatched with an EMPTY map.
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    auto iid = make_instruction(*h.instr);
    nlohmann::json payload;
    payload["instruction_id"] = iid;
    payload["params"] = std::string(1024, 'A');

    CreateRequest cr;
    cr.owner_principal = "operator-1";
    cr.name = "legacy-non-object-params";
    cr.source_kind = std::string(source_kind::kInstructionResult);
    cr.source_payload = payload.dump();
    auto seeded = h.store->create_materialized(cr, {});
    REQUIRE(seeded.has_value());

    int status = 0;
    auto j = h.post("/api/v1/result-sets/" + seeded->id + "/re-eval", "", status);
    REQUIRE(status == 400);
    REQUIRE(h.calls.empty());
    REQUIRE(j["error"]["message"].get<std::string>().find("'params' must be a JSON object") !=
            std::string::npos);
}

TEST_CASE("re-eval: an oversized params value smuggled onto an existing "
          "instruction_result row is refused, never re-dispatched",
          "[pg][result_set][async][reeval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    // Real instruction_id, same reasoning as the over-keyed case above.
    auto iid = make_instruction(*h.instr);
    nlohmann::json payload;
    payload["instruction_id"] = iid;
    payload["params"] = {{"k", std::string(65537, 'z')}};

    CreateRequest cr;
    cr.owner_principal = "operator-1";
    cr.name = "legacy-oversized-value";
    cr.source_kind = std::string(source_kind::kInstructionResult);
    cr.source_payload = payload.dump();
    auto seeded = h.store->create_materialized(cr, {});
    REQUIRE(seeded.has_value());

    int status = 0;
    // Same distinguishing reasoning as the over-keyed case above: assert the
    // message, not just the status, since #4478's depth guard 400s on this
    // route too.
    auto j = h.post("/api/v1/result-sets/" + seeded->id + "/re-eval", "", status);
    REQUIRE(status == 400);
    REQUIRE(h.calls.empty());
    REQUIRE(j["error"]["message"].get<std::string>().find("a params value exceeds 65536 bytes") !=
            std::string::npos);
}

TEST_CASE("re-eval: a non-string params value is measured by its dump() size, "
          "not skipped, smuggled onto an existing instruction_result row",
          "[pg][result_set][async][reeval]") {
    // Proves the value-size check measures dump() size for a non-string JSON
    // value (an object/array), not merely `.is_string()`-gated away - the
    // exact regression MCP's own reevaluate_result_set fix had a dedicated
    // SECTION for. Real instruction_id, same reasoning as the two cases above.
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    auto iid = make_instruction(*h.instr);
    nlohmann::json payload;
    payload["instruction_id"] = iid;
    payload["params"] = {{"k", {{"pad", std::string(65537, 'z')}}}};

    CreateRequest cr;
    cr.owner_principal = "operator-1";
    cr.name = "legacy-oversized-nonstring-value";
    cr.source_kind = std::string(source_kind::kInstructionResult);
    cr.source_payload = payload.dump();
    auto seeded = h.store->create_materialized(cr, {});
    REQUIRE(seeded.has_value());

    int status = 0;
    // Same distinguishing reasoning as the two cases above: assert the
    // message, since a bare 400+no-dispatch is also what #4478's depth
    // guard produces on this route.
    auto j = h.post("/api/v1/result-sets/" + seeded->id + "/re-eval", "", status);
    REQUIRE(status == 400);
    REQUIRE(h.calls.empty());
    REQUIRE(j["error"]["message"].get<std::string>().find("a params value exceeds 65536 bytes") !=
            std::string::npos);
}

TEST_CASE("re-eval: an oversized instruction_id smuggled onto an existing "
          "row is refused, never re-dispatched",
          "[pg][result_set][async][reeval]") {
    // A bogus, non-existent instruction_id 400s regardless of length via the
    // pre-existing "original instruction unavailable" fallback (dispatch
    // needs a real matching InstructionDefinition either way), so status==400
    // alone does not distinguish this fix's length check from that
    // pre-existing path - both the fixed and unfixed handler return 400 here.
    // Asserting the error message names the length bound is what actually
    // proves the NEW check fired, not the old fallback.
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    nlohmann::json payload;
    payload["instruction_id"] = std::string(257, 'q');

    CreateRequest cr;
    cr.owner_principal = "operator-1";
    cr.name = "legacy-oversized-instruction-id";
    cr.source_kind = std::string(source_kind::kInstructionResult);
    cr.source_payload = payload.dump();
    auto seeded = h.store->create_materialized(cr, {});
    REQUIRE(seeded.has_value());

    int status = 0;
    auto j = h.post("/api/v1/result-sets/" + seeded->id + "/re-eval", "", status);
    REQUIRE(status == 400);
    REQUIRE(h.calls.empty());
    REQUIRE(j["error"]["message"].get<std::string>().find("must be at most 256 bytes") !=
            std::string::npos);
}

// Gate 8 follow-up (post-merge test-gap closure): the seven cases above cover
// the count/value/instruction_id bounds and the two type-confusion cases, but
// leave two gaps - no case ever sends a params KEY past its own bound, and no
// case proves any of the four bounds accepts a request AT its boundary rather
// than only rejecting past it. The three cases below close those gaps.

TEST_CASE("re-eval: a 257-byte params key smuggled onto an existing "
          "instruction_result row is refused with the bounds-specific error",
          "[pg][result_set][async][reeval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    auto iid = make_instruction(*h.instr);
    nlohmann::json payload;
    payload["instruction_id"] = iid;
    payload["params"] = {{std::string(257, 'k'), "v"}};

    CreateRequest cr;
    cr.owner_principal = "operator-1";
    cr.name = "legacy-overlong-key";
    cr.source_kind = std::string(source_kind::kInstructionResult);
    cr.source_payload = payload.dump();
    auto seeded = h.store->create_materialized(cr, {});
    REQUIRE(seeded.has_value());

    int status = 0;
    auto j = h.post("/api/v1/result-sets/" + seeded->id + "/re-eval", "", status);
    REQUIRE(status == 400);
    REQUIRE(h.calls.empty());
    REQUIRE(j["error"]["message"].get<std::string>().find("a params key exceeds 256 bytes") !=
            std::string::npos);
}

TEST_CASE("re-eval: an instruction_id of exactly 256 bytes passes the length "
          "guard and falls through to instruction-unavailable",
          "[pg][result_set][async][reeval]") {
    // The 256-byte boundary itself must be ACCEPTED by this fix's length
    // check (only >256 is rejected, per kInstructionIdMaxLen) - but
    // InstructionStore::validate_and_prepare caps a real definition id at
    // 128 characters, so no registered instruction can ever be 256 bytes
    // long and this can never reach a successful dispatch. Proving
    // acceptance-at-the-boundary therefore means proving the length check
    // did NOT fire (no "must be at most 256 bytes" message) and the request
    // instead reaches the pre-existing not-found fallback, not that it
    // dispatched.
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    nlohmann::json payload;
    payload["instruction_id"] = std::string(256, 'q');

    CreateRequest cr;
    cr.owner_principal = "operator-1";
    cr.name = "legacy-boundary-instruction-id";
    cr.source_kind = std::string(source_kind::kInstructionResult);
    cr.source_payload = payload.dump();
    auto seeded = h.store->create_materialized(cr, {});
    REQUIRE(seeded.has_value());

    int status = 0;
    auto j = h.post("/api/v1/result-sets/" + seeded->id + "/re-eval", "", status);
    REQUIRE(status == 400);
    REQUIRE(h.calls.empty());
    REQUIRE(j["error"]["message"].get<std::string>().find("must be at most 256 bytes") ==
            std::string::npos);
    REQUIRE(j["error"]["message"].get<std::string>().find("original instruction unavailable") !=
            std::string::npos);
}

TEST_CASE("re-eval: params at the exact per-field bounds (32 keys, a "
          "256-byte key, a 65536-byte value) pass and the request dispatches",
          "[pg][result_set][async][reeval]") {
    // The positive-boundary twin of the count/key/value rejection cases
    // above - proves 32 keys, a 256-byte key, and a 65536-byte value are all
    // ACCEPTED (not merely that 33/257/65537 are rejected), and that an
    // otherwise-valid request still reaches dispatch once every bound
    // clears. Real, registered instruction_id (short - InstructionStore
    // caps ids at 128 bytes, so the instruction_id bound's own accept-side
    // boundary is covered separately above, not here).
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    auto iid = make_instruction(*h.instr);
    nlohmann::json payload;
    payload["instruction_id"] = iid;
    nlohmann::json params = nlohmann::json::object();
    params[std::string(256, 'k')] = std::string(65536, 'v');
    for (int i = 0; i < 31; ++i)
        params["k" + std::to_string(i)] = "v";
    REQUIRE(params.size() == 32);
    payload["params"] = params;

    CreateRequest cr;
    cr.owner_principal = "operator-1";
    cr.name = "legacy-boundary-params";
    cr.source_kind = std::string(source_kind::kInstructionResult);
    cr.source_payload = payload.dump();
    auto seeded = h.store->create_materialized(cr, {});
    REQUIRE(seeded.has_value());

    int status = 0;
    auto j = h.post("/api/v1/result-sets/" + seeded->id + "/re-eval", "", status);
    REQUIRE(status == 202);
    REQUIRE(h.calls.size() == 1);
    REQUIRE(h.calls[0].plugin == "filehash");
    REQUIRE(h.calls[0].action == "check");
    REQUIRE(h.calls[0].params.at(std::string(256, 'k')) == std::string(65536, 'v'));
    REQUIRE(j["data"]["source_kind"] == "instruction_result");
}

TEST_CASE("re-eval: a type-mismatched sql value on an echo_query row is a clean "
          "400, never an uncaught type_error",
          "[pg][result_set][async][reeval]") {
    // nlohmann::json::value("sql", "") throws json::type_error on a type
    // mismatch rather than coercing - #4373's second finding. Proves the
    // type-confusion guard actually fires, not merely that the comment says
    // it should.
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    nlohmann::json payload;
    payload["sql"] = 12345;

    CreateRequest cr;
    cr.owner_principal = "operator-1";
    cr.name = "legacy-type-mismatched-sql";
    cr.source_kind = std::string(source_kind::kEchoQuery);
    cr.source_payload = payload.dump();
    auto seeded = h.store->create_materialized(cr, {});
    REQUIRE(seeded.has_value());

    int status = 0;
    h.post("/api/v1/result-sets/" + seeded->id + "/re-eval", "", status);
    REQUIRE(status == 400);
    REQUIRE(h.calls.empty());
}

TEST_CASE("re-eval: a type-mismatched instruction_id value on an "
          "instruction_result row is a clean 400, never an uncaught type_error",
          "[pg][result_set][async][reeval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    nlohmann::json payload;
    payload["instruction_id"] = 12345;

    CreateRequest cr;
    cr.owner_principal = "operator-1";
    cr.name = "legacy-type-mismatched-instruction-id";
    cr.source_kind = std::string(source_kind::kInstructionResult);
    cr.source_payload = payload.dump();
    auto seeded = h.store->create_materialized(cr, {});
    REQUIRE(seeded.has_value());

    int status = 0;
    h.post("/api/v1/result-sets/" + seeded->id + "/re-eval", "", status);
    REQUIRE(status == 400);
    REQUIRE(h.calls.empty());
}

TEST_CASE("re-eval: an unparseable source_payload on an instruction_result row "
          "is a clean 400, never an uncaught exception",
          "[pg][result_set][async][reeval]") {
    // orig->source_payload is parsed with nlohmann::json::parse(..., nullptr,
    // false), which discards (rather than throws) on invalid JSON - proves
    // that discarded-value path degrades safely on the kInstructionResult
    // branch too: sp.is_object() is false for a discarded value, so every
    // field read below falls through to "absent", not a crash.
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);

    CreateRequest cr;
    cr.owner_principal = "operator-1";
    cr.name = "legacy-unparseable-payload";
    cr.source_kind = std::string(source_kind::kInstructionResult);
    cr.source_payload = "not json";
    auto seeded = h.store->create_materialized(cr, {});
    REQUIRE(seeded.has_value());

    int status = 0;
    h.post("/api/v1/result-sets/" + seeded->id + "/re-eval", "", status);
    REQUIRE(status == 400);
    REQUIRE(h.calls.empty());
}

// ═══════════════════════════════════════════════════════════════════════════
// CWE-862 — the three async producers DISPATCH, so they must gate on
// Execution:Execute.
//
// They authenticated the caller and then performed no authorization check at
// all: `perm_fn` was not even in the lambda capture list, so ANY authenticated
// session — including one holding no Execution grant — reached
// `command_dispatch_fn` with scope `__all__` and ran operator SQL across the
// whole fleet. Ungated since e7b47ca3 (2026-05-31) and shipped in v0.13.0.
//
// These assert the SECURITY OUTCOME — that nothing was dispatched — not merely
// that a status code changed. A test asserting only `status == 403` would still
// pass if the gate ran after the dispatch.
// ═══════════════════════════════════════════════════════════════════════════

TEST_CASE("from-echo-query: an authenticated caller WITHOUT Execution:Execute dispatches nothing",
          "[pg][result_set][async][echo][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    AsyncHarness::permit_exec = false; // authenticated, but no Execution grant

    int status = 0;
    h.post("/api/v1/result-sets/from-echo-query",
           R"({"sql":"SELECT name FROM $Process_Hourly","name":"probe"})", status);

    CHECK(status == 403);
    CHECK(h.calls.empty()); // THE assertion: the fleet was never reached
}

TEST_CASE("from-instruction-result: an authenticated caller WITHOUT Execution:Execute dispatches "
          "nothing",
          "[pg][result_set][async][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    auto def_id = make_instruction(*h.instr);
    AsyncHarness::permit_exec = false;

    int status = 0;
    h.post("/api/v1/result-sets/from-instruction-result",
           R"({"instruction_id":")" + def_id + R"(","name":"probe"})", status);

    CHECK(status == 403);
    CHECK(h.calls.empty());
}

TEST_CASE("re-eval: an authenticated caller WITHOUT Execution:Execute dispatches nothing",
          "[pg][result_set][async][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);

    // Create a set legitimately first (gate permitted), then re-eval it without
    // the grant — proving the gate is on the re-eval route itself, not merely
    // inherited from whoever created the original.
    int status = 0;
    auto created = h.post("/api/v1/result-sets/from-echo-query",
                          R"({"sql":"SELECT name FROM $Process_Hourly","name":"orig"})", status);
    REQUIRE(status == 202);
    const auto rs_id = created["data"]["id"].get<std::string>();
    const auto calls_before = h.calls.size();

    AsyncHarness::permit_exec = false;
    h.post("/api/v1/result-sets/" + rs_id + "/re-eval", "{}", status);

    CHECK(status == 403);
    CHECK(h.calls.size() == calls_before); // no NEW dispatch
}

// ═══════════════════════════════════════════════════════════════════════════
// #1788 — per-device dispatch confinement on the three async producers.
//
// The CWE-862 cases above cover the NO-GRANT-AT-ALL caller. They do not cover
// the caller who legitimately holds `Execution:Execute` but may only reach SOME
// devices — a service-scoped token being the live example — and that gap is
// exactly what shipped: these routes admit on a bare GLOBAL perm_fn and then
// dispatched through the SYSTEM closure, whose exec_visible is hardcoded
// nullopt. A service-A token therefore reached every connected agent. Neither
// the eleven adversarial rounds nor the eight-gate governance pass could catch
// it, because `DispatchCall` had no field in which the confinement decision
// could be observed at all.
//
// WHAT THESE ASSERT, precisely: the HANDOFF — that the route derived a present
// (confined) VisibleSet and passed it to dispatch. They are NOT the proof that
// confinement is enforced; enforcement is the intersection, which lives in
// `dispatch_confined_arms` and is bound with exact-send-set assertions against
// a real AgentRegistry in test_dispatch_confined_arms.cpp. Both layers are
// required and neither substitutes for the other — a route mock that only
// observes the set stays green while the intersection is deleted (CDX-R8-02),
// which is why this comment says so rather than letting the next reader assume
// otherwise. Shape follows the established precedent at
// test_mcp_server.cpp's execute_instruction confinement cases.
// ═══════════════════════════════════════════════════════════════════════════

TEST_CASE("from-echo-query: a confined caller's VisibleSet is derived and threaded into dispatch",
          "[pg][result_set][async][echo][security][1788]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    // A service-scoped token: holds Execution:Execute (perm_fn admits), but may
    // reach only its own service's agents.
    h.exec_visible_override = std::unordered_set<std::string>{"agent-A"};

    int status = 0;
    h.post("/api/v1/result-sets/from-echo-query", R"({"sql":"SELECT 1","name":"svc"})", status);
    REQUIRE(status == 202);

    REQUIRE(h.calls.size() == 1);
    // The broadcast arm is still SELECTED (`__all__` is a targeting mechanism,
    // never an authz exemption) — and it is narrowed at the seam by this set.
    CHECK(h.calls[0].scope_expr == "__all__");
    REQUIRE(h.calls[0].exec_visible.has_value()); // CONFINED, not unfiltered
    CHECK(h.calls[0].exec_visible->count("agent-A") == 1);
    CHECK(h.calls[0].exec_visible->count("agent-B") == 0);
}

TEST_CASE("from-instruction-result: a confined caller's VisibleSet reaches dispatch",
          "[pg][result_set][async][instruction][security][1788]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    auto iid = make_instruction(*h.instr);
    h.exec_visible_override = std::unordered_set<std::string>{"agent-A"};

    int status = 0;
    h.post("/api/v1/result-sets/from-instruction-result",
           R"({"instruction_id":")" + iid + R"("})", status);
    REQUIRE(status == 202);

    REQUIRE(h.calls.size() == 1);
    REQUIRE(h.calls[0].exec_visible.has_value());
    CHECK(h.calls[0].exec_visible->count("agent-A") == 1);
    CHECK(h.calls[0].exec_visible->count("agent-B") == 0);
}

TEST_CASE("re-eval: a confined caller's VisibleSet reaches the re-dispatch",
          "[pg][result_set][async][reeval][security][1788]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);

    int status = 0;
    auto created =
        h.post("/api/v1/result-sets/from-echo-query", R"({"sql":"SELECT 7","name":"o"})", status);
    REQUIRE(status == 202);
    const auto rs_id = created["data"]["id"].get<std::string>();
    h.calls.clear();

    // Confinement applies to the RE-EVAL as its own dispatch, not inherited
    // from whatever authority created the original set.
    h.exec_visible_override = std::unordered_set<std::string>{"agent-A"};
    h.post("/api/v1/result-sets/" + rs_id + "/re-eval", "", status);
    REQUIRE(status == 202);

    REQUIRE(h.calls.size() == 1);
    REQUIRE(h.calls[0].exec_visible.has_value());
    CHECK(h.calls[0].exec_visible->count("agent-A") == 1);
    CHECK(h.calls[0].exec_visible->count("agent-B") == 0);
}

TEST_CASE("async producers: an UNWIRED exec-visible derivation is an audited 500, never a dispatch",
          "[pg][result_set][async][security][1788][fail-closed]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    // Genuinely unwired — NOT the harness's nullopt default. On these routes
    // the derivation is the ONLY per-device authorization, so a missing one is
    // a server misconfiguration: refuse loudly rather than substitute
    // present-empty and report the operator "no agents reached", which reads as
    // an empty fleet and hides the broken gate.
    AsyncHarness h(pool, /*with_dispatch=*/true, /*inv=*/nullptr, /*with_exec_visible=*/false);
    auto iid = make_instruction(*h.instr);

    int status = 0;
    auto j = h.post("/api/v1/result-sets/from-echo-query", R"({"sql":"SELECT 1"})", status);
    CHECK(status == 500);
    CHECK(j.dump().find("RESULT_SET_GATE_UNCONFIGURED") != std::string::npos);
    CHECK(h.calls.empty()); // THE assertion: nothing was dispatched

    h.post("/api/v1/result-sets/from-instruction-result",
           R"({"instruction_id":")" + iid + R"("})", status);
    CHECK(status == 500);
    CHECK(h.calls.empty());

    // The refusal is durable evidence, not just a status code.
    const bool audited =
        std::any_of(h.audits.begin(), h.audits.end(), [](const AsyncHarness::AuditCall& a) {
            return a.action == "result_set.create" && a.result == "denied" &&
                   a.detail.find("exec_visible_unwired") != std::string::npos;
        });
    CHECK(audited);
}

TEST_CASE("async producers: a LOST evidence row on the unwired-gate refusal is surfaced, not "
          "swallowed",
          "[pg][result_set][async][security][1788][fail-closed]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool, /*with_dispatch=*/true, /*inv=*/nullptr, /*with_exec_visible=*/false);
    // A refusal nobody can prove happened is not fail-closed: if the denial
    // audit cannot be persisted, the response must say so.
    h.audit_ok = false;

    int status = 0;
    h.post("/api/v1/result-sets/from-echo-query", R"({"sql":"SELECT 1"})", status);
    CHECK(status == 500);
    CHECK(h.last_sec_audit_failed == "true");
    CHECK(h.calls.empty()); // still no dispatch
}

TEST_CASE("async producers: an unfiltered (nullopt) VisibleSet still dispatches — non-regression",
          "[pg][result_set][async][security][1788]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool); // exec_visible_override defaults to nullopt
    int status = 0;
    h.post("/api/v1/result-sets/from-echo-query", R"({"sql":"SELECT 1"})", status);
    REQUIRE(status == 202);
    REQUIRE(h.calls.size() == 1);
    // A genuine global administrator keeps full-fleet reach — that is their
    // actual authority, not a bypass. Distinct from the unwired case above:
    // wiring a callback that RETURNS nullopt is an answer; leaving the callback
    // empty is a missing gate.
    CHECK_FALSE(h.calls[0].exec_visible.has_value());
}

// ---------------------------------------------------------------------------
// guardian-confinement-2298 PR3 §3e residual sweep findings.
//
// (1) POST /api/v1/result-sets/from-inventory-query had NO authorization
//     check at all (not even the CWE-862 Execution:Execute gate its three
//     DISPATCH siblings already carry — it is a synchronous READ, not a
//     dispatch, so it was never in scope for that fix and was missed). Now
//     gated on Inventory:Read via perm_fn. This harness's mock perm_fn
//     doesn't distinguish securable/operation — it proves the gate is
//     CALLED at all (previously it never was); the real RBAC-vs-service-
//     scope distinction is covered by AuthRoutes's own require_permission
//     tests in test_auth_routes.cpp.
//
// (2) The 8 owner-scoped `/api/v1/result-sets*` routes (list, create,
//     detail, members, lineage, pin, unpin, delete) were session->username-
//     keyed with no service-scope check — the identical gap already fixed
//     for the HTMX twin (/fragments/result-sets/*) this session. Extended
//     the file's own deny_fleet_wide_service_scoped chokepoint. A dummy
//     but regex-valid `rs_`-prefixed id is enough: the deny runs before
//     `load_owned`, so no real result set needs to exist.
// ---------------------------------------------------------------------------

TEST_CASE("from-inventory-query: an authenticated caller lacking Inventory:Read "
          "is denied (CWE-862 — previously unauthorized entirely)",
          "[pg][result_set][async][inventory][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    AsyncHarness::permit_exec = false;
    int status = 0;
    h.post("/api/v1/result-sets/from-inventory-query", R"({"name":"x"})", status);
    CHECK(status == 403);
}

TEST_CASE("from-inventory-query: an ordinary authorized caller still reaches the "
          "handler (regression)",
          "[pg][result_set][async][inventory][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    int status = 0;
    // No inventory store wired — proceeds past the new gate to the existing
    // "inventory store not available" 503, proving the new perm_fn check
    // does not itself block a legitimately-authorized caller.
    h.post("/api/v1/result-sets/from-inventory-query", R"({"name":"x"})", status);
    CHECK(status == 503);
}

TEST_CASE("from-inventory-query: an oversized name is refused with 400, never "
          "reaches the inventory-store gate",
          "[pg][result_set][async][inventory][security]") {
    // PR review finding: REST fixed the type-confusion crash on name but
    // never applied MCP's matching kResultSetNameMaxLen length cap. The
    // check runs before store availability, so this 400s even with no
    // inventory store wired (unlike the 503 case just above).
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    nlohmann::json body;
    body["name"] = std::string(257, 'n');
    int status = 0;
    auto j = h.post("/api/v1/result-sets/from-inventory-query", body.dump(), status);
    CHECK(status == 400);
    CHECK(j["error"]["message"].get<std::string>().find("name must be at most 256 bytes") !=
          std::string::npos);
}

// #2146 Batch B2 Gate 4 unhappy-path fix: the confinement fix itself
// (authz::in_scope(gate.scope, r.agent_id) narrowing which agents' inventory
// rows are visible) had zero red -> green test coverage on either transport -
// every prior test either left the gate unconfined (nullopt) or never got a
// real InventoryStore far enough to exercise the narrowing loop at all.
// Mirrors the equivalent test already added for preview_scope_targets
// (test_rest_scope_v1_routes.cpp).
// Kills: the store call's scope argument replaced by nullopt (applied alone to production: the
// store then returns both seeded devices and device_count reads 2, not 1). The scope reaching the
// store is asserted through the produced membership, not a count of rows read.
TEST_CASE("from-inventory-query: matched membership is confined to the caller's "
          "fleet_read_fn scope, never the whole fleet",
          "[pg][result_set][async][inventory][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());

    InventoryStore inventory{pool};
    REQUIRE(inventory.is_open());
    {
        auto lease = pool.acquire();
        REQUIRE(lease);
        for (const char* agent : {"agent-visible", "agent-hidden"}) {
            auto seeded = yuzu::server::pg::exec_params(
                lease.get(),
                "INSERT INTO inventory_store.inventory_data "
                "(agent_id, plugin, data_json, collected_at) VALUES ($1, 'custom', "
                "'{\"field1\":\"match\"}', 1)",
                std::vector<std::string>{agent});
            REQUIRE(seeded.status() == PGRES_COMMAND_OK);
        }
    }

    AsyncHarness h(pool, /*with_dispatch=*/true, &inventory);
    // Confine to exactly one of the two seeded agents.
    h.fleet_read_scope_override =
        yuzu::server::authz::VisibleSet{std::unordered_set<std::string>{"agent-visible"}};

    int status = 0;
    auto body = h.post(
        "/api/v1/result-sets/from-inventory-query",
        R"({"name":"confined","conditions":[{"plugin":"custom","field":"field1","op":"==","value":"match"}]})",
        status);
    REQUIRE(status == 201);
    // Both agents' rows match the condition - if confinement were not applied,
    // device_count would be 2. The fix narrows the candidate records to the
    // gate's scope BEFORE evaluation, so only "agent-visible" can ever match.
    CHECK(body["data"]["device_count"] == 1);
}

// #4644: a numeric `conditions[].value` used to become "" and, with `>`, the evaluator's
// lexicographic fallback (`val > ""`) selected EVERY device that had the field.
TEST_CASE("from-inventory-query: a numeric condition value is compared as a number, and a value "
          "that cannot be one is a 400 (#4644)",
          "[pg][result_set][async][inventory][numeric_params]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());

    InventoryStore inventory{pool};
    REQUIRE(inventory.is_open());
    {
        auto lease = pool.acquire();
        REQUIRE(lease);
        for (const auto& [agent, ram] : {std::pair<const char*, const char*>{"agent-big", "32"},
                                         {"agent-small", "3"}}) {
            auto seeded = yuzu::server::pg::exec_params(
                lease.get(),
                "INSERT INTO inventory_store.inventory_data "
                "(agent_id, plugin, data_json, collected_at) VALUES ($1, 'custom', $2, 1)",
                std::vector<std::string>{agent, std::string(R"({"ram":)") + ram + "}"});
            REQUIRE(seeded.status() == PGRES_COMMAND_OK);
        }
    }
    AsyncHarness h(pool, /*with_dispatch=*/true, &inventory);

    int status = 0;
    auto ok = h.post(
        "/api/v1/result-sets/from-inventory-query",
        R"({"name":"big","conditions":[{"plugin":"custom","field":"ram","op":">","value":5}]})",
        status);
    REQUIRE(status == 201);
    CHECK(ok["data"]["device_count"] == 1); // was 2: value 5 became "" and `>` matched both

    for (const char* cond :
         {R"({"plugin":"custom","field":"ram","op":">","value":null})",
          R"({"plugin":"custom","field":"ram","op":">","value":[5]})",
          R"({"plugin":"custom","field":"ram","op":">","value":{"n":5}})",
          R"({"plugin":"custom","field":"ram","op":">","value":true})",
          R"({"plugin":"custom","field":"ram","op":"contains","value":5})",
          R"({"plugin":"custom","field":"ram","op":5,"value":"5"})",
          R"({"plugin":7,"field":"ram","op":">","value":"5"})"}) {
        const std::string body = std::string(R"({"name":"refused","conditions":[)") + cond + "]}";
        INFO(body);
        int st = 0;
        auto j = h.post("/api/v1/result-sets/from-inventory-query", body, st);
        CHECK(st == 400);
        CHECK(j["error"]["message"].get<std::string>().find("conditions[]") != std::string::npos);
    }
    // EVERY JSON float is refused (CDX-P1-01): 9007199254740993.0 is already 9007199254740992.0
    // once parsed, so stored 9007199254740993 `>` it used to match.
    for (const char* cond :
         {R"({"plugin":"custom","field":"ram","op":">","value":9007199254740993.0})",
          R"({"plugin":"custom","field":"ram","op":"==","value":1e300})",
          // A JSON float with a fraction is refused (its text is gone); a decimal string over 15
          // significant digits, subnormal or out of the double range is refused too.
          R"({"plugin":"custom","field":"ram","op":">=","value":0.5})",
          // even a whole-valued JSON float: 5.0 cannot be told from 5.00000000000000001
          R"({"plugin":"custom","field":"ram","op":">","value":5.0})",
          R"({"plugin":"custom","field":"ram","op":"==","value":1e3})",
          R"({"plugin":"custom","field":"ram","op":"<=","value":"9007199254740993.5"})",
          R"({"plugin":"custom","field":"ram","op":">","value":"5.00000000000000001"})",
          R"({"plugin":"custom","field":"ram","op":">","value":"1e-320"})",
          R"({"plugin":"custom","field":"ram","op":">","value":"1e400"})"}) {
        const std::string body = std::string(R"({"name":"refused","conditions":[)") + cond + "]}";
        INFO(body);
        int st = 0;
        auto j = h.post("/api/v1/result-sets/from-inventory-query", body, st);
        CHECK(st == 400);
        const auto msg = j["error"]["message"].get<std::string>();
        CHECK((msg.find("15 significant digits") != std::string::npos ||
               msg.find("JSON string") != std::string::npos));
    }
    // The same number as a decimal string is accepted under an ordering operator (32 > "5.0"
    // selects one).
    {
        int st = 0;
        auto j = h.post("/api/v1/result-sets/from-inventory-query",
                        R"({"name":"integral","conditions":[{"plugin":"custom","field":"ram","op":">","value":"5.0"}]})",
                        st);
        CHECK(st == 201);
        CHECK(j["data"]["device_count"] == 1);
    }
    std::string next;
    CHECK(h.store->list_by_owner("operator-1", "", 50, next).size() == 2); // "big" and "integral"
}

TEST_CASE("from-inventory-query: a supplied parent_id is persisted as scope_input_id "
          "(Gate 8 governance follow-up positive control, #4306)",
          "[pg][result_set][async][inventory][reeval][security][4306]") {
    // Gate 7's #4306 follow-up added this route's own scope_input_id merge
    // (rest_api_v1.cpp, body["scope_input_id"] = pid) but shipped with no
    // direct test proving the merge actually happens -- only the fact that
    // re-eval's source_kind allowlist independently refuses kInventoryQuery
    // was covered. This does not need a full re-eval assertion (re-eval never
    // accepts inventory_query regardless) -- just confirm the stored row.
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    InventoryStore inventory{pool};
    REQUIRE(inventory.is_open());
    AsyncHarness h(pool, /*with_dispatch=*/true, &inventory);
    auto parent = h.seed_materialized("inv-query-parent", {"a1"});

    int status = 0;
    auto body = h.post("/api/v1/result-sets/from-inventory-query",
                       R"({"name":"child-of-parent","parent_id":")" + parent + R"("})",
                       status);
    REQUIRE(status == 201);
    auto new_id = body["data"]["id"].get<std::string>();

    auto row = get_ok(*h.store, new_id);
    REQUIRE(row.has_value());
    auto sp = nlohmann::json::parse(row->source_payload, nullptr, false);
    REQUIRE(sp.is_object());
    CHECK(sp.value("scope_input_id", "") == parent);
}

// #2437-class guard (C11/C12): a stored data_json row nesting past
// kMcpMaxJsonDepth reaches evaluate_inventory() (inventory_eval.cpp) via this
// exact route. json::parse handles very deep input fine, so without the
// guard the row parses cleanly and json_value_to_string's dump() fallback on
// the parsed tree would SIGSEGV the whole process, taking the OTHER
// matching agent's membership down with it. Seeded directly via SQL
// (bypassing the gateway write-side guard) to prove this read-side guard
// independently, mirroring the confinement test's seeding pattern above.
//
// Uses "exists" rather than "==": with "==" the poisoned record's
// dump()-fallback string would never equal the target value, so the guard's
// absence would be invisible at this level (verified separately in
// test_inventory_eval.cpp, which is the actual code under test and proves
// reachability directly). "exists" matches on presence alone, so it is
// answered TRUE for the poisoned record's "field1" whether the guard runs
// or not, making the response status the deciding, guard-dependent signal
// here too (a crash without the guard, a clean 503 with it). Real structural
// nesting, NOT brackets inside a string literal: json_exceeds_depth
// deliberately does not count bracket characters inside a string value as
// structure. Reachability-proxy depth (36 > kMcpMaxJsonDepth's 32), never
// the real ~100,000-level attack depth.
//
// #4496: this producer MATERIALISES its match set into a durable result set
// other operators/dispatches consume later, so poison-exclusion is folded
// into the SAME M1 dispatch-targeting-invariant refusal as a byte-capped read
// (see "from-inventory-query refuses a byte-capped read without creating a
// set" above, the direct precedent) rather than a flag on a 201 - a flag on
// this response would never reach a downstream consumer of the created set.
// This test previously asserted the OPPOSITE (a 201 with the poisoned agent
// silently dropped from membership); #4496 replaces that silent narrowing
// with an explicit refusal.
TEST_CASE("from-inventory-query: a poisoned stored data_json refuses the request rather "
          "than silently materialising a narrowed set, no crash",
          "[pg][result_set][async][inventory][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());

    InventoryStore inventory{pool};
    REQUIRE(inventory.is_open());
    const std::string poisoned_json =
        R"({"field1":)" + std::string(35, '[') + std::string(35, ']') + "}";
    {
        auto lease = pool.acquire();
        REQUIRE(lease);
        auto seeded_poisoned = yuzu::server::pg::exec_params(
            lease.get(),
            "INSERT INTO inventory_store.inventory_data "
            "(agent_id, plugin, data_json, collected_at) VALUES ($1, 'custom', $2, 1)",
            std::vector<std::string>{"agent-poisoned", poisoned_json});
        REQUIRE(seeded_poisoned.status() == PGRES_COMMAND_OK);
        auto seeded_healthy = yuzu::server::pg::exec_params(
            lease.get(),
            "INSERT INTO inventory_store.inventory_data "
            "(agent_id, plugin, data_json, collected_at) VALUES ($1, 'custom', "
            "'{\"field1\":\"match\"}', 1)",
            std::vector<std::string>{"agent-healthy"});
        REQUIRE(seeded_healthy.status() == PGRES_COMMAND_OK);
    }

    AsyncHarness h(pool, /*with_dispatch=*/true, &inventory);

    int status = 0;
    h.post(
        "/api/v1/result-sets/from-inventory-query",
        R"({"name":"depth-guard","conditions":[{"plugin":"custom","field":"field1","op":"exists","value":""}]})",
        status);
    REQUIRE(status == 503); // no crash, and no silently-narrowed set either
    std::string next;
    CHECK(h.store->list_by_owner("operator-1", "", 50, next).empty());
    bool saw_poison_failure = false;
    for (const auto& a : h.audits)
        if (a.action == "result_set.create" && a.result == "failure" &&
            a.detail.find("poison_excluded") != std::string::npos)
            saw_poison_failure = true;
    CHECK(saw_poison_failure);
}

TEST_CASE("POST /api/v1/inventory/evaluate: a body that is not a JSON object is 400, not an exception",
          "[pg][result_set][inventory][inventory_eval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    InventoryStore inventory{pool};
    REQUIRE(inventory.is_open());
    AsyncHarness h(pool, /*with_dispatch=*/true, &inventory);
    for (const char* bad : {"[]", "null", "5", R"("x")", "true"}) {
        INFO(bad);
        int status = 0;
        h.post("/api/v1/inventory/evaluate", bad, status);
        CHECK(status == 400);
    }
}

TEST_CASE("from-inventory-query: a degraded inventory store is a 503 carrying the retry hint",
          "[pg][result_set][inventory][inventory_eval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    // A size-1 inventory pool whose only connection the test holds: the store is open but every
    // read times out, which is the store's degrade answer.
    PgPool tiny{{.conninfo = db.dsn(), .size = 1}};
    REQUIRE(tiny.valid());
    InventoryStore degraded{tiny};
    REQUIRE(degraded.is_open());
    AsyncHarness h(pool, /*with_dispatch=*/true, &degraded);
    auto held = tiny.acquire();
    REQUIRE(held);

    int status = 0;
    auto j = h.post("/api/v1/result-sets/from-inventory-query", R"({"name":"x"})", status);
    REQUIRE(status == 503);
    REQUIRE(j.contains("error"));
    CHECK(j["error"]["message"].get<std::string>().find("inventory store degraded") !=
          std::string::npos);
    REQUIRE(j["error"]["retry_after_ms"].is_number());
    CHECK(j["error"]["retry_after_ms"].get<std::int64_t>() == mcp::kMcpStoreFaultRetryMs);
}

// #4496: the healthy-only sibling of the test above - proves the refusal is
// specific to an actual poisoned record, not a false-positive that fires on
// every from-inventory-query call after this fix.
TEST_CASE("from-inventory-query: no poisoned record present -- matching membership is "
          "materialised normally",
          "[pg][result_set][async][inventory][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());

    InventoryStore inventory{pool};
    REQUIRE(inventory.is_open());
    {
        auto lease = pool.acquire();
        REQUIRE(lease);
        auto seeded_healthy = yuzu::server::pg::exec_params(
            lease.get(),
            "INSERT INTO inventory_store.inventory_data "
            "(agent_id, plugin, data_json, collected_at) VALUES ($1, 'custom', "
            "'{\"field1\":\"match\"}', 1)",
            std::vector<std::string>{"agent-healthy"});
        REQUIRE(seeded_healthy.status() == PGRES_COMMAND_OK);
    }

    AsyncHarness h(pool, /*with_dispatch=*/true, &inventory);

    int status = 0;
    auto body = h.post(
        "/api/v1/result-sets/from-inventory-query",
        R"({"name":"depth-guard-healthy","conditions":[{"plugin":"custom","field":"field1","op":"exists","value":""}]})",
        status);
    REQUIRE(status == 201);
    CHECK(body["data"]["device_count"] == 1);
    std::string next;
    auto members = h.store->members(body["data"]["id"].get<std::string>(), "", 10, next);
    REQUIRE(members.size() == 1);
    CHECK(members[0] == "agent-healthy");
}

// #4496 follow-up: the sibling of the poisoned-record test above, for the
// OTHER cause evaluate_inventory() can exclude a record for -- a genuine
// JSON parse error rather than over-nesting. Seeded directly via SQL
// (bypassing the gateway write-side guard, which checks nesting depth only,
// not general JSON validity) to prove this read-side guard independently.
// Uses "exists" for the same discriminating reason as the poisoned test: a
// caller who wrote "==" could not tell a guarded exclusion from an ordinary
// no-match.
TEST_CASE("from-inventory-query: a malformed stored data_json refuses the request rather "
          "than silently materialising a narrowed set, no crash",
          "[pg][result_set][async][inventory][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());

    InventoryStore inventory{pool};
    REQUIRE(inventory.is_open());
    {
        auto lease = pool.acquire();
        REQUIRE(lease);
        auto seeded_malformed = yuzu::server::pg::exec_params(
            lease.get(),
            "INSERT INTO inventory_store.inventory_data "
            "(agent_id, plugin, data_json, collected_at) VALUES ($1, 'custom', "
            "'not valid json {{{', 1)",
            std::vector<std::string>{"agent-malformed"});
        REQUIRE(seeded_malformed.status() == PGRES_COMMAND_OK);
        auto seeded_healthy = yuzu::server::pg::exec_params(
            lease.get(),
            "INSERT INTO inventory_store.inventory_data "
            "(agent_id, plugin, data_json, collected_at) VALUES ($1, 'custom', "
            "'{\"field1\":\"match\"}', 1)",
            std::vector<std::string>{"agent-healthy"});
        REQUIRE(seeded_healthy.status() == PGRES_COMMAND_OK);
    }

    AsyncHarness h(pool, /*with_dispatch=*/true, &inventory);

    int status = 0;
    h.post(
        "/api/v1/result-sets/from-inventory-query",
        R"({"name":"parse-error-guard","conditions":[{"plugin":"custom","field":"field1","op":"exists","value":""}]})",
        status);
    REQUIRE(status == 503); // no crash, and no silently-narrowed set either
    std::string next;
    CHECK(h.store->list_by_owner("operator-1", "", 50, next).empty());
    bool saw_parse_error_failure = false;
    for (const auto& a : h.audits)
        if (a.action == "result_set.create" && a.result == "failure" &&
            a.detail.find("parse_error_excluded") != std::string::npos)
            saw_parse_error_failure = true;
    CHECK(saw_parse_error_failure);
}

// #4496 follow-up: the healthy-only sibling of the test above - proves the
// refusal is specific to an actual malformed record, not a false-positive
// that fires on every from-inventory-query call after this fix.
TEST_CASE("from-inventory-query: no malformed record present -- matching membership is "
          "materialised normally",
          "[pg][result_set][async][inventory][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());

    InventoryStore inventory{pool};
    REQUIRE(inventory.is_open());
    {
        auto lease = pool.acquire();
        REQUIRE(lease);
        auto seeded_healthy = yuzu::server::pg::exec_params(
            lease.get(),
            "INSERT INTO inventory_store.inventory_data "
            "(agent_id, plugin, data_json, collected_at) VALUES ($1, 'custom', "
            "'{\"field1\":\"match\"}', 1)",
            std::vector<std::string>{"agent-healthy"});
        REQUIRE(seeded_healthy.status() == PGRES_COMMAND_OK);
    }

    AsyncHarness h(pool, /*with_dispatch=*/true, &inventory);

    int status = 0;
    auto body = h.post(
        "/api/v1/result-sets/from-inventory-query",
        R"({"name":"parse-error-guard-healthy","conditions":[{"plugin":"custom","field":"field1","op":"exists","value":""}]})",
        status);
    REQUIRE(status == 201);
    CHECK(body["data"]["device_count"] == 1);
    std::string next;
    auto members = h.store->members(body["data"]["id"].get<std::string>(), "", 10, next);
    REQUIRE(members.size() == 1);
    CHECK(members[0] == "agent-healthy");
}

// #4541 review (Important finding 2): both producer tests above seed only
// ONE excluded cause at a time. `evaluate_inventory()` checks poison BEFORE
// parse-error (see its own excluded_by_depth/excluded_by_parse_error
// ordering), so a record set carrying BOTH problems must always report
// poison_excluded and never parse_error_excluded - a caller-facing contract
// docs/user-manual/rest-api.md states explicitly ("a caller is always told
// which cause remains, never that both have cleared at once"). Only a
// unit-level test (test_inventory_eval.cpp's "excluded_by_depth and
// excluded_by_parse_error accumulate independently") asserted the two
// out-param counts directly; this proves the actual 503 body, audit detail
// AND metric reason at the route layer, when both fire in the same call.
TEST_CASE("from-inventory-query: a poisoned AND a malformed record in the same call reports "
          "poison_excluded, never parse_error_excluded",
          "[pg][result_set][async][inventory][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());

    InventoryStore inventory{pool};
    REQUIRE(inventory.is_open());
    const std::string poisoned_json =
        R"({"field1":)" + std::string(35, '[') + std::string(35, ']') + "}";
    {
        auto lease = pool.acquire();
        REQUIRE(lease);
        auto seeded_poisoned = yuzu::server::pg::exec_params(
            lease.get(),
            "INSERT INTO inventory_store.inventory_data "
            "(agent_id, plugin, data_json, collected_at) VALUES ($1, 'custom', $2, 1)",
            std::vector<std::string>{"agent-poisoned", poisoned_json});
        REQUIRE(seeded_poisoned.status() == PGRES_COMMAND_OK);
        auto seeded_malformed = yuzu::server::pg::exec_params(
            lease.get(),
            "INSERT INTO inventory_store.inventory_data "
            "(agent_id, plugin, data_json, collected_at) VALUES ($1, 'custom', "
            "'not valid json {{{', 1)",
            std::vector<std::string>{"agent-malformed"});
        REQUIRE(seeded_malformed.status() == PGRES_COMMAND_OK);
    }

    AsyncHarness h(pool, /*with_dispatch=*/true, &inventory);

    int status = 0;
    auto body = h.post(
        "/api/v1/result-sets/from-inventory-query",
        R"({"name":"combined-guard","conditions":[{"plugin":"custom","field":"field1","op":"exists","value":""}]})",
        status);
    REQUIRE(status == 503);
    REQUIRE(body.contains("error"));
    const auto message = body["error"]["message"].get<std::string>();
    CHECK(message.find("nesting too deeply") != std::string::npos);
    CHECK(message.find("failing to parse") == std::string::npos);
    std::string next;
    CHECK(h.store->list_by_owner("operator-1", "", 50, next).empty());
    bool saw_poison_failure = false;
    bool saw_parse_error_failure = false;
    for (const auto& a : h.audits) {
        if (a.action == "result_set.create" && a.result == "failure") {
            if (a.detail.find("poison_excluded") != std::string::npos)
                saw_poison_failure = true;
            if (a.detail.find("parse_error_excluded") != std::string::npos)
                saw_parse_error_failure = true;
        }
    }
    CHECK(saw_poison_failure);
    CHECK_FALSE(saw_parse_error_failure);
    // #4541 review minor: assert the metric counter reason too, not just
    // status/audit - kReasonPoisonExcluded/kReasonParseErrorExcluded
    // (dispatch_target_shape.hpp) label yuzu_server_dispatch_target_rejected_total.
    CHECK(h.metrics
              .counter("yuzu_server_dispatch_target_rejected_total",
                       {{"route", "result_set_inventory_query"}, {"reason", "poison_excluded"}})
              .value() == 1.0);
    CHECK(h.metrics
              .counter("yuzu_server_dispatch_target_rejected_total",
                       {{"route", "result_set_inventory_query"},
                        {"reason", "parse_error_excluded"}})
              .value() == 0.0);
}

// ═══════════════════════════════════════════════════════════════════════════
// #4496: POST /api/v1/inventory/evaluate -- the read-only third caller of
// evaluate_inventory(). Unlike the two producers above, this route is a
// synchronous READ (no durable artifact materialised downstream), so it
// surfaces poison-exclusion as a `results_excluded_by_poison` count on the
// response rather than refusing the request. This harness's `fleet_read_fn`
// gates the same route as from-inventory-query above, so AsyncHarness is
// reused rather than a new fixture.
// ═══════════════════════════════════════════════════════════════════════════

TEST_CASE("POST /api/v1/inventory/evaluate: a poisoned record is flagged via "
          "results_excluded_by_poison, a healthy matching agent is still returned",
          "[pg][result_set][inventory][inventory_eval][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());

    InventoryStore inventory{pool};
    REQUIRE(inventory.is_open());
    const std::string poisoned_json =
        R"({"field1":)" + std::string(35, '[') + std::string(35, ']') + "}";
    {
        auto lease = pool.acquire();
        REQUIRE(lease);
        auto seeded_poisoned = yuzu::server::pg::exec_params(
            lease.get(),
            "INSERT INTO inventory_store.inventory_data "
            "(agent_id, plugin, data_json, collected_at) VALUES ($1, 'custom', $2, 1)",
            std::vector<std::string>{"agent-poisoned", poisoned_json});
        REQUIRE(seeded_poisoned.status() == PGRES_COMMAND_OK);
        auto seeded_healthy = yuzu::server::pg::exec_params(
            lease.get(),
            "INSERT INTO inventory_store.inventory_data "
            "(agent_id, plugin, data_json, collected_at) VALUES ($1, 'custom', "
            "'{\"field1\":\"match\"}', 1)",
            std::vector<std::string>{"agent-healthy"});
        REQUIRE(seeded_healthy.status() == PGRES_COMMAND_OK);
    }

    AsyncHarness h(pool, /*with_dispatch=*/true, &inventory);

    int status = 0;
    auto body = h.post(
        "/api/v1/inventory/evaluate",
        R"({"conditions":[{"plugin":"custom","field":"field1","op":"exists","value":""}]})",
        status);
    REQUIRE(status == 200); // no crash, no refusal on this read-only route
    REQUIRE(body["data"].is_array());
    REQUIRE(body["data"].size() == 1);
    CHECK(body["data"][0]["agent_id"] == "agent-healthy");
    CHECK(body["results_excluded_by_poison"] == 1);
}

// UP-9 / CH-9: an evaluation over a read that hit its 5000-row cap says so. The matches it returns
// are then those of the newest 5000 records only, and the flag is the only signal that devices
// beyond them were not read, so a caller must never see a cap-limited answer without it. Every
// response carries `truncated` and `truncated_reason`, EXACT: a read of exactly 5000 rows is
// complete (the read asks for one row more than the cap to tell the two apart).
// Kills: the evaluate route dropping the verdict (or the page info it passes to the store), and the
// read dropping its +1 probe (limit 5000, so a cut read looks whole): the 5001-row case goes red;
// raising the flag on a read that was not cut: the 4999 and the exactly-5000 cases go red.
TEST_CASE("POST /api/v1/inventory/evaluate: truncated and truncated_reason are exact at the "
          "5000-row cap",
          "[pg][result_set][inventory][inventory_eval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    InventoryStore inventory{pool};
    REQUIRE(inventory.is_open());
    const auto seed = [&](int first, int last) {
        auto lease = pool.acquire();
        REQUIRE(lease);
        auto r = yuzu::server::pg::exec_params(
            lease.get(),
            "INSERT INTO inventory_store.inventory_data (agent_id, plugin, data_json, collected_at) "
            "SELECT 'agent-' || g, 'custom', '{\"field1\":\"match\"}', g "
            "FROM generate_series($1::int, $2::int) AS g",
            std::vector<std::string>{std::to_string(first), std::to_string(last)});
        REQUIRE(r.status() == PGRES_COMMAND_OK);
    };
    AsyncHarness h(pool, /*with_dispatch=*/true, &inventory);
    const std::string body =
        R"({"conditions":[{"plugin":"custom","field":"field1","op":"exists","value":""}]})";

    seed(1, 4999);
    int status = 0;
    auto under = h.post("/api/v1/inventory/evaluate", body, status);
    REQUIRE(status == 200);
    CHECK(under["data"].size() == 4999);
    CHECK(under["truncated"] == false);
    REQUIRE(under.contains("truncated_reason"));
    CHECK(under["truncated_reason"].is_null());
    CHECK_FALSE(under.contains("result_truncated_by_cap"));

    seed(5000, 5000); // exactly 5000 rows: the cap itself, nothing lost
    auto exact = h.post("/api/v1/inventory/evaluate", body, status);
    REQUIRE(status == 200);
    CHECK(exact["data"].size() == 5000);
    CHECK(exact["truncated"] == false);
    CHECK(exact["truncated_reason"].is_null());
    CHECK_FALSE(exact.contains("result_truncated_by_cap"));

    seed(5001, 5001); // 5001 rows now: one more than the cap
    auto over = h.post("/api/v1/inventory/evaluate", body, status);
    REQUIRE(status == 200);
    CHECK(over["data"].size() == 5000); // the newest 5000 only, the probe row is not evaluated
    CHECK(over["truncated"] == true);
    CHECK(over["truncated_reason"] == "row_cap");
    REQUIRE(over.contains("result_truncated_by_cap"));
    CHECK(over["result_truncated_by_cap"] == true);
    // The newest 5000 are 2..5001: the oldest row (agent-1) is the one not read.
    bool saw_oldest = false;
    for (const auto& r : over["data"])
        saw_oldest = saw_oldest || r["agent_id"] == "agent-1";
    CHECK_FALSE(saw_oldest);
}

// UP-9: from-inventory-query materialises a TARGETING set, so a read cut by either cap is refused
// (never a partial set), and the refusal names which cap. A read of exactly 5000 rows is whole and
// is materialised. Kills: the +1 probe being dropped (the 5001-row read is then materialised as if
// whole) and the refusal text losing its token or cause.
TEST_CASE("POST /api/v1/result-sets/from-inventory-query: refuses a read cut at the row cap and "
          "names it, materialises a read of exactly the cap",
          "[pg][result_set][inventory]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    InventoryStore inventory{pool};
    REQUIRE(inventory.is_open());
    const auto seed = [&](int first, int last, const char* value) {
        auto lease = pool.acquire();
        REQUIRE(lease);
        auto r = yuzu::server::pg::exec_params(
            lease.get(),
            "INSERT INTO inventory_store.inventory_data (agent_id, plugin, data_json, collected_at) "
            "SELECT 'agent-' || g, 'custom', '{\"field1\":\"' || $3 || '\"}', g "
            "FROM generate_series($1::int, $2::int) AS g",
            std::vector<std::string>{std::to_string(first), std::to_string(last), value});
        REQUIRE(r.status() == PGRES_COMMAND_OK);
    };
    AsyncHarness h(pool, /*with_dispatch=*/true, &inventory);
    // Only the newest rows carry the value the condition selects: the set stays small.
    const std::string body =
        R"({"name":"cap-probe","conditions":[{"plugin":"custom","field":"field1","op":"==","value":"hit"}]})";

    seed(1, 4990, "miss");
    seed(4991, 5000, "hit"); // exactly 5000 rows
    int status = 0;
    auto ok = h.post("/api/v1/result-sets/from-inventory-query", body, status);
    REQUIRE(status == 201);
    CHECK(ok["data"]["device_count"] == 10);

    seed(5001, 5001, "hit"); // 5001 rows: the cap cut the read
    auto refused = h.post("/api/v1/result-sets/from-inventory-query", body, status);
    REQUIRE(status == 503);
    const auto message = refused["error"]["message"].get<std::string>();
    CHECK(message.starts_with("INVENTORY_QUERY_TRUNCATED: row_cap."));
    CHECK(message.find("byte cap") == std::string::npos);
    CHECK(refused["error"]["retry_after_ms"].is_null()); // a retry reads the same rows again
    REQUIRE_FALSE(h.audits.empty());
    CHECK(h.audits.back().detail ==
          "reason=query_truncated source_kind=inventory_query cap=row_cap");
    std::string next;
    CHECK(h.store->list_by_owner("operator-1", "", 50, next).size() == 1); // only the first set
}

// Kills: the cap verdict preferring row_cap when the read was cut by both caps (the evaluate
// route and the refusal token would then name the lesser cut: the byte budget returned fewer rows
// than the row cap alone would have).
TEST_CASE("POST /api/v1/inventory/evaluate and from-inventory-query: a read cut by both caps says "
          "byte_cap",
          "[pg][result_set][inventory][inventory_eval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    InventoryStore inventory{pool};
    REQUIRE(inventory.is_open());
    {
        auto lease = pool.acquire();
        REQUIRE(lease);
        // 5001 rows of 2000 bytes: over the 5000-row cap and over the 8 MiB budget.
        auto r = yuzu::server::pg::exec_params(
            lease.get(),
            "INSERT INTO inventory_store.inventory_data (agent_id, plugin, data_json, collected_at) "
            "SELECT 'agent-' || g, 'custom', '{\"field1\":\"' || repeat('x', 2000) || '\"}', g "
            "FROM generate_series(1, 5001) AS g",
            std::vector<std::string>{});
        REQUIRE(r.status() == PGRES_COMMAND_OK);
    }
    AsyncHarness h(pool, /*with_dispatch=*/true, &inventory);
    int status = 0;
    auto evaluated = h.post(
        "/api/v1/inventory/evaluate",
        R"({"conditions":[{"plugin":"custom","field":"field1","op":"exists","value":""}]})", status);
    REQUIRE(status == 200);
    CHECK(evaluated["truncated"] == true);
    CHECK(evaluated["truncated_reason"] == "byte_cap");
    auto refused = h.post("/api/v1/result-sets/from-inventory-query", R"({"name":"both"})", status);
    REQUIRE(status == 503);
    CHECK(refused["error"]["message"].get<std::string>().starts_with(
        "INVENTORY_QUERY_TRUNCATED: byte_cap."));
}

// #4496: the healthy-only sibling of the test above - proves the field is
// absent, not merely 0-but-present-as-a-false-positive, when nothing was
// excluded (same "absent when zero" convention as `result_truncated_by_cap`
// on this route).
TEST_CASE("POST /api/v1/inventory/evaluate: no poisoned record present -- "
          "results_excluded_by_poison is absent from the response",
          "[pg][result_set][inventory][inventory_eval][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());

    InventoryStore inventory{pool};
    REQUIRE(inventory.is_open());
    {
        auto lease = pool.acquire();
        REQUIRE(lease);
        auto seeded_healthy = yuzu::server::pg::exec_params(
            lease.get(),
            "INSERT INTO inventory_store.inventory_data "
            "(agent_id, plugin, data_json, collected_at) VALUES ($1, 'custom', "
            "'{\"field1\":\"match\"}', 1)",
            std::vector<std::string>{"agent-healthy"});
        REQUIRE(seeded_healthy.status() == PGRES_COMMAND_OK);
    }

    AsyncHarness h(pool, /*with_dispatch=*/true, &inventory);

    int status = 0;
    auto body = h.post(
        "/api/v1/inventory/evaluate",
        R"({"conditions":[{"plugin":"custom","field":"field1","op":"exists","value":""}]})",
        status);
    REQUIRE(status == 200);
    REQUIRE(body["data"].size() == 1);
    CHECK_FALSE(body.contains("results_excluded_by_poison"));
}

// #4644: the same numeric-operand rule on the third caller. Reverting only this route's
// parse_inventory_condition call must turn this red.
TEST_CASE("POST /api/v1/inventory/evaluate: a numeric condition value is compared numerically, "
          "and a value or key of the wrong type is a 400 (#4644)",
          "[pg][result_set][inventory][inventory_eval][numeric_params]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());

    InventoryStore inventory{pool};
    REQUIRE(inventory.is_open());
    {
        auto lease = pool.acquire();
        REQUIRE(lease);
        for (const auto& [agent, ram] : {std::pair<const char*, const char*>{"agent-big", "32"},
                                         {"agent-small", "3"},
                                         {"agent-half", "5.5"},
                                         {"agent-tiny", "0.1234567"}}) {
            auto seeded = yuzu::server::pg::exec_params(
                lease.get(),
                "INSERT INTO inventory_store.inventory_data "
                "(agent_id, plugin, data_json, collected_at) VALUES ($1, 'custom', $2, 1)",
                std::vector<std::string>{agent, std::string(R"({"ram":)") + ram + "}"});
            REQUIRE(seeded.status() == PGRES_COMMAND_OK);
        }
    }
    AsyncHarness h(pool, /*with_dispatch=*/true, &inventory);

    auto agents_for = [&](const char* op, const char* value) {
        int status = 0;
        auto body = h.post("/api/v1/inventory/evaluate",
                           std::string(R"({"conditions":[{"plugin":"custom","field":"ram","op":")") +
                               op + R"(","value":)" + value + "}]}",
                           status);
        REQUIRE(status == 200);
        std::vector<std::string> ids;
        for (const auto& r : body["data"])
            ids.push_back(r["agent_id"].get<std::string>());
        std::sort(ids.begin(), ids.end());
        return ids;
    };
    using Ids = std::vector<std::string>;
    CHECK(agents_for(">", "5") == Ids{"agent-big", "agent-half"}); // was all three: 5 became ""
    // A decimal travels as a string under an ordering operator (a JSON float's text is lost).
    CHECK(agents_for(">=", R"("5.5")") == Ids{"agent-big", "agent-half"});
    CHECK(agents_for("<=", R"("5.5")") == Ids{"agent-half", "agent-small", "agent-tiny"});
    CHECK(agents_for("==", "32") == Ids{"agent-big"});
    CHECK(agents_for(">=", R"("32.0")") == Ids{"agent-big"});
    // The stored number is compared raw: a 7-decimal value is not rounded to 6 decimals first.
    CHECK(agents_for("<=", R"("0.1234567")") == Ids{"agent-tiny"});
    CHECK(agents_for(">", R"("0.1234567")") == Ids{"agent-big", "agent-half", "agent-small"});
    CHECK(agents_for("==", "0") == Ids{});

    for (const char* cond :
         {R"({"plugin":"custom","field":"ram","op":">","value":null})",
          R"({"plugin":"custom","field":"ram","op":">","value":[5]})",
          R"({"plugin":"custom","field":"ram","op":">","value":true})",
          R"({"plugin":"custom","field":"ram","op":"contains","value":5})",
          R"({"plugin":"custom","field":"ram","op":5,"value":"5"})",
          R"({"plugin":7,"field":"ram","op":">","value":"5"})"}) {
        const std::string body = std::string(R"({"conditions":[)") + cond + "]}";
        INFO(body);
        int st = 0;
        auto j = h.post("/api/v1/inventory/evaluate", body, st);
        CHECK(st == 400);
        CHECK(j["error"]["message"].get<std::string>().find("conditions[]") != std::string::npos);
    }
    // EVERY JSON float is refused with the string hint (CDX-P1-01), a whole-valued one too;
    // 2^53 itself, as an integer, is not.
    for (const char* cond :
         {R"({"plugin":"custom","field":"ram","op":">","value":9007199254740993.0})",
          R"({"plugin":"custom","field":"ram","op":"==","value":9007199254740992.0})",
          R"({"plugin":"custom","field":"ram","op":"<=","value":1e300})",
          R"({"plugin":"custom","field":"ram","op":"==","value":5.5})",
          R"({"plugin":"custom","field":"ram","op":"==","value":32.0})",
          R"({"plugin":"custom","field":"ram","op":">","value":1e3})",
          R"({"plugin":"custom","field":"ram","op":">=","value":22359.09411})"}) {
        const std::string body = std::string(R"({"conditions":[)") + cond + "]}";
        INFO(body);
        int st = 0;
        auto j = h.post("/api/v1/inventory/evaluate", body, st);
        CHECK(st == 400);
        CHECK(j["error"]["message"].get<std::string>().find("JSON string") != std::string::npos);
    }
    // A decimal STRING over 15 significant digits, out of range or subnormal is refused too.
    for (const char* cond :
         {R"({"plugin":"custom","field":"ram","op":">=","value":"9007199254740993.5"})",
          R"({"plugin":"custom","field":"ram","op":">","value":"5.00000000000000001"})",
          R"({"plugin":"custom","field":"ram","op":">","value":"1e-320"})",
          R"({"plugin":"custom","field":"ram","op":">","value":"1e400"})"}) {
        const std::string body = std::string(R"({"conditions":[)") + cond + "]}";
        INFO(body);
        int st = 0;
        auto j = h.post("/api/v1/inventory/evaluate", body, st);
        CHECK(st == 400);
        CHECK(j["error"]["message"].get<std::string>().find("15 significant digits") !=
              std::string::npos);
    }
    CHECK(agents_for("==", "9007199254740992") == Ids{});
    CHECK(agents_for(">=", R"("9007199254740993.0")") == Ids{});
}

// #4644 round 3 (F1): a stored JSON integer above INT64_MAX is rendered as itself on the REST
// evaluate route (its string `==` / `!=` / `contains` paths and `matched_value`), never as its
// int64 wrap "-1". Reverting only json_value_to_string's unsigned-first ordering turns this red.
TEST_CASE("POST /api/v1/inventory/evaluate: a stored unsigned above INT64_MAX is not read as its "
          "int64 wrap (#4644)",
          "[pg][result_set][inventory][inventory_eval][numeric_params]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());

    InventoryStore inventory{pool};
    REQUIRE(inventory.is_open());
    {
        auto lease = pool.acquire();
        REQUIRE(lease);
        auto seeded = yuzu::server::pg::exec_params(
            lease.get(),
            "INSERT INTO inventory_store.inventory_data "
            "(agent_id, plugin, data_json, collected_at) VALUES ($1, 'custom', $2, 1)",
            std::vector<std::string>{"agent-u64", R"({"big":18446744073709551615})"});
        REQUIRE(seeded.status() == PGRES_COMMAND_OK);
    }
    AsyncHarness h(pool, /*with_dispatch=*/true, &inventory);

    auto rows_for = [&](const char* op, const char* value) {
        int status = 0;
        auto body = h.post("/api/v1/inventory/evaluate",
                           std::string(R"({"conditions":[{"plugin":"custom","field":"big","op":")") +
                               op + R"(","value":")" + value + R"("}]})",
                           status);
        REQUIRE(status == 200);
        return body["data"];
    };
    CHECK(rows_for("==", "-1").empty());
    CHECK(rows_for("!=", "-1").size() == 1);
    CHECK(rows_for("contains", "-1").empty());
    const auto hit = rows_for("==", "18446744073709551615");
    REQUIRE(hit.size() == 1);
    CHECK(hit[0]["agent_id"] == "agent-u64");
    CHECK(hit[0]["matched_value"] == "18446744073709551615");
}

// #4496 follow-up: the sibling of the two `results_excluded_by_poison` tests
// above, for the OTHER exclusion cause -- a genuine JSON parse error.
TEST_CASE("POST /api/v1/inventory/evaluate: a malformed record is flagged via "
          "results_excluded_by_parse_error, a healthy matching agent is still returned",
          "[pg][result_set][inventory][inventory_eval][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());

    InventoryStore inventory{pool};
    REQUIRE(inventory.is_open());
    {
        auto lease = pool.acquire();
        REQUIRE(lease);
        auto seeded_malformed = yuzu::server::pg::exec_params(
            lease.get(),
            "INSERT INTO inventory_store.inventory_data "
            "(agent_id, plugin, data_json, collected_at) VALUES ($1, 'custom', "
            "'not valid json {{{', 1)",
            std::vector<std::string>{"agent-malformed"});
        REQUIRE(seeded_malformed.status() == PGRES_COMMAND_OK);
        auto seeded_healthy = yuzu::server::pg::exec_params(
            lease.get(),
            "INSERT INTO inventory_store.inventory_data "
            "(agent_id, plugin, data_json, collected_at) VALUES ($1, 'custom', "
            "'{\"field1\":\"match\"}', 1)",
            std::vector<std::string>{"agent-healthy"});
        REQUIRE(seeded_healthy.status() == PGRES_COMMAND_OK);
    }

    AsyncHarness h(pool, /*with_dispatch=*/true, &inventory);

    int status = 0;
    auto body = h.post(
        "/api/v1/inventory/evaluate",
        R"({"conditions":[{"plugin":"custom","field":"field1","op":"exists","value":""}]})",
        status);
    REQUIRE(status == 200); // no crash, no refusal on this read-only route
    REQUIRE(body["data"].is_array());
    REQUIRE(body["data"].size() == 1);
    CHECK(body["data"][0]["agent_id"] == "agent-healthy");
    CHECK(body["results_excluded_by_parse_error"] == 1);
}

// #4496 follow-up: the healthy-only sibling of the test above - proves the
// field is absent, not merely 0-but-present-as-a-false-positive, when
// nothing was excluded.
TEST_CASE("POST /api/v1/inventory/evaluate: no malformed record present -- "
          "results_excluded_by_parse_error is absent from the response",
          "[pg][result_set][inventory][inventory_eval][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());

    InventoryStore inventory{pool};
    REQUIRE(inventory.is_open());
    {
        auto lease = pool.acquire();
        REQUIRE(lease);
        auto seeded_healthy = yuzu::server::pg::exec_params(
            lease.get(),
            "INSERT INTO inventory_store.inventory_data "
            "(agent_id, plugin, data_json, collected_at) VALUES ($1, 'custom', "
            "'{\"field1\":\"match\"}', 1)",
            std::vector<std::string>{"agent-healthy"});
        REQUIRE(seeded_healthy.status() == PGRES_COMMAND_OK);
    }

    AsyncHarness h(pool, /*with_dispatch=*/true, &inventory);

    int status = 0;
    auto body = h.post(
        "/api/v1/inventory/evaluate",
        R"({"conditions":[{"plugin":"custom","field":"field1","op":"exists","value":""}]})",
        status);
    REQUIRE(status == 200);
    REQUIRE(body["data"].size() == 1);
    CHECK_FALSE(body.contains("results_excluded_by_parse_error"));
}

TEST_CASE("owner-scoped result-set routes: a service-scoped token is denied on all 9",
          "[pg][result_set][security]") {
    // #4980: from-inventory-query joined the other 8 hard-denied siblings —
    // previously it gated purely via fleet_read_fn's admit-and-confine
    // branch, which ADMITS a service-scoped caller rather than denying it,
    // even though the result set it materializes is owner-scoped to
    // session->username (the minting principal's identity, not the token's
    // own service tag) — the same cross-service-reach class the other 8
    // routes' hard-deny exists to prevent.
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    h.mock_token_scope_service = "printers";
    const std::string id = "rs_deadbeef00000000000000000000";

    auto get = [&](const std::string& path) {
        auto res = h.sink.Get(path);
        REQUIRE(res);
        return res->status;
    };
    auto post = [&](const std::string& path, const std::string& body) {
        auto res = h.sink.Post(path, body);
        REQUIRE(res);
        return res->status;
    };
    auto del = [&](const std::string& path) {
        auto res = h.sink.dispatch("DELETE", path);
        REQUIRE(res);
        return res->status;
    };

    CHECK(get("/api/v1/result-sets") == 403);
    CHECK(post("/api/v1/result-sets", R"({"name":"x"})") == 403);
    CHECK(get("/api/v1/result-sets/" + id) == 403);
    CHECK(get("/api/v1/result-sets/" + id + "/members") == 403);
    CHECK(get("/api/v1/result-sets/" + id + "/lineage") == 403);
    CHECK(post("/api/v1/result-sets/" + id + "/pin", "{}") == 403);
    CHECK(post("/api/v1/result-sets/" + id + "/unpin", "{}") == 403);
    CHECK(del("/api/v1/result-sets/" + id) == 403);
    CHECK(post("/api/v1/result-sets/from-inventory-query",
                R"({"conditions":[{"plugin":"os_info","field":"platform","op":"==","value":"linux"}]})") ==
          403);

    bool saw_list_denied = false;
    for (const auto& a : h.audits)
        if (a.action == "result_set.list.access_denied" && a.result == "denied")
            saw_list_denied = true;
    CHECK(saw_list_denied);

    bool saw_from_inventory_query_denied = false;
    for (const auto& a : h.audits)
        if (a.action == "result_set.create.access_denied" && a.result == "denied" &&
            a.detail.find("from-inventory-query") != std::string::npos)
            saw_from_inventory_query_denied = true;
    CHECK(saw_from_inventory_query_denied);

    // Clause (5), routed-concerns-access-control.md "Service-scoped API token
    // confinement": the A4 body must NOT name a `.permission` that would not,
    // by itself, admit the caller — a service-scoped token holding
    // Inventory:Read is STILL denied here, so naming it would be a false
    // self-remediation claim. Pin this on the response body itself (matching
    // test_inventory_routes.cpp's identical idiom for the same clause) rather
    // than relying only on the status-code check above, which would stay
    // green even if a future edit dropped the explicit "" and fell back to
    // the helper's GuaranteedState:Read default.
    auto raw = h.sink.Post(
        "/api/v1/result-sets/from-inventory-query",
        R"({"conditions":[{"plugin":"os_info","field":"platform","op":"==","value":"linux"}]})");
    REQUIRE(raw);
    REQUIRE(raw->status == 403);
    auto body = nlohmann::json::parse(raw->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    CHECK_FALSE(body["error"].contains("permission"));
    CHECK_FALSE(body["error"]["correlation_id"].get<std::string>().empty());
    CHECK(raw->get_header_value("X-Correlation-Id") ==
         body["error"]["correlation_id"].get<std::string>());
}

TEST_CASE("owner-scoped result-set routes: an ordinary session is unaffected "
          "(regression)",
          "[pg][result_set][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);

    auto res = h.sink.Get("/api/v1/result-sets");
    REQUIRE(res);
    CHECK(res->status == 200);
    for (const auto& a : h.audits)
        CHECK(a.action != "result_set.list.access_denied");
}

// ═══════════════════════════════════════════════════════════════════════════
// json-dump-depth-guard fix (#2437-class): nlohmann::json::dump() is
// unboundedly recursive. These bodies are otherwise-VALID, otherwise-ACCEPTED
// requests (every required field present and well-typed) with one extra
// deeply-nested field, so on unguarded code the request proceeds all the way
// to a store write / dispatch, and only the new depth check tells fixed and
// unfixed code apart - a bare non-object body would 400 on BOTH (the
// "body must be a JSON object" check), which would prove nothing.
// ═══════════════════════════════════════════════════════════════════════════

TEST_CASE("POST /api/v1/result-sets: a body nested past the depth limit is rejected "
          "before any store write",
          "[pg][result_set][security][depth]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    int status = 0;
    // The deep structure lives inside "source_payload" itself - the exact
    // field this handler calls .dump() on - not just a decoy field elsewhere.
    const std::string body =
        R"({"name":"deep","device_ids":["dev-1"],"source_payload":{"junk":)" +
        nested_array(40) + "}}";
    h.post("/api/v1/result-sets", body, status);
    CHECK(status == 400);
    std::string next;
    CHECK(h.store->list_by_owner("operator-1", "", 50, next).empty());
}

TEST_CASE("POST /api/v1/result-sets: a type-mismatched name is refused with 400, "
          "never an uncaught nlohmann::json::type_error",
          "[pg][result_set][security][4406]") {
    // Gate 8 sibling-sweep finding: this generic create route has the same
    // unguarded body.value("name", "") shape as from-echo-query/
    // from-instruction-result did before #4406's fix, but was never part of
    // that sweep since it's a synchronous direct-create path, not one of the
    // three async producers.
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    int status = 0;
    auto j = h.post("/api/v1/result-sets", R"({"name":123})", status);
    CHECK(status == 400);
    CHECK(j["error"]["message"].get<std::string>().find("name must be a JSON string") !=
          std::string::npos);
    std::string next;
    CHECK(h.store->list_by_owner("operator-1", "", 50, next).empty());
}

TEST_CASE("POST /api/v1/result-sets: a type-mismatched source_kind is refused with "
          "400, never an uncaught nlohmann::json::type_error",
          "[pg][result_set][security][4406]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    int status = 0;
    auto j = h.post("/api/v1/result-sets", R"({"name":"x","source_kind":123})", status);
    CHECK(status == 400);
    CHECK(j["error"]["message"].get<std::string>().find("source_kind must be a JSON string") !=
          std::string::npos);
    std::string next;
    CHECK(h.store->list_by_owner("operator-1", "", 50, next).empty());
}

TEST_CASE("POST /api/v1/result-sets: an oversized name is refused with 400",
          "[pg][result_set][security]") {
    // PR review finding: REST fixed the type-confusion crash on name but
    // never applied MCP's matching kResultSetNameMaxLen length cap.
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    nlohmann::json body;
    body["name"] = std::string(257, 'n');
    int status = 0;
    auto j = h.post("/api/v1/result-sets", body.dump(), status);
    CHECK(status == 400);
    CHECK(j["error"]["message"].get<std::string>().find("name must be at most 256 bytes") !=
          std::string::npos);
    std::string next;
    CHECK(h.store->list_by_owner("operator-1", "", 50, next).empty());
}

TEST_CASE("POST /api/v1/result-sets: an oversized source_kind is refused with 400",
          "[pg][result_set][security]") {
    // PR review finding: same missing length cap as name, above, for
    // kResultSetSourceKindMaxLen (64 bytes, MCP's own enforced value).
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    nlohmann::json body;
    body["name"] = "x";
    body["source_kind"] = std::string(65, 'k');
    int status = 0;
    auto j = h.post("/api/v1/result-sets", body.dump(), status);
    CHECK(status == 400);
    CHECK(j["error"]["message"].get<std::string>().find("source_kind must be at most 64 bytes") !=
          std::string::npos);
    std::string next;
    CHECK(h.store->list_by_owner("operator-1", "", 50, next).empty());
}

// #4307 item 6: the generic create route's parent_id shape check used to be
// `contains && is_string && !empty`, so a malformed/empty parent_id fell
// through to the untargeted "no parent" arm and was silently accepted --
// unlike the async producers above, this route never dispatches, so the
// consequence is a lineage/UX defect (the caller believes the set is
// parented and it silently isn't), not a dispatch-safety one -- no
// yuzu_server_dispatch_target_rejected_total counter (that metric family is
// reserved for the targeting-argument routes named in #2500).
TEST_CASE("POST /api/v1/result-sets: a malformed or empty parent_id is refused with 400, "
          "not silently treated as parentless",
          "[pg][result_set][security][4307]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());

    SECTION("numeric parent_id") {
        AsyncHarness h(pool);
        int status = 0;
        auto j = h.post("/api/v1/result-sets", R"({"name":"x","parent_id":123})", status);
        CHECK(status == 400);
        CHECK(j["error"]["message"].get<std::string>().find("RESULT_SET_BAD_PARENT") !=
              std::string::npos);
        std::string next;
        CHECK(h.store->list_by_owner("operator-1", "", 50, next).empty());
    }
    SECTION("empty-string parent_id") {
        AsyncHarness h(pool);
        int status = 0;
        auto j = h.post("/api/v1/result-sets", R"({"name":"x","parent_id":""})", status);
        CHECK(status == 400);
        CHECK(j["error"]["message"].get<std::string>().find("RESULT_SET_BAD_PARENT") !=
              std::string::npos);
        std::string next;
        CHECK(h.store->list_by_owner("operator-1", "", 50, next).empty());
    }
    SECTION("omitting parent_id still creates a parentless set (regression)") {
        AsyncHarness h(pool);
        int status = 0;
        auto j = h.post("/api/v1/result-sets", R"({"name":"x"})", status);
        CHECK(status == 201);
        CHECK(j.contains("data"));
        std::string next;
        CHECK(h.store->list_by_owner("operator-1", "", 50, next).size() == 1);
    }
}

// #4734: this route had no length bound on parent_id at all -- an oversized
// value was copied verbatim into the persisted source_payload's
// scope_input_id with no cap.
TEST_CASE("POST /api/v1/result-sets: an oversized parent_id is refused with 400",
          "[pg][result_set][security][4734]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());

    SECTION("65 bytes is refused") {
        AsyncHarness h(pool);
        nlohmann::json body;
        body["name"] = "x";
        body["parent_id"] = std::string(65, 'p');
        int status = 0;
        auto j = h.post("/api/v1/result-sets", body.dump(), status);
        CHECK(status == 400);
        CHECK(j["error"]["message"].get<std::string>().find(
                  "parent_id must be at most 64 bytes") != std::string::npos);
        std::string next;
        CHECK(h.store->list_by_owner("operator-1", "", 50, next).empty());
    }
    SECTION("exactly 64 bytes clears the length cap (boundary, 404s on ownership "
            "since it's a random unowned id, but never the length-cap 400)") {
        AsyncHarness h(pool);
        nlohmann::json body;
        body["name"] = "x";
        body["parent_id"] = std::string(yuzu::server::mcp::kResultSetParentIdMaxLen, 'p');
        int status = 0;
        auto j = h.post("/api/v1/result-sets", body.dump(), status);
        CHECK(status == 404);
        CHECK(j["error"]["message"].get<std::string>().find(
                  "parent_id must be at most 64 bytes") == std::string::npos);
        std::string next;
        CHECK(h.store->list_by_owner("operator-1", "", 50, next).empty());
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// #4983: device_ids[] existence + scope check on the generic create route.
// ═══════════════════════════════════════════════════════════════════════════

TEST_CASE("POST /api/v1/result-sets: a fully-valid, all-visible device_ids list "
          "still succeeds (no regression)",
          "[pg][result_set][security][4983]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool); // all_agent_ids_override defaults to {dev-1,dev-2,dev-3}
    int status = 0;
    auto j = h.post("/api/v1/result-sets",
                    R"({"name":"x","device_ids":["dev-1","dev-2"]})", status);
    CHECK(status == 201);
    CHECK(j["data"]["device_count"] == 2);
    CHECK(h.fleet_read_fn_reached);
}

TEST_CASE("POST /api/v1/result-sets: a device_ids list containing one nonexistent "
          "id is rejected 400, and no result set is created",
          "[pg][result_set][security][4983]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    int status = 0;
    auto j = h.post("/api/v1/result-sets",
                    R"({"name":"x","device_ids":["dev-1","ghost-nonexistent"]})", status);
    CHECK(status == 400);
    CHECK(j["error"]["message"].get<std::string>().find("RESULT_SET_UNKNOWN_DEVICE_ID") !=
          std::string::npos);
    CHECK(j["error"]["message"].get<std::string>().find("ghost-nonexistent") !=
          std::string::npos);
    std::string next;
    CHECK(h.store->list_by_owner("operator-1", "", 50, next).empty());
    // Fix 7 (governance round): the sibling parent_id denial audits -- this
    // rejection now does too.
    REQUIRE_FALSE(h.audits.empty());
    const auto& last = h.audits.back();
    CHECK(last.action == "result_set.create");
    CHECK(last.result == "denied");
    CHECK(last.detail == "reason=unknown_device_id");
}

TEST_CASE("POST /api/v1/result-sets: a device_ids list containing one real but "
          "out-of-scope id is rejected 400 identically to the nonexistent case "
          "(oracle-safety)",
          "[pg][result_set][security][4983]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    // A management-group-confined caller: "dev-2" genuinely exists (it's in
    // all_agent_ids_override) but is outside this caller's own visible set.
    h.fleet_read_scope_override = std::unordered_set<std::string>{"dev-1"};
    int status = 0;
    auto j = h.post("/api/v1/result-sets",
                    R"({"name":"x","device_ids":["dev-1","dev-2"]})", status);
    CHECK(status == 400);
    CHECK(j["error"]["message"].get<std::string>().find("RESULT_SET_UNKNOWN_DEVICE_ID") !=
          std::string::npos);
    CHECK(j["error"]["message"].get<std::string>().find("dev-2") != std::string::npos);
    std::string next;
    CHECK(h.store->list_by_owner("operator-1", "", 50, next).empty());
}

TEST_CASE("POST /api/v1/result-sets: fleet_read_fn is never reached when device_ids "
          "is absent or empty (no regression for callers not using this field)",
          "[pg][result_set][security][4983]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());

    SECTION("device_ids absent") {
        AsyncHarness h(pool);
        int status = 0;
        auto j = h.post("/api/v1/result-sets", R"({"name":"x"})", status);
        CHECK(status == 201);
        CHECK_FALSE(h.fleet_read_fn_reached);
    }
    SECTION("device_ids empty array") {
        AsyncHarness h(pool);
        int status = 0;
        auto j = h.post("/api/v1/result-sets", R"({"name":"x","device_ids":[]})", status);
        CHECK(status == 201);
        CHECK_FALSE(h.fleet_read_fn_reached);
    }
}

TEST_CASE("POST /api/v1/result-sets: a non-empty device_ids with an unwired "
          "fleet_read_fn fails closed 503, and no result set is created",
          "[pg][result_set][security][4983]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool, /*with_dispatch=*/true, /*inv=*/nullptr, /*with_exec_visible=*/true,
                  /*with_fleet_read_fn=*/false);
    int status = 0;
    auto j = h.post("/api/v1/result-sets", R"({"name":"x","device_ids":["dev-1"]})", status);
    CHECK(status == 503);
    CHECK(j["error"]["message"].get<std::string>().find("RESULT_SET_STORE_UNAVAILABLE") !=
          std::string::npos);
    std::string next;
    CHECK(h.store->list_by_owner("operator-1", "", 50, next).empty());
    // Fix 4 (Gate 4 SHOULD, #4983 fix round): the fragment's twin of this
    // misconfiguration branch already audited; REST's didn't until now.
    REQUIRE_FALSE(h.audits.empty());
    CHECK(h.audits.back().action == "result_set.create");
    CHECK(h.audits.back().result == "denied");
    CHECK(h.audits.back().detail == "reason=fleet_read_fn_unwired");
}

TEST_CASE("POST /api/v1/result-sets: a non-empty device_ids with an admitted "
          "fleet_read_fn but an unwired all_agent_ids_fn fails closed 503, and no "
          "result set is created",
          "[pg][result_set][security][4983]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool, /*with_dispatch=*/true, /*inv=*/nullptr, /*with_exec_visible=*/true,
                  /*with_fleet_read_fn=*/true, /*with_all_agent_ids_fn=*/false);
    int status = 0;
    auto j = h.post("/api/v1/result-sets", R"({"name":"x","device_ids":["dev-1"]})", status);
    CHECK(status == 503);
    CHECK(j["error"]["message"].get<std::string>().find("RESULT_SET_STORE_UNAVAILABLE") !=
          std::string::npos);
    CHECK(h.fleet_read_fn_reached); // the gate itself ran and admitted before the 2nd check tripped
    std::string next;
    CHECK(h.store->list_by_owner("operator-1", "", 50, next).empty());
    // Fix 4 (Gate 4 SHOULD, #4983 fix round).
    REQUIRE_FALSE(h.audits.empty());
    CHECK(h.audits.back().action == "result_set.create");
    CHECK(h.audits.back().result == "denied");
    CHECK(h.audits.back().detail == "reason=all_agent_ids_fn_unwired");
}

TEST_CASE("POST /api/v1/result-sets: more than kMaxCitedBadIds=20 bad ids are "
          "truncated in the error message with a '(+N more)' suffix",
          "[pg][result_set][security][4983]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    h.all_agent_ids_override = {}; // nothing exists -- every submitted id is "bad"
    nlohmann::json ids = nlohmann::json::array();
    for (int i = 0; i < 25; ++i)
        ids.push_back("ghost-" + std::to_string(i));
    int status = 0;
    auto j = h.post("/api/v1/result-sets",
                    nlohmann::json{{"name", "x"}, {"device_ids", ids}}.dump(), status);
    CHECK(status == 400);
    const auto msg = j["error"]["message"].get<std::string>();
    CHECK(msg.find("RESULT_SET_UNKNOWN_DEVICE_ID") != std::string::npos);
    CHECK(msg.find("ghost-0") != std::string::npos);
    CHECK(msg.find("ghost-19") != std::string::npos); // the 20th cited id (0-indexed)
    CHECK(msg.find("ghost-20") == std::string::npos); // the 21st is past the cap
    CHECK(msg.find("(+5 more)") != std::string::npos);
    std::string next;
    CHECK(h.store->list_by_owner("operator-1", "", 50, next).empty());
}

// Gate 3 SHOULD (cpp-expert, #4983 fix round): MCP's create_result_set twin
// already enforces this same kResultSetDeviceIdMaxLen (256 bytes) per entry;
// this REST route's identical device_ids array-parse loop had no such bound
// -- up to kMaxCitedBadIds (20) of these caller-supplied strings get echoed
// back into the RESULT_SET_UNKNOWN_DEVICE_ID body/toast on the sibling
// dashboard-fragment route, where the echo lands in an HTTP response HEADER
// (a real protocol/proxy size ceiling a JSON body doesn't share) -- apply the
// same cap here for consistency with that fix.
TEST_CASE("POST /api/v1/result-sets: a device_ids entry over 256 bytes is "
          "rejected 400, and no result set is created (#4983 Gate 3 SHOULD)",
          "[pg][result_set][security][4983]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    const std::string oversized_id(257, 'a');
    int status = 0;
    auto j = h.post("/api/v1/result-sets",
                    nlohmann::json{{"name", "x"},
                                  {"device_ids", nlohmann::json::array({oversized_id})}}
                        .dump(),
                    status);
    CHECK(status == 400);
    CHECK(j["error"]["message"].get<std::string>().find("256 bytes") != std::string::npos);
    // Rejected before the existence/scope gate ever runs.
    CHECK_FALSE(h.fleet_read_fn_reached);
    std::string next;
    CHECK(h.store->list_by_owner("operator-1", "", 50, next).empty());
    // Fix 1 (BLOCKING, #4983 Gate 4 fix round): the very next fix-round
    // commit after the sibling unknown_device_id rejection was audited
    // reproduced the identical unaudited-rejection defect for this new
    // length-cap branch -- fixed here.
    REQUIRE_FALSE(h.audits.empty());
    CHECK(h.audits.back().action == "result_set.create");
    CHECK(h.audits.back().result == "denied");
    CHECK(h.audits.back().detail == "reason=device_id_too_long");
}

// Fix 9 (NICE, #4983 fix round): pin the boundary the other direction --
// exactly kResultSetDeviceIdMaxLen (256) bytes is a `>` comparator, not `>=`,
// so this must succeed. Only the truncation/257-byte-rejection side had a
// dedicated test until now.
TEST_CASE("POST /api/v1/result-sets: a device_ids entry of exactly 256 bytes "
          "is accepted (#4983 Fix 9)",
          "[pg][result_set][security][4983]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    const std::string boundary_id(256, 'a');
    h.all_agent_ids_override = {boundary_id};
    int status = 0;
    auto j = h.post("/api/v1/result-sets",
                    nlohmann::json{{"name", "x"},
                                  {"device_ids", nlohmann::json::array({boundary_id})}}
                        .dump(),
                    status);
    CHECK(status == 201);
    CHECK(j["data"]["device_count"] == 1);
}

TEST_CASE("from-echo-query: a body nested past the depth limit is rejected before dispatch",
          "[pg][result_set][async][echo][security][depth]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    int status = 0;
    const std::string body = R"({"sql":"SELECT 1","junk":)" + nested_array(40) + "}";
    h.post("/api/v1/result-sets/from-echo-query", body, status);
    CHECK(status == 400);
    CHECK(h.calls.empty());
}

TEST_CASE("from-echo-query: depth guard boundary, 32 levels passes and 33 is rejected",
          "[pg][result_set][async][echo][security][depth]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    // The wrapping object contributes one level, so N nested arrays inside it
    // reach depth 1+N: 31 arrays -> depth 32 (== kMcpMaxJsonDepth, allowed);
    // 32 arrays -> depth 33 (rejected). Proves the guard isn't over-tightened.
    SECTION("exactly at the limit is accepted") {
        AsyncHarness h(pool);
        int status = 0;
        const std::string body = R"({"sql":"SELECT 1","junk":)" + nested_array(31) + "}";
        h.post("/api/v1/result-sets/from-echo-query", body, status);
        CHECK(status == 202);
        CHECK(h.calls.size() == 1);
    }
    SECTION("one level past the limit is rejected") {
        AsyncHarness h(pool);
        int status = 0;
        const std::string body = R"({"sql":"SELECT 1","junk":)" + nested_array(32) + "}";
        h.post("/api/v1/result-sets/from-echo-query", body, status);
        CHECK(status == 400);
        CHECK(h.calls.empty());
    }
}

TEST_CASE("from-instruction-result: a params value nested past the depth limit is "
          "rejected before dispatch",
          "[pg][result_set][async][security][depth]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    auto def_id = make_instruction(*h.instr);
    int status = 0;
    // Nests the deep structure inside "params", the exact field whose
    // non-string values this handler's params-building loop calls .dump() on.
    const std::string body = R"({"instruction_id":")" + def_id + R"(","params":{"deep":)" +
                             nested_array(40) + "}}";
    h.post("/api/v1/result-sets/from-instruction-result", body, status);
    CHECK(status == 400);
    CHECK(h.calls.empty());
}

TEST_CASE("from-inventory-query: a body nested past the depth limit is rejected before "
          "any dependency or validation check reads it",
          "[pg][result_set][async][security][depth]") {
    // #2437-class gap found while implementing the three named routes: this
    // handler also does cr.source_payload = body.dump() a few lines below.
    // No InventoryStore is wired here on purpose - proves the depth check
    // runs ahead of the "inventory store not available" 503, not merely
    // ahead of the store write.
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    int status = 0;
    const std::string body = R"({"name":"deep","junk":)" + nested_array(40) + "}";
    h.post("/api/v1/result-sets/from-inventory-query", body, status);
    CHECK(status == 400);
    std::string next;
    CHECK(h.store->list_by_owner("operator-1", "", 50, next).empty());
}

TEST_CASE("re-eval: a stored source_payload nested past the depth limit is refused, "
          "never re-dispatched",
          "[pg][result_set][async][reeval][security][depth]") {
    // Mirrors "re-eval: an oversized SQL smuggled onto an existing row is
    // refused" above: seeded directly in the store, since no CREATION path
    // (guarded or not) should ever be asked to build a row this way - the
    // row is poisoned as if it had been written before this guard existed,
    // or via any other path past or future.
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    CreateRequest cr;
    cr.owner_principal = "operator-1";
    cr.name = "legacy-poisoned";
    cr.source_kind = std::string(source_kind::kEchoQuery);
    // A raw string, never materialised as a live nlohmann::json object at
    // this depth.
    cr.source_payload = std::string(R"({"sql":"SELECT 1","junk":)") + nested_array(40) + "}";
    auto seeded = h.store->create_materialized(cr, {});
    REQUIRE(seeded.has_value());

    int status = 0;
    h.post("/api/v1/result-sets/" + seeded->id + "/re-eval", "", status);
    CHECK(status == 400);
    CHECK(h.calls.empty());

    // #4493: this attempt still cannot proceed (the original query is
    // unrecoverably gone), but the row itself must come out of this call
    // HEALED so it is never a live grenade for a future read again. Status
    // stays Materialized (the row's real, empty-but-legitimate membership is
    // untouched) - only the poisoned payload is replaced.
    auto healed = get_ok(*h.store, seeded->id);
    REQUIRE(healed.has_value());
    CHECK(healed->status == ResultSetStatus::Materialized);
    auto payload = nlohmann::json::parse(healed->source_payload, nullptr, false);
    REQUIRE_FALSE(payload.is_discarded());
    CHECK(payload.contains("note"));
    CHECK_FALSE(payload.contains("sql"));
    CHECK_FALSE(payload.contains("junk"));

    // Governance Gate 2/4 finding (#4493 re-review): the heal is a real
    // write to an otherwise immutable-by-design row and must leave durable
    // evidence, not just a status code -- same "refusal is durable evidence"
    // discipline as the other audited-denial tests in this file.
    const bool heal_audited =
        std::any_of(h.audits.begin(), h.audits.end(), [&](const AsyncHarness::AuditCall& a) {
            return a.action == "result_set.heal" && a.result == "success";
        });
    CHECK(heal_audited);
}

// #4540 (Important finding 2): documented in the OpenAPI description for this
// route -- a poisoned row's FIRST re-eval heals it in place and reports the
// depth-guard rejection; a SECOND re-eval on the now-healed row hits a
// different, less-specific refusal ("no re-runnable source") rather than
// repeating the same depth error. Pins today's actual fallthrough behavior so
// a future change to the error path cannot silently drift from what the docs
// promise with nothing in CI to catch it.
TEST_CASE("re-eval: a second re-eval on an already-healed row gets a "
          "different, less-specific error than the first",
          "[pg][result_set][async][reeval][depth]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    CreateRequest cr;
    cr.owner_principal = "operator-1";
    cr.name = "poisoned-twice-reevaled";
    cr.source_kind = std::string(source_kind::kEchoQuery);
    cr.source_payload = std::string(R"({"sql":"SELECT 1","junk":)") + nested_array(40) + "}";
    auto seeded = h.store->create_materialized(cr, {});
    REQUIRE(seeded.has_value());

    int status1 = 0;
    auto body1 = h.post("/api/v1/result-sets/" + seeded->id + "/re-eval", "", status1);
    CHECK(status1 == 400);
    REQUIRE(body1.contains("error"));
    const std::string msg1 = body1["error"]["message"].get<std::string>();
    CHECK(msg1.find("has been discarded") != std::string::npos);

    // The row is healed now (a live-but-empty {"note": ...} payload with no
    // "sql" key), so this second call takes a completely different refusal
    // path -- "original carries no SQL", never the depth guard again.
    int status2 = 0;
    auto body2 = h.post("/api/v1/result-sets/" + seeded->id + "/re-eval", "", status2);
    CHECK(status2 == 400);
    REQUIRE(body2.contains("error"));
    const std::string msg2 = body2["error"]["message"].get<std::string>();
    CHECK(msg2.find("carries no SQL") != std::string::npos);

    CHECK(msg1 != msg2);
}

// #4540 (BLOCKING finding 2 route-level coverage): the /re-eval route must
// never claim the poisoned payload "has been discarded" when the underlying
// heal_poisoned_payload write did not actually happen. Simulated the same
// way as the dedicated store-level race test (test_result_set_store.cpp): a
// BEFORE UPDATE trigger deletes the row instead of letting heal's own UPDATE
// apply, so from the route's own depth-check read the row looks present and
// poisoned, and by the time the store's UPDATE runs it is already gone -- the
// same window a real concurrent delete_set/GC sweep opens.
TEST_CASE("re-eval: a heal that loses the race to a concurrent delete is a "
          "different 400 body and a result_set.heal|failure audit, never success",
          "[pg][result_set][async][reeval][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    CreateRequest cr;
    cr.owner_principal = "operator-1";
    cr.name = "vanishes-mid-heal";
    cr.source_kind = std::string(source_kind::kEchoQuery);
    cr.source_payload = std::string(R"({"sql":"SELECT 1","junk":)") + nested_array(40) + "}";
    auto seeded = h.store->create_materialized(cr, {});
    REQUIRE(seeded.has_value());

    exec_sql(db.dsn(),
             "CREATE OR REPLACE FUNCTION test_4540_route_vanish_mid_heal() RETURNS trigger AS $$ "
             "BEGIN DELETE FROM result_set_store.result_sets WHERE id = OLD.id; RETURN NULL; "
             "END; $$ LANGUAGE plpgsql");
    exec_sql(db.dsn(), "CREATE TRIGGER test_4540_route_vanish_mid_heal BEFORE UPDATE ON "
                        "result_set_store.result_sets FOR EACH ROW EXECUTE FUNCTION "
                        "test_4540_route_vanish_mid_heal()");

    int status = 0;
    auto body = h.post("/api/v1/result-sets/" + seeded->id + "/re-eval", "", status);
    CHECK(status == 400);
    CHECK(h.calls.empty());
    // Distinct wording from the successful-heal 400 above ("has been
    // discarded") -- the caller must never be told a write happened that
    // didn't.
    REQUIRE(body.contains("error"));
    REQUIRE(body["error"].contains("message"));
    CHECK(body["error"]["message"].get<std::string>().find("heal attempt failed") !=
          std::string::npos);

    exec_sql(db.dsn(),
             "DROP TRIGGER test_4540_route_vanish_mid_heal ON result_set_store.result_sets");
    exec_sql(db.dsn(), "DROP FUNCTION test_4540_route_vanish_mid_heal()");

    // The row is genuinely gone -- the trigger's own DELETE really ran.
    CHECK_FALSE(get_ok(*h.store, seeded->id).has_value());

    const bool heal_failure_audited =
        std::any_of(h.audits.begin(), h.audits.end(), [&](const AsyncHarness::AuditCall& a) {
            return a.action == "result_set.heal" && a.result == "failure";
        });
    CHECK(heal_failure_audited);
    const bool heal_success_audited =
        std::any_of(h.audits.begin(), h.audits.end(), [&](const AsyncHarness::AuditCall& a) {
            return a.action == "result_set.heal" && a.result == "success";
        });
    CHECK_FALSE(heal_success_audited);
}

// ═══════════════════════════════════════════════════════════════════════════
// #4306 PR-B: findings 1 + 3 (+ #4307 finding 2) — a degraded ResultSetStore
// read must fail closed (503/500), never silently read as "empty"/"under
// quota" on a store the async producers dispatch real commands through.
// ═══════════════════════════════════════════════════════════════════════════

TEST_CASE("from-echo-query: a degraded quota pre-check fails closed BEFORE any dispatch — "
          "nothing reaches an agent, the execution is cancelled, audit shows the failure "
          "(#4306 finding 1)",
          "[pg][result_set][async][echo][security][4306]") {
    // No parent_id: a supplied parent_id would hit resolve_owned_parent's own
    // DB read first and 503 there instead, before ever reaching the quota
    // pre-check under test.
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool short_lock_pool{{.conninfo = db.dsn(), .size = 4, .lock_timeout_ms = 100}};
    REQUIRE(short_lock_pool.valid());
    AsyncHarness h(short_lock_pool);

    PgConn locker{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(locker.get()) == CONNECTION_OK);
    REQUIRE(pg::exec_params(locker.get(), "BEGIN", std::vector<std::string>{}).status() ==
            PGRES_COMMAND_OK);
    REQUIRE(pg::exec_params(locker.get(),
                            "LOCK TABLE result_set_store.result_sets IN ACCESS EXCLUSIVE MODE",
                            std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);

    int status = 0;
    auto j = h.post("/api/v1/result-sets/from-echo-query", R"({"sql":"SELECT 1"})", status);
    REQUIRE(status == 503);
    REQUIRE(j.contains("error"));
    const std::string msg = j["error"]["message"].get<std::string>();
    CHECK(msg.find("could not verify the per-owner result-set quota") != std::string::npos);
    CHECK(msg.find("nothing was dispatched") != std::string::npos);
    // #4306/#4307 adversarial review (Kimi + Codex): REST's fail-closed 503
    // dropped the retry hint the MCP twin carries for the identical fault
    // (kMcpStoreFaultRetryMs) - REST was the outlier. Nothing was dispatched
    // here, so this IS safe to retry.
    REQUIRE(j["error"]["retry_after_ms"].is_number());
    CHECK(j["error"]["retry_after_ms"].get<std::int64_t>() == mcp::kMcpStoreFaultRetryMs);

    // The load-bearing assertion: dispatch never fired.
    CHECK(h.calls.empty());

    // yuzu_result_set_quota_rejected is untouched -- this is a store-fault
    // refusal, not a quota rejection.
    CHECK(h.metrics.counter("yuzu_result_set_quota_rejected").value() == 0.0);

    bool saw_failure_audit = false;
    for (const auto& a : h.audits)
        if (a.action == "result_set.create" && a.result == "failure" &&
            a.detail.find("quota_check_degraded") != std::string::npos)
            saw_failure_audit = true;
    CHECK(saw_failure_audit);

    // The execution row was cancelled, not left running forever. Extract the
    // execution_id the handler minted from the error message.
    auto pos = msg.find("execution_id=");
    REQUIRE(pos != std::string::npos);
    const std::string exec_id = msg.substr(pos + std::string("execution_id=").size());
    auto exec = h.tracker->get_execution(exec_id);
    REQUIRE(exec.has_value());
    CHECK(exec->status == "cancelled");

    REQUIRE(pg::exec_params(locker.get(), "ROLLBACK", std::vector<std::string>{}).status() ==
            PGRES_COMMAND_OK);

    // No pending row was ever created.
    std::string next;
    CHECK(h.store->list_by_owner("operator-1", "", 50, next).empty());
}

TEST_CASE("from-echo-query: a DbError from create_pending AFTER a successful dispatch maps "
          "to 500, not 400 — a server fault after real agents were already reached is not a "
          "client error (#4306 fold-in B)",
          "[pg][result_set][async][echo][4306]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    // Short lock_timeout_ms (established technique) so the deliberately-held
    // lock below fails the blocked query deterministically and fast, rather
    // than waiting out the default 10s lock_timeout.
    PgPool pool{{.conninfo = db.dsn(), .size = 4, .lock_timeout_ms = 100}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);

    // Take the table lock INSIDE the fake dispatch closure — strictly AFTER
    // the (already-passed) quota pre-check and BEFORE create_pending's own
    // INSERT, so the pre-check succeeds and dispatch genuinely fires before
    // the fault lands.
    PgConn locker{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(locker.get()) == CONNECTION_OK);
    h.on_dispatch = [&] {
        REQUIRE(pg::exec_params(locker.get(), "BEGIN", std::vector<std::string>{}).status() ==
                PGRES_COMMAND_OK);
        REQUIRE(pg::exec_params(locker.get(),
                                "LOCK TABLE result_set_store.result_sets IN ACCESS "
                                "EXCLUSIVE MODE",
                                std::vector<std::string>{})
                    .status() == PGRES_COMMAND_OK);
    };

    int status = 0;
    auto j = h.post("/api/v1/result-sets/from-echo-query",
                    R"({"sql":"SELECT 1","name":"foldinb"})", status);
    REQUIRE(status == 500);
    REQUIRE(j.contains("error"));
    CHECK(j["error"]["message"].get<std::string>().find(
              "result-set store unavailable after dispatch already succeeded") !=
          std::string::npos);
    // gov-4306-S4/S9: distinct token from the pre-dispatch quota-check-
    // degraded 503 (RESULT_SET_STORE_UNAVAILABLE). An agentic caller
    // pattern-matching the message text alone must not conflate "safe to
    // retry" with "already dispatched, never re-send". Also carries
    // execution_id, matching MCP's identical branch.
    CHECK(j["error"]["message"].get<std::string>().starts_with(
        "RESULT_SET_STORE_FAULT_AFTER_DISPATCH:"));
    CHECK(j["error"]["message"].get<std::string>().find(
              "execution_id=" + h.calls[0].execution_id) != std::string::npos);
    // #4306/#4307 adversarial review: this branch is DELIBERATELY left
    // non-retryable (unlike the five 503 pre-dispatch branches above/below) -
    // a real dispatch already succeeded here, so a positive retry hint would
    // tell a caller to re-send a command that already reached the fleet.
    // Regression-lock the null.
    REQUIRE(j["error"].contains("retry_after_ms"));
    CHECK(j["error"]["retry_after_ms"].is_null());

    // Dispatch DID fire -- the whole point of this branch: create_pending
    // failed AFTER a real command already reached agents.
    REQUIRE(h.calls.size() == 1);

    REQUIRE(pg::exec_params(locker.get(), "ROLLBACK", std::vector<std::string>{}).status() ==
            PGRES_COMMAND_OK);

    // The execution was cancelled, not left running forever.
    auto exec = h.tracker->get_execution(h.calls[0].execution_id);
    REQUIRE(exec.has_value());
    CHECK(exec->status == "cancelled");

    // No pending row was ever persisted (the whole point of this branch).
    std::string next;
    CHECK(h.store->list_by_owner("operator-1", "", 50, next).empty());
}

TEST_CASE("REST result-set creation audits a parent lost at child insert",
          "[pg][result_set][inventory][pagination]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    InventoryStore inventory{pool};
    REQUIRE(inventory.is_open());
    AsyncHarness h(pool, /*with_dispatch=*/true, &inventory);
    const auto parent = h.seed_materialized("parent", {"device"});
    yuzu::test::delete_parent_before_child_insert(db.dsn());

    using Mode = yuzu::test::ChildCreation;
    const auto mode = GENERATE(Mode::InventoryProducer, Mode::DirectManual, Mode::DirectInventory);
    CAPTURE(mode);
    nlohmann::json request{{"name", "child"}, {"parent_id", parent}};
    if (mode == Mode::InventoryProducer) {
        inventory.upsert("device", "custom", R"({"field1":"match"})", 1);
        request["conditions"] = nlohmann::json::parse(
            R"([{"plugin":"custom","field":"field1","op":"exists","value":""}])");
    } else {
        request["source_kind"] = mode == Mode::DirectManual ? "manual_curate" : "inventory_query";
    }
    const auto path = mode == Mode::InventoryProducer ? "/api/v1/result-sets/from-inventory-query"
                                                      : "/api/v1/result-sets";
    int status = 0;
    const auto body = h.post(path, request.dump(), status);
    REQUIRE(status == 404);
    CHECK(body["error"]["message"] == "RESULT_SET_NOT_FOUND: result set not found");
    REQUIRE_FALSE(h.audits.empty());
    CHECK(h.audits.back().action == "result_set.access");
    CHECK(h.audits.back().target_id == parent);
    CHECK(h.audits.back().result == "denied");
    CHECK(h.audits.back().detail == "not found or not owned");
    yuzu::test::check_child_insert_rollback(db.dsn(), parent);
}

TEST_CASE("from-inventory-query: a failed continuation does not create a partial child",
          "[pg][result_set][async][inventory][pagination]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    InventoryStore inventory{pool};
    REQUIRE(inventory.is_open());
    AsyncHarness h(pool, /*with_dispatch=*/true, &inventory);
    const auto ids = yuzu::test::seed_paged_inventory(db.dsn());
    const auto parent = h.seed_materialized("paged-parent", ids);
    using Fault = yuzu::test::ParentReadFault;
    const auto fault =
        GENERATE(Fault::Continuation, Fault::StaleOrdering, Fault::CatalogPermission,
                 Fault::SilentOmission, Fault::Vanished, Fault::MissingPayload);
    CAPTURE(fault);
    std::string cause;
    if (fault == Fault::MissingPayload)
        yuzu::test::lose_inventory_payload(db.dsn());
    else if (fault == Fault::Vanished)
        yuzu::test::hide_parent_in_paging_snapshot(db.dsn());
    else if (fault == Fault::CatalogPermission)
        yuzu::test::deny_parent_catalog_read(db.dsn(), pool);
    else if (fault == Fault::SilentOmission) {
        yuzu::test::hide_indexed_parent_members(db.dsn());
        cause = "coverage_mismatch";
    } else if (fault == Fault::StaleOrdering) {
        const auto reason = yuzu::test::seed_stale_result_set_collation(db.dsn());
        cause = reason == "version mismatch" ? "version_mismatch" : "version_unavailable";
    } else
        yuzu::test::fail_on_second_result_page(db.dsn());

    if (fault == Fault::CatalogPermission || fault == Fault::MissingPayload)
        h.throw_on_audit_action = "result_set.create";
    int status = 0;
    auto request = nlohmann::json::parse(
        R"({"name":"child","conditions":[{"plugin":"custom","field":"field1","op":"exists","value":""}]})");
    request["parent_id"] = parent;
    const auto body = h.post("/api/v1/result-sets/from-inventory-query", request.dump(), status);
    REQUIRE(status == (fault == Fault::Vanished ? 404 : 503));
    CHECK(h.metrics.counter("yuzu_server_result_set_ordering_refused_total").value() ==
          (cause.empty() ? 0.0 : 1.0));
    if (fault == Fault::Vanished) {
        CHECK(body["error"]["message"] == "RESULT_SET_NOT_FOUND: result set not found");
        REQUIRE_FALSE(h.audits.empty());
        CHECK(h.audits.back().action == "result_set.access");
        CHECK(h.audits.back().result == "denied");
        CHECK(h.audits.back().detail == "not found or not owned");
    } else if (fault == Fault::MissingPayload) {
        CHECK(body["error"]["message"] == "inventory store degraded");
        CHECK(body["error"]["retry_after_ms"] == 5000);
        CHECK(h.last_sec_audit_failed == "true");
    } else if (fault == Fault::CatalogPermission) {
        CHECK(body["error"]["message"] == "RESULT_SET_CATALOG_PERMISSION_DENIED");
        const auto& detail = body["error"];
        CHECK(detail.at("retry_after_ms").is_null());
        CHECK(h.last_sec_audit_failed == "true");
        CHECK(detail.at("remediation") ==
              "restore catalog privileges for the Yuzu PostgreSQL role");
    } else if (fault == Fault::StaleOrdering || fault == Fault::SilentOmission) {
        CHECK(body["error"]["message"].get<std::string>().find("RESULT_SET_ORDERING_UNAVAILABLE") !=
              std::string::npos);
        const auto& detail = body["error"];
        CHECK(detail.at("retry_after_ms").is_null());
        CHECK(detail.at("remediation") ==
              "check database collation and parent membership, then retry only after repair");
        const auto expected = "reason=ordering_unavailable source_kind=inventory_query cause=" + cause;
        REQUIRE_FALSE(h.audits.empty());
        CHECK(h.audits.back().detail == expected);
    } else {
        CHECK(body["error"]["message"].get<std::string>().find("parent set's members") !=
              std::string::npos);
        CHECK(body["error"]["retry_after_ms"] == 5000);
        REQUIRE_FALSE(h.audits.empty());
        CHECK(h.audits.back().detail == "reason=store_degraded source_kind=inventory_query");
    }
    auto count = h.store->count_for_owner_checked("operator-1");
    REQUIRE(count.has_value());
    CHECK(*count == 1);
}

TEST_CASE("from-inventory-query: a degraded members-table read on the parent-narrowing loop "
          "refuses rather than materialising an unnarrowed result set (#4306 finding 3)",
          "[pg][result_set][async][inventory][security][4306]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4, .lock_timeout_ms = 100}};
    REQUIRE(pool.valid());
    InventoryStore inventory{pool};
    REQUIRE(inventory.is_open());
    AsyncHarness h(pool, /*with_dispatch=*/true, &inventory);
    auto parent = h.seed_materialized("members-parent", {"a1", "a2"});

    PgConn locker{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(locker.get()) == CONNECTION_OK);
    REQUIRE(pg::exec_params(locker.get(), "BEGIN", std::vector<std::string>{}).status() ==
            PGRES_COMMAND_OK);
    REQUIRE(pg::exec_params(locker.get(),
                            "LOCK TABLE result_set_store.result_set_members IN ACCESS "
                            "EXCLUSIVE MODE",
                            std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);

    int status = 0;
    auto j = h.post("/api/v1/result-sets/from-inventory-query",
                    R"({"name":"x","parent_id":")" + parent + R"("})", status);
    REQUIRE(status == 503);
    REQUIRE(j.contains("error"));
    CHECK(j["error"]["message"].get<std::string>().find(
              "could not read the parent set's members") != std::string::npos);
    // #4306/#4307 adversarial review: retry hint parity with the MCP twin.
    REQUIRE(j["error"]["retry_after_ms"].is_number());
    CHECK(j["error"]["retry_after_ms"].get<std::int64_t>() == mcp::kMcpStoreFaultRetryMs);

    bool saw_failure_audit = false;
    for (const auto& a : h.audits)
        if (a.action == "result_set.create" && a.result == "failure" &&
            a.detail.find("store_degraded") != std::string::npos)
            saw_failure_audit = true;
    CHECK(saw_failure_audit);

    REQUIRE(pg::exec_params(locker.get(), "ROLLBACK", std::vector<std::string>{}).status() ==
            PGRES_COMMAND_OK);

    // No new result set was created -- only the seeded parent exists.
    std::string next;
    auto sets = h.store->list_by_owner("operator-1", "", 50, next);
    REQUIRE(sets.size() == 1);
    CHECK(sets[0].id == parent);
}

TEST_CASE("GET /api/v1/result-sets: a degraded read refuses (503), never a 200 with an "
          "empty array indistinguishable from a genuinely empty owner (#4306/#4307 "
          "finding 2)",
          "[pg][result_set][security][4306]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4, .lock_timeout_ms = 100}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    h.seed_materialized("has-one", {"a"});

    PgConn locker{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(locker.get()) == CONNECTION_OK);
    REQUIRE(pg::exec_params(locker.get(), "BEGIN", std::vector<std::string>{}).status() ==
            PGRES_COMMAND_OK);
    REQUIRE(pg::exec_params(locker.get(),
                            "LOCK TABLE result_set_store.result_sets IN ACCESS EXCLUSIVE MODE",
                            std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);

    auto res = h.sink.Get("/api/v1/result-sets");
    REQUIRE(res);
    CHECK(res->status == 503);
    auto j = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE(j.is_object());
    REQUIRE(j.contains("error"));
    CHECK(j["error"]["message"].get<std::string>().find("could not list result sets") !=
          std::string::npos);
    // #4306/#4307 adversarial review: retry hint parity with the MCP twin.
    REQUIRE(j["error"]["retry_after_ms"].is_number());
    CHECK(j["error"]["retry_after_ms"].get<std::int64_t>() == mcp::kMcpStoreFaultRetryMs);

    REQUIRE(pg::exec_params(locker.get(), "ROLLBACK", std::vector<std::string>{}).status() ==
            PGRES_COMMAND_OK);
}

// from_chars without an end-pointer check read `10abc` as 10 (and `abc` as "default"): a
// malformed page size silently became a different, valid-looking one (#4644).
TEST_CASE("GET /api/v1/result-sets and /{id}/members: a malformed limit is a 400 not its prefix",
          "[pg][result_set][numeric_params]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    const auto id = h.seed_materialized("page-me", {"a", "b"});

    for (const std::string base : {std::string("/api/v1/result-sets"),
                                   "/api/v1/result-sets/" + id + "/members"}) {
        for (const char* bad : {"limit=10abc", "limit=1e1", "limit=0x10", "limit=",
                                "limit=99999999999999999999"}) {
            INFO(base << "?" << bad);
            auto res = h.sink.Get(base + "?" + bad);
            REQUIRE(res);
            CHECK(res->status == 400);
        }
        auto ok = h.sink.Get(base + "?limit=10");
        REQUIRE(ok);
        CHECK(ok->status == 200);
    }
}

TEST_CASE("GET /api/v1/result-sets/{id}/members: deletion after ownership check refuses "
          "the page instead of reporting a successful end of membership",
          "[pg][result_set][pagination][8595]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    const auto id = h.seed_materialized("vanishing-members", {"a", "b"});
    std::string path = "/api/v1/result-sets/" + id + "/members?limit=1";

    const bool continuation = GENERATE(false, true);
    CAPTURE(continuation);
    if (continuation) {
        const auto first = h.sink.Get(path);
        REQUIRE(first);
        REQUIRE(first->status == 200);
        const auto cursor =
            nlohmann::json::parse(first->body).at("data").at("next_cursor").get<std::string>();
        REQUIRE_FALSE(cursor.empty());
        path += "&cursor=" + cursor;
    }

    // Exercise both sides of the ownership check with a healthy or degraded sink.
    enum class AuditResult { Persisted, Rejected, Threw };
    const auto audit = GENERATE(AuditResult::Persisted, AuditResult::Rejected, AuditResult::Threw);
    const bool delete_before_request = GENERATE(false, true);
    CAPTURE(audit, delete_before_request);
    h.audits.clear();
    h.audit_ok = audit != AuditResult::Rejected;
    if (audit == AuditResult::Threw)
        h.throw_on_audit_action = "result_set.access";
    bool deleted = false;
    auto remove_set = [&] { deleted = h.store->delete_set(id).has_value(); };
    if (delete_before_request)
        remove_set();
    else
        h.on_fleet_read = remove_set;
    const auto res = h.sink.Get(path);
    REQUIRE(deleted);
    REQUIRE(res);
    REQUIRE(res->status == 404);
    REQUIRE(h.audits.size() == 1);
    CHECK(h.audits.front().action == "result_set.access");
    CHECK(h.audits.front().result == "denied");
    CHECK(h.audits.front().target_id == id);
    CHECK(h.audits.front().detail == "not found or not owned");
    if (audit == AuditResult::Persisted)
        CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
    else
        CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    const auto body = nlohmann::json::parse(res->body);
    CHECK(body.at("error").at("message").get<std::string>().starts_with("RESULT_SET_NOT_FOUND"));
    CHECK_FALSE(body.contains("data"));
}

TEST_CASE("GET /api/v1/result-sets/{id}/members: a degraded members-table read refuses "
          "(503), never a 200 with an empty array (#4306 finding 3 / #4307 finding 2)",
          "[pg][result_set][security][4306]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4, .lock_timeout_ms = 100}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    auto id = h.seed_materialized("has-members", {"a", "b"});

    PgConn locker{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(locker.get()) == CONNECTION_OK);
    REQUIRE(pg::exec_params(locker.get(), "BEGIN", std::vector<std::string>{}).status() ==
            PGRES_COMMAND_OK);
    REQUIRE(pg::exec_params(locker.get(),
                            "LOCK TABLE result_set_store.result_set_members IN ACCESS "
                            "EXCLUSIVE MODE",
                            std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);

    // load_owned's own get() reads `result_sets`, NOT `result_set_members`, so
    // it passes under this lock -- the members read itself is what's under
    // test here (distinct from the list/lineage tests, which lock
    // result_sets and so exercise load_owned's PRE-EXISTING gate instead;
    // see the lineage test below for the discrimination caveat).
    auto res = h.sink.Get("/api/v1/result-sets/" + id + "/members");
    REQUIRE(res);
    CHECK(res->status == 503);
    auto j = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE(j.is_object());
    REQUIRE(j.contains("error"));
    CHECK(j["error"]["message"].get<std::string>().find("could not read result-set members") !=
          std::string::npos);
    // #4306/#4307 adversarial review: retry hint parity with the MCP twin.
    REQUIRE(j["error"]["retry_after_ms"].is_number());
    CHECK(j["error"]["retry_after_ms"].get<std::int64_t>() == mcp::kMcpStoreFaultRetryMs);

    REQUIRE(pg::exec_params(locker.get(), "ROLLBACK", std::vector<std::string>{}).status() ==
            PGRES_COMMAND_OK);
}

TEST_CASE("GET /api/v1/result-sets/{id}/members: the caller's CURRENT fleet-read scope reaches "
          "the SQL before LIMIT, so hidden ids neither appear nor take page slots, at 1/9/10/11 "
          "visible members and limit=10 (mutation: drop gate.scope and hidden ids lead page 1)",
          "[pg][result_set][security][members]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);

    for (const int visible_n : {1, 9, 10, 11}) {
        INFO("visible members: " << visible_n);
        // 15 hidden ids sort before every visible one and one hidden id follows each visible
        // one, so a post-filter would return a page of only hidden ids and an interleaved one
        // would short every page.
        std::vector<std::string> all;
        std::unordered_set<std::string> visible;
        std::vector<std::string> expected;
        for (int i = 0; i < 15; ++i)
            all.push_back(std::format("aaa-{:02d}", i));
        for (int i = 0; i < visible_n; ++i) {
            const auto v = std::format("dev-{:02d}", i);
            all.push_back(v);
            all.push_back(v + "-h");
            visible.insert(v);
            expected.push_back(v);
        }
        const auto id = h.seed_materialized(std::format("scoped-{}", visible_n), all);
        h.fleet_read_scope_override = visible;

        std::vector<std::string> seen;
        std::vector<std::size_t> page_sizes;
        std::string cursor;
        for (int guard = 0; guard < 10; ++guard) {
            std::string path = "/api/v1/result-sets/" + id + "/members?limit=10";
            if (!cursor.empty())
                path += "&cursor=" + cursor;
            auto res = h.sink.Get(path);
            REQUIRE(res);
            REQUIRE(res->status == 200);
            auto j = nlohmann::json::parse(res->body);
            const auto& ids = j["data"]["device_ids"];
            page_sizes.push_back(ids.size());
            for (const auto& d : ids)
                seen.push_back(d.get<std::string>());
            cursor = j["data"]["next_cursor"].get<std::string>();
            if (cursor.empty())
                break;
        }
        CHECK(seen == expected);
        CHECK(page_sizes.front() == static_cast<std::size_t>(std::min(visible_n, 10)));
        CHECK(page_sizes.size() == (visible_n > 10 ? 2u : 1u));
    }

    CHECK(h.fleet_read_fn_reached);
    SECTION("a caller who now sees none of them gets an empty page, not the set") {
        const auto id = h.seed_materialized("all-hidden", {"d1", "d2"});
        h.fleet_read_scope_override = yuzu::server::authz::deny_all();
        auto res = h.sink.Get("/api/v1/result-sets/" + id + "/members");
        REQUIRE(res);
        CHECK(res->status == 200);
        auto j = nlohmann::json::parse(res->body);
        CHECK(j["data"]["device_ids"].empty());
        CHECK(j["data"]["next_cursor"].get<std::string>().empty());
    }
}

TEST_CASE("GET /api/v1/result-sets/{id}/members: a refused fleet-read gate and an unwired one "
          "disclose no member id",
          "[pg][result_set][security][members]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());

    SECTION("the gate refuses (403)") {
        AsyncHarness h(pool);
        const auto id = h.seed_materialized("gated", {"dev-1", "dev-2"});
        AsyncHarness::permit_exec = false;
        auto res = h.sink.Get("/api/v1/result-sets/" + id + "/members");
        AsyncHarness::permit_exec = true;
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(res->body.find("dev-1") == std::string::npos);
        CHECK(h.fleet_read_fn_reached);
    }
    SECTION("the gate is unwired: 503 and an audit row, never the unrestricted read") {
        AsyncHarness h(pool, /*with_dispatch=*/true, /*inv=*/nullptr, /*with_exec_visible=*/true,
                       /*with_fleet_read_fn=*/false);
        const auto id = h.seed_materialized("unwired", {"dev-1", "dev-2"});
        auto res = h.sink.Get("/api/v1/result-sets/" + id + "/members");
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(res->body.find("dev-1") == std::string::npos);
        auto j = nlohmann::json::parse(res->body);
        CHECK(j["error"]["message"].get<std::string>().find("RESULT_SET_STORE_UNAVAILABLE") !=
              std::string::npos);
        REQUIRE_FALSE(h.audits.empty());
        CHECK(h.audits.back().action == "result_set.members");
        CHECK(h.audits.back().detail == "reason=fleet_read_fn_unwired");
    }
}

TEST_CASE("GET /api/v1/result-sets/{id}/lineage: a degraded result_sets read refuses (503) "
          "-- NOTE: this exercises load_owned's PRE-EXISTING ownership-check gate (get() also "
          "reads result_sets), not lineage_checked specifically, since both hit the same "
          "table under a table-wide lock and load_owned runs first. lineage_checked's own "
          "DbError branch is covered directly in test_result_set_store.cpp; this test proves "
          "the ROUTE as a whole stays fail-closed end to end (#4306 finding 3 / #4307 "
          "finding 2)",
          "[pg][result_set][security][4306]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4, .lock_timeout_ms = 100}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    auto id = h.seed_materialized("has-lineage", {"a"});

    PgConn locker{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(locker.get()) == CONNECTION_OK);
    REQUIRE(pg::exec_params(locker.get(), "BEGIN", std::vector<std::string>{}).status() ==
            PGRES_COMMAND_OK);
    REQUIRE(pg::exec_params(locker.get(),
                            "LOCK TABLE result_set_store.result_sets IN ACCESS EXCLUSIVE MODE",
                            std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);

    auto res = h.sink.Get("/api/v1/result-sets/" + id + "/lineage");
    REQUIRE(res);
    CHECK(res->status == 503);
    auto j = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE(j.is_object());
    REQUIRE(j.contains("error"));
    // load_owned's own message, not lineage_checked's -- see the TEST_CASE
    // name for why.
    CHECK(j["error"]["message"].get<std::string>().find(
              "could not verify result-set ownership") != std::string::npos);

    REQUIRE(pg::exec_params(locker.get(), "ROLLBACK", std::vector<std::string>{}).status() ==
            PGRES_COMMAND_OK);
}

// ── Roll-up only: a set stored over a raw capture table is refused, not re-run to nothing ───────

namespace {

// Seed an echo_query set whose stored SQL is `sql`, bypassing the create-time refusal the way a set
// stored by an earlier release is.
std::string seed_echo_query(AsyncHarness& h, const std::string& sql) {
    CreateRequest cr;
    cr.owner_principal = "operator-1";
    cr.name = "stored";
    cr.source_kind = std::string(source_kind::kEchoQuery);
    cr.source_payload = nlohmann::json{{"sql", sql}, {"include_empty", false}}.dump();
    cr.matcher = R"({"kind":"echo_rows_ge","n":1})";
    auto r = h.store->create_materialized(cr, {"dev-1"});
    REQUIRE(r.has_value());
    return r->id;
}

// A stored echo.sql definition: `sql_default` is what the canned query runs when the set carries
// no `sql` param of its own.
std::string make_echo_sql_instruction(InstructionStore& s, const std::string& sql_default) {
    InstructionDefinition def;
    def.name = "Canned echo query";
    def.version = "1.0";
    def.plugin = "echo";
    def.action = "sql";
    def.type = "question";
    def.description = "canned";
    def.parameter_schema =
        nlohmann::json{{"type", "object"},
                       {"properties", {{"sql", {{"type", "string"}, {"default", sql_default}}}}}}
            .dump();
    def.enabled = true;
    auto id = s.create_definition(def);
    REQUIRE(id.has_value());
    return *id;
}

std::string seed_instruction_result(AsyncHarness& h, const std::string& instruction_id,
                                    const nlohmann::json& params) {
    CreateRequest cr;
    cr.owner_principal = "operator-1";
    cr.name = "stored-instr";
    cr.source_kind = std::string(source_kind::kInstructionResult);
    cr.source_payload =
        nlohmann::json{{"instruction_id", instruction_id}, {"params", params}}.dump();
    cr.matcher = R"({"kind":"any_response"})";
    auto r = h.store->create_materialized(cr, {"dev-1"});
    REQUIRE(r.has_value());
    return r->id;
}

} // namespace

TEST_CASE("re-eval: a stored set whose definition names a Forensics-tier plugin is refused "
          "and never re-dispatched",
          "[pg][result_set][async][reeval][forensics]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool, true, nullptr, true, true, true, /*with_forensics_set=*/true);
    const auto forensics_id = make_instruction(*h.instr, yuzu::server::test::kForensicsPlugin);
    const auto id = seed_instruction_result(h, forensics_id, nlohmann::json::object());
    int status = 0;
    auto j = h.post("/api/v1/result-sets/" + id + "/re-eval", "", status);
    REQUIRE(status == 400);
    CHECK(j["error"]["message"].get<std::string>().find(
              std::string(yuzu::server::kSourceNotSupportedMessage)) != std::string::npos);
    CHECK(h.calls.empty());
    CHECK(h.tracker->query_executions({}).empty());
}

TEST_CASE("re-eval: a set stored over a raw capture table is refused with RESULT_SET_REEVAL_STALE_SOURCE",
          "[pg][result_set][async][reeval][echo][stale_source]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);

    SECTION("by dollar name and by real table name") {
        for (const char* sql :
             {"SELECT pid FROM $Process_Live", "SELECT pid FROM process_live WHERE name='chrome.exe'"}) {
            INFO(sql);
            const auto id = seed_echo_query(h, sql);
            int status = 0;
            auto re = h.post("/api/v1/result-sets/" + id + "/re-eval", "", status);
            REQUIRE(status == 400);
            CHECK(re["error"]["message"].get<std::string>().find("RESULT_SET_REEVAL_STALE_SOURCE") !=
                  std::string::npos);
        }
        CHECK(h.calls.empty()); // nothing was dispatched
    }
    SECTION("a set over the hourly roll-up proceeds") {
        const auto id = seed_echo_query(h, "SELECT name FROM $Process_Hourly");
        int status = 0;
        h.post("/api/v1/result-sets/" + id + "/re-eval", "", status);
        CHECK(status == 202);
        REQUIRE(h.calls.size() == 1);
        CHECK(h.calls[0].params.at("sql") == "SELECT name FROM $Process_Hourly");
    }
}

TEST_CASE("re-eval: an instruction_result set is refused on the SQL its definition will run",
          "[pg][result_set][async][reeval][echo][stale_source]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);

    SECTION("the definition's own default reads a raw capture table") {
        const auto iid = make_echo_sql_instruction(*h.instr, "SELECT 1 FROM $TCP_Live");
        const auto id = seed_instruction_result(h, iid, nlohmann::json::object());
        int status = 0;
        auto re = h.post("/api/v1/result-sets/" + id + "/re-eval", "", status);
        REQUIRE(status == 400);
        CHECK(re["error"]["message"].get<std::string>().find("RESULT_SET_REEVAL_STALE_SOURCE") !=
              std::string::npos);
        CHECK(h.calls.empty());
    }
    SECTION("a stored param overrides a clean default") {
        const auto iid = make_echo_sql_instruction(*h.instr, "SELECT 1 FROM $TCP_Hourly");
        const auto id =
            seed_instruction_result(h, iid, nlohmann::json{{"sql", "SELECT 1 FROM tcp_live"}});
        int status = 0;
        h.post("/api/v1/result-sets/" + id + "/re-eval", "", status);
        CHECK(status == 400);
        CHECK(h.calls.empty());
    }
    SECTION("a clean default proceeds") {
        const auto iid = make_echo_sql_instruction(*h.instr, "SELECT 1 FROM $TCP_Hourly");
        const auto id = seed_instruction_result(h, iid, nlohmann::json::object());
        int status = 0;
        h.post("/api/v1/result-sets/" + id + "/re-eval", "", status);
        CHECK(status == 202);
        CHECK(h.calls.size() == 1);
    }
    SECTION("a definition of another plugin is not read for SQL") {
        const auto iid = make_instruction(*h.instr); // filehash.check
        const auto id = seed_instruction_result(h, iid, nlohmann::json{{"sql", "$Process_Live"}});
        int status = 0;
        h.post("/api/v1/result-sets/" + id + "/re-eval", "", status);
        CHECK(status == 202);
    }
}

TEST_CASE("from-echo-query: a query over a raw capture table is refused before dispatch",
          "[pg][result_set][async][echo][stale_source]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    int status = 0;
    for (const char* sql : {"SELECT pid FROM $Process_Live", "SELECT pid FROM process_live"}) {
        INFO(sql);
        auto j = h.post("/api/v1/result-sets/from-echo-query",
                        nlohmann::json{{"sql", sql}}.dump(), status);
        REQUIRE(status == 400);
        CHECK(j["error"]["message"].get<std::string>().find("RESULT_SET_REEVAL_STALE_SOURCE") !=
              std::string::npos);
    }
    CHECK(h.calls.empty());
    h.post("/api/v1/result-sets/from-echo-query",
           nlohmann::json{{"sql", "SELECT name FROM $Process_Hourly"}}.dump(), status);
    CHECK(status == 202);
    CHECK(h.calls.size() == 1);
}

TEST_CASE("from-instruction-result: a definition that reads a raw capture table is refused before dispatch",
          "[pg][result_set][async][echo][stale_source]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    const auto create = [&](const std::string& iid, const nlohmann::json& params, int& status) {
        nlohmann::json body{{"instruction_id", iid}};
        if (!params.is_null())
            body["params"] = params;
        return h.post("/api/v1/result-sets/from-instruction-result", body.dump(), status);
    };

    SECTION("the definition's own default reads a raw capture table") {
        const auto iid = make_echo_sql_instruction(*h.instr, "SELECT 1 FROM $TCP_Live");
        int status = 0;
        auto j = create(iid, nullptr, status);
        REQUIRE(status == 400);
        CHECK(j["error"]["message"].get<std::string>().find("RESULT_SET_REEVAL_STALE_SOURCE") !=
              std::string::npos);
        CHECK(h.calls.empty());
    }
    SECTION("a caller param overrides a clean default") {
        const auto iid = make_echo_sql_instruction(*h.instr, "SELECT 1 FROM $TCP_Hourly");
        int status = 0;
        create(iid, nlohmann::json{{"sql", "SELECT 1 FROM tcp_live"}}, status);
        CHECK(status == 400);
        CHECK(h.calls.empty());
    }
    SECTION("a clean caller param overrides a stale default") {
        const auto iid = make_echo_sql_instruction(*h.instr, "SELECT 1 FROM $TCP_Live");
        int status = 0;
        create(iid, nlohmann::json{{"sql", "SELECT 1 FROM $TCP_Hourly"}}, status);
        CHECK(status == 202);
        REQUIRE(h.calls.size() == 1);
        CHECK(h.calls[0].params.at("sql") == "SELECT 1 FROM $TCP_Hourly");
    }
    SECTION("a clean default proceeds") {
        const auto iid = make_echo_sql_instruction(*h.instr, "SELECT 1 FROM $TCP_Hourly");
        int status = 0;
        create(iid, nullptr, status);
        CHECK(status == 202);
        CHECK(h.calls.size() == 1);
    }
    SECTION("a definition of another plugin is not read for SQL") {
        const auto iid = make_instruction(*h.instr); // filehash.check
        int status = 0;
        create(iid, nlohmann::json{{"sql", "$Process_Live"}}, status);
        CHECK(status == 202);
    }
}

// ── A query that failed on an agent is counted, not silently dropped from the set ──────────────

namespace {

void put_exec_row(ResponseStore& store, const std::string& execution_id, const std::string& agent,
                  int status, const std::string& output, int64_t ts, int plugin_status = 0) {
    StoredResponse r;
    r.instruction_id = "echo-1";
    r.execution_id = execution_id;
    r.agent_id = agent;
    r.plugin = yuzu::server::test::kOrdinaryPlugin;
    r.status = status;
    r.plugin_result_status = plugin_status;
    r.output = output;
    r.timestamp = ts;
    store.store(r);
}

constexpr const char* kOneRow = "__schema__|pid\n1000\n__total__|1";
constexpr const char* kNoRows = "__schema__|pid\n__total__|0";

// What the server's maintenance tick does for one pending set, then the REST read of the result.
struct MaterialisedRead {
    int64_t device_count{0};
    int64_t agents_failed{0};
    bool partial{false};
    std::vector<std::string> members;
};

MaterialisedRead materialise_and_read(AsyncHarness& h, ResponseStore& responses,
                                      const std::string& set_id, const std::string& execution_id) {
    PendingSet pending;
    pending.id = set_id;
    pending.owner_principal = "operator-1";
    pending.source_kind = std::string(source_kind::kEchoQuery);
    pending.source_execution_id = execution_id;
    pending.matcher = R"({"kind":"echo_rows_ge","n":1})"; // NOT the default matcher
    auto found = result_set_members(responses, &yuzu::server::test::forensics_plugin_set(), pending);
    REQUIRE(found.has_value());
    std::vector<std::string> members(found->begin(), found->end());
    REQUIRE(h.store->materialize(set_id, members, found->agents_failed).has_value());

    auto res = h.sink.dispatch("GET", "/api/v1/result-sets/" + set_id, "");
    REQUIRE(res != nullptr);
    REQUIRE(res->status == 200);
    const auto j = nlohmann::json::parse(res->body, nullptr, false);
    MaterialisedRead out;
    out.device_count = j["data"]["device_count"].get<int64_t>();
    out.agents_failed = j["data"]["agents_failed"].get<int64_t>();
    out.partial = j["data"]["partial"].get<bool>();
    out.members = std::move(members);
    return out;
}

} // namespace

TEST_CASE("REST result-set producers store distinct members across insert batches",
          "[pg][result_set][bulk_insert]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    AsyncHarness h(pool);
    h.all_agent_ids_override.clear();
    for (int i = 0; i < 1001; ++i)
        h.all_agent_ids_override.push_back(std::format("agent-{}", i));

    int status = 0;
    std::string set_id;
    SECTION("operator list") {
        auto ids = h.all_agent_ids_override;
        ids.push_back(ids.front());
        auto created = h.post("/api/v1/result-sets",
                              nlohmann::json{{"name", "bulk"}, {"device_ids", ids}}.dump(), status);
        REQUIRE(status == 201);
        CHECK(created["data"]["device_count"] == 1001);
        set_id = created["data"]["id"].get<std::string>();
    }
    SECTION("asynchronous echo query") {
        ResponseStore responses{pool};
        REQUIRE(responses.is_open());
        auto created = h.post("/api/v1/result-sets/from-echo-query",
                              R"({"sql":"SELECT pid FROM $Process_Hourly"})", status);
        REQUIRE(status == 202);
        set_id = created["data"]["id"].get<std::string>();
        const auto pending = get_ok(*h.store, set_id);
        REQUIRE(pending.has_value());
        for (const auto& agent : h.all_agent_ids_override)
            put_exec_row(responses, pending->source_execution_id, agent, 1, kOneRow, 100);
        put_exec_row(responses, pending->source_execution_id, h.all_agent_ids_override.front(), 1,
                     kOneRow, 200);
        const auto read = materialise_and_read(h, responses, set_id, pending->source_execution_id);
        CHECK(read.device_count == 1001);
        CHECK_FALSE(read.partial);
    }
    const auto stored = h.store->member_set_owned(set_id, "operator-1");
    REQUIRE(stored.has_value());
    CHECK(*stored == std::unordered_set<std::string>(h.all_agent_ids_override.begin(),
                                                      h.all_agent_ids_override.end()));
}

TEST_CASE("materialise: one agent that answers error|refused is counted and the set is partial",
          "[pg][result_set][async][echo][agents_failed]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    ResponseStore responses{pool};
    REQUIRE(responses.is_open());

    int status = 0;
    auto created = h.post("/api/v1/result-sets/from-echo-query",
                          R"({"sql":"SELECT pid FROM $Process_Hourly"})", status);
    REQUIRE(status == 202);
    const auto set_id = created["data"]["id"].get<std::string>();

    SECTION("a refusing agent is counted (fails without the count)") {
        const auto exec = get_ok(*h.store, set_id)->source_execution_id;
        put_exec_row(responses, exec, "agent-ok", 1, kOneRow, 100);
        put_exec_row(responses, exec, "agent-refused", 1, "error|refused", 100);
        const auto read = materialise_and_read(h, responses, set_id, exec);
        CHECK(read.members == std::vector<std::string>{"agent-ok"});
        CHECK(read.device_count == 1);
        CHECK(read.agents_failed == 1);
        CHECK(read.partial);
    }
    SECTION("an agent that errored and then answered with a match is a member and not failed") {
        const auto exec = get_ok(*h.store, set_id)->source_execution_id;
        put_exec_row(responses, exec, "agent-flaky", 1, "error|busy", 100);
        put_exec_row(responses, exec, "agent-flaky", 1, kOneRow, 200);
        put_exec_row(responses, exec, "agent-ok", 1, kOneRow, 100);
        const auto read = materialise_and_read(h, responses, set_id, exec);
        CHECK(read.device_count == 2);
        CHECK(read.agents_failed == 0);
        CHECK_FALSE(read.partial);
    }
    SECTION("a clean no-match is not a failure") {
        const auto exec = get_ok(*h.store, set_id)->source_execution_id;
        put_exec_row(responses, exec, "agent-empty", 1, kNoRows, 100);
        put_exec_row(responses, exec, "agent-ok", 1, kOneRow, 100);
        const auto read = materialise_and_read(h, responses, set_id, exec);
        CHECK(read.device_count == 1);
        CHECK(read.agents_failed == 0);
        CHECK_FALSE(read.partial);
    }
    SECTION("a non-success status is a failure, counted once per agent") {
        const auto exec = get_ok(*h.store, set_id)->source_execution_id;
        put_exec_row(responses, exec, "agent-crashed", 2, "", 100);
        put_exec_row(responses, exec, "agent-crashed", 3, "error|again", 150);
        put_exec_row(responses, exec, "agent-ok", 1, kOneRow, 100);
        const auto read = materialise_and_read(h, responses, set_id, exec);
        CHECK(read.device_count == 1);
        CHECK(read.agents_failed == 1);
        CHECK(read.partial);
    }
}

TEST_CASE("materialise: the members read pages past the store's default row limit",
          "[pg][result_set][async][echo][agents_failed]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    ResponseStore responses{pool};
    REQUIRE(responses.is_open());

    int status = 0;
    auto created = h.post("/api/v1/result-sets/from-echo-query",
                          R"({"sql":"SELECT pid FROM $Process_Hourly"})", status);
    REQUIRE(status == 202);
    const auto set_id = created["data"]["id"].get<std::string>();
    const auto exec = get_ok(*h.store, set_id)->source_execution_id;

    SECTION("a failed row at position 101 of a newest-first read is counted") {
        // 100 newer matching rows, then one older failure: a read capped at the store's default
        // 100 rows never sees the failure and reports partial=false.
        for (int i = 0; i < 100; ++i)
            put_exec_row(responses, exec, "agent-ok-" + std::to_string(i), 1, kOneRow, 200);
        put_exec_row(responses, exec, "agent-refused", 1, "error|refused", 100);
        const auto read = materialise_and_read(h, responses, set_id, exec);
        CHECK(read.device_count == 100);
        CHECK(read.agents_failed == 1);
        CHECK(read.partial);
    }
    SECTION("a member at position 101 is a member") {
        for (int i = 0; i < 100; ++i)
            put_exec_row(responses, exec, "agent-ok-" + std::to_string(i), 1, kOneRow, 200);
        put_exec_row(responses, exec, "agent-last", 1, kOneRow, 100);
        const auto read = materialise_and_read(h, responses, set_id, exec);
        CHECK(read.device_count == 101);
        CHECK(read.agents_failed == 0);
        CHECK_FALSE(read.partial);
        CHECK(read.members.back() == "agent-last");
    }
    SECTION("an agent that never answered is neither a member nor counted") {
        // The dispatch targeted more agents than answered; the read sees stored rows only, so
        // partial stays false: the documented non-responder exclusion.
        put_exec_row(responses, exec, "agent-ok", 1, kOneRow, 100);
        const auto read = materialise_and_read(h, responses, set_id, exec);
        CHECK(read.device_count == 1);
        CHECK(read.agents_failed == 0);
        CHECK_FALSE(read.partial);
    }
    SECTION("rows that share one timestamp are each read once across page boundaries") {
        // Timestamps are epoch seconds, so a fleet's answers tie. Two rows per page over seven
        // rows at one timestamp: an offset walk over `timestamp DESC` alone has no total order
        // at the page boundaries; the keyset read has one. Every member and the failed agent
        // must be seen exactly once.
        for (int i = 0; i < 6; ++i)
            put_exec_row(responses, exec, "agent-" + std::to_string(i), 1, kOneRow, 100);
        put_exec_row(responses, exec, "agent-refused", 1, "error|refused", 100);
        PendingSet pending;
        pending.id = set_id;
        pending.source_execution_id = exec;
        pending.matcher = R"({"kind":"echo_rows_ge","n":1})";
        const auto* plugins = &yuzu::server::test::forensics_plugin_set();
        auto paged = result_set_members(responses, plugins, pending, 2, 100);
        REQUIRE(paged.has_value());
        CHECK_FALSE(paged->truncated);
        CHECK(paged->agents_failed == 1);
        std::vector<std::string> members(paged->begin(), paged->end());
        std::sort(members.begin(), members.end());
        CHECK(members == std::vector<std::string>{"agent-0", "agent-1", "agent-2", "agent-3",
                                                  "agent-4", "agent-5"});
    }
    SECTION("replayed JSON keeps a witnessed instruction result across frame pages") {
        const std::string output = R"([{"name":"alpha"}])";
        put_exec_row(responses, exec, "agent-json", 1, output, 100);
        put_exec_row(responses, exec, "agent-json", 1, output, 100);
        PendingSet pending;
        pending.source_execution_id = exec;
        pending.source_kind = "instruction_result";
        pending.matcher = R"({"kind":"any","where":{"column":"name","op":"eq","value":"alpha"}})";
        const auto members = result_set_members(responses, &yuzu::server::test::forensics_plugin_set(), pending, 1, 10);
        REQUIRE(members);
        REQUIRE(members->size() == 1);
        CHECK(members->front() == "agent-json");
        CHECK_FALSE(members->missing_responders(1));
        CHECK(members->missing_responders(2)); // two frames from one device cannot cover two devices
        CHECK(members->agents_failed == 0);
    }
    SECTION("a reaped responder is distinguishable from a definite non-match") {
        PendingSet pending;
        pending.source_execution_id = exec;
        pending.source_kind = "echo_query";
        pending.matcher = R"({"kind":"any","where":{"column":"name","op":"eq","value":"alpha"}})";
        const auto* tier = &yuzu::server::test::forensics_plugin_set();
        const auto empty = result_set_members(responses, tier, pending, 1, 10);
        REQUIRE(empty);
        CHECK(empty->missing_responders(1));
        put_echo_frame(responses, exec, "agent", "__schema__|name\nbeta\n__total__|1", 1, 1);
        const auto known = result_set_members(responses, tier, pending, 1, 10);
        REQUIRE(known);
        CHECK(known->empty());
        CHECK(known->agents_failed == 0);
        CHECK_FALSE(known->missing_responders(1));
    }
    SECTION("a decisive Partial witness contradicts Full for each quantifier") {
        put_echo_frame(responses, exec, "agent", "__schema__|name\nbeta\n__total__|1", 1, 1);
        put_echo_frame(responses, exec, "agent", "__schema__|name\nalpha\n__total__|1", 1, 1, 2,
                       kRetryAttempt);
        put_echo_frame(responses, exec, "stripped", "__schema__|name\nbeta\n__total__|1", 1, 1);
        put_exec_row(responses, exec, "stripped", 1, "__schema__|name\nalpha\n__total__|1", 100, 0);
        put_echo_frame(responses, exec, "full-conflict", "__schema__|name\nbeta\n__total__|1", 1, 1);
        put_echo_frame(responses, exec, "full-conflict", "__schema__|name\nalpha\n__total__|1",
                       1, 1, 1, kRetryAttempt);
        put_echo_frame(responses, exec, "agree", "__schema__|name\nbeta\n__total__|1", 1, 1);
        put_echo_frame(responses, exec, "agree", "__schema__|name\nbeta\n__total__|1",
                       1, 1, 1, kRetryAttempt);
        PendingSet pending;
        pending.source_execution_id = exec;
        pending.source_kind = "echo_query";
        for (const auto* kind : {"none", "all", "any", "count_where"}) {
            const std::string_view k = kind;
            nlohmann::json matcher = {{"kind", kind}, {"where", {{"column", "name"}, {"op", "eq"},
                                                        {"value", k == "all" ? "beta" : "alpha"}}}};
            if (k == "count_where") {
                matcher["op"] = "eq";
                matcher["n"] = 0;
            }
            pending.matcher = matcher.dump();
            const auto found = result_set_members(responses, &yuzu::server::test::forensics_plugin_set(),
                                                  pending, 1, 10);
            CAPTURE(kind);
            REQUIRE(found);
            const auto expected = k == "any" ? std::vector<std::string>{}
                                             : std::vector<std::string>{"agree"};
            CHECK(static_cast<const std::vector<std::string>&>(*found) == expected);
            CHECK(found->agents_failed == 3);
        }
    }
    SECTION("a healthy multi-frame answer keeps all 10000 distinct rows") {
        std::string first = "__schema__|name";
        std::string second;
        for (int i = 0; i < 10000; ++i) {
            auto& frame = i < 5000 ? first : second;
            if (!frame.empty())
                frame += '\n';
            frame += std::to_string(i);
        }
        second += "\n__total__|10000";
        put_echo_frame(responses, exec, "agent", first, 1);
        put_echo_frame(responses, exec, "agent", second, 2, 2);
        PendingSet pending;
        pending.source_execution_id = exec;
        pending.source_kind = "echo_query";
        pending.matcher = R"({"kind":"count_where","op":"eq","n":10000,"where":{"column":"name","op":"exists"}})";
        std::atomic<bool> stopping{false};
        const auto members = result_set_members(
            responses, &yuzu::server::test::forensics_plugin_set(), pending, 1, 10, &stopping);
        REQUIRE(members);
        REQUIRE(members->size() == 1);
        CHECK(members->front() == "agent");
        CHECK_FALSE(members->read_failed);
    }
    SECTION("a transient page failure recovers with complete membership") {
        const std::string output = "__schema__|name\n__total__|0";
        put_echo_frame(responses, exec, "alpha", output, 1, 1);
        put_echo_frame(responses, exec, "beta", output, 1, 1);
        // Sequences survive the deliberate statement error, unlike table writes.
        exec_sql(db.dsn(), R"sql(
            CREATE SEQUENCE reads_beta;
            CREATE FUNCTION read_fixture_output(device text, answer text) RETURNS text
            LANGUAGE plpgsql VOLATILE AS $$
            BEGIN
                IF device = 'beta' AND nextval('reads_beta') = 1 THEN
                    RAISE EXCEPTION 'fixture: second page briefly unavailable';
                END IF;
                RETURN answer;
            END $$;
            ALTER TABLE response_store.responses RENAME TO fixture_responses;
            CREATE VIEW response_store.responses AS
                SELECT id, instruction_id, agent_id, timestamp, status,
                       read_fixture_output(agent_id, output) AS output, error_detail,
                       ttl_expires_at, plugin, execution_id, received_at_ms, plugin_result_status,
                       response_attempt_id, response_frame_position, response_frame_count, response_completeness,
                       response_frame_repaired
                FROM response_store.fixture_responses;
        )sql");
        PendingSet pending;
        pending.source_execution_id = exec;
        pending.source_kind = "echo_query";
        pending.matcher = R"({"kind":"none","where":{"column":"name","op":"exists"}})";
        std::atomic<bool> stopping{false};
        const auto members = result_set_members(responses, &yuzu::server::test::forensics_plugin_set(),
                                                pending, 1, 10, &stopping);
        REQUIRE(members);
        CHECK_FALSE(members->read_failed);
        CHECK(static_cast<const std::vector<std::string>&>(*members) ==
              std::vector<std::string>{"alpha", "beta"});
        PgConn connection{PQconnectdb(db.dsn().c_str())};
        PgResult retried{PQexec(connection.get(), "SELECT last_value > 1 FROM reads_beta")};
        REQUIRE(retried.status() == PGRES_TUPLES_OK);
        REQUIRE(PQntuples(retried.get()) == 1);
        CHECK(std::string_view{PQgetvalue(retried.get(), 0, 0)} == "t");
    }
    SECTION("cancelled and unavailable quantified pages never return partial members") {
        PendingSet pending;
        pending.source_execution_id = exec;
        pending.source_kind = "echo_query";
        pending.matcher = R"({"kind":"none","where":{"column":"name","op":"exists"}})";
        const auto* tier = &yuzu::server::test::forensics_plugin_set();
        std::atomic<bool> stopping{true};
        CHECK_FALSE(result_set_members(responses, tier, pending, 1, 10, &stopping));
        stopping = false;
        exec_sql(db.dsn(), "ALTER TABLE response_store.responses RENAME TO unavailable_responses");
        const auto failed = result_set_members(responses, tier, pending, 1, 10, &stopping);
        REQUIRE(failed);
        CHECK(failed->read_failed);
        CHECK(failed->empty());
    }
    SECTION("a kindless constrained Echo SQL nonmatch leaves the device unresolved") {
        StoredResponse row;
        row.instruction_id = "sql-1";
        row.execution_id = exec;
        row.plugin = "echo";
        row.status = 1;
        row.plugin_result_status = 4;
        row.agent_id = "gap";
        row.output = "__schema__|name\nneighbor\n__total__|2";
        REQUIRE(responses.store(row) == yuzu::server::StoreOutcome::Stored);
        row.agent_id = "witness";
        row.output = "__schema__|name\nalpha\n__total__|2";
        REQUIRE(responses.store(row) == yuzu::server::StoreOutcome::Stored);
        row.agent_id = "terminal-only";
        row.output.clear();
        REQUIRE(responses.store(row) == yuzu::server::StoreOutcome::Stored);
        PendingSet pending;
        pending.source_execution_id = exec;
        pending.source_kind = "instruction_result";
        pending.matcher = R"({"column":"name","op":"eq","value":"alpha"})";
        const auto members = result_set_members(responses, &yuzu::server::test::forensics_plugin_set(), pending, 1, 10);
        REQUIRE(members);
        CHECK(static_cast<const std::vector<std::string>&>(*members) == std::vector<std::string>{"witness"});
        CHECK(members->agents_failed == 2);
    }
    SECTION("an old host's scrub marker supplies no quantified witness") {
        const std::string output = "__schema__|name\n?\n__total__|1";
        put_exec_row(responses, exec, "unstamped", 1, output, 100, 0);
        put_echo_frame(responses, exec, "genuine", output, 1, 1);
        PendingSet pending;
        pending.source_execution_id = exec;
        pending.source_kind = "echo_query";
        pending.matcher = R"({"kind":"any","where":{"column":"name","op":"eq","value":"?"}})";
        const auto members = result_set_members(responses, &yuzu::server::test::forensics_plugin_set(), pending, 1, 10);
        REQUIRE(members);
        CHECK(static_cast<const std::vector<std::string>&>(*members) == std::vector<std::string>{"genuine"});
        CHECK(members->agents_failed == 1);
    }
    SECTION("one undeclared terminal frame prevents an absence claim in either order") {
        for (const std::string id : {"old-first", "old-last"}) {
            const bool old_first = id == "old-first";
            put_exec_row(responses, exec, id, 1, "__schema__|name\nbeta", 100, old_first ? 0 : 1);
            put_exec_row(responses, exec, id, 1, "__total__|1", 101, old_first ? 1 : 0);
        }
        PendingSet pending;
        pending.source_execution_id = exec;
        pending.source_kind = "echo_query";
        pending.matcher = R"({"kind":"none","where":{"column":"name","op":"eq","value":"alpha"}})";
        const auto members = result_set_members(
            responses, &yuzu::server::test::forensics_plugin_set(), pending, 1, 10);
        REQUIRE(members);
        CHECK(members->empty());
        CHECK(members->agents_failed == 2);
    }
    SECTION("a quantifier spans all frames for a device across page boundaries") {
        put_echo_frame(responses, exec, "alpha", "__schema__|name\nbeta", 1);
        put_echo_frame(responses, exec, "beta", "__schema__|name\nbeta\n__total__|1", 1, 1);
        put_echo_frame(responses, exec, "alpha", "alpha\n__total__|2", 2, 2);
        PendingSet pending;
        pending.source_execution_id = exec;
        pending.source_kind = "echo_query";
        const auto* plugins = &yuzu::server::test::forensics_plugin_set();
        for (const auto& kind : {std::string{"none"}, std::string{"any"}}) {
            pending.matcher = nlohmann::json{{"kind",kind},{"where",{{"column","name"},{"op","eq"},{"value","alpha"}}}}.dump();
            const auto members = result_set_members(responses, plugins, pending, 1, 10);
            REQUIRE(members);
            REQUIRE(members->size() == 1);
            CHECK(members->front() == (kind == "none" ? "beta" : "alpha"));
            CHECK(members->agents_failed == 0);
        }
    }
    SECTION("the read reports truncated only when rows lie past its bound") {
        for (int i = 0; i < 6; ++i)
            put_exec_row(responses, exec, "agent-" + std::to_string(i), 1, kOneRow, 100 + i);
        PendingSet pending;
        pending.id = set_id;
        pending.source_execution_id = exec;
        pending.matcher = R"({"kind":"echo_rows_ge","n":1})";
        const auto* plugins = &yuzu::server::test::forensics_plugin_set();
        // Two rows per page, four rows allowed, six stored: truncated, with the first four read.
        auto bounded = result_set_members(responses, plugins, pending, 2, 4);
        REQUIRE(bounded.has_value());
        CHECK(bounded->truncated);
        CHECK(bounded->size() == 4);
        // Exactly as many rows as allowed: the page past the bound is empty, nothing is lost.
        auto exact = result_set_members(responses, plugins, pending, 2, 6);
        REQUIRE(exact.has_value());
        CHECK_FALSE(exact->truncated);
        CHECK(exact->size() == 6);
        auto all = result_set_members(responses, plugins, pending, 2, 7);
        REQUIRE(all.has_value());
        CHECK_FALSE(all->truncated);
        CHECK(all->size() == 6);
        auto one_page = result_set_members(responses, plugins, pending, 500, 4);
        REQUIRE(one_page.has_value());
        CHECK_FALSE(one_page->truncated); // a short page ends the read before the bound is checked
        CHECK(one_page->size() == 6);
    }
}

TEST_CASE("materialise: a success answer whose schema lacks the matcher column is a failed agent",
          "[pg][result_set][async][echo][agents_failed]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResponseStore responses{pool};
    REQUIRE(responses.is_open());
    // A stored matcher over `pid`, which the roll-up tables do not keep.
    put_exec_row(responses, "exec-col", "agent-no-column", 1, "__schema__|hour_ts|name\n1|a\n__total__|1", 100);
    put_exec_row(responses, "exec-col", "agent-empty", 1, "__schema__|pid\n__total__|0", 100);
    put_exec_row(responses, "exec-col", "agent-hit", 1, kOneRow, 100);

    PendingSet pending;
    pending.id = "rs-col";
    pending.source_execution_id = "exec-col";
    pending.matcher = R"({"column":"pid","op":"exists"})";
    auto found = result_set_members(responses, &yuzu::server::test::forensics_plugin_set(), pending);
    REQUIRE(found.has_value());
    CHECK(std::vector<std::string>(found->begin(), found->end()) ==
          std::vector<std::string>{"agent-hit"});
    // agent-no-column answered from a table without `pid`: failed. agent-empty answered from a
    // table with it and zero rows: a legitimate empty answer, not failed.
    CHECK(found->agents_failed == 1);
}

TEST_CASE("materialise: a CONSTRAINED answer with no matching row is a failed agent only when the "
          "definition opted in (#6478)",
          "[pg][result_set][async][agents_failed]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResponseStore responses{pool};
    REQUIRE(responses.is_open());
    // search_dir answers as stored. The status number is the agent's own verdict: 4 (CONSTRAINED)
    // when part of the tree was not examined, 0 from an agent that reports no typed status.
    const std::string cut = "truncated|deadline|visited=5|hashed=0|skipped_unreadable=0|"
                            "skipped_symlink=0|skipped_not_regular=0|skipped_oversize=0|"
                            "skipped_network_mount=0\n";
    const int constrained = rs_matcher::kPluginResultConstrained;
    put_exec_row(responses, "exec-sd", "agent-full-miss", 1, "total_matches|0", 100, 1);
    put_exec_row(responses, "exec-sd", "agent-old-miss", 1, "total_matches|0", 100);
    put_exec_row(responses, "exec-sd", "agent-cut-miss", 1, cut + "total_matches|0", 100,
                 constrained);
    put_exec_row(responses, "exec-sd", "agent-cut-hit", 1,
                 "result|/tmp/foo|file\n" + cut + "total_matches|1", 100, constrained);

    nlohmann::json matcher{{"column", "path"}, {"op", "eq"}, {"value", "/tmp/foo"}};
    rs_matcher::bind_declared_columns(
        matcher,
        R"({"partialWhenConstrained":true,"columns":[{"name":"row_kind","type":"string",)"
        R"("discriminator":true},{"name":"path","type":"string"},)"
        R"({"name":"entry_type","type":"string"}]})",
        "files");
    PendingSet pending;
    pending.id = "rs-sd";
    pending.source_execution_id = "exec-sd";
    pending.matcher = matcher.dump();
    const auto* plugins = &yuzu::server::test::forensics_plugin_set();
    auto found = result_set_members(responses, plugins, pending);
    REQUIRE(found.has_value());
    // The cut-short search that found the path is a member; the one that found nothing is failed,
    // not a clean non-member. A full search and an older agent's answer stay clean non-members.
    CHECK(std::vector<std::string>(found->begin(), found->end()) ==
          std::vector<std::string>{"agent-cut-hit"});
    CHECK(found->agents_failed == 1);

    // The same rows under a matcher bound without the key (find_by_hash, a stored 0.4.0
    // definition): the membership is the same and nobody is failed.
    matcher.erase("partial_when_constrained");
    pending.matcher = matcher.dump();
    auto plain = result_set_members(responses, plugins, pending);
    REQUIRE(plain.has_value());
    CHECK(std::vector<std::string>(plain->begin(), plain->end()) ==
          std::vector<std::string>{"agent-cut-hit"});
    CHECK(plain->agents_failed == 0);
}

#ifndef YUZU_SERVER_SRC_DIR
#error "YUZU_SERVER_SRC_DIR must be injected by tests/meson.build."
#endif

namespace {
// The text of a server source with `//` comments removed and every whitespace run collapsed to one
// space (none after `(` or before `)`), so a pin matches a statement however it is wrapped, and a
// comment between two pinned statements cannot satisfy or break the pin.
std::string normalised_source(const std::string& file) {
    std::ifstream in(std::string(YUZU_SERVER_SRC_DIR) + "/" + file, std::ios::binary);
    REQUIRE(in.good());
    std::ostringstream ss;
    ss << in.rdbuf();
    const std::string src = ss.str();
    std::string out;
    out.reserve(src.size());
    bool space = false;
    for (std::size_t i = 0; i < src.size(); ++i) {
        const char c = src[i];
        if (c == '/' && i + 1 < src.size() && src[i + 1] == '/') {
            while (i + 1 < src.size() && src[i + 1] != '\n')
                ++i;
            space = true;
            continue;
        }
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            space = true;
            continue;
        }
        if (space && !out.empty() && out.back() != '(' && c != ')')
            out += ' ';
        space = false;
        out += c;
    }
    return out;
}

std::size_t count_in(const std::string& text, const std::string& needle) {
    std::size_t n = 0;
    for (auto at = text.find(needle); at != std::string::npos; at = text.find(needle, at + 1))
        ++n;
    return n;
}
} // namespace

TEST_CASE("materialise: the members read parses the matcher once, before the page loop (#6478)",
          "[result_set][async][agents_failed]") {
    // Parsing the matcher again for each row gives the same members, so no result can show it:
    // this pins the statements. The text is read in one place, ahead of the loop over pages.
    const auto src = normalised_source("result_set_members.hpp");
    const auto parsed_at = src.find("const rs_matcher::ParsedMatcher matcher(pending.matcher);");
    const auto loop_at = src.find("for (int read = 0;;) {", parsed_at);
    REQUIRE(parsed_at != std::string::npos);
    REQUIRE(loop_at != std::string::npos);
    CHECK(parsed_at < loop_at);
    CHECK(count_in(src, "pending.matcher") == 1);
    CHECK(count_in(src, "ParsedMatcher matcher(") == 1);
    CHECK(src.find("const rs_matcher::ParsedMatcher& matcher") != std::string::npos);
    // The same holds for an `in` matcher's entries: the one loop over `value_set` is the parse's
    // own, and a cell is looked up in the set it fills.
    const auto matcher_src = normalised_source("result_set_matcher.cpp");
    const auto entries_at = matcher_src.find("[\"value_set\"])");
    CHECK(count_in(matcher_src, "[\"value_set\"])") == 1);
    CHECK(matcher_src.find("ParsedMatcher::ParsedMatcher(") < entries_at);
    CHECK(entries_at < matcher_src.find("ParsedMatcher::~ParsedMatcher()"));
    CHECK(count_in(matcher_src, "in_set.contains(cell)") == 1);
    // Every helper takes that set by const reference (a copy for each cell gives the same
    // answers), and it is the ordered set: `in_set_` in the header says why.
    CHECK(count_in(matcher_src, "const ValueSet& in_set") == 4);
    CHECK(count_in(matcher_src, "ValueSet in_set") == 0);
    CHECK(count_in(matcher_src, "using ValueSet = std::set<std::string_view>;") == 1);
}

TEST_CASE("materialise: the maintenance tick passes agents_failed and fails a truncated read closed",
          "[result_set][async][agents_failed]") {
    // The tick has no seam a test can drive (it is a lambda on the server's maintenance thread),
    // so this pins its statements over whitespace-normalised source: the cheap skip runs first,
    // the dropped-answer count only after it (an unreadable count retries next tick and never
    // reads as zero, until fill_count_decision fills the set as incomplete), the members read
    // after both, and the whole materialize call carries both counters.
    const auto src = normalised_source("server.cpp");
    const std::string skip_then_count =
        "const bool timed_out = now - p.created_at > kPendingTimeoutSeconds; "
        "if (!terminal && !timed_out) continue; "
        "if (execution_tracker_) { const auto lost = "
        "execution_tracker_->count_response_dropped(p.source_execution_id); "
        "const auto use = rs_matcher::fill_count_decision(lost, now - p.created_at, "
        "kPendingTimeoutSeconds * 3); "
        "if (!lost) { static RefusalLogThrottle unreadable_log(std::chrono::seconds(30)); "
        "if (unreadable_log.should_warn(p.id)) spdlog::warn(";
    const auto skip_at = src.find(skip_then_count);
    REQUIRE(skip_at != std::string::npos);
    CHECK(count_in(src, skip_then_count) == 1);
    const auto retry_at = src.find("if (!use) continue; count_unreadable = !lost; "
                                   "dropped = *use; } "
                                   "const int64_t agents_unanswered = "
                                   "rs_matcher::unanswered_agent_count(targeted, responded, "
                                   "execution_tracker_ != nullptr, dropped);",
                                   skip_at);
    REQUIRE(retry_at != std::string::npos);
    CHECK(retry_at - skip_at < 900); // the throttled warn's arguments, nothing else, in between
    const auto unanswered_at = src.find("const int64_t agents_unanswered", retry_at);
    const auto members_at = src.find("result_set_members(*response_store_, forensics_plugins(), p, kResultSetMembersPageRows, ResultSetStore::kMaxMembersPerSet, &stop_requested_)",
                                     unanswered_at);
    REQUIRE(members_at != std::string::npos);
    CHECK(members_at - unanswered_at < 2000);
    // get_summary no longer carries the count: the tick reads it only for a set about to fill.
    CHECK(src.find("agents_response_dropped") == std::string::npos);
    const std::string materialize_call =
        "if (result_set_store_->materialize(p.id, members, agents_failed, agents_unanswered)) {";
    CHECK(count_in(src, materialize_call) == 1);
    CHECK(src.find(materialize_call, members_at) != std::string::npos);
    // count_unreadable is counted once, only inside the successful fill, never at the decision.
    const std::string forced_fill_count =
        "if (count_unreadable) metrics_ .counter(\"yuzu_result_sets_total\", "
        "{{\"source_kind\", p.source_kind}, {\"result\", \"count_unreadable\"}}) .increment();";
    CHECK(count_in(src, "{\"result\", \"count_unreadable\"}") == 1);
    const auto materialized_at = src.find(materialize_call, members_at);
    const auto forced_at = src.find(forced_fill_count, materialized_at);
    REQUIRE(forced_at != std::string::npos);
    CHECK(forced_at - materialized_at < 400); // after the materialized counter, before the else
    const auto else_at = src.find("} else {", materialized_at);
    REQUIRE(else_at != std::string::npos);
    CHECK(else_at > forced_at); // inside the successful fill, not the materialize_failed branch
    // The parent's completeness is snapshotted onto the pending row at create time
    // (inherit_completeness); the tick never reads the parent.
    CHECK(src.find("fold_parent_completeness") == std::string::npos);
    CHECK(src.find("agents_failed = found->agents_failed;") != std::string::npos);
    // The truncated branch: between its `if` and the line that adopts the membership, the set
    // is marked failed and the branch ends in `continue;` with nothing but the closing brace
    // after it, so a truncated read can never fall through into `materialize`.
    const auto open = src.find("if (found->truncated) {");
    REQUIRE(open != std::string::npos);
    const auto adopt = src.find("agents_failed = found->agents_failed;", open);
    REQUIRE(adopt != std::string::npos);
    const std::string branch = src.substr(open, adopt - open);
    const auto marked = branch.find("result_set_store_->mark_failed(");
    REQUIRE(marked != std::string::npos);
    const auto cont = branch.rfind("continue;");
    REQUIRE(cont != std::string::npos);
    CHECK(cont > marked);
    CHECK(branch.substr(cont + std::string("continue;").size()).find_first_not_of(" }") ==
          std::string::npos);
    CHECK(marked < 800);
}

TEST_CASE("ingest: every response-store site records a lost frame beside the agent's status",
          "[result_set][async][response_dropped]") {
    // The four ingest sites (Subscribe and gateway, RUNNING and terminal) have no seam a test
    // can drive; pin them over whitespace-normalised source. Each stores the frame, turns the
    // outcome into the dropped flag, and hands the flag to the tracker so it lands in the same
    // upsert as the status; both terminal sites also mark a failed finalize as dropped and report
    // an earlier unverified streaming frame of the same agent.
    const auto src = normalised_source("agent_service_impl.cpp");
    CHECK(count_in(src, "response_dropped = !store_outcome_durable(response_store_->store(sr, &output_repaired));") ==
          4);
    CHECK(count_in(src, "} else if (finalize_result == FR::Error) { response_dropped = true; }") ==
          2);
    CHECK(count_in(src, "else if (finalize_result == FR::Error) {") == 2);
    CHECK(count_in(src, "resp, prov, response_dropped);") == 4);
    CHECK(count_in(src, "resp, prov, /*response_dropped=*/false);") == 2);
}

TEST_CASE("ingest: a failed provenance lookup is carried to the terminal answer in order",
          "[result_set][async][response_dropped][unverified_frames]") {
    // The record is written only for a failed lookup, right after the keepalive branch (never for
    // a keepalive), on both paths; each terminal site checks it before the tracker call, and the
    // record is forgotten only inside notify_exec_tracker, after a tracker write that carried
    // the flag.
    const auto src = normalised_source("agent_service_impl.cpp");
    const std::string note =
        "if (prov.outcome == ProvenanceOutcome::kLookupDegraded) "
        "note_unverified_frame(resp.command_id(), agent_id);";
    CHECK(count_in(src, note) == 2);
    // Plus the frame budget's drop of answer data (note_capped_frame), once per pair.
    CHECK(count_in(src, "note_unverified_frame(resp.command_id(), agent_id);") == 3);
    CHECK(count_in(src, "if (budget.note_once()) note_unverified_frame(resp.command_id(), "
                        "agent_id);") == 1);
    CHECK(count_in(src, "/*response_dropped=*/false); continue; } " + note) == 1);
    CHECK(count_in(src, "/*response_dropped=*/false); return; } " + note) == 1);

    const std::string peek =
        "if (unverified_frame_seen(resp.command_id(), agent_id)) response_dropped = true;";
    const std::string notify =
        "notify_exec_tracker(resp.command_id(), agent_id, resp, prov, response_dropped);";
    CHECK(count_in(src, peek) == 2);
    std::size_t sites = 0;
    const std::string store = "response_dropped = !store_outcome_durable(";
    for (auto at = src.find(peek); at != std::string::npos; at = src.find(peek, at + 1)) {
        // The peek runs AFTER the store outcome is assigned (it would otherwise be overwritten):
        // the nearest preceding assignment is this site's own, a few statements earlier.
        const auto store_at = src.rfind(store, at);
        REQUIRE(store_at != std::string::npos);
        CHECK(at - store_at < 300);
        const auto notify_at = src.find(notify, at);
        REQUIRE(notify_at != std::string::npos);
        CHECK(notify_at - at < 300); // the registry audit hook, nothing else, in between
        ++sites;
    }
    CHECK(sites == 2);
    // A lost answer whose tracker row could not be written is noted instead, unconditionally (a
    // marker, remembered command or latch covering the pair may expire before a fresh entry), so a
    // later terminal or replayed frame still reports it.
    CHECK(count_in(src, "const bool recorded = tracker->update_agent_status(execution_id, s); "
                        "if (response_dropped) { if (recorded) "
                        "unverified_frames_.forget(command_id, agent_id); "
                        "else note_unverified_frame(command_id, agent_id); }") == 1);
    CHECK(count_in(src, "unverified_frame_seen(command_id, agent_id)") == 0);
    CHECK(count_in(src, "unverified_frames_.forget(") == 1);
    CHECK(count_in(src, "update_agent_status(") == 1);
    // Seven note sites (two failed lookups, one failed tracker write, the two response ingest gate
    // drops: a frame past its permit wait budget, and a frame that lost its permit in a store
    // retry yield, the frame budget's output drop, and (Gate 4 UP-4) a made-up gateway outcome
    // dropped once the shared shutdown apply budget is spent, none of which do database work)
    // plus the definition.
    CHECK(count_in(src, "note_unverified_frame(") == 8);
    CHECK(count_in(src, "note_unverified_frame(command_id, agent_id);") == 4);
    CHECK(count_in(src, "\"stop_budget\"}}) .increment(); if (!command_id.empty()) "
                        "note_unverified_frame(command_id, agent_id);") == 1);
    CHECK(count_in(src, "if (ingest_gate_.this_thread_lost_slot()) { if (!command_id.empty()) "
                        "note_unverified_frame(command_id, agent_id); return; }") == 1);
    CHECK(count_in(src, "if (!command_id.empty()) note_unverified_frame(command_id, agent_id); "
                        "static RefusalLogThrottle gate_log(") == 1);
}

TEST_CASE("create: every async producer snapshots its parent's completeness",
          "[result_set][async][agents_failed]") {
    // REST and MCP each have an echo-query and an inventory producer that copy the parent's
    // counters onto the child at create time.
    CHECK(count_in(normalised_source("rest_api_v1.cpp"), "inherit_completeness(") +
              count_in(normalised_source("mcp_server.cpp"), "inherit_completeness(") ==
          4);
}

TEST_CASE("materialise: a success-status error| answer under the default matcher is a member "
          "because matching decides before failing",
          "[pg][result_set][async][echo][agents_failed]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResponseStore responses{pool};
    REQUIRE(responses.is_open());
    put_exec_row(responses, "exec-default", "agent-a", 1, "error|refused", 100);
    put_exec_row(responses, "exec-default", "agent-b", 2, "", 100);

    PendingSet pending;
    pending.id = "rs-default";
    pending.source_execution_id = "exec-default";
    pending.matcher = ""; // default: every SUCCESS responder
    auto found = result_set_members(responses, &yuzu::server::test::forensics_plugin_set(), pending);
    REQUIRE(found.has_value());
    // agent-a is a member (success status matches the default matcher), agent-b failed.
    CHECK(std::vector<std::string>(found->begin(), found->end()) ==
          std::vector<std::string>{"agent-a"});
    CHECK(found->agents_failed == 1);
}

// A parent that is not materialized has no membership to seed a child from: every producer that
// accepts a parent_id refuses it (409) before any dispatch or read, and a materialized parent that
// is incomplete passes its completeness on to the child.
TEST_CASE("result-set producers refuse a pending parent and inherit an incomplete parent",
          "[pg][result_set][async][parent_seed]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    InventoryStore inventory{pool};
    REQUIRE(inventory.is_open());
    AsyncHarness h(pool, /*with_dispatch=*/true, &inventory);

    CreateRequest pending_req;
    pending_req.owner_principal = "operator-1";
    pending_req.name = "pending-parent";
    pending_req.source_kind = std::string(source_kind::kEchoQuery);
    pending_req.source_payload = R"({"sql":"SELECT 1"})";
    auto pending = h.store->create_pending(pending_req, "exec-pending-parent");
    REQUIRE(pending.has_value());

    const std::string inv_body =
        R"({"name":"child","conditions":[{"plugin":"os_info","field":"platform","op":"==","value":"linux"}],"parent_id":")" +
        pending->id + R"("})";

    SECTION("from-inventory-query refuses a pending parent and creates nothing") {
        int status = 0;
        auto j = h.post("/api/v1/result-sets/from-inventory-query", inv_body, status);
        CHECK(status == 409);
        CHECK(j["error"]["message"].get<std::string>().find("RESULT_SET_NOT_READY") !=
              std::string::npos);
        CHECK(j["error"]["message"].get<std::string>().find("wait until it is materialized") !=
              std::string::npos);
        CHECK(j["error"]["retry_after_ms"] == 5000); // pending: transient
        std::string next;
        CHECK(h.store->list_by_owner("operator-1", "", 50, next).size() == 1); // the parent only
    }
    SECTION("from-echo-query refuses a pending parent and dispatches nothing") {
        int status = 0;
        h.post("/api/v1/result-sets/from-echo-query",
               R"({"sql":"SELECT 1","parent_id":")" + pending->id + R"("})", status);
        CHECK(status == 409);
        CHECK(h.calls.empty());
    }
    SECTION("from-inventory-query refuses a failed parent and says to re-create it") {
        h.store->mark_failed(pending->id, "bound exceeded");
        int status = 0;
        auto j = h.post("/api/v1/result-sets/from-inventory-query", inv_body, status);
        CHECK(status == 409);
        const auto msg = j["error"]["message"].get<std::string>();
        CHECK(msg.find("RESULT_SET_NOT_READY") != std::string::npos);
        CHECK(msg.find("re-create it") != std::string::npos);
        CHECK(msg.find("wait until") == std::string::npos);
        REQUIRE(j["error"].contains("retry_after_ms"));
        CHECK(j["error"]["retry_after_ms"].is_null()); // failed: permanent
    }
    SECTION("from-inventory-query inherits a partial parent's counters") {
        REQUIRE(h.store->materialize(pending->id, {}, 2, 3).has_value());
        int status = 0;
        auto j = h.post("/api/v1/result-sets/from-inventory-query", inv_body, status);
        REQUIRE(status == 201);
        auto child = get_ok(*h.store, j["data"]["id"].get<std::string>());
        REQUIRE(child.has_value());
        CHECK(child->agents_failed == 2);
        CHECK(child->agents_unanswered == 3);
    }
    SECTION("from-echo-query snapshots a partial parent's counters onto the pending row") {
        REQUIRE(h.store->materialize(pending->id, {"dev-1"}, 2, 3).has_value());
        int status = 0;
        auto j = h.post("/api/v1/result-sets/from-echo-query",
                        R"({"sql":"SELECT 1","parent_id":")" + pending->id + R"("})", status);
        REQUIRE(status == 202);
        auto child = get_ok(*h.store, j["data"]["id"].get<std::string>());
        REQUIRE(child.has_value());
        CHECK(child->status == ResultSetStatus::Pending);
        CHECK(child->agents_failed == 2);
        CHECK(child->agents_unanswered == 3);
    }
}

// The remaining parent-accepting routes obey the same rule as the inventory and echo producers
// above: a pending parent is refused (409) before anything is dispatched or created, and a
// materialized parent is the control that proves the refusal is the parent state, not a body
// the route would reject anyway.
TEST_CASE("result-set routes: instruction-result and generic create and re-eval refuse a pending "
          "parent",
          "[pg][result_set][async][parent_seed]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);

    CreateRequest pending_req;
    pending_req.owner_principal = "operator-1";
    pending_req.name = "pending-parent";
    pending_req.source_kind = std::string(source_kind::kEchoQuery);
    pending_req.source_payload = R"({"sql":"SELECT 1"})";
    auto pending = h.store->create_pending(pending_req, "exec-pending-parent");
    REQUIRE(pending.has_value());
    const auto only_pending_parent_exists = [&h] {
        std::string next;
        return h.store->list_by_owner("operator-1", "", 50, next).size() == 1;
    };

    SECTION("from-instruction-result refuses a pending parent and dispatches nothing") {
        nlohmann::json body;
        body["instruction_id"] = make_instruction(*h.instr);
        body["parent_id"] = pending->id;
        int status = 0;
        auto j = h.post("/api/v1/result-sets/from-instruction-result", body.dump(), status);
        CHECK(status == 409);
        CHECK(j["error"]["message"].get<std::string>().find("RESULT_SET_NOT_READY") !=
              std::string::npos);
        CHECK(h.calls.empty());
        CHECK(only_pending_parent_exists());
    }
    SECTION("control: from-instruction-result with a materialized parent dispatches") {
        nlohmann::json body;
        body["instruction_id"] = make_instruction(*h.instr);
        body["parent_id"] = h.seed_materialized("ready-parent", {"dev-1"});
        int status = 0;
        h.post("/api/v1/result-sets/from-instruction-result", body.dump(), status);
        CHECK(status == 202);
        CHECK(h.calls.size() == 1);
    }
    SECTION("generic create refuses a pending parent and creates nothing") {
        int status = 0;
        auto j = h.post("/api/v1/result-sets",
                        R"({"name":"child","parent_id":")" + pending->id + R"("})", status);
        CHECK(status == 409);
        CHECK(j["error"]["message"].get<std::string>().find("RESULT_SET_NOT_READY") !=
              std::string::npos);
        CHECK(only_pending_parent_exists());
    }
    SECTION("generic create refuses a failed parent") {
        h.store->mark_failed(pending->id, "bound exceeded");
        int status = 0;
        h.post("/api/v1/result-sets", R"({"name":"child","parent_id":")" + pending->id + R"("})",
               status);
        CHECK(status == 409);
        CHECK(only_pending_parent_exists());
    }
    SECTION("control: generic create with a materialized parent is lineage only") {
        // Direct creation does not inherit completeness: its members are the supplied device_ids.
        CreateRequest cr;
        cr.owner_principal = "operator-1";
        cr.name = "partial-parent";
        cr.source_kind = std::string(source_kind::kManualCurate);
        cr.source_payload = "{}";
        cr.agents_failed = 2;
        cr.agents_unanswered = 3;
        auto parent = h.store->create_materialized(cr, {"dev-1"});
        REQUIRE(parent.has_value());
        int status = 0;
        auto j = h.post("/api/v1/result-sets",
                        R"({"name":"child","device_ids":["dev-1"],"parent_id":")" + parent->id +
                            R"("})",
                        status);
        REQUIRE(status == 201);
        auto child = get_ok(*h.store, j["data"]["id"].get<std::string>());
        REQUIRE(child.has_value());
        CHECK(child->parent_id == parent->id);
        CHECK(child->agents_failed == 0);
        CHECK(child->agents_unanswered == 0);
    }
    SECTION("re-eval refuses an original whose parent is still pending") {
        CreateRequest original_req;
        original_req.owner_principal = "operator-1";
        original_req.name = "original";
        original_req.source_kind = std::string(source_kind::kEchoQuery);
        original_req.source_payload =
            R"({"sql":"SELECT 1","scope_input_id":")" + pending->id + R"("})";
        original_req.parent_id = pending->id;
        auto original = h.store->create_pending(original_req, "exec-original");
        REQUIRE(original.has_value());
        int status = 0;
        auto j = h.post("/api/v1/result-sets/" + original->id + "/re-eval", "", status);
        CHECK(status == 409);
        CHECK(j["error"]["message"].get<std::string>().find("RESULT_SET_NOT_READY") !=
              std::string::npos);
        CHECK(h.calls.empty());
        std::string next;
        CHECK(h.store->list_by_owner("operator-1", "", 50, next).size() == 2); // parent + original
    }
}

// A name carrying an embedded NUL cannot be stored faithfully, so it is refused BEFORE dispatch:
// nothing is sent to an agent and then reported as failed because the row could not be written.
TEST_CASE("result-set producers: a name with an embedded NUL is refused with 400 before any "
          "dispatch, on both async producers",
          "[pg][result_set][async][security][validation]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);

    SECTION("from-echo-query") {
        nlohmann::json body;
        body["sql"] = "SELECT 1";
        body["name"] = std::string("a\0b", 3);
        int status = 0;
        auto j = h.post("/api/v1/result-sets/from-echo-query", body.dump(), status);
        CHECK(status == 400);
        INFO("dispatches recorded: " << h.calls.size());
        CHECK(h.calls.empty()); // the dispatch mock recorded zero sends
    }

    SECTION("control: a clean name does reach the dispatch mock, so the zero counts are not "
            "vacuous") {
        nlohmann::json body;
        body["sql"] = "SELECT 1";
        body["name"] = "clean-name";
        int status = 0;
        auto j = h.post("/api/v1/result-sets/from-echo-query", body.dump(), status);
        CHECK(status == 202);
        CHECK(h.calls.size() == 1);
    }

    SECTION("from-instruction-result") {
        auto iid = make_instruction(*h.instr);
        nlohmann::json body;
        body["instruction_id"] = iid;
        body["name"] = std::string("a\0b", 3);
        int status = 0;
        auto j = h.post("/api/v1/result-sets/from-instruction-result", body.dump(), status);
        CHECK(status == 400);
        INFO("dispatches recorded: " << h.calls.size());
        CHECK(h.calls.empty()); // the dispatch mock recorded zero sends
    }
}

// The refusal covers every value that is dispatched or persisted, not only the name: the echo sql,
// each instruction parameter key and value, and parent_id. Each refusal answers 400 with the same
// message, dispatches nothing, and writes one result_set.create row with outcome denied and a
// fixed detail that does not echo the input.
TEST_CASE("result-set producers: a NUL in the name, sql, a parameter or parent_id is refused with "
          "400 and one denied audit row, nothing dispatched",
          "[pg][result_set][async][security][validation]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);

    const auto expect_refused = [&h](int status, const nlohmann::json& j,
                                     const std::string& kind) {
        CHECK(status == 400);
        CHECK(j["error"]["message"].get<std::string>() ==
              "RESULT_SET_BAD_REQUEST: name, parameters and parent_id must not contain a "
              "NUL byte");
        CHECK(h.calls.empty()); // the dispatch mock recorded zero sends
        REQUIRE(h.audits.size() == 1);
        CHECK(h.audits[0].action == "result_set.create");
        CHECK(h.audits[0].result == "denied");
        CHECK(h.audits[0].detail == "reason=field_contains_nul source_kind=" + kind);
    };

    SECTION("from-echo-query: a NUL in the name") {
        nlohmann::json body;
        body["sql"] = "SELECT 1";
        body["name"] = std::string("a\0b", 3);
        int status = 0;
        auto j = h.post("/api/v1/result-sets/from-echo-query", body.dump(), status);
        expect_refused(status, j, "echo_query");
    }

    SECTION("from-echo-query: a NUL in sql") {
        nlohmann::json body;
        body["sql"] = std::string("SELECT 1\0--", 11);
        int status = 0;
        auto j = h.post("/api/v1/result-sets/from-echo-query", body.dump(), status);
        expect_refused(status, j, "echo_query");
    }

    SECTION("from-echo-query: a NUL in parent_id") {
        nlohmann::json body;
        body["sql"] = "SELECT 1";
        body["parent_id"] = std::string("rs_a\0b", 6);
        int status = 0;
        auto j = h.post("/api/v1/result-sets/from-echo-query", body.dump(), status);
        expect_refused(status, j, "echo_query");
    }

    SECTION("from-instruction-result: a NUL in a parameter value") {
        auto iid = make_instruction(*h.instr);
        nlohmann::json body;
        body["instruction_id"] = iid;
        body["params"] = {{"path", std::string("/x\0y", 4)}};
        int status = 0;
        auto j = h.post("/api/v1/result-sets/from-instruction-result", body.dump(), status);
        expect_refused(status, j, "instruction_result");
    }

    SECTION("from-instruction-result: a NUL in a parameter key") {
        auto iid = make_instruction(*h.instr);
        nlohmann::json body;
        body["instruction_id"] = iid;
        body["params"] = nlohmann::json::object();
        body["params"][std::string("pa\0th", 5)] = "/x";
        int status = 0;
        auto j = h.post("/api/v1/result-sets/from-instruction-result", body.dump(), status);
        expect_refused(status, j, "instruction_result");
    }

    SECTION("from-instruction-result: a NUL in parent_id") {
        auto iid = make_instruction(*h.instr);
        nlohmann::json body;
        body["instruction_id"] = iid;
        body["parent_id"] = std::string("rs_a\0b", 6);
        int status = 0;
        auto j = h.post("/api/v1/result-sets/from-instruction-result", body.dump(), status);
        expect_refused(status, j, "instruction_result");
    }

    SECTION("control: the same requests without a NUL reach the dispatch mock and write no "
            "denied row") {
        auto iid = make_instruction(*h.instr);
        int status = 0;
        nlohmann::json echo;
        echo["sql"] = "SELECT 1";
        h.post("/api/v1/result-sets/from-echo-query", echo.dump(), status);
        CHECK(status == 202);
        nlohmann::json instr;
        instr["instruction_id"] = iid;
        instr["params"] = {{"path", "/x"}};
        h.post("/api/v1/result-sets/from-instruction-result", instr.dump(), status);
        CHECK(status == 202);
        CHECK(h.calls.size() == 2);
        for (const auto& a : h.audits)
            CHECK(a.result != "denied");
    }
}

// The direct create route refuses a NUL byte in the name, the source kind or parent_id before any
// store call, with the same denied row and wording as the three producers. Nothing is created.
TEST_CASE("POST /api/v1/result-sets: a NUL in the name, source_kind or parent_id is refused with "
          "400 and one denied audit row, nothing created",
          "[pg][result_set][security][validation]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);

    const auto expect_refused = [&h](int status, const nlohmann::json& j, const std::string& kind) {
        CHECK(status == 400);
        REQUIRE(j.contains("error"));
        CHECK(j["error"]["message"].get<std::string>() ==
              "RESULT_SET_BAD_REQUEST: name, source_kind and parent_id must not contain a "
              "NUL byte");
        REQUIRE(h.audits.size() == 1);
        CHECK(h.audits[0].action == "result_set.create");
        CHECK(h.audits[0].result == "denied");
        CHECK(h.audits[0].detail == "reason=field_contains_nul source_kind=" + kind);
        std::string next;
        CHECK(h.store->list_by_owner("operator-1", "", 50, next).empty());
    };

    SECTION("a NUL in the name") {
        nlohmann::json body;
        body["name"] = std::string("a\0b", 3);
        int status = 0;
        auto j = h.post("/api/v1/result-sets", body.dump(), status);
        expect_refused(status, j, "manual_curate");
    }

    SECTION("a NUL in parent_id") {
        nlohmann::json body;
        body["name"] = "child";
        body["source_kind"] = "echo_query";
        body["parent_id"] = std::string("rs_a\0b", 6);
        int status = 0;
        auto j = h.post("/api/v1/result-sets", body.dump(), status);
        expect_refused(status, j, "echo_query");
    }

    SECTION("a NUL in source_kind") {
        nlohmann::json body;
        body["name"] = "x";
        body["source_kind"] = std::string("echo\0query", 10);
        int status = 0;
        auto j = h.post("/api/v1/result-sets", body.dump(), status);
        // The audit detail carries the neutralised kind, never the raw byte.
        CHECK(status == 400);
        REQUIRE(j.contains("error"));
        CHECK(j["error"]["message"].get<std::string>() ==
              "RESULT_SET_BAD_REQUEST: name, source_kind and parent_id must not contain a "
              "NUL byte");
        REQUIRE(h.audits.size() == 1);
        CHECK(h.audits[0].result == "denied");
        CHECK(h.audits[0].detail.find('\0') == std::string::npos);
        CHECK(h.audits[0].detail.rfind("reason=field_contains_nul source_kind=", 0) == 0);
        std::string next;
        CHECK(h.store->list_by_owner("operator-1", "", 50, next).empty());
    }

    SECTION("control: a clean name and parent_id still create the set") {
        auto parent = h.seed_materialized("nul-control-parent", {"a1"});
        h.audits.clear();
        nlohmann::json body;
        body["name"] = "clean";
        body["source_kind"] = "echo_query";
        body["source_payload"] = {{"sql", "SELECT 1"}};
        body["parent_id"] = parent;
        int status = 0;
        auto j = h.post("/api/v1/result-sets", body.dump(), status);
        CHECK(status == 201);
        for (const auto& a : h.audits)
            CHECK(a.result != "denied");
    }
}

// ── (#1162) A refused echo SQL leaves a `result_set.create` / `denied` row ─────────────────────
//
// The three SQL refusals on from-echo-query and re-eval (missing, over the 100 KiB cap, over a raw
// capture table) are audited with a fixed reason token and source_kind; the SQL text is never part
// of the detail. A body that is not JSON still writes no row.

namespace {

// The `result_set.create` / `denied` rows an AsyncHarness has recorded.
std::vector<AsyncHarness::AuditCall> denied_rows(const AsyncHarness& h) {
    std::vector<AsyncHarness::AuditCall> out;
    for (const auto& a : h.audits)
        if (a.action == "result_set.create" && a.result == "denied")
            out.push_back(a);
    return out;
}

// A stored echo_query set whose payload is `payload` verbatim (a shape an earlier release could
// have written, which the create-time checks would now refuse).
std::string seed_echo_payload(AsyncHarness& h, const nlohmann::json& payload) {
    CreateRequest cr;
    cr.owner_principal = "operator-1";
    cr.name = "stored";
    cr.source_kind = std::string(source_kind::kEchoQuery);
    cr.source_payload = payload.dump();
    auto r = h.store->create_materialized(cr, {"dev-1"});
    REQUIRE(r.has_value());
    return r->id;
}

} // namespace

TEST_CASE("from-echo-query: each SQL refusal writes one denied row with its reason and no SQL text",
          "[pg][result_set][async][echo][audit]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    int status = 0;

    SECTION("sql missing") {
        h.post("/api/v1/result-sets/from-echo-query", nlohmann::json::object().dump(), status);
        CHECK(status == 400);
        const auto rows = denied_rows(h);
        REQUIRE(rows.size() == 1);
        CHECK(rows[0].detail == "reason=sql_missing source_kind=echo_query");
    }
    SECTION("sql over 100 KiB") {
        h.post("/api/v1/result-sets/from-echo-query",
               nlohmann::json{{"sql", std::string(100001, 'x')}}.dump(), status);
        CHECK(status == 400);
        const auto rows = denied_rows(h);
        REQUIRE(rows.size() == 1);
        CHECK(rows[0].detail == "reason=sql_too_large source_kind=echo_query");
        CHECK(rows[0].detail.find("xxxx") == std::string::npos);
    }
    SECTION("sql over a raw capture table") {
        h.post("/api/v1/result-sets/from-echo-query",
               nlohmann::json{{"sql", "SELECT pid FROM $Process_Live"}}.dump(), status);
        CHECK(status == 400);
        const auto rows = denied_rows(h);
        REQUIRE(rows.size() == 1);
        CHECK(rows[0].detail == "reason=stale_source source_kind=echo_query");
        CHECK(rows[0].detail.find("Process_Live") == std::string::npos);
    }
    SECTION("a dropped row: the same 400, flagged Sec-Audit-Failed") {
        h.audit_ok = false;
        h.post("/api/v1/result-sets/from-echo-query", nlohmann::json::object().dump(), status);
        CHECK(status == 400);
        CHECK(h.last_sec_audit_failed == "true");
        CHECK(denied_rows(h).size() == 1);
    }
    SECTION("a body that is not JSON still writes no row") {
        h.post("/api/v1/result-sets/from-echo-query", "not json", status);
        CHECK(status == 400);
        CHECK(h.audits.empty());
    }
    CHECK(h.calls.empty()); // nothing is dispatched on any refusal
}

TEST_CASE("re-eval: each SQL refusal on a stored echo_query set writes one denied row",
          "[pg][result_set][async][reeval][echo][audit]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    int status = 0;
    std::string id;
    std::string reason;

    SECTION("no sql stored") {
        id = seed_echo_payload(h, nlohmann::json::object());
        reason = "sql_missing";
    }
    SECTION("sql over 100 KiB stored") {
        id = seed_echo_payload(h, nlohmann::json{{"sql", std::string(100001, 'x')}});
        reason = "sql_too_large";
    }
    SECTION("sql over a raw capture table stored") {
        id = seed_echo_query(h, "SELECT pid FROM $Process_Live");
        reason = "stale_source";
    }
    h.post("/api/v1/result-sets/" + id + "/re-eval", "", status);
    CHECK(status == 400);
    const auto rows = denied_rows(h);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].detail == "reason=" + reason + " source_kind=echo_query");
    CHECK(rows[0].detail.find("xxxx") == std::string::npos);
    CHECK(rows[0].target_id == id); // re-eval names the original set
    CHECK(h.calls.empty());
}

TEST_CASE("re-eval: a dropped denied row keeps the 400 and flags Sec-Audit-Failed",
          "[pg][result_set][async][reeval][echo][audit]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    const auto id = seed_echo_query(h, "SELECT pid FROM $Process_Live");
    h.audit_ok = false;
    int status = 0;
    h.post("/api/v1/result-sets/" + id + "/re-eval", "", status);
    CHECK(status == 400);
    CHECK(h.last_sec_audit_failed == "true");
}

TEST_CASE("instruction-result sets: a stale-source refusal writes one denied row on create and on re-eval",
          "[pg][result_set][async][echo][audit]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    const auto iid = make_echo_sql_instruction(*h.instr, "SELECT 1 FROM $TCP_Live");
    // Refused twice: with the row stored, and with it dropped (the same 400, flagged).
    const auto refused = [&h](const std::string& path, const std::string& body,
                              const std::string& target) {
        for (const bool stored : {true, false}) {
            INFO("audit row stored=" << stored);
            h.audits.clear();
            h.audit_ok = stored;
            int status = 0;
            h.post(path, body, status);
            CHECK(status == 400);
            CHECK(h.last_sec_audit_failed == (stored ? "" : "true"));
            const auto rows = denied_rows(h);
            REQUIRE(rows.size() == 1);
            CHECK(rows[0].detail == "reason=stale_source source_kind=instruction_result");
            CHECK(rows[0].target_id == target);
        }
        CHECK(h.calls.empty());
    };
    SECTION("from-instruction-result: no set exists yet, so the row has no target") {
        refused("/api/v1/result-sets/from-instruction-result",
                nlohmann::json{{"instruction_id", iid}}.dump(), "");
    }
    SECTION("re-eval of a stored instruction_result set names the original") {
        const auto id = seed_instruction_result(h, iid, nlohmann::json::object());
        refused("/api/v1/result-sets/" + id + "/re-eval", "", id);
    }
}

TEST_CASE("a busy quantified fill lets maintenance continue and joins at shutdown",
          "[result_set][async][fill_pass]") {
    std::promise<void> started;
    std::promise<void> release;
    auto released = release.get_future().share();
    std::atomic<int> completed{0};
    int scans = 0;
    const auto fetch = [&] {
        ++scans;
        return std::vector<int>{42};
    };
    const auto fill = [&](const std::vector<int>& page) {
        started.set_value();
        if (released.wait_for(std::chrono::seconds(10)) == std::future_status::ready)
            completed.store(page.at(0));
    };
    {
        ResultSetFillPass pass;
        pass.poll(fetch, fill);
        REQUIRE(started.get_future().wait_for(std::chrono::seconds(5)) == std::future_status::ready);
        pass.poll(fetch, fill);
        CHECK(scans == 1);
        CHECK(completed == 0);
        release.set_value();
    }
    CHECK(completed == 42);
}

// Kills: either REST bulk read not asking the store for the per-device limit (the heavy device is
// judged and joins the set), the response not naming it, the list ignoring the caller's scope, or
// the audit row losing the count. The paged read must keep returning the device.
TEST_CASE("REST inventory evaluate and from-inventory-query leave out a device over the per-device "
          "limit and name it",
          "[pg][result_set][inventory][inventory_bulk_limit]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    InventoryStore inventory{pool};
    REQUIRE(inventory.is_open());
    inventory.upsert("dev-ok", "custom", R"({"field1":"hit"})", 100);
    // Over the byte limit and, alone, over the 8 MiB budget of the whole read.
    {
        auto lease = pool.acquire();
        REQUIRE(lease);
        auto seeded = yuzu::server::pg::exec_params(
            lease.get(),
            "INSERT INTO inventory_store.inventory_data (agent_id, plugin, data_json, "
            "collected_at) VALUES ('dev-heavy', 'blob', repeat('x', 8388609), 900), "
            "('dev-heavy', 'custom', '{\"field1\":\"hit\"}', 900)",
            std::vector<std::string>{});
        REQUIRE(seeded.status() == PGRES_COMMAND_OK);
    }
    const std::string conditions =
        R"("conditions":[{"plugin":"custom","field":"field1","op":"==","value":"hit"}])";
    AsyncHarness h(pool, /*with_dispatch=*/true, &inventory);
    int status = 0;
    const auto matched = [](const nlohmann::json& j) {
        std::vector<std::string> out;
        for (const auto& r : j.at("data"))
            if (r.at("match").get<bool>())
                out.push_back(r.at("agent_id").get<std::string>());
        return out;
    };

    auto evaluated = h.post("/api/v1/inventory/evaluate", "{" + conditions + "}", status);
    REQUIRE(status == 200);
    CHECK(matched(evaluated) == std::vector<std::string>{"dev-ok"});
    CHECK(evaluated["excluded_agents"] == nlohmann::json::array({"dev-heavy"}));
    CHECK(evaluated["excluded_agent_count"] == 1);
    CHECK(evaluated["truncated"] == false);

    auto created = h.post("/api/v1/result-sets/from-inventory-query",
                          R"({"name":"limited",)" + conditions + "}", status);
    REQUIRE(status == 201);
    CHECK(created["data"]["excluded_agents"] == nlohmann::json::array({"dev-heavy"}));
    CHECK(created["data"]["excluded_agent_count"] == 1);
    CHECK(created["data"]["device_count"] == 1);
    std::string next_member;
    CHECK(h.store->members(created["data"]["id"].get<std::string>(), "", 100, next_member) ==
          std::vector<std::string>{"dev-ok"});
    REQUIRE_FALSE(h.audits.empty());
    CHECK(h.audits.back().result == "success");
    CHECK(h.audits.back().detail == "inventory_query excluded_agent_count=1");
    // The stored set counts the device it could not judge, so it is partial.
    CHECK(created["data"]["agents_unanswered"] == 1);
    CHECK(created["data"]["agents_failed"] == 0);
    CHECK(created["data"]["partial"] == true);
    const auto limited_id = created["data"]["id"].get<std::string>();
    const auto owner = created["data"]["owner_principal"].get<std::string>();

    // A scope that needs the set to be complete aborts; a plain reference still resolves.
    {
        yuzu::server::detail::EventBus bus;
        yuzu::MetricsRegistry registry_metrics;
        yuzu::server::detail::AgentRegistry registry(bus, registry_metrics);
        for (const char* id : {"dev-ok", "dev-heavy"}) {
            yuzu::agent::v1::AgentInfo info;
            info.set_agent_id(id);
            (void)registry.register_agent(info);
        }
        const auto evaluate = [&](const std::string& expression) {
            auto parsed = yuzu::scope::parse(expression);
            REQUIRE(parsed.has_value());
            return registry.evaluate_scope(*parsed, nullptr, nullptr, h.store.get(), owner);
        };
        const auto negated = evaluate("NOT from_result_set:" + limited_id);
        REQUIRE_FALSE(negated.has_value());
        CHECK(negated.error().kind == ScopeEvalError::Kind::ResultSetUnusablePermanent);
        const auto plain = evaluate("from_result_set:" + limited_id);
        REQUIRE(plain.has_value());
        CHECK(*plain == std::vector<std::string>{"dev-ok"});
    }

    // The paged read still serves the device (its oversized row is stepped past).
    auto paged = h.post("/api/v1/inventory/query", R"({"agent_id":"dev-heavy"})", status);
    REQUIRE(status == 200);
    auto next = h.post(
        "/api/v1/inventory/query",
        nlohmann::json{{"agent_id", "dev-heavy"}, {"cursor", paged["next_cursor"]}}.dump(), status);
    REQUIRE(status == 200);
    REQUIRE(next["data"].size() == 1);
    CHECK(next["data"][0]["plugin"] == "custom");

    // A caller whose scope does not hold the heavy device is not told about it.
    h.fleet_read_scope_override = std::unordered_set<std::string>{"dev-ok"};
    evaluated = h.post("/api/v1/inventory/evaluate", "{" + conditions + "}", status);
    REQUIRE(status == 200);
    CHECK(matched(evaluated) == std::vector<std::string>{"dev-ok"});
    CHECK(evaluated["excluded_agents"] == nlohmann::json::array());
    CHECK(evaluated["excluded_agent_count"] == 0);
    created = h.post("/api/v1/result-sets/from-inventory-query",
                     R"({"name":"confined",)" + conditions + "}", status);
    REQUIRE(status == 201);
    CHECK(created["data"]["excluded_agents"] == nlohmann::json::array());
    CHECK(created["data"]["excluded_agent_count"] == 0);
    CHECK(created["data"]["agents_unanswered"] == 0);
    CHECK(created["data"]["partial"] == false);

    // With a parent, a device the read left out counts only when the parent holds it. The
    // response and the audit row still report every device the read left out, and the parent's
    // counts still add.
    h.fleet_read_scope_override.reset();
    const auto parent_of = [&](const std::vector<std::string>& ids, std::int64_t unanswered) {
        CreateRequest cr;
        cr.owner_principal = owner;
        cr.source_kind = std::string(source_kind::kManualCurate);
        cr.agents_unanswered = unanswered;
        auto set = h.store->create_materialized(cr, ids);
        REQUIRE(set.has_value());
        return set->id;
    };
    const auto child_of = [&](const std::string& parent_id, const std::string& name) {
        auto j = h.post("/api/v1/result-sets/from-inventory-query",
                        R"({"name":")" + name + R"(","parent_id":")" + parent_id + R"(",)" +
                            conditions + "}",
                        status);
        REQUIRE(status == 201);
        return j["data"];
    };
    const auto outside = child_of(parent_of({"dev-ok"}, 0), "outside");
    CHECK(outside["excluded_agents"] == nlohmann::json::array({"dev-heavy"}));
    CHECK(outside["excluded_agent_count"] == 1);
    CHECK(outside["agents_unanswered"] == 0);
    CHECK(outside["partial"] == false);
    CHECK(h.audits.back().detail == "inventory_query excluded_agent_count=1");
    const auto inside = child_of(parent_of({"dev-ok", "dev-heavy"}, 0), "inside");
    CHECK(inside["agents_unanswered"] == 1);
    CHECK(inside["partial"] == true);
    CHECK(child_of(parent_of({"dev-ok", "dev-heavy"}, 3), "sum")["agents_unanswered"] == 4);
    CHECK(child_of(parent_of({"dev-ok"}, 3), "inherited")["agents_unanswered"] == 3);

    // More than 100 left out: the id list is cut and cannot be intersected, so the full count
    // stands even though the parent holds none of them.
    {
        auto lease = pool.acquire();
        REQUIRE(lease);
        auto seeded = yuzu::server::pg::exec_params(
            lease.get(),
            "INSERT INTO inventory_store.inventory_data (agent_id, plugin, data_json, "
            "collected_at) SELECT 'many-' || a, 'p-' || g, '{}', 100 "
            "FROM generate_series(1, 100) AS a, generate_series(1, 33) AS g",
            std::vector<std::string>{});
        REQUIRE(seeded.status() == PGRES_COMMAND_OK);
    }
    const auto cut = child_of(parent_of({"dev-ok"}, 0), "cut");
    CHECK(cut["excluded_agent_count"] == 101);
    CHECK(cut["agents_unanswered"] == 101);
    CHECK(cut["partial"] == true);
}

// Kills: a producer that materialises a set from version_gte without counting a device whose
// version could not be compared, so the set reads complete and a NOT over it reaches that device.
TEST_CASE("REST from-inventory-query: a device with a non-comparable version makes the set partial "
          "and a NOT over it is refused",
          "[pg][result_set][inventory][version][unjudged]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    InventoryStore inventory{pool};
    REQUIRE(inventory.is_open());
    inventory.upsert("dev-ok", "software", R"({"version":"1.0.0"})", 100);
    inventory.upsert("dev-build", "software", R"({"version":"1.0.0+build5"})", 100);
    inventory.upsert("dev-old", "software", R"({"version":"0.5.0"})", 100);
    AsyncHarness h(pool, /*with_dispatch=*/true, &inventory);
    int status = 0;
    const std::string conditions =
        R"("conditions":[{"plugin":"software","field":"version","op":"version_gte","value":"1.0.0"}])";
    auto created = h.post("/api/v1/result-sets/from-inventory-query",
                          R"({"name":"gte",)" + conditions + "}", status);
    REQUIRE(status == 201);
    CHECK(created["data"]["device_count"] == 1);
    CHECK(created["data"]["agents_unanswered"] == 1);
    CHECK(created["data"]["agents_failed"] == 0);
    CHECK(created["data"]["partial"] == true);
    std::string next_member;
    CHECK(h.store->members(created["data"]["id"].get<std::string>(), "", 100, next_member) ==
          std::vector<std::string>{"dev-ok"});

    yuzu::server::detail::EventBus bus;
    yuzu::MetricsRegistry registry_metrics;
    yuzu::server::detail::AgentRegistry registry(bus, registry_metrics);
    for (const char* id : {"dev-ok", "dev-build", "dev-old"}) {
        yuzu::agent::v1::AgentInfo info;
        info.set_agent_id(id);
        (void)registry.register_agent(info);
    }
    const auto owner = created["data"]["owner_principal"].get<std::string>();
    const auto set_id = created["data"]["id"].get<std::string>();
    auto parsed = yuzu::scope::parse("NOT from_result_set:" + set_id);
    REQUIRE(parsed.has_value());
    const auto negated = registry.evaluate_scope(*parsed, nullptr, nullptr, h.store.get(), owner);
    REQUIRE_FALSE(negated.has_value());
    CHECK(negated.error().kind == ScopeEvalError::Kind::ResultSetUnusablePermanent);
    // Positive control: a plain reference to the same set still resolves.
    auto plain_parsed = yuzu::scope::parse("from_result_set:" + set_id);
    REQUIRE(plain_parsed.has_value());
    const auto plain =
        registry.evaluate_scope(*plain_parsed, nullptr, nullptr, h.store.get(), owner);
    REQUIRE(plain.has_value());
    CHECK(*plain == std::vector<std::string>{"dev-ok"});

    // The read route says the device was not judged.
    auto evaluated = h.post("/api/v1/inventory/evaluate", "{" + conditions + "}", status);
    REQUIRE(status == 200);
    CHECK(evaluated["data"].size() == 1);
    CHECK(evaluated["results_unjudged_by_version"] == 1);

    // With a parent, the device counts only when the parent holds it.
    const auto parent_of = [&](const std::vector<std::string>& ids) {
        CreateRequest cr;
        cr.owner_principal = owner;
        cr.source_kind = std::string(source_kind::kManualCurate);
        auto set = h.store->create_materialized(cr, ids);
        REQUIRE(set.has_value());
        return set->id;
    };
    const auto child_of = [&](const std::string& parent_id, const std::string& name) {
        auto j = h.post("/api/v1/result-sets/from-inventory-query",
                        R"({"name":")" + name + R"(","parent_id":")" + parent_id + R"(",)" +
                            conditions + "}",
                        status);
        REQUIRE(status == 201);
        return j["data"];
    };
    const auto without = child_of(parent_of({"dev-ok", "dev-old"}), "without");
    CHECK(without["agents_unanswered"] == 0);
    CHECK(without["partial"] == false);
    const auto with = child_of(parent_of({"dev-ok", "dev-build"}), "with");
    CHECK(with["agents_unanswered"] == 1);
    CHECK(with["partial"] == true);

    SECTION("parent paging retains both unjudged causes without admitting either device") {
        exec_sql(db.dsn(),
                 "INSERT INTO inventory_store.inventory_data (agent_id, plugin, data_json, collected_at) "
                 "SELECT 'dev-heavy', 'other-' || i, '{}', 100 FROM generate_series(1, " +
                     std::to_string(kBulkReadMaxRowsPerAgent + 1) + ") AS g(i)");
        const auto mixed = child_of(parent_of({"dev-ok", "dev-heavy", "dev-build"}), "mixed");
        CHECK(mixed.at("excluded_agent_count") == 1);
        CHECK(mixed.at("agents_unanswered") == 2);
        CHECK(mixed.at("partial") == true);
        CHECK(h.store->members(mixed.at("id").get<std::string>(), "", 100, next_member) ==
              std::vector<std::string>{"dev-ok"});
        const auto no_matches = child_of(parent_of({"dev-heavy", "dev-build"}), "unjudged");
        CHECK(no_matches.at("device_count") == 0);
        CHECK(no_matches.at("agents_unanswered") == 2);
        CHECK(no_matches.at("partial") == true);
    }

    SECTION("a definitive match on another condition keeps the set complete") {
        auto only = h.post("/api/v1/result-sets/from-inventory-query",
                           R"({"name":"lte",)"
                           R"("conditions":[{"plugin":"software","field":"version","op":"version_lte","value":"0.9.0"},)"
                           R"({"plugin":"software","field":"version","op":"==","value":"1.0.0+build5"}],"combine":"any"})",
                           status);
        REQUIRE(status == 201);
        CHECK(only["data"]["agents_unanswered"] == 0);
        CHECK(only["data"]["partial"] == false);
    }

    SECTION("version_lte also leaves dev-build unjudged; an == set is complete and usable under NOT") {
        auto clean = h.post("/api/v1/result-sets/from-inventory-query",
                            R"({"name":"clean","conditions":[{"plugin":"software","field":"version",)"
                            R"("op":"version_lte","value":"0.9.0"}]})",
                            status);
        // dev-build is non-comparable under version_lte too, so this set is partial as well.
        REQUIRE(status == 201);
        CHECK(clean["data"]["agents_unanswered"] == 1);
        auto exact = h.post("/api/v1/result-sets/from-inventory-query",
                            R"({"name":"exact","conditions":[{"plugin":"software","field":"version",)"
                            R"("op":"==","value":"0.5.0"}]})",
                            status);
        REQUIRE(status == 201);
        CHECK(exact["data"]["agents_unanswered"] == 0);
        CHECK(exact["data"]["partial"] == false);
        std::string exact_next;
        CHECK(h.store->members(exact["data"]["id"].get<std::string>(), "", 100, exact_next) ==
              std::vector<std::string>{"dev-old"});
        auto exact_parsed =
            yuzu::scope::parse("NOT from_result_set:" + exact["data"]["id"].get<std::string>());
        REQUIRE(exact_parsed.has_value());
        CHECK(registry.evaluate_scope(*exact_parsed, nullptr, nullptr, h.store.get(), owner)
                  .has_value());
    }
}

TEST_CASE("from-instruction-result: a malformed secret reference is refused before the execution row, "
          "the result-set row and the dispatch, and the literal is stored nowhere",
          "[pg][result_set][async][security][dispatch_secrets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    h.authorize_row = &kSecretRefRow;
    const auto instruction_id = make_instruction(*h.instr);
    const std::string literal = "Hunter2 Sentinel-LITERAL";
    const nlohmann::json body = {{"instruction_id", instruction_id},
                                 {"name", "s"},
                                 {"params", {{"secret_ref", literal}}}};
    int status = 0;
    yuzu::test::LogCapture cap;
    auto j = h.post("/api/v1/result-sets/from-instruction-result", body.dump(), status);
    cap.stop();
    CHECK(status == 400);
    CHECK(j["error"]["reason"] == "secret_not_configured");
    // Counted and logged like a chokepoint denial; the line never carries the value.
    CHECK(h.metrics.counter("yuzu_server_dispatch_denied_total", {{"reason", "secret_not_configured"}})
              .value() == 1.0);
    CHECK(cap.text().find("dispatch denied: filehash:check reason=secret_not_configured") !=
          std::string::npos);
    CHECK(cap.text().find("Hunter2") == std::string::npos);
    CHECK(cap.text().find("Sentinel-LITERAL") == std::string::npos);
    CHECK(h.authorize_calls == 1);
    CHECK(h.calls.empty());                          // the dispatch closure was never called
    CHECK(h.tracker->query_executions({}).empty());  // no execution row
    CHECK(h.store->count_for_owner("operator-1") == 0); // no result-set row
    CHECK(j.dump().find("Hunter2") == std::string::npos);
    CHECK(j.dump().find("Sentinel-LITERAL") == std::string::npos);
    REQUIRE_FALSE(h.audits.empty());
    for (const auto& a : h.audits) {
        CHECK(a.detail.find("Hunter2") == std::string::npos);
        CHECK(a.detail.find("Sentinel-LITERAL") == std::string::npos);
    }
    CHECK(h.audits.back().result == "denied");
    CHECK(h.audits.back().detail == "reason=secret_not_configured source_kind=instruction_result");
}

TEST_CASE("from-instruction-result: a well-formed secret reference still creates the row before dispatch",
          "[pg][result_set][async][dispatch_secrets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AsyncHarness h(pool);
    h.authorize_row = &kSecretRefRow;
    const auto instruction_id = make_instruction(*h.instr);
    const nlohmann::json body = {{"instruction_id", instruction_id},
                                 {"name", "s"},
                                 {"params", {{"secret_ref", "it_ks"}}}};
    int status = 0;
    (void)h.post("/api/v1/result-sets/from-instruction-result", body.dump(), status);
    CHECK(status == 202);
    CHECK(h.calls.size() == 1);
    CHECK(h.tracker->query_executions({}).size() == 1);
}

TEST_CASE("result-set producers: an unwired dispatch authorizer fails closed and writes nothing",
          "[pg][result_set][async][security][dispatch_secrets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    // One rule for both producers: the dry run is consulted whatever the request carries, so a
    // request with parameters and one with none are refused alike when it is unwired.
    AsyncHarness h(pool, true, nullptr, true, true, true, false, true, /*with_authorize=*/false);
    const auto instruction_id = make_instruction(*h.instr);
    const std::vector<std::pair<std::string, nlohmann::json>> requests = {
        {"/api/v1/result-sets/from-instruction-result",
         {{"instruction_id", instruction_id}, {"name", "s"}}},
        {"/api/v1/result-sets/from-instruction-result",
         {{"instruction_id", instruction_id}, {"name", "s"}, {"params", {{"secret_ref", "it_ks"}}}}},
        {"/api/v1/result-sets/from-echo-query", {{"name", "s"}, {"sql", "SELECT 1"}}},
    };
    for (const auto& [path, body] : requests) {
        CAPTURE(path, body.dump());
        int status = 0;
        (void)h.post(path, body.dump(), status);
        CHECK(status == 500);
    }
    CHECK(h.authorize_calls == 0);
    CHECK(h.calls.empty());
    CHECK(h.tracker->query_executions({}).empty());
    CHECK(h.store->count_for_owner("operator-1") == 0);
}
