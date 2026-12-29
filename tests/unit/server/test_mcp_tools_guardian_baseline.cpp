/// @file test_mcp_tools_guardian_baseline.cpp
/// The Guardian Baseline write MCP twins (mcp_tools_guardian_baseline.cpp):
/// `create_guardian_baseline`, `update_guardian_baseline`, `deploy_guardian_baseline` and
/// `delete_guardian_baseline`.
///
/// The fixture (`Twin`) drives a real `McpServer` through its in-process handler with a `ToolDeps`
/// whose write and read closures forward to the REAL shared operations
/// (guardian::create_baseline / update_baseline / read_baseline_view) over real Postgres Baseline
/// and Guard stores, the way server.cpp wires them. Disclosed fakes: the authentication, the
/// permission gate, the generic audit sink and the session-bound domain audit writer are stubs
/// that record what they were handed (the domain writer can refuse a row by result). It is local
/// on purpose: `McpTestServer` (test_mcp_server.cpp) is TU-private.
///
/// Matrix: registration (security rows, annotations, bounded input schemas, typed output
/// schemas), tier, service-scope and RBAC denial, the gate order, the success paths and their
/// audit rows, every refusal (bounds, unknown fields, unknown rule ids, conflict, not found),
/// the attempted-row refusal, a lost closing row, store faults, a members failure after the
/// row was written, a failed read-back and every unwired closure.

#include "approval_manager.hpp"
#include "baseline_commit_fault.hpp"
#include "baseline_store.hpp"
#include "guaranteed_state_store.hpp"
#include "guardian_baseline_ops.hpp"
#include "mcp_jsonrpc.hpp"
#include "mcp_server.hpp"
#include "mcp_server_testonly.hpp"
#include "mcp_tool_deps.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "test_approval_manager_pg_helper.hpp"
#include "test_json_schema_subset.hpp"

#include "../test_helpers.hpp"
#include "test_approval_manager_pg_helper.hpp"

#include <catch2/catch_test_macros.hpp>
#include <libpq-fe.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

using namespace yuzu::server;
using json = nlohmann::json;
namespace mcp = yuzu::server::mcp;
namespace gops = yuzu::server::guardian;
using yuzu::test::schema_violation;

namespace {

yuzu::test::PgTestTemplate guardianstate_tpl{
    "guardianstate", [](const std::string& dsn) {
        pg::PgPool pool{{.conninfo = dsn, .size = 1}};
        GuaranteedStateStore store{pool};
        if (!store.is_open())
            throw std::runtime_error("guardianstate template: store failed to migrate");
    }};

yuzu::test::PgTestTemplate baselinestore_tpl{
    "baselinestore", [](const std::string& dsn) {
        pg::PgPool pool{{.conninfo = dsn, .size = 1}};
        BaselineStore store{pool};
        if (!store.is_open())
            throw std::runtime_error("baselinestore template: store failed to migrate");
    }};

GuaranteedStateRuleRow make_rule(const std::string& rule_id) {
    GuaranteedStateRuleRow r;
    r.rule_id = rule_id;
    r.name = "Guard " + rule_id;
    r.yaml_source = "apiVersion: yuzu.io/v1alpha1\nkind: GuaranteedStateRule\n";
    r.version = 1;
    r.enabled = true;
    r.enforcement_mode = "enforce";
    r.severity = "high";
    r.os_target = "windows";
    r.created_at = "2026-06-05T12:00:00Z";
    r.updated_at = "2026-06-05T12:00:00Z";
    r.created_by = "alice";
    r.updated_by = "alice";
    return r;
}

constexpr const char* kCreateAction = "guaranteed_state.baseline.create";
constexpr const char* kUpdateAction = "guaranteed_state.baseline.update";
constexpr const char* kDeployAction = "guaranteed_state.baseline.deploy";
constexpr const char* kDeleteAction = "guaranteed_state.baseline.delete";

struct DomainRow {
    std::string action, result, target_type, target_id, detail, principal, role;
    std::string line() const { return action + "|" + result + "|" + target_type + "|" + target_id; }
};

struct Twin {
    // ── real stores ──
    std::optional<yuzu::test::PostgresTestDb> gs_db;
    std::optional<pg::PgPool> gs_pool;
    std::optional<yuzu::test::PostgresTestDb> bl_db;
    std::optional<pg::PgPool> bl_pool;
    std::unique_ptr<GuaranteedStateStore> guards;
    std::unique_ptr<BaselineStore> baselines;
    std::unique_ptr<yuzu::test::ApprovalManagerPg> approvals;
    int mutations{0};

    // ── the seams ──
    std::vector<std::string> perm_calls; // "<securable>:<operation>", in call order
    std::string perm_deny;               // "<securable>:<operation>" the gate refuses
    std::vector<DomainRow> domain;
    std::string domain_fail_result;      // when set, ONLY a row with this result is not stored
    bool domain_audit_throws{false}; // a closing row throws; the attempted row is stored
    std::vector<std::string> legacy_rows; // rows through ToolDeps::audit_fn: a trap, must stay empty
    std::vector<std::string> generic_rows; // action|result
    bool generic_audit_ok{true};
    int session_calls{0};
    bool session_unresolved{false};
    bool read_fails{false}; // the read closure answers a degraded read
    bool read_empty{false}; // the read closure answers "no such Baseline"
    std::function<void()> after_attempt; // runs after the attempted domain row is stored
    // Deploy and delete: the push the closure hands the operation, what it answers, the hook that
    // runs between the approval gate's reads and the operation's own (a change made then reaches
    // the operation but not the gate), and a canned answer that replaces the operation.
    std::vector<std::pair<std::string, bool>> pushes;
    int push_result{3};
    std::function<void()> before_lifecycle;
    std::function<std::optional<gops::BaselineOpResult>()> lifecycle_override;
    int precheck_calls{0};
    int lifecycle_calls{0};
    std::string principal_kind{"human"};
    std::string scope_service_in_session_fn; // set on the handler's own session read only
    std::string username{"tester"};
    std::string tier{"supervised"};
    std::string scope_service;
    bool read_only_mode_{false}; // build_handler keeps ADDRESSES of these two
    bool mcp_disabled_{false};

    mcp::McpServer server;
    mcp::McpServer::HandlerFn handler;

    struct Opts {
        bool wire_write{true};
        bool wire_read{true};
        bool wire_audit{true};   // the session-bound audit writer
        bool wire_session{true}; // the session resolver
        bool wire_lifecycle{true}; // the deploy / delete closure
        bool wire_precheck{true};  // the approval gate's precheck closure
    };

    Twin() : Twin(Opts{}) {}
    explicit Twin(Opts o) {
        if (yuzu::test::pg_admin_dsn_env() == nullptr)
            SKIP("YUZU_TEST_POSTGRES_DSN not set - Postgres test skipped");
        gs_db.emplace(guardianstate_tpl);
        REQUIRE(gs_db->available());
        gs_pool.emplace(pg::PgPool::Options{.conninfo = gs_db->dsn(), .size = 4});
        REQUIRE(gs_pool->valid());
        guards = std::make_unique<GuaranteedStateStore>(*gs_pool);
        REQUIRE(guards->is_open());
        approvals = std::make_unique<yuzu::test::ApprovalManagerPg>();
        bl_db.emplace(baselinestore_tpl);
        REQUIRE(bl_db->available());
        bl_pool.emplace(pg::PgPool::Options{.conninfo = bl_db->dsn(), .size = 4});
        REQUIRE(bl_pool->valid());
        baselines = std::make_unique<BaselineStore>(*bl_pool);
        REQUIRE(baselines->is_open());
        baselines->set_on_baseline_mutation([this] { ++mutations; });

        mcp::ToolDeps td;
        if (o.wire_audit)
            td.audit_as_session_fn =
                [this](const httplib::Request&, const auth::Session& session,
                       const std::string& role, const std::string& action,
                       const std::string& result, const std::string& target_type,
                       const std::string& target_id, const std::string& detail) -> bool {
                domain.push_back({action, result, target_type, target_id, detail, session.username,
                                  role});
                if (domain_audit_throws && result != "attempted")
                    throw std::runtime_error("audit sink blew up");
                if (result == "attempted" && after_attempt)
                    after_attempt();
                return result != domain_fail_result;
            };
        if (o.wire_session)
            td.session_fn = [this](const httplib::Request&) -> std::optional<auth::Session> {
                ++session_calls;
                if (session_unresolved)
                    return std::nullopt;
                auth::Session s;
                s.username = username;
                s.role = auth::Role::admin;
                s.mcp_tier = tier;
                s.token_scope_service = scope_service_in_session_fn;
                return s;
            };
        // The per-row resolving sink the write tools must NOT use for their domain rows.
        td.audit_fn = [this](const httplib::Request&, const std::string& action,
                             const std::string& result, const std::string&, const std::string&,
                             const std::string&) -> bool {
            legacy_rows.push_back(action + "|" + result);
            return true;
        };
        if (o.wire_write)
            td.guardian_baseline_write_fn =
                [this](gops::BaselineWriteMode mode, const std::string& baseline_id,
                       const gops::BaselineWriteInput& input, const std::string& actor,
                       std::function<bool()> attempt) {
                    gops::BaselineOpsDeps ops;
                    ops.baselines = baselines.get();
                    ops.guards = guards.get();
                    ops.actor_fn = [&actor]() -> std::optional<std::string> { return actor; };
                    ops.attempt_fn = std::move(attempt);
                    ops.members_need_precondition = true; // as server.cpp wires it
                    return mode == gops::BaselineWriteMode::Create
                               ? gops::create_baseline(ops, input)
                               : gops::update_baseline(ops, baseline_id, input);
                };
        if (o.wire_read)
            td.guardian_baseline_read_fn =
                [this](const std::string& baseline_id)
                -> std::expected<std::optional<gops::BaselineView>, std::string> {
                if (read_fails)
                    return std::unexpected(std::string("store down"));
                if (read_empty)
                    return std::optional<gops::BaselineView>{};
                gops::BaselineOpsDeps ops;
                ops.baselines = baselines.get();
                ops.guards = guards.get();
                return gops::read_baseline_view(ops, baseline_id);
            };
        if (o.wire_lifecycle)
            td.guardian_baseline_lifecycle_fn =
                [this](gops::BaselineLifecycleAction action, const std::string& baseline_id,
                       const gops::BaselineLifecycleInput& input, const std::string& actor,
                       std::function<bool()> attempt) {
                    ++lifecycle_calls;
                    if (before_lifecycle)
                        before_lifecycle();
                    if (lifecycle_override) {
                        if (auto canned = lifecycle_override())
                            return *canned;
                    }
                    auto ops = lifecycle_ops();
                    ops.actor_fn = [&actor]() -> std::optional<std::string> { return actor; };
                    ops.attempt_fn = std::move(attempt);
                    return action == gops::BaselineLifecycleAction::Deploy
                               ? gops::deploy_baseline(ops, baseline_id, input)
                               : gops::delete_baseline(ops, baseline_id, input);
                };
        if (o.wire_precheck)
            td.guardian_baseline_precheck_fn =
                [this](gops::BaselineLifecycleAction action, const std::string& baseline_id,
                       const gops::BaselineLifecycleInput& input) {
                    ++precheck_calls;
                    return gops::precheck_baseline_lifecycle(lifecycle_ops(), action, baseline_id,
                                                             input);
                };
        server.set_tool_deps(std::move(td));

        auto auth_fn = [this](const httplib::Request&,
                              httplib::Response&) -> std::optional<auth::Session> {
            auth::Session s;
            s.username = username;
            s.role = auth::Role::admin;
            s.mcp_tier = tier;
            s.token_scope_service = scope_service;
            s.principal_kind = principal_kind;
            return s;
        };
        auto perm_fn = [this](const httplib::Request&, httplib::Response& res,
                              const std::string& securable, const std::string& operation) {
            const std::string key = securable + ":" + operation;
            perm_calls.push_back(key);
            if (!perm_deny.empty() && key == perm_deny) {
                res.status = 403;
                res.set_content(R"({"error":"forbidden"})", "application/json");
                return false;
            }
            return true;
        };
        auto generic_audit = [this](const httplib::Request&, const std::string& a,
                                    const std::string& r, const std::string&, const std::string&,
                                    const std::string&) {
            generic_rows.push_back(a + "|" + r);
            return generic_audit_ok;
        };
        auto agents_fn = []() { return json::array(); };
        handler = server.build_handler(
            std::move(auth_fn), std::move(perm_fn), std::move(generic_audit), std::move(agents_fn),
            /*rbac_store=*/nullptr, /*instruction_store=*/nullptr, /*execution_tracker=*/nullptr,
            /*response_store=*/nullptr, /*audit_store=*/nullptr, /*tag_store=*/nullptr,
            /*inventory_store=*/nullptr, /*policy_store=*/nullptr, /*mgmt_store=*/nullptr,
            /*approval_manager=*/approvals->get(), /*schedule_engine=*/nullptr, read_only_mode_,
            mcp_disabled_);
    }

    /// The shared operations' deps over the real stores, as server.cpp wires them for a deploy or
    /// a delete (the push is a recording fake).
    gops::BaselineOpsDeps lifecycle_ops() {
        gops::BaselineOpsDeps ops;
        ops.baselines = baselines.get();
        ops.guards = guards.get();
        ops.push_fn = [this](const std::string& scope, bool full_sync) {
            pushes.emplace_back(scope, full_sync);
            return push_result;
        };
        return ops;
    }

    /// A Guard an agent can arm (a recognised spark and assertion that fit together) in `mode`.
    void seed_armable_guard(const std::string& id, const std::string& mode = "enforce",
                            bool enabled = true) {
        auto rule = make_rule(id);
        rule.enforcement_mode = mode;
        rule.enabled = enabled;
        rule.spec_json =
            R"({"spark":{"type":"registry-change","params":{"hive":"HKLM"}},)"
            R"("assertion":{"type":"registry-value-equals","params":{"value_name":"Start",)"
            R"("expected":"4"}},"remediation":{"type":"alert-only"}})";
        REQUIRE(guards->create_rule(rule));
    }

    void set_mode(const std::string& id, const std::string& mode) {
        auto read = guards->get_rule(id);
        REQUIRE((read.has_value() && read->has_value()));
        auto row = **read;
        row.enforcement_mode = mode;
        REQUIRE(guards->update_rule(row));
    }

    /// Deploy through the shared operation (no audit rows, no MCP) and reset the counters.
    void deploy_directly(const std::string& id) {
        auto ops = lifecycle_ops();
        ops.actor_fn = []() -> std::optional<std::string> { return std::string("seed"); };
        gops::BaselineLifecycleInput in;
        in.acknowledge_empty_rule_set = true;
        REQUIRE(gops::deploy_baseline(ops, id, in).status == gops::BaselineOpStatus::Ok);
        pushes.clear();
        mutations = 0;
    }

    [[nodiscard]] std::optional<Approval> ticket_of(const std::string& id) const {
        REQUIRE(approvals != nullptr);
        const auto got = (*approvals)->get_checked(id);
        REQUIRE(got.has_value());
        return *got;
    }

    [[nodiscard]] std::size_t pending_tickets() const {
        REQUIRE(approvals != nullptr);
        const auto count = (*approvals)->pending_count_checked();
        REQUIRE(count.has_value());
        return static_cast<std::size_t>(*count);
    }

    std::unique_ptr<httplib::Response> post(const std::string& body) {
        httplib::Request req;
        req.method = "POST";
        req.path = "/mcp/v1/";
        req.body = body;
        req.set_header("Content-Type", "application/json");
        auto res = std::make_unique<httplib::Response>();
        res->status = 200;
        handler(req, *res);
        return res;
    }

    /// Both write tools are ticketed at the supervised tier: a first call that answers
    /// approval_required is approved by another principal and repeated with its id. Answers the
    /// response of the call that decided the outcome. The mint's own generic row is dropped, so a
    /// test reads the rows of the call that ran.
    std::unique_ptr<httplib::Response> post_ticketed(const std::string& tool,
                                                     const json& arguments) {
        const auto request = [&tool](const json& a) {
            return json{{"jsonrpc", "2.0"},
                        {"method", "tools/call"},
                        {"id", 7},
                        {"params", {{"name", tool}, {"arguments", a}}}}
                .dump();
        };
        const bool generic_ok = generic_audit_ok;
        generic_audit_ok = true; // the mint must persist its row; a test drops the recall's
        auto res = post(request(arguments));
        generic_audit_ok = generic_ok;
        REQUIRE(res);
        const json first = json::parse(res->body, nullptr, /*allow_exceptions=*/false);
        if (!first.is_object() || !first.contains("error") ||
            first["error"].value("code", 0) != mcp::kApprovalRequired)
            return res;
        const std::string id = first["error"]["data"]["approval_id"].get<std::string>();
        REQUIRE((*approvals)->approve(id, "reviewer-bob", ""));
        std::erase_if(generic_rows,
                      [](const std::string& row) { return row.ends_with("|pending"); });
        json again = arguments;
        again["approval_id"] = id;
        return post(request(again));
    }

    json call(const std::string& tool, const json& arguments = json::object()) {
        return json::parse(post_ticketed(tool, arguments)->body);
    }

    /// One raw call with no ticket handling: the lifecycle tests assert on the first answer
    /// (approval_required, a refusal) and drive approval themselves.
    json call_once(const std::string& tool, const json& arguments = json::object()) {
        json params = {{"name", tool}, {"arguments", arguments}};
        auto res = post(json{{"jsonrpc", "2.0"}, {"method", "tools/call"}, {"id", 7}, {"params", params}}
                            .dump());
        REQUIRE(res);
        return json::parse(res->body);
    }

    json tool_listing(const std::string& tool) {
        auto res = post(R"({"jsonrpc":"2.0","method":"tools/list","id":1})");
        REQUIRE(res);
        const json listed = json::parse(res->body); // named: a range-for over a temporary dangles
        for (const auto& t : listed["result"]["tools"])
            if (t["name"] == tool)
                return t;
        FAIL("tool not served: " << tool);
        return json::object();
    }

    json output_schema(const std::string& tool) { return tool_listing(tool)["outputSchema"]; }

    void seed_guard(const std::string& id) { REQUIRE(guards->create_rule(make_rule(id))); }

    /// The version token a read of the Baseline hands out now (its updated_at, as digits).
    std::string token_of(const std::string& id) {
        auto b = baselines->get_baseline(id);
        REQUIRE(b.has_value());
        return std::to_string(b->updated_at);
    }

    /// Create a Baseline through the shared operation (no audit rows) and return its id.
    std::string seed_baseline(const std::string& name,
                              std::vector<std::string> members = {}) {
        gops::BaselineOpsDeps ops;
        ops.baselines = baselines.get();
        ops.guards = guards.get();
        ops.actor_fn = []() -> std::optional<std::string> { return std::string("seed"); };
        gops::BaselineWriteInput in;
        in.name = name;
        in.member_rule_ids = std::move(members);
        const auto r = gops::create_baseline(ops, in);
        REQUIRE(r.status == gops::BaselineOpStatus::Ok);
        mutations = 0;
        return r.baseline_id;
    }

    void clear_audit() {
        perm_calls.clear();
        domain.clear();
        legacy_rows.clear();
        generic_rows.clear();
    }

    std::size_t baseline_count() const { return baselines->list_baselines().size(); }

    void db_exec(const std::string& sql) {
        pg::PgConn conn{PQconnectdb(bl_db->dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        pg::PgResult r{PQexec(conn.get(), sql.c_str())};
        REQUIRE(r.ok());
    }
    void refuse_baseline_inserts() {
        db_exec("CREATE FUNCTION baseline_store.yuzu_test_refuse() RETURNS trigger "
                "LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'yuzu_test_refused'; END $$");
        db_exec("CREATE TRIGGER yuzu_test_refuse_trg BEFORE INSERT ON baseline_store.baselines "
                "FOR EACH ROW EXECUTE FUNCTION baseline_store.yuzu_test_refuse()");
    }
    void drop_member_table() { db_exec("DROP TABLE baseline_store.baseline_rules"); }
    /// Remove the Guard store's generation row, so no later bump finds a row to raise.
    void remove_generation_row() {
        pg::PgConn conn{PQconnectdb(gs_db->dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        pg::PgResult r{PQexec(conn.get(),
                              "DELETE FROM guaranteed_state_store.guardian_meta WHERE key = "
                              "'policy_generation'")};
        REQUIRE(r.ok());
    }

    /// Every domain row of this request was stamped from the one session it resolved, and none
    /// went through the per-row resolving sink.
    void check_rows_stamped_as_session() const {
        CHECK_FALSE(domain.empty());
        for (const auto& r : domain) {
            CHECK(r.principal == username);
            CHECK(r.role == "admin");
            CHECK(r.target_type == "GuaranteedState");
        }
        CHECK(legacy_rows.empty());
    }
};

int count_rows(const std::vector<std::string>& rows, const std::string& row) {
    return static_cast<int>(std::count(rows.begin(), rows.end(), row));
}

/// A handler-level refusal is the A4 envelope (agentic-first principle A5): a fresh correlation
/// id, the remediation text, a null retry hint (resending fails identically) and `audit_persisted`
/// named only when the row recording the refusal was not stored.
void check_a4_refusal(const json& r, std::string_view message_has,
                      bool audit_persisted = true) {
    REQUIRE(r.contains("error"));
    CHECK(r["error"]["code"] == mcp::kInvalidParams);
    CHECK(r["error"]["message"].get<std::string>().find(message_has) != std::string::npos);
    const json& d = r["error"]["data"];
    REQUIRE(d.contains("correlation_id"));
    CHECK_FALSE(d["correlation_id"].get<std::string>().empty());
    CHECK(d["retry_after_ms"].is_null());
    if (audit_persisted)
        CHECK_FALSE(d.contains("audit_persisted"));
    else
        CHECK(d["audit_persisted"] == false);
}

/// A transient answer is -32603 with the store-fault retry hint (5000 ms).
void check_retryable(const json& r, std::string_view message_has) {
    REQUIRE(r.contains("error"));
    CHECK(r["error"]["code"] == mcp::kInternalError);
    CHECK(r["error"]["message"].get<std::string>().find(message_has) != std::string::npos);
    CHECK(r["error"]["data"]["retry_after_ms"] == mcp::kMcpStoreFaultRetryMs);
}

/// An internal error that offers no retry: repeating the call as sent is not the way forward, and
/// `remediation_has` names what is.
void check_internal_no_retry(const json& r, std::string_view message_has,
                             std::string_view remediation_has) {
    REQUIRE(r.contains("error"));
    CHECK(r["error"]["code"] == mcp::kInternalError);
    CHECK(r["error"]["message"].get<std::string>().find(message_has) != std::string::npos);
    CHECK(r["error"]["data"]["retry_after_ms"].is_null());
    CHECK(r["error"]["data"]["remediation"].get<std::string>().find(remediation_has) !=
          std::string::npos);
}

} // namespace

// ───────────────────────── registration ─────────────────────────────────────────

TEST_CASE("guardian baseline mcp: both tools are served with their security rows, annotations, "
          "bounded input schemas and typed output schemas",
          "[mcp][guardian_baseline_mcp][registry_seam]") {
    Twin t;
    const auto sec = mcp::tool_security_rows_for_test();
    const auto writes = mcp::write_tool_names_for_test();
    struct Row {
        const char* name;
        bool destructive;
        bool idempotent;
    };
    const Row rows[] = {{"create_guardian_baseline", false, false},
                        {"update_guardian_baseline", true, false}};
    for (const auto& r : rows) {
        INFO(r.name);
        const auto it =
            std::find_if(sec.begin(), sec.end(), [&](const auto& s) { return s.name == r.name; });
        REQUIRE(it != sec.end());
        CHECK(it->securable == "GuaranteedState");
        CHECK(it->operation == "Write");
        CHECK(it->service_scope == mcp::ServiceScopeClassForTest::kDenied);
        CHECK(std::count(writes.begin(), writes.end(), std::string(r.name)) == 1);
        const json tool = t.tool_listing(r.name);
        CHECK(tool["annotations"]["readOnlyHint"] == false);
        CHECK(tool["annotations"]["destructiveHint"] == r.destructive);
        CHECK(tool["annotations"]["idempotentHint"] == r.idempotent);
        // The input schema is bounded and strict.
        const json& in = tool["inputSchema"];
        CHECK(in["additionalProperties"] == false);
        CHECK(in["properties"]["name"]["maxLength"] == 200);
        CHECK(in["properties"]["description"]["maxLength"] == 2048);
        CHECK(in["properties"]["member_rule_ids"]["maxItems"] == 500);
        CHECK(in["properties"]["member_rule_ids"]["items"]["pattern"] == "^[A-Za-z0-9._-]{1,256}$");
        CHECK(in["properties"]["member_rule_ids"]["items"]["maxLength"] == 256);
        // The output schema is the typed view, never the free-form placeholder.
        const json& out = tool["outputSchema"];
        for (const char* key : {"baseline_id", "name", "description", "lifecycle", "updated_at",
                                "member_rule_ids",
                                "members_changed_since_deploy", "redeploy_required",
                                "audit_persisted"})
            CHECK(out["properties"].contains(key));
        CHECK(out["required"].size() == 8);
    }
    const json create = t.tool_listing("create_guardian_baseline");
    CHECK(create["inputSchema"]["required"] == json::array({"name"}));
    const json update = t.tool_listing("update_guardian_baseline");
    CHECK(update["inputSchema"]["required"] == json::array({"baseline_id"}));
    CHECK(update["inputSchema"]["properties"]["baseline_id"]["pattern"] == "^[0-9a-f]{12}$");
    // The descriptions carry the decision-grade facts an agentic worker needs.
    const std::string cdesc = create["description"];
    CHECK(cdesc.find("changes nothing on any device") != std::string::npos);
    CHECK(cdesc.find("NOT idempotent") != std::string::npos);
    CHECK(cdesc.find("retry_after_ms") != std::string::npos);
    CHECK(cdesc.find("denied outright to a service-scoped API token") != std::string::npos);
    const std::string udesc = update["description"];
    CHECK(udesc.find("never changes what agents enforce") != std::string::npos);
    CHECK(udesc.find("ABSENT member_rule_ids leaves the members") != std::string::npos);
    CHECK(udesc.find("PRESENT one replaces the whole member set") != std::string::npos);
    CHECK(udesc.find("redeploy_required") != std::string::npos);
    // The hint and the prose agree: a successful write advances the version token.
    CHECK(udesc.find("NOT idempotent") != std::string::npos);
    CHECK(udesc.find("advances updated_at") != std::string::npos);
}

// ───────────────────────── create ─────────────────────────────────────────────────

TEST_CASE("create_guardian_baseline: a supervised token creates a draft, audits attempted then "
          "success before the generic row, and answers the Baseline as stored",
          "[mcp][guardian_baseline_mcp]") {
    Twin t;
    t.seed_guard("r1");
    t.seed_guard("r2");
    const json r = t.call("create_guardian_baseline",
                          {{"name", "Core"},
                           {"description", "core guards"},
                           {"member_rule_ids", json::array({"r2", "r1", "r1"})}});
    REQUIRE_FALSE(r.contains("error"));
    const json& sc = r["result"]["structuredContent"];
    CHECK(schema_violation(t.output_schema("create_guardian_baseline"), sc) == "");
    CHECK(sc["name"] == "Core");
    CHECK(sc["description"] == "core guards");
    CHECK(sc["lifecycle"] == "draft");
    CHECK(sc["member_rule_ids"] == json::array({"r1", "r2"}));
    CHECK(sc["members_changed_since_deploy"] == false);
    CHECK(sc["redeploy_required"] == false);
    CHECK_FALSE(sc.contains("audit_persisted"));
    const std::string id = sc["baseline_id"];
    CHECK(id.size() == 12);
    // What was stored.
    const auto row = t.baselines->get_baseline(id);
    REQUIRE(row.has_value());
    CHECK(row->name == "Core");
    CHECK(row->lifecycle == "draft");
    CHECK(row->created_by == "tester");
    CHECK(t.baselines->get_members(id) == std::vector<std::string>{"r1", "r2"});
    CHECK(t.baseline_count() == 1);
    // Audit: attempted (before the change, no target yet) then success naming the new id.
    REQUIRE(t.domain.size() == 2);
    CHECK(t.domain[0].line() == std::string(kCreateAction) + "|attempted|GuaranteedState|");
    CHECK(t.domain[0].detail == "name=Core description_bytes=11 members=3");
    CHECK(t.domain[1].line() == std::string(kCreateAction) + "|success|GuaranteedState|" + id);
    // Two distinct ids are stored: the repeated one counts once.
    CHECK(t.domain[1].detail.starts_with("name=Core members=2 members_sha256="));
    t.check_rows_stamped_as_session();
    CHECK(count_rows(t.generic_rows, "mcp.create_guardian_baseline|success") == 1);
    // Three session resolutions: the handler's service-scope check, the one the audit writer
    // binds to and the re-check after the attempted row; the gate pair is tier (central) then the
    // handler's loud RBAC check.
    CHECK(t.session_calls == 3);
    CHECK(count_rows(t.perm_calls, "GuaranteedState:Write") >= 1);
    // A draft create enforces nothing and fires no reconcile hook.
    CHECK(t.mutations == 0);
}

TEST_CASE("create_guardian_baseline: name only creates an empty draft; the same name again is a "
          "conflict that names no store text",
          "[mcp][guardian_baseline_mcp]") {
    Twin t;
    const json first = t.call("create_guardian_baseline", {{"name", "Solo"}});
    REQUIRE_FALSE(first.contains("error"));
    CHECK(first["result"]["structuredContent"]["member_rule_ids"] == json::array());
    CHECK(first["result"]["structuredContent"]["description"] == "");
    t.clear_audit();
    const json second = t.call("create_guardian_baseline", {{"name", "Solo"}});
    check_a4_refusal(second, "already exists");
    CHECK(t.baseline_count() == 1);
    REQUIRE(t.domain.size() == 2);
    CHECK(t.domain[0].line() == std::string(kCreateAction) + "|attempted|GuaranteedState|");
    CHECK(t.domain[1].line() == std::string(kCreateAction) + "|failure|GuaranteedState|");
    CHECK(t.domain[1].detail == "name conflict");
    CHECK(count_rows(t.generic_rows, "mcp.create_guardian_baseline|failure") == 1);
}

TEST_CASE("create_guardian_baseline: unknown rule ids are refused together and listed, before "
          "any attempted row",
          "[mcp][guardian_baseline_mcp]") {
    Twin t;
    t.seed_guard("r1");
    const json r = t.call("create_guardian_baseline",
                          {{"name", "X"}, {"member_rule_ids", json::array({"r1", "nope", "gone"})}});
    check_a4_refusal(r, "nope");
    CHECK(r["error"]["message"].get<std::string>().find("gone") != std::string::npos);
    CHECK(r["error"]["data"]["remediation"].get<std::string>().find("create_guardian_rule") !=
          std::string::npos);
    CHECK(t.baseline_count() == 0);
    // The existence check runs before the attempted row, so only the closing row exists.
    REQUIRE(t.domain.size() == 1);
    CHECK(t.domain[0].line() == std::string(kCreateAction) + "|denied|GuaranteedState|");
    CHECK(t.domain[0].detail == "unknown rule ids count=2");
    CHECK(count_rows(t.generic_rows, "mcp.create_guardian_baseline|denied") == 1);
}

TEST_CASE("create_guardian_baseline: every bound and every unknown field is refused with -32602, "
          "stores nothing and writes one denied row",
          "[mcp][guardian_baseline_mcp]") {
    Twin t;
    struct Case {
        const char* what;
        json args;
        const char* message_has; // the specific text the refusal carries
    };
    const std::string long_name(201, 'n');
    const std::string long_description(2049, 'd');
    json too_many = json::array();
    for (int i = 0; i < 501; ++i)
        too_many.push_back("r" + std::to_string(i));
    const std::vector<Case> cases = {
        {"no name", json::object(), "input schema"},
        {"empty name", {{"name", ""}}, "input schema"},
        {"name not a string", {{"name", 5}}, "input schema"},
        {"name 201 bytes", {{"name", long_name}}, "input schema"},
        {"name with a tab", {{"name", std::string("a\tb")}}, "control characters"},
        {"name with a line feed", {{"name", std::string("a\nb")}}, "control characters"},
        {"name with a NUL", {{"name", std::string("a\0b", 3)}}, "control characters"},
        {"name with DEL", {{"name", std::string("a\x7f" "b")}}, "control characters"},
        {"name of one space", {{"name", " "}}, "name must not be blank"},
        {"name of only spaces", {{"name", "     "}}, "name must not be blank"},
        {"description 2049 bytes", {{"name", "ok"}, {"description", long_description}},
         "input schema"},
        {"description not a string", {{"name", "ok"}, {"description", 7}},
         "input schema"},
        {"501 members", {{"name", "ok"}, {"member_rule_ids", too_many}},
         "input schema"},
        {"members not an array", {{"name", "ok"}, {"member_rule_ids", "r1"}},
         "input schema"},
        {"member id with a bad character",
         {{"name", "ok"}, {"member_rule_ids", json::array({"a b"})}}, "input schema"},
        {"member id empty", {{"name", "ok"}, {"member_rule_ids", json::array({""})}},
         "input schema"},
        {"member id 257 bytes",
         {{"name", "ok"}, {"member_rule_ids", json::array({std::string(257, 'a')})}},
         "input schema"},
        {"member id not a string", {{"name", "ok"}, {"member_rule_ids", json::array({1})}},
         "input schema"},
        {"unknown field", {{"name", "ok"}, {"bogus", 1}}, "input schema"},
        {"baseline_id is an update field", {{"name", "ok"}, {"baseline_id", "0123456789ab"}},
         "input schema"},
    };
    for (const auto& c : cases) {
        INFO(c.what);
        t.clear_audit();
        const json r = t.call("create_guardian_baseline", c.args);
        check_a4_refusal(r, c.message_has);
        CHECK(t.baseline_count() == 0);
        // A shape the input schema refuses never reaches the handler, so it has no domain row.
        if (std::string_view(c.message_has) == "input schema") {
            CHECK(t.domain.empty());
        } else {
            REQUIRE(t.domain.size() == 1);
            CHECK(t.domain[0].line() == std::string(kCreateAction) + "|denied|GuaranteedState|");
            CHECK(t.domain[0].detail == "invalid request body");
        }
        CHECK(count_rows(t.generic_rows, "mcp.create_guardian_baseline|denied") == 1);
    }
    // The bounds are inclusive: a 200-byte name and a 2048-byte description are accepted.
    t.clear_audit();
    const json ok = t.call("create_guardian_baseline",
                           {{"name", std::string(200, 'n')},
                            {"description", std::string(2048, 'd')}});
    REQUIRE_FALSE(ok.contains("error"));
    CHECK(t.baseline_count() == 1);
}

// ───────────────────────── update ─────────────────────────────────────────────────

TEST_CASE("update_guardian_baseline: a rename keeps the members, a present list replaces them, an "
          "empty list clears them",
          "[mcp][guardian_baseline_mcp]") {
    Twin t;
    for (const char* id : {"r1", "r2", "r3"})
        t.seed_guard(id);
    const std::string id = t.seed_baseline("Old", {"r1", "r2"});

    SECTION("absent member_rule_ids keeps the members; description and updated_by change") {
        const json r = t.call("update_guardian_baseline",
                              {{"baseline_id", id}, {"name", "New"}, {"description", "d"}});
        REQUIRE_FALSE(r.contains("error"));
        const json& sc = r["result"]["structuredContent"];
        CHECK(schema_violation(t.output_schema("update_guardian_baseline"), sc) == "");
        CHECK(sc["baseline_id"] == id);
        CHECK(sc["name"] == "New");
        CHECK(sc["description"] == "d");
        CHECK(sc["member_rule_ids"] == json::array({"r1", "r2"}));
        CHECK(sc["redeploy_required"] == false);
        const auto row = t.baselines->get_baseline(id);
        REQUIRE(row.has_value());
        CHECK(row->name == "New");
        CHECK(row->updated_by == "tester");
        CHECK(row->created_by == "seed");
        REQUIRE(t.domain.size() == 2);
        CHECK(t.domain[0].line() == std::string(kUpdateAction) + "|attempted|GuaranteedState|" + id);
        CHECK(t.domain[0].detail == "name=New description_bytes=1");
        CHECK(t.domain[1].line() == std::string(kUpdateAction) + "|success|GuaranteedState|" + id);
        CHECK(t.domain[1].detail == "name=New members=unchanged prev_name=Old deployed=false");
        t.check_rows_stamped_as_session();
        CHECK(count_rows(t.generic_rows, "mcp.update_guardian_baseline|success") == 1);
    }
    SECTION("a present list replaces the whole member set") {
        const json r = t.call("update_guardian_baseline", {{"baseline_id", id},
                                                           {"member_rule_ids", json::array({"r3"})},
                                                           {"if_match", t.token_of(id)}});
        REQUIRE_FALSE(r.contains("error"));
        CHECK(r["result"]["structuredContent"]["member_rule_ids"] == json::array({"r3"}));
        CHECK(r["result"]["structuredContent"]["name"] == "Old"); // an absent name is kept
        CHECK(t.baselines->get_members(id) == std::vector<std::string>{"r3"});
    }
    SECTION("an empty list clears the members") {
        const json r = t.call("update_guardian_baseline", {{"baseline_id", id},
                                                           {"member_rule_ids", json::array()},
                                                           {"if_match", t.token_of(id)}});
        REQUIRE_FALSE(r.contains("error"));
        CHECK(r["result"]["structuredContent"]["member_rule_ids"] == json::array());
        CHECK(t.baselines->get_members(id).empty());
    }
    SECTION("the same update twice stores the same Baseline") {
        const json args = {{"baseline_id", id}, {"name", "Same"}};
        const json a = t.call("update_guardian_baseline", args);
        const json b = t.call("update_guardian_baseline", args);
        REQUIRE_FALSE(a.contains("error"));
        REQUIRE_FALSE(b.contains("error"));
        // The version token moves on every write, so the two answers differ in it alone.
        json first = a["result"]["structuredContent"];
        json second = b["result"]["structuredContent"];
        CHECK(second["updated_at"].get<std::int64_t>() > first["updated_at"].get<std::int64_t>());
        first.erase("updated_at");
        second.erase("updated_at");
        CHECK(first == second);
    }
}

TEST_CASE("update_guardian_baseline: a deployed Baseline keeps its snapshot and stays deployed; "
          "changed members report redeploy_required",
          "[mcp][guardian_baseline_mcp]") {
    Twin t;
    t.seed_guard("r1");
    t.seed_guard("r2");
    const std::string id = t.seed_baseline("Live", {"r1"});
    REQUIRE(t.baselines->mark_deployed(id, R"(["r1"])", "deployer"));
    t.mutations = 0;
    const json r =
        t.call("update_guardian_baseline", {{"baseline_id", id},
                                            {"member_rule_ids", json::array({"r1", "r2"})},
                                            {"if_match", t.token_of(id)}});
    REQUIRE_FALSE(r.contains("error"));
    const json& sc = r["result"]["structuredContent"];
    CHECK(sc["lifecycle"] == "deployed");
    CHECK(sc["members_changed_since_deploy"] == true);
    CHECK(sc["redeploy_required"] == true);
    const auto row = t.baselines->get_baseline(id);
    REQUIRE(row.has_value());
    CHECK(row->lifecycle == "deployed");
    CHECK(row->deployed_snapshot == R"(["r1"])");
    CHECK(row->deployed_by == "deployer");
    CHECK(t.domain.back().detail.starts_with("name=Live members=2 members_sha256="));
    CHECK(t.domain.back().detail.ends_with(" prev_name=Live deployed=true"));
}

TEST_CASE("update_guardian_baseline: an unknown id, a malformed id, nothing to update and a "
          "conflicting name are -32602 and change nothing",
          "[mcp][guardian_baseline_mcp]") {
    Twin t;
    t.seed_guard("r1");
    const std::string id = t.seed_baseline("A");
    const std::string other = t.seed_baseline("B");
    (void)other;

    SECTION("an unknown well-formed id: not found, attempted never written") {
        const json r = t.call("update_guardian_baseline",
                              {{"baseline_id", "ffffffffffff"}, {"name", "Z"}});
        check_a4_refusal(r, "baseline not found");
        REQUIRE(t.domain.size() == 1);
        CHECK(t.domain[0].line() ==
              std::string(kUpdateAction) + "|denied|GuaranteedState|ffffffffffff");
        CHECK(t.domain[0].detail == "no such baseline");
        CHECK(count_rows(t.generic_rows, "mcp.update_guardian_baseline|denied") == 1);
    }
    SECTION("a malformed or missing id writes no domain row") {
        for (const json& bad : {json("ABCDEF012345"), json("0123"), json("0123456789abc"),
                                json(12), json(nullptr)}) {
            INFO(bad.dump());
            t.clear_audit();
            const json r = t.call("update_guardian_baseline", {{"baseline_id", bad}, {"name", "Z"}});
            check_a4_refusal(r, "baseline_id");
            CHECK(t.domain.empty());
            CHECK(count_rows(t.generic_rows, "mcp.update_guardian_baseline|denied") == 1);
        }
        t.clear_audit();
        const json missing = t.call("update_guardian_baseline", {{"name", "Z"}});
        check_a4_refusal(missing, "baseline_id");
        CHECK(t.domain.empty());
    }
    SECTION("nothing to update is refused by the handler with a denied row") {
        t.clear_audit();
        const json r = t.call("update_guardian_baseline", {{"baseline_id", id}});
        check_a4_refusal(r, "at least one");
        REQUIRE(t.domain.size() == 1);
        CHECK(t.domain[0].line() == std::string(kUpdateAction) + "|denied|GuaranteedState|" + id);
        CHECK(t.domain[0].detail == "invalid request body");
        CHECK(t.baselines->get_baseline(id)->name == "A");
    }
    SECTION("unknown fields and over-long names are refused by the input schema, before a ticket") {
        for (const json& args :
             {json{{"baseline_id", id}, {"name", "Z"}, {"bogus", true}},
              json{{"baseline_id", id}, {"name", std::string(201, 'n')}}}) {
            INFO(args.dump());
            t.clear_audit();
            // One plain post, no ticket handling: a minted ticket would answer approval_required.
            const json r = json::parse(
                t.post(json{{"jsonrpc", "2.0"},
                            {"method", "tools/call"},
                            {"id", 7},
                            {"params", {{"name", "update_guardian_baseline"}, {"arguments", args}}}}
                           .dump())
                    ->body);
            CHECK(r["error"]["code"] == mcp::kInvalidParams);
            check_a4_refusal(r, "input schema");
            CHECK(t.domain.empty());
            CHECK(count_rows(t.generic_rows, "mcp.update_guardian_baseline|denied") == 1);
        }
        CHECK((*t.approvals)->pending_count() == 0);
        CHECK(t.baselines->get_baseline(id)->name == "A");
    }
    SECTION("a name another Baseline uses is a conflict; the Baseline is unchanged") {
        const json r = t.call("update_guardian_baseline", {{"baseline_id", id}, {"name", "B"}});
        check_a4_refusal(r, "already exists");
        CHECK(t.baselines->get_baseline(id)->name == "A");
        REQUIRE(t.domain.size() == 2);
        CHECK(t.domain[1].line() == std::string(kUpdateAction) + "|failure|GuaranteedState|" + id);
        CHECK(t.domain[1].detail == "name conflict");
    }
    SECTION("unknown member rule ids are listed and nothing is written") {
        const json r =
            t.call("update_guardian_baseline", {{"baseline_id", id},
                                                {"member_rule_ids", json::array({"r1", "nope"})},
                                                {"if_match", t.token_of(id)}});
        check_a4_refusal(r, "nope");
        CHECK(t.baselines->get_members(id).empty());
        REQUIRE(t.domain.size() == 1);
        CHECK(t.domain[0].detail == "unknown rule ids count=1");
    }
}

// ───────────────────────── gates ──────────────────────────────────────────────────

TEST_CASE("guardian baseline mcp: the readonly and operator tiers are refused before any store "
          "read or audit row",
          "[mcp][guardian_baseline_mcp][gate]") {
    Twin t;
    const std::string id = t.seed_baseline("A");
    for (const char* tier : {"readonly", "operator"}) {
        INFO(tier);
        t.tier = tier;
        t.clear_audit();
        const json c = t.call("create_guardian_baseline", {{"name", "N"}});
        REQUIRE(c.contains("error"));
        CHECK(c["error"]["code"] == mcp::kTierDenied);
        const json u = t.call("update_guardian_baseline", {{"baseline_id", id}, {"name", "N"}});
        REQUIRE(u.contains("error"));
        CHECK(u["error"]["code"] == mcp::kTierDenied);
        CHECK(t.baseline_count() == 1);
        CHECK(t.baselines->get_baseline(id)->name == "A");
        CHECK(t.domain.empty());
        CHECK(t.session_calls == 0);
        CHECK(count_rows(t.perm_calls, "GuaranteedState:Write") == 0);
        CHECK(count_rows(t.generic_rows, "mcp.create_guardian_baseline|denied") == 1);
        CHECK(count_rows(t.generic_rows, "mcp.update_guardian_baseline|denied") == 1);
    }
}

TEST_CASE("guardian baseline mcp: a service-scoped token is refused outright before the handler",
          "[mcp][guardian_baseline_mcp][gate]") {
    Twin t;
    const std::string id = t.seed_baseline("A");
    t.scope_service = "ci-service";
    const json c = t.call("create_guardian_baseline", {{"name", "N"}});
    REQUIRE(c.contains("error"));
    const json u = t.call("update_guardian_baseline", {{"baseline_id", id}, {"name", "N"}});
    REQUIRE(u.contains("error"));
    CHECK(t.baseline_count() == 1);
    CHECK(t.baselines->get_baseline(id)->name == "A");
    CHECK(t.domain.empty());
    CHECK(t.session_calls == 0);
    CHECK(count_rows(t.perm_calls, "GuaranteedState:Write") == 0);
    CHECK(count_rows(t.generic_rows, "mcp.create_guardian_baseline|denied") == 1);
    CHECK(count_rows(t.generic_rows, "mcp.update_guardian_baseline|denied") == 1);
}

TEST_CASE("guardian baseline mcp: the RBAC gate is GuaranteedState:Write, loud, and writes no row "
          "when it refuses",
          "[mcp][guardian_baseline_mcp][gate]") {
    Twin t;
    const std::string id = t.seed_baseline("A");
    t.perm_deny = "GuaranteedState:Write";
    for (const auto& [tool, args] :
         {std::pair<std::string, json>{"create_guardian_baseline", {{"name", "N"}}},
          std::pair<std::string, json>{"update_guardian_baseline",
                                       {{"baseline_id", id}, {"name", "N"}}}}) {
        INFO(tool);
        t.clear_audit();
        auto res = t.post_ticketed(tool, args);
        REQUIRE(res);
        CHECK(res->status == 403); // the gate's own body, not an A4 -32602
        CHECK(t.baseline_count() == 1);
        CHECK(t.baselines->get_baseline(id)->name == "A");
        CHECK(t.domain.empty());
        CHECK(count_rows(t.perm_calls, "GuaranteedState:Write") >= 1);
    }
}

// ───────────────────────── audit postures ─────────────────────────────────────────

TEST_CASE("guardian baseline mcp: a refused attempted row changes nothing and answers a "
          "retryable -32603",
          "[mcp][guardian_baseline_mcp][audit]") {
    Twin t;
    const std::string id = t.seed_baseline("A");
    t.domain_fail_result = "attempted";

    const json c = t.call("create_guardian_baseline", {{"name", "N"}});
    check_retryable(c, "nothing was changed");
    CHECK(t.baseline_count() == 1); // only the seeded one
    const json u = t.call("update_guardian_baseline", {{"baseline_id", id}, {"name", "N"}});
    check_retryable(u, "nothing was changed");
    CHECK(t.baselines->get_baseline(id)->name == "A");
    // The attempted rows were tried and refused; no closing row followed.
    REQUIRE(t.domain.size() == 2);
    CHECK(t.domain[0].result == "attempted");
    CHECK(t.domain[1].result == "attempted");
    CHECK(count_rows(t.generic_rows, "mcp.create_guardian_baseline|failure") == 1);
    CHECK(count_rows(t.generic_rows, "mcp.update_guardian_baseline|failure") == 1);
}

TEST_CASE("guardian baseline mcp: a lost success row leaves the change in place and says so with "
          "audit_persisted:false",
          "[mcp][guardian_baseline_mcp][audit]") {
    Twin t;
    t.domain_fail_result = "success";
    const json c = t.call("create_guardian_baseline", {{"name", "N"}});
    REQUIRE_FALSE(c.contains("error"));
    const json& sc = c["result"]["structuredContent"];
    CHECK(sc["audit_persisted"] == false);
    CHECK(schema_violation(t.output_schema("create_guardian_baseline"), sc) == "");
    CHECK(t.baseline_count() == 1);
    // The same through an update, and through a throwing writer.
    const std::string id = sc["baseline_id"];
    const json u = t.call("update_guardian_baseline", {{"baseline_id", id}, {"name", "M"}});
    REQUIRE_FALSE(u.contains("error"));
    CHECK(u["result"]["structuredContent"]["audit_persisted"] == false);
    CHECK(t.baselines->get_baseline(id)->name == "M");
    t.domain_fail_result.clear();
    t.domain_audit_throws = true;
    const json th = t.call("update_guardian_baseline", {{"baseline_id", id}, {"name", "P"}});
    REQUIRE_FALSE(th.contains("error"));
    CHECK(th["result"]["structuredContent"]["audit_persisted"] == false);
    CHECK(t.baselines->get_baseline(id)->name == "P");
}

TEST_CASE("guardian baseline mcp: a lost denied row or a lost generic row is flagged on the "
          "error answer",
          "[mcp][guardian_baseline_mcp][audit]") {
    Twin t;
    SECTION("the denied domain row is not stored") {
        t.domain_fail_result = "denied";
        const json r = t.call("create_guardian_baseline", {{"name", "   "}});
        check_a4_refusal(r, "", /*audit_persisted=*/false);
    }
    SECTION("the generic row is not stored") {
        t.generic_audit_ok = false;
        const json r = t.call("create_guardian_baseline", {{"name", "   "}});
        check_a4_refusal(r, "", /*audit_persisted=*/false);
    }
    CHECK(t.baseline_count() == 0);
}

// ───────────────────────── store faults ───────────────────────────────────────────

TEST_CASE("guardian baseline mcp: a refused Baseline write is a retryable store fault with a "
          "failure row",
          "[mcp][guardian_baseline_mcp][fault]") {
    Twin t;
    t.refuse_baseline_inserts();
    const json r = t.call("create_guardian_baseline", {{"name", "N"}});
    check_retryable(r, "store unavailable");
    CHECK(r["error"]["data"]["remediation"] == "retry shortly");
    // The raw store text never reaches the caller.
    CHECK(r["error"]["message"].get<std::string>().find("yuzu_test_refused") == std::string::npos);
    CHECK(t.baseline_count() == 0);
    REQUIRE(t.domain.size() == 2);
    CHECK(t.domain[0].result == "attempted");
    CHECK(t.domain[1].line() == std::string(kCreateAction) + "|failure|GuaranteedState|");
    CHECK(t.domain[1].detail == "store unavailable");
    CHECK(count_rows(t.generic_rows, "mcp.create_guardian_baseline|failure") == 1);
}

TEST_CASE("guardian baseline mcp: a member step that fails stores no Baseline and changes nothing",
          "[mcp][guardian_baseline_mcp][fault]") {
    Twin t;
    t.seed_guard("r1");
    const std::string id = t.seed_baseline("Base");
    const std::string token = t.token_of(id);
    t.drop_member_table();

    SECTION("create") {
        const json r = t.call("create_guardian_baseline",
                              {{"name", "N"}, {"member_rule_ids", json::array({"r1"})}});
        // One transaction: nothing was stored, so the call can be repeated as sent.
        check_retryable(r, "store unavailable");
        CHECK_FALSE(t.baselines->get_baseline_by_name("N").has_value());
        REQUIRE_FALSE(t.domain.empty());
        CHECK(t.domain.back().line() == std::string(kCreateAction) + "|failure|GuaranteedState|");
        CHECK(t.domain.back().detail == "store unavailable");
    }
    SECTION("update") {
        const json r = t.call("update_guardian_baseline", {{"baseline_id", id},
                                                           {"name", "Renamed"},
                                                           {"member_rule_ids", json::array({"r1"})},
                                                           {"if_match", token}});
        check_retryable(r, "store unavailable");
        CHECK(t.baselines->get_baseline(id)->name == "Base"); // the whole update rolled back
        CHECK(t.domain.back().line() ==
              std::string(kUpdateAction) + "|failure|GuaranteedState|" + id);
        CHECK(t.domain.back().detail == "store unavailable");
    }
}

TEST_CASE("guardian baseline mcp: a change that cannot be read back names the baseline_id and "
          "says to read first",
          "[mcp][guardian_baseline_mcp][fault]") {
    Twin t;
    t.read_fails = true;
    const json r = t.call("create_guardian_baseline", {{"name", "N"}});
    check_internal_no_retry(r, "could not be read back", "get_guardian_baseline");
    CHECK(t.baseline_count() == 1);
    const auto row = t.baselines->get_baseline_by_name("N");
    REQUIRE(row.has_value());
    CHECK(r["error"]["message"].get<std::string>().find(row->baseline_id) != std::string::npos);
    REQUIRE(t.domain.size() == 2);
    CHECK(t.domain[1].result == "success");
    CHECK(count_rows(t.generic_rows, "mcp.create_guardian_baseline|failure") == 1);
}

TEST_CASE("guardian baseline mcp: a create whose outcome is not confirmed says to list first",
          "[mcp][guardian_baseline_mcp][fault]") {
    Twin t;
    t.seed_guard("r1");
    t.clear_audit();
    yuzu::test::install_baseline_commit_fault(t.bl_db->dsn(), "INSERT");
    const json r = t.call("create_guardian_baseline",
                          {{"name", "N"}, {"member_rule_ids", json::array({"r1"})}});
    check_internal_no_retry(r, "the outcome is not confirmed; list the Baselines before repeating",
                            "list_guardian_baselines");
    CHECK(t.mutations == 0);
    REQUIRE(t.domain.size() == 2);
    CHECK(t.domain[0].result == "attempted");
    CHECK(t.domain[1].line() == std::string(kCreateAction) + "|failure|GuaranteedState|");
    CHECK(t.domain[1].detail == "outcome unconfirmed");
    CHECK(count_rows(t.generic_rows, "mcp.create_guardian_baseline|failure") == 1);
}

TEST_CASE("guardian baseline mcp: an update whose outcome is not confirmed says to read first",
          "[mcp][guardian_baseline_mcp][fault]") {
    Twin t;
    const std::string id = t.seed_baseline("Base");
    t.clear_audit();
    // Every statement of the write succeeds and its commit is refused: the answer must not claim
    // that nothing was changed.
    yuzu::test::install_baseline_commit_fault(t.bl_db->dsn());
    const json r = t.call("update_guardian_baseline", {{"baseline_id", id}, {"name", "Renamed"}});
    check_internal_no_retry(r, "the outcome is not confirmed; read the Baseline before repeating",
                            "get_guardian_baseline");
    CHECK(r["error"]["message"].get<std::string>().find("nothing was changed") ==
          std::string::npos);
    REQUIRE(t.domain.size() == 2);
    CHECK(t.domain[0].result == "attempted");
    CHECK(t.domain[1].line() == std::string(kUpdateAction) + "|failure|GuaranteedState|" + id);
    CHECK(t.domain[1].detail == "outcome unconfirmed");
    CHECK(count_rows(t.generic_rows, "mcp.update_guardian_baseline|failure") == 1);
}

TEST_CASE("guardian baseline mcp: an update that never began is a retryable store fault",
          "[mcp][guardian_baseline_mcp][fault]") {
    Twin t;
    const std::string id = t.seed_baseline("Base");
    t.clear_audit();
    // The store goes away after the attempted row: nothing ran, so the caller may retry.
    t.after_attempt = [&t] { t.bl_db->drop_now(); };
    const json r = t.call("update_guardian_baseline", {{"baseline_id", id}, {"name", "Renamed"}});
    check_retryable(r, "store unavailable");
    CHECK(r["error"]["message"].get<std::string>().find("not confirmed") == std::string::npos);
    REQUIRE(t.domain.size() == 2);
    CHECK(t.domain[0].result == "attempted");
    CHECK(t.domain[1].line() == std::string(kUpdateAction) + "|failure|GuaranteedState|" + id);
    CHECK(t.domain[1].detail == "store unavailable");
}

// ───────────────────────── unwired closures ───────────────────────────────────────

TEST_CASE("guardian baseline mcp: an unwired closure or an unresolved caller answers an internal "
          "error with no retry hint and changes nothing",
          "[mcp][guardian_baseline_mcp][unwired]") {
    const auto check_unwired = [](Twin& t) {
        for (const auto& [tool, args] :
             {std::pair<std::string, json>{"create_guardian_baseline", {{"name", "N"}}},
              std::pair<std::string, json>{"update_guardian_baseline",
                                           {{"baseline_id", "0123456789ab"}, {"name", "N"}}}}) {
            INFO(tool);
            const json r = t.call(tool, args);
            REQUIRE(r.contains("error"));
            CHECK(r["error"]["code"] == mcp::kInternalError);
            CHECK(r["error"]["data"]["retry_after_ms"].is_null());
            CHECK(t.baseline_count() == 0);
            CHECK(t.domain.empty());
            CHECK(count_rows(t.generic_rows, "mcp." + tool + "|failure") == 1);
            t.clear_audit();
        }
    };
    SECTION("no write closure") {
        Twin t(Twin::Opts{.wire_write = false});
        check_unwired(t);
    }
    SECTION("no read closure") {
        Twin t(Twin::Opts{.wire_read = false});
        check_unwired(t);
    }
    SECTION("no session-bound audit writer") {
        Twin t(Twin::Opts{.wire_audit = false});
        check_unwired(t);
    }
    SECTION("no session resolver") {
        Twin t(Twin::Opts{.wire_session = false});
        check_unwired(t);
    }
    SECTION("the caller's session no longer resolves") {
        Twin t;
        t.session_unresolved = true;
        check_unwired(t);
    }
}

// ───────────────────────── the authority held after the attempted row ──────────────────────────

TEST_CASE("guardian baseline mcp: authority lost after the attempted row changes nothing and closes "
          "the audit",
          "[mcp][guardian_baseline_mcp][gate][baseline_write]") {
    Twin t;
    const std::string id = t.seed_baseline("A");
    const std::vector<std::pair<std::string, json>> calls{
        {"create_guardian_baseline", {{"name", "N"}}},
        {"update_guardian_baseline", {{"baseline_id", id}, {"name", "N"}}}};

    // Catch2 enters a SECTION once per test case run, keyed by its name: a fixed name inside this
    // loop would run for the first tool only, so every name carries the tool.
    for (const auto& [tool, args] : calls) {
        INFO(tool);
        const auto arm = [&](const char* what) { return tool + ": " + what; };
        const auto domain_action = [&](const std::size_t i) { return t.domain.at(i).action; };
        const std::string verb = tool == "create_guardian_baseline"
                                     ? "guaranteed_state.baseline.create"
                                     : "guaranteed_state.baseline.update";
        SECTION(arm("the session no longer resolves")) {
            t.clear_audit();
            t.after_attempt = [&t] { t.session_unresolved = true; };
            const json r = t.call(tool, args);
            REQUIRE(r.contains("error"));
            CHECK(r["error"]["code"] == mcp::kPermissionDenied); // -32003
            CHECK(r["error"]["code"] == -32003);
            CHECK(r["error"]["message"].get<std::string>().find("session is no longer valid") !=
                  std::string::npos);
            REQUIRE(t.domain.size() == 2);
            CHECK(domain_action(0) == verb);
            CHECK(t.domain[0].result == "attempted");
            CHECK(t.domain[1].result == "denied");
            CHECK(t.domain[1].detail == "session no longer valid");
            CHECK(count_rows(t.generic_rows, "mcp." + tool + "|denied") == 1);
        }
        SECTION(arm("the permission is withdrawn")) {
            t.clear_audit();
            t.after_attempt = [&t] { t.perm_deny = "GuaranteedState:Write"; };
            auto res = t.post_ticketed(tool, args);
            REQUIRE(res);
            // The permission gate writes its own HTTP 403 (the same refusal every MCP tool
            // returns for a permission not held), not a JSON-RPC error body.
            CHECK(res->status == 403);
            CHECK(res->body.find("forbidden") != std::string::npos);
            REQUIRE(t.domain.size() == 2);
            CHECK(domain_action(0) == verb);
            CHECK(t.domain[0].result == "attempted");
            CHECK(t.domain[1].result == "denied");
            CHECK(t.domain[1].detail == "permission no longer held");
        }
        SECTION(arm("the tier no longer allows it")) {
            t.clear_audit();
            t.after_attempt = [&t] { t.tier = "readonly"; };
            const json r = t.call(tool, args);
            REQUIRE(r.contains("error"));
            CHECK(r["error"]["code"] == mcp::kTierDenied); // -32004
            CHECK(r["error"]["code"] == -32004);
            REQUIRE(t.domain.size() == 2);
            CHECK(domain_action(0) == verb);
            CHECK(t.domain[1].result == "denied");
            CHECK(t.domain[1].detail == "tier no longer allows this operation");
        }
        CHECK(t.baseline_count() == 1);
        CHECK(t.baselines->get_baseline(id)->name == "A");
        CHECK(t.mutations == 0);
        t.session_unresolved = false;
        t.perm_deny.clear();
        t.tier = "supervised";
        t.after_attempt = nullptr;
    }
}

TEST_CASE("guardian baseline mcp: an engine principal is refused by the tier before anything runs",
          "[mcp][guardian_baseline_mcp][gate][baseline_write]") {
    Twin t;
    const std::string id = t.seed_baseline("A");
    t.principal_kind = "engine";
    t.tier = "readonly"; // the only tier an engine token can hold
    const json c = t.call("create_guardian_baseline", {{"name", "N"}});
    const json u = t.call("update_guardian_baseline", {{"baseline_id", id}, {"name", "N"}});
    for (const json* r : {&c, &u}) {
        REQUIRE(r->contains("error"));
        CHECK((*r)["error"]["code"] == mcp::kTierDenied);
    }
    CHECK(t.domain.empty());
    CHECK(t.baseline_count() == 1);
    CHECK(t.baselines->get_baseline(id)->name == "A");
}

// ───────────────────────── the optional if_match precondition ──────────────────────────────────

TEST_CASE("guardian baseline mcp: if_match applies on a match and refuses a stale token",
          "[mcp][guardian_baseline_mcp][ifmatch][baseline_write]") {
    Twin t;
    const std::string id = t.seed_baseline("A");
    const auto token = t.baselines->get_baseline(id)->updated_at;

    SECTION("a matching token applies, quoted or bare, and the answer carries the next one") {
        for (const bool quoted : {false, true}) {
            const auto cur = t.baselines->get_baseline(id)->updated_at;
            const std::string v = quoted ? "\"" + std::to_string(cur) + "\"" : std::to_string(cur);
            const json r = t.call("update_guardian_baseline",
                                  {{"baseline_id", id}, {"description", quoted ? "q" : "b"},
                                   {"if_match", v}});
            REQUIRE(r.contains("result"));
            const json sc = r["result"]["structuredContent"];
            CHECK(sc["updated_at"].get<std::int64_t>() ==
                  t.baselines->get_baseline(id)->updated_at);
            CHECK(sc["updated_at"].get<std::int64_t>() > cur);
        }
    }
    SECTION("a stale token is refused before the attempted row and changes nothing") {
        REQUIRE(t.baselines
                    ->update_baseline_atomic(id, std::nullopt, std::string{"theirs"}, "bob",
                                             std::nullopt)
                    .has_value());
        t.clear_audit();
        const json r = t.call("update_guardian_baseline",
                              {{"baseline_id", id}, {"name", "Mine"},
                               {"if_match", std::to_string(token)}});
        check_a4_refusal(r, "changed since it was read");
        CHECK(r["error"]["data"]["remediation"].get<std::string>().find("if_match") !=
              std::string::npos);
        CHECK(t.baselines->get_baseline(id)->name == "A");
        CHECK(t.baselines->get_baseline(id)->description == "theirs");
        REQUIRE(t.domain.size() == 1);
        CHECK(t.domain[0].result == "denied");
        CHECK(t.domain[0].detail == "precondition failed");
        CHECK(t.mutations == 0); // the competing edit was a draft edit
    }
    SECTION("a change that lands after the attempted row is caught by the write") {
        t.after_attempt = [&] {
            REQUIRE(t.baselines
                        ->update_baseline_atomic(id, std::nullopt, std::string{"theirs"}, "bob",
                                                 std::nullopt)
                        .has_value());
            t.after_attempt = nullptr;
        };
        const json r = t.call("update_guardian_baseline",
                              {{"baseline_id", id}, {"name", "Mine"},
                               {"if_match", std::to_string(token)}});
        check_a4_refusal(r, "changed since it was read");
        CHECK(t.baselines->get_baseline(id)->name == "A");
        REQUIRE(t.domain.size() == 2);
        CHECK(t.domain[1].result == "denied");
        CHECK(t.domain[1].detail == "precondition failed");
    }
    SECTION("without if_match the later write wins") {
        t.after_attempt = [&] {
            REQUIRE(t.baselines
                        ->update_baseline_atomic(id, std::nullopt, std::string{"theirs"}, "bob",
                                                 std::nullopt)
                        .has_value());
            t.after_attempt = nullptr;
        };
        const json r = t.call("update_guardian_baseline", {{"baseline_id", id}, {"name", "Mine"}});
        REQUIRE(r.contains("result"));
        CHECK(t.baselines->get_baseline(id)->name == "Mine");
        CHECK(t.baselines->get_baseline(id)->description == "theirs");
    }
}

TEST_CASE("guardian baseline mcp: a malformed if_match is refused with a denied row and no change",
          "[mcp][guardian_baseline_mcp][ifmatch][baseline_write]") {
    Twin t;
    const std::string id = t.seed_baseline("A");
    for (const char* bad : {"*", "W/\"1\"", "1,2", "abc", "", "-5"}) {
        INFO(bad);
        t.clear_audit();
        const json r = t.call("update_guardian_baseline",
                              {{"baseline_id", id}, {"name", "N"}, {"if_match", bad}});
        check_a4_refusal(r, "if_match");
        REQUIRE(t.domain.size() == 1);
        CHECK(t.domain[0].result == "denied");
        CHECK(t.domain[0].detail == "invalid if_match");
    }
    // A non-string value is a parameter refusal.
    const json r = t.call("update_guardian_baseline",
                          {{"baseline_id", id}, {"name", "N"}, {"if_match", 5}});
    REQUIRE(r.contains("error"));
    CHECK(r["error"]["code"] == mcp::kInvalidParams);
    CHECK(t.baselines->get_baseline(id)->name == "A");
}

TEST_CASE(
    "update_guardian_baseline: member_rule_ids without if_match is -32602 and changes nothing",
    "[mcp][guardian_baseline_mcp][ifmatch][baseline_write]") {
    Twin t;
    t.seed_guard("r1");
    t.seed_guard("r2");
    const std::string id = t.seed_baseline("A", {"r1"});
    const std::string before = t.token_of(id);
    for (const json& members : {json::array({"r2"}), json::array()}) {
        INFO(members.dump());
        t.clear_audit();
        const json r =
            t.call("update_guardian_baseline", {{"baseline_id", id}, {"member_rule_ids", members}});
        check_a4_refusal(r, "if_match is required when member_rule_ids is sent");
        const std::string remediation = r["error"]["data"]["remediation"];
        CHECK(remediation.find("get_guardian_baseline") != std::string::npos);
        CHECK(remediation.find("if_match") != std::string::npos);
        // Decided before the attempted row, with a denied row like the other refusals.
        REQUIRE(t.domain.size() == 1);
        CHECK(t.domain[0].line() == std::string(kUpdateAction) + "|denied|GuaranteedState|" + id);
        CHECK(t.domain[0].detail == "precondition required");
        CHECK(count_rows(t.generic_rows, "mcp.update_guardian_baseline|denied") == 1);
    }
    CHECK(t.token_of(id) == before);
    CHECK(t.baselines->get_members(id) == std::vector<std::string>{"r1"});
    CHECK(t.mutations == 0);

    // A name or description alone may omit it; the members with it are applied.
    CHECK_FALSE(t.call("update_guardian_baseline", {{"baseline_id", id}, {"name", "A2"}})
                    .contains("error"));
    const json ok = t.call("update_guardian_baseline", {{"baseline_id", id},
                                                        {"member_rule_ids", json::array({"r2"})},
                                                        {"if_match", t.token_of(id)}});
    REQUIRE_FALSE(ok.contains("error"));
    CHECK(t.baselines->get_members(id) == std::vector<std::string>{"r2"});
}

TEST_CASE("guardian baseline mcp: names are trimmed and the shared name rules apply",
          "[mcp][guardian_baseline_mcp][name][baseline_write]") {
    Twin t;
    const json c = t.call("create_guardian_baseline", {{"name", "  Core  "}});
    REQUIRE_FALSE(c.contains("error"));
    CHECK(c["result"]["structuredContent"]["name"] == "Core");
    const std::string id = c["result"]["structuredContent"]["baseline_id"];
    CHECK(t.baselines->get_baseline(id)->name == "Core");
    CHECK(t.domain[0].detail.rfind("name=Core", 0) == 0);

    // Names that differ only in padding are one name.
    check_a4_refusal(t.call("create_guardian_baseline", {{"name", "Core "}}), "already exists");
    const std::string other = t.seed_baseline("Other");
    check_a4_refusal(
        t.call("update_guardian_baseline", {{"baseline_id", other}, {"name", " Core"}}),
        "already exists");
    const json renamed =
        t.call("update_guardian_baseline", {{"baseline_id", other}, {"name", "  Renamed "}});
    REQUIRE_FALSE(renamed.contains("error"));
    CHECK(renamed["result"]["structuredContent"]["name"] == "Renamed");

    // The input schema bounds the name as sent (200 characters), before the handler trims it.
    CHECK_FALSE(t.call("create_guardian_baseline", {{"name", " " + std::string(198, 'a') + " "}})
                    .contains("error"));
    check_a4_refusal(
        t.call("create_guardian_baseline", {{"name", " " + std::string(200, 'b') + " "}}),
        "input schema");
    check_a4_refusal(t.call("create_guardian_baseline", {{"name", "\tCore2"}}),
                     "control characters");
}

// ───────────────────────── update outcomes the caller must be able to tell apart ───────────────

TEST_CASE("guardian baseline mcp: an update of a vanished Baseline is a refusal, not a fault",
          "[mcp][guardian_baseline_mcp][fault][baseline_write]") {
    Twin t;
    const std::string id = t.seed_baseline("A");
    SECTION("never existed") {
        const json r = t.call("update_guardian_baseline",
                              {{"baseline_id", "ffffffffffff"}, {"name", "N"}});
        check_a4_refusal(r, "baseline not found");
    }
    SECTION("removed after the attempted row") {
        t.after_attempt = [&] { REQUIRE(t.baselines->delete_baseline(id).has_value()); };
        const json r = t.call("update_guardian_baseline", {{"baseline_id", id}, {"name", "N"}});
        REQUIRE(r.contains("error"));
        CHECK(r["error"]["code"] == mcp::kInvalidParams);
        CHECK(r["error"]["data"]["retry_after_ms"].is_null());
        REQUIRE(t.domain.size() == 2);
        CHECK(t.domain[1].result == "denied");
        CHECK(t.domain[1].detail == "baseline removed during the request");
    }
}

TEST_CASE("guardian baseline mcp: a refused update write is a retryable store fault",
          "[mcp][guardian_baseline_mcp][fault][baseline_write]") {
    Twin t;
    const std::string id = t.seed_baseline("A");
    t.db_exec("CREATE FUNCTION baseline_store.yuzu_test_refuse() RETURNS trigger LANGUAGE plpgsql "
              "AS $$ BEGIN RAISE EXCEPTION 'yuzu_test_refused'; END $$");
    t.db_exec("CREATE TRIGGER yuzu_test_refuse_trg BEFORE UPDATE ON baseline_store.baselines "
              "FOR EACH ROW EXECUTE FUNCTION baseline_store.yuzu_test_refuse()");
    const json r = t.call("update_guardian_baseline", {{"baseline_id", id}, {"name", "N"}});
    check_retryable(r, "store unavailable");
    CHECK(r["error"]["message"].get<std::string>().find("yuzu_test_refused") == std::string::npos);
    CHECK(t.baselines->get_baseline(id)->name == "A");
    REQUIRE(t.domain.size() == 2);
    CHECK(t.domain[1].result == "failure");
    CHECK(t.domain[1].detail == "store unavailable");
}

TEST_CASE("guardian baseline mcp: a degraded Baseline read before an update is a retryable fault",
          "[mcp][guardian_baseline_mcp][fault][baseline_write]") {
    Twin t;
    const std::string id = t.seed_baseline("A");
    t.bl_db->drop_now();
    const json r = t.call("update_guardian_baseline", {{"baseline_id", id}, {"name", "N"}});
    REQUIRE(r.contains("error"));
    CHECK(r["error"]["code"] == mcp::kInternalError);
    CHECK(r["error"]["data"]["retry_after_ms"] == mcp::kMcpStoreFaultRetryMs);
}

TEST_CASE("guardian baseline mcp: a read-back that finds no row is a failed read-back",
          "[mcp][guardian_baseline_mcp][fault][baseline_write]") {
    Twin t;
    t.read_empty = true;
    const json r = t.call("create_guardian_baseline", {{"name", "N"}});
    check_internal_no_retry(r, "could not be read back", "get_guardian_baseline");
    CHECK(t.baseline_count() == 1);
}

TEST_CASE("update_guardian_baseline: every bound is refused with -32602 and names what is wrong",
          "[mcp][guardian_baseline_mcp][baseline_write]") {
    Twin t;
    const std::string id = t.seed_baseline("Old");
    json too_many = json::array();
    for (int i = 0; i < 501; ++i)
        too_many.push_back("r" + std::to_string(i));
    struct Case {
        const char* what;
        json args;
        const char* message_has;
    };
    const std::vector<Case> cases = {
        {"no field to change", {{"baseline_id", id}}, "at least one"},
        {"name 201 bytes", {{"baseline_id", id}, {"name", std::string(201, 'n')}}, "input schema"},
        {"empty name", {{"baseline_id", id}, {"name", ""}}, "input schema"},
        {"name with a NUL", {{"baseline_id", id}, {"name", std::string("a\0b", 3)}},
         "control characters"},
        {"name with DEL", {{"baseline_id", id}, {"name", std::string("a\x7f" "b")}},
         "control characters"},
        {"name with a line feed", {{"baseline_id", id}, {"name", std::string("a\nb")}},
         "control characters"},
        {"name of only spaces", {{"baseline_id", id}, {"name", "   "}}, "name must not be blank"},
        {"description 2049 bytes",
         {{"baseline_id", id}, {"description", std::string(2049, 'd')}}, "input schema"},
        {"501 members", {{"baseline_id", id}, {"member_rule_ids", too_many}}, "input schema"},
        {"member id with a bad character",
         {{"baseline_id", id}, {"member_rule_ids", json::array({"a b"})}}, "input schema"},
        {"unknown field", {{"baseline_id", id}, {"name", "x"}, {"bogus", 1}}, "input schema"},
        {"malformed baseline_id", {{"baseline_id", "A1B2%0AFAKE"}, {"name", "x"}}, "baseline_id"},
    };
    for (const auto& c : cases) {
        INFO(c.what);
        t.clear_audit();
        const json r = t.call("update_guardian_baseline", c.args);
        check_a4_refusal(r, c.message_has);
        CHECK(t.baselines->get_baseline(id)->name == "Old");
        CHECK(count_rows(t.generic_rows, "mcp.update_guardian_baseline|denied") == 1);
    }
    CHECK(t.mutations == 0);
}

TEST_CASE("guardian baseline mcp: the in-handler service-scope branch refuses a scoped session "
          "even when the central gate did not",
          "[mcp][guardian_baseline_mcp][gate][baseline_write]") {
    Twin t;
    const std::string id = t.seed_baseline("A");
    // The central gate reads the session from auth_fn; the handler reads it again through
    // session_fn. Scope only the second one, as when a credential gains a scope between the two.
    t.scope_service_in_session_fn = "ci-service";
    const json c = t.call("create_guardian_baseline", {{"name", "N"}});
    const json u = t.call("update_guardian_baseline", {{"baseline_id", id}, {"name", "N"}});
    for (const json* r : {&c, &u}) {
        REQUIRE(r->contains("error"));
        CHECK((*r)["error"]["code"] == mcp::kPermissionDenied);
        CHECK((*r)["error"]["message"].get<std::string>().find("GuaranteedState:Write") ==
              std::string::npos);
    }
    CHECK(t.baseline_count() == 1);
    CHECK(t.baselines->get_baseline(id)->name == "A");
    CHECK(t.domain.empty()); // the handler refuses before it opens a domain row
    CHECK(count_rows(t.generic_rows, "mcp.create_guardian_baseline|denied") == 1);
    CHECK(count_rows(t.generic_rows, "mcp.update_guardian_baseline|denied") == 1);
}

// ═════════════════════ deploy_guardian_baseline / delete_guardian_baseline ═════════════════════

namespace {

using Opts = Twin::Opts;

json deploy_args(const std::string& id, json extra = json::object()) {
    extra["baseline_id"] = id;
    return extra;
}

/// SHA-256 of the empty string: the snapshot digest a draft's delete ticket carries.
constexpr const char* kEmptySha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// The first call of a ticketed tool: its approval id, or "" when no ticket was minted.
std::string mint_ticket(Twin& t, const char* tool, const json& args) {
    const json first = t.call_once(tool, args);
    if (!first.contains("error") || first["error"]["code"] != mcp::kApprovalRequired)
        return {};
    return first["error"]["data"]["approval_id"].get<std::string>();
}

} // namespace

TEST_CASE("guardian baseline mcp: deploy and delete are served with their security rows, annotations, "
          "bounded input schemas that declare approval_id, and typed output schemas",
          "[mcp][guardian_baseline_mcp][baseline_lifecycle][registry_seam]") {
    Twin t;
    const auto sec = mcp::tool_security_rows_for_test();
    const auto gated = mcp::approval_gated_tool_names();
    struct Row {
        const char* name;
        const char* operation;
        bool idempotent;
    };
    for (const Row& r : {Row{"deploy_guardian_baseline", "Push", false}, Row{"delete_guardian_baseline", "Delete", true}}) {
        INFO(r.name);
        const auto it =
            std::find_if(sec.begin(), sec.end(), [&](const auto& s) { return s.name == r.name; });
        REQUIRE(it != sec.end());
        CHECK(it->securable == "GuaranteedState");
        CHECK(it->operation == r.operation);
        CHECK(it->service_scope == mcp::ServiceScopeClassForTest::kDenied);
        // Both are approval-gated for the supervised tier (the boot validator needs approval_id).
        CHECK(std::count(gated.begin(), gated.end(), std::string(r.name)) == 1);
        const json tool = t.tool_listing(r.name);
        CHECK(tool["annotations"]["readOnlyHint"] == false);
        CHECK(tool["annotations"]["destructiveHint"] == true);
        CHECK(tool["annotations"]["idempotentHint"] == r.idempotent);
        CHECK(tool["annotations"]["openWorldHint"] == false);
        const json& in = tool["inputSchema"];
        CHECK(in["additionalProperties"] == false);
        CHECK(in["required"] == json::array({"baseline_id"}));
        CHECK(in["properties"]["baseline_id"]["pattern"] == "^[0-9a-f]{12}$");
        CHECK(in["properties"]["if_match"]["maxLength"] == 24);
        CHECK(in["properties"]["acknowledge_empty_rule_set"]["type"] == "boolean");
        CHECK(in["properties"]["approval_id"]["maxLength"] == 128);
        const json& out = tool["outputSchema"];
        CHECK(out["properties"].contains("fan_out") != out["properties"].contains("deploy"));
        CHECK(out["properties"].contains("audit_persisted"));
    }
    const std::string ddesc = t.tool_listing("deploy_guardian_baseline")["description"];
    for (const char* needle :
         {"membership snapshot", "approval ticket", "observe-only", "member_state_sha256", "point-in-time",
          "enabled or not", "dropped_enforcing", "definition", "previously deployed",
          "acknowledge_empty_rule_set", "if_match", "NOT idempotent", "fan_out", "dispatched",
          "not_dispatched", "deferred", "retry_after_ms", "-32006", "service-scoped",
          "GuaranteedState:Push", "update_guardian_baseline", "delete_guardian_baseline"})
        CHECK(ddesc.find(needle) != std::string::npos);
    const std::string xdesc = t.tool_listing("delete_guardian_baseline")["description"];
    for (const char* needle : {"Irreversible", "DEPLOYED", "acknowledge_empty_rule_set", "if_match",
                               "approval ticket", "lifecycle (draft or deployed)", "not_applicable", "GuaranteedState:Delete",
                               "-32006", "service-scoped", "update_guardian_baseline"})
        CHECK(xdesc.find(needle) != std::string::npos);
    // The create and update descriptions point at the deploy tool.
    for (const char* tool : {"create_guardian_baseline", "update_guardian_baseline"}) {
        const std::string d = t.tool_listing(tool)["description"];
        CHECK(d.find("deploy_guardian_baseline") != std::string::npos);
        CHECK(d.find("not available over MCP") == std::string::npos);
    }
}

TEST_CASE("deploy_guardian_baseline: every member in audit mode needs no ticket; the "
          "deploy snapshots the members, audits attempted then success and answers the Baseline",
          "[mcp][guardian_baseline_mcp][baseline_lifecycle]") {
    Twin t;
    t.seed_armable_guard("g1", "audit");
    t.seed_armable_guard("g2", "audit");
    const auto id = t.seed_baseline("Core", {"g2", "g1"});
    const auto token = t.baselines->get_baseline(id)->updated_at;

    const json r = t.call_once("deploy_guardian_baseline", deploy_args(id, {{"if_match", std::to_string(token)}}));
    REQUIRE_FALSE(r.contains("error"));
    const json& sc = r["result"]["structuredContent"];
    CHECK(schema_violation(t.output_schema("deploy_guardian_baseline"), sc) == "");
    CHECK(sc["baseline_id"] == id);
    CHECK(sc["lifecycle"] == "deployed");
    CHECK(sc["member_rule_ids"] == json::array({"g1", "g2"}));
    CHECK(sc["members_changed_since_deploy"] == false);
    CHECK(sc["redeploy_required"] == false);
    CHECK(sc["deploy"]["was_deployed"] == false);
    CHECK(sc["deploy"]["member_count"] == 2);
    CHECK(sc["deploy"]["fan_out"] == "dispatched");
    CHECK(sc["deploy"]["agents"] == 3);
    CHECK(sc["deploy"]["generation_bump"] == "applied");
    CHECK_FALSE(sc.contains("audit_persisted"));
    // The token in the answer is the one the deploy wrote.
    CHECK(sc["updated_at"] == t.baselines->get_baseline(id)->updated_at);
    const auto row = *t.baselines->get_baseline(id);
    CHECK(row.lifecycle == "deployed");
    CHECK(row.deployed_snapshot == R"(["g1","g2"])");
    CHECK(row.deployed_by == "tester");
    REQUIRE(t.pushes.size() == 1);
    CHECK(t.pushes[0].first.empty());
    CHECK(t.pushes[0].second);
    CHECK(t.mutations == 1);
    // One read for the gate; the deploy's own reads are the operation's.
    CHECK(t.precheck_calls == 1);
    CHECK(t.lifecycle_calls == 1);

    REQUIRE(t.domain.size() == 2);
    CHECK(t.domain[0].line() == std::string(kDeployAction) + "|attempted|GuaranteedState|" + id);
    CHECK(t.domain[0].detail == "if_match=" + std::to_string(token) + " approval=waived_observe_only");
    CHECK(t.domain[1].line() == std::string(kDeployAction) + "|success|GuaranteedState|" + id);
    CHECK(t.domain[1].detail.starts_with("Core deployed fleet-wide (agents=3, members=2)"));
    CHECK(t.domain[1].detail.find(" members_sha256=") != std::string::npos);
    t.check_rows_stamped_as_session();
    CHECK(count_rows(t.generic_rows, "mcp.deploy_guardian_baseline|success") == 1);
    // The gate and the handler each asked for GuaranteedState:Push; nothing asked for Write.
    CHECK(count_rows(t.perm_calls, "GuaranteedState:Push") >= 2);
    CHECK(count_rows(t.perm_calls, "GuaranteedState:Write") == 0);
}

TEST_CASE("deploy_guardian_baseline: an empty rule set needs the acknowledgement, and a refused call "
          "writes one denied row, no attempted row and mints no ticket",
          "[mcp][guardian_baseline_mcp][baseline_lifecycle]") {
    Twin t;
    const auto id = t.seed_baseline("Empty");
    const json refused = t.call_once("deploy_guardian_baseline", deploy_args(id));
    check_a4_refusal(refused, "no enabled Guard an agent can arm");
    CHECK(refused["error"]["data"]["remediation"].get<std::string>().find(
              "acknowledge_empty_rule_set") != std::string::npos);
    CHECK(t.baselines->get_baseline(id)->lifecycle == "draft");
    REQUIRE(t.domain.size() == 1);
    CHECK(t.domain[0].line() == std::string(kDeployAction) + "|denied|GuaranteedState|" + id);
    CHECK(count_rows(t.generic_rows, "mcp.deploy_guardian_baseline|denied") == 1);
    CHECK(t.pending_tickets() == 0);
    CHECK(t.lifecycle_calls == 0);
    CHECK(t.pushes.empty());

    // The same call with the acknowledgement deploys it (vacuously observe-only: no ticket).
    t.clear_audit();
    const json ok = t.call_once("deploy_guardian_baseline", deploy_args(id, {{"acknowledge_empty_rule_set", true}}));
    REQUIRE_FALSE(ok.contains("error"));
    CHECK(ok["result"]["structuredContent"]["deploy"]["member_count"] == 0);
    CHECK(t.baselines->get_baseline(id)->lifecycle == "deployed");
    CHECK(t.domain[0].detail == "ack_empty_rule_set=true approval=waived_observe_only");
    CHECK(t.pending_tickets() == 0);
}

TEST_CASE("deploy_guardian_baseline: a member that enforces needs a ticket bound to the member "
          "state; the approved ticket deploys and is spent",
          "[mcp][guardian_baseline_mcp][baseline_lifecycle][approval]") {
    Twin t;
    t.seed_armable_guard("g1");
    t.seed_armable_guard("g2", "audit");
    const auto id = t.seed_baseline("Core", {"g1", "g2"});

    const json first = t.call_once("deploy_guardian_baseline", deploy_args(id));
    REQUIRE(first.contains("error"));
    CHECK(first["error"]["code"] == mcp::kApprovalRequired);
    const std::string approval_id = first["error"]["data"]["approval_id"];
    const std::string remediation = first["error"]["data"]["remediation"];
    CHECK(remediation.find("GuaranteedState:Push") != std::string::npos);
    CHECK(remediation.find("member_state_sha256") != std::string::npos);
    CHECK(t.baselines->get_baseline(id)->lifecycle == "draft");
    CHECK(t.domain.empty()); // a mint writes the generic row only
    CHECK(t.pushes.empty());
    CHECK(t.lifecycle_calls == 0);

    const auto ticket = t.ticket_of(approval_id);
    REQUIRE(ticket.has_value());
    CHECK(ticket->definition_id == "mcp.deploy_guardian_baseline");
    CHECK(ticket->submitted_by == "tester");
    CHECK(ticket->scope_expression.starts_with("baseline=" + id + " member_state_sha256="));
    CHECK(ticket->scope_expression.find(" enforcing=1 observing=1 dropped_enforcing=0 binds=member_state_and_content\n") !=
          std::string::npos);
    CHECK(ticket->scope_expression.find("baseline_id") != std::string::npos); // the arguments follow

    // A second call is handed the same ticket.
    CHECK(mint_ticket(t, "deploy_guardian_baseline", deploy_args(id)) == approval_id);
    CHECK(t.pending_tickets() == 1);

    REQUIRE((*t.approvals)->approve(approval_id, "reviewer-bob", "ok"));
    const std::string approved_token = t.token_of(id);
    t.clear_audit();
    const json ok = t.call_once("deploy_guardian_baseline", deploy_args(id, {{"approval_id", approval_id}}));
    REQUIRE_FALSE(ok.contains("error"));
    CHECK(schema_violation(t.output_schema("deploy_guardian_baseline"), ok["result"]["structuredContent"]) == "");
    CHECK(t.baselines->get_baseline(id)->lifecycle == "deployed");
    CHECK(t.ticket_of(approval_id)->consumed_at != 0);
    REQUIRE_FALSE(t.domain.empty());
    CHECK(t.domain[0].detail == "if_match=" + approved_token + " approval=" + approval_id);
    CHECK(count_rows(t.generic_rows, "mcp.deploy_guardian_baseline|success") == 1);

    // The ticket is spent: the same call again is refused and deploys nothing more.
    t.pushes.clear();
    const json again = t.call_once("deploy_guardian_baseline", deploy_args(id, {{"approval_id", approval_id}}));
    REQUIRE(again.contains("error"));
    CHECK(again["error"]["code"] == mcp::kPermissionDenied);
    CHECK(again["error"]["message"] == "approval already used (one-time ticket)");
    CHECK(t.pushes.empty());
}

TEST_CASE("deploy_guardian_baseline: a pending ticket and a rejected ticket never deploy",
          "[mcp][guardian_baseline_mcp][baseline_lifecycle][approval]") {
    Twin t;
    t.seed_armable_guard("g1"); // an enforcing member: the deploy needs an approval
    const auto id = t.seed_baseline("Core", {"g1"});
    const std::string approval_id = mint_ticket(t, "deploy_guardian_baseline", deploy_args(id));
    REQUIRE_FALSE(approval_id.empty());

    // Pending: the call is handed the same ticket back and nothing is deployed.
    const json pending =
        t.call_once("deploy_guardian_baseline", deploy_args(id, {{"approval_id", approval_id}}));
    REQUIRE(pending.contains("error"));
    CHECK(pending["error"]["code"] == mcp::kApprovalRequired);
    CHECK(pending["error"]["data"]["approval_id"] == approval_id);
    CHECK(pending["error"]["data"]["remediation"].get<std::string>().find(
              "approval is still pending") != std::string::npos);
    CHECK(t.baselines->get_baseline(id)->lifecycle == "draft");
    CHECK(t.ticket_of(approval_id)->consumed_at == 0);
    CHECK(t.lifecycle_calls == 0);
    CHECK(t.pushes.empty());

    // Rejected: the answer is a permission refusal that names the status, nothing is deployed and
    // the ticket is not consumed.
    REQUIRE((*t.approvals)->reject(approval_id, "reviewer-bob", "no"));
    const json rejected =
        t.call_once("deploy_guardian_baseline", deploy_args(id, {{"approval_id", approval_id}}));
    REQUIRE(rejected.contains("error"));
    CHECK(rejected["error"]["code"] == mcp::kPermissionDenied);
    CHECK(rejected["error"]["message"] == "approval was rejected");
    CHECK(t.baselines->get_baseline(id)->lifecycle == "draft");
    CHECK(t.ticket_of(approval_id)->consumed_at == 0);
    CHECK(t.lifecycle_calls == 0);
    CHECK(t.pushes.empty());
}

TEST_CASE("deploy_guardian_baseline: a member state that changed after the approval no longer matches "
          "the ticket, and the ticket stays unspent",
          "[mcp][guardian_baseline_mcp][baseline_lifecycle][approval]") {
    Twin t;
    t.seed_armable_guard("g1");
    t.seed_armable_guard("g2", "audit");
    const auto id = t.seed_baseline("Core", {"g1", "g2"});
    const std::string approval_id = mint_ticket(t, "deploy_guardian_baseline", deploy_args(id));
    REQUIRE_FALSE(approval_id.empty());
    REQUIRE((*t.approvals)->approve(approval_id, "reviewer-bob", "ok"));

    // A member moves from audit to enforce after the approval: the digest the gate reads differs.
    t.set_mode("g2", "enforce");
    t.clear_audit();
    const json r = t.call_once("deploy_guardian_baseline", deploy_args(id, {{"approval_id", approval_id}}));
    REQUIRE(r.contains("error"));
    CHECK(r["error"]["code"] == mcp::kPermissionDenied);
    CHECK(r["error"]["message"].get<std::string>().find("does not match") != std::string::npos);
    CHECK(t.ticket_of(approval_id)->consumed_at == 0);
    CHECK(t.baselines->get_baseline(id)->lifecycle == "draft");
    CHECK(t.lifecycle_calls == 0);
    CHECK(t.pushes.empty());

    // A different if_match is a different subject too: the ticket is for the arguments it saw.
    t.set_mode("g2", "audit");
    const auto token = t.baselines->get_baseline(id)->updated_at;
    const json other = t.call_once(
        "deploy_guardian_baseline", deploy_args(id, {{"approval_id", approval_id}, {"if_match", std::to_string(token)}}));
    REQUIRE(other.contains("error"));
    CHECK(other["error"]["code"] == mcp::kPermissionDenied);
    CHECK(t.ticket_of(approval_id)->consumed_at == 0);
}

TEST_CASE("deploy_guardian_baseline: a member Guard edited after the approval no longer matches the "
          "ticket",
          "[mcp][guardian_baseline_mcp][baseline_lifecycle][approval][digest_content]") {
    Twin t;
    t.seed_armable_guard("g1");
    const auto id = t.seed_baseline("Core", {"g1"});
    const std::string approval_id = mint_ticket(t, "deploy_guardian_baseline", deploy_args(id));
    REQUIRE_FALSE(approval_id.empty());
    REQUIRE((*t.approvals)->approve(approval_id, "reviewer-bob", "ok"));

    // Editing a member's definition after the approval: no match, ticket untouched.
    {
        auto read = t.guards->get_rule("g1");
        REQUIRE((read.has_value() && read->has_value()));
        auto row = **read;
        const auto at = row.spec_json.find("\"4\"");
        REQUIRE(at != std::string::npos);
        row.spec_json.replace(at, 3, "\"5\"");
        REQUIRE(t.guards->update_rule(row));
    }
    t.clear_audit();
    const json r = t.call_once("deploy_guardian_baseline", deploy_args(id, {{"approval_id", approval_id}}));
    REQUIRE(r.contains("error"));
    CHECK(r["error"]["code"] == mcp::kPermissionDenied);
    CHECK(r["error"]["message"].get<std::string>().find("does not match") != std::string::npos);
    CHECK(t.ticket_of(approval_id)->consumed_at == 0);
    CHECK(t.baselines->get_baseline(id)->lifecycle == "draft");
    CHECK(t.lifecycle_calls == 0);
    CHECK(t.pushes.empty());

    // A request for the Guard as it reads now is a new ticket for the new content.
    const std::string fresh = mint_ticket(t, "deploy_guardian_baseline", deploy_args(id));
    REQUIRE_FALSE(fresh.empty());
    CHECK(fresh != approval_id);
}

TEST_CASE("deploy_guardian_baseline: an unrelated Guard edit leaves an approval in force",
          "[mcp][guardian_baseline_mcp][baseline_lifecycle][approval][digest_content]") {
    Twin t;
    t.seed_armable_guard("g1");
    t.seed_armable_guard("other", "audit");
    const auto id = t.seed_baseline("Core", {"g1"});
    const std::string approval_id = mint_ticket(t, "deploy_guardian_baseline", deploy_args(id));
    REQUIRE_FALSE(approval_id.empty());
    REQUIRE((*t.approvals)->approve(approval_id, "reviewer-bob", "ok"));
    t.set_mode("other", "enforce");
    t.clear_audit();
    const json ok = t.call_once("deploy_guardian_baseline", deploy_args(id, {{"approval_id", approval_id}}));
    REQUIRE_FALSE(ok.contains("error"));
    CHECK(t.baselines->get_baseline(id)->lifecycle == "deployed");
}

TEST_CASE("deploy_guardian_baseline: members that change between the gate and the snapshot are "
          "refused by the deploy itself",
          "[mcp][guardian_baseline_mcp][baseline_lifecycle][approval]") {
    SECTION("a ticketed deploy whose members move after the approval: the ticket is spent, nothing "
            "is deployed") {
        Twin t;
        t.seed_armable_guard("g1");
        t.seed_armable_guard("g2", "audit");
        const auto id = t.seed_baseline("Core", {"g1", "g2"});
        const std::string approval_id = mint_ticket(t, "deploy_guardian_baseline", deploy_args(id));
        REQUIRE_FALSE(approval_id.empty());
        REQUIRE((*t.approvals)->approve(approval_id, "reviewer-bob", "ok"));
        // After the gate read and consumed the ticket, a member's mode changes.
        t.before_lifecycle = [&t] { t.set_mode("g1", "audit"); };
        t.clear_audit();
        const json r = t.call_once("deploy_guardian_baseline", deploy_args(id, {{"approval_id", approval_id}}));
        check_a4_refusal(r, "changed after the approval");
        CHECK(t.baselines->get_baseline(id)->lifecycle == "draft");
        CHECK(t.pushes.empty());
        CHECK(t.ticket_of(approval_id)->consumed_at != 0);
        CHECK(count_rows(t.generic_rows, "mcp.deploy_guardian_baseline|denied") == 1);
        REQUIRE_FALSE(t.domain.empty());
        CHECK(t.domain.back().result == "denied");
        CHECK(t.domain.back().detail == "member set changed since approval");
    }
    SECTION("a waived deploy whose members start to enforce is refused: it now needs an approval") {
        Twin t;
        t.seed_armable_guard("g1", "audit");
        const auto id = t.seed_baseline("Core", {"g1"});
        t.before_lifecycle = [&t] { t.set_mode("g1", "enforce"); };
        const json r = t.call_once("deploy_guardian_baseline", deploy_args(id));
        check_a4_refusal(r, "needs an approval");
        CHECK(t.baselines->get_baseline(id)->lifecycle == "draft");
        CHECK(t.pushes.empty());
        CHECK(t.domain.back().detail == "approval now required");
    }
}

TEST_CASE("deploy_guardian_baseline: the waiver needs every member, enabled or not, and every dropped "
          "previous member in audit mode",
          "[mcp][guardian_baseline_mcp][baseline_lifecycle][approval][waiver]") {
    SECTION("a redeploy that drops an enforcing member needs a ticket that shows the count") {
        Twin t;
        t.seed_armable_guard("a1", "audit");
        t.seed_armable_guard("e1", "enforce");
        const auto id = t.seed_baseline("Core", {"a1", "e1"});
        t.deploy_directly(id);
        REQUIRE(t.baselines->set_members(id, {"a1"}).has_value());
        const std::string approval_id = mint_ticket(t, "deploy_guardian_baseline", deploy_args(id));
        REQUIRE_FALSE(approval_id.empty());
        const auto ticket = t.ticket_of(approval_id);
        REQUIRE(ticket.has_value());
        CHECK(ticket->scope_expression.find(" enforcing=0 observing=1 dropped_enforcing=1 binds=member_state_and_content\n") !=
              std::string::npos);
        CHECK(t.pushes.empty());
    }
    SECTION("a redeploy that drops only audit members is waived") {
        Twin t;
        t.seed_armable_guard("a1", "audit");
        t.seed_armable_guard("a2", "audit");
        const auto id = t.seed_baseline("Core", {"a1", "a2"});
        t.deploy_directly(id);
        REQUIRE(t.baselines->set_members(id, {"a1"}).has_value());
        const json r = t.call_once("deploy_guardian_baseline", deploy_args(id));
        REQUIRE_FALSE(r.contains("error"));
        CHECK(r["result"]["structuredContent"]["deploy"]["was_deployed"] == true);
        CHECK(t.baselines->get_baseline(id)->deployed_snapshot == R"(["a1"])");
    }
    SECTION("a waived redeploy whose dropped member starts to enforce is refused by the deploy") {
        Twin t;
        t.seed_armable_guard("a1", "audit");
        t.seed_armable_guard("a2", "audit");
        const auto id = t.seed_baseline("Core", {"a1", "a2"});
        t.deploy_directly(id);
        REQUIRE(t.baselines->set_members(id, {"a1"}).has_value());
        t.before_lifecycle = [&t] { t.set_mode("a2", "enforce"); };
        const json r = t.call_once("deploy_guardian_baseline", deploy_args(id));
        check_a4_refusal(r, "needs an approval");
        CHECK(t.baselines->get_baseline(id)->deployed_snapshot == R"(["a1","a2"])");
        CHECK(t.pushes.empty());
        CHECK(t.domain.back().detail == "approval now required");
    }
    SECTION("a disabled enforcing member needs a ticket") {
        Twin t;
        t.seed_armable_guard("a1", "audit");
        t.seed_armable_guard("off1", "enforce", /*enabled=*/false);
        const auto id = t.seed_baseline("Core", {"a1", "off1"});
        const std::string approval_id = mint_ticket(t, "deploy_guardian_baseline", deploy_args(id));
        REQUIRE_FALSE(approval_id.empty());
        CHECK(t.ticket_of(approval_id)->scope_expression.find(" enforcing=1 observing=1 ") !=
              std::string::npos);
    }
    SECTION("an unreadable previous snapshot needs a ticket that says so") {
        Twin t;
        t.seed_armable_guard("a1", "audit");
        const auto id = t.seed_baseline("Core", {"a1"});
        REQUIRE(t.baselines->mark_deployed(id, "not json", "bob").has_value());
        const std::string approval_id = mint_ticket(t, "deploy_guardian_baseline", deploy_args(id));
        REQUIRE_FALSE(approval_id.empty());
        CHECK(t.ticket_of(approval_id)->scope_expression.find(" previous_snapshot=unreadable binds=member_state_and_content\n") !=
              std::string::npos);
    }
    SECTION("zero members and an all-audit first deploy are still waived") {
        Twin t;
        t.seed_armable_guard("a1", "audit");
        const auto empty = t.seed_baseline("Empty");
        const json e = t.call_once("deploy_guardian_baseline", deploy_args(empty, {{"acknowledge_empty_rule_set", true}}));
        REQUIRE_FALSE(e.contains("error"));
        const auto one = t.seed_baseline("One", {"a1"});
        REQUIRE_FALSE(t.call_once("deploy_guardian_baseline", deploy_args(one)).contains("error"));
    }
}

TEST_CASE("deploy_guardian_baseline: a stale if_match, an unknown Baseline and a malformed if_match "
          "are refused before any ticket is minted or spent",
          "[mcp][guardian_baseline_mcp][baseline_lifecycle][approval]") {
    Twin t;
    t.seed_armable_guard("g1"); // enforcing: a clean call would need a ticket
    const auto id = t.seed_baseline("Core", {"g1"});
    const auto token = t.baselines->get_baseline(id)->updated_at;

    SECTION("stale if_match") {
        const json r = t.call_once("deploy_guardian_baseline", deploy_args(id, {{"if_match", std::to_string(token - 1)}}));
        check_a4_refusal(r, "changed since it was read");
        REQUIRE(t.domain.size() == 1);
        CHECK(t.domain[0].result == "denied");
        CHECK(t.domain[0].detail == "precondition failed");
    }
    SECTION("no such Baseline") {
        const json r = t.call_once("deploy_guardian_baseline", deploy_args("000000000000"));
        check_a4_refusal(r, "baseline not found");
        REQUIRE(t.domain.size() == 1);
        CHECK(t.domain[0].line() == std::string(kDeployAction) + "|denied|GuaranteedState|000000000000");
    }
    SECTION("malformed if_match") {
        const json r = t.call_once("deploy_guardian_baseline", deploy_args(id, {{"if_match", "not-a-number"}}));
        REQUIRE(r.contains("error"));
        CHECK(r["error"]["code"] == mcp::kInvalidParams);
        REQUIRE(t.domain.size() == 1);
        CHECK(t.domain[0].detail == "invalid if_match");
    }
    CHECK(t.pending_tickets() == 0);
    CHECK(t.lifecycle_calls == 0);
    CHECK(t.baselines->get_baseline(id)->lifecycle == "draft");
    CHECK(count_rows(t.generic_rows, "mcp.deploy_guardian_baseline|denied") == 1);
}

TEST_CASE("deploy_guardian_baseline: a ticketed call whose ticket was approved for a stale or missing "
          "acknowledgement is refused before the ticket is consumed",
          "[mcp][guardian_baseline_mcp][baseline_lifecycle][approval]") {
    Twin t;
    t.seed_armable_guard("g1");
    const auto id = t.seed_baseline("Core", {"g1"});
    const auto token = t.baselines->get_baseline(id)->updated_at;
    const json args = deploy_args(id, {{"if_match", std::to_string(token)}});
    const std::string approval_id = mint_ticket(t, "deploy_guardian_baseline", args);
    REQUIRE_FALSE(approval_id.empty());
    REQUIRE((*t.approvals)->approve(approval_id, "reviewer-bob", "ok"));
    // The Baseline moves on (a member change moves the version token): the gate refuses the stale
    // if_match before it looks at the ticket, so the approval is not burned.
    REQUIRE(t.baselines->set_members(id, {"g1"}).has_value());
    json recall = args;
    recall["approval_id"] = approval_id;
    const json r = t.call_once("deploy_guardian_baseline", recall);
    check_a4_refusal(r, "changed since it was read");
    CHECK(t.ticket_of(approval_id)->consumed_at == 0);
    CHECK(t.lifecycle_calls == 0);
}

TEST_CASE("deploy_guardian_baseline and delete_guardian_baseline: the loud permission check runs "
          "before any read, the tier and service scope refuse first, and nothing is minted",
          "[mcp][guardian_baseline_mcp][baseline_lifecycle][gate]") {
    struct Tool {
        const char* name;
        const char* pair;
    };
    for (const Tool& tool : {Tool{"deploy_guardian_baseline", "GuaranteedState:Push"}, Tool{"delete_guardian_baseline", "GuaranteedState:Delete"}}) {
        INFO(tool.name);
        SECTION(std::string(tool.name) + ": RBAC denied") {
            Twin t;
            t.seed_armable_guard("g1");
            const auto id = t.seed_baseline("Core", {"g1"});
            t.perm_deny = tool.pair;
            const auto res = t.post(json{{"jsonrpc", "2.0"}, {"method", "tools/call"}, {"id", 7},
                                         {"params", {{"name", tool.name},
                                                     {"arguments", {{"baseline_id", id}}}}}}
                                        .dump());
            REQUIRE(res);
            CHECK(res->status == 403); // the gate's own body, not an A4 -32602
            CHECK(t.precheck_calls == 0);
            CHECK(t.lifecycle_calls == 0);
            CHECK(t.pending_tickets() == 0);
            CHECK(t.domain.empty());
        }
        SECTION(std::string(tool.name) + ": operator tier") {
            Twin t;
            const auto id = t.seed_baseline("Core");
            t.tier = "operator";
            const json r = t.call_once(tool.name, {{"baseline_id", id}});
            REQUIRE(r.contains("error"));
            CHECK(r["error"]["code"] == mcp::kTierDenied);
            CHECK(t.precheck_calls == 0);
            CHECK(t.domain.empty());
        }
        SECTION(std::string(tool.name) + ": read-only tier") {
            Twin t;
            const auto id = t.seed_baseline("Core");
            t.tier = "readonly";
            const json r = t.call_once(tool.name, {{"baseline_id", id}});
            REQUIRE(r.contains("error"));
            CHECK(r["error"]["code"] == mcp::kTierDenied);
            CHECK(t.precheck_calls == 0);
        }
        SECTION(std::string(tool.name) + ": service-scoped token") {
            Twin t;
            const auto id = t.seed_baseline("Core");
            t.scope_service = "ci-service";
            const json r = t.call_once(tool.name, {{"baseline_id", id}});
            REQUIRE(r.contains("error"));
            CHECK(r["error"]["code"] == mcp::kPermissionDenied);
            CHECK(t.precheck_calls == 0);
            CHECK(t.pending_tickets() == 0);
            CHECK(t.domain.empty());
        }
        SECTION(std::string(tool.name) + ": the handler's own service-scope check") {
            Twin t;
            t.seed_armable_guard("g1", "audit");
            const auto id = t.seed_baseline("Core", {"g1"});
            // The scope shows on the handler's own session read only, so the call passes the
            // gate and the handler's check refuses it. A delete needs its ticket first.
            json args = {{"baseline_id", id}, {"acknowledge_empty_rule_set", true}};
            if (std::string(tool.name) == "delete_guardian_baseline") {
                const std::string approval_id = mint_ticket(t, tool.name, args);
                REQUIRE_FALSE(approval_id.empty());
                REQUIRE((*t.approvals)->approve(approval_id, "reviewer-bob", "ok"));
                args["approval_id"] = approval_id;
            }
            t.scope_service_in_session_fn = "ci-service";
            const json r = t.call_once(tool.name, args);
            REQUIRE(r.contains("error"));
            CHECK(r["error"]["code"] == mcp::kPermissionDenied);
            CHECK(r["error"]["message"] ==
                  "a service-scoped token cannot change Guardian Baselines");
            CHECK(t.pending_tickets() == 0);
            CHECK(t.baselines->get_baseline(id).has_value());
            CHECK(t.baselines->get_baseline(id)->lifecycle == "draft");
            CHECK(t.pushes.empty());
        }
    }
}

TEST_CASE("deploy_guardian_baseline: a no-op redeploy of an enforcing Baseline needs a fresh ticket",
          "[mcp][guardian_baseline_mcp][baseline_lifecycle][approval]") {
    Twin t;
    t.seed_armable_guard("g1", "enforce");
    const auto id = t.seed_baseline("Core", {"g1"});
    const std::string first = mint_ticket(t, "deploy_guardian_baseline", deploy_args(id));
    REQUIRE_FALSE(first.empty());
    REQUIRE((*t.approvals)->approve(first, "reviewer-bob", "ok"));
    const json deployed = t.call_once("deploy_guardian_baseline", deploy_args(id, {{"approval_id", first}}));
    REQUIRE_FALSE(deployed.contains("error"));
    CHECK(t.ticket_of(first)->consumed_at != 0);
    CHECK(t.pushes.size() == 1);

    // Nothing changed since, and the same call is a redeploy of the same members: the spent ticket
    // is no cover for it, so it asks for a new approval and sends nothing.
    t.pushes.clear();
    const std::string second = mint_ticket(t, "deploy_guardian_baseline", deploy_args(id));
    REQUIRE_FALSE(second.empty());
    CHECK(second != first);
    CHECK(t.ticket_of(second)->consumed_at == 0);
    CHECK(t.pushes.empty());
}

TEST_CASE("delete_guardian_baseline: a ticket for another tool, another Baseline, another caller, or "
          "one that is not approved never deletes",
          "[mcp][guardian_baseline_mcp][baseline_lifecycle][approval]") {
    Twin t;
    t.seed_armable_guard("g1", "audit");
    const auto a = t.seed_baseline("A", {"g1"});
    const auto b = t.seed_baseline("B", {"g1"});
    const json args_a = {{"baseline_id", a}, {"acknowledge_empty_rule_set", true}};
    const json args_b = {{"baseline_id", b}, {"acknowledge_empty_rule_set", true}};
    const std::string delete_a = mint_ticket(t, "delete_guardian_baseline", args_a);
    REQUIRE_FALSE(delete_a.empty());
    const auto expect_mismatch = [&](const json& r, std::string_view message =
                                         "approval_id does not match this tool and arguments") {
        REQUIRE(r.contains("error"));
        CHECK(r["error"]["code"] == mcp::kPermissionDenied);
        CHECK(r["error"]["message"] == message);
        CHECK(t.ticket_of(delete_a)->consumed_at == 0);
        CHECK(t.baselines->get_baseline(a).has_value());
        CHECK(t.baselines->get_baseline(b).has_value());
        CHECK(t.pushes.empty());
    };

    // Pending: the call is handed the same ticket back and nothing is deleted.
    json with_a = args_a;
    with_a["approval_id"] = delete_a;
    const json pending = t.call_once("delete_guardian_baseline", with_a);
    REQUIRE(pending.contains("error"));
    CHECK(pending["error"]["code"] == mcp::kApprovalRequired);
    CHECK(t.baselines->get_baseline(a).has_value());

    REQUIRE((*t.approvals)->approve(delete_a, "reviewer-bob", "ok"));
    // Another Baseline, and another tool, name a different subject.
    json with_b = args_b;
    with_b["approval_id"] = delete_a;
    {
        INFO("another Baseline");
        expect_mismatch(t.call_once("delete_guardian_baseline", with_b));
    }
    {
        // A deploy of an enforcing Baseline needs a ticket; a delete ticket is not one.
        INFO("another tool");
        t.seed_armable_guard("g2", "enforce");
        const auto enforcing = t.seed_baseline("E", {"g2"});
        json deploy_with_delete_ticket = {{"baseline_id", enforcing}, {"approval_id", delete_a}};
        expect_mismatch(t.call_once("deploy_guardian_baseline", deploy_with_delete_ticket));
        CHECK(t.baselines->get_baseline(enforcing)->lifecycle == "draft");
    }
    {
        // Another caller: the ticket is the submitter's.
        INFO("another caller");
        t.username = "mallory";
        // The answer is the generic one-time-ticket refusal, which does not say whose ticket it is.
        expect_mismatch(t.call_once("delete_guardian_baseline", with_a),
                        "approval already used (one-time ticket)");
        t.username = "tester";
    }

    // A rejected ticket never deletes.
    const std::string delete_b = mint_ticket(t, "delete_guardian_baseline", args_b);
    REQUIRE_FALSE(delete_b.empty());
    REQUIRE((*t.approvals)->reject(delete_b, "reviewer-bob", "no"));
    json with_rejected = args_b;
    with_rejected["approval_id"] = delete_b;
    const json rejected = t.call_once("delete_guardian_baseline", with_rejected);
    REQUIRE(rejected.contains("error"));
    CHECK(rejected["error"]["code"] == mcp::kPermissionDenied);
    CHECK(rejected["error"]["message"] == "approval was rejected");
    CHECK(t.baselines->get_baseline(b).has_value());
    CHECK(t.ticket_of(delete_b)->consumed_at == 0);

    // The one matching approved ticket deletes, once. (An expired ticket's refusal is the generic
    // C8 recall test "MCP recall: an approved ticket past its 7-day lifetime is refused as
    // expired" in test_mcp_server.cpp; the gate is shared.)
    const json ok = t.call_once("delete_guardian_baseline", with_a);
    REQUIRE_FALSE(ok.contains("error"));
    CHECK_FALSE(t.baselines->get_baseline(a).has_value());
    CHECK(t.ticket_of(delete_a)->consumed_at != 0);
}

TEST_CASE("delete_guardian_baseline: a ticketed call writes the approval id in its attempted row",
          "[mcp][guardian_baseline_mcp][baseline_lifecycle][approval]") {
    Twin t;
    const auto id = t.seed_baseline("Drafty");
    const std::string approval_id = mint_ticket(t, "delete_guardian_baseline", deploy_args(id));
    REQUIRE_FALSE(approval_id.empty());
    REQUIRE((*t.approvals)->approve(approval_id, "reviewer-bob", "ok"));
    const std::string approved_token = t.token_of(id);
    t.clear_audit();
    const json ok = t.call_once("delete_guardian_baseline", deploy_args(id, {{"approval_id", approval_id}}));
    REQUIRE_FALSE(ok.contains("error"));
    REQUIRE(t.domain.size() == 2);
    CHECK(t.domain[0].detail == "if_match=" + approved_token + " approval=" + approval_id);
}

TEST_CASE("delete_guardian_baseline: a ticketed tier whose call reaches the handler with no ticket "
          "fails closed and deletes nothing",
          "[mcp][guardian_baseline_mcp][baseline_lifecycle][approval]") {
    // The handler is driven directly, as a call that bypassed the approval gate would reach it.
    const auto records = mcp::guardian_baseline_tool_records();
    const auto rec = std::find_if(records.begin(), records.end(), [](const mcp::ToolRecord& r) {
        return std::string_view{r.name} == "delete_guardian_baseline";
    });
    REQUIRE(rec != records.end());

    int lifecycle_calls = 0;
    std::vector<std::string> rows;
    mcp::ToolDeps deps;
    deps.session_fn = [](const httplib::Request&) -> std::optional<auth::Session> {
        auth::Session s;
        s.username = "tester";
        s.role = auth::Role::admin;
        s.mcp_tier = "supervised";
        return s;
    };
    deps.audit_as_session_fn = [&rows](const httplib::Request&, const auth::Session&,
                                       const std::string&, const std::string&,
                                       const std::string& result, const std::string&,
                                       const std::string&, const std::string& detail) -> bool {
        rows.push_back(result + "|" + detail);
        return true;
    };
    deps.guardian_baseline_read_fn = [](const std::string&) {
        return std::expected<std::optional<gops::BaselineView>, std::string>{std::nullopt};
    };
    deps.guardian_baseline_lifecycle_fn =
        [&lifecycle_calls](gops::BaselineLifecycleAction, const std::string&,
                           const gops::BaselineLifecycleInput&, const std::string&,
                           std::function<bool()>) {
            ++lifecycle_calls;
            return gops::BaselineOpResult{};
        };

    httplib::Request req;
    httplib::Response res;
    const json id = 1;
    const json args = {{"baseline_id", "0123456789ab"}, {"acknowledge_empty_rule_set", true}};
    const std::string tier = "supervised";
    const mcp::ToolCallContext::PermFn perm = [](const httplib::Request&, httplib::Response&,
                                                 const std::string&, const std::string&) {
        return true;
    };
    std::vector<std::string> generic;
    const mcp::ToolCallContext::AuditFn audit = [&generic](const std::string& r,
                                                           const std::string& d) {
        generic.push_back(r + "|" + d);
        return true;
    };
    const mcp::ToolCallContext::A4ErrorFn a4 = [](int code, std::string_view message,
                                                  std::string_view, long retry, std::string_view,
                                                  bool) {
        return std::to_string(code) + "|" + std::string(message) + "|" + std::to_string(retry);
    };
    const mcp::ToolCallContext ctx{req, res, id, args, tier, perm, audit, a4, nullptr, &deps};
    rec->handler(ctx);

    CHECK(res.body == "-32603|service unavailable|-1");
    CHECK(lifecycle_calls == 0);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0] == "failure|approval missing");
    REQUIRE(generic.size() == 1);
    CHECK(generic[0] == "failure|approval missing; nothing changed");
}

TEST_CASE("deploy_guardian_baseline: an attempted row the audit store refuses changes nothing and "
          "answers a retryable internal error",
          "[mcp][guardian_baseline_mcp][baseline_lifecycle]") {
    Twin t;
    t.seed_armable_guard("g1", "audit");
    const auto id = t.seed_baseline("Core", {"g1"});
    t.domain_fail_result = "attempted";
    const json r = t.call_once("deploy_guardian_baseline", deploy_args(id));
    check_retryable(r, "audit log could not record the attempt");
    CHECK(t.baselines->get_baseline(id)->lifecycle == "draft");
    CHECK(t.pushes.empty());
    CHECK(t.mutations == 0);
    CHECK(count_rows(t.generic_rows, "mcp.deploy_guardian_baseline|failure") == 1);
}

TEST_CASE("deploy_guardian_baseline: a closing row that cannot be stored leaves the deploy in place "
          "and says so",
          "[mcp][guardian_baseline_mcp][baseline_lifecycle]") {
    Twin t;
    t.seed_armable_guard("g1", "audit");
    const auto id = t.seed_baseline("Core", {"g1"});
    t.domain_fail_result = "success";
    const json r = t.call_once("deploy_guardian_baseline", deploy_args(id));
    REQUIRE_FALSE(r.contains("error"));
    const json& sc = r["result"]["structuredContent"];
    CHECK(sc["audit_persisted"] == false);
    CHECK(schema_violation(t.output_schema("deploy_guardian_baseline"), sc) == "");
    CHECK(t.baselines->get_baseline(id)->lifecycle == "deployed");
}

TEST_CASE("deploy_guardian_baseline: a push that did not run is still a deploy and reads "
          "not_dispatched; a degraded push reads deferred",
          "[mcp][guardian_baseline_mcp][baseline_lifecycle]") {
    for (const auto& [push_result, token] : {std::pair<int, const char*>{-1, "not_dispatched"},
                                             std::pair<int, const char*>{-2, "deferred"}}) {
        INFO(token);
        Twin t;
        t.seed_armable_guard("g1", "audit");
        const auto id = t.seed_baseline("Core", {"g1"});
        t.push_result = push_result;
        const json r = t.call_once("deploy_guardian_baseline", deploy_args(id));
        REQUIRE_FALSE(r.contains("error"));
        const json& sc = r["result"]["structuredContent"];
        CHECK(sc["deploy"]["fan_out"] == token);
        CHECK(sc["deploy"]["agents"].is_null());
        CHECK(schema_violation(t.output_schema("deploy_guardian_baseline"), sc) == "");
        CHECK(t.baselines->get_baseline(id)->lifecycle == "deployed");
    }
}

TEST_CASE("deploy_guardian_baseline: a generation that could not be raised is visible in the answer "
          "and the rows",
          "[mcp][guardian_baseline_mcp][baseline_lifecycle][generation_bump]") {
    Twin t;
    t.seed_armable_guard("g1", "audit");
    const auto id = t.seed_baseline("Core", {"g1"});
    t.remove_generation_row();
    const json r = t.call_once("deploy_guardian_baseline", deploy_args(id));
    REQUIRE_FALSE(r.contains("error"));
    const json& sc = r["result"]["structuredContent"];
    CHECK(schema_violation(t.output_schema("deploy_guardian_baseline"), sc) == "");
    CHECK(sc["deploy"]["generation_bump"] == "failed");
    CHECK(sc["deploy"]["fan_out"] == "not_dispatched");
    CHECK(sc["deploy"]["agents"].is_null());
    CHECK(t.baselines->get_baseline(id)->lifecycle == "deployed");
    REQUIRE(t.domain.size() == 2);
    CHECK(t.domain[1].result == "degraded");
    CHECK(t.domain[1].detail.find(" generation_bump=failed") != std::string::npos);
}

TEST_CASE("deploy_guardian_baseline: a read-back that fails after the deploy says the deploy is "
          "applied and offers no retry",
          "[mcp][guardian_baseline_mcp][baseline_lifecycle]") {
    Twin t;
    t.seed_armable_guard("g1", "audit");
    const auto id = t.seed_baseline("Core", {"g1"});
    t.read_fails = true;
    const json r = t.call_once("deploy_guardian_baseline", deploy_args(id));
    check_internal_no_retry(r, "was deployed", "get_guardian_baseline");
    // A repeat after the read is safe and is also what raises a generation the fault may have
    // left unraised; the wording must not discourage it.
    const auto remediation = r["error"]["data"]["remediation"].get<std::string>();
    CHECK(remediation.find("a repeat after that read is safe") != std::string::npos);
    CHECK(remediation.find("policy generation") != std::string::npos);
    CHECK(remediation.find("deploys again") == std::string::npos);
    CHECK(t.baselines->get_baseline(id)->lifecycle == "deployed");
    CHECK(count_rows(t.generic_rows, "mcp.deploy_guardian_baseline|failure") == 1);
}

TEST_CASE("deploy_guardian_baseline and delete_guardian_baseline: unreadable arguments are refused "
          "with a fixed message and no store read",
          "[mcp][guardian_baseline_mcp][baseline_lifecycle]") {
    struct Case {
        const char* what;
        json args;
        const char* message_has;
    };
    const std::vector<Case> cases = {
        {"no baseline_id", json::object(), "baseline_id must be"},
        {"short baseline_id", {{"baseline_id", "abc"}}, "baseline_id must be"},
        {"upper-case baseline_id", {{"baseline_id", "ABCDEF012345"}}, "baseline_id must be"},
        {"numeric baseline_id", {{"baseline_id", 12}}, "baseline_id must be"},
        {"unknown argument", {{"baseline_id", "0123456789ab"}, {"bogus", 1}}, "unknown argument"},
        {"ack not a boolean",
         {{"baseline_id", "0123456789ab"}, {"acknowledge_empty_rule_set", "yes"}},
         "acknowledge_empty_rule_set must be a boolean"},
        {"if_match not a string", {{"baseline_id", "0123456789ab"}, {"if_match", 5}},
         "if_match must be a string"},
        {"approval_id not a string", {{"baseline_id", "0123456789ab"}, {"approval_id", 5}},
         "approval_id must be a string"},
    };
    for (const char* tool : {"deploy_guardian_baseline", "delete_guardian_baseline"}) {
        for (const auto& c : cases) {
            INFO(std::string(tool) + ": " + c.what);
            Twin t;
            const json r = t.call_once(tool, c.args);
            REQUIRE(r.contains("error"));
            CHECK(r["error"]["code"] == mcp::kInvalidParams);
            // The schema check ahead of a ticket answers the unreadable shapes; its text is the
            // validator's own, so only the code and the absence of a ticket and a store call are
            // pinned here.
            CHECK(t.pending_tickets() == 0);
            CHECK(t.lifecycle_calls == 0);
            CHECK(t.baseline_count() == 0);
        }
    }
}

TEST_CASE("deploy_guardian_baseline and delete_guardian_baseline: a handler reached without the "
          "approval gate's digest fails closed",
          "[mcp][guardian_baseline_mcp][baseline_lifecycle]") {
    // No precheck closure: the gate cannot read the Baseline, so it refuses before anything else.
    Twin t(Opts{.wire_precheck = false});
    const auto id = t.seed_baseline("Core");
    for (const char* tool : {"deploy_guardian_baseline", "delete_guardian_baseline"}) {
        const json r = t.call_once(tool, {{"baseline_id", id}});
        REQUIRE(r.contains("error"));
        CHECK(r["error"]["code"] == mcp::kInternalError);
        CHECK(r["error"]["data"]["retry_after_ms"].is_null());
    }
    CHECK(t.lifecycle_calls == 0);
    CHECK(t.baselines->get_baseline(id).has_value());
}

TEST_CASE("delete_guardian_baseline: a draft is removed with a ticket and no acknowledgement; "
          "nothing converges",
          "[mcp][guardian_baseline_mcp][baseline_lifecycle][approval]") {
    Twin t;
    t.seed_armable_guard("g1");
    const auto id = t.seed_baseline("Drafty", {"g1"});

    const json first = t.call_once("delete_guardian_baseline", deploy_args(id));
    REQUIRE(first.contains("error"));
    CHECK(first["error"]["code"] == mcp::kApprovalRequired);
    const std::string approval_id = first["error"]["data"]["approval_id"];
    CHECK(first["error"]["data"]["remediation"].get<std::string>().find("GuaranteedState:Delete") !=
          std::string::npos);
    const auto ticket = t.ticket_of(approval_id);
    REQUIRE(ticket.has_value());
    CHECK(ticket->definition_id == "mcp.delete_guardian_baseline");
    // A delete carries no member digest: its subject names the Baseline it was approved for.
    CHECK(ticket->scope_expression.starts_with("baseline=" + id + " lifecycle=draft updated_at=" +
                                               t.token_of(id) + " snapshot_sha256=" +
                                               kEmptySha256 + " name=Drafty\n"));
    CHECK(t.baselines->get_baseline(id).has_value());

    REQUIRE((*t.approvals)->approve(approval_id, "reviewer-bob", "ok"));
    const std::string approved_token = t.token_of(id);
    t.clear_audit();
    const json ok = t.call_once("delete_guardian_baseline", deploy_args(id, {{"approval_id", approval_id}}));
    REQUIRE_FALSE(ok.contains("error"));
    const json& sc = ok["result"]["structuredContent"];
    CHECK(schema_violation(t.output_schema("delete_guardian_baseline"), sc) == "");
    CHECK(sc["baseline_id"] == id);
    CHECK(sc["name"] == "Drafty");
    CHECK(sc["was_deployed"] == false);
    CHECK(sc["fan_out"] == "not_applicable");
    CHECK(sc["agents"].is_null());
    CHECK_FALSE(sc.contains("generation_bump")); // a draft changes nothing the fleet enforces
    CHECK_FALSE(t.baselines->get_baseline(id).has_value());
    CHECK(t.pushes.empty());
    REQUIRE(t.domain.size() == 2);
    CHECK(t.domain[0].line() == std::string(kDeleteAction) + "|attempted|GuaranteedState|" + id);
    CHECK(t.domain[0].detail == "if_match=" + approved_token + " approval=" + approval_id);
    CHECK(t.domain[1].line() == std::string(kDeleteAction) + "|success|GuaranteedState|" + id);
    CHECK(t.domain[1].detail == "Drafty (draft)");
    t.check_rows_stamped_as_session();
    CHECK(count_rows(t.generic_rows, "mcp.delete_guardian_baseline|success") == 1);
    CHECK(t.ticket_of(approval_id)->consumed_at != 0);
}

TEST_CASE("delete_guardian_baseline: a ticket is bound to the Baseline's lifecycle and version",
          "[mcp][guardian_baseline_mcp][baseline_lifecycle][approval][delete_binding]") {
    const json ack = {{"acknowledge_empty_rule_set", true}};

    SECTION("a ticket approved for a draft does not delete the Baseline once it is deployed") {
        Twin t;
        t.seed_armable_guard("g1");
        const auto id = t.seed_baseline("Core", {"g1"});
        const json args = deploy_args(id, ack);
        const std::string approval_id = mint_ticket(t, "delete_guardian_baseline", args);
        REQUIRE_FALSE(approval_id.empty());
        CHECK(t.ticket_of(approval_id)->scope_expression.find(" lifecycle=draft ") !=
              std::string::npos);
        REQUIRE((*t.approvals)->approve(approval_id, "reviewer-bob", "ok"));
        t.deploy_directly(id);
        json recall = args;
        recall["approval_id"] = approval_id;
        t.clear_audit();
        const json r = t.call_once("delete_guardian_baseline", recall);
        REQUIRE(r.contains("error"));
        CHECK(r["error"]["code"] == mcp::kPermissionDenied);
        CHECK(r["error"]["message"].get<std::string>().find("does not match") != std::string::npos);
        CHECK(t.ticket_of(approval_id)->consumed_at == 0);
        CHECK(t.baselines->get_baseline(id).has_value());
        CHECK(t.pushes.empty());
        // A new request shows the Baseline as live.
        const std::string fresh = mint_ticket(t, "delete_guardian_baseline", args);
        REQUIRE_FALSE(fresh.empty());
        CHECK(fresh != approval_id);
        CHECK(t.ticket_of(fresh)->scope_expression.find(" lifecycle=deployed ") != std::string::npos);
    }
    SECTION("a ticket approved for a Baseline that was edited afterwards does not match") {
        Twin t;
        t.seed_armable_guard("g1");
        t.seed_armable_guard("g2");
        const auto id = t.seed_baseline("Core", {"g1"});
        const json args = deploy_args(id);
        const std::string approval_id = mint_ticket(t, "delete_guardian_baseline", args);
        REQUIRE_FALSE(approval_id.empty());
        REQUIRE((*t.approvals)->approve(approval_id, "reviewer-bob", "ok"));
        // The Baseline's version token moves (a member is added).
        auto ops = t.lifecycle_ops();
        ops.actor_fn = []() -> std::optional<std::string> { return std::string("seed"); };
        gops::BaselineWriteInput edit;
        edit.member_rule_ids = std::vector<std::string>{"g1", "g2"};
        edit.expected_updated_at = std::stoll(t.token_of(id));
        REQUIRE(gops::update_baseline(ops, id, edit).status == gops::BaselineOpStatus::Ok);
        json recall = args;
        recall["approval_id"] = approval_id;
        t.clear_audit();
        const json r = t.call_once("delete_guardian_baseline", recall);
        REQUIRE(r.contains("error"));
        CHECK(r["error"]["code"] == mcp::kPermissionDenied);
        CHECK(t.ticket_of(approval_id)->consumed_at == 0);
        CHECK(t.baselines->get_baseline(id).has_value());
    }
    SECTION("a name that spells a field of the line does not change the line's own fields") {
        Twin t;
        t.seed_armable_guard("g1");
        const auto id = t.seed_baseline("x lifecycle=deployed updated_at=0 ", {"g1"});
        const std::string approval_id =
            mint_ticket(t, "delete_guardian_baseline", deploy_args(id));
        REQUIRE_FALSE(approval_id.empty());
        const std::string subject = t.ticket_of(approval_id)->scope_expression;
        CHECK(subject.starts_with("baseline=" + id + " lifecycle=draft updated_at=" +
                                  t.token_of(id) + " snapshot_sha256=" + kEmptySha256 +
                                  " name=x_lifecycle_deployed_updated_at_0\n"));
        // The only `lifecycle=` and `updated_at=` in the line are the server's own.
        CHECK(subject.find(" lifecycle=") == subject.rfind(" lifecycle="));
        CHECK(subject.find(" updated_at=") == subject.rfind(" updated_at="));
    }
    SECTION("an unchanged Baseline still deletes with its ticket") {
        Twin t;
        t.seed_armable_guard("g1");
        const auto id = t.seed_baseline("Core", {"g1"});
        const json args = deploy_args(id);
        const std::string approval_id = mint_ticket(t, "delete_guardian_baseline", args);
        REQUIRE_FALSE(approval_id.empty());
        REQUIRE((*t.approvals)->approve(approval_id, "reviewer-bob", "ok"));
        json recall = args;
        recall["approval_id"] = approval_id;
        REQUIRE_FALSE(t.call_once("delete_guardian_baseline", recall).contains("error"));
        CHECK_FALSE(t.baselines->get_baseline(id).has_value());
    }
}

TEST_CASE("delete_guardian_baseline: a deployed Baseline needs the acknowledgement before any ticket, "
          "then converges the fleet",
          "[mcp][guardian_baseline_mcp][baseline_lifecycle][approval]") {
    Twin t;
    t.seed_armable_guard("g1");
    const auto id = t.seed_baseline("Live", {"g1"});
    t.deploy_directly(id);

    const json refused = t.call_once("delete_guardian_baseline", deploy_args(id));
    check_a4_refusal(refused, "the Baseline is deployed");
    CHECK(refused["error"]["data"]["remediation"].get<std::string>().find(
              "acknowledge_empty_rule_set") != std::string::npos);
    CHECK(t.pending_tickets() == 0);
    CHECK(t.baselines->get_baseline(id).has_value());
    REQUIRE(t.domain.size() == 1);
    CHECK(t.domain[0].detail == "deployed baseline delete not acknowledged");

    const json args = deploy_args(id, {{"acknowledge_empty_rule_set", true}});
    const std::string approval_id = mint_ticket(t, "delete_guardian_baseline", args);
    REQUIRE_FALSE(approval_id.empty());
    REQUIRE((*t.approvals)->approve(approval_id, "reviewer-bob", "ok"));
    const std::string approved_token = t.token_of(id);
    t.clear_audit();
    json recall = args;
    recall["approval_id"] = approval_id;
    const json ok = t.call_once("delete_guardian_baseline", recall);
    REQUIRE_FALSE(ok.contains("error"));
    const json& sc = ok["result"]["structuredContent"];
    CHECK(schema_violation(t.output_schema("delete_guardian_baseline"), sc) == "");
    CHECK(sc["was_deployed"] == true);
    CHECK(sc["fan_out"] == "dispatched");
    CHECK(sc["agents"] == 3);
    CHECK(sc["generation_bump"] == "applied");
    CHECK_FALSE(t.baselines->get_baseline(id).has_value());
    REQUIRE(t.pushes.size() == 1);
    CHECK(t.pushes[0].second); // a full sync
    CHECK(t.domain[0].detail ==
          "if_match=" + approved_token + " ack_empty_rule_set=true approval=" + approval_id);
    CHECK(t.domain[1].detail.starts_with("Live (was deployed; reconciled agents=3) members=1 "
                                         "members_sha256="));
}

TEST_CASE("delete_guardian_baseline: a stale if_match and an unknown Baseline are refused before a "
          "ticket exists; a Baseline that changes after the gate read is refused by the delete",
          "[mcp][guardian_baseline_mcp][baseline_lifecycle][approval]") {
    Twin t;
    const auto id = t.seed_baseline("Core");
    const auto token = t.baselines->get_baseline(id)->updated_at;

    check_a4_refusal(t.call_once("delete_guardian_baseline", deploy_args(id, {{"if_match", std::to_string(token + 5)}})),
                     "changed since it was read");
    check_a4_refusal(t.call_once("delete_guardian_baseline", deploy_args("000000000000")), "baseline not found");
    CHECK(t.pending_tickets() == 0);
    CHECK(t.baselines->get_baseline(id).has_value());

    // The delete compares the version of the row it read even when the caller sent no token.
    const std::string approval_id = mint_ticket(t, "delete_guardian_baseline", deploy_args(id));
    REQUIRE_FALSE(approval_id.empty());
    REQUIRE((*t.approvals)->approve(approval_id, "reviewer-bob", "ok"));
    // The change lands after the operation read the row and stored its attempted row.
    t.after_attempt = [&] {
        REQUIRE(t.baselines->update_baseline_atomic(id, std::nullopt, "changed after the read",
                                                    "tester", std::nullopt));
    };
    const json r = t.call_once("delete_guardian_baseline", deploy_args(id, {{"approval_id", approval_id}}));
    check_a4_refusal(r, "changed since it was read");
    CHECK(t.baselines->get_baseline(id).has_value());
}

TEST_CASE("a ticketed deploy or delete is held to the Baseline version the gate read",
          "[mcp][guardian_baseline_mcp][baseline_lifecycle][approval][gate_version]") {
    const char* tools[] = {"deploy_guardian_baseline", "delete_guardian_baseline"};
    for (const char* tool : tools) {
        SECTION(std::string(tool) + ": a Baseline changed between the gate read and the call, no if_match") {
            Twin t;
            t.seed_armable_guard("g1");
            const auto id = t.seed_baseline("Core", {"g1"});
            const std::string approval_id = mint_ticket(t, tool, deploy_args(id));
            REQUIRE_FALSE(approval_id.empty());
            REQUIRE((*t.approvals)->approve(approval_id, "reviewer-bob", "ok"));
            // The Baseline row changes after the gate read it; the members do not.
            t.before_lifecycle = [&] {
                REQUIRE(t.baselines->update_baseline_atomic(id, std::nullopt, "changed after approval",
                                                            "tester", std::nullopt));
            };
            t.clear_audit();
            const json r = t.call_once(tool, deploy_args(id, {{"approval_id", approval_id}}));
            check_a4_refusal(r, "changed since it was read");
            CHECK(t.baselines->get_baseline(id)->lifecycle == "draft");
            CHECK(t.baselines->get_baseline(id).has_value());
            CHECK(t.pushes.empty());
        }
        SECTION(std::string(tool) + ": an unchanged Baseline goes through with the same ticket") {
            Twin t;
            t.seed_armable_guard("g1");
            const auto id = t.seed_baseline("Core", {"g1"});
            const std::string approval_id = mint_ticket(t, tool, deploy_args(id));
            REQUIRE_FALSE(approval_id.empty());
            REQUIRE((*t.approvals)->approve(approval_id, "reviewer-bob", "ok"));
            t.clear_audit();
            const json r = t.call_once(tool, deploy_args(id, {{"approval_id", approval_id}}));
            CHECK_FALSE(r.contains("error"));
        }
    }
}

TEST_CASE("delete_guardian_baseline: the attempted row and a refused closing row follow the write "
          "tools' audit contract",
          "[mcp][guardian_baseline_mcp][baseline_lifecycle][approval]") {
    SECTION("an attempted row the audit store refuses changes nothing") {
        Twin t;
        const auto id = t.seed_baseline("Core");
        const std::string approval_id = mint_ticket(t, "delete_guardian_baseline", deploy_args(id));
        REQUIRE_FALSE(approval_id.empty());
        REQUIRE((*t.approvals)->approve(approval_id, "reviewer-bob", "ok"));
        t.domain_fail_result = "attempted";
        const json r = t.call_once("delete_guardian_baseline", deploy_args(id, {{"approval_id", approval_id}}));
        check_retryable(r, "audit log could not record the attempt");
        CHECK(t.baselines->get_baseline(id).has_value());
    }
    SECTION("a closing row that cannot be stored leaves the delete in place and says so") {
        Twin t;
        const auto id = t.seed_baseline("Core");
        const std::string approval_id = mint_ticket(t, "delete_guardian_baseline", deploy_args(id));
        REQUIRE((*t.approvals)->approve(approval_id, "reviewer-bob", "ok"));
        t.domain_fail_result = "success";
        const json r = t.call_once("delete_guardian_baseline", deploy_args(id, {{"approval_id", approval_id}}));
        REQUIRE_FALSE(r.contains("error"));
        CHECK(r["result"]["structuredContent"]["audit_persisted"] == false);
        CHECK_FALSE(t.baselines->get_baseline(id).has_value());
    }
}

TEST_CASE("deploy_guardian_baseline and delete_guardian_baseline: every operation status maps to one "
          "A4 answer, with a retry hint only where a repeat can succeed",
          "[mcp][guardian_baseline_mcp][baseline_lifecycle]") {
    using S = gops::BaselineOpStatus;
    struct Case {
        S status;
        std::string error;
        int code;
        bool retry;
        const char* message_has;
    };
    const std::vector<Case> cases = {
        {S::StoreUnavailable, "", mcp::kInternalError, true, "nothing was changed"},
        {S::ReadDegraded, "", mcp::kInternalError, true, "nothing was changed"},
        {S::MemberReadDegraded, "", mcp::kInternalError, true, "nothing was changed"},
        {S::StoreFailure, "secret store text", mcp::kInternalError, false, "store unavailable"},
        {S::StoreFailure, std::string(kBaselineRowGonePrefix) + " gone", mcp::kInvalidParams,
         false, "baseline not found"},
        {S::NotFound, "", mcp::kInvalidParams, false, "baseline not found"},
        {S::Invalid, "bad input text", mcp::kInvalidParams, false, "bad input text"},
        {S::Conflict, std::string(kConflictPrefix) + "taken", mcp::kInvalidParams,
         false, "taken"},
        {S::ActorUnavailable, "", mcp::kInternalError, false, "acting principal unavailable"},
        {S::PreconditionFailed, "", mcp::kInvalidParams, false, "changed since it was read"},
        {S::PreconditionRequired, "", mcp::kInvalidParams, false, "if_match is required"},
        {S::OutcomeUnconfirmed, "x", mcp::kInternalError, false, "not confirmed"},
        {S::EmptyRuleSetNotAcknowledged, "", mcp::kInvalidParams, false, "no enabled Guard"},
        {S::MemberSetChanged, "", mcp::kInvalidParams, false, "changed after the approval"},
        {S::ApprovalNowRequired, "", mcp::kInvalidParams, false, "needs an approval"},
    };
    for (const char* tool : {"deploy_guardian_baseline", "delete_guardian_baseline"}) {
        for (const auto& c : cases) {
            INFO(std::string(tool) + " status " + std::to_string(static_cast<int>(c.status)) + " " +
                 c.error);
            Twin t;
            t.seed_armable_guard("g1", "audit");
            const auto id = t.seed_baseline("Core", {"g1"});
            json args = {{"baseline_id", id}};
            // A deploy of audit members needs no ticket; a delete of a draft needs one and no
            // acknowledgement.
            if (std::string(tool) == "delete_guardian_baseline") {
                const std::string approval_id = mint_ticket(t, tool, args);
                REQUIRE_FALSE(approval_id.empty());
                REQUIRE((*t.approvals)->approve(approval_id, "reviewer-bob", "ok"));
                args["approval_id"] = approval_id;
                t.clear_audit();
            }
            t.lifecycle_override = [&c, &id]() -> std::optional<gops::BaselineOpResult> {
                gops::BaselineOpResult r;
                r.status = c.status;
                r.error = c.error;
                r.baseline_id = id;
                return r;
            };
            const json r = t.call_once(tool, args);
            REQUIRE(r.contains("error"));
            CHECK(r["error"]["code"] == c.code);
            // The empty-rule-set refusal reads differently for a delete.
            const std::string needle =
                (c.status == S::EmptyRuleSetNotAcknowledged && std::string(tool) == "delete_guardian_baseline")
                    ? "the Baseline is deployed"
                    : c.message_has;
            CHECK(r["error"]["message"].get<std::string>().find(needle) != std::string::npos);
            if (c.retry)
                CHECK(r["error"]["data"]["retry_after_ms"] == mcp::kMcpStoreFaultRetryMs);
            else
                CHECK(r["error"]["data"]["retry_after_ms"].is_null());
            // The store's own text is never echoed to the caller for a fault.
            CHECK(r["error"]["message"].get<std::string>().find("secret store text") ==
                  std::string::npos);
            REQUIRE_FALSE(t.domain.empty());
            CHECK(t.baselines->get_baseline(id).has_value());
        }
    }
}

TEST_CASE("deploy_guardian_baseline: a precheck that cannot read the "
          "members answers a retryable store fault, writes a failure row and mints no ticket",
          "[mcp][guardian_baseline_mcp][baseline_lifecycle][approval]") {
    Twin t;
    t.seed_armable_guard("g1");
    const auto id = t.seed_baseline("Core", {"g1"});
    t.drop_member_table();
    const json r = t.call_once("deploy_guardian_baseline", deploy_args(id));
    // Nothing was written and no approval was minted or spent, so the answer says so and offers
    // a retry hint like the sibling tools' store faults.
    REQUIRE(r.contains("error"));
    CHECK(r["error"]["code"] == mcp::kInternalError);
    CHECK(r["error"]["message"] ==
          "Guardian Baseline store unavailable; nothing was changed and no approval was spent");
    CHECK(r["error"]["data"]["retry_after_ms"] == mcp::kMcpStoreFaultRetryMs);
    CHECK(r["error"]["data"]["remediation"] == "retry shortly");
    REQUIRE(t.domain.size() == 1);
    CHECK(t.domain[0].result == "failure");
    CHECK(t.domain[0].detail == "store unavailable");
    CHECK(count_rows(t.generic_rows, "mcp.deploy_guardian_baseline|failure") == 1);
    CHECK(t.pending_tickets() == 0);
    CHECK(t.lifecycle_calls == 0);
}
