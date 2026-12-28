/// @file test_mcp_tools_guardian_baseline.cpp
/// The Guardian Baseline write MCP twins (mcp_tools_guardian_baseline.cpp):
/// `create_guardian_baseline` and `update_guardian_baseline`.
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
