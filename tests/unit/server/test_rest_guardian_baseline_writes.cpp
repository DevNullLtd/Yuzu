/**
 * test_rest_guardian_baseline_writes.cpp -- POST /api/v1/guaranteed-state/baselines,
 * PUT /api/v1/guaranteed-state/baselines/{baseline_id}, POST .../{baseline_id}/deploy and
 * DELETE .../{baseline_id} through TestRouteSink, with real Postgres Baseline and Guard stores
 * behind stub gates.
 *
 * Disclosed fakes: auth_fn, perm_fn, step_up_fn and audit_fn are stubs (the audit stub records
 * every row and can refuse one by result). The real gates over a real RbacStore are in
 * test_rest_guardian_baseline_writes_real_gate_authz.cpp. The stores, the shared operations and the
 * handlers are real.
 *
 * What is pinned: the status and the whole body of every answer, the audit rows each answer leaves
 * (an `attempted` row before the first change, one closing row after), the gate order and the
 * refusals that change nothing.
 */

#include "baseline_commit_fault.hpp"
#include "baseline_store.hpp"
#include "guaranteed_state_store.hpp"
#include "guardian_baseline_ops_types.hpp"
#include "mfa_step_up.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "rest_api_v1.hpp"
#include "test_route_sink.hpp"

#include "../test_helpers.hpp"

#include "guardian_baseline_lifecycle_metric.hpp"
#include <yuzu/metrics.hpp>

#include <catch2/catch_test_macros.hpp>
#include <libpq-fe.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <type_traits>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

using namespace yuzu::server;
using nlohmann::json;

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

constexpr const char* kBaselines = "/api/v1/guaranteed-state/baselines";
constexpr const char* kCreateAction = "guaranteed_state.baseline.create";
constexpr const char* kUpdateAction = "guaranteed_state.baseline.update";
constexpr const char* kDeployAction = "guaranteed_state.baseline.deploy";
constexpr const char* kDeleteAction = "guaranteed_state.baseline.delete";

struct AuditRow {
    std::string action, result, target_type, target_id, detail;
    /// Who the row names: the session a session-bound writer was handed, or, for a row written
    /// through the re-resolving writer, whoever the request resolves to at that moment.
    std::string actor;
};

struct Harness {
    std::optional<yuzu::test::PostgresTestDb> gs_db;
    std::optional<pg::PgPool> gs_pool;
    std::optional<yuzu::test::PostgresTestDb> bl_db;
    std::optional<pg::PgPool> bl_pool;
    std::optional<pg::PgPool> closed_pool;
    std::unique_ptr<GuaranteedStateStore> gs;
    std::unique_ptr<BaselineStore> baselines;
    std::unique_ptr<BaselineStore> closed_baselines;

    // Stub session and gates.
    std::string session_user{"alice"};
    std::string session_auth_source{"api_token"};
    std::string session_scope_service;
    std::string session_mcp_tier;
    bool grant_perms{true};
    std::vector<std::string> perm_calls;
    bool step_up_ok{true};
    std::vector<std::string> step_up_actions;
    // Audit stub.
    std::vector<AuditRow> audit;
    std::vector<std::string> audit_fail_results; // a row with one of these results is not stored
    /// Runs right after a row with result `attempted` is stored: the window in which a session
    /// can end, a grant can be withdrawn or another editor can change the Baseline.
    std::function<void()> after_attempt;
    /// Runs right after a row with any other result is stored: the window between a closing row
    /// and the read-back that follows it.
    std::function<void()> after_closing;
    bool session_gone{false}; // auth_fn answers nothing (and writes no status of its own)
    int mutations{0};
    int push_calls{0};
    /// What the stub fleet push answers (an agent count, -1 or -2), and what it was asked.
    int push_return{0};
    std::vector<std::pair<std::string, bool>> push_args;

    yuzu::MetricsRegistry metrics; // outlives the routes that count into it
    RestApiV1 api;
    yuzu::server::test::TestRouteSink sink; // declared AFTER the route owner it registers

    explicit Harness(bool wire_baselines = true, bool wire_closed_store = false,
                     bool wire_session_audit = true) {
        if (yuzu::test::pg_admin_dsn_env() == nullptr)
            SKIP("YUZU_TEST_POSTGRES_DSN not set - Postgres test skipped");
        gs_db.emplace(guardianstate_tpl);
        REQUIRE(gs_db->available());
        gs_pool.emplace(pg::PgPool::Options{.conninfo = gs_db->dsn(), .size = 4});
        REQUIRE(gs_pool->valid());
        gs = std::make_unique<GuaranteedStateStore>(*gs_pool);
        REQUIRE(gs->is_open());
        bl_db.emplace(baselinestore_tpl);
        REQUIRE(bl_db->available());
        bl_pool.emplace(pg::PgPool::Options{.conninfo = bl_db->dsn(), .size = 4});
        REQUIRE(bl_pool->valid());
        baselines = std::make_unique<BaselineStore>(*bl_pool);
        REQUIRE(baselines->is_open());
        baselines->set_on_baseline_mutation([this] { ++mutations; });
        if (wire_closed_store) {
            closed_pool.emplace(pg::PgPool::Options{
                .conninfo = "host=192.0.2.1 port=1 connect_timeout=1", .size = 1});
            closed_baselines = std::make_unique<BaselineStore>(*closed_pool);
            REQUIRE_FALSE(closed_baselines->is_open());
        }

        auto auth_fn = [this](const httplib::Request&,
                              httplib::Response&) -> std::optional<auth::Session> {
            if (session_gone)
                return std::nullopt;
            auth::Session s;
            s.username = session_user;
            s.role = auth::Role::admin;
            s.auth_source = session_auth_source;
            s.token_scope_service = session_scope_service;
            s.mcp_tier = session_mcp_tier;
            return s;
        };
        auto perm_fn = [this](const httplib::Request&, httplib::Response& res,
                              const std::string& type, const std::string& op) -> bool {
            perm_calls.push_back(type + ":" + op);
            if (grant_perms)
                return true;
            res.status = 403;
            return false;
        };
        auto audit_fn = [this](const httplib::Request&, const std::string& action,
                               const std::string& result, const std::string& target_type,
                               const std::string& target_id, const std::string& detail) -> bool {
            if (std::find(audit_fail_results.begin(), audit_fail_results.end(), result) !=
                audit_fail_results.end())
                return false;
            audit.push_back({action, result, target_type, target_id, detail, session_user});
            if (result == "attempted" && after_attempt)
                after_attempt();
            else if (result != "attempted" && after_closing)
                after_closing();
            return true;
        };
        // The session-bound writer the routes use in production: the row names the session it
        // was handed, whatever the request resolves to by then.
        if (wire_session_audit)
            api.set_audit_as_session_fn(
                [this](const httplib::Request&, const auth::Session& session, const std::string&,
                       const std::string& action, const std::string& result,
                       const std::string& target_type, const std::string& target_id,
                       const std::string& detail) -> bool {
                    if (std::find(audit_fail_results.begin(), audit_fail_results.end(), result) !=
                        audit_fail_results.end())
                        return false;
                    audit.push_back(
                        {action, result, target_type, target_id, detail, session.username});
                    if (result == "attempted" && after_attempt)
                        after_attempt();
                    else if (result != "attempted" && after_closing)
                        after_closing();
                    return true;
                });
        StepUpFn step_up = [this](const httplib::Request&, httplib::Response& res,
                                  const auth::Session&, const std::string& action) -> bool {
            step_up_actions.push_back(action);
            if (step_up_ok)
                return true;
            res.status = 401;
            res.set_content(R"({"error":{"code":401,"message":"step-up required"}})",
                            "application/json");
            return false;
        };
        BaselineStore* wired = wire_baselines
                                   ? baselines.get()
                                   : (wire_closed_store ? closed_baselines.get() : nullptr);
        api.register_routes(
            sink, auth_fn, perm_fn, audit_fn, /*rbac_store=*/nullptr, /*mgmt=*/nullptr,
            /*token_store=*/nullptr, /*quarantine_store=*/nullptr, /*response_store=*/nullptr,
            /*instruction_store=*/nullptr, /*execution_tracker=*/nullptr,
            /*schedule_engine=*/nullptr, /*approval_manager=*/nullptr, /*tag_store=*/nullptr,
            /*audit_store=*/nullptr, /*tag_push_fn=*/{}, /*inventory_store=*/nullptr,
            /*product_pack_store=*/nullptr, /*sw_deploy_store=*/nullptr,
            /*device_token_store=*/nullptr, /*license_store=*/nullptr, gs.get(),
            /*metrics_registry=*/&metrics, /*session_revoke_fn=*/{},
            /*execution_event_bus=*/nullptr, /*result_set_store=*/nullptr,
            /*command_dispatch_fn=*/{}, step_up,
            /*guardian_push_fn=*/
            RestApiV1::GuardianPushFn{[this](const std::string& scope, bool full_sync, bool,
                                             const guardian::PushIntentFn&) {
                ++push_calls;
                push_args.emplace_back(scope, full_sync);
                return push_return;
            }},
            /*dex_perf_fn=*/{}, /*network_api=*/nullptr, /*lockout_clear_fn=*/{}, wired,
            /*scoped_perm_fn=*/{}, /*software_inventory_store=*/nullptr, /*response_scope_fn=*/{},
            /*engine_principal_store=*/nullptr, /*access_review_store=*/nullptr,
            /*auth_db=*/nullptr, /*directory_sync=*/nullptr, /*stream_budget=*/nullptr,
            /*exec_visible_fn=*/{}, /*list_read_fn=*/{}, /*fleet_read_fn=*/{}, /*agents_fn=*/{},
            /*response_visible_set_fn=*/{}, /*verify_api=*/nullptr, /*device_api=*/nullptr,
            /*dex_api=*/nullptr, /*dex_perf_api=*/nullptr, /*guardian_api=*/nullptr);
    }

    void seed_guard(const std::string& id) { REQUIRE(gs->create_rule(make_rule(id))); }

    // A Guard an agent can arm: a recognised spark and assertion that fit together.
    void seed_armable_guard(const std::string& id, const std::string& mode = "enforce",
                            bool enabled = true) {
        auto rule = make_rule(id);
        rule.enforcement_mode = mode;
        rule.enabled = enabled;
        rule.spec_json =
            R"({"spark":{"type":"registry-change","params":{"hive":"HKLM"}},)"
            R"("assertion":{"type":"registry-value-equals","params":{"value_name":"Start",)"
            R"("expected":"4"}},"remediation":{"type":"alert-only"}})";
        REQUIRE(gs->create_rule(rule));
    }

    std::string seed_baseline(const std::string& name,
                              const std::vector<std::string>& members = {}) {
        Baseline b;
        b.name = name;
        b.description = "seed";
        b.created_by = "seeder";
        b.updated_by = "seeder";
        auto id = baselines->create_baseline(b);
        REQUIRE(id.has_value());
        if (!members.empty())
            REQUIRE(baselines->set_members(*id, members).has_value());
        mutations = 0;
        return *id;
    }

    // Remove the Guard store's generation row, so no later bump finds a row to raise.
    void remove_generation_row() {
        pg::PgConn conn{PQconnectdb(gs_db->dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        pg::PgResult r{PQexec(conn.get(),
                              "DELETE FROM guaranteed_state_store.guardian_meta WHERE key = "
                              "'policy_generation'")};
        REQUIRE(r.ok());
    }

    void bl_exec(const std::string& sql) {
        pg::PgConn conn{PQconnectdb(bl_db->dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        pg::PgResult r{PQexec(conn.get(), sql.c_str())};
        REQUIRE(r.ok());
    }

    struct Resp {
        int status{0};
        json body;
        std::string text;
        bool audit_failed_header{false};
        std::string etag;
    };
    Resp send(const std::string& method, const std::string& path, const std::string& body,
              const std::unordered_map<std::string, std::string>& headers = {}) {
        auto res = sink.dispatch(method, path, body, "application/json", headers);
        REQUIRE(res);
        Resp r;
        r.status = res->status;
        r.text = res->body;
        r.body = json::parse(res->body, nullptr, /*allow_exceptions=*/false);
        r.audit_failed_header = res->get_header_value("Sec-Audit-Failed") == "true";
        r.etag = res->get_header_value("ETag");
        return r;
    }
    Resp create(const std::string& body) { return send("POST", kBaselines, body); }
    Resp create(const json& body) { return create(body.dump()); }
    Resp update(const std::string& id, const std::string& body,
                const std::unordered_map<std::string, std::string>& headers = {}) {
        return send("PUT", std::string(kBaselines) + "/" + id, body, headers);
    }
    Resp update(const std::string& id, const json& body,
                const std::unordered_map<std::string, std::string>& headers = {}) {
        return update(id, body.dump(), headers);
    }
    Resp deploy(const std::string& id, const std::string& body = {},
                const std::unordered_map<std::string, std::string>& headers = {}) {
        return send("POST", std::string(kBaselines) + "/" + id + "/deploy", body, headers);
    }
    // A json body only; a string literal stays the text overload above.
    template <class J, class = std::enable_if_t<std::is_same_v<J, json>>>
    Resp deploy(const std::string& id, const J& body,
                const std::unordered_map<std::string, std::string>& headers = {}) {
        return deploy(id, body.dump(), headers);
    }
    /// `query` is the raw query text without the `?`.
    Resp del(const std::string& id, const std::string& query = {},
             const std::unordered_map<std::string, std::string>& headers = {},
             const std::string& body = {}) {
        return send("DELETE",
                    std::string(kBaselines) + "/" + id + (query.empty() ? "" : "?" + query), body,
                    headers);
    }
    /// The version token a read of the Baseline hands out now.
    std::string token_of(const std::string& id) {
        auto b = baselines->get_baseline(id);
        REQUIRE(b.has_value());
        return std::to_string(b->updated_at);
    }

    std::size_t baseline_count() {
        auto l = baselines->list_baselines();
        return l.size();
    }

    std::vector<AuditRow> rows(const std::string& action) const {
        std::vector<AuditRow> out;
        for (const auto& r : audit)
            if (r.action == action)
                out.push_back(r);
        return out;
    }
    std::uint64_t generation() {
        auto g = gs->current_policy_generation();
        REQUIRE(g.has_value());
        return *g;
    }
};

std::string message_of(const json& body) {
    return body.contains("error") ? body["error"].value("message", std::string{}) : std::string{};
}

} // namespace

// ── create: success ─────────────────────────────────────────────────────────────────────────────

TEST_CASE("baseline REST create: a name alone makes a draft and answers 201 with the typed view",
          "[guardian][baseline_write][rest][pg]") {
    Harness h;
    auto r = h.create(json{{"name", "Core"}});
    REQUIRE(r.status == 201);
    REQUIRE(r.body.contains("data"));
    CHECK(r.body["meta"]["api_version"] == "v1");
    const auto& d = r.body["data"];
    const std::string id = d["baseline_id"];
    CHECK(id.size() == 12);
    CHECK(d["name"] == "Core");
    CHECK(d["description"] == "");
    CHECK(d["lifecycle"] == "draft");
    CHECK(d["member_rule_ids"] == json::array());
    CHECK(d["members_changed_since_deploy"] == false);
    CHECK(d["redeploy_required"] == false);
    CHECK_FALSE(d.contains("audit_persisted"));
    // The version token is the stored updated_at, in the body and as the ETag.
    auto first_stored = h.baselines->get_baseline(id);
    REQUIRE(first_stored.has_value());
    REQUIRE(d.contains("updated_at"));
    CHECK(d["updated_at"].get<std::int64_t>() == first_stored->updated_at);
    CHECK(r.etag == "\"" + std::to_string(first_stored->updated_at) + "\"");
    CHECK(r.text.find("\"data\":{\"baseline_id\":\"" + id +
                      "\",\"name\":\"Core\",\"description\":\"\",\"lifecycle\":\"draft\","
                      "\"updated_at\":" + std::to_string(first_stored->updated_at) +
                      ",\"member_rule_ids\":[],\"members_changed_since_deploy\":false,"
                      "\"redeploy_required\":false}") != std::string::npos);

    // The row is stored with the session's principal; the store hook fired once; nothing pushed.
    auto stored = h.baselines->get_baseline(id);
    REQUIRE(stored.has_value());
    CHECK(stored->created_by == "alice");
    CHECK(stored->updated_by == "alice");
    CHECK(h.push_calls == 0);

    // Gates: the permission pair is exactly GuaranteedState:Write, asked twice (the gate, then the
    // re-check after the attempted row); step-up named the route.
    CHECK(h.perm_calls ==
          std::vector<std::string>{"GuaranteedState:Write", "GuaranteedState:Write"});
    CHECK(h.step_up_actions == std::vector<std::string>{"POST /api/v1/guaranteed-state/baselines"});

    // Two rows: attempted before the change (no id yet), success naming the new id.
    REQUIRE(h.audit.size() == 2);
    CHECK(h.audit[0].action == kCreateAction);
    CHECK(h.audit[0].result == "attempted");
    CHECK(h.audit[0].target_type == "GuaranteedState");
    CHECK(h.audit[0].target_id.empty());
    CHECK(h.audit[0].detail == "name=Core");
    CHECK(h.audit[1].action == kCreateAction);
    CHECK(h.audit[1].result == "success");
    CHECK(h.audit[1].target_id == id);
    CHECK(h.audit[1].detail == "name=Core members=0");
}

TEST_CASE("baseline REST create: description and members are stored; the view is sorted",
          "[guardian][baseline_write][rest][pg]") {
    Harness h;
    h.seed_guard("g.b");
    h.seed_guard("g.a");
    auto r = h.create(json{
        {"name", "Core"}, {"description", "desc"}, {"member_rule_ids", {"g.b", "g.a", "g.b"}}});
    REQUIRE(r.status == 201);
    const auto& d = r.body["data"];
    CHECK(d["description"] == "desc");
    CHECK(d["member_rule_ids"] == json::array({"g.a", "g.b"}));
    auto members = h.baselines->get_members_checked(d["baseline_id"].get<std::string>());
    REQUIRE(members.has_value());
    CHECK(members->size() == 2);
    REQUIRE(h.audit.size() == 2);
    CHECK(h.audit[0].detail == "name=Core description_bytes=4 members=3");
    // The success row counts the ids handed to the store (a duplicate included).
    // The request named three ids; two are distinct and two are stored.
    CHECK(h.audit[1].detail.starts_with("name=Core members=2 members_sha256="));
    // A create never reaches agents: no push, no policy generation change.
    CHECK(h.push_calls == 0);
}

// ── create: refusals ────────────────────────────────────────────────────────────────────────────

TEST_CASE("baseline REST create: a malformed or out-of-bound body is a 400 that creates nothing",
          "[guardian][baseline_write][rest][pg]") {
    Harness h;
    h.seed_guard("g.a");
    const std::string long_name(201, 'n');
    const std::string long_desc(2049, 'd');
    json many = json::array();
    for (int i = 0; i < 501; ++i)
        many.push_back("g.a");
    std::string deep;
    for (int i = 0; i < 40; ++i)
        deep += "[";
    for (int i = 0; i < 40; ++i)
        deep += "]";

    struct Case {
        std::string body;
        std::string expect_in_message;
    };
    const std::vector<Case> cases = {
        {"", "invalid JSON"},
        {"{not json", "invalid JSON"},
        {"[]", "invalid JSON"},
        {"\"just a string\"", "invalid JSON"},
        {"{\"name\":\"x\",\"payload\":" + deep + "}", "nests too deeply"},
        {"{}", "name is required"},
        {R"({"description":"only"})", "name is required"},
        {R"({"name":""})", "name must be 1 to 200 bytes"},
        {R"({"name":7})", "name must be a string"},
        {json{{"name", long_name}}.dump(), "name must be 1 to 200 bytes"},
        {std::string("{\"name\":\"a\\u0001b\"}"), "control characters"},
        {std::string("{\"name\":\"a\\nb\"}"), "control characters"},
        {std::string("{\"name\":\"a\\u0000b\"}"), "control characters"},
        {std::string("{\"name\":\"a\\u007fb\"}"), "control characters"},
        {std::string("{\"name\":\"\\u007f\"}"), "control characters"},
        {std::string("{\"name\":\"   \"}"), "name must not be blank"},
        {std::string("{\"name\":\" \"}"), "name must not be blank"},
        {json{{"name", "ok"}, {"description", long_desc}}.dump(), "description must be at most"},
        {R"({"name":"ok","description":5})", "description must be a string"},
        {json{{"name", "ok"}, {"member_rule_ids", many}}.dump(), "at most 500 entries"},
        {R"({"name":"ok","member_rule_ids":"g.a"})", "array of strings"},
        {R"({"name":"ok","member_rule_ids":[1]})", "array of strings"},
        {R"({"name":"ok","member_rule_ids":[""]})", "each member rule id"},
        {R"({"name":"ok","member_rule_ids":["bad id"]})", "each member rule id"},
        {R"({"name":"ok","member_rule_ids":["a/b"]})", "each member rule id"},
        {json{{"name", "ok"}, {"member_rule_ids", {std::string(257, 'a')}}}.dump(),
         "each member rule id"},
        {R"({"name":"ok","lifecycle":"deployed"})", "unknown field: lifecycle"},
        {R"({"name":"ok","member_ids":["g.a"]})", "unknown field: member_ids"},
    };
    for (const auto& c : cases) {
        INFO("body: " << c.body.substr(0, 120));
        h.audit.clear();
        auto r = h.create(c.body);
        CHECK(r.status == 400);
        CHECK(message_of(r.body).find(c.expect_in_message) != std::string::npos);
        // One denied row with a fixed detail, never an attempted row, and nothing stored.
        REQUIRE(h.audit.size() == 1);
        CHECK(h.audit[0].action == kCreateAction);
        CHECK(h.audit[0].result == "denied");
        CHECK(h.audit[0].target_id.empty());
        CHECK((h.audit[0].detail == "invalid request body" ||
               h.audit[0].detail == "invalid JSON body" ||
               h.audit[0].detail == "request body nests too deeply"));
        CHECK(h.baseline_count() == 0);
    }
    CHECK(h.mutations == 0);
}

TEST_CASE("baseline REST create: a name at the bounds is accepted",
          "[guardian][baseline_write][rest][pg]") {
    Harness h;
    CHECK(h.create(json{{"name", std::string(200, 'n')}}).status == 201);
    CHECK(h.create(json{{"name", "x"}}).status == 201);
    CHECK(h.create(json{{"name", "d"}, {"description", std::string(2048, 'd')}}).status == 201);
}

TEST_CASE("baseline REST create: unknown rule ids are a 400 that lists them and creates nothing",
          "[guardian][baseline_write][rest][pg]") {
    Harness h;
    h.seed_guard("g.a");
    auto r = h.create(json{{"name", "Core"}, {"member_rule_ids", {"g.a", "nope.1", "nope.2"}}});
    REQUIRE(r.status == 400);
    const auto msg = message_of(r.body);
    CHECK(msg.find("nope.1") != std::string::npos);
    CHECK(msg.find("nope.2") != std::string::npos);
    CHECK(msg.find("g.a") == std::string::npos);
    CHECK(h.baseline_count() == 0);
    REQUIRE(h.audit.size() == 1);
    CHECK(h.audit[0].result == "denied");
    CHECK(h.audit[0].detail == "unknown rule ids count=2");
    CHECK(h.mutations == 0);
}

TEST_CASE("baseline REST create: a name another Baseline uses is a 409 with a failure row",
          "[guardian][baseline_write][rest][pg]") {
    Harness h;
    h.seed_baseline("Dupe");
    auto r = h.create(json{{"name", "Dupe"}});
    REQUIRE(r.status == 409);
    CHECK(message_of(r.body) == "baseline name 'Dupe' already exists");
    CHECK(h.baseline_count() == 1);
    REQUIRE(h.audit.size() == 2);
    CHECK(h.audit[0].result == "attempted");
    CHECK(h.audit[1].result == "failure");
    CHECK(h.audit[1].detail == "name conflict");
}

// ── audit: attempted row first, closing row last ────────────────────────────────────────────────

TEST_CASE("baseline REST create: an attempted row that cannot be stored refuses with 503 and "
          "changes nothing",
          "[guardian][baseline_write][rest][audit][pg]") {
    Harness h;
    h.audit_fail_results = {"attempted"};
    auto r = h.create(json{{"name", "Core"}});
    CHECK(r.status == 503);
    CHECK(r.audit_failed_header);
    CHECK(r.body["error"]["retry_after_ms"] == 5000);
    CHECK(h.baseline_count() == 0);
    CHECK(h.mutations == 0);
    CHECK(h.audit.empty()); // no closing row either: nothing happened
}

TEST_CASE("baseline REST create: a lost closing row keeps the 201 and flags the response",
          "[guardian][baseline_write][rest][audit][pg]") {
    Harness h;
    h.audit_fail_results = {"success"};
    auto r = h.create(json{{"name", "Core"}});
    CHECK(r.status == 201);
    CHECK(r.audit_failed_header);
    CHECK(r.body["data"]["audit_persisted"] == false);
    CHECK(r.body["data"]["name"] == "Core");
    CHECK(h.baseline_count() == 1);
    REQUIRE(h.audit.size() == 1); // the attempted row only
    CHECK(h.audit[0].result == "attempted");
}

// ── store faults ────────────────────────────────────────────────────────────────────────────────

TEST_CASE(
    "baseline REST create: a store that is not wired is a 503 with no retry advice and no row",
    "[guardian][baseline_write][rest][pg]") {
    Harness h(/*wire_baselines=*/false);
    auto r = h.create(json{{"name", "Core"}});
    CHECK(r.status == 503);
    CHECK(r.body["error"]["retry_after_ms"].is_null());
    CHECK(h.audit.empty());
    auto u = h.update("0123456789ab", json{{"name", "Core"}});
    CHECK(u.status == 503);
    CHECK(h.audit.empty());
}

TEST_CASE("baseline REST: a closed Baseline store is a retryable 503 with a failure row",
          "[guardian][baseline_write][rest][pg]") {
    Harness h(/*wire_baselines=*/false, /*wire_closed_store=*/true);
    auto r = h.create(json{{"name", "Core"}});
    CHECK(r.status == 503);
    CHECK(r.body["error"]["retry_after_ms"] == 5000);
    REQUIRE(h.audit.size() == 1);
    CHECK(h.audit[0].result == "failure");
    CHECK(h.audit[0].detail == "store unavailable");
    // The store's own text is not echoed to the caller.
    CHECK(r.text.find("192.0.2.1") == std::string::npos);
}

TEST_CASE(
    "baseline REST create: a refused row write is a retryable 503 and the failure row says so",
    "[guardian][baseline_write][rest][pg]") {
    Harness h;
    h.bl_exec("CREATE FUNCTION baseline_store.yuzu_test_refuse() RETURNS trigger LANGUAGE plpgsql "
              "AS $$ BEGIN RAISE EXCEPTION 'yuzu_test_refused'; END $$");
    h.bl_exec("CREATE TRIGGER yuzu_test_refuse_trg BEFORE INSERT ON baseline_store.baselines "
              "FOR EACH ROW EXECUTE FUNCTION baseline_store.yuzu_test_refuse()");
    auto r = h.create(json{{"name", "Core"}});
    CHECK(r.status == 503);
    CHECK(r.body["error"]["retry_after_ms"] == 5000);
    CHECK(r.text.find("yuzu_test_refused") == std::string::npos);
    REQUIRE(h.audit.size() == 2);
    CHECK(h.audit[1].result == "failure");
    CHECK(h.audit[1].detail == "store unavailable");
}

TEST_CASE("baseline REST create: members that cannot be saved store no Baseline and can be retried",
          "[guardian][baseline_write][rest][pg]") {
    Harness h;
    h.seed_guard("g.a");
    h.bl_exec("DROP TABLE baseline_store.baseline_rules");
    auto r = h.create(json{{"name", "Core"}, {"member_rule_ids", {"g.a"}}});
    // One transaction: the row went with its members, so this is the plain store fault.
    CHECK(r.status == 503);
    CHECK(r.body["error"]["retry_after_ms"] == 5000);
    CHECK(message_of(r.body) == "Guardian Baseline store unavailable; nothing was changed");
    CHECK(h.baseline_count() == 0);
    CHECK(h.mutations == 0);
    REQUIRE(h.audit.size() == 2);
    CHECK(h.audit[0].result == "attempted");
    CHECK(h.audit[1].result == "failure");
    CHECK(h.audit[1].detail == "store unavailable");
}

TEST_CASE("baseline REST create: a create whose outcome is not confirmed says to list first",
          "[guardian][baseline_write][rest][pg][fault]") {
    Harness h;
    h.seed_guard("g.a");
    h.audit_fail_results.clear();
    yuzu::test::install_baseline_commit_fault(h.bl_db->dsn(), "INSERT");
    auto r = h.create(json{{"name", "Core"}, {"member_rule_ids", {"g.a"}}});
    CHECK(r.status == 503);
    CHECK(message_of(r.body) ==
          "the outcome is not confirmed; list the Baselines before repeating");
    CHECK(r.body["error"]["retry_after_ms"].is_null());
    CHECK(r.body["error"]["remediation"].get<std::string>().find(
              "GET /api/v1/guaranteed-state/baselines and look for the name") != std::string::npos);
    CHECK(h.mutations == 0);
    REQUIRE(h.audit.size() == 2);
    CHECK(h.audit[1].result == "failure");
    CHECK(h.audit[1].detail == "outcome unconfirmed");
}

// ── update ──────────────────────────────────────────────────────────────────────────────────────

TEST_CASE("baseline REST update: a rename answers 200, keeps absent members and writes two rows",
          "[guardian][baseline_write][rest][pg]") {
    Harness h;
    h.seed_guard("g.a");
    const auto id = h.seed_baseline("Old", {"g.a"});
    auto r = h.update(id, json{{"name", "New"}});
    REQUIRE(r.status == 200);
    const auto& d = r.body["data"];
    CHECK(d["baseline_id"] == id);
    CHECK(d["name"] == "New");
    CHECK(d["description"] == "seed"); // an absent description is kept
    CHECK(d["lifecycle"] == "draft");
    CHECK(d["member_rule_ids"] == json::array({"g.a"})); // absent members are unchanged
    CHECK(h.mutations == 0); // a draft: nothing an agent enforces changed
    CHECK(h.push_calls == 0);
    CHECK(h.step_up_actions ==
          std::vector<std::string>{"PUT /api/v1/guaranteed-state/baselines/{baseline_id}"});
    CHECK(h.perm_calls ==
          std::vector<std::string>{"GuaranteedState:Write", "GuaranteedState:Write"});
    auto stored = h.baselines->get_baseline(id);
    REQUIRE(stored.has_value());
    CHECK(stored->updated_by == "alice");
    CHECK(stored->created_by == "seeder");

    REQUIRE(h.audit.size() == 2);
    CHECK(h.audit[0].action == kUpdateAction);
    CHECK(h.audit[0].result == "attempted");
    CHECK(h.audit[0].target_id == id);
    CHECK(h.audit[0].detail == "name=New");
    CHECK(h.audit[1].result == "success");
    CHECK(h.audit[1].target_id == id);
    CHECK(h.audit[1].detail == "name=New members=unchanged prev_name=Old deployed=false");
}

TEST_CASE("baseline REST update: a present member list replaces the set, an empty one clears it",
          "[guardian][baseline_write][rest][pg]") {
    Harness h;
    h.seed_guard("g.a");
    h.seed_guard("g.b");
    h.seed_guard("g.c");
    const auto id = h.seed_baseline("B", {"g.a", "g.b"});

    auto replaced =
        h.update(id, json{{"member_rule_ids", {"g.c"}}}, {{"If-Match", h.token_of(id)}});
    REQUIRE(replaced.status == 200);
    CHECK(replaced.body["data"]["member_rule_ids"] == json::array({"g.c"}));
    CHECK(replaced.body["data"]["name"] == "B"); // the name was not sent and is kept

    auto cleared =
        h.update(id, json{{"member_rule_ids", json::array()}}, {{"If-Match", h.token_of(id)}});
    REQUIRE(cleared.status == 200);
    CHECK(cleared.body["data"]["member_rule_ids"] == json::array());
    auto members = h.baselines->get_members_checked(id);
    REQUIRE(members.has_value());
    CHECK(members->empty());
}

TEST_CASE("baseline REST update: a description alone changes only the description",
          "[guardian][baseline_write][rest][pg]") {
    Harness h;
    h.seed_guard("g.a");
    const auto id = h.seed_baseline("B", {"g.a"});
    auto r = h.update(id, json{{"description", ""}});
    REQUIRE(r.status == 200);
    CHECK(r.body["data"]["description"] == "");
    CHECK(r.body["data"]["name"] == "B");
    CHECK(r.body["data"]["member_rule_ids"] == json::array({"g.a"}));
}

TEST_CASE("baseline REST update: it needs at least one field and refuses unknown ones",
          "[guardian][baseline_write][rest][pg]") {
    Harness h;
    const auto id = h.seed_baseline("B");
    for (const std::string body : {R"({})", R"({"lifecycle":"deployed"})",
                                   R"({"name":"x","deployed_snapshot":"[]"})", "[]", "oops"}) {
        INFO(body);
        h.audit.clear();
        auto r = h.update(id, body);
        CHECK(r.status == 400);
        REQUIRE(h.audit.size() == 1);
        CHECK(h.audit[0].result == "denied");
        CHECK(h.audit[0].target_id == id);
    }
    auto stored = h.baselines->get_baseline(id);
    REQUIRE(stored.has_value());
    CHECK(stored->name == "B");
    CHECK(h.mutations == 0);
}

TEST_CASE("baseline REST update: unknown id is a 404, a malformed id a 400 with a denied row naming a "
          "fixed placeholder",
          "[guardian][baseline_write][rest][pg]") {
    Harness h;
    auto missing = h.update("ffffffffffff", json{{"name", "x"}});
    CHECK(missing.status == 404);
    CHECK(message_of(missing.body) == "baseline not found");
    REQUIRE(h.audit.size() == 1);
    CHECK(h.audit[0].result == "denied");
    CHECK(h.audit[0].target_id == "ffffffffffff");
    CHECK(h.audit[0].detail == "no such baseline");

    h.audit.clear();
    for (const char* bad : {"short", "A1B2C3D4E5F6", "a1b2c3d4e5f6a", "a1b2c3d4e5fg"}) {
        INFO(bad);
        auto r = h.update(bad, json{{"name", "x"}});
        CHECK(r.status == 400);
        CHECK(message_of(r.body) == "baseline_id must be 12 lowercase hex characters");
    }
    // One denied row per refusal, as on the deploy and delete routes; the path bytes never reach
    // it, a fixed placeholder does.
    REQUIRE(h.audit.size() == 4);
    for (const auto& a : h.audit) {
        CHECK(a.action == kUpdateAction);
        CHECK(a.result == "denied");
        CHECK(a.target_id == "invalid-id");
        CHECK(a.detail == "baseline_id malformed");
    }
}

TEST_CASE("baseline REST update: unknown rule ids and a taken name change nothing",
          "[guardian][baseline_write][rest][pg]") {
    Harness h;
    h.seed_guard("g.a");
    h.seed_baseline("Taken");
    const auto id = h.seed_baseline("Mine", {"g.a"});

    auto bad = h.update(id, json{{"name", "Renamed"}, {"member_rule_ids", {"g.a", "ghost"}}},
                        {{"If-Match", h.token_of(id)}});
    CHECK(bad.status == 400);
    CHECK(message_of(bad.body).find("ghost") != std::string::npos);
    CHECK(h.baselines->get_baseline(id)->name == "Mine");

    h.audit.clear();
    auto taken = h.update(id, json{{"name", "Taken"}, {"member_rule_ids", json::array()}},
                          {{"If-Match", h.token_of(id)}});
    CHECK(taken.status == 409);
    CHECK(h.baselines->get_baseline(id)->name == "Mine");
    // The members were not touched by the refused rename.
    CHECK(h.baselines->get_members_checked(id)->size() == 1);
    REQUIRE(h.audit.size() == 2);
    CHECK(h.audit[1].result == "failure");
    CHECK(h.audit[1].detail == "name conflict");
}

TEST_CASE("baseline REST update: a deployed Baseline stays deployed and needs a re-deploy",
          "[guardian][baseline_write][rest][pg]") {
    Harness h;
    h.seed_guard("g.a");
    h.seed_guard("g.b");
    const auto id = h.seed_baseline("B", {"g.a"});
    REQUIRE(h.baselines->mark_deployed(id, R"(["g.a"])", "carol").has_value());
    h.mutations = 0;
    const auto generation_before = h.generation();

    // A rename alone leaves the member set equal to the snapshot.
    auto renamed = h.update(id, json{{"name", "B2"}});
    REQUIRE(renamed.status == 200);
    CHECK(renamed.body["data"]["lifecycle"] == "deployed");
    CHECK(renamed.body["data"]["members_changed_since_deploy"] == false);
    CHECK(renamed.body["data"]["redeploy_required"] == false);

    auto changed =
        h.update(id, json{{"member_rule_ids", {"g.a", "g.b"}}}, {{"If-Match", h.token_of(id)}});
    REQUIRE(changed.status == 200);
    CHECK(changed.body["data"]["lifecycle"] == "deployed");
    CHECK(changed.body["data"]["members_changed_since_deploy"] == true);
    CHECK(changed.body["data"]["redeploy_required"] == true);
    CHECK(h.audit.back().detail.starts_with("name=B2 members=2 members_sha256="));
    CHECK(h.audit.back().detail.ends_with(" prev_name=B2 deployed=true"));

    // What agents enforce is unchanged: the snapshot, the deploy stamps and the generation.
    auto stored = h.baselines->get_baseline(id);
    REQUIRE(stored.has_value());
    CHECK(stored->deployed_snapshot == R"(["g.a"])");
    CHECK(stored->deployed_by == "carol");
    CHECK(h.generation() == generation_before);
    CHECK(h.push_calls == 0);
}

TEST_CASE("baseline REST update: an attempted row that cannot be stored changes nothing",
          "[guardian][baseline_write][rest][audit][pg]") {
    Harness h;
    h.seed_guard("g.a");
    const auto id = h.seed_baseline("B", {"g.a"});
    h.audit_fail_results = {"attempted"};
    auto r = h.update(id, json{{"name", "Changed"}, {"member_rule_ids", json::array()}},
                      {{"If-Match", h.token_of(id)}});
    CHECK(r.status == 503);
    CHECK(r.audit_failed_header);
    CHECK(r.body["error"]["retry_after_ms"] == 5000);
    CHECK(h.baselines->get_baseline(id)->name == "B");
    CHECK(h.baselines->get_members_checked(id)->size() == 1);
    CHECK(h.mutations == 0);
}

TEST_CASE("baseline REST update: a lost closing row keeps the 200 and flags the response",
          "[guardian][baseline_write][rest][audit][pg]") {
    Harness h;
    const auto id = h.seed_baseline("B");
    h.audit_fail_results = {"success"};
    auto r = h.update(id, json{{"name", "C"}});
    CHECK(r.status == 200);
    CHECK(r.audit_failed_header);
    CHECK(r.body["data"]["audit_persisted"] == false);
    CHECK(h.baselines->get_baseline(id)->name == "C");
}

TEST_CASE("baseline REST update: a row removed between the read and the write is a 404",
          "[guardian][baseline_write][rest][pg]") {
    Harness h;
    const auto id = h.seed_baseline("B");
    // The update finds no row to write: the trigger removes it first, so the store answers
    // "not found" for the write, the one store failure that proves the row is gone.
    h.bl_exec(
        "CREATE FUNCTION baseline_store.yuzu_test_remove() RETURNS trigger LANGUAGE plpgsql "
        "AS $$ BEGIN DELETE FROM baseline_store.baselines WHERE baseline_id = OLD.baseline_id; "
        "RETURN NULL; END $$");
    h.bl_exec("CREATE TRIGGER yuzu_test_remove_trg BEFORE UPDATE ON baseline_store.baselines "
              "FOR EACH ROW EXECUTE FUNCTION baseline_store.yuzu_test_remove()");
    auto r = h.update(id, json{{"name", "C"}});
    CHECK(r.status == 404);
    REQUIRE(h.audit.size() == 2);
    CHECK(h.audit[1].result == "denied");
    CHECK(h.audit[1].detail == "baseline removed during the request");
}

TEST_CASE("baseline REST update: any other refused write is a retryable 503",
          "[guardian][baseline_write][rest][pg]") {
    Harness h;
    const auto id = h.seed_baseline("B");
    h.bl_exec("CREATE FUNCTION baseline_store.yuzu_test_refuse() RETURNS trigger LANGUAGE plpgsql "
              "AS $$ BEGIN RAISE EXCEPTION 'yuzu_test_refused'; END $$");
    h.bl_exec("CREATE TRIGGER yuzu_test_refuse_trg BEFORE UPDATE ON baseline_store.baselines "
              "FOR EACH ROW EXECUTE FUNCTION baseline_store.yuzu_test_refuse()");
    auto r = h.update(id, json{{"name", "C"}});
    CHECK(r.status == 503);
    CHECK(r.body["error"]["retry_after_ms"] == 5000);
    CHECK(r.text.find("yuzu_test_refused") == std::string::npos);
    REQUIRE(h.audit.size() == 2);
    CHECK(h.audit[1].result == "failure");
    CHECK(h.audit[1].detail == "store unavailable");
}

TEST_CASE("baseline REST update: members that cannot be replaced roll the whole update back",
          "[guardian][baseline_write][rest][pg]") {
    Harness h;
    h.seed_guard("g.a");
    const auto id = h.seed_baseline("B");
    h.bl_exec("DROP TABLE baseline_store.baseline_rules");
    auto r = h.update(id, json{{"name", "Renamed"}, {"member_rule_ids", {"g.a"}}},
                      {{"If-Match", h.token_of(id)}});
    CHECK(r.status == 503);
    CHECK(r.body["error"]["retry_after_ms"] == 5000);
    CHECK(h.baselines->get_baseline(id)->name == "B"); // nothing is half applied
    REQUIRE(h.audit.size() == 2);
    CHECK(h.audit[1].result == "failure");
    CHECK(h.audit[1].detail == "store unavailable");
}

// ── gates ───────────────────────────────────────────────────────────────────────────────────────

TEST_CASE(
    "baseline REST writes: a caller without Write is refused before anything is read or written",
    "[guardian][baseline_write][rest][authz][pg]") {
    Harness h;
    const auto id = h.seed_baseline("B");
    h.grant_perms = false;
    CHECK(h.create(json{{"name", "Core"}}).status == 403);
    CHECK(h.update(id, json{{"name", "Core"}}).status == 403);
    CHECK(h.audit.empty());
    CHECK(h.step_up_actions.empty());
    CHECK(h.baseline_count() == 1);
    CHECK(h.baselines->get_baseline(id)->name == "B");
}

TEST_CASE("baseline REST writes: a refused step-up is the step-up's own answer and changes nothing",
          "[guardian][baseline_write][rest][stepup][pg]") {
    Harness h;
    const auto id = h.seed_baseline("B");
    h.step_up_ok = false;
    auto c = h.create(json{{"name", "Core"}});
    CHECK(c.status == 401);
    CHECK(message_of(c.body) == "step-up required");
    auto u = h.update(id, json{{"name", "Core"}});
    CHECK(u.status == 401);
    CHECK(h.step_up_actions ==
          std::vector<std::string>{"POST /api/v1/guaranteed-state/baselines",
                                   "PUT /api/v1/guaranteed-state/baselines/{baseline_id}"});
    CHECK(h.audit.empty());
    CHECK(h.baseline_count() == 1);
    CHECK(h.baselines->get_baseline(id)->name == "B");
}

TEST_CASE("baseline REST writes: a cookie session from another site is refused, a token is not",
          "[guardian][baseline_write][rest][authz][csrf][pg]") {
    Harness h;
    const auto id = h.seed_baseline("B");
    h.sink.default_headers = {{"Host", "yuzu.test"}, {"Origin", "https://evil.example"}};

    h.session_auth_source = "local"; // a cookie session
    auto c = h.create(json{{"name", "Core"}});
    CHECK(c.status == 403);
    CHECK(message_of(c.body) == "cross-site request refused");
    auto u = h.update(id, json{{"name", "Core"}});
    CHECK(u.status == 403);
    REQUIRE(h.audit.size() == 2);
    for (const auto& row : h.audit) {
        CHECK(row.action == "csrf.denied");
        CHECK(row.result == "denied");
    }
    CHECK(h.audit[0].target_id == "guaranteed_state_baseline_create");
    CHECK(h.audit[1].target_id == "guaranteed_state_baseline_update");
    CHECK(h.baseline_count() == 1);
    CHECK(h.baselines->get_baseline(id)->name == "B");

    // The same request from a bearer token is not a browser write.
    h.audit.clear();
    h.session_auth_source = "api_token";
    CHECK(h.create(json{{"name", "Core"}}).status == 201);

    // A same-site cookie session is admitted.
    h.sink.default_headers = {{"Host", "yuzu.test"}, {"Origin", "https://yuzu.test"}};
    h.session_auth_source = "local";
    CHECK(h.create(json{{"name", "Core2"}}).status == 201);
}

TEST_CASE(
    "baseline REST writes: a service-scoped session is refused with a denial row and no permission",
    "[guardian][baseline_write][rest][authz][pg]") {
    Harness h;
    const auto id = h.seed_baseline("B");
    h.session_scope_service = "printers";

    auto c = h.create(json{{"name", "Core"}});
    auto u = h.update(id, json{{"name", "Core"}});
    auto bad = h.update("A1B2%0AFAKE", json{{"name", "Core"}});
    for (const auto& r : {c, u, bad}) {
        CHECK(r.status == 403);
        CHECK(r.text.find("GuaranteedState:Write") == std::string::npos);
        REQUIRE(r.body.contains("error"));
        CHECK_FALSE(r.body["error"].contains("permission"));
    }
    REQUIRE(h.audit.size() == 3);
    CHECK(h.audit[0].action == kCreateAction);
    CHECK(h.audit[0].result == "denied");
    CHECK(h.audit[0].target_id.empty());
    CHECK(h.audit[1].action == kUpdateAction);
    CHECK(h.audit[1].target_id == id);
    // A malformed id never reaches an audit row.
    CHECK(h.audit[2].action == kUpdateAction);
    CHECK(h.audit[2].target_id.empty());
    // The permission gate was never reached.
    CHECK(h.perm_calls.empty());
    CHECK(h.baseline_count() == 1);
}

TEST_CASE("baseline REST writes: a caller-chosen name reaches an audit detail only as one token",
          "[guardian][baseline_write][rest][audit][pg]") {
    Harness h;
    auto r = h.create(json{{"name", "a b=c,d"}});
    REQUIRE(r.status == 201);
    REQUIRE(h.audit.size() == 2);
    // audit_token folds space, '=' and ',' so the name stays one key=value token.
    CHECK(h.audit[0].detail == "name=a_b_c_d");
    CHECK(h.audit[1].detail == "name=a_b_c_d members=0");
    // The stored name is exact.
    CHECK(r.body["data"]["name"] == "a b=c,d");
}

// ── audit rows bound to one session, and the re-check after the attempted row ────────────────────

TEST_CASE("baseline REST writes: every row of a request names the one session the route resolved",
          "[guardian][baseline_write][rest][audit][pg]") {
    Harness h;
    const auto id = h.seed_baseline("B");
    // The credential the request resolves to changes right after the attempted row is stored.
    // Rows written through the re-resolving writer would then name a different account.
    h.after_attempt = [&h] { h.session_user = "mallory"; };
    auto r = h.update(id, json{{"name", "C"}});
    CHECK(r.status == 401);
    REQUIRE(h.audit.size() == 2);
    CHECK(h.audit[0].result == "attempted");
    CHECK(h.audit[1].result == "denied");
    CHECK(h.audit[0].actor == "alice");
    CHECK(h.audit[1].actor == "alice");
    CHECK(h.baselines->get_baseline(id)->name == "B");
    CHECK(h.mutations == 0);
}

TEST_CASE("baseline REST writes: with no session writer wired the rows fall back to the audit writer",
          "[guardian][baseline_write][rest][audit][pg]") {
    Harness h(/*wire_baselines=*/true, /*wire_closed_store=*/false, /*wire_session_audit=*/false);
    auto r = h.create(json{{"name", "Core"}});
    REQUIRE(r.status == 201);
    REQUIRE(h.audit.size() == 2);
    CHECK(h.audit[0].actor == "alice"); // the re-resolving writer, who is still alice here
}

TEST_CASE("baseline REST writes: a session that ends after the attempted row changes nothing",
          "[guardian][baseline_write][rest][authz][pg]") {
    Harness h;
    const auto id = h.seed_baseline("B");
    SECTION("update") {
        h.after_attempt = [&h] { h.session_gone = true; };
        auto r = h.update(id, json{{"name", "C"}});
        CHECK(r.status == 401);
        CHECK(h.baselines->get_baseline(id)->name == "B");
        REQUIRE(h.audit.size() == 2);
        CHECK(h.audit[1].result == "denied");
        CHECK(h.audit[1].detail == "session no longer valid");
        CHECK(h.audit[1].target_id == id);
        CHECK(h.mutations == 0);
    }
    SECTION("create") {
        h.after_attempt = [&h] { h.session_gone = true; };
        auto r = h.create(json{{"name", "Core"}});
        CHECK(r.status == 401);
        CHECK(h.baseline_count() == 1); // only the seeded one
        REQUIRE(h.audit.size() == 2);
        CHECK(h.audit[1].result == "denied");
        CHECK(h.audit[1].detail == "session no longer valid");
    }
    SECTION("a different account's credential resolves instead") {
        h.after_attempt = [&h] { h.session_user = "mallory"; };
        auto r = h.create(json{{"name", "Core"}});
        CHECK(r.status == 401);
        CHECK(h.baseline_count() == 1);
        REQUIRE(h.audit.size() == 2);
        CHECK(h.audit[1].detail == "session no longer valid");
        CHECK(h.audit[1].actor == "alice");
    }
}

TEST_CASE("baseline REST writes: a grant withdrawn after the attempted row changes nothing",
          "[guardian][baseline_write][rest][authz][pg]") {
    Harness h;
    const auto id = h.seed_baseline("B");
    h.after_attempt = [&h] { h.grant_perms = false; };
    SECTION("update") {
        auto r = h.update(id, json{{"name", "C"}});
        CHECK(r.status == 403);
        CHECK(h.baselines->get_baseline(id)->name == "B");
        REQUIRE(h.audit.size() == 2);
        CHECK(h.audit[1].result == "denied");
        CHECK(h.audit[1].detail == "permission no longer held");
    }
    SECTION("create") {
        auto r = h.create(json{{"name", "Core"}});
        CHECK(r.status == 403);
        CHECK(h.baseline_count() == 1);
        REQUIRE(h.audit.size() == 2);
        CHECK(h.audit[1].detail == "permission no longer held");
    }
    CHECK(h.mutations == 0);
    CHECK(h.push_calls == 0);
}

// ── gate order ───────────────────────────────────────────────────────────────────────────────────

TEST_CASE("baseline REST writes: the step-up refusal comes before the cross-site check",
          "[guardian][baseline_write][rest][stepup][csrf][pg]") {
    Harness h;
    const auto id = h.seed_baseline("B");
    h.session_auth_source = "local"; // a cookie session
    h.sink.default_headers = {{"Host", "yuzu.test"}, {"Origin", "https://evil.example"}};
    h.step_up_ok = false;
    auto c = h.create(json{{"name", "Core"}});
    auto u = h.update(id, json{{"name", "Core"}});
    CHECK(c.status == 401);
    CHECK(u.status == 401);
    CHECK(h.step_up_actions.size() == 2);
    CHECK(h.audit.empty()); // no csrf.denied row: that gate was not reached
    CHECK(h.baselines->get_baseline(id)->name == "B");
}

TEST_CASE("baseline REST writes: the service-scope refusal comes before the step-up",
          "[guardian][baseline_write][rest][stepup][authz][pg]") {
    Harness h;
    const auto id = h.seed_baseline("B");
    h.session_scope_service = "printers";
    h.step_up_ok = false;
    CHECK(h.create(json{{"name", "Core"}}).status == 403);
    CHECK(h.update(id, json{{"name", "Core"}}).status == 403);
    CHECK(h.step_up_actions.empty()); // never asked
    CHECK(h.perm_calls.empty());
    CHECK(h.baseline_count() == 1);
}

// ── the optional If-Match precondition ───────────────────────────────────────────────────────────

TEST_CASE("baseline REST update: a matching If-Match applies and the answer carries the next token",
          "[guardian][baseline_write][rest][ifmatch][pg]") {
    Harness h;
    const auto id = h.seed_baseline("B");
    const auto token = h.token_of(id);
    for (const std::string& form : {token, "\"" + token + "\""}) {
        INFO(form);
        const auto current = h.token_of(id);
        const std::string value = form == token ? current : "\"" + current + "\"";
        auto r = h.update(id, json{{"description", "x" + form}}, {{"If-Match", value}});
        REQUIRE(r.status == 200);
        const auto next = h.token_of(id);
        CHECK(next != current);
        CHECK(r.body["data"]["updated_at"].get<std::int64_t>() == std::stoll(next));
        CHECK(r.etag == "\"" + next + "\"");
    }
    // The attempted row records the precondition that was sent.
    REQUIRE_FALSE(h.audit.empty());
    CHECK(h.audit[0].detail.find("if_match=") != std::string::npos);
}

TEST_CASE("baseline REST update: a stale If-Match is a 412 that changes nothing and writes one denied row",
          "[guardian][baseline_write][rest][ifmatch][pg]") {
    Harness h;
    h.seed_guard("g.a");
    const auto id = h.seed_baseline("B", {"g.a"});
    const auto stale = h.token_of(id);
    // Another client edits after this client read.
    REQUIRE(h.update(id, json{{"description", "theirs"}}).status == 200);
    h.audit.clear();
    h.mutations = 0;

    auto r = h.update(id, json{{"name", "Mine"}, {"member_rule_ids", json::array()}},
                      {{"If-Match", stale}});
    CHECK(r.status == 412);
    REQUIRE(r.body.contains("error"));
    CHECK(r.body["error"]["code"] == 412);
    CHECK(r.body["error"]["retry_after_ms"].is_null());
    CHECK(r.body["error"]["remediation"].get<std::string>().find("If-Match") != std::string::npos);
    const auto b = h.baselines->get_baseline(id);
    CHECK(b->name == "B");
    CHECK(b->description == "theirs");
    CHECK(h.baselines->get_members(id) == std::vector<std::string>{"g.a"});
    CHECK(h.mutations == 0);
    REQUIRE(h.audit.size() == 1); // a token already stale is refused before an attempted row
    CHECK(h.audit[0].result == "denied");
    CHECK(h.audit[0].detail == "precondition failed");
    CHECK(h.audit[0].target_id == id);
}

TEST_CASE("baseline REST update: a change that lands after the read is caught by the write itself",
          "[guardian][baseline_write][rest][ifmatch][pg]") {
    // The two clients below both read the same Baseline; the second one's write finds it moved on.
    Harness h;
    const auto id = h.seed_baseline("B");
    const auto token = h.token_of(id);
    // The window between the route's read and its first write: another editor lands a change.
    h.after_attempt = [&] {
        REQUIRE(h.baselines
                    ->update_baseline_atomic(id, std::nullopt, std::string{"theirs"}, "bob",
                                             std::nullopt)
                    .has_value());
        h.after_attempt = nullptr;
    };
    auto r = h.update(id, json{{"name", "Mine"}}, {{"If-Match", token}});
    CHECK(r.status == 412);
    CHECK(h.baselines->get_baseline(id)->name == "B");
    CHECK(h.baselines->get_baseline(id)->description == "theirs");
    REQUIRE(h.audit.size() == 2);
    CHECK(h.audit[0].result == "attempted");
    CHECK(h.audit[1].result == "denied");
    CHECK(h.audit[1].detail == "precondition failed");
}

TEST_CASE("baseline REST update: without If-Match the later write wins and the other column survives",
          "[guardian][baseline_write][rest][ifmatch][pg]") {
    Harness h;
    const auto id = h.seed_baseline("B");
    h.after_attempt = [&] {
        REQUIRE(h.baselines
                    ->update_baseline_atomic(id, std::nullopt, std::string{"theirs"}, "bob",
                                             std::nullopt)
                    .has_value());
        h.after_attempt = nullptr;
    };
    auto r = h.update(id, json{{"name", "Mine"}});
    CHECK(r.status == 200);
    CHECK(h.baselines->get_baseline(id)->name == "Mine");
    // The update sent no description, so the description column keeps its stored value.
    CHECK(h.baselines->get_baseline(id)->description == "theirs");
}

TEST_CASE("baseline REST update: a malformed If-Match is a 400 with a denied row and changes nothing",
          "[guardian][baseline_write][rest][ifmatch][pg]") {
    Harness h;
    const auto id = h.seed_baseline("B");
    for (const std::string bad : {"*", "W/\"1\"", "1,2", "abc", "", "-5", "1.5"}) {
        INFO(bad);
        h.audit.clear();
        auto r = h.update(id, json{{"name", "C"}}, {{"If-Match", bad}});
        CHECK(r.status == 400);
        CHECK(message_of(r.body).starts_with("If-Match"));
        if (bad.size() >= 3)
            CHECK(message_of(r.body).find(bad) == std::string::npos); // the value is never echoed
        REQUIRE(h.audit.size() == 1);
        CHECK(h.audit[0].result == "denied");
        CHECK(h.audit[0].detail == "invalid If-Match");
    }
    CHECK(h.baselines->get_baseline(id)->name == "B");
    // A repeated header is handed over as a list and refused the same way.
    h.sink.repeated_headers = {{"If-Match", h.token_of(id)}, {"If-Match", h.token_of(id)}};
    CHECK(h.update(id, json{{"name", "C"}}).status == 400);
    h.sink.repeated_headers.clear();
    CHECK(h.baselines->get_baseline(id)->name == "B");
}

TEST_CASE("baseline REST create: an If-Match header is not read",
          "[guardian][baseline_write][rest][ifmatch][pg]") {
    Harness h;
    auto r = h.send("POST", kBaselines, json{{"name", "Core"}}.dump(), {{"If-Match", "garbage"}});
    CHECK(r.status == 201);
}

// ── the row vanishes between the rename and the member replace ──────────────────────────────────

// ── a change that cannot be read back ────────────────────────────────────────────────────────────

TEST_CASE("baseline REST writes: a change that cannot be read back is a 503 that says to read first",
          "[guardian][baseline_write][rest][pg]") {
    Harness h;
    SECTION("create") {
        // The row read-back is refused by dropping the member table after the write: the view
        // needs the members, so a degraded member read is a failed read-back.
        h.audit_fail_results.clear();
        h.after_attempt = [&h] { h.bl_exec("DROP TABLE baseline_store.baseline_rules"); };
        auto r = h.create(json{{"name", "Core"}});
        CHECK(r.status == 503);
        const auto all = h.baselines->list_baselines();
        REQUIRE(all.size() == 1);
        CHECK(message_of(r.body).find(all[0].baseline_id) != std::string::npos);
        CHECK(r.body["error"]["retry_after_ms"].is_null());
        CHECK(r.body["error"]["remediation"].get<std::string>().find(
                  "GET /api/v1/guaranteed-state/baselines/" + all[0].baseline_id) !=
              std::string::npos);
        REQUIRE(h.audit.size() == 2);
        CHECK(h.audit[1].result == "success"); // the change is recorded as made
    }
}

TEST_CASE("baseline REST update: an update whose outcome is not confirmed says to read first",
          "[guardian][baseline_write][rest][pg][fault]") {
    Harness h;
    const auto id = h.seed_baseline("B");
    h.audit_fail_results.clear();
    // Every statement of the write succeeds and its commit is refused: the answer must not claim
    // that nothing was changed.
    yuzu::test::install_baseline_commit_fault(h.bl_db->dsn());
    auto r = h.update(id, json{{"name", "C"}});
    CHECK(r.status == 503);
    CHECK(message_of(r.body) == "the outcome is not confirmed; read the Baseline before repeating");
    CHECK(message_of(r.body).find("nothing was changed") == std::string::npos);
    CHECK(r.body["error"]["retry_after_ms"].is_null());
    CHECK(r.body["error"]["remediation"].get<std::string>().find(
              "GET /api/v1/guaranteed-state/baselines/{baseline_id}") != std::string::npos);
    REQUIRE(h.audit.size() == 2);
    CHECK(h.audit[0].result == "attempted");
    CHECK(h.audit[1].result == "failure");
    CHECK(h.audit[1].detail == "outcome unconfirmed");
}

TEST_CASE("baseline REST update: a write that never began is a retryable store fault",
          "[guardian][baseline_write][rest][pg][fault]") {
    Harness h;
    const auto id = h.seed_baseline("B");
    h.audit_fail_results.clear();
    // The store goes away after the attempted row: no connection can be leased or BEGIN fails.
    // Nothing ran, so the caller is told to retry.
    h.after_attempt = [&h] { h.bl_db->drop_now(); };
    auto r = h.update(id, json{{"name", "C"}});
    CHECK(r.status == 503);
    CHECK(message_of(r.body).find("not confirmed") == std::string::npos);
    CHECK(message_of(r.body).find("nothing was changed") != std::string::npos);
    CHECK(r.body["error"]["retry_after_ms"] == 5000);
    REQUIRE(h.audit.size() == 2);
    CHECK(h.audit[0].result == "attempted");
    CHECK(h.audit[1].result == "failure");
    CHECK(h.audit[1].detail == "store unavailable");
}

// ── update bounds and body shapes ────────────────────────────────────────────────────────────────

TEST_CASE("baseline REST update: a malformed or out-of-bound body is a 400 that changes nothing",
          "[guardian][baseline_write][rest][pg]") {
    Harness h;
    h.seed_guard("g.a");
    const auto id = h.seed_baseline("B", {"g.a"});
    json many = json::array();
    for (int i = 0; i < 501; ++i)
        many.push_back("g.a");
    struct Case {
        std::string body;
        std::string expect_in_message;
    };
    const std::vector<Case> cases = {
        {"", "invalid JSON"},
        {"{not json", "invalid JSON"},
        {json{{"name", std::string(201, 'n')}}.dump(), "name must be 1 to 200 bytes"},
        {R"({"name":""})", "name must be 1 to 200 bytes"},
        {R"({"name":7})", "name must be a string"},
        {std::string("{\"name\":\"a\\u0000b\"}"), "control characters"},
        {std::string("{\"name\":\"a\\u0001b\"}"), "control characters"},
        {std::string("{\"name\":\"a\xC3\x28" "b\"}"), "invalid"}, // an invalid UTF-8 sequence
        {json{{"description", std::string(2049, 'd')}}.dump(), "description must be at most"},
        {json{{"member_rule_ids", many}}.dump(), "at most 500 entries"},
        {R"({"member_rule_ids":["bad id"]})", "each member rule id"},
        {R"({"lifecycle":"deployed"})", "unknown field: lifecycle"},
    };
    for (const auto& c : cases) {
        INFO("body: " << c.body.substr(0, 80));
        h.audit.clear();
        auto r = h.update(id, c.body);
        CHECK(r.status == 400);
        CHECK(message_of(r.body).find(c.expect_in_message) != std::string::npos);
        REQUIRE(h.audit.size() == 1);
        CHECK(h.audit[0].action == kUpdateAction);
        CHECK(h.audit[0].result == "denied");
        CHECK(h.audit[0].target_id == id);
    }
    CHECK(h.baselines->get_baseline(id)->name == "B");
    CHECK(h.baselines->get_members(id) == std::vector<std::string>{"g.a"});
    CHECK(h.mutations == 0);
    // The bounds are inclusive.
    CHECK(h.update(id, json{{"name", std::string(200, 'n')},
                            {"description", std::string(2048, 'd')}})
              .status == 200);
}

TEST_CASE("baseline REST writes: a repeated JSON key takes the last value, as the parser reads it",
          "[guardian][baseline_write][rest][pg]") {
    Harness h;
    const auto id = h.seed_baseline("B");
    auto c = h.create(std::string(R"({"name":"First","name":"Second"})"));
    REQUIRE(c.status == 201);
    CHECK(c.body["data"]["name"] == "Second");
    auto u = h.update(id, std::string(R"({"name":"One","name":"Two"})"));
    REQUIRE(u.status == 200);
    CHECK(h.baselines->get_baseline(id)->name == "Two");
    // The audit detail names the stored value, never the discarded one.
    CHECK(h.audit.back().detail.find("One") == std::string::npos);
}

TEST_CASE("baseline REST create: a repeated POST after a lost response is a 409 that adds nothing",
          "[guardian][baseline_write][rest][pg]") {
    Harness h;
    auto first = h.create(json{{"name", "Core"}, {"description", "d"}});
    REQUIRE(first.status == 201);
    h.audit.clear();
    auto again = h.create(json{{"name", "Core"}, {"description", "d"}});
    CHECK(again.status == 409);
    CHECK(h.baseline_count() == 1);
    REQUIRE(h.audit.size() == 2);
    CHECK(h.audit[1].result == "failure");
    // The first response carried the id, so a caller that lost it can find the Baseline by name.
    CHECK(h.baselines->get_baseline_by_name("Core")->baseline_id ==
          first.body["data"]["baseline_id"].get<std::string>());
}

TEST_CASE("baseline REST update: replacing the members of a deployed Baseline does not touch what agents enforce",
          "[guardian][baseline_write][rest][pg]") {
    Harness h;
    h.seed_guard("g.a");
    h.seed_guard("g.b");
    const auto id = h.seed_baseline("B", {"g.a"});
    REQUIRE(h.baselines->mark_deployed(id, R"(["g.a"])", "carol").has_value());
    const auto before = h.baselines->get_baseline(id);
    const auto generation_before = h.generation();
    auto r = h.update(id, json{{"member_rule_ids", {"g.b"}}}, {{"If-Match", h.token_of(id)}});
    REQUIRE(r.status == 200);
    const auto after = h.baselines->get_baseline(id);
    CHECK(after->lifecycle == before->lifecycle);
    CHECK(after->deployed_snapshot == before->deployed_snapshot);
    CHECK(after->deployed_at == before->deployed_at);
    CHECK(after->deployed_by == before->deployed_by);
    CHECK(h.generation() == generation_before);
    CHECK(h.push_calls == 0);
    CHECK(r.body["data"]["redeploy_required"] == true);
}

TEST_CASE("baseline REST update: a stale If-Match leaves the members untouched too",
          "[guardian][baseline_write][rest][ifmatch][pg]") {
    Harness h;
    h.seed_guard("g.a");
    h.seed_guard("g.b");
    const auto id = h.seed_baseline("B", {"g.a"});
    const auto token = h.token_of(id);
    // A change lands between the route's read and its write, and it is the members that moved.
    h.after_attempt = [&] {
        REQUIRE(h.baselines->set_members(id, {"g.a", "g.b"}).has_value());
        h.after_attempt = nullptr;
    };
    auto r = h.update(id, json{{"name", "Mine"}, {"member_rule_ids", json::array()}},
                      {{"If-Match", token}});
    CHECK(r.status == 412);
    CHECK(h.baselines->get_baseline(id)->name == "B");
    CHECK(h.baselines->get_members(id) == std::vector<std::string>{"g.a", "g.b"});
}

TEST_CASE("baseline REST update: a row deleted during the request is a 404 and nothing is written",
          "[guardian][baseline_write][rest][pg]") {
    Harness h;
    h.seed_guard("g.a");
    const auto id = h.seed_baseline("B");
    h.after_attempt = [&] {
        REQUIRE(h.baselines->delete_baseline(id).has_value());
        h.after_attempt = nullptr;
    };
    auto r = h.update(id, json{{"name", "C"}, {"member_rule_ids", {"g.a"}}},
                      {{"If-Match", h.token_of(id)}});
    CHECK(r.status == 404);
    CHECK(h.baseline_count() == 0);
    REQUIRE(h.audit.size() == 2);
    CHECK(h.audit[1].result == "denied");
    CHECK(h.audit[1].detail == "baseline removed during the request");
}

TEST_CASE("baseline REST writes: a name with a control byte or only spaces is refused, one with a "
          "visible character is kept as sent",
          "[guardian][baseline_write][rest][pg]") {
    Harness h;
    const auto id = h.seed_baseline("B");
    struct Case {
        std::string name_json; // the JSON string literal, escapes included
        std::string expect;
    };
    const std::vector<Case> refused = {
        {R"("a\u0000b")", "control characters"}, {R"("a\u007fb")", "control characters"},
        {R"("a\nb")", "control characters"},     {R"("a\tb")", "control characters"},
        {R"("\u001fx")", "control characters"},  {R"("   ")", "name must not be blank"},
    };
    for (const auto& c : refused) {
        INFO("name: " << c.name_json);
        h.audit.clear();
        auto create = h.create("{\"name\":" + c.name_json + "}");
        auto update = h.update(id, "{\"name\":" + c.name_json + "}");
        for (const auto* r : {&create, &update}) {
            CHECK(r->status == 400);
            CHECK(message_of(r->body).find(c.expect) != std::string::npos);
        }
        // Each refusal writes one denied row with the fixed detail, never the name.
        REQUIRE(h.audit.size() == 2);
        CHECK(h.audit[0].detail == "invalid request body");
        CHECK(h.audit[1].detail == "invalid request body");
    }
    CHECK(h.baseline_count() == 1);
    CHECK(h.baselines->get_baseline(id)->name == "B");
    // Leading and trailing spaces are removed: the trimmed name is stored.
    auto kept = h.create(json{{"name", " padded "}});
    REQUIRE(kept.status == 201);
    CHECK(kept.body["data"]["name"] == "padded");
}

TEST_CASE("baseline REST create: unknown rule ids beyond ten are counted, not all listed",
          "[guardian][baseline_write][rest][pg]") {
    Harness h;
    h.seed_guard("g.a");
    json ids = json::array({"g.a"});
    for (int i = 0; i < 13; ++i)
        ids.push_back("u" + std::to_string(100 + i));
    auto r = h.create(json{{"name", "Core"}, {"member_rule_ids", ids}});
    CHECK(r.status == 400);
    const auto msg = message_of(r.body);
    CHECK(msg.find("u109") != std::string::npos);
    CHECK(msg.find("u110") == std::string::npos);
    CHECK(msg.find("and 3 more") != std::string::npos);
    CHECK(h.baseline_count() == 0);
}

// ── If-Match is required when members are sent ──────────────────────────────────────────────────

TEST_CASE("baseline REST update: member_rule_ids without If-Match is a 428 that changes nothing",
          "[guardian][baseline_write][rest][ifmatch][pg]") {
    Harness h;
    h.seed_guard("g.a");
    h.seed_guard("g.b");
    const auto id = h.seed_baseline("B", {"g.a"});
    const auto before = h.token_of(id);
    for (const json& body :
         {json{{"member_rule_ids", {"g.b"}}}, json{{"member_rule_ids", json::array()}},
          json{{"name", "Renamed"}, {"member_rule_ids", {"g.b"}}}}) {
        INFO(body.dump());
        h.audit.clear();
        auto r = h.update(id, body);
        CHECK(r.status == 428);
        REQUIRE(r.body.contains("error"));
        CHECK(r.body["error"]["code"] == 428);
        CHECK(message_of(r.body) == "If-Match is required when member_rule_ids is sent");
        CHECK(r.body["error"]["retry_after_ms"].is_null());
        const auto remediation = r.body["error"]["remediation"].get<std::string>();
        CHECK(remediation.find("GET /api/v1/guaranteed-state/baselines/{baseline_id}") !=
              std::string::npos);
        CHECK(remediation.find("updated_at") != std::string::npos);
        // Decided before the attempted row, like the other refusals of the request itself.
        REQUIRE(h.audit.size() == 1);
        CHECK(h.audit[0].result == "denied");
        CHECK(h.audit[0].detail == "precondition required");
        CHECK(h.audit[0].target_id == id);
    }
    CHECK(h.token_of(id) == before); // nothing was written
    CHECK(h.baselines->get_baseline(id)->name == "B");
    CHECK(h.baselines->get_members(id) == std::vector<std::string>{"g.a"});
    CHECK(h.mutations == 0);
}

TEST_CASE(
    "baseline REST update: a name or description alone may omit If-Match, members with it pass",
    "[guardian][baseline_write][rest][ifmatch][pg]") {
    Harness h;
    h.seed_guard("g.a");
    h.seed_guard("g.b");
    const auto id = h.seed_baseline("B", {"g.a"});
    CHECK(h.update(id, json{{"name", "B2"}}).status == 200);
    CHECK(h.update(id, json{{"description", "d"}}).status == 200);
    auto r = h.update(id, json{{"member_rule_ids", {"g.b"}}}, {{"If-Match", h.token_of(id)}});
    REQUIRE(r.status == 200);
    CHECK(r.body["data"]["member_rule_ids"] == json::array({"g.b"}));
    // A POST has no precondition: members are accepted and an If-Match header is ignored.
    auto c =
        h.send("POST", kBaselines, json{{"name", "Fresh"}, {"member_rule_ids", {"g.a"}}}.dump(),
               {{"If-Match", "\"1\""}});
    CHECK(c.status == 201);
}

TEST_CASE("baseline REST update: a malformed If-Match with members stays a 400, a stale one a 412",
          "[guardian][baseline_write][rest][ifmatch][pg]") {
    Harness h;
    h.seed_guard("g.a");
    const auto id = h.seed_baseline("B");
    auto bad = h.update(id, json{{"member_rule_ids", {"g.a"}}}, {{"If-Match", "*"}});
    CHECK(bad.status == 400);
    auto stale = h.update(id, json{{"member_rule_ids", {"g.a"}}}, {{"If-Match", "1"}});
    CHECK(stale.status == 412);
    CHECK(h.baselines->get_members(id).empty());
}

// ── names are trimmed and checked by the shared operation ───────────────────────────────────────

TEST_CASE("baseline REST names: surrounding spaces are removed and the trimmed name is what counts",
          "[guardian][baseline_write][rest][name][pg]") {
    Harness h;
    auto created = h.create(json{{"name", "  Core  "}});
    REQUIRE(created.status == 201);
    CHECK(created.body["data"]["name"] == "Core");
    const auto id = created.body["data"]["baseline_id"].get<std::string>();
    CHECK(h.baselines->get_baseline(id)->name == "Core");
    REQUIRE(h.audit.size() == 2);
    CHECK(h.audit[0].detail == "name=Core"); // the attempted row names the stored name
    CHECK(h.audit[1].detail.rfind("name=Core ", 0) == 0);

    // Two names that differ only in padding are one name.
    auto again = h.create(json{{"name", "Core "}});
    CHECK(again.status == 409);
    CHECK(h.baseline_count() == 1);
    const auto other = h.seed_baseline("Other");
    auto clash = h.update(other, json{{"name", " Core"}});
    CHECK(clash.status == 409);
    CHECK(h.baselines->get_baseline(other)->name == "Other");

    // An update stores and reports the trimmed name too.
    auto renamed = h.update(other, json{{"name", "  Renamed  "}});
    REQUIRE(renamed.status == 200);
    CHECK(renamed.body["data"]["name"] == "Renamed");
    CHECK(h.baselines->get_baseline(other)->name == "Renamed");
}

TEST_CASE("baseline REST names: the 200-byte bound applies after trimming",
          "[guardian][baseline_write][rest][name][pg]") {
    Harness h;
    auto fits = h.create(json{{"name", " " + std::string(200, 'a') + " "}});
    REQUIRE(fits.status == 201);
    CHECK(fits.body["data"]["name"] == std::string(200, 'a'));
    auto over = h.create(json{{"name", " " + std::string(201, 'b') + " "}});
    CHECK(over.status == 400);
    CHECK(message_of(over.body) == "name must be 1 to 200 bytes");
    CHECK(h.baseline_count() == 1);
}

TEST_CASE("baseline REST names: blank, control byte and a tab at the edge are refused",
          "[guardian][baseline_write][rest][name][pg]") {
    Harness h;
    struct Case {
        std::string name;
        std::string message;
    };
    const std::vector<Case> cases{
        {"   ", "name must not be blank"},
        {"\tCore", "name must not contain control characters"},
        {"Core\n", "name must not contain control characters"},
        {"Co\x7f"
         "re",
         "name must not contain control characters"},
    };
    for (const auto& c : cases) {
        INFO(c.message);
        auto r = h.create(json{{"name", c.name}});
        CHECK(r.status == 400);
        CHECK(message_of(r.body) == c.message);
    }
    CHECK(h.baseline_count() == 0);
}

// ═════════════════════════════════════════════════════════════════════════════════════════════════
// POST /api/v1/guaranteed-state/baselines/{baseline_id}/deploy
// DELETE /api/v1/guaranteed-state/baselines/{baseline_id}
// ═════════════════════════════════════════════════════════════════════════════════════════════════

namespace {

std::vector<std::string> results_of(const std::vector<AuditRow>& rows) {
    std::vector<std::string> out;
    for (const auto& r : rows)
        out.push_back(r.result);
    return out;
}

} // namespace

TEST_CASE("baseline REST deploy: a Baseline with an armable member deploys, answers the typed view "
          "and writes attempted then success",
          "[guardian][baseline_lifecycle][rest][pg]") {
    Harness h;
    h.seed_armable_guard("g.a");
    const auto id = h.seed_baseline("B", {"g.a"});
    h.push_return = 3;
    const auto generation_before = h.generation();

    auto r = h.deploy(id);
    REQUIRE(r.status == 200);
    CHECK(r.body["meta"]["api_version"] == "v1");
    const auto& d = r.body["data"];
    CHECK(d["baseline_id"] == id);
    CHECK(d["name"] == "B");
    CHECK(d["lifecycle"] == "deployed");
    CHECK(d["member_rule_ids"] == json::array({"g.a"}));
    CHECK(d["members_changed_since_deploy"] == false);
    CHECK(d["redeploy_required"] == false);
    CHECK(d["deploy"]["was_deployed"] == false);
    CHECK(d["deploy"]["member_count"] == 1);
    CHECK(d["deploy"]["fan_out"] == "dispatched");
    CHECK(d["deploy"]["agents"] == 3);
    CHECK(d["deploy"]["generation_bump"] == "applied");
    CHECK_FALSE(d.contains("audit_persisted"));
    // The ETag is the token the deploy itself produced, and the body carries the same value.
    CHECK(r.etag == "\"" + std::to_string(d["updated_at"].get<std::int64_t>()) + "\"");
    CHECK(h.token_of(id) == std::to_string(d["updated_at"].get<std::int64_t>()));

    // What the fleet enforces now: the snapshot, a raised generation and one full-sync push.
    const auto stored = h.baselines->get_baseline(id);
    REQUIRE(stored.has_value());
    CHECK(stored->lifecycle == "deployed");
    CHECK(stored->deployed_snapshot == R"(["g.a"])");
    CHECK(stored->deployed_by == "alice");
    CHECK(h.generation() > generation_before);
    REQUIRE(h.push_args.size() == 1);
    CHECK(h.push_args[0] == std::make_pair(std::string{}, true));
    CHECK(h.perm_calls.front() == "GuaranteedState:Push");
    CHECK(h.step_up_actions ==
          std::vector<std::string>{"POST /api/v1/guaranteed-state/baselines/{baseline_id}/deploy"});

    const auto rows = h.rows(kDeployAction);
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].result == "attempted");
    CHECK(rows[0].detail == "no preconditions");
    CHECK(rows[0].target_type == "GuaranteedState");
    CHECK(rows[0].target_id == id);
    CHECK(rows[1].result == "success");
    CHECK(
        rows[1].detail.starts_with("B deployed fleet-wide (agents=3, members=1) members_sha256="));
    CHECK(rows[1].target_id == id);
    CHECK(rows[0].actor == "alice");
    CHECK(rows[1].actor == "alice");
}

TEST_CASE(
    "baseline REST deploy: a push that did not run or was deferred is still a 200 that says so",
    "[guardian][baseline_lifecycle][rest][pg]") {
    Harness h;
    h.seed_armable_guard("g.a");
    const auto id = h.seed_baseline("B", {"g.a"});

    h.push_return = -1;
    auto none = h.deploy(id);
    REQUIRE(none.status == 200);
    CHECK(none.body["data"]["deploy"]["fan_out"] == "not_dispatched");
    CHECK(none.body["data"]["deploy"]["agents"].is_null());
    CHECK(none.body["data"]["deploy"]["was_deployed"] == false);
    CHECK(h.audit.back().result == "success");
    CHECK(h.audit.back().detail.starts_with(
        "B deployed fleet-wide (push not wired/failed, members=1)"));

    h.audit.clear();
    h.push_return = -2;
    auto deferred = h.deploy(id);
    REQUIRE(deferred.status == 200);
    CHECK(deferred.body["data"]["deploy"]["fan_out"] == "deferred");
    CHECK(deferred.body["data"]["deploy"]["agents"].is_null());
    CHECK(deferred.body["data"]["deploy"]["was_deployed"] == true); // a re-deploy
    CHECK(h.audit.back().result == "degraded");
}

TEST_CASE("baseline REST deploy: an empty rule set needs the acknowledgement, a refusal writes one "
          "denied row and no attempted row",
          "[guardian][baseline_lifecycle][rest][ack][pg]") {
    Harness h;
    h.seed_guard("g.noarm"); // a Guard with no structured spec cannot be armed
    const auto empty = h.seed_baseline("Empty");
    const auto unarmable = h.seed_baseline("Unarmable", {"g.noarm"});

    for (const auto& id : {empty, unarmable}) {
        h.audit.clear();
        auto r = h.deploy(id);
        INFO(id);
        CHECK(r.status == 400);
        REQUIRE(r.body.contains("error"));
        CHECK(message_of(r.body).find("no enabled Guard an agent can arm") != std::string::npos);
        CHECK(r.body["error"]["remediation"].get<std::string>().find(
                  "acknowledge_empty_rule_set") != std::string::npos);
        CHECK(h.baselines->get_baseline(id)->lifecycle == "draft");
        REQUIRE(h.audit.size() == 1);
        CHECK(h.audit[0].action == kDeployAction);
        CHECK(h.audit[0].result == "denied");
        CHECK(h.audit[0].target_id == id);
    }
    CHECK(h.audit[0].detail == "empty rule set not acknowledged rules=1 members=1 effective=0");
    CHECK(h.push_calls == 0);
    CHECK(h.mutations == 0);

    // false is not an acknowledgement.
    CHECK(h.deploy(empty, json{{"acknowledge_empty_rule_set", false}}).status == 400);

    // true is, and the attempted row says so.
    h.audit.clear();
    auto ok = h.deploy(empty, json{{"acknowledge_empty_rule_set", true}});
    REQUIRE(ok.status == 200);
    CHECK(ok.body["data"]["lifecycle"] == "deployed");
    CHECK(ok.body["data"]["deploy"]["member_count"] == 0);
    REQUIRE(h.audit.size() == 2);
    CHECK(h.audit[0].result == "attempted");
    CHECK(h.audit[0].detail == "ack_empty_rule_set=true");
    CHECK(h.baselines->get_baseline(empty)->deployed_snapshot == "[]");
}

TEST_CASE("baseline REST deploy: the acknowledgement is harmless when the set is not empty",
          "[guardian][baseline_lifecycle][rest][ack][pg]") {
    Harness h;
    h.seed_armable_guard("g.a");
    const auto id = h.seed_baseline("B", {"g.a"});
    auto r = h.deploy(id, json{{"acknowledge_empty_rule_set", true}});
    CHECK(r.status == 200);
    CHECK(h.rows(kDeployAction)[0].detail == "ack_empty_rule_set=true");
}

TEST_CASE(
    "baseline REST deploy: a malformed, unknown-field, non-boolean or oversize body is refused "
    "and changes nothing",
    "[guardian][baseline_lifecycle][rest][pg]") {
    Harness h;
    h.seed_armable_guard("g.a");
    const auto id = h.seed_baseline("B", {"g.a"});
    struct Case {
        std::string body;
        int status;
        std::string detail;
    };
    const std::vector<Case> cases{
        {"{", 400, "invalid JSON body"},
        {"[]", 400, "invalid JSON body"},
        {"\"yes\"", 400, "invalid JSON body"},
        {R"({"acknowledge_empty_rule_set":"true"})", 400, "invalid acknowledgement"},
        {R"({"acknowledge_empty_rule_set":1})", 400, "invalid acknowledgement"},
        {R"({"acknowledge_empty_rule_set":null})", 400, "invalid acknowledgement"},
        {R"({"acknowledge":true})", 400, "unknown request field"},
        {R"({"acknowledge_empty_rule_set":true,"extra":1})", 400, "unknown request field"},
        {std::string(1025, ' '), 413, "request body too large"},
    };
    for (const auto& c : cases) {
        INFO(c.body.substr(0, 64));
        h.audit.clear();
        auto r = h.deploy(id, c.body);
        CHECK(r.status == c.status);
        REQUIRE(r.body.contains("error"));
        REQUIRE(h.audit.size() == 1);
        CHECK(h.audit[0].result == "denied");
        CHECK(h.audit[0].detail == c.detail);
        CHECK(h.baselines->get_baseline(id)->lifecycle == "draft");
    }
    // A nesting bomb is refused before it is parsed.
    {
        h.audit.clear();
        std::string deep;
        for (int i = 0; i < 100; ++i)
            deep += "[";
        auto r = h.deploy(id, deep);
        CHECK(r.status == 400);
        REQUIRE(h.audit.size() == 1);
        CHECK(h.audit[0].detail == "request body nests too deeply");
    }
    // The only accepted query is none: the acknowledgement is a body field here.
    {
        h.audit.clear();
        auto r = h.send(
            "POST", std::string(kBaselines) + "/" + id + "/deploy?acknowledge_empty_rule_set=true",
            "");
        CHECK(r.status == 400);
        REQUIRE(h.audit.size() == 1);
        CHECK(h.audit[0].detail == "unexpected query parameter");
    }
    CHECK(h.push_calls == 0);
    CHECK(h.mutations == 0);
    // An empty body, a whitespace-free empty object and a body of exactly 1 KiB of spaces around
    // an object are all fine.
    CHECK(h.deploy(id, "").status == 200);
    CHECK(h.deploy(id, "{}").status == 200);
}

TEST_CASE(
    "baseline REST deploy: unknown id is a 404 with a denied row, a malformed id a 400 with a denied row naming a fixed placeholder",
    "[guardian][baseline_lifecycle][rest][pg]") {
    Harness h;
    auto missing = h.deploy("0123456789ab");
    CHECK(missing.status == 404);
    CHECK(message_of(missing.body) == "baseline not found");
    REQUIRE(h.audit.size() == 1);
    CHECK(h.audit[0].action == kDeployAction);
    CHECK(h.audit[0].result == "denied");
    CHECK(h.audit[0].detail == "no such baseline");
    CHECK(h.audit[0].target_id == "0123456789ab");

    h.audit.clear();
    for (const auto* bad : {"0123456789AB", "short", "0123456789abc", "A1B2%0AFAKE"}) {
        INFO(bad);
        auto r = h.deploy(bad);
        CHECK(r.status == 400);
        CHECK(message_of(r.body) == "baseline_id must be 12 lowercase hex characters");
    }
    // One denied row per refusal; the path bytes never reach it, a fixed placeholder does.
    REQUIRE(h.audit.size() == 4);
    for (const auto& a : h.audit) {
        CHECK(a.action == kDeployAction);
        CHECK(a.result == "denied");
        CHECK(a.target_id == "invalid-id");
        CHECK(a.detail == "baseline_id malformed");
    }
    CHECK(h.push_calls == 0);
}

TEST_CASE("baseline REST deploy: If-Match is optional, a stale one is a 412 and a matching one is "
          "accepted quoted or bare",
          "[guardian][baseline_lifecycle][rest][ifmatch][pg]") {
    Harness h;
    h.seed_armable_guard("g.a");
    h.seed_armable_guard("g.b");
    const auto id = h.seed_baseline("B", {"g.a"});

    const auto stale = h.token_of(id);
    REQUIRE(h.update(id, json{{"description", "theirs"}}).status == 200);
    h.audit.clear();
    h.mutations = 0;

    auto r = h.deploy(id, "", {{"If-Match", stale}});
    CHECK(r.status == 412);
    CHECK(r.body["error"]["code"] == 412);
    CHECK(r.body["error"]["retry_after_ms"].is_null());
    CHECK(r.body["error"]["remediation"].get<std::string>().find("If-Match") != std::string::npos);
    CHECK(h.baselines->get_baseline(id)->lifecycle == "draft");
    CHECK(h.mutations == 0);
    CHECK(h.push_calls == 0);
    REQUIRE(h.audit.size() == 1); // refused before an attempted row
    CHECK(h.audit[0].result == "denied");
    CHECK(h.audit[0].detail == "precondition failed");

    // A malformed value is a 400 with its own denied row.
    for (const auto* bad : {"*", "W/\"1\"", "abc", "1,2", ""}) {
        INFO(bad);
        h.audit.clear();
        auto m = h.deploy(id, "", {{"If-Match", bad}});
        CHECK(m.status == 400);
        REQUIRE(h.audit.size() == 1);
        CHECK(h.audit[0].detail == "invalid If-Match");
    }

    // The current token, quoted or bare, is accepted, and the attempted row records it.
    h.audit.clear();
    auto quoted = h.deploy(id, "", {{"If-Match", "\"" + h.token_of(id) + "\""}});
    REQUIRE(quoted.status == 200);
    CHECK(h.rows(kDeployAction)[0].detail.starts_with("if_match="));
    auto bare = h.deploy(id, "", {{"If-Match", h.token_of(id)}});
    CHECK(bare.status == 200);
    // Absent applies whatever the Baseline holds now.
    CHECK(h.deploy(id).status == 200);
}

TEST_CASE("baseline REST deploy: a change that lands after the read is caught by the write itself",
          "[guardian][baseline_lifecycle][rest][ifmatch][pg]") {
    Harness h;
    h.seed_armable_guard("g.a");
    const auto id = h.seed_baseline("B", {"g.a"});
    const auto token = h.token_of(id);
    h.after_attempt = [&] {
        REQUIRE(h.baselines
                    ->update_baseline_atomic(id, std::nullopt, std::string{"theirs"}, "bob",
                                             std::nullopt)
                    .has_value());
        h.after_attempt = nullptr;
    };
    auto r = h.deploy(id, "", {{"If-Match", token}});
    CHECK(r.status == 412);
    CHECK(h.baselines->get_baseline(id)->lifecycle == "draft");
    CHECK(h.push_calls == 0);
    REQUIRE(h.audit.size() == 2);
    CHECK(h.audit[0].result == "attempted");
    CHECK(h.audit[1].result == "denied");
    CHECK(h.audit[1].detail == "precondition failed");
}

TEST_CASE("baseline REST deploy: a lost connection after the write is a 503 with no retry advice",
          "[guardian][baseline_lifecycle][rest][unconfirmed][pg]") {
    Harness h;
    h.seed_armable_guard("g.a");
    const auto id = h.seed_baseline("B", {"g.a"});
    const auto generation_before = h.generation();
    h.audit_fail_results.clear();
    yuzu::test::install_baseline_connection_drop(h.bl_db->dsn(), "UPDATE");
    auto r = h.deploy(id);
    CHECK(r.status == 503);
    CHECK(message_of(r.body) == "the outcome is not confirmed; read the Baseline before repeating");
    CHECK(r.body["error"]["retry_after_ms"].is_null());
    CHECK(r.body["error"]["remediation"] ==
          "the outcome is not confirmed; read the Baseline before repeating.");
    CHECK(r.text.find("nothing was changed") == std::string::npos);
    // Nothing converged: no hook, no push, no generation raise.
    CHECK(h.push_calls == 0);
    CHECK(h.mutations == 0);
    CHECK(h.generation() == generation_before);
    // The closing row keeps the name and the member set read before the write.
    REQUIRE(h.audit.size() == 2);
    CHECK(h.audit[0].result == "attempted");
    CHECK(h.audit[1].result == "failure");
    CHECK(h.audit[1].detail.starts_with("outcome unconfirmed name=B members=1 members_sha256="));
}

TEST_CASE("baseline REST delete: a lost connection after the write is a 503 with no retry advice",
          "[guardian][baseline_lifecycle][rest][unconfirmed][pg]") {
    Harness h;
    h.seed_armable_guard("g.a");
    const auto id = h.seed_baseline("B", {"g.a"});
    REQUIRE(h.deploy(id).status == 200);
    h.audit.clear();
    h.push_calls = 0;
    h.mutations = 0;
    const auto generation_before = h.generation();
    h.audit_fail_results.clear();
    yuzu::test::install_baseline_connection_drop(h.bl_db->dsn(), "DELETE");
    auto r = h.del(id, "acknowledge_empty_rule_set=true");
    CHECK(r.status == 503);
    CHECK(message_of(r.body) == "the outcome is not confirmed; read the Baseline before repeating");
    CHECK(r.body["error"]["retry_after_ms"].is_null());
    CHECK(r.text.find("nothing was changed") == std::string::npos);
    CHECK(h.push_calls == 0);
    CHECK(h.mutations == 0);
    CHECK(h.generation() == generation_before);
    // The withdrawn snapshot's count and digest survive the lost reply.
    REQUIRE(h.audit.size() == 2);
    CHECK(h.audit[0].result == "attempted");
    CHECK(h.audit[1].result == "failure");
    CHECK(h.audit[1].detail.starts_with("outcome unconfirmed name=B members=1 members_sha256="));
}

TEST_CASE("baseline REST deploy: an attempted row that cannot be stored changes nothing",
          "[guardian][baseline_lifecycle][rest][audit][pg]") {
    Harness h;
    h.seed_armable_guard("g.a");
    const auto id = h.seed_baseline("B", {"g.a"});
    const auto generation_before = h.generation();
    h.audit_fail_results = {"attempted"};
    auto r = h.deploy(id);
    CHECK(r.status == 503);
    CHECK(r.audit_failed_header);
    CHECK(r.body["error"]["retry_after_ms"] == 5000);
    CHECK(h.baselines->get_baseline(id)->lifecycle == "draft");
    CHECK(h.generation() == generation_before);
    CHECK(h.push_calls == 0);
    CHECK(h.mutations == 0);
    CHECK(h.audit.empty());
}

TEST_CASE("baseline REST deploy: a lost closing row keeps the 200 and flags the response",
          "[guardian][baseline_lifecycle][rest][audit][pg]") {
    Harness h;
    h.seed_armable_guard("g.a");
    const auto id = h.seed_baseline("B", {"g.a"});
    h.audit_fail_results = {"success"};
    auto r = h.deploy(id);
    CHECK(r.status == 200);
    CHECK(r.audit_failed_header);
    CHECK(r.body["data"]["audit_persisted"] == false);
    CHECK(r.body["data"]["lifecycle"] == "deployed");
    CHECK(h.baselines->get_baseline(id)->lifecycle == "deployed");
    REQUIRE(h.audit.size() == 1);
    CHECK(h.audit[0].result == "attempted");
}

TEST_CASE("baseline REST deploy and delete: a generation that could not be raised is in the answer "
          "and the closing row",
          "[guardian][baseline_lifecycle][rest][pg][generation_bump]") {
    Harness h;
    h.seed_armable_guard("g.a");
    const auto id = h.seed_baseline("B", {"g.a"});
    h.remove_generation_row();
    h.push_return = 3;
    auto r = h.deploy(id);
    REQUIRE(r.status == 200);
    CHECK(r.body["data"]["deploy"]["generation_bump"] == "failed");
    CHECK(r.body["data"]["deploy"]["fan_out"] == "not_dispatched");
    CHECK(r.body["data"]["deploy"]["agents"].is_null());
    REQUIRE(h.audit.size() == 2);
    CHECK(h.audit[1].result == "degraded");
    CHECK(h.audit[1].detail.find(" generation_bump=failed") != std::string::npos);

    h.audit.clear();
    auto d = h.del(id, "acknowledge_empty_rule_set=true");
    REQUIRE(d.status == 200);
    CHECK(d.body["data"]["generation_bump"] == "failed");
    CHECK(d.body["data"]["fan_out"] == "not_dispatched");
    REQUIRE(h.audit.size() == 2);
    CHECK(h.audit[1].result == "degraded");
    CHECK(h.audit[1].detail.find(" generation_bump=failed") != std::string::npos);
}

TEST_CASE("baseline REST deploy: a closed or unwired Baseline store is a 503",
          "[guardian][baseline_lifecycle][rest][pg]") {
    {
        Harness h(/*wire_baselines=*/false);
        auto r = h.deploy("0123456789ab");
        CHECK(r.status == 503);
        CHECK(r.body["error"]["retry_after_ms"].is_null());
        CHECK(h.audit.empty());
        auto d = h.del("0123456789ab");
        CHECK(d.status == 503);
        CHECK(h.audit.empty());
    }
    {
        Harness h(/*wire_baselines=*/false, /*wire_closed_store=*/true);
        auto r = h.deploy("0123456789ab");
        CHECK(r.status == 503);
        // The store was not reachable before any write, so nothing was changed and a retry is safe.
        CHECK(r.body["error"]["retry_after_ms"] == 5000);
        CHECK(r.body["error"]["remediation"] == "retry shortly");
        CHECK(r.text.find("nothing was changed") != std::string::npos);
        CHECK(r.text.find("192.0.2.1") == std::string::npos);
        REQUIRE(h.audit.size() == 1);
        CHECK(h.audit[0].result == "failure");
        CHECK(h.audit[0].detail == "store unavailable");
        h.audit.clear();
        auto d = h.del("0123456789ab");
        CHECK(d.status == 503);
        REQUIRE(h.audit.size() == 1);
        CHECK(h.audit[0].action == kDeleteAction);
        CHECK(h.audit[0].result == "failure");
    }
}

TEST_CASE("baseline REST deploy: a deploy that cannot be read back is a 503 that says to read first",
          "[guardian][baseline_lifecycle][rest][pg]") {
    Harness h;
    h.seed_armable_guard("g.a");
    const auto id = h.seed_baseline("B", {"g.a"});
    // The members are dropped after the closing row, so the deploy itself completes and only the
    // read-back that follows it faults.
    h.after_closing = [&] {
        h.bl_exec("DROP TABLE baseline_store.baseline_rules");
        h.after_closing = nullptr;
    };
    auto r = h.deploy(id);
    CHECK(r.status == 503);
    CHECK(message_of(r.body) ==
          "the Baseline was deployed (baseline_id " + id + ") but could not be read back");
    CHECK(r.body["error"]["retry_after_ms"].is_null());
    const auto remediation = r.body["error"]["remediation"].get<std::string>();
    CHECK(remediation.find("read the Baseline with GET /api/v1/guaranteed-state/baselines/" + id +
                           " before changing it again") != std::string::npos);
    CHECK(remediation.find("a repeat of the deploy after that read is safe") != std::string::npos);
    CHECK(remediation.find("policy generation") != std::string::npos);
    CHECK(r.text.find("nothing was changed") == std::string::npos);
    // The deploy stands and is recorded as made.
    REQUIRE(h.audit.size() == 2);
    CHECK(h.audit[0].result == "attempted");
    CHECK(h.audit[1].result == "success");
    CHECK(h.baselines->get_baseline(id)->lifecycle == "deployed");
}

TEST_CASE("baseline REST deploy and delete: a read that faults before any write is a retryable 503",
          "[guardian][baseline_lifecycle][rest][pg]") {
    Harness h;
    h.seed_armable_guard("g.a");
    const auto id = h.seed_baseline("B", {"g.a"});
    const auto generation_before = h.generation();

    const auto check_retryable = [&](const Harness::Resp& r, const char* action) {
        CAPTURE(action);
        CHECK(r.status == 503);
        CHECK(message_of(r.body) == "Guardian Baseline store unavailable; nothing was changed");
        CHECK(r.body["error"]["retry_after_ms"] == 5000);
        CHECK(r.body["error"]["remediation"] == "retry shortly");
        // A refusal decided before the first write writes one failure row and no attempted row.
        REQUIRE(h.audit.size() == 1);
        CHECK(h.audit[0].action == action);
        CHECK(h.audit[0].result == "failure");
        CHECK(h.audit[0].detail == "store unavailable");
        CHECK(h.push_calls == 0);
        CHECK(h.generation() == generation_before);
    };

    SECTION("a deploy whose member read faults") {
        h.bl_exec("DROP TABLE baseline_store.baseline_rules");
        check_retryable(h.deploy(id), kDeployAction);
        CHECK(h.baselines->get_baseline(id)->lifecycle == "draft");
    }
    SECTION("a deploy whose Baseline read faults") {
        h.bl_exec("ALTER TABLE baseline_store.baselines RENAME TO yuzu_test_gone");
        check_retryable(h.deploy(id), kDeployAction);
    }
    SECTION("a delete whose Baseline read faults") {
        h.bl_exec("ALTER TABLE baseline_store.baselines RENAME TO yuzu_test_gone");
        check_retryable(h.del(id), kDeleteAction);
    }
}

TEST_CASE("baseline REST deploy: a row removed between the read and the write is a 404",
          "[guardian][baseline_lifecycle][rest][pg]") {
    Harness h;
    h.seed_armable_guard("g.a");
    const auto id = h.seed_baseline("B", {"g.a"});
    h.after_attempt = [&] {
        h.bl_exec("DELETE FROM baseline_store.baselines WHERE baseline_id = '" + id + "'");
        h.after_attempt = nullptr;
    };
    auto r = h.deploy(id, "", {{"If-Match", h.token_of(id)}});
    CHECK(r.status == 404);
    CHECK(h.push_calls == 0);
    REQUIRE(h.audit.size() == 2);
    CHECK(h.audit[1].result == "denied");
    CHECK(h.audit[1].detail == "baseline removed during the request");
}

TEST_CASE("baseline REST deploy: a refused deploy of a member set the caller never saw is a 412",
          "[guardian][baseline_lifecycle][rest][ifmatch][pg]") {
    // The version token moves when the Baseline's members change, so a client holding the token it
    // read refuses to deploy the new members unseen. A Guard edit does not move it (documented).
    Harness h;
    h.seed_armable_guard("g.a");
    h.seed_armable_guard("g.b");
    const auto id = h.seed_baseline("B", {"g.a"});
    const auto token = h.token_of(id);
    REQUIRE(h.update(id, json{{"member_rule_ids", {"g.a", "g.b"}}}, {{"If-Match", token}}).status ==
            200);
    auto r = h.deploy(id, "", {{"If-Match", token}});
    CHECK(r.status == 412);
    CHECK(h.baselines->get_baseline(id)->lifecycle == "draft");
    // A Guard edit does not change the token: the deploy goes through.
    const auto fresh = h.token_of(id);
    auto read = h.gs->get_rule("g.a");
    REQUIRE(read.has_value());
    REQUIRE(read->has_value());
    auto edited = **read;
    edited.name = "edited";
    REQUIRE(h.gs->update_rule(edited));
    CHECK(h.token_of(id) == fresh);
    CHECK(h.deploy(id, "", {{"If-Match", fresh}}).status == 200);
}

// ── delete ───────────────────────────────────────────────────────────────────────────────────────

TEST_CASE(
    "baseline REST delete: a draft deletes without an acknowledgement and reports not_applicable",
    "[guardian][baseline_lifecycle][rest][pg]") {
    Harness h;
    const auto id = h.seed_baseline("Draft");
    auto r = h.del(id);
    REQUIRE(r.status == 200);
    CHECK(r.body["meta"]["api_version"] == "v1");
    const auto& d = r.body["data"];
    CHECK(d["baseline_id"] == id);
    CHECK(d["name"] == "Draft");
    CHECK(d["was_deployed"] == false);
    CHECK(d["fan_out"] == "not_applicable");
    CHECK(d["agents"].is_null());
    CHECK_FALSE(d.contains("generation_bump"));
    CHECK_FALSE(d.contains("audit_persisted"));
    CHECK_FALSE(h.baselines->get_baseline(id).has_value());
    CHECK(h.push_calls == 0);
    CHECK(h.perm_calls.front() == "GuaranteedState:Delete");
    CHECK(h.step_up_actions ==
          std::vector<std::string>{"DELETE /api/v1/guaranteed-state/baselines/{baseline_id}"});
    const auto rows = h.rows(kDeleteAction);
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].result == "attempted");
    CHECK(rows[0].detail == "no preconditions");
    CHECK(rows[1].result == "success");
    CHECK(rows[1].detail == "Draft (draft)");
    CHECK(rows[1].target_id == id);

    // A repeat after a lost response is a 404, not a second delete.
    h.audit.clear();
    auto again = h.del(id);
    CHECK(again.status == 404);
    REQUIRE(h.audit.size() == 1);
    CHECK(h.audit[0].result == "denied");
    CHECK(h.audit[0].detail == "no such baseline");
}

TEST_CASE(
    "baseline REST delete: a deployed Baseline needs the acknowledgement as a query parameter",
    "[guardian][baseline_lifecycle][rest][ack][pg]") {
    Harness h;
    h.seed_armable_guard("g.a");
    const auto id = h.seed_baseline("B", {"g.a"});
    REQUIRE(h.deploy(id).status == 200);
    h.audit.clear();
    h.push_calls = 0;
    h.push_args.clear();
    h.mutations = 0;

    for (const char* query : {"", "acknowledge_empty_rule_set=false"}) {
        INFO(query);
        h.audit.clear();
        auto r = h.del(id, query);
        CHECK(r.status == 400);
        CHECK(message_of(r.body).find("is deployed") != std::string::npos);
        CHECK(r.body["error"]["remediation"].get<std::string>().find(
                  "acknowledge_empty_rule_set=true") != std::string::npos);
        REQUIRE(h.audit.size() == 1);
        CHECK(h.audit[0].result == "denied");
        CHECK(h.audit[0].detail == "deployed baseline delete not acknowledged");
        CHECK(h.baselines->get_baseline(id).has_value());
    }
    CHECK(h.push_calls == 0);
    CHECK(h.mutations == 0);

    // A body is not where DELETE takes it.
    h.audit.clear();
    auto in_body = h.del(id, "", {}, R"({"acknowledge_empty_rule_set":true})");
    CHECK(in_body.status == 400);
    REQUIRE(h.audit.size() == 1);
    CHECK(h.audit[0].detail == "unexpected request body");
    CHECK(h.baselines->get_baseline(id).has_value());

    h.audit.clear();
    h.push_return = 4;
    auto r = h.del(id, "acknowledge_empty_rule_set=true");
    REQUIRE(r.status == 200);
    CHECK(r.body["data"]["was_deployed"] == true);
    CHECK(r.body["data"]["fan_out"] == "dispatched");
    CHECK(r.body["data"]["agents"] == 4);
    CHECK(r.body["data"]["generation_bump"] == "applied");
    CHECK_FALSE(h.baselines->get_baseline(id).has_value());
    REQUIRE(h.push_args.size() == 1);
    CHECK(h.push_args[0] == std::make_pair(std::string{}, true));
    const auto rows = h.rows(kDeleteAction);
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].result == "attempted");
    CHECK(rows[0].detail == "ack_empty_rule_set=true");
    CHECK(rows[1].result == "success");
    CHECK(rows[1].detail.starts_with("B (was deployed; reconciled agents=4) members=1 members_sha256="));
}

TEST_CASE(
    "baseline REST delete: a push that did not run or was deferred is still a 200 that says so",
    "[guardian][baseline_lifecycle][rest][pg]") {
    Harness h;
    h.seed_armable_guard("g.a");
    const auto a = h.seed_baseline("A", {"g.a"});
    const auto b = h.seed_baseline("Bb", {"g.a"});
    REQUIRE(h.deploy(a).status == 200);
    REQUIRE(h.deploy(b).status == 200);
    h.audit.clear();

    h.push_return = -1;
    auto none = h.del(a, "acknowledge_empty_rule_set=true");
    REQUIRE(none.status == 200);
    CHECK(none.body["data"]["fan_out"] == "not_dispatched");
    CHECK(none.body["data"]["agents"].is_null());
    CHECK(h.audit.back().result == "success");
    CHECK(h.audit.back().detail.starts_with(
        "A (was deployed; push not wired or failed; fleet not re-converged) members=1 "
        "members_sha256="));

    h.audit.clear();
    h.push_return = -2;
    auto deferred = h.del(b, "acknowledge_empty_rule_set=true");
    REQUIRE(deferred.status == 200);
    CHECK(deferred.body["data"]["fan_out"] == "deferred");
    CHECK(h.audit.back().result == "degraded");
}

TEST_CASE("baseline REST delete: the query is strict",
          "[guardian][baseline_lifecycle][rest][ack][pg]") {
    Harness h;
    h.seed_armable_guard("g.a");
    const auto id = h.seed_baseline("B", {"g.a"});
    REQUIRE(h.deploy(id).status == 200);
    h.audit.clear();
    for (const char* query : {"acknowledge_empty_rule_set=yes", "acknowledge_empty_rule_set=TRUE",
                              "acknowledge_empty_rule_set=",
                              "acknowledge_empty_rule_set=false&acknowledge_empty_rule_set=true",
                              "acknowledge_empty_rule_set=true&x=1", "force=true"}) {
        INFO(query);
        h.audit.clear();
        auto r = h.del(id, query);
        CHECK(r.status == 400);
        REQUIRE(h.audit.size() == 1);
        CHECK(h.audit[0].result == "denied");
        CHECK(h.baselines->get_baseline(id).has_value());
    }
    CHECK(h.push_calls == 1); // only the deploy's
}

TEST_CASE(
    "baseline REST delete: If-Match is optional and a stale one is a 412 that changes nothing",
    "[guardian][baseline_lifecycle][rest][ifmatch][pg]") {
    Harness h;
    const auto id = h.seed_baseline("B");
    const auto stale = h.token_of(id);
    REQUIRE(h.update(id, json{{"description", "theirs"}}).status == 200);
    h.audit.clear();
    h.mutations = 0;

    auto r = h.del(id, "", {{"If-Match", stale}});
    CHECK(r.status == 412);
    CHECK(h.baselines->get_baseline(id).has_value());
    CHECK(h.mutations == 0);
    REQUIRE(h.audit.size() == 1);
    CHECK(h.audit[0].result == "denied");
    CHECK(h.audit[0].detail == "precondition failed");

    h.audit.clear();
    auto bad = h.del(id, "", {{"If-Match", "abc"}});
    CHECK(bad.status == 400);
    REQUIRE(h.audit.size() == 1);
    CHECK(h.audit[0].detail == "invalid If-Match");

    auto ok = h.del(id, "", {{"If-Match", "\"" + h.token_of(id) + "\""}});
    CHECK(ok.status == 200);
    CHECK_FALSE(h.baselines->get_baseline(id).has_value());
}

TEST_CASE("baseline REST delete: a change that lands after the read is caught by the write itself",
          "[guardian][baseline_lifecycle][rest][ifmatch][pg]") {
    Harness h;
    const auto id = h.seed_baseline("B");
    const auto token = h.token_of(id);
    h.after_attempt = [&] {
        REQUIRE(h.baselines
                    ->update_baseline_atomic(id, std::nullopt, std::string{"theirs"}, "bob",
                                             std::nullopt)
                    .has_value());
        h.after_attempt = nullptr;
    };
    auto r = h.del(id, "", {{"If-Match", token}});
    CHECK(r.status == 412);
    CHECK(h.baselines->get_baseline(id).has_value());
    REQUIRE(h.audit.size() == 2);
    CHECK(h.audit[1].result == "denied");
    CHECK(h.audit[1].detail == "precondition failed");
}

TEST_CASE("baseline REST deploy and delete: with no If-Match a change after the read is still a 412",
          "[guardian][baseline_lifecycle][rest][ifmatch][pg]") {
    // The operations compare the version token of the row they read, so a caller that sent no
    // If-Match is refused the same way when the Baseline changes between the read and the write.
    Harness h;
    h.seed_armable_guard("g.a");
    h.seed_armable_guard("g.b");
    const auto draft = h.seed_baseline("B", {"g.a"});
    h.after_attempt = [&] {
        REQUIRE(h.baselines->set_members(draft, {"g.a", "g.b"}).has_value());
        h.after_attempt = nullptr;
    };
    auto r = h.deploy(draft);
    CHECK(r.status == 412);
    CHECK(h.baselines->get_baseline(draft)->lifecycle == "draft");
    CHECK(h.push_calls == 0);
    REQUIRE(h.audit.size() == 2);
    CHECK(h.audit[0].result == "attempted");
    CHECK(h.audit[1].result == "denied");
    CHECK(h.audit[1].detail == "precondition failed");

    // A draft delete refused the same way keeps the row.
    h.audit.clear();
    const auto other = h.seed_baseline("C", {"g.a"});
    h.after_attempt = [&] {
        REQUIRE(h.baselines->set_members(other, {"g.b"}).has_value());
        h.after_attempt = nullptr;
    };
    auto d = h.del(other);
    CHECK(d.status == 412);
    CHECK(h.baselines->get_baseline(other).has_value());
    REQUIRE(h.audit.size() == 2);
    CHECK(h.audit[1].result == "denied");
    CHECK(h.audit[1].detail == "precondition failed");
}

TEST_CASE(
    "baseline REST delete: unknown id is a 404 with a denied row, a malformed id a 400 with a denied row naming a fixed placeholder",
    "[guardian][baseline_lifecycle][rest][pg]") {
    Harness h;
    auto missing = h.del("0123456789ab");
    CHECK(missing.status == 404);
    REQUIRE(h.audit.size() == 1);
    CHECK(h.audit[0].action == kDeleteAction);
    CHECK(h.audit[0].result == "denied");
    h.audit.clear();
    for (const auto* bad : {"0123456789AB", "short", "A1B2%0AFAKE"}) {
        INFO(bad);
        CHECK(h.del(bad).status == 400);
    }
    REQUIRE(h.audit.size() == 3);
    for (const auto& a : h.audit) {
        CHECK(a.action == kDeleteAction);
        CHECK(a.result == "denied");
        CHECK(a.target_id == "invalid-id");
        CHECK(a.detail == "baseline_id malformed");
    }
}

TEST_CASE("baseline REST delete: an attempted row that cannot be stored changes nothing; a lost "
          "closing row keeps the 200",
          "[guardian][baseline_lifecycle][rest][audit][pg]") {
    Harness h;
    const auto id = h.seed_baseline("B");
    h.audit_fail_results = {"attempted"};
    auto r = h.del(id);
    CHECK(r.status == 503);
    CHECK(r.audit_failed_header);
    CHECK(r.body["error"]["retry_after_ms"] == 5000);
    CHECK(h.baselines->get_baseline(id).has_value());
    CHECK(h.mutations == 0);
    CHECK(h.audit.empty());

    h.audit_fail_results = {"success"};
    auto lost = h.del(id);
    CHECK(lost.status == 200);
    CHECK(lost.audit_failed_header);
    CHECK(lost.body["data"]["audit_persisted"] == false);
    CHECK_FALSE(h.baselines->get_baseline(id).has_value());
}

// ── gates ────────────────────────────────────────────────────────────────────────────────────────

TEST_CASE("baseline REST lifecycle: each route asks for its own permission",
          "[guardian][baseline_lifecycle][rest][authz][pg]") {
    Harness h;
    h.seed_armable_guard("g.a");
    const auto id = h.seed_baseline("B", {"g.a"});
    h.grant_perms = false;
    CHECK(h.deploy(id).status == 403);
    CHECK(h.del(id).status == 403);
    CHECK(h.perm_calls ==
          std::vector<std::string>{"GuaranteedState:Push", "GuaranteedState:Delete"});
    CHECK(h.audit.empty());
    CHECK(h.baselines->get_baseline(id)->lifecycle == "draft");
    CHECK(h.push_calls == 0);
}

TEST_CASE("baseline REST lifecycle: a token that carries an MCP tier is refused before the "
          "permission check",
          "[guardian][baseline_lifecycle][rest][authz][pg]") {
    Harness h;
    h.seed_armable_guard("g.a");
    const auto id = h.seed_baseline("B", {"g.a"});
    for (const char* tier : {"readonly", "operator", "supervised"}) {
        INFO(tier);
        h.audit.clear();
        h.session_mcp_tier = tier;
        auto dep = h.deploy(id);
        auto del = h.del(id, "acknowledge_empty_rule_set=true");
        CHECK(dep.status == 403);
        CHECK(del.status == 403);
        CHECK(message_of(dep.body).find("deploy_guardian_baseline") != std::string::npos);
        CHECK(message_of(del.body).find("delete_guardian_baseline") != std::string::npos);
        REQUIRE(h.audit.size() == 2);
        CHECK(h.audit[0].action == kDeployAction);
        CHECK(h.audit[0].result == "denied");
        CHECK(h.audit[0].target_id == id);
        CHECK(h.audit[1].action == kDeleteAction);
        CHECK(h.audit[1].result == "denied");
    }
    // Neither the permission gate nor the step-up nor any write was reached.
    CHECK(h.perm_calls.empty());
    CHECK(h.step_up_actions.empty());
    CHECK(h.baselines->get_baseline(id)->lifecycle == "draft");
    CHECK(h.push_calls == 0);
    // A plain token is admitted.
    h.session_mcp_tier.clear();
    CHECK(h.deploy(id).status == 200);
}

TEST_CASE("baseline REST lifecycle: a service-scoped session is refused with a denial row and no "
          "permission named",
          "[guardian][baseline_lifecycle][rest][authz][pg]") {
    Harness h;
    h.seed_armable_guard("g.a");
    const auto id = h.seed_baseline("B", {"g.a"});
    h.session_scope_service = "printers";
    auto dep = h.deploy(id);
    auto del = h.del(id, "acknowledge_empty_rule_set=true");
    auto bad = h.deploy("A1B2%0AFAKE");
    for (const auto& r : {dep, del, bad}) {
        CHECK(r.status == 403);
        CHECK(r.text.find("GuaranteedState:") == std::string::npos);
        CHECK_FALSE(r.body["error"].contains("permission"));
    }
    REQUIRE(h.audit.size() == 3);
    CHECK(h.audit[0].action == kDeployAction);
    CHECK(h.audit[0].result == "denied");
    CHECK(h.audit[0].target_id == id);
    CHECK(h.audit[1].action == kDeleteAction);
    CHECK(h.audit[2].action == kDeployAction);
    CHECK(h.audit[2].target_id.empty()); // a refusal before the id is judged carries no target
    CHECK(h.perm_calls.empty());
    CHECK(h.baselines->get_baseline(id)->lifecycle == "draft");
}

TEST_CASE(
    "baseline REST lifecycle: a refused step-up is the step-up's own answer and changes nothing",
    "[guardian][baseline_lifecycle][rest][stepup][pg]") {
    Harness h;
    h.seed_armable_guard("g.a");
    const auto id = h.seed_baseline("B", {"g.a"});
    h.step_up_ok = false;
    CHECK(h.deploy(id).status == 401);
    CHECK(h.del(id, "acknowledge_empty_rule_set=true").status == 401);
    CHECK(h.step_up_actions ==
          std::vector<std::string>{"POST /api/v1/guaranteed-state/baselines/{baseline_id}/deploy",
                                   "DELETE /api/v1/guaranteed-state/baselines/{baseline_id}"});
    CHECK(h.audit.empty());
    CHECK(h.baselines->get_baseline(id)->lifecycle == "draft");
    CHECK(h.push_calls == 0);
}

TEST_CASE("baseline REST lifecycle: a cookie session from another site is refused, a token is not",
          "[guardian][baseline_lifecycle][rest][authz][csrf][pg]") {
    Harness h;
    h.seed_armable_guard("g.a");
    const auto id = h.seed_baseline("B", {"g.a"});
    h.sink.default_headers = {{"Host", "yuzu.test"}, {"Origin", "https://evil.example"}};
    h.session_auth_source = "local";
    CHECK(h.deploy(id).status == 403);
    CHECK(h.del(id, "acknowledge_empty_rule_set=true").status == 403);
    REQUIRE(h.audit.size() == 2);
    for (const auto& row : h.audit) {
        CHECK(row.action == "csrf.denied");
        CHECK(row.result == "denied");
    }
    CHECK(h.audit[0].target_id == "guaranteed_state_baseline_deploy");
    CHECK(h.audit[1].target_id == "guaranteed_state_baseline_delete");
    CHECK(h.baselines->get_baseline(id)->lifecycle == "draft");
    h.session_auth_source = "api_token";
    CHECK(h.deploy(id).status == 200);
}

TEST_CASE(
    "baseline REST lifecycle: a session or grant that ends after the attempted row changes nothing",
    "[guardian][baseline_lifecycle][rest][authz][pg]") {
    Harness h;
    h.seed_armable_guard("g.a");
    const auto id = h.seed_baseline("B", {"g.a"});
    SECTION("session gone, deploy") {
        h.after_attempt = [&h] {
            h.session_gone = true;
        };
        CHECK(h.deploy(id).status == 401);
        CHECK(h.baselines->get_baseline(id)->lifecycle == "draft");
        REQUIRE(h.audit.size() == 2);
        CHECK(h.audit[1].result == "denied");
        CHECK(h.audit[1].detail == "session no longer valid");
    }
    SECTION("a different account resolves, delete") {
        h.after_attempt = [&h] {
            h.session_user = "mallory";
        };
        CHECK(h.del(id).status == 401);
        CHECK(h.baselines->get_baseline(id).has_value());
        REQUIRE(h.audit.size() == 2);
        CHECK(h.audit[1].actor == "alice");
        CHECK(h.audit[1].detail == "session no longer valid");
    }
    SECTION("an MCP tier or a service scope appears, deploy and delete") {
        h.after_attempt = [&h] { h.session_mcp_tier = "supervised"; };
        CHECK(h.deploy(id).status == 403);
        CHECK(h.baselines->get_baseline(id)->lifecycle == "draft");
        REQUIRE(h.audit.size() == 2);
        CHECK(h.audit[1].result == "denied");
        CHECK(h.audit[1].detail == "session no longer valid");
        h.audit.clear();
        h.session_mcp_tier.clear();
        h.after_attempt = [&h] { h.session_scope_service = "printers"; };
        // The service-scope refusal runs before the first read on a fresh request, so the window
        // is only reachable by a scope that appears after the attempted row.
        CHECK(h.del(id).status == 403);
        CHECK(h.baselines->get_baseline(id).has_value());
        REQUIRE(h.audit.size() == 2);
        CHECK(h.audit[1].detail == "session no longer valid");
    }
    SECTION("grant withdrawn, deploy") {
        h.after_attempt = [&h] {
            h.grant_perms = false;
        };
        CHECK(h.deploy(id).status == 403);
        CHECK(h.baselines->get_baseline(id)->lifecycle == "draft");
        REQUIRE(h.audit.size() == 2);
        CHECK(h.audit[1].detail == "permission no longer held");
    }
    SECTION("grant withdrawn, delete") {
        h.after_attempt = [&h] {
            h.grant_perms = false;
        };
        CHECK(h.del(id).status == 403);
        CHECK(h.baselines->get_baseline(id).has_value());
        REQUIRE(h.audit.size() == 2);
        CHECK(h.audit[1].detail == "permission no longer held");
    }
    CHECK(h.mutations == 0);
    CHECK(h.push_calls == 0);
}

TEST_CASE(
    "baseline REST lifecycle: every row of a request names the one session the route resolved",
    "[guardian][baseline_lifecycle][rest][audit][pg]") {
    Harness h;
    h.seed_armable_guard("g.a");
    const auto id = h.seed_baseline("B", {"g.a"});
    REQUIRE(h.deploy(id).status == 200);
    REQUIRE(h.del(id, "acknowledge_empty_rule_set=true").status == 200);
    CHECK(results_of(h.audit) ==
          std::vector<std::string>{"attempted", "success", "attempted", "success"});
    for (const auto& row : h.audit)
        CHECK(row.actor == "alice");
}

// ── the lifecycle counter: one count per deploy or delete that reached the operation ────────────

namespace {

std::uint64_t lifecycle_count(Harness& h, const char* action, const char* result) {
    return static_cast<std::uint64_t>(
        h.metrics
            .counter(guardian::kBaselineLifecycleMetric,
                     {{"action", action}, {"surface", "rest"}, {"result", result}})
            .value());
}

} // namespace

TEST_CASE("baseline REST deploy and delete count one lifecycle result per attempt",
          "[guardian][baseline_lifecycle][rest][metrics][pg]") {
    Harness h;
    const auto id = h.baselines->create_baseline([] {
        Baseline b;
        b.name = "Counted";
        b.created_by = "seeder";
        b.updated_by = "seeder";
        return b;
    }());
    REQUIRE(id.has_value());

    // A request that never reaches the operation is not counted (a malformed body here).
    CHECK(h.deploy(*id, "not json").status == 400);
    CHECK(lifecycle_count(h, "deploy", "refused") == 0);

    // A Baseline that arms nothing, sent without the acknowledgement.
    CHECK(h.deploy(*id).status == 400);
    CHECK(lifecycle_count(h, "deploy", "refused") == 1);
    CHECK(lifecycle_count(h, "deploy", "applied") == 0);

    CHECK(h.deploy(*id, json{{"acknowledge_empty_rule_set", true}}).status == 200);
    CHECK(lifecycle_count(h, "deploy", "applied") == 1);
    CHECK(lifecycle_count(h, "deploy", "refused") == 1);

    // A deployed Baseline's delete without the acknowledgement, then with it.
    CHECK(h.del(*id).status == 400);
    CHECK(lifecycle_count(h, "delete", "refused") == 1);
    CHECK(h.del(*id, "acknowledge_empty_rule_set=true").status == 200);
    CHECK(lifecycle_count(h, "delete", "applied") == 1);

    // The other surfaces' series are untouched.
    CHECK(h.metrics
              .counter(guardian::kBaselineLifecycleMetric,
                       {{"action", "deploy"}, {"surface", "mcp"}, {"result", "applied"}})
              .value() == 0);
}
