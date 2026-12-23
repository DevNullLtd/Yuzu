/**
 * test_rest_guardian_baseline_writes.cpp -- POST /api/v1/guaranteed-state/baselines and
 * PUT /api/v1/guaranteed-state/baselines/{baseline_id} through TestRouteSink, with real Postgres
 * Baseline and Guard stores behind stub gates.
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

#include "baseline_store.hpp"
#include "guaranteed_state_store.hpp"
#include "guardian_baseline_ops_types.hpp"
#include "mfa_step_up.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "rest_api_v1.hpp"
#include "test_route_sink.hpp"

#include "../test_helpers.hpp"

#include <catch2/catch_test_macros.hpp>
#include <libpq-fe.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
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

struct AuditRow {
    std::string action, result, target_type, target_id, detail;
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
    bool grant_perms{true};
    std::vector<std::string> perm_calls;
    bool step_up_ok{true};
    std::vector<std::string> step_up_actions;
    // Audit stub.
    std::vector<AuditRow> audit;
    std::vector<std::string> audit_fail_results; // a row with one of these results is not stored
    int mutations{0};
    int push_calls{0};

    RestApiV1 api;
    yuzu::server::test::TestRouteSink sink; // declared AFTER the route owner it registers

    explicit Harness(bool wire_baselines = true, bool wire_closed_store = false) {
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
            auth::Session s;
            s.username = session_user;
            s.role = auth::Role::admin;
            s.auth_source = session_auth_source;
            s.token_scope_service = session_scope_service;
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
            audit.push_back({action, result, target_type, target_id, detail});
            return true;
        };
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
            /*metrics_registry=*/nullptr, /*session_revoke_fn=*/{},
            /*execution_event_bus=*/nullptr, /*result_set_store=*/nullptr,
            /*command_dispatch_fn=*/{}, step_up,
            /*guardian_push_fn=*/
            RestApiV1::GuardianPushFn{
                [this](const std::string&, bool, bool, const guardian::PushIntentFn&) {
                    ++push_calls;
                    return 0;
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
    };
    Resp send(const std::string& method, const std::string& path, const std::string& body) {
        auto res = sink.dispatch(method, path, body);
        REQUIRE(res);
        Resp r;
        r.status = res->status;
        r.text = res->body;
        r.body = json::parse(res->body, nullptr, /*allow_exceptions=*/false);
        r.audit_failed_header = res->get_header_value("Sec-Audit-Failed") == "true";
        return r;
    }
    Resp create(const std::string& body) { return send("POST", kBaselines, body); }
    Resp create(const json& body) { return create(body.dump()); }
    Resp update(const std::string& id, const std::string& body) {
        return send("PUT", std::string(kBaselines) + "/" + id, body);
    }
    Resp update(const std::string& id, const json& body) { return update(id, body.dump()); }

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
    CHECK(r.text.find("\"data\":{\"baseline_id\":\"" + id +
                      "\",\"name\":\"Core\",\"description\":\"\",\"lifecycle\":\"draft\","
                      "\"member_rule_ids\":[],\"members_changed_since_deploy\":false,"
                      "\"redeploy_required\":false}") != std::string::npos);

    // The row is stored with the session's principal; the store hook fired once; nothing pushed.
    auto stored = h.baselines->get_baseline(id);
    REQUIRE(stored.has_value());
    CHECK(stored->created_by == "alice");
    CHECK(stored->updated_by == "alice");
    CHECK(h.push_calls == 0);

    // Gates: the permission pair is exactly GuaranteedState:Write, step-up named the route.
    CHECK(h.perm_calls == std::vector<std::string>{"GuaranteedState:Write"});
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
    CHECK(h.audit[1].detail == "name=Core members=3");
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

TEST_CASE("baseline REST create: members that cannot be saved leave the draft and name its id",
          "[guardian][baseline_write][rest][pg]") {
    Harness h;
    h.seed_guard("g.a");
    h.bl_exec("DROP TABLE baseline_store.baseline_rules");
    auto r = h.create(json{{"name", "Core"}, {"member_rule_ids", {"g.a"}}});
    CHECK(r.status == 503);
    CHECK(r.body["error"]["retry_after_ms"] == 5000);
    auto all = h.baselines->list_baselines();
    REQUIRE(all.size() == 1);
    CHECK(message_of(r.body).find(all[0].baseline_id) != std::string::npos);
    REQUIRE(h.audit.size() == 2);
    CHECK(h.audit[1].result == "failure");
    CHECK(h.audit[1].target_id == all[0].baseline_id);
    CHECK(h.audit[1].detail == "created without members");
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
    CHECK(h.mutations == 1);
    CHECK(h.push_calls == 0);
    CHECK(h.step_up_actions ==
          std::vector<std::string>{"PUT /api/v1/guaranteed-state/baselines/{baseline_id}"});
    CHECK(h.perm_calls == std::vector<std::string>{"GuaranteedState:Write"});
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
    CHECK(h.audit[1].detail == "name=New members=0 deployed=false");
}

TEST_CASE("baseline REST update: a present member list replaces the set, an empty one clears it",
          "[guardian][baseline_write][rest][pg]") {
    Harness h;
    h.seed_guard("g.a");
    h.seed_guard("g.b");
    h.seed_guard("g.c");
    const auto id = h.seed_baseline("B", {"g.a", "g.b"});

    auto replaced = h.update(id, json{{"member_rule_ids", {"g.c"}}});
    REQUIRE(replaced.status == 200);
    CHECK(replaced.body["data"]["member_rule_ids"] == json::array({"g.c"}));
    CHECK(replaced.body["data"]["name"] == "B"); // the name was not sent and is kept

    auto cleared = h.update(id, json{{"member_rule_ids", json::array()}});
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

TEST_CASE("baseline REST update: unknown id is a 404, a malformed id a 400 with no audit row",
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
    CHECK(h.audit.empty());
}

TEST_CASE("baseline REST update: unknown rule ids and a taken name change nothing",
          "[guardian][baseline_write][rest][pg]") {
    Harness h;
    h.seed_guard("g.a");
    h.seed_baseline("Taken");
    const auto id = h.seed_baseline("Mine", {"g.a"});

    auto bad = h.update(id, json{{"name", "Renamed"}, {"member_rule_ids", {"g.a", "ghost"}}});
    CHECK(bad.status == 400);
    CHECK(message_of(bad.body).find("ghost") != std::string::npos);
    CHECK(h.baselines->get_baseline(id)->name == "Mine");

    h.audit.clear();
    auto taken = h.update(id, json{{"name", "Taken"}, {"member_rule_ids", json::array()}});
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

    auto changed = h.update(id, json{{"member_rule_ids", {"g.a", "g.b"}}});
    REQUIRE(changed.status == 200);
    CHECK(changed.body["data"]["lifecycle"] == "deployed");
    CHECK(changed.body["data"]["members_changed_since_deploy"] == true);
    CHECK(changed.body["data"]["redeploy_required"] == true);
    CHECK(h.audit.back().detail == "name=B2 members=2 deployed=true");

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
    auto r = h.update(id, json{{"name", "Changed"}, {"member_rule_ids", json::array()}});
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

TEST_CASE(
    "baseline REST update: members that cannot be replaced keep the new name and say to repeat",
    "[guardian][baseline_write][rest][pg]") {
    Harness h;
    h.seed_guard("g.a");
    const auto id = h.seed_baseline("B");
    h.bl_exec("DROP TABLE baseline_store.baseline_rules");
    auto r = h.update(id, json{{"name", "Renamed"}, {"member_rule_ids", {"g.a"}}});
    CHECK(r.status == 503);
    CHECK(r.body["error"]["retry_after_ms"] == 5000);
    CHECK(message_of(r.body).find("repeat the PUT") != std::string::npos);
    CHECK(h.baselines->get_baseline(id)->name == "Renamed");
    REQUIRE(h.audit.size() == 2);
    CHECK(h.audit[1].result == "failure");
    CHECK(h.audit[1].detail == "members not replaced");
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
