/**
 * test_account_person_routes.cpp - four-eyes P3: the administrator surface of the account-to-person
 * mapping, `/api/v1/account-persons` (list, set, clear), driven through the real routes over a
 * real AccountPersonStore, ScimStore and AuditStore on the RbacRoleHarness database (PG-gated;
 * zero skips when YUZU_TEST_POSTGRES_DSN is set).
 *
 * Pinned: administrator only in BOTH RBAC states, the list read included (owner ruling
 * 2026-12-25); a service-scoped token, an engine session and an MCP-tier bearer are refused by
 * the shared credential-class refusals before the predicate; step-up runs on the writes with the
 * table's labels; a strict body; a lost in-transaction audit row changes nothing; the list fails
 * closed when its audit row does not persist.
 */

#include "account_person_routes.hpp"
#include "mcp_jsonrpc.hpp"
#include "mcp_server.hpp"
#include "pg/pg_exec.hpp"
#include "account_person_store.hpp"
#include "audit_store.hpp"
#include "revocation_source_admin_gate.hpp"
#include "step_up_policy.hpp"

#include "test_rbac_admin_surface_harness.hpp" // RbacRoleHarness

#include "yuzu/server/scim_store.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <memory>
#include <optional>
#include <string>
#include <vector>

using namespace yuzu::server;
using nlohmann::json;

namespace {

constexpr const char* kBase = "/api/v1/account-persons";
constexpr const char* kClear = "/api/v1/account-persons/clear";

struct Fx {
    RbacRoleHarness h;
    std::optional<ScimStore> scim;
    std::optional<AuditStore> audit;
    std::optional<AccountPersonStore> people;
    AccountPersonRoutes routes;
    std::function<bool(httplib::Response&)> step_up_refuses;
    std::vector<std::string> step_up_actions;

    explicit Fx(bool with_audit_store = true, bool with_store = true) {
        scim.emplace(h.auth_db.pool());
        REQUIRE(scim->is_open());
        audit.emplace(h.auth_db.pool());
        REQUIRE(audit->is_open());
        people.emplace(h.auth_db.pool(), with_audit_store ? &*audit : nullptr);
        INFO(people->open_error());
        REQUIRE(people->is_open());

        AccountPersonRoutes::Deps d;
        d.auth_fn = [this](const httplib::Request&, httplib::Response&)
            -> std::optional<auth::Session> {
            if (!h.auth_enabled)
                return std::nullopt;
            return h.rest_session();
        };
        d.audit_fn = [this](const httplib::Request&, const std::string& action,
                            const std::string& result, const std::string& target_type,
                            const std::string& target_id, const std::string& detail) {
            h.audit_log.push_back({action, result, target_id, detail, target_type});
            return h.audit_persists(result);
        };
        d.audit_event_fn = [](const httplib::Request&, const auth::Session& s,
                              const std::string& role, const std::string& action,
                              const std::string& result, const std::string& target_type,
                              const std::string& target_id) {
            AuditEvent ev;
            ev.principal = s.username;
            ev.principal_role = role;
            ev.action = action;
            ev.result = result;
            ev.target_type = target_type;
            ev.target_id = target_id;
            return ev;
        };
        d.admin_fn = [this](const auth::Session& s, bool is_write) {
            return revocation_source::decide_admin(s, h.auth_db.get(), h.rbac.get(),
                                                   RbacAdminSurface::kRest, is_write);
        };
        d.write_gate = WriteGate{};
        d.step_up_fn = [this](const httplib::Request&, httplib::Response& res,
                              const auth::Session&, const std::string& action) {
            step_up_actions.push_back(action);
            if (step_up_refuses && step_up_refuses(res))
                return false;
            return true;
        };
        d.store = with_store ? &*people : nullptr;
        routes.register_routes(h.sink, std::move(d));
    }
    Fx(const Fx&) = delete;
    Fx& operator=(const Fx&) = delete;

    void plain_user(bool rbac_on) {
        REQUIRE(h.auth_db->upsert_user(h.session_user, "hash", "salt", auth::Role::user)
                    .has_value());
        if (rbac_on) {
            h.rbac->set_rbac_enabled(true);
            REQUIRE(h.rbac->assign_role({"user", h.session_user, "Viewer"}).has_value());
        }
    }

    std::unique_ptr<httplib::Response> set(const std::string& principal,
                                           const std::string& person) {
        return h.sink.dispatch("PUT", kBase, json{{"principal", principal}, {"person_id", person}}.dump());
    }
    std::unique_ptr<httplib::Response> clear(const std::string& principal) {
        return h.sink.dispatch("POST", kClear, json{{"principal", principal}}.dump());
    }
    std::unique_ptr<httplib::Response> list(const std::string& query = {}) {
        return h.sink.dispatch("GET", std::string(kBase) + query);
    }

    /// The effective root of `principal`, read straight from the store.
    HumanRoot root(const std::string& principal) {
        const std::string names[1] = {principal};
        return people->resolve(names)[0];
    }
    int committed_rows(const std::string& action) {
        auto lease = h.auth_db.pool().acquire();
        REQUIRE(lease);
        auto r = pg::exec_params(lease.get(),
                                 "SELECT 1 FROM audit_store.audit_events WHERE action = $1",
                                 std::vector<std::string>{action});
        REQUIRE(r.ok());
        return PQntuples(r.get());
    }
};

json body_of(const std::unique_ptr<httplib::Response>& r) {
    return json::parse(r->body, nullptr, false);
}

} // namespace

TEST_CASE("account person routes: an administrator sets, lists and clears a mapping in both RBAC "
          "states",
          "[server][routes][account_person][pg]") {
    for (const bool rbac_on : {false, true}) {
        INFO("rbac_on=" << rbac_on);
        Fx fx;
        fx.h.make_caller_admin(rbac_on);

        auto s = fx.set("alice", "p-alice");
        REQUIRE(s);
        INFO(s->body);
        REQUIRE(s->status == 200);
        const auto sj = body_of(s)["data"];
        CHECK(sj["changed"] == true);
        CHECK(sj["hand_set_person"] == "p-alice");
        CHECK(sj["root"]["kind"] == "person");
        CHECK(sj["root"]["source"] == "hand_set");
        CHECK(sj["root"]["person_id"] == "p-alice");
        CHECK(fx.root("alice").person_id == "p-alice");
        CHECK(fx.committed_rows(AccountPersonStore::kSetAction) == 1);
        CHECK(s->get_header_value("Cache-Control") == "no-store, private");

        // The same person again changes nothing and writes no row.
        auto again = fx.set("alice", "p-alice");
        REQUIRE(again);
        CHECK(again->status == 200);
        CHECK(body_of(again)["data"]["changed"] == false);
        CHECK(fx.committed_rows(AccountPersonStore::kSetAction) == 1);

        // An SSO principal goes in the body ('#' and '/' never reach the path).
        auto sso = fx.set("oidc:https://idp.example/realm#sub-1", "p-alice");
        REQUIRE(sso);
        CHECK(sso->status == 200);

        auto l = fx.list();
        REQUIRE(l);
        INFO(l->body);
        REQUIRE(l->status == 200);
        const auto lj = body_of(l)["data"];
        CHECK(lj["count"] == 2);
        CHECK(lj["truncated"] == false);
        CHECK(lj["accounts"][0]["principal"] == "alice");
        CHECK(lj["accounts"][0]["hand_set_by"] == "admin");

        auto one = fx.list("?limit=1");
        REQUIRE(one);
        CHECK(body_of(one)["data"]["count"] == 1);
        CHECK(body_of(one)["data"]["truncated"] == true);

        auto c = fx.clear("alice");
        REQUIRE(c);
        CHECK(c->status == 200);
        CHECK(body_of(c)["data"]["changed"] == true);
        CHECK(body_of(c)["data"]["previous_hand_set_person"] == "p-alice");
        CHECK(fx.root("alice").kind == HumanRootKind::kUnmapped);
        CHECK(fx.committed_rows(AccountPersonStore::kClearAction) == 1);

        CHECK(fx.step_up_actions ==
              std::vector<std::string>{"PUT /api/v1/account-persons", "PUT /api/v1/account-persons",
                                       "PUT /api/v1/account-persons",
                                       "POST /api/v1/account-persons/clear"});
        // The handlers' labels are the kStepUpPolicy rows'.
        for (const auto& label : fx.step_up_actions) {
            const auto* row = step_up_policy_for_label(label);
            REQUIRE(row != nullptr);
            CHECK(row->cls == StepUpClass::kRequired);
        }
    }
}

TEST_CASE("account person routes: a non-administrator is refused list, set and clear in both "
          "RBAC states",
          "[server][routes][account_person][pg]") {
    for (const bool rbac_on : {false, true}) {
        INFO("rbac_on=" << rbac_on);
        Fx fx;
        fx.plain_user(rbac_on);
        REQUIRE(fx.people->set_person("alice", "p-alice", AuditEvent{}).has_value());
        auto l = fx.list();
        REQUIRE(l);
        CHECK(l->status == 403);
        CHECK(l->body.find("p-alice") == std::string::npos);
        auto s = fx.set("alice", "p-bob");
        REQUIRE(s);
        CHECK(s->status == 403);
        auto c = fx.clear("alice");
        REQUIRE(c);
        CHECK(c->status == 403);
        CHECK(fx.root("alice").person_id == "p-alice");
        CHECK(fx.step_up_actions.empty());
        bool denied_row = false;
        for (const auto& a : fx.h.audit_log)
            denied_row = denied_row || (a.action == AccountPersonStore::kSetAction &&
                                        a.result == "denied");
        CHECK(denied_row);
    }
}

TEST_CASE("account person routes: a service-scoped token, an engine session and an MCP-tier "
          "bearer are refused even when the account is an administrator",
          "[server][routes][account_person][pg]") {
    Fx fx;
    fx.h.make_caller_admin(false);
    SECTION("service-scoped token") { fx.h.session_token_scope_service = "svc-a"; }
    SECTION("engine session") { fx.h.session_principal_kind = "engine"; }
    SECTION("MCP-tier bearer") { fx.h.rest_session_mcp_tier = "supervised"; }
    for (auto* r : {fx.list().release(), fx.set("alice", "p-x").release(),
                    fx.clear("alice").release()}) {
        std::unique_ptr<httplib::Response> owned(r);
        REQUIRE(owned);
        CHECK(owned->status == 403);
    }
    CHECK(fx.root("alice").kind == HumanRootKind::kUnmapped);
    CHECK(fx.step_up_actions.empty());
}

TEST_CASE("account person routes: the body is strict and the store's refusals are 400",
          "[server][routes][account_person][pg]") {
    Fx fx;
    fx.h.make_caller_admin(true);
    const auto status_of = [&](const std::string& path, const std::string& body, bool put) {
        auto r = fx.h.sink.dispatch(put ? "PUT" : "POST", path, body);
        REQUIRE(r);
        return r->status;
    };
    CHECK(status_of(kBase, "not json", true) == 400);
    CHECK(status_of(kBase, R"(["alice"])", true) == 400);
    CHECK(status_of(kBase, R"({"principal":"alice"})", true) == 400);
    CHECK(status_of(kBase, R"({"principal":"alice","person_id":7})", true) == 400);
    CHECK(status_of(kBase, R"({"principal":"alice","person_id":"p","extra":"x"})", true) == 400);
    CHECK(status_of(kClear, R"({"principal":"alice","person_id":"p"})", false) == 400);
    CHECK(status_of(kBase, std::string(kAccountPersonBodyMaxBytes + 1, ' '), true) == 413);
    // The store's validators: engine and ad principals, case variants, a bad person id.
    for (const char* p : {"engine:vuln", "ad:corp#bob", "OIDC:iss#sub", "bad name"}) {
        INFO(p);
        CHECK(fx.set(p, "p-ok")->status == 400);
    }
    CHECK(fx.set("alice", "")->status == 400);
    CHECK(fx.set("alice", "has space")->status == 400);
    CHECK(fx.set("alice", std::string(kMaxPersonIdBytes + 1, 'a'))->status == 400);
    CHECK(fx.list("?limit=0")->status == 400);
    CHECK(fx.list("?limit=1001")->status == 400);
    CHECK(fx.list("?limit=x")->status == 400);
    CHECK(fx.root("alice").kind == HumanRootKind::kUnmapped);
}

TEST_CASE("account person routes: a refused step-up stops the write before any change",
          "[server][routes][account_person][pg]") {
    Fx fx;
    fx.h.make_caller_admin(false);
    fx.step_up_refuses = [](httplib::Response& res) {
        res.status = 401;
        return true;
    };
    auto r = fx.set("alice", "p-alice");
    REQUIRE(r);
    CHECK(r->status == 401);
    CHECK(fx.root("alice").kind == HumanRootKind::kUnmapped);
}

TEST_CASE("account person routes: no audit row, no change; an unauditable list returns no data",
          "[server][routes][account_person][pg]") {
    SECTION("the store has no audit store: a write is 503 and changes nothing") {
        Fx fx(/*with_audit_store=*/false);
        fx.h.make_caller_admin(false);
        auto r = fx.set("alice", "p-alice");
        REQUIRE(r);
        CHECK(r->status == 503);
        CHECK(fx.root("alice").kind == HumanRootKind::kUnmapped);
    }
    SECTION("the list's success row does not persist: 503 with no data") {
        Fx fx;
        fx.h.make_caller_admin(false);
        REQUIRE(fx.people->set_person("alice", "p-alice", AuditEvent{}).has_value());
        fx.h.audit_fail_result = "success";
        auto r = fx.list();
        REQUIRE(r);
        CHECK(r->status == 503);
        CHECK(r->body.find("p-alice") == std::string::npos);
    }
}

TEST_CASE("account person routes: an unwired store answers 503",
          "[server][routes][account_person][pg]") {
    Fx fx(/*with_audit_store=*/true, /*with_store=*/false);
    fx.h.make_caller_admin(false);
    CHECK(fx.list()->status == 503);
    CHECK(fx.set("alice", "p")->status == 503);
}

namespace {

json mcp_body(const std::unique_ptr<httplib::Response>& r) {
    REQUIRE(r);
    auto j = json::parse(r->body, nullptr, false);
    REQUIRE_FALSE(j.is_discarded());
    return j;
}

/// The tool's structured result, or null when the call answered an error.
json mcp_result(const std::unique_ptr<httplib::Response>& r) {
    const auto j = mcp_body(r);
    if (!j.contains("result"))
        return nullptr;
    REQUIRE(j["result"].contains("structuredContent"));
    return j["result"]["structuredContent"];
}

// The audit store persists no mcp_tool column, so the row is counted by its action alone.
int mcp_tool_rows(Fx& fx, const std::string& action) {
    auto lease = fx.h.auth_db.pool().acquire();
    REQUIRE(lease);
    auto r = pg::exec_params(
        lease.get(), "SELECT 1 FROM audit_store.audit_events WHERE action = $1",
        std::vector<std::string>{action});
    REQUIRE(r.ok());
    return PQntuples(r.get());
}

} // namespace

TEST_CASE("account person MCP twins: an administrator sets, lists and clears through the "
          "approval-gated tools",
          "[server][mcp][account_person][pg]") {
    for (const bool rbac_on : {false, true}) {
        INFO("rbac_on=" << rbac_on);
        Fx fx;
        fx.h.mcp.set_account_person_store(&*fx.people, [](const httplib::Request&,
                                                           const auth::Session& s,
                                                           const std::string& role,
                                                           const std::string& action,
                                                           const std::string& result,
                                                           const std::string& type,
                                                           const std::string& target) {
            AuditEvent ev;
            ev.principal = s.username;
            ev.principal_role = role;
            ev.action = action;
            ev.result = result;
            ev.target_type = type;
            ev.target_id = target;
            return ev;
        });
        fx.h.make_caller_admin(rbac_on);

        const auto set = mcp_result(fx.h.mcp_call_tool_approved(
            "set_account_person", json{{"principal", "alice"}, {"person_id", "p-alice"}}));
        INFO(set.dump());
        REQUIRE(set.is_object());
        CHECK(set["changed"] == true);
        CHECK(set["root"]["person_id"] == "p-alice");
        CHECK(fx.root("alice").person_id == "p-alice");
        CHECK(mcp_tool_rows(fx, AccountPersonStore::kSetAction) == 1);

        const auto list = mcp_result(fx.h.mcp_call_tool("list_account_persons", json::object()));
        INFO(list.dump());
        REQUIRE(list.is_object());
        CHECK(list["count"] == 1);
        CHECK(list["accounts"][0]["principal"] == "alice");

        const auto clear = mcp_result(
            fx.h.mcp_call_tool_approved("clear_account_person", json{{"principal", "alice"}}));
        REQUIRE(clear.is_object());
        CHECK(clear["changed"] == true);
        CHECK(fx.root("alice").kind == HumanRootKind::kUnmapped);
        CHECK(mcp_tool_rows(fx, AccountPersonStore::kClearAction) == 1);
    }
}

TEST_CASE("account person MCP twins: a non-administrator is refused every tool, and a write "
          "without an MCP tier is refused",
          "[server][mcp][account_person][pg]") {
    for (const bool rbac_on : {false, true}) {
        INFO("rbac_on=" << rbac_on);
        Fx fx;
        fx.h.mcp.set_account_person_store(&*fx.people, [](const httplib::Request&,
                                                           const auth::Session&,
                                                           const std::string&,
                                                           const std::string&,
                                                           const std::string&,
                                                           const std::string&,
                                                           const std::string&) {
            return AuditEvent{};
        });
        fx.plain_user(rbac_on);
        REQUIRE(fx.people->set_person("alice", "p-alice", AuditEvent{}).has_value());
        const auto list = mcp_body(fx.h.mcp_call_tool("list_account_persons", json::object()));
        CHECK(list.contains("error"));
        CHECK(list.dump().find("p-alice") == std::string::npos);
        const auto set = mcp_body(fx.h.mcp_call_tool_approved(
            "set_account_person", json{{"principal", "alice"}, {"person_id", "p-bob"}}));
        CHECK(set.contains("error"));
        CHECK(fx.root("alice").person_id == "p-alice");
    }
    SECTION("an administrator with no MCP tier") {
        Fx fx;
        fx.h.mcp.set_account_person_store(&*fx.people, [](const httplib::Request&,
                                                           const auth::Session&,
                                                           const std::string&,
                                                           const std::string&,
                                                           const std::string&,
                                                           const std::string&,
                                                           const std::string&) {
            return AuditEvent{};
        });
        fx.h.make_caller_admin(false);
        fx.h.session_mcp_tier = "";
        const auto set = mcp_body(fx.h.mcp_call_tool(
            "set_account_person", json{{"principal", "alice"}, {"person_id", "p-x"}}));
        CHECK(set.contains("error"));
        CHECK(fx.root("alice").kind == HumanRootKind::kUnmapped);
    }
}

TEST_CASE("account person MCP twins: an unwired store is an internal error, never an empty list",
          "[server][mcp][account_person][pg]") {
    Fx fx;
    fx.h.make_caller_admin(false);
    const auto list = mcp_body(fx.h.mcp_call_tool("list_account_persons", json::object()));
    REQUIRE(list.contains("error"));
    CHECK(list["error"]["code"] == mcp::kInternalError);
}
