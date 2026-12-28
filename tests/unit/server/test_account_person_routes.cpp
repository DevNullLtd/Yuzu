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

#include <map>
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

// An Administrator mints and a second person approves; the caller then loses the Administrator role
// and recalls the ticket. The check before the ticket refuses the recall, so the approved ticket is
// not spent and the mapping is unchanged (adversarial review CODEX-03).
TEST_CASE("account person MCP twins: a caller demoted after the approval does not spend the ticket",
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
        fx.h.make_caller_admin(rbac_on);
        const json args{{"principal", "alice"}, {"person_id", "p-alice"}};
        const std::string approval_id = fx.h.mcp_mint_and_approve("set_account_person", args);
        // With RBAC on the caller's authority is its Administrator grant and its local role is
        // user, so turning enforcement off demotes it (this harness has no session store, which
        // unassign_role needs). That leg therefore mints and is approved under RBAC on and is
        // recalled under RBAC off: a grant removed while enforcement stays on is not covered here.
        // With RBAC off a second Administrator goes in first, so the last-Administrator guard lets
        // the local role change.
        if (rbac_on) {
            REQUIRE(fx.h.rbac->set_rbac_enabled(false).has_value());
        } else {
            REQUIRE(fx.h.auth_db->upsert_user("other-admin", "hash", "salt", auth::Role::admin)
                        .has_value());
            REQUIRE(fx.h.auth_db->update_role(fx.h.session_user, auth::Role::user).has_value());
        }
        json recall = args;
        recall["approval_id"] = approval_id;
        const auto body = mcp_body(fx.h.mcp_call_tool("set_account_person", recall));
        INFO(body.dump());
        REQUIRE(body.contains("error"));
        REQUIRE(body["error"].contains("code"));
        CHECK(body["error"]["code"] == mcp::kPermissionDenied);
        const auto ticket = fx.h.appr->get(approval_id);
        REQUIRE(ticket.has_value());
        CHECK(ticket->status == "approved");
        CHECK(ticket->consumed_by.empty());
        CHECK(fx.root("alice").kind == HumanRootKind::kUnmapped);
    }
}

TEST_CASE("account person MCP twins: a non-administrator is refused every tool before any approval "
          "ticket, and a write without an MCP tier is refused",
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
        // The durable-Administrator check runs before the ticket is minted (adversarial review
        // CODEX-03): the refusal is a permission denial, not approval_required, and no approval
        // row exists for a human to approve and the handler then to refuse.
        const auto set = mcp_body(fx.h.mcp_call_tool(
            "set_account_person", json{{"principal", "alice"}, {"person_id", "p-bob"}}));
        INFO(set.dump());
        REQUIRE(set.contains("error"));
        REQUIRE(set["error"].contains("code"));
        CHECK(set["error"]["code"] == mcp::kPermissionDenied);
        REQUIRE(set["error"].contains("data"));
        REQUIRE(set["error"]["data"].contains("remediation"));
        REQUIRE(set["error"]["data"].contains("correlation_id"));
        CHECK(set["error"]["data"]["remediation"].get<std::string>().find(
                  "no approval ticket was created or consumed") != std::string::npos);
        const auto clear =
            mcp_body(fx.h.mcp_call_tool("clear_account_person", json{{"principal", "alice"}}));
        INFO(clear.dump());
        REQUIRE(clear.contains("error"));
        REQUIRE(clear["error"].contains("code"));
        CHECK(clear["error"]["code"] == mcp::kPermissionDenied);
        REQUIRE(clear["error"].contains("data"));
        REQUIRE(clear["error"]["data"].contains("remediation"));
        REQUIRE(clear["error"]["data"].contains("correlation_id"));
        CHECK(clear["error"]["data"]["remediation"].get<std::string>().find(
                  "no approval ticket was created or consumed") != std::string::npos);
        CHECK(fx.h.appr->pending_count() == 0);
        CHECK(fx.root("alice").person_id == "p-alice");
        for (const auto* action :
             {AccountPersonStore::kSetAction, AccountPersonStore::kClearAction}) {
            INFO(action);
            bool denied_row = false;
            for (const auto& row : fx.h.audit_log)
                denied_row = denied_row || (row.action == action && row.result == "denied" &&
                                            row.detail.find("(before the approval ticket)") !=
                                                std::string::npos);
            CHECK(denied_row);
        }
        // The refusal's correlation id is the one in its audit row (A4), and a persisted row
        // adds no audit_persisted key (adversarial review CODEX-R2-01). The id ends the row's
        // detail, so the match is on the whole suffix: an id that extends another cannot match.
        const std::string cid = set["error"]["data"]["correlation_id"].get<std::string>();
        REQUIRE_FALSE(cid.empty());
        CHECK_FALSE(set["error"]["data"].contains("audit_persisted"));
        bool cid_row = false;
        for (const auto& row : fx.h.audit_log)
            cid_row = cid_row ||
                      (row.action == AccountPersonStore::kSetAction && row.result == "denied" &&
                       row.detail.ends_with("(before the approval ticket) correlation_id=" + cid));
        CHECK(cid_row);
        // The clear refusal carries its own id, tied to its own audit row.
        const std::string clear_cid = clear["error"]["data"]["correlation_id"].get<std::string>();
        REQUIRE_FALSE(clear_cid.empty());
        CHECK(clear_cid != cid);
        CHECK_FALSE(clear["error"]["data"].contains("audit_persisted"));
        bool clear_cid_row = false;
        for (const auto& row : fx.h.audit_log)
            clear_cid_row =
                clear_cid_row || (row.action == AccountPersonStore::kClearAction &&
                                  row.result == "denied" &&
                                  row.detail.ends_with(
                                      "(before the approval ticket) correlation_id=" + clear_cid));
        CHECK(clear_cid_row);
        // A denied row that does not persist is reported on the refusal.
        fx.h.audit_fail_result = "denied";
        const auto dropped = mcp_body(fx.h.mcp_call_tool(
            "set_account_person", json{{"principal", "alice"}, {"person_id", "p-bob"}}));
        INFO(dropped.dump());
        REQUIRE(dropped.contains("error"));
        REQUIRE(dropped["error"].contains("code"));
        CHECK(dropped["error"]["code"] == mcp::kPermissionDenied);
        REQUIRE(dropped["error"].contains("data"));
        REQUIRE(dropped["error"]["data"].contains("audit_persisted"));
        CHECK(dropped["error"]["data"]["audit_persisted"] == false);
        const auto dropped_clear =
            mcp_body(fx.h.mcp_call_tool("clear_account_person", json{{"principal", "alice"}}));
        INFO(dropped_clear.dump());
        REQUIRE(dropped_clear.contains("error"));
        REQUIRE(dropped_clear["error"].contains("code"));
        CHECK(dropped_clear["error"]["code"] == mcp::kPermissionDenied);
        REQUIRE(dropped_clear["error"].contains("data"));
        REQUIRE(dropped_clear["error"]["data"].contains("audit_persisted"));
        CHECK(dropped_clear["error"]["data"]["audit_persisted"] == false);
        // A refusal whose audit row failed still creates no approval ticket.
        CHECK(fx.h.appr->pending_count() == 0);
        CHECK(fx.root("alice").person_id == "p-alice");
        fx.h.audit_fail_result.clear();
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

// ── Four-eyes P3 fix round 2: the MCP gating cases and the fault texts ───────────────────────────

namespace {

void wire_mcp(Fx& fx) {
    fx.h.mcp.set_account_person_store(&*fx.people, [](const httplib::Request&, const auth::Session& s,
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
}

int error_code_of(const json& body) {
    REQUIRE(body.contains("error"));
    return body["error"]["code"].get<int>();
}

void rename_audit_table(Fx& fx, const char* from, const char* to) {
    auto lease = fx.h.auth_db.pool().acquire();
    REQUIRE(lease);
    auto r = pg::exec_params(lease.get(),
                             (std::string("ALTER TABLE audit_store.") + from + " RENAME TO " + to).c_str(),
                             std::vector<std::string>{});
    REQUIRE(r.ok());
}

void rename_mapping_table(Fx& fx, const char* from, const char* to) {
    auto lease = fx.h.auth_db.pool().acquire();
    REQUIRE(lease);
    auto r = pg::exec_params(
        lease.get(),
        (std::string("ALTER TABLE account_person_store.") + from + " RENAME TO " + to).c_str(),
        std::vector<std::string>{});
    REQUIRE(r.ok());
}

/// Makes every COMMIT that touched a mapping row fail (a deferred constraint trigger), so the
/// statements succeed and only the COMMIT does not: the outcome the store cannot tell.
void inject_commit_failure(Fx& fx, bool on) {
    auto lease = fx.h.auth_db.pool().acquire();
    REQUIRE(lease);
    const auto run = [&](const char* sql) {
        auto r = pg::exec_params(lease.get(), sql, std::vector<std::string>{});
        INFO(sql << " -> " << PQerrorMessage(lease.get()));
        REQUIRE(r.ok());
    };
    if (!on) {
        run("DROP TRIGGER fail_at_commit ON account_person_store.principal_version");
        return;
    }
    run("CREATE OR REPLACE FUNCTION account_person_store.fail_at_commit() RETURNS trigger "
        "LANGUAGE plpgsql AS $f$ BEGIN RAISE EXCEPTION 'injected: the COMMIT is refused'; END $f$");
    run("CREATE CONSTRAINT TRIGGER fail_at_commit AFTER INSERT OR UPDATE ON "
        "account_person_store.principal_version DEFERRABLE INITIALLY DEFERRED FOR EACH ROW "
        "EXECUTE FUNCTION account_person_store.fail_at_commit()");
}

} // namespace

TEST_CASE("account person routes: a store fault says whether anything can have changed",
          "[server][routes][account_person][pg]") {
    Fx fx;
    fx.h.make_caller_admin(false);

    SECTION("a statement failed before any COMMIT: certain, nothing was changed") {
        rename_mapping_table(fx, "principal_version", "pv_gone");
        auto r = fx.set("alice", "p-alice");
        rename_mapping_table(fx, "pv_gone", "principal_version");
        REQUIRE(r);
        INFO(r->body);
        CHECK(r->status == 503);
        CHECK(r->body.find("the person mapping store was unavailable; nothing was changed") !=
              std::string::npos);
        CHECK(r->body.find("may or may not") == std::string::npos);
        REQUIRE_FALSE(fx.h.audit_log.empty());
        CHECK(fx.h.audit_log.back().detail == "refused: store_unavailable outcome_unknown=false");
    }
    SECTION("the COMMIT failed: the outcome is unknown and the text says so") {
        inject_commit_failure(fx, true);
        auto r = fx.set("alice", "p-alice");
        inject_commit_failure(fx, false);
        REQUIRE(r);
        INFO(r->body);
        CHECK(r->status == 503);
        CHECK(r->body.find("may or may not have been applied") != std::string::npos);
        CHECK(r->body.find("nothing was changed") == std::string::npos);
        REQUIRE_FALSE(fx.h.audit_log.empty());
        CHECK(fx.h.audit_log.back().detail == "refused: store_unavailable outcome_unknown=true");
    }
}

TEST_CASE("account person MCP twins: redeeming an approval whose person mapping cannot be decided "
          "or read is refused without consuming the ticket",
          "[server][mcp][account_person][pg]") {
    Fx fx;
    wire_mcp(fx);
    fx.h.make_caller_admin(false);
    json args{{"principal", "alice"}, {"person_id", "p-alice"}};
    const auto minted = mcp_body(fx.h.mcp_call_tool("set_account_person", args));
    REQUIRE(error_code_of(minted) == mcp::kApprovalRequired);
    const auto ticket = minted["error"]["data"]["approval_id"].get<std::string>();
    // The reviewer's name is one two link rows will spell differently. Approved while the
    // manager still compares raw names, then the real mapping is wired in for the redemption.
    REQUIRE(fx.h.appr->approve(ticket, "oidc:a#b#c", "").has_value());
    fx.h.appr->set_human_root_resolver(&*fx.people);
    json recall = args;
    recall["approval_id"] = ticket;
    const auto untouched = [&] {
        const auto row = fx.h.appr->get(ticket);
        REQUIRE(row.has_value());
        CHECK(row->status == "approved");
        CHECK(row->consumed_at == 0);
        CHECK(fx.root("alice").kind == HumanRootKind::kUnmapped);
    };

    // Unreadable mapping (transient): the retryable store error, not the permanent refusal.
    rename_mapping_table(fx, "principal_version", "pv_gone");
    const auto transient = mcp_body(fx.h.mcp_call_tool("set_account_person", recall));
    rename_mapping_table(fx, "pv_gone", "principal_version");
    INFO(transient.dump());
    CHECK(error_code_of(transient) == mcp::kInternalError);
    CHECK(transient["error"]["message"] == "approval store temporarily unavailable");
    CHECK(transient["error"]["data"]["retry_after_ms"] == mcp::kMcpStoreFaultRetryMs);
    untouched();

    const auto one = fx.scim->create_resource("amb-one");
    const auto two = fx.scim->create_resource("amb-two");
    REQUIRE(one.has_value());
    REQUIRE(two.has_value());
    REQUIRE(fx.scim->upsert_link("a", "b#c", one->scim_id));
    REQUIRE(fx.scim->upsert_link("a#b", "c", two->scim_id));

    const auto refused = mcp_body(fx.h.mcp_call_tool("set_account_person", recall));
    INFO(refused.dump());
    CHECK(error_code_of(refused) == mcp::kPermissionDenied);
    CHECK(mcp::kPermissionDenied == -32003);
    CHECK(refused["error"]["message"] ==
          "approval cannot be redeemed: the person mapping behind it can never be decided");
    REQUIRE(refused["error"]["data"].contains("retry_after_ms"));
    CHECK(refused["error"]["data"]["retry_after_ms"].is_null());
    const auto remediation = refused["error"]["data"]["remediation"].get<std::string>();
    CHECK(remediation.find("NOT consumed") != std::string::npos);
    // The APPROVER's account is the undecidable side here, so the requester is not blamed.
    CHECK(remediation.find("have another reviewer approve it") != std::string::npos);
    CHECK(remediation.find("which has no supported repair in this release") != std::string::npos);
    CHECK(remediation.find("An ambiguous account link") != std::string::npos);
    CHECK(remediation.find("Do not submit") == std::string::npos);
    untouched();

    // A name is the cause: no link edit fixes it, so the text must not send anyone to one.
    fx.h.appr->set_human_root_resolver(nullptr);
    json other{{"principal", "carol"}, {"person_id", "p-carol"}};
    const auto second = mcp_body(fx.h.mcp_call_tool("set_account_person", other));
    REQUIRE(error_code_of(second) == mcp::kApprovalRequired);
    const auto second_ticket = second["error"]["data"]["approval_id"].get<std::string>();
    REQUIRE(fx.h.appr->approve(second_ticket, "oidc:" + std::string(3000, 'q') + "#s", "")
                .has_value());
    fx.h.appr->set_human_root_resolver(&*fx.people);
    other["approval_id"] = second_ticket;
    const auto by_name = mcp_body(fx.h.mcp_call_tool("set_account_person", other));
    INFO(by_name.dump());
    CHECK(error_code_of(by_name) == mcp::kPermissionDenied);
    const auto name_remediation = by_name["error"]["data"]["remediation"].get<std::string>();
    CHECK(name_remediation.find("have another reviewer approve it") != std::string::npos);
    CHECK(name_remediation.find("account link") == std::string::npos);
    fx.h.appr->set_human_root_resolver(nullptr);
}

TEST_CASE("account person MCP twins: a supervised write needs an approval ticket and a read-only "
          "tier is refused",
          "[server][mcp][account_person][pg]") {
    for (const bool rbac_on : {false, true}) {
        INFO("rbac_on=" << rbac_on);
        Fx fx;
        wire_mcp(fx);
        fx.h.make_caller_admin(rbac_on);
        // No ticket: the gate answers approval_required and the handler never runs.
        const auto bare = mcp_body(fx.h.mcp_call_tool(
            "set_account_person", json{{"principal", "alice"}, {"person_id", "p-alice"}}));
        INFO(bare.dump());
        CHECK(error_code_of(bare) == mcp::kApprovalRequired);
        CHECK(fx.root("alice").kind == HumanRootKind::kUnmapped);
        const auto bare_clear =
            mcp_body(fx.h.mcp_call_tool("clear_account_person", json{{"principal", "alice"}}));
        CHECK(error_code_of(bare_clear) == mcp::kApprovalRequired);
        CHECK(mcp_tool_rows(fx, AccountPersonStore::kSetAction) == 0);

        // A read-only token is refused before any ticket and writes nothing.
        fx.h.session_mcp_tier = "readonly";
        const auto ro = mcp_body(fx.h.mcp_call_tool(
            "set_account_person", json{{"principal", "alice"}, {"person_id", "p-alice"}}));
        INFO(ro.dump());
        REQUIRE(ro.contains("error"));
        CHECK(error_code_of(ro) == mcp::kTierDenied);
        CHECK(fx.root("alice").kind == HumanRootKind::kUnmapped);
        // ... and may still read: the list is a Security:Read pair.
        const auto list = mcp_result(fx.h.mcp_call_tool("list_account_persons", json::object()));
        INFO(list.dump());
        CHECK(list.is_object());
    }
}

TEST_CASE("account person MCP twins: strict arguments and the list limit are caller errors",
          "[server][mcp][account_person][pg]") {
    Fx fx;
    wire_mcp(fx);
    fx.h.make_caller_admin(false);
    for (const auto& args : {json{{"principal", "alice"}},                                  // set: no person_id
                             json{{"principal", "alice"}, {"person_id", 7}},               // not a string
                             json{{"principal", "alice"}, {"person_id", "p"}, {"x", 1}},  // unknown key
                             json{{"person_id", "p"}}}) {                                  // no principal
        INFO(args.dump());
        const auto r = mcp_body(fx.h.mcp_call_tool("set_account_person", args));
        INFO(r.dump());
        REQUIRE(r.contains("error"));
        CHECK(error_code_of(r) == mcp::kInvalidParams);
        CHECK(fx.root("alice").kind == HumanRootKind::kUnmapped);
    }
    for (const auto& args : {json{{"principal", "alice"}, {"extra", true}}, json::object()}) {
        INFO(args.dump());
        const auto r = mcp_body(fx.h.mcp_call_tool("clear_account_person", args));
        REQUIRE(r.contains("error"));
        CHECK(error_code_of(r) == mcp::kInvalidParams);
    }
    for (const auto& args : {json{{"limit", 0}}, json{{"limit", 1001}}, json{{"limit", "5"}},
                             json{{"limit", 1.5}}, json{{"offset", 1}}}) {
        INFO(args.dump());
        const auto r = mcp_body(fx.h.mcp_call_tool("list_account_persons", args));
        REQUIRE(r.contains("error"));
        CHECK(error_code_of(r) == mcp::kInvalidParams);
    }
    // A valid limit is honoured.
    REQUIRE(fx.people->set_person("a1", "p1", AuditEvent{}).has_value());
    REQUIRE(fx.people->set_person("a2", "p2", AuditEvent{}).has_value());
    const auto one = mcp_result(fx.h.mcp_call_tool("list_account_persons", json{{"limit", 1}}));
    REQUIRE(one.is_object());
    CHECK(one["count"] == 1);
    CHECK(one["truncated"] == true);
}

TEST_CASE("account person MCP twins: a refused audit row and a store fault have different texts",
          "[server][mcp][account_person][pg]") {
    Fx fx;
    wire_mcp(fx);
    fx.h.make_caller_admin(false);
    const json args{{"principal", "alice"}, {"person_id", "p-alice"}};

    SECTION("the in-transaction audit row cannot be written: certain, nothing changed") {
        const std::string ticket = fx.h.mcp_mint_and_approve("set_account_person", args);
        rename_audit_table(fx, "audit_events", "audit_events_gone");
        json recall = args;
        recall["approval_id"] = ticket;
        const auto r = mcp_body(fx.h.mcp_call_tool("set_account_person", recall));
        rename_audit_table(fx, "audit_events_gone", "audit_events");
        INFO(r.dump());
        REQUIRE(r.contains("error"));
        CHECK(error_code_of(r) == mcp::kInternalError);
        const auto text = r.dump();
        CHECK(text.find("audit log unavailable; nothing was changed") != std::string::npos);
        CHECK(text.find("new approval is needed") != std::string::npos);
        CHECK(text.find("retry_after_ms") != std::string::npos);
        CHECK(fx.root("alice").kind == HumanRootKind::kUnmapped);
        // The ticket was spent by the gate: the same recall does not run the tool again.
        const auto again = mcp_body(fx.h.mcp_call_tool("set_account_person", recall));
        CHECK(again.contains("error"));
        CHECK(fx.root("alice").kind == HumanRootKind::kUnmapped);
    }
    SECTION("a statement failed before any COMMIT: certain, nothing changed") {
        const std::string ticket = fx.h.mcp_mint_and_approve("set_account_person", args);
        rename_mapping_table(fx, "principal_version", "pv_gone");
        json recall = args;
        recall["approval_id"] = ticket;
        const auto r = mcp_body(fx.h.mcp_call_tool("set_account_person", recall));
        rename_mapping_table(fx, "pv_gone", "principal_version");
        INFO(r.dump());
        REQUIRE(r.contains("error"));
        CHECK(error_code_of(r) == mcp::kInternalError);
        const auto text = r.dump();
        CHECK(text.find("the person mapping store was unavailable; nothing was changed") !=
              std::string::npos);
        CHECK(text.find("may or may not") == std::string::npos);
        CHECK(text.find("new approval is needed") != std::string::npos);
        CHECK(text.find("retry_after_ms") != std::string::npos);
    }
    SECTION("the COMMIT failed: the outcome is unknown and the text says so") {
        const std::string ticket = fx.h.mcp_mint_and_approve("set_account_person", args);
        inject_commit_failure(fx, true);
        json recall = args;
        recall["approval_id"] = ticket;
        const auto r = mcp_body(fx.h.mcp_call_tool("set_account_person", recall));
        inject_commit_failure(fx, false);
        INFO(r.dump());
        REQUIRE(r.contains("error"));
        CHECK(error_code_of(r) == mcp::kInternalError);
        const auto text = r.dump();
        CHECK(text.find("may or may not have been applied") != std::string::npos);
        CHECK(text.find("nothing was changed") == std::string::npos);
        CHECK(text.find("read list_account_persons to confirm") != std::string::npos);
        CHECK(text.find("new approval is needed") != std::string::npos);
        CHECK(text.find("retry_after_ms") != std::string::npos);
    }
    SECTION("an invalid principal and an invalid person are terminal caller errors") {
        // A principal no mapping can hold passes the schema, so it reaches the handler (after an
        // approval); a person id off the schema pattern is refused before any ticket is minted.
        const auto bad_principal = mcp_body(fx.h.mcp_call_tool_approved(
            "set_account_person", json{{"principal", "engine:x"}, {"person_id", "p"}}));
        CHECK(error_code_of(bad_principal) == mcp::kInvalidParams);
        const auto bad_person = mcp_body(fx.h.mcp_call_tool(
            "set_account_person", json{{"principal", "alice"}, {"person_id", "has space"}}));
        CHECK(error_code_of(bad_person) == mcp::kInvalidParams);
        CHECK(fx.root("alice").kind == HumanRootKind::kUnmapped);
    }
}

TEST_CASE("account person MCP twins: the list is still returned, and says so, when its audit row "
          "does not persist; a degraded store is retryable",
          "[server][mcp][account_person][pg]") {
    Fx fx;
    wire_mcp(fx);
    fx.h.make_caller_admin(false);
    REQUIRE(fx.people->set_person("alice", "p-alice", AuditEvent{}).has_value());

    SECTION("audit_persisted false") {
        fx.h.audit_fail_result = "success";
        const auto list = mcp_result(fx.h.mcp_call_tool("list_account_persons", json::object()));
        INFO(list.dump());
        REQUIRE(list.is_object());
        CHECK(list["audit_persisted"] == false);
        CHECK(list["count"] == 1);
    }
    SECTION("the audit row persists: no audit_persisted key") {
        const auto list = mcp_result(fx.h.mcp_call_tool("list_account_persons", json::object()));
        REQUIRE(list.is_object());
        CHECK_FALSE(list.contains("audit_persisted"));
    }
    SECTION("an unreadable mapping is an internal error with a retry hint, never an empty list") {
        rename_mapping_table(fx, "principal_version", "pv_gone");
        const auto r = mcp_body(fx.h.mcp_call_tool("list_account_persons", json::object()));
        rename_mapping_table(fx, "pv_gone", "principal_version");
        REQUIRE(r.contains("error"));
        CHECK(error_code_of(r) == mcp::kInternalError);
        CHECK(r.dump().find("retry_after_ms") != std::string::npos);
    }
}

TEST_CASE("account person MCP twins: the tool metadata is honest about the contract",
          "[server][mcp][account_person][pg]") {
    Fx fx;
    wire_mcp(fx);
    fx.h.make_caller_admin(false);
    const auto listing = mcp_body(fx.h.mcp_call(
        json{{"jsonrpc", "2.0"}, {"id", 1}, {"method", "tools/list"}, {"params", json::object()}}
            .dump()));
    REQUIRE(listing.contains("result"));
    std::map<std::string, json> tools;
    for (const auto& t : listing["result"]["tools"])
        tools[t["name"].get<std::string>()] = t;
    for (const char* name : {"list_account_persons", "set_account_person", "clear_account_person"}) {
        INFO(name);
        REQUIRE(tools.count(name) == 1);
        const auto& t = tools.at(name);
        const auto d = t["description"].get<std::string>();
        CHECK(d.size() > 400);
        CHECK((d.find("byte for byte") != std::string::npos ||
               std::string(name) == "clear_account_person"));
        CHECK(d.find("Administrator only") != std::string::npos);
        CHECK(t["inputSchema"]["additionalProperties"] == false);
        REQUIRE(t.contains("outputSchema"));
        CHECK(t["outputSchema"]["properties"].is_object());
    }
    CHECK(tools.at("list_account_persons")["annotations"]["readOnlyHint"] == true);
    CHECK(tools.at("set_account_person")["annotations"]["destructiveHint"] == true);
    CHECK(tools.at("clear_account_person")["annotations"]["destructiveHint"] == true);
    // The principal bound is the one the code enforces (is_valid_principal caps it at 255).
    CHECK(tools.at("set_account_person")["inputSchema"]["properties"]["principal"]["maxLength"] == 255);
    CHECK(tools.at("clear_account_person")["inputSchema"]["properties"]["principal"]["maxLength"] ==
          255);
    // The list item carries shadowed, and the write result types the root.
    CHECK(tools.at("list_account_persons")["outputSchema"]["properties"]["accounts"]["items"]
              ["properties"].contains("shadowed"));
    CHECK(tools.at("set_account_person")["outputSchema"]["properties"]["root"]["properties"]
              .contains("kind"));
    CHECK(tools.at("set_account_person")["description"].get<std::string>().find("Alice and alice") !=
          std::string::npos);
}
