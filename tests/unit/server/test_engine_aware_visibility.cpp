/**
 * test_engine_aware_visibility.cpp -- #6204: the username-keyed visibility and dispatch-permission
 * resolvers (engine_aware_visibility.hpp, bound into the route seams by ServerImpl) honour the
 * engine rule against REAL RbacStore + ManagementGroupStore instances.
 *
 * THE RULE: an engine principal (`engine:<slug>`) has RBAC-only authority, so the legacy-open
 * fallback that admits every human when RBAC is off never applies to it. These are the behavioural
 * tests for the five resolvers that were previously pinned only by a source-presence scan, because
 * they were private ServerImpl members. Each case compares an engine with a human under identical
 * facts, so the engine arm is the only variable.
 */

#include "engine_aware_visibility.hpp"
#include "pg/pg_pool.hpp" // PgPool: an unreachable store for the degrade-reason case

#include "agent_registry.hpp"          // classify_and_authorize_dispatch: the REAL chokepoint decision
#include "capability_fragments.hpp"    // the SHIPPED composed catalogue
#include "dispatch_caller.hpp"
#include "live_model.hpp"              // the twenty-two kinds the live read serves

#include "../test_helpers.hpp"
#include "test_mgmt_group_pg_helper.hpp"
#include "test_rbac_store_pg_helper.hpp"

#include <catch2/catch_test_macros.hpp>

#include <nlohmann/json.hpp>

#include <map>
#include <set>
#include <string>

using namespace yuzu::server;
namespace vis = yuzu::server::visibility;
namespace live = yuzu::server::live;

namespace {

constexpr const char* kEngine = "engine:vuln";

/// RBAC + management-group stores, three enrolled agents (two in one group), and the roles the
/// cases need. Enforcement starts ON; cases that need legacy-open turn it off.
struct VisRig {
    yuzu::test::RbacStorePg rbac_bundle;
    RbacStore& rbac = *rbac_bundle;
    yuzu::test::ManagementGroupStorePg mgmt_bundle;
    ManagementGroupStore& mgmt = *mgmt_bundle;
    std::string group;

    VisRig() {
        // Production wiring (server.cpp): the management-group store consults the same enforcement
        // predicate, so the header, the probe and the store's engine guard compose as they do live.
        mgmt.set_rbac_enabled_probe([this]() { return rbac_enforcement_in_effect(&rbac); });
        rbac.set_rbac_enabled(true);
        REQUIRE(rbac.create_role({"InfraReader6204", "", false, 0}).has_value());
        REQUIRE(rbac.set_permission({"InfraReader6204", "Infrastructure", "Read", "allow"})
                    .has_value());
        REQUIRE(rbac.create_role({"RespReader6204", "", false, 0}).has_value());
        REQUIRE(rbac.set_permission({"RespReader6204", "Response", "Read", "allow"}).has_value());
        REQUIRE(rbac.create_role({"ExecRunner6204", "", false, 0}).has_value());
        REQUIRE(rbac.set_permission({"ExecRunner6204", "Execution", "Execute", "allow"})
                    .has_value());
        ManagementGroup g;
        g.name = "G6204";
        g.membership_type = "static";
        auto id = mgmt.create_group(g);
        REQUIRE(id.has_value());
        group = *id;
        REQUIRE(mgmt.add_member(group, "agent-1").has_value());
        REQUIRE(mgmt.add_member(group, "agent-2").has_value());
        REQUIRE(mgmt.add_member(mgmt_other_group(), "agent-3").has_value());
    }

    std::string mgmt_other_group() {
        ManagementGroup g;
        g.name = "Other6204";
        g.membership_type = "static";
        auto id = mgmt.create_group(g);
        REQUIRE(id.has_value());
        return *id;
    }

    void rbac_off() {
        rbac.set_rbac_enabled(false);
        REQUIRE_FALSE(rbac.is_rbac_enabled());
    }
    void grant_engine(const std::string& role) {
        REQUIRE(rbac.assign_role({"engine", kEngine, role}).has_value());
    }
    void grant_user(const std::string& user, const std::string& role) {
        REQUIRE(rbac.assign_role({"user", user, role}).has_value());
    }
};

nlohmann::json fleet() {
    return nlohmann::json::array({{{"agent_id", "agent-1"}},
                                  {{"agent_id", "agent-2"}},
                                  {{"agent_id", "agent-3"}}});
}

std::set<std::string> ids(const nlohmann::json& arr) {
    std::set<std::string> out;
    for (const auto& a : arr)
        out.insert(a["agent_id"].get<std::string>());
    return out;
}

} // namespace

TEST_CASE("dispatch_permission: RBAC off admits a human and refuses an engine (#6204)",
          "[pg][6204][engine][visibility]") {
    VisRig r;
    SECTION("RBAC off") {
        r.rbac_off();
        CHECK(vis::dispatch_permission(&r.rbac, "alice", "Execution", authz::Operation::Execute));
        CHECK_FALSE(
            vis::dispatch_permission(&r.rbac, kEngine, "Execution", authz::Operation::Execute));
    }
    SECTION("RBAC on: a grant decides, for the engine too") {
        CHECK_FALSE(
            vis::dispatch_permission(&r.rbac, kEngine, "Execution", authz::Operation::Execute));
        r.grant_engine("ExecRunner6204");
        CHECK(vis::dispatch_permission(&r.rbac, kEngine, "Execution", authz::Operation::Execute));
        CHECK_FALSE(vis::dispatch_permission(&r.rbac, "alice", "Execution",
                                             authz::Operation::Execute));
    }
    SECTION("an unavailable store refuses everyone (fail closed)") {
        CHECK_FALSE(vis::dispatch_permission(nullptr, "alice", "Execution",
                                             authz::Operation::Execute));
        CHECK_FALSE(
            vis::dispatch_permission(nullptr, kEngine, "Execution", authz::Operation::Execute));
    }
}

TEST_CASE("response_agent_in_scope: RBAC off admits a human and refuses an engine (#6204)",
          "[pg][6204][engine][visibility]") {
    VisRig r;
    SECTION("RBAC off") {
        r.rbac_off();
        CHECK(vis::response_agent_in_scope(&r.rbac, &r.mgmt, "alice", "agent-1"));
        CHECK_FALSE(vis::response_agent_in_scope(&r.rbac, &r.mgmt, kEngine, "agent-1"));
    }
    SECTION("RBAC on: an engine with a global grant is in scope, without one is not") {
        CHECK_FALSE(vis::response_agent_in_scope(&r.rbac, &r.mgmt, kEngine, "agent-1"));
        r.grant_engine("RespReader6204");
        CHECK(vis::response_agent_in_scope(&r.rbac, &r.mgmt, kEngine, "agent-1"));
    }
    SECTION("a null store fails closed") {
        CHECK_FALSE(vis::response_agent_in_scope(nullptr, &r.mgmt, "alice", "agent-1"));
    }
}

TEST_CASE("visible_agents_json: an engine sees no agents when RBAC is off (#6204)",
          "[pg][6204][engine][visibility]") {
    VisRig r;
    SECTION("RBAC off: human sees the fleet, engine sees nothing") {
        r.rbac_off();
        CHECK(ids(vis::visible_agents_json(fleet(), &r.rbac, &r.mgmt, "alice")).size() == 3);
        auto engine = vis::visible_agents_json(fleet(), &r.rbac, &r.mgmt, kEngine);
        REQUIRE(engine.is_array());
        CHECK(engine.empty());
    }
    SECTION("RBAC on: a global Infrastructure:Read grant sees the fleet, for the engine too") {
        CHECK(vis::visible_agents_json(fleet(), &r.rbac, &r.mgmt, kEngine).empty());
        r.grant_engine("InfraReader6204");
        CHECK(ids(vis::visible_agents_json(fleet(), &r.rbac, &r.mgmt, kEngine)).size() == 3);
    }
    SECTION("RBAC on: a group-confined human sees only their group") {
        r.grant_user("bob", "InfraReader6204"); // global
        CHECK(ids(vis::visible_agents_json(fleet(), &r.rbac, &r.mgmt, "bob")).size() == 3);
        REQUIRE(r.mgmt.assign_role({r.group, "user", "carol", "ExecRunner6204"}).has_value());
        CHECK(ids(vis::visible_agents_json(fleet(), &r.rbac, &r.mgmt, "carol")) ==
              std::set<std::string>{"agent-1", "agent-2"});
    }
}

TEST_CASE("infrastructure_visible_set: nullopt means the whole fleet and an engine never gets it "
          "when RBAC is off (#6204)",
          "[pg][6204][engine][visibility]") {
    VisRig r;
    SECTION("RBAC off") {
        r.rbac_off();
        CHECK_FALSE(vis::infrastructure_visible_set(&r.rbac, &r.mgmt, "alice").has_value());
        auto engine = vis::infrastructure_visible_set(&r.rbac, &r.mgmt, kEngine);
        REQUIRE(engine.has_value()); // present-EMPTY, never nullopt
        CHECK(engine->empty());
    }
    SECTION("RBAC on") {
        auto none = vis::infrastructure_visible_set(&r.rbac, &r.mgmt, kEngine);
        REQUIRE(none.has_value());
        CHECK(none->empty());
        r.grant_engine("InfraReader6204");
        CHECK_FALSE(vis::infrastructure_visible_set(&r.rbac, &r.mgmt, kEngine).has_value());
    }
}

TEST_CASE("response_visible_set: nullopt means the whole fleet and an engine never gets it when "
          "RBAC is off (#6204)",
          "[pg][6204][engine][visibility]") {
    VisRig r;
    SECTION("RBAC off") {
        r.rbac_off();
        CHECK_FALSE(vis::response_visible_set(&r.rbac, &r.mgmt, "alice").has_value());
        auto engine = vis::response_visible_set(&r.rbac, &r.mgmt, kEngine);
        REQUIRE(engine.has_value());
        CHECK(engine->empty());
    }
    SECTION("RBAC on: grant decides; a degraded/absent store is empty, never nullopt") {
        auto none = vis::response_visible_set(&r.rbac, &r.mgmt, kEngine);
        REQUIRE(none.has_value());
        CHECK(none->empty());
        r.grant_engine("RespReader6204");
        CHECK_FALSE(vis::response_visible_set(&r.rbac, &r.mgmt, kEngine).has_value());
        auto no_store = vis::response_visible_set(&r.rbac, nullptr, "dave");
        REQUIRE(no_store.has_value());
        CHECK(no_store->empty());
    }
}

// ── Degraded stores ─────────────────────────────────────────────────────────────────────────────
// An absent RBAC store counts as enforcement in effect (fail closed), so no resolver may return the
// fleet: every one narrows to deny or empty, for a human and an engine alike, never to nullopt.
TEST_CASE("every resolver narrows to deny or empty on an absent RBAC store (#6204)",
          "[pg][6204][engine][visibility][degraded]") {
    VisRig r;
    for (const char* who : {"alice", kEngine}) {
        INFO("principal: " << who);
        CHECK_FALSE(vis::dispatch_permission(nullptr, who, "Execution", authz::Operation::Execute));
        CHECK_FALSE(vis::response_agent_in_scope(nullptr, &r.mgmt, who, "agent-1"));
        CHECK(vis::visible_agents_json(fleet(), nullptr, &r.mgmt, who).empty());
        auto infra = vis::infrastructure_visible_set(nullptr, &r.mgmt, who);
        REQUIRE(infra.has_value());
        CHECK(infra->empty());
        auto resp = vis::response_visible_set(nullptr, &r.mgmt, who);
        REQUIRE(resp.has_value());
        CHECK(resp->empty());
    }
    // A human who is a member of a management group is confined to that group, never the fleet,
    // even with no RBAC store to consult.
    REQUIRE(r.mgmt.assign_role({r.group, "user", "carol", "ExecRunner6204"}).has_value());
    CHECK(ids(vis::visible_agents_json(fleet(), nullptr, &r.mgmt, "carol")) ==
          std::set<std::string>{"agent-1", "agent-2"});
}

// The engine rule leans on the stores refusing what would give an engine a confined view: scoped
// engine role assignments and engine group members. The resolvers have no engine arm for a confined
// engine, so if either refusal is ever relaxed this case must fail and point here.
TEST_CASE("an engine cannot be given a confined view: scoped assignment and group membership are "
          "refused (#6204)",
          "[pg][6204][engine][visibility]") {
    VisRig r;
    auto scoped = r.mgmt.assign_role({r.group, "engine", kEngine, "ExecRunner6204"});
    REQUIRE_FALSE(scoped.has_value());
    CHECK(scoped.error().find("engine principals cannot hold scoped role assignments") !=
          std::string::npos);

    REQUIRE(r.rbac.create_group({"G6204rbac", "", "local", "", 0}).has_value());
    auto member = r.rbac.add_group_member("G6204rbac", kEngine);
    REQUIRE_FALSE(member.has_value());
    CHECK(member.error().find("cannot be added as a group member") != std::string::npos);
}

// An absent management-group store with enforcement on: nothing to resolve a confined view against,
// so a caller without a global grant gets deny or empty, never the fleet. A global grant still wins.
TEST_CASE("an absent management-group store narrows to empty unless the caller has a global grant "
          "(#6204)",
          "[pg][6204][engine][visibility][degraded]") {
    VisRig r;
    for (const char* who : {"alice", kEngine}) {
        INFO("principal: " << who);
        CHECK(vis::visible_agents_json(fleet(), &r.rbac, nullptr, who).empty());
        auto infra = vis::infrastructure_visible_set(&r.rbac, nullptr, who);
        REQUIRE(infra.has_value());
        CHECK(infra->empty());
        auto resp = vis::response_visible_set(&r.rbac, nullptr, who);
        REQUIRE(resp.has_value());
        CHECK(resp->empty());
        CHECK_FALSE(vis::response_agent_in_scope(&r.rbac, nullptr, who, "agent-1"));
    }
    SECTION("a global Infrastructure:Read grant still sees the fleet") {
        r.grant_engine("InfraReader6204");
        CHECK(ids(vis::visible_agents_json(fleet(), &r.rbac, nullptr, kEngine)).size() == 3);
        CHECK_FALSE(vis::infrastructure_visible_set(&r.rbac, nullptr, kEngine).has_value());
        r.grant_user("alice", "InfraReader6204");
        CHECK(ids(vis::visible_agents_json(fleet(), &r.rbac, nullptr, "alice")).size() == 3);
        CHECK_FALSE(vis::infrastructure_visible_set(&r.rbac, nullptr, "alice").has_value());
    }
    SECTION("a global Response:Read grant still resolves without the store") {
        r.grant_engine("RespReader6204");
        CHECK_FALSE(vis::response_visible_set(&r.rbac, nullptr, kEngine).has_value());
        CHECK(vis::response_agent_in_scope(&r.rbac, nullptr, kEngine, "agent-1"));
    }
}

// The header makes its own enforcement read and ManagementGroupStore::get_visible_agents consults its
// probe again. Force the probe to disagree with the header (RBAC on for the header, off for the
// store, the shape a toggle between the two reads would produce): an engine must still get an empty
// view, because the store refuses the `engine:` prefix in its legacy-open branch.
TEST_CASE("an engine stays empty when the store's probe disagrees with the header's read (#6204)",
          "[pg][6204][engine][visibility]") {
    VisRig r;
    r.mgmt.set_rbac_enabled_probe([]() { return false; });
    REQUIRE(rbac_enforcement_in_effect(&r.rbac)); // the header will read "enforced"
    CHECK(vis::visible_agents_json(fleet(), &r.rbac, &r.mgmt, kEngine).empty());
    auto infra = vis::infrastructure_visible_set(&r.rbac, &r.mgmt, kEngine);
    REQUIRE(infra.has_value());
    CHECK(infra->empty());
}

// ── The live device read's dispatch authorisation, through the REAL chokepoint decision ─────────
//
// REST `POST /api/v1/dex/devices/{id}/live` and MCP `get_device_live` dispatch the kind's own
// (plugin, action) pair AS THE CALLER, so the global grant each of the twenty-two pairs needs is
// decided by `classify_and_authorize_dispatch` against the SHIPPED catalogue (not a stub) with the
// production binder (`visibility::dispatch_permission`) over a real RbacStore with the seeded roles.
// The grant is per kind: Inventory:Read for twelve kinds (process_tree among them: its FIRST pair), Infrastructure:Read for adapters, services,
// netconfig, arp, dns_cache, listening, connections, capture_sources and wifi, and UserManagement:Read
// for users. A role that
// holds Execution:Execute but not the kind's own grant is refused `Forbidden` naming the securable (the
// REST answer is the 403 "dispatch denied: reason=forbidden"; the MCP answer is -32003); with RBAC off
// every human is admitted and an engine principal is refused.
//
// Seeded roles (rbac_store.cpp seed_defaults): Operator holds Inventory:Read but neither
// Infrastructure:Read nor UserManagement:Read, so it is refused on the nine Infrastructure kinds
// (services and capture_sources among them) and on `users`; ITServiceOwner holds Infrastructure but
// not UserManagement, so it reads the nine Infrastructure kinds and is refused on `users`;
// Administrator holds all three.
TEST_CASE("live kinds: the real dispatch chokepoint admits each role the kind's own grant and refuses a role "
          "without it, for every served kind",
          "[pg][live][2146][dispatch]") {
    VisRig r;
    const CommandCapabilityRegistry registry{YUZU_ALL_CAPABILITY_FRAGMENTS};
    // A role that can execute but holds none of the three read grants, and one custom role per grant.
    REQUIRE(r.rbac.create_role({"ExecNoInventory2146", "", false, 0}).has_value());
    REQUIRE(r.rbac.set_permission({"ExecNoInventory2146", "Execution", "Execute", "allow"}).has_value());
    REQUIRE(r.rbac.create_role({"ExecInfra2146", "", false, 0}).has_value());
    REQUIRE(r.rbac.set_permission({"ExecInfra2146", "Execution", "Execute", "allow"}).has_value());
    REQUIRE(r.rbac.set_permission({"ExecInfra2146", "Infrastructure", "Read", "allow"}).has_value());
    REQUIRE(r.rbac.create_role({"ExecUsers2146", "", false, 0}).has_value());
    REQUIRE(r.rbac.set_permission({"ExecUsers2146", "Execution", "Execute", "allow"}).has_value());
    REQUIRE(r.rbac.set_permission({"ExecUsers2146", "UserManagement", "Read", "allow"}).has_value());
    r.grant_user("op-2146", "Operator");
    r.grant_user("itso-2146", "ITServiceOwner");
    r.grant_user("admin-2146", "Administrator");
    r.grant_user("exec-only-2146", "ExecNoInventory2146");
    r.grant_user("infra-2146", "ExecInfra2146");
    r.grant_user("users-2146", "ExecUsers2146");

    const auto decide = [&](const std::string& user, const live::LiveKind& lk) {
        DispatchCaller caller;
        caller.principal = user;
        return detail::classify_and_authorize_dispatch(
            registry, caller, lk.plugin, lk.action,
            [&](std::string_view principal, std::string_view securable, authz::Operation op) {
                return vis::dispatch_permission(&r.rbac, principal, securable, op);
            });
    };
    // The securable each served kind classifies to (pinned against the catalogue by
    // test_capability_catalogue.cpp; restated here so a kind moved to another securable fails here too).
    const std::map<std::string, std::string> securable_of = {
        {"uptime", "Inventory"},       {"processes", "Inventory"},       {"disk", "Inventory"},
        {"process_tree", "Inventory"},
        {"hw_disks", "Inventory"},     {"hw_memory", "Inventory"},       {"hw_processors", "Inventory"},
        {"hw_drivers", "Inventory"},   {"battery", "Inventory"},         {"thermal", "Inventory"},
        {"smart", "Inventory"},        {"volumes", "Inventory"},         {"adapters", "Infrastructure"},
        {"netconfig", "Infrastructure"}, {"arp", "Infrastructure"},      {"dns_cache", "Infrastructure"},
        {"listening", "Infrastructure"}, {"connections", "Infrastructure"}, {"wifi", "Infrastructure"},
        {"services", "Infrastructure"}, {"capture_sources", "Infrastructure"},
        {"users", "UserManagement"}};
    const auto kinds = live::rest_kind_tokens();
    REQUIRE(kinds.size() == 22);
    REQUIRE(securable_of.size() == kinds.size());
    for (const auto& kind : kinds) {
        DYNAMIC_SECTION(kind) {
            const auto lk = live::resolve_rest_kind(kind);
            REQUIRE(lk);
            const std::string securable = securable_of.at(kind);
            const bool inventory = securable == "Inventory";
            const bool infra = securable == "Infrastructure";
            // Who is admitted: Operator only for Inventory kinds, ITServiceOwner for Inventory and
            // Infrastructure kinds, Administrator for all, the custom role only for its own grant.
            const struct {
                const char* who;
                bool admitted;
            } expectations[] = {{"op-2146", inventory},
                                {"itso-2146", inventory || infra},
                                {"admin-2146", true},
                                {"infra-2146", infra},
                                {"users-2146", securable == "UserManagement"}};
            for (const auto& e : expectations) {
                CAPTURE(e.who);
                const auto d = decide(e.who, *lk);
                if (e.admitted) {
                    REQUIRE(d.has_value());
                    CHECK(d->securable == securable);
                    CHECK(d->operation == authz::Operation::Read);
                    CHECK(d->execute_gate == ExecuteGate::None);
                } else {
                    REQUIRE_FALSE(d.has_value());
                    CHECK(d.error().reason == detail::DispatchDenialReason::Forbidden);
                    CHECK(d.error().securable == securable);
                    CHECK(d.error().operation == authz::Operation::Read);
                }
            }
            // The caller holds Execution:Execute and the per-device gates would pass, but the pair
            // itself needs its own grant.
            const auto refused = decide("exec-only-2146", *lk);
            REQUIRE_FALSE(refused.has_value());
            CHECK(refused.error().reason == detail::DispatchDenialReason::Forbidden);
            CHECK(refused.error().securable == securable);
            CHECK(refused.error().operation == authz::Operation::Read);
            // A principal with no role at all is refused the same way.
            const auto nobody = decide("nobody-2146", *lk);
            REQUIRE_FALSE(nobody.has_value());
            CHECK(nobody.error().reason == detail::DispatchDenialReason::Forbidden);
            // RBAC off (legacy-open): any human is admitted, an engine principal never is.
            r.rbac_off();
            CHECK(decide("exec-only-2146", *lk).has_value());
            CHECK(decide("nobody-2146", *lk).has_value());
            const auto engine = decide(kEngine, *lk);
            REQUIRE_FALSE(engine.has_value());
            CHECK(engine.error().reason == detail::DispatchDenialReason::Forbidden);
        }
    }
}

// process_tree dispatches a SECOND pair, network_diag/connections, as the same caller. Its grant is
// Infrastructure:Read, decided by the same chokepoint and nowhere else: the Operator role (which holds
// Inventory:Read for the tree) is refused it, which is what makes the route answer the tree with the
// connections omitted. The route-level answer is pinned in the REST and MCP live tests; this pins the
// decision itself against the shipped catalogue and the seeded roles.
TEST_CASE("live process_tree: the second pair is decided by its own grant, apart from the tree's",
          "[pg][live][2146][dispatch][tree]") {
    VisRig r;
    const CommandCapabilityRegistry registry{YUZU_ALL_CAPABILITY_FRAGMENTS};
    REQUIRE(r.rbac.create_role({"ExecInventory2146", "", false, 0}).has_value());
    REQUIRE(r.rbac.set_permission({"ExecInventory2146", "Execution", "Execute", "allow"}).has_value());
    REQUIRE(r.rbac.set_permission({"ExecInventory2146", "Inventory", "Read", "allow"}).has_value());
    r.grant_user("op-tree", "Operator");
    r.grant_user("itso-tree", "ITServiceOwner");
    r.grant_user("admin-tree", "Administrator");
    r.grant_user("inv-only-tree", "ExecInventory2146");
    const auto lk = live::resolve_rest_kind("process_tree");
    REQUIRE(lk);
    REQUIRE(lk->plugin2 == "network_diag");
    REQUIRE(lk->action2 == "connections");
    const auto decide = [&](const std::string& user, const std::string& plugin, const std::string& action) {
        DispatchCaller caller;
        caller.principal = user;
        return detail::classify_and_authorize_dispatch(
            registry, caller, plugin, action,
            [&](std::string_view principal, std::string_view securable, authz::Operation op) {
                return vis::dispatch_permission(&r.rbac, principal, securable, op);
            });
    };
    // The tree is Inventory:Read; the connections are Infrastructure:Read, no execute gate on either.
    for (const char* who : {"op-tree", "itso-tree", "admin-tree", "inv-only-tree"}) {
        CAPTURE(who);
        const auto tree = decide(who, lk->plugin, lk->action);
        REQUIRE(tree.has_value());
        CHECK(tree->securable == "Inventory");
        CHECK(tree->execute_gate == ExecuteGate::None);
    }
    for (const char* who : {"itso-tree", "admin-tree"}) {
        CAPTURE(who);
        const auto conns = decide(who, lk->plugin2, lk->action2);
        REQUIRE(conns.has_value());
        CHECK(conns->securable == "Infrastructure");
        CHECK(conns->operation == authz::Operation::Read);
        CHECK(conns->execute_gate == ExecuteGate::None);
    }
    for (const char* who : {"op-tree", "inv-only-tree"}) {
        CAPTURE(who);
        const auto conns = decide(who, lk->plugin2, lk->action2);
        REQUIRE_FALSE(conns.has_value());
        CHECK(conns.error().reason == detail::DispatchDenialReason::Forbidden);
        CHECK(conns.error().securable == "Infrastructure");
    }
}

// ── #9162: a service-scoped caller is held to the ITServiceOwner ceiling at the chokepoint ──────
//
// Bundle steps dispatch caller-chosen pairs on the MINTER's grant, and the chokepoint never saw the
// token's scope. `DispatchCaller::service_scoped` (stamped by the bundle surfaces) makes the binder
// require the ceiling too. Decided through the REAL chokepoint decision over the shipped catalogue:
// an Administrator minter holds every pair, ITServiceOwner holds Infrastructure:Read but not
// UserManagement:Read, so a service-scoped token minted by that Administrator reads the first and is
// refused the second, while the same Administrator without the flag reads both.
TEST_CASE("service-scoped caller: the dispatch binder adds the ITServiceOwner ceiling (#9162)",
          "[pg][9162][dispatch][service_scope]") {
    VisRig r;
    const CommandCapabilityRegistry registry{YUZU_ALL_CAPABILITY_FRAGMENTS};
    r.grant_user("admin-9162", "Administrator");
    const auto decide = [&](bool service_scoped, std::string_view plugin, std::string_view action) {
        DispatchCaller caller;
        caller.principal = "admin-9162";
        caller.principal_is_admin = true;
        caller.service_scoped = service_scoped;
        return detail::classify_and_authorize_dispatch(
            registry, caller, plugin, action,
            [&](std::string_view principal, std::string_view securable, authz::Operation op) {
                return vis::dispatch_permission_for_caller(&r.rbac, principal, securable, op,
                                                           caller.service_scoped);
            });
    };
    SECTION("without the flag the minter's grant decides, as before") {
        CHECK(decide(false, "users", "logged_on").has_value());
        CHECK(decide(false, "network_diag", "connections").has_value());
    }
    SECTION("with the flag a pair outside the ceiling is refused whatever the minter holds") {
        const auto users = decide(true, "users", "logged_on");
        REQUIRE_FALSE(users.has_value());
        CHECK(users.error().reason == detail::DispatchDenialReason::Forbidden);
        CHECK(users.error().securable == "UserManagement");
    }
    SECTION("with the flag a pair inside the ceiling still needs the minter's grant") {
        CHECK(decide(true, "network_diag", "connections").has_value());
        // The ceiling is a ceiling, not a grant: a minter without the pair is still refused.
        REQUIRE(r.rbac.create_role({"ExecOnly9162", "", false, 0}).has_value());
        REQUIRE(r.rbac.set_permission({"ExecOnly9162", "Execution", "Execute", "allow"}).has_value());
        r.grant_user("exec-9162", "ExecOnly9162");
        DispatchCaller caller;
        caller.principal = "exec-9162";
        caller.service_scoped = true;
        const auto refused = detail::classify_and_authorize_dispatch(
            registry, caller, "network_diag", "connections",
            [&](std::string_view principal, std::string_view securable, authz::Operation op) {
                return vis::dispatch_permission_for_caller(&r.rbac, principal, securable, op, true);
            });
        CHECK_FALSE(refused.has_value());
    }
    SECTION("an unavailable store refuses a service-scoped caller (fail closed)") {
        CHECK_FALSE(vis::dispatch_permission_for_caller(nullptr, "admin-9162", "Infrastructure",
                                                        authz::Operation::Read, true));
    }
    SECTION("an unreadable ceiling refuses and reports the degrade reason; a denial reports none (#9164 review)") {
        const char* reason = nullptr;
        // A definitive deny (UserManagement is outside the ceiling): no degrade reason.
        CHECK_FALSE(vis::dispatch_permission_for_caller(&r.rbac, "admin-9162", "UserManagement",
                                                        authz::Operation::Read, true, &reason));
        CHECK(reason == nullptr);
        // An admit reports none either.
        CHECK(vis::dispatch_permission_for_caller(&r.rbac, "admin-9162", "Infrastructure",
                                                  authz::Operation::Read, true, &reason));
        CHECK(reason == nullptr);
        // A store whose database cannot be reached: the ceiling read is Degraded, which refuses
        // and says why (the caller counts it under yuzu_server_rbac_read_degrade_total).
        const char* env = yuzu::test::pg_admin_dsn_env();
        if (env == nullptr)
            SKIP("YUZU_TEST_POSTGRES_DSN not set");
        std::string bad_dsn = env;
        const auto slash = bad_dsn.rfind('/');
        REQUIRE(slash != std::string::npos);
        bad_dsn = bad_dsn.substr(0, slash + 1) + "yuzu_test_definitely_nonexistent_db";
        yuzu::server::pg::PgPool bad_pool{{.conninfo = bad_dsn, .size = 1}};
        RbacStore bad_rbac{bad_pool};
        REQUIRE_FALSE(bad_rbac.is_open());
        CHECK_FALSE(vis::dispatch_permission_for_caller(&bad_rbac, "admin-9162", "Infrastructure",
                                                        authz::Operation::Read, true, &reason));
        REQUIRE(reason != nullptr);
        CHECK((std::string_view(reason) == "query_error" ||
               std::string_view(reason) == "pool_acquire_timeout"));
    }
}
