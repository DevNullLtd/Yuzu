/**
 * test_group_role_authority_filter.cpp -- #7858: a group role row the store refuses to create
 * grants nothing, as seen by the visibility and dispatch resolvers the routes bind
 * (engine_aware_visibility.hpp, authz::gather_exec_visible) against REAL RbacStore and
 * ManagementGroupStore instances.
 *
 * D5 and D6 cover the whole refused set: every seeded built-in role except Operator and Viewer.
 * D8 is the other half: a deny on a refused role still applies through such a row.
 *
 * D1b to D4 use `ITServiceOwner` at group scope, which `ManagementGroupStore::assign_role` refuses
 * and which a direct SQL write can leave behind. It is stood up through
 * `plant_group_role_row_confirmed` only, which proves the row is stored and listed first, so a case
 * cannot pass because the row was never there. The role holds every pair asserted below, so the
 * "before" answer of each case is admitted; the control in each case (an accepted role on the same
 * group) proves the wiring is live.
 */

#include "authz_model.hpp"
#include "engine_aware_visibility.hpp"
#include "exec_visible_facts.hpp"
#include "management_group_store.hpp"
#include "rbac_store.hpp"
#include "tag_store.hpp"

#include <yuzu/server/auth.hpp>

#include "../test_helpers.hpp"
#include "test_mgmt_group_pg_helper.hpp"
#include "test_rbac_store_pg_helper.hpp"
#include "test_tag_store_pg_helper.hpp"

#include <catch2/catch_test_macros.hpp>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <set>
#include <string>
#include <unordered_set>
#include <vector>

using namespace yuzu::server;
namespace vis = yuzu::server::visibility;

namespace {

constexpr const char* kStale = "stale-7858";
constexpr const char* kEngine = "engine:vuln";

struct StaleRig {
    yuzu::test::RbacStorePg rbac_bundle;
    RbacStore& rbac = *rbac_bundle;
    yuzu::test::ManagementGroupStorePg mgmt_bundle;
    ManagementGroupStore& mgmt = *mgmt_bundle;
    std::string g1; // members a1, a2
    std::string g2; // member a3

    StaleRig() {
        // Production wiring (server.cpp): the store consults the same enforcement predicate.
        mgmt.set_rbac_enabled_probe([this]() { return rbac_enforcement_in_effect(&rbac); });
        rbac.set_rbac_enabled(true);
        g1 = make_group("G1-7858");
        g2 = make_group("G2-7858");
        REQUIRE(mgmt.add_member(g1, "a1").has_value());
        REQUIRE(mgmt.add_member(g1, "a2").has_value());
        REQUIRE(mgmt.add_member(g2, "a3").has_value());
    }

    std::string make_group(const std::string& name) {
        ManagementGroup g;
        g.name = name;
        g.membership_type = "static";
        auto id = mgmt.create_group(g);
        REQUIRE(id.has_value());
        return *id;
    }

    void plant(const std::string& group, const std::string& user) {
        yuzu::test::plant_group_role_row_confirmed(mgmt_bundle.dsn(), mgmt,
                                                   {group, "user", user, "ITServiceOwner"});
    }
    void grant_scoped(const std::string& group, const std::string& user, const std::string& role) {
        REQUIRE(mgmt.assign_role({group, "user", user, role}).has_value());
    }
};

nlohmann::json fleet() {
    return nlohmann::json::array(
        {{{"agent_id", "a1"}}, {{"agent_id", "a2"}}, {{"agent_id", "a3"}}});
}

std::set<std::string> ids(const nlohmann::json& arr) {
    std::set<std::string> out;
    for (const auto& a : arr)
        out.insert(a["agent_id"].get<std::string>());
    return out;
}

} // namespace

TEST_CASE("D2: the device list and the dashboard visible sets show a refused-role row's holder "
          "nothing (#7858)",
          "[pg][authz][authority_filter]") {
    StaleRig r;
    REQUIRE(r.rbac.role_permission_allowed_checked("ITServiceOwner", "Infrastructure", "Read")
                .value_or(false)); // the role would show the group's devices if its row counted
    r.plant(r.g1, kStale);

    // /api/v1/devices and the /devices page: the permission-agnostic visibility join.
    CHECK(ids(vis::visible_agents_json(fleet(), &r.rbac, &r.mgmt, kStale)).empty());
    auto infra = vis::infrastructure_visible_set(&r.rbac, &r.mgmt, kStale);
    REQUIRE(infra.has_value()); // confined (not the whole fleet), and empty
    CHECK(infra->empty());
    // The permission-specific Response:Read set.
    auto resp = vis::response_visible_set(&r.rbac, &r.mgmt, kStale);
    REQUIRE(resp.has_value());
    CHECK(resp->empty());
    CHECK_FALSE(vis::response_agent_in_scope(&r.rbac, &r.mgmt, kStale, "a1"));

    // Control: an accepted role on the same group shows its members through the same functions.
    r.grant_scoped(r.g1, kStale, "Operator");
    CHECK(ids(vis::visible_agents_json(fleet(), &r.rbac, &r.mgmt, kStale)) ==
          std::set<std::string>{"a1", "a2"});
    CHECK(vis::response_agent_in_scope(&r.rbac, &r.mgmt, kStale, "a1"));
}

TEST_CASE("D1b: dispatch reach: the exec-visible set of a refused-role row's holder is present "
          "and empty, never unfiltered (#7858)",
          "[pg][authz][authority_filter]") {
    StaleRig r;
    r.plant(r.g1, kStale);

    // The PRODUCTION gathering and composer, as ServerImpl::derive_exec_visible runs them for a
    // human session.
    auth::AuthManager auth_mgr;
    auto exec_visible_of = [&](const std::string& user) {
        auth::Session session;
        session.username = user;
        session.role = auth::Role::user;
        return authz::gather_exec_visible(session,
                                          {.auth_mgr = auth_mgr, .rbac = &r.rbac, .mgmt = &r.mgmt});
    };
    const auto stale = exec_visible_of(kStale);
    REQUIRE(stale.has_value()); // nullopt would be UNFILTERED
    CHECK(stale->empty());

    r.grant_scoped(r.g1, kStale, "Operator");
    const auto kept = exec_visible_of(kStale);
    REQUIRE(kept.has_value());
    CHECK(*kept == std::unordered_set<std::string>{"a1", "a2"});
}

TEST_CASE("D3: a service-scoped caller whose minter holds only a refused-role row gains "
          "nothing from it (#7858)",
          "[pg][authz][authority_filter]") {
    // A service-scoped token's dispatch reach is its service's tagged agents met with what the
    // minting account can execute on now, so a row the store does not count adds nothing to it.
    StaleRig r;
    r.plant(r.g1, kStale);
    // The ceiling admits the pair (the role holds it) but the minter's own grant does not: with no
    // global grant and no accepted group row the dispatch binder refuses.
    CHECK_FALSE(vis::dispatch_permission_for_caller(&r.rbac, kStale, "Execution",
                                                    authz::Operation::Execute, true));
    CHECK_FALSE(vis::dispatch_permission_for_caller(&r.rbac, kStale, "Execution",
                                                    authz::Operation::Execute, false));
    // The PRODUCTION gathering and composer for a service-scoped session whose minting account is
    // active. The service's tag is on a member of the planted row's group (a1) and on a3.
    yuzu::test::TagStorePg tag_bundle;
    TagStore& tags = *tag_bundle;
    REQUIRE(tags.set_tag("a1", "service", "printers").has_value());
    REQUIRE(tags.set_tag("a3", "service", "printers").has_value());
    auth::AuthManager auth_mgr;
    REQUIRE(auth_mgr.upsert_user(kStale, "correct-horse-battery-staple", auth::Role::user));
    auto exec_visible_now = [&] {
        auth::Session session;
        session.username = kStale;
        session.role = auth::Role::user;
        session.token_scope_service = "printers";
        return authz::gather_exec_visible(
            session, {.auth_mgr = auth_mgr, .rbac = &r.rbac, .mgmt = &r.mgmt, .tags = &tags});
    };
    const auto stale = exec_visible_now();
    REQUIRE(stale.has_value()); // nullopt would be UNFILTERED
    CHECK(stale->empty());

    // Control: an accepted role on a3's group adds a3, and still nothing for the planted row's.
    r.grant_scoped(r.g2, kStale, "Operator");
    const auto kept = exec_visible_now();
    REQUIRE(kept.has_value());
    CHECK(*kept == std::unordered_set<std::string>{"a3"});
}

TEST_CASE("D4: an engine principal's planted row of a refused role shows it nothing (#7858)",
          "[pg][authz][authority_filter]") {
    StaleRig r;
    // The engine reads go through the same visibility join and resolver: a planted
    // ('user','engine:<slug>','ITServiceOwner') row must not reach them.
    yuzu::test::plant_group_role_row_confirmed(r.mgmt_bundle.dsn(), r.mgmt,
                                               {r.g1, "user", kEngine, "ITServiceOwner"});
    CHECK(ids(vis::visible_agents_json(fleet(), &r.rbac, &r.mgmt, kEngine)).empty());
    auto direct = r.mgmt.get_visible_agents(kEngine);
    REQUIRE(direct.has_value());
    CHECK(direct->empty());
    auto resp = vis::response_visible_set(&r.rbac, &r.mgmt, kEngine);
    REQUIRE(resp.has_value());
    CHECK(resp->empty());
}

namespace {
constexpr const char* kGroupRefusal = "this role cannot be assigned at management-group scope";
} // namespace

TEST_CASE("D5: every seeded built-in role is refused at group scope unless it is Operator or "
          "Viewer (#7858)",
          "[pg][authz][authority_filter]") {
    StaleRig r;
    // The roles a group may hold. A new seeded role goes either here (an owner decision) or on the
    // store's refused list.
    const std::set<std::string> delegable{"Operator", "Viewer"};
    const auto roles = r.rbac.list_roles_checked();
    REQUIRE(roles.has_value());
    int seeded = 0;
    int delegable_seen = 0;
    for (const auto& role : *roles) {
        if (!role.is_system)
            continue;
        ++seeded;
        delegable_seen += delegable.contains(role.name) ? 1 : 0;
        INFO("seeded role " << role.name
                            << ": add it to kRefusedGroupScopedRoles (management_group_store.cpp) "
                               "unless it is meant to be held on a management group");
        const auto assigned =
            r.mgmt.assign_role({r.g1, "user", "classify-" + role.name, role.name});
        CHECK(assigned.has_value() == delegable.contains(role.name));
        if (!assigned)
            CHECK(assigned.error() == kGroupRefusal);
    }
    CHECK(delegable_seen == 2);
    CHECK(seeded > delegable_seen); // not vacuous: there are roles to refuse
}

TEST_CASE("D6: a planted row of any refused built-in role grants no permission and no visibility, "
          "stays listed and removable, and a custom role with the same pair works (#7858)",
          "[pg][authz][authority_filter]") {
    StaleRig r;
    const auto roles = r.rbac.list_roles_checked();
    REQUIRE(roles.has_value());
    int checked = 0;
    for (const auto& role : *roles) {
        if (!role.is_system || role.name == "Operator" || role.name == "Viewer")
            continue;
        INFO(role.name);
        ++checked;
        const std::string user = "planted-" + role.name;
        // A pair the role really holds, so the row would admit its holder if it counted.
        const auto perms = r.rbac.get_role_permissions_checked(role.name);
        REQUIRE(perms.has_value());
        const auto held = std::find_if(perms->begin(), perms->end(),
                                       [](const Permission& p) { return p.effect == "allow"; });
        REQUIRE(held != perms->end());
        const std::string type = held->securable_type;
        const std::string op = held->operation;

        const auto refused = r.mgmt.assign_role({r.g1, "user", user, role.name});
        REQUIRE_FALSE(refused.has_value());
        CHECK(refused.error() == kGroupRefusal);
        yuzu::test::plant_group_role_row_confirmed(r.mgmt_bundle.dsn(), r.mgmt,
                                                   {r.g1, "user", user, role.name});

        const auto allowed = r.rbac.check_scoped_permission_checked(user, type, op, "a1", &r.mgmt);
        REQUIRE(allowed.has_value()); // an answer, not a degrade
        CHECK_FALSE(*allowed);
        const auto reach = r.rbac.visible_agents_for_permission(user, type, op, &r.mgmt);
        REQUIRE(reach.has_value());
        CHECK(reach->empty());
        const auto visible = r.mgmt.get_visible_agents(user);
        REQUIRE(visible.has_value());
        CHECK(visible->empty());

        // Control: a custom role carrying that pair, on the same group, is admitted.
        const std::string custom = "Custom" + role.name;
        REQUIRE(r.rbac.create_role({custom, "", false, 0}).has_value());
        REQUIRE(r.rbac.set_permission({custom, type, op, "allow"}).has_value());
        r.grant_scoped(r.g1, user, custom);
        const auto via_custom =
            r.rbac.check_scoped_permission_checked(user, type, op, "a1", &r.mgmt);
        REQUIRE(via_custom.has_value());
        CHECK(*via_custom);

        const auto removed = r.mgmt.unassign_role(r.g1, "user", user, role.name);
        REQUIRE(removed.has_value());
        CHECK(*removed);
        const auto rows = r.mgmt.get_group_roles_checked(r.g1);
        REQUIRE(rows.has_value());
        CHECK(std::none_of(rows->begin(), rows->end(), [&](const GroupRoleAssignment& a) {
            return a.principal_id == user && a.role_name == role.name;
        }));
    }
    CHECK(checked >= 6);
}

TEST_CASE("D7: Operator and Viewer on a group still grant their permissions and visibility (#7858)",
          "[pg][authz][authority_filter]") {
    StaleRig r;
    for (const char* role : {"Operator", "Viewer"}) {
        INFO(role);
        const std::string user = std::string("kept-") + role;
        r.grant_scoped(r.g1, user, role);
        const auto perms = r.rbac.get_role_permissions_checked(role);
        REQUIRE(perms.has_value());
        const auto held = std::find_if(perms->begin(), perms->end(),
                                       [](const Permission& p) { return p.effect == "allow"; });
        REQUIRE(held != perms->end());
        const auto allowed = r.rbac.check_scoped_permission_checked(user, held->securable_type,
                                                                    held->operation, "a1", &r.mgmt);
        REQUIRE(allowed.has_value());
        CHECK(*allowed);
        const auto visible = r.mgmt.get_visible_agents(user);
        REQUIRE(visible.has_value());
        CHECK(std::set<std::string>(visible->begin(), visible->end()) ==
              std::set<std::string>{"a1", "a2"});
    }
}

TEST_CASE("D8: a deny on a refused role still applies through its stored row, over an allow from "
          "another role on the same group or a descendant group (#7858)",
          "[pg][authz][authority_filter]") {
    StaleRig r;
    ManagementGroup c;
    c.name = "G1-child-7858";
    c.membership_type = "static";
    c.parent_id = r.g1;
    const auto child = r.mgmt.create_group(c);
    REQUIRE(child.has_value());
    REQUIRE(r.mgmt.add_member(*child, "a4").has_value());
    // The row a direct database write would leave: no route writes a deny on a built-in role.
    REQUIRE(r.rbac.set_permission({"ITServiceOwner", "Response", "Read", "deny"}).has_value());

    // Where the planted deny row sits, where the Viewer allow sits, and the agent under both.
    std::string deny_group = r.g1;
    std::string allow_group = r.g1;
    std::string agent = "a1";
    std::set<std::string> under_deny{"a1", "a2", "a4"}; // g1 and its descendant
    std::set<std::string> under_allow{"a1", "a2", "a4"};
    SECTION("same group") {}
    SECTION("the deny is on an ancestor of the allow's group") {
        allow_group = *child;
        agent = "a4";
        under_allow = {"a4"};
    }

    r.grant_scoped(allow_group, kStale, "Viewer");
    // A second, unrelated allow, so the answer below is a narrowed set and not a blanket refusal.
    r.grant_scoped(r.g2, kStale, "Viewer");
    std::set<std::string> everything = under_allow;
    everything.insert("a3");

    // The deny is absent until the row exists: the allow is live.
    const auto before =
        r.rbac.check_scoped_permission_checked(kStale, "Response", "Read", agent, &r.mgmt);
    REQUIRE(before.has_value());
    REQUIRE(*before);

    yuzu::test::plant_group_role_row_confirmed(r.mgmt_bundle.dsn(), r.mgmt,
                                               {deny_group, "user", kStale, "ITServiceOwner"});

    const auto denied =
        r.rbac.check_scoped_permission_checked(kStale, "Response", "Read", agent, &r.mgmt);
    REQUIRE(denied.has_value()); // an answer, not a degrade
    CHECK_FALSE(*denied);
    const auto kept =
        r.rbac.check_scoped_permission_checked(kStale, "Response", "Read", "a3", &r.mgmt);
    REQUIRE(kept.has_value());
    CHECK(*kept);

    const auto list = r.rbac.authorize_list_read(kStale, "Response", "Read", &r.mgmt);
    CHECK_FALSE(list.read_failed);
    REQUIRE(list.decision == ListReadDecision::AdmitScoped);
    CHECK(list.visible_agents == std::vector<std::string>{"a3"});
    const auto set = vis::response_visible_set(&r.rbac, &r.mgmt, kStale);
    REQUIRE(set.has_value());
    CHECK(*set == std::set<std::string>{"a3"});
    for (const auto& id : under_deny)
        CHECK_FALSE(vis::response_agent_in_scope(&r.rbac, &r.mgmt, kStale, id));

    // Removing the refused row restores access.
    const auto removed = r.mgmt.unassign_role(deny_group, "user", kStale, "ITServiceOwner");
    REQUIRE(removed.has_value());
    CHECK(*removed);
    const auto restored =
        r.rbac.check_scoped_permission_checked(kStale, "Response", "Read", agent, &r.mgmt);
    REQUIRE(restored.has_value());
    CHECK(*restored);
    const auto after = vis::response_visible_set(&r.rbac, &r.mgmt, kStale);
    REQUIRE(after.has_value());
    CHECK(*after == everything);
}
