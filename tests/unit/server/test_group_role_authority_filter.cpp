/**
 * test_group_role_authority_filter.cpp -- #7858: a group role row the store refuses to create
 * confers no authority, as seen by the visibility and dispatch resolvers the routes bind
 * (engine_aware_visibility.hpp, authz::compose_exec_visible) against REAL RbacStore and
 * ManagementGroupStore instances.
 *
 * The row is `ITServiceOwner` at group scope, which `ManagementGroupStore::assign_role` refuses and
 * which an earlier build (or a direct SQL write) can leave behind. It is stood up through
 * `plant_group_role_row_confirmed` only, which proves the row is stored and listed first, so a case
 * cannot pass because the row was never there. The role holds every pair asserted below, so the
 * "before" answer of each case is admitted; the control in each case (an accepted role on the same
 * group) proves the wiring is live.
 */

#include "authz_model.hpp"
#include "engine_aware_visibility.hpp"
#include "management_group_store.hpp"
#include "rbac_store.hpp"

#include "../test_helpers.hpp"
#include "test_mgmt_group_pg_helper.hpp"
#include "test_rbac_store_pg_helper.hpp"

#include <catch2/catch_test_macros.hpp>

#include <nlohmann/json.hpp>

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

    // The lookups ServerImpl::derive_exec_visible makes for a human session, handed to the
    // PRODUCTION composer (the decision is not re-implemented here).
    auto exec_visible_of = [&](const std::string& user) {
        authz::ExecVisibleFacts f;
        f.global_grant = r.rbac.check_permission(user, "Execution", "Execute");
        if (auto v = r.rbac.visible_agents_for_permission(user, "Execution", "Execute", &r.mgmt))
            f.scoped_visible = std::unordered_set<std::string>(v->begin(), v->end());
        return authz::compose_exec_visible(f);
    };
    const auto stale = exec_visible_of(kStale);
    REQUIRE(stale.has_value()); // nullopt would be UNFILTERED
    CHECK(stale->empty());

    r.grant_scoped(r.g1, kStale, "Operator");
    const auto kept = exec_visible_of(kStale);
    REQUIRE(kept.has_value());
    CHECK(*kept == std::unordered_set<std::string>{"a1", "a2"});
}

TEST_CASE("D3: a service-scoped caller whose minter holds only a refused-role row gains nothing "
          "from it (#7858 pin)",
          "[pg][authz][authority_filter]") {
    // The service-scoped branch decides on the ITServiceOwner CEILING and the target's service
    // tag, never on the minter's group rows (auth_routes.cpp, the service-scoped branches), so
    // this is a pin that the filter did not change that, not a before/after.
    StaleRig r;
    r.plant(r.g1, kStale);
    // The ceiling admits the pair (the role holds it) but the minter's own grant does not: with no
    // global grant and no accepted group row the dispatch binder refuses.
    CHECK_FALSE(vis::dispatch_permission_for_caller(&r.rbac, kStale, "Execution",
                                                    authz::Operation::Execute, true));
    CHECK_FALSE(vis::dispatch_permission_for_caller(&r.rbac, kStale, "Execution",
                                                    authz::Operation::Execute, false));
    // A service-scoped session's exec-visible set is its service tag, whatever the minter holds
    // through group rows (CDX-001 precedence, unchanged).
    authz::ExecVisibleFacts f;
    f.service_scoped = true;
    f.service_tagged = std::unordered_set<std::string>{"a3"};
    const auto set = authz::compose_exec_visible(f);
    REQUIRE(set.has_value());
    CHECK(*set == std::unordered_set<std::string>{"a3"});
}

TEST_CASE("D4: an engine principal's planted row of a refused role shows it nothing (#7858)",
          "[pg][authz][authority_filter]") {
    StaleRig r;
    // The engine reads go through the same two authority reads: a planted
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
