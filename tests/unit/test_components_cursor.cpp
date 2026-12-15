/**
 * test_components_cursor.cpp -- the plan hash of the components walk cursor (component_cursor.hpp). Pure:
 * no file, no clock, no key drawn from the OS; every case runs on every OS.
 *
 * MUTATION NOTES (each assertion below FAILS if the named wiring is removed):
 *  - leaving any one input out of the hash (the OS, the action, the operator root, a kind's name, roots
 *    or bounds, either mount list, either shared bound) fails the one-input-at-a-time case: a cursor
 *    from another walk would be taken for this one.
 *  - hashing the kinds in the order given, or either mount list in the order given, fails the order case:
 *    the same request spelled in another order would refuse its own cursor.
 *  - hashing the per-slice bounds (wall clock, entry budget) is not possible here: WalkPlan has no field
 *    for them, which the order case relies on.
 */
#include <catch2/catch_test_macros.hpp>

#include "component_cursor.hpp"

#include <string>
#include <utility>
#include <vector>

using namespace yuzu::components;

namespace {

WalkPlan base_plan() {
    WalkPlan p;
    p.os = "linux";
    p.action = "sweep";
    p.kinds = {{"java", {"/opt", "/usr/share/java"}, 32, 3000, 20000},
               {"node", {"/usr/lib/node_modules", "/opt"}, 32, 3000, 20000}};
    p.network_mounts = {"/mnt/nfs", "/mnt/smb"};
    p.local_mounts = {"/mnt/disk"};
    p.max_dir_entries = 50000;
    p.max_row_bytes = 8u * 1024 * 1024;
    return p;
}

} // namespace

TEST_CASE("components cursor: the plan hash changes with each input alone",
          "[runtime][components][components_cursor]") {
    const PlanHash base = plan_hash(base_plan());
    CHECK(plan_hash(base_plan()) == base); // a pure function of the plan

    using Edit = std::pair<const char*, void (*)(WalkPlan&)>;
    const Edit edits[] = {
        {"os", [](WalkPlan& p) { p.os = "macos"; }},
        {"action", [](WalkPlan& p) { p.action = "java"; }},
        {"operator root", [](WalkPlan& p) { p.operator_root = "/srv/app"; }},
        {"a kind's name", [](WalkPlan& p) { p.kinds[0].kind = "native"; }},
        {"a kind dropped", [](WalkPlan& p) { p.kinds.pop_back(); }},
        {"a root added", [](WalkPlan& p) { p.kinds[0].roots.push_back("/usr/local"); }},
        {"a root renamed", [](WalkPlan& p) { p.kinds[1].roots[0] = "/usr/local/lib/node_modules"; }},
        {"a kind's roots in another order", [](WalkPlan& p) { std::swap(p.kinds[0].roots[0], p.kinds[0].roots[1]); }},
        {"a kind's depth", [](WalkPlan& p) { p.kinds[0].max_depth = 31; }},
        {"a kind's rows per anchor", [](WalkPlan& p) { p.kinds[0].max_rows_per_anchor = 2999; }},
        {"a kind's rows", [](WalkPlan& p) { p.kinds[1].max_rows = 5000; }},
        {"a network mount", [](WalkPlan& p) { p.network_mounts.push_back("/mnt/other"); }},
        {"a local mount", [](WalkPlan& p) { p.local_mounts.push_back("/mnt/disk2"); }},
        {"a mount moved between the two lists",
         [](WalkPlan& p) {
             p.local_mounts.push_back(p.network_mounts.back());
             p.network_mounts.pop_back();
         }},
        {"directory size", [](WalkPlan& p) { p.max_dir_entries = 49999; }},
        {"row bytes", [](WalkPlan& p) { p.max_row_bytes = 1; }},
    };
    for (const auto& [what, edit] : edits) {
        INFO(what);
        WalkPlan p = base_plan();
        edit(p);
        CHECK(plan_hash(p) != base);
    }
}

TEST_CASE("components cursor: the order the kinds and the mounts are given in does not change the hash",
          "[runtime][components][components_cursor]") {
    WalkPlan p = base_plan();
    std::swap(p.kinds[0], p.kinds[1]);
    std::swap(p.network_mounts[0], p.network_mounts[1]);
    CHECK(plan_hash(p) == plan_hash(base_plan()));
}

TEST_CASE("components cursor: no two fields can trade bytes to make the same hash",
          "[runtime][components][components_cursor]") {
    // Length-prefixed fields: moving a byte from one string to the next is a different plan.
    WalkPlan a = base_plan();
    WalkPlan b = base_plan();
    a.os = "linu";
    a.action = "xsweep";
    CHECK(plan_hash(a) != plan_hash(b));
    WalkPlan c = base_plan();
    WalkPlan d = base_plan();
    c.kinds[0].roots = {"/a", "/b"};
    d.kinds[0].roots = {"/a/b"};
    CHECK(plan_hash(c) != plan_hash(d));
}
