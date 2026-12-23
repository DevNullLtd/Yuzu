/**
 * test_enablement_units.cpp — invariants of the switchable-unit overlay
 * (enablement_units.hpp, ADR-3006) over the REAL capability catalogue,
 * composed from all 29 fragments exactly as test_capability_catalogue.cpp does
 * (test_real_capability_registry.hpp omits two fragments, #5131).
 *
 * Pure: constexpr tables only, no I/O, no clock, no process.
 */

#include "capability_fragments.hpp"
#include "enablement_resolver.hpp"
#include "enablement_units.hpp"

#include <yuzu/agent/plugin_loader.hpp> // kReservedPluginNames (cross-check)
#include <yuzu/protective_actions.hpp>

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <array>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace yuzu::server;
using namespace yuzu::server::enablement;

namespace {

// The 29 real fragments are spelled once, in capability_fragments.hpp
// (YUZU_ALL_CAPABILITY_FRAGMENTS), shared with the server's dispatch registry.

UnitOverlay real_overlay() {
    auto r = build_unit_overlay({YUZU_ALL_CAPABILITY_FRAGMENTS}, kProtectivePredicate);
    REQUIRE(r.has_value());
    return std::move(*r);
}

std::vector<std::string> off_names(const Resolution& r) {
    std::vector<std::string> out;
    for (const auto& o : r.off)
        out.push_back(o.unit);
    return out;
}

bool contains(const std::vector<std::string>& v, std::string_view s) {
    return std::find(v.begin(), v.end(), s) != v.end();
}

Resolution resolve_all_for(const UnitOverlay& ov, std::string unit) {
    auto rule = make_rule("r", {std::move(unit)}, "__all__", Provenance::Operator, ov, {});
    REQUIRE(rule.has_value());
    std::vector<Rule> rules;
    rules.push_back(std::move(*rule));
    auto res = resolve(rules, ov, "linux", [](std::string_view) { return std::string{}; });
    REQUIRE(res.has_value());
    return std::move(*res);
}

// A predicate that is not the quarantine one: every `zz` action is protective.
bool zz_is_protective(std::string_view plugin, std::string_view) { return plugin == "zz"; }

constexpr CommandCapability cap(std::string_view plugin, std::string_view action) {
    return CommandCapability{.plugin = plugin, .action = action,
                             .execute_gate = ExecuteGate::None};
}

} // namespace

TEST_CASE("enablement units: the real catalogue builds with no missing or stale os row",
          "[enablement][catalogue]") {
    auto r = build_unit_overlay({YUZU_ALL_CAPABILITY_FRAGMENTS}, kProtectivePredicate);
    INFO(std::string(r.has_value() ? "" : r.error()));
    REQUIRE(r.has_value());
}

TEST_CASE("enablement units: the injected predicate is the canonical protective one",
          "[enablement][catalogue]") {
    // The real catalogue cannot tell the canonical set from the narrow containment one
    // (its only addition, __guard__.push_rules, is already a reserved name), so the
    // constant is pinned by behaviour: the containment-only predicate answers false for
    // push_rules. This guards the constant itself; a caller must still pass it, and the
    // first production includer's own test must pin that (tracked by #5982).
    CHECK(kProtectivePredicate("__guard__", "push_rules"));
    // The firewall plugin's four containment actions (owner decision 2026-11-12) ...
    for (const auto* a : {"quarantine", "release", "quarantine_status", "quarantine_allow"})
        CHECK(kProtectivePredicate("firewall", a));
    // ... and only those: its other actions stay ordinary units.
    CHECK_FALSE(kProtectivePredicate("firewall", "state"));
    // The removed plugin's name is protective for nothing.
    CHECK_FALSE(kProtectivePredicate("quarantine", "release"));
    CHECK_FALSE(kProtectivePredicate("echo", "fleet_snapshot"));
}

TEST_CASE("enablement units: every real unit and non-unit name is a legal loader name",
          "[enablement][catalogue]") {
    // The loader's shape check must accept everything the overlay can name, so it can never
    // be tightened past the overlay and refuse a rule that names a real unit.
    const auto ov = real_overlay();
    for (const auto& u : ov.units) {
        INFO(u.name);
        CHECK(is_unit_name_shape(u.name));
    }
    for (const auto& n : ov.non_units) {
        INFO(n.name);
        CHECK(is_unit_name_shape(n.name));
    }
}

TEST_CASE("enablement units: every catalogue pair follows the canonical protective predicate",
          "[enablement][catalogue]") {
    // Compared per pair against yuzu::protective::is_protective_action rather than a
    // hand-spelled list, so widening the canonical set turns the new action into a
    // non-unit here without an edit, and a unit that ought to be protective fails.
    const auto ov = real_overlay();
    std::size_t pairs = 0;
    for (const auto& src : std::initializer_list<std::span<const CommandCapability>>{
             YUZU_ALL_CAPABILITY_FRAGMENTS}) {
        for (const auto& row : src) {
            ++pairs;
            const std::string name = std::string(row.plugin) + "." + std::string(row.action);
            const bool non_unit = yuzu::protective::is_protective_action(row.plugin, row.action) ||
                                  plugin_config::is_reserved_plugin_name(row.plugin);
            INFO(name);
            CHECK((ov.find_non_unit(name) != nullptr) == non_unit);
            CHECK((ov.find(name) != nullptr) == !non_unit);
            // The agent's own reserved list agrees with the server's.
            CHECK(yuzu::agent::is_reserved_plugin_name(row.plugin) ==
                  plugin_config::is_reserved_plugin_name(row.plugin));
        }
    }
    CHECK(pairs > 100);
}

TEST_CASE("enablement units: the non-unit set is exactly the protective and reserved rows",
          "[enablement][catalogue]") {
    const auto ov = real_overlay();
    using R = NonUnitReason;
    const std::vector<std::pair<std::string, R>> expected{
        {"__guard__", R::ReservedName},
        {"__guard__.push_rules", R::ReservedName},
        {"__sync__", R::ReservedName},
        {"__sync__.now", R::ReservedName},
        {"__sync__.settings", R::ReservedName},
        // firewall is a MIXED plugin: only its four containment actions are non-units, the
        // plugin row itself and its other actions stay ordinary units (see below).
        {"firewall.quarantine", R::Protective},
        {"firewall.quarantine_allow", R::Protective},
        {"firewall.quarantine_status", R::Protective},
        {"firewall.release", R::Protective},
    };
    REQUIRE(ov.non_units.size() == expected.size());
    for (const auto& [name, reason] : expected) {
        INFO(name);
        const auto* n = ov.find_non_unit(name);
        REQUIRE(n != nullptr);
        CHECK(n->reason == reason);
        CHECK(ov.find(name) == nullptr);
    }
}

TEST_CASE("enablement units: firewall is a plugin unit whose action units are state and rules only",
          "[enablement][catalogue]") {
    const auto ov = real_overlay();
    const auto* plugin = ov.find("firewall");
    REQUIRE(plugin != nullptr);
    CHECK(plugin->kind == UnitKind::Plugin);
    std::vector<std::string> actions;
    for (const auto* a : ov.actions_of("firewall"))
        actions.push_back(a->name);
    std::sort(actions.begin(), actions.end());
    CHECK(actions == std::vector<std::string>{"firewall.rules", "firewall.state"});
    // The four containment actions are recorded non-units, never switchable units.
    for (const auto* name : {"firewall.quarantine", "firewall.release", "firewall.quarantine_status",
                             "firewall.quarantine_allow"}) {
        INFO(name);
        CHECK(ov.find(name) == nullptr);
        CHECK(ov.find_non_unit(name) != nullptr);
    }
}

TEST_CASE("enablement units: system_reserved rows with D3 work are ordinary units",
          "[enablement][catalogue]") {
    const auto ov = real_overlay();
    for (const auto* name : {"echo.fleet_snapshot", "asset_tags.sync", "components.sweep"}) {
        INFO(name);
        const auto* u = ov.find(name);
        REQUIRE(u != nullptr);
        CHECK(u->kind == UnitKind::Action);
    }
    CHECK(ov.find("echo") != nullptr);
    CHECK(ov.find("asset_tags") != nullptr);
    CHECK(ov.find("components") != nullptr);
    // No unit and no non-unit is named for the removed plugin.
    CHECK(ov.find("quarantine") == nullptr);
    CHECK(ov.find_non_unit("quarantine") == nullptr);
    for (const auto& u : ov.units)
        CHECK(u.plugin != "quarantine");
    for (const auto& n : ov.non_units)
        CHECK(n.name.rfind("quarantine", 0) != 0);
    // The firewall plugin is a mixed plugin: the plugin row and a non-containment action are
    // ordinary units a kill switch may turn off; the containment actions are not.
    CHECK(ov.find("firewall") != nullptr);
    CHECK(ov.find("firewall.state") != nullptr);
    CHECK(ov.find("firewall.release") == nullptr);
    CHECK(ov.find_non_unit("firewall") == nullptr);

    CHECK(contains(off_names(resolve_all_for(ov, "echo")), "echo.fleet_snapshot"));
    CHECK(contains(off_names(resolve_all_for(ov, "asset_tags")), "asset_tags.sync"));
    CHECK(contains(off_names(resolve_all_for(ov, "components")), "components.sweep"));
}

TEST_CASE("enablement units: structural invariants", "[enablement][catalogue]") {
    const auto ov = real_overlay();
    CHECK(std::is_sorted(ov.units.begin(), ov.units.end(),
                         [](const Unit& a, const Unit& b) { return a.name < b.name; }));
    for (std::size_t i = 1; i < ov.units.size(); ++i)
        CHECK(ov.units[i - 1].name != ov.units[i].name);
    for (const auto& u : ov.units) {
        INFO(u.name);
        CHECK(u.os != 0);
        CHECK((u.os & ~kAllOs) == 0);
        if (u.kind == UnitKind::Action) {
            const auto* p = ov.find(u.plugin);
            REQUIRE(p != nullptr);
            CHECK(p->kind == UnitKind::Plugin);
        } else {
            std::uint8_t acc = 0;
            for (const auto* a : ov.actions_of(u.name))
                acc |= a->os;
            CHECK(u.os == acc);
        }
    }
}

TEST_CASE("enablement units: requirement edges", "[enablement][catalogue]") {
    const auto ov = real_overlay();
    const std::vector<std::pair<std::string, std::string>> expected{
        {"app_usage.summary", "echo"}, {"app_usage.last_used", "echo"}};
    CHECK(ov.requirements == expected);
    CHECK(ov.find("app_usage.foreground") != nullptr);
    CHECK(ov.find("app_usage.foreground_switch") != nullptr); // no edge: it never touches echo.db
    for (const auto& [u, req] : ov.requirements) {
        CHECK(ov.find(u) != nullptr);
        CHECK(ov.find(req) != nullptr);
    }
}

TEST_CASE("enablement units: a catalogue row with no os row fails the build - naming it",
          "[enablement][catalogue]") {
    static constexpr std::array<CommandCapability, 1> extra{CommandCapability{
        .plugin = "zz", .action = "new", .execute_gate = ExecuteGate::None}};
    auto r = build_unit_overlay({YUZU_ALL_CAPABILITY_FRAGMENTS, std::span<const CommandCapability>{extra}},
                                kProtectivePredicate);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().find("zz.new") != std::string::npos);
    CHECK(r.error().find("enablement_units.hpp") != std::string::npos);
}

TEST_CASE("enablement units: a stale os row fails the build - naming it",
          "[enablement][catalogue]") {
    std::vector<UnitOsRow> rows(kUnitOs.begin(), kUnitOs.end());
    rows.push_back({"zz", "gone", kAllOs});
    auto r = build_unit_overlay({YUZU_ALL_CAPABILITY_FRAGMENTS}, kProtectivePredicate, rows);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().find("zz.gone") != std::string::npos);
}

TEST_CASE("enablement units: the protective predicate is the caller's and not a hard-coded set",
          "[enablement][catalogue]") {
    const std::array<CommandCapability, 2> frag{cap("zz", "a"), cap("zz", "b")};
    const std::array<UnitOsRow, 2> os{{{"zz", "a", kAllOs}, {"zz", "b", kWin}}};
    const std::span<const CommandCapability> src{frag};

    SECTION("a predicate marking zz protective records actions and plugin as non-units") {
        auto r = build_unit_overlay({src}, &zz_is_protective, os, {});
        REQUIRE(r.has_value());
        CHECK(r->units.empty());
        for (const auto* name : {"zz", "zz.a", "zz.b"}) {
            INFO(name);
            const auto* n = r->find_non_unit(name);
            REQUIRE(n != nullptr);
            CHECK(n->reason == NonUnitReason::Protective);
            CHECK(r->find(name) == nullptr);
        }
    }
    SECTION("the canonical protective predicate leaves the same fragment switchable") {
        auto r = build_unit_overlay({src}, kProtectivePredicate, os, {});
        REQUIRE(r.has_value());
        CHECK(r->non_units.empty());
        for (const auto* name : {"zz", "zz.a", "zz.b"})
            CHECK(r->find(name) != nullptr);
    }
}

TEST_CASE("enablement units: build_unit_overlay refuses malformed inputs - naming them",
          "[enablement][catalogue]") {
    struct Case {
        const char* what;
        std::vector<CommandCapability> rows;
        std::vector<UnitOsRow> os;
        std::vector<RequirementEdge> edges;
        ProtectivePredicate protective;
        std::string needle;
    };
    const auto ok_rows = std::vector<CommandCapability>{cap("zz", "a"), cap("zz", "b")};
    const std::vector<UnitOsRow> ok_os{{"zz", "a", kAllOs}, {"zz", "b", kAllOs}};
    auto pred = kProtectivePredicate;
    const std::vector<Case> cases{
        {"duplicate catalogue pair",
         {cap("zz", "a"), cap("zz", "a")},
         {{"zz", "a", kAllOs}},
         {},
         pred,
         "duplicate catalogue pair: zz.a"},
        {"duplicate os row for an existing pair",
         ok_rows,
         {{"zz", "a", kAllOs}, {"zz", "b", kAllOs}, {"zz", "a", kAllOs}},
         {},
         pred,
         "zz.a"},
        {"edge whose unit end is unknown", ok_rows, ok_os, {{"zz.nope", "zz.a"}}, pred, "zz.nope"},
        {"edge whose required end is unknown", ok_rows, ok_os, {{"zz.a", "zz.nope"}}, pred,
         "zz.nope"},
        {"null protective predicate", ok_rows, ok_os, {}, nullptr, "protective predicate required"},
        {"os row with mask 0",
         ok_rows,
         {{"zz", "a", 0}, {"zz", "b", kAllOs}},
         {},
         pred,
         "zz.a"},
        {"os row with mask 0 on a protective (non-unit) pair",
         ok_rows,
         {{"zz", "a", 0}, {"zz", "b", kAllOs}},
         {},
         &zz_is_protective,
         "zz.a"},
        {"a dotted plugin name would make the unit name ambiguous",
         {cap("z.z", "a")},
         {{"z.z", "a", kAllOs}},
         {},
         pred,
         "not a legal unit name: z.z.a"},
        {"a dotted action name would make the unit name ambiguous",
         {cap("zz", "a.b")},
         {{"zz", "a.b", kAllOs}},
         {},
         pred,
         "not a legal unit name: zz.a.b"},
        {"os row with bits above kAllOs",
         ok_rows,
         {{"zz", "a", kAllOs}, {"zz", "b", static_cast<std::uint8_t>(kWin | 0x80)}},
         {},
         pred,
         "zz.b"},
    };
    for (const auto& c : cases) {
        INFO(c.what);
        auto r = build_unit_overlay({std::span<const CommandCapability>{c.rows}}, c.protective,
                                    c.os, c.edges);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().find(c.needle) != std::string::npos);
    }
    // The table's base rows are valid: only the named defect fails each case.
    CHECK(build_unit_overlay({std::span<const CommandCapability>{ok_rows}}, pred, ok_os, {})
              .has_value());
}
