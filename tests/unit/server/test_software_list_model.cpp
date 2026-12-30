/**
 * test_software_list_model.cpp - pure coverage for software_list_model.hpp (SAM-17): the lookup
 * list parameters, the version-range resolution, the totals admission rule and its reads, the
 * status derivation, the row/CSV shaping and the components cursor and scoped page. No store, no
 * libpq, no clock, no network: every store read is a fake.
 */

#include <catch2/catch_test_macros.hpp>

#include "purl_compose.hpp"
#include "software_list_model.hpp"

#include "row_status_cases.hpp"

#include <algorithm>
#include <array>
#include <set>
#include <tuple>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace yuzu::server;
using namespace yuzu::server::software_list;
using yuzu::server::authz::VisibleSet;
namespace swc = yuzu::server::software_catalogue;

namespace {

Params params(std::initializer_list<std::pair<const std::string, std::string>> kv) {
    return Params(kv);
}

SoftwareFleetRow fleet_row(std::string name, std::string agent, std::int64_t id) {
    SoftwareFleetRow r;
    r.agent_id = std::move(agent);
    r.entry.name = std::move(name);
    r.entry.version = "1.2";
    r.entry.source = "installed_apps.list_inventory";
    r.install_id = id;
    return r;
}

SoftwareComponentRow comp_row(std::string name, std::string agent, std::string path_hash) {
    SoftwareComponentRow r;
    r.agent_id = std::move(agent);
    r.kind = "library";
    r.name = std::move(name);
    r.path_hash = std::move(path_hash);
    r.version = "3.0";
    return r;
}

} // namespace

TEST_CASE("parse_list_params: match defaults exact; prefix and contains are accepted",
          "[server][software_list_model]") {
    auto r = parse_list_params(params({{"name", "git"}}));
    REQUIRE(r);
    CHECK(r->base.query.match == NameMatch::kExact);
    r = parse_list_params(params({{"name", "git"}, {"match", "prefix"}}));
    REQUIRE(r);
    CHECK(r->base.query.match == NameMatch::kPrefix);
    r = parse_list_params(params({{"name", "git"}, {"match", "contains"}}));
    REQUIRE(r);
    CHECK(r->base.query.match == NameMatch::kContains);
    CHECK_FALSE(parse_list_params(params({{"name", "git"}, {"match", "regex"}})));
    // A non-exact match without a name has nothing to match.
    CHECK_FALSE(parse_list_params(params({{"match", "prefix"}})));
}

TEST_CASE("parse_list_params: a version range requires name with match=exact; a bare version does not",
          "[server][software_list_model]") {
    for (const char* key : {"version_min", "version_max"}) {
        CAPTURE(key);
        CHECK_FALSE(parse_list_params(params({{key, "1.0"}})));
        CHECK_FALSE(parse_list_params(params({{"name", "git"}, {"match", "prefix"}, {key, "1.0"}})));
        auto ok = parse_list_params(params({{"name", "git"}, {key, "1.0"}}));
        REQUIRE(ok);
    }
    // A bare exact `version` is the plain equality predicate it was before the range filters:
    // still accepted without a name (the route's pre-existing contract), with a non-exact match,
    // and as the present-empty bucket.
    auto bare = parse_list_params(params({{"version", "2.0"}}));
    REQUIRE(bare);
    REQUIRE(bare->base.query.version.has_value());
    CHECK(*bare->base.query.version == "2.0");
    CHECK(parse_list_params(params({{"name", "git"}, {"match", "prefix"}, {"version", "2.0"}})));
    auto empty = parse_list_params(params({{"version", ""}}));
    REQUIRE(empty);
    REQUIRE(empty->base.query.version.has_value());
    CHECK(empty->base.query.version->empty());
    // An exact version cannot be combined with a range.
    CHECK_FALSE(parse_list_params(params({{"name", "git"}, {"version", "1"}, {"version_min", "0"}})));
}

TEST_CASE("parse_list_params / parse_components_params: vers rules", "[server][software_list_model]") {
    const char* const kVers = "vers:generic/>=2.0|<2.17";
    // vers needs name with match=exact, on both routes.
    CHECK(parse_list_params(params({{"name", "git"}, {"vers", kVers}})));
    CHECK(parse_components_params(params({{"name", "libfoo"}, {"vers", kVers}})));
    const auto no_name = parse_list_params(params({{"vers", kVers}}));
    REQUIRE_FALSE(no_name);
    CHECK(no_name.error() == "vers requires name with match=exact");
    const auto prefix = parse_list_params(params({{"name", "git"}, {"match", "prefix"}, {"vers", kVers}}));
    REQUIRE_FALSE(prefix);
    CHECK(prefix.error() == "vers requires name with match=exact");
    const auto comp_no_name = parse_components_params(params({{"vers", kVers}}));
    REQUIRE_FALSE(comp_no_name);
    CHECK(comp_no_name.error() == "vers requires name with match=exact");
    // vers is the alternative to version / version_min / version_max, never an addition.
    for (const char* key : {"version", "version_min", "version_max"}) {
        CAPTURE(key);
        const auto both = parse_list_params(params({{"name", "git"}, {"vers", kVers}, {key, "1.0"}}));
        REQUIRE_FALSE(both);
        CHECK(both.error() == "vers cannot be combined with version, version_min or version_max");
        const auto comp =
            parse_components_params(params({{"name", "libfoo"}, {"vers", kVers}, {key, "1.0"}}));
        REQUIRE_FALSE(comp);
        CHECK(comp.error() == "vers cannot be combined with version, version_min or version_max");
    }
    // The parser's own refusals surface as the 400 message and never echo the input.
    const auto deb = parse_list_params(params({{"name", "git"}, {"vers", "vers:deb/>=1.0"}}));
    REQUIRE_FALSE(deb);
    CHECK(deb.error() == "vers scheme deb is not supported yet");
    const auto unknown = parse_list_params(params({{"name", "git"}, {"vers", "vers:nope/>=1.0"}}));
    REQUIRE_FALSE(unknown);
    CHECK(unknown.error() == "unknown vers scheme");
    CHECK(unknown.error().find("nope") == std::string::npos);
    const auto dup = parse_list_params(params({{"name", "git"}, {"vers", "vers:generic/1.0|1.0.0"}}));
    REQUIRE_FALSE(dup);
    CHECK(dup.error() == "vers constraints are not a valid interval list");
    CHECK_FALSE(parse_list_params(params({{"name", "git"}, {"vers", "not-a-range"}})));
    // present-empty vers is no vers at all.
    const auto empty = parse_list_params(params({{"name", "git"}, {"vers", ""}}));
    REQUIRE(empty);
    CHECK_FALSE(empty->has_range());
    // The range is engaged by either spelling and by neither when absent.
    CHECK_FALSE(parse_list_params(params({{"name", "git"}}))->has_range());
    CHECK(parse_list_params(params({{"name", "git"}, {"version_max", "1"}}))->has_range());
    const auto ok = parse_components_params(params({{"name", "libfoo"}, {"vers", kVers}}));
    REQUIRE(ok);
    CHECK(ok->has_range());
    CHECK(ok->vers == kVers);
}

TEST_CASE("parse_list_params: purl must start pkg:, is bounded, and is exact-matched",
          "[server][software_list_model]") {
    const auto none = parse_list_params(params({{"name", "git"}}));
    REQUIRE(none);
    CHECK(none->base.query.purl.empty());
    const auto ok = parse_list_params(params({{"purl", "pkg:deb/debian/git@2.39?arch=amd64"}}));
    REQUIRE(ok);
    CHECK(ok->base.query.purl == "pkg:deb/debian/git@2.39?arch=amd64"); // no name needed
    CHECK(parse_list_params(params({{"purl", ""}}))->base.query.purl.empty());
    for (const char* bad : {"deb/debian/git", "PKG:deb/x", "http://x", " pkg:deb/x"}) {
        CAPTURE(bad);
        const auto r = parse_list_params(params({{"purl", bad}}));
        REQUIRE_FALSE(r);
        CHECK(r.error() == "invalid purl (expected pkg:...)");
    }
    // The bound is the stored-purl cap: exactly kMaxPurlBytes is accepted, one more is refused.
    const std::string prefix = "pkg:deb/";
    CHECK(parse_list_params(
        params({{"purl", prefix + std::string(yuzu::server::kMaxPurlBytes - prefix.size(), 'a')}})));
    const auto over = parse_list_params(
        params({{"purl", prefix + std::string(yuzu::server::kMaxPurlBytes - prefix.size() + 1, 'a')}}));
    REQUIRE_FALSE(over);
    CHECK(over.error() == "parameter too long");
    CHECK_FALSE(parse_list_params(params({{"purl", std::string("pkg:deb/a\0b", 11)}})));
}

TEST_CASE("parse_list_params: status is a closed set and the defaults add no filter",
          "[server][software_list_model]") {
    auto none = parse_list_params(params({{"name", "git"}}));
    REQUIRE(none);
    CHECK(none->base.query.status.empty()); // never defaulted
    for (const char* s : {"current", "unconfirmed", "disabled"})
        CHECK(parse_list_params(params({{"status", s}})));
    CHECK_FALSE(parse_list_params(params({{"status", "stale"}})));
}

TEST_CASE("parse_list_params / parse_components_params: a repeated key keeps the FIRST value",
          "[server][software_list_model]") {
    // The raw routes' legacy rule (model_detail::first_param), documented in rest-api.md for
    // both routes: never the last value, never a 400. A multimap keeps equal keys in insertion
    // order, so the first pair below is the first value.
    const auto list = parse_list_params(params({{"name", "git"},
                                                {"name", "vim"},
                                                {"match", "prefix"},
                                                {"match", "contains"},
                                                {"status", "current"},
                                                {"status", "disabled"}}));
    REQUIRE(list);
    CHECK(list->base.query.name == "git");
    CHECK(list->base.query.match == NameMatch::kPrefix);
    CHECK(list->base.query.status == "current");
    const auto comp = parse_components_params(params({{"name", "libfoo"},
                                                      {"name", "libbar"},
                                                      {"kind", "jar"},
                                                      {"kind", "dll"},
                                                      {"version", "1"},
                                                      {"version", "2"}}));
    REQUIRE(comp);
    CHECK(comp->query.name == "libfoo");
    CHECK(comp->query.kind == "jar");
    REQUIRE(comp->query.versions.has_value());
    CHECK(*comp->query.versions == std::vector<std::string>{"1"});
}

TEST_CASE("resolve_version_range: inclusive bounds under the catalogue comparator",
          "[server][software_list_model]") {
    const std::vector<std::string> versions{"1.9", "1.10", "2.0-rc1", "2.0", "", "1.0"};
    auto r = resolve_version_range(versions, vers::from_bounds("1.9", "2.0-rc1"));
    REQUIRE(r);
    std::ranges::sort(*r);
    // 1.9 < 1.10 numerically, and 2.0-rc1 < 2.0; both bounds are inclusive; '' never matches.
    CHECK(*r == std::vector<std::string>{"1.10", "1.9", "2.0-rc1"});
    r = resolve_version_range(versions, vers::from_bounds("2.0", ""));
    REQUIRE(r);
    CHECK(*r == std::vector<std::string>{"2.0"});
    r = resolve_version_range(versions, vers::from_bounds("", "1.0"));
    REQUIRE(r);
    CHECK(*r == std::vector<std::string>{"1.0"});
    r = resolve_version_range(versions, vers::from_bounds("5", "6")); // nothing inside: an empty set
    REQUIRE(r);
    CHECK(r->empty());
    // min above max is the empty set, as it always was (the range is built, never re-sorted).
    r = resolve_version_range(versions, vers::from_bounds("2.0", "1.0"));
    REQUIRE(r);
    CHECK(r->empty());
}

TEST_CASE("version_min/version_max and the equivalent vers: range resolve to the same set",
          "[server][software_list_model]") {
    const std::vector<std::string> versions{"1.9", "1.10", "2.0-rc1", "2.0", "", "1.0", "3.1"};
    struct Case {
        const char* min;
        const char* max;
        const char* vers;
    };
    for (const Case& c : {Case{"1.9", "2.0-rc1", "vers:generic/>=1.9|<=2.0-rc1"},
                          Case{"2.0", "", "vers:generic/>=2.0"},
                          Case{"", "1.0", "vers:generic/<=1.0"},
                          Case{"5", "6", "vers:generic/>=5|<=6"}}) {
        CAPTURE(c.min, c.max, c.vers);
        std::vector<std::pair<std::string, std::string>> bounds;
        if (*c.min)
            bounds.emplace_back("version_min", c.min);
        if (*c.max)
            bounds.emplace_back("version_max", c.max);
        Params bp = params({{"name", "git"}});
        for (const auto& [k, v] : bounds)
            bp.emplace(k, v);
        const auto by_bounds = parse_list_params(bp);
        const auto by_vers = parse_list_params(params({{"name", "git"}, {"vers", c.vers}}));
        REQUIRE(by_bounds);
        REQUIRE(by_vers);
        REQUIRE(by_bounds->has_range());
        REQUIRE(by_vers->has_range());
        auto a = resolve_version_range(versions, *by_bounds->range);
        auto b = resolve_version_range(versions, *by_vers->range);
        REQUIRE(a);
        REQUIRE(b);
        std::ranges::sort(*a);
        std::ranges::sort(*b);
        CHECK(*a == *b);
    }
    // A vers range with several intervals, and != punching a hole.
    auto multi = parse_list_params(params({{"name", "git"}, {"vers", "vers:generic/<1.9|>=2.0|<3.0"}}));
    REQUIRE(multi);
    auto set = resolve_version_range(versions, *multi->range);
    REQUIRE(set);
    std::ranges::sort(*set);
    CHECK(*set == std::vector<std::string>{"1.0", "2.0"});
    auto hole = parse_list_params(params({{"name", "git"}, {"vers", "vers:generic/>=1.0|<3.0|!=2.0"}}));
    REQUIRE(hole);
    set = resolve_version_range(versions, *hole->range);
    REQUIRE(set);
    std::ranges::sort(*set);
    CHECK(*set == std::vector<std::string>{"1.0", "1.10", "1.9", "2.0-rc1"});
    // `*` matches every non-empty version; the empty version never matches.
    auto all = parse_list_params(params({{"name", "git"}, {"vers", "vers:generic/*"}}));
    REQUIRE(all);
    set = resolve_version_range(versions, *all->range);
    REQUIRE(set);
    CHECK(set->size() == 6);
    // A `!=`-only range is "every other version that has one": the empty version is outside it too
    // (an unknown version is not asserted to differ from 2.0), so it is only reachable by version=.
    auto other = parse_list_params(params({{"name", "git"}, {"vers", "vers:generic/!=2.0"}}));
    REQUIRE(other);
    set = resolve_version_range(versions, *other->range);
    REQUIRE(set);
    std::ranges::sort(*set);
    CHECK(*set == std::vector<std::string>{"1.0", "1.10", "1.9", "2.0-rc1", "3.1"});
    CHECK(std::ranges::find(*set, std::string()) == set->end());
}

TEST_CASE("resolve_version_range: a read that filled the cap is refused, wording neutral",
          "[server][software_list_model]") {
    std::vector<std::string> many;
    for (int i = 0; i < kCatalogRowCap; ++i)
        many.push_back(std::to_string(i));
    const auto r = resolve_version_range(many, vers::from_bounds("1", "2"));
    REQUIRE_FALSE(r);
    CHECK(r.error() == kRangeNotResolvable);
    CHECK(r.error().find("2000") == std::string::npos); // names no count and no title
    many.pop_back();
    CHECK(resolve_version_range(many, vers::from_bounds("1", "2")));
}

TEST_CASE("totals_decision: scoped admission never serves; global admission serves an exact name",
          "[server][software_list_model][security]") {
    SoftwareFleetQuery exact;
    exact.name = "git";
    // AdmitScoped: omit(scope) for every filter set.
    CHECK(totals_decision(false, exact).omitted == "scope");
    CHECK_FALSE(totals_decision(false, exact).serve);
    SoftwareFleetQuery with_agent = exact;
    with_agent.agent_id = "a";
    CHECK(totals_decision(false, with_agent).omitted == "scope");
    CHECK(totals_decision(false, SoftwareFleetQuery{}).omitted == "scope");

    // AdmitAll + exact name (+ one version filter) serves.
    CHECK(totals_decision(true, exact).serve);
    SoftwareFleetQuery one_version = exact;
    one_version.version = "1.0";
    CHECK(totals_decision(true, one_version).serve);
    SoftwareFleetQuery range = exact;
    range.versions = std::vector<std::string>{"1.0", "1.1"};
    CHECK(totals_decision(true, range).serve);

    // AdmitAll but not a plain exact-name lookup: omit(filters).
    SoftwareFleetQuery bad;
    bad.name = "git";
    bad.agent_id = "a";
    CHECK(totals_decision(true, bad).omitted == "filters");
    bad = exact;
    bad.q = "x";
    CHECK(totals_decision(true, bad).omitted == "filters");
    bad = exact;
    bad.status = "current";
    CHECK(totals_decision(true, bad).omitted == "filters");
    bad = exact;
    bad.ecosystem = "deb";
    CHECK(totals_decision(true, bad).omitted == "filters");
    bad = exact;
    bad.source = "x.y";
    CHECK(totals_decision(true, bad).omitted == "filters");
    bad = exact;
    bad.match = NameMatch::kPrefix;
    CHECK(totals_decision(true, bad).omitted == "filters");
    bad = exact;
    bad.match = NameMatch::kContains;
    CHECK(totals_decision(true, bad).omitted == "filters");
    CHECK(totals_decision(true, SoftwareFleetQuery{}).omitted == "filters"); // no name at all
    // A bare `version` (accepted without a name) is a filter on the whole fleet: never a total.
    bad = SoftwareFleetQuery{};
    bad.version = "2.0";
    CHECK(totals_decision(true, bad).omitted == "filters");

    // Components: kind is permitted.
    SoftwareComponentQuery c;
    c.name = "libfoo";
    c.kind = "library";
    CHECK(totals_decision(true, c).serve);
    CHECK(totals_decision(false, c).omitted == "scope");
    c.match = NameMatch::kPrefix;
    CHECK(totals_decision(true, c).omitted == "filters");
    c.match = NameMatch::kExact;
    c.status = "current";
    CHECK(totals_decision(true, c).omitted == "filters");
}

TEST_CASE("totals_decision: a purl filter turns the totals off", "[server][software_list_model]") {
    SoftwareFleetQuery q;
    q.name = "git";
    CHECK(totals_decision(true, q).serve);
    q.purl = "pkg:deb/debian/git@2.39";
    const auto d = totals_decision(true, q);
    CHECK_FALSE(d.serve);
    CHECK(d.omitted == "filters");
}

TEST_CASE("derive_status truth table", "[server][software_list_model]") {
    CHECK(derive_status("full", true, false) == "current");
    CHECK(derive_status("delta", true, false) == "current");
    CHECK(derive_status("constrained", true, false) == "unconfirmed");
    CHECK(derive_status("timeout", true, false) == "unconfirmed");
    CHECK(derive_status("not_collected", true, false) == "unconfirmed");
    CHECK(derive_status("oversize", true, false) == "unconfirmed");
    CHECK(derive_status("disabled", false, false) == "disabled");
    CHECK(derive_status("disabled", true, false) == "disabled");
    CHECK(derive_status("full", false, false) == "disabled");  // a switched-off facet wins
    CHECK(derive_status("", true, false) == "unconfirmed");    // no state row
}

TEST_CASE("derive_component_status equals derive_status except a partial token on `current`",
          "[server][software_list_model]") {
    const std::vector<std::string_view> statuses{"full",      "delta",    "constrained", "timeout",
                                                 "oversize",  "not_collected", "disabled", ""};
    // `=part` and `cut=` mark a partial walk; `=off`, `=na`, `lim=1` and the first-cycle hold's
    // `awaiting_settings` do not.
    const std::vector<std::pair<std::string_view, bool>> tokens{
        {"", false},          {"native=part", true},        {"java=part,lim=1", true},
        {"cut=rows", true},   {"native=off,cut=bytes", true}, {"native=off", false},
        {"python=na,node=na", false}, {"lim=1", false},     {"awaiting_settings", false}};
    for (const auto st : statuses)
        for (const bool enabled : {true, false})
            for (const auto& [token, partial] : tokens) {
                CAPTURE(st, enabled, token);
                const auto base = derive_status(st, enabled, false);
                const auto got = derive_component_status(st, enabled, token, false);
                if (base == "current" && partial)
                    CHECK(got == "unconfirmed");
                else
                    CHECK(got == base);
            }
    // The first-cycle hold: not_collected + awaiting_settings reads unconfirmed.
    CHECK(derive_component_status("not_collected", true, "awaiting_settings", false) ==
          "unconfirmed");
}

TEST_CASE("the shared row-status table holds through derive_status and derive_component_status",
          "[server][software_list_model]") {
    for (const auto& c : yuzu::test::kRowStatusCases) {
        CAPTURE(c.facet, c.status, c.enabled, c.token, c.silent_s.value_or(-1));
        const bool stale = !c.silent_s || *c.silent_s > kRowUnconfirmedAfterS;
        const auto got = c.facet == "components"
                             ? derive_component_status(c.status, c.enabled, c.token, stale)
                             : derive_status(c.status, c.enabled, stale);
        CHECK(got == c.expected);
    }
}

TEST_CASE("a row from a silent device reads unconfirmed through every row emitter",
          "[server][software_list_model]") {
    auto r = fleet_row("git", "a1", 7);
    r.facet_status = "full";
    r.device_stale = true;
    CHECK(list_row_json(r, {})["status"] == "unconfirmed");
    CHECK(list_row_cells(r, {})[16] == "unconfirmed"); // the CSV and XLSX status column
    auto c = comp_row("libfoo", "a1", "01");
    c.facet_status = "full";
    c.device_stale = true;
    CHECK(component_row_json(c, {})["status"] == "unconfirmed");
    CHECK(components_csv({c}, {}).find(",unconfirmed,") != std::string::npos);
}

TEST_CASE("list_row_json carries the lookup keys and leaves device_row_json untouched",
          "[server][software_list_model]") {
    auto r = fleet_row("git", "a1", 7);
    r.entry.install_type = "package_manager";
    r.entry.install_scope = "machine";
    r.entry.install_location = "/usr/bin";
    r.entry.instance_key = "abc";
    r.entry.package_id = "{PID-1}";
    r.facet_status = "full";
    r.last_confirmed_at = 0;
    DeviceFacts facts;
    facts.hostname["a1"] = "host-1";
    facts.last_seen["a1"] = 1700000000;

    const auto base = swc::device_row_json(r);
    const auto j = list_row_json(r, facts);
    for (const auto& [k, v] : base.items()) {
        CAPTURE(k);
        REQUIRE(j.contains(k));
        CHECK(j[k] == v); // every device_row_json key (incl. package_id) is carried byte for byte
    }
    CHECK(j.size() == base.size() + 9);
    CHECK(j["package_id"] == "{PID-1}");
    CHECK(j["hostname"] == "host-1");
    CHECK(j["last_seen"] == 1700000000);
    CHECK(j["status"] == "current");
    CHECK(j["last_confirmed_at"].is_null()); // 0 -> null
    CHECK(j["install_type"] == "package_manager");
    CHECK(j["install_scope"] == "machine");
    CHECK(j["install_location"] == "/usr/bin");
    CHECK(j["instance_key"] == "abc");
    CHECK(j["purl"].is_null()); // an empty purl is null, never ""
    r.entry.purl = "pkg:deb/debian/git@2.39";
    CHECK(list_row_json(r, facts)["purl"] == "pkg:deb/debian/git@2.39");
    r.entry.purl.clear();

    // An unknown device and a never-synced one are null, not blank or zero.
    const auto unknown = list_row_json(r, DeviceFacts{});
    CHECK(unknown["hostname"].is_null());
    CHECK(unknown["last_seen"].is_null());
    r.last_confirmed_at = 1700000500;
    CHECK(list_row_json(r, facts)["last_confirmed_at"] == 1700000500);
}

TEST_CASE("totals JSON: served shape, each omitted reason, building", "[server][software_list_model]") {
    TotalsOutcome t;
    t.status = TotalsStatus::kServed;
    t.totals = {5, 3, 1};
    t.as_of = 1700000000;
    nlohmann::json app = nlohmann::json::object();
    set_totals(app, t, false);
    CHECK(app["totals"] == nlohmann::json({{"installs", 5}, {"devices", 3}, {"as_of", 1700000000}}));
    CHECK_FALSE(app.contains("totals_omitted"));

    nlohmann::json comp = nlohmann::json::object();
    t.as_of.reset(); // computed live
    set_totals(comp, t, true);
    CHECK(comp["totals"] == nlohmann::json({{"instances", 5},
                                            {"devices", 3},
                                            {"devices_unconfirmed", 1},
                                            {"as_of", nullptr}}));

    for (const char* reason : {"scope", "filters", "building"}) {
        nlohmann::json o = nlohmann::json::object();
        set_totals_omitted(o, reason);
        CAPTURE(reason);
        CHECK(o["totals"].is_null());
        CHECK(o["totals_omitted"] == reason);
    }
}

namespace {
struct FakeTotals {
    std::int64_t refreshed_at{1700000000};
    bool ok{true};
    int moves_left{0}; ///< rollup refreshes that commit under the next rollup row reads
    // The rollup-served counts vary with the generation (one more install per refresh), so a
    // read that paired an older row with a newer as_of is visible as a wrong count.
    std::int64_t gen_offset() const { return (refreshed_at - 1700000000) / 100; }
    int title_reads{0};
    int set_reads{0};
    int comp_reads{0};
    std::vector<std::string> last_set;
    bool last_had_versions{false};
    TotalsReads reads() {
        TotalsReads io;
        io.catalog_meta = [this]() -> std::optional<CatalogRollupMeta> {
            if (!ok)
                return std::nullopt;
            CatalogRollupMeta m;
            m.refreshed_at = refreshed_at;
            return m;
        };
        io.component_meta = [this]() -> std::optional<ComponentRollupMeta> {
            if (!ok)
                return std::nullopt;
            return ComponentRollupMeta{refreshed_at};
        };
        io.title_totals = [this](std::string_view) -> std::optional<SoftwareTotals> {
            ++title_reads;
            move();
            if (!ok)
                return std::nullopt;
            return SoftwareTotals{10 + gen_offset(), 4, 0};
        };
        io.version_set_totals = [this](std::string_view,
                                       const std::vector<std::string>& v) -> std::optional<SoftwareTotals> {
            ++set_reads;
            last_set = v;
            if (!ok)
                return std::nullopt;
            return SoftwareTotals{7, 2, 0};
        };
        io.component_totals = [this](std::string_view, std::string_view,
                                     const std::optional<std::vector<std::string>>& v)
            -> std::optional<SoftwareTotals> {
            ++comp_reads;
            move();
            last_had_versions = v.has_value();
            if (!ok)
                return std::nullopt;
            return SoftwareTotals{9 + gen_offset(), 3, 2};
        };
        return io;
    }
    // A refresh committing between the epoch read and the row read: the row now belongs to the
    // next generation.
    void move() {
        if (moves_left > 0) {
            --moves_left;
            refreshed_at += 100;
        }
    }
};
} // namespace

TEST_CASE("read_application_totals: rollup row without a version filter, live set with one",
          "[server][software_list_model]") {
    FakeTotals f;
    SoftwareFleetQuery q;
    q.name = "git";
    auto t = read_application_totals(f.reads(), q);
    CHECK(t.status == TotalsStatus::kServed);
    CHECK(t.totals.installs == 10);
    CHECK(t.totals.devices == 4);
    REQUIRE(t.as_of.has_value());
    CHECK(*t.as_of == 1700000000);
    CHECK(f.set_reads == 0);

    // One exact version: a live aggregate over {version}.
    q.version = "1.0";
    t = read_application_totals(f.reads(), q);
    CHECK(t.status == TotalsStatus::kServed);
    CHECK(f.set_reads == 1);
    CHECK(f.last_set == std::vector<std::string>{"1.0"});
    CHECK_FALSE(t.as_of.has_value());

    // A resolved range: the whole set goes to ONE aggregate (never a sum of per-version counts).
    q.version.reset();
    q.versions = std::vector<std::string>{"1.0", "1.1", "1.2"};
    t = read_application_totals(f.reads(), q);
    CHECK(f.set_reads == 2);
    CHECK(f.last_set.size() == 3);
    CHECK(t.totals.devices == 2);
}

TEST_CASE("read_application_totals: building before the first refresh; a failed read is degraded",
          "[server][software_list_model]") {
    FakeTotals f;
    f.refreshed_at = 0;
    SoftwareFleetQuery q;
    q.name = "git";
    auto t = read_application_totals(f.reads(), q);
    CHECK(t.status == TotalsStatus::kBuilding);
    CHECK(f.title_reads == 0); // nothing read from a never-built rollup

    f.refreshed_at = 1;
    f.ok = false;
    CHECK(read_application_totals(f.reads(), q).status == TotalsStatus::kDegraded);
    q.version = "1";
    CHECK(read_application_totals(f.reads(), q).status == TotalsStatus::kDegraded);
}

TEST_CASE("rollup totals: a refresh under the row read is re-read against the new epoch once; a "
          "second move is degraded",
          "[server][software_list_model]") {
    FakeTotals f;
    SoftwareFleetQuery q;
    q.name = "git";
    f.moves_left = 1;
    auto t = read_application_totals(f.reads(), q);
    CHECK(t.status == TotalsStatus::kServed);
    REQUIRE(t.as_of.has_value());
    CHECK(*t.as_of == 1700000100); // the epoch the served counts belong to, never the first one
    CHECK(t.totals.installs == 11);  // the NEW generation's count, not the first read's 10
    CHECK(f.title_reads == 2);

    f.moves_left = 2;
    f.title_reads = 0;
    t = read_application_totals(f.reads(), q);
    CHECK(t.status == TotalsStatus::kDegraded);
    CHECK_FALSE(t.as_of.has_value());
    CHECK(f.title_reads == 2); // one retry, never a third

    SoftwareComponentQuery c;
    c.name = "libfoo";
    c.kind = "library";
    f.moves_left = 1;
    t = read_component_totals(f.reads(), c);
    CHECK(t.status == TotalsStatus::kServed);
    REQUIRE(t.as_of.has_value());
    CHECK(*t.as_of == f.refreshed_at);
    CHECK(t.totals.installs == 9 + f.gen_offset()); // the row of the generation as_of names
    CHECK(f.comp_reads == 2);

    f.moves_left = 2;
    f.comp_reads = 0;
    t = read_component_totals(f.reads(), c);
    CHECK(t.status == TotalsStatus::kDegraded);
    CHECK(f.comp_reads == 2);
}

TEST_CASE("read_component_totals: kind without a version filter uses the rollup; else live",
          "[server][software_list_model]") {
    FakeTotals f;
    SoftwareComponentQuery q;
    q.name = "libfoo";
    q.kind = "library";
    auto t = read_component_totals(f.reads(), q);
    CHECK(t.status == TotalsStatus::kServed);
    CHECK(t.totals.devices_unconfirmed == 2);
    REQUIRE(t.as_of.has_value());
    CHECK_FALSE(f.last_had_versions);

    q.versions = std::vector<std::string>{"3.0"};
    t = read_component_totals(f.reads(), q);
    CHECK(f.last_had_versions);
    CHECK_FALSE(t.as_of.has_value());

    q.versions.reset();
    q.kind.clear(); // no kind: live, distinct devices do not add across kinds
    t = read_component_totals(f.reads(), q);
    CHECK_FALSE(t.as_of.has_value());

    f.refreshed_at = 0;
    q.kind = "library";
    CHECK(read_component_totals(f.reads(), q).status == TotalsStatus::kBuilding);
    f.ok = false;
    f.refreshed_at = 5;
    CHECK(read_component_totals(f.reads(), q).status == TotalsStatus::kDegraded);
}

TEST_CASE("components cursor: round trip; another filter set and a devices cursor are refused",
          "[server][software_list_model]") {
    auto rq = parse_components_params(params({{"name", "libfoo"}}));
    REQUIRE(rq);
    const std::string fp = components_fingerprint(*rq);
    const SoftwareComponentCursor at{"libfoo", "agent-1", "library", "deadbeef"};
    const auto tok = encode_components_cursor(at, 3, fp);
    const auto back = decode_components_cursor(tok, fp);
    REQUIRE(back);
    CHECK(back->first.name == "libfoo");
    CHECK(back->first.agent_id == "agent-1");
    CHECK(back->first.kind == "library");
    CHECK(back->first.path_hash == "deadbeef");
    CHECK(back->second == 3);

    auto other = parse_components_params(params({{"name", "libbar"}}));
    REQUIRE(other);
    const auto mismatch = decode_components_cursor(tok, components_fingerprint(*other));
    REQUIRE_FALSE(mismatch);
    CHECK(mismatch.error() == swc::CursorError::kFilterMismatch);

    // d1:/d2: and garbage are malformed, never a mismatch.
    for (const char* bad : {"d2:0123456789abcdef:AAAA", "c1:0123456789abcdef:AAAA", "c2:zz:AAAA", ""}) {
        CAPTURE(bad);
        const auto e = decode_components_cursor(bad, fp);
        REQUIRE_FALSE(e);
        CHECK(e.error() == swc::CursorError::kMalformed);
    }
}

TEST_CASE("devices_fingerprint: a default-filter request keeps its pre-SAM-17 value (in-flight cursors stay valid)",
          "[server][software_list_model]") {
    // Golden values computed independently from the pre-change algorithm (FNV-1a over '0' then
    // the seven length-prefixed fields agent_id, name, version, q, kind, ecosystem, source).
    CHECK(swc::devices_fingerprint(SoftwareFleetQuery{}) == "23d08d803d5d56c2");
    SoftwareFleetQuery named;
    named.name = "git";
    CHECK(swc::devices_fingerprint(named) == "5b6c14bc7e221013");
    // Only a non-default new filter moves it.
    SoftwareFleetQuery prefix = named;
    prefix.match = NameMatch::kPrefix;
    CHECK(swc::devices_fingerprint(prefix) != swc::devices_fingerprint(named));
    SoftwareFleetQuery status = named;
    status.status = "current";
    CHECK(swc::devices_fingerprint(status) != swc::devices_fingerprint(named));
}

TEST_CASE("list_fingerprint: a default request keeps the pre-SAM-17 fingerprint; the new filters bind",
          "[server][software_list_model]") {
    auto plain = parse_list_params(params({{"name", "git"}}));
    REQUIRE(plain);
    CHECK(list_fingerprint(*plain) == swc::devices_fingerprint(plain->base.query));

    auto prefix = parse_list_params(params({{"name", "git"}, {"match", "prefix"}}));
    auto status = parse_list_params(params({{"name", "git"}, {"status", "current"}}));
    auto range = parse_list_params(params({{"name", "git"}, {"version_min", "1.0"}}));
    REQUIRE(prefix);
    REQUIRE(status);
    REQUIRE(range);
    const std::unordered_set<std::string> fps{list_fingerprint(*plain), list_fingerprint(*prefix),
                                              list_fingerprint(*status), list_fingerprint(*range)};
    CHECK(fps.size() == 4);
    // The resolved version set is derived data and does not enter the fingerprint.
    auto with_set = *range;
    with_set.base.query.versions = std::vector<std::string>{"1.0", "1.1"};
    CHECK(list_fingerprint(with_set) == list_fingerprint(*range));
}

namespace {
struct FakeComponents {
    std::vector<SoftwareComponentRow> rows;
    int reads{0};
    SoftwareComponentQuery seen;
    ComponentsReader reader() {
        return [this](const SoftwareComponentQuery& q) -> std::optional<std::vector<SoftwareComponentRow>> {
            ++reads;
            seen = q;
            std::vector<SoftwareComponentRow> out;
            std::int64_t to_skip = q.skip;
            for (const auto& r : rows) {
                if (q.after && !(std::tie(r.name, r.agent_id, r.kind, r.path_hash) >
                                 std::tie(q.after->name, q.after->agent_id, q.after->kind,
                                          q.after->path_hash)))
                    continue;
                if (to_skip > 0) {
                    --to_skip;
                    continue;
                }
                if (static_cast<int>(out.size()) == q.limit)
                    break;
                out.push_back(r);
            }
            return out;
        };
    }
};

VisibleSet wide_scope(std::string in_scope_id) {
    std::unordered_set<std::string> big{std::move(in_scope_id)};
    for (std::size_t i = 0; i <= swc::kScopePushdownMaxIds; ++i)
        big.insert("agent-" + std::to_string(i));
    return VisibleSet{std::move(big)};
}
} // namespace

TEST_CASE("read_components_page: push-down, wide path counts distinct dropped devices, cursor is clean",
          "[server][software_list_model][security]") {
    FakeComponents f;
    f.rows = {comp_row("libfoo", "a", "01"), comp_row("libfoo", "b", "02"),
              comp_row("libfoo", "b", "03"), comp_row("libfoo", "c", "04")};
    auto rq = parse_components_params(params({{"name", "libfoo"}, {"limit", "3"}}));
    REQUIRE(rq);

    SECTION("a bounded scope is pushed into the query") {
        VisibleSet v = std::unordered_set<std::string>{"a", "c"};
        auto page = read_components_page(f.reader(), *rq, v);
        REQUIRE(page);
        REQUIRE(f.seen.agent_ids.has_value());
        CHECK(f.seen.agent_ids->size() == 2);
        CHECK(page->devices_omitted == 0);
    }
    SECTION("engaged-empty is deny-all in the query") {
        auto page = read_components_page(f.reader(), *rq, authz::deny_all());
        REQUIRE(page);
        REQUIRE(f.seen.agent_ids.has_value());
        CHECK(f.seen.agent_ids->empty());
    }
    SECTION("wide path: out-of-scope devices are dropped, counted once, and absent from the cursor") {
        // Page size 1 forces a cursor; the only in-scope device is "a".
        auto small = parse_components_params(params({{"name", "libfoo"}, {"limit", "1"}}));
        REQUIRE(small);
        auto page = read_components_page(f.reader(), *small, wide_scope("a"));
        REQUIRE(page);
        REQUIRE(page->rows.size() == 1);
        CHECK(page->rows[0].agent_id == "a");
        REQUIRE_FALSE(page->next_cursor.empty());
        // The cursor decodes to the last IN-SCOPE row served, never a dropped row's key.
        const auto cur = decode_components_cursor(page->next_cursor, components_fingerprint(*small));
        REQUIRE(cur);
        CHECK(cur->first.agent_id == "a");
        CHECK(cur->first.path_hash == "01");
    }
    SECTION("a scoped-out agent_id is reported as a denied target") {
        auto named = parse_components_params(params({{"name", "libfoo"}, {"agent_id", "zzz"}}));
        REQUIRE(named);
        VisibleSet v = std::unordered_set<std::string>{"a"};
        auto page = read_components_page(f.reader(), *named, v);
        REQUIRE(page);
        CHECK(page->target_denied);
        CHECK(swc::denied_detail(*page) == "scope: agent_id outside the caller's scope");
    }
}

TEST_CASE("CSV: 24-column list header; quoting; the components header", "[server][software_list_model]") {
    // The first 14 columns are the installs header minus its trailing package_id, byte for byte.
    const auto installs = swc::kInstallsCsvHeader;
    const auto installs_head = installs.substr(0, installs.rfind(','));
    CHECK(kListCsvHeader.starts_with(std::string(installs_head) + ","));
    CHECK(installs.ends_with(",package_id"));
    CHECK(kListCsvColumns == 24);
    CHECK(kListCsvHeader.ends_with(",instance_key,purl,package_id"));

    auto r = fleet_row("a,b\nc", "a1", 1); // comma and newline in a cell
    r.entry.purl = "pkg:deb/debian/git@2.39";
    r.entry.package_id = "{PID}";
    DeviceFacts facts;
    const auto csv = list_csv({r}, facts);
    CHECK(csv.starts_with(std::string(kListCsvHeader) + "\n"));
    CHECK(csv.find("\"a,b\nc\"") != std::string::npos);
    // Data row: the quoted newline stays inside one record; 24 cells are written, package_id last.
    const auto body = csv.substr(kListCsvHeader.size() + 1);
    std::size_t commas = 0;
    bool quoted = false;
    for (char c : body) {
        if (c == '"')
            quoted = !quoted;
        else if (c == ',' && !quoted)
            ++commas;
    }
    CHECK(commas == kListCsvColumns - 1);
    CHECK(body.ends_with(",pkg:deb/debian/git@2.39,{PID}\n"));
    // A row with neither ends in two empty cells, not missing ones.
    r.entry.purl.clear();
    r.entry.package_id.clear();
    CHECK(list_csv({r}, facts).ends_with(",,\n"));

    const auto ccsv = components_csv({comp_row("libfoo", "a1", "01")}, facts);
    CHECK(ccsv.starts_with(std::string(kComponentsCsvHeader) + "\n"));

    // A partial walk reads `unconfirmed` in the CSV too; the same row with an empty token is current.
    auto cr = comp_row("libfoo", "a1", "01");
    cr.facet_status = "full";
    CHECK(components_csv({cr}, facts).find(",current,") != std::string::npos);
    cr.facet_token = "native=part";
    const auto partial_csv = components_csv({cr}, facts);
    CHECK(partial_csv.find(",unconfirmed,") != std::string::npos);
    CHECK(partial_csv.find(",current,") == std::string::npos);
}

TEST_CASE("list_row_cells: the one column projection, equal to the CSV row after unescaping",
          "[server][software_list_model]") {
    auto r = fleet_row("My \"App\", Pro\nEdition", "a1", 7);
    r.entry.version = "2.5";
    r.entry.publisher = "Acme, Inc";
    r.entry.install_date = "20260101";
    r.entry.kind = "app";
    r.entry.ecosystem = "deb";
    r.entry.epoch = "1";
    r.entry.release = "3";
    r.entry.arch = "x86_64";
    r.entry.signature_status = "signed";
    r.entry.distro_id = "debian";
    r.entry.distro_version = "12";
    r.entry.install_type = "msi";
    r.entry.install_scope = "machine";
    r.entry.install_location = "C:\\Program Files\\App";
    r.entry.instance_key = "inst-1";
    r.entry.purl = "pkg:deb/debian/app@2.5";
    r.entry.package_id = "{PID-2}";
    r.last_confirmed_at = 1'700'000'000;
    DeviceFacts facts;
    facts.hostname["a1"] = "host-one";
    facts.last_seen["a1"] = 1'699'000'000;

    const auto cells = list_row_cells(r, facts);
    STATIC_REQUIRE(std::tuple_size_v<std::remove_cvref_t<decltype(cells)>> == kListCsvColumns);
    // Positions follow kListCsvHeader.
    CHECK(cells[0] == "a1");
    CHECK(cells[1] == "My \"App\", Pro\nEdition");
    CHECK(cells[2] == "2.5");
    CHECK(cells[3] == "Acme, Inc");
    CHECK(cells[14] == "host-one");
    CHECK(cells[15] == "1699000000");
    CHECK(cells[17] == "1700000000");
    CHECK(cells[22] == "pkg:deb/debian/app@2.5");
    CHECK(cells[23] == "{PID-2}");
    CHECK(list_row_cells(fleet_row("n", "unknown-agent", 1), DeviceFacts{})[14].empty());

    // Read the CSV row back (RFC 4180) and compare cell for cell.
    const auto csv = list_csv({r}, facts);
    const auto body = csv.substr(kListCsvHeader.size() + 1);
    std::vector<std::string> back;
    std::string cell;
    bool quoted = false;
    for (std::size_t i = 0; i < body.size(); ++i) {
        const char c = body[i];
        if (quoted) {
            if (c == '"' && i + 1 < body.size() && body[i + 1] == '"') {
                cell += '"';
                ++i;
            } else if (c == '"') {
                quoted = false;
            } else {
                cell += c;
            }
        } else if (c == '"') {
            quoted = true;
        } else if (c == ',') {
            back.push_back(cell);
            cell.clear();
        } else if (c == '\n') {
            back.push_back(cell);
            cell.clear();
        } else {
            cell += c;
        }
    }
    REQUIRE(back.size() == kListCsvColumns);
    for (std::size_t i = 0; i < kListCsvColumns; ++i) {
        CAPTURE(i);
        CHECK(back[i] == cells[i]);
    }
}

TEST_CASE("CSV: every agent- or device-influenced cell of both exports is formula-neutralised (CWE-1236)",
          "[server][software_list_model][security]") {
    // A cell starting with = + - @ TAB or CR is a spreadsheet formula trigger; both serialisers
    // route every cell through csv_escape, which prefixes it with an apostrophe. A regression to
    // the quote-only csv_quote keeps every other CSV test green; these pins fail.
    auto r = fleet_row("=cmd|' /C calc'!A0", "a1", 1);
    r.entry.install_location = "+1+1";
    r.entry.publisher = "-2";
    r.entry.package_id = "@pid";
    DeviceFacts facts;
    facts.hostname["a1"] = "@SUM(1)";
    const auto csv = list_csv({r}, facts);
    for (const char* hostile : {"'=cmd|' /C calc'!A0", "'+1+1", "'-2", "'@SUM(1)", "'@pid"}) {
        CAPTURE(hostile);
        CHECK(csv.find(hostile) != std::string::npos);
    }
    CHECK(csv.find(",=cmd") == std::string::npos);
    CHECK(csv.find("\"=cmd") == std::string::npos);

    auto c = comp_row("libfoo", "a1", "01");
    c.path = "-1";
    c.anchor_app = "\tapp";
    c.version = "@2";
    const auto ccsv = components_csv({c}, facts);
    for (const char* hostile : {"'-1", "'\tapp", "'@2", "'@SUM(1)"}) {
        CAPTURE(hostile);
        CHECK(ccsv.find(hostile) != std::string::npos);
    }
    CHECK(ccsv.find(",-1,") == std::string::npos);
}

TEST_CASE("fingerprints: each filter alone moves the components and list fingerprints (a cursor never "
          "crosses filter sets)",
          "[server][software_list_model]") {
    const auto base = parse_components_params(params({{"name", "libfoo"}}));
    REQUIRE(base);
    std::set<std::string> seen{components_fingerprint(*base)};
    const std::vector<std::pair<std::string, std::string>> singles{
        {"kind", "jar"},        {"match", "prefix"},   {"match", "contains"}, {"version", "1.0"},
        {"version_min", "1.0"}, {"version_max", "2.0"}, {"agent_id", "a1"},    {"q", "lib"},
        {"status", "current"}};
    for (const auto& [k, v] : singles) {
        CAPTURE(k, v);
        const auto rq = parse_components_params(params({{"name", "libfoo"}, {k, v}}));
        REQUIRE(rq);
        CHECK(seen.insert(components_fingerprint(*rq)).second); // distinct from every other
    }
    CHECK(seen.size() == singles.size() + 1);

    const auto lbase = parse_list_params(params({{"name", "git"}}));
    REQUIRE(lbase);
    std::set<std::string> lseen{list_fingerprint(*lbase)};
    for (const auto& [k, v] : std::vector<std::pair<std::string, std::string>>{
             {"match", "prefix"}, {"match", "contains"}, {"status", "disabled"},
             {"version_min", "1.0"}, {"version_max", "1.0"}, {"version", "1.0"}}) {
        CAPTURE(k, v);
        const auto rq = parse_list_params(params({{"name", "git"}, {k, v}}));
        REQUIRE(rq);
        CHECK(lseen.insert(list_fingerprint(*rq)).second);
    }
    CHECK(lseen.size() == 7);

    // vers and purl bind too, and the two spellings of a range are distinct inputs.
    for (const auto& extra : std::vector<std::pair<std::string, std::string>>{
             {"vers", "vers:generic/>=1.0"}, {"vers", "vers:generic/>=1.0|<2.0"},
             {"purl", "pkg:deb/debian/git@1"}, {"purl", "pkg:deb/debian/git@2"}}) {
        CAPTURE(extra.first, extra.second);
        const auto rq = parse_list_params(params({{"name", "git"}, {extra.first, extra.second}}));
        REQUIRE(rq);
        CHECK(lseen.insert(list_fingerprint(*rq)).second);
    }
    const auto cvers = parse_components_params(
        params({{"name", "libfoo"}, {"vers", "vers:generic/>=1.0"}}));
    REQUIRE(cvers);
    CHECK(seen.insert(components_fingerprint(*cvers)).second);
}

TEST_CASE("component_row_json: the exact key set; 0 stamps are null", "[server][software_list_model]") {
    auto r = comp_row("libfoo", "a1", "01");
    r.last_confirmed_at = 0;
    DeviceFacts facts;
    auto j = component_row_json(r, facts);
    std::set<std::string> keys;
    for (const auto& [k, v] : j.items())
        keys.insert(k);
    CHECK(keys == std::set<std::string>{"agent_id", "hostname", "last_seen", "kind", "name", "version",
                                        "version_source", "path", "anchor_app", "first_seen",
                                        "status", "component_last_confirmed_at"});
    CHECK(j["hostname"].is_null());
    CHECK(j["last_seen"].is_null());
    CHECK(j["component_last_confirmed_at"].is_null());
    r.last_confirmed_at = 1700000500;
    CHECK(component_row_json(r, facts)["component_last_confirmed_at"] == 1700000500);
}

TEST_CASE("load_device_facts: one roster read per page, only the page's devices, last polls from the store",
          "[server][software_list_model]") {
    int roster_reads = 0;
    FactsReads io;
    io.hostnames = [&] {
        ++roster_reads;
        return std::unordered_map<std::string, std::string>{
            {"a1", "host-a1"}, {"a2", "host-a2"}, {"a4", ""}, {"offline-9", "host-offline"}};
    };
    io.last_seen = [](const std::vector<std::string>& ids) {
        std::unordered_map<std::string, std::int64_t> m;
        for (const auto& id : ids)
            if (id == "a1")
                m[id] = 1700000100;
        return std::optional(std::move(m));
    };

    const auto facts = load_device_facts(io, {"a1", "a2", "a3", "a4"});
    REQUIRE(facts.has_value());
    CHECK(roster_reads == 1);
    CHECK(facts->hostname.size() == 2); // a3 is unknown; offline-9 is not on the page
    CHECK(facts->hostname.at("a1") == "host-a1");
    CHECK(facts->hostname.contains("a2"));
    CHECK_FALSE(facts->hostname.contains("a4")); // a blank roster hostname reads as unknown (null)
    CHECK_FALSE(facts->hostname.contains("offline-9"));
    CHECK(facts->last_seen.size() == 1);
    CHECK(facts->last_seen.at("a1") == 1700000100);

    // An empty page reads nothing at all.
    roster_reads = 0;
    const auto none = load_device_facts(io, {});
    REQUIRE(none.has_value());
    CHECK(roster_reads == 0);
    CHECK(none->hostname.empty());

    // No roster wired: hostnames stay unknown, the poll times are still served.
    FactsReads bare;
    bare.last_seen = io.last_seen;
    const auto no_roster = load_device_facts(bare, {"a1"});
    REQUIRE(no_roster.has_value());
    CHECK(no_roster->hostname.empty());
    CHECK(no_roster->last_seen.size() == 1);

    // A degraded last-poll read is a failure, never a blank page of facts.
    FactsReads degraded;
    degraded.last_seen = [](const std::vector<std::string>&)
        -> std::optional<std::unordered_map<std::string, std::int64_t>> { return std::nullopt; };
    CHECK_FALSE(load_device_facts(degraded, {"a1"}).has_value());
}

TEST_CASE("parse_components_params: rules, limits and the export cap", "[server][software_list_model]") {
    CHECK_FALSE(parse_components_params(params({{"version_min", "1"}})));       // needs name
    CHECK_FALSE(parse_components_params(
        params({{"name", "x"}, {"match", "contains"}, {"version_min", "1"}}))); // needs match=exact
    auto v = parse_components_params(params({{"name", "x"}, {"version", "1"}}));
    REQUIRE(v);
    REQUIRE(v->query.versions.has_value());
    CHECK(*v->query.versions == std::vector<std::string>{"1"});
    // A bare exact version is a plain equality predicate and needs no name.
    auto bare = parse_components_params(params({{"version", "1"}}));
    REQUIRE(bare);
    REQUIRE(bare->query.versions.has_value());
    CHECK(*bare->query.versions == std::vector<std::string>{"1"});
    auto page = parse_components_params(params({{"limit", "5000"}}));
    REQUIRE(page);
    CHECK(page->query.limit == static_cast<int>(swc::kCataloguePageMax));
    auto csv = parse_components_params(params({{"format", "csv"}}));
    REQUIRE(csv);
    CHECK(csv->query.limit == static_cast<int>(swc::kExportCap));
    CHECK_FALSE(parse_components_params(params({{"format", "xml"}})));
    CHECK_FALSE(parse_components_params(params({{"limit", "abc"}})));
    CHECK_FALSE(parse_components_params(params({{"status", "stale"}})));
}

// ── SAM-21: the lookup core both surfaces call ───────────────────────────────

namespace {
// Every read of one lookup, faked. Not copyable once reads() has been taken (the closures hold
// `this`).
struct FakeLookup {
    std::vector<SoftwareFleetRow> installs;
    std::vector<SoftwareComponentRow> comps;
    std::vector<std::string> distinct;
    bool rows_ok{true};
    bool versions_ok{true};
    bool facts_ok{true};
    int page_reads{0};
    SoftwareFleetQuery seen_installs;
    SoftwareComponentQuery seen_comps;
    std::optional<std::vector<std::string>> seen_scope;
    FakeTotals totals;

    FakeLookup() {
        installs = {fleet_row("git", "a1", 1)};
        comps = {comp_row("libfoo", "a1", "01")};
    }

    LookupReads reads() {
        LookupReads io;
        io.installs = [this](const SoftwareFleetQuery& q) -> std::optional<std::vector<SoftwareFleetRow>> {
            ++page_reads;
            if (!rows_ok)
                return std::nullopt;
            seen_installs = q;
            return installs;
        };
        io.components =
            [this](const SoftwareComponentQuery& q) -> std::optional<std::vector<SoftwareComponentRow>> {
            ++page_reads;
            if (!rows_ok)
                return std::nullopt;
            seen_comps = q;
            return comps;
        };
        io.install_versions = [this](std::string_view, const std::optional<std::vector<std::string>>& ids)
            -> std::optional<std::vector<std::string>> {
            seen_scope = ids;
            if (!versions_ok)
                return std::nullopt;
            return distinct;
        };
        io.component_versions = [this](std::string_view, std::string_view,
                                       const std::optional<std::vector<std::string>>& ids)
            -> std::optional<std::vector<std::string>> {
            seen_scope = ids;
            if (!versions_ok)
                return std::nullopt;
            return distinct;
        };
        io.facts.last_seen = [this](const std::vector<std::string>& ids)
            -> std::optional<std::unordered_map<std::string, std::int64_t>> {
            if (!facts_ok)
                return std::nullopt;
            std::unordered_map<std::string, std::int64_t> out;
            for (const auto& id : ids)
                out[id] = 1700000500;
            return out;
        };
        io.facts.hostnames = [] {
            return std::unordered_map<std::string, std::string>{{"a1", "host-a"}};
        };
        io.totals = totals.reads();
        return io;
    }
};

const VisibleSet kGlobalScope = std::nullopt;
VisibleSet one_device_scope() { return std::unordered_set<std::string>{"a1"}; }
} // namespace

TEST_CASE("lookup_installs: totals are served to a global caller for an exact name only",
          "[server][software_list_model][security]") {
    FakeLookup f;
    const auto io = f.reads();
    const auto exact = parse_list_params(params({{"name", "git"}}));
    REQUIRE(exact);

    SECTION("a global scope and an exact name serve totals and the facts") {
        const auto d = lookup_installs(io, *exact, kGlobalScope, true);
        REQUIRE(d);
        CHECK(d->decision.serve);
        CHECK(d->totals.status == TotalsStatus::kServed);
        const auto body = lookup_body(*d);
        CHECK(body["totals"]["installs"] == 10);
        CHECK(body["totals"]["devices"] == 4);
        CHECK_FALSE(body.contains("totals_omitted"));
        REQUIRE(body["software"].size() == 1);
        CHECK(body["software"][0]["hostname"] == "host-a");
        CHECK(body["software"][0]["last_seen"] == 1700000500);
    }
    SECTION("an engaged scope omits totals with totals_omitted=scope and reads no rollup") {
        const auto d = lookup_installs(io, *exact, one_device_scope(), true);
        REQUIRE(d);
        const auto body = lookup_body(*d);
        CHECK(body["totals"].is_null());
        CHECK(body["totals_omitted"] == "scope");
        CHECK(f.totals.title_reads == 0);
        CHECK(f.totals.set_reads == 0);
    }
    SECTION("a non-exact match omits with filters") {
        const auto prefix = parse_list_params(params({{"name", "gi"}, {"match", "prefix"}}));
        REQUIRE(prefix);
        const auto d = lookup_installs(io, *prefix, kGlobalScope, true);
        REQUIRE(d);
        CHECK(lookup_body(*d)["totals_omitted"] == "filters");
        CHECK(f.totals.title_reads == 0);
    }
    SECTION("a never-built rollup omits with building") {
        f.totals.refreshed_at = 0;
        const auto d = lookup_installs(io, *exact, kGlobalScope, true);
        REQUIRE(d);
        CHECK(d->totals.status == TotalsStatus::kBuilding);
        const auto body = lookup_body(*d);
        CHECK(body["totals"].is_null());
        CHECK(body["totals_omitted"] == "building");
    }
    SECTION("want_totals=false reads no totals at all (the CSV export)") {
        const auto d = lookup_installs(io, *exact, kGlobalScope, false);
        REQUIRE(d);
        CHECK(f.totals.title_reads == 0);
        CHECK(d->page.rows.size() == 1);
    }
}

TEST_CASE("lookup_installs / lookup_components: each degraded read is kUnavailable with its own "
          "audit detail, never an empty Ok",
          "[server][software_list_model]") {
    const std::string prefix = "software inventory store degraded — ";
    const auto installs = parse_list_params(params({{"name", "git"}}));
    const auto ranged = parse_list_params(params({{"name", "git"}, {"version_min", "1.0"}}));
    const auto comps = parse_components_params(params({{"name", "libfoo"}, {"kind", "library"}}));
    REQUIRE(installs);
    REQUIRE(ranged);
    REQUIRE(comps);
    const auto comp_ranged = parse_components_params(
        params({{"name", "libfoo"}, {"kind", "library"}, {"version_min", "1.0"}}));
    REQUIRE(comp_ranged);

    SECTION("the page read") {
        FakeLookup f;
        f.rows_ok = false;
        const auto io = f.reads();
        const auto a = lookup_installs(io, *installs, kGlobalScope, true);
        REQUIRE_FALSE(a);
        CHECK(a.error().fault == LookupFault::kUnavailable);
        CHECK(a.error().audit_detail == "store degraded");
        CHECK(a.error().message == prefix + "query failed");
        const auto c = lookup_components(io, *comps, kGlobalScope, true);
        REQUIRE_FALSE(c);
        CHECK(c.error().audit_detail == "store degraded");
    }
    SECTION("the device facts read") {
        FakeLookup f;
        f.facts_ok = false;
        const auto io = f.reads();
        const auto a = lookup_installs(io, *installs, kGlobalScope, true);
        REQUIRE_FALSE(a);
        CHECK(a.error().fault == LookupFault::kUnavailable);
        CHECK(a.error().audit_detail == "device facts degraded");
        CHECK(a.error().message == prefix + "last-poll read failed");
        const auto c = lookup_components(io, *comps, kGlobalScope, true);
        REQUIRE_FALSE(c);
        CHECK(c.error().audit_detail == "device facts degraded");
    }
    SECTION("the totals read") {
        FakeLookup f;
        f.totals.ok = false;
        const auto io = f.reads();
        const auto a = lookup_installs(io, *installs, kGlobalScope, true);
        REQUIRE_FALSE(a);
        CHECK(a.error().audit_detail == "totals degraded");
        CHECK(a.error().message == prefix + "totals read failed");
        const auto c = lookup_components(io, *comps, kGlobalScope, true);
        REQUIRE_FALSE(c);
        CHECK(c.error().audit_detail == "totals degraded");
        // The same degraded rollup under want_totals=false is not read, so the page is served.
        CHECK(lookup_installs(io, *installs, kGlobalScope, false));
    }
    SECTION("the version range read") {
        FakeLookup f;
        f.versions_ok = false;
        const auto io = f.reads();
        const auto a = lookup_installs(io, *ranged, kGlobalScope, true);
        REQUIRE_FALSE(a);
        CHECK(a.error().fault == LookupFault::kUnavailable);
        CHECK(a.error().audit_detail == "version read degraded");
        CHECK(a.error().message == prefix + "version range read failed");
        CHECK(f.page_reads == 0); // the page is never read against an unresolved range
        const auto c = lookup_components(io, *comp_ranged, kGlobalScope, true);
        REQUIRE_FALSE(c);
        CHECK(c.error().fault == LookupFault::kUnavailable);
        CHECK(c.error().audit_detail == "version read degraded");
        CHECK(c.error().message == prefix + "version range read failed");
        CHECK(f.page_reads == 0);
    }
}

TEST_CASE("lookup_installs / lookup_components: a version range is resolved over the caller's scope; "
          "a read cut at the cap is a bad request",
          "[server][software_list_model][security]") {
    FakeLookup f;
    f.distinct = {"1.0", "1.5", "2.0"};
    const auto io = f.reads();
    const auto ranged =
        parse_list_params(params({{"name", "git"}, {"version_min", "1.0"}, {"version_max", "1.5"}}));
    const auto comp_ranged = parse_components_params(
        params({{"name", "libfoo"}, {"version_min", "1.5"}, {"version_max", "2.0"}}));
    REQUIRE(ranged);
    REQUIRE(comp_ranged);

    const auto a = lookup_installs(io, *ranged, one_device_scope(), true);
    REQUIRE(a);
    // The caller's scope is what the distinct-version read was given, and the resolved set is the
    // SQL predicate of the page read (it never appears in the body).
    REQUIRE(f.seen_scope.has_value());
    CHECK(*f.seen_scope == std::vector<std::string>{"a1"});
    REQUIRE(f.seen_installs.versions.has_value());
    CHECK(*f.seen_installs.versions == std::vector<std::string>{"1.0", "1.5"});
    CHECK_FALSE(lookup_body(*a).contains("versions"));

    const auto c = lookup_components(io, *comp_ranged, kGlobalScope, true);
    REQUIRE(c);
    CHECK_FALSE(f.seen_scope.has_value()); // a global caller reads the fleet
    REQUIRE(f.seen_comps.versions.has_value());
    CHECK(*f.seen_comps.versions == std::vector<std::string>{"1.5", "2.0"});

    SECTION("a read cut at the cap cannot be resolved") {
        FakeLookup cut;
        for (int i = 0; i < kCatalogRowCap; ++i)
            cut.distinct.push_back(std::to_string(i));
        const auto cut_io = cut.reads();
        const auto r = lookup_installs(cut_io, *ranged, kGlobalScope, true);
        REQUIRE_FALSE(r);
        CHECK(r.error().fault == LookupFault::kBadRequest);
        CHECK(r.error().message == kRangeNotResolvable);
        CHECK(r.error().audit_detail.empty());
        CHECK(cut.page_reads == 0);
    }
}

TEST_CASE("lookup_components mirrors the installs cases, kind plus name serves totals",
          "[server][software_list_model]") {
    FakeLookup f;
    const auto io = f.reads();
    const auto rq = parse_components_params(params({{"name", "libfoo"}, {"kind", "library"}}));
    REQUIRE(rq);

    const auto d = lookup_components(io, *rq, kGlobalScope, true);
    REQUIRE(d);
    CHECK(d->totals.status == TotalsStatus::kServed);
    const auto body = lookup_body(*d);
    CHECK(body["totals"]["instances"] == 9);
    CHECK(body["totals"]["devices_unconfirmed"] == 2);
    REQUIRE(body["components"].size() == 1);
    CHECK(body["components"][0]["hostname"] == "host-a");

    const auto scoped = lookup_components(io, *rq, one_device_scope(), true);
    REQUIRE(scoped);
    CHECK(lookup_body(*scoped)["totals_omitted"] == "scope");

    const auto filtered = parse_components_params(params({{"name", "lib"}, {"match", "prefix"}}));
    REQUIRE(filtered);
    const auto fd = lookup_components(io, *filtered, kGlobalScope, true);
    REQUIRE(fd);
    CHECK(lookup_body(*fd)["totals_omitted"] == "filters");

    f.totals.refreshed_at = 0;
    const auto building = lookup_components(io, *rq, kGlobalScope, true);
    REQUIRE(building);
    CHECK(lookup_body(*building)["totals_omitted"] == "building");
}

TEST_CASE("lookup_body equals the response builder plus set_totals for the same data",
          "[server][software_list_model]") {
    FakeLookup f;
    const auto io = f.reads();
    const auto rq = parse_list_params(params({{"name", "git"}}));
    const auto crq = parse_components_params(params({{"name", "libfoo"}, {"kind", "library"}}));
    REQUIRE(rq);
    REQUIRE(crq);

    const auto d = lookup_installs(io, *rq, kGlobalScope, true);
    REQUIRE(d);
    auto expected = list_response_json(d->page.rows, d->facts, d->page.next_cursor,
                                       d->page.devices_omitted, d->page.hit_cap);
    set_totals(expected, d->totals, false);
    CHECK(lookup_body(*d) == expected);

    const auto c = lookup_components(io, *crq, kGlobalScope, true);
    REQUIRE(c);
    auto cexpected = components_response_json(c->page.rows, c->facts, c->page.next_cursor,
                                              c->page.devices_omitted, c->page.hit_cap);
    set_totals(cexpected, c->totals, true);
    CHECK(lookup_body(*c) == cexpected);

    const auto scoped = lookup_installs(io, *rq, one_device_scope(), true);
    REQUIRE(scoped);
    auto omitted = list_response_json(scoped->page.rows, scoped->facts, scoped->page.next_cursor,
                                      scoped->page.devices_omitted, scoped->page.hit_cap);
    set_totals_omitted(omitted, kOmittedScope);
    CHECK(lookup_body(*scoped) == omitted);
}
