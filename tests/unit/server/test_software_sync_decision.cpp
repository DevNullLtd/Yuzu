/**
 * test_software_sync_decision.cpp — fixture vectors for the pure decision core behind
 * POST /api/v1/hardware/sync (the Software page's "Sync now" for a device / scope / fleet):
 * the request grammar (confirm, last_synced_before), the target partition (no target ceiling),
 * the fleet-administrator and confirmation rules, the run key, the join rule, the per-key
 * cooldown rule, and the audit/response wording. No process, clock, registry or store — see
 * software_sync_decision.hpp.
 */

#include "hardware_list_model.hpp" // agent_supports_sync_now: the real 0.13.1 floor
#include "software_sync_decision.hpp"

#include <catch2/catch_test_macros.hpp>

#include <functional>
#include <limits>
#include <optional>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

using namespace yuzu::server;
namespace ss = yuzu::server::software_sync;
using nlohmann::json;

namespace {


bool floor_ok(std::string_view v) { return agent_supports_sync_now(v); }

using Ids = std::vector<std::string>;

authz::VisibleSet visible_of(Ids ids) {
    return authz::VisibleSet{std::unordered_set<std::string>(ids.begin(), ids.end())};
}

// Fakes for the three store reads. Every call is counted so a test can prove a read did (or did
// not) happen, and what it was asked.
struct Fakes {
    Ids all{"a", "b", "c"};
    std::optional<Ids> group{Ids{"a", "b", "c"}};
    ss::ScopeExpansion scope{.matched = Ids{"a", "b", "c"}};
    int all_calls = 0, group_calls = 0, scope_calls = 0;
    std::string last_group, last_expr;

    ss::Expansion expansion() {
        ss::Expansion ex;
        ex.all_ids = [this] {
            ++all_calls;
            return all;
        };
        ex.group_members = [this](const std::string& id) {
            ++group_calls;
            last_group = id;
            return group;
        };
        ex.scope_matches = [this](const std::string& e) {
            ++scope_calls;
            last_expr = e;
            return scope;
        };
        return ex;
    }
    int reads() const { return all_calls + group_calls + scope_calls; }
};

} // namespace

// ── request grammar ───────────────────────────────────────────────────────────────

TEST_CASE("sync request: each scope spelling lands on exactly one arm", "[server][software_sync]") {
    struct Row {
        const char* body;
        DispatchArm arm;
        const char* expr;
    };
    const Row rows[] = {
        {R"({"scope":"__all__"})", DispatchArm::Broadcast, "__all__"},
        {R"({"scope":"group:finance"})", DispatchArm::Group, "group:finance"},
        {R"({"scope":"host-01"})", DispatchArm::Ids, "host-01"},
        {R"({"scope_expression":"ostype == \"windows\""})", DispatchArm::Scope, R"(ostype == "windows")"},
        // An expression spelled as a group or the broadcast word is the same arm as via `scope`.
        {R"({"scope_expression":"group:finance"})", DispatchArm::Group, "group:finance"},
        {R"({"scope_expression":"__all__"})", DispatchArm::Broadcast, "__all__"},
        {R"({"scope":"__all__","source":"installed_software"})", DispatchArm::Broadcast, "__all__"},
    };
    for (const auto& r : rows) {
        INFO(r.body);
        const auto got = ss::parse_request(json::parse(r.body));
        REQUIRE(got.has_value());
        CHECK(got->arm == r.arm);
        CHECK(got->expr == r.expr);
    }
}

TEST_CASE("sync request: ambiguous; empty or mistyped selectors are refused", "[server][software_sync]") {
    const char* bad[] = {
        R"({})",                                                   // names nothing: never "everyone"
        R"({"scope":""})",                                         // present but empty
        R"({"scope_expression":""})",
        R"({"scope":"host-01","scope_expression":"ostype == \"linux\""})", // alternatives, not a precedence
        R"({"scope":"__all__","scope_expression":"__all__"})",
        R"({"scope":123})",                                        // type error, not a throw
        R"({"scope_expression":["a"]})",
        R"({"scope":null})",
        R"({"scope":"group:"})",                                   // group needs an id
        R"({"scope_expression":"group:"})",                        // same rule on the expression path
        R"({"scope":"a\nb"})",                                     // control byte in an id
        R"({"scope_expression":"ostype\t== x"})",                  // control byte in an expression
        R"({"scope":"__all__","source":"all"})",                   // only installed_software fans out
        R"({"scope":"__all__","source":"device_ci"})",
        R"({"scope":"__all__","source":5})",
    };
    for (const char* b : bad) {
        INFO(b);
        CHECK_FALSE(ss::parse_request(json::parse(b)).has_value());
    }
    // Not an object at all.
    CHECK_FALSE(ss::parse_request(json::parse("[]")).has_value());
    CHECK_FALSE(ss::parse_request(json::parse("\"__all__\"")).has_value());
    CHECK_FALSE(ss::parse_request(json::parse("{not json", nullptr, false)).has_value()); // discarded
}

TEST_CASE("sync request: source protection is for one agent id and no freshness filter",
          "[server][software_sync]") {
    const auto one = ss::parse_request(json::parse(R"({"scope":"host-01","source":"protection"})"));
    REQUIRE(one.has_value());
    CHECK(one->arm == DispatchArm::Ids);
    CHECK(one->source == "protection");
    // The default is installed_software, named or not.
    CHECK(ss::parse_request(json::parse(R"({"scope":"host-01"})"))->source == "installed_software");
    CHECK(ss::parse_request(json::parse(R"({"scope":"__all__","source":"installed_software"})"))->source ==
          "installed_software");
    const char* refused[] = {
        R"({"scope":"__all__","source":"protection"})",                          // a fan-out is installed_software only
        R"({"scope":"group:finance","source":"protection"})",
        R"({"scope_expression":"ostype == \"linux\"","source":"protection"})",
        R"({"scope":"host-01","source":"protection","last_synced_before":5})",   // the freshness read is installed_software's
    };
    for (const char* b : refused) {
        INFO(b);
        CHECK_FALSE(ss::parse_request(json::parse(b)).has_value());
    }
}

TEST_CASE("sync request: id and expression length bounds are inclusive", "[server][software_sync]") {
    const std::string id_ok(ss::kMaxIdLen, 'a'), id_long(ss::kMaxIdLen + 1, 'a');
    const std::string ex_ok(ss::kMaxExpressionLen, 'a'), ex_long(ss::kMaxExpressionLen + 1, 'a');
    CHECK(ss::parse_request(json{{"scope", id_ok}}).has_value());
    CHECK_FALSE(ss::parse_request(json{{"scope", id_long}}).has_value());
    CHECK(ss::parse_request(json{{"scope_expression", ex_ok}}).has_value());
    CHECK_FALSE(ss::parse_request(json{{"scope_expression", ex_long}}).has_value());
}

TEST_CASE("sync request: confirm must be a JSON boolean; last_synced_before a non-negative integer",
          "[server][software_sync]") {
    const auto confirm_of = [](const char* extra) {
        return ss::parse_request(json::parse(std::string(R"({"scope":"group:g",)") + extra + "}"));
    };
    CHECK(confirm_of(R"("confirm":true)")->confirm);
    CHECK_FALSE(confirm_of(R"("confirm":false)")->confirm);
    CHECK_FALSE(ss::parse_request(json{{"scope", "group:g"}})->confirm); // absent is false
    for (const char* bad : {R"("confirm":"true")", R"("confirm":1)", R"("confirm":0)", R"("confirm":null)",
                            R"("confirm":[true])", R"("confirm":{})"}) {
        INFO(bad);
        CHECK_FALSE(confirm_of(bad).has_value());
    }

    CHECK_FALSE(ss::parse_request(json{{"scope", "group:g"}})->last_synced_before.has_value());
    CHECK(confirm_of(R"("last_synced_before":0)")->last_synced_before == 0);
    CHECK(confirm_of(R"("last_synced_before":1700000000)")->last_synced_before == 1700000000);
    CHECK(confirm_of(R"("last_synced_before":9223372036854775807)")->last_synced_before ==
          std::numeric_limits<std::int64_t>::max());
    for (const char* bad : {R"("last_synced_before":-1)", R"("last_synced_before":1.5)",
                            R"("last_synced_before":1e3)", R"("last_synced_before":"1700000000")",
                            R"("last_synced_before":true)", R"("last_synced_before":null)",
                            R"("last_synced_before":9223372036854775808)",
                            R"("last_synced_before":18446744073709551615)"}) {
        INFO(bad);
        CHECK_FALSE(confirm_of(bad).has_value());
    }
    // Both ride along with a selector of any arm; neither selects anything.
    const auto device = ss::parse_request(json::parse(R"({"scope":"host-01","confirm":true,"last_synced_before":5})"));
    REQUIRE(device.has_value());
    CHECK(device->arm == DispatchArm::Ids);
    CHECK(device->expr == "host-01");
    CHECK(device->confirm);
    CHECK(device->last_synced_before == 5);
}

TEST_CASE("sync request: both spellings of an empty group name are refused with the same message",
          "[server][software_sync]") {
    CHECK(kGroupScopePrefix == "group:");
    const auto via_scope = ss::parse_request(json{{"scope", "group:"}});
    const auto via_expression = ss::parse_request(json{{"scope_expression", "group:"}});
    REQUIRE_FALSE(via_scope.has_value());
    REQUIRE_FALSE(via_expression.has_value());
    CHECK(via_scope.error() == via_expression.error());
    // One character after the prefix is a group id.
    const auto one = ss::parse_request(json{{"scope_expression", "group:x"}});
    REQUIRE(one.has_value());
    CHECK(one->arm == DispatchArm::Group);
}

TEST_CASE("sync selector: the scope half accepts and refuses exactly as the whole request does",
          "[server][software_sync]") {
    const std::string long_id(ss::kMaxIdLen + 1, 'a'), long_expr(ss::kMaxExpressionLen + 1, 'a');
    const json bodies[] = {
        {{"scope", "__all__"}},
        {{"scope", "group:finance"}},
        {{"scope", "host-01"}},
        {{"scope_expression", R"(ostype == "windows")"}},
        {{"scope_expression", "__all__"}},
        json::object(),
        {{"scope", ""}},
        {{"scope", "group:"}},
        {{"scope_expression", "group:"}},
        {{"scope", 123}},
        {{"scope_expression", json::array({"a"})}},
        {{"scope", "a"}, {"scope_expression", "b"}},
        {{"scope", long_id}},
        {{"scope_expression", long_expr}},
        {{"scope", "a\nb"}},
    };
    for (const auto& body : bodies) {
        INFO(body.dump());
        const auto part = ss::parse_selector(body);
        const auto whole = ss::parse_request(body);
        REQUIRE(part.has_value() == whole.has_value());
        if (part) {
            CHECK(part->arm == whole->arm);
            CHECK(part->expr == whole->expr);
        } else {
            CHECK(part.error() == whole.error());
        }
    }
    // The other fields belong to the caller: the selector leaves them at their defaults.
    const auto sel = ss::parse_selector(
        json{{"scope", "__all__"}, {"confirm", true}, {"source", "protection"}});
    REQUIRE(sel.has_value());
    CHECK_FALSE(sel->confirm);
    CHECK_FALSE(sel->last_synced_before.has_value());
    CHECK(sel->source == "installed_software");
}

TEST_CASE("sync request: only a group; scope or fleet run needs the run guard", "[server][software_sync]") {
    CHECK_FALSE(ss::needs_run_guard(DispatchArm::Ids));
    CHECK(ss::needs_run_guard(DispatchArm::Group));
    CHECK(ss::needs_run_guard(DispatchArm::Scope));
    CHECK(ss::needs_run_guard(DispatchArm::Broadcast));
}

// ── partition ─────────────────────────────────────────────────────────────────────

TEST_CASE("sync partition: offline; too-old and unparseable are counted; not sent",
          "[server][software_sync]") {
    const std::vector<std::string> in = {"a", "b", "c", "d", "e", "f", "g", "h"};
    const std::unordered_map<std::string, std::optional<std::string>> versions = {
        {"a", "0.13.1"},       // exactly the floor
        {"b", std::nullopt},   // no session on this server process: offline
        {"c", "0.13.0"},       // one patch below
        {"d", "0.14.0"},
        {"e", "banana"},       // unparseable: never reachable
        {"f", "1.0.0"},
        {"g", std::nullopt},
        {"h", ""},             // live session that reported nothing
    };
    const auto p = ss::partition(in, [&](const std::string& id) { return versions.at(id); }, floor_ok);
    CHECK(p.targets == std::vector<std::string>{"a", "d", "f"}); // input order preserved
    CHECK(p.counts.requested == 8);
    CHECK(p.counts.reached == 3);
    CHECK(p.counts.skipped_offline == 2);
    CHECK(p.counts.skipped_version == 3);
    CHECK(p.counts.requested ==
          p.counts.reached + p.counts.skipped_offline + p.counts.skipped_version);
}

TEST_CASE("sync partition: nothing in; nothing out", "[server][software_sync]") {
    const auto p = ss::partition({}, [](const std::string&) { return std::optional<std::string>{}; }, floor_ok);
    CHECK(p.targets.empty());
    CHECK(p.counts.requested == 0);
    CHECK(p.counts.reached == 0);
}

TEST_CASE("sync partition: there is no target ceiling; 10,000 reachable ids partition to 10,000 targets",
          "[server][software_sync]") {
    std::vector<std::string> in;
    for (std::size_t i = 0; i < 10'000; ++i)
        in.push_back("d" + std::to_string(i));
    std::size_t lookups = 0;
    const auto p = ss::partition(
        in,
        [&](const std::string&) {
            ++lookups;
            return std::optional<std::string>("0.13.1");
        },
        floor_ok);
    CHECK(p.targets.size() == 10'000);
    CHECK(p.counts.requested == 10'000);
    CHECK(p.counts.reached == 10'000);
    CHECK(lookups == 10'000); // one session lookup per candidate, the walk is never cut short
}

TEST_CASE("sync fresh split: only devices not older than the bound are dropped; no row is stale",
          "[server][software_sync]") {
    const std::vector<std::string> in = {"a", "b", "c", "d", "e"};
    const std::unordered_map<std::string, std::int64_t> seen = {
        {"a", 1000},  // exactly the bound: not older than it, so fresh
        {"b", 999},   // one second older: asked
        {"c", 5000},  // newer: fresh
        {"d", 0},     // a store row with a zero stamp is just old
        // "e" has no row: never reported, so it is asked
    };
    const auto split = ss::split_fresh(in, seen, 1000);
    CHECK(split.stale == std::vector<std::string>{"b", "d", "e"}); // input order preserved
    CHECK(split.fresh == 2);
    CHECK(split.stale.size() + split.fresh == in.size());
    // A bound of 0 makes every device that has a row fresh; only a device with no row is asked.
    CHECK(ss::split_fresh(in, seen, 0).fresh == 4);
    CHECK(ss::split_fresh(in, seen, 0).stale == std::vector<std::string>{"e"});
    CHECK(ss::split_fresh({}, seen, 1000).stale.empty());
}

TEST_CASE("sync finalize: a refused send moves a target to skipped_offline", "[server][software_sync]") {
    ss::Counts planned{.requested = 10, .reached = 6, .skipped_offline = 3, .skipped_version = 1};
    const auto all = ss::finalize(planned, 6);
    CHECK(all.reached == 6);
    CHECK(all.skipped_offline == 3);
    const auto some = ss::finalize(planned, 4);
    CHECK(some.reached == 4);
    CHECK(some.skipped_offline == 5);
    CHECK(some.skipped_version == 1);
    CHECK(some.requested == 10);
    const auto none = ss::finalize(planned, 0);
    CHECK(none.reached == 0);
    CHECK(none.skipped_offline == 9);
    // A dispatcher cannot have reached more than it was handed.
    CHECK(ss::finalize(planned, 99).reached == 6);
    CHECK(ss::finalize(planned, 99).skipped_offline == 3);
}

// ── fleet administrator, confirmation, run key, join ──────────────────────────────

TEST_CASE("sync fleet: only an unfiltered caller who is also a fleet administrator may name the fleet",
          "[server][software_sync][security]") {
    CHECK_FALSE(ss::fleet_wide_denied(DispatchArm::Broadcast, true, true));
    CHECK(ss::fleet_wide_denied(DispatchArm::Broadcast, true, false));  // unfiltered but not an admin
    CHECK(ss::fleet_wide_denied(DispatchArm::Broadcast, false, true));  // an admin grant, but confined
    CHECK(ss::fleet_wide_denied(DispatchArm::Broadcast, false, false));
    // The other arms never need it; their targets are already confined to the caller's set.
    for (const auto arm : {DispatchArm::Group, DispatchArm::Scope, DispatchArm::Ids}) {
        CHECK_FALSE(ss::fleet_wide_denied(arm, false, false));
        CHECK_FALSE(ss::fleet_wide_denied(arm, true, false));
    }
}

TEST_CASE("sync fleet admin: the gate's order, and an MCP tier that does not allow the write refuses first",
          "[server][software_sync][security]") {
    // A session whose RBAC grant (enforcement on) or administrator role (enforcement off) says yes.
    const auto admin_facts = [] {
        ss::FleetAdminFacts f;
        f.rbac_grant = [] { return std::optional<bool>(true); };
        f.legacy_admin = true;
        return f;
    };
    CHECK(ss::fleet_admin_answer(admin_facts()));

    // An operator-tier token minted by an administrator: the tier allows Execution:Execute (so the
    // tool is reachable) but not ManagementGroup:Write, so it never names the fleet, with RBAC on or off.
    {
        auto f = admin_facts();
        f.mcp_tier = "operator";
        CHECK_FALSE(ss::fleet_admin_answer(f));
        f.rbac_grant = [] { return std::optional<bool>(); }; // enforcement off: the legacy role
        CHECK_FALSE(ss::fleet_admin_answer(f));
    }
    CHECK_FALSE(ss::fleet_admin_answer([&] { auto f = admin_facts(); f.mcp_tier = "readonly"; return f; }()));
    // Supervised allows the write: the tier then falls through to the creator's own authority.
    {
        auto f = admin_facts();
        f.mcp_tier = "supervised";
        CHECK(ss::fleet_admin_answer(f));
        f.rbac_grant = [] { return std::optional<bool>(false); };
        CHECK_FALSE(ss::fleet_admin_answer(f)); // RBAC says no, whatever the legacy role
    }

    // RBAC enforcement off: the legacy administrator role decides.
    {
        ss::FleetAdminFacts f;
        f.rbac_grant = [] { return std::optional<bool>(); };
        f.legacy_admin = true;
        CHECK(ss::fleet_admin_answer(f));
        f.legacy_admin = false;
        CHECK_FALSE(ss::fleet_admin_answer(f));
        f.rbac_grant = nullptr; // no RBAC subsystem wired: the same legacy rule
        f.legacy_admin = true;
        CHECK(ss::fleet_admin_answer(f));
    }

    // A service-scoped token never has fleet-wide authority; elevation does, ahead of any grant read.
    {
        auto f = admin_facts();
        f.service_scoped = true;
        CHECK_FALSE(ss::fleet_admin_answer(f));
        ss::FleetAdminFacts e;
        e.elevated = true;
        e.rbac_grant = [] { return std::optional<bool>(false); };
        CHECK(ss::fleet_admin_answer(e));
    }

    // An engine principal has RBAC authority only: the legacy role and the RBAC thunk never apply,
    // and a missing or failing grant read denies.
    {
        auto f = admin_facts();
        f.engine = true;
        CHECK_FALSE(ss::fleet_admin_answer(f)); // no engine grant bound
        f.engine_grant = [] { return true; };
        CHECK(ss::fleet_admin_answer(f));
        f.engine_grant = [] { return false; };
        CHECK_FALSE(ss::fleet_admin_answer(f));
    }

    // The store is read only when the order reaches it.
    {
        int reads = 0;
        ss::FleetAdminFacts f;
        f.mcp_tier = "operator";
        f.rbac_grant = [&] { ++reads; return std::optional<bool>(true); };
        CHECK_FALSE(ss::fleet_admin_answer(f));
        CHECK(reads == 0);
    }
}

TEST_CASE("sync confirm: a whole group or the whole fleet needs confirm; a device or expression never does",
          "[server][software_sync]") {
    CHECK(ss::confirmation_required(DispatchArm::Group, false));
    CHECK(ss::confirmation_required(DispatchArm::Broadcast, false));
    CHECK_FALSE(ss::confirmation_required(DispatchArm::Group, true));
    CHECK_FALSE(ss::confirmation_required(DispatchArm::Broadcast, true));
    for (const auto arm : {DispatchArm::Ids, DispatchArm::Scope}) {
        CHECK_FALSE(ss::confirmation_required(arm, false));
        CHECK_FALSE(ss::confirmation_required(arm, true));
    }
    // An empty or missing scope never means the fleet: it is refused at the grammar, so the
    // fleet word has to be spelled out.
    CHECK_FALSE(ss::parse_request(json::parse(R"({"confirm":true})")).has_value());
    CHECK_FALSE(ss::parse_request(json::parse(R"({"scope":"","confirm":true})")).has_value());
    CHECK_FALSE(ss::parse_request(json::parse(R"({"scope_expression":"","confirm":true})")).has_value());
}

TEST_CASE("sync run key: fleet; group by caller class; scope by requester and exact expression",
          "[server][software_sync]") {
    const ss::Selector fleet{DispatchArm::Broadcast, "__all__"};
    const ss::Selector group{DispatchArm::Group, "group:finance"};
    const ss::Selector expr{DispatchArm::Scope, R"(ostype == "linux")"};
    // The whole fleet is one run for every administrator.
    CHECK(ss::run_key(fleet, "alice", true) == "fleet");
    CHECK(ss::run_key(fleet, "bob", true) == "fleet");
    // Callers who see the whole group share its run; a confined caller has a run of their own.
    CHECK(ss::run_key(group, "alice", true) == "group:finance");
    CHECK(ss::run_key(group, "bob", true) == "group:finance");
    CHECK(ss::run_key(group, "carol", false) == std::string("group:finance\x1f") + "carol");
    CHECK(ss::run_key(group, "dave", false) != ss::run_key(group, "carol", false));
    CHECK(ss::run_key(group, "carol", false) != ss::run_key(group, "carol", true));
    // An expression resolves per caller: keyed by the requester and the full text, never hashed.
    CHECK(ss::run_key(expr, "alice", true) == std::string("scope:alice\x1f") + R"(ostype == "linux")");
    CHECK(ss::run_key(expr, "alice", true) == ss::run_key(expr, "alice", false)); // class does not matter
    CHECK(ss::run_key(expr, "alice", true) != ss::run_key(expr, "bob", true));
    CHECK(ss::run_key({DispatchArm::Scope, R"(ostype == "windows")"}, "alice", true) !=
          ss::run_key(expr, "alice", true));
    // Moving the split point between the username and the expression changes the key.
    CHECK(ss::run_key({DispatchArm::Scope, "b"}, "a", true) != ss::run_key({DispatchArm::Scope, "ab"}, "", true));
    // A group id that looks like a username suffix cannot collide with a confined caller's key.
    CHECK(ss::run_key({DispatchArm::Group, "group:x"}, "y", false) !=
          ss::run_key({DispatchArm::Group, "group:xy"}, "", true));
}

TEST_CASE("sync join: a running run with no filter covers everything; a filter covers its own and older bounds",
          "[server][software_sync]") {
    // The running run had no last_synced_before: it asked every device, so it covers any request.
    CHECK(ss::join_covers(std::nullopt, std::nullopt));
    CHECK(ss::join_covers(std::nullopt, 500));
    // Both filtered: the request is covered when it is not wider than the run.
    CHECK(ss::join_covers(1000, 1000));
    CHECK(ss::join_covers(1000, 999));
    CHECK(ss::join_covers(1000, 0));
    CHECK_FALSE(ss::join_covers(1000, 1001)); // wants devices the run left out
    // A filtered run never covers an unfiltered (every device) request.
    CHECK_FALSE(ss::join_covers(1000, std::nullopt));
    CHECK_FALSE(ss::join_covers(0, std::nullopt));
}

// ── cooldown ──────────────────────────────────────────────────────────────────────

TEST_CASE("sync cooldown: per key and configurable; boundary exact; a stamp from the future is stale",
          "[server][software_sync]") {
    CHECK(ss::kDefaultCooldownSecs == 600);
    CHECK(ss::kMaxCooldownSecs == 86'400);
    const auto left = [](std::optional<std::int64_t> last, std::int64_t now, std::int64_t window) {
        return ss::cooldown_remaining(last, now, window);
    };
    CHECK(left(std::nullopt, 1000, 600) == 0);       // never ran
    CHECK(left(1000, 1000, 600) == 600);             // just ran
    CHECK(left(1000, 1001, 600) == 599);
    CHECK(left(1000, 1599, 600) == 1);
    CHECK(left(1000, 1600, 600) == 0);               // boundary: clear at exactly the window
    CHECK(left(1000, 5000, 600) == 0);
    CHECK(left(1000, 999, 600) == 0);                // clock stepped back by 1 s
    CHECK(left(1000, 900, 600) == 0);                // ...by 100 s: stale, not a lock-out
    CHECK(left(1000, -5, 600) == 0);
    // The window is the caller's number: a shorter one clears sooner, 0 turns the gap off.
    CHECK(left(1000, 1010, 60) == 50);
    CHECK(left(1000, 1060, 60) == 0);
    CHECK(left(1000, 1000, 0) == 0);
    CHECK(left(1000, 1000, 86'400) == 86'400);
}

// ── wording ───────────────────────────────────────────────────────────────────────

TEST_CASE("sync audit token: control bytes and field delimiters defanged; length bounded",
          "[server][software_sync]") {
    CHECK(ss::audit_token("plain") == "plain");
    CHECK(ss::audit_token("a\r\nb\tc\x7f") == "a__b_c_");
    CHECK(ss::audit_token("x reached=0, skipped_offline=99") == "x_reached_0__skipped_offline_99");
    const std::string longer(ss::kAuditTokenMax + 50, 'x');
    const auto t = ss::audit_token(longer);
    CHECK(t.size() == ss::kAuditTokenMax + 3);
    CHECK(t.ends_with("..."));
    CHECK(ss::audit_token(std::string(ss::kAuditTokenMax, 'x')) == std::string(ss::kAuditTokenMax, 'x'));
}

TEST_CASE("sync audit token: the length cut is on a code point boundary (CH-12)",
          "[server][software_sync]") {
    // A 3-byte character whose lead byte is the 128th: the cap would cut it in half.
    const std::string straddle = std::string(ss::kAuditTokenMax - 1, 'a') + "\xE2\x82\xAC" + "tail";
    CHECK(ss::audit_token(straddle) == std::string(ss::kAuditTokenMax - 1, 'a') + "...");
    // A character that ends exactly on the cap survives whole.
    const std::string fits = std::string(ss::kAuditTokenMax - 3, 'a') + "\xE2\x82\xAC" + "tail";
    CHECK(ss::audit_token(fits) == std::string(ss::kAuditTokenMax - 3, 'a') + "\xE2\x82\xAC" + "...");
}

TEST_CASE("sync audit target: an expression never becomes an identifier", "[server][software_sync]") {
    CHECK(ss::target_label({DispatchArm::Broadcast, "__all__"}) == "__all__");
    CHECK(ss::target_label({DispatchArm::Scope, "tag:x AND ostype == \"linux\""}) == "expression");
    CHECK(ss::target_label({DispatchArm::Group, "group:finance"}) == "group:finance");
    CHECK(ss::target_label({DispatchArm::Ids, "host-01"}) == "host-01");
}

TEST_CASE("sync audit detail carries scope; arm, the counts and the spread", "[server][software_sync]") {
    ss::Selector sel{DispatchArm::Group, "group:finance"};
    const ss::Counts c{.requested = 12, .reached = 7, .skipped_offline = 3, .skipped_version = 2,
                       .skipped_fresh = 0};
    CHECK(ss::audit_detail(sel, c, 0) ==
          "scope=group:finance arm=group source=installed_software requested=12 reached=7 skipped_offline=3 skipped_version=2 "
          "skipped_fresh=0 delay_max_s=0");
    const ss::Counts fresh{.requested = 12, .reached = 5, .skipped_offline = 3, .skipped_version = 2,
                           .skipped_fresh = 2};
    CHECK(ss::audit_detail(sel, fresh, 3600) ==
          "scope=group:finance arm=group source=installed_software requested=12 reached=5 skipped_offline=3 skipped_version=2 "
          "skipped_fresh=2 delay_max_s=3600");
    // A hostile expression cannot forge a second field or a new line.
    sel = {DispatchArm::Scope, "x\nrequested=0"};
    const auto d = ss::audit_detail(sel, c, 0);
    CHECK(d.find('\n') == std::string::npos);
    CHECK(d.starts_with("scope=x_requested_0 arm=scope "));
    CHECK(std::string(ss::audit_result({.requested = 5, .reached = 1})) == "requested");
    CHECK(std::string(ss::audit_result({.requested = 5, .reached = 0, .skipped_offline = 5})) == "no_agents");
}

TEST_CASE("sync audit detail: a hostile expression cannot forge a neighbouring count field",
          "[server][software_sync][security]") {
    const auto occurrences = [](const std::string& hay, const std::string& needle) {
        std::size_t n = 0;
        for (auto p = hay.find(needle); p != std::string::npos; p = hay.find(needle, p + 1))
            ++n;
        return n;
    };
    ss::Selector sel;
    const ss::Counts c{.requested = 12, .reached = 7, .skipped_offline = 3, .skipped_version = 2};
    for (const char* hostile : {"x reached=0 skipped_offline=99", "x,reached=0,skipped_version=99",
                                "x\treached=0\r\nskipped_offline=99", "reached=0 requested=0 arm=group"}) {
        INFO(hostile);
        sel = {DispatchArm::Scope, hostile};
        const auto d = ss::audit_detail(sel, c, 9);
        // Exactly one of each count key, and it is the real one, after the scope token.
        for (const char* key : {"requested=", "reached=", "skipped_offline=", "skipped_version=",
                                "skipped_fresh=", "delay_max_s=", "arm="})
            CHECK(occurrences(d, key) == 1);
        CHECK(d.find("reached=7 skipped_offline=3 skipped_version=2 skipped_fresh=0 delay_max_s=9") !=
              std::string::npos);
        CHECK(d.find('\n') == std::string::npos);
        CHECK(d.find('\r') == std::string::npos);
    }
}

TEST_CASE("sync summary: counts only; never a per-device list", "[server][software_sync]") {
    const auto j = ss::summary_json({.requested = 12, .reached = 7, .skipped_offline = 3, .skipped_version = 2,
                                     .skipped_fresh = 0},
                                    "__sync__-fleet-1-ab", 1700000000, "exec-1", 90);
    CHECK(j.size() == 12);
    CHECK_FALSE(j.contains("skipped_other_replica")); // this route cannot tell a replica-attached device from an offline one
    CHECK(j["requested"] == 12);
    CHECK(j["agents_reached"] == 7);
    CHECK_FALSE(j.contains("reached")); // the dispatch routes call it agents_reached
    CHECK(j["skipped_offline"] == 3);
    CHECK(j["skipped_version"] == 2);
    CHECK(j["skipped_fresh"] == 0);
    CHECK(j["command_id"] == "__sync__-fleet-1-ab");
    CHECK(j["source"] == "installed_software");
    CHECK(j["requested_at"] == 1700000000);
    CHECK(j["execution_id"] == "exec-1");
    CHECK(j["delay_max_s"] == 90);
    // An estimate: the start plus the spread, not a promise that every report is stored by then.
    CHECK(j["estimated_completion_at"] == 1700000090);
    CHECK(j["joined"] == false);
    for (const auto& [k, v] : j.items())
        CHECK_FALSE(v.is_array());
    // A run that could not be tracked says so with null, never an empty string.
    CHECK(ss::summary_json({}, "c", 5, "", 0, "protection")["source"] == "protection");
    const auto untracked = ss::summary_json({}, "", 5, "", 0);
    CHECK(untracked["execution_id"].is_null());
    CHECK(untracked["estimated_completion_at"] == 5);
}

// ── target resolution: confinement and every fail-closed branch ───────────────────

TEST_CASE("sync resolve: a group and a scope are confined to the caller's visible set",
          "[server][software_sync][security]") {
    const ss::Selector arms[] = {{DispatchArm::Group, "group:finance"},
                                 {DispatchArm::Scope, R"(ostype == "windows")"}};
    for (const auto& sel : arms) {
        INFO(dispatch_arm_label(sel.arm));
        Fakes f; // each expansion yields {a, b, c}
        const auto r = ss::resolve_targets(sel, visible_of({"a", "c"}), f.expansion());
        CHECK(r.status == ss::Resolved::Status::Ok);
        CHECK(r.ids == Ids{"a", "c"}); // b is dropped, order kept
        CHECK_FALSE(r.caller_unfiltered);
    }
}

TEST_CASE("sync resolve: present-but-empty visible set is deny-all; nullopt is unfiltered",
          "[server][software_sync][security]") {
    Fakes f;
    const ss::Selector sel{DispatchArm::Broadcast, "__all__"};

    const auto none = ss::resolve_targets(sel, authz::deny_all(), f.expansion());
    CHECK(none.status == ss::Resolved::Status::Ok); // a confined answer, not a failure
    CHECK(none.ids.empty());
    CHECK_FALSE(none.caller_unfiltered);
    CHECK(f.all_calls == 0); // a confined caller's fleet request never reads the fleet

    const auto all = ss::resolve_targets(sel, authz::VisibleSet{}, f.expansion()); // nullopt
    CHECK(all.status == ss::Resolved::Status::Ok);
    CHECK(all.ids == Ids{"a", "b", "c"});
    CHECK(all.caller_unfiltered);
}

TEST_CASE("sync resolve: an Ids-arm device the caller cannot see is dropped; never reported",
          "[server][software_sync][security]") {
    Fakes f;
    const ss::Selector sel{DispatchArm::Ids, "hidden-host"};

    const auto hidden = ss::resolve_targets(sel, visible_of({"a"}), f.expansion());
    CHECK(hidden.status == ss::Resolved::Status::Ok);
    CHECK(hidden.ids.empty()); // same answer as for a device that does not exist
    CHECK(hidden.detail.empty());
    CHECK(f.reads() == 0); // a named device needs no expansion at all

    const auto seen = ss::resolve_targets(sel, visible_of({"hidden-host"}), f.expansion());
    CHECK(seen.ids == Ids{"hidden-host"});
    CHECK(ss::resolve_targets(sel, authz::VisibleSet{}, f.expansion()).ids == Ids{"hidden-host"});
    CHECK(ss::resolve_targets(sel, authz::deny_all(), f.expansion()).ids.empty());
}

TEST_CASE("sync resolve: a confined caller's __all__ is answered empty without reading the fleet",
          "[server][software_sync][security]") {
    for (const auto& visible : {visible_of({"a", "c"}), authz::deny_all()}) {
        Fakes f;
        const auto r = ss::resolve_targets({DispatchArm::Broadcast, "__all__"}, visible, f.expansion());
        // Ok-and-empty, not a subset: the Runner turns a confined Broadcast into a 403 before it
        // resolves, so the only thing that matters here is that no fleet read happened.
        CHECK(r.status == ss::Resolved::Status::Ok);
        CHECK(r.ids.empty());
        CHECK_FALSE(r.caller_unfiltered);
        CHECK(f.reads() == 0);
        CHECK(ss::fleet_wide_denied(DispatchArm::Broadcast, r.caller_unfiltered, true));
    }
}

TEST_CASE("sync resolve: broadcast reads the fleet once and nothing else", "[server][software_sync]") {
    Fakes f;
    f.all = {"x", "y"};
    const auto r = ss::resolve_targets({DispatchArm::Broadcast, "__all__"}, authz::VisibleSet{}, f.expansion());
    CHECK(r.ids == Ids{"x", "y"});
    CHECK(f.all_calls == 1);
    CHECK(f.group_calls == 0);
    CHECK(f.scope_calls == 0);
}

TEST_CASE("sync resolve: a group asks the store for the id after the prefix; and a degraded store aborts",
          "[server][software_sync][security]") {
    Fakes f;
    f.group = Ids{"m1", "m2"};
    const auto ok = ss::resolve_targets({DispatchArm::Group, "group:finance"}, authz::VisibleSet{}, f.expansion());
    CHECK(ok.status == ss::Resolved::Status::Ok);
    CHECK(ok.ids == Ids{"m1", "m2"});
    CHECK(f.last_group == "finance");

    // A group that genuinely has no members is an empty Ok, not an abort...
    f.group = Ids{};
    const auto empty = ss::resolve_targets({DispatchArm::Group, "group:finance"}, authz::VisibleSet{}, f.expansion());
    CHECK(empty.status == ss::Resolved::Status::Ok);
    CHECK(empty.ids.empty());

    // ...but an absent or degraded group store is "could not resolve", never an empty group.
    f.group = std::nullopt;
    const auto bad = ss::resolve_targets({DispatchArm::Group, "group:finance"}, authz::VisibleSet{}, f.expansion());
    CHECK(bad.status == ss::Resolved::Status::Aborted);
    CHECK(bad.detail == "db_degraded");
    CHECK(bad.ids.empty());

    // A Group arm whose expression lost its prefix, or names no id, never reaches the store.
    Fakes g;
    for (const char* expr : {"finance", "group:"}) {
        INFO(expr);
        const auto odd = ss::resolve_targets({DispatchArm::Group, expr}, authz::VisibleSet{}, g.expansion());
        CHECK(odd.status == ss::Resolved::Status::Aborted);
        CHECK(odd.detail == "bad_selector");
        CHECK(odd.ids.empty());
    }
    CHECK(g.group_calls == 0);
}

TEST_CASE("sync resolve: a scope is invalid; aborted; or matched - and only matched is Ok",
          "[server][software_sync][security]") {
    const ss::Selector sel{DispatchArm::Scope, R"(tag:prod AND ostype == "linux")"};
    Fakes f;

    f.scope = {.matched = Ids{"a", "b"}};
    const auto ok = ss::resolve_targets(sel, authz::VisibleSet{}, f.expansion());
    CHECK(ok.status == ss::Resolved::Status::Ok);
    CHECK(ok.ids == Ids{"a", "b"});
    CHECK(f.last_expr == sel.expr);

    f.scope = {.matched = Ids{}}; // matched nothing: a real, empty answer
    const auto none = ss::resolve_targets(sel, authz::VisibleSet{}, f.expansion());
    CHECK(none.status == ss::Resolved::Status::Ok);
    CHECK(none.ids.empty());

    f.scope = {.parse_error = "unexpected token"};
    const auto invalid = ss::resolve_targets(sel, authz::VisibleSet{}, f.expansion());
    CHECK(invalid.status == ss::Resolved::Status::InvalidScope);
    CHECK(invalid.detail == "unexpected token");
    CHECK(invalid.ids.empty());

    f.scope = {.abort_detail = "owner_check_failed"};
    const auto aborted = ss::resolve_targets(sel, authz::VisibleSet{}, f.expansion());
    CHECK(aborted.status == ss::Resolved::Status::Aborted); // NOT an empty Ok
    CHECK(aborted.detail == "owner_check_failed");
    CHECK(aborted.ids.empty());
    CHECK_FALSE(aborted.abort_permanent);

    f.scope = {.abort_detail = "result_set_unusable", .abort_permanent = true};
    const auto permanent = ss::resolve_targets(sel, authz::VisibleSet{}, f.expansion());
    CHECK(permanent.status == ss::Resolved::Status::Aborted);
    CHECK(permanent.abort_permanent);

    f.scope = {}; // aborted with no reason given
    const auto unknown = ss::resolve_targets(sel, authz::VisibleSet{}, f.expansion());
    CHECK(unknown.status == ss::Resolved::Status::Aborted);
    CHECK(unknown.detail == "unknown");
}

TEST_CASE("sync resolve: an abort still reports the caller's filter state; with no ids",
          "[server][software_sync][security]") {
    Fakes f;
    f.group = std::nullopt;
    const auto confined = ss::resolve_targets({DispatchArm::Group, "group:g"}, visible_of({"a"}), f.expansion());
    CHECK(confined.status == ss::Resolved::Status::Aborted);
    CHECK_FALSE(confined.caller_unfiltered);
    CHECK(confined.ids.empty());
    const auto open = ss::resolve_targets({DispatchArm::Group, "group:g"}, authz::VisibleSet{}, f.expansion());
    CHECK(open.caller_unfiltered);
}

TEST_CASE("sync resolve: an unreadable visibility is Aborted with nothing expanded - never an "
          "empty Ok",
          "[server][software_sync][security]") {
    const ss::Selector arms[] = {{DispatchArm::Ids, "h"},
                                 {DispatchArm::Broadcast, "__all__"},
                                 {DispatchArm::Group, "group:finance"},
                                 {DispatchArm::Scope, R"(ostype == "windows")"}};
    for (const auto& sel : arms) {
        INFO(dispatch_arm_label(sel.arm));
        Fakes f;
        const auto r = ss::resolve_targets(sel, authz::deny_all(), f.expansion(), true);
        CHECK(r.status == ss::Resolved::Status::Aborted);
        CHECK(r.detail == "visibility_unreadable");
        CHECK_FALSE(r.abort_permanent);
        CHECK(r.ids.empty());
        CHECK(f.reads() == 0);
    }
}

TEST_CASE("sync resolve: no target; or an unwired store read; is Aborted - never an empty Ok",
          "[server][software_sync][security]") {
    Fakes f;
    const auto none = ss::resolve_targets({DispatchArm::None, ""}, authz::VisibleSet{}, f.expansion());
    CHECK(none.status == ss::Resolved::Status::Aborted);
    CHECK(none.ids.empty());
    CHECK(f.reads() == 0);

    const ss::Expansion unwired{}; // every callable empty
    for (const auto& sel : {ss::Selector{DispatchArm::Broadcast, "__all__"},
                            ss::Selector{DispatchArm::Group, "group:g"},
                            ss::Selector{DispatchArm::Scope, "ostype == \"linux\""}}) {
        INFO(dispatch_arm_label(sel.arm));
        const auto r = ss::resolve_targets(sel, authz::VisibleSet{}, unwired);
        CHECK(r.status == ss::Resolved::Status::Aborted);
        CHECK(r.detail == "unwired");
        CHECK(r.ids.empty());
    }
    // A named device needs no store, so an unwired expansion does not stop it.
    CHECK(ss::resolve_targets({DispatchArm::Ids, "h"}, authz::VisibleSet{}, unwired).status ==
          ss::Resolved::Status::Ok);
}

// ── fan-out: one command id, honest counts ────────────────────────────────────────

namespace {

// Records every step so a test can prove the order, the single id and who was attempted.
struct FanOutProbe {
    int minted = 0;
    int prepared = 0;
    std::string prepared_with;
    Ids attempted;
    std::vector<std::string> frames; // the command each send saw
    std::function<bool(const std::string&)> accept = [](const std::string&) { return true; };
    bool classifiable = true;

    ss::DispatchResult run(const Ids& ids) {
        return ss::fan_out(
            ids,
            [&] {
                ++minted;
                return std::string("cmd-") + std::to_string(minted);
            },
            [&](const std::string& command_id) -> std::optional<std::string> {
                ++prepared;
                prepared_with = command_id;
                if (!classifiable)
                    return std::nullopt;
                return "frame:" + command_id;
            },
            [&](const std::string& id, const std::string& frame) {
                attempted.push_back(id);
                frames.push_back(frame);
                return accept(id);
            });
    }
};

} // namespace

TEST_CASE("sync fan_out: ONE command id is minted; prepared once and shared by every send",
          "[server][software_sync]") {
    FanOutProbe p;
    const auto r = p.run({"a", "b", "c"});
    CHECK(p.minted == 1);
    CHECK(p.prepared == 1);
    CHECK(p.prepared_with == "cmd-1");
    CHECK(r.command_id == "cmd-1");
    CHECK(r.sent == 3);
    CHECK(p.attempted == Ids{"a", "b", "c"}); // input order
    CHECK(p.frames == std::vector<std::string>(3, "frame:cmd-1")); // the same command each time
}

TEST_CASE("sync fan_out: sent counts accepted frames only and a refusal does not stop the loop",
          "[server][software_sync]") {
    FanOutProbe p;
    p.accept = [](const std::string& id) { return id != "b" && id != "d"; };
    const auto r = p.run({"a", "b", "c", "d", "e"});
    CHECK(r.sent == 3);
    CHECK(p.attempted == Ids{"a", "b", "c", "d", "e"}); // every id was tried
    CHECK(r.command_id == "cmd-1");                     // the id was used even though some were refused

    FanOutProbe none;
    none.accept = [](const std::string&) { return false; };
    const auto nothing = none.run({"a", "b"});
    CHECK(nothing.sent == 0);
    CHECK(nothing.command_id == "cmd-1");
    CHECK(none.attempted.size() == 2);
}

TEST_CASE("sync fan_out: an empty id list sends nothing and mints no id", "[server][software_sync]") {
    FanOutProbe p;
    const auto r = p.run({});
    CHECK(r.sent == 0);
    CHECK(r.command_id.empty());
    CHECK(p.minted == 0);
    CHECK(p.prepared == 0);
    CHECK(p.attempted.empty());
}

TEST_CASE("sync fan_out: a command that cannot be built sends nothing and reports no id",
          "[server][software_sync]") {
    FanOutProbe p;
    p.classifiable = false;
    const auto r = p.run({"a", "b"});
    CHECK(p.prepared == 1);
    CHECK(r.sent == 0);
    CHECK(r.command_id.empty()); // the per-device route relies on an empty id here
    CHECK(p.attempted.empty());
}

TEST_CASE("sync fan_out: a single id behaves as the per-device push", "[server][software_sync]") {
    FanOutProbe p;
    const auto r = p.run({"only"});
    CHECK(r.sent == 1);
    CHECK(r.command_id == "cmd-1");
    FanOutProbe q;
    q.accept = [](const std::string&) { return false; };
    const auto refused = q.run({"only"});
    CHECK(refused.sent == 0);
    CHECK(refused.command_id == "cmd-1"); // route maps sent==0 to "not reachable"
}
