/**
 * test_guardian_guard_page_real_gate_authz.cpp -- GET /fragments/guardian/guard/{id}/page over the
 * REAL AuthRoutes gates, a real Postgres RbacStore, ManagementGroupStore, ApiTokenStore,
 * TagStore, GuaranteedStateStore, BaselineStore and AuditStore (S3, #4041).
 *
 * Why a new file and not the Harness in test_guardian_routes.cpp: that harness injects a fake
 * `perm_fn` ("mirror production") that grants everything except a denied list, so it cannot show a
 * confined caller, which gate a route is on, or which denial row is written. It stays the
 * coverage for everything it already covers (including the degraded-store placeholder: G10 is
 * deliberately not re-written here). Pattern: test_workflow_executions_real_gate_authz.cpp.
 *
 * Disclosed fakes, and only these: the registry (`agents_json` is the fixed JSON production's
 * `registry_.to_json()` produces in shape) and the audit SEAM (`audit_fn` persists to the real
 * AuditStore). The gate, stores, session resolution and handlers are real.
 *
 * Wiring. The route's new read gate is supplied through a setter on GuardianRoutes (design 2.2,
 * `set_list_read_fn`). That setter does not exist at the red commit, so `wire_list_read` below
 * calls it only when it exists (a `requires` check): the fixture compiles and runs both before
 * and after the change without a test edit, and at the red commit the cases that need the new
 * gate fail on the route's behaviour (a group-only caller is refused), not on a missing symbol.
 * If the fix names the setter differently, update the one line in `wire_list_read`.
 *
 * Today (red): the page is on the bare global `perm_fn_`, so a group-only caller is refused and
 * the page is built from the whole fleet. Cases marked PIN already hold today and exist so the
 * fix cannot move them by accident.
 */

#include "audit_store.hpp"
#include "auth_routes.hpp"
#include "baseline_store.hpp"
#include "guaranteed_state_store.hpp"
#include "guardian_routes.hpp"
#include "pg/pg_pool.hpp"
#include "tag_store.hpp"
#include "test_response_execution_authz_pg_helper.hpp"
#include "test_route_sink.hpp"

#include "../test_helpers.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <initializer_list>
#include <iterator>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>

#ifndef YUZU_TEST_GOLDEN_DIR
#error "YUZU_TEST_GOLDEN_DIR must be injected by tests/meson.build (the server_test_exe cpp_args block)."
#endif

using namespace yuzu::server;
using nlohmann::json;

namespace {

yuzu::test::PgTestTemplate s3_guard_tpl{"s3_guard_page_authz", [](const std::string& dsn) {
    pg::PgPool pool{{.conninfo = dsn, .size = 1}};
    RbacStore rbac{pool};
    GuaranteedStateStore gs{pool};
    BaselineStore baselines{pool};
    TagStore tags{pool};
    AuditStore audit{pool};
    if (!rbac.is_open() || !gs.is_open() || !baselines.is_open() || !tags.is_open() ||
        !audit.is_open())
        throw std::runtime_error("s3_guard_page_authz template: a store failed to migrate");
}};

// Markers planted in the Guard definition and the delivering Baseline. A confined page that
// renders the definition carries one of them.
constexpr const char* kGuardId = "g-s3";
constexpr const char* kNameMarker = "GUARD-NAME-MARKER-S3";
constexpr const char* kSeverityMarker = "SEV-MARKER-S3";
constexpr const char* kSpecMarker = "SPEC-MARKER-S3";
constexpr const char* kYamlMarker = "YAML-MARKER-S3";
constexpr const char* kBaselineMarker = "BASELINE-NAME-MARKER-S3";

constexpr const char* kRegistry = R"([
  {"agent_id":"bob-agent","hostname":"bob-host","os":"windows"},
  {"agent_id":"bob-child-agent","hostname":"bob-child-host","os":"windows"},
  {"agent_id":"bob-mac","hostname":"bob-macbook","os":"darwin"},
  {"agent_id":"alice-agent","hostname":"alice-host","os":"windows"},
  {"agent_id":"alice-b-agent","hostname":"alice-b-host","os":"windows"},
  {"agent_id":"zed-mac","hostname":"zed-macbook","os":"darwin"},
  {"agent_id":"frank-a","hostname":"frank-a-host","os":"windows"},
  {"agent_id":"frank-denied","hostname":"frank-denied-host","os":"windows"}
])";

struct RawAuditCall {
    std::string action, result, target_type, target_id, detail;
};

// Calls GuardianRoutes::set_list_read_fn when the fix has added it; see the file header.
template <class Routes, class Fn> void wire_list_read(Routes& routes, Fn fn) {
    if constexpr (requires { routes.set_list_read_fn(fn); })
        routes.set_list_read_fn(std::move(fn));
}

struct Rig {
    yuzu::test::ResponseExecutionAuthzPgRig rig;
    GuaranteedStateStore gs;
    BaselineStore baselines;
    TagStore tags;
    pg::PgPool audit_pool;
    AuditStore audit_store;
    std::unique_ptr<AuthRoutes> auth;
    GuardianRoutes routes;
    yuzu::server::test::TestRouteSink sink; // declared AFTER the route owner it registers

    std::string bob_child_group, frank_group, frank_deny_group, empty_group;
    std::string agents_json{kRegistry};
    std::vector<RawAuditCall> audit_calls;
    bool audit_ok{true}; // false models a sink that cannot persist
    std::string baseline_id{"bl-s3"};

    explicit Rig(const std::string& dsn, bool wire_gate = true)
        : rig{dsn}, gs{rig.pool}, baselines{rig.pool}, tags{rig.pool},
          audit_pool{{.conninfo = dsn, .size = 2}}, audit_store{audit_pool} {
        REQUIRE(gs.is_open());
        REQUIRE(baselines.is_open());
        REQUIRE(tags.is_open());
        REQUIRE(audit_store.is_open());

        // gary: GLOBAL Read + Write + Delete. bob: Read only through his group (and the child
        // group beneath it). hank: group-only Read like bob, but ALSO a global Write + Delete (so a
        // confined page that drew the Edit/Delete controls would show them). erin: Read through a
        // group with no agents (engaged-empty). frank: allow through frank_group, minus a deny role
        // through frank_deny_group. dave: nothing.
        REQUIRE(rig.rbac.create_role({"GuardReaderS3", "", false, 0}).has_value());
        REQUIRE(rig.rbac.set_permission({"GuardReaderS3", "GuaranteedState", "Read", "allow"}).has_value());
        REQUIRE(rig.rbac.create_role({"GuardDenierS3", "", false, 0}).has_value());
        REQUIRE(rig.rbac.set_permission({"GuardDenierS3", "GuaranteedState", "Read", "deny"}).has_value());
        REQUIRE(rig.rbac.create_role({"GuardWriterS3", "", false, 0}).has_value());
        for (const char* op : {"Write", "Delete"})
            REQUIRE(rig.rbac.set_permission({"GuardWriterS3", "GuaranteedState", op, "allow"}).has_value());
        REQUIRE(rig.rbac.assign_role({"user", "gary", "GuardReaderS3"}).has_value());
        REQUIRE(rig.rbac.assign_role({"user", "gary", "GuardWriterS3"}).has_value());
        REQUIRE(rig.rbac.assign_role({"user", "hank", "GuardWriterS3"}).has_value());

        REQUIRE(rig.mgmt.add_member(rig.bob_group, "bob-mac").has_value());
        REQUIRE(rig.mgmt.assign_role({rig.bob_group, "user", "bob", "GuardReaderS3"}).has_value());
        REQUIRE(rig.mgmt.assign_role({rig.bob_group, "user", "hank", "GuardReaderS3"}).has_value());

        ManagementGroup child;
        child.name = "Bob-Child-S3";
        child.parent_id = rig.bob_group;
        child.membership_type = "static";
        auto child_id = rig.mgmt.create_group(child);
        REQUIRE(child_id.has_value());
        bob_child_group = *child_id;
        REQUIRE(rig.mgmt.add_member(bob_child_group, "bob-child-agent").has_value());

        empty_group = rig.make_group("Empty-S3");
        REQUIRE(rig.mgmt.assign_role({empty_group, "user", "erin", "GuardReaderS3"}).has_value());

        frank_group = rig.make_group("Frank-S3");
        frank_deny_group = rig.make_group("Frank-Deny-S3");
        REQUIRE(rig.mgmt.add_member(frank_group, "frank-a").has_value());
        REQUIRE(rig.mgmt.add_member(frank_group, "frank-denied").has_value());
        REQUIRE(rig.mgmt.add_member(frank_deny_group, "frank-denied").has_value());
        REQUIRE(rig.mgmt.assign_role({frank_group, "user", "frank", "GuardReaderS3"}).has_value());
        REQUIRE(rig.mgmt.assign_role({frank_deny_group, "user", "frank", "GuardDenierS3"}).has_value());

        for (const char* u : {"gary", "dave", "erin", "frank", "hank"})
            REQUIRE(rig.auth_mgr.upsert_user(u, "correct-horse-battery-staple", auth::Role::user));
        REQUIRE(tags.set_tag("bob-agent", "service", "printers").has_value());

        auth = std::make_unique<AuthRoutes>(rig.cfg, rig.auth_mgr, &rig.rbac, rig.api_tokens.get(),
                                            &audit_store, &rig.mgmt, &tags, nullptr, rig.oidc_mu,
                                            rig.oidc_provider);
        seed();
        register_routes(wire_gate);
    }

    void register_routes(bool wire_gate) {
        auto auth_fn = [this](const httplib::Request& req,
                              httplib::Response& res) -> std::optional<auth::Session> {
            return auth->require_auth(req, res);
        };
        // Production's perm_fn is exactly `require_permission` (server.cpp).
        auto perm_fn = [this](const httplib::Request& req, httplib::Response& res,
                              const std::string& type, const std::string& op) -> bool {
            return auth->require_permission(req, res, type, op);
        };
        auto audit_fn = [this](const httplib::Request& req, const std::string& action,
                               const std::string& result, const std::string& target_type,
                               const std::string& target_id, const std::string& detail) -> bool {
            audit_calls.push_back({action, result, target_type, target_id, detail});
            if (!audit_ok)
                return false;
            httplib::Response scratch;
            auto session = auth->require_auth(req, scratch);
            AuditEvent ev;
            ev.principal = session ? session->username : std::string{};
            ev.action = action;
            ev.result = result;
            ev.target_type = target_type;
            ev.target_id = target_id;
            ev.detail = detail;
            return audit_store.log(ev);
        };
        // The same closure server.cpp builds from require_list_read.
        auto list_read_fn = [this](const httplib::Request& req, httplib::Response& res,
                                   const std::string& type, const std::string& op) -> ListReadGate {
            return auth->require_list_read(req, res, type, op);
        };
        if (wire_gate)
            wire_list_read(routes, list_read_fn);
        routes.register_routes(
            sink, auth_fn, perm_fn, audit_fn,
            [](const std::string&, const httplib::Request&, const nlohmann::json&,
               const nlohmann::json&) {},
            &gs, &baselines, [this]() -> std::string { return agents_json; },
            GuardianRoutes::PushFn{}, nullptr);
    }

    void seed_status(const std::string& event_id, const std::string& agent_id,
                     const std::string& event_type) {
        GuaranteedStateEventRow e;
        e.event_id = event_id;
        e.rule_id = kGuardId;
        e.agent_id = agent_id;
        e.event_type = event_type;
        e.severity = "info";
        e.timestamp = "2026-09-01T00:00:00Z"; // far past: outside the page's 7-day activity window
        e.agent_ns = yuzu::test::iso8601_to_ns(e.timestamp);
        REQUIRE(gs.insert_event(e).has_value());
    }

    // One Guard delivered by a DEPLOYED Baseline, and census rows for six devices. Fleet view:
    // 6 status rows (compliant: bob-child, alice, alice-b, frank-a; drifted: bob, frank-denied)
    // plus 2 not-implemented folds (bob-mac and zed-mac, darwin: the registry-change Guard is
    // Windows-only) = 8 device(s), 4 compliant = 50%. Bob's scope (his group, its child group and
    // bob-mac): bob (drifted), bob-child (compliant) = 2 device(s), 1 compliant = 50%. bob-mac is
    // in his scope but is never shown: the reduced page carries no not-implemented row (SEC-2).
    void seed() {
        GuaranteedStateRuleRow r;
        r.rule_id = kGuardId;
        r.name = kNameMarker;
        r.yaml_source = std::string("apiVersion: yuzu.io/v1alpha1\nkind: GuaranteedStateRule\n# ") +
                        kYamlMarker + "\n";
        r.version = 1;
        r.enabled = true;
        r.enforcement_mode = "enforce";
        r.severity = kSeverityMarker;
        r.os_target = ""; // every OS, so the darwin agents are in the target set
        r.spec_json = std::string(R"({"spark":{"type":"registry-change","params":{}},)") +
                      R"("assertion":{"type":"registry-value-equals","params":{"hive":"HKLM",)" +
                      R"("key":"SOFTWARE\\YuzuTest","value_name":"Flag","value_type":"REG_DWORD",)" +
                      R"("expected":")" + kSpecMarker + R"("}},"remediation":{"type":"alert-only"}})";
        r.created_at = "2026-06-05T12:00:00Z";
        r.updated_at = "2026-06-05T12:00:00Z";
        r.created_by = "alice";
        r.updated_by = "alice";
        REQUIRE(gs.create_rule(r));

        Baseline b;
        b.baseline_id = baseline_id;
        b.name = kBaselineMarker;
        b.lifecycle = kBaselineDeployed;
        b.deployed_snapshot = std::string("[\"") + kGuardId + "\"]";
        REQUIRE(baselines.create_baseline(b));
        REQUIRE(baselines.set_members(baseline_id, {kGuardId}));

        seed_status("e1", "bob-agent", "drift.detected");
        seed_status("e2", "bob-child-agent", "guard.compliant");
        seed_status("e3", "alice-agent", "guard.compliant");
        seed_status("e4", "alice-b-agent", "guard.compliant");
        seed_status("e5", "frank-a", "guard.compliant");
        seed_status("e6", "frank-denied", "drift.detected");
    }

    std::string mint(const std::string& user, const std::string& service = {}) {
        const auto expires = std::chrono::duration_cast<std::chrono::seconds>(
                                 std::chrono::system_clock::now().time_since_epoch())
                                 .count() +
                             3600;
        auto t = rig.api_tokens->create_token("s3-guard", user, expires, service);
        REQUIRE(t.has_value());
        return *t;
    }

    struct Resp {
        int status{0};
        std::string body;
        bool audit_failed_header{false}; // `Sec-Audit-Failed: true` present
    };
    Resp get(const std::string& token, const std::string& path) {
        std::unordered_map<std::string, std::string> hdrs;
        if (!token.empty())
            hdrs = {{"Authorization", "Bearer " + token}};
        auto res = sink.dispatch("GET", path, {}, "application/json", hdrs);
        REQUIRE(res);
        return {res->status, res->body, res->get_header_value("Sec-Audit-Failed") == "true"};
    }
    Resp page(const std::string& token) {
        return get(token, std::string("/fragments/guardian/guard/") + kGuardId + "/page");
    }

    std::vector<AuditEvent> audit_rows(const std::string& action) {
        std::vector<AuditEvent> out;
        AuditQuery q;
        q.action = action;
        q.limit = 1000;
        auto rows = audit_store.query(q);
        REQUIRE(rows.has_value());
        for (const auto& row : *rows)
            if (row.action == action)
                out.push_back(row);
        return out;
    }
};

bool has_none_of(const std::string& body, std::initializer_list<const char*> needles) {
    return std::none_of(needles.begin(), needles.end(),
                        [&](const char* n) { return body.find(n) != std::string::npos; });
}

bool has_all_of(const std::string& body, std::initializer_list<const char*> needles) {
    return std::all_of(needles.begin(), needles.end(),
                       [&](const char* n) { return body.find(n) != std::string::npos; });
}

// Everything that belongs to an agent outside bob's scope, as the page would spell it.
constexpr auto kOutsideBob = {"alice-agent", "alice-host", "alice-b-agent", "alice-b-host", "zed-mac",
                              "zed-macbook", "frank-a", "frank-denied"};

// Same shape as test_dex_dashboard_golden.cpp's check_golden, minus its DEX-only invariants (the
// page has no volatile text: ids, hostnames and event timestamps are fixed, and the 7-day activity
// window excludes the 2026-09-01 events). Regenerate with YUZU_UPDATE_GOLDEN=1 (which fails the
// run on purpose), then re-run to verify.
void check_golden(const std::string& cell, const std::string& html) {
    const auto dir = std::filesystem::path(YUZU_TEST_GOLDEN_DIR) / "guardian";
    const auto path = dir / (cell + ".html");
    if (std::getenv("YUZU_UPDATE_GOLDEN") != nullptr) {
        std::error_code ec;
        std::filesystem::create_directories(dir, ec);
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        REQUIRE(out.good());
        out << html;
        out.close();
        REQUIRE(out.good());
        FAIL_CHECK("YUZU_UPDATE_GOLDEN=1: (re)wrote " << path.string()
                   << " -- re-run WITHOUT YUZU_UPDATE_GOLDEN to verify it now matches.");
        return;
    }
    std::ifstream in(path, std::ios::binary);
    if (!in.good()) {
        FAIL_CHECK("golden file missing: " << path.string()
                   << " -- run with YUZU_UPDATE_GOLDEN=1 at the RED commit to create it, then re-run.");
        return;
    }
    std::string expected((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    CHECK(html == expected);
}

} // namespace

// G1 + the child-group edge. Red today: 403 (the bare gate is a global-only check).
TEST_CASE("guard page: a group-only caller sees exactly its own devices",
          "[guardian][guard_page][authz][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, s3_guard_tpl);
    Rig r{db.dsn()};

    auto res = r.page(r.mint("bob"));
    REQUIRE(res.status == 200);
    // His group's device and the device only in the CHILD group.
    CHECK(has_all_of(res.body, {"bob-host", "bob-child-host", "bob-agent", "bob-child-agent"}));
    CHECK(has_none_of(res.body, kOutsideBob));
}

// G2 (SEC-2/AR-2). The not-implemented fold derives rows from the REGISTRY and only for a DEPLOYED
// Guard, filtered by the Guard's OS target, so a row there tells a confined caller the Guard sits
// in a deployed Baseline and which OS it targets: facts the reduced page otherwise withholds and
// that the REST and MCP twins never give. The reduced page carries no such row, in scope or not.
TEST_CASE("guard page: a confined page carries no not-implemented row",
          "[guardian][guard_page][authz][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, s3_guard_tpl);
    Rig r{db.dsn()};

    auto res = r.page(r.mint("bob"));
    REQUIRE(res.status == 200);
    CHECK(res.body.find("bob-host") != std::string::npos); // positive control: a status row
    CHECK(has_none_of(res.body, {"bob-mac", "bob-macbook", "zed-mac", "zed-macbook",
                                 "not yet implemented", "Not impl", "Not implemented"}));

    // The global page still folds them in (and is pinned byte-for-byte by the golden).
    auto global = r.page(r.mint("gary"));
    REQUIRE(global.status == 200);
    CHECK(has_all_of(global.body, {"bob-macbook", "zed-macbook", "not yet implemented"}));
}

// G3. Tallies and the percentage are over exactly the visible rows.
TEST_CASE("guard page: tallies and percentage are over the visible rows only",
          "[guardian][guard_page][authz][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, s3_guard_tpl);
    Rig r{db.dsn()};

    auto res = r.page(r.mint("bob"));
    REQUIRE(res.status == 200);
    // 2 devices, 1 compliant: 50%. The fleet is 8 devices.
    CHECK(res.body.find("50%<small>compliant &middot; 2 device(s)</small>") != std::string::npos);
    CHECK(has_none_of(res.body, {"8 device(s)", "3 device(s)"}));
    // The filter chips carry the same counts: All 2, Compliant 1, and no Not impl chip.
    CHECK(res.body.find(">All 2<") != std::string::npos);
    CHECK(res.body.find(">Compliant 1<") != std::string::npos);
    CHECK(res.body.find("Not impl") == std::string::npos);
}

// G4. A confined caller gets the reduced page: no definition, no activity, no controls.
TEST_CASE("guard page: a confined caller gets no definition, no activity tile and no controls",
          "[guardian][guard_page][authz][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, s3_guard_tpl);
    Rig r{db.dsn()};

    // hank is group-only for Read but holds a GLOBAL Write + Delete: the render-time probes pass,
    // so a page that drew its controls for him would show them.
    for (const char* user : {"bob", "hank"}) {
        INFO(user);
        auto res = r.page(r.mint(user));
        REQUIRE(res.status == 200);
        CHECK(res.body.find(kGuardId) != std::string::npos); // the id is the title
        CHECK(has_none_of(res.body, {kNameMarker, kSeverityMarker, kSpecMarker, kYamlMarker,
                                     kBaselineMarker, "/guardian/baseline/"}));
        CHECK(has_none_of(res.body, {"Enforce", "Observe", "What it checks", "Delivered by"}));
        CHECK(has_none_of(res.body, {"Drift detected", "Last activity"})); // the fleet-wide 7-day tile
        CHECK(has_none_of(res.body, {"data-gp-act=\"edit\"", "data-gp-act=\"delete\"",
                                     "/enabled?value="}));
    }
}

// Engaged-empty (rulings 3.2): a group role whose group holds no agents is deny-all, never the
// fleet. The page renders (the caller IS admitted), with no device and a zero tally.
TEST_CASE("guard page: an engaged-empty scope shows no device and never the fleet tally",
          "[guardian][guard_page][authz][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, s3_guard_tpl);
    Rig r{db.dsn()};

    auto res = r.page(r.mint("erin"));
    REQUIRE(res.status == 200);
    CHECK(has_none_of(res.body, {"bob-host", "alice-host", "frank-a-host", "zed-macbook",
                                 "bob-macbook", "8 device(s)", "50%", kNameMarker}));
    CHECK(res.body.find("No device reports yet.") != std::string::npos);
}

// Deny subtracts from an allow (rulings 3.2).
TEST_CASE("guard page: a deny role subtracts a device from the allow",
          "[guardian][guard_page][authz][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, s3_guard_tpl);
    Rig r{db.dsn()};

    auto res = r.page(r.mint("frank"));
    REQUIRE(res.status == 200);
    CHECK(res.body.find("frank-a-host") != std::string::npos);
    CHECK(has_none_of(res.body, {"frank-denied", "bob-host", "alice-host"}));
    CHECK(res.body.find("100%<small>compliant &middot; 1 device(s)</small>") != std::string::npos);
}

// G5. PIN once the golden is captured at the red commit: a global caller's page is byte-identical
// to today's. Gary holds Read, Write and Delete globally, so the Edit and Delete controls are in
// the pinned bytes.
TEST_CASE("guard page: PIN - a global caller's page is byte-identical to the pre-change output",
          "[guardian][guard_page][authz][golden][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, s3_guard_tpl);
    Rig r{db.dsn()};

    auto res = r.page(r.mint("gary"));
    REQUIRE(res.status == 200);
    // Structural facts that must hold whatever the golden says: the whole fleet, the definition.
    CHECK(has_all_of(res.body, {kNameMarker, "alice-host", "zed-macbook", "bob-host",
                                "8 device(s)", "data-gp-act=\"edit\"", "data-gp-act=\"delete\""}));
    check_golden("s3_guard_page__global", res.body);
}

// G6a. PIN (holds today): no grant is a 403 with the `auth.permission_required` denial row. The
// action name does not change with the new gate (only the detail text does).
TEST_CASE("guard page: PIN - no grant is refused with an auth.permission_required row",
          "[guardian][guard_page][authz][audit][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, s3_guard_tpl);
    Rig r{db.dsn()};

    auto res = r.page(r.mint("dave"));
    CHECK(res.status == 403);
    CHECK(has_none_of(res.body, {kNameMarker, "bob-host", "alice-host"}));
    auto denied = r.audit_rows("auth.permission_required");
    REQUIRE(denied.size() == 1);
    CHECK(denied[0].principal == "dave");
    CHECK(denied[0].result == "denied");
    CHECK(r.audit_rows("guaranteed_state.rule.view").empty()); // a refusal is not a served view
}

// G6b. PIN (holds today): a service-scoped token is refused before the gate, with the fragment
// denial row.
TEST_CASE("guard page: PIN - a service-scoped token is refused with the fragment denial row",
          "[guardian][guard_page][authz][audit][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, s3_guard_tpl);
    Rig r{db.dsn()};

    auto res = r.page(r.mint("bob", "printers"));
    CHECK(res.status == 403);
    CHECK(has_none_of(res.body, {kNameMarker, "bob-host"}));
    auto denied = r.audit_rows("guaranteed_state.fragment.access_denied");
    REQUIRE(denied.size() == 1);
    CHECK(denied[0].result == "denied");
}

// G7. The view audit row is written for both shapes; the confined one says so.
// The global half passes today (the row exists); the confined half is red (403, no row).
TEST_CASE("guard page: guaranteed_state.rule.view is audited for both shapes, the confined one marked",
          "[guardian][guard_page][authz][audit][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, s3_guard_tpl);
    Rig r{db.dsn()};

    SECTION("global caller") {
        REQUIRE(r.page(r.mint("gary")).status == 200);
        auto rows = r.audit_rows("guaranteed_state.rule.view");
        REQUIRE(rows.size() == 1);
        CHECK(rows[0].principal == "gary");
        CHECK(rows[0].target_id == kGuardId);
        CHECK(rows[0].detail.find("scope=confined") == std::string::npos);
    }
    SECTION("confined caller") {
        REQUIRE(r.page(r.mint("bob")).status == 200);
        auto rows = r.audit_rows("guaranteed_state.rule.view");
        REQUIRE(rows.size() == 1);
        CHECK(rows[0].principal == "bob");
        CHECK(rows[0].target_id == kGuardId);
        CHECK(rows[0].detail.find("scope=confined agents=2") != std::string::npos);
    }
}

// SEC-3 (ruling: confined page only). A view row that cannot persist still renders the confined
// page (set-and-proceed) but says so in `Sec-Audit-Failed: true`. The global page is unchanged:
// it renders and sets no header.
TEST_CASE("guard page: a failed view audit sets Sec-Audit-Failed on the confined page only",
          "[guardian][guard_page][authz][audit][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, s3_guard_tpl);
    Rig r{db.dsn()};
    r.audit_ok = false;

    SECTION("confined caller: rendered, header set") {
        auto res = r.page(r.mint("bob"));
        CHECK(res.status == 200);
        CHECK(res.body.find("bob-host") != std::string::npos);
        CHECK(res.audit_failed_header);
    }
    SECTION("global caller: rendered, unchanged, no header") {
        auto res = r.page(r.mint("gary"));
        CHECK(res.status == 200);
        CHECK(res.body.find("8 device(s)") != std::string::npos);
        CHECK_FALSE(res.audit_failed_header);
    }
}

// QE-2. RBAC off is the default configuration: the list-read gate answers unfiltered for a
// legacy administrator, so the page is the full (global) page and the view row is not marked.
TEST_CASE("guard page: with RBAC off a legacy administrator gets the full page",
          "[guardian][guard_page][authz][audit][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, s3_guard_tpl);
    Rig r{db.dsn()};
    r.rig.rbac.set_rbac_enabled(false);

    auto res = r.page(r.mint("bob")); // bob's legacy role is admin
    REQUIRE(res.status == 200);
    CHECK(has_all_of(res.body, {kNameMarker, "alice-host", "zed-macbook", "8 device(s)"}));
    auto rows = r.audit_rows("guaranteed_state.rule.view");
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].detail.find("scope=confined") == std::string::npos);
}

// G7b. An unknown guard id for a confined caller: the existence answer is the same one the REST
// twin gives, and the view is audited like any other confined view, with zero devices.
TEST_CASE("guard page: PIN - an unknown guard id for a confined caller is the not-found page, audited with agents=0",
          "[guardian][guard_page][authz][audit][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, s3_guard_tpl);
    Rig r{db.dsn()};

    auto res = r.get(r.mint("bob"), "/fragments/guardian/guard/g-no-such-guard/page");
    CHECK(res.status == 200);
    CHECK(res.body.find("Guard not found") != std::string::npos);
    CHECK(has_none_of(res.body, {kNameMarker, kBaselineMarker, "bob-host", "alice-host"}));

    auto rows = r.audit_rows("guaranteed_state.rule.view");
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].principal == "bob");
    CHECK(rows[0].target_id == "g-no-such-guard");
    CHECK(rows[0].detail.find("scope=confined agents=0") != std::string::npos);
}

// G8. An unwired list-read gate must refuse, never fall through to an ungated render. Red today:
// the page has no such gate, so a global holder is served the full page.
TEST_CASE("guard page: an unwired list-read gate is a 503, never an ungated page",
          "[guardian][guard_page][authz][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, s3_guard_tpl);
    Rig r{db.dsn(), /*wire_gate=*/false};

    auto res = r.page(r.mint("gary"));
    CHECK(res.status == 503);
    CHECK(has_none_of(res.body, {kNameMarker, "alice-host", "bob-host", "zed-macbook"}));
}

// G9. PIN (holds today): every other Guardian read fragment stays global-only, so a group-only
// caller is refused there. #3238 flips each one knowingly, not by accident.
TEST_CASE("guardian fragments: PIN - a group-only caller is refused on every other read fragment",
          "[guardian][guard_page][authz][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, s3_guard_tpl);
    Rig r{db.dsn()};
    const auto bob = r.mint("bob");

    for (const std::string& path : {std::string("/fragments/guardian/events"),
                                    std::string("/fragments/guardian/status"),
                                    std::string("/fragments/guardian/guards"),
                                    std::string("/fragments/guardian/baselines"),
                                    "/fragments/guardian/baseline/" + r.baseline_id + "/page"}) {
        INFO(path);
        auto res = r.get(bob, path);
        CHECK(res.status == 403);
        CHECK(has_none_of(res.body, {kNameMarker, kBaselineMarker, "alice-host", "alice-agent"}));
    }
}
