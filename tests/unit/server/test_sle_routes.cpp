/// @file test_sle_routes.cpp
/// Tests for the /api/v1/sle/* in-server SLE surface (ADR-3018; the discovery
/// half kept in-server per "Placement under ADR-1005") — driven in-process
/// through TestRouteSink (no httplib acceptor, #438). Two routes:
///   * GET  /sle/agents/{id} — the raw per-agent detected-licence DRILL: scoped
///     gate (in-scope 200 / out-of-scope 403, D-4), the per-open behavioural audit
///     (sle.agent.view) that FAILS CLOSED (503 + Sec-Audit-Failed) on a persist
///     failure (G-2), and 503-on-degrade (never an empty 200, Decision 4).
///   * DELETE /sle/agents/{id} — the audited durable-erasure trigger: ONE scoped
///     `Decommission:Delete` securable (ADR-3018 Decision 9, amended Wave 7 PR7.2 —
///     replacing the old SoftwareLicensing:Delete AND Inventory:Delete AND
///     GuaranteedState:Delete conjunction, which stopped scaling once a fourth
///     securable, Forensics, joined the cascade), AUDIT-BEFORE-ERASE fail-closed, and
///     honest outcome (r.ok() → 200 decommissioned; a Failed store → 500).
/// Plus the SoftwareLicensing/Decommission D-9 securable matrix, the G-1 fail-closed
/// primitive, and one [pg] end-to-end drill through a real SoftwareLicensingStore.
///
/// The posture/compliance reads (`/sle/summary`, `/sle/licenses`) and the fan-out
/// list are the SAM UCE module's interpretation surface — not built in-server, so
/// not tested here. The discovery read's MCP twin (`query_software_licenses`) is
/// covered by the `[mcp][sle]` cases in test_mcp_server.cpp — the scoped-gate
/// confinement, the fail-closed-when-unwired posture, the store-unavailable /
/// degrade A4 errors, and the Decision-11 user_ref/user_scope PII omission that
/// distinguishes the twin from this audited REST drill.

#include "sle_routes.hpp"
#include "test_route_sink.hpp"

#include "agent_decommission.hpp" // DecommissionResult (the DELETE route)
#include "audit_store.hpp"
#include "auth_routes.hpp" // the REAL scoped gate (S1 route pin)
#include "oidc_provider.hpp"
#include "tag_store.hpp"
#include "device_ci_read_gate.hpp" // kOrderingRetryAfterMs
#include "management_group_store.hpp"
#include "rbac_store.hpp"
#include "software_licensing_store.hpp"

#include "pg/pg_pool.hpp"
#include "../test_helpers.hpp"
#include "test_api_token_pg_helper.hpp" // ApiTokenStorePg
#include "test_mgmt_group_pg_helper.hpp" // PG-backed ManagementGroupStore

#include <yuzu/server/auth.hpp>
#include <yuzu/server/server.hpp> // Config (AuthRoutes ctor)

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <shared_mutex>
#include <stdexcept>
#include <string>
#include <vector>

using namespace yuzu::server;
using nlohmann::json;

namespace {

bool contains(const std::string& hay, const std::string& needle) {
    return hay.find(needle) != std::string::npos;
}

AgentLicenseRow lic(std::string product, std::string state) {
    AgentLicenseRow r;
    r.product = std::move(product);
    r.state = std::move(state);
    r.user_scope = "machine";
    return r;
}

/// Build a DecommissionResult with one Deleted store (a confirmed erasure).
DecommissionResult ok_result() {
    DecommissionResult r;
    r.agent_id = "a";
    r.deleted = 1;
    r.stores.push_back({"software_licensing", DecommissionOutcome::Deleted, ""});
    return r;
}

/// Build a DecommissionResult with a non-throwing Failed store (a rolled-back
/// PG DELETE) — ok() is false, the DELETE route must answer 500, never 200.
DecommissionResult partial_result() {
    DecommissionResult r;
    r.agent_id = "a";
    r.deleted = 1;
    r.failed = 1;
    r.stores.push_back({"inventory", DecommissionOutcome::Deleted, ""});
    r.stores.push_back({"software_licensing", DecommissionOutcome::Failed, "txn rolled back"});
    return r;
}

// ── Route harness — all providers injected, every flag re-read per call ──────────
struct SleHarness {
    yuzu::server::test::TestRouteSink sink;
    SleRoutes routes;

    bool allow_scoped_all = false;          // scoped gate admits every agent
    std::vector<std::string> scoped_agents; // ...or just these agents (D-4 in-scope set)
    // "type|op" pairs the principal does NOT hold — denied regardless of scope. Models
    // an operator-authored custom role (the erase conjunction's whole point: the seeded
    // roles hold both securables, a custom one need not).
    std::vector<std::string> denied_perms;
    bool degrade_agent = false;
    bool audit_should_fail = false;
    std::string audit_fail_result; // fail only rows whose result equals this (e.g. "success")

    std::vector<AgentLicenseRow> agent_rows;
    DecommissionResult decommission_result{}; // returned by the injected cascade
    // When set, the route runs THIS instead of returning `decommission_result` (a real cascade).
    std::function<DecommissionResult(const std::string&)> decommission_override;

    std::vector<std::string> audits;     // "action|result"
    std::vector<std::string> audit_full; // "action|result|target_type|target_id"
    std::vector<std::string> audit_detail; // the detail text of each audit row, same order
    // The (securable_type, operation, agent_id) each SCOPED gate check was ASKED —
    // recorded so a wrong-securable / wrong-op / wrong-scope regression is caught.
    std::vector<std::string> scoped_calls; // "type|op|agent_id"

    SleHarness() {
        auto scoped = [this](const httplib::Request&, httplib::Response& res,
                             const std::string& type, const std::string& op,
                             const std::string& agent_id) {
            scoped_calls.push_back(type + "|" + op + "|" + agent_id);
            bool ok = allow_scoped_all;
            for (const auto& a : scoped_agents)
                if (a == agent_id)
                    ok = true;
            for (const auto& d : denied_perms) // a permission the role simply lacks
                if (d == type + "|" + op)
                    ok = false;
            if (!ok) {
                res.status = 403;
                // Mirror production (require_scoped_permission writes an A4 denial body
                // naming the permission). Without a body the "no erasure" assertions
                // below would pass vacuously against an empty string.
                res.set_content(R"({"error":{"code":403,"permission":")" + type + ":" + op +
                                    R"("}})",
                                "application/json");
            }
            return ok;
        };
        auto agents_fn = [this](const std::string&) -> std::optional<std::vector<AgentLicenseRow>> {
            if (degrade_agent)
                return std::nullopt;
            return agent_rows;
        };
        auto decommission = [this](const std::string& id) -> DecommissionResult {
            if (decommission_override)
                return decommission_override(id);
            return decommission_result;
        };
        auto audit = [this](const httplib::Request&, const std::string& a, const std::string& r,
                            const std::string& tt, const std::string& tid,
                            const std::string& detail) {
            audit_detail.push_back(detail);
            audits.push_back(a + "|" + r);
            audit_full.push_back(a + "|" + r + "|" + tt + "|" + tid);
            if (!audit_fail_result.empty() && r == audit_fail_result)
                return false;
            return !audit_should_fail;
        };
        routes.register_routes(sink, scoped, agents_fn, decommission, audit);
    }

    bool audited(const std::string& tok) const {
        for (const auto& a : audits)
            if (a == tok)
                return true;
        return false;
    }
};

bool role_can(RbacStore& s, const std::string& role, const std::string& type,
              const std::string& op) {
    for (const auto& p : s.get_role_permissions(role))
        if (p.securable_type == type && p.operation == op && p.effect == "allow")
            return true;
    return false;
}

// Pre-migrated + seeded template (RbacStore construction runs the migration AND
// seed_defaults). Every store-behaviour case clones this instead of
// re-migrating/re-seeding per test (docs/postgres-store-playbook.md step 7).
yuzu::test::PgTestTemplate rbac_tpl{"rbacstore", [](const std::string& dsn) {
                                        yuzu::server::pg::PgPool pool{{.conninfo = dsn, .size = 1}};
                                        RbacStore store{pool};
                                        if (!store.is_open())
                                            throw std::runtime_error(
                                                "rbac template: store failed to migrate/seed");
                                    }};

// Pre-migrated template for the [pg] end-to-end drill below, which exercises
// SleRoutes against a real SoftwareLicensingStore — not RbacStore.
yuzu::test::PgTestTemplate sle_route_tpl{
    "sleroutes", [](const std::string& dsn) {
        yuzu::server::pg::PgPool pool{{.conninfo = dsn, .size = 1}};
        SoftwareLicensingStore store{pool};
        if (!store.is_open())
            throw std::runtime_error("sle_routes template: store failed to migrate");
    }};

// Full-stack rig for the S1 ROUTE pin: a real RbacStore (enforcement on, seeded ITServiceOwner
// ceiling), a real TagStore, a real ManagementGroupStore, a real ApiTokenStore and a real
// AuthRoutes wired as ServerImpl wires it, so `require_scoped_permission` is the production gate
// and not a stub.
struct ServiceScopeRig {
    Config cfg{};
    auth::AuthManager auth_mgr{};
    yuzu::server::pg::PgPool pool;
    RbacStore rbac;
    yuzu::test::ManagementGroupStorePg mgmt_bundle;
    ManagementGroupStore& mgmt = *mgmt_bundle;
    yuzu::test::ApiTokenStorePg api_tokens;
    TagStore tags;
    yuzu::server::pg::PgPool audit_pool;
    AuditStore audit_store;
    std::shared_mutex oidc_mu;
    std::unique_ptr<oidc::OidcProvider> oidc_provider; // empty
    std::unique_ptr<AuthRoutes> ar;

    explicit ServiceScopeRig(const std::string& dsn)
        : pool{{.conninfo = dsn, .size = 4}}, rbac{pool}, tags{pool},
          audit_pool{{.conninfo = dsn, .size = 2}}, audit_store{audit_pool} {
        REQUIRE(pool.valid());
        REQUIRE(rbac.is_open());
        REQUIRE(tags.is_open());
        REQUIRE(audit_store.is_open());
        rbac.set_rbac_enabled(true); // enforcement in effect: a service token is not legacy-open
        REQUIRE(auth_mgr.upsert_user("minter", "correct-horse-battery-staple", auth::Role::admin));
        ar = std::make_unique<AuthRoutes>(cfg, auth_mgr, &rbac, api_tokens.get(), &audit_store,
                                          &mgmt, &tags, /*analytics_store=*/nullptr, oidc_mu,
                                          oidc_provider);
    }

    std::string group(const std::string& name) {
        ManagementGroup g;
        g.name = name;
        g.membership_type = "static";
        const auto id = mgmt.create_group(g);
        REQUIRE(id.has_value());
        return *id;
    }

    std::string mint_service_token(const std::string& service) {
        const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                             std::chrono::system_clock::now().time_since_epoch())
                             .count();
        const auto raw = api_tokens->create_token("s1-route-pin", "minter", now + 3600, service);
        REQUIRE(raw.has_value());
        return *raw;
    }
};

} // namespace

// ───────────────────── /sle/agents/{id} drill — D-4 scoped gate + G-2 audit ──────

TEST_CASE("sle drill: denied (403) without an in-scope SoftwareLicensing:Read", "[sle_routes]") {
    SleHarness h; // allow_scoped_all=false, empty set → every agent out of scope
    auto res = h.sink.Get("/api/v1/sle/agents/a1");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK_FALSE(contains(res->body, "licenses"));
}

// F3: the drill demands EXACTLY SoftwareLicensing:Read and hands the agent id to
// the SCOPED gate. Without asserting the recorded (type, op, agent_id), a
// wrong-securable/wrong-op regression would pass silently.
TEST_CASE("sle drill: demands exactly SoftwareLicensing:Read via the scoped gate", "[sle_routes]") {
    SleHarness h;
    h.allow_scoped_all = true;
    h.sink.Get("/api/v1/sle/agents/agent-77");
    REQUIRE(h.scoped_calls.size() == 1);
    CHECK(h.scoped_calls[0] == "SoftwareLicensing|Read|agent-77");
}

// #7811: the id reaches the scoped gate's denial audit and `target_id` on the per-open and the
// decommission rows, so an over-long or control-byte id is refused with a 400 before the gate, any
// audit row and the erasure cascade. The gate here admits every device, so a 400 with no gate call
// proves the id check runs first, where an empty audit log is also true of a route that refuses late.
TEST_CASE("sle/agents/{id}: an unsafe agent id answers 400 before the scoped gate or any audit row",
          "[sle_routes][audit]") {
    SleHarness h;
    h.allow_scoped_all = true;
    h.agent_rows = {lic("Office", "licensed")};
    h.decommission_result = ok_result();
    const std::vector<std::string> bad = {std::string(257, 'a'), std::string("dev\0A", 5),
                                          "dev\r\nA", "dev\nA", "dev\tA"};
    for (const auto& id : bad) {
        INFO(id.substr(0, 16));
        for (const auto* verb : {"GET", "DELETE"}) {
            auto res = h.sink.dispatch(verb, "/api/v1/sle/agents/" + id);
            REQUIRE(res);
            CHECK(res->status == 400);
            CHECK(json::parse(res->body)["error"]["message"] == "Invalid device id.");
        }
    }
    CHECK(h.scoped_calls.empty());
    CHECK(h.audits.empty());

    // A 256-byte printable id is safe and does reach the gate, on both verbs.
    const std::string edge(256, 'a');
    CHECK(h.sink.Get("/api/v1/sle/agents/" + edge)->status == 200);
    CHECK(h.sink.Delete("/api/v1/sle/agents/" + edge)->status == 200);
    CHECK(h.scoped_calls.size() == 2);
}

TEST_CASE("sle/agents/{id}: scoped gate — in-scope 200, out-of-scope 403 (D-4)", "[sle][adr0017]") {
    SleHarness h;
    h.scoped_agents = {"agent-in"}; // only this agent is in the operator's scope
    h.agent_rows = {lic("Office", "subscription_active")};

    auto in = h.sink.Get("/api/v1/sle/agents/agent-in");
    REQUIRE(in);
    CHECK(in->status == 200);
    CHECK(contains(in->body, "Office"));

    auto out = h.sink.Get("/api/v1/sle/agents/agent-out");
    REQUIRE(out);
    CHECK(out->status == 403);
    CHECK_FALSE(contains(out->body, "Office")); // no licence data leaked outside scope
}

TEST_CASE("sle/agents/{id}: renders per-user user_scope/user_ref (why the drill is audited)",
          "[sle_routes]") {
    SleHarness h;
    h.allow_scoped_all = true;
    auto row = lic("JetBrains IDEA", "licensed");
    row.user_scope = "user";
    row.user_ref = "a1b2c3d4e5f60718"; // keyed-HMAC pseudonym
    h.agent_rows = {row};
    auto res = h.sink.Get("/api/v1/sle/agents/agent-1");
    REQUIRE(res);
    auto j = json::parse(res->body)["data"];
    CHECK(j["count"] == 1);
    CHECK(j["licenses"][0]["user_scope"] == "user");
    CHECK(j["licenses"][0]["user_ref"] == "a1b2c3d4e5f60718");
}

TEST_CASE("sle/agents/{id}: per-open behavioural audit is emitted (sle.agent.view)", "[sle_routes]") {
    SleHarness h;
    h.allow_scoped_all = true;
    h.agent_rows = {lic("Office", "licensed")};
    auto res = h.sink.Get("/api/v1/sle/agents/agent-9");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    CHECK(h.audited("sle.agent.view|success"));
    // Correct tier + target: Agent-scoped (parity with dex.device.view), not a bare access log.
    bool target_ok = false;
    for (const auto& a : h.audit_full)
        if (a == "sle.agent.view|success|Agent|agent-9")
            target_ok = true;
    CHECK(target_ok);
}

TEST_CASE("sle/agents/{id}: audit FAILS CLOSED — 503 + Sec-Audit-Failed, PII withheld (G-2)",
          "[sle_routes]") {
    SleHarness h;
    h.allow_scoped_all = true;
    h.audit_should_fail = true;
    h.agent_rows = {lic("Office", "licensed")};
    auto res = h.sink.Get("/api/v1/sle/agents/agent-9");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->has_header("Sec-Audit-Failed"));
    CHECK_FALSE(contains(res->body, "Office")); // licence PII never served without durable evidence
}

TEST_CASE("sle/agents/{id}: scoped gate runs BEFORE the audit + read (out-of-scope → no audit)",
          "[sle_routes]") {
    SleHarness h; // scoped gate denies everything (allow_scoped_all=false, empty set)
    h.agent_rows = {lic("Office", "licensed")};
    auto res = h.sink.Get("/api/v1/sle/agents/agent-out");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.audits.empty()); // denied before the per-open audit fires — no read attempted
}

TEST_CASE("sle/agents/{id}: store degrade → 503 + audited failure, never an empty 200",
          "[sle_routes]") {
    SleHarness h;
    h.allow_scoped_all = true;
    h.degrade_agent = true;
    auto res = h.sink.Get("/api/v1/sle/agents/agent-1");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(contains(res->body, "unavailable"));
    // The per-open audit fired on open (before the degraded read); the degrade also
    // records a durable failure-audit (parity with the erasure route's pattern).
    CHECK(h.audited("sle.agent.view|success"));
    CHECK(h.audited("sle.agent.view|failure"));
}

// ─────────────── DELETE /sle/agents/{id} — audited durable-erasure trigger ───────

TEST_CASE("sle erase: scoped Decommission:Delete gate — out-of-scope 403, no erasure",
          "[sle_routes]") {
    SleHarness h; // allow_scoped_all=false → denied
    h.decommission_result = ok_result();
    auto res = h.sink.Delete("/api/v1/sle/agents/agent-out");
    REQUIRE(res);
    CHECK(res->status == 403);
    REQUIRE(h.scoped_calls.size() == 1);
    CHECK(h.scoped_calls[0] == "Decommission|Delete|agent-out");
    CHECK(h.audits.empty()); // denied before the attempt audit / cascade
}

// The route is NAMED for licences but the cascade erases TEN per-agent stores (when this was written
// it was FIVE, spanning THREE securables' READ: SoftwareLicensing/software_licensing, Inventory/
// inventory+software_inventory+device_inventory, GuaranteedState/app_perf_daily; the later stores
// and ManagementGroup/management_group_memberships joined it). Rather than a
// hand-maintained conjunction over all three — the shape ADR-3018 Decision 9 REVERSED
// once a fourth securable was set to join (PLAN-01 ruling (b)) — the gate is now ONE
// scoped securable, `Decommission:Delete`, that authorizes for the whole blast radius
// regardless of how many stores it grows to cover.
TEST_CASE("sle erase: lacking Decommission:Delete → 403 naming it, one gate call, no erasure",
          "[sle_routes][authz]") {
    SleHarness h;
    h.allow_scoped_all = true;                    // in scope for the device...
    h.denied_perms = {"Decommission|Delete"};     // ...but lacks the erasure securable
    h.decommission_result = ok_result();
    auto res = h.sink.Delete("/api/v1/sle/agents/agent-1");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(contains(res->body, "Decommission:Delete"));
    REQUIRE(h.scoped_calls.size() == 1); // exactly one gate call — no conjunction to walk
    CHECK(h.scoped_calls[0] == "Decommission|Delete|agent-1");
    // Refused BEFORE the attempt audit and BEFORE the cascade — nothing was erased.
    CHECK(h.audits.empty());
    CHECK_FALSE(contains(res->body, "decommissioned"));
}

// COMPAT PIN: a custom role holding the three OLD per-store Delete grants but NOT the
// new Decommission:Delete securable is refused — the promotion's whole point is that
// those three grants no longer suffice. The three old grants keep gating their own
// stores' OTHER routes; they are not consulted here at all.
TEST_CASE("sle erase: holding the three OLD conjuncts without Decommission:Delete → 403",
          "[sle_routes][authz]") {
    SleHarness h;
    h.allow_scoped_all = true; // SoftwareLicensing/Inventory/GuaranteedState Delete all allowed...
    h.denied_perms = {"Decommission|Delete"}; // ...but not the new securable
    h.decommission_result = ok_result();
    auto res = h.sink.Delete("/api/v1/sle/agents/agent-1");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(contains(res->body, "Decommission:Delete"));
    REQUIRE(h.scoped_calls.size() == 1);
    CHECK(h.scoped_calls[0] == "Decommission|Delete|agent-1");
    CHECK(h.audits.empty());
}

TEST_CASE("sle erase: holding Decommission:Delete erases — the three old grants are NOT consulted",
          "[sle_routes][authz]") {
    // A harness that DENIES the three old per-store Delete grants (as a custom role
    // lacking them would be) but allows scope in general — modelling holding
    // Decommission:Delete but none of the old conjuncts — still erases with exactly
    // ONE gate call: the old conjuncts are gone from this route entirely, never asked,
    // so denying them has no effect on it.
    SleHarness h;
    h.allow_scoped_all = true; // the role holds Decommission:Delete (and scope)...
    h.denied_perms = {"SoftwareLicensing|Delete", "Inventory|Delete", "GuaranteedState|Delete"};
    h.decommission_result = ok_result();
    auto res = h.sink.Delete("/api/v1/sle/agents/agent-1");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    // Exactly one gate call — scoped_calls.size()==1 is the compat pin: the old
    // securables are neither asked nor needed.
    REQUIRE(h.scoped_calls.size() == 1);
    CHECK(h.scoped_calls[0] == "Decommission|Delete|agent-1");
    CHECK(json::parse(res->body)["data"]["decommissioned"] == true);
}

TEST_CASE("sle erase: audit-before-erase FAILS CLOSED — 503, cascade never invoked", "[sle_routes]") {
    SleHarness h;
    h.allow_scoped_all = true;
    h.audit_should_fail = true;
    h.decommission_result = ok_result();
    auto res = h.sink.Delete("/api/v1/sle/agents/agent-1");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->has_header("Sec-Audit-Failed"));
    CHECK_FALSE(contains(res->body, "decommissioned")); // no erase claimed
}

TEST_CASE("sle erase: all-Deleted → 200 decommissioned, attempt+success audited", "[sle_routes]") {
    SleHarness h;
    h.allow_scoped_all = true;
    h.decommission_result = ok_result();
    auto res = h.sink.Delete("/api/v1/sle/agents/agent-1");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    auto j = json::parse(res->body)["data"];
    CHECK(j["decommissioned"] == true);
    CHECK(j["deleted"] == 1);
    CHECK(j["failed"] == 0);
    CHECK(h.audited("sle.agent.decommission|attempt"));
    CHECK(h.audited("sle.agent.decommission|success"));
}

// #5675 / #6352: route passthrough only. The handler reports whatever stores the injected cascade
// result names, so this pins the ten-entry JSON shape and that a Failed Guardian line is not rolled up
// into a success. It does not prove the cascade registers or wires the Guardian store: that is
// the real-store fan-out in test_agent_decommission.cpp and
// tests/test_decommission_wiring_lexical.py.
TEST_CASE("sle erase: a ten-entry stores result is passed through per store (route shape)",
          "[sle_routes]") {
    SleHarness h;
    h.allow_scoped_all = true;
    DecommissionResult r;
    r.agent_id = "agent-1";
    for (const char* name : {"inventory", "software_inventory", "app_perf_daily",
                             "device_inventory", "software_licensing", "app_usage",
                             "offline_endpoint", "certificate_inventory", "guaranteed_state",
                             "management_group_memberships"}) {
        r.stores.push_back({name, DecommissionOutcome::Deleted, ""});
        ++r.deleted;
    }
    h.decommission_result = r;
    {
        auto res = h.sink.Delete("/api/v1/sle/agents/agent-1");
        REQUIRE(res);
        REQUIRE(res->status == 200);
        const auto j = json::parse(res->body)["data"];
        CHECK(j["deleted"] == 10);
        REQUIRE(j["stores"].size() == 10);
        CHECK(j["stores"]["guaranteed_state"] == "deleted");
        CHECK(j["stores"]["management_group_memberships"] == "deleted");
    }
    // Fail the Guardian line by NAME: it is no longer the last entry.
    for (auto& st : h.decommission_result.stores) {
        if (st.store == "guaranteed_state") {
            st.outcome = DecommissionOutcome::Failed;
            st.error = "txn rolled back";
        }
    }
    --h.decommission_result.deleted;
    ++h.decommission_result.failed;
    {
        auto res = h.sink.Delete("/api/v1/sle/agents/agent-1");
        REQUIRE(res);
        CHECK(res->status == 500);
        CHECK(res->body.find("\"guaranteed_state\":\"failed\"") != std::string::npos);
        CHECK(res->body.find("\"inventory\":\"deleted\"") != std::string::npos);
    }
}

// #6352: the outcome audit row names WHICH groups the device left, as its own
// `<store>.groups=<n>:<ids>` token beside the unchanged `<store>=<outcome>` token, and only for a
// store that reported evidence. The scope change is otherwise unreconstructable from the audit log.
TEST_CASE("sle erase: the outcome audit row carries the groups the device left",
          "[sle_routes]") {
    SleHarness h;
    h.allow_scoped_all = true;
    DecommissionResult r;
    r.agent_id = "agent-1";
    r.stores.push_back({"inventory", DecommissionOutcome::Deleted, "", false, ""});
    r.stores.push_back({"management_group_memberships", DecommissionOutcome::Deleted, "", false,
                        "2:000000000000,a1b2c3d4e5f6"});
    r.deleted = 2;
    h.decommission_result = r;

    auto res = h.sink.Delete("/api/v1/sle/agents/agent-1");
    REQUIRE(res);
    REQUIRE(res->status == 200);

    // The attempt row, then the outcome row; the detail of the outcome row is the last one.
    REQUIRE(h.audit_detail.size() == 2);
    const auto& outcome = h.audit_detail.back();
    CHECK(contains(outcome, "management_group_memberships=deleted "));
    CHECK(contains(outcome, "management_group_memberships.groups=2:000000000000,a1b2c3d4e5f6 "));
    // A store that reported no evidence adds no extra token.
    CHECK(contains(outcome, "inventory=deleted "));
    CHECK_FALSE(contains(outcome, "inventory.groups="));
    // The response body is unchanged: the evidence is audit-only.
    CHECK_FALSE(contains(res->body, ".groups="));
}

// The merge of the device-CI write pause (`write_paused=`) with the group evidence (`.groups=`)
// made one outcome row able to carry both token families. Pin the exact order: every
// `<store>=<outcome>` token (each followed by its own `.groups=` token), then `write_paused=`
// ONCE after the loop, then the counts. Both orderings of the two stores are covered so a regression
// that rewrites the breakdown, drops `.groups=` beside a pause, or emits `write_paused=` inside
// the loop fails here.
TEST_CASE("sle erase: the outcome row carries both .groups= and write_paused= in a fixed order",
          "[sle_routes]") {
    for (const bool paused_first : {true, false}) {
        SECTION(paused_first ? "paused store listed first" : "paused store listed last") {
            SleHarness h;
            h.allow_scoped_all = true;
            DecommissionResult r;
            r.agent_id = "agent-1";
            const DecommissionStoreResult paused{"device_inventory", DecommissionOutcome::Failed,
                                                 "paused", /*write_paused=*/true};
            const DecommissionStoreResult groups{"management_group_memberships",
                                                 DecommissionOutcome::Deleted, "",
                                                 /*write_paused=*/false,
                                                 "2:000000000000,a1b2c3d4e5f6"};
            if (paused_first) {
                r.stores.push_back(paused);
                r.stores.push_back(groups);
            } else {
                r.stores.push_back(groups);
                r.stores.push_back(paused);
            }
            r.deleted = 1;
            r.failed = 1;
            h.decommission_result = r;

            auto res = h.sink.Delete("/api/v1/sle/agents/agent-1");
            REQUIRE(res);
            CHECK(res->status == 500);
            REQUIRE(h.audit_detail.size() == 2);
            const auto& outcome = h.audit_detail.back();
            CHECK(h.audited("sle.agent.decommission|partial"));

            const auto p_tok = outcome.find("device_inventory=failed ");
            const auto g_out = outcome.find("management_group_memberships=deleted ");
            const auto g_tok =
                outcome.find("management_group_memberships.groups=2:000000000000,a1b2c3d4e5f6 ");
            const auto w_tok = outcome.find("write_paused=device_inventory, ");
            const auto counts = outcome.find("deleted=1 skipped=0 failed=1 ");
            REQUIRE(p_tok != std::string::npos);
            REQUIRE(g_out != std::string::npos);
            REQUIRE(g_tok != std::string::npos);
            REQUIRE(w_tok != std::string::npos);
            REQUIRE(counts != std::string::npos);
            // The groups token comes after its own outcome token.
            CHECK(g_tok > g_out);
            // write_paused= comes once, after every per-store token, before the counts.
            CHECK(w_tok > p_tok);
            CHECK(w_tok > g_tok);
            CHECK(counts > w_tok);
            CHECK(outcome.find("write_paused=", w_tok + 1) == std::string::npos);
            // The paused store never carries a groups token, and the evidence stays audit-only.
            CHECK_FALSE(contains(outcome, "device_inventory.groups="));
            CHECK_FALSE(contains(res->body, ".groups="));
            const auto j = json::parse(res->body);
            CHECK(j["error"]["details"]["write_paused"] == json::array({"device_inventory"}));
        }
    }
}

// End to end with the REAL cascade and a real Postgres store behind the route: the audit evidence is
// produced by `ManagementGroupStore::delete_agent` -> `AgentDecommission` -> the route, not by an
// injected result, so a break in any of the three links shows here.
TEST_CASE("sle erase: a real cascade writes the groups the device left into the outcome audit row",
          "[pg][sle_routes][decommission]") {
    yuzu::test::ManagementGroupStorePg mg_bundle;
    yuzu::server::ManagementGroupStore& mg = *mg_bundle;

    yuzu::server::ManagementGroup root;
    root.id = yuzu::server::ManagementGroupStore::kRootGroupId;
    root.name = "All Devices";
    root.membership_type = "dynamic";
    root.scope_expression = "*";
    root.created_by = "system";
    REQUIRE(mg.create_group(root).has_value());
    yuzu::server::ManagementGroup g;
    g.name = "Edge";
    g.membership_type = "static";
    const auto edge = mg.create_group(g);
    REQUIRE(edge.has_value());
    REQUIRE(mg.add_member(yuzu::server::ManagementGroupStore::kRootGroupId, "agent-1").has_value());
    REQUIRE(mg.add_member(*edge, "agent-1").has_value());
    REQUIRE(mg.add_member(*edge, "agent-2").has_value()); // a bystander

    AgentDecommission cascade{AgentDecommissionStores{.management_group_memberships = &mg}};
    SleHarness h;
    h.allow_scoped_all = true;
    h.decommission_override = [&](const std::string& id) { return cascade.decommission(id); };

    auto res = h.sink.Delete("/api/v1/sle/agents/agent-1");
    REQUIRE(res);
    REQUIRE(res->status == 200);

    std::vector<std::string> ids{yuzu::server::ManagementGroupStore::kRootGroupId, *edge};
    std::sort(ids.begin(), ids.end());
    REQUIRE(h.audit_detail.size() == 2);
    CHECK(contains(h.audit_detail.back(),
                   "management_group_memberships.groups=2:" + ids[0] + "," + ids[1] + " "));
    CHECK_FALSE(contains(res->body, ".groups="));
    // The effect: agent-1 left both groups, the bystander kept its own.
    CHECK(mg.get_agent_groups("agent-1").value().empty());
    CHECK(mg.get_agent_groups("agent-2").value() == std::vector<std::string>{*edge});
}

// Governance S1 ROUTE pin (ADR-3018 Decision 9, owner ruling 2026-11-17). A service-scoped API
// token passes `DELETE /api/v1/sle/agents/{id}` for a device carrying its service tag (the seeded
// ITServiceOwner ceiling admits Decommission:Delete), and the cascade then removes that device's
// memberships in EVERY group, including groups the token holds no authority over. The test drives
// the REAL `AuthRoutes::require_scoped_permission` and the REAL cascade, so a change to the gate,
// the ceiling, the tag check or the cascade shows here.
TEST_CASE("sle erase: a service-scoped token through the real gate drops the device's memberships "
          "in every group (S1 route pin)",
          "[pg][sle_routes][authz][decommission][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_tpl);
    ServiceScopeRig r{rbac_db_.dsn()};

    const auto edge = r.group("Edge");
    const auto core = r.group("Core");
    REQUIRE(r.tags.set_tag("svc-dev", "service", "printers").has_value());
    REQUIRE(r.tags.set_tag("other-dev", "service", "billing").has_value());
    for (const auto& g : {edge, core})
        REQUIRE(r.mgmt.add_member(g, "svc-dev").has_value());
    REQUIRE(r.mgmt.add_member(edge, "other-dev").has_value());
    REQUIRE(r.mgmt.add_member(edge, "untagged-dev").has_value());
    // The token is bounded by what its minter can do now: the minting administrator holds the
    // RBAC role (which carries Decommission:Delete), not only the account's legacy admin role.
    REQUIRE(r.rbac.assign_role({"user", "minter", "Administrator"}).has_value());

    const auto token = r.mint_service_token("printers");

    int cascade_calls = 0;
    AgentDecommission cascade{AgentDecommissionStores{.management_group_memberships = &r.mgmt}};
    yuzu::server::test::TestRouteSink sink;
    SleRoutes routes;
    routes.register_routes(
        sink,
        // Exactly the production wrapper in ServerImpl (sle_scoped_perm_fn) minus the store-usable
        // probe: the gate under test is the real AuthRoutes::require_scoped_permission.
        [&](const httplib::Request& req, httplib::Response& res, const std::string& type,
            const std::string& op, const std::string& agent_id) {
            return r.ar->require_scoped_permission(req, res, type, op, agent_id);
        },
        [](const std::string&) -> std::optional<std::vector<AgentLicenseRow>> {
            return std::vector<AgentLicenseRow>{};
        },
        [&](const std::string& id) {
            ++cascade_calls;
            return cascade.decommission(id);
        },
        [](const httplib::Request&, const std::string&, const std::string&, const std::string&,
           const std::string&, const std::string&) { return true; });
    sink.default_headers["Authorization"] = "Bearer " + token;

    // The asymmetry the ruling accepts: the same token cannot remove a member through the global
    // ManagementGroup:Write gate (empty kServiceScopeGlobalSafe), yet the decommission below does.
    {
        httplib::Request req;
        req.headers.emplace("Authorization", "Bearer " + token);
        httplib::Response res;
        CHECK_FALSE(r.ar->require_permission(req, res, "ManagementGroup", "Write"));
        CHECK(res.status == 403);
    }

    SECTION("a device outside the token's service is refused and nothing is removed") {
        const auto res = sink.Delete("/api/v1/sle/agents/other-dev");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(cascade_calls == 0);
        CHECK(r.mgmt.get_agent_groups("other-dev").value() == std::vector<std::string>{edge});
        CHECK(r.mgmt.get_agent_groups("svc-dev").value().size() == 2);
    }
    SECTION("an untagged device is refused and nothing is removed") {
        const auto res = sink.Delete("/api/v1/sle/agents/untagged-dev");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(cascade_calls == 0);
        CHECK(r.mgmt.get_agent_groups("untagged-dev").value() == std::vector<std::string>{edge});
    }
    SECTION("revoking the ITServiceOwner ceiling refuses the same request") {
        REQUIRE(r.rbac.remove_permission("ITServiceOwner", "Decommission", "Delete").has_value());
        const auto res = sink.Delete("/api/v1/sle/agents/svc-dev");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(cascade_calls == 0);
        CHECK(r.mgmt.get_agent_groups("svc-dev").value().size() == 2);
    }
    SECTION("a request with no credential is refused and nothing is removed") {
        sink.default_headers.erase("Authorization");
        const auto res = sink.Delete("/api/v1/sle/agents/svc-dev");
        REQUIRE(res);
        CHECK(res->status == 401);
        CHECK(cascade_calls == 0);
        CHECK(r.mgmt.get_agent_groups("svc-dev").value().size() == 2);
    }
    SECTION("a device in the token's service leaves every group; bystanders keep theirs") {
        const auto res = sink.Delete("/api/v1/sle/agents/svc-dev");
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(cascade_calls == 1);
        CHECK(r.mgmt.get_agent_groups("svc-dev").value().empty());
        CHECK(r.mgmt.get_agent_groups("other-dev").value() == std::vector<std::string>{edge});
        CHECK(r.mgmt.get_agent_groups("untagged-dev").value() == std::vector<std::string>{edge});
    }
}

// A write pause (a collation mismatch) is a Failed store with a DISTINCT reason: the 500 keeps its
// status but names the pause and says to retry after the repair; a plain Failed store keeps the
// generic text and carries no `write_paused` detail.
TEST_CASE("sle erase: a paused device_inventory removal gets a distinct 500 reason", "[sle_routes]") {
    {
        SleHarness h;
        h.allow_scoped_all = true;
        h.decommission_result = ok_result();
        h.decommission_result.failed = 1;
        h.decommission_result.stores.push_back(
            {"device_inventory", DecommissionOutcome::Failed, "paused", /*write_paused=*/true});
        auto res = h.sink.Delete("/api/v1/sle/agents/agent-1");
        REQUIRE(res);
        CHECK(res->status == 500);
        CHECK(contains(res->body, "not attempted"));
        CHECK(contains(res->body, "collation mismatch"));
        const auto j = json::parse(res->body);
        CHECK(j["error"]["details"]["write_paused"] == json::array({"device_inventory"}));
        CHECK(h.audited("sle.agent.decommission|partial"));
        // SG-2: the retry hint is the recheck interval (a pause clears only when the recheck next
        // concludes Trusted), not the 5 s of a transient fault, and the text says to wait for the
        // repair rather than "retry the request".
        CHECK(j["error"]["retry_after_ms"] == 60000);
        CHECK(j["error"]["retry_after_ms"] ==
              yuzu::server::device_ci_read_gate::kOrderingRetryAfterMs);
        CHECK(contains(j["error"]["message"].get<std::string>(), "AFTER the repair"));
        // A group-scoped holder cannot re-issue (the first call already removed the device from
        // its groups, D4): the text names the grant that can.
        CHECK(contains(j["error"]["message"].get<std::string>(),
                       "Administrator or a global grant"));
        CHECK(contains(j["error"]["remediation"].get<std::string>(), "after the PostgreSQL "
                                                                     "collation repair"));
        CHECK_FALSE(contains(res->body, "retry the request"));
        // Only the paused store is named: nothing else failed, so no other-store sentence.
        CHECK_FALSE(contains(res->body, "other store"));
    }
    {
        // The paused store AND another store failed: the pause is not blamed for the other one.
        SleHarness h;
        h.allow_scoped_all = true;
        h.decommission_result = ok_result();
        h.decommission_result.failed = 2;
        h.decommission_result.stores.push_back(
            {"device_inventory", DecommissionOutcome::Failed, "paused", /*write_paused=*/true});
        h.decommission_result.stores.push_back(
            {"software_inventory", DecommissionOutcome::Failed, "txn rolled back"});
        auto res = h.sink.Delete("/api/v1/sle/agents/agent-1");
        REQUIRE(res);
        CHECK(res->status == 500);
        const auto j = json::parse(res->body);
        CHECK(j["error"]["details"]["write_paused"] == json::array({"device_inventory"}));
        const auto msg = j["error"]["message"].get<std::string>();
        CHECK(contains(msg, "1 other store(s) also failed for a different reason"));
        CHECK(contains(msg, "details.stores"));
        CHECK(j["error"]["details"]["stores"]["software_inventory"] == "failed");
    }
    {
        SleHarness h;
        h.allow_scoped_all = true;
        h.decommission_result = partial_result();
        auto res = h.sink.Delete("/api/v1/sle/agents/agent-1");
        REQUIRE(res);
        CHECK(res->status == 500);
        CHECK_FALSE(contains(res->body, "collation"));
        CHECK_FALSE(contains(res->body, "write_paused"));
        // A plain failure keeps the transient-fault hint.
        const auto j = json::parse(res->body);
        CHECK(j["error"]["retry_after_ms"] == 5000);
        CHECK(j["error"]["remediation"] == "retry the request");
    }
}

// Kills: the outcome row's persist failure being invisible (a (void)try_persist_audit that
// never sets the header), which left the page client's warning branch dead.
TEST_CASE("sle erase: a lost OUTCOME audit row sets Sec-Audit-Failed on the 200 and on the partial 500",
          "[sle_routes]") {
    {
        SleHarness h;
        h.allow_scoped_all = true;
        h.decommission_result = ok_result();
        h.audit_fail_result = "success"; // the attempt row persisted; the outcome row did not
        auto res = h.sink.Delete("/api/v1/sle/agents/agent-1");
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    }
    {
        SleHarness h;
        h.allow_scoped_all = true;
        h.decommission_result = partial_result();
        h.audit_fail_result = "partial";
        auto res = h.sink.Delete("/api/v1/sle/agents/agent-1");
        REQUIRE(res);
        CHECK(res->status == 500);
        CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    }
    {   // no failure → no header
        SleHarness h;
        h.allow_scoped_all = true;
        h.decommission_result = ok_result();
        auto res = h.sink.Delete("/api/v1/sle/agents/agent-1");
        REQUIRE(res);
        CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
    }
}

TEST_CASE("sle erase: a non-throwing Failed store → 500 partial, never a false success",
          "[sle_routes]") {
    SleHarness h;
    h.allow_scoped_all = true;
    h.decommission_result = partial_result(); // one store rolled back (failed>0)
    auto res = h.sink.Delete("/api/v1/sle/agents/agent-1");
    REQUIRE(res);
    CHECK(res->status == 500); // r.ok()==false → 500, NOT a 200 "decommissioned"
    CHECK_FALSE(contains(res->body, "\"decommissioned\":true"));
    CHECK(contains(res->body, "incomplete"));
    // The outcome is audited as partial (honest), not success.
    CHECK(h.audited("sle.agent.decommission|attempt"));
    CHECK(h.audited("sle.agent.decommission|partial"));
    CHECK_FALSE(h.audited("sle.agent.decommission|success"));
}

// ─────────────────────────── SoftwareLicensing securable D-9 matrix ──────────────

TEST_CASE("SoftwareLicensing securable seeds the D-9 matrix EXACTLY", "[sle][rbac][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_tpl);
    yuzu::server::pg::PgPool rbac_pool_{{.conninfo = rbac_db_.dsn(), .size = 4}};
    REQUIRE(rbac_pool_.valid());
    RbacStore s{rbac_pool_};
    REQUIRE(s.is_open());

    // Viewer: Read only.
    CHECK(role_can(s, "Viewer", "SoftwareLicensing", "Read"));
    CHECK_FALSE(role_can(s, "Viewer", "SoftwareLicensing", "Write"));

    // PlatformEngineer: Read only.
    CHECK(role_can(s, "PlatformEngineer", "SoftwareLicensing", "Read"));
    CHECK_FALSE(role_can(s, "PlatformEngineer", "SoftwareLicensing", "Write"));

    // Operator: Read + Write, NOT Execute/Delete/Approve (that is the full-CRUD tier).
    CHECK(role_can(s, "Operator", "SoftwareLicensing", "Read"));
    CHECK(role_can(s, "Operator", "SoftwareLicensing", "Write"));
    CHECK_FALSE(role_can(s, "Operator", "SoftwareLicensing", "Execute"));
    CHECK_FALSE(role_can(s, "Operator", "SoftwareLicensing", "Delete"));
    CHECK_FALSE(role_can(s, "Operator", "SoftwareLicensing", "Approve"));

    // ITServiceOwner: full CRUD.
    for (const auto* op : {"Read", "Write", "Execute", "Delete", "Approve"})
        CHECK(role_can(s, "ITServiceOwner", "SoftwareLicensing", op));

    // ApiTokenManager: NONE.
    CHECK_FALSE(role_can(s, "ApiTokenManager", "SoftwareLicensing", "Read"));
    CHECK_FALSE(role_can(s, "ApiTokenManager", "SoftwareLicensing", "Write"));

    // Administrator: full CRUD incl. Approve (its global pattern).
    for (const auto* op : {"Read", "Write", "Execute", "Delete", "Approve"})
        CHECK(role_can(s, "Administrator", "SoftwareLicensing", op));

    // DISTINCT from Yuzu's own `License` securable (§22.3) — the SLE grants must not
    // have accidentally landed on `License` nor vice-versa.
    CHECK(role_can(s, "Operator", "License", "Read"));
    CHECK_FALSE(role_can(s, "Operator", "License", "Write")); // License stays Operator-Read-only

    // Decommission (ADR-3018 Decision 9, amended Wave 7 PR7.2): the device-level
    // erasure securable the DELETE route now gates on, in place of the old
    // per-store conjunction. Administrator + ITServiceOwner hold it by default
    // (the unchanged seeded population — see the changelog compat story);
    // nobody else does.
    for (const auto* op : {"Read", "Write", "Execute", "Delete", "Approve"})
        CHECK(role_can(s, "Administrator", "Decommission", op));
    CHECK(role_can(s, "ITServiceOwner", "Decommission", "Delete"));
    CHECK_FALSE(role_can(s, "ITServiceOwner", "Decommission", "Read"));
    CHECK_FALSE(role_can(s, "ITServiceOwner", "Decommission", "Write"));
    CHECK_FALSE(role_can(s, "ITServiceOwner", "Decommission", "Execute"));
    CHECK_FALSE(role_can(s, "ITServiceOwner", "Decommission", "Approve"));
    for (const auto* role :
         {"Operator", "Viewer", "PlatformEngineer", "ApiTokenManager", "Reviewer",
          "ForensicsAnalyst"})
        CHECK_FALSE(role_can(s, role, "Decommission", "Delete"));
}

// ── G-1: the SLE route gate is built on the FAIL-CLOSED enforcement primitive
// (rbac_enforcement_in_effect), NOT the raw is_rbac_enabled() shape whose corrupt-
// rbac.db fall-through to a legacy-open Read is the #1717 fail-open. The route takes
// an INJECTED gate closure, so the production wiring (server.cpp's sle_gate_usable →
// require_scoped_permission, branched on this predicate) is exercised at the
// server.cpp boundary. Assert the primitive's fail-closed contract directly.
TEST_CASE("SLE gate uses the fail-closed enforcement primitive (G-1 / #1717)",
          "[sle][adr0017][pg]") {
    CHECK(rbac_enforcement_in_effect(nullptr)); // null store → enforcement in effect (deny, not legacy-open)

    YUZU_REQUIRE_PG_DB_TPL(rbac_disabled_db_, rbac_tpl);
    yuzu::server::pg::PgPool rbac_disabled_pool_{{.conninfo = rbac_disabled_db_.dsn(), .size = 4}};
    REQUIRE(rbac_disabled_pool_.valid());
    RbacStore disabled{rbac_disabled_pool_};
    REQUIRE(disabled.is_open());
    REQUIRE_FALSE(disabled.is_rbac_enabled());
    CHECK_FALSE(rbac_enforcement_in_effect(&disabled)); // loaded + explicitly disabled → legacy-open

    YUZU_REQUIRE_PG_DB_TPL(rbac_enabled_db_, rbac_tpl);
    yuzu::server::pg::PgPool rbac_enabled_pool_{{.conninfo = rbac_enabled_db_.dsn(), .size = 4}};
    REQUIRE(rbac_enabled_pool_.valid());
    RbacStore enabled{rbac_enabled_pool_};
    REQUIRE(enabled.is_open());
    enabled.set_rbac_enabled(true);
    CHECK(rbac_enforcement_in_effect(&enabled)); // enabled → enforcement in effect
}

// ─────────────────────────── [pg] end-to-end drill ───────────────────────────────

TEST_CASE("sle/agents/{id}: end-to-end through a real SoftwareLicensingStore renders user_ref",
          "[sle_routes][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, sle_route_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    SoftwareLicensingStore store{pool};
    REQUIRE(store.is_open());

    AgentLicenseRow row = lic("Office 365 ProPlus", "subscription_active");
    row.vendor = "Microsoft";
    row.user_scope = "user";
    row.user_ref = "a1b2c3d4e5f60718";
    REQUIRE(store.replace_agent_licenses("agent-pg-1", {row}, "rawhash-1", "hash"));

    yuzu::server::test::TestRouteSink sink;
    SleRoutes routes;
    std::vector<std::string> audits;
    routes.register_routes(
        sink,
        [](const httplib::Request&, httplib::Response&, const std::string&, const std::string&,
           const std::string&) { return true; }, // in-scope
        [&store](const std::string& id) -> std::optional<std::vector<AgentLicenseRow>> {
            return store.agent_licenses(id);
        },
        [](const std::string&) -> DecommissionResult { return {}; },
        [&audits](const httplib::Request&, const std::string& a, const std::string& r,
                  const std::string&, const std::string&, const std::string&) {
            audits.push_back(a + "|" + r);
            return true;
        });

    auto res = sink.Get("/api/v1/sle/agents/agent-pg-1");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    auto j = json::parse(res->body)["data"];
    CHECK(j["count"] == 1);
    CHECK(j["licenses"][0]["product"] == "Office 365 ProPlus");
    CHECK(j["licenses"][0]["user_scope"] == "user");
    CHECK(j["licenses"][0]["user_ref"] == "a1b2c3d4e5f60718");

    bool audited = false;
    for (const auto& a : audits)
        if (a == "sle.agent.view|success")
            audited = true;
    CHECK(audited);
}
