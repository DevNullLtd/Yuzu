/// @file test_tag_routes.cpp
/// HTTP-level coverage for the 4-route Tags API (#2542 PR-11) — driven
/// in-process through TestRouteSink (no httplib acceptor, #438), mirroring
/// test_custom_properties_routes.cpp's / test_schedule_routes.cpp's Harness
/// shape.
///
/// Split into two Harnesses:
///   - `MockHarness` (no Postgres needed): registration shape, the
///     GET gate pin (`perm_fn` Tag:Read), the POST-query gates (service-scoped
///     deny, then the `fleet_read_fn` admit-then-filter gate as the SOLE gate,
///     never stacked with `perm_fn`), and the auth-then-store
///     ordering on POST /set and /delete (`auth_fn` denial 401s before the
///     null-store check ever runs; an ALLOWED auth with a null store then
///     503s) — every case here returns before `deps.store` (a concrete
///     `TagStore*`, no virtual seam) would be dereferenced past the null
///     check.
///   - `PgHarness` (real `TagStore` via the shared `TagStorePg` helper,
///     `[pg]`): everything past the null-store check on /set and /delete
///     needs a real, non-null store even to prove GATE ORDERING (the
///     null-check is `!deps.store` only — no `is_open()` — so a real but
///     never-migrated store would still pass it, but using the real
///     migrated fixture throughout keeps this file's PG-vs-not split
///     aligned with `TagStorePg`'s own SKIP-if-no-DSN contract instead of
///     hand-rolling a second one). Covers: `deny_service_scoped_tag_
///     mutation_fn` firing BEFORE `scoped_perm_fn` (#3289 TOCTOU guard
///     ordering), `scoped_perm_fn`'s exact (type, op, agent_id) per route,
///     the `ServerImpl`-side-effect closure
///     (`push_asset_tags_to_agent_fn` on a structured-category key), the
///     audit-row asymmetry `tag_routes.hpp` documents, and
///     a genuine happy-path round-trip for all 4 routes.

#include "tag_routes.hpp"
#include "test_route_sink.hpp"

#include "test_tag_store_pg_helper.hpp"

#include "../test_helpers.hpp"
#include "pg/pg_raii.hpp"

#include <libpq-fe.h>

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <set>
#include <string>
#include <system_error>
#include <unordered_set>
#include <vector>

using namespace yuzu::server;
using json = nlohmann::json;

namespace {

struct AuditRow {
    std::string action, result, target_type, target_id, detail;
};

struct DenyCall {
    std::string action, agent_id, key;
};

/// Stub for POST /api/tags/query's two gates: the service-scoped deny (`deny_service_scoped_fn`)
/// and the fleet-read gate (`fleet_read_fn`). `wired = false` leaves both closures empty (the
/// misconfigured call site that must fail closed). Both default to "admitted, unconfined".
struct QueryGateStub {
    bool wired{true};
    bool deny_wired{true};  // false: leave ONLY the service-scoped deny closure empty
    bool fleet_wired{true}; // false: leave ONLY the fleet-read closure empty
    bool admitted{true};
    int deny_status{403};
    authz::VisibleSet scope{std::nullopt}; // nullopt = TOP; engaged-empty = deny-all
    bool service_scoped{false};            // the caller carries a service-scoped token

    int fleet_calls{0};
    int deny_calls{0};
    std::string last_type, last_op;
    std::string last_deny_action, last_deny_target_type; // what the deny closure was asked to audit
    std::vector<std::string> call_order; // "deny" / "fleet", in call order

    void install(tag::Deps& deps) {
        if (!wired)
            return;
        if (deny_wired)
            deps.deny_service_scoped_fn = [this](const httplib::Request&, httplib::Response& res,
                                                 const std::string& action,
                                                 const std::string& /*detail*/,
                                                 const std::string& target_type,
                                                 const std::string&) -> bool {
                ++deny_calls;
                call_order.push_back("deny");
                last_deny_action = action;
                last_deny_target_type = target_type;
                if (!service_scoped)
                    return false;
                res.status = 403;
                res.set_content(R"({"error":{"code":403,"message":"service-scoped denied"}})",
                                "application/json");
                return true;
            };
        if (fleet_wired)
            deps.fleet_read_fn = [this](const httplib::Request&, httplib::Response& res,
                                        const std::string& type,
                                        const std::string& op) -> authz::FleetReadGate {
                ++fleet_calls;
                call_order.push_back("fleet");
                last_type = type;
                last_op = op;
                if (!admitted) {
                    res.status = deny_status;
                    res.set_content(R"({"error":{"code":403,"message":"gate denied"}})",
                                    "application/json");
                    return {};
                }
                return {true, scope};
            };
    }
};

// ── MockHarness: no Postgres needed ─────────────────────────────────────────

/// `store` defaults to null — every case here relies on a route returning
/// (401/403/503) before `deps.store` would be dereferenced.
///
/// Declaration order: `sink` LAST (CLAUDE.md / test_route_sink.hpp
/// convention) — its registered handlers capture `this` and hold pointers
/// into this struct's other members, so those members must outlive it.
struct MockHarness {
    TagStore* store{nullptr};

    bool auth_allow{true};
    std::string auth_username{"tester"};
    int auth_fn_calls{0};

    bool perm_allow{true};
    std::string last_perm_type, last_perm_op;
    int perm_calls{0};

    QueryGateStub gate;

    std::vector<AuditRow> audits;

    yuzu::server::test::TestRouteSink sink;

    void wire() {
        tag::Deps deps;
        deps.store = store;
        gate.install(deps);
        deps.auth_fn = [this](const httplib::Request&,
                              httplib::Response& res) -> std::optional<auth::Session> {
            ++auth_fn_calls;
            if (!auth_allow) {
                res.status = 401;
                res.set_content(R"({"error":{"code":401,"message":"unauthenticated"}})",
                                "application/json");
                return std::nullopt;
            }
            auth::Session s;
            s.username = auth_username;
            return s;
        };
        deps.perm_fn = [this](const httplib::Request&, httplib::Response& res,
                              const std::string& type, const std::string& op) {
            last_perm_type = type;
            last_perm_op = op;
            ++perm_calls;
            if (!perm_allow) {
                res.status = 403;
                res.set_content(R"({"error":{"code":403,"message":"denied"}})",
                                "application/json");
                return false;
            }
            return true;
        };
        deps.scoped_perm_fn = [](const httplib::Request&, httplib::Response&, const std::string&,
                                 const std::string&, const std::string&) { return true; };
        deps.deny_service_scoped_tag_mutation_fn =
            [](const httplib::Request&, httplib::Response&, const std::string&,
               const std::string&, const std::string&) { return false; };
        deps.audit_fn = [this](const httplib::Request&, const std::string& a, const std::string& r,
                               const std::string& tt, const std::string& ti,
                               const std::string& d) -> bool {
            audits.push_back({a, r, tt, ti, d});
            return true;
        };
        deps.push_asset_tags_to_agent_fn = [](const std::string&) {};
        tag::register_tag_routes(sink, deps);
    }
};

} // namespace

// ── Registration shape ────────────────────────────────────────────────────

TEST_CASE("tag_routes: registers exactly 4 routes", "[server][routes][tag_routes]") {
    MockHarness h;
    h.wire();
    CHECK(h.sink.route_count() == 4);
}

// ── Gate pinning (no Postgres needed) ───────────────────────────────────────

TEST_CASE("tag_routes: GET /api/tags gates on Tag:Read, and a null/closed store 503s "
          "after",
          "[server][routes][tag_routes]") {
    MockHarness h; // store stays null
    h.wire();
    auto r = h.sink.Get("/api/tags?agent_id=agent-1");
    REQUIRE(r);
    CHECK(h.last_perm_type == "Tag");
    CHECK(h.last_perm_op == "Read");
    CHECK(r->status == 503);
}

TEST_CASE("tag_routes: GET /api/tags -- a perm_fn denial 403s before the store is touched",
          "[server][routes][tag_routes]") {
    MockHarness h;
    h.perm_allow = false;
    h.wire();
    auto r = h.sink.Get("/api/tags?agent_id=agent-1");
    REQUIRE(r);
    CHECK(r->status == 403);
}

TEST_CASE("tag_routes: POST /api/tags/query gates on the fleet-read gate for Tag:Read, "
          "and a null store 503s after",
          "[server][routes][tag_routes]") {
    MockHarness h; // store stays null
    h.wire();
    auto r = h.sink.Post("/api/tags/query", R"({"key":"role"})");
    REQUIRE(r);
    CHECK(h.gate.fleet_calls == 1);
    CHECK(h.gate.last_type == "Tag");
    CHECK(h.gate.last_op == "Read");
    CHECK(r->status == 503);
}

TEST_CASE("tag_routes: POST /api/tags/query never consults perm_fn (the fleet-read gate is the "
          "sole gate)",
          "[server][routes][tag_routes]") {
    MockHarness h;
    h.perm_allow = false; // a stacked global perm_fn would refuse here
    h.wire();
    auto r = h.sink.Post("/api/tags/query", R"({"key":"role"})");
    REQUIRE(r);
    CHECK(h.perm_calls == 0);
    CHECK(r->status == 503); // past the gate: the null store, not a 403 from perm_fn
}

TEST_CASE("tag_routes: POST /api/tags/query -- the service-scoped deny runs BEFORE the "
          "fleet-read gate and ends the request",
          "[server][routes][tag_routes]") {
    MockHarness h;
    h.gate.service_scoped = true;
    h.wire();
    auto r = h.sink.Post("/api/tags/query", R"({"key":"role"})");
    REQUIRE(r);
    CHECK(r->status == 403);
    CHECK(h.gate.deny_calls == 1);
    CHECK(h.gate.last_deny_action == "tag.query.access_denied");
    CHECK(h.gate.last_deny_target_type == "Tag");
    CHECK(h.gate.fleet_calls == 0); // never reached: a service token stays refused
    CHECK(h.perm_calls == 0);
}

TEST_CASE("tag_routes: POST /api/tags/query -- call order is service-scoped deny, then the "
          "fleet-read gate",
          "[server][routes][tag_routes]") {
    MockHarness h;
    h.wire();
    (void)h.sink.Post("/api/tags/query", R"({"key":"role"})");
    REQUIRE(h.gate.call_order.size() == 2);
    CHECK(h.gate.call_order[0] == "deny");
    CHECK(h.gate.call_order[1] == "fleet");
}

TEST_CASE("tag_routes: POST /api/tags/query -- a gate denial forwards the gate's own status "
          "and body, no store read",
          "[server][routes][tag_routes]") {
    MockHarness h;
    h.gate.admitted = false;
    h.gate.deny_status = 503; // e.g. a degraded RBAC read
    h.wire();
    auto r = h.sink.Post("/api/tags/query", R"({"key":"role"})");
    REQUIRE(r);
    CHECK(r->status == 503);
    CHECK(r->body.find("gate denied") != std::string::npos);
}

TEST_CASE("tag_routes: POST /api/tags/query -- an unwired gate fails closed with 503, never "
          "an unrestricted read",
          "[server][routes][tag_routes]") {
    MockHarness h;
    h.gate.wired = false;
    h.wire();
    auto r = h.sink.Post("/api/tags/query", R"({"key":"role"})");
    REQUIRE(r);
    CHECK(r->status == 503);
    CHECK(h.perm_calls == 0); // no fallback to the global gate
}

TEST_CASE("tag_routes: POST /api/tags/query -- the deny closure wired but the fleet-read closure "
          "unwired fails closed with 503 before the deny is consulted",
          "[server][routes][tag_routes]") {
    MockHarness h;
    h.gate.fleet_wired = false;
    h.wire();
    auto r = h.sink.Post("/api/tags/query", R"({"key":"role"})");
    REQUIRE(r);
    CHECK(r->status == 503);
    // The unwired answer, not the null-store answer that follows a passed gate.
    CHECK(r->body.find("service unavailable") != std::string::npos);
    CHECK(r->body.find("tag store not available") == std::string::npos);
    CHECK(h.gate.deny_calls == 0);
    CHECK(h.gate.fleet_calls == 0);
    CHECK(h.perm_calls == 0);
}

TEST_CASE("tag_routes: POST /api/tags/query -- the fleet-read closure wired but the deny closure "
          "unwired fails closed with 503, the gate never called",
          "[server][routes][tag_routes]") {
    MockHarness h;
    h.gate.deny_wired = false;
    h.wire();
    auto r = h.sink.Post("/api/tags/query", R"({"key":"role"})");
    REQUIRE(r);
    CHECK(r->status == 503);
    CHECK(r->body.find("service unavailable") != std::string::npos);
    CHECK(r->body.find("tag store not available") == std::string::npos);
    CHECK(h.gate.fleet_calls == 0); // a wired gate is never reached without the deny
    CHECK(h.gate.deny_calls == 0);
    CHECK(h.perm_calls == 0);
}

TEST_CASE("tag_routes: POST /api/tags/set -- auth_fn is called BEFORE the null-store check; "
          "a denied auth never touches the store",
          "[server][routes][tag_routes]") {
    MockHarness h; // store stays null
    h.auth_allow = false;
    h.wire();
    auto r = h.sink.Post("/api/tags/set", R"({"agent_id":"agent-1","key":"role","value":"x"})");
    REQUIRE(r);
    CHECK(r->status == 401);
    CHECK(h.auth_fn_calls == 1);
    CHECK(h.audits.empty());
}

TEST_CASE("tag_routes: POST /api/tags/set -- an allowed auth with a null store 503s, "
          "past auth but before any body parsing/gate",
          "[server][routes][tag_routes]") {
    MockHarness h; // store stays null
    h.wire();
    auto r = h.sink.Post("/api/tags/set", R"({"agent_id":"agent-1","key":"role","value":"x"})");
    REQUIRE(r);
    CHECK(r->status == 503);
    CHECK(h.auth_fn_calls == 1);
}

TEST_CASE("tag_routes: POST /api/tags/delete -- auth_fn is called BEFORE the null-store "
          "check; a denied auth never touches the store",
          "[server][routes][tag_routes]") {
    MockHarness h; // store stays null
    h.auth_allow = false;
    h.wire();
    auto r = h.sink.Post("/api/tags/delete", R"({"agent_id":"agent-1","key":"role"})");
    REQUIRE(r);
    CHECK(r->status == 401);
    CHECK(h.auth_fn_calls == 1);
}

TEST_CASE("tag_routes: POST /api/tags/delete -- an allowed auth with a null store 503s",
          "[server][routes][tag_routes]") {
    MockHarness h; // store stays null
    h.wire();
    auto r = h.sink.Post("/api/tags/delete", R"({"agent_id":"agent-1","key":"role"})");
    REQUIRE(r);
    CHECK(r->status == 503);
}

// ── PG-backed: real TagStore via the shared TagStorePg helper ──────────────

namespace {

/// Declaration order: `tag_store` before `sink` (see MockHarness's comment
/// above -- `sink`'s captured handlers hold `deps.store`, a raw pointer into
/// `tag_store`).
struct PgHarness {
    yuzu::test::TagStorePg tag_store; // SKIPs the TEST_CASE if no PG DSN.

    bool auth_allow{true};
    std::string auth_username{"tester"};

    bool perm_allow{true};
    int perm_calls{0};

    QueryGateStub gate;

    bool scoped_perm_allow{true};
    std::string last_scoped_type, last_scoped_op, last_scoped_agent_id;
    int scoped_perm_fn_calls{0};

    bool deny_result{false};
    std::vector<DenyCall> deny_calls;

    std::vector<AuditRow> audits;
    std::vector<std::string> push_calls;

    yuzu::server::test::TestRouteSink sink; // LAST — see MockHarness's comment.

    PgHarness() {
        tag::Deps deps;
        deps.store = tag_store.get();
        gate.install(deps);
        deps.auth_fn = [this](const httplib::Request&,
                              httplib::Response& res) -> std::optional<auth::Session> {
            if (!auth_allow) {
                res.status = 401;
                res.set_content(R"({"error":{"code":401,"message":"unauthenticated"}})",
                                "application/json");
                return std::nullopt;
            }
            auth::Session s;
            s.username = auth_username;
            return s;
        };
        deps.perm_fn = [this](const httplib::Request&, httplib::Response& res, const std::string&,
                              const std::string&) {
            ++perm_calls;
            if (!perm_allow) {
                res.status = 403;
                res.set_content(R"({"error":{"code":403,"message":"denied"}})",
                                "application/json");
                return false;
            }
            return true;
        };
        deps.scoped_perm_fn = [this](const httplib::Request&, httplib::Response& res,
                                     const std::string& type, const std::string& op,
                                     const std::string& agent_id) {
            ++scoped_perm_fn_calls;
            last_scoped_type = type;
            last_scoped_op = op;
            last_scoped_agent_id = agent_id;
            if (!scoped_perm_allow) {
                res.status = 403;
                res.set_content(R"({"error":{"code":403,"message":"denied"}})",
                                "application/json");
                return false;
            }
            return true;
        };
        deps.deny_service_scoped_tag_mutation_fn =
            [this](const httplib::Request&, httplib::Response& res, const std::string& action,
                  const std::string& agent_id, const std::string& key) -> bool {
            deny_calls.push_back({action, agent_id, key});
            if (deny_result) {
                res.status = 403;
                res.set_content(R"({"error":{"code":403,"message":"denied"}})",
                                "application/json");
                return true;
            }
            return false;
        };
        deps.audit_fn = [this](const httplib::Request&, const std::string& a, const std::string& r,
                               const std::string& tt, const std::string& ti,
                               const std::string& d) -> bool {
            audits.push_back({a, r, tt, ti, d});
            return true;
        };
        deps.push_asset_tags_to_agent_fn = [this](const std::string& id) {
            push_calls.push_back(id);
        };
        tag::register_tag_routes(sink, deps);
    }
};

} // namespace

// ── POST /api/tags/set: gate ordering + side effects ────────────────────────

TEST_CASE("POST /api/tags/set: deny_service_scoped_tag_mutation_fn is called BEFORE "
          "scoped_perm_fn, and a deny short-circuits before it",
          "[server][routes][tag_routes][rest][pg]") {
    PgHarness h;
    h.deny_result = true;
    auto r = h.sink.Post("/api/tags/set",
                         R"({"agent_id":"agent-1","key":"role","value":"eng"})");
    REQUIRE(r);
    CHECK(r->status == 403);
    REQUIRE(h.deny_calls.size() == 1);
    CHECK(h.deny_calls[0].action == "tag.set");
    CHECK(h.deny_calls[0].agent_id == "agent-1");
    CHECK(h.deny_calls[0].key == "role");
    CHECK(h.scoped_perm_fn_calls == 0); // never reached
}

TEST_CASE("POST /api/tags/set: scoped_perm_fn gates Tag:Write scoped to agent_id",
          "[server][routes][tag_routes][rest][pg]") {
    PgHarness h;
    auto r = h.sink.Post("/api/tags/set",
                         R"({"agent_id":"agent-1","key":"role","value":"eng"})");
    REQUIRE(r);
    REQUIRE(h.scoped_perm_fn_calls == 1);
    CHECK(h.last_scoped_type == "Tag");
    CHECK(h.last_scoped_op == "Write");
    CHECK(h.last_scoped_agent_id == "agent-1");
    CHECK(r->status == 200);
}

TEST_CASE("POST /api/tags/set: a scoped_perm_fn denial 403s and writes nothing",
          "[server][routes][tag_routes][rest][pg]") {
    PgHarness h;
    h.scoped_perm_allow = false;
    auto r = h.sink.Post("/api/tags/set",
                         R"({"agent_id":"agent-1","key":"role","value":"eng"})");
    REQUIRE(r);
    CHECK(r->status == 403);
    auto tags = h.tag_store->get_all_tags("agent-1");
    REQUIRE(tags.has_value());
    CHECK(tags->empty());
}

TEST_CASE("POST /api/tags/set: happy path writes the tag, audits success, and triggers "
          "push_asset_tags_to_agent_fn for a structured category key",
          "[server][routes][tag_routes][rest][pg]") {
    PgHarness h;
    auto r = h.sink.Post("/api/tags/set",
                         R"({"agent_id":"agent-1","key":"role","value":"engineer"})");
    REQUIRE(r);
    CHECK(r->status == 200);

    auto tags = h.tag_store->get_all_tags("agent-1");
    REQUIRE(tags.has_value());
    REQUIRE(tags->size() == 1);
    CHECK((*tags)[0].key == "role");
    CHECK((*tags)[0].value == "engineer");

    REQUIRE(h.audits.size() == 1);
    CHECK(h.audits[0].action == "tag.set");
    CHECK(h.audits[0].result == "success");

    REQUIRE(h.push_calls.size() == 1);
    CHECK(h.push_calls[0] == "agent-1");
}

TEST_CASE("POST /api/tags/set: a service tag write is stored and answers 200 (#6352)",
          "[server][routes][tag_routes][rest][pg]") {
    // The route used to create a dynamic `Service: <value>` group as a side effect of a
    // `service` tag write. `tag::Deps` now holds no handle on any group store, so a
    // "no group was created" assertion here could not fail on this route: this case
    // pins only the route's own effect (status and the stored tag). The pin against the
    // side effect returning is the closed-set source tripwire in the wiring case at the
    // end of this file, "no service-group creation is reachable from the tag routes".
    PgHarness h;

    auto r = h.sink.Post("/api/tags/set",
                         R"({"agent_id":"agent-1","key":"service","value":"printers"})");
    REQUIRE(r);
    CHECK(r->status == 200);

    auto tags = h.tag_store->get_all_tags("agent-1");
    REQUIRE(tags.has_value());
    REQUIRE(tags->size() == 1);
    CHECK((*tags)[0].key == "service");
    CHECK((*tags)[0].value == "printers");
}

TEST_CASE("POST /api/tags/set: an out-of-set value for a closed category is a 400, audited "
          "as a failure, and nothing is stored or pushed (B1: set_tag_checked)",
          "[server][routes][tag_routes][rest][pg]") {
    PgHarness h;
    auto r = h.sink.Post("/api/tags/set",
                         R"({"agent_id":"agent-1","key":"environment","value":"foo"})");
    REQUIRE(r);
    CHECK(r->status == 400);
    CHECK(r->body.find("allowed values are") != std::string::npos);
    auto tags = h.tag_store->get_all_tags("agent-1");
    REQUIRE(tags.has_value());
    CHECK(tags->empty());
    REQUIRE(h.audits.size() == 1);
    CHECK(h.audits[0].action == "tag.set");
    CHECK(h.audits[0].result == "failure");
    CHECK(h.push_calls.empty());
}

TEST_CASE("POST /api/tags/set: an in-set environment value is stored; a value already stored "
          "out of set (agent-synced) still lists and can be deleted",
          "[server][routes][tag_routes][rest][pg]") {
    PgHarness h;
    auto ok = h.sink.Post("/api/tags/set",
                          R"({"agent_id":"agent-1","key":"environment","value":"UAT"})");
    REQUIRE(ok);
    CHECK(ok->status == 200);

    // The unchecked setter is what agent-synced tags use, so an out-of-set
    // value can legitimately already be stored.
    REQUIRE(h.tag_store->set_tag("agent-2", "environment", "foo", "agent"));
    auto tags = h.tag_store->get_all_tags("agent-2");
    REQUIRE(tags.has_value());
    REQUIRE(tags->size() == 1);
    CHECK((*tags)[0].value == "foo");

    auto del = h.sink.Post("/api/tags/delete", R"({"agent_id":"agent-2","key":"environment"})");
    REQUIRE(del);
    CHECK(del->status == 200);
    auto after = h.tag_store->get_all_tags("agent-2");
    REQUIRE(after.has_value());
    CHECK(after->empty());
}

TEST_CASE("POST /api/tags/set: a non-category free-form key does NOT trigger "
          "push_asset_tags_to_agent_fn",
          "[server][routes][tag_routes][rest][pg]") {
    PgHarness h;
    auto r = h.sink.Post("/api/tags/set",
                         R"({"agent_id":"agent-1","key":"custom_note","value":"hello"})");
    REQUIRE(r);
    CHECK(r->status == 200);
    CHECK(h.push_calls.empty());
}

TEST_CASE("POST /api/tags/set: an invalid tag key is a 400, unaudited, gates never reached",
          "[server][routes][tag_routes][rest][pg]") {
    PgHarness h;
    auto r = h.sink.Post("/api/tags/set",
                         R"({"agent_id":"agent-1","key":"bad key!","value":"x"})");
    REQUIRE(r);
    CHECK(r->status == 400);
    CHECK(h.deny_calls.empty());
    CHECK(h.scoped_perm_fn_calls == 0);
    CHECK(h.audits.empty());
}

TEST_CASE("POST /api/tags/set: missing agent_id/key is a 400 before any gate",
          "[server][routes][tag_routes][rest][pg]") {
    PgHarness h;
    auto r = h.sink.Post("/api/tags/set", R"({"key":"role","value":"x"})");
    REQUIRE(r);
    CHECK(r->status == 400);
    CHECK(h.deny_calls.empty());
}

// #7811: the id reaches `target_id` (agent_id:key) on every audit row of these routes, and the
// service-tag guard and the scoped gate write denial rows from it, so an over-long or control-byte
// id is refused with a 400 before either and before any audit row. The gates here admit every
// caller, so a 400 with no gate call proves the id check runs first.
TEST_CASE("POST /api/tags/set and /delete: an unsafe agent id is a 400 before the service-tag "
          "guard, the scoped gate or any audit row",
          "[server][routes][tag_routes][rest][pg][audit]") {
    PgHarness h;
    const std::vector<std::string> bad = {std::string(257, 'a'), std::string("dev\0A", 5),
                                          "dev\r\nA", "dev\nA", "dev\tA"};
    for (const auto& id : bad) {
        INFO(id.substr(0, 16));
        for (const char* route : {"/api/tags/set", "/api/tags/delete"}) {
            auto r = h.sink.Post(
                route, json{{"agent_id", id}, {"key", "role"}, {"value", "eng"}}.dump());
            REQUIRE(r);
            CHECK(r->status == 400);
            CHECK(json::parse(r->body)["error"]["message"] == "Invalid device id.");
        }
    }
    CHECK(h.deny_calls.empty());
    CHECK(h.scoped_perm_fn_calls == 0);
    CHECK(h.audits.empty());

    // A 256-byte printable id is safe and reaches the gates.
    h.sink.Post("/api/tags/set",
                json{{"agent_id", std::string(256, 'a')}, {"key", "role"}, {"value", "eng"}}.dump());
    CHECK(h.deny_calls.size() == 1);
    CHECK(h.scoped_perm_fn_calls == 1);
}

// #7811: the tag KEY reaches `target_id` (agent_id:key) on the `not_found` row of a delete and on
// every other tag row, so a key over 64 bytes or with a byte below 0x20 is a 400 before the
// service-tag guard, the scoped gate and any audit row. `/api/tags/set` already runs the tag
// store's key rules there (its own `invalid tag key` text); `/api/tags/delete` takes the size and
// control-byte floor only, so a stored key with other characters can still be deleted. The gates
// admit every caller, so a 400 with no gate call proves the key check runs first.
TEST_CASE("POST /api/tags/set and /delete: an unsafe tag key is a 400 before the service-tag "
          "guard, the scoped gate or any audit row",
          "[server][routes][tag_routes][rest][pg][audit]") {
    PgHarness h;
    const std::vector<std::string> bad = {std::string(65, 'k'), std::string("k\0y", 3), "k\r\ny",
                                          "k\ny", "k\ty"};
    for (const auto& key : bad) {
        INFO(key.substr(0, 16));
        for (const char* route : {"/api/tags/set", "/api/tags/delete"}) {
            auto r = h.sink.Post(
                route, json{{"agent_id", "agent-A"}, {"key", key}, {"value", "eng"}}.dump());
            REQUIRE(r);
            CHECK(r->status == 400);
            CHECK(json::parse(r->body)["error"]["message"] ==
                  (std::string(route) == "/api/tags/set" ? "invalid tag key"
                                                         : "Invalid tag key."));
        }
    }
    CHECK(h.deny_calls.empty());
    CHECK(h.scoped_perm_fn_calls == 0);
    CHECK(h.audits.empty());

    // A 64-byte printable key is safe on both routes and reaches the gates.
    const std::string edge(64, 'k');
    for (const char* route : {"/api/tags/set", "/api/tags/delete"})
        h.sink.Post(route, json{{"agent_id", "agent-A"}, {"key", edge}, {"value", "eng"}}.dump());
    CHECK(h.deny_calls.size() == 2);
    CHECK(h.scoped_perm_fn_calls == 2);

    // A key outside the tag store's charset, within the floor, is refused by `/set`'s own rules
    // but passes `/delete`'s floor: a stored key like that must stay deletable.
    h.deny_calls.clear();
    h.scoped_perm_fn_calls = 0;
    auto set_bad = h.sink.Post(
        "/api/tags/set", json{{"agent_id", "agent-A"}, {"key", "two words"}, {"value", "eng"}}.dump());
    REQUIRE(set_bad);
    CHECK(set_bad->status == 400);
    CHECK(h.deny_calls.empty());
    auto del_odd = h.sink.Post("/api/tags/delete",
                               json{{"agent_id", "agent-A"}, {"key", "two words"}}.dump());
    REQUIRE(del_odd);
    CHECK(h.deny_calls.size() == 1);
    CHECK(h.scoped_perm_fn_calls == 1);
}

// ── POST /api/tags/delete: gate ordering + audit ────────────────────────────

TEST_CASE("POST /api/tags/delete: deny_service_scoped_tag_mutation_fn is called BEFORE "
          "scoped_perm_fn",
          "[server][routes][tag_routes][rest][pg]") {
    PgHarness h;
    (void)h.tag_store->set_tag("agent-1", "role", "engineer", "api");
    h.deny_result = true;
    auto r = h.sink.Post("/api/tags/delete", R"({"agent_id":"agent-1","key":"role"})");
    REQUIRE(r);
    CHECK(r->status == 403);
    REQUIRE(h.deny_calls.size() == 1);
    CHECK(h.deny_calls[0].action == "tag.delete");
    CHECK(h.scoped_perm_fn_calls == 0);
    // Nothing deleted.
    auto tags = h.tag_store->get_all_tags("agent-1");
    REQUIRE(tags.has_value());
    CHECK(tags->size() == 1);
}

TEST_CASE("POST /api/tags/delete: happy path deletes the tag, scoped_perm_fn gates "
          "Tag:Delete scoped to agent_id, and audits success",
          "[server][routes][tag_routes][rest][pg]") {
    PgHarness h;
    (void)h.tag_store->set_tag("agent-1", "role", "engineer", "api");

    auto r = h.sink.Post("/api/tags/delete", R"({"agent_id":"agent-1","key":"role"})");
    REQUIRE(r);
    CHECK(r->status == 200);
    auto body = json::parse(r->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    CHECK(body["deleted"] == true);

    REQUIRE(h.scoped_perm_fn_calls == 1);
    CHECK(h.last_scoped_type == "Tag");
    CHECK(h.last_scoped_op == "Delete");
    CHECK(h.last_scoped_agent_id == "agent-1");

    REQUIRE(h.audits.size() == 1);
    CHECK(h.audits[0].action == "tag.delete");
    CHECK(h.audits[0].result == "success");

    auto tags = h.tag_store->get_all_tags("agent-1");
    REQUIRE(tags.has_value());
    CHECK(tags->empty());
}

TEST_CASE("POST /api/tags/delete: deleting a nonexistent tag audits not_found, not "
          "success",
          "[server][routes][tag_routes][rest][pg]") {
    PgHarness h;
    auto r = h.sink.Post("/api/tags/delete", R"({"agent_id":"agent-1","key":"role"})");
    REQUIRE(r);
    CHECK(r->status == 200);
    auto body = json::parse(r->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    CHECK(body["deleted"] == false);

    REQUIRE(h.audits.size() == 1);
    CHECK(h.audits[0].result == "not_found");
}

// ── GET /api/tags + POST /api/tags/query: happy paths, unaudited ───────────

TEST_CASE("GET /api/tags: happy path lists an agent's tags, unaudited",
          "[server][routes][tag_routes][rest][pg]") {
    PgHarness h;
    (void)h.tag_store->set_tag("agent-1", "role", "engineer", "api");

    auto r = h.sink.Get("/api/tags?agent_id=agent-1");
    REQUIRE(r);
    CHECK(r->status == 200);
    auto body = json::parse(r->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    CHECK(body["agent_id"] == "agent-1");
    REQUIRE(body["tags"].size() == 1);
    CHECK(body["tags"][0]["key"] == "role");
    CHECK(body["tags"][0]["value"] == "engineer");
    CHECK(h.audits.empty());
}

TEST_CASE("GET /api/tags: a missing agent_id parameter is a 400",
          "[server][routes][tag_routes][rest][pg]") {
    PgHarness h;
    auto r = h.sink.Get("/api/tags");
    REQUIRE(r);
    CHECK(r->status == 400);
}

TEST_CASE("POST /api/tags/query: happy path returns the agents carrying a tag, unaudited",
          "[server][routes][tag_routes][rest][pg]") {
    PgHarness h;
    REQUIRE(h.tag_store->set_tag("agent-1", "role", "engineer", "api").has_value());
    REQUIRE(h.tag_store->set_tag("agent-2", "role", "manager", "api").has_value());

    auto r = h.sink.Post("/api/tags/query", R"({"key":"role","value":"engineer"})");
    REQUIRE(r);
    CHECK(r->status == 200);
    auto body = json::parse(r->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    REQUIRE(body["agents"].size() == 1);
    CHECK(body["agents"][0] == "agent-1");
    CHECK(h.audits.empty());
}

TEST_CASE("POST /api/tags/query: a missing key is a 400",
          "[server][routes][tag_routes][rest][pg]") {
    PgHarness h;
    auto r = h.sink.Post("/api/tags/query", R"({})");
    REQUIRE(r);
    CHECK(r->status == 400);
}

namespace {
/// The agents array of a POST /api/tags/query body as a set (the store's row order is not part
/// of the contract).
std::set<std::string> query_ids(const std::string& body) {
    auto j = json::parse(body, nullptr, false);
    REQUIRE_FALSE(j.is_discarded());
    std::set<std::string> out;
    for (const auto& a : j["agents"])
        out.insert(a.get<std::string>());
    return out;
}

void seed_four_agents(PgHarness& h) {
    for (const char* id : {"agent-1", "agent-2", "agent-3", "agent-4"})
        REQUIRE(h.tag_store->set_tag(id, "role", "web", "api").has_value());
}
} // namespace

TEST_CASE("POST /api/tags/query: a scoped caller sees exactly the ids inside its scope, and "
          "an out-of-scope id appears nowhere in the response",
          "[server][routes][tag_routes][rest][pg]") {
    PgHarness h;
    seed_four_agents(h);
    h.gate.scope = std::unordered_set<std::string>{"agent-1", "agent-3"};
    auto r = h.sink.Post("/api/tags/query", R"({"key":"role"})");
    REQUIRE(r);
    CHECK(r->status == 200);
    CHECK(query_ids(r->body) == std::set<std::string>{"agent-1", "agent-3"});
    auto j = json::parse(r->body);
    CHECK(j["count"].get<int>() == 2); // the visible list's size, not the matched total
    CHECK(r->body.find("agent-2") == std::string::npos);
    CHECK(r->body.find("agent-4") == std::string::npos);
    CHECK(h.perm_calls == 0);
}

TEST_CASE("POST /api/tags/query: a scope naming agents that do not match yields only the "
          "intersection",
          "[server][routes][tag_routes][rest][pg]") {
    PgHarness h;
    REQUIRE(h.tag_store->set_tag("agent-1", "role", "web", "api").has_value());
    REQUIRE(h.tag_store->set_tag("agent-2", "role", "db", "api").has_value());
    h.gate.scope = std::unordered_set<std::string>{"agent-2", "agent-9"};
    auto r = h.sink.Post("/api/tags/query", R"({"key":"role","value":"web"})");
    REQUIRE(r);
    CHECK(r->status == 200);
    CHECK(query_ids(r->body).empty()); // agent-1 matches but is out of scope
    CHECK(r->body.find("agent-1") == std::string::npos);
}

TEST_CASE("POST /api/tags/query: an unconfined caller sees every matching id",
          "[server][routes][tag_routes][rest][pg]") {
    PgHarness h;
    seed_four_agents(h);
    h.gate.scope = std::nullopt;
    auto r = h.sink.Post("/api/tags/query", R"({"key":"role"})");
    REQUIRE(r);
    CHECK(r->status == 200);
    CHECK(query_ids(r->body) ==
          std::set<std::string>{"agent-1", "agent-2", "agent-3", "agent-4"});
}

TEST_CASE("POST /api/tags/query: a deny-all scope is a 200 with no ids (never the whole fleet)",
          "[server][routes][tag_routes][rest][pg]") {
    PgHarness h;
    seed_four_agents(h);
    h.gate.scope = std::unordered_set<std::string>{}; // engaged-empty
    auto r = h.sink.Post("/api/tags/query", R"({"key":"role"})");
    REQUIRE(r);
    CHECK(r->status == 200);
    CHECK(query_ids(r->body).empty());
    CHECK(json::parse(r->body)["count"].get<int>() == 0);
}

TEST_CASE("POST /api/tags/query: a degraded store is a 503, never an empty id list",
          "[server][routes][tag_routes][rest][pg]") {
    PgHarness h;
    seed_four_agents(h);
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.tag_store.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult r{PQexec(conn.get(), "DROP TABLE tag_store.tags CASCADE")};
        REQUIRE(r.ok());
    }
    auto r = h.sink.Post("/api/tags/query", R"({"key":"role"})");
    REQUIRE(r);
    CHECK(r->status == 503);
    CHECK(r->body.find("tag store unavailable") != std::string::npos);
    CHECK(r->body.find("\"agents\"") == std::string::npos);
}

TEST_CASE("POST /api/tags/query: a service-scoped token is refused before the gate and the "
          "store",
          "[server][routes][tag_routes][rest][pg]") {
    PgHarness h;
    seed_four_agents(h);
    h.gate.service_scoped = true;
    auto r = h.sink.Post("/api/tags/query", R"({"key":"role"})");
    REQUIRE(r);
    CHECK(r->status == 403);
    CHECK(h.gate.fleet_calls == 0);
    CHECK(r->body.find("agent-1") == std::string::npos);
}

// ═══════════════════════════════════════════════════════════════════════════
// Wiring tripwire: every case above proves register_tag_routes' OWN handlers
// are correct, but nothing above reads server.cpp — a future edit that drops
// the production `register_tag_routes(...)` call at server.cpp's
// registration site would leave every case above green while the real
// server 404s all 4 routes. Mirrors test_schedule_routes.cpp's tripwire.
// ═══════════════════════════════════════════════════════════════════════════

TEST_CASE("tag_routes: wiring -- server.cpp still calls register_tag_routes",
          "[server][routes][tag_routes]") {
#ifndef YUZU_SERVER_SRC_DIR
#error "YUZU_SERVER_SRC_DIR must be injected by tests/meson.build."
#endif
    std::ifstream in(std::filesystem::path(YUZU_SERVER_SRC_DIR) / "server.cpp");
    REQUIRE(in.is_open());
    std::string src{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    CHECK(src.find("register_tag_routes(") != std::string::npos);
}

// An unwired `fleet_read_fn` / `deny_service_scoped_fn` fails POST /api/tags/query CLOSED (503),
// so a dropped line in the production `tag::Deps{...}` initializer would pass every behavioural
// case above (they wire the closures themselves) while the real route answered 503 to every
// caller. Pin both designated initializers inside THAT initializer: the text from
// `tag::Deps{` to its matching brace, so a same-named line elsewhere in server.cpp cannot satisfy
// it. A best-effort lexical scan, not proof (it cannot tell the closure is the right one).
TEST_CASE("tag_routes: wiring -- server.cpp's tag::Deps initializer names fleet_read_fn and "
          "deny_service_scoped_fn",
          "[server][routes][tag_routes]") {
#ifndef YUZU_SERVER_SRC_DIR
#error "YUZU_SERVER_SRC_DIR must be injected by tests/meson.build."
#endif
    std::ifstream in(std::filesystem::path(YUZU_SERVER_SRC_DIR) / "server.cpp",
                     std::ios::binary);
    REQUIRE(in.is_open());
    std::string src{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};

    const std::string open_token = "tag::Deps{";
    const auto start = src.find(open_token);
    REQUIRE(start != std::string::npos);
    REQUIRE(src.find(open_token, start + 1) == std::string::npos); // exactly one production site
    std::size_t depth = 0;
    std::size_t end = std::string::npos;
    for (std::size_t i = start + open_token.size() - 1; i < src.size(); ++i) {
        if (src[i] == '{')
            ++depth;
        else if (src[i] == '}' && --depth == 0) {
            end = i;
            break;
        }
    }
    REQUIRE(end != std::string::npos);
    const std::string init = src.substr(start, end - start);
    CHECK(init.find(".fleet_read_fn =") != std::string::npos);
    CHECK(init.find(".deny_service_scoped_fn =") != std::string::npos);
    // The store the closures guard is wired in the same initializer.
    CHECK(init.find(".store =") != std::string::npos);
}

// #6352: best-effort lexical backstop, closed-set rather than name-only. A string scan, not
// proof: it cannot see a differently named helper that builds a group some other way, so the
// behavioural cases for the REST v1 route (test_rest_tag_routes.cpp) and MCP `set_tag`
// (test_mcp_server.cpp) stay the real pins there. What it pins:
//   1. the removed helper's name appears in none of the files that handle a tag write or build
//      the server;
//   2. `refresh_dynamic_membership(` has no production caller in those files (its removal or
//      replacement belongs to the dynamic-membership work, which owns that string);
//   3. `create_group(` is called exactly once in server.cpp (the root "All Devices" bootstrap)
//      and never in the tag route files, whatever a new helper is called;
//   4. the removed `ServiceGroupFn` parameter does not come back through a later merge, in
//      the production tree or in a test call site.
namespace {

// One read of the whole file: size it, then a single in.read().
std::string read_whole_file(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    INFO("file: " << path.string());
    REQUIRE(in.is_open());
    const auto size = static_cast<std::streamsize>(in.tellg());
    REQUIRE(size >= 0);
    std::string out(static_cast<std::size_t>(size), '\0');
    in.seekg(0);
    in.read(out.data(), size);
    REQUIRE(in.gcount() == size);
    return out;
}

std::size_t count_occurrences(const std::string& haystack, const std::string& needle) {
    std::size_t n = 0;
    for (auto pos = haystack.find(needle); pos != std::string::npos;
         pos = haystack.find(needle, pos + needle.size()))
        ++n;
    return n;
}

} // namespace

TEST_CASE("tag_routes: wiring -- no service-group creation is reachable from the tag routes",
          "[server][routes][tag_routes]") {
#ifndef YUZU_SERVER_SRC_DIR
#error "YUZU_SERVER_SRC_DIR must be injected by tests/meson.build."
#endif
    const std::filesystem::path src_dir{YUZU_SERVER_SRC_DIR};

    SECTION("the removed helper is named in no tag-handling or server file") {
        for (const char* file : {"server.cpp", "tag_routes.cpp", "tag_routes.hpp",
                                 "rest_api_v1.cpp", "mcp_server.cpp", "dashboard_routes.cpp"}) {
            INFO("file: " << file);
            INFO("a service tag write must not create a management group (#6352): the removed "
                 "helper must not return, and nothing here may refresh dynamic membership");
            const std::string src = read_whole_file(src_dir / file);
            CHECK(src.find("ensure_service_management_group") == std::string::npos);
            CHECK(src.find("refresh_dynamic_membership(") == std::string::npos);
        }
    }

    SECTION("create_group( is called once in server.cpp (the root bootstrap) and never in the "
            "tag route files") {
        // A new caller of ManagementGroupStore::create_group in server.cpp, or any call from a
        // tag route, is a new group-creation path. It needs its own ManagementGroup:Write
        // check and audit row, and a deliberate change to these counts.
        INFO("server.cpp must call create_group( once (the root group bootstrap) and the tag route"
             " files never: another call is a new group-creation path that needs its own"
             " ManagementGroup:Write check and audit row (#6352)");
        CHECK(count_occurrences(read_whole_file(src_dir / "server.cpp"), "create_group(") == 1);
        CHECK(count_occurrences(read_whole_file(src_dir / "tag_routes.cpp"), "create_group(") == 0);
        CHECK(count_occurrences(read_whole_file(src_dir / "tag_routes.hpp"), "create_group(") == 0);
    }

    SECTION("the removed ServiceGroupFn parameter is in no production or test file") {
        // RestApiV1::register_routes lost its ServiceGroupFn parameter, and its call sites
        // lost the matching positional `{}`. A merge of dev that adds a call site written
        // against the old signature still compiles when the argument that follows is
        // `{}`-constructible, and silently shifts every later argument. If this fails after a
        // merge, remove the extra `{}` (the old `service_group_fn` slot) from that call site
        // so each later argument is back in its own parameter. The names are searched in the
        // production tree and in every test file except this one, which names them here.
        // YUZU_TEST_GOLDEN_DIR is tests/unit/server/golden, so its parent is the directory
        // holding the server test sources (no new meson define is needed).
#ifndef YUZU_TEST_GOLDEN_DIR
#error "YUZU_TEST_GOLDEN_DIR must be injected by tests/meson.build."
#endif
        const std::filesystem::path test_dir =
            std::filesystem::path{YUZU_TEST_GOLDEN_DIR}.parent_path();
        REQUIRE(std::filesystem::exists(test_dir / "test_tag_routes.cpp"));

        std::size_t scanned = 0;
        const auto scan_tree = [&](const std::filesystem::path& root, bool skip_this_file) {
            std::error_code ec;
            std::filesystem::recursive_directory_iterator it(root, ec);
            INFO("directory: " << root.string() << " (" << ec.message() << ")");
            REQUIRE_FALSE(ec);
            for (const auto& entry : it) {
                std::error_code file_ec;
                const bool is_file = entry.is_regular_file(file_ec);
                INFO("entry: " << entry.path().string() << " (" << file_ec.message() << ")");
                REQUIRE_FALSE(file_ec); // an unreadable entry is a failure, never a silent skip
                if (!is_file)
                    continue;
                const auto ext = entry.path().extension().string();
                if (ext != ".cpp" && ext != ".hpp" && ext != ".h")
                    continue;
                if (skip_this_file && entry.path().filename() == "test_tag_routes.cpp")
                    continue;
                INFO("file: " << entry.path().string());
                INFO("the ServiceGroupFn parameter of RestApiV1::register_routes was removed; if "
                     "this follows a merge of dev, delete the extra {} (the old service_group_fn "
                     "slot) from that call site so every later argument binds to its own "
                     "parameter");
                const std::string src = read_whole_file(entry.path());
                CHECK(src.find("service_group_fn") == std::string::npos);
                CHECK(src.find("ServiceGroupFn") == std::string::npos);
                ++scanned;
            }
        };
        scan_tree(src_dir, false);
        const std::size_t production_files = scanned;
        scan_tree(test_dir, true);
        // A wrong directory would scan nothing and pass: floor both counts.
        INFO("production files scanned under " << src_dir.string() << ": " << production_files);
        CHECK(production_files > 100);
        INFO("test files scanned under " << test_dir.string() << ": "
                                         << (scanned - production_files));
        CHECK(scanned - production_files > 100);
    }
}
