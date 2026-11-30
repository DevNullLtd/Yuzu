/// @file test_tag_routes.cpp
/// HTTP-level coverage for the 4-route Tags API (#2542 PR-11) — driven
/// in-process through TestRouteSink (no httplib acceptor, #438), mirroring
/// test_custom_properties_routes.cpp's / test_schedule_routes.cpp's Harness
/// shape.
///
/// Split into two Harnesses:
///   - `MockHarness` (no Postgres needed): registration shape, the
///     GET/POST-query gate pin (`perm_fn` Tag:Read), and the auth-then-store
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

#include "test_mgmt_group_pg_helper.hpp"
#include "test_tag_store_pg_helper.hpp"

#include "../test_helpers.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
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

    std::vector<AuditRow> audits;

    yuzu::server::test::TestRouteSink sink;

    void wire() {
        tag::Deps deps;
        deps.store = store;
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

TEST_CASE("tag_routes: POST /api/tags/query gates on Tag:Read, and a null store 503s after",
          "[server][routes][tag_routes]") {
    MockHarness h; // store stays null
    h.wire();
    auto r = h.sink.Post("/api/tags/query", R"({"key":"role"})");
    REQUIRE(r);
    CHECK(h.last_perm_type == "Tag");
    CHECK(h.last_perm_op == "Read");
    CHECK(r->status == 503);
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

TEST_CASE("POST /api/tags/set: a service tag write creates no management group (#6352)",
          "[server][routes][tag_routes][rest][pg]") {
    // The route used to create a dynamic `Service: <value>` group as a side
    // effect of a `service` tag write. `tag::Deps` now holds no handle on any
    // group store, so this case cannot fail by construction on this route: it
    // documents the intent and runs against a real group store. The guard
    // that fails if the side effect returns is the source tripwire in the
    // wiring case at the end of this file (added later in the same PR).
    PgHarness h;
    yuzu::test::ManagementGroupStorePg groups;
    auto before = groups->list_groups_checked();
    REQUIRE(before.has_value());

    auto r = h.sink.Post("/api/tags/set",
                         R"({"agent_id":"agent-1","key":"service","value":"printers"})");
    REQUIRE(r);
    CHECK(r->status == 200);

    auto tags = h.tag_store->get_all_tags("agent-1");
    REQUIRE(tags.has_value());
    REQUIRE(tags->size() == 1);
    CHECK((*tags)[0].key == "service");
    CHECK((*tags)[0].value == "printers");

    CHECK_FALSE(groups->find_group_by_name("Service: printers").has_value());
    auto after = groups->list_groups_checked();
    REQUIRE(after.has_value());
    CHECK(after->size() == before->size());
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
    (void)h.tag_store->set_tag("agent-1", "role", "engineer", "api");
    (void)h.tag_store->set_tag("agent-2", "role", "manager", "api");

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

// #6352: best-effort lexical backstop. No route creates a management group as a
// side effect of a `service` tag write: the server helper is gone and nothing in
// the two tag-route files or server.cpp may name it or call the one function
// that helper fed. A string scan, not proof: a renamed helper would pass. The
// behavioural cases above are the real pins on the REST and legacy routes.
// `refresh_dynamic_membership(` has no production caller today; its removal or
// replacement belongs to the dynamic-membership work, which owns the second
// string.
TEST_CASE("tag_routes: wiring -- no service-group creation is reachable from the tag routes",
          "[server][routes][tag_routes]") {
#ifndef YUZU_SERVER_SRC_DIR
#error "YUZU_SERVER_SRC_DIR must be injected by tests/meson.build."
#endif
    for (const char* file : {"server.cpp", "tag_routes.cpp", "rest_api_v1.cpp"}) {
        INFO("file: " << file);
        std::ifstream in(std::filesystem::path(YUZU_SERVER_SRC_DIR) / file);
        REQUIRE(in.is_open());
        std::string src{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
        CHECK(src.find("ensure_service_management_group") == std::string::npos);
        CHECK(src.find("refresh_dynamic_membership(") == std::string::npos);
    }
}
