/**
 * test_rest_mgmt_group_audit_first.cpp: #7074: `POST /api/v1/management-groups` is audit-first
 * (ADR-0033 section 9, "no audit row, no mutation").
 *
 * The route stores an `attempted` row BEFORE it creates the group and refuses (503 +
 * `Sec-Audit-Failed`) when that row cannot be stored. A refusal that needs no write to decide
 * (permission, malformed body, `ManagementGroupStore::validate_new_group`) answers first and
 * burns no row. The session and the permission are decided again after the `attempted` row
 * (it can wait on the audit pool). A store fault on create answers 503 with a fixed message and
 * a `store_error` failure row; the store's database error text is never returned.
 *
 * Add member (POST .../members) and remove member (DELETE .../members/{agent}) follow the same
 * order: perm, store, body and field checks (and, for add, the group-exists 404) answer first and
 * burn no row; then the `attempted` row; then the session and permission again; then the write;
 * then the outcome row.
 *
 * PG-gated: ManagementGroupStore is a Postgres store (ADR-0042), so every case SKIPs when
 * YUZU_TEST_POSTGRES_DSN is unset and FAILs when it is set but broken.
 */

#include "collection_settings_orphan_owner.hpp"
#include "management_group_store.hpp"
#include "mgmt_group_body_shape.hpp" // the fixed body-shape refusal text
#include "mgmt_group_cascade_rows.hpp"
#include "mgmt_group_error.hpp"
#include "rest_api_v1.hpp"
#include "software_collection_settings_store.hpp"
#include "test_auth_db_pg_helper.hpp" // AuthDbPg: a real AuthDB for the agent-known flag
#include "test_mgmt_group_pg_helper.hpp"
#include "test_route_sink.hpp"

#include "../test_helpers.hpp"
#include "../test_log_capture.hpp"

#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

#include <yuzu/metrics.hpp>
#include <yuzu/server/auth_types.hpp>

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <libpq-fe.h>
#include <nlohmann/json.hpp>

#include <chrono>
#include <cstddef>
#include <cstdio>
#include <functional>
#include <optional>
#include <set>
#include <string>
#include <vector>

using namespace yuzu::server;

namespace {

constexpr const char* kCreate = "management_group.create";
constexpr const char* kAdd = "management_group.add_member";
constexpr const char* kRemove = "management_group.remove_member";
constexpr const char* kDelete = "management_group.delete";
constexpr const char* kUpdate = "management_group.update";
constexpr const char* kCascade = "management_group.role_cascade_removed";

struct AuditFirstHarness {
    // Declared FIRST: the store borrows it via set_metrics(), so it must outlive the store.
    yuzu::MetricsRegistry metrics;
    yuzu::test::ManagementGroupStorePg mgmt_bundle; // SKIPs without a PG DSN
    /// A real AuthDB (its own database), wired as `auth_db` only when the harness is built with
    /// `with_auth_db`; otherwise `auth_db` is null (the "no lookup source" case).
    std::optional<yuzu::test::AuthDbPg> auth_db_pg;
    /// #7274: the settings store and the orphan owner, on a second pool over the SAME database
    /// (built only with `with_orphan_owner`). Declared before `api`, which holds the owner.
    std::optional<yuzu::server::pg::PgPool> orphan_pool;
    std::optional<SoftwareCollectionSettingsStore> orphan_settings;
    std::optional<CollectionSettingsOrphanOwner> orphan_owner;
    RestApiV1 api;
    yuzu::server::test::TestRouteSink sink;

    struct AuditRow {
        std::string action;
        std::string result;
        std::string target_type;
        std::string target_id;
        std::string detail;
        /// Who the row names. The re-resolving `audit_fn` models production (the principal comes
        /// from the request's CURRENT session, so it is empty once the session is gone); the
        /// session-bound writer stamps the session handed to it.
        std::string principal;
        /// True when the row went through the session-bound writer
        /// (`RestApiV1::set_audit_as_session_fn`) rather than the re-resolving `audit_fn`.
        bool bound = false;
    };
    /// Rows the sink STORED, in order (a row the sink refused is not here).
    std::vector<AuditRow> audits;
    /// "action|result" pairs the sink refuses (returns false for), to model an unavailable store.
    std::set<std::string> fail_audit;
    /// Deny a (securable, operation) when this returns false. perm_fn consults it on EVERY check,
    /// so the denial also applies to the re-check made after the `attempted` row.
    std::function<bool(const std::string&, const std::string&)> perm_override{};
    /// After an `attempted` row of ANY management-group verb is stored (`attempted_stored()`
    /// does not look at the action): the session is gone / the permission is revoked, that is,
    /// every auth_fn / perm_fn call from then on answers that way.
    bool session_gone_after_attempted = false;
    /// After an `attempted` row is stored the request resolves to a DIFFERENT principal
    /// ("intruder"): the production resolver falls through cookie -> Bearer -> X-Yuzu-Token, so
    /// with the first credential gone a second credential on the same request resolves.
    bool other_principal_after_attempted = false;
    bool perm_revoked_after_attempted = false;
    /// The session is gone only AFTER the route's post-attempted re-check has passed (the
    /// re-check is the first auth_fn call once an attempted row is stored): the window in which
    /// the outcome row is written. A row the re-resolving `audit_fn` stamps from then on names
    /// nobody, so a row that names the session was written through the session-bound writer.
    bool session_gone_after_recheck = false;
    /// The session is already gone when the `attempted` row itself is written (it lapsed in the
    /// window after the route resolved it, e.g. across a pool wait): the re-resolving `audit_fn`
    /// names nobody on an `attempted` row, so a row that names the session went through the
    /// session-bound writer. Pair it with `session_gone_after_attempted` for a route that then
    /// refuses at the re-check.
    bool session_gone_at_attempted = false;
    std::size_t post_attempted_auth_calls = 0;
    /// The FIRST auth_fn call answers no session and writes the 401 itself, as the production
    /// callback does; every later call would answer a session. A route that carries on past that
    /// first answer would store rows and create the group.
    bool no_session_on_first_auth_call = false;
    std::size_t auth_calls = 0;
    /// Cascade rows (`management_group.role_cascade_removed`): the sink refuses the row with this
    /// zero-based index and every later one (SIZE_MAX: never), and counts every attempt.
    std::size_t fail_cascade_from = static_cast<std::size_t>(-1);
    std::size_t cascade_attempts = 0;
    /// Runs ONCE, between the `attempted` row and the membership write (the first auth_fn call
    /// after the attempted row is stored): the deterministic injection point for a change that
    /// lands between the route's checks and its write, e.g. deleting the group.
    std::function<void()> after_attempted_hook{};

    [[nodiscard]] std::size_t audit_count(const std::string& action,
                                          const std::string& result) const {
        std::size_t n = 0;
        for (const auto& a : audits)
            if (a.action == action && a.result == result)
                ++n;
        return n;
    }
    /// Every stored row for the create verb, whatever its result.
    [[nodiscard]] std::size_t create_rows() const {
        std::size_t n = 0;
        for (const auto& a : audits)
            if (a.action == kCreate)
                ++n;
        return n;
    }
    /// An `attempted` row of ANY management-group verb has been stored (the re-check after the
    /// attempted row is what the session / permission switches below model).
    [[nodiscard]] bool attempted_stored() const {
        for (const auto& a : audits)
            if (a.result == "attempted")
                return true;
        return false;
    }

    [[nodiscard]] std::size_t group_count() const { return mgmt_bundle->list_groups().size(); }
    [[nodiscard]] bool group_exists(const std::string& name) const {
        for (const auto& g : mgmt_bundle->list_groups())
            if (g.name == name)
                return true;
        return false;
    }

    explicit AuditFirstHarness(bool with_auth_db = false, bool with_orphan_owner = false) {
        mgmt_bundle->set_metrics(&metrics);
        if (with_auth_db)
            auth_db_pg.emplace();
        if (with_orphan_owner) {
            orphan_pool.emplace(yuzu::server::pg::PgPool::Options{
                .conninfo = mgmt_bundle.dsn(), .size = 2});
            REQUIRE(orphan_pool->valid());
            orphan_settings.emplace(*orphan_pool); // migrates the settings schema in this database
            REQUIRE(orphan_settings->is_open());
            orphan_owner.emplace(*orphan_pool, &metrics);
            api.set_collection_settings_orphan_owner(&*orphan_owner);
        }

        auto auth_fn = [this](const httplib::Request&,
                              httplib::Response& res) -> std::optional<auth::Session> {
            if (no_session_on_first_auth_call && auth_calls++ == 0) {
                res.status = 401;
                res.set_content(R"({"error":"authentication required"})", "application/json");
                return std::nullopt;
            }
            if (after_attempted_hook && attempted_stored()) {
                auto hook = std::move(after_attempted_hook);
                after_attempted_hook = nullptr;
                hook();
            }
            if (session_gone_after_attempted && attempted_stored())
                return std::nullopt; // writes no response of its own: the route covers the 401
            if (attempted_stored())
                ++post_attempted_auth_calls;
            auth::Session s;
            s.username = (other_principal_after_attempted && attempted_stored()) ? "intruder"
                                                                                  : "tester";
            s.role = auth::Role::user;
            return s;
        };
        auto perm_fn = [this](const httplib::Request&, httplib::Response& res,
                              const std::string& type, const std::string& op) -> bool {
            const bool denied = (perm_override && !perm_override(type, op)) ||
                                (perm_revoked_after_attempted && attempted_stored());
            if (denied) {
                res.status = 403;
                res.set_content(R"({"error":"forbidden"})", "application/json");
                return false;
            }
            return true;
        };
        auto audit_fn = [this](const httplib::Request&, const std::string& action,
                               const std::string& result, const std::string& target_type,
                               const std::string& target_id, const std::string& detail) -> bool {
            if (fail_audit.contains(action + "|" + result))
                return false;
            if (action == "management_group.role_cascade_removed" &&
                cascade_attempts++ >= fail_cascade_from)
                return false;
            // Production re-resolves the session from the request at write time: once it is
            // gone the row names nobody.
            const bool session_alive =
                !(session_gone_after_attempted && attempted_stored()) &&
                !(session_gone_after_recheck && post_attempted_auth_calls > 0) &&
                !(session_gone_at_attempted && result == "attempted");
            audits.push_back({action, result, target_type, target_id, detail,
                              session_alive ? "tester" : "", /*bound=*/false});
            return true;
        };
        // The session-bound writer, as `AuthRoutes::audit_as_session_fn()` is wired in
        // production: the row names the session it is handed, whatever the request resolves to.
        api.set_audit_as_session_fn(
            [this](const httplib::Request&, const auth::Session& session, const std::string&,
                   const std::string& action, const std::string& result,
                   const std::string& target_type, const std::string& target_id,
                   const std::string& detail) -> bool {
                if (fail_audit.contains(action + "|" + result))
                    return false;
                if (action == "management_group.role_cascade_removed" &&
                    cascade_attempts++ >= fail_cascade_from)
                    return false;
                audits.push_back(
                    {action, result, target_type, target_id, detail, session.username, true});
                return true;
            });

        api.register_routes(sink, auth_fn, perm_fn, audit_fn,
                            /*rbac_store=*/nullptr,
                            /*mgmt_store=*/&*mgmt_bundle,
                            /*token_store=*/nullptr,
                            /*quarantine_store=*/nullptr,
                            /*response_store=*/nullptr,
                            /*instruction_store=*/nullptr,
                            /*execution_tracker=*/nullptr,
                            /*schedule_engine=*/nullptr,
                            /*approval_manager=*/nullptr,
                            /*tag_store=*/nullptr,
                            /*audit_store=*/nullptr,
                            /*tag_push_fn=*/{},
                            /*inventory_store=*/nullptr,
                            /*product_pack_store=*/nullptr,
                            /*sw_deploy_store=*/nullptr,
                            /*device_token_store=*/nullptr,
                            /*license_store=*/nullptr,
                            /*guaranteed_state_store=*/nullptr,
                            /*metrics_registry=*/&metrics,
                            /*session_revoke_fn=*/{},
                            /*execution_event_bus=*/nullptr,
                            /*result_set_store=*/nullptr,
                            /*command_dispatch_fn=*/{},
                            /*step_up_fn=*/{},
                            /*guardian_push_fn=*/{},
                            /*dex_perf_fn=*/{},
                            /*network_api=*/{},
                            /*lockout_clear_fn=*/{},
                            /*baseline_store=*/nullptr,
                            /*scoped_perm_fn=*/{},
                            /*software_inventory_store=*/nullptr,
                            /*response_scope_fn=*/{},
                            /*engine_principal_store=*/nullptr,
                            /*access_review_store=*/nullptr,
                            /*auth_db=*/auth_db_pg ? auth_db_pg->get() : nullptr,
                            /*directory_sync=*/nullptr);
    }

    auto create(const std::string& body) { return sink.Post("/api/v1/management-groups", body); }
    auto add_member(const std::string& gid, const std::string& body) {
        return sink.Post("/api/v1/management-groups/" + gid + "/members", body);
    }
    auto remove_member(const std::string& gid, const std::string& agent_id) {
        return sink.Delete("/api/v1/management-groups/" + gid + "/members/" + agent_id);
    }
    auto delete_group(const std::string& gid) {
        return sink.Delete("/api/v1/management-groups/" + gid);
    }
    auto update_group(const std::string& gid, const std::string& body) {
        return sink.Put("/api/v1/management-groups/" + gid, body);
    }
    [[nodiscard]] bool group_id_exists(const std::string& gid) const {
        return mgmt_bundle->get_group(gid).has_value();
    }
    /// Every stored row of one verb, whatever its result.
    [[nodiscard]] std::vector<AuditRow> rows_of(const std::string& action) const {
        std::vector<AuditRow> out;
        for (const auto& a : audits)
            if (a.action == action)
                out.push_back(a);
        return out;
    }
    [[nodiscard]] std::size_t member_count(const std::string& gid) const {
        return mgmt_bundle->get_members(gid).size();
    }
};

std::string make_group(AuditFirstHarness& h, const std::string& name,
                       const std::string& parent = {}) {
    ManagementGroup g;
    g.name = name;
    g.parent_id = parent;
    g.membership_type = "static";
    g.created_by = "tester";
    auto id = h.mgmt_bundle->create_group(g);
    REQUIRE(id.has_value());
    return *id;
}

/// How many times `needle` occurs in `hay`.
std::size_t count_occurrences(const std::string& hay, const std::string& needle) {
    std::size_t n = 0;
    for (auto at = hay.find(needle); at != std::string::npos; at = hay.find(needle, at + 1))
        ++n;
    return n;
}

/// The stored group as the store now holds it.
ManagementGroup stored_group(AuditFirstHarness& h, const std::string& gid) {
    auto g = h.mgmt_bundle->get_group(gid);
    REQUIRE(g.has_value());
    return *g;
}

/// Drop one table (CASCADE) of the per-test management-group schema so the next write fails.
void drop_mgmt_table(AuditFirstHarness& h, const char* qualified_table) {
    yuzu::server::pg::PgConn conn{PQconnectdb(h.mgmt_bundle.dsn().c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    yuzu::server::pg::PgResult d{
        PQexec(conn.get(), (std::string("DROP TABLE ") + qualified_table + " CASCADE").c_str())};
    REQUIRE(d.ok());
}

} // namespace

namespace {

/// The add-member answer is exactly `{"added":true}`: no field says whether the agent id is an
/// enrolled device (that is recorded on the success audit row only).
void expect_added_only(const httplib::Response& res) {
    CHECK(res.body.find("known") == std::string::npos);
    const auto body = nlohmann::json::parse(res.body);
    REQUIRE(body.contains("data"));
    CHECK(body.at("data") == nlohmann::json{{"added", true}});
}

} // namespace

TEST_CASE("POST /management-groups: an unstorable attempted row refuses the create (503 + "
          "Sec-Audit-Failed) and nothing is created",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    h.fail_audit.insert(std::string(kCreate) + "|attempted");
    const auto before = h.group_count();

    auto res = h.create(R"({"name":"audit-down"})");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->has_header("Sec-Audit-Failed"));
    auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["retry_after_ms"].is_number());
    CHECK(res->body.find("\"id\"") == std::string::npos);

    CHECK(h.group_count() == before);
    CHECK_FALSE(h.group_exists("audit-down"));
    CHECK(h.create_rows() == 0);
}

TEST_CASE("POST /management-groups: refusals that need no write burn no audit row",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;

    SECTION("an empty name is a 400 and no row") {
        auto res = h.create(R"({"name":""})");
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(res->body.find("group name cannot be empty") != std::string::npos);
        CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
    }
    SECTION("a missing name is a 400 and no row") {
        auto res = h.create(R"({"description":"x"})");
        REQUIRE(res);
        CHECK(res->status == 400);
    }
    SECTION("an unknown parent is a 400 and no row") {
        auto res = h.create(R"({"name":"orphan","parent_id":"deadbeef0000"})");
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(res->body.find("parent group not found") != std::string::npos);
        CHECK_FALSE(h.group_exists("orphan"));
    }
    SECTION("a hierarchy deeper than the cap is a 400 and no row") {
        // Grow a chain through the store until it refuses; the last accepted group is the deepest.
        std::string parent = make_group(h, "depth-1");
        for (int i = 2; i < 12; ++i) {
            ManagementGroup g;
            g.name = "depth-" + std::to_string(i);
            g.parent_id = parent;
            g.membership_type = "static";
            auto next = h.mgmt_bundle->create_group(g);
            if (!next)
                break;
            parent = *next;
        }
        auto res = h.create(R"({"name":"too-deep","parent_id":")" + parent + R"("})");
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(res->body.find("maximum hierarchy depth (5) exceeded") != std::string::npos);
        CHECK_FALSE(h.group_exists("too-deep"));
    }
    SECTION("a caller without ManagementGroup:Write is a 403 and no row") {
        h.perm_override = [](const std::string& type, const std::string& op) {
            return !(type == "ManagementGroup" && op == "Write");
        };
        auto res = h.create(R"({"name":"no-perm"})");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK_FALSE(h.group_exists("no-perm"));
    }
    SECTION("malformed JSON is a 400 and no row") {
        auto res = h.create("{not json");
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(res->body.find("invalid JSON") != std::string::npos);
    }

    // None of the above burned a row of any result for the create verb.
    CHECK(h.create_rows() == 0);
}

TEST_CASE("POST /management-groups: a duplicate name writes attempted then a name_conflict "
          "failure row and answers 400",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    make_group(h, "dup-name");
    const auto before = h.group_count();

    auto res = h.create(R"({"name":"dup-name"})");
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(res->body.find("a group with that name already exists") != std::string::npos);
    CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
    CHECK(h.group_count() == before);

    REQUIRE(h.audits.size() == 2);
    CHECK(h.audits[0].action == kCreate);
    CHECK(h.audits[0].result == "attempted");
    CHECK(h.audits[0].target_type == "ManagementGroup");
    CHECK(h.audits[0].target_id.empty());
    CHECK(h.audits[0].detail == "dup-name");
    CHECK(h.audits[1].action == kCreate);
    CHECK(h.audits[1].result == "failure");
    CHECK(h.audits[1].target_id.empty());
    CHECK(h.audits[1].detail == "name_conflict dup-name");
}

TEST_CASE("POST /management-groups: success writes attempted then success with the new id",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;

    auto res = h.create(R"({"name":"fresh group","description":"d"})");
    REQUIRE(res);
    CHECK(res->status == 201);
    CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
    auto body = nlohmann::json::parse(res->body);
    const std::string id = body["data"]["id"].get<std::string>();
    REQUIRE_FALSE(id.empty());
    CHECK(h.group_exists("fresh group"));

    REQUIRE(h.audits.size() == 2);
    CHECK(h.audits[0].action == kCreate);
    CHECK(h.audits[0].result == "attempted");
    CHECK(h.audits[0].target_type == "ManagementGroup");
    CHECK(h.audits[0].target_id.empty());
    CHECK(h.audits[0].detail == "fresh group"); // the raw name, the existing contract
    CHECK(h.audits[1].action == kCreate);
    CHECK(h.audits[1].result == "success");
    CHECK(h.audits[1].target_type == "ManagementGroup");
    CHECK(h.audits[1].target_id == id);
    CHECK(h.audits[1].detail == "fresh group");
}

TEST_CASE("POST /management-groups: a lost outcome row keeps the 201 and marks the response "
          "Sec-Audit-Failed",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    h.fail_audit.insert(std::string(kCreate) + "|success");

    auto res = h.create(R"({"name":"outcome-lost"})");
    REQUIRE(res);
    CHECK(res->status == 201);
    CHECK(res->has_header("Sec-Audit-Failed"));
    CHECK(h.group_exists("outcome-lost"));

    // The attempted row stands alone: "started, outcome unknown".
    REQUIRE(h.audits.size() == 1);
    CHECK(h.audits[0].result == "attempted");
}

TEST_CASE("GET /management-groups: a store fault answers a retryable 503, never an empty 200",
          "[pg][rest][mgmt_group][degrade]") {
    AuditFirstHarness h;
    {
        ManagementGroup g;
        g.name = "rest-list-degrade";
        g.membership_type = "static";
        REQUIRE(h.mgmt_bundle->create_group(g).has_value());
        auto ok = h.sink.Get("/api/v1/management-groups");
        REQUIRE(ok);
        CHECK(ok->status == 200);
        CHECK(nlohmann::json::parse(ok->body)["pagination"]["total"].get<int>() == 1);
    }
    drop_mgmt_table(h, "management_group_store.management_groups");

    auto res = h.sink.Get("/api/v1/management-groups");
    REQUIRE(res);
    CHECK(res->status == 503);
    auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["retry_after_ms"].is_number());
    CHECK(res->body.find("management group store unavailable") != std::string::npos);
    CHECK(res->body.find("\"total\"") == std::string::npos);
    // No libpq text.
    CHECK(res->body.find("does not exist") == std::string::npos);
}

TEST_CASE("POST /management-groups: a store fault on create answers 503 with a fixed message and "
          "a store_error failure row, never the database text",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    // No parent, so validate_new_group reads nothing and passes; the INSERT then fails.
    drop_mgmt_table(h, "management_group_store.management_groups");

    yuzu::test::LogCapture cap;
    auto res = h.create(R"({"name":"store-fault"})");
    cap.stop();
    REQUIRE(res);
    CHECK(res->status == 503);
    // The cause is recorded in the server log (not in the response or the audit rows).
    CHECK(cap.text().find("management_group.create store fault: failed to create group") !=
          std::string::npos);
    CHECK(cap.text().find("does not exist") != std::string::npos);
    auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["retry_after_ms"].is_number());
    CHECK(res->body.find("management group store unavailable") != std::string::npos);
    // No libpq text: the relation name, the SQLSTATE wording and the store's own prefix.
    CHECK(res->body.find("management_groups") == std::string::npos);
    CHECK(res->body.find("does not exist") == std::string::npos);
    CHECK(res->body.find("failed to create group") == std::string::npos);
    CHECK(res->body.find("ERROR") == std::string::npos);

    REQUIRE(h.audits.size() == 2);
    CHECK(h.audits[0].result == "attempted");
    CHECK(h.audits[1].action == kCreate);
    CHECK(h.audits[1].result == "failure");
    CHECK(h.audits[1].target_id.empty());
    CHECK(h.audits[1].detail == "store_error store-fault");
    CHECK(h.audit_count(kCreate, "success") == 0);
}

TEST_CASE("POST /management-groups: a session gone after the attempted row creates nothing and "
          "writes a session_revoked failure row",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    h.session_gone_after_attempted = true;
    const auto before = h.group_count();

    auto res = h.create(R"({"name":"session-gone"})");
    REQUIRE(res);
    CHECK(res->status == 401);
    CHECK(h.group_count() == before);
    CHECK_FALSE(h.group_exists("session-gone"));

    REQUIRE(h.audits.size() == 2);
    CHECK(h.audits[0].result == "attempted");
    CHECK(h.audits[1].action == kCreate);
    CHECK(h.audits[1].result == "failure");
    CHECK(h.audits[1].detail == "session_revoked session-gone");
}

TEST_CASE("POST /management-groups: no session on the first resolution answers the 401 before any "
          "audit row and creates nothing",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    h.no_session_on_first_auth_call = true;
    const auto before = h.group_count();

    auto res = h.create(R"({"name":"never-authenticated"})");
    REQUIRE(res);
    CHECK(res->status == 401);
    CHECK(h.audits.empty()); // neither an attempted row nor a failure row
    CHECK(h.auth_calls == 1); // the route stopped at the first answer
    CHECK(h.group_count() == before);
    CHECK_FALSE(h.group_exists("never-authenticated"));
}

TEST_CASE("POST /management-groups: a permission revoked after the attempted row creates nothing "
          "and writes a permission_revoked failure row",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    h.perm_revoked_after_attempted = true;
    const auto before = h.group_count();

    auto res = h.create(R"({"name":"perm-gone"})");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.group_count() == before);
    CHECK_FALSE(h.group_exists("perm-gone"));

    REQUIRE(h.audits.size() == 2);
    CHECK(h.audits[0].result == "attempted");
    CHECK(h.audits[1].action == kCreate);
    CHECK(h.audits[1].result == "failure");
    CHECK(h.audits[1].detail == "permission_revoked perm-gone");
    CHECK(h.audits[1].bound);
}

// ---------------------------------------------------------------------------------------------
// Add member and remove member (#7074).
// ---------------------------------------------------------------------------------------------

TEST_CASE("POST /management-groups/{id}/members: an unstorable attempted row refuses the add "
          "(503 + Sec-Audit-Failed) and nothing is added",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "add-audit-down");
    h.fail_audit.insert(std::string(kAdd) + "|attempted");

    auto res = h.add_member(gid, R"({"agent_id":"agent-1"})");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->has_header("Sec-Audit-Failed"));
    auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["retry_after_ms"].is_number());
    CHECK(res->body.find("\"added\"") == std::string::npos);

    CHECK(h.member_count(gid) == 0);
    CHECK(h.rows_of(kAdd).empty()); // the refused attempt was not stored; no outcome row
}

TEST_CASE("POST /management-groups/{id}/members: refusals that need no write burn no attempted "
          "row",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "add-no-row");

    SECTION("a group id naming no group (confirmed absent) is a 404 and no row") {
        auto res = h.add_member("deadbeef0000", R"({"agent_id":"agent-1"})");
        REQUIRE(res);
        CHECK(res->status == 404);
        CHECK(res->body.find("group not found") != std::string::npos);
        CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
    }
    SECTION("a bad agent_id keeps its existing denied row and burns no attempted row") {
        auto res = h.add_member(gid, std::string(R"({"agent_id":"a)") + "\\u0001" + R"(b"})");
        REQUIRE(res);
        CHECK(res->status == 400);
        REQUIRE(h.rows_of(kAdd).size() == 1);
        CHECK(h.rows_of(kAdd)[0].result == "denied");
        CHECK(h.rows_of(kAdd)[0].detail == "invalid_agent_id");
        CHECK(h.audit_count(kAdd, "attempted") == 0);
        CHECK(h.member_count(gid) == 0);
    }
    SECTION("a missing agent_id is a 400 and no row") {
        auto res = h.add_member(gid, R"({"x":1})");
        REQUIRE(res);
        CHECK(res->status == 400);
    }
    SECTION("malformed JSON is a 400 and no row") {
        auto res = h.add_member(gid, "{not json");
        REQUIRE(res);
        CHECK(res->status == 400);
    }
    SECTION("a caller without ManagementGroup:Write is a 403 and no row") {
        h.perm_override = [](const std::string& type, const std::string& op) {
            return !(type == "ManagementGroup" && op == "Write");
        };
        auto res = h.add_member(gid, R"({"agent_id":"agent-1"})");
        REQUIRE(res);
        CHECK(res->status == 403);
    }
    SECTION("an unreadable group read is a retryable 503 and no row") {
        drop_mgmt_table(h, "management_group_store.management_groups");
        auto res = h.add_member(gid, R"({"agent_id":"agent-1"})");
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(res->body.find("does not exist") == std::string::npos);
    }

    // None of the above burned an attempted or outcome row (the denied row is a refusal row).
    CHECK(h.audit_count(kAdd, "attempted") == 0);
    CHECK(h.audit_count(kAdd, "success") == 0);
    CHECK(h.audit_count(kAdd, "failure") == 0);
}

TEST_CASE("POST /management-groups/{id}/members: success writes attempted then success with the "
          "group id as target and the agent id as detail",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "add-ok");

    auto res = h.add_member(gid, R"({"agent_id":"agent-1"})");
    REQUIRE(res);
    CHECK(res->status == 201);
    CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
    CHECK(res->body.find("\"added\":true") != std::string::npos);
    CHECK(h.member_count(gid) == 1);

    REQUIRE(h.audits.size() == 2);
    CHECK(h.audits[0].action == kAdd);
    CHECK(h.audits[0].result == "attempted");
    CHECK(h.audits[0].target_type == "ManagementGroup");
    CHECK(h.audits[0].target_id == gid);
    CHECK(h.audits[0].detail == "agent-1"); // the attempted row keeps the bare raw id
    CHECK(h.audits[1].action == kAdd);
    CHECK(h.audits[1].result == "success");
    CHECK(h.audits[1].target_id == gid);
    // No AuthDB is wired here, so the lookup is unreadable (see the agent-known cases below).
    CHECK(h.audits[1].detail == "agent-1 agent_known=unreadable");
    expect_added_only(*res); // the response never carries the agent-known flag
}

TEST_CASE("POST /management-groups/{id}/members: a lost outcome row keeps the 201 and marks the "
          "response Sec-Audit-Failed",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "add-outcome-lost");
    h.fail_audit.insert(std::string(kAdd) + "|success");

    auto res = h.add_member(gid, R"({"agent_id":"agent-1"})");
    REQUIRE(res);
    CHECK(res->status == 201);
    CHECK(res->has_header("Sec-Audit-Failed"));
    CHECK(h.member_count(gid) == 1);

    // The attempted row stands alone: "started, outcome unknown".
    REQUIRE(h.audits.size() == 1);
    CHECK(h.audits[0].result == "attempted");
}

TEST_CASE("POST /management-groups/{id}/members: a store fault on the insert answers 503 with a "
          "store_error failure row, never the database text",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    h.session_gone_after_recheck = true;
    const std::string gid = make_group(h, "add-store-fault");
    drop_mgmt_table(h, "management_group_store.management_group_members");

    auto res = h.add_member(gid, R"({"agent_id":"agent-1"})");
    REQUIRE(res);
    CHECK(res->status == 503);
    auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["retry_after_ms"].is_number());
    CHECK(res->body.find("management group store unavailable") != std::string::npos);
    for (const char* leak : {"management_group_members", "does not exist", "ERROR", "failed"})
        CHECK(res->body.find(leak) == std::string::npos);

    REQUIRE(h.audits.size() == 2);
    CHECK(h.audits[0].action == kAdd);
    CHECK(h.audits[0].result == "attempted");
    CHECK(h.audits[1].action == kAdd);
    CHECK(h.audits[1].result == "failure");
    CHECK(h.audits[1].target_id == gid);
    CHECK(h.audits[1].detail == "store_error agent-1");
    CHECK(h.audits[1].bound); // not re-resolved: the session is gone by the time of this row
    CHECK(h.audits[1].principal == "tester");
    CHECK(h.audits[1].principal == h.audits[0].principal);
    CHECK(h.audit_count(kAdd, "success") == 0);
}

TEST_CASE("POST /management-groups/{id}/members: a session or grant gone after the attempted row "
          "adds nothing and writes a revoked failure row",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "add-revoked");

    SECTION("session gone") {
        h.session_gone_after_attempted = true;
        auto res = h.add_member(gid, R"({"agent_id":"agent-1"})");
        REQUIRE(res);
        CHECK(res->status == 401);
        REQUIRE(h.audits.size() == 2);
        CHECK(h.audits[0].result == "attempted");
        CHECK(h.audits[1].action == kAdd);
        CHECK(h.audits[1].result == "failure");
        CHECK(h.audits[1].target_id == gid);
        CHECK(h.audits[1].detail == "session_revoked agent-1");
    }
    SECTION("permission revoked") {
        h.perm_revoked_after_attempted = true;
        auto res = h.add_member(gid, R"({"agent_id":"agent-1"})");
        REQUIRE(res);
        CHECK(res->status == 403);
        REQUIRE(h.audits.size() == 2);
        CHECK(h.audits[0].result == "attempted");
        CHECK(h.audits[1].action == kAdd);
        CHECK(h.audits[1].result == "failure");
        CHECK(h.audits[1].detail == "permission_revoked agent-1");
        CHECK(h.audits[1].bound);
    }
    CHECK(h.member_count(gid) == 0);
}

TEST_CASE("POST /management-groups/{id}/members: a group deleted between the check and the "
          "insert answers 404 and records a group_not_found failure row",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "add-vanishes");
    // Deterministic race: the group exists at the route's exists check, the `attempted` row is
    // stored, then the group is deleted before the membership insert (the first auth_fn call
    // after the attempted row is the post-attempted re-check, which runs before the insert).
    h.after_attempted_hook = [&h, &gid]() { CHECK(h.mgmt_bundle->delete_group(gid).has_value()); };

    SECTION("the outcome row is stored") {
        auto res = h.add_member(gid, R"({"agent_id":"agent-1"})");
        REQUIRE(res);
        CHECK(res->status == 404);
        CHECK(res->body.find("group not found") != std::string::npos);
        CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
        CHECK(h.audit_count(kAdd, "success") == 0);
        REQUIRE(h.audits.size() == 2);
        CHECK(h.audits[0].action == kAdd);
        CHECK(h.audits[0].result == "attempted");
        CHECK(h.audits[1].action == kAdd);
        CHECK(h.audits[1].result == "failure");
        CHECK(h.audits[1].target_id == gid);
        CHECK(h.audits[1].detail == "group_not_found agent-1"); // a fixed token and the agent id, never the store text
    }
    SECTION("a lost outcome row keeps the 404 and marks the response Sec-Audit-Failed") {
        h.fail_audit.insert(std::string(kAdd) + "|failure");
        auto res = h.add_member(gid, R"({"agent_id":"agent-1"})");
        REQUIRE(res);
        CHECK(res->status == 404);
        CHECK(res->body.find("group not found") != std::string::npos);
        CHECK(res->has_header("Sec-Audit-Failed"));
        REQUIRE(h.audits.size() == 1);
        CHECK(h.audits[0].result == "attempted");
    }
}

TEST_CASE("DELETE /management-groups/{id}/members/{agent}: an unstorable attempted row refuses "
          "the remove (503 + Sec-Audit-Failed) and the member is kept",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "remove-audit-down");
    REQUIRE(h.mgmt_bundle->add_member(gid, "agent-1").has_value());
    h.fail_audit.insert(std::string(kRemove) + "|attempted");

    auto res = h.remove_member(gid, "agent-1");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->has_header("Sec-Audit-Failed"));
    auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["retry_after_ms"].is_number());
    CHECK(res->body.find("\"removed\"") == std::string::npos);

    CHECK(h.member_count(gid) == 1);
    CHECK(h.rows_of(kRemove).empty());
}

TEST_CASE("DELETE /management-groups/{id}/members/{agent}: refusals that need no write burn no "
          "attempted row",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "remove-no-row");
    REQUIRE(h.mgmt_bundle->add_member(gid, "agent-1").has_value());

    SECTION("a bad agent_id keeps its existing denied row and burns no attempted row") {
        auto res = h.remove_member(gid, std::string("agent") + '\x1b' + "1");
        REQUIRE(res);
        CHECK(res->status == 400);
        REQUIRE(h.rows_of(kRemove).size() == 1);
        CHECK(h.rows_of(kRemove)[0].result == "denied");
        CHECK(h.rows_of(kRemove)[0].detail == "invalid_agent_id");
        CHECK(h.audit_count(kRemove, "attempted") == 0);
        CHECK(h.member_count(gid) == 1);
    }
    SECTION("a caller without ManagementGroup:Write is a 403 and no row") {
        h.perm_override = [](const std::string& type, const std::string& op) {
            return !(type == "ManagementGroup" && op == "Write");
        };
        auto res = h.remove_member(gid, "agent-1");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(h.member_count(gid) == 1);
    }

    // None of the above burned an attempted or outcome row (the denied row is a refusal row).
    CHECK(h.audit_count(kRemove, "attempted") == 0);
    CHECK(h.audit_count(kRemove, "success") == 0);
    CHECK(h.audit_count(kRemove, "failure") == 0);
}

TEST_CASE("DELETE /management-groups/{id}/members/{agent}: success writes attempted then success "
          "with the group id as target and the agent id as detail",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "remove-ok");
    REQUIRE(h.mgmt_bundle->add_member(gid, "agent-1").has_value());

    auto res = h.remove_member(gid, "agent-1");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
    CHECK(res->body.find("\"removed\":true") != std::string::npos);
    CHECK(h.member_count(gid) == 0);

    REQUIRE(h.audits.size() == 2);
    CHECK(h.audits[0].action == kRemove);
    CHECK(h.audits[0].result == "attempted");
    CHECK(h.audits[0].target_type == "ManagementGroup");
    CHECK(h.audits[0].target_id == gid);
    CHECK(h.audits[0].detail == "agent-1");
    CHECK(h.audits[1].action == kRemove);
    CHECK(h.audits[1].result == "success");
    CHECK(h.audits[1].target_id == gid);
    CHECK(h.audits[1].detail == "agent-1 removed=true");
}

TEST_CASE("DELETE /management-groups/{id}/members/{agent}: removing an agent that is not a "
          "member answers 200 with removed:false and says so in the success row (#6969)",
          "[pg][rest][mgmt_group][mgmt-audit-first][6969]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "remove-noop");
    REQUIRE(h.mgmt_bundle->add_member(gid, "agent-1").has_value());

    // A mistyped id: still a success (idempotent), but nothing was removed and the member stays.
    auto res = h.remove_member(gid, "agent-typo");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("\"removed\":false") != std::string::npos);
    CHECK(res->body.find("\"removed\":true") == std::string::npos);
    CHECK(h.member_count(gid) == 1);
    REQUIRE(h.audits.size() == 2);
    CHECK(h.audits[0].result == "attempted");
    CHECK(h.audits[0].detail == "agent-typo");
    CHECK(h.audits[1].result == "success");
    CHECK(h.audits[1].detail == "agent-typo removed=false");

    // A group that does not exist: the same.
    h.audits.clear();
    auto none = h.remove_member("deadbeefdead", "agent-1");
    REQUIRE(none);
    CHECK(none->status == 200);
    CHECK(none->body.find("\"removed\":false") != std::string::npos);
    REQUIRE(h.audits.size() == 2);
    CHECK(h.audits[1].detail == "agent-1 removed=false");
    CHECK(h.member_count(gid) == 1);
}

TEST_CASE("DELETE /management-groups/{id}/members/{agent}: a lost outcome row keeps the success "
          "and marks the response Sec-Audit-Failed",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "remove-outcome-lost");
    REQUIRE(h.mgmt_bundle->add_member(gid, "agent-1").has_value());
    h.fail_audit.insert(std::string(kRemove) + "|success");

    auto res = h.remove_member(gid, "agent-1");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->has_header("Sec-Audit-Failed"));
    CHECK(h.member_count(gid) == 0);

    REQUIRE(h.audits.size() == 1);
    CHECK(h.audits[0].result == "attempted");
}

TEST_CASE("DELETE /management-groups/{id}/members/{agent}: a store fault answers 503 with a "
          "store_error failure row, never the database text",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "remove-store-fault");
    drop_mgmt_table(h, "management_group_store.management_group_members");

    auto res = h.remove_member(gid, "agent-1");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->body.find("management group store unavailable") != std::string::npos);
    for (const char* leak : {"management_group_members", "does not exist", "ERROR", "failed"})
        CHECK(res->body.find(leak) == std::string::npos);

    REQUIRE(h.audits.size() == 2);
    CHECK(h.audits[0].action == kRemove);
    CHECK(h.audits[0].result == "attempted");
    CHECK(h.audits[1].action == kRemove);
    CHECK(h.audits[1].result == "failure");
    CHECK(h.audits[1].target_id == gid);
    CHECK(h.audits[1].detail == "store_error agent-1");
    CHECK(h.audit_count(kRemove, "success") == 0);
}

TEST_CASE("DELETE /management-groups/{id}/members/{agent}: a session or grant gone after the "
          "attempted row removes nothing and writes a revoked failure row",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "remove-revoked");
    REQUIRE(h.mgmt_bundle->add_member(gid, "agent-1").has_value());

    SECTION("session gone") {
        h.session_gone_after_attempted = true;
        auto res = h.remove_member(gid, "agent-1");
        REQUIRE(res);
        CHECK(res->status == 401);
        REQUIRE(h.audits.size() == 2);
        CHECK(h.audits[0].result == "attempted");
        CHECK(h.audits[1].action == kRemove);
        CHECK(h.audits[1].result == "failure");
        CHECK(h.audits[1].target_id == gid);
        CHECK(h.audits[1].detail == "session_revoked agent-1");
    }
    SECTION("permission revoked") {
        h.perm_revoked_after_attempted = true;
        auto res = h.remove_member(gid, "agent-1");
        REQUIRE(res);
        CHECK(res->status == 403);
        REQUIRE(h.audits.size() == 2);
        CHECK(h.audits[0].result == "attempted");
        CHECK(h.audits[1].action == kRemove);
        CHECK(h.audits[1].result == "failure");
        CHECK(h.audits[1].detail == "permission_revoked agent-1");
        CHECK(h.audits[1].bound);
    }
    CHECK(h.member_count(gid) == 1);
}

// ---------------------------------------------------------------------------------------------
// Add member records whether the agent id is a known device (#6967, #7074): accept and flag, in
// the success audit row ONLY. "Known" = a row in the durable enrolment table
// (`AuthDB::pending_status`). The flag never changes whether the add happens, is never returned in
// the response, and an unreadable lookup is never recorded as "unknown".
// ---------------------------------------------------------------------------------------------

namespace {

/// Put an enrolment row for `agent_id` in the harness's real AuthDB, in the given status.
void enrol(AuditFirstHarness& h, const std::string& agent_id, auth::PendingStatus status) {
    REQUIRE(h.auth_db_pg.has_value());
    auth::PendingAgent a;
    a.agent_id = agent_id;
    a.hostname = "host-1";
    a.os = "linux";
    a.arch = "x64";
    a.agent_version = "1.0.0";
    a.requested_at = std::chrono::system_clock::now();
    a.status = auth::PendingStatus::pending;
    auto added = h.auth_db_pg->get()->add_pending(a);
    REQUIRE(added.has_value());
    REQUIRE(*added);
    if (status == auth::PendingStatus::approved)
        REQUIRE(h.auth_db_pg->get()->approve_pending(agent_id, "admin").has_value());
    else if (status == auth::PendingStatus::denied)
        REQUIRE(h.auth_db_pg->get()->deny_pending(agent_id, "admin").has_value());
}

nlohmann::json add_body(const std::string& agent_id) {
    return nlohmann::json{{"agent_id", agent_id}};
}

} // namespace

TEST_CASE("POST /management-groups/{id}/members: a known device (any enrolment status) is "
          "recorded as agent_known=1 and the response carries no known field",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h(/*with_auth_db=*/true);
    const std::string gid = make_group(h, "known-ok");

    const auto status = GENERATE(auth::PendingStatus::pending, auth::PendingStatus::approved,
                                 auth::PendingStatus::denied);
    INFO("enrolment status " << static_cast<int>(status));
    enrol(h, "agent-known", status);

    auto res = h.add_member(gid, add_body("agent-known").dump());
    REQUIRE(res);
    CHECK(res->status == 201);
    CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
    expect_added_only(*res);
    CHECK(h.member_count(gid) == 1);

    REQUIRE(h.audits.size() == 2);
    CHECK(h.audits[0].result == "attempted");
    CHECK(h.audits[0].detail == "agent-known"); // the attempted row keeps the bare raw id
    CHECK(h.audits[1].result == "success");
    CHECK(h.audits[1].detail == "agent-known agent_known=1");
}

TEST_CASE("POST /management-groups/{id}/members: an unknown device is still added, recorded as "
          "agent_known=0, with no known field in the response",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h(/*with_auth_db=*/true);
    const std::string gid = make_group(h, "unknown-ok");
    enrol(h, "agent-known", auth::PendingStatus::approved); // a different id exists

    auto res = h.add_member(gid, add_body("agent-never-seen").dump());
    REQUIRE(res);
    CHECK(res->status == 201);
    expect_added_only(*res);

    // The member row exists: an unknown id is flagged, never refused.
    const auto members = h.mgmt_bundle->get_members(gid);
    REQUIRE(members.size() == 1);
    CHECK(members[0].agent_id == "agent-never-seen");

    REQUIRE(h.audits.size() == 2);
    CHECK(h.audits[0].detail == "agent-never-seen");
    CHECK(h.audits[1].result == "success");
    CHECK(h.audits[1].detail == "agent-never-seen agent_known=0");
}

TEST_CASE("POST /management-groups/{id}/members: matching is exact, a case-only mismatch of a "
          "known id is unknown and is not refused",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h(/*with_auth_db=*/true);
    const std::string gid = make_group(h, "case-only");
    enrol(h, "Agent-ABC", auth::PendingStatus::approved);

    auto res = h.add_member(gid, add_body("agent-abc").dump());
    REQUIRE(res);
    CHECK(res->status == 201);
    expect_added_only(*res);
    CHECK(h.member_count(gid) == 1);
    REQUIRE(h.audits.size() == 2);
    CHECK(h.audits[1].detail == "agent-abc agent_known=0");
}

TEST_CASE("POST /management-groups/{id}/members: an id the enrolment store cannot hold (a comma) "
          "is unknown, not unreadable, and is still added",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    // An id over 256 bytes is refused by the route before it reaches the lookup (the length
    // bound equals the enrolment store's own), so the comma is the one input the store refuses
    // that a member add can still carry.
    AuditFirstHarness h(/*with_auth_db=*/true);
    const std::string gid = make_group(h, "invalid-input");

    const std::string id = "web,01";

    auto res = h.add_member(gid, add_body(id).dump());
    REQUIRE(res);
    CHECK(res->status == 201);
    expect_added_only(*res);
    CHECK(h.member_count(gid) == 1);

    REQUIRE(h.audits.size() == 2);
    CHECK(h.audits[0].detail == id); // the attempted row keeps the bare raw id
    CHECK(h.audits[1].result == "success");
    CHECK(h.audits[1].detail == id + " agent_known=0");
}

TEST_CASE("POST /management-groups/{id}/members: no AuthDB wired records "
          "agent_known=unreadable and still adds, with no known field in the response",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h; // auth_db is null
    const std::string gid = make_group(h, "no-auth-db");

    auto res = h.add_member(gid, add_body("agent-1").dump());
    REQUIRE(res);
    CHECK(res->status == 201);
    expect_added_only(*res);
    CHECK(h.member_count(gid) == 1);

    REQUIRE(h.audits.size() == 2);
    CHECK(h.audits[1].result == "success");
    CHECK(h.audits[1].detail == "agent-1 agent_known=unreadable");
}

TEST_CASE("POST /management-groups/{id}/members: a lookup store error records "
          "agent_known=unreadable and still adds, never recording unknown",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h(/*with_auth_db=*/true);
    const std::string gid = make_group(h, "lookup-error");
    enrol(h, "agent-1", auth::PendingStatus::approved); // would be known if the table were readable
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.auth_db_pg->dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{PQexec(conn.get(), "DROP TABLE auth.pending_agents CASCADE")};
        REQUIRE(d.ok());
    }

    auto res = h.add_member(gid, add_body("agent-1").dump());
    REQUIRE(res);
    CHECK(res->status == 201);
    CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
    expect_added_only(*res);
    CHECK(res->body.find("auth.pending_agents") == std::string::npos); // no store text
    CHECK(h.member_count(gid) == 1);

    REQUIRE(h.audits.size() == 2);
    CHECK(h.audits[1].result == "success");
    CHECK(h.audits[1].detail == "agent-1 agent_known=unreadable");
}

TEST_CASE("POST /management-groups/{id}/members: the last token of the success detail is the "
          "flag, even for an id that spells it",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h(/*with_auth_db=*/true);
    const std::string gid = make_group(h, "forged-suffix");
    const std::string id = "x agent_known=1"; // a space and the flag text inside the raw id

    auto res = h.add_member(gid, add_body(id).dump());
    REQUIRE(res);
    CHECK(res->status == 201);
    expect_added_only(*res);

    REQUIRE(h.audits.size() == 2);
    const auto& d = h.audits[1].detail;
    CHECK(d == id + " agent_known=0");
    CHECK(d.substr(d.rfind(' ') + 1) == "agent_known=0");
    CHECK(h.audits[0].detail == id); // the attempted row stays the bare raw id
}

TEST_CASE("POST /management-groups/{id}/members: the lookup never refuses, and a failed attempted "
          "row still refuses before any member is added",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h(/*with_auth_db=*/true);
    const std::string gid = make_group(h, "lookup-no-refuse");
    h.fail_audit.insert(std::string(kAdd) + "|attempted");

    auto res = h.add_member(gid, add_body("agent-never-seen").dump());
    REQUIRE(res);
    CHECK(res->status == 503); // the audit-first refusal, not a lookup refusal
    CHECK(res->has_header("Sec-Audit-Failed"));
    CHECK(res->body.find("known") == std::string::npos);
    CHECK(h.member_count(gid) == 0);
}

// ── F1 (Gate 7): over-long or unclean group names and agent ids are refused BEFORE any row ──────

namespace {

std::string json_body(const std::string& key, const std::string& value) {
    return nlohmann::json{{key, value}}.dump();
}

} // namespace

TEST_CASE("POST /management-groups: an over-long or unclean name is a 400 before any audit row "
          "and creates nothing",
          "[pg][rest][mgmt_group][mgmt-audit-first][security]") {
    AuditFirstHarness h;
    const auto groups_before = h.group_count();

    SECTION("a name one byte over the bound (257) is refused; exactly 256 is accepted") {
        auto over = h.create(json_body("name", std::string(257, 'n')));
        REQUIRE(over);
        CHECK(over->status == 400);
        CHECK(over->body.find("at most 256 bytes") != std::string::npos);
        CHECK(h.audits.empty());
        CHECK(h.group_count() == groups_before);

        auto at_bound = h.create(json_body("name", std::string(256, 'n')));
        REQUIRE(at_bound);
        CHECK(at_bound->status == 201);
        CHECK(h.audit_count(kCreate, "attempted") == 1);
        CHECK(h.audit_count(kCreate, "success") == 1);
    }
    SECTION("300 B, 3 KB and a ~3 MiB name") {
        for (const std::size_t n : {std::size_t{300}, std::size_t{3 * 1024},
                                    std::size_t{3 * 1024 * 1024}}) {
            auto res = h.create(json_body("name", std::string(n, 'x')));
            REQUIRE(res);
            CHECK(res->status == 400);
            CHECK(res->body.size() < 1024); // the value is never echoed
            CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
        }
        CHECK(h.audits.empty());
        CHECK(h.group_count() == groups_before);
    }
    SECTION("a retry loop of 20 over-long creates writes no row and never turns into a 503") {
        for (int i = 0; i < 20; ++i) {
            auto res = h.create(json_body("name", std::string(3 * 1024, 'r')));
            REQUIRE(res);
            CHECK(res->status == 400);
        }
        CHECK(h.audits.empty());
        CHECK(h.group_count() == groups_before);
    }
    SECTION("a newline, a NUL, a tab and a DEL in the name (invalid UTF-8 cannot reach this "
            "route: the JSON parser refuses it first)") {
        for (const auto& name :
             {std::string("line1\nline2"), std::string("nul\0byte", 8), std::string("tab\there"),
              std::string("del\x7f")}) {
            auto res = h.create(json_body("name", name));
            REQUIRE(res);
            CHECK(res->status == 400);
            CHECK(res->body.find("control characters") != std::string::npos);
        }
        auto raw = h.create(std::string("{\"name\":\"bad\xff\xfe\"}"));
        REQUIRE(raw);
        CHECK(raw->status == 400);
        CHECK(h.audits.empty());
        CHECK(h.group_count() == groups_before);
    }
    SECTION("an over-long or unclean parent id names no group: 400, no row") {
        for (const auto& pid : {std::string(300, 'a'), std::string(3 * 1024, 'b'),
                                std::string("ab\ncd")}) {
            auto res = h.create(
                nlohmann::json{{"name", "child"}, {"parent_id", pid}}.dump());
            REQUIRE(res);
            CHECK(res->status == 400);
            CHECK(res->body.find("parent group not found") != std::string::npos);
        }
        CHECK(h.audits.empty());
        CHECK_FALSE(h.group_exists("child"));
    }
}

TEST_CASE("POST /management-groups/{id}/members: an over-long agent id is a 400 with no row, 256 is "
          "accepted",
          "[pg][rest][mgmt_group][mgmt-audit-first][security]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "limits-add");

    SECTION("257 B, 3 KB and a ~3 MiB agent id: no row of any kind") {
        for (const std::size_t n : {std::size_t{257}, std::size_t{3 * 1024},
                                    std::size_t{3 * 1024 * 1024}}) {
            auto res = h.add_member(gid, json_body("agent_id", std::string(n, 'a')));
            REQUIRE(res);
            CHECK(res->status == 400);
            CHECK(res->body.find("at most 256 bytes") != std::string::npos);
        }
        CHECK(h.audits.empty());
        CHECK(h.member_count(gid) == 0);
    }
    SECTION("a 20-iteration retry loop writes no row") {
        for (int i = 0; i < 20; ++i) {
            auto res = h.add_member(gid, json_body("agent_id", std::string(3 * 1024, 'a')));
            REQUIRE(res);
            CHECK(res->status == 400);
        }
        CHECK(h.audits.empty());
    }
    SECTION("exactly 256 bytes is accepted") {
        auto res = h.add_member(gid, json_body("agent_id", std::string(256, 'a')));
        REQUIRE(res);
        CHECK(res->status == 201);
        CHECK(h.audit_count(kAdd, "attempted") == 1);
        CHECK(h.member_count(gid) == 1);
    }
    SECTION("a group id longer than the bound names no group: 404, no row") {
        auto res = h.add_member(std::string(3 * 1024, 'a'), R"({"agent_id":"agent-1"})");
        REQUIRE(res);
        CHECK(res->status == 404);
        CHECK(h.audits.empty());
    }
}

TEST_CASE("DELETE /management-groups/{id}/members/{agent}: an over-long agent id or group id is "
          "refused with no row, 256 is accepted",
          "[pg][rest][mgmt_group][mgmt-audit-first][security]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "limits-remove");
    REQUIRE(h.mgmt_bundle->add_member(gid, std::string(256, 'a')).has_value());

    SECTION("257 B and 3 KB agent ids: 400, no row, member untouched") {
        for (const std::size_t n : {std::size_t{257}, std::size_t{3 * 1024}}) {
            auto res = h.remove_member(gid, std::string(n, 'a'));
            REQUIRE(res);
            CHECK(res->status == 400);
            CHECK(res->body.find("at most 256 bytes") != std::string::npos);
        }
        CHECK(h.audits.empty());
        CHECK(h.member_count(gid) == 1);
    }
    SECTION("a 20-iteration retry loop writes no row") {
        for (int i = 0; i < 20; ++i) {
            auto res = h.remove_member(gid, std::string(3 * 1024, 'a'));
            REQUIRE(res);
            CHECK(res->status == 400);
        }
        CHECK(h.audits.empty());
    }
    SECTION("exactly 256 bytes is accepted and removes the member") {
        auto res = h.remove_member(gid, std::string(256, 'a'));
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(h.audit_count(kRemove, "attempted") == 1);
        CHECK(h.member_count(gid) == 0);
    }
    SECTION("a group id longer than the bound names no group: 404, no row") {
        auto res = h.remove_member(std::string(3 * 1024, 'a'), "agent-1");
        REQUIRE(res);
        CHECK(res->status == 404);
        CHECK(h.audits.empty());
    }
}

// ── F3 (Gate 7): one name-conflict predicate, a checked parent read, validation_refused ──────────

TEST_CASE("create_failure_token: the fixed audit token for each class of create failure",
          "[mgmt-audit-first][mgmt_group_error]") {
    CHECK(create_failure_token(kMgmtGroupNameConflict) == "name_conflict");
    CHECK(create_failure_token("a group with that name already exists") == "name_conflict");
    // Only the exact text is a conflict: the same words inside a longer message are not.
    CHECK(create_failure_token("a group with that name already exists (x)") ==
          "validation_refused");
    for (const char* fault : {"database not open", "pool acquire timed out",
                              "failed to create group: ERROR: boom",
                              "failed to resolve ancestor chain (store degraded)"})
        CHECK(create_failure_token(fault) == "store_error");
    for (const char* refusal : {"parent group not found", "maximum hierarchy depth (5) exceeded",
                                "group name cannot be empty", "group cannot be its own parent", ""})
        CHECK(create_failure_token(refusal) == "validation_refused");
}

TEST_CASE("the store's duplicate-name answer is exactly kMgmtGroupNameConflict",
          "[pg][mgmt_group][mgmt-audit-first][mgmt_group_error]") {
    AuditFirstHarness h;
    ManagementGroup g;
    g.name = "twice";
    g.membership_type = "static";
    REQUIRE(h.mgmt_bundle->create_group(g).has_value());
    auto again = h.mgmt_bundle->create_group(g);
    REQUIRE_FALSE(again.has_value());
    // A rewording in management_group_store.cpp would turn name_conflict into validation_refused
    // on all three create surfaces: this pins the constant to the store's literal.
    CHECK(again.error() == kMgmtGroupNameConflict);
    CHECK(create_failure_token(again.error()) == "name_conflict");
}

TEST_CASE("the store's changed-since-read answer is exactly kMgmtGroupModifiedSinceRead",
          "[pg][mgmt_group][mgmt-audit-first][mgmt_group_error][sg5]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "pin-conflict");
    const ManagementGroup read = stored_group(h, gid);
    ManagementGroup first = read;
    first.description = "first";
    REQUIRE(h.mgmt_bundle->update_group(first).has_value());
    ManagementGroup second = read;
    second.description = "second";
    auto r = h.mgmt_bundle->update_group(second, &read);
    REQUIRE_FALSE(r.has_value());
    // A rewording in management_group_store.cpp would turn the 409 into a 400 on REST and drop the
    // `conflict` audit token: this pins the constant to the store's literal.
    CHECK(r.error() == kMgmtGroupModifiedSinceRead);
    CHECK(create_failure_token(r.error()) == "conflict");
}

TEST_CASE("validate_new_group: a parent read that FAILED is a store fault, not parent group not "
          "found; a confirmed-absent parent still is",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    ManagementGroup child;
    child.name = "child-of-unknown";
    child.parent_id = "deadbeef0000";
    child.membership_type = "static";

    SECTION("a confirmed-absent parent") {
        auto v = h.mgmt_bundle->validate_new_group(child);
        REQUIRE_FALSE(v.has_value());
        CHECK(v.error() == "parent group not found");
        CHECK_FALSE(mgmt_group_error_is_store_fault(v.error()));
        auto res = h.create(R"({"name":"child-of-unknown","parent_id":"deadbeef0000"})");
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(res->body.find("parent group not found") != std::string::npos);
    }
    SECTION("an unreadable group table") {
        drop_mgmt_table(h, "management_group_store.management_groups");
        auto v = h.mgmt_bundle->validate_new_group(child);
        REQUIRE_FALSE(v.has_value());
        CHECK(v.error() == "failed to resolve ancestor chain (store degraded)");
        CHECK(mgmt_group_error_is_store_fault(v.error()));

        auto res = h.create(R"({"name":"child-of-unknown","parent_id":"deadbeef0000"})");
        REQUIRE(res);
        CHECK(res->status == 503); // a store fault, never a 400 "parent group not found"
        CHECK(res->body.find("parent group not found") == std::string::npos);
        CHECK(h.audits.empty()); // refused before any row
    }
}

TEST_CASE("POST /management-groups: a parent deleted between the check and the insert is a 400 "
          "with attempted then failure/validation_refused and no group",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    bool deleted = false; // before `h`: the hook below captures it and `h` is destroyed first
    AuditFirstHarness h;
    const std::string parent = make_group(h, "vanishing-parent");
    const auto groups_before = h.group_count();
    // Deterministic race: the parent exists at the route's pre-check; it is deleted while the
    // `attempted` row is stored, so create_group's own validation refuses.
    h.after_attempted_hook = [&]() { deleted = h.mgmt_bundle->delete_group(parent).has_value(); };

    auto res = h.create(nlohmann::json{{"name", "orphaned-child"}, {"parent_id", parent}}.dump());
    REQUIRE(res);
    REQUIRE(deleted);
    CHECK(res->status == 400);
    CHECK(res->body.find("parent group not found") != std::string::npos);
    CHECK_FALSE(res->has_header("Sec-Audit-Failed"));

    REQUIRE(h.audits.size() == 2);
    CHECK(h.audits[0].action == kCreate);
    CHECK(h.audits[0].result == "attempted");
    CHECK(h.audits[1].action == kCreate);
    CHECK(h.audits[1].result == "failure");
    CHECK(h.audits[1].target_id.empty());
    CHECK(h.audits[1].detail == "validation_refused orphaned-child");
    CHECK_FALSE(h.group_exists("orphaned-child"));
    CHECK(h.group_count() == groups_before - 1); // only the parent's deletion changed the count
}

// ── UP-2 (Gate 7): the `*_revoked` failure rows name the principal the attempted row names ──────

TEST_CASE("POST /management-groups: the session_revoked and permission_revoked failure rows name "
          "the principal of the attempted row",
          "[pg][rest][mgmt_group][mgmt-audit-first][security]") {
    AuditFirstHarness h;

    SECTION("session revoked while the attempted row was stored") {
        h.session_gone_after_attempted = true;
        auto res = h.create(R"({"name":"revoked-session"})");
        REQUIRE(res);
        REQUIRE(h.audits.size() == 2);
        CHECK(h.audits[0].result == "attempted");
        CHECK(h.audits[0].principal == "tester");
        CHECK(h.audits[1].result == "failure");
        CHECK(h.audits[1].detail == "session_revoked revoked-session");
        CHECK(h.audits[1].bound); // not re-resolved: a re-resolved row would name nobody here
        CHECK(h.audits[1].principal == "tester");
        CHECK(h.audits[1].principal == h.audits[0].principal);
        CHECK(h.audits[1].target_id == h.audits[0].target_id);
    }
    SECTION("permission revoked while the attempted row was stored") {
        h.perm_revoked_after_attempted = true;
        auto res = h.create(R"({"name":"revoked-perm"})");
        REQUIRE(res);
        REQUIRE(h.audits.size() == 2);
        CHECK(h.audits[1].detail == "permission_revoked revoked-perm");
        CHECK(h.audits[1].bound);
        CHECK(h.audits[1].principal == "tester");
        CHECK(h.audits[1].principal == h.audits[0].principal);
    }
    CHECK_FALSE(h.group_exists("revoked-session"));
    CHECK_FALSE(h.group_exists("revoked-perm"));
}

TEST_CASE("POST and DELETE members: the session_revoked failure row names the principal of the "
          "attempted row",
          "[pg][rest][mgmt_group][mgmt-audit-first][security]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "revoked-members");
    REQUIRE(h.mgmt_bundle->add_member(gid, "agent-1").has_value());
    h.session_gone_after_attempted = true;

    SECTION("add member") {
        auto res = h.add_member(gid, R"({"agent_id":"agent-2"})");
        REQUIRE(res);
        const auto rows = h.rows_of(kAdd);
        REQUIRE(rows.size() == 2);
        CHECK(rows[1].detail == "session_revoked agent-2");
        CHECK(rows[1].bound);
        CHECK(rows[1].principal == "tester");
        CHECK(rows[1].principal == rows[0].principal);
        CHECK(rows[1].target_id == gid);
        CHECK(h.member_count(gid) == 1);
    }
    SECTION("remove member") {
        auto res = h.remove_member(gid, "agent-1");
        REQUIRE(res);
        const auto rows = h.rows_of(kRemove);
        REQUIRE(rows.size() == 2);
        CHECK(rows[1].detail == "session_revoked agent-1");
        CHECK(rows[1].bound);
        CHECK(rows[1].principal == "tester");
        CHECK(rows[1].principal == rows[0].principal);
        CHECK(h.member_count(gid) == 1);
    }
}

// ── Every row after the attempted row is written through the session-bound writer ───────────────
// The re-check passes, then the session lapses (create_group and add_member can wait up to 4 s on
// the pool): an outcome row stamped by the re-resolving `audit_fn` would name nobody. The harness's
// `audit_fn` models that (principal "" once `session_gone_after_recheck`), so these cases fail on a
// route that writes any outcome row through it.

TEST_CASE("POST /management-groups: the success and failure outcome rows are session-bound and "
          "name the attempted row's principal",
          "[pg][rest][mgmt_group][mgmt-audit-first][security]") {
    AuditFirstHarness h;
    h.session_gone_after_recheck = true;

    SECTION("success row") {
        auto res = h.create(R"({"name":"bound-success"})");
        REQUIRE(res);
        CHECK(res->status == 201);
        REQUIRE(h.audits.size() == 2);
        CHECK(h.audits[0].result == "attempted");
        CHECK(h.audits[0].principal == "tester");
        CHECK(h.audits[1].result == "success");
        CHECK(h.audits[1].bound);
        CHECK(h.audits[1].principal == "tester");
        CHECK(h.audits[1].principal == h.audits[0].principal);
    }
    SECTION("name_conflict failure row") {
        make_group(h, "bound-dup");
        auto res = h.create(R"({"name":"bound-dup"})");
        REQUIRE(res);
        REQUIRE(h.create_rows() == 2);
        const auto rows = h.rows_of(kCreate);
        CHECK(rows[1].result == "failure");
        CHECK(rows[1].detail == "name_conflict bound-dup");
        CHECK(rows[1].bound);
        CHECK(rows[1].principal == "tester");
        CHECK(rows[1].principal == rows[0].principal);
    }
    SECTION("store_error failure row") {
        drop_mgmt_table(h, "management_group_store.management_groups");
        auto res = h.create(R"({"name":"bound-fault"})");
        REQUIRE(res);
        const auto rows = h.rows_of(kCreate);
        REQUIRE(rows.size() == 2);
        CHECK(rows[1].result == "failure");
        CHECK(rows[1].bound);
        CHECK(rows[1].principal == rows[0].principal);
    }
}

TEST_CASE("POST /management-groups/{id}/members: the success and group_not_found rows are "
          "session-bound and name the attempted row's principal",
          "[pg][rest][mgmt_group][mgmt-audit-first][security]") {
    AuditFirstHarness h;
    h.session_gone_after_recheck = true;
    const std::string gid = make_group(h, "bound-add");

    SECTION("success row") {
        auto res = h.add_member(gid, R"({"agent_id":"agent-b1"})");
        REQUIRE(res);
        CHECK(res->status == 201);
        const auto rows = h.rows_of(kAdd);
        REQUIRE(rows.size() == 2);
        CHECK(rows[1].result == "success");
        CHECK(rows[1].bound);
        CHECK(rows[1].principal == "tester");
        CHECK(rows[1].principal == rows[0].principal);
    }
    SECTION("group_not_found failure row") {
        h.after_attempted_hook = [&h, &gid]() { CHECK(h.mgmt_bundle->delete_group(gid).has_value()); };
        auto res = h.add_member(gid, R"({"agent_id":"agent-b2"})");
        REQUIRE(res);
        CHECK(res->status == 404);
        const auto rows = h.rows_of(kAdd);
        REQUIRE(rows.size() == 2);
        CHECK(rows[1].detail == "group_not_found agent-b2");
        CHECK(rows[1].bound);
        CHECK(rows[1].principal == rows[0].principal);
    }
}

TEST_CASE("DELETE /management-groups/{id}/members/{agent}: the success and store_error rows are "
          "session-bound and name the attempted row's principal",
          "[pg][rest][mgmt_group][mgmt-audit-first][security]") {
    AuditFirstHarness h;
    h.session_gone_after_recheck = true;
    const std::string gid = make_group(h, "bound-remove");
    REQUIRE(h.mgmt_bundle->add_member(gid, "agent-b3").has_value());

    SECTION("success row") {
        auto res = h.remove_member(gid, "agent-b3");
        REQUIRE(res);
        const auto rows = h.rows_of(kRemove);
        REQUIRE(rows.size() == 2);
        CHECK(rows[1].result == "success");
        CHECK(rows[1].bound);
        CHECK(rows[1].principal == "tester");
        CHECK(rows[1].principal == rows[0].principal);
    }
    SECTION("store_error failure row") {
        drop_mgmt_table(h, "management_group_store.management_group_members");
        auto res = h.remove_member(gid, "agent-b3");
        REQUIRE(res);
        const auto rows = h.rows_of(kRemove);
        REQUIRE(rows.size() == 2);
        CHECK(rows[1].detail == "store_error agent-b3");
        CHECK(rows[1].bound);
        CHECK(rows[1].principal == rows[0].principal);
    }
}

// ── The attempted row is session-bound too ──────────────────────────────────────────────────────
// The route resolves the session before the `attempted` row, and the row can wait on the audit
// pool, so the session can lapse in between. The re-resolving `audit_fn` would then stamp an empty
// principal on the `attempted` row while every later row names the user, which breaks pairing the
// rows by principal. The harness's `audit_fn` models that (principal "" for an `attempted` row
// once `session_gone_at_attempted`), so these cases fail on a route that writes it through
// `audit_fn`.

TEST_CASE("POST /management-groups: the attempted row is written through the session-bound writer "
          "and names the principal when the session lapsed before it",
          "[pg][rest][mgmt_group][mgmt-audit-first][security]") {
    AuditFirstHarness h;
    h.session_gone_at_attempted = true;
    h.session_gone_after_attempted = true; // the re-check then refuses
    auto res = h.create(R"({"name":"attempt-bound"})");
    REQUIRE(res);
    CHECK(res->status == 401);
    REQUIRE(h.audits.size() == 2);
    CHECK(h.audits[0].result == "attempted");
    CHECK(h.audits[0].bound);
    CHECK(h.audits[0].principal == "tester");
    CHECK(h.audits[1].result == "failure");
    CHECK(h.audits[1].bound);
    CHECK(h.audits[1].principal == h.audits[0].principal);
    CHECK_FALSE(h.group_exists("attempt-bound"));
}

TEST_CASE("POST and DELETE members: the attempted row is written through the session-bound writer "
          "and names the principal when the session lapsed before it",
          "[pg][rest][mgmt_group][mgmt-audit-first][security]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "attempt-bound-members");
    REQUIRE(h.mgmt_bundle->add_member(gid, "agent-1").has_value());
    h.session_gone_at_attempted = true;
    h.session_gone_after_attempted = true;

    SECTION("add member") {
        auto res = h.add_member(gid, R"({"agent_id":"agent-2"})");
        REQUIRE(res);
        const auto rows = h.rows_of(kAdd);
        REQUIRE(rows.size() == 2);
        CHECK(rows[0].result == "attempted");
        CHECK(rows[0].bound);
        CHECK(rows[0].principal == "tester");
        CHECK(rows[1].principal == rows[0].principal);
        CHECK(h.member_count(gid) == 1);
    }
    SECTION("remove member") {
        auto res = h.remove_member(gid, "agent-1");
        REQUIRE(res);
        const auto rows = h.rows_of(kRemove);
        REQUIRE(rows.size() == 2);
        CHECK(rows[0].result == "attempted");
        CHECK(rows[0].bound);
        CHECK(rows[0].principal == "tester");
        CHECK(rows[1].principal == rows[0].principal);
        CHECK(h.member_count(gid) == 1);
    }
}

// ── Every failure row pairs with its attempted row: detail is "<token> <key>" ───────────────────
// A create's target_id is empty on both rows, and the add/remove rows name the group but not the
// agent, so the key (the group name for create, the agent id for add and remove) is what a reader
// pairs on. The key is already bounded and clean before any row, so it holds no control byte.

namespace {

bool detail_is_clean_text(const std::string& d) {
    for (const unsigned char c : d)
        if (c <= 0x1F || c == 0x7F)
            return false;
    return true;
}

} // namespace

TEST_CASE("POST /management-groups: a failure row's detail is the token, a space and the group "
          "name the attempted row carries",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    make_group(h, "pair-a");
    make_group(h, "pair-b");
    const std::string longest(256, 'n'); // the bound: accepted, and carried whole
    make_group(h, longest);

    std::set<std::string> details;
    for (const std::string& name : {std::string("pair-a"), std::string("pair-b"), longest}) {
        h.audits.clear();
        auto res = h.create(nlohmann::json{{"name", name}}.dump());
        REQUIRE(res);
        REQUIRE(h.audits.size() == 2);
        CHECK(h.audits[0].result == "attempted");
        CHECK(h.audits[1].result == "failure");
        CHECK(h.audits[1].detail == "name_conflict " + name);
        CHECK(h.audits[1].detail == "name_conflict " + h.audits[0].detail);
        CHECK(detail_is_clean_text(h.audits[1].detail));
        details.insert(h.audits[1].detail);
    }
    CHECK(details.size() == 3); // three keys, three different details
}

TEST_CASE("POST and DELETE members: a failure row's detail is the token, a space and the agent id "
          "the attempted row carries",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "pair-members");
    drop_mgmt_table(h, "management_group_store.management_group_members");

    std::set<std::string> add_details;
    std::set<std::string> remove_details;
    for (const std::string& agent : {std::string("agent-a"), std::string("agent-b")}) {
        h.audits.clear();
        auto added = h.add_member(gid, nlohmann::json{{"agent_id", agent}}.dump());
        REQUIRE(added);
        auto add_rows = h.rows_of(kAdd);
        REQUIRE(add_rows.size() == 2);
        CHECK(add_rows[1].detail == "store_error " + agent);
        CHECK(add_rows[1].detail == "store_error " + add_rows[0].detail);
        CHECK(add_rows[1].target_id == gid);
        CHECK(detail_is_clean_text(add_rows[1].detail));
        add_details.insert(add_rows[1].detail);

        h.audits.clear();
        auto removed = h.remove_member(gid, agent);
        REQUIRE(removed);
        auto remove_rows = h.rows_of(kRemove);
        REQUIRE(remove_rows.size() == 2);
        CHECK(remove_rows[1].detail == "store_error " + agent);
        CHECK(remove_rows[1].detail == "store_error " + remove_rows[0].detail);
        CHECK(detail_is_clean_text(remove_rows[1].detail));
        remove_details.insert(remove_rows[1].detail);
    }
    CHECK(add_details.size() == 2); // two keys, two different details
    CHECK(remove_details.size() == 2);
}

// ── The group-read failure log line neutralises the store's text ────────────────────────────────

TEST_CASE("POST /management-groups/{id}/members: the group read failure log line holds the store "
          "text on one physical line",
          "[pg][rest][mgmt_group][mgmt-audit-first][security]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "read-fails");
    // PQerrorMessage text ends in a newline (and a failed statement adds a second line), so an
    // unsanitised argument would leave stray lines in the log.
    drop_mgmt_table(h, "management_group_store.management_groups");

    yuzu::test::LogCapture cap;
    auto res = h.add_member(gid, R"({"agent_id":"agent-1"})");
    cap.stop();
    REQUIRE(res);
    CHECK(res->status == 503);
    const auto text = cap.text();
    const auto at = text.find("management_group.add_member group read failure: query failed");
    REQUIRE(at != std::string::npos);
    // Only the route's OWN record is checked. The capture also holds the store's own
    // "get_group_checked: query failed" warn (logged once per degrade episode, then sampled;
    // process-wide), which this route does not control. PQerrorMessage text ends in a newline
    // (and a failed statement adds a second line), so an unsanitised argument leaves a stray
    // physical line after the first line of the route's record: the next line must be empty or
    // begin with its own timestamp.
    const auto eol = text.find('\n', at);
    REQUIRE(eol != std::string::npos); // spdlog ends every record with a newline
    const auto next_line = text.substr(eol + 1, text.find('\n', eol + 1) - (eol + 1));
    CHECK((next_line.empty() || next_line.front() == '['));
    CHECK(h.audits.empty()); // refused before any row
}

// ── C1 (PR #7920 review): a recheck that resolves a DIFFERENT principal is a revoked session ────
// The rows are bound to the session resolved before the attempted row; a mutation authorised as
// another principal would misname the actor. Nothing is mutated and the failure row names the
// ORIGINAL principal.

TEST_CASE("POST /management-groups: a different principal at the post-attempted recheck creates "
          "nothing and writes a session_revoked row naming the original principal",
          "[pg][rest][mgmt_group][mgmt-audit-first][security]") {
    AuditFirstHarness h;
    h.other_principal_after_attempted = true;
    const auto before = h.group_count();

    auto res = h.create(R"({"name":"other-principal"})");
    REQUIRE(res);
    CHECK(res->status == 401);
    CHECK(h.group_count() == before);
    CHECK_FALSE(h.group_exists("other-principal"));

    REQUIRE(h.audits.size() == 2);
    CHECK(h.audits[0].result == "attempted");
    CHECK(h.audits[1].action == kCreate);
    CHECK(h.audits[1].result == "failure");
    CHECK(h.audits[1].detail == "session_revoked other-principal");
    CHECK(h.audits[1].bound);
    CHECK(h.audits[1].principal == "tester");
    CHECK(h.audit_count(kCreate, "success") == 0);
}

TEST_CASE("POST and DELETE members: a different principal at the post-attempted recheck mutates "
          "nothing and writes a session_revoked row naming the original principal",
          "[pg][rest][mgmt_group][mgmt-audit-first][security]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "other-principal-members");
    REQUIRE(h.mgmt_bundle->add_member(gid, "agent-1").has_value());
    h.other_principal_after_attempted = true;

    SECTION("add member") {
        auto res = h.add_member(gid, R"({"agent_id":"agent-2"})");
        REQUIRE(res);
        CHECK(res->status == 401);
        const auto rows = h.rows_of(kAdd);
        REQUIRE(rows.size() == 2);
        CHECK(rows[0].result == "attempted");
        CHECK(rows[1].result == "failure");
        CHECK(rows[1].detail == "session_revoked agent-2");
        CHECK(rows[1].bound);
        CHECK(rows[1].principal == "tester");
        CHECK(rows[1].target_id == gid);
        CHECK(h.member_count(gid) == 1);
        CHECK(h.audit_count(kAdd, "success") == 0);
    }
    SECTION("remove member") {
        auto res = h.remove_member(gid, "agent-1");
        REQUIRE(res);
        CHECK(res->status == 401);
        const auto rows = h.rows_of(kRemove);
        REQUIRE(rows.size() == 2);
        CHECK(rows[0].result == "attempted");
        CHECK(rows[1].result == "failure");
        CHECK(rows[1].detail == "session_revoked agent-1");
        CHECK(rows[1].bound);
        CHECK(rows[1].principal == "tester");
        CHECK(rows[1].target_id == gid);
        CHECK(h.member_count(gid) == 1);
        CHECK(h.audit_count(kRemove, "success") == 0);
    }
}

// ---------------------------------------------------------------------------------------------
// DELETE /management-groups/{id} is audit-first: the docs name this route as the remedy for a
// leftover `Service:` group, so a delete that leaves no record is not acceptable. The `attempted`
// row is stored BEFORE the delete and a row that cannot be stored refuses it (503 +
// Sec-Audit-Failed). The row detail is `members=<n> descendants=<n> name=<group name>` (the
// delete cascades; the counts are read just before it); target_id is the group.
// ---------------------------------------------------------------------------------------------

TEST_CASE("DELETE /management-groups/{id}: an unstorable attempted row refuses the delete (503 + "
          "Sec-Audit-Failed) and the group still exists",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "delete-audit-down");
    h.fail_audit.insert(std::string(kDelete) + "|attempted");

    auto res = h.delete_group(gid);
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->has_header("Sec-Audit-Failed"));
    CHECK(res->body.find("\"deleted\"") == std::string::npos);
    CHECK(nlohmann::json::parse(res->body)["error"]["retry_after_ms"].is_number());

    CHECK(h.group_id_exists(gid));
    CHECK(h.group_exists("delete-audit-down"));
    CHECK(h.rows_of(kDelete).empty());
}

TEST_CASE("DELETE /management-groups/{id}: a stored attempted row then a success row naming the "
          "group, the counts and the cascade",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string parent = make_group(h, "delete parent");
    const std::string child = make_group(h, "delete-child", parent);
    REQUIRE(h.mgmt_bundle->add_member(parent, "agent-1").has_value());
    REQUIRE(h.mgmt_bundle->add_member(child, "agent-2").has_value());

    auto res = h.delete_group(parent);
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
    CHECK(nlohmann::json::parse(res->body).at("data") == nlohmann::json{{"deleted", true}});

    CHECK_FALSE(h.group_id_exists(parent));
    CHECK_FALSE(h.group_id_exists(child)); // the delete cascades to the descendant

    const auto rows = h.rows_of(kDelete);
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].result == "attempted");
    CHECK(rows[0].target_type == "ManagementGroup");
    CHECK(rows[0].target_id == parent);
    CHECK(rows[0].detail == "members=1 descendants=1 name=delete parent");
    CHECK(rows[0].bound);
    CHECK(rows[0].principal == "tester");
    CHECK(rows[1].result == "success");
    CHECK(rows[1].target_id == parent);
    CHECK(rows[1].detail == "members=1 descendants=1 roles_removed=0 name=delete parent");
    CHECK(rows[1].bound);
}

TEST_CASE("DELETE /management-groups/{id}: a lost outcome row keeps the delete and marks the "
          "response Sec-Audit-Failed",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "delete-outcome-lost");
    h.fail_audit.insert(std::string(kDelete) + "|success");

    auto res = h.delete_group(gid);
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->has_header("Sec-Audit-Failed"));
    CHECK_FALSE(h.group_id_exists(gid));

    const auto rows = h.rows_of(kDelete);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].result == "attempted");
}

TEST_CASE("DELETE /management-groups/{id}: refusals that need no write leave no audit row and "
          "delete nothing",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "delete-refused");

    SECTION("the root group is a 403") {
        auto res = h.delete_group(ManagementGroupStore::kRootGroupId);
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(res->body.find("cannot delete root group") != std::string::npos);
        CHECK(h.group_id_exists(gid));
    }
    SECTION("an unknown group is a 404") {
        auto res = h.delete_group("deadbeef0000");
        REQUIRE(res);
        CHECK(res->status == 404);
        CHECK(res->body.find("group not found") != std::string::npos);
        CHECK(h.group_id_exists(gid));
    }
    SECTION("a group id over 256 bytes is a 404") {
        auto res = h.delete_group(std::string(257, 'a'));
        REQUIRE(res);
        CHECK(res->status == 404);
        CHECK(res->body.find("group not found") != std::string::npos);
        CHECK(h.group_id_exists(gid));
    }
    SECTION("a caller without ManagementGroup:Delete is a 403") {
        h.perm_override = [](const std::string& type, const std::string& op) {
            return !(type == "ManagementGroup" && op == "Delete");
        };
        auto res = h.delete_group(gid);
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(h.group_id_exists(gid));
    }
    SECTION("no session on the first resolution is a 401 before any row") {
        h.no_session_on_first_auth_call = true;
        auto res = h.delete_group(gid);
        REQUIRE(res);
        CHECK(res->status == 401);
        CHECK(h.auth_calls == 1); // the route stopped at the first answer
        CHECK(h.group_id_exists(gid));
    }
    SECTION("an unreadable group is a 503, never a 404") {
        drop_mgmt_table(h, "management_group_store.management_groups");
        auto res = h.delete_group(gid);
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(res->body.find("management group store unavailable") != std::string::npos);
        // The group table is gone, so its existence cannot be asserted here.
    }

    CHECK(h.rows_of(kDelete).empty());
}

TEST_CASE("DELETE /management-groups/{id}: the row carries the direct member count and the "
          "descendant count read just before the delete, and no role count",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string parent = make_group(h, "counted parent");
    const std::string child = make_group(h, "counted child", parent);
    REQUIRE(h.mgmt_bundle->add_member(parent, "agent-1").has_value());
    REQUIRE(h.mgmt_bundle->add_member(parent, "agent-2").has_value());
    REQUIRE(h.mgmt_bundle->add_member(child, "agent-3").has_value()); // not a direct member
    GroupRoleAssignment grant;
    grant.group_id = parent;
    grant.principal_type = "user";
    grant.principal_id = "alice";
    grant.role_name = "Operator";
    REQUIRE(h.mgmt_bundle->assign_role(grant).has_value());
    grant.principal_id = "bob";
    grant.role_name = "Viewer";
    REQUIRE(h.mgmt_bundle->assign_role(grant).has_value());
    grant.group_id = child;
    REQUIRE(h.mgmt_bundle->assign_role(grant).has_value());

    auto res = h.delete_group(parent);
    REQUIRE(res);
    CHECK(res->status == 200);
    const auto rows = h.rows_of(kDelete);
    REQUIRE(rows.size() == 2);
    // The cascaded role grants are deliberately not part of the key (the only read of them is
    // fail-soft): the key holds exactly the two checked counts and the name.
    CHECK(rows[0].detail == "members=2 descendants=1 name=counted parent");
    CHECK(rows[0].detail.find("roles") == std::string::npos);
    // The success row adds the number of grants removed (three: two on the parent, one below).
    CHECK(rows[1].detail == "members=2 descendants=1 roles_removed=3 name=counted parent");
    CHECK_FALSE(h.group_id_exists(child));
}

TEST_CASE("DELETE /management-groups/{id}: a member count that cannot be read is unreadable and "
          "the delete still succeeds",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "unreadable-members");
    // Without the members table the checked member read fails; the group, hierarchy and role
    // tables are untouched, so the delete itself works.
    drop_mgmt_table(h, "management_group_store.management_group_members");

    auto res = h.delete_group(gid);
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
    CHECK_FALSE(h.group_id_exists(gid));

    const auto rows = h.rows_of(kDelete);
    REQUIRE(rows.size() == 2);
    // A failed count is never rendered as 0.
    CHECK(rows[0].detail == "members=unreadable descendants=0 name=unreadable-members");
    CHECK(rows[1].detail == "members=unreadable descendants=0 roles_removed=0 name=unreadable-members");
}

TEST_CASE("DELETE /management-groups/{id}: a name the audit trail cannot carry is recorded as "
          "(not recordable)",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "to-be-corrupted");
    // The store accepts any non-empty name, so seed one the audit trail must refuse (a control
    // byte) straight into the table, as a direct database change could be.
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.mgmt_bundle.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{PQexec(
            conn.get(), ("UPDATE management_group_store.management_groups SET name = E'bad\\nname' "
                         "WHERE id = '" +
                         gid + "'")
                            .c_str())};
        REQUIRE(d.ok());
    }

    auto res = h.delete_group(gid);
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK_FALSE(h.group_id_exists(gid));
    const auto rows = h.rows_of(kDelete);
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].detail == "members=0 descendants=0 name=(not recordable)");
    CHECK(rows[1].detail == "members=0 descendants=0 roles_removed=0 name=(not recordable)");
    CHECK(rows[0].detail.find('\n') == std::string::npos);
}

TEST_CASE("DELETE /management-groups/{id}: a store fault on the delete answers 503 with a "
          "store_error failure row, never the database text",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "delete-store-fault");
    // Between the attempted row and the delete: make the delete itself fail.
    h.after_attempted_hook = [&h] {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.mgmt_bundle.dsn().c_str())};
        CHECK(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{
            PQexec(conn.get(),
                   "ALTER TABLE management_group_store.management_groups RENAME TO mg_renamed")};
        CHECK(d.ok());
    };

    auto res = h.delete_group(gid);
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->body.find("management group store unavailable") != std::string::npos);
    for (const char* leak : {"management_groups", "does not exist", "ERROR", "failed"})
        CHECK(res->body.find(leak) == std::string::npos);

    const auto rows = h.rows_of(kDelete);
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].result == "attempted");
    CHECK(rows[1].result == "failure");
    CHECK(rows[1].target_id == gid);
    CHECK(rows[1].detail == "store_error members=0 descendants=0 name=delete-store-fault");
    CHECK(h.audit_count(kDelete, "success") == 0);
}

TEST_CASE("DELETE /management-groups/{id}: a group removed between the read and the delete is a "
          "404 with a group_not_found failure row",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "delete-raced");
    h.after_attempted_hook = [&h, gid] {
        CHECK(h.mgmt_bundle->delete_group(gid).has_value());
    };

    auto res = h.delete_group(gid);
    REQUIRE(res);
    CHECK(res->status == 404);

    const auto rows = h.rows_of(kDelete);
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].result == "attempted");
    CHECK(rows[1].result == "failure");
    CHECK(rows[1].detail == "group_not_found members=0 descendants=0 name=delete-raced");
    CHECK(h.audit_count(kDelete, "success") == 0);
}

TEST_CASE("DELETE /management-groups/{id}: a session, a different principal or a grant gone "
          "after the attempted row deletes nothing and writes a revoked failure row",
          "[pg][rest][mgmt_group][mgmt-audit-first][security]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "delete-revoked");
    std::string token;
    int status = 0;

    SECTION("session gone") {
        h.session_gone_after_attempted = true;
        token = "session_revoked";
        status = 401;
    }
    SECTION("a different principal") {
        h.other_principal_after_attempted = true;
        token = "session_revoked";
        status = 401;
    }
    SECTION("permission revoked") {
        h.perm_revoked_after_attempted = true;
        token = "permission_revoked";
        status = 403;
    }

    auto res = h.delete_group(gid);
    REQUIRE(res);
    CHECK(res->status == status);
    CHECK(h.group_id_exists(gid));

    const auto rows = h.rows_of(kDelete);
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].result == "attempted");
    CHECK(rows[1].result == "failure");
    CHECK(rows[1].target_id == gid);
    CHECK(rows[1].detail == token + " members=0 descendants=0 name=delete-revoked");
    CHECK(rows[1].bound);
    CHECK(rows[1].principal == "tester");
    CHECK(h.audit_count(kDelete, "success") == 0);
}

// ---------------------------------------------------------------------------------------------
// PUT /management-groups/{id} is audit-first. A re-parent changes the reach every role granted on
// an ancestor group extends to, so an update that leaves no record is not acceptable. The order
// is the create and delete routes': refusals that need no write answer first and burn no row; the
// `attempted` row (503 + Sec-Audit-Failed when it cannot be stored, and nothing changes); the
// session and permission again; the update; the outcome row. Every row's detail is the group name
// the update leaves, and target_id is the group.
// ---------------------------------------------------------------------------------------------

TEST_CASE("PUT /management-groups/{id}: an unstorable attempted row refuses the update (503 + "
          "Sec-Audit-Failed) and the group, its name and its parent are unchanged",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string old_parent = make_group(h, "update-old-parent");
    const std::string new_parent = make_group(h, "update-new-parent");
    const std::string gid = make_group(h, "update-audit-down", old_parent);
    h.fail_audit.insert(std::string(kUpdate) + "|attempted");

    auto res = h.update_group(gid, R"({"name":"renamed","parent_id":")" + new_parent + R"("})");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->has_header("Sec-Audit-Failed"));
    CHECK(nlohmann::json::parse(res->body)["error"]["retry_after_ms"].is_number());

    const auto g = stored_group(h, gid);
    CHECK(g.name == "update-audit-down");
    CHECK(g.parent_id == old_parent);
    CHECK(h.rows_of(kUpdate).empty());
}

TEST_CASE("PUT /management-groups/{id}: a stored attempted row then a success row naming the "
          "group, and a re-parent takes effect",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string old_parent = make_group(h, "update-old-parent");
    const std::string new_parent = make_group(h, "update-new-parent");
    const std::string gid = make_group(h, "update-me", old_parent);

    auto res = h.update_group(gid, R"({"name":"update renamed","parent_id":")" + new_parent +
                                       R"("})");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
    CHECK(nlohmann::json::parse(res->body).at("data") == nlohmann::json{{"updated", true}});

    const auto g = stored_group(h, gid);
    CHECK(g.name == "update renamed");
    CHECK(g.parent_id == new_parent);

    const auto rows = h.rows_of(kUpdate);
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].result == "attempted");
    CHECK(rows[0].target_type == "ManagementGroup");
    CHECK(rows[0].target_id == gid);
    CHECK(rows[0].detail == "update renamed"); // the attempted row: the name key only
    CHECK(rows[0].bound);
    CHECK(rows[0].principal == "tester");
    CHECK(rows[1].result == "success");
    CHECK(rows[1].target_id == gid);
    CHECK(rows[1].detail ==
          "parent_id=" + old_parent + "->" + new_parent + " name=update renamed");
    CHECK(rows[1].bound);
    CHECK(rows[1].principal == "tester");
}

TEST_CASE("PUT /management-groups/{id}: a lost outcome row keeps the update and marks the "
          "response Sec-Audit-Failed",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "update-outcome-lost");
    h.fail_audit.insert(std::string(kUpdate) + "|success");

    auto res = h.update_group(gid, R"({"description":"changed"})");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->has_header("Sec-Audit-Failed"));
    CHECK(stored_group(h, gid).description == "changed");

    const auto rows = h.rows_of(kUpdate);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].result == "attempted");
}

TEST_CASE("PUT /management-groups/{id}: a body naming no writable field, or an unknown one, is a "
          "400 with no audit row and no change",
          "[pg][rest][mgmt_group][mgmt-audit-first][sg5]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "update-no-field");
    for (const char* body : {R"({})", R"({"membership":"dynamic"})", R"({"id":"x"})",
                             R"({"name":"renamed","nmae":"typo"})"}) {
        INFO("body: " << body);
        auto res = h.update_group(gid, body);
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(res->body.find("the body must name at least one of name") != std::string::npos);
        CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
    }
    CHECK(stored_group(h, gid).name == "update-no-field");
    CHECK(h.rows_of(kUpdate).empty());
    CHECK(h.audits.empty());

    // The read-only members a GET returns are accepted and ignored beside a real change.
    auto ok = h.update_group(gid, R"({"description":"d2","id":"ignored","created_by":"u","created_at":1,"updated_at":2,"members":[]})");
    REQUIRE(ok);
    CHECK(ok->status == 200);
    CHECK(stored_group(h, gid).description == "d2");
}

TEST_CASE("PUT /management-groups/{id}: refusals that need no write leave no audit row and "
          "change nothing",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string parent = make_group(h, "update-refused-parent");
    const std::string gid = make_group(h, "update-refused", parent);
    const std::string other = make_group(h, "update-refused-other");
    std::string body = R"({"name":"never"})";
    std::string target = gid;
    int status = 0;
    std::string text;
    bool table_dropped = false;

    SECTION("a caller without ManagementGroup:Write is a 403") {
        h.perm_override = [](const std::string& type, const std::string& op) {
            return !(type == "ManagementGroup" && op == "Write");
        };
        status = 403;
    }
    SECTION("an unknown group is a 404") {
        target = "deadbeef0000";
        status = 404;
        text = "group not found";
    }
    SECTION("a group id over 256 bytes is a 404") {
        target = std::string(257, 'a');
        status = 404;
        text = "group not found";
    }
    SECTION("an unreadable group is a 503, never a 404") {
        drop_mgmt_table(h, "management_group_store.management_groups");
        table_dropped = true; // the group table is gone, so its content cannot be asserted
        status = 503;
        text = "management group store unavailable";
    }
    SECTION("malformed JSON is a 400") {
        body = "{not json";
        status = 400;
        text = "invalid JSON";
    }
    SECTION("a body that is not an object is a 400") {
        body = "[1,2]";
        status = 400;
    }
    SECTION("a non-string field is a 400, not a bare 500") {
        body = R"({"name":42})";
        status = 400;
    }
    SECTION("an over-long name is a 400") {
        body = R"({"name":")" + std::string(257, 'n') + R"("})";
        status = 400;
        text = "group name must be at most 256 bytes";
    }
    SECTION("a name with a control byte is a 400") {
        body = "{\"name\":\"bad\\nname\"}";
        status = 400;
        text = "group name must be at most 256 bytes";
    }
    SECTION("the root group cannot be re-parented") {
        ManagementGroup root; // the harness store starts without the boot-time root group
        root.id = ManagementGroupStore::kRootGroupId;
        root.name = "All Devices";
        root.membership_type = "dynamic";
        root.scope_expression = "*";
        root.created_by = "system";
        REQUIRE(h.mgmt_bundle->create_group(root).has_value());
        target = ManagementGroupStore::kRootGroupId;
        body = R"({"parent_id":")" + other + R"("})";
        status = 400;
        text = "cannot re-parent root group";
    }
    SECTION("a re-parent under its own descendant is a cycle") {
        const std::string child = make_group(h, "update-refused-child", gid);
        body = R"({"parent_id":")" + child + R"("})";
        status = 400;
        text = "re-parenting would create a cycle";
    }
    SECTION("no session on the first resolution is a 401 before any row") {
        h.no_session_on_first_auth_call = true;
        status = 401;
    }
    SECTION("an unknown parent is a 400 before any row") {
        body = R"({"parent_id":"deadbeef0000"})";
        status = 400;
        text = "parent group not found";
    }
    SECTION("an over-long parent id is a 400") {
        body = R"({"parent_id":")" + std::string(257, 'a') + R"("})";
        status = 400;
        text = "parent group not found";
    }

    auto res = h.update_group(target, body);
    REQUIRE(res);
    CHECK(res->status == status);
    if (!text.empty())
        CHECK(res->body.find(text) != std::string::npos);
    CHECK(h.rows_of(kUpdate).empty());
    if (!table_dropped) {
        CHECK(h.group_id_exists(gid));
        const auto g = stored_group(h, gid);
        CHECK(g.name == "update-refused");
        CHECK(g.parent_id == parent);
    }
}

TEST_CASE("PUT /management-groups/{id}: a group made its own parent is a 400 with a "
          "validation_refused failure row",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "update-self-parent");

    auto res = h.update_group(gid, R"({"parent_id":")" + gid + R"("})");
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(stored_group(h, gid).parent_id.empty());

    const auto rows = h.rows_of(kUpdate);
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].result == "attempted");
    CHECK(rows[1].result == "failure");
    CHECK(rows[1].detail == "validation_refused parent_id=(empty)->" + gid + " name=update-self-parent");
}

TEST_CASE("PUT /management-groups/{id}: a name another group holds is a 400 with a name_conflict "
          "failure row",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    make_group(h, "update-taken");
    const std::string gid = make_group(h, "update-conflict");

    auto res = h.update_group(gid, R"({"name":"update-taken"})");
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(res->body.find("a group with that name already exists") != std::string::npos);
    CHECK(stored_group(h, gid).name == "update-conflict");

    const auto rows = h.rows_of(kUpdate);
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].result == "attempted");
    CHECK(rows[0].detail == "update-taken");
    CHECK(rows[1].result == "failure");
    CHECK(rows[1].target_id == gid);
    CHECK(rows[1].detail == "name_conflict name=update-taken");
    CHECK(h.audit_count(kUpdate, "success") == 0);
}

TEST_CASE("PUT /management-groups/{id}: a store fault on the update answers 503 with a "
          "store_error failure row, never the database text",
          "[pg][rest][mgmt_group][mgmt-audit-first][security]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "update-store-fault");
    // Between the attempted row and the update: make the update itself fail.
    h.after_attempted_hook = [&h] {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.mgmt_bundle.dsn().c_str())};
        CHECK(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{
            PQexec(conn.get(),
                   "ALTER TABLE management_group_store.management_groups RENAME TO mg_renamed")};
        CHECK(d.ok());
    };

    yuzu::test::LogCapture cap;
    auto res = h.update_group(gid, R"({"description":"x"})");
    cap.stop();
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->body.find("management group store unavailable") != std::string::npos);
    for (const char* leak : {"management_groups", "does not exist", "ERROR", "update failed"})
        CHECK(res->body.find(leak) == std::string::npos);
    // The cause is logged, never returned or audited.
    CHECK(cap.text().find("management_group.update store failure: update failed") !=
          std::string::npos);

    const auto rows = h.rows_of(kUpdate);
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].result == "attempted");
    CHECK(rows[1].result == "failure");
    CHECK(rows[1].target_id == gid);
    CHECK(rows[1].detail == "store_error description=changed name=update-store-fault");
    for (const auto& r : rows)
        for (const char* leak : {"management_groups", "does not exist", "ERROR", "update failed"})
            CHECK(r.detail.find(leak) == std::string::npos);
    CHECK(h.audit_count(kUpdate, "success") == 0);
}

TEST_CASE("PUT /management-groups/{id}: a group removed between the read and the update is a 404 "
          "with a group_not_found failure row",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "update-raced");
    h.after_attempted_hook = [&h, gid] {
        CHECK(h.mgmt_bundle->delete_group(gid).has_value());
    };

    auto res = h.update_group(gid, R"({"description":"x"})");
    REQUIRE(res);
    CHECK(res->status == 404);

    const auto rows = h.rows_of(kUpdate);
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].result == "attempted");
    CHECK(rows[1].result == "failure");
    CHECK(rows[1].detail == "group_not_found description=changed name=update-raced");
    CHECK(h.audit_count(kUpdate, "success") == 0);
}

TEST_CASE("PUT /management-groups/{id}: a group changed by another writer between the read and the "
          "update is a 409 with a conflict failure row, and the other change survives",
          "[pg][rest][mgmt_group][mgmt-audit-first][sg5]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "update-conflict");
    h.after_attempted_hook = [&h, gid] {
        ManagementGroup other = stored_group(h, gid);
        other.description = "written by the other request";
        CHECK(h.mgmt_bundle->update_group(other).has_value());
    };

    auto res = h.update_group(gid, R"({"scope_expression":"ostype == \"linux\""})");
    REQUIRE(res);
    CHECK(res->status == 409);
    CHECK(res->body.find(std::string(kMgmtGroupModifiedSinceRead)) != std::string::npos);
    const auto stored = stored_group(h, gid);
    CHECK(stored.description == "written by the other request"); // not reverted
    CHECK(stored.scope_expression.empty());                      // this request wrote nothing

    const auto rows = h.rows_of(kUpdate);
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].result == "attempted");
    CHECK(rows[1].result == "failure");
    CHECK(rows[1].target_id == gid);
    CHECK(rows[1].detail.starts_with("conflict "));
    CHECK(h.audit_count(kUpdate, "success") == 0);
}

TEST_CASE("PUT /management-groups/{id}: a session, a different principal or a grant gone after "
          "the attempted row changes nothing and writes a revoked failure row",
          "[pg][rest][mgmt_group][mgmt-audit-first][security]") {
    AuditFirstHarness h;
    const std::string old_parent = make_group(h, "update-rv-old");
    const std::string new_parent = make_group(h, "update-rv-new");
    const std::string gid = make_group(h, "update-revoked", old_parent);
    std::string token;
    int status = 0;

    SECTION("session gone") {
        h.session_gone_after_attempted = true;
        token = "session_revoked";
        status = 401;
    }
    SECTION("a different principal") {
        h.other_principal_after_attempted = true;
        token = "session_revoked";
        status = 401;
    }
    SECTION("permission revoked") {
        h.perm_revoked_after_attempted = true;
        token = "permission_revoked";
        status = 403;
    }

    auto res = h.update_group(gid, R"({"parent_id":")" + new_parent + R"("})");
    REQUIRE(res);
    CHECK(res->status == status);
    CHECK(stored_group(h, gid).parent_id == old_parent); // the re-parent did not happen

    const auto rows = h.rows_of(kUpdate);
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].result == "attempted");
    CHECK(rows[1].result == "failure");
    CHECK(rows[1].target_id == gid);
    CHECK(rows[1].detail == token + " update-revoked");
    CHECK(rows[1].bound);
    CHECK(rows[1].principal == "tester");
    CHECK(h.audit_count(kUpdate, "success") == 0);
}

TEST_CASE("PUT /management-groups/{id}: a stored name the audit trail cannot carry does not block "
          "another field and is recorded as (not recordable)",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "update-corrupt");
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.mgmt_bundle.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{PQexec(
            conn.get(), ("UPDATE management_group_store.management_groups SET name = E'bad\\nname' "
                         "WHERE id = '" +
                         gid + "'")
                            .c_str())};
        REQUIRE(d.ok());
    }

    auto res = h.update_group(gid, R"({"description":"still editable"})");
    REQUIRE(res);
    CHECK(res->status == 200);
    const auto rows = h.rows_of(kUpdate);
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].detail == "(not recordable)");
    CHECK(rows[1].detail == "description=changed name=(not recordable)");
}

// ---------------------------------------------------------------------------------------------
// The delete takes the group's role grants (and every descendant's) with it, so it records ONE
// `management_group.role_cascade_removed` row per grant, after the delete's own success row. The
// grants are read INSIDE the delete's transaction (ManagementGroupStore::
// delete_group_recording_grants), so a read that fails refuses the delete and the rows are exactly
// the grants removed. The same rows are written by the Settings delete
// (test_settings_routes_management_groups.cpp).
// ---------------------------------------------------------------------------------------------

namespace {
void grant(AuditFirstHarness& h, const std::string& group, const std::string& principal,
           const std::string& role) {
    GroupRoleAssignment a;
    a.group_id = group;
    a.principal_type = "user";
    a.principal_id = principal;
    a.role_name = role;
    REQUIRE(h.mgmt_bundle->assign_role(a).has_value());
}
} // namespace

TEST_CASE("DELETE /management-groups/{id}: one cascade row per removed grant, in the deleted "
          "group and below it, after the delete's own success row",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string parent = make_group(h, "grant parent");
    const std::string child = make_group(h, "grant child", parent);
    const std::string other = make_group(h, "grant other");
    grant(h, parent, "alice", "Operator");
    grant(h, parent, "bob", "Viewer");
    grant(h, child, "carol", "Operator");
    grant(h, other, "dave", "Viewer"); // not below the deleted group: not touched, not recorded

    auto res = h.delete_group(parent);
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
    CHECK_FALSE(h.group_id_exists(parent));
    CHECK_FALSE(h.group_id_exists(child));
    CHECK(h.mgmt_bundle->get_group_roles(other).size() == 1);

    const auto rows = h.rows_of(kCascade);
    REQUIRE(rows.size() == 3);
    // Ordered by group id then principal; each row names the group the grant was held on and
    // the group whose delete removed it.
    std::set<std::string> details;
    for (const auto& r : rows) {
        CHECK(r.result == "success");
        CHECK(r.target_type == "ManagementGroup");
        CHECK(r.bound);
        CHECK(r.principal == "tester");
        details.insert(r.target_id + "|" + r.detail);
    }
    CHECK(details == std::set<std::string>{
                         parent + "|alice:Operator; cascade_of=" + parent,
                         parent + "|bob:Viewer; cascade_of=" + parent,
                         child + "|carol:Operator; cascade_of=" + parent});
    // Never the verb of a deliberate unassign.
    CHECK(h.rows_of("management_group.unassign_role").empty());
    // After the delete's own attempted and success rows.
    REQUIRE(h.audits.size() == 5);
    CHECK(h.audits[0].action == kDelete);
    CHECK(h.audits[0].result == "attempted");
    CHECK(h.audits[1].action == kDelete);
    CHECK(h.audits[1].result == "success");
    CHECK(h.audits[2].action == kCascade);
}

TEST_CASE("DELETE /management-groups/{id}: a group with no grants writes no cascade row",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "no grants");

    auto res = h.delete_group(gid);
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(h.rows_of(kCascade).empty());
}

TEST_CASE("DELETE /management-groups/{id}: a grant added after the attempted row is still removed "
          "with a row, because the grants are read inside the delete",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "late grant");
    grant(h, gid, "alice", "Operator");
    h.after_attempted_hook = [&h, gid] {
        GroupRoleAssignment a;
        a.group_id = gid;
        a.principal_type = "user";
        a.principal_id = "latecomer";
        a.role_name = "Viewer";
        CHECK(h.mgmt_bundle->assign_role(a).has_value());
    };

    auto res = h.delete_group(gid);
    REQUIRE(res);
    CHECK(res->status == 200);
    const auto rows = h.rows_of(kCascade);
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].detail == "alice:Operator; cascade_of=" + gid);
    CHECK(rows[1].detail == "latecomer:Viewer; cascade_of=" + gid);
}

TEST_CASE("DELETE /management-groups/{id}: grants past the row cap are named in ONE "
          "roles_truncated row, never dropped silently",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "many grants");
    const std::size_t total = kMgmtGroupDeleteGrantRowCap + 2;
    for (std::size_t i = 0; i < total; ++i) {
        char who[16];
        std::snprintf(who, sizeof who, "user%04zu", i);
        grant(h, gid, who, "Viewer");
    }

    auto res = h.delete_group(gid);
    REQUIRE(res);
    CHECK(res->status == 200);
    const auto rows = h.rows_of(kCascade);
    REQUIRE(rows.size() == kMgmtGroupDeleteGrantRowCap + 1);
    CHECK(rows.front().detail == "user0000:Viewer; cascade_of=" + gid);
    CHECK(rows[kMgmtGroupDeleteGrantRowCap - 1].detail == "user0499:Viewer; cascade_of=" + gid);
    CHECK(rows.back().detail == "roles_truncated=2; cascade_of=" + gid);
    CHECK(rows.back().target_id == gid);
    CHECK_FALSE(h.group_id_exists(gid));
}

TEST_CASE("DELETE /management-groups/{id}: a caller-controlled principal id cannot forge a field "
          "or split the cascade row",
          "[pg][rest][mgmt_group][mgmt-audit-first][security]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "forge");
    grant(h, gid, "evil; cascade_of=000000000000 injected", "Op, erator");

    auto res = h.delete_group(gid);
    REQUIRE(res);
    CHECK(res->status == 200);
    const auto rows = h.rows_of(kCascade);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].detail.find('\n') == std::string::npos);
    CHECK(rows[0].detail == "evil;_cascade_of_000000000000_injected:Op__erator; cascade_of=" + gid);
}

TEST_CASE("mgmt_group_role_audit_key and mgmt_group_cascade_row_detail: each value cut at its own "
          "cap on a character boundary",
          "[mgmt_group][mgmt-audit-first]") {
    CHECK(mgmt_group_role_audit_key("alice", "Operator") == "alice:Operator");
    CHECK(mgmt_group_role_audit_key(std::string(kMgmtGroupPrincipalIdMaxBytes, 'a'), "R") ==
          std::string(kMgmtGroupPrincipalIdMaxBytes, 'a') + ":R");
    CHECK(mgmt_group_role_audit_key(std::string(kMgmtGroupPrincipalIdMaxBytes + 1, 'a'), "R") ==
          std::string(kMgmtGroupPrincipalIdMaxBytes, 'a') + "~:R");
    // A two-byte character straddling the cap is dropped whole, never cut in half.
    std::string straddle(kMgmtGroupRoleNameMaxBytes - 1, 'r');
    straddle += "\xC3\xA9"; // e-acute, bytes 1023 and 1024 (0-based): over the cap
    CHECK(mgmt_group_role_audit_key("p", straddle) ==
          "p:" + std::string(kMgmtGroupRoleNameMaxBytes - 1, 'r') + "~");
    GroupRoleAssignment g;
    g.principal_id = "p";
    g.role_name = straddle;
    CHECK(mgmt_group_cascade_row_detail(g, "gid") ==
          "p:" + std::string(kMgmtGroupRoleNameMaxBytes - 1, 'r') + "~; cascade_of=gid");
}

TEST_CASE("DELETE /management-groups/{id}: a grant read that fails inside the delete refuses it "
          "(503, nothing deleted, a store_error row, no cascade row)",
          "[pg][rest][mgmt_group][mgmt-audit-first][security]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "grants-unreadable");
    grant(h, gid, "alice", "Operator");
    // The group table, the member table and the descendant walk still answer; only the grant
    // read inside the delete transaction fails, and it fails the whole transaction.
    yuzu::server::pg::PgConn conn{PQconnectdb(h.mgmt_bundle.dsn().c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    yuzu::server::pg::PgResult d{PQexec(
        conn.get(), "ALTER TABLE management_group_store.management_group_roles RENAME TO "
                    "mg_roles_renamed")};
    REQUIRE(d.ok());

    yuzu::test::LogCapture cap;
    auto res = h.delete_group(gid);
    cap.stop();
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->body.find("management group store unavailable") != std::string::npos);
    for (const char* leak : {"management_group_roles", "does not exist", "ERROR", "query failed",
                             "delete failed"})
        CHECK(res->body.find(leak) == std::string::npos);
    CHECK(nlohmann::json::parse(res->body)["error"]["retry_after_ms"].is_number());
    CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
    CHECK(h.group_id_exists(gid)); // rolled back: nothing was deleted

    const auto rows = h.rows_of(kDelete);
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].result == "attempted");
    CHECK(rows[1].result == "failure");
    CHECK(rows[1].detail == "store_error members=0 descendants=0 name=grants-unreadable");
    CHECK(h.rows_of(kCascade).empty());
    CHECK(h.audit_count(kDelete, "success") == 0);
}

TEST_CASE("DELETE /management-groups/{id}: a lost cascade row keeps the delete and marks the "
          "response Sec-Audit-Failed",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "grant-row-lost");
    grant(h, gid, "alice", "Operator");
    grant(h, gid, "bob", "Viewer");
    h.fail_audit.insert(std::string(kCascade) + "|success");

    auto res = h.delete_group(gid);
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->has_header("Sec-Audit-Failed"));
    CHECK_FALSE(h.group_id_exists(gid));
    CHECK(h.rows_of(kDelete).size() == 2); // attempted + success
    CHECK(h.rows_of(kCascade).empty());
}

// ---------------------------------------------------------------------------------------------
// Round 6: the delete's COMMIT not acknowledged, the shortfall evidence (roles_removed, the log
// fallback), what an update changed (old to new), and a name that folds.
// ---------------------------------------------------------------------------------------------

TEST_CASE("DELETE /management-groups/{id}: a COMMIT that was not acknowledged but did commit is "
          "recorded as a delete, with its cascade rows",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "lost-ack");
    grant(h, gid, "alice", "Operator");
    grant(h, gid, "bob", "Viewer");
    h.mgmt_bundle->set_commit_fault_for_test(
        ManagementGroupStore::CommitFaultForTest::kReportUnconfirmedAfterCommit);

    yuzu::test::LogCapture cap(spdlog::level::err);
    auto res = h.delete_group(gid);
    cap.stop();
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
    CHECK_FALSE(h.group_id_exists(gid));
    // Logged once, by the store, with how it was resolved.
    CHECK(count_occurrences(cap.text(), "did not confirm its COMMIT") == 1);
    CHECK(cap.text().find("resolved as committed") != std::string::npos);
    const auto rows = h.rows_of(kDelete);
    REQUIRE(rows.size() == 2);
    CHECK(rows[1].result == "success");
    CHECK(rows[1].detail == "members=0 descendants=0 roles_removed=2 name=lost-ack");
    CHECK(h.rows_of(kCascade).size() == 2);
}

TEST_CASE("DELETE /management-groups/{id}: a COMMIT that the database says aborted leaves the group "
          "and is a store_error with no cascade row",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "failed-commit");
    grant(h, gid, "alice", "Operator");
    h.mgmt_bundle->set_commit_fault_for_test(
        ManagementGroupStore::CommitFaultForTest::kRollBackAfterDelete);

    yuzu::test::LogCapture cap(spdlog::level::err);
    auto res = h.delete_group(gid);
    cap.stop();
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(h.group_id_exists(gid));
    CHECK(h.mgmt_bundle->get_group_roles(gid).size() == 1);
    CHECK(count_occurrences(cap.text(), "did not confirm its COMMIT") == 1);
    const auto rows = h.rows_of(kDelete);
    REQUIRE(rows.size() == 2);
    CHECK(rows[1].result == "failure");
    CHECK(rows[1].detail == "store_error members=0 descendants=0 name=failed-commit");
    CHECK(h.rows_of(kCascade).empty());
}

TEST_CASE("DELETE /management-groups/{id}: an unacknowledged COMMIT that nothing can settle is "
          "outcome_unknown, never store_error, with its own answer and the grants in the log",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "unknown-outcome");
    grant(h, gid, "alice", "Operator");
    grant(h, gid, "bob", "Viewer");

    SECTION("the status is unavailable and the group is still there (it may land later)") {
        h.mgmt_bundle->set_commit_fault_for_test(
            ManagementGroupStore::CommitFaultForTest::kRollBackAfterDelete, {},
            ManagementGroupStore::XactStatusFaultForTest::kSkip);
    }
    SECTION("the status is unavailable and the group is gone (another deleter may have done it)") {
        // The delete did commit here, but without a "committed" status a gone group is not
        // proof it was THIS delete, so the answer is still outcome_unknown.
        h.mgmt_bundle->set_commit_fault_for_test(
            ManagementGroupStore::CommitFaultForTest::kReportUnconfirmedAfterCommit, {},
            ManagementGroupStore::XactStatusFaultForTest::kSkip);
    }
    SECTION("the status says committed and the read of the group fails") {
        h.mgmt_bundle->set_commit_fault_for_test(
            ManagementGroupStore::CommitFaultForTest::kReportUnconfirmedAfterCommit,
            [&h] {
                yuzu::server::pg::PgConn conn{PQconnectdb(h.mgmt_bundle.dsn().c_str())};
                CHECK(PQstatus(conn.get()) == CONNECTION_OK);
                yuzu::server::pg::PgResult d{PQexec(
                    conn.get(),
                    "ALTER TABLE management_group_store.management_groups RENAME TO mg_renamed")};
                CHECK(d.ok());
            });
    }

    yuzu::test::LogCapture cap(spdlog::level::err);
    auto res = h.delete_group(gid);
    cap.stop();
    REQUIRE(res);
    CHECK(res->status == 503);
    for (const char* leak : {"management_groups", "does not exist", "ERROR", "mg_renamed"})
        CHECK(res->body.find(leak) == std::string::npos);
    // Its own answer: check before any retry, no retry_after_ms (a blind retry is not advised).
    const auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["message"] == "the outcome of the group delete is unknown");
    CHECK(body["error"]["remediation"].get<std::string>().find("GET") != std::string::npos);
    CHECK(body["error"]["retry_after_ms"].is_null());
    CHECK(body["error"]["reason"] == "outcome_unknown"); // a closed machine token, no retry hint
    CHECK(body["error"]["remediation"].get<std::string>().find("may yet be") != std::string::npos);
    const auto rows = h.rows_of(kDelete);
    REQUIRE(rows.size() == 2);
    CHECK(rows[1].result == "failure");
    CHECK(rows[1].detail == "outcome_unknown members=0 descendants=0 name=unknown-outcome");
    CHECK(h.audit_count(kDelete, "success") == 0);
    CHECK(h.rows_of(kCascade).empty());
    // The grants the transaction read are in the log, since no row names them.
    const auto log = cap.text();
    CHECK(log.find("2 role grant(s)") != std::string::npos);
    CHECK(log.find("0 audit row(s) written") != std::string::npos);
    CHECK(log.find(gid + ":alice:Operator") != std::string::npos);
    CHECK(log.find("outcome is not confirmed") != std::string::npos);
}

TEST_CASE("DELETE /management-groups/{id}: a cascade row lost part way stops the writer, marks the "
          "response and names the unrecorded grants in the log",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "midstream");
    for (const char* who : {"u1", "u2", "u3", "u4", "u5"})
        grant(h, gid, who, "Viewer");
    h.fail_cascade_from = 2; // rows 0 and 1 are stored, row 2 is refused

    yuzu::test::LogCapture cap(spdlog::level::err);
    auto res = h.delete_group(gid);
    cap.stop();
    REQUIRE(res);
    CHECK(res->status == 200); // the delete stands
    CHECK(res->has_header("Sec-Audit-Failed"));
    CHECK_FALSE(h.group_id_exists(gid));
    CHECK(h.rows_of(kCascade).size() == 2);
    CHECK(h.cascade_attempts == 3); // the writer stopped at the first refusal
    // The success row says how many grants went, so the shortfall is visible.
    const auto delete_rows = h.rows_of(kDelete);
    REQUIRE(delete_rows.size() == 2);
    CHECK(delete_rows[1].detail == "members=0 descendants=0 roles_removed=5 name=midstream");
    // What has no row is in the log: the group, the counts and the unrecorded grants.
    const auto log = cap.text();
    CHECK(log.find(gid) != std::string::npos);
    CHECK(log.find("5 role grant(s)") != std::string::npos);
    CHECK(log.find("2 audit row(s) written") != std::string::npos);
    CHECK(log.find("3 grant(s) not recorded") != std::string::npos);
    CHECK(log.find(gid + ":u3:Viewer") != std::string::npos);
    CHECK(log.find(gid + ":u5:Viewer") != std::string::npos);
    CHECK(log.find(gid + ":u1:Viewer") == std::string::npos); // recorded, so not repeated
}

TEST_CASE("DELETE /management-groups/{id}: past the row cap the success row still says how many "
          "grants went and the log says what has no row",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "capped");
    const std::size_t total = kMgmtGroupDeleteGrantRowCap + 3;
    for (std::size_t i = 0; i < total; ++i) {
        char who[16];
        std::snprintf(who, sizeof who, "user%04zu", i);
        grant(h, gid, who, "Viewer");
    }

    yuzu::test::LogCapture cap(spdlog::level::warn); // the cap alone is a WARN: counts only
    auto res = h.delete_group(gid);
    cap.stop();
    REQUIRE(res);
    CHECK(res->status == 200);
    const auto delete_rows = h.rows_of(kDelete);
    REQUIRE(delete_rows.size() == 2);
    CHECK(delete_rows[1].detail == "members=0 descendants=0 roles_removed=503 name=capped");
    CHECK(cap.text().find("first ") == std::string::npos); // no identities named, no "first 0"
    CHECK(cap.text().find("503 role grant(s)") != std::string::npos);
    CHECK(cap.text().find("3 grant(s) not recorded") != std::string::npos);
    CHECK(cap.text().find("past the row cap") != std::string::npos);
}

TEST_CASE("DELETE and PUT /management-groups/{id}: a group name with NEL, LS or PS is folded in "
          "every row that carries it",
          "[pg][rest][mgmt_group][mgmt-audit-first][security]") {
    AuditFirstHarness h;
    // NEL (U+0085), LINE SEPARATOR (U+2028), PARAGRAPH SEPARATOR (U+2029): line breaks to a
    // splitlines() reader that mgmt_group_name_ok lets through.
    const std::string nel = "a\xC2\x85" "b\xE2\x80\xA8" "c\xE2\x80\xA9" "d";
    const std::string folded = "a_b_c_d";
    const std::string put_gid = make_group(h, nel);
    const std::string del_gid = make_group(h, nel + "2");

    auto put = h.update_group(put_gid, R"({"description":"x"})");
    REQUIRE(put);
    CHECK(put->status == 200);
    const auto urows = h.rows_of(kUpdate);
    REQUIRE(urows.size() == 2);
    CHECK(urows[0].detail == folded);
    CHECK(urows[1].detail == "description=changed name=" + folded);

    auto del = h.delete_group(del_gid);
    REQUIRE(del);
    CHECK(del->status == 200);
    const auto drows = h.rows_of(kDelete);
    REQUIRE(drows.size() == 2);
    CHECK(drows[0].detail == "members=0 descendants=0 name=" + folded + "2");
    for (const auto& r : h.audits)
        CHECK(r.detail.find("\xC2\x85") == std::string::npos);
}

TEST_CASE("PUT /management-groups/{id}: the outcome row records what changed, old to new, and the "
          "attempted row stays the name",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string parent = make_group(h, "chg-parent");
    const std::string gid = make_group(h, "chg-group");

    auto res = h.update_group(
        gid, R"({"parent_id":")" + parent +
                 R"(","membership_type":"dynamic","scope_expression":"tag:env == prod",)"
                 R"("description":"new text"})");
    REQUIRE(res);
    CHECK(res->status == 200);
    const auto rows = h.rows_of(kUpdate);
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].detail == "chg-group");
    CHECK(rows[1].detail == "parent_id=(empty)->" + parent +
                                " membership_type=static->dynamic"
                                " scope_expression=(empty)->tag:env____prod"
                                " description=changed name=chg-group");
    CHECK(rows[1].bound);
    CHECK(rows[1].principal == "tester");

    // A second update changes the scope back: the OLD value is in the row.
    h.audits.clear();
    auto again = h.update_group(gid, R"({"scope_expression":""})");
    REQUIRE(again);
    const auto rows2 = h.rows_of(kUpdate);
    REQUIRE(rows2.size() == 2);
    CHECK(rows2[1].detail == "scope_expression=tag:env____prod->(empty) name=chg-group");
}

TEST_CASE("PUT /management-groups/{id}: a long old or new value is cut at 96 bytes on a character "
          "boundary and marked, and the whole detail stays bounded",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "chg-long");
    // 95 'a' then a two-byte character straddling the cap, then more.
    const std::string expr = std::string(95, 'a') + "\xC3\xA9" + std::string(40, 'b');
    auto res = h.update_group(gid, nlohmann::json{{"scope_expression", expr}}.dump());
    REQUIRE(res);
    CHECK(res->status == 200);
    const auto rows = h.rows_of(kUpdate);
    REQUIRE(rows.size() == 2);
    CHECK(rows[1].detail == "scope_expression=(empty)->" + std::string(95, 'a') + "~ name=chg-long");
    CHECK(rows[1].detail.size() < 400);
}

TEST_CASE("PUT /management-groups/{id}: a lost failure row still answers the refusal and marks the "
          "response; a 401 on the first resolution stops at one resolution",
          "[pg][rest][mgmt_group][mgmt-audit-first]") {
    AuditFirstHarness h;
    h.mgmt_bundle->create_group([] {
        ManagementGroup g;
        g.name = "lost-failure-taken";
        g.membership_type = "static";
        return g;
    }());
    const std::string gid = make_group(h, "lost-failure");
    h.fail_audit.insert(std::string(kUpdate) + "|failure");

    auto res = h.update_group(gid, R"({"name":"lost-failure-taken"})");
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(res->has_header("Sec-Audit-Failed"));
    CHECK(stored_group(h, gid).name == "lost-failure");

    AuditFirstHarness h2;
    const std::string gid2 = make_group(h2, "no-session");
    h2.no_session_on_first_auth_call = true;
    auto res2 = h2.update_group(gid2, R"({"description":"x"})");
    REQUIRE(res2);
    CHECK(res2->status == 401);
    CHECK(h2.auth_calls == 1);
    CHECK(h2.rows_of(kUpdate).empty());
}

// ── wrong-typed body on group create and add-member (SG-5, commit 3) ─────────────────────────────
//
// Before this change a non-object body or a wrong-typed string field threw out of the handler
// (`nlohmann::json::value` throws on a type mismatch) after the permission gate. The routes now
// answer 400 before any accessor, with no audit row and nothing written. TestRouteSink calls the
// handler directly and does NOT catch an exception, so a red run shows as an uncaught exception
// here, not as an HTTP status: the 400 and the zero-row assertions are what pin the fix.

TEST_CASE("POST /management-groups: a wrong-typed body is a 400, no audit row, nothing created",
          "[pg][rest][mgmt_group][mgmt-audit-first][sg5]") {
    AuditFirstHarness h;

    const std::vector<std::string> bodies = {
        R"([])",                                            // an array is not an object
        R"("name")",                                        // nor is a string
        R"(5)",                                             // nor a number
        R"(null)",                                          // nor null
        R"({"name":5})",                                    // numeric name
        R"({"name":null})",                                 // null name
        R"({"name":"wt","description":7})",                 // numeric description
        R"({"name":"wt","parent_id":null})",                // null parent_id
        R"({"name":"wt","membership_type":true})",          // boolean membership_type
        R"({"name":"wt","scope_expression":["x"]})",        // array scope_expression
        R"({"name":"wt","scope_expression":{"a":1}})",      // object scope_expression
    };
    for (const auto& body : bodies) {
        INFO("body: " << body);
        auto res = h.create(body);
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(res->body.find("the body must be a JSON object whose name, description, parent_id, "
                             "membership_type and scope_expression are strings") !=
              std::string::npos);
        CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
    }
    CHECK_FALSE(h.group_exists("wt"));
    CHECK(h.audits.empty()); // no row of any verb or result
}

TEST_CASE("POST /management-groups: a caller without ManagementGroup:Write sees 403 for a "
          "wrong-typed body (the gate runs first)",
          "[pg][rest][mgmt_group][mgmt-audit-first][sg5]") {
    AuditFirstHarness h;
    h.perm_override = [](const std::string& type, const std::string& op) {
        return !(type == "ManagementGroup" && op == "Write");
    };
    for (const char* body : {R"([])", R"({"name":5})", R"(null)"}) {
        INFO("body: " << body);
        auto res = h.create(body);
        REQUIRE(res);
        CHECK(res->status == 403);
    }
    CHECK(h.audits.empty());
}

TEST_CASE("POST /management-groups: a well-formed body still creates (the shape check does not "
          "refuse a good one)",
          "[pg][rest][mgmt_group][mgmt-audit-first][sg5]") {
    AuditFirstHarness h;
    auto res = h.create(R"({"name":"shape-ok","description":"d","membership_type":"static"})");
    REQUIRE(res);
    CHECK(res->status == 201);
    CHECK(h.group_exists("shape-ok"));
}

TEST_CASE("POST /management-groups/{id}/members: a wrong-typed agent_id is a 400, no audit row, "
          "nothing added",
          "[pg][rest][mgmt_group][mgmt-audit-first][sg5]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "add-wrong-type");

    for (const char* body : {R"({"agent_id":5})", R"({"agent_id":null})", R"({"agent_id":true})",
                             R"({"agent_id":["a"]})", R"({"agent_id":{"a":1}})"}) {
        INFO("body: " << body);
        auto res = h.add_member(gid, body);
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(res->body.find("the body must be a JSON object whose agent_id is a string") !=
              std::string::npos);
        CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
    }
    // A non-object body keeps its existing text and status.
    for (const char* body : {R"([])", R"("a")", R"(null)"}) {
        INFO("body: " << body);
        auto res = h.add_member(gid, body);
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(res->body.find("invalid JSON: body must be a JSON object") != std::string::npos);
    }
    CHECK(h.member_count(gid) == 0);
    CHECK(h.rows_of(kAdd).empty());
    CHECK(h.audits.empty());
}

TEST_CASE("POST /management-groups/{id}/members: a caller without ManagementGroup:Write sees 403 "
          "for a wrong-typed agent_id (the gate runs first)",
          "[pg][rest][mgmt_group][mgmt-audit-first][sg5]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "add-wrong-type-403");
    h.perm_override = [](const std::string& type, const std::string& op) {
        return !(type == "ManagementGroup" && op == "Write");
    };
    auto res = h.add_member(gid, R"({"agent_id":5})");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.audits.empty());
}

// ── membership_type closed set and description / scope_expression bounds (SG-5, commit 6) ────────

TEST_CASE("POST /management-groups: membership_type is held to static or dynamic, description to "
          "1024 bytes and scope_expression to 4096, with no audit row",
          "[pg][rest][mgmt_group][mgmt-audit-first][sg5]") {
    AuditFirstHarness h;

    const auto create_with = [&](const nlohmann::json& extra) {
        nlohmann::json body = {{"name", "bounds"}};
        body.update(extra);
        return h.create(body.dump());
    };

    SECTION("membership_type outside the set (and the empty string) is a 400") {
        for (const char* bad : {"manual", "Static", "DYNAMIC", "", " static"}) {
            INFO("membership_type=" << bad);
            auto res = create_with({{"membership_type", bad}});
            REQUIRE(res);
            CHECK(res->status == 400);
            CHECK(res->body.find("membership_type must be 'static' or 'dynamic'") !=
                  std::string::npos);
        }
    }
    SECTION("an absent membership_type still creates a static group; static and dynamic are accepted") {
        auto absent = h.create(R"({"name":"absent-mt"})");
        REQUIRE(absent);
        CHECK(absent->status == 201);
        auto st = h.create(R"({"name":"static-mt","membership_type":"static"})");
        REQUIRE(st);
        CHECK(st->status == 201);
        auto dyn = h.create(R"({"name":"dynamic-mt","membership_type":"dynamic"})");
        REQUIRE(dyn);
        CHECK(dyn->status == 201);
        h.audits.clear();
    }
    SECTION("description at 1024 bytes is accepted, at 1025 is a 400; multibyte counts bytes") {
        auto ok = create_with({{"name", "d1024"}, {"description", std::string(1024, 'd')}});
        REQUIRE(ok);
        CHECK(ok->status == 201);
        h.audits.clear();
        auto bad = create_with({{"name", "d1025"}, {"description", std::string(1025, 'd')}});
        REQUIRE(bad);
        CHECK(bad->status == 400);
        CHECK(bad->body.find("description must be at most 1024 bytes") != std::string::npos);
        // 513 two-byte characters = 1026 bytes: over the bound although only 513 characters.
        std::string two_byte;
        for (int i = 0; i < 513; ++i)
            two_byte += "\xC3\xA9"; // U+00E9
        auto mb = create_with({{"name", "dmb"}, {"description", two_byte}});
        REQUIRE(mb);
        CHECK(mb->status == 400);
        CHECK_FALSE(h.group_exists("d1025"));
        CHECK_FALSE(h.group_exists("dmb"));
    }
    SECTION("scope_expression at 4096 bytes is accepted, at 4097 is a 400") {
        auto bad = create_with({{"name", "s4097"}, {"scope_expression", std::string(4097, 's')}});
        REQUIRE(bad);
        CHECK(bad->status == 400);
        CHECK(bad->body.find("scope_expression must be at most 4096 bytes") != std::string::npos);
        CHECK_FALSE(h.group_exists("s4097"));
    }
    // A refusal wrote no row. (The success sections cleared theirs: success rows are expected.)
    for (const auto& a : h.audits)
        CHECK(a.result != "denied");
}

TEST_CASE("PUT /management-groups/{id}: a PRESENT membership_type, description or scope_expression "
          "is held to the same rules; an omitted field keeps a stored legacy value",
          "[pg][rest][mgmt_group][mgmt-audit-first][sg5]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "put-bounds");

    SECTION("membership_type outside the set is a 400 and the group is unchanged") {
        auto res = h.update_group(gid, R"({"membership_type":"manual"})");
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(res->body.find("membership_type must be 'static' or 'dynamic'") != std::string::npos);
        CHECK(h.mgmt_bundle->get_group(gid)->membership_type == "static");
    }
    SECTION("over-long description and scope_expression are a 400") {
        auto d = h.update_group(gid, nlohmann::json{{"description", std::string(1025, 'd')}}.dump());
        REQUIRE(d);
        CHECK(d->status == 400);
        auto s = h.update_group(gid, nlohmann::json{{"scope_expression", std::string(4097, 's')}}.dump());
        REQUIRE(s);
        CHECK(s->status == 400);
    }
    SECTION("a stored legacy value stays editable: a PUT that omits the field succeeds") {
        // A group written before the rule (directly through the store) holding an
        // out-of-set membership type and an over-long description.
        ManagementGroup legacy;
        legacy.name = "legacy-values";
        legacy.membership_type = "manual";
        legacy.description = std::string(2000, 'x');
        legacy.created_by = "tester";
        auto lid = h.mgmt_bundle->create_group(legacy);
        REQUIRE(lid.has_value());
        auto res = h.update_group(*lid, R"({"name":"legacy-renamed"})");
        REQUIRE(res);
        CHECK(res->status == 200);
        auto after = h.mgmt_bundle->get_group(*lid);
        REQUIRE(after.has_value());
        CHECK(after->membership_type == "manual");
        CHECK(after->description.size() == 2000);
    }
    SECTION("a stored legacy value sent back unchanged is accepted, a different bad one is not") {
        ManagementGroup legacy;
        legacy.name = "legacy-echo";
        legacy.membership_type = "manual";
        legacy.description = std::string(2000, 'x');
        legacy.created_by = "tester";
        auto lid = h.mgmt_bundle->create_group(legacy);
        REQUIRE(lid.has_value());
        auto same = h.update_group(
            *lid, nlohmann::json{{"membership_type", "manual"},
                                 {"description", std::string(2000, 'x')},
                                 {"name", "legacy-echo-renamed"}}
                      .dump());
        REQUIRE(same);
        CHECK(same->status == 200);
        auto changed = h.update_group(
            *lid, nlohmann::json{{"description", std::string(2001, 'x')}}.dump());
        REQUIRE(changed);
        CHECK(changed->status == 400);
        auto other_type = h.update_group(*lid, R"({"membership_type":"other"})");
        REQUIRE(other_type);
        CHECK(other_type->status == 400);
    }
    SECTION("a caller without ManagementGroup:Write sees 403 (the gate runs first)") {
        h.perm_override = [](const std::string& type, const std::string& op) {
            return !(type == "ManagementGroup" && op == "Write");
        };
        auto res = h.update_group(gid, R"({"membership_type":"manual"})");
        REQUIRE(res);
        CHECK(res->status == 403);
    }
}

// ── PUT /management-groups/{id}: a wrong-typed or non-object body (B-qe-2) ─────────────────
//
// The create route has a route-level case for these shapes; the update route's own shape check
// (the same helper, a different handler) had none. Every body below is valid JSON, so none is the
// "invalid JSON" refusal: each lands on the fixed shape text. The group exists, so the 404 cannot
// answer first. A refusal writes no audit row of any verb or result (the same claim the create
// case makes: the check runs before any row) and changes nothing.

TEST_CASE("PUT /management-groups/{id}: a non-object or wrong-typed body is a 400 with the fixed "
          "shape text, no audit row, and the stored group unchanged",
          "[pg][rest][mgmt_group][mgmt-audit-first][sg5]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "put-wrong-shape");
    const ManagementGroup before = stored_group(h, gid);

    const std::vector<std::string> bodies = {
        R"([])",                                   // an array is not an object
        R"("x")",                                  // nor is a string
        R"(null)",                                 // nor null
        R"(5)",                                    // nor a number
        R"({"name":5})",                           // numeric name
        R"({"membership_type":null})",             // null membership_type: present, not a string
        R"({"description":["x"]})",                // array description
        R"({"name":"renamed","parent_id":7})",     // one good field does not excuse a bad one
    };
    for (const auto& body : bodies) {
        INFO("body: " << body);
        auto res = h.update_group(gid, body);
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(res->body.find(std::string(kMgmtGroupWriteBodyShapeText)) != std::string::npos);
        CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
    }

    const ManagementGroup after = stored_group(h, gid);
    CHECK(after.name == before.name);
    CHECK(after.description == before.description);
    CHECK(after.parent_id == before.parent_id);
    CHECK(after.membership_type == before.membership_type);
    CHECK(after.scope_expression == before.scope_expression);
    CHECK(after.updated_at == before.updated_at);
    CHECK(h.rows_of(kUpdate).empty());
    CHECK(h.audits.empty()); // no row of any verb or result, denied included

    // An accepted twin of the first and the last body: the same field with a string value passes
    // the shape check and updates the group.
    auto ok = h.update_group(gid, R"({"name":"put-wrong-shape-ok","description":"d"})");
    REQUIRE(ok);
    CHECK(ok->status == 200);
    CHECK(stored_group(h, gid).name == "put-wrong-shape-ok");
}

TEST_CASE("PUT /management-groups/{id}: a caller without ManagementGroup:Write sees 403 for a "
          "non-object body (the gate runs before the shape check)",
          "[pg][rest][mgmt_group][mgmt-audit-first][sg5]") {
    AuditFirstHarness h;
    const std::string gid = make_group(h, "put-wrong-shape-gate");
    h.perm_override = [](const std::string& type, const std::string& op) {
        return !(type == "ManagementGroup" && op == "Write");
    };
    for (const char* body : {R"([])", R"(null)", R"({"name":5})"}) {
        INFO("body: " << body);
        auto res = h.update_group(gid, body);
        REQUIRE(res);
        CHECK(res->status == 403);
    }
    CHECK(h.audits.empty());
}

// -- #7274: a confirmed group delete reaps the group's collection settings and history ------------

namespace {

// One statement on its own connection against the harness database.
void exec_on(AuditFirstHarness& h, const std::string& sql) {
    yuzu::server::pg::PgConn conn{PQconnectdb(h.mgmt_bundle.dsn().c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    yuzu::server::pg::PgResult r{PQexec(conn.get(), sql.c_str())};
    INFO(sql << " -> " << PQerrorMessage(conn.get()));
    REQUIRE((r.status() == PGRES_COMMAND_OK || r.status() == PGRES_TUPLES_OK));
}

std::string scalar_on(AuditFirstHarness& h, const std::string& sql) {
    yuzu::server::pg::PgConn conn{PQconnectdb(h.mgmt_bundle.dsn().c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    yuzu::server::pg::PgResult r{PQexec(conn.get(), sql.c_str())};
    REQUIRE(r.status() == PGRES_TUPLES_OK);
    REQUIRE(PQntuples(r.get()) == 1);
    return PQgetvalue(r.get(), 0, 0);
}

void seed_settings(AuditFirstHarness& h, const std::string& gid) {
    exec_on(h, "INSERT INTO software_collection_settings_store.settings (group_id, interval_s, "
               "plugins_json, version, updated_at) VALUES ('" + gid +
                   "', 86400, '{}', repeat('a', 64), 1)");
    exec_on(h, "INSERT INTO software_collection_settings_store.settings_history (group_id, "
               "after_json, actor, at) VALUES ('" + gid + "', '{}', 'someone', 1)");
}

std::string settings_rows_of(AuditFirstHarness& h, const std::string& gid) {
    return scalar_on(h, "SELECT (SELECT count(*) FROM software_collection_settings_store.settings "
                        "WHERE group_id = '" + gid + "') || '/' || (SELECT count(*) FROM "
                        "software_collection_settings_store.settings_history WHERE group_id = '" +
                            gid + "')");
}

void make_root_group(AuditFirstHarness& h) {
    ManagementGroup g;
    g.id = ManagementGroupStore::kRootGroupId;
    g.name = "All Devices";
    g.membership_type = "dynamic";
    g.scope_expression = "*";
    g.created_by = "system";
    REQUIRE(h.mgmt_bundle->create_group(g).has_value());
}

} // namespace

TEST_CASE("DELETE /management-groups/{id}: the group's collection settings and history are reaped "
          "after the audit rows, and a group that is not deleted keeps its own (#7274)",
          "[pg][rest][mgmt_group][mgmt-audit-first][7274]") {
    AuditFirstHarness h{/*with_auth_db=*/false, /*with_orphan_owner=*/true};
    make_root_group(h);
    const std::string parent = make_group(h, "reap parent");
    const std::string child = make_group(h, "reap-child", parent);
    const std::string keeper = make_group(h, "reap-keeper");
    for (const auto& g : {parent, child, keeper})
        seed_settings(h, g);

    auto res = h.delete_group(parent);
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
    CHECK(settings_rows_of(h, parent) == "0/0");
    CHECK(settings_rows_of(h, child) == "0/0");
    CHECK(settings_rows_of(h, keeper) == "1/1");
    // The audit rows are exactly the ones a delete writes without the owner: attempted, success.
    const auto rows = h.rows_of(kDelete);
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].result == "attempted");
    CHECK(rows[1].result == "success");
}

TEST_CASE("DELETE /management-groups/{id}: an owner pass that fails leaves the 200 and the audit "
          "rows as they are (#7274)",
          "[pg][rest][mgmt_group][mgmt-audit-first][7274]") {
    AuditFirstHarness h{/*with_auth_db=*/false, /*with_orphan_owner=*/true};
    make_root_group(h);
    const std::string gid = make_group(h, "reap-fails");
    seed_settings(h, gid);
    exec_on(h, "ALTER TABLE software_collection_settings_store.settings RENAME TO settings_gone");

    auto res = h.delete_group(gid);
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
    CHECK(nlohmann::json::parse(res->body).at("data") == nlohmann::json{{"deleted", true}});
    CHECK_FALSE(h.group_id_exists(gid));
    const auto rows = h.rows_of(kDelete);
    REQUIRE(rows.size() == 2);
    CHECK(rows[1].result == "success");
    CHECK(h.metrics
              .counter("yuzu_server_collection_settings_orphan_sweep_total",
                       {{"trigger", "group_delete"}, {"result", "failed"}})
              .value() == 1.0);
}

TEST_CASE("DELETE /management-groups/{id}: a delete that did not happen reaps nothing beyond the "
          "one group it named (#7274)",
          "[pg][rest][mgmt_group][mgmt-audit-first][7274]") {
    AuditFirstHarness h{/*with_auth_db=*/false, /*with_orphan_owner=*/true};
    make_root_group(h);
    seed_settings(h, "dead00000001"); // an orphan that a GENERAL pass would reap

    auto res = h.delete_group("ffffffffffff"); // no such group: 404
    REQUIRE(res);
    CHECK(res->status == 404);
    CHECK(settings_rows_of(h, "dead00000001") == "1/1"); // never the general pass
    CHECK(h.metrics
              .counter("yuzu_server_collection_settings_orphan_sweep_total",
                       {{"trigger", "group_delete"}, {"result", "ok"}})
              .value() == 0.0);
}

TEST_CASE("DELETE /management-groups/{id}: a retried delete (404, the group already gone) reaps "
          "that one group's settings and history and changes nothing else (#7274)",
          "[pg][rest][mgmt_group][mgmt-audit-first][7274]") {
    AuditFirstHarness h{/*with_auth_db=*/false, /*with_orphan_owner=*/true};
    make_root_group(h);
    const std::string gone = "dead00000002";
    seed_settings(h, gone);
    seed_settings(h, "dead00000003"); // another group's orphan: not this request's business
    const std::string live = make_group(h, "retry-live");
    seed_settings(h, live);

    SECTION("pre-read 404: the reply is the plain 404, no audit row, the named group is reaped") {
        auto res = h.delete_group(gone);
        REQUIRE(res);
        CHECK(res->status == 404);
        CHECK(res->body.find("group not found") != std::string::npos);
        CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
        CHECK(h.rows_of(kDelete).empty()); // the first 404 sits before the audit-first row
        CHECK(settings_rows_of(h, gone) == "0/0");
        CHECK(settings_rows_of(h, "dead00000003") == "1/1");
        CHECK(settings_rows_of(h, live) == "1/1");
        CHECK(h.metrics
                  .counter("yuzu_server_collection_settings_orphan_sweep_total",
                           {{"trigger", "delete_retry"}, {"result", "ok"}})
                  .value() == 1.0);
    }
    SECTION("race 404: the group vanishes after the attempted row; the failure row and the 404 "
            "stand and the group's rows are reaped") {
        const std::string raced = make_group(h, "retry-raced");
        seed_settings(h, raced);
        h.after_attempted_hook = [&h, raced] {
            CHECK(h.mgmt_bundle->delete_group(raced).has_value());
        };
        auto res = h.delete_group(raced);
        REQUIRE(res);
        CHECK(res->status == 404);
        const auto rows = h.rows_of(kDelete);
        REQUIRE(rows.size() == 2);
        CHECK(rows[0].result == "attempted");
        CHECK(rows[1].result == "failure");
        CHECK(rows[1].detail == "group_not_found members=0 descendants=0 name=retry-raced");
        CHECK(settings_rows_of(h, raced) == "0/0");
        CHECK(settings_rows_of(h, "dead00000003") == "1/1");
        CHECK(h.metrics
                  .counter("yuzu_server_collection_settings_orphan_sweep_total",
                           {{"trigger", "delete_retry"}, {"result", "ok"}})
                  .value() == 1.0);
    }
    SECTION("a failing reap leaves the 404 and the audit rows as they are") {
        exec_on(h, "ALTER TABLE software_collection_settings_store.settings RENAME TO "
                   "settings_gone");
        auto res = h.delete_group(gone);
        REQUIRE(res);
        CHECK(res->status == 404);
        CHECK(res->body.find("group not found") != std::string::npos);
        CHECK(h.rows_of(kDelete).empty());
        CHECK(h.metrics
                  .counter("yuzu_server_collection_settings_orphan_sweep_total",
                           {{"trigger", "delete_retry"}, {"result", "failed"}})
                  .value() == 1.0);
    }
}

TEST_CASE("DELETE /management-groups/{id}: an unconfirmed delete answers outcome_unknown as before "
          "and runs the single-group reap, which takes the rows only if the group is gone (#7274)",
          "[pg][rest][mgmt_group][mgmt-audit-first][7274]") {
    AuditFirstHarness h{/*with_auth_db=*/false, /*with_orphan_owner=*/true};
    make_root_group(h);
    const std::string gid = make_group(h, "unknown-reap");
    seed_settings(h, gid);
    seed_settings(h, "dead00000003");

    bool group_gone = false;
    SECTION("the group did commit (the acknowledgement was lost): its rows are reaped") {
        h.mgmt_bundle->set_commit_fault_for_test(
            ManagementGroupStore::CommitFaultForTest::kReportUnconfirmedAfterCommit, {},
            ManagementGroupStore::XactStatusFaultForTest::kSkip);
        group_gone = true;
    }
    SECTION("the group is still there (the delete rolled back): its rows are kept") {
        h.mgmt_bundle->set_commit_fault_for_test(
            ManagementGroupStore::CommitFaultForTest::kRollBackAfterDelete, {},
            ManagementGroupStore::XactStatusFaultForTest::kSkip);
    }

    auto res = h.delete_group(gid);
    REQUIRE(res);
    CHECK(res->status == 503);
    const auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["reason"] == "outcome_unknown");
    const auto rows = h.rows_of(kDelete);
    REQUIRE(rows.size() == 2);
    CHECK(rows[1].result == "failure");
    CHECK(rows[1].detail == "outcome_unknown members=0 descendants=0 name=unknown-reap");
    CHECK(settings_rows_of(h, gid) == (group_gone ? "0/0" : "1/1"));
    CHECK(settings_rows_of(h, "dead00000003") == "1/1"); // one group, never the general pass
    CHECK(h.metrics
              .counter("yuzu_server_collection_settings_orphan_sweep_total",
                       {{"trigger", "delete_retry"}, {"result", "ok"}})
              .value() == 1.0);
}
