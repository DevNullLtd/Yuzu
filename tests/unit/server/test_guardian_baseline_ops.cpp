/**
 * test_guardian_baseline_ops.cpp - the shared Guardian Baseline write operations
 * (server/core/src/guardian_baseline_ops.{hpp,cpp}).
 *
 * Two groups:
 *   - [parse]: parse_baseline_write, pure, no Postgres. Its bounds and strictness.
 *   - [pg]: create / update / deploy / delete against real Baseline and Guard stores, one case or
 *     more per BaselineOpStatus, plus the order of the hooks (actor_fn, attempt_fn,
 *     resolve_members) against the reads and the first write.
 *
 * The dashboard fragment's own behaviour is pinned by the [characterization] cases in
 * test_guardian_routes.cpp; this file tests the operations directly.
 */

#include "baseline_commit_fault.hpp"
#include "baseline_store.hpp"
#include "guardian_baseline_ops.hpp"
#include "guaranteed_state_store.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "sha256_hex.hpp"
#include "store_errors.hpp"
#include "../test_helpers.hpp"

#include <catch2/catch_test_macros.hpp>

#include <libpq-fe.h>

#include <nlohmann/json.hpp>

#include <cstdint>
#include <iterator>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

using namespace yuzu::server;
using namespace yuzu::server::guardian;
using nlohmann::json;
using Status = BaselineOpStatus;

namespace {

yuzu::test::PgTestTemplate guardianstate_tpl{
    "guardianstate", [](const std::string& dsn) {
        yuzu::server::pg::PgPool pool{{.conninfo = dsn, .size = 1}};
        GuaranteedStateStore store{pool};
        if (!store.is_open())
            throw std::runtime_error("guardianstate template: store failed to migrate");
    }};

yuzu::test::PgTestTemplate baselinestore_tpl{
    "baselinestore", [](const std::string& dsn) {
        yuzu::server::pg::PgPool pool{{.conninfo = dsn, .size = 1}};
        BaselineStore store{pool};
        if (!store.is_open())
            throw std::runtime_error("baselinestore template: store failed to migrate");
    }};

GuaranteedStateRuleRow make_rule(std::string rule_id, std::string name) {
    GuaranteedStateRuleRow r;
    r.rule_id = std::move(rule_id);
    r.name = std::move(name);
    r.yaml_source = "apiVersion: yuzu.io/v1alpha1\nkind: GuaranteedStateRule\n";
    r.version = 1;
    r.enabled = true;
    r.enforcement_mode = "enforce";
    r.severity = "high";
    r.os_target = "windows";
    r.created_at = "2026-06-05T12:00:00Z";
    r.updated_at = "2026-06-05T12:00:00Z";
    r.created_by = "alice";
    r.updated_by = "alice";
    return r;
}

struct OpsHarness {
    std::optional<yuzu::test::PostgresTestDb> gs_db;
    std::optional<yuzu::server::pg::PgPool> gs_pool;
    std::optional<yuzu::test::PostgresTestDb> bl_db;
    std::optional<yuzu::server::pg::PgPool> bl_pool;
    std::unique_ptr<GuaranteedStateStore> guards;
    std::unique_ptr<BaselineStore> baselines;

    int mutations{0};
    std::vector<std::string> events; // hook calls, in order
    std::vector<std::pair<std::string, bool>> pushes;
    int push_result{3};
    std::optional<std::string> actor{"alice"};
    bool attempt_ok{true};

    OpsHarness() {
        if (yuzu::test::pg_admin_dsn_env() == nullptr)
            SKIP("YUZU_TEST_POSTGRES_DSN not set - Postgres test skipped");
        gs_db.emplace(guardianstate_tpl);
        REQUIRE(gs_db->available());
        gs_pool.emplace(yuzu::server::pg::PgPool::Options{.conninfo = gs_db->dsn(), .size = 4});
        REQUIRE(gs_pool->valid());
        guards = std::make_unique<GuaranteedStateStore>(*gs_pool);
        REQUIRE(guards->is_open());
        bl_db.emplace(baselinestore_tpl);
        REQUIRE(bl_db->available());
        bl_pool.emplace(yuzu::server::pg::PgPool::Options{.conninfo = bl_db->dsn(), .size = 4});
        REQUIRE(bl_pool->valid());
        baselines = std::make_unique<BaselineStore>(*bl_pool);
        REQUIRE(baselines->is_open());
        baselines->set_on_baseline_mutation([this] { ++mutations; });
    }

    BaselineOpsDeps deps() {
        BaselineOpsDeps d;
        d.baselines = baselines.get();
        d.guards = guards.get();
        d.push_fn = [this](const std::string& scope, bool full_sync) {
            events.push_back("push");
            pushes.emplace_back(scope, full_sync);
            return push_result;
        };
        d.actor_fn = [this]() -> std::optional<std::string> {
            events.push_back("actor");
            return actor;
        };
        d.attempt_fn = [this] {
            events.push_back("attempt");
            return attempt_ok;
        };
        return d;
    }

    void seed_guard(const std::string& id) {
        REQUIRE(guards->create_rule(make_rule(id, "Guard " + id)));
    }

    // A Guard an agent can arm: a recognised spark and assertion that fit together. `mode` is its
    // enforcement mode ("enforce" or "audit"); a disabled Guard is one no push sends.
    void seed_armable_guard(const std::string& id, const std::string& mode = "enforce",
                            bool enabled = true) {
        auto rule = make_rule(id, "Guard " + id);
        rule.enforcement_mode = mode;
        rule.enabled = enabled;
        rule.spec_json =
            R"({"spark":{"type":"registry-change","params":{"hive":"HKLM"}},)"
            R"("assertion":{"type":"registry-value-equals","params":{"value_name":"Start",)"
            R"("expected":"4"}},"remediation":{"type":"alert-only"}})";
        REQUIRE(guards->create_rule(rule));
    }

    std::string seed_baseline(const std::string& name,
                              const std::vector<std::string>& members = {}) {
        Baseline b;
        b.name = name;
        b.description = "seed";
        b.created_by = "seeder";
        b.updated_by = "seeder";
        auto id = baselines->create_baseline(b);
        REQUIRE(id.has_value());
        if (!members.empty())
            REQUIRE(baselines->set_members(*id, members).has_value());
        mutations = 0;
        return *id;
    }

    void bl_exec(const std::string& sql) {
        yuzu::server::pg::PgConn conn{PQconnectdb(bl_db->dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult r{PQexec(conn.get(), sql.c_str())};
        REQUIRE(r.ok());
    }

    void gs_exec(const std::string& sql) {
        yuzu::server::pg::PgConn conn{PQconnectdb(gs_db->dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult r{PQexec(conn.get(), sql.c_str())};
        REQUIRE(r.ok());
    }

    void refuse_baseline_writes(const std::string& event) {
        bl_exec(
            "CREATE FUNCTION baseline_store.yuzu_test_refuse() RETURNS trigger LANGUAGE plpgsql "
            "AS $$ BEGIN RAISE EXCEPTION 'yuzu_test_refused'; END $$");
        bl_exec("CREATE TRIGGER yuzu_test_refuse_trg BEFORE " + event +
                " ON baseline_store.baselines FOR EACH ROW EXECUTE FUNCTION "
                "baseline_store.yuzu_test_refuse()");
    }

    std::uint64_t generation() {
        auto g = guards->current_policy_generation();
        REQUIRE(g.has_value());
        return *g;
    }
};

BaselineWriteInput named(std::string n) {
    BaselineWriteInput in;
    in.name = std::move(n);
    return in;
}

// The acknowledgement a deploy of a Baseline that arms nothing, and the delete of a deployed
// Baseline, need.
BaselineLifecycleInput acked() {
    BaselineLifecycleInput in;
    in.acknowledge_empty_rule_set = true;
    return in;
}

// The member-state digest a deploy of this Baseline would read now.
std::string mixed_digest_of(OpsHarness& h, const std::string& id) {
    auto p = probe_baseline_deploy(h.deps(), id);
    REQUIRE(p.has_value());
    return p->member_state_sha256;
}

} // namespace

// ── parse_baseline_write (no Postgres) ──────────────────────────────────────────────────────────

TEST_CASE("parse_baseline_write accepts a full create body", "[guardian_baseline_ops][parse]") {
    auto r = parse_baseline_write(
        json{{"name", "Core"}, {"description", "d"}, {"member_rule_ids", {"a.b", "c_d-1"}}},
        BaselineWriteMode::Create);
    REQUIRE(r.has_value());
    CHECK(*r->name == "Core");
    CHECK(*r->description == "d");
    CHECK(*r->member_rule_ids == std::vector<std::string>{"a.b", "c_d-1"});
}

TEST_CASE("parse_baseline_write: create needs a name, update needs one of the three",
          "[guardian_baseline_ops][parse]") {
    CHECK_FALSE(parse_baseline_write(json::object(), BaselineWriteMode::Create).has_value());
    CHECK_FALSE(
        parse_baseline_write(json{{"description", "x"}}, BaselineWriteMode::Create).has_value());
    CHECK_FALSE(parse_baseline_write(json::object(), BaselineWriteMode::Update).has_value());
    CHECK(parse_baseline_write(json{{"description", ""}}, BaselineWriteMode::Update).has_value());
    CHECK(parse_baseline_write(json{{"member_rule_ids", json::array()}}, BaselineWriteMode::Update)
              .has_value());
    CHECK(parse_baseline_write(json{{"name", "n"}}, BaselineWriteMode::Update).has_value());
}

TEST_CASE("parse_baseline_write is strict about fields and types",
          "[guardian_baseline_ops][parse]") {
    auto unknown = parse_baseline_write(json{{"name", "n"}, {"lifecycle", "deployed"}},
                                        BaselineWriteMode::Create);
    REQUIRE_FALSE(unknown.has_value());
    CHECK(unknown.error() == "unknown field: lifecycle");
    CHECK_FALSE(parse_baseline_write(json::array(), BaselineWriteMode::Create).has_value());
    CHECK_FALSE(parse_baseline_write(json("x"), BaselineWriteMode::Create).has_value());
    CHECK_FALSE(parse_baseline_write(json{{"name", 5}}, BaselineWriteMode::Create).has_value());
    CHECK_FALSE(
        parse_baseline_write(json{{"name", nullptr}}, BaselineWriteMode::Create).has_value());
    CHECK_FALSE(
        parse_baseline_write(json{{"name", "n"}, {"description", 1}}, BaselineWriteMode::Create)
            .has_value());
    CHECK_FALSE(parse_baseline_write(json{{"name", "n"}, {"member_rule_ids", "a"}},
                                     BaselineWriteMode::Create)
                    .has_value());
    CHECK_FALSE(parse_baseline_write(json{{"name", "n"}, {"member_rule_ids", {1}}},
                                     BaselineWriteMode::Create)
                    .has_value());
}

TEST_CASE("parse_baseline_write echoes an unknown field name only in printable, bounded form",
          "[guardian_baseline_ops][parse]") {
    json body{{"name", "n"}};
    body[std::string("bad\nkey") + std::string(100, 'x')] = 1;
    auto r = parse_baseline_write(body, BaselineWriteMode::Create);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().find('\n') == std::string::npos);
    CHECK(r.error().size() < 100);
}

TEST_CASE("parse_baseline_write: name bounds", "[guardian_baseline_ops][parse]") {
    CHECK(parse_baseline_write(json{{"name", std::string(200, 'a')}}, BaselineWriteMode::Create)
              .has_value());
    CHECK_FALSE(
        parse_baseline_write(json{{"name", std::string(201, 'a')}}, BaselineWriteMode::Create)
            .has_value());
    CHECK_FALSE(parse_baseline_write(json{{"name", ""}}, BaselineWriteMode::Create).has_value());
    // Bytes, not characters: 101 two-byte characters is 202 bytes.
    std::string two_byte;
    for (int i = 0; i < 101; ++i)
        two_byte += "\xC3\xA9";
    CHECK_FALSE(
        parse_baseline_write(json{{"name", two_byte}}, BaselineWriteMode::Create).has_value());
    CHECK_FALSE(
        parse_baseline_write(json{{"name", "a\tb"}}, BaselineWriteMode::Create).has_value());
    CHECK_FALSE(
        parse_baseline_write(json{{"name", std::string("a\0b", 3)}}, BaselineWriteMode::Create)
            .has_value());
    CHECK(parse_baseline_write(json{{"name", "a b"}}, BaselineWriteMode::Create).has_value());
}

TEST_CASE("parse_baseline_write: a NUL byte in a description is refused",
          "[guardian_baseline_ops][parse][description]") {
    // The store rewrites a NUL as a longer escape, so a description cut at the byte bound could
    // otherwise be stored longer than the bound.
    for (const auto mode : {BaselineWriteMode::Create, BaselineWriteMode::Update}) {
        json body{{"description", std::string("a\0b", 3)}};
        if (mode == BaselineWriteMode::Create)
            body["name"] = "n";
        const auto r = parse_baseline_write(body, mode);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == "description must not contain NUL bytes");
    }
    CHECK(parse_baseline_write(json{{"name", "n"}, {"description", "a b"}},
                               BaselineWriteMode::Create)
              .has_value());
}

TEST_CASE("normalise_baseline_name: trims spaces and applies the shared name rules",
          "[guardian_baseline_ops][parse][name]") {
    const auto ok = [](std::string_view in) {
        auto r = normalise_baseline_name(in);
        REQUIRE(r.has_value());
        return *r;
    };
    const auto err = [](std::string_view in) {
        auto r = normalise_baseline_name(in);
        REQUIRE_FALSE(r.has_value());
        return r.error();
    };
    CHECK(ok("name") == "name");
    CHECK(ok("  name  ") == "name");
    CHECK(ok(" a b ") == "a b"); // interior spaces stay
    CHECK(ok(" " + std::string(200, 'a') + " ") == std::string(200, 'a'));
    CHECK(err(" " + std::string(201, 'a') + " ") == "name must be 1 to 200 bytes");
    CHECK(err("") == "name must be 1 to 200 bytes");
    CHECK(err("   ") == "name must not be blank");
    // Only the ASCII space is trimmed: a tab or a line break is a control byte.
    CHECK(err("\tname") == "name must not contain control characters");
    CHECK(err("name\n") == "name must not contain control characters");
    CHECK(err(std::string("a\0b", 3)) == "name must not contain control characters");
    CHECK(err("a\x7f"
              "b") == "name must not contain control characters");
    CHECK(err("\xFF\xFE") == "name must be valid UTF-8");
    CHECK(err("\xC3") == "name must be valid UTF-8");
    // Valid multi-byte text is accepted (non-ASCII format characters are a documented residual).
    CHECK(ok(" caf\xC3\xA9 ") == "caf\xC3\xA9");
    // It is idempotent: a trimmed name is its own normal form.
    CHECK(ok(ok("  x  ")) == "x");
}

TEST_CASE("parse_baseline_write: the parsed name is the trimmed one",
          "[guardian_baseline_ops][parse][name]") {
    auto r = parse_baseline_write(json{{"name", "  Core  "}}, BaselineWriteMode::Create);
    REQUIRE(r.has_value());
    CHECK(*r->name == "Core");
    auto u = parse_baseline_write(json{{"name", " New "}}, BaselineWriteMode::Update);
    REQUIRE(u.has_value());
    CHECK(*u->name == "New");
    auto blank = parse_baseline_write(json{{"name", "   "}}, BaselineWriteMode::Update);
    REQUIRE_FALSE(blank.has_value());
    CHECK(blank.error() == "name must not be blank");
}

TEST_CASE("parse_baseline_write: description bounds", "[guardian_baseline_ops][parse]") {
    CHECK(parse_baseline_write(json{{"name", "n"}, {"description", std::string(2048, 'd')}},
                               BaselineWriteMode::Create)
              .has_value());
    CHECK_FALSE(parse_baseline_write(json{{"name", "n"}, {"description", std::string(2049, 'd')}},
                                     BaselineWriteMode::Create)
                    .has_value());
    CHECK(parse_baseline_write(json{{"name", "n"}, {"description", ""}}, BaselineWriteMode::Create)
              .has_value());
}

TEST_CASE("parse_baseline_write: member id list bounds", "[guardian_baseline_ops][parse]") {
    json ok = json::array();
    for (int i = 0; i < 500; ++i)
        ok.push_back("r" + std::to_string(i));
    CHECK(parse_baseline_write(json{{"name", "n"}, {"member_rule_ids", ok}},
                               BaselineWriteMode::Create)
              .has_value());
    ok.push_back("one-too-many");
    CHECK_FALSE(parse_baseline_write(json{{"name", "n"}, {"member_rule_ids", ok}},
                                     BaselineWriteMode::Create)
                    .has_value());

    CHECK(parse_baseline_write(json{{"name", "n"}, {"member_rule_ids", {std::string(256, 'a')}}},
                               BaselineWriteMode::Create)
              .has_value());
    CHECK_FALSE(
        parse_baseline_write(json{{"name", "n"}, {"member_rule_ids", {std::string(257, 'a')}}},
                             BaselineWriteMode::Create)
            .has_value());
    for (const char* bad : {"", "a b", "a/b", "a;b", "a\n", "\xC3\xA9", "a,b"})
        CHECK_FALSE(parse_baseline_write(json{{"name", "n"}, {"member_rule_ids", {bad}}},
                                         BaselineWriteMode::Create)
                        .has_value());
}

TEST_CASE("baseline_op_status_name gives each status its own token",
          "[guardian_baseline_ops][parse]") {
    std::vector<std::string_view> seen;
    for (auto s :
         {Status::Ok, Status::StoreUnavailable, Status::ReadDegraded, Status::MemberReadDegraded,
          Status::NotFound, Status::Invalid, Status::Conflict, Status::StoreFailure,
          Status::ActorUnavailable, Status::AuditRefused, Status::PreconditionFailed,
          Status::OutcomeUnconfirmed, Status::PreconditionRequired,
          Status::EmptyRuleSetNotAcknowledged, Status::MemberSetChanged,
          Status::ApprovalNowRequired}) {
        const auto n = baseline_op_status_name(s);
        CHECK_FALSE(n.empty());
        CHECK(n != "unknown");
        for (auto o : seen)
            CHECK(o != n);
        seen.push_back(n);
    }
    // A new enumerator gets a name, which moves this count: list it above and in the
    // baseline_failure table below.
    std::size_t named = 0;
    while (baseline_op_status_name(static_cast<Status>(named)) != "unknown")
        ++named;
    CHECK(named == seen.size());
}

// ── create ──────────────────────────────────────────────────────────────────────────────────────

TEST_CASE("create_baseline writes a draft with members and stamps the actor",
          "[pg][guardian_baseline_ops][create]") {
    OpsHarness h;
    h.seed_guard("g1");
    h.seed_guard("g2");
    auto in = named("Core");
    in.description = "the core set";
    in.member_rule_ids = std::vector<std::string>{"g2", "g1", "g1"};
    const auto r = create_baseline(h.deps(), in);
    REQUIRE(r.status == Status::Ok);
    CHECK(r.baseline_id.size() == 12);
    CHECK(r.name == "Core");
    CHECK(r.member_count == 2); // the distinct ids the store keeps; the repeated g1 counts once
    CHECK(r.members_written);
    CHECK(r.members_sha256.size() == 64);
    const auto b = h.baselines->get_baseline(r.baseline_id);
    REQUIRE(b.has_value());
    CHECK(b->lifecycle == kBaselineDraft);
    CHECK(b->description == "the core set");
    CHECK(b->created_by == "alice");
    CHECK(b->updated_by == "alice");
    CHECK(h.baselines->get_members(r.baseline_id) == std::vector<std::string>{"g1", "g2"});
    CHECK(h.mutations == 0); // a draft create is silent
    CHECK(h.pushes.empty());
    CHECK(h.events == std::vector<std::string>{"actor", "attempt"});
}

TEST_CASE("create_baseline with no members and no description",
          "[pg][guardian_baseline_ops][create]") {
    OpsHarness h;
    const auto r = create_baseline(h.deps(), named("Bare"));
    REQUIRE(r.status == Status::Ok);
    CHECK(r.member_count == 0);
    CHECK_FALSE(r.members_written);
    CHECK(h.baselines->get_baseline(r.baseline_id)->description.empty());
}

TEST_CASE("create_baseline: StoreUnavailable for a null or closed Baseline store, before any hook",
          "[pg][guardian_baseline_ops][create]") {
    OpsHarness h;
    auto d = h.deps();
    d.baselines = nullptr;
    auto r = create_baseline(d, named("X"));
    CHECK(r.status == Status::StoreUnavailable);
    CHECK(r.error == "Baseline store unavailable.");
    CHECK(h.events.empty());
}

TEST_CASE("create_baseline: Invalid for a missing or empty name, before the actor is resolved",
          "[pg][guardian_baseline_ops][create]") {
    OpsHarness h;
    auto r = create_baseline(h.deps(), BaselineWriteInput{});
    CHECK(r.status == Status::Invalid);
    CHECK(r.error == "Name is required.");
    r = create_baseline(h.deps(), named(""));
    CHECK(r.status == Status::Invalid);
    CHECK(h.events.empty());
    CHECK(h.baselines->list_baselines().empty());
}

TEST_CASE("create_baseline: member ids that name no Guard are Invalid and listed, nothing written",
          "[pg][guardian_baseline_ops][create]") {
    OpsHarness h;
    h.seed_guard("g1");
    auto in = named("Core");
    in.member_rule_ids = std::vector<std::string>{"g1", "nope", "nope", "gone"};
    const auto r = create_baseline(h.deps(), in);
    CHECK(r.status == Status::Invalid);
    CHECK(r.unknown_rule_ids == std::vector<std::string>{"nope", "gone"});
    CHECK(r.error == "Unknown rule id(s): nope, gone");
    CHECK(h.events.empty()); // checked before the actor and the attempt row
    CHECK(h.baselines->list_baselines().empty());
}

TEST_CASE("create_baseline: member ids with no Guard store wired are StoreUnavailable",
          "[pg][guardian_baseline_ops][create]") {
    OpsHarness h;
    auto d = h.deps();
    d.guards = nullptr;
    auto in = named("Core");
    in.member_rule_ids = std::vector<std::string>{"g1"};
    CHECK(create_baseline(d, in).status == Status::StoreUnavailable);
    in.member_rule_ids = std::vector<std::string>{}; // an empty list needs no Guard read
    CHECK(create_baseline(d, in).status == Status::Ok);
}

TEST_CASE("create_baseline: a degraded Guard list read is ReadDegraded, nothing written",
          "[pg][guardian_baseline_ops][create]") {
    OpsHarness h;
    h.gs_db->drop_now();
    auto in = named("Core");
    in.member_rule_ids = std::vector<std::string>{"g1"};
    const auto r = create_baseline(h.deps(), in);
    CHECK(r.status == Status::ReadDegraded);
    CHECK(h.baselines->list_baselines().empty());
}

TEST_CASE("create_baseline: a resolver supplies the members and its error is Invalid",
          "[pg][guardian_baseline_ops][create]") {
    OpsHarness h;
    h.seed_guard("g1");
    auto d = h.deps();
    d.resolve_members = [&]() -> std::expected<std::vector<std::string>, std::string> {
        h.events.push_back("resolve");
        return std::vector<std::string>{"g1"};
    };
    auto in = named("Core");
    in.member_rule_ids =
        std::vector<std::string>{"ignored"}; // the resolver wins; no existence check
    const auto r = create_baseline(d, in);
    REQUIRE(r.status == Status::Ok);
    CHECK(h.baselines->get_members(r.baseline_id) == std::vector<std::string>{"g1"});
    CHECK(h.events == std::vector<std::string>{"resolve", "actor", "attempt"});

    h.events.clear();
    d.resolve_members = [&]() -> std::expected<std::vector<std::string>, std::string> {
        return std::unexpected(std::string("pick from the list"));
    };
    const auto bad = create_baseline(d, named("Other"));
    CHECK(bad.status == Status::Invalid);
    CHECK(bad.error == "pick from the list");
    CHECK(h.events.empty());
}

TEST_CASE("create_baseline: a name already taken is Conflict with the store's text",
          "[pg][guardian_baseline_ops][create]") {
    OpsHarness h;
    h.seed_baseline("Taken");
    const auto r = create_baseline(h.deps(), named("Taken"));
    CHECK(r.status == Status::Conflict);
    CHECK(is_conflict_error(r.error));
    CHECK(h.baselines->list_baselines().size() == 1);
}

TEST_CASE("create_baseline: a refused write is StoreFailure",
          "[pg][guardian_baseline_ops][create]") {
    OpsHarness h;
    h.refuse_baseline_writes("INSERT");
    const auto r = create_baseline(h.deps(), named("X"));
    CHECK(r.status == Status::StoreFailure);
    CHECK(r.error.find("yuzu_test_refused") != std::string::npos);
}

TEST_CASE("create_baseline: a member step that fails stores no Baseline at all",
          "[pg][guardian_baseline_ops][create][baseline_write]") {
    OpsHarness h;
    h.seed_guard("g1");
    h.bl_exec("DROP TABLE baseline_store.baseline_rules");
    auto in = named("Core");
    in.member_rule_ids = std::vector<std::string>{"g1"};
    const auto r = create_baseline(h.deps(), in);
    CHECK(r.status == Status::StoreFailure);
    CHECK_FALSE(r.error.empty());
    CHECK_FALSE(r.error.starts_with(kBaselineOutcomeUnconfirmedPrefix));
    CHECK(r.baseline_id.empty());
    CHECK_FALSE(r.members_written);
    // The row is not there: the name is free to use again and nothing fired the hook.
    CHECK(h.baselines->list_baselines().empty());
    CHECK(h.baselines->get_baseline_by_name("Core") == std::nullopt);
    CHECK(h.mutations == 0);
    // It reads as a store fault that changed nothing, so a repeat as sent can succeed.
    const auto f = baseline_failure(BaselineSurface::Rest, BaselineWriteMode::Create, "", r);
    REQUIRE(f.has_value());
    CHECK(f->kind == BaselineFailureKind::StoreFault);
    CHECK(f->retryable);
}

TEST_CASE("create_baseline: the row and its members arrive together",
          "[pg][guardian_baseline_ops][create][baseline_write]") {
    OpsHarness h;
    h.seed_guard("g1");
    h.seed_guard("g2");
    auto in = named("Pair");
    in.member_rule_ids = std::vector<std::string>{"g1", "g2"};
    const auto r = create_baseline(h.deps(), in);
    REQUIRE(r.status == Status::Ok);
    const auto got = h.baselines->get_baseline_with_members(r.baseline_id);
    REQUIRE(got.has_value());
    REQUIRE(got->has_value());
    CHECK((*got)->members == std::vector<std::string>{"g1", "g2"});
}

TEST_CASE("create_baseline: a name that is taken stores neither the row nor the members",
          "[pg][guardian_baseline_ops][create][baseline_write]") {
    OpsHarness h;
    h.seed_guard("g1");
    const auto taken = h.seed_baseline("Taken");
    auto in = named("Taken");
    in.member_rule_ids = std::vector<std::string>{"g1"};
    const auto r = create_baseline(h.deps(), in);
    CHECK(r.status == Status::Conflict);
    CHECK(r.baseline_id.empty());
    CHECK(h.baselines->list_baselines().size() == 1);
    CHECK(h.baselines->get_members(taken).empty());
    CHECK(h.mutations == 0);
}

TEST_CASE(
    "create_baseline: a commit that is refused is OutcomeUnconfirmed, a refused insert is not",
    "[pg][guardian_baseline_ops][create][baseline_write]") {
    OpsHarness h;
    h.seed_guard("g1");
    yuzu::test::install_baseline_commit_fault(h.bl_db->dsn(), "INSERT");
    auto in = named("Core");
    in.member_rule_ids = std::vector<std::string>{"g1"};
    const auto r = create_baseline(h.deps(), in);
    CHECK(r.status == Status::OutcomeUnconfirmed);
    CHECK(r.error.starts_with(kBaselineOutcomeUnconfirmedPrefix));
    CHECK(h.mutations == 0);
    for (const auto surface : {BaselineSurface::Rest, BaselineSurface::Mcp}) {
        const auto f = baseline_failure(surface, BaselineWriteMode::Create, "", r);
        REQUIRE(f.has_value());
        CHECK(f->kind == BaselineFailureKind::OutcomeUnconfirmed);
        CHECK_FALSE(f->retryable);
        // A create names no Baseline yet: the way to find out is the list, not a read by id.
        CHECK(f->remediation.find(surface == BaselineSurface::Rest
                                      ? "GET /api/v1/guaranteed-state/baselines "
                                      : "list_guardian_baselines") != std::string::npos);
        CHECK(f->remediation.find("{baseline_id}") == std::string::npos);
    }
}

TEST_CASE("create_baseline: hook order, actor then attempt, both before the first write",
          "[pg][guardian_baseline_ops][create]") {
    OpsHarness h;
    // No principal: nothing written and the attempt row is not written either.
    h.actor = std::nullopt;
    auto r = create_baseline(h.deps(), named("A"));
    CHECK(r.status == Status::ActorUnavailable);
    CHECK(h.events == std::vector<std::string>{"actor"});
    CHECK(h.baselines->list_baselines().empty());

    // An empty actor hook is also no principal.
    h.events.clear();
    auto d = h.deps();
    d.actor_fn = nullptr;
    CHECK(create_baseline(d, named("A")).status == Status::ActorUnavailable);

    // The attempt row is refused: nothing written.
    h.actor = "alice";
    h.attempt_ok = false;
    h.events.clear();
    r = create_baseline(h.deps(), named("A"));
    CHECK(r.status == Status::AuditRefused);
    CHECK(h.events == std::vector<std::string>{"actor", "attempt"});
    CHECK(h.baselines->list_baselines().empty());

    // No attempt hook at all (the dashboard): proceeds.
    d = h.deps();
    d.attempt_fn = nullptr;
    CHECK(create_baseline(d, named("A")).status == Status::Ok);
}

// ── update ──────────────────────────────────────────────────────────────────────────────────────

TEST_CASE(
    "update_baseline renames and replaces members, leaving a deployed baseline's deploy state",
    "[pg][guardian_baseline_ops][update]") {
    OpsHarness h;
    h.seed_guard("g1");
    h.seed_guard("g2");
    const auto id = h.seed_baseline("Old", {"g1"});
    REQUIRE(h.baselines->mark_deployed(id, R"(["g1"])", "bob").has_value());
    h.mutations = 0;
    const auto before = *h.baselines->get_baseline(id);

    auto in = named("New");
    in.member_rule_ids = std::vector<std::string>{"g2"};
    const auto r = update_baseline(h.deps(), id, in);
    REQUIRE(r.status == Status::Ok);
    CHECK(r.name == "New");
    CHECK(r.was_deployed);
    CHECK(r.member_count == 1);
    CHECK(r.members_written);
    const auto after = *h.baselines->get_baseline(id);
    CHECK(after.name == "New");
    CHECK(after.description == "seed"); // no description in the input
    CHECK(after.lifecycle == kBaselineDeployed);
    CHECK(after.deployed_snapshot == before.deployed_snapshot);
    CHECK(after.deployed_by == "bob");
    CHECK(after.deployed_at == before.deployed_at);
    CHECK(after.updated_by == "alice");
    CHECK(h.baselines->get_members(id) == std::vector<std::string>{"g2"});
    CHECK(h.mutations == 1);
    CHECK(h.pushes.empty()); // an update never pushes
    CHECK(h.events == std::vector<std::string>{"actor", "attempt"});
}

TEST_CASE("update_baseline: absent fields leave the stored values",
          "[pg][guardian_baseline_ops][update]") {
    OpsHarness h;
    h.seed_guard("g1");
    const auto id = h.seed_baseline("Keep", {"g1"});

    BaselineWriteInput in;
    in.description = "new text";
    auto r = update_baseline(h.deps(), id, in);
    REQUIRE(r.status == Status::Ok);
    CHECK(r.name == "Keep");
    CHECK(r.member_count == 0);
    CHECK_FALSE(r.members_written);
    auto b = *h.baselines->get_baseline(id);
    CHECK(b.name == "Keep");
    CHECK(b.description == "new text");
    CHECK(h.baselines->get_members(id) == std::vector<std::string>{"g1"});

    // An empty list is a replacement (clears), distinct from an absent one.
    BaselineWriteInput clear;
    clear.member_rule_ids = std::vector<std::string>{};
    r = update_baseline(h.deps(), id, clear);
    REQUIRE(r.status == Status::Ok);
    CHECK(r.members_written);
    CHECK(h.baselines->get_members(id).empty());
}

TEST_CASE("create and update answer with the token their own write produced",
          "[pg][guardian_baseline_ops][update][token]") {
    OpsHarness h;
    const auto created = create_baseline(h.deps(), named("Token"));
    REQUIRE(created.status == Status::Ok);
    REQUIRE(created.updated_at.has_value());
    CHECK(*created.updated_at == h.baselines->get_baseline(created.baseline_id)->updated_at);

    BaselineWriteInput in;
    in.description = "first";
    const auto first = update_baseline(h.deps(), created.baseline_id, in);
    REQUIRE(first.status == Status::Ok);
    REQUIRE(first.updated_at.has_value());
    CHECK(*first.updated_at > *created.updated_at);
    CHECK(*first.updated_at == h.baselines->get_baseline(created.baseline_id)->updated_at);

    // A second write lands before the first writer reads the row back: the row now carries a
    // later token than the one the first write produced. The answer keeps the first write's token,
    // so the first writer's next conditional update refuses as stale.
    in.description = "second";
    const auto second = update_baseline(h.deps(), created.baseline_id, in);
    REQUIRE(second.status == Status::Ok);
    auto view = read_baseline_view(h.deps(), created.baseline_id);
    REQUIRE(view.has_value());
    REQUIRE(view->has_value());
    CHECK((*view)->updated_at == *second.updated_at);
    stamp_write_token(**view, first);
    CHECK((*view)->updated_at == *first.updated_at);
    CHECK((*view)->updated_at < *second.updated_at);

    // A result with no token (a deploy or a delete) leaves the view alone.
    stamp_write_token(**view, BaselineOpResult{});
    CHECK((*view)->updated_at == *first.updated_at);
}

TEST_CASE("update_baseline: statuses before any write", "[pg][guardian_baseline_ops][update]") {
    OpsHarness h;
    const auto id = h.seed_baseline("B");

    auto d = h.deps();
    d.baselines = nullptr;
    CHECK(update_baseline(d, id, named("X")).status == Status::StoreUnavailable);

    auto r = update_baseline(h.deps(), "000000000000", named("X"));
    CHECK(r.status == Status::NotFound);

    r = update_baseline(h.deps(), id, named(""));
    CHECK(r.status == Status::Invalid);
    CHECK(r.error == "Name is required.");

    r = update_baseline(h.deps(), id, BaselineWriteInput{});
    CHECK(r.status == Status::Invalid);

    auto in = named("X");
    in.member_rule_ids = std::vector<std::string>{"nope"};
    r = update_baseline(h.deps(), id, in);
    CHECK(r.status == Status::Invalid);
    CHECK(r.unknown_rule_ids == std::vector<std::string>{"nope"});

    CHECK(h.events.empty()); // none of them reached the hooks
    CHECK(h.baselines->get_baseline(id)->name == "B");
    CHECK(h.mutations == 0);
}

TEST_CASE("create_baseline and update_baseline store the trimmed name and refuse the rest",
          "[pg][guardian_baseline_ops][create][update][name]") {
    OpsHarness h;
    auto r = create_baseline(h.deps(), named("  Core  "));
    REQUIRE(r.status == Status::Ok);
    CHECK(r.name == "Core");
    CHECK(h.baselines->get_baseline(r.baseline_id)->name == "Core");
    // Padding does not make a taken name a free one, on a create or on an update.
    CHECK(create_baseline(h.deps(), named(" Core")).status == Status::Conflict);
    const auto other = h.seed_baseline("Other");
    CHECK(update_baseline(h.deps(), other, named("Core  ")).status == Status::Conflict);
    auto renamed = update_baseline(h.deps(), other, named("  Renamed "));
    REQUIRE(renamed.status == Status::Ok);
    CHECK(renamed.name == "Renamed");
    CHECK(h.baselines->get_baseline(other)->name == "Renamed");

    // The operation refuses what the parser refuses, so a surface that skips the parser cannot
    // store it (the dashboard form).
    for (const std::string bad : {std::string("   "), std::string("a\tb"), std::string("a\x7f"),
                                  std::string("\xFF"), std::string(201, 'x')}) {
        INFO(bad);
        const auto c = create_baseline(h.deps(), named(bad));
        CHECK(c.status == Status::Invalid);
        CHECK(c.baseline_id.empty());
        CHECK(update_baseline(h.deps(), other, named(bad)).status == Status::Invalid);
    }
    CHECK(h.baselines->get_baseline(other)->name == "Renamed");
    // The 200-byte bound applies after trimming.
    CHECK(create_baseline(h.deps(), named(" " + std::string(200, 'z') + " ")).status == Status::Ok);
}

TEST_CASE("update_baseline: members need the version token only when the twin asks for it",
          "[pg][guardian_baseline_ops][update][baseline_write]") {
    OpsHarness h;
    h.seed_guard("g1");
    h.seed_guard("g2");
    const auto id = h.seed_baseline("B", {"g1"});
    auto in = BaselineWriteInput{};
    in.member_rule_ids = std::vector<std::string>{"g2"};

    // The dashboard leaves the flag off: an absent token is "no precondition".
    CHECK_FALSE(h.deps().members_need_precondition);

    auto d = h.deps();
    d.members_need_precondition = true;
    auto r = update_baseline(d, id, in);
    CHECK(r.status == Status::PreconditionRequired);
    CHECK(h.events.empty()); // before any read, actor lookup or attempted row
    CHECK(h.baselines->get_members(id) == std::vector<std::string>{"g1"});
    CHECK(h.mutations == 0);
    // An empty list is a member list too.
    in.member_rule_ids = std::vector<std::string>{};
    CHECK(update_baseline(d, id, in).status == Status::PreconditionRequired);
    // A name or description alone does not need it.
    CHECK(update_baseline(d, id, named("B2")).status == Status::Ok);
    // With the token the members apply.
    in.member_rule_ids = std::vector<std::string>{"g2"};
    in.expected_updated_at = h.baselines->get_baseline(id)->updated_at;
    CHECK(update_baseline(d, id, in).status == Status::Ok);
    CHECK(h.baselines->get_members(id) == std::vector<std::string>{"g2"});
    // The flag off: members without a token apply (last write wins).
    in.expected_updated_at = std::nullopt;
    in.member_rule_ids = std::vector<std::string>{"g1"};
    CHECK(update_baseline(h.deps(), id, in).status == Status::Ok);
}

TEST_CASE("update_baseline: a degraded Baseline read is ReadDegraded, not NotFound",
          "[pg][guardian_baseline_ops][update]") {
    OpsHarness h;
    const auto id = h.seed_baseline("B");
    h.bl_db->drop_now();
    CHECK(update_baseline(h.deps(), id, named("X")).status == Status::ReadDegraded);
}

TEST_CASE("update_baseline: a name taken is Conflict, a refused write is StoreFailure",
          "[pg][guardian_baseline_ops][update]") {
    OpsHarness h;
    h.seed_baseline("Taken");
    const auto id = h.seed_baseline("Mine");
    auto r = update_baseline(h.deps(), id, named("Taken"));
    CHECK(r.status == Status::Conflict);
    CHECK(h.baselines->get_baseline(id)->name == "Mine");

    h.refuse_baseline_writes("UPDATE");
    r = update_baseline(h.deps(), id, named("Fresh"));
    CHECK(r.status == Status::StoreFailure);
    CHECK(r.error.find("yuzu_test_refused") != std::string::npos);
}

TEST_CASE("update_baseline: a member replace that fails rolls back the name as well",
          "[pg][guardian_baseline_ops][update][baseline_write]") {
    OpsHarness h;
    h.seed_guard("g1");
    const auto id = h.seed_baseline("Old");
    const auto token = h.baselines->get_baseline(id)->updated_at;
    const auto description = h.baselines->get_baseline(id)->description;
    h.bl_exec("DROP TABLE baseline_store.baseline_rules");
    auto in = named("New");
    in.description = "new text";
    in.member_rule_ids = std::vector<std::string>{"g1"};
    const auto r = update_baseline(h.deps(), id, in);
    CHECK(r.status == Status::StoreFailure);
    const auto b = h.baselines->get_baseline(id);
    CHECK(b->name == "Old"); // nothing of the update stayed
    CHECK(b->description == description);
    CHECK(b->updated_at == token);
}

TEST_CASE("update_baseline: actor and attempt hooks run after the reads and before the write",
          "[pg][guardian_baseline_ops][update]") {
    OpsHarness h;
    const auto id = h.seed_baseline("Old");
    h.actor = std::nullopt;
    CHECK(update_baseline(h.deps(), id, named("New")).status == Status::ActorUnavailable);
    CHECK(h.baselines->get_baseline(id)->name == "Old");

    h.actor = "alice";
    h.attempt_ok = false;
    h.events.clear();
    CHECK(update_baseline(h.deps(), id, named("New")).status == Status::AuditRefused);
    CHECK(h.events == std::vector<std::string>{"actor", "attempt"});
    CHECK(h.baselines->get_baseline(id)->name == "Old");
    CHECK(h.mutations == 0);
}

// ── deploy ──────────────────────────────────────────────────────────────────────────────────────

TEST_CASE("deploy_baseline snapshots the members, marks deployed, bumps the generation and pushes",
          "[pg][guardian_baseline_ops][deploy]") {
    OpsHarness h;
    h.seed_armable_guard("g1");
    h.seed_armable_guard("g2");
    const auto id = h.seed_baseline("Core", {"g2", "g1"});
    const auto gen = h.generation();

    const auto r = deploy_baseline(h.deps(), id);
    REQUIRE(r.status == Status::Ok);
    CHECK(r.name == "Core");
    CHECK(r.push_result == 3);
    CHECK(r.member_count == 2);
    CHECK(r.effective_rules == 2);
    CHECK(r.enforcing_members == 2);
    CHECK(r.observing_members == 0);
    CHECK_FALSE(r.member_state_sha256.empty());
    CHECK_FALSE(r.members_sha256.empty());
    REQUIRE(r.updated_at.has_value());
    CHECK(*r.updated_at == h.baselines->get_baseline(id)->updated_at);
    const auto b = *h.baselines->get_baseline(id);
    CHECK(b.lifecycle == kBaselineDeployed);
    CHECK(b.deployed_snapshot == R"(["g1","g2"])");
    CHECK(b.deployed_by == "alice");
    CHECK(b.description == "seed");
    CHECK(h.generation() == gen + 1);
    REQUIRE(h.pushes.size() == 1);
    CHECK(h.pushes[0].first.empty());
    CHECK(h.pushes[0].second);
    CHECK(h.mutations == 1);
    // The first write follows both hooks; the push follows the write.
    CHECK(h.events == std::vector<std::string>{"actor", "attempt", "push"});
}

TEST_CASE("deploy_baseline: a push that did not run still deploys",
          "[pg][guardian_baseline_ops][deploy]") {
    OpsHarness h;
    const auto id = h.seed_baseline("Core");
    auto d = h.deps();
    d.push_fn = nullptr;
    // An empty member set deploys only with the acknowledgement.
    auto r = deploy_baseline(d, id, acked());
    REQUIRE(r.status == Status::Ok);
    CHECK(r.push_result == -1);
    CHECK(h.baselines->get_baseline(id)->deployed_snapshot == "[]");

    h.push_result = -2;
    r = deploy_baseline(h.deps(), id, acked());
    CHECK(r.status == Status::Ok);
    CHECK(r.push_result == -2);
}

TEST_CASE("deploy_baseline: statuses before any write", "[pg][guardian_baseline_ops][deploy]") {
    OpsHarness h;
    const auto id = h.seed_baseline("Core");
    const auto gen = h.generation();

    auto d = h.deps();
    d.baselines = nullptr;
    CHECK(deploy_baseline(d, id).status == Status::StoreUnavailable);
    CHECK(deploy_baseline(h.deps(), "000000000000").status == Status::NotFound);

    h.bl_exec("DROP TABLE baseline_store.baseline_rules");
    const auto r = deploy_baseline(h.deps(), id);
    CHECK(r.status == Status::MemberReadDegraded);
    CHECK_FALSE(r.error.empty());
    CHECK(h.events.empty()); // the reads precede the hooks
    CHECK(h.baselines->get_baseline(id)->lifecycle == kBaselineDraft);
    CHECK(h.generation() == gen);
    CHECK(h.pushes.empty());
}

TEST_CASE("deploy_baseline: a degraded Baseline read is ReadDegraded",
          "[pg][guardian_baseline_ops][deploy]") {
    OpsHarness h;
    const auto id = h.seed_baseline("Core");
    h.bl_db->drop_now();
    CHECK(deploy_baseline(h.deps(), id).status == Status::ReadDegraded);
}

TEST_CASE("deploy_baseline: no principal, a refused attempt row and a refused write leave nothing "
          "deployed",
          "[pg][guardian_baseline_ops][deploy]") {
    OpsHarness h;
    const auto id = h.seed_baseline("Core");
    const auto gen = h.generation();

    h.actor = std::nullopt;
    CHECK(deploy_baseline(h.deps(), id, acked()).status == Status::ActorUnavailable);
    h.actor = "alice";
    h.attempt_ok = false;
    CHECK(deploy_baseline(h.deps(), id, acked()).status == Status::AuditRefused);
    h.attempt_ok = true;
    h.refuse_baseline_writes("UPDATE");
    const auto r = deploy_baseline(h.deps(), id, acked());
    CHECK(r.status == Status::StoreFailure);
    CHECK(r.error.find("yuzu_test_refused") != std::string::npos);

    CHECK(h.baselines->get_baseline(id)->lifecycle == kBaselineDraft);
    CHECK(h.generation() == gen); // a failed deploy does not bump
    CHECK(h.pushes.empty());
    CHECK(h.mutations == 0);
}

// ── delete ──────────────────────────────────────────────────────────────────────────────────────

TEST_CASE("delete_baseline of a draft neither bumps the generation nor pushes",
          "[pg][guardian_baseline_ops][delete]") {
    OpsHarness h;
    const auto id = h.seed_baseline("Draft");
    const auto gen = h.generation();
    const auto r = delete_baseline(h.deps(), id);
    REQUIRE(r.status == Status::Ok);
    CHECK(r.name == "Draft");
    CHECK_FALSE(r.was_deployed);
    CHECK(r.push_result == -1);
    CHECK_FALSE(h.baselines->get_baseline(id).has_value());
    CHECK(h.generation() == gen);
    CHECK(h.pushes.empty());
    CHECK(h.mutations == 1);
    // Delete has no actor: only the attempt hook runs.
    CHECK(h.events == std::vector<std::string>{"attempt"});
}

TEST_CASE("delete_baseline of a deployed baseline converges the fleet",
          "[pg][guardian_baseline_ops][delete]") {
    OpsHarness h;
    const auto id = h.seed_baseline("Live");
    REQUIRE(h.baselines->mark_deployed(id, "[]", "bob").has_value());
    const auto gen = h.generation();
    h.push_result = 2;
    const auto r = delete_baseline(h.deps(), id, acked());
    REQUIRE(r.status == Status::Ok);
    CHECK(r.was_deployed);
    CHECK(r.push_result == 2);
    CHECK(h.generation() == gen + 1);
    REQUIRE(h.pushes.size() == 1);
    CHECK(h.pushes[0].second);
    CHECK(h.events == std::vector<std::string>{"attempt", "push"});

    // No push wired: the delete still succeeds and reports no push.
    const auto id2 = h.seed_baseline("Live2");
    REQUIRE(h.baselines->mark_deployed(id2, "[]", "bob").has_value());
    auto d = h.deps();
    d.push_fn = nullptr;
    d.guards = nullptr; // and no Guard store to bump
    const auto r2 = delete_baseline(d, id2, acked());
    CHECK(r2.status == Status::Ok);
    CHECK(r2.push_result == -1);
    // With no Guard store nothing raised the generation, so the answer says so.
    CHECK(r2.generation_bump_failed);
}

TEST_CASE("delete_baseline: statuses and a refused attempt row write nothing",
          "[pg][guardian_baseline_ops][delete]") {
    OpsHarness h;
    const auto id = h.seed_baseline("B");

    auto d = h.deps();
    d.baselines = nullptr;
    CHECK(delete_baseline(d, id).status == Status::StoreUnavailable);
    CHECK(delete_baseline(h.deps(), "000000000000").status == Status::NotFound);

    h.attempt_ok = false;
    h.events.clear();
    CHECK(delete_baseline(h.deps(), id).status == Status::AuditRefused);
    CHECK(h.events == std::vector<std::string>{"attempt"});
    CHECK(h.baselines->get_baseline(id).has_value());

    h.attempt_ok = true;
    h.refuse_baseline_writes("DELETE");
    const auto r = delete_baseline(h.deps(), id);
    CHECK(r.status == Status::StoreFailure);
    CHECK(h.baselines->get_baseline(id).has_value());
    CHECK(h.pushes.empty());
}

TEST_CASE("delete_baseline: a degraded Baseline read is ReadDegraded",
          "[pg][guardian_baseline_ops][delete]") {
    OpsHarness h;
    const auto id = h.seed_baseline("B");
    h.bl_db->drop_now();
    CHECK(delete_baseline(h.deps(), id).status == Status::ReadDegraded);
}

// ── deploy and delete: the empty-rule-set interlock, the version token, the approval digest ──────

TEST_CASE("deploy_baseline: a Baseline no agent can arm is refused without the acknowledgement",
          "[pg][guardian_baseline_ops][deploy][interlock]") {
    OpsHarness h;
    h.seed_guard("plain");                                // enabled, but no structured spec
    h.seed_armable_guard("off", "enforce", /*enabled=*/false);
    const auto none = h.seed_baseline("None");            // no member at all
    const auto plain = h.seed_baseline("Plain", {"plain"});
    const auto off = h.seed_baseline("Off", {"off"});
    const auto dangling = h.seed_baseline("Dangling", {"no.such.rule"});
    const auto gen = h.generation();

    for (const auto& id : {none, plain, off, dangling}) {
        h.events.clear();
        const auto r = deploy_baseline(h.deps(), id);
        INFO(id);
        CHECK(r.status == Status::EmptyRuleSetNotAcknowledged);
        CHECK(r.effective_rules == 0);
        CHECK(r.baseline_id == id);
        CHECK_FALSE(r.name.empty());
        // The refusal precedes both hooks and the first write.
        CHECK(h.events.empty());
        CHECK(h.baselines->get_baseline(id)->lifecycle == kBaselineDraft);
    }
    CHECK(h.generation() == gen);
    CHECK(h.pushes.empty());
    CHECK(h.mutations == 0);

    // The counts of the refusal: members, Guard rows and armable members.
    const auto r = deploy_baseline(h.deps(), plain);
    CHECK(r.member_count == 1);
    CHECK(r.rules_total == 2);
    CHECK(r.effective_rules == 0);
    CHECK(r.rules_read);
    CHECK(baseline_rules_figure(r) == "2");
    // A deploy with no member reads no Guard row, and the refusal says so rather than printing a
    // zero that reads as "the store holds none".
    const auto none_result = deploy_baseline(h.deps(), none);
    CHECK(none_result.rules_total == 0);
    CHECK_FALSE(none_result.rules_read);
    CHECK(baseline_rules_figure(none_result) == "unread");
    REQUIRE(none_result.status == Status::EmptyRuleSetNotAcknowledged);
    const auto none_failure = baseline_lifecycle_failure(
        BaselineSurface::Rest, BaselineLifecycleAction::Deploy, none, none_result);
    REQUIRE(none_failure.has_value());
    CHECK(none_failure->message.find("rules=unread, members=0, effective=0") != std::string::npos);
    CHECK(none_failure->audit_detail ==
          "empty rule set not acknowledged rules=unread members=0 effective=0");
}

TEST_CASE("deploy_baseline: the acknowledgement lets an empty rule set deploy, and is never "
          "needed with an armable member",
          "[pg][guardian_baseline_ops][deploy][interlock]") {
    OpsHarness h;
    h.seed_guard("plain");
    h.seed_armable_guard("live");
    const auto empty = h.seed_baseline("Empty", {"plain"});
    const auto mixed = h.seed_baseline("Mixed", {"plain", "live"});

    const auto r = deploy_baseline(h.deps(), empty, acked());
    REQUIRE(r.status == Status::Ok);
    CHECK(h.baselines->get_baseline(empty)->lifecycle == kBaselineDeployed);
    CHECK(h.baselines->get_baseline(empty)->deployed_snapshot == R"(["plain"])");

    // One armable member among others is enough: no acknowledgement is asked for.
    const auto m = deploy_baseline(h.deps(), mixed);
    REQUIRE(m.status == Status::Ok);
    CHECK(m.effective_rules == 1);
    CHECK(m.member_count == 2);
}

TEST_CASE("deploy_baseline: an unreadable Guard list is a read fault, never an empty rule set",
          "[pg][guardian_baseline_ops][deploy][interlock]") {
    OpsHarness h;
    h.seed_armable_guard("live");
    const auto id = h.seed_baseline("Core", {"live"});

    // No Guard store while there are members to resolve: refused, with or without the
    // acknowledgement.
    auto d = h.deps();
    d.guards = nullptr;
    CHECK(deploy_baseline(d, id).status == Status::StoreUnavailable);
    CHECK(deploy_baseline(d, id, acked()).status == Status::StoreUnavailable);
    CHECK(h.events.empty());

    // A Guard store that cannot list its rows.
    h.gs_db->drop_now();
    const auto r = deploy_baseline(h.deps(), id, acked());
    CHECK(r.status == Status::ReadDegraded);
    CHECK_FALSE(r.error.empty());
    CHECK(h.events.empty());
    CHECK(h.baselines->get_baseline(id)->lifecycle == kBaselineDraft);

    // With no member there is nothing to resolve, so a missing Guard store is not a fault: the
    // acknowledgement decides.
    OpsHarness h2;
    const auto empty = h2.seed_baseline("Empty");
    auto d2 = h2.deps();
    d2.guards = nullptr;
    CHECK(deploy_baseline(d2, empty).status == Status::EmptyRuleSetNotAcknowledged);
    const auto deployed_empty = deploy_baseline(d2, empty, acked());
    CHECK(deployed_empty.status == Status::Ok);
    // With no Guard store nothing raised the generation, so the answer says so.
    CHECK(deployed_empty.generation_bump_failed);
}

TEST_CASE("probe_baseline_deploy: counts, observe-only and the member-state digest",
          "[pg][guardian_baseline_ops][deploy][probe]") {
    OpsHarness h;
    h.seed_armable_guard("a.audit", "audit");
    h.seed_armable_guard("b.audit", "audit");
    h.seed_armable_guard("c.enforce", "enforce");
    h.seed_armable_guard("d.off", "enforce", /*enabled=*/false);
    const auto audit_only = h.seed_baseline("AuditOnly", {"a.audit", "b.audit"});
    const auto audit_and_off = h.seed_baseline("AuditAndOff", {"a.audit", "d.off"});
    const auto mixed = h.seed_baseline("Mixed", {"a.audit", "c.enforce"});
    const auto dangling = h.seed_baseline("Dangling", {"a.audit", "no.such.rule"});
    const auto disabled_only = h.seed_baseline("DisabledOnly", {"d.off"});
    const auto empty = h.seed_baseline("Empty");

    const auto ao = probe_baseline_deploy(h.deps(), audit_only);
    REQUIRE(ao.has_value());
    CHECK(ao->name == "AuditOnly");
    CHECK_FALSE(ao->was_deployed);
    CHECK(ao->member_count == 2);
    CHECK(ao->rules_total == 4);
    CHECK(ao->observing_members == 2);
    CHECK(ao->enforcing_members == 0);
    CHECK(ao->effective_rules == 2);
    CHECK(ao->observe_only);
    CHECK(ao->dropped_members == 0);
    CHECK(ao->member_state_sha256.size() == 64);

    // A disabled member in another mode is not observe-only: enabling it later makes agents
    // enforce it. It counts by its mode and is not armable.
    const auto off = probe_baseline_deploy(h.deps(), audit_and_off);
    REQUIRE(off.has_value());
    CHECK(off->observing_members == 1);
    CHECK(off->enforcing_members == 1);
    CHECK(off->effective_rules == 1);
    CHECK_FALSE(off->observe_only);

    const auto mx = probe_baseline_deploy(h.deps(), mixed);
    REQUIRE(mx.has_value());
    CHECK(mx->observing_members == 1);
    CHECK(mx->enforcing_members == 1);
    CHECK_FALSE(mx->observe_only);

    // A member that names no Guard is never observe-only.
    const auto dg = probe_baseline_deploy(h.deps(), dangling);
    REQUIRE(dg.has_value());
    CHECK(dg->observing_members == 1);
    CHECK(dg->enforcing_members == 1);
    CHECK_FALSE(dg->observe_only);

    // No member: vacuously observe-only (the interlock, not the approval, covers it).
    const auto none = probe_baseline_deploy(h.deps(), empty);
    REQUIRE(none.has_value());
    CHECK(none->observe_only);
    CHECK(none->effective_rules == 0);
    // A disabled member that is not in audit mode is not observe-only, whatever it arms.
    const auto dis = probe_baseline_deploy(h.deps(), disabled_only);
    REQUIRE(dis.has_value());
    CHECK_FALSE(dis->observe_only);
    CHECK(dis->enforcing_members == 1);
    CHECK(dis->effective_rules == 0);

    // The digest follows the members' enabled flag and mode, not only their ids.
    const auto before = mixed_digest_of(h, mixed);
    auto read = h.guards->get_rule("c.enforce");
    REQUIRE((read.has_value() && read->has_value()));
    auto flip = **read;
    flip.enforcement_mode = "audit";
    REQUIRE(h.guards->update_rule(flip));
    CHECK(mixed_digest_of(h, mixed) != before);
    flip.enforcement_mode = "enforce";
    REQUIRE(h.guards->update_rule(flip));
    CHECK(mixed_digest_of(h, mixed) == before);
    flip.enabled = false;
    REQUIRE(h.guards->update_rule(flip));
    CHECK(mixed_digest_of(h, mixed) != before);
    // Two Baselines with different members have different digests.
    CHECK(probe_baseline_deploy(h.deps(), audit_only)->member_state_sha256 !=
          probe_baseline_deploy(h.deps(), dangling)->member_state_sha256);

    CHECK(probe_baseline_deploy(h.deps(), "000000000000").error().status == Status::NotFound);
}

namespace {

// Rewrite a seeded Guard's mode and enabled flag through the store, as an operator's edit would.
void edit_guard(OpsHarness& h, const std::string& id, const std::string& mode, bool enabled = true) {
    auto read = h.guards->get_rule(id);
    REQUIRE((read.has_value() && read->has_value()));
    auto row = **read;
    row.enforcement_mode = mode;
    row.enabled = enabled;
    REQUIRE(h.guards->update_rule(row));
}

// Deploy a Baseline whose members are `previous`, then set its live members to `next` (the
// deployed snapshot keeps `previous`), so the next deploy is a redeploy that drops the difference.
std::string redeploy_candidate(OpsHarness& h, const std::string& name,
                               const std::vector<std::string>& previous,
                               const std::vector<std::string>& next) {
    const auto id = h.seed_baseline(name, previous);
    REQUIRE(deploy_baseline(h.deps(), id, acked()).status == Status::Ok);
    REQUIRE(h.baselines->set_members(id, next).has_value());
    h.events.clear();
    h.mutations = 0;
    return id;
}

BaselineLifecycleInput waived_call() {
    BaselineLifecycleInput in;
    in.require_observe_only = true;
    return in;
}

} // namespace

TEST_CASE("probe_baseline_deploy: a redeploy that drops an enforcing member is not observe-only",
          "[pg][guardian_baseline_ops][deploy][probe][waiver]") {
    OpsHarness h;
    h.seed_armable_guard("a.audit", "audit");
    h.seed_armable_guard("b.audit", "audit");
    h.seed_armable_guard("c.enforce", "enforce");
    h.seed_armable_guard("d.off", "enforce", /*enabled=*/false);

    SECTION("dropping only audit members is waived, whatever else the set holds") {
        const auto id = redeploy_candidate(h, "AuditDrop", {"a.audit", "b.audit"}, {"a.audit"});
        const auto p = probe_baseline_deploy(h.deps(), id);
        REQUIRE(p.has_value());
        CHECK(p->was_deployed);
        CHECK(p->dropped_members == 1);
        CHECK(p->dropped_unaudited == 0);
        CHECK_FALSE(p->previous_snapshot_unreadable);
        CHECK(p->observe_only);
        CHECK(deploy_baseline(h.deps(), id, waived_call()).status == Status::Ok);
    }
    SECTION("an all-audit redeploy that keeps every previous member is waived") {
        const auto id = redeploy_candidate(h, "AuditKeep", {"a.audit"}, {"a.audit", "b.audit"});
        const auto p = probe_baseline_deploy(h.deps(), id);
        REQUIRE(p.has_value());
        CHECK(p->dropped_members == 0);
        CHECK(p->observe_only);
        CHECK(deploy_baseline(h.deps(), id, waived_call()).status == Status::Ok);
    }
    SECTION("dropping an enforcing member needs an approval") {
        const auto id = redeploy_candidate(h, "EnforceDrop", {"a.audit", "c.enforce"}, {"a.audit"});
        const auto p = probe_baseline_deploy(h.deps(), id);
        REQUIRE(p.has_value());
        CHECK(p->dropped_members == 1);
        CHECK(p->dropped_unaudited == 1);
        CHECK(p->enforcing_members == 0); // the new set itself is audit-only
        CHECK_FALSE(p->observe_only);
        const auto before = *h.baselines->get_baseline(id);
        const auto r = deploy_baseline(h.deps(), id, waived_call());
        CHECK(r.status == Status::ApprovalNowRequired);
        CHECK(r.dropped_unaudited == 1);
        CHECK(h.events.empty());
        CHECK(h.baselines->get_baseline(id)->deployed_snapshot == before.deployed_snapshot);
        // The same deploy under an approval for these members proceeds.
        BaselineLifecycleInput ticketed;
        ticketed.expected_member_digest = p->member_state_sha256;
        CHECK(deploy_baseline(h.deps(), id, ticketed).status == Status::Ok);
    }
    SECTION("dropping a disabled enforcing member needs an approval") {
        const auto id = redeploy_candidate(h, "OffDrop", {"a.audit", "d.off"}, {"a.audit"});
        const auto p = probe_baseline_deploy(h.deps(), id);
        REQUIRE(p.has_value());
        CHECK(p->dropped_unaudited == 1);
        CHECK_FALSE(p->observe_only);
        CHECK(deploy_baseline(h.deps(), id, waived_call()).status == Status::ApprovalNowRequired);
    }
    SECTION("dropping a member whose Guard no longer exists needs an approval") {
        const auto id = redeploy_candidate(h, "GoneDrop", {"a.audit", "b.audit"}, {"a.audit"});
        REQUIRE(h.guards->delete_rule("b.audit"));
        const auto p = probe_baseline_deploy(h.deps(), id);
        REQUIRE(p.has_value());
        CHECK(p->dropped_unaudited == 1);
        CHECK_FALSE(p->observe_only);
        CHECK(deploy_baseline(h.deps(), id, waived_call()).status == Status::ApprovalNowRequired);
    }
    SECTION("emptying the member set of an enforcing Baseline needs an approval; of an audit one it does not") {
        const auto enforcing = redeploy_candidate(h, "EmptyEnforce", {"c.enforce"}, {});
        const auto pe = probe_baseline_deploy(h.deps(), enforcing);
        REQUIRE(pe.has_value());
        CHECK(pe->member_count == 0);
        CHECK(pe->dropped_unaudited == 1);
        CHECK_FALSE(pe->observe_only);
        const auto audit = redeploy_candidate(h, "EmptyAudit", {"a.audit"}, {});
        const auto pa = probe_baseline_deploy(h.deps(), audit);
        REQUIRE(pa.has_value());
        CHECK(pa->observe_only);
        // The waiver still leaves the empty-rule-set interlock in force.
        auto in = waived_call();
        CHECK(deploy_baseline(h.deps(), audit, in).status == Status::EmptyRuleSetNotAcknowledged);
        in.acknowledge_empty_rule_set = true;
        CHECK(deploy_baseline(h.deps(), audit, in).status == Status::Ok);
    }
    SECTION("an unreadable previous snapshot needs an approval") {
        const auto id = h.seed_baseline("BadSnapshot", {"a.audit"});
        REQUIRE(h.baselines->mark_deployed(id, "not json", "bob").has_value());
        const auto p = probe_baseline_deploy(h.deps(), id);
        REQUIRE(p.has_value());
        CHECK(p->previous_snapshot_unreadable);
        CHECK_FALSE(p->observe_only);
        CHECK(deploy_baseline(h.deps(), id, waived_call()).status == Status::ApprovalNowRequired);
    }
    SECTION("a first deploy has no previous snapshot to drop") {
        const auto id = h.seed_baseline("First", {"a.audit", "b.audit"});
        const auto p = probe_baseline_deploy(h.deps(), id);
        REQUIRE(p.has_value());
        CHECK_FALSE(p->was_deployed);
        CHECK(p->dropped_members == 0);
        CHECK(p->observe_only);
        const auto empty = h.seed_baseline("FirstEmpty");
        CHECK(probe_baseline_deploy(h.deps(), empty)->observe_only);
    }
}

TEST_CASE("probe_baseline_deploy: the digest binds a member Guard's content, not other Guards'",
          "[pg][guardian_baseline_ops][deploy][probe][digest_content]") {
    OpsHarness h;
    h.seed_armable_guard("a.audit", "audit");
    h.seed_armable_guard("b.audit", "audit");
    h.seed_armable_guard("other", "enforce");
    const auto id = h.seed_baseline("Content", {"a.audit", "b.audit"});
    const auto base = mixed_digest_of(h, id);
    REQUIRE(base.size() == 64);

    const auto edit_field = [&](const std::string& rule, auto&& change) {
        auto read = h.guards->get_rule(rule);
        REQUIRE((read.has_value() && read->has_value()));
        auto row = **read;
        change(row);
        REQUIRE(h.guards->update_rule(row));
    };

    // A Guard that is not a member: the digest does not move.
    edit_field("other", [](GuaranteedStateRuleRow& r) { r.enforcement_mode = "audit"; });
    CHECK(mixed_digest_of(h, id) == base);

    // Each field an agent enforces from moves it, one at a time.
    std::string previous = base;
    const auto expect_moved = [&](const char* what, auto&& change) {
        INFO(what);
        edit_field("a.audit", change);
        const auto now = mixed_digest_of(h, id);
        CHECK(now != previous);
        previous = now;
    };
    expect_moved("spec_json", [](GuaranteedStateRuleRow& r) {
        const auto at = r.spec_json.find("\"4\"");
        REQUIRE(at != std::string::npos);
        r.spec_json.replace(at, 3, "\"5\"");
    });
    expect_moved("scope_expr", [](GuaranteedStateRuleRow& r) { r.scope_expr = "tag:tier == 'prod'"; });
    expect_moved("os_target", [](GuaranteedStateRuleRow& r) { r.os_target = "linux"; });
    expect_moved("yaml_source", [](GuaranteedStateRuleRow& r) { r.yaml_source += "\n# edited"; });
    expect_moved("prerequisites", [](GuaranteedStateRuleRow& r) { r.prerequisites = "[\"edited\"]"; });
    expect_moved("enforcement_mode", [](GuaranteedStateRuleRow& r) { r.enforcement_mode = "enforce"; });

    // An approval granted for the digest read before the spec edit no longer matches.
    BaselineLifecycleInput approved;
    approved.expected_member_digest = base;
    h.events.clear();
    CHECK(deploy_baseline(h.deps(), id, approved).status == Status::MemberSetChanged);
    CHECK(h.events.empty());
    CHECK(h.baselines->get_baseline(id)->lifecycle == kBaselineDraft);
    approved.expected_member_digest = previous;
    CHECK(deploy_baseline(h.deps(), id, approved).status == Status::Ok);
}

TEST_CASE("probe_baseline_deploy: the digest moves on a member added, removed or replaced by an id that "
          "extends it",
          "[pg][guardian_baseline_ops][deploy][probe][digest_members]") {
    OpsHarness h;
    h.seed_armable_guard("a.audit", "audit");
    h.seed_armable_guard("b.audit", "audit");
    const auto one = h.seed_baseline("One", {"a.audit"});
    const auto two = h.seed_baseline("Two", {"a.audit", "b.audit"});
    const auto three = h.seed_baseline("Three", {"b.audit"});
    const auto d_one = mixed_digest_of(h, one);
    const auto d_two = mixed_digest_of(h, two);
    const auto d_three = mixed_digest_of(h, three);
    CHECK(d_one != d_two);
    CHECK(d_one != d_three);
    CHECK(d_two != d_three);
    // The same member set digests the same whichever Baseline holds it.
    const auto again = h.seed_baseline("One again", {"a.audit"});
    CHECK(mixed_digest_of(h, again) == d_one);
    // A member id that merely extends another is a different member, so the digest differs.
    h.seed_armable_guard("a.audit.x", "audit");
    const auto longer = h.seed_baseline("Longer", {"a.audit.x"});
    CHECK(mixed_digest_of(h, longer) != d_one);
}

TEST_CASE("deploy_baseline: a waived call that finds the previous members changed is refused",
          "[pg][guardian_baseline_ops][deploy][probe][waiver]") {
    OpsHarness h;
    h.seed_armable_guard("a.audit", "audit");
    h.seed_armable_guard("b.audit", "audit");
    const auto id = redeploy_candidate(h, "Race", {"a.audit", "b.audit"}, {"a.audit"});
    const auto waived = probe_baseline_deploy(h.deps(), id);
    REQUIRE(waived.has_value());
    REQUIRE(waived->observe_only);

    // The dropped member moves to enforce after the gate read the Baseline.
    edit_guard(h, "b.audit", "enforce");
    const auto before = *h.baselines->get_baseline(id);
    const auto r = deploy_baseline(h.deps(), id, waived_call());
    CHECK(r.status == Status::ApprovalNowRequired);
    CHECK(h.events.empty());
    CHECK(h.baselines->get_baseline(id)->deployed_snapshot == before.deployed_snapshot);
    CHECK(h.baselines->get_baseline(id)->updated_at == before.updated_at);
    CHECK(h.mutations == 0);
}

TEST_CASE("probe_baseline_deploy: the digest follows the state that decides the waiver",
          "[pg][guardian_baseline_ops][deploy][probe][waiver]") {
    OpsHarness h;
    h.seed_armable_guard("a.audit", "audit");
    h.seed_armable_guard("b.audit", "audit");
    h.seed_armable_guard("z.audit", "audit");
    const auto id = redeploy_candidate(h, "Digest", {"a.audit", "b.audit"}, {"a.audit"});
    const auto base = mixed_digest_of(h, id);
    // A dropped member changing mode changes what was dropped.
    edit_guard(h, "b.audit", "enforce");
    const auto enforcing = mixed_digest_of(h, id);
    CHECK(enforcing != base);
    // A dropped member disabled in audit mode is a different state again.
    edit_guard(h, "b.audit", "audit", /*enabled=*/false);
    CHECK(mixed_digest_of(h, id) != base);
    CHECK(mixed_digest_of(h, id) != enforcing);
    // A Guard the Baseline neither holds nor dropped is not part of it.
    edit_guard(h, "z.audit", "enforce");
    edit_guard(h, "b.audit", "audit");
    CHECK(mixed_digest_of(h, id) == base);
    // The deploy of the same members with nothing dropped digests differently from one that drops.
    const auto keep = h.seed_baseline("Keep", {"a.audit"});
    CHECK(mixed_digest_of(h, keep) != mixed_digest_of(h, id));
}

TEST_CASE("deploy_baseline: an approval digest and the observe-only condition are checked before "
          "any write",
          "[pg][guardian_baseline_ops][deploy][approval]") {
    OpsHarness h;
    h.seed_armable_guard("a.audit", "audit");
    h.seed_armable_guard("c.enforce", "enforce");
    const auto audit = h.seed_baseline("Audit", {"a.audit"});
    const auto mixed = h.seed_baseline("Mixed", {"a.audit", "c.enforce"});

    const auto digest = probe_baseline_deploy(h.deps(), audit)->member_state_sha256;
    BaselineLifecycleInput in;
    in.expected_member_digest = digest;
    in.require_observe_only = true;
    const auto ok = deploy_baseline(h.deps(), audit, in);
    CHECK(ok.status == Status::Ok);

    // A digest for other members: the members changed since the approval.
    h.events.clear();
    BaselineLifecycleInput stale;
    stale.expected_member_digest = digest;
    const auto changed = deploy_baseline(h.deps(), mixed, stale);
    CHECK(changed.status == Status::MemberSetChanged);
    CHECK(h.events.empty());
    CHECK(h.baselines->get_baseline(mixed)->lifecycle == kBaselineDraft);
    // An empty digest never matches, whatever the members.
    BaselineLifecycleInput blank;
    blank.expected_member_digest = "";
    CHECK(deploy_baseline(h.deps(), audit, blank).status == Status::MemberSetChanged);

    // Observe-only is required but an enforcing member exists.
    BaselineLifecycleInput observe;
    observe.require_observe_only = true;
    const auto now = deploy_baseline(h.deps(), mixed, observe);
    CHECK(now.status == Status::ApprovalNowRequired);
    CHECK(now.enforcing_members == 1);
    CHECK(h.events.empty());
    CHECK(h.baselines->get_baseline(mixed)->lifecycle == kBaselineDraft);
    // Neither condition applies to a delete.
    const auto dr = delete_baseline(h.deps(), mixed, observe);
    CHECK(dr.status == Status::Ok);
}

TEST_CASE("deploy_baseline and delete_baseline: the version token is checked before the hooks and "
          "inside the write",
          "[pg][guardian_baseline_ops][deploy][delete][precondition]") {
    OpsHarness h;
    h.seed_armable_guard("live");
    const auto id = h.seed_baseline("Core", {"live"});
    const auto token = h.baselines->get_baseline(id)->updated_at;

    BaselineLifecycleInput stale;
    stale.expected_updated_at = token + 1;
    h.events.clear();
    auto r = deploy_baseline(h.deps(), id, stale);
    CHECK(r.status == Status::PreconditionFailed);
    CHECK(h.events.empty()); // no actor, no attempt row, no write
    CHECK(h.baselines->get_baseline(id)->lifecycle == kBaselineDraft);
    CHECK(delete_baseline(h.deps(), id, stale).status == Status::PreconditionFailed);
    CHECK(h.baselines->get_baseline(id).has_value());

    // A token that is stale only by the time of the write (the Baseline moved while the attempt
    // row was being written) is refused by the write's own compare, and nothing is written.
    BaselineLifecycleInput held;
    held.expected_updated_at = token;
    auto d = h.deps();
    d.attempt_fn = [&] {
        REQUIRE(h.baselines->set_members(id, {"live", "other"}).has_value()); // moves the token
        return true;
    };
    r = deploy_baseline(d, id, held);
    CHECK(r.status == Status::PreconditionFailed);
    CHECK(h.baselines->get_baseline(id)->lifecycle == kBaselineDraft);
    CHECK(h.pushes.empty());
    CHECK(delete_baseline(d, id, held).status == Status::PreconditionFailed);
    CHECK(h.baselines->get_baseline(id).has_value());

    // The Baseline removed after the compare: a row-gone refusal, not a stale one.
    const auto id2 = h.seed_baseline("Other", {"live"});
    BaselineLifecycleInput held2;
    held2.expected_updated_at = h.baselines->get_baseline(id2)->updated_at;
    auto d2 = h.deps();
    d2.attempt_fn = [&] {
        REQUIRE(h.baselines->delete_baseline(id2).has_value());
        return true;
    };
    const auto gone = deploy_baseline(d2, id2, held2);
    CHECK(gone.status == Status::StoreFailure);
    CHECK(gone.error.starts_with(kBaselineRowGonePrefix));

    // The current token deploys, answers the token the write produced, and a delete with the
    // fresh token deletes.
    BaselineLifecycleInput fresh;
    fresh.expected_updated_at = h.baselines->get_baseline(id)->updated_at;
    const auto ok = deploy_baseline(h.deps(), id, fresh);
    REQUIRE(ok.status == Status::Ok);
    REQUIRE(ok.updated_at.has_value());
    CHECK(*ok.updated_at == h.baselines->get_baseline(id)->updated_at);
    BaselineLifecycleInput del;
    del.expected_updated_at = *ok.updated_at;
    del.acknowledge_empty_rule_set = true;
    CHECK(delete_baseline(h.deps(), id, del).status == Status::Ok);
}

TEST_CASE("deploy_baseline: a Guard edit does not move the version token",
          "[pg][guardian_baseline_ops][deploy][precondition]") {
    OpsHarness h;
    h.seed_armable_guard("live", "enforce");
    const auto id = h.seed_baseline("Core", {"live"});
    const auto token = h.baselines->get_baseline(id)->updated_at;
    auto read = h.guards->get_rule("live");
    REQUIRE((read.has_value() && read->has_value()));
    auto rule = **read;
    rule.enforcement_mode = "audit";
    REQUIRE(h.guards->update_rule(rule));
    CHECK(h.baselines->get_baseline(id)->updated_at == token);
    BaselineLifecycleInput in;
    in.expected_updated_at = token;
    CHECK(deploy_baseline(h.deps(), id, in).status == Status::Ok);
}

TEST_CASE("deploy_baseline and delete_baseline: a change between the read and the write is a stale "
          "refusal even when the caller sent no token",
          "[pg][guardian_baseline_ops][deploy][delete][precondition]") {
    OpsHarness h;
    h.seed_armable_guard("live");
    h.seed_armable_guard("other");

    // A deploy: the member list changes after the operation read it, so the snapshot it was about
    // to store is not the Baseline's members any more. The write compares the token it read.
    const auto draft = h.seed_baseline("Core", {"live"});
    auto d = h.deps();
    d.attempt_fn = [&] {
        REQUIRE(h.baselines->set_members(draft, {"live", "other"}).has_value());
        return true;
    };
    h.pushes.clear();
    const auto gen = h.generation();
    const auto deployed = deploy_baseline(d, draft);
    CHECK(deployed.status == Status::PreconditionFailed);
    CHECK(deployed.error.starts_with(kBaselineStalePrefix));
    CHECK(h.baselines->get_baseline(draft)->lifecycle == kBaselineDraft);
    CHECK(h.pushes.empty());
    CHECK(h.generation() == gen);
    // The same classification on both transports.
    for (const auto surface : {BaselineSurface::Rest, BaselineSurface::Mcp}) {
        const auto f = baseline_lifecycle_failure(surface, BaselineLifecycleAction::Deploy, draft,
                                                  deployed);
        REQUIRE(f.has_value());
        CHECK(f->kind == BaselineFailureKind::PreconditionFailed);
    }
    // Read again, the deploy applies the members it now sees.
    CHECK(deploy_baseline(h.deps(), draft).status == Status::Ok);

    // A delete of a deployed Baseline: acknowledged, but the row changed after it was read, so it
    // stays and nothing is converged.
    const auto live = h.seed_baseline("Live", {"live"});
    REQUIRE(h.baselines->mark_deployed(live, "[\"live\"]", "bob").has_value());
    auto dd = h.deps();
    dd.attempt_fn = [&] {
        REQUIRE(h.baselines->set_members(live, {"live", "other"}).has_value());
        return true;
    };
    h.pushes.clear();
    const auto gen2 = h.generation();
    const auto removed = delete_baseline(dd, live, acked());
    CHECK(removed.status == Status::PreconditionFailed);
    CHECK(removed.error.starts_with(kBaselineStalePrefix));
    CHECK(h.baselines->get_baseline(live).has_value());
    CHECK(h.pushes.empty());
    CHECK(h.generation() == gen2);
    for (const auto surface : {BaselineSurface::Rest, BaselineSurface::Mcp}) {
        const auto f = baseline_lifecycle_failure(surface, BaselineLifecycleAction::Delete, live,
                                                  removed);
        REQUIRE(f.has_value());
        CHECK(f->kind == BaselineFailureKind::PreconditionFailed);
    }
    // A Baseline removed after the read is a row-gone refusal on both operations, token or not.
    const auto vanish = h.seed_baseline("Vanish", {"live"});
    auto dv = h.deps();
    dv.attempt_fn = [&] {
        REQUIRE(h.baselines->delete_baseline(vanish).has_value());
        return true;
    };
    const auto gone = deploy_baseline(dv, vanish);
    CHECK(gone.status == Status::StoreFailure);
    CHECK(gone.error.starts_with(kBaselineRowGonePrefix));
}

TEST_CASE("delete_baseline: a deployed Baseline needs the acknowledgement, a draft does not",
          "[pg][guardian_baseline_ops][delete][interlock]") {
    OpsHarness h;
    const auto draft = h.seed_baseline("Draft");
    const auto live = h.seed_baseline("Live");
    REQUIRE(h.baselines->mark_deployed(live, "[]", "bob").has_value());
    const auto gen = h.generation();
    h.mutations = 0;

    h.events.clear();
    const auto refused = delete_baseline(h.deps(), live);
    CHECK(refused.status == Status::EmptyRuleSetNotAcknowledged);
    CHECK(refused.was_deployed);
    CHECK(refused.name == "Live");
    CHECK(h.events.empty());
    CHECK(h.baselines->get_baseline(live).has_value());
    CHECK(h.generation() == gen);
    CHECK(h.pushes.empty());
    CHECK(h.mutations == 0);

    // A draft needs none, and does not converge the fleet.
    CHECK(delete_baseline(h.deps(), draft).status == Status::Ok);
    CHECK(h.pushes.empty());
    // An acknowledgement that is not needed is harmless.
    const auto draft2 = h.seed_baseline("Draft2");
    CHECK(delete_baseline(h.deps(), draft2, acked()).status == Status::Ok);

    const auto ok = delete_baseline(h.deps(), live, acked());
    CHECK(ok.status == Status::Ok);
    CHECK(ok.was_deployed);
    CHECK(h.pushes.size() == 1);
}

TEST_CASE("precheck_baseline_lifecycle: the refusals of the operations, without a write or a hook",
          "[pg][guardian_baseline_ops][deploy][delete][precheck]") {
    OpsHarness h;
    h.seed_armable_guard("live", "audit");
    const auto armed = h.seed_baseline("Armed", {"live"});
    const auto empty = h.seed_baseline("Empty");
    const auto live = h.seed_baseline("Live");
    REQUIRE(h.baselines->mark_deployed(live, "[]", "bob").has_value());
    h.mutations = 0;
    h.events.clear();

    const auto ok = precheck_baseline_lifecycle(h.deps(), BaselineLifecycleAction::Deploy, armed, {});
    REQUIRE(ok.has_value());
    CHECK(ok->name == "Armed");
    CHECK(ok->probe.observe_only);
    CHECK(ok->probe.observing_members == 1);
    CHECK(ok->probe.member_state_sha256 ==
          probe_baseline_deploy(h.deps(), armed)->member_state_sha256);
    CHECK(ok->updated_at == h.baselines->get_baseline(armed)->updated_at);

    CHECK(precheck_baseline_lifecycle(h.deps(), BaselineLifecycleAction::Deploy, empty, {})
              .error()
              .status == Status::EmptyRuleSetNotAcknowledged);
    CHECK(precheck_baseline_lifecycle(h.deps(), BaselineLifecycleAction::Deploy, empty, acked())
              .has_value());
    CHECK(precheck_baseline_lifecycle(h.deps(), BaselineLifecycleAction::Delete, live, {})
              .error()
              .status == Status::EmptyRuleSetNotAcknowledged);
    const auto del = precheck_baseline_lifecycle(h.deps(), BaselineLifecycleAction::Delete, live,
                                                 acked());
    REQUIRE(del.has_value());
    CHECK(del->was_deployed);
    // A delete reports the digest of the snapshot it would remove; a draft's is that of "".
    CHECK(del->deployed_snapshot_sha256 == *sha256_hex("[]"));
    const auto draft_del =
        precheck_baseline_lifecycle(h.deps(), BaselineLifecycleAction::Delete, armed, {});
    REQUIRE(draft_del.has_value());
    CHECK(draft_del->deployed_snapshot_sha256 == *sha256_hex(""));
    CHECK(ok->deployed_snapshot_sha256.empty()); // a deploy carries none
    BaselineLifecycleInput stale;
    stale.expected_updated_at = 1;
    CHECK(precheck_baseline_lifecycle(h.deps(), BaselineLifecycleAction::Deploy, armed, stale)
              .error()
              .status == Status::PreconditionFailed);
    CHECK(precheck_baseline_lifecycle(h.deps(), BaselineLifecycleAction::Deploy, "000000000000", {})
              .error()
              .status == Status::NotFound);

    // Nothing was written and no hook ran.
    CHECK(h.events.empty());
    CHECK(h.mutations == 0);
    CHECK(h.baselines->get_baseline(armed)->lifecycle == kBaselineDraft);
}

// ── the closing-row text, the fan-out vocabulary and the failure classifier ─────────────────────

TEST_CASE("baseline_lifecycle_request_summary names only the fields sent",
          "[guardian_baseline_ops][lifecycle_text]") {
    CHECK(baseline_lifecycle_request_summary({}).empty());
    BaselineLifecycleInput in;
    in.expected_updated_at = 17;
    CHECK(baseline_lifecycle_request_summary(in) == "if_match=17");
    in.acknowledge_empty_rule_set = true;
    CHECK(baseline_lifecycle_request_summary(in) == "if_match=17 ack_empty_rule_set=true");
    CHECK(baseline_lifecycle_request_summary(acked()) == "ack_empty_rule_set=true");
}

TEST_CASE("baseline_deploy_audit and baseline_delete_audit word every outcome as the dashboard does",
          "[guardian_baseline_ops][lifecycle_text]") {
    BaselineOpResult r;
    r.name = "Core";
    r.member_count = 4;
    r.push_result = 3;
    auto a = baseline_deploy_audit(r);
    CHECK(a.result == "success");
    CHECK(a.detail == "Core deployed fleet-wide (agents=3, members=4)");
    r.members_sha256 = "abc";
    CHECK(baseline_deploy_audit(r, true).detail ==
          "Core deployed fleet-wide (agents=3, members=4) members_sha256=abc");
    CHECK(baseline_deploy_audit(r).detail == a.detail);
    r.push_result = -2;
    a = baseline_deploy_audit(r);
    CHECK(a.result == "degraded");
    CHECK(a.detail == "Core deployed fleet-wide (a store read degraded - fan-out deferred to "
                      "reconcile, members=4)");
    r.push_result = -1;
    a = baseline_deploy_audit(r);
    CHECK(a.result == "success");
    CHECK(a.detail == "Core deployed fleet-wide (push not wired/failed, members=4)");

    BaselineOpResult d;
    d.name = "Core";
    CHECK(baseline_delete_audit(d).detail == "Core (draft)");
    d.was_deployed = true;
    d.push_result = 2;
    CHECK(baseline_delete_audit(d).detail == "Core (was deployed; reconciled agents=2)");
    d.push_result = -2;
    a = baseline_delete_audit(d);
    CHECK(a.result == "degraded");
    CHECK(a.detail ==
          "Core (was deployed; a store read degraded - fan-out deferred to reconcile)");
    d.push_result = -1;
    a = baseline_delete_audit(d);
    CHECK(a.result == "success");
    CHECK(a.detail == "Core (was deployed; push not wired or failed; fleet not re-converged)");
}

TEST_CASE("the closing rows name the Baseline through audit_token, and a delete or a redeploy adds "
          "its evidence",
          "[guardian_baseline_ops][lifecycle_text][audit_evidence]") {
    BaselineOpResult r;
    r.name = "Core set=1,x\ny";
    r.push_result = 3;
    r.member_count = 2;
    r.members_sha256 = "abc";
    // The stored name cannot spell a field of the row: a space, `=`, `,` or a control byte is `_`.
    CHECK(baseline_deploy_audit(r).detail ==
          "Core_set_1_x_y deployed fleet-wide (agents=3, members=2)");
    CHECK(baseline_deploy_audit(r, true).detail ==
          "Core_set_1_x_y deployed fleet-wide (agents=3, members=2) members_sha256=abc");
    // A first deploy drops nothing and says nothing about it; a redeploy names the count.
    r.was_deployed = true;
    r.dropped_members = 1;
    CHECK(baseline_deploy_audit(r, true).detail ==
          "Core_set_1_x_y deployed fleet-wide (agents=3, members=2) members_sha256=abc dropped=1");
    CHECK(baseline_deploy_audit(r).detail ==
          "Core_set_1_x_y deployed fleet-wide (agents=3, members=2)");

    BaselineOpResult d;
    d.name = "A B";
    d.was_deployed = true;
    d.push_result = 2;
    d.member_count = 2;
    d.members_sha256 = "def";
    CHECK(baseline_delete_audit(d).detail == "A_B (was deployed; reconciled agents=2)");
    CHECK(baseline_delete_audit(d, true).detail ==
          "A_B (was deployed; reconciled agents=2) members=2 members_sha256=def");
    d.members_sha256.clear();
    CHECK(baseline_delete_audit(d, true).detail ==
          "A_B (was deployed; reconciled agents=2) members_sha256=unavailable");
    d.was_deployed = false;
    CHECK(baseline_delete_audit(d, true).detail == "A_B (draft)");
}

TEST_CASE("delete_baseline: a deployed Baseline reports the member count and digest of the snapshot "
          "it withdrew, a draft and an unreadable snapshot report none",
          "[pg][guardian_baseline_ops][delete][audit_evidence]") {
    OpsHarness h;
    h.seed_armable_guard("g.a", "audit");
    h.seed_armable_guard("g.b", "audit");
    const auto id = h.seed_baseline("Dep", {"g.b", "g.a"});
    REQUIRE(deploy_baseline(h.deps(), id, acked()).status == Status::Ok);
    // The live members move after the deploy; the delete reports what was deployed.
    REQUIRE(h.baselines->set_members(id, {"g.a"}).has_value());
    auto r = delete_baseline(h.deps(), id, acked());
    REQUIRE(r.status == Status::Ok);
    CHECK(r.member_count == 2);
    const auto digest = yuzu::server::sha256_hex("g.a\ng.b");
    REQUIRE(digest.has_value());
    CHECK(r.members_sha256 == *digest);
    CHECK(baseline_delete_audit(r, true).detail.ends_with(" members=2 members_sha256=" + *digest));

    const auto draft = h.seed_baseline("Draft", {"g.a"});
    auto dr = delete_baseline(h.deps(), draft, {});
    REQUIRE(dr.status == Status::Ok);
    CHECK(dr.members_sha256.empty());
    CHECK(baseline_delete_audit(dr, true).detail == "Draft (draft)");

    const auto broken = h.seed_baseline("Broken", {"g.a"});
    REQUIRE(deploy_baseline(h.deps(), broken, acked()).status == Status::Ok);
    h.bl_exec("UPDATE baseline_store.baselines SET deployed_snapshot = 'not json' WHERE baseline_id = '" +
              broken + "'");
    auto br = delete_baseline(h.deps(), broken, acked());
    REQUIRE(br.status == Status::Ok);
    CHECK(br.members_sha256.empty());
    CHECK(baseline_delete_audit(br, true).detail.ends_with(" members_sha256=unavailable"));
}

TEST_CASE("deploy_baseline: a redeploy that drops members reports how many in the closing evidence",
          "[pg][guardian_baseline_ops][deploy][audit_evidence]") {
    OpsHarness h;
    h.seed_armable_guard("a.audit", "audit");
    h.seed_armable_guard("b.audit", "audit");
    const auto id = redeploy_candidate(h, "Drop", {"a.audit", "b.audit"}, {"a.audit"});
    const auto r = deploy_baseline(h.deps(), id, waived_call());
    REQUIRE(r.status == Status::Ok);
    CHECK(r.dropped_members == 1);
    CHECK(baseline_deploy_audit(r, true).detail.ends_with(" dropped=1"));
}

TEST_CASE("baseline_fan_out is one vocabulary for both twins", "[guardian_baseline_ops][lifecycle_text]") {
    BaselineOpResult r;
    r.push_result = 5;
    auto f = baseline_fan_out(BaselineLifecycleAction::Deploy, r);
    CHECK(f.token == "dispatched");
    CHECK(f.agents == 5);
    r.push_result = 0;
    CHECK(baseline_fan_out(BaselineLifecycleAction::Deploy, r).token == "dispatched");
    r.push_result = -1;
    f = baseline_fan_out(BaselineLifecycleAction::Deploy, r);
    CHECK(f.token == "not_dispatched");
    CHECK_FALSE(f.agents.has_value());
    r.push_result = -2;
    CHECK(baseline_fan_out(BaselineLifecycleAction::Deploy, r).token == "deferred");
    // A delete of a draft converges nothing; a delete of a deployed Baseline reports the push.
    r.push_result = -1;
    CHECK(baseline_fan_out(BaselineLifecycleAction::Delete, r).token == "not_applicable");
    r.was_deployed = true;
    CHECK(baseline_fan_out(BaselineLifecycleAction::Delete, r).token == "not_dispatched");
    r.push_result = 2;
    f = baseline_fan_out(BaselineLifecycleAction::Delete, r);
    CHECK(f.token == "dispatched");
    CHECK(f.agents == 2);
}

namespace {

constexpr BaselineOpStatus kAllStatuses[] = {
    Status::Ok,
    Status::StoreUnavailable,
    Status::ReadDegraded,
    Status::MemberReadDegraded,
    Status::NotFound,
    Status::Invalid,
    Status::Conflict,
    Status::StoreFailure,
    Status::ActorUnavailable,
    Status::AuditRefused,
    Status::PreconditionFailed,
    Status::OutcomeUnconfirmed,
    Status::PreconditionRequired,
    Status::EmptyRuleSetNotAcknowledged,
    Status::MemberSetChanged,
    Status::ApprovalNowRequired,
};
// A status added to the enum must be added to the list above, and to the table below.
static_assert(static_cast<std::size_t>(Status::ApprovalNowRequired) + 1 == std::size(kAllStatuses));

BaselineOpResult result_of(Status s, std::string error = {}) {
    BaselineOpResult r;
    r.status = s;
    r.error = std::move(error);
    r.rules_total = 7;
    r.rules_read = true;
    r.member_count = 3;
    r.effective_rules = 0;
    return r;
}

struct LifecycleRow {
    Status status;
    std::string error;
    BaselineFailureKind kind;
    bool retryable;
    const char* audit_result;
};

} // namespace

TEST_CASE("baseline_lifecycle_failure classifies every status for both transports and both actions",
          "[guardian_baseline_ops][classifier]") {
    const std::vector<LifecycleRow> table = {
        // A read that faulted before any write: nothing was changed, so a retry is safe.
        {Status::StoreUnavailable, "Baseline store unavailable.", BaselineFailureKind::StoreFault,
         true, "failure"},
        {Status::ReadDegraded, "baseline read degraded", BaselineFailureKind::StoreFault, true,
         "failure"},
        {Status::MemberReadDegraded, "no database connection: x", BaselineFailureKind::StoreFault,
         true, "failure"},
        {Status::NotFound, "no such baseline", BaselineFailureKind::NotFound, false, "denied"},
        {Status::StoreFailure, std::string(kBaselineRowGonePrefix) + " 'x'",
         BaselineFailureKind::NotFound, false, "denied"},
        {Status::StoreFailure, "update failed: boom", BaselineFailureKind::StoreFault, false,
         "failure"},
        {Status::ActorUnavailable, "no acting principal", BaselineFailureKind::ActorUnavailable,
         false, "failure"},
        {Status::PreconditionFailed, std::string(kBaselineStalePrefix) + " baseline_id 'x'",
         BaselineFailureKind::PreconditionFailed, false, "denied"},
        {Status::OutcomeUnconfirmed, std::string(kBaselineOutcomeUnconfirmedPrefix) + " x",
         BaselineFailureKind::OutcomeUnconfirmed, false, "failure"},
        {Status::PreconditionRequired, "precondition required",
         BaselineFailureKind::PreconditionRequired, false, "denied"},
        {Status::EmptyRuleSetNotAcknowledged, "x", BaselineFailureKind::InvalidInput, false,
         "denied"},
        {Status::MemberSetChanged, "x", BaselineFailureKind::InvalidInput, false, "denied"},
        {Status::ApprovalNowRequired, "x", BaselineFailureKind::InvalidInput, false, "denied"},
        {Status::Invalid, "bad", BaselineFailureKind::InvalidInput, false, "denied"},
        {Status::Conflict, std::string(kConflictPrefix) + " taken", BaselineFailureKind::Conflict,
         false, "failure"},
    };
    for (const auto surface : {BaselineSurface::Rest, BaselineSurface::Mcp})
        for (const auto action : {BaselineLifecycleAction::Deploy, BaselineLifecycleAction::Delete})
            for (const auto& row : table) {
                INFO(baseline_op_status_name(row.status) << " rest=" << (surface == BaselineSurface::Rest)
                                                         << " deploy="
                                                         << (action == BaselineLifecycleAction::Deploy));
                const auto f = baseline_lifecycle_failure(surface, action, "0123456789ab",
                                                          result_of(row.status, row.error));
                REQUIRE(f.has_value());
                CHECK(f->kind == row.kind);
                // Only a read that faulted before any write carries retry advice (the table's
                // `retryable`): a refused or unconfirmed write may have taken effect, and a
                // ticketed call has spent its approval, so the caller reads the Baseline first.
                CHECK(f->retryable == row.retryable);
                CHECK(f->audit_result == row.audit_result);
                CHECK(f->audit_target == "0123456789ab");
                CHECK_FALSE(f->message.empty());
                CHECK_FALSE(f->audit_detail.empty());
                // A store's own text never reaches the caller of a fault.
                if (f->kind == BaselineFailureKind::StoreFault) {
                    CHECK(f->message.find("boom") == std::string::npos);
                    CHECK(f->message.find("no database connection") == std::string::npos);
                }
            }
}

TEST_CASE("baseline_lifecycle_failure leaves no status unclassified",
          "[guardian_baseline_ops][classifier]") {
    for (const auto status : kAllStatuses) {
        const auto name = std::string(baseline_op_status_name(status));
        CHECK(name != "unknown");
        for (const auto surface : {BaselineSurface::Rest, BaselineSurface::Mcp})
            for (const auto action : {BaselineLifecycleAction::Deploy,
                                      BaselineLifecycleAction::Delete}) {
                const auto f = baseline_lifecycle_failure(surface, action, "", result_of(status));
                // Only a success and an attempt row the caller already answered have no failure.
                CHECK(f.has_value() == (status != Status::Ok && status != Status::AuditRefused));
            }
    }
}

TEST_CASE("baseline_lifecycle_failure words the interlock refusal for the action and the surface",
          "[guardian_baseline_ops][classifier]") {
    const auto r = result_of(Status::EmptyRuleSetNotAcknowledged);
    const auto rest_deploy =
        *baseline_lifecycle_failure(BaselineSurface::Rest, BaselineLifecycleAction::Deploy, "id", r);
    CHECK(rest_deploy.message.find("rules=7, members=3, effective=0") != std::string::npos);
    CHECK(rest_deploy.remediation.find("acknowledge_empty_rule_set: true") != std::string::npos);
    CHECK(rest_deploy.audit_detail == "empty rule set not acknowledged rules=7 members=3 effective=0");
    const auto mcp_deploy =
        *baseline_lifecycle_failure(BaselineSurface::Mcp, BaselineLifecycleAction::Deploy, "id", r);
    CHECK(mcp_deploy.remediation.find("acknowledge_empty_rule_set true") != std::string::npos);
    const auto rest_delete =
        *baseline_lifecycle_failure(BaselineSurface::Rest, BaselineLifecycleAction::Delete, "id", r);
    CHECK(rest_delete.message.find("deployed") != std::string::npos);
    CHECK(rest_delete.remediation.find("acknowledge_empty_rule_set=true") != std::string::npos);
    CHECK(rest_delete.audit_detail == "deployed baseline delete not acknowledged");
    const auto mcp_delete =
        *baseline_lifecycle_failure(BaselineSurface::Mcp, BaselineLifecycleAction::Delete, "id", r);
    CHECK(mcp_delete.remediation.find("acknowledge_empty_rule_set true") != std::string::npos);
    // The stale-token advice names the surface's own read and header.
    const auto stale = result_of(Status::PreconditionFailed, std::string(kBaselineStalePrefix));
    CHECK(baseline_lifecycle_failure(BaselineSurface::Rest, BaselineLifecycleAction::Deploy, "id", stale)
              ->remediation.find("If-Match") != std::string::npos);
    CHECK(baseline_lifecycle_failure(BaselineSurface::Mcp, BaselineLifecycleAction::Delete, "id", stale)
              ->remediation.find("if_match") != std::string::npos);
}

// ── read_baseline_view / baseline_view_json ────────────────────────────────────────────────────

TEST_CASE("read_baseline_view: a draft reads back with sorted members and no redeploy",
          "[pg][guardian_baseline_ops][view]") {
    OpsHarness h;
    h.seed_guard("g.b");
    h.seed_guard("g.a");
    const auto id = h.seed_baseline("Core", {"g.b", "g.a"});

    auto v = read_baseline_view(h.deps(), id);
    REQUIRE(v.has_value());
    REQUIRE(v->has_value());
    CHECK((*v)->baseline_id == id);
    CHECK((*v)->name == "Core");
    CHECK((*v)->description == "seed");
    CHECK((*v)->lifecycle == "draft");
    CHECK((*v)->member_rule_ids == std::vector<std::string>{"g.a", "g.b"});
    CHECK_FALSE((*v)->members_changed_since_deploy);
    CHECK_FALSE((*v)->redeploy_required);

    auto j = baseline_view_json(**v);
    // The version token is a stamp of the moment the row was written: pinned as present and equal
    // to the stored one, then taken out of the byte-for-byte comparison.
    REQUIRE(j.contains("updated_at"));
    CHECK(j["updated_at"].get<std::int64_t>() == (*v)->updated_at);
    CHECK((*v)->updated_at > 0);
    j.erase("updated_at");
    CHECK(j.dump() ==
          std::string(R"({"baseline_id":")") + id +
              R"(","name":"Core","description":"seed","lifecycle":"draft",)" +
              R"("member_rule_ids":["g.a","g.b"],"members_changed_since_deploy":false,)" +
              R"("redeploy_required":false})");
}

TEST_CASE("read_baseline_view: a deployed Baseline whose members changed needs a re-deploy",
          "[pg][guardian_baseline_ops][view]") {
    OpsHarness h;
    h.seed_guard("g.a");
    h.seed_guard("g.b");
    const auto id = h.seed_baseline("Core", {"g.a"});
    REQUIRE(deploy_baseline(h.deps(), id, acked()).status == Status::Ok);

    auto in_sync = read_baseline_view(h.deps(), id);
    REQUIRE(in_sync.has_value());
    CHECK((*in_sync)->lifecycle == "deployed");
    CHECK_FALSE((*in_sync)->members_changed_since_deploy);
    CHECK_FALSE((*in_sync)->redeploy_required);

    BaselineWriteInput in;
    in.member_rule_ids = std::vector<std::string>{"g.a", "g.b"};
    REQUIRE(update_baseline(h.deps(), id, in).status == Status::Ok);
    auto changed = read_baseline_view(h.deps(), id);
    REQUIRE(changed.has_value());
    CHECK((*changed)->members_changed_since_deploy);
    CHECK((*changed)->redeploy_required);
    // An edit never changes the lifecycle.
    CHECK((*changed)->lifecycle == "deployed");
}

TEST_CASE("read_baseline_view: an unreadable snapshot needs a re-deploy but is not a member change",
          "[pg][guardian_baseline_ops][view]") {
    OpsHarness h;
    h.seed_guard("g.a");
    const auto id = h.seed_baseline("Core", {"g.a"});
    h.bl_exec("UPDATE baseline_store.baselines SET lifecycle = 'deployed', deployed_snapshot = '' "
              "WHERE baseline_id = '" +
              id + "'");
    auto v = read_baseline_view(h.deps(), id);
    REQUIRE(v.has_value());
    REQUIRE(v->has_value());
    CHECK((*v)->redeploy_required);
    CHECK_FALSE((*v)->members_changed_since_deploy);
}

TEST_CASE("read_baseline_view: unknown id, unwired store and a degraded read",
          "[pg][guardian_baseline_ops][view]") {
    OpsHarness h;
    const auto id = h.seed_baseline("Core");

    auto missing = read_baseline_view(h.deps(), "000000000000");
    REQUIRE(missing.has_value());
    CHECK_FALSE(missing->has_value());

    auto d = h.deps();
    d.baselines = nullptr;
    auto unwired = read_baseline_view(d, id);
    REQUIRE_FALSE(unwired.has_value());
    CHECK(unwired.error() == kBaselineStoreUnavailableMessage);

    h.bl_db->drop_now();
    auto degraded = read_baseline_view(h.deps(), id);
    REQUIRE_FALSE(degraded.has_value());
}

// ── update_baseline writes only what the input names ────────────────────────────────────────────

TEST_CASE("update_baseline: an update that sends no name leaves the name column alone",
          "[pg][guardian_baseline_ops][update][baseline_write]") {
    OpsHarness h;
    const auto id = h.seed_baseline("Old");
    // The Baseline is renamed after the operation's read and before its write. The update below
    // sends no name, so it writes no name column.
    auto d = h.deps();
    d.attempt_fn = [&]() {
        REQUIRE(h.baselines
                    ->update_baseline_atomic(id, std::string{"Other"}, std::nullopt, "bob",
                                             std::nullopt)
                    .has_value());
        return true;
    };
    BaselineWriteInput in;
    in.description = "new text";
    const auto r = update_baseline(d, id, in);
    REQUIRE(r.status == Status::Ok);
    const auto b = h.baselines->get_baseline(id);
    REQUIRE(b.has_value());
    CHECK(b->name == "Other");
    CHECK(b->description == "new text");
    CHECK(b->updated_by == "alice");
    // The name the row held when this update's write took it, answered by that same write.
    CHECK(r.prev_name == "Other");
    CHECK(r.name == "Other");
    CHECK(baseline_success_detail(BaselineWriteMode::Update, r).find("name=Other ") !=
          std::string::npos);
}

TEST_CASE("update_baseline: prev_name is the name the row held at write time, with a name sent",
          "[pg][guardian_baseline_ops][update][baseline_write]") {
    OpsHarness h;
    const auto id = h.seed_baseline("Old");
    auto d = h.deps();
    d.attempt_fn = [&]() {
        REQUIRE(h.baselines
                    ->update_baseline_atomic(id, std::string{"Other"}, std::nullopt, "bob",
                                             std::nullopt)
                    .has_value());
        return true;
    };
    const auto r = update_baseline(d, id, named("Final"));
    REQUIRE(r.status == Status::Ok);
    CHECK(r.prev_name == "Other");
    CHECK(r.name == "Final");
    CHECK(baseline_success_detail(BaselineWriteMode::Update, r).find("prev_name=Other ") !=
          std::string::npos);
    CHECK(h.baselines->get_baseline(id)->name == "Final");
}

TEST_CASE("update_baseline: a name that was never sent cannot collide with another Baseline",
          "[pg][guardian_baseline_ops][update][baseline_write]") {
    OpsHarness h;
    const auto id = h.seed_baseline("Old");
    h.seed_baseline("Taken");
    // The row read holds "Old"; it is renamed to "Moved" and a third Baseline then takes "Old".
    // An update that sends only a description writes no name, so it cannot conflict.
    auto d = h.deps();
    d.attempt_fn = [&]() {
        REQUIRE(h.baselines
                    ->update_baseline_atomic(id, std::string{"Moved"}, std::nullopt, "bob",
                                             std::nullopt)
                    .has_value());
        h.seed_baseline("Old");
        return true;
    };
    BaselineWriteInput in;
    in.description = "d";
    CHECK(update_baseline(d, id, in).status == Status::Ok);
    CHECK(h.baselines->get_baseline(id)->name == "Moved");
}

// ── reported counts and the member digest ───────────────────────────────────────────────────────

TEST_CASE("update_baseline: the count is the distinct ids stored and an untouched list is not a count",
          "[pg][guardian_baseline_ops][update][baseline_write]") {
    OpsHarness h;
    h.seed_guard("g.a");
    h.seed_guard("g.b");
    const auto id = h.seed_baseline("B", {"g.a"});

    BaselineWriteInput in;
    in.description = "no members sent";
    auto r = update_baseline(h.deps(), id, in);
    REQUIRE(r.status == Status::Ok);
    CHECK_FALSE(r.members_written);
    CHECK(r.members_sha256.empty());
    CHECK(baseline_success_detail(BaselineWriteMode::Update, r).find("members=unchanged") !=
          std::string::npos);

    in = {};
    in.member_rule_ids = std::vector<std::string>{"g.b", "g.a", "g.b", "g.a", "g.b"};
    r = update_baseline(h.deps(), id, in);
    REQUIRE(r.status == Status::Ok);
    CHECK(r.members_written);
    CHECK(r.member_count == 2);
    const auto digest = yuzu::server::sha256_hex("g.a\ng.b");
    REQUIRE(digest.has_value());
    CHECK(r.members_sha256 == *digest);
    CHECK(baseline_success_detail(BaselineWriteMode::Update, r) ==
          "name=B members=2 members_sha256=" + *digest + " prev_name=B deployed=false");

    in = {};
    in.member_rule_ids = std::vector<std::string>{};
    r = update_baseline(h.deps(), id, in);
    REQUIRE(r.status == Status::Ok);
    CHECK(r.members_written);
    CHECK(r.member_count == 0); // an explicit clear is a count of zero, not "unchanged"
    CHECK(baseline_success_detail(BaselineWriteMode::Update, r).find("members=0 ") !=
          std::string::npos);
}

// ── the optional version precondition ───────────────────────────────────────────────────────────

TEST_CASE("parse_baseline_if_match accepts the digits, quoted or bare, and nothing else",
          "[guardian_baseline_ops][parse][baseline_write]") {
    CHECK(parse_baseline_if_match("1798118401").value() == 1798118401);
    CHECK(parse_baseline_if_match("\"1798118401\"").value() == 1798118401);
    CHECK(parse_baseline_if_match("  42 ").value() == 42);
    for (const char* bad : {"", "   ", "*", "W/\"5\"", "1,2", "\"1\",\"2\"", "-1", "+1", "1.5", "abc",
                            "\"\"", "1234567890123456789", "0x10", "\"5"}) {
        INFO(bad);
        auto r = parse_baseline_if_match(bad);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().starts_with("If-Match"));
    }
    // The text never echoes the value, and the field name is the caller's own spelling.
    auto r = parse_baseline_if_match("secret-token", "if_match");
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().starts_with("if_match"));
    CHECK(r.error().find("secret-token") == std::string::npos);
}

TEST_CASE("update_baseline: a matching If-Match applies, a stale one is refused before any hook",
          "[pg][guardian_baseline_ops][update][baseline_write]") {
    OpsHarness h;
    const auto id = h.seed_baseline("Old");
    const auto token = h.baselines->get_baseline(id)->updated_at;

    auto in = named("New");
    in.expected_updated_at = token + 100; // not the stored stamp
    auto r = update_baseline(h.deps(), id, in);
    CHECK(r.status == Status::PreconditionFailed);
    CHECK(r.error.starts_with(kBaselineStalePrefix));
    CHECK(h.events.empty()); // no actor lookup and no attempted row was spent on it
    CHECK(h.baselines->get_baseline(id)->name == "Old");
    CHECK(h.mutations == 0);

    in.expected_updated_at = token;
    r = update_baseline(h.deps(), id, in);
    CHECK(r.status == Status::Ok);
    CHECK(h.baselines->get_baseline(id)->name == "New");
    // The token moved: the same token is now stale.
    CHECK(h.baselines->get_baseline(id)->updated_at > token);
    r = update_baseline(h.deps(), id, in);
    CHECK(r.status == Status::PreconditionFailed);
}

TEST_CASE("update_baseline: the compare is part of the first write, so a change after the read is refused",
          "[pg][guardian_baseline_ops][update][baseline_write]") {
    OpsHarness h;
    h.seed_guard("g1");
    const auto id = h.seed_baseline("Old", {"g1"});
    const auto token = h.baselines->get_baseline(id)->updated_at;
    // The read sees the token the caller holds; between the read and the write another editor
    // lands a change. The check made at the read passes, so only the write's own compare can
    // refuse this one.
    auto d = h.deps();
    d.attempt_fn = [&]() {
        h.events.push_back("attempt");
        REQUIRE(h.baselines
                    ->update_baseline_atomic(id, std::nullopt, std::string{"theirs"}, "bob",
                                             std::nullopt)
                    .has_value());
        return true;
    };
    auto in = named("Mine");
    in.member_rule_ids = std::vector<std::string>{}; // would clear the members if it got through
    in.expected_updated_at = token;
    const auto r = update_baseline(d, id, in);
    CHECK(r.status == Status::PreconditionFailed);
    CHECK(r.error.starts_with(kBaselineStalePrefix));
    const auto b = h.baselines->get_baseline(id);
    REQUIRE(b.has_value());
    CHECK(b->name == "Old");             // nothing of the refused update was written
    CHECK(b->description == "theirs");   // the other editor's change stands
    CHECK(h.baselines->get_members(id) == std::vector<std::string>{"g1"});
}

TEST_CASE("update_baseline: without If-Match the later write wins and keeps the other editor's columns",
          "[pg][guardian_baseline_ops][update][baseline_write]") {
    OpsHarness h;
    const auto id = h.seed_baseline("Old");
    auto d = h.deps();
    d.attempt_fn = [&]() {
        REQUIRE(h.baselines
                    ->update_baseline_atomic(id, std::nullopt, std::string{"theirs"}, "bob",
                                             std::nullopt)
                    .has_value());
        return true;
    };
    const auto r = update_baseline(d, id, named("Mine")); // no precondition
    CHECK(r.status == Status::Ok);
    const auto b = h.baselines->get_baseline(id);
    CHECK(b->name == "Mine");
    CHECK(b->description == "theirs"); // a column this update did not send is not written
}

TEST_CASE("update_baseline: a row deleted after the read is NotFound with or without If-Match",
          "[pg][guardian_baseline_ops][update][baseline_write]") {
    OpsHarness h;
    const auto id = h.seed_baseline("Old");
    const auto token = h.baselines->get_baseline(id)->updated_at;
    auto d = h.deps();
    d.attempt_fn = [&]() {
        REQUIRE(h.baselines->delete_baseline(id).has_value());
        return true;
    };
    auto in = named("New");
    in.expected_updated_at = token;
    const auto r = update_baseline(d, id, in);
    CHECK(r.status == Status::StoreFailure);
    CHECK(r.error.starts_with(kBaselineRowGonePrefix));
    const auto f = baseline_failure(BaselineSurface::Rest, BaselineWriteMode::Update, id, r);
    REQUIRE(f.has_value());
    CHECK(f->kind == BaselineFailureKind::NotFound);
}

TEST_CASE("update_baseline: a refused commit is outcome unconfirmed",
          "[pg][guardian_baseline_ops][update][baseline_write][fault]") {
    OpsHarness h;
    const auto id = h.seed_baseline("Old", {"r1"});
    h.seed_guard("r2");
    auto d = h.deps();
    // Every statement of the write succeeds and the commit itself is refused: the write reached
    // its commit point and cannot say whether it took effect.
    yuzu::test::install_baseline_commit_fault(h.bl_db->dsn());
    auto in = named("New");
    in.member_rule_ids = std::vector<std::string>{"r2"};
    const auto r = update_baseline(d, id, in);
    CHECK(r.status == Status::OutcomeUnconfirmed);
    CHECK(r.error.starts_with(kBaselineOutcomeUnconfirmedPrefix));
    CHECK(h.mutations == 0);
    for (const auto surface : {BaselineSurface::Rest, BaselineSurface::Mcp}) {
        const auto f = baseline_failure(surface, BaselineWriteMode::Update, id, r);
        REQUIRE(f.has_value());
        CHECK(f->kind == BaselineFailureKind::OutcomeUnconfirmed);
        CHECK(f->message == "the outcome is not confirmed; read the Baseline before repeating");
        CHECK(f->message.find("nothing was changed") == std::string::npos);
        CHECK(f->audit_result == "failure");
        CHECK(f->audit_detail == "outcome unconfirmed");
        CHECK_FALSE(f->retryable);
        CHECK(f->remediation.find(surface == BaselineSurface::Rest ? "GET " : "get_guardian_baseline") !=
              std::string::npos);
    }
}

TEST_CASE("update_baseline: a failure before the transaction begins is a retryable store fault",
          "[pg][guardian_baseline_ops][update][baseline_write][fault]") {
    OpsHarness h;
    const auto id = h.seed_baseline("Old");
    auto d = h.deps();
    // The store goes away after the operation's read and before its write: no connection can be
    // leased or BEGIN fails, nothing ran, and the caller may simply retry.
    d.attempt_fn = [&]() {
        h.bl_db->drop_now();
        return true;
    };
    const auto r = update_baseline(d, id, named("New"));
    CHECK(r.status == Status::StoreFailure);
    CHECK_FALSE(r.error.starts_with(kBaselineOutcomeUnconfirmedPrefix));
    for (const auto surface : {BaselineSurface::Rest, BaselineSurface::Mcp}) {
        const auto f = baseline_failure(surface, BaselineWriteMode::Update, id, r);
        REQUIRE(f.has_value());
        CHECK(f->kind == BaselineFailureKind::StoreFault);
        CHECK(f->retryable);
        CHECK(f->audit_result == "failure");
        CHECK(f->audit_detail == "store unavailable");
    }
}

TEST_CASE("update_baseline: a lock timeout and a failed statement are retryable store faults",
          "[pg][guardian_baseline_ops][update][baseline_write][fault]") {
    OpsHarness h;
    const auto id = h.seed_baseline("Old", {"r1"});
    h.seed_guard("r2");
    // A second store on the same database whose connections give up on a lock quickly.
    yuzu::server::pg::PgPool quick{
        {.conninfo = h.bl_db->dsn(), .size = 2, .lock_timeout_ms = 300}};
    REQUIRE(quick.valid());
    BaselineStore quick_store{quick};
    REQUIRE(quick_store.is_open());
    auto d = h.deps();
    d.baselines = &quick_store;

    const auto expect_store_fault = [&](const BaselineOpResult& r) {
        CHECK(r.status == Status::StoreFailure);
        for (const auto surface : {BaselineSurface::Rest, BaselineSurface::Mcp}) {
            const auto f = baseline_failure(surface, BaselineWriteMode::Update, id, r);
            REQUIRE(f.has_value());
            CHECK(f->kind == BaselineFailureKind::StoreFault);
            CHECK(f->retryable);
            CHECK(f->audit_detail == "store unavailable");
        }
    };
    {
        // Another session holds the row lock: the update's first statement hits the timeout.
        yuzu::server::pg::PgConn holder{PQconnectdb(h.bl_db->dsn().c_str())};
        REQUIRE(PQstatus(holder.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult begin{PQexec(holder.get(), "BEGIN")};
        REQUIRE(begin.ok());
        yuzu::server::pg::PgResult lock{PQexec(
            holder.get(), ("SELECT 1 FROM baseline_store.baselines WHERE baseline_id = '" + id +
                           "' FOR UPDATE")
                              .c_str())};
        REQUIRE(lock.status() == PGRES_TUPLES_OK);
        const auto r = update_baseline(d, id, named("New"));
        expect_store_fault(r);
        CHECK(r.error.find("lock timeout") != std::string::npos);
    }
    // A statement the database refuses (the member table is gone).
    h.bl_exec("ALTER TABLE baseline_store.baseline_rules RENAME TO yuzu_test_gone");
    auto in = named("Newer");
    in.member_rule_ids = std::vector<std::string>{"r2"};
    expect_store_fault(update_baseline(d, id, in));
    CHECK(h.mutations == 0);
}

TEST_CASE("update_baseline: the causes known to roll back keep their own answers",
          "[pg][guardian_baseline_ops][update][baseline_write]") {
    OpsHarness h;
    const auto id = h.seed_baseline("Old");
    h.seed_baseline("Taken");
    CHECK(update_baseline(h.deps(), id, named("Taken")).status == Status::Conflict);
    auto in = named("New");
    in.expected_updated_at = 1;
    CHECK(update_baseline(h.deps(), id, in).status == Status::PreconditionFailed);
    CHECK(update_baseline(h.deps(), "000000000000", named("New")).status == Status::NotFound);
}

// ── baseline_failure: every status on both surfaces, and each store error string ────────────────

namespace {

BaselineOpResult result_with(Status s, std::string error = {}) {
    BaselineOpResult r;
    r.status = s;
    r.error = std::move(error);
    r.baseline_id = "0123456789ab";
    return r;
}

} // namespace

TEST_CASE("baseline_failure: each status maps to one kind, row result and retry flag on both surfaces",
          "[guardian_baseline_ops][failure][baseline_write]") {
    struct Row {
        Status status;
        std::string error;
        std::optional<BaselineFailureKind> kind; // nullopt: no failure to describe
        const char* audit_result;
        bool retryable;
    };
    using K = BaselineFailureKind;
    const std::vector<Row> rows{
        {Status::Ok, "", std::nullopt, "", false},
        {Status::AuditRefused, "", std::nullopt, "", false},
        {Status::Invalid, "Name is required.", K::InvalidInput, "denied", false},
        {Status::NotFound, "no such baseline", K::NotFound, "denied", false},
        {Status::PreconditionFailed, "precondition failed: x", K::PreconditionFailed, "denied",
         false},
        {Status::Conflict, std::string(kConflictPrefix) + " baseline name 'x' already exists",
         K::Conflict, "failure", false},
        {Status::StoreFailure, "update failed: boom", K::StoreFault, "failure", true},
        // Store texts that changed nothing and may be retried: a transaction that never began, a
        // lock timeout (55P03) and a deadlock victim (40P01).
        {Status::StoreFailure, "transaction did not start: no connection", K::StoreFault, "failure",
         true},
        {Status::StoreFailure, "update failed: ERROR:  canceling statement due to lock timeout",
         K::StoreFault, "failure", true},
        {Status::StoreFailure, "update failed: ERROR:  deadlock detected", K::StoreFault, "failure",
         true},
        {Status::StoreUnavailable, "database not open", K::StoreFault, "failure", true},
        {Status::ReadDegraded, "baseline read degraded", K::StoreFault, "failure", true},
        {Status::MemberReadDegraded, "query failed", K::StoreFault, "failure", true},
        {Status::ActorUnavailable, "no acting principal", K::ActorUnavailable, "failure", false},
        {Status::OutcomeUnconfirmed,
         std::string(kBaselineOutcomeUnconfirmedPrefix) +
             " the transaction did not report completion",
         K::OutcomeUnconfirmed, "failure", false},
        {Status::StoreFailure, "insert member failed: boom", K::StoreFault, "failure", true},
        {Status::PreconditionRequired, "precondition required", K::PreconditionRequired, "denied",
         false},
        // Statuses of a deploy and a delete: a create and an update never return them, and
        // `baseline_lifecycle_failure` describes them. They still classify as a refusal.
        {Status::EmptyRuleSetNotAcknowledged, "x", K::InvalidInput, "denied", false},
        {Status::MemberSetChanged, "x", K::InvalidInput, "denied", false},
        {Status::ApprovalNowRequired, "x", K::InvalidInput, "denied", false},
    };
    // Every status and every kind has a row: a new enumerator that names a token (see
    // baseline_op_status_name, baseline_failure_kind_name) fails here until the table covers it.
    std::size_t statuses = 0;
    while (baseline_op_status_name(static_cast<Status>(statuses)) != "unknown")
        ++statuses;
    std::size_t kinds = 0;
    while (baseline_failure_kind_name(static_cast<K>(kinds)) != "unknown")
        ++kinds;
    std::set<int> statuses_covered, kinds_covered;
    for (const auto& row : rows) {
        statuses_covered.insert(static_cast<int>(row.status));
        if (row.kind)
            kinds_covered.insert(static_cast<int>(*row.kind));
    }
    CHECK(statuses_covered.size() == statuses);
    CHECK(kinds_covered.size() == kinds);
    for (const auto surface : {BaselineSurface::Rest, BaselineSurface::Mcp}) {
        for (const auto mode : {BaselineWriteMode::Create, BaselineWriteMode::Update}) {
            for (const auto& row : rows) {
                INFO(baseline_op_status_name(row.status));
                const auto f = baseline_failure(surface, mode, "0123456789ab",
                                                result_with(row.status, row.error));
                if (!row.kind) {
                    CHECK_FALSE(f.has_value());
                    continue;
                }
                REQUIRE(f.has_value());
                CHECK(f->kind == *row.kind);
                CHECK(f->audit_result == row.audit_result);
                CHECK(f->retryable == row.retryable);
                CHECK_FALSE(f->message.empty());
                CHECK_FALSE(f->audit_detail.empty());
            }
        }
    }
}

TEST_CASE("baseline_failure: the row-gone text is NotFound for an update only",
          "[guardian_baseline_ops][failure][baseline_write]") {
    const std::string gone = std::string(kBaselineRowGonePrefix) + " '0123456789ab'";
    for (const auto surface : {BaselineSurface::Rest, BaselineSurface::Mcp}) {
        const auto upd = baseline_failure(surface, BaselineWriteMode::Update, "0123456789ab",
                                          result_with(Status::StoreFailure, gone));
        REQUIRE(upd.has_value());
        CHECK(upd->kind == BaselineFailureKind::NotFound);
        CHECK(upd->audit_detail == "baseline removed during the request");
        // Any other store text is a fault, including one that merely mentions the prefix.
        const auto other = baseline_failure(surface, BaselineWriteMode::Update, "0123456789ab",
                                            result_with(Status::StoreFailure, "x " + gone));
        REQUIRE(other.has_value());
        CHECK(other->kind == BaselineFailureKind::StoreFault);
        // A create never meets a row that is gone (its row is inserted in the same transaction),
        // so the same text on a create is a plain store fault.
        const auto created = baseline_failure(surface, BaselineWriteMode::Create, "",
                                              result_with(Status::StoreFailure, gone));
        REQUIRE(created.has_value());
        CHECK(created->kind == BaselineFailureKind::StoreFault);
    }
}

TEST_CASE("the store's own refusal texts classify the way the operations read them",
          "[pg][guardian_baseline_ops][failure][baseline_write]") {
    OpsHarness h;
    const auto id = h.seed_baseline("A");
    h.seed_baseline("B");
    // Each store error string the update path can meet, produced by the store itself.
    SECTION("unknown id") {
        auto rn = h.baselines->update_baseline_atomic("ffffffffffff", std::string{"x"},
                                                      std::nullopt, "u", std::nullopt);
        REQUIRE_FALSE(rn.has_value());
        CHECK(rn.error().starts_with(kBaselineRowGonePrefix));
        auto ms = h.baselines->set_members("ffffffffffff", {});
        REQUIRE_FALSE(ms.has_value());
        CHECK(ms.error().starts_with(kBaselineRowGonePrefix));
        auto mk = h.baselines->mark_deployed("ffffffffffff", "[]", "u");
        REQUIRE_FALSE(mk.has_value());
        CHECK(mk.error().starts_with(kBaselineRowGonePrefix));
        CHECK(h.baselines->delete_baseline("ffffffffffff").error().starts_with(kBaselineRowGonePrefix));
    }
    SECTION("name collision") {
        auto rn = h.baselines->update_baseline_atomic(id, std::string{"B"}, std::nullopt, "u",
                                                      std::nullopt);
        REQUIRE_FALSE(rn.has_value());
        CHECK(is_conflict_error(rn.error()));
    }
    SECTION("stale token") {
        auto rn = h.baselines->update_baseline_atomic(
            id, std::string{"C"}, std::nullopt, "u", std::nullopt,
            h.baselines->get_baseline(id)->updated_at + 5);
        REQUIRE_FALSE(rn.has_value());
        CHECK(rn.error().starts_with(kBaselineStalePrefix));
        CHECK_FALSE(is_conflict_error(rn.error()));
    }
}

// ── the update is one transaction ────────────────────────────────────────────────────────────────

TEST_CASE("update_baseline: a stale token leaves the name, description and members untouched",
          "[pg][guardian_baseline_ops][update][baseline_write]") {
    OpsHarness h;
    h.seed_guard("g1");
    h.seed_guard("g2");
    const auto id = h.seed_baseline("Old", {"g1"});
    const auto token = h.baselines->get_baseline(id)->updated_at;
    const auto description = h.baselines->get_baseline(id)->description;
    // Another editor changes the members after this caller read.
    REQUIRE(h.baselines->set_members(id, {"g1", "g2"}).has_value());
    auto in = named("New");
    in.description = "text";
    in.member_rule_ids = std::vector<std::string>{};
    in.expected_updated_at = token;
    const auto r = update_baseline(h.deps(), id, in);
    CHECK(r.status == Status::PreconditionFailed);
    const auto b = h.baselines->get_baseline(id);
    CHECK(b->name == "Old");
    CHECK(b->description == description);
    CHECK(h.baselines->get_members(id) == std::vector<std::string>{"g1", "g2"});
}

TEST_CASE("update_baseline: an edit that lands between the read and the write is refused whole",
          "[pg][guardian_baseline_ops][update][baseline_write]") {
    OpsHarness h;
    h.seed_guard("g1");
    h.seed_guard("g2");
    const auto id = h.seed_baseline("Old", {"g1"});
    const auto token = h.baselines->get_baseline(id)->updated_at;
    auto d = h.deps();
    d.attempt_fn = [&]() {
        REQUIRE(h.baselines->set_members(id, {"g2"}).has_value()); // moves the token
        return true;
    };
    auto in = named("New");
    in.member_rule_ids = std::vector<std::string>{"g1", "g2"};
    in.expected_updated_at = token;
    const auto r = update_baseline(d, id, in);
    CHECK(r.status == Status::PreconditionFailed);
    CHECK(h.baselines->get_baseline(id)->name == "Old");
    CHECK(h.baselines->get_members(id) == std::vector<std::string>{"g2"});
}

TEST_CASE("update_baseline: a row deleted mid-request is not found and nothing is written",
          "[pg][guardian_baseline_ops][update][baseline_write]") {
    OpsHarness h;
    h.seed_guard("g1");
    const auto id = h.seed_baseline("Old");
    auto d = h.deps();
    d.attempt_fn = [&]() {
        REQUIRE(h.baselines->delete_baseline(id).has_value());
        return true;
    };
    auto in = named("New");
    in.member_rule_ids = std::vector<std::string>{"g1"};
    const auto r = update_baseline(d, id, in);
    CHECK(r.status == Status::StoreFailure);
    CHECK(r.error.starts_with(kBaselineRowGonePrefix));
    CHECK(h.baselines->get_members(id).empty());
    const auto f = baseline_failure(BaselineSurface::Rest, BaselineWriteMode::Update, id, r);
    REQUIRE(f.has_value());
    CHECK(f->kind == BaselineFailureKind::NotFound);
}

TEST_CASE("update_baseline: the mutation hook fires only for a deployed Baseline",
          "[pg][guardian_baseline_ops][update][baseline_write]") {
    OpsHarness h;
    h.seed_guard("g1");
    const auto draft = h.seed_baseline("Draft");
    const auto live = h.seed_baseline("Live", {"g1"});
    REQUIRE(h.baselines->mark_deployed(live, R"(["g1"])", "carol").has_value());
    h.mutations = 0;
    BaselineWriteInput in;
    in.description = "x";
    REQUIRE(update_baseline(h.deps(), draft, in).status == Status::Ok);
    CHECK(h.mutations == 0);
    const auto r = update_baseline(h.deps(), live, in);
    REQUIRE(r.status == Status::Ok);
    CHECK(r.was_deployed);
    CHECK(h.mutations == 1);
}

// ── name rules, the unknown-id echo and the small pure helpers ─────────────────────────────────

TEST_CASE("parse_baseline_write: a name holds no ASCII control byte and is not blank",
          "[guardian_baseline_ops][parse][baseline_write]") {
    const auto name_err = [](const std::string& name) {
        auto r = parse_baseline_write(json{{"name", name}}, BaselineWriteMode::Create);
        return r ? std::string{} : r.error();
    };
    // Every byte below 0x20 and DEL is refused, wherever it sits.
    for (const char c : {'\x00', '\x01', '\t', '\n', '\r', '\x1b', '\x1f', '\x7f'}) {
        INFO("byte " << static_cast<int>(static_cast<unsigned char>(c)));
        CHECK(name_err(std::string("a") + c + "b") == "name must not contain control characters");
        CHECK(name_err(std::string(1, c)) == "name must not contain control characters");
    }
    // Only spaces is blank; a name with a visible character is not.
    CHECK(name_err(" ") == "name must not be blank");
    CHECK(name_err("     ") == "name must not be blank");
    CHECK(name_err(" a ").empty());
    CHECK(name_err("a b").empty());
    // High bytes (UTF-8) and 0x7e are not control bytes.
    CHECK(name_err("caf\xC3\xA9").empty());
    CHECK(name_err("~").empty());
    // The rule applies on update too.
    CHECK_FALSE(parse_baseline_write(json{{"name", "a\x7f"}}, BaselineWriteMode::Update));
    CHECK_FALSE(parse_baseline_write(json{{"name", "  "}}, BaselineWriteMode::Update));
}

TEST_CASE("parse_baseline_write: a member id is a valid rule id and the error text is unchanged",
          "[guardian_baseline_ops][parse][baseline_write]") {
    const std::string expected = "each member rule id must be 1 to 256 characters from A-Z, a-z, "
                                 "0-9, '.', '_' and '-'";
    for (const char* bad : {"", "a b", "a/b", "a\n", "\xC3\xA9"}) {
        auto r = parse_baseline_write(json{{"name", "n"}, {"member_rule_ids", {bad}}},
                                      BaselineWriteMode::Create);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == expected);
    }
    CHECK(parse_baseline_write(json{{"name", "n"}, {"member_rule_ids", {"A.b_c-9"}}},
                               BaselineWriteMode::Create)
              .has_value());
}

TEST_CASE("baseline_id_is_wellformed: exactly twelve lower-case hex characters",
          "[guardian_baseline_ops][baseline_write]") {
    CHECK(baseline_id_is_wellformed("0123456789ab"));
    CHECK(baseline_id_is_wellformed("ffffffffffff"));
    CHECK_FALSE(baseline_id_is_wellformed(""));
    CHECK_FALSE(baseline_id_is_wellformed("0123456789a"));   // 11
    CHECK_FALSE(baseline_id_is_wellformed("0123456789abc")); // 13
    CHECK_FALSE(baseline_id_is_wellformed("0123456789AB"));  // upper case
    CHECK_FALSE(baseline_id_is_wellformed("0123456789ag"));  // not hex
    CHECK_FALSE(baseline_id_is_wellformed("0123456789a\n"));
    CHECK_FALSE(baseline_id_is_wellformed(std::string("0123456789a\0", 12)));
}

TEST_CASE("baseline_request_summary names the fields sent and their sizes, the name as one token",
          "[guardian_baseline_ops][baseline_write]") {
    CHECK(baseline_request_summary(BaselineWriteInput{}).empty());

    BaselineWriteInput in;
    in.name = "Core";
    in.description = "abcde";
    in.member_rule_ids = std::vector<std::string>{"a", "b", "a"};
    in.expected_updated_at = 42;
    CHECK(baseline_request_summary(in) ==
          "name=Core description_bytes=5 members=3 if_match=42");

    // The count is the list as sent, duplicates included: it describes the request.
    in = {};
    in.member_rule_ids = std::vector<std::string>{};
    CHECK(baseline_request_summary(in) == "members=0");

    // A name with spaces or a quote reaches the row as one token, never as extra fields.
    in = {};
    in.name = "a b=c \"d\"";
    const auto s = baseline_request_summary(in);
    CHECK(s.starts_with("name="));
    CHECK(s.find(' ') == std::string::npos);
}

TEST_CASE("baseline_success_detail: a create reports its distinct count and digest, no prev_name",
          "[guardian_baseline_ops][baseline_write]") {
    BaselineOpResult r;
    r.name = "Core";
    CHECK(baseline_success_detail(BaselineWriteMode::Create, r) == "name=Core members=0");

    r.members_written = true;
    r.member_count = 2;
    r.members_sha256 = "abc123";
    CHECK(baseline_success_detail(BaselineWriteMode::Create, r) ==
          "name=Core members=2 members_sha256=abc123");

    // An update adds the previous name and the deployed flag, in that order.
    r.prev_name = "Old";
    r.was_deployed = true;
    CHECK(baseline_success_detail(BaselineWriteMode::Update, r) ==
          "name=Core members=2 members_sha256=abc123 prev_name=Old deployed=true");
}

TEST_CASE("create_baseline: the unknown-id text names the first ten and counts the rest",
          "[pg][guardian_baseline_ops][create][baseline_write]") {
    OpsHarness h;
    h.seed_guard("g1");
    auto in = named("Core");
    std::vector<std::string> ids{"g1"};
    for (int i = 0; i < 12; ++i)
        ids.push_back("u" + std::to_string(100 + i));
    ids.push_back("u100"); // a repeat counts once
    in.member_rule_ids = ids;
    const auto r = create_baseline(h.deps(), in);
    CHECK(r.status == Status::Invalid);
    CHECK(r.unknown_rule_ids.size() == 12); // the full list stays in the result
    CHECK(r.error ==
          "Unknown rule id(s): u100, u101, u102, u103, u104, u105, u106, u107, u108, u109 and 2 "
          "more");
    CHECK(h.baselines->list_baselines().empty());

    // Exactly ten is named in full, with no tail.
    in.member_rule_ids = std::vector<std::string>{"u100", "u101", "u102", "u103", "u104",
                                                  "u105", "u106", "u107", "u108", "u109"};
    const auto ten = create_baseline(h.deps(), in);
    CHECK(ten.error == "Unknown rule id(s): u100, u101, u102, u103, u104, u105, u106, u107, "
                       "u108, u109");
}

TEST_CASE("update_baseline: a member list of 500 existing Guards is checked and replaces the set",
          "[pg][guardian_baseline_ops][update][baseline_write]") {
    OpsHarness h;
    std::vector<std::string> ids;
    for (int i = 0; i < 500; ++i) {
        ids.push_back("g" + std::to_string(1000 + i));
        h.seed_guard(ids.back());
    }
    const auto id = h.seed_baseline("B");
    BaselineWriteInput in;
    in.member_rule_ids = ids;
    const auto r = update_baseline(h.deps(), id, in);
    REQUIRE(r.status == Status::Ok);
    CHECK(r.member_count == 500);
    CHECK(h.baselines->get_members(id).size() == 500);
}

TEST_CASE("read_baseline_view: a Baseline with no members reads back with an empty list",
          "[pg][guardian_baseline_ops][view][baseline_write]") {
    OpsHarness h;
    const auto id = h.seed_baseline("Empty");
    auto v = read_baseline_view(h.deps(), id);
    REQUIRE(v.has_value());
    REQUIRE(v->has_value());
    CHECK((*v)->member_rule_ids.empty());
    CHECK((*v)->name == "Empty");
}

// ── A deploy or a delete whose outcome is unknown, and one whose generation did not move ─────────

namespace {

constexpr const char* kNotConfirmedRest =
    "the outcome is not confirmed; read the Baseline before repeating.";
constexpr const char* kNotConfirmedMcp =
    "the outcome is not confirmed; read the Baseline before repeating. A ticketed call has spent "
    "its approval: request a new one before repeating.";

} // namespace

TEST_CASE("baseline_lifecycle_failure words an unknown outcome for both transports",
          "[guardian_baseline_ops][classifier][unconfirmed]") {
    for (const auto action : {BaselineLifecycleAction::Deploy, BaselineLifecycleAction::Delete}) {
        // A lost reply and a refused write: the write was sent, so the caller reads first.
        for (const auto status : {Status::OutcomeUnconfirmed, Status::StoreFailure}) {
            INFO(baseline_op_status_name(status));
            const auto rest = baseline_lifecycle_failure(
                BaselineSurface::Rest, action, "0123456789ab",
                result_of(status, std::string(kBaselineOutcomeUnconfirmedPrefix) + " x"));
            const auto mcp = baseline_lifecycle_failure(
                BaselineSurface::Mcp, action, "0123456789ab",
                result_of(status, std::string(kBaselineOutcomeUnconfirmedPrefix) + " x"));
            REQUIRE(rest.has_value());
            REQUIRE(mcp.has_value());
            // The exact words, with no blind-retry advice and never "nothing was changed".
            CHECK(rest->remediation == kNotConfirmedRest);
            CHECK(mcp->remediation == kNotConfirmedMcp);
            for (const auto* f : {&*rest, &*mcp}) {
                CHECK_FALSE(f->retryable);
                CHECK(f->message.find("nothing was changed") == std::string::npos);
                CHECK(f->remediation.find("retry shortly") == std::string::npos);
                CHECK(f->remediation.find("only if") == std::string::npos);
                CHECK(f->audit_result == "failure");
            }
        }
    }
}

TEST_CASE("baseline_lifecycle_failure words a read that faulted before any write as safe to retry",
          "[guardian_baseline_ops][classifier][unconfirmed]") {
    for (const auto action : {BaselineLifecycleAction::Deploy, BaselineLifecycleAction::Delete}) {
        for (const auto status :
             {Status::StoreUnavailable, Status::ReadDegraded, Status::MemberReadDegraded}) {
            INFO(baseline_op_status_name(status));
            const auto rest = baseline_lifecycle_failure(BaselineSurface::Rest, action, "0123456789ab",
                                                         result_of(status, "store text"));
            const auto mcp = baseline_lifecycle_failure(BaselineSurface::Mcp, action, "0123456789ab",
                                                        result_of(status, "store text"));
            REQUIRE(rest.has_value());
            REQUIRE(mcp.has_value());
            for (const auto* f : {&*rest, &*mcp}) {
                CHECK(f->kind == BaselineFailureKind::StoreFault);
                CHECK(f->retryable);
                CHECK(f->message == "Guardian Baseline store unavailable; nothing was changed");
                CHECK(f->message.find("store text") == std::string::npos);
                CHECK(f->audit_result == "failure");
                CHECK(f->audit_detail == "store unavailable");
            }
            CHECK(rest->remediation == "retry shortly");
            // A ticketed MCP call may have spent its approval before the read faulted.
            CHECK(mcp->remediation ==
                  "retry shortly; if the call carried an approval_id and the retry is refused for "
                  "it, request a new approval");
        }
    }
}

TEST_CASE("deploy_baseline: a connection lost after the write is an unconfirmed outcome",
          "[pg][guardian_baseline_ops][deploy][unconfirmed]") {
    OpsHarness h;
    h.seed_guard("g1");
    const auto id = h.seed_baseline("Core", {"g1"});
    const auto gen = h.generation();
    yuzu::test::install_baseline_connection_drop(h.bl_db->dsn(), "UPDATE");
    const auto r = deploy_baseline(h.deps(), id, acked());
    CHECK(r.status == Status::OutcomeUnconfirmed);
    CHECK(r.error.starts_with(kBaselineOutcomeUnconfirmedPrefix));
    // The closing row keeps what the call read before it wrote: the name and the member set it
    // tried to deploy, which a lost reply leaves nowhere else.
    REQUIRE_FALSE(r.members_sha256.empty());
    for (const auto surface : {BaselineSurface::Rest, BaselineSurface::Mcp}) {
        const auto f = baseline_lifecycle_failure(surface, BaselineLifecycleAction::Deploy, id, r);
        REQUIRE(f.has_value());
        CHECK(f->audit_detail ==
              "outcome unconfirmed name=Core members=1 members_sha256=" + r.members_sha256);
    }
    // Nothing converged: no hook, no push, no generation bump.
    CHECK(h.mutations == 0);
    CHECK(h.pushes.empty());
    CHECK(h.generation() == gen);
    for (const auto surface : {BaselineSurface::Rest, BaselineSurface::Mcp}) {
        const auto f = baseline_lifecycle_failure(surface, BaselineLifecycleAction::Deploy, id, r);
        REQUIRE(f.has_value());
        CHECK(f->kind == BaselineFailureKind::OutcomeUnconfirmed);
        CHECK_FALSE(f->retryable);
        CHECK(f->remediation == (surface == BaselineSurface::Rest ? kNotConfirmedRest
                                                                  : kNotConfirmedMcp));
    }
}

TEST_CASE("delete_baseline: a connection lost after the write is an unconfirmed outcome",
          "[pg][guardian_baseline_ops][delete][unconfirmed]") {
    OpsHarness h;
    const auto id = h.seed_baseline("Live");
    REQUIRE(h.baselines->mark_deployed(id, R"(["r1"])", "bob").has_value());
    h.mutations = 0;
    const auto gen = h.generation();
    yuzu::test::install_baseline_connection_drop(h.bl_db->dsn(), "DELETE");
    const auto r = delete_baseline(h.deps(), id, acked());
    CHECK(r.status == Status::OutcomeUnconfirmed);
    // The name and the snapshot the delete tried to withdraw are read before the write and kept.
    CHECK(r.name == "Live");
    REQUIRE_FALSE(r.members_sha256.empty());
    for (const auto surface : {BaselineSurface::Rest, BaselineSurface::Mcp}) {
        const auto f = baseline_lifecycle_failure(surface, BaselineLifecycleAction::Delete, id, r);
        REQUIRE(f.has_value());
        CHECK(f->audit_detail ==
              "outcome unconfirmed name=Live members=1 members_sha256=" + r.members_sha256);
    }
    CHECK(h.mutations == 0);
    CHECK(h.pushes.empty());
    CHECK(h.generation() == gen);
    for (const auto surface : {BaselineSurface::Rest, BaselineSurface::Mcp}) {
        const auto f = baseline_lifecycle_failure(surface, BaselineLifecycleAction::Delete, id, r);
        REQUIRE(f.has_value());
        CHECK(f->kind == BaselineFailureKind::OutcomeUnconfirmed);
        CHECK_FALSE(f->retryable);
    }
}

TEST_CASE("deploy_baseline: a generation that cannot be raised is reported, not hidden",
          "[pg][guardian_baseline_ops][deploy][generation_bump]") {
    OpsHarness h;
    const auto id = h.seed_baseline("Core");
    // The generation row is gone, so the bump statement matches nothing.
    h.gs_exec("DELETE FROM guaranteed_state_store.guardian_meta WHERE key = 'policy_generation'");
    const auto r = deploy_baseline(h.deps(), id, acked());
    // The Baseline is deployed and the push still ran for the agents that are connected.
    REQUIRE(r.status == Status::Ok);
    CHECK(h.baselines->get_baseline(id)->lifecycle == kBaselineDeployed);
    CHECK(r.generation_bump_failed);
    CHECK(h.pushes.size() == 1);
    CHECK(r.push_result == 3);
    // The fan-out stays inside its closed vocabulary and says nothing was dispatched.
    const auto fan = baseline_fan_out(BaselineLifecycleAction::Deploy, r);
    CHECK(fan.token == "not_dispatched");
    CHECK_FALSE(fan.agents.has_value());
    const auto audit = baseline_deploy_audit(r, /*with_member_digest=*/true);
    CHECK(audit.result == "degraded");
    CHECK(audit.detail.find(" generation_bump=failed") != std::string::npos);
}

TEST_CASE("deploy_baseline: a raised generation leaves the audit row and the fan-out as they were",
          "[pg][guardian_baseline_ops][deploy][generation_bump]") {
    OpsHarness h;
    const auto id = h.seed_baseline("Core");
    const auto r = deploy_baseline(h.deps(), id, acked());
    REQUIRE(r.status == Status::Ok);
    CHECK_FALSE(r.generation_bump_failed);
    CHECK(baseline_fan_out(BaselineLifecycleAction::Deploy, r).token == "dispatched");
    const auto audit = baseline_deploy_audit(r, true);
    CHECK(audit.result == "success");
    CHECK(audit.detail.find("generation_bump") == std::string::npos);
}

TEST_CASE("delete_baseline: a generation that cannot be raised is reported for a deployed Baseline only",
          "[pg][guardian_baseline_ops][delete][generation_bump]") {
    OpsHarness h;
    const auto live = h.seed_baseline("Live");
    REQUIRE(h.baselines->mark_deployed(live, "[]", "bob").has_value());
    h.gs_exec("DELETE FROM guaranteed_state_store.guardian_meta WHERE key = 'policy_generation'");
    const auto r = delete_baseline(h.deps(), live, acked());
    REQUIRE(r.status == Status::Ok);
    CHECK(r.generation_bump_failed);
    CHECK(baseline_fan_out(BaselineLifecycleAction::Delete, r).token == "not_dispatched");
    const auto audit = baseline_delete_audit(r);
    CHECK(audit.result == "degraded");
    CHECK(audit.detail.find(" generation_bump=failed") != std::string::npos);
    // A draft needs no convergence: the bump is not attempted and nothing is reported.
    const auto draft = h.seed_baseline("Draft");
    const auto d = delete_baseline(h.deps(), draft);
    REQUIRE(d.status == Status::Ok);
    CHECK_FALSE(d.generation_bump_failed);
    CHECK(baseline_fan_out(BaselineLifecycleAction::Delete, d).token == "not_applicable");
}

TEST_CASE("deploy_baseline and delete_baseline: a push that throws after the write is a failed push",
          "[pg][guardian_baseline_ops][deploy][delete][generation_bump]") {
    OpsHarness h;
    const auto id = h.seed_baseline("Core");
    auto d = h.deps();
    d.push_fn = [](const std::string&, bool) -> int { throw std::runtime_error("push boom"); };
    const auto deployed = deploy_baseline(d, id, acked());
    REQUIRE(deployed.status == Status::Ok);
    CHECK(deployed.push_result == -1);
    CHECK_FALSE(deployed.generation_bump_failed);
    CHECK(baseline_fan_out(BaselineLifecycleAction::Deploy, deployed).token == "not_dispatched");
    CHECK(h.baselines->get_baseline(id)->lifecycle == kBaselineDeployed);
    const auto removed = delete_baseline(d, id, acked());
    REQUIRE(removed.status == Status::Ok);
    CHECK(removed.push_result == -1);
    CHECK_FALSE(h.baselines->get_baseline(id).has_value());
}

TEST_CASE("deploy_baseline: the member count is the one the deploy read before it wrote",
          "[pg][guardian_baseline_ops][deploy][member_count]") {
    OpsHarness h;
    h.seed_armable_guard("g1");
    h.seed_armable_guard("g2");
    const auto id = h.seed_baseline("Pair", {"g1", "g2"});
    auto d = h.deps();
    // A store that stops answering member reads once the write is in: the result must not read it.
    d.push_fn = [&](const std::string&, bool) {
        h.bl_exec("ALTER TABLE baseline_store.baseline_rules RENAME TO yuzu_test_gone");
        return 1;
    };
    const auto r = deploy_baseline(d, id);
    REQUIRE(r.status == Status::Ok);
    CHECK(r.member_count == 2);
    CHECK(baseline_deploy_audit(r).detail.find("members=2") != std::string::npos);
}

TEST_CASE("deploy_baseline: the empty-set refusal of a redeploy that drops members counts the Guards",
          "[pg][guardian_baseline_ops][deploy][probe]") {
    OpsHarness h;
    h.seed_armable_guard("a.audit", "audit");
    h.seed_armable_guard("b.audit", "audit");
    const auto id = redeploy_candidate(h, "EmptyAudit", {"a.audit"}, {});
    const auto r = deploy_baseline(h.deps(), id, waived_call());
    REQUIRE(r.status == Status::EmptyRuleSetNotAcknowledged);
    CHECK(r.rules_total == 2);
    CHECK(r.dropped_members == 1);
    const auto f = baseline_lifecycle_failure(BaselineSurface::Rest, BaselineLifecycleAction::Deploy,
                                              id, r);
    REQUIRE(f.has_value());
    CHECK(f->message.find("rules=2, members=0, effective=0") != std::string::npos);
}

// -- the lifecycle counting hook: ONE call per deploy or delete attempt ------------------------

namespace {

using LifecycleCall = std::pair<BaselineLifecycleAction, BaselineLifecycleResult>;

// The deps of the harness with a hook that records every call it receives.
BaselineOpsDeps counted_deps(OpsHarness& h, std::vector<LifecycleCall>& calls) {
    auto d = h.deps();
    d.lifecycle_result_fn = [&calls](BaselineLifecycleAction a, BaselineLifecycleResult r) {
        calls.emplace_back(a, r);
    };
    return d;
}

} // namespace

TEST_CASE("lifecycle hook: a refused deploy and a refused delete are each counted once",
          "[pg][guardian_baseline_ops][deploy][delete][lifecycle_result]") {
    OpsHarness h;
    std::vector<LifecycleCall> calls;
    const auto empty = h.seed_baseline("Empty");
    // No acknowledgement for a deploy that arms nothing.
    CHECK(deploy_baseline(counted_deps(h, calls), empty).status ==
          Status::EmptyRuleSetNotAcknowledged);
    REQUIRE(calls.size() == 1);
    CHECK(calls[0] == LifecycleCall{BaselineLifecycleAction::Deploy, BaselineLifecycleResult::Refused});

    // A missing Baseline is a refusal too.
    CHECK(deploy_baseline(counted_deps(h, calls), "000000000000", acked()).status ==
          Status::NotFound);
    REQUIRE(calls.size() == 2);
    CHECK(calls[1].second == BaselineLifecycleResult::Refused);

    // The delete of a deployed Baseline without the acknowledgement.
    const auto live = h.seed_baseline("Live");
    REQUIRE(h.baselines->mark_deployed(live, "[]", "bob").has_value());
    calls.clear();
    CHECK(delete_baseline(counted_deps(h, calls), live).status ==
          Status::EmptyRuleSetNotAcknowledged);
    REQUIRE(calls.size() == 1);
    CHECK(calls[0] == LifecycleCall{BaselineLifecycleAction::Delete, BaselineLifecycleResult::Refused});
    CHECK(h.baselines->get_baseline(live).has_value());
}

TEST_CASE("lifecycle hook: an applied deploy and an applied delete are each counted once",
          "[pg][guardian_baseline_ops][deploy][delete][lifecycle_result]") {
    OpsHarness h;
    std::vector<LifecycleCall> calls;
    const auto id = h.seed_baseline("Core");
    REQUIRE(deploy_baseline(counted_deps(h, calls), id, acked()).status == Status::Ok);
    REQUIRE(calls.size() == 1);
    CHECK(calls[0] == LifecycleCall{BaselineLifecycleAction::Deploy, BaselineLifecycleResult::Applied});

    REQUIRE(delete_baseline(counted_deps(h, calls), id, acked()).status == Status::Ok);
    REQUIRE(calls.size() == 2);
    CHECK(calls[1] == LifecycleCall{BaselineLifecycleAction::Delete, BaselineLifecycleResult::Applied});

    // A draft's delete changes nothing the fleet enforces and is applied as well.
    const auto draft = h.seed_baseline("Draft");
    REQUIRE(delete_baseline(counted_deps(h, calls), draft).status == Status::Ok);
    REQUIRE(calls.size() == 3);
    CHECK(calls[2].second == BaselineLifecycleResult::Applied);
}

TEST_CASE("lifecycle hook: a deploy whose generation cannot be raised is counted as bump_failed",
          "[pg][guardian_baseline_ops][deploy][lifecycle_result][generation_bump]") {
    OpsHarness h;
    std::vector<LifecycleCall> calls;
    const auto id = h.seed_baseline("Core");
    h.gs_exec("DELETE FROM guaranteed_state_store.guardian_meta WHERE key = 'policy_generation'");
    const auto r = deploy_baseline(counted_deps(h, calls), id, acked());
    REQUIRE(r.status == Status::Ok);
    CHECK(r.generation_bump_failed);
    REQUIRE(calls.size() == 1);
    CHECK(calls[0] ==
          LifecycleCall{BaselineLifecycleAction::Deploy, BaselineLifecycleResult::BumpFailed});
}

TEST_CASE("lifecycle hook: a deploy whose commit is not confirmed is counted as unconfirmed",
          "[pg][guardian_baseline_ops][deploy][lifecycle_result][unconfirmed]") {
    OpsHarness h;
    std::vector<LifecycleCall> calls;
    h.seed_guard("g1");
    const auto id = h.seed_baseline("Core", {"g1"});
    yuzu::test::install_baseline_connection_drop(h.bl_db->dsn(), "UPDATE");
    CHECK(deploy_baseline(counted_deps(h, calls), id, acked()).status ==
          Status::OutcomeUnconfirmed);
    REQUIRE(calls.size() == 1);
    CHECK(calls[0] ==
          LifecycleCall{BaselineLifecycleAction::Deploy, BaselineLifecycleResult::Unconfirmed});
}

TEST_CASE("lifecycle hook: a store that is not open is counted as failed, and no hook is a no-op",
          "[pg][guardian_baseline_ops][deploy][lifecycle_result]") {
    OpsHarness h;
    std::vector<LifecycleCall> calls;
    auto d = counted_deps(h, calls);
    d.baselines = nullptr;
    CHECK(deploy_baseline(d, "000000000000", acked()).status == Status::StoreUnavailable);
    REQUIRE(calls.size() == 1);
    CHECK(calls[0] == LifecycleCall{BaselineLifecycleAction::Deploy, BaselineLifecycleResult::Failed});

    // No hook installed: the operation behaves as it always did.
    const auto id = h.seed_baseline("Core");
    CHECK(deploy_baseline(h.deps(), id, acked()).status == Status::Ok);
    // A hook that throws never changes the answer.
    auto throwing = h.deps();
    throwing.lifecycle_result_fn = [](BaselineLifecycleAction, BaselineLifecycleResult) {
        throw std::runtime_error("hook failed");
    };
    CHECK(delete_baseline(throwing, id, acked()).status == Status::Ok);
}

TEST_CASE("lifecycle hook: an operation that throws is counted as failed once and the exception stands",
          "[pg][guardian_baseline_ops][deploy][delete][lifecycle_result]") {
    OpsHarness h;
    std::vector<LifecycleCall> calls;
    const auto id = h.seed_baseline("Core");
    auto d = counted_deps(h, calls);
    // The attempt hook runs before the first write: a throw there escapes the operation.
    d.attempt_fn = []() -> bool { throw std::runtime_error("attempt boom"); };
    CHECK_THROWS_AS(deploy_baseline(d, id, acked()), std::runtime_error);
    REQUIRE(calls.size() == 1);
    CHECK(calls[0] == LifecycleCall{BaselineLifecycleAction::Deploy, BaselineLifecycleResult::Failed});
    CHECK_THROWS_AS(delete_baseline(d, id), std::runtime_error);
    REQUIRE(calls.size() == 2);
    CHECK(calls[1] == LifecycleCall{BaselineLifecycleAction::Delete, BaselineLifecycleResult::Failed});
    // Nothing was written.
    CHECK(h.baselines->get_baseline(id)->lifecycle == kBaselineDraft);
}

TEST_CASE("lifecycle result classification maps every status to one result",
          "[guardian_baseline_ops][lifecycle_result]") {
    using R = BaselineLifecycleResult;
    CHECK(classify_baseline_lifecycle_result(Status::Ok, false) == R::Applied);
    CHECK(classify_baseline_lifecycle_result(Status::Ok, true) == R::BumpFailed);
    CHECK(classify_baseline_lifecycle_result(Status::OutcomeUnconfirmed, false) == R::Unconfirmed);
    for (const auto s : {Status::StoreUnavailable, Status::ReadDegraded, Status::MemberReadDegraded,
                         Status::StoreFailure, Status::AuditRefused})
        CHECK(classify_baseline_lifecycle_result(s, false) == R::Failed);
    for (const auto s : {Status::NotFound, Status::Invalid, Status::Conflict,
                         Status::ActorUnavailable, Status::PreconditionFailed,
                         Status::PreconditionRequired, Status::EmptyRuleSetNotAcknowledged,
                         Status::MemberSetChanged, Status::ApprovalNowRequired})
        CHECK(classify_baseline_lifecycle_result(s, false) == R::Refused);
    // A bump failure only matters on an applied write.
    CHECK(classify_baseline_lifecycle_result(Status::NotFound, true) == R::Refused);
}
