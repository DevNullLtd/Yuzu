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
          Status::OutcomeUnconfirmed, Status::PreconditionRequired}) {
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
    h.seed_guard("g1");
    h.seed_guard("g2");
    const auto id = h.seed_baseline("Core", {"g2", "g1"});
    const auto gen = h.generation();

    const auto r = deploy_baseline(h.deps(), id);
    REQUIRE(r.status == Status::Ok);
    CHECK(r.name == "Core");
    CHECK(r.push_result == 3);
    CHECK(r.member_count == 2);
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
    auto r = deploy_baseline(d, id);
    REQUIRE(r.status == Status::Ok);
    CHECK(r.push_result == -1);
    CHECK(h.baselines->get_baseline(id)->deployed_snapshot == "[]"); // an empty set deploys

    h.push_result = -2;
    r = deploy_baseline(h.deps(), id);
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
    CHECK(deploy_baseline(h.deps(), id).status == Status::ActorUnavailable);
    h.actor = "alice";
    h.attempt_ok = false;
    CHECK(deploy_baseline(h.deps(), id).status == Status::AuditRefused);
    h.attempt_ok = true;
    h.refuse_baseline_writes("UPDATE");
    const auto r = deploy_baseline(h.deps(), id);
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
    const auto r = delete_baseline(h.deps(), id);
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
    const auto r2 = delete_baseline(d, id2);
    CHECK(r2.status == Status::Ok);
    CHECK(r2.push_result == -1);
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
    REQUIRE(deploy_baseline(h.deps(), id).status == Status::Ok);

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
