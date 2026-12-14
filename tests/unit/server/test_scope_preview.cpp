/**
 * test_scope_preview.cpp — #4981 PR-2: `scope_preview.hpp`'s rewrite onto the
 * real `resolve_scope_targets` ladder (dispatch_scope_ladder.hpp), the same
 * ladder a real dispatch uses.
 *
 * Root cause this file guards against (#4981): the pre-PR-2 preview builder
 * evaluated a scope expression against a bespoke per-agent attribute resolver
 * that only ever populated `ostype`/`arch`/`hostname`/`agent_version`/
 * `tag:<key>` — a `from_result_set:<id>` or `props.<key>` atom always
 * resolved "" (unset), so the atom's comparison was always false, and
 * `NOT from_result_set:<id>` inverted that to match EVERY agent regardless of
 * the set's real membership. This is the concrete fleet-wide over-disclosure
 * regression test (see the "NOT from_result_set" TEST_CASE below).
 */

#include "scope_preview.hpp"

#include "agent_registry.hpp"
#include "authz_model.hpp"
#include "custom_properties_store.hpp"
#include "event_bus.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "result_set_store.hpp"
#include "scope_engine.hpp"
#include "tag_store.hpp"

#include <yuzu/metrics.hpp>

#include <catch2/catch_test_macros.hpp>

#include "../test_helpers.hpp"
#include "test_tag_store_pg_helper.hpp"

#include "agent.pb.h"

#include <libpq-fe.h>

#include <algorithm>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

using namespace yuzu::server;
using yuzu::server::detail::AgentRegistry;
using yuzu::server::detail::EventBus;
using yuzu::server::pg::PgConn;
using yuzu::server::pg::PgPool;
using yuzu::server::pg::PgResult;
namespace agent_pb = ::yuzu::agent::v1;

namespace {

agent_pb::AgentInfo info(const std::string& id, const std::string& os = "linux",
                        const std::string& arch = "x64") {
    agent_pb::AgentInfo a;
    a.set_agent_id(id);
    a.set_hostname(id + ".local");
    a.mutable_platform()->set_os(os);
    a.mutable_platform()->set_arch(arch);
    return a;
}

/// A canned ScopeEvaluateFn stub for tests that don't need a real registry —
/// the ladder's OWN alias-resolution/owner-check-gate steps still run for
/// real (both are no-ops with a null ResultSetStore* and/or no
/// from_result_set: atom in the expression, per scope_yaml.hpp's documented
/// contract), so a plain attribute expression reaches this stub unchanged.
ScopeEvaluateFn stub_fn(std::expected<std::vector<std::string>, ScopeEvalError> result) {
    return [result](const yuzu::scope::Expression&, const std::string&) { return result; };
}

// Shares the "resultset"/"customprops" template keys with
// test_scope_walking_authz.cpp / test_props_scope_authz.cpp (identical
// setup, cached template DB reused across test binaries in the same run).
yuzu::test::PgTestTemplate result_set_tpl{"resultset", [](const std::string& dsn) {
    PgPool pool{{.conninfo = dsn, .size = 1}};
    ResultSetStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("resultset template: store failed to migrate");
}};

yuzu::test::PgTestTemplate props_tpl{"customprops", [](const std::string& dsn) {
    PgPool pool{{.conninfo = dsn, .size = 1}};
    CustomPropertiesStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("customprops template: store failed to migrate");
}};

// Run a raw SQL statement against the test database on a second connection —
// same idiom as test_result_set_store.cpp's exec_sql, used here to
// deterministically backdate last_used_at/ttl_at so a real touch() is
// numerically unmistakable from no touch at all (#4981 adversarial-review
// round 2 finding 1 — now_epoch() truncates to whole seconds, so an
// in-process create-then-preview within the same second would otherwise
// leave a real touch() indistinguishable from no touch).
void exec_sql(const std::string& dsn, const std::string& sql) {
    PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    PgResult r{PQexec(conn.get(), sql.c_str())};
    INFO(PQresultErrorMessage(r.get()));
    REQUIRE(r.ok());
}

} // namespace

// ── Invalid expression ───────────────────────────────────────────────────

TEST_CASE("preview_scope_targets: invalid expression syntax reports kInvalidExpression",
          "[scope][preview]") {
    auto outcome = preview_scope_targets("tag:env ==", "alice", std::nullopt, nullptr,
                                         stub_fn(std::vector<std::string>{}));
    CHECK(outcome.kind == ScopePreviewOutcome::Kind::kInvalidExpression);
    CHECK(outcome.detail.starts_with("Invalid scope:"));
}

TEST_CASE("preview_scope_targets: an empty expression string still reports kInvalidExpression",
          "[scope][preview]") {
    auto outcome =
        preview_scope_targets("", "alice", std::nullopt, nullptr, stub_fn(std::vector<std::string>{}));
    CHECK(outcome.kind == ScopePreviewOutcome::Kind::kInvalidExpression);
}

// ── evaluate_scope_fn abort surface — every ScopeEvalError::Kind ────────────

TEST_CASE("preview_scope_targets: evaluate_scope_fn aborting surfaces kEvaluationAborted with "
          "the correct reason string, never a silent 0-match",
          "[scope][preview]") {
    SECTION("Unresolvable") {
        auto outcome = preview_scope_targets(
            R"(ostype == "linux")", "alice", std::nullopt, nullptr,
            stub_fn(std::unexpected(ScopeEvalError{ScopeEvalError::Kind::Unresolvable, ""})));
        REQUIRE(outcome.kind == ScopePreviewOutcome::Kind::kEvaluationAborted);
        CHECK(outcome.detail == "unresolvable");
        CHECK(outcome.failing_refs.empty());
    }
    SECTION("PrincipalUnresolved") {
        auto outcome = preview_scope_targets(
            R"(ostype == "linux")", "", std::nullopt, nullptr,
            stub_fn(std::unexpected(ScopeEvalError{ScopeEvalError::Kind::PrincipalUnresolved, ""})));
        REQUIRE(outcome.kind == ScopePreviewOutcome::Kind::kEvaluationAborted);
        CHECK(outcome.detail == "principal_unresolved");
        CHECK(outcome.failing_refs.empty());
    }
    SECTION("StoreDegraded") {
        auto outcome = preview_scope_targets(
            R"(ostype == "linux")", "alice", std::nullopt, nullptr,
            stub_fn(std::unexpected(ScopeEvalError{ScopeEvalError::Kind::StoreDegraded, ""})));
        REQUIRE(outcome.kind == ScopePreviewOutcome::Kind::kEvaluationAborted);
        CHECK(outcome.detail == "db_degraded");
        CHECK(outcome.failing_refs.empty());
    }
    SECTION("PresenceDegraded") {
        auto outcome = preview_scope_targets(
            R"(ostype == "linux")", "alice", std::nullopt, nullptr,
            stub_fn(std::unexpected(ScopeEvalError{ScopeEvalError::Kind::PresenceDegraded, ""})));
        REQUIRE(outcome.kind == ScopePreviewOutcome::Kind::kEvaluationAborted);
        CHECK(outcome.detail == "presence_degraded");
        CHECK(outcome.failing_refs.empty());
    }
    SECTION("ResultSetUnusable is a transient abort with its own reason") {
        auto outcome = preview_scope_targets(
            R"(ostype == "linux")", "alice", std::nullopt, nullptr,
            stub_fn(std::unexpected(ScopeEvalError{ScopeEvalError::Kind::ResultSetUnusable, "rs_x"})));
        REQUIRE(outcome.kind == ScopePreviewOutcome::Kind::kEvaluationAborted);
        CHECK(outcome.detail == "result_set_unusable");
        CHECK(outcome.failing_refs.empty());
        REQUIRE(outcome.abort_kind.has_value());
        CHECK(*outcome.abort_kind == ScopeEvalError::Kind::ResultSetUnusable);
        CHECK_FALSE(scope_abort_is_permanent(*outcome.abort_kind));
        CHECK(outcome.abort_detail == "rs_x");
    }
    SECTION("ResultSetUnusablePermanent is a permanent abort with the same reason") {
        auto outcome = preview_scope_targets(
            R"(ostype == "linux")", "alice", std::nullopt, nullptr,
            stub_fn(std::unexpected(ScopeEvalError{ScopeEvalError::Kind::ResultSetUnusablePermanent,
                                                   "cause=failed result_set=rs_x"})));
        REQUIRE(outcome.kind == ScopePreviewOutcome::Kind::kEvaluationAborted);
        CHECK(outcome.detail == "result_set_unusable");
        REQUIRE(outcome.abort_kind.has_value());
        CHECK(*outcome.abort_kind == ScopeEvalError::Kind::ResultSetUnusablePermanent);
        CHECK(scope_abort_is_permanent(*outcome.abort_kind));
        CHECK(outcome.abort_detail == "cause=failed result_set=rs_x");
    }
    SECTION("OwnerCheckFailed carries the failing ref for the caller's own audit row") {
        auto outcome = preview_scope_targets(
            R"(ostype == "linux")", "alice", std::nullopt, nullptr,
            stub_fn(std::unexpected(
                ScopeEvalError{ScopeEvalError::Kind::OwnerCheckFailed, "rs_ghost"})));
        REQUIRE(outcome.kind == ScopePreviewOutcome::Kind::kEvaluationAborted);
        CHECK(outcome.detail == "owner_check_failed");
        REQUIRE(outcome.failing_refs.size() == 1);
        CHECK(outcome.failing_refs[0] == "rs_ghost");
    }
}

// ── Blast-radius warning ─────────────────────────────────────────────────

TEST_CASE("preview_scope_targets: warns above the 50-agent threshold", "[scope][preview]") {
    std::vector<std::string> many;
    for (int i = 0; i < 51; ++i)
        many.push_back("agent-" + std::to_string(i));

    auto outcome = preview_scope_targets(R"(ostype == "linux")", "alice", std::nullopt, nullptr,
                                         stub_fn(many));
    REQUIRE(outcome.kind == ScopePreviewOutcome::Kind::kOk);
    CHECK(outcome.payload["matched_count"] == 51);
    REQUIRE(outcome.payload.contains("warning"));
}

TEST_CASE("preview_scope_targets: no warning at or below the 50-agent threshold",
          "[scope][preview]") {
    std::vector<std::string> exactly_fifty;
    for (int i = 0; i < 50; ++i)
        exactly_fifty.push_back("agent-" + std::to_string(i));

    auto outcome = preview_scope_targets(R"(ostype == "linux")", "alice", std::nullopt, nullptr,
                                         stub_fn(exactly_fifty));
    REQUIRE(outcome.kind == ScopePreviewOutcome::Kind::kOk);
    CHECK(outcome.payload["matched_count"] == 50);
    CHECK_FALSE(outcome.payload.contains("warning"));
}

// ── Confinement (`visible`) — applied AFTER the (unfiltered) ladder match ──

TEST_CASE("preview_scope_targets: confinement via the visible set", "[scope][preview]") {
    const std::vector<std::string> fleet_match{"agent-1", "agent-2", "agent-3"};

    SECTION("nullopt == unfiltered: every ladder match survives") {
        auto outcome = preview_scope_targets(R"(ostype == "linux")", "alice", std::nullopt,
                                             nullptr, stub_fn(fleet_match));
        REQUIRE(outcome.kind == ScopePreviewOutcome::Kind::kOk);
        CHECK(outcome.payload["matched_count"] == 3);
    }
    SECTION("present-empty == deny-all: every ladder match is filtered out") {
        auto outcome = preview_scope_targets(R"(ostype == "linux")", "alice", authz::deny_all(),
                                             nullptr, stub_fn(fleet_match));
        REQUIRE(outcome.kind == ScopePreviewOutcome::Kind::kOk);
        CHECK(outcome.payload["matched_count"] == 0);
        CHECK(outcome.payload["matched_agents"].empty());
    }
    SECTION("a real subset narrows the ladder's fleet-wide match to the caller's own visible "
            "devices, never the whole fleet") {
        authz::VisibleSet visible{std::unordered_set<std::string>{"agent-2"}};
        auto outcome =
            preview_scope_targets(R"(ostype == "linux")", "alice", visible, nullptr, stub_fn(fleet_match));
        REQUIRE(outcome.kind == ScopePreviewOutcome::Kind::kOk);
        CHECK(outcome.payload["matched_count"] == 1);
        REQUIRE(outcome.payload["matched_agents"].size() == 1);
        CHECK(outcome.payload["matched_agents"][0] == "agent-2");
    }
}

// ── Null ResultSetStore* aborts a from_result_set:/props. atom (mirrors ────
// ── PR-1's H1 null-store fail-closed pattern) — no Postgres needed: a real ──
// ── in-memory AgentRegistry, evaluate_scope bound with every store null. ────

TEST_CASE("preview_scope_targets: a null ResultSetStore* aborts a from_result_set: atom, "
          "never a silent 0-match (H1 fail-closed pattern)",
          "[scope][preview][failclosed]") {
    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    (void)registry.register_agent(info("agent-win"));
    (void)registry.register_agent(info("agent-lin"));

    auto evaluate_scope_fn = [&](const yuzu::scope::Expression& expr, const std::string& principal) {
        return registry.evaluate_scope(expr, nullptr, nullptr, nullptr, principal);
    };

    SECTION("bare form") {
        auto outcome = preview_scope_targets("from_result_set:rs_anything", "alice", std::nullopt,
                                             /*result_set_store=*/nullptr, evaluate_scope_fn);
        REQUIRE(outcome.kind == ScopePreviewOutcome::Kind::kEvaluationAborted);
        CHECK(outcome.detail == "unresolvable");
    }
    SECTION("NOT form — the fail-open shape #4981 closes") {
        auto outcome = preview_scope_targets("NOT from_result_set:rs_anything", "alice",
                                             std::nullopt, /*result_set_store=*/nullptr,
                                             evaluate_scope_fn);
        REQUIRE(outcome.kind == ScopePreviewOutcome::Kind::kEvaluationAborted);
        CHECK(outcome.detail == "unresolvable");
    }
}

TEST_CASE("preview_scope_targets: a null CustomPropertiesStore* aborts a props.<key> atom",
          "[scope][preview][failclosed]") {
    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    (void)registry.register_agent(info("agent-win"));

    auto evaluate_scope_fn = [&](const yuzu::scope::Expression& expr, const std::string& principal) {
        return registry.evaluate_scope(expr, nullptr, nullptr, nullptr, principal);
    };
    auto outcome = preview_scope_targets(R"(props.role == "web")", "alice", std::nullopt, nullptr,
                                         evaluate_scope_fn);
    REQUIRE(outcome.kind == ScopePreviewOutcome::Kind::kEvaluationAborted);
    CHECK(outcome.detail == "unresolvable");
}

// ── #4981 regression: the real bug — NOT from_result_set: with an owned, ──
// ── valid set now correctly EXCLUDES that agent, never "matches everyone" ──

TEST_CASE("preview_scope_targets: NOT from_result_set:<id> over an owned, valid set correctly "
          "excludes that set's members instead of matching the whole fleet (#4981)",
          "[pg][scope][preview]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);
    REQUIRE(store.is_open());

    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    (void)registry.register_agent(info("agent-win"));
    (void)registry.register_agent(info("agent-lin"));

    CreateRequest cr;
    cr.owner_principal = "alice";
    cr.name = "alice-suspects";
    cr.source_kind = std::string(source_kind::kManualCurate);
    cr.source_payload = "{}";
    auto set = store.create_materialized(cr, {"agent-win"});
    REQUIRE(set.has_value());

    auto evaluate_scope_fn = [&](const yuzu::scope::Expression& expr, const std::string& principal) {
        return registry.evaluate_scope(expr, nullptr, nullptr, &store, principal);
    };

    SECTION("bare form matches exactly the set's member") {
        auto outcome = preview_scope_targets("from_result_set:" + set->id, "alice", std::nullopt,
                                             &store, evaluate_scope_fn);
        REQUIRE(outcome.kind == ScopePreviewOutcome::Kind::kOk);
        CHECK(outcome.payload["matched_count"] == 1);
        CHECK(outcome.payload["matched_agents"][0] == "agent-win");
    }
    SECTION("NOT form correctly excludes agent-win — the pre-#4981 bug matched BOTH agents "
            "(the resolver never populated from_result_set: at all, so the atom always "
            "resolved unset, and NOT inverted that to match everyone)") {
        auto outcome = preview_scope_targets("NOT from_result_set:" + set->id, "alice",
                                             std::nullopt, &store, evaluate_scope_fn);
        REQUIRE(outcome.kind == ScopePreviewOutcome::Kind::kOk);
        CHECK(outcome.payload["matched_count"] == 1);
        CHECK(outcome.payload["matched_agents"][0] == "agent-lin");
    }
    SECTION("a foreign (unowned) reference ABORTS — never a silent fleet-wide match") {
        auto outcome = preview_scope_targets("NOT from_result_set:" + set->id, "bob", std::nullopt,
                                             &store, evaluate_scope_fn);
        REQUIRE(outcome.kind == ScopePreviewOutcome::Kind::kEvaluationAborted);
        CHECK(outcome.detail == "owner_check_failed");
        REQUIRE(outcome.failing_refs.size() == 1);
        CHECK(outcome.failing_refs[0] == set->id);
    }
}

// ── props.<key> resolves correctly against a real CustomPropertiesStore ────

TEST_CASE("preview_scope_targets: props.<key> resolves against a real CustomPropertiesStore",
          "[pg][scope][preview]") {
    YUZU_REQUIRE_PG_DB_TPL(db, props_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    CustomPropertiesStore store(pool);
    REQUIRE(store.is_open());
    REQUIRE(store.set_property("agent-web", "role", "web").has_value());

    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    (void)registry.register_agent(info("agent-web"));
    (void)registry.register_agent(info("agent-db"));

    auto evaluate_scope_fn = [&](const yuzu::scope::Expression& expr, const std::string& principal) {
        return registry.evaluate_scope(expr, nullptr, &store, nullptr, principal);
    };

    auto outcome = preview_scope_targets(R"(props.role == "web")", "alice", std::nullopt, nullptr,
                                         evaluate_scope_fn);
    REQUIRE(outcome.kind == ScopePreviewOutcome::Kind::kOk);
    CHECK(outcome.payload["matched_count"] == 1);
    CHECK(outcome.payload["matched_agents"][0] == "agent-web");
}

// ── #4981 adversarial-review finding 2: preview must NOT touch a referenced ─
// ── result set's TTL — readOnlyHint: true must stay truthful. ───────────────

TEST_CASE("preview_scope_targets: never touches an owned result set's "
          "last_used_at/ttl_at — mirrors server.cpp's ACTUAL scope_evaluate_fn "
          "closure (touch_referenced_result_sets=false), the ONE binding both "
          "REST POST /api/v1/scope/preview and MCP preview_scope_targets use "
          "(#4981 adversarial-review finding 2)",
          "[pg][scope][preview]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);
    REQUIRE(store.is_open());

    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    (void)registry.register_agent(info("agent-win"));

    CreateRequest cr;
    cr.owner_principal = "alice";
    cr.name = "alice-preview-touch";
    cr.source_kind = std::string(source_kind::kManualCurate);
    cr.source_payload = "{}";
    auto set = store.create_materialized(cr, {"agent-win"});
    REQUIRE(set.has_value());

    // Deterministically backdate last_used_at/ttl_at by a wide,
    // unambiguous margin BEFORE preview runs (same idiom as
    // test_result_set_store.cpp's TTL-expiry tests, exec_sql above).
    // now_epoch() truncates to whole seconds, so a real touch() landing in
    // the same wall-clock second as create() would otherwise write back
    // the SAME numeric values create_materialized already wrote — an
    // "==before" assertion taken right after create can't tell a real
    // touch from no touch at all (#4981 adversarial-review round 2 finding
    // 1). Backdating by 1800s keeps a comfortable margin under
    // kDefaultTtlSeconds (3600s, so ttl_at stays >= created_at per the
    // table's CHECK) while making a real touch's now_epoch()-based
    // last_used_at/ttl_at land far outside this window.
    constexpr int64_t kBackdateSeconds = 1800;
    exec_sql(db.dsn(), "UPDATE result_set_store.result_sets SET last_used_at = "
                       "last_used_at - " + std::to_string(kBackdateSeconds) +
                       ", ttl_at = ttl_at - " + std::to_string(kBackdateSeconds) +
                       " WHERE id = '" + set->id + "'");

    auto before = store.get(set->id);
    REQUIRE(before.has_value());
    REQUIRE(before->has_value());
    const int64_t backdated_last_used = before->value().last_used_at;
    const int64_t backdated_ttl = before->value().ttl_at;

    // #4981 PR-3: mirrors server.cpp's `scope_evaluate_fn` byte-for-byte
    // (touch_referenced_result_sets=false) — NOT the default-true shape
    // command_routes.cpp/wire_and_dispatch_confined use (see the control
    // TEST_CASE immediately below).
    auto preview_evaluate_scope_fn = [&](const yuzu::scope::Expression& expr,
                                         const std::string& principal) {
        return registry.evaluate_scope(expr, nullptr, nullptr, &store, principal,
                                       /*touch_referenced_result_sets=*/false);
    };

    auto outcome = preview_scope_targets("from_result_set:" + set->id, "alice", std::nullopt,
                                         &store, preview_evaluate_scope_fn);
    REQUIRE(outcome.kind == ScopePreviewOutcome::Kind::kOk);
    CHECK(outcome.payload["matched_count"] == 1);

    auto after = store.get(set->id);
    REQUIRE(after.has_value());
    REQUIRE(after->has_value());
    // Byte-for-byte equal to the BACKDATED values, not merely "unchanged
    // from creation" — a real touch() would jump last_used_at to
    // ~now_epoch() and ttl_at to ~now_epoch()+kDefaultTtlSeconds, both
    // kBackdateSeconds away from what's asserted here, so this is
    // unambiguous proof the touch never fired.
    CHECK(after->value().last_used_at == backdated_last_used);
    CHECK(after->value().ttl_at == backdated_ttl);
}

TEST_CASE("preview_scope_targets: a real-dispatch-shaped evaluate_scope_fn (no 6th "
          "argument — the unchanged binding command_routes.cpp's Scope arm and "
          "wire_and_dispatch_confined use) still touches the referenced result set — "
          "the touch-suppression fix affects ONLY preview's own closure, never real "
          "dispatch (#4981 adversarial-review finding 2 control)",
          "[pg][scope][preview]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);
    REQUIRE(store.is_open());

    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    (void)registry.register_agent(info("agent-win"));

    CreateRequest cr;
    cr.owner_principal = "alice";
    cr.name = "alice-dispatch-touch";
    cr.source_kind = std::string(source_kind::kManualCurate);
    cr.source_payload = "{}";
    auto set = store.create_materialized(cr, {"agent-win"});
    REQUIRE(set.has_value());

    // Same deterministic backdating as the suppression test above (#4981
    // adversarial-review round 2 finding 1) — proves the touch actually
    // fired by a wide, unambiguous margin, rather than relying on
    // "unchanged-or-moved" which a same-wall-clock-second touch could
    // satisfy either way.
    constexpr int64_t kBackdateSeconds = 1800;
    exec_sql(db.dsn(), "UPDATE result_set_store.result_sets SET last_used_at = "
                       "last_used_at - " + std::to_string(kBackdateSeconds) +
                       ", ttl_at = ttl_at - " + std::to_string(kBackdateSeconds) +
                       " WHERE id = '" + set->id + "'");

    auto backdated = store.get(set->id);
    REQUIRE(backdated.has_value());
    REQUIRE(backdated->has_value());
    const int64_t orig_ttl = backdated->value().ttl_at;
    const int64_t orig_last_used = backdated->value().last_used_at;

    // Same binding shape as the real dispatch ladder — no 6th argument, so
    // touch_referenced_result_sets defaults to `true` (agent_registry.hpp).
    auto dispatch_evaluate_scope_fn = [&](const yuzu::scope::Expression& expr,
                                          const std::string& principal) {
        return registry.evaluate_scope(expr, nullptr, nullptr, &store, principal);
    };

    auto outcome = preview_scope_targets("from_result_set:" + set->id, "alice", std::nullopt,
                                         &store, dispatch_evaluate_scope_fn);
    REQUIRE(outcome.kind == ScopePreviewOutcome::Kind::kOk);

    auto after = store.get(set->id);
    REQUIRE(after.has_value());
    REQUIRE(after->has_value());
    // Strictly greater by (most of) the backdated margin — a real touch()
    // jumps last_used_at/ttl_at to now_epoch()-based values, comfortably
    // clear of the backdated window, proving the touch actually fired
    // rather than merely "not having moved backward".
    constexpr int64_t kUnambiguousMargin = kBackdateSeconds / 2;
    CHECK(after->value().ttl_at > orig_ttl + kUnambiguousMargin);
    CHECK(after->value().last_used_at > orig_last_used + kUnambiguousMargin);
}

// ── #4981 adversarial-review finding 3: preview's tag:<key> resolution now ──
// ── matches dispatch exactly, including the live scopable_tags fallback for ─
// ── a locally-connected agent the TagStore has no row for. ──────────────────

TEST_CASE("preview_scope_targets: tag:<key> falls back to a locally-connected agent's "
          "live scopable_tags when the TagStore has no row for that agent — identical "
          "to a real dispatch, closing the stale doc claim that preview was "
          "store-only (#4981 adversarial-review finding 3)",
          "[pg][scope][preview]") {
    yuzu::test::TagStorePg tag_bundle;
    TagStore& tags = *tag_bundle;

    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);

    // agent-live has a live scopable_tags claim but NO TagStore row at all
    // (e.g. a gateway-proxied or not-yet-synced agent, #3295); agent-bare has
    // neither.
    auto live = info("agent-live");
    (*live.mutable_scopable_tags())["env"] = "prod";
    (void)registry.register_agent(live);
    (void)registry.register_agent(info("agent-bare"));

    auto evaluate_scope_fn = [&](const yuzu::scope::Expression& expr,
                                 const std::string& principal) {
        return registry.evaluate_scope(expr, &tags, nullptr, nullptr, principal);
    };

    auto outcome = preview_scope_targets(R"(tag:env == "prod")", "alice", std::nullopt, nullptr,
                                         evaluate_scope_fn);
    REQUIRE(outcome.kind == ScopePreviewOutcome::Kind::kOk);
    CHECK(outcome.payload["matched_count"] == 1);
    CHECK(outcome.payload["matched_agents"][0] == "agent-live");
}

TEST_CASE("scope preview: abort advice covers every Kind and no Kind",
          "[scope][preview][abort_advice]") {
    // The REST and MCP preview handlers both answer an abort from this one table: a transient
    // abort carries the caller's retry hint, a permanent one carries none (null on the wire).
    using K = ScopeEvalError::Kind;
    constexpr std::int64_t kHint = 5000;
    struct Row {
        std::optional<K> kind;
        std::string_view remediation;
        std::optional<std::int64_t> retry_after_ms;
    };
    const std::string_view escalate =
        "this is a permanent condition and will NOT clear on retry; escalate to an operator";
    const std::string_view ready = "retry once the server reports ready";
    const Row rows[] = {
        {K::Unresolvable, escalate, std::nullopt},
        {K::PrincipalUnresolved, escalate, std::nullopt},
        {K::OwnerCheckFailed, escalate, std::nullopt},
        {K::StoreDegraded, ready, kHint},
        {K::PresenceDegraded, ready, kHint},
        {K::ResultSetUnusable, "wait until the set is materialized, then retry", kHint},
        {K::ResultSetUnusablePermanent,
         "re-run the producer that created the set, then use the new set; a set that is partial "
         "because an inventory query left a device out over the per-device limit is partial again "
         "on a re-run until that device is within the limit; rebuild a partial parent set first, "
         "because a set narrowed by a parent inherits the parent's stored counts",
         std::nullopt},
        {std::nullopt, ready, kHint},
    };
    for (const auto& row : rows) {
        const auto advice = scope_abort_advice(row.kind, kHint);
        INFO("kind " << (row.kind ? to_string(*row.kind) : "none"));
        CHECK(advice.remediation == row.remediation);
        CHECK(advice.retry_after_ms == row.retry_after_ms);
    }
}

TEST_CASE("result sets: a not-ready parent's advice depends on its status",
          "[scope][preview][abort_advice]") {
    ResultSet parent;
    parent.status = ResultSetStatus::Pending;
    const auto pending = parent_not_ready_advice(parent);
    CHECK(pending.remediation == "wait until the set is materialized");
    CHECK(pending.retry_after_ms == std::optional<std::int64_t>{5000});
    CHECK(parent_not_ready_message(parent) == kParentPendingMessage);

    parent.status = ResultSetStatus::Failed;
    const auto failed = parent_not_ready_advice(parent);
    CHECK(failed.remediation == "re-create the parent result set");
    CHECK_FALSE(failed.retry_after_ms.has_value());
    CHECK(parent_not_ready_message(parent) == kParentFailedMessage);
}
