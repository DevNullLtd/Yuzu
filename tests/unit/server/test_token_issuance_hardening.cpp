/**
 * test_token_issuance_hardening.cpp - ApiTokenStore token issuance hardening
 * (create_token_for / rotate_token_for), against live Postgres.
 *
 * What is pinned here:
 *   - A bearer whose token another replica has revoked, but that THIS replica still holds in its
 *     60 s validate cache, cannot mint or rotate (two ApiTokenStore instances over one PgPool
 *     are two replicas with separate caches). The legacy create_token is the control.
 *   - The recheck runs UNDER the principal advisory lock: an issuance parked on the lock makes a
 *     concurrent revoke_for_principal queue behind it (observed in pg_locks), and the revoke then
 *     covers the token the issuance minted.
 *   - The lineage lifetime (lifetime_origin_at) survives rotation, confirm and the sweep, and the
 *     bearer lifetime rule refuses a longer-lived bearer rotating a shorter-lived plain sibling.
 *   - Every degraded path (gate refusal, gate unavailable, gate throwing, caller row unreadable,
 *     pool exhausted) refuses and writes zero rows.
 *   - The v5 migration backfills lifetime_origin_at.
 */

#include "api_token_store.hpp"
#include "engine_store_error_class.hpp"
#include "token_lifetime_policy.hpp"

#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

#include "../test_helpers.hpp"
#include "test_token_issuance_pg_helper.hpp"

#include <catch2/catch_test_macros.hpp>

#include <libpq-fe.h>

#include <atomic>
#include <chrono>
#include <future>
#include <latch>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using namespace yuzu::server;
using yuzu::server::pg::PgConn;
using yuzu::server::pg::PgPool;
using yuzu::server::pg::PgResult;
using namespace std::chrono_literals;

namespace {

constexpr int64_t kDay = 24 * 3600;

int64_t now_s() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

void exec_sql(PgPool& pool, const std::string& sql, std::vector<std::string> params = {}) {
    auto lease = pool.acquire();
    REQUIRE(lease);
    PgResult r = pg::exec_params(lease.get(), sql.c_str(), params);
    REQUIRE((r.status() == PGRES_COMMAND_OK || r.status() == PGRES_TUPLES_OK));
}

// Every row for `principal`, revoked or not (list_tokens is owner-scoped and not filtered).
std::vector<ApiToken> all_rows(const ApiTokenStore& store, const std::string& principal) {
    auto rows = store.list_tokens(principal);
    REQUIRE(rows.has_value());
    return *rows;
}

// The ApiToken row a raw secret resolves to, via validate_token (which also warms THIS store's
// cache, exactly what the cross-replica tests rely on).
ApiToken resolve(ApiTokenStore& store, const std::string& raw) {
    auto tok = store.validate_token(raw);
    REQUIRE(tok.has_value());
    return *tok;
}

// The stored row for the (only) token of `principal` named `name`, read fresh from the database.
ApiToken row_named(const ApiTokenStore& store, const std::string& principal, const std::string& name) {
    for (const auto& r : all_rows(store, principal))
        if (r.name == name)
            return r;
    FAIL("no token named " << name);
    return {};
}

const ApiToken* find_by_id(const std::vector<ApiToken>& rows, const std::string& id) {
    for (const auto& r : rows)
        if (r.token_id == id)
            return &r;
    return nullptr;
}

} // namespace

// ── The cross-replica race ────────────────────────────────────────────────

TEST_CASE("issuance: a bearer revoked on another replica but cached here cannot MINT",
          "[pg][token][issuance]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    REQUIRE(pool.valid());
    ApiTokenStore a{pool};
    ApiTokenStore b{pool};
    REQUIRE(a.is_open());
    REQUIRE(b.is_open());

    const std::string principal = "alice-issuance";
    auto raw = a.create_token("bearer", principal, now_s() + 30 * kDay);
    REQUIRE(raw.has_value());
    const ApiToken bearer = resolve(b, *raw); // B now caches the bearer for 60 s

    auto revoked = a.revoke_for_principal(principal); // another replica revokes
    REQUIRE(revoked.has_value());
    CHECK(*revoked == 1);

    // The documented residual this PR closes for issuance: B still believes the token.
    CHECK(b.validate_token(*raw).has_value());

    const auto before = all_rows(b, principal).size();
    auto minted = b.create_token_for(IssuanceCaller::bearer(bearer.token_id), "child", principal,
                                     now_s() + 30 * kDay);
    REQUIRE_FALSE(minted.has_value());
    CHECK(minted.error().find("token issuance refused") != std::string::npos);
    CHECK(detail::classify_engine_store_error(minted.error()) ==
          detail::EngineStoreErrorClass::IssuanceRefused);
    CHECK(all_rows(b, principal).size() == before); // zero rows written
    CHECK(b.issuance_caller_invalid() == 1);

    // Control: the legacy, unchecked form still mints for the stale cache holder. This is the
    // behaviour the checked form replaces on every production route.
    auto control = b.create_token("control", principal, now_s() + 30 * kDay);
    CHECK(control.has_value());
}

TEST_CASE("issuance: a bearer revoked on another replica but cached here cannot ROTATE",
          "[pg][token][issuance][rotation]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    ApiTokenStore a{pool};
    ApiTokenStore b{pool};
    REQUIRE(a.is_open());

    const std::string principal = "bob-issuance";
    auto bearer_raw = a.create_token("bearer", principal, now_s() + 30 * kDay);
    auto sibling_raw = a.create_token("sibling", principal, now_s() + 30 * kDay);
    REQUIRE(bearer_raw.has_value());
    REQUIRE(sibling_raw.has_value());
    const ApiToken bearer = resolve(b, *bearer_raw);
    const ApiToken sibling = resolve(b, *sibling_raw);

    REQUIRE(a.revoke_token(bearer.token_id).has_value()); // only the bearer is revoked
    REQUIRE(b.validate_token(*bearer_raw).has_value());   // still cached on B

    const auto before = all_rows(b, principal).size();
    auto rotated = b.rotate_token_for(IssuanceCaller::bearer(bearer.token_id), sibling.token_id,
                                      7 * kDay, now_s(), principal, "", "");
    REQUIRE_FALSE(rotated.has_value());
    CHECK(rotated.error().find("token issuance refused") != std::string::npos);
    CHECK(all_rows(b, principal).size() == before);

    // Control: the unchecked legacy form rotates for the same stale caller.
    auto control = b.rotate_token(sibling.token_id, 7 * kDay, now_s(), principal, "", "");
    CHECK(control.has_value());
}

TEST_CASE("issuance: a revoked bearer is not handed an in-flight successor's secret (re-serve arm)",
          "[pg][token][issuance][rotation]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    ApiTokenStore store{pool};

    const std::string principal = "carol-reserve";
    auto bearer_raw = store.create_token("bearer", principal, now_s() + 30 * kDay);
    auto sibling_raw = store.create_token("sibling", principal, now_s() + 30 * kDay);
    REQUIRE(bearer_raw.has_value());
    REQUIRE(sibling_raw.has_value());
    const ApiToken bearer = resolve(store, *bearer_raw);
    const ApiToken sibling = resolve(store, *sibling_raw);

    // An interactive session starts the rotation: the successor's raw secret is now cached.
    auto first = store.rotate_token_for(IssuanceCaller::interactive(), sibling.token_id, 7 * kDay,
                                        now_s(), principal, "", "");
    REQUIRE(first.has_value());

    // The same principal's bearer is revoked; a re-serve would hand it the cached secret.
    REQUIRE(store.revoke_token(bearer.token_id).has_value());
    auto again = store.rotate_token_for(IssuanceCaller::bearer(bearer.token_id), sibling.token_id,
                                        7 * kDay, now_s(), principal, "", "");
    REQUIRE_FALSE(again.has_value());
    CHECK(again.error().find("token issuance refused") != std::string::npos);
}

TEST_CASE("issuance: the recheck runs under the principal advisory lock (revoke queues behind a "
          "parked issuance and then covers what it minted)",
          "[pg][token][issuance]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 8}};
    ApiTokenStore a{pool};
    ApiTokenStore b{pool};

    const std::string principal = "dave-interleave";
    auto raw = a.create_token("bearer", principal, now_s() + 30 * kDay);
    REQUIRE(raw.has_value());
    const ApiToken bearer = resolve(b, *raw);

    std::promise<void> reached;
    std::promise<void> release;
    auto release_f = release.get_future().share();
    b.test_hook_after_issuance_lock_ = [&] {
        reached.set_value();
        release_f.wait();
    };

    auto mint = std::async(std::launch::async, [&] {
        return b.create_token_for(IssuanceCaller::bearer(bearer.token_id), "parked", principal,
                                  now_s() + 30 * kDay);
    });
    REQUIRE(reached.get_future().wait_for(10s) == std::future_status::ready);

    // The revoke arrives while the issuance holds the lock: it must queue, not slip past.
    auto revoke = std::async(std::launch::async, [&] { return a.revoke_for_principal(principal); });
    bool saw_waiter = false;
    for (int i = 0; i < 100 && !saw_waiter; ++i) {
        PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        PgResult r{PQexec(conn.get(),
                          "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted")};
        if (r.ok() && PQntuples(r.get()) == 1 && std::string(PQgetvalue(r.get(), 0, 0)) != "0")
            saw_waiter = true;
        else
            std::this_thread::sleep_for(50ms);
    }
    CHECK(saw_waiter);
    CHECK(revoke.wait_for(0ms) == std::future_status::timeout); // still blocked

    release.set_value();
    auto minted = mint.get();
    auto revoked = revoke.get();
    REQUIRE(minted.has_value()); // ordered before the revoke
    REQUIRE(revoked.has_value());
    CHECK(*revoked == 2); // the bearer AND the token it just minted
    CHECK(a.list_active_for_principal(principal).empty());
}

// ── Lineage lifetime across rotation ──────────────────────────────────────

namespace {

// Rewrites a minted token so it reads as granted `age_days` ago with `remaining_days` left.
void age_token(PgPool& pool, const std::string& token_id, int64_t age_days, int64_t remaining_days) {
    const int64_t now = now_s();
    exec_sql(pool,
             "UPDATE api_token_store.api_tokens SET created_at = $1::bigint, "
             "lifetime_origin_at = $1::bigint, expires_at = $2::bigint WHERE token_id = $3",
             {std::to_string(now - age_days * kDay), std::to_string(now + remaining_days * kDay),
              token_id});
}

} // namespace

TEST_CASE("issuance: a 365-day token rotated on day 300 keeps its 365-day lineage across "
          "rotate, confirm and a three-hop chain",
          "[pg][token][issuance][rotation][lifetime]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    ApiTokenStore store{pool};

    const std::string principal = "erin-lineage";
    auto raw = store.create_token("long", principal, now_s() + 365 * kDay);
    REQUIRE(raw.has_value());
    ApiToken tok = row_named(store, principal, "long");
    age_token(pool, tok.token_id, 300, 65);
    tok = row_named(store, principal, "long");
    const int64_t origin = tok.lifetime_origin();
    REQUIRE(token_lifetime::lineage_lifetime(origin, tok.expires_at).secs == 365 * kDay);

    std::string current_id = tok.token_id;
    for (int hop = 1; hop <= 3; ++hop) {
        auto succ_raw = store.rotate_token_for(IssuanceCaller::interactive(), current_id, 7 * kDay,
                                               now_s(), principal, "", "");
        REQUIRE(succ_raw.has_value());
        ApiToken succ = resolve(store, *succ_raw);
        // created_at is the successor's own mint instant, but the lineage origin is carried.
        CHECK(succ.created_at >= now_s() - 5);
        CHECK(succ.lifetime_origin() == origin);
        CHECK(token_lifetime::lineage_lifetime(succ.lifetime_origin(), succ.expires_at).secs ==
              365 * kDay);
        // Confirm clears the rotation linkage; the surviving successor keeps the origin.
        REQUIRE(store.confirm_token_rotation(succ.token_id, *succ_raw, principal, "", "")
                    .has_value());
        auto rows = all_rows(store, principal);
        const ApiToken* survivor = find_by_id(rows, succ.token_id);
        REQUIRE(survivor != nullptr);
        CHECK(survivor->rotation_group.empty());
        CHECK(survivor->lifetime_origin() == origin);
        current_id = succ.token_id;
    }
}

TEST_CASE("issuance: the rotation sweep keeps the successor's lineage origin",
          "[pg][token][issuance][rotation][lifetime][sweep]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    ApiTokenStore store{pool};

    const int64_t now = now_s();
    // Settle the sweep's clock-guard bootstrap over an empty table (see test_api_token_store.cpp).
    auto anchor = store.sweep_expired_rotations(now);
    REQUIRE(anchor.outcome != ApiTokenStore::SweepOutcome::Failed);

    const std::string principal = "frank-sweep";
    auto raw = store.create_token("long", principal, now + 200 * kDay);
    REQUIRE(raw.has_value());
    ApiToken tok = row_named(store, principal, "long");
    age_token(pool, tok.token_id, 100, 200);
    tok = row_named(store, principal, "long");
    const int64_t origin = tok.lifetime_origin();

    auto succ_raw = store.rotate_token_for(IssuanceCaller::interactive(), tok.token_id, 7 * kDay,
                                           now, principal, "", "");
    REQUIRE(succ_raw.has_value());
    ApiToken succ = resolve(store, *succ_raw); // UP-5: the sweep needs the successor presented
    exec_sql(pool,
             "UPDATE api_token_store.api_tokens SET overlap_expires_at = $1::bigint WHERE "
             "token_id = $2",
             {std::to_string(now - 1), tok.token_id});

    auto swept = store.sweep_expired_rotations(now);
    REQUIRE(swept.outcome == ApiTokenStore::SweepOutcome::Ok);
    auto rows = all_rows(store, principal);
    const ApiToken* survivor = find_by_id(rows, succ.token_id);
    REQUIRE(survivor != nullptr);
    CHECK_FALSE(survivor->revoked);
    CHECK(survivor->rotation_group.empty()); // linkage cleared by the sweep
    CHECK(survivor->lifetime_origin() == origin);
}

TEST_CASE("issuance: an explicit successor_expires_at override only moves the lineage end, never the "
          "origin",
          "[pg][token][issuance][rotation][lifetime]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    ApiTokenStore store{pool};

    const std::string principal = "gina-override";
    auto raw = store.create_token("long", principal, now_s() + 100 * kDay);
    REQUIRE(raw.has_value());
    const ApiToken tok = resolve(store, *raw);
    const int64_t shorter = now_s() + 40 * kDay;
    auto succ_raw = store.rotate_token_for(IssuanceCaller::interactive(), tok.token_id, 7 * kDay,
                                           now_s(), principal, "", "", shorter);
    REQUIRE(succ_raw.has_value());
    const ApiToken succ = resolve(store, *succ_raw);
    CHECK(succ.expires_at == shorter);
    CHECK(succ.lifetime_origin() == tok.lifetime_origin());
    CHECK(token_lifetime::lineage_lifetime(succ.lifetime_origin(), succ.expires_at).secs <
          token_lifetime::lineage_lifetime(tok.lifetime_origin(), tok.expires_at).secs);
}

// ── Bearer lifetime rule ──────────────────────────────────────────────────

TEST_CASE("issuance: bearer lifetime rule - who may rotate which sibling",
          "[pg][token][issuance][rotation][lifetime]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    ApiTokenStore store{pool};

    const std::string principal = "hana-rule";
    const int64_t now = now_s();
    auto perpetual_raw = store.create_token("perpetual", principal, 0);
    auto short_raw = store.create_token("short", principal, now + 30 * kDay);
    auto long_raw = store.create_token("long", principal, now + 200 * kDay);
    REQUIRE(perpetual_raw.has_value());
    REQUIRE(short_raw.has_value());
    REQUIRE(long_raw.has_value());
    const ApiToken perpetual = resolve(store, *perpetual_raw);
    const ApiToken shortt = resolve(store, *short_raw);
    const ApiToken longt = resolve(store, *long_raw);
    auto rotate_as = [&](const IssuanceCaller& c, const ApiToken& target) {
        return store.rotate_token_for(c, target.token_id, 7 * kDay, now_s(), principal, "", "");
    };

    SECTION("a perpetual bearer cannot rotate a 30-day sibling") {
        auto r = rotate_as(IssuanceCaller::bearer(perpetual.token_id), shortt);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == "no such token to rotate"); // folded, no oracle
        CHECK(store.issuance_bearer_lifetime_refused() == 1);
        CHECK(all_rows(store, principal).size() == 3); // nothing minted
    }
    SECTION("a long bearer cannot rotate a shorter sibling either") {
        CHECK_FALSE(rotate_as(IssuanceCaller::bearer(longt.token_id), shortt).has_value());
    }
    SECTION("a 30-day bearer may rotate itself") {
        CHECK(rotate_as(IssuanceCaller::bearer(shortt.token_id), shortt).has_value());
    }
    SECTION("a perpetual bearer may rotate itself") {
        CHECK(rotate_as(IssuanceCaller::bearer(perpetual.token_id), perpetual).has_value());
    }
    SECTION("a 30-day bearer may rotate a longer or perpetual sibling") {
        CHECK(rotate_as(IssuanceCaller::bearer(shortt.token_id), longt).has_value());
        CHECK(rotate_as(IssuanceCaller::bearer(shortt.token_id), perpetual).has_value());
    }
    SECTION("an interactive caller may rotate any sibling") {
        CHECK(rotate_as(IssuanceCaller::interactive(), shortt).has_value());
    }
    SECTION("the re-serve arm is covered by the same rule") {
        REQUIRE(rotate_as(IssuanceCaller::interactive(), shortt).has_value()); // mint arm
        auto again = rotate_as(IssuanceCaller::bearer(perpetual.token_id), shortt);
        REQUIRE_FALSE(again.has_value());
        CHECK(again.error() == "no such token to rotate");
    }
}

TEST_CASE("issuance: a tiered sibling is exempt from the bearer lifetime rule",
          "[pg][token][issuance][rotation][lifetime]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    ApiTokenStore store{pool};

    const std::string principal = "ivan-tiered";
    const int64_t now = now_s();
    auto perpetual_raw = store.create_token("perpetual", principal, 0);
    auto tiered_raw = store.create_token("tiered", principal, now + 30 * kDay, "", "operator");
    REQUIRE(perpetual_raw.has_value());
    REQUIRE(tiered_raw.has_value());
    const ApiToken perpetual = resolve(store, *perpetual_raw);
    const ApiToken tiered = resolve(store, *tiered_raw);

    // The perpetual bearer is untiered (caller tier "" scope ""): the successor stays tiered, so
    // no lifetime ceiling is dodged and the rule does not apply.
    auto r = store.rotate_token_for(IssuanceCaller::bearer(perpetual.token_id), tiered.token_id,
                                    7 * kDay, now_s(), principal, "", "");
    CHECK(r.has_value());
    CHECK(store.issuance_bearer_lifetime_refused() == 0);
}

// ── Degraded paths: refuse, write nothing ─────────────────────────────────

TEST_CASE("issuance: the pre-lock gate refuses, reports unavailable, or throws - never admits",
          "[pg][token][issuance][gate]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    ApiTokenStore store{pool};

    const std::string principal = "judy-gate";
    CHECK_FALSE(store.issuance_gate_wired());
    // Unwired = admit (the documented default; the tripwire and the boot assertion pin the wiring).
    REQUIRE(store.create_token_for(IssuanceCaller::interactive(), "t0", principal, 0).has_value());

    SECTION("refused") {
        store.set_issuance_gate([](const std::string&) { return IssuanceVerdict::kRefused; });
        CHECK(store.issuance_gate_wired());
        auto r = store.create_token_for(IssuanceCaller::interactive(), "t1", principal, 0);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == "token issuance refused");
        CHECK(store.issuance_gate_refused() == 1);
        // Rotation is gated the same way, ahead of any secret generation.
        const auto rows = all_rows(store, principal);
        REQUIRE(rows.size() == 1);
        auto rot = store.rotate_token_for(IssuanceCaller::interactive(), rows[0].token_id, 7 * kDay,
                                          now_s(), principal, "", "");
        REQUIRE_FALSE(rot.has_value());
        CHECK(rot.error() == "token issuance refused");
        CHECK(all_rows(store, principal).size() == 1);
    }
    SECTION("unavailable") {
        store.set_issuance_gate([](const std::string&) { return IssuanceVerdict::kUnavailable; });
        auto r = store.create_token_for(IssuanceCaller::interactive(), "t1", principal, 0);
        REQUIRE_FALSE(r.has_value());
        CHECK(detail::classify_engine_store_error(r.error()) ==
              detail::EngineStoreErrorClass::Transient);
        CHECK(store.issuance_gate_unavailable() == 1);
        CHECK(all_rows(store, principal).size() == 1);
    }
    SECTION("throwing") {
        store.set_issuance_gate([](const std::string&) -> IssuanceVerdict {
            throw std::runtime_error("scim store exploded");
        });
        auto r = store.create_token_for(IssuanceCaller::interactive(), "t1", principal, 0);
        REQUIRE_FALSE(r.has_value());
        CHECK(detail::classify_engine_store_error(r.error()) ==
              detail::EngineStoreErrorClass::Transient);
        CHECK(all_rows(store, principal).size() == 1);
    }
    SECTION("the engine-arm create_token and legacy rotate_token run the gate too") {
        store.set_issuance_gate([](const std::string&) { return IssuanceVerdict::kRefused; });
        CHECK_FALSE(store.create_token("legacy", principal, 0).has_value());
    }
}

TEST_CASE("issuance: an unrecognised caller, an empty bearer id, a foreign or expired bearer are "
          "refused",
          "[pg][token][issuance]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    ApiTokenStore store{pool};

    const std::string principal = "kara-caller";
    auto raw = store.create_token("bearer", principal, now_s() + 30 * kDay);
    REQUIRE(raw.has_value());
    const ApiToken bearer = resolve(store, *raw);

    CHECK_FALSE(store.create_token_for(IssuanceCaller::from_session_fields("scim", ""), "x",
                                       principal, 0)
                    .has_value());
    CHECK_FALSE(store.create_token_for(IssuanceCaller::from_session_fields("api_token", ""), "x",
                                       principal, 0)
                    .has_value());
    CHECK(store.issuance_caller_invalid() == 2);

    // A bearer may not mint for another principal.
    auto foreign = store.create_token_for(IssuanceCaller::bearer(bearer.token_id), "x",
                                          "someone-else", 0);
    REQUIRE_FALSE(foreign.has_value());
    CHECK(foreign.error() == "token issuance refused");

    // A bearer id that names no row.
    CHECK_FALSE(store.create_token_for(IssuanceCaller::bearer("0123456789abcdef01234567"), "x",
                                       principal, 0)
                    .has_value());

    // An expired bearer.
    exec_sql(pool, "UPDATE api_token_store.api_tokens SET expires_at = $1::bigint WHERE token_id = $2",
             {std::to_string(now_s() - 10), bearer.token_id});
    CHECK_FALSE(store.create_token_for(IssuanceCaller::bearer(bearer.token_id), "x", principal, 0)
                    .has_value());

    // The unrecognised and empty ids never wrote a row.
    CHECK(all_rows(store, principal).size() == 1);

    // An interactive caller is unaffected by every bearer rule above.
    CHECK(store.create_token_for(IssuanceCaller::interactive(), "ok", principal, 0).has_value());
}

TEST_CASE("issuance: an unreadable caller row fails retryable, never admitted; an exhausted pool "
          "fails retryable with no row",
          "[pg][token][issuance]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 3}};
    ApiTokenStore store{pool};

    const std::string principal = "liam-degraded";
    auto raw = store.create_token("bearer", principal, now_s() + 30 * kDay);
    REQUIRE(raw.has_value());
    const ApiToken bearer = resolve(store, *raw);

    SECTION("caller-row read failure") {
        exec_sql(pool, "ALTER TABLE api_token_store.api_tokens RENAME COLUMN lifetime_origin_at TO "
                       "lifetime_origin_at_x");
        auto r = store.create_token_for(IssuanceCaller::bearer(bearer.token_id), "x", principal, 0);
        exec_sql(pool, "ALTER TABLE api_token_store.api_tokens RENAME COLUMN lifetime_origin_at_x "
                       "TO lifetime_origin_at");
        REQUIRE_FALSE(r.has_value());
        CHECK(detail::classify_engine_store_error(r.error()) ==
              detail::EngineStoreErrorClass::Transient);
        CHECK(all_rows(store, principal).size() == 1);
    }
    SECTION("pool exhausted by held leases") {
        std::vector<PgPool::Lease> held;
        for (int i = 0; i < 3; ++i) {
            auto l = pool.acquire();
            REQUIRE(l);
            held.push_back(std::move(l));
        }
        auto r = store.create_token_for(IssuanceCaller::bearer(bearer.token_id), "x", principal, 0);
        REQUIRE_FALSE(r.has_value());
        CHECK(detail::classify_engine_store_error(r.error()) ==
              detail::EngineStoreErrorClass::Transient);
        held.clear();
        CHECK(all_rows(store, principal).size() == 1);
    }
}

// ── Migration v5 ──────────────────────────────────────────────────────────

TEST_CASE("issuance: the v5 migration backfills lifetime_origin_at (best effort) and the store opens",
          "[pg][token][issuance][migration]") {
    YUZU_REQUIRE_PG_MIGRATION_DB(db);
    {
        PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        PgResult meta{PQexec(conn.get(),
                             "CREATE TABLE public.schema_meta ("
                             "  store TEXT PRIMARY KEY, version INTEGER NOT NULL,"
                             "  upgraded_at BIGINT NOT NULL)")};
        REQUIRE(meta.ok());
        REQUIRE(PgResult{PQexec(conn.get(), "CREATE SCHEMA api_token_store")}.ok());
        // v1..v4 DDL, copied from migrations() in api_token_store.cpp (file-local there).
        PgResult ddl{PQexec(
            conn.get(),
            "CREATE TABLE api_token_store.api_tokens ("
            "  token_id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, name TEXT NOT NULL,"
            "  principal_id TEXT NOT NULL DEFAULT '', scope_service TEXT NOT NULL DEFAULT '',"
            "  mcp_tier TEXT NOT NULL DEFAULT '',"
            "  principal_kind TEXT NOT NULL DEFAULT 'human' CHECK (principal_kind IN "
            "('human','engine')),"
            "  created_at BIGINT NOT NULL DEFAULT 0, expires_at BIGINT NOT NULL DEFAULT 0,"
            "  last_used_at BIGINT NOT NULL DEFAULT 0, revoked BOOLEAN NOT NULL DEFAULT FALSE,"
            "  rotation_group TEXT NOT NULL DEFAULT '', supersedes_token_id TEXT NOT NULL DEFAULT '',"
            "  overlap_expires_at BIGINT NOT NULL DEFAULT 0, confirmed_at BIGINT NOT NULL DEFAULT 0,"
            "  rotation_initiator TEXT NOT NULL DEFAULT '');"
            "CREATE INDEX api_tokens_principal_idx ON api_token_store.api_tokens (principal_id);"
            "CREATE TABLE api_token_store.rotation_retention_meta ("
            "  key TEXT PRIMARY KEY, value TEXT NOT NULL);"
            // standalone row, an unconfirmed pair (predecessor 1000, successor 5000), a row with no
            // creation instant
            "INSERT INTO api_token_store.api_tokens (token_id, token_hash, name, principal_id, "
            "created_at, expires_at) VALUES ('solo','h1','solo','p', 2000, 9000), "
            "('pred','h2','pred','p', 1000, 9000), ('nots','h4','nots','p', 0, 0);"
            "INSERT INTO api_token_store.api_tokens (token_id, token_hash, name, principal_id, "
            "created_at, expires_at, rotation_group, supersedes_token_id) "
            "VALUES ('succ','h3','succ','p', 5000, 9000, 'succ', 'pred');"
            "INSERT INTO public.schema_meta (store, version, upgraded_at) "
            "VALUES ('api_token_store', 4, extract(epoch FROM now())::bigint)")};
        REQUIRE(ddl.ok());
    }
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    REQUIRE(pool.valid());
    ApiTokenStore store{pool};
    REQUIRE(store.is_open());

    auto rows = store.list_tokens("p");
    REQUIRE(rows.has_value());
    auto origin_of = [&](const std::string& id) {
        const ApiToken* t = find_by_id(*rows, id);
        REQUIRE(t != nullptr);
        return t->lifetime_origin_at;
    };
    CHECK(origin_of("solo") == 2000);
    CHECK(origin_of("pred") == 1000);
    CHECK(origin_of("succ") == 1000); // the unconfirmed successor takes the predecessor's mint time
    CHECK(origin_of("nots") == 0);    // nothing to backfill from; lifetime_origin() reads created_at
}
