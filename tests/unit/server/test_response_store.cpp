/**
 * test_response_store.cpp — Unit tests for ResponseStore
 *
 * Covers: CRUD, query filters, TTL, count, multi-agent, ordering, facets,
 * #1634 aggregate scope, and the ADR-0039 retention reap (`reap_expired()`).
 * Migrated Postgres store (ADR-0006/0008/0039, schema `response_store`).
 * PG-gated: skips when YUZU_TEST_POSTGRES_DSN is unset, fails when it is set
 * but broken.
 */

#include "response_store.hpp"

#include "response_cap_rules.hpp"

#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

#include "../test_helpers.hpp"

#include <yuzu/metrics.hpp>

#include <catch2/catch_test_macros.hpp>
#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <filesystem>
#include <format>
#include <fstream>
#include <iterator>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <unordered_set>

#include <libpq-fe.h>

#include <stdexcept>
#include <string>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

using namespace yuzu::server;

// #4990: reads in this file are test oracles, not an operator surface, so they take no tier
// restriction (the tier itself is pinned in test_response_store.cpp / test_response_tier_filter.cpp).
namespace {
const auto kAllRows = yuzu::server::ResponseTierFilter::unrestricted_internal_consumer();
} // namespace
using yuzu::server::pg::PgConn;
using yuzu::server::pg::PgPool;
using yuzu::server::pg::PgResult;

namespace {

// Pre-migrated template (see PgTestTemplate in test_helpers.hpp): every test
// below constructs its own ResponseStore against a clone of this schema.
yuzu::test::PgTestTemplate responsestore_tpl{"responsestore", [](const std::string& dsn) {
    PgPool pool{{.conninfo = dsn, .size = 1}};
    ResponseStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("responsestore template: store failed to migrate");
}};

// Run a raw SQL statement against the test database on a second connection —
// lets a test simulate TTL expiry / poison gc_meta directly.
void exec_sql(const std::string& dsn, const std::string& sql) {
    PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    PgResult r{PQexec(conn.get(), sql.c_str())};
    INFO(PQresultErrorMessage(r.get()));
    REQUIRE(r.ok());
}

// Scalar SELECT on a second connection — column 0, row 0, as text; "" when
// the result set is genuinely empty.
std::string query_scalar(const std::string& dsn, const std::string& sql) {
    PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    PgResult r{PQexec(conn.get(), sql.c_str())};
    INFO(PQresultErrorMessage(r.get()));
    REQUIRE(r.ok());
    if (PQntuples(r.get()) == 0)
        return "";
    return PQgetvalue(r.get(), 0, 0);
}

// PostgreSQL's own clock, for tests that need a plausible reading to poison
// or compare against — mirrors test_audit_store.cpp's own `pg_now`.
std::int64_t pg_now(const std::string& dsn) {
    return std::stoll(query_scalar(dsn, "SELECT EXTRACT(EPOCH FROM now())::bigint"));
}

// #2691 (transplanted from #2663/#2579): a `reap_expired()` pass over an
// EMPTY table settles the durable `bootstrap_settled` marker with nothing
// expired, so `classify()` short-circuits to `Anomaly::None` regardless of
// `no_anchor` and no counter moves. Call BEFORE seeding any expired data so
// a test about something else keeps its original decline-once-not-applicable,
// drains-immediately contract instead of picking up an extra missing-anchor
// decline on its first real pass.
void anchor_guard(ResponseStore& store) {
    store.reap_expired();
    REQUIRE(store.responses_reaped_total() == 0);
}

} // namespace

// ── Lifecycle ──────────────────────────────────────────────────────────────

TEST_CASE("ResponseStore: open against a fresh template clone", "[pg][response_store][db]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    REQUIRE(store.is_open());
}

TEST_CASE("ResponseStore: retention_days() reports the constructor-time window",
          "[pg][response_store][db][retention]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool, 91);
    REQUIRE(store.is_open());
    CHECK(store.retention_days() == 91);
}
TEST_CASE("ResponseStore: bad-path constructor (unroutable DSN) is closed",
          "[response_store]") {
    PgPool bad_pool{{.conninfo = "host=192.0.2.1 port=1 connect_timeout=1", .size = 1}};
    ResponseStore store(bad_pool);
    REQUIRE_FALSE(store.is_open());
    // Reads degrade to nullopt; ingest/reap are silent no-ops.
    CHECK_FALSE(store.query("cmd-x", kAllRows).has_value());
    CHECK(store.total_count(kAllRows) == 0);
    // Not persisted: no throw, and the caller is told.
    CHECK(store.store(StoredResponse{}) == StoreOutcome::Failed);
    store.reap_expired(); // must not throw/crash
}

TEST_CASE("ResponseStore: store and retrieve", "[pg][response_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    REQUIRE(store.is_open());

    StoredResponse resp;
    resp.instruction_id = "cmd-abc123";
    resp.agent_id = "agent-1";
    resp.status = 1; // SUCCESS
    resp.output = "hostname|WORKSTATION-01";
    store.store(resp);

    auto results = store.get_by_instruction("cmd-abc123", kAllRows);
    REQUIRE(results.has_value());
    REQUIRE(results->size() == 1);
    CHECK((*results)[0].instruction_id == "cmd-abc123");
    CHECK((*results)[0].agent_id == "agent-1");
    CHECK((*results)[0].status == 1);
    CHECK((*results)[0].output == "hostname|WORKSTATION-01");
}

// #2691 (Gate 4 unhappy-path UP-5): pg::exec_params binds instruction_id/
// execution_id/plugin unsanitized, as a NUL-terminated C string
// (paramLengths=nullptr) — an embedded NUL byte (valid UTF-8) would
// otherwise silently truncate the bound value at the store layer instead of
// failing the INSERT, letting a forged short instruction_id collide with a
// real one. store() must drop the whole row (counted, never truncate) when
// any of those three fields contains an embedded NUL.
TEST_CASE("ResponseStore: an embedded NUL in instruction_id is dropped, not silently truncated",
          "[pg][response_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);

    StoredResponse resp;
    resp.instruction_id = std::string("victim-instruction") + '\0' + "attacker-payload";
    resp.agent_id = "agent-1";
    resp.status = 1;
    resp.output = "forged";
    store.store(resp);

    // Must NOT appear under the truncated-to prefix "victim-instruction" —
    // that would be exactly the forgery-via-truncation UP-5 describes.
    auto results = store.get_by_instruction("victim-instruction", kAllRows);
    REQUIRE(results.has_value());
    CHECK(results->empty());
}

TEST_CASE("ResponseStore: an embedded NUL in execution_id or plugin is also dropped",
          "[pg][response_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);

    StoredResponse r1;
    r1.instruction_id = "cmd-exec-nul";
    r1.agent_id = "agent-1";
    r1.status = 1;
    r1.execution_id = std::string("real-exec") + '\0' + "junk";
    store.store(r1);

    StoredResponse r2;
    r2.instruction_id = "cmd-plugin-nul";
    r2.agent_id = "agent-1";
    r2.status = 1;
    r2.plugin = std::string("real-plugin") + '\0' + "junk";
    store.store(r2);

    auto results1 = store.get_by_instruction("cmd-exec-nul", kAllRows);
    REQUIRE(results1.has_value());
    CHECK(results1->empty());

    auto results2 = store.get_by_instruction("cmd-plugin-nul", kAllRows);
    REQUIRE(results2.has_value());
    CHECK(results2->empty());
}

// #2691 (Gate 8 security-guardian): agent_id shares the identical hazard —
// Register() validates length/non-emptiness but not embedded-NUL, so a
// maliciously-enrolled device's responses could otherwise land, truncated,
// under a shorter real device's agent_id.
TEST_CASE("ResponseStore: an embedded NUL in agent_id is also dropped, not silently truncated",
          "[pg][response_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);

    StoredResponse resp;
    resp.instruction_id = "cmd-agent-nul";
    resp.agent_id = std::string("victim-agent") + '\0' + "attacker-payload";
    resp.status = 1;
    resp.output = "forged";
    store.store(resp);

    ResponseQuery q;
    q.agent_id = "victim-agent";
    auto results = store.query("cmd-agent-nul", kAllRows, q);
    REQUIRE(results.has_value());
    CHECK(results->empty());
}

TEST_CASE("ResponseStore: multiple responses same instruction", "[pg][response_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);

    for (int i = 0; i < 5; ++i) {
        StoredResponse resp;
        resp.instruction_id = "cmd-multi";
        resp.agent_id = "agent-" + std::to_string(i);
        resp.status = 1;
        resp.output = "data-" + std::to_string(i);
        store.store(resp);
    }

    auto results = store.get_by_instruction("cmd-multi", kAllRows);
    REQUIRE(results.has_value());
    CHECK(results->size() == 5);
}

TEST_CASE("ResponseStore: query with agent_id filter", "[pg][response_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);

    for (const auto& aid : {"agent-a", "agent-b", "agent-a"}) {
        StoredResponse resp;
        resp.instruction_id = "cmd-filter";
        resp.agent_id = aid;
        resp.status = 1;
        resp.output = "ok";
        store.store(resp);
    }

    ResponseQuery q;
    q.agent_id = "agent-a";
    auto results = store.query("cmd-filter", kAllRows, q);
    REQUIRE(results.has_value());
    CHECK(results->size() == 2);
}

TEST_CASE("ResponseStore: query with status filter", "[pg][response_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);

    StoredResponse r1;
    r1.instruction_id = "cmd-status";
    r1.agent_id = "agent-1";
    r1.status = 1; // SUCCESS
    r1.output = "ok";
    store.store(r1);

    StoredResponse r2;
    r2.instruction_id = "cmd-status";
    r2.agent_id = "agent-1";
    r2.status = 2; // FAILURE
    r2.output = "fail";
    store.store(r2);

    ResponseQuery q;
    q.status = 2;
    auto results = store.query("cmd-status", kAllRows, q);
    REQUIRE(results.has_value());
    REQUIRE(results->size() == 1);
    CHECK((*results)[0].output == "fail");
}

TEST_CASE("ResponseStore: query with limit and offset", "[pg][response_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);

    const auto same_second = static_cast<int64_t>(std::time(nullptr));
    for (int i = 0; i < 10; ++i) {
        StoredResponse resp;
        resp.instruction_id = "cmd-page";
        resp.timestamp = same_second;
        resp.agent_id = "agent-1";
        resp.status = 1;
        resp.output = "row-" + std::to_string(i);
        store.store(resp);
    }

    ResponseQuery q;
    q.limit = 3;
    q.offset = 0;
    auto page1 = store.query("cmd-page", kAllRows, q);
    REQUIRE(page1.has_value());
    REQUIRE(page1->size() == 3);

    q.offset = 3;
    auto page2 = store.query("cmd-page", kAllRows, q);
    REQUIRE(page2.has_value());
    REQUIRE(page2->size() == 3);
    CHECK(page1->front().output == "row-9");
    CHECK(page1->back().output == "row-7");
    CHECK(page2->front().output == "row-6");
    CHECK(page2->back().output == "row-4");

    StoredResponse late;
    late.instruction_id = "cmd-page";
    late.timestamp = same_second - 60;
    late.agent_id = "agent-1";
    late.status = 1;
    late.output = "trailer";
    store.store(late);
    q.offset = 0;
    REQUIRE(store.query("cmd-page", kAllRows, q)->front().output == "row-9");
    q.order_by_id = true;
    q.agent_id = late.agent_id;
    REQUIRE(store.query("cmd-page", kAllRows, q)->front().output == "trailer");
}

// #2691 (Doomgoose finding #2): a negative limit bound raw into `LIMIT $N`
// is not a benign empty query — Postgres rejects a negative LIMIT outright,
// so before the fix this failed the statement and read as store degradation
// (nullopt) rather than falling back to the struct's default page size.
TEST_CASE("ResponseStore: a negative limit is sanitized, not a degrade",
          "[pg][response_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);

    StoredResponse resp;
    resp.instruction_id = "cmd-negfix";
    resp.agent_id = "agent-1";
    resp.status = 1;
    store.store(resp);

    ResponseQuery q;
    q.limit = -1;
    auto out = store.query("cmd-negfix", kAllRows, q);
    REQUIRE(out.has_value()); // NOT a degrade
    CHECK(out->size() == 1);

    auto out2 = store.query_by_execution("nonexistent-exec", kAllRows, q);
    REQUIRE(out2.has_value()); // engaged-empty (unknown execution_id), not a degrade
}

TEST_CASE("ResponseStore: empty query returns an engaged-empty vector, not a degrade",
          "[pg][response_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    auto results = store.get_by_instruction("nonexistent", kAllRows);
    REQUIRE(results.has_value());
    CHECK(results->empty());
}

TEST_CASE("ResponseStore: total_count", "[pg][response_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    REQUIRE(store.total_count(kAllRows) == 0);

    StoredResponse resp;
    resp.instruction_id = "cmd-count";
    resp.agent_id = "agent-1";
    resp.status = 1;
    resp.output = "ok";
    store.store(resp);

    REQUIRE(store.total_count(kAllRows) == 1);
}

TEST_CASE("ResponseStore: error_detail stored", "[pg][response_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);

    StoredResponse resp;
    resp.instruction_id = "cmd-err";
    resp.agent_id = "agent-1";
    resp.status = 2;
    resp.output = "";
    resp.error_detail = "plugin not found";
    store.store(resp);

    auto results = store.get_by_instruction("cmd-err", kAllRows);
    REQUIRE(results.has_value());
    REQUIRE(results->size() == 1);
    CHECK((*results)[0].error_detail == "plugin not found");
}

TEST_CASE("ResponseStore: large output stored", "[pg][response_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);

    StoredResponse resp;
    resp.instruction_id = "cmd-large";
    resp.agent_id = "agent-1";
    resp.status = 1;
    resp.output = std::string(100000, 'X');
    store.store(resp);

    auto results = store.get_by_instruction("cmd-large", kAllRows);
    REQUIRE(results.has_value());
    REQUIRE(results->size() == 1);
    CHECK((*results)[0].output.size() == 100000);
}

// ADR-0039 addendum: `output`/`error_detail` are untrusted agent-supplied
// bytes; Postgres TEXT requires valid server-encoding (unlike SQLite's
// permissive TEXT affinity), so store() sanitizes to U+FFFD before the
// insert (sanitize_utf8_strict, utf8_sanitize.hpp) — the row still LANDS
// (never a fail-soft drop from a self-inflicted encoding rejection),
// preserving the #1593 guarantee (test_rest_bundle.cpp's REST-level pin).
TEST_CASE("ResponseStore: invalid-UTF-8 output is sanitized to U+FFFD, not dropped",
          "[pg][response_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);

    StoredResponse resp;
    resp.instruction_id = "cmd-badutf8";
    resp.agent_id = "agent-1";
    resp.status = 1;
    resp.output = std::string(1, '\xff') + "binary";
    resp.error_detail = std::string(1, '\xfe') + "err";
    store.store(resp);

    auto results = store.get_by_instruction("cmd-badutf8", kAllRows);
    REQUIRE(results.has_value());
    REQUIRE(results->size() == 1); // present, not silently dropped
    CHECK((*results)[0].output == "\xEF\xBF\xBD" "binary");
    CHECK((*results)[0].error_detail == "\xEF\xBF\xBD" "err");
}

// Facets are derived from `sanitized_output` (response_store.cpp:324), NOT the
// raw bytes — so an invalid-UTF-8 facet value must land as its U+FFFD-defanged
// form, never a raw byte the facet INSERT would reject (SQLSTATE 22021) and
// silently ROLLBACK-TO-SAVEPOINT away. The plain-output UTF-8 test above leaves
// `plugin` empty and so skips the whole facet block; this one exercises the
// post-sanitize-derivation invariant with a real schema.
TEST_CASE("ResponseStore: facets are derived post-sanitize (invalid-UTF-8 value defanged)",
          "[pg][response_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);

    // vuln_scan schema: severity|category|title|detail. Put an invalid byte in
    // the category field (col_idx 1) — the facet value must come back defanged.
    StoredResponse resp;
    resp.instruction_id = "cmd-facet-badutf8";
    resp.agent_id = "agent-1";
    resp.status = 1;
    resp.plugin = "vuln_scan";
    resp.output = std::string("high|") + '\xff' + "category|title|detail";
    store.store(resp);

    auto facets = store.facet_values("cmd-facet-badutf8", kAllRows, /*col_idx=*/1);
    REQUIRE(facets.has_value());
    REQUIRE(facets->size() == 1); // derived, not dropped
    CHECK((*facets)[0].value == "\xEF\xBF\xBD" "category");
    // No raw invalid byte survived into the persisted facet value.
    CHECK((*facets)[0].value.find('\xff') == std::string::npos);
}

// finalize_terminal_status binds the agent-supplied error message; like store()
// it must U+FFFD-defang it (Gate 2 security MEDIUM). An unsanitized non-UTF-8
// byte would fail the UPDATE (SQLSTATE 22021), leaving the RUNNING row never
// finalized and no fallback frame — the #1593 "real result must surface" gap
// reopened on the finalize path.
TEST_CASE("ResponseStore: finalize_terminal_status sanitizes error_detail (invalid UTF-8)",
          "[pg][response_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);

    // A RUNNING row (status 0) awaiting its terminal frame.
    StoredResponse running;
    running.instruction_id = "cmd-finalize-badutf8";
    running.agent_id = "agent-1";
    running.execution_id = "exec-1";
    running.status = 0;
    running.output = "partial output";
    store.store(running);

    // Terminal frame carries a non-UTF-8 error message.
    const std::string bad_err = std::string(1, '\xff') + "boom";
    auto fr = store.finalize_terminal_status("cmd-finalize-badutf8", "agent-1", /*status=*/2,
                                             bad_err, "exec-1", /*plugin_result_status=*/0);
    CHECK(fr == ResponseStore::FinalizeResult::Updated); // row finalized, not lost to 22021

    auto results = store.get_by_instruction("cmd-finalize-badutf8", kAllRows);
    REQUIRE(results.has_value());
    REQUIRE(results->size() == 1);
    CHECK((*results)[0].status == 2);
    CHECK((*results)[0].error_detail == "\xEF\xBF\xBD" "boom");
    CHECK((*results)[0].error_detail.find('\xff') == std::string::npos);
}

// The same ingest cap store() applies to error_detail must bound the terminal
// frame's message too (ledger row error-detail-not-truncated-at-finalize-
// terminal-status): a terminal frame's error message cannot exceed the
// documented per-row worst case (2 MiB plus the truncation marker).
TEST_CASE("ResponseStore: finalize_terminal_status truncates an over-cap error_detail",
          "[pg][response_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);

    constexpr std::size_t kCap = 2ull * 1024 * 1024; // kMaxIngestBytes
    const std::string marker = "\n...[truncated by server ingest cap]";

    auto make_running = [&](const std::string& id) {
        StoredResponse running;
        running.instruction_id = id;
        running.agent_id = "agent-1";
        running.execution_id = "exec-1";
        running.status = 0;
        store.store(running);
    };

    // Structural UTF-8 validity (lead/continuation byte shape), enough to
    // prove the cut multibyte character did not reach PG or the row raw.
    auto valid_utf8 = [](const std::string& s) {
        std::size_t i = 0;
        while (i < s.size()) {
            const auto c = static_cast<unsigned char>(s[i]);
            std::size_t n = c < 0x80 ? 1 : (c >> 5) == 0x6 ? 2 : (c >> 4) == 0xE ? 3
                          : (c >> 3) == 0x1E ? 4 : 0;
            if (n == 0 || i + n > s.size())
                return false;
            for (std::size_t k = 1; k < n; ++k)
                if ((static_cast<unsigned char>(s[i + k]) & 0xC0) != 0x80)
                    return false;
            i += n;
        }
        return true;
    };

    SECTION("over-cap message with a multibyte char straddling the cut") {
        make_running("cmd-final-overcap");
        // U+20AC (E2 82 AC) begins one byte before the cap, so the raw-byte
        // cut lands inside it and leaves a dangling lead byte.
        const std::string big = std::string(kCap - 1, 'x') + "\xE2\x82\xAC" + std::string(500, 'y');
        auto fr = store.finalize_terminal_status("cmd-final-overcap", "agent-1", /*status=*/2,
                                                 big, "exec-1", /*plugin_result_status=*/0);
        CHECK(fr == ResponseStore::FinalizeResult::Updated);

        auto results = store.get_by_instruction("cmd-final-overcap", kAllRows);
        REQUIRE(results.has_value());
        REQUIRE(results->size() == 1);
        const std::string& stored = (*results)[0].error_detail;
        CHECK((*results)[0].status == 2);
        CHECK(stored.size() < big.size()); // genuinely truncated
        // Bounded: the cap plus the marker, plus at most a few bytes of
        // U+FFFD expansion for the severed lead byte.
        CHECK(stored.size() <= kCap + marker.size() + 6);
        CHECK(stored.find("truncated by server ingest cap") != std::string::npos);
        CHECK(stored.find(std::string(500, 'y')) == std::string::npos); // tail dropped
        CHECK(stored.compare(0, kCap - 1, std::string(kCap - 1, 'x')) == 0);
        CHECK(valid_utf8(stored));
    }

    SECTION("a message of exactly the cap is stored whole and one byte over is cut") {
        make_running("cmd-final-exact");
        const std::string exact(kCap, 'x');
        REQUIRE(store.finalize_terminal_status("cmd-final-exact", "agent-1", /*status=*/2, exact,
                                               "exec-1", /*plugin_result_status=*/0) ==
                ResponseStore::FinalizeResult::Updated);
        auto at_cap = store.get_by_instruction("cmd-final-exact", kAllRows);
        REQUIRE(at_cap.has_value());
        REQUIRE(at_cap->size() == 1);
        CHECK((*at_cap)[0].error_detail == exact); // <= cap: no marker, no cut

        make_running("cmd-final-over");
        const std::string over(kCap + 1, 'x');
        REQUIRE(store.finalize_terminal_status("cmd-final-over", "agent-1", /*status=*/2, over,
                                               "exec-1", /*plugin_result_status=*/0) ==
                ResponseStore::FinalizeResult::Updated);
        auto above = store.get_by_instruction("cmd-final-over", kAllRows);
        REQUIRE(above.has_value());
        REQUIRE(above->size() == 1);
        const auto& e = (*above)[0].error_detail;
        CHECK(e == std::string(kCap, 'x') + marker); // cap bytes kept, then the marker
    }

    SECTION("short message is stored verbatim") {
        make_running("cmd-final-short");
        const std::string msg = "boom: caf\xC3\xA9 failed";
        auto fr = store.finalize_terminal_status("cmd-final-short", "agent-1", /*status=*/2, msg,
                                                 "exec-1", /*plugin_result_status=*/0);
        CHECK(fr == ResponseStore::FinalizeResult::Updated);
        auto results = store.get_by_instruction("cmd-final-short", kAllRows);
        REQUIRE(results.has_value());
        REQUIRE(results->size() == 1);
        CHECK((*results)[0].error_detail == msg);
    }
}

TEST_CASE("ResponseStore: timestamp ordering", "[pg][response_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);

    for (int64_t ts : {100, 300, 200}) {
        StoredResponse resp;
        resp.instruction_id = "cmd-order";
        resp.agent_id = "agent-1";
        resp.timestamp = ts;
        resp.status = 1;
        resp.output = std::to_string(ts);
        store.store(resp);
    }

    auto results = store.get_by_instruction("cmd-order", kAllRows);
    REQUIRE(results.has_value());
    REQUIRE(results->size() == 3);
    // DESC ordering
    CHECK((*results)[0].timestamp >= (*results)[1].timestamp);
    CHECK((*results)[1].timestamp >= (*results)[2].timestamp);
}

TEST_CASE("ResponseStore: query with time range", "[pg][response_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);

    for (int64_t ts : {100, 200, 300, 400, 500}) {
        StoredResponse resp;
        resp.instruction_id = "cmd-range";
        resp.agent_id = "agent-1";
        resp.timestamp = ts;
        resp.status = 1;
        resp.output = "t" + std::to_string(ts);
        store.store(resp);
    }

    ResponseQuery q;
    q.since = 200;
    q.until = 400;
    auto results = store.query("cmd-range", kAllRows, q);
    REQUIRE(results.has_value());
    CHECK(results->size() == 3);
}

TEST_CASE("ResponseStore: ResponseQuery since and until are presence-tracked so a literal 0 is "
          "not the unbounded sentinel (#4644)",
          "[pg][response_store][since_until]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    for (int64_t ts : {100, 200, 300}) {
        StoredResponse r;
        r.instruction_id = "cmd-presence";
        r.agent_id = "agent-1";
        r.status = 1;
        r.output = "t" + std::to_string(ts);
        r.timestamp = ts;
        r.execution_id = "exec-presence";
        store.store(r);
    }

    // Defaults are unset: no bound on either side.
    ResponseQuery none;
    CHECK_FALSE(none.since.has_value());
    CHECK_FALSE(none.until.has_value());

    ResponseQuery since_zero;
    since_zero.since = 0; // literal bound at the epoch: matches every stored row, like unset
    ResponseQuery until_set;
    until_set.until = 200; // bounded subset: inclusive upper bound
    ResponseQuery both;
    both.since = 0;
    both.until = 200;
    ResponseQuery window;
    window.since = 200;
    window.until = 200;

    const auto rows_via = [&](const ResponseQuery& q) {
        auto a = store.query("cmd-presence", kAllRows, q);
        auto b = store.query_by_execution("exec-presence", kAllRows, q);
        auto c = store.query_bounded("cmd-presence", kAllRows, q, std::nullopt, 1u << 20);
        REQUIRE(a.has_value());
        REQUIRE(b.has_value());
        REQUIRE(c.has_value());
        AggregationQuery aq;
        aq.group_by = "status";
        aq.op = AggregateOp::Count;
        auto d = store.aggregate("cmd-presence", kAllRows, aq, q);
        REQUIRE(d.has_value());
        int64_t agg_total = 0;
        for (const auto& g : *d)
            agg_total += g.count;
        REQUIRE(static_cast<int64_t>(a->size()) == agg_total);
        REQUIRE(a->size() == b->size());
        REQUIRE(a->size() == c->rows.size());
        return a->size();
    };
    CHECK(rows_via(none) == 3);
    CHECK(rows_via(since_zero) == 3);
    CHECK(rows_via(until_set) == 2);
    CHECK(rows_via(both) == 2);
    CHECK(rows_via(window) == 1);

    // Presence, not a sentinel: a literal `until = 0` is an upper bound at the epoch that
    // matches nothing. The REST edge rejects it before it can get here; the store must not
    // quietly turn it back into "unbounded".
    ResponseQuery until_zero;
    until_zero.until = 0;
    CHECK(rows_via(until_zero) == 0);
}

TEST_CASE("ResponseStore: multiple instructions", "[pg][response_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);

    for (const auto& id : {"cmd-1", "cmd-2", "cmd-3"}) {
        StoredResponse resp;
        resp.instruction_id = id;
        resp.agent_id = "agent-1";
        resp.status = 1;
        resp.output = "ok";
        store.store(resp);
    }

    CHECK(store.get_by_instruction("cmd-1", kAllRows)->size() == 1);
    CHECK(store.get_by_instruction("cmd-2", kAllRows)->size() == 1);
    CHECK(store.get_by_instruction("cmd-99", kAllRows)->size() == 0);
    CHECK(store.total_count(kAllRows) == 3);
}

TEST_CASE("ResponseStore: ttl_expires_at set from retention", "[pg][response_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool, /*retention_days=*/30);

    StoredResponse resp;
    resp.instruction_id = "cmd-ttl";
    resp.agent_id = "agent-1";
    resp.status = 1;
    resp.output = "ok";
    store.store(resp);

    auto results = store.get_by_instruction("cmd-ttl", kAllRows);
    REQUIRE(results.has_value());
    REQUIRE(results->size() == 1);
    CHECK((*results)[0].ttl_expires_at > 0);
}

TEST_CASE("ResponseStore: custom ttl_expires_at preserved", "[pg][response_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);

    StoredResponse resp;
    resp.instruction_id = "cmd-custom-ttl";
    resp.agent_id = "agent-1";
    resp.status = 1;
    resp.output = "ok";
    resp.ttl_expires_at = 999999;
    store.store(resp);

    auto results = store.get_by_instruction("cmd-custom-ttl", kAllRows);
    REQUIRE(results.has_value());
    REQUIRE(results->size() == 1);
    CHECK((*results)[0].ttl_expires_at == 999999);
}

// shorten_ttl (#7627): the quarantine reconciler's recurring status replies are kept for a day.
TEST_CASE("ResponseStore: shorten_ttl lowers ttl_expires_at for that command and agent only, and never "
          "raises an earlier expiry",
          "[pg][response_store][shorten_ttl]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool, /*retention_days=*/30);

    const auto put = [&](const std::string& command, const std::string& agent, std::int64_t ttl = 0) {
        StoredResponse resp;
        resp.instruction_id = command;
        resp.agent_id = agent;
        resp.status = 1;
        resp.output = "status|active";
        resp.ttl_expires_at = ttl; // 0 = the default retention (30 days from now)
        store.store(resp);
    };
    const auto ttl_of = [&](const std::string& command, const std::string& agent) {
        auto rows = store.query(command, kAllRows, ResponseQuery{.agent_id = agent});
        REQUIRE(rows.has_value());
        REQUIRE(rows->size() == 1);
        return rows->front().ttl_expires_at;
    };
    const std::int64_t before = static_cast<std::int64_t>(std::time(nullptr));
    put("cmd-a", "agent-1");
    put("cmd-a", "agent-2");
    put("cmd-b", "agent-1");
    put("cmd-early", "agent-1", /*ttl=*/before + 3600); // already expires in an hour
    const auto thirty_days = before + 30 * 86400;
    REQUIRE(ttl_of("cmd-a", "agent-1") >= thirty_days);

    REQUIRE(store.shorten_ttl("cmd-a", "agent-1", std::chrono::hours(24)));
    const std::int64_t after = static_cast<std::int64_t>(std::time(nullptr));
    CHECK(ttl_of("cmd-a", "agent-1") >= before + 86400);
    CHECK(ttl_of("cmd-a", "agent-1") <= after + 86400);
    // the same command for another agent, and another command for the same agent, are untouched
    CHECK(ttl_of("cmd-a", "agent-2") >= thirty_days);
    CHECK(ttl_of("cmd-b", "agent-1") >= thirty_days);

    // never raises: an expiry already earlier than the new one stays
    REQUIRE(store.shorten_ttl("cmd-early", "agent-1", std::chrono::hours(24)));
    CHECK(ttl_of("cmd-early", "agent-1") == before + 3600);

    // an unknown command is a successful no-op, not a failure
    CHECK(store.shorten_ttl("cmd-none", "agent-1", std::chrono::hours(24)));
}

TEST_CASE("ResponseStore: shorten_ttl leaves a row kept forever (retention 0) alone",
          "[pg][response_store][shorten_ttl]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool, /*retention_days=*/0);
    StoredResponse resp;
    resp.instruction_id = "cmd-forever";
    resp.agent_id = "agent-1";
    resp.status = 1;
    resp.output = "status|active";
    store.store(resp);
    auto rows = store.query("cmd-forever", kAllRows, ResponseQuery{.agent_id = "agent-1"});
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1);
    CHECK(rows->front().ttl_expires_at == 0); // never expires

    // A server set to keep responses forever keeps these too: the call succeeds and changes nothing,
    // so the reaper (which takes only ttl_expires_at > 0) never sees the row.
    REQUIRE(store.shorten_ttl("cmd-forever", "agent-1", std::chrono::hours(24)));
    rows = store.query("cmd-forever", kAllRows, ResponseQuery{.agent_id = "agent-1"});
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1);
    CHECK(rows->front().ttl_expires_at == 0);
}

// ============================================================================
// PR 2 — execution_id column + query_by_execution exact correlation.
// ============================================================================

TEST_CASE("ResponseStore PR2: execution_id default empty for legacy writers",
          "[pg][response_store][execution_id]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    StoredResponse r;
    r.instruction_id = "cmd-legacy-1";
    r.agent_id = "agent-1";
    r.status = 1;
    r.output = "ok";
    // Caller did NOT set execution_id — legacy / out-of-band path.
    store.store(r);

    auto rows = store.get_by_instruction("cmd-legacy-1", kAllRows);
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1);
    CHECK((*rows)[0].execution_id.empty());
}

TEST_CASE("ResponseStore PR2: execution_id round-trip when stamped at write",
          "[pg][response_store][execution_id]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    StoredResponse r;
    r.instruction_id = "cmd-pr2-1";
    r.agent_id = "agent-1";
    r.status = 1;
    r.output = "ok";
    r.execution_id = "exec-aaaa-bbbb-cccc-dddd-eeee";
    store.store(r);

    auto rows = store.get_by_instruction("cmd-pr2-1", kAllRows);
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1);
    CHECK((*rows)[0].execution_id == "exec-aaaa-bbbb-cccc-dddd-eeee");
}

TEST_CASE("ResponseStore PR2: query_by_execution returns only matching exec",
          "[pg][response_store][execution_id]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    // Two executions of the same definition (same command_id namespace).
    StoredResponse a;
    a.instruction_id = "cmd-shared";
    a.agent_id = "agent-1";
    a.status = 1;
    a.output = "from-exec-A";
    a.execution_id = "exec-A";
    store.store(a);

    StoredResponse b;
    b.instruction_id = "cmd-shared";
    b.agent_id = "agent-1";
    b.status = 1;
    b.output = "from-exec-B";
    b.execution_id = "exec-B";
    store.store(b);

    auto from_a = store.query_by_execution("exec-A", kAllRows);
    REQUIRE(from_a.has_value());
    REQUIRE(from_a->size() == 1);
    CHECK((*from_a)[0].output == "from-exec-A");

    auto from_b = store.query_by_execution("exec-B", kAllRows);
    REQUIRE(from_b.has_value());
    REQUIRE(from_b->size() == 1);
    CHECK((*from_b)[0].output == "from-exec-B");
}

TEST_CASE("ResponseStore: query_by_execution pages by keyset over a tied timestamp and past a "
          "row reaped between two pages",
          "[pg][response_store][execution_id][keyset]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    REQUIRE(store.is_open());
    // Five rows at ONE timestamp (epoch seconds; a fleet answers in bursts).
    for (int i = 0; i < 5; ++i) {
        StoredResponse r;
        r.instruction_id = "cmd-keyset";
        r.agent_id = "agent-" + std::to_string(i);
        r.status = 1;
        r.output = "ok";
        r.execution_id = "exec-keyset";
        r.timestamp = 1700000000;
        store.store(r);
    }
    ResponseQuery q;
    q.limit = 2;
    auto page1 = store.query_by_execution("exec-keyset", kAllRows, q);
    REQUIRE(page1.has_value());
    REQUIRE(page1->size() == 2);
    // The order is total: newest first, then id descending inside the tie.
    CHECK((*page1)[0].id > (*page1)[1].id);

    // A row of the first page is reaped before the second page is read. An offset walk would
    // shift the remaining rows up by one and skip the first unread row; the keyset read does
    // not, because it continues from the last row seen, not from a position.
    {
        auto lease = pool.try_acquire_for(std::chrono::seconds(5));
        REQUIRE(lease);
        pg::PgResult del = pg::exec_params(
            lease.get(), "DELETE FROM response_store.responses WHERE id = $1",
            std::vector<std::string>{std::to_string((*page1)[0].id)});
        REQUIRE(del.status() == PGRES_COMMAND_OK);
    }

    std::set<std::string> seen{(*page1)[0].agent_id, (*page1)[1].agent_id};
    int64_t last_id = (*page1)[1].id;
    q.continue_after = {(*page1)[1].timestamp, (*page1)[1].id};
    for (int pages = 0; pages < 10; ++pages) {
        auto page = store.query_by_execution("exec-keyset", kAllRows, q);
        REQUIRE(page.has_value());
        for (const auto& r : *page) {
            CHECK(r.id < last_id); // strictly after the cursor in read order, never a repeat
            last_id = r.id;
            CHECK(seen.insert(r.agent_id).second);
        }
        if (page->size() < 2)
            break;
        q.continue_after = {page->back().timestamp, page->back().id};
    }
    CHECK(seen == std::set<std::string>{"agent-0", "agent-1", "agent-2", "agent-3", "agent-4"});

    // The same walk by offset, for contrast, skips the row that moved up into page one.
    ResponseQuery by_offset;
    by_offset.limit = 2;
    by_offset.offset = 2;
    auto offset_page2 = store.query_by_execution("exec-keyset", kAllRows, by_offset);
    REQUIRE(offset_page2.has_value());
    std::set<std::string> offset_seen{(*page1)[1].agent_id};
    for (const auto& r : *offset_page2)
        offset_seen.insert(r.agent_id);
    by_offset.offset = 4;
    auto offset_page3 = store.query_by_execution("exec-keyset", kAllRows, by_offset);
    REQUIRE(offset_page3.has_value());
    for (const auto& r : *offset_page3)
        offset_seen.insert(r.agent_id);
    CHECK(offset_seen.size() == 3); // four rows remain; one was skipped
}

TEST_CASE("ResponseStore: query_by_execution breaks a timestamp tie by id descending whatever "
          "the heap order",
          "[pg][response_store][execution_id][keyset]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    REQUIRE(store.is_open());
    for (int i = 0; i < 5; ++i) {
        StoredResponse r;
        r.instruction_id = "cmd-tie";
        r.agent_id = "agent-" + std::to_string(i);
        r.status = 1;
        r.output = "ok";
        r.execution_id = "exec-tie";
        r.timestamp = 1700000000;
        store.store(r);
    }
    auto before = store.query_by_execution("exec-tie", kAllRows);
    REQUIRE(before.has_value());
    REQUIRE(before->size() == 5);
    int64_t lowest = before->front().id;
    for (const auto& r : *before)
        lowest = std::min(lowest, r.id);
    // Move the lowest-id row to the end of the heap (an UPDATE writes a new tuple version). A
    // read ordered by timestamp alone returns the tie in heap or index-entry order, which now
    // places that row first or last and never in id order; only `, id DESC` keeps the order
    // total. The read is one query with a limit above the row count, so no page boundary and
    // no cursor is involved.
    {
        auto lease = pool.try_acquire_for(std::chrono::seconds(5));
        REQUIRE(lease);
        pg::PgResult upd = pg::exec_params(
            lease.get(), "UPDATE response_store.responses SET output = 'moved' WHERE id = $1",
            std::vector<std::string>{std::to_string(lowest)});
        REQUIRE(upd.status() == PGRES_COMMAND_OK);
    }
    ResponseQuery q;
    q.limit = 100;
    auto rows = store.query_by_execution("exec-tie", kAllRows, q);
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 5);
    for (std::size_t i = 1; i < rows->size(); ++i) {
        INFO("row " << i);
        CHECK((*rows)[i - 1].id > (*rows)[i].id);
    }
    CHECK(rows->back().id == lowest);
}

TEST_CASE("ResponseStore: the keyset cursor orders by timestamp before id across distinct "
          "timestamps",
          "[pg][response_store][execution_id][keyset]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    REQUIRE(store.is_open());
    // Timestamps are agent-supplied, so an older answer stored later carries a higher id than
    // a newer one. Stored in this order: newest (lowest id), oldest, middle (highest id).
    auto seed = [&](const std::string& agent, int64_t ts) {
        StoredResponse r;
        r.instruction_id = "cmd-cursor";
        r.agent_id = agent;
        r.status = 1;
        r.output = "ok";
        r.execution_id = "exec-cursor";
        r.timestamp = ts;
        store.store(r);
    };
    seed("agent-newest", 1700000300);
    seed("agent-oldest", 1700000100);
    seed("agent-middle", 1700000200);
    ResponseQuery q;
    q.limit = 1;
    std::vector<std::string> walked;
    for (int pages = 0; pages < 5; ++pages) {
        auto page = store.query_by_execution("exec-cursor", kAllRows, q);
        REQUIRE(page.has_value());
        if (page->empty())
            break;
        REQUIRE(page->size() == 1);
        walked.push_back(page->front().agent_id);
        // After the newest row (the lowest id) the cursor must still reach the middle row,
        // whose id is the highest: a cursor on `id` alone, or on `timestamp <= ts AND id < id`,
        // drops it.
        q.continue_after = {page->front().timestamp, page->front().id};
    }
    CHECK(walked == std::vector<std::string>{"agent-newest", "agent-middle", "agent-oldest"});
}

TEST_CASE("ResponseStore PR2: query_by_execution rejects empty sentinel (engaged-empty, not "
          "a degrade)",
          "[pg][response_store][execution_id]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    StoredResponse r;
    r.instruction_id = "cmd-leg";
    r.agent_id = "agent-1";
    r.status = 1;
    r.output = "legacy";
    // execution_id stays empty.
    store.store(r);

    auto rows = store.query_by_execution("", kAllRows);
    REQUIRE(rows.has_value());
    CHECK(rows->empty());
}

TEST_CASE("ResponseStore PR2: query_by_execution honours agent_id + since/until + status "
          "filters",
          "[pg][response_store][execution_id]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    auto seed = [&](const std::string& exec, const std::string& agent, int64_t ts, int status,
                    const std::string& out) {
        StoredResponse r;
        r.instruction_id = "cmd-x";
        r.agent_id = agent;
        r.status = status;
        r.output = out;
        r.timestamp = ts;
        r.execution_id = exec;
        store.store(r);
    };
    seed("exec-1", "agent-A", 100, 1, "A-100");
    seed("exec-1", "agent-A", 200, 1, "A-200");
    seed("exec-1", "agent-B", 150, 2, "B-150-fail");
    seed("exec-2", "agent-A", 175, 1, "exec2-A-175");

    SECTION("agent_id filter") {
        ResponseQuery q;
        q.agent_id = "agent-B";
        auto rows = store.query_by_execution("exec-1", kAllRows, q);
        REQUIRE(rows.has_value());
        REQUIRE(rows->size() == 1);
        CHECK((*rows)[0].output == "B-150-fail");
    }
    SECTION("since/until window") {
        ResponseQuery q;
        q.since = 110;
        q.until = 180;
        auto rows = store.query_by_execution("exec-1", kAllRows, q);
        REQUIRE(rows.has_value());
        REQUIRE(rows->size() == 1);
        CHECK((*rows)[0].output == "B-150-fail");
    }
    SECTION("status filter") {
        ResponseQuery q;
        q.status = 2;
        auto rows = store.query_by_execution("exec-1", kAllRows, q);
        REQUIRE(rows.has_value());
        REQUIRE(rows->size() == 1);
        CHECK((*rows)[0].status == 2);
    }
    SECTION("scope of exec-2 doesn't bleed into exec-1") {
        auto rows = store.query_by_execution("exec-1", kAllRows);
        REQUIRE(rows.has_value());
        REQUIRE(rows->size() == 3);
        for (const auto& r : *rows)
            CHECK(r.output != "exec2-A-175");
    }
}

// ── #1634 management-group scope on aggregate (filter-BEFORE-aggregate) ───────

namespace {
StoredResponse mk_agg_resp(const std::string& instr, const std::string& agent, int status) {
    StoredResponse r;
    r.instruction_id = instr;
    r.agent_id = agent;
    r.status = status;
    r.output = "out";
    return r;
}
} // namespace

TEST_CASE("ResponseStore: distinct_agent_ids returns sorted distinct agents",
          "[pg][response_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    REQUIRE(store.is_open());
    store.store(mk_agg_resp("instr-1", "agent-c", 0));
    store.store(mk_agg_resp("instr-1", "agent-a", 0));
    store.store(mk_agg_resp("instr-1", "agent-a", 1)); // duplicate agent
    store.store(mk_agg_resp("instr-1", "agent-b", 0));
    store.store(mk_agg_resp("instr-2", "agent-z", 0)); // other instruction

    auto ids = store.distinct_agent_ids("instr-1", kAllRows);
    REQUIRE(ids.has_value());
    REQUIRE(ids->size() == 3);
    CHECK((*ids)[0] == "agent-a");
    CHECK((*ids)[1] == "agent-b");
    CHECK((*ids)[2] == "agent-c");
    // Genuinely-empty (instruction has no rows) is an ENGAGED empty vector, NOT
    // nullopt — nullopt is reserved for a store-read error so the caller can fail
    // closed on error without conflating it with "no agents" (#1634 UP-2).
    auto none = store.distinct_agent_ids("nope", kAllRows);
    REQUIRE(none.has_value());
    CHECK(none->empty());
}

TEST_CASE("ResponseStore: aggregate scope excludes out-of-scope rows from totals (#1634)",
          "[pg][response_store][scope]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    REQUIRE(store.is_open());
    // Two agents reported SUCCESS (status 0), one reported FAILURE (status 1).
    store.store(mk_agg_resp("instr-1", "agent-1", 0)); // in scope
    store.store(mk_agg_resp("instr-1", "agent-2", 0)); // OUT of scope
    store.store(mk_agg_resp("instr-1", "agent-3", 1)); // OUT of scope

    AggregationQuery aq;
    aq.group_by = "status";
    aq.op = AggregateOp::Count;

    auto count_for = [](const std::vector<AggregationResult>& rs, const std::string& status) {
        for (const auto& r : rs)
            if (r.group_value == status)
                return r.count;
        return std::int64_t{0};
    };

    SECTION("nullopt scope = legacy-open: all rows counted") {
        auto rs = store.aggregate("instr-1", kAllRows, aq, {}, std::nullopt);
        REQUIRE(rs.has_value());
        CHECK(count_for(*rs, "0") == 2);
        CHECK(count_for(*rs, "1") == 1);
    }

    SECTION("subset scope: only in-scope agents fold into the totals") {
        auto rs = store.aggregate("instr-1", kAllRows, aq, {}, AggregateScope{{"agent-1"}});
        REQUIRE(rs.has_value());
        // agent-1 is the only in-scope agent → status 0 count is 1, not 2.
        CHECK(count_for(*rs, "0") == 1);
        // agent-3's FAILURE belongs to an out-of-scope agent → excluded entirely.
        CHECK(count_for(*rs, "1") == 0);
    }

    SECTION("empty scope set = visible to no one: zero rows, never silently unfiltered") {
        auto rs = store.aggregate("instr-1", kAllRows, aq, {}, AggregateScope{std::vector<std::string>{}});
        REQUIRE(rs.has_value());
        CHECK(rs->empty());
    }
}

// #1634 (governance Gate 3 quality-engineer finding, adversarial-review blocker fix):
// query()/query_by_execution() must push the visible-agent set into SQL BEFORE
// LIMIT, not post-filter the raw result — ADR-0017 INV-3. The two prior scope
// tests on GET /api/v1/executions/{id}/visualization used only 2 total rows,
// well under the route's unrelated 10000-row cap, so they passed UNCHANGED
// against the pre-fix code that filtered AFTER a raw LIMIT-bounded query — a
// false-green regression test, confirmed by building the pre-fix commit and
// running them against it. This test discriminates the two implementations
// directly at the store seam: the out-of-scope row is NEWER (query orders
// `timestamp DESC`), so a raw `LIMIT 1` lands on it alone. A post-fetch filter
// then drops that one row and returns EMPTY, even though a visible row exists
// one position back. Pushing scope into the WHERE clause excludes the hidden
// row from the scan entirely, so `LIMIT 1` lands on the visible row instead.
TEST_CASE("ResponseStore: query pushes scope into SQL before LIMIT, not post-fetch (#1634)",
          "[pg][response_store][scope]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    REQUIRE(store.is_open());

    auto out_of_scope = mk_agg_resp("instr-cap", "agent-hidden", 0);
    out_of_scope.timestamp = 200; // newer -> sorts first in the raw scan
    auto in_scope = mk_agg_resp("instr-cap", "agent-visible", 0);
    in_scope.timestamp = 100; // older -> a raw LIMIT 1 would miss it entirely
    store.store(out_of_scope);
    store.store(in_scope);

    ResponseQuery q;
    q.limit = 1;
    auto rows = store.query("instr-cap", kAllRows, q, AggregateScope{{"agent-visible"}});
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1);
    CHECK((*rows)[0].agent_id == "agent-visible");
}

TEST_CASE("ResponseStore: query_by_execution pushes scope into SQL before LIMIT (#1634)",
          "[pg][response_store][scope]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    REQUIRE(store.is_open());

    auto out_of_scope = mk_agg_resp("instr-x", "agent-hidden", 0);
    out_of_scope.execution_id = "exec-cap";
    out_of_scope.timestamp = 200;
    auto in_scope = mk_agg_resp("instr-x", "agent-visible", 0);
    in_scope.execution_id = "exec-cap";
    in_scope.timestamp = 100;
    store.store(out_of_scope);
    store.store(in_scope);

    ResponseQuery q;
    q.limit = 1;
    auto rows = store.query_by_execution("exec-cap", kAllRows, q, AggregateScope{{"agent-visible"}});
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1);
    CHECK((*rows)[0].agent_id == "agent-visible");
}

TEST_CASE("ResponseStore: aggregate scope applies to SUM, not just COUNT (#1634)",
          "[pg][response_store][scope]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    REQUIRE(store.is_open());
    store.store(mk_agg_resp("instr-1", "agent-1", 2)); // in scope, status=2
    store.store(mk_agg_resp("instr-1", "agent-2", 3)); // OUT of scope, status=3

    AggregationQuery aq;
    aq.group_by = "agent_id";
    aq.op = AggregateOp::Sum;
    aq.op_column = "status";

    auto rs = store.aggregate("instr-1", kAllRows, aq, {}, AggregateScope{{"agent-1"}});
    REQUIRE(rs.has_value());
    REQUIRE(rs->size() == 1);
    CHECK((*rs)[0].group_value == "agent-1");
    CHECK((*rs)[0].aggregate_value == 2.0);
}

TEST_CASE("ResponseStore: aggregate scope AND filter.agent_id compose — out-of-scope explicit "
          "agent yields zero (#1634)",
          "[pg][response_store][scope]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    REQUIRE(store.is_open());
    store.store(mk_agg_resp("instr-1", "agent-1", 0)); // in scope
    store.store(mk_agg_resp("instr-1", "agent-2", 0)); // OUT of scope

    AggregationQuery aq;
    aq.group_by = "status";
    aq.op = AggregateOp::Count;

    ResponseQuery filter;
    filter.agent_id = "agent-2";
    auto rs = store.aggregate("instr-1", kAllRows, aq, filter, AggregateScope{{"agent-1"}});
    REQUIRE(rs.has_value());
    CHECK(rs->empty());

    ResponseQuery filter_ok;
    filter_ok.agent_id = "agent-1";
    auto rs_ok = store.aggregate("instr-1", kAllRows, aq, filter_ok, AggregateScope{{"agent-1"}});
    REQUIRE(rs_ok.has_value());
    int64_t total = 0;
    for (const auto& r : *rs_ok)
        total += r.count;
    CHECK(total == 1);
}

TEST_CASE("ResponseStore: query/aggregate scope applies past 10000 agents, no silent "
          "truncation (#1634 sre finding)",
          "[pg][response_store][scope]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    REQUIRE(store.is_open());
    store.store(mk_agg_resp("instr-bigscope", "agent-real", 0));

    // append_scope_clause previously bound one placeholder per agent behind
    // a 10,000-agent cap: query()/query_by_execution() silently dropped rows
    // past it, and aggregate() silently under-counted with no indicator at
    // all (I3 wrong-result-presented-as-correct). Put the one real agent
    // LAST, past where the old cap would have excluded it.
    std::vector<std::string> big_scope(10001, "no-such-agent");
    big_scope[10000] = "agent-real";

    ResponseQuery q;
    auto rows = store.query("instr-bigscope", kAllRows, q, AggregateScope{big_scope});
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1);
    CHECK((*rows)[0].agent_id == "agent-real");

    AggregationQuery aq;
    aq.group_by = "agent_id";
    aq.op = AggregateOp::Count;
    auto rs = store.aggregate("instr-bigscope", kAllRows, aq, {}, AggregateScope{big_scope});
    REQUIRE(rs.has_value());
    REQUIRE(rs->size() == 1);
    CHECK((*rs)[0].group_value == "agent-real");
    CHECK((*rs)[0].count == 1);
}

TEST_CASE("ResponseStore: scope agent id containing a double-quote is escaped, not "
          "corrupted (#1634 sre follow-up)",
          "[pg][response_store][scope]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    REQUIRE(store.is_open());
    const std::string tricky_agent = R"(agent-"quoted",comma)";
    store.store(mk_agg_resp("instr-escape", tricky_agent, 0));
    store.store(mk_agg_resp("instr-escape", "agent-other", 0)); // OUT of scope

    ResponseQuery q;
    auto rows = store.query("instr-escape", kAllRows, q, AggregateScope{{tricky_agent}});
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1);
    CHECK((*rows)[0].agent_id == tricky_agent);
}

TEST_CASE("ResponseStore: distinct_agent_ids / aggregate return nullopt on a closed store "
          "(#1634 UP-2)",
          "[response_store][scope]") {
    // Unroutable DSN → is_open() false. distinct_agent_ids MUST return nullopt
    // (store-read error), NOT an engaged-empty vector — so the aggregate caller
    // fails CLOSED instead of reading "couldn't read" as "no agents to drop" →
    // unrestricted (the UP-2 fail-open this contract closes).
    PgPool bad_pool{{.conninfo = "host=192.0.2.1 port=1 connect_timeout=1", .size = 1}};
    ResponseStore store(bad_pool);
    REQUIRE_FALSE(store.is_open());
    auto ids = store.distinct_agent_ids("instr-1", kAllRows);
    CHECK_FALSE(ids.has_value());
    AggregationQuery aq;
    aq.group_by = "status";
    aq.op = AggregateOp::Count;
    CHECK_FALSE(store.aggregate("instr-1", kAllRows, aq).has_value());
}

// ── Facets ─────────────────────────────────────────────────────────────────

TEST_CASE("ResponseStore: facet cascade — deleting the parent response removes its facets",
          "[pg][response_store][facets]") {
    // response_facets.response_id REFERENCES responses(id) ON DELETE CASCADE
    // (ADR-0039: replaces the SQLite cleanup thread's manual orphan sweep) —
    // pinned here directly against the schema, independent of store()'s
    // ability to populate facets from a real plugin schema.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    REQUIRE(store.is_open());

    StoredResponse r;
    r.instruction_id = "cmd-facet";
    r.agent_id = "agent-1";
    r.status = 1;
    r.output = "ok";
    store.store(r);
    auto rows = store.get_by_instruction("cmd-facet", kAllRows);
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1);
    const int64_t response_id = (*rows)[0].id;

    exec_sql(db.dsn(), "INSERT INTO response_store.response_facets (response_id, "
                       "instruction_id, agent_id, col_idx, value, line_count) VALUES (" +
                           std::to_string(response_id) + ", 'cmd-facet', 'agent-1', 0, 'v', 1)");
    CHECK(query_scalar(db.dsn(), "SELECT COUNT(*) FROM response_store.response_facets WHERE "
                                 "response_id = " +
                                     std::to_string(response_id)) == "1");

    exec_sql(db.dsn(),
            "DELETE FROM response_store.responses WHERE id = " + std::to_string(response_id));
    CHECK(query_scalar(db.dsn(), "SELECT COUNT(*) FROM response_store.response_facets WHERE "
                                 "response_id = " +
                                     std::to_string(response_id)) == "0");
}

// ── Retention reap (`reap_expired()`, #2496 gc_sweep shape, ADR-0039) ────────

TEST_CASE("ResponseStore: retention_days=0 disables TTL", "[pg][response_store][retention]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool, /*retention_days=*/0);
    anchor_guard(store);
    for (int i = 0; i < 5; ++i)
        store.store(mk_agg_resp("cmd-noreap", "agent-" + std::to_string(i), 1));
    store.reap_expired();
    CHECK(store.total_count(kAllRows) == 5);
    CHECK(store.responses_reaped_total() == 0);
}

TEST_CASE("ResponseStore: reap_expired deletes rows past ttl_expires_at, keeps fresh ones",
          "[pg][response_store][retention]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool, /*retention_days=*/30);
    anchor_guard(store);

    for (int i = 0; i < 3; ++i)
        store.store(mk_agg_resp("fresh-" + std::to_string(i), "agent-a", 1));
    for (int i = 0; i < 3; ++i)
        store.store(mk_agg_resp("stale-" + std::to_string(i), "agent-a", 1));
    CHECK(store.total_count(kAllRows) == 6);

    exec_sql(db.dsn(), "UPDATE response_store.responses SET ttl_expires_at = 1 WHERE "
                       "instruction_id LIKE 'stale-%'");

    // expiring(3) < datable(6): not would_wipe — a clean pass drains immediately.
    store.reap_expired();
    CHECK(store.responses_reaped_total() == 3);
    CHECK(store.total_count(kAllRows) == 3);
    for (int i = 0; i < 3; ++i) {
        auto out = store.get_by_instruction("fresh-" + std::to_string(i), kAllRows);
        REQUIRE(out.has_value());
        CHECK(out->size() == 1);
    }
    for (int i = 0; i < 3; ++i) {
        auto out = store.get_by_instruction("stale-" + std::to_string(i), kAllRows);
        REQUIRE(out.has_value());
        CHECK(out->empty());
    }
}

// reap_expired would_wipe decline-once (mirrors GuaranteedStateStore/ResultSetStore's
// gc_sweep test of the same name): when EVERY datable row is expired, part 1's
// would_wipe classifier trips — the pass reports the anomaly, records it in
// gc_meta, and declines to delete anything. An identical next pass (same fact
// set) is a suppressed repeat: the report is skipped, but the (capped) drain
// proceeds.
TEST_CASE("ResponseStore: reap_expired declines once on an all-expired (would_wipe) table, "
          "then drains",
          "[pg][response_store][retention]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool, /*retention_days=*/30);
    REQUIRE(store.is_open());
    anchor_guard(store);

    for (int i = 0; i < 3; ++i)
        store.store(mk_agg_resp("wipe-" + std::to_string(i), "agent-a", 1));

    exec_sql(db.dsn(), "UPDATE response_store.responses SET ttl_expires_at = 1");

    auto gc_meta_anomaly_count = [&]() -> std::string {
        return query_scalar(db.dsn(), "SELECT COUNT(*) FROM response_store.gc_meta WHERE key = "
                                      "'last_anomaly_facts'");
    };

    // First pass: declines (would_wipe) — nothing reaped, the anomaly recorded.
    store.reap_expired();
    CHECK(store.responses_reaped_total() == 0);
    CHECK(store.total_count(kAllRows) == 3); // still present — the decline held
    CHECK(gc_meta_anomaly_count() == "1");

    // Second pass: suppressed repeat (same fact set) — drains, capped.
    store.reap_expired();
    CHECK(store.responses_reaped_total() == 3);
    CHECK(store.total_count(kAllRows) == 0);
    CHECK(gc_meta_anomaly_count() == "1"); // not cleared by a suppressed-repeat drain

    store.store(mk_agg_resp("fresh", "agent-a", 1));
    store.reap_expired(); // clean pass: nothing expired
    CHECK(store.responses_reaped_total() == 3); // unchanged — nothing new reaped
    CHECK(gc_meta_anomaly_count() == "0");      // consumed/cleared
}

// #2691 (transplanted from #2663/#2579): the missing-anchor falsifier.
// Deliberately NOT anchor_guard'd — a fresh store with no prior gc_meta
// reading. Partial expiry (0 < expiring < datable, via the second, further-out
// row) means neither `would_wipe` nor `big_step` trips, so before this fix
// the pass would classify clean (Anomaly::None) and delete immediately with
// no anomaly recorded — exactly the gap #2579 exists to close.
TEST_CASE("ResponseStore: reap_expired declines once on a missing anchor with partial expiry, "
          "then drains",
          "[pg][response_store][retention][clock-guard]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool, /*retention_days=*/30);
    REQUIRE(store.is_open());
    yuzu::MetricsRegistry metrics;
    store.set_metrics(&metrics);

    store.store(mk_agg_resp("noanchor-expired", "agent-a", 1));
    exec_sql(db.dsn(), "UPDATE response_store.responses SET ttl_expires_at = 1 WHERE "
                       "instruction_id = 'noanchor-expired'");
    // A second, further-out row so expiring(1) < datable(2) — a single-row
    // table would make expiring==datable trivially, which the would_wipe
    // detector already declines and would mask the missing-anchor defect
    // this test isolates.
    store.store(mk_agg_resp("noanchor-survivor", "agent-a", 1));

    const auto reaped = [&](const char* result) {
        return metrics.counter("yuzu_server_response_reap_passes_total", {{"result", result}})
            .value();
    };

    // First pass: no prior gc_meta reading exists on this fresh database —
    // declines (NoAnchor), zero deletes, and anchors the reading.
    store.reap_expired();
    CHECK(store.responses_reaped_total() == 0);
    CHECK(store.total_count(kAllRows) == 2); // both rows survive — the decline held
    CHECK(reaped("declined_no_anchor") == 1.0);
    CHECK(query_scalar(db.dsn(), "SELECT COUNT(*) FROM response_store.gc_meta WHERE key = "
                                 "'last_anomaly_facts'") == "1");

    // Second pass: now anchored (bootstrap_settled from pass 1) — drains the
    // genuinely expired row, the survivor stays.
    store.reap_expired();
    CHECK(store.responses_reaped_total() == 1);
    CHECK(store.total_count(kAllRows) == 1);
    CHECK(reaped("swept") == 1.0);
}

// #2691 fjarvis H1 (transplanted from #2663): a fast replica cannot sweep a
// row that is still live by Postgres's own clock. Verified the SAME bug
// class this store shares with GuaranteedStateStore/AuditStore before the
// #2663 clock-guard shape was transplanted here — mirrors that test exactly.
TEST_CASE("ResponseStore #2691: a fast replica cannot sweep a row that is still live by "
          "Postgres's own clock",
          "[pg][response_store][retention][clock-guard]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    const int64_t real_now = pg_now(db.dsn());
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore replica_a(pool, /*retention_days=*/30);
    REQUIRE(replica_a.is_open());
    anchor_guard(replica_a);

    replica_a.store(mk_agg_resp("still-live", "agent-a", 1));
    // 30 minutes in the FUTURE by the real clock.
    exec_sql(db.dsn(), "UPDATE response_store.responses SET ttl_expires_at = " +
                           std::to_string(real_now + 1800) +
                           " WHERE instruction_id = 'still-live'");
    // A second row, further out, so this is a PARTIAL expiry (0 < expiring <
    // datable) under replica B's clock, not a would_wipe — a single-row table
    // makes expiring==datable trivially, which the existing Wipe detector
    // already declines and would mask the defect this test is isolating.
    replica_a.store(mk_agg_resp("far-live", "agent-a", 1));
    exec_sql(db.dsn(), "UPDATE response_store.responses SET ttl_expires_at = " +
                           std::to_string(real_now + 5000) +
                           " WHERE instruction_id = 'far-live'");

    // Replica B's process clock is an hour FAST — comfortably under
    // kReapBigStepSecs (1 day), so big_step never fires either.
    ResponseStore replica_b(pool, /*retention_days=*/30, [real_now] { return real_now + 3600; });
    REQUIRE(replica_b.is_open());
    yuzu::MetricsRegistry metrics;
    replica_b.set_metrics(&metrics);
    replica_b.reap_expired();

    // FIXED: replica B's own clock cannot move the verdict — "still-live" is
    // still live by PostgreSQL's own clock, so both rows survive and the
    // pass is a clean no-op, not a silent sweep.
    CHECK(replica_a.total_count(kAllRows) == 2);
    CHECK(metrics.counter("yuzu_server_response_reap_passes_total", {{"result", "swept"}})
              .value() == 0.0);

    // The shared ANCHOR itself must reflect PG's clock, not replica B's own
    // skewed reading — gc_meta is the transmission medium, not the fix; a
    // hypothetical partial revert of only the stamp line would still pass
    // the checks above while poisoning this row for the next replica's
    // prev-comparison. Tolerance is wide (60s) purely for test-execution
    // latency, nowhere near replica B's 3600s skew.
    const int64_t stamped = std::stoll(query_scalar(
        db.dsn(), "SELECT value FROM response_store.gc_meta WHERE key = 'last_pass_now'"));
    CHECK(std::abs(stamped - pg_now(db.dsn())) < 60);
}

TEST_CASE("ResponseStore: reap_expired is a no-op on a closed store",
          "[response_store][retention]") {
    PgPool bad_pool{{.conninfo = "host=192.0.2.1 port=1 connect_timeout=1", .size = 1}};
    ResponseStore bad(bad_pool);
    REQUIRE_FALSE(bad.is_open());
    bad.reap_expired();
    SUCCEED();
}

// gc_sweep cap: bulk-insert kReapCapPerPass(10000)+1 expired, DISTINCT-ttl
// responses directly via SQL — looping store() 10001 times would make this
// test the slow part of the whole suite. A `cap-live` (unexpired) row seeded
// alongside keeps datable strictly greater than expiring so part 1's
// would_wipe classifier does NOT trip.
TEST_CASE("ResponseStore: reap_expired caps a large expired batch at kReapCapPerPass",
          "[pg][response_store][retention]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool, /*retention_days=*/30);
    REQUIRE(store.is_open());
    anchor_guard(store);

    exec_sql(db.dsn(),
            "INSERT INTO response_store.responses (instruction_id, agent_id, timestamp, "
            "status, output, ttl_expires_at) SELECT 'cap-cmd-' || g, 'agent-a', 1700000000, 1, "
            "'', g FROM generate_series(1, 10001) AS g");
    store.store(mk_agg_resp("cap-live", "agent-a", 1)); // 30d-ahead ttl, avoids would_wipe

    store.reap_expired();
    CHECK(store.responses_reaped_total() == 10000); // capped exactly at kReapCapPerPass

    store.reap_expired();
    CHECK(store.responses_reaped_total() == 10001); // second pass drains the remainder

    CHECK(store.total_count(kAllRows) == 1); // only "cap-live" survives
}

// #2691 (Doomgoose finding #6): the parent-row delete is chunked
// (kReapDeleteChunkRows=500) so the ON DELETE CASCADE fan-out per statement
// is bounded — 1200 expired rows, each carrying its own facet, crosses that
// chunk boundary twice within a single pass (well under kReapCapPerPass).
// Every row AND every facet must still be gone, and the pass reports
// "swept" (not "capped") since the total is under the per-pass ceiling —
// pins that chunk-boundary crossing introduces no off-by-one or partial
// deletion.
TEST_CASE("ResponseStore: reap_expired deletes correctly across a chunk boundary",
          "[pg][response_store][retention]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool, /*retention_days=*/30);
    REQUIRE(store.is_open());
    anchor_guard(store);
    yuzu::MetricsRegistry metrics;
    store.set_metrics(&metrics);

    constexpr int kRows = 1200; // > 2x kReapDeleteChunkRows (500)
    for (int i = 0; i < kRows; ++i) {
        StoredResponse r;
        r.instruction_id = "chunk-" + std::to_string(i);
        r.agent_id = "agent-a";
        r.status = 1;
        r.plugin = "vuln_scan";
        r.output = "high|cat-" + std::to_string(i) + "|title|detail";
        store.store(r);
    }
    exec_sql(db.dsn(), "UPDATE response_store.responses SET ttl_expires_at = 1 WHERE "
                       "instruction_id LIKE 'chunk-%'");
    store.store(mk_agg_resp("chunk-live", "agent-a", 1)); // avoids would_wipe

    store.reap_expired();
    CHECK(store.responses_reaped_total() == kRows);
    CHECK(store.total_count(kAllRows) == 1); // only "chunk-live" survives

    const auto reaped = [&](const char* result) {
        return metrics.counter("yuzu_server_response_reap_passes_total", {{"result", result}})
            .value();
    };
    CHECK(reaped("swept") == 1.0);
    CHECK(reaped("capped") == 0.0);

    // No orphaned facets — every reaped row's facet went with it via CASCADE.
    // mk_agg_resp (the surviving "chunk-live" row) sets no `plugin`, so it
    // produces zero facets of its own — the table should be fully empty.
    CHECK(query_scalar(db.dsn(), "SELECT COUNT(*) FROM response_store.response_facets") == "0");
}

// #2691 (Gate 5 chaos-injector): the reap's facet pre-drain runs in
// kReapFacetDeleteBatchRows(5000)-row batches BEFORE the parent-row delete,
// so a single chunk's cascade is never left to an unbounded implicit FK
// CASCADE. This seeds enough facets in ONE reap chunk (500 responses x 12
// facets = 6000, raw-SQL — bypassing plugin/output parsing so the count is
// exact) to force the facet drain loop to run more than one batch within a
// single chunk, and confirms it still fully drains both facets and parents.
TEST_CASE("ResponseStore: reap_expired facet pre-drain spans more than one batch within a chunk",
          "[pg][response_store][retention]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool, /*retention_days=*/30);
    REQUIRE(store.is_open());
    anchor_guard(store);
    yuzu::MetricsRegistry metrics;
    store.set_metrics(&metrics);

    constexpr int kRows = 500; // == kReapDeleteChunkRows, one chunk
    constexpr int kFacetsPerRow = 12; // 500 * 12 = 6000 > kReapFacetDeleteBatchRows (5000)
    for (int i = 0; i < kRows; ++i) {
        StoredResponse r;
        r.instruction_id = "facetchunk-" + std::to_string(i);
        r.agent_id = "agent-a";
        r.status = 1;
        store.store(r);
    }
    exec_sql(db.dsn(), "UPDATE response_store.responses SET ttl_expires_at = 1 WHERE "
                       "instruction_id LIKE 'facetchunk-%'");
    // Raw-SQL facet seed, exact count, independent of plugin output parsing.
    exec_sql(db.dsn(),
             "INSERT INTO response_store.response_facets (response_id, instruction_id, "
             "agent_id, col_idx, value, line_count) "
             "SELECT r.id, r.instruction_id, r.agent_id, g, 'v' || g, 1 "
             "FROM response_store.responses r, generate_series(0, " +
                 std::to_string(kFacetsPerRow - 1) +
                 ") g "
                 "WHERE r.instruction_id LIKE 'facetchunk-%'");
    REQUIRE(query_scalar(db.dsn(), "SELECT COUNT(*) FROM response_store.response_facets") ==
            std::to_string(kRows * kFacetsPerRow));
    store.store(mk_agg_resp("facetchunk-live", "agent-a", 1)); // avoids would_wipe

    store.reap_expired();
    CHECK(store.responses_reaped_total() == kRows);
    CHECK(store.total_count(kAllRows) == 1); // only "facetchunk-live" survives

    // #2691 (Gate 8 architect): the assertions above pass identically
    // whether the explicit pre-drain loop ran OR was a silent no-op that let
    // the parent DELETE's ON DELETE CASCADE clean up the (small, 6000-row)
    // facet set instead — a false-green at this scale, since CASCADE alone
    // is more than capable of 6000 rows. This assertion is what actually
    // discriminates: facets_predrained_total() only increments inside the
    // explicit drain loop itself, so it stays 0 if that loop is broken or
    // removed, even though the CASCADE fallback would still leave the table
    // empty and every assertion above still green.
    CHECK(store.facets_predrained_total() == kRows * kFacetsPerRow);

    const auto reaped = [&](const char* result) {
        return metrics.counter("yuzu_server_response_reap_passes_total", {{"result", result}})
            .value();
    };
    CHECK(reaped("swept") == 1.0);
    CHECK(query_scalar(db.dsn(), "SELECT COUNT(*) FROM response_store.response_facets") == "0");
}

// gc_sweep advisory-lock skip: a sibling replica already sweeping holds the
// fleet-wide try-advisory-xact-lock, so this pass must skip quietly and never
// even reach the gc_meta read/stamp, never mind the delete.
TEST_CASE("ResponseStore: reap_expired skips quietly when a sibling holds the advisory lock",
          "[pg][response_store][retention]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool, /*retention_days=*/30);
    REQUIRE(store.is_open());

    store.store(mk_agg_resp("locked-cmd", "agent-a", 1));
    exec_sql(db.dsn(), "UPDATE response_store.responses SET ttl_expires_at = 1 WHERE "
                       "instruction_id = 'locked-cmd'");
    CHECK(query_scalar(db.dsn(), "SELECT COUNT(*) FROM response_store.gc_meta WHERE key = "
                                 "'last_pass_now'") == "0");

    PgConn locker{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(locker.get()) == CONNECTION_OK);
    {
        PgResult begin{PQexec(locker.get(), "BEGIN")};
        REQUIRE(begin.status() == PGRES_COMMAND_OK);
        PgResult lock{PQexec(
            locker.get(), "SELECT pg_advisory_xact_lock(hashtextextended('response_store:reap', "
                          "0))")};
        REQUIRE(lock.status() == PGRES_TUPLES_OK);
    }

    store.reap_expired();
    CHECK(store.responses_reaped_total() == 0);
    CHECK(store.total_count(kAllRows) == 1); // nothing deleted — the sibling held the lock
    CHECK(query_scalar(db.dsn(), "SELECT COUNT(*) FROM response_store.gc_meta WHERE key = "
                                 "'last_pass_now'") == "0"); // never reached the stamp

    PgResult rollback{PQexec(locker.get(), "ROLLBACK")};
    REQUIRE(rollback.status() == PGRES_COMMAND_OK);
}

// gc_sweep clock anomaly / prev_unusable: reap_expired() stamps a FRESH,
// honest last_pass_now on EVERY pass (including a declining one) BEFORE it
// evaluates the anomaly — so a poisoned reading self-heals on the very next
// pass.
TEST_CASE("ResponseStore: reap_expired declines once on a clock reading ahead of now",
          "[pg][response_store][retention]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool, /*retention_days=*/30);
    REQUIRE(store.is_open());
    anchor_guard(store);

    store.store(mk_agg_resp("clock-a", "agent-a", 1));
    store.store(mk_agg_resp("clock-b", "agent-a", 1));
    store.store(mk_agg_resp("clock-live", "agent-a", 1)); // avoids would_wipe
    exec_sql(db.dsn(), "UPDATE response_store.responses SET ttl_expires_at = 1 WHERE "
                       "instruction_id IN ('clock-a', 'clock-b')");
    exec_sql(db.dsn(),
            "INSERT INTO response_store.gc_meta (key, value) VALUES ('last_pass_now', "
            "(EXTRACT(EPOCH FROM clock_timestamp())::bigint + 999999)::text) ON CONFLICT (key) "
            "DO UPDATE SET value = EXCLUDED.value");

    store.reap_expired();
    CHECK(store.responses_reaped_total() == 0); // declined: prev_unusable (BadState)
    CHECK(store.total_count(kAllRows) == 3);
    CHECK(query_scalar(db.dsn(), "SELECT COUNT(*) FROM response_store.gc_meta WHERE key = "
                                 "'last_anomaly_facts'") == "1");

    // Self-healed: the stamp reap_expired() just wrote is an honest reading.
    store.reap_expired();
    CHECK(store.responses_reaped_total() == 2);
    CHECK(store.total_count(kAllRows) == 1);
    CHECK(query_scalar(db.dsn(), "SELECT COUNT(*) FROM response_store.gc_meta WHERE key = "
                                 "'last_anomaly_facts'") == "0"); // consumed/cleared
}

// The implausibly-ahead bound must be DERIVED from retention_days (2× horizon,
// floored), NOT a fixed constant (consistency-auditor Gate 4). With a fixed
// ~120d bound, an operator who raised response_retention_days above ~120 would
// push every LIVE row's honest ttl_expires_at past the bound → excluded from
// `datable` → would_wipe trips → perpetual decline → the table never reaps. At
// retention=200d a fresh row (ttl ≈ now+200d) must stay datable and a genuinely
// expired row must still drain on the first pass.
TEST_CASE("ResponseStore: reap bound scales with a >120d retention (no false would_wipe)",
          "[pg][response_store][retention]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool, /*retention_days=*/200); // > the old fixed ~120d bound
    REQUIRE(store.is_open());
    anchor_guard(store);

    store.store(mk_agg_resp("ret200-live", "agent-a", 1)); // ttl ≈ now + 200d
    store.store(mk_agg_resp("ret200-old", "agent-a", 1));
    exec_sql(db.dsn(), "UPDATE response_store.responses SET ttl_expires_at = 1 WHERE "
                       "instruction_id = 'ret200-old'");

    store.reap_expired();
    // The live row is datable (bound is 2×200d), so would_wipe does NOT trip and
    // the expired row drains — with a fixed 120d bound the live row would fall
    // out of `datable`, trip would_wipe, and this pass would decline (0 reaped).
    CHECK(store.responses_reaped_total() == 1);
    CHECK(store.total_count(kAllRows) == 1); // only the live row survives
    CHECK(query_scalar(db.dsn(), "SELECT COUNT(*) FROM response_store.gc_meta WHERE key = "
                                 "'last_anomaly_facts'") == "0"); // no anomaly recorded
}

// A capped pass (per-pass cap hit, backlog remains) must record
// result="capped", not "swept", so on-call can distinguish a healthy drain from
// one being outrun (Gate 4 R2 / sre). A fully-draining pass records "swept".
TEST_CASE("ResponseStore: reap records result=capped when the per-pass cap is hit",
          "[pg][response_store][retention]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool, /*retention_days=*/30);
    REQUIRE(store.is_open());
    yuzu::MetricsRegistry metrics;
    store.set_metrics(&metrics);
    anchor_guard(store);

    exec_sql(db.dsn(),
            "INSERT INTO response_store.responses (instruction_id, agent_id, timestamp, "
            "status, output, ttl_expires_at) SELECT 'capm-' || g, 'agent-a', 1700000000, 1, "
            "'', g FROM generate_series(1, 10001) AS g");
    store.store(mk_agg_resp("capm-live", "agent-a", 1)); // avoids would_wipe

    const auto reaped = [&](const char* result) {
        return metrics.counter("yuzu_server_response_reap_passes_total", {{"result", result}})
            .value();
    };

    store.reap_expired(); // deletes 10000, backlog of 1 remains → capped
    CHECK(reaped("capped") == 1.0);
    CHECK(reaped("swept") == 0.0);

    store.reap_expired(); // drains the last row → swept
    CHECK(reaped("swept") == 1.0);
    CHECK(reaped("capped") == 1.0); // unchanged
}

// Exact boundary: a pass that deletes EXACTLY the cap but leaves NO backlog is
// "swept", not "capped" — hitting the cap doesn't prove a backlog, and a false
// "capped" would page on-call for a drain that actually completed (chaos Gate 5,
// the post-delete backlog probe).
TEST_CASE("ResponseStore: reap that hits the cap with an empty backlog records swept",
          "[pg][response_store][retention]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool, /*retention_days=*/30);
    REQUIRE(store.is_open());
    yuzu::MetricsRegistry metrics;
    store.set_metrics(&metrics);
    anchor_guard(store);

    // EXACTLY kReapCapPerPass expired rows, nothing else expired.
    exec_sql(db.dsn(),
            "INSERT INTO response_store.responses (instruction_id, agent_id, timestamp, "
            "status, output, ttl_expires_at) SELECT 'exact-' || g, 'agent-a', 1700000000, 1, "
            "'', g FROM generate_series(1, 10000) AS g");
    store.store(mk_agg_resp("exact-live", "agent-a", 1)); // avoids would_wipe

    const auto reaped = [&](const char* result) {
        return metrics.counter("yuzu_server_response_reap_passes_total", {{"result", result}})
            .value();
    };

    store.reap_expired(); // deletes exactly 10000, 0 expired remain → swept
    CHECK(store.responses_reaped_total() == 10000);
    CHECK(reaped("swept") == 1.0);
    CHECK(reaped("capped") == 0.0); // NOT a false backlog page
    CHECK(store.total_count(kAllRows) == 1); // only the live row
}

// R3: an embedded NUL is valid ASCII to sanitize_utf8_strict, but PG TEXT can't
// store it and libpq's text-bind C-string-truncates at the first NUL — silently
// dropping everything after it. sanitize_pg_text must U+FFFD-defang the NUL so
// the WHOLE value survives (the #1593 must-surface guarantee) and facets stay
// byte-consistent with the stored output.
TEST_CASE("ResponseStore: embedded NUL is defanged, output past it is not truncated",
          "[pg][response_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);

    StoredResponse resp;
    resp.instruction_id = "cmd-nul";
    resp.agent_id = "agent-1";
    resp.status = 1;
    resp.output = std::string("before") + '\0' + "after";      // embedded NUL
    resp.error_detail = std::string("e") + '\0' + "x";
    store.store(resp);

    auto results = store.get_by_instruction("cmd-nul", kAllRows);
    REQUIRE(results.has_value());
    REQUIRE(results->size() == 1);
    // "after" survived — NOT truncated at the NUL — with the NUL as U+FFFD.
    CHECK((*results)[0].output == "before\xEF\xBF\xBD" "after");
    CHECK((*results)[0].error_detail == "e\xEF\xBF\xBD" "x");
    CHECK((*results)[0].output.find('\0') == std::string::npos);
}

// #2691 (Doomgoose finding #8): sanitize_pg_text was rewritten from an
// in-place find+replace loop to a single reserve-and-append pass — pin the
// boundary cases a rewritten loop is most likely to get wrong: a leading
// NUL, a trailing NUL, and adjacent NULs with nothing between them.
TEST_CASE("ResponseStore: sanitize_pg_text handles leading/trailing/adjacent NULs",
          "[pg][response_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);

    StoredResponse resp;
    resp.instruction_id = "cmd-nul-edges";
    resp.agent_id = "agent-1";
    resp.status = 1;
    // leading NUL, then adjacent NULs, then a trailing NUL.
    resp.output = std::string("\0mid\0\0end\0", 10);
    store.store(resp);

    auto results = store.get_by_instruction("cmd-nul-edges", kAllRows);
    REQUIRE(results.has_value());
    REQUIRE(results->size() == 1);
    CHECK((*results)[0].output ==
          "\xEF\xBF\xBD" "mid" "\xEF\xBF\xBD" "\xEF\xBF\xBD" "end" "\xEF\xBF\xBD");
    CHECK((*results)[0].output.find('\0') == std::string::npos);
}

// #2691 (Doomgoose finding #4): output/error_detail past the per-response
// ingest cap (matches the agent's own per-dispatch cap) are truncated with a
// marker, not stored raw — this store shares the PG pool the auth/RBAC
// substrate leases from, so an unbounded ingest volume must not be able to
// pressure it.
TEST_CASE("ResponseStore: output past the ingest cap is truncated with a marker",
          "[pg][response_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);

    constexpr std::size_t kOverCap = 2ull * 1024 * 1024 + 100; // kMaxIngestBytes + 100
    StoredResponse resp;
    resp.instruction_id = "cmd-overcap";
    resp.agent_id = "agent-1";
    resp.status = 1;
    resp.output = std::string(kOverCap, 'x');
    store.store(resp);

    auto results = store.get_by_instruction("cmd-overcap", kAllRows);
    REQUIRE(results.has_value());
    REQUIRE(results->size() == 1);
    CHECK((*results)[0].output.size() < kOverCap); // genuinely truncated
    CHECK((*results)[0].output.find("truncated by server ingest cap") != std::string::npos);

    // Well under the cap: stored byte-for-byte, no truncation.
    StoredResponse small;
    small.instruction_id = "cmd-undercap";
    small.agent_id = "agent-1";
    small.status = 1;
    small.output = std::string(1000, 'y');
    store.store(small);
    auto small_results = store.get_by_instruction("cmd-undercap", kAllRows);
    REQUIRE(small_results.has_value());
    REQUIRE(small_results->size() == 1);
    CHECK((*small_results)[0].output.size() == 1000);
    CHECK((*small_results)[0].output.find("truncated") == std::string::npos);
}

// #2691 (Doomgoose finding #4): facet cardinality is bounded independently
// of output byte size — a highly-repetitive tabular output can carry many
// distinct values without approaching the byte cap.
TEST_CASE("ResponseStore: facet cardinality is capped independently of output size",
          "[pg][response_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);

    // vuln_scan schema: severity|category|title|detail. 6001 distinct
    // category values in col_idx 1 — well under kMaxIngestBytes (a few
    // hundred KB), comfortably over kMaxFacetsPerResponse (5000).
    std::string output;
    constexpr int kDistinctValues = 6001;
    for (int i = 0; i < kDistinctValues; ++i)
        output += "high|category-" + std::to_string(i) + "|title|detail\n";

    StoredResponse resp;
    resp.instruction_id = "cmd-facetcap";
    resp.agent_id = "agent-1";
    resp.status = 1;
    resp.plugin = "vuln_scan";
    resp.output = output;
    store.store(resp);

    auto results = store.get_by_instruction("cmd-facetcap", kAllRows);
    REQUIRE(results.has_value());
    REQUIRE(results->size() == 1);
    // The full (untruncated) output still persists on the response row —
    // only the FACET projection is capped, matching the cap's stated scope.
    CHECK((*results)[0].output.size() == output.size());

    const auto facet_count = query_scalar(
        db.dsn(), "SELECT COUNT(*) FROM response_store.response_facets WHERE instruction_id = "
                  "'cmd-facetcap'");
    CHECK(std::stoll(facet_count) == 5000); // kMaxFacetsPerResponse, not 6001
}

// R1: a wide tabular output (>64 distinct facet values) must still persist ALL
// its facets. The batched single-savepoint INSERT replaced the per-facet
// savepoint loop (which suboverflowed the ingest txn's subxids on the shared
// pool); this pins that the batch itself is correct — every distinct value lands
// and the response row is present.
TEST_CASE("ResponseStore: wide facet set (>64 distinct values) all persist via batch insert",
          "[pg][response_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);

    // vuln_scan schema: severity|category|title|detail. 200 distinct category
    // values in col_idx 1 — well past the 64-subxid suboverflow threshold.
    std::string out;
    for (int i = 0; i < 200; ++i)
        out += "high|category-" + std::to_string(i) + "|title|detail\n";
    StoredResponse resp;
    resp.instruction_id = "cmd-wide";
    resp.agent_id = "agent-1";
    resp.status = 1;
    resp.plugin = "vuln_scan";
    resp.output = out;
    store.store(resp);

    auto facets = store.facet_values("cmd-wide", kAllRows, /*col_idx=*/1);
    REQUIRE(facets.has_value());
    CHECK(facets->size() == 200); // every distinct category landed
    // The response row itself is present.
    auto results = store.get_by_instruction("cmd-wide", kAllRows);
    REQUIRE(results.has_value());
    CHECK(results->size() == 1);
}

// Deterministic incompressible text of exactly `n` bytes (lower-case hex from a
// xorshift64 stream): the btree refuses an over-long INCOMPRESSIBLE value, so a
// repeated-character filler would not prove the bound is enough.
namespace {
std::string incompressible_text(std::size_t n, std::uint64_t seed) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(n);
    std::uint64_t x = seed | 1;
    while (out.size() < n) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.push_back(kHex[x & 0xf]);
    }
    return out;
}

double dropped_count(yuzu::MetricsRegistry& m, const char* reason) {
    return m.counter(kResponseFacetsDroppedMetric, {{"reason", reason}}).value();
}
} // namespace

// #5623: one facet value the btree cannot index used to fail the whole multi-row
// INSERT and lose EVERY facet of the response. A value over kMaxFacetValueBytes (2048)
// is now excluded (not truncated) and the rest persist.
TEST_CASE("ResponseStore: an over-long facet value is excluded, the other facets persist",
          "[pg][response_store][facets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    yuzu::MetricsRegistry metrics;
    seed_response_facet_metrics(metrics);
    store.set_metrics(&metrics);

    // Pre-seeded at zero before any traffic (idle server exports the series).
    const auto text = metrics.serialize();
    for (const char* reason : {"value_too_long", "cap", "batch_failed"})
        CHECK(text.find(std::string(kResponseFacetsDroppedMetric) + "{reason=\"" + reason +
                        "\"} 0") != std::string::npos);
    CHECK(text.find(std::string("# HELP ") + kResponseFacetsDroppedMetric) != std::string::npos);

    // vuln_scan schema: severity|category|title|detail. Line 1 carries a title of
    // EXACTLY 2048 bytes (kept, and it must insert under both indexes with a short id)
    // and line 2 one byte over (excluded); line 3 carries a 20000 byte incompressible
    // detail (excluded, well past the btree limit).
    // Literal sizes, not kMaxFacetValueBytes: the test pins the shipped bound itself.
    const std::string at_bound = incompressible_text(2048, 1);
    const std::string over_bound = incompressible_text(2049, 2);
    const std::string huge = incompressible_text(20000, 3);
    const std::string output = "high|cat-a|" + at_bound + "|detail-a\n" + "low|cat-b|" +
                               over_bound + "|detail-b\n" + "low|cat-c|title-c|" + huge + "\n";

    StoredResponse resp;
    resp.instruction_id = "cmd-facet-toolong";
    resp.agent_id = "agent-1";
    resp.status = 1;
    resp.plugin = "vuln_scan";
    resp.output = output;
    store.store(resp);

    // The response row and its output are intact.
    auto rows = store.get_by_instruction("cmd-facet-toolong", kAllRows);
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1);
    CHECK((*rows)[0].output == output);

    auto facet_set = [&](int col) {
        std::vector<std::string> v;
        auto f = store.facet_values("cmd-facet-toolong", kAllRows, col);
        REQUIRE(f.has_value());
        for (const auto& fv : *f)
            v.push_back(fv.value);
        std::sort(v.begin(), v.end());
        return v;
    };
    CHECK(facet_set(0) == std::vector<std::string>{"high", "low"});
    CHECK(facet_set(1) == std::vector<std::string>{"cat-a", "cat-b", "cat-c"});
    // col 2 (title): the at-bound value persists, the over-bound one is absent.
    std::vector<std::string> titles{at_bound, "title-c"};
    std::sort(titles.begin(), titles.end());
    CHECK(facet_set(2) == titles);
    // col 3 (detail): the huge value is absent.
    CHECK(facet_set(3) == std::vector<std::string>{"detail-a", "detail-b"});

    // A filter on the at-bound title finds the agent: the value is stored whole.
    auto at_bound_agents = store.facet_agent_ids("cmd-facet-toolong", kAllRows, {FacetFilter{2, at_bound}});
    REQUIRE(at_bound_agents.has_value());
    CHECK(*at_bound_agents == std::vector<std::string>{"agent-1"});
    auto at_bound_count = store.facet_agent_count("cmd-facet-toolong", kAllRows,
                                                  {FacetFilter{2, at_bound}}, std::nullopt);
    REQUIRE(at_bound_count.has_value());
    CHECK(*at_bound_count == 1);

    // 2 distinct values excluded (over_bound, huge); nothing else dropped.
    CHECK(dropped_count(metrics, "value_too_long") == 2.0);
    CHECK(dropped_count(metrics, "cap") == 0.0);
    CHECK(dropped_count(metrics, "batch_failed") == 0.0);
}

// #5623: the per-response cap used to keep whichever facets came first in
// unordered_map iteration order, so WHICH facets survived was an accident of hashing.
// The survivors are now chosen by a total order: higher line_count first, then
// col_idx, then value bytes. Two responses with the same output in a different line
// order must therefore keep the identical set, and it must be the documented one.
//
// The input is built so that the boundary is known by construction. Facets of FOUR
// different columns share line_count 2 and straddle the cap: columns 0 and 1 survive
// whole, column 2 survives in part (its lowest values), column 3 is cut whole. The
// value prefixes sort in the OPPOSITE direction to the columns (column 3 values sort
// first), so dropping the col_idx tie-break, or reversing it, keeps a visibly
// different set.
TEST_CASE("ResponseStore: the facet cap keeps the most frequent facets, deterministically",
          "[pg][response_store][facets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    yuzu::MetricsRegistry metrics;
    seed_response_facet_metrics(metrics);
    store.set_metrics(&metrics);

    // vuln_scan: severity|category|title|detail. Every line carries ONE value (the
    // other fields stay empty and are never faceted), so each facet's line_count is
    // exactly the number of times the generator emits it.
    constexpr std::size_t kCap = 5000;
    constexpr int kHigh1 = 1000, kHigh2 = 500, kHigh3 = 500; // count 3: columns 1, 2, 3
    constexpr int kTie = 1125;     // count 2: kTie values in each of the four columns
    constexpr int kTieKept2 = 750; // slots left for column 2 after columns 0 and 1
    constexpr int kLow0 = 500;     // count 1, column 0: all cut
    // Higher tiers first: 2000 + 2 * 1125 + 750 = exactly the cap.
    static_assert(kHigh1 + kHigh2 + kHigh3 + 2 * kTie + kTieKept2 == kCap);
    // Value prefixes sort opposite to the column order: col 3 < col 2 < col 1 < col 0.
    const std::array<std::string, 4> prefix{"d-", "c-", "b-", "a-"};
    auto value_for = [&](int col, const char* tier, int i) {
        return prefix[static_cast<std::size_t>(col)] + tier + std::format("{:04}", i);
    };
    auto field_line = [](int col, const std::string& value) {
        std::string line;
        for (int c = 0; c < col; ++c)
            line += '|';
        return line + value + std::string(static_cast<std::size_t>(3 - col), '|');
    };

    std::vector<std::string> lines;
    std::map<std::tuple<int, std::string>, int> expected_kept; // (col, value) -> line_count
    std::size_t distinct = 0;
    auto emit = [&](int col, const std::string& value, int count, bool kept) {
        ++distinct;
        if (kept)
            expected_kept[{col, value}] = count;
        for (int r = 0; r < count; ++r)
            lines.push_back(field_line(col, value));
    };
    for (int i = 0; i < kHigh1; ++i)
        emit(1, value_for(1, "h", i), 3, true);
    for (int i = 0; i < kHigh2; ++i)
        emit(2, value_for(2, "h", i), 3, true);
    for (int i = 0; i < kHigh3; ++i)
        emit(3, value_for(3, "h", i), 3, true);
    for (int col = 0; col < 4; ++col)
        for (int i = 0; i < kTie; ++i) {
            const bool kept = col < 2 || (col == 2 && i < kTieKept2);
            emit(col, value_for(col, "t", i), 2, kept);
        }
    for (int i = 0; i < kLow0; ++i)
        emit(0, value_for(0, "l", i), 1, false);
    REQUIRE(expected_kept.size() == kCap);
    REQUIRE(distinct == 7000);

    auto join = [](const std::vector<std::string>& v) {
        std::string out;
        for (const auto& l : v)
            out += l + "\n";
        return out;
    };
    auto stored_set = [&](const std::string& instruction_id) {
        std::map<std::tuple<int, std::string>, int> got;
        for (int col = 0; col < 4; ++col) {
            auto f = store.facet_values(instruction_id, kAllRows, col);
            REQUIRE(f.has_value());
            for (const auto& fv : *f)
                got[{col, fv.value}] = static_cast<int>(fv.line_count);
        }
        return got;
    };

    StoredResponse resp;
    resp.agent_id = "agent-1";
    resp.status = 1;
    resp.plugin = "vuln_scan";

    resp.instruction_id = "cmd-cap-forward";
    resp.output = join(lines);
    store.store(resp);

    std::vector<std::string> reversed(lines.rbegin(), lines.rend());
    resp.instruction_id = "cmd-cap-reversed";
    resp.output = join(reversed);
    store.store(resp);

    const auto forward = stored_set("cmd-cap-forward");
    const auto backward = stored_set("cmd-cap-reversed");
    CHECK(forward.size() == kCap);
    CHECK(forward == backward);      // same output, different order: same facets
    CHECK(forward == expected_kept); // and they are the documented ones
    // 7000 distinct, 5000 kept, 2000 counted once per response stored.
    CHECK(dropped_count(metrics, "cap") == 2.0 * (distinct - kCap));
    CHECK(dropped_count(metrics, "value_too_long") == 0.0);
    CHECK(dropped_count(metrics, "batch_failed") == 0.0);
}

// A failed facet batch must be counted, not only logged. The batch is forced to fail
// by an instruction_id too long for the (instruction_id, col_idx, value) index tuple,
// which the response row's own (instruction_id, status) index still accepts.
TEST_CASE("ResponseStore: a failed facet batch is counted and the response row persists",
          "[pg][response_store][facets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    yuzu::MetricsRegistry metrics;
    seed_response_facet_metrics(metrics);
    store.set_metrics(&metrics);

    // A 2500 byte incompressible id fits the response row's (instruction_id, status)
    // index tuple, but with a 600 byte title (under the facet value bound) the facet
    // index tuple is about 3100 bytes, over the 2704 byte btree limit.
    StoredResponse resp;
    resp.instruction_id = "cmd-" + incompressible_text(2500, 7);
    resp.agent_id = "agent-1";
    resp.status = 1;
    resp.plugin = "vuln_scan";
    resp.output = "high|cat|" + incompressible_text(600, 9) + "|detail\n";
    store.store(resp);

    auto rows = store.get_by_instruction(resp.instruction_id, kAllRows);
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1); // the response row persisted
    auto f = store.facet_values(resp.instruction_id, kAllRows, 0);
    REQUIRE(f.has_value());
    CHECK(f->empty()); // the whole facet batch was rolled back
    CHECK(dropped_count(metrics, "batch_failed") == 4.0); // 4 facets lost
    CHECK(dropped_count(metrics, "value_too_long") == 0.0);
    CHECK(dropped_count(metrics, "cap") == 0.0);
}

// #5623: the facet-drop counters are published only after the response COMMITS. A failure at
// COMMIT itself (a deferred constraint, a serialization failure, a lost connection) rolls the
// whole response back, so counting its facets would report drops for rows that never existed
// and double count when the agent retries. A test-local DEFERRABLE INITIALLY DEFERRED
// constraint trigger raises at COMMIT for one instruction_id, after every INSERT (response and
// facets) has succeeded. The output carries both an over-bound value (value_too_long) and more
// than kMaxFacetsPerResponse distinct facets (cap), so a regression that publishes before the
// commit result is known moves those counters.
TEST_CASE("ResponseStore: a failed COMMIT drops the response and publishes no facet counter",
          "[pg][response_store][facets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    yuzu::MetricsRegistry metrics;
    seed_response_facet_metrics(metrics);
    store.set_metrics(&metrics);

    exec_sql(db.dsn(),
             "CREATE FUNCTION response_store.yuzu_test_commit_fail_fn() RETURNS trigger "
             "LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'yuzu_test: forced COMMIT failure'; "
             "END $$");
    exec_sql(db.dsn(),
             "CREATE CONSTRAINT TRIGGER yuzu_test_commit_fail AFTER INSERT ON "
             "response_store.responses DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN "
             "(NEW.instruction_id = 'cmd-commit-fail') EXECUTE FUNCTION "
             "response_store.yuzu_test_commit_fail_fn()");

    // vuln_scan schema: severity|category|title|detail. 5100 distinct categories (> the 5000
    // cap) and one over-bound title.
    std::string output = "high|cat-over|" + incompressible_text(2049, 11) + "|detail\n";
    for (int i = 0; i < 5100; ++i)
        output += "high|category-" + std::to_string(i) + "|title|detail\n";
    const auto make = [&](const std::string& instruction_id) {
        StoredResponse resp;
        resp.instruction_id = instruction_id;
        resp.agent_id = "agent-1";
        resp.status = 1;
        resp.plugin = "vuln_scan";
        resp.output = output;
        return resp;
    };
    const auto ingest_dropped = [&](const char* reason) {
        return metrics.counter("yuzu_server_response_ingest_dropped_total", {{"reason", reason}})
            .value();
    };

    store.store(make("cmd-commit-fail"));

    auto failed = store.get_by_instruction("cmd-commit-fail", kAllRows);
    REQUIRE(failed.has_value());
    CHECK(failed->empty()); // the whole response, not just its facets, was rolled back
    CHECK(ingest_dropped("query_error") == 1.0);
    CHECK(dropped_count(metrics, "value_too_long") == 0.0);
    CHECK(dropped_count(metrics, "cap") == 0.0);
    CHECK(dropped_count(metrics, "batch_failed") == 0.0);

    // Control: the same output under another id commits, and the counters DO move, so the
    // zeros above cannot come from a counter that never fires.
    store.store(make("cmd-commit-ok"));
    auto ok = store.get_by_instruction("cmd-commit-ok", kAllRows);
    REQUIRE(ok.has_value());
    CHECK(ok->size() == 1);
    CHECK(ingest_dropped("query_error") == 1.0); // unchanged
    CHECK(dropped_count(metrics, "value_too_long") == 1.0);
    CHECK(dropped_count(metrics, "cap") == 104.0); // 5104 distinct facets, 5000 kept
    CHECK(dropped_count(metrics, "batch_failed") == 0.0);

    exec_sql(db.dsn(), "DROP TRIGGER yuzu_test_commit_fail ON response_store.responses");
    exec_sql(db.dsn(), "DROP FUNCTION response_store.yuzu_test_commit_fail_fn()");
}

// #5623: `value_too_long` counts DISTINCT excluded (column, value) pairs, not occurrences: the
// same over-long value on three lines of one response is one excluded facet, and the same value
// in two different columns is two.
TEST_CASE("ResponseStore: value_too_long counts distinct excluded pairs, not occurrences",
          "[pg][response_store][facets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    yuzu::MetricsRegistry metrics;
    seed_response_facet_metrics(metrics);
    store.set_metrics(&metrics);

    // vuln_scan schema: severity|category|title|detail.
    const std::string over_bound = incompressible_text(2049, 7);
    const std::string output = "high|cat-a|" + over_bound + "|d1\n" + "low|cat-b|" + over_bound +
                               "|d2\n" + "low|cat-c|" + over_bound + "|d3\n";
    StoredResponse resp;
    resp.instruction_id = "cmd-facet-distinct";
    resp.agent_id = "agent-1";
    resp.status = 1;
    resp.plugin = "vuln_scan";
    resp.output = output;
    store.store(resp);

    // Three occurrences of one value in one column: one distinct excluded pair.
    CHECK(dropped_count(metrics, "value_too_long") == 1.0);
    CHECK(dropped_count(metrics, "cap") == 0.0);
    CHECK(dropped_count(metrics, "batch_failed") == 0.0);

    // The same value in a second column is a second distinct pair.
    StoredResponse resp2 = resp;
    resp2.instruction_id = "cmd-facet-distinct-2";
    resp2.output = "high|" + over_bound + "|t|" + over_bound + "\n";
    store.store(resp2);
    CHECK(dropped_count(metrics, "value_too_long") == 3.0);
}

// #5623: the dropped-facets counter is described and pre-seeded at zero for every reason, so an
// idle server exports the series, and the HELP text is plain ASCII.
TEST_CASE("seed_response_facet_metrics: the dropped-facets counter is pre-seeded per reason",
          "[response_store][facets][metrics]") {
    yuzu::MetricsRegistry metrics;
    seed_response_facet_metrics(metrics);
    const auto text = metrics.serialize();
    CHECK(text.find(std::string("# HELP ") + kResponseFacetsDroppedMetric + " ") !=
          std::string::npos);
    CHECK(text.find(std::string("# TYPE ") + kResponseFacetsDroppedMetric + " counter") !=
          std::string::npos);
    // The literal name is what the docs and operators' queries use; pin it so a rename of the
    // constant cannot leave them behind.
    CHECK(std::string(kResponseFacetsDroppedMetric) == "yuzu_server_response_facets_dropped_total");
    for (const char* reason : {"value_too_long", "cap", "batch_failed"})
        CHECK(text.find(std::string(kResponseFacetsDroppedMetric) + "{reason=\"" + reason +
                        "\"} 0") != std::string::npos);

    // The HELP text is plain ASCII (the exposition format is read by tools that are not UTF-8
    // clean).
    const auto help_pos = text.find(std::string("# HELP ") + kResponseFacetsDroppedMetric);
    REQUIRE(help_pos != std::string::npos);
    const auto help_line = text.substr(help_pos, text.find('\n', help_pos) - help_pos);
    for (const unsigned char c : help_line)
        CHECK(c < 0x80);
}

// #5623: the bound is on BYTES of the sanitized value, the form ingest stores. A multibyte
// value is counted in bytes, not characters; an invalid byte or a NUL is rewritten to the
// 3-byte U+FFFD before the measurement, so a raw value under the bound can sanitize to one
// over it.
TEST_CASE("ResponseStore: the facet value bound counts sanitized bytes, not characters",
          "[pg][response_store][facets]") {
    using namespace std::string_literals;
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    yuzu::MetricsRegistry metrics;
    seed_response_facet_metrics(metrics);
    store.set_metrics(&metrics);

    std::string euro_2048; // 682 x 3 bytes + 2 = 2048 bytes, 684 characters
    for (int i = 0; i < 682; ++i)
        euro_2048 += "\xE2\x82\xAC";
    euro_2048 += "ab";
    REQUIRE(euro_2048.size() == 2048);
    std::string euro_2049; // 683 x 3 bytes = 2049 bytes, 683 characters
    for (int i = 0; i < 683; ++i)
        euro_2049 += "\xE2\x82\xAC";
    REQUIRE(euro_2049.size() == 2049);
    // 682 stray 0xFF bytes: 682 raw bytes, each rewritten to U+FFFD (3 bytes) = 2046 stored.
    // 683 of them sanitize to 2049 and are excluded although the raw value is 683 bytes.
    const std::string bad_682(682, '\xFF');
    const std::string bad_683(683, '\xFF');
    std::string fffd_682;
    for (int i = 0; i < 682; ++i)
        fffd_682 += "\xEF\xBF\xBD";
    // A NUL is rewritten the same way; 682 NULs plus "abc" sanitize to 2049 bytes (a different
    // value from bad_683's, so the two are counted separately).
    const std::string nul_682_abc = std::string(682, '\0') + "abc";

    const std::string output = "s|euro-keep|"s + euro_2048 + "|d1\n"s + "s|euro-drop|"s +
                               euro_2049 + "|d2\n"s + "s|bad-keep|"s + bad_682 + "|d3\n"s +
                               "s|bad-drop|"s + bad_683 + "|d4\n"s + "s|nul-drop|"s + nul_682_abc +
                               "|d5\n"s + "s|ascii-keep|"s + std::string(2048, 'a') +
                               "|d6\n"s + "s|ascii-drop|"s + std::string(2049, 'a') + "|d7\n"s;

    StoredResponse resp;
    resp.instruction_id = "cmd-facet-bytes";
    resp.agent_id = "agent-1";
    resp.status = 1;
    resp.plugin = "vuln_scan";
    resp.output = output;
    store.store(resp);

    auto rows = store.get_by_instruction("cmd-facet-bytes", kAllRows);
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1); // the response row persisted

    // Column 2 (title) carries the long value on every line. The three kept ones persist.
    auto titles = store.facet_values("cmd-facet-bytes", kAllRows, 2);
    REQUIRE(titles.has_value());
    std::vector<std::string> got;
    for (const auto& fv : *titles)
        got.push_back(fv.value);
    std::sort(got.begin(), got.end());
    std::vector<std::string> want{euro_2048, fffd_682, std::string(2048, 'a')};
    std::sort(want.begin(), want.end());
    CHECK(got == want);

    // The categories (column 1) all persist: only the long values are excluded.
    auto cats = store.facet_values("cmd-facet-bytes", kAllRows, 1);
    REQUIRE(cats.has_value());
    CHECK(cats->size() == 7);

    // euro-drop, bad-drop, nul-drop and ascii-drop: four distinct values excluded.
    CHECK(dropped_count(metrics, "value_too_long") == 4.0);
    CHECK(dropped_count(metrics, "cap") == 0.0);
    CHECK(dropped_count(metrics, "batch_failed") == 0.0);
}

// #5623: a typed filter is looked up in the stored (sanitized) form. A raw NUL would end the
// libpq bind at the NUL (a different, shorter value) and invalid UTF-8 would be refused, so the
// lookup would count the wrong rows or degrade; the value the caller typed must find the facet
// ingest stored for the same bytes.
TEST_CASE("ResponseStore: a filter with a NUL or invalid UTF-8 byte finds the stored facet",
          "[pg][response_store][facets]") {
    using namespace std::string_literals;
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);

    const std::string nul_cat = "a\0b"s;
    const std::string bad_cat = "bad\xFFx"s;
    StoredResponse resp;
    resp.instruction_id = "cmd-facet-typed-bytes";
    resp.agent_id = "agent-1";
    resp.status = 1;
    resp.plugin = "vuln_scan";
    // Stored forms of 2048 bytes (682 bad bytes plus "ab": indexed) and 2049 bytes (683 bad bytes:
    // excluded at ingest), so the lookups are pinned on both sides of the bound in stored form.
    const std::string at_bound = std::string(682, '\xFF') + "ab";
    const std::string over_bound(683, '\xFF');
    // No plain "a" category is stored: a bind cut at the NUL would look up "a" and find nothing.
    resp.output = "high|"s + nul_cat + "|t1|d1\nhigh|"s + bad_cat + "|t2|d2\nhigh|"s + at_bound +
                  "|t3|d3\nhigh|"s + over_bound + "|t4|d4\n"s;
    store.store(resp);

    for (const auto& cat : {nul_cat, bad_cat, at_bound}) {
        FacetFilter f{/*col_idx=*/1, cat};
        auto agents = store.facet_agent_count("cmd-facet-typed-bytes", kAllRows, {f});
        REQUIRE(agents.has_value()); // not a degrade
        CHECK(*agents == 1);
        auto lines = store.facet_line_count("cmd-facet-typed-bytes", kAllRows, {f});
        REQUIRE(lines.has_value());
        CHECK(*lines == 1);
        // The other binders share append_facet_filters; pin them individually too.
        auto ids = store.facet_agent_ids("cmd-facet-typed-bytes", kAllRows, {f});
        REQUIRE(ids.has_value());
        CHECK(*ids == std::vector<std::string>{"agent-1"});
        auto rids = store.facet_response_ids("cmd-facet-typed-bytes", kAllRows, {f});
        REQUIRE(rids.has_value());
        CHECK(rids->size() == 1);
    }

    // A value over the bound in stored form was not indexed: a clean zero, not a degrade.
    FacetFilter over{/*col_idx=*/1, over_bound};
    auto none = store.facet_agent_count("cmd-facet-typed-bytes", kAllRows, {over});
    REQUIRE(none.has_value());
    CHECK(*none == 0);
}

TEST_CASE("ResponseStore: bitlocker's status row is faceted on its first column only",
          "[pg][response_store][facets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);

    StoredResponse resp;
    resp.instruction_id = "cmd-facet-statusrow";
    resp.agent_id = "agent-1";
    resp.status = 1;
    resp.plugin = "bitlocker";
    resp.output = "status|state|supported|-\n"; // no volume: only the status row
    store.store(resp);

    auto by_method = store.facet_agent_ids("cmd-facet-statusrow", kAllRows, {FacetFilter{3, "-"}});
    REQUIRE(by_method.has_value());
    CHECK(by_method->empty());
    auto by_kind =
        store.facet_agent_ids("cmd-facet-statusrow", kAllRows, {FacetFilter{0, "status"}});
    REQUIRE(by_kind.has_value());
    CHECK(*by_kind == std::vector<std::string>{"agent-1"});

    // Another plugin's status row is faceted on every column.
    resp.instruction_id = "cmd-facet-otherstatus";
    resp.plugin = "pkg_inventory";
    resp.output = "status|managers|constrained|brew:unreadable\n";
    store.store(resp);
    for (const auto& f : {FacetFilter{0, "status"}, FacetFilter{1, "managers"},
                          FacetFilter{2, "constrained"}, FacetFilter{3, "brew:unreadable"}}) {
        CAPTURE(f.col_idx);
        auto ids = store.facet_agent_ids("cmd-facet-otherstatus", kAllRows, {f});
        REQUIRE(ids.has_value());
        CHECK(*ids == std::vector<std::string>{"agent-1"});
    }
}

// #2691 (Doomgoose finding #7): facet_agent_count/facet_line_count were a
// plain int64_t degrading silently to 0 on a store/pool/query failure — the
// SAME observable value as a genuine zero-match answer. The group-creation
// dashboard flow this feeds must be able to tell "0 agents match" from
// "the count could not be determined".
TEST_CASE("ResponseStore: facet_agent_count and facet_line_count distinguish degrade from zero",
          "[pg][response_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);

    StoredResponse resp;
    resp.instruction_id = "cmd-facetcount";
    resp.agent_id = "agent-1";
    resp.status = 1;
    resp.plugin = "vuln_scan";
    resp.output = "high|cat-a|title|detail\nhigh|cat-a|title2|detail2\n";
    store.store(resp);

    FacetFilter match{/*col_idx=*/1, "cat-a"};
    auto count = store.facet_agent_count("cmd-facetcount", kAllRows, {match});
    REQUIRE(count.has_value());
    CHECK(*count == 1); // one distinct agent

    auto lines = store.facet_line_count("cmd-facetcount", kAllRows, {match});
    REQUIRE(lines.has_value());
    CHECK(*lines == 2); // two matching lines

    // A genuinely non-matching filter is a real 0, not a degrade.
    FacetFilter no_match{/*col_idx=*/1, "cat-nonexistent"};
    auto zero_count = store.facet_agent_count("cmd-facetcount", kAllRows, {no_match});
    REQUIRE(zero_count.has_value());
    CHECK(*zero_count == 0);

    // Empty filters: genuine 0 (no scoped count to report), not a degrade —
    // matches BOTH functions' documented "no filter -> no scoped count" rule.
    auto empty_filter_count = store.facet_agent_count("cmd-facetcount", kAllRows, {});
    REQUIRE(empty_filter_count.has_value());
    CHECK(*empty_filter_count == 0);

    // A genuinely closed/degraded store returns nullopt, not 0 — the actual
    // defect this finding fixes.
    PgPool bad_pool{{.conninfo = "host=192.0.2.1 port=1 connect_timeout=1", .size = 1}};
    ResponseStore bad_store(bad_pool);
    REQUIRE_FALSE(bad_store.is_open());
    CHECK_FALSE(bad_store.facet_agent_count("cmd-facetcount", kAllRows, {match}).has_value());
    CHECK_FALSE(bad_store.facet_line_count("cmd-facetcount", kAllRows, {match}).has_value());
}

// ── CC-07 typed plugin result status (PR1.1 finding F11) ───────────────────
//
// The typed status is written at response_store.cpp's insert bind and again by
// finalize_terminal_status, but nothing asserted it survives the round trip:
// every existing test leaves it at its 0/UNDECLARED default, so binding a
// literal 0 at either site would have kept the suite green while silently
// discarding every plugin-reported status. These pin both write paths against
// the read path (`COALESCE(plugin_result_status, 0)` in query/get_by_instruction).
//
// Values mirror YuzuResultStatus in sdk/include/yuzu/plugin.h — 3 =
// PERMISSION_DENIED, 4 = CONSTRAINED — deliberately not 1, so a bind that
// accidentally reused `status` (also an int, also on this row) is caught too.

TEST_CASE("ResponseStore: plugin_result_status round-trips through store/read (CC-07)",
          "[pg][response_store][cc07]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    REQUIRE(store.is_open());

    StoredResponse resp;
    resp.instruction_id = "cmd-cc07";
    resp.agent_id = "agent-1";
    resp.status = 1; // SUCCESS — distinct from the typed status below
    resp.plugin_result_status = 3;
    resp.output = "firewall|blocked";
    store.store(resp);

    auto results = store.get_by_instruction("cmd-cc07", kAllRows);
    REQUIRE(results.has_value());
    REQUIRE(results->size() == 1);
    CHECK((*results)[0].status == 1);
    CHECK((*results)[0].plugin_result_status == 3);

    // A response whose plugin never reported one stays honestly undeclared
    // rather than inheriting the neighbouring row's value.
    StoredResponse silent;
    silent.instruction_id = "cmd-cc07";
    silent.agent_id = "agent-2";
    silent.status = 1;
    silent.output = "no typed status";
    store.store(silent);

    auto both = store.get_by_instruction("cmd-cc07", kAllRows);
    REQUIRE(both.has_value());
    REQUIRE(both->size() == 2);
    int declared = 0, undeclared = 0;
    for (const auto& r : *both) {
        if (r.agent_id == "agent-1") {
            CHECK(r.plugin_result_status == 3);
            ++declared;
        } else {
            CHECK(r.plugin_result_status == 0);
            ++undeclared;
        }
    }
    CHECK(declared == 1);
    CHECK(undeclared == 1);
}

TEST_CASE("ResponseStore: finalize_terminal_status writes the typed status onto the RUNNING row "
          "(CC-07)",
          "[pg][response_store][cc07]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    REQUIRE(store.is_open());

    // The normal shape for a command that streamed output: a RUNNING row
    // (status 0, no typed status yet) followed by an empty-output terminal
    // frame that carries the real one.
    StoredResponse running;
    running.instruction_id = "cmd-final";
    running.agent_id = "agent-1";
    running.status = 0; // RUNNING
    running.execution_id = "exec-1";
    running.output = "streamed line";
    store.store(running);

    auto before = store.get_by_instruction("cmd-final", kAllRows);
    REQUIRE(before.has_value());
    REQUIRE(before->size() == 1);
    REQUIRE((*before)[0].plugin_result_status == 0);

    auto res = store.finalize_terminal_status("cmd-final", "agent-1", /*terminal_status=*/2,
                                              "denied by policy", "exec-1",
                                              /*plugin_result_status=*/4);
    REQUIRE(res == ResponseStore::FinalizeResult::Updated);

    auto after = store.get_by_instruction("cmd-final", kAllRows);
    REQUIRE(after.has_value());
    REQUIRE(after->size() == 1);
    CHECK((*after)[0].status == 2);
    CHECK((*after)[0].error_detail == "denied by policy");
    CHECK((*after)[0].plugin_result_status == 4);
}

// ── Scoped facet queries: agent_scope on facet_values/facet_agent_count ────
//
// ADR-0017 INV-3 / #1712: the dashboard's visible-agent set must confine the
// facet aggregate IN SQL, never as a C++ post-filter over an unscoped
// result. #2691: an engaged-but-empty scope is success-empty, distinct from
// a genuine store degrade.

TEST_CASE("ResponseStore: scoped facet_values/facet_agent_count return only the scoped "
          "agent's values and counts (partial scope)",
          "[pg][response_store][facet_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    REQUIRE(store.is_open());

    // agent-A and agent-B share the "net" category with DIFFERENT line
    // counts — a mutant that drops the SQL agent_id filter but still groups
    // by value would return the right value with the wrong SUM (2 vs
    // 2+3=5). Each agent also has a category the other doesn't ("disk" /
    // "mem"), so a mutant that ignores scope entirely also fails on the
    // returned value set, not just the counts.
    StoredResponse a;
    a.instruction_id = "cmd-facet-scope-partial";
    a.agent_id = "agent-A";
    a.status = 1;
    a.plugin = "vuln_scan";
    a.output = "high|net|t1|d1\nhigh|net|t2|d2\nhigh|disk|t3|d3";
    store.store(a);

    StoredResponse b;
    b.instruction_id = "cmd-facet-scope-partial";
    b.agent_id = "agent-B";
    b.status = 1;
    b.plugin = "vuln_scan";
    b.output = "high|net|t4|d4\nhigh|net|t5|d5\nhigh|net|t6|d6\nhigh|mem|t7|d7";
    store.store(b);

    std::vector<std::string> scope_a{"agent-A"};
    auto values = store.facet_values("cmd-facet-scope-partial", kAllRows, /*col_idx=*/1, scope_a);
    REQUIRE(values.has_value());
    REQUIRE(values->size() == 2); // "mem" (agent-B only) must not appear
    // ORDER BY SUM(line_count) DESC: "net" (2) before "disk" (1).
    CHECK((*values)[0].value == "net");
    CHECK((*values)[0].line_count == 2); // agent-A's 2 lines only, not 2+3=5
    CHECK((*values)[1].value == "disk");
    CHECK((*values)[1].line_count == 1);

    FacetFilter net_filter{/*col_idx=*/1, "net"};
    auto count = store.facet_agent_count("cmd-facet-scope-partial", kAllRows, {net_filter}, scope_a);
    REQUIRE(count.has_value());
    CHECK(*count == 1); // agent-B also matches "net" but is out of scope
}

TEST_CASE("ResponseStore: an engaged-empty agent_scope short-circuits to success-empty "
          "before any query, distinct from a genuine degrade (#2691)",
          "[pg][response_store][facet_scope]") {
    // Unroutable DSN, same idiom as the "bad-path constructor" case above:
    // the store never opens, so reaching the pool/query would always
    // produce the same nullopt-degrade. An engaged-but-empty scope must
    // short-circuit BEFORE that check — proving it precedes any query, not
    // just that it happens to also return an empty-looking result.
    PgPool bad_pool{{.conninfo = "host=192.0.2.1 port=1 connect_timeout=1", .size = 1}};
    ResponseStore store(bad_pool);
    REQUIRE_FALSE(store.is_open());

    // facet_values: unscoped (nullopt, the default) still degrades...
    CHECK_FALSE(store.facet_values("cmd-x", kAllRows, /*col_idx=*/0).has_value());
    // ...but an engaged empty scope is success-empty, not degrade.
    auto scoped_values = store.facet_values("cmd-x", kAllRows, /*col_idx=*/0, std::vector<std::string>{});
    REQUIRE(scoped_values.has_value());
    CHECK(scoped_values->empty());

    // facet_agent_count: a non-empty filters vector defeats the unrelated
    // "no filter -> 0" short-circuit, isolating the scope short-circuit.
    FacetFilter any_filter{/*col_idx=*/0, "anything"};
    CHECK_FALSE(store.facet_agent_count("cmd-x", kAllRows, {any_filter}).has_value());
    auto scoped_count =
        store.facet_agent_count("cmd-x", kAllRows, {any_filter}, std::vector<std::string>{});
    REQUIRE(scoped_count.has_value());
    CHECK(*scoped_count == 0);
}

TEST_CASE("ResponseStore: std::nullopt agent_scope on facet_values/facet_agent_count matches "
          "the legacy unscoped call",
          "[pg][response_store][facet_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    REQUIRE(store.is_open());

    StoredResponse a;
    a.instruction_id = "cmd-facet-scope-nullopt";
    a.agent_id = "agent-A";
    a.status = 1;
    a.plugin = "vuln_scan";
    a.output = "high|net|t1|d1\nhigh|disk|t2|d2";
    store.store(a);

    StoredResponse b;
    b.instruction_id = "cmd-facet-scope-nullopt";
    b.agent_id = "agent-B";
    b.status = 1;
    b.plugin = "vuln_scan";
    b.output = "high|net|t3|d3\nhigh|mem|t4|d4";
    store.store(b);

    auto legacy_values = store.facet_values("cmd-facet-scope-nullopt", kAllRows, /*col_idx=*/1);
    auto explicit_nullopt_values =
        store.facet_values("cmd-facet-scope-nullopt", kAllRows, /*col_idx=*/1, std::nullopt);
    REQUIRE(legacy_values.has_value());
    REQUIRE(explicit_nullopt_values.has_value());
    REQUIRE(legacy_values->size() == explicit_nullopt_values->size());
    for (std::size_t i = 0; i < legacy_values->size(); ++i) {
        CHECK((*legacy_values)[i].value == (*explicit_nullopt_values)[i].value);
        CHECK((*legacy_values)[i].line_count == (*explicit_nullopt_values)[i].line_count);
    }
    // Both agents' values present, "net" summed across both (1+1=2).
    REQUIRE(legacy_values->size() == 3);
    bool found_net = false;
    for (const auto& fv : *legacy_values) {
        if (fv.value == "net") {
            CHECK(fv.line_count == 2);
            found_net = true;
        }
    }
    CHECK(found_net);

    FacetFilter net_filter{/*col_idx=*/1, "net"};
    auto legacy_count = store.facet_agent_count("cmd-facet-scope-nullopt", kAllRows, {net_filter});
    auto explicit_nullopt_count =
        store.facet_agent_count("cmd-facet-scope-nullopt", kAllRows, {net_filter}, std::nullopt);
    REQUIRE(legacy_count.has_value());
    REQUIRE(explicit_nullopt_count.has_value());
    CHECK(*legacy_count == *explicit_nullopt_count);
    CHECK(*legacy_count == 2); // both agents match "net"
}

TEST_CASE("ResponseStore: scoped facet_values/facet_agent_count apply the WHOLE scope, no "
          "10000-element truncation",
          "[pg][response_store][facet_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    REQUIRE(store.is_open());

    StoredResponse resp;
    resp.instruction_id = "cmd-facet-scope-cap";
    resp.agent_id = "agent-cap";
    resp.status = 1;
    resp.plugin = "vuln_scan";
    resp.output = "high|net|t1|d1\nhigh|net|t2|d2";
    store.store(resp);

    // append_scope_clause (response_store.cpp) previously bound one
    // placeholder per agent behind a 10,000-agent cap, silently dropping
    // rows/under-counting aggregates past it (#1634 sre finding). Now a
    // single ANY($n::text[]) bind applies the WHOLE scope regardless of
    // size — put the one agent that actually has facet rows LAST, past
    // where the old cap would have cut it off.
    std::vector<std::string> big_scope(10001, "no-such-agent");
    big_scope[10000] = "agent-cap";

    auto values = store.facet_values("cmd-facet-scope-cap", kAllRows, /*col_idx=*/1, big_scope);
    REQUIRE(values.has_value());
    REQUIRE(values->size() == 1);
    CHECK((*values)[0].value == "net");
    CHECK((*values)[0].line_count == 2);

    FacetFilter net_filter{/*col_idx=*/1, "net"};
    auto count = store.facet_agent_count("cmd-facet-scope-cap", kAllRows, {net_filter}, big_scope);
    REQUIRE(count.has_value());
    CHECK(*count == 1);
}

// ── query_bounded (#4703): the byte-aware export fetch ────────────────────────────────
namespace {

void put_response(ResponseStore& store, const std::string& instruction, const std::string& agent,
                  std::int64_t ts, std::size_t payload_bytes, const std::string& error = {}) {
    StoredResponse r;
    r.instruction_id = instruction;
    r.agent_id = agent;
    r.timestamp = ts;
    r.status = 1;
    r.output = std::string(payload_bytes, 'x');
    r.error_detail = error;
    store.store(r);
}

} // namespace

TEST_CASE("ResponseStore query_bounded keeps only the rows under the payload cap",
          "[pg][response_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    REQUIRE(store.is_open());

    // 40 rows x 64 KiB (2.5 MiB). A 200 KiB cap keeps rows whose PRECEDING cumulative size
    // is still under it: 0, 64, 128, 192 KiB -> 4 rows. The vector holds exactly the rows
    // the final statement returned (no C++-side filtering), so rows.size() IS what libpq
    // buffered: it is 4, not 40, because the cut happens in SQL before the full columns
    // are fetched.
    for (int i = 0; i < 40; ++i)
        put_response(store, "cmd-bounded", "agent-1", 1000 + i, 64 * 1024);

    ResponseQuery q;
    q.limit = 100;
    auto r = store.query_bounded("cmd-bounded", kAllRows, q, std::nullopt, 200 * 1024);
    REQUIRE(r.has_value());
    CHECK(r->rows.size() == 4);
    CHECK(r->byte_cap_hit);
    CHECK_FALSE(r->row_cap_hit);
    // Newest first, and the kept rows are the NEWEST four.
    CHECK(r->rows.front().timestamp == 1039);
    CHECK(r->rows.back().timestamp == 1036);
    // What libpq actually held: the four kept rows' payload (4 x 64 KiB) plus overhead, far
    // below the 40 rows (2.5 MiB) query() materialises. This is the observable form of "the
    // cut happens before the full columns are fetched".
    CHECK(r->result_bytes >= 4u * 64u * 1024u);
    CHECK(r->result_bytes < 1024u * 1024u);

    // The plain query() fetches all 40, which is exactly what the bound avoids.
    auto all = store.query("cmd-bounded", kAllRows, q);
    REQUIRE(all.has_value());
    CHECK(all->size() == 40);
}

TEST_CASE("ResponseStore query_bounded payload cap boundary is strict and exact",
          "[pg][response_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    REQUIRE(store.is_open());
    // Three rows of exactly 10 payload bytes (output 6 + error_detail 4).
    for (int i = 0; i < 3; ++i)
        put_response(store, "cmd-edge", "agent-1", 100 + i, 6, "eeee");

    ResponseQuery q;
    q.limit = 100;
    // Row 3's PRECEDING cumulative size is 20. Under a cap of 20 it is NOT strictly
    // below, so it is dropped (2 rows, cut); under 21 it is kept (3 rows, no cut).
    auto cut = store.query_bounded("cmd-edge", kAllRows, q, std::nullopt, 20);
    REQUIRE(cut.has_value());
    CHECK(cut->rows.size() == 2);
    CHECK(cut->byte_cap_hit);
    auto fit = store.query_bounded("cmd-edge", kAllRows, q, std::nullopt, 21);
    REQUIRE(fit.has_value());
    CHECK(fit->rows.size() == 3);
    CHECK_FALSE(fit->byte_cap_hit);

    // A cap of 0 still serves the first row (progress) and flags the cut.
    auto zero = store.query_bounded("cmd-edge", kAllRows, q, std::nullopt, 0);
    REQUIRE(zero.has_value());
    CHECK(zero->rows.size() == 1);
    CHECK(zero->byte_cap_hit);
}

TEST_CASE("ResponseStore query_bounded row_cap_hit is exact not size equals limit",
          "[pg][response_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    REQUIRE(store.is_open());
    for (int i = 0; i < 5; ++i)
        put_response(store, "cmd-rowcap", "agent-1", 500 + i, 4);

    ResponseQuery q;
    q.limit = 5; // exactly as many rows as exist: NOT a cut
    auto exact = store.query_bounded("cmd-rowcap", kAllRows, q, std::nullopt, 1 << 20);
    REQUIRE(exact.has_value());
    CHECK(exact->rows.size() == 5);
    CHECK_FALSE(exact->row_cap_hit);
    CHECK_FALSE(exact->byte_cap_hit);

    q.limit = 4; // one more row exists beyond the limit: a cut
    auto cut = store.query_bounded("cmd-rowcap", kAllRows, q, std::nullopt, 1 << 20);
    REQUIRE(cut.has_value());
    CHECK(cut->rows.size() == 4);
    CHECK(cut->row_cap_hit);
    CHECK_FALSE(cut->byte_cap_hit);
}

TEST_CASE("ResponseStore query_bounded counts a byte cut only among rows within the limit",
          "[pg][response_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    REQUIRE(store.is_open());
    // Four rows of exactly 10 payload bytes. The statement fetches limit + 1 candidates, so
    // the extra candidate must never be mistaken for a byte-cap casualty.
    for (int i = 0; i < 4; ++i)
        put_response(store, "cmd-within", "agent-1", 100 + i, 6, "eeee");

    ResponseQuery q;
    // limit 2, cap 20: row 2's preceding size is 10 (< 20), kept; the third candidate is past
    // the limit. Only the row cap fired; an `rn <= limit` guard missing from the cut count
    // would also report a byte cut here (candidate 3's preceding size is exactly 20).
    q.limit = 2;
    auto row_only = store.query_bounded("cmd-within", kAllRows, q, std::nullopt, 20);
    REQUIRE(row_only.has_value());
    CHECK(row_only->rows.size() == 2);
    CHECK(row_only->row_cap_hit);
    CHECK_FALSE(row_only->byte_cap_hit);

    // limit 3, cap 20: candidate 3 is within the limit but its preceding size (20) is not
    // below the cap -> dropped (byte cut), and a fourth candidate exists (row cut): both fire.
    q.limit = 3;
    auto both = store.query_bounded("cmd-within", kAllRows, q, std::nullopt, 20);
    REQUIRE(both.has_value());
    CHECK(both->rows.size() == 2);
    CHECK(both->row_cap_hit);
    CHECK(both->byte_cap_hit);
}

TEST_CASE("ResponseStore query_bounded survives a limit of INT_MAX (limit + 1 does not overflow)",
          "[pg][response_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    REQUIRE(store.is_open());
    for (int i = 0; i < 3; ++i)
        put_response(store, "cmd-intmax", "agent-1", 100 + i, 4);

    ResponseQuery q;
    q.limit = std::numeric_limits<int>::max();
    auto r = store.query_bounded("cmd-intmax", kAllRows, q, std::nullopt, 1 << 20);
    // nullopt here would be the "integer out of range" degrade the bigint placeholder fixes.
    REQUIRE(r.has_value());
    CHECK(r->rows.size() == 3);
    CHECK_FALSE(r->row_cap_hit);
    CHECK_FALSE(r->byte_cap_hit);
}

TEST_CASE("ResponseStore query_bounded reports result_bytes 0 for a zero-row result",
          "[pg][response_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    REQUIRE(store.is_open());
    // A different instruction has rows, so a zero here is the "no rows matched" path and
    // not an empty store.
    put_response(store, "cmd-other", "agent-1", 100, 16);

    ResponseQuery q;
    q.limit = 10;
    auto none = store.query_bounded("cmd-no-rows", kAllRows, q, std::nullopt, 1 << 20);
    REQUIRE(none.has_value());
    CHECK(none->rows.empty());
    CHECK_FALSE(none->row_cap_hit);
    CHECK_FALSE(none->byte_cap_hit);
    // A zero-row libpq result still carries its column descriptors; the field is documented
    // as 0 when no rows came back, so that is what it must report.
    CHECK(none->result_bytes == 0);

    // The same call with a matching row reports a non-zero size (the field is live).
    auto one = store.query_bounded("cmd-other", kAllRows, q, std::nullopt, 1 << 20);
    REQUIRE(one.has_value());
    CHECK(one->rows.size() == 1);
    CHECK(one->result_bytes > 0);
}

TEST_CASE("ResponseStore query_bounded applies scope before the cut and breaks ties by id",
          "[pg][response_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    REQUIRE(store.is_open());
    // Interleaved agents, SAME timestamp (the id tiebreak makes the order deterministic).
    for (int i = 0; i < 6; ++i)
        put_response(store, "cmd-scope", i % 2 == 0 ? "agent-a" : "agent-b", 777, 100);

    ResponseQuery q;
    q.limit = 100;
    // Whole set = 600 bytes, cap 250 would cut it; agent-a's 3 rows (300 bytes) with a
    // cap of 301 all fit ONLY if the scope is applied before the cut.
    AggregateScope only_a = std::vector<std::string>{"agent-a"};
    auto scoped = store.query_bounded("cmd-scope", kAllRows, q, only_a, 301);
    REQUIRE(scoped.has_value());
    CHECK(scoped->rows.size() == 3);
    CHECK_FALSE(scoped->byte_cap_hit);
    for (const auto& row : scoped->rows)
        CHECK(row.agent_id == "agent-a");
    // Same timestamp: strictly decreasing ids.
    CHECK(scoped->rows[0].id > scoped->rows[1].id);
    CHECK(scoped->rows[1].id > scoped->rows[2].id);

    // An engaged EMPTY scope is fail-closed: zero rows, never an unfiltered read.
    AggregateScope none = std::vector<std::string>{};
    auto empty = store.query_bounded("cmd-scope", kAllRows, q, none, 1 << 20);
    REQUIRE(empty.has_value());
    CHECK(empty->rows.empty());
    CHECK_FALSE(empty->byte_cap_hit);
    CHECK_FALSE(empty->row_cap_hit);
}

// ---------------------------------------------------------------------------
// Seed wiring tripwire (#5623): ResponseStore's counters are only exported if server.cpp
// calls seed_response_facet_metrics, and nothing else reads server.cpp.
// ---------------------------------------------------------------------------

namespace {

std::string read_text(const std::filesystem::path& p) {
    std::ifstream in(p, std::ios::binary);
    REQUIRE(in.is_open());
    return std::string{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

// Blank out `//` line comments and `/* */` blocks (newlines are kept, so line structure
// survives). String, character and raw-string literals are copied through untouched, so a
// "http://" literal does not swallow the rest of its line. Not a full lexer: it does not
// model line-continuation backslashes in a `//` comment or digit separators (1'000), which
// no facet-reader caller uses. A comment can therefore neither supply a reader call nor
// exempt a unit by naming the predicate.
std::string strip_comments(const std::string& in) {
    std::string out;
    out.reserve(in.size());
    const auto n = in.size();
    std::size_t i = 0;
    while (i < n) {
        const char c = in[i];
        if (c == '/' && i + 1 < n && in[i + 1] == '/') {
            while (i < n && in[i] != '\n')
                ++i;
        } else if (c == '/' && i + 1 < n && in[i + 1] == '*') {
            i += 2;
            while (i < n && !(in[i] == '*' && i + 1 < n && in[i + 1] == '/')) {
                if (in[i] == '\n')
                    out.push_back('\n');
                ++i;
            }
            i = (i < n) ? i + 2 : n;
            out.push_back(' ');
        } else if (c == 'R' && i + 1 < n && in[i + 1] == '"') {
            // Raw string literal R"delim( ... )delim"
            const auto open = in.find('(', i + 2);
            if (open == std::string::npos || open - (i + 2) > 16) {
                out.push_back(c);
                ++i;
                continue;
            }
            const std::string close = ")" + in.substr(i + 2, open - (i + 2)) + "\"";
            auto end = in.find(close, open + 1);
            end = (end == std::string::npos) ? n : end + close.size();
            out.append(in, i, end - i);
            i = end;
        } else if (c == '"' || c == '\'') {
            const char quote = c;
            out.push_back(c);
            ++i;
            while (i < n && in[i] != quote && in[i] != '\n') {
                if (in[i] == '\\' && i + 1 < n) {
                    out.push_back(in[i]);
                    ++i;
                }
                out.push_back(in[i]);
                ++i;
            }
            if (i < n) {
                out.push_back(in[i]);
                ++i;
            }
        } else {
            out.push_back(c);
            ++i;
        }
    }
    return out;
}

// Blank the body of every `#if 0` ... `#endif` region (an `#else`/`#elif` at the region's own
// depth re-activates the text after it). Textual rule only: `#if 0` spelled any other way
// (`#if (0)`, `#ifdef NEVER_DEFINED`) is a known limit and is treated as active.
std::string strip_if_zero_blocks(const std::string& in) {
    std::string out;
    out.reserve(in.size());
    int depth = 0; // 0 = active; >0 = inside an `#if 0`, counting nested conditionals
    std::size_t pos = 0;
    while (pos < in.size()) {
        auto eol = in.find('\n', pos);
        const bool has_nl = eol != std::string::npos;
        if (!has_nl)
            eol = in.size();
        const std::string line = in.substr(pos, eol - pos);
        const auto first = line.find_first_not_of(" \t");
        std::string directive;
        if (first != std::string::npos && line[first] == '#') {
            const auto word = line.find_first_not_of(" \t", first + 1);
            directive = (word == std::string::npos) ? std::string{} : line.substr(word);
        }
        const auto starts = [&](const char* kw) { return directive.rfind(kw, 0) == 0; };
        bool keep = (depth == 0);
        if (depth == 0) {
            const bool is_if0 =
                starts("if 0") &&
                (directive.size() == 4 || !std::isalnum(static_cast<unsigned char>(directive[4])));
            if (is_if0) {
                depth = 1;
                keep = false;
            }
        } else if (starts("if")) { // if / ifdef / ifndef nested inside the dead region
            ++depth;
        } else if (starts("endif")) {
            --depth;
        } else if ((starts("else") || starts("elif")) && depth == 1) {
            depth = 0;
        }
        if (keep)
            out.append(line);
        if (has_nl)
            out.push_back('\n');
        pos = has_nl ? eol + 1 : eol;
    }
    return out;
}

// True when `src` contains a call of `name(` that is live: not in a comment, not in an
// `#if 0` region, and not directly under a literal `if (false)`. Textual heuristic; known
// limits (pinned where trivial, so a change is deliberate):
//  - Reads LIVE when it is not: `if constexpr (false)`, a never-true macro condition, an early
//    `return;` before the call, `if (false) { a(); seed(); }` (only a call directly after the
//    condition or its `{` is recognised), a declaration or a string literal containing the
//    name, and a digit separator (`1'000; // seed(`: the `'` opens a character literal that
//    runs to the end of the line, so the comment is kept). A `//` comment continued by a
//    trailing backslash is also not modelled, so its continuation line reads as code.
//  - No identifier boundary before the name: `foo_seed_x(` matches `seed_x(`.
//  - Reads DEAD when it is live (falsely RED, which fails loudly rather than hiding a drop):
//    `#if 0 || X` is treated as `#if 0`, and a `#if 0` line inside a raw string literal is
//    treated as a directive because the region scan is line-based, not string-aware.
bool has_live_call(const std::string& src, const std::string& name) {
    const std::string text = strip_if_zero_blocks(strip_comments(src));
    const std::string needle = name + "(";
    std::size_t pos = 0;
    while ((pos = text.find(needle, pos)) != std::string::npos) {
        auto back = pos;
        while (back > 0 && (text[back - 1] == ' ' || text[back - 1] == '\t' ||
                            text[back - 1] == '\n' || text[back - 1] == '{'))
            --back;
        const std::string before = text.substr(back > 16 ? back - 16 : 0, back > 16 ? 16 : back);
        const bool under_false = before.ends_with("if (false)") || before.ends_with("if(false)");
        if (!under_false)
            return true;
        pos += needle.size();
    }
    return false;
}

} // namespace

TEST_CASE("seed wiring tripwire: comments, #if 0 and if (false) are not calls",
          "[response_store][facets]") {
    const std::string name = "seed_response_facet_metrics";
    CHECK(has_live_call("  seed_response_facet_metrics(*metrics_);", name));
    CHECK(has_live_call("x();\n  seed_response_facet_metrics(*m);\n", name));
    CHECK_FALSE(has_live_call("// seed_response_facet_metrics(*m);", name));
    CHECK_FALSE(has_live_call("/* seed_response_facet_metrics(*m);\n */", name));
    CHECK_FALSE(has_live_call("x(); /* a */ // seed_response_facet_metrics(*m);", name));
    CHECK_FALSE(has_live_call("#if 0\n  seed_response_facet_metrics(*m);\n#endif\n", name));
    CHECK_FALSE(has_live_call(
        "#if 0\n#ifdef X\n#endif\n  seed_response_facet_metrics(*m);\n#endif\n", name));
    // The #else branch of an `#if 0` is live.
    CHECK(has_live_call("#if 0\nx();\n#else\n  seed_response_facet_metrics(*m);\n#endif\n", name));
    // Live again after the closing #endif.
    CHECK(has_live_call("#if 0\nx();\n#endif\n  seed_response_facet_metrics(*m);\n", name));
    CHECK_FALSE(has_live_call("if (false) seed_response_facet_metrics(*m);", name));
    CHECK_FALSE(has_live_call("if (false) {\n  seed_response_facet_metrics(*m);\n}", name));
    // Known limit, pinned so a change is deliberate: other never-true spellings read as live.
    CHECK(has_live_call("if (0) seed_response_facet_metrics(*m);", name));
    CHECK(has_live_call("if (false) { x(); seed_response_facet_metrics(*m); }", name));
    CHECK(has_live_call("int n = 1'000; // seed_response_facet_metrics(*m);", name));
    CHECK(has_live_call("foo_seed_response_facet_metrics(*m);", name));
    // Known limit in the safe direction: `#if 0 || X` reads as `#if 0` (falsely RED).
    CHECK_FALSE(has_live_call("#if 0 || X\n  seed_response_facet_metrics(*m);\n#endif\n", name));
}

// ResponseStore's counters are only exported if server.cpp seeds them; nothing else reads
// server.cpp, so a dropped seeding call would leave every metric test green while an idle
// server exported no `yuzu_server_response_facets_dropped_total` series. Known limit: the scan is textual
// (see has_live_call), so a never-true condition other than a literal `if (false)` or
// `#if 0`, or an early return before the call, is not detected.
TEST_CASE("response facet metrics: server.cpp still calls seed_response_facet_metrics",
          "[response_store][facets]") {
#ifndef YUZU_SERVER_SRC_DIR
#error "YUZU_SERVER_SRC_DIR must be injected by tests/meson.build."
#endif
    const auto src = read_text(std::filesystem::path(YUZU_SERVER_SRC_DIR) / "server.cpp");
    CHECK(has_live_call(src, "seed_response_facet_metrics"));
}

// ── #4990: the Forensics tier on every read ──────────────────────────────────
//
// One instruction, six rows: two non-Forensics CONTROL rows (plugin "echo", agents A and B) and four
// Forensics-plugin rows (agents A, B, A again under a MIXED-CASE plugin name, and C, an agent whose
// only row is Forensics). A test with only Forensics rows cannot tell filtering from an empty store,
// so the control rows are load-bearing. Every public read is asserted against EXACT rows/counts for
// the four filter states: unrestricted, exclude+nullopt, exclude+present-empty, exclude+subset.

namespace {

using KeyList = std::vector<std::string>;

const ForensicsPluginSet& tier_plugin_set() {
    static const ForensicsPluginSet s = *ForensicsPluginSet::from_names(
        {"app_usage", "browser_inventory", "execution_artifacts", "privacy_permissions",
         "remote_access_audit"});
    return s;
}

// "<agent>|<output>" identifies a row independent of its generated id.
constexpr const char* kK1 = "agent-A|ctl|a1";       // echo (control)
constexpr const char* kK2 = "agent-B|ctl|b1";       // echo (control)
constexpr const char* kK3 = "agent-A|forensic|a1";  // execution_artifacts
constexpr const char* kK4 = "agent-B|forensic|b1";  // app_usage
constexpr const char* kK5 = "agent-A|forensic|a2";  // Browser_Inventory (mixed case)
constexpr const char* kK6 = "agent-C|forensic|c1";  // app_usage, agent with ONLY a Forensics row

const std::map<std::string, int64_t>& tier_timestamps() {
    static const std::map<std::string, int64_t> m{{kK1, 100}, {kK2, 101}, {kK3, 102},
                                                  {kK4, 103}, {kK5, 104}, {kK6, 105}};
    return m;
}

constexpr const char* kTierInstr = "instr-tier";
constexpr const char* kTierExec = "exec-tier";

void seed_tier_matrix(ResponseStore& store) {
    struct Row { const char* agent; const char* plugin; const char* output; const char* key; };
    const Row rows[] = {
        {"agent-A", "echo", "ctl|a1", kK1},
        {"agent-B", "echo", "ctl|b1", kK2},
        {"agent-A", "execution_artifacts", "forensic|a1", kK3},
        {"agent-B", "app_usage", "forensic|b1", kK4},
        {"agent-A", "Browser_Inventory", "forensic|a2", kK5},
        {"agent-C", "app_usage", "forensic|c1", kK6},
    };
    for (const auto& r : rows) {
        StoredResponse sr;
        sr.instruction_id = kTierInstr;
        sr.execution_id = kTierExec;
        sr.agent_id = r.agent;
        sr.plugin = r.plugin;
        sr.output = r.output;
        sr.status = 1;
        sr.timestamp = tier_timestamps().at(r.key);
        store.store(sr);
    }
}

std::string row_key(const StoredResponse& r) { return r.agent_id + "|" + r.output; }

KeyList keys_of(const std::vector<StoredResponse>& rows) {
    KeyList k;
    for (const auto& r : rows)
        k.push_back(row_key(r));
    std::ranges::sort(k);
    return k;
}

KeyList sorted(KeyList k) {
    std::ranges::sort(k);
    return k;
}

std::string agent_of(const std::string& key) { return key.substr(0, key.find('|')); }
// Output field 0: "ctl" or "forensic".
std::string field0_of(const std::string& key) {
    const auto a = key.find('|');
    return key.substr(a + 1, key.find('|', a + 1) - a - 1);
}

struct TierCase {
    const char* name;
    ResponseTierFilter filter;
    KeyList expect; // sorted
};

std::vector<TierCase> tier_cases() {
    const auto& set = tier_plugin_set();
    return {
        {"unrestricted_internal_consumer", ResponseTierFilter::unrestricted_internal_consumer(),
         sorted({kK1, kK2, kK3, kK4, kK5, kK6})},
        {"exclude+nullopt", ResponseTierFilter::exclude(set, std::nullopt),
         sorted({kK1, kK2, kK3, kK4, kK5, kK6})},
        {"exclude+present-empty", ResponseTierFilter::exclude(set, authz::deny_all()),
         sorted({kK1, kK2})},
        // #4990 (W1): per-agent subsets are unsupported and fail closed, so a non-empty subset
        // reads exactly what present-empty reads: no Forensics row of ANY agent, named or not.
        {"exclude+subset{A} (unsupported: fails closed)",
         ResponseTierFilter::exclude(
             set, authz::VisibleSet{std::unordered_set<std::string>{"agent-A"}}),
         sorted({kK1, kK2})},
        {"exclude+subset{A,C} (unsupported: fails closed)",
         ResponseTierFilter::exclude(
             set, authz::VisibleSet{std::unordered_set<std::string>{"agent-A", "agent-C"}}),
         sorted({kK1, kK2})},
    };
}

KeyList forensic_keys(const KeyList& expect) {
    KeyList out;
    for (const auto& k : expect)
        if (field0_of(k) == "forensic")
            out.push_back(k);
    return out;
}

} // namespace

TEST_CASE("ResponseStore tier: row reads return exactly the permitted rows",
          "[pg][response_store][security][forensics]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    REQUIRE(store.is_open());
    seed_tier_matrix(store);

    // Sanity: the seed is what the matrix assumes (6 rows, nothing filtered).
    REQUIRE(store.total_count(kAllRows) == 6);

    // id <-> key map from the unrestricted view.
    std::map<std::string, int64_t> id_of;
    {
        auto all = store.query(kTierInstr, kAllRows);
        REQUIRE(all.has_value());
        for (const auto& r : *all)
            id_of[row_key(r)] = r.id;
        REQUIRE(id_of.size() == 6);
    }

    for (const auto& c : tier_cases()) {
        INFO("filter state: " << c.name);

        {
            INFO("read: query");
            auto rows = store.query(kTierInstr, c.filter);
            REQUIRE(rows.has_value());
            CHECK(keys_of(*rows) == c.expect);
        }
        {
            INFO("read: query_by_execution");
            auto rows = store.query_by_execution(kTierExec, c.filter);
            REQUIRE(rows.has_value());
            CHECK(keys_of(*rows) == c.expect);
        }
        {
            INFO("read: get_by_instruction");
            auto rows = store.get_by_instruction(kTierInstr, c.filter);
            REQUIRE(rows.has_value());
            CHECK(keys_of(*rows) == c.expect);
        }
        {
            INFO("read: query_by_ids");
            std::vector<int64_t> ids;
            for (const auto& [k, id] : id_of)
                ids.push_back(id);
            auto rows = store.query_by_ids(ids, c.filter);
            REQUIRE(rows.has_value());
            // A filtered id is dropped exactly like an unknown id.
            CHECK(keys_of(*rows) == c.expect);
            // A single permitted/forbidden id.
            auto one = store.query_by_ids({id_of.at(kK3)}, c.filter);
            REQUIRE(one.has_value());
            const bool permitted = std::ranges::find(c.expect, std::string(kK3)) != c.expect.end();
            CHECK(one->size() == (permitted ? 1u : 0u));
        }
        {
            INFO("read: query pages over the filtered set");
            // LIMIT/OFFSET apply AFTER the tier: pages of 2 reassemble exactly the permitted set,
            // and only the last page may be short (a post-fetch filter would return short pages).
            KeyList seen;
            std::size_t pages = 0;
            for (int offset = 0;; offset += 2) {
                ResponseQuery q;
                q.limit = 2;
                q.offset = offset;
                auto page = store.query(kTierInstr, c.filter, q);
                REQUIRE(page.has_value());
                if (page->empty())
                    break;
                ++pages;
                if (offset + 2 < static_cast<int>(c.expect.size()))
                    CHECK(page->size() == 2);
                for (const auto& r : *page)
                    seen.push_back(row_key(r));
                REQUIRE(pages < 10);
            }
            CHECK(sorted(seen) == c.expect);
            CHECK(pages == (c.expect.size() + 1) / 2);
            // limit 1 returns the newest PERMITTED row, never an empty page.
            ResponseQuery one;
            one.limit = 1;
            auto top = store.query(kTierInstr, c.filter, one);
            REQUIRE(top.has_value());
            REQUIRE(top->size() == 1);
            int64_t best = -1;
            std::string best_key;
            for (const auto& k : c.expect)
                if (tier_timestamps().at(k) > best) {
                    best = tier_timestamps().at(k);
                    best_key = k;
                }
            CHECK(row_key((*top)[0]) == best_key);
        }
        {
            INFO("read: query with an agent scope");
            // The tier and the management-group scope compose: both narrow, neither widens.
            AggregateScope scope = std::vector<std::string>{"agent-A"};
            auto rows = store.query(kTierInstr, c.filter, {}, scope);
            REQUIRE(rows.has_value());
            KeyList expect;
            for (const auto& k : c.expect)
                if (agent_of(k) == "agent-A")
                    expect.push_back(k);
            CHECK(keys_of(*rows) == expect);
        }
    }
}

TEST_CASE("ResponseStore tier: query_bounded caps are computed over the permitted set",
          "[pg][response_store][security][forensics]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    REQUIRE(store.is_open());
    seed_tier_matrix(store);

    for (const auto& c : tier_cases()) {
        INFO("filter state: " << c.name);
        const std::size_t n = c.expect.size();
        REQUIRE(n >= 2);

        {
            INFO("read: whole set fits");
            ResponseQuery q;
            q.limit = 100;
            auto b = store.query_bounded(kTierInstr, c.filter, q, std::nullopt, 1u << 20);
            REQUIRE(b.has_value());
            CHECK(keys_of(b->rows) == c.expect);
            CHECK_FALSE(b->row_cap_hit);
            CHECK_FALSE(b->byte_cap_hit);
        }
        {
            INFO("read: limit equals the permitted count");
            // Exactly `n` permitted rows: not a cap hit. An unfiltered count (6) would flag one for
            // every restricted state, which is the oracle this closes.
            ResponseQuery q;
            q.limit = static_cast<int>(n);
            auto b = store.query_bounded(kTierInstr, c.filter, q, std::nullopt, 1u << 20);
            REQUIRE(b.has_value());
            CHECK(keys_of(b->rows) == c.expect);
            CHECK_FALSE(b->row_cap_hit);
        }
        {
            INFO("read: limit below the permitted count");
            ResponseQuery q;
            q.limit = static_cast<int>(n) - 1;
            auto b = store.query_bounded(kTierInstr, c.filter, q, std::nullopt, 1u << 20);
            REQUIRE(b.has_value());
            CHECK(b->rows.size() == n - 1);
            CHECK(b->row_cap_hit);
        }
        {
            INFO("read: byte cap over the permitted set");
            ResponseQuery q;
            q.limit = 100;
            auto b = store.query_bounded(kTierInstr, c.filter, q, std::nullopt, /*cap=*/1);
            REQUIRE(b.has_value());
            CHECK(b->rows.size() == 1); // the first row is always kept
            CHECK(b->byte_cap_hit);
            CHECK_FALSE(b->row_cap_hit);
        }
    }
}

TEST_CASE("ResponseStore tier: aggregate, distinct agents and total_count",
          "[pg][response_store][security][forensics]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    REQUIRE(store.is_open());
    seed_tier_matrix(store);

    for (const auto& c : tier_cases()) {
        INFO("filter state: " << c.name);

        {
            INFO("read: aggregate by agent");
            AggregationQuery aq;
            aq.group_by = "agent_id";
            auto res = store.aggregate(kTierInstr, c.filter, aq);
            REQUIRE(res.has_value());
            std::map<std::string, int64_t> got;
            for (const auto& r : *res)
                got[r.group_value] = r.count;
            std::map<std::string, int64_t> expect;
            for (const auto& k : c.expect)
                ++expect[agent_of(k)];
            CHECK(got == expect);
        }
        {
            INFO("read: aggregate by status");
            AggregationQuery aq;
            aq.group_by = "status";
            auto res = store.aggregate(kTierInstr, c.filter, aq);
            REQUIRE(res.has_value());
            REQUIRE(res->size() == 1);
            CHECK((*res)[0].group_value == "1");
            CHECK((*res)[0].count == static_cast<int64_t>(c.expect.size()));
        }
        {
            INFO("read: distinct_agent_ids");
            std::set<std::string> expect;
            for (const auto& k : c.expect)
                expect.insert(agent_of(k));
            const std::vector<std::string> want(expect.begin(), expect.end());
            auto a = store.distinct_agent_ids(kTierInstr, c.filter);
            REQUIRE(a.has_value());
            CHECK(*a == want);
            auto b = store.distinct_agent_ids_by_execution(kTierExec, c.filter);
            REQUIRE(b.has_value());
            CHECK(*b == want);
        }
        {
            INFO("read: total_count");
            CHECK(store.total_count(c.filter) == c.expect.size());
        }
    }

    {
        INFO("an agent whose only rows are Forensics is not enumerable without the tier");
        // agent-C has a single app_usage row: present-empty must not even reveal it exists.
        auto none = store.distinct_agent_ids(
            kTierInstr, ResponseTierFilter::exclude(tier_plugin_set(), authz::deny_all()));
        REQUIRE(none.has_value());
        CHECK(std::ranges::find(*none, std::string("agent-C")) == none->end());
        auto all = store.distinct_agent_ids(kTierInstr, kAllRows);
        REQUIRE(all.has_value());
        CHECK(std::ranges::find(*all, std::string("agent-C")) != all->end());
    }
}

TEST_CASE("ResponseStore tier: facet reads never surface a withheld row's output",
          "[pg][response_store][security][forensics][facets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    REQUIRE(store.is_open());
    seed_tier_matrix(store);

    std::map<std::string, int64_t> id_of;
    {
        auto all = store.query(kTierInstr, kAllRows);
        REQUIRE(all.has_value());
        for (const auto& r : *all)
            id_of[row_key(r)] = r.id;
    }
    const std::vector<FacetFilter> forensic_filter{{.col_idx = 0, .value = "forensic"}};

    for (const auto& c : tier_cases()) {
        INFO("filter state: " << c.name);
        const KeyList forensic = forensic_keys(c.expect);

        {
            INFO("read: facet_values");
            auto fv = store.facet_values(kTierInstr, c.filter, /*col_idx=*/0);
            REQUIRE(fv.has_value());
            std::map<std::string, int64_t> got;
            for (const auto& v : *fv)
                got[v.value] = v.line_count;
            std::map<std::string, int64_t> expect;
            for (const auto& k : c.expect)
                ++expect[field0_of(k)];
            CHECK(got == expect);
            // The distinct value itself is the leak: "forensic" must be absent, not zero-counted.
            if (forensic.empty())
                CHECK(got.count("forensic") == 0);
            // The control value is always present (the store is not simply empty).
            CHECK(got.count("ctl") == 1);
        }
        {
            INFO("read: facet_values with an agent scope");
            const std::optional<std::vector<std::string>> scope =
                std::vector<std::string>{"agent-A", "agent-B"};
            auto fv = store.facet_values(kTierInstr, c.filter, 0, scope);
            REQUIRE(fv.has_value());
            std::map<std::string, int64_t> got;
            for (const auto& v : *fv)
                got[v.value] = v.line_count;
            std::map<std::string, int64_t> expect;
            for (const auto& k : c.expect)
                if (agent_of(k) != "agent-C")
                    ++expect[field0_of(k)];
            CHECK(got == expect);
        }
        {
            INFO("read: facet_agent_ids");
            std::set<std::string> expect;
            for (const auto& k : forensic)
                expect.insert(agent_of(k));
            auto ids = store.facet_agent_ids(kTierInstr, c.filter, forensic_filter);
            REQUIRE(ids.has_value());
            CHECK(std::set<std::string>(ids->begin(), ids->end()) == expect);
            // Control filter: always answered.
            auto ctl = store.facet_agent_ids(kTierInstr, c.filter, {{.col_idx = 0, .value = "ctl"}});
            REQUIRE(ctl.has_value());
            CHECK(std::set<std::string>(ctl->begin(), ctl->end()) ==
                  std::set<std::string>{"agent-A", "agent-B"});
        }
        {
            INFO("read: facet_agent_count");
            std::set<std::string> expect;
            for (const auto& k : forensic)
                expect.insert(agent_of(k));
            auto n = store.facet_agent_count(kTierInstr, c.filter, forensic_filter);
            REQUIRE(n.has_value());
            CHECK(*n == static_cast<int64_t>(expect.size()));
            const std::optional<std::vector<std::string>> scope =
                std::vector<std::string>{"agent-A"};
            auto scoped = store.facet_agent_count(kTierInstr, c.filter, forensic_filter, scope);
            REQUIRE(scoped.has_value());
            CHECK(*scoped == (expect.count("agent-A") ? 1 : 0));
        }
        {
            INFO("read: facet_line_count");
            auto n = store.facet_line_count(kTierInstr, c.filter, forensic_filter);
            REQUIRE(n.has_value());
            CHECK(*n == static_cast<int64_t>(forensic.size()));
        }
        {
            INFO("read: facet_response_ids");
            std::set<int64_t> expect;
            for (const auto& k : forensic)
                expect.insert(id_of.at(k));
            auto ids = store.facet_response_ids(kTierInstr, c.filter, forensic_filter);
            REQUIRE(ids.has_value());
            CHECK(std::set<int64_t>(ids->begin(), ids->end()) == expect);
            // Paged: limit 1 still lands on a permitted id when one exists.
            auto first = store.facet_response_ids(kTierInstr, c.filter, forensic_filter, 1, 0);
            REQUIRE(first.has_value());
            CHECK(first->size() == (expect.empty() ? 0u : 1u));
        }
    }
}

TEST_CASE("ResponseStore tier: plugin names are bound, never interpolated",
          "[pg][response_store][security][forensics]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    REQUIRE(store.is_open());
    seed_tier_matrix(store);

    const auto hostile_set = *ForensicsPluginSet::from_names({"o'brien", "x\"; DROP TABLE y; --"});
    const auto f = ResponseTierFilter::exclude(hostile_set, authz::deny_all());
    // Nothing in the store matches those names, so everything is permitted; the point is that the
    // statement parsed and ran (nullopt would mean a SQL error / degrade).
    auto rows = store.query(kTierInstr, f);
    REQUIRE(rows.has_value());
    CHECK(rows->size() == 6);
    CHECK(store.total_count(f) == 6);
}

TEST_CASE("ResponseStore tier: a filter with no plugin set wired refuses every row on every read",
          "[pg][response_store][security][forensics]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResponseStore store(pool);
    REQUIRE(store.is_open());
    seed_tier_matrix(store);
    const auto f = ResponseTierFilter::refuse_unwired();
    const std::vector<FacetFilter> ctl{{.col_idx = 0, .value = "ctl"}};

    // Control: the same store is not simply empty.
    REQUIRE(store.total_count(kAllRows) == 6);

    auto rows = store.query(kTierInstr, f);
    REQUIRE(rows.has_value());
    CHECK(rows->empty());
    auto by_exec = store.query_by_execution(kTierExec, f);
    REQUIRE(by_exec.has_value());
    CHECK(by_exec->empty());
    ResponseQuery q;
    q.limit = 100;
    auto bounded = store.query_bounded(kTierInstr, f, q, std::nullopt, 1u << 20);
    REQUIRE(bounded.has_value());
    CHECK(bounded->rows.empty());
    CHECK_FALSE(bounded->row_cap_hit);
    AggregationQuery aq;
    aq.group_by = "agent_id";
    auto agg = store.aggregate(kTierInstr, f, aq);
    REQUIRE(agg.has_value());
    CHECK(agg->empty());
    auto agents = store.distinct_agent_ids(kTierInstr, f);
    REQUIRE(agents.has_value());
    CHECK(agents->empty());
    CHECK(store.total_count(f) == 0);
    auto fv = store.facet_values(kTierInstr, f, 0);
    REQUIRE(fv.has_value());
    CHECK(fv->empty());
    auto fa = store.facet_agent_ids(kTierInstr, f, ctl);
    REQUIRE(fa.has_value());
    CHECK(fa->empty());
    auto fc = store.facet_agent_count(kTierInstr, f, ctl);
    REQUIRE(fc.has_value());
    CHECK(*fc == 0);
    auto fr = store.facet_response_ids(kTierInstr, f, ctl);
    REQUIRE(fr.has_value());
    CHECK(fr->empty());
    auto all = store.query(kTierInstr, kAllRows);
    REQUIRE(all.has_value());
    std::vector<int64_t> ids;
    for (const auto& r : *all)
        ids.push_back(r.id);
    auto by_ids = store.query_by_ids(ids, f);
    REQUIRE(by_ids.has_value());
    CHECK(by_ids->empty());

    // The remaining three reads of the 14, each with an unrestricted control on the same data.
    auto gbi_all = store.get_by_instruction(kTierInstr, kAllRows);
    REQUIRE(gbi_all.has_value());
    CHECK(gbi_all->size() == 6);
    auto gbi = store.get_by_instruction(kTierInstr, f);
    REQUIRE(gbi.has_value());
    CHECK(gbi->empty());

    auto da_all = store.distinct_agent_ids_by_execution(kTierExec, kAllRows);
    REQUIRE(da_all.has_value());
    CHECK(da_all->size() == 3);
    auto da = store.distinct_agent_ids_by_execution(kTierExec, f);
    REQUIRE(da.has_value());
    CHECK(da->empty());

    auto lc_all = store.facet_line_count(kTierInstr, kAllRows, ctl);
    REQUIRE(lc_all.has_value());
    CHECK(*lc_all > 0);
    auto lc = store.facet_line_count(kTierInstr, f, ctl);
    REQUIRE(lc.has_value());
    CHECK(*lc == 0);
}

// ── Per-(instruction, agent) row cap (#561) ──────────────────────────────────

TEST_CASE("per_agent_cap_admits decision table", "[response_store][cap]") {
    // Below the cap everything is admitted, terminal or not.
    CHECK(per_agent_cap_admits(0, 4, false, false));
    CHECK(per_agent_cap_admits(3, 4, true, true));
    // At the cap a RUNNING frame is refused.
    CHECK_FALSE(per_agent_cap_admits(4, 4, false, false));
    // At the cap the first terminal frame is admitted; a second is refused.
    CHECK(per_agent_cap_admits(4, 4, true, false));
    CHECK_FALSE(per_agent_cap_admits(4, 4, true, true));
}

namespace {
StoredResponse cap_frame(const std::string& instruction, const std::string& agent, int status,
                         const std::string& execution_id = "") {
    StoredResponse r;
    r.instruction_id = instruction;
    r.agent_id = agent;
    r.status = status;
    r.execution_id = execution_id;
    r.output = "frame";
    return r;
}

// The pair's retained rows, oldest first (by id).
std::vector<StoredResponse> pair_rows(const ResponseStore& store, const std::string& instruction,
                                      const std::string& agent) {
    auto all = store.get_by_instruction(instruction, kAllRows);
    REQUIRE(all.has_value());
    std::vector<StoredResponse> rows;
    for (const auto& r : *all)
        if (r.agent_id == agent)
            rows.push_back(r);
    std::sort(rows.begin(), rows.end(),
              [](const StoredResponse& a, const StoredResponse& b) { return a.id < b.id; });
    return rows;
}

std::size_t cap_rows(const ResponseStore& store, const std::string& instruction,
                     const std::string& agent) {
    return pair_rows(store, instruction, agent).size();
}

double cap_dropped(yuzu::MetricsRegistry& metrics, const char* reason = "per_agent_cap") {
    return metrics.counter("yuzu_server_response_ingest_dropped_total", {{"reason", reason}})
        .value();
}

// Member order is load-bearing: the store borrows the pool and keeps a pointer to the metrics, so
// both outlive it.
struct CapFixture {
    PgPool pool;
    yuzu::MetricsRegistry metrics;
    ResponseStore store;
    CapFixture(const std::string& dsn, int cap)
        : pool{{.conninfo = dsn, .size = 4}}, store(pool, 0, nullptr, cap) {
        REQUIRE(store.is_open());
        store.set_metrics(&metrics);
    }
};
} // namespace

TEST_CASE("ResponseStore: rows per (instruction, agent) are capped and counted",
          "[pg][response_store][cap]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    CapFixture f(db.dsn(), 4);

    for (int i = 0; i < 5; ++i)
        f.store.store(cap_frame("cmd-cap", "agent-1", 0));

    CHECK(cap_rows(f.store, "cmd-cap", "agent-1") == 4);
    CHECK(cap_dropped(f.metrics) == 1.0);
    CHECK(cap_dropped(f.metrics, "query_error") == 0.0); // a cap refusal is never a query_error
}

TEST_CASE("ResponseStore: a capped pair's row before the gap ends with the row-cap marker",
          "[pg][response_store][cap]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    CapFixture f(db.dsn(), 4);
    // The marker text is the operator-visible contract (response-store.md): pin the literal.
    const std::string marker = "\n...[rows past per-agent cap dropped]";

    for (int i = 0; i < 5; ++i)
        f.store.store(cap_frame("cmd-mark", "agent-1", 0));
    f.store.store(cap_frame("cmd-mark", "agent-2", 0)); // a different pair, below its cap

    auto rows = pair_rows(f.store, "cmd-mark", "agent-1");
    REQUIRE(rows.size() == 4);
    for (std::size_t i = 0; i + 1 < rows.size(); ++i)
        CHECK(rows[i].output == "frame"); // only the newest retained row carries the marker
    CHECK(rows.back().output == "frame" + marker);
    CHECK(pair_rows(f.store, "cmd-mark", "agent-2").front().output == "frame");

    // A further refusal leaves exactly one marker (the UPDATE is idempotent).
    f.store.store(cap_frame("cmd-mark", "agent-1", 0));
    rows = pair_rows(f.store, "cmd-mark", "agent-1");
    REQUIRE(rows.size() == 4);
    CHECK(rows.back().output == "frame" + marker);
    CHECK(cap_dropped(f.metrics) == 2.0);
    CHECK(cap_dropped(f.metrics, "query_error") == 0.0);

    // "Newest" is by row timestamp (what the executions drawer orders by), not insertion order:
    // the marker lands on the ts=300 row even though two rows were inserted after it.
    for (const int64_t ts : {200, 300, 100, 150, 250}) {
        auto frame = cap_frame("cmd-mark", "agent-3", 0);
        frame.timestamp = ts;
        f.store.store(frame);
    }
    const auto agent3 = pair_rows(f.store, "cmd-mark", "agent-3");
    REQUIRE(agent3.size() == 4);
    for (const auto& r : agent3)
        CHECK(r.output == (r.timestamp == 300 ? "frame" + marker : std::string("frame")));

    // The overflow terminal row is NOT marked at insert: rows == cap is reachable with zero drops,
    // so the marker stays on the row before the gap. Interleaved, with cap 4: 4 RUNNING, 1 refused
    // (marks row 4), a terminal frame with output (admitted, lands newer and unmarked), 1 refused
    // (marks the terminal too, since frames were refused after it).
    for (int i = 0; i < 5; ++i)
        f.store.store(cap_frame("cmd-mark", "agent-4", 0));
    f.store.store(cap_frame("cmd-mark", "agent-4", 1));
    rows = pair_rows(f.store, "cmd-mark", "agent-4");
    REQUIRE(rows.size() == 5);
    CHECK(rows[3].output == "frame" + marker); // the row before the gap
    CHECK(rows[4].output == "frame");          // the admitted terminal row, not marked at insert

    f.store.store(cap_frame("cmd-mark", "agent-4", 0));
    rows = pair_rows(f.store, "cmd-mark", "agent-4");
    REQUIRE(rows.size() == 5);
    CHECK(rows[3].output == "frame" + marker);
    CHECK(rows[4].output == "frame" + marker);
}

TEST_CASE("ResponseStore: a marker that cannot be written drops the frame as a query_error",
          "[pg][response_store][cap]") {
    // Fail-closed branch of the marker UPDATE (the only UPDATE store() issues on `responses`): a trigger that
    // raises fails that statement alone, the INSERT path is untouched, so this discriminates the
    // marker failure from every other store() failure.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    CapFixture f(db.dsn(), 4);

    for (int i = 0; i < 4; ++i)
        f.store.store(cap_frame("cmd-mark-fail", "agent-1", 0));
    exec_sql(db.dsn(),
             "CREATE FUNCTION response_store.fail_marker_update() RETURNS trigger "
             "LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected'; END $$; "
             "CREATE TRIGGER fail_marker_update BEFORE UPDATE ON response_store.responses "
             "FOR EACH ROW EXECUTE FUNCTION response_store.fail_marker_update()");

    f.store.store(cap_frame("cmd-mark-fail", "agent-1", 0));

    CHECK(cap_rows(f.store, "cmd-mark-fail", "agent-1") == 4);
    CHECK(cap_dropped(f.metrics) == 0.0);
    CHECK(cap_dropped(f.metrics, "query_error") == 1.0);
}

TEST_CASE("ResponseStore: the first terminal frame beyond the cap lands, a second is refused",
          "[pg][response_store][cap]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    CapFixture f(db.dsn(), 4);

    for (int i = 0; i < 4; ++i)
        f.store.store(cap_frame("cmd-cap-term", "agent-1", 0));
    f.store.store(cap_frame("cmd-cap-term", "agent-1", 1));
    CHECK(cap_rows(f.store, "cmd-cap-term", "agent-1") == 5);
    CHECK(cap_dropped(f.metrics) == 0.0);

    f.store.store(cap_frame("cmd-cap-term", "agent-1", 1));
    CHECK(cap_rows(f.store, "cmd-cap-term", "agent-1") == 5);
    CHECK(cap_dropped(f.metrics) == 1.0);
}

TEST_CASE("ResponseStore: an out-of-range terminal status is capped like any terminal frame",
          "[pg][response_store][cap]") {
    // CommandResponse.Status is an open proto3 enum and the ingest callers cast it unchecked, so a
    // negative value is "terminal" (status != 0). The admit predicate and the terminal-exists probe
    // must agree on that, or every such frame past the cap is admitted forever.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    CapFixture f(db.dsn(), 4);

    for (int i = 0; i < 4; ++i)
        f.store.store(cap_frame("cmd-cap-neg", "agent-1", 0));
    for (int i = 0; i < 6; ++i)
        f.store.store(cap_frame("cmd-cap-neg", "agent-1", -1));

    CHECK(cap_rows(f.store, "cmd-cap-neg", "agent-1") == 5); // the cap + one overflow terminal
    CHECK(cap_dropped(f.metrics) == 5.0);
}

TEST_CASE("ResponseStore: a capped stream finalizes in place and replay cannot grow the pair",
          "[pg][response_store][cap]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    CapFixture f(db.dsn(), 4);

    for (int i = 0; i < 5; ++i)
        f.store.store(cap_frame("cmd-fin", "agent-1", 0, "exec-1"));
    CHECK(cap_rows(f.store, "cmd-fin", "agent-1") == 4);
    CHECK(cap_dropped(f.metrics) == 1.0);

    CHECK(f.store.finalize_terminal_status("cmd-fin", "agent-1", 1, "", "exec-1", 0) ==
          ResponseStore::FinalizeResult::Updated);
    auto rows = f.store.get_by_instruction("cmd-fin", kAllRows);
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 4);
    for (const auto& r : *rows)
        CHECK(r.status == 1);

    // A terminal frame with output now finds a terminal row: refused as a replay.
    f.store.store(cap_frame("cmd-fin", "agent-1", 1, "exec-1"));
    CHECK(cap_rows(f.store, "cmd-fin", "agent-1") == 4);
    CHECK(cap_dropped(f.metrics) == 2.0);
    // And a late RUNNING frame is refused too.
    f.store.store(cap_frame("cmd-fin", "agent-1", 0, "exec-1"));
    CHECK(cap_rows(f.store, "cmd-fin", "agent-1") == 4);
    CHECK(cap_dropped(f.metrics) == 3.0);
}

// The durable view of each outcome: only a lost frame (a failed write, or a cap-refused
// non-terminal frame) counts as dropped; a cap-refused terminal frame leaves its answer durable.
TEST_CASE("StoreOutcome: only a lost frame is not durable", "[response_store][store_outcome]") {
    CHECK(store_outcome_durable(StoreOutcome::Stored));
    CHECK(store_outcome_durable(StoreOutcome::CappedTerminal));
    CHECK_FALSE(store_outcome_durable(StoreOutcome::CappedRunning));
    CHECK_FALSE(store_outcome_durable(StoreOutcome::Failed));
}

// store() reports what it did with the frame: the ingest sites record a lost answer from it.
// Failed when the store is closed (see the bad-path test), a NUL is in an identity field or the
// transaction fails; CappedTerminal for a terminal frame the cap refused because the pair already
// holds its terminal row; CappedRunning for a non-terminal frame the cap refused (its output is
// lost).
TEST_CASE("ResponseStore: store reports the outcome of the frame",
          "[pg][response_store][cap]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    CapFixture f(db.dsn(), 4);

    CHECK(f.store.store(cap_frame("cmd-ret", "agent-1", 1, "exec-1")) == StoreOutcome::Stored);
    CHECK(cap_rows(f.store, "cmd-ret", "agent-1") == 1);

    auto nul = cap_frame("cmd-ret", "agent-2", 1);
    nul.agent_id = std::string("agent") + '\0' + "2";
    CHECK(f.store.store(nul) == StoreOutcome::Failed);
    auto nul_instruction = cap_frame("cmd-ret", "agent-3", 1);
    nul_instruction.instruction_id = std::string("cmd-ret") + '\0' + "x";
    CHECK(f.store.store(nul_instruction) == StoreOutcome::Failed);

    // Fill the pair with RUNNING rows: a further RUNNING frame is refused and its output is lost.
    for (int i = 0; i < 4; ++i)
        REQUIRE(f.store.store(cap_frame("cmd-ret-cap", "agent-1", 0, "exec-2")) ==
                StoreOutcome::Stored);
    CHECK(f.store.store(cap_frame("cmd-ret-cap", "agent-1", 0, "exec-2")) ==
          StoreOutcome::CappedRunning);
    CHECK(cap_rows(f.store, "cmd-ret-cap", "agent-1") == 4); // refused, not grown

    // Finalize the retained rows in place, then replay a terminal frame: the cap refuses it, but
    // the pair already holds a terminal row, so the answer is durable.
    REQUIRE(f.store.finalize_terminal_status("cmd-ret-cap", "agent-1", 1, "", "exec-2", 0) ==
            ResponseStore::FinalizeResult::Updated);
    CHECK(f.store.store(cap_frame("cmd-ret-cap", "agent-1", 1, "exec-2")) ==
          StoreOutcome::CappedTerminal);
    CHECK(cap_rows(f.store, "cmd-ret-cap", "agent-1") == 4);
    CHECK(cap_dropped(f.metrics) == 2.0);
}

TEST_CASE("ResponseStore: the row cap is per (instruction, agent) pair",
          "[pg][response_store][cap]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    CapFixture f(db.dsn(), 2);

    for (int i = 0; i < 2; ++i)
        f.store.store(cap_frame("cmd-cap", "agent-1", 0));
    const double before = cap_dropped(f.metrics);

    f.store.store(cap_frame("cmd-cap", "agent-2", 0));  // other agent, same instruction
    f.store.store(cap_frame("cmd-other", "agent-1", 0)); // same agent, other instruction

    CHECK(cap_rows(f.store, "cmd-cap", "agent-2") == 1);
    CHECK(cap_rows(f.store, "cmd-other", "agent-1") == 1);
    CHECK(cap_dropped(f.metrics) == before);

    // The filled pair itself is still refused (fails under a revert of the cap).
    f.store.store(cap_frame("cmd-cap", "agent-1", 0));
    CHECK(cap_rows(f.store, "cmd-cap", "agent-1") == 2);
    CHECK(cap_dropped(f.metrics) == before + 1.0);
}

TEST_CASE("ResponseStore: migration v4 creates the per-pair index", "[pg][response_store][cap]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    CHECK(query_scalar(db.dsn(),
                       "SELECT count(*) FROM pg_indexes WHERE schemaname='response_store' AND "
                       "indexname='idx_resp_instr_agent_status'") == "1");

    // The ordered key is what serves the terminal probe's `status` range, so a same-named index on
    // other columns, in another order, partial or not valid must fail here. Column names (not
    // attnums) so a future column reorder in CREATE TABLE cannot false-fail it.
    CHECK(query_scalar(db.dsn(),
                       "SELECT string_agg(a.attname::text, ',' ORDER BY k.ord) "
                       "FROM pg_class c "
                       "JOIN pg_index i ON i.indexrelid = c.oid "
                       "CROSS JOIN LATERAL unnest(i.indkey) WITH ORDINALITY AS k(attnum, ord) "
                       "JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum "
                       "WHERE c.relname = 'idx_resp_instr_agent_status' "
                       "AND c.relnamespace = 'response_store'::regnamespace "
                       "AND i.indrelid = 'response_store.responses'::regclass "
                       "AND i.indisvalid AND i.indpred IS NULL") ==
          "instruction_id,agent_id,status");
}

TEST_CASE("ResponseStore keeps terminal evidence scoped to one response attempt",
          "[pg][response_store][response_provenance]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    yuzu::MetricsRegistry metrics;
    ResponseStore store{pool};
    const std::string attempt = "12345678-1234-4123-8123-123456789000";
    const std::string retry = "12345678-1234-4123-8123-123456789001";
    using FR = ResponseStore::FinalizeResult;
    using yuzu::server::StoreOutcome;
    StoredResponse frame;
    frame.instruction_id = "cmd";
    frame.execution_id = "exec";
    frame.agent_id = "device";
    frame.output = "value";

    SECTION("overlapping attempts and a legacy row retain independent evidence") {
        REQUIRE(store.store(frame) == StoreOutcome::Stored);
        frame.response_attempt_id = retry;
        frame.response_frame_position = 1;
        REQUIRE(store.store(frame) == StoreOutcome::Stored);
        frame.response_attempt_id = attempt;
        REQUIRE(store.store(frame) == StoreOutcome::Stored);
        frame.response_frame_position = 2;
        REQUIRE(store.store(frame) == StoreOutcome::Stored);
        for (int i = 0; i < 2; ++i)
            REQUIRE(store.finalize_terminal_status("cmd", "device", 1, "", "exec", 1,
                                                   attempt, 2, 1) == FR::Updated);
        auto rows = store.query_by_execution("exec", kAllRows);
        REQUIRE(rows);
        REQUIRE(rows->size() == 4);
        std::set<uint64_t> positions;
        for (const auto& row : *rows) {
            if (row.response_attempt_id == attempt) {
                CHECK(row.status == 1);
                CHECK(row.response_frame_count == 2);
                CHECK(row.response_completeness == 1);
                positions.insert(row.response_frame_position);
            } else {
                CHECK(row.status == 0);
                CHECK_FALSE(row.response_frame_count);
            }
        }
        CHECK(positions == std::set<uint64_t>{1, 2});
        REQUIRE(store.finalize_terminal_status("cmd", "device", 1, "", "exec", 1,
                                               attempt, 2, 2) == FR::Updated);
        REQUIRE(store.finalize_terminal_status("cmd", "device", 1, "", "exec", 1,
                                               attempt, 2, 1) == FR::Updated);
        REQUIRE(store.finalize_terminal_status("cmd", "device", 1, "", "exec", 1) == FR::Updated);
        rows = store.query_by_execution("exec", kAllRows);
        REQUIRE(rows);
        for (const auto& row : *rows) {
            if (row.response_attempt_id == attempt)
                CHECK(row.response_completeness == 2);
            else if (row.response_attempt_id == retry)
                CHECK(row.status == 0);
            else
                CHECK(row.status == 1);
        }
    }
    SECTION("zero-output terminal and its replay occupy one ordinary terminal row") {
        REQUIRE(store.finalize_terminal_status("cmd", "device", 1, "", "exec", 1, attempt,
                                               0, 1) == FR::NoRow);
        frame.response_attempt_id = attempt;
        frame.status = 1;
        frame.plugin_result_status = 1;
        frame.output.clear();
        frame.response_frame_count = 0;
        frame.response_completeness = 1;
        REQUIRE(store.store(frame) == StoreOutcome::Stored);
        REQUIRE(store.store(frame) == StoreOutcome::Stored);
        REQUIRE(store.finalize_terminal_status("cmd", "device", 1, "", "exec", 1, attempt,
                                               0, 1) == FR::Updated);
        auto rows = store.query_by_execution("exec", kAllRows);
        REQUIRE(rows);
        REQUIRE(rows->size() == 1);
        CHECK(rows->front().response_frame_count == 0);
        CHECK(rows->front().response_frame_position == 0);
        CHECK(rows->front().response_completeness == 1);
        REQUIRE(store.finalize_terminal_status("cmd", "device", 1, "", "exec", 1, attempt,
                                               2, 1) == FR::Updated);
        rows = store.query_by_execution("exec", kAllRows);
        REQUIRE(rows);
        REQUIRE(rows->size() == 1);
        CHECK(rows->front().response_completeness == 0);
    }
    SECTION("sanitizing a stamped frame keeps its visible row and prevents a Full claim") {
        frame.response_attempt_id = attempt;
        frame.response_frame_position = 1;
        frame.output = std::string("a\0b", 3);
        REQUIRE(store.store(frame) == StoreOutcome::Stored);
        REQUIRE(store.finalize_terminal_status("cmd", "device", 1, "", "exec", 1,
                                               attempt, 1, 1) == FR::Updated);
        const auto rows = store.query_by_execution("exec", kAllRows);
        REQUIRE(rows);
        REQUIRE(rows->size() == 1);
        CHECK(rows->front().output != frame.output);
        CHECK(rows->front().response_frame_repaired);
        CHECK(rows->front().response_completeness == 2);
    }
    SECTION("upgrading v6 preserves a conservative repair flag for existing partial frames") {
        frame.response_attempt_id = attempt;
        frame.response_frame_position = 1;
        REQUIRE(store.store(frame) == StoreOutcome::Stored);
        REQUIRE(store.finalize_terminal_status("cmd", "device", 1, "", "exec", 1,
                                               attempt, 1, 2) == FR::Updated);
        exec_sql(db.dsn(), "ALTER TABLE response_store.responses DROP COLUMN response_frame_repaired;"
                           "UPDATE public.schema_meta SET version=6 WHERE store='response_store'");
        ResponseStore upgraded{pool};
        REQUIRE(upgraded.is_open());
        const auto rows = upgraded.query_by_execution("exec", kAllRows);
        REQUIRE(rows);
        REQUIRE(rows->size() == 1);
        CHECK(rows->front().response_frame_repaired);
        CHECK(rows->front().output == frame.output);
    }
    SECTION("an agent repair and a server-side byte cap remain attached to their own frames") {
        frame.response_attempt_id = attempt;
        frame.response_frame_position = 1;
        frame.response_frame_repaired = true;
        REQUIRE(store.store(frame) == StoreOutcome::Stored);
        frame.response_frame_repaired = false;
        frame.response_frame_position = 2;
        frame.output.assign(2ull * 1024 * 1024 + 1, 'x');
        REQUIRE(store.store(frame) == StoreOutcome::Stored);
        frame.response_frame_position = 3;
        frame.output = "untouched";
        REQUIRE(store.store(frame) == StoreOutcome::Stored);
        for (int i = 0; i < 2; ++i)
            REQUIRE(store.finalize_terminal_status("cmd", "device", 1, "", "exec", 1,
                                                   attempt, 3, 1) == FR::Updated);
        const auto rows = store.query_by_execution("exec", kAllRows);
        REQUIRE(rows);
        REQUIRE(rows->size() == 3);
        for (const auto& row : *rows) {
            CHECK(row.response_frame_repaired == (row.response_frame_position != 3));
            CHECK(row.response_completeness == (row.response_frame_position == 3 ? 1 : 2));
        }
    }
    SECTION("malformed UUIDs, zero data positions, and unrepresentable wire counters fail closed") {
        frame.response_attempt_id = std::string(256, 'a');
        frame.response_frame_position = 1;
        CHECK(store.store(frame) == StoreOutcome::Failed);
        frame.response_attempt_id = attempt;
        frame.response_frame_position = 0;
        CHECK(store.store(frame) == StoreOutcome::Failed);
        frame.response_frame_position = std::numeric_limits<uint64_t>::max();
        CHECK(store.store(frame) == StoreOutcome::Failed);
        frame.response_frame_position = 1;
        frame.response_completeness = 1;
        CHECK(store.store(frame) == StoreOutcome::Failed);
        store.set_metrics(&metrics);
        CHECK(store.finalize_terminal_status(std::string("cmd\0x", 5), "device", 1, "", "exec", 1,
                                             attempt, 1, 1) == FR::Error);
        CHECK(store.finalize_terminal_status("cmd", "device", 1, "", "exec", 1, "", 0, 1) == FR::Error);
        CHECK(store.finalize_terminal_status("cmd", "device", 1, "", "exec", 1, attempt,
                                             0, 42) == FR::Error);
        CHECK(cap_dropped(metrics, "malformed_identity_field") == 3.0);
    }
}

// Response ingest under pool contention (2026-12-12 load test: 641 of 1,000 answers stored at
// --postgres-pool-size=16, the rest lost to `acquire timed out`). store() and
// finalize_terminal_status() now try again for a connection, up to three acquires, when the
// transaction never began: here the only connection is held for longer than one acquire bound
// (500 ms) but shorter than three, and both writes must land, with the retry counted and no drop.
TEST_CASE("ResponseStore: an ingest write that times out acquiring retries and lands",
          "[pg][response_store][ingest_retry]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 1}};
    yuzu::MetricsRegistry metrics;
    ResponseStore store(pool, /*retention_days=*/0);
    REQUIRE(store.is_open());
    store.set_metrics(&metrics);

    const auto hold_then_release = [&pool](std::chrono::milliseconds hold) {
        auto lease = pool.try_acquire_for(std::chrono::milliseconds{2000});
        REQUIRE(lease);
        return std::thread([l = std::move(lease), hold]() mutable {
            std::this_thread::sleep_for(hold);
            l = {};
        });
    };

    StoredResponse running;
    running.instruction_id = "cmd-retry";
    running.agent_id = "agent-r";
    running.status = 0; // RUNNING
    running.output = "row|1";
    {
        auto holder = hold_then_release(std::chrono::milliseconds{800});
        CHECK(store.store(running) == StoreOutcome::Stored);
        holder.join();
    }
    {
        auto holder = hold_then_release(std::chrono::milliseconds{800});
        CHECK(store.finalize_terminal_status("cmd-retry", "agent-r", /*terminal_status=*/1, "", "",
                                             0) == ResponseStore::FinalizeResult::Updated);
        holder.join();
    }
    CHECK(metrics.counter("yuzu_server_response_ingest_acquire_retry_total").value() >= 2);
    CHECK(metrics.counter("yuzu_server_response_ingest_dropped_total",
                          {{"reason", "pool_acquire_timeout"}})
              .value() == 0);
    auto rows = store.get_by_instruction("cmd-retry", kAllRows);
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1);
    CHECK((*rows)[0].status == 1);
}

// The retry is bounded: a connection held past every attempt drops the frame, counted.
TEST_CASE("ResponseStore: an ingest write whose every acquire times out is counted dropped",
          "[pg][response_store][ingest_retry]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 1}};
    yuzu::MetricsRegistry metrics;
    ResponseStore store(pool, /*retention_days=*/0);
    REQUIRE(store.is_open());
    store.set_metrics(&metrics);
    auto lease = pool.try_acquire_for(std::chrono::milliseconds{2000});
    REQUIRE(lease);
    StoredResponse resp;
    resp.instruction_id = "cmd-starved";
    resp.agent_id = "agent-s";
    resp.status = 1;
    CHECK(store.store(resp) == StoreOutcome::Failed);
    CHECK(metrics.counter("yuzu_server_response_ingest_acquire_retry_total").value() == 2);
    CHECK(metrics.counter("yuzu_server_response_ingest_dropped_total",
                          {{"reason", "pool_acquire_timeout"}})
              .value() == 1);
}

// The connection-retry yield (response_ingest_gate.hpp): before each retry the store calls the
// wired hook, which gives the caller's ingest permit back; a hook that cannot regain it abandons
// the write, counted ingest_gate_timeout (not pool_acquire_timeout), with nothing written.
TEST_CASE("ResponseStore: the ingest retry yield runs before each retry and can abandon it",
          "[pg][response_store][ingest_retry]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 1}};
    yuzu::MetricsRegistry metrics;
    ResponseStore store(pool, /*retention_days=*/0);
    REQUIRE(store.is_open());
    store.set_metrics(&metrics);
    int yields = 0;
    bool regain = true;
    store.set_ingest_retry_yield([&] {
        ++yields;
        return regain;
    });
    {
        auto lease = pool.try_acquire_for(std::chrono::milliseconds{2000});
        REQUIRE(lease);
        StoredResponse resp;
        resp.instruction_id = "cmd-yield";
        resp.agent_id = "agent-y";
        resp.status = 1;
        CHECK(store.store(resp) == StoreOutcome::Failed); // every acquire times out
        CHECK(yields == 2);                                // once before each of the 2 retries
        regain = false;
        yields = 0;
        CHECK(store.store(resp) == StoreOutcome::Failed);
        CHECK(yields == 1); // abandoned at the first retry
        CHECK(store.finalize_terminal_status("cmd-yield", "agent-y", 1, "", "", 0) ==
              ResponseStore::FinalizeResult::Error);
    }
    CHECK(metrics.counter("yuzu_server_response_ingest_dropped_total",
                          {{"reason", "pool_acquire_timeout"}})
              .value() == 1);
    CHECK(metrics.counter("yuzu_server_response_ingest_dropped_total",
                          {{"reason", "ingest_gate_timeout"}})
              .value() == 2);
    auto rows = store.get_by_instruction("cmd-yield", kAllRows);
    REQUIRE(rows.has_value());
    CHECK(rows->empty());
}
