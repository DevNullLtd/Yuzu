// ProtectionStore tests (AM-12): the born-on-Postgres store of the `protection` daily-sync source
// (ADR-0016) — migration at construction, the replace of only the sections a report read in full,
// and the one-statement hash-only touch. Timestamps are the database clock, so a test back-dates
// a stored value with a direct UPDATE and never waits.

#include <catch2/catch_test_macros.hpp>

#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "protection_store.hpp"

#include "../test_helpers.hpp"

#include <yuzu/metrics.hpp>

#include <libpq-fe.h>

#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

using yuzu::server::ProtectionReport;
using yuzu::server::ProtectionStore;
using yuzu::server::ProtectionTouch;
using yuzu::server::pg::PgPool;
namespace pg = yuzu::server::pg;

namespace {

// One migrated clone and one pool for the whole file, TRUNCATE-reset between tests. The
// migration-at-construction case needs a database nobody has migrated, so it keeps its own.
yuzu::test::PgTestTemplate prot_tpl{"protstore", [](const std::string& dsn) {
                                        PgPool pool{{.conninfo = dsn, .size = 1}};
                                        ProtectionStore store{pool};
                                        if (!store.is_open())
                                            throw std::runtime_error(
                                                "protstore template: store failed to migrate");
                                    }};

struct ProtShared {
    yuzu::test::PostgresTestDb db{prot_tpl};
    std::optional<PgPool> pool;
    ProtShared() {
        REQUIRE(db.available());
        pool.emplace(PgPool::Options{.conninfo = db.dsn(), .size = 4});
        REQUIRE(pool->valid());
        db.keep_until_run_end([this]() noexcept { pool.reset(); });
    }
};
ProtShared& prot_shared() {
    static ProtShared s;
    return s;
}

// First column of the first row as text; empty when there is no row. Empty is also what a NULL
// reads as, so a test that must tell them apart asks `IS NULL` in the statement.
std::string scalar(PgPool& pool, const char* sql, std::vector<std::string> params = {}) {
    auto lease = pool.acquire();
    REQUIRE(lease);
    auto res = pg::exec_params(lease.get(), sql, params);
    REQUIRE(res.status() == PGRES_TUPLES_OK);
    return PQntuples(res.get()) == 0 ? std::string{} : std::string{PQgetvalue(res.get(), 0, 0)};
}

void exec(PgPool& pool, const char* sql, std::vector<std::string> params = {}) {
    auto lease = pool.acquire();
    REQUIRE(lease);
    REQUIRE(pg::exec_params(lease.get(), sql, params).status() == PGRES_COMMAND_OK);
}

void prot_reset() {
    exec(*prot_shared().pool, "TRUNCATE protection_store.agent_state CASCADE");
}

#define PROT_SHARED(store, pool)                                                                   \
    if (yuzu::test::pg_admin_dsn_env() == nullptr) {                                               \
        SKIP("YUZU_TEST_POSTGRES_DSN not set - Postgres test skipped");                            \
    }                                                                                               \
    prot_reset();                                                                                  \
    [[maybe_unused]] PgPool& pool = *prot_shared().pool;                                           \
    ProtectionStore store{pool};                                                                   \
    REQUIRE(store.is_open())

// A report with every section at level `ok` and one or two rows each.
ProtectionReport full_report() {
    ProtectionReport r;
    for (auto& s : r.sections)
        s.level = "ok";
    r.av_products = {{"Acme Guard", "active"}, {"Zed AV", "snoozed"}};
    r.av_status = yuzu::server::ProtectionAvStatus{"enabled", "2026-12-01"};
    r.volumes = {{"C:", "encrypted", "xts_aes_256"}, {"D:", "not_encrypted", ""}};
    r.services = {{"Spooler", "stopped"}, {"sshd", "running"}};
    return r;
}

std::string count(PgPool& pool, const char* table, const std::string& agent) {
    return scalar(pool,
                  (std::string("SELECT count(*) FROM protection_store.") + table +
                   " WHERE agent_id = $1")
                      .c_str(),
                  {agent});
}

std::string confirmed_recently(PgPool& pool, const std::string& agent,
                               const std::string& section) {
    return scalar(pool,
                  "SELECT confirmed_at > now() - interval '1 day' FROM "
                  "protection_store.section_status WHERE agent_id = $1 AND section = $2",
                  {agent, section});
}

void back_date(PgPool& pool) {
    exec(pool, "UPDATE protection_store.section_status "
               "SET confirmed_at = now() - interval '2 days' WHERE confirmed_at IS NOT NULL");
    exec(pool, "UPDATE protection_store.agent_state SET last_seen = now() - interval '2 days', "
               "updated_at = now() - interval '2 days'");
}

} // namespace

TEST_CASE("ProtectionStore: opens and migrates on a fresh database", "[protection_store][pg]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    REQUIRE(pool.valid());
    ProtectionStore store{pool};
    CHECK(store.is_open());
}

TEST_CASE("ProtectionStore: replace_report stores every column of every table",
          "[protection_store][pg]") {
    PROT_SHARED(store, pool);
    REQUIRE(store.replace_report("a1", "hash-1", full_report()));

    CHECK(scalar(pool, "SELECT content_hash FROM protection_store.agent_state "
                       "WHERE agent_id = 'a1'") == "hash-1");
    CHECK(scalar(pool, "SELECT first_seen = last_seen AND last_seen = updated_at FROM "
                       "protection_store.agent_state WHERE agent_id = 'a1'") == "t");
    CHECK(count(pool, "section_status", "a1") == "4");
    for (const char* s : {"av_product", "av_status", "encryption", "service"}) {
        CHECK(scalar(pool, "SELECT level || '/' || reason FROM protection_store.section_status "
                           "WHERE agent_id = 'a1' AND section = $1",
                     {s}) == "ok/");
        CHECK(confirmed_recently(pool, "a1", s) == "t");
    }
    CHECK(scalar(pool, "SELECT string_agg(name || '=' || state, ',' ORDER BY name) FROM "
                       "protection_store.av_product WHERE agent_id = 'a1'") ==
          "Acme Guard=active,Zed AV=snoozed");
    CHECK(scalar(pool, "SELECT realtime || '/' || definitions_date::text FROM "
                       "protection_store.av_status WHERE agent_id = 'a1'") == "enabled/2026-12-01");
    CHECK(scalar(pool, "SELECT string_agg(volume || '=' || state || '=' || method, ',' "
                       "ORDER BY volume) FROM protection_store.encryption_volume "
                       "WHERE agent_id = 'a1'") == "C:=encrypted=xts_aes_256,D:=not_encrypted=");
    CHECK(scalar(pool, "SELECT string_agg(name || '=' || state, ',' ORDER BY name COLLATE \"C\") "
                       "FROM protection_store.watched_service WHERE agent_id = 'a1'") ==
          "Spooler=stopped,sshd=running");
}

TEST_CASE("ProtectionStore: an unreported definitions date is NULL, not a default",
          "[protection_store][pg]") {
    PROT_SHARED(store, pool);
    auto r = full_report();
    r.av_status = yuzu::server::ProtectionAvStatus{"unknown", ""};
    REQUIRE(store.replace_report("a1", "h", r));
    CHECK(scalar(pool, "SELECT definitions_date IS NULL FROM protection_store.av_status "
                       "WHERE agent_id = 'a1'") == "t");
}

TEST_CASE("ProtectionStore: an ok section with no rows clears what was stored",
          "[protection_store][pg]") {
    PROT_SHARED(store, pool);
    REQUIRE(store.replace_report("a1", "h1", full_report()));
    auto r = full_report();
    r.av_products.clear();
    r.av_status.reset();
    r.volumes.clear();
    r.services.clear();
    REQUIRE(store.replace_report("a1", "h2", r));
    CHECK(count(pool, "watched_service", "a1") == "0");
    CHECK(count(pool, "av_product", "a1") == "0");
    CHECK(count(pool, "av_status", "a1") == "0");
    CHECK(count(pool, "encryption_volume", "a1") == "0");
    CHECK(confirmed_recently(pool, "a1", "encryption") == "t");
}

TEST_CASE("ProtectionStore: a section that was not read keeps its rows and its confirmation",
          "[protection_store][pg]") {
    PROT_SHARED(store, pool);
    REQUIRE(store.replace_report("a1", "h1", full_report()));
    back_date(pool);

    ProtectionReport r;
    r.sections[0] = {"ok", ""};
    r.av_products = {{"Only", "inactive"}};
    r.sections[1] = {"unavailable", "agent:no_status_row"};
    r.sections[2] = {"permission_denied", "plugin:denied"};
    r.sections[3] = {"constrained", "agent:truncated"};
    REQUIRE(store.replace_report("a1", "h2", r));
    CHECK(count(pool, "watched_service", "a1") == "2");
    CHECK(confirmed_recently(pool, "a1", "service") == "f");

    // The ok section is replaced and re-confirmed.
    CHECK(scalar(pool, "SELECT string_agg(name, ',') FROM protection_store.av_product "
                       "WHERE agent_id = 'a1'") == "Only");
    CHECK(confirmed_recently(pool, "a1", "av_product") == "t");
    // The others keep their rows and their old confirmation; level and reason move.
    CHECK(count(pool, "av_status", "a1") == "1");
    CHECK(count(pool, "encryption_volume", "a1") == "2");
    CHECK(confirmed_recently(pool, "a1", "av_status") == "f");
    CHECK(confirmed_recently(pool, "a1", "encryption") == "f");
    CHECK(scalar(pool, "SELECT level || '/' || reason FROM protection_store.section_status "
                       "WHERE agent_id = 'a1' AND section = 'av_status'") ==
          "unavailable/agent:no_status_row");
    CHECK(scalar(pool, "SELECT level || '/' || reason FROM protection_store.section_status "
                       "WHERE agent_id = 'a1' AND section = 'encryption'") ==
          "permission_denied/plugin:denied");
    CHECK(scalar(pool, "SELECT content_hash FROM protection_store.agent_state "
                       "WHERE agent_id = 'a1'") == "h2");
}

TEST_CASE("ProtectionStore: a section never read in full has no confirmation",
          "[protection_store][pg]") {
    PROT_SHARED(store, pool);
    ProtectionReport r;
    r.sections[0] = {"unsupported", "plugin:unsupported"};
    r.sections[1] = {"unsupported", "plugin:unsupported"};
    r.sections[2] = {"unsupported", "plugin:unsupported"};
    r.sections[3] = {"disabled", "switched_off"};
    REQUIRE(store.replace_report("a1", "h1", r));
    CHECK(scalar(pool, "SELECT count(*) FROM protection_store.section_status WHERE "
                       "agent_id = 'a1' AND confirmed_at IS NULL") == "4");
}

TEST_CASE("ProtectionStore: first_seen stays and last_seen moves on a second report",
          "[protection_store][pg]") {
    PROT_SHARED(store, pool);
    REQUIRE(store.replace_report("a1", "h1", full_report()));
    exec(pool, "UPDATE protection_store.agent_state SET first_seen = now() - interval '5 days', "
               "last_seen = now() - interval '5 days'");
    REQUIRE(store.replace_report("a1", "h2", full_report()));
    CHECK(scalar(pool, "SELECT first_seen < now() - interval '4 days' AND "
                       "last_seen > now() - interval '1 day' FROM protection_store.agent_state") ==
          "t");
}

TEST_CASE("ProtectionStore: touch_if_current moves last_seen and only the ok sections",
          "[protection_store][pg]") {
    PROT_SHARED(store, pool);
    REQUIRE(store.replace_report("a1", "h1", full_report()));
    ProtectionReport r = full_report();
    r.sections[2] = {"constrained", "plugin:partial"};
    r.volumes.clear();
    REQUIRE(store.replace_report("a1", "h2", r));
    back_date(pool);

    CHECK(store.touch_if_current("a1", "h2") == ProtectionTouch::touched);
    CHECK(scalar(pool, "SELECT last_seen > now() - interval '1 day' AND "
                       "first_seen = (SELECT first_seen FROM protection_store.agent_state) "
                       "FROM protection_store.agent_state") == "t");
    CHECK(confirmed_recently(pool, "a1", "av_product") == "t");
    CHECK(confirmed_recently(pool, "a1", "av_status") == "t");
    // The constrained section was back-dated and a touch must not vouch for it.
    CHECK(confirmed_recently(pool, "a1", "encryption") == "f");
}

TEST_CASE("ProtectionStore: a section that turns unavailable after a touch keeps the touch's "
          "confirmation",
          "[protection_store][pg]") {
    PROT_SHARED(store, pool);
    REQUIRE(store.replace_report("a1", "h1", full_report()));
    back_date(pool);
    REQUIRE(store.touch_if_current("a1", "h1") == ProtectionTouch::touched);

    ProtectionReport r = full_report();
    r.sections[2] = {"unavailable", "agent:rc=1"};
    r.volumes.clear();
    REQUIRE(store.replace_report("a1", "h2", r));
    CHECK(count(pool, "encryption_volume", "a1") == "2");
    CHECK(confirmed_recently(pool, "a1", "encryption") == "t");
}

TEST_CASE("ProtectionStore: touch_if_current changes nothing for another hash or an unknown agent",
          "[protection_store][pg]") {
    PROT_SHARED(store, pool);
    REQUIRE(store.replace_report("a1", "h1", full_report()));
    back_date(pool);

    CHECK(store.touch_if_current("a1", "other") == ProtectionTouch::no_match);
    CHECK(store.touch_if_current("nobody", "h1") == ProtectionTouch::no_match);
    CHECK(scalar(pool, "SELECT last_seen < now() - interval '1 day' FROM "
                       "protection_store.agent_state") == "t");
    CHECK(confirmed_recently(pool, "a1", "av_product") == "f");
    CHECK(count(pool, "agent_state", "nobody") == "0");
}

TEST_CASE("ProtectionStore: a touch for the replaced report's hash vouches for nothing of the new one",
          "[protection_store][pg]") {
    PROT_SHARED(store, pool);
    REQUIRE(store.replace_report("a1", "h1", full_report()));
    ProtectionReport r = full_report();
    r.volumes.clear();
    REQUIRE(store.replace_report("a1", "h2", r));
    back_date(pool);

    CHECK(store.touch_if_current("a1", "h1") == ProtectionTouch::no_match);
    CHECK(scalar(pool, "SELECT last_seen < now() - interval '1 day' FROM "
                       "protection_store.agent_state") == "t");
    CHECK(confirmed_recently(pool, "a1", "av_product") == "f");
    CHECK(confirmed_recently(pool, "a1", "encryption") == "f");
    CHECK(store.touch_if_current("a1", "h2") == ProtectionTouch::touched);
    CHECK(confirmed_recently(pool, "a1", "av_product") == "t");
}

TEST_CASE("ProtectionStore: an empty agent id is refused", "[protection_store][pg]") {
    PROT_SHARED(store, pool);
    CHECK_FALSE(store.replace_report("", "h", full_report()));
    CHECK(store.touch_if_current("", "h") == ProtectionTouch::degraded);
}

TEST_CASE("ProtectionStore: snapshot round-trips every column", "[protection_store][pg]") {
    PROT_SHARED(store, pool);
    ProtectionReport r = full_report();
    r.sections[2] = {"constrained", "plugin:partial"};
    REQUIRE(store.replace_report("a1", "hash-1", full_report()));
    REQUIRE(store.replace_report("a1", "hash-2", r));
    exec(pool, "UPDATE protection_store.agent_state SET first_seen = to_timestamp(1700000000), "
               "last_seen = to_timestamp(1700000500)");
    exec(pool, "UPDATE protection_store.section_status SET confirmed_at = to_timestamp(1700000900) "
               "WHERE section = 'av_status'");

    auto snap = store.snapshot("a1");
    REQUIRE(snap.has_value());
    CHECK(snap->content_hash == "hash-2");
    CHECK(snap->first_seen_ms == 1700000000000);
    CHECK(snap->last_seen_ms == 1700000500000);
    CHECK(snap->confirmed_at_ms[1] == 1700000900000);
    CHECK(snap->confirmed_at_ms[0].has_value());
    CHECK(snap->report.sections[0].level == "ok");
    CHECK(snap->report.sections[0].reason.empty());
    CHECK(snap->report.sections[2].level == "constrained");
    CHECK(snap->report.sections[2].reason == "plugin:partial");
    REQUIRE(snap->report.av_products.size() == 2);
    CHECK(snap->report.av_products[0].name == "Acme Guard");
    CHECK(snap->report.av_products[0].state == "active");
    CHECK(snap->report.av_products[1].name == "Zed AV");
    CHECK(snap->report.av_products[1].state == "snoozed");
    REQUIRE(snap->report.av_status.has_value());
    CHECK(snap->report.av_status->realtime == "enabled");
    CHECK(snap->report.av_status->definitions_date == "2026-12-01");
    // The constrained section's rows from the earlier ok report are still stored.
    REQUIRE(snap->report.volumes.size() == 2);
    CHECK(snap->report.volumes[0].volume == "C:");
    CHECK(snap->report.volumes[0].state == "encrypted");
    CHECK(snap->report.volumes[0].method == "xts_aes_256");
    CHECK(snap->report.volumes[1].volume == "D:");
    CHECK(snap->report.volumes[1].method.empty());
    REQUIRE(snap->report.services.size() == 2);
    CHECK(snap->confirmed_at_ms[3].has_value());
}

TEST_CASE("ProtectionStore: snapshot of a section never read has no confirmation",
          "[protection_store][pg]") {
    PROT_SHARED(store, pool);
    ProtectionReport r;
    for (auto& s : r.sections)
        s = {"unavailable", "agent:no_status_row"};
    REQUIRE(store.replace_report("a1", "h", r));
    auto snap = store.snapshot("a1");
    REQUIRE(snap.has_value());
    for (const auto& c : snap->confirmed_at_ms)
        CHECK_FALSE(c.has_value());
    CHECK_FALSE(snap->report.av_status.has_value());
    CHECK(snap->report.volumes.empty());
}

TEST_CASE("ProtectionStore: snapshot of an unknown agent is not-found, a closed store is degraded",
          "[protection_store][pg]") {
    PROT_SHARED(store, pool);
    auto none = store.snapshot("nobody");
    REQUIRE_FALSE(none.has_value());
    CHECK(none.error() == yuzu::server::ProtectionReadError::kNotFound);

    // A pool whose connections cannot be made leaves the store closed: a typed outage.
    PgPool dead{{.conninfo = "host=/nonexistent port=1 dbname=none connect_timeout=1", .size = 1}};
    ProtectionStore closed{dead};
    REQUIRE_FALSE(closed.is_open());
    auto deg = closed.snapshot("a1");
    REQUIRE_FALSE(deg.has_value());
    CHECK(deg.error() == yuzu::server::ProtectionReadError::kDegraded);
    CHECK_FALSE(closed.replace_report("a1", "h", full_report()));
    CHECK(closed.touch_if_current("a1", "h") == ProtectionTouch::degraded);
    CHECK_FALSE(closed.delete_agent("a1"));
    CHECK_FALSE(closed.count_stale_agents(0).has_value());
}

TEST_CASE("ProtectionStore: a degraded read counts on the read-degrade metric",
          "[protection_store][pg]") {
    PROT_SHARED(store, pool);
    yuzu::MetricsRegistry metrics;
    PgPool dead{{.conninfo = "host=/nonexistent port=1 dbname=none connect_timeout=1", .size = 1}};
    ProtectionStore closed{dead};
    closed.set_metrics(&metrics);
    (void)closed.snapshot("a1");
    CHECK(metrics.counter("yuzu_inventory_read_degrade_total",
                          {{"reason", "store_not_open"}, {"source", "protection"}})
              .value() == 1);
}

TEST_CASE("ProtectionStore: delete_agent erases all six tables and leaves other agents",
          "[protection_store][pg]") {
    PROT_SHARED(store, pool);
    REQUIRE(store.replace_report("a1", "h1", full_report()));
    REQUIRE(store.replace_report("a2", "h2", full_report()));
    REQUIRE(store.delete_agent("a1"));
    for (const char* t : {"agent_state", "section_status", "av_product", "av_status",
                          "encryption_volume", "watched_service"}) {
        CHECK(count(pool, t, "a1") == "0");
        CHECK(count(pool, t, "a2") != "0");
    }
    // The next report of an erased agent is stored from scratch: a touch finds nothing.
    CHECK(store.touch_if_current("a1", "h1") == ProtectionTouch::no_match);
    CHECK_FALSE(store.delete_agent(""));
}

TEST_CASE("ProtectionStore: count_stale_agents counts only agents past the window",
          "[protection_store][pg]") {
    PROT_SHARED(store, pool);
    REQUIRE(store.replace_report("old", "h", full_report()));
    REQUIRE(store.replace_report("new", "h", full_report()));
    exec(pool, "UPDATE protection_store.agent_state SET last_seen = to_timestamp(1000) "
               "WHERE agent_id = 'old'");
    CHECK(store.count_stale_agents(2000) == 1);
    CHECK(store.count_stale_agents(500) == 0);
    CHECK(store.count_stale_agents(4'000'000'000) == 2);
}
