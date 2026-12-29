/**
 * test_software_lifecycle_store.cpp - SoftwareLifecycleStore (born-on-Postgres, schema
 * `software_lifecycle_store`): migration, source-scoped idempotent rule replacement, one declared
 * fact per endpoint per event, authoritative reads (a degrade is never an empty
 * answer), the 500-lookup bound, agent-scoped exact-pair selection, the
 * replace_rules rollback and advisory-lock serialisation, and agreement between evaluate_batch and
 * the pure evaluator.
 */

#include "software_lifecycle_store.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "software_catalogue_model.hpp"

#include "../test_helpers.hpp"

#include <yuzu/metrics.hpp>

#include <catch2/catch_test_macros.hpp>
#include <libpq-fe.h>

#include <algorithm>
#include <chrono>
#include <stdexcept>
#include <string>
#include <vector>

using namespace yuzu::server;
using yuzu::server::pg::PgConn;
using yuzu::server::pg::PgPool;
using yuzu::server::pg::PgResult;
using Kind = SoftwareLifecycleStore::Error::Kind;

namespace {

yuzu::test::PgTestTemplate lifecycle_tpl{"lifecyclestore", [](const std::string& dsn) {
                                             PgPool pool{{.conninfo = dsn, .size = 1}};
                                             SoftwareLifecycleStore store{pool};
                                             if (!store.is_open())
                                                 throw std::runtime_error(
                                                     "lifecycle template: store failed to migrate");
                                         }};

constexpr std::int64_t kNow = 10'000'000;
constexpr const char* kToday = "2026-11-14";
const std::string kKey = "product:postgresql:postgresql";

LifecycleRule rule(LifecycleSource src, std::string key, std::string prefix, LifecycleEvent ev,
                   std::string date, std::string ref = "ref") {
    return LifecycleRule{std::move(key), std::move(prefix), ev, std::move(date), src,
                         std::move(ref), 0};
}

DeclaredFact fact(std::string version, LifecycleEvent ev, std::string date, std::int64_t seen,
                  std::string key = kKey, std::string agent = "agent-a") {
    return DeclaredFact{std::move(agent), std::move(key), std::move(version), ev, std::move(date),
                        seen};
}

// Direct SQL against the clone for the shapes the store API cannot produce.
std::string scalar(const std::string& dsn, const std::string& sql) {
    PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    PgResult r{PQexec(conn.get(), sql.c_str())};
    REQUIRE(r.status() == PGRES_TUPLES_OK);
    REQUIRE(PQntuples(r.get()) == 1);
    return PQgetvalue(r.get(), 0, 0);
}

void exec_sql(const std::string& dsn, const std::string& sql) {
    PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    PgResult r{PQexec(conn.get(), sql.c_str())};
    INFO(PQerrorMessage(conn.get()));
    REQUIRE(r.status() == PGRES_COMMAND_OK);
}

} // namespace

#define LIFECYCLE_STORE(store_var)                                                                 \
    YUZU_REQUIRE_PG_DB_TPL(lifecycle_db_fx_, lifecycle_tpl);                                       \
    PgPool lifecycle_pool_fx_{{.conninfo = lifecycle_db_fx_.dsn(), .size = 2}};                    \
    REQUIRE(lifecycle_pool_fx_.valid());                                                           \
    SoftwareLifecycleStore store_var{lifecycle_pool_fx_};                                          \
    REQUIRE(store_var.is_open())

TEST_CASE("SoftwareLifecycleStore: migration creates both tables and is a no-op twice",
          "[pg][store][lifecycle][migration]") {
    YUZU_REQUIRE_PG_MIGRATION_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    REQUIRE(pool.valid());
    SoftwareLifecycleStore store{pool};
    REQUIRE(store.is_open());
    CHECK(scalar(db.dsn(), "SELECT count(*) FROM information_schema.tables WHERE table_schema = "
                           "'software_lifecycle_store'") == "2");
    CHECK(scalar(db.dsn(), "SELECT version FROM public.schema_meta WHERE store = "
                           "'software_lifecycle_store'") == "2");
    CHECK(scalar(db.dsn(),
                 "SELECT string_agg(a.attname::text, ',' ORDER BY a.attname) FROM pg_index i "
                 "JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey) "
                 "WHERE i.indisprimary AND i.indrelid = "
                 "'software_lifecycle_store.lifecycle_declared'::regclass") == "agent_id,event");
    SoftwareLifecycleStore again{pool};
    CHECK(again.is_open());
}

TEST_CASE("SoftwareLifecycleStore: replace_rules is idempotent and replaces only its own source",
          "[pg][store][lifecycle]") {
    LIFECYCLE_STORE(store);
    const auto shipped = std::vector<LifecycleRule>{
        rule(LifecycleSource::shipped, kKey, "16", LifecycleEvent::end_of_life, "2028-11-09", "s16"),
        rule(LifecycleSource::shipped, kKey, "15", LifecycleEvent::end_of_life, "2027-11-11", "s15")};
    const auto external = std::vector<LifecycleRule>{
        rule(LifecycleSource::external, kKey, "16", LifecycleEvent::end_of_life, "2029-01-01", "x16")};

    REQUIRE(store.replace_rules(LifecycleSource::shipped, shipped).value() == 2);
    REQUIRE(store.replace_rules(LifecycleSource::external, external).value() == 1);
    // Idempotent: the same load again changes nothing.
    REQUIRE(store.replace_rules(LifecycleSource::shipped, shipped).value() == 2);
    auto rules = store.rules_for({kKey});
    REQUIRE(rules.has_value());
    CHECK(rules->size() == 3);

    SECTION("a smaller shipped set drops the removed rows and leaves external alone") {
        REQUIRE(store.replace_rules(LifecycleSource::shipped, {shipped[0]}).value() == 1);
        rules = store.rules_for({kKey});
        REQUIRE(rules.has_value());
        REQUIRE(rules->size() == 2);
        std::size_t n_ext = 0;
        for (const auto& r : *rules)
            n_ext += r.source == LifecycleSource::external;
        CHECK(n_ext == 1);
    }
    SECTION("an empty set clears the source") {
        REQUIRE(store.replace_rules(LifecycleSource::shipped, {}).value() == 0);
        rules = store.rules_for({kKey});
        REQUIRE(rules.has_value());
        REQUIRE(rules->size() == 1);
        CHECK((*rules)[0].source == LifecycleSource::external);
    }
    SECTION("rows round-trip: date, event, prefix, reference and database-clock loaded_at") {
        const auto got = store.rules_for({kKey});
        REQUIRE(got.has_value());
        const auto it = std::find_if(got->begin(), got->end(), [](const LifecycleRule& r) {
            return r.source == LifecycleSource::shipped && r.version_prefix == "16";
        });
        REQUIRE(it != got->end());
        CHECK(it->date == "2028-11-09");
        CHECK(it->event == LifecycleEvent::end_of_life);
        CHECK(it->source_ref == "s16");
        CHECK(it->loaded_at > 1'700'000'000);
    }
    SECTION("a bad rule set is refused and changes nothing") {
        auto bad = shipped;
        bad.push_back(rule(LifecycleSource::shipped, kKey, "14", LifecycleEvent::end_of_life,
                           "2026-02-30"));
        CHECK_FALSE(store.replace_rules(LifecycleSource::shipped, bad).has_value());
        auto dup = shipped;
        dup.push_back(shipped[0]);
        CHECK_FALSE(store.replace_rules(LifecycleSource::shipped, dup).has_value());
        CHECK_FALSE(store.replace_rules(LifecycleSource::shipped, external).has_value()); // wrong source
        CHECK_FALSE(store.replace_rules(LifecycleSource::declared, {}).has_value());
        CHECK(store.rules_for({kKey})->size() == 3);
    }
    SECTION("the refusal names the rule by index and never repeats its key") {
        const auto refused = store.replace_rules(
            LifecycleSource::shipped,
            {rule(LifecycleSource::shipped, "product:evil\x01" "key", "", LifecycleEvent::end_of_life,
                  "2030-01-01")});
        REQUIRE_FALSE(refused.has_value());
        CHECK(refused.error().find("rule 0") != std::string::npos);
        CHECK(refused.error().find("evil") == std::string::npos);
    }
}

TEST_CASE("SoftwareLifecycleStore: upsert_declared keeps one fact per endpoint per event",
          "[pg][store][lifecycle]") {
    LIFECYCLE_STORE(store);
    REQUIRE(store.upsert_declared({fact("16", LifecycleEvent::end_of_life, "2027-01-01", 100),
                                   fact("16", LifecycleEvent::end_of_life, "2027-01-01", 300),
                                   fact("16", LifecycleEvent::end_of_support, "2026-06-01", 100)}));
    const auto got = store.declared_for({{kKey, "16", "agent-a"}});
    REQUIRE(got.has_value());
    REQUIRE(got->size() == 2);
    for (const auto& f : *got) {
        CHECK(f.agent_id == "agent-a");
        CHECK(f.last_seen == (f.event == LifecycleEvent::end_of_life ? 300 : 100));
    }
    CHECK(scalar(lifecycle_db_fx_.dsn(),
                 "SELECT count(*) FROM software_lifecycle_store.lifecycle_declared") == "2");

    SECTION("two endpoints with one fact are two rows") {
        REQUIRE(store.upsert_declared({fact("16", LifecycleEvent::end_of_life, "2027-01-01", 300,
                                            kKey, "agent-b")}));
        CHECK(scalar(lifecycle_db_fx_.dsn(),
                     "SELECT count(*) FROM software_lifecycle_store.lifecycle_declared") == "3");
    }
    SECTION("an invalid fact refuses the whole batch") {
        CHECK_FALSE(store.upsert_declared(
            {fact("17", LifecycleEvent::end_of_life, "2028-01-01", 500),
             fact("17", LifecycleEvent::end_of_support, "not-a-date", 500)}));
        CHECK(store.declared_for({{kKey, "17", "agent-a"}})->empty());
    }
    SECTION("a negative last_seen, an empty version or an empty agent_id is refused") {
        CHECK_FALSE(
            store.upsert_declared({fact("17", LifecycleEvent::end_of_life, "2028-01-01", -1)}));
        CHECK_FALSE(store.upsert_declared({fact("", LifecycleEvent::end_of_life, "2028-01-01", 1)}));
        CHECK_FALSE(store.upsert_declared(
            {fact("17", LifecycleEvent::end_of_life, "2028-01-01", 500, kKey, "")}));
        CHECK(scalar(lifecycle_db_fx_.dsn(),
                     "SELECT count(*) FROM software_lifecycle_store.lifecycle_declared") == "2");
    }
    SECTION("an empty batch is a successful no-op") { CHECK(store.upsert_declared({})); }
}

TEST_CASE("SoftwareLifecycleStore: the report received last replaces an endpoint's declaration",
          "[pg][store][lifecycle]") {
    LIFECYCLE_STORE(store);
    const auto stored = [&] {
        return scalar(lifecycle_db_fx_.dsn(),
                      "SELECT version || ' ' || event_date || ' ' || last_seen "
                      "FROM software_lifecycle_store.lifecycle_declared");
    };
    const auto first = fact("16", LifecycleEvent::end_of_life, "2026-08-01", 1000);
    const auto later = fact("17", LifecycleEvent::end_of_life, "2026-12-01", 9'900'000);
    SECTION("with a later stamp") {
        REQUIRE(store.upsert_declared({first}));
        REQUIRE(store.upsert_declared({later}));
        CHECK(stored() == "17 2026-12-01 9900000");
    }
    SECTION("with an earlier stamp") {
        REQUIRE(store.upsert_declared({later}));
        REQUIRE(store.upsert_declared({first}));
        CHECK(stored() == "16 2026-08-01 1000");
    }
    SECTION("over a row stamped a year ahead of it") {
        REQUIRE(store.upsert_declared(
            {fact("16", LifecycleEvent::end_of_life, "2026-08-01", kNow + 365 * 86400)}));
        REQUIRE(store.upsert_declared(
            {fact("17", LifecycleEvent::end_of_life, "2026-12-01", kNow)}));
        CHECK(stored() == "17 2026-12-01 " + std::to_string(kNow));
    }
}

TEST_CASE("SoftwareLifecycleStore: reads are empty VALUES on no rows and nullopt on a degrade",
          "[pg][store][lifecycle]") {
    LIFECYCLE_STORE(store);
    yuzu::MetricsRegistry metrics;
    store.set_metrics(&metrics);

    SECTION("no rows is an empty value, not a degrade") {
        const auto rules = store.rules_for({"product:no:such"});
        REQUIRE(rules.has_value());
        CHECK(rules->empty());
        const auto declared = store.declared_for({{"product:no:such", "1"}});
        REQUIRE(declared.has_value());
        CHECK(declared->empty());
        CHECK(store.rules_for({})->empty());
        CHECK(store.declared_for({})->empty());
    }
    SECTION("a backend failure (schema dropped) degrades reads - never a silent empty") {
        exec_sql(lifecycle_db_fx_.dsn(), "DROP SCHEMA software_lifecycle_store CASCADE");
        CHECK_FALSE(store.rules_for({kKey}).has_value());
        CHECK_FALSE(store.declared_for({{kKey, "16"}}).has_value());
        CHECK_FALSE(store.evaluate_batch({{kKey, "16"}}, kToday, kNow).has_value());
        CHECK_FALSE(
            store.upsert_declared({fact("16", LifecycleEvent::end_of_life, "2027-01-01", 1)}));
        // rules_for, declared_for, and evaluate_batch (its first read fails, so its second never
        // runs).
        CHECK(metrics
                  .counter("yuzu_server_software_lifecycle_store_read_degrade_total",
                           {{"reason", "query_error"}})
                  .value() == 3.0);
        CHECK(metrics
                  .counter("yuzu_server_software_lifecycle_store_write_degrade_total",
                           {{"reason", "query_error"}})
                  .value() == 1.0);
    }
    SECTION("a held pool is a degrade, never an empty answer") {
        store.set_acquire_timeout_for_test(std::chrono::milliseconds{50});
        auto lease1 = lifecycle_pool_fx_.acquire();
        auto lease2 = lifecycle_pool_fx_.acquire();
        REQUIRE(lease1);
        REQUIRE(lease2);
        CHECK_FALSE(store.rules_for({kKey}).has_value());
        CHECK_FALSE(store.declared_for({{kKey, "16"}}).has_value());
        CHECK_FALSE(
            store.upsert_declared({fact("16", LifecycleEvent::end_of_life, "2027-01-01", 1)}));
        CHECK(metrics
                  .counter("yuzu_server_software_lifecycle_store_read_degrade_total",
                           {{"reason", "pool_acquire_timeout"}})
                  .value() == 2.0);
        CHECK(metrics
                  .counter("yuzu_server_software_lifecycle_store_write_degrade_total",
                           {{"reason", "pool_acquire_timeout"}})
                  .value() == 1.0);
    }
    SECTION("a row the closed event set refuses is a degrade, never a silent skip") {
        // Drop the CHECKs so the tables can hold a row the store's own writes never produce.
        exec_sql(lifecycle_db_fx_.dsn(), "ALTER TABLE software_lifecycle_store.lifecycle_rule "
                                         "DROP CONSTRAINT lifecycle_rule_event_check");
        exec_sql(lifecycle_db_fx_.dsn(), "ALTER TABLE software_lifecycle_store.lifecycle_declared "
                                         "DROP CONSTRAINT lifecycle_declared_event_check");
        exec_sql(lifecycle_db_fx_.dsn(),
                 "INSERT INTO software_lifecycle_store.lifecycle_rule (product_key, version_prefix, "
                 "event, event_date, source, source_ref, loaded_at) VALUES "
                 "('product:corrupt', '', 'not_an_event', DATE '2030-01-01', 'shipped', 'r', 1)");
        exec_sql(lifecycle_db_fx_.dsn(),
                 "INSERT INTO software_lifecycle_store.lifecycle_declared (agent_id, product_key, "
                 "version, event, event_date, last_seen) VALUES "
                 "('agent-a', 'product:corrupt', '1', 'not_an_event', DATE '2030-01-01', 1)");
        CHECK_FALSE(store.rules_for({"product:corrupt"}).has_value());
        CHECK_FALSE(store.declared_for({{"product:corrupt", "1", "agent-a"}}).has_value());
        CHECK(metrics
                  .counter("yuzu_server_software_lifecycle_store_read_degrade_total",
                           {{"reason", "corrupt_row"}})
                  .value() == 2.0);
    }
}

TEST_CASE("SoftwareLifecycleStore: rules_of lists one source, ordered, and degrades rather than truncates",
          "[pg][store][lifecycle]") {
    LIFECYCLE_STORE(store);
    yuzu::MetricsRegistry metrics;
    store.set_metrics(&metrics);
    const auto imported = std::vector<LifecycleRule>{
        rule(LifecycleSource::imported, "product:b", "", LifecycleEvent::end_of_support, "2027-01-01", "f"),
        rule(LifecycleSource::imported, "product:a", "16", LifecycleEvent::end_of_life, "2028-01-01", "f"),
        rule(LifecycleSource::imported, "product:a", "", LifecycleEvent::end_of_life, "2029-01-01", "f")};
    REQUIRE(store.replace_rules(LifecycleSource::imported, imported).value() == 3);
    REQUIRE(store.replace_rules(LifecycleSource::shipped,
                                {rule(LifecycleSource::shipped, "product:a", "", LifecycleEvent::end_of_life,
                                      "2030-01-01", "s")})
                .value() == 1);

    SECTION("only the requested source, ordered by key, prefix and event, with every field") {
        const auto got = store.rules_of(LifecycleSource::imported);
        REQUIRE(got.has_value());
        REQUIRE(got->size() == 3);
        CHECK((*got)[0].product_key == "product:a");
        CHECK((*got)[0].version_prefix.empty());
        CHECK((*got)[1].version_prefix == "16");
        CHECK((*got)[2].product_key == "product:b");
        CHECK((*got)[2].event == LifecycleEvent::end_of_support);
        CHECK((*got)[2].date == "2027-01-01");
        CHECK((*got)[2].source == LifecycleSource::imported);
        CHECK((*got)[2].source_ref == "f");
        const auto shipped = store.rules_of(LifecycleSource::shipped);
        REQUIRE(shipped.has_value());
        CHECK(shipped->size() == 1);
    }
    SECTION("a source with no rows is an empty value, not a degrade") {
        const auto got = store.rules_of(LifecycleSource::external);
        REQUIRE(got.has_value());
        CHECK(got->empty());
    }
    SECTION("declared is not a rule source") {
        CHECK_FALSE(store.rules_of(LifecycleSource::declared).has_value());
    }
    SECTION("more rows than the per-source bound is a row_cap degrade, never a truncated list") {
        exec_sql(lifecycle_db_fx_.dsn(),
                 "INSERT INTO software_lifecycle_store.lifecycle_rule (product_key, version_prefix, "
                 "event, event_date, source, source_ref, loaded_at) "
                 "SELECT 'product:bulk' || g, '', 'end_of_life', DATE '2030-01-01', 'external', 'r', 1 "
                 "FROM generate_series(1, " +
                     std::to_string(kLifecycleCsvMaxRows + 1) + ") g");
        CHECK_FALSE(store.rules_of(LifecycleSource::external).has_value());
        CHECK(metrics
                  .counter("yuzu_server_software_lifecycle_store_read_degrade_total",
                           {{"reason", "row_cap"}})
                  .value() == 1.0);
        // The other sources are unaffected.
        CHECK(store.rules_of(LifecycleSource::imported)->size() == 3);
    }
    SECTION("a backend failure degrades the read") {
        exec_sql(lifecycle_db_fx_.dsn(), "DROP SCHEMA software_lifecycle_store CASCADE");
        CHECK_FALSE(store.rules_of(LifecycleSource::imported).has_value());
        CHECK(metrics
                  .counter("yuzu_server_software_lifecycle_store_read_degrade_total",
                           {{"reason", "query_error"}})
                  .value() == 1.0);
    }
    SECTION("a held pool degrades the read") {
        store.set_acquire_timeout_for_test(std::chrono::milliseconds{50});
        auto lease1 = lifecycle_pool_fx_.acquire();
        auto lease2 = lifecycle_pool_fx_.acquire();
        REQUIRE(lease1);
        REQUIRE(lease2);
        CHECK_FALSE(store.rules_of(LifecycleSource::imported).has_value());
    }
}

TEST_CASE("SoftwareLifecycleStore: a store whose schema drifted does not open and degrades every call",
          "[pg][store][lifecycle][migration]") {
    YUZU_REQUIRE_PG_MIGRATION_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    REQUIRE(pool.valid());
    {
        SoftwareLifecycleStore fresh{pool};
        REQUIRE(fresh.is_open());
    }
    yuzu::MetricsRegistry metrics;
    // schema_meta says the migrations are applied, so the runner skips them; the projection check
    // catches the drift.
    exec_sql(db.dsn(), "ALTER TABLE software_lifecycle_store.lifecycle_rule "
                       "RENAME COLUMN source_ref TO source_ref_gone");
    SoftwareLifecycleStore closed{pool};
    REQUIRE_FALSE(closed.is_open());
    closed.set_metrics(&metrics);
    CHECK_FALSE(closed.rules_for({kKey}).has_value());
    CHECK_FALSE(closed.declared_for({{kKey, "16"}}).has_value());
    const auto ev = closed.evaluate_batch({{kKey, "16"}}, kToday, kNow);
    REQUIRE_FALSE(ev.has_value());
    CHECK(ev.error().kind == Kind::Unavailable);
    CHECK_FALSE(closed.replace_rules(LifecycleSource::shipped, {}).has_value());
    CHECK_FALSE(closed.upsert_declared({fact("16", LifecycleEvent::end_of_life, "2027-01-01", 1)}));
    CHECK_FALSE(closed.delete_agent("agent-a"));
    CHECK(metrics
              .counter("yuzu_server_software_lifecycle_store_read_degrade_total",
                       {{"reason", "store_not_open"}})
              .value() == 3.0);
    CHECK(metrics
              .counter("yuzu_server_software_lifecycle_store_write_degrade_total",
                       {{"reason", "store_not_open"}})
              .value() == 2.0);
}

TEST_CASE("SoftwareLifecycleStore: declared_for selects exact (key, version) pairs, never a cross product",
          "[pg][store][lifecycle]") {
    LIFECYCLE_STORE(store);
    const std::string a = kKey;
    const std::string b = "product:other:thing";
    REQUIRE(store.upsert_declared({fact("1", LifecycleEvent::end_of_life, "2027-01-01", 100, a),
                                   fact("2", LifecycleEvent::end_of_support, "2028-01-01", 100, b)}));
    // Each key is stored under the other's version only: a read by key alone, or by the two
    // lists as a cross product, would return both rows.
    const auto crossed = store.declared_for({{a, "2", "agent-a"}, {b, "1", "agent-a"}});
    REQUIRE(crossed.has_value());
    CHECK(crossed->empty());
    const auto exact = store.declared_for({{a, "1", "agent-a"}, {b, "2", "agent-a"}});
    REQUIRE(exact.has_value());
    CHECK(exact->size() == 2);
}

TEST_CASE("SoftwareLifecycleStore: one endpoint's fact is not returned for another",
          "[pg][store][lifecycle]") {
    LIFECYCLE_STORE(store);
    REQUIRE(store.upsert_declared({fact("16", LifecycleEvent::end_of_life, "2027-01-01", 100)}));
    CHECK(store.declared_for({{kKey, "16", "agent-a"}})->size() == 1);
    CHECK(store.declared_for({{kKey, "16", "agent-b"}})->empty());
    CHECK(store.declared_for({{kKey, "16"}})->empty()); // no endpoint

    // One batch over both endpoints: agent-a's fact decides only agent-a's answer.
    auto batch =
        store.evaluate_batch({{kKey, "16", "agent-a"}, {kKey, "16", "agent-b"}}, kToday, 100);
    REQUIRE(batch.has_value());
    CHECK((*batch)[0].end_of_life->source == LifecycleSource::declared);
    CHECK((*batch)[1].state == LifecycleState::unknown);
    CHECK_FALSE((*batch)[1].declared_collected);

    REQUIRE(store.replace_rules(LifecycleSource::shipped,
                                {rule(LifecycleSource::shipped, kKey, "16",
                                      LifecycleEvent::end_of_life, "2028-11-09")}));
    batch = store.evaluate_batch({{kKey, "16", "agent-b"}}, kToday, 100);
    REQUIRE(batch.has_value());
    CHECK((*batch)[0].end_of_life->source == LifecycleSource::shipped);
}

TEST_CASE("SoftwareLifecycleStore: delete_agent erases one endpoint's declared facts only",
          "[pg][store][lifecycle]") {
    LIFECYCLE_STORE(store);
    REQUIRE(store.upsert_declared(
        {fact("16", LifecycleEvent::end_of_life, "2027-01-01", 100),
         fact("16", LifecycleEvent::end_of_support, "2026-06-01", 100),
         fact("16", LifecycleEvent::end_of_life, "2027-01-01", 100, kKey, "agent-b")}));
    CHECK(store.delete_agent("agent-a"));
    CHECK(scalar(lifecycle_db_fx_.dsn(), "SELECT string_agg(agent_id, ',') FROM "
                                         "software_lifecycle_store.lifecycle_declared") ==
          "agent-b");
    CHECK(store.delete_agent("agent-a")); // nothing left to erase is still erased
    CHECK_FALSE(store.delete_agent(""));
}

TEST_CASE("SoftwareLifecycleStore: a failed replace_rules rolls back and leaves the stored rows alone",
          "[pg][store][lifecycle]") {
    LIFECYCLE_STORE(store);
    yuzu::MetricsRegistry metrics;
    store.set_metrics(&metrics);
    const auto two = std::vector<LifecycleRule>{
        rule(LifecycleSource::shipped, kKey, "16", LifecycleEvent::end_of_life, "2028-11-09",
             "s16"),
        rule(LifecycleSource::shipped, kKey, "15", LifecycleEvent::end_of_life, "2027-11-11",
             "s15")};
    REQUIRE(store.replace_rules(LifecycleSource::shipped, two).value() == 2);

    // A constraint only this test adds: the DELETE succeeds, then the INSERT is refused, so the
    // two stored rows survive only if the whole transaction rolled back.
    exec_sql(lifecycle_db_fx_.dsn(),
             "ALTER TABLE software_lifecycle_store.lifecycle_rule ADD CONSTRAINT test_refuse_key "
             "CHECK (product_key <> 'product:refused')");
    const auto refused = store.replace_rules(
        LifecycleSource::shipped,
        {rule(LifecycleSource::shipped, "product:refused", "", LifecycleEvent::end_of_life,
              "2030-01-01")});
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error().find("SQLSTATE 23514") != std::string::npos);
    const auto after = store.rules_for({kKey, "product:refused"});
    REQUIRE(after.has_value());
    CHECK(after->size() == 2);
    CHECK(metrics
              .counter("yuzu_server_software_lifecycle_store_write_degrade_total",
                       {{"reason", "txn_failed"}})
              .value() == 1.0);
}

TEST_CASE("SoftwareLifecycleStore: replace_rules serialises on its advisory lock and fails within lock_timeout",
          "[pg][store][lifecycle]") {
    YUZU_REQUIRE_PG_DB_TPL(db, lifecycle_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 1, .lock_timeout_ms = 300}};
    REQUIRE(pool.valid());
    SoftwareLifecycleStore store{pool};
    REQUIRE(store.is_open());
    const auto one = std::vector<LifecycleRule>{
        rule(LifecycleSource::shipped, kKey, "16", LifecycleEvent::end_of_life, "2028-11-09",
             "s16")};
    auto two = one;
    two.push_back(rule(LifecycleSource::shipped, kKey, "15", LifecycleEvent::end_of_life,
                       "2027-11-11", "s15"));
    REQUIRE(store.replace_rules(LifecycleSource::shipped, one).value() == 1);

    // Another transaction holds the replacement lock, as a second replica starting at the same
    // moment would. Removing the pg_advisory_xact_lock statement from replace_rules makes the
    // blocked call below succeed, so this case fails.
    PgConn holder{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(holder.get()) == CONNECTION_OK);
    REQUIRE(PgResult{PQexec(holder.get(), "BEGIN")}.status() == PGRES_COMMAND_OK);
    REQUIRE(PgResult{PQexec(holder.get(), "SELECT pg_advisory_xact_lock(hashtextextended("
                                          "'software_lifecycle_rules', 0))")}
                .status() == PGRES_TUPLES_OK);
    const auto blocked = store.replace_rules(LifecycleSource::shipped, two);
    REQUIRE_FALSE(blocked.has_value());
    CHECK(blocked.error().find("SQLSTATE 55P03") != std::string::npos); // lock_not_available
    CHECK(store.rules_for({kKey})->size() == 1); // unchanged; the pool's one connection is reusable

    // Released, the same call lands on the same connection.
    REQUIRE(PgResult{PQexec(holder.get(), "COMMIT")}.status() == PGRES_COMMAND_OK);
    REQUIRE(store.replace_rules(LifecycleSource::shipped, two).value() == 2);
    CHECK(store.rules_for({kKey})->size() == 2);
}

TEST_CASE("SoftwareLifecycleStore: every write and read enforces its own cap",
          "[pg][store][lifecycle]") {
    LIFECYCLE_STORE(store);
    const auto count = [&](const char* table) {
        return scalar(lifecycle_db_fx_.dsn(),
                      std::string{"SELECT count(*) FROM software_lifecycle_store."} + table);
    };

    SECTION("replace_rules takes kLifecycleCsvMaxRows rules and refuses one more") {
        std::vector<LifecycleRule> rules;
        for (std::size_t i = 0; i < kLifecycleCsvMaxRows; ++i)
            rules.push_back(rule(LifecycleSource::shipped, "product:k" + std::to_string(i), "",
                                 LifecycleEvent::end_of_life, "2030-01-01"));
        REQUIRE(store.replace_rules(LifecycleSource::shipped, rules).value() ==
                kLifecycleCsvMaxRows);
        rules.push_back(rule(LifecycleSource::shipped, "product:one-too-many", "",
                             LifecycleEvent::end_of_life, "2030-01-01"));
        CHECK_FALSE(store.replace_rules(LifecycleSource::shipped, rules).has_value());
        CHECK(count("lifecycle_rule") == std::to_string(kLifecycleCsvMaxRows)); // nothing changed
    }
    SECTION("upsert_declared takes kLifecycleDeclaredBatchMax facts and refuses one more") {
        std::vector<DeclaredFact> facts;
        for (std::size_t i = 0; i < kLifecycleDeclaredBatchMax; ++i)
            facts.push_back(fact("1", LifecycleEvent::end_of_life, "2030-01-01", 1, kKey,
                                 "agent-" + std::to_string(i)));
        REQUIRE(store.upsert_declared(facts));
        CHECK(count("lifecycle_declared") == std::to_string(kLifecycleDeclaredBatchMax));
        facts.push_back(fact("1", LifecycleEvent::end_of_life, "2030-01-01", 1, kKey,
                             "one-too-many"));
        CHECK_FALSE(store.upsert_declared(facts));
        CHECK(count("lifecycle_declared") == std::to_string(kLifecycleDeclaredBatchMax));
    }
    SECTION("rules_for and declared_for take kLifecycleBatchMax keys and refuse one more") {
        std::vector<std::string> keys;
        std::vector<LifecycleLookup> lookups;
        for (std::size_t i = 0; i < kLifecycleBatchMax; ++i) {
            keys.push_back("product:k" + std::to_string(i));
            lookups.push_back({keys.back(), "1"});
        }
        CHECK(store.rules_for(keys).has_value());
        CHECK(store.declared_for(lookups).has_value());
        keys.push_back("product:one-too-many");
        lookups.push_back({keys.back(), "1"});
        CHECK_FALSE(store.rules_for(keys).has_value());
        CHECK_FALSE(store.declared_for(lookups).has_value());
    }
}

TEST_CASE("SoftwareLifecycleStore: evaluate_batch refuses more than 500 lookups",
          "[pg][store][lifecycle]") {
    LIFECYCLE_STORE(store);
    std::vector<LifecycleLookup> lookups;
    for (std::size_t i = 0; i < kLifecycleBatchMax; ++i)
        lookups.push_back({"product:k" + std::to_string(i), "1"});
    const auto at_cap = store.evaluate_batch(lookups, kToday, kNow);
    REQUIRE(at_cap.has_value());
    CHECK(at_cap->size() == kLifecycleBatchMax);
    lookups.push_back({"product:one-too-many", "1"});
    const auto over = store.evaluate_batch(lookups, kToday, kNow);
    REQUIRE_FALSE(over.has_value());
    CHECK(over.error().kind == Kind::TooMany);

    SECTION("a malformed date or lookup is refused before any read") {
        CHECK(store.evaluate_batch({{kKey, "1"}}, "2026-13-01", kNow).error().kind ==
              Kind::InvalidInput);
        CHECK(store.evaluate_batch({{"", "1"}}, kToday, kNow).error().kind == Kind::InvalidInput);
        CHECK(store.evaluate_batch({{kKey, "1"}}, kToday, -1).error().kind == Kind::InvalidInput);
    }
    SECTION("an empty batch is an empty answer") {
        const auto none = store.evaluate_batch({}, kToday, kNow);
        REQUIRE(none.has_value());
        CHECK(none->empty());
    }
}

TEST_CASE("SoftwareLifecycleStore: evaluate_batch equals the pure evaluator on the same inputs",
          "[pg][store][lifecycle]") {
    LIFECYCLE_STORE(store);
    const std::string other = "os:ubuntu";
    REQUIRE(store.replace_rules(
        LifecycleSource::shipped,
        {rule(LifecycleSource::shipped, kKey, "", LifecycleEvent::end_of_life, "2030-01-01", "all"),
         rule(LifecycleSource::shipped, kKey, "14", LifecycleEvent::end_of_life, "2026-11-12", "pg14"),
         rule(LifecycleSource::shipped, other, "22.04", LifecycleEvent::end_of_support, "2027-06-01",
              "u22")}));
    REQUIRE(store.replace_rules(
        LifecycleSource::external,
        {rule(LifecycleSource::external, kKey, "14", LifecycleEvent::end_of_life, "2027-01-01", "x14")}));
    REQUIRE(store.upsert_declared({fact("14.2", LifecycleEvent::end_of_life, "2026-09-01", kNow - 5),
                                   fact("16.1", LifecycleEvent::end_of_life, "2026-01-01",
                                        kNow - 200'000, kKey, "agent-b")}));

    const std::vector<LifecycleLookup> lookups{
        {kKey, "14.2", "agent-a"}, {kKey, "14.9"},  {kKey, "16.1", "agent-b"},
        {other, "22.04"},          {other, "99.1"}, {"product:none", "1"}};
    const auto batch = store.evaluate_batch(lookups, kToday, kNow);
    REQUIRE(batch.has_value());
    REQUIRE(batch->size() == lookups.size());

    // The same rows through the pure function, one lookup at a time.
    const auto rules = store.rules_for({kKey, other, "product:none"});
    const auto declared = store.declared_for(lookups);
    REQUIRE(rules.has_value());
    REQUIRE(declared.has_value());
    for (std::size_t i = 0; i < lookups.size(); ++i) {
        CAPTURE(i, lookups[i].product_key, lookups[i].version);
        CHECK((*batch)[i] == evaluate_lifecycle(lookups[i].product_key, lookups[i].version,
                                                lookups[i].agent_id, *rules, *declared, kToday,
                                                kNow, software_catalogue::kStaleWindowSecs));
    }
    // Spot checks that the comparison is not vacuous.
    CHECK((*batch)[0].end_of_life->source == LifecycleSource::declared); // current declared wins
    CHECK((*batch)[1].end_of_life->source == LifecycleSource::external); // 14.9: external beats shipped
    CHECK((*batch)[1].conflict);
    CHECK((*batch)[2].end_of_life->source == LifecycleSource::shipped);  // 16.1: stale fact loses
    CHECK((*batch)[3].state == LifecycleState::supported);
    CHECK((*batch)[4].state == LifecycleState::unknown);
    CHECK((*batch)[5].state == LifecycleState::unknown);
}
