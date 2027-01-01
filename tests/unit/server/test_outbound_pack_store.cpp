/**
 * test_outbound_pack_store.cpp -- the Postgres store of outbound request packs
 * (outbound_pack_store.hpp): what a first recording writes, what a second one leaves alone, what
 * the database refuses by itself (changes, removals, a digest that is not the bytes', an oversized
 * pack, a source that does not fit its recorder), how a stored version whose contents differ from
 * the server's is reported (a gauge and an error line, and the start goes on), how a database
 * fault is told from a mismatch (including an id sequence behind the stored ids), that a start
 * whose packs are all stored writes nothing, takes no lock and uses no id, and every missing,
 * switched-off or added part of the schema that leaves the store closed, with what the log names.
 *
 * The reads (list and get) are tested here too: every column and the exact bytes back (also bytes
 * that are not text), newest first with the 1000 limit and the total, an empty table, an imported
 * row, the time in UTC, a pack the parser refuses, altered bytes (Damaged, logged by id and
 * digests), definition rows that are missing or moved or a pack format that is not the server's
 * (read as they are, Damaged from the view), a row with a column the table's writer does not make
 * (Damaged, logged by its id and column), the faults, that a read changes nothing, and that the
 * MCP view leaves out the recorder, the source reference and the path. The views alone are in
 * test_outbound_pack_admin.cpp.
 *
 * Importing (import_pack) is tested here too: every column and definition of a new pack and its
 * exact bytes, the same bytes twice (the first importer, time and origin stay), a version with
 * other bytes, older and skipped versions, the limit of 200 imported versions (shipped rows do not
 * count), two imports at once, a name without the `custom_` prefix, an empty account, a failure at
 * each statement, a connection lost before and at the commit, the lock wait and its timeout, rows
 * that do not agree (Damaged), that no byte of the file is logged, that the start check of the
 * shipped packs finds no mismatch after an import, and that no connection or request can name an
 * imported pack.
 *
 * The [pg] cases skip when YUZU_TEST_POSTGRES_DSN is unset and fail when it is set but broken
 * (docs/postgres-store-playbook.md section 7). The cases without that tag need no database.
 *
 * Not reached, because no database state makes them happen: an insert of one row that returns
 * more than one row or another number of columns, a look-up whose columns differ from the
 * statement's, a read of the list or of one version that answers another number of columns or
 * rows, and bytes read for one version whose length is not the row's `octet_length`. Their checks
 * are defence against a changed statement.
 *
 * Not made stronger: /health reads "degraded" in test_health_routes.cpp whatever this store's
 * state, because the harness wires no other store; the per-store entry and the /readyz list are
 * what tell the cases apart.
 */
#include "outbound_pack_store.hpp"

#include "bundled_content.hpp"
#include "outbound_connection.hpp"
#include "outbound_connection_support.hpp"
#include "outbound_enqueue_service.hpp"
#include "outbound_pack.hpp"
#include "outbound_request_support.hpp"
#include "outbound_sha256.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

#include "../test_helpers.hpp"

#include <catch2/catch_test_macros.hpp>

#include <libpq-fe.h>
#include <nlohmann/json.hpp>
#include <spdlog/sinks/base_sink.h>
#include <spdlog/sinks/ostream_sink.h>
#include <spdlog/spdlog.h>
#include <yuzu/metrics.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

using namespace yuzu::server::outbound;
using yuzu::server::pg::PgConn;
using yuzu::server::pg::PgPool;
using yuzu::server::pg::PgResult;
using Fault = PackRecordFault;
using State = PackRecordState;

namespace {

constexpr const char* kS = "outbound_pack_store";

void run_sql(const std::string& dsn, const std::string& sql) {
    PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    PgResult res{PQexec(conn.get(), sql.c_str())};
    INFO(sql << " -> " << PQerrorMessage(conn.get()));
    REQUIRE(res.ok());
}

/// True when the statement is refused by the database.
bool sql_refused(const std::string& dsn, const std::string& sql) {
    PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    PgResult res{PQexec(conn.get(), sql.c_str())};
    return !res.ok();
}

/// The server's text when the statement fails, and empty when it succeeds.
std::string sql_error(const std::string& dsn, const std::string& sql) {
    PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    PgResult res{PQexec(conn.get(), sql.c_str())};
    return res.ok() ? std::string{} : std::string{PQerrorMessage(conn.get())};
}

/// Every row's first column, newline separated.
std::string query(const std::string& dsn, const std::string& sql) {
    PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    PgResult res{PQexec(conn.get(), sql.c_str())};
    INFO(sql << " -> " << PQerrorMessage(conn.get()));
    REQUIRE(res.ok());
    std::string out;
    for (int i = 0; i < PQntuples(res.get()); ++i)
        out += std::string{i ? "\n" : ""} + PQgetvalue(res.get(), i, 0);
    return out;
}

std::vector<std::string> lines_of(const std::string& text) {
    std::vector<std::string> out;
    std::istringstream in{text};
    for (std::string line; std::getline(in, line);)
        if (!line.empty())
            out.push_back(line);
    return out;
}

std::string quote(std::string_view text) {
    std::string out{"'"};
    for (const char c : text) {
        if (c == '\'')
            out += '\'';
        out += c;
    }
    return out + "'";
}

std::string hex_of(std::string_view bytes) {
    const auto digest = sha256_bytes(bytes);
    REQUIRE(digest.has_value());
    static constexpr char kDigits[] = "0123456789abcdef";
    std::string out;
    for (const std::uint8_t b : *digest) {
        out += kDigits[b >> 4];
        out += kDigits[b & 15];
    }
    return out;
}

/// A pack of two definitions (a mutation with a receiver dedup guarantee, and a read). `shape`
/// changes a number inside it, so two shapes of one name and version are different bytes. It states
/// the lowest registry version the parser accepts, which is not kOutboundRegistryVersion.
std::string pack_text(const std::string& name, std::uint32_t version, int shape = 200) {
    std::string text = R"json({
  "pack_format": 1, "registry_version": @REGISTRY@, "name": "@NAME@", "version": @VERSION@,
  "evidence": {"receiver_dedup": {"source": "vendor_documentation",
      "reference": "Example API guide, section 4", "note": "One effect per key for 24 hours."}},
  "definitions": [
   {"id": "create_record", "effect": "mutation", "method": "post",
    "path_segments": ["api", "records"],
    "variables": [{"name": "title", "type": "string", "data_class": "operational",
                   "max_len": @SHAPE@}],
    "body_template": {"title": {"$var": "title"}},
    "guarantee": {"class": "receiver_dedup", "carrier": "header", "header": "Idempotency-Key",
                  "scope": "account", "same_key_diff": "refused", "window_seconds": 86400}},
   {"id": "ping", "effect": "read", "method": "get"}]
})json";
    const auto put = [&](const std::string& key, const std::string& value) {
        const auto at = text.find(key);
        REQUIRE(at != std::string::npos);
        text.replace(at, key.size(), value);
    };
    put("@REGISTRY@", std::to_string(kMinOutboundRegistryVersion));
    put("@NAME@", name);
    put("@VERSION@", std::to_string(version));
    put("@SHAPE@", std::to_string(shape));
    return text;
}

/// A pack with one definition of each guarantee class and a read.
std::string pack_text_all_classes() {
    return std::string{R"json({
  "pack_format": 1, "registry_version": )json"} +
           std::to_string(kOutboundRegistryVersion) + R"json(, "name": "all_classes", "version": 2,
  "evidence": {"receiver_dedup": {"source": "recorded_test", "reference": "run 1",
      "note": "Replayed twice, one record."}},
  "definitions": [
   {"id": "keyed", "effect": "mutation", "method": "put",
    "path_segments": ["api", {"$wire_key": true}],
    "body_template": {"ref": {"$wire_key": true}},
    "guarantee": {"class": "receiver_dedup", "carrier": "body_pointer", "body_pointer": "/ref",
                  "scope": "endpoint", "same_key_diff": "undocumented", "window_seconds": 1}},
   {"id": "reconciled", "effect": "mutation", "method": "post", "path_segments": ["records"],
    "variables": [{"name": "title", "type": "string", "data_class": "operational", "max_len": 64}],
    "body_template": {"ref": {"$wire_key": true}, "title": {"$var": "title"}},
    "guarantee": {"class": "probe_reconcile", "body_pointer": "/ref", "probe": "find_record",
                  "settle_delay_seconds": 30, "on_absent": "hold"}},
   {"id": "find_record", "effect": "read", "method": "get", "path_segments": ["records"],
    "query": [{"name": "filter", "value": {"$key_filter": "ref"}}, {"name": "limit", "value": "2"}],
    "matches": {"result_pointer": "/result", "key_pointer": "/ref", "reference_pointer": "/id"}},
   {"id": "repeatable", "effect": "mutation", "method": "put", "repeat_safe": true,
    "path_segments": ["api", "flags"]},
   {"id": "plain", "effect": "mutation", "method": "post", "path_segments": ["api", "plain"],
    "body_template": {"trace": {"$request_id": true}},
    "rules": [{"status_lo": 201, "status_hi": 201, "pointer": "/id", "outcome": "delivered"}],
    "extraction": [{"name": "ref", "source": "json_pointer", "pointer": "/id",
                    "is_reference": true}],
    "guarantee": {"class": "none"}}
  ]
})json";
}

/// An INSERT of one pack row written by SQL, with the digest worked out by the database unless
/// `digest_expr` is given.
std::string insert_pack_sql(const std::string& name, std::uint32_t version,
                            const std::string& source, const std::string& recorded_by,
                            const std::string& content_expr,
                            const std::string& digest_expr = std::string{},
                            std::uint32_t format = 1,
                            std::uint32_t registry = kMinOutboundRegistryVersion) {
    const std::string digest = digest_expr.empty() ? "sha256(" + content_expr + ")" : digest_expr;
    return std::string{"INSERT INTO "} + kS +
           ".pack (name, version, pack_format, registry_version, digest, content, source, "
           "source_ref, recorded_by, recorded_build) VALUES (" +
           quote(name) + ", " + std::to_string(version) + ", " + std::to_string(format) + ", " +
           std::to_string(registry) + ", " + digest + ", " + content_expr + ", " + quote(source) +
           ", 'file.json', " + quote(recorded_by) + ", 'test-build')";
}

std::string text_bytes(std::string_view text) {
    return "convert_to(" + quote(text) + ", 'UTF8')";
}

void setup_template(const std::string& dsn) {
    PgPool pool{{.conninfo = dsn, .size = 1}};
    OutboundPackStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("outboundpack template: store failed to migrate");
}

yuzu::test::PgTestTemplate pack_tpl{"outboundpack", &setup_template};

/// An ephemeral database cloned from the template, with its own pool and store.
struct Fixture {
    std::optional<yuzu::test::PostgresTestDb> db;
    std::optional<PgPool> pool;
    yuzu::MetricsRegistry metrics;
    std::unique_ptr<OutboundPackStore> store;

    explicit Fixture(std::size_t pool_size = 4) {
        if (yuzu::test::pg_admin_dsn_env() == nullptr)
            SKIP("YUZU_TEST_POSTGRES_DSN not set - Postgres test skipped");
        db.emplace(pack_tpl);
        INFO("fixture status (blank == database came up OK): " << db->error());
        REQUIRE(db->available());
        pool.emplace(PgPool::Options{.conninfo = db->dsn(), .size = pool_size});
        REQUIRE(pool->valid());
        store = std::make_unique<OutboundPackStore>(*pool);
        REQUIRE(store->is_open());
    }
    [[nodiscard]] std::string dsn() const { return db->dsn(); }
    void sql(const std::string& text) const { run_sql(dsn(), text); }
    [[nodiscard]] std::string value(const std::string& text) const { return query(dsn(), text); }
    [[nodiscard]] std::string packs(const std::string& where = "true") const {
        return value(std::string{"SELECT count(*) FROM "} + kS + ".pack WHERE " + where);
    }
    [[nodiscard]] std::string definitions() const {
        return value(std::string{"SELECT count(*) FROM "} + kS + ".definition");
    }
    /// A text of every row of both tables, to compare before and after.
    [[nodiscard]] std::string everything() const {
        return value(std::string{"SELECT coalesce(string_agg(p::text, ';' ORDER BY p.id), '') || "
                                 "'#' || coalesce((SELECT string_agg(d::text, ';' ORDER BY "
                                 "d.pack_id, d.position) FROM "} +
                     kS + ".definition d), '') FROM " + kS + ".pack p");
    }
    /// Switches every trigger of both tables off, and drops every check of the pack table.
    void trigger_and_checks_off() const {
        sql(std::string{"ALTER TABLE "} + kS + ".pack DISABLE TRIGGER USER; ALTER TABLE " + kS +
            ".definition DISABLE TRIGGER USER");
        sql(std::string{"DO $$ DECLARE r record; BEGIN FOR r IN SELECT conname FROM pg_constraint "
                        "WHERE conrelid = '"} +
            kS + ".pack'::regclass AND contype = 'c' LOOP EXECUTE format('ALTER TABLE " + kS +
            ".pack DROP CONSTRAINT %I', r.conname); END LOOP; END $$");
    }
};

std::optional<Fault> fault_of(const std::expected<PackRecord, Fault>& r) {
    return r ? std::nullopt : std::optional<Fault>{r.error()};
}
std::optional<State> state_of(const std::expected<PackRecord, Fault>& r) {
    return r ? std::optional<State>{r->state} : std::nullopt;
}

/// Captures the default logger for its lifetime and puts the old one back, also when a check
/// throws.
struct LogCapture {
    std::ostringstream out;
    std::shared_ptr<spdlog::logger> previous;
    LogCapture() {
        auto sink = std::make_shared<spdlog::sinks::ostream_sink_mt>(out);
        auto logger = std::make_shared<spdlog::logger>("outbound_pack_store_test", sink);
        logger->set_level(spdlog::level::trace);
        previous = spdlog::default_logger();
        spdlog::set_default_logger(logger);
    }
    ~LogCapture() { spdlog::set_default_logger(previous); }
    LogCapture(const LogCapture&) = delete;
    LogCapture& operator=(const LogCapture&) = delete;
    [[nodiscard]] std::string text() const { return out.str(); }
};

/// Raises for a WARNING line and drops every other one.
class RaisesOnWarning : public spdlog::sinks::base_sink<std::mutex> {
public:
    std::atomic<int> raised{0};

protected:
    void sink_it_(const spdlog::details::log_msg& msg) override {
        if (msg.level == spdlog::level::warn) {
            ++raised;
            throw std::runtime_error("the sink raised");
        }
    }
    void flush_() override {}
};

/// The default logger for its lifetime is one whose WARNING lines raise out of the log call.
struct RaisingLog {
    std::shared_ptr<RaisesOnWarning> sink = std::make_shared<RaisesOnWarning>();
    std::shared_ptr<spdlog::logger> previous = spdlog::default_logger();
    RaisingLog() {
        auto logger = std::make_shared<spdlog::logger>("outbound_pack_store_raises", sink);
        logger->set_error_handler([](const std::string& what) { throw std::runtime_error(what); });
        spdlog::set_default_logger(logger);
    }
    ~RaisingLog() { spdlog::set_default_logger(previous); }
    RaisingLog(const RaisingLog&) = delete;
    RaisingLog& operator=(const RaisingLog&) = delete;
};

bool has(const std::string& haystack, std::string_view needle) {
    return haystack.find(needle) != std::string::npos;
}

using Embedded = std::vector<std::pair<std::string, std::string>>;

/// Two threads that start together. The destructor releases and joins whatever was started, so a
/// throw while the second thread is made cannot leave the first one spinning or joinable. The
/// functions must not throw and must not use a Catch2 macro.
class Together {
public:
    template <class A, class B> Together(A first, B second) {
        try {
            a_ = std::thread{[this, f = std::move(first)] {
                wait();
                f();
            }};
            b_ = std::thread{[this, f = std::move(second)] {
                wait();
                f();
            }};
        } catch (...) {
            run();
            throw;
        }
    }
    ~Together() { run(); }
    Together(const Together&) = delete;
    Together& operator=(const Together&) = delete;

    /// Starts both and waits for both.
    void run() {
        go_.store(true);
        if (a_.joinable())
            a_.join();
        if (b_.joinable())
            b_.join();
    }

private:
    void wait() const {
        while (!go_.load())
            std::this_thread::yield();
    }
    std::atomic<bool> go_{false};
    std::thread a_;
    std::thread b_;
};

/// True when a backend of the database waits for a lock within `ms`. Bounded, and no Catch2 macro:
/// it runs on a thread.
bool lock_waiter_appears(const std::string& dsn, int ms) {
    PgConn conn{PQconnectdb(dsn.c_str())};
    if (PQstatus(conn.get()) != CONNECTION_OK)
        return false;
    for (int waited = 0; waited < ms; waited += 20) {
        PgResult res{PQexec(conn.get(), "SELECT count(*) FROM pg_stat_activity WHERE datname = "
                                        "current_database() AND wait_event_type = 'Lock'")};
        if (res.ok() && PQntuples(res.get()) == 1 &&
            std::string_view{PQgetvalue(res.get(), 0, 0)} != "0")
            return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    return false;
}

} // namespace

TEST_CASE("pack store: a store on a pool that cannot connect is closed and records nothing",
          "[outbound_pack_store]") {
    PgPool pool{{.conninfo = "this is not a conninfo string"}};
    OutboundPackStore store{pool};
    CHECK_FALSE(store.is_open());
    const auto r = store.record_shipped("a.json", pack_text("example_api", 1), "build-1");
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error() == Fault::Database);
    // A store that is not open answers every call as a database fault, whatever the bytes.
    const auto bad = store.record_shipped("a.json", "not json", "build-1");
    REQUIRE_FALSE(bad.has_value());
    CHECK(bad.error() == Fault::Database);
    yuzu::MetricsRegistry metrics;
    const Embedded packs{{"a.json", pack_text("example_api", 1)}};
    CHECK_FALSE(record_shipped_packs(store, packs, "build-1", metrics));
}

TEST_CASE("pack store[pg]: a fresh database is migrated and a second open changes nothing",
          "[pg][outbound_pack_store]") {
    YUZU_REQUIRE_PG_MIGRATION_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    {
        OutboundPackStore store{pool};
        REQUIRE(store.is_open());
    }
    const auto count = [&](const std::string& what) {
        return query(db.dsn(), what);
    };
    CHECK(count("SELECT count(*) FROM information_schema.tables WHERE table_schema = '" +
                std::string{kS} + "' AND table_name IN ('pack','definition')") == "2");
    CHECK(count(std::string{"SELECT count(*) FROM "} + kS + ".pack") == "0");
    CHECK(count(std::string{"SELECT count(*) FROM "} + kS + ".definition") == "0");
    const auto before = count("SELECT count(*) FROM pg_trigger t JOIN pg_class c ON c.oid = "
                              "t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace WHERE "
                              "n.nspname = '" +
                              std::string{kS} + "' AND NOT t.tgisinternal");
    OutboundPackStore again{pool};
    CHECK(again.is_open());
    CHECK(count("SELECT count(*) FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN "
                "pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = '" +
                std::string{kS} + "' AND NOT t.tgisinternal") == before);
}

TEST_CASE("pack store[pg]: a schema that cannot be migrated leaves the store closed",
          "[pg][outbound_pack_store]") {
    YUZU_REQUIRE_PG_MIGRATION_DB(db);
    // A table of the store's name that no migration of this store made.
    run_sql(db.dsn(),
            std::string{"CREATE SCHEMA "} + kS + "; CREATE TABLE " + kS + ".pack (x int)");
    PgPool pool{{.conninfo = db.dsn(), .size = 1}};
    LogCapture log;
    OutboundPackStore store{pool};
    CHECK_FALSE(store.is_open());
    CHECK(has(log.text(), "OutboundPackStore: schema migration failed"));
}

TEST_CASE("pack store[pg]: a new version is stored once with every column and its definitions in "
          "order",
          "[pg][outbound_pack_store]") {
    Fixture f;
    const auto bytes = pack_text("example_api", 3);
    const auto r = f.store->record_shipped("example-api.json", bytes, "build-one");
    REQUIRE(r.has_value());
    CHECK(r->state == State::Added);
    CHECK(r->name == "example_api");
    CHECK(r->version == 3);
    CHECK(r->shipped_digest == hex_of(bytes));
    CHECK(r->stored_digest == hex_of(bytes));
    CHECK(f.packs() == "1");
    const auto col = [&](const std::string& expr) {
        return f.value(std::string{"SELECT "} + expr + " FROM " + kS + ".pack");
    };
    CHECK(col("name") == "example_api");
    CHECK(col("version") == "3");
    CHECK(col("encode(digest, 'hex')") == hex_of(bytes));
    STATIC_REQUIRE(kMinOutboundRegistryVersion != kOutboundRegistryVersion);
    CHECK(col("registry_version") == std::to_string(kMinOutboundRegistryVersion));
    CHECK(col("source") == "shipped");
    CHECK(col("pack_format") == "1");
    CHECK(col("source_ref") == "example-api.json");
    CHECK(col("recorded_by") == "");
    CHECK(col("recorded_build") == "build-one");
    CHECK(col("length(content)") == std::to_string(bytes.size()));
    // The time is the database's own and is recent.
    CHECK(col("recorded_at <= now() AND recorded_at > now() - interval '1 minute'") == "t");
    // The definitions: id, effect and class, in the order of the pack.
    CHECK(f.value(std::string{"SELECT string_agg(definition_id || ':' || effect || ':' || "
                              "guarantee_class, ',' ORDER BY position) FROM "} +
                  kS + ".definition") == "create_record:mutation:receiver_dedup,ping:read:");
    CHECK(f.value(std::string{"SELECT string_agg(position::text, ',' ORDER BY position) FROM "} +
                  kS + ".definition") == "0,1");
    CHECK(f.value(std::string{"SELECT count(DISTINCT pack_id) FROM "} + kS + ".definition") == "1");
}

TEST_CASE("pack store[pg]: each guarantee class is stored by its name, and no class as empty",
          "[pg][outbound_pack_store]") {
    Fixture f;
    const auto r = f.store->record_shipped("all.json", pack_text_all_classes(), "build-one");
    REQUIRE(r.has_value());
    CHECK(f.value(std::string{"SELECT string_agg(definition_id || ':' || effect || ':' || "
                              "guarantee_class, ',' ORDER BY position) FROM "} +
                  kS + ".definition") ==
          "keyed:mutation:receiver_dedup,reconciled:mutation:probe_reconcile,find_record:read:,"
          "repeatable:mutation:,plain:mutation:none");
}

TEST_CASE("pack store[pg]: a second call is AlreadyStored and changes no row",
          "[pg][outbound_pack_store]") {
    // Catches: a second call that writes again, or answers Added for a row that was already there.
    Fixture f;
    const auto bytes = pack_text("example_api", 1);
    REQUIRE(f.store->record_shipped("a.json", bytes, "build-one").has_value());
    const auto before = f.everything();
    REQUIRE_FALSE(before.empty());
    // A later call carries another file name and build: neither is written.
    const auto again = f.store->record_shipped("renamed.json", bytes, "build-two");
    REQUIRE(again.has_value());
    CHECK(again->state == State::AlreadyStored);
    CHECK(again->shipped_digest == hex_of(bytes));
    CHECK(again->stored_digest == hex_of(bytes));
    CHECK(f.everything() == before);
    CHECK(f.packs() == "1");
    CHECK(f.definitions() == "2");
}

TEST_CASE("pack store[pg]: the shipped packs of this build record cleanly",
          "[pg][outbound_pack_store]") {
    Fixture f;
    const auto& shipped = yuzu::server::kBundledOutboundPacks;
    REQUIRE_FALSE(shipped.empty());
    std::size_t definitions = 0;
    for (const auto& [file, bytes] : shipped) {
        INFO(file);
        const auto parsed = parse_pack(bytes);
        REQUIRE(parsed.has_value());
        definitions += parsed->definitions().size();
        const auto r = f.store->record_shipped(file, bytes, "build-one");
        REQUIRE(r.has_value());
        CHECK(r->state == State::Added);
        CHECK(r->name == parsed->name());
        CHECK(r->version == parsed->version());
        CHECK(f.value(std::string{"SELECT encode(content, 'hex') = encode(convert_to("} +
                      quote(bytes) + ", 'UTF8'), 'hex') FROM " + kS +
                      ".pack WHERE name = " + quote(parsed->name())) == "t");
    }
    CHECK(f.packs() == std::to_string(shipped.size()));
    CHECK(f.definitions() == std::to_string(definitions));
    // The whole start-up call, on the same rows: nothing is added and nothing mismatches.
    LogCapture log;
    CHECK(record_shipped_packs(*f.store, shipped, "build-one", f.metrics));
    CHECK(f.metrics.gauge(kStoredPackMismatchMetric).value() == 0);
    CHECK(f.packs() == std::to_string(shipped.size()));
    CHECK_FALSE(has(log.text(), "[error]"));
}

TEST_CASE("pack store[pg]: the bytes come back exactly and two versions of one name both stay",
          "[pg][outbound_pack_store]") {
    // Catches: a store that keeps a re-serialised copy, or lets a second version replace the first.
    Fixture f;
    // Bytes the parser accepts, with spacing and a final newline a re-serialised copy would lose.
    const auto first = pack_text("example_api", 1) + "\n\n  ";
    const auto second = pack_text("example_api", 2, 300);
    REQUIRE(f.store->record_shipped("a.json", first, "b").has_value());
    REQUIRE(f.store->record_shipped("a.json", second, "b").has_value());
    CHECK(f.packs() == "2");
    CHECK(f.value(std::string{"SELECT encode(content, 'hex') FROM "} + kS +
                  ".pack WHERE version = 1") == [&] {
        std::string hex;
        static constexpr char kDigits[] = "0123456789abcdef";
        for (const unsigned char c : first) {
            hex += kDigits[c >> 4];
            hex += kDigits[c & 15];
        }
        return hex;
    }());
    CHECK(f.value(std::string{"SELECT encode(digest, 'hex') FROM "} + kS +
                  ".pack WHERE version = 2") == hex_of(second));
    CHECK(f.definitions() == "4");
}

TEST_CASE("pack store[pg]: two stores recording at once leave one row and both answer",
          "[pg][outbound_pack_store]") {
    // Catches: a conflict answered as added, or as a fault, for the call that lost the race, and a
    // look-up that is not one statement (a second statement can see a row the first did not, which
    // reads as a mismatch with no stored digest). This is a probabilistic net: two stores on
    // separate connections start together on a new pack each round, and the rounds are as many as
    // a few seconds allow. No case forces the commit of one call between two statements of the
    // other; tests/test_outbound_seam_lexical.py (check 21b) pins the single statement in the source.
    Fixture f;
    PgPool pool2{{.conninfo = f.dsn(), .size = 2}};
    OutboundPackStore other{pool2};
    REQUIRE(other.is_open());
    constexpr int kRounds = 300;
    int added = 0;
    int stored = 0;
    int others = 0;
    for (int round = 0; round < kRounds; ++round) {
        const auto bytes = pack_text("raced_" + std::to_string(round), 1);
        std::expected<PackRecord, Fault> a = std::unexpected(Fault::Database);
        std::expected<PackRecord, Fault> b = std::unexpected(Fault::Database);
        // The calls may or may not overlap; the waiting case below makes one wait for the other.
        Together pair{[&] { a = f.store->record_shipped("a.json", bytes, "build-a"); },
                      [&] {
                          b = other.record_shipped("a.json", bytes, "build-b");
                      }};
        pair.run();
        for (const auto* r : {&a, &b}) {
            if (r->has_value() && (*r)->state == State::Added)
                ++added;
            else if (r->has_value() && (*r)->state == State::AlreadyStored)
                ++stored;
            else
                ++others; // a fault or a mismatch: neither is right here
        }
    }
    CHECK(others == 0);
    // Exactly one of the two of each pair added the row and the other compared with it.
    CHECK(added == kRounds);
    CHECK(stored == kRounds);
    CHECK(f.packs() == std::to_string(kRounds));
    CHECK(f.definitions() == std::to_string(2 * kRounds));
}

TEST_CASE("pack store[pg]: a refused pack writes nothing, and the parse comes before the database",
          "[pg][outbound_pack_store]") {
    Fixture f(1);
    // The one connection of the pool is held, so any statement would be a database fault.
    auto held = f.pool->acquire();
    REQUIRE(static_cast<bool>(held));
    auto unknown_key = pack_text("example_api", 1);
    unknown_key.replace(unknown_key.find("\"name\""), 6, "\"nome\"");
    for (const std::string& bad :
         {std::string{"not json"}, std::string{}, std::string{"{}"}, unknown_key}) {
        INFO(bad.substr(0, 40));
        const auto r = f.store->record_shipped("a.json", bad, "build-one");
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == Fault::InvalidPack);
    }
    held.reset();
    CHECK(f.packs() == "0");
    CHECK(f.definitions() == "0");
}

TEST_CASE("pack store[pg]: a failure part way leaves neither the pack nor its definitions",
          "[pg][outbound_pack_store]") {
    // Catches: a pack row that stays when its definitions could not be written.
    Fixture f;
    // The second definition row is refused, after the pack row and the first definition went in.
    f.sql(std::string{"CREATE FUNCTION "} + kS +
          ".refuse_second() RETURNS trigger LANGUAGE plpgsql "
          "AS $$ BEGIN IF NEW.definition_id = 'ping' THEN RAISE EXCEPTION 'refused'; END IF; "
          "RETURN NEW; END $$");
    f.sql(std::string{"CREATE TRIGGER refuse_second BEFORE INSERT ON "} + kS +
          ".definition FOR EACH ROW EXECUTE FUNCTION " + kS + ".refuse_second()");
    const auto bytes = pack_text("example_api", 1);
    const auto r = f.store->record_shipped("a.json", bytes, "build-one");
    CHECK(fault_of(r) == Fault::Database);
    CHECK(f.packs() == "0");
    CHECK(f.definitions() == "0");
    // Nothing is left behind that would make the next call a comparison.
    f.sql(std::string{"DROP TRIGGER refuse_second ON "} + kS + ".definition");
    const auto again = f.store->record_shipped("a.json", bytes, "build-one");
    REQUIRE(again.has_value());
    CHECK(again->state == State::Added);
    CHECK(f.definitions() == "2");
}

TEST_CASE("pack store[pg]: the database refuses to change or remove a row in either table",
          "[pg][outbound_pack_store]") {
    Fixture f;
    REQUIRE(
        f.store->record_shipped("a.json", pack_text("example_api", 1), "build-one").has_value());
    // A pack row with no definition, so that only the trigger can refuse a delete of it.
    f.sql(insert_pack_sql("bare", 1, "shipped", "", text_bytes("bare pack")));
    const auto before = f.everything();
    const std::string pack = std::string{kS} + ".pack";
    const std::string def = std::string{kS} + ".definition";
    for (const std::string& sql : std::vector<std::string>{
             "UPDATE " + pack + " SET recorded_build = 'x'", "UPDATE " + pack + " SET name = name",
             "UPDATE " + def + " SET effect = effect", "UPDATE " + def + " SET effect = 'read'",
             "DELETE FROM " + pack + " WHERE name = 'bare'", "DELETE FROM " + def,
             "DELETE FROM " + pack, "TRUNCATE " + def, "TRUNCATE " + pack + ", " + def,
             "TRUNCATE " + pack + ", " + def + " CASCADE"}) {
        INFO(sql);
        CHECK(sql_refused(f.dsn(), sql));
    }
    CHECK(f.everything() == before);
}

TEST_CASE("pack store[pg]: each table refuses a change or a removal on its own",
          "[pg][outbound_pack_store]") {
    // Catches: a trigger missing on one table that the other table hides.
    const std::string pack = std::string{kS} + ".pack";
    const std::string def = std::string{kS} + ".definition";
    SECTION("the pack table, with the definition table's triggers off") {
        Fixture f;
        REQUIRE(f.store->record_shipped("a.json", pack_text("example_api", 1), "b").has_value());
        f.sql(insert_pack_sql("bare", 1, "shipped", "", text_bytes("bare pack")));
        f.sql("ALTER TABLE " + def + " DISABLE TRIGGER USER");
        const auto before = f.everything();
        CHECK(sql_refused(f.dsn(), "UPDATE " + pack + " SET recorded_build = 'x'"));
        CHECK(sql_refused(f.dsn(), "DELETE FROM " + pack + " WHERE name = 'bare'"));
        // The two tables together: the pack table's own trigger is what refuses.
        CHECK(sql_refused(f.dsn(), "TRUNCATE " + pack + ", " + def));
        CHECK(f.everything() == before);
    }
    SECTION("the definition table, with the pack table's triggers off") {
        Fixture f;
        REQUIRE(f.store->record_shipped("a.json", pack_text("example_api", 1), "b").has_value());
        f.sql("ALTER TABLE " + pack + " DISABLE TRIGGER USER");
        const auto before = f.everything();
        CHECK(sql_refused(f.dsn(), "UPDATE " + def + " SET effect = 'read'"));
        CHECK(sql_refused(f.dsn(), "DELETE FROM " + def));
        CHECK(sql_refused(f.dsn(), "TRUNCATE " + def));
        CHECK(f.everything() == before);
    }
    SECTION("an empty table refuses a truncate too") {
        Fixture f;
        CHECK(sql_refused(f.dsn(), "TRUNCATE " + def));
        CHECK(sql_refused(f.dsn(), "TRUNCATE " + pack + ", " + def));
    }
}

TEST_CASE("pack store[pg]: the database refuses a pack row that does not hold together",
          "[pg][outbound_pack_store]") {
    Fixture f;
    const auto content = text_bytes("some pack bytes");
    const std::string pack = std::string{kS} + ".pack";
    // Each row has its own bytes, so none is refused for a repeated digest.
    // The digest of other bytes.
    CHECK(sql_refused(f.dsn(), insert_pack_sql("n1", 1, "shipped", "", content,
                                               "sha256(" + text_bytes("other bytes") + ")")));
    // A digest of the wrong length.
    CHECK(
        sql_refused(f.dsn(), insert_pack_sql("n2", 1, "shipped", "", content,
                                             "substring(sha256(" + content + ") from 1 for 31)")));
    // Content outside 1 to 1 MiB.
    CHECK(sql_refused(f.dsn(), insert_pack_sql("n3", 1, "shipped", "", "''::bytea")));
    CHECK(sql_refused(f.dsn(), insert_pack_sql("n4", 1, "shipped", "",
                                               "convert_to(repeat('a', 1048577), 'UTF8')")));
    // A shipped pack with a recorder, an imported one without.
    CHECK(sql_refused(f.dsn(),
                      insert_pack_sql("n5", 1, "shipped", "someone", text_bytes("bytes 5"))));
    CHECK(sql_refused(f.dsn(), insert_pack_sql("n6", 1, "imported", "", text_bytes("bytes 6"))));
    // A source of another name, with a recorder so that only the name is wrong.
    CHECK(sql_refused(f.dsn(),
                      insert_pack_sql("n7", 1, "bundled", "someone", text_bytes("bytes 7"))));
    CHECK(sql_refused(f.dsn(),
                      insert_pack_sql("n8", 1, "Shipped", "someone", text_bytes("bytes 8"))));
    // A version, a registry version or a pack format below one.
    CHECK(sql_refused(f.dsn(), insert_pack_sql("n9", 0, "shipped", "", text_bytes("bytes 9"))));
    CHECK(sql_refused(f.dsn(),
                      insert_pack_sql("n10", 1, "shipped", "", text_bytes("bytes 10"), "", 1, 0)));
    // A pack format below one.
    CHECK(sql_refused(f.dsn(),
                      insert_pack_sql("n11", 1, "shipped", "", text_bytes("bytes 11"), "", 0)));
    CHECK(f.packs() == "0");
    // The limits themselves are accepted: one byte, and exactly one MiB.
    f.sql(insert_pack_sql("ok1", 1, "shipped", "", "convert_to('x', 'UTF8')"));
    f.sql(insert_pack_sql("ok2", 1, "shipped", "", "convert_to(repeat('a', 1048576), 'UTF8')"));
    f.sql(insert_pack_sql("ok3", 1, "imported", "someone", content));
    CHECK(f.packs() == "3");
}

TEST_CASE("pack store[pg]: the database refuses a second row for one version and a repeated digest",
          "[pg][outbound_pack_store]") {
    Fixture f;
    f.sql(insert_pack_sql("same", 1, "shipped", "", text_bytes("one")));
    // The same source, name and version with other bytes.
    CHECK(sql_refused(f.dsn(), insert_pack_sql("same", 1, "shipped", "", text_bytes("two"))));
    // The same bytes under another name or another source.
    CHECK(sql_refused(f.dsn(), insert_pack_sql("other", 1, "shipped", "", text_bytes("one"))));
    CHECK(sql_refused(f.dsn(),
                      insert_pack_sql("other", 1, "imported", "someone", text_bytes("one"))));
    // The same name and version from another source is another row.
    f.sql(insert_pack_sql("same", 1, "imported", "someone", text_bytes("three")));
    CHECK(f.packs() == "2");
}

TEST_CASE("pack store[pg]: the database refuses a definition row that does not hold together",
          "[pg][outbound_pack_store]") {
    Fixture f;
    f.sql(insert_pack_sql("host", 1, "shipped", "", text_bytes("host pack")));
    const std::string id = "(SELECT id FROM " + std::string{kS} + ".pack WHERE name = 'host')";
    const auto insert = [&](const std::string& pack_id, const std::string& def_id,
                            const std::string& position, const std::string& effect,
                            const std::string& cls) {
        return std::string{"INSERT INTO "} + kS +
               ".definition (pack_id, definition_id, position, "
               "effect, guarantee_class) VALUES (" +
               pack_id + ", " + quote(def_id) + ", " + position + ", " + quote(effect) + ", " +
               quote(cls) + ")";
    };
    f.sql(insert(id, "a", "0", "mutation", "receiver_dedup"));
    // The same id, the same position, a pack that is not there, an effect or class outside the
    // list.
    CHECK(sql_refused(f.dsn(), insert(id, "a", "1", "read", "none")));
    CHECK(sql_refused(f.dsn(), insert(id, "b", "0", "read", "none")));
    CHECK(sql_refused(f.dsn(), insert("-1", "c", "2", "read", "none")));
    CHECK(sql_refused(f.dsn(), insert(id, "d", "2", "write", "none")));
    CHECK(sql_refused(f.dsn(), insert(id, "e", "2", "read", "other")));
    // The two lists are accepted as they stand.
    f.sql(insert(id, "f", "1", "read", "none"));
    f.sql(insert(id, "g", "2", "mutation", "probe_reconcile"));
    f.sql(insert(id, "h", "3", "read", ""));
    CHECK(f.definitions() == "4");
}

TEST_CASE("pack store[pg]: an imported row with a shipped name and version does not block the "
          "shipped pack",
          "[pg][outbound_pack_store]") {
    Fixture f;
    f.sql(insert_pack_sql("example_api", 1, "imported", "someone", text_bytes("imported bytes")));
    const auto bytes = pack_text("example_api", 1);
    const auto r = f.store->record_shipped("a.json", bytes, "build-one");
    REQUIRE(r.has_value());
    CHECK(r->state == State::Added);
    CHECK(r->stored_digest == hex_of(bytes));
    CHECK(f.packs() == "2");
    CHECK(f.packs("source = 'shipped'") == "1");
    CHECK(f.packs("source = 'imported' AND recorded_by = 'someone'") == "1");
    LogCapture log;
    CHECK(record_shipped_packs(*f.store, Embedded{{"a.json", bytes}}, "build-one", f.metrics));
    CHECK(f.metrics.gauge(kStoredPackMismatchMetric).value() == 0);
    CHECK_FALSE(has(log.text(), "[error]"));
}

TEST_CASE("pack store[pg]: the same name and version with other bytes is a mismatch, and nothing "
          "is written",
          "[pg][outbound_pack_store]") {
    Fixture f;
    const auto stored_copy = pack_text("example_api", 1, 300);
    const auto program = pack_text("example_api", 1, 200);
    REQUIRE(f.store->record_shipped("a.json", stored_copy, "build-one").has_value());
    const auto before = f.everything();
    const auto r = f.store->record_shipped("a.json", program, "build-two");
    REQUIRE(r.has_value());
    CHECK(r->state == State::Mismatch);
    CHECK(r->name == "example_api");
    CHECK(r->version == 1);
    CHECK(r->shipped_digest == hex_of(program));
    CHECK(r->stored_digest == hex_of(stored_copy));
    CHECK(r->shipped_digest != r->stored_digest);
    CHECK(f.everything() == before);
}

TEST_CASE("pack store[pg]: the row of the version is the one compared when another row holds the "
          "server's bytes",
          "[pg][outbound_pack_store]") {
    // Catches: a look-up that lets the row holding the digest win over the row of the version, or
    // that reads the flag of the wrong row: the stored digest would then be empty or the server's.
    Fixture f;
    const auto stored_copy = pack_text("example_api", 1, 300);
    const auto program = pack_text("example_api", 1, 200);
    REQUIRE(f.store->record_shipped("a.json", stored_copy, "build-one").has_value());
    f.sql(insert_pack_sql("renamed", 9, "imported", "someone", text_bytes(program)));
    const auto before = f.everything();
    const auto r = f.store->record_shipped("a.json", program, "build-two");
    REQUIRE(r.has_value());
    CHECK(r->state == State::Mismatch);
    CHECK(r->stored_digest == hex_of(stored_copy));
    CHECK(f.everything() == before);
}

TEST_CASE("pack store[pg]: stored bytes that were altered under the same digest are a mismatch",
          "[pg][outbound_pack_store]") {
    Fixture f;
    const auto bytes = pack_text("example_api", 1);
    REQUIRE(f.store->record_shipped("a.json", bytes, "build-one").has_value());
    // The owner's route round the database's own guards.
    f.trigger_and_checks_off();
    f.sql(std::string{"UPDATE "} + kS + ".pack SET content = " + text_bytes("STORED-ONLY-MARKER"));
    // A comparison of digests alone would call this the stored version.
    CHECK(f.value(std::string{"SELECT encode(digest, 'hex') FROM "} + kS + ".pack") ==
          hex_of(bytes));
    const auto r = f.store->record_shipped("a.json", bytes, "build-one");
    REQUIRE(r.has_value());
    CHECK(r->state == State::Mismatch);
    CHECK(r->shipped_digest == hex_of(bytes));
    CHECK(r->stored_digest == hex_of(bytes));
}

TEST_CASE("pack store[pg]: a stored digest that is not the server's is a mismatch even when the "
          "bytes are equal",
          "[pg][outbound_pack_store]") {
    Fixture f;
    const auto bytes = pack_text("example_api", 1);
    REQUIRE(f.store->record_shipped("a.json", bytes, "build-one").has_value());
    f.trigger_and_checks_off();
    f.sql(std::string{"UPDATE "} + kS + ".pack SET digest = sha256(" + text_bytes("elsewhere") +
          ")");
    const auto r = f.store->record_shipped("a.json", bytes, "build-one");
    REQUIRE(r.has_value());
    CHECK(r->state == State::Mismatch);
    CHECK(r->shipped_digest == hex_of(bytes));
    CHECK(r->stored_digest == hex_of("elsewhere"));
}

TEST_CASE("pack store[pg]: the server's bytes held by an imported entry are a mismatch with no "
          "stored digest",
          "[pg][outbound_pack_store]") {
    const auto bytes = pack_text("example_api", 1);
    // The same bytes brought in by a person, under another name and under the pack's own: an
    // imported row is never the shipped version's row.
    for (const auto& [name, version] :
         {std::pair{std::string{"renamed"}, 9}, std::pair{std::string{"example_api"}, 1}}) {
        INFO("imported as " << name << " " << version);
        Fixture f;
        f.sql(insert_pack_sql(name, version, "imported", "someone", text_bytes(bytes)));
        const auto before = f.everything();
        const auto r = f.store->record_shipped("a.json", bytes, "build-one");
        REQUIRE(r.has_value());
        CHECK(r->state == State::Mismatch);
        CHECK(r->name == "example_api");
        CHECK(r->version == 1);
        CHECK(r->shipped_digest == hex_of(bytes));
        CHECK(r->stored_digest.empty());
        CHECK(f.everything() == before);
    }
}

TEST_CASE("pack store[pg]: a mismatch is counted, logged by name and both digests, and the start "
          "goes on",
          "[pg][outbound_pack_store]") {
    Fixture f;
    const auto stored_a = pack_text("pack_a", 1, 300);
    const auto program_a = pack_text("pack_a", 1, 200);
    const auto program_b = pack_text("pack_b", 4);
    const auto bytes_c = pack_text("pack_c", 1);
    REQUIRE(f.store->record_shipped("a.json", stored_a, "build-one").has_value());
    // pack_c's bytes sit under an imported entry, and pack_b is not stored yet.
    f.sql(insert_pack_sql("elsewhere", 5, "imported", "someone", text_bytes(bytes_c)));
    LogCapture log;
    const Embedded embedded{{"a.json", program_a}, {"b.json", program_b}, {"c.json", bytes_c}};
    CHECK(record_shipped_packs(*f.store, embedded, "build-two", f.metrics));
    CHECK(f.metrics.gauge(kStoredPackMismatchMetric).value() == 2);
    // The name and type the alert rule and the metrics page use.
    const auto exposition = f.metrics.serialize();
    CHECK(has(exposition, "# HELP yuzu_server_outbound_stored_pack_mismatch "));
    CHECK(has(exposition, "# TYPE yuzu_server_outbound_stored_pack_mismatch gauge"));
    CHECK(has(exposition, "\nyuzu_server_outbound_stored_pack_mismatch 2"));
    const auto text = log.text();
    CHECK(has(text, "[error] OutboundPackStore: the stored copy of pack pack_a version 1"));
    CHECK(has(text, "pack_a"));
    CHECK(has(text, hex_of(stored_a)));
    CHECK(has(text, hex_of(program_a)));
    CHECK(has(text, "the stored copy of pack pack_c version 1"));
    CHECK(has(text, "stored digest none, server digest " + hex_of(bytes_c)));
    // No pack bytes: not a text of either copy.
    CHECK_FALSE(has(text, "Example API guide"));
    CHECK_FALSE(has(text, "Idempotency-Key"));
    // The pack that matched nothing yet is recorded: a mismatch stops no other pack.
    CHECK(f.packs("name = 'pack_b' AND recorded_build = 'build-two'") == "1");
    CHECK(f.packs("name = 'pack_a'") == "1");
    CHECK(f.packs("name = 'pack_c'") == "0");
    // A later start on a database that holds no mismatch sets the gauge back to 0.
    Fixture clean;
    CHECK(record_shipped_packs(*clean.store, Embedded{{"b.json", program_b}}, "build-two",
                               f.metrics));
    CHECK(f.metrics.gauge(kStoredPackMismatchMetric).value() == 0);
}

TEST_CASE("pack store[pg]: a log line of a mismatch holds no byte of the stored or shipped pack",
          "[pg][outbound_pack_store]") {
    Fixture f;
    const auto bytes = pack_text("example_api", 1);
    REQUIRE(f.store->record_shipped("a.json", bytes, "build-one").has_value());
    f.trigger_and_checks_off();
    f.sql(std::string{"UPDATE "} + kS +
          ".pack SET content = " + text_bytes("STORED-ONLY-MARKER-77"));
    LogCapture log;
    CHECK(record_shipped_packs(*f.store, Embedded{{"a.json", bytes}}, "build-one", f.metrics));
    const auto text = log.text();
    CHECK(f.metrics.gauge(kStoredPackMismatchMetric).value() == 1);
    CHECK(has(text, "example_api"));
    CHECK(has(text, hex_of(bytes)));
    CHECK_FALSE(has(text, "STORED-ONLY-MARKER-77"));
    CHECK_FALSE(has(text, "Example API guide"));
    CHECK_FALSE(has(text, "path_segments"));
}

TEST_CASE("pack store[pg]: a pack that matches is not counted, and the count is of packs",
          "[pg][outbound_pack_store]") {
    // Catches: a gauge that counts every pack, or only the first.
    Fixture f;
    const auto a = pack_text("pack_a", 1);
    const auto b = pack_text("pack_b", 1);
    const auto c = pack_text("pack_c", 1);
    REQUIRE(f.store->record_shipped("a.json", a, "x").has_value());
    REQUIRE(f.store->record_shipped("b.json", b, "x").has_value());
    f.trigger_and_checks_off();
    f.sql(std::string{"UPDATE "} + kS + ".pack SET content = " + text_bytes("changed") +
          " WHERE name = 'pack_b'");
    CHECK(record_shipped_packs(*f.store, Embedded{{"a.json", a}, {"b.json", b}, {"c.json", c}}, "x",
                               f.metrics));
    CHECK(f.metrics.gauge(kStoredPackMismatchMetric).value() == 1);
}

TEST_CASE("pack store[pg]: a database fault is Database, and the start call returns false",
          "[pg][outbound_pack_store]") {
    const auto bytes = pack_text("example_api", 1);
    const Embedded embedded{{"a.json", bytes}};
    SECTION("the pool has no connection to give") {
        Fixture f(1);
        auto held = f.pool->acquire();
        REQUIRE(static_cast<bool>(held));
        const auto r = f.store->record_shipped("a.json", bytes, "build-one");
        CHECK(fault_of(r) == Fault::Database);
        LogCapture log;
        CHECK_FALSE(record_shipped_packs(*f.store, embedded, "build-one", f.metrics));
        // A fault is not a mismatch: no mismatch line, and the gauge stays 0.
        CHECK_FALSE(has(log.text(), "the stored copy of pack"));
        CHECK(f.metrics.gauge(kStoredPackMismatchMetric).value() == 0);
        held.reset();
        CHECK(f.packs() == "0");
        // The fault is not remembered.
        const auto later = f.store->record_shipped("a.json", bytes, "build-one");
        REQUIRE(later.has_value());
        CHECK(later->state == State::Added);
    }
    SECTION("a table is gone after the store opened") {
        Fixture f;
        f.sql(std::string{"DROP TABLE "} + kS + ".definition; DROP TABLE " + kS + ".pack");
        const auto r = f.store->record_shipped("a.json", bytes, "build-one");
        CHECK(fault_of(r) == Fault::Database);
        CHECK_FALSE(record_shipped_packs(*f.store, embedded, "build-one", f.metrics));
    }
    SECTION("only the definition table is gone") {
        Fixture f;
        f.sql(std::string{"DROP TABLE "} + kS + ".definition");
        const auto r = f.store->record_shipped("a.json", bytes, "build-one");
        CHECK(fault_of(r) == Fault::Database);
        // The pack row did not stay behind.
        CHECK(f.packs() == "0");
    }
    SECTION("the commit is refused") {
        Fixture f;
        // A deferred constraint trigger fails at COMMIT, after both inserts have answered.
        f.sql(std::string{"CREATE FUNCTION "} + kS +
              ".fail_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION "
              "'commit refused'; END $$");
        f.sql(std::string{"CREATE CONSTRAINT TRIGGER fail_commit AFTER INSERT ON "} + kS +
              ".pack DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION " + kS +
              ".fail_commit()");
        LogCapture log;
        const auto r = f.store->record_shipped("a.json", bytes, "build-one");
        CHECK(fault_of(r) == Fault::Database);
        // The line carries the first line of the database's text, as every failed statement's does.
        CHECK(has(log.text(), "example_api 1: commit failed: "));
        CHECK(has(log.text(), "commit refused"));
        CHECK_FALSE(record_shipped_packs(*f.store, embedded, "build-one", f.metrics));
        CHECK(f.packs() == "0");
        CHECK(f.definitions() == "0");
    }
    SECTION("the backend is killed in the middle of the write") {
        Fixture f;
        f.sql(std::string{"CREATE FUNCTION "} + kS +
              ".kill_me() RETURNS trigger LANGUAGE plpgsql "
              "AS $$ BEGIN PERFORM pg_terminate_backend(pg_backend_pid()); PERFORM pg_sleep(2); "
              "RETURN NEW; END $$");
        f.sql(std::string{"CREATE TRIGGER kill_me BEFORE INSERT ON "} + kS +
              ".pack FOR EACH ROW EXECUTE FUNCTION " + kS + ".kill_me()");
        const auto r = f.store->record_shipped("a.json", bytes, "build-one");
        CHECK(fault_of(r) == Fault::Database);
        CHECK_FALSE(record_shipped_packs(*f.store, embedded, "build-one", f.metrics));
        f.sql(std::string{"DROP TRIGGER kill_me ON "} + kS + ".pack");
        CHECK(f.packs() == "0");
        // The pool does not keep the dead connection: a later call works.
        std::optional<State> state;
        for (int attempt = 0; attempt < 3 && state != State::Added; ++attempt)
            state = state_of(f.store->record_shipped("a.json", bytes, "build-one"));
        CHECK(state == State::Added);
    }
}

TEST_CASE("pack store[pg]: a database written by another build keeps its build string, and a "
          "restored one without rows records with this build's",
          "[pg][outbound_pack_store]") {
    Fixture f;
    const auto a = pack_text("pack_a", 1);
    const auto b = pack_text("pack_b", 1);
    REQUIRE(f.store->record_shipped("a.json", a, "build-one").has_value());
    REQUIRE(f.store->record_shipped("b.json", b, "build-one").has_value());
    // This build starts on that database: nothing is written, nothing is a mismatch.
    CHECK(record_shipped_packs(*f.store, Embedded{{"a.json", a}, {"b.json", b}}, "build-two",
                               f.metrics));
    CHECK(f.metrics.gauge(kStoredPackMismatchMetric).value() == 0);
    CHECK(f.packs("recorded_build = 'build-one'") == "2");
    CHECK(f.packs("recorded_build = 'build-two'") == "0");
    // A copy of the database that has lost one pack's rows: the next start records it again.
    f.sql(std::string{"ALTER TABLE "} + kS + ".pack DISABLE TRIGGER USER; ALTER TABLE " + kS +
          ".definition DISABLE TRIGGER USER");
    f.sql(std::string{"DELETE FROM "} + kS + ".definition WHERE pack_id = (SELECT id FROM " + kS +
          ".pack WHERE name = 'pack_b')");
    f.sql(std::string{"DELETE FROM "} + kS + ".pack WHERE name = 'pack_b'");
    CHECK(record_shipped_packs(*f.store, Embedded{{"a.json", a}, {"b.json", b}}, "build-two",
                               f.metrics));
    CHECK(f.packs("name = 'pack_a' AND recorded_build = 'build-one'") == "1");
    CHECK(f.packs("name = 'pack_b' AND recorded_build = 'build-two'") == "1");
    CHECK(f.value(std::string{"SELECT count(*) FROM "} + kS + ".definition d JOIN " + kS +
                  ".pack p ON p.id = d.pack_id WHERE p.name = 'pack_b'") == "2");
    CHECK(f.metrics.gauge(kStoredPackMismatchMetric).value() == 0);
}

TEST_CASE("pack store[pg]: the start call records every pack, and a pack that cannot be parsed "
          "fails it",
          "[pg][outbound_pack_store]") {
    Fixture f;
    const Embedded good{{"a.json", pack_text("pack_a", 1)}, {"b.json", pack_text("pack_b", 2)}};
    CHECK(record_shipped_packs(*f.store, good, "build-one", f.metrics));
    CHECK(f.packs() == "2");
    CHECK(f.definitions() == "4");
    CHECK(f.metrics.gauge(kStoredPackMismatchMetric).value() == 0);
    Fixture g;
    const Embedded bad{{"a.json", pack_text("pack_a", 1)},
                       {"b.json", "not json"},
                       {"c.json", pack_text("pack_c", 1)}};
    CHECK_FALSE(record_shipped_packs(*g.store, bad, "build-one", g.metrics));
    // The pack before the bad one is recorded whole; the bad one and those after it are not, and
    // nothing is a mismatch.
    CHECK(g.packs() == "1");
    CHECK(g.definitions() == "2");
    CHECK(g.metrics.gauge(kStoredPackMismatchMetric).value() == 0);
}

TEST_CASE("pack store[pg]: an id sequence behind the stored ids is a database fault, not a "
          "mismatch",
          "[pg][outbound_pack_store]") {
    // Catches: a store that reads "the insert stored no row" as "the bytes are under another
    // entry". Such a store would answer the first call below with Mismatch and no stored digest,
    // the start call would return true and the gauge would be 1.
    Fixture f;
    const auto a = pack_text("pack_a", 1);
    const auto b = pack_text("pack_b", 1);
    REQUIRE(f.store->record_shipped("a.json", a, "build-one").has_value());
    // The next id is the one pack_a holds, as after a restore of the rows without the sequence.
    // A refused insert still draws an id (a sequence is not rolled back), so each block that needs
    // the fault sets the sequence back first.
    const auto sequence_behind = [&] {
        f.sql(std::string{"SELECT setval(pg_get_serial_sequence('"} + kS +
              ".pack', 'id'), 1, false)");
    };
    sequence_behind();
    const auto before = f.everything();
    {
        LogCapture log;
        CHECK(fault_of(f.store->record_shipped("b.json", b, "build-one")) == Fault::Database);
        CHECK(has(log.text(),
                  "OutboundPackStore: pack_b 1: the insert stored no row, and no row holds this "
                  "version or these bytes; check that the sequence of pack.id is not behind the "
                  "stored ids"));
        CHECK_FALSE(has(log.text(), "the stored copy of pack"));
    }
    CHECK(f.everything() == before);
    sequence_behind();
    {
        // The start call: pack_a is found, pack_b is the fault, and nothing is counted.
        LogCapture log;
        CHECK_FALSE(record_shipped_packs(*f.store, Embedded{{"a.json", a}, {"b.json", b}},
                                         "build-one", f.metrics));
        CHECK(has(log.text(), "b.json: not recorded (database)"));
        CHECK_FALSE(has(log.text(), "the stored copy of pack"));
    }
    CHECK(f.metrics.gauge(kStoredPackMismatchMetric).value() == 0);
    CHECK(f.packs() == "1");
    CHECK(f.definitions() == "2");
    // The refused call used id 1, so the next call gets id 2, which is free: a gap of one heals
    // itself.
    const auto later = f.store->record_shipped("b.json", b, "build-one");
    REQUIRE(later.has_value());
    CHECK(later->state == State::Added);
    CHECK(f.packs() == "2");
    CHECK(f.value(std::string{"SELECT string_agg(id::text, ',' ORDER BY id) FROM "} + kS +
                  ".pack") == "1,2");
}

TEST_CASE("pack store[pg]: a start whose packs are all stored takes no lock",
          "[pg][outbound_pack_store]") {
    // Catches: a start that inserts before it reads, and so waits for a table lock when nothing is
    // to be stored.
    Fixture f;
    const auto a = pack_text("pack_a", 1);
    const auto b = pack_text("pack_b", 1);
    const Embedded stored{{"a.json", a}, {"b.json", b}};
    REQUIRE(record_shipped_packs(*f.store, stored, "build-one", f.metrics));
    // A pool whose lock wait is short, so a call that does wait fails in a moment and cannot hang.
    PgPool quick{{.conninfo = f.dsn(), .size = 2, .lock_timeout_ms = 1500}};
    OutboundPackStore store{quick};
    REQUIRE(store.is_open());
    PgConn holder{PQconnectdb(f.dsn().c_str())};
    REQUIRE(PQstatus(holder.get()) == CONNECTION_OK);
    {
        PgResult begin{PQexec(holder.get(), "BEGIN")};
        REQUIRE(begin.ok());
        const auto lock = std::string{"LOCK TABLE "} + kS + ".pack IN SHARE MODE";
        PgResult locked{PQexec(holder.get(), lock.c_str())};
        REQUIRE(locked.ok());
    }
    // The lock refuses an insert: the control that this case can fail.
    CHECK(fault_of(store.record_shipped("c.json", pack_text("pack_c", 1), "build-two")) ==
          Fault::Database);
    CHECK(record_shipped_packs(store, stored, "build-two", f.metrics));
    CHECK(f.metrics.gauge(kStoredPackMismatchMetric).value() == 0);
    PgResult rollback{PQexec(holder.get(), "ROLLBACK")};
    CHECK(f.packs() == "2");
}

TEST_CASE("pack store[pg]: a start that stores nothing new uses no id, and a new pack uses one",
          "[pg][outbound_pack_store]") {
    Fixture f;
    const auto sequence = [&] {
        return f.value(std::string{"SELECT last_value || ':' || is_called FROM "} + kS +
                       ".pack_id_seq");
    };
    const auto stored_a = pack_text("pack_a", 1, 300);
    const auto program_a = pack_text("pack_a", 1, 200);
    const auto b = pack_text("pack_b", 1);
    const auto held_c = pack_text("pack_c", 1);
    REQUIRE(f.store->record_shipped("a.json", stored_a, "build-one").has_value());
    REQUIRE(f.store->record_shipped("b.json", b, "build-one").has_value());
    f.sql(insert_pack_sql("elsewhere", 5, "imported", "someone", text_bytes(held_c)));
    const auto before = sequence();
    // Stored and equal (pack_b), stored with other bytes (pack_a), bytes under another entry
    // (pack_c).
    CHECK(record_shipped_packs(*f.store,
                               Embedded{{"a.json", program_a}, {"b.json", b}, {"c.json", held_c}},
                               "build-two", f.metrics));
    CHECK(f.metrics.gauge(kStoredPackMismatchMetric).value() == 2);
    CHECK(sequence() == before);
    // The control: a pack that is stored uses an id, so the figure above is a reading.
    REQUIRE(f.store->record_shipped("d.json", pack_text("pack_d", 1), "build-two").has_value());
    CHECK(sequence() != before);
}

TEST_CASE("pack store[pg]: a call that waits for another server's uncommitted row ends as "
          "AlreadyStored",
          "[pg][outbound_pack_store]") {
    // Catches: a transaction that is not READ COMMITTED (under a database default of repeatable
    // read the wait ends in a serialization failure), and a call that compares the row it saw
    // before the wait instead of the one committed.
    for (const bool repeatable : {false, true}) {
        INFO((repeatable ? "the database default is repeatable read"
                         : "the database default is read committed"));
        Fixture f;
        if (repeatable)
            f.sql("DO $$ BEGIN EXECUTE format('ALTER DATABASE %I SET "
                  "default_transaction_isolation = ''repeatable read''', current_database()); END "
                  "$$");
        // New connections carry the database default.
        PgPool pool{{.conninfo = f.dsn(), .size = 2}};
        OutboundPackStore store{pool};
        REQUIRE(store.is_open());
        const auto bytes = pack_text("raced", 1);
        PgConn holder{PQconnectdb(f.dsn().c_str())};
        REQUIRE(PQstatus(holder.get()) == CONNECTION_OK);
        {
            PgResult begin{PQexec(holder.get(), "BEGIN")};
            REQUIRE(begin.ok());
            const auto insert = insert_pack_sql("raced", 1, "shipped", "", text_bytes(bytes));
            PgResult row{PQexec(holder.get(), insert.c_str())};
            REQUIRE(row.ok());
        }
        std::expected<PackRecord, Fault> r = std::unexpected(Fault::Database);
        bool waited = false;
        {
            // The second thread commits when a backend is seen waiting, or after 10 s.
            Together pair{[&] { r = store.record_shipped("a.json", bytes, "build-b"); },
                          [&] {
                              waited = lock_waiter_appears(f.dsn(), 10000);
                              PgResult done{PQexec(holder.get(), "COMMIT")};
                          }};
            pair.run();
        }
        CHECK(waited);
        REQUIRE(r.has_value());
        CHECK(r->state == State::AlreadyStored);
        CHECK(r->stored_digest == hex_of(bytes));
        CHECK(f.packs() == "1");
        // The row the other session wrote has no definitions, and this call wrote none.
        CHECK(f.definitions() == "0");
    }
}

TEST_CASE("pack store[pg]: a pack that matches is logged with its digest, and a mismatch is not",
          "[pg][outbound_pack_store]") {
    Fixture f;
    const auto a = pack_text("pack_a", 1);
    const auto b = pack_text("pack_b", 2, 300);
    const auto digest_a = hex_of(a);
    {
        LogCapture log;
        CHECK(record_shipped_packs(*f.store, Embedded{{"a.json", a}}, "build-one", f.metrics));
        CHECK(has(log.text(),
                  "[info] OutboundPackStore: pack pack_a version 1 recorded, digest " + digest_a));
        CHECK_FALSE(has(log.text(), "already recorded"));
    }
    REQUIRE(f.store->record_shipped("b.json", b, "build-one").has_value());
    {
        LogCapture log;
        CHECK(record_shipped_packs(*f.store,
                                   Embedded{{"a.json", a}, {"b.json", pack_text("pack_b", 2, 200)}},
                                   "build-two", f.metrics));
        CHECK(has(log.text(),
                  "[info] OutboundPackStore: pack pack_a version 1 already recorded, digest " +
                      digest_a));
        // The mismatch has its error line and no line that says it was recorded.
        CHECK(
            has(log.text(), "[error] OutboundPackStore: the stored copy of pack pack_b version 2"));
        CHECK_FALSE(has(log.text(), "pack pack_b version 2 recorded"));
        CHECK_FALSE(has(log.text(), "pack pack_b version 2 already recorded"));
    }
}

TEST_CASE("pack store[pg]: a write that goes wrong part way is a database fault and leaves nothing",
          "[pg][outbound_pack_store]") {
    const auto bytes = pack_text("example_api", 1);
    const auto last_id_sql = std::string{"SELECT last_value FROM "} + kS + ".pack_id_seq";
    SECTION("the insert returns an id that is not positive") {
        for (const char* first : {"-3", "0"}) {
            INFO(first);
            Fixture f;
            f.sql(std::string{"ALTER TABLE "} + kS + ".pack ALTER COLUMN id SET MINVALUE -10 " +
                  "RESTART WITH " + first);
            LogCapture log;
            CHECK(fault_of(f.store->record_shipped("a.json", bytes, "build-one")) ==
                  Fault::Database);
            CHECK(has(log.text(), "example_api 1: the insert returned a bad id"));
            CHECK(f.packs() == "0");
            CHECK(f.definitions() == "0");
        }
    }
    SECTION("the definitions insert stores fewer rows than the pack has") {
        Fixture f;
        // A row trigger that drops one definition row: the statement succeeds with one row of two.
        f.sql(std::string{"CREATE FUNCTION "} + kS +
              ".drop_ping() RETURNS trigger LANGUAGE plpgsql "
              "AS $$ BEGIN IF NEW.definition_id = 'ping' THEN RETURN NULL; END IF; RETURN NEW; "
              "END $$");
        f.sql(std::string{"CREATE TRIGGER drop_ping BEFORE INSERT ON "} + kS +
              ".definition FOR EACH ROW EXECUTE FUNCTION " + kS + ".drop_ping()");
        LogCapture log;
        CHECK(fault_of(f.store->record_shipped("a.json", bytes, "build-one")) == Fault::Database);
        CHECK(has(log.text(), "definition insert failed"));
        CHECK(f.packs() == "0");
        CHECK(f.definitions() == "0");
    }
    SECTION("the row just written does not read back equal") {
        Fixture f;
        f.trigger_and_checks_off();
        // After the insert, a trigger puts other bytes in the row (the guards are off for it).
        f.sql(std::string{"CREATE FUNCTION "} + kS +
              ".rewrite_content() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN UPDATE " + kS +
              ".pack SET content = convert_to('rewritten', 'UTF8') WHERE id = NEW.id; RETURN NULL; "
              "END $$");
        f.sql(std::string{"CREATE TRIGGER rewrite_content AFTER INSERT ON "} + kS +
              ".pack FOR EACH ROW EXECUTE FUNCTION " + kS + ".rewrite_content()");
        LogCapture log;
        CHECK(fault_of(f.store->record_shipped("a.json", bytes, "build-one")) == Fault::Database);
        CHECK(has(log.text(), "example_api 1: the stored row differs from the one just written"));
        CHECK_FALSE(has(log.text(), "the stored copy of pack"));
        CHECK(f.packs() == "0");
    }
    SECTION("two rows hold the version") {
        Fixture f;
        // The key is dropped after the store opened, so that two rows can share it.
        f.sql(std::string{"ALTER TABLE "} + kS +
              ".pack DROP CONSTRAINT pack_source_name_version_key");
        f.sql(insert_pack_sql("example_api", 1, "shipped", "", text_bytes("first row")));
        f.sql(insert_pack_sql("example_api", 1, "shipped", "", text_bytes("second row")));
        const auto last_id = f.value(last_id_sql);
        LogCapture log;
        CHECK(fault_of(f.store->record_shipped("a.json", bytes, "build-one")) == Fault::Database);
        CHECK(has(log.text(), "look-up failed"));
        CHECK_FALSE(has(log.text(), "the stored copy of pack"));
        CHECK(f.packs() == "2");
        // The first look-up is the fault: an insert would have used an id, rolled back or not.
        CHECK(f.value(last_id_sql) == last_id);
    }
    SECTION("two rows hold the digest") {
        Fixture f;
        f.sql(std::string{"ALTER TABLE "} + kS + ".pack DROP CONSTRAINT pack_digest_key");
        f.sql(insert_pack_sql("other_one", 1, "shipped", "", text_bytes(bytes)));
        f.sql(insert_pack_sql("other_two", 1, "shipped", "", text_bytes(bytes)));
        const auto last_id = f.value(last_id_sql);
        LogCapture log;
        CHECK(fault_of(f.store->record_shipped("a.json", bytes, "build-one")) == Fault::Database);
        CHECK(has(log.text(), "look-up failed"));
        CHECK(f.packs() == "2");
        // The first look-up is the fault: an insert would have used an id, rolled back or not.
        CHECK(f.value(last_id_sql) == last_id);
    }
}

namespace {

/// Rows of "table|name" for the triggers of the two tables.
std::vector<std::string> trigger_rows(const Fixture& f) {
    return lines_of(f.value(
        std::string{"SELECT c.relname || '|' || t.tgname FROM pg_trigger t JOIN pg_class c ON "
                    "c.oid = t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace WHERE "
                    "n.nspname = '"} +
        kS + "' AND NOT t.tgisinternal ORDER BY 1"));
}

std::pair<std::string, std::string> split_bar(const std::string& row) {
    const auto bar = row.find('|');
    REQUIRE(bar != std::string::npos);
    return {row.substr(0, bar), row.substr(bar + 1)};
}

/// Every key and check of the two tables: "table|name|type|definition".
std::vector<std::string> constraint_rows(const Fixture& f) {
    return lines_of(
        f.value(std::string{"SELECT c.conrelid::regclass::text || '|' || c.conname || '|' || "
                            "c.contype::text || '|' || pg_get_constraintdef(c.oid) FROM "
                            "pg_constraint c JOIN pg_namespace n "
                            "ON n.oid = c.connamespace WHERE n.nspname = '"} +
                kS + "' AND c.contype IN ('p','u','f','c') ORDER BY 1"));
}

/// A database damaged by `sql` and opened again: the store is closed and answers as a fault.
void require_closed_after(const std::string& what, const std::string& sql) {
    INFO(what);
    Fixture f;
    f.sql(sql);
    OutboundPackStore reopened{*f.pool};
    CHECK_FALSE(reopened.is_open());
    const auto r = reopened.record_shipped("a.json", pack_text("example_api", 1), "build-one");
    CHECK(fault_of(r) == Fault::Database);
}

const std::string kGuard = std::string{kS} + ".pack_store_refuse_change";

} // namespace

TEST_CASE("pack store[pg]: the schema has the triggers, keys and checks the probe is held to",
          "[pg][outbound_pack_store]") {
    // Catches: a case below that visits no trigger or key because the migration lost them.
    Fixture f;
    const auto triggers = trigger_rows(f);
    // Each table has a trigger for each of UPDATE, DELETE and TRUNCATE.
    for (const char* table : {"pack", "definition"}) {
        std::string defs;
        for (const auto& row : triggers)
            if (split_bar(row).first == table)
                defs +=
                    f.value("SELECT pg_get_triggerdef(t.oid) FROM pg_trigger t WHERE t.tgname = " +
                            quote(split_bar(row).second) + " AND t.tgrelid = '" + kS + "." + table +
                            "'::regclass") +
                    " ";
        INFO(table);
        CHECK(has(defs, "UPDATE"));
        CHECK(has(defs, "DELETE"));
        CHECK(has(defs, "TRUNCATE"));
    }
    CHECK(triggers.size() >= 4);
    CHECK(constraint_rows(f).size() >= 8);
}

TEST_CASE("pack store[pg]: a missing or switched-off trigger leaves the store closed",
          "[pg][outbound_pack_store]") {
    // Catches: a schema check that omits any one trigger.
    std::vector<std::string> rows;
    {
        Fixture probe;
        rows = trigger_rows(probe);
    }
    REQUIRE(rows.size() >= 4);
    for (const auto& row : rows) {
        const auto [table, name] = split_bar(row);
        const auto on = std::string{kS} + "." + table;
        require_closed_after("dropped " + row, "DROP TRIGGER " + name + " ON " + on);
        require_closed_after("disabled " + row, "ALTER TABLE " + on + " DISABLE TRIGGER " + name);
        require_closed_after("replica only " + row,
                             "ALTER TABLE " + on + " ENABLE REPLICA TRIGGER " + name);
    }
    require_closed_after("every trigger disabled", std::string{"ALTER TABLE "} + kS +
                                                       ".pack DISABLE TRIGGER USER; ALTER TABLE " +
                                                       kS + ".definition DISABLE TRIGGER USER");
}

TEST_CASE("pack store[pg]: a trigger that is not the migration's leaves the store closed",
          "[pg][outbound_pack_store]") {
    const std::string pack = std::string{kS} + ".pack";
    const std::string def = std::string{kS} + ".definition";
    // The migration's names, written here: a rename of any is a change of this case too.
    struct Table {
        std::string table;
        std::string when;
    };
    for (const auto& entry : {Table{pack, "OLD.id > 0"}, Table{def, "OLD.position >= 0"}}) {
        const std::string& table = entry.table;
        const std::string& when = entry.when;
        const auto base = table.substr(table.find('.') + 1);
        const auto recreate = [&](const std::string& event, const std::string& tail) {
            return "DROP TRIGGER " + base + "_no_change ON " + table + "; CREATE TRIGGER " + base +
                   "_no_change " + event + " ON " + table + " " + tail;
        };
        const auto run = " EXECUTE FUNCTION " + kGuard + "()";
        require_closed_after(
            base + ": a WHEN clause",
            recreate("BEFORE UPDATE OR DELETE", "FOR EACH ROW WHEN (" + when + ")" + run));
        require_closed_after(base + ": once for the statement",
                             recreate("BEFORE UPDATE OR DELETE", "FOR EACH STATEMENT" + run));
        require_closed_after(base + ": after the change",
                             recreate("AFTER UPDATE OR DELETE", "FOR EACH ROW" + run));
        require_closed_after(base + ": no delete", recreate("BEFORE UPDATE", "FOR EACH ROW" + run));
        require_closed_after(base + ": no update", recreate("BEFORE DELETE", "FOR EACH ROW" + run));
        require_closed_after(base + ": truncate after",
                             "DROP TRIGGER " + base + "_no_truncate ON " + table +
                                 "; CREATE TRIGGER " + base + "_no_truncate AFTER TRUNCATE ON " +
                                 table + " FOR EACH STATEMENT" + run);
        require_closed_after(base + ": an extra trigger",
                             "CREATE FUNCTION public.pack_test_noop() RETURNS trigger LANGUAGE "
                             "plpgsql AS $$ BEGIN RETURN NEW; END $$; CREATE TRIGGER extra BEFORE "
                             "INSERT ON " +
                                 table +
                                 " FOR EACH ROW EXECUTE FUNCTION "
                                 "public.pack_test_noop()");
    }
}

namespace {

/// What opening again a database damaged by `sql` logs; the store must stay closed.
std::string log_of_closed_after(const std::string& sql) {
    Fixture f;
    f.sql(sql);
    LogCapture log;
    OutboundPackStore reopened{*f.pool};
    CHECK_FALSE(reopened.is_open());
    return log.text();
}

} // namespace

TEST_CASE("pack store[pg]: the log names a trigger that is added, switched off or changed in mode",
          "[pg][outbound_pack_store]") {
    const std::string pack = std::string{kS} + ".pack";
    const std::string found = "OutboundPackStore: found but not expected (triggers): ";
    const std::string missing = "OutboundPackStore: missing or altered (triggers): ";
    SECTION("an added trigger is named and nothing is missing") {
        const auto text = log_of_closed_after(
            "CREATE FUNCTION public.pack_test_noop() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN "
            "RETURN NEW; END $$; CREATE TRIGGER extra BEFORE INSERT ON " +
            pack + " FOR EACH ROW EXECUTE FUNCTION public.pack_test_noop()");
        CHECK(has(text, found + "pack:extra:7:O:false"));
        CHECK_FALSE(has(text, "missing or altered"));
        CHECK(has(text, "the schema is not as the migration made it (triggers)"));
    }
    SECTION("a switched-off trigger is named as found and as missing") {
        const auto text =
            log_of_closed_after("ALTER TABLE " + pack + " DISABLE TRIGGER pack_no_change");
        CHECK(has(text, found + "pack:pack_no_change:27:D:true"));
        CHECK(has(text, missing + "pack:pack_no_change:27:O:true"));
    }
    SECTION("a trigger that fires always, and one that fires on a replica") {
        CHECK(has(
            log_of_closed_after("ALTER TABLE " + pack + " ENABLE ALWAYS TRIGGER pack_no_truncate"),
            found + "pack:pack_no_truncate:34:A:true"));
        CHECK(has(
            log_of_closed_after("ALTER TABLE " + pack + " ENABLE REPLICA TRIGGER pack_no_truncate"),
            found + "pack:pack_no_truncate:34:R:true"));
    }
    SECTION("a trigger limited to some columns is named as found and as missing") {
        // The same events and level as the migration's trigger, so only the column list differs.
        const std::string def = std::string{kS} + ".definition";
        const auto limited = [&](const std::string& table, const std::string& base,
                                 const std::string& column) {
            return "DROP TRIGGER " + base + "_no_change ON " + table + "; CREATE TRIGGER " + base +
                   "_no_change BEFORE UPDATE OF " + column + " OR DELETE ON " + table +
                   " FOR EACH ROW EXECUTE FUNCTION " + kGuard + "()";
        };
        const auto on_pack = log_of_closed_after(limited(pack, "pack", "name"));
        CHECK(has(on_pack, found + "pack:pack_no_change:27:O:false"));
        CHECK(has(on_pack, missing + "pack:pack_no_change:27:O:true"));
        const auto on_definition = log_of_closed_after(limited(def, "definition", "effect"));
        CHECK(has(on_definition, found + "definition:definition_no_change:27:O:false"));
        CHECK(has(on_definition, missing + "definition:definition_no_change:27:O:true"));
    }
    SECTION("a trigger switched off and on again passes") {
        // ENABLE TRIGGER puts the ordinary state back, as a restore that switches triggers off
        // while it loads rows does.
        Fixture f;
        f.sql("ALTER TABLE " + pack + " DISABLE TRIGGER USER; ALTER TABLE " + kS +
              ".definition DISABLE TRIGGER USER");
        f.sql("ALTER TABLE " + pack + " ENABLE TRIGGER USER; ALTER TABLE " + kS +
              ".definition ENABLE TRIGGER USER");
        OutboundPackStore reopened{*f.pool};
        CHECK(reopened.is_open());
    }
}

namespace {

/// An internal trigger of the foreign key, as the probe names it: by table and function.
struct ForeignKeyTrigger {
    std::string table;
    std::string name;
    std::string function;
    std::string state;
};

std::vector<ForeignKeyTrigger> foreign_key_triggers(const Fixture& f) {
    std::vector<ForeignKeyTrigger> out;
    for (auto row : lines_of(f.value(
             std::string{"SELECT t.relname || '|' || g.tgname || '|' || p.proname || '|' || "
                         "g.tgenabled::text FROM pg_trigger g JOIN pg_class t ON t.oid = "
                         "g.tgrelid JOIN pg_proc p ON p.oid = g.tgfoid WHERE g.tgconstraint = "
                         "(SELECT c.oid FROM pg_constraint c WHERE c.conname = "
                         "'definition_pack_id_fkey' AND c.conrelid = '"} +
             kS + ".definition'::regclass) ORDER BY t.relname, p.proname"))) {
        std::ranges::replace(row, '|', '\n');
        const auto parts = lines_of(row);
        REQUIRE(parts.size() == 4);
        out.push_back({parts[0], parts[1], parts[2], parts[3]});
    }
    return out;
}

std::string quote_ident(std::string_view name) {
    return "\"" + std::string{name} + "\"";
}

} // namespace

TEST_CASE("pack store[pg]: the foreign key has the four internal triggers the probe expects",
          "[pg][outbound_pack_store]") {
    // Catches: a probe whose expected table and function names are not what the database makes,
    // which would close every store; the case below that switches them off is skipped for a role
    // that is not a superuser, and this one is not.
    Fixture f;
    std::vector<std::string> seen;
    for (const auto& trigger : foreign_key_triggers(f))
        seen.push_back(trigger.table + ":" + trigger.function + ":" + trigger.state);
    CHECK(seen == std::vector<std::string>{
                      "definition:RI_FKey_check_ins:O", "definition:RI_FKey_check_upd:O",
                      "pack:RI_FKey_noaction_del:O", "pack:RI_FKey_noaction_upd:O"});
}

TEST_CASE("pack store[pg]: an internal trigger of the foreign key that is off or not ordinary "
          "leaves the store closed",
          "[pg][outbound_pack_store]") {
    // Catches: a schema check that does not look at the triggers that enforce the foreign key.
    // Changing an internal trigger needs a superuser. A role that is not one reports the case as
    // skipped, with the reason, and never as passed.
    Fixture f;
    const auto triggers = foreign_key_triggers(f);
    REQUIRE(triggers.size() == 4);
    struct Mode {
        std::string statement;
        std::string letter;
    };
    const std::vector<Mode> modes{
        {"DISABLE TRIGGER", "D"}, {"ENABLE REPLICA TRIGGER", "R"}, {"ENABLE ALWAYS TRIGGER", "A"}};
    for (const auto& trigger : triggers) {
        const auto on = std::string{kS} + "." + trigger.table;
        const auto label = trigger.table + ":" + trigger.function + ":";
        for (const auto& mode : modes) {
            INFO(label << " " << mode.statement);
            const auto error = sql_error(f.dsn(), "ALTER TABLE " + on + " " + mode.statement + " " +
                                                      quote_ident(trigger.name));
            if (has(error, "permission denied"))
                SKIP("the test role is not a superuser, so it cannot change an internal trigger: "
                     << error);
            REQUIRE(error.empty());
            {
                LogCapture log;
                OutboundPackStore reopened{*f.pool};
                CHECK_FALSE(reopened.is_open());
                CHECK(has(log.text(),
                          "OutboundPackStore: missing or altered (foreign key triggers): " + label +
                              "O"));
                CHECK(has(log.text(),
                          "OutboundPackStore: found but not expected (foreign key triggers): " +
                              label + mode.letter));
                CHECK(has(log.text(),
                          "the schema is not as the migration made it (foreign key triggers)"));
            }
            f.sql("ALTER TABLE " + on + " ENABLE TRIGGER " + quote_ident(trigger.name));
            OutboundPackStore restored{*f.pool};
            CHECK(restored.is_open());
        }
    }
    // A trigger that runs another function of pg_catalog is not the foreign key's.
    const auto& first = triggers.front();
    const auto swap = [&](const std::string& function) {
        return "UPDATE pg_trigger SET tgfoid = '" + quote_ident(function) +
               "'::regproc WHERE tgname = " + quote(first.name) + " AND tgrelid = '" + kS + "." +
               first.table + "'::regclass";
    };
    REQUIRE(sql_error(f.dsn(), swap("RI_FKey_cascade_del")).empty());
    {
        LogCapture log;
        OutboundPackStore reopened{*f.pool};
        CHECK_FALSE(reopened.is_open());
        CHECK(has(log.text(), "(foreign key triggers): " + first.table + ":RI_FKey_cascade_del:O"));
        CHECK(has(log.text(), "missing or altered (foreign key triggers): " + first.table + ":" +
                                  first.function + ":O"));
    }
    REQUIRE(sql_error(f.dsn(), swap(first.function)).empty());
    OutboundPackStore restored{*f.pool};
    CHECK(restored.is_open());
}

TEST_CASE("pack store[pg]: an internal trigger of the foreign key that runs a function of the same "
          "name outside pg_catalog leaves the store closed",
          "[pg][outbound_pack_store]") {
    // Catches: a probe that matches the function by name alone, so that a trigger repointed to a
    // function of another schema reads as the database's own. Pointing a trigger at another
    // function needs a superuser. A role that is not one reports the case as skipped, with the
    // reason, and never as passed.
    Fixture f;
    const auto triggers = foreign_key_triggers(f);
    REQUIRE(triggers.size() == 4);
    const auto& first = triggers.front();
    const std::string other = "yuzu_test_other_schema";
    const auto error = sql_error(
        f.dsn(), "CREATE SCHEMA " + other + "; CREATE FUNCTION " + other + "." +
                     quote_ident(first.function) +
                     "() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$");
    if (has(error, "permission denied"))
        SKIP("the test role cannot create a schema and a function: " << error);
    REQUIRE(error.empty());
    const auto point = [&](const std::string& function) {
        return "UPDATE pg_trigger SET tgfoid = '" + function +
               "'::regproc WHERE tgname = " + quote(first.name) + " AND tgrelid = '" + kS + "." +
               first.table + "'::regclass";
    };
    const auto moved = sql_error(f.dsn(), point(other + "." + quote_ident(first.function)));
    if (has(moved, "permission denied"))
        SKIP(
            "the test role is not a superuser, so it cannot change an internal trigger: " << moved);
    REQUIRE(moved.empty());
    {
        LogCapture log;
        OutboundPackStore reopened{*f.pool};
        CHECK_FALSE(reopened.is_open());
        CHECK(has(log.text(), "missing or altered (foreign key triggers): " + first.table + ":" +
                                  first.function + ":O"));
    }
    REQUIRE(sql_error(f.dsn(), point("pg_catalog." + quote_ident(first.function))).empty());
    OutboundPackStore restored{*f.pool};
    CHECK(restored.is_open());
}

TEST_CASE("pack store[pg]: an identity or a default that is not the migration's leaves the store "
          "closed",
          "[pg][outbound_pack_store]") {
    // Catches: a schema check that reads only the name, type and not-null of a column.
    const std::string pack = std::string{kS} + ".pack";
    const std::string def = std::string{kS} + ".definition";
    const std::string missing = "OutboundPackStore: missing or altered (columns): ";
    const auto altered = [&](const std::string& sql, const std::string& column) {
        INFO(sql);
        const auto text = log_of_closed_after(sql);
        CHECK(has(text, missing + column));
        CHECK(has(text, "the schema is not as the migration made it (columns)"));
    };
    const std::string id = "pack.id bigint not null identity always";
    const std::string at = "pack.recorded_at timestamp with time zone not null default now()";
    altered("ALTER TABLE " + pack + " ALTER COLUMN id DROP IDENTITY", id);
    altered("ALTER TABLE " + pack + " ALTER COLUMN id SET GENERATED BY DEFAULT", id);
    altered("ALTER TABLE " + pack + " ALTER COLUMN recorded_at DROP DEFAULT", at);
    altered("ALTER TABLE " + pack + " ALTER COLUMN recorded_at SET DEFAULT clock_timestamp()", at);
    altered("ALTER TABLE " + pack +
                " ALTER COLUMN recorded_at SET DEFAULT '2020-01-01 00:00:00+00'",
            at);
    // No other column has either.
    altered("ALTER TABLE " + pack + " ALTER COLUMN source SET DEFAULT 'shipped'",
            "pack.source text not null");
    altered("ALTER TABLE " + pack + " ALTER COLUMN recorded_by SET DEFAULT ''",
            "pack.recorded_by text not null");
    altered("ALTER TABLE " + def + " ALTER COLUMN guarantee_class SET DEFAULT ''",
            "definition.guarantee_class text not null");
    altered("ALTER TABLE " + pack + " ALTER COLUMN version ADD GENERATED ALWAYS AS IDENTITY",
            "pack.version bigint not null");
    altered("ALTER TABLE " + def + " ALTER COLUMN position ADD GENERATED BY DEFAULT AS IDENTITY",
            "definition.position integer not null");
    // The migration's own default, put back, leaves it open.
    Fixture f;
    f.sql("ALTER TABLE " + pack + " ALTER COLUMN recorded_at DROP DEFAULT; ALTER TABLE " + pack +
          " ALTER COLUMN recorded_at SET DEFAULT now()");
    OutboundPackStore same{*f.pool};
    CHECK(same.is_open());
}

TEST_CASE("pack store[pg]: a guard function that is not the migration's leaves the store closed",
          "[pg][outbound_pack_store]") {
    std::string body;
    {
        Fixture probe;
        body = probe.value(std::string{"SELECT p.prosrc FROM pg_proc p JOIN pg_namespace n ON "
                                       "n.oid = p.pronamespace WHERE n.nspname = '"} +
                           kS + "' AND p.proname = 'pack_store_refuse_change'");
    }
    REQUIRE_FALSE(body.empty());
    const std::string pinned = " SET search_path = pg_catalog, pg_temp";
    const auto replace_with = [&](const std::string& options, const std::string& text) {
        return "CREATE OR REPLACE FUNCTION " + kGuard + "() RETURNS trigger LANGUAGE plpgsql" +
               options + " AS $body$" + text + "$body$";
    };
    const std::string permissive = "BEGIN RETURN COALESCE(NEW, OLD); END";
    require_closed_after("a body that lets every change through, search path pinned",
                         replace_with(pinned, permissive));
    require_closed_after("a body that lets every change through, search path not pinned",
                         replace_with("", permissive));
    require_closed_after("the same body with no pinned search path", replace_with("", body));
    require_closed_after("the same body, security definer",
                         replace_with(pinned + " SECURITY DEFINER", body));
    require_closed_after("a body that refuses, in other words",
                         replace_with(pinned, "BEGIN RAISE EXCEPTION 'no'; END"));
    require_closed_after("the same text with one more space", replace_with(pinned, body + " "));
    require_closed_after("the function under another name",
                         "ALTER FUNCTION " + kGuard + "() RENAME TO pack_store_other");
    // The same function, byte for byte, in another schema.
    require_closed_after(
        "the same function in another schema",
        "CREATE FUNCTION public.pack_store_refuse_change() RETURNS trigger LANGUAGE "
        "plpgsql" +
            pinned + " AS $body$" + body + "$body$; DROP TRIGGER pack_no_change ON " + kS +
            ".pack; CREATE TRIGGER pack_no_change BEFORE UPDATE OR DELETE ON " + kS +
            ".pack FOR EACH ROW EXECUTE FUNCTION "
            "public.pack_store_refuse_change()");
    // The migration's own text, put back, leaves it open (the replacement above is what closes it).
    Fixture f;
    f.sql(replace_with(pinned, body));
    OutboundPackStore same{*f.pool};
    CHECK(same.is_open());
}

TEST_CASE("pack store[pg]: a dropped or unvalidated key or check leaves the store closed",
          "[pg][outbound_pack_store]") {
    // Catches: a schema check that omits any one key or check, or accepts one never validated.
    std::vector<std::string> rows;
    {
        Fixture probe;
        rows = constraint_rows(probe);
    }
    REQUIRE(rows.size() >= 8);
    for (const auto& row : rows) {
        std::vector<std::string> parts;
        std::size_t from = 0;
        for (int i = 0; i < 3; ++i) {
            const auto bar = row.find('|', from);
            REQUIRE(bar != std::string::npos);
            parts.push_back(row.substr(from, bar - from));
            from = bar + 1;
        }
        const auto& table = parts[0];
        const auto& name = parts[1];
        const auto& type = parts[2];
        const auto def = row.substr(from);
        require_closed_after("dropped " + row,
                             "ALTER TABLE " + table + " DROP CONSTRAINT " + name + " CASCADE");
        if (type == "c" || type == "f")
            require_closed_after("unvalidated " + row,
                                 "ALTER TABLE " + table + " DROP CONSTRAINT " + name +
                                     "; ALTER TABLE " + table + " ADD CONSTRAINT " + name + " " +
                                     def + " NOT VALID");
    }
}

TEST_CASE("pack store[pg]: a key on other columns, or a foreign key that cascades, leaves the "
          "store closed",
          "[pg][outbound_pack_store]") {
    // Catches: a schema check that asks only whether a key of the name exists, not what it covers.
    const std::string pack = std::string{kS} + ".pack";
    const std::string def = std::string{kS} + ".definition";
    const auto rekey = [](const std::string& table, const std::string& name,
                          const std::string& body) {
        return "ALTER TABLE " + table + " DROP CONSTRAINT " + name + "; ALTER TABLE " + table +
               " ADD CONSTRAINT " + name + " " + body;
    };
    require_closed_after("the version key without the source",
                         rekey(pack, "pack_source_name_version_key", "UNIQUE (name, version)"));
    require_closed_after("the digest key with the source",
                         rekey(pack, "pack_digest_key", "UNIQUE (digest, source)"));
    require_closed_after(
        "the position key with the effect",
        rekey(def, "definition_pack_position_key", "UNIQUE (pack_id, position, effect)"));
    require_closed_after(
        "the definition key with the position",
        rekey(def, "definition_pkey", "PRIMARY KEY (pack_id, definition_id, position)"));
    require_closed_after("a foreign key that cascades", rekey(def, "definition_pack_id_fkey",
                                                              "FOREIGN KEY (pack_id) REFERENCES " +
                                                                  pack + "(id) ON DELETE CASCADE"));
}

TEST_CASE("pack store[pg]: a dropped column or a column of another kind leaves the store closed",
          "[pg][outbound_pack_store]") {
    // Catches: a schema check that omits any one column, its type or its not-null.
    std::vector<std::string> columns;
    {
        Fixture probe;
        columns = lines_of(probe.value(
            std::string{"SELECT table_name || '|' || column_name FROM information_schema.columns "
                        "WHERE table_schema = '"} +
            kS + "' AND table_name IN ('pack','definition') ORDER BY 1"));
    }
    REQUIRE(columns.size() >= 12);
    for (const auto& column : columns) {
        const auto [table, name] = split_bar(column);
        require_closed_after("dropped column " + column, std::string{"ALTER TABLE "} + kS + "." +
                                                             table + " DROP COLUMN " + name +
                                                             " CASCADE");
    }
    const std::string pack = std::string{kS} + ".pack";
    const std::string def = std::string{kS} + ".definition";
    require_closed_after("a narrower version",
                         "ALTER TABLE " + pack + " ALTER COLUMN version TYPE integer");
    require_closed_after("a wider position",
                         "ALTER TABLE " + def + " ALTER COLUMN position TYPE bigint");
    require_closed_after("a build that may be null",
                         "ALTER TABLE " + pack + " ALTER COLUMN recorded_build DROP NOT NULL");
}

TEST_CASE("pack store[pg]: a schema stamped as migrated whose tables are gone leaves the store "
          "closed",
          "[pg][outbound_pack_store]") {
    require_closed_after("no definition table", std::string{"DROP TABLE "} + kS + ".definition");
    require_closed_after("no tables", std::string{"DROP TABLE "} + kS + ".definition; DROP TABLE " +
                                          kS + ".pack");
    require_closed_after("no pack table",
                         std::string{"ALTER TABLE "} + kS +
                             ".definition DROP CONSTRAINT definition_pack_id_fkey; DROP TABLE " +
                             kS + ".pack");
}

// --- the reads: list() and get() ---------------------------------------------------------------

namespace {

using json = nlohmann::json;

/// An INSERT of a row of source `imported`; `recorded_at` is an SQL expression. The row states the
/// registry version of pack_text.
std::string insert_imported_sql(const std::string& name, std::uint32_t version,
                                const std::string& content_expr, const std::string& source_ref,
                                const std::string& recorded_by,
                                const std::string& recorded_at = "now()") {
    return std::string{"INSERT INTO "} + kS +
           ".pack (name, version, pack_format, registry_version, digest, content, source, "
           "source_ref, recorded_by, recorded_build, recorded_at) VALUES (" +
           quote(name) + ", " + std::to_string(version) + ", 1, " +
           std::to_string(kMinOutboundRegistryVersion) + ", sha256(" + content_expr + "), " +
           content_expr + ", 'imported', " + quote(source_ref) + ", " + quote(recorded_by) +
           ", 'test-build', " + recorded_at + ")";
}

/// An INSERT of a row of source `imported` with the id the caller names: the identity column takes
/// it with OVERRIDING SYSTEM VALUE.
std::string insert_with_id_sql(std::int64_t id, const std::string& name,
                               const std::string& content_expr) {
    return std::string{"INSERT INTO "} + kS +
           ".pack (id, name, version, pack_format, registry_version, digest, content, source, "
           "source_ref, recorded_by, recorded_build) OVERRIDING SYSTEM VALUE VALUES (" +
           std::to_string(id) + ", " + quote(name) + ", 1, 1, " +
           std::to_string(kOutboundRegistryVersion) + ", sha256(" + content_expr + "), " +
           content_expr + ", 'imported', 'r', 'u', 'b')";
}

std::size_t count_of(const std::string& haystack, std::string_view needle) {
    std::size_t n = 0;
    for (auto at = haystack.find(needle); at != std::string::npos;
         at = haystack.find(needle, at + needle.size()))
        ++n;
    return n;
}

/// Definition rows for the pack named `name`: `rows` is SQL VALUES of (id, position, effect,
/// class).
std::string insert_definition_rows_sql(const std::string& name, const std::string& rows) {
    return std::string{"INSERT INTO "} + kS +
           ".definition (pack_id, definition_id, position, effect, guarantee_class) SELECT p.id, "
           "v.* FROM " +
           kS + ".pack p, (VALUES " + rows + ") AS v(a, b, c, d) WHERE p.name = " + quote(name);
}

std::string ids_of(const json& definitions) {
    std::string out;
    for (const auto& one : definitions)
        out += std::string{out.empty() ? "" : ","} + one.at("id").get<std::string>();
    return out;
}

} // namespace

TEST_CASE("pack store: a store that is not open lists nothing and finds nothing",
          "[outbound_pack_store]") {
    PgPool pool{{.conninfo = "this is not a conninfo string"}};
    OutboundPackStore store{pool};
    REQUIRE_FALSE(store.is_open());
    const auto listed = store.list();
    REQUIRE_FALSE(listed.has_value());
    CHECK(listed.error() == PackReadError::StoreUnavailable);
    const auto one = store.get(1);
    REQUIRE_FALSE(one.has_value());
    CHECK(one.error() == PackReadError::StoreUnavailable);
}

TEST_CASE("pack store[pg]: an empty store is an empty list with a total of 0, and no id is found",
          "[pg][outbound_pack_store]") {
    // Catches: an empty table read as a failure, or a missing id read as an empty pack.
    Fixture f;
    const auto listed = f.store->list();
    REQUIRE(listed.has_value());
    CHECK(listed->packs.empty());
    CHECK(listed->total == 0);
    const auto view = pack_list_view(*listed, PackAudience::Rest);
    CHECK(view.at("packs").empty());
    CHECK(view.at("total") == 0);
    CHECK(view.at("truncated") == false);
    for (const std::int64_t id :
         {std::int64_t{1}, std::int64_t{0}, std::int64_t{-5}, std::int64_t{9223372036854775807}}) {
        const auto one = f.store->get(id);
        REQUIRE_FALSE(one.has_value());
        CHECK(one.error() == PackReadError::NotFound);
    }
}

TEST_CASE("pack store[pg]: a recorded pack is listed and opened with every column and its exact "
          "bytes",
          "[pg][outbound_pack_store]") {
    // Catches: a read that drops or mixes a column, re-serialises the bytes, or shows definitions
    // in another order than the pack's.
    Fixture f;
    const auto bytes = pack_text("example_api", 3) + "\n";
    REQUIRE(f.store->record_shipped("example-api.json", bytes, "build-one").has_value());
    REQUIRE(f.store->record_shipped("all.json", pack_text_all_classes(), "build-one").has_value());
    const auto before = f.everything();
    const auto listed = f.store->list();
    REQUIRE(listed.has_value());
    REQUIRE(listed->packs.size() == 2);
    CHECK(listed->total == 2);
    const auto& first = listed->packs[1];
    CHECK(first.id == 1);
    CHECK(first.source == "shipped");
    CHECK(first.name == "example_api");
    CHECK(first.version == 3);
    CHECK(first.pack_format == 1);
    CHECK(first.registry_version == kMinOutboundRegistryVersion);
    CHECK(first.digest == hex_of(bytes));
    CHECK(first.size_bytes == static_cast<std::int64_t>(bytes.size()));
    CHECK(first.definition_count == 2);
    CHECK(first.source_ref == "example-api.json");
    CHECK(first.recorded_by.empty());
    CHECK(first.recorded_build == "build-one");
    CHECK(first.recorded_at.size() == 20);
    CHECK(first.recorded_at[10] == 'T');
    CHECK(first.recorded_at.back() == 'Z');

    const auto opened = f.store->get(1);
    REQUIRE(opened.has_value());
    CHECK(opened->content == bytes);
    CHECK(opened->summary.digest == first.digest);
    CHECK(opened->summary.recorded_at == first.recorded_at);
    REQUIRE(opened->definitions.size() == 2);
    CHECK(opened->definitions[0].id == "create_record");
    CHECK(opened->definitions[0].effect == "mutation");
    CHECK(opened->definitions[0].guarantee_class == "receiver_dedup");
    CHECK(opened->definitions[1].id == "ping");
    CHECK(opened->definitions[1].effect == "read");
    CHECK(opened->definitions[1].guarantee_class.empty());
    const auto view = pack_view(*opened, PackAudience::Rest);
    REQUIRE(view.has_value());
    CHECK(view->at("readable") == true);
    CHECK(view->at("fault").is_null());
    CHECK(view->at("definitions")[0].at("path") == "/api/records");

    // The definitions come in the pack's order, not in the order of their ids.
    const auto all = f.store->get(2);
    REQUIRE(all.has_value());
    const auto all_view = pack_view(*all, PackAudience::Rest);
    REQUIRE(all_view.has_value());
    CHECK(ids_of(all_view->at("definitions")) == "keyed,reconciled,find_record,repeatable,plain");
    CHECK(all_view->at("definitions")[0].at("path") == "/api/{$wire_key}");
    CHECK(all_view->at("definitions")[2].at("path") == "/records");
    // A read changes nothing: no row, and no id used.
    CHECK(f.everything() == before);
}

TEST_CASE("pack store[pg]: bytes that are not text come back exactly, and the pack reads as "
          "unreadable",
          "[pg][outbound_pack_store]") {
    // Catches: a bytea read as text, which cuts at a NUL byte or fails on bytes that are not UTF-8.
    Fixture f;
    f.sql(insert_imported_sql("odd_pack", 1, "decode('fffe0001807461696c', 'hex')", "ref", "user"));
    const std::string expected{"\xff\xfe\x00\x01\x80"
                               "tail",
                               9};
    const auto opened = f.store->get(1);
    REQUIRE(opened.has_value());
    CHECK(opened->content == expected);
    CHECK(opened->summary.size_bytes == 9);
    CHECK(opened->summary.digest == hex_of(expected));
    CHECK(opened->definitions.empty());
    const auto view = pack_view(*opened, PackAudience::Rest);
    REQUIRE(view.has_value());
    CHECK(view->at("readable") == false);
    CHECK(view->at("fault").at("code").get<std::string>().starts_with("json"));
    CHECK(view->at("definitions").empty());

    // The same bytes from a session that returns bytea in its escape form.
    const auto escape_dsn = f.dsn() + " options='-c bytea_output=escape'";
    {
        PgConn conn{PQconnectdb(escape_dsn.c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        PgResult res{PQexec(conn.get(), "SHOW bytea_output")};
        REQUIRE(res.ok());
        REQUIRE(std::string_view{PQgetvalue(res.get(), 0, 0)} == "escape");
    }
    PgPool escaped{{.conninfo = escape_dsn, .size = 1}};
    OutboundPackStore other{escaped};
    REQUIRE(other.is_open());
    const auto in_escape = other.get(1);
    REQUIRE(in_escape.has_value());
    CHECK(in_escape->content == expected);
    CHECK(in_escape->summary.size_bytes == 9);
}

TEST_CASE("pack store[pg]: an imported row shows with its fields and the time in UTC, and a pack "
          "the parser refuses is listed and opened",
          "[pg][outbound_pack_store]") {
    // Catches: a view that shows only shipped rows, a time in the session's zone, or a pack the
    // parser refuses that hides the others.
    Fixture f;
    f.sql(insert_imported_sql("imp_api", 4, text_bytes(pack_text("imp_api", 4)), "ref-text",
                              "someone", "'2026-12-30 21:04:05+09'"));
    f.sql(insert_definition_rows_sql(
        "imp_api", "('create_record', 0, 'mutation', 'receiver_dedup'), ('ping', 1, 'read', '')"));
    f.sql(insert_imported_sql("refused_pack", 1, text_bytes("not a pack"), "r2", "other"));
    f.sql(insert_definition_rows_sql("refused_pack",
                                     "('a', 0, 'read', ''), ('b', 1, 'mutation', 'none')"));
    const auto listed = f.store->list();
    REQUIRE(listed.has_value());
    REQUIRE(listed->packs.size() == 2);
    CHECK(listed->packs[1].source == "imported");
    CHECK(listed->packs[1].name == "imp_api");
    CHECK(listed->packs[1].version == 4);
    CHECK(listed->packs[1].source_ref == "ref-text");
    CHECK(listed->packs[1].recorded_by == "someone");
    CHECK(listed->packs[1].recorded_at == "2026-12-30T12:04:05Z");
    CHECK(listed->packs[1].definition_count == 2);
    CHECK(listed->packs[0].name == "refused_pack");
    CHECK(listed->packs[0].definition_count == 2);

    // The same answer from a session that is not in UTC.
    const auto tokyo_dsn = f.dsn() + " options='-c timezone=Asia/Tokyo'";
    {
        PgConn conn{PQconnectdb(tokyo_dsn.c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        PgResult res{PQexec(conn.get(), "SHOW timezone")};
        REQUIRE(res.ok());
        REQUIRE(std::string_view{PQgetvalue(res.get(), 0, 0)} == "Asia/Tokyo");
    }
    PgPool tokyo{{.conninfo = tokyo_dsn, .size = 1}};
    OutboundPackStore other{tokyo};
    REQUIRE(other.is_open());
    const auto in_tokyo = other.list();
    REQUIRE(in_tokyo.has_value());
    REQUIRE(in_tokyo->packs.size() == 2);
    CHECK(in_tokyo->packs[1].recorded_at == "2026-12-30T12:04:05Z");

    const auto good = f.store->get(1);
    REQUIRE(good.has_value());
    const auto good_view = pack_view(*good, PackAudience::Rest);
    REQUIRE(good_view.has_value());
    CHECK(good_view->at("readable") == true);
    CHECK(good_view->at("recorded_by") == "someone");
    CHECK(good_view->at("source") == "imported");

    const auto refused = f.store->get(2);
    REQUIRE(refused.has_value());
    CHECK(refused->content == "not a pack");
    const auto refused_view = pack_view(*refused, PackAudience::Rest);
    REQUIRE(refused_view.has_value());
    CHECK(refused_view->at("readable") == false);
    CHECK_FALSE(refused_view->at("fault").is_null());
    // The definitions are the stored rows, with nothing that only the pack could say.
    REQUIRE(refused_view->at("definitions").size() == 2);
    CHECK(refused_view->at("definitions")[1].at("guarantee_class") == "none");
    CHECK(refused_view->at("definitions")[1].at("method").is_null());
    CHECK(refused_view->at("definitions")[1].at("variables").is_null());
    CHECK(refused_view->at("definitions")[1].at("path").is_null());
}

TEST_CASE(
    "pack store[pg]: the MCP view leaves out the recorder, the source reference and the path, "
    "and the REST view has them",
    "[pg][outbound_pack_store]") {
    // Catches: a path, a source reference or a recorder name that reaches an MCP answer.
    Fixture f;
    auto text = pack_text("imp_api", 4);
    const auto at = text.find("\"records\"");
    REQUIRE(at != std::string::npos);
    text.replace(at, 9, "\"zzsentinelpath\"");
    f.sql(insert_imported_sql("imp_api", 4, text_bytes(text), "zzsentinel-ref", "zzsentinel-user"));
    f.sql(insert_definition_rows_sql(
        "imp_api", "('create_record', 0, 'mutation', 'receiver_dedup'), ('ping', 1, 'read', '')"));
    const auto listed = f.store->list();
    REQUIRE(listed.has_value());
    const auto opened = f.store->get(1);
    REQUIRE(opened.has_value());
    const auto mcp_view = pack_view(*opened, PackAudience::Mcp);
    REQUIRE(mcp_view.has_value());
    const auto mcp = pack_list_view(*listed, PackAudience::Mcp).dump() + mcp_view->dump();
    CHECK_FALSE(has(mcp, "sentinel"));
    const auto rest_view = pack_view(*opened, PackAudience::Rest);
    REQUIRE(rest_view.has_value());
    const auto rest = pack_list_view(*listed, PackAudience::Rest).dump() + rest_view->dump();
    CHECK(has(rest, "zzsentinel-ref"));
    CHECK(has(rest, "zzsentinel-user"));
    CHECK(has(rest, "/api/zzsentinelpath"));
}

TEST_CASE("pack store[pg]: the list is newest first, limited to 1000 with the total of all",
          "[pg][outbound_pack_store]") {
    // Catches: a list in the order of the table, a missing limit, or a total that is the page.
    Fixture f;
    for (const std::uint32_t version : {1, 2, 3})
        REQUIRE(
            f.store->record_shipped("a.json", pack_text("example_api", version), "b").has_value());
    const auto few = f.store->list();
    REQUIRE(few.has_value());
    REQUIRE(few->packs.size() == 3);
    CHECK(few->total == 3);
    CHECK(few->packs[0].id == 3);
    CHECK(few->packs[0].version == 3);
    CHECK(few->packs[1].id == 2);
    CHECK(few->packs[2].id == 1);
    CHECK(pack_list_view(*few, PackAudience::Rest).at("truncated") == false);

    // 997 more make exactly 1000 rows: all are listed and none is cut.
    f.sql(std::string{"INSERT INTO "} + kS +
          ".pack (name, version, pack_format, registry_version, digest, content, source, "
          "source_ref, recorded_by, recorded_build) SELECT 'bulk', n, 1, 1, "
          "sha256(convert_to('bulk ' || n, 'UTF8')), convert_to('bulk ' || n, 'UTF8'), 'imported', "
          "'r', 'u', 'b' FROM generate_series(1, 997) n");
    const auto exact = f.store->list();
    REQUIRE(exact.has_value());
    CHECK(exact->packs.size() == kMaxListedPacks);
    CHECK(exact->total == 1000);
    CHECK(pack_list_view(*exact, PackAudience::Rest).at("truncated") == false);
    f.sql(insert_imported_sql("bulk_last", 1, text_bytes("last"), "r", "u"));
    f.sql(insert_imported_sql("bulk_over", 1, text_bytes("over"), "r", "u"));
    const auto many = f.store->list();
    REQUIRE(many.has_value());
    REQUIRE(many->packs.size() == kMaxListedPacks);
    CHECK(many->total == 1002);
    CHECK(many->packs.front().id == 1002);
    CHECK(many->packs.back().id == 3);
    for (std::size_t i = 1; i < many->packs.size(); ++i)
        CHECK(many->packs[i - 1].id > many->packs[i].id);
    const auto view = pack_list_view(*many, PackAudience::Rest);
    CHECK(view.at("packs").size() == kMaxListedPacks);
    CHECK(view.at("total") == 1002);
    CHECK(view.at("truncated") == true);
}

TEST_CASE("pack store[pg]: bytes that do not match the stored digest are Damaged, logged by id and "
          "digests",
          "[pg][outbound_pack_store]") {
    // Catches: a get that hands out bytes whose digest is not the stored one, or a log line that
    // holds the bytes.
    Fixture f;
    const auto bytes = pack_text("example_api", 1);
    REQUIRE(f.store->record_shipped("a.json", bytes, "b").has_value());
    // The owner switches the triggers off and drops the digest check, then changes the bytes.
    f.trigger_and_checks_off();
    f.sql(std::string{"UPDATE "} + kS + ".pack SET content = convert_to('ALTEREDMARKER', 'UTF8')");
    LogCapture log;
    const auto r = f.store->get(1);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error() == PackReadError::Damaged);
    CHECK(has(log.text(), "pack 1: the stored bytes have digest " + hex_of("ALTEREDMARKER")));
    CHECK(has(log.text(), "the stored digest is " + hex_of(bytes)));
    CHECK_FALSE(has(log.text(), "ALTEREDMARKER"));
    // The list does not read the bytes: it shows the row, with the stored digest.
    const auto listed = f.store->list();
    REQUIRE(listed.has_value());
    REQUIRE(listed->packs.size() == 1);
    CHECK(listed->packs[0].digest == hex_of(bytes));
}

TEST_CASE("pack store[pg]: definition rows that are missing or moved, or a pack format that is not "
          "the server's, are read as they are, and the view calls the pack Damaged",
          "[pg][outbound_pack_store]") {
    // Catches: a read that repairs or hides a difference between the rows and the pack.
    Fixture f;
    REQUIRE(f.store->record_shipped("a.json", pack_text("example_api", 1), "b").has_value());
    const auto def = std::string{kS} + ".definition";
    f.trigger_and_checks_off();
    const auto damaged_after = [&](const std::string& sql) {
        f.sql(sql);
        const auto r = f.store->get(1);
        REQUIRE(r.has_value());
        const auto view = pack_view(*r, PackAudience::Rest);
        REQUIRE_FALSE(view.has_value());
        CHECK(view.error() == PackReadError::Damaged);
        const auto mcp = pack_view(*r, PackAudience::Mcp);
        REQUIRE_FALSE(mcp.has_value());
        return *r;
    };
    SECTION("a row removed") {
        const auto r = damaged_after("DELETE FROM " + def + " WHERE definition_id = 'ping'");
        CHECK(r.definitions.size() == 1);
        CHECK(r.summary.definition_count == 1);
    }
    SECTION("the rows in another order") {
        const auto r =
            damaged_after("UPDATE " + def + " SET position = -1 WHERE definition_id = 'ping'");
        REQUIRE(r.definitions.size() == 2);
        CHECK(r.definitions[0].id == "ping");
    }
    SECTION("a row of another id") {
        damaged_after("UPDATE " + def +
                      " SET definition_id = 'other' WHERE definition_id = 'ping'");
    }
    SECTION("a row of another effect") {
        damaged_after("UPDATE " + def +
                      " SET effect = 'read' WHERE definition_id = 'create_record'");
    }
    SECTION("a row of another class") {
        damaged_after("UPDATE " + def +
                      " SET guarantee_class = 'none' WHERE definition_id = 'create_record'");
    }
    SECTION("a pack format that is not the one the server reads") {
        const auto r = damaged_after("UPDATE " + std::string{kS} + ".pack SET pack_format = 7");
        CHECK(r.summary.pack_format == 7);
    }
}

TEST_CASE("pack store[pg]: a row the table's writer does not make is Damaged, logged by its id and "
          "column",
          "[pg][outbound_pack_store]") {
    // Catches: a row that a retry cannot mend answered as a store that may come back, a log that
    // names no row or no column, a log that holds text of the row, and a sound version that cannot
    // be read by its id because of an odd row beside it (the list does refuse, as its header says).
    Fixture f;
    REQUIRE(f.store->record_shipped("a.json", pack_text("example_api", 1), "b").has_value());
    const auto odd = [&](const std::string& insert, std::int64_t id, const std::string& column) {
        f.sql(insert);
        const auto where = "(id " + std::to_string(id) + ", column " + column + ")";
        {
            LogCapture log;
            const auto listed = f.store->list();
            REQUIRE_FALSE(listed.has_value());
            CHECK(listed.error() == PackReadError::Damaged);
            const auto text = log.text();
            CHECK(has(text, "OutboundPackStore: list: a stored row is not what this table's "
                            "writer makes " +
                                where));
            CHECK(count_of(text, "a stored row is not") == 1);
            CHECK_FALSE(has(text, "zzsentinel"));
        }
        {
            LogCapture log;
            const auto one = f.store->get(id);
            REQUIRE_FALSE(one.has_value());
            CHECK(one.error() == PackReadError::Damaged);
            CHECK(has(log.text(), "OutboundPackStore: get: a stored row is not what this table's "
                                  "writer makes " +
                                      where));
            CHECK_FALSE(has(log.text(), "zzsentinel"));
        }
        // The sound version beside it is read by its id.
        CHECK(f.store->get(1).has_value());
    };
    SECTION("a time that is infinity") {
        odd(insert_imported_sql("zzsentinel_a", 1, text_bytes("one"), "r", "u", "'infinity'"), 2,
            "recorded_at");
    }
    SECTION("a time in the year 10000") {
        odd(insert_imported_sql("zzsentinel_a", 1, text_bytes("one"), "r", "u",
                                "'10000-01-01 00:00:00+00'"),
            2, "recorded_at");
    }
    SECTION("an id below 1") {
        odd(insert_with_id_sql(-5, "zzsentinel_a", text_bytes("one")), -5, "id");
    }
    SECTION("an id of 0") {
        odd(insert_with_id_sql(0, "zzsentinel_a", text_bytes("one")), 0, "id");
    }
    SECTION("a source the table does not know") {
        f.trigger_and_checks_off();
        odd(insert_pack_sql("zzsentinel_a", 1, "bundled", "", text_bytes("one")), 2, "source");
    }
    SECTION("a version of 0") {
        f.trigger_and_checks_off();
        odd(insert_pack_sql("zzsentinel_a", 0, "imported", "u", text_bytes("one")), 2, "version");
    }
    SECTION("a pack format of 0") {
        f.trigger_and_checks_off();
        odd(insert_pack_sql("zzsentinel_a", 1, "imported", "u", text_bytes("one"), "", 0), 2,
            "pack_format");
    }
    SECTION("a registry version of 0") {
        f.trigger_and_checks_off();
        odd(insert_pack_sql("zzsentinel_a", 1, "imported", "u", text_bytes("one"), "", 1, 0), 2,
            "registry_version");
    }
    SECTION("a digest that is not 32 bytes") {
        f.trigger_and_checks_off();
        odd(insert_pack_sql("zzsentinel_a", 1, "imported", "u", text_bytes("one"),
                            "decode('01', 'hex')"),
            2, "digest");
    }
    SECTION("no bytes") {
        f.trigger_and_checks_off();
        odd(insert_pack_sql("zzsentinel_a", 1, "imported", "u", "''::bytea"), 2, "size_bytes");
    }
}

TEST_CASE("pack store[pg]: a read that fails is StoreUnavailable and never an empty answer",
          "[pg][outbound_pack_store]") {
    // Catches: a fault that reads as "nothing stored", and a log line with more than the first
    // line of the database's text.
    SECTION("the tables are gone") {
        Fixture f;
        f.sql(std::string{"DROP TABLE "} + kS + ".definition; DROP TABLE " + kS + ".pack");
        LogCapture log;
        const auto listed = f.store->list();
        REQUIRE_FALSE(listed.has_value());
        CHECK(listed.error() == PackReadError::StoreUnavailable);
        const auto one = f.store->get(1);
        REQUIRE_FALSE(one.has_value());
        CHECK(one.error() == PackReadError::StoreUnavailable);
        CHECK(has(log.text(), "does not exist"));
        CHECK_FALSE(has(log.text(), "LINE 1"));
    }
    SECTION("the pool has no connection to give") {
        Fixture f(1);
        REQUIRE(f.store->record_shipped("a.json", pack_text("example_api", 1), "b").has_value());
        auto held = f.pool->acquire();
        REQUIRE(static_cast<bool>(held));
        LogCapture log;
        const auto listed = f.store->list();
        REQUIRE_FALSE(listed.has_value());
        CHECK(listed.error() == PackReadError::StoreUnavailable);
        const auto one = f.store->get(1);
        REQUIRE_FALSE(one.has_value());
        CHECK(one.error() == PackReadError::StoreUnavailable);
        // Both name the cause the pool gives.
        CHECK(has(log.text(), "OutboundPackStore: list: no database connection ("));
        CHECK(has(log.text(), "OutboundPackStore: pack 1: no database connection ("));
        held.reset();
        // The fault is not remembered.
        CHECK(f.store->list().has_value());
        CHECK(f.store->get(1).has_value());
    }
    SECTION("every connection is cut") {
        Fixture f;
        REQUIRE(f.store->record_shipped("a.json", pack_text("example_api", 1), "b").has_value());
        f.sql("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = "
              "current_database() AND pid <> pg_backend_pid()");
        // A call either fails or, on a connection the pool made anew, answers in full: never
        // with an empty list or a missing pack.
        for (int attempt = 0; attempt < 3; ++attempt) {
            const auto listed = f.store->list();
            if (listed) {
                CHECK(listed->packs.size() == 1);
                CHECK(listed->total == 1);
            } else {
                CHECK(listed.error() == PackReadError::StoreUnavailable);
            }
            const auto one = f.store->get(1);
            if (one)
                CHECK(one->summary.id == 1);
            else
                CHECK(one.error() == PackReadError::StoreUnavailable);
        }
        CHECK(f.store->list().has_value());
    }
}

// --- importing: import_pack ----------------------------------------------------------------------

namespace {

using Import = PackImportError;
using ImportResult = std::expected<PackImportResult, PackImportFault>;

/// A checked import of `bytes`, which the caller keeps alive.
CheckedPackImport checked_of(const std::string& bytes, std::string origin = "ticket 101") {
    auto pack = parse_pack(bytes);
    REQUIRE(pack.has_value());
    return CheckedPackImport{std::move(*pack), bytes, std::move(origin)};
}

std::optional<Import> import_error_of(const ImportResult& r) {
    return r ? std::nullopt : std::optional<Import>{r.error().code};
}

ImportResult not_run() {
    return std::unexpected(PackImportFault{.code = Import::StoreUnavailable});
}

std::string bytes_hex(std::string_view text) {
    static constexpr char kDigits[] = "0123456789abcdef";
    std::string out;
    for (const unsigned char c : text) {
        out += kDigits[c >> 4];
        out += kDigits[c & 15];
    }
    return out;
}

/// `n` imported rows of other names (`custom_seed_1` ...), written by SQL, with no definition rows.
void seed_imported(const Fixture& f, int n) {
    f.sql(std::string{"INSERT INTO "} + kS +
          ".pack (name, version, pack_format, registry_version, digest, content, source, "
          "source_ref, recorded_by, recorded_build) SELECT 'custom_seed_' || n, 1, 1, " +
          std::to_string(kMinOutboundRegistryVersion) +
          ", sha256(convert_to('seed ' || n, 'UTF8')), convert_to('seed ' || n, 'UTF8'), "
          "'imported', 'seed', 'seeder', 'seed-build' FROM generate_series(1, " +
          std::to_string(n) + ") AS n");
}

std::string last_id(const Fixture& f) {
    return f.value(std::string{"SELECT last_value FROM "} + kS + ".pack_id_seq");
}

constexpr const char* kTakeImportLock =
    "SELECT pg_advisory_xact_lock(hashtextextended('outbound_pack_store:import', 0))";

/// True when a backend of the database waits for the IMPORT advisory lock within `ms`: a lock
/// request that is not granted, of the advisory kind, whose key is the import lock's own (the high
/// half of the bigint is `classid`, the low half `objid`). A wait for any other lock does not
/// count. Bounded, and no Catch2 macro: it runs on a thread.
bool import_lock_waiter_appears(const std::string& dsn, int ms) {
    PgConn conn{PQconnectdb(dsn.c_str())};
    if (PQstatus(conn.get()) != CONNECTION_OK)
        return false;
    for (int waited = 0; waited < ms; waited += 20) {
        PgResult res{PQexec(
            conn.get(),
            "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted AND "
            "database = (SELECT oid FROM pg_database WHERE datname = current_database()) AND "
            "((classid::bigint << 32) | objid::bigint) = "
            "hashtextextended('outbound_pack_store:import', 0)")};
        if (res.ok() && PQntuples(res.get()) == 1 &&
            std::string_view{PQgetvalue(res.get(), 0, 0)} != "0")
            return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    return false;
}

} // namespace

TEST_CASE("pack import: a closed store refuses, and a name without the prefix is refused first",
          "[outbound_pack_store]") {
    PgPool pool{{.conninfo = "this is not a conninfo string"}};
    OutboundPackStore store{pool};
    REQUIRE_FALSE(store.is_open());
    const auto good = pack_text("custom_acme", 1);
    CHECK(import_error_of(store.import_pack(checked_of(good), "alice", "b")) ==
          Import::StoreUnavailable);
    const auto reserved = pack_text("example_api", 1);
    CHECK(import_error_of(store.import_pack(checked_of(reserved), "alice", "b")) ==
          Import::NameReserved);
}

TEST_CASE("pack import[pg]: a new pack is stored with every column, its definitions and its exact "
          "bytes",
          "[pg][outbound_pack_store]") {
    // Catches: a column left out or written from the wrong value, a re-serialised copy of the
    // bytes, and definition rows out of order.
    Fixture f;
    const auto bytes = pack_text("custom_acme", 3) + "\n\n  ";
    const auto r = f.store->import_pack(checked_of(bytes, "ticket 7"), "alice", "build-one");
    REQUIRE(r.has_value());
    CHECK_FALSE(r->already_stored);
    const auto& s = r->summary;
    CHECK(s.id >= 1);
    CHECK(s.source == "imported");
    CHECK(s.name == "custom_acme");
    CHECK(s.version == 3);
    CHECK(s.pack_format == 1);
    CHECK(s.registry_version == kMinOutboundRegistryVersion);
    CHECK(s.digest == hex_of(bytes));
    CHECK(s.size_bytes == static_cast<std::int64_t>(bytes.size()));
    CHECK(s.definition_count == 2);
    CHECK(s.source_ref == "ticket 7");
    CHECK(s.recorded_by == "alice");
    CHECK(s.recorded_build == "build-one");
    CHECK(s.recorded_at.size() == 20);
    CHECK(f.packs() == "1");
    const auto col = [&](const std::string& expr) {
        return f.value(std::string{"SELECT "} + expr + " FROM " + kS + ".pack");
    };
    CHECK(col("source") == "imported");
    CHECK(col("name") == "custom_acme");
    CHECK(col("version") == "3");
    CHECK(col("pack_format") == "1");
    CHECK(col("registry_version") == std::to_string(kMinOutboundRegistryVersion));
    CHECK(col("encode(digest, 'hex')") == hex_of(bytes));
    CHECK(col("encode(content, 'hex')") == bytes_hex(bytes));
    CHECK(col("source_ref") == "ticket 7");
    CHECK(col("recorded_by") == "alice");
    CHECK(col("recorded_build") == "build-one");
    CHECK(col("recorded_at <= now() AND recorded_at > now() - interval '1 minute'") == "t");
    CHECK(f.value(std::string{"SELECT string_agg(definition_id || ':' || effect || ':' || "
                              "guarantee_class || ':' || position, ',' ORDER BY position) FROM "} +
                  kS + ".definition") == "create_record:mutation:receiver_dedup:0,ping:read::1");
    CHECK(f.value(std::string{"SELECT count(DISTINCT pack_id) FROM "} + kS + ".definition") == "1");
    // The read path shows the same row and the same bytes.
    const auto stored = f.store->get(s.id);
    REQUIRE(stored.has_value());
    CHECK(stored->content == bytes);
    CHECK(stored->summary.recorded_by == "alice");
    CHECK(stored->summary.source == "imported");
}

TEST_CASE("pack import[pg]: the same bytes twice keep the first importer and add no row",
          "[pg][outbound_pack_store]") {
    // Catches: a second import that overwrites who, when or where, writes a row, or uses an id.
    Fixture f;
    const auto bytes = pack_text("custom_acme", 1);
    const auto first = f.store->import_pack(checked_of(bytes, "ticket 1"), "alice", "build-one");
    REQUIRE(first.has_value());
    const auto before = f.everything();
    const auto id_before = last_id(f);
    const auto again = f.store->import_pack(checked_of(bytes, "ticket 2"), "bob", "build-two");
    REQUIRE(again.has_value());
    CHECK(again->already_stored);
    CHECK(again->summary.id == first->summary.id);
    CHECK(again->summary.recorded_by == "alice");
    CHECK(again->summary.source_ref == "ticket 1");
    CHECK(again->summary.recorded_build == "build-one");
    CHECK(again->summary.recorded_at == first->summary.recorded_at);
    CHECK(f.everything() == before);
    CHECK(last_id(f) == id_before);
    CHECK(f.packs() == "1");
}

TEST_CASE("pack import[pg]: the same version with other bytes is refused with the stored digest",
          "[pg][outbound_pack_store]") {
    // Catches: an overwrite, a clash answered as stored, and a refusal that names the new digest.
    Fixture f;
    const auto stored = pack_text("custom_acme", 1, 200);
    const auto other = pack_text("custom_acme", 1, 300);
    REQUIRE(f.store->import_pack(checked_of(stored), "alice", "b").has_value());
    const auto before = f.everything();
    const auto id_before = last_id(f);
    const auto r = f.store->import_pack(checked_of(other), "bob", "b");
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == Import::VersionExists);
    CHECK(r.error().stored_digest == hex_of(stored));
    CHECK(r.error().actual_digest.empty());
    CHECK(f.everything() == before);
    CHECK(last_id(f) == id_before);
}

TEST_CASE("pack import[pg]: an older or a skipped version is accepted",
          "[pg][outbound_pack_store]") {
    // The store pins nothing to "latest": any version number that is free is stored.
    Fixture f;
    for (const std::uint32_t version : {5u, 2u, 9u, 1u}) {
        INFO(version);
        const auto r =
            f.store->import_pack(checked_of(pack_text("custom_acme", version)), "alice", "b");
        REQUIRE(r.has_value());
        CHECK_FALSE(r->already_stored);
    }
    CHECK(f.value(std::string{"SELECT string_agg(version::text, ',' ORDER BY version) FROM "} + kS +
                  ".pack") == "1,2,5,9");
    CHECK(f.definitions() == "8");
}

TEST_CASE("pack import[pg]: the 200th imported version is stored and the 201st is refused",
          "[pg][outbound_pack_store]") {
    // Catches: a limit off by one, shipped rows counted, and a limit that also refuses the answers
    // that write nothing.
    Fixture f;
    REQUIRE(record_shipped_packs(*f.store, yuzu::server::kBundledOutboundPacks, "build-one",
                                 f.metrics));
    REQUIRE(f.packs("source = 'shipped'") != "0");
    seed_imported(f, 199);
    REQUIRE(f.packs("source = 'imported'") == "199");
    const auto last = pack_text("custom_last", 1);
    const auto r = f.store->import_pack(checked_of(last), "alice", "b");
    REQUIRE(r.has_value());
    CHECK_FALSE(r->already_stored);
    CHECK(f.packs("source = 'imported'") == "200");

    const auto before = f.everything();
    const auto id_before = last_id(f);
    const auto over = f.store->import_pack(checked_of(pack_text("custom_over", 1)), "alice", "b");
    CHECK(import_error_of(over) == Import::PackLimit);
    // At the limit, the answers that write nothing are given.
    const auto same = f.store->import_pack(checked_of(last), "bob", "b");
    REQUIRE(same.has_value());
    CHECK(same->already_stored);
    CHECK(same->summary.recorded_by == "alice");
    const auto clash =
        f.store->import_pack(checked_of(pack_text("custom_last", 1, 300)), "bob", "b");
    REQUIRE_FALSE(clash.has_value());
    CHECK(clash.error().code == Import::VersionExists);
    CHECK(clash.error().stored_digest == hex_of(last));
    CHECK(f.everything() == before);
    CHECK(last_id(f) == id_before);
}

TEST_CASE("pack import[pg]: a call that adds the 160th imported version logs the count, and one "
          "that adds the 159th or adds nothing does not",
          "[pg][outbound_pack_store]") {
    // Catches: no early sign that the 200 stored versions, which nothing removes, are running out;
    // a threshold off by one; and a warning from a call that stored nothing. The line names the
    // digest of the file and the count, never a byte of it.
    Fixture f;
    seed_imported(f, 158);
    LogCapture log;
    const auto warnings = [&] {
        std::size_t n = 0;
        const auto text = log.text();
        for (auto at = text.find("imported versions are stored"); at != std::string::npos;
             at = text.find("imported versions are stored", at + 1))
            ++n;
        return n;
    };
    REQUIRE(f.store->import_pack(checked_of(pack_text("custom_a", 1)), "alice", "b").has_value());
    REQUIRE(f.packs("source = 'imported'") == "159");
    CHECK(warnings() == 0);

    const auto bytes = pack_text("custom_b", 1);
    REQUIRE(f.store->import_pack(checked_of(bytes), "alice", "b").has_value());
    CHECK(warnings() == 1);
    CHECK(has(log.text(), "import " + hex_of(bytes) + ": 160 of 200 imported versions are stored"));

    // The same file again stores nothing and says nothing more.
    const auto again = f.store->import_pack(checked_of(bytes), "bob", "b");
    REQUIRE(again.has_value());
    CHECK(again->already_stored);
    CHECK(warnings() == 1);

    REQUIRE(f.store->import_pack(checked_of(pack_text("custom_c", 1)), "alice", "b").has_value());
    CHECK(warnings() == 2);
    CHECK(has(log.text(), "161 of 200 imported versions are stored"));
    // No byte of any file is in the log.
    CHECK_FALSE(has(log.text(), "custom_b"));
}

TEST_CASE(
    "pack import[pg]: a fault after the commit is an unknown outcome, and the same file again "
    "is already stored",
    "[pg][outbound_pack_store]") {
    // Catches: an answer that says nothing was stored when the pack is. The 160th import logs a
    // warning after its commit, and here that line raises.
    Fixture f;
    seed_imported(f, 159);
    const auto bytes = pack_text("custom_b", 1);
    {
        RaisingLog log;
        const auto r = f.store->import_pack(checked_of(bytes), "alice", "b");
        CHECK(log.sink->raised.load() == 1);
        CHECK(import_error_of(r) == Import::OutcomeUnknown);
    }
    CHECK(f.packs("source = 'imported'") == "160");
    const auto again = f.store->import_pack(checked_of(bytes), "bob", "b");
    REQUIRE(again.has_value());
    CHECK(again->already_stored);
    CHECK(again->summary.recorded_by == "alice");
}

TEST_CASE("pack import[pg]: the import's lock timeout does not stay on the pooled connection",
          "[pg][outbound_pack_store]") {
    // Catches: a session setting in place of the transaction's own, which every later user of the
    // connection would get. The pool has one connection.
    Fixture f(1);
    const auto lock_timeout = [&] {
        auto lease = f.pool->acquire();
        REQUIRE(static_cast<bool>(lease));
        PgResult r{PQexec(lease.get(), "SHOW lock_timeout")};
        REQUIRE(r.status() == PGRES_TUPLES_OK);
        return std::string{PQgetvalue(r.get(), 0, 0)};
    };
    const auto before = lock_timeout();
    REQUIRE(before != "3s");
    REQUIRE(f.store->import_pack(checked_of(pack_text("custom_a", 1)), "alice", "b").has_value());
    CHECK(lock_timeout() == before);
}

TEST_CASE("pack import[pg]: two imports of the same bytes at once store one row and both answer",
          "[pg][outbound_pack_store]") {
    // Catches: a second import that fails on the key the first one took, or stores twice. A
    // probabilistic net: the calls overlap in some rounds, and the lock test below forces one.
    Fixture f;
    PgPool pool2{{.conninfo = f.dsn(), .size = 2}};
    OutboundPackStore other{pool2};
    REQUIRE(other.is_open());
    constexpr int kRounds = 60;
    int added = 0;
    int again = 0;
    int others = 0;
    for (int round = 0; round < kRounds; ++round) {
        const auto bytes = pack_text("custom_raced_" + std::to_string(round), 1);
        const auto one = checked_of(bytes, "ticket a");
        const auto two = checked_of(bytes, "ticket b");
        ImportResult a = not_run();
        ImportResult b = not_run();
        Together pair{[&] { a = f.store->import_pack(one, "alice", "build-a"); },
                      [&] {
                          b = other.import_pack(two, "bob", "build-b");
                      }};
        pair.run();
        const ImportResult* fresh = nullptr;
        const ImportResult* stored = nullptr;
        for (const auto* r : {&a, &b}) {
            if (r->has_value() && !(*r)->already_stored)
                fresh = r;
            else if (r->has_value())
                stored = r;
            else
                ++others;
        }
        if (fresh)
            ++added;
        if (stored)
            ++again;
        if (fresh && stored) {
            // The one that waited answers the row the other wrote.
            CHECK((*stored)->summary.id == (*fresh)->summary.id);
            CHECK((*stored)->summary.recorded_by == (*fresh)->summary.recorded_by);
        }
    }
    CHECK(others == 0);
    CHECK(added == kRounds);
    CHECK(again == kRounds);
    CHECK(f.packs() == std::to_string(kRounds));
    CHECK(f.definitions() == std::to_string(2 * kRounds));
}

TEST_CASE("pack import[pg]: two imports of one version with other bytes at once store one",
          "[pg][outbound_pack_store]") {
    // Catches: a lock taken after the look-up (the loser fails on the key instead of reading the
    // winner's row, so it answers StoreUnavailable and not VersionExists).
    Fixture f;
    PgPool pool2{{.conninfo = f.dsn(), .size = 2}};
    OutboundPackStore other{pool2};
    REQUIRE(other.is_open());
    constexpr int kRounds = 40;
    int won = 0;
    int clashed = 0;
    int others = 0;
    for (int round = 0; round < kRounds; ++round) {
        const auto name = "custom_clash_" + std::to_string(round);
        const auto x = pack_text(name, 1, 200);
        const auto y = pack_text(name, 1, 300);
        const auto one = checked_of(x);
        const auto two = checked_of(y);
        ImportResult a = not_run();
        ImportResult b = not_run();
        Together pair{[&] { a = f.store->import_pack(one, "alice", "b"); },
                      [&] {
                          b = other.import_pack(two, "bob", "b");
                      }};
        pair.run();
        if (a.has_value() && !b.has_value() && b.error().code == Import::VersionExists) {
            ++won;
            ++clashed;
            CHECK(b.error().stored_digest == hex_of(x));
        } else if (b.has_value() && !a.has_value() && a.error().code == Import::VersionExists) {
            ++won;
            ++clashed;
            CHECK(a.error().stored_digest == hex_of(y));
        } else {
            ++others;
        }
    }
    CHECK(others == 0);
    CHECK(won == kRounds);
    CHECK(clashed == kRounds);
    CHECK(f.packs() == std::to_string(kRounds));
}

TEST_CASE("pack import[pg]: two new imports at 199 stored leave exactly 200",
          "[pg][outbound_pack_store]") {
    // Catches: a count read before the other import's insert is visible, which lets both in.
    for (int round = 0; round < 5; ++round) {
        INFO(round);
        Fixture f;
        PgPool pool2{{.conninfo = f.dsn(), .size = 2}};
        OutboundPackStore other{pool2};
        REQUIRE(other.is_open());
        seed_imported(f, 199);
        const auto x = pack_text("custom_x", 1);
        const auto y = pack_text("custom_y", 1);
        const auto one = checked_of(x);
        const auto two = checked_of(y);
        ImportResult a = not_run();
        ImportResult b = not_run();
        Together pair{[&] { a = f.store->import_pack(one, "alice", "b"); },
                      [&] {
                          b = other.import_pack(two, "bob", "b");
                      }};
        pair.run();
        CHECK(a.has_value() != b.has_value());
        CHECK((a.has_value() ? import_error_of(b) : import_error_of(a)) == Import::PackLimit);
        CHECK(f.packs("source = 'imported'") == "200");
    }
}

TEST_CASE("pack import[pg]: an import that waits for the lock reads what the holder committed",
          "[pg][outbound_pack_store]") {
    // Catches: the lock taken after the first look-up, or not at all: the look-up would then not
    // see the row the holder commits, and the insert would fail on its key.
    Fixture f;
    const auto bytes = pack_text("custom_acme", 1);
    PgConn holder{PQconnectdb(f.dsn().c_str())};
    REQUIRE(PQstatus(holder.get()) == CONNECTION_OK);
    const auto run = [&](const std::string& sql) {
        PgResult res{PQexec(holder.get(), sql.c_str())};
        INFO(sql << " -> " << PQerrorMessage(holder.get()));
        REQUIRE(res.ok());
    };
    run("BEGIN");
    run(kTakeImportLock);
    run(insert_imported_sql("custom_acme", 1, text_bytes(bytes), "ticket held", "carol"));
    run(insert_definition_rows_sql("custom_acme",
                                   "('create_record', 0, 'mutation', 'receiver_dedup'), "
                                   "('ping', 1, 'read', '')"));
    const auto mine = checked_of(bytes, "ticket mine");
    ImportResult r = not_run();
    bool waited = false;
    {
        // The second thread commits when a backend is seen waiting for a lock, or after 10 s.
        Together pair{[&] { r = f.store->import_pack(mine, "alice", "build-b"); },
                      [&] {
                          waited = import_lock_waiter_appears(f.dsn(), 10000);
                          PgResult done{PQexec(holder.get(), "COMMIT")};
                      }};
        pair.run();
    }
    CHECK(waited);
    REQUIRE(r.has_value());
    CHECK(r->already_stored);
    CHECK(r->summary.recorded_by == "carol");
    CHECK(r->summary.source_ref == "ticket held");
    CHECK(f.packs() == "1");
    CHECK(f.definitions() == "2");
}

TEST_CASE(
    "pack import[pg]: a held import lock ends the wait in about 3 seconds as StoreUnavailable",
    "[pg][outbound_pack_store]") {
    // Catches: a wait that is not bounded by the import's own lock timeout (the pool's own is 10
    // seconds), a wait that ends at once, a wait for a lock other than the import lock, and a
    // timed-out import that leaves rows behind. The holder keeps the import lock for the whole
    // call, and the waiter is the import lock's own request.
    Fixture f;
    PgConn holder{PQconnectdb(f.dsn().c_str())};
    REQUIRE(PQstatus(holder.get()) == CONNECTION_OK);
    {
        PgResult begin{PQexec(holder.get(), "BEGIN")};
        REQUIRE(begin.ok());
        PgResult lock{PQexec(holder.get(), kTakeImportLock)};
        REQUIRE(lock.ok());
    }
    const auto bytes = pack_text("custom_acme", 1);
    const auto checked = checked_of(bytes);
    LogCapture log;
    ImportResult r = not_run();
    bool waited = false;
    std::chrono::steady_clock::duration took{};
    {
        Together pair{[&] {
                          const auto start = std::chrono::steady_clock::now();
                          r = f.store->import_pack(checked, "alice", "b");
                          took = std::chrono::steady_clock::now() - start;
                      },
                      [&] {
                          waited = import_lock_waiter_appears(f.dsn(), 10000);
                      }};
        pair.run();
    }
    CHECK(waited);
    CHECK(import_error_of(r) == Import::StoreUnavailable);
    CHECK(took >= std::chrono::milliseconds(2500));
    CHECK(took < std::chrono::milliseconds(6000));
    CHECK(has(log.text(), "import lock failed"));
    CHECK(f.packs() == "0");
    CHECK(f.definitions() == "0");
    {
        PgResult done{PQexec(holder.get(), "COMMIT")};
        REQUIRE(done.ok());
    }
    // Nothing is remembered: the same file is stored once the lock is free.
    const auto later = f.store->import_pack(checked, "alice", "b");
    REQUIRE(later.has_value());
    CHECK_FALSE(later->already_stored);
}

TEST_CASE("pack import[pg]: imports on one store object take turns and the second holds no "
          "connection while it waits",
          "[pg][outbound_pack_store]") {
    // Catches: a second import that takes a connection before its turn. The pool has ONE
    // connection, which the first import holds while it waits for the advisory lock; a second
    // import that asked the pool for a connection would be refused within 500 ms (the pool's own
    // fast-fail when every connection is in use), and here it is given 1.2 seconds.
    Fixture f(1);
    PgConn holder{PQconnectdb(f.dsn().c_str())};
    REQUIRE(PQstatus(holder.get()) == CONNECTION_OK);
    {
        PgResult begin{PQexec(holder.get(), "BEGIN")};
        REQUIRE(begin.ok());
        PgResult lock{PQexec(holder.get(), kTakeImportLock)};
        REQUIRE(lock.ok());
    }
    const auto first_bytes = pack_text("custom_one", 1);
    const auto second_bytes = pack_text("custom_two", 1);
    const auto first = checked_of(first_bytes);
    const auto second = checked_of(second_bytes);
    ImportResult a = not_run();
    ImportResult b = not_run();
    bool waited = false;
    {
        Together pair{[&] { a = f.store->import_pack(first, "alice", "b"); },
                      [&] {
                          // The first import holds the only connection and waits.
                          waited = import_lock_waiter_appears(f.dsn(), 10000);
                          std::thread later{[&] {
                              b = f.store->import_pack(second, "bob", "b");
                          }};
                          std::this_thread::sleep_for(std::chrono::milliseconds(1200));
                          PgResult done{PQexec(holder.get(), "COMMIT")};
                          later.join();
                      }};
        pair.run();
    }
    CHECK(waited);
    REQUIRE(a.has_value());
    REQUIRE(b.has_value());
    CHECK_FALSE(a->already_stored);
    CHECK_FALSE(b->already_stored);
    CHECK(a->summary.recorded_by == "alice");
    CHECK(b->summary.recorded_by == "bob");
    CHECK(f.packs() == "2");
}

TEST_CASE("pack import[pg]: an import that gets no turn within 4 seconds stores nothing and is "
          "logged by digest",
          "[pg][outbound_pack_store]") {
    // Catches: a turn that is waited for without a limit, and a refusal that is not logged with
    // the digest of the file. One import is made slow by a trigger; the other answers
    // StoreUnavailable at 4 seconds, and the slow one stores its pack.
    Fixture f;
    f.sql(std::string{"CREATE FUNCTION "} + kS +
          ".slow_insert() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(8); "
          "RETURN NULL; END $$");
    f.sql(std::string{"CREATE TRIGGER slow_insert AFTER INSERT ON "} + kS +
          ".pack FOR EACH ROW EXECUTE FUNCTION " + kS + ".slow_insert()");
    const auto first_bytes = pack_text("custom_one", 1);
    const auto second_bytes = pack_text("custom_two", 1);
    const auto first = checked_of(first_bytes);
    const auto second = checked_of(second_bytes);
    LogCapture log;
    ImportResult a = not_run();
    ImportResult b = not_run();
    {
        Together pair{[&] { a = f.store->import_pack(first, "alice", "b"); },
                      [&] {
                          b = f.store->import_pack(second, "bob", "b");
                      }};
        pair.run();
    }
    // Whichever took the turn first stored its pack; the other one was refused at the turn.
    CHECK(a.has_value() != b.has_value());
    const auto& refused = a.has_value() ? b : a;
    const auto& refused_bytes = a.has_value() ? second_bytes : first_bytes;
    CHECK(import_error_of(refused) == Import::StoreUnavailable);
    CHECK(has(log.text(), "import " + hex_of(refused_bytes) +
                              ": another import on this server holds the turn"));
    CHECK(f.packs() == "1");
}

TEST_CASE("pack import[pg]: a name without custom_ is refused before a connection is taken",
          "[pg][outbound_pack_store]") {
    // Catches: a shipped name stored as imported, and a name check that needs the database.
    Fixture f(1);
    auto held = f.pool->acquire(); // any statement would be StoreUnavailable
    REQUIRE(static_cast<bool>(held));
    std::vector<std::string> texts{pack_text("example_api", 1), pack_text("widget_table", 1),
                                   pack_text("customer_api", 1), pack_text("custom", 1)};
    for (const auto& entry : yuzu::server::kBundledOutboundPacks)
        texts.push_back(entry.second);
    for (const auto& text : texts) {
        const auto pack = parse_pack(text);
        REQUIRE(pack.has_value());
        INFO(pack->name());
        CHECK(import_error_of(f.store->import_pack(checked_of(text), "alice", "b")) ==
              Import::NameReserved);
    }
    held.reset();
    CHECK(f.packs() == "0");
    CHECK(f.definitions() == "0");
}

TEST_CASE("pack import[pg]: an empty account is refused, logged, and stores nothing",
          "[pg][outbound_pack_store]") {
    // Catches: a row that the table's own check (recorded_by is empty only for shipped) would
    // refuse with a database error, and an import with no one to record.
    Fixture f;
    const auto bytes = pack_text("custom_acme", 1);
    LogCapture log;
    CHECK(import_error_of(f.store->import_pack(checked_of(bytes), "", "b")) ==
          Import::StoreUnavailable);
    CHECK(has(log.text(), "there is no account to record"));
    CHECK(f.packs() == "0");
    CHECK(f.definitions() == "0");
    CHECK(f.store->import_pack(checked_of(bytes), "alice", "b").has_value());
}

TEST_CASE("pack import[pg]: a failure at a statement stores neither table's rows",
          "[pg][outbound_pack_store]") {
    const auto bytes = pack_text("custom_acme", 1);
    const auto empty = [](const Fixture& f) {
        CHECK(f.packs() == "0");
        CHECK(f.definitions() == "0");
    };
    SECTION("no connection is free") {
        Fixture f(1);
        auto held = f.pool->acquire();
        REQUIRE(static_cast<bool>(held));
        LogCapture log;
        CHECK(import_error_of(f.store->import_pack(checked_of(bytes), "alice", "b")) ==
              Import::StoreUnavailable);
        CHECK(has(log.text(), "no free connection"));
        held.reset();
        empty(f);
        // The fault is not remembered.
        CHECK(f.store->import_pack(checked_of(bytes), "alice", "b").has_value());
    }
    SECTION("the look-up fails") {
        Fixture f;
        f.sql(std::string{"DROP TABLE "} + kS + ".definition");
        CHECK(import_error_of(f.store->import_pack(checked_of(bytes), "alice", "b")) ==
              Import::StoreUnavailable);
        CHECK(f.packs() == "0");
    }
    SECTION("the pack insert is refused") {
        Fixture f;
        f.sql(std::string{"CREATE FUNCTION "} + kS +
              ".refuse_pack() RETURNS trigger LANGUAGE plpgsql "
              "AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$");
        f.sql(std::string{"CREATE TRIGGER refuse_pack BEFORE INSERT ON "} + kS +
              ".pack FOR EACH ROW EXECUTE FUNCTION " + kS + ".refuse_pack()");
        LogCapture log;
        CHECK(import_error_of(f.store->import_pack(checked_of(bytes), "alice", "b")) ==
              Import::StoreUnavailable);
        CHECK(has(log.text(), "pack insert failed"));
        empty(f);
    }
    SECTION("the second definition row is refused") {
        Fixture f;
        f.sql(std::string{"CREATE FUNCTION "} + kS +
              ".refuse_second() RETURNS trigger LANGUAGE plpgsql "
              "AS $$ BEGIN IF NEW.definition_id = 'ping' THEN RAISE EXCEPTION 'refused'; END IF; "
              "RETURN NEW; END $$");
        f.sql(std::string{"CREATE TRIGGER refuse_second BEFORE INSERT ON "} + kS +
              ".definition FOR EACH ROW EXECUTE FUNCTION " + kS + ".refuse_second()");
        CHECK(import_error_of(f.store->import_pack(checked_of(bytes), "alice", "b")) ==
              Import::StoreUnavailable);
        empty(f);
    }
    SECTION("the definitions insert stores fewer rows than the pack has") {
        Fixture f;
        f.sql(std::string{"CREATE FUNCTION "} + kS +
              ".drop_ping() RETURNS trigger LANGUAGE plpgsql "
              "AS $$ BEGIN IF NEW.definition_id = 'ping' THEN RETURN NULL; END IF; RETURN NEW; "
              "END $$");
        f.sql(std::string{"CREATE TRIGGER drop_ping BEFORE INSERT ON "} + kS +
              ".definition FOR EACH ROW EXECUTE FUNCTION " + kS + ".drop_ping()");
        LogCapture log;
        CHECK(import_error_of(f.store->import_pack(checked_of(bytes), "alice", "b")) ==
              Import::StoreUnavailable);
        CHECK(has(log.text(), "definition insert failed"));
        empty(f);
    }
    SECTION("the row read back is not the row written") {
        Fixture f;
        f.trigger_and_checks_off();
        f.sql(std::string{"CREATE FUNCTION "} + kS +
              ".rewrite_content() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN UPDATE " + kS +
              ".pack SET content = convert_to('rewritten', 'UTF8') WHERE id = NEW.id; RETURN NULL; "
              "END $$");
        f.sql(std::string{"CREATE TRIGGER rewrite_content AFTER INSERT ON "} + kS +
              ".pack FOR EACH ROW EXECUTE FUNCTION " + kS + ".rewrite_content()");
        LogCapture log;
        CHECK(import_error_of(f.store->import_pack(checked_of(bytes), "alice", "b")) ==
              Import::Damaged);
        CHECK(has(log.text(), "the rows of this version and digest do not agree"));
        empty(f);
    }
    SECTION("the connection is lost before the commit") {
        Fixture f;
        f.sql(std::string{"CREATE FUNCTION "} + kS +
              ".kill_me() RETURNS trigger LANGUAGE plpgsql "
              "AS $$ BEGIN PERFORM pg_terminate_backend(pg_backend_pid()); PERFORM pg_sleep(2); "
              "RETURN NEW; END $$");
        f.sql(std::string{"CREATE TRIGGER kill_me BEFORE INSERT ON "} + kS +
              ".pack FOR EACH ROW EXECUTE FUNCTION " + kS + ".kill_me()");
        CHECK(import_error_of(f.store->import_pack(checked_of(bytes), "alice", "b")) ==
              Import::StoreUnavailable);
        f.sql(std::string{"DROP TRIGGER kill_me ON "} + kS + ".pack");
        empty(f);
        // The pool does not keep the dead connection: a later call works.
        std::optional<bool> stored;
        for (int attempt = 0; attempt < 3 && !stored; ++attempt) {
            const auto r = f.store->import_pack(checked_of(bytes), "alice", "b");
            if (r)
                stored = !r->already_stored;
        }
        CHECK(stored == true);
    }
    SECTION("the commit is refused") {
        Fixture f;
        f.sql(std::string{"CREATE FUNCTION "} + kS +
              ".fail_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION "
              "'commit refused'; END $$");
        f.sql(std::string{"CREATE CONSTRAINT TRIGGER fail_commit AFTER INSERT ON "} + kS +
              ".pack DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION " + kS +
              ".fail_commit()");
        LogCapture log;
        CHECK(import_error_of(f.store->import_pack(checked_of(bytes), "alice", "b")) ==
              Import::OutcomeUnknown);
        CHECK(has(log.text(), "commit failed: "));
        empty(f);
    }
    SECTION("the connection is lost at the commit") {
        Fixture f;
        f.sql(std::string{"CREATE FUNCTION "} + kS +
              ".kill_at_commit() RETURNS trigger LANGUAGE plpgsql "
              "AS $$ BEGIN PERFORM pg_terminate_backend(pg_backend_pid()); PERFORM pg_sleep(2); "
              "RETURN NULL; END $$");
        f.sql(std::string{"CREATE CONSTRAINT TRIGGER kill_at_commit AFTER INSERT ON "} + kS +
              ".pack DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION " + kS +
              ".kill_at_commit()");
        CHECK(import_error_of(f.store->import_pack(checked_of(bytes), "alice", "b")) ==
              Import::OutcomeUnknown);
        f.sql(std::string{"DROP TRIGGER kill_at_commit ON "} + kS + ".pack");
        empty(f);
        // Sending the same file again says what happened.
        std::optional<bool> stored;
        for (int attempt = 0; attempt < 3 && !stored; ++attempt) {
            const auto r = f.store->import_pack(checked_of(bytes), "alice", "b");
            if (r)
                stored = !r->already_stored;
        }
        CHECK(stored == true);
    }
}

TEST_CASE("pack import[pg]: rows that do not agree with each other or with the pack are Damaged",
          "[pg][outbound_pack_store]") {
    // Catches: a stored row taken as "already stored" without comparing it with the pack, and a
    // row that holds only the digest taken as a clash or a new pack.
    const auto bytes = pack_text("custom_acme", 1);
    const auto rows = "('create_record', 0, 'mutation', 'receiver_dedup'), ('ping', 1, 'read', '')";
    const auto damaged = [&](Fixture& f, std::string_view log_part = {}) {
        const auto before = f.everything();
        const auto id_before = last_id(f);
        LogCapture log;
        CHECK(import_error_of(f.store->import_pack(checked_of(bytes), "alice", "b")) ==
              Import::Damaged);
        CHECK(has(log.text(), log_part));
        CHECK(f.everything() == before);
        CHECK(last_id(f) == id_before);
    };
    // The line that says the rows do not agree names the digest of the file, so that the import
    // can be found.
    const std::string disagree =
        "import " + hex_of(bytes) + ": the rows of this version and digest do not agree";
    SECTION("a shipped row holds the digest") {
        Fixture f;
        f.sql(insert_pack_sql("custom_acme", 1, "shipped", "", text_bytes(bytes)));
        damaged(f, disagree);
    }
    SECTION("an imported row of another name holds the digest") {
        Fixture f;
        f.sql(insert_imported_sql("custom_other", 1, text_bytes(bytes), "ticket", "carol"));
        damaged(f, disagree);
    }
    SECTION("the version's row has no definition rows") {
        Fixture f;
        f.sql(insert_imported_sql("custom_acme", 1, text_bytes(bytes), "ticket", "carol"));
        damaged(f);
    }
    SECTION("the version's row states another registry version") {
        Fixture f;
        f.sql(insert_pack_sql("custom_acme", 1, "imported", "carol", text_bytes(bytes), "", 1,
                              kOutboundRegistryVersion));
        f.sql(insert_definition_rows_sql("custom_acme", rows));
        damaged(f);
    }
    SECTION("the version's row has an id the writer does not make") {
        Fixture f;
        f.sql(insert_with_id_sql(0, "custom_acme", text_bytes(bytes)));
        damaged(f, "column id");
    }
}

TEST_CASE("pack import[pg]: a stored version of another pack format is Damaged and nothing changes",
          "[pg][outbound_pack_store]") {
    // Catches: the import's own bytes, stored under a pack format this server does not read, taken
    // as already stored.
    Fixture f;
    const auto bytes = pack_text("custom_acme", 1);
    f.sql(insert_pack_sql("custom_acme", 1, "imported", "carol", text_bytes(bytes), "", 2));
    f.sql(insert_definition_rows_sql(
        "custom_acme",
        "('create_record', 0, 'mutation', 'receiver_dedup'), ('ping', 1, 'read', '')"));
    REQUIRE(f.value(std::string{"SELECT pack_format FROM "} + kS + ".pack") == "2");
    const auto before = f.everything();
    const auto id_before = last_id(f);
    CHECK(import_error_of(f.store->import_pack(checked_of(bytes), "alice", "b")) ==
          Import::Damaged);
    CHECK(f.everything() == before);
    CHECK(last_id(f) == id_before);
}

TEST_CASE("pack import[pg]: a row read back with another recorder, origin or build is Damaged and "
          "stores nothing",
          "[pg][outbound_pack_store]") {
    // Catches: a stored row that is not the one written (here a trigger that is added after the
    // store has opened and passed its start check) taken as the answer.
    const auto bytes = pack_text("custom_acme", 1);
    const auto rewritten = [&](const std::string& column) {
        INFO(column);
        Fixture f;
        f.sql(std::string{"CREATE FUNCTION "} + kS +
              ".rewrite_column() RETURNS trigger LANGUAGE "
              "plpgsql AS $$ BEGIN NEW." +
              column + " := 'rewritten'; RETURN NEW; END $$");
        f.sql(std::string{"CREATE TRIGGER rewrite_column BEFORE INSERT ON "} + kS +
              ".pack FOR EACH ROW EXECUTE FUNCTION " + kS + ".rewrite_column()");
        const auto before = f.everything();
        LogCapture log;
        CHECK(import_error_of(f.store->import_pack(checked_of(bytes, "ticket 5"), "alice",
                                                   "build-one")) == Import::Damaged);
        CHECK(has(log.text(), "the stored row differs from the one just written"));
        CHECK(f.everything() == before);
        CHECK(f.packs() == "0");
        CHECK(f.definitions() == "0");
    };
    SECTION("the recorder") {
        rewritten("recorded_by");
    }
    SECTION("the origin") {
        rewritten("source_ref");
    }
    SECTION("the build") {
        rewritten("recorded_build");
    }
}

TEST_CASE("pack import[pg]: a version's row with other bytes and a second row that holds the "
          "digest are Damaged",
          "[pg][outbound_pack_store]") {
    // Catches: two rows answering the look-up (the version's, and another that holds the import's
    // digest) read as one, so that the first is taken as a clash or as the import.
    const auto bytes = pack_text("custom_acme", 1);
    const auto other = pack_text("custom_acme", 1, 300);
    const auto run = [&](bool version_first) {
        Fixture f;
        const auto version_row =
            insert_imported_sql("custom_acme", 1, text_bytes(other), "ticket", "carol");
        const auto digest_row =
            insert_imported_sql("custom_other", 1, text_bytes(bytes), "ticket", "carol");
        f.sql(version_first ? version_row : digest_row);
        f.sql(version_first ? digest_row : version_row);
        REQUIRE(f.packs() == "2");
        const auto before = f.everything();
        const auto id_before = last_id(f);
        LogCapture log;
        CHECK(import_error_of(f.store->import_pack(checked_of(bytes), "alice", "b")) ==
              Import::Damaged);
        CHECK(has(log.text(), "the rows of this version and digest do not agree"));
        CHECK(f.everything() == before);
        CHECK(last_id(f) == id_before);
    };
    SECTION("the version's row is the first stored") {
        run(true);
    }
    SECTION("the version's row is the second stored") {
        run(false);
    }
}

TEST_CASE("pack import[pg]: no byte of the file is logged", "[pg][outbound_pack_store]") {
    // Catches: a log line that carries the file's text, or the database's quote of the row.
    auto marked = [](std::uint32_t version, int shape = 200) {
        auto text = pack_text("custom_acme", version, shape);
        const std::string reference = "Example API guide, section 4";
        text.replace(text.find(reference), reference.size(), "zqx-marker-7731");
        return text;
    };
    Fixture f;
    LogCapture log;
    // The bytes are not the pack's: the database's own check refuses the row, and its error text
    // quotes the failing row after the first line.
    const auto wrong = marked(1, 300);
    auto pack = parse_pack(marked(1));
    REQUIRE(pack.has_value());
    const CheckedPackImport mismatched{std::move(*pack), wrong, "ticket"};
    CHECK(import_error_of(f.store->import_pack(mismatched, "alice", "b")) ==
          Import::StoreUnavailable);
    CHECK(has(log.text(), "import " + hex_of(marked(1)) + ": pack insert failed"));
    CHECK(f.packs() == "0");
    const auto stored = marked(2);
    REQUIRE(f.store->import_pack(checked_of(stored), "alice", "b").has_value());
    REQUIRE(f.store->import_pack(checked_of(stored), "alice", "b").has_value());
    CHECK(import_error_of(f.store->import_pack(checked_of(marked(2, 300)), "alice", "b")) ==
          Import::VersionExists);
    f.sql(std::string{"CREATE FUNCTION "} + kS +
          ".fail_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION "
          "'commit refused'; END $$");
    f.sql(std::string{"CREATE CONSTRAINT TRIGGER fail_commit AFTER INSERT ON "} + kS +
          ".pack DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION " + kS +
          ".fail_commit()");
    CHECK(import_error_of(f.store->import_pack(checked_of(marked(3)), "alice", "b")) ==
          Import::OutcomeUnknown);
    CHECK(has(log.text(), "OutboundPackStore: import "));
    CHECK_FALSE(has(log.text(), "zqx"));
    CHECK_FALSE(has(log.text(), bytes_hex("zqx-marker-7731")));
    CHECK_FALSE(has(log.text(), "alice"));
}

TEST_CASE("pack import[pg]: the start check of the shipped packs finds no mismatch after an import",
          "[pg][outbound_pack_store]") {
    Fixture f;
    const auto bytes = pack_text("custom_acme", 1);
    REQUIRE(f.store->import_pack(checked_of(bytes), "alice", "b").has_value());
    const auto& shipped = yuzu::server::kBundledOutboundPacks;
    LogCapture log;
    CHECK(record_shipped_packs(*f.store, shipped, "build-one", f.metrics));
    CHECK(f.metrics.gauge(kStoredPackMismatchMetric).value() == 0);
    CHECK_FALSE(has(log.text(), "[error]"));
    CHECK(f.packs("source = 'shipped'") == std::to_string(shipped.size()));
    CHECK(f.packs("source = 'imported'") == "1");
    // A second start records nothing and finds no mismatch.
    CHECK(record_shipped_packs(*f.store, shipped, "build-two", f.metrics));
    CHECK(f.metrics.gauge(kStoredPackMismatchMetric).value() == 0);
    CHECK(f.packs() == std::to_string(shipped.size() + 1));
}

namespace {

/// The one backend the enqueue service needs to refuse a definition: it answers no connection and
/// stores nothing.
class NoQueueBackend final : public SubmitBackend {
public:
    int enqueued = 0;
    [[nodiscard]] bool open() const override { return true; }
    [[nodiscard]] std::expected<Connection, ConnectionError>
    connection(std::int64_t) const override {
        return std::unexpected(ConnectionError::NotFound);
    }
    [[nodiscard]] std::expected<EnqueueOutcome, RequestError> enqueue(const NewRequest&) override {
        ++enqueued;
        return std::unexpected(RequestError::Unavailable);
    }
};

} // namespace

TEST_CASE("pack import[pg]: control: a connection and a request refuse the name of an imported "
          "pack, as the catalogue is the shipped packs",
          "[pg][outbound_pack_store]") {
    // A control, not a test of import_pack: the catalogue is built from the packs the server
    // ships, as the server builds it, and has no link to the store, so no change to the import can
    // fail this case. What holds the catalogue to the shipped packs is check 24 of
    // tests/test_outbound_seam_lexical.py. The case shows what a caller meets: the name of an
    // imported pack is refused by a connection and by a request.
    Fixture f;
    auto loaded = load_packs(yuzu::server::kBundledOutboundPacks);
    REQUIRE(loaded.has_value());
    REQUIRE_FALSE(loaded->empty());
    const std::string shipped_pack = loaded->front().name();
    const std::string shipped_definition{loaded->front().definitions().front().id};
    const DefinitionCatalogue catalogue{std::move(*loaded)};
    const auto bytes = pack_text("custom_acme", 1);
    REQUIRE(f.store->import_pack(checked_of(bytes), "alice", "b").has_value());
    CHECK(catalogue.find_pack("custom_acme") == nullptr);
    CHECK(catalogue.find("custom_acme", "create_record") == nullptr);

    auto spec = yuzu::test::spec_for(AuthScheme::None);
    spec.allowed = {{shipped_pack, shipped_definition}};
    CHECK_FALSE(validate_connection(spec, catalogue).has_value()); // the control: a shipped one
    spec.allowed = {{"custom_acme", "create_record"}};
    CHECK(validate_connection(spec, catalogue) == ConnectionError::UnknownDefinition);

    NoQueueBackend backend;
    OutboundEnqueueService service{backend, catalogue, [](const SubmitAuditRow&) {
                                       return true;
                                   }};
    SubmitRequest request;
    request.submitter = "alice";
    request.audit_principal = "alice";
    request.correlation_id = "corr-1";
    request.connection_id = 7;
    request.pack = "custom_acme";
    request.definition_id = "create_record";
    request.variables = {{"title", "a title"}};
    CHECK(yuzu::test::error_of(service.submit(request)) == RequestError::UnknownDefinition);
    CHECK(yuzu::test::error_of(service.dry_run(request)) == RequestError::UnknownDefinition);
    request.pack = shipped_pack;
    request.definition_id = shipped_definition;
    CHECK(yuzu::test::error_of(service.submit(request)) != RequestError::UnknownDefinition);
    CHECK(backend.enqueued == 0);
}
