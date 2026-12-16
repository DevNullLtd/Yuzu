/**
 * test_outbound_connection_store.cpp -- PR 1.3 (outbound REST engine): the Postgres connection
 * store (outbound_connection_store.hpp): schema, writes, the sealed credential and its binding to
 * the destination, failure posture and a scan for leaked credential bytes.
 *
 * The [pg] cases skip when YUZU_TEST_POSTGRES_DSN is unset and fail when it is set but broken
 * (docs/postgres-store-playbook.md §7). The cases without that tag need no database.
 */
#include "outbound_connection_store.hpp"

#include "key_provider.hpp"
#include "outbound_connection_support.hpp"
#include "outbound_credential_injection.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "pg/secret_codec.hpp"

#include "../test_helpers.hpp"

#include <catch2/catch_test_macros.hpp>

#include <libpq-fe.h>
#include <spdlog/sinks/ostream_sink.h>
#include <spdlog/spdlog.h>
#include <yuzu/metrics.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace yuzu::server::outbound;
using Err = ConnectionError;
using yuzu::server::FileKeyProvider;
using yuzu::server::pg::PgConn;
using yuzu::server::pg::PgPool;
using yuzu::server::pg::PgResult;
using yuzu::server::pg::SecretCodec;
using yuzu::test::as_bytes;
using yuzu::test::spec_for;

namespace {

constexpr const char* kDegrade = "yuzu_server_outbound_connection_read_degrade_total";

const DefinitionCatalogue& catalogue() {
    static const DefinitionCatalogue kCatalogue = yuzu::test::connection_catalogue();
    return kCatalogue;
}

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

void setup_template(const std::string& dsn) {
    yuzu::test::TempDir keys;
    FileKeyProvider provider(keys.path);
    SecretCodec codec(provider);
    PgConn conn{PQconnectdb(dsn.c_str())};
    if (PQstatus(conn.get()) != CONNECTION_OK)
        throw std::runtime_error("outboundconn template: connect failed");
    PgPool pool{{.conninfo = dsn, .size = 1}};
    OutboundConnectionStore store{pool, codec, catalogue()};
    if (!store.is_open())
        throw std::runtime_error("outboundconn template: store failed to migrate");
    if (!codec.init(conn.get()).has_value())
        throw std::runtime_error("outboundconn template: secret codec init failed");
    // The KEK lives in this process's temporary keys directory, which is gone when a clone runs.
    PgResult reset{PQexec(conn.get(), "DELETE FROM secrets.kek_meta")};
    if (!reset.ok())
        throw std::runtime_error("outboundconn template: kek_meta reset failed");
}

yuzu::test::PgTestTemplate conn_tpl{"outboundconn", &setup_template};

/// An ephemeral database cloned from the template, with its own keys, codec, pool and store, in
/// the order server.cpp builds them.
struct Fixture {
    yuzu::test::TempDir keys;
    std::unique_ptr<FileKeyProvider> provider;
    std::unique_ptr<SecretCodec> codec;
    std::optional<yuzu::test::PostgresTestDb> db;
    std::optional<PgPool> pool;
    yuzu::MetricsRegistry metrics;
    std::unique_ptr<OutboundConnectionStore> store;

    explicit Fixture(bool init_codec = true, std::size_t pool_size = 4) {
        if (yuzu::test::pg_admin_dsn_env() == nullptr)
            SKIP("YUZU_TEST_POSTGRES_DSN not set - Postgres test skipped");
        db.emplace(conn_tpl);
        INFO("fixture status (blank == database came up OK): " << db->error());
        REQUIRE(db->available());
        provider = std::make_unique<FileKeyProvider>(keys.path);
        codec = std::make_unique<SecretCodec>(*provider);
        pool.emplace(PgPool::Options{.conninfo = db->dsn(), .size = pool_size});
        REQUIRE(pool->valid());
        store = std::make_unique<OutboundConnectionStore>(*pool, *codec, catalogue());
        REQUIRE(store->is_open());
        store->set_metrics(&metrics);
        if (init_codec) {
            PgConn conn{PQconnectdb(db->dsn().c_str())};
            REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
            REQUIRE(codec->init(conn.get()).has_value());
        }
    }

    [[nodiscard]] std::string dsn() const { return db->dsn(); }
    void sql(const std::string& text) const { run_sql(dsn(), text); }
    [[nodiscard]] std::string value(const std::string& text) const { return query(dsn(), text); }
    [[nodiscard]] double degrades(const char* reason) {
        return metrics.counter(kDegrade, {{"reason", reason}}).value();
    }

    std::int64_t create(const ConnectionSpec& spec, std::string_view user = "",
                        std::string_view secret = "s3cret-token") {
        std::optional<CredentialInput> cred;
        if (spec.auth != AuthScheme::None)
            cred = CredentialInput{as_bytes(user), as_bytes(secret)};
        const auto id = store->create(spec, cred);
        INFO(connection_error_name(id ? Err::kCount : id.error()));
        REQUIRE(id.has_value());
        return *id;
    }
    Connection get(std::int64_t id) {
        const auto c = store->get(id);
        REQUIRE(c.has_value());
        return *c;
    }
    /// The error of opening the credential of the stored connection as it now reads.
    Err open_error(std::int64_t id) {
        const auto opened = store->open_credential(get(id));
        REQUIRE_FALSE(opened.has_value());
        return opened.error();
    }
};

/// The error of a result, or kCount when it holds a value: a wrong success fails the check instead
/// of aborting in `.error()`.
template <class T> Err error_of(const std::expected<T, Err>& result) {
    return result ? Err::kCount : result.error();
}

std::string str(std::span<const std::uint8_t> bytes) {
    return std::string{bytes.begin(), bytes.end()};
}

std::string hex(std::string_view s) {
    static constexpr char kDigits[] = "0123456789abcdef";
    std::string out;
    for (const char c : s) {
        const auto b = static_cast<unsigned char>(c);
        out += kDigits[b >> 4];
        out += kDigits[b & 0xF];
    }
    return out;
}

std::string base64(std::string_view s) {
    std::string out;
    detail::append_base64(out, s);
    return out;
}

std::string url_encoded(std::string_view s) {
    static constexpr char kDigits[] = "0123456789ABCDEF";
    std::string out;
    for (const char c : s) {
        const auto b = static_cast<unsigned char>(c);
        if (std::isalnum(b) || c == '-' || c == '.' || c == '_' || c == '~') {
            out += c;
        } else {
            out += '%';
            out += kDigits[b >> 4];
            out += kDigits[b & 0xF];
        }
    }
    return out;
}

/// Captures the default logger for one case (restored in the destructor).
class LogCapture {
public:
    LogCapture() : saved_(spdlog::default_logger()) {
        sink_ = std::make_shared<spdlog::sinks::ostream_sink_mt>(stream_);
        auto logger = std::make_shared<spdlog::logger>("outbound_connection_capture", sink_);
        logger->set_level(spdlog::level::trace);
        logger->set_pattern("%v");
        spdlog::set_default_logger(logger);
    }
    ~LogCapture() { spdlog::set_default_logger(saved_); }
    LogCapture(const LogCapture&) = delete;
    LogCapture& operator=(const LogCapture&) = delete;
    [[nodiscard]] std::string text() const { return stream_.str(); }

private:
    std::ostringstream stream_;
    std::shared_ptr<spdlog::sinks::ostream_sink_mt> sink_;
    std::shared_ptr<spdlog::logger> saved_;
};

} // namespace

// ── no database needed ─────────────────────────────────────────────────────

TEST_CASE("connection store: a store that did not open refuses everything",
          "[outbound_connection]") {
    // An unparseable DSN gives an invalid pool, so the store never opens.
    PgPool pool{{.conninfo = "this is not a conninfo string"}};
    yuzu::test::TempDir keys;
    FileKeyProvider provider(keys.path);
    SecretCodec codec(provider);
    yuzu::MetricsRegistry metrics;
    OutboundConnectionStore store{pool, codec, catalogue()};
    REQUIRE_FALSE(store.is_open());
    store.set_metrics(&metrics);
    const auto count = [&](const char* reason) {
        return metrics.counter(kDegrade, {{"reason", reason}}).value();
    };
    for (const char* reason : {"store_not_open", "pool_acquire_timeout", "query_error"})
        CHECK(metrics.serialize().find(std::string{kDegrade} + "{reason=\"" + reason + "\"} 0") !=
              std::string::npos);
    CHECK(codec.registered_columns().empty());

    const auto spec = spec_for(AuthScheme::None);
    CHECK(error_of(store.create(spec, std::nullopt)) == Err::StoreUnavailable);
    CHECK(error_of(store.update(1, spec, std::nullopt)) == Err::StoreUnavailable);
    CHECK(error_of(store.set_paused(1, true)) == Err::StoreUnavailable);
    CHECK(error_of(store.remove(1)) == Err::StoreUnavailable);
    CHECK(count("store_not_open") == 0); // writes are not reads
    CHECK(error_of(store.get(1)) == Err::StoreUnavailable);
    CHECK(error_of(store.list()) == Err::StoreUnavailable);
    CHECK(error_of(store.open_credential(Connection{})) == Err::StoreUnavailable);
    CHECK(count("store_not_open") == 3);
}

// ── schema ─────────────────────────────────────────────────────────────────

TEST_CASE("connection store[pg]: a fresh database is migrated", "[pg][outbound_connection]") {
    YUZU_REQUIRE_PG_MIGRATION_DB(db);
    yuzu::test::TempDir keys;
    FileKeyProvider provider(keys.path);
    SecretCodec codec(provider);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    OutboundConnectionStore store{pool, codec, catalogue()};
    REQUIRE(store.is_open());
    CHECK(query(db.dsn(),
                "SELECT table_name FROM information_schema.tables WHERE table_schema = "
                "'outbound_connection_store' ORDER BY 1") == "connection\nconnection_definition");
    const auto columns = codec.registered_columns();
    REQUIRE(columns.size() == 1);
    CHECK(columns[0].store == "outbound_connection_store");
    CHECK(columns[0].table == "connection");
    CHECK(columns[0].column == "credential");
    CHECK(columns[0].pk_column == "id");
    // A second registration of the column is refused, so a second store on the codec is not open.
    OutboundConnectionStore again{pool, codec, catalogue()};
    CHECK_FALSE(again.is_open());
}

TEST_CASE("connection store[pg]: a broken or foreign schema leaves the store closed",
          "[pg][outbound_connection]") {
    YUZU_REQUIRE_PG_MIGRATION_DB(db);
    yuzu::test::TempDir keys;
    FileKeyProvider provider(keys.path);
    SecretCodec codec(provider);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    SECTION("a table without a recorded version") {
        run_sql(db.dsn(), "CREATE SCHEMA outbound_connection_store;"
                          "CREATE TABLE outbound_connection_store.connection (x int)");
    }
    SECTION("a migration that fails") {
        run_sql(db.dsn(), "CREATE SCHEMA outbound_connection_store;"
                          "CREATE TYPE outbound_connection_store.connection AS (x int)");
    }
    OutboundConnectionStore store{pool, codec, catalogue()};
    CHECK_FALSE(store.is_open());
    CHECK(codec.registered_columns().empty());
}

// ── writes and reads ───────────────────────────────────────────────────────

TEST_CASE("connection store[pg]: create, get and list round trip each scheme",
          "[pg][outbound_connection]") {
    Fixture f;
    std::vector<std::int64_t> ids;
    std::vector<ConnectionSpec> specs;
    int n = 0;
    for (const auto auth : {AuthScheme::None, AuthScheme::Basic, AuthScheme::BearerStatic,
                            AuthScheme::ApiKeyHeader}) {
        auto spec = spec_for(auth, "c" + std::to_string(n++));
        spec.host = n == 2 ? "2606:4700::1111" : "records.example.com";
        spec.port = static_cast<std::uint16_t>(8000 + n);
        std::swap(spec.allowed[0], spec.allowed[1]); // stored in any order
        ids.push_back(f.create(spec, auth == AuthScheme::Basic ? "user" : ""));
        std::swap(spec.allowed[0], spec.allowed[1]); // read back sorted
        specs.push_back(spec);
    }
    const auto listed = f.store->list();
    REQUIRE(listed.has_value());
    REQUIRE(listed->size() == 4);
    for (std::size_t i = 0; i < ids.size(); ++i) {
        INFO(i);
        const auto c = f.get(ids[i]);
        CHECK(c.id == ids[i]);
        CHECK(c.spec == specs[i]);
        CHECK_FALSE(c.paused);
        CHECK(c.created_at > 0);
        CHECK(c.updated_at == c.created_at);
        CHECK((*listed)[i].id == ids[i]);
        CHECK((*listed)[i].spec == specs[i]);
    }
    CHECK(f.value("SELECT (credential IS NULL)::int FROM outbound_connection_store.connection "
                  "ORDER BY id") == "1\n0\n0\n0");

    auto empty = spec_for(AuthScheme::None, "nothing_allowed");
    empty.allowed = {};
    CHECK(f.get(f.create(empty)).spec.allowed.empty());
}

TEST_CASE("connection store[pg]: a refused write stores nothing", "[pg][outbound_connection]") {
    Fixture f;
    auto spec = spec_for(AuthScheme::BearerStatic);
    const CredentialInput good{as_bytes(""), as_bytes("tok")};
    const CredentialInput spaced{as_bytes(""), as_bytes("t k")};
    auto bad = spec;
    bad.host = "10.0.0.1";
    CHECK(error_of(f.store->create(bad, good)) == Err::DestinationRefused);
    CHECK(error_of(f.store->create(spec, std::nullopt)) == Err::CredentialRequired);
    CHECK(error_of(f.store->create(spec, spaced)) == Err::BadCredential);
    CHECK(error_of(f.store->create(spec_for(AuthScheme::None), good)) == Err::CredentialNotWanted);
    CHECK(f.value("SELECT count(*) FROM outbound_connection_store.connection") == "0");

    const auto id = f.create(spec);
    CHECK(error_of(f.store->update(id, bad, good)) == Err::DestinationRefused);
    CHECK(error_of(f.store->update(id, spec, spaced)) == Err::BadCredential);
    CHECK(f.get(id).spec == spec);
}

TEST_CASE("connection store[pg]: the slug is unique and cannot change",
          "[pg][outbound_connection]") {
    Fixture f;
    const auto spec = spec_for(AuthScheme::None, "one");
    const auto id = f.create(spec);
    CHECK(error_of(f.store->create(spec, std::nullopt)) == Err::SlugTaken);
    auto renamed = spec;
    renamed.slug = "two";
    CHECK(error_of(f.store->update(id, renamed, std::nullopt)) == Err::SlugImmutable);
    CHECK(f.get(id).spec.slug == "one");
    CHECK(f.value("SELECT count(*) FROM outbound_connection_store.connection_definition") == "2");
}

TEST_CASE("connection store[pg]: the store holds at most kMaxConnections",
          "[pg][outbound_connection]") {
    Fixture f;
    f.sql("INSERT INTO outbound_connection_store.connection (slug, host, port, auth_scheme) "
          "SELECT 's' || g, 'h.example', 443, 'none' FROM generate_series(1, " +
          std::to_string(kMaxConnections - 1) + ") g");
    f.create(spec_for(AuthScheme::None, "last"));
    CHECK(error_of(f.store->create(spec_for(AuthScheme::None, "over"), std::nullopt)) ==
          Err::TooManyConnections);
    const auto listed = f.store->list();
    REQUIRE(listed.has_value());
    CHECK(listed->size() == kMaxConnections);
}

TEST_CASE("connection store[pg]: the allowed list is replaced with the row, or not at all",
          "[pg][outbound_connection]") {
    Fixture f;
    const auto spec = spec_for(AuthScheme::None);
    const auto id = f.create(spec);
    auto next = spec;
    next.allowed = {{"other_api", "ping"}};
    REQUIRE(f.store->update(id, next, std::nullopt).has_value());
    CHECK(f.get(id).spec.allowed == next.allowed);

    f.sql("CREATE FUNCTION public.refuse_insert() RETURNS trigger LANGUAGE plpgsql AS "
          "$$ BEGIN RAISE EXCEPTION 'refused by the test'; END $$;"
          "CREATE TRIGGER refuse_insert BEFORE INSERT ON "
          "outbound_connection_store.connection_definition FOR EACH ROW "
          "EXECUTE FUNCTION public.refuse_insert()");
    auto broken = spec;
    broken.host = "other.example.com";
    CHECK(error_of(f.store->update(id, broken, std::nullopt)) == Err::DbError);
    CHECK(f.get(id).spec == next);
    CHECK(error_of(f.store->create(spec_for(AuthScheme::None, "second"), std::nullopt)) ==
          Err::DbError);
    CHECK(f.value("SELECT count(*) FROM outbound_connection_store.connection") == "1");
}

TEST_CASE("connection store[pg]: pause, resume, remove and a missing id",
          "[pg][outbound_connection]") {
    Fixture f;
    const auto id = f.create(spec_for(AuthScheme::BearerStatic));
    f.sql("UPDATE outbound_connection_store.connection SET created_at = 1, updated_at = 1");
    REQUIRE(f.store->set_paused(id, true).has_value());
    CHECK(f.get(id).paused);
    CHECK(f.get(id).updated_at > 1);
    CHECK(f.get(id).created_at == 1);
    REQUIRE(f.store->set_paused(id, false).has_value());
    CHECK_FALSE(f.get(id).paused);

    const auto snapshot = f.get(id);
    REQUIRE(f.store->remove(id).has_value());
    CHECK(f.value("SELECT count(*) FROM outbound_connection_store.connection_definition") == "0");
    CHECK(error_of(f.store->get(id)) == Err::NotFound);
    CHECK(error_of(f.store->set_paused(id, true)) == Err::NotFound);
    CHECK(error_of(f.store->remove(id)) == Err::NotFound);
    CHECK(error_of(f.store->update(id, spec_for(AuthScheme::None), std::nullopt)) == Err::NotFound);
    CHECK(error_of(f.store->open_credential(snapshot)) == Err::NotFound);
    const auto listed = f.store->list();
    REQUIRE(listed.has_value());
    CHECK(listed->empty());
}

// ── credentials ────────────────────────────────────────────────────────────

TEST_CASE("connection store[pg]: a change of destination needs the credential again",
          "[pg][outbound_connection]") {
    Fixture f;
    const auto spec = spec_for(AuthScheme::ApiKeyHeader);
    const auto id = f.create(spec, "", "first-key");
    const auto refused = [&](const char* what, const ConnectionSpec& next) {
        INFO(what);
        const auto r = f.store->update(id, next, std::nullopt);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == Err::CredentialRequired);
    };
    auto next = spec;
    next.host = "other.example.com";
    refused("host", next);
    next = spec;
    next.port = 444;
    refused("port", next);
    next = spec;
    next.path_prefix = "/a";
    refused("path prefix", next);
    next = spec;
    next.auth = AuthScheme::BearerStatic;
    next.api_key_header = "";
    refused("scheme", next);
    next = spec;
    next.api_key_header = "X-Api-Key";
    refused("key header", next);
    CHECK(f.get(id).spec == spec);

    // Unchanged destination: the stored credential stays.
    next = spec;
    next.allowed = {{"example_api", "ping"}};
    REQUIRE(f.store->update(id, next, std::nullopt).has_value());
    auto opened = f.store->open_credential(f.get(id));
    REQUIRE(opened.has_value());
    CHECK(str(opened->secret()) == "first-key");

    // A new destination with a credential.
    next.host = "other.example.com";
    REQUIRE(f.store->update(id, next, CredentialInput{as_bytes(""), as_bytes("second-key")})
                .has_value());
    opened = f.store->open_credential(f.get(id));
    REQUIRE(opened.has_value());
    CHECK(str(opened->secret()) == "second-key");

    // To no authentication: the blob goes. Back again: a credential is needed.
    auto none = next;
    none.auth = AuthScheme::None;
    none.api_key_header = "";
    CHECK(error_of(f.store->update(id, none, CredentialInput{as_bytes(""), as_bytes("x")})) ==
          Err::CredentialNotWanted);
    REQUIRE(f.store->update(id, none, std::nullopt).has_value());
    CHECK(f.value("SELECT (credential IS NULL)::int FROM outbound_connection_store.connection") ==
          "1");
    CHECK(f.open_error(id) == Err::CredentialUnavailable);
    CHECK(error_of(f.store->update(id, next, std::nullopt)) == Err::CredentialRequired);
}

TEST_CASE("connection store[pg]: an opened credential holds the exact bytes",
          "[pg][outbound_connection]") {
    Fixture f;
    const std::string user = "caf\xC3\xA9 user";
    const std::string secret = std::string("p\0:\xFF w", 6);
    const auto basic = f.create(spec_for(AuthScheme::Basic, "basic_one"), user, secret);
    auto opened = f.store->open_credential(f.get(basic));
    REQUIRE(opened.has_value());
    CHECK(str(opened->user()) == user);
    CHECK(str(opened->secret()) == secret);

    const OpenedCredential moved = std::move(*opened);
    CHECK(str(moved.secret()) == secret);
    CHECK(opened->user().empty()); // NOLINT(bugprone-use-after-move): the moved-from views
    CHECK(opened->secret().empty());

    const auto bearer = f.create(spec_for(AuthScheme::BearerStatic, "bearer_one"), "", "tok+/=");
    const auto second = f.store->open_credential(f.get(bearer));
    REQUIRE(second.has_value());
    CHECK(second->user().empty());
    CHECK(str(second->secret()) == "tok+/=");

    CHECK(f.open_error(f.create(spec_for(AuthScheme::None, "none_one"))) ==
          Err::CredentialUnavailable);
}

TEST_CASE("connection store[pg]: a snapshot that no longer matches the row is Changed",
          "[pg][outbound_connection]") {
    Fixture f;
    auto spec = spec_for(AuthScheme::BearerStatic);
    const auto id = f.create(spec);
    const auto before = f.get(id);
    REQUIRE(f.store->set_paused(id, true).has_value());
    CHECK(error_of(f.store->open_credential(before)) == Err::Changed);
    REQUIRE(f.store->set_paused(id, false).has_value());
    CHECK(f.store->open_credential(before).has_value());
    spec.allowed = {{"example_api", "ping"}};
    REQUIRE(f.store->update(id, spec, std::nullopt).has_value());
    CHECK(error_of(f.store->open_credential(before)) == Err::Changed);
    auto forged = f.get(id);
    forged.spec.host = "other.example.com";
    CHECK(error_of(f.store->open_credential(forged)) == Err::Changed);
}

TEST_CASE("connection store[pg]: a credential does not follow an edited row",
          "[pg][outbound_connection][security]") {
    Fixture f;
    const auto id = f.create(spec_for(AuthScheme::ApiKeyHeader), "", "bound-key");
    const std::string where = " WHERE id = " + std::to_string(id);
    const std::string table = "UPDATE outbound_connection_store.connection SET ";
    REQUIRE(f.store->open_credential(f.get(id)).has_value());

    SECTION("host") {
        f.sql(table + "host = 'other.example.com'" + where);
        CHECK(f.open_error(id) == Err::CredentialUnavailable);
    }
    SECTION("port") {
        f.sql(table + "port = 444" + where);
        CHECK(f.open_error(id) == Err::CredentialUnavailable);
    }
    SECTION("path prefix") {
        f.sql(table + "path_prefix = '/a'" + where);
        CHECK(f.open_error(id) == Err::CredentialUnavailable);
    }
    SECTION("scheme") {
        f.sql(table + "auth_scheme = 'bearer_static', api_key_header = ''" + where);
        CHECK(f.open_error(id) == Err::CredentialUnavailable);
    }
    SECTION("key header") {
        f.sql(table + "api_key_header = 'X-Other'" + where);
        CHECK(f.open_error(id) == Err::CredentialUnavailable);
    }
    SECTION("a tampered blob") {
        f.sql(table +
              "credential = set_byte(credential, length(credential) - 1, "
              "get_byte(credential, length(credential) - 1) # 1)" +
              where);
        CHECK(f.open_error(id) == Err::CredentialUnavailable);
    }
    SECTION("a truncated blob") {
        f.sql(table + "credential = substring(credential from 1 for 20)" + where);
        CHECK(f.open_error(id) == Err::CredentialUnavailable);
    }
    SECTION("a blob moved from another row with the same destination") {
        const auto other = f.create(spec_for(AuthScheme::ApiKeyHeader, "other"), "", "other-key");
        f.sql(table +
              "credential = (SELECT credential FROM outbound_connection_store.connection WHERE "
              "id = " +
              std::to_string(other) + ")" + where);
        CHECK(f.open_error(id) == Err::CredentialUnavailable);
    }
    SECTION("the CHECKs refuse a missing blob and a downgrade to no authentication") {
        CHECK(sql_refused(f.dsn(), table + "credential = NULL" + where));
        CHECK(sql_refused(f.dsn(), table + "auth_scheme = 'none', api_key_header = ''" + where));
        CHECK(f.store->open_credential(f.get(id)).has_value());
    }
    SECTION("a missing blob with the CHECKs gone") {
        f.sql("DO $$ DECLARE c text; BEGIN FOR c IN SELECT conname FROM pg_constraint WHERE "
              "conrelid = 'outbound_connection_store.connection'::regclass AND contype = 'c' LOOP "
              "EXECUTE 'ALTER TABLE outbound_connection_store.connection DROP CONSTRAINT ' || "
              "quote_ident(c); END LOOP; END $$");
        f.sql(table + "credential = NULL" + where);
        CHECK(f.open_error(id) == Err::CredentialUnavailable);
    }
}

TEST_CASE("connection store[pg]: a credential sealed for another destination is reported once, "
          "with the connection id",
          "[pg][outbound_connection][security]") {
    Fixture f;
    std::vector<std::int64_t> reported;
    f.store->set_binding_mismatch_sink([&](std::int64_t id) { reported.push_back(id); });
    const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "bound-token");
    const std::string where = " WHERE id = " + std::to_string(id);
    const std::string table = "UPDATE outbound_connection_store.connection SET ";

    // Not reported: success, a stale snapshot, a blob that does not decrypt, no connection.
    const auto before = f.get(id);
    REQUIRE(f.store->open_credential(before).has_value());
    REQUIRE(f.store->set_paused(id, true).has_value());
    CHECK(error_of(f.store->open_credential(before)) == Err::Changed);
    const auto other = f.create(spec_for(AuthScheme::BearerStatic, "other"), "", "t");
    f.sql(table +
          "credential = set_byte(credential, length(credential) - 1, "
          "get_byte(credential, length(credential) - 1) # 1) WHERE id = " +
          std::to_string(other));
    CHECK(f.open_error(other) == Err::CredentialUnavailable);
    CHECK(reported.empty());

    f.sql(table + "host = 'other.example.com'" + where);
    CHECK(f.open_error(id) == Err::CredentialUnavailable);
    CHECK(reported == std::vector<std::int64_t>{id});

    // A sink that throws does not change the answer.
    f.store->set_binding_mismatch_sink([](std::int64_t) { throw std::runtime_error("sink"); });
    CHECK(f.open_error(id) == Err::CredentialUnavailable);
}

TEST_CASE("connection store[pg]: a sealed plaintext of the wrong shape is unavailable",
          "[pg][outbound_connection][security]") {
    Fixture f;
    const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "tok");
    const auto field = [](std::string_view s) {
        std::string out{'\0', '\0', '\0', static_cast<char>(s.size())};
        return out + std::string{s};
    };
    const std::string body = field("records.example.com") + field("443") + field("/a/b") +
                             field("bearer_static") + field("") + field("") + field("tok");
    const auto seal = [&](const std::string& plain) {
        const auto blob =
            f.codec->encrypt(SecretCodec::SecretId{"outbound_connection_store", "connection",
                                                   "credential", SecretCodec::encode_bigint_pk(id)},
                             as_bytes(plain));
        REQUIRE(blob.has_value());
        f.sql("UPDATE outbound_connection_store.connection SET credential = decode('" +
              hex(std::string_view{reinterpret_cast<const char*>(blob->data()), blob->size()}) +
              "', 'hex')");
    };
    seal('\x01' + body);
    const auto opened = f.store->open_credential(f.get(id));
    REQUIRE(opened.has_value());
    CHECK(str(opened->secret()) == "tok");

    for (const std::string& bad : std::vector<std::string>{
             std::string{}, std::string{"\x01"}, '\x02' + body, '\x01' + body + "x",
             '\x01' + body.substr(0, body.size() - 1), '\x01' + body.substr(0, 2),
             '\x01' + std::string{"\xFF\xFF\xFF\xFF"} + body}) {
        INFO("plaintext of " << bad.size() << " bytes");
        seal(bad);
        CHECK(f.open_error(id) == Err::CredentialUnavailable);
    }
}

TEST_CASE("connection store[pg]: without an initialised codec no credential is written",
          "[pg][outbound_connection]") {
    Fixture f{/*init_codec=*/false};
    CHECK(error_of(f.store->create(spec_for(AuthScheme::BearerStatic),
                                   CredentialInput{as_bytes(""), as_bytes("tok")})) ==
          Err::StoreUnavailable);
    CHECK(f.value("SELECT count(*) FROM outbound_connection_store.connection") == "0");
    const auto id = f.create(spec_for(AuthScheme::None));
    auto spec = spec_for(AuthScheme::BearerStatic);
    CHECK(error_of(f.store->update(id, spec, CredentialInput{as_bytes(""), as_bytes("tok")})) ==
          Err::StoreUnavailable);
    CHECK(f.get(id).spec.auth == AuthScheme::None);
}

TEST_CASE("connection store[pg]: a KEK rotation rewraps the credential",
          "[pg][outbound_connection]") {
    Fixture f;
    const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "rotate-me");
    const std::string version = "SELECT encode(substring(credential from 2 for 4), 'hex') FROM "
                                "outbound_connection_store.connection";
    CHECK(f.value(version) == "00000001");
    PgConn conn{PQconnectdb(f.dsn().c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    REQUIRE(f.codec->rotate_kek(conn.get()).has_value());
    REQUIRE(f.codec->rewrap_all(conn.get()).has_value());
    CHECK(f.value(version) == "00000002");
    const auto opened = f.store->open_credential(f.get(id));
    REQUIRE(opened.has_value());
    CHECK(str(opened->secret()) == "rotate-me");
}

// ── failure posture ────────────────────────────────────────────────────────

TEST_CASE("connection store[pg]: a failing query is an error and is counted",
          "[pg][outbound_connection]") {
    Fixture f;
    const auto id = f.create(spec_for(AuthScheme::BearerStatic));
    const auto snapshot = f.get(id);
    f.sql("DROP TABLE outbound_connection_store.connection_definition;"
          "DROP TABLE outbound_connection_store.connection");
    CHECK(error_of(f.store->get(id)) == Err::DbError);
    CHECK(error_of(f.store->list()) == Err::DbError);
    CHECK(error_of(f.store->open_credential(snapshot)) == Err::DbError);
    CHECK(f.degrades("query_error") == 3);
    CHECK(error_of(f.store->set_paused(id, true)) == Err::DbError);
    CHECK(error_of(f.store->remove(id)) == Err::DbError);
    CHECK(error_of(f.store->update(id, snapshot.spec, std::nullopt)) == Err::DbError);
    const auto created = f.store->create(spec_for(AuthScheme::None, "after"), std::nullopt);
    REQUIRE_FALSE(created.has_value());
    CHECK(created.error() == Err::DbError);
    CHECK(f.degrades("query_error") == 3); // writes are not reads
}

TEST_CASE("connection store[pg]: no connection within the bound is StoreUnavailable and counted",
          "[pg][outbound_connection]") {
    Fixture f{true, 1};
    const auto held = f.pool->try_acquire_for(std::chrono::seconds(5));
    REQUIRE(held);
    CHECK(error_of(f.store->get(1)) == Err::StoreUnavailable);
    CHECK(f.degrades("pool_acquire_timeout") == 1);
    CHECK(error_of(f.store->set_paused(1, true)) == Err::StoreUnavailable);
    CHECK(f.degrades("pool_acquire_timeout") == 1);
}

TEST_CASE("connection store[pg]: an unreachable database is never an empty answer",
          "[pg][outbound_connection]") {
    Fixture f;
    const auto id = f.create(spec_for(AuthScheme::None));
    f.db->drop_now();
    const auto gone = [](Err e) {
        return e == Err::DbError || e == Err::StoreUnavailable;
    };
    const auto got = f.store->get(id);
    REQUIRE_FALSE(got.has_value());
    CHECK(gone(got.error()));
    const auto listed = f.store->list();
    REQUIRE_FALSE(listed.has_value());
    CHECK(gone(listed.error()));
    CHECK(f.degrades("query_error") + f.degrades("pool_acquire_timeout") >= 2);
}

// ── leak scan ──────────────────────────────────────────────────────────────

TEST_CASE("connection store[pg]: T-LEAK no credential byte in a row, a log line or an audit detail",
          "[pg][outbound_connection][security]") {
    LogCapture logs;
    Fixture f;
    std::string audit;
    f.codec->set_audit_hook([&](std::string_view verb, const std::string& detail) {
        audit += std::string{verb} + " " + detail + "\n";
    });

    const std::string user = "leak user+name";
    const std::string basic_secret = "Basic S3cret/with space&=?%";
    const std::string bearer_secret = "Bearer+S3cret/value==&?";
    const std::string key_secret = "Key+S3cret/value==&?";
    const auto basic = f.create(spec_for(AuthScheme::Basic, "leak_basic"), user, basic_secret);
    const auto bearer =
        f.create(spec_for(AuthScheme::BearerStatic, "leak_bearer"), "", bearer_secret);
    const auto key = f.create(spec_for(AuthScheme::ApiKeyHeader, "leak_key"), "", key_secret);
    for (const auto id : {basic, bearer, key}) {
        REQUIRE(f.store->open_credential(f.get(id)).has_value());
        REQUIRE(f.store->set_paused(id, true).has_value());
    }
    // Drive the failure paths too: a binding mismatch and a decrypt failure.
    f.sql("UPDATE outbound_connection_store.connection SET port = 444 WHERE id = " +
          std::to_string(basic));
    CHECK(f.open_error(basic) == Err::CredentialUnavailable);
    f.sql("UPDATE outbound_connection_store.connection SET credential = set_byte(credential, "
          "length(credential) - 1, get_byte(credential, length(credential) - 1) # 1) WHERE id = " +
          std::to_string(bearer));
    CHECK(f.open_error(bearer) == Err::CredentialUnavailable);
    CHECK(error_of(f.store->create(spec_for(AuthScheme::Basic, "leak_basic"),
                                   CredentialInput{as_bytes(user), as_bytes(basic_secret)})) ==
          Err::SlugTaken);

    const std::string rows =
        f.value("SELECT row_to_json(t)::text FROM outbound_connection_store.connection t") +
        f.value("SELECT row_to_json(t)::text FROM outbound_connection_store.connection_definition "
                "t");
    REQUIRE(rows.find("leak_basic") != std::string::npos); // the scan reads the rows
    REQUIRE(audit.find("secret.decrypt_failure") != std::string::npos);
    REQUIRE(logs.text().find("outbound_connection_store") != std::string::npos);

    std::vector<std::string> needles{user, basic_secret, bearer_secret, key_secret,
                                     base64(user + ":" + basic_secret)};
    for (std::size_t i = 0; i < 4; ++i) {
        const std::string raw = needles[i];
        needles.push_back(base64(raw));
        needles.push_back(url_encoded(raw));
        needles.push_back(hex(raw));
    }
    for (const auto& needle : needles) {
        INFO("needle " << needle);
        CHECK(rows.find(needle) == std::string::npos);
        CHECK(logs.text().find(needle) == std::string::npos);
        CHECK(audit.find(needle) == std::string::npos);
    }
    f.codec->set_audit_hook({});
}
