/**
 * test_outbound_connection_store.cpp -- PR 1.3 (outbound REST engine): the Postgres connection
 * store (outbound_connection_store.hpp): schema, writes, what is sealed (read back with the codec
 * itself), the send-time credential open, the next credential (stage, promote, discard, with the
 * check that the current credential opens for the row's destination before a stage), failure
 * posture and a scan for leaked credential bytes.
 *
 * The [pg] cases skip when YUZU_TEST_POSTGRES_DSN is unset and fail when it is set but broken
 * (docs/postgres-store-playbook.md §7). The cases without that tag need no database.
 */
#include "outbound_connection_store.hpp"

#include "key_provider.hpp"
#include "kek_op_lock.hpp"
#include "outbound_connection_support.hpp"
#include "outbound_credential_injection.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "pg/secret_codec.hpp"

#include "../test_helpers.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <libpq-fe.h>
#include <spdlog/sinks/ostream_sink.h>
#include <spdlog/spdlog.h>
#include <yuzu/metrics.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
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

std::string str(std::span<const std::uint8_t> bytes) {
    return std::string{reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}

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

    /// An update with the revision the row has now (1 when it cannot be read).
    auto update(std::int64_t id, const ConnectionSpec& spec,
                const std::optional<CredentialInput>& credential) {
        const auto now = store->get(id);
        return store->update(id, now ? now->revision : 1, spec, credential);
    }

    std::int64_t create(const ConnectionSpec& spec, std::string_view user = "",
                        std::string_view secret = "s3cret-token") {
        std::optional<CredentialInput> cred;
        if (spec.auth != AuthScheme::None)
            cred = CredentialInput{as_bytes(user), as_bytes(secret)};
        if (spec.auth == AuthScheme::OAuth2ClientCredentials && user.empty())
            cred = CredentialInput{as_bytes("client-1"), as_bytes(secret)};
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

    /// The error of opening the credential of the row as it is now (kCount when it opened).
    Err open_error(std::int64_t id) {
        const auto opened = store->open_credential(get(id));
        return opened ? Err::kCount : opened.error();
    }

    /// The stored blob of `id` in `column` (`credential` or `next_credential`), as bytes.
    std::vector<std::uint8_t> blob(std::int64_t id, const char* column = "credential") const {
        const auto text = value(
            std::string{"SELECT encode("} + column +
            ", 'hex') FROM outbound_connection_store.connection WHERE id = " + std::to_string(id));
        const auto nibble = [](char c) {
            return c <= '9' ? c - '0' : c - 'a' + 10;
        };
        std::vector<std::uint8_t> out;
        for (std::size_t i = 0; i + 1 < text.size(); i += 2)
            out.push_back(static_cast<std::uint8_t>(nibble(text[i]) * 16 + nibble(text[i + 1])));
        return out;
    }
    /// Decrypt `bytes` as the blob of row `id` in `column`.
    auto decrypt(std::int64_t id, const std::vector<std::uint8_t>& bytes,
                 const char* column = "credential") {
        return codec->decrypt(SecretCodec::SecretId{"outbound_connection_store", "connection",
                                                    column, SecretCodec::encode_bigint_pk(id)},
                              bytes);
    }
    /// The sealed plaintext of `id`, decrypted with the codec and split: after the version byte
    /// (1, or 2 for oauth2_client_credentials), host, port, path prefix, scheme, key header, for
    /// version 2 the token host, token port and token path, then user and secret, each with a
    /// u32-BE length.
    std::vector<std::string> sealed(std::int64_t id, std::uint8_t version = 1,
                                    std::size_t count = 7, const char* column = "credential") {
        const auto plain = decrypt(id, blob(id, column), column);
        REQUIRE(plain.has_value());
        const auto all = plain->span();
        REQUIRE(!all.empty());
        REQUIRE(all[0] == version);
        std::vector<std::string> fields;
        for (std::size_t pos = 1; pos < all.size();) {
            REQUIRE(all.size() - pos >= 4);
            std::size_t n = 0;
            for (std::size_t j = 0; j < 4; ++j)
                n = (n << 8) | all[pos + j];
            pos += 4;
            REQUIRE(all.size() - pos >= n);
            fields.emplace_back(all.begin() + static_cast<std::ptrdiff_t>(pos),
                                all.begin() + static_cast<std::ptrdiff_t>(pos + n));
            pos += n;
        }
        REQUIRE(fields.size() == count);
        return fields;
    }
    /// The same split of the staged blob of `id`.
    std::vector<std::string> next_sealed(std::int64_t id, std::uint8_t version = 1,
                                         std::size_t count = 7) {
        return sealed(id, version, count, "next_credential");
    }
};

/// The error of a result, or kCount when it holds a value: a wrong success fails the check instead
/// of aborting in `.error()`.
template <class T> Err error_of(const std::expected<T, Err>& result) {
    return result ? Err::kCount : result.error();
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
    CHECK(error_of(store.update(1, 1, spec, std::nullopt)) == Err::StoreUnavailable);
    CHECK(error_of(store.set_paused(1, true)) == Err::StoreUnavailable);
    CHECK(error_of(store.remove(1)) == Err::StoreUnavailable);
    const CredentialInput next{as_bytes(""), as_bytes("next-token")};
    CHECK(error_of(store.stage(1, 1, 0, next)) == Err::StoreUnavailable);
    CHECK(error_of(store.promote(1, 1, 1)) == Err::StoreUnavailable);
    CHECK(error_of(store.open_next(1, 1, 0)) == Err::StoreUnavailable);
    CHECK(error_of(store.discard(1, 1)) == Err::StoreUnavailable);
    CHECK(count("store_not_open") == 0); // writes are not reads
    CHECK(error_of(store.get(1)) == Err::StoreUnavailable);
    CHECK(error_of(store.list()) == Err::StoreUnavailable);
    CHECK(count("store_not_open") == 2);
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
    CHECK(query(db.dsn(), "SELECT table_name FROM information_schema.tables WHERE table_schema = "
                          "'outbound_connection_store' ORDER BY 1") ==
          "connection\nconnection_definition\nconnection_oauth\nconnection_tls");
    const auto columns = codec.registered_columns();
    REQUIRE(columns.size() == 2);
    for (std::size_t i = 0; i < columns.size(); ++i) {
        INFO(i);
        CHECK(columns[i].store == "outbound_connection_store");
        CHECK(columns[i].table == "connection");
        CHECK(columns[i].pk_column == "id");
    }
    CHECK(columns[0].column == "credential");
    CHECK(columns[1].column == "next_credential");
    // A second registration of the columns is refused, so a second store on the codec is not open.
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

TEST_CASE("connection store[pg]: a migrated database that lost a table or column leaves the "
          "store closed",
          "[pg][outbound_connection]") {
    YUZU_REQUIRE_PG_MIGRATION_DB(db);
    {
        yuzu::test::TempDir keys;
        FileKeyProvider provider(keys.path);
        SecretCodec codec(provider);
        PgPool pool{{.conninfo = db.dsn(), .size = 2}};
        OutboundConnectionStore first{pool, codec, catalogue()};
        REQUIRE(first.is_open()); // migrated and stamped
    }
    SECTION("the allowed-list table") {
        run_sql(db.dsn(), "DROP TABLE outbound_connection_store.connection_definition");
    }
    SECTION("the token endpoint table") {
        run_sql(db.dsn(), "DROP TABLE outbound_connection_store.connection_oauth");
    }
    SECTION("the TLS settings table") {
        run_sql(db.dsn(), "DROP TABLE outbound_connection_store.connection_tls");
    }
    SECTION("a column of the TLS settings table") {
        run_sql(db.dsn(), "ALTER TABLE outbound_connection_store.connection_tls DROP COLUMN "
                          "min_version");
    }
    SECTION("a client column of the TLS settings table") {
        run_sql(db.dsn(), "ALTER TABLE outbound_connection_store.connection_tls DROP COLUMN "
                          "client_key");
    }
    SECTION("a column of the token endpoint table") {
        run_sql(db.dsn(), "ALTER TABLE outbound_connection_store.connection_oauth DROP COLUMN "
                          "client_auth");
    }
    SECTION("the connection table") {
        run_sql(db.dsn(), "DROP TABLE outbound_connection_store.connection_tls;"
                          "DROP TABLE outbound_connection_store.connection_oauth;"
                          "DROP TABLE outbound_connection_store.connection_definition;"
                          "DROP TABLE outbound_connection_store.connection");
    }
    SECTION("a column the runtime reads") {
        run_sql(db.dsn(), "ALTER TABLE outbound_connection_store.connection DROP COLUMN paused");
    }
    SECTION("the quota group column") {
        run_sql(db.dsn(),
                "ALTER TABLE outbound_connection_store.connection DROP COLUMN quota_group");
    }
    SECTION("the next credential column") {
        run_sql(db.dsn(),
                "ALTER TABLE outbound_connection_store.connection DROP COLUMN next_credential");
    }
    SECTION("the time the next credential was staged") {
        run_sql(db.dsn(),
                "ALTER TABLE outbound_connection_store.connection DROP COLUMN next_staged_at");
    }
    SECTION("the next revision column") {
        run_sql(db.dsn(),
                "ALTER TABLE outbound_connection_store.connection DROP COLUMN next_revision");
    }
    yuzu::test::TempDir keys;
    FileKeyProvider provider(keys.path);
    SecretCodec codec(provider);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    OutboundConnectionStore store{pool, codec, catalogue()};
    CHECK_FALSE(store.is_open());
    CHECK(codec.registered_columns().empty());
}

TEST_CASE("connection store[pg]: the quota group column is empty by default and checked",
          "[pg][outbound_connection]") {
    YUZU_REQUIRE_PG_MIGRATION_DB(db);
    yuzu::test::TempDir keys;
    FileKeyProvider provider(keys.path);
    SecretCodec codec(provider);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    OutboundConnectionStore store{pool, codec, catalogue()};
    REQUIRE(store.is_open());
    CHECK(query(db.dsn(),
                "SELECT data_type || '/' || is_nullable || '/' || column_default FROM "
                "information_schema.columns WHERE table_schema = 'outbound_connection_store' "
                "AND table_name = 'connection' AND column_name = 'quota_group'") ==
          "text/NO/''::text");
    const std::string insert =
        "INSERT INTO outbound_connection_store.connection (slug, host, port, auth_scheme%s) "
        "VALUES ('s', 'h.example.com', 443, 'none'%s)";
    const auto with = [&](const char* column, const char* value) {
        std::string text = insert;
        text.replace(text.find("%s"), 2, column);
        text.replace(text.find("%s"), 2, value);
        return text;
    };
    CHECK_FALSE(sql_refused(db.dsn(), with("", "")));
    CHECK(query(db.dsn(), "SELECT quota_group FROM outbound_connection_store.connection") == "");
    run_sql(db.dsn(), "DELETE FROM outbound_connection_store.connection");
    for (const char* bad : {"Vendor", "1a", "_a", "a-b", "a b", "a:b", "c:1"}) {
        INFO(bad);
        CHECK(
            sql_refused(db.dsn(), with(", quota_group", (std::string{", '"} + bad + "'").c_str())));
    }
    CHECK(
        sql_refused(db.dsn(), with(", quota_group", (", '" + std::string(65, 'a') + "'").c_str())));
    CHECK_FALSE(
        sql_refused(db.dsn(), with(", quota_group", (", '" + std::string(64, 'a') + "'").c_str())));
}

// ── writes and reads ───────────────────────────────────────────────────────

TEST_CASE("connection store[pg]: create, get and list round trip each scheme",
          "[pg][outbound_connection]") {
    Fixture f;
    std::vector<std::int64_t> ids;
    std::vector<ConnectionSpec> specs;
    int n = 0;
    for (const auto auth : {AuthScheme::None, AuthScheme::Basic, AuthScheme::BearerStatic,
                            AuthScheme::ApiKeyHeader, AuthScheme::OAuth2ClientCredentials}) {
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
    REQUIRE(listed->size() == 5);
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
                  "ORDER BY id") == "1\n0\n0\n0\n0");

    auto empty = spec_for(AuthScheme::None, "nothing_allowed");
    empty.allowed = {};
    CHECK(f.get(f.create(empty)).spec.allowed.empty());
}

TEST_CASE("connection store[pg]: the quota group round trips and changes without the credential",
          "[pg][outbound_connection]") {
    Fixture f;
    const auto plain = f.create(spec_for(AuthScheme::None, "alone"));
    CHECK(f.get(plain).spec.quota_group.empty());

    auto spec = spec_for(AuthScheme::ApiKeyHeader, "grouped");
    spec.quota_group = "vendor_a";
    const auto id = f.create(spec, "", "first-key");
    CHECK(f.get(id).spec == spec);
    CHECK(f.get(id).spec.quota_group == "vendor_a");
    const auto listed = f.store->list();
    REQUIRE(listed.has_value());
    REQUIRE(listed->size() == 2);
    CHECK((*listed)[0].spec.quota_group.empty());
    CHECK((*listed)[1].spec.quota_group == "vendor_a");
    CHECK(f.value("SELECT quota_group FROM outbound_connection_store.connection ORDER BY id") ==
          "\nvendor_a");

    // Only the group changes: the stored credential stays, none is asked for, the revision moves.
    const auto before = f.get(id);
    auto next = spec;
    next.quota_group = "vendor_b";
    REQUIRE(f.store->update(id, before.revision, next, std::nullopt).has_value());
    const auto after = f.get(id);
    CHECK(after.spec.quota_group == "vendor_b");
    CHECK(after.revision == before.revision + 1);
    CHECK(f.sealed(id)[6] == "first-key");
    CHECK(f.sealed(id)[0] == spec.host);

    // A replace without the group clears it.
    next.quota_group.clear();
    REQUIRE(f.update(id, next, std::nullopt).has_value());
    CHECK(f.get(id).spec.quota_group.empty());
    CHECK(f.sealed(id)[6] == "first-key");

    // A refused group stores nothing, on create and on update.
    auto bad = spec;
    bad.slug = "refused";
    bad.quota_group = "Not Allowed";
    CHECK(error_of(f.store->create(bad, CredentialInput{as_bytes(""), as_bytes("k")})) ==
          Err::BadQuotaGroup);
    CHECK(f.value("SELECT count(*) FROM outbound_connection_store.connection") == "2");
    bad = next;
    bad.quota_group = std::string(65, 'a');
    CHECK(error_of(f.update(id, bad, std::nullopt)) == Err::BadQuotaGroup);
    CHECK(f.get(id).spec.quota_group.empty());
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
    CHECK(error_of(f.update(id, bad, good)) == Err::DestinationRefused);
    CHECK(error_of(f.update(id, spec, spaced)) == Err::BadCredential);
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
    CHECK(error_of(f.update(id, renamed, std::nullopt)) == Err::SlugImmutable);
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
    REQUIRE(f.update(id, next, std::nullopt).has_value());
    CHECK(f.get(id).spec.allowed == next.allowed);

    f.sql("CREATE FUNCTION public.refuse_insert() RETURNS trigger LANGUAGE plpgsql AS "
          "$$ BEGIN RAISE EXCEPTION 'refused by the test'; END $$;"
          "CREATE TRIGGER refuse_insert BEFORE INSERT ON "
          "outbound_connection_store.connection_definition FOR EACH ROW "
          "EXECUTE FUNCTION public.refuse_insert()");
    auto broken = spec;
    broken.host = "other.example.com";
    CHECK(error_of(f.update(id, broken, std::nullopt)) == Err::DbError);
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

    REQUIRE(f.store->remove(id).has_value());
    CHECK(f.value("SELECT count(*) FROM outbound_connection_store.connection_definition") == "0");
    CHECK(error_of(f.store->get(id)) == Err::NotFound);
    CHECK(error_of(f.store->set_paused(id, true)) == Err::NotFound);
    CHECK(error_of(f.store->remove(id)) == Err::NotFound);
    CHECK(error_of(f.update(id, spec_for(AuthScheme::None), std::nullopt)) == Err::NotFound);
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
        const auto r = f.update(id, next, std::nullopt);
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
    REQUIRE(f.update(id, next, std::nullopt).has_value());
    CHECK(f.sealed(id)[6] == "first-key");

    // A new destination with a credential.
    next.host = "other.example.com";
    REQUIRE(f.update(id, next, CredentialInput{as_bytes(""), as_bytes("second-key")}).has_value());
    CHECK(f.sealed(id)[0] == "other.example.com");
    CHECK(f.sealed(id)[6] == "second-key");

    // To no authentication: the blob goes. Back again: a credential is needed.
    auto none = next;
    none.auth = AuthScheme::None;
    none.api_key_header = "";
    CHECK(error_of(f.update(id, none, CredentialInput{as_bytes(""), as_bytes("x")})) ==
          Err::CredentialNotWanted);
    REQUIRE(f.update(id, none, std::nullopt).has_value());
    CHECK(f.value("SELECT (credential IS NULL)::int FROM outbound_connection_store.connection") ==
          "1");
    CHECK(error_of(f.update(id, next, std::nullopt)) == Err::CredentialRequired);
}

TEST_CASE("connection store[pg]: the sealed plaintext is the destination and the exact credential",
          "[pg][outbound_connection][security]") {
    Fixture f;
    const std::string user = "caf\xC3\xA9 user";
    const std::string secret = std::string("p\0:\xFF w", 6);
    const auto basic = f.create(spec_for(AuthScheme::Basic, "basic_one"), user, secret);
    CHECK(f.sealed(basic) == std::vector<std::string>{"records.example.com", "443", "/a/b", "basic",
                                                      "", user, secret});
    const auto bearer = f.create(spec_for(AuthScheme::BearerStatic, "bearer_one"), "", "tok+/=");
    CHECK(f.sealed(bearer) == std::vector<std::string>{"records.example.com", "443", "/a/b",
                                                       "bearer_static", "", "", "tok+/="});
    auto keyed = spec_for(AuthScheme::ApiKeyHeader, "key_one");
    keyed.host = "2606:4700::1111";
    keyed.port = 8443;
    keyed.path_prefix = "";
    const auto key = f.create(keyed, "", "k");
    CHECK(f.sealed(key) == std::vector<std::string>{"2606:4700::1111", "8443", "", "api_key_header",
                                                    "X-Service-Key", "", "k"});

    // A change of scheme alone is a new destination: it needs the credential and is sealed anew.
    auto changed = spec_for(AuthScheme::BearerStatic, "basic_one");
    CHECK(error_of(f.update(basic, changed, std::nullopt)) == Err::CredentialRequired);
    REQUIRE(f.update(basic, changed, CredentialInput{as_bytes(""), as_bytes("t2")}).has_value());
    CHECK(f.sealed(basic)[3] == "bearer_static");
}

TEST_CASE("connection store[pg]: a blob belongs to its row, and the CHECKs tie it to the scheme",
          "[pg][outbound_connection][security]") {
    Fixture f;
    const auto id = f.create(spec_for(AuthScheme::ApiKeyHeader), "", "bound-key");
    const auto other = f.create(spec_for(AuthScheme::ApiKeyHeader, "other"), "", "other-key");
    CHECK(f.decrypt(id, f.blob(id)).has_value());
    CHECK_FALSE(f.decrypt(id, f.blob(other)).has_value()); // another row's blob
    auto tampered = f.blob(id);
    tampered.back() ^= 1;
    CHECK_FALSE(f.decrypt(id, tampered).has_value());

    const std::string table = "UPDATE outbound_connection_store.connection SET ";
    const std::string where = " WHERE id = " + std::to_string(id);
    CHECK(sql_refused(f.dsn(), table + "credential = NULL" + where));
    CHECK(sql_refused(f.dsn(), table + "auth_scheme = 'none', api_key_header = ''" + where));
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
    CHECK(error_of(f.update(id, spec, CredentialInput{as_bytes(""), as_bytes("tok")})) ==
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
    CHECK(f.sealed(id)[6] == "rotate-me");
}

// ── concurrent writers ─────────────────────────────────────────────────────

namespace {

/// Joins on scope exit. Declare it after every object its thread writes or reads (a result, a
/// duration, a captured helper), so that they outlive the join, and before the connection that
/// blocks the thread, so that a failing check releases the lock first and the join then ends; or
/// the thread's own wait must be bounded.
struct Joiner {
    std::thread thread;
    Joiner() = default;
    Joiner(const Joiner&) = delete;
    Joiner& operator=(const Joiner&) = delete;
    ~Joiner() { join(); }
    void join() {
        if (thread.joinable())
            thread.join();
    }
};

/// Wait until `n` backends of this database wait for a lock.
void wait_for_lock_waiters(const Fixture& f, int n) {
    for (int i = 0; i < 400; ++i) {
        if (std::stoi(f.value("SELECT count(*) FROM pg_stat_activity WHERE datname = "
                              "current_database() AND wait_event_type = 'Lock'")) >= n)
            return;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    FAIL("no " << n << " lock waiters");
}

std::string kek_version_of(const Fixture& f, std::int64_t id) {
    return f.value("SELECT encode(substring(credential from 2 for 4), 'hex') FROM "
                   "outbound_connection_store.connection WHERE id = " +
                   std::to_string(id));
}

/// Stops a write between its row statement and its allowed list until commit() is called.
struct ListLock {
    PgConn conn;
    explicit ListLock(const Fixture& f) : conn{PQconnectdb(f.dsn().c_str())} {
        exec("BEGIN");
        exec("LOCK TABLE outbound_connection_store.connection_definition IN SHARE MODE");
    }
    void commit() { exec("COMMIT"); }
    void exec(const char* sql) const { REQUIRE(PgResult{PQexec(conn.get(), sql)}.ok()); }
};

/// A KEK operation as the rotate and rewrap routes hold it: the cluster-wide lock, taken without
/// waiting, on its own connection.
struct KekOp {
    PgConn conn;
    std::optional<yuzu::server::detail::KekOpLockGuard> held;
    explicit KekOp(const Fixture& f) : conn{PQconnectdb(f.dsn().c_str())} {
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    }
    /// What a route asking now would be answered.
    yuzu::server::detail::KekOpLockAttempt attempt() {
        const auto got = yuzu::server::detail::try_lock_kek_op(conn.get());
        if (got == yuzu::server::detail::KekOpLockAttempt::kAcquired)
            held.emplace(conn.get());
        return got;
    }
    void release() { held.reset(); }
};

constexpr auto kBusy = yuzu::server::detail::KekOpLockAttempt::kConflict;
constexpr auto kTaken = yuzu::server::detail::KekOpLockAttempt::kAcquired;

} // namespace

TEST_CASE("connection store[pg]: an update with a stale revision changes nothing",
          "[pg][outbound_connection]") {
    Fixture f;
    const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "first");
    const auto read = f.get(id);
    CHECK(read.revision == 1);

    auto one = read.spec;
    one.allowed = {{"example_api", "ping"}};
    REQUIRE(f.store->update(id, read.revision, one, std::nullopt).has_value());
    CHECK(f.get(id).revision == 2);

    auto two = read.spec;
    two.host = "other.example.com";
    const CredentialInput second{as_bytes(""), as_bytes("second")};
    CHECK(error_of(f.store->update(id, read.revision, two, second)) == Err::Changed);
    CHECK(f.get(id).spec == one);
    CHECK(f.get(id).revision == 2);
    CHECK(f.sealed(id)[6] == "first");

    // Pausing is not an update: the revision stays.
    REQUIRE(f.store->set_paused(id, true).has_value());
    CHECK(f.get(id).revision == 2);
    REQUIRE(f.store->update(id, 2, two, second).has_value());
    CHECK(f.get(id).revision == 3);
    CHECK(f.get(id).paused);
}

TEST_CASE("connection store[pg]: a credential write during a KEK operation is refused at once",
          "[pg][outbound_connection][security]") {
    Fixture f;
    const auto spec = spec_for(AuthScheme::BearerStatic);
    const auto id = f.create(spec, "", "old");
    const CredentialInput cred{as_bytes(""), as_bytes("new")};
    const auto late = spec_for(AuthScheme::BearerStatic, "late");
    KekOp rotation{f};
    REQUIRE(rotation.attempt() == kTaken);

    // The pool's lock_timeout is 10 s: a write that waited for the lock would take that long. The
    // 9 s bound proves the refusal does not wait on it, and leaves a loaded runner 9 s of slack.
    const auto started = std::chrono::steady_clock::now();
    CHECK(error_of(f.store->create(late, cred)) == Err::StoreUnavailable);
    CHECK(error_of(f.store->update(id, 1, spec, cred)) == Err::StoreUnavailable);
    CHECK(std::chrono::steady_clock::now() - started < std::chrono::seconds(9));
    CHECK(f.value("SELECT count(*) FROM outbound_connection_store.connection") == "1");
    CHECK(f.get(id).revision == 1);
    CHECK(f.sealed(id)[6] == "old");

    // Once the rotation is over the same writes succeed, under the new key.
    REQUIRE(f.codec->rotate_kek(rotation.conn.get()).has_value());
    rotation.release();
    const auto created = f.store->create(late, cred);
    REQUIRE(created.has_value());
    CHECK(kek_version_of(f, *created) == "00000002");
    REQUIRE(f.store->update(id, 1, spec, cred).has_value());
    CHECK(kek_version_of(f, id) == "00000002");
    CHECK(f.sealed(id)[6] == "new");
}

TEST_CASE("connection store[pg]: a KEK operation is answered busy while a credential is written",
          "[pg][outbound_connection][security]") {
    Fixture f;
    const auto existing = f.create(spec_for(AuthScheme::BearerStatic, "existing"), "", "old");
    const auto written_while_busy = [&](auto write) {
        std::optional<bool> wrote;
        Joiner writer;
        ListLock lock{f};
        KekOp operation{f};
        writer.thread = std::thread([&] { wrote = write(); });
        wait_for_lock_waiters(f, 1);
        CHECK(operation.attempt() == kBusy);
        operation.release();
        lock.commit();
        writer.join();
        CHECK(wrote == true);
        CHECK(operation.attempt() == kTaken); // the lock ends with the write
    };
    const CredentialInput cred{as_bytes(""), as_bytes("new")};
    written_while_busy(
        [&] { return f.store->create(spec_for(AuthScheme::BearerStatic), cred).has_value(); });
    written_while_busy([&] {
        return f.store->update(existing, 1, spec_for(AuthScheme::BearerStatic, "existing"), cred)
            .has_value();
    });
}

TEST_CASE("connection store[pg]: a write that seals nothing takes no part in a KEK operation",
          "[pg][outbound_connection]") {
    Fixture f;
    const auto spec = spec_for(AuthScheme::BearerStatic);
    const auto id = f.create(spec, "", "old");
    KekOp operation{f};
    REQUIRE(operation.attempt() == kTaken);
    // A new connection without a credential, a kept credential, pause, remove.
    const auto open_one = f.create(spec_for(AuthScheme::None, "open_one"));
    auto kept = spec;
    kept.allowed = {};
    CHECK(f.store->update(id, 1, kept, std::nullopt).has_value());
    CHECK(f.store->set_paused(id, true).has_value());
    CHECK(f.store->remove(open_one).has_value());
}

TEST_CASE("connection store[pg]: a credential write bounds how long it may sit idle holding the "
          "KEK operation lock",
          "[pg][outbound_connection][security]") {
    Fixture f;
    // Record the setting of the transaction that writes a row.
    f.sql("CREATE TABLE public.seen (value text);"
          "CREATE FUNCTION public.note_bound() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN "
          "INSERT INTO public.seen VALUES "
          "(current_setting('idle_in_transaction_session_timeout')); RETURN NEW; END $$;"
          "CREATE TRIGGER note_bound BEFORE INSERT OR UPDATE ON "
          "outbound_connection_store.connection FOR EACH ROW EXECUTE FUNCTION public.note_bound()");
    const auto spec = spec_for(AuthScheme::BearerStatic);
    const auto id = f.create(spec, "", "old");
    REQUIRE(f.update(id, spec, CredentialInput{as_bytes(""), as_bytes("new")}).has_value());
    CHECK(f.value("SELECT value FROM public.seen") == "15s\n15s");
    // A connection whose own setting is stricter keeps it.
    PgPool strict{
        {.conninfo = f.dsn() + " options='-c idle_in_transaction_session_timeout=5s'", .size = 2}};
    FileKeyProvider provider(f.keys.path);
    SecretCodec codec(provider);
    OutboundConnectionStore second{strict, codec, catalogue()};
    REQUIRE(second.is_open());
    PgConn conn{PQconnectdb(f.dsn().c_str())};
    REQUIRE(codec.init(conn.get()).has_value());
    f.sql("DELETE FROM public.seen");
    REQUIRE(second
                .create(spec_for(AuthScheme::BearerStatic, "strict_one"),
                        CredentialInput{as_bytes(""), as_bytes("tok")})
                .has_value());
    CHECK(f.value("SELECT value FROM public.seen") == "5s");
    // A connection whose own setting is looser, or off, gets the 15 s bound.
    for (const char* loose : {"60s", "0"}) {
        INFO(loose);
        PgPool lax{{.conninfo =
                        f.dsn() + " options='-c idle_in_transaction_session_timeout=" + loose + "'",
                    .size = 2}};
        FileKeyProvider lax_provider(f.keys.path);
        SecretCodec lax_codec(lax_provider);
        OutboundConnectionStore third{lax, lax_codec, catalogue()};
        REQUIRE(third.is_open());
        PgConn lax_conn{PQconnectdb(f.dsn().c_str())};
        REQUIRE(lax_codec.init(lax_conn.get()).has_value());
        f.sql("DELETE FROM public.seen");
        REQUIRE(third
                    .create(spec_for(AuthScheme::BearerStatic, std::string{"lax_"} + loose),
                            CredentialInput{as_bytes(""), as_bytes("tok")})
                    .has_value());
        CHECK(f.value("SELECT value FROM public.seen") == "15s");
    }
}

TEST_CASE("connection store[pg]: a credential write bounds how long it waits for another write "
          "while it holds the KEK operation lock",
          "[pg][outbound_connection][security]") {
    Fixture f;
    const auto spec = spec_for(AuthScheme::BearerStatic);
    const auto id = f.create(spec, "", "old");
    const CredentialInput cred{as_bytes(""), as_bytes("new")};
    // The pool's lock_timeout is 10 s and the write's own bound 2 s: a write bounded only by the
    // pool's would be answered after 10 s. The 9 s check proves the wait is bounded and ends well
    // before the pool's setting, and well inside the 15 s idle bound; it does not time the 2 s.
    const auto bounded = [&](const std::string& blocking_sql, auto write) {
        PgConn other{PQconnectdb(f.dsn().c_str())};
        REQUIRE(PQstatus(other.get()) == CONNECTION_OK);
        REQUIRE(PgResult{PQexec(other.get(), "BEGIN")}.ok());
        REQUIRE(PgResult{PQexec(other.get(), blocking_sql.c_str())}.ok());
        std::optional<Err> answer;
        std::chrono::steady_clock::duration took{};
        Joiner writer;
        writer.thread = std::thread([&] {
            const auto started = std::chrono::steady_clock::now();
            answer = write();
            took = std::chrono::steady_clock::now() - started;
        });
        wait_for_lock_waiters(f, 1);
        KekOp operation{f};
        CHECK(operation.attempt() == kBusy); // the waiting write holds the KEK lock
        writer.join();
        CHECK(answer == Err::StoreUnavailable);
        CHECK(took < std::chrono::seconds(9));
        CHECK(operation.attempt() == kTaken); // and lets go of it when it gives up
        REQUIRE(PgResult{PQexec(other.get(), "ROLLBACK")}.ok());
    };
    SECTION("the create lock") {
        bounded("SELECT pg_advisory_xact_lock(hashtextextended('outbound_connection_store:create', "
                "0))",
                [&] {
                    return error_of(
                        f.store->create(spec_for(AuthScheme::BearerStatic, "late"), cred));
                });
        CHECK(f.value("SELECT count(*) FROM outbound_connection_store.connection") == "1");
    }
    SECTION("the row of the connection") {
        bounded("SELECT 1 FROM outbound_connection_store.connection WHERE id = " +
                    std::to_string(id) + " FOR UPDATE",
                [&] { return error_of(f.store->update(id, 1, spec, cred)); });
        CHECK(f.get(id).revision == 1);
        CHECK(f.sealed(id)[6] == "old");
    }
}

TEST_CASE("connection store[pg]: a lock wait that expires on any statement of a write is "
          "StoreUnavailable and rolls the write back",
          "[pg][outbound_connection][security]") {
    Fixture f;
    const auto spec = spec_for(AuthScheme::BearerStatic);
    const auto id = f.create(spec, "", "old");
    const CredentialInput cred{as_bytes(""), as_bytes("new")};
    // Another session holds what one later statement of the write needs. The write holds the KEK
    // operation lock from its first statement, so its wait is the 2 s bound set for it, not the
    // pool's 10 s; the 9 s check proves the wait ended well before the pool's setting.
    const auto expires = [&](auto write) {
        std::optional<Err> answer;
        std::chrono::steady_clock::duration took{};
        Joiner writer;
        writer.thread = std::thread([&] {
            const auto started = std::chrono::steady_clock::now();
            answer = write();
            took = std::chrono::steady_clock::now() - started;
        });
        wait_for_lock_waiters(f, 1);
        KekOp operation{f};
        CHECK(operation.attempt() == kBusy);
        writer.join();
        CHECK(answer == Err::StoreUnavailable);
        CHECK(took < std::chrono::seconds(9));
        CHECK(operation.attempt() == kTaken);
    };
    const auto late = [&] {
        return error_of(f.store->create(spec_for(AuthScheme::BearerStatic, "late"), cred));
    };
    SECTION("the insert of the row waits for a session that inserts the same slug") {
        PgConn other{PQconnectdb(f.dsn().c_str())};
        REQUIRE(PQstatus(other.get()) == CONNECTION_OK);
        REQUIRE(PgResult{PQexec(other.get(), "BEGIN")}.ok());
        REQUIRE(PgResult{PQexec(other.get(),
                                "INSERT INTO outbound_connection_store.connection (slug, host, "
                                "port, auth_scheme) VALUES ('late', 'h.example.com', 443, 'none')")}
                    .ok());
        expires(late);
        REQUIRE(PgResult{PQexec(other.get(), "ROLLBACK")}.ok());
        CHECK(f.value("SELECT count(*) FROM outbound_connection_store.connection") == "1");
    }
    SECTION("the insert of the allowed list waits for a lock on the list table") {
        ListLock lock{f};
        expires(late);
        lock.commit();
        CHECK(f.value("SELECT count(*) FROM outbound_connection_store.connection") == "1");
    }
    SECTION("the delete of the old allowed list waits for a lock on the list table") {
        ListLock lock{f};
        expires([&] { return error_of(f.store->update(id, 1, spec, cred)); });
        lock.commit();
        CHECK(f.get(id).revision == 1);
        CHECK(f.sealed(id)[6] == "old");
    }
}

TEST_CASE("connection store[pg]: a stricter lock_timeout of the connection wins over the 2 s bound",
          "[pg][outbound_connection][security]") {
    Fixture f;
    // Record the lock_timeout of the transaction that writes a row.
    f.sql("CREATE TABLE public.seen_lock (value text);"
          "CREATE FUNCTION public.note_lock() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN "
          "INSERT INTO public.seen_lock VALUES (current_setting('lock_timeout')); RETURN NEW; "
          "END $$;"
          "CREATE TRIGGER note_lock BEFORE INSERT ON outbound_connection_store.connection "
          "FOR EACH ROW EXECUTE FUNCTION public.note_lock()");
    const CredentialInput cred{as_bytes(""), as_bytes("tok")};
    // 500 ms is stricter than 2 s and is kept; 60 s is looser and is replaced by 2 s.
    for (const int setting : {500, 60000}) {
        INFO(setting);
        PgPool pool{{.conninfo = f.dsn(), .size = 2, .lock_timeout_ms = setting}};
        FileKeyProvider provider(f.keys.path);
        SecretCodec codec(provider);
        OutboundConnectionStore store{pool, codec, catalogue()};
        REQUIRE(store.is_open());
        PgConn conn{PQconnectdb(f.dsn().c_str())};
        REQUIRE(codec.init(conn.get()).has_value());
        f.sql("DELETE FROM public.seen_lock");
        REQUIRE(
            store.create(spec_for(AuthScheme::BearerStatic, "lt_" + std::to_string(setting)), cred)
                .has_value());
        CHECK(f.value("SELECT value FROM public.seen_lock") == (setting == 500 ? "500ms" : "2s"));
    }
}

TEST_CASE("connection store[pg]: a credential write caps how long one statement may run while it "
          "holds the KEK operation lock",
          "[pg][outbound_connection][security]") {
    Fixture f;
    // Record the statement_timeout of the transaction that writes a row.
    f.sql("CREATE TABLE public.seen_statement (value text);"
          "CREATE FUNCTION public.note_statement() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN "
          "INSERT INTO public.seen_statement VALUES (current_setting('statement_timeout')); "
          "RETURN NEW; END $$;"
          "CREATE TRIGGER note_statement BEFORE INSERT ON outbound_connection_store.connection "
          "FOR EACH ROW EXECUTE FUNCTION public.note_statement()");
    const CredentialInput cred{as_bytes(""), as_bytes("tok")};
    // The pool's own 30 s is looser and is replaced by 5 s; 2 s is stricter and is kept; a pool
    // with no limit (0) gets the 5 s cap.
    const std::vector<std::pair<int, const char*>> cases{{30000, "5s"}, {2000, "2s"}, {0, "5s"}};
    for (const auto& [setting, expected] : cases) {
        INFO(setting);
        PgPool pool{{.conninfo = f.dsn(), .size = 2, .statement_timeout_ms = setting}};
        FileKeyProvider provider(f.keys.path);
        SecretCodec codec(provider);
        OutboundConnectionStore store{pool, codec, catalogue()};
        REQUIRE(store.is_open());
        PgConn conn{PQconnectdb(f.dsn().c_str())};
        REQUIRE(codec.init(conn.get()).has_value());
        f.sql("DELETE FROM public.seen_statement");
        REQUIRE(
            store.create(spec_for(AuthScheme::BearerStatic, "st_" + std::to_string(setting)), cred)
                .has_value());
        CHECK(f.value("SELECT value FROM public.seen_statement") == expected);
    }
}

// ── failure posture ────────────────────────────────────────────────────────

TEST_CASE("connection store[pg]: a failing query is an error and is counted",
          "[pg][outbound_connection]") {
    Fixture f;
    const auto id = f.create(spec_for(AuthScheme::BearerStatic));
    const auto snapshot = f.get(id);
    f.sql("DROP TABLE outbound_connection_store.connection_tls;"
          "DROP TABLE outbound_connection_store.connection_oauth;"
          "DROP TABLE outbound_connection_store.connection_definition;"
          "DROP TABLE outbound_connection_store.connection");
    CHECK(error_of(f.store->get(id)) == Err::DbError);
    CHECK(error_of(f.store->list()) == Err::DbError);
    CHECK(f.degrades("query_error") == 2);
    CHECK(error_of(f.store->set_paused(id, true)) == Err::DbError);
    CHECK(error_of(f.store->remove(id)) == Err::DbError);
    CHECK(error_of(f.store->update(id, snapshot.revision, snapshot.spec, std::nullopt)) ==
          Err::DbError);
    const auto created = f.store->create(spec_for(AuthScheme::None, "after"), std::nullopt);
    REQUIRE_FALSE(created.has_value());
    CHECK(created.error() == Err::DbError);
    CHECK(f.degrades("query_error") == 2); // writes are not reads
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
    const std::string client_id = "client+id/leak==";
    const std::string client_secret = "Client+S3cret/value==&?";
    auto oauth_spec = spec_for(AuthScheme::OAuth2ClientCredentials, "leak_oauth");
    oauth_spec.oauth.client_auth = OAuthClientAuth::Form;
    const auto oauth = f.create(oauth_spec, client_id, client_secret);
    for (const auto id : {basic, bearer, key, oauth}) {
        REQUIRE(f.store->set_paused(id, true).has_value());
    }
    // Drive the codec's failure path too, so that the audit hook has output to scan.
    CHECK_FALSE(f.decrypt(basic, f.blob(bearer)).has_value());
    CHECK(error_of(f.store->create(spec_for(AuthScheme::Basic, "leak_basic"),
                                   CredentialInput{as_bytes(user), as_bytes(basic_secret)})) ==
          Err::SlugTaken);

    const std::string rows =
        f.value("SELECT row_to_json(t)::text FROM outbound_connection_store.connection t") +
        f.value("SELECT row_to_json(t)::text FROM outbound_connection_store.connection_definition "
                "t") +
        f.value("SELECT row_to_json(t)::text FROM outbound_connection_store.connection_oauth t");
    REQUIRE(rows.find("leak_basic") != std::string::npos); // the scan reads the rows
    REQUIRE(audit.find("secret.decrypt_failure") != std::string::npos);
    REQUIRE(logs.text().find("outbound_connection_store") != std::string::npos);

    const std::vector<std::string> raws{user,       basic_secret, bearer_secret,
                                        key_secret, client_id,    client_secret};
    std::vector<std::string> needles{raws};
    needles.push_back(base64(user + ":" + basic_secret));
    needles.push_back(base64(client_id + ":" + client_secret));
    for (const auto& raw : raws) {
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

// --- the send-time credential open (PR 1.6; restored from the 1.3 re-cut and rebuilt) ----------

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

    // Scheme none has no credential: refused silently, and the codec is not asked.
    CHECK(f.open_error(f.create(spec_for(AuthScheme::None, "none_one"))) == Err::CredentialMissing);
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
    spec.allowed = {{"example_api", "get_record"}};
    REQUIRE(f.update(id, spec, std::nullopt).has_value());
    CHECK(error_of(f.store->open_credential(before)) == Err::Changed); // the revision moved
    auto forged = f.get(id);
    forged.spec.host = "other.example.com";
    CHECK(error_of(f.store->open_credential(forged)) == Err::Changed);
    REQUIRE(f.store->remove(id).has_value());
    CHECK(error_of(f.store->open_credential(before)) == Err::NotFound);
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
        CHECK(f.open_error(id) == Err::CredentialMismatch);
    }
    SECTION("port") {
        f.sql(table + "port = 444" + where);
        CHECK(f.open_error(id) == Err::CredentialMismatch);
    }
    SECTION("path prefix") {
        f.sql(table + "path_prefix = '/a'" + where);
        CHECK(f.open_error(id) == Err::CredentialMismatch);
    }
    SECTION("scheme") {
        f.sql(table + "auth_scheme = 'bearer_static', api_key_header = ''" + where);
        CHECK(f.open_error(id) == Err::CredentialMismatch);
    }
    SECTION("key header") {
        f.sql(table + "api_key_header = 'X-Other'" + where);
        CHECK(f.open_error(id) == Err::CredentialMismatch);
    }
    SECTION("a tampered blob does not decrypt") {
        f.sql(table +
              "credential = set_byte(credential, length(credential) - 1, "
              "get_byte(credential, length(credential) - 1) # 1)" +
              where);
        CHECK(f.open_error(id) == Err::CredentialUnavailable);
    }
    SECTION("a truncated blob does not decrypt") {
        f.sql(table + "credential = substring(credential from 1 for 20)" + where);
        CHECK(f.open_error(id) == Err::CredentialUnavailable);
    }
    SECTION("a blob moved from another row with the same destination does not decrypt") {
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
    SECTION("a missing blob with the CHECKs gone is CredentialMissing") {
        f.sql("DO $$ DECLARE c text; BEGIN FOR c IN SELECT conname FROM pg_constraint WHERE "
              "conrelid = 'outbound_connection_store.connection'::regclass AND contype = 'c' LOOP "
              "EXECUTE 'ALTER TABLE outbound_connection_store.connection DROP CONSTRAINT ' || "
              "quote_ident(c); END LOOP; END $$");
        f.sql(table + "credential = NULL" + where);
        CHECK(f.open_error(id) == Err::CredentialMissing);
    }
}

TEST_CASE("connection store[pg]: a missing secret on a scheme that needs one reaches the codec's "
          "audit hook and counter, scheme none does not",
          "[pg][outbound_connection][security]") {
    Fixture f;
    std::vector<std::string> verbs;
    f.codec->set_audit_hook(
        [&](std::string_view verb, const std::string&) { verbs.emplace_back(verb); });
    const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "tok");
    f.sql("DO $$ DECLARE c text; BEGIN FOR c IN SELECT conname FROM pg_constraint WHERE "
          "conrelid = 'outbound_connection_store.connection'::regclass AND contype = 'c' LOOP "
          "EXECUTE 'ALTER TABLE outbound_connection_store.connection DROP CONSTRAINT ' || "
          "quote_ident(c); END LOOP; END $$");
    f.sql("UPDATE outbound_connection_store.connection SET credential = NULL WHERE id = " +
          std::to_string(id));
    const auto failures_before = f.codec->decrypt_failure_counts().size();
    verbs.clear();
    CHECK(f.open_error(id) == Err::CredentialMissing);
    CHECK(verbs == std::vector<std::string>{"secret.decrypt_failure"});
    CHECK(f.codec->decrypt_failure_counts().size() >= failures_before);
    CHECK(f.metrics.counter("yuzu_server_outbound_credential_unavailable_total").value() == 1.0);

    verbs.clear();
    const auto none = f.create(spec_for(AuthScheme::None, "none_one"));
    CHECK(f.open_error(none) == Err::CredentialMissing);
    CHECK(verbs.empty());
}

TEST_CASE("connection store[pg]: a credential sealed for another destination is reported once, "
          "with the connection id, and counted",
          "[pg][outbound_connection][security]") {
    Fixture f;
    std::vector<std::pair<std::int64_t, std::string>> reported;
    f.store->set_binding_mismatch_sink([&](std::int64_t id, std::string_view column) {
        reported.emplace_back(id, std::string{column});
    });
    const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "bound-token");
    const std::string where = " WHERE id = " + std::to_string(id);
    const std::string table = "UPDATE outbound_connection_store.connection SET ";

    // Not reported: success, a stale snapshot, a blob that does not decrypt.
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
    CHECK(f.metrics.counter("yuzu_server_outbound_credential_binding_mismatch_total").value() ==
          0.0);

    f.sql(table + "host = 'other.example.com'" + where);
    CHECK(f.open_error(id) == Err::CredentialMismatch);
    CHECK(reported == std::vector<std::pair<std::int64_t, std::string>>{{id, "credential"}});
    CHECK(f.metrics.counter("yuzu_server_outbound_credential_binding_mismatch_total").value() ==
          1.0);

    // A sink that throws does not change the answer.
    f.store->set_binding_mismatch_sink(
        [](std::int64_t, std::string_view) { throw std::runtime_error("sink"); });
    CHECK(f.open_error(id) == Err::CredentialMismatch);
}

TEST_CASE("connection store[pg]: a sealed plaintext of the wrong shape is a mismatch",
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
        CHECK(f.open_error(id) == Err::CredentialMismatch);
    }
}

TEST_CASE("connection store[pg]: a connection with 256 allowed definitions opens its credential",
          "[pg][outbound_connection]") {
    Fixture f;
    auto spec = spec_for(AuthScheme::BearerStatic);
    spec.allowed = yuzu::test::bulk_refs(256);
    const auto id = f.create(spec);
    // The statement-level split (the blob is not joined onto the definition rows) is checked by
    // the mutation suite's source scan, not here: this asserts only the result.
    const auto snapshot = f.get(id);
    REQUIRE(snapshot.spec.allowed.size() == 256);
    CHECK(f.store->open_credential(snapshot).has_value());
}

// ── oauth2_client_credentials ──────────────────────────────────────────────

namespace {

/// A spec with client authentication `form`, a scope, extra fields that need encoding, and a token
/// endpoint on its own host, port and path.
ConnectionSpec oauth_form_spec(std::string slug = "oauth_form") {
    auto spec = spec_for(AuthScheme::OAuth2ClientCredentials, std::move(slug));
    spec.oauth.token_host = "tokens.example.net";
    spec.oauth.token_port = 8443;
    spec.oauth.token_path = "/v2/oauth/token";
    spec.oauth.client_auth = OAuthClientAuth::Form;
    spec.oauth.scope = "read write";
    spec.oauth.extra = {{"audience", "https://api.example.com/x y"}, {"resource", "a&b=c%d+e"}};
    return spec;
}

CredentialInput client(std::string_view id, std::string_view secret) {
    return CredentialInput{as_bytes(id), as_bytes(secret)};
}

std::string oauth_where(std::int64_t id) {
    return " WHERE connection_id = " + std::to_string(id);
}

constexpr const char* kOAuthTable = "outbound_connection_store.connection_oauth";

} // namespace

TEST_CASE("connection store[pg]: oauth2_client_credentials round trips its token endpoint",
          "[pg][outbound_connection]") {
    Fixture f;
    const auto basic = f.create(spec_for(AuthScheme::OAuth2ClientCredentials, "oauth_basic"));
    const auto form = f.create(oauth_form_spec(), "id%40x", "p@ss/w+rd=&?");
    const auto bearer = f.create(spec_for(AuthScheme::BearerStatic, "bearer_one"), "", "tok");

    CHECK(f.get(basic).spec.oauth == yuzu::test::oauth_settings());
    CHECK(f.get(basic).spec == spec_for(AuthScheme::OAuth2ClientCredentials, "oauth_basic"));
    const auto want = oauth_form_spec();
    CHECK(f.get(form).spec == want);
    CHECK(f.get(form).spec.oauth.extra ==
          std::vector<OAuthField>{{"audience", "https://api.example.com/x y"},
                                  {"resource", "a&b=c%d+e"}});
    CHECK(f.get(bearer).spec.oauth == OAuthSettings{});

    const auto listed = f.store->list();
    REQUIRE(listed.has_value());
    REQUIRE(listed->size() == 3);
    CHECK((*listed)[0].spec.oauth == yuzu::test::oauth_settings());
    CHECK((*listed)[1].spec.oauth == want.oauth);
    CHECK((*listed)[2].spec.oauth == OAuthSettings{});

    // One row of the endpoint table for each connection of the scheme, and none for the others.
    CHECK(f.value(std::string{"SELECT connection_id FROM "} + kOAuthTable + " ORDER BY 1") ==
          std::to_string(basic) + "\n" + std::to_string(form));
    CHECK(f.value(std::string{"SELECT extra FROM "} + kOAuthTable + oauth_where(form)) ==
          "audience=https%3A%2F%2Fapi.example.com%2Fx%20y&resource=a%26b%3Dc%25d%2Be");
    CHECK(f.value(std::string{"SELECT scope || '|' || client_auth || '|' || token_port FROM "} +
                  kOAuthTable + oauth_where(form)) == "read write|form|8443");
    CHECK(f.value(std::string{"SELECT extra FROM "} + kOAuthTable + oauth_where(basic)).empty());

    // The credential is the client id and the client secret, byte for byte.
    const auto opened = f.store->open_credential(f.get(form));
    REQUIRE(opened.has_value());
    CHECK(str(opened->user()) == "id%40x");
    CHECK(str(opened->secret()) == "p@ss/w+rd=&?");

    // Removing the connection removes its endpoint row.
    REQUIRE(f.store->remove(form).has_value());
    CHECK(f.value(std::string{"SELECT count(*) FROM "} + kOAuthTable) == "1");
}

TEST_CASE("connection store[pg]: a refused oauth2_client_credentials write stores nothing",
          "[pg][outbound_connection]") {
    Fixture f;
    const auto spec = spec_for(AuthScheme::OAuth2ClientCredentials, "oauth_refused");
    CHECK(error_of(f.store->create(spec, std::nullopt)) == Err::CredentialRequired);
    CHECK(error_of(f.store->create(spec, client("", "sec-ret"))) == Err::BadCredential);
    CHECK(error_of(f.store->create(spec, client("client-1", ""))) == Err::BadCredential);
    CHECK(error_of(f.store->create(spec, client("client-1", "s e"))) == Err::BadCredential);
    // Client authentication `basic` takes unreserved characters only.
    CHECK(error_of(f.store->create(spec, client("client-1", "a+b"))) == Err::BadCredential);
    CHECK(error_of(f.store->create(spec, client("a b", "secret"))) == Err::BadCredential);
    auto without = spec;
    without.oauth = {};
    CHECK(error_of(f.store->create(without, client("client-1", "sec-ret"))) == Err::BadOAuth);
    auto other = spec_for(AuthScheme::BearerStatic, "bearer_oauth");
    other.oauth = yuzu::test::oauth_settings();
    CHECK(error_of(f.store->create(other, CredentialInput{as_bytes(""), as_bytes("tok")})) ==
          Err::BadOAuth);
    auto private_host = spec;
    private_host.oauth.token_host = "10.0.0.1";
    CHECK(error_of(f.store->create(private_host, client("client-1", "sec-ret"))) ==
          Err::DestinationRefused);
    auto echoes = spec;
    echoes.oauth.extra = {{"audience", "has-sec-ret-value-inside"}};
    CHECK(error_of(f.store->create(echoes, client("client-1", "sec-ret-value"))) == Err::BadOAuth);
    CHECK(f.value("SELECT count(*) FROM outbound_connection_store.connection") == "0");
    CHECK(f.value(std::string{"SELECT count(*) FROM "} + kOAuthTable) == "0");

    // The same refusals on a replace leave the row as it is.
    const auto id = f.create(spec);
    CHECK(error_of(f.update(id, spec, client("client-1", "a+b"))) == Err::BadCredential);
    CHECK(error_of(f.update(id, without, client("client-1", "sec-ret"))) == Err::BadOAuth);
    CHECK(error_of(f.update(id, private_host, client("client-1", "sec-ret"))) ==
          Err::DestinationRefused);
    CHECK(f.get(id).spec == spec);
}

TEST_CASE("connection store[pg]: a replace keeps the endpoint row in step with the scheme",
          "[pg][outbound_connection]") {
    Fixture f;
    const auto spec = oauth_form_spec("oauth_replace");
    const auto id = f.create(spec, "client-2", "form-secret");

    // Settings that are not the endpoint change without the credential, and the credential stays.
    auto next = spec;
    next.oauth.scope = "other";
    next.oauth.extra = {{"audience", "b"}};
    REQUIRE(f.update(id, next, std::nullopt).has_value());
    CHECK(f.get(id).spec.oauth == next.oauth);
    CHECK(f.value(std::string{"SELECT count(*) FROM "} + kOAuthTable) == "1");
    auto opened = f.store->open_credential(f.get(id));
    REQUIRE(opened.has_value());
    CHECK(str(opened->user()) == "client-2");
    CHECK(str(opened->secret()) == "form-secret");

    // A move from `form` to `basic` needs the credential again: it is held to the stricter rule.
    next.oauth.client_auth = OAuthClientAuth::Basic;
    CHECK(error_of(f.update(id, next, std::nullopt)) == Err::CredentialRequired);
    CHECK(f.get(id).spec.oauth.client_auth == OAuthClientAuth::Form);
    CHECK(error_of(f.update(id, next, client("client-2", "a+b"))) == Err::BadCredential);
    REQUIRE(f.update(id, next, client("client-2", "form-secret")).has_value());
    CHECK(f.get(id).spec.oauth.client_auth == OAuthClientAuth::Basic);
    // And from `basic` to `form` does not.
    next.oauth.client_auth = OAuthClientAuth::Form;
    REQUIRE(f.update(id, next, std::nullopt).has_value());
    CHECK(f.get(id).spec.oauth.client_auth == OAuthClientAuth::Form);

    // Another scheme drops the endpoint row; a scheme without a credential cannot come back.
    auto bearer = spec_for(AuthScheme::BearerStatic, "oauth_replace");
    REQUIRE(f.update(id, bearer, CredentialInput{as_bytes(""), as_bytes("tok")}).has_value());
    CHECK(f.get(id).spec.oauth == OAuthSettings{});
    CHECK(f.value(std::string{"SELECT count(*) FROM "} + kOAuthTable) == "0");
    CHECK(error_of(f.update(id, spec, std::nullopt)) == Err::CredentialRequired);
    REQUIRE(f.update(id, spec, client("client-2", "form-secret")).has_value());
    CHECK(f.get(id).spec.oauth == spec.oauth);
    CHECK(f.value(std::string{"SELECT count(*) FROM "} + kOAuthTable) == "1");
}

TEST_CASE("connection store[pg]: a change of the token endpoint needs the credential again",
          "[pg][outbound_connection][security]") {
    Fixture f;
    const auto spec = spec_for(AuthScheme::OAuth2ClientCredentials, "oauth_moved");
    const auto id = f.create(spec, "client-1", "first-secret");
    const auto refused = [&](const char* what, const ConnectionSpec& next) {
        INFO(what);
        const auto r = f.update(id, next, std::nullopt);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == Err::CredentialRequired);
    };
    auto next = spec;
    next.oauth.token_host = "other.example.com";
    refused("token host", next);
    next = spec;
    next.oauth.token_port = 444;
    refused("token port", next);
    next = spec;
    next.oauth.token_path = "/other/token";
    refused("token path", next);
    next = spec;
    next.host = "other.example.com";
    refused("host", next);
    auto bearer = spec_for(AuthScheme::BearerStatic, "oauth_moved");
    refused("scheme", bearer);
    CHECK(f.get(id).spec == spec);

    // An unchanged endpoint keeps the stored credential.
    next = spec;
    next.allowed = {{"example_api", "ping"}};
    REQUIRE(f.update(id, next, std::nullopt).has_value());
    CHECK(f.sealed(id, 2, 10)[9] == "first-secret");

    // A new endpoint with a credential is sealed anew for it.
    next.oauth.token_host = "other.example.com";
    next.oauth.token_port = 8443;
    next.oauth.token_path = "/other/token";
    REQUIRE(f.update(id, next, client("client-1", "second-secret")).has_value());
    const auto sealed = f.sealed(id, 2, 10);
    CHECK(sealed[5] == "other.example.com");
    CHECK(sealed[6] == "8443");
    CHECK(sealed[7] == "/other/token");
    CHECK(sealed[9] == "second-secret");
    CHECK(f.store->open_credential(f.get(id)).has_value());
}

TEST_CASE("connection store[pg]: the sealed plaintext of oauth2_client_credentials binds the "
          "token endpoint",
          "[pg][outbound_connection][security]") {
    Fixture f;
    const auto id = f.create(oauth_form_spec("oauth_sealed"), "client-2", "form-secret");
    CHECK(f.sealed(id, 2, 10) ==
          std::vector<std::string>{"records.example.com", "443", "/a/b",
                                   "oauth2_client_credentials", "", "tokens.example.net", "8443",
                                   "/v2/oauth/token", "client-2", "form-secret"});
    // How the id and secret are sent, the scope and the extra fields are not bound.
    for (const auto& field : f.sealed(id, 2, 10)) {
        CHECK(field != "form");
        CHECK(field.find("read write") == std::string::npos);
        CHECK(field.find("audience") == std::string::npos);
    }
    // Every other scheme keeps the layout that binds one destination.
    const auto bearer = f.create(spec_for(AuthScheme::BearerStatic, "bearer_one"), "", "tok");
    CHECK(f.sealed(bearer, 1, 7) == std::vector<std::string>{"records.example.com", "443", "/a/b",
                                                             "bearer_static", "", "", "tok"});
}

TEST_CASE("connection store[pg]: a credential of oauth2_client_credentials does not follow an "
          "edited endpoint",
          "[pg][outbound_connection][security]") {
    Fixture f;
    const auto id =
        f.create(spec_for(AuthScheme::OAuth2ClientCredentials, "oauth_edited"), "client-1", "sec");
    const std::string table = std::string{"UPDATE "} + kOAuthTable + " SET ";
    const std::string where = oauth_where(id);
    REQUIRE(f.store->open_credential(f.get(id)).has_value());

    SECTION("token host") {
        f.sql(table + "token_host = 'other.example.com'" + where);
        CHECK(f.open_error(id) == Err::CredentialMismatch);
    }
    SECTION("token port") {
        f.sql(table + "token_port = 444" + where);
        CHECK(f.open_error(id) == Err::CredentialMismatch);
    }
    SECTION("token path") {
        f.sql(table + "token_path = '/other'" + where);
        CHECK(f.open_error(id) == Err::CredentialMismatch);
    }
    SECTION("the scheme of the row moved to a scheme that binds one destination") {
        f.sql("DELETE FROM " + std::string{kOAuthTable} + where);
        f.sql("UPDATE outbound_connection_store.connection SET auth_scheme = 'bearer_static' "
              "WHERE id = " +
              std::to_string(id));
        CHECK(f.open_error(id) == Err::CredentialMismatch);
    }
    SECTION("how the id and secret are sent, the scope and the extra fields are not bound") {
        f.sql(table + "client_auth = 'form', scope = 'x', extra = 'a=b'" + where);
        CHECK(f.open_error(id) == Err::kCount);
    }
}

TEST_CASE("connection store[pg]: a sealed plaintext of the wrong layout is a mismatch for "
          "oauth2_client_credentials and for the other schemes",
          "[pg][outbound_connection][security]") {
    const auto field = [](std::string_view s) {
        std::string out{'\0', '\0', '\0', static_cast<char>(s.size())};
        return out + std::string{s};
    };
    const std::string destination = field("records.example.com") + field("443") + field("/a/b");
    const auto oauth_body =
        [&](std::string_view scheme, std::string_view token_host = "login.example.com",
            std::string_view token_port = "443", std::string_view token_path = "/oauth/token") {
            return destination + field(scheme) + field("") + field(token_host) + field(token_port) +
                   field(token_path) + field("client-1") + field("tok");
        };
    const auto plain_body = [&](std::string_view scheme) {
        return destination + field(scheme) + field("") + field("") + field("tok");
    };

    SECTION("an oauth2_client_credentials row") {
        Fixture f;
        const auto id = f.create(spec_for(AuthScheme::OAuth2ClientCredentials), "client-1", "tok");
        const auto seal = [&](const std::string& plain) {
            const auto blob = f.codec->encrypt(
                SecretCodec::SecretId{"outbound_connection_store", "connection", "credential",
                                      SecretCodec::encode_bigint_pk(id)},
                as_bytes(plain));
            REQUIRE(blob.has_value());
            f.sql("UPDATE outbound_connection_store.connection SET credential = decode('" +
                  hex(std::string_view{reinterpret_cast<const char*>(blob->data()), blob->size()}) +
                  "', 'hex')");
        };
        const std::string good = oauth_body("oauth2_client_credentials");
        seal('\x02' + good);
        const auto opened = f.store->open_credential(f.get(id));
        REQUIRE(opened.has_value());
        CHECK(str(opened->user()) == "client-1");
        CHECK(str(opened->secret()) == "tok");

        const std::vector<std::pair<const char*, std::string>> bad{
            {"the layout of the other schemes", '\x01' + plain_body("oauth2_client_credentials")},
            {"the layout of the other schemes, version 2",
             '\x02' + plain_body("oauth2_client_credentials")},
            {"version 1 over the long layout", '\x01' + good},
            {"an unknown version", '\x03' + good},
            {"no version", good},
            {"a token host that is not the row's",
             '\x02' + oauth_body("oauth2_client_credentials", "evil.example.com")},
            {"a token port that is not the row's",
             '\x02' + oauth_body("oauth2_client_credentials", "login.example.com", "444")},
            {"a token path that is not the row's",
             '\x02' + oauth_body("oauth2_client_credentials", "login.example.com", "443", "/evil")},
            {"a scheme that is not the row's", '\x02' + oauth_body("bearer_static")},
            {"a trailing byte", '\x02' + good + "x"},
            {"a truncated plaintext", '\x02' + good.substr(0, good.size() - 1)},
        };
        for (const auto& [what, plain] : bad) {
            INFO(what);
            seal(plain);
            CHECK(f.open_error(id) == Err::CredentialMismatch);
        }
    }
    SECTION("a row of a scheme that binds one destination") {
        Fixture f;
        const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "tok");
        const auto seal = [&](const std::string& plain) {
            const auto blob = f.codec->encrypt(
                SecretCodec::SecretId{"outbound_connection_store", "connection", "credential",
                                      SecretCodec::encode_bigint_pk(id)},
                as_bytes(plain));
            REQUIRE(blob.has_value());
            f.sql("UPDATE outbound_connection_store.connection SET credential = decode('" +
                  hex(std::string_view{reinterpret_cast<const char*>(blob->data()), blob->size()}) +
                  "', 'hex')");
        };
        seal('\x01' + plain_body("bearer_static"));
        REQUIRE(f.store->open_credential(f.get(id)).has_value());
        seal('\x02' + oauth_body("bearer_static"));
        CHECK(f.open_error(id) == Err::CredentialMismatch);
        seal('\x01' + oauth_body("bearer_static"));
        CHECK(f.open_error(id) == Err::CredentialMismatch);
    }
}

TEST_CASE("connection store[pg]: a connection and its token endpoint row exist together",
          "[pg][outbound_connection]") {
    Fixture f;
    const auto id = f.create(spec_for(AuthScheme::OAuth2ClientCredentials, "oauth_one"));
    const auto other = f.create(spec_for(AuthScheme::BearerStatic, "bearer_one"), "", "tok");
    const auto snapshot = f.get(id);

    SECTION("an endpoint row that is missing is a database error, never a connection without one") {
        f.sql(std::string{"DELETE FROM "} + kOAuthTable);
        CHECK(error_of(f.store->get(id)) == Err::DbError);
        CHECK(error_of(f.store->list()) == Err::DbError);
        CHECK(error_of(f.store->open_credential(snapshot)) == Err::DbError);
        CHECK(f.degrades("query_error") >= 3.0);
    }
    SECTION("an endpoint row on a connection of another scheme is a database error") {
        f.sql(std::string{"INSERT INTO "} + kOAuthTable +
              " (connection_id, token_host, token_port, token_path, client_auth) VALUES (" +
              std::to_string(other) + ", 'login.example.com', 443, '/t', 'basic')");
        CHECK(error_of(f.store->get(other)) == Err::DbError);
        CHECK(error_of(f.store->list()) == Err::DbError);
        CHECK(f.store->get(id).has_value()); // a read of one id reads that connection only
    }
    SECTION("an extra field text the store did not write is a database error") {
        for (const char* bad : {"a", "a=%zz", "a=b&", "=b"}) {
            INFO(bad);
            f.sql(std::string{"UPDATE "} + kOAuthTable + " SET extra = '" + bad + "'");
            CHECK(error_of(f.store->get(id)) == Err::DbError);
        }
        f.sql(std::string{"UPDATE "} + kOAuthTable + " SET extra = 'a=b'");
        CHECK(f.get(id).spec.oauth.extra == std::vector<OAuthField>{{"a", "b"}});
    }
    SECTION("the database refuses an endpoint it cannot hold") {
        const std::string insert = std::string{"INSERT INTO "} + kOAuthTable +
                                   " (connection_id, token_host, token_port, token_path, "
                                   "client_auth) VALUES (" +
                                   std::to_string(other) + ", 'h.example', ";
        CHECK(sql_refused(f.dsn(), insert + "0, '/t', 'basic')"));
        CHECK(sql_refused(f.dsn(), insert + "65536, '/t', 'basic')"));
        CHECK(sql_refused(f.dsn(), insert + "443, '/t', 'private_key_jwt')"));
        CHECK(sql_refused(f.dsn(), std::string{"INSERT INTO "} + kOAuthTable +
                                       " (connection_id, token_host, token_port, token_path, "
                                       "client_auth) VALUES (99999, 'h.example', 443, '/t', "
                                       "'basic')")); // no such connection
        CHECK(sql_refused(f.dsn(), std::string{"INSERT INTO "} + kOAuthTable +
                                       " (connection_id, token_host, token_port, token_path, "
                                       "client_auth) VALUES (" +
                                       std::to_string(id) +
                                       ", 'h.example', 443, '/t', 'basic')")); // one row each
    }
    SECTION("the scheme column accepts the scheme and no other name") {
        const std::string set = "UPDATE outbound_connection_store.connection SET auth_scheme = '";
        CHECK(sql_refused(f.dsn(), set + "oauth2' WHERE id = " + std::to_string(id)));
        CHECK(sql_refused(f.dsn(),
                          set + "oauth2_client_credentials ' WHERE id = " + std::to_string(id)));
        CHECK_FALSE(sql_refused(
            f.dsn(), set + "oauth2_client_credentials' WHERE id = " + std::to_string(id)));
    }
    SECTION("deleting a connection deletes its endpoint row") {
        f.sql("DELETE FROM outbound_connection_store.connection WHERE id = " + std::to_string(id));
        CHECK(f.value(std::string{"SELECT count(*) FROM "} + kOAuthTable) == "0");
    }
}

TEST_CASE("connection store[pg]: a connection and its token endpoint row are written together or "
          "not at all",
          "[pg][outbound_connection]") {
    Fixture f;
    const auto bearer = f.create(spec_for(AuthScheme::BearerStatic, "bearer_one"), "", "tok");
    f.sql("CREATE FUNCTION public.refuse_insert() RETURNS trigger LANGUAGE plpgsql AS "
          "$$ BEGIN RAISE EXCEPTION 'refused by the test'; END $$;"
          "CREATE TRIGGER refuse_insert BEFORE INSERT ON " +
          std::string{kOAuthTable} + " FOR EACH ROW EXECUTE FUNCTION public.refuse_insert()");

    const auto spec = spec_for(AuthScheme::OAuth2ClientCredentials, "oauth_one");
    CHECK(error_of(f.store->create(spec, client("client-1", "sec-ret"))) == Err::DbError);
    CHECK(f.value("SELECT count(*) FROM outbound_connection_store.connection") == "1");

    // A replace that fails after the connection row changed leaves the connection as it was.
    auto next = spec_for(AuthScheme::OAuth2ClientCredentials, "bearer_one");
    CHECK(error_of(f.update(bearer, next, client("client-1", "sec-ret"))) == Err::DbError);
    CHECK(f.get(bearer).spec == spec_for(AuthScheme::BearerStatic, "bearer_one"));
    REQUIRE(f.store->open_credential(f.get(bearer)).has_value());
}

// ── the next credential: stage, promote, discard ──────────────────────────

namespace {

constexpr const char* kConnection = "outbound_connection_store.connection";

std::string where_id(std::int64_t id) {
    return " WHERE id = " + std::to_string(id);
}

CredentialInput cred_of(std::string_view user, std::string_view secret) {
    return CredentialInput{as_bytes(user), as_bytes(secret)};
}

/// The two numbers a caller reads before it acts.
struct Numbers {
    std::int64_t revision;
    std::int64_t next_revision;
};

Numbers numbers_of(Fixture& f, std::int64_t id) {
    const auto c = f.get(id);
    return {c.revision, c.next_revision};
}

/// What a stage answers when it carries the numbers the row has (kCount: it staged).
Err stage_as_read(Fixture& f, std::int64_t id, std::string_view secret,
                  std::string_view user = "") {
    const auto n = numbers_of(f, id);
    return error_of(f.store->stage(id, n.revision, n.next_revision, cred_of(user, secret)));
}

void stage_now(Fixture& f, std::int64_t id, std::string_view secret, std::string_view user = "") {
    const auto answer = stage_as_read(f, id, secret, user);
    INFO(connection_error_name(answer));
    REQUIRE(answer == Err::kCount);
}

/// What a promote answers when it carries the numbers the row has (kCount: it promoted).
Err promote_as_read(Fixture& f, std::int64_t id) {
    const auto n = numbers_of(f, id);
    return error_of(f.store->promote(id, n.revision, n.next_revision));
}

std::string next_kek_version_of(const Fixture& f, std::int64_t id) {
    return f.value("SELECT encode(substring(next_credential from 2 for 4), 'hex') FROM " +
                   std::string{kConnection} + where_id(id));
}

std::string credential_hex(const Fixture& f, std::int64_t id) {
    return f.value("SELECT encode(credential, 'hex') FROM " + std::string{kConnection} +
                   where_id(id));
}

std::string next_hex(const Fixture& f, std::int64_t id) {
    return f.value("SELECT encode(next_credential, 'hex') FROM " + std::string{kConnection} +
                   where_id(id));
}

/// Flip the last byte of the staged blob: it does not decrypt.
void tamper_next(const Fixture& f, std::int64_t id) {
    f.sql(std::string{"UPDATE "} + kConnection +
          " SET next_credential = set_byte(next_credential, length(next_credential) - 1, "
          "get_byte(next_credential, length(next_credential) - 1) # 1)" +
          where_id(id));
}

} // namespace

TEST_CASE("connection store[pg]: the next credential columns start empty and are checked",
          "[pg][outbound_connection]") {
    Fixture f;
    const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "current");
    const auto open_one = f.create(spec_for(AuthScheme::None, "open_one"));
    for (const auto which : {id, open_one}) {
        const auto c = f.get(which);
        CHECK_FALSE(c.next_staged_at.has_value());
        CHECK(c.next_revision == 0);
    }
    const auto column = [&](const char* name) {
        return f.value("SELECT data_type || '/' || is_nullable || '/' || coalesce(column_default, "
                       "'') FROM information_schema.columns WHERE table_schema = "
                       "'outbound_connection_store' AND table_name = 'connection' AND column_name "
                       "= '" +
                       std::string{name} + "'");
    };
    CHECK(column("next_credential") == "bytea/YES/");
    CHECK(column("next_staged_at") == "bigint/YES/");
    CHECK(column("next_revision") == "bigint/NO/0");

    const std::string set = std::string{"UPDATE "} + kConnection + " SET ";
    const std::string staged = "next_credential = decode('01', 'hex'), next_staged_at = 5";
    // The blob and the time come together.
    CHECK(sql_refused(f.dsn(), set + "next_credential = decode('01', 'hex')" + where_id(id)));
    CHECK(sql_refused(f.dsn(), set + "next_staged_at = 5" + where_id(id)));
    // A connection with no authentication holds no next credential.
    CHECK(sql_refused(f.dsn(), set + staged + where_id(open_one)));
    CHECK_FALSE(sql_refused(f.dsn(), set + staged + where_id(id)));
    // A staged credential is not left behind by a move to no authentication.
    CHECK(sql_refused(f.dsn(), set +
                                   "auth_scheme = 'none', api_key_header = '', credential = NULL" +
                                   where_id(id)));
    CHECK(sql_refused(f.dsn(), set + "next_revision = NULL" + where_id(id)));
}

TEST_CASE("connection store[pg]: stage seals the next credential for the row and disturbs no send",
          "[pg][outbound_connection]") {
    Fixture f;
    const std::string user = "caf\xC3\xA9 user";
    const std::string secret = std::string("p\0:\xFF w", 6);
    const auto basic = f.create(spec_for(AuthScheme::Basic, "basic_one"), "old-user", "old-secret");
    const auto before = f.get(basic);
    REQUIRE(f.store->stage(basic, before.revision, before.next_revision, cred_of(user, secret))
                .has_value());

    const auto staged = f.get(basic);
    REQUIRE(staged.next_staged_at.has_value());
    const auto clock = std::stoll(f.value("SELECT extract(epoch from now())::bigint"));
    CHECK(*staged.next_staged_at > clock - 60);
    CHECK(*staged.next_staged_at <= clock);
    CHECK(staged.next_revision == before.next_revision + 1);
    // Staging moves neither the revision nor anything a send compares.
    CHECK(staged.revision == before.revision);
    CHECK(staged.updated_at == before.updated_at);
    CHECK(staged.spec == before.spec);
    CHECK(staged.paused == before.paused);
    CHECK(oauth_fingerprint(before) == oauth_fingerprint(staged));
    CHECK(f.next_sealed(basic) == std::vector<std::string>{"records.example.com", "443", "/a/b",
                                                           "basic", "", user, secret});
    CHECK(f.sealed(basic) == std::vector<std::string>{"records.example.com", "443", "/a/b", "basic",
                                                      "", "old-user", "old-secret"});
    // A send that holds the snapshot read before the stage opens the current credential.
    const auto opened = f.store->open_credential(before);
    REQUIRE(opened.has_value());
    CHECK(str(opened->user()) == "old-user");
    CHECK(str(opened->secret()) == "old-secret");
    const auto listed = f.store->list();
    REQUIRE(listed.has_value());
    REQUIRE(listed->size() == 1);
    CHECK((*listed)[0].next_staged_at == staged.next_staged_at);
    CHECK((*listed)[0].next_revision == staged.next_revision);

    const auto bearer = f.create(spec_for(AuthScheme::BearerStatic, "bearer_one"), "", "old-tok");
    stage_now(f, bearer, "tok+/=");
    CHECK(f.next_sealed(bearer) == std::vector<std::string>{"records.example.com", "443", "/a/b",
                                                            "bearer_static", "", "", "tok+/="});
    const auto key = f.create(spec_for(AuthScheme::ApiKeyHeader, "key_one"), "", "old-key");
    stage_now(f, key, "k");
    CHECK(f.next_sealed(key) == std::vector<std::string>{"records.example.com", "443", "/a/b",
                                                         "api_key_header", "X-Service-Key", "",
                                                         "k"});
    const auto oauth = f.create(oauth_form_spec("oauth_stage"), "client-2", "form-secret");
    stage_now(f, oauth, "next-form-secret", "client-3");
    CHECK(f.next_sealed(oauth, 2, 10) ==
          std::vector<std::string>{"records.example.com", "443", "/a/b",
                                   "oauth2_client_credentials", "", "tokens.example.net", "8443",
                                   "/v2/oauth/token", "client-3", "next-form-secret"});
    // The current credential of each row is as it was.
    CHECK(f.sealed(oauth, 2, 10)[9] == "form-secret");
    CHECK(f.sealed(bearer)[6] == "old-tok");
    CHECK(f.sealed(key)[6] == "old-key");
}

TEST_CASE("connection store[pg]: stage, promote and discard act only on the numbers the caller "
          "read",
          "[pg][outbound_connection][security]") {
    Fixture f;
    const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "current");
    const auto n0 = numbers_of(f, id);
    CHECK(n0.revision == 1);
    CHECK(n0.next_revision == 0);

    // A stale or future number of either kind stages nothing.
    const auto first = cred_of("", "first-next");
    CHECK(error_of(f.store->stage(id, n0.revision + 1, n0.next_revision, first)) == Err::Changed);
    CHECK(error_of(f.store->stage(id, n0.revision - 1, n0.next_revision, first)) == Err::Changed);
    CHECK(error_of(f.store->stage(id, n0.revision, n0.next_revision + 1, first)) == Err::Changed);
    CHECK_FALSE(f.get(id).next_staged_at.has_value());
    CHECK(f.get(id).next_revision == 0);

    REQUIRE(f.store->stage(id, 1, 0, first).has_value());
    CHECK(f.get(id).next_revision == 1);
    // The number it read lets a stage replace the staged credential, once.
    REQUIRE(f.store->stage(id, 1, 1, cred_of("", "second-next")).has_value());
    CHECK(f.get(id).next_revision == 2);
    CHECK(f.next_sealed(id)[6] == "second-next");
    CHECK(error_of(f.store->stage(id, 1, 1, cred_of("", "third-next"))) == Err::Changed);
    CHECK(f.next_sealed(id)[6] == "second-next");

    // Promote and discard with a stale or future number of either kind do nothing.
    CHECK(error_of(f.store->promote(id, 1, 1)) == Err::Changed);
    CHECK(error_of(f.store->promote(id, 1, 3)) == Err::Changed);
    CHECK(error_of(f.store->promote(id, 0, 2)) == Err::Changed);
    CHECK(error_of(f.store->promote(id, 2, 2)) == Err::Changed);
    CHECK(error_of(f.store->discard(id, 1)) == Err::Changed);
    CHECK(error_of(f.store->discard(id, 3)) == Err::Changed);
    CHECK(f.get(id).revision == 1);
    CHECK(f.get(id).next_revision == 2);
    CHECK(f.sealed(id)[6] == "current");
    CHECK(f.next_sealed(id)[6] == "second-next");

    // Stage, discard, stage: a number read for the first staged credential does not act on the
    // second one, and a stale number is Changed even when nothing is staged.
    REQUIRE(f.store->discard(id, 2).has_value());
    CHECK(f.get(id).next_revision == 3);
    CHECK_FALSE(f.get(id).next_staged_at.has_value());
    CHECK(error_of(f.store->promote(id, 1, 2)) == Err::Changed);
    CHECK(error_of(f.store->discard(id, 2)) == Err::Changed);
    REQUIRE(f.store->stage(id, 1, 3, cred_of("", "after-discard")).has_value());
    CHECK(f.get(id).next_revision == 4);
    CHECK(error_of(f.store->promote(id, 1, 2)) == Err::Changed);
    CHECK(error_of(f.store->discard(id, 2)) == Err::Changed);
    CHECK(f.next_sealed(id)[6] == "after-discard");
}

TEST_CASE("connection store[pg]: a missing connection, nothing staged and a connection without "
          "authentication",
          "[pg][outbound_connection]") {
    Fixture f;
    const auto next = cred_of("", "next-token");
    CHECK(error_of(f.store->stage(999, 1, 0, next)) == Err::NotFound);
    CHECK(error_of(f.store->promote(999, 1, 0)) == Err::NotFound);
    CHECK(error_of(f.store->discard(999, 0)) == Err::NotFound);

    const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "current");
    CHECK(error_of(f.store->promote(id, 1, 0)) == Err::NextMissing);
    CHECK(error_of(f.store->discard(id, 0)) == Err::NextMissing);

    const auto open_one = f.create(spec_for(AuthScheme::None, "open_one"));
    CHECK(error_of(f.store->stage(open_one, 1, 0, next)) == Err::CredentialNotWanted);
    CHECK(error_of(f.store->promote(open_one, 1, 0)) == Err::NextMissing);
    CHECK(error_of(f.store->discard(open_one, 0)) == Err::NextMissing);

    // The credential is judged for the scheme of the row, as on create.
    CHECK(error_of(f.store->stage(id, 1, 0, cred_of("", "has space"))) == Err::BadCredential);
    CHECK(error_of(f.store->stage(id, 1, 0, cred_of("", ""))) == Err::BadCredential);
    CHECK(error_of(f.store->stage(id, 1, 0, cred_of("user", "tok"))) == Err::BadCredential);
    const auto oauth = f.create(spec_for(AuthScheme::OAuth2ClientCredentials, "oauth_basic"));
    CHECK(error_of(f.store->stage(oauth, 1, 0, cred_of("client-2", "a+b"))) == Err::BadCredential);

    CHECK(f.value("SELECT count(*) FROM " + std::string{kConnection} +
                  " WHERE next_credential IS NOT NULL OR next_revision <> 0") == "0");

    // Once promoted nothing is left to promote or discard.
    stage_now(f, id, "next-token");
    REQUIRE(promote_as_read(f, id) == Err::kCount);
    const auto n = numbers_of(f, id);
    CHECK(error_of(f.store->promote(id, n.revision, n.next_revision)) == Err::NextMissing);
    CHECK(error_of(f.store->discard(id, n.next_revision)) == Err::NextMissing);
}

TEST_CASE("connection store[pg]: promote makes the staged credential the current one, exactly",
          "[pg][outbound_connection][security]") {
    Fixture f;
    struct Case {
        std::int64_t id;
        std::string old_user;
        std::string old_secret;
        std::string user;
        std::string secret;
    };
    const std::string user = "caf\xC3\xA9 user";
    const std::string secret = std::string("p\0:\xFF w", 6);
    std::vector<Case> cases;
    cases.push_back({f.create(spec_for(AuthScheme::Basic, "basic_one"), "old-user", "old-secret"),
                     "old-user", "old-secret", user, secret});
    cases.push_back({f.create(spec_for(AuthScheme::BearerStatic, "bearer_one"), "", "old-secret"),
                     "", "old-secret", "", "tok+/="});
    cases.push_back({f.create(spec_for(AuthScheme::ApiKeyHeader, "key_one"), "", "old-secret"), "",
                     "old-secret", "", "new-key"});
    cases.push_back({f.create(oauth_form_spec("oauth_one"), "client-1", "old-secret"), "client-1",
                     "old-secret", "client-2", "new-form-secret"});
    for (const auto& c : cases) {
        INFO("connection " << c.id);
        f.sql(std::string{"UPDATE "} + kConnection + " SET updated_at = 1" + where_id(c.id));
        stage_now(f, c.id, c.secret, c.user);
        const auto staged = f.get(c.id);
        CHECK(staged.updated_at == 1); // staging does not touch it
        const auto staged_hex = next_hex(f, c.id);
        const auto old_hex = credential_hex(f, c.id);
        // A send that opened the credential before the promote finishes on the bytes it opened.
        auto in_flight = f.store->open_credential(staged);
        REQUIRE(in_flight.has_value());

        REQUIRE(f.store->promote(c.id, staged.revision, staged.next_revision).has_value());

        const auto after = f.get(c.id);
        CHECK(after.revision == staged.revision + 1);
        CHECK(after.next_revision == staged.next_revision + 1);
        CHECK_FALSE(after.next_staged_at.has_value());
        CHECK(after.updated_at > 1);
        CHECK(after.spec == staged.spec);
        CHECK(after.paused == staged.paused);
        CHECK(f.value("SELECT concat((next_credential IS NULL)::int, "
                      "(next_staged_at IS NULL)::int) FROM " +
                      std::string{kConnection} + where_id(c.id)) == "11");
        // The current credential is exactly the staged one, sealed again for its own column.
        const auto opened = f.store->open_credential(after);
        REQUIRE(opened.has_value());
        CHECK(str(opened->user()) == c.user);
        CHECK(str(opened->secret()) == c.secret);
        CHECK(credential_hex(f, c.id) != old_hex);
        CHECK(credential_hex(f, c.id) != staged_hex);
        CHECK_FALSE(f.decrypt(c.id, f.blob(c.id), "next_credential").has_value());
        CHECK(str(in_flight->user()) == c.old_user);
        CHECK(str(in_flight->secret()) == c.old_secret);
        // The snapshot read before the promote is held back, not served the new credential.
        CHECK(error_of(f.store->open_credential(staged)) == Err::Changed);
        // The numbers of the promote do not act again.
        CHECK(error_of(f.store->promote(c.id, staged.revision, staged.next_revision)) ==
              Err::Changed);
        CHECK(error_of(f.store->promote(c.id, after.revision, after.next_revision)) ==
              Err::NextMissing);
    }
    // A rollback is a stage of the old value and a promote.
    const auto& basic = cases.front();
    stage_now(f, basic.id, basic.old_secret, basic.old_user);
    REQUIRE(promote_as_read(f, basic.id) == Err::kCount);
    const auto restored = f.store->open_credential(f.get(basic.id));
    REQUIRE(restored.has_value());
    CHECK(str(restored->secret()) == basic.old_secret);
}

TEST_CASE("connection store[pg]: stage, promote and discard work on a paused connection",
          "[pg][outbound_connection]") {
    Fixture f;
    const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "current");
    REQUIRE(f.store->set_paused(id, true).has_value());
    const auto revision = f.get(id).revision;
    stage_now(f, id, "next-one");
    CHECK(f.get(id).paused);
    const auto n = numbers_of(f, id);
    REQUIRE(f.store->discard(id, n.next_revision).has_value());
    stage_now(f, id, "next-two");
    REQUIRE(promote_as_read(f, id) == Err::kCount);
    const auto after = f.get(id);
    CHECK(after.paused);
    CHECK(after.revision == revision + 1);
    const auto opened = f.store->open_credential(after);
    REQUIRE(opened.has_value());
    CHECK(str(opened->secret()) == "next-two");
}

TEST_CASE("connection store[pg]: a staged credential that cannot be used is NextUnusable and "
          "changes nothing",
          "[pg][outbound_connection][security]") {
    Fixture f;
    std::vector<std::string> verbs;
    f.codec->set_audit_hook(
        [&](std::string_view verb, const std::string&) { verbs.emplace_back(verb); });
    std::vector<std::pair<std::int64_t, std::string>> reported;
    f.store->set_binding_mismatch_sink([&](std::int64_t id, std::string_view column) {
        reported.emplace_back(id, std::string{column});
    });
    const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "current");
    stage_now(f, id, "staged-token");
    const auto before = f.get(id);
    const auto current_hex = credential_hex(f, id);
    const std::string table = std::string{"UPDATE "} + kConnection + " SET ";
    const std::string where = where_id(id);
    const auto field = [](std::string_view s) {
        std::string out{'\0', '\0', '\0', static_cast<char>(s.size())};
        return out + std::string{s};
    };
    const std::string body = field("records.example.com") + field("443") + field("/a/b") +
                             field("bearer_static") + field("") + field("") + field("staged-token");
    // What the codec answers with is audited by it; a plaintext that is not for this row is
    // reported to the sink instead.
    bool decrypt_failure = false;
    bool mismatch = false;
    // The row's destination was edited after the credentials were sealed: the current credential
    // is not bound to it either, so a new stage is refused too.
    bool destination_edited = false;
    const auto seal_next = [&](const std::string& plain) {
        const auto sealed = f.codec->encrypt(
            SecretCodec::SecretId{"outbound_connection_store", "connection", "next_credential",
                                  SecretCodec::encode_bigint_pk(id)},
            as_bytes(plain));
        REQUIRE(sealed.has_value());
        f.sql(table + "next_credential = decode('" +
              hex(std::string_view{reinterpret_cast<const char*>(sealed->data()), sealed->size()}) +
              "', 'hex')" + where);
    };

    SECTION("a tampered blob") {
        tamper_next(f, id);
        decrypt_failure = true;
    }
    SECTION("a truncated blob") {
        f.sql(table + "next_credential = substring(next_credential from 1 for 20)" + where);
        decrypt_failure = true;
    }
    SECTION("the blob of the current credential moved into the next column") {
        f.sql(table + "next_credential = credential" + where);
        decrypt_failure = true;
    }
    SECTION("a blob moved from the next column of another row") {
        const auto other = f.create(spec_for(AuthScheme::BearerStatic, "other"), "", "other-cur");
        stage_now(f, other, "other-next");
        f.sql(table + "next_credential = (SELECT next_credential FROM " + std::string{kConnection} +
              where_id(other) + ")" + where);
        decrypt_failure = true;
    }
    SECTION("an edited host") {
        f.sql(table + "host = 'other.example.com'" + where);
        mismatch = true;
        destination_edited = true;
    }
    SECTION("an edited port") {
        f.sql(table + "port = 444" + where);
        mismatch = true;
        destination_edited = true;
    }
    SECTION("an edited path prefix") {
        f.sql(table + "path_prefix = '/a'" + where);
        mismatch = true;
        destination_edited = true;
    }
    SECTION("an edited scheme") {
        f.sql(table + "auth_scheme = 'basic'" + where);
        mismatch = true;
        destination_edited = true;
    }
    SECTION("a plaintext of the other layout") {
        seal_next('\x02' + body);
        mismatch = true;
    }
    SECTION("a plaintext with a byte too many") {
        seal_next('\x01' + body + "x");
        mismatch = true;
    }
    SECTION("a plaintext cut short") {
        seal_next('\x01' + body.substr(0, body.size() - 1));
        mismatch = true;
    }
    SECTION("a plaintext of another destination") {
        seal_next('\x01' + field("other.example.com") + field("443") + field("/a/b") +
                  field("bearer_static") + field("") + field("") + field("staged-token"));
        mismatch = true;
    }

    const auto n = numbers_of(f, id);
    verbs.clear();
    reported.clear();
    CHECK(error_of(f.store->promote(id, n.revision, n.next_revision)) == Err::NextUnusable);
    // One answer for every cause; what differs is only what is audited, server side.
    CHECK((std::ranges::find(verbs, "secret.decrypt_failure") != verbs.end()) == decrypt_failure);
    CHECK(reported ==
          (mismatch ? std::vector<std::pair<std::int64_t, std::string>>{{id, "next_credential"}}
                    : std::vector<std::pair<std::int64_t, std::string>>{}));
    CHECK(f.metrics.counter("yuzu_server_outbound_credential_binding_mismatch_total").value() ==
          (mismatch ? 1.0 : 0.0));
    // A promote is not a send: the sender's counter is not its.
    CHECK(f.metrics.counter("yuzu_server_outbound_credential_unavailable_total").value() == 0.0);
    // Nothing changed: the current credential, the numbers and the staged value.
    const auto after = f.get(id);
    CHECK(after.revision == before.revision);
    CHECK(after.next_revision == before.next_revision);
    CHECK(after.next_staged_at == before.next_staged_at);
    CHECK(credential_hex(f, id) == current_hex);

    // Discarding opens nothing, so it clears the staged value.
    verbs.clear();
    REQUIRE(f.store->discard(id, n.next_revision).has_value());
    CHECK_FALSE(f.get(id).next_staged_at.has_value());
    if (destination_edited) {
        // The current credential is not sealed for the edited row, so a fresh stage is refused and
        // writes nothing. A replace with a credential seals it for the row; a stage and a promote
        // then work.
        reported.clear();
        const auto refused = numbers_of(f, id);
        CHECK(stage_as_read(f, id, "fresh-token") == Err::CurrentUnusable);
        CHECK(reported == std::vector<std::pair<std::int64_t, std::string>>{{id, "credential"}});
        CHECK(f.metrics.counter("yuzu_server_outbound_credential_binding_mismatch_total").value() ==
              2.0);
        CHECK(f.metrics.counter("yuzu_server_outbound_credential_unavailable_total").value() ==
              0.0);
        const auto still = f.get(id);
        CHECK(still.revision == refused.revision);
        CHECK(still.next_revision == refused.next_revision);
        CHECK_FALSE(still.next_staged_at.has_value());
        CHECK(credential_hex(f, id) == current_hex);
        const auto replaced = f.update(id, still.spec, cred_of("", "recovered-token"));
        REQUIRE(replaced.has_value());
        CHECK(f.store->open_credential(f.get(id)).has_value());
    }
    stage_now(f, id, "fresh-token");
    REQUIRE(promote_as_read(f, id) == Err::kCount);
    const auto opened = f.store->open_credential(f.get(id));
    REQUIRE(opened.has_value());
    CHECK(str(opened->secret()) == "fresh-token");
    CHECK(std::ranges::find(verbs, "secret.decrypt_failure") == verbs.end());
    f.codec->set_audit_hook({});
}

TEST_CASE("connection store[pg]: a staged credential the row would refuse is NextUnusable",
          "[pg][outbound_connection][security]") {
    Fixture f;
    std::vector<std::pair<std::int64_t, std::string>> reported;
    f.store->set_binding_mismatch_sink([&](std::int64_t id, std::string_view column) {
        reported.emplace_back(id, std::string{column});
    });
    const auto id = f.create(oauth_form_spec("oauth_edit"), "client-1", "form-secret");
    // Client authentication `form` takes characters that `basic` does not.
    stage_now(f, id, "a+b=c", "client-2");
    f.sql(std::string{"UPDATE "} + kOAuthTable + " SET client_auth = 'basic'" + oauth_where(id));
    const auto n = numbers_of(f, id);
    CHECK(error_of(f.store->promote(id, n.revision, n.next_revision)) == Err::NextUnusable);
    CHECK(reported.empty()); // the destination is the one it was sealed for
    CHECK(f.metrics.counter("yuzu_server_outbound_credential_binding_mismatch_total").value() ==
          0.0);
    CHECK(f.get(id).next_staged_at.has_value());
    CHECK(f.get(id).revision == n.revision);
    CHECK(f.sealed(id, 2, 10)[9] == "form-secret");
}

TEST_CASE("connection store[pg]: a credential is staged when next_staged_at is set, whatever the "
          "next_credential column holds",
          "[pg][outbound_connection][security]") {
    Fixture f;
    std::vector<std::string> failures;
    f.codec->set_audit_hook([&](std::string_view verb, const std::string& detail) {
        if (verb == "secret.decrypt_failure")
            failures.push_back(detail);
    });
    const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "current");
    stage_now(f, id, "staged-token");
    // A write that bypasses the store's own statements: the CHECKs that tie the column to the flag
    // are gone, and the column is emptied while the flag stays set.
    f.sql("DO $$ DECLARE c text; BEGIN FOR c IN SELECT conname FROM pg_constraint WHERE "
          "conrelid = 'outbound_connection_store.connection'::regclass AND contype = 'c' LOOP "
          "EXECUTE 'ALTER TABLE outbound_connection_store.connection DROP CONSTRAINT ' || "
          "quote_ident(c); END LOOP; END $$");
    f.sql(std::string{"UPDATE "} + kConnection + " SET next_credential = NULL" + where_id(id));
    const auto before = f.get(id);
    const auto current_hex = credential_hex(f, id);
    REQUIRE(before.next_staged_at.has_value());
    failures.clear();

    SECTION("a promote is NextUnusable, audited once for the staged column, and changes nothing") {
        CHECK(error_of(f.store->promote(id, before.revision, before.next_revision)) ==
              Err::NextUnusable);
        REQUIRE(failures.size() == 1);
        CHECK(failures.front().find("\"column\":\"next_credential\"") != std::string::npos);
        const auto after = f.get(id);
        CHECK(after.revision == before.revision);
        CHECK(after.next_revision == before.next_revision);
        CHECK(after.next_staged_at == before.next_staged_at);
        CHECK(credential_hex(f, id) == current_hex);
    }
    SECTION("a discard clears the flag and moves next_revision by one") {
        const auto done = f.store->discard(id, before.next_revision);
        INFO(connection_error_name(done ? Err::kCount : done.error()));
        REQUIRE(done.has_value());
        const auto after = f.get(id);
        CHECK_FALSE(after.next_staged_at.has_value());
        CHECK(after.next_revision == before.next_revision + 1);
        CHECK(after.revision == before.revision);
        CHECK(failures.empty());
    }
    SECTION("an update that sends the credential anew drops the staged one") {
        const auto done =
            f.store->update(id, before.revision, before.spec, cred_of("", "replacement"));
        INFO(connection_error_name(done ? Err::kCount : done.error()));
        REQUIRE(done.has_value());
        CHECK(done->staged_dropped);
        const auto after = f.get(id);
        CHECK_FALSE(after.next_staged_at.has_value());
        CHECK(after.next_revision == before.next_revision + 1);
        CHECK(after.revision == before.revision + 1);
    }
    f.codec->set_audit_hook({});
}

TEST_CASE("connection store[pg]: a stage is refused when the current credential is not sealed for "
          "the row's destination",
          "[pg][outbound_connection][security]") {
    // With nothing staged, and with a credential already staged: its bytes stay.
    const bool staged_first = GENERATE(false, true);
    INFO("a credential already staged: " << staged_first);
    Fixture f;
    std::vector<std::pair<std::int64_t, std::string>> reported;
    f.store->set_binding_mismatch_sink([&](std::int64_t id, std::string_view column) {
        reported.emplace_back(id, std::string{column});
    });
    const std::string connection_table = std::string{"UPDATE "} + kConnection + " SET ";
    const std::string oauth_table = std::string{"UPDATE "} + kOAuthTable + " SET ";
    // Each section names a row, a raw edit of one field the credential is sealed for, and a
    // credential that is valid for the row as edited.
    ConnectionSpec spec = spec_for(AuthScheme::BearerStatic);
    std::string create_user;
    std::string stage_user;
    std::string edit;
    SECTION("host") {
        edit = connection_table + "host = 'other.example.com'";
    }
    SECTION("port") {
        edit = connection_table + "port = 444";
    }
    SECTION("path prefix") {
        edit = connection_table + "path_prefix = '/a'";
    }
    SECTION("auth scheme") {
        edit = connection_table + "auth_scheme = 'basic'";
        stage_user = "next-user";
    }
    SECTION("api key header") {
        spec = spec_for(AuthScheme::ApiKeyHeader);
        edit = connection_table + "api_key_header = 'X-Other'";
    }
    SECTION("token host") {
        spec = oauth_form_spec();
        create_user = "client-1";
        stage_user = "client-2";
        edit = oauth_table + "token_host = 'other.example.net'";
    }
    SECTION("token port") {
        spec = oauth_form_spec();
        create_user = "client-1";
        stage_user = "client-2";
        edit = oauth_table + "token_port = 444";
    }
    SECTION("token path") {
        spec = oauth_form_spec();
        create_user = "client-1";
        stage_user = "client-2";
        edit = oauth_table + "token_path = '/other/token'";
    }
    REQUIRE_FALSE(edit.empty());
    const auto id = f.create(spec, create_user, "current-secret");
    if (staged_first)
        stage_now(f, id, "already-staged", create_user);
    const std::string where =
        spec.auth == AuthScheme::OAuth2ClientCredentials ? oauth_where(id) : where_id(id);
    f.sql(edit + where);

    const auto before = f.get(id);
    const auto current_hex = credential_hex(f, id);
    const auto staged_hex = next_hex(f, id);
    reported.clear();
    const auto answer = error_of(f.store->stage(id, before.revision, before.next_revision,
                                                cred_of(stage_user, "next-secret")));
    INFO(connection_error_name(answer));
    CHECK(answer == Err::CurrentUnusable);

    const auto after = f.get(id);
    CHECK(after.revision == before.revision);
    CHECK(after.next_revision == before.next_revision);
    CHECK(after.next_staged_at == before.next_staged_at);
    CHECK(credential_hex(f, id) == current_hex);
    CHECK(next_hex(f, id) == staged_hex);
    CHECK(staged_hex.empty() == !staged_first);
    CHECK(reported == std::vector<std::pair<std::int64_t, std::string>>{{id, "credential"}});
    CHECK(f.metrics.counter("yuzu_server_outbound_credential_binding_mismatch_total").value() ==
          1.0);
    // The unavailable counter counts sends: a stage does not move it.
    CHECK(f.metrics.counter("yuzu_server_outbound_credential_unavailable_total").value() == 0.0);
}

TEST_CASE("connection store[pg]: a stage is refused when the current credential is damaged or "
          "missing, and a replace recovers it",
          "[pg][outbound_connection][security]") {
    // One connection in the pool: the codec's audit hook leases one while the stage is still
    // reading, so a stage that kept its own lease through the check would starve the hook.
    Fixture f{true, 1};
    bool ran = false;
    bool leased = false;
    f.codec->set_audit_hook([&](std::string_view verb, const std::string&) {
        if (verb != "secret.decrypt_failure")
            return;
        auto lease = f.pool->try_acquire_for(std::chrono::seconds(2));
        ran = true;
        leased = static_cast<bool>(lease);
    });
    const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "current");
    const std::string table = std::string{"UPDATE "} + kConnection + " SET ";
    SECTION("a damaged blob") {
        f.sql(table +
              "credential = set_byte(credential, length(credential) - 1, "
              "get_byte(credential, length(credential) - 1) # 1)" +
              where_id(id));
    }
    SECTION("a missing blob on a scheme that needs one") {
        f.sql("DO $$ DECLARE c text; BEGIN FOR c IN SELECT conname FROM pg_constraint WHERE "
              "conrelid = 'outbound_connection_store.connection'::regclass AND contype = 'c' LOOP "
              "EXECUTE 'ALTER TABLE outbound_connection_store.connection DROP CONSTRAINT ' || "
              "quote_ident(c); END LOOP; END $$");
        f.sql(table + "credential = NULL" + where_id(id));
    }
    const auto before = f.get(id);
    const auto current_hex = credential_hex(f, id);
    CHECK(stage_as_read(f, id, "next") == Err::CurrentUnusable);
    // The codec audited the failure from the stage, with no connection of the pool held.
    CHECK(ran);
    CHECK(leased);
    CHECK(f.metrics.counter("yuzu_server_outbound_credential_unavailable_total").value() == 0.0);
    CHECK(f.metrics.counter("yuzu_server_outbound_credential_binding_mismatch_total").value() ==
          0.0);
    const auto after = f.get(id);
    CHECK(after.revision == before.revision);
    CHECK(after.next_revision == before.next_revision);
    CHECK_FALSE(after.next_staged_at.has_value());
    CHECK(credential_hex(f, id) == current_hex);

    // A replace with a credential seals it anew, and stage and promote then work.
    REQUIRE(f.update(id, before.spec, cred_of("", "recovered")).has_value());
    CHECK(f.sealed(id)[6] == "recovered");
    stage_now(f, id, "next");
    REQUIRE(promote_as_read(f, id) == Err::kCount);
    CHECK(f.sealed(id)[6] == "next");
    f.codec->set_audit_hook({});
}

TEST_CASE("connection store[pg]: a row edited after the stage's check and before its row lock "
          "stages, and the promote refuses it",
          "[pg][outbound_connection][security]") {
    Fixture f;
    const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "current");
    const auto n = numbers_of(f, id);
    const auto current_hex = credential_hex(f, id);
    // The stage has read the row, opened the current credential and sealed the new one, and waits
    // for the row, which another session holds. That session edits the host without moving the
    // revision, then lets go.
    std::optional<Err> answer;
    Joiner stager;
    PgConn holder{PQconnectdb(f.dsn().c_str())};
    REQUIRE(PQstatus(holder.get()) == CONNECTION_OK);
    REQUIRE(PgResult{PQexec(holder.get(), "BEGIN")}.ok());
    const std::string lock_row =
        "SELECT 1 FROM " + std::string{kConnection} + where_id(id) + " FOR UPDATE";
    REQUIRE(PgResult{PQexec(holder.get(), lock_row.c_str())}.ok());
    stager.thread = std::thread([&] {
        answer = error_of(f.store->stage(id, n.revision, n.next_revision, cred_of("", "late")));
    });
    wait_for_lock_waiters(f, 1);
    const std::string edit =
        std::string{"UPDATE "} + kConnection + " SET host = 'other.example.com'" + where_id(id);
    REQUIRE(PgResult{PQexec(holder.get(), edit.c_str())}.ok());
    REQUIRE(PgResult{PQexec(holder.get(), "COMMIT")}.ok());
    stager.join();

    // The numbers are as the caller read them, so the stage lands. What it sealed is bound to the
    // destination it saw, so the promote refuses it and the current credential stays.
    CHECK(answer == Err::kCount);
    CHECK(f.get(id).next_revision == n.next_revision + 1);
    CHECK(f.get(id).revision == n.revision);
    CHECK(promote_as_read(f, id) == Err::NextUnusable);
    CHECK(credential_hex(f, id) == current_hex);
    CHECK(f.get(id).next_staged_at.has_value());
}

TEST_CASE("connection store[pg]: a stage passes a database fault of its read of the current "
          "credential on",
          "[pg][outbound_connection]") {
    Fixture f;
    const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "current");
    const auto n = numbers_of(f, id);
    // The read of the row succeeds and the read of the blob does not: the answer is the database
    // fault of that read, counted as one, and not a verdict on the credential. A change or a
    // removal of the row between the two reads, and a pool with no connection for the second, are
    // not driven here: no deterministic way sits between two statements of one call.
    f.sql(std::string{"ALTER TABLE "} + kConnection + " RENAME COLUMN credential TO credential_x");
    const double before = f.degrades("query_error");
    CHECK(error_of(f.store->stage(id, n.revision, n.next_revision, cred_of("", "next"))) ==
          Err::DbError);
    CHECK(f.degrades("query_error") == before + 1);
    CHECK_FALSE(f.get(id).next_staged_at.has_value());
    CHECK(f.get(id).next_revision == n.next_revision);
}

TEST_CASE("connection store[pg]: a stage still works where the current credential is bound to the "
          "row",
          "[pg][outbound_connection]") {
    Fixture f;
    SECTION("after a replace that moved the host and sent the credential") {
        const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "current");
        auto moved = f.get(id).spec;
        moved.host = "other.example.com";
        REQUIRE(f.update(id, moved, cred_of("", "moved-current")).has_value());
        stage_now(f, id, "next");
        REQUIRE(promote_as_read(f, id) == Err::kCount);
        CHECK(f.sealed(id)[0] == "other.example.com");
        CHECK(f.sealed(id)[6] == "next");
    }
    SECTION("with the current blob on an older KEK version") {
        const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "current");
        PgConn conn{PQconnectdb(f.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        // A rotation wraps every stored value again, so the value of the older version is put back.
        const std::string older = credential_hex(f, id);
        REQUIRE(f.codec->rotate_kek(conn.get()).has_value());
        f.sql("UPDATE outbound_connection_store.connection SET credential = decode('" + older +
              "', 'hex')");
        REQUIRE(kek_version_of(f, id) == "00000001");
        stage_now(f, id, "next");
        CHECK(next_kek_version_of(f, id) == "00000002");
        REQUIRE(promote_as_read(f, id) == Err::kCount);
        CHECK(f.sealed(id)[6] == "next");
    }
    SECTION("after a move of the client authentication from basic to form") {
        const auto spec = spec_for(AuthScheme::OAuth2ClientCredentials, "oauth_move");
        const auto id = f.create(spec, "client-1", "basic-secret");
        auto next = spec;
        next.oauth.client_auth = OAuthClientAuth::Form;
        REQUIRE(f.update(id, next, std::nullopt).has_value());
        // A secret that `form` takes and `basic` does not.
        stage_now(f, id, "a+b=c", "client-2");
        REQUIRE(promote_as_read(f, id) == Err::kCount);
        CHECK(f.sealed(id, 2, 10)[9] == "a+b=c");
    }
    SECTION("on a paused connection") {
        const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "current");
        REQUIRE(f.store->set_paused(id, true).has_value());
        stage_now(f, id, "next");
        REQUIRE(promote_as_read(f, id) == Err::kCount);
        CHECK(f.get(id).paused);
    }
    SECTION("a current credential damaged after the stage does not stop the promote") {
        const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "current");
        stage_now(f, id, "next");
        f.sql(std::string{"UPDATE "} + kConnection +
              " SET credential = set_byte(credential, length(credential) - 1, "
              "get_byte(credential, length(credential) - 1) # 1)" +
              where_id(id));
        CHECK(f.open_error(id) == Err::CredentialUnavailable);
        REQUIRE(promote_as_read(f, id) == Err::kCount);
        CHECK(f.sealed(id)[6] == "next");
        CHECK(f.store->open_credential(f.get(id)).has_value());
    }
}

TEST_CASE("connection store[pg]: a store whose codec has not seen a key rotation refuses a "
          "stage, and a replace on it drops a healthy staged credential",
          "[pg][outbound_connection][security]") {
    Fixture f;
    const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "current");
    // A second codec and store on the same database and key directory, opened before the rotation.
    FileKeyProvider stale_provider(f.keys.path);
    SecretCodec stale_codec(stale_provider);
    OutboundConnectionStore stale{*f.pool, stale_codec, catalogue()};
    REQUIRE(stale.is_open());
    {
        PgConn conn{PQconnectdb(f.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        REQUIRE(stale_codec.init(conn.get()).has_value());
    }
    {
        PgConn conn{PQconnectdb(f.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        REQUIRE(f.codec->rotate_kek(conn.get()).has_value());
        REQUIRE(f.codec->rewrap_all(conn.get()).has_value());
    }
    CHECK(kek_version_of(f, id) == "00000002");

    const auto n = numbers_of(f, id);
    const auto current_hex = credential_hex(f, id);
    const auto answer = error_of(stale.stage(id, n.revision, n.next_revision, cred_of("", "next")));
    INFO(connection_error_name(answer));
    // The stale codec has no entry for the new version, so it cannot open the current credential.
    CHECK(answer == Err::CurrentUnusable);
    CHECK(credential_hex(f, id) == current_hex);
    CHECK(f.get(id).revision == n.revision);
    CHECK(f.get(id).next_revision == n.next_revision);
    CHECK_FALSE(f.get(id).next_staged_at.has_value());

    // A store opened after the rotation stages with no replace.
    FileKeyProvider fresh_provider(f.keys.path);
    SecretCodec fresh_codec(fresh_provider);
    OutboundConnectionStore fresh{*f.pool, fresh_codec, catalogue()};
    REQUIRE(fresh.is_open());
    {
        PgConn conn{PQconnectdb(f.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        REQUIRE(fresh_codec.init(conn.get()).has_value());
    }
    const auto again = numbers_of(f, id);
    CHECK(error_of(fresh.stage(id, again.revision, again.next_revision, cred_of("", "next-two"))) ==
          Err::kCount);
    CHECK(f.next_sealed(id)[6] == "next-two");

    const auto staged = numbers_of(f, id);
    SECTION("the staged credential is promoted by the store opened after the rotation") {
        // The stale store refuses a stage again and changes nothing; no replace is needed.
        CHECK(error_of(stale.stage(id, staged.revision, staged.next_revision,
                                   cred_of("", "next-three"))) == Err::CurrentUnusable);
        // A promote there cannot open the healthy staged value: it is refused and nothing is
        // dropped, the reason the advice for next_unusable names the key rotation before the
        // discard.
        CHECK(error_of(stale.promote(id, staged.revision, staged.next_revision)) ==
              Err::NextUnusable);
        CHECK(f.next_sealed(id)[6] == "next-two");
        CHECK(error_of(fresh.promote(id, staged.revision, staged.next_revision)) == Err::kCount);
        CHECK(f.sealed(id)[6] == "next-two");
        CHECK(fresh.open_credential(f.get(id)).has_value());
    }
    SECTION("a replace on the stale store seals under the old version and drops the staged one") {
        // The reason the advice for current_unusable names the key rotation before the replace.
        const auto done = stale.update(id, staged.revision, spec_for(AuthScheme::BearerStatic),
                                       cred_of("", "replaced"));
        REQUIRE(done.has_value());
        CHECK(done->staged_dropped);
        CHECK_FALSE(f.get(id).next_staged_at.has_value());
        CHECK(kek_version_of(f, id) == "00000001");
        CHECK(fresh.open_credential(f.get(id)).has_value());
        {
            PgConn conn{PQconnectdb(f.dsn().c_str())};
            REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
            REQUIRE(f.codec->rewrap_all(conn.get()).has_value());
        }
        CHECK(kek_version_of(f, id) == "00000002");
        CHECK(error_of(stale.open_credential(f.get(id))) == Err::CredentialUnavailable);
        CHECK(fresh.open_credential(f.get(id)).has_value());
    }
}

TEST_CASE("connection store[pg]: stage and discard clear a damaged staged credential without "
          "opening it",
          "[pg][outbound_connection][security]") {
    Fixture f;
    std::vector<std::string> verbs;
    f.codec->set_audit_hook(
        [&](std::string_view verb, const std::string&) { verbs.emplace_back(verb); });
    const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "current");
    stage_now(f, id, "damaged");
    tamper_next(f, id);
    verbs.clear();
    stage_now(f, id, "fresh-one");
    CHECK(f.next_sealed(id)[6] == "fresh-one");
    tamper_next(f, id);
    const auto n = numbers_of(f, id);
    REQUIRE(f.store->discard(id, n.next_revision).has_value());
    CHECK_FALSE(f.get(id).next_staged_at.has_value());
    CHECK(verbs.empty()); // the damaged staged value was never opened; nothing failed to open
    stage_now(f, id, "fresh-two");
    REQUIRE(promote_as_read(f, id) == Err::kCount);
    CHECK(f.sealed(id)[6] == "fresh-two");
    f.codec->set_audit_hook({});
}

TEST_CASE("connection store[pg]: promote opens the staged credential with no connection of the "
          "pool held",
          "[pg][outbound_connection][security]") {
    // One connection in the pool: a hook that needs one while the promote still held its own
    // would wait for it for the whole bound and fail.
    Fixture f{true, 1};
    bool ran = false;
    bool leased = false;
    f.codec->set_audit_hook([&](std::string_view verb, const std::string&) {
        if (verb != "secret.decrypt_failure")
            return;
        auto lease = f.pool->try_acquire_for(std::chrono::seconds(2));
        ran = true;
        leased = static_cast<bool>(lease);
    });
    const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "current");
    stage_now(f, id, "staged");
    tamper_next(f, id);
    CHECK(promote_as_read(f, id) == Err::NextUnusable);
    CHECK(ran);
    CHECK(leased);
    f.codec->set_audit_hook({});
}

TEST_CASE("connection store[pg]: an update keeps a staged credential exactly when it keeps the "
          "stored one",
          "[pg][outbound_connection][security]") {
    Fixture f;
    const auto spec = spec_for(AuthScheme::ApiKeyHeader);
    const auto id = f.create(spec, "", "current-key");
    const std::string present =
        "SELECT (next_credential IS NOT NULL)::int FROM " + std::string{kConnection} + where_id(id);

    // The stored credential stays: so does the staged one, untouched.
    stage_now(f, id, "next-key");
    const auto staged = f.get(id);
    const auto staged_hex = next_hex(f, id);
    auto kept = spec;
    kept.allowed = {{"example_api", "ping"}};
    kept.quota_group = "grouped";
    const auto result = f.store->update(id, staged.revision, kept, std::nullopt);
    REQUIRE(result.has_value());
    CHECK_FALSE(result->staged_dropped);
    const auto after = f.get(id);
    CHECK(after.revision == staged.revision + 1);
    CHECK(after.next_revision == staged.next_revision);
    CHECK(after.next_staged_at == staged.next_staged_at);
    CHECK(next_hex(f, id) == staged_hex);
    CHECK(f.next_sealed(id, 1, 7)[6] == "next-key");
    CHECK(f.sealed(id)[6] == "current-key");

    // A change that needs the credential again is refused and leaves everything as it is.
    auto moved = kept;
    moved.host = "other.example.com";
    CHECK(error_of(f.update(id, moved, std::nullopt)) == Err::CredentialRequired);
    CHECK(error_of(f.store->update(id, staged.revision, kept, std::nullopt)) == Err::Changed);
    CHECK(f.value(present) == "1");
    CHECK(f.get(id).next_revision == staged.next_revision);

    // Every way the stored credential is replaced or dropped takes the staged one with it.
    const auto drops = [&](const char* what, auto change, const CredentialInput& sent) {
        INFO(what);
        stage_now(f, id, "next-key");
        const auto read = f.get(id);
        REQUIRE(read.next_staged_at.has_value());
        auto next = read.spec;
        change(next);
        const auto done = f.store->update(id, read.revision, next, sent);
        INFO(connection_error_name(done ? Err::kCount : done.error()));
        REQUIRE(done.has_value());
        CHECK(done->staged_dropped);
        const auto now = f.get(id);
        CHECK_FALSE(now.next_staged_at.has_value());
        CHECK(now.next_revision == read.next_revision + 1);
        CHECK(now.revision == read.revision + 1);
        CHECK(f.value(present) == "0");
    };
    drops(
        "a credential sent anew", [](ConnectionSpec&) {}, cred_of("", "third-key"));
    drops(
        "a new host", [](ConnectionSpec& s) { s.host = "other.example.com"; },
        cred_of("", "key-two"));
    drops(
        "a new port", [](ConnectionSpec& s) { s.port = 8443; }, cred_of("", "key-three"));
    drops(
        "a new path prefix", [](ConnectionSpec& s) { s.path_prefix = "/c"; },
        cred_of("", "key-four"));
    drops(
        "a new key header", [](ConnectionSpec& s) { s.api_key_header = "X-Api-Key"; },
        cred_of("", "key-five"));
    drops(
        "a new scheme",
        [](ConnectionSpec& s) {
            s.auth = AuthScheme::BearerStatic;
            s.api_key_header.clear();
        },
        cred_of("", "bearer-six"));

    // A move to no authentication drops the blob and the staged value together.
    stage_now(f, id, "next-bearer");
    auto none = f.get(id).spec;
    none.auth = AuthScheme::None;
    const auto read = f.get(id);
    const auto done = f.store->update(id, read.revision, none, std::nullopt);
    REQUIRE(done.has_value());
    CHECK(done->staged_dropped);
    CHECK(f.value(present) == "0");
    CHECK(f.value("SELECT (credential IS NULL)::int FROM " + std::string{kConnection} +
                  where_id(id)) == "1");

    // With nothing staged an update drops nothing and moves no next_revision.
    const auto plain = f.create(spec_for(AuthScheme::BearerStatic, "plain_one"), "", "cur");
    const auto plain_read = f.get(plain);
    const auto replaced =
        f.store->update(plain, plain_read.revision, plain_read.spec, cred_of("", "replacement"));
    REQUIRE(replaced.has_value());
    CHECK_FALSE(replaced->staged_dropped);
    CHECK(f.get(plain).next_revision == plain_read.next_revision);
}

TEST_CASE("connection store[pg]: a move of the client authentication keeps the staged credential "
          "only from basic to form",
          "[pg][outbound_connection]") {
    Fixture f;
    const auto spec = spec_for(AuthScheme::OAuth2ClientCredentials, "oauth_keep");
    const auto id = f.create(spec, "client-1", "basic-secret");
    stage_now(f, id, "next-secret", "client-2");
    const auto staged = f.get(id);

    auto next = spec;
    next.oauth.client_auth = OAuthClientAuth::Form;
    const auto kept = f.store->update(id, staged.revision, next, std::nullopt);
    REQUIRE(kept.has_value());
    CHECK_FALSE(kept->staged_dropped);
    CHECK(f.get(id).next_staged_at == staged.next_staged_at);
    CHECK(f.get(id).next_revision == staged.next_revision);
    CHECK(f.next_sealed(id, 2, 10)[9] == "next-secret");

    // From form to basic the credential is needed again: refused, and the staged one stays.
    next.oauth.client_auth = OAuthClientAuth::Basic;
    CHECK(error_of(f.update(id, next, std::nullopt)) == Err::CredentialRequired);
    CHECK(f.get(id).next_staged_at == staged.next_staged_at);
    CHECK(f.get(id).next_revision == staged.next_revision);
    const auto sent = f.update(id, next, client("client-3", "third-secret"));
    REQUIRE(sent.has_value());
    CHECK(sent->staged_dropped);
    CHECK_FALSE(f.get(id).next_staged_at.has_value());
}

TEST_CASE("connection store[pg]: a KEK rotation rewraps the staged credential too",
          "[pg][outbound_connection]") {
    Fixture f;
    const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "current");
    stage_now(f, id, "staged");
    CHECK(kek_version_of(f, id) == "00000001");
    CHECK(next_kek_version_of(f, id) == "00000001");
    PgConn conn{PQconnectdb(f.dsn().c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    REQUIRE(f.codec->rotate_kek(conn.get()).has_value());
    REQUIRE(f.codec->rewrap_all(conn.get()).has_value());
    CHECK(kek_version_of(f, id) == "00000002");
    CHECK(next_kek_version_of(f, id) == "00000002");
    CHECK(f.sealed(id)[6] == "current");
    CHECK(f.next_sealed(id)[6] == "staged");
    REQUIRE(promote_as_read(f, id) == Err::kCount);
    CHECK(kek_version_of(f, id) == "00000002");
    const auto opened = f.store->open_credential(f.get(id));
    REQUIRE(opened.has_value());
    CHECK(str(opened->secret()) == "staged");
}

TEST_CASE("connection store[pg]: the old KEK version cannot be retired while only the staged "
          "credential uses it",
          "[pg][outbound_connection][security]") {
    Fixture f;
    const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "current");
    stage_now(f, id, "staged");
    const auto old_staged = next_hex(f, id);
    PgConn conn{PQconnectdb(f.dsn().c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    REQUIRE(f.codec->rotate_kek(conn.get()).has_value());
    // Put the staged blob of the old version back: the current credential is on the new one.
    f.sql(std::string{"UPDATE "} + kConnection + " SET next_credential = decode('" + old_staged +
          "', 'hex')" + where_id(id));
    CHECK(kek_version_of(f, id) == "00000002");
    CHECK(next_kek_version_of(f, id) == "00000001");
    const auto oldest = f.codec->oldest_kek_version_in_use(conn.get());
    REQUIRE(oldest.has_value());
    REQUIRE(oldest->has_value());
    CHECK(**oldest == 1);
    CHECK_FALSE(f.codec->retire_kek(conn.get(), 1).has_value());
    CHECK(f.next_sealed(id)[6] == "staged"); // the key is still there

    REQUIRE(f.codec->rewrap_all(conn.get()).has_value());
    REQUIRE(f.codec->retire_kek(conn.get(), 1).has_value());
    CHECK(f.next_sealed(id)[6] == "staged");
    REQUIRE(promote_as_read(f, id) == Err::kCount);
    CHECK(f.sealed(id)[6] == "staged");
}

TEST_CASE("connection store[pg]: a re-wrap that stops on a damaged staged credential leaves every "
          "credential openable",
          "[pg][outbound_connection][security]") {
    Fixture f;
    const auto damaged = f.create(spec_for(AuthScheme::BearerStatic, "damaged"), "", "damaged-cur");
    const auto promoted =
        f.create(spec_for(AuthScheme::BearerStatic, "promoted"), "", "promoted-cur");
    const auto resumed = f.create(spec_for(AuthScheme::BearerStatic, "resumed"), "", "resumed-cur");
    for (const auto id : {damaged, promoted, resumed})
        stage_now(f, id, "staged-" + std::to_string(id));
    // Damage the wrapped data key of one staged blob: the re-wrap cannot unwrap it. This is more
    // than a malformed blob, which the re-wrap skips.
    f.sql(std::string{"UPDATE "} + kConnection +
          " SET next_credential = set_byte(next_credential, 17, "
          "get_byte(next_credential, 17) # 1)" +
          where_id(damaged));
    PgConn conn{PQconnectdb(f.dsn().c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);

    CHECK_FALSE(f.codec->rotate_kek(conn.get()).has_value()); // minted, then stopped
    CHECK(f.codec->active_kek_version() == 2);
    CHECK(next_kek_version_of(f, damaged) == "00000001");
    // The credential column is done before the staged column starts.
    for (const auto id : {damaged, promoted, resumed})
        CHECK(kek_version_of(f, id) == "00000002");
    CHECK_FALSE(f.codec->retire_kek(conn.get(), 1).has_value());

    // A healthy staged credential opens under whichever version it is on, and the promote seals
    // for the new one.
    REQUIRE(promote_as_read(f, promoted) == Err::kCount);
    CHECK(kek_version_of(f, promoted) == "00000002");
    CHECK(f.sealed(promoted)[6] == "staged-" + std::to_string(promoted));
    // The damaged one is unusable, and the current credential next to it is untouched.
    CHECK(promote_as_read(f, damaged) == Err::NextUnusable);
    CHECK(f.sealed(damaged)[6] == "damaged-cur");
    CHECK(f.sealed(resumed)[6] == "resumed-cur");
    CHECK_FALSE(f.codec->rewrap_all(conn.get()).has_value()); // stopped until it is cleared

    const auto n = numbers_of(f, damaged);
    REQUIRE(f.store->discard(damaged, n.next_revision).has_value());
    REQUIRE(f.codec->rewrap_all(conn.get()).has_value()); // resumes
    CHECK(next_kek_version_of(f, resumed) == "00000002");
    REQUIRE(f.codec->retire_kek(conn.get(), 1).has_value());
    CHECK(f.next_sealed(resumed)[6] == "staged-" + std::to_string(resumed));
    REQUIRE(promote_as_read(f, resumed) == Err::kCount);
    CHECK(f.sealed(resumed)[6] == "staged-" + std::to_string(resumed));
}

TEST_CASE("connection store[pg]: stage and promote are refused during a KEK operation, discard is "
          "not",
          "[pg][outbound_connection][security]") {
    Fixture f;
    const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "current");
    stage_now(f, id, "staged");
    const auto n = numbers_of(f, id);
    KekOp rotation{f};
    REQUIRE(rotation.attempt() == kTaken);

    // The pool's lock_timeout is 10 s: a write that waited for the lock would take that long.
    const auto started = std::chrono::steady_clock::now();
    CHECK(error_of(f.store->stage(id, n.revision, n.next_revision, cred_of("", "newer"))) ==
          Err::StoreUnavailable);
    CHECK(error_of(f.store->promote(id, n.revision, n.next_revision)) == Err::StoreUnavailable);
    CHECK(std::chrono::steady_clock::now() - started < std::chrono::seconds(9));
    CHECK(f.get(id).next_revision == n.next_revision);
    CHECK(f.get(id).revision == n.revision);
    CHECK(f.sealed(id)[6] == "current");
    CHECK(f.next_sealed(id)[6] == "staged");

    // A discard seals nothing and takes no part in the operation.
    REQUIRE(f.store->discard(id, n.next_revision).has_value());
    rotation.release();
    stage_now(f, id, "after");
    REQUIRE(promote_as_read(f, id) == Err::kCount);
    CHECK(f.sealed(id)[6] == "after");
}

TEST_CASE("connection store[pg]: a KEK operation is answered busy while a credential is staged or "
          "promoted",
          "[pg][outbound_connection][security]") {
    Fixture f;
    const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "current");
    stage_now(f, id, "staged");
    // The write seals, takes the lock on the row and waits for another session that holds it.
    const auto answered_busy = [&](auto write) {
        std::optional<bool> wrote;
        Joiner writer;
        PgConn holder{PQconnectdb(f.dsn().c_str())};
        REQUIRE(PQstatus(holder.get()) == CONNECTION_OK);
        REQUIRE(PgResult{PQexec(holder.get(), "BEGIN")}.ok());
        const std::string lock_row =
            "SELECT 1 FROM " + std::string{kConnection} + where_id(id) + " FOR UPDATE";
        REQUIRE(PgResult{PQexec(holder.get(), lock_row.c_str())}.ok());
        writer.thread = std::thread([&] { wrote = write(); });
        wait_for_lock_waiters(f, 1);
        KekOp operation{f};
        CHECK(operation.attempt() == kBusy); // the waiting write holds the KEK lock
        REQUIRE(PgResult{PQexec(holder.get(), "COMMIT")}.ok());
        writer.join();
        CHECK(wrote == true);
        CHECK(operation.attempt() == kTaken); // and lets go of it with its commit
    };
    auto n = numbers_of(f, id);
    answered_busy([&] {
        return f.store->stage(id, n.revision, n.next_revision, cred_of("", "restaged")).has_value();
    });
    n = numbers_of(f, id);
    CHECK(f.next_sealed(id)[6] == "restaged");
    answered_busy([&] { return f.store->promote(id, n.revision, n.next_revision).has_value(); });
    CHECK(f.sealed(id)[6] == "restaged");
}

TEST_CASE("connection store[pg]: a promote loses to a write that commits while it waits for the "
          "row",
          "[pg][outbound_connection][security]") {
    Fixture f;
    const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "current");
    stage_now(f, id, "staged");
    const auto n = numbers_of(f, id);
    const auto current_hex = credential_hex(f, id);
    const auto staged_hex = next_hex(f, id);
    const std::string table = std::string{"UPDATE "} + kConnection + " SET ";
    // The promote has opened and sealed the staged value and waits for the row, which another
    // session holds and changes before it lets go.
    const auto loses = [&](const std::string& change) {
        std::optional<Err> answer;
        Joiner promoter;
        PgConn holder{PQconnectdb(f.dsn().c_str())};
        REQUIRE(PQstatus(holder.get()) == CONNECTION_OK);
        REQUIRE(PgResult{PQexec(holder.get(), "BEGIN")}.ok());
        const std::string lock_row =
            "SELECT 1 FROM " + std::string{kConnection} + where_id(id) + " FOR UPDATE";
        REQUIRE(PgResult{PQexec(holder.get(), lock_row.c_str())}.ok());
        promoter.thread = std::thread(
            [&] { answer = error_of(f.store->promote(id, n.revision, n.next_revision)); });
        wait_for_lock_waiters(f, 1);
        const std::string sql = table + change + where_id(id);
        REQUIRE(PgResult{PQexec(holder.get(), sql.c_str())}.ok());
        REQUIRE(PgResult{PQexec(holder.get(), "COMMIT")}.ok());
        promoter.join();
        CHECK(answer == Err::Changed);
        // The promote wrote nothing: the staged value is where it was.
        CHECK(next_hex(f, id) == staged_hex);
        CHECK(credential_hex(f, id) == current_hex);
    };
    SECTION("an update") {
        loses("revision = revision + 1");
        CHECK(f.get(id).revision == n.revision + 1);
    }
    SECTION("a stage") {
        loses("next_revision = next_revision + 1");
        CHECK(f.get(id).next_revision == n.next_revision + 1);
    }
    SECTION("a discard and a stage") {
        loses("next_revision = next_revision + 2");
        CHECK(f.get(id).next_revision == n.next_revision + 2);
    }
}

TEST_CASE("connection store[pg]: a stage loses to a write that commits while it waits for the row",
          "[pg][outbound_connection][security]") {
    Fixture f;
    const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "current");
    stage_now(f, id, "staged");
    const auto n = numbers_of(f, id);
    const auto current_hex = credential_hex(f, id);
    const auto staged_hex = next_hex(f, id);
    const std::string table = std::string{"UPDATE "} + kConnection + " SET ";
    // The stage has sealed the new value and waits for the row, which another session holds and
    // changes before it lets go.
    const auto loses = [&](const std::string& change) {
        std::optional<Err> answer;
        Joiner stager;
        PgConn holder{PQconnectdb(f.dsn().c_str())};
        REQUIRE(PQstatus(holder.get()) == CONNECTION_OK);
        REQUIRE(PgResult{PQexec(holder.get(), "BEGIN")}.ok());
        const std::string lock_row =
            "SELECT 1 FROM " + std::string{kConnection} + where_id(id) + " FOR UPDATE";
        REQUIRE(PgResult{PQexec(holder.get(), lock_row.c_str())}.ok());
        stager.thread = std::thread([&] {
            answer = error_of(f.store->stage(id, n.revision, n.next_revision, cred_of("", "late")));
        });
        wait_for_lock_waiters(f, 1);
        const std::string sql = table + change + where_id(id);
        REQUIRE(PgResult{PQexec(holder.get(), sql.c_str())}.ok());
        REQUIRE(PgResult{PQexec(holder.get(), "COMMIT")}.ok());
        stager.join();
        CHECK(answer == Err::Changed);
        // The stage wrote nothing: the row holds the other writer's result.
        CHECK(next_hex(f, id) == staged_hex);
        CHECK(credential_hex(f, id) == current_hex);
    };
    SECTION("an update") {
        loses("revision = revision + 1");
        CHECK(f.get(id).revision == n.revision + 1);
        CHECK(f.get(id).next_revision == n.next_revision);
    }
    SECTION("a stage") {
        loses("next_revision = next_revision + 1");
        CHECK(f.get(id).revision == n.revision);
        CHECK(f.get(id).next_revision == n.next_revision + 1);
    }
    SECTION("a discard and a stage") {
        loses("next_revision = next_revision + 2");
        CHECK(f.get(id).next_revision == n.next_revision + 2);
    }
}

TEST_CASE("connection store[pg]: a discard loses to a write that commits while it waits for the "
          "row",
          "[pg][outbound_connection][security]") {
    Fixture f;
    const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "current");
    stage_now(f, id, "staged");
    const auto n = numbers_of(f, id);
    const auto staged_hex = next_hex(f, id);
    const std::string table = std::string{"UPDATE "} + kConnection + " SET ";
    const auto loses = [&](const std::string& change) {
        std::optional<Err> answer;
        Joiner discarder;
        PgConn holder{PQconnectdb(f.dsn().c_str())};
        REQUIRE(PQstatus(holder.get()) == CONNECTION_OK);
        REQUIRE(PgResult{PQexec(holder.get(), "BEGIN")}.ok());
        const std::string lock_row =
            "SELECT 1 FROM " + std::string{kConnection} + where_id(id) + " FOR UPDATE";
        REQUIRE(PgResult{PQexec(holder.get(), lock_row.c_str())}.ok());
        discarder.thread =
            std::thread([&] { answer = error_of(f.store->discard(id, n.next_revision)); });
        wait_for_lock_waiters(f, 1);
        const std::string sql = table + change + where_id(id);
        REQUIRE(PgResult{PQexec(holder.get(), sql.c_str())}.ok());
        REQUIRE(PgResult{PQexec(holder.get(), "COMMIT")}.ok());
        discarder.join();
        CHECK(answer == Err::Changed);
    };
    SECTION("a stage") {
        loses("next_revision = next_revision + 1");
        CHECK(f.get(id).next_revision == n.next_revision + 1);
        CHECK(next_hex(f, id) == staged_hex); // the discard did not drop what it did not read
    }
    SECTION("a discard and a stage") {
        loses("next_revision = next_revision + 2");
        CHECK(f.get(id).next_revision == n.next_revision + 2);
        CHECK(next_hex(f, id) == staged_hex);
    }
    SECTION("a discard") {
        loses("next_credential = NULL, next_staged_at = NULL, next_revision = next_revision + 1");
        CHECK(f.get(id).next_revision == n.next_revision + 1);
        CHECK_FALSE(f.get(id).next_staged_at.has_value());
    }
}

TEST_CASE("connection store[pg]: stage, promote and discard return the numbers they committed",
          "[pg][outbound_connection]") {
    Fixture f;
    const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "current");
    // The two numbers differ at every step, so a swapped pair cannot pass.
    const auto first = f.store->stage(id, 1, 0, cred_of("", "next-one"));
    REQUIRE(first.has_value());
    CHECK(first->revision == 1);
    CHECK(first->next_revision == 1);
    const auto second = f.store->stage(id, 1, 1, cred_of("", "next-two"));
    REQUIRE(second.has_value());
    CHECK(second->revision == 1);
    CHECK(second->next_revision == 2);
    const auto promoted = f.store->promote(id, 1, 2);
    REQUIRE(promoted.has_value());
    CHECK(promoted->revision == 2);
    CHECK(promoted->next_revision == 3);
    const auto third = f.store->stage(id, 2, 3, cred_of("", "next-three"));
    REQUIRE(third.has_value());
    CHECK(third->revision == 2);
    CHECK(third->next_revision == 4);
    const auto discarded = f.store->discard(id, 4);
    REQUIRE(discarded.has_value());
    CHECK(discarded->revision == 2);
    CHECK(discarded->next_revision == 5);
    // Each result is what the row holds at that moment, and the row ends where the last one says.
    const auto row = f.get(id);
    CHECK(row.revision == discarded->revision);
    CHECK(row.next_revision == discarded->next_revision);
}

TEST_CASE("connection store[pg]: a stage with stale numbers is Changed whatever else is wrong",
          "[pg][outbound_connection][security]") {
    Fixture f;
    const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "current");
    const auto n = numbers_of(f, id);
    const auto bad = cred_of("", "has space");
    const auto good = cred_of("", "next-token");
    // A stale number is answered before the credential is judged.
    CHECK(error_of(f.store->stage(id, n.revision + 1, n.next_revision, bad)) == Err::Changed);
    CHECK(error_of(f.store->stage(id, n.revision, n.next_revision + 1, bad)) == Err::Changed);
    CHECK(error_of(f.store->stage(id, n.revision, n.next_revision, bad)) == Err::BadCredential);

    // And before the KEK operation is asked about.
    KekOp rotation{f};
    REQUIRE(rotation.attempt() == kTaken);
    CHECK(error_of(f.store->stage(id, n.revision + 1, n.next_revision, good)) == Err::Changed);
    CHECK(error_of(f.store->stage(id, n.revision, n.next_revision + 1, good)) == Err::Changed);
    CHECK(error_of(f.store->stage(id, n.revision, n.next_revision, good)) == Err::StoreUnavailable);
    CHECK_FALSE(f.get(id).next_staged_at.has_value());
}

TEST_CASE("connection store[pg]: a promote with a stale revision and nothing staged is Changed",
          "[pg][outbound_connection]") {
    Fixture f;
    const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "current");
    const auto n = numbers_of(f, id);
    CHECK(error_of(f.store->promote(id, n.revision, n.next_revision)) == Err::NextMissing);
    CHECK(error_of(f.store->promote(id, n.revision - 1, n.next_revision)) == Err::Changed);
    CHECK(error_of(f.store->promote(id, n.revision + 1, n.next_revision)) == Err::Changed);
    // The revision of a connection that was updated after the caller read it.
    auto next = f.get(id).spec;
    next.allowed = {{"example_api", "ping"}};
    REQUIRE(f.update(id, next, std::nullopt).has_value());
    CHECK(error_of(f.store->promote(id, n.revision, n.next_revision)) == Err::Changed);
    CHECK(error_of(f.store->promote(id, n.revision + 1, n.next_revision)) == Err::NextMissing);
}

TEST_CASE("connection store[pg]: of several promotes with the same numbers one wins",
          "[pg][outbound_connection][security]") {
    Fixture f;
    const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "current");
    stage_now(f, id, "staged");
    const auto n = numbers_of(f, id);
    std::array<std::optional<Err>, 4> answers{};
    {
        std::vector<Joiner> threads(answers.size());
        for (std::size_t i = 0; i < answers.size(); ++i)
            threads[i].thread = std::thread([&, i] {
                answers[i] = error_of(f.store->promote(id, n.revision, n.next_revision));
            });
    }
    int won = 0;
    for (const auto& answer : answers) {
        REQUIRE(answer.has_value());
        if (*answer == Err::kCount)
            ++won;
        else
            CHECK(*answer == Err::Changed);
    }
    CHECK(won == 1);
    CHECK(f.get(id).revision == n.revision + 1);
    CHECK(f.sealed(id)[6] == "staged");
}

TEST_CASE("connection store[pg]: a codec that refuses the second column leaves the store closed",
          "[pg][outbound_connection]") {
    YUZU_REQUIRE_PG_MIGRATION_DB(db);
    yuzu::test::TempDir keys;
    FileKeyProvider provider(keys.path);
    SecretCodec codec(provider);
    REQUIRE(codec.register_secret_column(
        {"outbound_connection_store", "connection", "next_credential", "id"}));
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    OutboundConnectionStore store{pool, codec, catalogue()};
    CHECK_FALSE(store.is_open());
}

TEST_CASE("connection store[pg]: T-LEAK no byte of a staged or promoted credential in a row, a log "
          "line, an audit detail or an answer",
          "[pg][outbound_connection][security]") {
    LogCapture logs;
    Fixture f;
    std::string audit;
    f.codec->set_audit_hook([&](std::string_view verb, const std::string& detail) {
        audit += std::string{verb} + " " + detail + "\n";
    });
    std::string answers;
    const auto note = [&](Err e) {
        answers += std::string{connection_error_name(e)} + "\n";
    };

    const std::string user = "leak user+name";
    const std::string current_secret = "Current+S3cret/value==&?";
    const std::string next_secret = "Next+S3cret/value==&?";
    const std::string later_secret = "Later+S3cret/value==&?";
    const auto id = f.create(spec_for(AuthScheme::Basic, "leak_basic"), user, current_secret);
    std::string rows;
    const auto scan_rows = [&] {
        rows += f.value(std::string{"SELECT row_to_json(t)::text FROM "} + kConnection + " t");
    };

    note(stage_as_read(f, id, next_secret, user));
    scan_rows();
    // Drive the codec's failure path and the refusals, so that the audit hook and the answers have
    // output to scan.
    tamper_next(f, id);
    note(promote_as_read(f, id));
    const auto n = numbers_of(f, id);
    note(error_of(f.store->promote(id, n.revision + 1, n.next_revision)));
    note(
        error_of(f.store->stage(id, n.revision, n.next_revision + 1, cred_of(user, later_secret))));
    note(stage_as_read(f, id, later_secret, user));
    scan_rows();
    note(promote_as_read(f, id));
    scan_rows();
    note(promote_as_read(f, id));
    REQUIRE(rows.find("leak_basic") != std::string::npos); // the scan reads the rows
    REQUIRE(audit.find("secret.decrypt_failure") != std::string::npos);
    REQUIRE(logs.text().find("outbound_connection_store") != std::string::npos);
    REQUIRE(answers.find("next_unusable") != std::string::npos);

    std::vector<std::string> needles;
    for (const auto& raw : {user, current_secret, next_secret, later_secret}) {
        needles.push_back(raw);
        needles.push_back(base64(raw));
        needles.push_back(url_encoded(raw));
        needles.push_back(hex(raw));
    }
    for (const auto& secret : {current_secret, next_secret, later_secret})
        needles.push_back(base64(user + ":" + secret));
    for (const auto& needle : needles) {
        INFO("needle " << needle);
        CHECK(rows.find(needle) == std::string::npos);
        CHECK(logs.text().find(needle) == std::string::npos);
        CHECK(audit.find(needle) == std::string::npos);
        CHECK(answers.find(needle) == std::string::npos);
    }
    f.codec->set_audit_hook({});
}

// ── open_next: the staged credential opened for a test ────────────────────

namespace {

/// A second store on the database of `f`, with its own keys, codec and pool: for a pool with
/// other settings than the fixture's.
struct OwnStore {
    FileKeyProvider provider;
    SecretCodec codec;
    PgPool pool;
    OutboundConnectionStore store;

    OwnStore(const Fixture& f, PgPool::Options options)
        : provider(f.keys.path), codec(provider), pool(std::move(options)),
          store(pool, codec, catalogue()) {
        REQUIRE(store.is_open());
        PgConn conn{PQconnectdb(f.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        REQUIRE(codec.init(conn.get()).has_value());
    }
};

/// A session that holds a transaction open: whatever it ran stays held until release().
struct Holder {
    PgConn conn;
    explicit Holder(const Fixture& f) : conn{PQconnectdb(f.dsn().c_str())} {
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        exec("BEGIN");
    }
    Holder(const Holder&) = delete;
    Holder& operator=(const Holder&) = delete;
    ~Holder() {
        // A failing check ends the case here: roll back, so that a thread waiting on this session
        // can finish.
        PQclear(PQexec(conn.get(), "ROLLBACK"));
    }
    void exec(const std::string& sql) const {
        INFO(sql);
        REQUIRE(PgResult{PQexec(conn.get(), sql.c_str())}.ok());
    }
    void lock_row(std::int64_t id) const {
        exec("SELECT 1 FROM " + std::string{kConnection} + where_id(id) + " FOR UPDATE");
    }
    void commit() const { exec("COMMIT"); }
};

} // namespace

TEST_CASE("connection store[pg]: open_next returns the staged credential and the connection it "
          "was checked against, and changes nothing",
          "[pg][outbound_connection][security]") {
    Fixture f;
    const auto id = f.create(oauth_form_spec("oauth_next"), "id%40x", "p@ss/w+rd=&?");
    stage_now(f, id, "n+e=w/sec&?", "id%40y");
    const auto before = f.get(id);
    const auto current_hex = credential_hex(f, id);
    const auto staged_hex = next_hex(f, id);
    REQUIRE(before.next_staged_at.has_value());

    const auto check = [&] {
        const auto opened = f.store->open_next(id, before.revision, before.next_revision);
        INFO(connection_error_name(error_of(opened)));
        REQUIRE(opened.has_value());
        CHECK(str(opened->credential.user()) == "id%40y");
        CHECK(str(opened->credential.secret()) == "n+e=w/sec&?");
        CHECK(opened->connection.id == id);
        CHECK(opened->connection.spec == before.spec);
        CHECK(opened->connection.revision == before.revision);
        CHECK(opened->connection.next_revision == before.next_revision);
        CHECK(opened->connection.next_staged_at == before.next_staged_at);
        CHECK(opened->connection.paused == before.paused);
        // Nothing was written: the row, both blobs and both numbers are as they were.
        const auto after = f.get(id);
        CHECK(after.revision == before.revision);
        CHECK(after.next_revision == before.next_revision);
        CHECK(after.next_staged_at == before.next_staged_at);
        CHECK(after.updated_at == before.updated_at);
        CHECK(credential_hex(f, id) == current_hex);
        CHECK(next_hex(f, id) == staged_hex);
    };
    SECTION("a connection that is not paused") {
        check();
        check(); // nothing is consumed: a second ask opens it again
    }
    SECTION("a paused connection") {
        REQUIRE(f.store->set_paused(id, true).has_value());
        const auto paused = f.get(id);
        const auto opened = f.store->open_next(id, paused.revision, paused.next_revision);
        REQUIRE(opened.has_value());
        CHECK(opened->connection.paused);
        CHECK(str(opened->credential.secret()) == "n+e=w/sec&?");
        CHECK(f.get(id).paused);
    }
    SECTION("a current credential that is damaged does not stop it") {
        f.sql(std::string{"UPDATE "} + kConnection +
              " SET credential = set_byte(credential, length(credential) - 1, "
              "get_byte(credential, length(credential) - 1) # 1)" +
              where_id(id));
        const auto opened = f.store->open_next(id, before.revision, before.next_revision);
        REQUIRE(opened.has_value());
        CHECK(str(opened->credential.secret()) == "n+e=w/sec&?");
    }
    SECTION("the schemes with a user name and without one") {
        const auto basic = f.create(spec_for(AuthScheme::Basic, "basic_next"), "alice", "pw-one");
        stage_now(f, basic, "pw-two", "bob");
        const auto bn = numbers_of(f, basic);
        const auto opened_basic = f.store->open_next(basic, bn.revision, bn.next_revision);
        REQUIRE(opened_basic.has_value());
        CHECK(str(opened_basic->credential.user()) == "bob");
        CHECK(str(opened_basic->credential.secret()) == "pw-two");
        const auto bearer =
            f.create(spec_for(AuthScheme::BearerStatic, "bearer_next"), "", "t-one");
        stage_now(f, bearer, "t-two");
        const auto tn = numbers_of(f, bearer);
        const auto opened_bearer = f.store->open_next(bearer, tn.revision, tn.next_revision);
        REQUIRE(opened_bearer.has_value());
        CHECK(opened_bearer->credential.user().empty());
        CHECK(str(opened_bearer->credential.secret()) == "t-two");
    }
    SECTION("a promote still works afterwards, with the same numbers") {
        check();
        REQUIRE(f.store->promote(id, before.revision, before.next_revision).has_value());
        const auto opened = f.store->open_credential(f.get(id));
        REQUIRE(opened.has_value());
        CHECK(str(opened->secret()) == "n+e=w/sec&?");
    }
}

TEST_CASE("connection store[pg]: open_next acts only on the numbers the caller read",
          "[pg][outbound_connection][security]") {
    Fixture f;
    const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "current");
    const auto n0 = numbers_of(f, id);
    const auto open = [&](std::int64_t revision, std::int64_t next_revision) {
        return error_of(f.store->open_next(id, revision, next_revision));
    };

    // Nothing staged: NextMissing, but only for the numbers the row has. A stale number of either
    // kind is Changed first.
    CHECK(open(n0.revision, n0.next_revision) == Err::NextMissing);
    CHECK(open(n0.revision, n0.next_revision + 1) == Err::Changed);
    CHECK(open(n0.revision + 1, n0.next_revision) == Err::Changed);
    CHECK(open(n0.revision - 1, n0.next_revision) == Err::Changed);
    CHECK(error_of(f.store->open_next(999, 1, 0)) == Err::NotFound);
    const auto open_one = f.create(spec_for(AuthScheme::None, "open_one"));
    const auto on = numbers_of(f, open_one);
    CHECK(error_of(f.store->open_next(open_one, on.revision, on.next_revision)) ==
          Err::NextMissing);

    stage_now(f, id, "first-next");
    const auto n1 = numbers_of(f, id);
    REQUIRE(f.store->open_next(id, n1.revision, n1.next_revision).has_value());
    CHECK(open(n1.revision, n0.next_revision) == Err::Changed);
    CHECK(open(n1.revision, n1.next_revision + 1) == Err::Changed);
    CHECK(open(n1.revision + 1, n1.next_revision) == Err::Changed);
    CHECK(open(n1.revision - 1, n1.next_revision) == Err::Changed);

    // A second stage moves the number: the numbers of the first do not open the second.
    stage_now(f, id, "second-next");
    const auto n2 = numbers_of(f, id);
    CHECK(open(n1.revision, n1.next_revision) == Err::Changed);
    const auto second = f.store->open_next(id, n2.revision, n2.next_revision);
    REQUIRE(second.has_value());
    CHECK(str(second->credential.secret()) == "second-next");

    // A discard moves it again, and nothing staged is NextMissing once more.
    REQUIRE(f.store->discard(id, n2.next_revision).has_value());
    CHECK(open(n2.revision, n2.next_revision) == Err::Changed);
    const auto n3 = numbers_of(f, id);
    CHECK(open(n3.revision, n3.next_revision) == Err::NextMissing);

    // An update that drops the staged credential moves it too.
    stage_now(f, id, "third-next");
    const auto n4 = numbers_of(f, id);
    REQUIRE(f.update(id, f.get(id).spec, cred_of("", "replacement")).has_value());
    CHECK(open(n4.revision, n4.next_revision) == Err::Changed);

    // The update moved the number once more, and every open_next before it moved none.
    CHECK(f.get(id).next_revision == n4.next_revision + 1);
}

TEST_CASE("connection store[pg]: open_next answers NextUnusable for a staged credential that "
          "cannot be used, as promote does, and changes nothing",
          "[pg][outbound_connection][security]") {
    LogCapture logs;
    Fixture f;
    std::vector<std::string> verbs;
    f.codec->set_audit_hook(
        [&](std::string_view verb, const std::string&) { verbs.emplace_back(verb); });
    std::vector<std::pair<std::int64_t, std::string>> reported;
    f.store->set_binding_mismatch_sink([&](std::int64_t id, std::string_view column) {
        reported.emplace_back(id, std::string{column});
    });
    const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "current-secret");
    stage_now(f, id, "staged-secret");
    const auto before = f.get(id);
    const auto current_hex = credential_hex(f, id);
    const std::string table = std::string{"UPDATE "} + kConnection + " SET ";
    const std::string where = where_id(id);
    bool decrypt_failure = false;
    bool mismatch = false;

    SECTION("a tampered blob") {
        tamper_next(f, id);
        decrypt_failure = true;
    }
    SECTION("a truncated blob") {
        f.sql(table + "next_credential = substring(next_credential from 1 for 20)" + where);
        decrypt_failure = true;
    }
    SECTION("the blob of the current credential moved into the next column") {
        f.sql(table + "next_credential = credential" + where);
        decrypt_failure = true;
    }
    SECTION("an edited host") {
        f.sql(table + "host = 'other.example.com'" + where);
        mismatch = true;
    }
    SECTION("an edited port") {
        f.sql(table + "port = 444" + where);
        mismatch = true;
    }
    SECTION("an edited path prefix") {
        f.sql(table + "path_prefix = '/a'" + where);
        mismatch = true;
    }
    SECTION("an edited scheme") {
        f.sql(table + "auth_scheme = 'basic'" + where);
        mismatch = true;
    }

    const auto n = numbers_of(f, id);
    verbs.clear();
    reported.clear();
    // Asked twice: a refusal consumes nothing and answers the same.
    for (int round = 0; round < 2; ++round) {
        INFO(round);
        CHECK(error_of(f.store->open_next(id, n.revision, n.next_revision)) == Err::NextUnusable);
    }
    CHECK(std::ranges::count(verbs, "secret.decrypt_failure") == (decrypt_failure ? 2 : 0));
    CHECK(reported ==
          (mismatch ? std::vector<std::pair<std::int64_t, std::string>>{{id, "next_credential"},
                                                                        {id, "next_credential"}}
                    : std::vector<std::pair<std::int64_t, std::string>>{}));
    CHECK(f.metrics.counter("yuzu_server_outbound_credential_binding_mismatch_total").value() ==
          (mismatch ? 2.0 : 0.0));
    // A test is not a send: the sender's counter is not its.
    CHECK(f.metrics.counter("yuzu_server_outbound_credential_unavailable_total").value() == 0.0);
    const auto after = f.get(id);
    CHECK(after.revision == before.revision);
    CHECK(after.next_revision == before.next_revision);
    CHECK(after.next_staged_at == before.next_staged_at);
    CHECK(credential_hex(f, id) == current_hex);
    for (const char* secret : {"current-secret", "staged-secret"})
        CHECK(logs.text().find(secret) == std::string::npos);
    f.codec->set_audit_hook({});
}

TEST_CASE("connection store[pg]: open_next judges a staged credential by its flag, whatever the "
          "next_credential column holds",
          "[pg][outbound_connection][security]") {
    Fixture f;
    std::vector<std::string> failures;
    f.codec->set_audit_hook([&](std::string_view verb, const std::string& detail) {
        if (verb == "secret.decrypt_failure")
            failures.push_back(detail);
    });
    const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "current");
    stage_now(f, id, "staged-token");
    f.sql("DO $$ DECLARE c text; BEGIN FOR c IN SELECT conname FROM pg_constraint WHERE "
          "conrelid = 'outbound_connection_store.connection'::regclass AND contype = 'c' LOOP "
          "EXECUTE 'ALTER TABLE outbound_connection_store.connection DROP CONSTRAINT ' || "
          "quote_ident(c); END LOOP; END $$");
    f.sql(std::string{"UPDATE "} + kConnection + " SET next_credential = NULL" + where_id(id));
    const auto before = f.get(id);
    REQUIRE(before.next_staged_at.has_value());
    failures.clear();
    CHECK(error_of(f.store->open_next(id, before.revision, before.next_revision)) ==
          Err::NextUnusable);
    REQUIRE(failures.size() == 1);
    CHECK(failures.front().find("\"column\":\"next_credential\"") != std::string::npos);
    // With the flag cleared nothing is staged, whatever the column holds.
    f.sql(std::string{"UPDATE "} + kConnection + " SET next_staged_at = NULL" + where_id(id));
    failures.clear();
    CHECK(error_of(f.store->open_next(id, before.revision, before.next_revision)) ==
          Err::NextMissing);
    CHECK(failures.empty());
    f.codec->set_audit_hook({});
}

TEST_CASE("connection store[pg]: open_next refuses a staged credential the row would refuse",
          "[pg][outbound_connection][security]") {
    Fixture f;
    std::vector<std::pair<std::int64_t, std::string>> reported;
    f.store->set_binding_mismatch_sink([&](std::int64_t id, std::string_view column) {
        reported.emplace_back(id, std::string{column});
    });
    const auto id = f.create(oauth_form_spec("oauth_edit"), "client-1", "form-secret");
    // Client authentication `form` takes characters that `basic` does not.
    stage_now(f, id, "a+b=c", "client-2");
    f.sql(std::string{"UPDATE "} + kOAuthTable + " SET client_auth = 'basic'" + oauth_where(id));
    const auto n = numbers_of(f, id);
    CHECK(error_of(f.store->open_next(id, n.revision, n.next_revision)) == Err::NextUnusable);
    CHECK(reported.empty()); // the destination is the one it was sealed for
    CHECK(f.get(id).next_staged_at.has_value());
}

TEST_CASE("connection store[pg]: open_next opens the staged credential with no connection of the "
          "pool held",
          "[pg][outbound_connection][security]") {
    // One connection in the pool: a hook that needs one while the call still held its own would
    // wait for it for the whole bound and fail.
    Fixture f{true, 1};
    bool ran = false;
    bool leased = false;
    f.codec->set_audit_hook([&](std::string_view verb, const std::string&) {
        if (verb != "secret.decrypt_failure")
            return;
        auto lease = f.pool->try_acquire_for(std::chrono::seconds(2));
        ran = true;
        leased = static_cast<bool>(lease);
    });
    const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "current");
    stage_now(f, id, "staged");
    tamper_next(f, id);
    const auto n = numbers_of(f, id);
    CHECK(error_of(f.store->open_next(id, n.revision, n.next_revision)) == Err::NextUnusable);
    CHECK(ran);
    CHECK(leased);
    f.codec->set_audit_hook({});
}

TEST_CASE("connection store[pg]: open_next takes no part in a KEK operation",
          "[pg][outbound_connection][security]") {
    Fixture f;
    const auto id = f.create(spec_for(AuthScheme::BearerStatic), "", "current");
    stage_now(f, id, "staged");
    const auto n = numbers_of(f, id);
    KekOp operation{f};
    REQUIRE(operation.attempt() == kTaken);
    // A promote seals and is refused; opening only decrypts.
    CHECK(error_of(f.store->promote(id, n.revision, n.next_revision)) == Err::StoreUnavailable);
    const auto opened = f.store->open_next(id, n.revision, n.next_revision);
    REQUIRE(opened.has_value());
    CHECK(str(opened->credential.secret()) == "staged");
}

// ── the scope is compared with the secret ────────────────────────────────

TEST_CASE(
    "connection store[pg]: a scope or a token path that holds the client secret is refused on "
    "every write that reads the secret",
    "[pg][outbound_connection][security]") {
    Fixture f;
    // Whole and as a part of a longer scope, at 8 bytes (refused) and 7 bytes (kept).
    auto scoped = [](std::string slug, std::string scope) {
        auto spec = spec_for(AuthScheme::OAuth2ClientCredentials, std::move(slug));
        spec.oauth.scope = std::move(scope);
        return spec;
    };
    SECTION("create") {
        CHECK(error_of(f.store->create(scoped("sc_a", "abcdefgh"), client("c", "abcdefgh"))) ==
              Err::BadOAuth);
        CHECK(error_of(f.store->create(scoped("sc_b", "read pre-abcdefgh-post"),
                                       client("c", "abcdefgh"))) == Err::BadOAuth);
        CHECK(f.value("SELECT count(*) FROM outbound_connection_store.connection") == "0");
        REQUIRE(f.store->create(scoped("sc_c", "abcdefg"), client("c", "abcdefg")).has_value());
        REQUIRE(f.store->create(scoped("sc_d", "read write"), client("c", "abcdefgh")).has_value());
    }
    SECTION("replace with a credential, and a replace that keeps the credential") {
        const auto id = f.create(scoped("sc_e", "read"), "c", "abcdefgh");
        const auto spec_with = [&](std::string scope) {
            return scoped("sc_e", std::move(scope));
        };
        CHECK(error_of(f.update(id, spec_with("abcdefgh"), client("c", "abcdefgh"))) ==
              Err::BadOAuth);
        CHECK(f.get(id).spec.oauth.scope == "read");
        REQUIRE(f.update(id, spec_with("abcdefg"), client("c", "abcdefg")).has_value());
        // A replace that keeps the credential does not read it, so it compares nothing.
        REQUIRE(f.update(id, spec_with("abcdefg"), std::nullopt).has_value());
        CHECK(f.get(id).spec.oauth.scope == "abcdefg");
    }
    SECTION("stage") {
        const auto id = f.create(scoped("sc_f", "tok-abcdefgh"), "c", "other-secret");
        CHECK(stage_as_read(f, id, "abcdefgh", "c") == Err::BadOAuth);
        CHECK(stage_as_read(f, id, "abcdefg", "c") == Err::kCount);
        CHECK(f.get(id).next_staged_at.has_value());
    }
    SECTION("promote and open_next, for a scope edited after the stage") {
        const auto id = f.create(scoped("sc_g", "read"), "c", "current-secret");
        stage_now(f, id, "abcdefgh", "c");
        // Edited without the credential: the stored and the staged credential are both kept.
        REQUIRE(f.update(id, scoped("sc_g", "abcdefgh write"), std::nullopt).has_value());
        const auto n = numbers_of(f, id);
        REQUIRE(f.get(id).next_staged_at.has_value());
        const auto current_hex = credential_hex(f, id);
        CHECK(error_of(f.store->open_next(id, n.revision, n.next_revision)) == Err::NextUnusable);
        CHECK(error_of(f.store->promote(id, n.revision, n.next_revision)) == Err::NextUnusable);
        CHECK(credential_hex(f, id) == current_hex);
        CHECK(f.get(id).next_staged_at.has_value());
        // The scope without the secret opens again.
        REQUIRE(f.update(id, scoped("sc_g", "read"), std::nullopt).has_value());
        const auto m = numbers_of(f, id);
        const auto opened = f.store->open_next(id, m.revision, m.next_revision);
        REQUIRE(opened.has_value());
        CHECK(str(opened->credential.secret()) == "abcdefgh");
    }
    // The token path is compared the same way, and only the secret: a client id in it is fine.
    auto pathed = [](std::string slug, std::string path) {
        auto spec = spec_for(AuthScheme::OAuth2ClientCredentials, std::move(slug));
        spec.oauth.token_path = std::move(path);
        return spec;
    };
    SECTION("the token path: create") {
        CHECK(error_of(f.store->create(pathed("tp_a", "/oauth/abcdefgh/token"),
                                       client("c", "abcdefgh"))) == Err::BadOAuth);
        CHECK(f.value("SELECT count(*) FROM outbound_connection_store.connection") == "0");
        REQUIRE(f.store->create(pathed("tp_b", "/oauth/abcdefg/token"), client("c", "abcdefg"))
                    .has_value());
        REQUIRE(
            f.store
                ->create(pathed("tp_c", "/tenant-1/oauth2/token"), client("tenant-1", "s3cret-v"))
                .has_value());
    }
    SECTION("the token path: replace with a credential, and a replace that keeps it") {
        const auto id = f.create(pathed("tp_d", "/oauth/token"), "c", "abcdefgh");
        CHECK(error_of(f.update(id, pathed("tp_d", "/abcdefgh/token"), client("c", "abcdefgh"))) ==
              Err::BadOAuth);
        CHECK(f.get(id).spec.oauth.token_path == "/oauth/token");
        // The path is part of the destination: a replace that keeps the credential and moves it
        // needs the credential again, so the compare is never skipped for a moved path.
        CHECK(error_of(f.update(id, pathed("tp_d", "/abcdefg/token"), std::nullopt)) ==
              Err::CredentialRequired);
    }
    SECTION("the token path: stage") {
        const auto id = f.create(pathed("tp_e", "/oauth/abcdefgh/token"), "c", "other-secret");
        CHECK(stage_as_read(f, id, "abcdefgh", "c") == Err::BadOAuth);
        CHECK(stage_as_read(f, id, "abcdefg", "c") == Err::kCount);
    }
}

// ── the isolation level of a write ────────────────────────────────────────

TEST_CASE("connection store[pg]: the connection cap holds when the database starts transactions at "
          "REPEATABLE READ",
          "[pg][outbound_connection][security]") {
    Fixture f;
    f.sql("INSERT INTO outbound_connection_store.connection (slug, host, port, auth_scheme) "
          "SELECT 's' || g, 'h.example', 443, 'none' FROM generate_series(1, " +
          std::to_string(kMaxConnections - 1) + ") g");
    // Every session that connects to this database after this starts its transactions at the
    // higher level. The store's own pool is built after it, so its connections have it.
    f.sql("ALTER DATABASE \"" + f.value("SELECT current_database()") +
          "\" SET default_transaction_isolation = 'repeatable read'");
    OwnStore own{f, PgPool::Options{.conninfo = f.dsn(), .size = 2}};

    // The create waits for the create lock, which another session holds. That session adds the
    // last connection that fits and lets go. At READ COMMITTED the count the create makes after
    // the wait sees it. At a higher level it would count with a snapshot taken before the wait
    // and add one over the cap.
    std::optional<Err> answer;
    Joiner creator;
    Holder holder{f};
    holder.exec(
        "SELECT pg_advisory_xact_lock(hashtextextended('outbound_connection_store:create', 0))");
    creator.thread = std::thread([&] {
        answer = error_of(own.store.create(spec_for(AuthScheme::None, "over"), std::nullopt));
    });
    wait_for_lock_waiters(f, 1);
    holder.exec("INSERT INTO outbound_connection_store.connection (slug, host, port, auth_scheme) "
                "VALUES ('last', 'h.example', 443, 'none')");
    holder.commit();
    creator.join();
    CHECK(answer == Err::TooManyConnections);
    CHECK(f.value("SELECT count(*) FROM outbound_connection_store.connection") ==
          std::to_string(kMaxConnections));
}

TEST_CASE("connection store[pg]: an update that waits for its row sees what committed during the "
          "wait, whatever the database default isolation",
          "[pg][outbound_connection][security]") {
    Fixture f;
    const auto spec = spec_for(AuthScheme::BearerStatic);
    const auto id = f.create(spec, "", "old");
    f.sql("ALTER DATABASE \"" + f.value("SELECT current_database()") +
          "\" SET default_transaction_isolation = 'repeatable read'");
    OwnStore own{f, PgPool::Options{.conninfo = f.dsn(), .size = 2}};
    // The write has sealed and waits for the row, which another session holds. That session edits
    // the row without moving its revision and lets go. At READ COMMITTED the write takes the row as
    // it is then and commits; at a higher level it would meet a concurrent update and fail.
    std::optional<Err> answer;
    Joiner writer;
    Holder holder{f};
    holder.lock_row(id);
    writer.thread = std::thread([&] {
        answer =
            error_of(own.store.update(id, 1, spec, CredentialInput{as_bytes(""), as_bytes("new")}));
    });
    wait_for_lock_waiters(f, 1);
    holder.exec(std::string{"UPDATE "} + kConnection + " SET updated_at = updated_at + 1" +
                where_id(id));
    holder.commit();
    writer.join();
    CHECK(answer == Err::kCount);
    CHECK(f.get(id).revision == 2);
    CHECK(f.sealed(id)[6] == "new");
}

// ── update: the row is read before anything is sealed ─────────────────────

TEST_CASE("connection store[pg]: an update with a credential answers a missing row, a moved "
          "revision and a changed slug before it seals",
          "[pg][outbound_connection][security]") {
    Fixture f;
    const auto spec = spec_for(AuthScheme::BearerStatic);
    const auto id = f.create(spec, "", "old");
    const CredentialInput cred{as_bytes(""), as_bytes("new")};
    // A KEK operation refuses every write that seals. Whatever is answered other than that came
    // from a check made before the seal.
    KekOp operation{f};
    REQUIRE(operation.attempt() == kTaken);
    const auto started = std::chrono::steady_clock::now();
    CHECK(error_of(f.store->update(999, 1, spec, cred)) == Err::NotFound);
    CHECK(error_of(f.store->update(id, 2, spec, cred)) == Err::Changed);
    CHECK(error_of(f.store->update(id, 0, spec, cred)) == Err::Changed);
    auto renamed = spec;
    renamed.slug = "renamed";
    CHECK(error_of(f.store->update(id, 1, renamed, cred)) == Err::SlugImmutable);
    // The order of the checks is the one of the checks under the row lock: a missing row first,
    // then the revision, then the slug.
    CHECK(error_of(f.store->update(id, 2, renamed, cred)) == Err::Changed);
    // A write that passes them reaches the seal and is refused by the operation.
    CHECK(error_of(f.store->update(id, 1, spec, cred)) == Err::StoreUnavailable);
    CHECK(std::chrono::steady_clock::now() - started < std::chrono::seconds(9));
    CHECK(f.get(id).revision == 1);
    CHECK(f.sealed(id)[6] == "old");
}

TEST_CASE("connection store[pg]: an update with a credential gives back the connection of its "
          "early read before the write takes one",
          "[pg][outbound_connection]") {
    // One connection: the read of the row must have given its connection back before the write
    // takes the one it seals on.
    Fixture f{true, 1};
    const auto spec = spec_for(AuthScheme::BearerStatic);
    const auto id = f.create(spec, "", "old");
    REQUIRE(
        f.store->update(id, 1, spec, CredentialInput{as_bytes(""), as_bytes("new")}).has_value());
    CHECK(f.get(id).revision == 2);
    CHECK(f.sealed(id)[6] == "new");
}

TEST_CASE("connection store[pg]: a connection whose token endpoint row is damaged is repaired by "
          "an update with a credential",
          "[pg][outbound_connection]") {
    Fixture f;
    const auto spec = spec_for(AuthScheme::OAuth2ClientCredentials, "oauth_repair");
    const auto id = f.create(spec, "client-1", "old-secret");
    SECTION("the endpoint row is missing") {
        f.sql(std::string{"DELETE FROM "} + kOAuthTable);
    }
    SECTION("the extra field text is not one the store wrote") {
        f.sql(std::string{"UPDATE "} + kOAuthTable + " SET extra = 'a=%zz'");
    }
    // The row does not read back, so a read of it fails.
    REQUIRE(error_of(f.store->get(id)) == Err::DbError);
    // The early check of the update reads the slug and the revision only.
    const auto replaced = f.store->update(id, 1, spec, client("client-1", "new-secret"));
    INFO(connection_error_name(error_of(replaced)));
    REQUIRE(replaced.has_value());
    const auto repaired = f.get(id);
    CHECK(repaired.spec == spec);
    CHECK(repaired.revision == 2);
    CHECK(f.sealed(id, 2, 10)[9] == "new-secret");
    // A stale revision and a missing row are still answered early on a row that does not read back.
    f.sql(std::string{"DELETE FROM "} + kOAuthTable);
    CHECK(error_of(f.store->update(id, 1, spec, client("client-1", "x-secret-1"))) == Err::Changed);
    CHECK(error_of(f.store->update(999, 1, spec, client("client-1", "x-secret-1"))) ==
          Err::NotFound);
}

TEST_CASE("connection store[pg]: an update that read the row and waits for it is judged on the "
          "row it finds",
          "[pg][outbound_connection][security]") {
    Fixture f;
    const auto spec = spec_for(AuthScheme::BearerStatic);
    const auto id = f.create(spec, "", "old");
    const CredentialInput cred{as_bytes(""), as_bytes("new")};
    // The update has read the row as the caller expects, and waits for the row lock, which another
    // session holds and changes before it lets go.
    const auto loses = [&](const std::string& change) {
        std::optional<Err> answer;
        Joiner updater;
        Holder holder{f};
        holder.lock_row(id);
        updater.thread =
            std::thread([&] { answer = error_of(f.store->update(id, 1, spec, cred)); });
        wait_for_lock_waiters(f, 1);
        holder.exec(change);
        holder.commit();
        updater.join();
        return answer;
    };
    SECTION("the revision moved") {
        CHECK(loses(std::string{"UPDATE "} + kConnection + " SET revision = revision + 1" +
                    where_id(id)) == Err::Changed);
        CHECK(f.sealed(id)[6] == "old");
    }
    SECTION("the row is gone") {
        CHECK(loses(std::string{"DELETE FROM "} + kConnection + where_id(id)) == Err::NotFound);
        CHECK(f.value("SELECT count(*) FROM outbound_connection_store.connection") == "0");
    }
    SECTION("the slug differs") {
        CHECK(loses(std::string{"UPDATE "} + kConnection + " SET slug = 'renamed'" +
                    where_id(id)) == Err::SlugImmutable);
        CHECK(f.sealed(id)[6] == "old");
    }
}

// ── a lock wait that runs out on a statement of its own ───────────────────

TEST_CASE("connection store[pg]: a lock wait that runs out on the id sequence, a pause, a resume "
          "or a delete is StoreUnavailable",
          "[pg][outbound_connection][security]") {
    Fixture f;
    const auto id = f.create(spec_for(AuthScheme::None, "one"));
    // The pool's lock_timeout is 10 s; this one gives up after 300 ms.
    OwnStore own{f, PgPool::Options{.conninfo = f.dsn(), .size = 2, .lock_timeout_ms = 300}};
    const auto under_9_s = [](auto call) {
        const auto started = std::chrono::steady_clock::now();
        const auto answer = call();
        CHECK(std::chrono::steady_clock::now() - started < std::chrono::seconds(9));
        return answer;
    };
    SECTION("the id sequence") {
        const std::string sequence =
            f.value("SELECT pg_get_serial_sequence('outbound_connection_store.connection', 'id')");
        REQUIRE_FALSE(sequence.empty());
        {
            Holder holder{f};
            holder.exec("ALTER SEQUENCE " + sequence + " INCREMENT BY 1");
            CHECK(under_9_s([&] {
                      return error_of(
                          own.store.create(spec_for(AuthScheme::None, "two"), std::nullopt));
                  }) == Err::StoreUnavailable);
        }
        CHECK(f.value("SELECT count(*) FROM outbound_connection_store.connection") == "1");
        // With the sequence free again the same create succeeds.
        REQUIRE(own.store.create(spec_for(AuthScheme::None, "two"), std::nullopt).has_value());
    }
    SECTION("a pause") {
        {
            Holder holder{f};
            holder.lock_row(id);
            CHECK(under_9_s([&] { return error_of(own.store.set_paused(id, true)); }) ==
                  Err::StoreUnavailable);
        }
        CHECK_FALSE(f.get(id).paused);
        REQUIRE(own.store.set_paused(id, true).has_value());
        CHECK(f.get(id).paused);
    }
    SECTION("a resume") {
        REQUIRE(f.store->set_paused(id, true).has_value());
        {
            Holder holder{f};
            holder.lock_row(id);
            CHECK(under_9_s([&] { return error_of(own.store.set_paused(id, false)); }) ==
                  Err::StoreUnavailable);
        }
        CHECK(f.get(id).paused);
        REQUIRE(own.store.set_paused(id, false).has_value());
    }
    SECTION("a delete") {
        {
            Holder holder{f};
            holder.lock_row(id);
            CHECK(under_9_s([&] { return error_of(own.store.remove(id)); }) ==
                  Err::StoreUnavailable);
        }
        CHECK(f.value("SELECT count(*) FROM outbound_connection_store.connection") == "1");
        REQUIRE(own.store.remove(id).has_value());
    }
    SECTION("any other failure of these statements is still a database error") {
        f.sql("DROP TABLE outbound_connection_store.connection_tls;"
              "DROP TABLE outbound_connection_store.connection_oauth;"
              "DROP TABLE outbound_connection_store.connection_definition;"
              "DROP TABLE outbound_connection_store.connection");
        CHECK(error_of(own.store.set_paused(id, true)) == Err::DbError);
        CHECK(error_of(own.store.remove(id)) == Err::DbError);
        CHECK(error_of(own.store.create(spec_for(AuthScheme::None, "two"), std::nullopt)) ==
              Err::DbError);
    }
}

// ── TLS trust settings ─────────────────────────────────────────────────────

namespace {

// Throwaway test authorities and a leaf certificate that is no authority. They hold no secret.
constexpr const char* kPemA = R"pem(-----BEGIN CERTIFICATE-----
MIIBmTCCAT+gAwIBAgIUQeH4v/T83a1V4X7lkf7DI4uOEAIwCgYIKoZIzj0EAwIw
GTEXMBUGA1UEAwwOeXV6dSB0ZXN0IGNhIGEwIBcNMjYxMjMwMTYzMzA4WhgPMjEy
NjEyMDYxNjMzMDhaMBkxFzAVBgNVBAMMDnl1enUgdGVzdCBjYSBhMFkwEwYHKoZI
zj0CAQYIKoZIzj0DAQcDQgAEJaxKVIvsg5Gn4b9ubTKCiqzwDGG232JwvQesef6Y
Rh4mhV6XWgHEERRQQHgDASBk51i4cUM1VpHXO/ZB8yvf9KNjMGEwHQYDVR0OBBYE
FIyN9P1jeZflY4nsFXPujlIYG9lmMB8GA1UdIwQYMBaAFIyN9P1jeZflY4nsFXPu
jlIYG9lmMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49
BAMCA0gAMEUCIQCunglsyYx0J+QVNjWnDCJbdFqk00XR//Lp7G5Jy3nO/QIgH+J3
OtbU8kLckZy6mgLUavzoSkFZVMq2TpBZsdUsDHY=
-----END CERTIFICATE-----
)pem";
constexpr const char* kPemB = R"pem(-----BEGIN CERTIFICATE-----
MIIBmTCCAT+gAwIBAgIUfrb/V9IJ3OtyWAVUFHp928ew8mEwCgYIKoZIzj0EAwIw
GTEXMBUGA1UEAwwOeXV6dSB0ZXN0IGNhIGIwIBcNMjYxMjMwMTYzMzA4WhgPMjEy
NjEyMDYxNjMzMDhaMBkxFzAVBgNVBAMMDnl1enUgdGVzdCBjYSBiMFkwEwYHKoZI
zj0CAQYIKoZIzj0DAQcDQgAEyFu871j0d9berilvWYyLCDhH0AALTmaD55iyiBWm
4nfhgqxPltUBKSBQanPJPZsxORFrhGvzyEje8JK/CbwIlqNjMGEwHQYDVR0OBBYE
FNYugBcWuNy5IbFssrrOe/T7OZ16MB8GA1UdIwQYMBaAFNYugBcWuNy5IbFssrrO
e/T7OZ16MA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49
BAMCA0gAMEUCIQDtzg/t9yRWvjezLi2ZYf+iSXCRX6W3JkgDbX1Zc6ZUdwIgQXk9
e/1IIzpQLw3eCrm342/xChac5IL59PiqvWanD0Y=
-----END CERTIFICATE-----
)pem";
constexpr const char* kPemLeaf = R"pem(-----BEGIN CERTIFICATE-----
MIIBizCCATCgAwIBAgIUE16I1KMNOlZs7a9ubr3jzdBGcxkwCgYIKoZIzj0EAwIw
GzEZMBcGA1UEAwwQbGVhZi5leGFtcGxlLmNvbTAgFw0yNjEyMzAxNjMzMDhaGA8y
MTI2MTIwNjE2MzMwOFowGzEZMBcGA1UEAwwQbGVhZi5leGFtcGxlLmNvbTBZMBMG
ByqGSM49AgEGCCqGSM49AwEHA0IABFGUXhuUtS3KYsn8Hct6mc2T6EUCMOltUuWG
LF0kyo+Z4Tuv2Pn1Ns3b50LRYnEieFTaI0TUbhdB3QDzLT+m0YyjUDBOMB0GA1Ud
DgQWBBRzl/HO7HKcmzPhRTDqNfmvPaOq+TAfBgNVHSMEGDAWgBRzl/HO7HKcmzPh
RTDqNfmvPaOq+TAMBgNVHRMBAf8EAjAAMAoGCCqGSM49BAMCA0kAMEYCIQC9Jr7g
ZhtPREiJaFeJWN0f8jZyC1gKz0E3bsT08P2e3AIhALU8c1qr5cH6p57O6LRuvC/1
baC+7wbqc0volgEPcmoC
-----END CERTIFICATE-----
)pem";
// A second leaf, with the client-authentication extended key usage. The key was thrown away.
constexpr const char* kPemClient = R"pem(-----BEGIN CERTIFICATE-----
MIIBtDCCAVmgAwIBAgIUKTaFjR0NtaGtTPgR9zlNFr430ZUwCgYIKoZIzj0EAwIw
HTEbMBkGA1UEAwwSY2xpZW50LmV4YW1wbGUuY29tMCAXDTI2MTIzMDIwNDYwM1oY
DzIxMjYxMjA2MjA0NjAzWjAdMRswGQYDVQQDDBJjbGllbnQuZXhhbXBsZS5jb20w
WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASUvPQr2JUwYKpJGvZX/8nRhUFXw76t
E/ihUIwD4Y0M3Onm56ZMJe0s4HEnqrkPEUNIqlZ4MUoYlGJEtfu1MtxVo3UwczAd
BgNVHQ4EFgQUDlyVRQOiGo+Fl0J5T5YbyLyKnTUwHwYDVR0jBBgwFoAUDlyVRQOi
Go+Fl0J5T5YbyLyKnTUwDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCB4AwEwYD
VR0lBAwwCgYIKwYBBQUHAwIwCgYIKoZIzj0EAwIDSQAwRgIhANZO4cQcPwWrbC0O
VTIDlHsOz2ptmgl1M2R1D4dj+U3SAiEA6jCvF1qomEDgrdCztqs0yPwgbRtiG2ii
yIvj7S/OBKs=
-----END CERTIFICATE-----
)pem";
// SHA-256 of the key of each certificate above, in the order of the bytes of the text.
constexpr const char* kPinA = "CT2N01CwGjf3/t9+b4mzsGHG11/LUiw2gnzalH/mJn8=";
constexpr const char* kPinB = "IeLxxFsU5e8CeDtKR+W34Q4Zw3FkCyGTmECW7gCaS5A=";
constexpr const char* kPinC = "O+8lnUxsVZ+FCTIGi+tIN7FYxWSU9GhMkAh9DSVBpiY=";

constexpr const char* kTlsTable = "outbound_connection_store.connection_tls";

/// The canonical bundle of `pem`: the text the store holds.
std::string canonical_ca(std::string_view pem) {
    const auto bundle = canonical_ca_bundle(pem);
    REQUIRE(bundle.has_value());
    return *bundle;
}

TlsSettings tls_of(std::string ca, std::vector<std::string> pins, TlsFloor floor) {
    return TlsSettings{std::move(ca), std::move(pins), floor};
}

TlsSettings tls_full() {
    return tls_of(canonical_ca(std::string{kPemA} + kPemB), {kPinA, kPinB}, TlsFloor::Tls13);
}
TlsSettings tls_ca_only() {
    return tls_of(canonical_ca(kPemA), {}, TlsFloor::Tls12);
}
TlsSettings tls_pins_only() {
    return tls_of("", {kPinA, kPinB}, TlsFloor::Tls12);
}
TlsSettings tls_floor_only() {
    return tls_of("", {}, TlsFloor::Tls13);
}

/// The canonical client chain of `pem`: the text the store holds.
std::string canonical_client(std::string_view pem) {
    const auto chain = canonical_client_chain(pem);
    REQUIRE(chain.has_value());
    return *chain;
}

/// A client certificate and the name of its key, with the version floor and nothing else.
TlsSettings tls_client(std::string_view pem = kPemLeaf, std::string key = "vendor-key") {
    TlsSettings tls;
    tls.client_cert_pem = canonical_client(pem);
    tls.client_key = std::move(key);
    return tls;
}
/// tls_full() with a client certificate.
TlsSettings tls_full_client(std::string_view pem = kPemLeaf, std::string key = "vendor-key") {
    auto tls = tls_full();
    tls.client_cert_pem = canonical_client(pem);
    tls.client_key = std::move(key);
    return tls;
}

ConnectionSpec spec_with(ConnectionSpec spec, std::optional<TlsSettings> tls) {
    spec.tls = std::move(tls);
    return spec;
}

std::string tls_where(std::int64_t id) {
    return " WHERE connection_id = " + std::to_string(id);
}

/// `text` as an SQL string literal (the texts here hold no quote).
std::string lit(std::string_view text) {
    return "'" + std::string{text} + "'";
}

std::string pins_text(const std::vector<std::string>& pins) {
    std::string out;
    for (const auto& pin : pins)
        out += std::string{out.empty() ? "" : ","} + pin;
    return out;
}

/// Write the row of `tls` for connection `id` with a statement of its own.
void put_tls(const Fixture& f, std::int64_t id, const TlsSettings& tls) {
    f.sql("INSERT INTO " + std::string{kTlsTable} +
          " (connection_id, ca_pem, spki_pins, min_version, client_cert_pem, client_key) VALUES (" +
          std::to_string(id) + ", " + lit(tls.ca_pem) + ", " + lit(pins_text(tls.spki_pins)) +
          ", " + lit(name(tls.min_version)) + ", " + lit(tls.client_cert_pem) + ", " +
          lit(tls.client_key) + ")");
}

/// Make the row of `id` read as `tls`.
void set_tls(const Fixture& f, std::int64_t id, const TlsSettings& tls) {
    f.sql("UPDATE " + std::string{kTlsTable} + " SET ca_pem = " + lit(tls.ca_pem) +
          ", spki_pins = " + lit(pins_text(tls.spki_pins)) +
          ", min_version = " + lit(name(tls.min_version)) +
          ", client_cert_pem = " + lit(tls.client_cert_pem) + ", client_key = " +
          lit(tls.client_key) + tls_where(id));
}

std::string digest_of(const TlsSettings& tls) {
    const auto digest = tls_trust_digest(tls);
    REQUIRE(digest.has_value());
    return *digest;
}

bool is_oauth(AuthScheme auth) {
    return auth == AuthScheme::OAuth2ClientCredentials;
}

/// The user of a credential that a connection of this scheme takes.
const char* user_of(AuthScheme auth) {
    return is_oauth(auth) ? "client-1" : "";
}

/// The fields of the sealed plaintext of `column`: the layout of the scheme, with the trust digest
/// (versions 3 and 4) or without it (versions 1 and 2).
std::vector<std::string> sealed_fields(Fixture& f, std::int64_t id, AuthScheme auth, bool trust,
                                       const char* column = "credential") {
    const std::uint8_t version = is_oauth(auth) ? (trust ? 4 : 2) : (trust ? 3 : 1);
    const std::size_t count = (is_oauth(auth) ? 10 : 7) + (trust ? 1 : 0);
    return f.sealed(id, version, count, column);
}

std::string sealed_secret(Fixture& f, std::int64_t id, AuthScheme auth, bool trust,
                          const char* column = "credential") {
    return sealed_fields(f, id, auth, trust, column).back();
}

/// A connection of `auth` with `tls`, created with credential secret `secret`.
std::int64_t create_with(Fixture& f, AuthScheme auth, std::optional<TlsSettings> tls,
                         std::string slug = "tls_one", std::string_view secret = "first-secret") {
    return f.create(spec_with(spec_for(auth, std::move(slug)), std::move(tls)), user_of(auth),
                    secret);
}

} // namespace

TEST_CASE("connection store[pg]: the TLS settings table has its columns, its CHECKs and its "
          "cascade",
          "[pg][outbound_connection]") {
    Fixture f;
    CHECK(f.value("SELECT column_name || ':' || data_type || ':' || is_nullable FROM "
                  "information_schema.columns WHERE table_schema = 'outbound_connection_store' "
                  "AND table_name = 'connection_tls' ORDER BY ordinal_position") ==
          "connection_id:bigint:NO\nca_pem:text:NO\nspki_pins:text:NO\nmin_version:text:NO\n"
          "client_cert_pem:text:NO\nclient_key:text:NO");
    const auto id = f.create(spec_for(AuthScheme::None, "tls_checks"));
    const auto other = f.create(spec_for(AuthScheme::None, "tls_other"));
    const std::string insert = "INSERT INTO " + std::string{kTlsTable} + " (connection_id" +
                               "%s) VALUES (" + std::to_string(id) + "%s)";
    const auto with = [&](const std::string& columns, const std::string& values) {
        std::string text = insert;
        text.replace(text.find("%s"), 2, columns);
        text.replace(text.find("%s"), 2, values);
        return text;
    };
    // The floor has no default and is one of two names.
    CHECK(sql_refused(f.dsn(), with("", "")));
    for (const char* bad : {"1.1", "1.0", "1", "2", "1.4", "", "TLS1.3", " 1.3"}) {
        INFO(bad);
        CHECK(sql_refused(f.dsn(), with(", min_version", ", " + lit(bad))));
    }
    CHECK(sql_refused(f.dsn(), with(", min_version", ", NULL")));
    // A row of defaults is no row: at least one member differs.
    CHECK(sql_refused(f.dsn(), with(", min_version", ", '1.2'")));
    CHECK(sql_refused(f.dsn(), with(", ca_pem, spki_pins, min_version", ", '', '', '1.2'")));
    CHECK(sql_refused(f.dsn(), with(", ca_pem, min_version", ", NULL, '1.3'")));
    CHECK(sql_refused(f.dsn(), with(", spki_pins, min_version", ", NULL, '1.3'")));
    CHECK(f.value("SELECT count(*) FROM " + std::string{kTlsTable}) == "0");
    // A client certificate and its key name come together or not at all.
    CHECK(sql_refused(f.dsn(), with(", client_cert_pem, min_version", ", 'x', '1.3'")));
    CHECK(sql_refused(f.dsn(), with(", client_key, min_version", ", 'k', '1.3'")));
    // The floor is given in each, so the pair is the only thing the row can be refused for.
    CHECK(sql_refused(f.dsn(), with(", client_cert_pem, client_key, min_version",
                                    ", 'x', '', '1.3'")));
    CHECK(sql_refused(f.dsn(), with(", client_cert_pem, client_key, min_version",
                                    ", '', 'k', '1.3'")));
    CHECK(sql_refused(f.dsn(), with(", client_cert_pem, client_key, min_version",
                                    ", NULL, NULL, '1.3'")));
    CHECK(f.value("SELECT count(*) FROM " + std::string{kTlsTable}) == "0");
    // The pair alone is settings, at the default floor.
    CHECK_FALSE(sql_refused(f.dsn(), with(", client_cert_pem, client_key, min_version",
                                          ", 'x', 'k', '1.2'")));
    f.sql("DELETE FROM " + std::string{kTlsTable});
    // Each member alone is enough, and the text members default to empty.
    CHECK_FALSE(sql_refused(f.dsn(), with(", min_version", ", '1.3'")));
    CHECK(f.value("SELECT ca_pem || '|' || spki_pins || '|' || min_version || '|' || "
                  "client_cert_pem || '|' || client_key FROM " +
                  std::string{kTlsTable}) == "||1.3||");
    // One row for a connection, and it must be a connection.
    CHECK(sql_refused(f.dsn(), with(", min_version", ", '1.3'")));
    CHECK(sql_refused(f.dsn(), "INSERT INTO " + std::string{kTlsTable} +
                                   " (connection_id, min_version) VALUES (99999, '1.3')"));
    f.sql("DELETE FROM " + std::string{kTlsTable});
    CHECK_FALSE(sql_refused(f.dsn(), with(", ca_pem, min_version", ", 'x', '1.2'")));
    f.sql("DELETE FROM " + std::string{kTlsTable});
    CHECK_FALSE(sql_refused(f.dsn(), with(", spki_pins, min_version", ", 'x', '1.2'")));
    // Updating a row to the defaults is refused too.
    CHECK(sql_refused(f.dsn(),
                      "UPDATE " + std::string{kTlsTable} + " SET spki_pins = ''" + tls_where(id)));
    // Removing the connection removes its row, and no other.
    put_tls(f, other, tls_floor_only());
    REQUIRE(f.store->remove(id).has_value());
    CHECK(f.value("SELECT connection_id FROM " + std::string{kTlsTable}) == std::to_string(other));
}

TEST_CASE("connection store[pg]: TLS settings round trip with each scheme, and a connection "
          "has a row exactly when it has settings",
          "[pg][outbound_connection]") {
    Fixture f;
    const auto auth =
        GENERATE(AuthScheme::None, AuthScheme::BearerStatic, AuthScheme::OAuth2ClientCredentials);
    INFO(name(auth));
    const std::vector<std::pair<const char*, std::optional<TlsSettings>>> cases{
        {"none", std::nullopt},
        {"a floor only", tls_floor_only()},
        {"a CA bundle only", tls_ca_only()},
        {"pins only", tls_pins_only()},
        {"all three", tls_full()},
        {"a client certificate only", tls_client()},
        {"every member", tls_full_client()},
    };
    int n = 0;
    for (const auto& [what, tls] : cases) {
        INFO(what);
        const auto spec = spec_with(spec_for(auth, "rt_" + std::to_string(n++)), tls);
        const auto id = f.create(spec, user_of(auth));
        CHECK(f.get(id).spec == spec);
        CHECK(f.get(id).spec.tls == tls);
        CHECK(f.value("SELECT count(*) FROM " + std::string{kTlsTable} + tls_where(id)) ==
              (tls ? "1" : "0"));
        if (tls) {
            CHECK(f.value("SELECT ca_pem FROM " + std::string{kTlsTable} + tls_where(id)) ==
                  tls->ca_pem);
            CHECK(f.value("SELECT spki_pins FROM " + std::string{kTlsTable} + tls_where(id)) ==
                  pins_text(tls->spki_pins));
            CHECK(f.value("SELECT min_version FROM " + std::string{kTlsTable} + tls_where(id)) ==
                  name(tls->min_version));
            CHECK(f.value("SELECT client_cert_pem FROM " + std::string{kTlsTable} +
                          tls_where(id)) == tls->client_cert_pem);
            CHECK(f.value("SELECT client_key FROM " + std::string{kTlsTable} + tls_where(id)) ==
                  tls->client_key);
        }
        CHECK(f.store->open_credential(f.get(id)).has_value() == (auth != AuthScheme::None));
    }
    const auto listed = f.store->list();
    REQUIRE(listed.has_value());
    REQUIRE(listed->size() == cases.size());
    for (std::size_t i = 0; i < cases.size(); ++i) {
        INFO(cases[i].first);
        CHECK((*listed)[i].spec.tls == cases[i].second);
    }
}

TEST_CASE("connection store[pg]: a replace sets, changes and removes the TLS settings together "
          "with the connection",
          "[pg][outbound_connection]") {
    Fixture f;
    const auto spec = spec_for(AuthScheme::None, "tls_replace");
    const auto id = f.create(spec);
    CHECK_FALSE(f.get(id).spec.tls.has_value());
    for (const auto& tls : {tls_full(), tls_floor_only(), tls_ca_only(), tls_pins_only(),
                            tls_client(), tls_full_client()}) {
        REQUIRE(f.update(id, spec_with(spec, tls), std::nullopt).has_value());
        CHECK(f.get(id).spec.tls == tls);
        CHECK(f.value("SELECT count(*) FROM " + std::string{kTlsTable}) == "1");
    }
    REQUIRE(f.update(id, spec, std::nullopt).has_value());
    CHECK_FALSE(f.get(id).spec.tls.has_value());
    CHECK(f.value("SELECT count(*) FROM " + std::string{kTlsTable}) == "0");

    // The settings go with the connection that has them, and other connections keep theirs.
    const auto other = f.create(spec_with(spec_for(AuthScheme::None, "tls_kept"), tls_full()));
    REQUIRE(f.update(id, spec_with(spec, tls_ca_only()), std::nullopt).has_value());
    REQUIRE(f.update(id, spec, std::nullopt).has_value());
    CHECK(f.get(other).spec.tls == tls_full());
    REQUIRE(f.store->remove(other).has_value());
    CHECK(f.value("SELECT count(*) FROM " + std::string{kTlsTable}) == "0");
}

TEST_CASE("connection store[pg]: a read returns the settings of every connection, whatever the "
          "length of its allowed list",
          "[pg][outbound_connection]") {
    Fixture f;
    // The join repeats a connection once for each allowed definition; the texts of the settings
    // come back on the first row only, so every shape of list must still read back whole.
    auto big = spec_with(spec_for(AuthScheme::BearerStatic, "tls_big"), tls_full_client());
    big.allowed = yuzu::test::bulk_refs(256);
    auto few = spec_with(spec_for(AuthScheme::BearerStatic, "tls_few"), tls_client(kPemClient));
    auto none_allowed = spec_with(spec_for(AuthScheme::None, "tls_empty_list"), tls_ca_only());
    none_allowed.allowed.clear();
    auto plain = spec_for(AuthScheme::BearerStatic, "tls_plain");
    auto one = spec_with(spec_for(AuthScheme::None, "tls_one_def"), tls_floor_only());
    one.allowed = {{"example_api", "ping"}};
    const auto big_id = f.create(big);
    const auto few_id = f.create(few);
    const auto empty_id = f.create(none_allowed);
    const auto plain_id = f.create(plain);
    const auto one_id = f.create(one);
    std::sort(big.allowed.begin(), big.allowed.end());
    CHECK(f.get(big_id).spec == big);
    CHECK(f.get(few_id).spec.tls == tls_client(kPemClient));
    CHECK(f.get(empty_id).spec.tls == tls_ca_only());
    CHECK(f.get(empty_id).spec.allowed.empty());
    CHECK(f.get(plain_id).spec.tls == std::nullopt);
    CHECK(f.get(one_id).spec.tls == tls_floor_only());
    const auto listed = f.store->list();
    REQUIRE(listed.has_value());
    REQUIRE(listed->size() == 5);
    CHECK((*listed)[0].spec.tls == tls_full_client());
    CHECK((*listed)[0].spec.allowed.size() == 256);
    CHECK((*listed)[1].spec.tls == tls_client(kPemClient));
    CHECK((*listed)[2].spec.tls == tls_ca_only());
    CHECK((*listed)[3].spec.tls == std::nullopt);
    CHECK((*listed)[4].spec.tls == tls_floor_only());
    CHECK(f.store->open_credential(f.get(big_id)).has_value());
}

TEST_CASE("connection store[pg]: a refused TLS write stores nothing", "[pg][outbound_connection]") {
    Fixture f;
    const auto spec = spec_for(AuthScheme::BearerStatic, "tls_refused");
    const auto cred = CredentialInput{as_bytes(""), as_bytes("first-secret")};
    const auto bad = [&](const char* what, TlsSettings tls) {
        INFO(what);
        CHECK(error_of(f.store->create(spec_with(spec, tls), cred)) == Err::BadTls);
    };
    bad("settings at their defaults", TlsSettings{});
    bad("a CA bundle that is no PEM", tls_of("not a certificate", {}, TlsFloor::Tls12));
    bad("a CA bundle with a certificate that is no authority",
        tls_of(kPemLeaf, {}, TlsFloor::Tls12));
    bad("a bundle that is not canonical", tls_of(canonical_ca(kPemA) + "\n", {}, TlsFloor::Tls12));
    bad("pins out of order", tls_of("", {kPinB, kPinA}, TlsFloor::Tls12));
    bad("a pin twice", tls_of("", {kPinA, kPinA}, TlsFloor::Tls12));
    bad("a malformed pin", tls_of("", {"short"}, TlsFloor::Tls12));
    CHECK(f.value("SELECT count(*) FROM outbound_connection_store.connection") == "0");
    CHECK(f.value("SELECT count(*) FROM " + std::string{kTlsTable}) == "0");

    // The same refusals on a replace leave the row, its settings and its credential as they were.
    const auto id = f.create(spec_with(spec, tls_full()), "", "first-secret");
    const auto sealed_before = credential_hex(f, id);
    CHECK(error_of(f.update(id, spec_with(spec, TlsSettings{}), cred)) == Err::BadTls);
    CHECK(error_of(f.update(id, spec_with(spec, tls_of("", {kPinB, kPinA}, TlsFloor::Tls12)),
                            std::nullopt)) == Err::BadTls);
    CHECK(f.get(id).spec.tls == tls_full());
    CHECK(f.get(id).revision == 1);
    CHECK(credential_hex(f, id) == sealed_before);
}

TEST_CASE("connection store[pg]: a connection and its TLS row are written together or not at all",
          "[pg][outbound_connection]") {
    Fixture f;
    const auto keep = f.create(spec_with(spec_for(AuthScheme::None, "tls_kept"), tls_ca_only()));
    f.sql("CREATE FUNCTION public.refuse_tls_insert() RETURNS trigger LANGUAGE plpgsql AS "
          "$$ BEGIN RAISE EXCEPTION 'refused by the test'; END $$;"
          "CREATE TRIGGER refuse_tls_insert BEFORE INSERT ON " +
          std::string{kTlsTable} + " FOR EACH ROW EXECUTE FUNCTION public.refuse_tls_insert()");
    const auto spec = spec_for(AuthScheme::None, "tls_new");
    CHECK(error_of(f.store->create(spec_with(spec, tls_full()), std::nullopt)) == Err::DbError);
    CHECK(f.value("SELECT count(*) FROM outbound_connection_store.connection") == "1");
    // A replace that fails after the connection row changed leaves the connection as it was.
    auto next = spec_with(spec_for(AuthScheme::None, "tls_kept"), tls_full());
    next.host = "other.example.com";
    CHECK(error_of(f.update(keep, next, std::nullopt)) == Err::DbError);
    CHECK(f.get(keep).spec.tls == tls_ca_only());
    CHECK(f.get(keep).spec.host == "records.example.com");
    CHECK(f.get(keep).revision == 1);
}

TEST_CASE("connection store[pg]: a TLS row the store did not write is a database error, never a "
          "connection without settings",
          "[pg][outbound_connection][security]") {
    Fixture f;
    const auto id = create_with(f, AuthScheme::BearerStatic, tls_full());
    const auto fine = f.create(spec_for(AuthScheme::BearerStatic, "tls_fine"), "", "tok");
    const auto snapshot = f.get(id);
    const std::string update = "UPDATE " + std::string{kTlsTable} + " SET ";
    const std::string where = tls_where(id);
    const auto drop_checks = [&] {
        f.sql(
            "DO $$ DECLARE c text; BEGIN FOR c IN SELECT conname FROM pg_constraint WHERE "
            "conrelid = 'outbound_connection_store.connection_tls'::regclass AND contype = 'c' "
            "LOOP EXECUTE 'ALTER TABLE outbound_connection_store.connection_tls DROP CONSTRAINT ' "
            "|| quote_ident(c); END LOOP; END $$");
    };
    SECTION("a CA text that is no certificate") {
        f.sql(update + "ca_pem = 'not a certificate'" + where);
    }
    SECTION("a certificate that is no authority") {
        f.sql(update + "ca_pem = " + lit(kPemLeaf) + where);
    }
    SECTION("a bundle with Windows line ends") {
        f.sql(update + "ca_pem = replace(ca_pem, E'\\n', E'\\r\\n')" + where);
    }
    SECTION("a bundle with a blank line between the certificates") {
        f.sql(update +
              "ca_pem = replace(ca_pem, E'-----END CERTIFICATE-----\\n', "
              "E'-----END CERTIFICATE-----\\n\\n')" +
              where);
    }
    SECTION("a bundle with text after it") {
        f.sql(update + "ca_pem = ca_pem || 'x'" + where);
    }
    SECTION("pins out of canonical order") {
        f.sql(update + "spki_pins = " + lit(std::string{kPinB} + "," + kPinA) + where);
    }
    SECTION("a pin twice") {
        f.sql(update + "spki_pins = " + lit(std::string{kPinA} + "," + kPinA) + where);
    }
    SECTION("an empty pin between two") {
        f.sql(update + "spki_pins = " + lit(std::string{kPinA} + ",," + kPinB) + where);
    }
    SECTION("a comma after the last pin") {
        f.sql(update + "spki_pins = " + lit(std::string{kPinA} + "," + kPinB + ",") + where);
    }
    SECTION("a pin that is not Base64 of 32 bytes") {
        f.sql(update + "spki_pins = 'short'" + where);
    }
    SECTION("a pin without its padding") {
        f.sql(update + "spki_pins = " + lit(std::string{kPinA}.substr(0, 43)) + where);
    }
    SECTION("more pins than the limit") {
        std::string nine;
        for (const char c : std::string{"ABCDEFGHI"})
            nine += std::string{nine.empty() ? "" : ","} + std::string(1, c) +
                    std::string(42, 'A') + "=";
        f.sql(update + "spki_pins = " + lit(nine) + where);
    }
    SECTION("a client certificate that is no certificate") {
        f.sql(update + "client_cert_pem = 'not a certificate', client_key = 'vendor-key'" + where);
    }
    SECTION("a client chain with text after it") {
        f.sql(update + "client_cert_pem = " + lit(canonical_client(kPemLeaf) + "x") +
              ", client_key = 'vendor-key'" + where);
    }
    SECTION("a client chain with Windows line ends") {
        f.sql(update + "client_cert_pem = " + lit(canonical_client(kPemLeaf)) +
              ", client_key = 'vendor-key'" + where);
        f.sql(update + "client_cert_pem = replace(client_cert_pem, E'\\n', E'\\r\\n')" + where);
    }
    SECTION("a key name that is a path") {
        f.sql(update + "client_cert_pem = " + lit(canonical_client(kPemLeaf)) +
              ", client_key = '../vendor-key'" + where);
    }
    SECTION("a key name in capitals") {
        f.sql(update + "client_cert_pem = " + lit(canonical_client(kPemLeaf)) +
              ", client_key = 'Vendor-Key'" + where);
    }
    SECTION("half a pair, with the CHECKs gone") {
        drop_checks();
        f.sql(update + "client_cert_pem = " + lit(canonical_client(kPemLeaf)) + where);
    }
    SECTION("a key name and no certificate, with the CHECKs gone") {
        drop_checks();
        f.sql(update + "client_key = 'vendor-key'" + where);
    }
    SECTION("settings at their defaults, with the CHECKs gone") {
        drop_checks();
        f.sql(update + "ca_pem = '', spki_pins = '', min_version = '1.2'" + where);
    }
    SECTION("a floor that is no name, with the CHECKs gone") {
        drop_checks();
        f.sql(update + "min_version = '1.1'" + where);
    }
    SECTION("an empty floor, with the CHECKs gone") {
        drop_checks();
        f.sql(update + "min_version = ''" + where);
    }

    LogCapture logs;
    CHECK(error_of(f.store->get(id)) == Err::DbError);
    CHECK(error_of(f.store->list()) == Err::DbError);
    CHECK(error_of(f.store->open_credential(snapshot)) == Err::DbError);
    CHECK(f.degrades("query_error") >= 3.0);
    // A stage reads the connection first: it answers a database error and stages nothing.
    const std::string numbers_sql = "SELECT revision::text || ',' || next_revision::text || ',' || "
                                    "(next_staged_at IS NULL)::text FROM "
                                    "outbound_connection_store.connection WHERE id = " +
                                    std::to_string(id);
    const auto numbers = f.value(numbers_sql);
    CHECK(error_of(f.store->stage(id, snapshot.revision, snapshot.next_revision,
                                  cred_of("", "next-secret"))) == Err::DbError);
    CHECK(f.value(numbers_sql) == numbers);
    // Another connection is not affected: it reads, opens its credential and is replaced.
    CHECK(f.store->get(fine).has_value());
    CHECK(f.store->open_credential(f.get(fine)).has_value());
    CHECK(f.update(fine, spec_for(AuthScheme::BearerStatic, "tls_fine"), std::nullopt).has_value());
    // The text of the settings is not in a log line.
    const auto text = logs.text();
    CHECK_FALSE(text.empty());
    CHECK(text.find("BEGIN CERTIFICATE") == std::string::npos);
    CHECK(text.find(kPinA) == std::string::npos);
    CHECK(text.find(kPinB) == std::string::npos);
    CHECK(text.find(std::string{kPemA}.substr(30, 40)) == std::string::npos);
    CHECK(text.find(digest_of(tls_full())) == std::string::npos);
    // Settings that are canonical read again.
    set_tls(f, id, tls_full());
    CHECK(f.get(id).spec.tls == tls_full());
}

TEST_CASE("connection store[pg]: a stored client chain that the write policy refuses is read, listed "
          "and described",
          "[pg][outbound_connection][security]") {
    Fixture f;
    const auto good = create_with(f, AuthScheme::BearerStatic, tls_client(), "tls_good");
    const auto held = create_with(f, AuthScheme::BearerStatic, tls_full_client(), "tls_policy");

    // Chains in canonical form that break only the policy of a write: a certificate followed by
    // one that is no authority.
    const std::vector<std::string> chains{canonical_client(kPemLeaf) + canonical_client(kPemLeaf),
                                          canonical_client(kPemClient) + canonical_client(kPemClient)};
    for (const auto& chain : chains) {
        REQUIRE_FALSE(canonical_client_chain(chain).has_value());
        auto tls = tls_full_client();
        tls.client_cert_pem = chain;
        REQUIRE(validate_tls(tls).has_value());
        REQUIRE_FALSE(validate_stored_tls(tls).has_value());

        set_tls(f, held, tls);
        const auto read = f.get(held);
        CHECK(read.spec.tls == tls);
        const auto listed = f.store->list();
        REQUIRE(listed.has_value());
        REQUIRE(listed->size() == 2);
        CHECK((*listed)[0].spec.tls == tls_client());
        CHECK((*listed)[0].spec.slug == "tls_good");
        CHECK((*listed)[1].spec.tls == tls);
        const auto info = describe_client_certificate(read.spec.tls->client_cert_pem);
        REQUIRE(info.has_value());
        CHECK(info->sha256.size() == 64);
        CHECK(f.get(good).spec.tls == tls_client());
    }

    SECTION("a chain that is not canonical is still a database error") {
        auto tls = tls_full_client();
        tls.client_cert_pem = chains.front() + "x";
        set_tls(f, held, tls);
        CHECK(error_of(f.store->get(held)) == Err::DbError);
        CHECK(error_of(f.store->list()) == Err::DbError);
    }
}

TEST_CASE("connection store[pg]: a pause or a delete does not read the TLS row, so an unreadable "
          "one does not stop them",
          "[pg][outbound_connection][security]") {
    Fixture f;
    const auto broken = create_with(f, AuthScheme::BearerStatic, tls_full());
    const auto gone = create_with(f, AuthScheme::BearerStatic, tls_full(), "tls_gone");
    const std::string update =
        "UPDATE " + std::string{kTlsTable} + " SET ca_pem = 'not a certificate'";
    f.sql(update + tls_where(broken));
    f.sql(update + tls_where(gone));
    REQUIRE(error_of(f.store->get(broken)) == Err::DbError);

    // Both statements name the row by id and read none of its settings.
    const auto paused_sql = "SELECT paused::text FROM outbound_connection_store.connection "
                            "WHERE id = " +
                            std::to_string(broken);
    CHECK(f.value(paused_sql) == "false");
    CHECK(f.store->set_paused(broken, true).has_value());
    CHECK(f.value(paused_sql) == "true");
    CHECK(f.store->remove(gone).has_value());
    CHECK(f.value("SELECT count(*) FROM " + std::string{kTlsTable} + tls_where(gone)) == "0");
    // The connection that was paused keeps its unreadable row: nothing repaired it.
    CHECK(error_of(f.store->get(broken)) == Err::DbError);
}

TEST_CASE("connection store[pg]: the sealed plaintext binds the digest of a CA bundle and pins, "
          "and nothing else of the settings",
          "[pg][outbound_connection][security]") {
    Fixture f;
    const auto auth = GENERATE(AuthScheme::BearerStatic, AuthScheme::OAuth2ClientCredentials);
    INFO(name(auth));
    // Settings that narrow trust seal the version with the digest: the digest is the one bound
    // field added, in front of the user and the secret.
    const auto full = create_with(f, auth, tls_full(), "tls_full", "full-secret");
    const auto fields = sealed_fields(f, full, auth, true);
    const std::size_t digest_at = is_oauth(auth) ? 8 : 5;
    CHECK(fields[digest_at] == digest_of(tls_full()));
    CHECK(fields[digest_at].size() == 64);
    CHECK(fields.back() == "full-secret");
    CHECK(fields[0] == "records.example.com");
    CHECK(fields[1] == "443");
    CHECK(fields[2] == "/a/b");
    CHECK(fields[3] == name(auth));
    // Neither the certificates, nor the pins, nor the floor are in it.
    for (const auto& field : fields) {
        CHECK(field.find("CERTIFICATE") == std::string::npos);
        CHECK(field.find(kPinA) == std::string::npos);
        CHECK(field.find("1.3") == std::string::npos);
    }
    // The digest follows the CA bundle and the pins.
    const auto ca = create_with(f, auth, tls_ca_only(), "tls_ca", "ca-secret");
    const auto pins = create_with(f, auth, tls_pins_only(), "tls_pins", "pin-secret");
    const auto ca_digest = sealed_fields(f, ca, auth, true)[digest_at];
    const auto pins_digest = sealed_fields(f, pins, auth, true)[digest_at];
    CHECK(ca_digest == digest_of(tls_ca_only()));
    CHECK(pins_digest == digest_of(tls_pins_only()));
    CHECK(ca_digest != pins_digest);
    CHECK(ca_digest != fields[digest_at]);

    // No settings, and settings that narrow nothing, keep the layout without a digest.
    const auto none = create_with(f, auth, std::nullopt, "tls_none", "none-secret");
    const auto floor = create_with(f, auth, tls_floor_only(), "tls_floor", "floor-secret");
    CHECK(sealed_secret(f, none, auth, false) == "none-secret");
    CHECK(sealed_secret(f, floor, auth, false) == "floor-secret");
    CHECK(sealed_fields(f, floor, auth, false).size() == (is_oauth(auth) ? 10U : 7U));

    for (const auto id : {full, ca, pins, none, floor})
        CHECK(f.store->open_credential(f.get(id)).has_value());
}

TEST_CASE("connection store[pg]: a credential does not follow edited trust settings",
          "[pg][outbound_connection][security]") {
    const auto auth = GENERATE(AuthScheme::BearerStatic, AuthScheme::OAuth2ClientCredentials);
    Fixture f;
    INFO(name(auth));
    const auto other_ca = canonical_ca(kPemB);
    SECTION("sealed without settings: a CA bundle added") {
        const auto id = create_with(f, auth, std::nullopt);
        REQUIRE(f.store->open_credential(f.get(id)).has_value());
        put_tls(f, id, tls_ca_only());
        CHECK(f.open_error(id) == Err::CredentialMismatch);
    }
    SECTION("sealed without settings: pins added") {
        const auto id = create_with(f, auth, std::nullopt);
        put_tls(f, id, tls_pins_only());
        CHECK(f.open_error(id) == Err::CredentialMismatch);
    }
    SECTION("sealed without settings: a CA bundle and pins added") {
        const auto id = create_with(f, auth, std::nullopt);
        put_tls(f, id, tls_full());
        CHECK(f.open_error(id) == Err::CredentialMismatch);
    }
    SECTION("sealed with a floor only: a CA bundle added") {
        const auto id = create_with(f, auth, tls_floor_only());
        set_tls(f, id, tls_of(canonical_ca(kPemA), {}, TlsFloor::Tls13));
        CHECK(f.open_error(id) == Err::CredentialMismatch);
    }
    SECTION("sealed with a floor only: pins added") {
        const auto id = create_with(f, auth, tls_floor_only());
        set_tls(f, id, tls_of("", {kPinA}, TlsFloor::Tls13));
        CHECK(f.open_error(id) == Err::CredentialMismatch);
    }
    SECTION("sealed without settings: a floor added is not bound") {
        const auto id = create_with(f, auth, std::nullopt);
        put_tls(f, id, tls_floor_only());
        CHECK(f.open_error(id) == Err::kCount);
    }
    SECTION("sealed with a floor only: the row removed is not bound") {
        const auto id = create_with(f, auth, tls_floor_only());
        REQUIRE(f.store->open_credential(f.get(id)).has_value());
        f.sql("DELETE FROM " + std::string{kTlsTable} + tls_where(id));
        CHECK(f.open_error(id) == Err::kCount);
    }
    SECTION("sealed with settings: the row removed") {
        const auto id = create_with(f, auth, tls_full());
        REQUIRE(f.store->open_credential(f.get(id)).has_value());
        f.sql("DELETE FROM " + std::string{kTlsTable} + tls_where(id));
        CHECK(f.open_error(id) == Err::CredentialMismatch);
    }
    SECTION("sealed with settings: the CA bundle removed") {
        const auto id = create_with(f, auth, tls_full());
        set_tls(f, id, tls_of("", {kPinA, kPinB}, TlsFloor::Tls13));
        CHECK(f.open_error(id) == Err::CredentialMismatch);
    }
    SECTION("sealed with settings: the pins removed") {
        const auto id = create_with(f, auth, tls_full());
        set_tls(f, id, tls_of(canonical_ca(std::string{kPemA} + kPemB), {}, TlsFloor::Tls13));
        CHECK(f.open_error(id) == Err::CredentialMismatch);
    }
    SECTION("sealed with settings: both removed, the floor kept") {
        const auto id = create_with(f, auth, tls_full());
        set_tls(f, id, tls_floor_only());
        CHECK(f.open_error(id) == Err::CredentialMismatch);
    }
    SECTION("sealed with settings: a certificate removed from the bundle") {
        const auto id = create_with(f, auth, tls_full());
        set_tls(f, id, tls_of(canonical_ca(kPemA), {kPinA, kPinB}, TlsFloor::Tls13));
        CHECK(f.open_error(id) == Err::CredentialMismatch);
    }
    SECTION("sealed with settings: another bundle") {
        const auto id = create_with(f, auth, tls_full());
        set_tls(f, id, tls_of(other_ca, {kPinA, kPinB}, TlsFloor::Tls13));
        CHECK(f.open_error(id) == Err::CredentialMismatch);
    }
    SECTION("sealed with settings: the certificates in another order") {
        const auto id = create_with(f, auth, tls_full());
        set_tls(f, id,
                tls_of(canonical_ca(std::string{kPemB} + kPemA), {kPinA, kPinB}, TlsFloor::Tls13));
        CHECK(f.open_error(id) == Err::CredentialMismatch);
    }
    SECTION("sealed with settings: a pin removed") {
        const auto id = create_with(f, auth, tls_full());
        set_tls(f, id, tls_of(tls_full().ca_pem, {kPinA}, TlsFloor::Tls13));
        CHECK(f.open_error(id) == Err::CredentialMismatch);
    }
    SECTION("sealed with settings: a pin added") {
        const auto id = create_with(f, auth, tls_full());
        set_tls(f, id, tls_of(tls_full().ca_pem, {kPinA, kPinB, kPinC}, TlsFloor::Tls13));
        CHECK(f.open_error(id) == Err::CredentialMismatch);
    }
    SECTION("sealed with settings: a pin replaced") {
        const auto id = create_with(f, auth, tls_full());
        set_tls(f, id, tls_of(tls_full().ca_pem, {kPinA, kPinC}, TlsFloor::Tls13));
        CHECK(f.open_error(id) == Err::CredentialMismatch);
    }
    SECTION("sealed with settings: the floor edited is not bound") {
        const auto id = create_with(f, auth, tls_full());
        set_tls(f, id, tls_of(tls_full().ca_pem, {kPinA, kPinB}, TlsFloor::Tls12));
        CHECK(f.open_error(id) == Err::kCount);
        const auto opened = f.store->open_credential(f.get(id));
        REQUIRE(opened.has_value());
        CHECK(str(opened->secret()) == "first-secret");
    }
    SECTION("sealed with settings: the row written again with the same settings") {
        const auto id = create_with(f, auth, tls_full());
        f.sql("DELETE FROM " + std::string{kTlsTable} + tls_where(id));
        put_tls(f, id, tls_full());
        CHECK(f.open_error(id) == Err::kCount);
    }
}

TEST_CASE("connection store[pg]: a sealed plaintext of the wrong trust layout is a mismatch",
          "[pg][outbound_connection][security]") {
    const auto field = [](std::string_view s) {
        std::string out{'\0', '\0', '\0', static_cast<char>(s.size())};
        return out + std::string{s};
    };
    const auto digest = digest_of(tls_full());
    const auto other_digest = digest_of(tls_ca_only());
    const std::string destination = field("records.example.com") + field("443") + field("/a/b");
    const auto plain_body = [&](std::string_view trust, std::string_view scheme = "bearer_static") {
        return destination + field(scheme) + field("") +
               (trust.empty() ? std::string{} : field(trust)) + field("") + field("tok");
    };
    const auto oauth_body = [&](std::string_view trust) {
        return destination + field("oauth2_client_credentials") + field("") +
               field("login.example.com") + field("443") + field("/oauth/token") +
               (trust.empty() ? std::string{} : field(trust)) + field("client-1") + field("tok");
    };
    const auto seal = [](Fixture& f, std::int64_t id, const std::string& plain) {
        const auto blob =
            f.codec->encrypt(SecretCodec::SecretId{"outbound_connection_store", "connection",
                                                   "credential", SecretCodec::encode_bigint_pk(id)},
                             as_bytes(plain));
        REQUIRE(blob.has_value());
        f.sql("UPDATE outbound_connection_store.connection SET credential = decode('" +
              hex(std::string_view{reinterpret_cast<const char*>(blob->data()), blob->size()}) +
              "', 'hex') WHERE id = " + std::to_string(id));
    };
    SECTION("a row with a CA bundle and pins, plain scheme") {
        Fixture f;
        const auto id = create_with(f, AuthScheme::BearerStatic, tls_full());
        seal(f, id, '\x03' + plain_body(digest));
        REQUIRE(f.store->open_credential(f.get(id)).has_value());
        const std::vector<std::pair<const char*, std::string>> bad{
            {"the layout without a digest, version 1", '\x01' + plain_body("")},
            {"the layout with a digest under version 1", '\x01' + plain_body(digest)},
            {"the layout without a digest under version 3", '\x03' + plain_body("")},
            {"the layout of the oauth scheme, version 4", '\x04' + plain_body(digest)},
            {"another digest", '\x03' + plain_body(other_digest)},
            {"a digest of another case",
             [&] {
                 auto upper = digest;
                 upper[0] = 'A';
                 return '\x03' + plain_body(upper);
             }()},
            {"a trailing byte", '\x03' + plain_body(digest) + "x"},
            {"a truncated plaintext",
             '\x03' + plain_body(digest).substr(0, plain_body(digest).size() - 1)},
        };
        for (const auto& [what, plain] : bad) {
            INFO(what);
            seal(f, id, plain);
            CHECK(f.open_error(id) == Err::CredentialMismatch);
        }
    }
    SECTION("a row with no CA bundle and no pins, plain scheme") {
        Fixture f;
        const auto id = create_with(f, AuthScheme::BearerStatic, tls_floor_only());
        seal(f, id, '\x01' + plain_body(""));
        REQUIRE(f.store->open_credential(f.get(id)).has_value());
        seal(f, id, '\x03' + plain_body(digest));
        CHECK(f.open_error(id) == Err::CredentialMismatch);
        seal(f, id, '\x01' + plain_body(digest));
        CHECK(f.open_error(id) == Err::CredentialMismatch);
    }
    SECTION("an oauth2_client_credentials row with pins") {
        Fixture f;
        const auto id = create_with(f, AuthScheme::OAuth2ClientCredentials, tls_full());
        seal(f, id, '\x04' + oauth_body(digest));
        const auto opened = f.store->open_credential(f.get(id));
        REQUIRE(opened.has_value());
        CHECK(str(opened->user()) == "client-1");
        CHECK(str(opened->secret()) == "tok");
        const std::vector<std::pair<const char*, std::string>> bad{
            {"version 2 over the layout with a digest", '\x02' + oauth_body(digest)},
            {"version 3 over the long layout", '\x03' + oauth_body(digest)},
            {"version 4 without a digest", '\x04' + oauth_body("")},
            {"another digest", '\x04' + oauth_body(other_digest)},
            {"a trailing byte", '\x04' + oauth_body(digest) + "x"},
        };
        for (const auto& [what, plain] : bad) {
            INFO(what);
            seal(f, id, plain);
            CHECK(f.open_error(id) == Err::CredentialMismatch);
        }
    }
}

TEST_CASE("connection store[pg]: a change of the CA bundle or the pins needs the credential again, "
          "a change of the floor does not",
          "[pg][outbound_connection][security]") {
    const auto auth = GENERATE(AuthScheme::BearerStatic, AuthScheme::OAuth2ClientCredentials);
    Fixture f;
    INFO(name(auth));
    struct Move {
        const char* what;
        std::optional<TlsSettings> from;
        std::optional<TlsSettings> to;
        bool needs_credential;
    };
    const auto full = tls_full();
    const auto ca_only = tls_ca_only();
    const auto pins_only = tls_pins_only();
    const auto floor_only = tls_floor_only();
    const std::vector<Move> moves{
        {"none to a CA bundle", std::nullopt, ca_only, true},
        {"none to pins", std::nullopt, pins_only, true},
        {"none to a bundle, pins and a floor", std::nullopt, full, true},
        {"none to a floor", std::nullopt, floor_only, false},
        {"none to none", std::nullopt, std::nullopt, false},
        {"a floor to none", floor_only, std::nullopt, false},
        {"a floor to a CA bundle", floor_only, ca_only, true},
        {"a floor to pins", floor_only, pins_only, true},
        {"a CA bundle to none", ca_only, std::nullopt, true},
        {"pins to none", pins_only, std::nullopt, true},
        {"a bundle, pins and a floor to none", full, std::nullopt, true},
        {"a CA bundle to another", ca_only, tls_of(canonical_ca(kPemB), {}, TlsFloor::Tls12), true},
        {"a CA bundle to a bundle with one more certificate", ca_only,
         tls_of(full.ca_pem, {}, TlsFloor::Tls12), true},
        {"a CA bundle to the same one and a pin", ca_only,
         tls_of(ca_only.ca_pem, {kPinA}, TlsFloor::Tls12), true},
        {"a CA bundle to pins", ca_only, pins_only, true},
        {"pins to a pin more", pins_only, tls_of("", {kPinA, kPinB, kPinC}, TlsFloor::Tls12), true},
        {"pins to a pin less", pins_only, tls_of("", {kPinA}, TlsFloor::Tls12), true},
        {"pins to another pin", pins_only, tls_of("", {kPinA, kPinC}, TlsFloor::Tls12), true},
        {"pins to a CA bundle", pins_only, ca_only, true},
        {"a bundle, pins and a floor to a floor only", full, floor_only, true},
        {"a bundle, pins and a floor to the same", full, full, false},
        {"a bundle, pins and a floor to another floor", full,
         tls_of(full.ca_pem, full.spki_pins, TlsFloor::Tls12), false},
        {"a CA bundle to the same one with another floor", ca_only,
         tls_of(ca_only.ca_pem, {}, TlsFloor::Tls13), false},
        {"pins to the same ones with another floor", pins_only,
         tls_of("", pins_only.spki_pins, TlsFloor::Tls13), false},
        {"a CA bundle to the same one", ca_only, ca_only, false},
    };
    int n = 0;
    for (const auto& move : moves) {
        INFO(move.what);
        const auto id = create_with(f, auth, move.from, "mv_" + std::to_string(n++));
        const auto before = f.get(id);
        const auto blob_before = credential_hex(f, id);
        const auto answer = f.update(id, spec_with(before.spec, move.to), std::nullopt);
        if (move.needs_credential) {
            REQUIRE_FALSE(answer.has_value());
            CHECK(answer.error() == Err::CredentialRequired);
            const auto after = f.get(id);
            CHECK(after.spec == before.spec);
            CHECK(after.revision == before.revision);
        } else {
            REQUIRE(answer.has_value());
            CHECK(f.get(id).spec.tls == move.to);
            CHECK(f.get(id).revision == before.revision + 1);
            // The credential was kept: the same bytes, and they still open.
            CHECK(f.store->open_credential(f.get(id)).has_value());
        }
        // A refused replace changes no byte of the sealed value, and a kept one is not sealed
        // again.
        CHECK(credential_hex(f, id) == blob_before);
    }
    // The other fields of a replace are free when the trust is the same.
    const auto id = create_with(f, auth, tls_full(), "mv_other");
    auto next = f.get(id).spec;
    next.allowed = {{"example_api", "ping"}};
    REQUIRE(f.update(id, next, std::nullopt).has_value());
    CHECK(f.get(id).spec == next);
}

TEST_CASE("connection store[pg]: a replace that sends the credential seals the new trust settings "
          "and drops the staged credential",
          "[pg][outbound_connection][security]") {
    const auto auth = GENERATE(AuthScheme::BearerStatic, AuthScheme::OAuth2ClientCredentials);
    Fixture f;
    INFO(name(auth));
    const auto id = create_with(f, auth, tls_full());
    stage_now(f, id, "next-secret", user_of(auth));
    const auto before = f.get(id);
    REQUIRE(before.next_staged_at.has_value());
    const auto next_tls = tls_of(canonical_ca(kPemB), {kPinC}, TlsFloor::Tls13);
    const auto moved = spec_with(before.spec, next_tls);

    // Without the credential the replace is refused and the staged credential is untouched.
    CHECK(error_of(f.update(id, moved, std::nullopt)) == Err::CredentialRequired);
    CHECK(f.get(id).next_staged_at == before.next_staged_at);
    CHECK(f.get(id).next_revision == before.next_revision);
    CHECK(sealed_secret(f, id, auth, true, "next_credential") == "next-secret");

    // With it: sealed for the new settings, and the staged credential goes.
    const auto done = f.update(id, moved, cred_of(user_of(auth), "second-secret"));
    REQUIRE(done.has_value());
    CHECK(done->staged_dropped);
    const auto after = f.get(id);
    CHECK(after.spec.tls == next_tls);
    CHECK_FALSE(after.next_staged_at.has_value());
    CHECK(after.next_revision == before.next_revision + 1);
    CHECK(f.value("SELECT (next_credential IS NULL)::int FROM " + std::string{kConnection} +
                  where_id(id)) == "1");
    const std::size_t digest_at = is_oauth(auth) ? 8 : 5;
    CHECK(sealed_fields(f, id, auth, true)[digest_at] == digest_of(next_tls));
    CHECK(sealed_secret(f, id, auth, true) == "second-secret");
    CHECK(f.store->open_credential(after).has_value());

    // Settings removed, with the credential: the layout without a digest, and no row.
    const auto removed =
        f.update(id, spec_with(after.spec, std::nullopt), cred_of(user_of(auth), "third-secret"));
    REQUIRE(removed.has_value());
    CHECK(sealed_secret(f, id, auth, false) == "third-secret");
    CHECK(f.value("SELECT count(*) FROM " + std::string{kTlsTable}) == "0");
    CHECK(f.store->open_credential(f.get(id)).has_value());

    // Settings added, with the credential: the layout with a digest.
    const auto added = f.update(id, spec_with(f.get(id).spec, tls_ca_only()),
                                cred_of(user_of(auth), "fourth-secret"));
    REQUIRE(added.has_value());
    CHECK(sealed_fields(f, id, auth, true)[digest_at] == digest_of(tls_ca_only()));
    CHECK(sealed_secret(f, id, auth, true) == "fourth-secret");

    // A floor alone with the credential seals no digest.
    const auto floor = f.update(id, spec_with(f.get(id).spec, tls_floor_only()),
                                cred_of(user_of(auth), "fifth-secret"));
    REQUIRE(floor.has_value());
    CHECK(sealed_secret(f, id, auth, false) == "fifth-secret");
    CHECK(f.store->open_credential(f.get(id)).has_value());
}

TEST_CASE("connection store[pg]: a change of the floor keeps the credential and the staged one",
          "[pg][outbound_connection]") {
    const auto auth = GENERATE(AuthScheme::BearerStatic, AuthScheme::OAuth2ClientCredentials);
    Fixture f;
    INFO(name(auth));
    const auto id = create_with(f, auth, tls_full());
    stage_now(f, id, "next-secret", user_of(auth));
    const auto before = f.get(id);
    const auto blob_before = credential_hex(f, id);
    const auto next_blob_before = next_hex(f, id);
    REQUIRE(before.next_staged_at.has_value());

    const auto floor_down = tls_of(tls_full().ca_pem, tls_full().spki_pins, TlsFloor::Tls12);
    const auto done = f.update(id, spec_with(before.spec, floor_down), std::nullopt);
    REQUIRE(done.has_value());
    CHECK_FALSE(done->staged_dropped);
    const auto after = f.get(id);
    CHECK(after.spec.tls == floor_down);
    CHECK(after.revision == before.revision + 1);
    CHECK(after.next_staged_at == before.next_staged_at);
    CHECK(after.next_revision == before.next_revision);
    CHECK(credential_hex(f, id) == blob_before);
    CHECK(next_hex(f, id) == next_blob_before);
    CHECK(f.store->open_credential(after).has_value());
    // The staged credential is still the one that was staged, and promotes.
    CHECK(promote_as_read(f, id) == Err::kCount);
    CHECK(sealed_secret(f, id, auth, true) == "next-secret");
    CHECK(f.store->open_credential(f.get(id)).has_value());
}

TEST_CASE("connection store[pg]: a change of the client certificate or the key keeps the "
          "credential and the staged one, and moves the revision",
          "[pg][outbound_connection][security]") {
    const auto auth = GENERATE(AuthScheme::BearerStatic, AuthScheme::OAuth2ClientCredentials);
    Fixture f;
    INFO(name(auth));
    const auto id = create_with(f, auth, tls_full());
    stage_now(f, id, "next-secret", user_of(auth));
    const auto blob_before = credential_hex(f, id);
    const auto next_blob_before = next_hex(f, id);
    const auto step = [&](const char* what, const TlsSettings& to) {
        INFO(what);
        const auto before = f.get(id);
        REQUIRE(before.next_staged_at.has_value());
        const auto done = f.update(id, spec_with(before.spec, to), std::nullopt);
        REQUIRE(done.has_value());
        CHECK_FALSE(done->staged_dropped);
        const auto after = f.get(id);
        CHECK(after.spec.tls == to);
        CHECK(after.revision == before.revision + 1);
        CHECK(after.next_staged_at == before.next_staged_at);
        CHECK(after.next_revision == before.next_revision);
        CHECK(credential_hex(f, id) == blob_before);
        CHECK(next_hex(f, id) == next_blob_before);
        CHECK(f.store->open_credential(after).has_value());
    };
    step("a client certificate added", tls_full_client(kPemLeaf, "key-one"));
    // The sealed value holds the digest of the CA bundle and the pins, and nothing of the new
    // members.
    CHECK(sealed_fields(f, id, auth, true)[is_oauth(auth) ? 8 : 5] == digest_of(tls_full()));
    step("the certificate changed", tls_full_client(kPemClient, "key-one"));
    step("the key name changed", tls_full_client(kPemClient, "key-two"));
    step("the certificate and the key name changed", tls_full_client(kPemLeaf, "key-three"));
    step("the client certificate removed", tls_full());
    // A client certificate on a connection whose trust is not narrowed seals no digest.
    const auto open_id = create_with(f, auth, tls_client(), "tls_client_only");
    CHECK(sealed_secret(f, open_id, auth, false) == "first-secret");
    CHECK(sealed_fields(f, open_id, auth, false).size() == (is_oauth(auth) ? 10U : 7U));
    const auto before = f.get(open_id);
    REQUIRE(f.update(open_id, spec_with(before.spec, tls_client(kPemClient, "key-two")),
                     std::nullopt)
                .has_value());
    CHECK(f.get(open_id).revision == before.revision + 1);
    CHECK(f.store->open_credential(f.get(open_id)).has_value());
    // The staged credential is still the one that was staged, and promotes.
    CHECK(promote_as_read(f, id) == Err::kCount);
    CHECK(sealed_secret(f, id, auth, true) == "next-secret");
    CHECK(f.store->open_credential(f.get(id)).has_value());
}

TEST_CASE("connection store[pg]: a database at migration 5 keeps its rows and takes client "
          "certificates at migration 6",
          "[pg][outbound_connection]") {
    Fixture f;
    const auto id = create_with(f, AuthScheme::BearerStatic, tls_full());
    const auto floor = f.create(spec_with(spec_for(AuthScheme::None, "tls_floor_old"),
                                          tls_floor_only()));
    // Make the schema the one migration 5 makes: no client columns, the original unnamed CHECK,
    // and the version recorded as 5.
    f.sql("ALTER TABLE " + std::string{kTlsTable} +
          " DROP CONSTRAINT connection_tls_client_pair_check,"
          " DROP CONSTRAINT connection_tls_not_default_check,"
          " DROP COLUMN client_cert_pem, DROP COLUMN client_key");
    f.sql("ALTER TABLE " + std::string{kTlsTable} +
          " ADD CHECK (ca_pem <> '' OR spki_pins <> '' OR min_version <> '1.2')");
    // The name migration 6 drops: the one a CHECK on several columns is given.
    CHECK(f.value("SELECT conname FROM pg_constraint WHERE conrelid = '" + std::string{kTlsTable} +
                  "'::regclass AND contype = 'c' AND conname NOT LIKE '%min_version%'") ==
          "connection_tls_check");
    f.sql("UPDATE public.schema_meta SET version = 5 WHERE store = 'outbound_connection_store'");
    FileKeyProvider provider(f.keys.path);
    SecretCodec codec(provider);
    OutboundConnectionStore reopened{*f.pool, codec, catalogue()};
    REQUIRE(reopened.is_open());
    {
        PgConn conn{PQconnectdb(f.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        REQUIRE(codec.init(conn.get()).has_value());
    }
    CHECK(f.value("SELECT version FROM public.schema_meta WHERE store = "
                  "'outbound_connection_store'") == "6");
    CHECK(f.value("SELECT client_cert_pem || '|' || client_key FROM " + std::string{kTlsTable} +
                  tls_where(id)) == "|");
    // The rows read as they did, without a client certificate, and the credential opens.
    const auto read = reopened.get(id);
    REQUIRE(read.has_value());
    CHECK(read->spec.tls == tls_full());
    const auto floor_read = reopened.get(floor);
    REQUIRE(floor_read.has_value());
    CHECK(floor_read->spec.tls == tls_floor_only());
    CHECK(reopened.open_credential(*read).has_value());
    // The migrated store writes a client certificate, with the credential kept.
    REQUIRE(reopened
                .update(id, read->revision, spec_with(read->spec, tls_full_client()), std::nullopt)
                .has_value());
    const auto client_read = reopened.get(id);
    REQUIRE(client_read.has_value());
    CHECK(client_read->spec.tls == tls_full_client());
    CHECK(reopened.open_credential(*client_read).has_value());
    // The old CHECK is gone: a client certificate alone is a row.
    REQUIRE(reopened
                .update(floor, floor_read->revision, spec_with(floor_read->spec, tls_client()),
                        std::nullopt)
                .has_value());
    const auto alone_read = reopened.get(floor);
    REQUIRE(alone_read.has_value());
    CHECK(alone_read->spec.tls == tls_client());
}

TEST_CASE("connection store[pg]: a connection without authentication takes TLS settings with no "
          "credential",
          "[pg][outbound_connection]") {
    Fixture f;
    const auto spec = spec_for(AuthScheme::None, "tls_open");
    const auto id = f.create(spec);
    for (const auto& tls : {tls_full(), tls_ca_only(), tls_pins_only(), tls_floor_only()}) {
        const auto done = f.update(id, spec_with(spec, tls), std::nullopt);
        REQUIRE(done.has_value());
        CHECK_FALSE(done->staged_dropped);
        CHECK(f.get(id).spec.tls == tls);
        CHECK(f.value("SELECT (credential IS NULL)::int FROM " + std::string{kConnection} +
                      where_id(id)) == "1");
    }
    CHECK(error_of(f.update(id, spec_with(spec, tls_full()),
                            CredentialInput{as_bytes(""), as_bytes("x")})) ==
          Err::CredentialNotWanted);
    REQUIRE(f.update(id, spec, std::nullopt).has_value());
    CHECK_FALSE(f.get(id).spec.tls.has_value());
}

TEST_CASE("connection store[pg]: a staged credential is sealed for the trust settings and does "
          "not follow edited ones",
          "[pg][outbound_connection][security]") {
    const auto auth = GENERATE(AuthScheme::BearerStatic, AuthScheme::OAuth2ClientCredentials);
    Fixture f;
    INFO(name(auth));
    std::vector<std::pair<std::int64_t, std::string>> reported;
    f.store->set_binding_mismatch_sink([&](std::int64_t id, std::string_view column) {
        reported.emplace_back(id, std::string{column});
    });
    const std::size_t digest_at = is_oauth(auth) ? 8 : 5;
    const auto staged_with = [&](std::optional<TlsSettings> tls, std::string slug) {
        const auto id = create_with(f, auth, std::move(tls), std::move(slug));
        stage_now(f, id, "next-secret", user_of(auth));
        return id;
    };
    // The staged value is unusable: opened for a test or promoted, it answers NextUnusable, names
    // the next column to the sink and changes nothing.
    const auto unusable = [&](std::int64_t id) {
        const auto before = f.get(id);
        const auto staged_hex = next_hex(f, id);
        const auto current_hex = credential_hex(f, id);
        reported.clear();
        const auto n = numbers_of(f, id);
        CHECK(error_of(f.store->open_next(id, n.revision, n.next_revision)) == Err::NextUnusable);
        CHECK(error_of(f.store->promote(id, n.revision, n.next_revision)) == Err::NextUnusable);
        REQUIRE(reported.size() == 2);
        CHECK(reported[0] == std::pair<std::int64_t, std::string>{id, "next_credential"});
        CHECK(reported[1] == reported[0]);
        CHECK(next_hex(f, id) == staged_hex);
        CHECK(credential_hex(f, id) == current_hex);
        CHECK(f.get(id).next_staged_at == before.next_staged_at);
        CHECK(f.get(id).revision == before.revision);
    };
    const auto usable = [&](std::int64_t id) {
        const auto n = numbers_of(f, id);
        const auto opened = f.store->open_next(id, n.revision, n.next_revision);
        REQUIRE(opened.has_value());
        CHECK(str(opened->credential.secret()) == "next-secret");
    };

    SECTION("the staged value binds the digest of the settings the row had") {
        const auto id = staged_with(tls_full(), "st_full");
        CHECK(sealed_fields(f, id, auth, true, "next_credential")[digest_at] ==
              digest_of(tls_full()));
        const auto plain = staged_with(std::nullopt, "st_plain");
        CHECK(sealed_secret(f, plain, auth, false, "next_credential") == "next-secret");
        const auto floor = staged_with(tls_floor_only(), "st_floor");
        CHECK(sealed_secret(f, floor, auth, false, "next_credential") == "next-secret");
        usable(id);
        usable(plain);
        usable(floor);
        CHECK(reported.empty());
    }
    SECTION("the row removed") {
        const auto id = staged_with(tls_full(), "st_a");
        f.sql("DELETE FROM " + std::string{kTlsTable} + tls_where(id));
        unusable(id);
    }
    SECTION("the CA bundle removed") {
        const auto id = staged_with(tls_full(), "st_a");
        set_tls(f, id, tls_pins_only());
        unusable(id);
    }
    SECTION("the pins removed") {
        const auto id = staged_with(tls_full(), "st_a");
        set_tls(f, id, tls_of(tls_full().ca_pem, {}, TlsFloor::Tls13));
        unusable(id);
    }
    SECTION("another bundle") {
        const auto id = staged_with(tls_full(), "st_a");
        set_tls(f, id, tls_of(canonical_ca(kPemB), tls_full().spki_pins, TlsFloor::Tls13));
        unusable(id);
    }
    SECTION("a pin replaced") {
        const auto id = staged_with(tls_full(), "st_a");
        set_tls(f, id, tls_of(tls_full().ca_pem, {kPinA, kPinC}, TlsFloor::Tls13));
        unusable(id);
    }
    SECTION("settings added to a row that had none") {
        const auto id = staged_with(std::nullopt, "st_a");
        put_tls(f, id, tls_pins_only());
        unusable(id);
    }
    SECTION("a CA bundle added to a row that had a floor only") {
        const auto id = staged_with(tls_floor_only(), "st_a");
        set_tls(f, id, tls_of(canonical_ca(kPemA), {}, TlsFloor::Tls13));
        unusable(id);
    }
    SECTION("the floor edited is not bound") {
        const auto id = staged_with(tls_full(), "st_a");
        set_tls(f, id, tls_of(tls_full().ca_pem, tls_full().spki_pins, TlsFloor::Tls12));
        usable(id);
        CHECK(promote_as_read(f, id) == Err::kCount);
        CHECK(sealed_secret(f, id, auth, true) == "next-secret");
    }
    SECTION("a stage on a row whose settings were edited is refused, the current credential not "
            "being bound to them") {
        const auto id = create_with(f, auth, tls_full(), "st_a");
        set_tls(f, id, tls_pins_only());
        CHECK(stage_as_read(f, id, "next-secret", user_of(auth)) == Err::CurrentUnusable);
        CHECK_FALSE(f.get(id).next_staged_at.has_value());
    }
}

TEST_CASE("connection store[pg]: a database with the first four migrations gains the TLS table, "
          "and a credential sealed without a digest still opens",
          "[pg][outbound_connection][security]") {
    Fixture f;
    const auto none = f.create(spec_for(AuthScheme::None, "old_none"));
    const auto bearer =
        f.create(spec_for(AuthScheme::BearerStatic, "old_bearer"), "", "old-secret");
    const auto oauth = f.create(spec_for(AuthScheme::OAuth2ClientCredentials, "old_oauth"),
                                "client-1", "old-oauth");
    stage_now(f, bearer, "old-next");
    const auto bearer_blob = credential_hex(f, bearer);
    const auto oauth_blob = credential_hex(f, oauth);
    const auto next_blob = next_hex(f, bearer);

    // Make the schema the one the first four migrations make: no TLS table, and the version
    // recorded as 4.
    f.sql("DROP TABLE " + std::string{kTlsTable});
    f.sql("UPDATE public.schema_meta SET version = 4 WHERE store = 'outbound_connection_store'");
    FileKeyProvider provider(f.keys.path);
    SecretCodec codec(provider);
    OutboundConnectionStore reopened{*f.pool, codec, catalogue()};
    REQUIRE(reopened.is_open());
    {
        PgConn conn{PQconnectdb(f.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        REQUIRE(codec.init(conn.get()).has_value());
    }
    CHECK(f.value("SELECT version FROM public.schema_meta WHERE store = "
                  "'outbound_connection_store'") == "6");
    CHECK(f.value("SELECT count(*) FROM " + std::string{kTlsTable}) == "0");

    // Nothing stored changed, and no connection has settings.
    CHECK(credential_hex(f, bearer) == bearer_blob);
    CHECK(credential_hex(f, oauth) == oauth_blob);
    CHECK(next_hex(f, bearer) == next_blob);
    for (const auto id : {none, bearer, oauth}) {
        const auto read = reopened.get(id);
        REQUIRE(read.has_value());
        CHECK_FALSE(read->spec.tls.has_value());
    }
    const auto row_of = [&](std::int64_t id) {
        auto row = reopened.get(id);
        REQUIRE(row.has_value());
        return std::move(*row);
    };
    // The sealed values keep their layout (versions 1 and 2) and open.
    CHECK(f.sealed(bearer)[6] == "old-secret");
    CHECK(f.sealed(oauth, 2, 10)[9] == "old-oauth");
    const auto opened = reopened.open_credential(row_of(bearer));
    REQUIRE(opened.has_value());
    CHECK(str(opened->secret()) == "old-secret");
    const auto opened_oauth = reopened.open_credential(row_of(oauth));
    REQUIRE(opened_oauth.has_value());
    CHECK(str(opened_oauth->secret()) == "old-oauth");
    const auto staged = reopened.get(bearer);
    REQUIRE(staged.has_value());
    const auto next = reopened.open_next(bearer, staged->revision, staged->next_revision);
    REQUIRE(next.has_value());
    CHECK(str(next->credential.secret()) == "old-next");

    // The migrated store writes settings: a floor keeps the credential, a bundle needs it again.
    const auto spec = staged->spec;
    REQUIRE(
        reopened.update(bearer, staged->revision, spec_with(spec, tls_floor_only()), std::nullopt)
            .has_value());
    CHECK(credential_hex(f, bearer) == bearer_blob);
    const auto now = reopened.get(bearer);
    REQUIRE(now.has_value());
    CHECK(error_of(reopened.update(bearer, now->revision, spec_with(spec, tls_full()),
                                   std::nullopt)) == Err::CredentialRequired);
    REQUIRE(
        reopened
            .update(bearer, now->revision, spec_with(spec, tls_full()), cred_of("", "new-secret"))
            .has_value());
    CHECK(f.sealed(bearer, 3, 8)[5] == digest_of(tls_full()));
    CHECK(f.sealed(bearer, 3, 8)[7] == "new-secret");
    CHECK(reopened.open_credential(row_of(bearer)).has_value());
}

TEST_CASE("connection store[pg]: an update that waits for its row compares the trust settings of "
          "the row it finds",
          "[pg][outbound_connection][security]") {
    Fixture f;
    const auto id = create_with(f, AuthScheme::BearerStatic, tls_full());
    // The caller read the settings as they are and sends them again with another floor, which
    // needs no credential. The update waits for the row lock, which another session holds and
    // changes the settings under before it lets go.
    const auto next =
        spec_with(f.get(id).spec, tls_of(tls_full().ca_pem, tls_full().spki_pins, TlsFloor::Tls12));
    const auto loses = [&](const std::string& change) {
        std::optional<Err> answer;
        Joiner updater;
        Holder holder{f};
        holder.lock_row(id);
        updater.thread =
            std::thread([&] { answer = error_of(f.store->update(id, 1, next, std::nullopt)); });
        wait_for_lock_waiters(f, 1);
        holder.exec(change);
        holder.commit();
        updater.join();
        return answer;
    };
    const std::string table = "UPDATE " + std::string{kTlsTable} + " SET ";
    SECTION("the CA bundle changed") {
        CHECK(loses(table + "ca_pem = " + lit(canonical_ca(kPemB)) + tls_where(id)) ==
              Err::CredentialRequired);
        CHECK(f.get(id).revision == 1);
    }
    SECTION("the pins changed") {
        CHECK(loses(table + "spki_pins = " + lit(kPinC) + tls_where(id)) ==
              Err::CredentialRequired);
        CHECK(f.get(id).revision == 1);
    }
    SECTION("the row removed") {
        CHECK(loses("DELETE FROM " + std::string{kTlsTable} + tls_where(id)) ==
              Err::CredentialRequired);
        CHECK(f.get(id).revision == 1);
    }
    SECTION("only the floor changed: the update goes through") {
        CHECK(loses(table + "min_version = '1.2'" + tls_where(id)) == Err::kCount);
        CHECK(f.get(id).revision == 2);
        CHECK(f.get(id).spec.tls == next.tls);
    }
}
