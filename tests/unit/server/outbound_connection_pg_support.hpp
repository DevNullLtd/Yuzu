#pragma once

// A Postgres-backed outbound connection store for the administration tests (PR 1.4): a template
// database, then per test its own clone, keys, codec, pool and store. Neutral fixtures are
// outbound_connection_support.hpp.

#include "key_provider.hpp"
#include "outbound_connection_store.hpp"
#include "outbound_connection_support.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "pg/secret_codec.hpp"

#include "../test_helpers.hpp"

#include <catch2/catch_test_macros.hpp>
#include <libpq-fe.h>

#include <memory>
#include <optional>
#include <stdexcept>
#include <string>

namespace yuzu::test {

inline const outbound::DefinitionCatalogue& admin_catalogue() {
    static const outbound::DefinitionCatalogue kCatalogue = connection_catalogue();
    return kCatalogue;
}

inline void outbound_admin_template(const std::string& dsn) {
    TempDir keys;
    ::yuzu::server::FileKeyProvider provider(keys.path);
    ::yuzu::server::pg::SecretCodec codec(provider);
    ::yuzu::server::pg::PgConn conn{PQconnectdb(dsn.c_str())};
    if (PQstatus(conn.get()) != CONNECTION_OK)
        throw std::runtime_error("outbound admin template: connect failed");
    ::yuzu::server::pg::PgPool pool{{.conninfo = dsn, .size = 1}};
    outbound::OutboundConnectionStore store{pool, codec, admin_catalogue()};
    if (!store.is_open())
        throw std::runtime_error("outbound admin template: store failed to migrate");
    if (!codec.init(conn.get()).has_value())
        throw std::runtime_error("outbound admin template: secret codec init failed");
    // The KEK lives in this process's temporary keys directory, which is gone when a clone runs.
    ::yuzu::server::pg::PgResult reset{PQexec(conn.get(), "DELETE FROM secrets.kek_meta")};
    if (!reset.ok())
        throw std::runtime_error("outbound admin template: kek_meta reset failed");
}

inline PgTestTemplate& outbound_admin_tpl() {
    static PgTestTemplate tpl{"outboundadmin", &outbound_admin_template};
    return tpl;
}

struct AdminStoreFixture {
    TempDir keys;
    std::unique_ptr<::yuzu::server::FileKeyProvider> provider;
    std::unique_ptr<::yuzu::server::pg::SecretCodec> codec;
    std::optional<PostgresTestDb> db;
    std::optional<::yuzu::server::pg::PgPool> pool;
    std::unique_ptr<outbound::OutboundConnectionStore> store;

    AdminStoreFixture() {
        if (pg_admin_dsn_env() == nullptr)
            SKIP("YUZU_TEST_POSTGRES_DSN not set - Postgres test skipped");
        db.emplace(outbound_admin_tpl());
        INFO("fixture status (blank == database came up OK): " << db->error());
        REQUIRE(db->available());
        provider = std::make_unique<::yuzu::server::FileKeyProvider>(keys.path);
        codec = std::make_unique<::yuzu::server::pg::SecretCodec>(*provider);
        pool.emplace(::yuzu::server::pg::PgPool::Options{.conninfo = db->dsn(), .size = 4});
        REQUIRE(pool->valid());
        store = std::make_unique<outbound::OutboundConnectionStore>(*pool, *codec,
                                                                    admin_catalogue());
        REQUIRE(store->is_open());
        ::yuzu::server::pg::PgConn conn{PQconnectdb(db->dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        REQUIRE(codec->init(conn.get()).has_value());
    }
};

} // namespace yuzu::test
