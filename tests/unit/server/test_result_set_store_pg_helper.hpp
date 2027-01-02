#pragma once

// test_result_set_store_pg_helper.hpp — shared PG-backed ResultSetStore
// construction helper (#2146 Batch B2), for the MCP result-set tool tests.
//
// Mirrors test_execution_tracker_pg_helper.hpp's shape exactly. Reuses the
// "resultset" PgTestTemplate key already shared by test_result_set_store.cpp
// and test_rest_result_sets_async.cpp (identical migration setup — see those
// files' own comments on the shared key).
//
// Construction SKIPs the current TEST_CASE when YUZU_TEST_POSTGRES_DSN is
// unset, and REQUIREs a working database when it is set but broken — the
// same skip-vs-fail posture as every other [pg] test (see test_helpers.hpp).

#include "result_set_store.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

#include "../test_helpers.hpp"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::test {

namespace detail {
inline void setup_result_set_store_pg_template(const std::string& dsn) {
    yuzu::server::pg::PgPool pool{{.conninfo = dsn, .size = 1}};
    yuzu::server::ResultSetStore store{pool}; // migrates result_set_store's tables
    if (!store.is_open())
        throw std::runtime_error("resultset template: store failed to migrate");
}
} // namespace detail

/// Process-wide template (one migration run, cloned per fixture) shared by
/// every TU that includes this header — same "resultset" key as
/// test_result_set_store.cpp / test_rest_result_sets_async.cpp.
inline PgTestTemplate result_set_store_pg_template{"resultset",
                                                    &detail::setup_result_set_store_pg_template};

/// Overwrite only the isolated clone's recorded version. Return the diagnostic expected
/// from its real provider (libc C/POSIX can report no actual version).
inline std::string seed_stale_result_set_collation(const std::string& dsn) {
    yuzu::server::pg::PgConn admin{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(admin.get()) == CONNECTION_OK);
    if (PQserverVersion(admin.get()) < 150000)
        SKIP("database collation version requires PostgreSQL 15 or newer");
    yuzu::server::pg::PgResult seed{PQexec(
        admin.get(), "UPDATE pg_catalog.pg_database SET datcollversion = 'yuzu_test_stale_version' "
                     "WHERE datname = current_database() RETURNING "
                     "pg_database_collation_actual_version(oid) IS NULL")};
    const char* sqlstate = PQresultErrorField(seed.get(), PG_DIAG_SQLSTATE);
    if (!seed.ok() && sqlstate && std::string_view(sqlstate) == "42501")
        SKIP("changing the disposable database catalog needs a privileged fixture role");
    REQUIRE(seed.status() == PGRES_TUPLES_OK);
    REQUIRE(PQntuples(seed.get()) == 1);
    return std::string_view(PQgetvalue(seed.get(), 0, 0)) == "t" ? "actual version unavailable"
                                                                 : "version mismatch";
}

enum class ChildCreation { InventoryProducer, DirectManual, DirectInventory };

/// Remove the parent only after all route checks, inside the child INSERT. The
/// real FK must reject the row. nextval survives rollback so an earlier refusal
/// cannot make the test pass. All objects live in the fixture's disposable clone.
inline void delete_parent_before_child_insert(const std::string& dsn) {
    using namespace yuzu::server::pg;
    PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    PgResult result{PQexec(conn.get(), R"sql(
        CREATE SEQUENCE result_set_store.parent_deletions;
        CREATE FUNCTION result_set_store.delete_parent() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            DELETE FROM result_set_store.result_sets WHERE id = NEW.parent_id;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'child insert did not have a live parent';
            END IF;
            PERFORM nextval('result_set_store.parent_deletions');
            RETURN NEW;
        END $$;
        CREATE TRIGGER delete_parent BEFORE INSERT ON result_set_store.result_sets
        FOR EACH ROW WHEN (NEW.parent_id IS NOT NULL)
        EXECUTE FUNCTION result_set_store.delete_parent();
    )sql")};
    INFO(PQresultErrorMessage(result.get()));
    REQUIRE(result.ok());
}

inline void check_child_insert_rollback(const std::string& dsn, const std::string& parent) {
    using namespace yuzu::server::pg;
    PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    PgResult rows{PQexec(conn.get(), R"sql(
        SELECT id, is_called AND last_value = 1
        FROM result_set_store.result_sets CROSS JOIN result_set_store.parent_deletions
    )sql")};
    REQUIRE(rows.status() == PGRES_TUPLES_OK);
    REQUIRE(PQntuples(rows.get()) == 1);
    CHECK(parent == PQgetvalue(rows.get(), 0, 0));
    CHECK(std::string_view{PQgetvalue(rows.get(), 0, 1)} == "t");
}

enum class ParentReadFault {
    Continuation, StaleOrdering, CatalogPermission, SilentOmission, Vanished, MissingPayload
};

/// In this disposable database a single device changes its key between the
/// inventory key scan and payload join. All other candidates still match.
inline void lose_inventory_payload(const std::string& dsn) {
    yuzu::server::pg::PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    yuzu::server::pg::PgResult result{PQexec(conn.get(), R"sql(
        ALTER TABLE inventory_store.inventory_data RENAME TO source_data;
        CREATE SEQUENCE inventory_store.key_version;
        CREATE VIEW inventory_store.inventory_data AS
        SELECT CASE WHEN agent_id = 'device-999'
                    THEN agent_id || '-' || nextval('inventory_store.key_version')
                    ELSE agent_id END AS agent_id, plugin, data_json, collected_at
          FROM inventory_store.source_data
    )sql")};
    INFO(PQresultErrorMessage(result.get()));
    REQUIRE(result.ok());
}

/// The initial request lookup sees the parent. The read-only paging snapshot sees
/// an absent header, just as it would after a deletion between the two operations.
inline void hide_parent_in_paging_snapshot(const std::string& dsn) {
    yuzu::server::pg::PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    yuzu::server::pg::PgResult result{PQexec(conn.get(), R"sql(
        ALTER TABLE result_set_store.result_sets RENAME TO source_sets;
        CREATE VIEW result_set_store.result_sets AS
        SELECT * FROM result_set_store.source_sets
        WHERE current_setting('transaction_read_only') = 'off'
    )sql")};
    INFO(PQresultErrorMessage(result.get()));
    REQUIRE(result.ok());
}

/// Simulate an index that returns no members without reporting a SQL error. The independent
/// snapshot read still sees them. Restrict the view to this fixture's disposable database.
inline void hide_indexed_parent_members(const std::string& dsn) {
    yuzu::server::pg::PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    yuzu::server::pg::PgResult result{PQexec(conn.get(), R"sql(
        ALTER TABLE result_set_store.result_set_members RENAME TO source_members;
        CREATE VIEW result_set_store.result_set_members AS
        SELECT * FROM result_set_store.source_members
        WHERE position('ORDER BY device_id' in current_query()) = 0
    )sql")};
    INFO(PQresultErrorMessage(result.get()));
    REQUIRE(result.ok());
}

/// Exercise real SQLSTATE 42501 on the fixture database only. Keep all leases until each
/// session has the read-only role. The fixture owns and destroys this pool and clone.
inline void deny_parent_catalog_read(const std::string& dsn, yuzu::server::pg::PgPool& pool) {
    using namespace yuzu::server::pg;
    PgConn admin{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(admin.get()) == CONNECTION_OK);
    if (PQserverVersion(admin.get()) < 150000)
        SKIP("database collation catalog function requires PostgreSQL 15");
    PgResult privilege{PQexec(admin.get(), "SELECT current_setting('is_superuser')")};
    REQUIRE(privilege.status() == PGRES_TUPLES_OK);
    if (std::string_view(PQgetvalue(privilege.get(), 0, 0)) != "on")
        SKIP("changing the disposable database catalog privilege requires a superuser");
    PgResult revoke{
        PQexec(admin.get(), "REVOKE EXECUTE ON FUNCTION "
                            "pg_catalog.pg_database_collation_actual_version(oid) FROM PUBLIC")};
    REQUIRE(revoke.ok());
    std::vector<PgPool::Lease> leases;
    for (std::size_t i = 0; i < pool.size(); ++i) {
        auto lease = pool.try_acquire_for(std::chrono::seconds(2));
        REQUIRE(lease);
        PgResult change{PQexec(lease.get(), "SET ROLE pg_read_all_data")};
        REQUIRE(change.ok());
        leases.push_back(std::move(lease));
    }
}

/// Fault after a complete page, on the production connection inside its read-only transaction.
/// The scalar subquery runs once per SELECT; rollback discards its local setting.
inline void fail_on_second_result_page(const std::string& dsn) {
    yuzu::server::pg::PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    yuzu::server::pg::PgResult result{PQexec(conn.get(), R"sql(
        ALTER TABLE result_set_store.result_set_members RENAME TO source_members;
        CREATE FUNCTION result_set_store.fail_on_continuation() RETURNS boolean
        LANGUAGE plpgsql VOLATILE AS $$
        BEGIN
            IF current_setting('yuzu_test.page_read', true) = 'yes' THEN
                RAISE EXCEPTION 'injected result-set continuation failure';
            END IF;
            PERFORM set_config('yuzu_test.page_read', 'yes', true);
            RETURN true;
        END $$;
        CREATE VIEW result_set_store.result_set_members AS
        SELECT * FROM result_set_store.source_members
        WHERE (SELECT result_set_store.fail_on_continuation())
    )sql")};
    INFO(PQresultErrorMessage(result.get()));
    REQUIRE(result.ok());
}

/// Seed enough distinct inventory candidates for a second internal page.
inline std::vector<std::string> seed_paged_inventory(const std::string& dsn) {
    yuzu::server::pg::PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    yuzu::server::pg::PgResult result{PQexec(conn.get(), R"sql(
        INSERT INTO inventory_store.inventory_data (agent_id, plugin, data_json, collected_at)
        SELECT 'device-' || i, 'custom', '{"field1":"match"}', 1
        FROM generate_series(1,1001) AS i RETURNING agent_id
    )sql")};
    REQUIRE(result.status() == PGRES_TUPLES_OK);
    std::vector<std::string> ids;
    for (int i = 0; i < PQntuples(result.get()); ++i)
        ids.emplace_back(PQgetvalue(result.get(), i, 0));
    return ids;
}

/// RAII bundle: ephemeral database + PgPool + ResultSetStore, in
/// destruction-safe member order (declared last, so it destructs first) —
/// the same shape server.cpp uses. Behaves like a
/// `std::unique_ptr<ResultSetStore>` at call sites (`get()`/`operator->`/
/// `operator*`).
class ResultSetStorePg {
public:
    explicit ResultSetStorePg() {
        if (yuzu::test::pg_admin_dsn_env() == nullptr) {
            SKIP("YUZU_TEST_POSTGRES_DSN not set - Postgres test skipped");
        }
        db_.emplace(result_set_store_pg_template);
        INFO("[ResultSetStorePg] fixture status (blank == database came up OK): "
             << db_->error());
        REQUIRE(db_->available());

        pool_.emplace(yuzu::server::pg::PgPool::Options{.conninfo = db_->dsn(), .size = 4});
        REQUIRE(pool_->valid());

        store_ = std::make_unique<yuzu::server::ResultSetStore>(*pool_);
        REQUIRE(store_->is_open());
    }

    ResultSetStorePg(const ResultSetStorePg&) = delete;
    ResultSetStorePg& operator=(const ResultSetStorePg&) = delete;
    ResultSetStorePg(ResultSetStorePg&&) = delete;
    ResultSetStorePg& operator=(ResultSetStorePg&&) = delete;

    [[nodiscard]] std::string dsn() const { return db_->dsn(); }

    [[nodiscard]] yuzu::server::ResultSetStore* get() const noexcept { return store_.get(); }
    yuzu::server::ResultSetStore* operator->() const noexcept { return store_.get(); }
    yuzu::server::ResultSetStore& operator*() const noexcept { return *store_; }
    explicit operator bool() const noexcept { return store_ != nullptr; }

    [[nodiscard]] yuzu::server::pg::PgPool& pool() noexcept { return *pool_; }

private:
    std::optional<PostgresTestDb> db_;
    std::optional<yuzu::server::pg::PgPool> pool_;
    std::unique_ptr<yuzu::server::ResultSetStore> store_;
};

} // namespace yuzu::test
