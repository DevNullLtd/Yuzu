#pragma once

// test_mgmt_group_pg_helper.hpp — shared PG-backed ManagementGroupStore
// construction helper for the fixtures that used to open it against a per-test
// SQLite temp file (test_list_read_confinement.cpp, test_dashboard_echo_*.cpp,
// test_policy_evaluator.cpp, test_rbac_store.cpp scoped tests).
//
// ManagementGroupStore ported to Postgres (ADR-0042, schema
// `management_group_store`): every fixture that used to build
// `ManagementGroupStore mg{tmp.path}` now needs a live database.
// ManagementGroupStorePg bundles the ephemeral clone database (from a shared
// "mgmtgroupstore" PgTestTemplate — one migration paid across the suite), the
// PgPool, and the store itself in destruction-safe order, so a fixture stays a
// one-liner and existing `mg.` / `&mg` call sites port by binding a reference:
//
//     yuzu::test::ManagementGroupStorePg mg_bundle;
//     ManagementGroupStore& mg = *mg_bundle;   // all `mg.` / `&mg` unchanged
//
// Construction SKIPs the current TEST_CASE when YUZU_TEST_POSTGRES_DSN is unset
// and REQUIREs a working database when it is set but broken — the same skip-vs-
// fail posture as every other [pg] test. Tests using this helper MUST carry the
// `[pg]` tag.

#include "management_group_store.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"

#include "../test_helpers.hpp"

#include <catch2/catch_test_macros.hpp>

#include <libpq-fe.h>

#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace yuzu::test {

namespace detail {
inline void setup_mgmt_group_store_pg_template(const std::string& dsn) {
    yuzu::server::pg::PgPool pool{{.conninfo = dsn, .size = 1}};
    yuzu::server::ManagementGroupStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("mgmtgroupstore template: store failed to migrate");
}
} // namespace detail

/// Process-wide template (one migration run, cloned per fixture) shared by
/// every TU that includes this header. Keyed by name in PgTestTemplate's
/// registry, so it is the SAME "mgmtgroupstore" template the store's own unit
/// test declares.
inline PgTestTemplate mgmt_group_pg_template{"mgmtgroupstore",
                                             &detail::setup_mgmt_group_store_pg_template};

/// RAII bundle: ephemeral database + pool + ManagementGroupStore, in
/// destruction-safe member order (store closes before the pool, the pool before
/// the database is dropped). Behaves like a `std::unique_ptr<ManagementGroupStore>`
/// at call sites (`get()`/`operator->`/`operator*`).
class ManagementGroupStorePg {
public:
    ManagementGroupStorePg() {
        if (yuzu::test::pg_admin_dsn_env() == nullptr) {
            SKIP("YUZU_TEST_POSTGRES_DSN not set - Postgres test skipped");
        }
        db_.emplace(mgmt_group_pg_template);
        INFO("[ManagementGroupStorePg] fixture status (blank == database came up OK): "
             << db_->error());
        REQUIRE(db_->available());
        pool_.emplace(yuzu::server::pg::PgPool::Options{.conninfo = db_->dsn(), .size = 4});
        REQUIRE(pool_->valid());
        store_ = std::make_unique<yuzu::server::ManagementGroupStore>(*pool_);
        REQUIRE(store_->is_open());
    }

    ManagementGroupStorePg(const ManagementGroupStorePg&) = delete;
    ManagementGroupStorePg& operator=(const ManagementGroupStorePg&) = delete;
    ManagementGroupStorePg(ManagementGroupStorePg&&) = delete;
    ManagementGroupStorePg& operator=(ManagementGroupStorePg&&) = delete;

    [[nodiscard]] std::string dsn() const { return db_->dsn(); }

    [[nodiscard]] yuzu::server::ManagementGroupStore* get() const noexcept { return store_.get(); }
    yuzu::server::ManagementGroupStore* operator->() const noexcept { return store_.get(); }
    yuzu::server::ManagementGroupStore& operator*() const noexcept { return *store_; }
    explicit operator bool() const noexcept { return store_ != nullptr; }

    void reset() noexcept {
        store_.reset();
        pool_.reset();
        db_.reset();
    }

private:
    std::optional<PostgresTestDb> db_;
    std::optional<yuzu::server::pg::PgPool> pool_;
    std::unique_ptr<yuzu::server::ManagementGroupStore> store_;
};

/// TEST-ONLY. Inserts one management_group_roles row by direct SQL, bypassing
/// ManagementGroupStore::assign_role and every check it makes. Not a production
/// path: it exists so a test can stand a row up that the store refuses to author
/// (a state an older build, or a later refusal rule, leaves behind). Takes a DSN
/// rather than a bundle because several rigs reach the database only through
/// `dsn()`. A plain INSERT (no ON CONFLICT): a duplicate key or a missing group
/// fails the test rather than being absorbed.
inline void plant_group_role_row(const std::string& dsn,
                                 const yuzu::server::GroupRoleAssignment& a) {
    yuzu::server::pg::PgPool pool{{.conninfo = dsn, .size = 1}};
    auto lease = pool.acquire();
    REQUIRE(lease);
    auto res = yuzu::server::pg::exec_params(
        lease.get(),
        "INSERT INTO management_group_store.management_group_roles "
        "(group_id, principal_type, principal_id, role_name) VALUES ($1, $2, $3, $4)",
        std::vector<std::string>{a.group_id, a.principal_type, a.principal_id, a.role_name});
    REQUIRE(res.status() == PGRES_COMMAND_OK);
    REQUIRE(std::string(PQcmdTuples(res.get())) == "1");
}

/// TEST-ONLY. `plant_group_role_row`, then REQUIREs the row is present through the LISTING read
/// (`get_group_roles`). Every test that asserts a planted row "confers nothing" calls this, so
/// the assertion cannot pass because the row was never stored. Not a second seam: the insert is
/// still `plant_group_role_row`.
inline void plant_group_role_row_confirmed(const std::string& dsn,
                                           const yuzu::server::ManagementGroupStore& store,
                                           const yuzu::server::GroupRoleAssignment& a) {
    plant_group_role_row(dsn, a);
    bool present = false;
    for (const auto& row : store.get_group_roles(a.group_id))
        present = present || (row.principal_type == a.principal_type &&
                              row.principal_id == a.principal_id && row.role_name == a.role_name);
    REQUIRE(present);
}

} // namespace yuzu::test
