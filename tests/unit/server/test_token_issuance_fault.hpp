#pragma once

// test_token_issuance_fault.hpp - a reversible store fault for the token issuance route tests.
//
// Renames the `lifetime_origin_at` column of api_token_store.api_tokens, which every mint
// INSERT and every token SELECT names, so the store's next write fails with a Postgres error
// whose text names that column. A route test then asserts the fixed answer (no database text in
// the body, the message or the audit detail). Restores the column on destruction, including when
// a REQUIRE unwinds.
//
// DDL against the database: use it only on a database that belongs to the test (never the
// process-wide shared token database that ApiTokenStorePgShared uses).

#include "pg/pg_raii.hpp"

#include <catch2/catch_test_macros.hpp>

#include <libpq-fe.h>

#include <string>
#include <utility>

namespace yuzu::test {

class IssuanceStoreFault {
public:
    explicit IssuanceStoreFault(std::string dsn) : dsn_(std::move(dsn)) {
        REQUIRE(run("ALTER TABLE api_token_store.api_tokens RENAME COLUMN lifetime_origin_at TO "
                    "lifetime_origin_at_fault"));
        armed_ = true;
    }
    ~IssuanceStoreFault() { repair(); }
    IssuanceStoreFault(const IssuanceStoreFault&) = delete;
    IssuanceStoreFault& operator=(const IssuanceStoreFault&) = delete;

    /// Restores the column so the test can read rows back. Idempotent.
    void repair() {
        if (!armed_)
            return;
        armed_ = false;
        // Best effort: it also runs from the destructor, so a failure cannot REQUIRE (that would
        // throw out of a destructor). It is never silent: a column left renamed breaks every later
        // use of the database, so the log must say why.
        if (!run("ALTER TABLE api_token_store.api_tokens RENAME COLUMN lifetime_origin_at_fault "
                 "TO lifetime_origin_at"))
            WARN("IssuanceStoreFault: could not restore api_tokens.lifetime_origin_at; the test "
                 "database is left with the column renamed");
    }

private:
    [[nodiscard]] bool run(const char* sql) const {
        yuzu::server::pg::PgConn conn{PQconnectdb(dsn_.c_str())};
        if (PQstatus(conn.get()) != CONNECTION_OK)
            return false;
        yuzu::server::pg::PgResult r{PQexec(conn.get(), sql)};
        return r.ok();
    }

    std::string dsn_;
    bool armed_{false};
};

/// A reversible TRANSIENT fault: a BEFORE INSERT trigger on api_tokens raises SQLSTATE 40001
/// (serialization_failure, class 40, not in the permanent set), so the issuance INSERT fails in a
/// way a retry could clear. Dropped on destruction. Same ownership rule as IssuanceStoreFault.
class IssuanceTransientInsertFault {
public:
    explicit IssuanceTransientInsertFault(std::string dsn) : dsn_(std::move(dsn)) {
        REQUIRE(run("CREATE FUNCTION api_token_store.yuzu_test_transient_fault() RETURNS trigger "
                    "LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'yuzu_test transient' "
                    "USING ERRCODE = '40001'; END $$; "
                    "CREATE TRIGGER yuzu_test_transient_fault BEFORE INSERT ON "
                    "api_token_store.api_tokens FOR EACH ROW EXECUTE FUNCTION "
                    "api_token_store.yuzu_test_transient_fault()"));
        armed_ = true;
    }
    ~IssuanceTransientInsertFault() {
        if (armed_ &&
            !run("DROP TRIGGER IF EXISTS yuzu_test_transient_fault ON api_token_store.api_tokens; "
                 "DROP FUNCTION IF EXISTS api_token_store.yuzu_test_transient_fault()"))
            WARN("IssuanceTransientInsertFault: could not drop the transient fault trigger; the "
                 "test database is left with it armed");
    }
    IssuanceTransientInsertFault(const IssuanceTransientInsertFault&) = delete;
    IssuanceTransientInsertFault& operator=(const IssuanceTransientInsertFault&) = delete;

private:
    [[nodiscard]] bool run(const char* sql) const {
        yuzu::server::pg::PgConn conn{PQconnectdb(dsn_.c_str())};
        if (PQstatus(conn.get()) != CONNECTION_OK)
            return false;
        yuzu::server::pg::PgResult r{PQexec(conn.get(), sql)};
        return r.ok();
    }

    std::string dsn_;
    bool armed_{false};
};

/// A reversible PERMANENT fault for a rotation: a NOT VALID CHECK constraint refuses any new
/// row named `bad_name` (SQLSTATE 23514), so a rotation of a token with that name fails at the
/// successor INSERT while the existing row stays readable. Dropped on destruction.
class IssuanceNameRejectFault {
public:
    IssuanceNameRejectFault(std::string dsn, const std::string& bad_name) : dsn_(std::move(dsn)) {
        REQUIRE(run("ALTER TABLE api_token_store.api_tokens ADD CONSTRAINT "
                    "yuzu_test_reject_name_mcp CHECK (name <> '" +
                    bad_name + "') NOT VALID"));
        armed_ = true;
    }
    ~IssuanceNameRejectFault() {
        if (armed_ && !run("ALTER TABLE api_token_store.api_tokens DROP CONSTRAINT IF EXISTS "
                           "yuzu_test_reject_name_mcp"))
            WARN("IssuanceNameRejectFault: could not drop the reject-name constraint");
    }
    IssuanceNameRejectFault(const IssuanceNameRejectFault&) = delete;
    IssuanceNameRejectFault& operator=(const IssuanceNameRejectFault&) = delete;

private:
    [[nodiscard]] bool run(const std::string& sql) const {
        yuzu::server::pg::PgConn conn{PQconnectdb(dsn_.c_str())};
        if (PQstatus(conn.get()) != CONNECTION_OK)
            return false;
        yuzu::server::pg::PgResult r{PQexec(conn.get(), sql.c_str())};
        return r.ok();
    }

    std::string dsn_;
    bool armed_{false};
};

} // namespace yuzu::test
