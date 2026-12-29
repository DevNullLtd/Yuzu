#pragma once

// Test-only: make the COMMIT of any transaction that updates (or inserts) a
// baseline_store.baselines row fail, or drop the connection of a statement that writes one.
//
// A deferred constraint trigger runs when the transaction commits, after every statement of it has
// succeeded, so the write path sees all its statements answer and then the COMMIT itself is
// refused: exactly the "reached the commit and could not confirm it" case, deterministically and
// without killing a connection. Install it AFTER seeding: it fires on every later UPDATE (or, with
// the "INSERT" event, every later INSERT).

#include "pg/pg_raii.hpp"

#include <catch2/catch_test_macros.hpp>

#include <libpq-fe.h>

#include <initializer_list>
#include <string>

namespace yuzu::test {

inline void install_baseline_commit_fault(const std::string& dsn,
                                          const std::string& event = "UPDATE") {
    yuzu::server::pg::PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    for (const std::string& sql : std::initializer_list<std::string>{
             "CREATE FUNCTION baseline_store.yuzu_test_commit_fault() RETURNS trigger LANGUAGE "
             "plpgsql AS $$ BEGIN RAISE EXCEPTION 'yuzu_test_commit_fault'; END $$",
             "CREATE CONSTRAINT TRIGGER yuzu_test_commit_fault_trg AFTER " + event +
                 " ON baseline_store.baselines DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE "
                 "FUNCTION baseline_store.yuzu_test_commit_fault()"}) {
        yuzu::server::pg::PgResult r{PQexec(conn.get(), sql.c_str())};
        INFO(PQresultErrorMessage(r.get()));
        REQUIRE(r.ok());
    }
}

// Make the backend that runs an UPDATE or a DELETE of a baseline_store.baselines row end its own
// session from inside the statement. The statement was sent and the server never answers it, so
// the client sees a lost connection after the send: the outcome is unknown to the caller, which is
// the case a single-statement write must report as unconfirmed. `event` is "UPDATE" or "DELETE".
// Install it AFTER seeding.
inline void install_baseline_connection_drop(const std::string& dsn,
                                             const std::string& event = "UPDATE") {
    yuzu::server::pg::PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    for (const std::string& sql : std::initializer_list<std::string>{
             "CREATE FUNCTION baseline_store.yuzu_test_connection_drop() RETURNS trigger LANGUAGE "
             "plpgsql AS $$ BEGIN PERFORM pg_terminate_backend(pg_backend_pid()); PERFORM "
             "pg_sleep(5); RETURN OLD; END $$",
             "CREATE TRIGGER yuzu_test_connection_drop_trg BEFORE " + event +
                 " ON baseline_store.baselines FOR EACH ROW EXECUTE FUNCTION "
                 "baseline_store.yuzu_test_connection_drop()"}) {
        yuzu::server::pg::PgResult r{PQexec(conn.get(), sql.c_str())};
        INFO(PQresultErrorMessage(r.get()));
        REQUIRE(r.ok());
    }
}

} // namespace yuzu::test
