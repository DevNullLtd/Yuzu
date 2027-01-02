// FileSearchJobStore tests: the creation backstop, owner scope, the execute-once
// fenced claim, the one-transaction answer record (whole-text de-duplication and
// the store-decided row cap) and the "a terminal job holds no capacity" rule.
// Born-on-Postgres store, schema `file_search_job_store`. PG-gated: skips when
// YUZU_TEST_POSTGRES_DSN is unset, fails when it is set but broken.
//
// The claim fence reads `leader_elector.leader_state`, so the template migrates
// that schema too and each fixture mints a real epoch on a live elector
// (test_command_outbox_store.cpp's shape).

#include "file_search_job_rules.hpp"
#include "file_search_job_store.hpp"
#include "leader_elector.hpp"

#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

#include "../test_helpers.hpp"

#include <catch2/catch_test_macros.hpp>

#include <yuzu/metrics.hpp>

#include <libpq-fe.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <optional>
#include <random>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

using yuzu::server::FileSearchJobStore;
using yuzu::server::file_search_job::kMaxMatchRowBytes;
using yuzu::server::LeaderElector;
using yuzu::server::pg::PgConn;
using yuzu::server::pg::PgPool;
using yuzu::server::pg::PgResult;

namespace {

using CreateResult = FileSearchJobStore::CreateJobResult;

yuzu::test::PgTestTemplate file_search_job_tpl{
    "filesearchjob", [](const std::string& dsn) {
        PgPool pool{{.conninfo = dsn, .size = 1}};
        FileSearchJobStore store{pool};
        if (!store.is_open())
            throw std::runtime_error("file_search_job template: store failed to migrate");
        LeaderElector le{LeaderElector::Config{.dsn = dsn, .holder_id = "template"}};
        if (!le.is_open())
            throw std::runtime_error("file_search_job template: leader_elector failed to migrate");
    }};

// Ephemeral DB + pool + store + a LIVE elector holding leadership. Destruction
// order: elector_/store_ before pool_ before db_.
class JobPg {
public:
    JobPg() {
        if (yuzu::test::pg_admin_dsn_env() == nullptr)
            SKIP("YUZU_TEST_POSTGRES_DSN not set - Postgres test skipped");
        db_.emplace(file_search_job_tpl);
        INFO("[JobPg] fixture status (blank == OK): " << db_->error());
        REQUIRE(db_->available());
        pool_.emplace(PgPool::Options{.conninfo = db_->dsn(), .size = 4});
        REQUIRE(pool_->valid());
        store_ = std::make_unique<FileSearchJobStore>(*pool_);
        REQUIRE(store_->is_open());
        elector_ = std::make_unique<LeaderElector>(
            LeaderElector::Config{.dsn = db_->dsn(), .holder_id = "test-leader"});
        REQUIRE(elector_->is_open());
        REQUIRE(elector_->try_acquire());
        REQUIRE(elector_->epoch().has_value());
        epoch_ = *elector_->epoch();
    }

    JobPg(const JobPg&) = delete;
    JobPg& operator=(const JobPg&) = delete;

    FileSearchJobStore& store() noexcept { return *store_; }
    PgPool& pool() noexcept { return *pool_; }
    FileSearchJobStore::Fence fence() const {
        return {yuzu::server::kServerBackgroundLeaderLock, epoch_};
    }

    // One statement on a second connection (DDL the API cannot reach).
    void exec(const std::string& sql) {
        PgConn conn{PQconnectdb(db_->dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        PgResult r{PQexec(conn.get(), sql.c_str())};
        REQUIRE(r.ok());
    }

    // One value from a second connection, for state the API does not expose.
    std::string scalar(const std::string& sql) {
        PgConn conn{PQconnectdb(db_->dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        PgResult r{PQexec(conn.get(), sql.c_str())};
        REQUIRE(r.ok());
        return PQntuples(r.get()) > 0 ? std::string(PQgetvalue(r.get(), 0, 0)) : std::string();
    }

private:
    std::optional<yuzu::test::PostgresTestDb> db_;
    std::optional<PgPool> pool_;
    std::unique_ptr<FileSearchJobStore> store_;
    std::unique_ptr<LeaderElector> elector_;
    std::int64_t epoch_{0};
};

FileSearchJobStore::JobRow make_job(const std::string& id, const std::string& owner = "alice") {
    FileSearchJobStore::JobRow j;
    j.job_id = id;
    j.created_by = owner;
    j.root = "/srv";
    j.pattern = "*.log";
    j.kinds = "file";
    j.created_at_ms = 1000;
    j.deadline_at_ms = 3000;
    return j;
}

std::vector<std::string> numbered(const std::string& prefix, int n) {
    std::vector<std::string> out;
    for (int i = 0; i < n; ++i)
        out.push_back(prefix + std::to_string(1000 + i));
    return out;
}

void create(JobPg& fx, const std::string& job_id, const std::vector<std::string>& agents) {
    REQUIRE(fx.store().create_job(make_job(job_id), agents, {}) == CreateResult::created);
}

std::optional<FileSearchJobStore::DeviceRow> claim(JobPg& fx, const std::string& job_id,
                                                   const std::string& agent, int slices,
                                                   const std::string& execution_id) {
    auto claimed =
        fx.store().claim_for_dispatch(job_id, agent, slices, execution_id, 1500, fx.fence());
    if (!claimed)
        return std::nullopt; // a store failure: the tests that tell it from a miss ask for it
    return std::move(*claimed);
}

FileSearchJobStore::DeviceRow device(JobPg& fx, const std::string& job_id,
                                     const std::string& agent) {
    const auto all = fx.store().list_devices(job_id, "", 1000);
    REQUIRE(all.has_value());
    const auto it = std::ranges::find(*all, agent, &FileSearchJobStore::DeviceRow::agent_id);
    REQUIRE(it != all->end());
    return *it;
}

FileSearchJobStore::DeviceUpdate answer(const std::string& next_state,
                                        const std::string& cursor = "") {
    return {next_state, cursor, 0, 0, "complete", "", 0};
}

std::string match_count(JobPg& fx, const std::string& job_id, const std::string& agent) {
    return fx.scalar("SELECT count(*) FROM file_search_job_store.job_match WHERE job_id = '" +
                     job_id + "' AND agent_id = '" + agent + "'");
}

constexpr std::int64_t kDayMs = 86'400'000;

// One read of the database clock, the clock the prune's cutoff comes from.
std::int64_t db_now_ms(JobPg& fx) {
    return std::stoll(fx.scalar("SELECT (EXTRACT(EPOCH FROM now())*1000)::bigint"));
}

// A running job created at `created`, one pending device per agent.
void start_job(JobPg& fx, const std::string& job_id, const std::vector<std::string>& agents,
               std::int64_t created) {
    auto job = make_job(job_id);
    job.status = "running";
    job.confirmed = true;
    job.created_at_ms = created;
    REQUIRE(fx.store().create_job(job, agents, {}) == CreateResult::created);
}

// The device answered `done`, stamped `at`, with `rows` as its stored matches.
void settle(JobPg& fx, const std::string& job_id, const std::string& agent, std::int64_t at,
            const std::vector<std::string>& rows = {}) {
    REQUIRE(claim(fx, job_id, agent, 0, "x-" + agent).has_value());
    REQUIRE(fx.store()
                .record_answer(job_id, agent, "x-" + agent, answer("done"), rows, at)
                .applied);
}

// The job ended at `at`: every device still pending becomes `unknown`, stamped `at`.
void end_job(JobPg& fx, const std::string& job_id, std::int64_t at,
             const std::string& to = "cancelled") {
    REQUIRE(fx.store().finish_job(job_id, "running", to, "r", at));
}

std::string count_of(JobPg& fx, const char* table) {
    return fx.scalar(std::string("SELECT count(*) FROM file_search_job_store.") + table);
}

std::string job_rows(JobPg& fx, const std::string& job_id) {
    return fx.scalar("SELECT count(*) FROM file_search_job_store.jobs WHERE job_id = '" + job_id +
                     "'");
}

std::string device_rows(JobPg& fx, const std::string& job_id) {
    return fx.scalar("SELECT count(*) FROM file_search_job_store.job_device WHERE job_id = '" +
                     job_id + "'");
}

// A store that holds the prune's survivor (a device settled a day ago) and has had its
// bootstrap pass, so the next pass is the first that may delete. The bootstrap pass declines when
// something is expired and deletes nothing.
void bootstrap(JobPg& fx, std::int64_t now) {
    start_job(fx, "survivor", {"s"}, now - kDayMs);
    settle(fx, "survivor", "s", now - kDayMs);
}

} // namespace

TEST_CASE("FileSearchJobStore is not open on an unreachable database",
          "[pg][store][file_search_job]") {
    PgPool pool{{.conninfo = "host=127.0.0.1 port=1 dbname=nowhere connect_timeout=1", .size = 1}};
    FileSearchJobStore store{pool};
    CHECK_FALSE(store.is_open());
    CHECK(store.create_job(make_job("j"), {"a"}, {}) == CreateResult::error);
    CHECK_FALSE(store.get_job_checked("j", "alice").has_value()); // a fault, not a miss
    CHECK_FALSE(store.get_job("j").has_value());
    const auto active = store.list_active();
    REQUIRE_FALSE(active.has_value()); // a fault, never "no jobs"
    CHECK(active.error() == FileSearchJobStore::StoreReadError::store_not_open);
    CHECK_FALSE(store.list_devices("j", "", 10).has_value());
    CHECK_FALSE(store.list_ready("j", 10).has_value());
    CHECK_FALSE(store.list_trial_devices("j").has_value());
    CHECK_FALSE(store.all_devices_terminal("j").has_value()); // a fault, never "not terminal"
    CHECK_FALSE(store.count_in_flight().has_value());
    CHECK_FALSE(store.count_active().has_value()); // a fault, never "no active jobs"
    const auto claimed = store.claim_for_dispatch("j", "a", 0, "e", 1, {});
    REQUIRE_FALSE(claimed.has_value()); // a fault, never "not claimed"
    CHECK(claimed.error() == FileSearchJobStore::StoreReadError::store_not_open);
    const auto recorded =
        store.record_answer("j", "a", "e", {"pending", "", 0, 0, "", "", 0}, {}, 1);
    CHECK_FALSE(recorded.applied);
    CHECK(recorded.failed); // a fault, never "not applied"
}

TEST_CASE("FileSearchJobStore counts a closed store's reads and writes by reason",
          "[pg][store][file_search_job]") {
    PgPool pool{{.conninfo = "host=127.0.0.1 port=1 dbname=nowhere connect_timeout=1", .size = 1}};
    FileSearchJobStore store{pool};
    yuzu::MetricsRegistry metrics;
    store.set_metrics(&metrics);
    const auto reads = [&](const char* reason) {
        return metrics
            .counter("yuzu_server_file_search_job_store_read_degrade_total", {{"reason", reason}})
            .value();
    };
    const auto writes = [&](const char* reason) {
        return metrics
            .counter("yuzu_server_file_search_job_store_write_degrade_total", {{"reason", reason}})
            .value();
    };

    (void)store.list_active();
    (void)store.list_devices("j", "", 10);
    (void)store.list_ready("j", 10);
    (void)store.list_trial_devices("j");
    (void)store.all_devices_terminal("j");
    (void)store.count_in_flight();
    (void)store.count_active();
    (void)store.get_job_checked("j", "alice");
    (void)store.get_job("j");
    CHECK(reads("store_not_open") == 9.0);

    (void)store.create_job(make_job("j"), {"a"}, {});
    (void)store.claim_for_dispatch("j", "a", 0, "e", 1, {});
    (void)store.revert_claim("j", "a", "e", 1);
    (void)store.advance_job("j", 1);
    (void)store.start_trial("j", 1);
    (void)store.finish_job("j", "running", "failed", "x", 1);
    (void)store.record_answer("j", "a", "e", {"pending", "", 0, 0, "", "", 0}, {}, 1);
    CHECK(writes("store_not_open") == 7.0);
    CHECK(store.run_retention_prune() == -1);
    CHECK(writes("store_not_open") == 8.0);

    // Neither direction counted the other's reason.
    CHECK(reads("query_error") == 0.0);
    CHECK(writes("pool_acquire_timeout") == 0.0);
}

TEST_CASE("FileSearchJobStore counts a write that could not run and never a guarded miss",
          "[pg][store][file_search_job]") {
    JobPg fx;
    yuzu::MetricsRegistry metrics;
    fx.store().set_metrics(&metrics);
    const auto writes = [&](const char* reason) {
        return metrics
            .counter("yuzu_server_file_search_job_store_write_degrade_total", {{"reason", reason}})
            .value();
    };
    const auto all_writes = [&] {
        return writes("store_not_open") + writes("pool_acquire_timeout") + writes("query_error");
    };

    SECTION("a guarded miss is not a degrade") {
        create(fx, "j1", {"a1"});
        CHECK_FALSE(fx.store().advance_job("nope", 1));                           // no such job
        CHECK_FALSE(fx.store().finish_job("nope", "canary", "failed", "x", 1));   // txn, no row
        CHECK_FALSE(claim(fx, "j1", "a1", 7, "e1").has_value());                  // wrong slice
        CHECK_FALSE(fx.store().revert_claim("j1", "a1", "e1", 1));                // not in flight
        const auto stale = fx.store().record_answer("j1", "a1", "e1", answer("done"), {}, 1);
        CHECK_FALSE(stale.applied);
        CHECK_FALSE(stale.failed);
        CHECK(all_writes() == 0.0);
    }

    SECTION("every connection leased out is a pool timeout, on a transaction and a statement") {
        // Waits on the pool's own saturated-acquire deadline, a bounded wait and not a poll.
        auto lease1 = fx.pool().try_acquire_for(std::chrono::milliseconds(1000));
        auto lease2 = fx.pool().try_acquire_for(std::chrono::milliseconds(1000));
        auto lease3 = fx.pool().try_acquire_for(std::chrono::milliseconds(1000));
        auto lease4 = fx.pool().try_acquire_for(std::chrono::milliseconds(1000));
        REQUIRE((lease1 && lease2 && lease3 && lease4));
        CHECK(fx.store().create_job(make_job("j2"), {"a1"}, {}) == CreateResult::error);
        CHECK(writes("pool_acquire_timeout") == 1.0);
        CHECK_FALSE(fx.store().advance_job("j2", 1));
        CHECK(writes("pool_acquire_timeout") == 2.0);
        CHECK(writes("query_error") == 0.0);
    }

    SECTION("a statement that fails is one query error, never counted twice") {
        create(fx, "j1", {"a1"});
        fx.exec("ALTER TABLE file_search_job_store.job_device RENAME TO job_device_moved");
        // finish_job's first statement runs, its second fails inside the transaction: the
        // body counts it and run_txn must not count it again.
        CHECK_FALSE(fx.store().finish_job("j1", "canary", "failed", "x", 5000));
        CHECK(writes("query_error") == 1.0);
        CHECK_FALSE(claim(fx, "j1", "a1", 0, "e1").has_value());
        CHECK(writes("query_error") == 2.0);
        CHECK(writes("pool_acquire_timeout") == 0.0);
        fx.exec("ALTER TABLE file_search_job_store.job_device_moved RENAME TO job_device");
    }
}

TEST_CASE("FileSearchJobStore list_active reports a lease timeout and a query error as faults",
          "[pg][store][file_search_job]") {
    JobPg fx;
    yuzu::MetricsRegistry metrics;
    fx.store().set_metrics(&metrics);
    const auto reads = [&](const char* reason) {
        return metrics
            .counter("yuzu_server_file_search_job_store_read_degrade_total", {{"reason", reason}})
            .value();
    };

    SECTION("an empty store is a result, not a fault") {
        const auto idle = fx.store().list_active();
        REQUIRE(idle.has_value());
        CHECK(idle->empty());
        CHECK(reads("query_error") == 0.0);
    }

    SECTION("every connection leased out is a pool timeout") {
        // Waits on the pool's own saturated-acquire deadline, a bounded wait and not a poll.
        auto lease1 = fx.pool().try_acquire_for(std::chrono::milliseconds(1000));
        auto lease2 = fx.pool().try_acquire_for(std::chrono::milliseconds(1000));
        auto lease3 = fx.pool().try_acquire_for(std::chrono::milliseconds(1000));
        auto lease4 = fx.pool().try_acquire_for(std::chrono::milliseconds(1000));
        REQUIRE((lease1 && lease2 && lease3 && lease4));
        const auto held = fx.store().list_active();
        REQUIRE_FALSE(held.has_value());
        CHECK(held.error() == FileSearchJobStore::StoreReadError::pool_acquire_timeout);
        CHECK(reads("pool_acquire_timeout") == 1.0);
    }

    SECTION("a statement that fails is a query error") {
        fx.exec("ALTER TABLE file_search_job_store.jobs RENAME TO jobs_moved");
        const auto broken = fx.store().list_active();
        REQUIRE_FALSE(broken.has_value());
        CHECK(broken.error() == FileSearchJobStore::StoreReadError::query_error);
        CHECK(reads("query_error") == 1.0);
        fx.exec("ALTER TABLE file_search_job_store.jobs_moved RENAME TO jobs");
        CHECK(fx.store().list_active().has_value());
    }
}

TEST_CASE("FileSearchJobStore migration 2 adds the busy count and an unset trial deadline",
          "[pg][store][file_search_job]") {
    JobPg fx;
    create(fx, "j1", {"a"});
    CHECK(fx.scalar("SELECT version FROM public.schema_meta "
                    "WHERE store = 'file_search_job_store'") == "6");
    CHECK(fx.scalar("SELECT busy FROM file_search_job_store.job_device "
                    "WHERE job_id = 'j1'") == "0");
    CHECK(fx.scalar("SELECT is_nullable FROM information_schema.columns "
                    "WHERE table_schema = 'file_search_job_store' AND table_name = 'jobs' "
                    "AND column_name = 'canary_deadline_ms'") == "YES");
}

TEST_CASE("FileSearchJobStore migrations 3 to 5 bound a match row, keep no md5 column, "
          "prepare the prune",
          "[pg][store][file_search_job]") {
    JobPg fx;
    CHECK(fx.scalar("SELECT count(*) FROM information_schema.columns "
                    "WHERE table_schema = 'file_search_job_store' AND table_name = 'job_match' "
                    "AND column_name = 'row_md5'") == "0");
    CHECK(fx.scalar("SELECT to_regclass('file_search_job_store.retention_meta') IS NOT NULL") ==
          "t");
    CHECK(fx.scalar("SELECT count(*) FROM pg_indexes WHERE schemaname = 'file_search_job_store' "
                    "AND indexname = 'job_device_settled_idx'") == "1");
    CHECK(fx.scalar("SELECT pg_get_constraintdef(oid) FROM pg_constraint "
                    "WHERE conname = 'job_match_row_bytes'")
              .find(std::to_string(kMaxMatchRowBytes)) != std::string::npos);
}

TEST_CASE("FileSearchJobStore list_active pages the jobs and resumes after a cursor",
          "[pg][store][file_search_job]") {
    JobPg fx;
    // Two jobs share a creation time, so the job id breaks the tie; created out of order.
    const auto make = [&](const char* id, std::int64_t created) {
        auto job = make_job(id);
        job.created_at_ms = created;
        REQUIRE(fx.store().create_job(job, {"a"}, {}) == CreateResult::created);
    };
    make("j2", 1000);
    make("j1", 1000);
    make("j3", 1001);
    const auto ids = [](const auto& page) {
        REQUIRE(page.has_value());
        std::vector<std::string> out;
        for (const auto& job : *page)
            out.push_back(job.job_id);
        return out;
    };

    const auto first = fx.store().list_active(std::nullopt, 2);
    CHECK(ids(first) == std::vector<std::string>{"j1", "j2"});
    const FileSearchJobStore::ActiveCursor after{first->back().created_at_ms, first->back().job_id};
    CHECK(ids(fx.store().list_active(after, 2)) == std::vector<std::string>{"j3"});
    // A cursor on the first of two tied jobs keeps the second.
    CHECK(ids(fx.store().list_active(FileSearchJobStore::ActiveCursor{1000, "j1"}, 2)) ==
          std::vector<std::string>{"j2", "j3"});

    // A cursor past the last job is an empty page, not a fault.
    const auto past = fx.store().list_active(FileSearchJobStore::ActiveCursor{1001, "j3"}, 2);
    REQUIRE(past.has_value());
    CHECK(past->empty());
    CHECK(ids(fx.store().list_active()) == std::vector<std::string>{"j1", "j2", "j3"});

    // A job that finished is skipped, and the cursor does not need it to exist.
    REQUIRE(fx.store().finish_job("j2", "canary", "cancelled", "", 5000));
    CHECK(ids(fx.store().list_active(after, 2)) == std::vector<std::string>{"j3"});
    CHECK(ids(fx.store().list_active()) == std::vector<std::string>{"j1", "j3"});
}

TEST_CASE("FileSearchJobStore is not open on a migration failure", "[pg][store][file_search_job]") {
    YUZU_REQUIRE_PG_MIGRATION_DB(db);
    {
        PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        PgResult s{PQexec(conn.get(), "CREATE SCHEMA file_search_job_store")};
        REQUIRE(s.ok());
        PgResult t{PQexec(conn.get(), "CREATE TABLE file_search_job_store.jobs (bogus int)")};
        REQUIRE(t.ok());
    }
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    REQUIRE(pool.valid());
    FileSearchJobStore store{pool};
    CHECK_FALSE(store.is_open());
}

TEST_CASE("FileSearchJobStore creation: a set past one statement's chunk is stored whole or not at all",
          "[pg][store][file_search_job]") {
    JobPg fx;
    const int n = static_cast<int>(FileSearchJobStore::kDeviceInsertChunk) + 1;
    const auto many = numbered("a-", n);
    const auto count = [&](const std::string& table) {
        return fx.scalar("SELECT count(*) FROM file_search_job_store." + table);
    };
    auto job = make_job("big");
    job.confirmed = true;

    // The last id is alone in the second statement; a failure there undoes the first statement.
    fx.exec("CREATE FUNCTION file_search_job_store.fault() RETURNS trigger LANGUAGE plpgsql AS "
            "$$ BEGIN RAISE EXCEPTION 'injected fault'; END $$; "
            "CREATE TRIGGER fault BEFORE INSERT ON file_search_job_store.job_device "
            "FOR EACH ROW WHEN (NEW.agent_id = '" + many.back() + "') "
            "EXECUTE FUNCTION file_search_job_store.fault()");
    CHECK(fx.store().create_job(job, many, {}) == CreateResult::error);
    CHECK(count("jobs") == "0");
    CHECK(count("job_device") == "0");

    fx.exec("DROP TRIGGER fault ON file_search_job_store.job_device");
    // A canary in the second statement is still marked.
    REQUIRE(fx.store().create_job(job, many, {many.front(), many.back()}) == CreateResult::created);
    CHECK(count("job_device") == std::to_string(n));
    CHECK(fx.scalar("SELECT total FROM file_search_job_store.jobs") == std::to_string(n));
    CHECK(fx.scalar("SELECT string_agg(agent_id, ',' ORDER BY agent_id) "
                    "FROM file_search_job_store.job_device WHERE canary") ==
          many.front() + "," + many.back());
}

TEST_CASE("FileSearchJobStore creation: confirmation backstop, total and refusals",
          "[pg][store][file_search_job]") {
    JobPg fx;
    const auto many = numbered("agent-", 101);
    const auto jobs = [&] {
        return fx.scalar("SELECT count(*) FROM file_search_job_store.jobs");
    };
    const auto devices = [&] {
        return fx.scalar("SELECT count(*) FROM file_search_job_store.job_device");
    };

    CHECK(fx.store().create_job(make_job("big"), many, {}) == CreateResult::confirmation_required);
    CHECK(jobs() == "0");
    CHECK(devices() == "0");

    // A repeated id, a canary outside the targets, an empty target set, an empty
    // id and a terminal initial status are errors that write nothing.
    CHECK(fx.store().create_job(make_job("e1"), {"a", "a"}, {}) == CreateResult::error);
    CHECK(fx.store().create_job(make_job("e2"), {"a"}, {"b"}) == CreateResult::error);
    CHECK(fx.store().create_job(make_job("e3"), {}, {}) == CreateResult::error);
    CHECK(fx.store().create_job(make_job("e4"), {"a", ""}, {}) == CreateResult::error);
    auto finished = make_job("e5");
    finished.status = "complete";
    CHECK(fx.store().create_job(finished, {"a"}, {}) == CreateResult::error);
    auto repeated = many; // over the threshold and unconfirmed: still `error`
    repeated.back() = repeated.front();
    CHECK(fx.store().create_job(make_job("e6"), repeated, {}) == CreateResult::error);
    CHECK(jobs() == "0");
    CHECK(devices() == "0");

    auto confirmed = make_job("big");
    confirmed.confirmed = true;
    confirmed.total = 7; // never trusted
    REQUIRE(fx.store().create_job(confirmed, many, {many[0], many[1]}) == CreateResult::created);
    const auto read = fx.store().get_job_checked("big", "alice");
    REQUIRE(read.has_value());
    REQUIRE(read->has_value());
    CHECK((*read)->total == 101);
    CHECK((*read)->confirmed);
    CHECK((*read)->status == "canary");
    CHECK((*read)->pattern == "*.log");
    CHECK((*read)->deadline_at_ms == 3000);
    CHECK_FALSE((*read)->canary_deadline_ms.has_value()); // the trial window is not set at creation
    CHECK(devices() == "101");

    const auto first = fx.store().list_devices("big", "pending", 3);
    REQUIRE(first.has_value());
    REQUIRE(first->size() == 3);
    CHECK((*first)[0].canary);
    CHECK((*first)[1].canary);
    CHECK_FALSE((*first)[2].canary);

    auto hundred = many;
    hundred.pop_back();
    CHECK(fx.store().create_job(make_job("hundred"), hundred, {}) == CreateResult::created);
}

TEST_CASE("FileSearchJobStore reads are owner-scoped; terminal jobs refuse status changes",
          "[pg][store][file_search_job]") {
    JobPg fx;
    create(fx, "j1", {"a"});

    const auto other = fx.store().get_job_checked("j1", "bob");
    REQUIRE(other.has_value());
    CHECK_FALSE(other->has_value()); // not-yours reads as absent
    const auto none = fx.store().get_job_checked("j1", "");
    REQUIRE(none.has_value());
    CHECK_FALSE(none->has_value());

    REQUIRE(fx.store().list_active().value().size() == 1);
    CHECK_FALSE(fx.store().finish_job("j1", "running", "failed", "x", 5000)); // wrong source
    CHECK_FALSE(fx.store().finish_job("j1", "canary", "running", "x", 5000)); // not terminal
    CHECK(fx.store().advance_job("j1", 5000));
    CHECK_FALSE(fx.store().advance_job("j1", 5000)); // already running
    CHECK(fx.store().finish_job("j1", "running", "complete", "", 6000));
    CHECK(fx.store().list_active().value().empty());

    CHECK_FALSE(fx.store().advance_job("j1", 7000));
    CHECK_FALSE(fx.store().finish_job("j1", "complete", "failed", "x", 7000));
    CHECK_FALSE(fx.store().finish_job("j1", "running", "cancelled", "x", 7000));
    const auto done = fx.store().get_job_checked("j1", "alice");
    REQUIRE(done.has_value());
    REQUIRE(done->has_value());
    CHECK((*done)->status == "complete");
    CHECK((*done)->completed_at_ms == 6000);
}

TEST_CASE("FileSearchJobStore claim is execute-once, guarded and fenced",
          "[pg][store][file_search_job]") {
    JobPg fx;
    create(fx, "j1", {"a", "b"});

    // A wrong slice count, a stale fence and a fence of no leader are guarded misses: the store
    // answered, and nothing was claimed. Each is told from a failure by an engaged result.
    const auto wrong_slices = fx.store().claim_for_dispatch("j1", "a", 1, "x0", 1500, fx.fence());
    REQUIRE(wrong_slices.has_value());
    CHECK_FALSE(wrong_slices->has_value());
    auto stale = fx.fence();
    --stale.epoch;
    const auto stale_fence = fx.store().claim_for_dispatch("j1", "a", 0, "x0", 1500, stale);
    REQUIRE(stale_fence.has_value());
    CHECK_FALSE(stale_fence->has_value());
    const auto no_fence = fx.store().claim_for_dispatch("j1", "a", 0, "x0", 1500, {});
    REQUIRE(no_fence.has_value());
    CHECK_FALSE(no_fence->has_value());

    // Two claims of one device: exactly one wins, whatever the interleaving.
    std::optional<FileSearchJobStore::DeviceRow> first, second;
    std::thread t1([&] { first = claim(fx, "j1", "a", 0, "x1"); });
    std::thread t2([&] { second = claim(fx, "j1", "a", 0, "x2"); });
    t1.join();
    t2.join();
    REQUIRE(first.has_value() != second.has_value());
    const auto won = first ? *first : *second;
    CHECK(won.state == "in_flight");
    CHECK(won.slices == 1);
    CHECK(won.dispatched_at_ms == 1500);
    CHECK_FALSE(claim(fx, "j1", "a", 1, "x3").has_value()); // not pending
    CHECK(fx.store().count_in_flight() == 1);

    CHECK_FALSE(fx.store().revert_claim("j1", "a", "other", 1700));
    CHECK(fx.store().revert_claim("j1", "a", won.execution_id, 1700));
    CHECK_FALSE(fx.store().revert_claim("j1", "a", won.execution_id, 1700));
    CHECK(device(fx, "j1", "a").slices == 1); // never decremented
    CHECK(claim(fx, "j1", "a", 1, "x4").has_value());

    // The job-status guard on its own: force a pending device onto a terminal job.
    REQUIRE(fx.store().finish_job("j1", "canary", "cancelled", "stop", 4000));
    fx.scalar("UPDATE file_search_job_store.job_device SET state = 'pending' "
              "WHERE job_id = 'j1' AND agent_id = 'b'");
    CHECK_FALSE(claim(fx, "j1", "b", 0, "x5").has_value());

    // A statement that cannot run is an error, not a miss.
    fx.exec("ALTER TABLE file_search_job_store.job_device RENAME TO job_device_moved");
    const auto broken = fx.store().claim_for_dispatch("j1", "b", 0, "x6", 1500, fx.fence());
    REQUIRE_FALSE(broken.has_value());
    CHECK(broken.error() == FileSearchJobStore::StoreReadError::query_error);
    fx.exec("ALTER TABLE file_search_job_store.job_device_moved RENAME TO job_device");
}

TEST_CASE("FileSearchJobStore list_ready returns pending devices in the order a tick admits them",
          "[pg][store][file_search_job]") {
    JobPg fx;
    // a2 is a trial device. Every device starts with one updated_at_ms (the job's creation time).
    REQUIRE(fx.store().create_job(make_job("j1"), {"a1", "a2", "a3", "a4", "a5"}, {"a2"}) ==
            CreateResult::created);
    const auto ids = [&](int limit) {
        const auto ready = fx.store().list_ready("j1", limit);
        REQUIRE(ready.has_value());
        std::vector<std::string> out;
        for (const auto& d : *ready) {
            CHECK(d.state == "pending");
            out.push_back(d.agent_id);
        }
        return out;
    };

    // A tie on the touch time: the trial device first, then by agent id.
    CHECK(ids(10) == std::vector<std::string>{"a2", "a1", "a3", "a4", "a5"});
    CHECK(ids(2) == std::vector<std::string>{"a2", "a1"}); // the limit is honoured
    CHECK(ids(0).empty());

    // A reverted claim is touched later and moves behind the untouched; a claimed device is not
    // pending at all.
    REQUIRE(claim(fx, "j1", "a1", 0, "x1").has_value());
    REQUIRE(fx.store().revert_claim("j1", "a1", "x1", 1700));
    REQUIRE(claim(fx, "j1", "a3", 0, "x3").has_value());
    CHECK(ids(10) == std::vector<std::string>{"a2", "a4", "a5", "a1"});
}

TEST_CASE("FileSearchJobStore list_trial_devices returns only the trial rows, in any state",
          "[pg][store][file_search_job]") {
    JobPg fx;
    REQUIRE(fx.store().create_job(make_job("j1"), {"a1", "a2", "a3", "a4"}, {"a3", "a2"}) ==
            CreateResult::created);
    REQUIRE(claim(fx, "j1", "a3", 0, "x3").has_value());
    const auto trial = fx.store().list_trial_devices("j1");
    REQUIRE(trial.has_value());
    REQUIRE(trial->size() == 2);
    CHECK((*trial)[0].agent_id == "a2");
    CHECK((*trial)[0].state == "pending");
    CHECK((*trial)[1].agent_id == "a3");
    CHECK((*trial)[1].state == "in_flight");
    const auto none = fx.store().list_trial_devices("nope");
    REQUIRE(none.has_value());
    CHECK(none->empty()); // a job with no rows is a result, not a fault
}

TEST_CASE("FileSearchJobStore all_devices_terminal is true only when every device is settled",
          "[pg][store][file_search_job]") {
    JobPg fx;
    yuzu::MetricsRegistry metrics;
    fx.store().set_metrics(&metrics);
    create(fx, "j1", {"a", "b"});
    const auto terminal = [&](const std::string& id) {
        const auto t = fx.store().all_devices_terminal(id);
        REQUIRE(t.has_value());
        return *t;
    };

    CHECK_FALSE(terminal("j1")); // both pending
    REQUIRE(claim(fx, "j1", "a", 0, "x1").has_value());
    CHECK_FALSE(terminal("j1")); // one in flight, one pending
    REQUIRE(fx.store().record_answer("j1", "a", "x1", answer("done"), {}, 1900).applied);
    CHECK_FALSE(terminal("j1")); // one done, one pending
    REQUIRE(claim(fx, "j1", "b", 0, "x2").has_value());
    CHECK_FALSE(terminal("j1")); // one done, one in flight
    REQUIRE(fx.store().record_answer("j1", "b", "x2", answer("unknown"), {}, 1900).applied);
    CHECK(terminal("j1")); // done and unknown: settled, though not every device answered
    CHECK_FALSE(terminal("nope")); // no devices is not terminal

    fx.exec("ALTER TABLE file_search_job_store.job_device RENAME TO job_device_moved");
    CHECK_FALSE(fx.store().all_devices_terminal("j1").has_value());
    CHECK(metrics
              .counter("yuzu_server_file_search_job_store_read_degrade_total",
                       {{"reason", "query_error"}})
              .value() == 1.0);
    fx.exec("ALTER TABLE file_search_job_store.job_device_moved RENAME TO job_device");
}

TEST_CASE("FileSearchJobStore: a device read that cannot run is nullopt and counted, never an "
          "empty list",
          "[pg][store][file_search_job]") {
    JobPg fx;
    yuzu::MetricsRegistry metrics;
    fx.store().set_metrics(&metrics);
    create(fx, "j1", {"a", "b"});
    const auto query_errors = [&] {
        return metrics
            .counter("yuzu_server_file_search_job_store_read_degrade_total",
                     {{"reason", "query_error"}})
            .value();
    };

    fx.exec("ALTER TABLE file_search_job_store.job_device RENAME TO job_device_moved");
    CHECK_FALSE(fx.store().list_devices("j1", "", 10).has_value());
    CHECK(query_errors() == 1.0);
    CHECK_FALSE(fx.store().list_ready("j1", 10).has_value());
    CHECK(query_errors() == 2.0);
    CHECK_FALSE(fx.store().list_trial_devices("j1").has_value());
    CHECK(query_errors() == 3.0);
    CHECK_FALSE(fx.store().count_in_flight().has_value());
    CHECK(query_errors() == 4.0);
    fx.exec("ALTER TABLE file_search_job_store.job_device_moved RENAME TO job_device");

    // With the table back the same reads answer, and nothing more was counted.
    const auto all = fx.store().list_devices("j1", "", 10);
    REQUIRE(all.has_value());
    CHECK(all->size() == 2);
    CHECK(fx.store().count_in_flight() == 0);
    CHECK(query_errors() == 4.0);
}

TEST_CASE("FileSearchJobStore migration 6 keeps a job's approval id and target digest, and one "
          "approval makes one job",
          "[pg][store][file_search_job]") {
    JobPg fx;
    yuzu::MetricsRegistry metrics;
    fx.store().set_metrics(&metrics);
    const std::string digest(64, 'a');
    const auto approved = [&](const std::string& id, const std::string& approval) {
        auto job = make_job(id);
        job.status = "running";
        job.approval_id = approval;
        job.targets_sha256 = digest;
        return job;
    };
    const auto degrades = [&] {
        double n = 0;
        for (const char* reason : {"store_not_open", "pool_acquire_timeout", "query_error"}) {
            n += metrics
                     .counter("yuzu_server_file_search_job_store_write_degrade_total",
                              {{"reason", reason}})
                     .value();
            n += metrics
                     .counter("yuzu_server_file_search_job_store_read_degrade_total",
                              {{"reason", reason}})
                     .value();
        }
        return n;
    };

    // Both columns round-trip through create_job and every job read.
    REQUIRE(fx.store().create_job(approved("j1", "ticket-1"), {"a", "b"}, {}) == CreateResult::created);
    const auto scoped = fx.store().get_job_checked("j1", "alice");
    REQUIRE(scoped.has_value());
    REQUIRE(scoped->has_value());
    CHECK((*scoped)->approval_id == "ticket-1");
    CHECK((*scoped)->targets_sha256 == digest);
    const auto any = fx.store().get_job("j1");
    REQUIRE(any.has_value());
    CHECK((*any)->approval_id == "ticket-1");
    const auto active = fx.store().list_active();
    REQUIRE(active.has_value());
    REQUIRE(active->size() == 1);
    CHECK(active->front().approval_id == "ticket-1");
    CHECK(active->front().targets_sha256 == digest);

    // The unique index exists, is unique and partial on a non-empty id.
    const std::string index = fx.scalar(
        "SELECT indexdef FROM pg_indexes WHERE schemaname = 'file_search_job_store' "
        "AND indexname = 'jobs_approval_idx'");
    CHECK(index.find("UNIQUE") != std::string::npos);
    CHECK(index.find("(approval_id)") != std::string::npos);
    CHECK(index.find("approval_id <> ''") != std::string::npos);

    // A second job with the same approval id is refused by that index: nothing is written, and a
    // guarded refusal is not a degrade.
    const double before = degrades();
    CHECK(fx.store().create_job(approved("j2", "ticket-1"), {"c"}, {}) == CreateResult::approval_used);
    CHECK(job_rows(fx, "j2") == "0");
    CHECK(device_rows(fx, "j2") == "0");
    CHECK(count_of(fx, "jobs") == "1");
    CHECK(degrades() == before);
    // Another approval id stores; so does the same id nobody holds.
    CHECK(fx.store().create_job(approved("j3", "ticket-3"), {"c"}, {}) == CreateResult::created);

    // A repeated job id is still an error, never an approval refusal.
    CHECK(fx.store().create_job(approved("j1", "ticket-9"), {"d"}, {}) == CreateResult::error);

    // An empty approval id is no approval: any number of jobs hold it.
    auto plain1 = make_job("p1");
    auto plain2 = make_job("p2");
    plain1.status = plain2.status = "running";
    CHECK(fx.store().create_job(plain1, {"e"}, {}) == CreateResult::created);
    CHECK(fx.store().create_job(plain2, {"f"}, {}) == CreateResult::created);
    const auto read_plain = fx.store().get_job("p1");
    REQUIRE(read_plain.has_value());
    CHECK((*read_plain)->approval_id.empty());
    CHECK((*read_plain)->targets_sha256.empty());
}

TEST_CASE("FileSearchJobStore: the unscoped job read sees any creator's job, an absent job is an "
          "empty answer and a fault is unexpected",
          "[pg][store][file_search_job]") {
    JobPg fx;
    yuzu::MetricsRegistry metrics;
    fx.store().set_metrics(&metrics);
    REQUIRE(fx.store().create_job(make_job("j1", "alice"), {"a"}, {}) == CreateResult::created);

    // The owner-scoped read hides another creator's job; the unscoped read does not.
    const auto scoped = fx.store().get_job_checked("j1", "bob");
    REQUIRE(scoped.has_value());
    CHECK_FALSE(scoped->has_value());
    const auto any = fx.store().get_job("j1");
    REQUIRE(any.has_value());
    REQUIRE(any->has_value());
    CHECK((*any)->created_by == "alice");
    CHECK((*any)->job_id == "j1");
    CHECK((*any)->status == "canary");

    // No such job is an engaged empty answer, never a fault.
    const auto absent = fx.store().get_job("nope");
    REQUIRE(absent.has_value());
    CHECK_FALSE(absent->has_value());

    // A store that cannot answer is `unexpected` and counted, never "no such job".
    const auto query_errors = [&] {
        return metrics
            .counter("yuzu_server_file_search_job_store_read_degrade_total",
                     {{"reason", "query_error"}})
            .value();
    };
    fx.exec("ALTER TABLE file_search_job_store.jobs RENAME TO jobs_moved");
    CHECK_FALSE(fx.store().get_job("j1").has_value());
    CHECK(query_errors() == 1.0);
    fx.exec("ALTER TABLE file_search_job_store.jobs_moved RENAME TO jobs");
    CHECK(fx.store().get_job("j1").has_value());
    CHECK(query_errors() == 1.0);
}

TEST_CASE("FileSearchJobStore: count_active counts the canary and running jobs only, and a fault is "
          "nullopt",
          "[pg][store][file_search_job]") {
    JobPg fx;
    yuzu::MetricsRegistry metrics;
    fx.store().set_metrics(&metrics);
    const auto query_errors = [&] {
        return metrics
            .counter("yuzu_server_file_search_job_store_read_degrade_total",
                     {{"reason", "query_error"}})
            .value();
    };
    CHECK(fx.store().count_active() == 0);

    start_job(fx, "running-1", {"a"}, 1000);
    start_job(fx, "running-2", {"a"}, 1001);
    create(fx, "canary-1", {"a", "b", "c", "d", "e", "f"}); // make_job's default status is canary
    REQUIRE(fx.scalar("SELECT status FROM file_search_job_store.jobs WHERE job_id = 'canary-1'") ==
            "canary");
    CHECK(fx.store().count_active() == 3);

    end_job(fx, "running-2", 2000);
    CHECK(fx.store().count_active() == 2);
    REQUIRE(fx.store().finish_job("running-1", "running", "complete", "", 2001));
    CHECK(fx.store().count_active() == 1);

    fx.exec("ALTER TABLE file_search_job_store.jobs RENAME TO jobs_moved");
    CHECK_FALSE(fx.store().count_active().has_value());
    CHECK(query_errors() == 1.0);
    fx.exec("ALTER TABLE file_search_job_store.jobs_moved RENAME TO jobs");
    CHECK(fx.store().count_active() == 1);
    CHECK(query_errors() == 1.0);
}

TEST_CASE("FileSearchJobStore: the job reads and count_active report a lease timeout as a "
          "fault, each counted once",
          "[pg][store][file_search_job]") {
    JobPg fx;
    yuzu::MetricsRegistry metrics;
    fx.store().set_metrics(&metrics);
    const auto timeouts = [&] {
        return metrics
            .counter("yuzu_server_file_search_job_store_read_degrade_total",
                     {{"reason", "pool_acquire_timeout"}})
            .value();
    };
    // Waits on the pool's own saturated-acquire deadline, a bounded wait and not a poll.
    auto lease1 = fx.pool().try_acquire_for(std::chrono::milliseconds(1000));
    auto lease2 = fx.pool().try_acquire_for(std::chrono::milliseconds(1000));
    auto lease3 = fx.pool().try_acquire_for(std::chrono::milliseconds(1000));
    auto lease4 = fx.pool().try_acquire_for(std::chrono::milliseconds(1000));
    REQUIRE((lease1 && lease2 && lease3 && lease4));

    CHECK_FALSE(fx.store().get_job("j1").has_value());
    CHECK(timeouts() == 1.0);
    CHECK_FALSE(fx.store().count_active().has_value());
    CHECK(timeouts() == 2.0);
    // The two reads of the routes have a bounded acquire of their own. The approval id is not empty:
    // an empty one answers before it asks for a lease.
    CHECK_FALSE(fx.store().get_job_by_approval("ticket-1", "alice").has_value());
    CHECK(timeouts() == 3.0);
    CHECK_FALSE(fx.store().get_job_view("j1").has_value());
    CHECK(timeouts() == 4.0);
}

TEST_CASE("FileSearchJobStore: the approval and view reads report a query the database cannot answer "
          "as a fault, each counted once",
          "[pg][store][file_search_job]") {
    JobPg fx;
    yuzu::MetricsRegistry metrics;
    fx.store().set_metrics(&metrics);
    const auto query_errors = [&] {
        return metrics
            .counter("yuzu_server_file_search_job_store_read_degrade_total",
                     {{"reason", "query_error"}})
            .value();
    };
    create(fx, "j1", numbered("a", 3));

    fx.exec("ALTER TABLE file_search_job_store.jobs RENAME TO jobs_moved");
    CHECK_FALSE(fx.store().get_job_view("j1").has_value());
    CHECK(query_errors() == 1.0);
    CHECK_FALSE(fx.store().get_job_by_approval("ticket-1", "alice").has_value());
    CHECK(query_errors() == 2.0);
    fx.exec("ALTER TABLE file_search_job_store.jobs_moved RENAME TO jobs");
    CHECK(fx.store().get_job_view("j1").has_value());
    CHECK(fx.store().get_job_by_approval("ticket-1", "alice").has_value());
    CHECK(query_errors() == 2.0);
}

TEST_CASE("FileSearchJobStore: the ready read is served by the pending index with no sort",
          "[pg][store][file_search_job]") {
    JobPg fx;
    // Every device of a new job shares one updated_at_ms, so only an index that carries the whole
    // order spares the read a sort of the whole job.
    create(fx, "j1", numbered("a", 40));
    // The statement must match `list_ready`'s. The planner switches are off so the plan shows
    // which index the statement can use, whatever the planner would choose on a 40-row table.
    const std::string plan = fx.scalar(
        "SET enable_seqscan = off; SET enable_bitmapscan = off; SET enable_sort = off; "
        "EXPLAIN (FORMAT JSON) SELECT agent_id FROM file_search_job_store.job_device "
        "WHERE job_id = 'j1' AND state = 'pending' "
        "ORDER BY updated_at_ms, canary DESC, agent_id LIMIT 10");
    CHECK(plan.find("job_device_pending_idx") != std::string::npos);
    CHECK(plan.find("Sort") == std::string::npos);
}

TEST_CASE("FileSearchJobStore start_trial opens the trial window once",
          "[pg][store][file_search_job]") {
    JobPg fx;
    yuzu::MetricsRegistry metrics;
    fx.store().set_metrics(&metrics);
    const auto writes = [&](const char* reason) {
        return metrics
            .counter("yuzu_server_file_search_job_store_write_degrade_total", {{"reason", reason}})
            .value();
    };
    const auto deadline = [&](const std::string& id) {
        const auto read = fx.store().get_job_checked(id, "alice");
        REQUIRE(read.has_value());
        REQUIRE(read->has_value());
        return (*read)->canary_deadline_ms;
    };
    create(fx, "j1", numbered("a", 8));
    CHECK_FALSE(deadline("j1").has_value()); // unset at creation

    CHECK(fx.store().start_trial("j1", 5000));
    CHECK(deadline("j1").value_or(-1) == 5000);
    CHECK_FALSE(fx.store().start_trial("j1", 9000)); // set once: no later call moves it
    CHECK(deadline("j1").value_or(-1) == 5000);

    // A job that is past its trial refuses it, and a missing job is a miss: neither is a degrade.
    create(fx, "j2", numbered("b", 8));
    REQUIRE(fx.store().advance_job("j2", 1));
    CHECK_FALSE(fx.store().start_trial("j2", 5000));
    CHECK_FALSE(deadline("j2").has_value());
    CHECK_FALSE(fx.store().start_trial("nope", 5000));
    CHECK(writes("query_error") + writes("pool_acquire_timeout") + writes("store_not_open") == 0.0);
}

TEST_CASE("FileSearchJobStore stamps a revert and a record with the time it is given",
          "[pg][store][file_search_job]") {
    JobPg fx;
    create(fx, "j1", {"a"});
    REQUIRE(claim(fx, "j1", "a", 0, "x1").has_value());
    CHECK(device(fx, "j1", "a").updated_at_ms == 1500); // the claim's own time

    REQUIRE(fx.store().revert_claim("j1", "a", "x1", 1700));
    CHECK(device(fx, "j1", "a").updated_at_ms == 1700);

    REQUIRE(claim(fx, "j1", "a", 1, "x2").has_value());
    REQUIRE(fx.store().record_answer("j1", "a", "x2", answer("pending", "tok"), {}, 1900).applied);
    CHECK(device(fx, "j1", "a").updated_at_ms == 1900);
}

TEST_CASE("FileSearchJobStore record_answer: stale and replayed answers change nothing",
          "[pg][store][file_search_job]") {
    JobPg fx;
    create(fx, "j1", {"a"});
    REQUIRE(claim(fx, "j1", "a", 0, "x1").has_value());

    const auto stale = fx.store().record_answer("j1", "a", "x0", answer("done"), {"match|1"}, 1900);
    CHECK_FALSE(stale.applied);
    CHECK_FALSE(stale.failed); // a guarded miss, not a store failure
    CHECK(match_count(fx, "j1", "a") == "0");
    CHECK(device(fx, "j1", "a").state == "in_flight");
    // Only the four answer states are accepted.
    CHECK_FALSE(fx.store().record_answer("j1", "a", "x1", answer("capped"), {}, 1900).applied);

    FileSearchJobStore::DeviceUpdate update{"pending", "tok", 1, 1, "partial", "why", 7};
    const auto first =
        fx.store().record_answer("j1", "a", "x1", update, {"match|1", "match|1"}, 1900);
    REQUIRE(first.applied);
    CHECK(first.state == "pending");
    CHECK(first.matches == 1);
    CHECK(first.dropped == 0);
    const auto replay =
        fx.store().record_answer("j1", "a", "x1", answer("done"), {"match|2"}, 1900);
    CHECK_FALSE(replay.applied);
    CHECK(match_count(fx, "j1", "a") == "1");
    const auto d = device(fx, "j1", "a");
    CHECK(d.state == "pending");
    CHECK(d.cursor == "tok");
    CHECK(d.stalls == 1);
    CHECK(d.restarts == 1);
    CHECK(d.coverage == "partial");
    CHECK(d.reason == "why");
    CHECK(d.matches == 1);
    CHECK(d.busy == 7); // the consecutive busy count round-trips
}

TEST_CASE("FileSearchJobStore compares whole match rows, whatever their size",
          "[pg][store][file_search_job]") {
    JobPg fx;
    create(fx, "j1", {"a"});
    REQUIRE(claim(fx, "j1", "a", 0, "x1").has_value());

    // Poorly compressible, so a btree entry over the text could not hold it.
    std::mt19937 rng{42};
    std::string big = "match|";
    while (big.size() < 190u * 1024)
        big.push_back(static_cast<char>('0' + rng() % 64));
    std::string other = big;
    other.back() = other.back() == 'a' ? 'b' : 'a';

    const auto r =
        fx.store().record_answer("j1", "a", "x1", answer("pending", "tok"), {big, other, big},
                                 1900);
    REQUIRE(r.applied);
    CHECK(r.matches == 2);
    CHECK(r.dropped == 0);
    CHECK(fx.scalar("SELECT count(DISTINCT \"row\") FROM file_search_job_store.job_match") == "2");
    CHECK(fx.scalar("SELECT octet_length(\"row\") FROM file_search_job_store.job_match "
                    "WHERE seq = 0") == std::to_string(big.size()));

    REQUIRE(claim(fx, "j1", "a", 1, "x2").has_value());
    const auto again = fx.store().record_answer("j1", "a", "x2", answer("done"), {big}, 1900);
    REQUIRE(again.applied);
    CHECK(again.matches == 2);
    CHECK(again.state == "done");
}

TEST_CASE("FileSearchJobStore refuses a match row over the byte bound and stores one at it",
          "[pg][store][file_search_job]") {
    JobPg fx;
    yuzu::MetricsRegistry metrics;
    fx.store().set_metrics(&metrics);
    create(fx, "j1", {"a"});
    REQUIRE(claim(fx, "j1", "a", 0, "x1").has_value());

    const std::string at_bound = "match|" + std::string(kMaxMatchRowBytes - 6, 'x');
    const std::string over = at_bound + "x";
    REQUIRE(at_bound.size() == kMaxMatchRowBytes);

    // Refused whole: not applied, not a store failure, nothing stored, the device still waiting.
    const auto refused =
        fx.store().record_answer("j1", "a", "x1", answer("done"), {"match|small", over}, 1900);
    CHECK_FALSE(refused.applied);
    CHECK_FALSE(refused.failed);
    CHECK(match_count(fx, "j1", "a") == "0");
    CHECK(device(fx, "j1", "a").state == "in_flight");
    for (const char* reason : {"store_not_open", "pool_acquire_timeout", "query_error"})
        CHECK(metrics
                  .counter("yuzu_server_file_search_job_store_write_degrade_total",
                           {{"reason", reason}})
                  .value() == 0.0);

    const auto kept = fx.store().record_answer("j1", "a", "x1", answer("done"), {at_bound}, 1900);
    REQUIRE(kept.applied);
    CHECK(kept.matches == 1);
    CHECK(fx.scalar("SELECT octet_length(\"row\") FROM file_search_job_store.job_match") ==
          std::to_string(kMaxMatchRowBytes));
}

TEST_CASE("FileSearchJobStore prune: the first pass over data declines, the next deletes",
          "[pg][store][file_search_job]") {
    JobPg fx;
    yuzu::MetricsRegistry metrics;
    fx.store().set_metrics(&metrics);
    const std::int64_t now = db_now_ms(fx);
    bootstrap(fx, now);
    start_job(fx, "old", {"a", "b"}, now - 200 * kDayMs);
    settle(fx, "old", "a", now - 91 * kDayMs, {"match|1", "match|2"});
    settle(fx, "old", "b", now - 89 * kDayMs, {"match|3", "match|4"});

    // No anchor and something expired: the guard declines once and deletes nothing.
    CHECK(fx.store().run_retention_prune() == 0);
    CHECK(count_of(fx, "job_device") == "3");
    CHECK(count_of(fx, "job_match") == "4");

    // The device settled 91 days ago goes with its match rows; the one settled 89 days ago stays.
    CHECK(fx.store().run_retention_prune() == 1);
    CHECK(device_rows(fx, "old") == "1");
    CHECK(match_count(fx, "old", "a") == "0");
    CHECK(match_count(fx, "old", "b") == "2");
    CHECK(count_of(fx, "job_match") == "2");
    CHECK(fx.store().run_retention_prune() == 0); // nothing left to expire
    for (const char* reason : {"store_not_open", "pool_acquire_timeout", "query_error"})
        CHECK(metrics
                  .counter("yuzu_server_file_search_job_store_write_degrade_total",
                           {{"reason", reason}})
                  .value() == 0.0);
}

TEST_CASE("FileSearchJobStore prune: a terminal job row goes with its last device row",
          "[pg][store][file_search_job]") {
    JobPg fx;
    const std::int64_t now = db_now_ms(fx);
    bootstrap(fx, now);
    // All devices settled long ago: the job row leaves in the pass that deletes its last device.
    start_job(fx, "gone", {"a"}, now - 200 * kDayMs);
    end_job(fx, "gone", now - 91 * kDayMs);
    // One device is still inside the window: the job row stays until it goes too.
    start_job(fx, "stays", {"b", "c"}, now - 200 * kDayMs);
    settle(fx, "stays", "b", now - 91 * kDayMs);
    settle(fx, "stays", "c", now - 89 * kDayMs);
    end_job(fx, "stays", now - 88 * kDayMs, "complete");

    CHECK(fx.store().run_retention_prune() == 0);
    CHECK(fx.store().run_retention_prune() == 2);
    CHECK(job_rows(fx, "gone") == "0");
    CHECK(job_rows(fx, "stays") == "1");
    CHECK(device_rows(fx, "stays") == "1");
    CHECK(job_rows(fx, "survivor") == "1");
}

TEST_CASE("FileSearchJobStore prune: a pending or in-flight device and an active job stay",
          "[pg][store][file_search_job]") {
    JobPg fx;
    const std::int64_t now = db_now_ms(fx);
    bootstrap(fx, now);
    start_job(fx, "act", {"p", "f", "s"}, now - 200 * kDayMs);
    REQUIRE(claim(fx, "act", "f", 0, "xf").has_value());
    settle(fx, "act", "s", now - 91 * kDayMs, {"match|1"});

    CHECK(fx.store().run_retention_prune() == 0);
    // The settled row of an active job is deleted (the recorded residual); the pending and the
    // in-flight row, both stamped long ago, and the job row are not.
    CHECK(fx.store().run_retention_prune() == 1);
    CHECK(device_rows(fx, "act") == "2");
    CHECK(device(fx, "act", "p").state == "pending");
    CHECK(device(fx, "act", "f").state == "in_flight");
    CHECK(job_rows(fx, "act") == "1");
    CHECK(count_of(fx, "job_match") == "0");
}

TEST_CASE("FileSearchJobStore prune: a job row left without device rows leaves on an idle store",
          "[pg][store][file_search_job]") {
    JobPg fx;
    const std::int64_t now = db_now_ms(fx);
    bootstrap(fx, now);
    // Three running jobs each lose their only device row in one pass, and keep their job rows.
    start_job(fx, "a", {"d"}, now - 200 * kDayMs);
    start_job(fx, "c", {"d"}, now - 89 * kDayMs);
    start_job(fx, "d", {"d"}, now - 200 * kDayMs);
    for (const char* id : {"a", "c", "d"})
        settle(fx, id, "d", now - 91 * kDayMs);
    CHECK(fx.store().run_retention_prune() == 0);
    CHECK(fx.store().run_retention_prune() == 3);
    for (const char* id : {"a", "c", "d"}) {
        CHECK(device_rows(fx, id) == "0");
        CHECK(job_rows(fx, id) == "1");
    }

    // Jobs a and c end afterwards; d does not. No device row is expired now, and the next pass
    // still removes the old terminal job row, not the recent one and not the active one.
    end_job(fx, "a", now - kDayMs, "complete");
    end_job(fx, "c", now - kDayMs, "complete");
    CHECK(fx.store().run_retention_prune() == 0);
    CHECK(job_rows(fx, "a") == "0");
    CHECK(job_rows(fx, "c") == "1");
    CHECK(job_rows(fx, "d") == "1");
    CHECK(job_rows(fx, "survivor") == "1");
}

TEST_CASE("FileSearchJobStore prune: a pass deletes at most its cap of device rows",
          "[pg][store][file_search_job]") {
    JobPg fx;
    const std::int64_t now = db_now_ms(fx);
    bootstrap(fx, now);
    constexpr int kExpired = FileSearchJobStore::kPruneCapPerPass + 1;
    start_job(fx, "big", numbered("a", kExpired), now - 200 * kDayMs);
    end_job(fx, "big", now - 91 * kDayMs);

    CHECK(fx.store().run_retention_prune() == 0);
    CHECK(fx.store().run_retention_prune() == FileSearchJobStore::kPruneCapPerPass);
    CHECK(job_rows(fx, "big") == "1"); // one device row is left
    CHECK(fx.store().run_retention_prune() == 1);
    CHECK(job_rows(fx, "big") == "0");
    CHECK(device_rows(fx, "big") == "0");
}

TEST_CASE("FileSearchJobStore prune: a refused job delete undoes the pass and lowers the next",
          "[pg][store][file_search_job]") {
    JobPg fx;
    yuzu::MetricsRegistry metrics;
    fx.store().set_metrics(&metrics);
    const std::int64_t now = db_now_ms(fx);
    bootstrap(fx, now);
    CHECK(FileSearchJobStore::kPruneCapFloor == 10);
    // One ended job with 25 expired device rows, one of them holding two match rows.
    std::vector<std::string> agents = numbered("a", 25);
    start_job(fx, "j", agents, now - 200 * kDayMs);
    settle(fx, "j", agents.front(), now - 91 * kDayMs, {"match|1", "match|2"});
    end_job(fx, "j", now - 91 * kDayMs);
    CHECK(fx.store().run_retention_prune() == 0);

    fx.exec("CREATE FUNCTION file_search_job_store.refuse() RETURNS trigger LANGUAGE plpgsql AS "
            "$$ BEGIN RAISE EXCEPTION 'refused'; END $$; "
            "CREATE TRIGGER refuse BEFORE DELETE ON file_search_job_store.jobs "
            "FOR EACH ROW EXECUTE FUNCTION file_search_job_store.refuse()");
    const auto query_errors = [&] {
        return metrics
            .counter("yuzu_server_file_search_job_store_write_degrade_total",
                     {{"reason", "query_error"}})
            .value();
    };
    // The job statement fails, so the device delete and the cascade are undone with it.
    CHECK(fx.store().run_retention_prune() == -1);
    CHECK(query_errors() == 1.0);
    CHECK(device_rows(fx, "j") == "25");
    CHECK(match_count(fx, "j", agents.front()) == "2");
    CHECK(job_rows(fx, "j") == "1");

    // The next pass is the smallest, then each completed pass doubles it.
    fx.exec("DROP TRIGGER refuse ON file_search_job_store.jobs");
    CHECK(fx.store().run_retention_prune() == FileSearchJobStore::kPruneCapFloor);
    CHECK(job_rows(fx, "j") == "1");
    CHECK(fx.store().run_retention_prune() == 15);
    CHECK(job_rows(fx, "j") == "0");
    CHECK(match_count(fx, "j", agents.front()) == "0");
    CHECK(query_errors() == 1.0);
}

TEST_CASE("FileSearchJobStore prune: the settle index serves the prune's probe",
          "[pg][store][file_search_job]") {
    JobPg fx;
    create(fx, "j1", {"a", "b"});
    // As the guard's probe spells it. The planner switches are off so the plan shows which index
    // the statement can use, whatever the planner would choose on a two-row table.
    const std::string plan = fx.scalar(
        "SET enable_seqscan = off; SET enable_bitmapscan = off; "
        "EXPLAIN (FORMAT JSON) SELECT 1 FROM file_search_job_store.job_device WHERE " +
        std::string(FileSearchJobStore::kSettledAtExpr) + " < 0");
    CHECK(plan.find("job_device_settled_idx") != std::string::npos);
}

TEST_CASE("FileSearchJobStore decides the row cap from the rows it holds",
          "[pg][store][file_search_job]") {
    JobPg fx;
    create(fx, "j1", {"replay", "over", "full-cursor", "full-final"});
    for (const char* agent : {"replay", "over", "full-cursor", "full-final"})
        REQUIRE(claim(fx, "j1", agent, 0, std::string("x1-") + agent).has_value());

    // A replay after a cursor restart: 30 held + 5 new is 35, not capped.
    auto rows = numbered("match|", 30);
    REQUIRE(fx.store()
                .record_answer("j1", "replay", "x1-replay", answer("pending", "tok"), rows, 1900)
                .applied);
    REQUIRE(claim(fx, "j1", "replay", 1, "x2-replay").has_value());
    for (const auto& extra : numbered("match|new-", 5))
        rows.push_back(extra);
    const auto replayed =
        fx.store().record_answer("j1", "replay", "x2-replay", answer("pending", "tok"), rows, 1900);
    REQUIRE(replayed.applied);
    CHECK(replayed.matches == 35);
    CHECK(replayed.dropped == 0);
    CHECK(replayed.state == "pending");
    CHECK_FALSE(device(fx, "j1", "replay").row_capped);

    // A final answer with a 51st distinct row: capped, not done, in answer order.
    const auto over =
        fx.store().record_answer("j1", "over", "x1-over", answer("done"), numbered("match|", 51),
                                 1900);
    REQUIRE(over.applied);
    CHECK(over.matches == 50);
    CHECK(over.dropped == 1);
    CHECK(over.state == "capped");
    CHECK(device(fx, "j1", "over").row_capped);
    CHECK(match_count(fx, "j1", "over") == "50");
    CHECK(fx.scalar("SELECT \"row\" FROM file_search_job_store.job_match "
                    "WHERE agent_id = 'over' AND seq = 49") == "match|1049");

    // A full page with a cursor is still searched: nothing was dropped yet.
    const auto with_cursor = fx.store().record_answer("j1", "full-cursor", "x1-full-cursor",
                                                      answer("pending", "tok"),
                                                      numbered("match|", 50), 1900);
    REQUIRE(with_cursor.applied);
    CHECK(with_cursor.dropped == 0);
    CHECK(with_cursor.state == "pending");
    CHECK_FALSE(device(fx, "j1", "full-cursor").row_capped);

    const auto exact = fx.store().record_answer("j1", "full-final", "x1-full-final", answer("done"),
                                                numbered("match|", 50), 1900);
    REQUIRE(exact.applied);
    CHECK(exact.state == "done");
    CHECK_FALSE(device(fx, "j1", "full-final").row_capped);
}

TEST_CASE("FileSearchJobStore: a full device is searched to the end and remembers it was capped",
          "[pg][store][file_search_job]") {
    JobPg fx;
    create(fx, "j1", {"walks", "unknown", "failed"});
    for (const char* agent : {"walks", "unknown", "failed"}) {
        REQUIRE(claim(fx, "j1", agent, 0, std::string("x1-") + agent).has_value());
        // 51 distinct rows with a cursor: the 51st is dropped, the search goes on.
        const auto first = fx.store().record_answer("j1", agent, std::string("x1-") + agent,
                                                    answer("pending", "tok"),
                                                    numbered("match|", 51), 1900);
        REQUIRE(first.applied);
        CHECK(first.state == "pending");
        CHECK(first.dropped == 1);
        CHECK(device(fx, "j1", agent).row_capped);
        CHECK(device(fx, "j1", agent).cursor == "tok");
        REQUIRE(claim(fx, "j1", agent, 1, std::string("x2-") + agent).has_value());
    }

    // The last slice adds nothing: the flag holds and the finished device reads `capped`.
    const auto finished =
        fx.store().record_answer("j1", "walks", "x2-walks", answer("done"), {}, 1900);
    REQUIRE(finished.applied);
    CHECK(finished.state == "capped");
    CHECK(finished.dropped == 0);
    CHECK(finished.matches == FileSearchJobStore::kMaxMatchRows);
    CHECK(device(fx, "j1", "walks").row_capped);

    // A search that did not finish keeps its own state and the flag.
    for (const char* state : {"unknown", "failed"}) {
        const auto r = fx.store().record_answer("j1", state, std::string("x2-") + state,
                                                answer(state), {}, 1900);
        REQUIRE(r.applied);
        CHECK(r.state == state);
        CHECK(device(fx, "j1", state).row_capped);
        CHECK(match_count(fx, "j1", state) == "50");
    }

    // What the device says it covered is kept as reported, whether or not rows were dropped.
    create(fx, "j2", {"over", "under"});
    for (const char* agent : {"over", "under"}) {
        REQUIRE(claim(fx, "j2", agent, 0, std::string("y-") + agent).has_value());
        auto update = answer("done");
        update.coverage = "partial";
        const auto stored = fx.store().record_answer(
            "j2", agent, std::string("y-") + agent, update,
            numbered("match|", agent == std::string_view("over") ? 51 : 1), 1900);
        REQUIRE(stored.applied);
    }
    CHECK(device(fx, "j2", "over").row_capped);
    CHECK_FALSE(device(fx, "j2", "under").row_capped);
    CHECK(device(fx, "j2", "over").coverage == "partial");
    CHECK(device(fx, "j2", "under").coverage == "partial");
}

TEST_CASE("FileSearchJobStore: a failure between two writes undoes them all",
          "[pg][store][file_search_job]") {
    JobPg fx;
    create(fx, "j1", {"a", "b"});
    REQUIRE(claim(fx, "j1", "a", 0, "x1").has_value());

    // Fails every write that CHANGES a device's state. In record_answer that comes
    // after the cursor update and the match insert; in finish_job, after the job
    // update. State is read back on a second connection.
    fx.scalar("CREATE FUNCTION file_search_job_store.fault() RETURNS trigger LANGUAGE plpgsql "
              "AS $$ BEGIN RAISE EXCEPTION 'injected fault'; END $$");
    fx.scalar("CREATE TRIGGER fault BEFORE UPDATE ON file_search_job_store.job_device "
              "FOR EACH ROW WHEN (NEW.state IS DISTINCT FROM OLD.state) "
              "EXECUTE FUNCTION file_search_job_store.fault()");
    const auto job_row = [&] {
        return fx.scalar("SELECT concat_ws('|', status, reason, completed_at_ms) "
                         "FROM file_search_job_store.jobs WHERE job_id = 'j1'");
    };
    const auto device_rows = [&] {
        return fx.scalar("SELECT string_agg(concat_ws('|', agent_id, state, cursor, coverage, "
                         "matches), ';' ORDER BY agent_id) "
                         "FROM file_search_job_store.job_device WHERE job_id = 'j1'");
    };
    const auto record = [&] {
        return fx.store().record_answer("j1", "a", "x1", answer("done", "tok"), {"match|1"}, 1900);
    };

    const auto faulted = record();
    CHECK_FALSE(faulted.applied);
    CHECK(faulted.failed); // the store could not write it, which is not a guarded miss
    CHECK(match_count(fx, "j1", "a") == "0");
    CHECK(device_rows() == "a|in_flight|||0;b|pending|||0");

    CHECK_FALSE(fx.store().finish_job("j1", "canary", "failed", "x", 5000));
    CHECK(job_row() == "canary||0");
    CHECK(device_rows() == "a|in_flight|||0;b|pending|||0");

    // Without the fault the same calls succeed.
    fx.scalar("DROP TRIGGER fault ON file_search_job_store.job_device");
    CHECK(record().applied);
    CHECK(match_count(fx, "j1", "a") == "1");
    CHECK(device_rows() == "a|done|tok|complete|1;b|pending|||0");
    CHECK(fx.store().finish_job("j1", "canary", "failed", "x", 5000));
    CHECK(job_row() == "failed|x|5000");
    CHECK(device_rows() == "a|done|tok|complete|1;b|unknown|||0");
}

TEST_CASE("FileSearchJobStore: a finished job holds no admission capacity",
          "[pg][store][file_search_job]") {
    JobPg fx;
    create(fx, "j1", numbered("a", 5));
    for (const auto& agent : numbered("a", 3))
        REQUIRE(claim(fx, "j1", agent, 0, "x-" + agent).has_value());
    CHECK(fx.store().count_in_flight() == 3);

    REQUIRE(fx.store().finish_job("j1", "canary", "failed", "canary_no_answer", 9000));
    CHECK(fx.store().count_in_flight() == 0);
    const auto unknown = fx.store().list_devices("j1", "unknown", 100);
    REQUIRE(unknown.has_value());
    CHECK(unknown->size() == 5);
    for (const auto& d : *unknown)
        CHECK(d.reason == "job_failed");

    const auto late =
        fx.store().record_answer("j1", "a1000", "x-a1000", answer("done"), {"match|late"}, 1900);
    CHECK_FALSE(late.applied);
    CHECK(match_count(fx, "j1", "a1000") == "0");
    CHECK(device(fx, "j1", "a1000").state == "unknown");

    const auto next = numbered("b", 100);
    create(fx, "j2", next);
    for (const auto& agent : next)
        REQUIRE(claim(fx, "j2", agent, 0, "y-" + agent).has_value());
    CHECK(fx.store().count_in_flight() == 100);
}

TEST_CASE("FileSearchJobStore get_job_by_approval is owner-scoped and an empty id matches nothing",
          "[pg][store][file_search_job]") {
    JobPg fx;
    yuzu::MetricsRegistry metrics;
    fx.store().set_metrics(&metrics);
    const auto read_degrades = [&] {
        double n = 0;
        for (const char* reason : {"store_not_open", "pool_acquire_timeout", "query_error"})
            n += metrics
                     .counter("yuzu_server_file_search_job_store_read_degrade_total",
                              {{"reason", reason}})
                     .value();
        return n;
    };
    auto approved = make_job("j1", "alice");
    approved.status = "running";
    approved.approval_id = "ticket-1";
    REQUIRE(fx.store().create_job(approved, {"a"}, {}) == CreateResult::created);
    // A job an administrator ran on that role stores no approval id.
    auto plain = make_job("p1", "alice");
    plain.status = "running";
    REQUIRE(fx.store().create_job(plain, {"b"}, {}) == CreateResult::created);

    const auto mine = fx.store().get_job_by_approval("ticket-1", "alice");
    REQUIRE(mine.has_value());
    REQUIRE(mine->has_value());
    CHECK((*mine)->job_id == "j1");

    const auto other = fx.store().get_job_by_approval("ticket-1", "bob");
    REQUIRE(other.has_value());
    CHECK_FALSE(other->has_value()); // another creator's job reads as absent
    const auto unknown = fx.store().get_job_by_approval("ticket-2", "alice");
    REQUIRE(unknown.has_value());
    CHECK_FALSE(unknown->has_value());

    // The empty id would match every plain job of the creator: it answers empty and asks nothing.
    const auto none = fx.store().get_job_by_approval("", "alice");
    REQUIRE(none.has_value());
    CHECK_FALSE(none->has_value());
    CHECK(read_degrades() == 0.0); // a miss is never a degrade
}

TEST_CASE("FileSearchJobStore get_job_view reads the job and its six device counts together",
          "[pg][store][file_search_job]") {
    JobPg fx;
    const auto agents = numbered("a", 6);
    create(fx, "j1", agents);
    const auto view = [&](const std::string& id) {
        const auto v = fx.store().get_job_view(id);
        REQUIRE(v.has_value());
        REQUIRE(v->has_value());
        return **v;
    };
    const auto sum = [](const FileSearchJobStore::DeviceCounts& d) {
        return d.pending + d.in_flight + d.done + d.capped + d.unknown + d.failed;
    };

    const auto fresh = view("j1");
    CHECK(fresh.job.job_id == "j1");
    CHECK(fresh.job.status == "canary");
    CHECK(fresh.devices.pending == 6);
    CHECK(sum(fresh.devices) == 6);

    // Five claims: one device stays pending, five are in flight.
    for (std::size_t i = 0; i < 5; ++i)
        REQUIRE(claim(fx, "j1", agents[i], 0, "x-" + agents[i]).has_value());
    const auto claimed = view("j1");
    CHECK(claimed.job.status == "canary");
    CHECK(claimed.devices.pending == 1);
    CHECK(claimed.devices.in_flight == 5);

    // Four answers settle four of the six states; the fifth device stays in flight.
    const auto settle_as = [&](std::size_t i, const std::string& state,
                               const std::vector<std::string>& rows = {}) {
        const auto& a = agents[i];
        return fx.store().record_answer("j1", a, "x-" + a, answer(state), rows, 2000);
    };
    CHECK(settle_as(0, "done").applied);
    CHECK(settle_as(1, "unknown").applied);
    CHECK(settle_as(2, "failed").applied);
    std::vector<std::string> too_many;
    for (int i = 0; i <= FileSearchJobStore::kMaxMatchRows; ++i)
        too_many.push_back("match|row" + std::to_string(i));
    const auto capped = settle_as(3, "done", too_many);
    REQUIRE(capped.applied);
    REQUIRE(capped.state == "capped");

    const auto settled = view("j1");
    CHECK(settled.devices.pending == 1);
    CHECK(settled.devices.in_flight == 1);
    CHECK(settled.devices.done == 1);
    CHECK(settled.devices.capped == 1);
    CHECK(settled.devices.unknown == 1);
    CHECK(settled.devices.failed == 1);
    CHECK(sum(settled.devices) == 6);

    // finish_job moves the job and its devices in one transaction, and the one statement sees
    // either both before it or both after it: an ended status with nothing pending or in flight.
    REQUIRE(fx.store().finish_job("j1", "canary", "cancelled", "r", 9000));
    const auto ended = view("j1");
    CHECK(ended.job.status == "cancelled");
    CHECK(ended.job.completed_at_ms == 9000);
    CHECK(ended.devices.pending == 0);
    CHECK(ended.devices.in_flight == 0);
    CHECK(ended.devices.unknown == 3); // the answered one and the two the end swept
    CHECK(ended.devices.done == 1);
    CHECK(ended.devices.capped == 1);
    CHECK(ended.devices.failed == 1);
    CHECK(sum(ended.devices) == 6);
}

TEST_CASE("FileSearchJobStore get_job_view: a job with no device rows reads all zero and an unknown id "
          "reads no job",
          "[pg][store][file_search_job]") {
    JobPg fx;
    create(fx, "j1", {"a"});
    REQUIRE(fx.store().finish_job("j1", "canary", "cancelled", "r", 5000));
    fx.exec("DELETE FROM file_search_job_store.job_device WHERE job_id = 'j1'");

    const auto empty = fx.store().get_job_view("j1");
    REQUIRE(empty.has_value());
    REQUIRE(empty->has_value());
    const auto& d = (*empty)->devices;
    CHECK(d.pending == 0);
    CHECK(d.in_flight == 0);
    CHECK(d.done == 0);
    CHECK(d.capped == 0);
    CHECK(d.unknown == 0);
    CHECK(d.failed == 0);

    const auto missing = fx.store().get_job_view("nope");
    REQUIRE(missing.has_value());
    CHECK_FALSE(missing->has_value());
}

TEST_CASE("FileSearchJobStore: the approval and view reads of a closed store fail and count "
          "store_not_open",
          "[pg][store][file_search_job]") {
    PgPool pool{{.conninfo = "host=127.0.0.1 port=1 dbname=nowhere connect_timeout=1", .size = 1}};
    FileSearchJobStore store{pool};
    yuzu::MetricsRegistry metrics;
    store.set_metrics(&metrics);
    const auto not_open = [&] {
        return metrics
            .counter("yuzu_server_file_search_job_store_read_degrade_total",
                     {{"reason", "store_not_open"}})
            .value();
    };
    CHECK_FALSE(store.get_job_by_approval("ticket-1", "alice").has_value());
    CHECK(not_open() == 1.0);
    CHECK_FALSE(store.get_job_view("j").has_value());
    CHECK(not_open() == 2.0);
    // The empty id asks nothing, so a closed store has nothing to count for it.
    const auto none = store.get_job_by_approval("", "alice");
    REQUIRE(none.has_value());
    CHECK_FALSE(none->has_value());
    CHECK(not_open() == 2.0);
}

// ---- read_results_page: the one reader of job_match ----

namespace {

using ResultsPage = FileSearchJobStore::ResultsPage;
using ResultsCursor = FileSearchJobStore::ResultsCursor;
/// (agent_id, seq) of each entry: -1 is a device with no match row.
using EntryKeys = std::vector<std::pair<std::string, int>>;

constexpr std::size_t kCapBytes = 4'194'304;

/// `rows` distinct match rows of `size` bytes each, spelled from the agent and the index.
std::vector<std::string> match_rows(const std::string& agent, int rows, std::size_t size = 0) {
    std::vector<std::string> out;
    for (int i = 0; i < rows; ++i) {
        std::string row = "match|" + agent + "|" + std::to_string(i);
        if (row.size() < size)
            row.append(size - row.size(), 'x');
        out.push_back(std::move(row));
    }
    return out;
}

/// A running job over `agents`; the agent at index i holds `rows[i]` stored matches (0 = none, and
/// the device stays pending). Returns the agents' (agent, seq) entry list in the order a read
/// serves it.
EntryKeys seed_results(JobPg& fx, const std::string& job_id, const std::vector<std::string>& agents,
                       const std::vector<int>& rows, std::size_t row_size = 0) {
    start_job(fx, job_id, agents, 1000);
    EntryKeys expected;
    for (std::size_t i = 0; i < agents.size(); ++i) {
        if (rows[i] == 0) {
            expected.emplace_back(agents[i], -1);
            continue;
        }
        settle(fx, job_id, agents[i], 2000, match_rows(agents[i], rows[i], row_size));
        for (int s = 0; s < rows[i]; ++s)
            expected.emplace_back(agents[i], s);
    }
    return expected;
}

EntryKeys keys_of(const ResultsPage& page) {
    EntryKeys out;
    for (const auto& e : page.entries)
        out.emplace_back(e.agent_id, e.seq);
    return out;
}

/// Reads a job page by page, each page resumed after the last entry of the one before, to the page
/// that says `more` is false. `pages` gets each page's size and `more`.
EntryKeys walk_results(JobPg& fx, const std::string& job_id, int limit, std::size_t cap,
                       std::vector<std::pair<std::size_t, bool>>* pages = nullptr) {
    EntryKeys all;
    std::optional<ResultsCursor> after;
    for (int guard = 0; guard < 5000; ++guard) {
        const auto page = fx.store().read_results_page(job_id, after, limit, cap, std::nullopt);
        REQUIRE(page.has_value());
        const EntryKeys got = keys_of(*page);
        all.insert(all.end(), got.begin(), got.end());
        if (pages != nullptr)
            pages->emplace_back(page->entries.size(), page->more);
        if (!page->more)
            return all;
        REQUIRE_FALSE(page->entries.empty());
        after = ResultsCursor{page->entries.back().agent_id, page->entries.back().seq};
    }
    FAIL("a results walk did not end");
    return all;
}

using DeviceScope = yuzu::server::authz::VisibleSet;

DeviceScope scope_of(const std::vector<std::string>& ids) {
    return DeviceScope{std::unordered_set<std::string>(ids.begin(), ids.end())};
}

} // namespace

TEST_CASE("FileSearchJobStore read_results_page: a device scope holds the page, the cursor and "
          "`more` inside it",
          "[pg][store][file_search_job]") {
    JobPg fx;
    const auto agents = numbered("a", 4);
    const EntryKeys all = seed_results(fx, "j1", agents, {2, 2, 2, 2});

    // nullopt reads every device.
    const auto every =
        fx.store().read_results_page("j1", std::nullopt, 100, kCapBytes, std::nullopt);
    REQUIRE(every.has_value());
    CHECK(keys_of(*every) == all);

    // An engaged scope returns only its devices, and `more` is computed inside it.
    const DeviceScope scope = scope_of({agents[1], agents[3]});
    const auto first = fx.store().read_results_page("j1", std::nullopt, 3, kCapBytes, scope);
    REQUIRE(first.has_value());
    CHECK(keys_of(*first) == EntryKeys{{agents[1], 0}, {agents[1], 1}, {agents[3], 0}});
    CHECK(first->more);
    const auto second =
        fx.store().read_results_page("j1", ResultsCursor{agents[3], 0}, 3, kCapBytes, scope);
    REQUIRE(second.has_value());
    CHECK(keys_of(*second) == EntryKeys{{agents[3], 1}});
    CHECK_FALSE(second->more);

    // A cursor on a device outside the scope resumes at the next device inside it.
    const auto outside =
        fx.store().read_results_page("j1", ResultsCursor{agents[2], 0}, 10, kCapBytes, scope);
    REQUIRE(outside.has_value());
    CHECK(keys_of(*outside) == EntryKeys{{agents[3], 0}, {agents[3], 1}});

    // Visible to no one: an empty page.
    const auto none = fx.store().read_results_page("j1", std::nullopt, 10, kCapBytes,
                                                   yuzu::server::authz::deny_all());
    REQUIRE(none.has_value());
    CHECK(none->entries.empty());
    CHECK_FALSE(none->more);
}

TEST_CASE(
    "FileSearchJobStore read_results_page: the byte cap cuts a scoped page as it cuts any page",
    "[pg][store][file_search_job]") {
    JobPg fx;
    const auto agents = numbered("a", 2);
    seed_results(fx, "j1", agents, {3, 3}, kMaxMatchRowBytes / 2);
    const auto cut = fx.store().read_results_page("j1", std::nullopt, 100, kMaxMatchRowBytes,
                                                  scope_of({agents[1]}));
    REQUIRE(cut.has_value());
    CHECK(keys_of(*cut) == EntryKeys{{agents[1], 0}, {agents[1], 1}});
    CHECK(cut->more);
}

TEST_CASE("FileSearchJobStore read_results_page: a default page of 200 and a page of 1000, then the rest",
          "[pg][store][file_search_job]") {
    JobPg fx;
    const auto small = numbered("a", 201);
    seed_results(fx, "j200", small, std::vector<int>(small.size(), 0));
    const auto first =
        fx.store().read_results_page("j200", std::nullopt, 200, kCapBytes, std::nullopt);
    REQUIRE(first.has_value());
    CHECK(first->entries.size() == 200);
    CHECK(first->more);
    const auto second = fx.store().read_results_page(
        "j200", ResultsCursor{first->entries.back().agent_id, first->entries.back().seq}, 200,
        kCapBytes, std::nullopt);
    REQUIRE(second.has_value());
    CHECK(second->entries.size() == 1);
    CHECK_FALSE(second->more);

    const auto large = numbered("b", 1001);
    seed_results(fx, "j1000", large, std::vector<int>(large.size(), 0));
    const auto big =
        fx.store().read_results_page("j1000", std::nullopt, 1000, kCapBytes, std::nullopt);
    REQUIRE(big.has_value());
    CHECK(big->entries.size() == 1000);
    CHECK(big->more);
    const auto rest = fx.store().read_results_page(
        "j1000", ResultsCursor{big->entries.back().agent_id, big->entries.back().seq}, 1000,
        kCapBytes, std::nullopt);
    REQUIRE(rest.has_value());
    CHECK(rest->entries.size() == 1);
    CHECK_FALSE(rest->more);
}

TEST_CASE("FileSearchJobStore read_results_page: a resume after an exhausted device loses nothing",
          "[pg][store][file_search_job]") {
    JobPg fx;
    SECTION("three devices with no match row, one entry a page") {
        const auto agents = numbered("a", 3);
        const EntryKeys expected = seed_results(fx, "j1", agents, {0, 0, 0});
        std::vector<std::pair<std::size_t, bool>> pages;
        CHECK(walk_results(fx, "j1", 1, kCapBytes, &pages) == expected);
        REQUIRE(pages.size() == 3);
        CHECK(pages[0] == std::make_pair(std::size_t{1}, true));
        CHECK(pages[1] == std::make_pair(std::size_t{1}, true));
        CHECK(pages[2] == std::make_pair(std::size_t{1}, false));
    }
    SECTION("three devices with one match row each, one entry a page") {
        const auto agents = numbered("a", 3);
        const EntryKeys expected = seed_results(fx, "j1", agents, {1, 1, 1});
        std::vector<std::pair<std::size_t, bool>> pages;
        CHECK(walk_results(fx, "j1", 1, kCapBytes, &pages) == expected);
        REQUIRE(pages.size() == 3);
        CHECK(pages[0].second);
        CHECK(pages[1].second);
        CHECK_FALSE(pages[2].second);
    }
}

TEST_CASE("FileSearchJobStore read_results_page: a walk to the end at every limit serves each entry once",
          "[pg][store][file_search_job]") {
    JobPg fx;
    const auto agents = numbered("a", 7);
    const EntryKeys expected = seed_results(fx, "j1", agents, {0, 1, 3, 0, 2, 0, 1});
    REQUIRE(expected.size() == 10);
    for (const int limit : {1, 2, 3, 200}) {
        INFO("limit " << limit);
        std::vector<std::pair<std::size_t, bool>> pages;
        CHECK(walk_results(fx, "j1", limit, kCapBytes, &pages) == expected);
        for (std::size_t i = 0; i + 1 < pages.size(); ++i)
            CHECK(pages[i].second);
        CHECK_FALSE(pages.back().second);
    }
}

TEST_CASE("FileSearchJobStore read_results_page: the byte cap cuts a page and loses nothing",
          "[pg][store][file_search_job]") {
    JobPg fx;
    const auto agents = numbered("a", 3);
    const EntryKeys expected = seed_results(fx, "j1", agents, {10, 10, 10}, 190'000);
    const auto first =
        fx.store().read_results_page("j1", std::nullopt, 1000, kCapBytes, std::nullopt);
    REQUIRE(first.has_value());
    CHECK(first->entries.size() == 22);
    CHECK(first->more);
    const auto second = fx.store().read_results_page(
        "j1", ResultsCursor{first->entries.back().agent_id, first->entries.back().seq}, 1000,
        kCapBytes, std::nullopt);
    REQUIRE(second.has_value());
    CHECK(second->entries.size() == 8);
    CHECK_FALSE(second->more);
    CHECK(walk_results(fx, "j1", 1000, kCapBytes) == expected);
}

TEST_CASE("FileSearchJobStore read_results_page: a byte cap below one row still serves the first entry",
          "[pg][store][file_search_job]") {
    JobPg fx;
    const auto agents = numbered("a", 3);
    // One 190,000-byte row each: with a cap of 1 the raised cap (one row's bound) fits the first
    // row and not the second, so a page of any limit serves one entry and says there is more.
    const EntryKeys expected = seed_results(fx, "j1", agents, {1, 1, 1}, 190'000);
    const auto first = fx.store().read_results_page("j1", std::nullopt, 1000, 1, std::nullopt);
    REQUIRE(first.has_value());
    CHECK(first->entries.size() == 1);
    CHECK(first->more);
    std::vector<std::pair<std::size_t, bool>> pages;
    CHECK(walk_results(fx, "j1", 1000, 1, &pages) == expected);
    REQUIRE(pages.size() == 3);
    CHECK(pages[0] == std::make_pair(std::size_t{1}, true));
    CHECK(pages[1] == std::make_pair(std::size_t{1}, true));
    CHECK(pages[2] == std::make_pair(std::size_t{1}, false));
}

TEST_CASE("FileSearchJobStore read_results_page: an entry carries its device's verdict, once for a device "
          "with no match row",
          "[pg][store][file_search_job]") {
    JobPg fx;
    start_job(fx, "j1", {"a", "b"}, 1000);
    REQUIRE(claim(fx, "j1", "a", 0, "x-a").has_value());
    REQUIRE(fx.store()
                .record_answer("j1", "a", "x-a", {"failed", "", 0, 0, "partial", "root_not_found", 0},
                               {}, 2000)
                .applied);
    settle(fx, "j1", "b", 2000, match_rows("b", 2));

    const auto page =
        fx.store().read_results_page("j1", std::nullopt, 200, kCapBytes, std::nullopt);
    REQUIRE(page.has_value());
    REQUIRE(page->entries.size() == 3);
    CHECK(page->entries[0].agent_id == "a");
    CHECK(page->entries[0].state == "failed");
    CHECK(page->entries[0].reason == "root_not_found");
    CHECK(page->entries[0].coverage == "partial");
    CHECK(page->entries[0].seq == -1);
    CHECK(page->entries[0].row.empty());
    CHECK(page->entries[1].agent_id == "b");
    CHECK(page->entries[1].state == "done");
    CHECK(page->entries[1].matches == 2);
    CHECK(page->entries[1].seq == 0);
    CHECK(page->entries[1].row == "match|b|0");
    CHECK(page->entries[2].seq == 1);
    CHECK(page->entries[2].state == "done");
}

TEST_CASE("FileSearchJobStore read_results_page: a cursor resumes inside a device and past a deleted one",
          "[pg][store][file_search_job]") {
    JobPg fx;
    const auto agents = numbered("a", 3);
    seed_results(fx, "j1", agents, {8, 2, 2});

    SECTION("mid-device resume returns the rows after the cursor with the same verdict") {
        const auto page = fx.store().read_results_page("j1", ResultsCursor{agents[0], 4}, 200,
                                                       kCapBytes, std::nullopt);
        REQUIRE(page.has_value());
        REQUIRE(page->entries.size() == 3 + 4);
        for (int i = 0; i < 3; ++i) {
            CHECK(page->entries[static_cast<std::size_t>(i)].agent_id == agents[0]);
            CHECK(page->entries[static_cast<std::size_t>(i)].seq == 5 + i);
            CHECK(page->entries[static_cast<std::size_t>(i)].state == "done");
            CHECK(page->entries[static_cast<std::size_t>(i)].matches == 8);
        }
        CHECK(page->entries[3].agent_id == agents[1]);
        CHECK(page->entries[3].seq == 0);
    }
    SECTION("a cursor naming a device deleted since resumes at the next agent id") {
        fx.exec("DELETE FROM file_search_job_store.job_device WHERE job_id = 'j1' AND agent_id = '" +
                agents[1] + "'");
        const auto page = fx.store().read_results_page("j1", ResultsCursor{agents[1], 0}, 200,
                                                       kCapBytes, std::nullopt);
        REQUIRE(page.has_value());
        REQUIRE(page->entries.size() == 2);
        CHECK(page->entries[0].agent_id == agents[2]);
        CHECK(page->entries[0].seq == 0);
        CHECK_FALSE(page->more);
    }
    SECTION("a cursor at the last row of the last device is an empty page, not a fault") {
        const auto page = fx.store().read_results_page("j1", ResultsCursor{agents[2], 1}, 200,
                                                       kCapBytes, std::nullopt);
        REQUIRE(page.has_value());
        CHECK(page->entries.empty());
        CHECK_FALSE(page->more);
    }
}

TEST_CASE("FileSearchJobStore read_results_page: a long device reason is cut to 256 characters, and an "
          "unknown job reads an empty page",
          "[pg][store][file_search_job]") {
    JobPg fx;
    REQUIRE(fx.scalar("SHOW server_encoding") == "UTF8");
    start_job(fx, "j1", {"a"}, 1000);
    REQUIRE(claim(fx, "j1", "a", 0, "x-a").has_value());
    std::string reason;
    for (int i = 0; i < 300; ++i)
        reason += "\xC3\xA9"; // e acute: two bytes, one character
    REQUIRE(fx.store()
                .record_answer("j1", "a", "x-a", {"failed", "", 0, 0, "", reason, 0}, {}, 2000)
                .applied);
    const auto page =
        fx.store().read_results_page("j1", std::nullopt, 200, kCapBytes, std::nullopt);
    REQUIRE(page.has_value());
    REQUIRE(page->entries.size() == 1);
    CHECK(page->entries[0].reason.size() == 512);
    CHECK(page->entries[0].reason.substr(0, 4) == "\xC3\xA9\xC3\xA9");

    const auto none =
        fx.store().read_results_page("nope", std::nullopt, 200, kCapBytes, std::nullopt);
    REQUIRE(none.has_value());
    CHECK(none->entries.empty());
    CHECK_FALSE(none->more);
}

TEST_CASE("FileSearchJobStore read_results_page: a read that could not answer is a counted fault, never an "
          "empty page",
          "[pg][store][file_search_job]") {
    SECTION("a closed store") {
        PgPool pool{{.conninfo = "host=127.0.0.1 port=1 dbname=nowhere connect_timeout=1", .size = 1}};
        FileSearchJobStore store{pool};
        yuzu::MetricsRegistry metrics;
        store.set_metrics(&metrics);
        const auto page = store.read_results_page("j", std::nullopt, 10, kCapBytes, std::nullopt);
        REQUIRE_FALSE(page.has_value());
        CHECK(page.error() == FileSearchJobStore::StoreReadError::store_not_open);
        CHECK(metrics
                  .counter("yuzu_server_file_search_job_store_read_degrade_total",
                           {{"reason", "store_not_open"}})
                  .value() == 1.0);
    }
    SECTION("an open store") {
        JobPg fx;
        yuzu::MetricsRegistry metrics;
        fx.store().set_metrics(&metrics);
        const auto reads = [&](const char* reason) {
            return metrics
                .counter("yuzu_server_file_search_job_store_read_degrade_total",
                         {{"reason", reason}})
                .value();
        };
        const auto empty =
            fx.store().read_results_page("j", std::nullopt, 10, kCapBytes, std::nullopt);
        REQUIRE(empty.has_value());
        CHECK(reads("store_not_open") + reads("pool_acquire_timeout") + reads("query_error") == 0.0);

        {
            auto lease1 = fx.pool().try_acquire_for(std::chrono::milliseconds(1000));
            auto lease2 = fx.pool().try_acquire_for(std::chrono::milliseconds(1000));
            auto lease3 = fx.pool().try_acquire_for(std::chrono::milliseconds(1000));
            auto lease4 = fx.pool().try_acquire_for(std::chrono::milliseconds(1000));
            REQUIRE((lease1 && lease2 && lease3 && lease4));
            const auto held =
                fx.store().read_results_page("j", std::nullopt, 10, kCapBytes, std::nullopt);
            REQUIRE_FALSE(held.has_value());
            CHECK(held.error() == FileSearchJobStore::StoreReadError::pool_acquire_timeout);
            CHECK(reads("pool_acquire_timeout") == 1.0);
        }

        fx.exec("ALTER TABLE file_search_job_store.job_match RENAME TO job_match_moved");
        const auto broken =
            fx.store().read_results_page("j", std::nullopt, 10, kCapBytes, std::nullopt);
        REQUIRE_FALSE(broken.has_value());
        CHECK(broken.error() == FileSearchJobStore::StoreReadError::query_error);
        CHECK(reads("query_error") == 1.0);
    }
}

TEST_CASE("FileSearchJobStore read_results_page is one statement with the pinned candidate and entry limits",
          "[file_search_job][store]") {
#ifndef YUZU_SERVER_SRC_DIR
#error "YUZU_SERVER_SRC_DIR must be injected by tests/meson.build."
#endif
    std::ifstream in(std::filesystem::path(YUZU_SERVER_SRC_DIR) / "file_search_job_store.cpp",
                     std::ios::binary);
    REQUIRE(in.is_open());
    const std::string source{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    const std::string head = "FileSearchJobStore::read_results_page(";
    const auto start = source.find(head);
    REQUIRE(start != std::string::npos);
    REQUIRE(source.find(head, start + head.size()) == std::string::npos); // one definition
    const auto end = source.find("\n}\n", start); // a function ends at the first column-0 brace
    REQUIRE(end != std::string::npos);
    const std::string body = source.substr(start, end - start);
    std::size_t statements = 0;
    for (auto at = body.find("pg::exec_params("); at != std::string::npos;
         at = body.find("pg::exec_params(", at + 1))
        ++statements;
    CHECK(statements == 1);
    CHECK(body.find("LIMIT $4::int + 2") != std::string::npos); // device candidates
    CHECK(body.find("LIMIT $4::int + 1") != std::string::npos); // entries
}
