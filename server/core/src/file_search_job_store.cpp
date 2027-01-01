#include "file_search_job_store.hpp"

#include "file_search_job_rules.hpp"
#include "leader_elector.hpp"
#include "pg/pg_array.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_migration_runner.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "pg/pg_retention_guard.hpp"

#include <libpq-fe.h>
#include <spdlog/spdlog.h>
#include <yuzu/metrics.hpp>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <unordered_set>
#include <utility>

namespace yuzu::server {

namespace {

constexpr const char* kStoreName = "file_search_job_store";

constexpr std::chrono::milliseconds kWriteTimeout{3000};
constexpr std::chrono::milliseconds kReadTimeout{2000};

static_assert(FileSearchJobStore::kMaxMatchRows == 50,
              "migration 1 spells this number in the job_match.seq CHECK");
static_assert(file_search_job::kMaxMatchRowBytes == 196'608,
              "migration 3 spells this number in the job_match_row_bytes CHECK");
static_assert(file_search_job::kResultsReasonChars == 256,
              "the results page read spells this number in left(reason, 256)");
static_assert(file_search_job::kResultsMaxRows < 1'000'000,
              "the page read's limit is bound as an int and added to 2");
static_assert(FileSearchJobStore::kPruneCapPerPass == 5'000,
              "the job statement of the prune spells this number as its LIMIT");
static_assert(FileSearchJobStore::kRetentionWindowMs == 7'776'000'000LL,
              "the prune's every-pass job statement spells this window in milliseconds");

// The prune's job statement, spelled once and set in both optional slots of the shared guard
// (ClockGuardedPruneSpec::after_delete_sql and ::every_pass_sql). It removes a TERMINAL job row,
// created before the cutoff, that has no device row left, 5,000 at most. `$1` is the guard's bound
// value: the delete's own cutoff in the first slot, the pass's clock reading in the second (so the
// second spells the window itself). Compile-time text only.
//
// The outer DELETE does not repeat the subselect's condition, on purpose: nothing can make a
// selected row stop qualifying while the delete waits for a lock on it. `status` only ever moves
// from 'canary' to 'running' and from either to a terminal value, and a terminal job's status is
// never written again (`finish_job` refuses a terminal `expected_from`). `created_at_ms` is
// written once, by the insert. The job's `job_device` rows are inserted only in the transaction
// that inserts the job, so a committed job never gains one; deleting device rows can only help the
// NOT EXISTS. A new writer of any of those columns, or of device rows for an existing job, must
// revisit this.
#define YUZU_FS_JOB_PRUNE_SQL(CUTOFF)                                                             \
    "DELETE FROM file_search_job_store.jobs WHERE ctid IN ("                                      \
    "SELECT j.ctid FROM file_search_job_store.jobs j "                                            \
    "WHERE j.status IN ('complete','failed','cancelled') AND j.created_at_ms < " CUTOFF " "       \
    "AND NOT EXISTS (SELECT 1 FROM file_search_job_store.job_device d WHERE d.job_id = j.job_id) " \
    "LIMIT 5000)"
constexpr std::string_view kJobPruneAfterDeleteSql = YUZU_FS_JOB_PRUNE_SQL("$1::bigint");
constexpr std::string_view kJobPruneEveryPassSql =
    YUZU_FS_JOB_PRUNE_SQL("($1::bigint - 7776000000)");
#undef YUZU_FS_JOB_PRUNE_SQL

const std::vector<pg::PgMigration>& migrations() {
    // Unqualified DDL: the runner sets search_path to the store schema for the
    // migration txn. Runtime statements below schema-qualify explicitly.
    static const std::vector<pg::PgMigration> kMigrations = {
        {1, "CREATE TABLE jobs ("
            "  job_id             TEXT PRIMARY KEY,"
            "  created_by         TEXT NOT NULL,"
            "  root               TEXT NOT NULL,"
            "  pattern            TEXT NOT NULL,"
            "  kinds              TEXT NOT NULL,"
            "  confirmed          BOOLEAN NOT NULL,"
            "  status             TEXT NOT NULL CHECK (status IN"
            "                       ('canary','running','complete','failed','cancelled')),"
            "  reason             TEXT NOT NULL DEFAULT '',"
            "  total              INT NOT NULL,"
            "  created_at_ms      BIGINT NOT NULL,"
            "  canary_deadline_ms BIGINT NOT NULL,"
            "  deadline_at_ms     BIGINT NOT NULL,"
            "  completed_at_ms    BIGINT NOT NULL DEFAULT 0);"
            "CREATE INDEX jobs_active_idx ON jobs (created_at_ms, job_id)"
            "  WHERE status IN ('canary','running');"
            "CREATE TABLE job_device ("
            "  job_id           TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,"
            "  agent_id         TEXT NOT NULL,"
            "  canary           BOOLEAN NOT NULL,"
            "  state            TEXT NOT NULL DEFAULT 'pending' CHECK (state IN"
            "                     ('pending','in_flight','done','capped','unknown','failed')),"
            "  cursor           TEXT NOT NULL DEFAULT '',"
            "  slices           INT NOT NULL DEFAULT 0,"
            "  stalls           INT NOT NULL DEFAULT 0,"
            "  restarts         INT NOT NULL DEFAULT 0,"
            "  matches          INT NOT NULL DEFAULT 0,"
            "  row_capped       BOOLEAN NOT NULL DEFAULT FALSE,"
            "  coverage         TEXT NOT NULL DEFAULT '',"
            "  reason           TEXT NOT NULL DEFAULT '',"
            "  execution_id     TEXT NOT NULL DEFAULT '',"
            "  dispatched_at_ms BIGINT NOT NULL DEFAULT 0,"
            "  updated_at_ms    BIGINT NOT NULL DEFAULT 0,"
            "  PRIMARY KEY (job_id, agent_id));"
            "CREATE INDEX job_device_in_flight_idx ON job_device (job_id)"
            "  WHERE state = 'in_flight';"
            // "row" is never part of a key: a btree entry over about 2.7 KB is an error.
            "CREATE TABLE job_match ("
            "  job_id   TEXT NOT NULL,"
            "  agent_id TEXT NOT NULL,"
            "  seq      INT NOT NULL CHECK (seq >= 0 AND seq < 50),"
            "  \"row\"    TEXT NOT NULL,"
            "  row_md5  TEXT GENERATED ALWAYS AS (md5(\"row\")) STORED,"
            "  PRIMARY KEY (job_id, agent_id, seq),"
            "  FOREIGN KEY (job_id, agent_id) REFERENCES job_device (job_id, agent_id)"
            "    ON DELETE CASCADE);"},
        // Migration 2, additive: the state the busy bound (#9228) and the trial rules (#9235)
        // need, and the two indexes the bounded reads use. The trial deadline is unset until the
        // trial's first dispatch. The pending index carries the WHOLE order the ready read sorts
        // in: `create_job` gives every device of a job the same `updated_at_ms`, so an index that
        // stopped there would leave a whole new job to be sorted on every read.
        {2, "ALTER TABLE jobs ALTER COLUMN canary_deadline_ms DROP NOT NULL;"
            "ALTER TABLE job_device ADD COLUMN busy INT NOT NULL DEFAULT 0;"
            "CREATE INDEX job_device_pending_idx"
            "  ON job_device (job_id, updated_at_ms, canary DESC, agent_id)"
            "  WHERE state = 'pending';"
            "CREATE INDEX job_device_canary_idx ON job_device (job_id) WHERE canary;"},
        // Migration 3: one stored match row is at most kMaxMatchRowBytes bytes (the CHECK spells
        // the number; a static_assert above pins it).
        {3, "ALTER TABLE job_match DROP CONSTRAINT IF EXISTS job_match_row_bytes;"
            "ALTER TABLE job_match ADD CONSTRAINT job_match_row_bytes"
            "  CHECK (octet_length(\"row\") <= 196608);"},
        // Migration 4: no md5 column; a match row is compared whole.
        {4, "ALTER TABLE job_match DROP COLUMN IF EXISTS row_md5;"},
        // Migration 5: the retention prune's bookkeeping table and the index its probe uses. The
        // index is on the settle time of a settled device (kSettledAtExpr spells the same text).
        {5, "CREATE TABLE IF NOT EXISTS retention_meta ("
            "  key TEXT PRIMARY KEY, value TEXT NOT NULL);"
            "CREATE INDEX IF NOT EXISTS job_device_settled_idx ON job_device"
            "  ((CASE WHEN state IN ('done','capped','unknown','failed') THEN updated_at_ms END));"},
        // Migration 6, additive: the approval ticket a job runs under and the digest of its target
        // ids. An empty approval id is no approval, so the unique index covers non-empty ids only:
        // one ticket makes at most one job, by the database and not by the caller's care.
        {6, "ALTER TABLE jobs ADD COLUMN approval_id TEXT NOT NULL DEFAULT '';"
            "ALTER TABLE jobs ADD COLUMN targets_sha256 TEXT NOT NULL DEFAULT '';"
            "CREATE UNIQUE INDEX jobs_approval_idx ON jobs (approval_id)"
            "  WHERE approval_id <> '';"},
    };
    return kMigrations;
}

std::int64_t to_i64(const char* s) {
    if (s == nullptr || s[0] == '\0')
        return 0;
    return static_cast<std::int64_t>(std::strtoll(s, nullptr, 10));
}
int to_int(const char* s) {
    return static_cast<int>(to_i64(s));
}
bool to_bool(const char* s) {
    return s != nullptr && s[0] == 't';
}

// SQLSTATE only: a Postgres message can quote the failing row.
void log_failure(const char* op, const pg::PgResult& res) {
    const char* state = PQresultErrorField(res.get(), PG_DIAG_SQLSTATE);
    spdlog::warn("FileSearchJobStore::{}: query failed (sqlstate={})", op,
                 state != nullptr ? state : "none");
}

constexpr const char* kJobCols =
    "job_id, created_by, root, pattern, kinds, confirmed, status, reason, total, created_at_ms, "
    "canary_deadline_ms, deadline_at_ms, completed_at_ms, approval_id, targets_sha256";

/// The number of columns `kJobCols` names, and `read_job` reads.
constexpr int kJobColCount = 15;

FileSearchJobStore::JobRow read_job(PGresult* res, int i) {
    FileSearchJobStore::JobRow j;
    int c = 0;
    j.job_id = PQgetvalue(res, i, c++);
    j.created_by = PQgetvalue(res, i, c++);
    j.root = PQgetvalue(res, i, c++);
    j.pattern = PQgetvalue(res, i, c++);
    j.kinds = PQgetvalue(res, i, c++);
    j.confirmed = to_bool(PQgetvalue(res, i, c++));
    j.status = PQgetvalue(res, i, c++);
    j.reason = PQgetvalue(res, i, c++);
    j.total = to_int(PQgetvalue(res, i, c++));
    j.created_at_ms = to_i64(PQgetvalue(res, i, c++));
    // Unset (NULL) until the trial's first dispatch: 0 is a legal deadline, not "unset".
    if (!PQgetisnull(res, i, c))
        j.canary_deadline_ms = to_i64(PQgetvalue(res, i, c));
    ++c;
    j.deadline_at_ms = to_i64(PQgetvalue(res, i, c++));
    j.completed_at_ms = to_i64(PQgetvalue(res, i, c++));
    j.approval_id = PQgetvalue(res, i, c++);
    j.targets_sha256 = PQgetvalue(res, i, c++);
    return j;
}

constexpr const char* kDeviceCols =
    "agent_id, canary, state, cursor, slices, stalls, restarts, matches, row_capped, coverage, "
    "reason, execution_id, dispatched_at_ms, updated_at_ms, busy";

FileSearchJobStore::DeviceRow read_device(PGresult* res, int i) {
    FileSearchJobStore::DeviceRow d;
    int c = 0;
    d.agent_id = PQgetvalue(res, i, c++);
    d.canary = to_bool(PQgetvalue(res, i, c++));
    d.state = PQgetvalue(res, i, c++);
    d.cursor = PQgetvalue(res, i, c++);
    d.slices = to_int(PQgetvalue(res, i, c++));
    d.stalls = to_int(PQgetvalue(res, i, c++));
    d.restarts = to_int(PQgetvalue(res, i, c++));
    d.matches = to_int(PQgetvalue(res, i, c++));
    d.row_capped = to_bool(PQgetvalue(res, i, c++));
    d.coverage = PQgetvalue(res, i, c++);
    d.reason = PQgetvalue(res, i, c++);
    d.execution_id = PQgetvalue(res, i, c++);
    d.dispatched_at_ms = to_i64(PQgetvalue(res, i, c++));
    d.updated_at_ms = to_i64(PQgetvalue(res, i, c++));
    d.busy = to_int(PQgetvalue(res, i, c++));
    return d;
}

constexpr const char* kReadDegradeMetric = "yuzu_server_file_search_job_store_read_degrade_total";
constexpr const char* kWriteDegradeMetric = "yuzu_server_file_search_job_store_write_degrade_total";
constexpr const char* kReasonNotOpen = "store_not_open";
constexpr const char* kReasonPoolTimeout = "pool_acquire_timeout";
constexpr const char* kReasonQueryError = "query_error";
constexpr std::int64_t kDegradeWarnIntervalMs = 60'000;

} // namespace

void FileSearchJobStore::note_degrade(Dir dir, const char* reason) const {
    // A query error is already logged with its SQLSTATE where it happened. The others
    // warn at most once a minute: one held tick repeats them per store call, and the
    // counter below is the signal an operator alerts on.
    if (std::string_view(reason) != kReasonQueryError) {
        const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::steady_clock::now().time_since_epoch())
                             .count();
        auto prev = last_warn_ms_.load(std::memory_order_relaxed);
        if ((prev < 0 || now - prev >= kDegradeWarnIntervalMs) &&
            last_warn_ms_.compare_exchange_strong(prev, now, std::memory_order_relaxed))
            spdlog::warn("FileSearchJobStore: {} degraded (reason={}); further warnings for "
                         "this store are held back for a minute, the counter keeps counting",
                         dir == Dir::read ? "read" : "write", reason);
    }
    if (metrics_ != nullptr)
        metrics_
            ->counter(dir == Dir::read ? kReadDegradeMetric : kWriteDegradeMetric,
                      {{"reason", reason}})
            .increment();
}

bool FileSearchJobStore::checked(Dir dir, const char* op, const pg::PgResult& res) const {
    if (res.status() == PGRES_TUPLES_OK)
        return true;
    log_failure(op, res);
    note_degrade(dir, kReasonQueryError);
    return false;
}

bool FileSearchJobStore::changed(Dir dir, const char* op, const pg::PgResult& res) const {
    return checked(dir, op, res) && PQntuples(res.get()) > 0;
}

bool FileSearchJobStore::run_txn(const std::function<bool(PGconn*)>& body) {
    // The lease is taken here, not inside with_txn_for, so "no lease" is told apart from
    // "BEGIN refused": the pool returns false before calling the body for both.
    auto lease = pool_.try_acquire_for(kWriteTimeout);
    if (!lease) {
        note_degrade(Dir::write, kReasonPoolTimeout);
        return false;
    }
    bool began = false;
    bool body_ok = false;
    const bool committed = pool_.with_txn_on(std::move(lease), [&](PGconn* conn) -> bool {
        began = true;
        body_ok = body(conn);
        return body_ok;
    });
    // Not committed with no body run: BEGIN was refused. Not committed after the body
    // said true: the commit failed or the transaction had aborted. A body that said false
    // counted its own statement failure, or was a guarded miss.
    if (!committed && (!began || body_ok))
        note_degrade(Dir::write, kReasonQueryError);
    return committed;
}

FileSearchJobStore::FileSearchJobStore(pg::PgPool& pool) : pool_(pool) {
    auto lease = pool_.acquire();
    if (!lease) {
        spdlog::error("FileSearchJobStore: no database connection at construction ({}) — file "
                      "search jobs disabled",
                      pool_.last_error());
        return;
    }
    if (!pg::PgMigrationRunner::run(lease.get(), kStoreName, migrations())) {
        spdlog::error("FileSearchJobStore: schema migration failed — file search jobs disabled");
        return;
    }
    open_ = true;
}

FileSearchJobStore::CreateJobResult
FileSearchJobStore::create_job(const JobRow& job, const std::vector<std::string>& agent_ids,
                               const std::vector<std::string>& canary_ids) {
    if (!open_) {
        note_degrade(Dir::write, kReasonNotOpen);
        return CreateJobResult::error;
    }
    if (job.job_id.empty() || job.created_by.empty() || agent_ids.empty() ||
        (job.status != "canary" && job.status != "running"))
        return CreateJobResult::error;
    std::unordered_set<std::string_view> targets;
    targets.reserve(agent_ids.size());
    for (const auto& id : agent_ids) {
        // to_text_array DROPS a NUL byte, which would store a different agent id. A
        // repeat is refused here, so it is `error` at any size, ahead of the backstop.
        if (id.empty() || id.find('\0') != std::string::npos || !targets.insert(id).second)
            return CreateJobResult::error;
    }
    if (!std::ranges::all_of(canary_ids,
                             [&](const std::string& id) { return targets.contains(id); }))
        return CreateJobResult::error;
    // Creation backstop: no caller can create an unconfirmed job above the threshold.
    if (agent_ids.size() > file_search_job::kConfirmAbove && !job.confirmed)
        return CreateJobResult::confirmation_required;

    const std::vector<std::string_view> ids(agent_ids.begin(), agent_ids.end());
    const std::vector<std::string_view> canaries(canary_ids.begin(), canary_ids.end());
    bool approval_used = false;
    const bool ok = run_txn([&](PGconn* conn) -> bool {
        // ON CONFLICT names the approval index only: a repeated job id is still an error, and an
        // empty approval id never conflicts (the index covers non-empty ids). No row back is the
        // approval already held by another job: a refusal, with nothing written and no degrade.
        pg::PgResult r1 = pg::exec_params(
            conn,
            "INSERT INTO file_search_job_store.jobs "
            "(job_id, created_by, root, pattern, kinds, confirmed, status, total, created_at_ms, "
            " deadline_at_ms, approval_id, targets_sha256) "
            "VALUES ($1,$2,$3,$4,$5,$6::boolean,$7,$8::int,$9::bigint,$10::bigint,$11,$12) "
            "ON CONFLICT (approval_id) WHERE approval_id <> '' DO NOTHING "
            "RETURNING job_id",
            std::vector<std::string>{
                job.job_id, job.created_by, job.root, job.pattern, job.kinds,
                job.confirmed ? "true" : "false", job.status, std::to_string(agent_ids.size()),
                std::to_string(job.created_at_ms), std::to_string(job.deadline_at_ms),
                job.approval_id, job.targets_sha256});
        if (!checked(Dir::write, "create_job", r1))
            return false;
        if (PQntuples(r1.get()) == 0) {
            approval_used = true;
            return false;
        }
        const std::string canary_array = pg::to_text_array(canaries);
        for (std::size_t at = 0; at < ids.size(); at += kDeviceInsertChunk) {
            const auto first = ids.begin() + static_cast<std::ptrdiff_t>(at);
            const auto last =
                first + static_cast<std::ptrdiff_t>(std::min(kDeviceInsertChunk, ids.size() - at));
            const std::vector<std::string_view> chunk(first, last);
            pg::PgResult r2 = pg::exec_params(
                conn,
                "INSERT INTO file_search_job_store.job_device "
                "(job_id, agent_id, canary, updated_at_ms) "
                "SELECT $1, t.a, t.a = ANY($3::text[]), $4::bigint "
                "FROM unnest($2::text[]) AS t(a) RETURNING agent_id",
                std::vector<std::string>{job.job_id, pg::to_text_array(chunk), canary_array,
                                         std::to_string(job.created_at_ms)});
            if (!changed(Dir::write, "create_job", r2))
                return false;
        }
        return true;
    });
    if (approval_used)
        return CreateJobResult::approval_used;
    return ok ? CreateJobResult::created : CreateJobResult::error;
}

std::expected<std::optional<FileSearchJobStore::JobRow>, std::string>
FileSearchJobStore::read_one_job(const char* op, const char* key_column, const std::string& key,
                                 const std::string* created_by) {
    if (!open_) {
        note_degrade(Dir::read, kReasonNotOpen);
        return std::unexpected("file search job store not open");
    }
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        note_degrade(Dir::read, kReasonPoolTimeout);
        return std::unexpected("pool acquire timeout");
    }
    std::string sql = std::string("SELECT ") + kJobCols + " FROM file_search_job_store.jobs WHERE " +
                      key_column + " = $1";
    std::vector<std::string> params{key};
    if (created_by != nullptr) {
        sql += " AND created_by = $2";
        params.push_back(*created_by);
    }
    pg::PgResult res = pg::exec_params(lease.get(), sql.c_str(), params);
    if (!checked(Dir::read, op, res))
        return std::unexpected("query failed");
    if (PQntuples(res.get()) == 0)
        return std::optional<JobRow>{std::nullopt};
    return std::optional<JobRow>{read_job(res.get(), 0)};
}

std::expected<std::optional<FileSearchJobStore::JobRow>, std::string>
FileSearchJobStore::get_job_checked(const std::string& job_id, const std::string& created_by) {
    return read_one_job("get_job_checked", "job_id", job_id, &created_by);
}

std::expected<std::optional<FileSearchJobStore::JobRow>, std::string>
FileSearchJobStore::get_job_by_approval(const std::string& approval_id,
                                        const std::string& created_by) {
    // '' is what every job an administrator ran on that role stores: matching it would answer
    // that administrator's job for any request that names no approval.
    if (approval_id.empty())
        return std::optional<JobRow>{std::nullopt};
    return read_one_job("get_job_by_approval", "approval_id", approval_id, &created_by);
}

std::expected<std::optional<FileSearchJobStore::JobRow>, std::string>
FileSearchJobStore::get_job(const std::string& job_id) {
    return read_one_job("get_job", "job_id", job_id, nullptr);
}

std::expected<std::optional<FileSearchJobStore::JobView>, std::string>
FileSearchJobStore::get_job_view(const std::string& job_id) {
    if (!open_) {
        note_degrade(Dir::read, kReasonNotOpen);
        return std::unexpected("file search job store not open");
    }
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        note_degrade(Dir::read, kReasonPoolTimeout);
        return std::unexpected("pool acquire timeout");
    }
    // ONE statement, so the row and the counts are one snapshot. The ungrouped aggregate is always
    // one row, so a job with no device rows reads all zero and an unknown id matches no job row.
    const std::string sql =
        std::string("SELECT ") + kJobCols +
        ", c.n_pending, c.n_in_flight, c.n_done, c.n_capped, c.n_unknown, c.n_failed"
        " FROM file_search_job_store.jobs,"
        " (SELECT count(*) FILTER (WHERE state = 'pending') AS n_pending,"
        "         count(*) FILTER (WHERE state = 'in_flight') AS n_in_flight,"
        "         count(*) FILTER (WHERE state = 'done') AS n_done,"
        "         count(*) FILTER (WHERE state = 'capped') AS n_capped,"
        "         count(*) FILTER (WHERE state = 'unknown') AS n_unknown,"
        "         count(*) FILTER (WHERE state = 'failed') AS n_failed"
        "  FROM file_search_job_store.job_device WHERE job_id = $1) c"
        " WHERE job_id = $1";
    const std::vector<std::string> params{job_id};
    pg::PgResult res = pg::exec_params(lease.get(), sql.c_str(), params);
    if (!checked(Dir::read, "get_job_view", res))
        return std::unexpected("query failed");
    if (PQntuples(res.get()) == 0)
        return std::optional<JobView>{std::nullopt};
    JobView v;
    v.job = read_job(res.get(), 0);
    int c = kJobColCount; // the counts follow the job's own columns
    v.devices.pending = to_int(PQgetvalue(res.get(), 0, c++));
    v.devices.in_flight = to_int(PQgetvalue(res.get(), 0, c++));
    v.devices.done = to_int(PQgetvalue(res.get(), 0, c++));
    v.devices.capped = to_int(PQgetvalue(res.get(), 0, c++));
    v.devices.unknown = to_int(PQgetvalue(res.get(), 0, c++));
    v.devices.failed = to_int(PQgetvalue(res.get(), 0, c++));
    return std::optional<JobView>{std::move(v)};
}

std::expected<FileSearchJobStore::ResultsPage, FileSearchJobStore::StoreReadError>
FileSearchJobStore::read_results_page(const std::string& job_id,
                                      const std::optional<ResultsCursor>& after, int limit,
                                      std::size_t max_row_bytes, const authz::VisibleSet& devices) {
    if (!open_) {
        note_degrade(Dir::read, kReasonNotOpen);
        return std::unexpected(StoreReadError::store_not_open);
    }
    if (devices && devices->empty())
        return ResultsPage{}; // visible to no one: nothing to ask the database
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        note_degrade(Dir::read, kReasonPoolTimeout);
        return std::unexpected(StoreReadError::pool_acquire_timeout);
    }
    limit = std::clamp(limit, 1, file_search_job::kResultsMaxRows);
    // The row CHECK (migration 3) keeps every stored row within kMaxMatchRowBytes, so a cap at
    // least that large always leaves the first entry in the page.
    max_row_bytes = std::max(max_row_bytes, file_search_job::kMaxMatchRowBytes);
    // ONE statement, so the page is one snapshot. `dev` takes the devices from the cursor's device
    // on, `entry` joins each to its match rows after the cursor (a device with none is one entry
    // with a NULL row) and cuts at limit + 1 entries, so the caller can tell a last page from a
    // full one. The only device candidate the join can drop is the cursor's own, once it has
    // nothing after the cursor, so limit + 2 candidates always leave limit + 1 entries when that
    // many exist. The outer SELECT keeps the entries whose running stored-row bytes stay within the
    // cap: a prefix, since the running sum only grows. $2 is the cursor's device ('' = the first
    // page) and $3 its last served seq (-1 = none). A device scope ($6) is applied to `dev`, so the
    // cursor, the limit and `more` are all computed inside it.
    std::vector<std::string> params{job_id, after ? after->agent_id : std::string(),
                                    std::to_string(after ? after->after_seq : -1),
                                    std::to_string(limit), std::to_string(max_row_bytes)};
    std::string scope_clause;
    if (devices) {
        const std::vector<std::string_view> ids(devices->begin(), devices->end());
        params.push_back(pg::to_text_array(ids));
        scope_clause = "AND agent_id = ANY($6::text[]) ";
    }
    const std::string page_sql =
        "WITH dev AS (SELECT agent_id, state, left(reason, 256) AS reason, coverage, matches, "
        "row_capped FROM file_search_job_store.job_device WHERE job_id = $1 AND agent_id >= $2 " +
        scope_clause +
        "ORDER BY agent_id LIMIT $4::int + 2), "
        "entry AS (SELECT dev.*, m.seq, m.\"row\", coalesce(octet_length(m.\"row\"), 0) AS len "
        "FROM dev LEFT JOIN file_search_job_store.job_match m ON m.job_id = $1 "
        "AND m.agent_id = dev.agent_id AND (dev.agent_id <> $2 OR m.seq > $3::int) "
        "WHERE dev.agent_id <> $2 OR m.seq IS NOT NULL "
        "ORDER BY dev.agent_id, m.seq LIMIT $4::int + 1) "
        "SELECT agent_id, state, reason, coverage, matches, row_capped, seq, \"row\", fetched "
        "FROM (SELECT entry.*, sum(len) OVER (ORDER BY agent_id, seq) AS run, "
        "count(*) OVER () AS fetched FROM entry) t "
        "WHERE run <= $5::bigint ORDER BY agent_id, seq";
    pg::PgResult res = pg::exec_params(lease.get(), page_sql.c_str(), params);
    if (!checked(Dir::read, "read_results_page", res))
        return std::unexpected(StoreReadError::query_error);
    const int rows = PQntuples(res.get());
    ResultsPage page;
    if (rows == 0)
        return page; // no entry: an unknown job, or a cursor past the last one
    const auto fetched = static_cast<int>(to_i64(PQgetvalue(res.get(), 0, 8)));
    page.more = fetched > limit || rows < fetched; // an entry past the limit, or cut by the cap
    const int served = std::min(rows, limit);
    page.entries.reserve(static_cast<std::size_t>(served));
    for (int i = 0; i < served; ++i) {
        ResultsEntry e;
        e.agent_id = PQgetvalue(res.get(), i, 0);
        e.state = PQgetvalue(res.get(), i, 1);
        e.reason = PQgetvalue(res.get(), i, 2);
        e.coverage = PQgetvalue(res.get(), i, 3);
        e.matches = to_int(PQgetvalue(res.get(), i, 4));
        e.row_capped = to_bool(PQgetvalue(res.get(), i, 5));
        if (!PQgetisnull(res.get(), i, 6)) {
            e.seq = to_int(PQgetvalue(res.get(), i, 6));
            e.row = PQgetvalue(res.get(), i, 7);
        }
        page.entries.push_back(std::move(e));
    }
    return page;
}

std::expected<std::vector<FileSearchJobStore::JobRow>, FileSearchJobStore::StoreReadError>
FileSearchJobStore::list_active(const std::optional<ActiveCursor>& after, int limit) {
    if (!open_) {
        note_degrade(Dir::read, kReasonNotOpen);
        return std::unexpected(StoreReadError::store_not_open);
    }
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        note_degrade(Dir::read, kReasonPoolTimeout);
        return std::unexpected(StoreReadError::pool_acquire_timeout);
    }
    // A page, in the order of jobs_active_idx. An active job left off this page is reached by a
    // later one: the runner walks the pages across ticks from a resume point.
    std::vector<std::string> params{std::to_string(std::max(limit, 0))};
    std::string sql = std::string("SELECT ") + kJobCols +
                      " FROM file_search_job_store.jobs WHERE status IN ('canary','running') ";
    if (after) {
        sql += "AND (created_at_ms, job_id) > ($2::bigint, $3::text) ";
        params.push_back(std::to_string(after->created_at_ms));
        params.push_back(after->job_id);
    }
    sql += "ORDER BY created_at_ms, job_id LIMIT $1::int";
    pg::PgResult res = pg::exec_params(lease.get(), sql.c_str(), params);
    if (!checked(Dir::read, "list_active", res))
        return std::unexpected(StoreReadError::query_error);
    const int rows = PQntuples(res.get());
    std::vector<JobRow> out;
    out.reserve(static_cast<std::size_t>(rows));
    for (int i = 0; i < rows; ++i)
        out.push_back(read_job(res.get(), i));
    return out;
}

std::optional<std::vector<FileSearchJobStore::DeviceRow>>
FileSearchJobStore::read_devices(const char* op, const std::string& sql,
                                 const std::vector<std::string>& params) {
    if (!open_) {
        note_degrade(Dir::read, kReasonNotOpen);
        return std::nullopt;
    }
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        note_degrade(Dir::read, kReasonPoolTimeout);
        return std::nullopt;
    }
    pg::PgResult res = pg::exec_params(lease.get(), sql.c_str(), params);
    if (!checked(Dir::read, op, res))
        return std::nullopt;
    const int rows = PQntuples(res.get());
    std::vector<DeviceRow> out;
    out.reserve(static_cast<std::size_t>(rows));
    for (int i = 0; i < rows; ++i)
        out.push_back(read_device(res.get(), i));
    return out;
}

std::optional<std::vector<FileSearchJobStore::DeviceRow>>
FileSearchJobStore::list_devices(const std::string& job_id, std::string_view state, int limit) {
    const std::string sql = std::string("SELECT ") + kDeviceCols +
                            " FROM file_search_job_store.job_device "
                            "WHERE job_id = $1 AND ($2::text = '' OR state = $2::text) "
                            "ORDER BY canary DESC, agent_id LIMIT $3::bigint";
    return read_devices(
        "list_devices", sql,
        {job_id, std::string(state), std::to_string(std::max(limit, 0))});
}

std::optional<std::vector<FileSearchJobStore::DeviceRow>>
FileSearchJobStore::list_ready(const std::string& job_id, int limit) {
    // `state = 'pending'` is a literal, so the partial index applies whatever the plan, and the
    // ORDER BY is the index's own order (job_device_pending_idx, migration 2): no sort.
    const std::string sql = std::string("SELECT ") + kDeviceCols +
                            " FROM file_search_job_store.job_device "
                            "WHERE job_id = $1 AND state = 'pending' "
                            "ORDER BY updated_at_ms, canary DESC, agent_id LIMIT $2::int";
    return read_devices("list_ready", sql, {job_id, std::to_string(std::max(limit, 0))});
}

std::optional<std::vector<FileSearchJobStore::DeviceRow>>
FileSearchJobStore::list_trial_devices(const std::string& job_id) {
    const std::string sql = std::string("SELECT ") + kDeviceCols +
                            " FROM file_search_job_store.job_device "
                            "WHERE job_id = $1 AND canary ORDER BY agent_id";
    return read_devices("list_trial_devices", sql, {job_id});
}

std::optional<bool> FileSearchJobStore::all_devices_terminal(const std::string& job_id) {
    if (!open_) {
        note_degrade(Dir::read, kReasonNotOpen);
        return std::nullopt;
    }
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        note_degrade(Dir::read, kReasonPoolTimeout);
        return std::nullopt;
    }
    // One probe, not a count by state: it reads the primary key and the two partial indexes, and
    // stops at the first row, where a count would scan every device of a large job.
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "SELECT EXISTS (SELECT 1 FROM file_search_job_store.job_device WHERE job_id = $1) "
        "AND NOT EXISTS (SELECT 1 FROM file_search_job_store.job_device "
        "                WHERE job_id = $1 AND state = 'pending') "
        "AND NOT EXISTS (SELECT 1 FROM file_search_job_store.job_device "
        "                WHERE job_id = $1 AND state = 'in_flight')",
        std::vector<std::string>{job_id});
    if (!changed(Dir::read, "all_devices_terminal", res))
        return std::nullopt;
    return to_bool(PQgetvalue(res.get(), 0, 0));
}

std::optional<int> FileSearchJobStore::count_in_flight() {
    if (!open_) {
        note_degrade(Dir::read, kReasonNotOpen);
        return std::nullopt;
    }
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        note_degrade(Dir::read, kReasonPoolTimeout);
        return std::nullopt;
    }
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "SELECT count(*) FROM file_search_job_store.job_device WHERE state = 'in_flight'",
        std::vector<std::string>{});
    if (!changed(Dir::read, "count_in_flight", res))
        return std::nullopt;
    return to_int(PQgetvalue(res.get(), 0, 0));
}

std::optional<int> FileSearchJobStore::count_active() {
    if (!open_) {
        note_degrade(Dir::read, kReasonNotOpen);
        return std::nullopt;
    }
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        note_degrade(Dir::read, kReasonPoolTimeout);
        return std::nullopt;
    }
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "SELECT count(*) FROM file_search_job_store.jobs WHERE status IN ('canary','running')",
        std::vector<std::string>{});
    if (!changed(Dir::read, "count_active", res))
        return std::nullopt;
    return to_int(PQgetvalue(res.get(), 0, 0));
}

std::expected<std::optional<FileSearchJobStore::DeviceRow>, FileSearchJobStore::StoreReadError>
FileSearchJobStore::claim_for_dispatch(const std::string& job_id, const std::string& agent_id,
                                       int expected_slices, const std::string& execution_id,
                                       std::int64_t now_ms, const Fence& fence) {
    if (!open_) {
        note_degrade(Dir::write, kReasonNotOpen);
        return std::unexpected(StoreReadError::store_not_open);
    }
    if (execution_id.empty())
        return std::optional<DeviceRow>{std::nullopt};
    auto lease = pool_.try_acquire_for(kWriteTimeout);
    if (!lease) {
        note_degrade(Dir::write, kReasonPoolTimeout);
        return std::unexpected(StoreReadError::pool_acquire_timeout);
    }
    // One autocommit statement: the row lock makes the claim execute-once, and the
    // epoch fence is part of the write (command_outbox_store.cpp's shape).
    const std::string sql =
        std::string("UPDATE file_search_job_store.job_device AS d "
                    "SET state = 'in_flight', slices = d.slices + 1, execution_id = $4, "
                    "    dispatched_at_ms = $5::bigint, updated_at_ms = $5::bigint "
                    "WHERE d.job_id = $1 AND d.agent_id = $2 AND d.state = 'pending' "
                    "  AND d.slices = $3::int "
                    "  AND EXISTS (SELECT 1 FROM file_search_job_store.jobs j "
                    "              WHERE j.job_id = d.job_id "
                    "                AND j.status IN ('canary','running')) AND ") +
        LeaderElector::epoch_fence_sql(fence.lock_name, fence.epoch) + " RETURNING " + kDeviceCols;
    pg::PgResult res =
        pg::exec_params(lease.get(), sql.c_str(),
                        std::vector<std::string>{job_id, agent_id, std::to_string(expected_slices),
                                                 execution_id, std::to_string(now_ms)});
    if (!checked(Dir::write, "claim_for_dispatch", res))
        return std::unexpected(StoreReadError::query_error);
    if (PQntuples(res.get()) == 0)
        return std::optional<DeviceRow>{std::nullopt};
    return std::optional<DeviceRow>{read_device(res.get(), 0)};
}

bool FileSearchJobStore::revert_claim(const std::string& job_id, const std::string& agent_id,
                                      const std::string& execution_id, std::int64_t now_ms) {
    if (!open_) {
        note_degrade(Dir::write, kReasonNotOpen);
        return false;
    }
    auto lease = pool_.try_acquire_for(kWriteTimeout);
    if (!lease) {
        note_degrade(Dir::write, kReasonPoolTimeout);
        return false;
    }
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "UPDATE file_search_job_store.job_device SET state = 'pending', updated_at_ms = $4::bigint "
        "WHERE job_id = $1 AND agent_id = $2 AND execution_id = $3 AND state = 'in_flight' "
        "RETURNING agent_id",
        std::vector<std::string>{job_id, agent_id, execution_id, std::to_string(now_ms)});
    return changed(Dir::write, "revert_claim", res);
}

bool FileSearchJobStore::advance_job(const std::string& job_id, std::int64_t /*now_ms*/) {
    if (!open_) {
        note_degrade(Dir::write, kReasonNotOpen);
        return false;
    }
    auto lease = pool_.try_acquire_for(kWriteTimeout);
    if (!lease) {
        note_degrade(Dir::write, kReasonPoolTimeout);
        return false;
    }
    pg::PgResult res = pg::exec_params(lease.get(),
                                       "UPDATE file_search_job_store.jobs SET status = 'running' "
                                       "WHERE job_id = $1 AND status = 'canary' RETURNING job_id",
                                       std::vector<std::string>{job_id});
    return changed(Dir::write, "advance_job", res);
}

bool FileSearchJobStore::start_trial(const std::string& job_id, std::int64_t deadline_ms) {
    if (!open_) {
        note_degrade(Dir::write, kReasonNotOpen);
        return false;
    }
    auto lease = pool_.try_acquire_for(kWriteTimeout);
    if (!lease) {
        note_degrade(Dir::write, kReasonPoolTimeout);
        return false;
    }
    // IS NULL makes it set-once: no later call can move a window.
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "UPDATE file_search_job_store.jobs SET canary_deadline_ms = $2::bigint "
        "WHERE job_id = $1 AND status = 'canary' AND canary_deadline_ms IS NULL "
        "RETURNING job_id",
        std::vector<std::string>{job_id, std::to_string(deadline_ms)});
    return changed(Dir::write, "start_trial", res);
}

bool FileSearchJobStore::finish_job(const std::string& job_id, const std::string& expected_from,
                                    const std::string& to, const std::string& reason,
                                    std::int64_t now_ms) {
    if (!open_) {
        note_degrade(Dir::write, kReasonNotOpen);
        return false;
    }
    if (to != "complete" && to != "failed" && to != "cancelled")
        return false;
    const std::string ts = std::to_string(now_ms);
    return run_txn([&](PGconn* conn) -> bool {
        // The IN list refuses a terminal `expected_from`.
        pg::PgResult r1 =
            pg::exec_params(conn,
                            "UPDATE file_search_job_store.jobs "
                            "SET status = $3, reason = $4, completed_at_ms = $5::bigint "
                            "WHERE job_id = $1 AND status = $2 AND status IN ('canary','running') "
                            "RETURNING job_id",
                            std::vector<std::string>{job_id, expected_from, to, reason, ts});
        if (!changed(Dir::write, "finish_job", r1))
            return false;
        // Holds the invariant. A concurrent claim or record_answer on one of these
        // rows is serialised by its row lock, and its state guard is re-checked.
        pg::PgResult r2 = pg::exec_params(
            conn,
            "UPDATE file_search_job_store.job_device "
            "SET state = 'unknown', reason = $2, updated_at_ms = $3::bigint "
            "WHERE job_id = $1 AND state IN ('pending','in_flight') RETURNING agent_id",
            std::vector<std::string>{job_id, "job_" + to, ts});
        return checked(Dir::write, "finish_job", r2);
    });
}

FileSearchJobStore::RecordResult
FileSearchJobStore::record_answer(const std::string& job_id, const std::string& agent_id,
                                  const std::string& expected_execution_id,
                                  const DeviceUpdate& update,
                                  const std::vector<std::string>& match_rows, std::int64_t now_ms) {
    const std::string& next = update.next_state;
    if (!open_) {
        note_degrade(Dir::write, kReasonNotOpen);
        RecordResult fault;
        fault.failed = true;
        return fault;
    }
    if (next != "pending" && next != "done" && next != "unknown" && next != "failed")
        return {};
    // to_text_array DROPS a NUL byte: refuse rather than store an altered row. A row longer than
    // the column's CHECK is refused here too, never truncated: it is not applied and not a degrade.
    if (std::ranges::any_of(match_rows, [](const std::string& r) {
            return r.find('\0') != std::string::npos ||
                   r.size() > file_search_job::kMaxMatchRowBytes;
        }))
        return {};
    const std::vector<std::string_view> rows(match_rows.begin(), match_rows.end());
    const std::string incoming = pg::to_text_array(rows);

    RecordResult out;
    bool missed = false; // the stale guard found no row: a guarded miss, not a store failure
    const bool committed = run_txn([&](PGconn* conn) -> bool {
        // (1) Stale guard. Its row lock serialises every writer of this device, so
        // the next statement sees all matches already committed for it.
        pg::PgResult r1 = pg::exec_params(
            conn,
            "UPDATE file_search_job_store.job_device "
            "SET cursor = $4, stalls = $5::int, restarts = $6::int, coverage = $7, reason = $8, "
            "    updated_at_ms = $9::bigint, busy = $10::int "
            "WHERE job_id = $1 AND agent_id = $2 AND execution_id = $3 AND state = 'in_flight' "
            "RETURNING agent_id",
            std::vector<std::string>{job_id, agent_id, expected_execution_id, update.cursor,
                                     std::to_string(update.stalls), std::to_string(update.restarts),
                                     update.coverage, update.reason, std::to_string(now_ms),
                                     std::to_string(update.busy)});
        if (!checked(Dir::write, "record_answer", r1))
            return false;
        if (PQntuples(r1.get()) == 0) {
            missed = true;
            return false;
        }
        // (2) Rows not already held, compared by FULL text, repeats inside the answer once, in
        // answer order, until the device is full.
        // Returns (rows now stored, new rows that did not fit).
        pg::PgResult r2 = pg::exec_params(
            conn,
            "WITH incoming AS ("
            "  SELECT t.r, min(t.ord) AS ord "
            "  FROM unnest($3::text[]) WITH ORDINALITY AS t(r, ord) GROUP BY t.r), "
            "fresh AS ("
            "  SELECT i.r, row_number() OVER (ORDER BY i.ord) AS n FROM incoming i "
            "  WHERE NOT EXISTS (SELECT 1 FROM file_search_job_store.job_match m "
            "    WHERE m.job_id = $1::text AND m.agent_id = $2::text "
            "      AND m.\"row\" = i.r)), "
            "held AS ("
            "  SELECT count(*) AS c FROM file_search_job_store.job_match "
            "  WHERE job_id = $1::text AND agent_id = $2::text), "
            "added AS ("
            "  INSERT INTO file_search_job_store.job_match (job_id, agent_id, seq, \"row\") "
            "  SELECT $1::text, $2::text, (held.c + fresh.n - 1)::int, fresh.r "
            "  FROM fresh CROSS JOIN held WHERE held.c + fresh.n <= $4::int "
            "  RETURNING seq) "
            "SELECT held.c + (SELECT count(*) FROM added), "
            "       (SELECT count(*) FROM fresh) - (SELECT count(*) FROM added) "
            "FROM held",
            std::vector<std::string>{job_id, agent_id, incoming, std::to_string(kMaxMatchRows)});
        if (!changed(Dir::write, "record_answer", r2))
            return false;
        const int stored = to_int(PQgetvalue(r2.get(), 0, 0));
        const int dropped = to_int(PQgetvalue(r2.get(), 0, 1));
        // (3) The cap is decided from what the store holds, never from the answer's size. A dropped
        // row sets `row_capped` for good and stops nothing: the device becomes `capped` only when
        // its search is finished. The right-hand sides read the row as it was before this UPDATE.
        pg::PgResult r3 = pg::exec_params(
            conn,
            "UPDATE file_search_job_store.job_device "
            "SET row_capped = row_capped OR $5::boolean, "
            "    state = CASE WHEN $4 = 'done' AND (row_capped OR $5::boolean) "
            "                 THEN 'capped' ELSE $4 END, "
            "    matches = $6::int "
            "WHERE job_id = $1 AND agent_id = $2 AND execution_id = $3 AND state = 'in_flight' "
            "RETURNING state",
            std::vector<std::string>{job_id, agent_id, expected_execution_id, next,
                                     dropped > 0 ? "true" : "false", std::to_string(stored)});
        if (!changed(Dir::write, "record_answer", r3))
            return false;
        out = RecordResult{true, PQgetvalue(r3.get(), 0, 0), stored, dropped};
        return true;
    });
    if (committed)
        return out;
    RecordResult none;
    none.failed = !missed;
    return none;
}

int FileSearchJobStore::run_retention_prune() {
    if (!open_) {
        note_degrade(Dir::write, kReasonNotOpen);
        return -1;
    }
    // The retention shape is the shared clock-guarded prune (docs/clock-guarded-retention.md), part
    // by part:
    //  - Target: `job_device`, a settled device row, aged from the time it settled
    //    (`kSettledAtExpr`, past-dated, so the forward bound is 1 day). `job_match` follows by its
    //    foreign key's cascade, at most kMaxMatchRows rows per device (the seq CHECK). The job row
    //    leaves through the job statement, in both optional slots: after the device delete in the
    //    same transaction and cutoff (the routine path), and on every pass that holds the lock and
    //    is not declined, with or without a device delete (it removes a terminal job row left
    //    without device rows, which an idle store would otherwise keep).
    //  - Step floor 1 day at an hourly cadence; Decline when the anchor is missing, because a
    //    stored search result cannot be regenerated.
    //  - Cap: the cap counts device rows. One pass is at most 265,000 logical rows (5,000 device,
    //    250,000 match, 5,000 from each job statement), TOAST chunks not counted. One device row
    //    can carry about 9.4 MiB of match text (kMaxMatchRows x kMaxMatchRowBytes), so a full pass
    //    over such rows is about 45.8 GiB and cannot finish inside the pool's 30 s statement
    //    timeout. The cap is a ceiling: a failed pass lowers the next to kPruneCapFloor device rows
    //    (about 94 MiB at the largest rows) and each completed pass doubles it back up to
    //    kPruneCapPerPass, so a batch that cannot be deleted in one statement is never retried at
    //    the same size. At most 60,000 device rows an hour per replica through the 12-pass drain
    //    (the advisory lock serialises overlapping passes only, so staggered replicas each run
    //    their own). The cap and floor are reasoned; the PR records two timed sizes.
    //  - Clock: the column is stamped by the runner's wall clock and the cutoff is the database
    //    clock, read in SQL by the guard. Skew moves an expiry by the skew and no more, against a
    //    90-day window; the same split clock domain the software change ledger prune accepts.
    //  - Reach: only settled device rows and terminal job rows are ever deleted, and no path
    //    writes `jobs.status`. A pending or in-flight device is never deleted, so an active job
    //    keeps its row. A settled device row older than the window is deleted even when its job is
    //    still active: that needs the leader tick not to have turned the job for 89 days.
    //  - The every-pass slot runs on a pass whose guard verdicts (step, wipe, no anchor) are not
    //    computed, because the pass found no expired device row. That is safe: the statement can
    //    only remove a terminal job row that has no device row, `create_job` refuses an empty
    //    device list and inserts a job with its device rows in one transaction, so every result of
    //    such a job was already deleted by guarded passes. In normal running it changes nothing
    //    (the after-delete slot removed the row in the pass that deleted its last device row);
    //    when it does change a row the guard logs its WARN.
    // ponytail: the job statement scans `jobs` (one row per job, once or twice a pass); add an
    //   index on its terminal rows when the table is large.
    // ponytail: the cap forgets the size that failed (one failed statement an hour while the
    //   largest rows last); remember the failing size if a real store sits there.
    const int cap = prune_cap_.load(std::memory_order_relaxed);
    const pg::ClockGuardedPruneSpec spec{
        .store_label = kStoreName,
        .target_table = "file_search_job_store.job_device",
        .ts_column = kSettledAtExpr,
        .now_expr = "(EXTRACT(EPOCH FROM now())*1000)::bigint",
        .meta_table = "file_search_job_store.retention_meta",
        .anchor_key = "prune_anchor",
        .settled_key = "prune_settled",
        .facts_key = "prune_facts",
        .advisory_lock_key = "hashtext('file_search_job_store:prune')",
        .retention_window = kRetentionWindowMs,
        .big_step_floor = 86'400'000,
        .implausibility_bound = 86'400'000,
        .min_plausible_reading = 946'684'800'000,
        .cap_per_pass = cap,
        .missing_anchor = pg::MissingAnchorPolicy::Decline,
        .after_delete_sql = kJobPruneAfterDeleteSql,
        .every_pass_sql = kJobPruneEveryPassSql,
    };
    const auto r = pg::run_clock_guarded_prune(pool_, spec, kWriteTimeout);
    if (r.error) {
        // The guard does not tell a lease timeout from a statement failure: both are counted as a
        // query error. The next pass is the smallest.
        prune_cap_.store(kPruneCapFloor, std::memory_order_relaxed);
        note_degrade(Dir::write, kReasonQueryError);
        return -1;
    }
    // A decline or a lock skip leaves the cap as it is; any other completed pass raises it.
    if (!r.skipped_lock && !r.declined)
        prune_cap_.store(std::min(kPruneCapPerPass, cap * 2), std::memory_order_relaxed);
    return r.deleted;
}

} // namespace yuzu::server
