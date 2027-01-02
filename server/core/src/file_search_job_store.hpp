#pragma once

/// @file file_search_job_store.hpp
/// Born-on-Postgres store (ADR-0006, schema `file_search_job_store`) for file
/// search JOBS: the only home of job, per-device and match state. Construction is
/// fail-closed (`is_open()` false, ADR-0012); at runtime a lease timeout or query
/// error is reported to the caller and nothing is partly written. A read that
/// feeds a skip decision is type-distinguishable from "no rows" (`list_active`'s
/// `std::expected`), and every read or write that could not answer is counted by
/// reason (`set_metrics`).
///
/// Retention: `run_retention_prune` deletes a settled device row, and its match rows, 90 days after
/// the device settled, and a terminal job row once no device row is left.
///
/// Tables: `jobs`, `job_device` (PK job_id, agent_id) and `job_match` (PK job_id,
/// agent_id, seq). A match row can be larger than a btree entry may be, so no
/// index or key includes it; a match row is compared whole.
///
/// INVARIANT: no device of a terminal job is `pending` or `in_flight`, so a
/// terminal job holds no admission capacity. Job status changes only in
/// `advance_job` and `finish_job`.
///
/// `job_match` holds the jobs' match rows. Its ONE reader is `read_results_page`, whose one caller
/// is `FileSearchJobRunner::results`, given the reader's `Response:Read` device scope; the store
/// itself decides no authority. Failures are logged as SQLSTATE only, because a Postgres message
/// can quote a row.
///
/// Substrate contract (ADR-0008/0012): holds a `PgPool&`, runs its migration at
/// construction on a pinned lease, schema-qualifies every runtime statement (the
/// one other schema read is the leader epoch fence in `claim_for_dispatch`).
/// Acquires are bounded and no method hands a lease to its caller, so none is
/// held across a dispatch.
///
/// Clock: the store has none. Every time it writes (`created_at_ms`, `updated_at_ms`,
/// `dispatched_at_ms`, `completed_at_ms`) and every deadline it keeps is the epoch
/// milliseconds its caller passes, so one clock stamps every column of a row. The runner passes
/// its injected wall clock and not the database's: a deadline and an answer wait have to mean the
/// same thing after a process restart and on the next leader, which a monotonic reading cannot.
/// A clock that is wrong moves a device toward `unknown` (a wait that ends early or late), never
/// toward `done`. The retention prune is the one exception: its cutoff is the database clock, read
/// in SQL by the shared guard, against a 90-day window.

#include "authz_model.hpp" // VisibleSet

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu {
class MetricsRegistry;
}

struct pg_conn; // libpq's PGconn (typedef struct pg_conn PGconn)

namespace yuzu::server::pg {
class PgPool;
class PgResult;
} // namespace yuzu::server::pg

namespace yuzu::server {

class FileSearchJobStore {
public:
    /// Matches kept per device. The `job_match.seq` CHECK spells the same number.
    static constexpr int kMaxMatchRows = 50;
    /// Device rows `create_job` writes per statement. A job may name more than this; the
    /// statements share its one transaction.
    static constexpr std::size_t kDeviceInsertChunk = 10'000;
    /// Active jobs `list_active` returns in one page.
    static constexpr int kActivePageRows = 200;
    /// Retention: a settled device row, with its match rows, is deleted this long after it
    /// settled. Fixed; `--file-search-job-retention-disable` turns the prune off.
    static constexpr std::int64_t kRetentionWindowMs = 90LL * 86'400'000;
    /// The most device rows one prune pass deletes (the ceiling of its adapting cap).
    static constexpr int kPruneCapPerPass = 5'000;
    /// The cap of the pass after a failed one. Each completed pass doubles it back.
    static constexpr int kPruneCapFloor = 10;
    /// The settle time of a settled device row, NULL for a pending or in-flight one: the prune's
    /// timestamp and the text of the `job_device_settled_idx` expression (migration 5).
    static constexpr std::string_view kSettledAtExpr =
        "(CASE WHEN state IN ('done','capped','unknown','failed') THEN updated_at_ms END)";

    struct JobRow {
        std::string job_id;
        std::string created_by; ///< owner-scope key; never empty
        std::string root;
        std::string pattern;
        std::string kinds;
        /// The creator's confirmation, stored as given. No later statement reads it.
        bool confirmed{false};
        /// canary | running | complete | failed | cancelled. At creation only
        /// "canary" or "running" (a job with no trial) is accepted.
        std::string status{"canary"};
        std::string reason; ///< ignored at creation; set by `finish_job`
        int total{0};       ///< ignored at creation; the store counts the ids
        std::int64_t created_at_ms{0};
        /// The trial window's end. Unset at creation (and in a job with no trial): `start_trial`
        /// sets it once, at the trial's first dispatch.
        std::optional<std::int64_t> canary_deadline_ms;
        std::int64_t deadline_at_ms{0};
        std::int64_t completed_at_ms{0}; ///< ignored at creation; set by `finish_job`
        /// The approval ticket the job runs under, or empty for a job its administrator creator
        /// runs on that role. An empty id means no approval: it is not a legal id. At most one job
        /// holds a given non-empty id (`jobs_approval_idx`).
        std::string approval_id;
        /// SHA-256 (64 lowercase hex) of the job's sorted target ids, each followed by a newline
        /// (`file_search_job::targets_digest_input`), kept so a fleet-sized id list need not be
        /// stored twice or compared per tick. Empty only for a row written without one.
        std::string targets_sha256;
    };

    struct DeviceRow {
        std::string agent_id;
        bool canary{false};
        std::string state;  ///< pending | in_flight | done | capped | unknown | failed
        std::string cursor; ///< the agent's sealed token, stored as given
        int slices{0};      ///< claims made; never decremented
        int stalls{0};
        int restarts{0};
        int matches{0}; ///< stored `job_match` rows
        bool row_capped{false};
        std::string coverage;
        std::string reason;
        std::string execution_id; ///< of the latest claim
        std::int64_t dispatched_at_ms{0};
        std::int64_t updated_at_ms{0};
        int busy{0}; ///< consecutive `busy` answers
    };

    /// A job's device rows counted by state (the six values of the `job_device.state` CHECK).
    struct DeviceCounts {
        int pending{0};
        int in_flight{0};
        int done{0};
        int capped{0};
        int unknown{0};
        int failed{0};
    };

    /// A job row and its device counts, read in one statement so both come from one snapshot.
    struct JobView {
        JobRow job;
        DeviceCounts devices;
    };

    /// What one slice's answer does to its device.
    struct DeviceUpdate {
        std::string next_state; ///< pending | done | unknown | failed
        std::string cursor;
        int stalls{0};
        int restarts{0};
        std::string coverage;
        std::string reason;
        int busy{0}; ///< consecutive `busy` answers after this one
    };

    struct RecordResult {
        bool applied{false}; ///< false: stale or refused or store error; nothing changed
        std::string state;   ///< the stored state (`capped` is decided here)
        int matches{0};      ///< rows now stored for the device
        int dropped{0};      ///< distinct new rows that did not fit
        /// The store could not answer. `applied` false with `failed` false is a guarded miss: a
        /// stale execution id or a device already settled, which another writer won.
        bool failed{false};
    };

    /// Where a page of `read_results_page` resumes: strictly after the match row `after_seq` of the
    /// device `agent_id`, and after the device's own entry when `after_seq` is -1 (a device that
    /// has no match row has one entry, and rows it gains later come after it).
    struct ResultsCursor {
        std::string agent_id;
        int after_seq{-1};
    };

    /// One entry of a results page: a match row with its device's verdict, or a device that holds
    /// no match row (`seq` -1, `row` empty). `reason` is cut to
    /// `file_search_job::kResultsReasonChars` characters in SQL.
    struct ResultsEntry {
        std::string agent_id;
        std::string state;
        std::string reason;
        std::string coverage;
        int matches{0};
        bool row_capped{false};
        int seq{-1};
        std::string row;
    };

    /// `entries` are in (agent_id, seq) order, at most the requested limit. `more` is true when an
    /// entry after the last one exists, or the byte cap cut the page short.
    struct ResultsPage {
        std::vector<ResultsEntry> entries;
        bool more{false};
    };

    /// The leader epoch a claim is fenced on (`LeaderElector::epoch_fence_sql`).
    /// The default fences everything out. Tick-only: do not claim on an
    /// operator-synchronous path.
    struct Fence {
        std::string lock_name;
        std::int64_t epoch{0};
    };

    /// `approval_used`: another job already holds `job.approval_id`. A guarded refusal, never a
    /// degrade: nothing was written.
    enum class CreateJobResult { created, confirmation_required, approval_used, error };

    /// Why an authoritative read, or a claim, could not answer. It is a distinct type from "no
    /// rows" so a caller that skips on an empty result cannot skip on a failure (ADR-0036,
    /// playbook "Decisions before code" item 4). The enumerators are the `reason` labels of
    /// `yuzu_server_file_search_job_store_{read,write}_degrade_total`.
    enum class StoreReadError { store_not_open, pool_acquire_timeout, query_error };

    explicit FileSearchJobStore(pg::PgPool& pool);

    FileSearchJobStore(const FileSearchJobStore&) = delete;
    FileSearchJobStore& operator=(const FileSearchJobStore&) = delete;

    [[nodiscard]] bool is_open() const noexcept { return open_; }

    /// Counts every read and write that could not answer, by reason, in
    /// `yuzu_server_file_search_job_store_{read,write}_degrade_total`. The server
    /// pre-seeds the series at boot. Set once, before the first use; null = no counting.
    void set_metrics(yuzu::MetricsRegistry* m) noexcept { metrics_ = m; }

    /// Job + one `pending` device per id, in ONE transaction. `agent_ids` are
    /// non-empty and distinct, `canary_ids` a subset. More than
    /// `file_search_job::kConfirmAbove` ids without `job.confirmed` writes nothing, and neither
    /// does a non-empty `job.approval_id` that another job already holds (`approval_used`).
    [[nodiscard]] CreateJobResult create_job(const JobRow& job,
                                             const std::vector<std::string>& agent_ids,
                                             const std::vector<std::string>& canary_ids);

    /// Owner-scoped: another creator's job reads as absent. `std::unexpected` is
    /// a store failure, not a miss.
    [[nodiscard]] std::expected<std::optional<JobRow>, std::string>
    get_job_checked(const std::string& job_id, const std::string& created_by);

    /// The job `created_by` made from the approval ticket `approval_id` (`jobs_approval_idx` makes
    /// that at most one). Owner-scoped like `get_job_checked`: another creator's job reads as absent.
    /// An empty `approval_id` is no approval and answers an engaged empty optional without a query:
    /// the column holds '' for every job an administrator ran on that role. `std::unexpected` is a
    /// store failure, not a miss.
    [[nodiscard]] std::expected<std::optional<JobRow>, std::string>
    get_job_by_approval(const std::string& approval_id, const std::string& created_by);

    /// Not scoped to an owner: for a caller that has already decided who may see any job (an
    /// administrator). `std::unexpected` is a store failure; an engaged empty optional is no such
    /// job.
    [[nodiscard]] std::expected<std::optional<JobRow>, std::string>
    get_job(const std::string& job_id);

    /// A job and its device counts by state, from ONE statement: `finish_job` moves the job and its
    /// devices in one transaction, so a second read could pair an active status with the counts that
    /// transaction wrote. Not scoped to an owner (the caller has decided who may read). A job with
    /// no device rows reads all zero. `std::unexpected` is a store failure; an engaged empty
    /// optional is no such job.
    // ponytail: the count is O(devices of the job) per read; counters on the job row are the upgrade.
    [[nodiscard]] std::expected<std::optional<JobView>, std::string>
    get_job_view(const std::string& job_id);

    /// The ONE reader of `job_match`: a keyset page of the job's devices joined to their match
    /// rows, in (agent_id, seq) order, after `after` when it is set, at most `limit` entries
    /// (clamped to 1..`file_search_job::kResultsMaxRows`), one statement so the page is one
    /// snapshot. The stored row bytes of a page stop at `max_row_bytes`, so the server never loads
    /// more than that; a cap below `file_search_job::kMaxMatchRowBytes` is raised to it, which the
    /// row CHECK makes enough to keep the first entry. A cursor is a plain comparison: one naming a
    /// device or row retention deleted still resumes. `devices` is the reader's device scope:
    /// nullopt reads every device, an empty set reads nothing, and a cursor on a device outside the
    /// set resumes at the next one inside it. Not scoped to an owner and not gated: the caller
    /// (`FileSearchJobRunner::results`) has decided who may read. `std::unexpected` is a store
    /// failure counted on the read degrade metric, never an empty page.
    [[nodiscard]] std::expected<ResultsPage, StoreReadError>
    read_results_page(const std::string& job_id, const std::optional<ResultsCursor>& after,
                      int limit, std::size_t max_row_bytes, const authz::VisibleSet& devices);

    /// Where a walk of the active jobs resumes: the last job it finished.
    struct ActiveCursor {
        std::int64_t created_at_ms{0};
        std::string job_id;
    };

    /// A page of the `canary` and `running` jobs, oldest first (by creation time, then job id), at
    /// most `limit`, the ones after `after` when it is set. A cursor past the last job answers an
    /// empty page. `std::unexpected` is a store failure, NOT "no jobs": an idle store answers an
    /// empty vector.
    [[nodiscard]] std::expected<std::vector<JobRow>, StoreReadError>
    list_active(const std::optional<ActiveCursor>& after = std::nullopt,
                int limit = kActivePageRows);

    /// A job's devices in `state` (empty = every state), canary devices first,
    /// then by agent id, at most `limit` (not clamped further). nullopt = the
    /// store could not be read, which is NOT "no devices".
    [[nodiscard]] std::optional<std::vector<DeviceRow>>
    list_devices(const std::string& job_id, std::string_view state, int limit);

    /// The job's `pending` devices, least recently touched first, then canary before the rest,
    /// then by agent id (the order `job_device_pending_idx` holds), at most `limit`. nullopt = the
    /// store could not be read, which is NOT "nothing is ready".
    [[nodiscard]] std::optional<std::vector<DeviceRow>> list_ready(const std::string& job_id,
                                                                   int limit);

    /// The job's trial devices (`canary`), by agent id: at most `file_search_job::kCanaryDevices`
    /// rows, in whatever state. nullopt = the store could not be read.
    [[nodiscard]] std::optional<std::vector<DeviceRow>>
    list_trial_devices(const std::string& job_id);

    /// True when the job has devices and none is `pending` or `in_flight`: every device is
    /// settled (`done`, `capped`, `failed` or `unknown`), which is not that every device
    /// answered, so the job's `complete` status says the same and a reader must gate on the device
    /// states. A job with no devices is not terminal. nullopt = the store could not be read.
    [[nodiscard]] std::optional<bool> all_devices_terminal(const std::string& job_id);

    /// Devices in `in_flight` across all jobs; nullopt = the store could not be read.
    [[nodiscard]] std::optional<int> count_in_flight();

    /// Jobs in `canary` or `running`: one count over the rows of `jobs_active_idx`. nullopt = the
    /// store could not be read, which is NOT "no active jobs".
    [[nodiscard]] std::optional<int> count_active();

    /// pending -> in_flight, once: only at `expected_slices`, while the job is
    /// active and the fence holds. Adds one to `slices` and returns the claimed
    /// row. An engaged empty optional is a guarded miss (not claimed, so do not
    /// dispatch); `std::unexpected` is a store failure that could not say whether
    /// the claim was made, and its caller must not treat it as a miss.
    [[nodiscard]] std::expected<std::optional<DeviceRow>, StoreReadError>
    claim_for_dispatch(const std::string& job_id, const std::string& agent_id, int expected_slices,
                       const std::string& execution_id, std::int64_t now_ms, const Fence& fence);

    /// in_flight -> pending for a target that was not sent, stamped `now_ms`. `slices` stays, so an
    /// execution id is never reused.
    bool revert_claim(const std::string& job_id, const std::string& agent_id,
                      const std::string& execution_id, std::int64_t now_ms);

    /// canary -> running.
    bool advance_job(const std::string& job_id, std::int64_t now_ms);

    /// Sets the trial window's end of a `canary` job whose window is not yet set, once: a later
    /// call is a guarded miss, so no caller can move a window. false = not set (a miss or error).
    [[nodiscard]] bool start_trial(const std::string& job_id, std::int64_t deadline_ms);

    /// `expected_from` (canary|running) -> `to` (complete|failed|cancelled); in
    /// the same transaction every pending or in_flight device of the job becomes
    /// `unknown` with reason `job_<to>`.
    bool finish_job(const std::string& job_id, const std::string& expected_from,
                    const std::string& to, const std::string& reason, std::int64_t now_ms);

    /// One clock-guarded retention pass (the shared guard, docs/clock-guarded-retention.md):
    /// deletes settled device rows older than `kRetentionWindowMs`, at most the adapting cap of
    /// them, their match rows with them by cascade, and removes a terminal job row that has no
    /// device row left. Returns the device rows deleted: 0 for a declined, lock-skipped or empty
    /// pass, including a pass that removed only job rows; -1 when the store is not open or the
    /// pass failed (counted as a write degrade). The whole pass is one transaction, so a crash or
    /// a failed job statement undoes the device delete, the cascade and the job delete together;
    /// a replay is idempotent; a second replica skips on the advisory lock; a pass that reaches
    /// its cap leaves the rest for the next pass. A job row whose device rows are only partly
    /// deleted stays until its last device row goes, and a job row left without device rows is
    /// removed by the next pass that holds the lock and is not declined, whether or not that pass
    /// deletes a device row. Call from one thread.
    [[nodiscard]] int run_retention_prune();

    /// One slice's answer, in ONE transaction, only while the device is
    /// `in_flight` on `expected_execution_id`; the device is stamped `now_ms`. Stores, in answer
    /// order, each row not already held (whole-text comparison) up to `kMaxMatchRows`. A new row
    /// that did not fit sets `row_capped`, which is never cleared. The device becomes `capped` when
    /// `next_state` is `done` and `row_capped` is set; every other `next_state` is written as it is,
    /// so a full device with a cursor is still searched. A row holding a NUL byte or longer than
    /// `kMaxMatchRowBytes` makes the whole call refuse: not applied, not a degrade, nothing
    /// truncated.
    [[nodiscard]] RecordResult record_answer(const std::string& job_id, const std::string& agent_id,
                                             const std::string& expected_execution_id,
                                             const DeviceUpdate& update,
                                             const std::vector<std::string>& match_rows,
                                             std::int64_t now_ms);

private:
    enum class Dir { read, write };
    void note_degrade(Dir dir, const char* reason) const;
    /// True when a `... RETURNING` statement ran; false (logged, counted as a
    /// query error) when it failed.
    bool checked(Dir dir, const char* op, const pg::PgResult& res) const;
    /// `checked` and a row came back. No row is a guarded miss, never a degrade.
    bool changed(Dir dir, const char* op, const pg::PgResult& res) const;
    /// One transaction. No lease in time is a pool timeout; a BEGIN that was
    /// refused, or a body that returned true and did not commit, is a query error;
    /// a body that returned false is a guarded miss or a statement failure it
    /// already counted itself.
    bool run_txn(const std::function<bool(pg_conn*)>& body);
    /// One device read: the open check, a bounded lease, the statement, the row mapping. nullopt =
    /// the store could not answer, and the degrade is counted.
    [[nodiscard]] std::optional<std::vector<DeviceRow>>
    read_devices(const char* op, const std::string& sql, const std::vector<std::string>& params);

    /// The body of the single-job reads: one lease, one statement, the row mapping. `key_column` is a
    /// literal column name of `jobs`, never caller text.
    [[nodiscard]] std::expected<std::optional<JobRow>, std::string>
    read_one_job(const char* op, const char* key_column, const std::string& key,
                 const std::string* created_by);

    pg::PgPool& pool_;
    yuzu::MetricsRegistry* metrics_{nullptr};
    /// Steady-clock ms of the last non-query degrade warning, -1 before the first.
    mutable std::atomic<std::int64_t> last_warn_ms_{-1};
    /// The device-row cap of the next prune pass; in memory, per replica.
    std::atomic<int> prune_cap_{kPruneCapPerPass};
    bool open_{false};
};

} // namespace yuzu::server
