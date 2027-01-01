#pragma once

/// @file guaranteed_state_store.hpp
/// Server-side storage for Yuzu Guardian — the "Guaranteed State" system.
/// Migrated to PostgreSQL (ADR-0006/0008/0009/0038, schema
/// `guaranteed_state_store`); was `guaranteed-state.db` (SQLite). See
/// docs/yuzu-guardian-design-v1.1.md §9.1 for the schema design and
/// docs/adr/0038-guaranteed-state-store-postgres-migration.md for the
/// migration's posture decisions (this header follows that ADR verbatim);
/// its Update records `migrate_from_sqlite()`'s retirement
/// (chore/retire-migrate-from-sqlite-batch-b, #3623) — `server.cpp` now runs
/// a detect-and-warn probe over the legacy file instead.
///
/// Responsibilities:
///   - Persist GuaranteedStateRule definitions (yaml_source is authoritative;
///     the denormalised columns are for indexing / listing / RBAC filtering).
///     Caller (REST handler) is responsible for deriving the denormalised
///     fields (severity / os_target / scope_expr) from yaml_source atomically
///     on create/update — the store does NOT re-parse.
///   - Persist GuaranteedStateEvent rows reported by agents (drift detected,
///     drift remediated, guard unhealthy, resilience escalated, etc.).
///   - Reap expired events + their DEX projection via `reap_expired()`, called
///     from the server's maintenance tick (the #2496 `gc_sweep` clock-guarded
///     shape — see the .cpp) so multi-GB/day ingest during a fleet-wide
///     incident does not grow the database unbounded.
///
/// Events are an **immutable audit-style log** — intentionally no foreign key
/// from `guaranteed_state_events.rule_id` to `guaranteed_state_rules(rule_id)`.
/// When a rule is deleted, its historical events remain for forensic review.
/// Time-based expiry is the single retention mechanism for events. An agent decommission
/// (`delete_agent`) does not change that: it deletes the agent's per-agent order row, retires its
/// pending census evidence (clears the pending flag of its pending events) and deletes its census
/// rows, and no event row is deleted.
///
/// ── Posture (ADR-0012 §1 / ADR-0038), split by table family ─────────────────
///  - **Rules + meta reads — AUTHORITATIVE, type-distinguishable** (the
///    catastrophic read): `list_rules` / `rule_names` / `rule_names_for`
///    return `std::expected<std::vector<T>, std::string>`; `get_rule` keeps a
///    three-state `std::expected<std::optional<Row>, GuaranteedStateReadError>`
///    (found / genuinely-absent / degraded — mirrors
///    `CiReadError`, device_inventory_types.hpp). `agent_rule_statuses` /
///    `agent_rule_statuses_for_agent` / `errored_rule_count` (enforce-gate/
///    census/ADR-0017 list-read input) are the same
///    `std::expected<..., std::string>` shape. A degraded read
///    collapsing to silent empty would push an EMPTY rule set to the fleet —
///    a Guardian-wide disarm — so every push/reconcile consumer MUST abort
///    (503 / no-op push) on `!result`, never fan out an empty container it
///    cannot distinguish from "no rules configured".
///  - **Rule/meta writes — fail-hard**: `create_rule`/`update_rule`/
///    `delete_rule` stay `std::expected<void, std::string>`, surfaced to the
///    REST caller. `bump_policy_generation` is one atomic
///    `UPDATE ... RETURNING` (cross-process state on Postgres; the SQLite
///    read-modify-write idiom does not port).
///  - **Event/observation ingest — FAIL-SOFT** (mirrors ADR-0037 ingest): a
///    dropped enforcement-history row is re-derivable from the agent's next
///    report cycle; ingest must never block the gRPC thread. Infra-level
///    drops (pool exhaustion / lease timeout / BEGIN-prepare-exec-commit
///    failure) bump the existing `yuzu_server_guardian_events_{dropped,ingest_errors}_total` family
///    (ADR-0037 label convention) IN ADDITION to the existing four-way `EventInsertOutcome`
///    classification + its per-outcome atomics below.
///  - **Status upserts — fail-soft**; the census upsert has its own failure counter and runs in
///    the event transaction under a savepoint (ADR-0038 Update, 2026-10-31, #5674); status READS
///    stay type-distinguishable (see above).
///  - **DEX analytic reads — deferred widening (ADR-0038, follow-up #2659).**
///    The ~20 `dex_*` aggregate reads plus `query_events` / `rule_activity` /
///    `daily_remediations` / `query_observations` KEEP their plain
///    `std::vector<T>` / value-type signatures this PR (empty-on-degrade,
///    behavior-identical to the SQLite store) — the `std::optional` widening
///    fans out to ~68 call sites across 5 consumer files and is tracked as a
///    follow-up (#2659), amendable per-file. What THIS PR lands at the store
///    seam: every such read counts+logs a degrade via
///    `yuzu_server_guardian_read_degrade_total{reason}` + a sampled `DegradeSampler`
///    warn on store-not-open / lease-timeout / query-error, so the silent
///    empty is at least visible on `/metrics` even though the return type
///    does not yet distinguish it. None of these reads feeds an
///    enforce/target decision (playbook's deny-or-benign class).
///    **Named exception (#4855):** `dex_device_signal_summary` now ALSO has a
///    type-distinguishable `dex_device_signal_summary_checked` twin
///    (`std::optional`, `dex_read_checked<>`) — the per-device DEX
///    experience-score surfaces (dashboard lens, REST
///    `GET /api/v1/dex/devices/{id}`, MCP `get_dex_device_score`, and the pure
///    per-device `dex_device_score()` helper they all route through) fail
///    closed on a degrade instead of rendering it as a healthy, signal-free
///    100. The plain `dex_device_signal_summary` above stays on the store as
///    a documented, still-empty-on-degrade form (unchanged signature/
///    behaviour, kept for any caller that only wants the #2659 posture) —
///    this widens ONE read for ONE consumer class, not the #2659 fleet-wide
///    set; every other `dex_*` read above is still deferred.
///    **Second named exception (WS-A4 PR-1 fix round, sec-5):**
///    `dex_signal_summary` — the FLEET-wide twin of the read above — now ALSO
///    has a type-distinguishable `dex_signal_summary_checked` twin, for the
///    same reason: `build_dex_catalogue_model` (the `GET /api/v1/dex/catalogue`
///    + MCP `get_dex_catalogue` resource) must not render a degraded read as
///    a healthy, zero-event fleet catalogue (previously an empty vector on
///    degrade collapsed to exactly that — health 100, `total events: 0`).
///    The plain `dex_signal_summary` stays a thin `.value_or({})` wrapper for
///    every other, still-deferred (#2659) caller.

#include <atomic>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include "dex_types.hpp" // ADR-0031 WS-A4: DEX leaf value types relocated here (pure, store-free)
#include "guardian_types.hpp" // ADR-0031 WS-A4 (ninth family): GuaranteedStateRuleRow/EventRow/
                              // EventQuery/ReadError relocated here (pure, store-free) — see that
                              // header's own comment for the ODR-safe relocation shape

namespace yuzu {
class MetricsRegistry;
}

namespace yuzu::server::pg {
class PgPool;
}

namespace yuzu::server {

// Reserved sentinel rule_id marking a RULELESS DEX observation (no live rule).
// Single server-side source of truth — `is_reserved_rule_id` (the projection +
// census guard) and `ingest_guardian_response` (the blast-radius feed gate)
// both reference this, so a rename can't silently desync the two paths
// (gov architect/consistency). MUST stay equal to the agent's
// `kObservationRuleSentinel` (agents/core .../dex_event.hpp) — different binary,
// shared wire convention.
inline constexpr const char* kObservationRuleId = "__observation__";

// GuaranteedStateRuleRow / GuaranteedStateEventRow / GuaranteedStateEventQuery
// / GuaranteedStateReadError were relocated VERBATIM to the pure
// "guardian_types.hpp" (included above) for the ADR-0031 WS-A4 GuardianApi
// seam (ninth family); they remain in namespace yuzu::server and every
// includer keeps seeing them transitively.

// ── Overview aggregation result types (Slice A dashboard overview) ───────────
struct GuardianRuleActivity {
    std::string rule_id;
    int64_t detected{0};        // drift.detected
    int64_t remediated{0};      // drift.remediated
    int64_t failed{0};          // remediation.failed
    int64_t unhealthy{0};       // guard.unhealthy
    int64_t distinct_agents{0}; // distinct agents with any event in the window
    std::string last_activity;  // max timestamp in window ("" if none)
};

struct GuardianDayCount {
    std::string day;        // YYYY-MM-DD
    int64_t remediated{0};
    int64_t failed{0};
};

struct GuardianAgentRuleStatus {
    std::string agent_id;
    std::string rule_id;
    std::string state;       // "compliant" | "drifted" | "errored"
    std::string updated_at;  // ISO-8601 of the event that set it
    // Ordering evidence (schema v4). `order_uncertain` is sticky: the order of the verdict
    // persisted for this pair cannot be proven. `projection_pending`: a retained event
    // for this pair has not reached the row. Both false does not establish freshness or
    // completeness: an event that never arrived leaves no trace.
    bool order_uncertain{false};
    bool projection_pending{false};
};

// The DEX read-model value types (GuardianObservationRow + the Dex* observation
// aggregations) were relocated verbatim to the pure "dex_types.hpp" (included
// above) for the ADR-0031 WS-A4 DexApi seam; they remain in namespace
// yuzu::server and every includer keeps seeing them transitively.

// Hard upper bound on `GuaranteedStateEventQuery::limit` and every DEX
// `limit` parameter. Defence-in-depth: materialising millions of rows into a
// std::vector would produce a GB-scale RSS spike.
inline constexpr int kMaxEventsLimit = 10'000;

// Default retention for `guaranteed_state_events` (+ its lockstep
// `guardian_observations` projection). 30 days matches `audit_store`.
// Override via the GuaranteedStateStore constructor.
inline constexpr int kDefaultEventRetentionDays = 30;

// Outcome of a single-event ingest. The agent journal re-sends on every
// reconnect, so a matching-fields event_id redelivery is EXPECTED + idempotent
// — it must be quiet and counted apart from a genuine collision (same
// event_id but MISMATCHED immutable fields). Ingest runs the DEX blast-radius
// + alert observers ONLY on `Inserted`; Redelivered / Conflict / Error all
// return before the observers.
enum class EventInsertOutcome { Inserted, Redelivered, Conflict, Error };

/// The three points of the per-agent order step at which the test seam
/// `set_agent_step_gap_hook_for_test` runs, in the order a step reaches them. `EnsureToDecide` is
/// between the first Ensure and the first DECIDE; `BeforeRetryEnsure` is after a first DECIDE that
/// returned no row and before the retry's Ensure; `RetryEnsureToDecide` is between the retry's
/// Ensure and the retry's DECIDE. Never reached outside a test that sets the hook.
enum class AgentStepGap { EnsureToDecide, BeforeRetryEnsure, RetryEnsureToDecide };
struct EventInsertResult {
    EventInsertOutcome outcome{EventInsertOutcome::Error};
    std::string error; // set for Conflict (mismatch detail) + Error (db message); empty otherwise,
                       // except that a Redelivered result can carry the fault text of a Repair that
                       // met a store fault (the ingest logs it)
    std::int64_t committed_wall_ns{0}; ///< Application-observed wall-clock instant (ns since the
                                        ///< Unix epoch) captured immediately after a successful
                                        ///< COMMIT, for `Inserted` only — 0 for every other
                                        ///< outcome. This is NOT a durable column and NOT the
                                        ///< database's internal commit instant: it is a
                                        ///< benchmark-diagnostic field on this in-memory result
                                        ///< only (#4606 criterion-10 T_server). Never persisted.
    /// True only on `Error`, and only when the failure is PERMANENT for this report: sending the
    /// same bytes again can never succeed, so a caller that would otherwise ask for a re-send
    /// must not. Set at exactly two sites, the embedded-NUL early return and an INSERT that failed
    /// with a SQLSTATE `is_permanent_insert_sqlstate` accepts; every other `Error` (pool wait,
    /// BEGIN, SAVEPOINT, COMMIT, an aborted transaction, no SQLSTATE) is retryable and leaves this
    /// false. LAST in the struct so the shorter aggregate initialisers (`{outcome, error}`,
    /// `{outcome, error, committed_wall_ns}`) stay valid. A permanent failure does NOT count on
    /// `events_ingest_errors_` (a device can cause it, so it must not drive the ingest-error alert).
    bool permanent{false};
};

/// Whether an INSERT of one event that failed with this SQLSTATE can never succeed on a re-send of
/// the same report: SQLSTATE class 22 (data exception: invalid encoding, malformed text, value out
/// of range) and exactly `54000` (program limit exceeded: an index entry too large for its btree
/// page, which the unbounded, device-authored `event_id`, `rule_id` and `severity` columns can
/// reach). Everything else is RETRYABLE: other 54xxx (`54001` statement too complex, `54011` too
/// many columns, `54023` too many arguments) are not caused by one report's bytes, and so are
/// `23505` (handled as a redelivery or a sequence collision), `40001`/`40P01` (serialisation and
/// deadlock), `53xxx` (resources), `57xxx` (shutdown, cancel), `08xxx` (connection), `25P02` (an
/// aborted transaction), `XX000` and class 42 (a server or schema fault). An empty, short, long or
/// non-alphanumeric string (libpq gave no SQLSTATE: a client-made error) is retryable too: an
/// unknown cause must never read as permanent. The class-22 rule is safe only because the events
/// table has no trigger, generated column or check expression of its own: a server-side object on
/// it that raised a class-22 code would read as a device fault, and the report would be
/// acknowledged and dropped. Re-derive this list before adding one. Pure; the one place this rule
/// is written.
[[nodiscard]] bool is_permanent_insert_sqlstate(std::string_view sqlstate) noexcept;

// GuaranteedStateReadError (the type-distinguishable single-object read
// error surface for `get_rule`) was relocated to "guardian_types.hpp" too —
// see that header's comment.

/// Result of GuaranteedStateStore::raise_policy_generation(): the stored generation before and
/// after, and whether the raise increased it.
struct PolicyGenerationRaise {
    uint64_t previous{0};
    uint64_t resulting{0};
    bool raised{false};
};
/// `kOutOfRange`: the target is outside 1..guardian::kMaxPolicyGenerationTarget.
/// `kStoreUnavailable`: the store could not read or write the counter (never reported as 0).
enum class PolicyGenerationRaiseError { kOutOfRange, kStoreUnavailable };

/// Cap on the rule ids `GuaranteedStateStore::unrepresented_pending_for_agent` returns (#7217). The
/// count is exact and never capped; only the id list is.
inline constexpr std::size_t kUnrepresentedPendingIdCap = 50;

/// Cap on the agent ids `GuaranteedStateStore::unordered_agents` returns. The count is exact and
/// never capped; only the id list is.
inline constexpr std::size_t kUnorderedAgentIdCap = 50;

/// Result of `GuaranteedStateStore::unrepresented_pending_for_agent`: how many (agent, rule) pairs of
/// one device have a retained `projection_pending` event and NO census row, and the first
/// `kUnrepresentedPendingIdCap` of their rule ids in `rule_id` order. `count > rule_ids.size()`
/// means the list is truncated.
struct UnrepresentedPendingSummary {
    std::int64_t count{0};
    std::vector<std::string> rule_ids;
};

/// Why `unrepresented_pending_for_agent` failed (#7217). `kStatementTimeout` is SQLSTATE 57014: the
/// read ran past its time budget, most likely because of the size of the retained pending backlog,
/// so a retry usually fails identically until the cause clears. Everything else (store not open, pool timeout,
/// BEGIN / SET LOCAL / query failure) is `kUnavailable` and is worth retrying.
enum class UnrepresentedPendingFault { kUnavailable, kStatementTimeout };

struct UnrepresentedPendingError {
    UnrepresentedPendingFault kind{UnrepresentedPendingFault::kUnavailable};
    std::string message;
};

class GuaranteedStateStore {
public:
    /// Borrows the shared pool and runs the `guaranteed_state_store` schema
    /// migration on a pinned lease. `is_open()` is false if the lease was
    /// empty or the migration failed. `now_fn`, when set, replaces
    /// `reap_expired()`'s process-clock read (`std::chrono::system_clock`) —
    /// unset (default) uses the real clock; this is a test seam only (mirrors
    /// `PolicyEvaluator::Deps::now_fn`), never wired from production. As of
    /// #2663 (fjarvis review) this value feeds ONLY the cheap pre-transaction
    /// plausibility check — every retention DECISION reads PostgreSQL's own
    /// clock instead (`AuditStore::cleanup_once`'s `#2360/1d` shape), so
    /// `now_fn` can no longer move a reap verdict.
    explicit GuaranteedStateStore(pg::PgPool& pool,
                                   int retention_days = kDefaultEventRetentionDays,
                                   std::function<int64_t()> now_fn = nullptr);

    GuaranteedStateStore(const GuaranteedStateStore&) = delete;
    GuaranteedStateStore& operator=(const GuaranteedStateStore&) = delete;

    [[nodiscard]] bool is_open() const noexcept { return open_; }
    /// The retention window this store was constructed with and actually
    /// enforces (days; <= 0 means "never expire"). Read-only: the value is
    /// copied at construction and never re-read, so this is the ENFORCED
    /// figure, which can differ from Config / a stored runtime override.
    [[nodiscard]] int retention_days() const noexcept { return retention_days_; }

    /// Wire a metrics registry for `yuzu_server_guardian_read_degrade_total{reason}`
    /// (DEX/analytics reads) and the existing `yuzu_server_guardian_events_{dropped,ingest_errors}_total` family
    /// (fail-soft ingest) and the reap-pass counter. Set ONCE during
    /// single-threaded startup, before serving — the pointer is read without
    /// synchronisation on serving threads. A null registry (default, e.g.
    /// unit tests) disables emission; every emit site is null-guarded.
    void set_metrics(yuzu::MetricsRegistry* m) noexcept { metrics_ = m; }

    /// How many `dex_app_stability_checked` reads may run at once. Each holds a
    /// lease for its whole multi-second aggregation, so without a budget a
    /// handful of callers hold every lease of the shared pool.
    static constexpr int kDexAppsConcurrentReads = 4;
    /// Test seam: a budget of 0 refuses every Apps read, so the refusal path is
    /// reachable without holding real concurrent queries.
    void set_apps_read_budget_for_test(int n) noexcept { apps_read_budget_ = n; }

    /// Test seam for the Apps read's concurrency budget: `fn` runs once per read, after the budget
    /// slot is taken and before the lease, so a test can hold several reads at that point. Set it
    /// before the store is used concurrently and clear it with an empty function after the
    /// threads have joined. Production leaves it empty (a no-op).
    void set_apps_read_barrier_for_test(std::function<void()> fn) { apps_read_barrier_ = std::move(fn); }

    /// Test seam for the census lock order: `fn` runs immediately after the pair-lock statement
    /// (every pending event row of the (agent, rule) pair, locked in `ingest_seq` order) returns
    /// and before the census row is touched, so a test can hold one writer at that point while a
    /// second writer, or `delete_rule`, runs. Production leaves it empty (a no-op). Set it before
    /// the store is used concurrently and clear it with an empty function.
    void set_census_lock_barrier_for_test(std::function<void()> fn) {
        census_lock_barrier_ = std::move(fn);
    }

    /// Test seam for the per-agent order step (schema v5): `fn(gap, agent_id)` runs on the ingest
    /// thread, inside the open transaction, at each `AgentStepGap` of a census-bearing first
    /// delivery or batch row, so a test can commit or hold a competing write to the agent's order
    /// row in the gap between Ensure and DECIDE. It may block (a parked writer is observed through
    /// `pg_stat_activity`). A Repair runs no agent step, so it never reaches it. Production leaves
    /// it empty (a no-op). Set it before the store is used concurrently and clear it with an empty
    /// function.
    void set_agent_step_gap_hook_for_test(std::function<void(AgentStepGap, const std::string&)> fn) {
        agent_step_gap_hook_ = std::move(fn);
    }

    /// Test seam: `false` skips the per-agent order step for every first delivery and batch row
    /// (default `true`). Under schema v5 two first deliveries of one agent serialise on the
    /// agent's order row, so a test that overlaps two same-agent writers inside the census can
    /// only reach that schedule at the census SQL level, with the step off. Production never
    /// sets it. Atomic, so a setter never races an ingest on another thread.
    void set_agent_step_enabled_for_test(bool enabled) noexcept {
        agent_step_enabled_.store(enabled, std::memory_order_relaxed);
    }

    /// The agent order step's own `lock_timeout` and `statement_timeout` (this value plus
    /// `kAgentStepStatementMarginMs`), in milliseconds. The lock bound is per lock wait and the
    /// statement bound is the whole of each statement (Ensure, DECIDE, and the one re-run after a
    /// concurrent delete), so a step can hold its pooled connection for the sum of its statements.
    /// See the Timeouts paragraph on `agent_order_step`.
    static constexpr int kAgentStepLockTimeoutMs = 1000;

    /// The margin by which the step's `statement_timeout` exceeds its `lock_timeout` (so the
    /// statement bound is 1 s + 2 s = 3 s). It is above the lock bound for two reasons. First, a
    /// lock wait begins after its statement does, so at equal values the statement timeout would
    /// always end the wait (57014) and the lock timeout (55P03) could never be reached. Second,
    /// and the reason it is 2 s and not a few hundred ms: one statement can wait in TWO stages,
    /// the tuple-lock queue and then the holder's transaction, and each stage has its own
    /// `lock_timeout`, so a single statement's waits can total two lock bounds even when every
    /// individual wait is under one. Measured on a toy schema with the real Ensure and DECIDE
    /// shapes: with a 1.5 s statement bound, a burst of about 50 first deliveries on one agent row,
    /// each holding the row for a 10 to 20 ms commit, failed 12 to 37 of 50 with 57014 although
    /// every individual lock wait was under 1 s. A failed delivery is stored pending and is not
    /// resent (acks are unconditional), so that is a stranded row from plain same-agent contention.
    /// At 2 s of margin the statement bound covers two full lock bounds. It is still a ceiling, not
    /// a promise: a same-agent burst whose waits exceed it stores the delivery pending (see the
    /// Timeouts paragraph on `agent_order_step`).
    static constexpr int kAgentStepStatementMarginMs = 2000;

    /// Test seam: the `lock_timeout` the agent order step applies, in milliseconds (default
    /// `kAgentStepLockTimeoutMs`). A test that parks a delivery behind a held lock and expects the
    /// delivery to wait and succeed raises it so the margin does not depend on the production
    /// bound. Production never sets it, so it is inert by default. Atomic, so a setter never races
    /// an ingest on another thread.
    void set_agent_step_lock_timeout_ms_for_test(int ms) noexcept {
        agent_step_lock_timeout_ms_.store(ms, std::memory_order_relaxed);
    }

    /// The statement timeout a Repair of a pending event applies to its census statements, in
    /// milliseconds, next to the step's lock bound above. A Repair holds the agent's order row
    /// `FOR SHARE` from its clock read to the end of its transaction, so an unbounded census
    /// statement (P-1) would hold that lock, and a pooled connection, for the pool's 30 s
    /// statement timeout. At this bound the Repair is `Failed` instead (SQLSTATE 57014 rolled back
    /// to its savepoint, the evidence kept for the next redelivery). First deliveries and batch
    /// rows keep the connection's own statement timeout for their census statements (the first
    /// delivery's order step has its own 3 s bound).
    static constexpr int kRepairStatementTimeoutMs = 2000;

    /// Test seam: the statement timeout a Repair applies, in milliseconds (default
    /// `kRepairStatementTimeoutMs`). A test lowers it to reach SQLSTATE 57014 in a fraction of a
    /// second. Production never sets it. Atomic, so a setter never races an ingest on another
    /// thread.
    void set_repair_statement_timeout_ms_for_test(int ms) noexcept {
        repair_statement_timeout_ms_.store(ms, std::memory_order_relaxed);
    }

    /// How many Repairs of pending events may run at once in this process (the cap on a lease
    /// held across a Repair's statements). A Repair holds a pooled connection for the sum of its
    /// statements (the Ensure and the clock read, each under the 1 s lock bound per wait, then five
    /// census statements under 2 s each), and the pool (16 connections) is shared with auth and
    /// audit, so an unbounded storm of Repairs, which a gateway reconnect replays at up to 50 in
    /// flight per node, would starve them. Measured on one host with a toy schema: 16 of 18 probe
    /// acquires failed at a 500 ms probe bound with 50 Repair-like threads parked, and 0 with 8
    /// parked. (500 ms is the bound of Guardian's own `kIngestTimeout`; the heartbeat's is 250 ms;
    /// the audit store's are 2 s read and 4 s write.) At the cap, a Repair
    /// that finds it full is SHED: the event stays pending and untouched, the transaction is rolled
    /// back and the lease returned at once (see `insert_event_classified`). Repairs only: a first
    /// delivery or a batch row is never refused by it.
    static constexpr int kRepairMaxConcurrent = 4;

    /// Test seam: the Repair cap (default `kRepairMaxConcurrent`). A test lowers or raises it to
    /// reach the shed path with few threads. Production never sets it. Atomic, so a setter never
    /// races an ingest on another thread.
    void set_repair_max_concurrent_for_test(int n) noexcept {
        repair_max_concurrent_.store(n, std::memory_order_relaxed);
    }

    /// Repairs in flight now (holding an admission), and how many were shed at the cap since
    /// start. Lock-free reads, for tests.
    int repairs_in_flight() const noexcept { return repairs_in_flight_.load(); }
    uint64_t repairs_shed_total() const noexcept { return repairs_shed_.load(); }

    /// The census statements whose PLANS a test pins (P-1), exactly as the store sends them: the
    /// upsert (`$1`..`$12`) and the fold (`$1`..`$4`). A read of two string constants, no state.
    struct CensusSqlForTest {
        const char* upsert;
        const char* fold;
    };
    [[nodiscard]] static CensusSqlForTest census_sql_for_test() noexcept;

    /// Test seam for `unrepresented_pending_for_agent` (#7217): while `fn` is set, every call that
    /// reaches the database step invokes it first and returns `std::unexpected` when it returns true,
    /// so a test can fail ONLY this read (the earlier reads on the same request keep working). The
    /// engaged-empty filter short-circuit never reaches it. Set it before the store is used
    /// concurrently; clear it with an empty function. Production leaves it empty.
    void set_unrepresented_pending_fault_for_test(std::function<bool()> fn) {
        unrepresented_pending_fault_ = std::move(fn);
    }

    /// Test seam: the statement timeout `unrepresented_pending_for_agent` applies, in milliseconds
    /// (default 5000). A test lowers it to reach SQLSTATE 57014 in well under a second instead of
    /// waiting out the production budget. Production never sets it. The value is atomic, like
    /// its sibling `apps_read_budget_`, so a read on another thread never races the setter.
    void set_unrepresented_pending_timeout_ms_for_test(int ms) noexcept {
        unrepresented_pending_timeout_ms_.store(ms, std::memory_order_relaxed);
    }

    /// Test seam for the pre-commit health check: `fn` runs with the transaction's `PGconn*` (as
    /// `void*`, this header does not include libpq) immediately before each of the three
    /// `txn_healthy` checks (the repair of a redelivered pending event, a single-event insert, a
    /// batch insert), so a test can put the transaction into the aborted state and prove the commit
    /// is refused instead of reporting success for a transaction that stored nothing. The handle is
    /// borrowed for the call only: do not retain it, and do not COMMIT or ROLLBACK through it.
    /// Production leaves it empty (a no-op). Set it before the store is used concurrently and clear
    /// it with an empty function.
    void set_pre_commit_hook_for_test(std::function<void(void*)> fn) {
        pre_commit_hook_ = std::move(fn);
    }

    // Rule CRUD. Mutating methods return `std::expected<void, std::string>`
    // (fail-hard — ADR-0038 posture). Duplicate-UNIQUE collisions (name or
    // rule_id) are reported as an error prefixed with `kConflictPrefix` so
    // REST handlers map them to HTTP 409 (see `store_errors.hpp`).
    std::expected<void, std::string> create_rule(const GuaranteedStateRuleRow& row);
    /// The text (after `kConflictPrefix`) `update_rule` answers when `expected` is given and the
    /// stored rule no longer equals it. Callers compare against this to word their remediation.
    static constexpr std::string_view kRuleModifiedSinceRead =
        "rule changed since it was read; read it again and retry";
    /// Write `row` over the stored rule of the same id.
    ///
    /// `expected`, when given, is the row the caller read and built `row` from: the UPDATE then
    /// lands only while the stored rule still equals it in every column the update writes, and in
    /// `created_at`, and in its row token (`GuaranteedStateRuleRow::row_token`, the row's `xmin`
    /// as read: every get_rule / list_rules row carries it), and otherwise answers a conflict
    /// (`kRuleModifiedSinceRead`) with nothing written. The row token is what refuses a write over
    /// a rule that was deleted and created again under the same `rule_id` (#8952 D-up-2), even
    /// within one second and with identical content; `created_at` alone could not, at one-second
    /// resolution. The token also changes on every update, so a write over a rule updated since
    /// it was read is a conflict even when the update left every column as it was (measured on
    /// PostgreSQL). It is a 32-bit transaction id, so it repeats only after about four billion
    /// transactions. The content comparison refuses the lost update of two parallel edits,
    /// including an enable/disable that rewrites the whole row with the version unchanged
    /// (D-up-1). A missing rule is still `not found`. Without it the write is last-writer-wins. Every production writer (REST PUT, MCP update, dashboard
    /// edit, dashboard enable/disable) passes it.
    std::expected<void, std::string> update_rule(const GuaranteedStateRuleRow& row,
                                                 const GuaranteedStateRuleRow* expected = nullptr);
    std::expected<void, std::string> delete_rule(const std::string& rule_id);
    /// Decommission erasure (ADR-3018 Decision 11 cascade member, #5675). One transaction in the
    /// census writers' lock order: the agent's `guardian_agent_order` row is deleted first, then
    /// the agent's pending events are locked in `ingest_seq` order and retired
    /// (`projection_pending = false`), then the agent's census rows are deleted. No rule row is
    /// locked. True iff the transaction committed; zero rows is still true (idempotent).
    /// False on an empty id, a store that is not open, a lease timeout, a failed statement or a
    /// failed COMMIT (the whole transaction is rolled back). The event log and the DEX
    /// observations are NOT erased (they expire by retention, which is 30 days by default; rows
    /// written while the retention setting is 0 or below never expire). This is not a rule
    /// mutation: no policy-generation bump, no `on_rule_mutation_` hook, no push, no advisory lock. A
    /// still-running agent's next census-bearing event (after a state change, an agent restart or a
    /// rule push; not on a schedule) re-creates its census row and its order row (stop the agent
    /// first), and an agent's first event can commit an order row just after this returns: the
    /// order-row DELETE cannot see a row an in-flight first delivery has not committed.
    [[nodiscard]] bool delete_agent(std::string_view agent_id);
    /// Three-state read (ADR-0038 catastrophic-read set): found / genuinely
    /// absent (`std::nullopt`) / degraded (`std::unexpected`). Callers MUST
    /// treat a degrade as "cannot verify" (503), never as "not found" (404).
    std::expected<std::optional<GuaranteedStateRuleRow>, GuaranteedStateReadError>
    get_rule(const std::string& rule_id) const;
    /// AUTHORITATIVE, type-distinguishable (ADR-0038 catastrophic-read set):
    /// `std::unexpected` on a store/pool/query degrade, NEVER a silent empty
    /// vector — the Push fan-out / reconcile / baseline-deploy consumers MUST
    /// abort (503 / no-op push) on `!result`, never fan out an empty set they
    /// cannot distinguish from "no rules configured".
    std::expected<std::vector<GuaranteedStateRuleRow>, std::string> list_rules() const;

    // Event ingest + query. FAIL-SOFT (ADR-0038): a lease/query/transaction
    // failure is logged + counted (`yuzu_server_guardian_events_ingest_errors_total` +
    // `events_ingest_errors_total()`), never throws, never blocks the caller.
    //
    // insert_event_classified() is the primary ingest entry point: it returns the
    // four-way EventInsertResult so the caller gates DEX observers on `Inserted`,
    // treats a matching `Redelivered` as a quiet idempotent no-op, and keeps a
    // mismatched `Conflict` on the loud CC7.3 drop metric. insert_event() is the
    // back-compat convenience wrapper (Inserted/Redelivered -> ok; Conflict/Error ->
    // unexpected) for callers that don't distinguish redelivery (tests, batch seed).
    // [[nodiscard]]: the four-way outcome is what the caller gates the DEX observers on
    // (only `Inserted` may run them).
    [[nodiscard]] EventInsertResult insert_event_classified(const GuaranteedStateEventRow& row);
    std::expected<void, std::string> insert_event(const GuaranteedStateEventRow& row);

    /// Batch ingest: wraps all rows in a single transaction. On failure, the
    /// whole batch is rolled back — see the HARD CONSTRAINT note on the .cpp
    /// definition (no live caller today; must not be used for redelivery-prone
    /// ingress).
    std::expected<std::size_t, std::string>
    insert_events(const std::vector<GuaranteedStateEventRow>& rows);

    // ── DEX / analytics reads (ADR-0038 "deferred widening", #2659) ──────────
    // Plain value-type returns, empty-on-degrade — behavior-identical to the
    // SQLite store. Every degrade path (store not open / lease timeout / query
    // error) counts `yuzu_server_guardian_read_degrade_total{reason}` + a sampled
    // warn log via the store-local DegradeSampler (see the .cpp), so the loss
    // is visible on /metrics even though the type does not yet distinguish it.

    std::vector<GuaranteedStateEventRow> query_events(const GuaranteedStateEventQuery& q = {}) const;

    std::vector<GuardianObservationRow> query_observations(int limit = kMaxEventsLimit) const;

    DexCrashSummary dex_crash_summary(const std::string& since = "",
                                      const std::string& platform = "") const;
    std::vector<DexAppCrashCount> dex_top_apps(const std::string& since = "", int limit = 20) const;
    /// Platform-scoped application AND per-version stability rows in ONE
    /// statement (one snapshot); an empty `platform` means every platform. For
    /// the `app_limit` applications affecting the most devices (then events,
    /// then name; rows of `platform` only) -- the
    /// published activity order is the assembler's -- one total row (`version`
    /// nullopt, plus `version_count` and `apps_total`, the count of every
    /// qualifying application before the cut) and up to `version_limit`
    /// version rows (most devices affected first). `per_device_cap` caps each
    /// device's events in the `capped_*` sums (the stability score's caller
    /// duty); `per_subject_caps` (exact ASCII-lowercased image name, cap) replace
    /// it for the subjects they name: a subject matches when its ASCII-lowercase
    /// fold (A-Z to a-z, nothing else, byte-identical to the policy resolver's
    /// fold) equals the key, so a subject stored as "CapMe.EXE" gets the
    /// override for "capme.exe". The keys of `per_subject_caps` must be unique (a duplicate fans
    /// the join out and counts the subject's events twice). `online_agent_ids` is the population the share, rate and score are
    /// divided by: the `*_online` row figures and `capped_*` cover only those
    /// devices (so they are members of it), while `crashes`, `hangs` and
    /// `affected_devices` stay window-wide. At most `kDexAppsConcurrentReads`
    /// run at once (each holds a lease for seconds); one over the budget is
    /// refused at once. A degraded read returns the `DexReadFault` that caused it
    /// (store-not-open / pool-timeout / query-error / statement-timeout /
    /// concurrency-budget), never collapsed into an empty vector. The statement
    /// timeout is the pool's (30 s by default); the read adds no transaction of its
    /// own. Row order is unspecified (no ORDER BY):
    /// `dex_apps_model_from_rows` owns the published ranking. `app_limit` 0 returns
    /// no rows, so `apps_total` is unreportable; callers pass a positive limit.
    std::expected<std::vector<DexAppStabilityRow>, DexReadFault>
    dex_app_stability_checked(const std::string& since, const std::string& platform, int app_limit,
                              int version_limit, std::int64_t per_device_cap,
                              const std::vector<std::string>& online_agent_ids,
                              const std::vector<std::pair<std::string, std::int64_t>>&
                                  per_subject_caps = {}) const;
    std::vector<DexAppCrashCount> dex_device_top_apps(const std::string& agent_id,
                                                      const std::string& since = "",
                                                      int limit = 50) const;
    std::vector<DexModuleCrashCount> dex_top_modules(const std::string& since = "", int limit = 20) const;
    std::vector<DexDeviceCrashCount> dex_top_devices(const std::string& since = "", int limit = 20) const;
    std::vector<DexOsCrashCount> dex_crashes_by_os(const std::string& since = "") const;
    std::vector<DexDayCrashCount> dex_crashes_by_day(const std::string& since = "") const;
    std::vector<DexSignalCount> dex_signal_summary(const std::string& since = "",
                                                    const std::string& platform = "") const;
    /// Type-distinguishable twin of the above (Fix 2, WS-A4 PR-1 fix round):
    /// `std::nullopt` on a degraded read (store-not-open / pool-timeout /
    /// query-error), never collapsed into an empty vector — the fleet
    /// catalogue builder (`build_dex_catalogue_model`) needs this to avoid
    /// rendering a degraded read as a healthy fleet with zero events (the
    /// same #4855 shape `dex_device_signal_summary_checked` closes for the
    /// per-device read below). Still bumps
    /// `yuzu_server_guardian_read_degrade_total{reason}` on a degrade, same
    /// as the plain form (which is now a thin `.value_or({})` over this).
    std::optional<std::vector<DexSignalCount>>
    dex_signal_summary_checked(const std::string& since = "",
                               const std::string& platform = "") const;
    DexBootStats dex_boot_stats(const std::string& since = "") const;
    std::vector<DexDeviceBoot> dex_slowest_boots(const std::string& since = "",
                                                 int limit = 10) const;

    std::vector<DexSubjectCount> dex_signal_subjects(const std::string& obs_type,
                                                     const std::string& since = "",
                                                     int limit = 20,
                                                     const std::string& platform = "") const;
    std::vector<DexOsCrashCount> dex_signal_by_os(const std::string& obs_type,
                                                  const std::string& since = "") const;
    std::vector<DexDeviceCrashCount> dex_signal_devices(const std::string& obs_type,
                                                        const std::string& since = "",
                                                        int limit = 20,
                                                        const std::string& platform = "") const;
    std::vector<DexDayCrashCount> dex_signal_by_day(const std::string& obs_type,
                                                    const std::string& since = "",
                                                    const std::string& platform = "") const;
    std::vector<DexOsScope> dex_os_signal_scope(const std::string& since = "") const;
    std::vector<DexDaySignal> dex_signal_day_matrix(const std::string& since = "") const;

    DexEntitySummary dex_app_summary(const std::string& process_name,
                                     const std::string& since = "") const;
    std::vector<DexModuleCrashCount> dex_app_modules(const std::string& process_name,
                                                     const std::string& since = "",
                                                     int limit = 20) const;
    std::vector<DexExceptionCount> dex_app_exceptions(const std::string& process_name,
                                                      const std::string& since = "",
                                                      int limit = 20) const;
    std::vector<DexDeviceCrashCount> dex_app_devices(const std::string& process_name,
                                                     const std::string& since = "",
                                                     int limit = 20) const;
    DexEntitySummary dex_device_summary(const std::string& agent_id,
                                        const std::string& since = "") const;
    std::vector<GuardianObservationRow> dex_device_history(const std::string& agent_id,
                                                           const std::string& since = "",
                                                           int limit = 100) const;
    std::optional<GuardianObservationRow> dex_observation(const std::string& event_id) const;
    std::vector<DexSignalCount> dex_device_signal_summary(const std::string& agent_id,
                                                          const std::string& since = "") const;
    /// Type-distinguishable twin of the above (#4855): `std::nullopt` on a
    /// degraded read (store-not-open / pool-timeout / query-error), never
    /// collapsed into an empty vector — the device-score builders need this to
    /// avoid rendering a degraded read as a healthy, signal-free device. Still
    /// bumps `yuzu_server_guardian_read_degrade_total{reason}` on a degrade,
    /// same as the plain form (which is now a thin `.value_or({})` over this).
    std::optional<std::vector<DexSignalCount>>
    dex_device_signal_summary_checked(const std::string& agent_id,
                                      const std::string& since = "") const;

    std::vector<GuardianRuleActivity> rule_activity(const std::string& since = "") const;
    std::vector<GuardianDayCount> daily_remediations(const std::string& since = "") const;

    // ── Status + name lookups (ADR-0038 catastrophic-read set) ───────────────
    /// AUTHORITATIVE, type-distinguishable: feeds the enforce-gate/dashboard
    /// census — empty must stay distinguishable from "could not read".
    std::expected<std::vector<GuardianAgentRuleStatus>, std::string>
    agent_rule_statuses(const std::string& rule_id = "") const;
    std::expected<std::vector<GuardianAgentRuleStatus>, std::string>
    agent_rule_statuses_for_agent(const std::string& agent_id) const;

    /// rule_id -> name for the whole catalogue (Push/reconcile input set).
    std::expected<std::unordered_map<std::string, std::string>, std::string> rule_names() const;
    /// Bounded variant of rule_names(): resolve names ONLY for the given
    /// rule_ids. Empty input -> empty map (success, not degrade).
    std::expected<std::unordered_map<std::string, std::string>, std::string>
    rule_names_for(const std::vector<std::string>& rule_ids) const;

    /// COUNT(DISTINCT rule_id) of rules currently in `errored` state on at
    /// least one agent, joined against the live rule catalogue (ADR-0017
    /// INV-3: confinement applied in SQL, before the aggregate — never a
    /// C++ post-filter over the whole census). `agent_scope`: nullopt = the
    /// whole fleet; engaged (including empty, INV-2) = only those agents,
    /// via `agent_id = ANY($1::text[])` — an engaged-empty scope returns 0
    /// WITHOUT issuing a query (mirrors `rule_names_for`'s empty-input
    /// posture: success, not degrade). AUTHORITATIVE like its
    /// catastrophic-read siblings above: `std::unexpected`, never a silent
    /// 0, on any store/query failure.
    std::expected<std::size_t, std::string>
    errored_rule_count(const std::optional<std::vector<std::string>>& agent_scope) const;
    /// COUNT(DISTINCT rule_id) of live rules with an order-uncertain census row or a pending event
    /// on at least one in-scope represented pair; same scope contract as errored_rule_count.
    std::expected<std::size_t, std::string>
    uncertain_rule_count(const std::optional<std::vector<std::string>>& agent_scope) const;

    /// The `guardian_agent_order` row of ONE device: `nullopt` = no row (the agent never had a
    /// census-bearing event accepted, or was decommissioned), which is an answer, not a failure.
    /// AUTHORITATIVE: `std::unexpected`, never a silent `nullopt`, on any store/query failure.
    std::expected<std::optional<GuardianAgentOrder>, std::string>
    agent_order_for_agent(std::string_view agent_id) const;

    /// Agents currently unordered (the latest accepted unpaired census-bearing event is later than
    /// the pair clock, a NULL clock reading as 0, or the pair clock is recorded more than 300 s in
    /// the database's future; one SQL definition shared with `agent_order_for_agent`'s
    /// `currently_unordered` and `unordered_agent_count`, so the value can change with no event
    /// when the database clock passes a recorded future clock): the exact count and the first
    /// `kUnorderedAgentIdCap` ids in
    /// `agent_id COLLATE "C"` order. Same scope contract as `uncertain_rule_count`: `nullopt` = the
    /// whole fleet; engaged-empty = `{0, {}}` WITHOUT a query; a non-empty scope is applied IN SQL,
    /// so the count never includes a hidden agent. `std::unexpected`, never a silent zero, on any
    /// store/query failure.
    std::expected<UnorderedAgentsSummary, std::string>
    unordered_agents(const std::optional<std::vector<std::string>>& agent_scope) const;

    /// The fleet-wide count of `unordered_agents` (same predicate), with no id list: the 15 s gauge
    /// sweep's read, so it does not pay for an ORDER BY / window pass it discards. Runs under a 1 s
    /// `SET LOCAL statement_timeout`. `std::unexpected`, never a silent zero, on any failure,
    /// counted on the `guardian_census` degrade source (the gauge's own, never the request path's
    /// `guardian_rules`). The request path keeps `unordered_agents`.
    std::expected<std::int64_t, std::string> unordered_agent_count() const;

    /// Pairs of ONE device (`agent_id`) that have a retained `projection_pending` event and NO census
    /// row (#7217): evidence the represented-pair reads cannot show. `rule_filter`: `nullopt` = every
    /// rule; engaged-empty = `{0, {}}` without a lease or a seam call; non-empty = only those
    /// rule ids (the Baseline-anchored form passes the deployed snapshot). `count` is the exact
    /// number of distinct qualifying rule ids; `rule_ids` the first `kUnrepresentedPendingIdCap` in
    /// byte order of `rule_id` (`COLLATE "C"`, so the same ids on every cluster). No live-rule join:
    /// a pending event can outlive its rule only through the #6829 race, and that is exactly the
    /// evidence this read exists to disclose. Runs under a 5 s `SET LOCAL statement_timeout`. An
    /// engaged-empty filter is answered without touching the store; every other failure (store not
    /// open, pool timeout, BEGIN / SET LOCAL / query error, timeout expiry) is `std::unexpected`,
    /// counted on the `guardian_census_device` degrade source, NEVER a zero. SQLSTATE 57014 is
    /// `UnrepresentedPendingFault::kStatementTimeout` (reason `statement_timeout`): the retained
    /// pending backlog is too large for the time budget, so a retry fails identically.
    std::expected<UnrepresentedPendingSummary, UnrepresentedPendingError>
    unrepresented_pending_for_agent(const std::string& agent_id,
                                    const std::optional<std::vector<std::string>>& rule_filter) const;

    std::size_t rule_count() const;
    /// Type-distinguishable twin of `rule_count()`: an error string on a store that is not open,
    /// a pool timeout or a failed query, never 0 (the degrade-collapsing `rule_count()` would
    /// read as an empty rule set).
    std::expected<std::size_t, std::string> rule_count_checked() const;

    /// Events stored with pending census evidence (their census write failed; a redelivery or
    /// `delete_rule` retires it). Bounded by a 5 s statement timeout; an error means "not
    /// answered", never zero.
    std::expected<std::int64_t, std::string> pending_projection_count_checked() const;
    std::size_t event_count() const;

    // Monotonic policy generation — the version stamp of the rule SET, bumped
    // atomically on every create/update/delete. Persisted (survives restart)
    // and strictly increasing. std::nullopt is a degraded read (store not open, lease
    // timeout, query error) and ALSO a stored value below zero, which only out-of-band SQL
    // can produce; raise_policy_generation() repairs that row.
    std::optional<uint64_t> current_policy_generation() const;

    // Bump the persisted policy generation WITHOUT mutating any rule (the
    // Baseline deploy and delete path). Logs on failure and answers whether the
    // generation moved: false for a store that is not open, a lease that timed out,
    // a failed statement or a missing generation row. A caller that must tell its
    // own caller reads the answer; the rule writes bump inside their own transaction.
    bool bump_policy_generation();

    /// Raise the persisted policy generation to `target`, never lowering it: the stored value
    /// becomes max(stored, target) in one transaction that holds the `guardian_meta` row lock
    /// from the read of `previous` through the write, so concurrent raises and the ordinary
    /// `value + 1` bumps serialise on that row and `previous` is the value this raise actually
    /// replaced. `raised` is true iff the stored value increased.
    ///
    /// The store re-enforces 1 <= target <= guardian::kMaxPolicyGenerationTarget
    /// (`kOutOfRange`); a store that is not open, a pool timeout, a failed statement and a
    /// missing `policy_generation` row are all `kStoreUnavailable` and never read as a
    /// generation of 0. When `raised`, `on_rule_mutation_` runs after the commit with no lease
    /// held, so this replica drops the caches keyed by the old generation; when not raised
    /// nothing changed and it does not run. This never pushes anything to agents: the
    /// heartbeat reconcile converges them to the new generation.
    std::expected<PolicyGenerationRaise, PolicyGenerationRaiseError>
    raise_policy_generation(int64_t target);

    /// Optional post-mutation hook (#5513 chaos-F1). Invoked once per successful rule
    /// create_rule / update_rule / delete_rule, and once per raise_policy_generation() that
    /// raised the stored value, AFTER the mutation committed and AFTER
    /// the best-effort policy-generation bump was attempted, whether or not that bump
    /// succeeded (a failed bump leaves the generation unchanged, so a cache keyed by
    /// generation cannot notice the edit on its own). Contract: called on the MUTATING
    /// thread with no pool lease and no store lock held; must be cheap and non-blocking
    /// (it sits on the REST/MCP write path); an exception is caught and logged at warn,
    /// never propagated (the mutation is already durable); may be empty (the default).
    /// Set once during single-threaded wiring, before the store is shared; it is not
    /// synchronised against concurrent mutation. NOT invoked by bump_policy_generation(), nor by
    /// a raise_policy_generation() that left the value unchanged.
    /// Baseline deploy, delete and a deployed create commit in BaselineStore, which has its own
    /// hook of the same shape (BaselineStore::set_on_baseline_mutation, wired to the same
    /// invalidations through one ServerImpl wrapper), so they are covered before the caller's
    /// own bump and fan-out run.
    void set_on_rule_mutation(std::function<void()> hook);

    // Observability — lock-free cumulative counters for Prometheus scraping.
    uint64_t events_written_total() const noexcept { return events_written_.load(); }
    uint64_t events_reaped_total() const noexcept { return events_reaped_.load(); }
    uint64_t observations_proj_failures_total() const noexcept {
        return observations_proj_failures_.load();
    }
    uint64_t census_proj_failures_total() const noexcept { return census_proj_failures_.load(); }
    uint64_t observations_reaped_total() const noexcept { return observations_reaped_.load(); }
    uint64_t events_dropped_total() const noexcept { return events_dropped_.load(); }
    uint64_t events_redelivered_total() const noexcept { return events_redelivered_.load(); }
    uint64_t events_ingest_errors_total() const noexcept { return events_ingest_errors_.load(); }

    /// Clock-guarded retention sweep (#2496 `gc_sweep` shape — ADR-0038,
    /// replaces the SQLite background cleanup thread). Called from the
    /// server's maintenance tick (~60-minute cadence, matching the old
    /// thread's default `cleanup_interval_min`). Reaps
    /// `guaranteed_state_events` AND its lockstep `guardian_observations`
    /// projection in the SAME guarded pass (the PII projection must never
    /// outlive its parent event). One sweeping replica at a time via
    /// `pg_try_advisory_xact_lock`; a durable `gc_meta` reading +
    /// anomaly-fact-set guards against a skewed wall clock mass-expiring
    /// live rows, including the #2579 missing-anchor trigger (a pass that has
    /// not yet reached a verdict on this database, with rows already expired,
    /// declines once and anchors — this store's recorded answer is AuditStore's
    /// decline, not ResultSetStore's opt-out; see the `Facts` construction site).
    /// Emits `yuzu_server_guardian_reap_passes_total{result=swept|noop|declined|
    /// declined_no_anchor|failed|skipped_lock}`.
    void reap_expired();

private:
    pg::PgPool& pool_;
    bool open_{false};
    int retention_days_;
    std::function<int64_t()> now_fn_; // test seam only; see ctor doc
    yuzu::MetricsRegistry* metrics_{nullptr};
    std::function<void()> on_rule_mutation_; // see set_on_rule_mutation()

    void notify_rule_mutation() noexcept;

    mutable std::atomic<int> apps_reads_in_flight_{0};
    std::atomic<int> apps_read_budget_{kDexAppsConcurrentReads};

    std::atomic<uint64_t> events_written_{0};
    std::atomic<uint64_t> events_reaped_{0};
    std::atomic<uint64_t> observations_proj_failures_{0};
    // census upsert failed for a reason other than a 23503 refusal; the failure does not discard
    // the event (counted before the caller's COMMIT)
    std::atomic<uint64_t> census_proj_failures_{0};
    std::atomic<uint64_t> observations_reaped_{0};
    std::atomic<uint64_t> events_dropped_{0};      // event_id conflict, MISMATCHED payload
    std::atomic<uint64_t> events_redelivered_{0};  // event_id conflict, MATCHING payload
    std::atomic<uint64_t> events_ingest_errors_{0}; // operational ingest fault
    std::function<void()> census_lock_barrier_;     // test seam, empty in production
    std::function<void()> apps_read_barrier_;       // test seam, empty in production
    std::atomic<bool> agent_step_enabled_{true};    // test seam, true in production
    std::atomic<int> agent_step_lock_timeout_ms_{kAgentStepLockTimeoutMs}; // test seam, 1000 in production
    std::atomic<int> repair_statement_timeout_ms_{kRepairStatementTimeoutMs};   // test seam, 2000
    std::atomic<int> repair_max_concurrent_{kRepairMaxConcurrent};              // test seam, 4
    // The Repair cap: Repairs holding an admission, Repairs refused at it (also the shed log
    // sampler's count), and the sampler's last-shed time.
    std::atomic<int> repairs_in_flight_{0};
    std::atomic<uint64_t> repairs_shed_{0};
    std::atomic<int64_t> repair_shed_last_ts_{0};
    // The census-refusal log sampler (`note_refusal`): refusals counted, and the last one's time.
    std::atomic<uint64_t> census_refusals_{0};
    std::atomic<int64_t> census_refusal_last_ts_{0};
    std::function<void(AgentStepGap, const std::string&)> agent_step_gap_hook_; // test seam, empty in production
    std::function<bool()> unrepresented_pending_fault_; // test seam, empty in production
    std::atomic<int> unrepresented_pending_timeout_ms_{5000}; // test seam, 5000 in production
    std::function<void(void*)> pre_commit_hook_;    // test seam, empty in production

    // Compute ttl_expires_at = now + retention_days*86400 in epoch seconds;
    // retention_days <= 0 means "never expire" (returns 0, the sentinel the
    // reaper's `ttl_expires_at > 0` predicate excludes).
    int64_t compute_ttl_epoch() const;
};

} // namespace yuzu::server
