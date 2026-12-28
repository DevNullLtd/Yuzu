#pragma once

/// @file execution_tracker.hpp
/// Postgres-backed execution-history store (ADR-0009/0065). Schema
/// `execution_tracker`, two tables (`executions`, `agent_exec_status`).
///
/// Posture (ADR-0012 §1): AUTHORITATIVE/fail-hard construction — a
/// reachable database whose schema can't migrate/open is a fatal startup
/// error (`startup_failed_`), a posture UPGRADE from the SQLite era, where
/// migration failure set `migration_ok_ = false` but `server.cpp` never
/// checked it (the shared `InstructionDbPool`'s own `is_open()` was the
/// only thing `/readyz` keyed on). Runtime reads/writes keep their
/// pre-migration plain-container/`std::expected<std::string,std::string>`
/// shapes — this store's consumers (gRPC `AgentServiceImpl`, REST v1,
/// legacy REST, MCP, dashboard, `ScheduleRunner`) are unaffected by this
/// migration.
///
/// Backfill: NONE (ADR-0009's 2026-08-25 fresh-start-by-default amendment).
/// The legacy `instructions.db` (shared with the ScheduleEngine/
/// ApprovalManager siblings, both already migrated — ADR-0065) is never
/// read for data; construction logs a one-time "fresh start, no legacy
/// backfill" line, and the caller (`server.cpp`) runs
/// `legacy_sqlite_probe::warn_if_legacy_rows()` over the legacy file so an
/// environment where "no production fleet" turns out to be locally wrong
/// gets a loud signal instead of silent loss. This is the LAST of the 7
/// Wave-4 SQLite components — `InstructionDbPool` is deleted once this
/// store moves.

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "recount_coalescer.hpp"
#include "dispatch_position.hpp"    // DispatchPosition (#3678)
#include "response_provenance.hpp" // CommandRecord

struct pg_conn; // libpq's PGconn

namespace yuzu::server::pg {
class PgPool;
} // namespace yuzu::server::pg

namespace yuzu {
class MetricsRegistry;
} // namespace yuzu

namespace yuzu::server {

class ExecutionEventBus;
class ForensicsPluginSet; // #4990 (response_tier_filter.hpp)

struct Execution {
    std::string id;
    std::string definition_id;
    std::string status;
    std::string scope_expression;
    std::string parameter_values;
    std::string dispatched_by;
    int64_t dispatched_at{0};
    int agents_targeted{0};
    int agents_responded{0};
    int agents_success{0};
    int agents_failure{0};
    int64_t completed_at{0};
    std::string parent_id;
    std::string rerun_of;
    /// Most recent non-empty agent error_detail for this execution. Populated
    /// only when the caller passes `ExecutionQuery::include_error_detail =
    /// true` (LIST fragment) or via `get_execution(id)` which always opts in.
    /// **PII-adjacent: contains agent stderr** — paths, hostnames, env values,
    /// possibly customer data captured from a broken plugin invocation. Gate
    /// behind `perm_fn(req, res, "Execution", "Read")` before serializing to
    /// any caller (mirrors mcp_server.cpp:get_execution_status).
    std::string last_error_detail;
    /// #2673: write-only on create. How long dispatched targets may stay silent before the
    /// server marks them `timed_out`; 0 means the default. Never below
    /// `kMinResponseWindowSecs`.
    int64_t response_window_s{0};
    /// #2673: write-only on create. Set by a caller whose dispatch will record this run's
    /// targets; until the whole list is recorded the run cannot finish `succeeded`.
    bool expects_targets{false};
    /// #2673: parts of a recorded run that are not device answers. Filled only by the software
    /// sync status read; unset for every other read and for an unrecorded run.
    struct Unanswered {
        int64_t failed{0}; ///< device answers that were not a success
        int64_t timed_out{0};
        int64_t not_delivered{0};
        int64_t unknown{0};
        int64_t not_reached{0}; ///< offline, not sent or withheld
    };
    std::optional<Unanswered> unanswered;
};

/// #2673: the response window used when a run names none.
inline constexpr int64_t kDefaultResponseWindowSecs = 300;
/// #2673: the floor under every response window. A live agent sends a `running` keepalive for
/// each in-flight command every 300 s (agent.cpp), so a shorter window would time out work that
/// is still running; this leaves room for one late or lost keepalive.
inline constexpr int64_t kMinResponseWindowSecs = 660;

/// #2673: what dispatch did with one intended target. Only `Contacted` means the send accepted
/// the frame (for a gateway-routed agent, queued for the gateway, not delivered).
enum class TargetDisposition {
    Contacted,
    Offline,
    NotSent,
    Quarantined,
    PluginAbsent,
    OsKillSwitched,
    ConcurrencySkipped,
    Withheld,
};

/// The stored token of a disposition.
[[nodiscard]] inline const char* to_token(TargetDisposition d) {
    switch (d) {
    case TargetDisposition::Contacted:
        return "contacted";
    case TargetDisposition::Offline:
        return "offline";
    case TargetDisposition::NotSent:
        return "not_sent";
    case TargetDisposition::Quarantined:
        return "quarantined";
    case TargetDisposition::PluginAbsent:
        return "plugin_absent";
    case TargetDisposition::OsKillSwitched:
        return "os_kill_switched";
    case TargetDisposition::ConcurrencySkipped:
        return "concurrency_skipped";
    case TargetDisposition::Withheld:
        return "withheld";
    }
    return "withheld";
}

struct DispatchTarget {
    std::string agent_id;
    TargetDisposition disposition{TargetDisposition::Contacted};
};

/// #2673: per-run coverage counts. When `recorded` is false the counts are unknown, not zero.
/// `intended = contacted + offline + not_sent + withheld` and `contacted = responded + failed +
/// timed_out + not_delivered + unknown + pending`; `late` (an answer that arrived after the
/// server gave up) is a subset of `timed_out + unknown`.
struct ExecutionCoverage {
    bool recorded{false};
    /// True when the target set came from a filter or broadcast, which see only connected agents.
    bool connected_only{false};
    int64_t intended{0};
    int64_t contacted{0};
    int64_t responded{0}; ///< answered successfully
    int64_t failed{0};    ///< answered with failure, timeout or rejected
    int64_t timed_out{0}; ///< the server recorded no result before its deadline
    int64_t not_delivered{0}; ///< the server or gateway reported it could not deliver the command
    int64_t unknown{0};       ///< delivery or the answer is not known
    /// The part of `unknown` a gateway-made frame reported (it counts as a response, as such a
    /// frame always has). Not served: only used to derive `agents_responded`.
    int64_t undetermined{0};
    int64_t offline{0};
    int64_t not_sent{0};
    int64_t withheld{0}; ///< quarantine, plugin absent, per-OS switch, concurrency or gate
    int64_t pending{0};
    int64_t late{0};
    int64_t deadline_at{0};
};

/// #2673: one `sweep_response_deadlines` pass.
struct ResponseDeadlineSweepOutcome {
    struct Run {
        std::string execution_id;
        int64_t timed_out{0};
        int64_t unknown{0};
        std::string finished_status; ///< empty when the run is still running
    };
    int64_t timed_out_targets{0};
    int64_t unknown_targets{0};
    std::vector<Run> runs; ///< runs this pass changed, in the order swept
    std::vector<std::string> execution_ids; ///< the ids of `runs`
    /// Runs whose transaction was reported failed: rolled back, or stored with only the
    /// commit acknowledgement lost (#3844).
    int64_t failed_runs{0};
    bool held{false}; ///< expiry held back after missed passes, a restart or a clock change
    bool skipped{false};       ///< another replica held the sweep lock
    bool clock_anomaly{false}; ///< declined on an implausible database clock reading
    bool capped{false};        ///< the pass left eligible runs: limit, time budget or stop
};

struct ExecutionQuery {
    std::string definition_id;
    std::string status;
    /// #1634: restricts to executions dispatched by this exact principal.
    /// Empty (the default) is unrestricted. The value is the ExecutionOwnerKey-derived key
    /// (`owner_only_filter`, `execution_scope_rules.hpp`), never a raw session `username`:
    /// a service-scoped session's key is EMPTY, which here would mean "no filter", so such a
    /// session is admitted through `ExecutionListScope` instead. Used by MCP `list_executions`
    /// for a management-group-confined caller — executions carry no single
    /// `agent_id` to filter by (they fan out to many), so "own dispatches
    /// only" is the cheap, provably-safe confinement until a real per-row
    /// visible-agent-intersection check exists (that would need a
    /// per-execution agent-status lookup per row — an N+1 pattern ADR-0017
    /// INV-10 calls out as a latency/DoS surface, not something to add
    /// silently inside a LIST route).
    std::string dispatched_by;
    int limit{100};
    /// When true, populate `Execution::last_error_detail` via a correlated
    /// subquery on `agent_exec_status`. Default false because most callers
    /// (health probes, metrics ticks, server.cpp:1727 with limit=1000) do
    /// not consume the field, and the per-row subquery cost amortises
    /// poorly on hot paths (arch-B2). Set true only on the executions
    /// LIST fragment, which renders a per-row error preview.
    bool include_error_detail{false};
};

/// #3789: SQL-pushdown caller-visibility for `query_executions_checked`
/// (the migrated legacy `GET /api/executions` LIST route). Unlike
/// `ExecutionQuery::dispatched_by` above (an exact-match FILTER — narrows
/// to only that dispatcher's rows), this is an ADMISSION predicate: a row
/// is included when EITHER `owner` dispatched it OR the execution has at
/// least one `agent_exec_status` row whose `agent_id` is in
/// `visible_agents`. The owner disjunct exists because `agent_exec_status`
/// rows are written ONLY on response arrival (see `update_agent_status`'s
/// sole caller, `agent_service_impl.cpp`) — a just-dispatched execution has
/// zero status rows regardless of its real target set, so an
/// agent-membership-only predicate would make a caller's own execution
/// invisible to them until the first agent replies. `owner` empty AND
/// `visible_agents` empty means "visible to nobody" (every row excluded),
/// matching `response_store.cpp`'s `append_scope_clause` engaged-empty
/// convention. This is a plain data type with no authz dependency — the
/// route layer derives it with `confined_list_scope` (`execution_scope_rules.hpp`) from
/// `authz::VisibleSet` and the session's `ExecutionOwnerKey`: `owner` is that key, EMPTY
/// for a service-scoped session (whose `username` is its minting account), so such a
/// session is admitted only through `visible_agents`.
struct ExecutionListScope {
    std::string owner;
    std::vector<std::string> visible_agents;
};
/// `nullopt` = unrestricted (TOP, no pushdown). `query_executions` keeps it;
/// `query_executions_checked` takes the scope as a REQUIRED argument (#5557), so an omitted
/// scope is a compile error.
using ExecutionScope = std::optional<ExecutionListScope>;

struct ExecutionSummary {
    std::string id;
    std::string status;
    int agents_targeted{0};
    int agents_responded{0};
    int agents_success{0};
    int agents_failure{0};
    int progress_pct{0};
};

struct AgentExecStatus {
    std::string agent_id;
    std::string status;
    int64_t dispatched_at{0};
    int64_t first_response_at{0};
    int64_t completed_at{0};
    int exit_code{0};
    /// Precondition (#4990): must already be reduced via the Forensics error sanitizer at ingest
    /// (`AgentServiceImpl::failure_text_for_sinks`); `update_agent_status` does not re-reduce a
    /// value equal to the persisted text.
    std::string error_detail;
    /// CC-07 plugin→host typed result status (agent.proto CommandResponse
    /// .plugin_result_status, mirrors YuzuResultStatus from
    /// sdk/include/yuzu/plugin.h). 0 (PLUGIN_RESULT_UNDECLARED) for legacy
    /// rows and for any response whose plugin never reported a typed status.
    int plugin_result_status{0};
    /// True when the frame this status came from was NOT kept by the response store (an ingest-time
    /// failure, or a cap refusal of a non-terminal frame). Written in the same upsert as the
    /// status and STICKY: the stored value is the OR of every write, so no later write clears it.
    /// Not part of the event payload.
    bool response_dropped{false};
    /// #2673: non-empty when the server or gateway made this status up: `not_delivered` (the
    /// command certainly never arrived) or `undetermined` (it may have). It is not the device's
    /// answer, a later answer from the device replaces it. Not part of the event payload.
    std::string server_outcome;
};

// ── Execution statistics (capability 1.9) ────────────────────────────

struct AgentExecutionStats {
    std::string agent_id;
    int64_t total_executions{0};
    int64_t success_count{0};
    int64_t failure_count{0};
    double success_rate{0.0};
    double avg_duration_seconds{0.0};
    int64_t last_execution_at{0};
};

struct DefinitionExecutionStats {
    std::string definition_id;
    int64_t total_executions{0};
    int64_t total_agents{0};
    double success_rate{0.0};
    double avg_duration_seconds{0.0};
};

struct FleetExecutionSummary {
    int64_t total_executions{0};
    int64_t executions_today{0};
    int64_t active_agents{0};
    double overall_success_rate{0.0};
    double avg_duration_seconds{0.0};
};

struct ExecutionStatsQuery {
    std::string agent_id;
    std::string definition_id;
    /// Epoch-second bounds on `dispatched_at`, PRESENCE-tracked (#4644): unset = no bound on that
    /// side, a set value is a literal inclusive bound; a literal 0 is not "unbounded". The REST
    /// and MCP surfaces expose `since` only, reject a negative one, and accept `since=0` as a
    /// harmless literal bound (every stored dispatched_at is positive).
    std::optional<int64_t> since;
    std::optional<int64_t> until;
    int limit{50};
    /// ADR-0017 admit-then-filter confinement for `get_agent_statistics` (#3526): `nullopt`
    /// = unconfined (a global grant); present = ONLY these agents' rows, applied in SQL
    /// BEFORE the GROUP BY and LIMIT, and present-EMPTY = deny-all (never "no filter").
    /// Ignored by `get_definition_statistics`, whose rows carry no agent identity.
    std::optional<std::vector<std::string>> visible_agents;
};

/// HA WS-1(1b), ADR-2002 section 5. Outcome of a `command_execution`
/// correlation-table retention pass. Mirrors `SessionStore::ReapOutcome`'s
/// shape (clock-guarded-retention routed concern) — `clock_anomaly` true
/// means the pass declined due to an implausible DB `now()` reading, not
/// that rows were deleted.
struct CommandExecutionReapOutcome {
    int deleted{0};
    bool clock_anomaly{false};
};

/// HA WS-2a (durable event outbox), ADR-2002 §5. Outcome of an `event_outbox`
/// retention pass. Same shape/semantics as `CommandExecutionReapOutcome` — a
/// distinct table and metric family, so a distinct type: `clock_anomaly` true
/// means the pass declined on an implausible DB `now()` reading, not that rows
/// were deleted.
struct EventOutboxReapOutcome {
    int deleted{0};
    bool clock_anomaly{false};
};

/// #4982 Part B (fix round 2, #4982 continued). Outcome of one
/// `reap_stuck_running_executions` pass. Unlike
/// `CommandExecutionReapOutcome`/`EventOutboxReapOutcome` above (which DELETE
/// rows from a regenerable observability table), this sweep MUTATES live
/// execution rows via a single atomic `UPDATE ... RETURNING id` (fix round 2
/// — see the recorded reasoning at `reap_stuck_running_executions`'s
/// definition; the pass used to select candidates under the advisory lock
/// and cancel each one via a separate post-commit `mark_cancelled` call,
/// which left a TOCTOU window and made the per-pass cap fleet-wide
/// exceedable under a second replica) — so its outcome carries an extra
/// `would_wipe` decline signal (clock-guarded-retention part 1, ADOPTED for
/// this sweep; see the recorded reasoning at `reap_stuck_running_executions`'s
/// definition for why this sweep adopts it while its two DELETE-based
/// siblings above deliberately do not), and it splits `cancelled` from
/// `not_cancelled` because the atomic UPDATE's `RETURNING` set can exclude a
/// selected candidate that no longer matched the FULL predicate at the
/// instant it actually ran (a genuine dispatch landed, its outbox entry went
/// `pending`, or the row otherwise left `running` — see `not_cancelled`'s own
/// doc below).
struct StuckExecutionReapOutcome {
    int cancelled{0};     ///< executions actually transitioned to 'cancelled' this pass — the
                          ///< RETURNING-confirmed set of the atomic cancel UPDATE (fix round 2).
    std::vector<std::string> cancelled_ids; ///< governance Gate 2 fix (security-guardian,
                          ///< SHOULD): the SAME RETURNING-confirmed set as `cancelled` above, by
                          ///< id — lets the caller (server.cpp) emit one audit row per
                          ///< system-initiated cancel, matching the operator-initiated route's
                          ///< own `execution.cancel` audit action. Bounded by the SAME
                          ///< `kStuckExecReapCap` that bounds `cancelled` — no unbounded-growth
                          ///< risk beyond what already exists for the per-pass log line.
    int not_cancelled{0}; ///< candidates the pass selected but the atomic UPDATE's own
                          ///< full-predicate recheck excluded at mutation time: a genuine
                          ///< dispatch landed (agents_targeted > 0), its outbox entry went
                          ///< 'pending', or the row otherwise left 'running' — all in the
                          ///< interval between the candidate SELECT and the atomic UPDATE,
                          ///< which (fix round 2) now sit inside the SAME transaction, so this
                          ///< is a single-statement-boundary window, never the cross-replica
                          ///< race this field used to also have to cover.
    bool clock_anomaly{false}; ///< pass declined outright: implausible now()/anchor reading, or
                               ///< a repeat anomaly that has not yet earned this sweep's
                               ///< (anchor, direction) wedge-recovery match (fix round 2, Fix 1
                               ///< — see `reap_stuck_running_executions`'s definition).
    bool skipped{false};       ///< governance Gate 3 fix (sre, SHOULD): another replica already
                               ///< held the advisory lock this tick (`pg_try_advisory_xact_lock`,
                               ///< non-blocking) — routine on a multi-replica deployment, never a
                               ///< failure. Previously this pass touched NO outcome field at
                               ///< all, asymmetric with the `GatewayRouteStore` sibling's own
                               ///< `skipped` outcome and untestable as a result.
    bool would_wipe{false};    ///< pass declined to ACT: candidates were an implausibly large
                               ///< fraction of all currently-running executions.
    bool capped{false};        ///< governance Gate 3 fix (sre, SHOULD): an ACCEPTED pass whose
                               ///< true backlog (`candidate_count`, read before the
                               ///< `kStuckExecReapCap` LIMIT) exceeded the cap — this pass only
                               ///< drained part of it, and the remainder is retried next pass.
                               ///< Distinct from `would_wipe`: that guard declines to act at all
                               ///< above a 50%-of-running-population ratio; this flag fires on an
                               ///< ACTED-on pass that is nonetheless chronically behind (e.g. a
                               ///< sustained failure storm under that ratio, producing >500 new
                               ///< stuck rows every ~15-minute cadence) — a population this
                               ///< sweep's five outcomes previously could not distinguish from a
                               ///< healthy, fully-draining reaper.
};

/// #2146 A2-R1 governance re-review (blocking): `get_children_checked`'s
/// underlying query was unbounded (no LIMIT at all), unlike its sibling
/// `ScheduleEngine::query_schedules_checked` (`schedule_engine.hpp`'s
/// `ScheduleListResult`, whose shape this mirrors exactly). `truncated` is
/// `true` when the row cap (`kExecutionChildrenCap`, execution_tracker.cpp)
/// dropped rows past the newest `dispatched_at`-ordered window -- REST v1
/// `GET /api/v1/executions/{id}/children`, the legacy
/// `GET /api/executions/{id}/children`, and MCP `get_execution_children` all
/// surface it as `result_truncated_by_cap` so a capped response is never
/// presented as the parent's complete child list.
///
/// #2146 A2-R1 Gate 8 re-review fix: the cap used to apply to the RAW,
/// unfiltered `parent_id`-matched row set, BEFORE any caller-side
/// `execution_visible` confinement filter -- a confined caller's own visible
/// children could be entirely displaced out of the capped window by
/// invisible siblings dispatched more recently, with no signal that this
/// happened (`truncated:false` while the caller's OWN visible set was
/// silently incomplete). `get_children_checked` now takes the caller's
/// `ExecutionScope` and pushes it into the query (via
/// `append_execution_scope_clause`) BEFORE `ORDER BY`/`LIMIT` -- the SAME
/// SQL-pushdown pattern `query_executions_checked` already uses for the
/// LIST route (ADR-0017 INV-3). `truncated` now answers "did THIS CALLER's
/// own visible row set exceed the cap" under an engaged scope, or "did the
/// fleet-wide row set exceed the cap" when `scope` is `nullopt`.
struct ExecutionChildrenResult {
    std::vector<Execution> children;
    bool truncated{false};
};

/// The longest target id `record_dispatch_targets` stores as given; an id over it, or containing
/// NUL, is stored as a placeholder so it cannot fail the whole record. Also the longest keyset
/// bound a target-list read accepts.
inline constexpr std::size_t kMaxTargetIdBytes = 512;

/// Every `disposition` token a target row can hold (`to_token(TargetDisposition)`), for validating
/// a filter. A test pins this list to the enum.
inline constexpr std::array<const char*, 8> kTargetDispositionTokens{
    "contacted",     "offline",          "not_sent", "quarantined",
    "plugin_absent", "os_kill_switched", "concurrency_skipped", "withheld"};

/// Every non-empty `outcome` token a target row can hold. The empty outcome is undecided.
inline constexpr std::array<const char*, 8> kTargetOutcomeTokens{
    "success", "failure", "timeout", "rejected", "timed_out", "unknown", "not_delivered",
    "undetermined"};

/// One row of an execution's recorded target list (`execution_tracker.execution_target`): what
/// dispatch did with the device (`disposition`, a `to_token(TargetDisposition)` value) and what
/// is known of its answer (`outcome`, empty while undecided). Served as stored.
struct ExecutionTargetRow {
    std::string agent_id;
    std::string disposition;
    std::string outcome;
    int64_t resolved_at{0};
    int64_t last_signal_at{0};
};

/// The most rows one `get_targets_checked` page returns; the REST route clamps its `limit` to it.
inline constexpr int kExecutionTargetPageMax = 1000;

/// A page request over one execution's target list, keyset-ordered by `agent_id`. An empty
/// `dispositions` or `outcomes` list is "no filter"; an outcome of "" selects undecided rows.
struct ExecutionTargetQuery {
    std::vector<std::string> dispositions;
    std::vector<std::string> outcomes;
    /// Exclusive keyset bound. A held value is always a bound, the empty string included, because
    /// a stored target id can be empty; `nullopt` reads from the first row.
    std::optional<std::string> after_agent_id;
    int limit{100}; ///< rows to return; the reader reads one more to set `has_more`
};

/// One page of `get_targets_checked`. `rows` holds at most `limit` rows in `agent_id` order.
struct ExecutionTargetPage {
    std::vector<ExecutionTargetRow> rows;
    bool has_more{false}; ///< another row matched after the last one in `rows`
    /// The run has at least one target row the caller's scope can see, whatever the filters and
    /// the keyset bound say: what admits a confined caller whose visible devices were never
    /// reached (they have no status row). Always true when the scope is not engaged.
    bool visible_any{false};
    /// The run's own record of its list: `target_population` ("listed", "connected_only", or ""
    /// before a list is saved), `targets_state` ("", "expected" or "recorded", as stored) and
    /// `targets_incomplete`, true when the saved list may be partial (the sticky column) or a
    /// send's list is not saved yet (`attempt_open`). About the whole run, not the caller.
    std::string population;
    std::string targets_state;
    bool targets_incomplete{false};
};

/// Why `get_targets_checked` failed. `kStatementTimeout` is SQLSTATE 57014: the read ran past its
/// statement time limit, so a retry usually fails identically until the cause clears. Everything
/// else (store not open, pool timeout, a transaction or query failure) is `kUnavailable` and is
/// worth retrying. The same rule `UnrepresentedPendingFault` states for the pending-backlog read.
enum class ExecutionTargetReadFault { kUnavailable, kStatementTimeout };

/// The fault a failed statement's SQLSTATE names; an empty or unknown state is `kUnavailable`.
[[nodiscard]] constexpr ExecutionTargetReadFault
execution_target_read_fault(std::string_view sqlstate) noexcept {
    return sqlstate == "57014" ? ExecutionTargetReadFault::kStatementTimeout
                               : ExecutionTargetReadFault::kUnavailable;
}

class ExecutionTracker {
public:
    explicit ExecutionTracker(pg::PgPool& pool);
    ~ExecutionTracker() = default;

    ExecutionTracker(const ExecutionTracker&) = delete;
    ExecutionTracker& operator=(const ExecutionTracker&) = delete;

    /// Idempotent no-op kept for call-site compatibility — migration now
    /// runs unconditionally inside the constructor (PgMigrationRunner),
    /// unlike the SQLite era where callers invoked this explicitly.
    void create_tables() {}

    /// PR 3 — attach a per-execution SSE bus. When set, every mutating call
    /// (update_agent_status, refresh_counts, mark_cancelled) publishes a
    /// transition event onto the bus's per-execution channel. The bus is
    /// owned by the server; the tracker only borrows it. nullptr disables
    /// publishing — used by harnesses that don't exercise SSE.
    void set_event_bus(ExecutionEventBus* bus) { event_bus_ = bus; }

    /// #4990: the Forensics plugin set. When wired, every read of a per-agent `error_detail` (and
    /// of an execution's `last_error_detail`) for an execution that ran a Forensics-tier plugin
    /// command is reduced to a bounded failure token (`forensics_error_detail.hpp`), so rows
    /// written before the write-side sanitizer existed are covered too. The plugin is the one the
    /// server RECORDED at dispatch in `command_execution.plugin` (never parsed from a command id), so
    /// an execution with no record (the record is reaped 24h after it was last written, or was never
    /// written) is not recognized; a record whose plugin is empty counts as Forensics-tier. Borrowed; set before
    /// the listener starts. Unset = reads are returned as stored (a test harness; production boot
    /// refuses without the set). The write path (`update_agent_status`) relies on its caller
    /// having reduced the incoming text already; it re-reduces only a PERSISTED text that differs
    /// from the incoming one, under a savepointed lookup (see the precondition on
    /// `update_agent_status`).
    void set_forensics_plugin_set(const ForensicsPluginSet* plugins) { forensics_plugins_ = plugins; }

    /// ADR-1007 — optional observability sink for the per-device
    /// concurrency-claim path (skip counts, force-releases) and, since #3834,
    /// the read-degrade counter of the seven `_checked` readers and `overlay_server_outcomes`
    /// (`yuzu_server_execution_tracker_read_degrade_total{method,reason}`).
    /// nullptr (the default) means no metrics — matches every sibling store's
    /// `set_metrics` idiom (a post-construction setter, not a constructor
    /// parameter, so this costs zero changes to any existing
    /// `ExecutionTracker(pg::PgPool&)` call site).
    void set_metrics(yuzu::MetricsRegistry* m) noexcept { metrics_ = m; }

    /// #3834 — register (describe) and pre-seed to 0 every `(method, reason)` series of
    /// `yuzu_server_execution_tracker_read_degrade_total` (8 methods x 3 reasons = 24), so a healthy
    /// store reads "wired, nothing degraded" on a dashboard instead of "series absent" and
    /// `increase()` has a baseline (docs/observability-conventions.md). The label sets live in
    /// `execution_tracker.cpp`, and the constants the emit sites use are indexed out of the very
    /// arrays this function reads, so an emitted label value is a seeded one as long as every emit
    /// site uses those constants (a convention: `note_read_degrade` accepts any string). Call once
    /// at boot, next to `set_metrics()`. Static: it needs no store.
    ///
    /// The eight readers it covers: `get_targets_checked`, `get_coverage_checked`, `query_executions_checked`,
    /// `get_execution_checked`, `get_agent_statuses_checked`,
    /// `get_agent_statuses_for_executions_checked`, `get_children_checked` and
    /// `overlay_server_outcomes`.
    /// The counter is bumped INSIDE those bodies, so the unchecked wrappers
    /// that delegate to them (`query_executions`, `get_agent_statuses`,
    /// `get_agent_statuses_for_executions`, `get_children`) are counted too; the unchecked
    /// `get_execution()` has its own body and is NOT counted. A success-empty read (including an
    /// empty execution-id list) is not a degrade. `store_not_open` can only occur in a harness: a
    /// running server refuses to boot when the tracker did not open.
    static void seed_read_degrade_metrics(yuzu::MetricsRegistry& metrics);

    // Query
    std::vector<Execution> query_executions(const ExecutionQuery& q = {}) const;
    /// #3789: degrade-distinguishable + scope-pushdown twin of
    /// `query_executions`, for the migrated legacy `GET /api/executions`
    /// LIST route. `nullopt` on a pool/query failure (a plain empty vector
    /// there is indistinguishable from "no matching executions" — a caller
    /// that drops rows and writes audit trails off this result must not
    /// treat a degrade as an empty result set). `scope` engaged pushes the
    /// `ExecutionListScope` admission predicate into the `WHERE` clause
    /// BEFORE `ORDER BY`/`LIMIT` (ADR-0017 INV-3) via a correlated `EXISTS`
    /// over `agent_exec_status` — `executions` carries no per-row
    /// `agent_id` column, so this is not the N+1 shape
    /// `ExecutionQuery::dispatched_by`'s doc comment above rejects (one
    /// statement, planner-optimizable to a semi-join).
    std::optional<std::vector<Execution>>
    query_executions_checked(const ExecutionQuery& q, const ExecutionScope& scope) const;
    std::optional<Execution> get_execution(const std::string& id) const;
    /// #3789: degrade-distinguishable twin of `get_execution`. That method
    /// collapses "row absent" and "read degraded" to the same `nullopt`
    /// (single early-return in the shared `exec_by_id_at` helper) — fine
    /// for its existing best-effort callers, but a confined route that
    /// turns a `nullopt` into a 404 + a `denied` audit row must not do that
    /// on a transient degrade (false 404 for a legitimate owner; a
    /// permanently wrong CC7.2 audit trail for a non-owner). `unexpected`
    /// only for a pool/query failure; the inner `optional` empty means the
    /// row genuinely doesn't exist.
    [[nodiscard]] std::expected<std::optional<Execution>, std::string>
    get_execution_checked(const std::string& id) const;
    ExecutionSummary get_summary(const std::string& id) const;
    /// Agents of `execution_id` whose response the response store did not fully keep (their status
    /// row says `response_dropped`: a terminal answer or a streamed frame is missing). Their answer
    /// is missing from every stored-response read, so a consumer building membership from stored
    /// rows must treat each as unanswered. `nullopt` when the count could not be read (store not
    /// open, no connection, query failure): the caller must not read that as zero.
    [[nodiscard]] std::optional<int64_t> count_response_dropped(const std::string& execution_id) const;
    std::vector<AgentExecStatus> get_agent_statuses(const std::string& execution_id) const;
    /// #1634 (Doomgoose review finding, important) — degrade-distinguishable
    /// twin of `get_agent_statuses`, for the #1634 visibility/audit call
    /// sites (REST GET /api/v1/executions/{id}, GET /api/v1/events,
    /// GET /sse/executions/{id}, dashboard detail fragment, MCP
    /// get_execution_status). `get_agent_statuses` itself keeps its
    /// existing plain-vector contract — pre-existing callers (rerun-lineage
    /// composition, etc.) are unaffected — because a store-read failure
    /// there degrades in a direction that only ever UNDER-serves data,
    /// never mints a false CC7.2 audit row or a false 404/200 admission
    /// decision. `nullopt` on a pool-acquire timeout or query failure,
    /// matching ResponseStore's own nullopt-on-degrade convention
    /// (`docs/cpp-conventions.md`'s degrade-vs-empty distinguishability
    /// rule) — a caller MUST fail closed (503/deny) on nullopt rather than
    /// treat it as "zero agents" (which would 404 a caller during a
    /// transient PG degrade and permanently record a false `denied` audit
    /// row for a non-owner, or hand an owner a false 200-with-zero-counts).
    ///
    /// `visible_agents` (optional, default unfiltered): when engaged, only rows whose
    /// `agent_id` is in the list are read (`agent_id = ANY($n::text[])`, applied in SQL so
    /// a confined caller never pulls every agent row of a wide execution). Engaged-empty is
    /// deny-all (zero rows), not unfiltered. Callers that project through
    /// `execution_visible` / `confined_projection` get IDENTICAL results either way, since
    /// both ignore out-of-scope rows; the filter only bounds the read. Never use a
    /// filtered read for a rerun/cancel completeness proof (`admit_confined_mutation`
    /// needs the COMPLETE cohort). The list has no cap: an oversized array fails as a SQL
    /// error and surfaces as the existing degrade path (`nullopt`).
    std::optional<std::vector<AgentExecStatus>>
    get_agent_statuses_checked(const std::string& execution_id,
                               const std::optional<std::vector<std::string>>& visible_agents =
                                   std::nullopt) const;
    /// #1634 (Doomgoose review finding, important) — batched twin of
    /// `get_agent_statuses` for a LIST caller that needs per-execution
    /// in-scope counts for N executions without N+1 queries (ADR-0017
    /// INV-10). One `execution_id = ANY($1::text[])` read; returns a map
    /// keyed by execution_id so a caller can recompute confined counts per
    /// row from a single round trip. Empty `execution_ids` short-circuits
    /// without touching the pool (engaged-empty, not a degrade).
    std::unordered_map<std::string, std::vector<AgentExecStatus>>
    get_agent_statuses_for_executions(const std::vector<std::string>& execution_ids) const;
    /// #3789: degrade-distinguishable twin of `get_agent_statuses_for_executions`,
    /// for callers that DROP rows or write `denied` audit rows off the
    /// result (the migrated legacy LIST route). The plain map's
    /// degrade-vs-empty ambiguity is tolerable for MCP `list_executions`'
    /// count-only projection (a degrade there just yields false zero
    /// counts on an otherwise-unaffected row) but not here, where it would
    /// silently drop in-scope executions from a confined caller's page.
    /// `nullopt` on a pool/query failure; an engaged-but-empty map means
    /// zero of the requested executions have any status rows yet — a
    /// normal, non-degraded outcome for a just-dispatched execution
    /// (`agent_exec_status` is response-arrival-seeded, #3789 finding).
    ///
    /// `visible_agents` (optional, default unfiltered): same SQL-side agent filter as
    /// `get_agent_statuses_checked` -- a confined list caller passes its visible set so the
    /// read is bounded by the caller's scope, not by the fleet width of every execution.
    std::optional<std::unordered_map<std::string, std::vector<AgentExecStatus>>>
    get_agent_statuses_for_executions_checked(
        const std::vector<std::string>& execution_ids,
        const std::optional<std::vector<std::string>>& visible_agents = std::nullopt) const;
    /// Best-effort convenience wrapper over `get_children_checked` with
    /// `scope = nullopt` -- test-only production usage today (no confined
    /// caller). Discards BOTH the degrade signal (a pool/query failure
    /// collapses to the same empty vector a genuinely childless parent
    /// returns) and `ExecutionChildrenResult::truncated` -- silently, since
    /// no caller today reads past `kExecutionChildrenCap` rows to notice. A
    /// future caller that needs either signal should call
    /// `get_children_checked` directly rather than add it here.
    std::vector<Execution> get_children(const std::string& parent_id) const;
    /// #3789: degrade-distinguishable twin of `get_children`, for the
    /// migrated `/api/executions/{id}/children` route — `nullopt` on a
    /// pool/query failure, an empty vector means the parent genuinely has
    /// no children. #2146 A2-R1 (governance re-review, blocking): the query
    /// is now hard-capped at `kExecutionChildrenCap` rows (execution_tracker.cpp)
    /// -- previously unbounded, unlike every other list-shaped read in this
    /// class -- so `ExecutionChildrenResult::truncated` tells all three
    /// callers (REST v1, the legacy route, MCP) when the cap dropped rows.
    ///
    /// #2146 A2-R1 Gate 8 re-review fix: `scope` is now REQUIRED, not
    /// defaulted -- deliberately, mirroring `authz::VisibleSet`'s own "require
    /// it, never default it" rule (authz_model.hpp), so a caller cannot
    /// forget to thread its real confinement scope and compile clean anyway.
    /// Pass `std::nullopt` explicitly for an unrestricted read (every
    /// existing test/tool-internal caller that has no confinement scope to
    /// thread does exactly this). When `scope` is engaged,
    /// `append_execution_scope_clause` pushes the SAME owner-or-visible-agent
    /// admission predicate `execution_visible` (execution_scope_rules.hpp)
    /// decides in-process into the SQL `WHERE` clause, BEFORE `ORDER BY`/
    /// `LIMIT` (ADR-0017 INV-3) -- so the cap applies to THIS CALLER's own
    /// visible row set, not the fleet-wide raw one. `truncated == false`
    /// now genuinely means every child this caller can see was returned;
    /// under `nullopt`, it answers "did the fleet-wide row set exceed the
    /// cap", exactly as before.
    std::optional<ExecutionChildrenResult>
    get_children_checked(const std::string& parent_id, const ExecutionScope& scope) const;
    /// One page of `execution_id`'s recorded target list, including devices dispatch never
    /// reached (offline, not_sent, withheld, quarantined): they have no `agent_exec_status` row, so
    /// this reads `execution_target` directly. The fault (see `ExecutionTargetReadFault`) on a
    /// pool/query failure, never an empty page. `scope` is REQUIRED, with no default and no
    /// unchecked twin: engaged, only rows of its
    /// `visible_agents` are read (`agent_id = ANY(...)`, in SQL BEFORE the `LIMIT`, so a confined
    /// page is full of visible rows and `has_more` is about THEM); engaged-empty matches nothing.
    /// The caller decides admission to the run itself (`ExecutionTargetPage::visible_any` is the
    /// input for that); `scope.owner` is not consulted here. `visible_any` and the run's list
    /// fields come from a second statement in the same transaction as the page.
    std::expected<ExecutionTargetPage, ExecutionTargetReadFault>
    get_targets_checked(const std::string& execution_id, const ExecutionTargetQuery& q,
                        const ExecutionScope& scope) const;

    // Mutation
    std::expected<std::string, std::string> create_execution(const Execution& exec);
    /// Precondition (#4990): `status.error_detail` must already be reduced via the Forensics
    /// error sanitizer at ingest (`AgentServiceImpl::failure_text_for_sinks`). The write path does
    /// not re-reduce a value equal to the persisted text, so a caller that passes raw Forensics
    /// text publishes it to the outbox and the bus on its first write. A lexical gate
    /// (`tests/test_forensics_tier_wiring_lexical.py`) pins exactly one caller; a second caller
    /// needs a reviewed edit there. True when the status row was written (false when the tracker
    /// is closed or the upsert failed twice).
    bool update_agent_status(const std::string& execution_id, const AgentExecStatus& status);
    void refresh_counts(const std::string& execution_id);

    /// #2673: say that a dispatch for this running run is about to send. Until
    /// `record_dispatch_targets` completes, the run cannot finish `succeeded`, and it has a
    /// deadline so the sweep can end it. Called again before the earlier send's list was saved,
    /// it marks the run's list incomplete for good. False when nothing was announced: a store
    /// failure, no such run, or a run that is no longer running. For a run that tracks targets
    /// and is no longer running it also marks the list incomplete, before the caller sends.
    [[nodiscard]] bool mark_targets_expected(const std::string& execution_id);

    /// #2673: record who one dispatch was meant for and what happened to each, and set the run's
    /// response deadline from the database clock. May be called more than once per run (batches,
    /// redrive): a later call can raise a target to `contacted`, never lower it. `complete`
    /// false (the caller knows the list may be partial) leaves the run unable to read
    /// `succeeded`. A run with no execution row (the side-channel correlation ids) is a
    /// successful no-op. Does NOT write `agents_targeted`. False on a store failure, in which
    /// case nothing was recorded.
    [[nodiscard]] bool record_dispatch_targets(const std::string& execution_id,
                                               const std::vector<DispatchTarget>& targets,
                                               bool connected_only, bool complete = true);

    /// #2673: a send announced by `mark_targets_expected` returned normally having sent nothing
    /// and named nobody (an unreadable or empty target list), so there is no list to save. Not
    /// for a send that threw. False on a store failure.
    [[nodiscard]] bool close_empty_attempt(const std::string& execution_id);

    /// #2673: a send's device list was not saved. Sticky: the run cannot read `succeeded`. For
    /// the caller that makes the run able to finish, to store BEFORE it does so (the send's own
    /// announcement may have failed too). False on a store failure.
    [[nodiscard]] bool mark_targets_incomplete(const std::string& execution_id);

    /// #2673: a dispatch for this run could not store its command correlation record, so its
    /// replies cannot be matched: targets still silent at the deadline read `unknown`.
    void mark_correlation_lost(const std::string& execution_id);

    /// #2673: for COUNTING only, add the outcomes the server decided itself (`timed_out`,
    /// `unknown`) to the agent rows of the named runs: an existing row of that agent takes the
    /// outcome's status (a late answer counts for nothing), and an agent with no row gains one.
    /// A caller must decide visibility from the rows BEFORE this. False on a store failure.
    /// `visible_agents` engaged limits the read to those agents (applied in SQL).
    [[nodiscard]] bool overlay_server_outcomes(
        std::unordered_map<std::string, std::vector<AgentExecStatus>>& by_execution,
        const std::vector<std::string>& execution_ids,
        const std::optional<std::vector<std::string>>& visible_agents = std::nullopt) const;
    /// The one-run form.
    [[nodiscard]] bool overlay_server_outcomes(
        const std::string& execution_id, std::vector<AgentExecStatus>& statuses,
        const std::optional<std::vector<std::string>>& visible_agents = std::nullopt) const;

    /// #2673: coverage counts for one run. With `visible_agents` engaged, only those agents are
    /// counted (applied in SQL; engaged-empty counts nobody). `nullopt` on a store failure, which
    /// a caller must not read as zero. An unknown run reads `recorded=false`.
    [[nodiscard]] std::optional<ExecutionCoverage> get_coverage_checked(
        const std::string& execution_id,
        const std::optional<std::vector<std::string>>& visible_agents = std::nullopt) const;

    /// #2673: give contacted targets that stayed silent past their run's deadline a final
    /// outcome (`timed_out`, or `unknown`), then recount and finish those runs, one
    /// transaction per run. Replica-safe (advisory try-lock), database-clock driven, capped per
    /// pass, and held back after missed passes; see docs/clock-guarded-retention.md.
    /// `should_stop` is asked between runs.
    [[nodiscard]] std::expected<ResponseDeadlineSweepOutcome, std::string>
    sweep_response_deadlines(const std::function<bool()>& should_stop = {});

    /// PR 2: set agents_targeted post-creation. Used by the workflow execute
    /// handler which now creates the execution row BEFORE dispatch (to thread
    /// execution_id into cmd_dispatch and close the FAST-agent race UP2-4),
    /// then updates `agents_targeted` once dispatch confirms how many agents
    /// the command actually reached. Returns false on a pool/query failure
    /// (governance PR review, 2026-08-31) — the row never learns its real
    /// agent count and can never reach refresh_counts's all-responded
    /// threshold, wedging it at "running"; callers should log/surface this.
    /// `[[nodiscard]]` (scoped re-review, cpp-expert) matches this
    /// codebase's own convention for a must-check success signal
    /// (`AuditStore::log`) — a future call site silently discarding this
    /// return would reintroduce the exact bug this fix closes.
    [[nodiscard]] bool set_agents_targeted(const std::string& execution_id, int agents_targeted);

    /// LEGACY rerun (`/api/executions/{id}/rerun`). Reads the original with the UNCHECKED
    /// `get_execution` / `get_agent_statuses`, so a degraded store collapses into "original
    /// execution not found" (and `failed_only` into a zero-device record). That behaviour is
    /// kept for the legacy handler, whose text the source tripwires pin; every NEW caller uses
    /// `create_rerun_checked`, which cannot mask a storage fault.
    std::expected<std::string, std::string> create_rerun(const std::string& original_id,
                                                         const std::string& user, bool failed_only);

    /// Why `create_rerun_checked` produced no record. A closed enum, so a caller maps it with a
    /// `switch` rather than by comparing error text.
    enum class RerunError {
        kOriginalNotFound, ///< the original was read successfully and does not exist.
        kStoreDegraded,    ///< the original (or, for `failed_only`, its agent rows) could not be
                           ///< READ: pool exhausted, tracker not open, query failed. Unknown
                           ///< whether the original exists; nothing was written.
        kWriteFailed,      ///< the reads succeeded but inserting the new record failed.
    };
    /// Same record `create_rerun` creates, but every read goes through the degrade-aware
    /// `get_execution_checked` / `get_agent_statuses_checked`, so an unreadable store is
    /// `kStoreDegraded`, never a not-found and never a silently zero-sized `failed_only` record.
    [[nodiscard]] std::expected<std::string, RerunError>
    create_rerun_checked(const std::string& original_id, const std::string& user, bool failed_only);

    /// Returns false on a pool/query failure (governance PR review,
    /// 2026-08-31): the cancel is not confirmed (it may have applied if only the
    /// COMMIT acknowledgement was lost). Callers must not report success (an
    /// audit "success" row or an HTTP 200) on a false return. `[[nodiscard]]` for the same reason as
    /// `set_agents_targeted` above.
    ///
    /// `false` conflates two different facts: a real pool/statement failure,
    /// and the benign no-op of an unknown or already-terminal id (nothing to
    /// cancel, nothing went wrong). The 19 pre-existing callers (REST/MCP/
    /// workflow/schedule cancel routes) only ever need "did this succeed",
    /// so this signature is UNCHANGED for them. A caller that needs to tell
    /// the two apart (PR #5226 review, Doomgoose) — so it doesn't log an
    /// error or increment a failure counter for a row that simply got there
    /// first — calls `mark_cancelled_checked` instead.
    [[nodiscard]] bool mark_cancelled(const std::string& id, const std::string& user);

    enum class MarkCancelledOutcome {
        kCancelled, ///< a running row transitioned to cancelled.
        kNoOp,      ///< unknown id, or already terminal — nothing to do, not a failure.
        kFailed,    ///< pool exhaustion, a failed statement or an unacknowledged COMMIT (which
                    ///< may have cancelled the row); never report it as cancelled.
    };
    /// Same transaction/guard as `mark_cancelled`, but reports which of the
    /// three outcomes actually happened instead of collapsing two of them to
    /// `false`. `mark_cancelled` itself is a thin wrapper over this.
    [[nodiscard]] MarkCancelledOutcome mark_cancelled_checked(const std::string& id,
                                                              const std::string& user);

    // Statistics (capability 1.9)
    //
    // The `try_get_*` forms are what an operator-facing surface MUST use: `nullopt` means the
    // read DEGRADED (store not open, pool acquire timed out, or a statement failed), which is
    // not the same fact as "no executions". The plain `get_*` forms collapse a degrade into
    // an empty/zeroed value and exist for callers that have no way to report one; a REST or
    // MCP handler answering a degrade with 200 and `[]` presents a wrong result as correct
    // (#4644).
    [[nodiscard]] std::optional<std::vector<AgentExecutionStats>>
    try_get_agent_statistics(const ExecutionStatsQuery& q = {}) const;
    [[nodiscard]] std::optional<std::vector<DefinitionExecutionStats>>
    try_get_definition_statistics(const ExecutionStatsQuery& q = {}) const;
    [[nodiscard]] std::optional<FleetExecutionSummary> try_get_fleet_summary(std::optional<int64_t> since = std::nullopt) const;
    std::vector<AgentExecutionStats> get_agent_statistics(const ExecutionStatsQuery& q = {}) const;
    std::vector<DefinitionExecutionStats> get_definition_statistics(const ExecutionStatsQuery& q = {}) const;
    FleetExecutionSummary get_fleet_summary(std::optional<int64_t> since = std::nullopt) const;
    /// Same figures with the store-failure / genuinely-zero distinction: unexpected when the
    /// store is closed, the lease fails or any statement fails (an empty table is a successful
    /// read of zeros). `include_active_agents = false` skips the DISTINCT agent scan. `since` is
    /// presence-tracked like `ExecutionStatsQuery`: unset = no bound, a literal 0 is a bound.
    [[nodiscard]] std::expected<FleetExecutionSummary, std::string>
    get_fleet_summary_checked(std::optional<int64_t> since = std::nullopt,
                              bool include_active_agents = true) const;

    // ── Command <-> execution correlation (HA WS-1(1b), ADR-2002 section 5) ──
    //
    // Replaces AgentServiceImpl's former in-process `cmd_execution_ids_` map.
    // That map was replica-local: a command dispatched on one server instance
    // populated it only in that process's memory, so a CommandResponse that
    // landed on a DIFFERENT gateway-fronted replica found no mapping and
    // silently dropped the correlation (no responses.execution_id stamp, no
    // executions-drawer SSE event, no tracker-counter advance for that
    // response) — exactly the cross-instance correlation hazard ADR-2002
    // section 5 names `cmd_execution_ids_` as a required PG migration to close.

    /// Records the SERVER-AUTHORED dispatch record of one command id: the plugin and the action
    /// the server dispatched it as, and the execution id the responses should be stamped with
    /// (empty when the dispatch is not a tracked execution). Written once per dispatch at the
    /// single chokepoint `ServerImpl::build_classified_command`, BEFORE any frame is sent (closes
    /// the fast-agent race where a sub-millisecond loopback agent replies before a post-dispatch
    /// registration). Both ingest paths resolve it through `lookup_command_record`; a response
    /// whose command id has no record is labelled `kUnverifiedProvenanceLabel`
    /// (response_provenance.hpp), never trusted from the id the agent echoes. The dashboard live
    /// result polls are readers too: the Echo, hardware, DEX perf and device card polls bind the
    /// record, its plugin and action, and (for an owner-bound poll) the dispatching operator.
    ///
    /// ONE upsert, never a DELETE. Semantics on a repeated `command_id` (an outbox re-drive reuses
    /// the id of the same occurrence; a fan-out shares one id): the PLUGIN, THE ACTION AND THE
    /// OWNER ARE IMMUTABLE once recorded (first writer wins: a later write can never relabel
    /// responses already in flight, and a later write with a different or empty action never
    /// replaces the first one, nor fills in an action first recorded empty; the same holds for the
    /// owner, so an empty owner recorded first stays empty), a non-empty `execution_id`
    /// replaces the stored one, an empty `execution_id` KEEPS the stored one (so a re-drive that
    /// does not carry it cannot erase the correlation), and `created_at`
    /// is refreshed so a re-driven command is not reaped under a live dispatch.
    ///
    /// Best-effort by design: a write failure never FAILS the dispatch that is calling this. The
    /// cost of a failed write is that this command's responses are labelled unverified (stored
    /// and treated as Forensics-tier, withheld from a reader without the Forensics grant) and are
    /// not stamped with an execution id; the caller counts it
    /// (`yuzu_exec_correlation_write_degrade_total`). It DOES have a bounded worst-case DELAY: a
    /// single attempt (no retry; this sits on the SYNCHRONOUS pre-RPC dispatch path, where a second
    /// attempt would double the worst-case block on the calling worker thread under sustained pool
    /// contention). `lease_timeout` bounds only the lease acquire; it defaults to `kWriteTimeout`
    /// (2 s), which a single operator dispatch keeps, and a loop that writes ONE record PER TARGET
    /// passes `kFanOutRecordLeaseTimeout` (dispatch_record_policy.hpp) together with its
    /// `DispatchRecordLatch`, which skips the remaining writes of that loop after the first
    /// failure, so an outage costs the loop one short wait instead of N long ones. Once the lease
    /// is held, the statement runs under the pool's server-side lock_timeout (10 s) and
    /// statement_timeout (30 s) whichever caller asked: a lock held on the table blocks the write
    /// for about 10 s (measured 10.04 s) before it fails, and a wedged statement for up to 30 s
    /// (once per latched loop, per call otherwise). Returns false on failure; a caller MUST NOT
    /// fail or delay dispatch on a false return.
    ///
    /// `plugin` must be non-empty (an empty plugin is refused with false): a record without a
    /// plugin is not a provenance record. `action` may be empty: an empty action is stored as ''
    /// ("unknown action", also what a record written before migration 12 reads back as) and
    /// `lookup_command_record` returns it as such, so a reader that binds a response to a named
    /// action must treat '' as not matching.
    ///
    /// `owner_key` (#9163, migration 13) is the opaque `execution_owner_key` string of the
    /// operator session that dispatched the command; empty (the default) means "no owner" and is
    /// what every dispatch that does not go through `derive_dispatch_caller` or
    /// `derive_live_dispatch_caller` records (a system or scheduler dispatch, a hand-built
    /// caller). An empty owner owns nothing: a reader that binds a poll to an owner must refuse a
    /// record whose owner is empty. An incoming
    /// empty owner never erases a stored one. OWNER CONFLICT: when the id is already recorded with
    /// a NON-EMPTY owner and `owner_key` is non-empty and DIFFERENT, the write changes NOTHING (not
    /// `created_at`, not `execution_id`) and the call returns false with `*owner_conflict` set (it
    /// is false on every other outcome, including a degrade). The decision is made in the single
    /// upsert statement, so it holds across replicas and racing writers. A caller that does not
    /// care about the distinction passes no `owner_conflict` and gets the ordinary false.
    [[nodiscard]] bool record_command_dispatch(
        const std::string& command_id, const std::string& plugin, const std::string& action,
        const std::string& execution_id,
        std::optional<std::chrono::milliseconds> lease_timeout = std::nullopt,
        const std::string& owner_key = {}, bool* owner_conflict = nullptr);

    /// #3678: the two counters the WS-3 command outbox measures its redelivery horizon on
    /// (`dispatch_position.hpp`): the SHARED `dispatch_seq` (advanced once per recorded dispatch
    /// call; common to every replica) and this process's own count of dispatches whose record was
    /// NOT written (`note_unrecorded_dispatch`). They are returned separately because they are on
    /// different scales: only readings taken by the SAME process can be differenced on the local
    /// term. The shared term can move BACKWARD on a restore or a lost-WAL failover, and the outbox
    /// dead-letters on that.
    ///
    /// Returns nullopt when the store is closed or the read degraded. NEVER treat nullopt as zero:
    /// the outbox refuses to send on an unreadable position. Failures on a replica other than the
    /// one reading, or in an earlier process lifetime of the same one, are not counted (that is
    /// the first of several under-count cases): see `common/include/yuzu/command_replay_horizon.hpp`.
    [[nodiscard]] std::optional<DispatchPosition> current_dispatch_position() const;

    /// #3678: count one dispatch whose `record_command_dispatch` write did not happen -- failed,
    /// refused, or skipped by a tripped `DispatchRecordLatch`. The command was still sent, so it
    /// may have consumed an agent dedup-ring slot. (A dispatch made while NO tracker is wired is
    /// not counted: there is nothing to count into, and the outbox's reader is then unreadable, so
    /// the outbox holds.) Lock-free; called from the dispatch path. Over-counting is the safe
    /// direction.
    void note_unrecorded_dispatch() noexcept {
        unrecorded_dispatches_.fetch_add(1, std::memory_order_relaxed);
    }

    /// Resolves a previously recorded dispatch. Returns nullopt for an unknown command id (a
    /// forged or never-issued id, a failed record write, a reaped record) AND for a degraded read;
    /// `degrade_reason`, when non-null, is set to "pool_exhausted" or "query_failed" iff the
    /// nullopt is a STORE DEGRADE rather than a genuine miss, and is left untouched otherwise.
    /// NON-DESTRUCTIVE: a lookup never deletes the row. HF-1 (multi-agent fan-out): one command_id
    /// is dispatched to N agents, each sending its own response against the same command_id.
    [[nodiscard]] std::optional<CommandRecord>
    lookup_command_record(const std::string& command_id, std::string* degrade_reason = nullptr) const;

    /// Clock-guarded retention sweep for the `command_execution` table
    /// (routed concern "Clock-guarded retention", CLAUDE.md). Mirrors
    /// `SessionStore::reap_expired`'s shape: an advisory lock taken as its
    /// own statement, DB `now()` read once in-SQL under that lock (so the
    /// cutoff, the anchor comparison, and the anchor update share one clock
    /// domain), a persisted+sanitised anchor, forward- and backward-anomaly
    /// decline, and an unconditional per-pass cap — copy the SHAPE, never the
    /// constants (this table's window/cap are tuned to it, not borrowed from
    /// `session_store`'s). Missing-anchor decision: PROCEED on the first pass
    /// (`ResultSetStore`'s answer, same choice `SessionStore` made) — a
    /// mapping is a regenerable observability aid, not compliance evidence,
    /// so a from-boot skewed clock deleting a batch of already-consumed
    /// mappings is an acceptable worst case.
    [[nodiscard]] std::expected<CommandExecutionReapOutcome, std::string>
    reap_command_execution_mappings();

    // ── per-device concurrency enforcement (ADR-1007) ──────────────────
    //
    // A dedicated claim table (only OPEN rows are short-lived — released
    // rows are retained indefinitely, see the no-prune comment on
    // idx_concurrency_claims_claimed_at in migrations()) — deliberately
    // NOT a reuse of
    // `agent_exec_status` (that table only gains a row when an agent's
    // FIRST RESPONSE arrives, which is too late: the whole point is
    // excluding an agent that is still mid-execution with no response yet).
    // Race-freedom comes from a Postgres partial unique index
    // (`ux_concurrency_claims_open`, see migrations()), never an app-level
    // check — see `claim_concurrency_slots`.

    /// Default/max claim TTL — one hour. The single source of truth for both
    /// the initial claim (`dispatch_scope_ladder.hpp`, which clamps any
    /// caller-supplied wire expiry into `[now, now+this]`) and each renewal
    /// (`renew_concurrency_claim`, below) — a second copy of this number in
    /// the dispatch seam is how it would drift from what the renewal
    /// actually extends by.
    static constexpr int64_t kConcurrencyClaimDefaultTtlSeconds = 3600;

    /// Attempt to claim `definition_id` on every id in `candidates`, in ONE
    /// batched round trip (never per-agent — matches this codebase's #881
    /// "one store operation per dispatch" discipline). Returns the SUBSET
    /// that won the claim (cleared to dispatch); an id NOT in the returned
    /// set either already holds an open claim for this definition, OR
    /// (Sol/Fable adversarial-review finding, PR #3784 fix round) hit the
    /// `(command_id, agent_id)` uniqueness constraint — a caller-error/
    /// entropy-collision case that should never happen but is excluded
    /// exactly the same way, fail-closed, rather than distinguished. Either
    /// way, excluded ids must be excluded from the send. Empty
    /// `command_id` is rejected outright (see body) — see
    /// `release_concurrency_claim_by_command`'s doc comment for why an
    /// empty value would otherwise be a hazard, not just a no-op. Only
    /// meaningful for `concurrency_mode == "per-device"` — callers gate on
    /// that themselves; this method does not know or care about the mode
    /// string.
    [[nodiscard]] std::vector<std::string>
    claim_concurrency_slots(const std::string& definition_id, const std::string& execution_id,
                            const std::string& command_id,
                            const std::vector<std::string>& candidates, int64_t expires_at);

    /// Release a specific (definition_id, agent_id) claim early, on a
    /// terminal per-agent outcome (called from `update_agent_status` — see
    /// its body). A best-effort UPDATE; failure is logged, not propagated —
    /// an unreleased claim still self-heals via
    /// `reconcile_stale_concurrency_claims` once past its `expires_at`.
    ///
    /// `definition_id` is REQUIRED in the WHERE clause (Gate 2 security-guardian
    /// finding, PR #3784 fix round) — `(definition_id, agent_id)` is the sole
    /// uniqueness key (`ux_concurrency_claims_open`), so two DIFFERENT
    /// definitions can each hold a genuinely open claim on the same
    /// `agent_id` simultaneously. Matching on `(execution_id, agent_id)`
    /// alone is unsafe whenever `execution_id` can collide across
    /// definitions — which it does today: every workflow-step dispatch
    /// (`workflow_routes.cpp`) passes the literal empty string as
    /// `execution_id` for EVERY definition it dispatches (CONSIST-2/sec-M2,
    /// pending real correlation), so an unscoped release for one definition
    /// could otherwise release a different, still-genuinely-running
    /// definition's open claim on the same agent.
    void release_concurrency_claim(const std::string& definition_id,
                                   const std::string& execution_id, const std::string& agent_id);

    /// Batched sibling of `release_concurrency_claim` — one store op for a
    /// whole not-sent/quarantine-denied set (`#881` discipline), matching
    /// `claim_concurrency_slots`'s own `unnest`-batched INSERT. Best-effort
    /// per row: a row this UPDATE doesn't touch (already released, or a
    /// pool/query failure) stays open and self-heals via
    /// `reconcile_stale_concurrency_claims`, same as the single-id path.
    /// No-op on an empty `agent_ids`. `definition_id` scoping: see
    /// `release_concurrency_claim`'s doc comment — identical rationale.
    void release_concurrency_claims(const std::string& definition_id,
                                    const std::string& execution_id,
                                    const std::vector<std::string>& agent_ids);

    /// Extend an open claim's `expires_at` by another `kConcurrencyClaimDefaultTtlSeconds`
    /// from now (Gate 5 chaos finding, PR #3784 fix round CHAOS-TTL-1): the
    /// reconciler cannot tell "crashed" from "legitimately still running"
    /// from `expires_at` alone once a command genuinely runs longer than one
    /// TTL window. Called from `update_agent_status` on every NON-terminal
    /// ("running") `CommandResponse` — so a claim is only ever force-released
    /// after a full TTL window with NO such response at all, not merely a
    /// long one. Best-effort, same as `release_concurrency_claim`: a missed
    /// renewal (pool exhaustion, a dropped update) does not escalate — the
    /// claim just falls back to the reconciler's existing crash-detection
    /// behaviour at its now-unextended `expires_at`.
    ///
    /// The reliable trigger for this is NOT plugin cooperation — a plugin's
    /// own output-buffer auto-flush (`CommandContextImpl::flush_output_locked`,
    /// 64KB threshold) and its `yuzu_ctx_report_progress` calls (a local
    /// no-op) both proved unable to guarantee a quiet, long-running mutating
    /// action (`script_exec.*`, operator-timeout up to 3600s) ever sends a
    /// mid-execution `running` response (CHAOS-TTL-1, Gate 5 chaos finding).
    /// The actual trigger is a dedicated agent-core keepalive thread
    /// (`agent.cpp`) that sends a periodic `RUNNING` (sentinel
    /// `__keepalive__`) for every command it still owes a terminal response
    /// for, independent of what that command's plugin does — see ADR-1007's
    /// "CLOSED (agent-core keepalive)" section.
    ///
    /// `definition_id` scoping: same rationale as `release_concurrency_claim`'s
    /// doc comment (Gate 2 security-guardian finding, PR #3784 fix round) —
    /// without it, a shared (empty-string) `execution_id` across multiple
    /// workflow-step-dispatched definitions would renew every open claim on
    /// that agent matching just `(execution_id, agent_id)`, not only the
    /// one the caller actually meant to renew.
    void renew_concurrency_claim(const std::string& definition_id,
                                 const std::string& execution_id, const std::string& agent_id);

    /// Fallback for `release_concurrency_claim` keyed on `command_id` alone
    /// (UP-1, unhappy-path Gate 4 finding, PR #3784 fix round), called by
    /// `notify_exec_tracker` whenever it cannot resolve `execution_id` via
    /// `resolve_response_provenance`/`lookup_command_record` (the PG-backed
    /// `command_execution` correlation table, HA WS-1(1b) above — this
    /// fallback predates that migration and originally covered a server
    /// restart losing the then-in-process `cmd_execution_ids_` map; that
    /// case is now the persisted table's own job and no longer needs this
    /// fallback's help). What's still genuinely unreached by the normal
    /// path: (1) every workflow-step dispatch (`workflow_routes.cpp`),
    /// whose `execution_id` is always empty (CONSIST-2/sec-M2) and which
    /// `record_command_dispatch` therefore records an empty execution id for
    /// — this is the ONLY release path workflow-step per-device claims
    /// ever reach; (2) a genuine degrade on the correlation table's
    /// own write or read side (`record_command_dispatch`/
    /// `lookup_command_record` returning false/nullopt under pool exhaustion
    /// or a query failure), which this fallback also transparently covers
    /// as a side effect of matching on `command_id` alone rather than
    /// needing the table to have succeeded; and (3) the correlation
    /// table's own bounded retention (`reap_command_execution_mappings`,
    /// a fixed 24h window, `kCmdExecutionReapWindowSecs`) aging a mapping
    /// out from under a command that is STILL legitimately running past
    /// that window (ADR-1007 deliberately supports unbounded "run until
    /// finished" dispatch with no wire `expires_at`) — the mapping's own
    /// reap has nothing to do with whether the command finished, so this
    /// fallback is what still lets that claim release/renew correctly once
    /// the mapping is gone.
    ///
    /// Matching on `(command_id, agent_id)` alone needs no `definition_id`
    /// scoping the way `execution_id` does: `command_id` is minted fresh
    /// per dispatch (`plugin + "-" + random_bytes(16)`, server.cpp) and is
    /// DB-enforced unique per `(command_id, agent_id)` for the row's whole
    /// lifetime (`ux_concurrency_claims_command`, see migrations()) — not
    /// merely "unlikely to collide" the way an earlier round of this fix
    /// documented it; `claim_concurrency_slots` fails a claim CLOSED
    /// (excluded from the dispatch) on a conflict rather than assuming
    /// uniqueness. A no-op (0 rows) if no open claim matches, which covers
    /// ordinary out-of-band dispatch that never took a claim in the first
    /// place.
    void release_concurrency_claim_by_command(const std::string& command_id,
                                              const std::string& agent_id);

    /// Fallback for `renew_concurrency_claim` keyed on `command_id` alone —
    /// same rationale and same three remaining cases (workflow-step,
    /// correlation-table degrade, correlation-table reap-window expiry) as
    /// `release_concurrency_claim_by_command` above, for the
    /// keepalive/`running` path instead of the terminal
    /// path. Fed by the SAME agent-core keepalive thread that drives
    /// `renew_concurrency_claim` (`agent.cpp`'s periodic `__keepalive__`,
    /// which echoes the wire `command_id` unconditionally regardless of
    /// which path resolves it). NOT a bound on how quickly a claim
    /// recovers after a LONG network outage (as opposed to a server
    /// restart, which the persisted `command_execution` table above
    /// already handles on its own): the keepalive thread waits a full
    /// interval after (re)connecting before its first ping, so a claim
    /// that has already passed its `expires_at` by the time the agent
    /// reconnects can still race the reconciler's own periodic sweep
    /// (documented residual gap, ADR-1007 — not closed by this fix; the
    /// reconciler's TTL-based self-heal is the accepted backstop for that
    /// window, same as for a genuinely crashed agent).
    void renew_concurrency_claim_by_command(const std::string& command_id,
                                            const std::string& agent_id);

    /// Clock-guarded stale-claim sweep (CLAUDE.md's seven-part discipline,
    /// via the shared `yuzu::server::audit_retention::classify` decision
    /// rule — see `audit_retention_rules.hpp`). Force-releases any open
    /// claim whose `expires_at` has passed with no terminal response (agent
    /// crashed/disconnected mid-execution, so `release_concurrency_claim`
    /// was never called). Returns the number force-released; every one is
    /// logged loudly — a claim outliving its own command's expiry is a
    /// correctness-relevant event, not routine housekeeping. `now` is
    /// threaded in by the caller so the guard logic stays unit-testable
    /// without a real clock; the persisted anchor and anomaly-fact-set
    /// dedup key are read/written internally against
    /// `execution_tracker.retention_meta` (`concurrency_last_pass_now` /
    /// `concurrency_last_anomaly_facts`) — there is no caller-supplied
    /// anchor parameter.
    int reconcile_stale_concurrency_claims(int64_t now);

    /// Clock-guarded retention sweep for the `event_outbox` table (HA WS-2a,
    /// ADR-2002 §5; routed concern "Clock-guarded retention"). Copies
    /// `reap_command_execution_mappings`' shape (with one deliberate addition —
    /// an `ORDER BY event_id` in the delete subquery makes it oldest-first
    /// deterministic) — advisory lock as its
    /// OWN statement, one in-SQL DB `now()` read reused for the
    /// cutoff/anchor-compare/anchor-update, persisted+sanitised anchor
    /// (`event_outbox_reap_anchor`), forward/backward-anomaly decline, and an
    /// unconditional per-pass cap — and makes the SAME two clock-guard
    /// carve-outs, for the SAME reasons that concern records for the
    /// command_execution sibling: (1) NO would-wipe probe — the outbox drains
    /// to 100% expiry as routine behaviour (an idle fleet legitimately ages
    /// every event past the window), so a would-wipe verdict cannot separate a
    /// true from a false positive; (4) NO fact-set anomaly dedup — a declined
    /// pass is `spdlog::warn`'d and surfaced via
    /// `yuzu_exec_outbox_reap_clock_anomaly_total` rather than deduped by fact
    /// identity. Part-(6) missing-anchor decision is PROCEED (`ResultSetStore`'s
    /// answer, matching the command_execution sibling): an outbox row is a
    /// regenerable live-update frame, not compliance evidence — the reap never
    /// touches the authoritative `executions`/`agent_exec_status` state, which a
    /// reconnecting consumer re-derives by execution_id (the
    /// `ExecutionEventBus` `kTerminalKnownLost -> fetch-by-id` fallback
    /// contract) — so a from-boot skewed clock deleting a batch of frames is an
    /// acceptable worst case. The window/cap/skew constants are kept in LOCKSTEP
    /// with the `command_execution` sibling deliberately (same short-lived feed,
    /// same substrate) — see the recorded reasoning at the definition site in the
    /// .cpp; revisit both together, do not diverge silently.
    [[nodiscard]] std::expected<EventOutboxReapOutcome, std::string> reap_event_outbox();

    /// HA WS-2a-2 (ADR-2002 §5) cross-replica event delivery — ONE poll pass.
    /// Reads the durably-SETTLED tail of `event_outbox` that ORIGINATED on OTHER
    /// replicas and re-publishes each event onto THIS replica's in-memory
    /// `ExecutionEventBus` (which assigns its own per-channel id) — so a live SSE
    /// subscriber on this replica sees events produced on any replica. It also
    /// publishes some of this replica's OWN events from a transaction whose COMMIT
    /// was reported failed (which ones: `publish_unconfirmed_commits`). It counts each event it
    /// publishes in `yuzu_exec_outbox_poll_published_total`. Meant to be called on a tight
    /// cadence (~2s) from the maint thread; it is the SOLE caller, so the
    /// in-memory cursor below needs no lock.
    ///
    /// Cursor: an in-memory xid8 HORIZON (`poll_horizon_`), set at construction
    /// to the then all-committed xmin (or on the first pass if that read failed),
    /// skipping earlier history. Each pass reads `w_xid IN [horizon, xmin)`
    /// skip-own, ORDER BY (w_xid, event_id), and advances the horizon to xmin. If
    /// the database's xmin is below the horizon (a lossy failover or restore), the
    /// horizon moves down to it and the poll does not go back for earlier rows. After a
    /// change of database history, rows at or above it can still arrive again or late
    /// (see FAILOVER / RESTORE at the definition).
    /// See the DERIVATION at the definition for why the xmin horizon — not a bare
    /// `event_id` cursor nor an `(w_xid,event_id)` keyset — is the loss-free
    /// cursor, and why the batch cap is a compile-time floor.
    ///
    /// Returns the count of events re-published this pass: the late send's count plus the
    /// window's (so a pass with an empty window can return a positive count; 0 when neither
    /// published anything, and 0 with no bus attached / closed store / the first init pass), or
    /// `unexpected` on a failed connection or query. A failed window read does NOT advance the
    /// horizon, so the window is re-read next pass (a duplicate, not a gap, unless the
    /// failures outlast the outbox's 24 h retention). One gap remains: if the
    /// construction-time cursor read failed, rows that settle before a later first-pass read
    /// succeeds are never delivered. A failed late publish is returned too, but only after
    /// the window has been delivered; its commits stay remembered. The caller counts a
    /// degrade metric.
    [[nodiscard]] std::expected<int, std::string> poll_event_outbox_once();

    /// Test seam: the next `n` outbox transactions that commit are reported as failed,
    /// as when the COMMIT acknowledgement is lost. Exact only while one thread writes.
    void report_commits_as_failed_for_test(int n) noexcept { commit_failures_to_report_ = n; }
    /// Test seam: remember `xid` (xid8 as decimal text) as an unconfirmed commit. Does not
    /// apply the size bound.
    void remember_unconfirmed_xid_for_test(std::string xid) {
        std::lock_guard lock(unconfirmed_mu_);
        unconfirmed_xids_.push_back(std::move(xid));
    }
    /// Test seam: place the poll cursor (xid8 as decimal text). Polling thread only.
    void set_poll_horizon_for_test(std::string horizon) { poll_horizon_ = std::move(horizon); }

    /// #4982 Part B — recovers an execution row permanently wedged at
    /// `status='running'`, `agents_targeted=0`: Part 1
    /// (`yuzu_exec_tracker_bookkeeping_failed_total`) now COUNTS a failed
    /// `set_agents_targeted`/`mark_cancelled` bookkeeping write at every
    /// REST/MCP dispatch call site, but cannot itself repair the row the
    /// failure leaves behind — the request that hit it has already been
    /// answered by the time anyone notices.
    ///
    /// THE FALSE-POSITIVE THIS SWEEP MUST NOT ACT ON (escalation, #4982
    /// review): a `ScheduleRunner`/`CommandOutboxDelivery`-originated
    /// execution legitimately sits at `running`/`agents_targeted=0` for the
    /// FULL DURATION of a `containment_unreadable`/`route_unreadable`
    /// degrade — `CommandOutboxDelivery::deliver` reschedules that occurrence
    /// indefinitely, with NO cap (`command_outbox_delivery.cpp` step 5). The
    /// candidate query excludes every `execution_id` with a STILL-PENDING
    /// `command_outbox_store.outbox` row up front (`state='pending'` is
    /// confirmed — against that store's own schema CHECK constraint and its
    /// delivery loop's state machine — to be the ONLY "still owned by the
    /// delivery loop" state; there is no separate in-flight/claimed state to
    /// also exclude). Once the outbox gives up (`state` moves to
    /// `'failed'`/`'sent'`) or never touched the row at all (the ORIGINAL
    /// #4982 bug — a synchronous REST/MCP dispatch whose OWN `mark_cancelled`
    /// call itself failed), the row is fair game.
    ///
    /// A SECOND false-positive this sweep must not act on (governance Gate 2
    /// fix, BLOCKING, empirically reproduced): a dispatch that genuinely
    /// reached one or more agents, with real responses recorded in
    /// `agent_exec_status` via `update_agent_status` — independently of
    /// `agents_targeted` — but whose OWN `set_agents_targeted` bookkeeping
    /// write failed. The candidate query ALSO excludes every `execution_id`
    /// with at least one `agent_exec_status` row (`kNoAgentResponseExistsClause`,
    /// execution_tracker.cpp) — a real agent response means this is a
    /// genuinely-working dispatch, never a candidate for this sweep, even
    /// though `agents_targeted` stays 0 forever (there is no repair path
    /// today that re-derives it from `agent_exec_status`). The ORIGINAL
    /// orphan population above (zero agent_exec_status rows) is unaffected.
    ///
    /// Clock-guarded-retention shape mirrors `reap_command_execution_mappings`
    /// for the anchor/anomaly half (advisory lock as its own statement, one
    /// in-SQL DB `now()` read, persisted+sanitised `reap_meta` anchor keyed
    /// `stuck_exec_reap_anchor`, forward/backward-anomaly decline,
    /// unconditional per-pass cap), but — as of fix round 2 — ADOPTS part 4
    /// (fact-set anomaly dedup) rather than declining it, at a deliberately
    /// simpler width than `GatewayRouteStore`'s: a SECOND persisted marker,
    /// `stuck_exec_reap_declined = "<anchor>:<direction>"`, direction-keyed so
    /// a different-direction anomaly at the same frozen anchor can never
    /// free-ride a stale recovery. A REPEAT of the exact SAME (anchor,
    /// direction) anomaly across a full decline pass is treated as proof the
    /// gap PERSISTED (not just one bad reading) and RECOVERS — clears the
    /// marker, re-anchors unconditionally to the current `now_s`, and falls
    /// through to run this pass as an ordinary one. A first occurrence, or a
    /// different-direction anomaly, still declines and arms/re-arms the
    /// marker. See `StuckExecDeclinedMarker`'s doc comment in
    /// execution_tracker.cpp for the full design, including why
    /// `GatewayRouteStore`'s third marker field (`first_now_ms`,
    /// persistence-interval bounding) is deliberately omitted here — and see
    /// the would-wipe-floor caveat that omission now carries (below). Part 6
    /// (missing-anchor) is PROCEED, the same answer as its siblings — a cold
    /// sweep with no anomaly history is still protected against mass action
    /// by the would-wipe ratio gate below, independent of anchor state.
    ///
    /// UNLIKE both DELETE-based siblings, this sweep ADOPTS part 1's
    /// would-wipe probe: see the recorded reasoning at the constants'
    /// definition in execution_tracker.cpp for why (in short — this pass
    /// MUTATES live, still-referenced execution state rather than draining a
    /// regenerable observability aid, and a healthy fleet's candidate
    /// fraction should always be small, unlike a table that legitimately
    /// drains to 100% expiry as routine behaviour). The would-wipe
    /// denominator is the RAW total running-execution count, NOT itself
    /// outbox-filtered, so a broadly-broken `set_agents_targeted` call site on
    /// the SYNCHRONOUS dispatch path (which never touches the outbox at all)
    /// still trips it. **On a RECOVERY pass (above), the would-wipe floor
    /// itself is bypassed** — round 3 finding: a recovered `now_s` is, by
    /// construction, a reading this sweep has already judged untrustworthy
    /// once; below the floor a small fleet's ENTIRE running population could
    /// otherwise be candidates with no ratio check to catch it. The ratio
    /// check itself still applies unconditionally, so at most a minority of
    /// the running population can be wrongly cancelled in one recovery pass —
    /// the same bound an above-floor NORMAL pass already carries.
    ///
    /// The actual cancellation is an ATOMIC, in-transaction
    /// `UPDATE ... RETURNING id` (fix round 2 TOCTOU close) that RE-CHECKS the
    /// full candidate predicate (`status='running' AND agents_targeted=0 AND
    /// NOT EXISTS <pending outbox row> AND NOT EXISTS <agent_exec_status row>`
    /// — the third clause is the governance Gate 2 BLOCKING fix above) at
    /// mutation time, in the SAME
    /// lock-held transaction as the candidate SELECT and would-wipe check —
    /// NOT a separate post-commit `mark_cancelled()` call the way every other
    /// terminal transition in this file makes one. `RETURNING id` reports
    /// exactly which rows actually transitioned; a row that no longer matches
    /// (dispatched in the interim, its outbox entry went pending, or anything
    /// else changed between the SELECT and this UPDATE) is silently excluded
    /// — correct, since it was only ever eligible at the SELECT's now-stale
    /// snapshot. This predicate is complete against the intra-pass TOCTOU it
    /// was built to close; it relies on `CommandOutboxStore::mark_sent` and
    /// `ExecutionTracker::set_agents_targeted` never being allowed to observe
    /// as two independently-committed halves for a genuine dispatch — see
    /// `command_outbox_store.hpp`'s `mark_sent_with_target` (#4982 round 3),
    /// which is what makes that true.
    [[nodiscard]] std::expected<StuckExecutionReapOutcome, std::string>
    reap_stuck_running_executions();

    /// Whether the store is usable (schema migrated). False after a failed
    /// migration — feeds the `/readyz` probe so a broken execution-history
    /// schema fails closed instead of serving errors (or silently wedging
    /// every execution at `dispatched`) behind a green light.
    [[nodiscard]] bool is_open() const noexcept { return open_; }

    /// Alias kept for calling-code continuity across the migration —
    /// `schema_ok()` and `is_open()` mean the same thing now that there is
    /// no separate borrowed-handle-vs-migration-applied distinction to make
    /// (the SQLite era needed both: `db_ != nullptr` for "the pool is still
    /// open" and `migration_ok_` for "this store's own migration succeeded
    /// on that shared handle").
    [[nodiscard]] bool schema_ok() const noexcept { return open_; }

private:
    /// One attempt at `refresh_counts`'s aggregate recompute + conditional
    /// terminal transition + SSE publish. Returns false on a bounded-timeout
    /// abandon (row-lock contention) or a lease-acquire failure; `true`
    /// otherwise, including the ordinary "nothing changed" case. See
    /// `refresh_counts`'s retry-and-log wrapper for why this is split out.
    bool refresh_counts_once(const std::string& execution_id,
                             const std::vector<std::string>* only_agents);
    /// `refresh_counts` with the retry. `only_agents` non-null settles early target rows for
    /// those agents only (the per-reply path); null checks the whole run.
    void refresh_counts_retrying(const std::string& execution_id,
                                 const std::vector<std::string>* only_agents);
    /// The per-reply recount, coalesced per run (see the definition).
    void recount_after_reply(const std::string& execution_id, const std::string& agent_id);
    RecountCoalescer recounts_;
    /// Events a recount appended to the outbox, to publish in-process after commit (defined in
    /// the .cpp, which keeps the JSON type out of this header).
    struct RefreshEvents;
    /// The recount, terminal transition and outbox appends on the CALLER's transaction,
    /// which must be a `with_outbox_txn` body: `outbox_xid` is its argument.
    /// (`pg_conn` is libpq's `PGconn`, named by its struct tag to keep libpq out of here.)
    bool refresh_counts_in_txn(pg_conn* conn, const std::string& execution_id,
                               RefreshEvents& events, std::string& outbox_xid,
                               const std::vector<std::string>* only_agents = nullptr,
                               bool force_incomplete = false);
    /// A final status write failed twice: remembered so the sweep says `unknown`.
    void note_lost_reply(const std::string& execution_id, const std::string& agent_id);
    /// Targets of a recorded run whose outcome is final and not `success`; -1 when the run is
    /// not recorded (count agent rows instead), nullopt on a store failure.
    [[nodiscard]] std::optional<int>
    count_unsuccessful_targets(const std::string& execution_id) const;
    void forget_lost_replies(const std::string& execution_id);
    /// Guards the three members below.
    std::mutex lost_replies_mu_;
    std::unordered_map<std::string, std::unordered_set<std::string>> lost_replies_;
    std::size_t lost_reply_agents_{0};
    /// Runs whose sweep transaction failed, with the order of their last attempt: swept after
    /// the others, least recently attempted first, until one succeeds.
    std::unordered_map<std::string, std::uint64_t> failed_sweeps_;
    std::uint64_t sweep_attempt_{0};
    void publish_refresh_events(const std::string& execution_id, const RefreshEvents& events);

    /// One attempt at `update_agent_status`'s upsert + agent-transition SSE
    /// publish. Returns `nullopt` on a lease-acquire failure or a query
    /// failure (retry-and-log wrapper is `update_agent_status`); on success,
    /// returns the row's ACTUALLY-PERSISTED `status` from the upsert's
    /// `RETURNING` clause — which the sticky-terminal CASE may have kept
    /// unchanged even when `s.status` asked for something else (a stale
    /// `running` arriving after a real terminal write). UP-2 fix
    /// (unhappy-path Gate 4 finding, PR #3784 fix round): the caller MUST
    /// gate concurrency-claim release/renewal on this returned value, never
    /// on `s.status` directly — using the caller-supplied value let a
    /// stale, sticky-rejected `running` write still call
    /// `renew_concurrency_claim` for a command whose row was already
    /// terminal, extending a dead command's claim past when it should
    /// self-heal.
    std::optional<std::string> upsert_agent_status_once(const std::string& execution_id,
                                                         const AgentExecStatus& s);

    /// A single indexed PK lookup (`executions.id`) fetching only
    /// `definition_id`, for scoping a concurrency-claim release/renewal
    /// correctly (Gate 2 security-guardian finding, PR #3784 fix round —
    /// see `release_concurrency_claim`'s doc comment). Called on EVERY
    /// terminal transition AND every `running`/keepalive tick
    /// (`update_agent_status` uses it for both release and renew), so a
    /// long-running command under the 5-minute keepalive re-runs this once
    /// per tick — an indexed PK lookup, not per-poll load in any
    /// meaningful sense, but not a one-shot call either. Empty string on a
    /// missing row / closed store / lease failure — the caller treats that
    /// as "cannot scope, skip the release/renewal", matching every other
    /// best-effort failure mode in this class (the claim self-heals via
    /// the reconciler either way).
    std::string definition_id_for_execution(const std::string& execution_id) const;

    // HA WS-2a: the durable event_outbox append is a file-local free function
    // in execution_tracker.cpp (it needs no member state, and keeping it there
    // keeps the libpq `PGconn` type out of this header). Its contract and the
    // ID-ORDERING note for future consumers live at its definition.

    /// How every transaction that appends to `event_outbox` is meant to run (by convention;
    /// nothing enforces it). `body` hands its outbox_xid argument to every append. If the body
    /// succeeded but the transaction is reported failed, the COMMIT may still have landed and
    /// the writer will not publish: the xid is remembered for `publish_unconfirmed_commits`.
    bool with_outbox_txn(const std::function<bool(pg_conn*, std::string& outbox_xid)>& body);
    /// For remembered xids that have settled (committed or rolled back): publishes their
    /// completion events, without run counts, and any device's own final result the
    /// database still stores for an unfinished run, then forgets those xids. It reads on its
    /// own pool lease and publishes after returning it, so the caller must hold none.
    std::expected<int, std::string> publish_unconfirmed_commits();
    /// Counts one event published by the poll.
    void note_published();
    /// Guards `unconfirmed_xids_`: writers add and evict, the poll thread removes settled ones.
    std::mutex unconfirmed_mu_;
    std::vector<std::string> unconfirmed_xids_;
    std::atomic<int> commit_failures_to_report_{0}; // test seam

    pg::PgPool& pool_;
    bool open_{false};
    /// #3678: dispatches this process sent without a recorded `dispatch_seq` advance (see
    /// `note_unrecorded_dispatch`). Process-local on purpose: it exists only for the failure case
    /// where the shared database cannot be written.
    std::atomic<std::int64_t> unrecorded_dispatches_{0};
    /// HA WS-2a-2: this process's outbox instance identity (a boot-time random
    /// hex string). Stamped as `origin_replica` on every durable append so the
    /// cross-replica poll loop can SKIP this replica's own rows (already
    /// published in-process; the exception is `publish_unconfirmed_commits`). A
    /// LOCAL per-process id, deliberately NOT the cluster/node identity WS-3/WS-4
    /// will introduce (fenced leader epoch, gateway routing) — those are a
    /// broader concern and this may fold into them later. Empty only if secure
    /// RNG failed at construction (logged); an empty id disables skip-own
    /// self-exclusion, which is safe-but-chatty, never a correctness break.
    std::string replica_id_;
    /// HA WS-2a-2 cross-replica poll cursor (see poll_event_outbox_once). The
    /// maint thread is the SOLE caller, so these are single-writer and unlocked.
    /// `poll_horizon_` is an xid8 as decimal text ("" until the first pass
    /// initializes it to the boot-time all-committed xmin).
    std::string poll_horizon_;
    bool poll_initialized_{false};
    /// Borrowed — owned by the server. nullptr = no SSE publishing.
    ExecutionEventBus* event_bus_{nullptr};
    const ForensicsPluginSet* forensics_plugins_{nullptr}; // #4990, borrowed
    /// Borrowed — owned by the server. nullptr = no metrics (ADR-1007).
    yuzu::MetricsRegistry* metrics_{nullptr};
};

} // namespace yuzu::server
