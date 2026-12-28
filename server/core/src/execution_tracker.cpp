#include "execution_tracker.hpp"

#include "command_delivery_finalization_owner.hpp" // #4982 round 5: ADR-0012 §3 shared cross-schema predicate
#include "execution_event_bus.hpp"
#include "forensics_error_detail.hpp"
#include "pg/pg_array.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_migration_runner.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "refusal_log_throttle.hpp"
#include "response_tier_filter.hpp" // ForensicsPluginSet
#include "secure_random.hpp"

#include <yuzu/audit_retention_rules.hpp>
#include <yuzu/log_token.hpp>
#include <yuzu/metrics.hpp>

#include <libpq-fe.h>
#include <nlohmann/json.hpp>
#include <spdlog/spdlog.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <functional>
#include <map>
#include <mutex>
#include <random>
#include <string_view>
#include <unordered_set>

namespace yuzu::server {

namespace {

constexpr const char* kStoreName = "execution_tracker";

// Bounded acquires (ADR-0012 §2). No hot-path caller here — every runtime
// acquire uses the ordinary CRUD budget (matches PatchManager/ScheduleEngine/
// ApprovalManager).
constexpr std::chrono::milliseconds kReadTimeout{1500};
constexpr std::chrono::milliseconds kWriteTimeout{2000};

// The cross-replica poll (poll_event_outbox_once). The batch cap MUST exceed the most outbox
// rows any ONE transaction appends, or a full batch can sit inside a single xid and the drain
// stops advancing. The largest writer is the stuck-execution reaper (static_assert at its cap).
// A compile-time constant, never a runtime knob.
constexpr int kPollBatchCap = 512;

// Transactions with an unconfirmed COMMIT: how many are remembered, and published per pass.
constexpr std::size_t kMaxUnconfirmedXids = 1024;
constexpr std::size_t kUnconfirmedXidsPerPass = 16;

// Read-degrade observability (#3834, #1675 convention; mirrors InstructionStore's
// note_read_degrade). One bounded-label counter for the degrade-distinguishable `_checked`
// readers and `overlay_server_outcomes`, so an operator watching dashboards (not tailing logs)
// sees the store degrade. Both label sets are CLOSED, and a label value is spelled in exactly
// ONE place: the two arrays below. The named constants the emit sites use are INDEXED OUT of
// those arrays and are never spelled a second time, so a value that is emitted but absent from
// the startup pre-seed (seed_read_degrade_metrics reads the same arrays) cannot occur WHILE
// every emit site uses them. note_read_degrade itself accepts any string, so that is a
// convention held by review and the tests, not by the type system. A new `_checked` reader, or
// a new degrade cause, adds an element to the array first and then names it - never pass a
// free-form string. The index-to-name pairing is pinned by the tests (a swapped index would put
// a reader's degrade on another reader's series).
constexpr const char* kReadDegradeMetric = "yuzu_server_execution_tracker_read_degrade_total";

constexpr std::array kReadDegradeMethods{ // CTAD: the compiler counts, so no trailing null slot
    "query_executions", "get_execution", "get_agent_statuses", "get_agent_statuses_for_executions",
    "get_children",     "get_coverage",  "overlay_server_outcomes", "get_targets"};
constexpr const char* kMethodQueryExecutions = kReadDegradeMethods[0];
constexpr const char* kMethodGetExecution = kReadDegradeMethods[1];
constexpr const char* kMethodGetAgentStatuses = kReadDegradeMethods[2];
constexpr const char* kMethodGetAgentStatusesForExecutions = kReadDegradeMethods[3];
constexpr const char* kMethodGetChildren = kReadDegradeMethods[4];
constexpr const char* kMethodGetCoverage = kReadDegradeMethods[5];
constexpr const char* kMethodOverlayServerOutcomes = kReadDegradeMethods[6];
constexpr const char* kMethodGetTargets = kReadDegradeMethods[7];

constexpr std::array kReadDegradeReasons{"store_not_open", "pool_acquire_timeout",
                                         "query_error"};
constexpr const char* kReasonStoreNotOpen = kReadDegradeReasons[0];
constexpr const char* kReasonPoolTimeout = kReadDegradeReasons[1];
constexpr const char* kReasonQueryError = kReadDegradeReasons[2];

// Null-safe: a harness that never calls set_metrics() simply emits nothing.
void note_read_degrade(yuzu::MetricsRegistry* metrics, const char* method, const char* reason) {
    if (metrics)
        metrics->counter(kReadDegradeMetric, {{"method", method}, {"reason", reason}}).increment();
}

// get_children_checked()'s row cap (#2146 A2-R1 governance re-review,
// blocking): the query had no LIMIT at all before this fix. No
// creation-side ceiling exists on how many children an execution can
// accumulate, so a fleet can legitimately exceed this -- get_children_checked()
// detects and reports it via ExecutionChildrenResult::truncated, mirroring
// ScheduleEngine::query_schedules_checked's identical kScheduleListCap
// pattern (schedule_engine.cpp). #2146 A2-R1 Gate 8 re-review (Astra
// opinion, adjudicated): 100, not 500 -- ScheduleEngine's fixed, no-param
// kScheduleListCap is the closer analogue (get_children, like
// list_schedules, has no caller-supplied limit param to clamp) than MCP
// list_executions' caller-ADJUSTABLE 500 ceiling, which bounds a
// differently-shaped read. No hard evidence backs either number; 100 is a
// conservative default, not a proven-correct one.
constexpr int kExecutionChildrenCap = 100;

// #2146 A2-R1 Gate 8 fix: get_children_checked's `WHERE parent_id = $1`
// query has no supporting index (a plain CREATE INDEX migration for it was
// authored and removed -- see the trailing comment inside kMigrations,
// after the v5 entry, and #4624 -- a policy-floor violation on an
// already-non-empty table, not a
// deferred style choice) and would otherwise run under the pool's 30s
// default statement_timeout_ms (pg_pool.hpp), vastly exceeding
// kReadTimeout's ~1.5s acquire budget every other reader of this shared
// pool_ (including rbac_store_, which shares one pg_pool_ singleton with
// this store) assumes -- a slow sequential scan here could stall
// connections other subsystems need. SET LOCAL scopes a tighter timeout to
// this one statement inside its own transaction, matching the shared idiom
// established by software_licensing_store.cpp / app_usage_store.cpp /
// app_perf_rollup.cpp. This bound matters MORE without an index, not less
// -- an unindexed scan is the slower case a timeout needs to catch -- so it
// stays in place unconditionally on top of the row cap below, independent
// of whether/when #4624's index ships.
constexpr const char* kChildrenStatementTimeout = "1500ms";

std::string generate_id() {
    static thread_local std::mt19937_64 rng(std::random_device{}());
    std::uniform_int_distribution<uint64_t> dist;
    auto hi = dist(rng);
    auto lo = dist(rng);
    char buf[33];
    std::snprintf(buf, sizeof(buf), "%016llx%016llx", static_cast<unsigned long long>(hi),
                  static_cast<unsigned long long>(lo));
    return std::string(buf, 32);
}

int64_t now_epoch() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

const char* col(PGresult* res, int row, int c) {
    return PQgetisnull(res, row, c) ? "" : PQgetvalue(res, row, c);
}
std::string col_str(PGresult* res, int row, int c) { return std::string(col(res, row, c)); }
std::int64_t to_i64(const char* s) {
    if (s == nullptr || s[0] == '\0')
        return 0;
    return static_cast<std::int64_t>(std::strtoll(s, nullptr, 10));
}
int to_i(const char* s) { return static_cast<int>(to_i64(s)); }
double to_d(const char* s) {
    if (s == nullptr || s[0] == '\0')
        return 0.0;
    return std::strtod(s, nullptr);
}

std::vector<std::string_view> as_views(const std::vector<std::string>& v) {
    std::vector<std::string_view> out;
    out.reserve(v.size());
    for (const auto& s : v)
        out.emplace_back(s);
    return out;
}

// CLAUDE.md clock-guard part 7 — absolute, never scaled to any window.
// `audit_retention::moved_at_least`'s floor, in EITHER direction, between
// two ~5-minute-cadence reconciler ticks: ordinary NTP correction is
// sub-second to a few seconds, so a full hour is comfortably past any
// legitimate elapsed-time reading and comfortably short of "never fires".
constexpr int64_t kConcurrencyReconcileBigStepFloorSeconds = 3600; // 1 hour

// Part 5 — the cap applies UNCONDITIONALLY, regardless of detector
// effectiveness. concurrency_claims is bounded by concurrent per-device
// dispatch volume (realistically single/low-double-digit open rows at any
// time), so this is generous headroom, not a routine limit.
constexpr int kConcurrencyReconcileCapPerPass = 5000;

// Same compact encoding as AuditStore::serialize_facts (audit_store.cpp) —
// the dedup key is the whole FACT SET, not the classified Anomaly (see
// audit_retention_rules.hpp's own doc comment on why the enum collapses
// information the dedup needs).
std::string serialize_concurrency_facts(const audit_retention::Facts& f) {
    return std::string(f.has_expired ? "e" : "-") + (f.would_wipe ? "w" : "-") +
          (f.big_step ? "s" : "-") + (f.prev_unusable ? "u" : "-") + (f.no_anchor ? "b" : "-");
}

Execution row_to_exec(PGresult* r, int i) {
    Execution e;
    e.id = col_str(r, i, 0);
    e.definition_id = col_str(r, i, 1);
    e.status = col_str(r, i, 2);
    e.scope_expression = col_str(r, i, 3);
    e.parameter_values = col_str(r, i, 4);
    e.dispatched_by = col_str(r, i, 5);
    e.dispatched_at = to_i64(col(r, i, 6));
    e.agents_targeted = to_i(col(r, i, 7));
    e.agents_responded = to_i(col(r, i, 8));
    e.agents_success = to_i(col(r, i, 9));
    e.agents_failure = to_i(col(r, i, 10));
    e.completed_at = to_i64(col(r, i, 11));
    e.parent_id = col_str(r, i, 12);
    e.rerun_of = col_str(r, i, 13);
    e.last_error_detail = col_str(r, i, 14);
    return e;
}

// Base column list — every consumer pays this. The 14 fixed columns are
// indexed via the executions PK / status / dispatched / definition indexes.
const char* kSelectBase = "id, definition_id, status, scope_expression, parameter_values, "
                          "dispatched_by, dispatched_at, agents_targeted, agents_responded, "
                          "agents_success, agents_failure, completed_at, parent_id, rerun_of";

// Opt-in correlated subquery surfacing the most-recent non-empty agent
// error. CASE-gated on `agents_failure > 0` so fully-successful runs pay
// zero cost. Out-of-band consumers (health probes, metrics tick at
// server.cpp) opt OUT via ExecutionQuery::include_error_detail = false to
// avoid the partition sort on every tick (arch-B2 / perf-B1).
const char* kSelectErrorDetailExpr =
    ", (CASE WHEN agents_failure > 0 THEN ("
    "  SELECT error_detail FROM execution_tracker.agent_exec_status "
    "  WHERE execution_id = executions.id AND error_detail != '' "
    "  ORDER BY completed_at DESC LIMIT 1"
    ") ELSE '' END) AS last_error_detail";

// Empty-string placeholder so `row_to_exec` can read column 14
// unconditionally without branching on which column list was used.
const char* kSelectErrorDetailEmpty = ", '' AS last_error_detail";

// #4990: the executions, among `ids`, that ran at least one command of a Forensics-tier plugin.
// The plugin is the one the server RECORDED at dispatch in `command_execution.plugin` (the same
// value the ingest stores in `responses.plugin`), folded to ASCII lowercase in SQL with COLLATE "C"
// so it agrees with `ForensicsPluginSet`. A record whose plugin is the empty string names no
// plugin at all (the column default; `record_command_dispatch` refuses to write one, and the
// ingest treats an empty plugin as unverified), so it counts as Forensics-tier here: the fail
// closed reading, the same one the ingest takes. A failed read returns nullopt; the caller then treats EVERY
// candidate as Forensics (the safe reading: a bounded token or the placeholder is shown instead of
// free text). The lookup is by `execution_id`, served by `idx_command_execution_execution_id`
// (migration 7), so its cost follows the rows of the named executions, not the size of the table;
// it runs only when a result actually carries a non-empty error text.
// The decision is per EXECUTION: a mixed execution (one Forensics command and one ordinary command)
// has every agent's text reduced on read, while the bus and the outbox decide per frame's plugin.
std::optional<std::unordered_set<std::string>>
forensics_executions_among(PGconn* conn, const ForensicsPluginSet& set,
                           const std::vector<std::string>& ids) {
    std::vector<std::string_view> idv(ids.begin(), ids.end());
    std::vector<std::string_view> names(set.names().begin(), set.names().end());
    pg::PgResult res = pg::exec_params(
        conn,
        "SELECT DISTINCT execution_id FROM execution_tracker.command_execution "
        "WHERE execution_id = ANY($1::text[]) "
        "AND (plugin = '' OR lower(plugin COLLATE \"C\") = ANY($2::text[]))",
        std::vector<std::string>{pg::to_text_array(idv), pg::to_text_array(names)});
    if (res.status() != PGRES_TUPLES_OK)
        return std::nullopt;
    std::unordered_set<std::string> out;
    for (int i = 0; i < PQntuples(res.get()); ++i)
        out.insert(col_str(res.get(), i, 0));
    return out;
}

// Reduce the error text of every Forensics-tier execution among the given (execution id, text)
// slots. `set == nullptr` (unwired harness) leaves the texts as stored. Returns false only when
// the Forensics lookup itself failed (every non-empty slot was then reduced, the fail-closed
// reading); true otherwise, including when there was nothing to look up. `throttle_key` names the
// caller's own warning throttle (the read paths and the write path each get one line a minute).
bool scrub_error_texts(PGconn* conn, const ForensicsPluginSet* set,
                       std::vector<std::pair<std::string, std::string*>> slots,
                       const char* throttle_key = "forensics_execution_lookup_failed") {
    if (!set)
        return true;
    std::erase_if(slots, [](const auto& s) { return s.second->empty(); });
    if (slots.empty())
        return true;
    std::vector<std::string> ids;
    ids.reserve(slots.size());
    for (const auto& s : slots)
        ids.push_back(s.first);
    std::ranges::sort(ids);
    ids.erase(std::unique(ids.begin(), ids.end()), ids.end());
    const auto forensics = forensics_executions_among(conn, *set, ids);
    if (!forensics) {
        // The drawer repeats this read every few seconds, so the line is throttled (the text is
        // withheld on every read regardless): at most one per minute.
        static RefusalLogThrottle throttle;
        if (throttle.should_warn(throttle_key))
            spdlog::warn("ExecutionTracker: Forensics execution lookup failed; error text withheld "
                         "for {} execution(s) (#4990; at most one log per 60 s)", ids.size());
    }
    for (auto& [exec_id, text] : slots)
        if (!forensics || forensics->contains(exec_id))
            *text = sanitize_forensics_error_detail(*text);
    return forensics.has_value();
}

// The same reduction for the one caller that runs INSIDE an open write transaction (the agent
// status upsert). A failed statement aborts a PostgreSQL transaction, and the upsert and the
// durable outbox append share one, so a lookup error there would lose the agent's terminal status
// (agents do not re-send). The lookup therefore runs under a SAVEPOINT that is rolled back on
// failure: the transaction stays usable and the text is reduced to its bounded form (the same
// fail-closed reading as the read paths) while the status write, the outbox row and the bus event
// still commit. If the SAVEPOINT itself cannot be created the lookup is not attempted and the text
// is reduced the same way. One sanitizer path: this calls `scrub_error_texts`.
void scrub_error_texts_in_txn(PGconn* conn, const ForensicsPluginSet* set,
                              std::vector<std::pair<std::string, std::string*>> slots) {
    if (!set)
        return;
    pg::PgResult sp = pg::exec_params(conn, "SAVEPOINT forensics_lookup", std::vector<std::string>{});
    if (sp.status() != PGRES_COMMAND_OK) {
        static RefusalLogThrottle throttle;
        if (throttle.should_warn("forensics_execution_savepoint_failed_in_write_txn"))
            spdlog::warn("ExecutionTracker: could not open a savepoint for the Forensics execution "
                         "lookup; error text withheld (#4990; at most one log per 60 s)");
        for (auto& [exec_id, text] : slots)
            *text = sanitize_forensics_error_detail(*text);
        return;
    }
    const bool lookup_ok = scrub_error_texts(conn, set, std::move(slots),
                                             "forensics_execution_lookup_failed_in_write_txn");
    pg::PgResult fin = pg::exec_params(
        conn, lookup_ok ? "RELEASE SAVEPOINT forensics_lookup" : "ROLLBACK TO SAVEPOINT forensics_lookup",
        std::vector<std::string>{});
    if (fin.status() != PGRES_COMMAND_OK) {
        // Throttled like the two warnings above, and without the driver's error text (which can
        // echo statement context): a failing connection makes every frame hit this line, and the
        // outbox append that follows reports the lost write itself.
        static RefusalLogThrottle throttle;
        if (throttle.should_warn("forensics_execution_savepoint_close_failed_in_write_txn"))
            spdlog::warn("ExecutionTracker: closing the Forensics lookup savepoint failed "
                         "(#4990; at most one log per 60 s)");
    }
}

void scrub_executions(PGconn* conn, const ForensicsPluginSet* set, std::vector<Execution>& execs) {
    std::vector<std::pair<std::string, std::string*>> slots;
    for (auto& e : execs)
        slots.emplace_back(e.id, &e.last_error_detail);
    scrub_error_texts(conn, set, std::move(slots));
}

const std::vector<pg::PgMigration>& migrations() {
    // Unqualified DDL: the runner sets search_path to the store schema for
    // the migration txn. Runtime statements below schema-qualify explicitly.
    //
    // Folds the SQLite-era v1+v2 ladder (v2 added agent_exec_status.
    // plugin_result_status, PR1.1 ABI4 CC-07) into a single v1 DDL — the
    // typed per-agent result column is present from creation on a fresh
    // Postgres schema (ADR-0009 fresh-start-by-default).
    static const std::vector<pg::PgMigration> kMigrations = {
        {1,
         "CREATE TABLE executions ("
         "  id                TEXT    PRIMARY KEY,"
         "  definition_id     TEXT    NOT NULL,"
         "  status            TEXT    NOT NULL DEFAULT 'pending',"
         "  scope_expression  TEXT    NOT NULL DEFAULT '',"
         "  parameter_values  TEXT    NOT NULL DEFAULT '',"
         "  dispatched_by     TEXT    NOT NULL DEFAULT '',"
         "  dispatched_at     BIGINT  NOT NULL DEFAULT 0,"
         "  agents_targeted   INTEGER NOT NULL DEFAULT 0,"
         "  agents_responded  INTEGER NOT NULL DEFAULT 0,"
         "  agents_success    INTEGER NOT NULL DEFAULT 0,"
         "  agents_failure    INTEGER NOT NULL DEFAULT 0,"
         "  completed_at      BIGINT  NOT NULL DEFAULT 0,"
         "  parent_id         TEXT    NOT NULL DEFAULT '',"
         "  rerun_of          TEXT    NOT NULL DEFAULT ''"
         ");"
         "CREATE TABLE agent_exec_status ("
         "  execution_id          TEXT    NOT NULL,"
         "  agent_id              TEXT    NOT NULL,"
         "  status                TEXT    NOT NULL DEFAULT 'pending',"
         "  dispatched_at         BIGINT  NOT NULL DEFAULT 0,"
         "  first_response_at     BIGINT  NOT NULL DEFAULT 0,"
         "  completed_at          BIGINT  NOT NULL DEFAULT 0,"
         "  exit_code             INTEGER NOT NULL DEFAULT 0,"
         "  error_detail          TEXT    NOT NULL DEFAULT '',"
         "  plugin_result_status  INTEGER NOT NULL DEFAULT 0,"
         "  PRIMARY KEY (execution_id, agent_id)"
         ");"
         "CREATE INDEX idx_executions_status ON executions(status);"
         "CREATE INDEX idx_agent_exec_agent ON agent_exec_status(agent_id);"
         "CREATE INDEX idx_executions_dispatched ON executions(dispatched_at);"
         "CREATE INDEX idx_executions_definition ON executions(definition_id);"},
        // HA WS-1(1b), ADR-2002 section 5: the command_id -> execution_id
        // correlation, migrated off AgentServiceImpl's in-process map so a
        // response landing on ANY server replica can resolve it. reap_meta
        // is this store's own persisted-anchor table for
        // reap_command_execution_mappings (clock-guarded-retention routed
        // concern) — deliberately separate from `executions`/
        // `agent_exec_status`, which carry no retention sweep of their own.
        {2,
         "CREATE TABLE command_execution ("
         "  command_id    TEXT   PRIMARY KEY,"
         "  execution_id  TEXT   NOT NULL,"
         "  created_at    BIGINT NOT NULL"
         ");"
         "CREATE INDEX idx_command_execution_created ON command_execution(created_at);"
         "CREATE TABLE reap_meta ("
         "  key   TEXT PRIMARY KEY,"
         "  value TEXT NOT NULL"
         ");"},
        // v3 — per-device concurrency enforcement (ADR-1007). A dedicated
        // claim table (only the OPEN rows are short-lived — released rows
        // accumulate forever, see the no-prune note on idx_concurrency_claims_claimed_at
        // below), deliberately not a reuse of agent_exec_status: that table
        // only gains a row on an agent's
        // FIRST RESPONSE, which is too late to exclude a still-executing
        // duplicate. `ux_concurrency_claims_open` is the actual atomicity
        // guarantee — race-free under any isolation level, not an
        // app-level check (see claim_concurrency_slots). `retention_meta`
        // is the persisted clock anchor + anomaly-fact-set the stale-claim
        // reconciler needs to survive a restart (CLAUDE.md clock-guard
        // discipline; shape mirrors audit_store's own retention meta).
        // Numbered v3, not v2 — this migration and HA WS-1(1b)'s
        // `command_execution`/`reap_meta` (v2 above) were authored on
        // parallel branches and originally both claimed id 2; renumbered on
        // reconciliation, since v2 already shipped on `origin/dev` first.
        {3,
         "CREATE TABLE concurrency_claims ("
         "  definition_id  TEXT    NOT NULL,"
         "  agent_id       TEXT    NOT NULL,"
         "  execution_id   TEXT    NOT NULL,"
         "  command_id     TEXT    NOT NULL,"
         "  claimed_at     BIGINT  NOT NULL,"
         "  expires_at     BIGINT  NOT NULL,"
         "  released_at    BIGINT"
         ");"
         "CREATE UNIQUE INDEX ux_concurrency_claims_open ON concurrency_claims "
         "  (definition_id, agent_id) WHERE released_at IS NULL;"
         "CREATE INDEX idx_concurrency_claims_execution ON concurrency_claims(execution_id);"
         "CREATE INDEX idx_concurrency_claims_open_expiry ON concurrency_claims(expires_at) "
         "  WHERE released_at IS NULL;"
         // UP-1 fix (unhappy-path Gate 4 finding, PR #3784 fix round;
         // historical framing below, see the by-command fallback methods'
         // own doc comments in execution_tracker.hpp for the current
         // picture post-HA-WS-1(1b)-reconciliation): originally, a server
         // restart dropped `cmd_execution_ids_` (in-memory, unpersisted —
         // agent_service_impl.hpp), so `execution_id`-keyed release/renew
         // was unreachable for any command still in flight across the
         // restart, even though the agent stayed alive and kept sending
         // keepalives — the server just discarded them
         // (notify_exec_tracker's `execution_id.empty()` early-return).
         // `cmd_execution_ids_` no longer exists: it was replaced by a
         // PG-backed, replica-safe correlation table
         // (`ExecutionTracker::record_command_dispatch`/`lookup_command_record`,
         // HA WS-1(1b)), which now handles that restart case on its own.
         // `command_id` still rides on every CommandResponse (including
         // `__keepalive__`) independent of any server-side cache, and is
         // minted fresh per dispatch (`plugin + "-" + random_bytes(16)`,
         // server.cpp) so — unlike execution_id, which workflow-step
         // dispatch shares as a literal empty string across definitions —
         // `(command_id, agent_id)` is a safe match key with no
         // definition_id scoping needed; this is why the by-command
         // fallback below stays load-bearing for the cases that
         // restart-survival no longer needs it for (workflow-step dispatch,
         // a correlation-table degrade). See
         // release_concurrency_claim_by_command/renew_concurrency_claim_by_command.
         //
         // UNIQUE, not just an index (Sol/Fable adversarial-review finding,
         // PR #3784 fix round): 128 bits of randomness makes a collision
         // astronomically unlikely, but "unlikely" is not the same
         // guarantee as "enforced" — a doc comment claiming this pair
         // "cannot collide" was an overclaim the schema didn't actually
         // back up. Full-table (not partial `WHERE released_at IS NULL`
         // like `ux_concurrency_claims_open`) because the invariant this
         // protects — one dispatch mints one fresh command_id, ever — holds
         // for the row's entire lifetime, not just while it's open; a
         // released row's command_id must never be reused either.
         // `claim_concurrency_slots`'s INSERT relies on this constraint to
         // fail CLOSED (a targetless `ON CONFLICT DO NOTHING` covers both
         // this and `ux_concurrency_claims_open`) rather than letting a
         // duplicate command_id silently take a second claim.
         "CREATE UNIQUE INDEX ux_concurrency_claims_command ON concurrency_claims"
         "  (command_id, agent_id);"
         // Non-partial, on claimed_at — released rows are NEVER pruned
         // today (Gate 6 compliance/sre: a deliberate no-prune, recorded in
         // ADR-1007, not an omission). A future age-based prune pass
         // (`WHERE claimed_at < cutoff`) needs this index to avoid a full
         // scan; the partial indexes above are invisible to released rows
         // (both are `WHERE released_at IS NULL`) so they don't help it.
         // Adding it now, while this table has zero production rows, is
         // free; adding it later means `CREATE INDEX CONCURRENTLY` against
         // a live table.
         "CREATE INDEX idx_concurrency_claims_claimed_at ON concurrency_claims(claimed_at);"
         "CREATE TABLE retention_meta ("
         "  key    TEXT PRIMARY KEY,"
         "  value  TEXT NOT NULL"
         ");"},
        // HA WS-2a (durable event outbox), ADR-2002 §5. An append-only durable
        // shadow of the events ExecutionEventBus fans out in-memory, written
        // ATOMICALLY inside the same transaction as the state mutation that
        // produced each one (append_event_outbox rides the caller's conn). The
        // in-memory bus serves live SSE; the durable feed is drained by the
        // cursor poll (poll_event_outbox_once).
        //   event_id  — global durable MONOTONIC id (BIGINT IDENTITY), replacing
        //               the in-memory per-process channel counter. A forward-poll
        //               consumer must NOT advance by a bare id>cursor (nor by a
        //               created_at time-lookback); see the authoritative
        //               ID-ORDERING CONTRACT on ExecutionTracker::
        //               append_event_outbox for why and the safe cursor forms.
        //   created_at — epoch seconds, authored from Postgres now() IN-SQL by
        //               append_event_outbox, so reap_event_outbox's cutoff and
        //               the row share ONE DB clock domain.
        // DELIBERATELY no FK to executions(id) and no UNIQUE/CHECK beyond the
        // PK (execution_id also legitimately holds non-executions ids like
        // polchk-/preflight-/deployment-): with no constraint, the append
        // cannot fail on a constraint the state write does not also face, so it
        // adds no DIFFERENTIAL failure. It is NOT failure-free — a
        // statement_timeout, disk/WAL pressure, or a dropped connection on the
        // second statement still fails the append, and because it is atomic
        // with the state write, the ADR-2002 §5 contract then ROLLS THE STATE
        // WRITE BACK too (durability over availability — an agent status write
        // is coupled to its event being durable). That coupling is the
        // deliberate cost of invariant 1; an FK would make it WORSE by adding a
        // differential failure that fails the append alone. reap_meta (created
        // in v2) carries this table's retention anchor too.
        //
        // Numbered v4: dev's ADR-1007 concurrency_claims migration (v3 above)
        // and this event_outbox migration were authored on parallel branches;
        // dev's v3 shipped to origin/dev first, so this renumbered to v4 on the
        // rebase (MigrationRunner requires strictly-increasing versions).
        {4,
         "CREATE TABLE event_outbox ("
         "  event_id     BIGINT  GENERATED ALWAYS AS IDENTITY PRIMARY KEY,"
         "  execution_id TEXT    NOT NULL,"
         "  event_type   TEXT    NOT NULL,"
         "  data         TEXT    NOT NULL,"
         "  is_terminal  BOOLEAN NOT NULL DEFAULT FALSE,"
         "  created_at   BIGINT  NOT NULL"
         ");"
         "CREATE INDEX idx_event_outbox_created ON event_outbox(created_at);"
         "CREATE INDEX idx_event_outbox_exec ON event_outbox(execution_id, event_id);"},
        // HA WS-2a-2 (cross-replica delivery, ADR-2002 §5). Two columns the
        // durable forward-poll consumer needs, added to the WS-2a-1 table:
        //   w_xid — the appending transaction's 64-bit xid8 (default
        //     pg_current_xact_id(), evaluated per-INSERT). The poll cursor is a
        //     single xid8 COMMIT-SETTLE HORIZON: each pass reads rows whose w_xid
        //     is in [last_horizon, xmin) where xmin =
        //     pg_snapshot_xmin(pg_current_snapshot()), then advances last_horizon
        //     to xmin. Because xmin (the oldest RUNNING xid) only rises on one primary history and
        //     never passes an uncommitted xid, no still-in-flight lower-id row can
        //     be straddled and skipped — the id-ordering hazard the WS-2a-1 append
        //     contract records. A bare `event_id > cursor` skips a slow-committing
        //     lower id; an `(w_xid, event_id)` KEYSET cursor also skips a low-xid
        //     txn that was in-flight at boot and commits below the tuple — so the
        //     cursor is the xmin horizon, and this (w_xid, event_id) index only
        //     provides the range scan + publish ORDER within a settled window,
        //     not the cursor position. See poll_event_outbox_once's derivation.
        //   origin_replica — the process-instance id that appended the row, so a
        //     replica's poll loop SKIPS its own rows (it already published them
        //     in-process); other replicas re-publish them onto their local bus.
        // xid8 (64-bit, wraparound-safe) + pg_current_xact_id()/pg_snapshot_xmin
        // are PG13+; the substrate is PG18. Existing rows get the migration txn's
        // xid on the rewrite (all pre-migration, hence already settled).
        {5,
         "ALTER TABLE event_outbox ADD COLUMN w_xid xid8 NOT NULL "
         "  DEFAULT pg_current_xact_id();"
         "ALTER TABLE event_outbox ADD COLUMN origin_replica TEXT NOT NULL DEFAULT '';"
         "CREATE INDEX idx_event_outbox_wxid ON event_outbox(w_xid, event_id);"},
        // #2146 A2-R1 Gate 8 review round: a v6 migration adding a supporting
        // index for get_children_checked's `WHERE parent_id = $1` query was
        // authored here (a plain, non-CONCURRENT CREATE INDEX) and REMOVED
        // before this PR merged -- adversarial review (Codex + Kimi-K3)
        // correctly flagged it as a docs/postgres-store-playbook.md policy-
        // floor violation: `executions` "can already be non-empty on an
        // upgrading install" (this file's own admission at the time), and
        // the playbook's "Non-transactional migrations (the deferred kind)"
        // section is explicit that an index on an already-large table
        // during a live rolling upgrade needs the non-transactional
        // migration kind, which "must be built ... before such a migration
        // ships. Do not weaken the transactional default to sneak one in" --
        // that kind does not exist yet (tracked generally by #4432, for a
        // different store). `get_children_checked` therefore stays an
        // unindexed sequential scan today, bounded by kExecutionChildrenCap
        // and kChildrenStatementTimeout (both above) -- a disclosed
        // performance tradeoff, not a correctness gap. #4624 tracks adding
        // `idx_executions_parent_id ON executions(parent_id)` here, through
        // the non-transactional kind, once #4432 lands. Version 6 is
        // deliberately NOT reserved for it -- this v6 never shipped (no
        // release ever recorded it in schema_meta), and PgMigrationRunner
        // only requires each store's own migrations() vector to be strictly
        // increasing, not contiguous, so the next migration added here
        // simply takes whatever the next free version number is at that
        // time.
        //
        // #4990 (UP-7), server-authored response provenance: `command_execution` becomes the
        // server's record of every dispatch, not only the tracked ones. `plugin` is the plugin
        // the server dispatched the command as (written at the dispatch chokepoint); a response
        // whose command id has no row is labelled unverified at ingest. A constant default makes
        // the ADD COLUMN metadata-only (no rewrite); the table was created in v2 and a fresh
        // database runs v2 and v6 back to back. `execution_id` stays NOT NULL: an untracked
        // dispatch (e.g. `/api/command`) now records the empty string, which readers treat as "no
        // execution".
        {6,
         "ALTER TABLE command_execution ADD COLUMN plugin TEXT NOT NULL DEFAULT '';"},
        // #4990: the read-side error-text reduction and the in-transaction one look up
        // `command_execution` by `execution_id`; without an index each lookup is a scan of up to
        // 24 hours of dispatch records (measured at 38 to 88 ms at 1M rows and 263 to 628 ms at
        // 10M), which the sticky-terminal write path pays inside the agent-status transaction.
        // A plain (transactional) index build: the fourth entry of the store playbook's recorded
        // exception (docs/postgres-store-playbook.md), on the owner's hard-cutover ruling. This
        // release is a fresh-database deployment, where the table is empty when the index is
        // built (the playbook's empty-table rule). On an already-populated table the build holds
        // a SHARE lock and can hit the pool's lock or statement timeout, which rolls the
        // migration back and makes the server refuse to start; that population is outside the
        // deployment contract. The `executions(parent_id)` index (#4624) is a separate item above.
        {7,
         "CREATE INDEX idx_command_execution_execution_id ON command_execution(execution_id);"},
        // v8 (Echo rename, upgrade window): history and in-flight claims follow the renamed
        // definition ids; the server-recorded dispatch label follows the renamed plugin.
        // Idempotent (every UPDATE is guarded by its own predicate). The UPDATEs are sequential
        // scans over all-time `executions`, `concurrency_claims` and `command_execution` (a
        // default-collation btree cannot serve a prefix LIKE), so SET LOCAL lifts the pool's
        // per-lease statement_timeout for this step's transaction only (precedent:
        // approval_manager.cpp v2): past the 30 s cap the statement is cancelled, the version
        // rolls back and the tracker stays disabled on every boot.
        {8,
         "SET LOCAL statement_timeout = 0;"
         "UPDATE executions SET definition_id = replace(definition_id, "
         "'crossplatform.tar.', 'crossplatform.echo.') WHERE definition_id LIKE 'crossplatform.tar.%';"
         "UPDATE concurrency_claims SET definition_id = replace(definition_id, "
         "'crossplatform.tar.', 'crossplatform.echo.') WHERE definition_id LIKE 'crossplatform.tar.%';"
         "UPDATE command_execution SET plugin = 'echo' WHERE plugin = 'tar';"},
        // v9 (#3678): the fleet-wide dispatch sequence. `record_command_dispatch` advances it once
        // per dispatch call (one command_id = at most one agent dedup-ring slot), and the WS-3
        // command outbox compares it against the value stamped on a row at first send to bound a
        // redrive (see command_replay_horizon.hpp). DDL only, no table rewrite, instant.
        {9, "CREATE SEQUENCE IF NOT EXISTS dispatch_seq;"},
        // v10: whether any frame of the agent's answer was NOT kept by the response store (a
        // failed write, or a cap refusal of a non-terminal frame). The tracker counts an agent as
        // responded once its terminal status row is written, but the response rows are separate
        // writes that can fail; this flag is written in the SAME upsert as the status and is
        // sticky, so a result-set fill can tell a counted answer that is missing stored output. Constant default: metadata-only ADD COLUMN, no rewrite.
        {10,
         "ALTER TABLE agent_exec_status ADD COLUMN IF NOT EXISTS response_dropped BOOLEAN NOT NULL "
         "DEFAULT false;"},
        // v11 (#2673): who each run was meant for and what happened to each of them.
        // `targets_state` is '' (targets not tracked: the count-only rules), 'expected' (a
        // dispatch is meant to record them and none has yet) or 'recorded' (a list was saved).
        // `attempt_open` is true from just before a send until that send's list is saved, and
        // `targets_incomplete` is sticky: a saved list was partial, a later send started
        // while an earlier one was still unsaved, a list could not be stored, or a send started
        // after the run had finished. A run can finish `succeeded` only when it is
        // untracked, or recorded with neither flag. `correlation_lost` says a reply of this run cannot be
        // matched to it. `server_outcome` marks a status the server or gateway made up
        // (`not_delivered` or `undetermined`) instead of the device. `execution_target` holds one row per intended agent and is never
        // truncated. Constant defaults: the ADD COLUMNs are metadata-only. The new table is empty,
        // so its index build is instant.
        {11,
         "ALTER TABLE executions "
         "  ADD COLUMN IF NOT EXISTS response_window_s BIGINT NOT NULL DEFAULT 0, "
         "  ADD COLUMN IF NOT EXISTS deadline_at BIGINT NOT NULL DEFAULT 0, "
         "  ADD COLUMN IF NOT EXISTS target_population TEXT NOT NULL DEFAULT '', "
         "  ADD COLUMN IF NOT EXISTS targets_state TEXT NOT NULL DEFAULT '', "
         "  ADD COLUMN IF NOT EXISTS attempt_open BOOLEAN NOT NULL DEFAULT false, "
         "  ADD COLUMN IF NOT EXISTS targets_incomplete BOOLEAN NOT NULL DEFAULT false, "
         "  ADD COLUMN IF NOT EXISTS correlation_lost BOOLEAN NOT NULL DEFAULT false;"
         "ALTER TABLE agent_exec_status "
         "  ADD COLUMN IF NOT EXISTS server_outcome TEXT NOT NULL DEFAULT '';"
         "CREATE TABLE IF NOT EXISTS execution_target ("
         "  execution_id TEXT NOT NULL,"
         "  agent_id TEXT NOT NULL,"
         "  disposition TEXT NOT NULL,"
         "  outcome TEXT NOT NULL DEFAULT '',"
         "  resolved_at BIGINT NOT NULL DEFAULT 0,"
         "  last_signal_at BIGINT NOT NULL DEFAULT 0,"
         "  PRIMARY KEY (execution_id, agent_id));"
         "CREATE INDEX IF NOT EXISTS idx_execution_target_open ON execution_target(execution_id) "
         "  WHERE disposition = 'contacted' AND outcome = '';"},
        // v12 (#9219): the ACTION the server dispatched, beside the plugin v6 added. Rows written
        // before this migration (and a dispatch recorded with no action) read '', which means
        // "unknown action" and never satisfies a binding to a named action. Constant default: a
        // metadata-only ADD COLUMN, no table rewrite.
        {12,
         "ALTER TABLE command_execution ADD COLUMN IF NOT EXISTS action TEXT NOT NULL DEFAULT '';"},
        // v13 (#9163): the OWNER the server recorded for the dispatch, beside the plugin (v6) and
        // the action (v12): the opaque `execution_owner_key` of the operator session that
        // dispatched it. Rows written before this migration, and every dispatch recorded without an
        // owner (system, scheduler, hand-built callers), read '', which owns nothing: a reader
        // that binds a poll to an owner never admits it. Constant default: a metadata-only ADD
        // COLUMN, no table rewrite.
        {13,
         "ALTER TABLE command_execution ADD COLUMN IF NOT EXISTS owner_key TEXT NOT NULL DEFAULT '';"},
    };
    return kMigrations;
}

// HA WS-2a (ADR-2002 §5): append one event to the durable `event_outbox` on
// the CALLER's live transaction connection — NEVER its own lease (nesting a
// pool acquire inside an open with_txn would deadlock, pg_pool.hpp) — so the
// outbox row commits ATOMICALLY with the state mutation that produced it
// (invariant 1: a crash or failure never leaves state-without-event or
// event-without-state). Returns false on the INSERT failing; the caller MUST
// propagate that false out of the enclosing with_txn callback so the whole
// transaction rolls back — that propagation is what makes the pairing atomic
// (see the call sites in upsert_agent_status_once, refresh_counts_in_txn,
// mark_cancelled_checked and reap_stuck_running_executions). `origin_replica` is
// the appending process's instance id, stamped so a replica's cross-replica poll
// loop skips its OWN rows (already published in-process; the exception is
// publish_unconfirmed_commits). `outbox_xid` receives the appending transaction's xid, which
// `with_outbox_txn` (the only caller-side way an appending transaction is meant
// to run) needs when the COMMIT is reported failed. The durable `event_id`
// (BIGINT IDENTITY assigned at INSERT) and `w_xid` are for the poll's cursor and
// the later durable replay; they are NOT threaded to the in-memory bus (HA
// WS-2a-2 Option A — the live bus id stays the per-channel counter, see the bus
// publish body). `created_at` is authored from Postgres now() IN-SQL, so the reap
// cutoff and the row share one DB clock domain (the same DB-clock-authority
// reason record_command_dispatch authors created_at in-SQL).
//
// ID-ORDERING CONTRACT for future consumers (HA WS-2a-2 forward poll): an
// IDENTITY id is assigned at INSERT but the row becomes visible only at COMMIT,
// so a transaction holding a LOWER id can commit AFTER one holding a HIGHER id,
// and rolled-back appends / rolled-back state writes leave PERMANENT id gaps. A
// live forward poll MUST therefore NOT advance its cursor by a bare
// `event_id > cursor ORDER BY event_id`, or it silently skips a
// slower-committing lower id forever. NOTE (governance self-adversarial finding
// C2/K1): a trailing `created_at` TIME-lookback is NOT a sufficient fix on its
// own, and must not be specified as one — `created_at` is authored from now(),
// which in Postgres is TRANSACTION-START time, so it does not linearize COMMIT
// order; a late-starting txn can commit a higher id before an early-starting
// txn commits a lower one, and no finite time window closes that straddle. The
// two sound approaches, left to the WS-2a-2 design: (a) an id-gap-pending
// advance — never step the cursor past a missing id until that id is proven
// committed OR proven rolled back (aborted-txn gaps are permanent); or (b) a
// txid/snapshot-horizon cursor — poll only rows whose inserting xid is below the
// database's all-committed xmin horizon (pg_snapshot_xmin(pg_current_snapshot())),
// which is exactly the "no in-flight lower id can still appear" guarantee.
// WS-2a-2 implements (b) — see poll_event_outbox_once (an xmin-horizon WINDOW,
// endorsed by the 2026-09-02 architect review). A per-execution reader has the
// same hazard: concurrent transitions on one execution_id commit out of id order,
// and a client can reconnect (a failover) while a lower id is still in flight, so
// `execution_id = $1 AND event_id > $since` is NOT a safe resume on its own. The
// safety is a property of reading only the COMMITTED-and-settled prefix, not of
// the per-execution filter.
//
// The table carries NO foreign key to executions(id) and no UNIQUE/CHECK beyond
// the event_id PK, DELIBERATELY: with no constraint, the append cannot fail on a
// constraint the paired state write does not also face — it adds no DIFFERENTIAL
// failure. It is NOT failure-free: a statement_timeout, disk/WAL pressure, or a
// dropped connection on the INSERT still fails it, and because the append is
// atomic with the state write, the §5 contract then rolls the STATE write back
// too — an agent status write is coupled to its event being durable (durability
// over availability, the deliberate cost of invariant 1; failures are logged on
// the update_agent_status double-retry path). An FK here would make this WORSE,
// reintroducing a differential failure that fails the append ALONE and turns a
// benign append into UNRECOVERABLE agent-status loss (agents do not re-send;
// #3729's reconciler recomputes from agent_exec_status, which the same rollback
// would destroy).
//
// AT-LEAST-ONCE, by design (PR #3842 review): the INSERT is non-idempotent (a
// fresh IDENTITY event_id each call). The caller retry loops (update_agent_status
// / refresh_counts each retry once) were safe pre-outbox because the state UPSERT
// is idempotent; now a COMMIT that succeeds server-side but reads as failed
// client-side (a dropped connection at the COMMIT ack) makes the retry durably
// append a SECOND row for one real event. This is the ADR-2002 §5 "events: at-
// least-once, consumers tolerate duplicates" contract, NOT a bug: payloads carry
// no event or command id, so a consumer MUST be safe to apply an event twice and
// never assume one row per transition. A retry after a genuine rollback (attempt 1
// committed nothing) produces no duplicate; only the rare ambiguous-commit case does.
bool append_event_outbox(PGconn* conn, const std::string& execution_id,
                         const std::string& event_type, const std::string& data,
                         bool is_terminal, const std::string& origin_replica,
                         std::string& outbox_xid) {
    pg::PgResult res = pg::exec_params(
        conn,
        "INSERT INTO execution_tracker.event_outbox "
        "(execution_id, event_type, data, is_terminal, created_at, origin_replica) "
        "VALUES ($1, $2, $3, $4, extract(epoch FROM now())::bigint, $5) "
        "RETURNING w_xid::text",
        std::vector<std::string>{execution_id, event_type, data, is_terminal ? "true" : "false",
                                 origin_replica});
    // w_xid is filled by the column DEFAULT pg_current_xact_id() — the appending
    // txn's xid, the settle-horizon the cross-replica poll cursors on. The durable
    // event_id is deliberately NOT returned to the caller for the in-memory bus
    // publish (HA WS-2a-2 Option A: see the bus publish body for why the live bus
    // id stays the per-channel counter).
    if (res.status() == PGRES_TUPLES_OK && PQntuples(res.get()) == 1) {
        outbox_xid = col_str(res.get(), 0, 0);
        return true;
    }
    // Log the durable-append failure DISTINCTLY (PR #3842 review): the caller's
    // own error log now covers TWO independent statements (its state write and
    // this append) with one opaque bool, so an event_outbox-only degrade would
    // otherwise be invisible on-call. This runs inside the caller's txn, which
    // the false return then rolls back (the paired state write with it).
    spdlog::error("ExecutionTracker::append_event_outbox: durable append failed for "
                  "execution_id={} event_type={} — {} (rolls back the paired state write)",
                  execution_id, event_type, PQerrorMessage(conn));
    return false;
}

} // namespace

bool ExecutionTracker::with_outbox_txn(
    const std::function<bool(pg_conn*, std::string& outbox_xid)>& body) {
    std::string outbox_xid;
    bool body_ok = false;
    bool committed = pool_.with_txn_for(kWriteTimeout, [&](PGconn* conn) -> bool {
        outbox_xid.clear();
        body_ok = body(conn, outbox_xid);
        return body_ok;
    });
    if (committed && commit_failures_to_report_.load() > 0) {
        --commit_failures_to_report_;
        committed = false;
    }
    // The body succeeded and the transaction did not: the COMMIT may have reached the server.
    // Skip-own would then hide these rows from this replica for good, so remember the xid; the
    // poll publishes what publish_unconfirmed_commits selects under it. A rolled-back
    // transaction leaves no rows.
    if (!committed && body_ok && !outbox_xid.empty()) {
        spdlog::warn("ExecutionTracker: outbox transaction {} was reported failed after its writes "
                     "succeeded; if it committed, the poll will try to publish its completion "
                     "event, and a device's own final result while the run is unfinished",
                     outbox_xid);
        bool forgot_oldest = false;
        {
            std::lock_guard lock(unconfirmed_mu_);
            if (unconfirmed_xids_.size() >= kMaxUnconfirmedXids) {
                unconfirmed_xids_.erase(unconfirmed_xids_.begin());
                forgot_oldest = true;
            }
            unconfirmed_xids_.push_back(std::move(outbox_xid));
        }
        if (forgot_oldest) // logged outside the lock
            spdlog::error("ExecutionTracker: too many unconfirmed outbox commits; forgetting the "
                          "oldest (its live events may be lost on this replica)");
    }
    return committed;
}

ExecutionTracker::ExecutionTracker(pg::PgPool& pool) : pool_(pool) {
    // HA WS-2a-2: this process's outbox instance identity, stamped as
    // origin_replica on every durable append for cross-replica skip-own. 16
    // random bytes → 32 hex chars. A secure-RNG failure leaves it empty (logged)
    // — self-exclusion then no-ops, which is safe-but-chatty (this replica would
    // re-publish its own already-published events), never a correctness break.
    if (auto rid = yuzu::server::random_hex(16); rid) {
        replica_id_ = *rid;
    } else {
        spdlog::error("ExecutionTracker: secure RNG failed for replica id — "
                      "cross-replica skip-own self-exclusion disabled (safe, chattier)");
    }
    // Construction-only unbounded acquire (ADR-0012 §2) — every runtime
    // acquire elsewhere in this file is bounded.
    auto lease = pool_.acquire();
    if (!lease) {
        spdlog::error(
            "ExecutionTracker: no database connection at construction ({}) — execution "
            "tracker disabled",
            pool_.last_error());
        return;
    }
    if (!pg::PgMigrationRunner::run(lease.get(), kStoreName, migrations())) {
        spdlog::error("ExecutionTracker: schema migration failed — execution tracker disabled");
        return;
    }
    open_ = true;

    // HA WS-2a-2 (self-adversarial C1): initialize the cross-replica poll horizon
    // to the all-committed xmin at CONSTRUCTION — which runs before the server
    // admits any SSE subscriber — NOT lazily on the first maintenance poll (~2s
    // later). A lazy first-poll init would advance the horizon past any foreign
    // event that committed during the boot→first-poll window, so a subscriber
    // connected at boot would never receive those live events (a LIVE gap the
    // slice-2 reconnect replay cannot heal). Initializing here makes the first
    // poll deliver the whole [construction-xmin, first-poll-xmin) window. On an
    // xmin read failure we leave poll_horizon_ empty + poll_initialized_ false;
    // the poll's lazy-init fallback then establishes it (ceding that one window),
    // which is strictly better than refusing to poll.
    if (pg::PgResult x = pg::exec_params(
            lease.get(), "SELECT pg_snapshot_xmin(pg_current_snapshot())::text",
            std::vector<std::string>{});
        x.status() == PGRES_TUPLES_OK && PQntuples(x.get()) == 1) {
        poll_horizon_ = col_str(x.get(), 0, 0);
        poll_initialized_ = true;
    } else {
        spdlog::warn("ExecutionTracker: could not read boot poll horizon ({}) — the first "
                     "cross-replica poll will lazily initialize it, ceding the boot window",
                     pool_.last_error());
    }
    // ADR-0009's 2026-08-25 fresh-start-by-default amendment: no
    // migrate_from_sqlite here, unconditionally, no flag. The caller
    // (server.cpp) separately runs legacy_sqlite_probe::warn_if_legacy_rows()
    // over the legacy instructions.db so a locally-wrong "no production
    // fleet" premise still gets a loud signal.
    spdlog::info("ExecutionTracker initialized (schema {}) — fresh start, no legacy backfill",
                 kStoreName);
}

// ---------------------------------------------------------------------------
// Query
// ---------------------------------------------------------------------------

namespace {
/// Lease-free single-row read, taking an already-held connection directly.
/// Used both by the public `get_execution`/`get_summary` (which acquire
/// their own lease) and internally by `refresh_counts`'s transaction
/// (reusing the connection it already holds) — per pg_pool.hpp's own
/// documented gotcha, calling a lease-acquiring public method from inside
/// an already-held `with_txn_for` callback would acquire a SECOND
/// connection from the same pool, deadlocking a small pool.
std::optional<Execution> exec_by_id_at(PGconn* conn, const std::string& id) {
    auto sql = std::string("SELECT ") + kSelectBase + kSelectErrorDetailExpr +
               " FROM execution_tracker.executions WHERE id = $1";
    pg::PgResult res = pg::exec_params(conn, sql.c_str(), std::vector<std::string>{id});
    if (res.status() != PGRES_TUPLES_OK || PQntuples(res.get()) == 0)
        return std::nullopt;
    return row_to_exec(res.get(), 0);
}

/// A status that is final and not a success, including the ones the server decides itself.
bool is_unsuccessful(std::string_view status) {
    return status == "failure" || status == "timeout" || status == "rejected" ||
           status == "timed_out" || status == "unknown";
}

/// The terminal statuses an agent itself reports.
bool is_agent_final(std::string_view status) {
    return status == "success" || status == "failure" || status == "timeout" ||
           status == "rejected";
}

/// #2673: record one agent signal against its target row, on the CALLER's transaction. Only an
/// OPEN row changes, so the first final outcome stands; the exception is a made-up gateway
/// outcome (`not_delivered`, `undetermined`), which is not an answer from the device and gives
/// way to one. `status` and `server_outcome` are the PERSISTED values.
bool mark_target_signal(PGconn* conn, const std::string& execution_id,
                        const std::string& agent_id, const std::string& status,
                        const std::string& server_outcome) {
    const std::string outcome = !is_agent_final(status)   ? std::string{}
                                : !server_outcome.empty() ? server_outcome
                                                          : status;
    pg::PgResult res = pg::exec_params(
        conn,
        "UPDATE execution_tracker.execution_target SET disposition = 'contacted', "
        "  last_signal_at = extract(epoch FROM now())::bigint, outcome = $3, "
        "  resolved_at = CASE WHEN $3 = '' THEN 0 ELSE extract(epoch FROM now())::bigint END "
        "WHERE execution_id = $1 AND agent_id = $2 AND (outcome = '' OR "
        "  (outcome IN ('not_delivered','undetermined') "
        "   AND $3 IN ('success','failure','timeout','rejected')))",
        std::vector<std::string>{execution_id, agent_id, outcome});
    if (res.status() == PGRES_COMMAND_OK)
        return true;
    spdlog::warn("ExecutionTracker: execution_target update failed: {}",
                 PQresultErrorMessage(res.get()));
    return false;
}

/// Agents settled per statement.
constexpr std::size_t kReconcileChunk = 500;

/// #2673: settle open target rows from agent status rows that committed before the target row
/// existed (a reply can beat `record_dispatch_targets`). A no-op for an unrecorded run. With
/// `only_agents` set, only those agents' rows are looked at (the per-reply path: a whole-run
/// pass on every reply costs time proportional to the number of open targets).
bool reconcile_targets(PGconn* conn, const std::string& execution_id,
                       const std::vector<std::string>* only_agents = nullptr) {
    std::string sql =
        "UPDATE execution_tracker.execution_target t SET disposition = 'contacted', "
        "  outcome = COALESCE(NULLIF(s.server_outcome, ''), s.status), "
        "  resolved_at = s.completed_at "
        "FROM execution_tracker.agent_exec_status s "
        "WHERE t.execution_id = $1 AND (t.outcome = '' OR "
        "    (t.outcome IN ('not_delivered','undetermined') AND s.server_outcome = '')) "
        "  AND s.execution_id = t.execution_id "
        "  AND s.agent_id = t.agent_id "
        "  AND s.status IN ('success','failure','timeout','rejected')";
    // The agent filter is on the target side only: repeating it on the status side makes the
    // statement take seconds on a run the planner has no statistics for yet.
    if (only_agents)
        sql += " AND t.agent_id = ANY($2::text[])";
    const auto apply = [&](const std::vector<std::string>& binds) {
        pg::PgResult res = pg::exec_params(conn, sql.c_str(), binds);
        if (res.status() == PGRES_COMMAND_OK)
            return true;
        spdlog::warn("ExecutionTracker: execution_target reconcile failed: {}",
                     PQresultErrorMessage(res.get()));
        return false;
    };
    if (!only_agents)
        return apply({execution_id});
    for (std::size_t at = 0; at < only_agents->size(); at += kReconcileChunk) {
        const std::size_t end = (std::min)(only_agents->size(), at + kReconcileChunk);
        const std::vector<std::string_view> chunk(only_agents->begin() + at,
                                                  only_agents->begin() + end);
        if (!apply({execution_id, pg::to_text_array(chunk)}))
            return false;
    }
    return true;
}

// Appends the #3789 `ExecutionListScope` admission predicate to `sql`
// (advancing `idx`/`binds`), or does nothing when `scope` is unrestricted
// (nullopt). MUST be called before `ORDER BY`/`LIMIT` — ADR-0017 INV-3
// (CRITICAL), same rule as response_store.cpp's `append_scope_clause`. One
// array bind for the visible-agent disjunct regardless of set size (mirrors
// that helper's `pg::to_text_array` convention — no per-agent placeholder
// cap to silently truncate past).
void append_execution_scope_clause(std::string& sql, std::vector<std::string>& binds, int& idx,
                                   const ExecutionScope& scope) {
    if (!scope.has_value())
        return;
    const bool has_owner = !scope->owner.empty();
    const bool has_agents = !scope->visible_agents.empty();
    if (!has_owner && !has_agents) {
        sql += " AND 1=0"; // visible to nobody -> exclude every row
        return;
    }
    std::vector<std::string> clauses;
    if (has_owner) {
        clauses.push_back("dispatched_by = $" + std::to_string(idx++));
        binds.push_back(scope->owner);
    }
    if (has_agents) {
        std::vector<std::string_view> sv(scope->visible_agents.begin(),
                                         scope->visible_agents.end());
        clauses.push_back(
            "EXISTS (SELECT 1 FROM execution_tracker.agent_exec_status s "
            "WHERE s.execution_id = executions.id AND s.agent_id = ANY($" +
            std::to_string(idx++) + "::text[]))");
        binds.push_back(pg::to_text_array(sv));
    }
    sql += " AND (" + clauses.front();
    for (std::size_t i = 1; i < clauses.size(); ++i)
        sql += " OR " + clauses[i];
    sql += ")";
}
} // namespace

void ExecutionTracker::seed_read_degrade_metrics(yuzu::MetricsRegistry& metrics) {
    // HELP text is 7-bit ASCII (scripts/ci/check-metrics-help-ascii.sh).
    metrics.describe(
        kReadDegradeMetric,
        "ExecutionTracker reads (the seven _checked readers and overlay_server_outcomes) that "
        "returned a degraded answer instead of data, by method (query_executions|get_execution|"
        "get_agent_statuses|get_agent_statuses_for_executions|get_children|get_coverage|"
        "overlay_server_outcomes|get_targets) and reason: store_not_open (the "
        "tracker never opened; a running server refuses to boot in that state, so this stays 0), "
        "pool_acquire_timeout (no connection lease was obtained: pool saturated, database "
        "unreachable or in connect backoff, or shutdown), query_error (a lease was held and "
        "the statement failed or timed out). The unchecked wrappers that delegate to a _checked "
        "reader are counted too (not get_execution), and so are the server's own periodic "
        "reads, so a non-zero value does not by itself mean users are affected. A read that "
        "found nothing is not a degrade. Diagnostic only.",
        "counter");
    for (const auto* method : kReadDegradeMethods)
        for (const auto* reason : kReadDegradeReasons)
            metrics.counter(kReadDegradeMetric, {{"method", method}, {"reason", reason}});
}

std::vector<Execution> ExecutionTracker::query_executions(const ExecutionQuery& q) const {
    return query_executions_checked(q, std::nullopt).value_or(std::vector<Execution>{});
}

std::optional<std::vector<Execution>>
ExecutionTracker::query_executions_checked(const ExecutionQuery& q,
                                           const ExecutionScope& scope) const {
    if (!open_) {
        spdlog::warn("ExecutionTracker::query_executions_checked degraded: tracker not open");
        note_read_degrade(metrics_, kMethodQueryExecutions, kReasonStoreNotOpen);
        return std::nullopt;
    }
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        spdlog::warn("ExecutionTracker::query_executions_checked degraded: pool exhausted");
        note_read_degrade(metrics_, kMethodQueryExecutions, kReasonPoolTimeout);
        return std::nullopt;
    }

    std::string sql = std::string("SELECT ") + kSelectBase +
                      (q.include_error_detail ? kSelectErrorDetailExpr : kSelectErrorDetailEmpty) +
                      " FROM execution_tracker.executions WHERE 1=1";
    std::vector<std::string> params;
    int idx = 1;

    if (!q.definition_id.empty()) {
        sql += " AND definition_id = $" + std::to_string(idx++);
        params.push_back(q.definition_id);
    }
    if (!q.status.empty()) {
        sql += " AND status = $" + std::to_string(idx++);
        params.push_back(q.status);
    }
    if (!q.dispatched_by.empty()) {
        sql += " AND dispatched_by = $" + std::to_string(idx++);
        params.push_back(q.dispatched_by);
    }
    // #3789: MUST precede ORDER BY/LIMIT below — ADR-0017 INV-3.
    append_execution_scope_clause(sql, params, idx, scope);
    sql += " ORDER BY dispatched_at DESC LIMIT $" + std::to_string(idx++);
    // #4030 review finding (should-fix): a schema-legal non-positive
    // q.limit (no caller validates it before this point -- MCP
    // list_executions's input schema declares no minimum) previously
    // reached Postgres verbatim; Postgres rejects a negative LIMIT outright,
    // which query_executions() (the unchecked wrapper) silently collapsed to
    // a false-empty success. Clamp here, matching
    // WorkflowEngine::list_workflows's identical "Clamp to at least 1"
    // comment/fix (workflow_engine.cpp) — this protects every caller of
    // query_executions[_checked], not just the one MCP handler that
    // triggered the finding.
    params.push_back(std::to_string(std::max(q.limit, 1)));

    pg::PgResult res = pg::exec_params(lease.get(), sql.c_str(), params);
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::warn("ExecutionTracker::query_executions_checked degraded: query failed");
        note_read_degrade(metrics_, kMethodQueryExecutions, kReasonQueryError);
        return std::nullopt;
    }

    std::vector<Execution> results;
    const int rows = PQntuples(res.get());
    results.reserve(static_cast<std::size_t>(rows));
    for (int i = 0; i < rows; ++i)
        results.push_back(row_to_exec(res.get(), i));
    scrub_executions(lease.get(), forensics_plugins_, results); // #4990
    return results;
}

std::string ExecutionTracker::definition_id_for_execution(const std::string& execution_id) const {
    if (!open_ || execution_id.empty())
        return {};
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease)
        return {};
    pg::PgResult res =
        pg::exec_params(lease.get(), "SELECT definition_id FROM execution_tracker.executions WHERE id=$1",
                        std::vector<std::string>{execution_id});
    if (res.status() != PGRES_TUPLES_OK || PQntuples(res.get()) != 1)
        return {};
    return col_str(res.get(), 0, 0);
}

// Single-row reads (`get_execution` / `get_summary`) always opt into the
// error-detail subquery — they're rare, called from the detail handler /
// MCP / tests, never from health-tick paths.
std::optional<Execution> ExecutionTracker::get_execution(const std::string& id) const {
    if (!open_)
        return std::nullopt;
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::nullopt;
    // #4990: the same error-text scrub as the _checked readers; this accessor carries
    // `last_error_detail` too, so it must not be the one tracker read that returns it as stored.
    auto exec = exec_by_id_at(lease.get(), id);
    if (!exec)
        return std::nullopt;
    std::vector<Execution> one;
    one.push_back(std::move(*exec));
    scrub_executions(lease.get(), forensics_plugins_, one);
    return std::optional<Execution>{std::move(one.front())};
}

std::expected<std::optional<Execution>, std::string>
ExecutionTracker::get_execution_checked(const std::string& id) const {
    if (!open_) {
        spdlog::warn("ExecutionTracker::get_execution_checked degraded: tracker not open");
        note_read_degrade(metrics_, kMethodGetExecution, kReasonStoreNotOpen);
        return std::unexpected("execution tracker not open");
    }
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        spdlog::warn("ExecutionTracker::get_execution_checked degraded: pool exhausted");
        note_read_degrade(metrics_, kMethodGetExecution, kReasonPoolTimeout);
        return std::unexpected("execution tracker temporarily unavailable (pool exhausted)");
    }
    // Deliberately NOT delegating to exec_by_id_at above: that helper
    // collapses "row absent" and "query failed" into one nullopt return
    // (single early-return on `PGRES_TUPLES_OK-or-zero-rows`), which is
    // exactly the ambiguity this checked twin exists to remove (#3789,
    // following Sol/gpt-5.6-sol's adversarial review flagging the same gap
    // still present in rest_api_v1.cpp's `get_execution` call site).
    auto sql = std::string("SELECT ") + kSelectBase + kSelectErrorDetailExpr +
               " FROM execution_tracker.executions WHERE id = $1";
    pg::PgResult res = pg::exec_params(lease.get(), sql.c_str(), std::vector<std::string>{id});
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::warn("ExecutionTracker::get_execution_checked degraded: query failed");
        note_read_degrade(metrics_, kMethodGetExecution, kReasonQueryError);
        return std::unexpected("execution query failed");
    }
    if (PQntuples(res.get()) == 0)
        return std::optional<Execution>{std::nullopt};
    std::vector<Execution> one;
    one.push_back(row_to_exec(res.get(), 0));
    scrub_executions(lease.get(), forensics_plugins_, one); // #4990
    return std::optional<Execution>{std::move(one.front())};
}

ExecutionSummary ExecutionTracker::get_summary(const std::string& id) const {
    ExecutionSummary s;
    s.id = id;
    if (!open_)
        return s;
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease)
        return s;

    if (auto exec = exec_by_id_at(lease.get(), id)) {
        s.status = exec->status;
        s.agents_targeted = exec->agents_targeted;
        s.agents_responded = exec->agents_responded;
        s.agents_success = exec->agents_success;
        s.agents_failure = exec->agents_failure;
        // #2673: success + failure is every device with a final result, timeouts included.
        s.progress_pct = s.agents_targeted > 0
                             ? ((s.agents_success + s.agents_failure) * 100 / s.agents_targeted)
                             : 0;
    }
    return s;
}

std::optional<int64_t> ExecutionTracker::count_response_dropped(const std::string& execution_id) const {
    if (!open_)
        return std::nullopt;
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::nullopt;
    // No index on the flag: the result-set fill pass is the only caller and asks only once the
    // execution is terminal or timed out, and the scan is bounded by the execution's own rows.
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "SELECT COUNT(*) FROM execution_tracker.agent_exec_status "
        "WHERE execution_id = $1 AND response_dropped",
        std::vector<std::string>{execution_id});
    if (res.status() != PGRES_TUPLES_OK || PQntuples(res.get()) != 1)
        return std::nullopt;
    return to_i64(col(res.get(), 0, 0));
}

std::optional<std::vector<AgentExecStatus>>
ExecutionTracker::get_agent_statuses_checked(
    const std::string& execution_id,
    const std::optional<std::vector<std::string>>& visible_agents) const {
    if (!open_) {
        spdlog::warn("ExecutionTracker::get_agent_statuses_checked degraded: tracker not open");
        note_read_degrade(metrics_, kMethodGetAgentStatuses, kReasonStoreNotOpen);
        return std::nullopt;
    }
    // Build the SQL and the (possibly O(visible set)) array parameter BEFORE taking the
    // pool lease, so no per-element work runs while a connection is held.
    std::string sql =
        "SELECT agent_id, status, dispatched_at, first_response_at, completed_at, exit_code, "
        "error_detail, COALESCE(plugin_result_status, 0) FROM execution_tracker.agent_exec_status "
        "WHERE execution_id = $1";
    std::vector<std::string> params{execution_id};
    if (visible_agents) {
        std::vector<std::string_view> sv(visible_agents->begin(), visible_agents->end());
        sql += " AND agent_id = ANY($2::text[])";
        params.push_back(pg::to_text_array(sv));
    }
    sql += " ORDER BY agent_id";

    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        spdlog::warn("ExecutionTracker::get_agent_statuses_checked degraded: pool exhausted");
        note_read_degrade(metrics_, kMethodGetAgentStatuses, kReasonPoolTimeout);
        return std::nullopt;
    }
    pg::PgResult res = pg::exec_params(lease.get(), sql.c_str(), params);
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::warn("ExecutionTracker::get_agent_statuses_checked degraded: query failed");
        note_read_degrade(metrics_, kMethodGetAgentStatuses, kReasonQueryError);
        return std::nullopt;
    }

    std::vector<AgentExecStatus> results;
    const int rows = PQntuples(res.get());
    results.reserve(static_cast<std::size_t>(rows));
    for (int i = 0; i < rows; ++i) {
        AgentExecStatus a;
        a.agent_id = col_str(res.get(), i, 0);
        a.status = col_str(res.get(), i, 1);
        a.dispatched_at = to_i64(col(res.get(), i, 2));
        a.first_response_at = to_i64(col(res.get(), i, 3));
        a.completed_at = to_i64(col(res.get(), i, 4));
        a.exit_code = to_i(col(res.get(), i, 5));
        a.error_detail = col_str(res.get(), i, 6);
        a.plugin_result_status = to_i(col(res.get(), i, 7));
        results.push_back(std::move(a));
    }
    { // #4990
        std::vector<std::pair<std::string, std::string*>> slots;
        for (auto& a : results)
            slots.emplace_back(execution_id, &a.error_detail);
        scrub_error_texts(lease.get(), forensics_plugins_, std::move(slots));
    }
    return results;
}

std::vector<AgentExecStatus>
ExecutionTracker::get_agent_statuses(const std::string& execution_id) const {
    return get_agent_statuses_checked(execution_id).value_or(std::vector<AgentExecStatus>{});
}

std::unordered_map<std::string, std::vector<AgentExecStatus>>
ExecutionTracker::get_agent_statuses_for_executions(
    const std::vector<std::string>& execution_ids) const {
    return get_agent_statuses_for_executions_checked(execution_ids)
        .value_or(std::unordered_map<std::string, std::vector<AgentExecStatus>>{});
}

std::optional<std::unordered_map<std::string, std::vector<AgentExecStatus>>>
ExecutionTracker::get_agent_statuses_for_executions_checked(
    const std::vector<std::string>& execution_ids,
    const std::optional<std::vector<std::string>>& visible_agents) const {
    std::unordered_map<std::string, std::vector<AgentExecStatus>> by_execution;
    // Engaged-empty: zero requested executions means zero rows, without
    // touching the pool — success-empty, not degrade (matches
    // ResponseStore::facet_values' convention for this same shape).
    if (execution_ids.empty())
        return by_execution;
    if (!open_) {
        spdlog::warn(
            "ExecutionTracker::get_agent_statuses_for_executions_checked degraded: tracker not open");
        note_read_degrade(metrics_, kMethodGetAgentStatusesForExecutions, kReasonStoreNotOpen);
        return std::nullopt;
    }
    // SQL + array parameters are built BEFORE the pool lease (no O(set) work under a lease).
    std::vector<std::string_view> sv(execution_ids.begin(), execution_ids.end());
    std::string sql =
        "SELECT execution_id, agent_id, status, dispatched_at, first_response_at, completed_at, "
        "exit_code, error_detail, COALESCE(plugin_result_status, 0) "
        "FROM execution_tracker.agent_exec_status "
        "WHERE execution_id = ANY($1::text[])";
    std::vector<std::string> params{pg::to_text_array(sv)};
    if (visible_agents) {
        std::vector<std::string_view> av(visible_agents->begin(), visible_agents->end());
        sql += " AND agent_id = ANY($2::text[])";
        params.push_back(pg::to_text_array(av));
    }
    sql += " ORDER BY execution_id, agent_id";

    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        spdlog::warn(
            "ExecutionTracker::get_agent_statuses_for_executions_checked degraded: pool exhausted");
        note_read_degrade(metrics_, kMethodGetAgentStatusesForExecutions, kReasonPoolTimeout);
        return std::nullopt;
    }
    pg::PgResult res = pg::exec_params(lease.get(), sql.c_str(), params);
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::warn(
            "ExecutionTracker::get_agent_statuses_for_executions_checked degraded: query failed");
        note_read_degrade(metrics_, kMethodGetAgentStatusesForExecutions, kReasonQueryError);
        return std::nullopt;
    }

    const int rows = PQntuples(res.get());
    for (int i = 0; i < rows; ++i) {
        AgentExecStatus a;
        a.agent_id = col_str(res.get(), i, 1);
        a.status = col_str(res.get(), i, 2);
        a.dispatched_at = to_i64(col(res.get(), i, 3));
        a.first_response_at = to_i64(col(res.get(), i, 4));
        a.completed_at = to_i64(col(res.get(), i, 5));
        a.exit_code = to_i(col(res.get(), i, 6));
        a.error_detail = col_str(res.get(), i, 7);
        a.plugin_result_status = to_i(col(res.get(), i, 8));
        by_execution[col_str(res.get(), i, 0)].push_back(std::move(a));
    }
    { // #4990
        std::vector<std::pair<std::string, std::string*>> slots;
        for (auto& [exec_id, list] : by_execution)
            for (auto& a : list)
                slots.emplace_back(exec_id, &a.error_detail);
        scrub_error_texts(lease.get(), forensics_plugins_, std::move(slots));
    }
    return by_execution;
}

std::vector<Execution> ExecutionTracker::get_children(const std::string& parent_id) const {
    // No confinement scope to thread from this best-effort convenience
    // wrapper (test-only production usage today) -- explicit nullopt, never
    // a defaulted parameter (#2146 A2-R1 Gate 8 fix; see get_children_checked's
    // doc comment).
    auto checked = get_children_checked(parent_id, std::nullopt);
    return checked ? std::move(checked->children) : std::vector<Execution>{};
}

std::optional<ExecutionChildrenResult>
ExecutionTracker::get_children_checked(const std::string& parent_id,
                                       const ExecutionScope& scope) const {
    if (!open_) {
        spdlog::warn("ExecutionTracker::get_children_checked degraded: tracker not open");
        note_read_degrade(metrics_, kMethodGetChildren, kReasonStoreNotOpen);
        return std::nullopt;
    }

    // get_children is used by workflow drill-down — opt out of the
    // error-detail subquery to keep the workflow-step expansion cheap.
    // #2146 A2-R1 (governance re-review, blocking): query one row PAST the
    // cap so a parent with EXACTLY kExecutionChildrenCap children is never
    // misreported as truncated -- same +1-row sentinel idiom as
    // ScheduleEngine::query_schedules_checked (schedule_engine.cpp), trimmed
    // back off below and never returned to the caller.
    auto sql = std::string("SELECT ") + kSelectBase + kSelectErrorDetailEmpty +
               " FROM execution_tracker.executions WHERE parent_id = $1";
    std::vector<std::string> params{parent_id};
    int idx = 2;
    // #2146 A2-R1 Gate 8 fix: MUST precede ORDER BY/LIMIT below -- ADR-0017
    // INV-3, same rule query_executions_checked above already follows. A
    // no-op when `scope` is nullopt (unrestricted), so the unscoped shape
    // (and its existing raw-count boundary tests) is unchanged.
    append_execution_scope_clause(sql, params, idx, scope);
    sql += " ORDER BY dispatched_at DESC LIMIT $" + std::to_string(idx++);
    params.push_back(std::to_string(kExecutionChildrenCap + 1));

    // #2146 A2-R1 Gate 8 fix: SET LOCAL statement_timeout scopes a tighter
    // bound to this one statement (kChildrenStatementTimeout, ~kReadTimeout's
    // own acquire budget) instead of the pool's 30s default -- see this
    // constant's doc comment above. Runs inside its own transaction because
    // SET LOCAL is transaction-scoped; a plain autocommit statement has
    // nothing to scope it to. Mirrors software_licensing_store.cpp's
    // count_stale_agents / app_perf_rollup.cpp's roll_day idiom.
    std::optional<ExecutionChildrenResult> out;
    // #3834: acquire the lease first (bounded, ADR-0012 s2a) and hand it to with_txn_on, instead
    // of with_txn_for, so a pool-acquire timeout can be told apart from a failed statement for
    // the read-degrade counter. with_txn_for is exactly try_acquire_for + with_txn_on, so the
    // acquire budget and transaction shape are unchanged. with_txn_on's three rules
    // (pg_pool.hpp): bounded acquire (above), NOTHING between the acquire and the call, and the
    // lease is never reused after it is passed.
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        spdlog::warn("ExecutionTracker::get_children_checked degraded: pool exhausted");
        note_read_degrade(metrics_, kMethodGetChildren, kReasonPoolTimeout);
        return std::nullopt;
    }
    const bool committed = pool_.with_txn_on(std::move(lease), [&](PGconn* c) -> bool {
        pg::PgResult t = pg::exec_params(
            c, (std::string("SET LOCAL statement_timeout = '") + kChildrenStatementTimeout + "'")
                  .c_str(),
            std::vector<std::string>{});
        if (t.status() != PGRES_COMMAND_OK)
            return false;
        pg::PgResult res = pg::exec_params(c, sql.c_str(), params);
        if (res.status() != PGRES_TUPLES_OK)
            return false;
        ExecutionChildrenResult result;
        const int rows = PQntuples(res.get());
        result.truncated = rows > kExecutionChildrenCap;
        const int take = result.truncated ? kExecutionChildrenCap : rows;
        result.children.reserve(static_cast<std::size_t>(take));
        for (int i = 0; i < take; ++i)
            result.children.push_back(row_to_exec(res.get(), i));
        // #4990: a no-op today (this read selects an empty error text, and an empty slot is not
        // looked up). Kept so a future switch to the error-detail subquery is reduced, not leaked.
        scrub_executions(c, forensics_plugins_, result.children); // #4990
        out = std::move(result);
        return true;
    });
    if (!committed) {
        spdlog::warn("ExecutionTracker::get_children_checked degraded: statement-timeout/"
                     "query failure");
        note_read_degrade(metrics_, kMethodGetChildren, kReasonQueryError);
        return std::nullopt;
    }
    return out;
}

std::expected<ExecutionTargetPage, ExecutionTargetReadFault>
ExecutionTracker::get_targets_checked(const std::string& execution_id,
                                      const ExecutionTargetQuery& q,
                                      const ExecutionScope& scope) const {
    if (!open_) {
        note_read_degrade(metrics_, kMethodGetTargets, kReasonStoreNotOpen);
        return std::unexpected(ExecutionTargetReadFault::kUnavailable);
    }
    const int limit = std::clamp(q.limit, 1, kExecutionTargetPageMax);
    // Every value is bound; only the column names and placeholder numbers are spelled here. The
    // visible-agent test sits BEFORE the LIMIT (the same rule ADR-0017 INV-3 sets for the list
    // reads), so a confined page is full of visible rows. The primary key
    // (execution_id, agent_id) serves the equality, the keyset bound and the order.
    std::string sql = "SELECT agent_id, disposition, outcome, resolved_at, last_signal_at FROM "
                      "execution_tracker.execution_target WHERE execution_id = $1";
    std::vector<std::string> params{execution_id};
    int idx = 2;
    if (q.after_agent_id) {
        sql += " AND agent_id > $" + std::to_string(idx++);
        params.push_back(*q.after_agent_id);
    }
    const auto add_any = [&](const char* column, const std::vector<std::string>& values) {
        const std::vector<std::string_view> views(values.begin(), values.end());
        sql += std::string(" AND ") + column + " = ANY($" + std::to_string(idx++) + "::text[])";
        params.push_back(pg::to_text_array(views));
    };
    if (scope)
        add_any("agent_id", scope->visible_agents);
    if (!q.dispositions.empty())
        add_any("disposition", q.dispositions);
    if (!q.outcomes.empty())
        add_any("outcome", q.outcomes);
    // One row past the limit tells "more rows" from "exactly a full page"; it is trimmed below.
    sql += " ORDER BY agent_id LIMIT $" + std::to_string(idx++);
    params.push_back(std::to_string(limit + 1));

    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        spdlog::warn("ExecutionTracker::get_targets_checked degraded: pool exhausted");
        note_read_degrade(metrics_, kMethodGetTargets, kReasonPoolTimeout);
        return std::unexpected(ExecutionTargetReadFault::kUnavailable);
    }
    std::optional<ExecutionTargetPage> out;
    ExecutionTargetReadFault fault = ExecutionTargetReadFault::kUnavailable;
    // The fault a failed statement's own SQLSTATE names, read while its result is alive.
    const auto fault_of = [](const pg::PgResult& r) {
        const char* state = PQresultErrorField(r.get(), PG_DIAG_SQLSTATE);
        return execution_target_read_fault(state != nullptr ? state : "");
    };
    const bool committed = pool_.with_txn_on(std::move(lease), [&](PGconn* c) -> bool {
        fault = ExecutionTargetReadFault::kUnavailable; // the callback may run more than once
        // Must be the first statement of the transaction: the page and the run's list fields
        // below then read ONE snapshot, so a record that commits between them cannot show as
        // "recorded, complete, no rows".
        pg::PgResult iso{PQexec(c, "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")};
        if (iso.status() != PGRES_COMMAND_OK)
            return false;
        pg::PgResult t = pg::exec_params(
            c, (std::string("SET LOCAL statement_timeout = '") + kChildrenStatementTimeout + "'")
                  .c_str(),
            std::vector<std::string>{});
        if (t.status() != PGRES_COMMAND_OK)
            return false;
        pg::PgResult res = pg::exec_params(c, sql.c_str(), params);
        if (res.status() != PGRES_TUPLES_OK) {
            fault = fault_of(res);
            return false;
        }
        ExecutionTargetPage page;
        const int rows = PQntuples(res.get());
        page.has_more = rows > limit;
        const int take = page.has_more ? limit : rows;
        page.rows.reserve(static_cast<std::size_t>(take));
        for (int i = 0; i < take; ++i)
            page.rows.push_back({col_str(res.get(), i, 0), col_str(res.get(), i, 1),
                                 col_str(res.get(), i, 2), to_i64(col(res.get(), i, 3)),
                                 to_i64(col(res.get(), i, 4))});
        // The run's list fields and whether the caller can see any target of it, ignoring the
        // filters and the keyset bound. Same transaction as the page: one lease, one snapshot
        // boundary, one statement timeout. An open attempt (a send whose list is not saved yet,
        // or one that threw before saving) reads as incomplete, as the coverage block reads it
        // as unrecorded.
        std::string meta_sql =
            "SELECT e.target_population, e.targets_state, "
            "e.targets_incomplete OR e.attempt_open, EXISTS ("
            "SELECT 1 FROM execution_tracker.execution_target t WHERE t.execution_id = e.id";
        std::vector<std::string> meta_params{execution_id};
        if (scope) {
            const std::vector<std::string_view> visible(scope->visible_agents.begin(),
                                                        scope->visible_agents.end());
            meta_sql += " AND t.agent_id = ANY($2::text[])";
            meta_params.push_back(pg::to_text_array(visible));
        }
        meta_sql += ") FROM execution_tracker.executions e WHERE e.id = $1";
        pg::PgResult meta = pg::exec_params(c, meta_sql.c_str(), meta_params);
        if (meta.status() != PGRES_TUPLES_OK) {
            fault = fault_of(meta);
            return false;
        }
        page.visible_any = !scope;
        if (PQntuples(meta.get()) == 1) {
            page.population = col_str(meta.get(), 0, 0);
            page.targets_state = col_str(meta.get(), 0, 1);
            page.targets_incomplete = col_str(meta.get(), 0, 2) == "t";
            page.visible_any = !scope || col_str(meta.get(), 0, 3) == "t";
        }
        out = std::move(page);
        return true;
    });
    if (!committed) {
        spdlog::warn("ExecutionTracker::get_targets_checked degraded: {}",
                     fault == ExecutionTargetReadFault::kStatementTimeout ? "statement time limit"
                                                                          : "query failure");
        note_read_degrade(metrics_, kMethodGetTargets, kReasonQueryError);
        return std::unexpected(fault);
    }
    return std::move(*out);
}

// ---------------------------------------------------------------------------
// Mutation
// ---------------------------------------------------------------------------

std::expected<std::string, std::string> ExecutionTracker::create_execution(const Execution& exec) {
    if (!open_)
        return std::unexpected("database not open");
    auto lease = pool_.try_acquire_for(kWriteTimeout);
    if (!lease)
        return std::unexpected("execution tracker temporarily unavailable (pool exhausted)");

    auto id = exec.id.empty() ? generate_id() : exec.id;
    auto now = now_epoch();
    auto status = exec.status.empty() ? "running" : exec.status;

    pg::PgResult res = pg::exec_params(
        lease.get(),
        "INSERT INTO execution_tracker.executions "
        "(id, definition_id, status, scope_expression, parameter_values, "
        " dispatched_by, dispatched_at, agents_targeted, agents_responded, "
        " agents_success, agents_failure, completed_at, parent_id, rerun_of, response_window_s, "
        " targets_state) "
        "VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)",
        std::vector<std::string>{
            id, exec.definition_id, status, exec.scope_expression, exec.parameter_values,
            exec.dispatched_by,
            std::to_string(exec.dispatched_at > 0 ? exec.dispatched_at : now),
            std::to_string(exec.agents_targeted), std::to_string(exec.agents_responded),
            std::to_string(exec.agents_success), std::to_string(exec.agents_failure),
            std::to_string(exec.completed_at), exec.parent_id, exec.rerun_of,
            std::to_string(exec.response_window_s), exec.expects_targets ? "expected" : ""});

    if (res.status() != PGRES_COMMAND_OK) {
        // Scrubbed generic string to the caller (matches ScheduleEngine/
        // ApprovalManager's equivalent path — governance consistency-auditor,
        // 2026-08-31: this used to leak the raw Postgres diagnostic); the
        // diagnostic itself goes server-side only.
        spdlog::error("ExecutionTracker::create_execution: insert failed: {}",
                      PQresultErrorMessage(res.get()));
        return std::unexpected("insert failed (pool degraded or transaction failed)");
    }
    return id;
}

std::optional<std::string>
ExecutionTracker::upsert_agent_status_once(const std::string& execution_id,
                                           const AgentExecStatus& s) {
    // Snapshot-and-release (governance round perf-B1 / UP-A9): build the SSE
    // payload, commit the transaction, release the lease, THEN publish.
    bool should_publish = false;
    nlohmann::json payload;
    std::string persisted_status;
    bool conflicting_final = false;

    // HA WS-2a: the agent_exec_status upsert AND the durable event_outbox append
    // commit in ONE transaction (invariant 1) — this was a bare autocommit
    // statement before the outbox existed, so a crash between the upsert and the
    // (formerly separate) event would leave state-without-event. The payload is
    // built from the RETURNING (ACTUALLY-PERSISTED) row, not `s` verbatim
    // (#3784 sticky-terminal fix): a stale 'running' write the CASE below
    // correctly rejects must not publish OR durably append an "agent-transition"
    // claiming status="running". The in-memory bus publish still runs AFTER the
    // transaction commits and the lease is released, and only when a bus is set.
    bool ok = with_outbox_txn([&](PGconn* conn, std::string& outbox_xid) -> bool {
        auto now = now_epoch();
        // #2673: the first final result stands against every later write, except that a
        // server-made delivery failure gives way to the device's own answer.
        const std::string finals = "('success','failure','timeout','rejected')";
        const std::string sticky = "(agent_exec_status.status IN " + finals +
                                   " AND NOT (agent_exec_status.server_outcome <> '' AND "
                                   "excluded.server_outcome = '' AND excluded.status IN " +
                                   finals + "))";
        const auto keep = [&sticky](const std::string& column) {
            return "  " + column + "=CASE WHEN " + sticky + " THEN agent_exec_status." + column +
                   " ELSE excluded." + column + " END, ";
        };
        const std::string upsert_sql =
            "INSERT INTO execution_tracker.agent_exec_status "
            "(execution_id, agent_id, status, dispatched_at, first_response_at, completed_at, "
            " exit_code, error_detail, plugin_result_status, response_dropped, server_outcome) "
            "VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::boolean,$11) "
            "ON CONFLICT (execution_id, agent_id) DO UPDATE SET " +
            keep("status") +
            "  first_response_at=CASE WHEN agent_exec_status.first_response_at=0 "
            "                          THEN excluded.first_response_at "
            "                          ELSE agent_exec_status.first_response_at END, " +
            keep("completed_at") + keep("exit_code") + keep("error_detail") +
            keep("plugin_result_status") + keep("server_outcome") +
            "  response_dropped=(agent_exec_status.response_dropped OR excluded.response_dropped) "
            "RETURNING status, exit_code, completed_at, error_detail, plugin_result_status, "
            "          server_outcome";
        pg::PgResult res = pg::exec_params(
            conn,
            upsert_sql.c_str(),
            std::vector<std::string>{
                execution_id, s.agent_id, s.status,
                std::to_string(s.dispatched_at > 0 ? s.dispatched_at : now),
                std::to_string(s.first_response_at > 0 ? s.first_response_at : now),
                std::to_string(s.completed_at), std::to_string(s.exit_code), s.error_detail,
                std::to_string(s.plugin_result_status), s.response_dropped ? "true" : "false",
                s.server_outcome});
        if (res.status() != PGRES_TUPLES_OK || PQntuples(res.get()) != 1) {
            // Keep the reason visible: a refused statement is otherwise only a bare `false` here.
            if (res.status() != PGRES_TUPLES_OK)
                spdlog::warn("ExecutionTracker: agent status upsert failed: {}",
                             PQresultErrorMessage(res.get()));
            return false;
        }

        // The ACTUALLY-PERSISTED status (#3784 UP-2): captured unconditionally
        // because the caller uses it to gate concurrency-claim release/renewal,
        // and the durable append + bus publish below must both reflect it.
        persisted_status = col_str(res.get(), 0, 0);
        conflicting_final =
            s.server_outcome.empty() && is_agent_final(s.status) && persisted_status != s.status;
        // #2673: settle this agent's target row in the SAME transaction, with the PERSISTED
        // status and only while it is still open, so the first final result stands (a server
        // `timed_out` included). A signal from a target recorded as unreached proves it was
        // reached. A run without recorded targets, or an agent outside the set, matches no row.
        if (!mark_target_signal(conn, execution_id, s.agent_id, persisted_status,
                                col_str(res.get(), 0, 5)))
            return false;
        payload["agent_id"] = s.agent_id;
        payload["status"] = persisted_status;
        payload["exit_code"] = to_i64(col(res.get(), 0, 1));
        payload["completed_at"] = to_i64(col(res.get(), 0, 2));
        std::string returned_error = col_str(res.get(), 0, 3);
        // #4990: the PERSISTED text can be older than this write (a terminal row is sticky, so a
        // later frame returns what an earlier writer stored). The incoming text was already reduced
        // at ingest (`AgentServiceImpl::failure_text_for_sinks`), so a persisted value equal to it
        // needs no lookup: that is every ordinary frame, and it keeps this write transaction free
        // of the Forensics scan. Only a persisted value that DIFFERS from the incoming one (the
        // sticky-terminal case, or a raw text a caller wrote around the ingest-time reduction) is reduced here, as the read paths
        // do, before it reaches the durable outbox or the bus; a value that already has the bounded
        // shape needs no lookup either (the reduction is idempotent). The lookup runs under a
        // SAVEPOINT so a failure of it can never abort this transaction (see
        // `scrub_error_texts_in_txn`).
        if (!returned_error.empty() && returned_error != s.error_detail &&
            sanitize_forensics_error_detail(returned_error) != returned_error)
            scrub_error_texts_in_txn(conn, forensics_plugins_, {{execution_id, &returned_error}});
        if (!returned_error.empty())
            payload["error_detail"] = returned_error;
        const int64_t returned_plugin_status = to_i64(col(res.get(), 0, 4));
        if (returned_plugin_status != 0)
            payload["plugin_result_status"] = returned_plugin_status;

        // Durable append, atomic with the upsert above. A false rolls both back.
        if (!append_event_outbox(conn, execution_id, "agent-transition", payload.dump(),
                                 /*is_terminal=*/false, replica_id_, outbox_xid))
            return false;

        if (event_bus_)
            should_publish = true;
        return true;
    }); // transaction committed / lease released here — publish below runs lease-free.

    if (!ok)
        return std::nullopt;

    if (conflicting_final && metrics_)
        metrics_->counter("yuzu_exec_tracker_conflicting_final_total").increment();

    if (should_publish) {
        event_bus_->publish(execution_id, "agent-transition", payload.dump());
    }
    return persisted_status;
}

bool ExecutionTracker::update_agent_status(const std::string& execution_id,
                                           const AgentExecStatus& s) {
    if (!open_)
        return false;

    // Retry once on failure, same rationale as refresh_counts's
    // own retry (governance adversarial review, PR review 2026-08-31,
    // Doomgoose): a lease-acquire timeout or a cancelled statement under
    // row-lock contention here is silent by default and, unlike
    // refresh_counts's failure mode, unrecoverable by #3729's reconciler —
    // the reconciler recomputes FROM agent_exec_status rows, so a row that
    // was never inserted has nothing to reconcile from (the agent does not
    // re-send). Loud logging on final failure at least surfaces the loss.
    std::optional<std::string> persisted;
    for (int attempt = 0; attempt < 2 && !persisted; ++attempt)
        persisted = upsert_agent_status_once(execution_id, s);
    if (!persisted) {
        if (is_agent_final(s.status))
            note_lost_reply(execution_id, s.agent_id);
        spdlog::error("ExecutionTracker::update_agent_status: upsert failed twice for "
                      "execution_id={} agent_id={} — this agent's status may not be recorded "
                      "(a lost COMMIT acknowledgement leaves it stored) and will not be "
                      "reconciled (agents do not re-send)",
                      execution_id, s.agent_id);
        return false;
    }

    // Per-device concurrency claim release (ADR-1007): the same terminal set
    // refresh_counts_once uses for agents_responded/agents_failure below —
    // 'running' is not terminal and must not release a claim early. A
    // best-effort release; an unreleased claim self-heals via
    // reconcile_stale_concurrency_claims once past its own expires_at.
    //
    // UP-2 fix (unhappy-path Gate 4 finding, PR #3784 fix round): gate on
    // `*persisted` (what the sticky-terminal CASE in upsert_agent_status_once
    // actually wrote), NEVER on the caller-supplied `s.status`. A stale
    // 'running' write that arrives after a real terminal write is correctly
    // rejected by that CASE — the row stays terminal — but `s.status` still
    // literally says "running"; branching on it here would call
    // renew_concurrency_claim for a command whose claim the terminal branch
    // may already have released, extending a dead command's claim past when
    // it should self-heal via the reconciler.
    //
    // definition_id_for_execution (Gate 2 security-guardian finding, PR #3784
    // fix round): release/renew MUST be scoped by definition_id, not just
    // (execution_id, agent_id) — see release_concurrency_claim's doc comment
    // for why. A missing/unresolvable definition_id (empty execution_id,
    // pool exhaustion, a row that predates this lookup) skips the release/
    // renewal outright rather than falling back to the unscoped match that
    // reopens the exact hazard this fix closes — the claim self-heals via
    // the reconciler either way, same fallback as every other best-effort
    // failure mode here.
    if (*persisted == "success" || *persisted == "failure" || *persisted == "timeout" ||
        *persisted == "rejected") {
        if (auto def_id = definition_id_for_execution(execution_id); !def_id.empty())
            release_concurrency_claim(def_id, execution_id, s.agent_id);
    } else if (*persisted == "running") {
        // CHAOS-TTL-1 fix (Gate 5, PR #3784 fix round): a 'running' update
        // is a live signal from the agent — extend the claim so the
        // reconciler's crash-detection TTL measures time since the LAST
        // signal, not time since the claim was first taken. Fed reliably by
        // the agent-core keepalive thread (agent.cpp, sentinel
        // "__keepalive__" recognized in agent_service_impl.cpp), not by
        // plugin cooperation — see renew_concurrency_claim's own doc
        // comment and ADR-1007's "CLOSED (agent-core keepalive)" section.
        if (auto def_id = definition_id_for_execution(execution_id); !def_id.empty())
            renew_concurrency_claim(def_id, execution_id, s.agent_id);
    }

    // UAT 2026-05-06: chain refresh_counts so the parent executions row's
    // agents_responded / agents_success / agents_failure aggregates reflect
    // this state change. Without this, the dashboard's executions list
    // shows "0/0 of N" even after every agent has reported. refresh_counts
    // also crosses the all-agents-responded threshold to terminal status
    // and publishes execution-progress + execution-completed events, so
    // calling it here makes update_agent_status the single mutation entry
    // point that keeps both per-agent state and parent aggregates in sync.
    // refresh_counts acquires its own lease, so this runs independently of
    // the upsert above (no nested pool acquisition). The agent-transition
    // publish above happens BEFORE the execution-progress publish below,
    // preserving the documented client-visible event ordering
    // (executions-history ladder PR 3 publisher invariant).
    recount_after_reply(execution_id, s.agent_id);
    return true;
}

bool ExecutionTracker::set_agents_targeted(const std::string& execution_id, int agents_targeted) {
    if (!open_)
        return false;
    auto lease = pool_.try_acquire_for(kWriteTimeout);
    if (!lease) {
        spdlog::error("ExecutionTracker::set_agents_targeted: pool exhausted for execution_id={}",
                      execution_id);
        return false;
    }
    pg::PgResult res = pg::exec_params(
        lease.get(), "UPDATE execution_tracker.executions SET agents_targeted=$1 WHERE id=$2",
        std::vector<std::string>{std::to_string(agents_targeted), execution_id});
    if (res.status() != PGRES_COMMAND_OK) {
        spdlog::error(
            "ExecutionTracker::set_agents_targeted: update failed for execution_id={} — the "
            "row never learns its real agent count and can never reach the all-responded "
            "threshold refresh_counts checks, wedging it at 'running' with no automatic recovery",
            execution_id);
        return false;
    }
    return true;
}

void ExecutionTracker::refresh_counts(const std::string& execution_id) {
    refresh_counts_retrying(execution_id, nullptr);
}

void ExecutionTracker::recount_after_reply(const std::string& execution_id,
                                           const std::string& agent_id) {
    // #2673: one recount per run at a time on this replica, so a burst costs a few recounts
    // instead of one queued behind the run's row lock per reply (each holding a pooled
    // connection while it waits). Every reply is followed by a recount that STARTED after its
    // status committed. The runner is bounded: see `RecountCoalescer`.
    auto turn = recounts_.join(execution_id, agent_id);
    if (!turn)
        return;
    try {
        do {
            refresh_counts_retrying(execution_id, &turn->agents);
        } while (recounts_.next(*turn));
    } catch (...) {
        recounts_.abandon(*turn); // a left-behind turn would stop every later recount
        throw;
    }
}

void ExecutionTracker::refresh_counts_retrying(const std::string& execution_id,
                                               const std::vector<std::string>* only_agents) {
    if (!open_)
        return;

    // Retry once on failure (governance adversarial review 2026-08-31,
    // CHAOS-01): the aggregate UPDATE below takes a row-level lock other
    // concurrent refresh_counts calls for the SAME execution_id queue behind.
    // Under high agent-fanout that queue can exceed Postgres's server-side
    // lock_timeout (10s default, set once at connection-open in
    // pg::PgPool — NOT this file's kWriteTimeout, which only bounds the pool
    // lease acquisition), which cancels the statement and rolls back. The
    // pre-migration SQLite code used a recursive_mutex that blocked
    // UNBOUNDEDLY (no timeout, so it could never drop an update, only
    // queue) — this bounded-abandon failure mode is net-new to the Postgres
    // port. A single retry is not a no-op: by the time the first attempt has
    // waited out the full lock_timeout, the transaction(s) that were holding
    // the row have almost certainly long since committed or themselves timed
    // out, so the retry is very likely uncontended. A second failure is
    // logged loudly rather than silently dropped — without this, an
    // execution can wedge at "running" forever (agents_responded/success/
    // failure stale, no terminal transition, no execution-completed SSE)
    // with zero operator-visible signal (tracked for a fuller fix — a
    // periodic reconciler sweep — in the follow-up this finding filed).
    for (int attempt = 0; attempt < 2; ++attempt) {
        if (refresh_counts_once(execution_id, only_agents))
            return;
    }
    spdlog::error("ExecutionTracker: refresh_counts failed twice for execution {} — aggregate "
                  "counts and terminal transition may be stale; a subsequent agent status "
                  "update will retry, but a fully-reported execution may need operator "
                  "investigation (see docs/executions-history-ladder.md)",
                  execution_id);
}

struct ExecutionTracker::RefreshEvents {
    bool progress{false};
    bool terminal{false};
    nlohmann::json progress_payload;
    nlohmann::json terminal_payload;
};

bool ExecutionTracker::refresh_counts_once(const std::string& execution_id,
                                           const std::vector<std::string>* only_agents) {
    // Snapshot-and-release (perf-B1 / UP-A9): the transaction below snapshots up to two SSE
    // payloads, which are published after it commits and the lease is released.
    RefreshEvents events;
    const bool ok = with_outbox_txn([&](PGconn* conn, std::string& outbox_xid) -> bool {
        events = RefreshEvents{};
        return refresh_counts_in_txn(conn, execution_id, events, outbox_xid, only_agents);
    }); // transaction committed / lease released here — publishes below run lease-free.

    if (!ok)
        return false;

    publish_refresh_events(execution_id, events);
    return true;
}

bool ExecutionTracker::refresh_counts_in_txn(pg_conn* conn, const std::string& execution_id,
                                             RefreshEvents& events, std::string& outbox_xid,
                                             const std::vector<std::string>* only_agents,
                                             bool force_incomplete) {
    // Reconcile first: a reply can commit before its target row exists.
    if (!reconcile_targets(conn, execution_id, only_agents))
        return false;

    // #2673: lock the run row BEFORE counting, as its own statement. Every recount of one run is
    // then serialised and each count statement reads everything committed before the lock was
    // granted, so a stale count can neither overwrite a newer one nor decide the terminal state,
    // and the record cannot commit between the two count statements below. Lock order stays
    // targets (reconcile above), then the run row.
    pg::PgResult locked = pg::exec_params(
        conn, "SELECT 1 FROM execution_tracker.executions WHERE id = $1 FOR NO KEY UPDATE",
        std::vector<std::string>{execution_id});
    if (locked.status() != PGRES_TUPLES_OK)
        return false;

    // A recorded run counts its target outcomes in one pass, so an agent outside the intended
    // set and a result that arrived after the server's `timed_out` cannot change them. Targets
    // are usable only when a list was saved AND at least as many are `contacted` as dispatch
    // reported reaching; otherwise this matches no row and the count rule below applies.
    const char* const recorded_sql =
        "UPDATE execution_tracker.executions e SET agents_responded = c.answered, "
        "  agents_success = c.success, agents_failure = c.not_success "
        "FROM (SELECT "
        "    COUNT(*) FILTER (WHERE disposition = 'contacted') AS contacted, "
        "    COUNT(*) FILTER (WHERE outcome IN "
        "      ('success','failure','timeout','rejected','not_delivered','undetermined')) "
        "      AS answered, "
        "    COUNT(*) FILTER (WHERE outcome = 'success') AS success, "
        "    COUNT(*) FILTER (WHERE outcome NOT IN ('','success')) AS not_success, "
        "    COUNT(*) FILTER (WHERE disposition = 'contacted' AND outcome = '') AS open, "
        "    COUNT(*) FILTER (WHERE disposition <> 'contacted') AS missed "
        "  FROM execution_tracker.execution_target WHERE execution_id = $1) c "
        "WHERE e.id = $1 AND e.targets_state = 'recorded' AND e.deadline_at > 0 "
        "  AND c.contacted >= e.agents_targeted "
        "RETURNING c.open, c.not_success, c.missed, "
        "  NOT (e.attempt_open OR e.targets_incomplete)";
    // The count rule: agent rows, except that a device the server itself gave up on
    // (`timed_out`, `unknown`) counts once, as not successful, whatever arrived later.
    const std::string gave_up =
        "SELECT t.agent_id FROM execution_tracker.execution_target t "
        "WHERE t.execution_id = $1 AND t.outcome IN ('timed_out','unknown')";
    // NOT EXISTS, not NOT IN: the planner cannot turn NOT IN into an anti-join, and an unhashed
    // subplan over a large run does not finish.
    const std::string rows =
        "(SELECT COUNT(*) FROM execution_tracker.agent_exec_status s "
        " WHERE s.execution_id=$1 AND NOT EXISTS (SELECT 1 FROM "
        "   execution_tracker.execution_target g WHERE g.execution_id = $1 "
        "   AND g.agent_id = s.agent_id AND g.outcome IN ('timed_out','unknown')) AND s.status ";
    const std::string count_only_sql =
        "UPDATE execution_tracker.executions SET "
        "  agents_responded = " + rows + "IN ('success','failure','timeout','rejected')), "
        "  agents_success = " + rows + "= 'success'), "
        "  agents_failure = " + rows + "IN ('failure','timeout','rejected')) "
        "    + (SELECT COUNT(*) FROM (" + gave_up + ") g) "
        "WHERE id=$1 RETURNING agents_success + agents_failure, agents_failure, "
        "  targets_state = ''";
    pg::PgResult rec =
        pg::exec_params(conn, recorded_sql, std::vector<std::string>{execution_id});
    if (rec.status() != PGRES_TUPLES_OK)
        return false;
    const bool recorded = PQntuples(rec.get()) > 0;
    pg::PgResult counted{nullptr};
    if (!recorded) {
        counted = pg::exec_params(conn, count_only_sql.c_str(),
                                  std::vector<std::string>{execution_id});
        if (counted.status() != PGRES_TUPLES_OK)
            return false;
    }

    // Lease-free helper (reuses `conn` directly) — calling the public get_execution() here would
    // acquire a SECOND connection from the same pool mid-transaction (pg_pool.hpp's own
    // documented nesting-deadlock gotcha).
    auto exec = exec_by_id_at(conn, execution_id);
    bool finished = false;
    bool clean = false;
    // `agents_targeted > 0` stays the "dispatch is final" signal in both rules.
    if (exec && force_incomplete) {
        finished = true;
    } else if (exec && exec->agents_targeted > 0) {
        if (recorded) {
            finished = to_i64(col(rec.get(), 0, 0)) == 0;
            // `succeeded` means EVERY intended agent answered successfully, and that the list
            // of intended agents is known to be complete.
            clean = to_i64(col(rec.get(), 0, 1)) == 0 && to_i64(col(rec.get(), 0, 2)) == 0 &&
                    col_str(rec.get(), 0, 3) == "t";
        } else if (PQntuples(counted.get()) > 0) {
            finished = to_i64(col(counted.get(), 0, 0)) >= exec->agents_targeted;
            // A tracked run that falls back to this rule is never `succeeded`.
            clean = to_i64(col(counted.get(), 0, 1)) == 0 && col_str(counted.get(), 0, 2) == "t";
        }
    }
    std::string final_status_str;
    if (finished) {
        const char* final_status = clean ? "succeeded" : "completed";
        pg::PgResult term = pg::exec_params(
            conn,
            "UPDATE execution_tracker.executions SET status=$1, completed_at=$2 "
            "WHERE id=$3 AND status='running' RETURNING 1",
            std::vector<std::string>{final_status, std::to_string(now_epoch()), execution_id});
        // RETURNING carries the "row matched" signal in the result's row count — closes the
        // #1033-class sqlite3_changes()-after-step race this store carried on the shared SQLite
        // FULLMUTEX connection.
        if (term.status() == PGRES_TUPLES_OK && PQntuples(term.get()) > 0) {
            events.terminal = true;
            final_status_str = final_status;
        }
    }

    // HA WS-2a: build the SSE payloads and durably append them to the event_outbox INSIDE this
    // transaction (invariant 1: the aggregate/terminal state mutation above and its events commit
    // atomically). The payloads are built whenever `exec` resolved — the durable append does not
    // depend on a bus being attached; only the post-commit in-memory fan-out does. A false append
    // rolls the whole recompute+transition back.
    if (exec) {
        events.progress_payload["agents_targeted"] = exec->agents_targeted;
        events.progress_payload["agents_responded"] = exec->agents_responded;
        events.progress_payload["agents_success"] = exec->agents_success;
        events.progress_payload["agents_failure"] = exec->agents_failure;
        if (events.terminal)
            events.progress_payload["status"] = final_status_str;
        if (!append_event_outbox(conn, execution_id, "execution-progress",
                                 events.progress_payload.dump(), events.terminal, replica_id_,
                                 outbox_xid))
            return false;
        if (events.terminal) {
            events.terminal_payload["status"] = final_status_str;
            events.terminal_payload["agents_success"] = exec->agents_success;
            events.terminal_payload["agents_failure"] = exec->agents_failure;
            if (!append_event_outbox(conn, execution_id, "execution-completed",
                                     events.terminal_payload.dump(), /*is_terminal=*/true,
                                     replica_id_, outbox_xid))
                return false;
        }
        events.progress = true;
    }
    return true;
}

void ExecutionTracker::forget_lost_replies(const std::string& execution_id) {
    std::lock_guard lock(lost_replies_mu_);
    failed_sweeps_.erase(execution_id);
    if (const auto it = lost_replies_.find(execution_id); it != lost_replies_.end()) {
        lost_reply_agents_ -= it->second.size();
        lost_replies_.erase(it);
    }
}

void ExecutionTracker::publish_refresh_events(const std::string& execution_id,
                                              const RefreshEvents& events) {
    if (events.terminal)
        forget_lost_replies(execution_id);
    if (!event_bus_ || !events.progress)
        return;
    event_bus_->publish(execution_id, "execution-progress", events.progress_payload.dump(),
                        events.terminal);
    if (events.terminal) {
        event_bus_->publish(execution_id, "execution-completed", events.terminal_payload.dump(),
                            /*is_terminal=*/true);
    }
}

std::expected<std::string, std::string>
ExecutionTracker::create_rerun(const std::string& original_id, const std::string& user,
                               bool failed_only) {
    auto orig = get_execution(original_id);
    if (!orig)
        return std::unexpected("original execution not found");

    Execution rerun;
    rerun.definition_id = orig->definition_id;
    rerun.scope_expression = orig->scope_expression;
    rerun.parameter_values = orig->parameter_values;
    rerun.dispatched_by = user;
    rerun.parent_id = original_id;
    rerun.rerun_of = original_id;
    rerun.status = "pending";

    if (failed_only) {
        // Count only failed agents as targets
        const auto from_targets = count_unsuccessful_targets(original_id);
        if (from_targets && *from_targets >= 0) {
            rerun.agents_targeted = *from_targets;
        } else {
            auto agents = get_agent_statuses(original_id);
            (void)overlay_server_outcomes(original_id, agents);
            int failed_count = 0;
            for (const auto& a : agents) {
                if (is_unsuccessful(a.status))
                    ++failed_count;
            }
            rerun.agents_targeted = failed_count;
        }
    } else {
        rerun.agents_targeted = orig->agents_targeted;
    }

    return create_execution(rerun);
}

std::expected<std::string, ExecutionTracker::RerunError>
ExecutionTracker::create_rerun_checked(const std::string& original_id, const std::string& user,
                                       bool failed_only) {
    auto orig_r = get_execution_checked(original_id);
    if (!orig_r)
        return std::unexpected(RerunError::kStoreDegraded);
    if (!orig_r->has_value())
        return std::unexpected(RerunError::kOriginalNotFound);
    const Execution& orig = **orig_r;

    Execution rerun;
    rerun.definition_id = orig.definition_id;
    rerun.scope_expression = orig.scope_expression;
    rerun.parameter_values = orig.parameter_values;
    rerun.dispatched_by = user;
    rerun.parent_id = original_id;
    rerun.rerun_of = original_id;
    rerun.status = "pending";

    if (failed_only) {
        const auto from_targets = count_unsuccessful_targets(original_id);
        if (!from_targets)
            return std::unexpected(RerunError::kStoreDegraded);
        if (*from_targets >= 0) {
            rerun.agents_targeted = *from_targets;
        } else {
            auto agents = get_agent_statuses_checked(original_id);
            if (!agents || !overlay_server_outcomes(original_id, *agents))
                return std::unexpected(RerunError::kStoreDegraded);
            int failed_count = 0;
            for (const auto& a : *agents) {
                if (is_unsuccessful(a.status))
                    ++failed_count;
            }
            rerun.agents_targeted = failed_count;
        }
    } else {
        rerun.agents_targeted = orig.agents_targeted;
    }

    auto created = create_execution(rerun);
    if (!created)
        return std::unexpected(RerunError::kWriteFailed);
    return *created;
}

bool ExecutionTracker::mark_cancelled(const std::string& id, const std::string& user) {
    return mark_cancelled_checked(id, user) == MarkCancelledOutcome::kCancelled;
}

ExecutionTracker::MarkCancelledOutcome
ExecutionTracker::mark_cancelled_checked(const std::string& id, const std::string& /*user*/) {
    if (!open_)
        return MarkCancelledOutcome::kFailed;

    // Snapshot-and-release (perf-B1 / UP-A9).
    bool should_publish = false;
    nlohmann::json payload;
    payload["status"] = "cancelled";

    // HA WS-2a: the cancel UPDATE AND the durable execution-completed append
    // commit in ONE transaction (invariant 1) — was a bare autocommit statement
    // before the outbox existed. A false append rolls the cancel back.
    //
    // The UPDATE is GUARDED (`AND status NOT IN (<terminal set>) RETURNING id`)
    // and the event is appended ONLY when a row actually transitioned:
    //  - governance self-adversarial finding C1/K6, ADR-2002 §5: a bare
    //    `UPDATE ... WHERE id=$2` (no RETURNING) returns PGRES_COMMAND_OK even on
    //    a ZERO-row match (unknown/stale id), so appending unconditionally would
    //    commit a durable `execution-completed` with NO paired state mutation —
    //    the event-WITHOUT-state half of the §5 pairing;
    //  - PR #3842 review (Doomgoose): the guard must ALSO exclude already-
    //    TERMINAL rows. Without `AND status NOT IN (...)`, a retried/double-
    //    clicked cancel, or a cancel racing with `refresh_counts_once`'s
    //    `running -> succeeded/completed` transition (which itself guards on
    //    `status='running'`), would overwrite the true terminal status back to
    //    `cancelled` AND durably append a second, CONTRADICTORY terminal frame.
    //    The guard makes a cancel of an already-terminal (or unknown) execution
    //    a clean no-op: zero rows -> no state change, no event, false return
    //    ("not cancelled — no such live execution", distinct from a store
    //    failure). This also closes the earlier double-cancel duplicate-frame.
    bool matched = false;
    bool ok = with_outbox_txn([&](PGconn* conn, std::string& outbox_xid) -> bool {
        pg::PgResult res = pg::exec_params(
            conn,
            "UPDATE execution_tracker.executions SET status='cancelled', completed_at=$1 "
            "WHERE id=$2 AND status NOT IN ('succeeded','completed','cancelled') RETURNING id",
            std::vector<std::string>{std::to_string(now_epoch()), id});
        if (res.status() != PGRES_TUPLES_OK)
            return false;
        if (PQntuples(res.get()) == 0)
            return true; // unknown id OR already terminal — no state change, no event
        matched = true;

        if (!append_event_outbox(conn, id, "execution-completed", payload.dump(),
                                 /*is_terminal=*/true, replica_id_, outbox_xid))
            return false;

        if (event_bus_)
            should_publish = true;
        // ADR-1007 correctness fix (Gate 4 unhappy-path UP-1): a cancelled
        // execution's per-device claims are DELIBERATELY NOT released here.
        // `mark_cancelled` only updates SERVER-side bookkeeping — there is
        // no gRPC cancel/kill RPC to the agent (grepped: none exists), so
        // the agent keeps running the plugin regardless of this call.
        // Releasing the claim on cancel would immediately admit a duplicate
        // dispatch of the same definition to the same STILL-EXECUTING
        // agent — exactly the race this whole feature exists to prevent. A
        // cancelled execution's claims release the same way every other
        // claim does: a genuine terminal response from the agent
        // (`update_agent_status`), or the stale-claim reconciler once past
        // `expires_at` if no response ever comes. This is honest, not
        // lossy: "cancel requested" is not the same fact as "agent
        // stopped", and the claim table only ever asserts the latter.
        return true;
    }); // transaction committed / lease released here — publish below runs lease-free.

    if (!ok) {
        spdlog::error("ExecutionTracker::mark_cancelled: cancel transaction failed for execution "
                      "id={} — the cancel is not confirmed: pool exhaustion or a failed statement "
                      "rolled it back, or only the COMMIT acknowledgement was lost and it "
                      "landed. Check the execution's status",
                      id);
        return MarkCancelledOutcome::kFailed;
    }
    if (!matched)
        return MarkCancelledOutcome::kNoOp; // unknown id, or already terminal — nothing to do

    if (should_publish) {
        event_bus_->publish(id, "execution-completed", payload.dump(), /*is_terminal=*/true);
    }
    forget_lost_replies(id);
    return MarkCancelledOutcome::kCancelled;
}

// ── per-device concurrency enforcement (ADR-1007) ──────────────────────

std::vector<std::string>
ExecutionTracker::claim_concurrency_slots(const std::string& definition_id,
                                          const std::string& execution_id,
                                          const std::string& command_id,
                                          const std::vector<std::string>& candidates,
                                          int64_t expires_at) {
    // command_id.empty() rejected at claim time (Sol/Fable adversarial-
    // review finding, PR #3784 fix round): release/renew_concurrency_
    // claim_by_command already guard against an empty command_id, but
    // claim_concurrency_slots didn't — an empty-command claim would have
    // been silently un-releasable-by-command, an asymmetry that recreates
    // the same unscoped-match hazard this PR fixed for execution_id=""
    // if a future caller ever passed a constant/empty command_id.
    if (!open_ || definition_id.empty() || command_id.empty() || candidates.empty())
        return {};
    auto lease = pool_.try_acquire_for(kWriteTimeout);
    if (!lease) {
        // Fail CLOSED, matching this dispatch seam's own ContainmentGate
        // precedent (dispatch_confined_arms.hpp): a degraded read must not
        // silently read as "nobody is busy". Every candidate is excluded
        // from this dispatch rather than let through unchecked.
        spdlog::warn("ExecutionTracker::claim_concurrency_slots: pool exhausted for "
                     "definition_id={} — excluding all {} candidate(s) from this dispatch",
                     definition_id, candidates.size());
        if (metrics_)
            metrics_->counter("yuzu_server_concurrency_claim_unavailable_total").increment();
        return {};
    }
    const auto now = now_epoch();
    // Targetless `ON CONFLICT DO NOTHING` (Sol/Fable adversarial-review
    // finding, PR #3784 fix round): catches a conflict on EITHER unique
    // index on this table — `ux_concurrency_claims_open` (the real "already
    // busy" case) or `ux_concurrency_claims_command` (a command_id/agent_id
    // reuse, which should never happen at 128 bits of randomness but is now
    // schema-enforced rather than merely assumed). Either way the row is
    // excluded from `RETURNING`, so the caller's existing "N of M already
    // busy" accounting stays correct without needing to distinguish which
    // constraint fired.
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "INSERT INTO execution_tracker.concurrency_claims "
        "  (definition_id, agent_id, execution_id, command_id, claimed_at, expires_at, released_at) "
        "SELECT $1, a, $2, $3, $4, $5, NULL FROM unnest($6::text[]) AS a "
        "ON CONFLICT DO NOTHING "
        "RETURNING agent_id",
        std::vector<std::string>{definition_id, execution_id, command_id, std::to_string(now),
                                 std::to_string(expires_at),
                                 pg::to_text_array(as_views(candidates))});
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::error("ExecutionTracker::claim_concurrency_slots: insert failed for "
                      "definition_id={}: {}",
                      definition_id, PQerrorMessage(lease.get()));
        if (metrics_)
            metrics_->counter("yuzu_server_concurrency_claim_unavailable_total").increment();
        return {};
    }
    std::vector<std::string> claimed;
    const int rows = PQntuples(res.get());
    claimed.reserve(static_cast<std::size_t>(rows));
    for (int i = 0; i < rows; ++i)
        claimed.emplace_back(col_str(res.get(), i, 0));
    if (claimed.size() != candidates.size()) {
        // Visibility for the operator/agentic caller (ADR-1007): a busy
        // agent is silently excluded from the dispatch target list further
        // up the call chain (dispatch_scope_ladder.hpp), not synchronously
        // reported as a distinct error — this is the durable signal that a
        // dispatch was partial because of a concurrency claim, not because
        // of authz/quarantine/offline.
        const auto skipped = candidates.size() - claimed.size();
        spdlog::info("ExecutionTracker::claim_concurrency_slots: {} of {} candidate(s) already "
                     "busy for definition_id={} — excluded from this dispatch",
                     skipped, candidates.size(), definition_id);
        if (metrics_)
            metrics_->counter("yuzu_server_dispatch_concurrency_skipped_total")
                .increment(static_cast<double>(skipped));
    }
    return claimed;
}

void ExecutionTracker::release_concurrency_claim(const std::string& definition_id,
                                                 const std::string& execution_id,
                                                 const std::string& agent_id) {
    if (!open_)
        return;
    auto lease = pool_.try_acquire_for(kWriteTimeout);
    if (!lease) {
        spdlog::warn("ExecutionTracker::release_concurrency_claim: pool exhausted for "
                     "definition_id={} execution_id={} agent_id={} — claim stays open until "
                     "the stale-claim reconciler releases it past expires_at",
                     definition_id, execution_id, agent_id);
        return;
    }
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "UPDATE execution_tracker.concurrency_claims SET released_at=$1 "
        "WHERE definition_id=$2 AND execution_id=$3 AND agent_id=$4 AND released_at IS NULL",
        std::vector<std::string>{std::to_string(now_epoch()), definition_id, execution_id,
                                 agent_id});
    if (res.status() != PGRES_COMMAND_OK) {
        spdlog::warn("ExecutionTracker::release_concurrency_claim: update failed for "
                     "definition_id={} execution_id={} agent_id={}: {} — claim stays open "
                     "until reconciled",
                     definition_id, execution_id, agent_id, PQerrorMessage(lease.get()));
    }
}

void ExecutionTracker::release_concurrency_claims(const std::string& definition_id,
                                                  const std::string& execution_id,
                                                  const std::vector<std::string>& agent_ids) {
    if (!open_ || agent_ids.empty())
        return;
    auto lease = pool_.try_acquire_for(kWriteTimeout);
    if (!lease) {
        spdlog::warn("ExecutionTracker::release_concurrency_claims: pool exhausted for "
                     "definition_id={} execution_id={} ({} agent id(s)) — claim(s) stay open "
                     "until the stale-claim reconciler releases them past expires_at",
                     definition_id, execution_id, agent_ids.size());
        return;
    }
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "UPDATE execution_tracker.concurrency_claims SET released_at=$1 "
        "WHERE definition_id=$2 AND execution_id=$3 AND agent_id = ANY($4::text[]) "
        "AND released_at IS NULL",
        std::vector<std::string>{std::to_string(now_epoch()), definition_id, execution_id,
                                 pg::to_text_array(as_views(agent_ids))});
    if (res.status() != PGRES_COMMAND_OK) {
        spdlog::warn("ExecutionTracker::release_concurrency_claims: update failed for "
                     "definition_id={} execution_id={} ({} agent id(s)): {} — claim(s) stay "
                     "open until reconciled",
                     definition_id, execution_id, agent_ids.size(), PQerrorMessage(lease.get()));
    }
}

void ExecutionTracker::renew_concurrency_claim(const std::string& definition_id,
                                               const std::string& execution_id,
                                               const std::string& agent_id) {
    if (!open_)
        return;
    auto lease = pool_.try_acquire_for(kWriteTimeout);
    if (!lease) {
        spdlog::warn("ExecutionTracker::renew_concurrency_claim: pool exhausted for "
                     "definition_id={} execution_id={} agent_id={} — this renewal is skipped; "
                     "the claim falls back to the reconciler's ordinary crash-detection "
                     "behaviour at its current (unextended) expires_at",
                     definition_id, execution_id, agent_id);
        return;
    }
    const int64_t new_expires_at = now_epoch() + kConcurrencyClaimDefaultTtlSeconds;
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "UPDATE execution_tracker.concurrency_claims SET expires_at=$1 "
        "WHERE definition_id=$2 AND execution_id=$3 AND agent_id=$4 AND released_at IS NULL",
        std::vector<std::string>{std::to_string(new_expires_at), definition_id, execution_id,
                                 agent_id});
    if (res.status() != PGRES_COMMAND_OK) {
        spdlog::warn("ExecutionTracker::renew_concurrency_claim: update failed for "
                     "definition_id={} execution_id={} agent_id={}: {} — this renewal is "
                     "skipped, same fallback as a pool-exhaustion skip above",
                     definition_id, execution_id, agent_id, PQerrorMessage(lease.get()));
    }
}

void ExecutionTracker::release_concurrency_claim_by_command(const std::string& command_id,
                                                             const std::string& agent_id) {
    if (!open_ || command_id.empty())
        return;
    auto lease = pool_.try_acquire_for(kWriteTimeout);
    if (!lease) {
        spdlog::warn("ExecutionTracker::release_concurrency_claim_by_command: pool exhausted "
                     "for command_id={} agent_id={} — claim stays open until the stale-claim "
                     "reconciler releases it past expires_at",
                     command_id, agent_id);
        return;
    }
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "UPDATE execution_tracker.concurrency_claims SET released_at=$1 "
        "WHERE command_id=$2 AND agent_id=$3 AND released_at IS NULL",
        std::vector<std::string>{std::to_string(now_epoch()), command_id, agent_id});
    if (res.status() != PGRES_COMMAND_OK) {
        spdlog::warn("ExecutionTracker::release_concurrency_claim_by_command: update failed "
                     "for command_id={} agent_id={}: {} — claim stays open until reconciled",
                     command_id, agent_id, PQerrorMessage(lease.get()));
    }
}

void ExecutionTracker::renew_concurrency_claim_by_command(const std::string& command_id,
                                                           const std::string& agent_id) {
    if (!open_ || command_id.empty())
        return;
    auto lease = pool_.try_acquire_for(kWriteTimeout);
    if (!lease) {
        spdlog::warn("ExecutionTracker::renew_concurrency_claim_by_command: pool exhausted for "
                     "command_id={} agent_id={} — this renewal is skipped; the claim falls "
                     "back to the reconciler's ordinary crash-detection behaviour at its "
                     "current (unextended) expires_at",
                     command_id, agent_id);
        return;
    }
    const int64_t new_expires_at = now_epoch() + kConcurrencyClaimDefaultTtlSeconds;
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "UPDATE execution_tracker.concurrency_claims SET expires_at=$1 "
        "WHERE command_id=$2 AND agent_id=$3 AND released_at IS NULL",
        std::vector<std::string>{std::to_string(new_expires_at), command_id, agent_id});
    if (res.status() != PGRES_COMMAND_OK) {
        spdlog::warn("ExecutionTracker::renew_concurrency_claim_by_command: update failed for "
                     "command_id={} agent_id={}: {} — this renewal is skipped, same fallback "
                     "as a pool-exhaustion skip above",
                     command_id, agent_id, PQerrorMessage(lease.get()));
    }
}

int ExecutionTracker::reconcile_stale_concurrency_claims(int64_t now) {
    if (!open_)
        return 0;
    if (now <= 0) {
        // Part 3 — sanitise the reading itself before using it anywhere.
        spdlog::error(
            "ExecutionTracker::reconcile_stale_concurrency_claims: unsanitary now={} — "
            "declining this pass",
            now);
        return 0;
    }
    // Everything below — the anchor read/stamp, the settled marker, the
    // counts probe, the verdict, and the capped release — runs inside ONE
    // transaction, mirroring audit_store.cpp::cleanup_once: every query
    // result is checked, and any failure rolls the WHOLE pass back rather
    // than partially committing. A counts-probe failure that still stamped
    // the anchor and the liveness gauge as healthy was the exact silent
    // failure this closes (reviewer finding, Postgres verified).
    int released = 0;
    bool declined = false;
    int64_t open_total = 0, stale_total = 0;
    // Definition/agent/execution triples force-released this pass — collected
    // inside the transaction, but the spdlog::warn per triple is deliberately
    // deferred until AFTER the `ok` check below (Gate 8 compliance-officer
    // finding, PR #3784 fix round): warning INSIDE the lambda, before COMMIT,
    // would log "force-released" for rows a subsequent commit failure then
    // rolls back — the exact log-vs-durable-state mismatch the transactional
    // rewrite otherwise closes. Matches where the decline log and the
    // force-released counter already live.
    std::vector<std::array<std::string, 3>> released_claims;
    audit_retention::Anomaly anomaly = audit_retention::Anomaly::None;
    std::string facts_str;

    bool skipped_lock = false;
    const bool ok = pool_.with_txn_for(kWriteTimeout, [&](PGconn* conn) -> bool {
        // SINGLE-WRITER (WS-10 / clock-guarded-retention "SINGLE-WRITER ONLY as
        // written"): this pass reads the anchor, decides, and force-releases in
        // one txn; two replicas running it unserialised race on the anchor and
        // the capped release, and the clock reading paces at N x cap. Take a
        // transaction-scoped advisory lock as the FIRST in-txn statement so the
        // whole read-decide-write is serialised fleet-wide. try-and-skip (not
        // blocking) fits this pass's tight ~5m cadence and its all-expired-is-
        // routine steady state, mirroring the sibling outbox-reap: a replica
        // that loses the race skips (the winner advances the anchor), and a
        // miss retries next tick far inside the claim horizon. Distinct key
        // from the two sibling reaps.
        pg::PgResult lk = pg::exec_params(
            conn, "SELECT pg_try_advisory_xact_lock(hashtext('execution_tracker:concurrency_reconcile'))",
            std::vector<std::string>{});
        if (lk.status() != PGRES_TUPLES_OK || PQntuples(lk.get()) == 0) {
            spdlog::error("ExecutionTracker::reconcile_stale_concurrency_claims: "
                          "advisory lock query failed: {}",
                          PQerrorMessage(conn));
            return false;
        }
        if (col_str(lk.get(), 0, 0) != "t") {
            // Another replica holds the reconcile lock this tick — skip cleanly
            // (released 0; the holder advances the anchor). NOT a decline.
            skipped_lock = true;
            return true;
        }

        // Part 2 — a clock reading PERSISTED across restarts, not an
        // in-process one (an in-process reading is inert on the very pass
        // that matters: the first after a boot with an already-wrong clock).
        pg::PgResult anchor_res = pg::exec_params(
            conn,
            "SELECT value FROM execution_tracker.retention_meta "
            "WHERE key='concurrency_last_pass_now'",
            std::vector<std::string>{});
        if (anchor_res.status() != PGRES_TUPLES_OK) {
            spdlog::error(
                "ExecutionTracker::reconcile_stale_concurrency_claims: anchor read failed: {}",
                PQerrorMessage(conn));
            return false;
        }
        const bool have_anchor = PQntuples(anchor_res.get()) > 0;
        const int64_t last_pass_now = have_anchor ? to_i64(col(anchor_res.get(), 0, 0)) : 0;

        // A persisted reading that isn't a plausible epoch (negative, or
        // to_i64's garbage-parses-to-0 default) is unusable, not merely
        // absent — BadState outranks the others in classify()'s precedence.
        const bool prev_unusable = have_anchor && last_pass_now < 946684800; // < year 2000

        // Re-anchor for the NEXT pass BEFORE the probes below, so a decline
        // still advances the comparison point and a poisoned value
        // self-heals (matches audit_store.cpp). This alone no longer risks
        // stamping a "healthy" anchor for a pass that goes on to fail a
        // probe: a later `return false` in this lambda rolls this INSERT
        // back along with everything else.
        pg::PgResult stamp = pg::exec_params(
            conn,
            "INSERT INTO execution_tracker.retention_meta (key, value) "
            "VALUES ('concurrency_last_pass_now', $1) "
            "ON CONFLICT (key) DO UPDATE SET value=excluded.value",
            std::vector<std::string>{std::to_string(now)});
        if (stamp.status() != PGRES_COMMAND_OK) {
            spdlog::error(
                "ExecutionTracker::reconcile_stale_concurrency_claims: anchor stamp failed: {}",
                PQerrorMessage(conn));
            return false; // fail closed — roll back the whole pass
        }

        // Durable "has any pass ever reached a verdict" marker (#2579
        // shape, matches audit_store.cpp's `bootstrap_settled`) —
        // deliberately NOT derived from anchor presence: the anchor above
        // is written on every attempt regardless of outcome, so deriving
        // no_anchor from have_anchor would let a probe failure below spend
        // the missing-anchor trigger without this pass ever classifying
        // anything.
        pg::PgResult settled_res = pg::exec_params(
            conn,
            "SELECT 1 FROM execution_tracker.retention_meta "
            "WHERE key='concurrency_bootstrap_settled'",
            std::vector<std::string>{});
        if (settled_res.status() != PGRES_TUPLES_OK) {
            spdlog::error(
                "ExecutionTracker::reconcile_stale_concurrency_claims: settled read failed: {}",
                PQerrorMessage(conn));
            return false;
        }
        const bool bootstrap_settled = PQntuples(settled_res.get()) > 0;

        // Part 1 — probe by OUTCOME: would this pass release every open
        // claim? Still computed (has_expired feeds classify() directly),
        // but see below for why would_wipe is deliberately never set true
        // for this store. A failure here now rolls back the anchor stamp
        // too, instead of silently reading as "0 claims, nothing expired".
        pg::PgResult counts_res = pg::exec_params(
            conn,
            "SELECT COUNT(*), COUNT(*) FILTER (WHERE expires_at < $1) "
            "FROM execution_tracker.concurrency_claims WHERE released_at IS NULL",
            std::vector<std::string>{std::to_string(now)});
        if (counts_res.status() != PGRES_TUPLES_OK) {
            spdlog::error(
                "ExecutionTracker::reconcile_stale_concurrency_claims: counts probe failed: {}",
                PQerrorMessage(conn));
            return false;
        }
        open_total = to_i64(col(counts_res.get(), 0, 0));
        stale_total = to_i64(col(counts_res.get(), 0, 1));
        const bool has_expired = stale_total > 0;

        // DELIBERATE NON-ADOPTION of would_wipe, following api_token_store.cpp's
        // recorded precedent for this exact shape (routed-concerns "Clock-guarded
        // retention" row, part 6): audit_store's table accumulates continuously
        // and always has a healthy mix of recent + old rows in ordinary
        // operation, so "literally everything looks expired" is a strong
        // wrong-clock signal there. concurrency_claims is small and ephemeral —
        // its entirely ordinary steady state is a handful of open claims from
        // currently in-flight per-device dispatches, and it is completely
        // routine for ALL of them to be past their expires_at on a given pass
        // (nothing else was in flight). Feeding a real would_wipe signal here
        // would decline the reconciler's own routine job on its most common
        // input — caught by a test written against the naive port of
        // audit_store's shape before this line existed.
        constexpr bool kWouldWipe = false;

        const audit_retention::Facts facts{
            .has_expired = has_expired,
            .would_wipe = kWouldWipe,
            .big_step = have_anchor && audit_retention::moved_at_least(
                                           last_pass_now, now, kConcurrencyReconcileBigStepFloorSeconds),
            .prev_unusable = prev_unusable,
            .no_anchor = !bootstrap_settled,
        };
        anomaly = audit_retention::classify(facts);
        facts_str = serialize_concurrency_facts(facts);

        pg::PgResult last_facts_res = pg::exec_params(
            conn,
            "SELECT value FROM execution_tracker.retention_meta "
            "WHERE key='concurrency_last_anomaly_facts'",
            std::vector<std::string>{});
        if (last_facts_res.status() != PGRES_TUPLES_OK) {
            spdlog::error("ExecutionTracker::reconcile_stale_concurrency_claims: last-facts read "
                          "failed: {}",
                          PQerrorMessage(conn));
            return false;
        }
        const std::string last_facts = PQntuples(last_facts_res.get()) > 0
                                            ? col_str(last_facts_res.get(), 0, 0)
                                            : std::string();

        // The pass has now REACHED A VERDICT — settle the marker HERE, not
        // at the re-anchor above (see the comment on `settled_res`). Every
        // early `return false` above this line rolls the whole transaction
        // back, so a pass that never reached a verdict leaves the trigger
        // armed for the next one.
        if (!bootstrap_settled) {
            pg::PgResult settle = pg::exec_params(
                conn,
                "INSERT INTO execution_tracker.retention_meta (key, value) VALUES "
                "('concurrency_bootstrap_settled', '1') ON CONFLICT (key) DO NOTHING",
                std::vector<std::string>{});
            if (settle.status() != PGRES_COMMAND_OK) {
                spdlog::error(
                    "ExecutionTracker::reconcile_stale_concurrency_claims: settle failed: {}",
                    PQerrorMessage(conn));
                return false;
            }
        }

        if (anomaly != audit_retention::Anomaly::None) {
            // Decline-once per DISTINCT fact set (Part 4): a new anomaly
            // declines and records; an identical repeat is suppressed and
            // drains (paced by the cap), so a legitimately all-expired table
            // still ages out.
            if (facts_str != last_facts) {
                pg::PgResult rec = pg::exec_params(
                    conn,
                    "INSERT INTO execution_tracker.retention_meta (key, value) "
                    "VALUES ('concurrency_last_anomaly_facts', $1) "
                    "ON CONFLICT (key) DO UPDATE SET value=excluded.value",
                    std::vector<std::string>{facts_str});
                if (rec.status() != PGRES_COMMAND_OK) {
                    spdlog::error("ExecutionTracker::reconcile_stale_concurrency_claims: anomaly "
                                  "record failed: {}",
                                  PQerrorMessage(conn));
                    return false;
                }
                declined = true;
                return true; // commit the anchor + settle + anomaly record
            }
            // Suppressed repeat of the same fact set — fall through to drain.
        } else if (!last_facts.empty()) {
            // A clean pass after an anomaly — clear the fact set so the NEXT
            // genuine anomaly is not mistaken for a repeat of this one.
            pg::PgResult clr = pg::exec_params(
                conn,
                "DELETE FROM execution_tracker.retention_meta "
                "WHERE key='concurrency_last_anomaly_facts'",
                std::vector<std::string>{});
            if (clr.status() != PGRES_COMMAND_OK) {
                spdlog::error("ExecutionTracker::reconcile_stale_concurrency_claims: anomaly "
                              "clear failed: {}",
                              PQerrorMessage(conn));
                return false;
            }
        }
        if (!has_expired)
            return true; // nothing to do — commit the anchor/settle above

        // Part 5 — cap unconditionally. Postgres has no UPDATE ... LIMIT; the
        // ctid-subselect is the standard idiom for a capped, RETURNING-visible
        // bulk update.
        //
        // The outer statement repeats the selection condition. Under READ
        // COMMITTED an UPDATE that had to wait for a row's lock re-checks only
        // its own WHERE clause on the new row version, so a renewal or a normal
        // release that committed in the meantime could otherwise be overwritten
        // by this pass's release. `IS TRUE` keeps the repeat a row filter rather
        // than an index condition.
        pg::PgResult res = pg::exec_params(
            conn,
            "UPDATE execution_tracker.concurrency_claims SET released_at=$1 "
            "WHERE ctid IN (SELECT ctid FROM execution_tracker.concurrency_claims "
            "  WHERE released_at IS NULL AND expires_at < $1 LIMIT $2::integer) "
            "AND (released_at IS NULL AND expires_at < $1) IS TRUE "
            "RETURNING definition_id, agent_id, execution_id",
            std::vector<std::string>{std::to_string(now),
                                     std::to_string(kConcurrencyReconcileCapPerPass)});
        if (res.status() != PGRES_TUPLES_OK) {
            spdlog::error(
                "ExecutionTracker::reconcile_stale_concurrency_claims: release failed: {}",
                PQerrorMessage(conn));
            return false;
        }
        released = PQntuples(res.get());
        released_claims.reserve(static_cast<std::size_t>(released));
        for (int i = 0; i < released; ++i) {
            released_claims.push_back(
                {col_str(res.get(), i, 0), col_str(res.get(), i, 1), col_str(res.get(), i, 2)});
        }
        return true;
    });

    if (!ok) {
        // A transaction that failed (pool exhaustion, a query error) must
        // leave the liveness gauge STALE — that is its whole alerting
        // story. Stamping "healthy" for a pass that never reached a
        // verdict is exactly the silent failure this rewrite closes.
        spdlog::error("ExecutionTracker::reconcile_stale_concurrency_claims: pass failed — "
                      "leaving the liveness gauge stale");
        return 0;
    }

    // Another replica held the reconcile lock this tick — we committed nothing
    // and reached no verdict, so do NOT advance the liveness gauge (the holder
    // does) and do not count it as a pass. A staleness alert on the gauge then
    // still fires if the ACTUAL holder wedges.
    if (skipped_lock)
        return 0;

    // Liveness gauge (sre, Gate 6): every pass that actually reached a
    // verdict and committed (declined or not) — the wedge case a bounded
    // decline-once dedup does NOT self-heal is an ALTERNATING fact set
    // (each pass differs from the last, so every pass declines forever);
    // that is invisible in logs alone and is exactly what a staleness
    // alert on this gauge would catch. Matches AuditStore/
    // AnalyticsEventStore's identical `..._last_pass_unixtime` idiom.
    if (metrics_)
        metrics_->gauge("yuzu_server_concurrency_reconcile_last_pass_unixtime")
            .set(static_cast<double>(now));

    if (declined) {
        spdlog::error(
            "ExecutionTracker::reconcile_stale_concurrency_claims: clock anomaly "
            "(anomaly={}, facts={}) — declining this pass, {} of {} open claim(s) left "
            "open past expiry",
            static_cast<int>(anomaly), facts_str, stale_total, open_total);
        if (metrics_)
            metrics_->counter("yuzu_server_concurrency_reconcile_declined_total").increment();
        return 0;
    }
    // Deferred until here (committed, ok == true) so a log line asserting a
    // release can never be contradicted by a rollback — see released_claims'
    // own doc comment above.
    for (const auto& c : released_claims) {
        spdlog::warn(
            "ExecutionTracker::reconcile_stale_concurrency_claims: force-released stale "
            "claim definition_id={} agent_id={} execution_id={} — agent never reported a "
            "terminal status before the claim's expires_at",
            c[0], c[1], c[2]);
    }
    if (metrics_ && released > 0)
        metrics_->counter("yuzu_server_concurrency_claim_force_released_total")
            .increment(static_cast<double>(released));
    return released;
}

// ---------------------------------------------------------------------------
// Statistics (capability 1.9)
// ---------------------------------------------------------------------------

std::vector<AgentExecutionStats>
ExecutionTracker::get_agent_statistics(const ExecutionStatsQuery& q) const {
    return try_get_agent_statistics(q).value_or(std::vector<AgentExecutionStats>{});
}

std::optional<std::vector<AgentExecutionStats>>
ExecutionTracker::try_get_agent_statistics(const ExecutionStatsQuery& q) const {
    std::vector<AgentExecutionStats> results;
    // A store that is not open, a pool that timed out and a failed statement are all
    // DEGRADED reads: nullopt, never an empty page that reads as "no executions".
    if (!open_) {
        spdlog::warn("ExecutionTracker::try_get_agent_statistics degraded: tracker not open");
        return std::nullopt;
    }
    // Present-empty visible set is deny-all (ADR-0017): answer an empty page WITHOUT taking a
    // pool lease or querying (the old `AND 1=0` form paid a round trip for a known-empty answer).
    // Checked AFTER `open_` so a closed tracker is still a degraded read, never an empty page.
    if (q.visible_agents && q.visible_agents->empty())
        return results;
    // Build the array parameter BEFORE the lease: allocation and formatting proportional to the
    // visible set must not run while a pool connection is held.
    std::optional<std::string> visible_array;
    if (q.visible_agents) {
        std::vector<std::string_view> sv(q.visible_agents->begin(), q.visible_agents->end());
        visible_array = pg::to_text_array(sv);
    }
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        spdlog::warn("ExecutionTracker::try_get_agent_statistics degraded: pool exhausted");
        return std::nullopt;
    }

    // C5 fix: use status values actually set by update_agent_status/refresh_counts.
    // consistency-auditor Gate 4 finding (PR #3784 fix round): 'running' was NOT
    // excluded by the old WHERE clause (only 'pending'/'dispatched' were), so a
    // still-executing row (exit_code defaults to 0 on the wire, status='running')
    // satisfied the success CASE's `exit_code = 0 AND status != 'pending'` and was
    // counted as a completed success while genuinely still in flight -- a
    // pre-existing classifier gap this PR's own keepalive (agents/core/src/agent.cpp,
    // notify_exec_tracker -> update_agent_status) turned from rare (only a plugin
    // crossing the 64KB output-flush threshold) into routine for every per-device
    // dispatch running past 5 minutes. Excluding 'running' here, alongside
    // 'pending'/'dispatched', matches this query's own apparent intent: only
    // terminal, resolved executions are counted toward success/failure at all.
    // Also dropped the vestigial 'error' value from the failure CASE -- no code
    // path in agent_service_impl.cpp's status switch ever writes status='error'
    // (its default branch on an unmapped CommandResponse::Status returns without
    // writing anything), so it was dead weight left over from this comment's own
    // stated intent.
    std::string sql = R"(
        SELECT a.agent_id,
               COUNT(*) AS total,
               SUM(CASE WHEN a.exit_code = 0 AND a.status = 'success' THEN 1 ELSE 0 END) AS success,
               SUM(CASE WHEN a.exit_code != 0 OR a.status IN ('failure','timeout','rejected') THEN 1 ELSE 0 END) AS failure,
               AVG(CASE WHEN a.completed_at > a.dispatched_at
                        THEN a.completed_at - a.dispatched_at ELSE NULL END) AS avg_dur,
               MAX(a.dispatched_at) AS last_at
        FROM execution_tracker.agent_exec_status a
        JOIN execution_tracker.executions e ON e.id = a.execution_id
        WHERE a.status NOT IN ('pending','dispatched','running')
    )";
    std::vector<std::string> params;
    int idx = 1;
    if (!q.agent_id.empty()) {
        sql += " AND a.agent_id = $" + std::to_string(idx++);
        params.push_back(q.agent_id);
    }
    if (!q.definition_id.empty()) {
        sql += " AND e.definition_id = $" + std::to_string(idx++);
        params.push_back(q.definition_id);
    }
    if (q.since) {
        sql += " AND a.dispatched_at >= $" + std::to_string(idx++);
        params.push_back(std::to_string(*q.since));
    }
    if (q.until) {
        sql += " AND a.dispatched_at <= $" + std::to_string(idx++);
        params.push_back(std::to_string(*q.until));
    }
    // ADR-0017 confinement (#3526): resolve the visible set INTO the WHERE clause so the
    // GROUP BY and LIMIT only ever see in-scope agents -- a post-fetch filter would hand a
    // confined caller a short or empty page while visible rows sit past the hidden ones.
    // Present-empty is deny-all, never "no filter" (answered before the lease above).
    if (visible_array) {
        sql += " AND a.agent_id = ANY($" + std::to_string(idx++) + "::text[])";
        params.push_back(std::move(*visible_array));
    }
    sql += " GROUP BY a.agent_id ORDER BY total DESC LIMIT $" + std::to_string(idx++);
    params.push_back(std::to_string(q.limit > 0 ? q.limit : 50));

    pg::PgResult res = pg::exec_params(lease.get(), sql.c_str(), params);
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::warn("ExecutionTracker::try_get_agent_statistics degraded: query failed");
        return std::nullopt;
    }

    const int rows = PQntuples(res.get());
    results.reserve(static_cast<std::size_t>(rows));
    for (int i = 0; i < rows; ++i) {
        AgentExecutionStats s;
        s.agent_id = col_str(res.get(), i, 0);
        s.total_executions = to_i64(col(res.get(), i, 1));
        s.success_count = to_i64(col(res.get(), i, 2));
        s.failure_count = to_i64(col(res.get(), i, 3));
        s.avg_duration_seconds = to_d(col(res.get(), i, 4));
        s.last_execution_at = to_i64(col(res.get(), i, 5));
        s.success_rate = s.total_executions > 0 ? 100.0 * static_cast<double>(s.success_count) /
                                                      static_cast<double>(s.total_executions)
                                                : 0.0;
        results.push_back(std::move(s));
    }
    return results;
}

std::vector<DefinitionExecutionStats>
ExecutionTracker::get_definition_statistics(const ExecutionStatsQuery& q) const {
    return try_get_definition_statistics(q).value_or(std::vector<DefinitionExecutionStats>{});
}

std::optional<std::vector<DefinitionExecutionStats>>
ExecutionTracker::try_get_definition_statistics(const ExecutionStatsQuery& q) const {
    std::vector<DefinitionExecutionStats> results;
    if (!open_) {
        spdlog::warn("ExecutionTracker::try_get_definition_statistics degraded: tracker not open");
        return std::nullopt;
    }
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        spdlog::warn("ExecutionTracker::try_get_definition_statistics degraded: pool exhausted");
        return std::nullopt;
    }

    // C5 fix: match all terminal execution statuses. NOTE (#3344): this
    // "NOT IN (pending, running)" idiom is deliberately NOT what
    // mcp_retry.hpp's is_execution_terminal() uses — that predicate is an
    // explicit allowlist so an unrecognized future status defaults to
    // non-terminal (keep polling) rather than terminal (stop silently) as
    // it would here. A new terminal status added to this analytics query
    // needs the same addition there, or the two poll tools sharing that
    // predicate will disagree with this rollup about which executions are
    // "done".
    std::string sql = R"(
        SELECT e.definition_id,
               COUNT(*) AS total,
               SUM(e.agents_targeted) AS total_agents,
               CASE WHEN SUM(e.agents_targeted) > 0
                    THEN 100.0 * SUM(e.agents_success) / SUM(e.agents_targeted) ELSE 0 END AS rate,
               AVG(CASE WHEN e.completed_at > e.dispatched_at
                        THEN e.completed_at - e.dispatched_at ELSE NULL END) AS avg_dur
        FROM execution_tracker.executions e
        WHERE e.status NOT IN ('pending','running')
    )";
    std::vector<std::string> params;
    int idx = 1;
    if (!q.definition_id.empty()) {
        sql += " AND e.definition_id = $" + std::to_string(idx++);
        params.push_back(q.definition_id);
    }
    if (q.since) {
        sql += " AND e.dispatched_at >= $" + std::to_string(idx++);
        params.push_back(std::to_string(*q.since));
    }
    if (q.until) {
        sql += " AND e.dispatched_at <= $" + std::to_string(idx++);
        params.push_back(std::to_string(*q.until));
    }
    sql += " GROUP BY e.definition_id ORDER BY total DESC LIMIT $" + std::to_string(idx++);
    params.push_back(std::to_string(q.limit > 0 ? q.limit : 50));

    pg::PgResult res = pg::exec_params(lease.get(), sql.c_str(), params);
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::warn("ExecutionTracker::try_get_definition_statistics degraded: query failed");
        return std::nullopt;
    }

    const int rows = PQntuples(res.get());
    results.reserve(static_cast<std::size_t>(rows));
    for (int i = 0; i < rows; ++i) {
        DefinitionExecutionStats s;
        s.definition_id = col_str(res.get(), i, 0);
        s.total_executions = to_i64(col(res.get(), i, 1));
        s.total_agents = to_i64(col(res.get(), i, 2));
        s.success_rate = to_d(col(res.get(), i, 3));
        s.avg_duration_seconds = to_d(col(res.get(), i, 4));
        results.push_back(std::move(s));
    }
    return results;
}

FleetExecutionSummary ExecutionTracker::get_fleet_summary(std::optional<int64_t> since) const {
    return get_fleet_summary_checked(since).value_or(FleetExecutionSummary{});
}

std::optional<FleetExecutionSummary>
ExecutionTracker::try_get_fleet_summary(std::optional<int64_t> since) const {
    auto r = get_fleet_summary_checked(since);
    if (!r) {
        spdlog::warn("ExecutionTracker::try_get_fleet_summary degraded: {}", r.error());
        return std::nullopt;
    }
    return std::move(*r);
}

std::expected<FleetExecutionSummary, std::string>
ExecutionTracker::get_fleet_summary_checked(std::optional<int64_t> since,
                                            bool include_active_agents) const {
    FleetExecutionSummary s;
    if (!open_)
        return std::unexpected("execution store not open");
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::unexpected("pool exhausted");

    // Total executions and success rate
    {
        std::string sql = R"(
            SELECT COUNT(*),
                   CASE WHEN SUM(agents_targeted) > 0
                        THEN 100.0 * SUM(agents_success) / SUM(agents_targeted) ELSE 0 END,
                   AVG(CASE WHEN completed_at > dispatched_at
                            THEN completed_at - dispatched_at ELSE NULL END)
            FROM execution_tracker.executions WHERE status NOT IN ('pending','running')
        )";
        std::vector<std::string> params;
        if (since) {
            sql += " AND dispatched_at >= $1";
            params.push_back(std::to_string(*since));
        }
        pg::PgResult res = pg::exec_params(lease.get(), sql.c_str(), params);
        // Any failed sub-query is a degraded read: a half-populated summary would present
        // zeros for the failed parts as if they were measurements.
        if (res.status() != PGRES_TUPLES_OK)
            return std::unexpected("totals query failed");
        if (PQntuples(res.get()) > 0) {
            s.total_executions = to_i64(col(res.get(), 0, 0));
            s.overall_success_rate = to_d(col(res.get(), 0, 1));
            s.avg_duration_seconds = to_d(col(res.get(), 0, 2));
        }
    }

    // Executions today
    {
        auto now = now_epoch();
        auto today_start = now - (now % 86400);
        pg::PgResult res = pg::exec_params(
            lease.get(), "SELECT COUNT(*) FROM execution_tracker.executions WHERE dispatched_at >= $1",
            std::vector<std::string>{std::to_string(today_start)});
        if (res.status() != PGRES_TUPLES_OK)
            return std::unexpected("today query failed");
        if (PQntuples(res.get()) > 0)
            s.executions_today = to_i64(col(res.get(), 0, 0));
    }

    // Active agents (the Operate stats strip does not show it and skips the scan)
    if (include_active_agents) {
        std::string sql = "SELECT COUNT(DISTINCT agent_id) FROM execution_tracker.agent_exec_status";
        std::vector<std::string> params;
        if (since) {
            sql += " WHERE dispatched_at >= $1";
            params.push_back(std::to_string(*since));
        }
        pg::PgResult res = pg::exec_params(lease.get(), sql.c_str(), params);
        if (res.status() != PGRES_TUPLES_OK)
            return std::unexpected("active agents query failed");
        if (PQntuples(res.get()) > 0)
            s.active_agents = to_i64(col(res.get(), 0, 0));
    }

    return s;
}

// ---------------------------------------------------------------------------
// Command <-> execution correlation (HA WS-1(1b), ADR-2002 section 5)
// ---------------------------------------------------------------------------

namespace {
// Substrate-tuned to this table — do not copy from session_store's
// constants (clock-guarded-retention routed concern: "never copy the
// numbers"). A command's realistic in-flight lifetime is seconds to a few
// minutes; 24h is generous headroom over any documented per-command
// timeout, so a record this old is stale by construction, not merely idle.
// KNOWN LIMIT (#4990): a command that has no wire expiry runs until finished (ADR-1007), and a
// response arriving more than 24h after the dispatch record was last written finds no record and
// is stored unverified (response_provenance.hpp). Re-driven commands refresh the record
// (record_command_dispatch), so this bites only a single execution that outlives the window.
constexpr std::int64_t kCmdExecutionReapWindowSecs = 24 * 3600;
// Per-pass delete cap. RE-DECIDED for #4990 (recorded reasoning, not a copied number): this table
// held one row per TRACKED execution; it now holds one row per DISPATCH (server-authored
// provenance), including per-agent system pushes (`__guard__` policy pushes, `asset_tags` sync),
// so inflow can reach one row per connected agent per fleet-wide event. The old cap (5000 per
// ~60-minute pass = 120k rows/day of reclaim) would let the table grow without bound once inflow
// exceeded that.
//
// What 50,000 per pass covers (assumptions stated, not measured on a fleet): 50,000 rows x 24
// hourly passes = 1.2M rows/day of reclaim, so the table stays bounded while the SUSTAINED inflow
// stays under 1.2M dispatch records a day (about 50,000 an hour, roughly 14 a second).
//   - Short-term target, about 5,000 agents: a fleet-wide per-agent event is 5,000 rows, so 1.2M a
//     day is about 240 such events a day; the organic dispatch rate is on the order of 1e4 rows a
//     day. Covered by two orders of magnitude.
//   - Long-term target, 500,000 agents: one fleet-wide per-agent event is 500,000 rows, so the cap
//     covers up to two such events a day (1.0M rows) plus about 0.2M rows of other dispatches. A
//     third event (1.5M rows) is above the reclaim rate. A burst is drained over the following
//     passes (a 500,000-row burst past the window takes ten), but a SUSTAINED inflow above
//     1.2M rows/day saturates the cap on every pass and the table then grows by the difference
//     (about 210 bytes a row measured before the execution_id index of migration 7; roughly 250
//     for a tracked row with it, reasoned and not measured).
//   - The same ceiling applies to API-driven dispatch: a sustained rate above about 14 a second
//     saturates it. A per-principal or per-address inflow quota is NOT part of this bound; it is
//     tracked as a separate follow-up.
// Saturation is observable and alerted: a saturated pass deletes exactly this cap, so
// `yuzu_exec_correlation_reap_total` moves by the cap every hour, and the alert
// YuzuExecCorrelationReapSaturated fires when the reap has run at or near the cap for 24 hours.
//
// Cost, measured (PostgreSQL 16, synthetic time-ordered tables built with generate_series, the
// exact statement below, rolled back and repeated 5-6 times, cap 50,000): median 34 ms at 1M rows
// and 35 ms at 10M rows. The earlier `DELETE .. WHERE command_id IN (SELECT .. LIMIT n)` shape
// planned a Hash Semi Join over a Seq Scan of the whole table, so it cost O(table) whatever the
// cap: median 180 ms at 1M rows and 1.74 s at 10M. The ctid form reads only the cap's worth of
// index entries (Index Scan feeding a Tid Scan), so the pass cost follows the cap, not the table.
// A pass holds row locks only on rows already past the window and no live dispatch touches them.
// The cap stays an UNCONDITIONAL bound on the work one pass (and one skewed-clock pass) can do.
// Cadence stays the caller's ~60 minutes (server.cpp kCmdExecutionReapEveryNTicks); it is NOT
// shortened, because the clock-anomaly threshold below is sized against it.
constexpr int kCmdExecutionReapCap = 50000;
// A DB `now()` reading more than this far ahead of the persisted anchor is
// an anomaly, not legitimate elapsed time between reap ticks. The nominal
// inter-pass interval is ~3600s (server.cpp's kCmdExecutionReapEveryNTicks),
// but this threshold MUST carry real headroom over that nominal value, not
// merely equal it (governance Gate 4 consistency-auditor finding, self-
// verified): four OTHER reaps share this thread's tick loop and coincide on
// the same tick as this one, and ordinary scheduler jitter across ~1800
// individual sleep_for(1s) calls between passes is a plausible, non-clock-
// skew way to exceed a zero-margin threshold — and because a declined pass
// never advances the anchor, a single false trip would NEVER self-heal (the
// gap only grows on every subsequent tick). 24h matches this table's own
// reap window (kCmdExecutionReapWindowSecs) — ~24x the nominal cadence,
// comfortably absorbing ordinary jitter while still catching a genuinely
// wrong clock (a jump of days, not seconds).
constexpr std::int64_t kMaxPlausibleSkewSecs = 24 * 3600;

// Checked parse for the two clock-guard-critical readings (the DB now()
// column and the persisted reap_meta anchor) — deliberately NOT this file's
// ambient `to_i64`, which is a lenient `strtoll`-with-no-validation helper
// appropriate for trusted DB-returned row columns elsewhere in this file,
// but NOT for a value the clock-guarded-retention routed concern (CLAUDE.md
// part 3) requires be SANITISED: "ahead-of-now / negative / unparseable =
// anomaly, never a quiet reset". A migration bug, a manual `reap_meta` repair,
// or storage corruption writing `123junk` or an overflowed value must be
// REJECTED as an anomaly, not silently truncated/wrapped by an unchecked
// strtoll (adversarial review finding, PR #3780 -- api_token_store.cpp's
// `parse_meta_i64` / response_store.cpp's inline equivalent are the
// reference shape this mirrors; a second hand-rolled copy is the drift
// those two already accepted as "duplicating this one is cheaper than a
// shared-utility header for a three-line function").
std::optional<std::int64_t> parse_reap_i64(const std::string& val) {
    errno = 0;
    char* end = nullptr;
    const long long v = std::strtoll(val.c_str(), &end, 10);
    if (val.empty() || errno != 0 || end == val.c_str() || *end != '\0')
        return std::nullopt;
    return static_cast<std::int64_t>(v);
}
} // namespace

bool ExecutionTracker::record_command_dispatch(const std::string& command_id,
                                               const std::string& plugin, const std::string& action,
                                               const std::string& execution_id,
                                               std::optional<std::chrono::milliseconds> lease_timeout,
                                               const std::string& owner_key, bool* owner_conflict) {
    if (owner_conflict)
        *owner_conflict = false;
    if (!open_)
        return false;
    // A record without a plugin is not a provenance record (the reader treats one as absent), and
    // an empty command id can never be looked up. Refuse both rather than store a row that cannot
    // mean anything.
    if (command_id.empty() || plugin.empty())
        return false;

    // SINGLE attempt, no retry (governance Gate 4 unhappy-path/Gate 3 performance finding). This
    // call sits on the SYNCHRONOUS pre-RPC dispatch path (server.cpp's build_classified_command
    // calls it BEFORE any frame is sent); a retry-once here would double the worst-case block on
    // the calling worker thread (REST/dashboard/MCP dispatch, or a background runner such as
    // ScheduleRunner/PreflightRunner/PolicyEvaluator, anything feeding the dispatch chokepoint)
    // under sustained pool contention. kWriteTimeout bounds only the lease acquire; the statement
    // itself runs under the pool's lock_timeout (10 s) and statement_timeout (30 s), so a held
    // table lock blocks this write for about 10 s before it fails (measured 10.04 s), and a retry
    // would double that. update_agent_status's retry lives on the
    // async gateway-response path, where that tradeoff is free.
    auto lease = pool_.try_acquire_for(lease_timeout.value_or(kWriteTimeout));
    // Every failed record is counted by the caller (`yuzu_exec_correlation_write_degrade_total`);
    // the line is for a human, and a pool or database outage fails EVERY dispatch, so it is
    // throttled per cause (one line a minute each) instead of one ERROR per command.
    static RefusalLogThrottle record_failure_throttle;
    if (!lease) {
        if (record_failure_throttle.should_warn("record_command_dispatch_pool_exhausted"))
            spdlog::error("ExecutionTracker::record_command_dispatch: pool exhausted for "
                          "command_id={} - this command's responses will be labelled unverified "
                          "(withheld from readers without the Forensics grant) and will not "
                          "correlate to an execution_id on any replica; dispatch itself is "
                          "unaffected (first of a series; at most one log per 60 s per cause, the "
                          "write-degrade counter records every failure)",
                          command_id);
        return false;
    }
    // created_at is authored from Postgres now() IN-SQL, not the calling replica's app clock
    // (adversarial review Should-fix, PR #3780): reap_command_execution_mappings compares
    // created_at against its own DB `now()` reading, so authoring created_at from a different
    // (app) clock domain means a replica whose local clock lags the DB primary by more than the
    // reap window could write a record that reads as already-expired the moment another replica's
    // sweep runs, silently dropping the exact provenance this table exists to carry. Matches
    // session_store's DB-clock-authority precedent (#3715).
    //
    // ON CONFLICT: the PLUGIN, the ACTION and the OWNER are deliberately NOT updated (first writer
    // wins; see the declaration).
    //
    // Owner conflict (#9163): the DO UPDATE carries a WHERE that refuses the update when the stored
    // owner and the incoming owner are BOTH non-empty and DIFFERENT. A refused update touches
    // nothing (not created_at, not execution_id) and returns no row, which is how this function
    // tells a conflict from a write. It is ONE statement on purpose: ON CONFLICT DO UPDATE locks
    // the conflicting row and evaluates the WHERE against its latest committed version, so two
    // racing writers cannot both pass the guard. A pre-read of the owner in a separate statement
    // would leave a window between the read and the write. RETURNING makes the result TUPLES_OK.
    //
    // #3678: the same statement advances `dispatch_seq` (no extra round trip on this synchronous
    // pre-RPC path). It is consumed on a conflicting re-record too, which only over-counts: a
    // larger sequence makes the outbox redelivery horizon trip earlier, never later. The explicit
    // `WHERE true` is the documented disambiguation of INSERT ... SELECT ... FROM ... ON CONFLICT.
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "INSERT INTO execution_tracker.command_execution "
        "(command_id, plugin, action, execution_id, owner_key, created_at) "
        "SELECT $1::text, $2::text, $3::text, $4::text, $5::text, "
        "extract(epoch FROM now())::bigint "
        "FROM (SELECT nextval('execution_tracker.dispatch_seq')) AS seq WHERE true "
        "ON CONFLICT (command_id) DO UPDATE SET "
        "execution_id = CASE WHEN EXCLUDED.execution_id = '' "
        "THEN execution_tracker.command_execution.execution_id ELSE EXCLUDED.execution_id END, "
        "created_at = EXCLUDED.created_at "
        "WHERE execution_tracker.command_execution.owner_key = '' OR EXCLUDED.owner_key = '' "
        "OR execution_tracker.command_execution.owner_key = EXCLUDED.owner_key "
        "RETURNING 1",
        std::vector<std::string>{command_id, plugin, action, execution_id, owner_key});
    if (res.status() == PGRES_TUPLES_OK && PQntuples(res.get()) == 0) {
        // The guard refused the update: the id is already recorded for a different owner. Nothing
        // was changed. The owner string is never logged (it is a username).
        if (owner_conflict)
            *owner_conflict = true;
        if (record_failure_throttle.should_warn("record_command_dispatch_owner_conflict"))
            spdlog::error("ExecutionTracker::record_command_dispatch: command_id={} is already "
                          "recorded for a different owner; the record was left unchanged and this "
                          "write was refused (first of a series; at most one log per 60 s per "
                          "cause)",
                          ::yuzu::log_id_token(command_id));
        return false;
    }
    if (res.status() != PGRES_TUPLES_OK) {
        if (record_failure_throttle.should_warn("record_command_dispatch_write_failed"))
            spdlog::error("ExecutionTracker::record_command_dispatch: write failed for "
                          "command_id={} - this command's responses will be labelled unverified "
                          "(withheld from readers without the Forensics grant) and will not "
                          "correlate to an execution_id on any replica; dispatch itself is "
                          "unaffected (first of a series; at most one log per 60 s per cause, the "
                          "write-degrade counter records every failure)",
                          command_id);
        return false;
    }
    return true;
}

std::optional<DispatchPosition> ExecutionTracker::current_dispatch_position() const {
    if (!open_)
        return std::nullopt;
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::nullopt;
    // last_value is the most recently issued value; before the first nextval() it reads 1 with
    // is_called = false, which is "none issued" = 0.
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "SELECT CASE WHEN is_called THEN last_value ELSE 0 END "
        "FROM execution_tracker.dispatch_seq",
        std::vector<std::string>{});
    if (res.status() != PGRES_TUPLES_OK || PQntuples(res.get()) == 0)
        return std::nullopt;
    const auto parsed = parse_reap_i64(col_str(res.get(), 0, 0));
    if (!parsed || *parsed < 0)
        return std::nullopt;
    // The two terms are returned SEPARATELY (dispatch_position.hpp): summing them gave a number
    // that only made sense inside the process that produced it.
    return DispatchPosition{*parsed, unrecorded_dispatches_.load(std::memory_order_relaxed)};
}

std::optional<CommandRecord>
ExecutionTracker::lookup_command_record(const std::string& command_id,
                                        std::string* degrade_reason) const {
    if (!open_)
        return std::nullopt; // not a runtime degrade -- construction already failed loudly
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        if (degrade_reason)
            *degrade_reason = "pool_exhausted";
        return std::nullopt;
    }
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "SELECT plugin, execution_id, action, owner_key FROM execution_tracker.command_execution "
        "WHERE command_id = $1",
        std::vector<std::string>{command_id});
    if (res.status() != PGRES_TUPLES_OK) {
        if (degrade_reason)
            *degrade_reason = "query_failed";
        return std::nullopt;
    }
    if (PQntuples(res.get()) == 0)
        return std::nullopt; // genuine miss -- a forged or never-issued id, or a reaped record
    return CommandRecord{col_str(res.get(), 0, 0), col_str(res.get(), 0, 1),
                         col_str(res.get(), 0, 2), col_str(res.get(), 0, 3)};
}

std::expected<CommandExecutionReapOutcome, std::string>
ExecutionTracker::reap_command_execution_mappings() {
    if (!open_)
        return std::unexpected("execution tracker not open");

    // Shape mirrors SessionStore::reap_expired (clock-guarded-retention
    // routed concern) — advisory lock as its OWN statement, one in-SQL DB
    // `now()` read reused for the cutoff/anchor-compare/anchor-update,
    // persisted+sanitised anchor, forward/backward-anomaly decline,
    // unconditional cap. This table stores seconds (matching this store's
    // own `now_epoch()` convention), not the milliseconds session_store uses
    // — a substrate-tuning difference, not a shape deviation.
    int deleted = 0;
    bool clock_anomaly = false;
    std::int64_t now_s = 0;
    std::string err;
    const bool ok = pool_.with_txn_for(kWriteTimeout, [&](PGconn* c) -> bool {
        if (pg::exec_params(c, "SELECT pg_advisory_xact_lock(hashtext('execution_tracker:reap'))",
                            std::vector<std::string>{})
                .status() != PGRES_TUPLES_OK) {
            err = "reap advisory lock failed";
            return false;
        }
        {
            pg::PgResult nr = pg::exec_params(
                c, "SELECT extract(epoch FROM now())::bigint", std::vector<std::string>{});
            if (nr.status() != PGRES_TUPLES_OK || PQntuples(nr.get()) == 0) {
                err = "reap now() read failed";
                return false;
            }
            // SANITISE the reading (clock-guarded-retention routed concern,
            // part 3): unparseable or negative is an ANOMALY, never a quiet
            // fallback to 0/silently-truncated garbage (adversarial review
            // finding, PR #3780 -- the prior unchecked `to_i64` here would
            // parse a malformed/overflowed value with no error and no
            // rejection, in direct violation of this exact standing rule).
            auto parsed_now = parse_reap_i64(col_str(nr.get(), 0, 0));
            if (!parsed_now || *parsed_now < 0) {
                spdlog::warn("ExecutionTracker::reap_command_execution_mappings declined: "
                             "unparseable or negative now() reading '{}'",
                             col_str(nr.get(), 0, 0));
                clock_anomaly = true;
                return true; // decline, anchor unchanged
            }
            now_s = *parsed_now;
        }
        pg::PgResult ar = pg::exec_params(
            c, "SELECT value FROM execution_tracker.reap_meta WHERE key = 'cmd_exec_reap_anchor'",
            std::vector<std::string>{});
        if (ar.status() != PGRES_TUPLES_OK) {
            err = "reap anchor read failed";
            return false;
        }
        const bool has_anchor = PQntuples(ar.get()) > 0;
        std::int64_t anchor = 0;
        if (has_anchor) {
            // Same sanitisation as now_s, for the SAME reason -- reap_meta
            // is a plain key/value table a bad migration, a manual repair,
            // or storage corruption can write anything into. An unparseable
            // or negative persisted anchor is an anomaly: decline this
            // pass, do NOT silently treat it as 0 (which would read as
            // "everything is stale" and mass-delete) or as any other quiet
            // fallback.
            auto parsed_anchor = parse_reap_i64(col_str(ar.get(), 0, 0));
            if (!parsed_anchor || *parsed_anchor < 0) {
                spdlog::warn("ExecutionTracker::reap_command_execution_mappings declined: "
                             "unparseable or negative persisted anchor '{}'",
                             col_str(ar.get(), 0, 0));
                clock_anomaly = true;
                return true;
            }
            anchor = *parsed_anchor;
        }
        // Overflow-safe comparison (adversarial review Blocker round 2,
        // PR #3780): `parse_reap_i64` rejects unparseable/negative values
        // but NOT an implausibly-large one that parses cleanly (e.g.
        // INT64_MAX from a bad migration/manual repair/corruption) --
        // `anchor + kMaxPlausibleSkewSecs` on such a value is signed-
        // integer-overflow UB (confirmed via UBSan). Subtracting instead
        // of adding cannot overflow: both operands are already sanitised
        // to be non-negative int64_t, so their difference always fits
        // (int64_t's negative range strictly exceeds its positive range).
        // The `now_s >= anchor` guard preserves the existing branch order
        // -- when now_s < anchor, this condition is false and control
        // falls through to the backward-anomaly check below, unchanged.
        if (has_anchor && now_s >= anchor && now_s - anchor > kMaxPlausibleSkewSecs) {
            spdlog::warn("ExecutionTracker::reap_command_execution_mappings declined: now_s {} "
                         "implausibly ahead of anchor {}",
                         now_s, anchor);
            clock_anomaly = true;
            return true; // decline, anchor unchanged
        }
        if (has_anchor && now_s < anchor) {
            spdlog::warn("ExecutionTracker::reap_command_execution_mappings declined: now_s {} "
                         "is behind anchor {} (backward clock movement or a poisoned anchor) — "
                         "not deleting under a rewound clock",
                         now_s, anchor);
            clock_anomaly = true;
            return true;
        }
        // The deleted rows are counted in SQL, not returned: at the 50,000-row cap a RETURNING
        // list would ship megabytes of ids to count them. The oldest rows go first (the index on
        // created_at feeds the subselect, so the work follows the cap, not the table). The outer
        // `created_at < cutoff` re-tests the age on the row version actually deleted: a row that
        // `record_command_dispatch` refreshed between the subselect and the delete is a live
        // dispatch, and must not be taken from under it. The ctid match alone does not keep a
        // refreshed row on every supported PostgreSQL version, so the re-test holds the rule.
        pg::PgResult dr = pg::exec_params(
            c,
            "WITH d AS (DELETE FROM execution_tracker.command_execution "
            " WHERE ctid = ANY(ARRAY(SELECT ctid FROM execution_tracker.command_execution "
            "                         WHERE created_at < $1::bigint "
            "                         ORDER BY created_at LIMIT $2::bigint)) "
            "   AND created_at < $1::bigint RETURNING 1) "
            "SELECT count(*) FROM d",
            std::vector<std::string>{std::to_string(now_s - kCmdExecutionReapWindowSecs),
                                     std::to_string(kCmdExecutionReapCap)});
        if (dr.status() != PGRES_TUPLES_OK || PQntuples(dr.get()) != 1) {
            err = std::string("reap delete failed: ") + PQerrorMessage(c);
            return false;
        }
        deleted = static_cast<int>(to_i64(col(dr.get(), 0, 0)));
        const std::int64_t new_anchor = has_anchor ? (std::max)(anchor, now_s) : now_s;
        pg::PgResult ur = pg::exec_params(
            c,
            "INSERT INTO execution_tracker.reap_meta (key, value) VALUES "
            "('cmd_exec_reap_anchor', $1) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
            std::vector<std::string>{std::to_string(new_anchor)});
        if (ur.status() != PGRES_COMMAND_OK) {
            err = "reap anchor update failed";
            return false;
        }
        return true;
    });
    if (!ok)
        return std::unexpected(err.empty() ? "reap failed" : err);
    return CommandExecutionReapOutcome{deleted, clock_anomaly};
}

namespace {
// The window and skew values are bit-identical to the command_execution sibling's
// (kCmdExecutionReapWindowSecs / kMaxPlausibleSkewSecs) and that is DELIBERATE; the CAP is
// deliberately NOT: #4990 re-decided the sibling's cap (50,000, see kCmdExecutionReapCap) because
// that table now takes a row per dispatch, while this table's volume (one row per agent state
// change) is unchanged and its 5000 is left as it was. So the two are kept together for the window
// and the skew only; the cap of each is derived from its own table's inflow. The identical window
// and skew are not a copy the clock-guarded-retention routed concern forbids: that prohibition
// (part 1) is scoped to the WOULD-WIPE implausible-ahead FLOOR, and this table takes the
// would-wipe carve-out, so it computes no such floor at all. The two tables are the same KIND of
// thing (short-lived per-execution observability feeds on the same maintenance cadence, same
// substrate, same failover/reconnect replay horizon), so their window and skew are kept equal ON
// PURPOSE and should be revisited TOGETHER, not diverged silently. Rationale for the shared
// values: 24h of durable frames comfortably covers a failover + a client-reconnect replay window
// while bounding table growth; the skew threshold is ~24x the sibling's ~3600s nominal cadence and
// absorbs scheduler jitter while still catching a genuinely wrong clock (the event_outbox reap
// itself runs on a TIGHTER ~60s cadence for volume reasons, see server.cpp, but the skew headroom
// is sized against the same worst-case inter-pass gap the sibling documents). If a future
// event-outbox-specific input (a consumer replay SLA, a failover MTTR bound) argues for a
// different value, derive it then and let the two diverge.
constexpr std::int64_t kEventOutboxReapWindowSecs = 24 * 3600;
constexpr int kEventOutboxReapCap = 5000;
constexpr std::int64_t kEventOutboxMaxPlausibleSkewSecs = 24 * 3600;
} // namespace

std::expected<EventOutboxReapOutcome, std::string> ExecutionTracker::reap_event_outbox() {
    if (!open_)
        return std::unexpected("execution tracker not open");

    // Shape mirrors reap_command_execution_mappings (which itself mirrors
    // SessionStore::reap_expired) — advisory lock as its OWN statement, one
    // in-SQL DB `now()` read reused for cutoff/anchor-compare/anchor-update,
    // persisted+sanitised anchor, forward/backward-anomaly decline, unconditional
    // cap, and the SAME two carve-outs (no would-wipe probe, no fact-set dedup).
    // Missing-anchor: PROCEED. See the header for the recorded part-(6) reasoning.
    int deleted = 0;
    bool clock_anomaly = false;
    std::int64_t now_s = 0;
    std::string err;
    const bool ok = pool_.with_txn_for(kWriteTimeout, [&](PGconn* c) -> bool {
        // NON-BLOCKING lock, DELIBERATELY diverging from the blocking
        // pg_advisory_xact_lock the command_execution sibling uses (governance
        // Gate 8 sre finding). That sibling reaps hourly, so a losing replica
        // blocking briefly is negligible; this reap runs on a ~60s cadence
        // (kEventOutboxReapEveryNTicks) on the SHARED single-threaded maintenance
        // tick, so a blocking lock would stall the whole tick (session reap, the
        // clock-integrity monitor) on every replica that loses the race, ~60x
        // more often. A skipped pass costs nothing here — another replica is
        // draining this tick, and a miss retries in ~60s, far inside the 24h
        // window — so try-and-skip is correct. Mirrors response_store's
        // tight-cadence precedent (pg_try_advisory_xact_lock + skip).
        pg::PgResult lk =
            pg::exec_params(c, "SELECT pg_try_advisory_xact_lock(hashtext('execution_tracker:outbox_reap'))",
                            std::vector<std::string>{});
        if (lk.status() != PGRES_TUPLES_OK || PQntuples(lk.get()) == 0) {
            err = "outbox reap advisory lock failed";
            return false;
        }
        if (col_str(lk.get(), 0, 0) != "t")
            return true; // another replica holds the reap lock this tick — skip (deleted 0)
        {
            pg::PgResult nr = pg::exec_params(
                c, "SELECT extract(epoch FROM now())::bigint", std::vector<std::string>{});
            if (nr.status() != PGRES_TUPLES_OK || PQntuples(nr.get()) == 0) {
                err = "outbox reap now() read failed";
                return false;
            }
            // SANITISE the reading (clock-guarded-retention routed concern part
            // 3): unparseable or negative is an ANOMALY, never a quiet fallback.
            auto parsed_now = parse_reap_i64(col_str(nr.get(), 0, 0));
            if (!parsed_now || *parsed_now < 0) {
                spdlog::warn("ExecutionTracker::reap_event_outbox declined: unparseable or "
                             "negative now() reading '{}'",
                             col_str(nr.get(), 0, 0));
                clock_anomaly = true;
                return true; // decline, anchor unchanged
            }
            now_s = *parsed_now;
        }
        pg::PgResult ar = pg::exec_params(
            c, "SELECT value FROM execution_tracker.reap_meta WHERE key = 'event_outbox_reap_anchor'",
            std::vector<std::string>{});
        if (ar.status() != PGRES_TUPLES_OK) {
            err = "outbox reap anchor read failed";
            return false;
        }
        const bool has_anchor = PQntuples(ar.get()) > 0;
        std::int64_t anchor = 0;
        if (has_anchor) {
            // Same sanitisation as now_s, for the same reason (a bad migration /
            // manual repair / corruption can write anything into reap_meta).
            auto parsed_anchor = parse_reap_i64(col_str(ar.get(), 0, 0));
            if (!parsed_anchor || *parsed_anchor < 0) {
                spdlog::warn("ExecutionTracker::reap_event_outbox declined: unparseable or "
                             "negative persisted anchor '{}'",
                             col_str(ar.get(), 0, 0));
                clock_anomaly = true;
                return true;
            }
            anchor = *parsed_anchor;
        }
        // Overflow-safe forward-skew comparison (subtract, never add — both
        // operands are sanitised non-negative int64_t, so the difference cannot
        // overflow; adding kEventOutboxMaxPlausibleSkewSecs to an INT64_MAX-ish
        // anchor would be signed-overflow UB). The `now_s >= anchor` guard
        // preserves branch order — a rewound clock falls through to the
        // backward-anomaly check below.
        if (has_anchor && now_s >= anchor && now_s - anchor > kEventOutboxMaxPlausibleSkewSecs) {
            spdlog::warn("ExecutionTracker::reap_event_outbox declined: now_s {} implausibly ahead "
                         "of anchor {}",
                         now_s, anchor);
            clock_anomaly = true;
            return true; // decline, anchor unchanged
        }
        if (has_anchor && now_s < anchor) {
            spdlog::warn("ExecutionTracker::reap_event_outbox declined: now_s {} is behind anchor "
                         "{} (backward clock movement or a poisoned anchor) — not deleting under a "
                         "rewound clock",
                         now_s, anchor);
            clock_anomaly = true;
            return true;
        }
        pg::PgResult dr = pg::exec_params(
            c,
            "DELETE FROM execution_tracker.event_outbox WHERE event_id IN "
            "(SELECT event_id FROM execution_tracker.event_outbox "
            " WHERE created_at < $1::bigint ORDER BY event_id LIMIT $2::bigint) RETURNING event_id",
            std::vector<std::string>{std::to_string(now_s - kEventOutboxReapWindowSecs),
                                     std::to_string(kEventOutboxReapCap)});
        if (dr.status() != PGRES_TUPLES_OK) {
            err = std::string("outbox reap delete failed: ") + PQerrorMessage(c);
            return false;
        }
        deleted = PQntuples(dr.get());
        const std::int64_t new_anchor = has_anchor ? (std::max)(anchor, now_s) : now_s;
        pg::PgResult ur = pg::exec_params(
            c,
            "INSERT INTO execution_tracker.reap_meta (key, value) VALUES "
            "('event_outbox_reap_anchor', $1) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
            std::vector<std::string>{std::to_string(new_anchor)});
        if (ur.status() != PGRES_COMMAND_OK) {
            err = "outbox reap anchor update failed";
            return false;
        }
        return true;
    });
    if (!ok)
        return std::unexpected(err.empty() ? "outbox reap failed" : err);
    return EventOutboxReapOutcome{deleted, clock_anomaly};
}

// ---------------------------------------------------------------------------
// #4982 Part B: the stuck-running-execution sweep
// ---------------------------------------------------------------------------

namespace {
// Substrate-tuned to `executions` — NOT copied from kCmdExecutionReapWindowSecs/
// kEventOutboxReapWindowSecs above (clock-guarded-retention part 1's "never
// copy the numbers" rule: those two size a DELETE window for a regenerable
// observability table; this sizes how long a MUTATING cancel waits before
// acting on live state). A synchronous REST/MCP dispatch resolves
// agents_targeted (or cancels) within the SAME request — normal completion is
// sub-second — so 30 minutes is generous headroom over any realistic
// in-request latency (pool contention, a slow scope resolve) while still
// surfacing a genuinely wedged row within the hour, not after a day. A
// schedule_runner/command_outbox_delivery-originated execution that is
// legitimately still being retried past this window is excluded up front by
// the outbox NOT EXISTS clause below, regardless of age, so this window only
// has to be sized for the synchronous path this sweep actually targets.
constexpr std::int64_t kStuckExecWindowSecs = 30 * 60;
constexpr int kStuckExecReapCap = 500;
// One reap pass appends up to this many outbox rows in one transaction.
static_assert(kStuckExecReapCap < kPollBatchCap,
              "the outbox poll's batch cap must exceed the largest single transaction");
// Same reasoning as kMaxPlausibleSkewSecs/kEventOutboxMaxPlausibleSkewSecs
// above: real margin over THIS sweep's own nominal cadence
// (kStuckExecReapEveryNTicks, server.cpp, ~15 minutes), not merely equal to
// it. 24h is a ~96x margin over that cadence — comfortably absorbing ordinary
// scheduler jitter while still catching a genuinely wrong clock (a jump of
// days, not minutes).
constexpr std::int64_t kStuckExecMaxPlausibleSkewSecs = 24 * 3600;

// #4982 governance Gate 2 fix (security-guardian, CRITICAL/HIGH, empirically
// reproduced): the outbox NOT EXISTS clause above excludes a row the DELIVERY
// LOOP still owns, but says nothing about a row the AGENTS themselves have
// already responded to. `update_agent_status` upserts into
// `agent_exec_status` completely independently of `agents_targeted` — a
// synchronous REST/MCP dispatch that genuinely reached N agents, got real
// responses recorded there, but whose OWN `set_agents_targeted` bookkeeping
// write failed (the exact degrade Part 1's `op=set_agents_targeted` counter
// exists to detect) sits at `agents_targeted=0` forever: `refresh_counts_once`
// only promotes to terminal when `agents_targeted > 0`
// (`exec->agents_targeted > 0 && exec->agents_responded >= exec->agents_targeted`
// above), so nothing else ever clears it. Without this clause this sweep
// force-cancels that row at the 30-minute mark regardless of how many agents
// actually succeeded — a genuinely-successful execution permanently
// mislabelled `cancelled`, with only the raw `agent_exec_status` rows left to
// contradict the parent's terminal status (reproduced against a real
// Postgres fixture: 3/3 agent successes recorded, sweep still cancels).
//
// This is why Part B's ORIGINAL scope — recovering a dispatch refused
// PRE-agent (zero agents ever reached: a degraded pre-dispatch quota check,
// zero agents matched the target scope, a dispatch exception, a lost
// create_pending race) — is narrower than "agents_targeted=0": that refusal
// case has ZERO `agent_exec_status` rows, so this clause does not exclude it;
// only a row with at least one REAL per-agent response is excluded. Leaving a
// row with a genuine response wedged (the pre-#4982 behaviour) is strictly
// safer than falsely cancelling it — there is no repair path today that
// re-derives `agents_targeted` from `agent_exec_status`, so until one exists,
// never acting on this population is correct, not merely conservative.
constexpr std::string_view kNoAgentResponseExistsClause =
    "NOT EXISTS (SELECT 1 FROM execution_tracker.agent_exec_status "
    "            WHERE execution_id = executions.id)";

// Would-wipe (clock-guarded-retention part 1) is ADOPTED here — UNLIKE this
// file's two DELETE-based siblings above, which deliberately decline it
// because their tables drain to 100% expiry as ROUTINE behaviour (every
// mapping/event is consumed or ages out on schedule, so a would-wipe verdict
// there cannot separate a true positive from ordinary drain). This sweep is
// the opposite kind of pass: its action CANCELS live, still-referenced
// execution rows — a mutation of authoritative state, not a drain of a
// regenerable aid — and a healthy fleet's running executions resolve
// agents_targeted>0 within seconds, so candidates should always be a SMALL
// minority of the running population. A pass whose candidates are a LARGE
// fraction of all currently-running executions is evidence of a systemic bug
// (e.g. a broad regression in a synchronous dispatch call site's own
// set_agents_targeted call), not a genuine backlog of stuck rows, and acting
// on that evidence risks mass-cancelling live work.
//
// Floor (20 total running executions): below it, a single legitimate stuck
// row is already a large fraction of a small population by arithmetic alone
// (1 of 3 = 33%) — the ratio is too noisy to mean anything at this scale, and
// the blast radius of proceeding anyway is at most a handful of rows, so
// proceeding is the safer default below the floor.
//
// Ratio (50%): cancelling a MINORITY of currently-running executions on the
// strength of this already-narrowly-scoped candidate query (status + age +
// outbox-exclusion) is this sweep's ordinary job; cancelling a MAJORITY is the
// "something broke fleet-wide" signal part 1 exists to catch.
//
// The denominator is the RAW total running count — deliberately NOT itself
// outbox-filtered — so a broadly-broken set_agents_targeted bug on the
// SYNCHRONOUS dispatch path (which never touches the outbox at all) still
// trips this guard; the outbox exclusion only narrows the CANDIDATE set, not
// the population it is measured against.
constexpr std::int64_t kStuckExecWouldWipeFloor = 20;
constexpr double kStuckExecWouldWipeRatio = 0.5;

// #4982 fix round 2 (Fix 1) — wedge recovery. Without this, once `now_s -
// anchor > kStuckExecMaxPlausibleSkewSecs` the primary anchor is frozen
// forever (a decline never advances it — see below), so `now_s - anchor`
// only GROWS on every later pass and the sweep declines PERMANENTLY after
// any routine >24h gap (a weekend, a DR failover, extended maintenance) with
// no recovery path short of an operator hand-editing `reap_meta`. This is
// the identical defect class `docs/clock-guarded-retention.md`'s
// `GatewayRouteStore::reap_stale_routes` entry diagnosed and fixed (PR
// #4299) — see that entry in full before touching this mechanism again.
//
// The fix here is DELIBERATELY simpler than that store's: persist the
// declined anchor VALUE and its anomaly DIRECTION (forward|backward) as
// `stuck_exec_reap_declined`. A REPEAT anomaly at the exact SAME (anchor,
// direction) — proof the gap PERSISTED across a full decline pass, not just
// one bad reading — re-anchors to the CURRENT now_s and proceeds as an
// ordinary pass (still fully would-wipe-and-cap-guarded, so a genuine
// backlog drains gradually across passes rather than being trusted all at
// once). A DIFFERENT-direction anomaly at that same frozen anchor, or the
// very first occurrence of any anomaly, still declines and arms/re-arms the
// marker against its OWN (anchor, direction) — mirroring GatewayRouteStore's
// own "direction-keyed, not anchor-value-alone" fix (its round-2 defect: a
// value-only match let an unrelated different-direction anomaly free-ride a
// frozen anchor and recover against a corrupted reading).
//
// DELIBERATELY OMITTED: GatewayRouteStore's third marker field,
// `first_now_ms` (the reading the anomaly was FIRST observed at), which
// bounds recovery to a real-time-plausible PERSISTENCE INTERVAL rather than
// a bare (anchor, direction) match — without it, an ε-later second-replica
// pass reading the SAME frozen marker recovers with zero persistence
// evidence (that store's own round-4 fix). That gap is real in general, but
// judged SAFE to omit for THIS sweep specifically: a too-eager recovery here
// can only feed a still-corrupted `now_s` into the SAME would-wipe ratio
// guard and the SAME unconditional per-pass cap this sweep already carries
// — a spuriously-huge cutoff makes candidates a LARGE fraction of all
// running executions (the would-wipe guard's own job) rather than a
// targeted, silent mass-cancel, and the blast radius is additionally capped
// at kStuckExecReapCap atomically-rechecked rows, each individually
// re-verified against LIVE state at cancel time (Fix 2/3, below) — never a
// bare cutoff-matched DELETE/UPDATE the way GatewayRouteStore's
// route-tombstone sweep is.
//
// #4982 round 3 correction: "even below the would-wipe floor" used to be part
// of that safety-net claim, and it was WRONG — the floor (kStuckExecWouldWipeFloor,
// below) exists specifically to skip the ratio check on a small running
// population, so on a fleet with FEWER running executions than the floor, a
// corrupted recovered `now_s` could make its ENTIRE running population look
// stuck with nothing to decline the pass — the per-pass cap does not help
// here, since the affected population is already smaller than the cap. The
// fix: the would-wipe floor is now BYPASSED specifically on a recovery pass
// (see `recovering_from_clock_anomaly` below) — a recovered reading is, by
// definition, one this sweep has already judged untrustworthy once, so the
// small-population noise-floor reasoning that justifies skipping the ratio
// check on an ORDINARY clean pass does not apply to it. The ratio check
// itself is unchanged (still 50%), so the bound this omission now rests on is
// "at most a minority of the running population, of any size, per recovery
// pass" — matching what an ABOVE-floor ordinary pass already guarantees.
// GatewayRouteStore has neither this safety net nor the per-pass cap for its
// own sweeps, which is why ITS omission of `first_now_ms` was genuinely
// unsafe. If a future change ever removes any of these safety nets here, this
// omission must be re-examined against the same reasoning GatewayRouteStore's
// own entry in docs/clock-guarded-retention.md records.
struct StuckExecDeclinedMarker {
    std::int64_t anchor{0};
    std::string direction; ///< "forward" | "backward"
};

// Parses "<anchor>:<direction>" — exactly one colon, direction one of the two
// literal tokens, anchor a valid non-negative `parse_reap_i64`. Any other
// shape (absent row, garbled value, an unrecognised direction, a negative or
// unparseable anchor half) is treated as "no prior decline" — always safe,
// since every call site re-arms in this same format and declines once more
// rather than granting an unearned recovery (mirrors
// gateway_route_reap_rules.hpp's `parse_declined_marker` mixed-version-safe
// contract, at this sweep's own simpler two-field width).
std::optional<StuckExecDeclinedMarker> parse_stuck_exec_declined_marker(const std::string& val) {
    const auto colon = val.find(':');
    if (colon == std::string::npos || val.find(':', colon + 1) != std::string::npos)
        return std::nullopt; // zero or 2+ colons — not this sweep's own format
    const std::string direction = val.substr(colon + 1);
    if (direction != "forward" && direction != "backward")
        return std::nullopt;
    auto anchor = parse_reap_i64(val.substr(0, colon));
    if (!anchor || *anchor < 0)
        return std::nullopt;
    return StuckExecDeclinedMarker{*anchor, direction};
}
} // namespace

std::expected<StuckExecutionReapOutcome, std::string>
ExecutionTracker::reap_stuck_running_executions() {
    if (!open_)
        return std::unexpected("execution tracker not open");

    bool clock_anomaly = false;
    bool would_wipe = false;
    bool capped = false;  // governance Gate 3 fix (sre): true iff candidate_count exceeded
                          // kStuckExecReapCap on an accepted pass — see StuckExecutionReapOutcome's
                          // own doc comment.
    bool skipped = false; // governance Gate 3 fix (sre): true iff another replica held the
                          // advisory lock this tick — see StuckExecutionReapOutcome's own doc
                          // comment.
    // #4982 round 3: true only for a pass that fell through via the wedge-
    // recovery branch below (a persisted skew anomaly that repeated across a
    // full decline pass) — its `now_s` is a reading this sweep has already
    // judged untrustworthy once, so the ordinary would-wipe FLOOR (sized for
    // a small population under a TRUSTED clock) must not shield it; see the
    // would-wipe check below and the `DELIBERATELY OMITTED` comment above
    // `StuckExecDeclinedMarker`.
    //
    // #4982 round 5 — known, accepted, documented residual (both round-4
    // adversarial reviewers, graded MEDIUM/non-blocking, a pre-existing gap
    // this branch narrows rather than introduces): this flag's floor-bypass
    // is scoped to ONLY the recovery pass itself, i.e. the ONE pass where it
    // is set `true`. A persistent, multi-pass corrupt clock on a
    // below-floor fleet re-enters the floor's ordinary ratio-skip on the
    // very NEXT pass after recovery (that pass reads `recovering_from_clock_
    // anomaly == false` again, since the marker was already cleared), so a
    // second bad reading immediately following a recovered one is not
    // covered by this bypass. The fully-robust fix — a `GatewayRouteStore`-
    // style persisted `first_now_ms` distrust window spanning MULTIPLE
    // passes, not just the one that recovers — is a larger, separate piece
    // of work; worth a dedicated follow-up issue, not a silent gap. See
    // `docs/clock-guarded-retention.md`'s own entry for this sweep for the
    // matching note.
    bool recovering_from_clock_anomaly = false;
    std::vector<std::string> candidate_ids;
    std::vector<std::string> confirmed_ids; // #4982 fix round 2: RETURNING-confirmed cancels
    bool should_publish = false;
    nlohmann::json payload;
    payload["status"] = "cancelled";
    std::int64_t now_s = 0;
    std::string err;
    const bool ok = with_outbox_txn([&](PGconn* c, std::string& outbox_xid) -> bool {
        // #4982 fix round 2 (Fix 2/3): NON-BLOCKING lock — was a blocking
        // pg_advisory_xact_lock before this fix. The redesign below moves the
        // ENTIRE claim+mutate sequence (candidate select, would-wipe check,
        // and the atomic cancel UPDATE) inside THIS ONE transaction, so a
        // blocking lock here would now stall a losing replica's WHOLE
        // maintenance tick (session reap, the clock-integrity monitor, every
        // other pass sharing result_set_maint_thread_) for as long as the
        // holder's full pass takes, not just a lock probe — exactly the
        // reasoning this file's own reap_event_outbox sibling already uses
        // for the same tick-sharing reason (see its own comment above). A
        // skipped pass costs nothing: this sweep's own candidates are, by
        // construction, already at least kStuckExecWindowSecs stuck, so
        // losing one ~15-minute tick to another replica is invisible against
        // that window.
        pg::PgResult lk = pg::exec_params(
            c, "SELECT pg_try_advisory_xact_lock(hashtext('execution_tracker:stuck_exec_reap'))",
            std::vector<std::string>{});
        if (lk.status() != PGRES_TUPLES_OK || PQntuples(lk.get()) == 0) {
            err = "stuck-exec reap advisory lock failed";
            return false;
        }
        if (col_str(lk.get(), 0, 0) != "t") {
            skipped = true;
            return true; // another replica is sweeping this tick — skip (no candidates touched)
        }
        {
            pg::PgResult nr = pg::exec_params(
                c, "SELECT extract(epoch FROM now())::bigint", std::vector<std::string>{});
            if (nr.status() != PGRES_TUPLES_OK || PQntuples(nr.get()) == 0) {
                err = "stuck-exec reap now() read failed";
                return false;
            }
            // SANITISE the reading (clock-guarded-retention part 3): unparseable
            // or negative is an ANOMALY, never a quiet fallback.
            auto parsed_now = parse_reap_i64(col_str(nr.get(), 0, 0));
            if (!parsed_now || *parsed_now < 0) {
                spdlog::warn("ExecutionTracker::reap_stuck_running_executions declined: "
                             "unparseable or negative now() reading '{}'",
                             col_str(nr.get(), 0, 0));
                clock_anomaly = true;
                return true; // decline, anchor unchanged
            }
            now_s = *parsed_now;
        }
        pg::PgResult ar = pg::exec_params(
            c, "SELECT value FROM execution_tracker.reap_meta WHERE key = 'stuck_exec_reap_anchor'",
            std::vector<std::string>{});
        if (ar.status() != PGRES_TUPLES_OK) {
            err = "stuck-exec reap anchor read failed";
            return false;
        }
        const bool has_anchor = PQntuples(ar.get()) > 0;
        std::int64_t anchor = 0;
        if (has_anchor) {
            auto parsed_anchor = parse_reap_i64(col_str(ar.get(), 0, 0));
            if (!parsed_anchor || *parsed_anchor < 0) {
                // SELF-HEAL a corrupt/tampered PERSISTED anchor (mirrors
                // GatewayRouteStore's identical corrupt-anchor branch,
                // gateway_route_reap_rules.hpp): re-anchor to THIS pass's own
                // already-sanitised now_s and clear any stale skew marker
                // (recorded against the now-discarded anchor), declining only
                // this one pass. Without this repair, an unparseable or
                // negative persisted value would take this branch on EVERY
                // future pass with no way out — the skew-recovery logic below
                // can never reach it, since control returns before the marker
                // is read. Do NOT drain-on-repeat: a garbage anchor is not
                // evidence of genuine elapsed downtime the way a persisting
                // skew is, so this pass still declines the actual sweep.
                spdlog::warn("ExecutionTracker::reap_stuck_running_executions declined: "
                             "unparseable or negative persisted anchor '{}' — re-anchoring to "
                             "now_s={}",
                             col_str(ar.get(), 0, 0), now_s);
                clock_anomaly = true;
                pg::PgResult dr = pg::exec_params(
                    c,
                    "DELETE FROM execution_tracker.reap_meta WHERE key = "
                    "'stuck_exec_reap_declined'",
                    std::vector<std::string>{});
                if (dr.status() != PGRES_COMMAND_OK) {
                    err = "stuck-exec reap declined-marker clear failed";
                    return false;
                }
                pg::PgResult ur = pg::exec_params(
                    c,
                    "INSERT INTO execution_tracker.reap_meta (key, value) VALUES "
                    "('stuck_exec_reap_anchor', $1) ON CONFLICT (key) DO UPDATE SET value = "
                    "EXCLUDED.value",
                    std::vector<std::string>{std::to_string(now_s)});
                if (ur.status() != PGRES_COMMAND_OK) {
                    err = "stuck-exec reap anchor update failed";
                    return false;
                }
                return true; // decline only this pass, anchor now repaired
            }
            anchor = *parsed_anchor;
        }
        // Overflow-safe forward-skew comparison — same reasoning as the two
        // siblings above (subtract, never add, on already-sanitised
        // non-negative operands).
        const bool forward_skew =
            has_anchor && now_s >= anchor && now_s - anchor > kStuckExecMaxPlausibleSkewSecs;
        const bool backward_skew = has_anchor && now_s < anchor;

        if (forward_skew || backward_skew) {
            const std::string direction = forward_skew ? "forward" : "backward";

            // #4982 fix round 2 (Fix 1): has this EXACT anomaly (same frozen
            // anchor, same direction) already declined a full prior pass? If
            // so, the gap PERSISTED (not just one bad reading) — recover. See
            // the wedge-recovery design comment above StuckExecDeclinedMarker.
            pg::PgResult mr = pg::exec_params(
                c,
                "SELECT value FROM execution_tracker.reap_meta WHERE key = "
                "'stuck_exec_reap_declined'",
                std::vector<std::string>{});
            if (mr.status() != PGRES_TUPLES_OK) {
                err = "stuck-exec reap declined-marker read failed";
                return false;
            }
            std::optional<StuckExecDeclinedMarker> declined;
            if (PQntuples(mr.get()) > 0)
                declined = parse_stuck_exec_declined_marker(col_str(mr.get(), 0, 0));

            if (declined && declined->anchor == anchor && declined->direction == direction) {
                // RECOVER: clear the marker and re-anchor UNCONDITIONALLY to
                // now_s (never max(anchor, now_s), which would leave a
                // forward-skew-poisoned anchor stuck forever) — then fall
                // through to the ordinary would-wipe/candidate/cancel logic
                // below using this now_s, exactly like any accepted pass.
                // #4982 round 3: flag this pass so the would-wipe check below
                // does NOT exempt it from the floor — see that flag's own doc
                // comment and the `DELIBERATELY OMITTED` note above
                // `StuckExecDeclinedMarker`.
                recovering_from_clock_anomaly = true;
                spdlog::warn(
                    "ExecutionTracker::reap_stuck_running_executions recovering: a {}-skew "
                    "anomaly persisted across a full decline pass (anchor={}, now_s={}) — "
                    "treating as genuine elapsed time and running this pass now",
                    direction, anchor, now_s);
                pg::PgResult dr = pg::exec_params(
                    c,
                    "DELETE FROM execution_tracker.reap_meta WHERE key = "
                    "'stuck_exec_reap_declined'",
                    std::vector<std::string>{});
                if (dr.status() != PGRES_COMMAND_OK) {
                    err = "stuck-exec reap declined-marker clear failed";
                    return false;
                }
                pg::PgResult ur = pg::exec_params(
                    c,
                    "INSERT INTO execution_tracker.reap_meta (key, value) VALUES "
                    "('stuck_exec_reap_anchor', $1) ON CONFLICT (key) DO UPDATE SET value = "
                    "EXCLUDED.value",
                    std::vector<std::string>{std::to_string(now_s)});
                if (ur.status() != PGRES_COMMAND_OK) {
                    err = "stuck-exec reap anchor update failed";
                    return false;
                }
                // fall through to the would-wipe/candidate logic below —
                // deliberately NOT a `return true` here.
            } else {
                // Decline-once: a DIFFERENT-direction anomaly at this frozen
                // anchor, or the first occurrence of any anomaly. Arm/re-arm
                // the marker against THIS pass's own (anchor, direction) and
                // leave the primary anchor untouched (a decline never
                // advances it, so an identical repeat presents the same
                // frozen pair next pass).
                spdlog::warn("ExecutionTracker::reap_stuck_running_executions declined: now_s {} "
                             "implausible against anchor {} ({}-skew)",
                             now_s, anchor, direction);
                clock_anomaly = true;
                pg::PgResult ar2 = pg::exec_params(
                    c,
                    "INSERT INTO execution_tracker.reap_meta (key, value) VALUES "
                    "('stuck_exec_reap_declined', $1) ON CONFLICT (key) DO UPDATE SET value = "
                    "EXCLUDED.value",
                    std::vector<std::string>{std::to_string(anchor) + ":" + direction});
                if (ar2.status() != PGRES_COMMAND_OK) {
                    err = "stuck-exec reap declined-marker arm failed";
                    return false;
                }
                return true; // decline, anchor unchanged
            }
        } else {
            // Clean pass (no skew): advance the anchor as before, and clear
            // any stale declined-marker an EARLIER, now-superseded anomaly
            // left armed — every accepted pass clears it, so a later,
            // unrelated anomaly is judged fresh rather than free-riding a
            // stale recovery identity (matches GatewayRouteStore's "every
            // lock-holding pass that commits writes the marker" rule, at
            // this sweep's own simpler two-outcome width: clear or arm).
            pg::PgResult dr = pg::exec_params(
                c,
                "DELETE FROM execution_tracker.reap_meta WHERE key = 'stuck_exec_reap_declined'",
                std::vector<std::string>{});
            if (dr.status() != PGRES_COMMAND_OK) {
                err = "stuck-exec reap declined-marker clear failed";
                return false;
            }
            // Clock accepted — advance the anchor now, regardless of the
            // would-wipe verdict computed below: the anchor's sole job is to
            // detect a BAD CLOCK, which this reading is not. A would-wipe
            // decline is an orthogonal, population-based decision about
            // whether to ACT, not a statement about the clock.
            const std::int64_t new_anchor = has_anchor ? (std::max)(anchor, now_s) : now_s;
            pg::PgResult ur = pg::exec_params(
                c,
                "INSERT INTO execution_tracker.reap_meta (key, value) VALUES "
                "('stuck_exec_reap_anchor', $1) ON CONFLICT (key) DO UPDATE SET value = "
                "EXCLUDED.value",
                std::vector<std::string>{std::to_string(new_anchor)});
            if (ur.status() != PGRES_COMMAND_OK) {
                err = "stuck-exec reap anchor update failed";
                return false;
            }
        }

        // RAW total running population — deliberately NOT outbox-filtered
        // (see kStuckExecWouldWipeRatio's doc comment above): the would-wipe
        // guard must also catch a broadly-broken set_agents_targeted bug on
        // the SYNCHRONOUS dispatch path, which never touches the outbox at
        // all.
        pg::PgResult tr = pg::exec_params(
            c, "SELECT count(*) FROM execution_tracker.executions WHERE status = 'running'",
            std::vector<std::string>{});
        if (tr.status() != PGRES_TUPLES_OK || PQntuples(tr.get()) == 0) {
            err = "stuck-exec reap total-running read failed";
            return false;
        }
        const std::int64_t total_running = to_i64(col(tr.get(), 0, 0));

        // Candidate population (uncapped COUNT, to decide would-wipe before
        // ever selecting rows to act on). The outbox NOT EXISTS clause
        // excludes any execution_id the delivery loop is still actively
        // retrying — command_outbox_store.outbox's `state` CHECK constraint
        // is `IN ('pending','sent','failed')` and its delivery loop
        // (command_outbox_delivery.cpp) never introduces a fourth transient/
        // claimed state: a row stays 'pending' for its whole in-tick
        // processing and only ever leaves it via mark_sent/mark_failed, or is
        // rescheduled back to 'pending' with backoff. 'pending' is therefore
        // the sole "still owned by the delivery loop" value.
        //
        // #4982 round 5: this predicate is a cross-schema reference to a
        // sibling store's table, so per ADR-0012 §3 the SCHEMA-QUALIFIED
        // fragment itself is owned by `CommandDeliveryFinalizationOwner`
        // (command_delivery_finalization_owner.hpp), not hand-written here —
        // this file no longer spells out `command_outbox_store.outbox`
        // directly, and the three call sites in this function that need this
        // predicate share ONE symbol instead of three copies that had to stay
        // byte-identical by hand. This query still issues the SQL on ITS OWN
        // connection/transaction (never the owner's) — see that header's own
        // doc comment on `kPendingOutboxNotExistsClause` for why an
        // owner-executed read is not safe to substitute here: this predicate
        // must be evaluated inside THIS sweep's own single transaction,
        // atomically with its advisory lock and (further down) its own
        // atomic recheck-and-cancel UPDATE. Safe to reference cross-schema
        // because CommandOutboxStore's own construction is fail-closed at
        // boot (server.cpp refuses to start if its schema migration fails),
        // so the schema is guaranteed present whenever this sweep runs. A
        // query failure against it (permissions, a dropped schema, any other
        // fault) flows through the SAME degrade path as every other query
        // failure in this transaction — no special case.
        const std::string cutoff = std::to_string(now_s - kStuckExecWindowSecs);
        const std::string candidate_count_sql =
            "SELECT count(*) FROM execution_tracker.executions "
            "WHERE status = 'running' AND agents_targeted = 0 AND dispatched_at < $1::bigint "
            "AND " +
            std::string(CommandDeliveryFinalizationOwner::kPendingOutboxNotExistsClause) +
            " AND " + std::string(kNoAgentResponseExistsClause);
        pg::PgResult cr =
            pg::exec_params(c, candidate_count_sql.c_str(), std::vector<std::string>{cutoff});
        if (cr.status() != PGRES_TUPLES_OK || PQntuples(cr.get()) == 0) {
            err = "stuck-exec reap candidate-count read failed";
            return false;
        }
        const std::int64_t candidate_count = to_i64(col(cr.get(), 0, 0));

        if (candidate_count == 0)
            return true; // nothing to do this pass

        // #4982 round 3: the floor below is sized to skip a noisy ratio on a
        // small population under a TRUSTED clock reading — a recovery pass's
        // `now_s` is, by construction, a reading this sweep already judged
        // untrustworthy once, so the floor is BYPASSED for it (the ratio
        // check below still applies, unconditionally, bounding the blast
        // radius to a minority of the running population either way; see the
        // `recovering_from_clock_anomaly` flag's own doc comment above and
        // the `DELIBERATELY OMITTED` note above `StuckExecDeclinedMarker`).
        // `candidate_count > 0` here (the `candidate_count == 0` early-return
        // above already excluded 0), and candidates are always <= total_running,
        // so `total_running > 0` whenever this branch is reached — no
        // division-by-zero risk from bypassing the floor.
        if ((recovering_from_clock_anomaly || total_running >= kStuckExecWouldWipeFloor) &&
            static_cast<double>(candidate_count) / static_cast<double>(total_running) >
                kStuckExecWouldWipeRatio) {
            spdlog::warn("ExecutionTracker::reap_stuck_running_executions declined to act: {} of "
                         "{} running executions ({:.0f}%) look stuck — likely a systemic "
                         "bookkeeping bug, not a genuine backlog; declining to mass-cancel",
                         candidate_count, total_running,
                         100.0 * static_cast<double>(candidate_count) /
                             static_cast<double>(total_running));
            would_wipe = true;
            return true; // decline to act; anchor already advanced above
        }

        // governance Gate 3 fix (sre, SHOULD): this true, uncapped backlog
        // size was previously computed for the would-wipe ratio check alone
        // and then discarded — a sustained failure storm producing MORE than
        // kStuckExecReapCap new stuck rows per cadence, but still under the
        // 50%-of-running-population would_wipe ratio, looked identical to a
        // healthy, fully-draining reaper (cancelled==cap every pass) with no
        // signal anywhere that the real backlog was flat or growing. Zero
        // extra query cost — candidate_count is already in hand. The
        // assignment itself is deliberately BELOW the candidate-select's own
        // empty-check below (governance Gate 8 re-review, sre NICE finding),
        // not right here where candidate_count is first read: `capped` means
        // "this pass ACTED but didn't fully drain" — if candidate_count>0
        // raced down to 0 by the time of the SELECT (the exact race the
        // early-return below already names), this pass does NOT act, and
        // `capped=true` paired with `cancelled=0` would contradict its own
        // meaning. `would_wipe`'s own early return above still guarantees
        // `capped`/`would_wipe` mutual exclusivity either way.

        // #4982 round 5: same shared owner-defined predicate as the candidate
        // count above — see that call site's comment.
        const std::string candidate_select_sql =
            "SELECT id FROM execution_tracker.executions "
            "WHERE status = 'running' AND agents_targeted = 0 AND dispatched_at < $1::bigint "
            "AND " +
            std::string(CommandDeliveryFinalizationOwner::kPendingOutboxNotExistsClause) +
            " AND " + std::string(kNoAgentResponseExistsClause) +
            " ORDER BY dispatched_at ASC LIMIT $2::bigint";
        pg::PgResult ids =
            pg::exec_params(c, candidate_select_sql.c_str(),
                            std::vector<std::string>{cutoff, std::to_string(kStuckExecReapCap)});
        if (ids.status() != PGRES_TUPLES_OK) {
            err = "stuck-exec reap candidate-select failed";
            return false;
        }
        const int rows = PQntuples(ids.get());
        candidate_ids.reserve(static_cast<std::size_t>(rows));
        for (int i = 0; i < rows; ++i)
            candidate_ids.push_back(col_str(ids.get(), i, 0));
        if (candidate_ids.empty())
            return true; // candidate_count>0 above raced down to 0 in-transaction; nothing to do
        capped = candidate_count > kStuckExecReapCap;

        // #4982 fix round 2 (Fix 2/3): the ATOMIC cancel. The former design
        // selected candidates HERE, inside the lock, then cancelled each one
        // via a separate mark_cancelled() call AFTER this transaction
        // committed and the lock released — a window in which (a) a
        // candidate could receive a genuine dispatch (agents_targeted set >
        // 0) between the select and the cancel, which mark_cancelled's own
        // guard (status NOT IN (terminal)) does not check for, force-
        // cancelling a live, still-executing command with no kill RPC ever
        // sent; and (b) two replicas could each acquire the lock in
        // sequence, each select an overlapping candidate set (since neither
        // had yet mutated anything while holding it), and both proceed to
        // cancel — exceeding the declared cap fleet-wide per cadence and
        // breaching this sweep's ReplicaSafe/single-writer classification in
        // background_jobs.hpp.
        //
        // The fix: re-check the FULL candidate predicate (not just
        // mark_cancelled's terminal-status guard) in ONE atomic UPDATE, in
        // THIS SAME lock-held transaction. `RETURNING id` reports exactly
        // which rows actually transitioned — a row that no longer matches
        // (dispatched in the interim, its outbox entry went pending, or
        // anything else changed) is silently excluded, which is CORRECT: it
        // was never eligible at the moment of the actual mutation, only at
        // the moment of an earlier, now-stale SELECT. Under Postgres READ
        // COMMITTED, a concurrent writer that commits a CHANGE TO THIS ROW
        // ITSELF before this UPDATE reaches it is seen fresh via EvalPlanQual
        // the instant the row lock is released — the TARGET row's own
        // columns (status, agents_targeted) cannot slip through. The two
        // NOT EXISTS subqueries (outbox, agent_exec_status) are NOT
        // re-evaluated the same way: they run against THIS statement's own
        // snapshot, taken when the UPDATE started. A writer that inserts the
        // first agent_exec_status row for this execution_id in a transaction
        // that ALSO takes this row's lock (so our UPDATE blocks on it, not on
        // the subquery) and commits before we reach it is NOT guaranteed
        // visible to the subquery once we proceed — reproduced on PostgreSQL
        // 18 across independent runs (PR #5226 review round 2, Doomgoose).
        // The window is narrow (it needs that specific lock interleaving, not
        // an ordinary commit-before-we-start race) and nothing downstream
        // trusts it being closed for correctness beyond "don't force-cancel a
        // genuinely-dispatched execution" — but it is not fully closed. This
        // also makes the pass genuinely single-writer: a second replica
        // cannot begin its own pass (the advisory lock above) until this
        // ENTIRE claim+mutate sequence commits, so the row cap is an honest
        // per-pass bound, never fleet-wide-exceedable.
        //
        // "FULL candidate predicate" here deliberately omits the SELECT's
        // `dispatched_at < cutoff` clause — safe because `dispatched_at` is
        // write-once (never mutated after `create_execution`) and both
        // statements run inside this ONE transaction against the SAME
        // `cutoff`, so re-evaluating it could never change the answer.
        //
        // #4982 round 3: this predicate's `agents_targeted = 0` re-check is
        // COMPLETE against the intra-pass TOCTOU it was built to close
        // (fix round 2) ONLY because `CommandOutboxStore::mark_sent` and
        // `ExecutionTracker::set_agents_targeted` can no longer be observed
        // as two independently-committed halves for a genuine dispatch — a
        // reaper pass landing between those two commits used to see
        // `state='sent'` (excluded by the outbox NOT EXISTS clause) with
        // `agents_targeted` still 0 (matching this predicate), i.e. a false
        // candidate for a command that was, in truth, still being delivered.
        // `CommandOutboxStore::mark_sent_with_target` (now delegating to
        // `CommandDeliveryFinalizationOwner::mark_sent_with_target`, #4982
        // round 5) closes that upstream race by committing both writes
        // atomically — see its own doc comment. Do not reintroduce a call
        // site that writes the outbox `sent` transition and `agents_targeted`
        // as two separate statements; this predicate's completeness depends
        // on there being no such window.
        //
        // #4982 round 5: same shared owner-defined predicate as the two call
        // sites above — this occurrence is the MOST load-bearing of the
        // three, since it is re-evaluated ATOMICALLY, in this same UPDATE,
        // at cancel time (round 2/3's TOCTOU close) — see
        // `kPendingOutboxNotExistsClause`'s own doc comment for why that
        // requires this query to keep issuing the SQL on THIS transaction's
        // own connection rather than delegating execution to the owner.
        //
        // #4982 governance Gate 2 fix (security-guardian): `kNoAgentResponseExistsClause`
        // is re-evaluated here too, for the same reason — a row that picked up
        // its FIRST `agent_exec_status` response in the interval between the
        // candidate SELECT and this UPDATE must be excluded at mutation time,
        // not just at selection time, or this atomic re-check closes the
        // outbox-race TOCTOU while reopening the identical shape for a genuine
        // agent response landing in that same window.
        std::vector<std::string_view> sv(candidate_ids.begin(), candidate_ids.end());
        const std::string atomic_cancel_sql =
            "UPDATE execution_tracker.executions SET status = 'cancelled', completed_at = $1 "
            "WHERE id = ANY($2::text[]) AND status = 'running' AND agents_targeted = 0 "
            "AND " +
            std::string(CommandDeliveryFinalizationOwner::kPendingOutboxNotExistsClause) +
            " AND " + std::string(kNoAgentResponseExistsClause) + " RETURNING id";
        pg::PgResult upd = pg::exec_params(
            c, atomic_cancel_sql.c_str(),
            std::vector<std::string>{std::to_string(now_epoch()), pg::to_text_array(sv)});
        if (upd.status() != PGRES_TUPLES_OK) {
            err = "stuck-exec reap atomic cancel failed";
            return false;
        }
        const int confirmed_rows = PQntuples(upd.get());
        confirmed_ids.reserve(static_cast<std::size_t>(confirmed_rows));
        for (int i = 0; i < confirmed_rows; ++i)
            confirmed_ids.push_back(col_str(upd.get(), i, 0));

        // Durable event append, ONE per confirmed row, in THIS SAME
        // transaction — matches mark_cancelled's own coupling (ADR-2002 §5
        // invariant 1: the state write and its event commit atomically). If
        // ANY append fails, the WHOLE transaction rolls back — nothing this
        // pass cancels commits without its paired event — rather than leave
        // some rows durably cancelled with no event; this pass is simply
        // retried in full next tick, since nothing here is durable yet.
        for (const auto& id : confirmed_ids) {
            if (!append_event_outbox(c, id, "execution-completed", payload.dump(),
                                     /*is_terminal=*/true, replica_id_, outbox_xid)) {
                err = "stuck-exec reap event-outbox append failed for execution_id=" + id;
                return false;
            }
        }
        if (event_bus_ && !confirmed_ids.empty())
            should_publish = true;
        return true;
    }); // transaction committed / lease released here — publish below runs lease-free.
    if (!ok)
        return std::unexpected(err.empty() ? "stuck-exec reap failed" : err);

    StuckExecutionReapOutcome out;
    out.clock_anomaly = clock_anomaly;
    out.would_wipe = would_wipe;
    out.capped = capped;
    out.skipped = skipped;
    out.cancelled = static_cast<int>(confirmed_ids.size());
    out.cancelled_ids = confirmed_ids;
    out.not_cancelled = static_cast<int>(candidate_ids.size() - confirmed_ids.size());

    // #4982 fix round 2 (Fix 6): a bounded per-pass log naming exactly which
    // execution_ids were cancelled — bounded by the SAME kStuckExecReapCap
    // that bounds confirmed_ids, so no unbounded log-volume risk.
    if (!confirmed_ids.empty()) {
        std::string joined;
        for (std::size_t i = 0; i < confirmed_ids.size(); ++i) {
            if (i)
                joined += ", ";
            joined += confirmed_ids[i];
        }
        spdlog::info("ExecutionTracker::reap_stuck_running_executions: cancelled {} stuck "
                     "execution(s) this pass: {}",
                     confirmed_ids.size(), joined);
    }
    if (out.not_cancelled > 0) {
        std::string joined;
        for (const auto& id : candidate_ids) {
            if (std::find(confirmed_ids.begin(), confirmed_ids.end(), id) ==
                confirmed_ids.end()) {
                if (!joined.empty())
                    joined += ", ";
                joined += id;
            }
        }
        spdlog::warn("ExecutionTracker::reap_stuck_running_executions: {} candidate(s) selected "
                     "this pass were NOT cancelled — the atomic recheck found they no longer "
                     "matched at cancel time (a genuine dispatch landed, the outbox went "
                     "pending, or the row otherwise transitioned): {} — retried next pass if "
                     "still genuinely stuck",
                     out.not_cancelled, joined);
    }

    // Snapshot-and-release (mark_cancelled's own shape): publish OUTSIDE the
    // transaction, lease-free, once per confirmed id, with the SAME event
    // shape mark_cancelled's own cancel path publishes.
    if (should_publish) {
        for (const auto& id : confirmed_ids)
            event_bus_->publish(id, "execution-completed", payload.dump(), /*is_terminal=*/true);
    }
    return out;
}

namespace {

/// #3844: whether a LATE "agent-transition" payload is a device's OWN final result that the
/// database still stores: status, exit code, completion time, plugin result status and error
/// text (the stored text, or its reduced Forensics form). A stored delivery failure that the
/// server or gateway made up (`server_outcome` set) never qualifies, because the device's
/// answer may still replace it; a device's own final result is never replaced. False also for
/// a non-final status and for a payload that cannot be read. Only a failed query is an error.
std::expected<bool, std::string> late_result_is_current(PGconn* conn,
                                                        const std::string& execution_id,
                                                        const std::string& data) {
    const auto payload = nlohmann::json::parse(data, nullptr, false);
    if (!payload.is_object())
        return false;
    const auto agent = payload.find("agent_id");
    const auto status = payload.find("status");
    const auto exit_code = payload.find("exit_code");
    const auto completed_at = payload.find("completed_at");
    if (agent == payload.end() || !agent->is_string() || status == payload.end() ||
        !status->is_string() || !is_agent_final(status->get_ref<const std::string&>()) ||
        exit_code == payload.end() || !exit_code->is_number_integer() ||
        completed_at == payload.end() || !completed_at->is_number_integer())
        return false;
    // Written into the payload only when non-zero.
    std::int64_t plugin_status = 0;
    if (const auto it = payload.find("plugin_result_status"); it != payload.end()) {
        if (!it->is_number_integer())
            return false;
        plugin_status = it->get<std::int64_t>();
    }
    // Written into the payload only when non-empty.
    std::string error_detail;
    if (const auto it = payload.find("error_detail"); it != payload.end()) {
        if (!it->is_string())
            return false;
        error_detail = it->get<std::string>();
    }
    pg::PgResult res = pg::exec_params(
        conn,
        "SELECT error_detail FROM execution_tracker.agent_exec_status "
        "WHERE execution_id = $1 AND agent_id = $2 AND status = $3 AND exit_code = $4::bigint "
        "  AND completed_at = $5::bigint AND plugin_result_status = $6::bigint "
        "  AND server_outcome = ''",
        std::vector<std::string>{execution_id, agent->get<std::string>(),
                                 status->get<std::string>(),
                                 std::to_string(exit_code->get<std::int64_t>()),
                                 std::to_string(completed_at->get<std::int64_t>()),
                                 std::to_string(plugin_status)});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(std::string("event_outbox unconfirmed device result: ") +
                               PQerrorMessage(conn));
    if (PQntuples(res.get()) == 0)
        return false;
    // Compared here, not in SQL: the payload may hold the reduced form of the stored text.
    const std::string stored = col_str(res.get(), 0, 0);
    return stored == error_detail || sanitize_forensics_error_detail(stored) == error_detail;
}

/// #3844: `data` (a LATE completion payload) without the run counts it carries. A device
/// answer after the finish can move them, and any count sent late can arrive after a newer
/// one. A payload that carries no count (cancel, reap) or cannot be read is returned as
/// written.
std::string without_run_counts(std::string data) {
    auto payload = nlohmann::json::parse(data, nullptr, false);
    if (!payload.is_object())
        return data;
    std::size_t removed = 0;
    for (const char* name :
         {"agents_targeted", "agents_responded", "agents_success", "agents_failure"})
        removed += payload.erase(name);
    if (removed == 0)
        return data;
    return payload.dump();
}

} // namespace

// HA WS-2a-2 (ADR-2002 §5): the cross-replica delivery poll. Reference: the
// enterprise-architect design review 2026-09-02 (verdict ENDORSE/SOUND) + the
// ID-ORDERING CONTRACT on append_event_outbox above.
//
// WHY AN XID HORIZON, NOT A KEYSET. event_outbox.event_id is assigned at INSERT
// but the row is visible only at COMMIT, so a lower-id txn can commit AFTER a
// higher-id one (and aborted txns leave permanent id gaps). Two cursors that
// LOSE events, and the one that does not:
//   * `event_id > cursor`               — skips a slow-committing lower id
//                                          forever.                          ✗
//   * `(w_xid,event_id) > last_read` keyset — ALSO loses at the boot boundary: a
//     txn in-flight at boot with a LOWER xid commits after boot, lands BELOW the
//     cursor tuple, and is skipped forever.                                  ✗
//   * xid8 HORIZON WINDOW — the cursor is a single xid8 `poll_horizon_`. Each
//     pass reads w_xid IN [poll_horizon_, xmin) and advances poll_horizon_ to
//     xmin. xmin = pg_snapshot_xmin(pg_current_snapshot()) is the oldest RUNNING
//     xid and is MONOTONIC NON-DECREASING (new txns always draw HIGHER xids, so
//     the running-set minimum only rises), so xmin never passes an uncommitted
//     xid — an in-flight low xid PINS xmin until it settles, then the window
//     sweeps it up exactly once. No committed row can appear below an
//     already-advanced horizon.                                              ✓
// Init poll_horizon_ = xmin at boot: skips all pre-boot history (replaying history
// to a reconnecting subscriber is a SEPARATE, not yet built, path — NOT this live
// poll, whose only job is the live tail).
// The horizon is a CONSERVATIVE cut: it re-delivers the small tail of
// pre-boot-committed rows whose xid >= boot-xmin (committed while an older txn
// still ran) — a bounded DUP, never a loss; do NOT "fix" it into a commit-TIME
// cut (created_at is txn-START time and does not linearize commit order).
//
// SINGLE SNAPSHOT (review hardening i): xmin is computed ONCE, in-SQL, in the
// same statement as the read (the CTE `s`, LEFT-JOINed so xmin comes back even
// on an empty window), and the horizon advances to THAT xmin — so the window
// filter and the advance use the IDENTICAL value, no two-snapshot skew. xid8
// comparisons are done IN SQL against `$1::xid8` (review hardening ii) — NEVER
// by stringifying and comparing lexically in C++ ('9' > '10' as text is a silent
// gap); C++ only round-trips the xid8 as decimal text and does numeric equality.
//
// CAP IS A HARD STATIC FLOOR (the review's one required guardrail). On a full
// batch the horizon advances to the LAST row's w_xid (re-reading that one xid's
// rows next pass — a bounded, tolerated dup) rather than to xmin. That is
// lossless AND progress-guaranteed ONLY IF the cap exceeds the max rows a SINGLE
// txn appends: the stuck-execution reaper writes up to kStuckExecReapCap
// (static_assert beside it), every other writer at most four. kPollBatchCap is a
// compile-time constant above that, never a runtime knob. Belt-and-suspenders: a
// full batch whose first and last w_xid are EQUAL (impossible while the cap holds)
// is logged as a loud invariant violation, not silently re-pinned.
//
// SKIP-OWN: rows this replica appended (origin_replica == replica_id_) were
// already published in-process at append time, so the poll excludes them via
// `($2 = '' OR origin_replica <> $2)`. An empty replica_id_ (secure-RNG failure
// at construction) disables self-exclusion — this replica then re-publishes its
// OWN events onto its own bus, a tolerated dup (§5), never a miss. The one own row
// that was NOT published at append time is from a transaction whose COMMIT was
// reported failed but landed: with_outbox_txn remembers its xid and
// publish_unconfirmed_commits delivers, once that xid is below xmin and whether
// or not the horizon has passed it, its completion event (without run counts) and any
// device's own final result that still stands on an unfinished run. Nothing else of it
// is re-sent.
//
// FAILOVER / RESTORE. xmin only rises on ONE primary history. After a lossy promotion
// or a restore it can be below the horizon: the window is then empty, the horizon moves
// down to xmin (logged and counted), and rows at or above it are delivered.
// The poll does NOT go back for earlier rows (#3844, maintainer decision): re-delivery
// would put older state after newer. That does not rule out repeats once the database
// history has changed: after a restore into a new server (#9106), a logical copy of the
// rows, or polls moving between two histories, rows at or above the horizon can be
// delivered again or late. Other processes' rows below the new horizon are not
// delivered, nor are rows under reused transaction ids that lie below a horizon xmin has
// already passed by the next pass; recovering them belongs to the durable replay (not
// built). A row destroyed by the failover itself is gone with its paired state write.
//
// OPERATIONAL (head-of-line, architect review): the horizon is the server's
// GLOBAL all-committed xmin, so one long-running transaction anywhere on that
// PostgreSQL pins it and DELAYS cross-replica delivery until that txn commits
// (a delay past the outbox's 24 h retention does lose rows: the reap does not
// wait for the horizon). Fine here (outbox txns are tiny/short and the server
// owns its PG); a long analytic query or a stuck 2PC sharing the substrate would
// spike cross-replica SSE latency to that txn's lifetime. The delay is inherent
// to a forward drain that skips no row (the id-gap-pending alternative stalls
// the same way); a NOTIFY hint does not change it.
//
// The re-publish is bus-LOCAL — nothing is written back to the outbox — so no
// cross-replica amplification is possible; duplicate volume is bounded to one
// window / one xid worth. HOT-STANDBY CAVEAT (review): the monotonic-xmin
// reasoning holds only against the PRIMARY; the pool DSN points at the primary
// (ADR-0007), so this is safe as wired — a future standby-read routing would
// need it re-argued per connection.
std::expected<int, std::string> ExecutionTracker::publish_unconfirmed_commits() {
    std::vector<std::string> xids;
    {
        std::lock_guard lock(unconfirmed_mu_);
        xids = unconfirmed_xids_;
    }
    if (xids.empty())
        return 0;
    std::vector<std::string_view> views(xids.begin(), xids.end());
    // Everything is read before anything is published, so a failed read leaves the whole late
    // publish to be retried on the next pass.
    struct LateEvent {
        std::string execution_id;
        std::string type;
        std::string data;
        bool terminal;
    };
    std::vector<LateEvent> late;
    std::unordered_set<std::string> settled;
    // The reads use their own lease, returned before anything is published.
    {
        auto lease = pool_.try_acquire_for(kReadTimeout);
        if (!lease)
            return std::unexpected(
                std::string("event_outbox unconfirmed commits: no database connection — ") +
                pool_.last_error());
        PGconn* conn = lease.get();

        // Only SETTLED xids come back (below xmin: committed or rolled back); a rolled-back one
        // joins no row. The per-pass limit is applied AFTER that filter, over every remembered
        // xid, so one that cannot settle yet (e.g. above a promoted primary's counter) never holds
        // back the others. The origin filter keeps a reused xid on another history to our own rows.
        //
        // WHAT IS SENT, AND WHY NOT EVERYTHING. This publish is LATE: newer events of the same run
        // may already be on the bus, and a subscriber applies what arrives last. So:
        //   - the run's `execution-completed` event is sent, WITHOUT its run counts: a finished
        //     run's status does not change, but a device answer after the finish can move the
        //     counts, and a count sent now could arrive after a newer one. The terminal-flagged
        //     `execution-progress` of the same commit carries the counts, so it is not sent.
        //   - a DEVICE'S OWN FINAL RESULT ("agent-transition") is sent only while the database
        //     still stores it (see late_result_is_current) and the run is unfinished. After a
        //     finish it is skipped: a non-terminal publish would recreate a collected bus channel
        //     that nothing collects. A made-up delivery failure is never sent late.
        //   - progress and 'running' updates are not re-sent.
        // The device-result check is a read made before the publish. A stored device result is
        // never replaced, but the run can finish in between. The row filters stay in ON: a settled
        // xid with no matching row must still come back, or it is never forgotten.
        pg::PgResult res = pg::exec_params(
            conn,
            "WITH settled AS (SELECT u.x FROM unnest($1::text[]::xid8[]) AS u(x) "
            "  WHERE u.x < pg_snapshot_xmin(pg_current_snapshot()) ORDER BY u.x LIMIT $3::int) "
            "SELECT s.x::text, e.execution_id, e.event_type, e.data, e.is_terminal, "
            "  r.status IN ('succeeded','completed','cancelled') "
            "FROM settled s LEFT JOIN execution_tracker.event_outbox e "
            "  ON e.w_xid = s.x AND e.origin_replica = $2 "
            "  AND (e.is_terminal OR e.event_type = 'agent-transition') "
            "LEFT JOIN execution_tracker.executions r ON r.id = e.execution_id "
            "ORDER BY s.x, e.event_id",
            std::vector<std::string>{pg::to_text_array(views), replica_id_,
                                     std::to_string(kUnconfirmedXidsPerPass)});
        if (res.status() != PGRES_TUPLES_OK)
            return std::unexpected(std::string("event_outbox unconfirmed commits: ") +
                                   PQerrorMessage(conn));
        for (int i = 0; i < PQntuples(res.get()); ++i) {
            settled.insert(col_str(res.get(), i, 0));
            if (PQgetisnull(res.get(), i, 1))
                continue;
            LateEvent ev{col_str(res.get(), i, 1), col_str(res.get(), i, 2),
                         col_str(res.get(), i, 3), std::string_view(col(res.get(), i, 4)) == "t"};
            const bool has_run = !PQgetisnull(res.get(), i, 5);
            if (ev.terminal) {
                if (ev.type != "execution-completed")
                    continue;
                ev.data = without_run_counts(std::move(ev.data));
            } else {
                if (!has_run || std::string_view(col(res.get(), i, 5)) == "t")
                    continue;
                auto current = late_result_is_current(conn, ev.execution_id, ev.data);
                if (!current)
                    return std::unexpected(current.error());
                if (!*current)
                    continue;
            }
            late.push_back(std::move(ev));
        }
    }
    int published = 0;
    for (const auto& ev : late) {
        event_bus_->publish(ev.execution_id, ev.type, ev.data, ev.terminal);
        note_published();
        ++published;
    }
    {
        std::lock_guard lock(unconfirmed_mu_);
        std::erase_if(unconfirmed_xids_,
                      [&](const std::string& x) { return settled.contains(x); });
    }
    if (published > 0)
        spdlog::info("ExecutionTracker: published {} late event(s) from transactions whose "
                     "commit was reported failed",
                     published);
    return published;
}

void ExecutionTracker::note_published() {
    // Counted per event, so a later failure in the same pass cannot drop the count.
    if (metrics_)
        metrics_->counter("yuzu_exec_outbox_poll_published_total").increment();
}

std::expected<int, std::string> ExecutionTracker::poll_event_outbox_once() {
    if (!open_ || !event_bus_)
        return 0; // nothing to drain into

    // The late publish runs first, before this pass takes its own lease, and not on a pass
    // that only sets the cursor. If it fails it must not hold back the window read below: the
    // ids stay remembered for the next pass, and the failure is returned once the window has
    // been delivered.
    std::expected<int, std::string> recovered{0};
    if (poll_initialized_)
        recovered = publish_unconfirmed_commits();

    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::unexpected(std::string("event_outbox poll: no database connection — ") +
                               pool_.last_error());
    PGconn* conn = lease.get();

    // Lazy boot-init, only if the construction-time read failed: this replica then delivers
    // only events that settle AFTER this pass, and the pass itself delivers nothing.
    if (!poll_initialized_) {
        pg::PgResult x = pg::exec_params(
            conn, "SELECT pg_snapshot_xmin(pg_current_snapshot())::text", std::vector<std::string>{});
        if (x.status() != PGRES_TUPLES_OK || PQntuples(x.get()) != 1)
            return std::unexpected(std::string("event_outbox poll init xmin: ") +
                                   PQerrorMessage(conn));
        poll_horizon_ = col_str(x.get(), 0, 0);
        poll_initialized_ = true;
        return 0;
    }

    // s LEFT JOIN outbox: the settle-horizon xmin (s.x) always comes back — even when the
    // window matches no cross-replica rows — so the horizon can advance to the SAME xmin the
    // filter used. Filter conditions live in ON, not WHERE, so the null-padded sentinel row
    // survives when there is no match. The last column says xmin is below the horizon.
    pg::PgResult res = pg::exec_params(
        conn,
        "WITH s AS (SELECT pg_snapshot_xmin(pg_current_snapshot()) AS x) "
        "SELECT e.event_id, e.execution_id, e.event_type, e.data, e.is_terminal, "
        "       e.w_xid::text, s.x::text, s.x < $1::xid8 "
        "FROM s LEFT JOIN execution_tracker.event_outbox e "
        "  ON e.w_xid >= $1::xid8 AND e.w_xid < s.x "
        "     AND ($2 = '' OR e.origin_replica <> $2) "
        "ORDER BY e.w_xid, e.event_id "
        "LIMIT $3::int",
        std::vector<std::string>{poll_horizon_, replica_id_, std::to_string(kPollBatchCap)});
    if (res.status() != PGRES_TUPLES_OK || PQntuples(res.get()) == 0)
        return std::unexpected(std::string("event_outbox poll: ") + PQerrorMessage(conn));

    // Identical on every row.
    const std::string cur_xmin = col_str(res.get(), 0, 6);
    if (std::string_view(col(res.get(), 0, 7)) == "t") {
        // See FAILOVER / RESTORE above: the window is empty and the horizon moves to xmin below.
        spdlog::warn("ExecutionTracker::poll_event_outbox_once: the database's transaction "
                     "horizon went backwards (xmin {} below cursor {}); moving the cursor down. "
                     "This pass reads no earlier rows, but later passes can deliver rows stored "
                     "before the change. Live subscribers may see events again or late, or miss "
                     "events, so read a run to confirm its state",
                     cur_xmin, poll_horizon_);
        if (metrics_)
            metrics_->counter("yuzu_exec_outbox_poll_horizon_rewind_total").increment();
    }

    // Copy the rows out and give the connection back BEFORE publishing. A publish runs
    // every subscriber of the run on this thread, so holding the lease across the loop kept
    // one pooled connection out of use for as long as any of them took.
    struct Pending {
        std::string execution_id, event_type, data, wxid;
        bool is_terminal = false;
    };
    std::vector<Pending> pending;
    {
        const int n = PQntuples(res.get());
        pending.reserve(static_cast<std::size_t>(n));
        for (int i = 0; i < n; ++i) {
            if (PQgetisnull(res.get(), i, 0))
                continue; // empty-window sentinel (LEFT JOIN, no matching outbox row)
            pending.push_back({col_str(res.get(), i, 1), col_str(res.get(), i, 2),
                               col_str(res.get(), i, 3), col_str(res.get(), i, 5),
                               std::string(col(res.get(), i, 4)) == "t"});
        }
    }
    res = pg::PgResult{};
    lease.reset();

    std::string first_wxid, last_wxid;
    int published = 0;
    for (const auto& row : pending) {
        if (published == 0)
            first_wxid = row.wxid;
        last_wxid = row.wxid;
        // Re-publish onto the LOCAL bus with a per-channel counter id (HA WS-2a-2
        // Option A) — NOT the durable event_id. The durable id (col 0) drives
        // this poll's ORDER BY only; the live bus id stays the reconnect-safe
        // local counter (see the bus publish body). Resuming a subscriber on
        // another replica is the later durable-replay concern, not this live
        // re-publish.
        event_bus_->publish(row.execution_id, row.event_type, row.data, row.is_terminal);
        note_published();
        ++published;
    }

    if (published < kPollBatchCap) {
        poll_horizon_ = cur_xmin; // whole settled window consumed
    } else {
        // Backlog: advance to the last row's xid rather than xmin, re-reading
        // that one xid's rows next pass (a bounded, tolerated dup). Progress is
        // guaranteed because no single xid holds kPollBatchCap rows — UNLESS
        // that invariant is violated, which we surface.
        if (first_wxid == last_wxid)
            spdlog::error("ExecutionTracker::poll_event_outbox_once: a full batch ({}) fell "
                          "entirely within one xid {} — a transaction appended too many outbox "
                          "rows and the cross-replica drain may stall",
                          kPollBatchCap, last_wxid);
        poll_horizon_ = last_wxid;
    }
    if (!recovered)
        return std::unexpected(recovered.error());
    return *recovered + published;
}

// ---------------------------------------------------------------------------
// #2673: per-target coverage
// ---------------------------------------------------------------------------

namespace {

/// Rows per multi-row insert, bounding one statement's bind size for a fleet-wide dispatch.
constexpr std::size_t kTargetInsertChunk = 5000;
/// Runs one sweep pass handles. Each run is its own transaction of at most three outbox rows,
/// far under the cross-replica poll's batch cap (`kPollBatchCap`).
constexpr int kDeadlineSweepCap = 100;
/// The sweep runs about every 30 s; a larger jump of the database clock against the persisted
/// anchor is declined once (docs/clock-guarded-retention.md).
constexpr std::int64_t kDeadlineSweepMaxPlausibleSkewSecs = 15 * 60;
/// A gap this long since the last accepted pass means passes were missed (server or database
/// down, or the process restarted): agents need time to signal again before anything expires.
constexpr std::int64_t kDeadlineSweepGapSecs = 150;
/// One keepalive interval (300 s, agent.cpp) plus room to reconnect.
constexpr std::int64_t kDeadlineSweepHoldSecs = 360;
/// An implausible reading is accepted only after it has persisted this long.
constexpr std::int64_t kDeadlineSweepPersistSecs = kMinResponseWindowSecs;
/// One pass stops starting new runs after this long.
constexpr auto kDeadlineSweepBudget = std::chrono::seconds(10);
/// Command correlation records are reaped after a day, so an older run can no longer match a
/// reply.
constexpr std::int64_t kCorrelationRetentionSecs = 24 * 60 * 60;
/// Bound on remembered lost status writes (agents, across runs).
constexpr std::size_t kMaxLostReplies = 10000;
/// Bound on runs remembered as failing to sweep.
constexpr std::size_t kMaxFailedSweeps = 1000;

/// The effective response window of the `executions` row in scope, in SQL.
const std::string kWindowSql = "GREATEST(COALESCE(NULLIF(executions.response_window_s, 0), " +
                               std::to_string(kDefaultResponseWindowSecs) + "), " +
                               std::to_string(kMinResponseWindowSecs) + ")";

/// When a run with nothing open may be force-finished (never as `succeeded`). With a saved list
/// and no send outstanding: one window past the deadline. Otherwise some devices may be unknown
/// to the server and still working, so only after the correlation records are gone (no reply
/// could be matched any more), and only for a run that reached somebody: a run that reached
/// nobody is the stuck-execution reaper's.
std::string overdue_clause(const char* now) {
    return std::string("((NOT attempt_open AND deadline_at + ") + kWindowSql + " < " + now +
           "::bigint AND EXISTS (SELECT 1 FROM execution_tracker.execution_target t "
           "WHERE t.execution_id = executions.id AND t.disposition = 'contacted')) "
           "OR (dispatched_at < " + now + "::bigint - " +
           std::to_string(kCorrelationRetentionSecs) +
           " AND (agents_targeted > 0 OR EXISTS (SELECT 1 FROM "
           "execution_tracker.agent_exec_status s WHERE s.execution_id = executions.id))))";
}

} // namespace

bool ExecutionTracker::record_dispatch_targets(const std::string& execution_id,
                                               const std::vector<DispatchTarget>& targets,
                                               bool connected_only, bool complete) {
    if (!open_)
        return false;
    // One row per agent, `contacted` winning; ordered so concurrent writers lock alike.
    std::vector<std::string> placeholders;
    placeholders.reserve(targets.size()); // never reallocates: `unique` holds views into it
    std::map<std::string_view, TargetDisposition> unique;
    for (const auto& t : targets) {
        std::string_view key = t.agent_id;
        if (key.size() > kMaxTargetIdBytes || key.find('\0') != std::string_view::npos) {
            // The placeholder holds a space and angle brackets, which no enrolled agent id can
            // (`auth::is_valid_new_agent_id`), so a device enrolled under any name can never
            // match a stand-in row and be admitted on it.
            placeholders.push_back("<invalid id " + std::to_string(placeholders.size()) + ">");
            key = placeholders.back();
        }
        auto [it, inserted] = unique.emplace(key, t.disposition);
        if (!inserted && t.disposition == TargetDisposition::Contacted)
            it->second = t.disposition;
    }
    const bool stored = pool_.with_txn_for(kWriteTimeout, [&](PGconn* conn) -> bool {
        const auto fail = [&](const char* what, const pg::PgResult& r) {
            spdlog::warn("ExecutionTracker::record_dispatch_targets: {} failed for "
                         "execution_id={}: {}",
                         what, execution_id, PQresultErrorMessage(r.get()));
            return false;
        };
        pg::PgResult ex = pg::exec_params(
            conn, "SELECT 1 FROM execution_tracker.executions WHERE id = $1",
            std::vector<std::string>{execution_id});
        if (ex.status() != PGRES_TUPLES_OK)
            return fail("run lookup", ex);
        if (PQntuples(ex.get()) == 0)
            return true; // a side-channel correlation id: nothing to record against

        // Targets BEFORE the run row: the same lock order as the recount and the sweep.
        std::vector<std::string_view> ids;
        std::vector<std::string_view> dispositions;
        const auto flush = [&]() -> bool {
            if (ids.empty())
                return true;
            pg::PgResult ins = pg::exec_params(
                conn,
                "INSERT INTO execution_tracker.execution_target "
                "(execution_id, agent_id, disposition) "
                "SELECT $1, a, d FROM unnest($2::text[], $3::text[]) AS u(a, d) "
                "ON CONFLICT (execution_id, agent_id) DO UPDATE SET disposition = "
                "excluded.disposition WHERE excluded.disposition = 'contacted' "
                "AND execution_target.disposition <> 'contacted'",
                std::vector<std::string>{execution_id, pg::to_text_array(ids),
                                         pg::to_text_array(dispositions)});
            if (ins.status() != PGRES_COMMAND_OK)
                return fail("target insert", ins);
            ids.clear();
            dispositions.clear();
            return true;
        };
        for (const auto& [id, disposition] : unique) {
            ids.push_back(id);
            dispositions.push_back(to_token(disposition));
            if (ids.size() >= kTargetInsertChunk && !flush())
                return false;
        }
        if (!flush())
            return false;

        // `complete` false (the caller knows the list is partial) marks the run's list
        // incomplete, for good. The first record of a RUNNING run zeroes counts taken from
        // agent rows, so the recount below starts from the targets; a finished run is left as
        // it is.
        const std::string deadline_sql =
            "UPDATE execution_tracker.executions SET deadline_at = GREATEST(deadline_at, "
            "extract(epoch FROM now())::bigint + " +
            kWindowSql +
            "), target_population = CASE WHEN $2::boolean OR target_population = "
            "'connected_only' THEN 'connected_only' ELSE 'listed' END, "
            "targets_state = 'recorded', attempt_open = false, "
            "targets_incomplete = targets_incomplete OR NOT $3::boolean, "
            "agents_responded = CASE WHEN status <> 'running' OR targets_state = 'recorded' "
            "                        THEN agents_responded ELSE 0 END, "
            "agents_success = CASE WHEN status <> 'running' OR targets_state = 'recorded' "
            "                      THEN agents_success ELSE 0 END, "
            "agents_failure = CASE WHEN status <> 'running' OR targets_state = 'recorded' "
            "                      THEN agents_failure ELSE 0 END "
            "WHERE id = $1";
        pg::PgResult upd = pg::exec_params(
            conn, deadline_sql.c_str(),
            std::vector<std::string>{execution_id, connected_only ? "true" : "false",
                                     complete ? "true" : "false"});
        if (upd.status() != PGRES_COMMAND_OK)
            return fail("deadline update", upd);
        return true;
    });
    if (!stored) {
        spdlog::warn("ExecutionTracker::record_dispatch_targets: the target list was not saved "
                     "for execution_id={}; the run cannot read succeeded",
                     execution_id);
        return false;
    }

    // Replies that beat this write. Run AFTER the commit above, on purpose: a reply whose status
    // committed before this pass is settled here, and a later one runs its own recount after the
    // targets are visible, which settles that agent. A pass inside the recording transaction
    // would leave a gap between the pass and the commit. The recount always runs, because the
    // record may have zeroed the counts. A failure here loses nothing recorded; the deadline
    // sweep settles such rows before it times anything out.
    refresh_counts(execution_id);
    return true;
}

bool ExecutionTracker::mark_targets_expected(const std::string& execution_id) {
    if (!open_)
        return false;
    bool announced = false;
    const bool committed = pool_.with_txn_for(kWriteTimeout, [&](PGconn* conn) -> bool {
        const std::string sql =
            "UPDATE execution_tracker.executions SET "
            "targets_state = CASE WHEN targets_state = '' THEN 'expected' ELSE targets_state "
            "                END, "
            // An earlier send that never saved its list makes the run's list incomplete.
            "targets_incomplete = targets_incomplete OR attempt_open, attempt_open = true, "
            "deadline_at = GREATEST(deadline_at, extract(epoch FROM now())::bigint + " +
            kWindowSql + ") WHERE id = $1 AND status = 'running' RETURNING id";
        pg::PgResult res =
            pg::exec_params(conn, sql.c_str(), std::vector<std::string>{execution_id});
        if (res.status() != PGRES_TUPLES_OK)
            return false;
        // Announced only if a running run was changed. An update that matched nothing (a
        // cancelled or finished run, or no run) would otherwise let this send close or complete
        // an earlier send's unsaved list.
        announced = PQntuples(res.get()) == 1;
        if (announced)
            return true;
        // A finished run takes no open attempt, so nothing else would be written before this
        // send: say now that its list may be short, in case it stops before saving it. This
        // write must commit although nothing was announced.
        pg::PgResult late = pg::exec_params(
            conn,
            "UPDATE execution_tracker.executions SET targets_incomplete = true "
            "WHERE id = $1 AND status <> 'running' AND targets_state <> ''",
            std::vector<std::string>{execution_id});
        return late.status() == PGRES_COMMAND_OK;
    });
    return committed && announced;
}

bool ExecutionTracker::close_empty_attempt(const std::string& execution_id) {
    if (!open_)
        return false;
    return pool_.with_txn_for(kWriteTimeout, [&](PGconn* conn) -> bool {
        pg::PgResult res = pg::exec_params(
            conn, "UPDATE execution_tracker.executions SET attempt_open = false WHERE id = $1",
            std::vector<std::string>{execution_id});
        return res.status() == PGRES_COMMAND_OK;
    });
}

bool ExecutionTracker::mark_targets_incomplete(const std::string& execution_id) {
    if (!open_)
        return false;
    return pool_.with_txn_for(kWriteTimeout, [&](PGconn* conn) -> bool {
        pg::PgResult res = pg::exec_params(
            conn, "UPDATE execution_tracker.executions SET targets_incomplete = true WHERE id = $1",
            std::vector<std::string>{execution_id});
        return res.status() == PGRES_COMMAND_OK;
    });
}

void ExecutionTracker::mark_correlation_lost(const std::string& execution_id) {
    if (!open_ || execution_id.empty())
        return;
    if (!pool_.with_txn_for(kWriteTimeout, [&](PGconn* conn) -> bool {
            pg::PgResult res = pg::exec_params(
                conn,
                "UPDATE execution_tracker.executions SET correlation_lost = true WHERE id = $1",
                std::vector<std::string>{execution_id});
            return res.status() == PGRES_COMMAND_OK;
        })) {
        spdlog::warn("ExecutionTracker: could not mark execution_id={} as having uncorrelated "
                     "replies; its silent targets will read timed_out",
                     execution_id);
    }
}

void ExecutionTracker::note_lost_reply(const std::string& execution_id,
                                       const std::string& agent_id) {
    std::lock_guard lock(lost_replies_mu_);
    if (lost_reply_agents_ >= kMaxLostReplies) {
        spdlog::warn("ExecutionTracker: too many lost status writes remembered; "
                     "execution_id={} may read timed_out instead of unknown",
                     execution_id);
        return;
    }
    if (lost_replies_[execution_id].insert(agent_id).second)
        ++lost_reply_agents_;
}

std::optional<int> ExecutionTracker::count_unsuccessful_targets(
    const std::string& execution_id) const {
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::nullopt;
    pg::PgResult res = pg::exec_params(
        lease.get(),
        // The same rule the recount uses: targets count only when a saved list covers every
        // agent dispatch reported reaching.
        "SELECT CASE WHEN e.targets_state = 'recorded' AND (SELECT COUNT(*) FROM "
        "    execution_tracker.execution_target c WHERE c.execution_id = e.id "
        "    AND c.disposition = 'contacted') >= e.agents_targeted THEN "
        "  (SELECT COUNT(*) FROM execution_tracker.execution_target t "
        "    WHERE t.execution_id = e.id AND t.outcome NOT IN ('','success'))::int "
        "  ELSE -1 END FROM execution_tracker.executions e WHERE e.id = $1",
        std::vector<std::string>{execution_id});
    if (res.status() != PGRES_TUPLES_OK)
        return std::nullopt;
    return PQntuples(res.get()) == 0 ? -1 : static_cast<int>(to_i64(col(res.get(), 0, 0)));
}

bool ExecutionTracker::overlay_server_outcomes(
    std::unordered_map<std::string, std::vector<AgentExecStatus>>& by_execution,
    const std::vector<std::string>& execution_ids,
    const std::optional<std::vector<std::string>>& visible_agents) const {
    if (!open_) {
        note_read_degrade(metrics_, kMethodOverlayServerOutcomes, kReasonStoreNotOpen);
        return false;
    }
    if (execution_ids.empty())
        return true;
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        note_read_degrade(metrics_, kMethodOverlayServerOutcomes, kReasonPoolTimeout);
        // The drawer repeats this read, so the line is throttled; the counter is not.
        static RefusalLogThrottle throttle;
        if (throttle.should_warn("overlay_server_outcomes_no_connection"))
            spdlog::warn("ExecutionTracker::overlay_server_outcomes: could not get a database "
                         "connection: {}",
                         pool_.last_error());
        return false;
    }
    std::vector<std::string_view> views(execution_ids.begin(), execution_ids.end());
    std::string sql =
        "SELECT execution_id, agent_id, outcome FROM execution_tracker.execution_target "
        "WHERE execution_id = ANY($1::text[]) AND outcome IN ('timed_out','unknown')";
    std::vector<std::string> binds{pg::to_text_array(views)};
    if (visible_agents) {
        std::vector<std::string_view> visible(visible_agents->begin(), visible_agents->end());
        sql += " AND agent_id = ANY($2::text[])";
        binds.push_back(pg::to_text_array(visible));
    }
    pg::PgResult res = pg::exec_params(lease.get(), sql.c_str(), binds);
    if (res.status() != PGRES_TUPLES_OK) {
        note_read_degrade(metrics_, kMethodOverlayServerOutcomes, kReasonQueryError);
        // The drawer repeats this read, so the line is throttled; the counter above is not.
        static RefusalLogThrottle throttle;
        if (throttle.should_warn("overlay_server_outcomes_query_failed"))
            spdlog::warn("ExecutionTracker::overlay_server_outcomes: query failed: {}",
                         PQresultErrorMessage(res.get()));
        return false;
    }
    std::unordered_map<std::string, std::unordered_map<std::string, std::string>> outcomes;
    for (int i = 0; i < PQntuples(res.get()); ++i)
        outcomes[col_str(res.get(), i, 0)].emplace(col_str(res.get(), i, 1),
                                                   col_str(res.get(), i, 2));
    for (auto& [id, by_agent] : outcomes) {
        auto& rows = by_execution[id];
        for (auto& row : rows) {
            if (const auto it = by_agent.find(row.agent_id); it != by_agent.end()) {
                row.status = it->second;
                by_agent.erase(it);
            }
        }
        for (const auto& [agent_id, outcome] : by_agent) {
            AgentExecStatus row;
            row.agent_id = agent_id;
            row.status = outcome;
            rows.push_back(std::move(row));
        }
    }
    return true;
}

bool ExecutionTracker::overlay_server_outcomes(
    const std::string& execution_id, std::vector<AgentExecStatus>& statuses,
    const std::optional<std::vector<std::string>>& visible_agents) const {
    std::unordered_map<std::string, std::vector<AgentExecStatus>> by_execution;
    by_execution.emplace(execution_id, statuses);
    if (!overlay_server_outcomes(by_execution, {execution_id}, visible_agents))
        return false;
    statuses = std::move(by_execution[execution_id]);
    return true;
}

std::optional<ExecutionCoverage> ExecutionTracker::get_coverage_checked(
    const std::string& execution_id,
    const std::optional<std::vector<std::string>>& visible_agents) const {
    if (!open_) {
        note_read_degrade(metrics_, kMethodGetCoverage, kReasonStoreNotOpen);
        return std::nullopt;
    }
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        note_read_degrade(metrics_, kMethodGetCoverage, kReasonPoolTimeout);
        return std::nullopt;
    }
    std::vector<std::string> binds{execution_id};
    std::string visible_clause;
    if (visible_agents) {
        std::vector<std::string_view> views(visible_agents->begin(), visible_agents->end());
        binds.push_back(pg::to_text_array(views));
        visible_clause = " AND t.agent_id = ANY($2::text[])";
    }
    // `recorded` is judged on the UNFILTERED target set (the same rule the recount applies);
    // every count honours the visible-agent filter.
    const std::string sql =
        "SELECT e.targets_state = 'recorded' AND NOT e.attempt_open AND "
        "       NOT e.targets_incomplete AND e.deadline_at > 0 AND "
        "       (SELECT COUNT(*) FROM execution_tracker.execution_target a "
        "         WHERE a.execution_id = e.id AND a.disposition = 'contacted') "
        "         >= e.agents_targeted, "
        "       e.target_population = 'connected_only', e.deadline_at, c.* "
        "FROM execution_tracker.executions e CROSS JOIN LATERAL ("
        "  SELECT COUNT(*), "
        "    COUNT(*) FILTER (WHERE t.disposition = 'contacted'), "
        "    COUNT(*) FILTER (WHERE t.outcome = 'success'), "
        "    COUNT(*) FILTER (WHERE t.outcome IN ('failure','timeout','rejected')), "
        "    COUNT(*) FILTER (WHERE t.outcome = 'timed_out'), "
        "    COUNT(*) FILTER (WHERE t.disposition = 'offline'), "
        "    COUNT(*) FILTER (WHERE t.disposition = 'not_sent'), "
        "    COUNT(*) FILTER (WHERE t.disposition NOT IN ('contacted','offline','not_sent')), "
        "    COUNT(*) FILTER (WHERE t.disposition = 'contacted' AND t.outcome = ''), "
        "    COUNT(*) FILTER (WHERE t.outcome IN ('timed_out','unknown') AND EXISTS ("
        "        SELECT 1 FROM execution_tracker.agent_exec_status s "
        "        WHERE s.execution_id = t.execution_id AND s.agent_id = t.agent_id "
        "          AND s.server_outcome = '' "
        "          AND s.status IN ('success','failure','timeout','rejected'))), "
        "    COUNT(*) FILTER (WHERE t.outcome = 'not_delivered'), "
        "    COUNT(*) FILTER (WHERE t.outcome IN ('unknown','undetermined')), "
        "    COUNT(*) FILTER (WHERE t.outcome = 'undetermined') "
        "  FROM execution_tracker.execution_target t WHERE t.execution_id = e.id" +
        visible_clause + ") c WHERE e.id = $1";
    pg::PgResult res = pg::exec_params(lease.get(), sql.c_str(), binds);
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::warn("ExecutionTracker::get_coverage_checked: query failed: {}",
                     PQresultErrorMessage(res.get()));
        note_read_degrade(metrics_, kMethodGetCoverage, kReasonQueryError);
        return std::nullopt;
    }
    ExecutionCoverage out;
    if (PQntuples(res.get()) == 0 || col_str(res.get(), 0, 0) != "t")
        return out; // unrecorded: counts unknown
    const auto num = [&](int c) { return to_i64(col(res.get(), 0, c)); };
    out.recorded = true;
    out.connected_only = col_str(res.get(), 0, 1) == "t";
    out.deadline_at = num(2);
    out.intended = num(3);
    out.contacted = num(4);
    out.responded = num(5);
    out.failed = num(6);
    out.timed_out = num(7);
    out.offline = num(8);
    out.not_sent = num(9);
    out.withheld = num(10);
    out.pending = num(11);
    out.late = num(12);
    out.not_delivered = num(13);
    out.unknown = num(14);
    out.undetermined = num(15);
    return out;
}

std::expected<ResponseDeadlineSweepOutcome, std::string>
ExecutionTracker::sweep_response_deadlines(const std::function<bool()>& should_stop) {
    if (!open_)
        return std::unexpected("database not open");

    constexpr const char* kLockSql =
        "SELECT pg_try_advisory_xact_lock(hashtext('execution_tracker:target_deadline'))";
    ResponseDeadlineSweepOutcome out;
    std::vector<std::string> candidates;
    std::int64_t now_secs = 0;
    std::string err;

    // Pass 1, its own short transaction: lock, clock guard, candidate list.
    bool candidates_listed = false;
    const bool planned = pool_.with_txn_for(kWriteTimeout, [&](PGconn* c) -> bool {
        out = {};
        candidates.clear();
        pg::PgResult lk = pg::exec_params(c, kLockSql, std::vector<std::string>{});
        if (lk.status() != PGRES_TUPLES_OK || PQntuples(lk.get()) == 0) {
            err = "deadline sweep advisory lock failed";
            return false;
        }
        if (col_str(lk.get(), 0, 0) != "t") {
            out.skipped = true;
            return true;
        }
        pg::PgResult nr = pg::exec_params(c, "SELECT extract(epoch FROM now())::bigint",
                                          std::vector<std::string>{});
        if (nr.status() != PGRES_TUPLES_OK || PQntuples(nr.get()) == 0) {
            err = "deadline sweep now() read failed";
            return false;
        }
        const auto now = parse_reap_i64(col_str(nr.get(), 0, 0));
        if (!now || *now < 0) {
            out.clock_anomaly = true;
            return true;
        }
        now_secs = *now;

        // Clock guard and outage hold, both persisted (see docs/clock-guarded-retention.md).
        pg::PgResult mr = pg::exec_params(
            c,
            "SELECT key, value FROM execution_tracker.reap_meta WHERE key IN "
            "('target_deadline_anchor', 'target_deadline_declined', 'target_deadline_hold')",
            std::vector<std::string>{});
        if (mr.status() != PGRES_TUPLES_OK) {
            err = "deadline sweep anchor read failed";
            return false;
        }
        std::optional<std::string> anchor_text;
        std::string declined_text;
        std::string hold_text;
        for (int i = 0; i < PQntuples(mr.get()); ++i) {
            const std::string key = col_str(mr.get(), i, 0);
            if (key == "target_deadline_anchor")
                anchor_text = col_str(mr.get(), i, 1);
            else if (key == "target_deadline_declined")
                declined_text = col_str(mr.get(), i, 1);
            else
                hold_text = col_str(mr.get(), i, 1);
        }
        const auto write_meta = [&](const char* key, const std::string& value) -> bool {
            pg::PgResult w = pg::exec_params(
                c,
                "INSERT INTO execution_tracker.reap_meta (key, value) VALUES ($1, $2) "
                "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
                std::vector<std::string>{key, value});
            if (w.status() == PGRES_COMMAND_OK)
                return true;
            err = "deadline sweep anchor write failed";
            return false;
        };
        std::int64_t hold_until = parse_reap_i64(hold_text).value_or(0);
        // A hold further ahead than one hold can reach comes from a clock that went back.
        if (hold_until > *now + kDeadlineSweepHoldSecs)
            hold_until = *now + kDeadlineSweepHoldSecs;
        if (anchor_text) {
            const auto anchor = parse_reap_i64(*anchor_text);
            if (!anchor || *anchor < 0) {
                spdlog::warn("ExecutionTracker::sweep_response_deadlines declined: corrupt "
                             "persisted anchor '{}' — re-anchoring to {}",
                             *anchor_text, *now);
                out.clock_anomaly = true;
                return write_meta("target_deadline_anchor", std::to_string(*now)) &&
                       write_meta("target_deadline_declined", "") &&
                       write_meta("target_deadline_hold",
                                  std::to_string(*now + kDeadlineSweepHoldSecs));
            }
            const bool forward =
                *now >= *anchor && *now - *anchor > kDeadlineSweepMaxPlausibleSkewSecs;
            const bool backward = *now < *anchor;
            if (forward || backward) {
                // Marker: "<direction>:<first seen>:<last seen>". Accepted only once the same
                // shifted clock has run on for a whole persistence window; a further jump, or a
                // different direction, starts over.
                const std::string direction = forward ? "forward" : "backward";
                std::int64_t first_seen = *now;
                bool continuing = false;
                const auto a1 = declined_text.find(':');
                const auto a2 = declined_text.find(':', a1 + 1);
                if (a1 != std::string::npos && a2 != std::string::npos &&
                    declined_text.substr(0, a1) == direction) {
                    const auto first = parse_reap_i64(declined_text.substr(a1 + 1, a2 - a1 - 1));
                    const auto last = parse_reap_i64(declined_text.substr(a2 + 1));
                    if (first && last && *now >= *last &&
                        *now - *last <= kDeadlineSweepMaxPlausibleSkewSecs) {
                        first_seen = *first;
                        continuing = true;
                    }
                }
                if (!continuing || *now - first_seen < kDeadlineSweepPersistSecs) {
                    if (!continuing)
                        spdlog::warn("ExecutionTracker::sweep_response_deadlines declined: now "
                                     "{} implausible against anchor {}",
                                     *now, *anchor);
                    out.clock_anomaly = true;
                    return write_meta("target_deadline_declined",
                                      direction + ":" + std::to_string(first_seen) + ":" +
                                          std::to_string(*now));
                }
                // Persisted: take it as real, and give agents one hold before expiring.
                hold_until = *now + kDeadlineSweepHoldSecs;
            } else if (*now - *anchor > kDeadlineSweepGapSecs) {
                hold_until = *now + kDeadlineSweepHoldSecs;
            }
        }
        if (!write_meta("target_deadline_anchor", std::to_string(*now)) ||
            !write_meta("target_deadline_declined", "") ||
            !write_meta("target_deadline_hold", std::to_string(hold_until)))
            return false;
        if (*now < hold_until) {
            out.held = true;
            return true;
        }

        // Eligible: past the deadline, not still owned by the outbox delivery loop, and either
        // holding a silent target, or with nothing open and either fully resolved but unfinished
        // (a reply that raced the record, or a lost target count) or a whole window overdue.
        const std::string silent =
            "t.disposition = 'contacted' AND t.outcome = '' AND t.last_signal_at + " + kWindowSql +
            " < $1::bigint";
        const std::string any_target =
            "EXISTS (SELECT 1 FROM execution_tracker.execution_target t "
            "        WHERE t.execution_id = executions.id AND t.disposition = 'contacted')";
        const std::string sql =
            "SELECT id FROM execution_tracker.executions WHERE status = 'running' "
            "AND deadline_at > 0 AND deadline_at < $1::bigint AND " +
            std::string(CommandDeliveryFinalizationOwner::kPendingOutboxNotExistsClause) +
            " AND (EXISTS (SELECT 1 FROM execution_tracker.execution_target t "
            "              WHERE t.execution_id = executions.id AND " +
            silent +
            ") OR (NOT EXISTS (SELECT 1 FROM execution_tracker.execution_target t "
            "        WHERE t.execution_id = executions.id AND t.disposition = 'contacted' "
            "          AND t.outcome = '') "
            "      AND (" + overdue_clause("$1") +
            "        OR (targets_state = 'recorded' AND " + any_target +
            "          AND (SELECT COUNT(*) FROM execution_tracker.execution_target t "
            "            WHERE t.execution_id = executions.id AND t.disposition = 'contacted') "
            "            >= agents_targeted)))) "
            "ORDER BY deadline_at ASC LIMIT $2::bigint";
        std::size_t failing = 0;
        {
            std::lock_guard lock(lost_replies_mu_);
            failing = failed_sweeps_.size();
        }
        const auto limit = static_cast<std::int64_t>(kDeadlineSweepCap + failing);
        pg::PgResult cr = pg::exec_params(
            c, sql.c_str(),
            std::vector<std::string>{std::to_string(*now), std::to_string(limit + 1)});
        if (cr.status() != PGRES_TUPLES_OK) {
            err = "deadline sweep candidate read failed";
            return false;
        }
        candidates_listed = true;
        out.capped = PQntuples(cr.get()) > limit;
        const int rows = static_cast<int>(
            (std::min)(static_cast<std::int64_t>(PQntuples(cr.get())), limit));
        for (int i = 0; i < rows; ++i)
            candidates.push_back(col_str(cr.get(), i, 0));
        return true;
    });
    if (!planned)
        return std::unexpected(err.empty() ? "deadline sweep failed" : err);
    // Runs that failed on an earlier pass go last, so one slow failing run cannot use up the
    // pass and starve the rest. Among themselves they go least recently attempted first, so one slow failing run cannot
    // keep another failed run from being retried.
    std::unordered_map<std::string, std::uint64_t> failed_before;
    {
        std::lock_guard lock(lost_replies_mu_);
        // A remembered run that is no longer eligible (finished elsewhere) is forgotten. Only
        // when the candidate list is whole, so an eligible run cut off by the limit is kept.
        if (candidates_listed && !out.capped) {
            const std::unordered_set<std::string> eligible(candidates.begin(), candidates.end());
            std::erase_if(failed_sweeps_,
                          [&](const auto& entry) { return !eligible.contains(entry.first); });
        }
        failed_before = failed_sweeps_;
    }
    const auto attempted = [&](const std::string& id) -> std::uint64_t {
        const auto it = failed_before.find(id);
        return it == failed_before.end() ? 0 : it->second; // 0: never failed, goes first
    };
    std::stable_sort(candidates.begin(), candidates.end(),
                     [&](const std::string& a, const std::string& b) {
                         return attempted(a) < attempted(b);
                     });

    // Pass 2: ONE short transaction per run, so a reply never waits on another run's rows, a
    // failing run does not roll back the others, and shutdown is honoured between runs.
    const auto started = std::chrono::steady_clock::now();
    for (const std::string& id : candidates) {
        if ((should_stop && should_stop()) ||
            std::chrono::steady_clock::now() - started > kDeadlineSweepBudget) {
            out.capped = true;
            break;
        }
        std::vector<std::string> lost;
        {
            std::lock_guard lock(lost_replies_mu_);
            if (const auto it = lost_replies_.find(id); it != lost_replies_.end())
                lost.assign(it->second.begin(), it->second.end());
        }
        ResponseDeadlineSweepOutcome::Run run;
        run.execution_id = id;
        RefreshEvents events;
        std::string why = "transaction failed";
        const bool ok = with_outbox_txn([&](PGconn* c, std::string& outbox_xid) -> bool {
            run = {};
            run.execution_id = id;
            events = RefreshEvents{};
            const auto fail = [&](const char* what, const pg::PgResult& r) {
                why = std::string(what) + ": " + PQresultErrorMessage(r.get());
                return false;
            };
            pg::PgResult lk = pg::exec_params(c, kLockSql, std::vector<std::string>{});
            if (lk.status() != PGRES_TUPLES_OK || PQntuples(lk.get()) == 0)
                return fail("advisory lock", lk);
            if (col_str(lk.get(), 0, 0) != "t")
                return true; // another replica is working
            // A real reply that committed first wins over this pass.
            if (!reconcile_targets(c, id)) {
                why = "settling stored replies failed";
                return false;
            }
            std::vector<std::string_view> lost_views(lost.begin(), lost.end());
            // `unknown` where the server knows it could not have recorded an answer: the run's
            // correlation was lost, it is older than the correlation records, or this agent's
            // status write failed here.
            const std::string expire =
                "WITH expired AS (UPDATE execution_tracker.execution_target t SET outcome = "
                "  CASE WHEN executions.correlation_lost OR executions.dispatched_at < "
                "            $1::bigint - " + std::to_string(kCorrelationRetentionSecs) +
                "         OR t.agent_id = ANY($3::text[]) THEN 'unknown' ELSE 'timed_out' END, "
                "  resolved_at = $1::bigint FROM execution_tracker.executions "
                "WHERE executions.id = $2 AND t.execution_id = executions.id "
                "  AND executions.status = 'running' "
                "  AND t.disposition = 'contacted' AND t.outcome = '' "
                "  AND t.last_signal_at + " + kWindowSql + " < $1::bigint "
                "  AND executions.deadline_at < $1::bigint "
                "RETURNING t.outcome) "
                "SELECT COUNT(*) FILTER (WHERE outcome = 'timed_out'), "
                "       COUNT(*) FILTER (WHERE outcome = 'unknown') FROM expired";
            pg::PgResult ur = pg::exec_params(
                c, expire.c_str(),
                std::vector<std::string>{std::to_string(now_secs), id,
                                         pg::to_text_array(lost_views)});
            if (ur.status() != PGRES_TUPLES_OK || PQntuples(ur.get()) != 1)
                return fail("expiring targets", ur);
            run.timed_out = to_i64(col(ur.get(), 0, 0));
            run.unknown = to_i64(col(ur.get(), 0, 1));
            // A run whose target count was never written (a crash after the record) takes it
            // from its targets once nothing is open.
            pg::PgResult repair = pg::exec_params(
                c,
                "UPDATE execution_tracker.executions e SET agents_targeted = c.n FROM ("
                "  SELECT COUNT(*) FILTER (WHERE disposition = 'contacted') AS n, "
                "         COUNT(*) FILTER (WHERE disposition = 'contacted' AND outcome = '') "
                "           AS open "
                "  FROM execution_tracker.execution_target WHERE execution_id = $1) c "
                "WHERE e.id = $1 AND e.status = 'running' AND e.agents_targeted = 0 "
                "  AND e.targets_state = 'recorded' AND NOT e.attempt_open "
                "  AND c.n > 0 AND c.open = 0",
                std::vector<std::string>{id});
            if (repair.status() != PGRES_COMMAND_OK)
                return fail("repairing the target count", repair);
            if (!refresh_counts_in_txn(c, id, events, outbox_xid)) {
                why = "recount failed";
                return false;
            }
            if (!events.terminal) {
                // Overdue with nothing open, and still not finished by the ordinary rules:
                // finish it, never as `succeeded` (see `overdue_clause`).
                const std::string overdue =
                    "SELECT 1 FROM execution_tracker.executions WHERE id = $1 "
                    "AND status = 'running' AND " + overdue_clause("$2") +
                    " AND NOT EXISTS (SELECT 1 FROM "
                    "execution_tracker.execution_target t WHERE t.execution_id = executions.id "
                    "AND t.disposition = 'contacted' AND t.outcome = '')";
                pg::PgResult od = pg::exec_params(
                    c, overdue.c_str(),
                    std::vector<std::string>{id, std::to_string(now_secs)});
                if (od.status() != PGRES_TUPLES_OK)
                    return fail("overdue check", od);
                if (PQntuples(od.get()) > 0) {
                    events = RefreshEvents{};
                    if (!refresh_counts_in_txn(c, id, events, outbox_xid, nullptr,
                                               /*force_incomplete=*/true)) {
                        why = "finishing an overdue run failed";
                        return false;
                    }
                }
            }
            if (events.terminal)
                run.finished_status = events.terminal_payload.value("status", "");
            return true;
        }); // transaction committed / lease released here — publishes below run lease-free.
        {
            std::lock_guard lock(lost_replies_mu_);
            if (ok) {
                failed_sweeps_.erase(id);
            } else {
                // Full: make room by forgetting the entry attempted longest ago.
                if (failed_sweeps_.size() >= kMaxFailedSweeps && !failed_sweeps_.contains(id))
                    failed_sweeps_.erase(std::ranges::min_element(
                        failed_sweeps_, {}, [](const auto& e) { return e.second; }));
                failed_sweeps_[id] = ++sweep_attempt_;
            }
        }
        if (!ok) {
            ++out.failed_runs;
            spdlog::warn("ExecutionTracker::sweep_response_deadlines: execution_id={} sweep "
                         "not confirmed: {}",
                         id, why);
            continue;
        }
        publish_refresh_events(id, events);
        if (run.timed_out == 0 && run.unknown == 0 && run.finished_status.empty())
            continue; // nothing changed: nothing to report or audit
        // Said as soon as the change is committed: the audit row is written later, and a crash
        // before then must still leave the run named in the log.
        spdlog::info("ExecutionTracker::sweep_response_deadlines: execution_id={} timed_out={} "
                     "unknown={} finished={}",
                     id, run.timed_out, run.unknown,
                     run.finished_status.empty() ? std::string("no") : run.finished_status);
        out.timed_out_targets += run.timed_out;
        out.unknown_targets += run.unknown;
        out.execution_ids.push_back(id);
        out.runs.push_back(std::move(run));
    }
    return out;
}

} // namespace yuzu::server
