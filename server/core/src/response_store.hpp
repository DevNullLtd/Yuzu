#pragma once

/// @file response_store.hpp
/// Agentic command/instruction response store — born on SQLite, migrated to
/// PostgreSQL (ADR-0006/0008/0009/0039, schema `response_store`). Two tables:
/// `responses` (per-agent result rows) + `response_facets` (denormalised
/// column values powering the dashboard's facet filters). High-write (every
/// command result from every agent), TTL'd (default 90-day retention via
/// `reap_expired()`, called from the server's maintenance tick), a `/echo`-
/// and executions-drawer read source.
///
/// Substrate contract (ADR-0008/0012): holds a `pg::PgPool&`, migrates at
/// construction on a pinned lease, schema-qualifies every runtime statement
/// (`response_store.responses`). No `sqlite3_changes()` (#1033) — mutators
/// check the `PgResult` status / use `RETURNING` directly.
///
/// Failure posture (ADR-0012 §1 / ADR-0039), split by operation class:
///  - **Ingest (`store`)**: FAIL-SOFT (ADR-0037 shape). A dropped result row
///    is re-derivable operational telemetry (the executions ladder tracks the
///    command; the agent's result is best-effort persisted for the
///    drawer/Echo). Never blocks the gRPC thread. Drops counted
///    (`yuzu_server_response_ingest_dropped_total{reason}`).
///  - **Reads** (`query`/`query_by_execution`/`get_by_instruction`/
///    `query_by_ids`/`aggregate`/`distinct_agent_ids`/`facet_values`/
///    `facet_agent_ids`/`facet_response_ids`): degrade-distinguishable at the
///    seam (`std::optional<std::vector<...>>`, nullopt = degrade) +
///    `yuzu_server_response_read_degrade_total{reason,source}` + a sampled
///    log. NOT the catastrophic-read class — these feed the executions
///    drawer / Echo dashboard, not an enforce/target/authz decision, so
///    consumers may render degraded (503 on the REST twin, empty +
///    degrade-banner on the dashboard) — but the seam MUST distinguish empty
///    from degraded. The #1634 group-scoped-read seam (`ResponseQuery{
///    .agent_id}`) is preserved exactly.
///  - **`finalize_terminal_status` / a future `delete_by_instruction`**:
///    fail-hard — the existing tri-state `FinalizeResult` already
///    distinguishes "updated" / "no matching row" / "SQL error"; ported via
///    `RETURNING` (no `sqlite3_changes()`).
///  - **Backfill**: SKIPPABLE (ADR-0009's skippable class) — responses are
///    TTL'd operational data, not authoritative config or compliance
///    evidence. No `migrate_from_sqlite`; the legacy `responses.db` is never
///    read. See ADR-0039.

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "bounded_audit_budget.hpp"
#include "response_tier_filter.hpp"

namespace yuzu {
class MetricsRegistry;
}

namespace yuzu::server::pg {
class PgPool;
}

namespace yuzu::server {

/// Longest facet value, in bytes, that is persisted to `response_facets`. A longer
/// value is EXCLUDED from the response's facets, never truncated (a prefix would be a
/// different value than the one the agent reported); the response row, its output and
/// every other facet still persist. The length is measured on the sanitized value, the
/// form ingest stores.
///
/// Why 2048: `response_facets.value` is in the primary key (response_id, col_idx,
/// value) and in `idx_facets_query (instruction_id, col_idx, value)`. A btree tuple
/// over 2704 bytes is refused (PostgreSQL 18.4, 8 KB pages), and one refused row fails
/// the whole multi-row INSERT, so every facet of the response is lost. Measured against
/// a copy of both indexes with incompressible values: the largest value that inserts is
/// about 2680 minus len(instruction_id) bytes (2644 at a 40 byte id, 2620 at 64, 2484 at
/// 200). A value that compresses well gets past that, because the limit applies to the
/// COMPRESSED index entry (the "index row requires N bytes, maximum size is 8191"
/// error): measured on PostgreSQL 18.4 against a copy of both indexes, 99,999 bytes of
/// repeated text inserted and 499,998 were rejected, while 2,560 bytes of incompressible
/// text inserted and 2,688 were rejected.
/// The byte length alone therefore decides here. 2048 leaves about 630 bytes for the
/// instruction_id, whose length the ingest path does not bound (it is the id the agent
/// echoes; the longest the server mints is about 60 bytes); a longer id still fails the
/// facet batch, which is counted as `batch_failed`.
inline constexpr std::size_t kMaxFacetValueBytes = 2048;

/// The one over-bound rule, on a value already in its stored (sanitized) form. Ingest calls
/// this directly on the sanitized value.
inline bool facet_value_over_bound(std::string_view value) noexcept {
    return value.size() > kMaxFacetValueBytes;
}

/// The same rule for a filter value a caller typed: it is measured in the form ingest would
/// store it, so a raw value that the text scrub (each NUL or invalid UTF-8 byte becomes a
/// 3-byte U+FFFD) grows past the bound is over-bound too. The preview helper and the
/// dashboard call this one, never `facet_value_over_bound` on a raw filter value.
bool facet_filter_value_over_bound(std::string_view raw_value);

/// The stored form of a typed filter value: exactly what ingest would persist for the same
/// bytes (each NUL or invalid UTF-8 byte becomes a 3-byte U+FFFD). The facet lookups bind the
/// same scrubbed form (they call the same scrub directly, not this wrapper), and any reader that
/// compares a typed filter against decoded response text in C++ (the dashboard's per-line
/// re-filter) must compare against this, never the raw value.
std::string facet_filter_stored_form(std::string_view raw_value);

/// `yuzu_server_response_facets_dropped_total{reason}`: facet rows (distinct
/// (column, value) pairs) of a response that did not persist, by reason. Counted only
/// once the response has been stored, and the response row itself is stored in every
/// counted case. If the SAVEPOINT machinery itself fails (SAVEPOINT creation, or the
/// ROLLBACK TO after a failed batch), the transaction is aborted and the whole response
/// is dropped: that is counted by `yuzu_server_response_ingest_dropped_total{query_error}`
/// only, and no facet counter moves.
inline constexpr const char* kResponseFacetsDroppedMetric =
    "yuzu_server_response_facets_dropped_total";
/// `value_too_long`: excluded because longer than `kMaxFacetValueBytes`.
inline constexpr const char* kFacetDropValueTooLong = "value_too_long";
/// `cap`: distinct facets past the per-response cardinality cap.
inline constexpr const char* kFacetDropCap = "cap";
/// `batch_failed`: the facet INSERT batch failed and was rolled back to its savepoint,
/// so none of the response's facets persisted (the response itself committed).
inline constexpr const char* kFacetDropBatchFailed = "batch_failed";

/// Describe and pre-seed every reason of the facets-dropped counter at zero, so an idle
/// server exports the series. Called once at startup from `ServerImpl`.
void seed_response_facet_metrics(yuzu::MetricsRegistry& m);

/// A cap-refused legacy terminal can rely on the existing terminal for its pair. A
/// cap-refused attempt-stamped terminal returns Failed because the existing row might
/// belong to another attempt; its evidence was not persisted.
enum class StoreOutcome {
    Stored,         ///< the frame is persisted
    CappedTerminal, ///< a terminal frame the cap refused: the pair already holds a terminal row
    CappedRunning,  ///< a non-terminal frame the cap refused: its output is not stored
    Failed          ///< not persisted (store closed, a NUL in an identity field, or the transaction)
};

/// Durable for a persisted frame or a cap-refused legacy terminal whose pair already has a terminal.
[[nodiscard]] constexpr bool store_outcome_durable(StoreOutcome o) noexcept {
    return o == StoreOutcome::Stored || o == StoreOutcome::CappedTerminal;
}

struct StoredResponse {
    int64_t id{0};
    std::string instruction_id;
    std::string agent_id;
    int64_t timestamp{0}; // epoch seconds
    /// Server-side ingest wall-clock in epoch milliseconds (UAT
    /// 2026-05-06 #10). Stamped by ResponseStore::store at insert time
    /// so the executions drawer's per-agent row can render the actual
    /// arrival time instead of the agent-claimed timestamp. Legacy
    /// rows (pre-v3) read 0; renderers fall back to `timestamp * 1000`.
    int64_t received_at_ms{0};
    int status{0}; // CommandResponse::Status enum value
    std::string output;
    std::string error_detail;
    int64_t ttl_expires_at{0}; // 0 = use default retention
    std::string plugin;        // plugin name (for schema lookup + facets)
    /// Execution row id (from `executions.id`) that produced this response.
    /// Empty for legacy rows (pre-PR-2) and for out-of-band dispatch paths
    /// (CLI / direct gRPC) that don't go through the workflow routes.
    /// Populated by the in-memory command_id→execution_id mapping in
    /// AgentServiceImpl when a response arrives. Indexed via
    /// idx_resp_execution_ts for the `query_by_execution` exact-correlation
    /// path; legacy callers continue to use `query()` keyed by
    /// instruction_id+timestamp window.
    std::string execution_id;
    /// CC-07 plugin→host typed result status (agent.proto CommandResponse
    /// .plugin_result_status, mirrors YuzuResultStatus from
    /// sdk/include/yuzu/plugin.h). 0 (PLUGIN_RESULT_UNDECLARED) for legacy
    /// rows written before this column existed and for any response whose
    /// plugin never reported a typed status.
    int plugin_result_status{0};
    /// The output ordinal survives terminal backfill. Only terminal evidence supplies a total.
    std::string response_attempt_id;
    uint64_t response_frame_position{0};
    std::optional<uint64_t> response_frame_count;
    int response_completeness{0};
    /// The persisted output is readable, but altered bytes cannot witness a source row.
    bool response_frame_repaired{false};
};

/// A facet value from the response_facets index.
struct FacetValue {
    std::string value;
    int64_t line_count{0}; // total lines across responses with this value
};

/// Filter criteria for faceted queries.
struct FacetFilter {
    int col_idx{-1};   // column index (0-based, excl. Agent column)
    std::string value; // exact match
};

inline constexpr char kResponseIngestTruncation[] = "\n...[truncated by server ingest cap]";
inline constexpr char kResponseRowsTruncation[] = "\n...[rows past per-agent cap dropped]";

struct ResponseQuery {
    std::string agent_id;
    int status{-1};   // -1 = any
    /// Epoch-second bounds, PRESENCE-tracked (#4644): an unset optional is "no bound on that
    /// side"; a set value is a literal bound (`timestamp >= *since`, `timestamp <= *until`).
    /// A literal 0 is NOT a sentinel -- the old `int64_t{0}` default made an omitted bound and a
    /// computed window that collapsed to 0 indistinguishable, so the latter silently returned
    /// the whole table. The REST/MCP edge rejects `until <= 0`; `since == 0` is a harmless
    /// literal bound (every stored timestamp is positive).
    std::optional<int64_t> since;
    std::optional<int64_t> until;
    int limit{100};
    int offset{0};
    /// `query_by_execution` only: continue a newest-first read past the row with this
    /// (`timestamp`, `id`), the last row of the previous page. Only rows that sort after it in
    /// that read's order (`timestamp DESC, id DESC`) are returned, so a page boundary inside a
    /// tied timestamp, or a row reaped between two pages, never skips or repeats a row (an
    /// `offset` walk can do both). The other reads do not honour it.
    std::optional<std::pair<int64_t, int64_t>> continue_after;
    /// An execution's frame read groups by agent, with insertion id ascending within a stream.
    /// An empty agent with id zero starts the walk. Mutually exclusive with continue_after.
    std::optional<std::pair<std::string, int64_t>> frames_after;

    /// `query` and `query_bounded`: rank candidate rows by `id DESC` alone instead of `timestamp DESC,
    /// id DESC`. The live poll sets it because ids are the one order its reducer trusts (the
    /// stored timestamp is the server's receipt time in epoch seconds, and it can step backwards
    /// on a server clock step or across replicas), so the newest ROW (a separately inserted
    /// terminal row, when the chunks were not finalized in place) survives the row limit and the
    /// byte cut. Only the ranking changes: the WHERE
    /// clause, the scope clause and the tier clause are untouched. For a fresh per-command poll
    /// only: on a very large, old `instruction_id` the planner can pick a backward primary-key
    /// scan, which is slow (measured 267 ms warm over 1.9 M rows) though still correct. The
    /// other reads do not honour it.
    bool order_by_id{false};
    /// `query_bounded` only: also return `BoundedResponses::facts`, four facts computed over EVERY
    /// row the query's WHERE admits (the same predicates, scope clause and tier clause as the row
    /// read, so a `status`, `since` or `until` filter narrows the facts exactly as it narrows the
    /// rows), not only over the rows that survive the row limit and the byte cut. The live poll
    /// sets it so a stored device failure, a terminal row and an `error|` head chunk are still seen
    /// when later rows push the older ones out of the bounded read. Facts are PER AGENT: with an
    /// empty `agent_id` the WHERE would span every agent, so the store returns no facts then.
    /// Cost: three scans of the (instruction_id, agent_id) pair, so O(rows of the pair), bounded by
    /// `--response-max-rows-per-agent` (default 256: about 1 ms a read; measured about 110 ms at
    /// the 65536 maximum). Other callers, and every caller that leaves it false, get byte-identical
    /// SQL and no facts.
    bool with_decision_facts{false};
};

/// Management-group scope filter for `aggregate()`, `query()`, and
/// `query_by_execution()` (#1634) — a DEDICATED parameter, deliberately NOT a
/// field on `ResponseQuery`. A folded aggregate cannot be post-filtered, and a
/// post-fetch filter on a LIMIT-bounded row read is the same ADR-0017 INV-3
/// defect (a confined caller's page can come back short/empty despite visible
/// rows past a cap consumed by hidden ones) — so all three push the caller's
/// in-scope agent set into the SQL WHERE clause before LIMIT/aggregate via the
/// shared `append_scope_clause` helper. Kept off the shared `ResponseQuery`
/// struct so a caller can never silently pass an unpopulated/wrong-typed scope
/// field and get an unintentionally-unrestricted read — this is a SEPARATE
/// parameter a caller passes explicitly (its default is `std::nullopt`,
/// legacy-open, matching every pre-#1634 call site's behavior — an existing
/// caller that doesn't yet pass one is unaffected, not silently broken; a
/// NEW confinement-aware caller must pass its resolved scope explicitly to
/// get a restricted read).
///   * `nullopt`           = no scoping (legacy-open / RBAC-disabled / global
///                           operator — totals over all agents, any scale).
///   * engaged + NON-empty = restrict to `agent_id = ANY(the set)`.
///   * engaged + EMPTY     = the operator can see none → ZERO rows (`AND 1=0`),
///                           never a silent unfiltered read (also the fail-closed
///                           sink for a corrupt RBAC store / a store-read error).
using AggregateScope = std::optional<std::vector<std::string>>;

/// Text longer than this many CHARACTERS is cut by the store in `BoundedFacts` (a decision fact
/// needs a bounded prefix, never a whole row).
inline constexpr int kBoundedFactsTextChars = 256;

/// Decision facts over every row the query's WHERE admits (see `ResponseQuery::with_decision_facts`).
/// The row limit and the byte cut never change them: each is computed in SQL before the cut, over
/// the rows the scope and tier clauses admit, so a row the caller may not read cannot affect them.
struct BoundedFacts {
    /// Some permitted row has status >= 2 (a failure).
    bool any_failed{false};
    /// Some permitted row has status >= 1 (a success or a failure: the command finished). The poll's
    /// rule on purpose: the store's own cap probe treats `status <> 0` as terminal, so a negative
    /// status is terminal there and not here.
    bool any_terminal{false};
    /// `error_detail` of the NEWEST failing row by id, cut to `kBoundedFactsTextChars` characters;
    /// empty when none failed.
    std::string failed_detail;
    /// `output` of the OLDEST permitted row whose output is non-empty, cut to
    /// `kBoundedFactsTextChars` characters; empty when no row has output.
    std::string head_output;
};

/// Result of `ResponseStore::query_bounded()`: the kept rows plus WHY any rows were
/// left out. Both flags can be true at once (a byte cut inside a result that also
/// exceeded the row limit); a caller that needs one cause reports `byte_cap_hit`
/// first (the tighter, payload-driven bound).
struct BoundedResponses {
    std::vector<StoredResponse> rows;
    /// More matching rows existed beyond `limit` (precise: the store fetched limit+1
    /// candidate rows to know, so exactly `limit` matching rows is NOT flagged).
    bool row_cap_hit{false};
    /// At least one row within `limit` was left out because the cumulative
    /// `octet_length(output) + octet_length(error_detail)` had already reached the
    /// payload cap.
    bool byte_cap_hit{false};
    /// `PQresultMemorySize()` of the libpq result the query materialised, i.e. what the
    /// fetch actually held (kept rows' columns plus per-row/field overhead and the two
    /// `meta` columns). Observability and a test seam for the byte bound; not a request
    /// limit. 0 when the query returned no rows.
    std::size_t result_bytes{0};
    /// Set only when `ResponseQuery::with_decision_facts` was true.
    std::optional<BoundedFacts> facts;
};

enum class AggregateOp { Count, Sum, Avg, Min, Max };

struct AggregationQuery {
    std::string group_by; // "status" or "agent_id"
    AggregateOp op{AggregateOp::Count};
    std::string op_column; // column for sum/avg/min/max
};

struct AggregationResult {
    std::string group_value;
    int64_t count{0};
    double aggregate_value{0.0};
};

/// Default retention (days) — matches the pre-migration SQLite default.
inline constexpr int kDefaultResponseRetentionDays = 90;

/// Default rows per (instruction_id, agent_id) pair (#561): about 16 MiB at the agent's
/// ~64 KiB flush size; see response_cap_rules.hpp.
inline constexpr int kDefaultResponseMaxRowsPerAgent = 256;

/// The cap-refusal warning budget treats two keys that share this many leading bytes as ONE agent,
/// so it covers a whole agent id (auth::kMaxAgentIdLength, 256; asserted in response_store.cpp
/// where both are visible).
inline constexpr std::size_t kCapLogBudgetKeyBytes = 256;

class ResponseStore {
public:
    /// Borrows the shared pool and runs the `response_store` schema
    /// migration on a pinned lease. `is_open()` is false if the lease was
    /// empty or the migration failed. `now_fn`, when set, replaces
    /// `reap_expired()`'s process-clock read (`std::chrono::system_clock`) —
    /// unset (default) uses the real clock; this is a test seam only (mirrors
    /// `GuaranteedStateStore`'s), never wired from production. This value
    /// feeds ONLY the cheap pre-transaction plausibility check — every
    /// retention DECISION reads PostgreSQL's own clock instead
    /// (`AuditStore::cleanup_once`'s `#2360/1d` shape), so `now_fn` can
    /// never move a reap verdict.
    explicit ResponseStore(pg::PgPool& pool, int retention_days = kDefaultResponseRetentionDays,
                           std::function<int64_t()> now_fn = nullptr,
                           int max_rows_per_agent = kDefaultResponseMaxRowsPerAgent);

    ResponseStore(const ResponseStore&) = delete;
    ResponseStore& operator=(const ResponseStore&) = delete;

    [[nodiscard]] bool is_open() const noexcept { return open_; }
    /// The retention window this store was constructed with and actually
    /// enforces (days; <= 0 means "never expire"). Read-only: the value is
    /// copied at construction and never re-read, so this is the ENFORCED
    /// figure, which can differ from Config / a stored runtime override.
    [[nodiscard]] int retention_days() const noexcept { return retention_days_; }

    /// Wire a metrics registry for `yuzu_server_response_read_degrade_total{reason,source}`
    /// (degrade-distinguishable reads), `yuzu_server_response_ingest_dropped_total{reason}`
    /// (fail-soft ingest) and `yuzu_server_response_reap_passes_total{result}` (the
    /// retention sweep). Set ONCE during single-threaded startup, before serving
    /// — the pointer is read without synchronisation on serving threads. A null
    /// registry (default, e.g. unit tests) disables emission; every emit site is
    /// null-guarded.
    void set_metrics(yuzu::MetricsRegistry* m) noexcept { metrics_ = m; }
    /// Called by an ingest write (store / finalize_terminal_status) before it retries a timed-out
    /// connection acquire. The response ingest gate wires its `yield_for_retry` here, so the
    /// caller's permit is given back across the retry; returning false abandons the retry (the
    /// write is counted ingest_dropped_total{reason=ingest_gate_timeout}). Set once at boot.
    void set_ingest_retry_yield(std::function<bool()> yield) { ingest_retry_yield_ = std::move(yield); }

    /// Fail-soft ingest: a response row + its derived facet rows (from the
    /// plugin output schema). A lease/transaction/insert failure is logged +
    /// counted (`yuzu_server_response_ingest_dropped_total{reason}`), never
    /// throws, never blocks the gRPC thread. The response INSERT and every
    /// facet INSERT run in ONE transaction; ALL facets are written as a
    /// single batched multi-row INSERT under ONE SAVEPOINT (chunked to stay
    /// under libpq's param ceiling), not one savepoint per facet — a
    /// per-facet savepoint mints a subtransaction XID per distinct value,
    /// and a wide tabular output (>64 distinct facet values) suboverflows
    /// the ingest txn's snapshot onto the shared server pool (ADR-0039
    /// §Facet ingest). A facet-batch failure rolls back to the savepoint
    /// and the response row still commits (Postgres aborts the WHOLE
    /// transaction on any failed statement, unlike SQLite — the ADR-0038
    /// lesson); only the response INSERT itself failing aborts the whole
    /// call.
    ///
    /// Two independent bounds: per-row bytes (kMaxIngestBytes) and per-pair rows
    /// (max_rows_per_agent, #561); refused frames count on
    /// yuzu_server_response_ingest_dropped_total{reason="per_agent_cap"}, and a refusal marks
    /// the pair's newest retained row (the one before the gap) so a reader can tell the tail
    /// was dropped.
    /// Exact semantics: response_cap_rules.hpp.
    /// Returns the outcome (see `StoreOutcome`; `store_outcome_durable` is the one-bit view the
    /// ingest sites record as a lost answer). Callers that do not need it may ignore it.
    /// When supplied, output_repaired reports that the stored output needed a byte or size repair.
    StoreOutcome store(const StoredResponse& resp, bool* output_repaired = nullptr);

    /// Tri-state outcome of `finalize_terminal_status` so callers can
    /// distinguish "we updated rows in place" from "no matching RUNNING
    /// row exists" from "the SQL itself errored". Conflating the latter
    /// two (bool return) caused UP-3 / chaos CH-1 — under a transient
    /// failure the caller fell through to insert and re-created the
    /// empty-output sentinel that the original UAT-#11 fix removed.
    enum class FinalizeResult {
        Updated, ///< 1+ rows had their status changed; do NOT also insert.
        NoRow,   ///< 0 rows matched; caller should insert the terminal frame.
        Error,   ///< SQL/lease failed; caller should log, NOT insert.
    };

    /// Update existing RUNNING `responses` rows' status when a terminal
    /// CommandResponse frame (SUCCESS / FAILURE / TIMEOUT / REJECTED)
    /// arrives carrying no output — the data already lives in the prior
    /// RUNNING row(s). Fail-hard (RETURNING, no `sqlite3_changes()`).
    /// Scope is (instruction_id, agent_id, execution_id, attempt). Legacy terminals only
    /// backfill unstamped RUNNING rows. A modern terminal also checks finalized rows
    /// of its own attempt on replay. The frame ordinal is never overwritten. The
    /// execution_id match preserves the PR-2 invariant that re-mapped
    /// command_ids (retry under a new execution row) don't fold a
    /// terminal frame back onto rows tagged with the old execution_id.
    /// Empty execution_id matches empty (legacy / out-of-band callers).
    ///
    /// `plugin_result_status` (CC-07, PR1.1) is written into the same
    /// updated row(s) — without this the empty-output terminal frame path
    /// (the normal shape for a command that already streamed output via
    /// RUNNING frames) would silently leave the row's typed status at its
    /// prior value (0/UNDECLARED for a freshly-inserted RUNNING row) even
    /// though the terminal frame carried a real one.
    FinalizeResult finalize_terminal_status(const std::string& instruction_id,
                                            const std::string& agent_id, int terminal_status,
                                            const std::string& error_detail,
                                            const std::string& execution_id,
                                            int plugin_result_status,
                                            const std::string& response_attempt_id = {},
                                            std::optional<uint64_t> response_frame_count = std::nullopt,
                                            int response_completeness = 0);

    /// Shortens the lifetime of the rows stored for `instruction_id` from `agent_id` so they expire
    /// `keep` from now: one UPDATE of `ttl_expires_at` to the store's own clock (the source
    /// `compute_ttl_epoch` uses) plus `keep`, only where the row has a LATER expiry, so it never
    /// extends a lifetime and never gives a row kept forever (`ttl_expires_at = 0`, a server set to
    /// keep responses forever) an expiry: such a row is left alone. For the quarantine
    /// reconciler's recurring status replies, which would otherwise accumulate at the default
    /// retention (#7627). Bounded acquire; returns false on any failure (the rows then keep the
    /// lifetime they had). Not a read.
    [[nodiscard]] bool shorten_ttl(const std::string& instruction_id, const std::string& agent_id,
                                   std::chrono::seconds keep);

    // -- Reads: the Forensics tier (#4990) -------------------------------------------------------
    //
    // EVERY public read below takes a `const ResponseTierFilter& tier` as its second parameter
    // (`total_count`: its only one) with NO default value, so a read cannot be written without
    // deciding what the caller may see. The filter is pushed into the SQL beside the agent scope
    // (before ORDER BY / LIMIT / OFFSET / GROUP BY), so paging, aggregates, facet distincts and the
    // `query_bounded` cap flags are computed over the PERMITTED rows only; a filtered row is simply
    // absent, exactly like a row that does not exist. `response_facets` carries no `plugin`, so the
    // facet reads test the owning `responses` row with an EXISTS. `plugin` is compared lowercased
    // (ingest stores it as the agent sent it). A NEW public read method must take the filter too.

    /// Degrade-distinguishable read: `std::nullopt` on a store/pool/query
    /// failure (see the file header's posture note); an engaged EMPTY vector
    /// is a genuine "no rows" result.
    /// `scope` (#1634, ADR-0017 INV-3): applied as SQL `agent_id = ANY(...)` /
    /// `AND 1=0` BEFORE `ORDER BY`/`LIMIT`/`OFFSET`, same semantics and same
    /// type as `aggregate()`'s scope below. Post-fetch filtering a paginated
    /// read is a fail-open pagination bug — a confined caller's page can come
    /// back short or empty even though visible rows exist past the hidden
    /// ones a route-level filter would have dropped after the LIMIT already
    /// truncated them. `nullopt` (the default) is byte-identical to every
    /// pre-#1634 caller.
    [[nodiscard]] std::optional<std::vector<StoredResponse>>
    query(const std::string& instruction_id, const ResponseTierFilter& tier,
          const ResponseQuery& q = {}, const AggregateScope& scope = std::nullopt) const;
    /// Byte-aware variant of `query()` for the two EXPORT routes (#4703). Same
    /// predicates, same resolve-then-scope push-down (ADR-0017 INV-3: the scope clause is
    /// in the WHERE before any cut), but the cut is made IN SQL so neither libpq's
    /// PGresult nor the parsed vector ever holds more than roughly `max_payload_bytes` of
    /// `output`+`error_detail` (plus one final row of up to about 4 MiB for text output, about 12 MiB for
    /// output dense in invalid bytes or NULs: each field is cut to 2 MiB at ingest before invalid bytes
    /// and NULs become 3-byte U+FFFD; that includes the `error_detail` that
    /// `finalize_terminal_status` writes for a terminal frame):
    ///   1. a sizing pass over the (at most limit+1) candidate rows reads only
    ///      `octet_length(output)+octet_length(error_detail)` -- Postgres answers that
    ///      from the TOAST pointer without detoasting (measured: 0.05 ms vs 207 ms for
    ///      `length()` over 400 x 512 KiB rows) -- and a running SUM in export order;
    ///   2. only rows whose PRECEDING cumulative size is still below the cap are joined
    ///      back to fetch the full columns (the first row is always kept, so a single row
    ///      larger than the cap still makes progress).
    /// Export order is `timestamp DESC, id DESC` (the id tiebreak makes the cut deterministic),
    /// or `id DESC` alone when `q.order_by_id` is set. `query()` uses the same ordering.
    /// With `q.with_decision_facts` (and a non-empty `q.agent_id`) the same statement also computes
    /// `BoundedResponses::facts` over all rows the WHERE admits, before the cut.
    /// `q.offset` is ignored. A
    /// concurrent delete between the two steps is one statement, so the snapshot is
    /// consistent. Returns nullopt on store-degraded, exactly like `query()`.
    [[nodiscard]] std::optional<BoundedResponses>
    query_bounded(const std::string& instruction_id, const ResponseTierFilter& tier,
                  const ResponseQuery& q, const AggregateScope& scope,
                  std::size_t max_payload_bytes) const;
    /// Exact-correlation lookup keyed on `execution_id` (PR 2). Empty
    /// `execution_id` is rejected (returns an engaged empty vector, NOT
    /// nullopt) — that sentinel is the legacy path; callers must fall back
    /// to `query()` if they support pre-PR-2 data. `scope`: see `query()`.
    /// Order is `timestamp DESC, id DESC` (total); `q.continue_after` pages it by keyset.
    [[nodiscard]] std::optional<std::vector<StoredResponse>>
    query_by_execution(const std::string& execution_id, const ResponseTierFilter& tier,
                       const ResponseQuery& q = {},
                       const AggregateScope& scope = std::nullopt) const;
    [[nodiscard]] std::optional<std::vector<StoredResponse>>
    get_by_instruction(const std::string& instruction_id, const ResponseTierFilter& tier) const;
    [[nodiscard]] std::optional<std::vector<AggregationResult>>
    aggregate(const std::string& instruction_id, const ResponseTierFilter& tier,
              const AggregationQuery& aq, const ResponseQuery& filter = {},
              const AggregateScope& scope = std::nullopt) const;
    /// `aggregate()`'s own `group_by`/`op_column` allow-lists, exposed so a
    /// route handler can validate CLIENT-supplied values before calling in
    /// (#2691, Doomgoose finding #2) — an allow-list miss inside `aggregate()`
    /// itself returns `nullopt`, degrade-distinguishable from "no rows" but
    /// NOT from a real store/pool failure, so a caller that maps every
    /// `nullopt` to 503 pages the degrade alert for what is actually a caller
    /// typo. Single source of truth: both this accessor and `aggregate()`'s
    /// own internal check read the same list.
    [[nodiscard]] static const std::vector<std::string>& allowed_group_by();
    [[nodiscard]] static const std::vector<std::string>& allowed_op_column();
    /// Distinct agent_ids that have a response row for this instruction,
    /// ordered by agent_id (deterministic). Used to resolve a management-group
    /// scoped aggregate (#1634): enumerate the candidates, keep only those the
    /// per-agent scope predicate admits, then pass the survivors back as the
    /// `aggregate()` `scope` argument so the WHERE clause excludes out-of-scope
    /// rows from the totals. Bounded by one instruction's fan-out.
    ///
    /// Returns `nullopt` on a store-read error — DISTINCT from an empty
    /// vector (the instruction genuinely has no rows). The caller MUST fail
    /// closed on `nullopt` (scope to the empty set → zero rows), never treat
    /// an errored read as "no agents to drop" → unrestricted (governance
    /// #1634 unhappy-path UP-2).
    [[nodiscard]] std::optional<std::vector<std::string>>
    distinct_agent_ids(const std::string& instruction_id, const ResponseTierFilter& tier) const;
    /// `execution_id`-keyed twin of `distinct_agent_ids` (#1634), same
    /// nullopt-on-error / fail-closed contract — for callers (MCP
    /// `query_responses`'s execution_id path) that key their query by
    /// `execution_id` rather than `instruction_id`.
    [[nodiscard]] std::optional<std::vector<std::string>>
    distinct_agent_ids_by_execution(const std::string& execution_id,
                                    const ResponseTierFilter& tier) const;
    /// Total response count. Degrades to 0 (matches the pre-migration
    /// contract; not in the ADR-0039 optional-wrapped set — this is an
    /// operator-facing gauge, not a fan-out/authz decision input).
    [[nodiscard]] std::size_t total_count(const ResponseTierFilter& tier) const;

    // -- Faceted queries (for dashboard filtering at scale) --------------------

    /// Distinct facet values for a column within an instruction's results.
    /// `agent_scope`: `nullopt` = unfiltered (existing behaviour, byte-
    /// identical SQL). Engaged and empty = success-empty (`{}`) WITHOUT
    /// acquiring a connection or running a query — a degraded store still
    /// answers success-empty under a zero-visibility scope, the fail-closed
    /// caller posture ADR-0017 requires (#1712, #2691 degrade-vs-empty
    /// distinguishability). Engaged and non-empty = the aggregate is
    /// confined IN SQL (`agent_id = ANY(...)`) before it runs (ADR-0017
    /// INV-3), never post-filtered in C++.
    [[nodiscard]] std::optional<std::vector<FacetValue>>
    facet_values(const std::string& instruction_id, const ResponseTierFilter& tier, int col_idx,
                 const std::optional<std::vector<std::string>>& agent_scope = std::nullopt) const;

    /// Distinct agent IDs that have a matching facet value.
    [[nodiscard]] std::optional<std::vector<std::string>>
    facet_agent_ids(const std::string& instruction_id, const ResponseTierFilter& tier,
                    const std::vector<FacetFilter>& filters) const;

    /// Count of distinct agents matching facet filters. `nullopt` on a
    /// store/pool/query failure — DISTINCT from an empty `filters` (a genuine
    /// 0, no scoped count to report) and from a query that found zero
    /// matches (also a genuine 0). Was a plain `int64_t` degrading silently
    /// to 0 for every one of those cases alike; the group-creation dashboard
    /// flow this feeds must not read a store outage as "0 agents match"
    /// (#2691, Doomgoose finding #7).
    /// `agent_scope`: `nullopt` = unfiltered (existing behaviour, byte-
    /// identical SQL). Engaged and empty = success-empty (`0`) WITHOUT
    /// acquiring a connection or running a query — a degraded store still
    /// answers success-empty under a zero-visibility scope, the fail-closed
    /// caller posture ADR-0017 requires (#1712, #2691 degrade-vs-empty
    /// distinguishability). Engaged and non-empty = the aggregate is
    /// confined IN SQL (`agent_id = ANY(...)`) before it runs (ADR-0017
    /// INV-3), never post-filtered in C++.
    [[nodiscard]] std::optional<int64_t>
    facet_agent_count(const std::string& instruction_id, const ResponseTierFilter& tier,
                      const std::vector<FacetFilter>& filters,
                      const std::optional<std::vector<std::string>>& agent_scope = std::nullopt) const;

    /// Total result line count matching facet filters. Same
    /// degrade-distinguishable posture as facet_agent_count (#2691).
    [[nodiscard]] std::optional<int64_t>
    facet_line_count(const std::string& instruction_id, const ResponseTierFilter& tier,
                     const std::vector<FacetFilter>& filters) const;

    /// Load specific responses by their IDs (for two-phase filtered display).
    [[nodiscard]] std::optional<std::vector<StoredResponse>>
    query_by_ids(const std::vector<int64_t>& response_ids, const ResponseTierFilter& tier) const;

    /// Response IDs that match all given facet filters.
    [[nodiscard]] std::optional<std::vector<int64_t>>
    facet_response_ids(const std::string& instruction_id, const ResponseTierFilter& tier,
                       const std::vector<FacetFilter>& filters, int limit = 200,
                       int offset = 0) const;

    /// Clock-guarded retention sweep (#2496 `gc_sweep` shape — ADR-0038's
    /// port to this store, ADR-0039). Called from the server's maintenance
    /// tick (~60-minute cadence, matching the old background thread's
    /// default `cleanup_interval_min`). One sweeping replica at a time via
    /// `pg_try_advisory_xact_lock`; every decision reads PostgreSQL's own
    /// clock (read inside the lock, after it), not this replica's process
    /// clock (#2691, transplanted from #2663/#2360) — a durable `gc_meta`
    /// reading + anomaly-fact-set guards against a skewed wall clock
    /// mass-expiring live rows, and a durable `bootstrap_settled` marker
    /// declines once on a fresh database with no usable prior reading
    /// (#2579). `response_facets` rows are removed via `ON DELETE CASCADE`
    /// from `responses` — a single DELETE on `responses` reaps both tables.
    /// Emits `yuzu_server_response_reap_passes_total{result=swept|capped|
    /// noop|declined|declined_no_anchor|failed|skipped_lock}`.
    void reap_expired();

    /// Cumulative responses reaped (lock-free counter for Prometheus scraping
    /// / test observability) — the disposal-evidence twin of the reap-pass
    /// metric, mirrors GuaranteedStateStore's `events_reaped_total()`.
    [[nodiscard]] uint64_t responses_reaped_total() const noexcept {
        return responses_reaped_.load();
    }

    /// Cumulative `response_facets` rows deleted by reap's EXPLICIT
    /// pre-drain loop specifically (#2691, Gate 8 architect) — distinct from
    /// `responses_reaped_total()`, which counts parent rows. Test-observable
    /// proof that the bounded facet pre-drain actually ran and did the
    /// deletion work, rather than the parent-row DELETE's `ON DELETE
    /// CASCADE` silently doing it instead (which a small-scale test cannot
    /// otherwise distinguish from the pre-drain loop being a no-op).
    [[nodiscard]] uint64_t facets_predrained_total() const noexcept {
        return facets_predrained_.load();
    }

private:
    pg::PgPool& pool_;
    bool open_{false};
    int retention_days_;
    yuzu::MetricsRegistry* metrics_{nullptr};
    std::function<bool()> ingest_retry_yield_; // see set_ingest_retry_yield
    std::atomic<uint64_t> responses_reaped_{0};
    std::atomic<uint64_t> facets_predrained_{0};
    std::function<int64_t()> now_fn_; // test seam only; see ctor doc
    // Rows per (instruction_id, agent_id) pair before store() refuses (#561). Callers pass >= 1
    // (the flag's CLI::Range enforces it). No public accessor: the read tripwire freezes the
    // public method list.
    int max_rows_per_agent_;
    // Bounds the cap-refusal WARN line per agent (the counter is unsampled). Keys are agent ids,
    // so the key bound is kCapLogBudgetKeyBytes (the agent-id limit).
    DenialAuditBudget cap_log_budget_{kDefaultAuditMaxRows, kDefaultAuditWindowMs, {},
                                      kDefaultAuditMaxKeys, kCapLogBudgetKeyBytes};

    int64_t compute_ttl_epoch() const;
};

} // namespace yuzu::server
