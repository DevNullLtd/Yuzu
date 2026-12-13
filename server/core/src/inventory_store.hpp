#pragma once

/// @file inventory_store.hpp
/// Generic per-source inventory blob store (Issue 7.17) — born on SQLite,
/// migrated to Postgres (ADR-0006/0008/0009/0037, schema `inventory_store`).
/// The sync-framework's generic `(agent_id, plugin) -> data_json` home for
/// every source that has NOT been promoted to its own typed projection; it
/// backs the scope-walking `kInventoryQuery` source + the inventory eval
/// engine (`inventory_eval.hpp`).
///
/// COEXISTS with `SoftwareInventoryStore` (ADR-0016, schema
/// `software_inventory_store`) — this is NOT that store's migration. The
/// typed sources (`kTypedInventorySources`, typed_inventory_sources.hpp) are
/// skipped by the generic gateway ingest loop (`is_typed_inventory_source`)
/// precisely so their rows never land here; every OTHER plugin's blob still
/// lands in this store. Every read (`list_tables`, `get`, `query`,
/// `get_agent_inventory`, `count`) also excludes every typed source in SQL, so
/// a stray typed row written by an older server is never readable here
/// (ADR-0070 D12). See
/// `docs/postgres-migration-ladder.md` and ADR-0037.
///
/// Substrate contract (ADR-0008/0012): holds a `pg::PgPool&`, migrates at
/// construction on a pinned lease, schema-qualifies every runtime statement
/// (`inventory_store.inventory_data`). Mutators check the `PgResult` status
/// directly rather than `sqlite3_changes()` (#1033); none needs `RETURNING`
/// (no caller consumes an affected-row count). Generic plugins must not emit
/// credentials or secret material: `data_json` is stored as plaintext and its
/// sensitivity is otherwise plugin-dependent (ADR-0010).
///
/// Failure posture (ADR-0012 §1), split by operation class:
///  - **Ingest (`upsert`)**: FAIL-SOFT. A transient lease/query failure logs
///    a warning and returns — never throws, never blocks the gRPC/gateway
///    ingest thread. The next changed/full report re-sends the same blob
///    (bounded by the weekly full floor), so a write dropped by such a failure
///    self-heals (mirrors `SoftwareInventoryStore`'s ingest posture). A REFUSED
///    write (an over-bound or blank key, or a new source past `kMaxSourcesPerAgent`; see `upsert`)
///    is not of that kind: it is refused again while the entry is unchanged.
///  - **Reads (`list_tables`, `get`, `query`, `get_agent_inventory`,
///    `count`)**: AUTHORITATIVE. A store/pool/query failure is reported as a
///    degrade — `std::nullopt` for the list/count reads, `std::unexpected(
///    InventoryReadError::kDegraded)` for the single-record `get` — NEVER a
///    silent empty. An empty *value* is a genuine zero-row result; a degrade
///    means the store could not be read at all. Callers MUST surface a
///    degrade (503 / banner), never `.value_or({})` it into a silent empty —
///    that re-opens the fail-open hole ADR-0016 §7 / the playbook's
///    anti-patterns list forbid.
///  - **`delete_agent`**: erases PostgreSQL rows for the agent. Returns false
///    if the delete does not commit, so the decommission cascade can retry.
///
/// `migrate_from_sqlite()` retired (#3623, ADR-0037 Update): no production fleet ever ran a
/// pre-Postgres build of this store, so the one-time first-boot backfill it implemented never
/// had real legacy data to protect. `server.cpp` now runs
/// `legacy_sqlite_probe::warn_if_legacy_rows` over `inventory_data` instead — silent unless
/// real rows are found, never blocks boot. `delete_agent` no longer erases anything from a
/// legacy `inventory.db`: a leftover legacy file is never read and never scrubbed by this
/// store — see `docs/user-manual/upgrading.md`'s InventoryStore section for the operator note.

#include <chrono>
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

namespace yuzu::server::pg {
class PgPool;
struct PgMigration;
}

namespace yuzu::server {

// ── Data types ───────────────────────────────────────────────────────────────

/// The store's migration array (schema `inventory_store`), so a test can pin the text a migration
/// carries (the transaction-local settings of v6) without a second copy of it.
[[nodiscard]] const std::vector<pg::PgMigration>& inventory_store_migrations();

/// The longest `plugin` (source) name `upsert` stores, in bytes: the bound the MCP schemas already
/// advertise (`maxLength` 128). With the `agent_id` bound (`auth::kMaxAgentIdLength`, 256) it is
/// what guarantees every NEWLY stored key fits a page cursor token (`inventory_model.hpp`,
/// `kMaxCursorChars`); a longer name is refused at ingest.
inline constexpr std::size_t kMaxPluginBytes = 128;

/// Per-agent bounds of the two fleet-wide bulk reads (inventory evaluate and
/// from-inventory-query), set by `InventoryQuery::exclude_oversize_agents`: a device whose generic
/// rows matched by that read are more than `kBulkReadMaxRowsPerAgent`, or more than
/// `kBulkReadMaxBytesPerAgent` bytes (a row counting as the read byte budget counts it: the data,
/// both ids and 8), is left out of the read WHOLE and named in `InventoryPageInfo`. They limit the
/// READ only (ingest has its own bound on sources, `kMaxSourcesPerAgent`, and none on bytes per
/// agent), and several devices each under a bound can together still reach the row or byte cap of
/// one read.
inline constexpr std::int64_t kBulkReadMaxBytesPerAgent = 1024 * 1024;
inline constexpr std::int64_t kBulkReadMaxRowsPerAgent = 32;
/// The most distinct generic source names one agent can hold (owner ruling 2026-12-13), enforced
/// at ingest: a name the agent does not already hold is refused once it holds this many; a name it
/// holds is always written. Decided in the write statement itself, with no lock, so concurrent
/// writers for one agent can pass it by the number in flight.
inline constexpr std::int64_t kMaxSourcesPerAgent = 1000;
/// The most excluded ids one read names; `InventoryPageInfo::excluded_agent_count` is exact.
inline constexpr std::int64_t kMaxExcludedAgentsListed = 100;

/// Hard ceiling on the rows one `query` materialises, whatever `limit` the caller names, so the
/// store can never allocate an unbounded result set.
inline constexpr int kInventoryQueryRowCap = 100000;

struct InventoryRecord {
    std::string agent_id;
    std::string plugin;
    std::string data_json; // Structured JSON blob from the plugin
    int64_t collected_at{0};
};

struct InventoryTable {
    std::string plugin;
    int64_t agent_count{0};      // How many agents have reported this plugin
    int64_t last_collected{0};   // Most recent collection timestamp
};

/// Which agents a generic read may see, REQUIRED (no default) on every `InventoryStore` read so a
/// caller that forgets it fails to compile (precedent: `ResponseTierFilter` on the response store).
///   std::nullopt        no restriction: every agent's rows (the caller's gate has already admitted
///                       an unrestricted read, or the read is not on behalf of an operator).
///   present, non-empty  only rows whose `agent_id` is in the set.
///   present, EMPTY      deny-all: nothing is returned. It is never an unrestricted fallthrough.
/// The restriction is pushed into the SQL `WHERE` (`agent_id = ANY($n::text[])`, one bind
/// parameter), so ORDER BY, the keyset position, LIMIT, the aggregate byte cap and the truncation
/// signals are all computed over the permitted rows only: a page is as full as the permitted rows
/// allow, and a row outside the set can neither consume a page slot nor truncate a page. It
/// intersects with an `InventoryQuery::agent_id` filter and never widens it.
using InventoryAgentScope = std::optional<std::vector<std::string>>;

/// The position of one row in the PAGED order: `(agent_id, plugin)`, the primary key, compared as
/// bytes. A key names exactly one position and never changes while the row exists.
struct InventoryRowKey {
    std::string agent_id;
    std::string plugin;
    bool operator==(const InventoryRowKey&) const = default;
};

/// Ask `query` for the paged order, `(agent_id, plugin)` in byte order, instead of newest first.
struct InventoryKeyWalk {
    /// When set, only rows strictly AFTER this key are read. Pushed into the SQL `WHERE` as bind
    /// parameters together with the caller's `InventoryAgentScope`, so the scope is re-applied on
    /// every page and a position can only ever narrow what the caller may already see.
    std::optional<InventoryRowKey> after;
};

/// Facts about the page a `query` returned, so a caller can name the next page's start itself. A
/// page may hold fewer rows than were selected (the aggregate byte cap), so the next page starts
/// after the last row RETURNED (or, when none was, after `first_candidate`), never after the
/// last row selected.
struct InventoryPageInfo {
    /// The selected page reached the effective row limit, so more rows MAY exist (this is also
    /// true when the permitted set holds exactly `limit` rows, the exact-at-cap false positive).
    bool row_limit_reached{false};
    /// The aggregate payload budget dropped rows from the tail of the selected page.
    bool byte_capped{false};
    /// Rows the page selected before the byte cap applied (<= the effective limit).
    std::int64_t candidate_rows{0};
    /// Rows actually returned (== the returned vector's size).
    std::int64_t returned_rows{0};
    /// The key of the first selected row, set only when rows were selected but NONE was returned
    /// (the first row alone is over the byte budget). It is the position a paging client must step
    /// past, or it would never advance.
    std::optional<InventoryRowKey> first_candidate;
    /// Set only by a read with `exclude_oversize_agents`: the devices it left out whole, at most
    /// `kMaxExcludedAgentsListed` in byte order of the id, all of them inside the read's scope.
    std::vector<std::string> excluded_agents;
    std::int64_t excluded_agent_count{0};
};

struct InventoryQuery {
    std::string agent_id;   // Filter by agent (empty = all)
    std::string plugin;     // Filter by plugin (empty = all)
    /// Epoch-second bounds on `collected_at`, PRESENCE-tracked (#4644): unset = no bound on that
    /// side, a set value is a literal inclusive bound; a literal 0 is not "unbounded". The REST
    /// routes reject `until <= 0` and a negative `since`; `since == 0` is a harmless literal bound.
    std::optional<int64_t> since;
    std::optional<int64_t> until;
    int limit{100};
    /// Leave out, whole, every device over `kBulkReadMaxRowsPerAgent` or
    /// `kBulkReadMaxBytesPerAgent`, decided over the rows the other filters and the scope match and
    /// BEFORE `limit` and the byte cap. For the fleet-wide bulk reads only, not for paged reads.
    bool exclude_oversize_agents{false};
    /// Engaged: the paged order (see `InventoryKeyWalk`). Unset: newest collection first
    /// (`collected_at DESC, agent_id, plugin`), which has no position to resume from.
    std::optional<InventoryKeyWalk> walk;
};

/// Error type for the authoritative single-record read. The success type is
/// `std::optional<InventoryRecord>`: a value == found, `std::nullopt` ==
/// genuinely no row for this (agent_id, plugin). `std::unexpected(kDegraded)`
/// == store/pool/query failure — the caller shows a degrade banner/503, never
/// a 404 (mirrors `CiReadError` (device_inventory_types.hpp) exactly; out-params are
/// forbidden in new code, docs/cpp-conventions.md, hence `std::expected`
/// rather than an enum + out-param).
enum class InventoryReadError { kDegraded };

// ── InventoryStore ──────────────────────────────────────────────────────────

class InventoryStore {
public:
    /// Borrows the shared pool and runs the `inventory_store` schema
    /// migration on a pinned lease. `is_open()` is false if the lease was
    /// empty or the migration failed (the server fails closed before
    /// reaching here, so in production the migration runs against a
    /// proven-reachable database).
    explicit InventoryStore(pg::PgPool& pool);

    InventoryStore(const InventoryStore&) = delete;
    InventoryStore& operator=(const InventoryStore&) = delete;

    [[nodiscard]] bool is_open() const noexcept { return open_; }

    /// Wire a metrics registry for the read-degrade counter
    /// (`yuzu_inventory_read_degrade_total{reason, source="generic"}`, shared
    /// with the typed sibling stores) and the ingest-drop / query-truncation
    /// counters below. Set ONCE during single-threaded startup, before the
    /// gRPC/REST surfaces begin serving — the pointer is read without
    /// synchronisation on the serving threads, so a later swap would race. A
    /// null registry (the default, e.g. in unit tests) disables emission;
    /// every emit site is null-guarded.
    void set_metrics(yuzu::MetricsRegistry* m) noexcept { metrics_ = m; }

    /// Upsert inventory data for an agent+plugin pair. FAIL-SOFT ingest: a
    /// lease/query failure is logged and this returns without throwing — the
    /// agent's next changed/full report re-sends the same blob (a drop bumps
    /// `yuzu_inventory_ingest_dropped_total`). A refused key, below, does not
    /// recover that way. A
    /// blank (empty/whitespace-only) `agent_id` or `plugin` is REJECTED (logged, no write) — never
    /// persisted as an un-erasable orphan the decommission cascade's empty-id guard could never
    /// reach (GDPR). An `agent_id` over `auth::kMaxAgentIdLength` or a `plugin` over
    /// `kMaxPluginBytes` is likewise rejected (logged sampled, counted `invalid_key`, no write):
    /// the key must fit a page cursor token. A `plugin` the agent does not already hold, when it
    /// holds `kMaxSourcesPerAgent` generic rows or more, is rejected too (logged sampled, counted
    /// `source_limit`, no write); a held one is always written. A `collected_at` of zero or below
    /// (not supplied, or nonsense) is replaced by the server receipt time, and a future one is
    /// clamped to it. If data
    /// already exists for (agent_id,
    /// plugin), it is replaced ONLY when `collected_at` is not older than the
    /// stored row's — a reordered/duplicate older report can never clobber
    /// newer data (a same-instant re-report, `collected_at` equal, still
    /// updates).
    void upsert(const std::string& agent_id, const std::string& plugin,
                const std::string& data_json, int64_t collected_at = 0);

    /// List available inventory "tables" (distinct plugins with agent
    /// counts). AUTHORITATIVE read: `std::nullopt` on a store/pool/query
    /// degrade, NEVER a silent empty. An empty value = no plugins reported.
    /// Typed sources are excluded (see the file comment). `scope` restricts which agents
    /// contribute (see `InventoryAgentScope`): `agent_count` and `last_collected` are computed over
    /// the permitted agents' rows only, a plugin with no permitted row is absent, and an empty
    /// set returns an empty list (still `std::nullopt`, never empty, on a degrade).
    [[nodiscard]] std::optional<std::vector<InventoryTable>>
    list_tables(const InventoryAgentScope& scope) const;

    /// Get inventory data for a specific agent+plugin. AUTHORITATIVE read:
    /// see `InventoryReadError` above for the three-state contract (degrade
    /// vs genuinely-absent vs found). A typed source's row reads as absent, and so does a row of
    /// an agent outside `scope` (see `InventoryAgentScope`): out of scope is indistinguishable
    /// from absent.
    [[nodiscard]] std::expected<std::optional<InventoryRecord>, InventoryReadError>
    get(const std::string& agent_id, const std::string& plugin,
        const InventoryAgentScope& scope) const;

    /// Query inventory across agents with filters; typed sources are
    /// excluded (see the file comment). AUTHORITATIVE read:
    /// `std::nullopt` on a store/pool/query degrade, NEVER a silent empty. An
    /// empty value = no rows matched. When the result count hits the
    /// effective row limit or the aggregate 8 MiB payload budget, more rows
    /// may exist past what is returned — this is logged and bumps
    /// `yuzu_inventory_query_truncated_total`. The `limit` caps ONE read; a caller that needs more
    /// pages with `q.walk`. An exact "cut vs complete" answer for a capped read comes from
    /// asking for one row more than the cap (`inventory_read::kEvalRowCap`) and reading `page`.
    /// Governance M1 (2026-07-29): pass `truncated` to receive that signal in
    /// process — a caller that PERSISTS the result as a targeting set (the
    /// from-inventory-query result-set route) must refuse a capped read
    /// rather than materialise a silently-incomplete set; the metric alone
    /// cannot reach that decision point. Exact-at-cap false positive: a read of
    /// exactly `limit` rows reports `truncated`; the `limit`+1 probe above makes
    /// the verdict exact (#2633).
    /// `scope` restricts which agents' rows are visible (see `InventoryAgentScope`); an engaged,
    /// empty set returns an empty vector and runs no SQL, but only after the open and lease checks,
    /// so a closed or saturated store is still a degrade. The order is `collected_at DESC,
    /// agent_id, plugin` (newest first) unless `q.walk` asks for the paged order, `(agent_id,
    /// plugin)` in byte order, in which successive pages resume after `walk->after`. A row's key
    /// never changes, so a walk returns no key twice and meets every row that matches for the whole
    /// walk, whatever is re-reported, deleted or re-created meanwhile. There is NO snapshot: a row
    /// added behind the position is not seen by that walk.
    /// `page` (optional) receives the page facts a caller needs to name the next page's start.
    [[nodiscard]] std::optional<std::vector<InventoryRecord>>
    query(const InventoryQuery& q, const InventoryAgentScope& scope, bool* truncated = nullptr,
          InventoryPageInfo* page = nullptr) const;

    /// Get all inventory records for a specific agent. AUTHORITATIVE read:
    /// same nullopt-on-degrade and optional truncation contract as `query`
    /// (this delegates to it). An agent outside `scope` yields an empty vector, the same answer
    /// as an agent with no rows.
    [[nodiscard]] std::optional<std::vector<InventoryRecord>>
    get_agent_inventory(const std::string& agent_id, const InventoryAgentScope& scope,
                        bool* truncated = nullptr, InventoryPageInfo* page = nullptr) const;

    /// Delete inventory data for an agent from PostgreSQL. Idempotent; returns
    /// false if the delete fails so the decommission cascade can retry and
    /// cannot report a false "erased".
    [[nodiscard]] bool delete_agent(const std::string& agent_id);

    /// How a `drain_typed_sources` pass ended.
    enum class TypedPurgeStatus { kCompleted, kStopped, kFailed };
    struct TypedPurgeResult {
        TypedPurgeStatus status{TypedPurgeStatus::kCompleted};
        std::int64_t rows{0}; ///< rows removed so far, whatever the status
        std::string cause;    ///< set when status == kFailed
    };
    struct TypedPurgeOptions {
        int batch_rows{5000};
        int min_batch_rows{100};  ///< a failing batch halves down to this floor
        int max_attempts{4};      ///< retries after a failed batch before giving up
        std::chrono::milliseconds pause{100};   ///< between batches (interruptible)
        std::chrono::milliseconds backoff{500}; ///< x failure count, interruptible
        /// TEST ONLY: called with the batch size after the lease is held; true makes that
        /// batch fail as a statement error would.
        std::function<bool(int)> test_fail_batch;
    };

    /// Delete at most `max_rows` stray rows of `kTypedInventorySources` (across ALL
    /// agents) in ONE bounded, time-limited statement. Returns the rows deleted (0 =
    /// nothing left, or a non-positive bound), or `std::nullopt` on a closed store, a
    /// lease timeout or a SQL failure (never throws). The typed list is bound
    /// internally (the read filter's own), so no caller can name other sources.
    [[nodiscard]] std::optional<std::int64_t> purge_typed_sources_batch(int max_rows);

    /// The background pass (ADR-0070 D12 hygiene -- the read filter and the gateway
    /// skip are the controls; this reclaims space): keyset batches in primary-key
    /// order until none remain. A failed batch (or one that found every remaining
    /// typed row locked by a peer, which is never reported as completion) is retried with backoff at half the
    /// size (down to the floor) before the pass gives up; `should_stop` is polled
    /// between batches and during every pause. Counts
    /// `yuzu_inventory_typed_purge_rows_total` per batch and
    /// `yuzu_inventory_typed_purge_failures_total` once when a pass fails.
    [[nodiscard]] TypedPurgeResult
    drain_typed_sources(const TypedPurgeOptions& opt, const std::function<bool()>& should_stop = {});

    /// Count inventory records, typed sources excluded. AUTHORITATIVE read: `std::nullopt` on a
    /// store/pool/query degrade, NEVER a silent zero.
    [[nodiscard]] std::optional<int64_t> count() const;

private:
    struct PurgeBatch {
        std::int64_t deleted{0};
        std::string last_agent, last_plugin; ///< last key deleted; empty when none
        bool more_locked{false}; ///< typed rows remain after the cursor that this batch skipped
    };
    [[nodiscard]] std::optional<PurgeBatch>
    purge_batch(int max_rows, const std::string& after_agent, const std::string& after_plugin,
                const TypedPurgeOptions* hook, std::string* err);

    pg::PgPool& pool_;
    bool open_{false};
    yuzu::MetricsRegistry* metrics_{nullptr};
};

} // namespace yuzu::server
