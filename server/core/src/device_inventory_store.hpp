#pragma once

/// @file device_inventory_store.hpp
/// Born-on-Postgres typed device-CI projection (ADR-0016, schema
/// `device_inventory_store`). The read-optimized home for the daily-sync
/// framework's `device_ci` source — one row per agent holding the machine's
/// stable hardware / OS identity (a ServiceNow-CMDB-style configuration item),
/// so a device's asset record survives offline.
///
/// COEXISTS with `SoftwareInventoryStore` (the `installed_software` projection)
/// and `AppPerfDailyStore` (`app_perf`) — each daily-sync source that needs typed
/// fleet reads gets its own born-on-PG store. Device-CI is **1:1 per agent**
/// (unlike software's 1:N rows), so the parent is a single row, replaced wholesale on
/// change. The v2 blob adds typed per-kind child tables (cpu, dimm, disk, swap, volume,
/// partition, topology, fc_hba, iscsi) and a per-section status table, replaced in the same
/// transaction.
///
/// Substrate contract (ADR-0008/0012): holds a `pg::PgPool&`, migrates at
/// construction on a pinned lease, schema-qualifies every runtime statement, uses
/// `RETURNING`. Normalized columns only — NO JSONB. Failure posture (ADR-0012 §1 /
/// ADR-0016 §7):
///   - **Ingest:** fail-soft — a transient PG outage returns kError + nacks; the
///     next sync + the weekly full-floor self-heal.
///   - **Reads:** AUTHORITATIVE — a store/pool/query failure is reported as
///     `kDegraded` (reads) / `std::nullopt` (list), NEVER a silent empty (an empty
///     CI roster reads as "no devices", the fail-open ADR-0016 §7 forbids).
///   - `last_seen`/`first_seen` are the **SERVER receipt time**, never the
///     agent-supplied `collected_at` (the #1685 lesson, baked in from day one).

#include "collation_gate_types.hpp"      // pg::CollationGate (the optional write-pause gate)
#include "device_inventory_types.hpp"
#include "digest_fn.hpp"                // DigestFn (the writer's test seam; no OpenSSL here)
#include "inventory_ingest_outcome.hpp" // InventoryIngestOutcome (shared sync-ingest vocabulary)

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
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
} // namespace yuzu::server::pg

namespace yuzu::server {

/// The store's name and PostgreSQL schema (the migration runner's key). The ONE spelling: the
/// collation check reads it to look for an invalid index in this schema
/// (`pg::check_collation_version`), so a rename cannot leave that guard looking elsewhere.
inline constexpr const char* kDeviceInventoryStoreSchema = "device_inventory_store";

/// The store's migration array (schema `device_inventory_store`), so a test can pin the text a
/// migration carries (the transaction-local settings of v4) without a second copy of it.
[[nodiscard]] const std::vector<pg::PgMigration>& device_inventory_migrations();

/// Safety margin, in seconds, subtracted from the database clock to form the `changed_since`
/// watermark a client keeps (`DeviceInventoryStore::device_ci_watermark`). It absorbs a row whose
/// `changed_at` was authored (`clock_timestamp()`) inside an ingest transaction that committed
/// later than a page that missed it, and small skew between database nodes. An ESTIMATE of how late
/// a commit can land, not a proof: a transaction held open longer than this is missed by a delta
/// pull, and the periodic full walk is the backstop.
inline constexpr std::int64_t kChangedSinceMarginSecs = 300;

/// Execution cap of the watermark statement (`SET LOCAL statement_timeout` inside its transaction,
/// like the keyset read's), so a stalled backend frees the pooled connection at this bound rather
/// than at the pool's 30 s default. A first bulk page takes this lease after its keyset read.
inline constexpr const char* kDeviceCiWatermarkStatementTimeout = "5s";

/// The statement `DeviceInventoryStore::list_device_ci_after` runs for `q` and its bound
/// parameters, in placeholder order. Exposed so a test can EXPLAIN the REAL statement (a copy of
/// the text in a test would stay green with the store's spelling changed). Does not check the
/// deny-all scope (`q.agent_ids` present and empty), which the store answers without SQL.
struct DeviceCiKeysetStatement {
    std::string sql;
    std::vector<std::string> params;
};
[[nodiscard]] DeviceCiKeysetStatement device_ci_keyset_statement(const DeviceCiKeysetQuery& q);

/// Bounds of one `list_device_ci_for` read. A struct so a test can inject a tiny chunk and an
/// already-spent budget without the production caller naming either.
struct DeviceCiKeyedReadLimits {
    /// Ids per statement. 10k ids is ~0.4 MB of array text; the whole 100k-device roster is ten
    /// statements on ONE lease.
    std::size_t chunk = 10000;
    /// One budget for the whole read, checked BEFORE each chunk after the first. Without it N chunks
    /// could each run to the pool's 30 s statement bound and pin a shared lease for N x 30 s.
    std::chrono::milliseconds budget{20000};
};

class DeviceInventoryStore {
public:
    /// Borrows the shared pool and runs the `device_inventory_store` schema
    /// migration on a pinned lease. `is_open()` is false if the lease was empty
    /// or the migration failed (the server fails closed before reaching here).
    explicit DeviceInventoryStore(pg::PgPool& pool);

    DeviceInventoryStore(const DeviceInventoryStore&) = delete;
    DeviceInventoryStore& operator=(const DeviceInventoryStore&) = delete;

    [[nodiscard]] bool is_open() const noexcept { return open_; }

    /// Wire a metrics registry (read-degrade counter). Set ONCE during
    /// single-threaded startup; read without synchronisation on serving threads.
    void set_metrics(yuzu::MetricsRegistry* m) noexcept { metrics_ = m; }

    /// Wire the collation gate that pauses writes (nullable; the DEFAULT is NO gate, and a store
    /// with none wired writes exactly as it did before the gate existed). While the gate reads
    /// `Mismatch`, `apply_device_ci` returns `kDeferred` and `delete_agent` returns false, both
    /// before the pool is touched: a text-keyed write under a changed collation misses its row
    /// and can add a duplicate. `Unproven` and `Trusted` never pause (a failed collation read is
    /// not evidence of a mismatch). The pointee is BORROWED and must outlive this store; set it
    /// ONCE during single-threaded startup, like `set_metrics`.
    void set_write_gate(const std::atomic<pg::CollationGate>* gate) noexcept { write_gate_ = gate; }

    /// True iff a gate is wired and currently reads `Mismatch`. One acquire load, no lock, no
    /// allocation: safe on the ingest hot path.
    [[nodiscard]] bool writes_deferred() const noexcept {
        return write_gate_ != nullptr &&
               write_gate_->load(std::memory_order_acquire) == pg::CollationGate::Mismatch;
    }

    /// Account for a device_ci ingest the SEAM refused on `writes_deferred()` before it called
    /// `apply_device_ci` (counter `yuzu_device_ci_writes_deferred_total{op="ingest"}` plus the
    /// once-per-transition log line). `apply_device_ci` does the same for its own refusals, so a
    /// refusal is counted exactly once whichever site made it.
    void note_ingest_deferred() noexcept { note_write_deferred("ingest"); }

    /// TEST SEAM (#7163): replace the digest provider the full-replace writer hashes section
    /// rows with, so a test can fail it (return std::nullopt, as `sha256_hex` does when
    /// `EVP_Digest` fails) and reach the `digest_provider_failed` abort. nullptr (the default)
    /// means `sha256_hex`; production never calls this. Set before the store is used from other
    /// threads, like `set_metrics`.
    void set_digest_provider_for_test(DigestFn digest) noexcept { digest_fn_ = digest; }

    /// TEST SEAM: replace the `SET LOCAL statement_timeout` value `list_device_ci_after` runs its
    /// SELECT under (production: 5 s), so a test can make a real timeout without waiting for it.
    /// `value` is a PostgreSQL time literal such as "300ms". Set before the store is used from
    /// other threads, like `set_metrics`; production never calls this.
    void set_keyset_statement_timeout_for_test(std::string_view value) { keyset_statement_timeout_ = std::string(value); }

    /// Canonical content hash over a device-CI record — the SAME bytes the agent
    /// hashes. PER VERSION: v1 (`blob_version` 1) = positional 22-field join + SHA-256
    /// (`device_ci_canonical_blob`, unchanged so old agents never loop on need_full); v2 =
    /// the sha256 of the received blob that the parser pinned into `content_hash` (empty if
    /// the digest failed; the full-ingest path then answers kError). The record's fields are
    /// assumed already UTF-8-scrubbed + clamped by the ingest seam's parse (mirrors
    /// `SoftwareInventoryStore::canonical_hash`, which trusts the seam's clamp), so
    /// this joins positionally + hashes; it does NOT re-clamp. Pure/deterministic.
    [[nodiscard]] static std::string canonical_hash(const DeviceCiRecord& rec);

    /// Hash-skip ingest for the `device_ci` source (ADR-0016 §4).
    ///  - `rec == std::nullopt` → hash-only report: compare `claimed_hash` against
    ///    the stored hash. Match → bump last_seen (kTouched); no row or mismatch →
    ///    kNeedFull.
    ///  - `rec` set → full payload: the server **recomputes** the canonical hash
    ///    from the record (never trusts `claimed_hash`) and replaces the parent row and
    ///    every v2 child row in ONE transaction under a per-agent advisory lock →
    ///    kStored (any failure rolls back, previous set intact, kError). `first_seen` is preserved across updates; `last_seen` is the
    ///    server receipt time.
    /// `collected_at` is part of the contract (proto-carried) but drives no
    /// persisted timestamp (#1685). `rec` is taken by value (moved into the upsert).
    InventoryIngestOutcome apply_device_ci(std::string_view agent_id, std::string_view claimed_hash,
                                           std::optional<DeviceCiRecord> rec,
                                           std::int64_t collected_at);

    /// One agent's CI record (per-device drill). Authoritative: `std::unexpected(
    /// CiReadError::kDegraded)` on a store/pool/query failure; a value holding
    /// `std::nullopt` when there is genuinely no row; a value holding the record
    /// when found.
    [[nodiscard]] std::expected<std::optional<DeviceCiRecord>, CiReadError>
    get_device_ci(std::string_view agent_id);

    /// The device-CI records of exactly the named agents (the Hardware list's CI join, keyed by the
    /// roster it is joined onto, #7549). There is NO row cap: the result holds at most one record per
    /// id, so it is bounded by the caller's roster and cannot silently drop a device the way the
    /// hostname-ordered whole-table read it replaced did. An id with no CI row is simply absent from
    /// the result (not yet synced). An empty `agent_ids` is an empty success. Authoritative: a store /
    /// pool / statement failure, or the budget running out between chunks, is `std::nullopt` for the
    /// WHOLE read, never a partial vector and never a silent empty. Order is unspecified.
    [[nodiscard]] std::optional<std::vector<DeviceCiRecord>>
    list_device_ci_for(const std::vector<std::string>& agent_ids, DeviceCiKeyedReadLimits limits = {});

    /// One KEYSET page of the stored CI rows (scalar columns plus the stored `content_hash`, no
    /// sections), ordered by the BYTE value of `agent_id` ascending (`agent_id COLLATE "C"`, not the
    /// database collation, so a libc/ICU change under an existing volume cannot make a walk skip
    /// or miss a row; a duplicate row admitted by a write through a stale primary key is a
    /// write-side residual; migration v4 builds the matching index): `agent_id > after`, then up to
    /// `limit` rows (a `limit` `<= 0` or above the 100000-row ceiling, the store's `kListRowCap`,
    /// reads the ceiling). `agent_id` and `agent_ids` narrow the
    /// read in SQL; a present-empty `agent_ids` is an empty page with no SQL. The query runs in a
    /// transaction under `SET LOCAL statement_timeout = '5s'`: a SELECT that runs past 5 s is
    /// cancelled and that is a `std::nullopt` (the cap is per statement, not a bound on the whole
    /// call). Reads the CI table directly, so a device is returned for as long as its row exists,
    /// whatever its last contact. Authoritative: `std::unexpected` on a closed store, a lease timeout
    /// or a query error, NEVER an empty page. The error is `kStatementTimeout` when the page's SELECT
    /// failed with SQLSTATE 57014 (cancelled by its `statement_timeout`) and `kDegraded` for every
    /// other failure, including a failed BEGIN or `SET LOCAL`. Reads serial / UUID / MAC: any caller must sit behind
    /// the fail-closed `inventory.devices.ci` audit and the Inventory:Read scope gate.
    /// `changed_since` narrows to rows whose `changed_at >= changed_since` (migration v5's btree
    /// index serves a sparse delta; the planner picks it or the agent_id index per page).
    /// `changed_at` is the CONTENT-change marker, NOT a membership marker: a device entering or
    /// leaving a caller's scope does not move it, so a scope-confined caller cannot use the filter
    /// correctly (the route layer refuses that combination).
    [[nodiscard]] std::expected<std::vector<DeviceCiRecord>, CiReadError>
    list_device_ci_after(const DeviceCiKeysetQuery& q);

    /// The value a delta client keeps as its next `changed_since`: the PostgreSQL clock in epoch
    /// seconds (`EXTRACT(EPOCH FROM clock_timestamp())::bigint`, the SAME expression that authors
    /// `changed_at`, so one primary's stamps and watermark share a clock) MINUS `kChangedSinceMarginSecs`. `std::nullopt` on a closed store, a lease
    /// timeout or a query error, NEVER a guess from the replica's own clock.
    [[nodiscard]] std::optional<std::int64_t> device_ci_watermark();

    /// One agent's v2 per-section statuses + list rows (cpu, dimm, disk, swap, volume,
    /// partition, topology, fc_hba, iscsi; chassis/baseboard/machine_id carry a status only), in
    /// the registry order of `device_ci_kinds.hpp`. Read in ONE REPEATABLE READ transaction so
    /// every section is from the same replace generation. An empty vector means nothing is
    /// stored (no record yet, or a stored record with no sections) — NOT "the device has none"; a store/pool/query
    /// failure is `std::unexpected(CiReadError::kDegraded)`, never an empty success.
    /// No production caller: any production use MUST sit behind the fail-closed
    /// `inventory.device.ci` audit and the Inventory:Read scope gate; reads DIMM serials. The
    /// record routes use `get_device_ci_with_sections` below (one snapshot with the record).
    /// The levels returned here are RAW: they are neither row-count nor content-digest verified.
    /// Anything that serves them must pass each section through `verify_section_content`
    /// (hardware_list_model.hpp; it applies `verify_section_row_count` first) or it re-opens the
    /// lost-rows and same-count-drift read-as-complete defects.
    [[nodiscard]] std::expected<std::vector<DeviceCiSection>, CiReadError>
    get_device_ci_sections(std::string_view agent_id);

    /// One agent's CI record AND its v2 sections from ONE REPEATABLE READ READ ONLY transaction
    /// (one lease), so the scalars and the section rows can never come from two different
    /// replace generations (two separate reads could pair gen N scalars with gen N+1 rows).
    /// Served by GET /api/v1/hardware/{id} and MCP get_hardware_ci behind the audited
    /// `inventory.device.ci` read (H.7); it reads DIMM serials, so any new caller needs the same
    /// fail-closed audit and Inventory:Read scope gate.
    /// The sections are read only when a record was found and `blob_version >= 2`; they land
    /// in `record->sections`. Failure semantics:
    ///   * the record read fails (closed store, pool timeout, query error) ->
    ///     `std::unexpected(CiReadError::kDegraded)`;
    ///   * the record read succeeded but a SECTION statement failed -> the record with
    ///     `sections_failed = true` (never an empty-sections success);
    ///   * no record -> `record == nullopt`, not an error.
    [[nodiscard]] std::expected<DeviceCiWithSections, CiReadError>
    get_device_ci_with_sections(std::string_view agent_id);

    /// Drop an agent's CI record (e.g. on agent removal) AND append one removal tombstone
    /// (`agent_id`, `removed_at` only) in the SAME statement, so the two commit or fail together.
    /// The tombstone is appended whether or not a CI row existed: a device that has installed
    /// software but never synced CI must still produce a removal signal. A retry of a failed
    /// decommission cascade appends another tombstone for the same agent_id (harmless: the feed's
    /// consumers erase idempotently). A tombstone does NOT block a later re-ingest: a device whose
    /// agent is still running repopulates its rows, and a consumer decides by comparing `removed_at`
    /// with the device's later `changed_at` / `last_seen`. Returns true iff the statement executed
    /// (COMMAND_OK); false on a closed store, a lease timeout, or a SQL failure, or while
    /// `writes_deferred()` (nothing attempted, no tombstone), so the decommission cascade records
    /// Failed, not a false "erased".
    [[nodiscard]] bool delete_agent(std::string_view agent_id);

    /// One KEYSET page of the removal feed, ordered by `seq` ascending (append order: no text key,
    /// so no collation dependence and no collation gate): `removed_at >= q.removed_since AND seq >
    /// q.after_seq`, up to `q.limit` rows (a `limit` `<= 0` or above the 100000-row ceiling reads the
    /// ceiling). Runs under `SET LOCAL statement_timeout = '5s'` like the CI keyset read. Reads only
    /// agent_id and a timestamp, but a caller must still sit behind the fail-closed audit and the
    /// fleet-read gate: the ids name devices. Authoritative: `std::nullopt` on a closed store, a
    /// lease timeout or a query error, NEVER an empty page. `seq` is assigned at INSERT, not at
    /// commit, so two concurrent removals can become visible out of `seq` order; a consumer's
    /// `removed_since` watermark (`removals_watermark`, which carries the same margin as the CI
    /// delta) re-covers any such row on its next pull.
    [[nodiscard]] std::optional<std::vector<DeviceRemovalRow>>
    list_device_removals(const DeviceRemovalQuery& q);

    /// The STORED epoch second from which the removal feed is complete, returned as is: the seed
    /// (the store's creation time minus `kChangedSinceMarginSecs`, so a first page's watermark is never
    /// below it) moved forward, never back, by each prune pass that deleted, to the cutoff that pass's
    /// delete used. A consumer whose `removed_since` is older than this has missed removals the feed
    /// may no longer hold. `std::nullopt` on a closed store, a lease timeout, a query error or a
    /// missing or garbled row (not 10 to 18 decimal digits, no leading zero), NEVER a guess: the prune's
    /// every-pass repair restores such a row to the database clock within one pass, so the reads
    /// degrade only until the next hourly pass, and first pages wait until the repaired claim is 300 s
    /// old (`device_removals_page::ReadError::kClaimWarming`).
    [[nodiscard]] std::optional<std::int64_t> removals_complete_since();

    /// The text of the guard's every-pass statement that repairs a missing or damaged claim
    /// (`$1` = the pass's own reading of the database clock, epoch seconds). Exposed so a test can run
    /// the PRODUCTION text with a chosen `$1` and prove it writes the clock at the moment of the
    /// statement, floored at `$1` (decision 15(g) of the review record); nothing else uses it.
    [[nodiscard]] static const char* removals_repair_claim_sql() noexcept;

    /// The text of the operator epoch bump's upsert (no parameters). Exposed so a test can run the
    /// PRODUCTION text; nothing else uses it.
    [[nodiscard]] static const char* removals_epoch_bump_sql() noexcept;

    /// The database epoch: `e1:` and 16 lowercase hex digits, a digest over the cluster's
    /// `system_identifier`, the current WAL timeline (the first 8 hex digits of the current WAL file
    /// name, as the leader elector reads it) and the identity (oid) of the `device_removal` table. It
    /// changes after a point-in-time or base-backup restore that is promoted (new timeline), a dump
    /// restored into a new cluster (new system identifier) or into the same cluster (new table), a
    /// failover (new timeline: a lossless failover is a false positive, which costs the consumer one
    /// re-baseline) or a logical replica (a different system identifier, not the timeline). It CANNOT
    /// see (1) a filesystem or VM snapshot reverted under a stopped primary, (2) a base backup
    /// restored without recovery (crash recovery keeps the timeline), (3) `pg_restore --data-only`
    /// into the same table, (4) two promotions that land on the SAME timeline number from the same
    /// base backup (a restore re-run from the same backup, an archive that lacks the earlier history
    /// file, diverged clones or a split-brain promotion: the system identifier, timeline and table
    /// OID are equal, so the epoch repeats while the data differs), or (5) `TRUNCATE ... RESTART
    /// IDENTITY` on the removal table (the epoch is unchanged and `seq` rewinds). Those five are NOT
    /// detected automatically: they are closed only when an administrator bumps the epoch after the
    /// restore (`bump_removals_epoch`, reached by `POST /api/v1/inventory/removals/epoch-bump` and the
    /// MCP tool `bump_device_removals_epoch`), which stores a fresh random nonce under `retention_meta`
    /// key `removals_epoch_nonce` (a fourth input to the digest; an absent row reads as the empty
    /// string). Until it is bumped they are covered only by the consumers' generic "full walk after
    /// any restore" backstop. Computed on every call and stored nowhere. `std::nullopt` on a closed
    /// store, a lease timeout, a query error, a standby (the WAL function raises there) or a missing
    /// table, NEVER a guess.
    [[nodiscard]] std::optional<std::string> database_epoch();

    /// The operator epoch bump: stores a fresh random nonce under `retention_meta` key
    /// `removals_epoch_nonce` and returns the NEW epoch, read in the same transaction (statement
    /// timeout 5 s, which also bounds a lock wait because the 10 s lock timeout would fire later; one
    /// bounded acquire). A bump never repeats an earlier one, even
    /// when a restore reverted an earlier bump. Every consumer holding the old epoch or a cursor
    /// issued under it is refused and re-baselines. A NULL or mis-shaped new token (a missing removal
    /// table, a standby) rolls the nonce back: a bump that cannot name its new epoch changes nothing.
    /// `kNotOpen` on a closed store, `kPoolTimeout` when no connection was obtained or BEGIN failed
    /// (nothing written), `kRolledBack` when a statement failed inside the transaction (nothing written),
    /// `kFailed` when the COMMIT did not confirm (the outcome is unknown: read `database_epoch()` to find
    /// out). Does NOT consult the collation write-pause gate: it touches
    /// `retention_meta` only, and a restore is exactly when collation may be paused.
    [[nodiscard]] std::expected<RemovalsEpochBump, EpochBumpError> bump_removals_epoch();

    /// The value a removals consumer keeps as its next `removed_since`: exactly `device_ci_watermark`
    /// (database clock minus `kChangedSinceMarginSecs`, one implementation), because `removed_at` is
    /// authored from the same clock as `changed_at`. `std::nullopt` on a closed store, a lease timeout
    /// or a query error.
    [[nodiscard]] std::optional<std::int64_t> removals_watermark();

    /// Clock-guarded, capped prune of `device_removal` rows older than `kRemovalsRetentionSeconds`
    /// (docs/clock-guarded-retention.md, all seven parts through `pg::run_clock_guarded_prune`; a
    /// missing anchor DECLINES the first pass). The guard's `after_delete_sql` hook raises
    /// `retention_meta.removals_complete_since` to GREATEST(existing, cutoff) INSIDE the guard's own
    /// transaction, right after the capped delete and from the same cutoff, so the claim only ever
    /// equals a cutoff whose delete committed with it (or the seed), a garbled stored value counting
    /// as 0; a declined, lock-skipped, nothing-due or failed pass raises nothing, and a failing raise
    /// rolls the delete back. The guard's `every_pass_sql` statement runs first on every pass that
    /// holds the lock and was not declined (also a pass with nothing expired) and repairs a missing,
    /// garbled or sub-floor claim to the database clock, leaving a valid row untouched.
    /// Returns rows deleted, 0 on a decline, a lost lock race or nothing due, -1 when the store is not
    /// open or the pass failed. A pass that hit the cap may have more: the caller re-arms.
    int run_retention_prune_removals();

    static constexpr std::int64_t kRemovalsRetentionSeconds = 90LL * 24 * 60 * 60;
    static constexpr int kRemovalsPruneCapPerPass = 50'000;
    /// Bound on each row lock wait of a removals prune pass (the smaller of this and the
    /// connection's own lock_timeout applies). It equals the pool's default of 10 s on purpose, so
    /// a DSN whose options name `lock_timeout=0` still has a bound. A wait over it
    /// fails the whole pass and the delete is undone.
    static constexpr std::int64_t kRemovalsPruneLockTimeoutMs = 10'000;

private:
    /// Count one refused write (`op` is "ingest" or "delete") and log once per entry into the
    /// refusing state, not once per call.
    void note_write_deferred(const char* op) noexcept;
    /// Called when a write finds the gate open: re-arms the once-per-pause log line.
    void clear_write_pause_flag() noexcept;
    /// One single-bigint SELECT in a transaction under `SET LOCAL statement_timeout`, with the
    /// store's degrade accounting. `what` names the read in log lines. `std::nullopt` on a closed
    /// store, a lease timeout, a query error or a result that is not exactly one non-null row.
    [[nodiscard]] std::optional<std::int64_t> read_scalar_i64(const std::string& sql,
                                                              std::vector<std::string> params,
                                                              const char* what);

    /// `read_scalar_i64` for a text column: the same bounded read, the same degrade accounting, the
    /// raw text of the single non-null row.
    [[nodiscard]] std::optional<std::string> read_scalar_text(const std::string& sql,
                                                              std::vector<std::string> params,
                                                              const char* what);

    pg::PgPool& pool_;
    bool open_{false};
    yuzu::MetricsRegistry* metrics_{nullptr};
    const std::atomic<pg::CollationGate>* write_gate_{nullptr}; // borrowed; see set_write_gate
    std::atomic<bool> write_pause_logged_{false}; // true while the pause has already been logged
    DigestFn digest_fn_{nullptr}; // nullptr = sha256_hex; see set_digest_provider_for_test
    /// The keyset read's `SET LOCAL statement_timeout` literal; see set_keyset_statement_timeout_for_test.
    std::string keyset_statement_timeout_{"5s"};
};

} // namespace yuzu::server
