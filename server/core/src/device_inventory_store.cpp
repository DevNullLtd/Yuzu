#include "device_inventory_store.hpp"

#include "device_ci_kinds.hpp"
#include "pg/pg_array.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_migration_runner.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "pg/pg_retention_guard.hpp"
#include "device_ci_section_digest.hpp"
#include "sha256_hex.hpp"

#include <yuzu/log_token.hpp>
#include <yuzu/metrics.hpp>

#include <libpq-fe.h>
#include <spdlog/spdlog.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <expected>
#include <iterator>
#include <optional>
#include <ranges>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::server {

namespace {

constexpr const char* kStoreName = kDeviceInventoryStoreSchema;

// Bounded acquires (ADR-0012 lease discipline). Ingest runs on the gRPC thread
// (direct ReportInventory / gateway ProxyInventory) so it gives up fast on a
// saturated pool — best-effort, the agent retries next cycle + weekly floor. The
// reads are user-facing dashboard requests and can wait a little longer.
constexpr std::chrono::milliseconds kIngestAcquireTimeout{500};
constexpr std::chrono::milliseconds kQueryAcquireTimeout{3000};
// Execution cap of the keyset SELECT (SET LOCAL statement_timeout); the pool default is 30 s.
constexpr const char* kKeysetStatementTimeout = "5s";
// Hard cap on rows one keyset read materialises regardless of the caller's `limit`, so the
// store can never allocate an unbounded result set.
constexpr int kListRowCap = 100000;
// The retention_meta key holding the epoch second from which the removal feed is complete (v7 seeds
// it; the prune moves it forward). ONE spelling for the migration's literal, the read and the prune.
constexpr const char* kRemovalsCompleteSinceKey = "removals_complete_since";
// The prune's in-transaction claim raise (`ClockGuardedPruneSpec::after_delete_sql`): a compile-time
// constant, `$1` = the cutoff the guarded delete just used. GREATEST keeps the claim monotonic. The
// key literal here MUST equal kRemovalsCompleteSinceKey (pinned by a test that reads the row back).
constexpr const char* kRemovalsRaiseClaimSql =
    "INSERT INTO device_inventory_store.retention_meta (key, value) "
    "VALUES ('removals_complete_since', $1::bigint::text) "
    "ON CONFLICT (key) DO UPDATE SET value = "
    "GREATEST(CASE WHEN retention_meta.value ~ '^[1-9][0-9]{9,17}$' THEN retention_meta.value::bigint "
    "ELSE 0 END, excluded.value::bigint)::text";
// The prune's EVERY-PASS repair (`ClockGuardedPruneSpec::every_pass_sql`): a compile-time constant,
// `$1` = the pass's `now_unit` (database epoch seconds). It restores a missing, garbled (not 10 to 18
// decimal digits with no leading zero, which also covers every value below epoch second
// 1,000,000,000, September 2001) or otherwise unusable claim to
// the database clock at the moment of the statement (`clock_timestamp()`, never the transaction-start
// `now()` and never now - 300; GREATEST keeps the pass's own reading `$1` as a floor if the clock
// steps back mid-pass), because a claim the repair lowers must not sit below the removed_at of a
// tombstone a committed pass deleted (decision 15(g) of the review record; the first page then waits
// until the claim is 300 s old, `ReadError::kClaimWarming`). A valid row is left untouched AND
// UNLOCKED: this is one MERGE whose MATCHED arm acts only on a damaged value, so this statement
// never waits on a healthy row (an INSERT .. ON CONFLICT DO UPDATE .. WHERE locks the existing row
// even when the WHERE is false; PostgreSQL 15 and later have MERGE, and the server refuses to
// start below the shared floor of 16, pg/pg_server_floor.hpp, so no store checks the version).
// It does NOT make the pass immune to an operator's open transaction on the row: the raise
// (`kRemovalsRaiseClaimSql`) of a pass that deleted tombstones must write the row in the same
// transaction as the delete, so it can wait for the operator's lock. Each lock wait is bounded by
// `kRemovalsPruneLockTimeoutMs` (the guard sets `lock_timeout` for the pass, so a DSN with
// `options` no longer leaves it unbounded: the pool now keeps its own bound beside other options,
// and this one holds even when an operator names `lock_timeout=0`); a wait over the bound
// undoes the whole pass (`DEVREM-CLAIM-ROW-LOCK`). The command tag counts the rows
// inserted or updated, which the guard logs. The regex is matched with `!~` on the text, so a
// non-numeric value cannot raise a cast error. A repair means the consumers' kept watermarks may
// predate the claim, so they are refused as too old and run full walks: the honest outcome.
constexpr const char* kRemovalsRepairClaimSql =
    "MERGE INTO device_inventory_store.retention_meta AS t "
    "USING (SELECT 'removals_complete_since'::text AS key, "
    "GREATEST($1::bigint, EXTRACT(EPOCH FROM clock_timestamp())::bigint)::text AS value) AS src "
    "ON t.key = src.key "
    "WHEN MATCHED AND t.value !~ '^[1-9][0-9]{9,17}$' THEN UPDATE SET value = src.value "
    "WHEN NOT MATCHED THEN INSERT (key, value) VALUES (src.key, src.value)";
// The database epoch (`DeviceInventoryStore::database_epoch`): a compile-time constant, no
// parameters. `e1:` + the first 16 hex digits of SHA-256 over "<system_identifier>:<timeline>:<oid>",
// where the system identifier names the cluster (it changes on a restore into a new cluster), the
// timeline is the first 8 hex digits of the current WAL file name (the leader elector's expression;
// it changes on a promotion after a point-in-time restore or a failover; a logical replica differs
// through its own system_identifier, not the timeline; on a standby the WAL
// function raises, which is a degrade), and the oid names the removal table (it changes when the
// table is dropped and recreated, as a dump restore does). A missing table yields NULL, a degrade.
// A fourth input is the OPERATOR NONCE: the text of `retention_meta` key `removals_epoch_nonce`, or the
// empty string when the row is absent (the normal state: nothing writes it but `bump_removals_epoch`).
// An administrator bumps it after a restore the other three inputs cannot see (two
// promotions on the same timeline number, TRUNCATE RESTART IDENTITY, a snapshot reverted under a
// stopped primary, a base backup restored without recovery, a data-only restore into the same table,
// all listed at the declaration in device_inventory_store.hpp); the nonce is a fresh random value, so a
// bump never repeats an earlier one, even when the restore reverted an earlier bump. The prune and the
// every-pass repair never touch this row. No parameters, no server restart: it is read per request.
constexpr const char* kDatabaseEpochSql =
    "SELECT 'e1:' || substr(encode(sha256(convert_to("
    "(SELECT system_identifier FROM pg_control_system())::text || ':' || "
    "substr(pg_walfile_name(pg_current_wal_lsn()), 1, 8) || ':' || "
    "(to_regclass('device_inventory_store.device_removal')::oid)::text || ':' || "
    "coalesce((SELECT value FROM device_inventory_store.retention_meta "
    "WHERE key = 'removals_epoch_nonce'), ''), 'UTF8')), 'hex'), 1, 16)";

// The operator epoch bump (`DeviceInventoryStore::bump_removals_epoch`): stores a fresh random nonce
// under `retention_meta` key `removals_epoch_nonce`, the fourth input of `kDatabaseEpochSql`. Exposed
// through `removals_epoch_bump_sql()` so a test can run the PRODUCTION text. The prune and the
// every-pass repair never touch this row.
constexpr const char* kRemovalsEpochBumpSql =
    "INSERT INTO device_inventory_store.retention_meta (key, value) "
    "VALUES ('removals_epoch_nonce', gen_random_uuid()::text) "
    "ON CONFLICT (key) DO UPDATE SET value = excluded.value";
// Bounds for the bump's one transaction. The statement timeout is the keyset read's (5 s) and bounds
// each statement, the wait for the bump lock below included: it always fires before the 10 s lock
// timeout set here, which stays as the explicit lock bound should the statement timeout ever be
// raised. A bump that waits longer than 5 s behind another bump rolls back (kRolledBack, retryable).
constexpr const char* kEpochBumpLockTimeoutMs = "10000";
// Serialises bumps (taken first in the bump transaction; released at its end). The key is a fixed
// text, never derived from the schema name.
constexpr const char* kRemovalsEpochBumpLockSql =
    "SELECT pg_advisory_xact_lock(hashtextextended('device_removals_epoch_bump', 0))";

// Read-degrade reason labels (mirror SoftwareInventoryStore / the alert taxonomy).
constexpr const char* kReasonStoreNotOpen = "store_not_open";
constexpr const char* kReasonPoolTimeout = "pool_acquire_timeout";
constexpr const char* kReasonQueryError = "query_error";
// The keyed list read (`list_device_ci_for`) ran out of its overall budget between chunks (#7549): the
// whole read is reported degraded rather than returned partial.
constexpr const char* kReasonKeyedBudget = "keyed_read_budget";
// A failed read of the v2 per-section statements (the section status SELECT or a per-kind row
// SELECT) after - or, for the standalone `get_device_ci_sections`, instead of - the record read:
// kept apart from `query_error` (the record read failed) because the two are answered differently
// (REST 503 / MCP retryable error versus `ci: null`, HTTP 200) and fixed differently.
constexpr const char* kReasonSectionsQueryError = "sections_query_error";
// Sample the per-site degrade WARN (leading edge of an episode, then every Nth)
// so a sustained PG outage during a roster poll cannot flood the log — the counter
// is the continuous signal, the log a sampled breadcrumb. Values match the
// SoftwareInventoryStore sibling (consistency S1; a 4th copy is the convention).
constexpr std::uint64_t kReadDegradeLogSample = 100;
constexpr std::int64_t kDegradeEpisodeGapSecs = 60;

std::int64_t now_secs() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

// The PostgreSQL clock in epoch seconds. ONE spelling for every authoring and reading site of
// `changed_at` (the content upsert, `device_ci_watermark`), so the stamp and the watermark that
// brackets it come from the same clock and the same rounding. clock_timestamp(), not now(): it
// advances inside a transaction, so a long ingest transaction does not stamp an old instant.
// "Same clock" holds for ONE primary: a failover to a node whose clock differs, or a clock step,
// puts new stamps and an already-issued watermark on different timelines (a residual of the
// margin, docs/security-reviews/hardware-ci-changed-since-2026-11.md).
constexpr const char* kDbClockSecsExpr = "EXTRACT(EPOCH FROM clock_timestamp())::bigint";

// Per-site degrade-WARN state (one static instance per call site).
struct DegradeSampler {
    std::atomic<std::uint64_t> count{0};
    std::atomic<std::int64_t> last_ts{0};
};
struct DegradeLog {
    bool should_log;
    std::uint64_t occurrence;
};

// Always increment the SHARED read-degrade counter with a source label (so the
// existing YuzuInventoryReadDegraded alert — which sums yuzu_inventory_read_degrade_total
// — covers device_ci too, while the label keeps it distinguishable from
// installed_software; sre BLOCKING reconciled with consistency N1). Decide whether
// this degrade emits a sampled WARN. Mirrors SoftwareInventoryStore::note_read_degrade.
DegradeLog note_read_degrade(yuzu::MetricsRegistry* metrics, const char* reason,
                             DegradeSampler& s) {
    if (metrics)
        metrics->counter("yuzu_inventory_read_degrade_total",
                         {{"reason", reason}, {"source", "device_ci"}})
            .increment();
    const std::int64_t now = now_secs();
    const std::int64_t prev = s.last_ts.exchange(now, std::memory_order_relaxed);
    const std::uint64_t n = s.count.fetch_add(1, std::memory_order_relaxed) + 1;
    const bool new_episode = prev == 0 || (now - prev) > kDegradeEpisodeGapSecs;
    return {new_episode || (n % kReadDegradeLogSample) == 0, n};
}

std::int64_t to_i64(const char* s) {
    if (s == nullptr || s[0] == '\0')
        return 0;
    return static_cast<std::int64_t>(std::strtoll(s, nullptr, 10));
}

// Normalise a wire decimal string to a canonical bigint literal for the typed
// columns. A malformed/empty value becomes "0" (never an invalid SQL literal).
// from_chars is locale-independent and leaves `v` at 0 on a parse miss.
std::string bigint_param(const std::string& s) {
    long long v = 0;
    std::from_chars(s.data(), s.data() + s.size(), v);
    return std::to_string(v);
}

// Split a kDeviceCiSections column list ("a,b,c") into names.
std::vector<std::string> split_columns(std::string_view columns) {
    std::vector<std::string> out;
    for (const auto part : std::views::split(columns, ','))
        out.emplace_back(part.begin(), part.end());
    return out;
}

// Migration v2 (additive, online-safe: constant defaults make the ALTER metadata-only,
// ADR-0008): the v2 blob's identity scalars on device_ci (wire positions 22-32 of
// device_ci_kinds.hpp), a per-section status table, and one child table per list kind
// (typed TEXT columns). Children cascade from device_ci so delete_agent stays one statement.
// Unqualified DDL - the runner sets search_path to the store schema.
//
// FROZEN (#7164): this is a checked-in literal, NOT generated from kDeviceCiSections. The
// runner skips a migration whose version is already recorded, so a generated v2 changes what a
// FRESH database gets and nothing about a deployed one. Never edit it: a new table-backed kind,
// or a changed column list, ships its own migration (v4 or later) - see "Registry-backed tables"
// in docs/postgres-store-playbook.md. What ties the registry to the schema is now (a) the
// projection check in the constructor (a registry table or column the database lacks refuses
// at boot) and (b) the schema test in test_device_inventory_store.cpp. The compile-time tie
// between kDeviceCiScalarFields and the scalar DDL that the old generator carried is replaced
// by those two. It is byte-identical (3311 bytes, sha256
// 1e6e39f4f195e20b1d0253ab1fc7bc6d48401162e78371df3ebecaaabaf41f6c) to what the generator emitted
// when it was frozen, so a database that already ran v2 on today's registry needs nothing.
constexpr const char* kMigrationV2Sql =
    "ALTER TABLE device_ci ADD COLUMN blob_version SMALLINT NOT NULL DEFAULT 1,"
    " ADD COLUMN chassis_type TEXT NOT NULL DEFAULT '',"
    " ADD COLUMN chassis_serial TEXT NOT NULL DEFAULT '',"
    " ADD COLUMN chassis_asset_tag TEXT NOT NULL DEFAULT '',"
    " ADD COLUMN chassis_source TEXT NOT NULL DEFAULT '',"
    " ADD COLUMN board_vendor TEXT NOT NULL DEFAULT '',"
    " ADD COLUMN board_product TEXT NOT NULL DEFAULT '',"
    " ADD COLUMN board_serial TEXT NOT NULL DEFAULT '',"
    " ADD COLUMN board_source TEXT NOT NULL DEFAULT '',"
    " ADD COLUMN machine_id_hash TEXT NOT NULL DEFAULT '',"
    " ADD COLUMN machine_id_algorithm TEXT NOT NULL DEFAULT '',"
    " ADD COLUMN machine_id_source TEXT NOT NULL DEFAULT '';"
    "CREATE TABLE device_ci_section (  agent_id TEXT NOT NULL REFERENCES device_ci (agent_id) ON DELETE CASCADE,"
    "  kind     TEXT NOT NULL,  level    TEXT NOT NULL DEFAULT '',"
    "  reason   TEXT NOT NULL DEFAULT '',  PRIMARY KEY (agent_id, kind));"
    "CREATE TABLE device_ci_cpu (agent_id TEXT NOT NULL REFERENCES device_ci (agent_id) ON DELETE CASCADE,"
    " ord INTEGER NOT NULL, idx TEXT NOT NULL DEFAULT '', model TEXT NOT NULL DEFAULT '',"
    " cores TEXT NOT NULL DEFAULT '', threads TEXT NOT NULL DEFAULT '',"
    " clock_mhz TEXT NOT NULL DEFAULT '', socket_designation TEXT NOT NULL DEFAULT '',"
    " stepping TEXT NOT NULL DEFAULT '', PRIMARY KEY (agent_id, ord));"
    "CREATE TABLE device_ci_dimm (agent_id TEXT NOT NULL REFERENCES device_ci (agent_id) ON DELETE CASCADE,"
    " ord INTEGER NOT NULL, slot TEXT NOT NULL DEFAULT '',"
    " size_mb TEXT NOT NULL DEFAULT '', type TEXT NOT NULL DEFAULT '',"
    " speed_mhz TEXT NOT NULL DEFAULT '', manufacturer TEXT NOT NULL DEFAULT '',"
    " part_number TEXT NOT NULL DEFAULT '', serial TEXT NOT NULL DEFAULT '',"
    " PRIMARY KEY (agent_id, ord));"
    "CREATE TABLE device_ci_disk (agent_id TEXT NOT NULL REFERENCES device_ci (agent_id) ON DELETE CASCADE,"
    " ord INTEGER NOT NULL, idx TEXT NOT NULL DEFAULT '', model TEXT NOT NULL DEFAULT '',"
    " size_gb TEXT NOT NULL DEFAULT '', media_type TEXT NOT NULL DEFAULT '',"
    " interface TEXT NOT NULL DEFAULT '', PRIMARY KEY (agent_id, ord));"
    "CREATE TABLE device_ci_swap (agent_id TEXT NOT NULL REFERENCES device_ci (agent_id) ON DELETE CASCADE,"
    " ord INTEGER NOT NULL, device TEXT NOT NULL DEFAULT '',"
    " total_mb TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT '',"
    " PRIMARY KEY (agent_id, ord));"
    "CREATE TABLE device_ci_volume (agent_id TEXT NOT NULL REFERENCES device_ci (agent_id) ON DELETE CASCADE,"
    " ord INTEGER NOT NULL, volume TEXT NOT NULL DEFAULT '',"
    " mount_points TEXT NOT NULL DEFAULT '', device TEXT NOT NULL DEFAULT '',"
    " fstype TEXT NOT NULL DEFAULT '', total_bytes TEXT NOT NULL DEFAULT '',"
    " detail TEXT NOT NULL DEFAULT '', PRIMARY KEY (agent_id, ord));"
    "CREATE TABLE device_ci_partition (agent_id TEXT NOT NULL REFERENCES device_ci (agent_id) ON DELETE CASCADE,"
    " ord INTEGER NOT NULL, disk TEXT NOT NULL DEFAULT '',"
    " partition TEXT NOT NULL DEFAULT '', size_bytes TEXT NOT NULL DEFAULT '',"
    " type TEXT NOT NULL DEFAULT '', mount_points TEXT NOT NULL DEFAULT '',"
    " detail TEXT NOT NULL DEFAULT '', PRIMARY KEY (agent_id, ord));"
    "CREATE TABLE device_ci_topology (agent_id TEXT NOT NULL REFERENCES device_ci (agent_id) ON DELETE CASCADE,"
    " ord INTEGER NOT NULL, topo_kind TEXT NOT NULL DEFAULT '',"
    " name TEXT NOT NULL DEFAULT '', uuid TEXT NOT NULL DEFAULT '',"
    " members TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '',"
    " PRIMARY KEY (agent_id, ord));";

// Migration v3 (additive, online-safe, ADR-0008): the number of child rows stored for the
// section (`row_count`) and the SHA-256 of their canonical serialization (`content_digest`),
// both written in the same transaction as the rows. NULL = status-only kind (no child rows) or a
// row written before v3 (unknown) - both read exactly as before (never verified). Nullable with
// no default and no CHECK: the ALTERs are metadata-only and cannot fail on existing rows.
// v3 is unreleased, so the digest column is folded into it rather than adding a v4. The ADDs are
// IF NOT EXISTS so a re-run is harmless, BUT the runner will not run an applied version again: a
// database that already recorded the earlier row_count-only v3 lacks content_digest. Since #7158
// the runner's recorded-hash check refuses first when that database recorded the old text AFTER
// public.yuzu_schema_migrations existed (the log line names the store and v3); a database that
// applied the old v3 BEFORE the table existed was recorded as first seen with this build's text,
// so the constructor's projection check refuses it instead, with a log line naming
// device_ci_section. Either way server.cpp refuses to start the server. The reset for such a
// dev/UAT database is in docs/user-manual/upgrading.md ("the server refuses to start on a device
// inventory schema it cannot read"): UPDATE public.schema_meta SET version = 2 WHERE store =
// 'device_inventory_store', then restart (the re-applied v3 overwrites its recorded hash).
// Unqualified DDL - the runner sets search_path to the store schema.
constexpr const char* kMigrationV3Sql =
    "ALTER TABLE device_ci_section ADD COLUMN IF NOT EXISTS row_count INTEGER NULL, "
    "ADD COLUMN IF NOT EXISTS content_digest TEXT NULL;";

// v4: the index behind the bulk CI read's C-collated keyset (`list_device_ci_after`). That read
// orders and compares `agent_id COLLATE "C"` (byte order). Its CORRECTNESS comes from that
// spelling in the query: the primary key's index is built under the DATABASE collation, so a
// libc/ICU upgrade under an existing volume (no REINDEX) leaves it stale, and a keyset walk
// ordered by it can skip rows with no error (measured on a mechanical emulation of a collation
// change: 11,945 of 50,030 ids at limit 1; see
// docs/security-reviews/hardware-ci-bulk-read-collation-drift-2026-11-15.md). "C" is byte
// comparison, which no library upgrade changes, so the query stays correct without this index. The
// index makes an index scan available for each page (the planner decides): only an index on that
// exact expression can serve the query, and without it every page is a scan plus a sort (about
// 317 ms a page at 1M rows).
// SUPERSEDED by v6, which builds `(agent_id COLLATE "C", changed_at)` and drops this index. This v4
// text stays byte-for-byte as shipped (its hash is recorded in every database that ran it).
// ADDITIVE and idempotent (IF NOT EXISTS; no existing object is touched). Not CONCURRENTLY: the
// runner applies a migration in a transaction, where CONCURRENTLY is refused. A plain build takes
// a SHARE lock on device_ci (writes wait, reads do not): about 0.5 s of blocked ingest per
// million rows, once, at the first server start after the upgrade.
// The pool's 30 s statement_timeout and 10 s lock_timeout would otherwise bound the build and the
// lock wait, and a failed migration refuses to start the server on every restart. So, as in the
// CaStore v5 and CommandOutboxStore v3 migrations, SET LOCAL (it ends with the migration's
// transaction, so nothing leaks onto the pooled connection) lifts the statement timeout for the
// build and allows a lock wait of 30 s (ca_store's value) behind a long ingest transaction.
// The btree key list of the index, exactly as `pg_get_indexdef` prints it after `USING btree`
// (verified on PostgreSQL 18.4, where the parenthesised expression and a plain collated column
// print the same). These two constants and `agent_id_c_index_ddl` feed v4's FROZEN migration text (its
// SHA-256 is recorded in every database that ran it and pinned in the tests) and v6's DROP, and
// nothing else: the runtime check uses `kKeysetIndexKey` / `kChangedAtIndexKey` below. Changing the
// spelling here changes v4's recorded hash, so a tidy-up of these constants needs a new migration.
constexpr std::string_view kAgentIdCIndexKey = "(agent_id COLLATE \"C\")";
constexpr const char* kAgentIdCIndexName = "device_ci_agent_id_c_idx";

std::string agent_id_c_index_ddl(std::string_view table) {
    std::string ddl = "CREATE INDEX IF NOT EXISTS ";
    ddl += kAgentIdCIndexName;
    ddl += " ON ";
    ddl += table;
    ddl += " (";
    ddl += kAgentIdCIndexKey;
    ddl += ")";
    return ddl;
}

const std::string kMigrationV4Sql = "SET LOCAL lock_timeout = '30s'; "
                                    "SET LOCAL statement_timeout = 0; " +
                                    agent_id_c_index_ddl("device_ci") + ";";

// v5: `changed_at`, the change marker behind the bulk read's `changed_since` delta filter. Epoch
// SECONDS (the unit of first_seen/last_seen) of the last CONTENT change, authored by the PostgreSQL
// clock inside the content upsert (kDbClockSecsExpr there); `last_seen` cannot serve because every
// hash-skip daily sync bumps it. The DEFAULT is the migration's own `now()`: a STABLE, non-volatile
// expression, which PostgreSQL 11+ evaluates once and records as the column's "missing value"
// instead of rewriting the table, so the ADD COLUMN is metadata-only (measured on PostgreSQL 18.4,
// docs/security-reviews/hardware-ci-changed-since-2026-11.md), and every existing row reads
// "changed at the migration" - the conservative answer, since nothing says when it really changed.
// clock_timestamp() (volatile) would force a rewrite, so it is NOT the default. The default stays on
// the column: the content upsert always supplies the value, and a hand-inserted row still gets one.
// Idempotent (IF NOT EXISTS on both). The index serves a sparse delta (`changed_at >= $n`); it is
// built with v4's transaction-local settings for the same reason (a plain build takes a SHARE lock
// and the pool's 30 s statement_timeout / 10 s lock_timeout would otherwise bound it, and a failed
// migration refuses to start the server on every restart). Not CONCURRENTLY: the runner's
// transaction refuses it.
//
// The type guard between the two statements: IF NOT EXISTS skips the ADD COLUMN for a column of
// ANOTHER type or nullability that is already there (a hand-made or half-restored table), and the
// migration would then be stamped as applied over a column every content upsert fails on (`CASE
// types text and bigint cannot be matched`) and every delta 503s on. So the DO block RAISEs, which
// aborts the migration's transaction: v5 is not stamped, the store refuses to open, and the log
// names the column and what was found. `device_ci` resolves through the runner's transaction-local
// search_path (the store schema first), exactly like the unqualified DDL around it.
const std::string kMigrationV5Sql =
    "SET LOCAL lock_timeout = '30s'; "
    "SET LOCAL statement_timeout = 0; "
    "ALTER TABLE device_ci ADD COLUMN IF NOT EXISTS changed_at BIGINT NOT NULL "
    "DEFAULT (EXTRACT(EPOCH FROM now()))::bigint; "
    "DO $v5guard$ DECLARE col_type text; col_not_null boolean; BEGIN "
    "SELECT format_type(a.atttypid, a.atttypmod), a.attnotnull INTO col_type, col_not_null "
    "FROM pg_attribute a WHERE a.attrelid = 'device_ci'::regclass AND a.attname = 'changed_at' "
    "AND NOT a.attisdropped; "
    "IF col_type IS DISTINCT FROM 'bigint' OR col_not_null IS DISTINCT FROM true THEN "
    "RAISE EXCEPTION 'device_inventory_store.device_ci.changed_at must be bigint NOT NULL "
    "(found type %, not null %)', coalesce(col_type, 'missing'), coalesce(col_not_null::text, 'missing'); "
    "END IF; END $v5guard$; "
    "CREATE INDEX IF NOT EXISTS device_ci_changed_at_idx ON device_ci (changed_at);";

// v6: the keyset index the bulk read plans on from v6 on, `(agent_id COLLATE "C", changed_at)`,
// REPLACING v4's `device_ci_agent_id_c_idx`. Why: with only v4's index, a delta of roughly 3% or more
// of the table that is clustered in `agent_id` order made the planner scan the whole `agent_id` index
// and test `changed_at` in the heap row by row, which is the slow case recorded as HWCI-DELTA-PLAN-FLIP
// in docs/security-reviews/hardware-ci-changed-since-2026-11.md. With `changed_at` as the second key
// column the planner tests it inside the index, so the same walk reads only the matching heap rows.
// It still serves a plain keyset (the leading column is the v4 expression), so v4's index is a strict
// prefix of it and redundant (its size and its write cost buy nothing), and it is dropped here in the
// same transaction. The v5 `device_ci_changed_at_idx` stays: it keeps a sparse delta at a few
// milliseconds.
// LOCKING, deliberately: the FIRST statement takes ACCESS EXCLUSIVE on device_ci. A build that took
// SHARE and then upgraded to ACCESS EXCLUSIVE at the drop could deadlock against any session that
// had read the table and then wrote it (reproduced on PostgreSQL 18.4, and the migration can be the
// victim); taking the strongest mode first removes the upgrade and leaves ONE lock wait, bounded by
// the 30 s lock_timeout below (the sibling gateway_route_store migration does the same for the same
// reason). The price is that reads of device_ci block for the build too (about 0.6 s per million rows
// on an idle database, measured; longer under write load), which v5 already costs.
// The statement order is DETERMINISTIC on purpose: DROP the composite if it exists, CREATE it, then
// DROP v4's. A bare `CREATE INDEX IF NOT EXISTS` would be skipped over a same-named index that is
// INVALID or differently defined (an operator's cancelled hand build after a lock-timeout failure of
// this very migration), and the unconditional drop of v4's index would then remove the only usable
// keyset index. The composite's name has never shipped, so dropping a pre-existing one costs one
// rebuild and nothing else.
// The two DROPs are SCHEMA-QUALIFIED: the runner's search_path is `"<store>", public`, so an
// unqualified `DROP INDEX IF EXISTS` falls through to `public` and would drop a same-named index
// there (verified). That is a deliberate local exception to the unqualified-DDL convention of the
// other migrations (the CREATE and the LOCK resolve through the store schema, which comes first).
// A SEPARATE migration, not an edit of v5: a recorded migration's text is frozen (the runner
// refuses a drifted hash). Idempotent (a re-run drops and rebuilds), built under v4's transaction-local settings for the same reasons, and not
// CONCURRENTLY (the runner's transaction refuses it).
// THE CONSTANTS BELOW FEED v6's RECORDED HASH: changing the index name, the key spelling or
// `index_ddl` changes v6's SHA-256 in every database that ran it (the tests pin it), so it needs a
// new migration, not an edit. The check compares the key list `pg_get_indexdef` prints after
// `USING btree` to `kKeysetIndexKey` / `kChangedAtIndexKey`, optionally followed by an operator's
// ` WITH (...)` storage parameter (verified on PostgreSQL 18.4); a same-named index with another
// column, an INCLUDE, a different expression or a predicate does not pass.
constexpr std::string_view kKeysetIndexKey = "(agent_id COLLATE \"C\", changed_at)";
constexpr const char* kKeysetIndexName = "device_ci_agent_id_c_changed_idx";
// The v5 index, spelled as `pg_get_indexdef` prints it, for the runtime check only (the v5
// migration keeps its own literal text, which is what its recorded hash covers).
constexpr std::string_view kChangedAtIndexKey = "(changed_at)";
constexpr const char* kChangedAtIndexName = "device_ci_changed_at_idx";

std::string index_ddl(std::string_view name, std::string_view key, std::string_view table) {
    std::string ddl = "CREATE INDEX IF NOT EXISTS ";
    ddl += name;
    ddl += " ON ";
    ddl += table;
    ddl += " ";
    ddl += key;
    return ddl;
}

const std::string kMigrationV6Sql = std::string("SET LOCAL lock_timeout = '30s'; "
                                                "SET LOCAL statement_timeout = 0; "
                                                "LOCK TABLE device_ci IN ACCESS EXCLUSIVE MODE; "
                                                "DROP INDEX IF EXISTS device_inventory_store.") +
                                    kKeysetIndexName + "; " +
                                    index_ddl(kKeysetIndexName, kKeysetIndexKey, "device_ci") +
                                    "; DROP INDEX IF EXISTS device_inventory_store." +
                                    kAgentIdCIndexName + ";";

// The indexes as the runtime check (and an operator by hand) creates them: schema-qualified, because
// no search_path is set outside the migration runner.
const std::string kKeysetIndexCreateSql =
    index_ddl(kKeysetIndexName, kKeysetIndexKey, "device_inventory_store.device_ci");
const std::string kChangedAtIndexCreateSql =
    index_ddl(kChangedAtIndexName, kChangedAtIndexKey, "device_inventory_store.device_ci");

// v7: the device removal feed. `device_removal` is an append-only tombstone log written by
// `delete_agent` in the same statement that deletes the device_ci row: agent_id and removed_at
// (epoch seconds, the PostgreSQL clock, the same expression that authors `changed_at`) and NOTHING
// else, so a removed device's serial, MAC and UUID are not retained (right to erasure). `seq` is the
// keyset column of the feed read: no text ordering, so no collation dependence. The index on
// removed_at serves the retention prune's `removed_at < cutoff` probe and delete. `retention_meta`
// holds the durable prune state (anchor, settled marker, last anomaly facts) and the feed's
// `removals_complete_since`, seeded here with the creation time of the table minus 300 s (the margin
// a first page's `next_removed_since` carries): before that instant no removal was recorded, so a
// consumer whose watermark is older must run a full walk, and a first page's watermark is never
// below the claim, so the claim does not slide. Created when the store is first initialised on an
// empty database. Every statement is idempotent
// (IF NOT EXISTS, ON CONFLICT DO NOTHING). Unqualified DDL: the runner sets the search_path.
// FROZEN once written: its SHA-256 is pinned in test_device_inventory_store.cpp.
constexpr const char* kMigrationV7Sql =
    "CREATE TABLE IF NOT EXISTS device_removal ("
    "  seq BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,"
    "  agent_id TEXT NOT NULL,"
    "  removed_at BIGINT NOT NULL);"
    "CREATE INDEX IF NOT EXISTS device_removal_removed_at_idx ON device_removal (removed_at);"
    "CREATE TABLE IF NOT EXISTS retention_meta ("
    "  key TEXT PRIMARY KEY, value TEXT NOT NULL);"
    "INSERT INTO retention_meta (key, value) "
    "VALUES ('removals_complete_since', (EXTRACT(EPOCH FROM clock_timestamp())::bigint - 300)::text) "
    "ON CONFLICT (key) DO NOTHING;";

// v8: the child tables of the fc_hba and iscsi section kinds, in the v2 child-table shape.
// Idempotent (IF NOT EXISTS), so a re-run over a database that has them is harmless.
// FROZEN once written: its SHA-256 is pinned in test_device_inventory_store.cpp.
constexpr const char* kMigrationV8Sql =
    "CREATE TABLE IF NOT EXISTS device_ci_fc_hba (agent_id TEXT NOT NULL REFERENCES device_ci (agent_id) ON DELETE CASCADE,"
    " ord INTEGER NOT NULL, port_wwn TEXT NOT NULL DEFAULT '',"
    " node_wwn TEXT NOT NULL DEFAULT '', model TEXT NOT NULL DEFAULT '',"
    " driver TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT '',"
    " PRIMARY KEY (agent_id, ord));"
    "CREATE TABLE IF NOT EXISTS device_ci_iscsi (agent_id TEXT NOT NULL REFERENCES device_ci (agent_id) ON DELETE CASCADE,"
    " ord INTEGER NOT NULL, initiator_name TEXT NOT NULL DEFAULT '',"
    " target TEXT NOT NULL DEFAULT '', portal TEXT NOT NULL DEFAULT '',"
    " source TEXT NOT NULL DEFAULT '', PRIMARY KEY (agent_id, ord));";

// v9: the OS and posture scalars on device_ci (wire positions 33-42). Constant defaults, so the
// ALTER is metadata-only; idempotent (IF NOT EXISTS).
// FROZEN once written: its SHA-256 is pinned in test_device_inventory_store.cpp.
constexpr const char* kMigrationV9Sql =
    "SET LOCAL lock_timeout = '30s'; "
    "ALTER TABLE device_ci"
    " ADD COLUMN IF NOT EXISTS os_display_version TEXT NOT NULL DEFAULT '',"
    " ADD COLUMN IF NOT EXISTS timezone TEXT NOT NULL DEFAULT '',"
    " ADD COLUMN IF NOT EXISTS last_boot TEXT NOT NULL DEFAULT '',"
    " ADD COLUMN IF NOT EXISTS os_install_date TEXT NOT NULL DEFAULT '',"
    " ADD COLUMN IF NOT EXISTS directory_site TEXT NOT NULL DEFAULT '',"
    " ADD COLUMN IF NOT EXISTS encryption_summary TEXT NOT NULL DEFAULT '',"
    " ADD COLUMN IF NOT EXISTS mdm_enrolled TEXT NOT NULL DEFAULT '',"
    " ADD COLUMN IF NOT EXISTS mdm_provider TEXT NOT NULL DEFAULT '',"
    " ADD COLUMN IF NOT EXISTS vm_flag TEXT NOT NULL DEFAULT '',"
    " ADD COLUMN IF NOT EXISTS hypervisor TEXT NOT NULL DEFAULT '';";

const std::vector<pg::PgMigration>& migrations() {
    // Unqualified DDL: the runner sets `search_path` to the store schema for the
    // migration transaction, so `device_ci` lands in `device_inventory_store`.
    // Runtime statements below schema-qualify explicitly.
    static const std::vector<pg::PgMigration> kMigrations = {
        {1,
         // One row per agent (device-CI is 1:1). content_hash is the
         // server-recomputed canonical hash (drives hash-skip). first_seen/last_seen
         // are the SERVER receipt time (#1685). Numeric facts are typed BIGINT for
         // future range queries; the strings they came from are hashed, not these.
         "CREATE TABLE device_ci ("
         "  agent_id      TEXT PRIMARY KEY,"
         "  content_hash  TEXT NOT NULL DEFAULT '',"
         "  manufacturer  TEXT NOT NULL DEFAULT '',"
         "  model         TEXT NOT NULL DEFAULT '',"
         "  serial        TEXT NOT NULL DEFAULT '',"
         "  system_uuid   TEXT NOT NULL DEFAULT '',"
         "  hostname      TEXT NOT NULL DEFAULT '',"
         "  domain        TEXT NOT NULL DEFAULT '',"
         "  ou            TEXT NOT NULL DEFAULT '',"
         "  bios_vendor   TEXT NOT NULL DEFAULT '',"
         "  bios_version  TEXT NOT NULL DEFAULT '',"
         "  bios_date     TEXT NOT NULL DEFAULT '',"
         "  cpu_model     TEXT NOT NULL DEFAULT '',"
         "  cpu_cores     BIGINT NOT NULL DEFAULT 0,"
         "  cpu_threads   BIGINT NOT NULL DEFAULT 0,"
         "  ram_bytes     BIGINT NOT NULL DEFAULT 0,"
         "  disks_summary TEXT NOT NULL DEFAULT '',"
         "  primary_mac   TEXT NOT NULL DEFAULT '',"
         "  macs_summary  TEXT NOT NULL DEFAULT '',"
         "  nic_count     BIGINT NOT NULL DEFAULT 0,"
         "  os_name       TEXT NOT NULL DEFAULT '',"
         "  os_version    TEXT NOT NULL DEFAULT '',"
         "  os_build      TEXT NOT NULL DEFAULT '',"
         "  arch          TEXT NOT NULL DEFAULT '',"
         "  first_seen    BIGINT NOT NULL,"
         "  last_seen     BIGINT NOT NULL);"
         // Historical: built for an ordered roster read that no longer exists (the Hardware list
         // joins CI by agent_id, #7549). No read relies on this index.
         "CREATE INDEX device_ci_hostname_idx ON device_ci (hostname);"},
        {2, kMigrationV2Sql},
        {3, kMigrationV3Sql},
        {4, kMigrationV4Sql},
        {5, kMigrationV5Sql},
        {6, kMigrationV6Sql},
        {7, kMigrationV7Sql},
        {8, kMigrationV8Sql},
        {9, kMigrationV9Sql},
    };
    return kMigrations;
}

// SELECT column list shared by get + list, in a fixed order matched by fill_record.
constexpr const char* kSelectCols =
    "agent_id, manufacturer, model, serial, system_uuid, hostname, domain, ou, "
    "bios_vendor, bios_version, bios_date, cpu_model, cpu_cores, cpu_threads, ram_bytes, "
    "disks_summary, primary_mac, macs_summary, nic_count, os_name, os_version, os_build, "
    "arch, first_seen, last_seen, blob_version, chassis_type, chassis_serial, "
    "chassis_asset_tag, chassis_source, board_vendor, board_product, board_serial, "
    "board_source, machine_id_hash, machine_id_algorithm, machine_id_source, "
    "os_display_version, timezone, last_boot, os_install_date, directory_site, "
    "encryption_summary, mdm_enrolled, mdm_provider, vm_flag, hypervisor, changed_at";

/// Returns the index of the first column after the ones it read, so a query that appends columns
/// to `kSelectCols` can continue from there.
int fill_record(PGresult* res, int row, DeviceCiRecord& out) {
    int c = 0;
    const auto col = [&]() { return PQgetvalue(res, row, c++); };
    out.agent_id = col();
    out.manufacturer = col();
    out.model = col();
    out.serial = col();
    out.system_uuid = col();
    out.hostname = col();
    out.domain = col();
    out.ou = col();
    out.bios_vendor = col();
    out.bios_version = col();
    out.bios_date = col();
    out.cpu_model = col();
    out.cpu_cores = col();
    out.cpu_threads = col();
    out.ram_bytes = col();
    out.disks_summary = col();
    out.primary_mac = col();
    out.macs_summary = col();
    out.nic_count = col();
    out.os_name = col();
    out.os_version = col();
    out.os_build = col();
    out.arch = col();
    out.first_seen = to_i64(col());
    out.last_seen = to_i64(col());
    out.blob_version = static_cast<int>(to_i64(col()));
    out.chassis_type = col();
    out.chassis_serial = col();
    out.chassis_asset_tag = col();
    out.chassis_source = col();
    out.board_vendor = col();
    out.board_product = col();
    out.board_serial = col();
    out.board_source = col();
    out.machine_id_hash = col();
    out.machine_id_algorithm = col();
    out.machine_id_source = col();
    out.os_display_version = col();
    out.timezone = col();
    out.last_boot = col();
    out.os_install_date = col();
    out.directory_site = col();
    out.encryption_summary = col();
    out.mdm_enrolled = col();
    out.mdm_provider = col();
    out.vm_flag = col();
    out.hypervisor = col();
    out.changed_at = to_i64(col());
    return c;
}

/// What the runtime check needs to know about one index: its name, the key list `pg_get_indexdef`
/// prints after `USING btree`, the operator's DDL, and what a miss costs (said in the WARN).
/// CALL-SCOPED: `create_sql` is a reference to a namespace-scope constant, so build one only as an
/// argument of `warn_if_index_unusable`; never store it.
struct IndexCheck {
    const char* name;
    std::string_view key;
    const std::string& create_sql;
    const char* consequence;
};

/// After migrations: is the index really there, valid and defined as the read needs it?
/// The recorded schema version being v6 is not proof (a restore, a hand `DROP INDEX`, or a same-named index of
/// another definition that `IF NOT EXISTS` accepted). The read stays CORRECT without it (the
/// `COLLATE "C"` spelling and the `changed_at` comparison in the query carry correctness), so a miss
/// or a failed check is a WARN and the store still opens, but the plan degrades, which a loaded
/// server feels as an exhausted pool, so the line says how to fix it. It logs and returns and does
/// not change `open_`; a failed check logs and moves on.
void warn_if_index_unusable(PGconn* conn, const IndexCheck& chk) {
    pg::PgResult res = pg::exec_params(
        conn,
        "SELECT i.indisvalid, i.indisready, i.indpred IS NOT NULL, pg_get_indexdef(i.indexrelid) "
        "FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid "
        "JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE n.nspname = 'device_inventory_store' AND c.relname = $1 "
        "AND i.indrelid = 'device_inventory_store.device_ci'::regclass",
        std::vector<std::string>{chk.name});
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::warn("DeviceInventoryStore: could not check index {} ({}); the bulk device-CI read "
                     "stays correct but may be slow if it is missing",
                     chk.name, ::yuzu::log_key_token(PQerrorMessage(conn)));
        return;
    }
    std::string problem;
    if (PQntuples(res.get()) == 0) {
        problem = "is missing";
    } else {
        const std::string valid = PQgetvalue(res.get(), 0, 0);
        const std::string ready = PQgetvalue(res.get(), 0, 1);
        const std::string partial = PQgetvalue(res.get(), 0, 2);
        const std::string def = PQgetvalue(res.get(), 0, 3);
        // The definition is judged by the key list `pg_get_indexdef` prints after "USING btree",
        // compared whole to the migration's own spelling (the index NAME also contains
        // "agent_id", so a substring test would accept a same-named index on another column).
        constexpr std::string_view kUsing = " USING btree ";
        const auto using_at = def.find(kUsing);
        const std::string_view key =
            using_at == std::string::npos ? std::string_view{}
                                          : std::string_view{def}.substr(using_at + kUsing.size());
        // A storage parameter (an operator-tuned `WITH (fillfactor=...)`) prints after the key list
        // and does not change what the planner can use the index for, so it is accepted; an INCLUDE
        // list prints between them and a predicate is read from `indpred`, so both still differ.
        constexpr std::string_view kWith = " WITH (";
        const bool same_key =
            key == chk.key || (key.substr(0, chk.key.size()) == chk.key &&
                               key.substr(chk.key.size(), kWith.size()) == kWith);
        if (valid != "t" || ready != "t")
            problem = "is invalid (an interrupted build, or a concurrent build still running)";
        else if (partial == "t" || !same_key)
            problem = "is defined differently from the migration";
    }
    if (problem.empty())
        return;
    // A missing index has nothing to drop; an invalid or differently defined one must be dropped
    // first (`CREATE INDEX IF NOT EXISTS` would be skipped over it). Say which, and print both
    // statements, each terminated, so the tail of the line can be pasted into a session as written.
    const std::string statements =
        problem == "is missing"
            ? chk.create_sql + ";"
            : std::string("DROP INDEX device_inventory_store.") + chk.name + "; " + chk.create_sql + ";";
    spdlog::warn("DeviceInventoryStore: index {} {}. GET /api/v1/hardware-ci and list_hardware_ci_"
                 "records stay correct but {} Create it as the table owner, in a session that first "
                 "ran SET lock_timeout = '30s' (a plain build blocks writers to device_ci and queues "
                 "behind any session holding a lock on it), then run{}: {} See "
                 "docs/user-manual/upgrading.md, \"Checked at every start\".",
                 chk.name, problem, chk.consequence,
                 problem == "is missing" ? "" : " both statements (the existing index must be dropped first)",
                 statements);
}

void warn_if_read_indexes_unusable(PGconn* conn) {
    // The keyset index serves every page; without it each page is a scan plus a sort of device_ci.
    warn_if_index_unusable(
        conn, {kKeysetIndexName, kKeysetIndexKey, kKeysetIndexCreateSql,
               "every page becomes a scan plus a sort of device_ci (about 317 ms a page at 1M "
               "devices in one measurement, growing with the table), which can exhaust the database "
               "pool under load, and a delta of a few percent of the table that is clustered in "
               "agent_id order reads most of it. (If v4's device_ci_agent_id_c_idx still exists, plain "
               "pages are served from it and only such a delta is slow.)"});
    // The changed_at index serves a sparse delta; without it a delta page falls back to the keyset
    // index with the changed_at test inside it, so a delta is still correct and bounded.
    warn_if_index_unusable(
        conn, {kChangedAtIndexName, kChangedAtIndexKey, kChangedAtIndexCreateSql,
               "a sparse delta page is then served from the keyset index instead (a few tens of "
               "milliseconds a page at 1M devices in the review record's measurement, against a few "
               "milliseconds with this index)."});
}

} // namespace

const std::vector<pg::PgMigration>& device_inventory_migrations() {
    return migrations();
}

std::string DeviceInventoryStore::canonical_hash(const DeviceCiRecord& rec) {
    // v2: the agent's canonical bytes ARE the blob; the parser pinned its sha256 into
    // content_hash (empty on a digest failure -> the store nacks). v1 keeps the positional
    // 22-field join below, byte-identical, so old agents never loop on need_full.
    if (rec.blob_version >= 2)
        return rec.content_hash;
    // POSITIONAL — field order is the contract; MUST match the agent's
    // device_ci_canonical_blob (sync_source_device_ci.cpp) byte-for-byte. The
    // fields are already scrub+clamp'd by the ingest seam's parse (like
    // SoftwareInventoryStore::canonical_hash, which trusts the seam clamp), so this
    // joins positionally + hashes; it does NOT re-clamp.
    const std::string fields[] = {
        rec.manufacturer, rec.model,       rec.serial,        rec.system_uuid,
        rec.hostname,     rec.domain,      rec.ou,            rec.bios_vendor,
        rec.bios_version, rec.bios_date,   rec.cpu_model,     rec.cpu_cores,
        rec.cpu_threads,  rec.ram_bytes,   rec.disks_summary, rec.primary_mac,
        rec.macs_summary, rec.nic_count,   rec.os_name,       rec.os_version,
        rec.os_build,     rec.arch,
    };
    std::string canon;
    bool first = true;
    for (const auto& f : fields) {
        if (!first)
            canon += '\x1f';
        canon += f;
        first = false;
    }
    canon += '\x1e';
    return sha256_hex(canon).value_or("");
}

DeviceInventoryStore::DeviceInventoryStore(pg::PgPool& pool) : pool_(pool) {
    auto lease = pool_.acquire();
    if (!lease) {
        spdlog::error("DeviceInventoryStore: no database connection at construction ({}) — "
                      "device-CI persistence disabled",
                      pool_.last_error());
        return;
    }
    if (!pg::PgMigrationRunner::run(lease.get(), kStoreName, migrations())) {
        spdlog::error("DeviceInventoryStore: schema migration failed — device-CI persistence "
                      "disabled");
        return;
    }
    // Post-migration projection check (postgres-store-playbook "Runner guards"; the same shape as
    // ApiTokenStore and SoftwareInventoryStore). The runner skips any version at or below the
    // stored high-water mark, so a database that ran an earlier revision of v2 or v3 (or one
    // stamped by a different binary) can lack a table or column this binary reads while run()
    // still reports success - and every sections read then fails with 42P01/42703 on the first
    // request. One LIMIT 0 SELECT per table, over every column the runtime uses, touches no rows
    // and refuses here instead (server.cpp then refuses to start). The child tables are driven by
    // the registry, so a registry kind with no table fails at boot. Column PRESENCE only: an extra
    // column is tolerated (#3894's ahead-database stance); names, types, nullability, order and
    // the key shape are pinned for the shipped literals by the schema test in
    // test_device_inventory_store.cpp, column defaults are not pinned by anything.
    {
        struct Probe {
            std::string table;
            std::string columns;
        };
        std::vector<Probe> probes;
        probes.push_back({"device_ci", std::string("content_hash, ") + kSelectCols});
        probes.push_back(
            {"device_ci_section", "agent_id, kind, level, reason, row_count, content_digest"});
        for (const auto& d : kDeviceCiSections) {
            if (d.table == nullptr)
                continue;
            probes.push_back({d.table, std::string("agent_id, ord, ") + d.columns});
        }
        probes.push_back({"device_removal", "seq, agent_id, removed_at"});
        probes.push_back({"retention_meta", "key, value"});
        for (const auto& p : probes) {
            const std::string sql =
                "SELECT " + p.columns + " FROM device_inventory_store." + p.table + " LIMIT 0";
            pg::PgResult probe =
                pg::exec_params(lease.get(), sql.c_str(), std::vector<std::string>{});
            if (probe.status() != PGRES_TUPLES_OK) {
                // SQLSTATE 42P01 (undefined table) / 42703 (undefined column) is a schema defect;
                // anything else (a dropped connection, a statement timeout, a permission error)
                // is not evidence of one, and a restart is the retry. The message names no
                // destructive step: the supported reset for a development or UAT database is in
                // the upgrade notes, and it is not advice for any other database.
                const char* state = PQresultErrorField(probe.get(), PG_DIAG_SQLSTATE);
                const std::string sqlstate = state != nullptr ? state : "";
                const bool schema_defect = sqlstate == "42P01" || sqlstate == "42703";
                const bool permission = sqlstate == "42501";
                spdlog::error(
                    "DeviceInventoryStore: post-migration schema projection check failed on {} "
                    "(SQLSTATE {}) - {} The server will not start; see docs/user-manual/"
                    "upgrading.md, \"the server refuses to start on a device inventory schema it "
                    "cannot read\". Database said: {}",
                    p.table, sqlstate.empty() ? "none" : sqlstate,
                    schema_defect
                        ? "the database lacks a table or column this build reads (an earlier "
                          "revision of the unreleased migration v2/v3, a skipped or partial "
                          "migration, or a database from a different build)."
                        : permission
                              ? "the server's database role cannot read it (grant SELECT on the "
                                "store's schema; a restart will not fix a permission error)."
                              : "this is not a missing-object error (a dropped connection or a "
                                "timeout); restart once before treating the schema as damaged.",
                    PQresultErrorMessage(probe.get()));
                return;
            }
        }
    }
    warn_if_read_indexes_unusable(lease.get());
    open_ = true;
}

void DeviceInventoryStore::note_write_deferred(const char* op) noexcept {
    try {
        if (metrics_)
            metrics_->counter("yuzu_device_ci_writes_deferred_total", {{"op", op}}).increment();
        // One line per entry into the refusing state: the flag is cleared by the next call that
        // finds the gate open (see clear_write_pause_flag), so a long pause is one line, not one
        // per call.
        if (!write_pause_logged_.exchange(true, std::memory_order_relaxed))
            spdlog::warn("DeviceInventoryStore: device_ci writes are PAUSED because the PostgreSQL "
                         "collation version recorded for the database differs from the "
                         "operating system's (text-key lookups cannot be trusted): ingest is "
                         "refused (agents resend later) and decommission of device_ci rows is not "
                         "attempted. Repair per the \"PostgreSQL collation version\" section of "
                         "docs/user-manual/server-admin.md; writes resume after the next "
                         "collation check passes");
    } catch (...) { // a metrics or log failure must never change the refusal itself
    }
}

void DeviceInventoryStore::clear_write_pause_flag() noexcept {
    // Relaxed load first: the open-gate hot path pays one load, not a read-modify-write.
    if (write_pause_logged_.load(std::memory_order_relaxed) &&
        write_pause_logged_.exchange(false, std::memory_order_relaxed)) {
        try {
            spdlog::info("DeviceInventoryStore: device_ci writes resumed (the collation gate no "
                         "longer reads mismatch)");
        } catch (...) {
        }
    }
}

InventoryIngestOutcome DeviceInventoryStore::apply_device_ci(std::string_view agent_id,
                                                            std::string_view claimed_hash,
                                                            std::optional<DeviceCiRecord> rec,
                                                            [[maybe_unused]] std::int64_t collected_at) {
    if (!open_ || agent_id.empty())
        return InventoryIngestOutcome::kError;

    // Write pause: refuse BEFORE the pool is touched, for the hash-only touch and the full upsert
    // alike (both resolve the row by the text primary key).
    if (writes_deferred()) {
        note_write_deferred("ingest");
        return InventoryIngestOutcome::kDeferred;
    }
    clear_write_pause_flag();

    // last_seen / first_seen are the SERVER receipt time, never the agent-supplied
    // collected_at (#1685): the freshness comparison must stay on one clock.
    const std::int64_t ts = now_secs();

    // ── Hash-only report: compare against the stored (server-recomputed) hash ──
    if (!rec.has_value()) {
        auto lease = pool_.try_acquire_for(kIngestAcquireTimeout);
        if (!lease) {
            spdlog::warn("DeviceInventoryStore: hash-only ingest skipped for agent={}, no "
                         "connection ({})",
                         agent_id, pool_.last_error());
            return InventoryIngestOutcome::kError;
        }
        pg::PgResult res =
            pg::exec_params(lease.get(),
                            "SELECT content_hash FROM device_inventory_store.device_ci "
                            "WHERE agent_id = $1",
                            std::vector<std::string>{std::string(agent_id)});
        if (res.status() != PGRES_TUPLES_OK) {
            spdlog::warn("DeviceInventoryStore: hash lookup failed for agent={}: {}", agent_id,
                         PQerrorMessage(lease.get()));
            return InventoryIngestOutcome::kError;
        }
        if (PQntuples(res.get()) == 0)
            return InventoryIngestOutcome::kNeedFull; // cold cache
        const std::string stored = PQgetvalue(res.get(), 0, 0);
        if (stored != std::string(claimed_hash))
            return InventoryIngestOutcome::kNeedFull; // drifted
        pg::PgResult upd =
            pg::exec_params(lease.get(),
                            "UPDATE device_inventory_store.device_ci SET last_seen = $2::bigint "
                            "WHERE agent_id = $1 RETURNING agent_id",
                            std::vector<std::string>{std::string(agent_id), std::to_string(ts)});
        if (upd.status() != PGRES_TUPLES_OK) {
            spdlog::warn("DeviceInventoryStore: last_seen bump failed for agent={}: {}", agent_id,
                         PQerrorMessage(lease.get()));
            return InventoryIngestOutcome::kError;
        }
        return InventoryIngestOutcome::kTouched;
    }

    // ── Full payload: recompute the hash, replace the parent row AND every child row ──
    const DeviceCiRecord r = std::move(*rec);
    const std::string server_hash = canonical_hash(r);
    if (server_hash.empty()) {
        // v2 record without a pinned hash (digest failure): never store it under a
        // placeholder hash — nack so the agent resends rather than loop on a bad compare.
        spdlog::warn("DeviceInventoryStore: no canonical hash for agent={} (blob_version={}) — "
                     "not stored",
                     agent_id, r.blob_version);
        return InventoryIngestOutcome::kError;
    }
    const std::string agent_id_s{agent_id};
    const std::string ts_s = std::to_string(ts);

    // Which statement failed and Postgres's primary error line, for the warn below.
    const char* fail_stage = "";
    std::string fail_err;
    const bool ok = pool_.with_txn_for(kIngestAcquireTimeout, [&](PGconn* c) -> bool {
        // First line only: later lines (DETAIL) can echo row values.
        const auto fail = [&](const char* stage) {
            fail_stage = stage;
            fail_err = PQerrorMessage(c);
            fail_err.resize(std::min(fail_err.find('\n'), fail_err.size()));
            return false;
        };
        // Serialise concurrent full replaces for THIS agent (two fulls under READ COMMITTED
        // would interleave their child DELETE+INSERT and leave a mixed set under a hash that
        // matches neither). Transaction-scoped and blocking on purpose — same rationale as
        // SoftwareInventoryStore. The key is PREFIXED so it never collides with that store's
        // unprefixed per-agent key on the same report thread.
        pg::PgResult lk = pg::exec_params(
            c, "SELECT pg_advisory_xact_lock(hashtextextended('device_ci:' || $1::text, 0))",
            std::vector<std::string>{agent_id_s});
        if (lk.status() != PGRES_TUPLES_OK)
            return fail("lock");

        // Parent upsert. first_seen is preserved on conflict; last_seen is the server
        // receipt time. blob_version + the 11 appended scalars are replaced wholesale, so a
        // v2 -> v1 downgrade blanks them.
        pg::PgResult up = pg::exec_params(
            c,
            ( // The statement is text-built (the DB-clock expression is spliced in, never a bound
              // parameter, so the stamp is the database's own); the temporary lives to the end of
              // this full expression.
                "INSERT INTO device_inventory_store.device_ci ("
                "agent_id, content_hash, manufacturer, model, serial, system_uuid, hostname, "
                "domain, "
                "ou, bios_vendor, bios_version, bios_date, cpu_model, cpu_cores, cpu_threads, "
                "ram_bytes, disks_summary, primary_mac, macs_summary, nic_count, os_name, "
                "os_version, "
                "os_build, arch, first_seen, last_seen, blob_version, chassis_type, "
                "chassis_serial, "
                "chassis_asset_tag, chassis_source, board_vendor, board_product, board_serial, "
                "board_source, machine_id_hash, machine_id_algorithm, machine_id_source, "
                "os_display_version, timezone, last_boot, os_install_date, directory_site, "
                "encryption_summary, mdm_enrolled, mdm_provider, vm_flag, hypervisor, changed_at) "
                "VALUES ("
                "$1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14::bigint, $15::bigint, "
                "$16::bigint, $17, $18, $19, $20::bigint, $21, $22, $23, $24, $25::bigint, "
                "$26::bigint, $27::smallint, $28, $29, $30, $31, $32, $33, $34, $35, $36, $37, "
                "$38, "
                "$39, $40, $41, $42, $43, $44, $45, $46, $47, $48, " +
                std::string(kDbClockSecsExpr) +
                ") "
                "ON CONFLICT (agent_id) DO UPDATE SET "
                "content_hash = EXCLUDED.content_hash, manufacturer = EXCLUDED.manufacturer, "
                "model = EXCLUDED.model, serial = EXCLUDED.serial, system_uuid = "
                "EXCLUDED.system_uuid, "
                "hostname = EXCLUDED.hostname, domain = EXCLUDED.domain, ou = EXCLUDED.ou, "
                "bios_vendor = EXCLUDED.bios_vendor, bios_version = EXCLUDED.bios_version, "
                "bios_date = EXCLUDED.bios_date, cpu_model = EXCLUDED.cpu_model, "
                "cpu_cores = EXCLUDED.cpu_cores, cpu_threads = EXCLUDED.cpu_threads, "
                "ram_bytes = EXCLUDED.ram_bytes, disks_summary = EXCLUDED.disks_summary, "
                "primary_mac = EXCLUDED.primary_mac, macs_summary = EXCLUDED.macs_summary, "
                "nic_count = EXCLUDED.nic_count, os_name = EXCLUDED.os_name, "
                "os_version = EXCLUDED.os_version, os_build = EXCLUDED.os_build, arch = "
                "EXCLUDED.arch, "
                "last_seen = EXCLUDED.last_seen, blob_version = EXCLUDED.blob_version, "
                "chassis_type = EXCLUDED.chassis_type, chassis_serial = EXCLUDED.chassis_serial, "
                "chassis_asset_tag = EXCLUDED.chassis_asset_tag, "
                "chassis_source = EXCLUDED.chassis_source, board_vendor = EXCLUDED.board_vendor, "
                "board_product = EXCLUDED.board_product, board_serial = EXCLUDED.board_serial, "
                "board_source = EXCLUDED.board_source, machine_id_hash = EXCLUDED.machine_id_hash, "
                "machine_id_algorithm = EXCLUDED.machine_id_algorithm, "
                "machine_id_source = EXCLUDED.machine_id_source, "
                "os_display_version = EXCLUDED.os_display_version, timezone = EXCLUDED.timezone, "
                "last_boot = EXCLUDED.last_boot, os_install_date = EXCLUDED.os_install_date, "
                "directory_site = EXCLUDED.directory_site, "
                "encryption_summary = EXCLUDED.encryption_summary, "
                "mdm_enrolled = EXCLUDED.mdm_enrolled, mdm_provider = EXCLUDED.mdm_provider, "
                "vm_flag = EXCLUDED.vm_flag, hypervisor = EXCLUDED.hypervisor, "
                // changed_at moves only when the stored content hash differs from the incoming one.
                // The right-hand sides of a DO UPDATE read the OLD row, so `device_ci.content_hash`
                // is the stored hash even though `content_hash = EXCLUDED.content_hash` sits
                // earlier in the list. A full re-send of unchanged content therefore keeps it.
                "changed_at = CASE WHEN device_ci.content_hash IS DISTINCT FROM "
                "EXCLUDED.content_hash "
                "THEN " +
                std::string(kDbClockSecsExpr) +
                " ELSE device_ci.changed_at END "
                "RETURNING agent_id")
                .c_str(),
            std::vector<std::string>{agent_id_s,
                                     server_hash,
                                     r.manufacturer,
                                     r.model,
                                     r.serial,
                                     r.system_uuid,
                                     r.hostname,
                                     r.domain,
                                     r.ou,
                                     r.bios_vendor,
                                     r.bios_version,
                                     r.bios_date,
                                     r.cpu_model,
                                     bigint_param(r.cpu_cores),
                                     bigint_param(r.cpu_threads),
                                     bigint_param(r.ram_bytes),
                                     r.disks_summary,
                                     r.primary_mac,
                                     r.macs_summary,
                                     bigint_param(r.nic_count),
                                     r.os_name,
                                     r.os_version,
                                     r.os_build,
                                     r.arch,
                                     ts_s,
                                     ts_s,
                                     std::to_string(r.blob_version),
                                     r.chassis_type,
                                     r.chassis_serial,
                                     r.chassis_asset_tag,
                                     r.chassis_source,
                                     r.board_vendor,
                                     r.board_product,
                                     r.board_serial,
                                     r.board_source,
                                     r.machine_id_hash,
                                     r.machine_id_algorithm,
                                     r.machine_id_source,
                                     r.os_display_version,
                                     r.timezone,
                                     r.last_boot,
                                     r.os_install_date,
                                     r.directory_site,
                                     r.encryption_summary,
                                     r.mdm_enrolled,
                                     r.mdm_provider,
                                     r.vm_flag,
                                     r.hypervisor});
        if (up.status() != PGRES_TUPLES_OK)
            return fail("upsert");

        // Child replace: the full payload IS the new set, so a v1 full (no sections) or a
        // shrunk v2 leaves no stale rows. Driven by the registry so a kind costs no code.
        for (const auto& d : kDeviceCiSections) {
            if (d.table == nullptr)
                continue;
            const std::string del =
                std::string("DELETE FROM device_inventory_store.") + d.table + " WHERE agent_id = $1";
            pg::PgResult dr = pg::exec_params(c, del.c_str(), std::vector<std::string>{agent_id_s});
            if (dr.status() != PGRES_COMMAND_OK)
                return fail("child_delete");
        }
        pg::PgResult ds = pg::exec_params(
            c, "DELETE FROM device_inventory_store.device_ci_section WHERE agent_id = $1",
            std::vector<std::string>{agent_id_s});
        if (ds.status() != PGRES_COMMAND_OK)
            return fail("section_delete");

        // Only registered kinds persist (a hand-built record cannot smuggle a stray kind).
        // One pass: each kept section's row INSERT runs inline while its status columns are
        // collected for the single device_ci_section INSERT after the loop.
        std::vector<std::string_view> kinds, levels, reasons;
        // Per kept section: the child-row count the INSERT below ACTUALLY stored (read from its
        // command tag, never from the agent; it is expected to equal the parser-capped
        // `sec.rows.size()`, and the tag is authoritative if a trigger ever diverges), or "" for
        // a status-only kind (-> NULL: nothing to verify). The read side compares this to the
        // rows it reads.
        std::vector<std::string> row_counts;
        // Per kept section: the content digest of the rows inserted (server-computed from the same
        // padded rows the INSERT stores, via the one shared serialization), or "" -> NULL for a
        // status-only kind. Written in the same transaction as the rows and the status row.
        std::vector<std::string> digests;
        for (const auto& sec : r.sections) {
            const auto si = device_ci_section_index(sec.kind);
            if (!si)
                continue;
            const auto& def = kDeviceCiSections[*si];
            kinds.emplace_back(sec.kind);
            levels.emplace_back(sec.level);
            reasons.emplace_back(sec.reason);
            if (def.table == nullptr) {
                row_counts.emplace_back(); // status-only kind: NULL
                digests.emplace_back();
                continue;
            }
            const auto cols = split_columns(def.columns);
            const std::size_t ncol = cols.size();
            // Computed from exactly what is about to be stored (short rows pad, long rows
            // truncate to the registry's columns - the same rule the INSERT applies below).
            const auto digest =
                section_content_digest(def, sec.rows, digest_fn_ ? digest_fn_ : &sha256_hex);
            if (!digest) {
                const bool failed = fail("digest");
                fail_err = "digest_provider_failed"; // no libpq statement failed: name the cause
                return failed;
            }
            digests.push_back(*digest);
            if (sec.rows.empty()) {
                row_counts.emplace_back("0"); // table-backed, nothing inserted
                continue;
            }
            std::vector<std::string> ords;
            ords.reserve(sec.rows.size());
            std::vector<std::vector<std::string_view>> arrays(ncol);
            for (auto& a : arrays)
                a.reserve(sec.rows.size());
            const std::string blank;
            for (std::size_t i = 0; i < sec.rows.size(); ++i) {
                ords.push_back(std::to_string(i));
                for (std::size_t k = 0; k < ncol; ++k)
                    arrays[k].emplace_back(k < sec.rows[i].size() ? sec.rows[i][k] : blank);
            }
            std::vector<std::string_view> ord_views(ords.begin(), ords.end());
            std::string sql = std::string("INSERT INTO device_inventory_store.") + def.table +
                              " (agent_id, ord";
            for (const auto& col : cols)
                sql += ", " + col;
            sql += ") SELECT $1, o";
            for (std::size_t k = 0; k < ncol; ++k)
                sql += ", c" + std::to_string(k);
            sql += " FROM unnest($2::int[]";
            for (std::size_t k = 0; k < ncol; ++k)
                sql += ", $" + std::to_string(k + 3) + "::text[]";
            sql += ") AS t(o";
            for (std::size_t k = 0; k < ncol; ++k)
                sql += ", c" + std::to_string(k);
            sql += ")";
            std::vector<std::string> params;
            params.reserve(ncol + 2);
            params.push_back(agent_id_s);
            params.push_back(pg::to_text_array(ord_views));
            for (const auto& a : arrays)
                params.push_back(pg::to_text_array(a));
            pg::PgResult ins = pg::exec_params(c, sql.c_str(), params);
            if (ins.status() != PGRES_COMMAND_OK)
                return fail("row_insert");
            // The tag's row count is what Postgres stored under this transaction. A successful
            // INSERT always carries one; an empty tag would silently store NULL (= unverified),
            // so refuse it rather than fail open.
            const char* const tag = PQcmdTuples(ins.get());
            if (tag == nullptr || *tag == '\0')
                return fail("row_insert");
            row_counts.emplace_back(tag);
        }
        if (!kinds.empty()) {
            pg::PgResult si = pg::exec_params(
                c,
                "INSERT INTO device_inventory_store.device_ci_section (agent_id, kind, level, "
                "reason, row_count, content_digest) SELECT $1, k, l, r, NULLIF(n, '')::integer, "
                "NULLIF(d, '') FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], "
                "$6::text[]) AS t(k, l, r, n, d)",
                std::vector<std::string>{
                    agent_id_s, pg::to_text_array(kinds), pg::to_text_array(levels),
                    pg::to_text_array(reasons),
                    pg::to_text_array(std::vector<std::string_view>(row_counts.begin(),
                                                                    row_counts.end())),
                    pg::to_text_array(std::vector<std::string_view>(digests.begin(),
                                                                    digests.end()))});
            if (si.status() != PGRES_COMMAND_OK)
                return fail("section_insert");
        }
        return true;
    });
    if (!ok) {
        // Rolled back (or never began): the previous set survives intact; the caller nacks
        // need_full and the agent resends. Never a half-replaced set. An empty stage means
        // no statement ran (no connection in time, or BEGIN failed): the pool error says why.
        spdlog::warn("DeviceInventoryStore: full ingest failed for agent={} stage={} err='{}' "
                     "pool='{}'",
                     agent_id, *fail_stage != '\0' ? fail_stage : "acquire_or_begin", ::yuzu::log_key_token(fail_err),
                     pool_.last_error());
        return InventoryIngestOutcome::kError;
    }
    return InventoryIngestOutcome::kStored;
}

std::expected<std::optional<DeviceCiRecord>, CiReadError>
DeviceInventoryStore::get_device_ci(std::string_view agent_id) {
    if (!open_) {
        static DegradeSampler s;
        if (note_read_degrade(metrics_, kReasonStoreNotOpen, s).should_log)
            spdlog::warn("DeviceInventoryStore: get on a closed store");
        return std::unexpected(CiReadError::kDegraded);
    }
    if (agent_id.empty())
        return std::optional<DeviceCiRecord>{}; // precondition miss → absent, not a degrade
    auto lease = pool_.try_acquire_for(kQueryAcquireTimeout);
    if (!lease) {
        static DegradeSampler s;
        if (note_read_degrade(metrics_, kReasonPoolTimeout, s).should_log)
            spdlog::warn("DeviceInventoryStore: get skipped, no connection in time ({})",
                         pool_.last_error());
        return std::unexpected(CiReadError::kDegraded);
    }
    const std::string sql = std::string("SELECT ") + kSelectCols +
                            " FROM device_inventory_store.device_ci WHERE agent_id = $1";
    pg::PgResult res = pg::exec_params(lease.get(), sql.c_str(),
                                       std::vector<std::string>{std::string(agent_id)});
    if (res.status() != PGRES_TUPLES_OK) {
        static DegradeSampler s;
        if (note_read_degrade(metrics_, kReasonQueryError, s).should_log)
            spdlog::warn("DeviceInventoryStore: get failed for agent={}: {}", agent_id,
                         PQerrorMessage(lease.get()));
        return std::unexpected(CiReadError::kDegraded);
    }
    if (PQntuples(res.get()) == 0)
        return std::optional<DeviceCiRecord>{}; // read succeeded, no CI row yet → absent
    DeviceCiRecord out;
    fill_record(res.get(), 0, out);
    return std::optional<DeviceCiRecord>{std::move(out)};
}

std::optional<std::vector<DeviceCiRecord>>
DeviceInventoryStore::list_device_ci_for(const std::vector<std::string>& agent_ids,
                                         DeviceCiKeyedReadLimits limits) {
    if (!open_) {
        static DegradeSampler s;
        if (note_read_degrade(metrics_, kReasonStoreNotOpen, s).should_log)
            spdlog::warn("DeviceInventoryStore: keyed list on a closed store");
        return std::nullopt;
    }
    std::vector<DeviceCiRecord> out;
    if (agent_ids.empty())
        return out; // nothing asked, nothing to read: an empty success, no lease taken
    auto lease = pool_.try_acquire_for(kQueryAcquireTimeout);
    if (!lease) {
        static DegradeSampler s;
        if (note_read_degrade(metrics_, kReasonPoolTimeout, s).should_log)
            spdlog::warn("DeviceInventoryStore: keyed list skipped, no connection in time ({})",
                         pool_.last_error());
        return std::nullopt;
    }
    const std::size_t chunk = limits.chunk > 0 ? limits.chunk : 1;
    // Clamped both ways so neither an "unlimited" sentinel (milliseconds::max()) nor a hugely
    // negative value can overflow the time_point arithmetic (signed overflow is UB). A day is far
    // past any real read, and a negative budget behaves like zero: the first chunk runs, then the
    // read degrades.
    const auto budget = std::clamp(limits.budget, std::chrono::milliseconds{0},
                                   std::chrono::milliseconds{std::chrono::hours{24}});
    const auto deadline = std::chrono::steady_clock::now() + budget;
    const std::string sql =
        std::string("SELECT ") + kSelectCols +
        " FROM device_inventory_store.device_ci WHERE agent_id = ANY($1::text[])";
    std::vector<std::string_view> views;
    views.reserve(std::min(chunk, agent_ids.size()));
    for (std::size_t off = 0; off < agent_ids.size(); off += chunk) {
        if (off > 0 && std::chrono::steady_clock::now() >= deadline) {
            static DegradeSampler s;
            if (note_read_degrade(metrics_, kReasonKeyedBudget, s).should_log)
                spdlog::warn("DeviceInventoryStore: keyed list abandoned after {} of {} ids, "
                             "budget {} ms spent",
                             off, agent_ids.size(), limits.budget.count());
            return std::nullopt; // never a partial map: an absent row must mean "no CI", not "not read"
        }
        const std::size_t end = std::min(off + chunk, agent_ids.size());
        views.assign(agent_ids.begin() + static_cast<std::ptrdiff_t>(off),
                     agent_ids.begin() + static_cast<std::ptrdiff_t>(end));
        pg::PgResult res = pg::exec_params(lease.get(), sql.c_str(),
                                           std::vector<std::string>{pg::to_text_array(views)});
        if (res.status() != PGRES_TUPLES_OK) {
            static DegradeSampler s;
            if (note_read_degrade(metrics_, kReasonQueryError, s).should_log)
                spdlog::warn("DeviceInventoryStore: keyed list failed: {}", PQerrorMessage(lease.get()));
            return std::nullopt;
        }
        const int rows = PQntuples(res.get());
        // No per-chunk reserve: reserve(n) allocates exactly n, which defeats the vector's geometric
        // growth and reallocates the whole result once per chunk.
        for (int i = 0; i < rows; ++i) {
            DeviceCiRecord r;
            fill_record(res.get(), i, r);
            out.push_back(std::move(r));
        }
    }
    return out;
}

DeviceCiKeysetStatement device_ci_keyset_statement(const DeviceCiKeysetQuery& q) {
    const int eff = q.limit > 0 && q.limit < kListRowCap ? q.limit : kListRowCap;
    // The bound parameters are built alongside the placeholders, in order.
    DeviceCiKeysetStatement st;
    std::vector<std::string>& params = st.params;
    std::string& sql = st.sql;
    sql = std::string("SELECT ") + kSelectCols +
          ", content_hash FROM device_inventory_store.device_ci WHERE true";
    // Byte order, not the database collation: every `agent_id` comparison and the ORDER BY are
    // spelled `agent_id COLLATE "C"`. That keeps a collation change under the primary key's index
    // from making the walk skip or miss a row (a duplicate row that a write admitted through a stale
    // primary key is a write-side residual: it may be served more than once, and a page boundary on
    // a duplicated id can hide the extra copies because the cursor is strictly `agent_id > after`;
    // at least one row per id is always served), from making the single-device read miss an
    // existing id (a plain `agent_id = $n` is served by that same primary key), and lets the
    // planner use the keyset index (v6; v4's `agent_id` expression index before it), which serves
    // only a query spelling exactly this expression. All four sites must keep it.
    if (!q.after.empty()) {
        params.push_back(q.after);
        sql += " AND agent_id COLLATE \"C\" > $" + std::to_string(params.size());
    }
    if (q.agent_id) {
        params.push_back(*q.agent_id);
        sql += " AND agent_id COLLATE \"C\" = $" + std::to_string(params.size());
    }
    if (q.agent_ids) {
        const std::vector<std::string_view> ids(q.agent_ids->begin(), q.agent_ids->end());
        params.push_back(pg::to_text_array(ids));
        sql += " AND agent_id COLLATE \"C\" = ANY($" + std::to_string(params.size()) + "::text[])";
    }
    if (q.changed_since) {
        // `>=`, never `>`: a row stamped in the same second as the client's watermark must still be
        // delivered (at-least-once). The comparison is on the plain column, so the v5 btree index
        // can serve it; no filter adds no text and no parameter.
        params.push_back(std::to_string(*q.changed_since));
        sql += " AND changed_at >= $" + std::to_string(params.size()) + "::bigint";
    }
    params.push_back(std::to_string(eff));
    sql += " ORDER BY agent_id COLLATE \"C\" ASC LIMIT $" + std::to_string(params.size()) + "::bigint";
    return st;
}

std::expected<std::vector<DeviceCiRecord>, CiReadError>
DeviceInventoryStore::list_device_ci_after(const DeviceCiKeysetQuery& q) {
    if (!open_) {
        static DegradeSampler s;
        if (note_read_degrade(metrics_, kReasonStoreNotOpen, s).should_log)
            spdlog::warn("DeviceInventoryStore: keyset list on a closed store");
        return std::unexpected(CiReadError::kDegraded);
    }
    if (q.agent_ids && q.agent_ids->empty())
        return std::vector<DeviceCiRecord>{}; // a deny-all scope: nothing to read, no SQL
    const DeviceCiKeysetStatement stmt = device_ci_keyset_statement(q);
    const std::string& sql = stmt.sql;
    const std::vector<std::string>& params = stmt.params;
    // Run in a transaction whose SELECT is capped by SET LOCAL statement_timeout (the
    // count_stale_agents idiom): this page holds one connection of the pool the RBAC and audit
    // stores share, so a slow SELECT is cancelled at 5 s rather than at the pool's 30 s default.
    // A timeout errors the SELECT and rolls back; it is the one failure reported apart from the
    // others (`kStatementTimeout`, from the SELECT's SQLSTATE), because repeating the same page
    // reproduces it. Every other failure is `kDegraded`.
    std::optional<std::vector<DeviceCiRecord>> out;
    bool entered = false;
    std::string err;
    std::string sqlstate; // copied before the PgResult dies; empty unless the SELECT itself failed
    const bool ok = pool_.with_txn_for(kQueryAcquireTimeout, [&](PGconn* c) -> bool {
        entered = true;
        pg::PgResult t = pg::exec_params(
            c, (std::string("SET LOCAL statement_timeout = '") + keyset_statement_timeout_ + "'").c_str(),
            std::vector<std::string>{});
        if (t.status() != PGRES_COMMAND_OK) {
            err = PQerrorMessage(c);
            return false;
        }
        pg::PgResult res = pg::exec_params(c, sql.c_str(), params);
        if (res.status() != PGRES_TUPLES_OK) {
            err = PQerrorMessage(c);
            if (const char* st = PQresultErrorField(res.get(), PG_DIAG_SQLSTATE))
                sqlstate = st;
            return false;
        }
        const int rows = PQntuples(res.get());
        std::vector<DeviceCiRecord> page;
        page.reserve(static_cast<std::size_t>(rows));
        for (int i = 0; i < rows; ++i) {
            DeviceCiRecord r;
            const int next = fill_record(res.get(), i, r);
            r.content_hash = PQgetvalue(res.get(), i, next);
            page.push_back(std::move(r));
        }
        out = std::move(page);
        return true;
    });
    if (ok)
        return std::move(*out);
    // `entered == false` means the callback never ran: no connection within the bound, OR the
    // BEGIN on a leased connection failed (the helper does not tell the two apart, as in
    // instruction_store.cpp's insert path). The counter label keeps its existing `pool_acquire_
    // timeout` spelling, so it can also count a failed BEGIN; the log line below says both.
    static DegradeSampler pool_sampler;
    static DegradeSampler query_sampler;
    if (note_read_degrade(metrics_, entered ? kReasonQueryError : kReasonPoolTimeout,
                          entered ? query_sampler : pool_sampler)
            .should_log) {
        // `err` is empty only when the callback returned true and the COMMIT then did not take: the
        // transaction helper does not expose the COMMIT's error text, so say so rather than log
        // nothing.
        const std::string cause = !entered ? "pool acquire timeout or BEGIN failed: " + pool_.last_error()
                                  : err.empty() ? std::string("commit failed")
                                                : ::yuzu::log_key_token(err);
        spdlog::warn("DeviceInventoryStore: keyset list degraded: {}", cause);
    }
    return std::unexpected(ci_read_error_from_sqlstate(sqlstate.empty() ? nullptr : sqlstate.c_str()));
}

std::optional<std::int64_t> DeviceInventoryStore::device_ci_watermark() {
    if (!open_) {
        static DegradeSampler s;
        if (note_read_degrade(metrics_, kReasonStoreNotOpen, s).should_log)
            spdlog::warn("DeviceInventoryStore: watermark read on a closed store");
        return std::nullopt;
    }
    // The database's clock, minus the margin, in one statement: the same expression that authors
    // `changed_at`, so on ONE primary the watermark and the stamps it brackets read the same clock
    // and rounding (across a failover or a clock step they can disagree: the margin's residual).
    // Run in a transaction whose SELECT is capped by SET LOCAL statement_timeout (the keyset read's
    // idiom): the statement touches no table, but a stalled backend must not hold one of the shared
    // pool's connections for the pool's 30 s default on every first page. A timeout is a nullopt
    // (a degrade) like any other query error, never a guessed value.
    const std::string sql = std::string("SELECT (") + kDbClockSecsExpr + ") - $1::bigint";
    // Acquire first (bounded) so a lease timeout and a failure on a held connection (a failed
    // BEGIN, a statement error, a timeout) keep their two distinct degrade reasons.
    auto lease = pool_.try_acquire_for(kQueryAcquireTimeout);
    if (!lease) {
        static DegradeSampler s;
        if (note_read_degrade(metrics_, kReasonPoolTimeout, s).should_log)
            spdlog::warn("DeviceInventoryStore: watermark skipped, no connection in time ({})",
                         pool_.last_error());
        return std::nullopt;
    }
    std::optional<std::int64_t> out;
    std::string err;
    const bool ok = pool_.with_txn_on(std::move(lease), [&](PGconn* c) -> bool {
        pg::PgResult t = pg::exec_params(
            c, (std::string("SET LOCAL statement_timeout = '") + kDeviceCiWatermarkStatementTimeout + "'").c_str(),
            std::vector<std::string>{});
        if (t.status() != PGRES_COMMAND_OK) {
            err = PQerrorMessage(c);
            return false;
        }
        pg::PgResult res = pg::exec_params(c, sql.c_str(),
                                           std::vector<std::string>{std::to_string(kChangedSinceMarginSecs)});
        if (res.status() != PGRES_TUPLES_OK || PQntuples(res.get()) != 1 || PQgetisnull(res.get(), 0, 0)) {
            err = PQerrorMessage(c);
            return false;
        }
        out = to_i64(PQgetvalue(res.get(), 0, 0));
        return true;
    });
    if (ok)
        return out;
    static DegradeSampler s;
    if (note_read_degrade(metrics_, kReasonQueryError, s).should_log) {
        // `err` is empty when BEGIN failed (the helper logs that itself) or the COMMIT did not take.
        spdlog::warn("DeviceInventoryStore: watermark read failed: {}",
                     err.empty() ? std::string("begin or commit failed") : ::yuzu::log_key_token(err));
    }
    return std::nullopt;
}

std::optional<std::string> DeviceInventoryStore::read_scalar_text(const std::string& sql,
                                                                  std::vector<std::string> params,
                                                                  const char* what) {
    if (!open_) {
        static DegradeSampler s;
        if (note_read_degrade(metrics_, kReasonStoreNotOpen, s).should_log)
            spdlog::warn("DeviceInventoryStore: {} read on a closed store", what);
        return std::nullopt;
    }
    // Run in a transaction whose SELECT is capped by SET LOCAL statement_timeout (the keyset read's
    // idiom): the statement is a single-row read, but a stalled backend must not hold one of the
    // shared pool's connections for the pool's 30 s default. A timeout is a nullopt (a degrade)
    // like any other query error, never a guessed value.
    // Acquire first (bounded) so a lease timeout and a failure on a held connection (a failed
    // BEGIN, a statement error, a timeout) keep their two distinct degrade reasons.
    auto lease = pool_.try_acquire_for(kQueryAcquireTimeout);
    if (!lease) {
        static DegradeSampler s;
        if (note_read_degrade(metrics_, kReasonPoolTimeout, s).should_log)
            spdlog::warn("DeviceInventoryStore: {} read skipped, no connection in time ({})", what,
                         pool_.last_error());
        return std::nullopt;
    }
    std::optional<std::string> out;
    std::string err;
    const bool ok = pool_.with_txn_on(std::move(lease), [&](PGconn* c) -> bool {
        pg::PgResult t = pg::exec_params(
            c, (std::string("SET LOCAL statement_timeout = '") + kDeviceCiWatermarkStatementTimeout + "'").c_str(),
            std::vector<std::string>{});
        if (t.status() != PGRES_COMMAND_OK) {
            err = PQerrorMessage(c);
            return false;
        }
        pg::PgResult res = pg::exec_params(c, sql.c_str(), params);
        if (res.status() != PGRES_TUPLES_OK) {
            err = PQerrorMessage(c);
            return false;
        }
        if (PQntuples(res.get()) != 1 || PQgetisnull(res.get(), 0, 0)) {
            err = "no value";
            return false;
        }
        out = std::string(PQgetvalue(res.get(), 0, 0));
        return true;
    });
    if (ok)
        return out;
    static DegradeSampler s;
    if (note_read_degrade(metrics_, kReasonQueryError, s).should_log) {
        // `err` is empty when BEGIN failed (the helper logs that itself) or the COMMIT did not take.
        spdlog::warn("DeviceInventoryStore: {} read failed: {}", what,
                     err.empty() ? std::string("begin or commit failed") : ::yuzu::log_key_token(err));
    }
    return std::nullopt;
}

std::optional<std::int64_t> DeviceInventoryStore::read_scalar_i64(const std::string& sql,
                                                                   std::vector<std::string> params,
                                                                   const char* what) {
    const auto text = read_scalar_text(sql, std::move(params), what);
    if (!text)
        return std::nullopt;
    return to_i64(text->c_str());
}

// `removed_at` is authored by kDbClockSecsExpr, the same expression as `changed_at`, so the removal
// feed's watermark IS the CI delta's: one implementation, one margin.
std::optional<std::int64_t> DeviceInventoryStore::removals_watermark() {
    return device_ci_watermark();
}

std::optional<std::int64_t> DeviceInventoryStore::removals_complete_since() {
    // The stored claim, as is. A value that is not 10 to 18 decimal digits with no leading zero, or
    // a missing row, selects NULL and reads as no value: a degrade (503), never a guessed bound. The
    // prune's every-pass repair restores such a row on the next pass that is not declined.
    return read_scalar_i64(
        "SELECT CASE WHEN value ~ '^[1-9][0-9]{9,17}$' THEN value::bigint END "
        "FROM device_inventory_store.retention_meta WHERE key = $1",
        std::vector<std::string>{kRemovalsCompleteSinceKey}, "removals complete_since");
}

std::optional<std::string> DeviceInventoryStore::database_epoch() {
    // One scalar read per request, on the same bounded path as the other scalar reads. The statement
    // returns NULL when the removal table is missing, which `read_scalar_text` reports as no value:
    // a degrade, never a token. The answer is checked for its exact shape so a server that cannot
    // produce a well-formed token never hands one out.
    auto text = read_scalar_text(kDatabaseEpochSql, std::vector<std::string>{}, "database epoch");
    if (!text)
        return std::nullopt;
    if (text->size() != 19 || text->compare(0, 3, "e1:") != 0)
        return std::nullopt;
    return text;
}

std::expected<RemovalsEpochBump, EpochBumpError> DeviceInventoryStore::bump_removals_epoch() {
    // An operator action, so a failure is logged every time and never counted on the shared
    // read-degrade counter (it would trip the read-degrade alert for a write).
    if (!open_) {
        spdlog::warn("DeviceInventoryStore: removals epoch bump on a closed store");
        return std::unexpected(EpochBumpError::kNotOpen);
    }
    // ONE transaction: bound the statement and the lock wait, upsert the nonce, then read the epoch
    // back in the SAME transaction. A NULL or mis-shaped token (the removal table is missing, a standby
    // raises in the WAL function) returns false and rolls the nonce back, so a bump that cannot name
    // its new epoch changes nothing. The write-pause collation gate is deliberately NOT consulted: this
    // touches `retention_meta` only, and a restore is exactly when collation may be paused.
    std::string token;
    std::string previous;
    bool entered = false;
    std::string err;
    const bool ok = pool_.with_txn_for(kQueryAcquireTimeout, [&](PGconn* c) -> bool {
        entered = true;
        pg::PgResult t = pg::exec_params(
            c, (std::string("SET LOCAL statement_timeout = '") + kKeysetStatementTimeout + "'").c_str(),
            std::vector<std::string>{});
        if (t.status() != PGRES_COMMAND_OK) {
            err = PQerrorMessage(c);
            return false;
        }
        pg::PgResult lt = pg::exec_params(c, "SELECT set_config('lock_timeout', $1, true)",
                                          std::vector<std::string>{kEpochBumpLockTimeoutMs});
        if (lt.status() != PGRES_TUPLES_OK) {
            err = PQerrorMessage(c);
            return false;
        }
        // Serialise bumps: a transaction-scoped advisory lock taken BEFORE the previous-epoch read and
        // the upsert, so a second bump waits (bounded by the lock timeout above) until the first has
        // committed and then reads the epoch THAT bump produced. Without it two bumps could both read
        // the same previous epoch and each report it as the one it replaced.
        pg::PgResult lk = pg::exec_params(c, kRemovalsEpochBumpLockSql, std::vector<std::string>{});
        if (lk.status() != PGRES_TUPLES_OK) {
            err = std::string("waiting for the bump lock: ") + PQerrorMessage(c);
            return false;
        }
        // Reads one epoch token inside this transaction; false (with `err`) on a NULL or mis-shaped one.
        const auto read_epoch = [&](std::string& out, const char* what) -> bool {
            pg::PgResult ep = pg::exec_params(c, kDatabaseEpochSql, std::vector<std::string>{});
            if (ep.status() != PGRES_TUPLES_OK) {
                err = PQerrorMessage(c);
                return false;
            }
            if (PQntuples(ep.get()) != 1 || PQnfields(ep.get()) != 1 || PQgetisnull(ep.get(), 0, 0)) {
                err = std::string(what) + " epoch read returned no value";
                return false;
            }
            std::string text = PQgetvalue(ep.get(), 0, 0);
            if (text.size() != 19 || text.compare(0, 3, "e1:") != 0) {
                err = std::string(what) + " epoch read returned a token of the wrong shape";
                return false;
            }
            out = std::move(text);
            return true;
        };
        std::string replaced;
        if (!read_epoch(replaced, "previous"))
            return false;
        pg::PgResult up = pg::exec_params(c, kRemovalsEpochBumpSql, std::vector<std::string>{});
        if (up.status() != PGRES_COMMAND_OK) {
            err = PQerrorMessage(c);
            return false;
        }
        std::string text;
        if (!read_epoch(text, "new"))
            return false;
        previous = std::move(replaced);
        token = std::move(text);
        return true;
    });
    if (ok)
        return RemovalsEpochBump{std::move(token), std::move(previous)};
    const std::string cause = !entered ? "pool acquire timeout or BEGIN failed: " + pool_.last_error()
                              : err.empty() ? std::string("commit failed")
                                            : ::yuzu::log_key_token(err);
    spdlog::warn("DeviceInventoryStore: removals epoch bump failed: {}", cause);
    // `token` is set only when the body ran to its end, so a failure with it set is a COMMIT that did
    // not confirm (outcome unknown); a failure without it inside the transaction is a definite rollback.
    if (!entered)
        return std::unexpected(EpochBumpError::kPoolTimeout);
    return std::unexpected(token.empty() ? EpochBumpError::kRolledBack : EpochBumpError::kFailed);
}

std::optional<std::vector<DeviceRemovalRow>>
DeviceInventoryStore::list_device_removals(const DeviceRemovalQuery& q) {
    if (!open_) {
        static DegradeSampler s;
        if (note_read_degrade(metrics_, kReasonStoreNotOpen, s).should_log)
            spdlog::warn("DeviceInventoryStore: removals list on a closed store");
        return std::nullopt;
    }
    const int eff = q.limit > 0 && q.limit < kListRowCap ? q.limit : kListRowCap;
    // Keyset on `seq` (append order): no text key is compared or ordered, so no collation spelling
    // is needed here, unlike `list_device_ci_after`. `removed_at >=` is inclusive (at-least-once).
    const std::string sql =
        "SELECT seq, agent_id, removed_at FROM device_inventory_store.device_removal "
        "WHERE removed_at >= $1::bigint AND seq > $2::bigint ORDER BY seq ASC LIMIT $3::bigint";
    const std::vector<std::string> params{std::to_string(q.removed_since), std::to_string(q.after_seq),
                                          std::to_string(eff)};
    std::optional<std::vector<DeviceRemovalRow>> out;
    bool entered = false;
    std::string err;
    const bool ok = pool_.with_txn_for(kQueryAcquireTimeout, [&](PGconn* c) -> bool {
        entered = true;
        pg::PgResult t = pg::exec_params(
            c, (std::string("SET LOCAL statement_timeout = '") + kKeysetStatementTimeout + "'").c_str(),
            std::vector<std::string>{});
        if (t.status() != PGRES_COMMAND_OK) {
            err = PQerrorMessage(c);
            return false;
        }
        pg::PgResult res = pg::exec_params(c, sql.c_str(), params);
        if (res.status() != PGRES_TUPLES_OK) {
            err = PQerrorMessage(c);
            return false;
        }
        const int rows = PQntuples(res.get());
        std::vector<DeviceRemovalRow> page;
        page.reserve(static_cast<std::size_t>(rows));
        for (int i = 0; i < rows; ++i) {
            DeviceRemovalRow r;
            r.seq = to_i64(PQgetvalue(res.get(), i, 0));
            r.agent_id = PQgetvalue(res.get(), i, 1);
            r.removed_at = to_i64(PQgetvalue(res.get(), i, 2));
            page.push_back(std::move(r));
        }
        out = std::move(page);
        return true;
    });
    if (ok)
        return out;
    static DegradeSampler pool_sampler;
    static DegradeSampler query_sampler;
    if (note_read_degrade(metrics_, entered ? kReasonQueryError : kReasonPoolTimeout,
                          entered ? query_sampler : pool_sampler)
            .should_log) {
        const std::string cause = !entered ? "pool acquire timeout or BEGIN failed: " + pool_.last_error()
                                  : err.empty() ? std::string("commit failed")
                                                : ::yuzu::log_key_token(err);
        spdlog::warn("DeviceInventoryStore: removals list degraded: {}", cause);
    }
    return std::nullopt;
}

const char* DeviceInventoryStore::removals_repair_claim_sql() noexcept { return kRemovalsRepairClaimSql; }

const char* DeviceInventoryStore::removals_epoch_bump_sql() noexcept { return kRemovalsEpochBumpSql; }

// Clock-guarded retention of the removal feed (docs/clock-guarded-retention.md, all seven parts
// through the shared helper), modelled on SoftwareInventoryStore::run_retention_prune_changes.
// Recorded decisions, per store:
//  - part 6 (missing anchor) = Decline: a tombstone is the only record that a device left, so a
//    from-boot skewed clock must not silently delete the log (audit_store's answer);
//  - window 90 days in epoch SECONDS (removed_at); big_step_floor 1 day and implausibility_bound
//    1 day (removed_at is the PostgreSQL clock, but a failover can step it); the cutoff and anchor
//    read Postgres now(); min_plausible_reading year 2000;
//  - cap_per_pass 50,000 at an hourly tick, a pass that hit the cap re-arms in the caller.
// CLAIM: `removals_complete_since` is raised by the guard's own `after_delete_sql` hook, INSIDE the
// guard's transaction, right after the capped delete, from the SAME cutoff the delete used (bound as
// `$1`) and monotonically (GREATEST, a garbled stored value counting as 0). The claim is therefore
// either the seed or a cutoff whose delete committed in the same transaction: a declined, lock-skipped,
// nothing-due or failed pass raises nothing, and a failing hook rolls the delete back. The reader
// returns the stored value as is (no read-time clamp: a clamp would serve short 200s). CLOCK STEP
// bands, by how far the database clock jumps forward and is then held for the hourly passes:
//  (i)   a step under 1 day is below the guard's big-step floor and is not flagged: the claim moves
//        by that step and sits less than 1 day ahead of the true horizon (true now minus the
//        window); a consumer whose removed_since falls in that band is refused and re-baselines.
//  (ii)  a step of 1 day or more held for 2 or more hourly passes (3 or more for a step over 90
//        days: a Step decline, then a Wipe decline, then the repeat drains) moves the claim by the
//        FULL step.
//  (iii) a step over 90 days that is then corrected backward leaves the claim in the FUTURE:
//        removed_since = now is refused as too old until real time passes the claim or an operator
//        repairs the row. No short 200 results from the claim itself (it is honest about deletes
//        that happened; a hand edit to another plausible number is not detected). Repair (operator action on a clock anomaly, run after the clock is corrected, as its
//        own autocommit statement): set the value to `clock_timestamp()`, NOT the clock minus 300 s (a
//        value 300 s lower can sit below a tombstone a future-clock pass deleted within the last 300 s,
//        which would serve a short 200; decision 15(g)), and run the epoch bump of the server-admin
//        runbook with it; consumers then run full walks.
// REPAIR: the guard's `every_pass_sql` statement runs on every pass that holds the lock and was not
// declined (a pass with nothing expired included), BEFORE the delete, and restores a missing, garbled
// (not 10 to 18 decimal digits with no leading zero, so also every value below epoch second
// 1,000,000,000, September 2001) claim row to the database
// clock (never minus 300 s, same reason), leaving a valid row untouched. A declined or lock-skipped
// pass repairs nothing,
// and the repair is logged at WARN by the guard. Until the next hourly pass reads degrade (503): the
// reader never guesses. The prune takes no lease beyond the guard's own.
int DeviceInventoryStore::run_retention_prune_removals() {
    if (!open_)
        return -1;
    const pg::ClockGuardedPruneSpec spec{
        .store_label = kStoreName,
        .target_table = "device_inventory_store.device_removal",
        .ts_column = "removed_at",
        .now_expr = "(EXTRACT(EPOCH FROM now()))::bigint",
        .meta_table = "device_inventory_store.retention_meta",
        .anchor_key = "removals_prune_anchor",
        .settled_key = "removals_prune_settled",
        .facts_key = "removals_prune_facts",
        .advisory_lock_key = "hashtext('device_inventory_store:removals_prune')",
        .retention_window = kRemovalsRetentionSeconds,
        .big_step_floor = 86'400,
        .implausibility_bound = 86'400,
        .min_plausible_reading = 946'684'800,
        .cap_per_pass = kRemovalsPruneCapPerPass,
        .missing_anchor = pg::MissingAnchorPolicy::Decline,
        .after_delete_sql = kRemovalsRaiseClaimSql,
        .every_pass_sql = kRemovalsRepairClaimSql,
        .lock_timeout_ms = kRemovalsPruneLockTimeoutMs,
    };
    const auto r = pg::run_clock_guarded_prune(pool_, spec, kIngestAcquireTimeout);
    if (r.error)
        return -1;
    return r.deleted;
}

namespace {

/// The section reads of one device, run on a connection that is ALREADY inside a REPEATABLE READ
/// transaction (the caller owns BEGIN/isolation/COMMIT), so the section SELECT and every
/// per-kind SELECT share the caller's snapshot. Appends to `out` in registry order (a status row
/// or rows make a kind present; a kind with rows but no status row still surfaces, with a blank
/// level). False on any statement failure - `out` is then partial and must be discarded.
bool read_sections_in_txn(PGconn* c, const std::string& agent_id_s, std::vector<DeviceCiSection>& out) {
    // `sections` is indexed by registry position; a non-empty `kind` marks a section seen.
    std::array<DeviceCiSection, kDeviceCiSectionCount> sections;
    pg::PgResult sres = pg::exec_params(
        c,
        "SELECT kind, level, reason, row_count, content_digest "
        "FROM device_inventory_store.device_ci_section "
        "WHERE agent_id = $1",
        std::vector<std::string>{agent_id_s});
    if (sres.status() != PGRES_TUPLES_OK)
        return false;
    for (int i = 0; i < PQntuples(sres.get()); ++i) {
        const auto si = device_ci_section_index(PQgetvalue(sres.get(), i, 0));
        if (!si)
            continue; // unregistered kind: never surfaced
        sections[*si].kind = kDeviceCiSections[*si].section;
        sections[*si].level = PQgetvalue(sres.get(), i, 1);
        sections[*si].reason = PQgetvalue(sres.get(), i, 2);
        // NULL = status-only kind, or a row written before migration v3: never verified.
        if (!PQgetisnull(sres.get(), i, 3))
            sections[*si].row_count = static_cast<int>(to_i64(PQgetvalue(sres.get(), i, 3)));
        if (!PQgetisnull(sres.get(), i, 4))
            sections[*si].content_digest = PQgetvalue(sres.get(), i, 4);
    }
    // Registry order (deterministic).
    for (std::size_t si = 0; si < kDeviceCiSectionCount; ++si) {
        const auto& d = kDeviceCiSections[si];
        auto& sec = sections[si];
        if (d.table != nullptr) {
            const std::string sql = std::string("SELECT ") + d.columns +
                                    " FROM device_inventory_store." + d.table +
                                    " WHERE agent_id = $1 ORDER BY ord";
            pg::PgResult rres = pg::exec_params(c, sql.c_str(), std::vector<std::string>{agent_id_s});
            if (rres.status() != PGRES_TUPLES_OK)
                return false;
            const int nrow = PQntuples(rres.get());
            const int ncol = PQnfields(rres.get());
            sec.rows.reserve(static_cast<std::size_t>(nrow));
            for (int i = 0; i < nrow; ++i) {
                std::vector<std::string> row;
                row.reserve(static_cast<std::size_t>(ncol));
                for (int k = 0; k < ncol; ++k)
                    row.emplace_back(PQgetvalue(rres.get(), i, k));
                sec.rows.push_back(std::move(row));
            }
        }
        if (sec.kind.empty() && sec.rows.empty())
            continue;
        sec.kind = d.section;
        out.push_back(std::move(sec));
    }
    return true;
}

} // namespace

std::expected<std::vector<DeviceCiSection>, CiReadError>
DeviceInventoryStore::get_device_ci_sections(std::string_view agent_id) {
    if (!open_) {
        static DegradeSampler s;
        if (note_read_degrade(metrics_, kReasonStoreNotOpen, s).should_log)
            spdlog::warn("DeviceInventoryStore: sections get on a closed store");
        return std::unexpected(CiReadError::kDegraded);
    }
    if (agent_id.empty())
        return std::vector<DeviceCiSection>{}; // precondition miss -> empty, not a degrade
    const std::string agent_id_s{agent_id};

    // One REPEATABLE READ READ ONLY transaction so the section SELECT and every per-kind SELECT
    // share ONE snapshot: a concurrent full replace committing between them can never mix
    // generations (a plain with_txn_for is READ COMMITTED - each statement re-snapshots).
    // with_txn_on runs the lambda exactly once, so the registry-order result is assembled
    // inside it.
    //
    // The lease is acquired here (bounded, nothing in between) rather than inside
    // with_txn_for so "no connection in time" and "the transaction failed" are told apart:
    // with_txn_for answers both with one false. A read has no compensating step, so the
    // lost-COMMIT ambiguity documented on with_txn_on does not apply.
    auto lease = pool_.try_acquire_for(kQueryAcquireTimeout);
    if (!lease) {
        static DegradeSampler s;
        if (note_read_degrade(metrics_, kReasonPoolTimeout, s).should_log)
            spdlog::warn("DeviceInventoryStore: sections get skipped for agent={}, no connection "
                         "in time ({})",
                         agent_id, pool_.last_error());
        return std::unexpected(CiReadError::kDegraded);
    }
    std::vector<DeviceCiSection> out;
    const bool ok = pool_.with_txn_on(std::move(lease), [&](PGconn* c) -> bool {
        pg::PgResult iso{PQexec(c, "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")};
        if (iso.status() != PGRES_COMMAND_OK)
            return false;
        return read_sections_in_txn(c, agent_id_s, out);
    });
    if (!ok) {
        // Never an empty success on a failed read: a degrade the caller can surface.
        static DegradeSampler s;
        if (note_read_degrade(metrics_, kReasonSectionsQueryError, s).should_log)
            spdlog::warn("DeviceInventoryStore: sections get failed for agent={} ({})", agent_id,
                         pool_.last_error());
        return std::unexpected(CiReadError::kDegraded);
    }
    return out;
}

std::expected<DeviceCiWithSections, CiReadError>
DeviceInventoryStore::get_device_ci_with_sections(std::string_view agent_id) {
    if (!open_) {
        static DegradeSampler s;
        if (note_read_degrade(metrics_, kReasonStoreNotOpen, s).should_log)
            spdlog::warn("DeviceInventoryStore: record+sections get on a closed store");
        return std::unexpected(CiReadError::kDegraded);
    }
    if (agent_id.empty())
        return DeviceCiWithSections{}; // precondition miss -> absent, not a degrade
    const std::string agent_id_s{agent_id};

    // ONE lease and ONE REPEATABLE READ READ ONLY transaction for the record AND its sections:
    // the scalars and the rows are always the same replace generation (two separate reads could
    // pair gen N scalars with gen N+1 rows, undetectably). Acquired here, with nothing between
    // the acquire and with_txn_on (that call's contract); see get_device_ci_sections.
    auto lease = pool_.try_acquire_for(kQueryAcquireTimeout);
    if (!lease) {
        static DegradeSampler s;
        if (note_read_degrade(metrics_, kReasonPoolTimeout, s).should_log)
            spdlog::warn("DeviceInventoryStore: record+sections get skipped for agent={}, no "
                         "connection in time ({})",
                         agent_id, pool_.last_error());
        return std::unexpected(CiReadError::kDegraded);
    }
    // Held OUTSIDE the lambda so the record survives the rollback a failed section statement
    // forces (an aborted Postgres transaction cannot run further statements).
    enum class Stage { kNone, kRecordRead, kSectionsFailed, kDone };
    Stage stage = Stage::kNone;
    DeviceCiWithSections result;
    const bool ok = pool_.with_txn_on(std::move(lease), [&](PGconn* c) -> bool {
        pg::PgResult iso{PQexec(c, "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")};
        if (iso.status() != PGRES_COMMAND_OK)
            return false;
        const std::string sql = std::string("SELECT ") + kSelectCols +
                                " FROM device_inventory_store.device_ci WHERE agent_id = $1";
        pg::PgResult res = pg::exec_params(c, sql.c_str(), std::vector<std::string>{agent_id_s});
        if (res.status() != PGRES_TUPLES_OK)
            return false;
        stage = Stage::kRecordRead;
        if (PQntuples(res.get()) == 0) {
            stage = Stage::kDone; // no CI row yet -> absent
            return true;
        }
        DeviceCiRecord rec;
        fill_record(res.get(), 0, rec);
        const bool v2 = rec.blob_version >= 2;
        result.record = std::move(rec);
        if (v2) {
            std::vector<DeviceCiSection> sections;
            if (!read_sections_in_txn(c, agent_id_s, sections)) {
                stage = Stage::kSectionsFailed;
                return false;
            }
            result.record->sections = std::move(sections);
        }
        stage = Stage::kDone;
        return true;
    });
    if (ok)
        return result;
    if (stage == Stage::kSectionsFailed) {
        // The record read answered; only a section statement failed. Say so - never an
        // empty-sections success - and keep the record the caller may still need.
        static DegradeSampler s;
        if (note_read_degrade(metrics_, kReasonSectionsQueryError, s).should_log)
            spdlog::warn("DeviceInventoryStore: sections get failed for agent={} ({})", agent_id,
                         pool_.last_error());
        result.record->sections.clear();
        result.sections_failed = true;
        return result;
    }
    // Isolation, the record SELECT, or COMMIT failed (a COMMIT failure after a complete read is
    // treated as a degrade, never a possibly-torn success).
    static DegradeSampler s;
    if (note_read_degrade(metrics_, kReasonQueryError, s).should_log)
        spdlog::warn("DeviceInventoryStore: record+sections get failed for agent={} ({})", agent_id,
                     pool_.last_error());
    return std::unexpected(CiReadError::kDegraded);
}

bool DeviceInventoryStore::delete_agent(std::string_view agent_id) {
    if (!open_ || agent_id.empty())
        return false;
    if (writes_deferred()) { // the DELETE would resolve the row by the text key: not attempted
        note_write_deferred("delete");
        return false;
    }
    clear_write_pause_flag();
    auto lease = pool_.try_acquire_for(kIngestAcquireTimeout);
    if (!lease) {
        spdlog::debug("DeviceInventoryStore: delete skipped for agent={}, no connection ({})",
                      agent_id, pool_.last_error());
        return false;
    }
    // ONE statement: the data-modifying CTE always runs, so the tombstone is appended whether or not
    // a device_ci row existed (a device with only software rows must still produce a removal
    // signal), and the delete and the append commit or fail together. removed_at is the database
    // clock (kDbClockSecsExpr), never the replica's. `$1` is used twice and is TEXT in both places.
    const std::string sql =
        "WITH d AS (DELETE FROM device_inventory_store.device_ci WHERE agent_id = $1 RETURNING 1) "
        "INSERT INTO device_inventory_store.device_removal (agent_id, removed_at) VALUES ($1, " +
        std::string(kDbClockSecsExpr) + ")";
    pg::PgResult res =
        pg::exec_params(lease.get(), sql.c_str(), std::vector<std::string>{std::string(agent_id)});
    if (res.status() != PGRES_COMMAND_OK) {
        spdlog::debug("DeviceInventoryStore: delete failed for agent={}: {}", agent_id,
                      PQerrorMessage(lease.get()));
        return false;
    }
    return true;
}

} // namespace yuzu::server
