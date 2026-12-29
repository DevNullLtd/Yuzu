#include "software_inventory_store.hpp"

#include "pg/pg_array.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_migration_runner.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_retention_guard.hpp"
#include "ascii_fold.hpp"
#include "install_type_rules.hpp"
#include "purl_compose.hpp"
#include "pg/pg_raii.hpp"
#include "product_normalize.hpp"
#include "software_catalog_rules.hpp"
#include "utf8_sanitize.hpp"

#include <yuzu/metrics.hpp>

#include <libpq-fe.h>
#include <openssl/evp.h>
#include <spdlog/spdlog.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <functional>
#include <iterator>
#include <map>
#include <optional>
#include <set>
#include <string_view>
#include <system_error>
#include <tuple>
#include <utility>
#include <vector>

namespace yuzu::server {

namespace {

constexpr const char* kStoreName = "software_inventory_store";
constexpr const char* kSourceInstalledSoftware = "installed_software";

// The per-agent advisory lock every writer of one agent's rows takes (the v2 replace, the v3
// apply and delete_agent): one statement, one site to read. $1 = agent_id.
// CROSS-STORE NAMESPACE (do not remove the prefix): advisory-lock keys are ONE cluster-wide
// 64-bit space. A bare hashtextextended(agent_id, 0) is the same key as the fixed-string locks
// other jobs take (a valid agent id `software_normalization` IS the normalisation job's key), so
// a stream of full reports from such an agent could make that job's try-lock lose every tick.
// Every sibling store prefixes its key the same way (`vuln_finding_store:`, `device_ci:`,
// `app_usage:`, ...). The literal is cross-checked by the test's own copy
// (test_software_inventory_store.cpp, HeldIngestLock): keep the bytes identical.
constexpr const char* kAgentLockSql =
    "SELECT pg_advisory_xact_lock(hashtextextended('software_inventory_store:' || $1, 0))";

// Bounded acquires (ADR-0012 lease discipline). Ingest runs on the gRPC thread
// (direct ReportInventory / gateway ProxyInventory) so it must give up fast on a
// saturated pool — best-effort, the agent retries next cycle + weekly floor.
constexpr std::chrono::milliseconds kIngestAcquireTimeout{500};
constexpr std::chrono::milliseconds kQueryAcquireTimeout{3000};
// The stale-agents freshness gauge runs on the metrics sweep, whose serial
// budget is shared with security-relevant revocation teardown (server.cpp). Use
// a SHORT acquire — well under the ingest/query timeouts — so a saturated pool
// (the condition this gauge instruments) can never delay teardown; a degrade
// returns nullopt and the caller leaves the gauge at its previous value.
constexpr std::chrono::milliseconds kStaleCountAcquireTimeout{250};
// Hard ceiling on rows a single fleet query will materialise, independent of the
// caller's `limit`, so the store can never allocate an unbounded result set.
constexpr int kFleetQueryRowCap = 100000;
// Execution BUDGET (not a guarantee) PER STATEMENT of the BACKGROUND catalogue recompute
// (refresh_catalog_rollup). It runs off the request path on the SoftwareCatalogRollup
// thread (the page never waits on it) and overrides the pool's 30s default for that one
// txn. The refresh is many statements in one txn, so the pooled-connection hold is up to
// kRollupRefreshBudget (600 s) plus one statement; the shutdown-join stall stays bounded
// by 60 s plus one batch (stop() cannot cancel an in-flight statement, so the join waits
// out the current one). Both limits are compile-time constants, not flags.
// KEEP-LAST-GOOD on a timeout: the txn rolls back, the prior rollup + freshness stamp
// survive (the "as of" stamp ages, and yuzu_inventory_catalog_rollup_total{outcome="error"}
// increments). The first refresh after migration v8 has no last-good (v8 drops the rollup
// tables), so a failing first refresh leaves the catalogue "building".
// Scale ceiling (measured on PG 18.6 for the grouping sets alone): the GROUPING SETS
// statement costs about 12.8x the former catalogue GROUP BY (37 s vs 2.9 s at 1.8M rows) and
// reaches this flat 60 s cap at about 2.7M installed rows (about 6,000 endpoints at about 450
// titles each). The representative-publisher aggregate adds a second max() to each of the 8
// grouping sets; with it the cap is estimated at about 2.5M rows (unmeasured, tracked in
// #5545). Beyond the cap the catalogue stays "building"
// until the rollup is made incremental. The page READS hit
// the small precomputed tables, no bound.
constexpr const char* kRollupStatementTimeout = "60s";

/// Largest combined byte length of a (name, publisher, ecosystem) triple admitted to
/// `title_triples`: its PK btree entry limit is ~2704 B (SQLSTATE 54000, which would roll
/// back the whole refresh), so 2400 leaves margin. A longer triple is left out of
/// title_triples, never the refresh; derivation in ADR-0012 "Input bound".
constexpr int kTitleTripleMaxBytes = 2400;

const std::vector<pg::PgMigration>& migrations() {
    // Unqualified DDL: the runner sets `search_path` to the store schema for the
    // migration transaction, so these tables land in `software_inventory_store`.
    // Runtime statements below schema-qualify explicitly.
    static const std::vector<pg::PgMigration> kMigrations = {
        {1,
         // Generic per-source parent (one row per agent+source). Source-agnostic
         // so future typed sources reuse it; the typed projection is the child.
         "CREATE TABLE inventory_state ("
         "  agent_id     TEXT NOT NULL,"
         "  source       TEXT NOT NULL,"
         "  content_hash TEXT NOT NULL DEFAULT '',"
         "  first_seen   BIGINT NOT NULL,"
         "  last_seen    BIGINT NOT NULL,"
         "  PRIMARY KEY (agent_id, source));"
         // Typed child for source #1. Machine-scope only (no per-user/PII).
         "CREATE TABLE installed_software ("
         "  agent_id     TEXT NOT NULL,"
         "  name         TEXT NOT NULL,"
         "  version      TEXT NOT NULL DEFAULT '',"
         "  publisher    TEXT NOT NULL DEFAULT '',"
         "  install_date TEXT NOT NULL DEFAULT '');"
         "CREATE INDEX installed_software_agent_idx ON installed_software (agent_id);"
         // Composite (name, agent_id): the flagship fleet query is
         // `WHERE name=$1 ORDER BY name, agent_id LIMIT N`. A single-column (name)
         // index satisfies the equality but forces a sort by agent_id before LIMIT
         // over the whole matching set (perf S-1); the composite serves equality AND
         // order → ordered index scan + early LIMIT termination. Leading `name`
         // subsumes the old single-column index, so the index count is unchanged.
         "CREATE INDEX installed_software_name_idx  ON installed_software (name, agent_id);"},
        {2,
         // (source, last_seen) serves the freshness count (count_stale_agents):
         // `WHERE source=$1 AND last_seen<$2`. Without it the count is a full
         // seq-scan of inventory_state on every metrics sweep; with it the count
         // is an index range scan touching only the stale rows — stale-proportional,
         // not fleet-proportional. This bounds the count's execution time on the
         // metrics-sweep thread that also runs the revocation-teardown backstop
         // (CH-IN3/UP-2), complementing the per-statement statement_timeout cap in
         // count_stale_agents. Leading `source` matches the equality predicate;
         // `last_seen` serves the range.
         "CREATE INDEX inventory_state_source_lastseen_idx "
         "ON inventory_state (source, last_seen);"},
        {3,
         // #1685 data-backfill. The WRITE fix (apply_installed_software now stamps
         // last_seen/first_seen with the server receipt time, not the agent's
         // collected_at) is forward-only: a dark agent can't re-stamp itself. Any
         // PRE-FIX row whose last_seen was written from a future-skewed agent clock
         // sits AHEAD of now and would never satisfy `last_seen < now − 2d`, so a
         // disappeared endpoint stays hidden from the freshness gauge forever (the
         // issue's exact worst case, persisting in live data). Clamp every future
         // timestamp down to now with LEAST — honest past/now values are untouched —
         // so those rows re-enter the staleness window (a fresh 2d grace from deploy,
         // after which a still-dark agent flags correctly). first_seen is clamped too
         // (governance UP-10): it was also seeded from collected_at pre-fix, so a
         // future content-age consumer could otherwise read now − first_seen as
         // negative; first_seen has no consumer today, this is forward defence.
         // NOTE: this one-time backfill uses the Postgres server clock (now()), while
         // the runtime write + the staleness cutoff (server.cpp) use the app-process
         // system_clock. Co-located / NTP-synced they agree; any residual app↔PG skew
         // is immaterial against the 2-day window (governance UP-1, NICE). DML, not
         // DDL — runs in the migration txn.
         "UPDATE inventory_state SET "
         "  last_seen  = LEAST(last_seen,  EXTRACT(EPOCH FROM now())::bigint), "
         "  first_seen = LEAST(first_seen, EXTRACT(EPOCH FROM now())::bigint) "
         "WHERE last_seen  > EXTRACT(EPOCH FROM now())::bigint "
         "   OR first_seen > EXTRACT(EPOCH FROM now())::bigint;"},
        {4,
         // Catalogue ROLLUP tables — the /inventory Software tab reads these precomputed
         // aggregates, NOT an on-demand GROUP BY (the underlying installed_software only
         // changes on the daily sync, so recomputing per page-load is wasteful + degrades
         // at fleet scale). A background thread refreshes them on a cadence via
         // refresh_catalog_rollup(); the page reads are cheap indexed scans of these small
         // tables. The rollup is FLEET-WIDE by construction — it cannot be per-operator
         // scoped (see the software_catalog header + ADR-0017): the catalogue MUST stay
         // global-gated.
         //   catalog_rollup   — one row per distinct title.
         //   version_rollup   — one row per (title, version).
         //   catalog_rollup_meta — single row (id=1): the freshness stamp + headline counts
         //     so the page never runs a COUNT either. refreshed_at=0 ⇒ never refreshed yet
         //     ("building"), distinct from a refreshed-but-empty fleet.
         // IF NOT EXISTS / ON CONFLICT DO NOTHING — idempotent so a partial-migration
         // retry (or a white-box schema_meta rewind in tests) re-runs cleanly.
         // UNIQUE(name) / UNIQUE(name,version): the rollup is keyed by title (and
         // version) — one row each. The unique constraint is LOAD-BEARING for
         // multi-instance safety (gov ARCH-1/UP-1): two server instances sharing one
         // Postgres both run their hourly recompute; without a unique key a racing
         // DELETE+INSERT under READ COMMITTED can leave DUPLICATE title rows (B's
         // pre-A-commit snapshot doesn't see A's rows to delete, then inserts its own).
         // The unique key makes the duplicate INSERT fail → that recompute rolls back →
         // keep-last-good. (refresh_catalog_rollup also takes a cluster-wide advisory
         // lock so the loser skips cleanly rather than churning a unique violation.)
         "CREATE TABLE IF NOT EXISTS catalog_rollup ("
         "  name          TEXT   NOT NULL,"
         "  publisher     TEXT   NOT NULL DEFAULT '',"
         "  device_count  BIGINT NOT NULL,"
         "  version_count BIGINT NOT NULL,"
         "  CONSTRAINT catalog_rollup_name_key UNIQUE (name));"
         "CREATE INDEX IF NOT EXISTS catalog_rollup_rank_idx "
         "ON catalog_rollup (device_count DESC, name);"
         "CREATE TABLE IF NOT EXISTS version_rollup ("
         "  name          TEXT   NOT NULL,"
         "  version       TEXT   NOT NULL DEFAULT '',"
         "  device_count  BIGINT NOT NULL,"
         "  CONSTRAINT version_rollup_nv_key UNIQUE (name, version));"
         "CREATE INDEX IF NOT EXISTS version_rollup_name_idx "
         "ON version_rollup (name, device_count DESC);"
         "CREATE TABLE IF NOT EXISTS catalog_rollup_meta ("
         "  id           INT    PRIMARY KEY,"
         "  refreshed_at BIGINT NOT NULL DEFAULT 0,"
         "  total_titles BIGINT NOT NULL DEFAULT 0,"
         "  total_devices BIGINT NOT NULL DEFAULT 0);"
         // Seed the singleton row with refreshed_at=0 so a read before the first refresh
         // returns the explicit "building" state, not an empty result.
         "INSERT INTO catalog_rollup_meta (id, refreshed_at, total_titles, total_devices) "
         "VALUES (1, 0, 0, 0) ON CONFLICT (id) DO NOTHING;"},
        {5,
         // Blob contract v2 (ADR-0016 Update): package-manager fields. All TEXT
         // NOT NULL DEFAULT '' — the "empty, never synthesised" contract maps
         // exactly to '' (and pg::to_text_array cannot emit SQL NULL). `epoch`
         // is TEXT, not INT: an integer column cannot represent "this ecosystem
         // stores no epoch" as ''. Constant defaults are metadata-only in PG11+
         // (no table rewrite), so this is safe on a live fleet table. Pre-v2
         // rows read back with '' in every new column until the agent's next
         // full resend (the one-time rekey herd) replaces them.
         "ALTER TABLE installed_software ADD COLUMN IF NOT EXISTS kind             TEXT NOT NULL DEFAULT '';"
         "ALTER TABLE installed_software ADD COLUMN IF NOT EXISTS ecosystem        TEXT NOT NULL DEFAULT '';"
         "ALTER TABLE installed_software ADD COLUMN IF NOT EXISTS epoch            TEXT NOT NULL DEFAULT '';"
         "ALTER TABLE installed_software ADD COLUMN IF NOT EXISTS release          TEXT NOT NULL DEFAULT '';"
         "ALTER TABLE installed_software ADD COLUMN IF NOT EXISTS arch             TEXT NOT NULL DEFAULT '';"
         "ALTER TABLE installed_software ADD COLUMN IF NOT EXISTS signature_status TEXT NOT NULL DEFAULT '';"
         "ALTER TABLE installed_software ADD COLUMN IF NOT EXISTS distro_id        TEXT NOT NULL DEFAULT '';"
         "ALTER TABLE installed_software ADD COLUMN IF NOT EXISTS distro_version   TEXT NOT NULL DEFAULT '';"},
        {6,
         // (source, agent_id) serving index for list_agent_ids' keyset pager:
         // `WHERE source=$1 AND agent_id>$2 ORDER BY agent_id ASC LIMIT`. The PK is
         // (agent_id, source) — leading `agent_id` — so it CANNOT serve a `source=`
         // equality + `agent_id>` range; without this index the planner falls back
         // to a seq-scan of inventory_state + Filter + Sort on every page. Leading
         // `source` matches the equality and `agent_id` serves BOTH the `> $2`
         // keyset seek and the ORDER BY, so the plan becomes an Index-Cond ordered
         // scan with early LIMIT termination — per-page cost proportional to the
         // page, not the fleet. The PR-4 backfill loops this pager once per page,
         // so the difference is fleet-scale. IF NOT EXISTS → idempotent under a
         // white-box schema_meta rewind, matching migration v4's style.
         "CREATE INDEX IF NOT EXISTS inventory_state_source_agent_idx "
         "ON inventory_state (source, agent_id);"},
        {7,
         // Extended row: package_id / source, plus install_id for keyset paging. The
         // install_location / uninstall_string wire slots (13-14) are reserved and not
         // stored on the v2 path (#5186); the v3 path stores slot 13 under the §8 outcome
         // recorded in the ADR-0016 v10 Update. The two TEXT columns follow the
         // v5 precedent (constant '' defaults are metadata-only, no rewrite). install_id BIGSERIAL
         // backfills existing rows via a table REWRITE under ACCESS EXCLUSIVE — one
         // sequential pass at server start over a table bounded at agents x kMaxEntries
         // (20000, inventory_ingestion.cpp) rows. The rewrite rebuilds every existing
         // index, so the old name index is DROPPED FIRST (measured at 4M rows: rewrite
         // 32 s with it, 4-8 s without; the re-create is 6.5-10 s; two runs) and
         // re-created as (name, agent_id, install_id) at the end. IF [NOT] EXISTS keeps
         // a white-box schema_meta rewind idempotent (a re-run adds no second sequence;
         // the column drop cascades the index, so DROP IF EXISTS no-ops). install_id
         // churns on every full replace (DELETE + INSERT) — it is a TIEBREAK inside
         // (name, agent_id), never the page order on its own.
         // The pool injects a 30 s statement_timeout on every connection and this
         // migration runs inside the runner's txn, so SET LOCAL lifts it for this txn
         // only (it cannot leak to the pool). lock_timeout (10 s) still bounds lock
         // acquisition; only the finite rewrite work is uncapped, because a cancelled
         // boot migration is a permanently fail-closed server, not a protection.
         // Accepted risk (docs/postgres-migration-ladder.md, SoftwareInventoryStore row):
         // the ACCESS EXCLUSIVE lock is held for the whole rewrite plus index build,
         // extrapolated at 2.6-4.5 us/row: once the hold passes lock_timeout (10 s), from
         // about 2-4M rows, statements queued behind it time out; about 10 minutes near
         // 130-230M rows. Tolerated only while no deployment holds a table of that size;
         // any later change here that rewrites the table or builds an index must be online.
         "SET LOCAL statement_timeout = 0;"
         "DROP INDEX IF EXISTS installed_software_name_idx;"
         "ALTER TABLE installed_software ADD COLUMN IF NOT EXISTS package_id       TEXT NOT NULL DEFAULT '';"
         "ALTER TABLE installed_software ADD COLUMN IF NOT EXISTS source           TEXT NOT NULL DEFAULT '';"
         "ALTER TABLE installed_software ADD COLUMN IF NOT EXISTS install_id       BIGSERIAL;"
         "CREATE INDEX IF NOT EXISTS installed_software_name_idx "
         "ON installed_software (name, agent_id, install_id);"},
        {8,
         // Software page uplift (M.9 PR-1): the catalogue rollup becomes one row per
         // (title, grain, distinct dimension combination) so Installs is an EXACT distinct-
         // device count under every kind/ecosystem/source filter (distinct counts are not
         // additive, so nothing is ever summed). grain = GROUPING(kind, ecosystem, source):
         // bit 2 kind, bit 1 ecosystem, bit 0 source, a SET bit = aggregated away (7 = title
         // total, 0 = one exact combination); aggregated dims are stored '' and told apart
         // from a genuine '' by the grain. One title yields 8 to 8xC rows (C = its finest-
         // grain combination count). Derived data only: DROP + CREATE is safe because the
         // next hourly refresh refills it; there is NO DDL on installed_software. Until the
         // boot-time refresh the meta row reads refreshed_at = 0, the existing honest
         // "building" state. version_rollup is untouched (shape unchanged, keeps its
         // UNIQUE (name, version), which also serves the newest-version cursor order).
         // grain carries DEFAULT 7 (the title-total grain) on purpose: the migration runner
         // skips a version at or below the schema's, so an OLD binary can still run against
         // v8. Its refresh INSERT names no grain column; with the default each of its rows
         // lands as the title grain and it never rolls back on NOT NULL. Once its own refresh
         // has run, its (grain-less) read lists each title once: a rollback to an older binary
         // only is clean. A MIXED old/new window has three transient asymmetries until each
         // side's next hourly refresh: the old read lists every grain row the new binary wrote
         // (8 to 8xC per title) until the old binary's own refresh replaces them, and after an
         // old refresh only grain-7 rows exist, so the new binary's filtered reads (grain != 7)
         // are empty with refreshed_at > 0; and the old meta upsert sets only the stamp, the
         // title count and the device count, so the KPI columns stay at their last new-binary
         // values under a fresh stamp. The new refresh always writes grain explicitly
         // from GROUPING().
         // The expression index is what makes the (installs DESC, name) keyset an index
         // seek: the read's row-value compare on ((-device_count), name) matches it; the
         // unique key's leading `name` serves the per-title newest lookups.
         "DROP TABLE IF EXISTS catalog_rollup;"
         "DROP TABLE IF EXISTS catalog_rollup_meta;"
         "CREATE TABLE catalog_rollup ("
         "  name            TEXT     NOT NULL,"
         "  grain           SMALLINT NOT NULL DEFAULT 7,"
         "  kind            TEXT     NOT NULL DEFAULT '',"
         "  ecosystem       TEXT     NOT NULL DEFAULT '',"
         "  source          TEXT     NOT NULL DEFAULT '',"
         "  publisher       TEXT     NOT NULL DEFAULT '',"
         "  device_count    BIGINT   NOT NULL,"
         "  version_count   BIGINT   NOT NULL,"
         "  unsigned_count  BIGINT   NOT NULL DEFAULT 0,"
         "  ecosystems      TEXT     NOT NULL DEFAULT '',"
         "  kinds           TEXT     NOT NULL DEFAULT '',"
         "  sources         TEXT     NOT NULL DEFAULT '',"
         "  newest_version  TEXT     NOT NULL DEFAULT '',"
         "  CONSTRAINT catalog_rollup_grain_key UNIQUE (name, grain, kind, ecosystem, source));"
         "CREATE INDEX catalog_rollup_page_idx "
         "ON catalog_rollup (grain, kind, ecosystem, source, (-device_count), name);"
         "CREATE TABLE catalog_rollup_meta ("
         "  id               INT    PRIMARY KEY,"
         "  refreshed_at     BIGINT NOT NULL DEFAULT 0,"
         "  total_titles     BIGINT NOT NULL DEFAULT 0,"
         "  total_devices    BIGINT NOT NULL DEFAULT 0,"
         "  total_publishers BIGINT NOT NULL DEFAULT 0,"
         "  total_installs   BIGINT NOT NULL DEFAULT 0,"
         "  installs_windows BIGINT NOT NULL DEFAULT 0,"
         "  installs_macos   BIGINT NOT NULL DEFAULT 0,"
         "  installs_linux   BIGINT NOT NULL DEFAULT 0,"
         "  installs_other   BIGINT NOT NULL DEFAULT 0,"
         "  current_installs BIGINT NOT NULL DEFAULT 0,"
         "  current_total    BIGINT NOT NULL DEFAULT 0,"
         "  current_titles   BIGINT NOT NULL DEFAULT 0,"
         "  sprawl_titles    BIGINT NOT NULL DEFAULT 0,"
         "  rpm_total        BIGINT NOT NULL DEFAULT 0,"
         "  rpm_unsigned     BIGINT NOT NULL DEFAULT 0);"
         "INSERT INTO catalog_rollup_meta (id, refreshed_at) VALUES (1, 0) "
         "ON CONFLICT (id) DO NOTHING;"},
        {9,
         // SAM.4: the distinct (name, publisher, ecosystem) triples with their exact
         // device counts - the candidate source of the title normalisation job
         // (product_registry_store.title_dimension). Rebuilt inside the existing hourly
         // refresh_catalog_rollup transaction beside version_rollup (one more GROUP BY on
         // the REPEATABLE READ snapshot that already scans the table), so normalisation
         // adds no new per-pass scan of installed_software. A new empty table with a plain
         // PK: online, nothing to rewrite. Empty until the first refresh. IF NOT EXISTS keeps the
         // step re-runnable (the v7 backfill test rewinds schema_meta over a fully migrated schema).
         "CREATE TABLE IF NOT EXISTS title_triples ("
         "  name         TEXT   NOT NULL,"
         "  publisher    TEXT   NOT NULL DEFAULT '',"
         "  ecosystem    TEXT   NOT NULL DEFAULT '',"
         "  device_count BIGINT NOT NULL,"
         "  PRIMARY KEY (name, publisher, ecosystem));"},
        {10,
         // Blob contract v3 (ADR-0016 Update 2026-11-04). Six server-derived/stored
         // columns on installed_software and a per-(agent, facet) state table.
         // COLUMNS: constant defaults are metadata-only (the v5 precedent), no rewrite.
         // install_type '' means "not derived" and install_scope defaults to 'machine' (the only
         // scope ever collected); '' keys and '' install_location/purl are the v2 path's values.
         // CHECKs are NOT VALID: they apply to rows written from here on; a row the v2 path
         // writes carries the not-derived values above.
         // '' is admitted for exactly the not-derived value above, so a later VALIDATE can never
         // fail. DROP IF EXISTS + ADD keeps a white-box schema_meta rewind idempotent.
         // The install_type list is FROZEN here: a new type needs its own migration (the
         // kInstallTypes test pins this list against the vocabulary).
         // UNIQUENESS is (agent_id, instance_key), NOT the spec row's identity-keyed UNIQUE: an
         // MSI product is listed by BOTH msi_packages and installed_apps and the two are not
         // de-duplicated (ADR-0016 Update 2026-10-17), so an identity key would reject a Windows
         // host's first v10 ingest. instance_key (SHA-256 of the whole canonical row) is unique
         // after normalize() by construction. Partial: a row without a key (instance_key '') is
         // outside it, so the build needs no backfill and no rewrite.
         // PURL: the Package URL composed server-side for a v3 row (purl_compose.hpp), '' for a
         // v2-reported row and for an ecosystem with no registered purl type. Indexed by a
         // partial btree WHERE purl <> '' (the same partial shape as the instance index), so a
         // row without a purl costs no index entry and the lookup-by-exact-purl read is one seek.
         // Both indexes are built in this transaction, each by its own heap scan.
         // The index builds hold ACCESS EXCLUSIVE for their duration: accepted under the
         // 2026-10-24 fresh-database hard-cutover contract (docs/user-manual/upgrading.md
         // "Deployment contract (hard cutover)"), as a recorded exception in
         // docs/postgres-store-playbook.md to the rule that a build on a populated table must
         // be online (the build is measured at 1.8M rows in the ladder row); statement_timeout is
         // lifted for this txn as in v7, lock_timeout still bounds lock acquisition.
         // software_facet_state: one row per (agent, facet), the per-section status the v3 blob
         // reports plus the section hash the report hash is built from. A new empty table with a
         // plain primary key: online.
         "SET LOCAL statement_timeout = 0;"
         "ALTER TABLE installed_software "
         "ADD COLUMN IF NOT EXISTS install_type     TEXT NOT NULL DEFAULT '', "
         "ADD COLUMN IF NOT EXISTS install_scope    TEXT NOT NULL DEFAULT 'machine', "
         "ADD COLUMN IF NOT EXISTS install_location TEXT NOT NULL DEFAULT '', "
         "ADD COLUMN IF NOT EXISTS identity_key     TEXT NOT NULL DEFAULT '', "
         "ADD COLUMN IF NOT EXISTS instance_key     TEXT NOT NULL DEFAULT '', "
         "ADD COLUMN IF NOT EXISTS purl             TEXT NOT NULL DEFAULT '';"
         "ALTER TABLE installed_software DROP CONSTRAINT IF EXISTS "
         "installed_software_install_type_chk;"
         "ALTER TABLE installed_software ADD CONSTRAINT installed_software_install_type_chk "
         "CHECK (install_type IN ('', 'msi', 'installer', 'store', 'package_manager', "
         "'optional_feature', 'runtime', 'middleware', 'component', 'driver')) NOT VALID;"
         "ALTER TABLE installed_software DROP CONSTRAINT IF EXISTS "
         "installed_software_install_scope_chk;"
         "ALTER TABLE installed_software ADD CONSTRAINT installed_software_install_scope_chk "
         "CHECK (install_scope IN ('machine', 'user')) NOT VALID;"
         "CREATE UNIQUE INDEX IF NOT EXISTS installed_software_instance_idx "
         "ON installed_software (agent_id, instance_key) WHERE instance_key <> '';"
         "CREATE INDEX IF NOT EXISTS installed_software_purl_idx "
         "ON installed_software (purl) WHERE purl <> '';"
         "CREATE TABLE IF NOT EXISTS software_facet_state ("
         "  agent_id          TEXT    NOT NULL,"
         "  facet             TEXT    NOT NULL,"
         "  status            TEXT    NOT NULL DEFAULT '',"
         "  token             TEXT    NOT NULL DEFAULT '',"
         "  section_hash      TEXT    NOT NULL DEFAULT '',"
         "  enabled           BOOLEAN NOT NULL DEFAULT TRUE,"
         "  last_confirmed_at BIGINT  NOT NULL DEFAULT 0,"
         "  duration_ms       BIGINT  NOT NULL DEFAULT 0,"
         "  bytes_read        BIGINT  NOT NULL DEFAULT 0,"
         "  updated_at        BIGINT  NOT NULL DEFAULT 0,"
         "  PRIMARY KEY (agent_id, facet));"},
        {11,
         // SAM-14: delta apply, the change ledger and the component store (ADR-0016 Update
         // 2026-11-04). Three new EMPTY tables, no existing table touched: online.
         // software_changes: one row per install | remove | upgrade an applied section produced.
         // A removal is a hard delete from installed_software plus a `remove` row here carrying
         // name/publisher/version: there are NO tombstones on installed_software. observed_at is
         // the replica's own server clock in whole seconds (not the database clock; the retention
         // column) and, with agent_id, groups the rows of one apply call; calls are serialised per
         // agent but two calls in the same second share an observed_at, so change_id orders the
         // rows within a group. instance_key is the stable row identity. Indexes serve the
         // per-device history read ((agent_id, observed_at, change_id)) and the retention probe
         // ((observed_at)).
         // software_components: the current component set per device, hard-deleted when a
         // section drops a row. It lives in THIS schema, owned by this store, because a component
         // section is applied in the same transaction as software_facet_state and the report hash
         // (ADR-0012 S3 forbids a second store writing across the schema). PK
         // (agent_id, kind, path_hash): path_hash is the SHA-256 of the exact path bytes, so
         // equality is byte-exact (long Windows paths, case-insensitive volumes) and the btree key
         // stays small; `path` rides beside it. row_hash is what a delta `-` names.
         // retention_meta: the durable anchor/dedup state of the clock-guarded ledger prune.
         "CREATE TABLE IF NOT EXISTS software_changes ("
         "  change_id    BIGSERIAL PRIMARY KEY,"
         "  agent_id     TEXT   NOT NULL,"
         "  facet        TEXT   NOT NULL,"
         "  kind         TEXT   NOT NULL CHECK (kind IN ('install', 'remove', 'upgrade')),"
         "  name         TEXT   NOT NULL,"
         "  publisher    TEXT   NOT NULL DEFAULT '',"
         "  identity_key TEXT   NOT NULL DEFAULT '',"
         "  instance_key TEXT   NOT NULL DEFAULT '',"
         "  from_version TEXT   NOT NULL DEFAULT '',"
         "  to_version   TEXT   NOT NULL DEFAULT '',"
         "  observed_at  BIGINT NOT NULL);"
         "CREATE INDEX IF NOT EXISTS software_changes_agent_idx "
         "ON software_changes (agent_id, observed_at, change_id);"
         "CREATE INDEX IF NOT EXISTS software_changes_observed_idx "
         "ON software_changes (observed_at);"
         "CREATE TABLE IF NOT EXISTS software_components ("
         "  agent_id       TEXT   NOT NULL,"
         "  kind           TEXT   NOT NULL,"
         "  path_hash      TEXT   NOT NULL,"
         "  path           TEXT   NOT NULL DEFAULT '',"
         "  name           TEXT   NOT NULL,"
         "  version        TEXT   NOT NULL DEFAULT '',"
         "  version_source TEXT   NOT NULL DEFAULT '',"
         "  size           BIGINT NOT NULL DEFAULT 0,"
         "  mtime          BIGINT NOT NULL DEFAULT 0,"
         "  anchor_app     TEXT   NOT NULL DEFAULT '',"
         "  row_hash       TEXT   NOT NULL,"
         "  first_seen     BIGINT NOT NULL,"
         "  PRIMARY KEY (agent_id, kind, path_hash));"
         "CREATE INDEX IF NOT EXISTS software_components_row_hash_idx "
         "ON software_components (agent_id, row_hash);"
         "CREATE TABLE IF NOT EXISTS retention_meta ("
         "  key TEXT PRIMARY KEY, value TEXT NOT NULL);"},
        {12,
         // SAM-17: the lookup read surface. row_count on the catalogue rollup, the components
         // rollup, and the components name index.
         // catalog_rollup.row_count: install ROWS of the group (count(*)), beside device_count
         // (distinct devices), so a title's totals report the SAME `installs` (rows) rollup-served
         // and live. A constant-default ADD COLUMN is metadata-only (the v5 precedent). The rows
         // already there carry 0 until the next refresh recomputes them, so the same statement
         // sets catalog_rollup_meta.refreshed_at back to 0 ("building", the v8 precedent): a
         // reader sees `building` for the first refresh interval, never installs = 0 beside a
         // non-zero device count. The background rollup thread runs its first refresh at start.
         // component_rollup: one row per (kind, name) with exact instance (row) and
         // distinct-device counts, replaced whole by refresh_component_rollup. component_rollup_meta is the singleton freshness stamp,
         // seeded refreshed_at = 0 ("building"). Two new EMPTY tables: online.
         // software_components_name_idx serves the exact-name component lookups and the totals
         // aggregate (a prefix match uses it only under the C collation; otherwise it is a
         // sequential scan under the 5 s bound, see add_name_predicate). software_components is
         // EMPTY when this step runs (agents send components with the daily software sync; a
         // device whose section is flagged partial lists what the walk reached and reads
         // `unconfirmed`), so this plain CREATE INDEX inside the ladder
         // transaction holds ACCESS EXCLUSIVE on an empty table for no measurable time and needs no
         // CONCURRENTLY, exactly like software_components_row_hash_idx in v11.
         "ALTER TABLE catalog_rollup ADD COLUMN IF NOT EXISTS row_count BIGINT NOT NULL DEFAULT 0;"
         "UPDATE catalog_rollup_meta SET refreshed_at = 0 WHERE id = 1;"
         "CREATE TABLE IF NOT EXISTS component_rollup ("
         "  kind                TEXT     NOT NULL,"
         "  name                TEXT     NOT NULL,"
         "  instances           BIGINT   NOT NULL,"
         "  devices             BIGINT   NOT NULL,"
         "  devices_unconfirmed BIGINT   NOT NULL DEFAULT 0,"
         "  PRIMARY KEY (kind, name));"
         "CREATE TABLE IF NOT EXISTS component_rollup_meta ("
         "  id           INT    PRIMARY KEY,"
         "  refreshed_at BIGINT NOT NULL DEFAULT 0);"
         "INSERT INTO component_rollup_meta (id, refreshed_at) VALUES (1, 0) "
         "ON CONFLICT (id) DO NOTHING;"
         "CREATE INDEX IF NOT EXISTS software_components_name_idx "
         "ON software_components (name, agent_id, kind, path_hash);"},
        {13,
         // SAM-46: wire slot 14 of the v3 `+` record carries the validated install-row attribute
         // field (common/include/yuzu/install_row_attributes.hpp), stored beside install_location.
         // A constant-default ADD COLUMN is metadata-only on every supported Postgres version (the
         // v5 and v12 precedent): no table rewrite and no index build, only the brief
         // catalog-change lock. A row already there reads '', which is what its slot 14 hashed
         // as, so no stored section hash moves. IF NOT EXISTS keeps a white-box schema_meta
         // rewind idempotent.
         "ALTER TABLE installed_software "
         "ADD COLUMN IF NOT EXISTS attributes TEXT NOT NULL DEFAULT '';"},
    };
    return kMigrations;
}

std::int64_t now_secs() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

// SHA-256 hex of a byte string (OpenSSL EVP one-shot). Kept local so the store
// has no dependency on AuthManager; identical bytes in → identical hex out as
// the agent's OpenSSL hash, which is what makes the hash-skip comparison work.
std::string sha256_hex(const std::string& in) {
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    if (EVP_Digest(in.data(), in.size(), md, &len, EVP_sha256(), nullptr) != 1)
        return {};
    static const char* kHex = "0123456789abcdef";
    std::string out;
    out.reserve(static_cast<std::size_t>(len) * 2);
    for (unsigned int i = 0; i < len; ++i) {
        out.push_back(kHex[md[i] >> 4]);
        out.push_back(kHex[md[i] & 0x0f]);
    }
    return out;
}

// Sort/dedup key walks every STORED field in blob order (name..source; slots 13 and 14,
// install_location and attributes, are '' on the v2 path) so two entries differing only in one
// field are distinct rows, not duplicates.
// The agent (v3_normalise_rows in installed_software_v3.cpp) sorts and dedups on the same fields in
// the same order, package_id and source last; the two must stay identical or the canonical
// hashes diverge → permanent always-full.
bool entry_less(const SoftwareEntry& a, const SoftwareEntry& b) {
    if (a.name != b.name)
        return a.name < b.name;
    if (a.version != b.version)
        return a.version < b.version;
    if (a.publisher != b.publisher)
        return a.publisher < b.publisher;
    if (a.install_date != b.install_date)
        return a.install_date < b.install_date;
    if (a.kind != b.kind)
        return a.kind < b.kind;
    if (a.ecosystem != b.ecosystem)
        return a.ecosystem < b.ecosystem;
    if (a.epoch != b.epoch)
        return a.epoch < b.epoch;
    if (a.release != b.release)
        return a.release < b.release;
    if (a.arch != b.arch)
        return a.arch < b.arch;
    if (a.signature_status != b.signature_status)
        return a.signature_status < b.signature_status;
    if (a.distro_id != b.distro_id)
        return a.distro_id < b.distro_id;
    if (a.distro_version != b.distro_version)
        return a.distro_version < b.distro_version;
    if (a.install_location != b.install_location)
        return a.install_location < b.install_location;
    if (a.attributes != b.attributes)
        return a.attributes < b.attributes;
    if (a.package_id != b.package_id)
        return a.package_id < b.package_id;
    return a.source < b.source;
}

bool entry_equal(const SoftwareEntry& a, const SoftwareEntry& b) {
    return a.name == b.name && a.version == b.version && a.publisher == b.publisher &&
           a.install_date == b.install_date && a.kind == b.kind && a.ecosystem == b.ecosystem &&
           a.epoch == b.epoch && a.release == b.release && a.arch == b.arch &&
           a.signature_status == b.signature_status && a.distro_id == b.distro_id &&
           a.distro_version == b.distro_version && a.install_location == b.install_location &&
           a.attributes == b.attributes && a.package_id == b.package_id && a.source == b.source;
}

// Sort + dedup in place so both the canonical hash and the persisted rows are
// order- and duplicate-independent (the 64-bit/WOW6432 hive can list a package
// twice; that is not a content change).
void normalize(std::vector<SoftwareEntry>& entries) {
    std::sort(entries.begin(), entries.end(), entry_less);
    entries.erase(std::unique(entries.begin(), entries.end(), entry_equal), entries.end());
}

// One row in the blob-v3 canonical form: ALL 16 wire slots (slot 14 is the attribute field,
// empty when a row carries none), 0x1F-joined, 0x1E-terminated. No conditional tail. This is the
// byte form the section hash is taken over, and the form `instance_key` hashes for one row. Wire
// slot 14 is index 13 of `slots`, between install_location (12) and package_id (14); the agent's
// record_of (installed_software_v3.cpp) builds the same array.
void append_section_record(std::string& out, const SoftwareEntry& e) {
    const std::string_view slots[16] = {e.name,
                                        e.version,
                                        e.publisher,
                                        e.install_date,
                                        e.kind,
                                        e.ecosystem,
                                        e.epoch,
                                        e.release,
                                        e.arch,
                                        e.signature_status,
                                        e.distro_id,
                                        e.distro_version,
                                        e.install_location,
                                        e.attributes,
                                        e.package_id,
                                        e.source};
    for (std::size_t i = 0; i < 16; ++i) {
        if (i)
            out += '\x1f';
        out += slots[i];
    }
    out += '\x1e';
}

// Postgres bind form of an entry set: one text[] per inserted column, in the order of the
// INSERT below. The column list, the SELECT list, the unnest() alias list and this array order
// are one contract; kInsertColumnCount sizes the array and must equal the column count (nothing
// checks it against the SQL, so change them together).
constexpr std::size_t kInsertColumnCount = 21;

// Copies a failed result's SQLSTATE into `*out` when the caller asked for it.
void take_sqlstate(const pg::PgResult& res, std::string* out) {
    if (!out)
        return;
    const char* st = PQresultErrorField(res.get(), PG_DIAG_SQLSTATE);
    *out = st ? st : "";
}

// Batched insert (#1664): one statement carrying the per-row columns as parallel text[]
// arrays — agent_id is the scalar $1, so the param count is a constant 22 regardless of row
// count. A multi-row VALUES would hit libpq's 65535-parameter ceiling at ~3.0k rows (22
// params/row); up to kMaxEntries (20k) rows arrive here. unnest() pairs the arrays
// positionally and they are equal-length by construction. Collapsing up to 20k single-row
// INSERTs into one statement shrinks the transaction's connection-hold + statement_timeout
// exposure, which is the UP-IN4/5 pool-saturation blast (a need_full herd flipping healthy
// agents touched→full) this shape targets. Callers skip it for an empty set.
// push_back (not a braced init-list) so each large to_text_array prvalue is MOVED into the
// params, not copied — an init_list's backing array is `const std::string[]`, forcing copies
// of these up-to-MB literals on the hot path (cpp-expert). Rows must already carry their
// derived keys (SoftwareInventoryStore::derive_install_keys).
// `sqlstate` (nullable) receives the SQLSTATE of a failed INSERT, so a delta apply can tell an
// instance_key collision (23505: a producer defect, the section is rolled back) from a real fault.
bool insert_entries(PGconn* c, const std::string& agent_id_s,
                    const std::vector<SoftwareEntry>& entries, std::string* sqlstate = nullptr) {
    std::vector<std::string_view> cols[kInsertColumnCount];
    for (auto& col : cols)
        col.reserve(entries.size());
    for (const auto& e : entries) {
        cols[0].emplace_back(e.name);
        cols[1].emplace_back(e.version);
        cols[2].emplace_back(e.publisher);
        cols[3].emplace_back(e.install_date);
        cols[4].emplace_back(e.kind);
        cols[5].emplace_back(e.ecosystem);
        cols[6].emplace_back(e.epoch);
        cols[7].emplace_back(e.release);
        cols[8].emplace_back(e.arch);
        cols[9].emplace_back(e.signature_status);
        cols[10].emplace_back(e.distro_id);
        cols[11].emplace_back(e.distro_version);
        cols[12].emplace_back(e.install_location);
        cols[13].emplace_back(e.package_id);
        cols[14].emplace_back(e.source);
        cols[15].emplace_back(e.install_type);
        cols[16].emplace_back(e.install_scope);
        cols[17].emplace_back(e.identity_key);
        cols[18].emplace_back(e.instance_key);
        cols[19].emplace_back(e.purl);
        cols[20].emplace_back(e.attributes);
    }
    std::vector<std::string> params;
    params.reserve(kInsertColumnCount + 1);
    params.push_back(agent_id_s);
    for (const auto& col : cols)
        params.push_back(pg::to_text_array(col));
    pg::PgResult ins = pg::exec_params(
        c,
        "INSERT INTO software_inventory_store.installed_software "
        "(agent_id, name, version, publisher, install_date, kind, ecosystem, epoch, "
        "release, arch, signature_status, distro_id, distro_version, install_location, "
        "package_id, source, install_type, install_scope, identity_key, instance_key, purl, "
        "attributes) "
        "SELECT $1, n, v, p, d, k, e, ep, r, a, s, di, dv, il, pk, so, it, sc, ik, ink, pu, atr "
        "FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[], "
        "$7::text[], $8::text[], $9::text[], $10::text[], $11::text[], $12::text[], "
        "$13::text[], $14::text[], $15::text[], $16::text[], $17::text[], $18::text[], "
        "$19::text[], $20::text[], $21::text[], $22::text[]) "
        "AS t(n, v, p, d, k, e, ep, r, a, s, di, dv, il, pk, so, it, sc, ik, ink, pu, atr)",
        params);
    if (ins.status() != PGRES_COMMAND_OK) {
        take_sqlstate(ins, sqlstate);
        return false;
    }
    return true;
}

// Per-kind ledger row counts, indexed by SoftwareChangeKind.
using ChangeCounts = std::array<std::int64_t, kSoftwareChangeKinds.size()>;

// The facet's stored rows as SoftwareEntry values: the 16 stored wire fields (so the section hash
// can be recomputed from the table) plus the derived identity_key/instance_key (the ledger diff).
bool read_facet_rows(PGconn* c, const std::string& agent_id_s, const std::string& facet,
                     std::vector<SoftwareEntry>& out) {
    pg::PgResult r = pg::exec_params(
        c,
        "SELECT name, version, publisher, install_date, kind, ecosystem, epoch, release, arch, "
        "signature_status, distro_id, distro_version, install_location, attributes, package_id, "
        "source, identity_key, instance_key "
        "FROM software_inventory_store.installed_software WHERE agent_id = $1 AND source = $2",
        std::vector<std::string>{agent_id_s, facet});
    if (r.status() != PGRES_TUPLES_OK)
        return false;
    const int rows = PQntuples(r.get());
    out.clear();
    out.reserve(static_cast<std::size_t>(rows));
    for (int i = 0; i < rows; ++i) {
        SoftwareEntry e;
        std::string* const fields[] = {
            &e.name,         &e.version,          &e.publisher,        &e.install_date,
            &e.kind,         &e.ecosystem,        &e.epoch,            &e.release,
            &e.arch,         &e.signature_status, &e.distro_id,        &e.distro_version,
            &e.install_location, &e.attributes,   &e.package_id,        &e.source,
            &e.identity_key, &e.instance_key};
        for (std::size_t col = 0; col < std::size(fields); ++col)
            *fields[col] = PQgetvalue(r.get(), i, static_cast<int>(col));
        out.push_back(std::move(e));
    }
    return true;
}

// One component in its canonical record form (see SoftwareInventoryStore::component_row_hash).
void append_component_record(std::string& out, const V3Component& k) {
    out += k.kind;
    out += '\x1f';
    out += k.name;
    out += '\x1f';
    out += k.version;
    out += '\x1f';
    out += k.version_source;
    out += '\x1f';
    out += k.path;
    out += '\x1f';
    out += std::to_string(k.size);
    out += '\x1f';
    out += std::to_string(k.mtime);
    out += '\x1f';
    out += k.anchor_app;
    out += '\x1e';
}

bool component_less(const V3Component& a, const V3Component& b) {
    return std::tie(a.kind, a.name, a.version, a.version_source, a.path, a.size, a.mtime,
                    a.anchor_app) < std::tie(b.kind, b.name, b.version, b.version_source, b.path,
                                             b.size, b.mtime, b.anchor_app);
}

bool component_equal(const V3Component& a, const V3Component& b) {
    return !component_less(a, b) && !component_less(b, a);
}

// Sort + de-duplicate by whole record, so the section hash and the stored rows are order- and
// duplicate-independent (as normalize() does for install rows).
void normalize_components(std::vector<V3Component>& rows) {
    std::sort(rows.begin(), rows.end(), component_less);
    rows.erase(std::unique(rows.begin(), rows.end(), component_equal), rows.end());
}

std::string component_hash_of_normalised(const std::vector<V3Component>& rows) {
    std::string canon;
    canon.reserve(rows.size() * 96);
    for (const auto& k : rows)
        append_component_record(canon, k);
    return sha256_hex(canon);
}

// The component table's batched insert: parallel text[] arrays like insert_entries, 12 params.
bool insert_components(PGconn* c, const std::string& agent_id_s,
                       const std::vector<V3Component>& rows, std::int64_t ts,
                       std::string* sqlstate = nullptr) {
    constexpr std::size_t kCols = 10;
    std::vector<std::string> size_txt, mtime_txt, path_hash, row_hash;
    size_txt.reserve(rows.size());
    mtime_txt.reserve(rows.size());
    path_hash.reserve(rows.size());
    row_hash.reserve(rows.size());
    std::vector<std::string_view> cols[kCols];
    for (const auto& k : rows) {
        path_hash.push_back(sha256_hex(k.path));
        row_hash.push_back(SoftwareInventoryStore::component_row_hash(k));
        size_txt.push_back(std::to_string(k.size));
        mtime_txt.push_back(std::to_string(k.mtime));
        cols[0].emplace_back(k.kind);
        cols[1].emplace_back(path_hash.back());
        cols[2].emplace_back(k.path);
        cols[3].emplace_back(k.name);
        cols[4].emplace_back(k.version);
        cols[5].emplace_back(k.version_source);
        cols[6].emplace_back(size_txt.back());
        cols[7].emplace_back(mtime_txt.back());
        cols[8].emplace_back(k.anchor_app);
        cols[9].emplace_back(row_hash.back());
    }
    std::vector<std::string> params;
    params.reserve(kCols + 2);
    params.push_back(agent_id_s);
    params.push_back(std::to_string(ts));
    for (const auto& col : cols)
        params.push_back(pg::to_text_array(col));
    pg::PgResult ins = pg::exec_params(
        c,
        "INSERT INTO software_inventory_store.software_components "
        "(agent_id, kind, path_hash, path, name, version, version_source, size, mtime, "
        "anchor_app, row_hash, first_seen) "
        "SELECT $1, k, ph, p, n, v, vs, sz::bigint, mt::bigint, aa, rh, $2::bigint "
        "FROM unnest($3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], "
        "$9::text[], $10::text[], $11::text[], $12::text[]) "
        "AS t(k, ph, p, n, v, vs, sz, mt, aa, rh)",
        params);
    if (ins.status() != PGRES_COMMAND_OK) {
        take_sqlstate(ins, sqlstate);
        return false;
    }
    return true;
}

bool read_components(PGconn* c, const std::string& agent_id_s, std::vector<V3Component>& out) {
    pg::PgResult r = pg::exec_params(
        c,
        "SELECT kind, name, version, version_source, path, size, mtime, anchor_app "
        "FROM software_inventory_store.software_components WHERE agent_id = $1",
        std::vector<std::string>{agent_id_s});
    if (r.status() != PGRES_TUPLES_OK)
        return false;
    out.clear();
    for (int i = 0; i < PQntuples(r.get()); ++i) {
        V3Component k;
        k.kind = PQgetvalue(r.get(), i, 0);
        k.name = PQgetvalue(r.get(), i, 1);
        k.version = PQgetvalue(r.get(), i, 2);
        k.version_source = PQgetvalue(r.get(), i, 3);
        k.path = PQgetvalue(r.get(), i, 4);
        std::from_chars(PQgetvalue(r.get(), i, 5),
                        PQgetvalue(r.get(), i, 5) + PQgetlength(r.get(), i, 5), k.size);
        std::from_chars(PQgetvalue(r.get(), i, 6),
                        PQgetvalue(r.get(), i, 6) + PQgetlength(r.get(), i, 6), k.mtime);
        k.anchor_app = PQgetvalue(r.get(), i, 7);
        out.push_back(std::move(k));
    }
    return true;
}

// ── Read-degrade observability (#1675) ───────────────────────────────────────
// The authoritative reads return nullopt on a store/pool/query degrade, but
// /readyz stays green under pure pool saturation (it trips only on connection
// failure, to avoid false LB evictions), so a read-degrade is otherwise
// dashboard-invisible. These reason labels match the alert rule
// (YuzuInventoryReadDegraded) and the docs.
constexpr const char* kReasonStoreNotOpen = "store_not_open";
constexpr const char* kReasonPoolTimeout = "pool_acquire_timeout";
constexpr const char* kReasonQueryError = "query_error";
// Sample the per-site WARN: log a new outage episode's leading edge then every
// Nth within it. Under a sustained read outage at agentic fan-out (10k queries)
// an unsampled per-read WARN floods the log; the counter is the authoritative
// continuous signal, the log a sampled breadcrumb.
constexpr std::uint64_t kReadDegradeLogSample = 100;
// Quiet gap (seconds) after which the next degrade at a site is treated as a new
// outage EPISODE, re-logging its leading edge. Without this, process-lifetime
// sampling spends its one "1st" on the first-ever outage, so a second distinct
// outage (after recovery) stays silent until the next %N — its onset invisible
// (UP-6). The lifetime counter is never reset; this governs log fidelity only.
constexpr std::int64_t kDegradeEpisodeGapSecs = 60;

// Per-site degrade-WARN state: lifetime occurrence count + the last degrade's
// timestamp (for episode-boundary detection). One `static` instance per call
// site.
struct DegradeSampler {
    std::atomic<std::uint64_t> count{0};
    std::atomic<std::int64_t> last_ts{0};
};
struct DegradeLog {
    bool should_log;
    std::uint64_t occurrence;
};

// Parse a Postgres text-format integer cell into int64 (count(*) etc. are text on
// the wire). Mirrors the count_stale_agents from_chars pattern.
std::int64_t result_i64(const pg::PgResult& res, int row, int col) {
    const char* txt = PQgetvalue(res.get(), row, col);
    const auto len = static_cast<std::size_t>(PQgetlength(res.get(), row, col));
    std::int64_t v = 0;
    std::from_chars(txt, txt + len, v); // leaves v=0 on parse failure (count cells never fail)
    return v;
}

// Bump the read-degrade counter (always), advance the sampler, and decide whether
// this degrade should emit a sampled WARN: the leading edge of a new episode, or
// every Nth within one. The count/timestamp updates are two independent atomics,
// so under concurrent degrades at one site a benign duplicate leading-edge WARN
// is possible — acceptable for a log breadcrumb; the counter stays exact.
DegradeLog note_read_degrade(yuzu::MetricsRegistry* metrics, const char* reason,
                             DegradeSampler& s) {
    if (metrics)
        metrics->counter("yuzu_inventory_read_degrade_total",
                         {{"reason", reason}, {"source", "installed_software"}})
            .increment();
    const std::int64_t now = now_secs();
    const std::int64_t prev = s.last_ts.exchange(now, std::memory_order_relaxed);
    const std::uint64_t n = s.count.fetch_add(1, std::memory_order_relaxed) + 1;
    const bool new_episode = prev == 0 || (now - prev) > kDegradeEpisodeGapSecs;
    return {new_episode || (n % kReadDegradeLogSample) == 0, n};
}

namespace sc = software_catalog;

// Per-call-site degrade samplers for a bounded read (pool timeout / query error).
struct SiteSamplers {
    DegradeSampler pool;
    DegradeSampler query;
};

// Run one bounded SELECT in a transaction whose execution is capped by SET LOCAL
// statement_timeout (the count_stale_agents idiom): search-as-you-type reads must not run to
// the pool's 30 s default. `parse(const PgResult&)` maps the rows. nullopt on any degrade —
// pool timeout or query error, including the timeout itself — counted and sampled; the caller
// maps that to nullopt, never an empty page.
template <class Parse>
auto bounded_query(pg::PgPool& pool, yuzu::MetricsRegistry* metrics, const char* fn,
                   SiteSamplers& sm, const std::string& sql,
                   const std::vector<std::string>& params, Parse&& parse)
    -> std::optional<decltype(parse(std::declval<const pg::PgResult&>()))> {
    std::optional<decltype(parse(std::declval<const pg::PgResult&>()))> out;
    bool entered = false;
    std::string err;
    const bool ok = pool.with_txn_for(kQueryAcquireTimeout, [&](PGconn* c) -> bool {
        entered = true;
        pg::PgResult t = pg::exec_params(
            c,
            (std::string("SET LOCAL statement_timeout = '") +
             std::string(sc::kSearchStatementTimeout) + "'")
                .c_str(),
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
        out = parse(res);
        return true;
    });
    if (ok)
        return out;
    if (const auto d = note_read_degrade(metrics, entered ? kReasonQueryError : kReasonPoolTimeout,
                                         entered ? sm.query : sm.pool);
        d.should_log)
        spdlog::warn("SoftwareInventoryStore: {} degraded — {} (occurrence {})", fn,
                     entered ? err : pool.last_error(), d.occurrence);
    return std::nullopt;
}

// The comma-joined distinct non-empty values of one column/expression: the SINGLE definition
// of the list representation the catalogue stores (refresh) and the host view derives, so the
// q predicate matches the same text on both paths (F7).
std::string distinct_list(std::string_view col) {
    const std::string c(col);
    return "coalesce(string_agg(DISTINCT " + c + ", ',' ORDER BY " + c + ") FILTER (WHERE " + c +
           " <> ''), '')";
}

// SQL predicate fragment: `col` is an origin label (`via:<ecosystem>`, kOriginLabelPrefix). The
// prefix carries no LIKE metacharacter, so it needs no escape.
std::string is_origin_label(std::string_view col) {
    static_assert(kOriginLabelPrefix.find_first_of("%_\\") == std::string_view::npos);
    return std::string(col) + " LIKE '" + std::string(kOriginLabelPrefix) + "%'";
}

// The representative publisher of a group: a declared vendor over an origin label
// (`via:<ecosystem>`, product_normalize.hpp kOriginLabelPrefix), falling back to the plain max
// (a label, or '') when no row of the group has a vendor. The CASE excludes labels explicitly,
// so the result does not depend on the database collation (a plain max() could pick a label
// over a vendor wherever the label sorts last). The display column AND the
// catalogue `q` publisher arm both use this expression, so a search finds what is shown.
std::string representative_publisher(std::string_view col) {
    const std::string c(col);
    return "coalesce(nullif(max(CASE WHEN NOT (" + is_origin_label(c) + ") THEN " + c +
           " END), ''), max(" + c + "))";
}

// The search term the reads bind: invalid UTF-8 AND embedded NUL are scrubbed to U+FFFD BEFORE
// the clamp (U+FFFD is 3 bytes, so the clamp must come after), then the LIKE metacharacters are
// escaped. PG TEXT cannot hold a NUL and libpq's text-format bind truncates at the first one, so
// an unscrubbed NUL-first q would bind as "" and run unfiltered; an invalid byte is a PG 22021
// error (a false store degrade); an all-continuation prefix would clamp to "" and run unfiltered.
std::string search_term(std::string_view q) {
    std::string s = sanitize_utf8_strict(q);
    for (std::size_t pos = 0; (pos = s.find('\0', pos)) != std::string::npos; pos += 3)
        s.replace(pos, 1, "\xEF\xBF\xBD");
    return sc::like_escape(sc::clamp_utf8(s, sc::kSearchMaxBytes));
}

// q arm: a title-level ILIKE over four columns/expressions with ONE bind (`ph`) reused;
// ESCAPE '\' makes the like_escape'd term literal.
std::string q_arms(const std::string& ph, std::string_view name, std::string_view pub,
                   std::string_view eco, std::string_view src) {
    const std::string pat = " ILIKE '%' || " + ph + " || '%' ESCAPE '\\'";
    return " AND (" + std::string(name) + pat + " OR " + std::string(pub) + pat + " OR " +
           std::string(eco) + pat + " OR " + std::string(src) + pat + ")";
}


// The name predicate of the fleet lookups. exact: `col = $n`; prefix: a LIKE-escaped `col LIKE
// $n%`; contains: a literal ILIKE. Returns true when the predicate is scan-shaped and the caller
// must run it under the 5 s bound: contains always, and prefix too, because the btree on name
// serves a LIKE prefix only under the C collation; under a locale collation (en_US.UTF-8, the
// common default) it is a sequential scan of the whole table that the row LIMIT does not bound
// when few or no rows match (measured: parallel seq scan at 2M and 3M rows). Only exact is
// index-driven everywhere. `name` is parser-validated text (strict UTF-8, no NUL, <= 1024 bytes).
bool add_name_predicate(std::string& sql, std::vector<std::string>& params, int& p,
                        std::string_view col, const std::string& name, NameMatch m) {
    if (name.empty())
        return false;
    const std::string ph = "$" + std::to_string(++p);
    switch (m) {
    case NameMatch::kExact:
        sql += " AND " + std::string(col) + " = " + ph;
        params.push_back(name);
        return false;
    case NameMatch::kPrefix:
        sql += " AND " + std::string(col) + " LIKE " + ph + " ESCAPE '\\'";
        params.push_back(sc::like_escape(name) + "%");
        return true;
    case NameMatch::kContains:
        sql += " AND " + std::string(col) + " ILIKE '%' || " + ph + " || '%' ESCAPE '\\'";
        params.push_back(sc::like_escape(name));
        return true;
    }
    return false;
}

// `col = ANY($n::text[])` over a version set; the caller has already returned for an empty set.
void add_version_set(std::string& sql, std::vector<std::string>& params, int& p,
                     std::string_view col, const std::vector<std::string>& versions) {
    const std::vector<std::string_view> vs(versions.begin(), versions.end());
    sql += " AND " + std::string(col) + " = ANY($" + std::to_string(++p) + "::text[])";
    params.push_back(pg::to_text_array(vs));
}

// The row-status filter over the shared derivation (kRowStatusCaseSql, facet joined as `fs`, the
// report row as `st`). Returns true when a filter was added: the derived status is not indexable,
// so with no name the predicate walks the whole index and must run under the 5 s bound
// (status=disabled over 2M rows / 10,000 devices with no match, LIMIT 51: median 3.0 s on a
// 10-core host with 2 parallel workers, linear).
bool add_status_filter(std::string& sql, std::vector<std::string>& params, int& p,
                       const std::string& status) {
    if (status.empty())
        return false;
    sql += " AND (" + std::string(kRowStatusCaseSql) + ") = $" + std::to_string(++p);
    params.push_back(status);
    return true;
}

} // namespace

std::string SoftwareInventoryStore::canonical_hash(std::vector<SoftwareEntry> entries) {
    normalize(entries);
    // Blob contract v2 + extended tail: 12 fields always; the 4-field tail (slots 13-16:
    // install_location, attributes, package_id, source) is appended (all four)
    // ONLY when package_id or source is non-empty; slots 13-14 are written empty on this v2
    // path (see below); the v3 section hash is the one that carries them. A v2 agent's records
    // therefore hash to exactly the pre-extension bytes, so its stored content_hash keeps
    // matching (no permanent need_full loop). The agent side (the v3 writer's record_of /
    // v3_section_hash in agents/core/src/installed_software_v3.cpp) MUST mirror this rule;
    // parse_software_blob accepts both shapes. Fields 0x1F-separated, records 0x1E-
    // terminated.
    std::string canon;
    canon.reserve(entries.size() * 96);
    for (const auto& e : entries) {
        canon += e.name;
        canon += '\x1f';
        canon += e.version;
        canon += '\x1f';
        canon += e.publisher;
        canon += '\x1f';
        canon += e.install_date;
        canon += '\x1f';
        canon += e.kind;
        canon += '\x1f';
        canon += e.ecosystem;
        canon += '\x1f';
        canon += e.epoch;
        canon += '\x1f';
        canon += e.release;
        canon += '\x1f';
        canon += e.arch;
        canon += '\x1f';
        canon += e.signature_status;
        canon += '\x1f';
        canon += e.distro_id;
        canon += '\x1f';
        canon += e.distro_version;
        if (!e.package_id.empty() || !e.source.empty()) {
            // Slots 13-14 (install_location, attributes) are empty here: the v2 path neither
            // stores nor hashes them (#5186), so an agent that hashes real values gets
            // need_full until it speaks v3, where the section hash carries both.
            canon += "\x1f\x1f";
            canon += '\x1f';
            canon += e.package_id;
            canon += '\x1f';
            canon += e.source;
        }
        canon += '\x1e';
    }
    return sha256_hex(canon);
}

namespace {

// Section hash over an ALREADY normalised row set (see canonical_section_hash).
std::string section_hash_of_normalised(const std::vector<SoftwareEntry>& rows) {
    std::string canon;
    canon.reserve(rows.size() * 112);
    for (const auto& e : rows)
        append_section_record(canon, e);
    return sha256_hex(canon);
}

} // namespace

std::string SoftwareInventoryStore::canonical_section_hash(std::vector<SoftwareEntry> rows) {
    normalize(rows);
    return section_hash_of_normalised(rows);
}

std::string SoftwareInventoryStore::v3_report_hash(
    std::vector<std::pair<std::string, std::string>> facet_section_hashes) {
    // Byte-order sort by facet (std::string operator<): independent of any database collation,
    // which is why the held sections are read unsorted and ordered here.
    std::sort(facet_section_hashes.begin(), facet_section_hashes.end(),
              [](const auto& a, const auto& b) { return a.first < b.first; });
    std::string canon;
    for (const auto& [facet, hash] : facet_section_hashes) {
        canon += facet;
        canon += '\x1f';
        canon += hash;
        canon += '\x1e';
    }
    return "v3:" + sha256_hex(canon);
}

void SoftwareInventoryStore::derive_install_keys(SoftwareEntry& e) {
    e.install_type = std::string(install_type_for(e.source, e.ecosystem));
    e.install_scope = "machine"; // the collection is machine-scope only (ADR-0016 §8)

    // location_norm: ASCII-lower-cased, trailing path separators stripped ('' stays '').
    std::string loc = ascii_lower(e.install_location);
    while (!loc.empty() && (loc.back() == '/' || loc.back() == '\\'))
        loc.pop_back();

    e.identity_key = norm_key(e.name, e.publisher);
    e.identity_key += '\x1f';
    e.identity_key += e.version;
    e.identity_key += '\x1f';
    e.identity_key += e.arch;
    e.identity_key += '\x1f';
    e.identity_key += loc;

    std::string rec;
    rec.reserve(160);
    append_section_record(rec, e);
    e.instance_key = sha256_hex(rec);
}

namespace {

// identity_key is `K US version US arch US location`. The stem blanks the version segment so two
// versions of one install share it. A wire field never carries 0x1F, so the three trailing
// separators are the segment edges even when K (norm_key) itself holds one.
std::string identity_stem(const std::string& identity_key) {
    const std::size_t p3 = identity_key.rfind('\x1f');
    if (p3 == std::string::npos || p3 == 0)
        return identity_key;
    const std::size_t p2 = identity_key.rfind('\x1f', p3 - 1);
    if (p2 == std::string::npos || p2 == 0)
        return identity_key;
    const std::size_t p1 = identity_key.rfind('\x1f', p2 - 1);
    if (p1 == std::string::npos)
        return identity_key;
    return identity_key.substr(0, p1 + 1) + identity_key.substr(p2);
}

// The ledger's from/to text: `[epoch:]version[-release]`, non-empty parts only (`:` follows a
// non-empty epoch, `-` joins a release to a non-empty version), so a flatpak row (version '',
// the commit in release) reads as the commit alone.
std::string version_text(const SoftwareEntry& e) {
    std::string out;
    if (!e.epoch.empty()) {
        out += e.epoch;
        out += ':';
    }
    out += e.version;
    if (!e.release.empty()) {
        if (!e.version.empty())
            out += '-';
        out += e.release;
    }
    return out;
}

} // namespace

std::vector<SoftwareChange>
SoftwareInventoryStore::diff_changes(const std::vector<SoftwareEntry>& old_rows,
                                     const std::vector<SoftwareEntry>& new_rows) {
    std::set<std::string_view> old_keys;
    std::set<std::string_view> new_keys;
    for (const auto& e : old_rows)
        old_keys.insert(e.instance_key);
    for (const auto& e : new_rows)
        new_keys.insert(e.instance_key);

    struct Group {
        std::vector<const SoftwareEntry*> removed;
        std::vector<const SoftwareEntry*> added;
    };
    std::map<std::string, Group> groups; // by identity stem; iteration order = stem order
    for (const auto& e : old_rows) {
        if (!new_keys.contains(e.instance_key))
            groups[identity_stem(e.identity_key)].removed.push_back(&e);
    }
    for (const auto& e : new_rows) {
        if (!old_keys.contains(e.instance_key))
            groups[identity_stem(e.identity_key)].added.push_back(&e);
    }

    // A row's version is the (epoch, version, release) tuple: a release bump (a distro backport)
    // or an epoch bump is a real update even when the upstream version text is unchanged.
    const auto ver = [](const SoftwareEntry* e) {
        return std::tie(e->epoch, e->version, e->release);
    };
    const auto by_ver = [&](const SoftwareEntry* a, const SoftwareEntry* b) {
        return std::tuple_cat(ver(a), std::tie(a->instance_key)) <
               std::tuple_cat(ver(b), std::tie(b->instance_key));
    };
    const auto make = [](SoftwareChangeKind kind, const SoftwareEntry& e, std::string from,
                         std::string to) {
        return SoftwareChange{kind,         e.name,         e.publisher, e.identity_key,
                              e.instance_key, std::move(from), std::move(to)};
    };
    std::vector<SoftwareChange> out;
    for (auto& [stem, g] : groups) {
        std::sort(g.removed.begin(), g.removed.end(), by_ver);
        std::sort(g.added.begin(), g.added.end(), by_ver);
        // An equal tuple on both sides pairs first: the row churned (install_date, signature,
        // a publisher or location spelling that normalises equal) at the same version, so there is
        // no event. A publisher that changes the normalised vendor changes the stem instead.
        std::vector<const SoftwareEntry*> gone;
        std::vector<const SoftwareEntry*> came;
        std::size_t r = 0;
        std::size_t a = 0;
        while (r < g.removed.size() && a < g.added.size()) {
            if (ver(g.removed[r]) == ver(g.added[a])) {
                ++r;
                ++a;
            } else if (ver(g.removed[r]) < ver(g.added[a])) {
                gone.push_back(g.removed[r++]);
            } else {
                came.push_back(g.added[a++]);
            }
        }
        gone.insert(gone.end(), g.removed.begin() + static_cast<std::ptrdiff_t>(r),
                    g.removed.end());
        came.insert(came.end(), g.added.begin() + static_cast<std::ptrdiff_t>(a), g.added.end());
        // The rest pair k-th to k-th in tuple order; rows with an equal tuple are ordered by
        // instance_key, so which of them pairs does not depend on the input order.
        const std::size_t paired = std::min(gone.size(), came.size());
        for (std::size_t i = 0; i < paired; ++i)
            out.push_back(make(SoftwareChangeKind::kUpgrade, *came[i], version_text(*gone[i]),
                               version_text(*came[i])));
        for (std::size_t i = paired; i < gone.size(); ++i)
            out.push_back(make(SoftwareChangeKind::kRemove, *gone[i], version_text(*gone[i]), {}));
        for (std::size_t i = paired; i < came.size(); ++i)
            out.push_back(make(SoftwareChangeKind::kInstall, *came[i], {}, version_text(*came[i])));
    }
    return out;
}

std::string SoftwareInventoryStore::component_row_hash(const V3Component& c) {
    std::string rec;
    append_component_record(rec, c);
    return sha256_hex(rec);
}

std::string SoftwareInventoryStore::canonical_component_section_hash(std::vector<V3Component> rows) {
    normalize_components(rows);
    return component_hash_of_normalised(rows);
}

// Clock-guarded retention of the change ledger (docs/clock-guarded-retention.md, all seven parts
// through the shared helper). Recorded decisions, per store:
//  - part 6 (missing anchor) = Decline: ledger history is not regenerable, so a from-boot skewed
//    clock must not silently delete it (audit_store's answer, not ResultSetStore's);
//  - window 400 days in epoch SECONDS (observed_at); big_step_floor 1 day and implausibility_bound
//    1 day (observed_at is the replica's own clock, so a forward-skewed replica can stamp the
//    future: a row more than a day ahead is excluded from the would-wipe denominator); the
//    cutoff and anchor read Postgres now(), a different clock domain, accepted because the window
//    is 400 days (docs/clock-guarded-retention.md); min_plausible_reading year 2000;
//  - cap_per_pass 50,000 at an hourly tick; the scale arithmetic and its two knobs (cadence, cap)
//    are in the docs/clock-guarded-retention.md row for this store.
int SoftwareInventoryStore::run_retention_prune_changes() {
    if (!open_)
        return -1;
    const pg::ClockGuardedPruneSpec spec{
        .store_label = kStoreName,
        .target_table = "software_inventory_store.software_changes",
        .ts_column = "observed_at",
        .now_expr = "(EXTRACT(EPOCH FROM now()))::bigint",
        .meta_table = "software_inventory_store.retention_meta",
        .anchor_key = "changes_prune_anchor",
        .settled_key = "changes_prune_settled",
        .facts_key = "changes_prune_facts",
        .advisory_lock_key = "hashtext('software_inventory_store:changes_prune')",
        .retention_window = kChangesRetentionSeconds,
        .big_step_floor = 86'400,
        .implausibility_bound = 86'400,
        .min_plausible_reading = 946'684'800,
        .cap_per_pass = kChangesPruneCapPerPass,
        .missing_anchor = pg::MissingAnchorPolicy::Decline,
    };
    const auto r = pg::run_clock_guarded_prune(pool_, spec, kIngestAcquireTimeout);
    return r.error ? -1 : r.deleted;
}

void SoftwareInventoryStore::note_read_shed() const noexcept {
    if (!metrics_)
        return;
    try {
        metrics_
            ->counter("yuzu_inventory_read_degrade_total",
                      {{"reason", "admission_full"}, {"source", "installed_software"}})
            .increment();
    } catch (...) { // a metrics fault must never turn a clean refusal into a crash
    }
}

SoftwareInventoryStore::SoftwareInventoryStore(pg::PgPool& pool) : pool_(pool) {
    auto lease = pool_.acquire();
    if (!lease) {
        spdlog::error("SoftwareInventoryStore: no database connection at construction ({}) — "
                      "software inventory persistence disabled",
                      pool_.last_error());
        return;
    }
    if (!pg::PgMigrationRunner::run(lease.get(), kStoreName, migrations())) {
        spdlog::error("SoftwareInventoryStore: schema migration failed — software inventory "
                      "persistence disabled");
        return;
    }

    // Post-migration projection check (postgres-store-playbook "Runner guards"; ApiTokenStore
    // is the reference shape). run() skips any migration whose id is at or below the stored
    // high-water mark, so a schema_meta stamped by a different binary can leave a column
    // missing while run() still reports success. One LIMIT 0 SELECT per table, over every
    // column the runtime uses, touches no rows and fails the store closed here, not as
    // `undefined column` on whichever request runs first. Keep each list equal to its
    // table's columns: the projection test renames every column away in turn and fails if
    // one is missing here. Column presence only: types, defaults and the keys ON CONFLICT
    // relies on are invisible to a projection.
    struct Projection {
        const char* table;
        const char* columns;
    };
    static constexpr Projection kProjections[] = {
        {"installed_software",
         "agent_id, name, version, publisher, install_date, kind, ecosystem, epoch, release, "
         "arch, signature_status, distro_id, distro_version, package_id, source, install_id, "
         "install_type, install_scope, install_location, identity_key, instance_key, purl, "
         "attributes"},
        {"inventory_state", "agent_id, source, content_hash, first_seen, last_seen"},
        {"software_facet_state",
         "agent_id, facet, status, token, section_hash, enabled, last_confirmed_at, duration_ms, "
         "bytes_read, updated_at"},
        {"software_changes",
         "change_id, agent_id, facet, kind, name, publisher, identity_key, instance_key, "
         "from_version, to_version, observed_at"},
        {"software_components",
         "agent_id, kind, path_hash, path, name, version, version_source, size, mtime, "
         "anchor_app, row_hash, first_seen"},
        {"retention_meta", "key, value"},
        {"catalog_rollup",
         "name, grain, kind, ecosystem, source, publisher, device_count, version_count, "
         "unsigned_count, ecosystems, kinds, sources, newest_version, row_count"},
        {"component_rollup", "kind, name, instances, devices, devices_unconfirmed"},
        {"component_rollup_meta", "id, refreshed_at"},
        {"version_rollup", "name, version, device_count"},
        {"title_triples", "name, publisher, ecosystem, device_count"},
        {"catalog_rollup_meta",
         "id, refreshed_at, total_titles, total_devices, total_publishers, total_installs, "
         "installs_windows, installs_macos, installs_linux, installs_other, current_installs, "
         "current_total, current_titles, sprawl_titles, rpm_total, rpm_unsigned"},
    };
    for (const auto& p : kProjections) {
        const std::string sql = std::string("SELECT ") + p.columns +
                                " FROM software_inventory_store." + p.table + " LIMIT 0";
        pg::PgResult probe = pg::exec_params(lease.get(), sql.c_str(), std::vector<std::string>{});
        if (probe.status() != PGRES_TUPLES_OK) {
            spdlog::error("SoftwareInventoryStore: post-migration schema projection check failed "
                          "on {} — an expected column is missing (hypothesis: a skipped or "
                          "partial migration; could also be a dropped connection or other "
                          "transient failure) — software inventory persistence disabled: {}",
                          p.table, PQresultErrorMessage(probe.get()));
            return;
        }
    }
    open_ = true;
}

InventoryIngestOutcome SoftwareInventoryStore::apply_installed_software(
    std::string_view agent_id, std::string_view claimed_hash,
    std::optional<std::vector<SoftwareEntry>> rows, [[maybe_unused]] std::int64_t collected_at) {
    if (!open_ || agent_id.empty())
        return InventoryIngestOutcome::kError;

    // last_seen / first_seen are the SERVER receipt time, NOT the agent-supplied
    // collected_at. The stale-agents freshness gauge compares last_seen against
    // `server_now − 2d` (server.cpp), so both sides of that comparison must be on
    // ONE clock; trusting collected_at let a future-skewed or hostile agent pin
    // last_seen ahead of now so it never counted as stale — hiding a dark endpoint
    // (#1685, ADR-0016 Update 2026-06-27). collected_at stays in the ingest
    // contract (proto-carried) but no longer drives any persisted timestamp;
    // migration v3 clamps pre-fix rows whose last_seen was stamped into the future.
    const std::int64_t ts = now_secs();

    // ── Hash-only report: compare against the stored (server-recomputed) hash ──
    if (!rows.has_value()) {
        auto lease = pool_.try_acquire_for(kIngestAcquireTimeout);
        if (!lease) {
            spdlog::warn("SoftwareInventoryStore: hash-only ingest skipped for agent={}, no "
                         "connection ({})",
                         agent_id, pool_.last_error());
            return InventoryIngestOutcome::kError;
        }
        pg::PgResult res = pg::exec_params(
            lease.get(),
            "SELECT content_hash FROM software_inventory_store.inventory_state "
            "WHERE agent_id = $1 AND source = $2",
            std::vector<std::string>{std::string(agent_id), kSourceInstalledSoftware});
        if (res.status() != PGRES_TUPLES_OK) {
            spdlog::warn("SoftwareInventoryStore: hash lookup failed for agent={}: {}", agent_id,
                         PQerrorMessage(lease.get()));
            return InventoryIngestOutcome::kError;
        }
        if (PQntuples(res.get()) == 0)
            return InventoryIngestOutcome::kNeedFull; // cold cache: nothing to match
        const std::string stored = PQgetvalue(res.get(), 0, 0);
        if (stored != std::string(claimed_hash))
            return InventoryIngestOutcome::kNeedFull; // drifted: ask for the full list
        // Match — bump last_seen only (RETURNING carries the result, #1033).
        pg::PgResult upd = pg::exec_params(
            lease.get(),
            "UPDATE software_inventory_store.inventory_state SET last_seen = $3::bigint "
            "WHERE agent_id = $1 AND source = $2 RETURNING agent_id",
            std::vector<std::string>{std::string(agent_id), kSourceInstalledSoftware,
                                     std::to_string(ts)});
        if (upd.status() != PGRES_TUPLES_OK) {
            spdlog::warn("SoftwareInventoryStore: last_seen bump failed for agent={}: {}", agent_id,
                         PQerrorMessage(lease.get()));
            return InventoryIngestOutcome::kError;
        }
        return InventoryIngestOutcome::kTouched;
    }

    // ── Full payload: recompute the hash from the rows, replace atomically ─────
    // Move out of the by-value optional — no copy of the (up to kMaxEntries) rows.
    std::vector<SoftwareEntry> entries = std::move(*rows);
    normalize(entries);
    const std::string server_hash = SoftwareInventoryStore::canonical_hash(entries);
    for (auto& e : entries)
        derive_install_keys(e); // outside the txn: pure CPU, no connection held
    const std::string agent_id_s{agent_id};

    const bool ok = pool_.with_txn_for(kIngestAcquireTimeout, [&](PGconn* c) -> bool {
        // Serialise concurrent full-replaces for THIS agent. Without it, two
        // in-flight fulls for one agent_id under READ COMMITTED interleave: txn B's
        // DELETE cannot see txn A's freshly-inserted rows, so A's and B's rows both
        // survive and the parent content_hash matches neither (governance UP-IN2/3,
        // reachable when a slow ingest outlives the agent's 30s client deadline and
        // the scheduler retries). The lock is transaction-scoped (auto-released at
        // COMMIT/ROLLBACK); distinct agents hash to distinct keys, so steady-state
        // contention is nil. hashtextextended() gives a native 64-bit key (vs the
        // 32-bit hashtext) so cross-agent false contention is negligible (gov fjarvis
        // LOW); correctness never depended on it (the DELETE+INSERT is agent-scoped).
        //
        // Blocking (not try_) on purpose: same-agent contention is the rare
        // post-restart-retry case; the loser WAITS for the winner to commit, then
        // does its own clean replace → outcome="stored", no alert noise. A
        // try-lock would return kError on benign contention and trip
        // YuzuInventorySustainedIngestErrors (gov Gate-8 advisor — the error/alert
        // taxonomy is sre's gate, out of scope for this round). The wait is
        // transaction-scoped + bounded by the pool's statement_timeout; a distinct
        // "contended" outcome label is the right pool-hygiene follow-up.
        // The key namespace is explained at kAgentLockSql.
        pg::PgResult lk = pg::exec_params(c, kAgentLockSql, std::vector<std::string>{agent_id_s});
        if (lk.status() != PGRES_TUPLES_OK)
            return false;
        pg::PgResult del = pg::exec_params(
            c, "DELETE FROM software_inventory_store.installed_software WHERE agent_id = $1",
            std::vector<std::string>{agent_id_s});
        if (del.status() != PGRES_COMMAND_OK)
            return false;
        // Batched insert (#1664), shared with the v3 path: see insert_entries. Skipped for a
        // legitimate empty inventory: the DELETE above already cleared the rows.
        if (!entries.empty() && !insert_entries(c, agent_id_s, entries))
            return false;
        // A v2 full report supersedes any v3 state: drop the agent's facet rows so v2 rows and
        // facet state never describe the same agent at once (and a later v3 contact starts from
        // the v2 transition).
        pg::PgResult fs = pg::exec_params(
            c, "DELETE FROM software_inventory_store.software_facet_state WHERE agent_id = $1",
            std::vector<std::string>{agent_id_s});
        if (fs.status() != PGRES_COMMAND_OK)
            return false;
        // Upsert parent: $4 seeds first_seen on insert; on conflict keep
        // first_seen, refresh content_hash + last_seen.
        pg::PgResult par = pg::exec_params(
            c,
            "INSERT INTO software_inventory_store.inventory_state "
            "(agent_id, source, content_hash, first_seen, last_seen) "
            "VALUES ($1, $2, $3, $4::bigint, $4::bigint) "
            "ON CONFLICT (agent_id, source) DO UPDATE SET "
            "  content_hash = EXCLUDED.content_hash, last_seen = EXCLUDED.last_seen "
            "RETURNING agent_id",
            std::vector<std::string>{agent_id_s, kSourceInstalledSoftware, server_hash,
                                     std::to_string(ts)});
        return par.status() == PGRES_TUPLES_OK;
    });
    if (!ok) {
        spdlog::warn("SoftwareInventoryStore: full ingest transaction failed for agent={}",
                     agent_id);
        return InventoryIngestOutcome::kError;
    }
    return InventoryIngestOutcome::kStored;
}

std::vector<V3SectionResult>
SoftwareInventoryStore::apply_installed_software_v3(std::string_view agent_id, V3Report report) {
    using O = V3SectionOutcome;
    const std::size_t n = report.sections.size();
    std::vector<V3SectionResult> results(n); // outcome defaults to kError
    for (std::size_t i = 0; i < n; ++i)
        results[i].facet = report.sections[i].facet;

    // What each section needs, decided without the database. A refused section is answered
    // here; the rest are prepared (normalised, hashed, keys derived) OUTSIDE the transaction so
    // no pooled connection is held for pure CPU.
    struct Prepared {
        std::vector<SoftwareEntry> rows;      // installed_software full rows / delta `+` rows
        std::vector<V3Component> comps;       // component section records, sorted + unique
        std::vector<std::string> removals;    // delta: the unique `-` hashes
        std::string section_hash;             // full: recomputed from the rows; delta: `expect`
        bool collision{false};                // component PK (kind, path) used twice: a defect
    };
    std::vector<Prepared> prep(n);
    const auto is_component = [&](std::size_t i) {
        return report.sections[i].facet == kComponentsFacet;
    };
    bool any_work = false;  // some section is not refused
    bool any_write = false; // some section is not refused, not a delta and not a collision
    for (std::size_t i = 0; i < n; ++i) {
        auto& sec = report.sections[i];
        if (sec.refusal != V3Refusal::kNone) {
            results[i].outcome = O::kRejected;
            continue;
        }
        any_work = true;
        auto& p = prep[i];
        const bool delta = sec.status == V3Status::kDelta;
        if (delta) {
            p.removals = std::move(sec.deletions);
            std::sort(p.removals.begin(), p.removals.end());
            p.removals.erase(std::unique(p.removals.begin(), p.removals.end()), p.removals.end());
            p.section_hash = sec.expect;
        }
        if (!v3_status_carries_rows(sec.status))
            continue;
        if (is_component(i)) {
            p.comps = std::move(sec.components);
            normalize_components(p.comps);
            std::set<std::pair<std::string_view, std::string_view>> keys;
            for (const auto& k : p.comps) {
                if (!keys.emplace(k.kind, k.path).second)
                    p.collision = true;
            }
            if (!delta)
                p.section_hash = component_hash_of_normalised(p.comps);
        } else {
            p.rows = std::move(sec.rows);
            normalize(p.rows);
            if (!delta)
                p.section_hash = section_hash_of_normalised(p.rows);
            for (auto& e : p.rows) {
                derive_install_keys(e);
                e.purl = compose_purl(e); // v3 path only: a v2 row keeps '' (see SoftwareEntry)
            }
        }
    }

    // A delta needs a held base and a colliding section is a mismatch: neither writes, so neither
    // may cost a v2 device its rows through the first-call transition below.
    for (std::size_t i = 0; i < n; ++i) {
        any_write = any_write || (report.sections[i].refusal == V3Refusal::kNone &&
                                  report.sections[i].status != V3Status::kDelta &&
                                  !prep[i].collision);
    }

    const auto all_unrefused_error = [&] {
        for (std::size_t i = 0; i < n; ++i) {
            if (report.sections[i].refusal == V3Refusal::kNone)
                results[i].outcome = O::kError;
        }
    };
    if (!open_ || agent_id.empty()) {
        all_unrefused_error();
        return results;
    }
    if (!any_work)
        return results; // every section was refused: nothing to apply, the nacks say so

    const std::string agent_id_s{agent_id};
    const std::int64_t ts = now_secs();
    const std::string ts_s = std::to_string(ts);
    std::vector<O> done(n, O::kError);
    ChangeCounts change_counts{}; // indexed by SoftwareChangeKind, committed only

    const bool ok = pool_.with_txn_for(kIngestAcquireTimeout, [&](PGconn* c) -> bool {
        std::fill(done.begin(), done.end(), O::kError);
        change_counts.fill(0);
        const auto fail = [&](const char* what) {
            spdlog::warn("SoftwareInventoryStore: v3 ingest {} failed for agent={}: {}", what,
                         agent_id, PQerrorMessage(c));
            return false;
        };
        const auto exec_ok = [&](const char* sql) {
            return pg::exec_params(c, sql, std::vector<std::string>{}).status() ==
                   PGRES_COMMAND_OK;
        };
        // The SAME per-agent advisory lock as the v2 replace (kAgentLockSql; blocking rationale
        // at the v2 site): a v2 full and a v3 call for one agent serialise.
        pg::PgResult lk = pg::exec_params(c, kAgentLockSql, std::vector<std::string>{agent_id_s});
        if (lk.status() != PGRES_TUPLES_OK)
            return fail("lock");

        pg::PgResult st =
            pg::exec_params(c,
                            "SELECT content_hash FROM software_inventory_store.inventory_state "
                            "WHERE agent_id = $1 AND source = $2",
                            std::vector<std::string>{agent_id_s, kSourceInstalledSoftware});
        if (st.status() != PGRES_TUPLES_OK)
            return fail("state read");
        const bool was_v3 = PQntuples(st.get()) > 0 &&
                            std::string_view(PQgetvalue(st.get(), 0, 0)).starts_with("v3:");

        // First v3 call that applies a section: no pre-existing row may outlive the switch,
        // because from here on a section replaces only its own facet's rows. The facet state goes
        // with them, so a stale held facet cannot stay in the report hash for ever. A call made
        // only of delta, refused and colliding sections changes nothing here: a delta needs a
        // held base, which a non-v3 agent has none of, and a collision is answered mismatch
        // without a write.
        if (!was_v3 && any_write) {
            pg::PgResult del = pg::exec_params(
                c, "DELETE FROM software_inventory_store.installed_software WHERE agent_id = $1",
                std::vector<std::string>{agent_id_s});
            if (del.status() != PGRES_COMMAND_OK)
                return fail("transition delete");
            pg::PgResult stale =
                pg::exec_params(c,
                                "DELETE FROM software_inventory_store.software_facet_state "
                                "WHERE agent_id = $1",
                                std::vector<std::string>{agent_id_s});
            if (stale.status() != PGRES_COMMAND_OK)
                return fail("transition facet delete");
            pg::PgResult comps =
                pg::exec_params(c,
                                "DELETE FROM software_inventory_store.software_components "
                                "WHERE agent_id = $1",
                                std::vector<std::string>{agent_id_s});
            if (comps.status() != PGRES_COMMAND_OK)
                return fail("transition component delete");
        }

        // What the server holds per facet BEFORE this call: a delta is judged against it and a
        // full section's baseline rule reads it. A non-v3 agent holds nothing (see above).
        struct Held {
            std::string status;
            std::string section_hash;
        };
        std::map<std::string, Held> held;
        if (was_v3) {
            pg::PgResult hr = pg::exec_params(
                c,
                "SELECT facet, status, section_hash "
                "FROM software_inventory_store.software_facet_state WHERE agent_id = $1",
                std::vector<std::string>{agent_id_s});
            if (hr.status() != PGRES_TUPLES_OK)
                return fail("facet read");
            for (int r = 0; r < PQntuples(hr.get()); ++r)
                held[PQgetvalue(hr.get(), r, 0)] = {PQgetvalue(hr.get(), r, 1),
                                                    PQgetvalue(hr.get(), r, 2)};
        }

        // facet_state for a section whose rows were applied (full or delta).
        const auto put_applied_state = [&](const V3Section& sec, const std::string& section_hash) {
            pg::PgResult up = pg::exec_params(
                c,
                "INSERT INTO software_inventory_store.software_facet_state "
                "(agent_id, facet, status, token, section_hash, enabled, "
                " last_confirmed_at, duration_ms, bytes_read, updated_at) "
                "VALUES ($1, $2, $3, $4, $5, TRUE, $6::bigint, $7::bigint, $8::bigint, "
                "$6::bigint) "
                "ON CONFLICT (agent_id, facet) DO UPDATE SET "
                " status = EXCLUDED.status, token = EXCLUDED.token, "
                " section_hash = EXCLUDED.section_hash, enabled = TRUE, "
                " last_confirmed_at = EXCLUDED.last_confirmed_at, "
                " duration_ms = EXCLUDED.duration_ms, bytes_read = EXCLUDED.bytes_read, "
                " updated_at = EXCLUDED.updated_at",
                std::vector<std::string>{agent_id_s, sec.facet,
                                         std::string(v3_status_name(sec.status)), sec.token,
                                         section_hash, ts_s, std::to_string(sec.duration_ms),
                                         std::to_string(sec.bytes_read)});
            return up.status() == PGRES_COMMAND_OK;
        };

        // The ledger rows of one section: ONE unnest() statement (the insert_entries shape).
        // Counts are added to the commit-time totals by the caller on success.
        const auto write_ledger = [&](const std::string& facet,
                                      const std::vector<SoftwareChange>& changes) {
            if (changes.empty())
                return true;
            std::vector<std::string_view> cols[7];
            for (const auto& ch : changes) {
                cols[0].emplace_back(software_change_kind_name(ch.kind));
                cols[1].emplace_back(ch.name);
                cols[2].emplace_back(ch.publisher);
                cols[3].emplace_back(ch.identity_key);
                cols[4].emplace_back(ch.instance_key);
                cols[5].emplace_back(ch.from_version);
                cols[6].emplace_back(ch.to_version);
            }
            std::vector<std::string> params{agent_id_s, facet, ts_s};
            for (const auto& col : cols)
                params.push_back(pg::to_text_array(col));
            pg::PgResult ins = pg::exec_params(
                c,
                "INSERT INTO software_inventory_store.software_changes "
                "(agent_id, facet, kind, name, publisher, identity_key, instance_key, "
                " from_version, to_version, observed_at) "
                "SELECT $1, $2, t.kind, t.name, t.publisher, t.ik, t.ink, t.fv, t.tv, $3::bigint "
                "FROM unnest($4::text[], $5::text[], $6::text[], $7::text[], $8::text[], "
                "            $9::text[], $10::text[]) AS t(kind, name, publisher, ik, ink, fv, tv)",
                params);
            return ins.status() == PGRES_COMMAND_OK;
        };

        enum class Step { kApplied, kMismatch, kFail };

        // An installed_software full or delta section, already inside its savepoint.
        const auto apply_rows = [&](std::size_t i, const Held* prior,
                                    ChangeCounts& counts) -> Step {
            const auto& sec = report.sections[i];
            auto& p = prep[i];
            std::vector<SoftwareEntry> old_rows;
            bool ledger = true;
            if (sec.status == V3Status::kDelta) {
                // The `-` set is ONE statement (#1664 pattern), never a per-row loop. The rows it
                // returns must be exactly the unique hashes named: fewer means the agent's base
                // is not what the server holds, whatever the hashes said.
                if (!p.removals.empty()) {
                    std::vector<std::string_view> keys(p.removals.begin(), p.removals.end());
                    pg::PgResult del = pg::exec_params(
                        c,
                        "DELETE FROM software_inventory_store.installed_software "
                        "WHERE agent_id = $1 AND source = $2 AND instance_key = ANY($3::text[]) "
                        "RETURNING name, publisher, epoch, version, release, identity_key, "
                        "instance_key",
                        std::vector<std::string>{agent_id_s, sec.facet, pg::to_text_array(keys)});
                    if (del.status() != PGRES_TUPLES_OK)
                        return Step::kFail;
                    if (static_cast<std::size_t>(PQntuples(del.get())) != p.removals.size())
                        return Step::kMismatch;
                    for (int r = 0; r < PQntuples(del.get()); ++r) {
                        SoftwareEntry e;
                        e.name = PQgetvalue(del.get(), r, 0);
                        e.publisher = PQgetvalue(del.get(), r, 1);
                        e.epoch = PQgetvalue(del.get(), r, 2);
                        e.version = PQgetvalue(del.get(), r, 3);
                        e.release = PQgetvalue(del.get(), r, 4);
                        e.identity_key = PQgetvalue(del.get(), r, 5);
                        e.instance_key = PQgetvalue(del.get(), r, 6);
                        old_rows.push_back(std::move(e));
                    }
                }
                if (!p.rows.empty()) {
                    std::string state;
                    if (!insert_entries(c, agent_id_s, p.rows, &state))
                        return state == "23505" ? Step::kMismatch : Step::kFail;
                }
                // Verify: the facet as the table now holds it must hash to what the agent holds.
                std::vector<SoftwareEntry> now_rows;
                if (!read_facet_rows(c, agent_id_s, sec.facet, now_rows))
                    return Step::kFail;
                // The per-call cap bounds one call's records, not what deltas accumulate: a facet
                // that would hold more than the cap after the apply is refused like a full one.
                if (now_rows.size() > kV3MaxRows)
                    return Step::kMismatch;
                normalize(now_rows);
                if (section_hash_of_normalised(now_rows) != sec.expect)
                    return Step::kMismatch;
            } else {
                // BASELINE (rows written, no ledger rows) unless the server holds this facet's
                // rows: a facet_state row with a section hash, not switched off, whose rows hash
                // to it (checked below). A status-only
                // section can create a facet_state row for a facet that never held rows (empty
                // hash), and one arriving over a `disabled` facet clears the hash (below), so
                // neither makes the next full a diff. A status-only section over a held facet
                // leaves its rows in place, so that full is diffed against them.
                ledger = prior != nullptr && !prior->section_hash.empty() &&
                         prior->status != "disabled";
                if (ledger) {
                    if (!read_facet_rows(c, agent_id_s, sec.facet, old_rows))
                        return Step::kFail;
                    for (const auto& e : old_rows) {
                        if (e.instance_key.empty()) { // cannot happen: the transition wipes v2 rows
                            spdlog::warn("SoftwareInventoryStore: agent={} facet={} holds a keyless "
                                         "row; this section is applied without ledger rows",
                                         agent_id, sec.facet);
                            ledger = false;
                            break;
                        }
                    }
                }
                // The held rows must be the rows the held hash describes. No product path parts
                // them (every writer is transactional under the agent lock), but an out-of-band
                // DELETE or a partial-table restore would, and diffing against what is left would
                // write a phantom `install` for every missing row: baseline instead.
                if (ledger) {
                    normalize(old_rows); // a no-op on the set: stored rows are unique per instance
                    if (section_hash_of_normalised(old_rows) != prior->section_hash) {
                        spdlog::warn("SoftwareInventoryStore: agent={} facet={} stored rows do not "
                                     "hash to the held section hash; this section is applied "
                                     "without ledger rows",
                                     agent_id, sec.facet);
                        ledger = false;
                    }
                }
                pg::PgResult del = pg::exec_params(
                    c,
                    "DELETE FROM software_inventory_store.installed_software "
                    "WHERE agent_id = $1 AND source = $2",
                    std::vector<std::string>{agent_id_s, sec.facet});
                if (del.status() != PGRES_COMMAND_OK)
                    return Step::kFail;
                if (!p.rows.empty() && !insert_entries(c, agent_id_s, p.rows))
                    return Step::kFail;
            }
            if (ledger) {
                const auto changes = diff_changes(old_rows, p.rows);
                if (!write_ledger(sec.facet, changes))
                    return Step::kFail;
                for (const auto& ch : changes)
                    ++counts[static_cast<std::size_t>(ch.kind)];
            }
            return put_applied_state(sec, p.section_hash) ? Step::kApplied : Step::kFail;
        };

        // A components full or delta section, already inside its savepoint. Components
        // are current-state: a row a section drops is hard-deleted, no history row.
        const auto apply_components = [&](std::size_t i) -> Step {
            const auto& sec = report.sections[i];
            auto& p = prep[i];
            if (sec.status == V3Status::kDelta) {
                if (!p.removals.empty()) {
                    std::vector<std::string_view> keys(p.removals.begin(), p.removals.end());
                    pg::PgResult del = pg::exec_params(
                        c,
                        "DELETE FROM software_inventory_store.software_components "
                        "WHERE agent_id = $1 AND row_hash = ANY($2::text[]) RETURNING row_hash",
                        std::vector<std::string>{agent_id_s, pg::to_text_array(keys)});
                    if (del.status() != PGRES_TUPLES_OK)
                        return Step::kFail;
                    if (static_cast<std::size_t>(PQntuples(del.get())) != p.removals.size())
                        return Step::kMismatch;
                }
            } else {
                pg::PgResult del = pg::exec_params(
                    c,
                    "DELETE FROM software_inventory_store.software_components "
                    "WHERE agent_id = $1",
                    std::vector<std::string>{agent_id_s});
                if (del.status() != PGRES_COMMAND_OK)
                    return Step::kFail;
            }
            if (!p.comps.empty()) {
                std::string state;
                if (!insert_components(c, agent_id_s, p.comps, ts, &state))
                    return state == "23505" ? Step::kMismatch : Step::kFail;
            }
            if (sec.status == V3Status::kDelta) {
                std::vector<V3Component> now_rows;
                if (!read_components(c, agent_id_s, now_rows))
                    return Step::kFail;
                if (now_rows.size() > kV3MaxComponents) // as for installed rows, above
                    return Step::kMismatch;
                normalize_components(now_rows);
                if (component_hash_of_normalised(now_rows) != sec.expect)
                    return Step::kMismatch;
            }
            return put_applied_state(sec, p.section_hash) ? Step::kApplied : Step::kFail;
        };

        // The sections, in wire order. Each full/delta section runs in its own SAVEPOINT so a
        // section that does not verify is undone alone; any SQL fault still aborts the call.
        bool wrote = false;
        for (std::size_t i = 0; i < n; ++i) {
            const auto& sec = report.sections[i];
            if (sec.refusal != V3Refusal::kNone)
                continue;
            const bool delta = sec.status == V3Status::kDelta;

            if (!v3_status_carries_rows(sec.status)) {
                // Status-only: rows and last_confirmed_at are left alone, as is section_hash --
                // except over a `disabled` facet, whose hash is cleared so the next full is a
                // baseline and a delta is answered with a full request. Nothing was confirmed this
                // cycle.
                pg::PgResult up = pg::exec_params(
                    c,
                    "INSERT INTO software_inventory_store.software_facet_state "
                    "(agent_id, facet, status, token, enabled, duration_ms, bytes_read, "
                    " updated_at) "
                    "VALUES ($1, $2, $3, $4, $5::boolean, $6::bigint, $7::bigint, $8::bigint) "
                    "ON CONFLICT (agent_id, facet) DO UPDATE SET "
                    " status = EXCLUDED.status, token = EXCLUDED.token, "
                    " enabled = EXCLUDED.enabled, duration_ms = EXCLUDED.duration_ms, "
                    " bytes_read = EXCLUDED.bytes_read, updated_at = EXCLUDED.updated_at, "
                    " section_hash = CASE WHEN software_facet_state.status = 'disabled' "
                    "                     THEN '' ELSE software_facet_state.section_hash END",
                    std::vector<std::string>{agent_id_s, sec.facet,
                                             std::string(v3_status_name(sec.status)), sec.token,
                                             sec.status == V3Status::kDisabled ? "false" : "true",
                                             std::to_string(sec.duration_ms),
                                             std::to_string(sec.bytes_read), ts_s});
                if (up.status() != PGRES_COMMAND_OK)
                    return fail("facet upsert");
                done[i] = O::kStatusOnly;
                wrote = true;
                continue;
            }

            const auto it = held.find(sec.facet);
            const Held* prior = it == held.end() ? nullptr : &it->second;
            // A delta applies only on top of the exact base the server holds: a held full|delta
            // section whose hash is the delta's base. Anything else asks for a full section.
            if (delta && (prior == nullptr || (prior->status != "full" && prior->status != "delta") ||
                          prior->section_hash.empty() || prior->section_hash != sec.base)) {
                done[i] = O::kNeedFull;
                continue;
            }
            if (prep[i].collision) { // a producer defect (a repeated component path), no DB needed
                done[i] = O::kMismatch;
                continue;
            }

            // One constant name: each savepoint is released before the next section starts.
            if (!exec_ok("SAVEPOINT sec"))
                return fail("savepoint");
            ChangeCounts counts{};
            const Step step = is_component(i) ? apply_components(i) : apply_rows(i, prior, counts);
            if (step == Step::kFail)
                return fail("section apply");
            if (step == Step::kMismatch) {
                if (!exec_ok("ROLLBACK TO SAVEPOINT sec"))
                    return fail("savepoint rollback");
                done[i] = O::kMismatch;
            } else {
                for (std::size_t k = 0; k < counts.size(); ++k)
                    change_counts[k] += counts[k];
                done[i] = O::kStored;
                wrote = true;
            }
            if (!exec_ok("RELEASE SAVEPOINT sec"))
                return fail("savepoint release");
        }

        if (wrote) {
            // The report hash is recomputed from the table, never from this call's sections, so a
            // first contact split over several calls converges after the last of them. Only held
            // sections count: a full/delta status with a section hash.
            pg::PgResult hr = pg::exec_params(
                c,
                "SELECT facet, section_hash FROM software_inventory_store.software_facet_state "
                "WHERE agent_id = $1 AND status IN ('full', 'delta') AND section_hash <> ''",
                std::vector<std::string>{agent_id_s});
            if (hr.status() != PGRES_TUPLES_OK)
                return fail("report hash read");
            std::vector<std::pair<std::string, std::string>> pairs;
            for (int r = 0; r < PQntuples(hr.get()); ++r)
                pairs.emplace_back(PQgetvalue(hr.get(), r, 0), PQgetvalue(hr.get(), r, 1));
            const std::string report_hash = v3_report_hash(std::move(pairs));
            pg::PgResult par = pg::exec_params(
                c,
                "INSERT INTO software_inventory_store.inventory_state "
                "(agent_id, source, content_hash, first_seen, last_seen) "
                "VALUES ($1, $2, $3, $4::bigint, $4::bigint) "
                "ON CONFLICT (agent_id, source) DO UPDATE SET "
                "  content_hash = EXCLUDED.content_hash, last_seen = EXCLUDED.last_seen "
                "RETURNING agent_id",
                std::vector<std::string>{agent_id_s, kSourceInstalledSoftware, report_hash, ts_s});
            if (par.status() != PGRES_TUPLES_OK)
                return fail("state upsert");
        }
        return true;
    });

    if (!ok) {
        all_unrefused_error(); // nothing of this call was applied; every section is re-asked
        return results;
    }
    if (metrics_) {
        for (std::size_t k = 0; k < change_counts.size(); ++k) {
            if (change_counts[k] > 0)
                metrics_
                    ->counter("yuzu_software_changes_total",
                              {{"kind", std::string(software_change_kind_name(
                                            static_cast<SoftwareChangeKind>(k)))}})
                    .increment(static_cast<double>(change_counts[k]));
        }
    }
    // Sampled: an agent whose delta keeps failing to verify would otherwise log every cycle.
    static std::atomic<std::uint64_t> mismatch_seen{0};
    for (std::size_t i = 0; i < n; ++i) {
        if (report.sections[i].refusal != V3Refusal::kNone)
            continue;
        results[i].outcome = done[i];
        if (done[i] == O::kMismatch &&
            mismatch_seen.fetch_add(1, std::memory_order_relaxed) % kReadDegradeLogSample == 0) {
            spdlog::warn("SoftwareInventoryStore: agent={} sent a '{}' {} section that did not "
                         "verify (a `-` naming a row not held, a key collision, a repeated "
                         "component (kind, path), a cap breach, or a hash other than its "
                         "expect); rolled back, asking for a full section",
                         agent_id, results[i].facet,
                         std::string(v3_status_name(report.sections[i].status)));
        }
    }
    return results;
}

std::optional<std::int64_t> SoftwareInventoryStore::source_last_seen(std::string_view agent_id,
                                                                     std::string_view source) {
    // AUTHORITATIVE read (ADR-0016 §7): a degrade returns nullopt, never a silent 0.
    if (!open_) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonStoreNotOpen, sampler); d.should_log)
            spdlog::warn("SoftwareInventoryStore: source_last_seen degraded — store not open "
                         "(occurrence {})",
                         d.occurrence);
        return std::nullopt;
    }
    if (agent_id.empty() || source.empty())
        return 0;
    auto lease = pool_.try_acquire_for(kQueryAcquireTimeout);
    if (!lease) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonPoolTimeout, sampler); d.should_log)
            spdlog::warn("SoftwareInventoryStore: source_last_seen degraded — no connection ({}) "
                         "(occurrence {})",
                         pool_.last_error(), d.occurrence);
        return std::nullopt;
    }
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "SELECT last_seen FROM software_inventory_store.inventory_state "
        "WHERE agent_id = $1 AND source = $2",
        std::vector<std::string>{std::string(agent_id), std::string(source)});
    if (!res.ok()) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonQueryError, sampler); d.should_log)
            spdlog::warn("SoftwareInventoryStore: source_last_seen degraded — query failed: {} "
                         "(occurrence {})",
                         PQresultErrorMessage(res.get()), d.occurrence);
        return std::nullopt;
    }
    if (PQntuples(res.get()) == 0)
        return 0;
    return std::strtoll(PQgetvalue(res.get(), 0, 0), nullptr, 10);
}

std::optional<std::unordered_map<std::string, std::int64_t>>
SoftwareInventoryStore::source_last_seen_bulk(std::string_view source,
                                              const std::vector<std::string>& agent_ids) {
    // AUTHORITATIVE read (ADR-0016 §7): a degrade returns nullopt, never a silent empty map.
    if (!open_) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonStoreNotOpen, sampler); d.should_log)
            spdlog::warn("SoftwareInventoryStore: source_last_seen_bulk degraded — store not open "
                         "(occurrence {})",
                         d.occurrence);
        return std::nullopt;
    }
    std::unordered_map<std::string, std::int64_t> out;
    if (source.empty() || agent_ids.empty())
        return out;
    auto lease = pool_.try_acquire_for(kQueryAcquireTimeout);
    if (!lease) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonPoolTimeout, sampler); d.should_log)
            spdlog::warn("SoftwareInventoryStore: source_last_seen_bulk degraded — no connection "
                         "({}) (occurrence {})",
                         pool_.last_error(), d.occurrence);
        return std::nullopt;
    }
    const std::vector<std::string_view> ids(agent_ids.begin(), agent_ids.end());
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "SELECT agent_id, last_seen FROM software_inventory_store.inventory_state "
        "WHERE source = $1 AND agent_id = ANY($2::text[])",
        std::vector<std::string>{std::string(source), pg::to_text_array(ids)});
    if (!res.ok()) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonQueryError, sampler); d.should_log)
            spdlog::warn("SoftwareInventoryStore: source_last_seen_bulk degraded — query failed: "
                         "{} (occurrence {})",
                         PQresultErrorMessage(res.get()), d.occurrence);
        return std::nullopt;
    }
    const int rows = PQntuples(res.get());
    for (int i = 0; i < rows; ++i)
        out.emplace(PQgetvalue(res.get(), i, 0), std::strtoll(PQgetvalue(res.get(), i, 1), nullptr, 10));
    return out;
}

std::optional<std::vector<SoftwareEntry>>
SoftwareInventoryStore::get_agent_software(std::string_view agent_id) {
    // AUTHORITATIVE read (ADR-0016 §7): a degrade returns nullopt, never a silent
    // empty. !open_ / no-lease / query-error are degrades; an empty agent_id is a
    // precondition miss (genuine empty, not a degrade).
    if (!open_) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonStoreNotOpen, sampler); d.should_log)
            spdlog::warn("SoftwareInventoryStore: get_agent_software degraded — store not open "
                         "(occurrence {})",
                         d.occurrence);
        return std::nullopt;
    }
    std::vector<SoftwareEntry> out;
    if (agent_id.empty())
        return out;
    auto lease = pool_.try_acquire_for(kQueryAcquireTimeout);
    if (!lease) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonPoolTimeout, sampler); d.should_log)
            spdlog::warn("SoftwareInventoryStore: get_agent_software degraded — no connection ({}) "
                         "(occurrence {})",
                         pool_.last_error(), d.occurrence);
        return std::nullopt;
    }
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "SELECT name, version, publisher, install_date, kind, ecosystem, epoch, release, "
        "arch, signature_status, distro_id, distro_version, package_id, source, "
        "install_type, install_location "
        "FROM software_inventory_store.installed_software "
        "WHERE agent_id = $1 ORDER BY name, version LIMIT $2::bigint",
        std::vector<std::string>{std::string(agent_id), std::to_string(kFleetQueryRowCap)});
    if (res.status() != PGRES_TUPLES_OK) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonQueryError, sampler); d.should_log)
            spdlog::warn("SoftwareInventoryStore: get_agent_software degraded — query failed: {} "
                         "(occurrence {})",
                         PQerrorMessage(lease.get()), d.occurrence);
        return std::nullopt;
    }
    const int n = PQntuples(res.get());
    out.reserve(static_cast<std::size_t>(n));
    for (int i = 0; i < n; ++i) {
        SoftwareEntry e;
        e.name = PQgetvalue(res.get(), i, 0);
        e.version = PQgetvalue(res.get(), i, 1);
        e.publisher = PQgetvalue(res.get(), i, 2);
        e.install_date = PQgetvalue(res.get(), i, 3);
        e.kind = PQgetvalue(res.get(), i, 4);
        e.ecosystem = PQgetvalue(res.get(), i, 5);
        e.epoch = PQgetvalue(res.get(), i, 6);
        e.release = PQgetvalue(res.get(), i, 7);
        e.arch = PQgetvalue(res.get(), i, 8);
        e.signature_status = PQgetvalue(res.get(), i, 9);
        e.distro_id = PQgetvalue(res.get(), i, 10);
        e.distro_version = PQgetvalue(res.get(), i, 11);
        e.package_id = PQgetvalue(res.get(), i, 12);
        e.source = PQgetvalue(res.get(), i, 13);
        e.install_type = PQgetvalue(res.get(), i, 14);
        e.install_location = PQgetvalue(res.get(), i, 15);
        out.push_back(std::move(e));
    }
    return out;
}

std::string SoftwareInventoryStore::query_software_purl_predicate_sql(int param) {
    // `purl <> ''` is stated so the partial index qualifies for every plan, generic ones too.
    return " AND i.purl = $" + std::to_string(param) + " AND i.purl <> ''";
}

std::string SoftwareInventoryStore::find_by_purl_sql() {
    // `purl <> ''` is stated so the partial index qualifies for every plan, generic ones too.
    return "SELECT agent_id, name, version, ecosystem, purl, install_id "
           "FROM software_inventory_store.installed_software "
           "WHERE purl = $1 AND purl <> '' ORDER BY agent_id, install_id LIMIT $2::bigint";
}

std::optional<std::vector<SoftwareFleetRow>>
SoftwareInventoryStore::find_by_purl(std::string_view purl, int limit) {
    // AUTHORITATIVE read (ADR-0016 §7): nullopt on a degrade, never a silent empty. An empty
    // purl is a precondition miss (rows with no purl all store ''), not a degrade: empty value.
    if (!open_) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonStoreNotOpen, sampler); d.should_log)
            spdlog::warn("SoftwareInventoryStore: find_by_purl degraded — store not open "
                         "(occurrence {})",
                         d.occurrence);
        return std::nullopt;
    }
    std::vector<SoftwareFleetRow> out;
    if (purl.empty())
        return out;
    if (limit <= 0)
        limit = 100;
    limit = std::min(limit, kFleetQueryRowCap);
    auto lease = pool_.try_acquire_for(kQueryAcquireTimeout);
    if (!lease) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonPoolTimeout, sampler); d.should_log)
            spdlog::warn("SoftwareInventoryStore: find_by_purl degraded — no connection ({}) "
                         "(occurrence {})",
                         pool_.last_error(), d.occurrence);
        return std::nullopt;
    }
    pg::PgResult res = pg::exec_params(
        lease.get(), find_by_purl_sql().c_str(),
        std::vector<std::string>{std::string(purl), std::to_string(limit)});
    if (res.status() != PGRES_TUPLES_OK) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonQueryError, sampler); d.should_log)
            spdlog::warn("SoftwareInventoryStore: find_by_purl degraded — query failed: {} "
                         "(occurrence {})",
                         PQerrorMessage(lease.get()), d.occurrence);
        return std::nullopt;
    }
    const int n = PQntuples(res.get());
    out.reserve(static_cast<std::size_t>(n));
    for (int i = 0; i < n; ++i) {
        SoftwareFleetRow row;
        row.agent_id = PQgetvalue(res.get(), i, 0);
        row.entry.name = PQgetvalue(res.get(), i, 1);
        row.entry.version = PQgetvalue(res.get(), i, 2);
        row.entry.ecosystem = PQgetvalue(res.get(), i, 3);
        row.entry.purl = PQgetvalue(res.get(), i, 4);
        row.install_id = std::strtoll(PQgetvalue(res.get(), i, 5), nullptr, 10);
        out.push_back(std::move(row));
    }
    return out;
}

std::optional<std::vector<SoftwareFleetRow>>
SoftwareInventoryStore::query_software(const SoftwareFleetQuery& q) {
    // AUTHORITATIVE read (ADR-0016 §7): a store/pool/query failure returns nullopt
    // (degraded), never a silent empty — a fleet vuln query must not read a PG hiccup
    // as "installed nowhere". An empty value = genuinely no matches.
    if (!open_) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonStoreNotOpen, sampler); d.should_log)
            spdlog::warn("SoftwareInventoryStore: query_software degraded — store not open "
                         "(occurrence {})",
                         d.occurrence);
        return std::nullopt;
    }
    // ADR-0033 present-empty rule: an empty scope set is deny-all -> an empty VALUE with no
    // SQL (nullopt means "unfiltered" and is the only thing that selects the whole fleet).
    if ((q.agent_ids && q.agent_ids->empty()) || (q.versions && q.versions->empty()))
        return std::vector<SoftwareFleetRow>{};
    // limit is clamped silently — callers page until an EMPTY page, never a short one.
    int limit = q.limit > 0 ? q.limit : 1000;
    if (limit > kFleetQueryRowCap)
        limit = kFleetQueryRowCap;

    std::string sql =
        "SELECT i.agent_id, i.name, i.version, i.publisher, i.install_date, i.kind, i.ecosystem, "
        "i.epoch, i.release, i.arch, i.signature_status, i.distro_id, i.distro_version, "
        "i.package_id, i.source, i.install_id, i.install_type, i.install_scope, "
        "i.install_location, i.instance_key, fs.status, fs.enabled, fs.last_confirmed_at, i.purl, "
        "NOT " YUZU_SW_DEVICE_FRESH_SQL " "
        "FROM software_inventory_store.installed_software i "
        "LEFT JOIN software_inventory_store.software_facet_state fs "
        "ON fs.agent_id = i.agent_id AND fs.facet = i.source " YUZU_SW_DEVICE_STATE_JOIN_SQL
        " WHERE 1=1";
    std::vector<std::string> params;
    int p = 0;
    if (!q.agent_id.empty()) {
        sql += " AND i.agent_id = $" + std::to_string(++p);
        params.push_back(q.agent_id);
    }
    bool scan_shaped = add_name_predicate(sql, params, p, "i.name", q.name, q.match);
    if (!q.q.empty()) {
        // One bind reused across the four columns (software_catalog's idiom). The term is
        // clamped and LIKE-escaped, so `%`/`_` in q are literal characters, not wildcards.
        // Known ceiling: four seq-scan ILIKEs — fine to ~50k rows, bounded by a 5 s statement
        // timeout below; add a pg_trgm GIN (CREATE EXTENSION is an operator decision) when the
        // fleet passes that.
        const std::string ph = "$" + std::to_string(++p);
        sql += q_arms(ph, "i.name", "i.publisher", "i.ecosystem", "i.source");
        params.push_back(search_term(q.q));
        scan_shaped = true;
    }
    if (!q.kind.empty()) {
        sql += " AND i.kind = $" + std::to_string(++p);
        params.push_back(q.kind);
    }
    if (!q.ecosystem.empty()) {
        sql += " AND i.ecosystem = $" + std::to_string(++p);
        params.push_back(q.ecosystem);
    }
    if (!q.source.empty()) {
        sql += " AND i.source = $" + std::to_string(++p);
        params.push_back(q.source);
    }
    if (!q.purl.empty()) {
        sql += query_software_purl_predicate_sql(++p);
        params.push_back(q.purl);
    }
    if (q.version) {
        // Present (even "") is an exact bucket; nullopt = any version.
        sql += " AND i.version = $" + std::to_string(++p);
        params.push_back(*q.version);
    }
    if (q.versions)
        add_version_set(sql, params, p, "i.version", *q.versions);
    if (add_status_filter(sql, params, p, q.status))
        scan_shaped = true;
    if (q.agent_ids) {
        // Scope push-down: filter in SQL so the last returned row IS the keyset cursor.
        std::vector<std::string_view> ids(q.agent_ids->begin(), q.agent_ids->end());
        sql += " AND i.agent_id = ANY($" + std::to_string(++p) + "::text[])";
        params.push_back(pg::to_text_array(ids));
    }
    if (q.after) {
        // Row-value keyset over the stable sort tuple. install_id alone would reorder on
        // every full replace (DELETE + INSERT), so it is only the tiebreak.
        const int a = p + 1;
        sql += " AND (i.name, i.agent_id, i.install_id) > ($" + std::to_string(a) + ", $" +
               std::to_string(a + 1) + ", $" + std::to_string(a + 2) + "::bigint)";
        p += 3;
        params.push_back(q.after->name);
        params.push_back(q.after->agent_id);
        params.push_back(std::to_string(q.after->install_id));
    }
    sql += " ORDER BY i.name, i.agent_id, i.install_id LIMIT $" + std::to_string(++p) + "::bigint";
    params.push_back(std::to_string(limit));
    if (q.skip > 0) {
        sql += " OFFSET $" + std::to_string(++p) + "::bigint";
        params.push_back(std::to_string(q.skip));
    }

    auto parse = [](const pg::PgResult& res) {
        std::vector<SoftwareFleetRow> out;
        const int n = PQntuples(res.get());
        out.reserve(static_cast<std::size_t>(n));
        for (int i = 0; i < n; ++i) {
            SoftwareFleetRow row;
            row.agent_id = PQgetvalue(res.get(), i, 0);
            row.entry.name = PQgetvalue(res.get(), i, 1);
            row.entry.version = PQgetvalue(res.get(), i, 2);
            row.entry.publisher = PQgetvalue(res.get(), i, 3);
            row.entry.install_date = PQgetvalue(res.get(), i, 4);
            row.entry.kind = PQgetvalue(res.get(), i, 5);
            row.entry.ecosystem = PQgetvalue(res.get(), i, 6);
            row.entry.epoch = PQgetvalue(res.get(), i, 7);
            row.entry.release = PQgetvalue(res.get(), i, 8);
            row.entry.arch = PQgetvalue(res.get(), i, 9);
            row.entry.signature_status = PQgetvalue(res.get(), i, 10);
            row.entry.distro_id = PQgetvalue(res.get(), i, 11);
            row.entry.distro_version = PQgetvalue(res.get(), i, 12);
            row.entry.package_id = PQgetvalue(res.get(), i, 13);
            row.entry.source = PQgetvalue(res.get(), i, 14);
            row.install_id = result_i64(res, i, 15);
            row.entry.install_type = PQgetvalue(res.get(), i, 16);
            row.entry.install_scope = PQgetvalue(res.get(), i, 17);
            row.entry.install_location = PQgetvalue(res.get(), i, 18);
            row.entry.instance_key = PQgetvalue(res.get(), i, 19);
            // LEFT JOIN: no state row -> NULL cells -> status '' / enabled TRUE / never confirmed.
            if (!PQgetisnull(res.get(), i, 20))
                row.facet_status = PQgetvalue(res.get(), i, 20);
            row.facet_enabled = PQgetisnull(res.get(), i, 21) ||
                                std::string_view(PQgetvalue(res.get(), i, 21)) == "t";
            row.last_confirmed_at = PQgetisnull(res.get(), i, 22) ? 0 : result_i64(res, i, 22);
            row.entry.purl = PQgetvalue(res.get(), i, 23);
            row.device_stale = std::string_view(PQgetvalue(res.get(), i, 24)) == "t";
            out.push_back(std::move(row));
        }
        return out;
    };

    if (scan_shaped) {
        // The shapes whose cost the name index does not bound (q, match=contains, match=prefix
        // under a locale collation, a status filter) run under the 5 s statement bound and
        // degrade to the audited 503, never to a pool lease held to the 30 s pool default. The
        // reads below keep the bare lease: exact-name and agent_id/scope reads are index-driven,
        // and so is a purl filter (installed_software_purl_idx; it does not set scan_shaped);
        // a kind, ecosystem, source or exact version filter with no name is a filtered walk under
        // ORDER BY name, bounded only by the pool's 30 s statement_timeout (pre-existing shape,
        // unchanged by this change; version without a name is new but takes the same path).
        static SiteSamplers samplers;
        return bounded_query(pool_, metrics_, "query_software", samplers, sql, params, parse);
    }

    auto lease = pool_.try_acquire_for(kQueryAcquireTimeout);
    if (!lease) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonPoolTimeout, sampler); d.should_log)
            spdlog::warn("SoftwareInventoryStore: query_software degraded — no connection ({}) "
                         "(occurrence {})",
                         pool_.last_error(), d.occurrence);
        return std::nullopt;
    }
    pg::PgResult res = pg::exec_params(lease.get(), sql.c_str(), params);
    if (res.status() != PGRES_TUPLES_OK) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonQueryError, sampler); d.should_log)
            spdlog::warn("SoftwareInventoryStore: query_software degraded — query failed: {} "
                         "(occurrence {})",
                         PQerrorMessage(lease.get()), d.occurrence);
        return std::nullopt;
    }
    return parse(res);
}

namespace {

// STEP 1 of both name-pattern reads: the DISTINCT package names that match the curated
// patterns, from ONE of two sources chosen INSIDE the statement (so the decision and the data
// share a snapshot):
//   * the hourly catalogue rollup (`catalog_rollup`, title grain: one row per distinct name)
//     when it is FRESH - `refreshed_at > 0`, at most kCatalogueFreshSeconds old on the DB
//     clock, AND `total_titles > 0` (written by the same refresh UPDATE, so one snapshot): a
//     catalogue refreshed over an empty fleet is never "fresh", or for up to an hour after first
//     boot it would answer an authoritative empty set while agents enrol (the live skip-scan
//     over a just-empty table is cheap). Cost scales with distinct titles (about 0.5-3.3 s for the summary, 7 ms-1.9 s for a drill, at 30k-1.03M
//     names), but a name first
//     reported since the last refresh is not listed until the next one;
//   * otherwise (never built, or stale) a recursive skip-scan of the EXISTING
//     installed_software_name_idx - one index probe per distinct name, never a scan of every
//     installed row - which is always current but costs ~28-36 us per distinct name (it passes
//     the 5 s bound at ~140,000-180,000 distinct names, host and load dependent; that read is then a
//     bounded 503).
// Each source is gated by `meta.fresh` through an uncorrelated one-time filter, so the
// source not chosen is never executed (pinned by the [pg] EXPLAIN test). Step 2 joins the
// matched names back to the LIVE installed_software rows, so counts and versions for a listed
// name are always current. The match first compares the leading kNamePatternLeadChars characters (a
// LITERAL, so the join stays hashable) of each name with the rule's lead (cheap equality), then applies the LIKE, folding ASCII only
// (lower(... COLLATE "C")) - the SAME rule as crypto_library::classify's ascii_lower, so the SQL
// and the C++ classifier agree on which names belong to a family. `$1` = patterns, `$2` =
// labels when `with_label` (then `$3` = leads), else `$2` = leads. Yields CTE `mn` =
// (name[, label]) and CTE `meta` (refreshed_at, fresh); `kNamesAsOfExpr` reads the source.
std::string matched_names_cte(bool with_label) {
    const std::string meta_tbl = "software_inventory_store.catalog_rollup_meta";
    std::string sql =
        "WITH RECURSIVE meta(refreshed_at, fresh) AS ("
        "SELECT r, (r > 0 AND t > 0 AND extract(epoch FROM now()) - r BETWEEN -" +
        std::to_string(kCatalogueFutureSkewSeconds) + " AND " +
        std::to_string(kCatalogueFreshSeconds) +
        ") FROM (SELECT coalesce((SELECT m.refreshed_at FROM " + meta_tbl +
        " m WHERE m.id = 1), 0) AS r, coalesce((SELECT m.total_titles FROM " + meta_tbl +
        " m WHERE m.id = 1), 0) AS t) x), "
        "live(name) AS ("
        "(SELECT i.name FROM software_inventory_store.installed_software i "
        "WHERE NOT (SELECT fresh FROM meta) ORDER BY i.name LIMIT 1) "
        "UNION ALL "
        "SELECT (SELECT i.name FROM software_inventory_store.installed_software i "
        "WHERE i.name > live.name ORDER BY i.name LIMIT 1) FROM live "
        "WHERE live.name IS NOT NULL), "
        "dn(name) AS ("
        "SELECT c.name FROM software_inventory_store.catalog_rollup c WHERE c.grain = " +
        std::to_string(sc::kGrainTitle) +
        " AND (SELECT fresh FROM meta) "
        "UNION ALL SELECT live.name FROM live WHERE live.name IS NOT NULL), "
        "mn AS MATERIALIZED (";
    if (with_label)
        sql += "SELECT DISTINCT dn.name, p.label FROM dn "
               "JOIN unnest($1::text[], $2::text[], $3::text[]) AS p(pat, label, lead) ";
    else
        sql += "SELECT DISTINCT dn.name FROM dn "
               "JOIN unnest($1::text[], $2::text[]) AS p(pat, lead) ";
    sql += "ON lower(left(dn.name, " + std::to_string(kNamePatternLeadChars) +
           ") COLLATE \"C\") = p.lead "
           "AND lower(dn.name COLLATE \"C\") LIKE p.pat ESCAPE '\\' WHERE dn.name IS NOT NULL) ";
    return sql;
}

// The source of the names, from the statement's own `meta` CTE: the catalogue's refreshed_at
// when step 1 used it (always > 0 then), else 0 = the names were read live.
constexpr const char* kNamesAsOfExpr =
    "(SELECT CASE WHEN meta.fresh THEN meta.refreshed_at ELSE 0 END FROM meta)";

// Parse a one-dimensional Postgres text[] literal ({a,"b c",NULL}): quoted elements honour
// \" and \\ escapes; an unquoted NULL is skipped. Malformed input yields what parsed so far.
std::vector<std::string> parse_pg_text_array(std::string_view in) {
    std::vector<std::string> out;
    if (in.size() < 2 || in.front() != '{' || in.back() != '}')
        return out;
    in = in.substr(1, in.size() - 2);
    std::size_t i = 0;
    while (i < in.size()) {
        std::string elem;
        bool quoted = false;
        if (in[i] == '"') {
            quoted = true;
            ++i;
            while (i < in.size() && in[i] != '"') {
                if (in[i] == '\\' && i + 1 < in.size())
                    ++i;
                elem.push_back(in[i++]);
            }
            ++i; // closing quote
        } else {
            while (i < in.size() && in[i] != ',')
                elem.push_back(in[i++]);
        }
        if (quoted || elem != "NULL")
            out.push_back(std::move(elem));
        if (i < in.size() && in[i] == ',')
            ++i;
    }
    return out;
}

} // namespace

std::vector<std::string> SoftwareInventoryStore::parse_name_array_for_test(std::string_view text) {
    return parse_pg_text_array(text);
}

std::string SoftwareInventoryStore::name_pattern_matched_names_sql() {
    return matched_names_cte(/*with_label=*/false) + "SELECT name FROM mn";
}

std::pair<std::string, std::vector<std::string>>
SoftwareInventoryStore::name_pattern_rollup_sql(const NamePatternQuery& q) {
    const std::vector<std::string_view> pats(q.patterns.begin(), q.patterns.end());
    const std::vector<std::string_view> labs(q.labels.begin(), q.labels.end());
    const std::vector<std::string_view> leads(q.leads.begin(), q.leads.end());
    std::vector<std::string> params{pg::to_text_array(pats), pg::to_text_array(labs),
                                    pg::to_text_array(leads)};
    int p = 3;
    // Step 2: the matched names (step 1) joined back to the rows by EXACT name - served by
    // installed_software_name_idx - then the scope and every filter, then the grouping.
    std::string sql =
        matched_names_cte(/*with_label=*/true) +
        "SELECT grouping(j.label, j.version, j.ecosystem) AS g, j.label, j.version, "
        "j.ecosystem, count(DISTINCT j.agent_id), "
        "(array_agg(DISTINCT j.name))[1:" +
        std::to_string(kNamePatternNamesPerRow + 1) + "], "; // one past the cap: names_truncated
    // Coverage denominator in the SAME statement (one snapshot): the numerator and the
    // denominator can never straddle an ingest, so with-library <= reporting always holds.
    std::string reporting = "(SELECT count(*) FROM software_inventory_store.inventory_state r "
                            "WHERE r.source = $" +
                            std::to_string(++p);
    params.push_back(kSourceInstalledSoftware);
    std::string where = " WHERE 1=1";
    if (q.ecosystem) {
        where += " AND j.ecosystem = $" + std::to_string(++p);
        params.push_back(*q.ecosystem);
    }
    if (q.agent_ids) {
        // Scope pushed before the GROUP BY: a count can never include an out-of-scope device.
        const std::vector<std::string_view> ids(q.agent_ids->begin(), q.agent_ids->end());
        where += " AND j.agent_id = ANY($" + std::to_string(++p) + "::text[])";
        reporting += " AND r.agent_id = ANY($" + std::to_string(p) + "::text[])";
        params.push_back(pg::to_text_array(ids));
    }
    reporting += ") AS reporting, ";
    reporting += kNamesAsOfExpr;
    reporting += " AS names_as_of ";
    // OFFSET 0 fences the name-driven join: without it the planner can drive from a scan of
    // installed_software with the scope filter and ignore the matched names (2.1 s vs ~0.8 s
    // at 15M rows); the scope and ecosystem filters apply outside the fence, before GROUP BY.
    sql += reporting + "FROM (SELECT mn.label, mn.name, s.agent_id, s.version, s.ecosystem "
                       "FROM mn JOIN software_inventory_store.installed_software s "
                       "ON s.name = mn.name OFFSET 0) j" +
           where;
    // g: 0 = a (label, version, ecosystem) bucket, 3 = a per-label total, 7 = the grand total.
    // Totals sort first so the row limit can only ever cut version buckets.
    std::vector<std::string> distinct_labels = q.labels;
    std::ranges::sort(distinct_labels);
    distinct_labels.erase(std::ranges::unique(distinct_labels).begin(), distinct_labels.end());
    const std::size_t limit = static_cast<std::size_t>(kNamePatternRollupRowCap) + 1 +
                              distinct_labels.size() + 1;
    sql += " GROUP BY GROUPING SETS ((j.label, j.version, j.ecosystem), (j.label), ()) "
           "ORDER BY g DESC, count(DISTINCT j.agent_id) DESC, j.label, j.version, j.ecosystem "
           "LIMIT $" +
           std::to_string(++p) + "::bigint";
    params.push_back(std::to_string(limit));

    return {std::move(sql), std::move(params)};
}

std::optional<NamePatternRollup>
SoftwareInventoryStore::software_name_pattern_rollup(const NamePatternQuery& q) {
    // AUTHORITATIVE read (ADR-0016 §7): any fault is nullopt, never a silent empty.
    if (!open_) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonStoreNotOpen, sampler); d.should_log)
            spdlog::warn("SoftwareInventoryStore: software_name_pattern_rollup degraded — store "
                         "not open (occurrence {})",
                         d.occurrence);
        return std::nullopt;
    }
    // A size mismatch is a caller bug: surface it as a degrade rather than guess a pairing.
    if (q.patterns.size() != q.labels.size() || q.patterns.size() != q.leads.size())
        return std::nullopt;
    if (!std::ranges::all_of(q.leads, [](const std::string& l) { return l.size() == kNamePatternLeadChars; }))
        return std::nullopt; // the SQL compares a LITERAL-length prefix (kNamePatternLeadChars)
    // ADR-0033 present-empty rule: deny-all -> empty value, no SQL (names_as_of 0: nothing was
    // read). No patterns = nothing to match.
    if (q.patterns.empty() || (q.agent_ids && q.agent_ids->empty()))
        return NamePatternRollup{};

    auto [sql, params] = name_pattern_rollup_sql(q);

    auto parse = [](const pg::PgResult& res) {
        NamePatternRollup out;
        const int n = PQntuples(res.get());
        for (int i = 0; i < n; ++i) {
            const auto g = result_i64(res, i, 0);
            const auto count = result_i64(res, i, 4);
            out.reporting_agents = result_i64(res, i, 6);
            out.names_as_of = result_i64(res, i, 7);
            if (g == 7) {
                out.total_devices = count;
            } else if (g == 3) {
                out.label_counts.push_back({PQgetvalue(res.get(), i, 1), count});
            } else if (out.rows.size() >= static_cast<std::size_t>(kNamePatternRollupRowCap)) {
                out.truncated = true; // one past the cap: drop it, say so
            } else {
                NamePatternRollupRow row;
                row.label = PQgetvalue(res.get(), i, 1);
                row.version = PQgetvalue(res.get(), i, 2);
                row.ecosystem = PQgetvalue(res.get(), i, 3);
                row.device_count = count;
                row.names = parse_pg_text_array(PQgetvalue(res.get(), i, 5));
                if (row.names.size() > static_cast<std::size_t>(kNamePatternNamesPerRow)) {
                    row.names.resize(static_cast<std::size_t>(kNamePatternNamesPerRow));
                    row.names_truncated = true; // one past the cap: drop it, say so
                }
                out.rows.push_back(std::move(row));
            }
        }
        return out;
    };
    static SiteSamplers samplers;
    return bounded_query(pool_, metrics_, "software_name_pattern_rollup", samplers, sql, params,
                         parse);
}

std::pair<std::string, std::vector<std::string>>
SoftwareInventoryStore::name_pattern_devices_sql(const NamePatternDevicesQuery& q) {
    const int limit = std::clamp(q.limit, 1, kNamePatternPageMax);

    const std::vector<std::string_view> pats(q.patterns.begin(), q.patterns.end());
    const std::vector<std::string_view> leads(q.leads.begin(), q.leads.end());
    std::vector<std::string> params{pg::to_text_array(pats), pg::to_text_array(leads)};
    int p = 2;
    // Step 1 resolves the family's distinct names (catalogue when fresh, else live skip-scan);
    // step 2 joins them back to the LIVE rows by EXACT name (index-served) and sorts that small
    // set - a family nobody carries is an empty join, not a walk of every installed row. The
    // page is LEFT JOINed onto a one-row set so an empty page still reports `names_as_of` in
    // the same statement. (A `name = ANY(ARRAY(subquery))` form lets the
    // planner drive from agent_idx for a confined scope and filter 1.5M rows - measured 2.3 s -
    // so the join is deliberate. OFFSET 0 fences it: without it the planner walks
    // installed_software_agent_idx for a scope holding none of the family's devices and filters
    // ~10M rows, 9.4 s against 17 ms at 15M rows; the version, ecosystem and scope filters
    // apply outside the fence.)
    // The KEYSET predicate sits INSIDE the fence (review #6056): it is a pure row filter (the
    // outer ORDER BY/LIMIT alone decide the order), so its placement cannot change a page, and
    // inside it is evaluated in the name-index scan itself, so a later page no longer reads the
    // rows of every matched name that earlier pages already passed (measured: index rows read
    // halve at mid-walk). It does NOT make a page O(limit): a page still reads every remaining
    // row of each matched name, so a full walk stays roughly quadratic in rows per name.
    std::string outer = " WHERE 1=1";
    if (q.version) {
        // Present (even "") is an exact bucket; nullopt = any version.
        outer += " AND s.version = $" + std::to_string(++p);
        params.push_back(*q.version);
    }
    if (q.ecosystem) {
        outer += " AND s.ecosystem = $" + std::to_string(++p);
        params.push_back(*q.ecosystem);
    }
    if (q.agent_ids) {
        const std::vector<std::string_view> ids(q.agent_ids->begin(), q.agent_ids->end());
        outer += " AND s.agent_id = ANY($" + std::to_string(++p) + "::text[])";
        params.push_back(pg::to_text_array(ids));
    }
    std::string inner_keyset; // numbered after the outer filters, bound in the same order
    if (q.after) {
        const int a = p + 1;
        inner_keyset = " WHERE (s0.agent_id, s0.name, s0.install_id) > ($" + std::to_string(a) +
                       ", $" + std::to_string(a + 1) + ", $" + std::to_string(a + 2) + "::bigint)";
        p += 3;
        params.push_back(q.after->agent_id);
        params.push_back(q.after->name);
        params.push_back(std::to_string(q.after->install_id));
    }
    std::string sql = matched_names_cte(/*with_label=*/false) + "SELECT " + std::string(kNamesAsOfExpr) +
          " AS names_as_of, r.agent_id, r.name, r.version, r.release, r.ecosystem, "
          "r.kind, r.install_id FROM (SELECT 1) one LEFT JOIN ("
          "SELECT s.agent_id, s.name, s.version, s.release, s.ecosystem, s.kind, "
          "s.install_id "
          "FROM (SELECT s0.* FROM mn JOIN "
          "software_inventory_store.installed_software s0 ON s0.name = mn.name" +
          inner_keyset + " OFFSET 0) s" + outer;
    // limit + 1: the extra row only proves another page exists and is never returned.
    sql += " ORDER BY s.agent_id, s.name, s.install_id LIMIT $" + std::to_string(++p) +
           "::bigint) r ON true ORDER BY r.agent_id, r.name, r.install_id";
    params.push_back(std::to_string(limit + 1));

    return {std::move(sql), std::move(params)};
}

std::optional<NamePatternDevicesPage>
SoftwareInventoryStore::software_name_pattern_devices(const NamePatternDevicesQuery& q) {
    if (!open_) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonStoreNotOpen, sampler); d.should_log)
            spdlog::warn("SoftwareInventoryStore: software_name_pattern_devices degraded — store "
                         "not open (occurrence {})",
                         d.occurrence);
        return std::nullopt;
    }
    if (q.patterns.size() != q.leads.size())
        return std::nullopt; // a caller bug: never guess a pairing
    if (!std::ranges::all_of(q.leads, [](const std::string& l) { return l.size() == kNamePatternLeadChars; }))
        return std::nullopt; // the SQL compares a LITERAL-length prefix (kNamePatternLeadChars)
    if (q.patterns.empty() || (q.agent_ids && q.agent_ids->empty()))
        return NamePatternDevicesPage{}; // deny-all / nothing to match: empty value, no SQL
    const int limit = std::clamp(q.limit, 1, kNamePatternPageMax);
    auto [sql, params] = name_pattern_devices_sql(q);

    auto parse = [limit](const pg::PgResult& res) {
        NamePatternDevicesPage out;
        const int n = PQntuples(res.get());
        for (int i = 0; i < n; ++i) {
            out.names_as_of = result_i64(res, i, 0);
            if (PQgetisnull(res.get(), i, 1))
                continue; // the LEFT JOIN's placeholder row for an empty page
            if (static_cast<int>(out.rows.size()) >= limit) {
                out.has_more = true;
                break;
            }
            SoftwareFleetRow row;
            row.agent_id = PQgetvalue(res.get(), i, 1);
            row.entry.name = PQgetvalue(res.get(), i, 2);
            row.entry.version = PQgetvalue(res.get(), i, 3);
            row.entry.release = PQgetvalue(res.get(), i, 4);
            row.entry.ecosystem = PQgetvalue(res.get(), i, 5);
            row.entry.kind = PQgetvalue(res.get(), i, 6);
            row.install_id = result_i64(res, i, 7);
            out.rows.push_back(std::move(row));
        }
        return out;
    };
    static SiteSamplers samplers;
    return bounded_query(pool_, metrics_, "software_name_pattern_devices", samplers, sql, params,
                         parse);
}

// The WHOLE catalogue predicate (everything between FROM <table> and the keyset/ORDER BY),
// shared by software_catalog and software_catalog_totals so a filtered total can never diverge
// from the rows it counts. Fleet: WHERE grain/kind/eco/src [versions_min] [q arms]. Host: WHERE
// agent_id + dimension filters GROUP BY name HAVING true [versions_min] [q arms]. `bind`
// registers a parameter and returns its placeholder; binds follow emission order.
namespace {
template <class Bind>
std::string catalogue_predicate(const SoftwareCatalogQuery& q, bool host,
                                std::int64_t versions_min, std::string_view term, Bind&& bind) {
    std::string sql;
    if (!host) {
        const int grain = sc::grain_mask(q.kind, q.ecosystem, q.source);
        // Named locals, not one operator+ chain: the order of unsequenced bind() calls in a
        // single expression is compiler-defined, which would permute the $n numbering.
        const std::string grain_ph = bind(std::to_string(grain));
        const std::string kind_ph = bind(q.kind);
        const std::string eco_ph = bind(q.ecosystem);
        const std::string src_ph = bind(q.source);
        sql = "WHERE grain = " + grain_ph + "::smallint AND kind = " + kind_ph +
              " AND ecosystem = " + eco_ph + " AND source = " + src_ph;
        if (versions_min > 0)
            sql += " AND version_count >= " + bind(std::to_string(versions_min)) + "::bigint";
        if (!term.empty())
            sql += q_arms(bind(std::string(term)), "name", "publisher", "ecosystems", "sources");
        return sql;
    }
    const std::string eco_list = distinct_list("i.ecosystem");
    const std::string src_list = distinct_list("i.source");
    sql = "WHERE i.agent_id = " + bind(q.agent_id);
    if (!q.kind.empty())
        sql += " AND i.kind = " + bind(q.kind);
    if (!q.ecosystem.empty())
        sql += " AND i.ecosystem = " + bind(q.ecosystem);
    if (!q.source.empty())
        sql += " AND i.source = " + bind(q.source);
    sql += " GROUP BY i.name HAVING true";
    if (versions_min > 0)
        sql += " AND count(DISTINCT i.version) >= " + bind(std::to_string(versions_min)) +
               "::bigint";
    if (!term.empty())
        sql += q_arms(bind(std::string(term)), "i.name", representative_publisher("i.publisher"),
                      eco_list, src_list);
    return sql;
}
} // namespace

std::optional<std::vector<SoftwareCatalogRow>>
SoftwareInventoryStore::software_catalog(const SoftwareCatalogQuery& q) {
    // AUTHORITATIVE read. Fleet path: ONE exact lookup per title in the PRECOMPUTED
    // catalog_rollup at the grain matching the active filters (nothing is summed). Host path
    // (agent_id set): the per-device view straight from installed_software. FLEET-WIDE (global
    // rollup; caller gates GLOBAL Inventory:Read). nullopt on degrade (incl. the 5 s bound),
    // never a silent empty; an empty value = no matching rows (pair with catalog_rollup_meta()
    // to tell "building" from a genuinely empty fleet).
    if (!open_) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonStoreNotOpen, sampler); d.should_log)
            spdlog::warn("SoftwareInventoryStore: software_catalog degraded — store not open "
                         "(occurrence {})",
                         d.occurrence);
        return std::nullopt;
    }
    // F5: the keyset negates the cursor's installs; a negative value is a precondition miss
    // (the only producer is a previous page's last row, whose count is >= 1) -> empty value.
    if (q.after && q.after->installs < 0)
        return std::vector<SoftwareCatalogRow>{};
    int limit = q.limit > 0 ? q.limit : 100;
    if (limit > kCatalogRowCap)
        limit = kCatalogRowCap;
    const int versions_min = q.versions_min < 0 ? 0 : q.versions_min;
    const bool host = !q.agent_id.empty();
    const std::string term = search_term(q.q);

    std::vector<std::string> params;
    int p = 0;
    auto bind = [&](std::string v) {
        params.push_back(std::move(v));
        return "$" + std::to_string(++p);
    };
    // The predicate is shared with software_catalog_totals; `after` and ORDER BY/LIMIT are this
    // read's own. The host path's `after` lives in HAVING (the GROUP BY key is i.name).
    std::string sql;
    if (!host) {
        sql = "SELECT name, publisher, device_count, version_count, ecosystems, kinds, "
              "newest_version FROM software_inventory_store.catalog_rollup " +
              catalogue_predicate(q, false, versions_min, term, bind);
        if (q.after) {
            // Row-value compare on the page index's own expression: an index seek, not a
            // filtered scan from the top (the write below must match the index expression).
            const std::string ci = bind(std::to_string(-q.after->installs));
            sql += " AND ((-device_count), name) > (" + ci + "::bigint, " + bind(q.after->name) +
                   ")";
        }
        sql += " ORDER BY (-device_count), name LIMIT " + bind(std::to_string(limit)) + "::bigint";
    } else {
        const std::string eco_list = distinct_list("i.ecosystem");
        sql = "SELECT i.name, " + representative_publisher("i.publisher") +
              ", 1::bigint, count(DISTINCT i.version), " + eco_list + ", " +
              distinct_list("i.kind") +
              ", coalesce((SELECT c.newest_version FROM software_inventory_store.catalog_rollup c "
              "WHERE c.name = i.name AND c.grain = " +
              std::to_string(sc::kGrainTitle) +
              "), '') FROM software_inventory_store.installed_software i " +
              catalogue_predicate(q, true, versions_min, term, bind);
        // One device => installs is 1 on every row, so the cursor's tiebreak is the name.
        if (q.after)
            sql += " AND i.name > " + bind(q.after->name);
        sql += " ORDER BY i.name LIMIT " + bind(std::to_string(limit)) + "::bigint";
    }

    auto parse = [](const pg::PgResult& res) {
        std::vector<SoftwareCatalogRow> out;
        const int n = PQntuples(res.get());
        out.reserve(static_cast<std::size_t>(n));
        for (int i = 0; i < n; ++i) {
            SoftwareCatalogRow r;
            r.name = PQgetvalue(res.get(), i, 0);
            r.publisher = PQgetvalue(res.get(), i, 1);
            r.device_count = result_i64(res, i, 2);
            r.version_count = result_i64(res, i, 3);
            r.ecosystems = PQgetvalue(res.get(), i, 4);
            r.kinds = PQgetvalue(res.get(), i, 5);
            r.newest_version = PQgetvalue(res.get(), i, 6);
            out.push_back(std::move(r));
        }
        return out;
    };
    static SiteSamplers samplers;
    return bounded_query(pool_, metrics_, "software_catalog", samplers, sql, params, parse);
}

std::optional<SoftwareCatalogTotals>
SoftwareInventoryStore::software_catalog_totals(const SoftwareCatalogQuery& q) {
    // Same predicate as software_catalog (limit/after ignored). Fleet: titles = matching rows,
    // installs = SUM(device_count). Host: both are the host's matching distinct titles.
    // nullopt on degrade (incl. the 5 s bound), never a zero.
    if (!open_) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonStoreNotOpen, sampler); d.should_log)
            spdlog::warn("SoftwareInventoryStore: software_catalog_totals degraded — store not "
                         "open (occurrence {})",
                         d.occurrence);
        return std::nullopt;
    }
    const int versions_min = q.versions_min < 0 ? 0 : q.versions_min;
    const bool host = !q.agent_id.empty();
    const std::string term = search_term(q.q);
    std::vector<std::string> params;
    int p = 0;
    auto bind = [&](std::string v) {
        params.push_back(std::move(v));
        return "$" + std::to_string(++p);
    };
    const std::string pred = catalogue_predicate(q, host, versions_min, term, bind);
    const std::string sql =
        host ? "SELECT count(*), count(*) FROM (SELECT i.name FROM "
               "software_inventory_store.installed_software i " +
                   pred + ") t"
             : "SELECT count(*), coalesce(sum(device_count), 0) FROM "
               "software_inventory_store.catalog_rollup " +
                   pred;
    auto parse = [](const pg::PgResult& res) {
        SoftwareCatalogTotals t;
        if (PQntuples(res.get()) > 0) {
            t.titles = result_i64(res, 0, 0);
            t.installs = result_i64(res, 0, 1);
        }
        return t;
    };
    static SiteSamplers samplers;
    return bounded_query(pool_, metrics_, "software_catalog_totals", samplers, sql, params, parse);
}

std::optional<std::vector<SoftwareVersionCount>>
SoftwareInventoryStore::software_versions(const SoftwareVersionsQuery& q) {
    // AUTHORITATIVE read. No filters -> the precomputed version_rollup (title-scoped, name
    // index, exact fleet counts). Any kind/ecosystem/source/agent_id -> installed_software for
    // this ONE title (exact distinct devices under the filters). The newest mark is always the
    // title's fleet-wide grain-7 newest_version, never set on an empty version. An empty name
    // is a precondition miss -> empty value, not a degrade.
    if (!open_) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonStoreNotOpen, sampler); d.should_log)
            spdlog::warn("SoftwareInventoryStore: software_versions degraded — store not open "
                         "(occurrence {})",
                         d.occurrence);
        return std::nullopt;
    }
    if (q.name.empty())
        return std::vector<SoftwareVersionCount>{};
    int lim = q.limit > 0 ? q.limit : 200;
    if (lim > kCatalogRowCap)
        lim = kCatalogRowCap;
    const bool filtered =
        !q.kind.empty() || !q.ecosystem.empty() || !q.source.empty() || !q.agent_id.empty();

    // Newest mark: the row's version equals the title's fleet-wide newest version (a scalar
    // subquery). A NULL subquery (no grain-7 row) or '' parses as not-newest.
    const std::string newest =
        "(version <> '' AND version = (SELECT newest_version FROM "
        "software_inventory_store.catalog_rollup WHERE name = $1 AND grain = " +
        std::to_string(sc::kGrainTitle) + "))";
    auto parse = [](const pg::PgResult& res) {
        std::vector<SoftwareVersionCount> out;
        const int n = PQntuples(res.get());
        out.reserve(static_cast<std::size_t>(n));
        for (int i = 0; i < n; ++i) {
            SoftwareVersionCount v;
            v.version = PQgetvalue(res.get(), i, 0);
            v.device_count = result_i64(res, i, 1);
            v.newest = std::string_view(PQgetvalue(res.get(), i, 2)) == "t";
            out.push_back(std::move(v));
        }
        return out;
    };

    if (!filtered) {
        auto lease = pool_.try_acquire_for(kQueryAcquireTimeout);
        if (!lease) {
            static DegradeSampler sampler;
            if (const auto d = note_read_degrade(metrics_, kReasonPoolTimeout, sampler);
                d.should_log)
                spdlog::warn("SoftwareInventoryStore: software_versions degraded — no connection "
                             "({}) (occurrence {})",
                             pool_.last_error(), d.occurrence);
            return std::nullopt;
        }
        const std::string sql = "SELECT version, device_count, " + newest +
                                " FROM software_inventory_store.version_rollup WHERE name = $1 "
                                "ORDER BY device_count DESC, version LIMIT $2::bigint";
        pg::PgResult res = pg::exec_params(lease.get(), sql.c_str(),
                                           std::vector<std::string>{q.name, std::to_string(lim)});
        if (res.status() != PGRES_TUPLES_OK) {
            static DegradeSampler sampler;
            if (const auto d = note_read_degrade(metrics_, kReasonQueryError, sampler);
                d.should_log)
                spdlog::warn("SoftwareInventoryStore: software_versions degraded — query failed: "
                             "{} (occurrence {})",
                             PQerrorMessage(lease.get()), d.occurrence);
            return std::nullopt;
        }
        return parse(res);
    }

    // ponytail: scans one title's install rows (about the title's device count); add a
    // (name, ecosystem, source, version, agent_id) grain to version_rollup if a universal
    // title's filtered drill nears the 5 s bound at scale.
    std::vector<std::string> params{q.name};
    int p = 1;
    std::string where;
    auto add = [&](const char* col, const std::string& v) {
        if (v.empty())
            return;
        where += std::string(" AND ") + col + " = $" + std::to_string(++p);
        params.push_back(v);
    };
    add("agent_id", q.agent_id);
    add("kind", q.kind);
    add("ecosystem", q.ecosystem);
    add("source", q.source);
    const std::string sql = "SELECT version, count(DISTINCT agent_id) AS installs, " + newest +
                            " FROM software_inventory_store.installed_software WHERE name = $1" +
                            where + " GROUP BY version ORDER BY installs DESC, version LIMIT $" +
                            std::to_string(++p) + "::bigint";
    params.push_back(std::to_string(lim));
    static SiteSamplers samplers;
    return bounded_query(pool_, metrics_, "software_versions", samplers, sql, params, parse);
}

bool SoftwareInventoryStore::refresh_catalog_rollup(const std::function<bool()>& cancelled) {
    if (!open_)
        return false;
    // Cancellation/budget contract: see the declaration in software_inventory_store.hpp.
    const auto started = std::chrono::steady_clock::now();
    const auto deadline = started + sc::kRollupRefreshBudget;
    auto abort_requested = [&]() -> bool {
        const auto now = std::chrono::steady_clock::now();
        if (cancelled && cancelled()) {
            spdlog::info("SoftwareInventoryStore: catalogue rollup refresh cancelled — keeping "
                         "last-good");
            return true;
        }
        if (now >= deadline) {
            spdlog::warn("SoftwareInventoryStore: catalogue rollup refresh over its {} s budget "
                         "(elapsed {} s) — keeping last-good",
                         std::chrono::duration_cast<std::chrono::seconds>(sc::kRollupRefreshBudget)
                             .count(),
                         std::chrono::duration_cast<std::chrono::seconds>(now - started).count());
            return true;
        }
        return false;
    };
    // A failed statement names its cause (the libpq error text) so a timeout, a serialization
    // failure, a missing privilege and a pool problem are told apart in the log. A result
    // that is OK but the wrong shape carries no libpq text; say so instead of logging "".
    auto failed = [](std::string_view label, const pg::PgResult& r) -> bool {
        const std::string_view err = PQresultErrorMessage(r.get());
        spdlog::warn("SoftwareInventoryStore: catalogue rollup refresh statement '{}' failed: {}",
                     label, err.empty() ? "unexpected result shape (no error text)" : err);
        return false;
    };
    // ONE transaction: recompute the rollup tables + the meta from installed_software,
    // atomic replace. KEEP-LAST-GOOD: any lease/SQL failure (incl. timeout) returns false ->
    // with_txn_for ROLLs back -> the prior rollup + freshness stamp survive untouched.
    return pool_.with_txn_for(kQueryAcquireTimeout, [&](PGconn* c) -> bool {
        // Statement helper: poll abort first, then run a parameterless command.
        auto cmd = [&](const std::string& sql) -> bool {
            if (abort_requested())
                return false;
            const pg::PgResult res = pg::exec_params(c, sql.c_str(), std::vector<std::string>{});
            if (res.status() == PGRES_COMMAND_OK)
                return true;
            // The label is the statement's first 48 bytes: enough to name it, bounded for the log.
            return failed(std::string_view(sql).substr(0, 48), res);
        };
        // REPEATABLE READ as the FIRST statement: version_rollup, newest_tmp, catalog_rollup
        // and every KPI come from ONE source snapshot. The snapshot itself is taken at the
        // advisory-lock SELECT below (the first non-SET statement), so on a second replica a
        // peer refresh that commits between our snapshot and our lock acquisition makes our
        // DELETE face rows changed after the snapshot -> serialization error -> return false
        // -> ROLLBACK (keep-last-good) -> next tick. Benign, two-replica-only.
        if (pg::PgResult iso{PQexec(c, "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")};
            iso.status() != PGRES_COMMAND_OK)
            return failed("SET TRANSACTION ISOLATION LEVEL", iso);
        if (!cmd(std::string("SET LOCAL statement_timeout = '")
                     .append(kRollupStatementTimeout)
                     .append("'")))
            return false;
        // Cluster-wide serialization (gov ARCH-1/UP-1): on a multi-instance shared-PG
        // deploy, only one server recomputes the SHARED rollup at a time. try_ (not
        // blocking): if a peer holds the lock it is already recomputing the shared table,
        // so this instance SKIPS — not a failure (the rollup will be fresh via the peer),
        // avoiding a redundant recompute AND the unique-violation churn two racing
        // DELETE+INSERTs would otherwise produce. Transaction-scoped → auto-released at
        // COMMIT/ROLLBACK and self-healing if the holder dies. The UNIQUE constraints on
        // the rollup tables are the belt-and-braces correctness backstop behind this lock.
        if (abort_requested())
            return false;
        pg::PgResult lk =
            pg::exec_params(c,
                            "SELECT pg_try_advisory_xact_lock(hashtextextended('"
                            "software_catalog_rollup', 0))",
                            std::vector<std::string>{});
        if (lk.status() != PGRES_TUPLES_OK)
            return failed("advisory lock", lk);
        if (PQntuples(lk.get()) == 1 && std::string_view(PQgetvalue(lk.get(), 0, 0)) == "f")
            return true; // a peer instance is refreshing the shared rollup — skip, success

        // version_rollup: one row per (title, version), fleet-wide.
        if (!cmd("DELETE FROM software_inventory_store.version_rollup"))
            return false;
        if (!cmd("INSERT INTO software_inventory_store.version_rollup (name, version, "
                 "device_count) SELECT name, version, count(DISTINCT agent_id) "
                 "FROM software_inventory_store.installed_software GROUP BY name, version"))
            return false;

        // title_triples: the normalisation job's candidate source, same snapshot.
        if (!cmd("DELETE FROM software_inventory_store.title_triples"))
            return false;
        if (!cmd("INSERT INTO software_inventory_store.title_triples (name, publisher, "
                 "ecosystem, device_count) SELECT name, publisher, ecosystem, "
                 "count(DISTINCT agent_id) FROM software_inventory_store.installed_software "
                 "WHERE octet_length(name) + octet_length(publisher) + octet_length(ecosystem) <= " +
                 std::to_string(kTitleTripleMaxBytes) + " GROUP BY name, publisher, ecosystem"))
            return false;
        // A triple over the cap is dropped (never truncated: a truncated key would resolve to
        // the wrong title), so it is absent from the title, queue and ratio gauges while the
        // rollup still reports success. Say so, with the count, once per refresh.
        {
            const std::string count_sql =
                "SELECT count(*) FROM (SELECT 1 FROM software_inventory_store.installed_software "
                "WHERE octet_length(name) + octet_length(publisher) + octet_length(ecosystem) > " +
                std::to_string(kTitleTripleMaxBytes) +
                " GROUP BY name, publisher, ecosystem) over_wide";
            pg::PgResult dropped =
                pg::exec_params(c, count_sql.c_str(), std::vector<std::string>{});
            if (dropped.status() != PGRES_TUPLES_OK)
                return failed("over-wide title count", dropped);
            if (PQntuples(dropped.get()) == 1 &&
                std::string_view(PQgetvalue(dropped.get(), 0, 0)) != "0")
                spdlog::warn("SoftwareInventoryStore: {} installed-software title(s) exceed {} "
                             "bytes (name + publisher + ecosystem) and are left out of "
                             "title_triples, so they are never normalised",
                             PQgetvalue(dropped.get(), 0, 0), kTitleTripleMaxBytes);
        }

        // Fleet-newest version of EVERY title, bounded memory: stream version_rollup in
        // (name, version) order (a total order, served by version_rollup_nv_key) through a
        // server-side cursor, fold title by title (running max under the catalogue's
        // transitive comparator + the total tie rule) and batch the picks into a
        // transaction-scoped temp table. Memory is one FETCH batch + one flush batch + one
        // title's running best, independent of the title count. Needs the TEMPORARY privilege
        // on the database (default PUBLIC grant; a hardened role without it fails 42501 here
        // and the catalogue stays "building").
        if (!cmd("CREATE TEMP TABLE newest_tmp (name TEXT PRIMARY KEY, newest_version TEXT NOT "
                 "NULL, newest_installs BIGINT NOT NULL) ON COMMIT DROP"))
            return false;
        if (!cmd("DECLARE newest_cur NO SCROLL CURSOR FOR SELECT name, version, device_count "
                 "FROM software_inventory_store.version_rollup ORDER BY name, version"))
            return false;
        std::vector<sc::NewestPick> picks;
        auto flush_picks = [&]() -> bool {
            if (picks.empty())
                return true;
            if (abort_requested())
                return false;
            std::vector<std::string> counts;
            counts.reserve(picks.size());
            std::vector<std::string_view> names;
            std::vector<std::string_view> versions;
            std::vector<std::string_view> counts_sv;
            names.reserve(picks.size());
            versions.reserve(picks.size());
            for (const auto& pk : picks) {
                names.emplace_back(pk.name);
                versions.emplace_back(pk.version);
                counts.push_back(std::to_string(pk.installs));
            }
            for (const auto& cnt : counts)
                counts_sv.emplace_back(cnt);
            pg::PgResult ins = pg::exec_params(
                c,
                "INSERT INTO newest_tmp SELECT n, v, i FROM unnest($1::text[], $2::text[], "
                "$3::bigint[]) AS t(n, v, i)",
                std::vector<std::string>{pg::to_text_array(names), pg::to_text_array(versions),
                                         pg::to_text_array(counts_sv)});
            picks.clear();
            return ins.status() == PGRES_COMMAND_OK || failed("INSERT INTO newest_tmp", ins);
        };
        sc::NewestFold fold;
        const std::string fetch_sql =
            "FETCH FORWARD " + std::to_string(sc::kNewestFetchRows) + " FROM newest_cur";
        for (;;) {
            if (abort_requested())
                return false;
            pg::PgResult page = pg::exec_params(c, fetch_sql.c_str(), std::vector<std::string>{});
            if (page.status() != PGRES_TUPLES_OK)
                return failed("FETCH newest_cur", page);
            const int rows = PQntuples(page.get());
            for (int i = 0; i < rows; ++i) {
                fold.feed(PQgetvalue(page.get(), i, 0), PQgetvalue(page.get(), i, 1),
                          result_i64(page, i, 2), picks);
                if (picks.size() >= sc::kNewestFlushRows && !flush_picks())
                    return false;
            }
            if (rows < sc::kNewestFetchRows)
                break;
        }
        fold.finish(picks);
        if (!flush_picks())
            return false;
        if (!cmd("CLOSE newest_cur") || !cmd("ANALYZE newest_tmp"))
            return false;

        // catalog_rollup: ONE statement fills every filter grain (8 grouping sets), keyed by
        // GROUPING(kind, ecosystem, source); every number is an exact distinct count within
        // its own grouping set — nothing is summed across grains. The comma-joined lists
        // are the distinct non-empty dimension values of THAT set's rows (the q predicate and
        // the "spans" display read them). representative_publisher() prefers a declared vendor.
        if (!cmd("DELETE FROM software_inventory_store.catalog_rollup"))
            return false;
        if (!cmd("INSERT INTO software_inventory_store.catalog_rollup (name, grain, kind, "
                 "ecosystem, source, publisher, device_count, version_count, unsigned_count, "
                 "ecosystems, kinds, sources, newest_version, row_count) "
                 "SELECT g.name, g.grain, g.kind, g.ecosystem, g.source, g.publisher, "
                 "g.device_count, g.version_count, g.unsigned_count, g.ecosystems, g.kinds, "
                 "g.sources, coalesce(nt.newest_version, ''), g.row_count "
                 "FROM (SELECT name, GROUPING(kind, ecosystem, source)::smallint AS grain, "
                 "coalesce(kind, '') AS kind, coalesce(ecosystem, '') AS ecosystem, "
                 "coalesce(source, '') AS source, " + representative_publisher("publisher") +
                 " AS publisher, "
                 "count(DISTINCT agent_id) AS device_count, "
                 "count(*) AS row_count, "
                 "count(DISTINCT version) AS version_count, "
                 "count(DISTINCT agent_id) FILTER (WHERE signature_status = 'unsigned') "
                 "AS unsigned_count, "
                 + distinct_list("ecosystem") + " AS ecosystems, " + distinct_list("kind") +
                 " AS kinds, " + distinct_list("source") + " AS sources "
                 "FROM software_inventory_store.installed_software "
                 "GROUP BY GROUPING SETS ((name), (name, kind), (name, ecosystem), "
                 "(name, source), (name, kind, ecosystem), (name, kind, source), "
                 "(name, ecosystem, source), (name, kind, ecosystem, source))) g "
                 "LEFT JOIN newest_tmp nt ON nt.name = g.name"))
            return false;

        // KPI inputs that are not a single scalar subquery of the meta update.
        // (a) EXACT installs by OS family: distinct (device, title) pairs per family from ONE
        // dedicated statement — ONE result row of four sums, never one row per title. One more
        // full sort pass of installed_software (measured at 1.8M rows: the GROUPING SETS
        // statement is about 12.8x the former GROUP BY, the whole refresh about 6.5x). The CASE
        // comes from kEcosystemFamilies.
        if (abort_requested())
            return false;
        auto fam_sum = [](std::string_view f) {
            return "coalesce(sum(devices) FILTER (WHERE fam = '" + std::string(f) + "'), 0)";
        };
        pg::PgResult fam = pg::exec_params(
            c,
            ("SELECT " + fam_sum("windows") + ", " + fam_sum("macos") + ", " + fam_sum("linux") +
             ", " + fam_sum("other") + " FROM (SELECT name, " + sc::os_family_case_sql() +
             " AS fam, count(DISTINCT agent_id) AS devices FROM "
             "software_inventory_store.installed_software GROUP BY name, fam) t")
                .c_str(),
            std::vector<std::string>{});
        if (fam.status() != PGRES_TUPLES_OK || PQntuples(fam.get()) != 1)
            return failed("KPI OS-family split", fam);
        // (b) rpm: a single ecosystem at the ecosystem-only grain, exact.
        if (abort_requested())
            return false;
        pg::PgResult rpm = pg::exec_params(
            c,
            ("SELECT coalesce(sum(device_count), 0), coalesce(sum(unsigned_count), 0) "
             "FROM software_inventory_store.catalog_rollup WHERE grain = " +
             std::to_string(sc::kGrainEcosystem) + " AND ecosystem = 'rpm'")
                .c_str(),
            std::vector<std::string>{});
        if (rpm.status() != PGRES_TUPLES_OK || PQntuples(rpm.get()) != 1)
            return failed("KPI rpm totals", rpm);
        // (c) distinct non-empty DECLARED publishers (origin labels `via:<ecosystem>` name a
        // source, not a vendor, so they are excluded), from the source table (GROUP BY
        // subselect: a hash aggregate, about 16x faster than count(DISTINCT) at 1.8M rows).
        if (abort_requested())
            return false;
        const std::string pubs_sql =
            "SELECT count(*) FROM (SELECT publisher FROM "
            "software_inventory_store.installed_software WHERE publisher <> '' "
            "AND NOT (" + is_origin_label("publisher") + ") GROUP BY publisher) p";
        pg::PgResult pubs = pg::exec_params(c, pubs_sql.c_str(), std::vector<std::string>{});
        if (pubs.status() != PGRES_TUPLES_OK || PQntuples(pubs.get()) != 1)
            return failed("KPI publisher count", pubs);

        // meta: server receipt clock (now()), everything else from the just-built snapshot.
        // Empty fleet: every KPI 0 with refreshed_at > 0 ("refreshed but empty", distinct from
        // "building"). RETURNING carries the result (#1033 idiom). The singleton row is seeded
        // by migration v8, so a plain UPDATE reaches it; sprawl = 3+ distinct versions.
        if (abort_requested())
            return false;
        const std::string title_grain = std::to_string(sc::kGrainTitle);
        pg::PgResult m = pg::exec_params(
            c,
            ("UPDATE software_inventory_store.catalog_rollup_meta SET "
             "refreshed_at = EXTRACT(EPOCH FROM now())::bigint, "
             "total_titles = (SELECT count(*) FROM software_inventory_store.catalog_rollup "
             "WHERE grain = " + title_grain + "), "
             "total_devices = (SELECT count(DISTINCT agent_id) FROM "
             "software_inventory_store.installed_software), "
             "total_publishers = $1::bigint, "
             "total_installs = (SELECT coalesce(sum(device_count), 0) FROM "
             "software_inventory_store.catalog_rollup WHERE grain = " + title_grain + "), "
             "installs_windows = $2::bigint, installs_macos = $3::bigint, "
             "installs_linux = $4::bigint, installs_other = $5::bigint, "
             "current_installs = (SELECT coalesce(sum(newest_installs), 0) FROM newest_tmp), "
             "current_total = (SELECT coalesce(sum(c.device_count), 0) FROM "
             "software_inventory_store.catalog_rollup c JOIN newest_tmp nt ON nt.name = c.name "
             "WHERE c.grain = " + title_grain + "), "
             "current_titles = (SELECT count(*) FROM newest_tmp), "
             "sprawl_titles = (SELECT count(*) FROM software_inventory_store.catalog_rollup "
             "WHERE grain = " + title_grain + " AND version_count >= 3), "
             "rpm_total = $6::bigint, rpm_unsigned = $7::bigint "
             "WHERE id = 1 RETURNING id")
                .c_str(),
            std::vector<std::string>{
                PQgetvalue(pubs.get(), 0, 0), PQgetvalue(fam.get(), 0, 0),
                PQgetvalue(fam.get(), 0, 1), PQgetvalue(fam.get(), 0, 2),
                PQgetvalue(fam.get(), 0, 3), PQgetvalue(rpm.get(), 0, 0),
                PQgetvalue(rpm.get(), 0, 1)});
        if (m.status() != PGRES_TUPLES_OK)
            return failed("catalog_rollup_meta update", m);
        if (PQntuples(m.get()) != 1) {
            spdlog::warn("SoftwareInventoryStore: catalogue rollup refresh found no "
                         "catalog_rollup_meta id=1 row to update — keeping last-good (the "
                         "catalogue stays 'building')");
            return false;
        }
        return true;
    });
}

std::optional<CatalogRollupMeta> SoftwareInventoryStore::catalog_rollup_meta() {
    if (!open_) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonStoreNotOpen, sampler); d.should_log)
            spdlog::warn("SoftwareInventoryStore: catalog_rollup_meta degraded — store not open "
                         "(occurrence {})",
                         d.occurrence);
        return std::nullopt;
    }
    auto lease = pool_.try_acquire_for(kQueryAcquireTimeout);
    if (!lease) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonPoolTimeout, sampler); d.should_log)
            spdlog::warn("SoftwareInventoryStore: catalog_rollup_meta degraded — no connection ({}) "
                         "(occurrence {})",
                         pool_.last_error(), d.occurrence);
        return std::nullopt;
    }
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "SELECT refreshed_at, total_titles, total_devices, total_publishers, total_installs, "
        "installs_windows, installs_macos, installs_linux, installs_other, current_installs, "
        "current_total, current_titles, sprawl_titles, rpm_total, rpm_unsigned "
        "FROM software_inventory_store.catalog_rollup_meta WHERE id = 1",
        std::vector<std::string>{});
    if (res.status() != PGRES_TUPLES_OK) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonQueryError, sampler); d.should_log)
            spdlog::warn("SoftwareInventoryStore: catalog_rollup_meta degraded — query failed: {} "
                         "(occurrence {})",
                         PQerrorMessage(lease.get()), d.occurrence);
        return std::nullopt;
    }
    CatalogRollupMeta m; // migration seeds id=1 with refreshed_at=0; default if absent.
    if (PQntuples(res.get()) == 1) {
        m.refreshed_at = result_i64(res, 0, 0);
        m.total_titles = result_i64(res, 0, 1);
        m.total_devices = result_i64(res, 0, 2);
        m.total_publishers = result_i64(res, 0, 3);
        m.total_installs = result_i64(res, 0, 4);
        m.installs_windows = result_i64(res, 0, 5);
        m.installs_macos = result_i64(res, 0, 6);
        m.installs_linux = result_i64(res, 0, 7);
        m.installs_other = result_i64(res, 0, 8);
        m.current_installs = result_i64(res, 0, 9);
        m.current_total = result_i64(res, 0, 10);
        m.current_titles = result_i64(res, 0, 11);
        m.sprawl_titles = result_i64(res, 0, 12);
        m.rpm_total = result_i64(res, 0, 13);
        m.rpm_unsigned = result_i64(res, 0, 14);
    }
    return m;
}

std::optional<std::vector<SoftwareComponentRow>>
SoftwareInventoryStore::query_components(const SoftwareComponentQuery& q) {
    // AUTHORITATIVE read (ADR-0016 §7), the query_software contract for software_components.
    if (!open_) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonStoreNotOpen, sampler); d.should_log)
            spdlog::warn("SoftwareInventoryStore: query_components degraded — store not open "
                         "(occurrence {})",
                         d.occurrence);
        return std::nullopt;
    }
    // ADR-0033 present-empty rule: an empty scope (or an empty resolved version set) selects
    // nothing -> an empty VALUE with no SQL.
    if ((q.agent_ids && q.agent_ids->empty()) || (q.versions && q.versions->empty()))
        return std::vector<SoftwareComponentRow>{};
    int limit = q.limit > 0 ? q.limit : 1000;
    if (limit > kFleetQueryRowCap)
        limit = kFleetQueryRowCap;

    std::string sql =
        "SELECT c.agent_id, c.kind, c.path_hash, c.name, c.version, c.version_source, c.path, "
        "c.anchor_app, c.first_seen, fs.status, fs.enabled, fs.last_confirmed_at, fs.token, "
        "NOT " YUZU_SW_DEVICE_FRESH_SQL " "
        "FROM software_inventory_store.software_components c "
        "LEFT JOIN software_inventory_store.software_facet_state fs "
        "ON fs.agent_id = c.agent_id AND fs.facet = '" +
        std::string(kComponentsFacet) + "' " YUZU_SW_DEVICE_STATE_JOIN_SQL " WHERE 1=1";
    std::vector<std::string> params;
    int p = 0;
    if (!q.agent_id.empty()) {
        sql += " AND c.agent_id = $" + std::to_string(++p);
        params.push_back(q.agent_id);
    }
    if (!q.kind.empty()) {
        sql += " AND c.kind = $" + std::to_string(++p);
        params.push_back(q.kind);
    }
    // Every component read runs under the 5 s bound (the table has no per-title fan-out limit),
    // so the scan-shaped flag the predicate reports is not needed here.
    add_name_predicate(sql, params, p, "c.name", q.name, q.match);
    if (!q.q.empty()) {
        // One clamped, LIKE-escaped bind reused over name | path | anchor_app (literal substring).
        const std::string ph = "$" + std::to_string(++p);
        const std::string pat = " ILIKE '%' || " + ph + " || '%' ESCAPE '\\'";
        sql += " AND (c.name" + pat + " OR c.path" + pat + " OR c.anchor_app" + pat + ")";
        params.push_back(search_term(q.q));
    }
    if (q.versions)
        add_version_set(sql, params, p, "c.version", *q.versions);
    add_status_filter(sql, params, p, q.status);
    if (q.agent_ids) {
        std::vector<std::string_view> ids(q.agent_ids->begin(), q.agent_ids->end());
        sql += " AND c.agent_id = ANY($" + std::to_string(++p) + "::text[])";
        params.push_back(pg::to_text_array(ids));
    }
    if (q.after) {
        const int a = p + 1;
        sql += " AND (c.name, c.agent_id, c.kind, c.path_hash) > ($" + std::to_string(a) + ", $" +
               std::to_string(a + 1) + ", $" + std::to_string(a + 2) + ", $" +
               std::to_string(a + 3) + ")";
        p += 4;
        params.push_back(q.after->name);
        params.push_back(q.after->agent_id);
        params.push_back(q.after->kind);
        params.push_back(q.after->path_hash);
    }
    sql += " ORDER BY c.name, c.agent_id, c.kind, c.path_hash LIMIT $" + std::to_string(++p) +
           "::bigint";
    params.push_back(std::to_string(limit));
    if (q.skip > 0) {
        sql += " OFFSET $" + std::to_string(++p) + "::bigint";
        params.push_back(std::to_string(q.skip));
    }

    auto parse = [](const pg::PgResult& res) {
        std::vector<SoftwareComponentRow> out;
        const int n = PQntuples(res.get());
        out.reserve(static_cast<std::size_t>(n));
        for (int i = 0; i < n; ++i) {
            SoftwareComponentRow row;
            row.agent_id = PQgetvalue(res.get(), i, 0);
            row.kind = PQgetvalue(res.get(), i, 1);
            row.path_hash = PQgetvalue(res.get(), i, 2);
            row.name = PQgetvalue(res.get(), i, 3);
            row.version = PQgetvalue(res.get(), i, 4);
            row.version_source = PQgetvalue(res.get(), i, 5);
            row.path = PQgetvalue(res.get(), i, 6);
            row.anchor_app = PQgetvalue(res.get(), i, 7);
            row.first_seen = result_i64(res, i, 8);
            if (!PQgetisnull(res.get(), i, 9))
                row.facet_status = PQgetvalue(res.get(), i, 9);
            row.facet_enabled = PQgetisnull(res.get(), i, 10) ||
                                std::string_view(PQgetvalue(res.get(), i, 10)) == "t";
            row.last_confirmed_at = PQgetisnull(res.get(), i, 11) ? 0 : result_i64(res, i, 11);
            if (!PQgetisnull(res.get(), i, 12))
                row.facet_token = PQgetvalue(res.get(), i, 12);
            row.device_stale = std::string_view(PQgetvalue(res.get(), i, 13)) == "t";
            out.push_back(std::move(row));
        }
        return out;
    };

    static SiteSamplers samplers;
    return bounded_query(pool_, metrics_, "query_components", samplers, sql, params, parse);
}

namespace {

// The one-column distinct-version read both version-range resolvers share.
std::vector<std::string> first_column(const pg::PgResult& res) {
    std::vector<std::string> out;
    const int n = PQntuples(res.get());
    out.reserve(static_cast<std::size_t>(n));
    for (int i = 0; i < n; ++i)
        out.emplace_back(PQgetvalue(res.get(), i, 0));
    return out;
}

} // namespace

namespace {
// The caller's scope on a distinct-version read: nullopt leaves the whole fleet; an engaged set
// is `agent_id = ANY($n::text[])` (the query_software push-down), so a confined caller's version
// set, and the kCatalogRowCap cut that refuses a range, are decided over its own rows only (a
// fleet-wide cut would tell a confined caller that a title has 2000 or more versions somewhere
// in the fleet). The caller has already returned an empty value for a present-empty set.
void add_scope_predicate(std::string& sql, std::vector<std::string>& params, int& p,
                         std::string_view col, const std::vector<std::string>& agent_ids) {
    const std::vector<std::string_view> ids(agent_ids.begin(), agent_ids.end());
    sql += " AND " + std::string(col) + " = ANY($" + std::to_string(++p) + "::text[])";
    params.push_back(pg::to_text_array(ids));
}
} // namespace

std::optional<std::vector<std::string>>
SoftwareInventoryStore::installed_software_distinct_versions(
    std::string_view name, const std::optional<std::vector<std::string>>& agent_ids) {
    if (!open_) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonStoreNotOpen, sampler); d.should_log)
            spdlog::warn("SoftwareInventoryStore: installed_software_distinct_versions degraded — "
                         "store not open (occurrence {})",
                         d.occurrence);
        return std::nullopt;
    }
    if (name.empty() || (agent_ids && agent_ids->empty()))
        return std::vector<std::string>{};
    std::string sql = "SELECT DISTINCT version FROM software_inventory_store.installed_software "
                      "WHERE name = $1 AND version <> ''";
    std::vector<std::string> params{std::string(name)};
    int p = 1;
    if (agent_ids)
        add_scope_predicate(sql, params, p, "agent_id", *agent_ids);
    sql += " ORDER BY version LIMIT " + std::to_string(kCatalogRowCap);
    static SiteSamplers samplers;
    return bounded_query(pool_, metrics_, "installed_software_distinct_versions", samplers, sql,
                         params, first_column);
}

std::optional<std::vector<std::string>>
SoftwareInventoryStore::component_versions(std::string_view kind, std::string_view name,
                                           const std::optional<std::vector<std::string>>& agent_ids) {
    if (!open_) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonStoreNotOpen, sampler); d.should_log)
            spdlog::warn("SoftwareInventoryStore: component_versions degraded — store not open "
                         "(occurrence {})",
                         d.occurrence);
        return std::nullopt;
    }
    if (name.empty() || (agent_ids && agent_ids->empty()))
        return std::vector<std::string>{};
    std::string sql = "SELECT DISTINCT version FROM software_inventory_store.software_components "
                      "WHERE name = $1 AND version <> ''";
    std::vector<std::string> params{std::string(name)};
    int p = 1;
    if (!kind.empty()) {
        sql += " AND kind = $" + std::to_string(++p);
        params.emplace_back(kind);
    }
    if (agent_ids)
        add_scope_predicate(sql, params, p, "agent_id", *agent_ids);
    sql += " ORDER BY version LIMIT " + std::to_string(kCatalogRowCap);
    static SiteSamplers samplers;
    return bounded_query(pool_, metrics_, "component_versions", samplers, sql, params,
                         first_column);
}

std::optional<SoftwareTotals> SoftwareInventoryStore::catalog_title_totals(std::string_view name) {
    if (!open_) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonStoreNotOpen, sampler); d.should_log)
            spdlog::warn("SoftwareInventoryStore: catalog_title_totals degraded — store not open "
                         "(occurrence {})",
                         d.occurrence);
        return std::nullopt;
    }
    if (name.empty())
        return SoftwareTotals{};
    // The name-only grain: (name, grain = 7, '', '', '') is unique, so this is one key lookup.
    static SiteSamplers samplers;
    return bounded_query(
        pool_, metrics_, "catalog_title_totals", samplers,
        "SELECT row_count, device_count FROM software_inventory_store.catalog_rollup "
        "WHERE name = $1 AND grain = " +
            std::to_string(sc::kGrainTitle),
        std::vector<std::string>{std::string(name)}, [](const pg::PgResult& res) {
            SoftwareTotals t; // a title absent from the rollup is a genuine zero
            if (PQntuples(res.get()) == 1) {
                t.installs = result_i64(res, 0, 0);
                t.devices = result_i64(res, 0, 1);
            }
            return t;
        });
}

std::optional<SoftwareTotals>
SoftwareInventoryStore::installed_software_version_set_totals(
    std::string_view name, const std::vector<std::string>& versions) {
    if (!open_) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonStoreNotOpen, sampler); d.should_log)
            spdlog::warn("SoftwareInventoryStore: installed_software_version_set_totals degraded "
                         "— store not open (occurrence {})",
                         d.occurrence);
        return std::nullopt;
    }
    if (name.empty() || versions.empty())
        return SoftwareTotals{};
    const std::vector<std::string_view> vs(versions.begin(), versions.end());
    static SiteSamplers samplers;
    return bounded_query(
        pool_, metrics_, "installed_software_version_set_totals", samplers,
        "SELECT count(*), count(DISTINCT agent_id) "
        "FROM software_inventory_store.installed_software "
        "WHERE name = $1 AND version = ANY($2::text[])",
        std::vector<std::string>{std::string(name), pg::to_text_array(vs)},
        [](const pg::PgResult& res) {
            SoftwareTotals t;
            if (PQntuples(res.get()) == 1) {
                t.installs = result_i64(res, 0, 0);
                t.devices = result_i64(res, 0, 1);
            }
            return t;
        });
}

std::optional<SoftwareTotals> SoftwareInventoryStore::component_totals(
    std::string_view kind, std::string_view name,
    const std::optional<std::vector<std::string>>& versions) {
    if (!open_) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonStoreNotOpen, sampler); d.should_log)
            spdlog::warn("SoftwareInventoryStore: component_totals degraded — store not open "
                         "(occurrence {})",
                         d.occurrence);
        return std::nullopt;
    }
    if (name.empty() || (versions && versions->empty()))
        return SoftwareTotals{};
    auto parse = [](const pg::PgResult& res) {
        SoftwareTotals t; // no row / an empty aggregate is a genuine zero
        if (PQntuples(res.get()) == 1) {
            t.installs = result_i64(res, 0, 0);
            t.devices = result_i64(res, 0, 1);
            t.devices_unconfirmed = result_i64(res, 0, 2);
        }
        return t;
    };
    static SiteSamplers samplers;
    if (!kind.empty() && !versions) {
        return bounded_query(pool_, metrics_, "component_totals", samplers,
                             "SELECT instances, devices, devices_unconfirmed FROM "
                             "software_inventory_store.component_rollup "
                             "WHERE kind = $1 AND name = $2",
                             std::vector<std::string>{std::string(kind), std::string(name)}, parse);
    }
    // Live exact aggregate: a version set, or no kind (distinct devices do not add across kinds).
    std::string sql =
        "SELECT count(*), count(DISTINCT c.agent_id), count(DISTINCT c.agent_id) FILTER (WHERE (" +
        std::string(kRowStatusCaseSql) +
        ") <> 'current') FROM software_inventory_store.software_components c "
        "LEFT JOIN software_inventory_store.software_facet_state fs "
        "ON fs.agent_id = c.agent_id AND fs.facet = '" +
        std::string(kComponentsFacet) + "' " YUZU_SW_DEVICE_STATE_JOIN_SQL " WHERE c.name = $1";
    std::vector<std::string> params{std::string(name)};
    int p = 1;
    if (!kind.empty()) {
        sql += " AND c.kind = $" + std::to_string(++p);
        params.emplace_back(kind);
    }
    if (versions)
        add_version_set(sql, params, p, "c.version", *versions);
    return bounded_query(pool_, metrics_, "component_totals", samplers, sql, params, parse);
}

bool SoftwareInventoryStore::refresh_component_rollup(const std::function<bool()>& cancelled) {
    if (!open_)
        return false;
    // Same cancellation/budget contract as refresh_catalog_rollup (see the declaration).
    const auto started = std::chrono::steady_clock::now();
    const auto deadline = started + sc::kRollupRefreshBudget;
    auto abort_requested = [&]() -> bool {
        if (cancelled && cancelled()) {
            spdlog::info("SoftwareInventoryStore: component rollup refresh cancelled — keeping "
                         "last-good");
            return true;
        }
        if (std::chrono::steady_clock::now() >= deadline) {
            spdlog::warn("SoftwareInventoryStore: component rollup refresh over its {} s budget "
                         "— keeping last-good",
                         std::chrono::duration_cast<std::chrono::seconds>(sc::kRollupRefreshBudget)
                             .count());
            return true;
        }
        return false;
    };
    auto failed = [](std::string_view label, const pg::PgResult& r) -> bool {
        const std::string_view err = PQresultErrorMessage(r.get());
        spdlog::warn("SoftwareInventoryStore: component rollup refresh statement '{}' failed: {}",
                     label, err.empty() ? "unexpected result shape (no error text)" : err);
        return false;
    };
    // ONE transaction; any failure rolls back and the prior rollup + its stamp survive.
    return pool_.with_txn_for(kQueryAcquireTimeout, [&](PGconn* c) -> bool {
        auto cmd = [&](const std::string& sql) -> bool {
            if (abort_requested())
                return false;
            const pg::PgResult res = pg::exec_params(c, sql.c_str(), std::vector<std::string>{});
            if (res.status() == PGRES_COMMAND_OK)
                return true;
            return failed(std::string_view(sql).substr(0, 48), res);
        };
        if (pg::PgResult iso{PQexec(c, "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")};
            iso.status() != PGRES_COMMAND_OK)
            return failed("SET TRANSACTION ISOLATION LEVEL", iso);
        if (!cmd(std::string("SET LOCAL statement_timeout = '")
                     .append(kRollupStatementTimeout)
                     .append("'")))
            return false;
        // Cluster-wide serialization, as the catalogue rollup: try (not block), and a peer
        // holding it is already recomputing the shared table -> skip, success. The key has its
        // own name so a components refresh never blocks (or is blocked by) the catalogue one.
        if (abort_requested())
            return false;
        pg::PgResult lk = pg::exec_params(
            c,
            "SELECT pg_try_advisory_xact_lock(hashtextextended("
            "'software_inventory_store:component_rollup', 0))",
            std::vector<std::string>{});
        if (lk.status() != PGRES_TUPLES_OK)
            return failed("advisory lock", lk);
        if (PQntuples(lk.get()) == 1 && std::string_view(PQgetvalue(lk.get(), 0, 0)) == "f")
            return true;

        if (!cmd("DELETE FROM software_inventory_store.component_rollup"))
            return false;
        // One row per (kind, name). Every figure is an exact count within its own group -
        // nothing is summed. devices_unconfirmed: distinct devices whose row status is not
        // `current` (the shared kRowStatusCaseSql; a missing components state row is
        // unconfirmed).
        if (!cmd("INSERT INTO software_inventory_store.component_rollup (kind, name, "
                 "instances, devices, devices_unconfirmed) "
                 "SELECT c.kind, c.name, count(*), count(DISTINCT c.agent_id), "
                 "count(DISTINCT c.agent_id) FILTER (WHERE (" +
                 std::string(kRowStatusCaseSql) +
                 ") <> 'current') "
                 "FROM software_inventory_store.software_components c "
                 "LEFT JOIN software_inventory_store.software_facet_state fs "
                 "ON fs.agent_id = c.agent_id AND fs.facet = '" +
                 std::string(kComponentsFacet) +
                 "' " YUZU_SW_DEVICE_STATE_JOIN_SQL " GROUP BY c.kind, c.name"))
            return false;
        if (abort_requested())
            return false;
        pg::PgResult m = pg::exec_params(
            c,
            "UPDATE software_inventory_store.component_rollup_meta SET "
            "refreshed_at = EXTRACT(EPOCH FROM now())::bigint "
            "WHERE id = 1 RETURNING id",
            std::vector<std::string>{});
        if (m.status() != PGRES_TUPLES_OK)
            return failed("component_rollup_meta update", m);
        if (PQntuples(m.get()) != 1) {
            spdlog::warn("SoftwareInventoryStore: component rollup refresh found no "
                         "component_rollup_meta id=1 row to update — keeping last-good");
            return false;
        }
        return true;
    });
}

std::optional<ComponentRollupMeta> SoftwareInventoryStore::component_rollup_meta() {
    if (!open_) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonStoreNotOpen, sampler); d.should_log)
            spdlog::warn("SoftwareInventoryStore: component_rollup_meta degraded — store not open "
                         "(occurrence {})",
                         d.occurrence);
        return std::nullopt;
    }
    static SiteSamplers samplers;
    return bounded_query(pool_, metrics_, "component_rollup_meta", samplers,
                         "SELECT refreshed_at FROM software_inventory_store.component_rollup_meta "
                         "WHERE id = 1",
                         std::vector<std::string>{}, [](const pg::PgResult& res) {
                             ComponentRollupMeta m; // migration seeds id=1 with refreshed_at=0
                             if (PQntuples(res.get()) == 1)
                                 m.refreshed_at = result_i64(res, 0, 0);
                             return m;
                         });
}

bool SoftwareInventoryStore::delete_agent(std::string_view agent_id) {
    if (!open_ || agent_id.empty())
        return false;
    const std::string id{agent_id};
    // All the deletes in one transaction so an agent removal can't leave a parent
    // inventory_state row without its child rows (installed_software, software_facet_state,
    // software_changes, software_components), or
    // vice versa (Gate 2 INFO). They run under the SAME per-agent advisory lock both ingest paths
    // take, so an in-flight ingest either commits first (and is erased here) or runs after the
    // erase and re-creates its rows from its own report -- never a ghost device left behind by
    // an ingest that straddled the delete. The wait is bounded (an operator action, but never an
    // unbounded one): a report holding the lock past the bound fails this call and the
    // decommission is simply re-issued.
    const bool committed = pool_.with_txn_for(kIngestAcquireTimeout, [&](PGconn* c) -> bool {
        pg::PgResult lt =
            pg::exec_params(c, "SET LOCAL lock_timeout = '5s'", std::vector<std::string>{});
        if (lt.status() != PGRES_COMMAND_OK)
            return false;
        pg::PgResult lk = pg::exec_params(c, kAgentLockSql, std::vector<std::string>{id});
        if (lk.status() != PGRES_TUPLES_OK)
            return false;
        pg::PgResult d1 = pg::exec_params(
            c, "DELETE FROM software_inventory_store.installed_software WHERE agent_id = $1",
            std::vector<std::string>{id});
        pg::PgResult d2 = pg::exec_params(
            c, "DELETE FROM software_inventory_store.inventory_state WHERE agent_id = $1",
            std::vector<std::string>{id});
        pg::PgResult d3 = pg::exec_params(
            c, "DELETE FROM software_inventory_store.software_facet_state WHERE agent_id = $1",
            std::vector<std::string>{id});
        pg::PgResult d4 = pg::exec_params(
            c, "DELETE FROM software_inventory_store.software_changes WHERE agent_id = $1",
            std::vector<std::string>{id});
        pg::PgResult d5 = pg::exec_params(
            c, "DELETE FROM software_inventory_store.software_components WHERE agent_id = $1",
            std::vector<std::string>{id});
        return d1.status() == PGRES_COMMAND_OK && d2.status() == PGRES_COMMAND_OK &&
               d3.status() == PGRES_COMMAND_OK && d4.status() == PGRES_COMMAND_OK &&
               d5.status() == PGRES_COMMAND_OK;
    });
    if (!committed)
        spdlog::debug("SoftwareInventoryStore: delete_agent did not commit for agent={} ({})",
                      agent_id, pool_.last_error());
    return committed;
}

std::vector<std::string> SoftwareInventoryStore::list_agent_ids(std::string_view source,
                                                               std::string_view after_id,
                                                               int limit) {
    // KEYSET page over inventory_state for one source. The (agent_id, source) PK
    // makes agent_id unique per source, so a plain `agent_id > $2 ORDER BY
    // agent_id ASC LIMIT` walks the fleet with no DISTINCT and no unstable OFFSET.
    // The (source, agent_id) index (migration v6) is the SERVING index for this
    // plan: the PK leads with agent_id and so cannot seek on the `source=` equality
    // — v6 makes `agent_id > $2` an Index Cond seek + ordered scan (verified via
    // EXPLAIN) rather than a seq-scan + Filter + Sort. Bounded lease; empty on
    // !open_ / no-lease / query error (degrade).
    std::vector<std::string> out;
    if (!open_ || source.empty())
        return out;
    int cap = limit > 0 ? limit : 1000;
    if (cap > kFleetQueryRowCap)
        cap = kFleetQueryRowCap;
    auto lease = pool_.try_acquire_for(kQueryAcquireTimeout);
    if (!lease)
        return out;
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "SELECT agent_id FROM software_inventory_store.inventory_state "
        "WHERE source = $1 AND agent_id > $2 ORDER BY agent_id ASC LIMIT $3::bigint",
        std::vector<std::string>{std::string(source), std::string(after_id), std::to_string(cap)});
    if (res.status() != PGRES_TUPLES_OK)
        return out;
    const int n = PQntuples(res.get());
    out.reserve(static_cast<std::size_t>(n));
    for (int i = 0; i < n; ++i)
        out.emplace_back(PQgetvalue(res.get(), i, 0));
    return out;
}

std::optional<std::int64_t>
SoftwareInventoryStore::count_stale_agents(std::int64_t stale_before_secs) {
    if (!open_)
        return std::nullopt;
    std::optional<std::int64_t> result;
    // Run inside a txn so a `SET LOCAL statement_timeout` caps the count's
    // EXECUTION, not merely the lease acquire. This runs on the metrics-sweep
    // thread that next runs the revocation-teardown backstop (server.cpp), so a
    // bloated-table seq-scan must NOT be allowed to run to the pool's 30s
    // statement_timeout (CH-IN3/UP-2) — the 250ms acquire bounds only the wait
    // for a connection, never the query. SET LOCAL reverts at COMMIT/ROLLBACK; a
    // timeout makes the SELECT error → with_txn_for ROLLs back → nullopt → the
    // caller holds the gauge at its prior value. The (source,last_seen) index
    // (migration v2) keeps the steady-state plan an index scan so the cap is
    // never reached; the cap defends against bloat / plan regression.
    pool_.with_txn_for(kStaleCountAcquireTimeout, [&](PGconn* c) -> bool {
        pg::PgResult t = pg::exec_params(c, "SET LOCAL statement_timeout = '250ms'",
                                         std::vector<std::string>{});
        if (t.status() != PGRES_COMMAND_OK)
            return false;
        pg::PgResult res = pg::exec_params(
            c,
            "SELECT count(*) FROM software_inventory_store.inventory_state "
            "WHERE source = $1 AND last_seen < $2::bigint",
            std::vector<std::string>{kSourceInstalledSoftware, std::to_string(stale_before_secs)});
        if (res.status() != PGRES_TUPLES_OK || PQntuples(res.get()) != 1)
            return false;
        const char* txt = PQgetvalue(res.get(), 0, 0);
        const auto len = static_cast<std::size_t>(PQgetlength(res.get(), 0, 0));
        std::int64_t count = 0;
        if (std::from_chars(txt, txt + len, count).ec != std::errc{})
            return false;
        result = count;
        return true;
    });
    return result;
}

// ---------------------------------------------------------------------------------------------
// SAM-33 reads: hosts, change feed, facet health, summary. Each is AUTHORITATIVE (nullopt on any
// degrade, never a silent empty) and pushes the caller's `agent_ids` scope into the WHERE.
// ---------------------------------------------------------------------------------------------

std::optional<std::vector<SoftwareHostRow>>
SoftwareInventoryStore::query_hosts(const SoftwareHostQuery& q) {
    if (!open_) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonStoreNotOpen, sampler); d.should_log)
            spdlog::warn("SoftwareInventoryStore: query_hosts degraded — store not open "
                         "(occurrence {})",
                         d.occurrence);
        return std::nullopt;
    }
    // ADR-0033 present-empty rule: an empty scope selects nothing -> an empty VALUE, no SQL.
    if (q.agent_ids && q.agent_ids->empty())
        return std::vector<SoftwareHostRow>{};
    int limit = q.limit > 0 ? q.limit : 100;
    if (limit > kFleetQueryRowCap)
        limit = kFleetQueryRowCap;

    std::string sql = "SELECT agent_id, last_seen FROM software_inventory_store.inventory_state "
                      "WHERE source = $1";
    std::vector<std::string> params{kSourceInstalledSoftware};
    int p = 1;
    if (!q.after_agent_id.empty()) {
        sql += " AND agent_id > $" + std::to_string(++p);
        params.push_back(q.after_agent_id);
    }
    if (q.last_synced_before > 0) {
        sql += " AND last_seen < $" + std::to_string(++p) + "::bigint";
        params.push_back(std::to_string(q.last_synced_before));
    }
    if (q.agent_ids) {
        std::vector<std::string_view> ids(q.agent_ids->begin(), q.agent_ids->end());
        sql += " AND agent_id = ANY($" + std::to_string(++p) + "::text[])";
        params.push_back(pg::to_text_array(ids));
    }
    if (q.component_incomplete) {
        // No components row reads `current` (a missing row, a status-only or partial
        // section, a disabled collector), or, with a kind, the current row marks that kind.
        sql += " AND NOT EXISTS (SELECT 1 FROM software_inventory_store.software_facet_state "
               "fs " YUZU_SW_DEVICE_STATE_JOIN_SQL
               " WHERE fs.agent_id = inventory_state.agent_id AND fs.facet = '" +
               std::string(kComponentsFacet) + "' AND (" + std::string(kRowStatusCaseSql) +
               ") = 'current'";
        if (!q.component_kind.empty()) {
            sql += " AND position(',' || $" + std::to_string(++p) +
                   "::text || '=' in ',' || fs.token) = 0";
            params.push_back(q.component_kind);
        }
        sql += ")";
    }
    sql += " ORDER BY agent_id LIMIT $" + std::to_string(++p) + "::bigint";
    params.push_back(std::to_string(limit));
    if (q.skip > 0) {
        sql += " OFFSET $" + std::to_string(++p) + "::bigint";
        params.push_back(std::to_string(q.skip));
    }

    auto parse_page = [](const pg::PgResult& res) {
        std::vector<SoftwareHostRow> out;
        const int n = PQntuples(res.get());
        out.reserve(static_cast<std::size_t>(n));
        for (int i = 0; i < n; ++i) {
            SoftwareHostRow row;
            row.agent_id = PQgetvalue(res.get(), i, 0);
            row.last_seen = result_i64(res, i, 1);
            out.push_back(std::move(row));
        }
        return out;
    };
    static SiteSamplers page_samplers;
    auto page = bounded_query(pool_, metrics_, "query_hosts", page_samplers, sql, params,
                              parse_page);
    if (!page || page->empty())
        return page;

    // The page's facet rows, ONE statement on the (agent_id, facet) primary key.
    std::vector<std::string_view> page_ids;
    page_ids.reserve(page->size());
    for (const auto& r : *page)
        page_ids.emplace_back(r.agent_id);
    auto parse_facets = [](const pg::PgResult& res) {
        std::vector<std::pair<std::string, SoftwareHostFacet>> out;
        const int n = PQntuples(res.get());
        out.reserve(static_cast<std::size_t>(n));
        for (int i = 0; i < n; ++i) {
            SoftwareHostFacet f;
            f.facet = PQgetvalue(res.get(), i, 1);
            f.status = PQgetvalue(res.get(), i, 2);
            f.token = PQgetvalue(res.get(), i, 3);
            f.enabled = std::string_view(PQgetvalue(res.get(), i, 4)) == "t";
            f.last_confirmed_at = result_i64(res, i, 5);
            f.duration_ms = result_i64(res, i, 6);
            f.bytes_read = result_i64(res, i, 7);
            f.device_stale = std::string_view(PQgetvalue(res.get(), i, 8)) == "t";
            out.emplace_back(PQgetvalue(res.get(), i, 0), std::move(f));
        }
        return out;
    };
    static SiteSamplers facet_samplers;
    auto facets = bounded_query(
        pool_, metrics_, "query_hosts (facets)", facet_samplers,
        "SELECT fs.agent_id, fs.facet, fs.status, fs.token, fs.enabled, fs.last_confirmed_at, "
        "fs.duration_ms, fs.bytes_read, NOT " YUZU_SW_DEVICE_FRESH_SQL " "
        "FROM software_inventory_store.software_facet_state fs " YUZU_SW_DEVICE_STATE_JOIN_SQL
        " WHERE fs.agent_id = ANY($1::text[]) ORDER BY fs.agent_id, fs.facet",
        std::vector<std::string>{pg::to_text_array(page_ids)}, parse_facets);
    if (!facets)
        return std::nullopt;
    std::unordered_map<std::string, std::size_t> at;
    at.reserve(page->size());
    for (std::size_t i = 0; i < page->size(); ++i)
        at.emplace((*page)[i].agent_id, i);
    for (auto& [agent, f] : *facets) {
        if (const auto it = at.find(agent); it != at.end())
            (*page)[it->second].facets.push_back(std::move(f));
    }
    return page;
}

std::optional<std::vector<SoftwareChangeRow>>
SoftwareInventoryStore::query_changes(const SoftwareChangesQuery& q) {
    if (!open_) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonStoreNotOpen, sampler); d.should_log)
            spdlog::warn("SoftwareInventoryStore: query_changes degraded — store not open "
                         "(occurrence {})",
                         d.occurrence);
        return std::nullopt;
    }
    // Present-empty scope, or a missing settle horizon (a precondition miss): empty VALUE, no SQL.
    if ((q.agent_ids && q.agent_ids->empty()) || q.stable_before <= 0)
        return std::vector<SoftwareChangeRow>{};
    int limit = q.limit > 0 ? q.limit : 100;
    if (limit > kFleetQueryRowCap)
        limit = kFleetQueryRowCap;

    std::string sql =
        "SELECT change_id, agent_id, facet, kind, name, publisher, instance_key, "
        "from_version, to_version, observed_at "
        "FROM software_inventory_store.software_changes WHERE observed_at < $1::bigint";
    std::vector<std::string> params{std::to_string(q.stable_before)};
    int p = 1;
    if (!q.agent_id.empty()) {
        sql += " AND agent_id = $" + std::to_string(++p);
        params.push_back(q.agent_id);
    }
    if (!q.kind.empty()) {
        sql += " AND kind = $" + std::to_string(++p);
        params.push_back(q.kind);
    }
    if (q.since > 0) {
        sql += " AND observed_at >= $" + std::to_string(++p) + "::bigint";
        params.push_back(std::to_string(q.since));
    }
    if (q.agent_ids) {
        std::vector<std::string_view> ids(q.agent_ids->begin(), q.agent_ids->end());
        sql += " AND agent_id = ANY($" + std::to_string(++p) + "::text[])";
        params.push_back(pg::to_text_array(ids));
    }
    if (q.after_observed_at != 0 || q.after_change_id != 0) {
        // The row-value comparison is the keyset; the plain observed_at bound beside it is
        // redundant for correctness and lets the single-column observed_at index seek.
        const int a = p + 1;
        sql += " AND observed_at >= $" + std::to_string(a) + "::bigint AND (observed_at, change_id) > ($" +
               std::to_string(a) + "::bigint, $" + std::to_string(a + 1) + "::bigint)";
        p += 2;
        params.push_back(std::to_string(q.after_observed_at));
        params.push_back(std::to_string(q.after_change_id));
    }
    sql += " ORDER BY observed_at, change_id LIMIT $" + std::to_string(++p) + "::bigint";
    params.push_back(std::to_string(limit));
    if (q.skip > 0) {
        sql += " OFFSET $" + std::to_string(++p) + "::bigint";
        params.push_back(std::to_string(q.skip));
    }

    auto parse = [](const pg::PgResult& res) {
        std::vector<SoftwareChangeRow> out;
        const int n = PQntuples(res.get());
        out.reserve(static_cast<std::size_t>(n));
        for (int i = 0; i < n; ++i) {
            SoftwareChangeRow row;
            row.change_id = result_i64(res, i, 0);
            row.agent_id = PQgetvalue(res.get(), i, 1);
            row.facet = PQgetvalue(res.get(), i, 2);
            row.kind = PQgetvalue(res.get(), i, 3);
            row.name = PQgetvalue(res.get(), i, 4);
            row.publisher = PQgetvalue(res.get(), i, 5);
            row.instance_key = PQgetvalue(res.get(), i, 6);
            row.from_version = PQgetvalue(res.get(), i, 7);
            row.to_version = PQgetvalue(res.get(), i, 8);
            row.observed_at = result_i64(res, i, 9);
            out.push_back(std::move(row));
        }
        return out;
    };
    static SiteSamplers samplers;
    return bounded_query(pool_, metrics_, "query_changes", samplers, sql, params, parse);
}

namespace {
// A facet_state row that actually collected something: enabled and a status that ran the
// collector (a disabled / not_collected / never-reported row has zero duration and bytes).
constexpr std::string_view kFacetMeasuredSql =
    "enabled AND status IN ('full', 'delta', 'constrained', 'timeout', 'oversize')";
constexpr int kFacetSlowestPerFacet = 10;
} // namespace

std::optional<std::vector<FacetHealth>> SoftwareInventoryStore::facet_health(
    const std::optional<std::vector<std::string>>& agent_ids) {
    if (!open_) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonStoreNotOpen, sampler); d.should_log)
            spdlog::warn("SoftwareInventoryStore: facet_health degraded — store not open "
                         "(occurrence {})",
                         d.occurrence);
        return std::nullopt;
    }
    if (agent_ids && agent_ids->empty())
        return std::vector<FacetHealth>{};
    std::vector<std::string> params;
    std::string scope; // appended to a WHERE / used as the WHERE of the statement
    if (agent_ids) {
        std::vector<std::string_view> ids(agent_ids->begin(), agent_ids->end());
        params.push_back(pg::to_text_array(ids));
        scope = "agent_id = ANY($1::text[])";
    }
    const std::string measured(kFacetMeasuredSql);

    // Statement 1: one row per facet. Columns: facet, 7 status counts (kV3AllStatuses order),
    // devices at limit, duration p50/p95/max, bytes p50/p95/max.
    std::string sql = "SELECT facet";
    for (const auto st : kV3AllStatuses) {
        const std::string name(v3_status_name(st));
        // enabled = false is `disabled` whatever the stored status says.
        sql += st == V3Status::kDisabled
                   ? ", count(*) FILTER (WHERE NOT enabled OR status = 'disabled')"
                   : ", count(*) FILTER (WHERE enabled AND status = '" + name + "')";
    }
    // `lim=1` is written by the agent's software sync (a collection bound was reached); a section
    // that still reported full | delta carries it.
    sql += ", count(*) FILTER (WHERE enabled AND status IN ('full', 'delta') "
           "AND position('lim=1' in token) > 0)";
    for (const char* col : {"duration_ms", "bytes_read"}) {
        const std::string c(col);
        sql += ", coalesce(percentile_disc(0.5) WITHIN GROUP (ORDER BY " + c + ") FILTER (WHERE " +
               measured + "), 0)";
        sql += ", coalesce(percentile_disc(0.95) WITHIN GROUP (ORDER BY " + c + ") FILTER (WHERE " +
               measured + "), 0)";
        sql += ", coalesce(max(" + c + ") FILTER (WHERE " + measured + "), 0)";
    }
    sql += " FROM software_inventory_store.software_facet_state";
    if (!scope.empty())
        sql += " WHERE " + scope;
    sql += " GROUP BY facet ORDER BY facet";

    auto parse = [](const pg::PgResult& res) {
        std::vector<FacetHealth> out;
        const int n = PQntuples(res.get());
        out.reserve(static_cast<std::size_t>(n));
        for (int i = 0; i < n; ++i) {
            FacetHealth h;
            h.facet = PQgetvalue(res.get(), i, 0);
            int col = 1;
            for (const auto st : kV3AllStatuses)
                h.devices_by_status[std::string(v3_status_name(st))] = result_i64(res, i, col++);
            h.devices_at_limit = result_i64(res, i, col++);
            h.duration_ms_p50 = result_i64(res, i, col++);
            h.duration_ms_p95 = result_i64(res, i, col++);
            h.duration_ms_max = result_i64(res, i, col++);
            h.bytes_read_p50 = result_i64(res, i, col++);
            h.bytes_read_p95 = result_i64(res, i, col++);
            h.bytes_read_max = result_i64(res, i, col++);
            out.push_back(std::move(h));
        }
        return out;
    };
    static SiteSamplers samplers;
    auto health = bounded_query(pool_, metrics_, "facet_health", samplers, sql, params, parse);
    if (!health || health->empty())
        return health;

    // Statement 2: the top-N slowest measured rows per facet, one windowed pass.
    const std::string slow_sql =
        "SELECT facet, agent_id, duration_ms FROM ("
        "SELECT facet, agent_id, duration_ms, "
        "row_number() OVER (PARTITION BY facet ORDER BY duration_ms DESC, agent_id) AS rn "
        "FROM software_inventory_store.software_facet_state WHERE " +
        measured + (scope.empty() ? "" : " AND " + scope) +
        ") t WHERE rn <= " + std::to_string(kFacetSlowestPerFacet) + " ORDER BY facet, rn";
    auto parse_slow = [](const pg::PgResult& res) {
        std::vector<std::pair<std::string, FacetSlowDevice>> out;
        const int n = PQntuples(res.get());
        out.reserve(static_cast<std::size_t>(n));
        for (int i = 0; i < n; ++i)
            out.emplace_back(PQgetvalue(res.get(), i, 0),
                             FacetSlowDevice{PQgetvalue(res.get(), i, 1), result_i64(res, i, 2)});
        return out;
    };
    static SiteSamplers slow_samplers;
    auto slow = bounded_query(pool_, metrics_, "facet_health (slowest)", slow_samplers, slow_sql,
                              params, parse_slow);
    if (!slow)
        return std::nullopt;
    std::unordered_map<std::string, std::size_t> at;
    for (std::size_t i = 0; i < health->size(); ++i)
        at.emplace((*health)[i].facet, i);
    for (auto& [facet, dev] : *slow) {
        if (const auto it = at.find(facet); it != at.end())
            (*health)[it->second].slowest.push_back(std::move(dev));
    }
    return health;
}

std::optional<SoftwareSummary> SoftwareInventoryStore::software_summary(
    std::int64_t now, const std::optional<std::vector<std::string>>& agent_ids) {
    if (!open_) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonStoreNotOpen, sampler); d.should_log)
            spdlog::warn("SoftwareInventoryStore: software_summary degraded — store not open "
                         "(occurrence {})",
                         d.occurrence);
        return std::nullopt;
    }
    if (agent_ids && agent_ids->empty())
        return SoftwareSummary{};
    constexpr std::int64_t kStaleSeconds = 172800; // 48 h
    constexpr std::int64_t kDaySeconds = 86400;
    std::vector<std::string> params{kSourceInstalledSoftware, std::to_string(now - kStaleSeconds),
                                    std::to_string(now - kDaySeconds),
                                    std::to_string(now - 7 * kDaySeconds)};
    std::string scope;
    if (agent_ids) {
        std::vector<std::string_view> ids(agent_ids->begin(), agent_ids->end());
        params.push_back(pg::to_text_array(ids));
        scope = " AND agent_id = ANY($5::text[])";
    }
    // Two single-row aggregates (no GROUP BY), so the join yields exactly one row.
    const auto changes = [](const char* kind, const char* bound) {
        return std::string("count(*) FILTER (WHERE kind = '") + kind + "' AND observed_at >= " +
               bound + "::bigint)";
    };
    const std::string sql =
        "SELECT d.reporting, d.stale, c.i24, c.r24, c.u24, c.i7, c.r7, c.u7 FROM "
        "(SELECT count(*) AS reporting, count(*) FILTER (WHERE last_seen < $2::bigint) AS stale "
        "FROM software_inventory_store.inventory_state WHERE source = $1" +
        scope + ") d, (SELECT " + changes("install", "$3") + " AS i24, " +
        changes("remove", "$3") + " AS r24, " + changes("upgrade", "$3") + " AS u24, " +
        changes("install", "$4") + " AS i7, " + changes("remove", "$4") + " AS r7, " +
        changes("upgrade", "$4") +
        " AS u7 FROM software_inventory_store.software_changes WHERE observed_at >= $4::bigint" +
        scope + ") c";

    auto parse = [](const pg::PgResult& res) {
        SoftwareSummary s;
        if (PQntuples(res.get()) != 1)
            return s;
        s.devices_reporting = result_i64(res, 0, 0);
        s.devices_stale = result_i64(res, 0, 1);
        s.changes_24h = {result_i64(res, 0, 2), result_i64(res, 0, 3), result_i64(res, 0, 4)};
        s.changes_7d = {result_i64(res, 0, 5), result_i64(res, 0, 6), result_i64(res, 0, 7)};
        return s;
    };
    static SiteSamplers samplers;
    return bounded_query(pool_, metrics_, "software_summary", samplers, sql, params, parse);
}

} // namespace yuzu::server
