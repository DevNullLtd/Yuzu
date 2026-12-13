#include "inventory_store.hpp"

#include "pg/pg_array.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_migration_runner.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "typed_inventory_sources.hpp"

#include <yuzu/log_token.hpp>
#include <yuzu/metrics.hpp>
#include <yuzu/server/auth.hpp> // auth::kMaxAgentIdLength (the ingest key bound)

#include <libpq-fe.h>
#include <nlohmann/json.hpp>
#include <spdlog/spdlog.h>

#include <algorithm>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cctype>
#include <cstdint>
#include <string_view>
#include <thread>
#include <utility>

namespace yuzu::server {

namespace {

constexpr const char* kStoreName = "inventory_store";

// Bounded acquires (ADR-0012 lease discipline). Ingest runs on the gRPC/
// gateway thread so it must give up fast on a saturated pool — best-effort,
// the agent's next report re-sends the same blob. Reads get a longer budget
// since they back interactive REST/MCP/dashboard callers.
constexpr std::chrono::milliseconds kIngestAcquireTimeout{500};
constexpr std::chrono::milliseconds kQueryAcquireTimeout{3000};
// Bound bytes returned by libpq as well as row count. Generic plugin blobs can
// be multi-MiB; a row-only cap still permits a single query to OOM the server.
constexpr std::int64_t kQueryByteCap = 8 * 1024 * 1024;

// Read-degrade reason labels (mirror SoftwareInventoryStore / DeviceInventoryStore
// / the alert taxonomy). Shared counter, distinguished by the "source" label.
constexpr const char* kReasonStoreNotOpen = "store_not_open";
constexpr const char* kReasonPoolTimeout = "pool_acquire_timeout";
constexpr const char* kReasonQueryError = "query_error";
constexpr const char* kReasonInvalidKey = "invalid_key";
constexpr const char* kReasonSourceLimit = "source_limit";
constexpr const char* kReasonStale = "stale"; // conflict-predicate suppression (H2)
constexpr const char* kDegradeSource = "generic";
// Sample the per-site degrade WARN (leading edge of an episode, then every Nth)
// so a sustained PG outage cannot flood the log — the counter is the continuous
// signal, the log a sampled breadcrumb. Values match the sibling stores.
constexpr std::uint64_t kReadDegradeLogSample = 100;
constexpr std::int64_t kDegradeEpisodeGapSecs = 60;

const std::vector<pg::PgMigration>& migrations() {
    // Unqualified DDL: the runner sets `search_path` to the store schema for
    // the migration transaction, so these tables land in `inventory_store`.
    // Runtime statements below schema-qualify explicitly.
    static const std::vector<pg::PgMigration> kMigrations = {
        {1, "CREATE TABLE inventory_data ("
            "  agent_id     TEXT NOT NULL,"
            "  plugin       TEXT NOT NULL,"
            "  data_json    TEXT NOT NULL DEFAULT '{}',"
            "  collected_at BIGINT NOT NULL DEFAULT 0,"
            "  PRIMARY KEY (agent_id, plugin));"
            "CREATE INDEX inventory_data_plugin_idx ON inventory_data (plugin);"
            "CREATE INDEX inventory_data_collected_idx ON inventory_data (collected_at);"},
        {2,
         // Backfill stamp (ADR-0009/0037) — retired, #3623 (v5 below drops the
         // table; its sole writer, migrate_from_sqlite, is gone). Kept
         // unmodified for the historical migration ladder: v2's published
         // shape stays immutable, later reconciliation terms are append-only
         // migrations, same rule that applied while this was live.
         "CREATE TABLE backfill_state ("
         "  id           INT PRIMARY KEY,"
         "  migrated_at  BIGINT NOT NULL,"
         "  legacy_rows  BIGINT NOT NULL DEFAULT 0);"},
        {3, "ALTER TABLE backfill_state "
            "ADD COLUMN source_rows BIGINT NOT NULL DEFAULT 0, "
            "ADD COLUMN conflicts BIGINT NOT NULL DEFAULT 0, "
            "ADD COLUMN skipped_blank_key BIGINT NOT NULL DEFAULT 0, "
            "ADD COLUMN skipped_typed BIGINT NOT NULL DEFAULT 0;"},
        {4, "ALTER TABLE backfill_state "
            "ADD COLUMN IF NOT EXISTS skipped_bad BIGINT NOT NULL DEFAULT 0;"},
        // migrate_from_sqlite() retired (#3623, ADR-0037 Update) — backfill_state was its
        // sole idempotency marker. Appended at the next free slot, never renumbering v1-v4
        // (PgMigrationRunner applies only version > current — renumbering an already-shipped
        // version re-applies it against a database that already ran it).
        {5, "DROP TABLE IF EXISTS backfill_state;"},
        // The paged walk orders by (agent_id, plugin) in byte order, which the primary key
        // (database collation) cannot serve. Without this index every page sorts the whole matching
        // set. The two settings keep the pool's 30 s statement timeout from cancelling the build (a
        // failed open refuses boot) and bound the wait for the table lock at 30 s.
        {6, "SET LOCAL lock_timeout = '30s'; SET LOCAL statement_timeout = 0; "
            "CREATE INDEX IF NOT EXISTS inventory_data_walk_idx "
            "ON inventory_data (agent_id COLLATE \"C\", plugin COLLATE \"C\");"},
    };
    return kMigrations;
}

std::int64_t now_secs() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

// True when `s` is empty or contains only whitespace — the GDPR orphan guard
// (UP-7): a blank agent_id/plugin must never be written (upsert), because the
// decommission cascade's empty-id short-circuit could never reach it, leaving
// an un-erasable row.
bool is_blank(std::string_view s) {
    return std::all_of(s.begin(), s.end(), [](unsigned char c) { return std::isspace(c) != 0; });
}

// Parse a Postgres text-format integer cell into int64 (count(*)/MAX()/etc.
// are text on the wire). Mirrors SoftwareInventoryStore::result_i64.
std::int64_t result_i64(const pg::PgResult& res, int row, int col) {
    const char* txt = PQgetvalue(res.get(), row, col);
    const auto len = static_cast<std::size_t>(PQgetlength(res.get(), row, col));
    std::int64_t v = 0;
    std::from_chars(txt, txt + len, v); // leaves v=0 on parse failure/NULL
    return v;
}

// Affected-row count for a just-executed command (INSERT/UPDATE/DELETE) via
// `PQcmdTuples` — safe here because this connection is exclusively ours for
// the duration of the transaction (unlike the SQLite `sqlite3_changes()`
// anti-pattern, #1033, whose hazard is a RACE on a connection shared across
// threads/FULLMUTEX; a single-owner libpq connection has no such race).
std::int64_t affected_rows(const pg::PgResult& res) {
    const char* txt = PQcmdTuples(res.get());
    if (!txt || txt[0] == '\0')
        return 0;
    std::int64_t v = 0;
    std::from_chars(txt, txt + std::string_view(txt).size(), v);
    return v;
}

// The typed-source read filter (ADR-0070 D12): every generic read binds this as a
// `text[]` and excludes `plugin <> ALL(...)`, so a typed source's stray row is never
// readable here whether or not the boot purge has reached it. Built once from
// kTypedInventorySources, the one list, through pg::to_text_array, which quotes and
// escapes every element.
const std::string& typed_sources_param() {
    static const std::string param = pg::to_text_array(
        std::vector<std::string_view>(kTypedInventorySources.begin(), kTypedInventorySources.end()));
    return param;
}

// The agent-scope restriction as ONE `text[]` bind parameter (so libpq's 65,535-parameter ceiling is
// irrelevant at any set size). `pg::to_text_array` quotes and escapes every element, so a hostile id
// round-trips as data. The views borrow `ids`, which the caller keeps alive across the call.
std::string agent_scope_param(const std::vector<std::string>& ids) {
    std::vector<std::string_view> views;
    views.reserve(ids.size());
    for (const auto& id : ids)
        views.emplace_back(id);
    return pg::to_text_array(views);
}

// ── Read-degrade observability (shared yuzu_inventory_read_degrade_total) ────

struct DegradeSampler {
    std::atomic<std::uint64_t> count{0};
    std::atomic<std::int64_t> last_ts{0};
};
struct DegradeLog {
    bool should_log;
    std::uint64_t occurrence;
};

// Leading edge of an episode, then every kReadDegradeLogSample-th event: the shared WARN sampler.
DegradeLog sample_log(DegradeSampler& s) {
    const std::int64_t now = now_secs();
    const std::int64_t prev = s.last_ts.exchange(now, std::memory_order_relaxed);
    const std::uint64_t n = s.count.fetch_add(1, std::memory_order_relaxed) + 1;
    const bool new_episode = prev == 0 || (now - prev) > kDegradeEpisodeGapSecs;
    return {new_episode || (n % kReadDegradeLogSample) == 0, n};
}

DegradeLog note_read_degrade(yuzu::MetricsRegistry* metrics, const char* reason,
                             DegradeSampler& s) {
    if (metrics)
        metrics
            ->counter("yuzu_inventory_read_degrade_total",
                      {{"reason", reason}, {"source", kDegradeSource}})
            .increment();
    return sample_log(s);
}

// Ingest (upsert) drop counter — a dropped write previously had no metric
// (UP-3/4): sre needs to see this independent of the spdlog::warn breadcrumb.
void note_ingest_dropped(yuzu::MetricsRegistry* metrics, const char* reason) {
    if (metrics)
        metrics->counter("yuzu_inventory_ingest_dropped_total", {{"reason", reason}}).increment();
}

} // namespace

// ── Construction ─────────────────────────────────────────────────────────────

InventoryStore::InventoryStore(pg::PgPool& pool) : pool_(pool) {
    auto lease = pool_.acquire();
    if (!lease) {
        spdlog::error("InventoryStore: no database connection at construction ({}) — generic "
                      "inventory persistence disabled",
                      pool_.last_error());
        return;
    }
    if (!pg::PgMigrationRunner::run(lease.get(), kStoreName, migrations())) {
        spdlog::error("InventoryStore: schema migration failed — generic inventory persistence "
                      "disabled");
        return;
    }
    open_ = true;
}

// ── Upsert (fail-soft ingest) ────────────────────────────────────────────────

void InventoryStore::upsert(const std::string& agent_id, const std::string& plugin,
                            const std::string& data_json, int64_t collected_at) {
    // Both ids are agent-supplied: every log line below renders a bounded prefix through
    // `log_token`, never the raw bytes.
    const auto token = [](std::string_view id) {
        return ::yuzu::log_token(id.substr(0, 64));
    };
    if (!open_) {
        spdlog::warn("InventoryStore: upsert skipped for agent={} plugin={}, store not open",
                     token(agent_id), token(plugin));
        note_ingest_dropped(metrics_, kReasonStoreNotOpen);
        return;
    }
    // GDPR orphan guard (IS5/UP-7): reject before ever reaching SQL — a blank
    // key would be un-erasable by the decommission cascade's empty-id guard.
    if (is_blank(agent_id) || is_blank(plugin)) {
        spdlog::warn("InventoryStore: upsert rejected: blank agent_id/plugin (agent={} plugin={})",
                     token(agent_id), token(plugin));
        note_ingest_dropped(metrics_, kReasonInvalidKey);
        return;
    }
    // Key bound (the cursor contract, `inventory_model.hpp`): a stored key must fit a page cursor
    // token, so an `agent_id` over the registry bound or a `plugin` over `kMaxPluginBytes` is
    // refused here, the ONE write path of this store (ProxyInventory is its only caller). Only
    // this entry is dropped: the caller's loop goes on with the report's other sources. The refusal
    // is permanent for that key (every report is refused, and a row stored under it by an earlier
    // build is never refreshed again). The WARN is sampled: an agent can repeat it on every report.
    if (agent_id.size() > auth::kMaxAgentIdLength || plugin.size() > kMaxPluginBytes) {
        spdlog::debug("InventoryStore: upsert refused (key over the bound) agent={} plugin={}",
                      token(agent_id), token(plugin));
        static DegradeSampler sampler;
        if (const auto d = sample_log(sampler); d.should_log)
            spdlog::warn("InventoryStore: upsert rejected: key over the bound (agent_id {} bytes, "
                         "plugin {} bytes, max {} and {}) agent={} plugin={} (occurrence {})",
                         agent_id.size(), plugin.size(), auth::kMaxAgentIdLength, kMaxPluginBytes,
                         token(agent_id), token(plugin), d.occurrence);
        note_ingest_dropped(metrics_, kReasonInvalidKey);
        return;
    }
    // Zero means "not supplied"; a negative value is a nonsense epoch no honest agent sends and
    // would otherwise be stored and sorted last. Both take the server receipt time.
    if (collected_at <= 0)
        collected_at = now_secs();
    // Governance H2 (2026-07-29): CLAMP the agent-supplied clock to server
    // receipt time — the stale-overwrite guard below compares collected_at,
    // so without a clamp ONE future-skewed (or hostile) report pins its row
    // forever: every later honest report fails the conflict predicate,
    // updates zero rows, and returns success. Same defect the sibling
    // SoftwareInventoryStore already fixed (#1685, ADR-0016 Update
    // 2026-06-27, incl. its migration v3 clamp for pre-fix rows) and the
    // standing clock-guard rule: on an endpoint the user controls, a quiet
    // reset IS the bypass. Backfill is unaffected (legacy rows predate now).
    if (collected_at > now_secs())
        collected_at = now_secs();
    auto lease = pool_.try_acquire_for(kIngestAcquireTimeout);
    if (!lease) {
        spdlog::warn("InventoryStore: upsert skipped for agent={} plugin={}, no connection ({})",
                     token(agent_id), token(plugin), pool_.last_error());
        note_ingest_dropped(metrics_, kReasonPoolTimeout);
        return;
    }
    // ONE statement decides the source cap and writes the row, with no lock or transaction. A key
    // the agent holds is always written; a new one only while the agent holds fewer generic rows
    // than the cap (concurrent writers can pass it by the number in flight).
    // Stale-overwrite guard (IS6/UP-8): a reordered/duplicate OLDER report
    // must never clobber a newer row — the WHERE clause on the conflict
    // action only fires the UPDATE when the incoming row is at least as
    // fresh as what's stored (equal collected_at still updates, matching the
    // pre-existing same-instant re-report behaviour).
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "WITH gate AS (SELECT EXISTS (SELECT 1 FROM inventory_store.inventory_data "
        "WHERE agent_id = $1::text AND plugin = $2::text) "
        "OR (SELECT COUNT(*) FROM inventory_store.inventory_data "
        "WHERE agent_id = $1::text AND plugin <> ALL($6::text[])) < $5::bigint AS admit), "
        "written AS ("
        "INSERT INTO inventory_store.inventory_data (agent_id, plugin, data_json, collected_at) "
        "SELECT $1::text, $2::text, $3::text, $4::bigint FROM gate WHERE admit "
        "ON CONFLICT (agent_id, plugin) DO UPDATE SET "
        "data_json = EXCLUDED.data_json, collected_at = EXCLUDED.collected_at "
        "WHERE EXCLUDED.collected_at >= inventory_store.inventory_data.collected_at "
        "RETURNING 1) "
        "SELECT admit, (SELECT COUNT(*) FROM written) FROM gate",
        std::vector<std::string>{agent_id, plugin, data_json, std::to_string(collected_at),
                                 std::to_string(kMaxSourcesPerAgent), typed_sources_param()});
    if (res.status() != PGRES_TUPLES_OK || PQntuples(res.get()) != 1) {
        spdlog::warn("InventoryStore: upsert failed for agent={} plugin={}: {}", token(agent_id),
                     token(plugin), PQerrorMessage(lease.get()));
        note_ingest_dropped(metrics_, kReasonQueryError);
        return;
    }
    if (PQgetvalue(res.get(), 0, 0)[0] != 't') {
        spdlog::debug("InventoryStore: upsert refused (source limit) agent={} plugin={}",
                      token(agent_id), token(plugin));
        static DegradeSampler sampler;
        if (const auto d = sample_log(sampler); d.should_log)
            spdlog::warn("InventoryStore: upsert rejected: the agent already holds {} or more "
                         "sources agent={} plugin={} (occurrence {})",
                         kMaxSourcesPerAgent, token(agent_id), token(plugin), d.occurrence);
        note_ingest_dropped(metrics_, kReasonSourceLimit);
        return;
    }
    // Governance H2, observability half: a conflict-predicate suppression
    // (stored row is newer) writes ZERO rows while the statement still succeeds
    // — without this check a suppressed write is invisible
    // (no log, no metric), which is exactly how the pre-clamp freeze hid.
    // With the clamp above this now only fires for genuinely-reordered older
    // reports (and any row pinned ahead by a PRE-clamp deployment — those
    // drain as their stored collected_at ages past now).
    if (result_i64(res, 0, 1) == 0) {
        note_ingest_dropped(metrics_, kReasonStale);
        spdlog::debug("InventoryStore: upsert suppressed stale report for agent={} plugin={} "
                      "(incoming collected_at={} older than stored)",
                      token(agent_id), token(plugin), collected_at);
    }
}

// ── List tables (authoritative read) ─────────────────────────────────────────

std::optional<std::vector<InventoryTable>>
InventoryStore::list_tables(const InventoryAgentScope& scope) const {
    if (!open_) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonStoreNotOpen, sampler); d.should_log)
            spdlog::warn("InventoryStore: list_tables degraded — store not open (occurrence {})",
                         d.occurrence);
        return std::nullopt;
    }
    auto lease = pool_.try_acquire_for(kQueryAcquireTimeout);
    if (!lease) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonPoolTimeout, sampler); d.should_log)
            spdlog::warn(
                "InventoryStore: list_tables degraded — no connection ({}) (occurrence {})",
                pool_.last_error(), d.occurrence);
        return std::nullopt;
    }
    // Engaged-and-empty is deny-all. Checked after the open and lease checks, so a closed or
    // saturated store is still a degrade and never reads as "no tables".
    if (scope && scope->empty())
        return std::vector<InventoryTable>{};
    std::vector<std::string> params;
    params.push_back(typed_sources_param());
    std::string where = " WHERE plugin <> ALL($1::text[])";
    if (scope) {
        where += " AND agent_id = ANY($2::text[])";
        params.push_back(agent_scope_param(*scope));
    }
    pg::PgResult res = pg::exec_params(
        lease.get(),
        ("SELECT plugin, COUNT(DISTINCT agent_id) AS agent_count, "
         "MAX(collected_at) AS last_collected "
         "FROM inventory_store.inventory_data" +
         where + " GROUP BY plugin ORDER BY plugin")
            .c_str(),
        params);
    if (res.status() != PGRES_TUPLES_OK) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonQueryError, sampler); d.should_log)
            spdlog::warn("InventoryStore: list_tables degraded — query failed: {} (occurrence {})",
                         PQerrorMessage(lease.get()), d.occurrence);
        return std::nullopt;
    }
    std::vector<InventoryTable> out;
    const int n = PQntuples(res.get());
    out.reserve(static_cast<std::size_t>(n));
    for (int i = 0; i < n; ++i) {
        InventoryTable t;
        t.plugin = PQgetvalue(res.get(), i, 0);
        t.agent_count = result_i64(res, i, 1);
        t.last_collected = result_i64(res, i, 2);
        out.push_back(std::move(t));
    }
    return out;
}

// ── Get single record (authoritative, three-state) ──────────────────────────

std::expected<std::optional<InventoryRecord>, InventoryReadError>
InventoryStore::get(const std::string& agent_id, const std::string& plugin,
                    const InventoryAgentScope& scope) const {
    if (!open_) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonStoreNotOpen, sampler); d.should_log)
            spdlog::warn("InventoryStore: get degraded — store not open (occurrence {})",
                         d.occurrence);
        return std::unexpected(InventoryReadError::kDegraded);
    }
    auto lease = pool_.try_acquire_for(kQueryAcquireTimeout);
    if (!lease) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonPoolTimeout, sampler); d.should_log)
            spdlog::warn("InventoryStore: get degraded — no connection ({}) (occurrence {})",
                         pool_.last_error(), d.occurrence);
        return std::unexpected(InventoryReadError::kDegraded);
    }
    // Out of scope reads as genuinely absent; engaged-and-empty is deny-all (after the open and
    // lease checks, so a degraded store is still a degrade).
    if (scope && scope->empty())
        return std::optional<InventoryRecord>{std::nullopt};
    std::vector<std::string> params{agent_id, plugin, typed_sources_param()};
    std::string sql = "SELECT agent_id, plugin, data_json, collected_at "
                      "FROM inventory_store.inventory_data WHERE agent_id = $1 AND plugin = $2 "
                      "AND plugin <> ALL($3::text[])";
    if (scope) {
        sql += " AND agent_id = ANY($4::text[])";
        params.push_back(agent_scope_param(*scope));
    }
    pg::PgResult res = pg::exec_params(lease.get(), sql.c_str(), params);
    if (res.status() != PGRES_TUPLES_OK) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonQueryError, sampler); d.should_log)
            spdlog::warn("InventoryStore: get degraded — query failed: {} (occurrence {})",
                         PQerrorMessage(lease.get()), d.occurrence);
        return std::unexpected(InventoryReadError::kDegraded);
    }
    if (PQntuples(res.get()) == 0)
        return std::optional<InventoryRecord>{std::nullopt}; // genuinely absent, not a degrade

    InventoryRecord r;
    r.agent_id = PQgetvalue(res.get(), 0, 0);
    r.plugin = PQgetvalue(res.get(), 0, 1);
    r.data_json = PQgetvalue(res.get(), 0, 2);
    r.collected_at = result_i64(res, 0, 3);
    return std::optional<InventoryRecord>{std::move(r)};
}

// ── Query (authoritative read) ───────────────────────────────────────────────

std::optional<std::vector<InventoryRecord>>
InventoryStore::query(const InventoryQuery& q, const InventoryAgentScope& scope, bool* truncated,
                      InventoryPageInfo* page) const {
    if (truncated)
        *truncated = false;
    if (page)
        *page = InventoryPageInfo{};
    if (!open_) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonStoreNotOpen, sampler); d.should_log)
            spdlog::warn("InventoryStore: query degraded — store not open (occurrence {})",
                         d.occurrence);
        return std::nullopt;
    }
    auto lease = pool_.try_acquire_for(kQueryAcquireTimeout);
    if (!lease) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonPoolTimeout, sampler); d.should_log)
            spdlog::warn("InventoryStore: query degraded — no connection ({}) (occurrence {})",
                         pool_.last_error(), d.occurrence);
        return std::nullopt;
    }

    // Engaged-and-empty is deny-all: no SQL, no truncation, an empty page. It sits AFTER the open
    // and lease checks so a closed or saturated store is still a degrade, never an empty answer.
    if (scope && scope->empty())
        return std::vector<InventoryRecord>{};

    int limit = q.limit > 0 ? q.limit : 100;
    if (limit > kInventoryQueryRowCap)
        limit = kInventoryQueryRowCap;

    std::vector<std::string> params;
    int p = 0;
    std::string where = " WHERE plugin <> ALL($" + std::to_string(++p) + "::text[])";
    params.push_back(typed_sources_param());
    if (!q.agent_id.empty()) {
        where += " AND agent_id = $" + std::to_string(++p);
        params.push_back(q.agent_id);
    }
    if (!q.plugin.empty()) {
        where += " AND plugin = $" + std::to_string(++p);
        params.push_back(q.plugin);
    }
    if (scope) {
        where += " AND agent_id = ANY($" + std::to_string(++p) + "::text[])";
        params.push_back(agent_scope_param(*scope));
    }
    if (q.since) {
        where += " AND collected_at >= $" + std::to_string(++p) + "::bigint";
        params.push_back(std::to_string(*q.since));
    }
    if (q.until) {
        where += " AND collected_at <= $" + std::to_string(++p) + "::bigint";
        params.push_back(std::to_string(*q.until));
    }
    // The rows the read's filters and scope match, without a page's walk position.
    const std::string matched = where;
    if (q.walk && q.walk->after) {
        // Keyset position over the paged order `(agent_id, plugin)`. The row comparison and every
        // ORDER BY below spell the two ids `COLLATE "C"` (byte order), so they agree and neither
        // follows the database collation: a key held by a client between two page reads means the
        // same position after a locale-library upgrade or on a replica whose library differs (the
        // device-CI keyset does the same, see `device_inventory_store.cpp`). Both ids are NOT
        // NULL. Every value is a bind parameter, never spliced into the statement text.
        const int a = ++p;
        const int pl = ++p;
        where += " AND (agent_id COLLATE \"C\", plugin COLLATE \"C\") > ($" + std::to_string(a) +
                 "::text, $" + std::to_string(pl) + "::text)";
        params.push_back(q.walk->after->agent_id);
        params.push_back(q.walk->after->plugin);
    }
    // Devices over a per-agent bound are decided over the rows the read matches (`matched`) and
    // removed BEFORE the order, the limit and the byte cap, in the same statement, so the list and
    // the rows come from one snapshot.
    std::string oversize_ctes;
    std::string oversize_filter;
    std::string oversize_meta;
    std::string oversize_columns;
    if (q.exclude_oversize_agents) {
        const int rows_param = ++p;
        const int bytes_param = ++p;
        const int listed_param = ++p;
        params.push_back(std::to_string(kBulkReadMaxRowsPerAgent));
        params.push_back(std::to_string(kBulkReadMaxBytesPerAgent));
        params.push_back(std::to_string(kMaxExcludedAgentsListed));
        oversize_ctes = "oversize AS (SELECT agent_id FROM inventory_store.inventory_data" +
                        matched + " GROUP BY agent_id HAVING COUNT(*) > $" +
                        std::to_string(rows_param) +
                        "::bigint OR SUM(octet_length(data_json)::bigint + octet_length(agent_id)"
                        " + octet_length(plugin) + 8) > $" +
                        std::to_string(bytes_param) + "::bigint), ";
        oversize_filter = " AND NOT EXISTS (SELECT 1 FROM oversize o"
                          " WHERE o.agent_id = inventory_data.agent_id)";
        oversize_meta = ", (SELECT COUNT(*)::bigint FROM oversize) AS excluded_count,"
                        " (SELECT json_agg(f.agent_id ORDER BY f.agent_id COLLATE \"C\") FROM"
                        " (SELECT agent_id FROM oversize ORDER BY agent_id COLLATE \"C\" LIMIT $" +
                        std::to_string(listed_param) + "::bigint) f) AS excluded_ids";
        // The list is copied onto ONE result row (the first of the page, or the lone row of an
        // empty one), not onto every row.
        oversize_columns = ", meta.excluded_count,"
                           " CASE WHEN k.rn IS NULL OR k.rn = 1 THEN meta.excluded_ids END";
    }
    // Two separate statements (not one chained `++p` expression): the
    // relative evaluation order of multiple `++p` calls combined via
    // `operator+` on the same line is unspecified/unsequenced between
    // sibling subexpressions — a latent correctness bug the compiler now
    // flags (-Wunsequenced), fixed while touching this code.
    const int limit_param = ++p;
    const int byte_cap_param = ++p;
    // The one total order of this read: the paged order when a walk is asked for (see the keyset
    // note above), else newest first.
    const std::string by_key = "agent_id COLLATE \"C\", plugin COLLATE \"C\"";
    const std::string order =
        " ORDER BY " + (q.walk ? by_key : "collected_at DESC, " + by_key);
    std::string sql =
        "WITH " + oversize_ctes +
        "raw_keys AS ("
        " SELECT agent_id, plugin, collected_at, octet_length(data_json)::bigint AS data_bytes"
        " FROM inventory_store.inventory_data" +
        where + oversize_filter + order + " LIMIT $" + std::to_string(limit_param) +
        "::bigint), candidate_keys AS ("
        " SELECT agent_id, plugin, collected_at,"
        " SUM(data_bytes + octet_length(agent_id) + octet_length(plugin) + 8)"
        " OVER (" +
        order + ") AS cumulative_bytes, ROW_NUMBER() OVER (" + order +
        ") AS rn"
        " FROM raw_keys), bounded_keys AS ("
        " SELECT * FROM candidate_keys WHERE cumulative_bytes <= $" +
        std::to_string(byte_cap_param) +
        "::bigint), meta AS ("
        " SELECT COUNT(*)::bigint AS candidate_count,"
        " (SELECT COUNT(*)::bigint FROM bounded_keys) AS bounded_count,"
        " (SELECT agent_id FROM candidate_keys" +
        order +
        " LIMIT 1) AS first_agent,"
        " (SELECT plugin FROM candidate_keys" +
        order + " LIMIT 1) AS first_plugin" + oversize_meta +
        " FROM candidate_keys)"
        " SELECT d.agent_id, d.plugin, d.data_json, d.collected_at,"
        " meta.candidate_count, meta.bounded_count,"
        // Only the empty page over an oversized first row reads these; a key is not copied
        // onto every row otherwise.
        " CASE WHEN meta.bounded_count = 0 THEN meta.first_agent END,"
        " CASE WHEN meta.bounded_count = 0 THEN meta.first_plugin END" +
        oversize_columns +
        " FROM meta LEFT JOIN bounded_keys k ON TRUE"
        " LEFT JOIN inventory_store.inventory_data d"
        " ON d.agent_id = k.agent_id AND d.plugin = k.plugin" +
        (q.walk
             ? " ORDER BY d.agent_id COLLATE \"C\", d.plugin COLLATE \"C\""
             : " ORDER BY d.collected_at DESC, d.agent_id COLLATE \"C\", d.plugin COLLATE \"C\"");
    params.push_back(std::to_string(limit));
    params.push_back(std::to_string(kQueryByteCap));

    pg::PgResult res = pg::exec_params(lease.get(), sql.c_str(), params);
    if (res.status() != PGRES_TUPLES_OK) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonQueryError, sampler); d.should_log)
            spdlog::warn("InventoryStore: query degraded — query failed: {} (occurrence {})",
                         PQerrorMessage(lease.get()), d.occurrence);
        return std::nullopt;
    }
    std::vector<InventoryRecord> out;
    const int n = PQntuples(res.get());
    const auto candidate_count = n > 0 ? result_i64(res, 0, 4) : 0;
    const auto bounded_count = n > 0 ? result_i64(res, 0, 5) : 0;
    out.reserve(static_cast<std::size_t>(bounded_count));
    for (int i = 0; i < n; ++i) {
        // The meta LEFT JOIN returns one all-NULL data row when the first blob
        // alone exceeds the byte budget; keep the truncation signal but no row.
        if (PQgetisnull(res.get(), i, 0))
            continue;
        InventoryRecord r;
        r.agent_id = PQgetvalue(res.get(), i, 0);
        r.plugin = PQgetvalue(res.get(), i, 1);
        r.data_json = PQgetvalue(res.get(), i, 2);
        r.collected_at = result_i64(res, i, 3);
        out.push_back(std::move(r));
    }
    // Truncation signal (IS4/UP-5/UP-6): the result count hit the effective
    // limit, so more rows may exist past what is returned — a silent cap
    // here can omit agents from a fleet action without any indication. The
    // hard-cap case gets a WARN (a caller asked for more than the store will
    // ever return in one call); a caller-supplied smaller limit gets a debug
    // breadcrumb (expected/routine pagination-adjacent truncation).
    const bool row_truncated = candidate_count == limit;
    const bool byte_truncated = bounded_count < candidate_count;
    const std::int64_t excluded =
        q.exclude_oversize_agents && n > 0 ? result_i64(res, 0, 8) : std::int64_t{0};
    std::vector<std::string> excluded_ids;
    if (excluded > 0) {
        if (!PQgetisnull(res.get(), 0, 9)) {
            auto ids = nlohmann::json::parse(PQgetvalue(res.get(), 0, 9), nullptr, false);
            if (ids.is_array())
                for (auto& id : ids)
                    if (id.is_string())
                        excluded_ids.push_back(id.get<std::string>());
        }
        if (metrics_)
            metrics_->counter("yuzu_inventory_bulk_read_excluded_devices_total")
                .increment(static_cast<double>(excluded));
        static DegradeSampler sampler;
        if (const auto d = sample_log(sampler); d.should_log)
            spdlog::warn(
                "InventoryStore: fleet-wide read left out {} device(s) over the "
                "per-device limit, first agent={} (occurrence {})",
                excluded,
                excluded_ids.empty()
                    ? std::string{}
                    : ::yuzu::log_token(std::string_view(excluded_ids.front()).substr(0, 64)),
                d.occurrence);
    }
    if (page) {
        page->row_limit_reached = row_truncated;
        page->byte_capped = byte_truncated;
        page->candidate_rows = candidate_count;
        page->returned_rows = static_cast<std::int64_t>(out.size());
        page->excluded_agent_count = excluded;
        page->excluded_agents = std::move(excluded_ids);
        // Rows were selected but the first alone is over the byte budget: name it, so the caller
        // can step past it (the empty page still advances).
        if (out.empty() && byte_truncated && candidate_count > 0 && n > 0 &&
            !PQgetisnull(res.get(), 0, 6) && !PQgetisnull(res.get(), 0, 7)) {
            page->first_candidate =
                InventoryRowKey{PQgetvalue(res.get(), 0, 6), PQgetvalue(res.get(), 0, 7)};
        }
    }
    if (row_truncated || byte_truncated) {
        if (truncated)
            *truncated = true; // governance M1: in-process signal, see header
        if (metrics_)
            metrics_->counter("yuzu_inventory_query_truncated_total").increment();
        if (byte_truncated)
            spdlog::warn("InventoryStore: query hit the aggregate byte cap ({} bytes) — result "
                         "is truncated",
                         kQueryByteCap);
        else if (limit == kInventoryQueryRowCap)
            spdlog::warn("InventoryStore: query hit the hard row cap ({}) — result is truncated, "
                         "more rows may exist",
                         kInventoryQueryRowCap);
        else
            spdlog::debug("InventoryStore: query result truncated at limit={} — more rows may "
                          "exist",
                          limit);
    }
    return out;
}

// ── Get agent inventory (delegates to query) ─────────────────────────────────

std::optional<std::vector<InventoryRecord>>
InventoryStore::get_agent_inventory(const std::string& agent_id, const InventoryAgentScope& scope,
                                    bool* truncated, InventoryPageInfo* page) const {
    InventoryQuery q;
    q.agent_id = agent_id;
    q.limit = 1000;
    return query(q, scope, truncated, page);
}

// ── Delete agent ──────────────────────────────────────────────────────────────

bool InventoryStore::delete_agent(const std::string& agent_id) {
    // Empty-id guard, matching every sibling PG store: never run a
    // `DELETE ... WHERE agent_id = ''` (a footgun, never a fleet wipe). The
    // decommission cascade already short-circuits an empty id to all-Skipped,
    // but guarding here keeps that safety local to the store.
    if (agent_id.empty())
        return false;
    if (!open_) {
        spdlog::debug("InventoryStore: delete_agent skipped for agent={}, store not open",
                      agent_id);
        return false;
    }
    auto lease = pool_.try_acquire_for(kIngestAcquireTimeout);
    if (!lease) {
        spdlog::debug("InventoryStore: delete_agent skipped for agent={}, no connection ({})",
                      agent_id, pool_.last_error());
        return false;
    }
    pg::PgResult res = pg::exec_params(
        lease.get(), "DELETE FROM inventory_store.inventory_data WHERE agent_id = $1",
        std::vector<std::string>{agent_id});
    if (res.status() != PGRES_COMMAND_OK) {
        spdlog::debug("InventoryStore: delete_agent failed for agent={}: {}", agent_id,
                      PQerrorMessage(lease.get()));
        return false;
    }
    return true;
}

// ── Bounded purge of typed-source rows ───────────────────────────────────────

namespace {
// One keyset batch: lock (FOR UPDATE SKIP LOCKED, so two replicas never time each other
// out) at most $2 rows of the typed sources strictly after the (agent_id, plugin) cursor
// in primary-key order, delete exactly those, and report the count, the last key deleted
// (so the next batch resumes there instead of rescanning the head of the table) and
// whether typed rows remain that this batch did not take (a peer holds them locked);
// the remaining-rows probe only runs when the batch took nothing.
constexpr const char* kPurgeBatchSql =
    "WITH b AS (SELECT agent_id, plugin FROM inventory_store.inventory_data "
    "WHERE plugin = ANY($1::text[]) AND (agent_id, plugin) > ($3::text, $4::text) "
    "ORDER BY agent_id, plugin LIMIT $2::int FOR UPDATE SKIP LOCKED), "
    "del AS (DELETE FROM inventory_store.inventory_data d USING b "
    "WHERE d.agent_id = b.agent_id AND d.plugin = b.plugin RETURNING 1) "
    "SELECT (SELECT count(*) FROM del), l.agent_id, l.plugin, "
    "CASE WHEN EXISTS (SELECT 1 FROM b) THEN false ELSE EXISTS (SELECT 1 FROM "
    "inventory_store.inventory_data u WHERE u.plugin = ANY($1::text[]) AND (u.agent_id, "
    "u.plugin) > ($3::text, $4::text)) END "
    "FROM (SELECT 1) x LEFT JOIN (SELECT agent_id, plugin FROM b "
    "ORDER BY agent_id DESC, plugin DESC LIMIT 1) l ON true";
// Per-batch server-side bound (SET LOCAL, so it never leaks onto the pooled connection).
constexpr const char* kPurgeTimeout = "SET LOCAL statement_timeout = '20s'";

std::string trimmed_error(PGconn* c) {
    std::string e = PQerrorMessage(c) ? PQerrorMessage(c) : "";
    while (!e.empty() && (e.back() == '\n' || e.back() == '\r'))
        e.pop_back();
    return e.empty() ? std::string("unknown error") : e;
}
} // namespace

std::optional<InventoryStore::PurgeBatch>
InventoryStore::purge_batch(int max_rows, const std::string& after_agent,
                            const std::string& after_plugin, const TypedPurgeOptions* hook,
                            std::string* err) {
    const auto fail = [&](std::string why) -> std::optional<PurgeBatch> {
        spdlog::debug("InventoryStore: typed purge batch failed: {}", why);
        if (err)
            *err = std::move(why);
        return std::nullopt;
    };
    if (!open_)
        return fail("store not open");
    auto lease = pool_.try_acquire_for(kIngestAcquireTimeout);
    if (!lease)
        return fail("no connection (" + pool_.last_error() + ")");
    // Test hook, after the lease is held: makes the batch fail like a statement error.
    if (hook && hook->test_fail_batch && hook->test_fail_batch(max_rows))
        return fail("injected batch failure");
    pg::PgResult begin{PQexec(lease.get(), "BEGIN")};
    if (begin.status() != PGRES_COMMAND_OK)
        return fail(trimmed_error(lease.get()));
    pg::PgTxn txn{lease.get()};
    pg::PgResult to{PQexec(lease.get(), kPurgeTimeout)};
    if (to.status() != PGRES_COMMAND_OK)
        return fail(trimmed_error(lease.get()));
    pg::PgResult res = pg::exec_params(
        lease.get(), kPurgeBatchSql,
        std::vector<std::string>{typed_sources_param(), std::to_string(max_rows), after_agent,
                                 after_plugin});
    if (res.status() != PGRES_TUPLES_OK || PQntuples(res.get()) != 1)
        return fail(trimmed_error(lease.get()));
    PurgeBatch out;
    const char* cnt = PQgetvalue(res.get(), 0, 0);
    std::from_chars(cnt, cnt + std::string_view(cnt).size(), out.deleted);
    if (!PQgetisnull(res.get(), 0, 1)) {
        out.last_agent = PQgetvalue(res.get(), 0, 1);
        out.last_plugin = PQgetvalue(res.get(), 0, 2);
    }
    out.more_locked = std::string_view(PQgetvalue(res.get(), 0, 3)) == "t";
    if (!txn.commit())
        return fail(trimmed_error(lease.get()));
    return out;
}

std::optional<std::int64_t> InventoryStore::purge_typed_sources_batch(int max_rows) {
    if (max_rows <= 0)
        return std::int64_t{0};
    const auto b = purge_batch(max_rows, {}, {}, nullptr, nullptr);
    if (!b)
        return std::nullopt;
    return b->deleted;
}

InventoryStore::TypedPurgeResult
InventoryStore::drain_typed_sources(const TypedPurgeOptions& opt,
                                    const std::function<bool()>& should_stop) {
    TypedPurgeResult r;
    const auto stopped = [&] { return should_stop && should_stop(); };
    // Sleep in <=50 ms slices so a shutdown is never held up by a pause or a backoff.
    const auto nap = [&](std::chrono::milliseconds d) {
        while (d.count() > 0 && !stopped()) {
            const auto slice = std::min(d, std::chrono::milliseconds{50});
            std::this_thread::sleep_for(slice);
            d -= slice;
        }
    };
    const auto give_up = [&](std::string cause) {
        r.status = TypedPurgeStatus::kFailed;
        r.cause = std::move(cause);
        if (metrics_)
            metrics_->counter("yuzu_inventory_typed_purge_failures_total").increment();
        return r;
    };
    int batch = std::max(1, opt.batch_rows);
    const int floor_rows = std::max(1, std::min(opt.min_batch_rows, batch));
    int failures = 0; // consecutive failed or fully-locked batches
    std::string cur_agent, cur_plugin;
    bool rescanned = false;
    for (;;) {
        if (stopped()) {
            r.status = TypedPurgeStatus::kStopped;
            return r;
        }
        std::string err;
        const auto b = purge_batch(batch, cur_agent, cur_plugin, &opt, &err);
        if (!b) {
            if (++failures > opt.max_attempts)
                return give_up("batch failed after " + std::to_string(opt.max_attempts) +
                               " retries (last batch size " + std::to_string(batch) +
                               "): " + err);
            batch = std::max(floor_rows, batch / 2);
            nap(opt.backoff * failures);
            continue;
        }
        if (b->deleted == 0 && b->more_locked) {
            // Typed rows remain but a peer holds them locked: this is NOT completion.
            // Yield and retry from the start (locked rows may sit behind the cursor).
            if (++failures > opt.max_attempts)
                return give_up("typed rows remain but stayed locked by another session across " +
                               std::to_string(opt.max_attempts) + " retries");
            cur_agent.clear();
            cur_plugin.clear();
            rescanned = false;
            nap(opt.backoff * failures);
            continue;
        }
        failures = 0;
        if (b->deleted == 0) {
            // The cursor only moves forward; one rescan from the start catches a stray
            // row an older server wrote behind it while we drained.
            if (!cur_agent.empty() || !cur_plugin.empty()) {
                if (rescanned) {
                    r.status = TypedPurgeStatus::kCompleted;
                    return r;
                }
                rescanned = true;
                cur_agent.clear();
                cur_plugin.clear();
                continue;
            }
            r.status = TypedPurgeStatus::kCompleted;
            return r;
        }
        r.rows += b->deleted;
        if (metrics_)
            metrics_->counter("yuzu_inventory_typed_purge_rows_total")
                .increment(static_cast<double>(b->deleted));
        cur_agent = b->last_agent;
        cur_plugin = b->last_plugin;
        nap(opt.pause);
    }
}

// ── Count (authoritative read) ───────────────────────────────────────────────

std::optional<int64_t> InventoryStore::count() const {
    if (!open_) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonStoreNotOpen, sampler); d.should_log)
            spdlog::warn("InventoryStore: count degraded — store not open (occurrence {})",
                         d.occurrence);
        return std::nullopt;
    }
    auto lease = pool_.try_acquire_for(kQueryAcquireTimeout);
    if (!lease) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonPoolTimeout, sampler); d.should_log)
            spdlog::warn("InventoryStore: count degraded — no connection ({}) (occurrence {})",
                         pool_.last_error(), d.occurrence);
        return std::nullopt;
    }
    pg::PgResult res = pg::exec_params(lease.get(),
                                       "SELECT COUNT(*) FROM inventory_store.inventory_data "
                                       "WHERE plugin <> ALL($1::text[])",
                                       std::vector<std::string>{typed_sources_param()});
    if (res.status() != PGRES_TUPLES_OK) {
        static DegradeSampler sampler;
        if (const auto d = note_read_degrade(metrics_, kReasonQueryError, sampler); d.should_log)
            spdlog::warn("InventoryStore: count degraded — query failed: {} (occurrence {})",
                         PQerrorMessage(lease.get()), d.occurrence);
        return std::nullopt;
    }
    return result_i64(res, 0, 0);
}

} // namespace yuzu::server
