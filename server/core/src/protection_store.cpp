#include "protection_store.hpp"

#include "pg/pg_array.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_migration_runner.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

#include <yuzu/metrics.hpp>

#include <libpq-fe.h>
#include <spdlog/spdlog.h>

#include <atomic>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <system_error>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::server {

namespace {

constexpr const char* kStoreName = "protection_store";

// ADR-0012 lease discipline: the ingest methods run on the gRPC thread (direct ReportInventory and
// the gateway ProxyInventory), so they give up fast on a saturated pool; the agent resends next
// cycle.
constexpr std::chrono::milliseconds kIngestAcquireTimeout{500};
constexpr std::chrono::milliseconds kQueryAcquireTimeout{3000};
// The staleness count may run on a shared serial sweep: a short acquire and a per-statement cap.
constexpr std::chrono::milliseconds kStaleCountAcquireTimeout{250};

const std::vector<pg::PgMigration>& migrations() {
    // Unqualified DDL: the runner sets `search_path` to the store schema for the migration
    // transaction. Runtime statements below schema-qualify explicitly.
    static const std::vector<pg::PgMigration> kMigrations = {
        {1,
         // One header per agent. content_hash is the SHA-256 of the RAW received report, taken
         // by the ingest seam and stored verbatim. first_seen/last_seen/updated_at are the
         // SERVER receipt time (ADR-0016 clock rule); the staleness read keys on last_seen.
         "CREATE TABLE agent_state ("
         "  agent_id     TEXT PRIMARY KEY,"
         "  content_hash TEXT NOT NULL DEFAULT '',"
         "  first_seen   TIMESTAMPTZ NOT NULL,"
         "  last_seen    TIMESTAMPTZ NOT NULL,"
         "  updated_at   TIMESTAMPTZ NOT NULL);"
         "CREATE INDEX agent_state_lastseen_idx ON agent_state (last_seen);"
         // One row per section per agent: the level and reason of the latest report, and the
         // server time the section's rows were last confirmed. NULL = never read in full, so the
         // rows below (none) are not a confirmed answer.
         "CREATE TABLE section_status ("
         "  agent_id     TEXT NOT NULL REFERENCES agent_state (agent_id) ON DELETE CASCADE,"
         "  section      TEXT NOT NULL,"
         "  level        TEXT NOT NULL,"
         "  reason       TEXT NOT NULL DEFAULT '',"
         "  confirmed_at TIMESTAMPTZ,"
         "  PRIMARY KEY (agent_id, section));"
         "CREATE TABLE av_product ("
         "  agent_id TEXT NOT NULL REFERENCES agent_state (agent_id) ON DELETE CASCADE,"
         "  name     TEXT NOT NULL,"
         "  state    TEXT NOT NULL,"
         "  PRIMARY KEY (agent_id, name));"
         // At most one row per agent. A date the agent did not report is NULL.
         "CREATE TABLE av_status ("
         "  agent_id         TEXT PRIMARY KEY REFERENCES agent_state (agent_id) ON DELETE CASCADE,"
         "  realtime         TEXT NOT NULL,"
         "  definitions_date DATE);"
         "CREATE TABLE encryption_volume ("
         "  agent_id TEXT NOT NULL REFERENCES agent_state (agent_id) ON DELETE CASCADE,"
         "  volume   TEXT NOT NULL,"
         "  state    TEXT NOT NULL,"
         "  method   TEXT NOT NULL DEFAULT '',"
         "  PRIMARY KEY (agent_id, volume));"},
        {2, "CREATE TABLE watched_service ("
            "  agent_id TEXT NOT NULL REFERENCES agent_state (agent_id) ON DELETE CASCADE,"
            "  name     TEXT NOT NULL,"
            "  state    TEXT NOT NULL CHECK (state IN ('running', 'stopped', 'not_found')),"
            "  PRIMARY KEY (agent_id, name));"},
    };
    return kMigrations;
}

using Params = std::vector<std::string>;

// ── Read-degrade observability (#1675 convention) ────────────────────────────
constexpr const char* kReasonStoreNotOpen = "store_not_open";
constexpr const char* kReasonPoolTimeout = "pool_acquire_timeout";
constexpr const char* kReasonQueryError = "query_error";
constexpr std::uint64_t kReadDegradeLogSample = 100;
constexpr std::int64_t kDegradeEpisodeGapSecs = 60;

struct DegradeSampler {
    std::atomic<std::uint64_t> count{0};
    std::atomic<std::int64_t> last_ts{0};
};

// Counts one degraded read and says whether to log it: the first of an episode, then every
// hundredth, so an outage cannot flood the log.
bool note_read_degrade(yuzu::MetricsRegistry* metrics, const char* reason, DegradeSampler& s) {
    if (metrics)
        metrics->counter("yuzu_inventory_read_degrade_total",
                         {{"reason", reason}, {"source", "protection"}})
            .increment();
    const std::int64_t now = std::chrono::duration_cast<std::chrono::seconds>(
                                 std::chrono::system_clock::now().time_since_epoch())
                                 .count();
    const std::int64_t prev = s.last_ts.exchange(now, std::memory_order_relaxed);
    const std::uint64_t n = s.count.fetch_add(1, std::memory_order_relaxed) + 1;
    return prev == 0 || (now - prev) > kDegradeEpisodeGapSecs || (n % kReadDegradeLogSample) == 0;
}

std::int64_t result_i64(const pg::PgResult& res, int row, int col) {
    const char* txt = PQgetvalue(res.get(), row, col);
    const auto len = static_cast<std::size_t>(PQgetlength(res.get(), row, col));
    std::int64_t v = 0;
    std::from_chars(txt, txt + len, v);
    return v;
}

std::optional<std::int64_t> result_opt_i64(const pg::PgResult& res, int row, int col) {
    if (PQgetisnull(res.get(), row, col))
        return std::nullopt;
    return result_i64(res, row, col);
}

std::string result_str(const pg::PgResult& res, int row, int col) {
    return PQgetvalue(res.get(), row, col);
}

bool ok_cmd(const pg::PgResult& r) {
    return r.status() == PGRES_COMMAND_OK;
}

// Replace one section's rows. Runs only for a section at level `ok`: an `ok` section with no rows
// clears what was stored, which is a real answer ("none found").
bool replace_av_products(PGconn* c, const std::string& id,
                         const std::vector<ProtectionAvProduct>& rows) {
    if (!ok_cmd(pg::exec_params(c, "DELETE FROM protection_store.av_product WHERE agent_id = $1",
                                Params{id})))
        return false;
    if (rows.empty())
        return true;
    std::vector<std::string_view> names, states;
    for (const auto& r : rows) {
        names.emplace_back(r.name);
        states.emplace_back(r.state);
    }
    Params p;
    p.push_back(id);
    p.push_back(pg::to_text_array(names));
    p.push_back(pg::to_text_array(states));
    return ok_cmd(pg::exec_params(c,
                                  "INSERT INTO protection_store.av_product (agent_id, name, state) "
                                  "SELECT $1, n, s FROM unnest($2::text[], $3::text[]) AS t(n, s)",
                                  p));
}

bool replace_av_status(PGconn* c, const std::string& id,
                       const std::optional<ProtectionAvStatus>& row) {
    if (!ok_cmd(pg::exec_params(c, "DELETE FROM protection_store.av_status WHERE agent_id = $1",
                                Params{id})))
        return false;
    if (!row)
        return true;
    return ok_cmd(pg::exec_params(
        c,
        "INSERT INTO protection_store.av_status (agent_id, realtime, definitions_date) "
        "VALUES ($1, $2, NULLIF($3, '')::date)",
        Params{id, row->realtime, row->definitions_date}));
}

bool replace_volumes(PGconn* c, const std::string& id, const std::vector<ProtectionVolume>& rows) {
    if (!ok_cmd(pg::exec_params(
            c, "DELETE FROM protection_store.encryption_volume WHERE agent_id = $1", Params{id})))
        return false;
    if (rows.empty())
        return true;
    std::vector<std::string_view> volumes, states, methods;
    for (const auto& r : rows) {
        volumes.emplace_back(r.volume);
        states.emplace_back(r.state);
        methods.emplace_back(r.method);
    }
    Params p;
    p.push_back(id);
    p.push_back(pg::to_text_array(volumes));
    p.push_back(pg::to_text_array(states));
    p.push_back(pg::to_text_array(methods));
    return ok_cmd(pg::exec_params(
        c,
        "INSERT INTO protection_store.encryption_volume (agent_id, volume, state, method) "
        "SELECT $1, v, s, m FROM unnest($2::text[], $3::text[], $4::text[]) AS t(v, s, m)",
        p));
}

bool replace_services(PGconn* c, const std::string& id,
                      const std::vector<ProtectionService>& rows) {
    if (!ok_cmd(pg::exec_params(
            c, "DELETE FROM protection_store.watched_service WHERE agent_id = $1", Params{id})))
        return false;
    if (rows.empty())
        return true;
    std::vector<std::string_view> names, states;
    for (const auto& r : rows) {
        names.emplace_back(r.name);
        states.emplace_back(r.state);
    }
    Params p;
    p.push_back(id);
    p.push_back(pg::to_text_array(names));
    p.push_back(pg::to_text_array(states));
    return ok_cmd(
        pg::exec_params(c,
                        "INSERT INTO protection_store.watched_service (agent_id, name, state) "
                        "SELECT $1, n, s FROM unnest($2::text[], $3::text[]) AS t(n, s)",
                        p));
}

} // namespace

ProtectionStore::ProtectionStore(pg::PgPool& pool) : pool_(pool) {
    auto lease = pool_.acquire();
    if (!lease) {
        spdlog::error("ProtectionStore: no database connection at construction ({}) — protection "
                      "persistence disabled",
                      pool_.last_error());
        return;
    }
    if (!pg::PgMigrationRunner::run(lease.get(), kStoreName, migrations())) {
        spdlog::error(
            "ProtectionStore: schema migration failed — protection persistence disabled");
        return;
    }
    open_ = true;
}

bool ProtectionStore::replace_report(std::string_view agent_id, std::string_view content_hash,
                                     const ProtectionReport& report) {
    if (!open_ || agent_id.empty())
        return false;
    const std::string id{agent_id};
    const std::string hash{content_hash};

    const bool ok = pool_.with_txn_for(kIngestAcquireTimeout, [&](PGconn* c) -> bool {
        // Serialise concurrent replaces and the decommission delete for THIS agent (the app_usage
        // precedent). Blocking on purpose, bounded by the pool's lock timeout; the key is salted
        // so another store's same-agent work never contends. A hash-only touch takes no lock: it
        // is one statement that waits on a replace's row lock (touch_if_current).
        if (pg::exec_params(
                c, "SELECT pg_advisory_xact_lock(hashtextextended('protection:' || $1, 0))",
                Params{id})
                .status() != PGRES_TUPLES_OK)
            return false;
        // Header first: the children's foreign keys target it. first_seen is kept on conflict.
        if (pg::exec_params(c,
                            "INSERT INTO protection_store.agent_state "
                            "(agent_id, content_hash, first_seen, last_seen, updated_at) "
                            "VALUES ($1, $2, now(), now(), now()) "
                            "ON CONFLICT (agent_id) DO UPDATE SET "
                            "  content_hash = EXCLUDED.content_hash, "
                            "  last_seen = EXCLUDED.last_seen, "
                            "  updated_at = EXCLUDED.updated_at "
                            "RETURNING agent_id",
                            Params{id, hash})
                .status() != PGRES_TUPLES_OK)
            return false;
        for (std::size_t i = 0; i < kProtectionSectionNames.size(); ++i) {
            const auto& s = report.sections[i];
            // confirmed_at moves only for an `ok` section; any other level keeps the old value,
            // because the rows it describes were not re-read.
            if (!ok_cmd(pg::exec_params(
                    c,
                    "INSERT INTO protection_store.section_status "
                    "(agent_id, section, level, reason, confirmed_at) "
                    "VALUES ($1, $2, $3::text, $4, CASE WHEN $3::text = 'ok' THEN now() END) "
                    "ON CONFLICT (agent_id, section) DO UPDATE SET "
                    "  level = EXCLUDED.level, "
                    "  reason = EXCLUDED.reason, "
                    "  confirmed_at = CASE WHEN EXCLUDED.level = 'ok' THEN now() "
                    "                      ELSE protection_store.section_status.confirmed_at END",
                    Params{id, std::string(kProtectionSectionNames[i]), s.level, s.reason})))
                return false;
        }
        const bool products_ok = report.sections[0].level == "ok";
        const bool status_ok = report.sections[1].level == "ok";
        const bool volumes_ok = report.sections[2].level == "ok";
        if (products_ok && !replace_av_products(c, id, report.av_products))
            return false;
        if (status_ok && !replace_av_status(c, id, report.av_status))
            return false;
        if (volumes_ok && !replace_volumes(c, id, report.volumes))
            return false;
        if (report.sections[3].level == "ok" && !replace_services(c, id, report.services))
            return false;
        return true;
    });
    if (!ok)
        spdlog::warn("ProtectionStore: replace transaction failed for agent={} ({})", agent_id,
                     pool_.last_error());
    return ok;
}

ProtectionTouch ProtectionStore::touch_if_current(std::string_view agent_id,
                                                  std::string_view content_hash) {
    if (!open_ || agent_id.empty())
        return ProtectionTouch::degraded;
    auto lease = pool_.try_acquire_for(kIngestAcquireTimeout);
    if (!lease) {
        spdlog::warn("ProtectionStore: touch skipped for agent={}, no connection ({})", agent_id,
                     pool_.last_error());
        return ProtectionTouch::degraded;
    }
    // ONE statement. The header update waits on a concurrent replace's row lock and is then
    // re-evaluated against the new hash, so a replace that lands first is never touched as if it
    // were the report the agent meant. The data-modifying CTE `c` runs whether or not it is
    // referenced, and sees only the header rows `t` touched.
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "WITH t AS ("
        "  UPDATE protection_store.agent_state SET last_seen = now(), updated_at = now() "
        "  WHERE agent_id = $1 AND content_hash = $2 RETURNING agent_id), "
        "c AS ("
        "  UPDATE protection_store.section_status s SET confirmed_at = now() "
        "  FROM t WHERE s.agent_id = t.agent_id AND s.level = 'ok' RETURNING s.agent_id) "
        "SELECT count(*) FROM t",
        Params{std::string(agent_id), std::string(content_hash)});
    if (res.status() != PGRES_TUPLES_OK || PQntuples(res.get()) != 1) {
        spdlog::warn("ProtectionStore: touch failed for agent={}: {}", agent_id,
                     PQerrorMessage(lease.get()));
        return ProtectionTouch::degraded;
    }
    return std::string_view(PQgetvalue(res.get(), 0, 0)) == "1" ? ProtectionTouch::touched
                                                                : ProtectionTouch::no_match;
}

std::expected<ProtectionSnapshot, ProtectionReadError>
ProtectionStore::snapshot(std::string_view agent_id) {
    static DegradeSampler sampler;
    const auto degraded = [&](const char* reason, const std::string& why) {
        if (note_read_degrade(metrics_, reason, sampler))
            spdlog::warn("ProtectionStore: snapshot degraded for agent={}: {}", agent_id, why);
        return std::unexpected(ProtectionReadError::kDegraded);
    };
    if (!open_)
        return degraded(kReasonStoreNotOpen, "store not open");
    if (agent_id.empty())
        return std::unexpected(ProtectionReadError::kNotFound);

    // One REPEATABLE READ transaction, so a replace or erasure landing between the reads cannot
    // pair rows from one report with a status from another.
    ProtectionSnapshot snap;
    bool found = false;
    std::string error_msg;
    const std::string id{agent_id};
    const bool ok = pool_.with_txn_for(kQueryAcquireTimeout, [&](PGconn* c) -> bool {
        pg::PgResult iso{PQexec(c, "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")};
        if (iso.status() != PGRES_COMMAND_OK) {
            error_msg = std::string("isolation: ") + PQerrorMessage(c);
            return false;
        }
        pg::PgResult hdr = pg::exec_params(
            c,
            "SELECT content_hash, (extract(epoch from first_seen)*1000)::bigint, "
            "(extract(epoch from last_seen)*1000)::bigint "
            "FROM protection_store.agent_state WHERE agent_id = $1",
            Params{id});
        if (hdr.status() != PGRES_TUPLES_OK) {
            error_msg = std::string("header: ") + PQerrorMessage(c);
            return false;
        }
        if (PQntuples(hdr.get()) == 0)
            return true; // never stored: found stays false
        found = true;
        snap.content_hash = result_str(hdr, 0, 0);
        snap.first_seen_ms = result_i64(hdr, 0, 1);
        snap.last_seen_ms = result_i64(hdr, 0, 2);

        // A section the header has no row for cannot occur (replace_report writes all four);
        // the default level keeps such a record from reading as healthy.
        for (auto& s : snap.report.sections)
            s.level = "unavailable";
        pg::PgResult sec = pg::exec_params(
            c,
            "SELECT section, level, reason, (extract(epoch from confirmed_at)*1000)::bigint "
            "FROM protection_store.section_status WHERE agent_id = $1",
            Params{id});
        if (sec.status() != PGRES_TUPLES_OK) {
            error_msg = std::string("sections: ") + PQerrorMessage(c);
            return false;
        }
        for (int i = 0; i < PQntuples(sec.get()); ++i) {
            const std::string name = result_str(sec, i, 0);
            for (std::size_t k = 0; k < kProtectionSectionNames.size(); ++k) {
                if (name != kProtectionSectionNames[k])
                    continue;
                snap.report.sections[k] = {result_str(sec, i, 1), result_str(sec, i, 2)};
                snap.confirmed_at_ms[k] = result_opt_i64(sec, i, 3);
            }
        }
        pg::PgResult prod = pg::exec_params(
            c,
            "SELECT name, state FROM protection_store.av_product WHERE agent_id = $1 "
            "ORDER BY name",
            Params{id});
        if (prod.status() != PGRES_TUPLES_OK) {
            error_msg = std::string("av_product: ") + PQerrorMessage(c);
            return false;
        }
        for (int i = 0; i < PQntuples(prod.get()); ++i)
            snap.report.av_products.push_back({result_str(prod, i, 0), result_str(prod, i, 1)});
        pg::PgResult st = pg::exec_params(
            c,
            "SELECT realtime, coalesce(to_char(definitions_date, 'YYYY-MM-DD'), '') "
            "FROM protection_store.av_status WHERE agent_id = $1",
            Params{id});
        if (st.status() != PGRES_TUPLES_OK) {
            error_msg = std::string("av_status: ") + PQerrorMessage(c);
            return false;
        }
        if (PQntuples(st.get()) == 1)
            snap.report.av_status = ProtectionAvStatus{result_str(st, 0, 0), result_str(st, 0, 1)};
        pg::PgResult vol = pg::exec_params(
            c,
            "SELECT volume, state, method FROM protection_store.encryption_volume "
            "WHERE agent_id = $1 ORDER BY volume",
            Params{id});
        if (vol.status() != PGRES_TUPLES_OK) {
            error_msg = std::string("encryption_volume: ") + PQerrorMessage(c);
            return false;
        }
        for (int i = 0; i < PQntuples(vol.get()); ++i)
            snap.report.volumes.push_back(
                {result_str(vol, i, 0), result_str(vol, i, 1), result_str(vol, i, 2)});
        pg::PgResult svc = pg::exec_params(
            c,
            "SELECT name, state FROM protection_store.watched_service WHERE agent_id = $1 "
            "ORDER BY name",
            Params{id});
        if (svc.status() != PGRES_TUPLES_OK) {
            error_msg = std::string("watched_service: ") + PQerrorMessage(c);
            return false;
        }
        for (int i = 0; i < PQntuples(svc.get()); ++i)
            snap.report.services.push_back({result_str(svc, i, 0), result_str(svc, i, 1)});
        return true;
    });
    if (!ok) {
        // An empty message means the transaction never ran: no connection inside the lease bound.
        if (error_msg.empty())
            return degraded(kReasonPoolTimeout, "no connection: " + pool_.last_error());
        return degraded(kReasonQueryError, error_msg);
    }
    if (!found)
        return std::unexpected(ProtectionReadError::kNotFound);
    return snap;
}

bool ProtectionStore::delete_agent(std::string_view agent_id) {
    if (agent_id.empty()) {
        spdlog::warn("ProtectionStore: delete_agent called with an empty agent_id — refusing");
        return false;
    }
    if (!open_)
        return false;
    const std::string id{agent_id};
    // The header's foreign keys cascade to the other five tables, so one DELETE erases the agent
    // whole. The lock is the one the writes take (decommission against an in-flight replace).
    const bool committed = pool_.with_txn_for(kIngestAcquireTimeout, [&](PGconn* c) -> bool {
        if (pg::exec_params(
                c, "SELECT pg_advisory_xact_lock(hashtextextended('protection:' || $1, 0))",
                Params{id})
                .status() != PGRES_TUPLES_OK)
            return false;
        return ok_cmd(pg::exec_params(
            c, "DELETE FROM protection_store.agent_state WHERE agent_id = $1", Params{id}));
    });
    if (!committed)
        spdlog::debug("ProtectionStore: delete_agent did not commit for agent={} ({})", agent_id,
                      pool_.last_error());
    return committed;
}

std::optional<std::int64_t> ProtectionStore::count_stale_agents(std::int64_t stale_before_secs) {
    if (!open_)
        return std::nullopt;
    std::optional<std::int64_t> result;
    pool_.with_txn_for(kStaleCountAcquireTimeout, [&](PGconn* c) -> bool {
        if (!ok_cmd(pg::exec_params(c, "SET LOCAL statement_timeout = '250ms'", Params{})))
            return false;
        pg::PgResult res = pg::exec_params(
            c,
            "SELECT count(*) FROM protection_store.agent_state WHERE last_seen < to_timestamp($1)",
            Params{std::to_string(stale_before_secs)});
        if (res.status() != PGRES_TUPLES_OK || PQntuples(res.get()) != 1)
            return false;
        result = result_i64(res, 0, 0);
        return true;
    });
    return result;
}

} // namespace yuzu::server
