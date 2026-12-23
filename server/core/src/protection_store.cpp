#include "protection_store.hpp"

#include "pg/pg_array.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_migration_runner.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

#include <libpq-fe.h>
#include <spdlog/spdlog.h>

#include <chrono>
#include <cstddef>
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
    };
    return kMigrations;
}

using Params = std::vector<std::string>;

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
        // Serialise concurrent replaces, touches and the decommission delete for THIS agent
        // (the app_usage precedent). Blocking on purpose, bounded by the pool's lock timeout;
        // the key is salted so another store's same-agent work never contends.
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

} // namespace yuzu::server
