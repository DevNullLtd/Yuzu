#include "plugin_config_store.hpp"

#include "plugin_config_parsers.hpp"

#include "pg/pg_exec.hpp"
#include "pg/pg_migration_runner.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "pg/secret_codec.hpp"

#include <libpq-fe.h>
#include <spdlog/spdlog.h>

#include <chrono>
#include <cstdlib>
#include <optional>
#include <span>
#include <vector>

namespace yuzu::server {

namespace {

constexpr const char* kStoreName = "plugin_config_store";

// Bounded acquires (ADR-0012 §2). Reads/writes get the ordinary CRUD budget;
// the kill-switch evaluation entrypoint gets a SHORTER one — its own doc
// comment names it as a dispatch-gating hot path (mirrors
// OfflineEndpointStore's kUpsertAcquireTimeout rationale), and a fail-closed
// posture means giving up fast is always safe here (a timeout just means
// "disabled", never "enabled"). Construction is the only unbounded acquire.
constexpr std::chrono::milliseconds kReadTimeout{1500};
constexpr std::chrono::milliseconds kWriteTimeout{2000};
constexpr std::chrono::milliseconds kKillSwitchCheckTimeout{300};

// Hard cap on rows materialised by list_config (mirrors
// OfflineEndpointStore::kQueryRowCap — defensive, not expected to bind in
// practice for a config/secret plane). The value lives in plugin_config_parsers.hpp so the
// page that names it cannot drift from it.
constexpr int kRowCapInt = static_cast<int>(plugin_config::kListRowCap);

const std::vector<pg::PgMigration>& migrations() {
    // Unqualified DDL: the runner sets search_path to the store schema for
    // the migration txn. Runtime statements below schema-qualify explicitly.
    static const std::vector<pg::PgMigration> kMigrations = {
        {1,
         "CREATE TABLE configs ("
         "  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,"
         "  plugin TEXT NOT NULL,"
         "  key TEXT NOT NULL,"
         "  value TEXT NOT NULL DEFAULT '',"
         "  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),"
         "  updated_by TEXT NOT NULL DEFAULT '',"
         "  UNIQUE (plugin, key));"
         "CREATE INDEX configs_plugin_idx ON configs (plugin);"

         "CREATE TABLE secrets ("
         "  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,"
         // scope_key is the SecretCodec AAD identity (canonical
         // `<plugin>.<key>`, deterministic from the request — see
         // set_secret's doc comment for why this replaces the numeric `id`
         // as the registered pk_column).
         "  scope_key TEXT NOT NULL UNIQUE,"
         "  plugin TEXT NOT NULL,"
         "  key TEXT NOT NULL,"
         "  sealed_value BYTEA NOT NULL DEFAULT ''::bytea,"
         "  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),"
         "  updated_by TEXT NOT NULL DEFAULT '',"
         "  UNIQUE (plugin, key));"
         "CREATE INDEX secrets_plugin_idx ON secrets (plugin);"

         "CREATE TABLE kill_switches ("
         "  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,"
         "  scope_key TEXT NOT NULL UNIQUE,"
         "  plugin TEXT NOT NULL,"
         "  action TEXT NOT NULL DEFAULT '',"
         "  enabled BOOLEAN NOT NULL DEFAULT TRUE,"
         "  reason TEXT NOT NULL DEFAULT '',"
         "  set_by TEXT NOT NULL DEFAULT '',"
         "  updated_at TIMESTAMPTZ NOT NULL DEFAULT now());"
         "CREATE INDEX kill_switches_plugin_idx ON kill_switches (plugin);"},
        // v2 (#5294): per-OS kill-switch rows. scope_key stays the unique
        // identity (`<plugin>[.<action>][@<os>]`); existing rows read as os=''.
        {2, "ALTER TABLE kill_switches ADD COLUMN os TEXT NOT NULL DEFAULT '';"},
        // v3 (ADR-3006): the enablement tables. Purely additive; the SQL
        // that reads and writes them lives in EnablementStore (enablement_store.cpp),
        // which holds the contracts (counter reservation, the epoch fence, the
        // registration-order guard, the continuity anchor). enablement_meta is ONE
        // typed row (id = 1) so every writer that must serialise (counter
        // reservation, the regression freeze, the rules_version bump, the rule-count
        // cap) locks the same row.
        {3,
         "CREATE TABLE enablement_rules ("
         "  id TEXT PRIMARY KEY,"
         "  units TEXT[] NOT NULL,"
         "  selector TEXT NOT NULL,"
         "  provenance TEXT NOT NULL"
         "    CHECK (provenance IN ('operator','carried_over','system')),"
         "  actor TEXT NOT NULL DEFAULT '',"
         "  audit_ref TEXT NOT NULL DEFAULT '',"
         "  active BOOLEAN NOT NULL DEFAULT TRUE,"
         "  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),"
         "  updated_at TIMESTAMPTZ NOT NULL DEFAULT now());"

         "CREATE TABLE enablement_endpoints ("
         "  agent_id TEXT PRIMARY KEY,"
         "  hostname TEXT NOT NULL DEFAULT '',"
         "  os TEXT NOT NULL DEFAULT '',"
         "  arch TEXT NOT NULL DEFAULT '',"
         "  agent_version TEXT NOT NULL DEFAULT '',"
         // The registration-order guard: (process boot id, in-process install
         // sequence) of the registration that last wrote the identity.
         "  reg_boot_id TEXT NOT NULL DEFAULT '',"
         "  reg_seq BIGINT NOT NULL DEFAULT 0,"
         "  input_gen BIGINT NOT NULL DEFAULT 0,"
         "  resolved_version BIGINT NOT NULL DEFAULT 0,"
         "  desired_units TEXT[] NOT NULL DEFAULT '{}',"
         "  desired_hash TEXT NOT NULL DEFAULT '',"
         "  desired_epoch BIGINT NOT NULL DEFAULT 0,"
         "  desired_counter BIGINT NOT NULL DEFAULT 0,"
         "  reported_epoch BIGINT NOT NULL DEFAULT 0,"
         "  reported_counter BIGINT NOT NULL DEFAULT 0,"
         "  reported_hash TEXT NOT NULL DEFAULT '',"
         "  report_ahead BOOLEAN NOT NULL DEFAULT FALSE,"
         "  pending_since TIMESTAMPTZ NULL,"
         "  last_report_at TIMESTAMPTZ NULL,"
         "  has_held_state BOOLEAN NOT NULL DEFAULT FALSE,"
         // fillfactor 80 leaves room on each page for the hourly report write and the
         // re-resolution stamp to stay HOT; changing it after release would be a table rewrite.
         "  retired_at TIMESTAMPTZ NULL) WITH (fillfactor = 80);"
         "CREATE INDEX enablement_endpoints_resolved_idx"
         "  ON enablement_endpoints (resolved_version, agent_id) WHERE retired_at IS NULL;"
         "CREATE INDEX enablement_endpoints_report_ahead_idx"
         "  ON enablement_endpoints (agent_id) WHERE report_ahead;"

         "CREATE TABLE enablement_meta ("
         "  id SMALLINT PRIMARY KEY CHECK (id = 1),"
         "  store_id TEXT NOT NULL,"
         "  epoch BIGINT NOT NULL DEFAULT 1,"
         "  counter BIGINT NOT NULL DEFAULT 0,"
         "  rules_version BIGINT NOT NULL DEFAULT 1,"
         "  overlay_hash TEXT NOT NULL DEFAULT '',"
         "  job_cursor TEXT NOT NULL DEFAULT '',"
         // The highest leader epoch that has issued a batch. A batch UPDATE blocked on this
         // row's lock is re-checked against it after the wait (the leader_state subquery in
         // the fence is not), so a stale leader cannot be admitted behind a successor.
         "  issuer_epoch BIGINT NOT NULL DEFAULT 0,"
         "  regressed_at TIMESTAMPTZ NULL,"
         "  regressed_reason TEXT NOT NULL DEFAULT '');"
         "INSERT INTO enablement_meta (id, store_id) VALUES (1, gen_random_uuid()::text);"},
        // v4 (Echo rename, upgrade window): operator config, kill switches and enablement rules
        // follow the renamed plugin. A kill switch's scope_key is `<plugin>[.<action>][@<os>]`
        // (kill_switch_scope_key), so swapping the 3-character plugin prefix covers every form
        // (`tar`, `tar.<a>`, `tar@<os>`, `tar.<a>@<os>`) and keeps the UNIQUE scope_key identity.
        // Rows whose target already exists are left (the NOT EXISTS guards) rather than failing the
        // migration. The guards are for idempotency only: no earlier build writes an `echo` row,
        // and this step runs at construction before any seed, so a pre-existing `echo` row (which
        // would leave the matching `tar` row un-migrated and inert) can only come from hand SQL.
        // `secrets` is deliberately NOT touched: scope_key is the SecretCodec AAD, so
        // rewriting it would make every sealed value undecryptable (the echo plugin declares no
        // secret keys, so there is nothing to carry over). Idempotent.
        {4,
         "UPDATE configs SET plugin = 'echo' WHERE plugin = 'tar' AND NOT EXISTS ("
         "  SELECT 1 FROM configs c2 WHERE c2.plugin = 'echo' AND c2.key = configs.key);"
         "UPDATE kill_switches SET plugin = 'echo', scope_key = 'echo' || substr(scope_key, 4) "
         "WHERE plugin = 'tar' AND scope_key LIKE 'tar%' AND NOT EXISTS ("
         "  SELECT 1 FROM kill_switches k2 "
         "  WHERE k2.scope_key = 'echo' || substr(kill_switches.scope_key, 4));"
         "UPDATE enablement_rules SET units = ARRAY("
         "  SELECT CASE WHEN u = 'tar' THEN 'echo' "
         "              WHEN u LIKE 'tar.%' THEN 'echo.' || substr(u, 5) ELSE u END "
         "  FROM unnest(units) WITH ORDINALITY AS t(u, ord) ORDER BY ord) "
         "WHERE 'tar' = ANY(units) OR EXISTS (SELECT 1 FROM unnest(units) AS u WHERE u LIKE 'tar.%');"},
    };
    return kMigrations;
}

// ── PG result helpers (file-local — no shared header across stores; mirrors
//    auth_db.cpp / offline_endpoint_store.cpp's own file-local copies) ─────

const char* col(PGresult* res, int row, int c) {
    return PQgetisnull(res, row, c) ? "" : PQgetvalue(res, row, c);
}
std::string col_str(PGresult* res, int row, int c) { return std::string(col(res, row, c)); }
std::int64_t to_i64(const char* s) {
    if (s == nullptr || s[0] == '\0')
        return 0;
    return static_cast<std::int64_t>(std::strtoll(s, nullptr, 10));
}
bool to_bool(const char* s) { return s != nullptr && (s[0] == 't' || s[0] == 'T' || s[0] == '1'); }

std::string bytes_to_hex(std::span<const std::uint8_t> bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (std::uint8_t b : bytes) {
        out.push_back(kHex[(b >> 4) & 0xF]);
        out.push_back(kHex[b & 0xF]);
    }
    return out;
}

/// Inverse of `bytes_to_hex` for a blob this server wrote itself. An odd length or any non-hex
/// byte is nullopt: a blob that does not parse is never partially used (it would fail to decrypt
/// anyway, and the caller reports that as unavailable, never as an absent secret).
std::optional<std::vector<std::uint8_t>> hex_to_bytes(std::string_view hex) {
    if (hex.size() % 2 != 0)
        return std::nullopt;
    const auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'a' && c <= 'f')
            return c - 'a' + 10;
        if (c >= 'A' && c <= 'F')
            return c - 'A' + 10;
        return -1;
    };
    std::vector<std::uint8_t> out;
    out.reserve(hex.size() / 2);
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        const int hi = nibble(hex[i]);
        const int lo = nibble(hex[i + 1]);
        if (hi < 0 || lo < 0)
            return std::nullopt;
        out.push_back(static_cast<std::uint8_t>((hi << 4) | lo));
    }
    return out;
}

// ── Row builders ─────────────────────────────────────────────────────────

PluginConfigStore::ConfigEntry config_row(PGresult* r, int i) {
    PluginConfigStore::ConfigEntry e;
    e.plugin = col_str(r, i, 0);
    e.key = col_str(r, i, 1);
    e.value = col_str(r, i, 2);
    e.updated_at_ms = to_i64(col(r, i, 3));
    e.updated_by = col_str(r, i, 4);
    return e;
}

PluginConfigStore::KillSwitchEntry kill_switch_row(PGresult* r, int i) {
    PluginConfigStore::KillSwitchEntry e;
    e.plugin = col_str(r, i, 0);
    e.action = col_str(r, i, 1);
    e.enabled = to_bool(col(r, i, 2));
    e.reason = col_str(r, i, 3);
    e.set_by = col_str(r, i, 4);
    e.updated_at_ms = to_i64(col(r, i, 5));
    e.os = col_str(r, i, 6);
    return e;
}

} // namespace

std::string_view PluginConfigStore::to_string(Error err) {
    switch (err) {
    case Error::Unavailable: return "unavailable";
    case Error::NotFound: return "not_found";
    case Error::InvalidInput: return "invalid_input";
    case Error::WriteFailed: return "write_failed";
    case Error::SecretUnavailable: return "secret_unavailable";
    }
    return "unknown";
}

PluginConfigStore::PluginConfigStore(pg::PgPool& pool, pg::SecretCodec& secret_codec)
    : pool_(pool), secret_codec_(secret_codec) {
    // Construction-only unbounded acquire (ADR-0012 §2) — every runtime
    // acquire elsewhere in this file is bounded.
    //
    // The playbook names this sequence "the `open_with_migrations` helper"
    // (postgres-store-playbook.md §"Recipe" step 3), but no such helper is
    // defined anywhere in the tree — every existing store, including the
    // playbook's own worked reference (`offline_endpoint_store.cpp`) and
    // `auth_db.cpp`, hand-rolls exactly this acquire/run/release sequence
    // too. This mirrors that established (if undocumented-as-hand-rolled)
    // precedent rather than inventing a divergent construction path; adding
    // the actual shared helper is a substrate-level (pg/) change outside
    // this package's owned files.
    auto lease = pool_.acquire();
    if (!lease) {
        spdlog::error("PluginConfigStore: no database connection at construction ({}) — "
                      "plugin config plane disabled",
                      pool_.last_error());
        return;
    }
    if (!pg::PgMigrationRunner::run(lease.get(), kStoreName, migrations())) {
        spdlog::error("PluginConfigStore: schema migration failed — plugin config plane disabled");
        return;
    }
    lease.reset(); // release before touching the codec (never hold a lease across other work)

    // ADR-0010 register-before-init sequencing (playbook §3 / AuthDB
    // precedent): this ctor registers the column; the CALLER runs
    // secret_codec.init() immediately after this ctor returns. pk_column is
    // `scope_key` (TEXT), not the numeric `id` — see set_secret's doc
    // comment.
    if (!secret_codec_.register_secret_column({kStoreName, "secrets", "sealed_value", "scope_key"})) {
        spdlog::error("PluginConfigStore: failed to register secrets.sealed_value as a secret "
                      "column — plugin config plane disabled");
        return;
    }

    open_ = true;
    spdlog::info("PluginConfigStore: opened (schema {})", kStoreName);
}

// ── Config ───────────────────────────────────────────────────────────────

std::expected<std::vector<PluginConfigStore::ConfigEntry>, PluginConfigStore::Error>
PluginConfigStore::list_config(std::string_view plugin, bool* truncated) const {
    if (truncated != nullptr)
        *truncated = false;
    if (!open_)
        return std::unexpected(Error::Unavailable);
    if (!plugin.empty() && !plugin_config::is_valid_identifier(plugin))
        return std::unexpected(Error::InvalidInput);
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::unexpected(Error::Unavailable);

    // Fetch one row PAST the cap so a full page is distinguishable from an
    // exactly-kListRowCap-sized result — the extra row (if any) is dropped
    // below and never returned, it only flips `truncated`.
    const std::string fetch_limit = std::to_string(kRowCapInt + 1);
    pg::PgResult res =
        plugin.empty()
            ? pg::exec_params(lease.get(),
                              "SELECT plugin, key, value, "
                              "(EXTRACT(EPOCH FROM updated_at) * 1000)::bigint, updated_by "
                              "FROM plugin_config_store.configs ORDER BY plugin, key LIMIT $1",
                              std::vector<std::string>{fetch_limit})
            : pg::exec_params(lease.get(),
                              "SELECT plugin, key, value, "
                              "(EXTRACT(EPOCH FROM updated_at) * 1000)::bigint, updated_by "
                              "FROM plugin_config_store.configs WHERE plugin = $1 ORDER BY key "
                              "LIMIT $2",
                              std::vector<std::string>{std::string(plugin), fetch_limit});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(Error::Unavailable);

    int rows = PQntuples(res.get());
    if (rows > kRowCapInt) {
        rows = kRowCapInt;
        if (truncated != nullptr)
            *truncated = true;
    }
    std::vector<ConfigEntry> out;
    out.reserve(static_cast<std::size_t>(rows));
    for (int i = 0; i < rows; ++i)
        out.push_back(config_row(res.get(), i));
    return out;
}

std::expected<PluginConfigStore::ConfigEntry, PluginConfigStore::Error>
PluginConfigStore::get_config(std::string_view plugin, std::string_view key) const {
    if (!open_)
        return std::unexpected(Error::Unavailable);
    auto pk = plugin_config::parse_plugin_key(plugin, key);
    if (!pk)
        return std::unexpected(Error::InvalidInput);
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::unexpected(Error::Unavailable);
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "SELECT plugin, key, value, (EXTRACT(EPOCH FROM updated_at) * 1000)::bigint, updated_by "
        "FROM plugin_config_store.configs WHERE plugin = $1 AND key = $2",
        std::vector<std::string>{pk->plugin, pk->key});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(Error::Unavailable);
    if (PQntuples(res.get()) == 0)
        return std::unexpected(Error::NotFound);
    return config_row(res.get(), 0);
}

std::expected<PluginConfigStore::ConfigEntry, PluginConfigStore::Error>
PluginConfigStore::set_config(std::string_view plugin, std::string_view key,
                              std::string_view value, std::string_view updated_by) {
    if (!open_)
        return std::unexpected(Error::Unavailable);
    auto pk = plugin_config::parse_plugin_key(plugin, key);
    if (!pk || !plugin_config::is_valid_config_value(value) ||
        !plugin_config::is_valid_actor(updated_by))
        return std::unexpected(Error::InvalidInput);
    auto lease = pool_.try_acquire_for(kWriteTimeout);
    if (!lease)
        return std::unexpected(Error::Unavailable);
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "INSERT INTO plugin_config_store.configs (plugin, key, value, updated_by) "
        "VALUES ($1, $2, $3, $4) "
        "ON CONFLICT (plugin, key) DO UPDATE SET "
        "  value = EXCLUDED.value, updated_at = now(), updated_by = EXCLUDED.updated_by "
        "RETURNING plugin, key, value, (EXTRACT(EPOCH FROM updated_at) * 1000)::bigint, updated_by",
        std::vector<std::string>{pk->plugin, pk->key, std::string(value), std::string(updated_by)});
    if (res.status() != PGRES_TUPLES_OK || PQntuples(res.get()) == 0)
        return std::unexpected(Error::WriteFailed);
    return config_row(res.get(), 0);
}

std::expected<void, PluginConfigStore::Error> PluginConfigStore::delete_config(
    std::string_view plugin, std::string_view key) {
    if (!open_)
        return std::unexpected(Error::Unavailable);
    auto pk = plugin_config::parse_plugin_key(plugin, key);
    if (!pk)
        return std::unexpected(Error::InvalidInput);
    auto lease = pool_.try_acquire_for(kWriteTimeout);
    if (!lease)
        return std::unexpected(Error::Unavailable);
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "DELETE FROM plugin_config_store.configs WHERE plugin = $1 AND key = $2 RETURNING id",
        std::vector<std::string>{pk->plugin, pk->key});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(Error::WriteFailed);
    if (PQntuples(res.get()) == 0)
        return std::unexpected(Error::NotFound);
    return {};
}

// ── Secrets ──────────────────────────────────────────────────────────────

std::expected<PluginConfigStore::SecretMeta, PluginConfigStore::Error>
PluginConfigStore::set_secret(std::string_view plugin, std::string_view key,
                              std::string_view plaintext_value, std::string_view updated_by) {
    if (!open_)
        return std::unexpected(Error::Unavailable);
    auto pk = plugin_config::parse_plugin_key(plugin, key);
    if (!pk || !plugin_config::is_valid_secret_value(plaintext_value) ||
        !plugin_config::is_valid_actor(updated_by))
        return std::unexpected(Error::InvalidInput);

    // AAD identity is the deterministic scope_key (`<plugin>.<key>`), never
    // a DB-assigned row id — so it is known immediately, with NO get-or-
    // create round trip before encrypting. This closes two hazards the
    // id-based version had: a brand-new secret never briefly exists as a
    // committed row with an empty/invalid `sealed_value` (there is no
    // "create the row first" statement at all — the ONLY write below is the
    // one that carries the real ciphertext), and an existing secret's
    // `updated_by`/`updated_at` metadata is never touched unless encryption
    // has already succeeded (no separate pre-encrypt UPDATE exists to touch
    // it). Two concurrent writers for the SAME (plugin, key) compute the
    // IDENTICAL AAD deterministically, so — unlike a reserved-then-raced
    // numeric id — there is no window where a writer's ciphertext ends up
    // bound to an AAD identity different from the row it lands in.
    const std::string scope_key = plugin_config::canonical_plugin_key(*pk);

    const auto* bytes = reinterpret_cast<const std::uint8_t*>(plaintext_value.data());
    auto enc = secret_codec_.encrypt(
        pg::SecretCodec::SecretId{kStoreName, "secrets", "sealed_value", scope_key},
        std::span<const std::uint8_t>{bytes, plaintext_value.size()});
    if (!enc.has_value()) {
        // Encrypt failure aborts here — never write plaintext, never write
        // anything at all (ADR-0010 encrypt-failure semantics). No row of
        // any kind has been touched yet, so there is nothing to roll back.
        spdlog::error("PluginConfigStore::set_secret: encrypt failed ({})",
                      plugin_config::redact_secret_for_log(*pk));
        return std::unexpected(Error::SecretUnavailable);
    }

    // Single atomic mutate-and-return, executed only now that the sealed
    // blob is in hand — no placeholder row, no early metadata write.
    auto lease = pool_.try_acquire_for(kWriteTimeout);
    if (!lease)
        return std::unexpected(Error::Unavailable);
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "INSERT INTO plugin_config_store.secrets (scope_key, plugin, key, sealed_value, updated_by) "
        "VALUES ($1, $2, $3, decode($4, 'hex'), $5) "
        "ON CONFLICT (scope_key) DO UPDATE SET "
        "  sealed_value = EXCLUDED.sealed_value, updated_at = now(), updated_by = EXCLUDED.updated_by "
        "RETURNING plugin, key, (EXTRACT(EPOCH FROM updated_at) * 1000)::bigint, updated_by",
        std::vector<std::string>{scope_key, pk->plugin, pk->key, bytes_to_hex(*enc),
                                 std::string(updated_by)});
    if (res.status() != PGRES_TUPLES_OK || PQntuples(res.get()) == 0)
        return std::unexpected(Error::WriteFailed);

    SecretMeta meta;
    meta.plugin = col_str(res.get(), 0, 0);
    meta.key = col_str(res.get(), 0, 1);
    meta.updated_at_ms = to_i64(col(res.get(), 0, 2));
    meta.updated_by = col_str(res.get(), 0, 3);
    return meta;
}

std::expected<void, PluginConfigStore::Error> PluginConfigStore::delete_secret(
    std::string_view plugin, std::string_view key) {
    if (!open_)
        return std::unexpected(Error::Unavailable);
    auto pk = plugin_config::parse_plugin_key(plugin, key);
    if (!pk)
        return std::unexpected(Error::InvalidInput);
    auto lease = pool_.try_acquire_for(kWriteTimeout);
    if (!lease)
        return std::unexpected(Error::Unavailable);
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "DELETE FROM plugin_config_store.secrets WHERE plugin = $1 AND key = $2 RETURNING id",
        std::vector<std::string>{pk->plugin, pk->key});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(Error::WriteFailed);
    if (PQntuples(res.get()) == 0)
        return std::unexpected(Error::NotFound);
    return {};
}

std::expected<SecureBuffer, PluginConfigStore::Error>
PluginConfigStore::open_secret_for_dispatch(std::string_view plugin, std::string_view key) const {
    if (!open_)
        return std::unexpected(Error::Unavailable);
    auto pk = plugin_config::parse_plugin_key(plugin, key);
    if (!pk)
        return std::unexpected(Error::InvalidInput);
    const std::string scope_key = plugin_config::canonical_plugin_key(*pk);

    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::unexpected(Error::Unavailable); // never NotFound: a failed read is not absence
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "SELECT encode(sealed_value, 'hex') FROM plugin_config_store.secrets WHERE scope_key = $1",
        std::vector<std::string>{scope_key});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(Error::Unavailable);
    if (PQntuples(res.get()) == 0)
        return std::unexpected(Error::NotFound); // the one definitive "no such secret"
    // A row that exists but holds no usable blob is a fault (the anti-downgrade rule of ADR-0010:
    // never "no secret"), not absence.
    if (PQgetisnull(res.get(), 0, 0))
        return std::unexpected(Error::SecretUnavailable);
    const auto blob = hex_to_bytes(col(res.get(), 0, 0));
    if (!blob || blob->empty())
        return std::unexpected(Error::SecretUnavailable);

    auto dec = secret_codec_.decrypt(
        pg::SecretCodec::SecretId{kStoreName, "secrets", "sealed_value", scope_key}, *blob);
    if (!dec.has_value()) {
        // The codec has already audited and counted the failure (identifiers only).
        spdlog::warn("PluginConfigStore::open_secret_for_dispatch: decrypt failed ({})",
                     plugin_config::redact_secret_for_log(*pk));
        return std::unexpected(Error::SecretUnavailable);
    }
    return std::move(*dec);
}

// ── Kill switch ──────────────────────────────────────────────────────────

std::expected<PluginConfigStore::KillSwitchEntry, PluginConfigStore::Error>
PluginConfigStore::get_kill_switch(std::string_view plugin, std::string_view action,
                                   std::string_view os) const {
    if (!open_)
        return std::unexpected(Error::Unavailable);
    auto scope = plugin_config::parse_kill_switch_scope(plugin, action, os);
    if (!scope)
        return std::unexpected(Error::InvalidInput);
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::unexpected(Error::Unavailable);

    // One statement over every row that can influence this scope.
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "SELECT plugin, action, enabled, reason, set_by, "
        "(EXTRACT(EPOCH FROM updated_at) * 1000)::bigint, os "
        "FROM plugin_config_store.kill_switches "
        "WHERE plugin = $1 AND (action = '' OR action = $2)",
        std::vector<std::string>{scope->plugin, scope->action});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(Error::Unavailable);

    std::vector<PluginConfigStore::KillSwitchEntry> rows;
    std::vector<plugin_config::KillSwitchRowView> views;
    for (int i = 0; i < PQntuples(res.get()); ++i)
        rows.push_back(kill_switch_row(res.get(), i));
    for (const auto& r : rows)
        views.push_back({r.action, r.os, r.enabled});

    // The effective state comes from the shared pure resolver so display and
    // enforcement cannot drift.
    const auto decision = plugin_config::resolve_kill_switch(scope->action, views);
    const bool effective =
        decision.has_value() && (scope->os.empty() || !decision->contains(scope->os));

    // Per-layer winners, using the resolver's own fallback inside each layer
    // (action row, else plugin row). A row that a more specific row of the same
    // layer overrides never decided anything, so it is never attributed.
    const auto find = [&rows](std::string_view a,
                              std::string_view o) -> const PluginConfigStore::KillSwitchEntry* {
        for (const auto& row : rows)
            if (row.action == a && row.os == o)
                return &row;
        return nullptr;
    };
    const auto layer = [&find, &scope](std::string_view o) {
        const auto* r = find(scope->action, o);
        return r ? r : find("", o);
    };
    const PluginConfigStore::KillSwitchEntry* os_win = scope->os.empty() ? nullptr : layer(scope->os);
    const PluginConfigStore::KillSwitchEntry* base_win = layer("");

    // Attribute to the first disabling layer (OS layer first) when off, else the
    // most specific winner.
    const PluginConfigStore::KillSwitchEntry* pick = nullptr;
    if (!effective) {
        if (os_win && !os_win->enabled)
            pick = os_win;
        else if (base_win && !base_win->enabled)
            pick = base_win;
    } else {
        pick = os_win ? os_win : base_win;
    }
    KillSwitchEntry out;
    if (pick)
        out = *pick;
    out.plugin = scope->plugin;
    out.action = scope->action; // echo the requested scope, not the inherited row's
    out.os = scope->os;
    out.enabled = effective;
    if (pick) {
        plugin_config::KillSwitchScope src{pick->plugin, pick->action, pick->os};
        out.source = plugin_config::kill_switch_scope_key(src);
    }
    return out;
}

std::expected<PluginConfigStore::KillSwitchEntry, PluginConfigStore::Error>
PluginConfigStore::set_kill_switch(std::string_view plugin, std::string_view action, bool enabled,
                                   std::string_view reason, std::string_view set_by,
                                   std::string_view os) {
    if (!open_)
        return std::unexpected(Error::Unavailable);
    auto scope = plugin_config::parse_kill_switch_scope(plugin, action, os);
    if (!scope || !plugin_config::is_valid_reason(reason) ||
        !plugin_config::is_valid_actor(set_by))
        return std::unexpected(Error::InvalidInput);
    const std::string scope_key = plugin_config::kill_switch_scope_key(*scope);

    auto lease = pool_.try_acquire_for(kWriteTimeout);
    if (!lease)
        return std::unexpected(Error::Unavailable);
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "INSERT INTO plugin_config_store.kill_switches "
        "  (scope_key, plugin, action, enabled, reason, set_by, os) "
        "VALUES ($1, $2, $3, $4::boolean, $5, $6, $7) "
        "ON CONFLICT (scope_key) DO UPDATE SET "
        "  enabled = EXCLUDED.enabled, reason = EXCLUDED.reason, set_by = EXCLUDED.set_by, "
        "  updated_at = now() "
        "RETURNING plugin, action, enabled, reason, set_by, "
        "  (EXTRACT(EPOCH FROM updated_at) * 1000)::bigint, os",
        std::vector<std::string>{scope_key, scope->plugin, scope->action,
                                 enabled ? "true" : "false", std::string(reason),
                                 std::string(set_by), scope->os});
    if (res.status() != PGRES_TUPLES_OK || PQntuples(res.get()) == 0)
        return std::unexpected(Error::WriteFailed);
    auto entry = kill_switch_row(res.get(), 0);
    entry.source = scope_key;
    return entry;
}

bool PluginConfigStore::seed_kill_switch_default_off(std::string_view plugin,
                                                      std::string_view reason,
                                                      std::string_view os) {
    return seed_default_off_row(plugin, "", reason, os);
}

bool PluginConfigStore::seed_default_off_row(std::string_view plugin, std::string_view action,
                                             std::string_view reason, std::string_view os) {
    if (!open_)
        return false;
    auto scope = plugin_config::parse_kill_switch_scope(plugin, action, os);
    if (!scope || !plugin_config::is_valid_reason(reason) ||
        !plugin_config::is_valid_actor("system"))
        return false;
    const std::string scope_key = plugin_config::kill_switch_scope_key(*scope);

    auto lease = pool_.try_acquire_for(kWriteTimeout);
    if (!lease) {
        spdlog::error("PluginConfigStore: kill-switch seed for {} failed: no connection lease ({})",
                      scope_key, pool_.last_error());
        return false;
    }
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "INSERT INTO plugin_config_store.kill_switches "
        "  (scope_key, plugin, action, enabled, reason, set_by, os) "
        "VALUES ($1, $2, $3, FALSE, $4, 'system', $5) "
        "ON CONFLICT (scope_key) DO NOTHING",
        std::vector<std::string>{scope_key, scope->plugin, scope->action, std::string(reason),
                                 scope->os});
    if (res.status() != PGRES_COMMAND_OK) {
        spdlog::error("PluginConfigStore: kill-switch seed for {} failed: {}", scope_key,
                      PQresultErrorMessage(res.get()));
        return false;
    }
    return true;
}

bool PluginConfigStore::action_allowed(std::string_view plugin, std::string_view action) const {
    return kill_switch_decision(plugin, action).has_value();
}

std::optional<std::unordered_set<std::string>>
PluginConfigStore::kill_switch_decision(std::string_view plugin, std::string_view action) const {
    // Every read that could not answer collapses to "no decision" here: fail closed.
    return kill_switch_decision_checked(plugin, action).value_or(std::nullopt);
}

std::expected<std::optional<std::unordered_set<std::string>>, PluginConfigStore::Error>
PluginConfigStore::kill_switch_decision_checked(std::string_view plugin,
                                                std::string_view action) const {
    if (!open_)
        return std::unexpected(Error::Unavailable); // degraded/unopened, never "enabled"
    auto scope = plugin_config::parse_kill_switch_scope(plugin, action);
    if (!scope)
        return std::unexpected(Error::InvalidInput); // an unresolvable scope is never "allowed"

    auto lease = pool_.try_acquire_for(kKillSwitchCheckTimeout);
    if (!lease)
        return std::unexpected(Error::Unavailable); // lease timeout

    // ONE statement covering every scope level (not sequential ones) — a
    // single SELECT reads a single MVCC snapshot, so a concurrently-committed
    // disable can never land in a gap between "checked the action row" and
    // "fell back to the plugin row" (the TOCTOU this function exists to close).
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "SELECT action, os, enabled FROM plugin_config_store.kill_switches "
        "WHERE plugin = $1 AND (action = '' OR action = $2)",
        std::vector<std::string>{scope->plugin, scope->action});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(Error::Unavailable); // query failure

    const int n = PQntuples(res.get());
    // The views point into `res`, which outlives them; resolve_kill_switch
    // returns an owning set, so nothing escapes this scope.
    std::vector<plugin_config::KillSwitchRowView> views;
    views.reserve(static_cast<std::size_t>(n));
    for (int i = 0; i < n; ++i)
        views.push_back(
            {col(res.get(), i, 0), col(res.get(), i, 1), to_bool(col(res.get(), i, 2))});
    return plugin_config::resolve_kill_switch(scope->action, views);
}

} // namespace yuzu::server
