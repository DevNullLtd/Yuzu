#include "ca_store.hpp"
#include "ca_store_series_rules.hpp"

#include "pg/pg_exec.hpp"
#include "pg/pg_migration_runner.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "utf8_sanitize.hpp"
#include "x509_ca.hpp"

#include <libpq-fe.h>
#include <spdlog/spdlog.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <charconv>
#include <chrono>
#include <cstdlib>
#include <functional>

namespace yuzu::server {

namespace {

constexpr const char* kStoreName = "ca_store";

// Read side. is_revoked()/list_revoked() feed the mTLS-accept gate and CRL construction
// respectively — not "low traffic" in the way issuance/revoke are; matches
// ApiTokenStore::validate_token's hot-path timeout (another security-gate read).
constexpr std::chrono::milliseconds kReadTimeout{1500};
constexpr std::chrono::milliseconds kWriteTimeout{2500};
static_assert(CaStore::kCrlLeaseTimeout == kWriteTimeout,
              "publish_next_crl's default local wait assumes the store's write-lease bound");

// gov UP-5 precedent (every migrated store on this ladder): bounded materialization regardless
// of table growth — an operator convenience list, not a paged feed.
constexpr int kListRowCap = 10000;

constexpr const char* kPgUniqueViolation = "23505";

// ── Small helpers ────────────────────────────────────────────────────────────

std::int64_t now_epoch() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

std::int64_t to_i64(const char* s) {
    if (s == nullptr || s[0] == '\0')
        return 0;
    return static_cast<std::int64_t>(std::strtoll(s, nullptr, 10));
}

std::string text_col(PGresult* res, int row, int col) {
    if (PQgetisnull(res, row, col))
        return {};
    return std::string(PQgetvalue(res, row, col),
                       static_cast<std::size_t>(PQgetlength(res, row, col)));
}

// Applied to every free-text column reaching Postgres, mirroring discovery_store.cpp's
// sanitize_pg_text / license_store.cpp's identically-named helper — a bad byte at-rest in a
// legacy ca.db must not brick the mandatory backfill, and revocation_reason in particular is
// operator/REST-supplied (PR4) untrusted text.
std::string sanitize_pg_text(std::string_view s) {
    std::string out = sanitize_utf8_strict(s);
    std::size_t pos = 0;
    while ((pos = out.find('\0', pos)) != std::string::npos) {
        out.replace(pos, 1, "\xEF\xBF\xBD");
        pos += 3;
    }
    return out;
}

// der (CrlVersionRecord::der) can contain 0x00 bytes, which pg::exec_params' text-format binding
// cannot transmit (pg/pg_array.hpp documents this for the array case; it holds for a bare bytea
// param too). Codebase convention (auth_db.cpp's mfa_totp_secret, guaranteed_state_store.cpp's
// signature): hex-encode app-side, `decode($n,'hex')` on write, `encode(col,'hex')` on read —
// avoids libpq's `\x`-prefixed bytea text-output format entirely.
std::string bytes_to_hex(const std::vector<uint8_t>& b) {
    static constexpr char kDigits[] = "0123456789abcdef";
    std::string out;
    out.reserve(b.size() * 2);
    for (uint8_t byte : b) {
        out.push_back(kDigits[byte >> 4]);
        out.push_back(kDigits[byte & 0x0F]);
    }
    return out;
}

std::vector<uint8_t> hex_to_bytes(const std::string& hex) {
    std::vector<uint8_t> out;
    out.reserve(hex.size() / 2);
    const auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'a' && c <= 'f')
            return c - 'a' + 10;
        if (c >= 'A' && c <= 'F')
            return c - 'A' + 10;
        return -1;
    };
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2) {
        const int hi = nibble(hex[i]);
        const int lo = nibble(hex[i + 1]);
        if (hi < 0 || lo < 0)
            break; // malformed — server-authored hex only, defensive stop
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

// active=0 (initial); revoked=1 (terminal); unrecognised=2 (maximal — used both as the
// legacy-status validation gate and as the direction check's "always ahead" sentinel, matching
// LicenseStore/DeploymentStore's lifecycle_rank shape).
int cert_status_rank(std::string_view status) {
    if (status == "active")
        return 0;
    if (status == "revoked")
        return 1;
    return 2;
}

// ── Enum bridges ──────────────────────────────────────────────────────────────

CertStatus status_from_string(const std::string& s) {
    return s == "revoked" ? CertStatus::Revoked : CertStatus::Active;
}

} // namespace

std::string ca_mode_to_string(CaMode m) {
    return m == CaMode::Subordinate ? "subordinate" : "builtin";
}
CaMode ca_mode_from_string(const std::string& s) {
    return s == "subordinate" ? CaMode::Subordinate : CaMode::Builtin;
}
std::string cert_status_to_string(CertStatus s) {
    return s == CertStatus::Revoked ? "revoked" : "active";
}

std::optional<std::string> normalize_serial_hex(std::string_view serial) {
    // RFC 5280 serials are <= 20 octets (40 hex chars); cap generously so a
    // pathological multi-megabyte "serial" can't drive an unbounded allocation.
    if (serial.size() > 256)
        return std::nullopt;
    std::string out;
    out.reserve(serial.size());
    for (char c : serial) {
        // Strip the common decorations OpenSSL/operators add (colons, whitespace).
        if (c == ':' || c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v')
            continue;
        if (c >= '0' && c <= '9')
            out += c;
        else if (c >= 'A' && c <= 'F')
            out += c;
        else if (c >= 'a' && c <= 'f')
            out += static_cast<char>(c - 'a' + 'A'); // canonical uppercase
        else
            return std::nullopt; // any non-hex byte → fail closed
    }
    if (out.empty())
        return std::nullopt;
    // Strip leading zeros so the canonical form matches BN_bn2hex's value
    // semantics (a BIGNUM carries no leading zeros). This makes the form
    // mathematically unique, so an operator-supplied zero-padded serial still
    // matches the stored one. Keep a single digit for the (invalid-but-canonical)
    // zero value rather than collapsing to empty.
    const auto first = out.find_first_not_of('0');
    if (first == std::string::npos)
        out = "0";
    else if (first > 0)
        out.erase(0, first);
    return out;
}

namespace {

// ── Row readers (runtime, public-column-set) ────────────────────────────────

constexpr const char* kIssuedCols =
    "serial_hex, subject, san, purpose, not_after, status, revocation_reason, revoked_at, "
    "issued_at, issued_by, enrollment_request_id, cert_pem, issuer_fingerprint, issuer_key_id";

IssuedCertRecord read_issued_row(PGresult* res, int row) {
    IssuedCertRecord r;
    int c = 0;
    r.serial_hex = text_col(res, row, c++);
    r.subject = text_col(res, row, c++);
    r.san = text_col(res, row, c++);
    r.purpose = text_col(res, row, c++);
    r.not_after = to_i64(PQgetvalue(res, row, c++));
    r.status = status_from_string(text_col(res, row, c++));
    r.revocation_reason = text_col(res, row, c++);
    r.revoked_at = to_i64(PQgetvalue(res, row, c++));
    r.issued_at = to_i64(PQgetvalue(res, row, c++));
    r.issued_by = text_col(res, row, c++);
    r.enrollment_request_id = text_col(res, row, c++);
    r.cert_pem = text_col(res, row, c++);
    r.issuer_fingerprint = text_col(res, row, c++);
    r.issuer_key_id = text_col(res, row, c++);
    return r;
}

// The full revoked set, read on the SUPPLIED connection so `publish_next_crl` can read it inside
// its own transaction (after taking the CRL table lock) rather than on a separate lease.
std::expected<std::vector<IssuedCertRecord>, std::string> query_revoked_on(PGconn* conn) {
    std::string sql = std::string("SELECT ") + kIssuedCols +
                      " FROM ca_store.ca_issued WHERE status = 'revoked' ORDER BY revoked_at";
    pg::PgResult res = pg::exec_params(conn, sql.c_str(), std::vector<std::string>{});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(std::string(kCaDbErrorPrefix) +
                               "list_revoked failed: " + PQerrorMessage(conn));
    const int rows = PQntuples(res.get());
    std::vector<IssuedCertRecord> out;
    out.reserve(static_cast<std::size_t>(rows));
    for (int i = 0; i < rows; ++i)
        out.push_back(read_issued_row(res.get(), i));
    return out;
}

// The single INSERT into ca_crl_versions, shared by publish_next_crl and record_crl_for_test so
// the column list and the version/DER guards cannot drift apart.
bool insert_crl_on(PGconn* conn, const CrlVersionRecord& rec) {
    if (rec.der.empty()) {
        spdlog::error("CaStore: refusing to record empty CRL");
        return false;
    }
    if (rec.version < 1) {
        // crlNumber is a positive monotonic sequence (RFC 5280 §5.2.3); version 0 would collide
        // with COALESCE(MAX,0) sentinels and is never legitimate.
        spdlog::error("CaStore: refusing to record CRL with version {} (< 1)", rec.version);
        return false;
    }
    // Plain INSERT (never "ON CONFLICT ... DO UPDATE"): a duplicate version is refused, never a
    // silent clobber of an existing generation.
    pg::PgResult res = pg::exec_params(
        conn,
        "INSERT INTO ca_store.ca_crl_versions (version, der, this_update, next_update, "
        "published_at, issuer_fingerprint, issuer_key_id, revoked_count) "
        "VALUES ($1::bigint, decode($2,'hex'), $3::bigint, $4::bigint, $5::bigint, $6, $7, "
        "NULLIF($8, '')::bigint)",
        std::vector<std::string>{
            std::to_string(rec.version), bytes_to_hex(rec.der), std::to_string(rec.this_update),
            std::to_string(rec.next_update), std::to_string(rec.published_at),
            rec.issuer_fingerprint, rec.issuer_key_id,
            rec.revoked_count ? std::to_string(*rec.revoked_count) : std::string{}});
    if (res.status() != PGRES_COMMAND_OK) {
        spdlog::error("CaStore: insert of CRL v{} failed: {}", rec.version, PQerrorMessage(conn));
        return false;
    }
    return true;
}

constexpr const char* kRootCols =
    "cert_pem, key_ref, algo, not_before, not_after, fingerprint_sha256, mode, created_at, "
    "chain_pem";

CaRoot read_root_row(PGresult* res, int row) {
    CaRoot r;
    int c = 0;
    r.cert_pem = text_col(res, row, c++);
    r.key_ref = text_col(res, row, c++);
    r.algo = text_col(res, row, c++);
    r.not_before = to_i64(PQgetvalue(res, row, c++));
    r.not_after = to_i64(PQgetvalue(res, row, c++));
    r.fingerprint_sha256 = text_col(res, row, c++);
    r.mode = ca_mode_from_string(text_col(res, row, c++));
    r.created_at = to_i64(PQgetvalue(res, row, c++));
    r.chain_pem = text_col(res, row, c++);
    return r;
}

// ── Migration DDL ────────────────────────────────────────────────────────────

const std::vector<pg::PgMigration>& migrations() {
    // Unqualified DDL: the runner sets search_path to the store schema for the migration txn.
    // Runtime statements below schema-qualify explicitly. A single consolidated v1 — the SQLite
    // store's v2-v5 ALTERs existed only to upgrade already-deployed local files; no Postgres
    // database predates this store's Postgres schema, so every column ships in v1 here.
    static const std::vector<pg::PgMigration> kMigrations = {
        {1,
         "CREATE TABLE ca_root ("
         "  id                 INTEGER PRIMARY KEY CHECK (id = 1),"
         "  cert_pem           TEXT    NOT NULL,"
         "  key_ref            TEXT    NOT NULL,"
         "  algo               TEXT    NOT NULL,"
         "  not_before         BIGINT  NOT NULL,"
         "  not_after          BIGINT  NOT NULL,"
         "  fingerprint_sha256 TEXT    NOT NULL,"
         "  mode               TEXT    NOT NULL DEFAULT 'builtin',"
         "  created_at         BIGINT  NOT NULL,"
         // Subordinate-CA parent chain (PR6) — empty in Builtin mode.
         "  chain_pem          TEXT    NOT NULL DEFAULT '');"
         "CREATE TABLE ca_issued ("
         "  serial_hex            TEXT   PRIMARY KEY,"
         "  subject               TEXT   NOT NULL,"
         "  san                   TEXT   NOT NULL DEFAULT '',"
         "  purpose               TEXT   NOT NULL DEFAULT '',"
         "  not_after             BIGINT NOT NULL,"
         "  status                TEXT   NOT NULL DEFAULT 'active',"
         "  revocation_reason     TEXT   NOT NULL DEFAULT '',"
         "  revoked_at            BIGINT NOT NULL DEFAULT 0,"
         "  issued_at             BIGINT NOT NULL,"
         // Provenance (CC6.1 "who issued/revoked"; enterprise forensic "produce the exact cert").
         "  issued_by             TEXT   NOT NULL DEFAULT '',"
         "  enrollment_request_id TEXT   NOT NULL DEFAULT '',"
         "  cert_pem              TEXT   NOT NULL DEFAULT '',"
         // Provenance link to the signing root — see IssuedCertRecord's doc comments for the
         // fingerprint-vs-key_id distinction (#1296).
         "  issuer_fingerprint    TEXT   NOT NULL DEFAULT '',"
         "  issuer_key_id         TEXT   NOT NULL DEFAULT '');"
         "CREATE INDEX idx_ca_issued_status ON ca_issued(status) WHERE status = 'revoked';"
         "CREATE INDEX idx_ca_issued_issued_at ON ca_issued(issued_at);"
         "CREATE INDEX idx_ca_issued_issuer_key_id ON ca_issued(issuer_key_id);"
         "CREATE TABLE ca_crl_versions ("
         "  version            BIGINT PRIMARY KEY,"
         "  der                BYTEA  NOT NULL,"
         "  this_update        BIGINT NOT NULL,"
         "  next_update        BIGINT NOT NULL,"
         "  published_at       BIGINT NOT NULL,"
         "  issuer_fingerprint TEXT   NOT NULL DEFAULT '',"
         "  issuer_key_id      TEXT   NOT NULL DEFAULT '');"
         // ADR-0009 backfill idempotency marker — see ADR-0053's Update: migrate_from_sqlite()
         // is retired, so this table has no remaining writer.
         "CREATE TABLE sqlite_backfill_source ("
         "  fingerprint  TEXT PRIMARY KEY,"
         "  completed_at BIGINT NOT NULL);"},
        // migrate_from_sqlite() retired (#3623, ADR-0053 Update) — sqlite_backfill_source was
        // its sole idempotency marker. Appended at the next free slot, never renumbering v1
        // (PgMigrationRunner applies only version > current — renumbering an already-shipped
        // version re-applies it against a database that already ran it).
        {2, "DROP TABLE IF EXISTS sqlite_backfill_source;"},
        // HA WS-6 6.1: how many revoked certs each CRL was built from, so the freshness pass
        // can tell — without comparing timestamps written by different replicas' clocks —
        // whether a revocation is missing from the latest CRL. NULL on rows published before v3
        // reads as "not covered" (normally superseded at once by the startup publish).
        // The ALTER needs ACCESS EXCLUSIVE on a table publishers lock; bound the wait so boot
        // fails loudly (and retries on restart) rather than hanging behind a stalled holder.
        // 30 s rather than the pool's usual 10 s: long enough to outlast a legitimate publish
        // that holds the lock (5 s lock wait + statements under a 30 s statement_timeout).
        {3, "SET LOCAL lock_timeout = '30s'; "
            "ALTER TABLE ca_crl_versions ADD COLUMN revoked_count BIGINT;"},
        // The revoked set is append-only, enforced by the database rather than by the one
        // WHERE clause in delete_issued_by(): an older binary sharing this schema during a
        // rolling upgrade or rollback still runs the unconditional pre-6.1 DELETE, which would
        // un-revoke the cert (is_revoked() accepts it again, later CRLs drop it). Row triggers
        // do not fire on TRUNCATE, so the documented clean re-root still works. It rejects ANY
        // update of a revoked row, so a future migration that backfills a ca_issued column must
        // account for it (skip revoked rows, or ALTER TABLE ... DISABLE TRIGGER inside that
        // migration's own transaction), and an expiry-based prune of revoked rows would need a
        // deliberate change here. The lock_timeout bounds CREATE TRIGGER's wait on ca_issued.
        {4, "SET LOCAL lock_timeout = '30s'; "
            "CREATE FUNCTION ca_issued_keep_revoked() RETURNS trigger LANGUAGE plpgsql AS $$ "
            "BEGIN "
            "  RAISE EXCEPTION 'ca_issued: a revoked certificate row (serial %) cannot be % "
            "(revocations are append-only)', OLD.serial_hex, lower(TG_OP) "
            "    USING ERRCODE = 'integrity_constraint_violation'; "
            "END $$; "
            "CREATE TRIGGER ca_issued_keep_revoked BEFORE DELETE OR UPDATE ON ca_issued "
            "FOR EACH ROW WHEN (OLD.status = 'revoked') "
            "EXECUTE FUNCTION ca_issued_keep_revoked();"},
        // The /crypto dashboard reads (ADR-0070 D13; issuance_stats / list_issued_filtered).
        // Additive only - no column, constraint or trigger change, so v4's append-only trigger is
        // untouched. Three range indexes, each (sort key, serial_hex) - a drill list's ORDER BY and
        // its keyset cursor predicate (H2) - INCLUDE-ing the columns its stats group reads, so
        // every stats count is an index-only range scan over the rows it can match rather than a
        // read of the whole table (which grows with every certificate ever issued): the
        // active-status rows by not_after (active, expiring, expired), the revoked rows by
        // revoked_at (revoked windows and weekly series), and every row by issued_at (issued window
        // and weekly series, which exclude unpublished revocations). Plain CREATE INDEX
        // (CONCURRENTLY cannot run inside the migration transaction) blocks ca_issued writers while
        // it builds - an accepted exception to ADR-0008's non-transactional rule, recorded in
        // ADR-0053 "Update (2026-10-20)" (the maintainer's no-rolling-upgrade decision) with its
        // measured build time (1.3 s at 250k rows, 8.6 s at 1M). statement_timeout is
        // lifted for the build (as software_inventory_store v7 does) so a large table is not failed
        // by the pool's 30 s default; lock_timeout still bounds the wait for the lock, as in v3/v4:
        // on expiry the migration fails and rolls back ("CaStore: schema migration failed — CA
        // persistence disabled"), and server.cpp then refuses to start ("[PG] Refusing to start: ca
        // store migration/open failed"); a restart retries it (docs/user-manual/upgrading.md).
        {5, "SET LOCAL lock_timeout = '30s'; "
            "SET LOCAL statement_timeout = 0; "
            "CREATE INDEX IF NOT EXISTS idx_ca_issued_active_not_after ON ca_issued "
            "(not_after, serial_hex) INCLUDE (issued_at, status) WHERE status = 'active'; "
            "CREATE INDEX IF NOT EXISTS idx_ca_issued_revoked_at ON ca_issued "
            "(revoked_at, serial_hex) INCLUDE (revocation_reason) WHERE revoked_at > 0; "
            "CREATE INDEX IF NOT EXISTS idx_ca_issued_issued_at_serial ON ca_issued "
            "(issued_at, serial_hex) INCLUDE (revoked_at, revocation_reason);"},
        // v6 (WP01): the per-agent identity lookup that Register/ProxyRegister make before
        // re-admitting an already-enrolled agent id (agent_leaf_state). Register is
        // unauthenticated and hot and ca_issued is never pruned, so this must not be a table
        // scan. Partial on purpose: only agent leaves are ever looked up by subject. Plain
        // CREATE INDEX blocks ca_issued writers while it builds - the same accepted exception as
        // v5 (ADR-0053 "Update (2026-10-20)"), with the same lock_timeout / statement_timeout.
        {6, "SET LOCAL lock_timeout = '30s'; "
            "SET LOCAL statement_timeout = 0; "
            "CREATE INDEX IF NOT EXISTS idx_ca_issued_agent_subject ON ca_issued "
            "(subject, not_after) WHERE purpose = 'agent';"},
    };
    return kMigrations;
}

} // namespace

// ── Construction ─────────────────────────────────────────────────────────────

CaStore::CaStore(pg::PgPool& pool) : pool_(pool) {
    auto lease = pool_.acquire();
    if (!lease) {
        spdlog::error("CaStore: no database connection at construction ({}) — CA persistence "
                      "disabled",
                      pool_.last_error());
        return;
    }
    if (!pg::PgMigrationRunner::run(lease.get(), kStoreName, migrations())) {
        spdlog::error("CaStore: schema migration failed — CA persistence disabled");
        return;
    }
    open_ = true;
}

CaStore::~CaStore() = default;

// ── Root ──────────────────────────────────────────────────────────────────────

std::expected<std::optional<CaRoot>, std::string> CaStore::get_root() {
    if (!open_)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "database not open");
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "database unavailable — try again");
    std::string sql = std::string("SELECT ") + kRootCols + " FROM ca_store.ca_root WHERE id = 1";
    pg::PgResult res = pg::exec_params(lease.get(), sql.c_str(), std::vector<std::string>{});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(std::string(kCaDbErrorPrefix) +
                               "get_root failed: " + PQerrorMessage(lease.get()));
    if (PQntuples(res.get()) == 0)
        return std::optional<CaRoot>{std::nullopt};
    return std::optional<CaRoot>{read_root_row(res.get(), 0)};
}

bool CaStore::has_root() {
    auto r = get_root();
    return r.has_value() && r->has_value();
}

std::expected<void, std::string> CaStore::set_root(const CaRoot& root) {
    if (!open_)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "database not open");
    if (root.cert_pem.empty() || root.key_ref.empty())
        return std::unexpected("refusing to set root with empty cert/key_ref");
    auto lease = pool_.try_acquire_for(kWriteTimeout);
    if (!lease)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "database unavailable — try again");
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "INSERT INTO ca_store.ca_root (id, cert_pem, key_ref, algo, not_before, not_after, "
        "fingerprint_sha256, mode, created_at, chain_pem) "
        "VALUES (1,$1,$2,$3,$4::bigint,$5::bigint,$6,$7,$8::bigint,$9) "
        "ON CONFLICT (id) DO UPDATE SET cert_pem=EXCLUDED.cert_pem, key_ref=EXCLUDED.key_ref, "
        "algo=EXCLUDED.algo, not_before=EXCLUDED.not_before, not_after=EXCLUDED.not_after, "
        "fingerprint_sha256=EXCLUDED.fingerprint_sha256, mode=EXCLUDED.mode, "
        "created_at=EXCLUDED.created_at, chain_pem=EXCLUDED.chain_pem "
        "RETURNING id",
        std::vector<std::string>{sanitize_pg_text(root.cert_pem), root.key_ref, root.algo,
                                 std::to_string(root.not_before), std::to_string(root.not_after),
                                 root.fingerprint_sha256, ca_mode_to_string(root.mode),
                                 std::to_string(root.created_at ? root.created_at : now_epoch()),
                                 sanitize_pg_text(root.chain_pem)});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(std::string(kCaDbErrorPrefix) +
                               "set_root failed: " + PQerrorMessage(lease.get()));
    return {};
}

std::expected<CaRoot, std::string> CaStore::try_insert_root(const CaRoot& root) {
    if (!open_)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "database not open");
    if (root.cert_pem.empty() || root.key_ref.empty())
        return std::unexpected("refusing to insert root with empty cert/key_ref");
    auto lease = pool_.try_acquire_for(kWriteTimeout);
    if (!lease)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "database unavailable — try again");
    const std::string sanitized_cert = sanitize_pg_text(root.cert_pem);
    const std::string sanitized_chain = sanitize_pg_text(root.chain_pem);
    std::string sql = std::string("INSERT INTO ca_store.ca_root (id, cert_pem, key_ref, algo, "
                                  "not_before, not_after, fingerprint_sha256, mode, created_at, "
                                  "chain_pem) VALUES (1,$1,$2,$3,$4::bigint,$5::bigint,$6,$7,"
                                  "$8::bigint,$9) ON CONFLICT (id) DO NOTHING RETURNING ") +
                      kRootCols;
    pg::PgResult res = pg::exec_params(
        lease.get(), sql.c_str(),
        std::vector<std::string>{sanitized_cert, root.key_ref, root.algo,
                                 std::to_string(root.not_before), std::to_string(root.not_after),
                                 root.fingerprint_sha256, ca_mode_to_string(root.mode),
                                 std::to_string(root.created_at ? root.created_at : now_epoch()),
                                 sanitized_chain});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(std::string(kCaDbErrorPrefix) +
                               "try_insert_root failed: " + PQerrorMessage(lease.get()));
    if (PQntuples(res.get()) > 0) {
        spdlog::info("CaStore: try_insert_root won the first-boot race (fingerprint {})",
                     root.fingerprint_sha256);
        return read_root_row(res.get(), 0);
    }
    // Lost — read back the winner.
    std::string sel = std::string("SELECT ") + kRootCols + " FROM ca_store.ca_root WHERE id = 1";
    pg::PgResult existing = pg::exec_params(lease.get(), sel.c_str(), std::vector<std::string>{});
    if (existing.status() != PGRES_TUPLES_OK || PQntuples(existing.get()) == 0)
        return std::unexpected(std::string(kCaDbErrorPrefix) +
                               "try_insert_root lost the race but the winning row could not be "
                               "read back: " +
                               PQerrorMessage(lease.get()));
    const CaRoot winner = read_root_row(existing.get(), 0);
    spdlog::warn("CaStore: try_insert_root LOST the first-boot race — ca_store already holds a "
                "DIFFERENT root (fingerprint {}) than the one just generated (fingerprint {}). "
                "The caller's freshly-generated key material is unusable and must be discarded.",
                winner.fingerprint_sha256, root.fingerprint_sha256);
    return winner;
}

// ── Issued inventory ────────────────────────────────────────────────────────────

std::expected<void, std::string> CaStore::record_issued(const IssuedCertRecord& rec) {
    if (!open_)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "database not open");
    // Canonicalise the serial at the write boundary so a later revoke()/is_revoked() lookup
    // matches regardless of case/colon decoration. Fail closed on a non-hex serial — never store
    // a cert we couldn't later revoke.
    const auto serial = normalize_serial_hex(rec.serial_hex);
    if (!serial)
        return std::unexpected("refusing to record issued cert with empty/non-hex serial (len " +
                               std::to_string(rec.serial_hex.size()) + ")");
    auto lease = pool_.try_acquire_for(kWriteTimeout);
    if (!lease)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "database unavailable — try again");
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "INSERT INTO ca_store.ca_issued (serial_hex, subject, san, purpose, not_after, status, "
        "revocation_reason, revoked_at, issued_at, issued_by, enrollment_request_id, cert_pem, "
        "issuer_fingerprint, issuer_key_id) "
        "VALUES ($1,$2,$3,$4,$5::bigint,$6,$7,$8::bigint,COALESCE(NULLIF($9::bigint, 0), floor(extract(epoch FROM now()))::bigint),$10,$11,$12,$13,$14)",
        std::vector<std::string>{
            *serial, sanitize_pg_text(rec.subject), sanitize_pg_text(rec.san),
            sanitize_pg_text(rec.purpose), std::to_string(rec.not_after),
            cert_status_to_string(rec.status), sanitize_pg_text(rec.revocation_reason),
            std::to_string(rec.revoked_at), std::to_string(rec.issued_at),
            sanitize_pg_text(rec.issued_by), sanitize_pg_text(rec.enrollment_request_id),
            sanitize_pg_text(rec.cert_pem), rec.issuer_fingerprint, rec.issuer_key_id});
    if (res.status() != PGRES_COMMAND_OK) {
        // #1276 (record_issued's flake lead): x509_ca mints a random 128-bit serial per
        // issuance, so a genuine collision is astronomically unlikely in production — a real
        // SQLSTATE 23505 here is far more likely a test fixture reusing a fixed serial than a
        // live collision. Classified distinctly regardless: the caller (server.cpp) can retry
        // issuance with a freshly-minted serial rather than treating this as an outage.
        const char* sqlstate = PQresultErrorField(res.get(), PG_DIAG_SQLSTATE);
        if (sqlstate && std::string_view(sqlstate) == kPgUniqueViolation)
            return std::unexpected(std::string(kCaDuplicateSerialPrefix) + *serial);
        return std::unexpected(std::string(kCaDbErrorPrefix) +
                               "record_issued failed: " + PQerrorMessage(lease.get()));
    }
    return {};
}

std::expected<std::optional<IssuedCertRecord>, std::string>
CaStore::get_issued(const std::string& serial_hex) {
    if (!open_)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "database not open");
    const auto serial = normalize_serial_hex(serial_hex);
    if (!serial)
        return std::optional<IssuedCertRecord>{std::nullopt}; // non-hex → no such cert
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "database unavailable — try again");
    std::string sql =
        std::string("SELECT ") + kIssuedCols + " FROM ca_store.ca_issued WHERE serial_hex = $1";
    pg::PgResult res = pg::exec_params(lease.get(), sql.c_str(), std::vector<std::string>{*serial});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(std::string(kCaDbErrorPrefix) +
                               "get_issued failed: " + PQerrorMessage(lease.get()));
    if (PQntuples(res.get()) == 0)
        return std::optional<IssuedCertRecord>{std::nullopt};
    return std::optional<IssuedCertRecord>{read_issued_row(res.get(), 0)};
}

std::expected<std::vector<IssuedCertRecord>, std::string> CaStore::list_issued(int limit,
                                                                                int offset) {
    if (!open_)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "database not open");
    if (limit < 0 || limit > kListRowCap)
        limit = kListRowCap;
    if (offset < 0)
        offset = 0;
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "database unavailable — try again");
    // serial_hex (unique) is a deterministic secondary sort key — see the pre-migration store's
    // pagination-stability note.
    std::string sql = std::string("SELECT ") + kIssuedCols +
                      " FROM ca_store.ca_issued ORDER BY issued_at DESC, serial_hex DESC "
                      "LIMIT $1 OFFSET $2";
    pg::PgResult res = pg::exec_params(
        lease.get(), sql.c_str(),
        std::vector<std::string>{std::to_string(limit), std::to_string(offset)});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(std::string(kCaDbErrorPrefix) +
                               "list_issued failed: " + PQerrorMessage(lease.get()));
    const int rows = PQntuples(res.get());
    std::vector<IssuedCertRecord> out;
    out.reserve(static_cast<std::size_t>(rows));
    for (int i = 0; i < rows; ++i)
        out.push_back(read_issued_row(res.get(), i));
    return out;
}

std::expected<std::vector<IssuedCertRecord>, std::string>
CaStore::list_issued_by_key_id(const std::string& issuer_key_id, int limit, int offset) {
    if (!open_)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "database not open");
    // An EMPTY key id is the historical-row sentinel (pre-v5 / unpopulated), NOT a CA identity —
    // returning those would conflate "issued by this CA" with "we don't know". Fail closed.
    if (issuer_key_id.empty())
        return std::vector<IssuedCertRecord>{};
    if (limit < 0 || limit > kListRowCap)
        limit = kListRowCap;
    if (offset < 0)
        offset = 0;
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "database unavailable — try again");
    std::string sql = std::string("SELECT ") + kIssuedCols +
                      " FROM ca_store.ca_issued WHERE issuer_key_id = $1 "
                      "ORDER BY issued_at DESC, serial_hex DESC LIMIT $2 OFFSET $3";
    pg::PgResult res = pg::exec_params(
        lease.get(), sql.c_str(),
        std::vector<std::string>{issuer_key_id, std::to_string(limit), std::to_string(offset)});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(std::string(kCaDbErrorPrefix) +
                               "list_issued_by_key_id failed: " + PQerrorMessage(lease.get()));
    const int rows = PQntuples(res.get());
    std::vector<IssuedCertRecord> out;
    out.reserve(static_cast<std::size_t>(rows));
    for (int i = 0; i < rows; ++i)
        out.push_back(read_issued_row(res.get(), i));
    return out;
}

namespace {

constexpr std::int64_t kSecondsPerDay = 86400;
constexpr std::int64_t kSecondsPerWeek = 7 * kSecondsPerDay;
// A window longer than ten years is a caller defect (the dashboard's longest is 90 days).
constexpr int kMaxWindowDays = 3650;
constexpr int kMaxStatsWeeks = 104;

// Positional parameters for a statement built from pieces: `add(v)` binds `v` and returns its
// typed `$n` reference, so only parameters the SQL uses are ever sent (Postgres refuses an
// unreferenced parameter whose type it cannot infer).
struct SqlParams {
    std::vector<std::string> values;
    std::string add(std::int64_t v) {
        values.push_back(std::to_string(v));
        return "$" + std::to_string(values.size()) + "::bigint";
    }
    std::string add_text(std::string_view v) {
        values.emplace_back(v);
        return "$" + std::to_string(values.size()) + "::text";
    }
};

// The references every predicate of one read shares — its as_of and the two system revocation
// reasons. as_of is never a value C++ holds: it is the `t.as_of` column of the statement's own
// one-row CTE (`as_of_cte`), so every comparison and the as_of returned come from ONE SQL
// statement (ADR-0070 R4). The two reasons are bound on first use only, then reused.
class PredicateRefs {
public:
    explicit PredicateRefs(SqlParams& p) : p_(p) {}
    static std::string as_of() { return "t.as_of"; }
    /// `t.as_of + seconds` (negative seconds subtract), the offset bound as a parameter.
    std::string as_of_plus(std::int64_t seconds) { return "(t.as_of + " + p_.add(seconds) + ")"; }
    const std::string& superseded() {
        return bind(superseded_, [&] { return p_.add_text(kRevokeReasonSuperseded); });
    }
    const std::string& unpublished() {
        return bind(unpublished_, [&] { return p_.add_text(kRevokeReasonUnpublished); });
    }
    /// WP01: a leaf the server revoked as `reenrolled` is lifecycle bookkeeping exactly like
    /// `superseded` (a fresh leaf replaced it), so it counts in the SUPERSEDED bucket, never in
    /// "other" (which a reader takes for compromise revocations).
    const std::string& reenrolled() {
        return bind(reenrolled_, [&] { return p_.add_text(kRevokeReasonReenrolled); });
    }

private:
    template <class F> const std::string& bind(std::string& slot, F&& make) {
        if (slot.empty())
            slot = make();
        return slot;
    }
    SqlParams& p_;
    std::string superseded_;
    std::string unpublished_;
    std::string reenrolled_;
};

// The statement's one-row clock CTE, `t(as_of, week)`: as_of is the caller's pinned value bound
// as a parameter, else R5's `date_trunc('second', now())` read by THIS statement (ADR-0070 R4:
// "read in the same SQL statement as every comparison it governs"); `week` is the Monday 00:00
// UTC that starts the ISO week containing as_of (1970-01-01, day 0, was a Thursday, so day d is
// a Monday when (d + 3) mod 7 = 0; floor division and the +7 keep it exact before 1970 too).
// crypto_widgets::week_start_of is the definition the tests recompute this against.
std::string as_of_cte(std::optional<std::int64_t> pinned, SqlParams& p) {
    const std::string src =
        pinned ? p.add(*pinned)
               : std::string("floor(extract(epoch FROM date_trunc('second', now())))::bigint");
    return "t0 AS (SELECT " + src +
           " AS as_of), t AS (SELECT as_of, (day - ((day + 3) % 7 + 7) % 7) * 86400 AS week "
           "FROM (SELECT as_of, floor(as_of::numeric / 86400)::bigint AS day FROM t0) d)";
}

// The bucket a revoked row falls in (CaRevokeBucket), as a predicate on revocation_reason
// (NOT NULL, so NOT IN is exact). nullopt = every bucket.
std::string bucket_predicate(std::optional<CaRevokeBucket> bucket, PredicateRefs& r) {
    if (!bucket)
        return {};
    switch (*bucket) {
    case CaRevokeBucket::kSuperseded:
        return " AND revocation_reason IN (" + r.superseded() + ", " + r.reenrolled() + ")";
    case CaRevokeBucket::kUnpublished:
        return " AND revocation_reason = " + r.unpublished();
    case CaRevokeBucket::kOther:
        return " AND revocation_reason NOT IN (" + r.superseded() + ", " + r.reenrolled() + ", " +
               r.unpublished() + ")";
    }
    return " AND false"; // unreachable: every enumerator returns above
}

// The same three buckets as a value (0 superseded, 1 unpublished, 2 other) for the per-week
// revoked series' GROUP BY - the CASE arms are bucket_predicate's, in the same order.
std::string bucket_index(PredicateRefs& r) {
    return "CASE WHEN revocation_reason IN (" + r.superseded() + ", " + r.reenrolled() +
           ") THEN 0 WHEN revocation_reason = " + r.unpublished() + " THEN 1 ELSE 2 END";
}

// An issued count never includes a certificate revoked as unpublished: it was recorded but never
// delivered. Same definition as the kUnpublished bucket, so the two cannot disagree.
std::string delivered(PredicateRefs& r) {
    return " AND NOT (revoked_at > 0 AND revocation_reason = " + r.unpublished() + ")";
}

// The ONE predicate per selection, shared by issuance_stats' FILTER clauses and
// list_issued_filtered's WHERE, so a dashboard count and the list behind it cannot disagree.
// Expiry follows RFC 5280 (valid THROUGH notAfter, inclusive): the three not_after predicates
// mirror crypto_widgets::unexpired_at / expiring_within / expired_within, the one definition
// (crypto_widget_catalogue.hpp; this store may not include it, test_ca_store.cpp locks the two
// together). Revoked/issued windows are bounded above by as_of (a row dated after it is in no
// count). Expiring and expired cover status 'active' ONLY (owner ruling 2026-10-19, ADR-0070
// #6125 Gate 8): a revoked certificate - superseded and unpublished included - is counted in the
// revoked windows and nowhere else. `week_start` is an SQL expression (a bound parameter for the
// list, the series' first week for the stats). `week_span` widens the two per-week kinds to that
// many consecutive weeks: the stats read the whole series with ONE such predicate and group it
// by week, so each week's count is exactly the one-week predicate the drill lists with.
std::string issued_predicate(CaIssuedFilter::Kind kind, std::optional<CaRevokeBucket> bucket,
                             int days, const std::string& week_start, PredicateRefs& r,
                             SqlParams& p, int week_span = 1) {
    using K = CaIssuedFilter::Kind;
    const std::int64_t span = static_cast<std::int64_t>(days) * kSecondsPerDay;
    // Bound only by the two kinds that use it (an unreferenced parameter is refused).
    const auto week_end = [&] {
        return "(" + week_start + " + " +
               p.add(static_cast<std::int64_t>(week_span) * kSecondsPerWeek) + ")";
    };
    switch (kind) {
    case K::kActive:
        return "status = 'active' AND issued_at <= " + r.as_of() + " AND not_after >= " +
               r.as_of();
    case K::kExpiring:
        return "status = 'active' AND issued_at <= " + r.as_of() + " AND not_after >= " +
               r.as_of() + " AND not_after <= " + r.as_of_plus(span);
    case K::kExpired:
        return "status = 'active' AND not_after >= " + r.as_of_plus(-span) +
               " AND not_after < " + r.as_of();
    case K::kRevoked:
        return "revoked_at > 0 AND revoked_at > " + r.as_of_plus(-span) +
               " AND revoked_at <= " + r.as_of() + bucket_predicate(bucket, r);
    case K::kIssued:
        return "issued_at > " + r.as_of_plus(-span) + " AND issued_at <= " + r.as_of() +
               delivered(r);
    case K::kIssuedWeek:
        return "issued_at >= " + week_start + " AND issued_at < " + week_end() +
               " AND issued_at <= " + r.as_of() + delivered(r);
    case K::kRevokedWeek:
        return "revoked_at > 0 AND revoked_at >= " + week_start + " AND revoked_at < " +
               week_end() + " AND revoked_at <= " + r.as_of() + bucket_predicate(bucket, r);
    }
    return "false"; // unreachable: every enumerator returns above
}

bool kind_takes_days(CaIssuedFilter::Kind k) {
    using K = CaIssuedFilter::Kind;
    return k == K::kExpiring || k == K::kExpired || k == K::kRevoked || k == K::kIssued;
}

bool kind_is_week(CaIssuedFilter::Kind k) {
    return k == CaIssuedFilter::Kind::kIssuedWeek || k == CaIssuedFilter::Kind::kRevokedWeek;
}

bool kind_is_revoked(CaIssuedFilter::Kind k) {
    return k == CaIssuedFilter::Kind::kRevoked || k == CaIssuedFilter::Kind::kRevokedWeek;
}

// The list's columns: the unfiltered list's field set (san, issued_by and issuer_key_id
// included, so a drill can group by issuer), never cert_pem.
constexpr const char* kFilteredCols =
    "serial_hex, subject, purpose, issued_at, not_after, status, revoked_at, revocation_reason, "
    "san, issued_by, issuer_key_id";

CaReadError invalid_request(std::string message) {
    return {CaReadError::Kind::kInvalidRequest, std::move(message)};
}

// One dashboard read: a bounded lease, then ONE transaction whose first statement sets its own
// statement_timeout (`set_config(..., true)` is SET LOCAL: it ends with the transaction, so the
// pooled connection goes back with its own setting). `body(conn)` runs the read - a single
// statement that reads its own as_of (`as_of_cte`) - and answers nullopt on success, else the
// error (its transaction is then rolled back). Every degraded outcome is logged at warn here;
// the CA inventory carries no username, so nothing personal is logged.
// L1: the degraded-path warns are sampled (the DegradeSampler pattern of the other stores): the
// first of an episode and every 100th after it, per kind of failure, so a poll storm against a
// degraded store is visible without one line per request. The seam still counts every one.
struct DegradeSampler {
    std::atomic<std::uint64_t> count{0};
    std::atomic<std::int64_t> last_ts{0};
};
std::optional<std::uint64_t> sampled(DegradeSampler& s) {
    const std::int64_t now = std::chrono::duration_cast<std::chrono::seconds>(
                                 std::chrono::steady_clock::now().time_since_epoch())
                                 .count() +
                             1; // never 0, so 0 stays "no previous degrade"
    const std::int64_t prev = s.last_ts.exchange(now, std::memory_order_relaxed);
    const std::uint64_t n = s.count.fetch_add(1, std::memory_order_relaxed) + 1;
    if (prev == 0 || (now - prev) > 60 || (n % 100) == 0)
        return n;
    return std::nullopt;
}
DegradeSampler g_not_open_sampler;
DegradeSampler g_timeout_sampler;
DegradeSampler g_query_sampler;

std::optional<CaReadError> dashboard_read(pg::PgPool& pool, bool open, std::string_view what,
                                          const std::function<std::optional<CaReadError>(PGconn*)>& body) {
    if (!open) {
        if (const auto n = sampled(g_not_open_sampler))
            spdlog::warn("CaStore::{}: store not open — read refused (occurrence {})", what, *n);
        return CaReadError{CaReadError::Kind::kNotOpen,
                           std::string(kCaDbErrorPrefix) + "database not open"};
    }
    auto lease = pool.try_acquire_for(kReadTimeout);
    if (!lease) {
        if (const auto n = sampled(g_timeout_sampler))
            spdlog::warn("CaStore::{}: no database connection within {} ms ({}) (occurrence {})",
                         what, kReadTimeout.count(), pool.last_error(), *n);
        return CaReadError{CaReadError::Kind::kPoolAcquireTimeout,
                           std::string(kCaDbErrorPrefix) + "database unavailable — try again"};
    }
    std::optional<CaReadError> failed;
    const bool ok = pool.with_txn_on(std::move(lease), [&](PGconn* conn) -> bool {
        pg::PgResult setup = pg::exec_params(
            conn, "SELECT set_config('statement_timeout', $1, true)",
            std::vector<std::string>{
                std::to_string(CaStore::kDashboardStatementTimeout.count()) + "ms"});
        if (setup.status() != PGRES_TUPLES_OK) {
            failed = CaReadError{CaReadError::Kind::kQueryError,
                                 std::string(kCaDbErrorPrefix) + std::string(what) +
                                     " setup failed: " + PQerrorMessage(conn)};
            return false;
        }
        failed = body(conn);
        return !failed;
    });
    if (ok)
        return std::nullopt;
    if (!failed) // BEGIN or COMMIT failed: the connection, not the request
        failed = CaReadError{CaReadError::Kind::kQueryError,
                             std::string(kCaDbErrorPrefix) + std::string(what) +
                                 " transaction failed"};
    if (failed->kind != CaReadError::Kind::kInvalidRequest)
        if (const auto n = sampled(g_query_sampler))
            spdlog::warn("CaStore::{}: {} (occurrence {})", what, failed->message, *n);
    return failed;
}

// M2: a pinned as_of is bounded on the DATABASE clock, never this replica's. `now()` is
// transaction-stable, so reading it here, first in the read's own transaction, is the same clock
// reading the counting statement makes. nullopt = within bounds (or nothing to bound).
std::optional<CaReadError> pinned_as_of_error(PGconn* conn, std::optional<std::int64_t> pinned,
                                              const std::optional<CaAsOfBounds>& bounds,
                                              std::string_view what) {
    if (!pinned || !bounds)
        return std::nullopt;
    // $1 is CaAsOfBounds::test_db_clock_offset_seconds: 0 in production (the plain now()).
    pg::PgResult res = pg::exec_params(
        conn,
        "SELECT floor(extract(epoch FROM date_trunc('second', now())))::bigint + $1::bigint",
        std::vector<std::string>{std::to_string(bounds->test_db_clock_offset_seconds)});
    if (res.status() != PGRES_TUPLES_OK || PQntuples(res.get()) != 1)
        return CaReadError{CaReadError::Kind::kQueryError,
                           std::string(kCaDbErrorPrefix) + std::string(what) +
                               " clock read failed: " + PQerrorMessage(conn)};
    const std::int64_t db_now = to_i64(PQgetvalue(res.get(), 0, 0));
    if (*pinned > db_now + bounds->future_skew_seconds)
        return invalid_request("as_of is more than " + std::to_string(bounds->future_skew_seconds) +
                               " seconds after the database clock (pass the as_of or cursor of "
                               "an earlier page)");
    if (*pinned < db_now - bounds->max_age_seconds)
        return invalid_request("as_of is more than " +
                               std::to_string(bounds->max_age_seconds / kSecondsPerDay) +
                               " days old (start the list again without as_of or cursor)");
    return std::nullopt;
}

// The list's order for a kind: its sort-key column and direction (serial_hex breaks ties in the
// same direction). The keyset cursor compares (sort key, serial_hex) against the same pair.
struct ListOrder {
    const char* column;
    bool ascending;
};
ListOrder list_order(CaIssuedFilter::Kind kind) {
    using K = CaIssuedFilter::Kind;
    switch (kind) {
    case K::kExpiring:
        return {"not_after", true};
    case K::kExpired:
        return {"not_after", false};
    case K::kRevoked:
    case K::kRevokedWeek:
        return {"revoked_at", false};
    case K::kActive:
    case K::kIssued:
    case K::kIssuedWeek:
        break;
    }
    return {"issued_at", false};
}

} // namespace

std::expected<CaIssuanceStats, CaReadError>
CaStore::issuance_stats(const CaIssuanceStatsRequest& req) {
    const auto bad_days = [](const std::vector<int>& v) {
        return v.size() > kMaxStatsWindows ||
               std::ranges::any_of(v, [](int d) { return d < 1 || d > kMaxWindowDays; });
    };
    if (bad_days(req.expiring_days) || bad_days(req.expired_days) || bad_days(req.revoked_days) ||
        req.issued_days < 1 || req.issued_days > kMaxWindowDays || req.weeks < 1 ||
        req.weeks > kMaxStatsWeeks)
        return std::unexpected(invalid_request("issuance_stats: request out of bounds"));

    using K = CaIssuedFilter::Kind;
    using B = CaRevokeBucket;
    SqlParams p;
    const std::string clock = as_of_cte(req.as_of, p);
    PredicateRefs refs(p);
    // The window counts, in three groups, each read over only the rows it can match - never the
    // whole table, which grows with every certificate the CA ever issued: the active-status rows
    // not yet past the widest expired window (active, expiring, expired), the rows revoked within
    // the widest revoked window, and the rows issued within the issued window. Each group's WHERE
    // is implied by every FILTER predicate in it, so it only narrows the scan (a migration v5
    // partial index each), never a count.
    int n = 0;
    auto count = [&](std::string& cols, K kind, int days, std::optional<B> bucket = std::nullopt) {
        cols += std::string(cols.empty() ? "" : ", ") + "count(*) FILTER (WHERE " +
                issued_predicate(kind, bucket, days, "0", refs, p) + ") AS c" +
                std::to_string(n++);
    };
    const auto widest = [](const std::vector<int>& v) {
        return v.empty() ? 0 : *std::ranges::max_element(v);
    };
    std::string live_cols;
    count(live_cols, K::kActive, 0);
    for (const int d : req.expiring_days)
        count(live_cols, K::kExpiring, d);
    for (const int d : req.expired_days)
        count(live_cols, K::kExpired, d);
    const std::string live =
        "SELECT " + live_cols + " FROM ca_store.ca_issued WHERE status = 'active' AND not_after >= " +
        refs.as_of_plus(-static_cast<std::int64_t>(widest(req.expired_days)) * kSecondsPerDay);
    std::string revoked_cols;
    for (const int d : req.revoked_days)
        for (const B b : {B::kSuperseded, B::kUnpublished, B::kOther})
            count(revoked_cols, K::kRevoked, d, b);
    const std::string revoked =
        revoked_cols.empty()
            ? std::string()
            : "SELECT " + revoked_cols + " FROM ca_store.ca_issued WHERE revoked_at > 0 AND "
              "revoked_at > " +
                  refs.as_of_plus(-static_cast<std::int64_t>(widest(req.revoked_days)) *
                                  kSecondsPerDay);
    std::string issued_cols;
    count(issued_cols, K::kIssued, req.issued_days);
    const std::string issued =
        "SELECT " + issued_cols + " FROM ca_store.ca_issued WHERE issued_at > " +
        refs.as_of_plus(-static_cast<std::int64_t>(req.issued_days) * kSecondsPerDay);

    // The two per-week series are GROUPED, not one FILTER column per week (Doomgoose review of
    // #6184: 232 FILTER aggregates cost ~80-330 ns per row EACH and crossed the 5 s
    // statement_timeout at ~150k rows). Each reads only the series' weeks - one issued_predicate
    // spanning all of them (so a week's count is exactly the drill's one-week predicate) - and
    // groups by the week index ((ts - first week) / one week, never negative inside that span);
    // a week with no row is zero-filled in C++. Week 0 is the oldest; the last is t.week.
    const std::string first_week =
        "(t.week - " +
        p.add(static_cast<std::int64_t>(req.weeks - 1) * kSecondsPerWeek) + ")";
    const auto week_index = [&](const char* col) {
        return std::string("(") + col + " - " + first_week + ") / " + p.add(kSecondsPerWeek);
    };
    const std::string issued_series =
        "SELECT string_agg(w::text || ':' || n::text, ',') AS s FROM (SELECT " +
        week_index("issued_at") + " AS w, count(*) AS n FROM ca_store.ca_issued WHERE " +
        issued_predicate(K::kIssuedWeek, std::nullopt, 0, first_week, refs, p, req.weeks) +
        " GROUP BY 1) g";
    const std::string revoked_series =
        "SELECT string_agg(w::text || ':' || b::text || ':' || n::text, ',') AS s FROM (SELECT " +
        week_index("revoked_at") + " AS w, " + bucket_index(refs) +
        " AS b, count(*) AS n FROM ca_store.ca_issued WHERE " +
        issued_predicate(K::kRevokedWeek, std::nullopt, 0, first_week, refs, p, req.weeks) +
        " GROUP BY 1, 2) g";

    // ONE statement reads the clock, computes the week, and aggregates: every lateral subquery
    // yields exactly one row (even on an empty table), and every count shares one snapshot and
    // one as_of. The columns come back in request order: live, revoked, issued, then the series.
    // It is sent unnamed (exec_params), so Postgres plans it with the bound values and each
    // group's `t.as_of` bound becomes an index range condition. Measured (EXPLAIN, 1M rows): a
    // GENERIC plan - a named prepared statement - turns the live group into a whole-table scan,
    // so do not prepare this statement by name.
    const std::string sql =
        "WITH " + clock + " SELECT t.as_of, t.week, lv.*, " + (revoked.empty() ? "" : "rv.*, ") +
        "isd.*, iw.s, rw.s FROM t CROSS JOIN LATERAL (" + live + ") lv " +
        (revoked.empty() ? "" : "CROSS JOIN LATERAL (" + revoked + ") rv ") +
        "CROSS JOIN LATERAL (" + issued + ") isd "
        "CROSS JOIN LATERAL (" + issued_series + ") iw "
        "CROSS JOIN LATERAL (" + revoked_series + ") rw";

    CaIssuanceStats out;
    const auto failed = dashboard_read(
        pool_, open_, "issuance_stats", [&](PGconn* conn) -> std::optional<CaReadError> {
            if (auto bad = pinned_as_of_error(conn, req.as_of, req.as_of_bounds, "issuance_stats"))
                return bad;
            pg::PgResult res = pg::exec_params(conn, sql.c_str(), p.values);
            if (res.status() != PGRES_TUPLES_OK || PQntuples(res.get()) != 1)
                return CaReadError{CaReadError::Kind::kQueryError,
                                   std::string(kCaDbErrorPrefix) +
                                       "issuance_stats failed: " + PQerrorMessage(conn)};
            int c = 0;
            auto next = [&] { return to_i64(PQgetvalue(res.get(), 0, c++)); };
            auto next_buckets = [&] {
                CaRevokedCounts rc;
                rc.superseded = next();
                rc.unpublished = next();
                rc.other = next();
                return rc;
            };
            out.as_of = next();
            const std::int64_t last_week = next();
            out.active = next();
            for (std::size_t i = 0; i < req.expiring_days.size(); ++i)
                out.expiring.push_back(next());
            for (std::size_t i = 0; i < req.expired_days.size(); ++i)
                out.expired.push_back(next());
            for (std::size_t i = 0; i < req.revoked_days.size(); ++i)
                out.revoked.push_back(next_buckets());
            out.issued = next();
            const auto weeks = static_cast<std::size_t>(req.weeks);
            out.issued_per_week.assign(weeks, 0);
            out.revoked_per_week.assign(weeks, CaRevokedCounts{});
            const int issued_col = c++;
            const int revoked_col = c++;
            // Every column the SELECT emits has been read, and no more: a SELECT list and this
            // reader that drift apart would otherwise read a neighbour's count (libpq answers NULL
            // past the last field, read as 0), a wrong number rather than an error.
            if (c != PQnfields(res.get()))
                return CaReadError{CaReadError::Kind::kQueryError,
                                   std::string(kCaDbErrorPrefix) +
                                       "issuance_stats: unexpected column count"};
            const bool series_ok =
                ca_series::parse_week_series(
                    PQgetvalue(res.get(), 0, issued_col), 2, req.weeks,
                    [&](int w, int, std::int64_t n) {
                        out.issued_per_week[static_cast<std::size_t>(w)] = n;
                    }) &&
                ca_series::parse_week_series(
                    PQgetvalue(res.get(), 0, revoked_col), 3, req.weeks,
                    [&](int w, int b, std::int64_t n) {
                        auto& rc = out.revoked_per_week[static_cast<std::size_t>(w)];
                        (b == 0 ? rc.superseded : b == 1 ? rc.unpublished : rc.other) = n;
                    });
            if (!series_ok)
                return CaReadError{CaReadError::Kind::kQueryError,
                                   std::string(kCaDbErrorPrefix) +
                                       "issuance_stats: malformed per-week series"};
            out.week_starts.reserve(static_cast<std::size_t>(req.weeks));
            for (int i = 0; i < req.weeks; ++i)
                out.week_starts.push_back(last_week - static_cast<std::int64_t>(req.weeks - 1 - i) *
                                                          kSecondsPerWeek);
            return std::nullopt;
        });
    if (failed)
        return std::unexpected(*failed);
    return out;
}

std::expected<CaIssuedPage, CaReadError>
CaStore::list_issued_filtered(const CaIssuedFilter& filter, std::optional<std::int64_t> as_of,
                              int limit, std::optional<CaIssuedAfter> after,
                              std::optional<CaAsOfBounds> as_of_bounds) {
    if (kind_takes_days(filter.kind) && (filter.days < 1 || filter.days > kMaxWindowDays))
        return std::unexpected(invalid_request("list_issued_filtered: days out of range"));
    if (filter.revoked_bucket && !kind_is_revoked(filter.kind))
        return std::unexpected(
            invalid_request("list_issued_filtered: a revoked bucket on a kind that is not revoked"));
    limit = std::clamp(limit, 1, kListRowCap);

    const ListOrder ord = list_order(filter.kind);
    const std::string dir = ord.ascending ? " ASC" : " DESC";
    const std::string order =
        std::string(ord.column) + dir + ", serial_hex" + dir;

    SqlParams p;
    const std::string clock = as_of_cte(as_of, p);
    PredicateRefs refs(p);
    const std::string week_start = kind_is_week(filter.kind) ? p.add(filter.week_start) : "0";
    const std::string where =
        issued_predicate(filter.kind, filter.revoked_bucket, filter.days, week_start, refs, p);
    // Keyset (H2): the rows strictly after the cursor in the list's order - a row comparison on
    // exactly the ORDER BY pair, which the (sort key, serial_hex) indexes of migration v5 serve.
    std::string keyset;
    if (after)
        keyset = " AND (" + std::string(ord.column) + ", serial_hex) " +
                 (ord.ascending ? ">" : "<") + " (" + p.add(after->sort_key) + ", " +
                 p.add_text(after->serial_hex) + ")";
    // One row more than the page: its presence is "more follow" (next is then the last row
    // SERVED), without a second statement.
    const std::string lim = p.add(static_cast<std::int64_t>(limit) + 1);
    // ONE statement reads the clock, counts and pages (one snapshot, one as_of). The page reads
    // ca_issued directly (not a shared CTE), so its ORDER BY ... LIMIT can walk an index from the
    // cursor; `t` and `c` always yield a row, so a page past the end still returns as_of and the
    // total, with NULL page columns.
    const std::string sql =
        "WITH " + clock + ", c AS (SELECT count(*) AS n FROM ca_store.ca_issued CROSS JOIN t "
        "WHERE " + where + ") SELECT t.as_of, c.n, pp.* FROM t CROSS JOIN c LEFT JOIN LATERAL "
        "(SELECT " + kFilteredCols + " FROM ca_store.ca_issued WHERE " + where + keyset +
        " ORDER BY " + order + " LIMIT " + lim + ") pp ON true";

    CaIssuedPage out;
    const auto failed = dashboard_read(
        pool_, open_, "list_issued_filtered", [&](PGconn* conn) -> std::optional<CaReadError> {
            if (auto bad = pinned_as_of_error(conn, as_of, as_of_bounds, "list_issued_filtered"))
                return bad;
            pg::PgResult res = pg::exec_params(conn, sql.c_str(), p.values);
            if (res.status() != PGRES_TUPLES_OK || PQntuples(res.get()) < 1)
                return CaReadError{CaReadError::Kind::kQueryError,
                                   std::string(kCaDbErrorPrefix) +
                                       "list_issued_filtered failed: " + PQerrorMessage(conn)};
            const int rows = PQntuples(res.get());
            out.as_of = to_i64(PQgetvalue(res.get(), 0, 0));
            out.total = to_i64(PQgetvalue(res.get(), 0, 1));
            out.rows.reserve(static_cast<std::size_t>(std::min(rows, limit)));
            bool more = false;
            for (int i = 0; i < rows; ++i) {
                if (PQgetisnull(res.get(), i, 2))
                    continue; // the empty-page row: as_of and total only
                if (static_cast<int>(out.rows.size()) == limit) {
                    more = true; // the look-ahead row: not served
                    break;
                }
                IssuedCertRecord r;
                int c = 2;
                r.serial_hex = text_col(res.get(), i, c++);
                r.subject = text_col(res.get(), i, c++);
                r.purpose = text_col(res.get(), i, c++);
                r.issued_at = to_i64(PQgetvalue(res.get(), i, c++));
                r.not_after = to_i64(PQgetvalue(res.get(), i, c++));
                r.status = status_from_string(text_col(res.get(), i, c++));
                r.revoked_at = to_i64(PQgetvalue(res.get(), i, c++));
                r.revocation_reason = text_col(res.get(), i, c++);
                r.san = text_col(res.get(), i, c++);
                r.issued_by = text_col(res.get(), i, c++);
                r.issuer_key_id = text_col(res.get(), i, c++);
                out.rows.push_back(std::move(r));
            }
            if (more) {
                const auto& last = out.rows.back();
                const std::string_view col = ord.column;
                out.next = CaIssuedAfter{col == "not_after"    ? last.not_after
                                         : col == "revoked_at" ? last.revoked_at
                                                               : last.issued_at,
                                         last.serial_hex};
            }
            return std::nullopt;
        });
    if (failed)
        return std::unexpected(*failed);
    return out;
}

namespace {
// An operator-typed reason that equals a system revocation marker (trimmed, case-insensitive)
// is stored qualified, so it can never satisfy the marker comparison the default-cert upgrade
// makes ("revoked ONLY as superseded"). Everything else is stored verbatim.
std::string qualify_operator_reason(const std::string& reason) {
    const auto b = reason.find_first_not_of(" \t\r\n");
    const auto e = reason.find_last_not_of(" \t\r\n");
    std::string folded = b == std::string::npos ? std::string{} : reason.substr(b, e - b + 1);
    for (auto& c : folded)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (folded == kRevokeReasonSuperseded || folded == kRevokeReasonUnpublished ||
        folded == kRevokeReasonReenrolled)
        return "operator-supplied: " + reason;
    return reason;
}
} // namespace

std::expected<bool, std::string> CaStore::revoke(const std::string& serial_hex,
                                                  const std::string& reason) {
    return revoke_impl(serial_hex, qualify_operator_reason(reason));
}

std::expected<bool, std::string> CaStore::revoke_system(const std::string& serial_hex,
                                                        std::string_view reason) {
    return revoke_impl(serial_hex, reason);
}

std::expected<bool, std::string> CaStore::revoke_impl(const std::string& serial_hex,
                                                      std::string_view reason) {
    if (!open_)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "database not open");
    const auto serial = normalize_serial_hex(serial_hex);
    if (!serial)
        return false; // non-hex → no such cert to revoke (genuine business answer, not an error)
    auto lease = pool_.try_acquire_for(kWriteTimeout);
    if (!lease)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "database unavailable — try again");
    // RETURNING carries the change — never sqlite3_changes()-style counting (#1033 idiom).
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "UPDATE ca_store.ca_issued SET status = 'revoked', revocation_reason = $1, "
        "revoked_at = $2::bigint WHERE serial_hex = $3 AND status != 'revoked' "
        "RETURNING serial_hex",
        std::vector<std::string>{sanitize_pg_text(reason), std::to_string(now_epoch()), *serial});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(std::string(kCaDbErrorPrefix) +
                               "revoke failed: " + PQerrorMessage(lease.get()));
    return PQntuples(res.get()) > 0;
}

bool CaStore::is_revoked(const std::string& serial_hex) {
    if (!open_) {
        spdlog::error("CaStore::is_revoked: database not open — failing closed (revoked)");
        return true;
    }
    // Canonicalise so the lookup matches the stored form. This is a SECURITY gate ("reject if
    // revoked"); a serial that won't normalise to hex cannot be one of our issued certs, so fail
    // closed — treat it as revoked (reject) rather than silently returning "not revoked". In
    // practice every real caller passes a BN_bn2hex-form serial from a chain-verified leaf, so
    // this branch is unreachable on the happy path.
    const auto serial = normalize_serial_hex(serial_hex);
    if (!serial) {
        // Don't echo the raw serial (untrusted → CRLF/log-forging risk).
        spdlog::warn("CaStore::is_revoked: non-hex serial (len {}) — failing closed (revoked)",
                     serial_hex.size());
        return true;
    }
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease) {
        // Distinct log line (ADR-0053): during a sustained outage every mTLS accept fails closed
        // fleet-wide via this path — an operator needs to be able to tell that apart from a real
        // mass-revocation sweep from logs/metrics alone, since the bool return itself cannot.
        spdlog::error("CaStore::is_revoked: database unavailable ({}) — failing closed (revoked) "
                      "for serial (canonicalised, len {}); this is a DEGRADED-DB rejection, NOT "
                      "a real revocation — if heartbeats/Subscribe/Register are failing "
                      "fleet-wide, check Postgres reachability before assuming mass compromise",
                      pool_.last_error(), serial->size());
        return true;
    }
    pg::PgResult res = pg::exec_params(
        lease.get(), "SELECT 1 FROM ca_store.ca_issued WHERE serial_hex = $1 AND status = 'revoked'",
        std::vector<std::string>{*serial});
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::error("CaStore::is_revoked: query failed ({}) — failing closed (revoked); this "
                      "is a DEGRADED-DB rejection, NOT a real revocation",
                      PQerrorMessage(lease.get()));
        return true;
    }
    return PQntuples(res.get()) > 0;
}

std::expected<std::vector<IssuedCertRecord>, std::string> CaStore::list_revoked() {
    if (!open_)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "database not open");
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "database unavailable — try again");
    return query_revoked_on(lease.get());
}

std::expected<std::vector<std::string>, std::string> CaStore::list_revoked_serials() {
    if (!open_)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "database not open");
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "database unavailable — try again");
    // No cert_pem (unbounded blob), no ORDER BY — this is the sweep-tick-cheap
    // variant of list_revoked(); hits the same idx_ca_issued_status partial
    // index, but returns nothing list_revoked()'s heavier row shape does.
    pg::PgResult res = pg::exec_params(
        lease.get(), "SELECT serial_hex FROM ca_store.ca_issued WHERE status = 'revoked'",
        std::vector<std::string>{});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(std::string(kCaDbErrorPrefix) +
                               "list_revoked_serials failed: " + PQerrorMessage(lease.get()));
    const int serial_rows = PQntuples(res.get());
    std::vector<std::string> serials;
    serials.reserve(static_cast<std::size_t>(serial_rows));
    // text_col(), not raw PQgetvalue — serial_hex is PRIMARY KEY (NOT NULL) today
    // so this is idiom consistency (matches read_issued_row's use of the same
    // helper for the identical column) rather than a live defect, cpp-safety NICE.
    for (int i = 0; i < serial_rows; ++i)
        serials.push_back(text_col(res.get(), i, 0));
    return serials;
}

std::expected<AgentLeafState, std::string> CaStore::agent_leaf_state(const std::string& agent_id) {
    if (!open_)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "database not open");
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "database unavailable — try again");
    // The database clock decides "unexpired" (never this replica's system_clock, #3715). The
    // purpose filter is load-bearing: `subject` has no namespace of its own, so a revoked
    // code-signing leaf whose CN equals an agent id must not read as that agent's identity.
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "SELECT COALESCE(bool_or(status = 'active'), false), "
        "COALESCE(bool_or(status = 'revoked' AND revocation_reason <> $2), false) "
        "FROM ca_store.ca_issued WHERE purpose = 'agent' AND subject = $1 "
        "AND not_after > extract(epoch FROM now())::bigint",
        std::vector<std::string>{sanitize_pg_text(agent_id), std::string(kRevokeReasonReenrolled)});
    if (res.status() != PGRES_TUPLES_OK || PQntuples(res.get()) != 1)
        return std::unexpected(std::string(kCaDbErrorPrefix) +
                               "agent_leaf_state failed: " + PQerrorMessage(lease.get()));
    AgentLeafState st;
    st.has_live = text_col(res.get(), 0, 0) == "t";
    st.has_revoked_unexpired = text_col(res.get(), 0, 1) == "t";
    return st;
}

std::expected<std::vector<std::string>, std::string>
CaStore::live_agent_leaf_pems(const std::string& agent_id) {
    if (!open_)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "database not open");
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "database unavailable — try again");
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "SELECT cert_pem FROM ca_store.ca_issued WHERE purpose = 'agent' AND subject = $1 "
        "AND status = 'active' AND not_after > extract(epoch FROM now())::bigint "
        "ORDER BY issued_at DESC, serial_hex DESC LIMIT 8",
        std::vector<std::string>{sanitize_pg_text(agent_id)});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(std::string(kCaDbErrorPrefix) +
                               "live_agent_leaf_pems failed: " + PQerrorMessage(lease.get()));
    std::vector<std::string> out;
    const int n = PQntuples(res.get());
    out.reserve(static_cast<std::size_t>(n));
    for (int r = 0; r < n; ++r)
        out.push_back(text_col(res.get(), r, 0));
    return out;
}

std::expected<std::optional<std::pair<std::string, std::string>>, std::string>
CaStore::recorded_leaf_for_csr(const std::string& csr_pem, const std::string& agent_id) {
    if (csr_pem.empty() || csr_pem.size() > pki::kMaxCsrPemBytes)
        return std::nullopt;
    auto leaves = live_agent_leaf_pems(agent_id);
    if (!leaves)
        return std::unexpected(leaves.error());
    for (auto& pem : *leaves) {
        if (!pki::csr_proves_cert_key(csr_pem, pem))
            continue;
        const auto root = get_root();
        if (!root)
            return std::unexpected(root.error());
        if (!*root)
            return std::unexpected(std::string(kCaDbErrorPrefix) + "no CA root on record");
        return std::make_pair(std::move(pem), (*root)->cert_pem + (*root)->chain_pem);
    }
    return std::nullopt;
}

std::expected<std::vector<std::string>, std::string>
CaStore::live_agent_serials(const std::string& agent_id) {
    if (!open_)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "database not open");
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "database unavailable — try again");
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "SELECT serial_hex FROM ca_store.ca_issued WHERE purpose = 'agent' AND subject = $1 "
        "AND status = 'active' AND not_after > extract(epoch FROM now())::bigint",
        std::vector<std::string>{sanitize_pg_text(agent_id)});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(std::string(kCaDbErrorPrefix) +
                               "live_agent_serials failed: " + PQerrorMessage(lease.get()));
    std::vector<std::string> out;
    const int n = PQntuples(res.get());
    out.reserve(static_cast<std::size_t>(n));
    for (int i = 0; i < n; ++i)
        out.push_back(text_col(res.get(), i, 0));
    return out;
}

std::expected<std::vector<std::string>, std::string>
CaStore::revoke_older_agent_leaves(const std::string& agent_id, const std::string& keep_serial) {
    if (!open_)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "database not open");
    const auto keep = normalize_serial_hex(keep_serial);
    if (!keep)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "keep serial is not hex");
    auto lease = pool_.try_acquire_for(kWriteTimeout);
    if (!lease)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "database unavailable — try again");
    std::vector<std::string> out;
    std::string failure;
    bool survivor_inactive = false;
    // ONE transaction under a per-agent advisory lock (ADR-0012): the lock is taken BEFORE the
    // UPDATE's snapshot, so two concurrent re-enrolments of one id run strictly one after the
    // other, and the second sees the first's committed leaf. The statement revokes only leaves
    // OLDER than the caller's own (the survivor, which must be active and unexpired) by
    // (issued_at, serial_hex), so it never revokes the survivor and cannot leave the id with zero
    // live leaves. RESIDUALS (best effort, #8254): `issued_at` has one-second resolution, so on a
    // same-second tie whose caller serial is the LOWER one the other leaf is not older and both
    // stay live until the next re-enrolment (reproduced in PG); there is no lock around ISSUANCE,
    // only around this revoke. `issued_at` is stamped from the DATABASE clock at issuance
    // (sign_agent_csr uses db_now()), so a lagging replica clock cannot make its newer leaf look
    // older.
    const bool ok = pool_.with_txn_on(std::move(lease), [&](PGconn* conn) -> bool {
        pg::PgResult lock = pg::exec_params(
            conn, "SELECT pg_advisory_xact_lock(hashtextextended('ca_agent_leaf:' || $1, 0))",
            std::vector<std::string>{sanitize_pg_text(agent_id)});
        if (lock.status() != PGRES_TUPLES_OK) {
            failure = PQerrorMessage(conn);
            return false;
        }
        // The survivor is the caller's OWN new leaf and it must be ACTIVE and unexpired: otherwise
        // (operator-revoked in between, never recorded) NOTHING is revoked and the call reports
        // failure, so an older, possibly stolen leaf is never "superseded" by a leaf that is not
        // live. Only leaves OLDER than the survivor by (issued_at, serial_hex) are revoked, so two
        // concurrent re-enrolments can never revoke each other's (or the caller's own) fresh
        // leaf. issued_at is stamped by the INSERT from the database clock. revoked_at is the
        // database clock too.
        pg::PgResult live = pg::exec_params(
            conn,
            "SELECT 1 FROM ca_store.ca_issued WHERE serial_hex = $2 AND purpose = 'agent' "
            "AND subject = $1 AND status = 'active' "
            "AND not_after > extract(epoch FROM now())::bigint",
            std::vector<std::string>{sanitize_pg_text(agent_id), *keep});
        if (live.status() != PGRES_TUPLES_OK) {
            failure = PQerrorMessage(conn);
            return false;
        }
        if (PQntuples(live.get()) != 1) {
            survivor_inactive = true;
            return true; // nothing revoked; reported below
        }
        pg::PgResult res = pg::exec_params(
            conn,
            "UPDATE ca_store.ca_issued o SET status = 'revoked', revocation_reason = $3, "
            "revoked_at = floor(extract(epoch FROM now()))::bigint "
            "FROM ca_store.ca_issued k "
            "WHERE k.serial_hex = $2 AND k.purpose = 'agent' AND k.subject = $1 "
            "AND o.purpose = 'agent' AND o.subject = $1 AND o.status = 'active' "
            "AND o.not_after > extract(epoch FROM now())::bigint "
            "AND (o.issued_at, o.serial_hex) < (k.issued_at, k.serial_hex) "
            "RETURNING o.serial_hex",
            std::vector<std::string>{sanitize_pg_text(agent_id), *keep,
                                     std::string(kRevokeReasonReenrolled)});
        if (res.status() != PGRES_TUPLES_OK) {
            failure = PQerrorMessage(conn);
            return false;
        }
        const int n = PQntuples(res.get());
        for (int i = 0; i < n; ++i)
            out.push_back(text_col(res.get(), i, 0));
        return true;
    });
    if (!ok)
        return std::unexpected(std::string(kCaDbErrorPrefix) +
                               "revoke_older_agent_leaves failed: " + failure);
    if (survivor_inactive)
        return std::unexpected(std::string(kCaDbErrorPrefix) +
                               "the new leaf is not an active agent leaf: nothing revoked");
    return out;
}

std::expected<std::int64_t, std::string> CaStore::db_now() {
    if (!open_)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "database not open");
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "database unavailable — try again");
    pg::PgResult res = pg::exec_params(lease.get(),
                                       "SELECT floor(extract(epoch FROM now()))::bigint",
                                       std::vector<std::string>{});
    if (res.status() != PGRES_TUPLES_OK || PQntuples(res.get()) != 1)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "db_now failed");
    return static_cast<std::int64_t>(std::strtoll(text_col(res.get(), 0, 0).c_str(), nullptr, 10));
}

bool CaStore::delete_issued_by(const std::string& issued_by) {
    if (!open_)
        return false;
    auto lease = pool_.try_acquire_for(kWriteTimeout);
    if (!lease)
        return false;
    // Never delete a revoked row: it is the record that keeps the cert rejected by is_revoked()
    // and listed in every later CRL, and it keeps the revoked set append-only, which
    // has_unpublished_revocations() relies on.
    pg::PgResult res = pg::exec_params(lease.get(),
                                       "DELETE FROM ca_store.ca_issued WHERE issued_by = $1 "
                                       "AND status <> 'revoked'",
                                       std::vector<std::string>{sanitize_pg_text(issued_by)});
    if (res.status() != PGRES_COMMAND_OK) {
        spdlog::error("CaStore::delete_issued_by: failed: {}", PQerrorMessage(lease.get()));
        return false;
    }
    return true;
}

// ── CRL versions ────────────────────────────────────────────────────────────────

std::expected<std::uint64_t, std::string> CaStore::next_crl_number() {
    if (!open_)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "database not open");
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "database unavailable — try again");
    pg::PgResult res = pg::exec_params(
        lease.get(), "SELECT COALESCE(MAX(version), 0) + 1 FROM ca_store.ca_crl_versions",
        std::vector<std::string>{});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(std::string(kCaDbErrorPrefix) +
                               "next_crl_number failed: " + PQerrorMessage(lease.get()));
    return static_cast<std::uint64_t>(to_i64(PQgetvalue(res.get(), 0, 0)));
}

bool CaStore::record_crl_for_test(const CrlVersionRecord& rec) {
    if (!open_)
        return false;
    auto lease = pool_.try_acquire_for(kWriteTimeout);
    if (!lease) {
        spdlog::error("CaStore::record_crl_for_test: database unavailable");
        return false;
    }
    CrlVersionRecord stamped = rec;
    if (!stamped.published_at)
        stamped.published_at = now_epoch();
    return insert_crl_on(lease.get(), stamped);
}

std::expected<bool, std::string> CaStore::has_unpublished_revocations() {
    if (!open_)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "database not open");
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "database unavailable — try again");
    // One statement, one snapshot. The revoked set is append-only (revoke() never un-revokes and
    // delete_issued_by() keeps revoked rows), so a count that differs from the one the latest
    // CRL was built from means that CRL does not cover the current set. No CRL at all, or a
    // pre-v3 row (NULL count), also reads as "not covered". Deleting a revoked row by hand breaks
    // that assumption (and un-revokes the cert) — see pki-architecture.md.
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "SELECT (SELECT revoked_count FROM ca_store.ca_crl_versions ORDER BY version DESC "
        "LIMIT 1) IS DISTINCT FROM (SELECT COUNT(*) FROM ca_store.ca_issued "
        "WHERE status = 'revoked')",
        std::vector<std::string>{});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(std::string(kCaDbErrorPrefix) +
                               "has_unpublished_revocations failed: " +
                               PQerrorMessage(lease.get()));
    return std::string_view(PQgetvalue(res.get(), 0, 0)) == "t";
}

std::optional<CrlVersionRecord> CaStore::latest_crl() {
    if (!open_)
        return std::nullopt;
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::nullopt;
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "SELECT version, encode(der,'hex'), this_update, next_update, published_at, "
        "issuer_fingerprint, issuer_key_id, revoked_count FROM ca_store.ca_crl_versions "
        "ORDER BY version DESC LIMIT 1",
        std::vector<std::string>{});
    if (res.status() != PGRES_TUPLES_OK || PQntuples(res.get()) == 0)
        return std::nullopt;
    CrlVersionRecord r;
    int c = 0;
    r.version = to_i64(PQgetvalue(res.get(), 0, c++));
    r.der = hex_to_bytes(text_col(res.get(), 0, c++));
    r.this_update = to_i64(PQgetvalue(res.get(), 0, c++));
    r.next_update = to_i64(PQgetvalue(res.get(), 0, c++));
    r.published_at = to_i64(PQgetvalue(res.get(), 0, c++));
    r.issuer_fingerprint = text_col(res.get(), 0, c++);
    r.issuer_key_id = text_col(res.get(), 0, c++);
    if (!PQgetisnull(res.get(), 0, c))
        r.revoked_count = to_i64(PQgetvalue(res.get(), 0, c));
    return r;
}

std::expected<std::optional<CrlFreshness>, std::string> CaStore::latest_crl_freshness() {
    if (!open_)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "database not open");
    auto lease = pool_.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::unexpected(std::string(kCaDbErrorPrefix) + "database unavailable — try again");
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "SELECT version, next_update, published_at FROM ca_store.ca_crl_versions "
        "ORDER BY version DESC LIMIT 1",
        std::vector<std::string>{});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(std::string(kCaDbErrorPrefix) +
                               "latest_crl_freshness failed: " + PQerrorMessage(lease.get()));
    if (PQntuples(res.get()) == 0)
        return std::optional<CrlFreshness>{std::nullopt};
    // to_i64 maps NULL to 0, which the expiry alert would read as "expired in 1970": a NULL in
    // either column (the schema says NOT NULL; a dropped constraint or a bad restore could break
    // that) is a read failure, so the gauge keeps its last value instead.
    if (PQgetisnull(res.get(), 0, 1) || PQgetisnull(res.get(), 0, 2))
        return std::unexpected(std::string(kCaDbErrorPrefix) +
                               "latest_crl_freshness: NULL next_update or published_at");
    CrlFreshness f;
    f.version = to_i64(PQgetvalue(res.get(), 0, 0));
    f.next_update = to_i64(PQgetvalue(res.get(), 0, 1));
    f.published_at = to_i64(PQgetvalue(res.get(), 0, 2));
    return std::optional<CrlFreshness>{f};
}

std::expected<CrlVersionRecord, CaStore::PublishFailure>
CaStore::publish_next_crl(const CrlBuilder& build, const std::string& issuer_fingerprint,
                          const std::string& issuer_key_id,
                          std::chrono::milliseconds local_wait) {
    if (!build || !open_) {
        spdlog::error("CaStore::publish_next_crl: {} — CRL not published",
                      !open_ ? "store not open" : "no CRL builder supplied");
        return std::unexpected(
            PublishFailure{PublishError::Failed, PublishFailReason::NoConnection});
    }
    // Bounded, not "until the holder finishes": a holder can legitimately run longer (up to
    // kCrlStatementTimeout per statement), and giving up here is healed by the freshness pass.
    std::unique_lock local(publish_mu_, std::defer_lock);
    if (!local.try_lock_for(local_wait)) {
        spdlog::warn("CaStore::publish_next_crl: another CRL publish in this process is still "
                     "running after {} ms — not publishing",
                     local_wait.count());
        return std::unexpected(PublishFailure{PublishError::Busy, PublishFailReason::Busy});
    }
    std::optional<CrlVersionRecord> published;
    bool txn_body_ran = false;
    bool root_changed = false;
    // Default reflects the `!txn_body_ran` case (no branch below ever ran) — every branch that
    // returns false from the lambda overrides this to the reason it actually failed for.
    PublishFailReason fail_reason = PublishFailReason::NoConnection;
    const bool committed = pool_.with_txn_for(kWriteTimeout, [&](PGconn* conn) -> bool {
        txn_body_ran = true;
        // Transaction-scoped bounds: they hold even when the pool could not set its own at
        // connect time (an operator's `options=` or PGOPTIONS naming its own timeouts). lock_timeout bounds OUR wait;
        // idle_in_transaction_session_timeout bounds how long WE can hold the lock if this
        // process is frozen mid-transaction (SIGSTOP, a paused container), so a stalled holder
        // cannot block every other replica's publish indefinitely.
        pg::PgResult bounds = pg::exec_params(
            conn,
            "SELECT set_config('lock_timeout', $1, true), "
            "set_config('statement_timeout', $2, true), "
            "set_config('idle_in_transaction_session_timeout', $2, true)",
            std::vector<std::string>{std::to_string(kCrlLockTimeout.count()) + "ms",
                                     std::to_string(kCrlStatementTimeout.count()) + "ms"});
        if (bounds.status() != PGRES_TUPLES_OK) {
            spdlog::error("CaStore::publish_next_crl: setting txn timeouts failed: {} — aborting",
                          PQerrorMessage(conn));
            fail_reason = PublishFailReason::NoConnection;
            return false;
        }
        // SHARE ROW EXCLUSIVE conflicts with itself and with the ROW EXCLUSIVE any INSERT takes,
        // so every publisher on every replica — and any writer that doesn't opt in, which an
        // advisory lock would not stop — queues here until the holder commits or rolls back. It
        // does NOT conflict with the ACCESS SHARE a plain SELECT takes, so `latest_crl()` /
        // `GET /api/v1/ca/crl` keep serving throughout.
        pg::PgResult lock = pg::exec_params(
            conn, "LOCK TABLE ca_store.ca_crl_versions IN SHARE ROW EXCLUSIVE MODE",
            std::vector<std::string>{});
        if (lock.status() != PGRES_COMMAND_OK) {
            spdlog::error("CaStore::publish_next_crl: CRL table lock failed: {} — aborting",
                          PQerrorMessage(conn));
            fail_reason = PublishFailReason::LockTimeout;
            return false;
        }
        // The caller read the root and loaded its key before the lock. A subordinate import that
        // committed in between would otherwise let this publish record a CRL signed under the
        // superseded issuer AFTER the import's own CRL, so the latest CRL would carry the wrong
        // issuer until the next publish. FOR SHARE also holds the root row until this
        // transaction ends, so an import cannot swap it between this check and our COMMIT (its
        // UPDATE waits, then publishes its own CRL after ours).
        if (!issuer_fingerprint.empty()) {
            pg::PgResult root = pg::exec_params(
                conn, "SELECT fingerprint_sha256 FROM ca_store.ca_root WHERE id = 1 FOR SHARE",
                std::vector<std::string>{});
            if (root.status() != PGRES_TUPLES_OK) {
                spdlog::error("CaStore::publish_next_crl: root re-read failed: {} — aborting",
                              PQerrorMessage(conn));
                fail_reason = PublishFailReason::RootReadFailed;
                return false;
            }
            if (PQntuples(root.get()) != 1 || text_col(root.get(), 0, 0) != issuer_fingerprint) {
                spdlog::warn("CaStore::publish_next_crl: CA root changed since the caller loaded "
                             "it — aborting so the caller re-reads the root");
                root_changed = true;
                fail_reason = PublishFailReason::RootReadFailed;
                return false;
            }
        }
        pg::PgResult num = pg::exec_params(
            conn, "SELECT COALESCE(MAX(version), 0) + 1 FROM ca_store.ca_crl_versions",
            std::vector<std::string>{});
        if (num.status() != PGRES_TUPLES_OK) {
            spdlog::error("CaStore::publish_next_crl: number read failed: {} — aborting",
                          PQerrorMessage(conn));
            fail_reason = PublishFailReason::NumberReadFailed;
            return false;
        }
        const auto number = static_cast<std::uint64_t>(to_i64(PQgetvalue(num.get(), 0, 0)));
        // Read AFTER the lock: every revocation committed before the previous CRL's commit is
        // visible to this statement, so CRL N+1 is always a superset of CRL N. A revocation
        // committing after this read is covered by that revoke's own publish (queued behind this
        // one) or, if that publish fails, by the freshness pass's unpublished-revocation check.
        auto revoked = query_revoked_on(conn);
        if (!revoked) {
            spdlog::error("CaStore::publish_next_crl: {} — aborting (never build a CRL over a "
                          "possibly-incomplete revoked set)",
                          revoked.error());
            fail_reason = PublishFailReason::DegradedRevokedRead;
            return false;
        }
        auto built = build(number, *revoked);
        if (!built || built->der.empty()) {
            spdlog::error("CaStore::publish_next_crl: build produced no DER (version {})", number);
            fail_reason = PublishFailReason::BuildFailed;
            return false; // rolled back → the number is not consumed
        }
        CrlVersionRecord rec;
        rec.version = static_cast<int64_t>(number);
        rec.der = std::move(built->der);
        rec.this_update = built->this_update;
        rec.next_update = built->next_update;
        rec.published_at = now_epoch();
        rec.issuer_fingerprint = issuer_fingerprint;
        rec.issuer_key_id = issuer_key_id;
        rec.revoked_count = static_cast<int64_t>(revoked->size());
        if (!insert_crl_on(conn, rec)) {
            fail_reason = PublishFailReason::InsertOrCommitFailed;
            return false;
        }
        published = std::move(rec);
        return true;
    });
    if (!txn_body_ran)
        spdlog::error("CaStore::publish_next_crl: no database connection within {} ms ({}) — "
                      "CRL not published",
                      kWriteTimeout.count(), pool_.last_error());
    if (root_changed)
        return std::unexpected(PublishFailure{PublishError::RootChanged, fail_reason});
    // A lost COMMIT acknowledgement reports failure even if Postgres committed. That is the safe
    // direction: the caller reports "not republished", and the next publish takes the next number.
    // The lambda returning true with no txn-level failure branch touching fail_reason means the
    // body succeeded internally but the outer COMMIT itself never confirmed — a lost ack.
    if (!committed || !published) {
        if (txn_body_ran && !root_changed && published.has_value())
            fail_reason = PublishFailReason::InsertOrCommitFailed;
        return std::unexpected(PublishFailure{PublishError::Failed, fail_reason});
    }
    return std::move(*published);
}

} // namespace yuzu::server
