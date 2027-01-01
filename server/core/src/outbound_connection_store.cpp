#include "outbound_connection_store.hpp"

#include <yuzu/metrics.hpp>

#include <spdlog/spdlog.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <string>
#include <string_view>

#include "kek_op_lock.hpp"
#include "pg/pg_array.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_migration_runner.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "pg/secret_codec.hpp"

namespace yuzu::server::outbound {
namespace {

using Error = ConnectionError;
using Bytes = std::span<const std::uint8_t>;

constexpr const char* kStoreName = "outbound_connection_store";
constexpr const char* kTable = "connection";
constexpr const char* kSecretColumn = "credential";
constexpr const char* kNextSecretColumn = "next_credential";

// Bounded acquires (ADR-0012 §2). Construction is the only unbounded acquire.
constexpr std::chrono::milliseconds kReadTimeout{2000};
constexpr std::chrono::milliseconds kWriteTimeout{4000};
/// Longest a write that holds the KEK operation lock may sit idle between statements.
constexpr std::chrono::milliseconds kIdleInWriteTimeout{15000};
/// Longest a write that holds the KEK operation lock may wait for a database lock (the create
/// lock, or the row of the connection it changes).
constexpr std::chrono::milliseconds kLockWaitInWriteTimeout{2000};
/// Longest one statement of a write that holds the KEK operation lock may run. The statements are
/// a few rows each; the pool's own limit is 30 s, which would keep a KEK rotation or re-wrap
/// answered 409 for that long behind a stalled statement.
constexpr std::chrono::milliseconds kStatementInWriteTimeout{5000};
/// SQLSTATE of a statement that gave up waiting for a lock (lock_timeout).
constexpr std::string_view kLockNotAvailable = "55P03";

constexpr const char* kDegradeMetric = "yuzu_server_outbound_connection_read_degrade_total";
constexpr const char* kReasonStoreNotOpen = "store_not_open";
constexpr const char* kReasonPoolTimeout = "pool_acquire_timeout";
constexpr const char* kReasonQueryError = "query_error";
constexpr const char* kUnavailableMetric = "yuzu_server_outbound_credential_unavailable_total";
constexpr const char* kMismatchMetric = "yuzu_server_outbound_credential_binding_mismatch_total";

/// First byte of the sealed plaintext: 1 for every scheme that has one destination, 2 for
/// oauth2_client_credentials, whose secret also goes to the token endpoint. 3 and 4 are those two
/// layouts with one more bound field, the digest of the trust settings (CA bundle and pins), used
/// exactly when the connection's settings narrow trust (TlsSettings::narrows_trust).
constexpr std::uint8_t kSealVersionPlain = 1;
constexpr std::uint8_t kSealVersionOAuth = 2;
constexpr std::uint8_t kSealVersionPlainTrust = 3;
constexpr std::uint8_t kSealVersionOAuthTrust = 4;
/// Fields of the sealed plaintext, each a u32 big-endian length and that many bytes: first the
/// bound fields that name the destination, then user and secret. Version 1 binds five: host,
/// port, path prefix, scheme name, key header name. Version 2 binds those and the token host, the
/// token port and the token path. Versions 3 and 4 bind the fields of version 1 and 2 and then the
/// trust digest.
constexpr std::size_t kBoundFieldsPlain = 5;
constexpr std::size_t kBoundFieldsOAuth = 8;
constexpr std::size_t kBoundFieldsMax = kBoundFieldsOAuth + 1;
constexpr std::size_t kSealFieldsMax = kBoundFieldsMax + 2;

const std::vector<pg::PgMigration>& migrations() {
    // Unqualified DDL: the runner sets search_path to the store schema for the migration txn.
    // Runtime statements below schema-qualify explicitly.
    static const std::vector<pg::PgMigration> kMigrations = {
        {1, "CREATE TABLE connection ("
            "  id             BIGINT  GENERATED ALWAYS AS IDENTITY PRIMARY KEY,"
            "  slug           TEXT    NOT NULL UNIQUE,"
            "  host           TEXT    NOT NULL,"
            "  port           INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),"
            "  path_prefix    TEXT    NOT NULL DEFAULT '',"
            "  auth_scheme    TEXT    NOT NULL"
            "                 CHECK (auth_scheme IN"
            "                        ('none','basic','bearer_static','api_key_header')),"
            "  api_key_header TEXT    NOT NULL DEFAULT '',"
            // ADR-0010: a SecretCodec envelope or NULL, never plaintext. auth_scheme is the
            // independent flag, and the CHECK makes the pairing structural.
            "  credential     BYTEA,"
            "  paused         BOOLEAN NOT NULL DEFAULT FALSE,"
            "  revision       BIGINT  NOT NULL DEFAULT 1,"
            "  created_at     BIGINT  NOT NULL DEFAULT (EXTRACT(EPOCH FROM now()))::bigint,"
            "  updated_at     BIGINT  NOT NULL DEFAULT (EXTRACT(EPOCH FROM now()))::bigint,"
            "  CHECK ((auth_scheme = 'none') = (credential IS NULL)),"
            "  CHECK ((auth_scheme = 'api_key_header') = (api_key_header <> ''))"
            ");"
            "CREATE TABLE connection_definition ("
            "  connection_id  BIGINT NOT NULL REFERENCES connection(id) ON DELETE CASCADE,"
            "  pack_name      TEXT   NOT NULL,"
            "  definition_id  TEXT   NOT NULL,"
            "  PRIMARY KEY (connection_id, pack_name, definition_id)"
            ");"},
        // The quota group: connections with the same non-empty text share one budget. Empty means
        // the connection stands alone.
        {2, "ALTER TABLE connection ADD COLUMN quota_group TEXT NOT NULL DEFAULT ''"
            "  CHECK (quota_group ~ '^([a-z][a-z0-9_]{0,63})?$');"},
        {3,
         "ALTER TABLE connection DROP CONSTRAINT connection_auth_scheme_check;"
         "ALTER TABLE connection ADD CONSTRAINT connection_auth_scheme_check"
         "  CHECK (auth_scheme IN"
         "         ('none','basic','bearer_static','api_key_header','oauth2_client_credentials'));"
         // The token endpoint of an oauth2_client_credentials connection. The store keeps this
         // row present exactly when the scheme is that one: it writes both in one transaction
         // and reads them in one statement.
         "CREATE TABLE connection_oauth ("
         "  connection_id  BIGINT  PRIMARY KEY REFERENCES connection(id) ON DELETE CASCADE,"
         "  token_host     TEXT    NOT NULL,"
         "  token_port     INTEGER NOT NULL CHECK (token_port BETWEEN 1 AND 65535),"
         "  token_path     TEXT    NOT NULL,"
         "  client_auth    TEXT    NOT NULL CHECK (client_auth IN ('basic','form')),"
         "  scope          TEXT    NOT NULL DEFAULT '',"
         // The constant extra form fields as one canonical fragment (oauth_extra_encode).
         "  extra          TEXT    NOT NULL DEFAULT ''"
         ");"},
        // The next credential: a second SecretCodec envelope (never plaintext), staged to replace
        // the current one. The staging time is present exactly when a blob is, and a connection
        // with no authentication holds none. `next_revision` is always present.
        {4, "ALTER TABLE connection"
            "  ADD COLUMN next_credential BYTEA,"
            "  ADD COLUMN next_staged_at  BIGINT,"
            "  ADD COLUMN next_revision   BIGINT NOT NULL DEFAULT 0,"
            "  ADD CONSTRAINT connection_next_pair_check"
            "    CHECK ((next_credential IS NULL) = (next_staged_at IS NULL)),"
            "  ADD CONSTRAINT connection_next_scheme_check"
            "    CHECK (auth_scheme <> 'none' OR next_credential IS NULL);"},
        // The TLS trust settings of a connection. The store keeps this row present exactly when
        // the connection has settings: it writes both in one transaction and reads them in one
        // statement. The pins are one comma-joined text (Base64 holds no comma). The CHECK keeps a
        // row of defaults out: such settings are no row.
        {5, "CREATE TABLE connection_tls ("
            "  connection_id BIGINT PRIMARY KEY REFERENCES connection(id) ON DELETE CASCADE,"
            "  ca_pem        TEXT   NOT NULL DEFAULT '',"
            "  spki_pins     TEXT   NOT NULL DEFAULT '',"
            "  min_version   TEXT   NOT NULL CHECK (min_version IN ('1.2','1.3')),"
            "  CHECK (ca_pem <> '' OR spki_pins <> '' OR min_version <> '1.2')"
            ");"},
        // Our client certificate (with its chain) and the name of its key file. Both are empty or
        // neither is. A row that holds only a client certificate is settings too, so the check of
        // a row of defaults is replaced by one that counts it. The drop names the check migration 5
        // made: if it were named otherwise the migration fails, and the old check is never left in
        // force.
        {6, "ALTER TABLE connection_tls"
            "  DROP CONSTRAINT connection_tls_check,"
            "  ADD COLUMN client_cert_pem TEXT NOT NULL DEFAULT '',"
            "  ADD COLUMN client_key      TEXT NOT NULL DEFAULT '',"
            "  ADD CONSTRAINT connection_tls_client_pair_check"
            "    CHECK ((client_cert_pem = '') = (client_key = '')),"
            "  ADD CONSTRAINT connection_tls_not_default_check"
            "    CHECK (ca_pem <> '' OR spki_pins <> '' OR min_version <> '1.2'"
            "           OR client_cert_pem <> '');"},
    };
    return kMigrations;
}

std::string_view text_at(const pg::PgResult& res, int row, int column) {
    return {PQgetvalue(res.get(), row, column),
            static_cast<std::size_t>(PQgetlength(res.get(), row, column))};
}

std::int64_t int_at(const pg::PgResult& res, int row, int column) {
    const auto text = text_at(res, row, column);
    std::int64_t value = 0;
    std::from_chars(text.data(), text.data() + text.size(), value);
    return value;
}

bool flag_at(const pg::PgResult& res, int row, int column) {
    return text_at(res, row, column) == "t";
}

/// A column cast to int that is 1.
bool flag_is_one(const pg::PgResult& res, int row, int column) {
    return text_at(res, row, column) == "1";
}

/// The first line of libpq's text for a failed statement: no DETAIL line, which can quote a row.
std::string failure(const pg::PgResult& res, const char* step) {
    return pg::query_failure_detail(step, PQresultErrorMessage(res.get()));
}

/// True when the statement failed because it waited longer than lock_timeout for a lock.
bool lock_wait_expired(const pg::PgResult& res) {
    const char* state = PQresultErrorField(res.get(), PG_DIAG_SQLSTATE);
    return state != nullptr && kLockNotAvailable == state;
}

/// A statement of a write transaction failed: log it, and set `fault` to StoreUnavailable when it
/// gave up waiting for a lock (the pool's lock_timeout, or the shorter one a credential write
/// sets), so every statement of a write answers that the same way, whichever one waited. Any other
/// failure leaves `fault` as it is. Returns false.
bool statement_failed(const pg::PgResult& res, const char* step, std::int64_t id, Error& fault) {
    if (lock_wait_expired(res)) {
        spdlog::warn("outbound_connection_store: connection {}: gave up waiting for a lock at {}",
                     id, step);
        fault = Error::StoreUnavailable;
    } else {
        spdlog::error("outbound_connection_store: {}", failure(res, step));
    }
    return false;
}

/// A statement that runs on its own, outside a write transaction, failed: log it. StoreUnavailable
/// when it gave up waiting for a lock (the same classification as statement_failed), DbError for
/// any other failure.
Error single_statement_fault(const pg::PgResult& res, const char* step) {
    if (lock_wait_expired(res)) {
        spdlog::warn("outbound_connection_store: a lock wait ran out ({})", step);
        return Error::StoreUnavailable;
    }
    spdlog::error("outbound_connection_store: {}", failure(res, step));
    return Error::DbError;
}

/// The numbers of `UPDATE ... RETURNING revision, next_revision`, read from the one row it must
/// return. Returns false (logged) when the statement failed or did not return one row of two
/// columns, so the transaction is rolled back; `fault` is as statement_failed leaves it, DbError
/// otherwise.
bool returned_numbers(const pg::PgResult& res, const char* step, std::int64_t id, Error& fault,
                      CredentialNumbers& numbers) {
    if (res.status() != PGRES_TUPLES_OK)
        return statement_failed(res, step, id, fault);
    if (PQntuples(res.get()) != 1 || PQnfields(res.get()) != 2) {
        spdlog::error("outbound_connection_store: connection {}: {} returned {} rows of {} columns",
                      id, step, PQntuples(res.get()), PQnfields(res.get()));
        return false;
    }
    numbers = CredentialNumbers{int_at(res, 0, 0), int_at(res, 0, 1)};
    return true;
}

/// One LIMIT 0 SELECT of every column the runtime statements use, per table: the migration runner
/// skips a version at or below the stored one, so a stamped database that lost a table or a
/// column would otherwise open and fail on its first request.
bool schema_readable(PGconn* conn) {
    struct Probe {
        const char* table;
        const char* columns;
    };
    static constexpr std::array<Probe, 5> kProbes{{
        {"connection", "id, slug, host, port, path_prefix, auth_scheme, api_key_header, "
                       "credential, paused, revision, created_at, updated_at, quota_group"},
        {"connection", "next_credential, next_staged_at, next_revision"},
        {"connection_definition", "connection_id, pack_name, definition_id"},
        {"connection_oauth", "connection_id, token_host, token_port, token_path, client_auth, "
                             "scope, extra"},
        {"connection_tls", "connection_id, ca_pem, spki_pins, min_version, client_cert_pem, "
                           "client_key"},
    }};
    for (const auto& probe : kProbes) {
        const std::string sql = std::string{"SELECT "} + probe.columns +
                                " FROM outbound_connection_store." + probe.table + " LIMIT 0";
        const pg::PgResult res = pg::exec_params(conn, sql.c_str(), std::vector<std::string>{});
        if (res.status() != PGRES_TUPLES_OK) {
            spdlog::error("OutboundConnectionStore: the schema cannot be read: {}",
                          failure(res, probe.table));
            return false;
        }
    }
    return true;
}

std::string to_hex(Bytes bytes) {
    static constexpr char kDigits[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (const auto b : bytes) {
        out.push_back(kDigits[b >> 4]);
        out.push_back(kDigits[b & 0xF]);
    }
    return out;
}

/// `hex` as PostgreSQL's encode() writes it: lower case, even length. nullopt for anything else.
std::optional<std::vector<std::uint8_t>> from_hex(std::string_view hex) {
    if (hex.size() % 2 != 0)
        return std::nullopt;
    const auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'a' && c <= 'f')
            return c - 'a' + 10;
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

std::optional<AuthScheme> auth_from_name(std::string_view text) {
    for (std::size_t i = 0; i < static_cast<std::size_t>(AuthScheme::kCount); ++i) {
        if (name(static_cast<AuthScheme>(i)) == text)
            return static_cast<AuthScheme>(i);
    }
    return std::nullopt;
}

/// The token endpoint of a connection from the columns of its connection_oauth row, which start at
/// `first`. nullopt when a column is not a value the store writes.
std::optional<OAuthSettings> oauth_at(const pg::PgResult& res, int row, int first) {
    OAuthSettings oauth;
    oauth.token_host = text_at(res, row, first);
    const auto port = int_at(res, row, first + 1);
    if (port < 1 || port > 65535)
        return std::nullopt;
    oauth.token_port = static_cast<std::uint16_t>(port);
    oauth.token_path = text_at(res, row, first + 2);
    const auto client_auth = oauth_client_auth_from_name(text_at(res, row, first + 3));
    auto extra = oauth_extra_decode(text_at(res, row, first + 5));
    if (!client_auth || !extra)
        return std::nullopt;
    oauth.client_auth = *client_auth;
    oauth.scope = text_at(res, row, first + 4);
    oauth.extra = std::move(*extra);
    return oauth;
}

/// The pins as the one text the store holds: comma-joined (Base64 holds no comma).
std::string join_pins(const std::vector<std::string>& pins) {
    std::string out;
    for (const auto& pin : pins) {
        if (!out.empty())
            out.push_back(',');
        out += pin;
    }
    return out;
}

/// The pins of a text join_pins made; an empty text is no pin. A pair of commas or a trailing comma
/// gives an empty pin, which canonical_pins refuses.
std::vector<std::string> split_pins(std::string_view text) {
    std::vector<std::string> out;
    if (text.empty())
        return out;
    while (true) {
        const auto comma = text.find(',');
        out.emplace_back(text.substr(0, comma));
        if (comma == std::string_view::npos)
            break;
        text.remove_prefix(comma + 1);
    }
    return out;
}

/// The trust settings of a connection from the columns of its connection_tls row, which start at
/// `first`: the row's key, then the CA bundle, the pins, the floor, the client certificate and the
/// key name; the CA bundle, the pins and the client certificate are present on the first row of a
/// connection only.
/// False when the row is not one the store wrote: a column that is NULL, a floor that is not a
/// name, a CA bundle, a list of pins or a client chain that is not in its canonical form, or
/// settings that validate_stored_tls refuses. A client chain is read by its form: one that the
/// write policy refuses is returned, and the loader of the identity holds that connection.
/// `settings` stays empty when the connection has no row.
bool tls_at(const pg::PgResult& res, int row, int first, std::optional<TlsSettings>& settings) {
    settings.reset();
    if (PQgetisnull(res.get(), row, first) != 0)
        return true;
    for (int column = first + 1; column <= first + 5; ++column) {
        if (PQgetisnull(res.get(), row, column) != 0)
            return false;
    }
    const auto floor = tls_floor_from_name(text_at(res, row, first + 3));
    if (!floor)
        return false;
    TlsSettings read;
    read.min_version = *floor;
    read.ca_pem = text_at(res, row, first + 1);
    read.spki_pins = split_pins(text_at(res, row, first + 2));
    read.client_cert_pem = text_at(res, row, first + 4);
    read.client_key = text_at(res, row, first + 5);
    // validate_stored_tls refuses a bundle, a pin list or a client chain that is not in its
    // canonical form, and half a pair.
    if (validate_stored_tls(read))
        return false;
    settings = std::move(read);
    return true;
}

/// The connections, or the one `id`, with their allowed lists and, for oauth2_client_credentials,
/// their token endpoints, and their TLS settings, in ONE statement, so a row and its list are read
/// from the same snapshot. A connection of that scheme with no connection_oauth row, or of another
/// scheme with one, is a read failure, and so is a connection_tls row that is not canonical. The
/// join repeats a connection's columns on every one of its allowed definitions, so the long texts
/// of connection_tls (the CA bundle, the pins and the client certificate) come back on the first
/// row of a connection only. Ordered by id, then pack, then definition id.
std::optional<std::vector<Connection>> read_connections(PGconn* conn,
                                                        std::optional<std::int64_t> id) {
    std::string sql =
        "SELECT c.id, c.slug, c.host, c.port, c.path_prefix, c.auth_scheme, c.api_key_header, "
        "c.paused, c.created_at, c.updated_at, c.revision, d.pack_name, d.definition_id, "
        "c.quota_group, "
        "o.connection_id, o.token_host, o.token_port, o.token_path, o.client_auth, o.scope, "
        "o.extra, c.next_staged_at, c.next_revision, "
        "t.connection_id, "
        "CASE WHEN row_number() OVER (PARTITION BY c.id ORDER BY d.pack_name COLLATE \"C\", "
        "d.definition_id COLLATE \"C\") = 1 THEN t.ca_pem END, "
        "CASE WHEN row_number() OVER (PARTITION BY c.id ORDER BY d.pack_name COLLATE \"C\", "
        "d.definition_id COLLATE \"C\") = 1 THEN t.spki_pins END, "
        "t.min_version, "
        "CASE WHEN row_number() OVER (PARTITION BY c.id ORDER BY d.pack_name COLLATE \"C\", "
        "d.definition_id COLLATE \"C\") = 1 THEN t.client_cert_pem END, "
        "t.client_key "
        "FROM outbound_connection_store.connection c "
        "LEFT JOIN outbound_connection_store.connection_definition d ON d.connection_id = c.id "
        "LEFT JOIN outbound_connection_store.connection_oauth o ON o.connection_id = c.id "
        "LEFT JOIN outbound_connection_store.connection_tls t ON t.connection_id = c.id ";
    std::vector<std::string> params;
    if (id) {
        sql += "WHERE c.id = $1::bigint ";
        params.push_back(std::to_string(*id));
    }
    sql += "ORDER BY c.id, d.pack_name COLLATE \"C\", d.definition_id COLLATE \"C\"";
    const pg::PgResult res = pg::exec_params(conn, sql.c_str(), params);
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::error("outbound_connection_store: {}", failure(res, "read failed"));
        return std::nullopt;
    }
    std::vector<Connection> out;
    for (int row = 0; row < PQntuples(res.get()); ++row) {
        const std::int64_t row_id = int_at(res, row, 0);
        if (out.empty() || out.back().id != row_id) {
            const auto auth = auth_from_name(text_at(res, row, 5));
            if (!auth) {
                spdlog::error("outbound_connection_store: connection {} has an unknown scheme",
                              row_id);
                return std::nullopt;
            }
            Connection c;
            c.id = row_id;
            c.spec.slug = text_at(res, row, 1);
            c.spec.host = text_at(res, row, 2);
            c.spec.port = static_cast<std::uint16_t>(int_at(res, row, 3));
            c.spec.path_prefix = text_at(res, row, 4);
            c.spec.auth = *auth;
            c.spec.api_key_header = text_at(res, row, 6);
            c.paused = flag_at(res, row, 7);
            c.created_at = int_at(res, row, 8);
            c.updated_at = int_at(res, row, 9);
            c.revision = int_at(res, row, 10);
            c.spec.quota_group = text_at(res, row, 13);
            if (PQgetisnull(res.get(), row, 21) == 0)
                c.next_staged_at = int_at(res, row, 21);
            c.next_revision = int_at(res, row, 22);
            const bool has_oauth = PQgetisnull(res.get(), row, 14) == 0;
            if (has_oauth != (*auth == AuthScheme::OAuth2ClientCredentials)) {
                spdlog::error("outbound_connection_store: connection {} has {} oauth row", row_id,
                              has_oauth ? "an unexpected" : "no");
                return std::nullopt;
            }
            if (has_oauth) {
                auto oauth = oauth_at(res, row, 15);
                if (!oauth) {
                    spdlog::error("outbound_connection_store: connection {} has an unreadable "
                                  "oauth row",
                                  row_id);
                    return std::nullopt;
                }
                c.spec.oauth = std::move(*oauth);
            }
            if (!tls_at(res, row, 23, c.spec.tls)) {
                spdlog::error("outbound_connection_store: connection {} has an unreadable TLS row",
                              row_id);
                return std::nullopt;
            }
            out.push_back(std::move(c));
        }
        if (PQgetisnull(res.get(), row, 11) == 0)
            out.back().spec.allowed.push_back(
                {std::string{text_at(res, row, 11)}, std::string{text_at(res, row, 12)}});
    }
    return out;
}

/// The one insert of an allowed list; an empty list inserts nothing.
bool insert_allowed(PGconn* conn, std::int64_t id, const std::vector<DefinitionRef>& allowed,
                    Error& fault) {
    std::vector<std::string_view> packs;
    std::vector<std::string_view> ids;
    packs.reserve(allowed.size());
    ids.reserve(allowed.size());
    for (const auto& ref : allowed) {
        packs.push_back(ref.pack);
        ids.push_back(ref.id);
    }
    const pg::PgResult res = pg::exec_params(
        conn,
        "INSERT INTO outbound_connection_store.connection_definition "
        "(connection_id, pack_name, definition_id) "
        "SELECT $1::bigint, t.p, t.d FROM unnest($2::text[], $3::text[]) AS t(p, d)",
        std::vector<std::string>{std::to_string(id), pg::to_text_array(packs),
                                 pg::to_text_array(ids)});
    if (res.status() != PGRES_COMMAND_OK)
        return statement_failed(res, "allowed list insert failed", id, fault);
    return true;
}

/// The one insert of a token endpoint row; the fault `statement_failed` chose on failure.
std::expected<void, Error> insert_oauth(PGconn* conn, std::int64_t id, const OAuthSettings& oauth) {
    const pg::PgResult res = pg::exec_params(
        conn,
        "INSERT INTO outbound_connection_store.connection_oauth "
        "(connection_id, token_host, token_port, token_path, client_auth, scope, extra) "
        "VALUES ($1::bigint, $2, $3::integer, $4, $5, $6, $7)",
        std::vector<std::string>{std::to_string(id), oauth.token_host,
                                 std::to_string(oauth.token_port), oauth.token_path,
                                 std::string{name(oauth.client_auth)}, oauth.scope,
                                 oauth_extra_encode(oauth.extra)});
    if (res.status() != PGRES_COMMAND_OK) {
        Error fault = Error::DbError;
        statement_failed(res, "oauth row insert failed", id, fault);
        return std::unexpected(fault);
    }
    return {};
}

/// The one insert of a TLS settings row; the fault `statement_failed` chose on failure.
std::expected<void, Error> insert_tls(PGconn* conn, std::int64_t id, const TlsSettings& tls) {
    const pg::PgResult res = pg::exec_params(
        conn,
        "INSERT INTO outbound_connection_store.connection_tls "
        "(connection_id, ca_pem, spki_pins, min_version, client_cert_pem, client_key) "
        "VALUES ($1::bigint, $2, $3, $4, $5, $6)",
        std::vector<std::string>{std::to_string(id), tls.ca_pem, join_pins(tls.spki_pins),
                                 std::string{name(tls.min_version)}, tls.client_cert_pem,
                                 tls.client_key});
    if (res.status() != PGRES_COMMAND_OK) {
        Error fault = Error::DbError;
        statement_failed(res, "TLS row insert failed", id, fault);
        return std::unexpected(fault);
    }
    return {};
}

/// The identity a blob of `column` is sealed for. The column is part of it, so a blob of one column
/// does not open as the other.
pg::SecretCodec::SecretId secret_id(std::int64_t id, const char* column = kSecretColumn) {
    return {kStoreName, kTable, column, pg::SecretCodec::encode_bigint_pk(id)};
}

Bytes bytes_of(std::string_view text) {
    return {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()};
}

/// The trust digest a credential sealed for `spec` is bound to: "" when the settings do not narrow
/// trust (none, or a version floor only), else the digest of the CA bundle and the pins. nullopt
/// when the digest cannot be computed: the caller refuses and never goes on without it.
std::optional<std::string> trust_binding(const ConnectionSpec& spec) {
    if (!spec.tls || !spec.tls->narrows_trust())
        return std::string{};
    auto digest = tls_trust_digest(*spec.tls);
    if (!digest || digest->empty())
        return std::nullopt;
    return digest;
}

/// The destination fields of `spec` as they are sealed: host, port, path prefix, scheme name and
/// key header name, and for oauth2_client_credentials also the token host, token port and token
/// path; then, when `trust_digest` is not empty, that digest. The digest is borrowed: the string
/// must outlive the binding.
struct Binding {
    Binding(const ConnectionSpec& spec, std::string_view trust_digest)
        : port(std::to_string(spec.port)), token_port(std::to_string(spec.oauth.token_port)),
          count(spec.auth == AuthScheme::OAuth2ClientCredentials ? kBoundFieldsOAuth
                                                                 : kBoundFieldsPlain),
          version(0), fields{bytes_of(spec.host),           bytes_of(port),
                             bytes_of(spec.path_prefix),    bytes_of(name(spec.auth)),
                             bytes_of(spec.api_key_header), bytes_of(spec.oauth.token_host),
                             bytes_of(token_port),          bytes_of(spec.oauth.token_path)} {
        const bool oauth = count == kBoundFieldsOAuth;
        if (trust_digest.empty()) {
            version = oauth ? kSealVersionOAuth : kSealVersionPlain;
        } else {
            version = oauth ? kSealVersionOAuthTrust : kSealVersionPlainTrust;
            fields[count++] = bytes_of(trust_digest);
        }
    }
    Binding(const Binding&) = delete;
    Binding& operator=(const Binding&) = delete;
    Binding(Binding&&) = delete;
    Binding& operator=(Binding&&) = delete;
    ~Binding() = default;

    std::string port;
    std::string token_port;
    std::size_t count;                         ///< how many of `fields` are bound
    std::uint8_t version;                      ///< the first byte of the plaintext
    std::array<Bytes, kBoundFieldsMax> fields; ///< borrows from the strings above and the spec
};

/// Seal `credential` for column `column` of the row `id` with the destination of `spec`. The
/// plaintext is built at its final size in a wiping buffer and nowhere else.
std::optional<std::vector<std::uint8_t>> seal(pg::SecretCodec& codec, std::int64_t id,
                                              const char* column, const ConnectionSpec& spec,
                                              const CredentialInput& credential) {
    const auto digest = trust_binding(spec);
    if (!digest) {
        spdlog::error("outbound_connection_store: connection {}: the trust settings could not be "
                      "digested",
                      id);
        return std::nullopt;
    }
    const Binding binding{spec, *digest};
    std::array<Bytes, kSealFieldsMax> fields{};
    std::ranges::copy(binding.fields, fields.begin());
    fields[binding.count] = credential.user;
    fields[binding.count + 1] = credential.secret;
    const std::size_t total = binding.count + 2;

    std::size_t size = 1;
    for (std::size_t i = 0; i < total; ++i)
        size += 4 + fields[i].size();
    SecureBuffer plain(size);
    std::uint8_t* out = plain.data();
    *out++ = binding.version;
    for (std::size_t i = 0; i < total; ++i) {
        const auto length = static_cast<std::uint32_t>(fields[i].size());
        for (const int shift : {24, 16, 8, 0})
            *out++ = static_cast<std::uint8_t>(length >> shift);
        out = std::ranges::copy(fields[i], out).out;
    }

    auto blob = codec.encrypt(secret_id(id, column), plain.span());
    if (!blob) {
        spdlog::error("outbound_connection_store: connection {}: credential could not be sealed",
                      id);
        return std::nullopt;
    }
    return std::move(*blob);
}

/// Hold the KEK operation lock, shared, until the transaction ends. A rotation or re-wrap holds the
/// same lock from before it moves the codec's version until its last re-wrap, so a write that seals
/// either commits before it starts or seals after it ends. The lock is only tried: while a KEK
/// operation holds it the write is refused, so no writer keeps a connection waiting for it.
/// StoreUnavailable when the lock is not granted. Also bounds the transaction (below).
std::expected<void, Error> take_kek_lock(PGconn* conn, std::int64_t id) {
    // A writer whose process is gone or frozen mid-transaction would keep the lock, and so refuse
    // every KEK operation, until the database noticed. Bound its idle time, the time it may wait
    // for the create lock or a row while it holds the KEK lock, and the time one statement may run,
    // keeping a stricter setting of the connection for each (the shape of
    // management_group_store.cpp). A bound that is a plain wait would keep a KEK rotation or
    // re-wrap answered 409 for as long as the other writer holds what this one waits for. A
    // try-lock would refuse two creates that merely take turns, so the wait is bounded instead.
    const pg::PgResult bound = pg::exec_params(
        conn,
        "SELECT set_config(s.name, (CASE WHEN s.cur > 0 AND s.cur < s.cap THEN s.cur ELSE s.cap "
        "END)::text || 'ms', true) FROM (SELECT p.name, p.setting::bigint AS cur, v.cap "
        "FROM pg_settings p JOIN (VALUES ('idle_in_transaction_session_timeout', $1::bigint), "
        "('lock_timeout', $2::bigint), ('statement_timeout', $3::bigint)) AS v(name, cap) "
        "ON v.name = p.name) s",
        std::vector<std::string>{std::to_string(kIdleInWriteTimeout.count()),
                                 std::to_string(kLockWaitInWriteTimeout.count()),
                                 std::to_string(kStatementInWriteTimeout.count())});
    if (bound.status() != PGRES_TUPLES_OK || PQntuples(bound.get()) != 3) {
        spdlog::warn("outbound_connection_store: {}", failure(bound, "write bounds not set"));
        return std::unexpected(Error::StoreUnavailable);
    }
    const std::string lock_sql = ::yuzu::server::detail::kek_op_try_shared_xact_lock_sql();
    const pg::PgResult lock = pg::exec_params(conn, lock_sql.c_str(), std::vector<std::string>{});
    if (lock.status() != PGRES_TUPLES_OK) {
        spdlog::warn("outbound_connection_store: {}", failure(lock, "KEK operation lock failed"));
        return std::unexpected(Error::StoreUnavailable);
    }
    // The statement succeeds whether or not the lock was granted: the answer is in the row.
    if (PQntuples(lock.get()) != 1 || !flag_at(lock, 0, 0)) {
        spdlog::warn("outbound_connection_store: connection {}: a KEK operation is running; the "
                     "credential was not written",
                     id);
        return std::unexpected(Error::StoreUnavailable);
    }
    return {};
}

/// take_kek_lock, then seal `credential` for `column` under it. StoreUnavailable when the lock is
/// not granted or the seal fails.
std::expected<std::string, Error> seal_under_kek_lock(PGconn* conn, pg::SecretCodec& codec,
                                                      std::int64_t id, const char* column,
                                                      const ConnectionSpec& spec,
                                                      const CredentialInput& credential) {
    if (const auto locked = take_kek_lock(conn, id); !locked)
        return std::unexpected(locked.error());
    const auto sealed = seal(codec, id, column, spec, credential);
    if (!sealed)
        return std::unexpected(Error::StoreUnavailable);
    return to_hex(*sealed);
}

/// Where the user and the secret lie in a sealed plaintext.
struct SealedParts {
    std::size_t user_at;
    std::size_t user_size;
    std::size_t secret_at;
    std::size_t secret_size;
};

/// Why a plaintext is not one sealed for a connection.
enum class SealFault : std::uint8_t {
    NotBound, ///< not well formed, or sealed for another destination or other trust settings
    DigestUnavailable, ///< the trust digest of the row could not be computed: no verdict was
                       ///< reached
};

/// The parts of a decrypted plaintext, or the fault when it is not a well-formed plaintext sealed
/// for the destination and the trust settings of `spec`. The layout is the one `spec`'s scheme and
/// settings seal with: a plaintext of the other layout is refused, a row whose settings were added
/// or removed since the seal included.
std::expected<SealedParts, SealFault> parse_sealed(Bytes all, const ConnectionSpec& spec) {
    const auto digest = trust_binding(spec);
    if (!digest)
        return std::unexpected(SealFault::DigestUnavailable);
    const Binding binding{spec, *digest};
    if (all.empty() || all[0] != binding.version)
        return std::unexpected(SealFault::NotBound);
    const std::size_t total = binding.count + 2;
    std::array<std::size_t, kSealFieldsMax> at{};
    std::array<std::size_t, kSealFieldsMax> length{};
    std::size_t pos = 1;
    for (std::size_t i = 0; i < total; ++i) {
        if (all.size() - pos < 4)
            return std::unexpected(SealFault::NotBound);
        std::size_t n = 0;
        for (std::size_t j = 0; j < 4; ++j)
            n = (n << 8) | all[pos + j];
        pos += 4;
        if (all.size() - pos < n)
            return std::unexpected(SealFault::NotBound);
        at[i] = pos;
        length[i] = n;
        pos += n;
    }
    if (pos != all.size())
        return std::unexpected(SealFault::NotBound);
    for (std::size_t i = 0; i < binding.count; ++i) {
        if (!std::ranges::equal(all.subspan(at[i], length[i]), binding.fields[i]))
            return std::unexpected(SealFault::NotBound);
    }
    const std::size_t user = binding.count;
    return SealedParts{at[user], length[user], at[user + 1], length[user + 1]};
}

/// The credential of a decrypted blob, or the fault (parse_sealed).
std::expected<OpenedCredential, SealFault> unseal(SecureBuffer plain, const ConnectionSpec& spec) {
    const auto parts = parse_sealed(plain.span(), spec);
    if (!parts)
        return std::unexpected(parts.error());
    return std::expected<OpenedCredential, SealFault>{std::in_place,    std::move(plain),
                                                      parts->user_at,   parts->user_size,
                                                      parts->secret_at, parts->secret_size};
}

void count_degrade(yuzu::MetricsRegistry* metrics, const char* reason) {
    if (metrics)
        metrics->counter(kDegradeMetric, {{"reason", reason}}).increment();
}

/// A read: a bounded lease, the one statement, and every failure counted and returned.
std::expected<std::vector<Connection>, Error>
read(pg::PgPool& pool, bool open, yuzu::MetricsRegistry* metrics, std::optional<std::int64_t> id) {
    if (!open) {
        count_degrade(metrics, kReasonStoreNotOpen);
        return std::unexpected(Error::StoreUnavailable);
    }
    auto lease = pool.try_acquire_for(kReadTimeout);
    if (!lease) {
        count_degrade(metrics, kReasonPoolTimeout);
        spdlog::warn("outbound_connection_store: no database connection for a read");
        return std::unexpected(Error::StoreUnavailable);
    }
    auto rows = read_connections(lease.get(), id);
    if (!rows) {
        count_degrade(metrics, kReasonQueryError);
        return std::unexpected(Error::DbError);
    }
    return std::move(*rows);
}

/// The slug and the revision of the row `id`, by one bounded read and nothing else: a row whose
/// token endpoint or allowed list does not read back is still judged by these two. The lease goes
/// back before this returns. Failures are answered and counted as `read` does, NotFound when the
/// row is gone.
struct RowHead {
    std::string slug;
    std::int64_t revision;
};
std::expected<RowHead, Error> read_row_head(pg::PgPool& pool, bool open,
                                            yuzu::MetricsRegistry* metrics, std::int64_t id) {
    if (!open) {
        count_degrade(metrics, kReasonStoreNotOpen);
        return std::unexpected(Error::StoreUnavailable);
    }
    auto lease = pool.try_acquire_for(kReadTimeout);
    if (!lease) {
        count_degrade(metrics, kReasonPoolTimeout);
        spdlog::warn("outbound_connection_store: no database connection for a read");
        return std::unexpected(Error::StoreUnavailable);
    }
    const pg::PgResult res = pg::exec_params(
        lease.get(),
        "SELECT slug, revision FROM outbound_connection_store.connection WHERE id = $1::bigint",
        std::vector<std::string>{std::to_string(id)});
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::error("outbound_connection_store: {}", failure(res, "row head read failed"));
        count_degrade(metrics, kReasonQueryError);
        return std::unexpected(Error::DbError);
    }
    if (PQntuples(res.get()) == 0)
        return std::unexpected(Error::NotFound);
    return RowHead{std::string{text_at(res, 0, 0)}, int_at(res, 0, 1)};
}

/// Run `fn` in one transaction at READ COMMITTED. The level is set by the first statement, before
/// any query takes a snapshot: the count under the create lock and the numbers read under a row
/// lock are exact only when each statement sees what has committed by then, whatever default
/// isolation the server, the role or the connection string sets. A transaction whose level cannot
/// be set did not begin: StoreUnavailable, as for a BEGIN that failed. Otherwise StoreUnavailable
/// when no transaction began, the fault `fn` set when it returned false, DbError otherwise.
template <class Fn> std::expected<void, Error> in_transaction(pg::PgPool& pool, Fn&& fn) {
    bool ran = false;
    Error fault = Error::DbError;
    const bool committed = pool.with_txn_for(kWriteTimeout, [&](PGconn* conn) {
        const pg::PgResult level = pg::exec_params(
            conn, "SET TRANSACTION ISOLATION LEVEL READ COMMITTED", std::vector<std::string>{});
        if (level.status() != PGRES_COMMAND_OK) {
            spdlog::error("outbound_connection_store: {}", failure(level, "isolation level"));
            return false;
        }
        ran = true;
        return fn(conn, fault);
    });
    if (committed)
        return {};
    return std::unexpected(ran ? fault : Error::StoreUnavailable);
}

/// One statement that returns the id it changed.
std::expected<void, Error> change_one(pg::PgPool& pool, const char* sql,
                                      const std::vector<std::string>& params) {
    auto lease = pool.try_acquire_for(kWriteTimeout);
    if (!lease)
        return std::unexpected(Error::StoreUnavailable);
    const pg::PgResult res = pg::exec_params(lease.get(), sql, params);
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(single_statement_fault(res, "write failed"));
    if (PQntuples(res.get()) == 0)
        return std::unexpected(Error::NotFound);
    return {};
}

} // namespace

OutboundConnectionStore::OutboundConnectionStore(pg::PgPool& pool, pg::SecretCodec& codec,
                                                 const DefinitionCatalogue& catalogue)
    : pool_(pool), codec_(codec), catalogue_(catalogue) {
    {
        auto lease = pool_.acquire(); // construction only
        if (!lease) {
            spdlog::error("OutboundConnectionStore: no database connection at construction ({})",
                          pool_.last_error());
            return;
        }
        if (!pg::PgMigrationRunner::run(lease.get(), kStoreName, migrations())) {
            spdlog::error("OutboundConnectionStore: schema migration failed");
            return;
        }
        if (!schema_readable(lease.get()))
            return;
    } // the lease goes back before the codec is touched
    for (const char* column : {kSecretColumn, kNextSecretColumn}) {
        if (!codec_.register_secret_column({kStoreName, kTable, column, "id"})) {
            spdlog::error("OutboundConnectionStore: could not register the secret column {}",
                          column);
            return;
        }
    }
    open_ = true;
    spdlog::info("OutboundConnectionStore initialized (schema {})", kStoreName);
}

void OutboundConnectionStore::set_metrics(yuzu::MetricsRegistry* metrics) {
    metrics_ = metrics;
    if (!metrics_)
        return;
    metrics_->describe(kDegradeMetric, "Outbound connection store reads that failed, by reason",
                       "counter");
    for (const char* reason : {kReasonStoreNotOpen, kReasonPoolTimeout, kReasonQueryError})
        metrics_->counter(kDegradeMetric, {{"reason", reason}});
    metrics_->describe(kUnavailableMetric,
                       "Outbound credentials that could not be opened for a send (no sealed value "
                       "on a scheme that needs one, it did not decrypt, or the trust settings "
                       "could not be checked)",
                       "counter");
    metrics_->describe(kMismatchMetric,
                       "Outbound credentials that decrypted but were sealed for another "
                       "destination, CA bundle or key pins than the connection row names",
                       "counter");
    metrics_->counter(kUnavailableMetric);
    metrics_->counter(kMismatchMetric);
}

OutboundConnectionStore::Result<std::int64_t>
OutboundConnectionStore::create(const ConnectionSpec& spec,
                                const std::optional<CredentialInput>& credential) {
    if (!open_)
        return std::unexpected(Error::StoreUnavailable);
    if (const auto fault = validate_connection(spec, catalogue_))
        return std::unexpected(*fault);
    if (const auto fault = validate_credential(spec, credential))
        return std::unexpected(*fault);

    // The id is allocated before sealing (it is part of the envelope's binding), on its own lease.
    std::int64_t id = 0;
    {
        auto lease = pool_.try_acquire_for(kWriteTimeout);
        if (!lease)
            return std::unexpected(Error::StoreUnavailable);
        const pg::PgResult res = pg::exec_params(
            lease.get(),
            "SELECT nextval(pg_get_serial_sequence('outbound_connection_store.connection','id'))",
            std::vector<std::string>{});
        if (res.status() != PGRES_TUPLES_OK)
            return std::unexpected(single_statement_fault(res, "id allocation failed"));
        if (PQntuples(res.get()) != 1) {
            spdlog::error("outbound_connection_store: {}", failure(res, "id allocation failed"));
            return std::unexpected(Error::DbError);
        }
        id = int_at(res, 0, 0);
    }
    const auto done = in_transaction(pool_, [&](PGconn* conn, Error& fault) {
        std::optional<std::string> blob;
        if (credential) {
            auto sealed = seal_under_kek_lock(conn, codec_, id, kSecretColumn, spec, *credential);
            if (!sealed) {
                fault = sealed.error();
                return false;
            }
            blob = std::move(*sealed);
        }
        // Creates take turns, so the count below cannot be passed by a concurrent one.
        const pg::PgResult lock = pg::exec_params(
            conn,
            "SELECT pg_advisory_xact_lock(hashtextextended('outbound_connection_store:create', 0))",
            std::vector<std::string>{});
        const pg::PgResult count =
            pg::exec_params(conn, "SELECT count(*) FROM outbound_connection_store.connection",
                            std::vector<std::string>{});
        if (lock.status() != PGRES_TUPLES_OK || count.status() != PGRES_TUPLES_OK) {
            return statement_failed(lock.status() != PGRES_TUPLES_OK ? lock : count,
                                    "create lock or count failed", id, fault);
        }
        if (static_cast<std::size_t>(int_at(count, 0, 0)) >= kMaxConnections) {
            fault = Error::TooManyConnections;
            return false;
        }
        const pg::PgResult row = pg::exec_params(
            conn,
            "INSERT INTO outbound_connection_store.connection "
            "(id, slug, host, port, path_prefix, auth_scheme, api_key_header, credential, "
            "quota_group) "
            "OVERRIDING SYSTEM VALUE "
            "VALUES ($1::bigint, $2, $3, $4::integer, $5, $6, $7, decode($8, 'hex'), $9) "
            "ON CONFLICT (slug) DO NOTHING RETURNING id",
            std::vector<std::optional<std::string>>{std::to_string(id), spec.slug, spec.host,
                                                    std::to_string(spec.port), spec.path_prefix,
                                                    std::string{name(spec.auth)},
                                                    spec.api_key_header, blob, spec.quota_group});
        if (row.status() != PGRES_TUPLES_OK)
            return statement_failed(row, "insert failed", id, fault);
        if (PQntuples(row.get()) == 0) {
            fault = Error::SlugTaken;
            return false;
        }
        if (spec.auth == AuthScheme::OAuth2ClientCredentials) {
            if (const auto inserted = insert_oauth(conn, id, spec.oauth); !inserted) {
                fault = inserted.error();
                return false;
            }
        }
        if (spec.tls) {
            if (const auto inserted = insert_tls(conn, id, *spec.tls); !inserted) {
                fault = inserted.error();
                return false;
            }
        }
        return insert_allowed(conn, id, spec.allowed, fault);
    });
    if (!done)
        return std::unexpected(done.error());
    spdlog::info("outbound_connection_store: connection {} ({}) created", id, spec.slug);
    return id;
}

OutboundConnectionStore::Result<Connection> OutboundConnectionStore::get(std::int64_t id) const {
    auto rows = read(pool_, open_, metrics_, id);
    if (!rows)
        return std::unexpected(rows.error());
    if (rows->empty())
        return std::unexpected(Error::NotFound);
    return std::move(rows->front());
}

OutboundConnectionStore::Result<std::vector<Connection>> OutboundConnectionStore::list() const {
    return read(pool_, open_, metrics_, std::nullopt);
}

OutboundConnectionStore::Result<UpdateResult>
OutboundConnectionStore::update(std::int64_t id, std::int64_t revision, const ConnectionSpec& spec,
                                const std::optional<CredentialInput>& credential) {
    if (!open_)
        return std::unexpected(Error::StoreUnavailable);
    if (const auto fault = validate_connection(spec, catalogue_))
        return std::unexpected(*fault);
    if (credential) {
        if (const auto fault = validate_credential(spec, credential))
            return std::unexpected(*fault);
    }
    // A write that seals reads the slug and the revision of the row first, so that a row that is
    // gone, a revision that moved or a slug that differs is answered before the KEK operation lock
    // is asked for and before anything is sealed. Nothing else of the row is read, so a row whose
    // token endpoint or allowed list is damaged can still be replaced. No database connection is
    // held after the read. This only refuses early: the same three checks under the row lock
    // below decide, on the row as it is then.
    if (credential) {
        const auto head = read_row_head(pool_, open_, metrics_, id);
        if (!head)
            return std::unexpected(head.error());
        if (head->revision != revision)
            return std::unexpected(Error::Changed);
        if (head->slug != spec.slug)
            return std::unexpected(Error::SlugImmutable);
    }
    const bool authenticated = spec.auth != AuthScheme::None;
    const bool keep = authenticated && !credential;
    bool staged_dropped = false;

    const auto done = in_transaction(pool_, [&](PGconn* conn, Error& fault) {
        // Sealed before the row lock is taken, under the KEK operation lock.
        std::optional<std::string> blob;
        if (credential) {
            auto sealed = seal_under_kek_lock(conn, codec_, id, kSecretColumn, spec, *credential);
            if (!sealed) {
                fault = sealed.error();
                return false;
            }
            blob = std::move(*sealed);
        }
        const pg::PgResult old = pg::exec_params(
            conn,
            "SELECT slug, host, port, path_prefix, auth_scheme, api_key_header, "
            "credential IS NOT NULL, revision, next_staged_at IS NOT NULL "
            "FROM outbound_connection_store.connection WHERE id = $1::bigint FOR UPDATE",
            std::vector<std::string>{std::to_string(id)});
        if (old.status() != PGRES_TUPLES_OK)
            return statement_failed(old, "row lock failed", id, fault);
        if (PQntuples(old.get()) == 0) {
            fault = Error::NotFound;
            return false;
        }
        if (int_at(old, 0, 7) != revision) {
            fault = Error::Changed; // another update committed since the caller read the row
            return false;
        }
        if (text_at(old, 0, 0) != spec.slug) {
            fault = Error::SlugImmutable;
            return false;
        }
        bool moved = text_at(old, 0, 1) != spec.host || int_at(old, 0, 2) != spec.port ||
                     text_at(old, 0, 3) != spec.path_prefix ||
                     text_at(old, 0, 4) != name(spec.auth) ||
                     text_at(old, 0, 5) != spec.api_key_header;
        if (keep) {
            // The CA bundle and the pins decide which server receives the credential, so a change
            // of either (added, removed or altered) is a new destination, like a moved host. The
            // version floor, the client certificate and the key name are not compared: they decide
            // nothing about who receives the credential, so a change of them keeps it.
            const pg::PgResult trust = pg::exec_params(
                conn,
                "SELECT ca_pem, spki_pins FROM outbound_connection_store.connection_tls "
                "WHERE connection_id = $1::bigint",
                std::vector<std::string>{std::to_string(id)});
            if (trust.status() != PGRES_TUPLES_OK)
                return statement_failed(trust, "TLS row read failed", id, fault);
            const bool had = PQntuples(trust.get()) == 1;
            const std::string_view stored_ca = had ? text_at(trust, 0, 0) : std::string_view{};
            const std::string_view stored_pins = had ? text_at(trust, 0, 1) : std::string_view{};
            const std::string new_pins = spec.tls ? join_pins(spec.tls->spki_pins) : std::string{};
            const std::string_view new_ca =
                spec.tls ? std::string_view{spec.tls->ca_pem} : std::string_view{};
            moved = moved || stored_ca != new_ca || stored_pins != new_pins;
        }
        bool resend = false;
        if (keep && spec.auth == AuthScheme::OAuth2ClientCredentials && !moved) {
            // The scheme is unchanged, so the stored row has a token endpoint: the sealed
            // credential stays valid only for the endpoint it was sealed for. Under `form` the
            // stored client id and secret are not held to the unreserved-character rule that
            // `basic` takes, so a move to `basic` needs them sent again.
            const pg::PgResult endpoint = pg::exec_params(
                conn,
                "SELECT token_host, token_port, token_path, client_auth FROM "
                "outbound_connection_store.connection_oauth WHERE connection_id = $1::bigint",
                std::vector<std::string>{std::to_string(id)});
            if (endpoint.status() != PGRES_TUPLES_OK)
                return statement_failed(endpoint, "token endpoint read failed", id, fault);
            if (PQntuples(endpoint.get()) != 1) {
                fault = Error::DbError; // a row of this scheme with no endpoint: fail closed
                return false;
            }
            moved = text_at(endpoint, 0, 0) != spec.oauth.token_host ||
                    int_at(endpoint, 0, 1) != spec.oauth.token_port ||
                    text_at(endpoint, 0, 2) != spec.oauth.token_path;
            resend = spec.oauth.client_auth == OAuthClientAuth::Basic &&
                     text_at(endpoint, 0, 3) != name(OAuthClientAuth::Basic);
        }
        if (keep && (moved || resend || !flag_at(old, 0, 6))) {
            fault = Error::CredentialRequired;
            return false;
        }
        // The staged credential goes exactly when the stored one does not stay: a change that
        // needs the credential again was refused above, so what is left is a credential sent
        // anew or a scheme without one.
        staged_dropped = !keep && flag_at(old, 0, 8);
        const pg::PgResult changed = pg::exec_params(
            conn,
            "UPDATE outbound_connection_store.connection SET host = $2, port = $3::integer, "
            "path_prefix = $4, auth_scheme = $5, api_key_header = $6, quota_group = $9, "
            "credential = CASE WHEN $7::boolean THEN credential ELSE decode($8, 'hex') END, "
            "next_credential = CASE WHEN $7::boolean THEN next_credential ELSE NULL END, "
            "next_staged_at = CASE WHEN $7::boolean THEN next_staged_at ELSE NULL END, "
            "next_revision = next_revision + "
            "CASE WHEN $7::boolean OR next_staged_at IS NULL THEN 0 ELSE 1 END, "
            "revision = revision + 1, updated_at = (EXTRACT(EPOCH FROM now()))::bigint "
            "WHERE id = $1::bigint",
            std::vector<std::optional<std::string>>{
                std::to_string(id), spec.host, std::to_string(spec.port), spec.path_prefix,
                std::string{name(spec.auth)}, spec.api_key_header, keep ? "t" : "f", blob,
                spec.quota_group});
        const pg::PgResult cleared =
            pg::exec_params(conn,
                            "DELETE FROM outbound_connection_store.connection_definition "
                            "WHERE connection_id = $1::bigint",
                            std::vector<std::string>{std::to_string(id)});
        if (changed.status() != PGRES_COMMAND_OK)
            return statement_failed(changed, "update failed", id, fault);
        if (cleared.status() != PGRES_COMMAND_OK)
            return statement_failed(cleared, "allowed list delete failed", id, fault);
        const pg::PgResult dropped =
            pg::exec_params(conn,
                            "DELETE FROM outbound_connection_store.connection_oauth "
                            "WHERE connection_id = $1::bigint",
                            std::vector<std::string>{std::to_string(id)});
        if (dropped.status() != PGRES_COMMAND_OK)
            return statement_failed(dropped, "oauth row delete failed", id, fault);
        if (spec.auth == AuthScheme::OAuth2ClientCredentials) {
            if (const auto inserted = insert_oauth(conn, id, spec.oauth); !inserted) {
                fault = inserted.error();
                return false;
            }
        }
        const pg::PgResult trust_dropped =
            pg::exec_params(conn,
                            "DELETE FROM outbound_connection_store.connection_tls "
                            "WHERE connection_id = $1::bigint",
                            std::vector<std::string>{std::to_string(id)});
        if (trust_dropped.status() != PGRES_COMMAND_OK)
            return statement_failed(trust_dropped, "TLS row delete failed", id, fault);
        if (spec.tls) {
            if (const auto inserted = insert_tls(conn, id, *spec.tls); !inserted) {
                fault = inserted.error();
                return false;
            }
        }
        return insert_allowed(conn, id, spec.allowed, fault);
    });
    if (done)
        spdlog::info("outbound_connection_store: connection {} ({}) updated", id, spec.slug);
    if (!done)
        return std::unexpected(done.error());
    if (staged_dropped)
        spdlog::info("outbound_connection_store: connection {}: the staged credential was dropped",
                     id);
    return UpdateResult{.staged_dropped = staged_dropped};
}

OutboundConnectionStore::Result<void> OutboundConnectionStore::set_paused(std::int64_t id,
                                                                          bool paused) {
    if (!open_)
        return std::unexpected(Error::StoreUnavailable);
    const auto done = change_one(
        pool_,
        "UPDATE outbound_connection_store.connection SET paused = $2::boolean, "
        "updated_at = (EXTRACT(EPOCH FROM now()))::bigint WHERE id = $1::bigint RETURNING id",
        {std::to_string(id), paused ? "t" : "f"});
    if (done)
        spdlog::info("outbound_connection_store: connection {} {}", id,
                     paused ? "paused" : "resumed");
    return done;
}

OutboundConnectionStore::Result<void> OutboundConnectionStore::remove(std::int64_t id) {
    if (!open_)
        return std::unexpected(Error::StoreUnavailable);
    const auto done = change_one(
        pool_,
        "DELETE FROM outbound_connection_store.connection WHERE id = $1::bigint RETURNING id",
        {std::to_string(id)});
    if (done)
        spdlog::info("outbound_connection_store: connection {} removed", id);
    return done;
}

void OutboundConnectionStore::report_binding_mismatch(const Connection& snapshot,
                                                      std::string_view column) const {
    spdlog::warn("outbound_connection_store: connection {}: {} not sealed for this destination",
                 snapshot.id, column);
    if (metrics_)
        metrics_->counter(kMismatchMetric).increment();
    if (on_binding_mismatch_) {
        try {
            on_binding_mismatch_(snapshot.id, column);
        } catch (...) {
            spdlog::error("outbound_connection_store: connection {}: the audit sink threw",
                          snapshot.id);
        }
    }
}

OutboundConnectionStore::Result<CredentialNumbers>
OutboundConnectionStore::stage(std::int64_t id, std::int64_t revision, std::int64_t next_revision,
                               const CredentialInput& credential) {
    if (!open_)
        return std::unexpected(Error::StoreUnavailable);
    // The row as it is, to judge the caller's numbers and the credential against its scheme. The
    // numbers are the caller's: the row is never asked which ones to use.
    const auto stored = get(id);
    if (!stored)
        return std::unexpected(stored.error());
    if (stored->revision != revision || stored->next_revision != next_revision)
        return std::unexpected(Error::Changed);
    if (const auto fault = validate_credential(stored->spec, credential))
        return std::unexpected(*fault);

    // The new value is sealed for the destination the row names now. The current credential is
    // the proof that this destination is the one an administrator stored it for: it must open and
    // be sealed for it. A row whose destination was changed outside the API fails here, so a stage
    // never binds a credential to a destination nobody checked. The opened value is wiped when this
    // statement ends, and no database connection is held while the codec works. A write that moves
    // a number between this check and the row lock below is Changed. One that moves none (a row
    // edited in the database) is not seen: the stage then commits, and a promote checks the staged
    // value against the row it finds.
    if (const auto opened = open_sealed_credential(*stored, false); !opened) {
        switch (opened.error()) {
        case Error::CredentialMissing:
        case Error::CredentialUnavailable:
        case Error::CredentialMismatch:
            return std::unexpected(Error::CurrentUnusable);
        default:
            return std::unexpected(opened.error());
        }
    }

    CredentialNumbers numbers;
    const auto done = in_transaction(pool_, [&](PGconn* conn, Error& fault) {
        // Sealed before the row lock is taken, under the KEK operation lock.
        auto sealed =
            seal_under_kek_lock(conn, codec_, id, kNextSecretColumn, stored->spec, credential);
        if (!sealed) {
            fault = sealed.error();
            return false;
        }
        const pg::PgResult row = pg::exec_params(
            conn,
            "SELECT revision, next_revision FROM outbound_connection_store.connection "
            "WHERE id = $1::bigint FOR UPDATE",
            std::vector<std::string>{std::to_string(id)});
        if (row.status() != PGRES_TUPLES_OK)
            return statement_failed(row, "row lock failed", id, fault);
        if (PQntuples(row.get()) == 0) {
            fault = Error::NotFound;
            return false;
        }
        // The row may have moved since the read above: the blob was sealed for that one.
        if (int_at(row, 0, 0) != revision || int_at(row, 0, 1) != next_revision) {
            fault = Error::Changed;
            return false;
        }
        const pg::PgResult staged = pg::exec_params(
            conn,
            "UPDATE outbound_connection_store.connection SET next_credential = decode($2, 'hex'), "
            "next_staged_at = (EXTRACT(EPOCH FROM now()))::bigint, "
            "next_revision = next_revision + 1 WHERE id = $1::bigint "
            "RETURNING revision, next_revision",
            std::vector<std::string>{std::to_string(id), *sealed});
        return returned_numbers(staged, "stage failed", id, fault, numbers);
    });
    if (!done)
        return std::unexpected(done.error());
    spdlog::info("outbound_connection_store: connection {}: a next credential was staged", id);
    return numbers;
}

OutboundConnectionStore::Result<OutboundConnectionStore::StagedOpen>
OutboundConnectionStore::open_staged(std::int64_t id, std::int64_t revision,
                                     std::int64_t next_revision) const {
    if (!open_)
        return std::unexpected(Error::StoreUnavailable);
    auto stored = get(id);
    if (!stored)
        return std::unexpected(stored.error());
    if (stored->revision != revision)
        return std::unexpected(Error::Changed);

    // The staged blob with the numbers it was read at, by its own statement. The lease goes back
    // before the codec works: a decrypt failure is audited, and the audit hook may need a
    // connection of this pool.
    std::optional<std::vector<std::uint8_t>> blob;
    {
        auto lease = pool_.try_acquire_for(kReadTimeout);
        if (!lease) {
            count_degrade(metrics_, kReasonPoolTimeout);
            return std::unexpected(Error::StoreUnavailable);
        }
        const pg::PgResult res = pg::exec_params(
            lease.get(),
            "SELECT encode(next_credential, 'hex'), (next_credential IS NULL)::int, revision, "
            "next_revision, (next_staged_at IS NOT NULL)::int "
            "FROM outbound_connection_store.connection WHERE id = $1::bigint",
            std::vector<std::string>{std::to_string(id)});
        if (res.status() != PGRES_TUPLES_OK) {
            spdlog::error("outbound_connection_store: {}",
                          failure(res, "next credential read failed"));
            count_degrade(metrics_, kReasonQueryError);
            return std::unexpected(Error::DbError);
        }
        if (PQntuples(res.get()) == 0)
            return std::unexpected(Error::NotFound);
        if (int_at(res, 0, 2) != revision || int_at(res, 0, 3) != next_revision)
            return std::unexpected(Error::Changed);
        // Whether a credential is staged is the flag `next_staged_at`, not the column: a staged
        // credential whose column is NULL is a decrypt failure like any other (ADR-0010), so the
        // codec is asked with an empty blob below and audits and counts it.
        if (!flag_is_one(res, 0, 4))
            return std::unexpected(Error::NextMissing);
        if (flag_is_one(res, 0, 1)) {
            blob.emplace();
        } else {
            blob = from_hex(text_at(res, 0, 0));
            if (!blob) {
                spdlog::error(
                    "outbound_connection_store: connection {} has an unreadable next blob", id);
                count_degrade(metrics_, kReasonQueryError);
                return std::unexpected(Error::DbError);
            }
        }
    }

    // One answer for every way the staged value can be unusable: no oracle for a tamper. The codec
    // audits and counts a decrypt failure; a binding mismatch is counted and reported like the one
    // of open_credential; a credential the row's scheme would refuse is not an event.
    const auto unusable = [&](const char* what) {
        spdlog::warn("outbound_connection_store: connection {}: the staged credential is unusable "
                     "({})",
                     id, what);
        return std::unexpected(Error::NextUnusable);
    };
    auto plain = codec_.decrypt(secret_id(id, kNextSecretColumn), *blob);
    if (!plain)
        return unusable("could not be opened");
    const Bytes opened = plain->span();
    const auto parts = parse_sealed(opened, stored->spec);
    if (!parts && parts.error() == SealFault::DigestUnavailable)
        return unusable("the trust settings could not be checked");
    if (!parts) {
        report_binding_mismatch(*stored, kNextSecretColumn);
        return std::unexpected(Error::NextUnusable);
    }
    const CredentialInput staged{opened.subspan(parts->user_at, parts->user_size),
                                 opened.subspan(parts->secret_at, parts->secret_size)};
    if (validate_credential(stored->spec, staged))
        return unusable("not valid for the connection");
    return StagedOpen{std::move(*stored), std::move(*plain), parts->user_at,
                      parts->user_size,   parts->secret_at,  parts->secret_size};
}

OutboundConnectionStore::Result<CredentialNumbers>
OutboundConnectionStore::promote(std::int64_t id, std::int64_t revision,
                                 std::int64_t next_revision) {
    if (!open_)
        return std::unexpected(Error::StoreUnavailable);
    // The first half is shared with open_next. No database connection is held after it.
    auto staged = open_staged(id, revision, next_revision);
    if (!staged)
        return std::unexpected(staged.error());
    const Bytes opened = staged->plain.span();

    // The same bytes, sealed again for the `credential` column: the plaintext is the one that was
    // opened (the same destination, the same layout), held in the one wiping buffer. The current
    // credential is not opened: the staged value is bound to the destination it was sealed for, so
    // a row edited since the stage is refused above, and a current credential damaged after the
    // stage must not block the promote that replaces it.
    CredentialNumbers numbers;
    const auto done = in_transaction(pool_, [&](PGconn* conn, Error& fault) {
        if (const auto locked = take_kek_lock(conn, id); !locked) {
            fault = locked.error();
            return false;
        }
        const auto sealed = codec_.encrypt(secret_id(id, kSecretColumn), opened);
        if (!sealed) {
            spdlog::error("outbound_connection_store: connection {}: credential could not be "
                          "sealed",
                          id);
            fault = Error::StoreUnavailable;
            return false;
        }
        const pg::PgResult row = pg::exec_params(
            conn,
            "SELECT revision, next_revision, next_staged_at IS NOT NULL "
            "FROM outbound_connection_store.connection WHERE id = $1::bigint FOR UPDATE",
            std::vector<std::string>{std::to_string(id)});
        if (row.status() != PGRES_TUPLES_OK)
            return statement_failed(row, "row lock failed", id, fault);
        if (PQntuples(row.get()) == 0) {
            fault = Error::NotFound;
            return false;
        }
        // Compared again: a stage, a discard, a promote or an update may have committed since the
        // staged value was read, and what was opened is not what the row holds.
        if (int_at(row, 0, 0) != revision || int_at(row, 0, 1) != next_revision) {
            fault = Error::Changed;
            return false;
        }
        if (!flag_at(row, 0, 2)) {
            fault = Error::NextMissing;
            return false;
        }
        const pg::PgResult promoted = pg::exec_params(
            conn,
            "UPDATE outbound_connection_store.connection SET credential = decode($2, 'hex'), "
            "next_credential = NULL, next_staged_at = NULL, next_revision = next_revision + 1, "
            "revision = revision + 1, updated_at = (EXTRACT(EPOCH FROM now()))::bigint "
            "WHERE id = $1::bigint RETURNING revision, next_revision",
            std::vector<std::string>{std::to_string(id), to_hex(*sealed)});
        return returned_numbers(promoted, "promote failed", id, fault, numbers);
    });
    if (!done)
        return std::unexpected(done.error());
    spdlog::info("outbound_connection_store: connection {}: the next credential was promoted", id);
    return numbers;
}

OutboundConnectionStore::Result<OpenedNext>
OutboundConnectionStore::open_next(std::int64_t id, std::int64_t revision,
                                   std::int64_t next_revision) const {
    auto staged = open_staged(id, revision, next_revision);
    if (!staged)
        return std::unexpected(staged.error());
    return OpenedNext{std::move(staged->connection),
                      OpenedCredential{std::move(staged->plain), staged->user_at, staged->user_size,
                                       staged->secret_at, staged->secret_size}};
}

OutboundConnectionStore::Result<CredentialNumbers>
OutboundConnectionStore::discard(std::int64_t id, std::int64_t next_revision) {
    if (!open_)
        return std::unexpected(Error::StoreUnavailable);
    // Nothing is opened or sealed, so the KEK operation lock is not taken: a discard is also how a
    // damaged staged value is cleared while a re-wrap is stopped by it.
    CredentialNumbers numbers;
    const auto done = in_transaction(pool_, [&](PGconn* conn, Error& fault) {
        const pg::PgResult row = pg::exec_params(
            conn,
            "SELECT next_revision, next_staged_at IS NOT NULL "
            "FROM outbound_connection_store.connection WHERE id = $1::bigint FOR UPDATE",
            std::vector<std::string>{std::to_string(id)});
        if (row.status() != PGRES_TUPLES_OK)
            return statement_failed(row, "row lock failed", id, fault);
        if (PQntuples(row.get()) == 0) {
            fault = Error::NotFound;
            return false;
        }
        if (int_at(row, 0, 0) != next_revision) {
            fault = Error::Changed;
            return false;
        }
        if (!flag_at(row, 0, 1)) {
            fault = Error::NextMissing;
            return false;
        }
        const pg::PgResult dropped = pg::exec_params(
            conn,
            "UPDATE outbound_connection_store.connection SET next_credential = NULL, "
            "next_staged_at = NULL, next_revision = next_revision + 1 WHERE id = $1::bigint "
            "RETURNING revision, next_revision",
            std::vector<std::string>{std::to_string(id)});
        return returned_numbers(dropped, "discard failed", id, fault, numbers);
    });
    if (!done)
        return std::unexpected(done.error());
    spdlog::info("outbound_connection_store: connection {}: the staged credential was discarded",
                 id);
    return numbers;
}

OutboundConnectionStore::Result<OpenedCredential>
OutboundConnectionStore::open_credential(const Connection& snapshot) const {
    // The row, without its blob, with the allowed list, in one statement (the lease goes back
    // inside read() before the codec works).
    auto rows = read(pool_, open_, metrics_, snapshot.id);
    if (!rows)
        return std::unexpected(rows.error());
    if (rows->empty())
        return std::unexpected(Error::NotFound);
    const Connection& stored = rows->front();
    if (stored.spec != snapshot.spec || stored.paused != snapshot.paused ||
        stored.revision != snapshot.revision)
        return std::unexpected(Error::Changed);
    // A scheme none connection has no credential, and the codec is not asked: nothing to audit.
    if (stored.spec.auth == AuthScheme::None)
        return std::unexpected(Error::CredentialMissing);
    return open_sealed_credential(stored, true);
}

OutboundConnectionStore::Result<OpenedCredential>
OutboundConnectionStore::open_sealed_credential(const Connection& stored,
                                                bool count_unavailable) const {
    const auto unavailable = [&](Error error, const char* what) {
        spdlog::warn("outbound_connection_store: connection {}: credential unavailable ({})",
                     stored.id, what);
        if (count_unavailable && metrics_)
            metrics_->counter(kUnavailableMetric).increment();
        return std::unexpected(error);
    };

    // The one blob, by its own statement: not repeated on every joined definition row. The
    // revision is read with it, so an update between the two statements is `Changed`, not a
    // credential judged against another destination.
    std::optional<std::vector<std::uint8_t>> blob;
    {
        auto lease = pool_.try_acquire_for(kReadTimeout);
        if (!lease) {
            count_degrade(metrics_, kReasonPoolTimeout);
            return std::unexpected(Error::StoreUnavailable);
        }
        const pg::PgResult res = pg::exec_params(
            lease.get(),
            "SELECT encode(credential, 'hex'), (credential IS NULL)::int, revision FROM "
            "outbound_connection_store.connection WHERE id = $1::bigint",
            std::vector<std::string>{std::to_string(stored.id)});
        if (res.status() != PGRES_TUPLES_OK) {
            spdlog::error("outbound_connection_store: {}", failure(res, "credential read failed"));
            count_degrade(metrics_, kReasonQueryError);
            return std::unexpected(Error::DbError);
        }
        if (PQntuples(res.get()) == 0)
            return std::unexpected(Error::NotFound);
        if (int_at(res, 0, 2) != stored.revision)
            return std::unexpected(Error::Changed);
        if (!flag_is_one(res, 0, 1)) {
            blob = from_hex(text_at(res, 0, 0));
            if (!blob) {
                spdlog::error("outbound_connection_store: connection {} has an unreadable blob",
                              stored.id);
                count_degrade(metrics_, kReasonQueryError);
                return std::unexpected(Error::DbError);
            }
        }
    }
    if (!blob) {
        // SG-2 (ADR-0010): a missing sealed value on a scheme that needs one is a decrypt failure
        // like any other, so the codec is asked with an empty blob and its audit row and counter
        // fire. It fails closed whatever it answers.
        (void)codec_.decrypt(secret_id(stored.id), Bytes{});
        return unavailable(Error::CredentialMissing, "no sealed value");
    }
    auto plain = codec_.decrypt(secret_id(stored.id), *blob);
    // The codec has audited and counted the failure; the caller gets one value for all of them.
    if (!plain)
        return unavailable(Error::CredentialUnavailable, "could not be opened");
    auto opened = unseal(std::move(*plain), stored.spec);
    if (!opened && opened.error() == SealFault::DigestUnavailable)
        return unavailable(Error::CredentialUnavailable, "the trust settings could not be checked");
    if (!opened) {
        // The codec accepted the blob, so it audited nothing: this is the tamper signal.
        report_binding_mismatch(stored, kSecretColumn);
        return std::unexpected(Error::CredentialMismatch);
    }
    return std::move(*opened);
}

} // namespace yuzu::server::outbound
