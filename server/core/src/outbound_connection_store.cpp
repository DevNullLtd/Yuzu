#include "outbound_connection_store.hpp"

#include <yuzu/metrics.hpp>

#include <spdlog/spdlog.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <string>
#include <string_view>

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

// Bounded acquires (ADR-0012 §2). Construction is the only unbounded acquire.
constexpr std::chrono::milliseconds kReadTimeout{2000};
constexpr std::chrono::milliseconds kWriteTimeout{4000};

constexpr const char* kDegradeMetric = "yuzu_server_outbound_connection_read_degrade_total";
constexpr const char* kReasonStoreNotOpen = "store_not_open";
constexpr const char* kReasonPoolTimeout = "pool_acquire_timeout";
constexpr const char* kReasonQueryError = "query_error";

/// First byte of the sealed plaintext.
constexpr std::uint8_t kSealVersion = 1;
/// Fields of the sealed plaintext, each a u32 big-endian length and that many bytes: host, port,
/// path prefix, scheme name, key header name, user, secret. The first five bind the destination.
constexpr std::size_t kSealFields = 7;
constexpr std::size_t kBoundFields = 5;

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

/// The first line of libpq's text for a failed statement: no DETAIL line, which can quote a row.
std::string failure(const pg::PgResult& res, const char* step) {
    return pg::query_failure_detail(step, PQresultErrorMessage(res.get()));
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

/// `hex` as PostgreSQL's encode() writes it: lower case, even length.
std::vector<std::uint8_t> from_hex(std::string_view hex) {
    const auto nibble = [](char c) {
        return static_cast<std::uint8_t>(c <= '9' ? c - '0' : c - 'a' + 10);
    };
    std::vector<std::uint8_t> out;
    out.reserve(hex.size() / 2);
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2)
        out.push_back(static_cast<std::uint8_t>((nibble(hex[i]) << 4) | nibble(hex[i + 1])));
    return out;
}

std::optional<AuthScheme> auth_from_name(std::string_view text) {
    for (std::size_t i = 0; i < static_cast<std::size_t>(AuthScheme::kCount); ++i) {
        if (name(static_cast<AuthScheme>(i)) == text)
            return static_cast<AuthScheme>(i);
    }
    return std::nullopt;
}

struct StoredConnection {
    Connection connection;
    std::optional<std::vector<std::uint8_t>> blob; ///< only when asked for
};

/// The connections, or the one `id`, with their allowed lists, in ONE statement, so a row and its
/// list are read from the same snapshot. Ordered by id, then pack, then definition id.
std::optional<std::vector<StoredConnection>>
read_connections(PGconn* conn, std::optional<std::int64_t> id, bool with_blob) {
    std::string sql =
        "SELECT c.id, c.slug, c.host, c.port, c.path_prefix, c.auth_scheme, c.api_key_header, "
        "c.paused, c.created_at, c.updated_at, d.pack_name, d.definition_id, "
        "CASE WHEN $1::boolean THEN encode(c.credential, 'hex') END "
        "FROM outbound_connection_store.connection c "
        "LEFT JOIN outbound_connection_store.connection_definition d ON d.connection_id = c.id ";
    std::vector<std::string> params{with_blob ? "t" : "f"};
    if (id) {
        sql += "WHERE c.id = $2::bigint ";
        params.push_back(std::to_string(*id));
    }
    sql += "ORDER BY c.id, d.pack_name COLLATE \"C\", d.definition_id COLLATE \"C\"";
    const pg::PgResult res = pg::exec_params(conn, sql.c_str(), params);
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::error("outbound_connection_store: {}", failure(res, "read failed"));
        return std::nullopt;
    }
    std::vector<StoredConnection> out;
    for (int row = 0; row < PQntuples(res.get()); ++row) {
        const std::int64_t row_id = int_at(res, row, 0);
        if (out.empty() || out.back().connection.id != row_id) {
            const auto auth = auth_from_name(text_at(res, row, 5));
            if (!auth) {
                spdlog::error("outbound_connection_store: connection {} has an unknown scheme",
                              row_id);
                return std::nullopt;
            }
            StoredConnection stored;
            Connection& c = stored.connection;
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
            if (with_blob && PQgetisnull(res.get(), row, 12) == 0)
                stored.blob = from_hex(text_at(res, row, 12));
            out.push_back(std::move(stored));
        }
        if (PQgetisnull(res.get(), row, 10) == 0)
            out.back().connection.spec.allowed.push_back(
                {std::string{text_at(res, row, 10)}, std::string{text_at(res, row, 11)}});
    }
    return out;
}

/// The one insert of an allowed list; an empty list inserts nothing.
bool insert_allowed(PGconn* conn, std::int64_t id, const std::vector<DefinitionRef>& allowed) {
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
    if (res.status() != PGRES_COMMAND_OK) {
        spdlog::error("outbound_connection_store: {}", failure(res, "allowed list insert failed"));
        return false;
    }
    return true;
}

pg::SecretCodec::SecretId secret_id(std::int64_t id) {
    return {kStoreName, kTable, kSecretColumn, pg::SecretCodec::encode_bigint_pk(id)};
}

Bytes bytes_of(std::string_view text) {
    return {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()};
}

/// The five destination fields of `spec` as they are sealed.
struct Binding {
    explicit Binding(const ConnectionSpec& spec)
        : port(std::to_string(spec.port)),
          fields{bytes_of(spec.host), bytes_of(port), bytes_of(spec.path_prefix),
                 bytes_of(name(spec.auth)), bytes_of(spec.api_key_header)} {}
    Binding(const Binding&) = delete;
    Binding& operator=(const Binding&) = delete;
    Binding(Binding&&) = delete;
    Binding& operator=(Binding&&) = delete;
    ~Binding() = default;

    std::string port;
    std::array<Bytes, kBoundFields> fields; ///< borrows from `port` and from the spec
};

/// Seal `credential` for the row `id` with the destination of `spec`. The plaintext is built at
/// its final size in a wiping buffer and nowhere else.
std::optional<std::vector<std::uint8_t>> seal(pg::SecretCodec& codec, std::int64_t id,
                                              const ConnectionSpec& spec,
                                              const CredentialInput& credential) {
    const Binding binding{spec};
    std::array<Bytes, kSealFields> fields{};
    std::ranges::copy(binding.fields, fields.begin());
    fields[kBoundFields] = credential.user;
    fields[kBoundFields + 1] = credential.secret;

    std::size_t size = 1;
    for (const auto& field : fields)
        size += 4 + field.size();
    SecureBuffer plain(size);
    std::uint8_t* out = plain.data();
    *out++ = kSealVersion;
    for (const auto& field : fields) {
        const auto length = static_cast<std::uint32_t>(field.size());
        for (const int shift : {24, 16, 8, 0})
            *out++ = static_cast<std::uint8_t>(length >> shift);
        out = std::ranges::copy(field, out).out;
    }

    auto blob = codec.encrypt(secret_id(id), plain.span());
    if (!blob) {
        spdlog::error("outbound_connection_store: connection {}: credential could not be sealed",
                      id);
        return std::nullopt;
    }
    return std::move(*blob);
}

/// The user and secret of a decrypted blob, or nullopt when it is not a well-formed plaintext
/// sealed for the destination of `spec`.
std::optional<OpenedCredential> unseal(SecureBuffer plain, const ConnectionSpec& spec) {
    const Bytes all = plain.span();
    if (all.empty() || all[0] != kSealVersion)
        return std::nullopt;
    std::array<std::size_t, kSealFields> at{};
    std::array<std::size_t, kSealFields> length{};
    std::size_t pos = 1;
    for (std::size_t i = 0; i < kSealFields; ++i) {
        if (all.size() - pos < 4)
            return std::nullopt;
        std::size_t n = 0;
        for (std::size_t j = 0; j < 4; ++j)
            n = (n << 8) | all[pos + j];
        pos += 4;
        if (all.size() - pos < n)
            return std::nullopt;
        at[i] = pos;
        length[i] = n;
        pos += n;
    }
    if (pos != all.size())
        return std::nullopt;
    const Binding binding{spec};
    for (std::size_t i = 0; i < kBoundFields; ++i) {
        if (!std::ranges::equal(all.subspan(at[i], length[i]), binding.fields[i]))
            return std::nullopt;
    }
    return std::optional<OpenedCredential>{std::in_place,        std::move(plain),
                                           at[kBoundFields],     length[kBoundFields],
                                           at[kBoundFields + 1], length[kBoundFields + 1]};
}

void count_degrade(yuzu::MetricsRegistry* metrics, const char* reason) {
    if (metrics)
        metrics->counter(kDegradeMetric, {{"reason", reason}}).increment();
}

/// A read: a bounded lease, the one statement, and every failure counted and returned.
std::expected<std::vector<StoredConnection>, Error> read(pg::PgPool& pool, bool open,
                                                         yuzu::MetricsRegistry* metrics,
                                                         std::optional<std::int64_t> id,
                                                         bool with_blob) {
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
    auto rows = read_connections(lease.get(), id, with_blob);
    if (!rows) {
        count_degrade(metrics, kReasonQueryError);
        return std::unexpected(Error::DbError);
    }
    return std::move(*rows);
}

/// Run `fn` in one transaction. StoreUnavailable when no transaction began, the fault `fn` set
/// when it returned false, DbError otherwise.
template <class Fn> std::expected<void, Error> in_transaction(pg::PgPool& pool, Fn&& fn) {
    bool ran = false;
    Error fault = Error::DbError;
    const bool committed = pool.with_txn_for(kWriteTimeout, [&](PGconn* conn) {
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
    if (res.status() != PGRES_TUPLES_OK) {
        spdlog::error("outbound_connection_store: {}", failure(res, "write failed"));
        return std::unexpected(Error::DbError);
    }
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
    } // the lease goes back before the codec is touched
    if (!codec_.register_secret_column({kStoreName, kTable, kSecretColumn, "id"})) {
        spdlog::error("OutboundConnectionStore: could not register the secret column");
        return;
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
}

OutboundConnectionStore::Result<std::int64_t>
OutboundConnectionStore::create(const ConnectionSpec& spec,
                                const std::optional<CredentialInput>& credential) {
    if (!open_)
        return std::unexpected(Error::StoreUnavailable);
    if (const auto fault = validate_connection(spec, catalogue_))
        return std::unexpected(*fault);
    if (const auto fault = validate_credential(spec.auth, credential))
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
        if (res.status() != PGRES_TUPLES_OK || PQntuples(res.get()) != 1) {
            spdlog::error("outbound_connection_store: {}", failure(res, "id allocation failed"));
            return std::unexpected(Error::DbError);
        }
        id = int_at(res, 0, 0);
    }
    std::optional<std::string> blob;
    if (credential) {
        const auto sealed = seal(codec_, id, spec, *credential);
        if (!sealed)
            return std::unexpected(Error::StoreUnavailable);
        blob = to_hex(*sealed);
    }

    const auto done = in_transaction(pool_, [&](PGconn* conn, Error& fault) {
        // Creates take turns, so the count below cannot be passed by a concurrent one.
        const pg::PgResult lock = pg::exec_params(
            conn,
            "SELECT pg_advisory_xact_lock(hashtextextended('outbound_connection_store:create', 0))",
            std::vector<std::string>{});
        const pg::PgResult count =
            pg::exec_params(conn, "SELECT count(*) FROM outbound_connection_store.connection",
                            std::vector<std::string>{});
        if (lock.status() != PGRES_TUPLES_OK || count.status() != PGRES_TUPLES_OK) {
            spdlog::error("outbound_connection_store: {}", failure(count, "count failed"));
            return false;
        }
        if (static_cast<std::size_t>(int_at(count, 0, 0)) >= kMaxConnections) {
            fault = Error::TooManyConnections;
            return false;
        }
        const pg::PgResult row = pg::exec_params(
            conn,
            "INSERT INTO outbound_connection_store.connection "
            "(id, slug, host, port, path_prefix, auth_scheme, api_key_header, credential) "
            "OVERRIDING SYSTEM VALUE "
            "VALUES ($1::bigint, $2, $3, $4::integer, $5, $6, $7, decode($8, 'hex')) "
            "ON CONFLICT (slug) DO NOTHING RETURNING id",
            std::vector<std::optional<std::string>>{
                std::to_string(id), spec.slug, spec.host, std::to_string(spec.port),
                spec.path_prefix, std::string{name(spec.auth)}, spec.api_key_header, blob});
        if (row.status() != PGRES_TUPLES_OK) {
            spdlog::error("outbound_connection_store: {}", failure(row, "insert failed"));
            return false;
        }
        if (PQntuples(row.get()) == 0) {
            fault = Error::SlugTaken;
            return false;
        }
        return insert_allowed(conn, id, spec.allowed);
    });
    if (!done)
        return std::unexpected(done.error());
    spdlog::info("outbound_connection_store: connection {} ({}) created", id, spec.slug);
    return id;
}

OutboundConnectionStore::Result<Connection> OutboundConnectionStore::get(std::int64_t id) const {
    auto rows = read(pool_, open_, metrics_, id, /*with_blob=*/false);
    if (!rows)
        return std::unexpected(rows.error());
    if (rows->empty())
        return std::unexpected(Error::NotFound);
    return std::move(rows->front().connection);
}

OutboundConnectionStore::Result<std::vector<Connection>> OutboundConnectionStore::list() const {
    auto rows = read(pool_, open_, metrics_, std::nullopt, /*with_blob=*/false);
    if (!rows)
        return std::unexpected(rows.error());
    std::vector<Connection> out;
    out.reserve(rows->size());
    for (auto& row : *rows)
        out.push_back(std::move(row.connection));
    return out;
}

OutboundConnectionStore::Result<void>
OutboundConnectionStore::update(std::int64_t id, const ConnectionSpec& spec,
                                const std::optional<CredentialInput>& credential) {
    if (!open_)
        return std::unexpected(Error::StoreUnavailable);
    if (const auto fault = validate_connection(spec, catalogue_))
        return std::unexpected(*fault);
    if (credential) {
        if (const auto fault = validate_credential(spec.auth, credential))
            return std::unexpected(*fault);
    }
    // Sealed before the transaction, so no lease is held while the codec works.
    std::optional<std::string> blob;
    if (credential) {
        const auto sealed = seal(codec_, id, spec, *credential);
        if (!sealed)
            return std::unexpected(Error::StoreUnavailable);
        blob = to_hex(*sealed);
    }
    const bool authenticated = spec.auth != AuthScheme::None;
    const bool keep = authenticated && !credential;

    const auto done = in_transaction(pool_, [&](PGconn* conn, Error& fault) {
        const pg::PgResult old =
            pg::exec_params(conn,
                            "SELECT slug, host, port, path_prefix, auth_scheme, api_key_header, "
                            "credential IS NOT NULL FROM outbound_connection_store.connection "
                            "WHERE id = $1::bigint FOR UPDATE",
                            std::vector<std::string>{std::to_string(id)});
        if (old.status() != PGRES_TUPLES_OK) {
            spdlog::error("outbound_connection_store: {}", failure(old, "row lock failed"));
            return false;
        }
        if (PQntuples(old.get()) == 0) {
            fault = Error::NotFound;
            return false;
        }
        if (text_at(old, 0, 0) != spec.slug) {
            fault = Error::SlugImmutable;
            return false;
        }
        const bool moved = text_at(old, 0, 1) != spec.host || int_at(old, 0, 2) != spec.port ||
                           text_at(old, 0, 3) != spec.path_prefix ||
                           text_at(old, 0, 4) != name(spec.auth) ||
                           text_at(old, 0, 5) != spec.api_key_header;
        if (keep && (moved || !flag_at(old, 0, 6))) {
            fault = Error::CredentialRequired;
            return false;
        }
        const pg::PgResult changed = pg::exec_params(
            conn,
            "UPDATE outbound_connection_store.connection SET host = $2, port = $3::integer, "
            "path_prefix = $4, auth_scheme = $5, api_key_header = $6, "
            "credential = CASE WHEN $7::boolean THEN credential ELSE decode($8, 'hex') END, "
            "updated_at = (EXTRACT(EPOCH FROM now()))::bigint WHERE id = $1::bigint",
            std::vector<std::optional<std::string>>{
                std::to_string(id), spec.host, std::to_string(spec.port), spec.path_prefix,
                std::string{name(spec.auth)}, spec.api_key_header, keep ? "t" : "f", blob});
        const pg::PgResult cleared =
            pg::exec_params(conn,
                            "DELETE FROM outbound_connection_store.connection_definition "
                            "WHERE connection_id = $1::bigint",
                            std::vector<std::string>{std::to_string(id)});
        if (changed.status() != PGRES_COMMAND_OK || cleared.status() != PGRES_COMMAND_OK) {
            spdlog::error("outbound_connection_store: {}", failure(changed, "update failed"));
            return false;
        }
        return insert_allowed(conn, id, spec.allowed);
    });
    if (done)
        spdlog::info("outbound_connection_store: connection {} ({}) updated", id, spec.slug);
    return done;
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

OutboundConnectionStore::Result<OpenedCredential>
OutboundConnectionStore::open_credential(const Connection& snapshot) const {
    // The lease is returned inside read(), before the codec works.
    auto rows = read(pool_, open_, metrics_, snapshot.id, /*with_blob=*/true);
    if (!rows)
        return std::unexpected(rows.error());
    if (rows->empty())
        return std::unexpected(Error::NotFound);
    const StoredConnection& stored = rows->front();
    if (stored.connection.spec != snapshot.spec || stored.connection.paused != snapshot.paused)
        return std::unexpected(Error::Changed);

    const auto unavailable = [&](const char* what) {
        spdlog::warn("outbound_connection_store: connection {}: credential unavailable ({})",
                     snapshot.id, what);
        return std::unexpected(Error::CredentialUnavailable);
    };
    if (!stored.blob)
        return unavailable("no sealed value");
    auto plain = codec_.decrypt(secret_id(snapshot.id), *stored.blob);
    // The codec has audited and counted the failure; the caller gets one value for all of them.
    if (!plain)
        return unavailable("could not be opened");
    auto opened = unseal(std::move(*plain), stored.connection.spec);
    if (!opened) {
        // The codec accepted the blob, so it audited nothing: this is the tamper signal.
        if (on_binding_mismatch_) {
            try {
                on_binding_mismatch_(snapshot.id);
            } catch (...) {
                spdlog::error("outbound_connection_store: connection {}: the audit sink threw",
                              snapshot.id);
            }
        }
        return unavailable("not sealed for this destination");
    }
    return std::move(*opened);
}

} // namespace yuzu::server::outbound
