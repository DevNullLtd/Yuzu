#include "outbound_pack_store.hpp"

#include <yuzu/log_token.hpp>
#include <yuzu/metrics.hpp>

#include <spdlog/spdlog.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#include "outbound_registry.hpp"
#include "pg/pg_array.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_migration_runner.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

namespace yuzu::server::outbound {
namespace {

constexpr const char* kStoreName = "outbound_pack_store";
// How long a call waits for a connection, and an import for its turn. When every connection of the
// pool is already in use, the pool cuts the wait to its own fast-fail limit (500 ms by default).
constexpr std::chrono::milliseconds kWriteTimeout{4000};
constexpr std::chrono::milliseconds kReadTimeout{4000};
// The longest wait for the import lock, which another server may hold. It applies to the import's
// own transaction and takes the place of a `lock_timeout` the operator set, a shorter one too.
constexpr const char* kImportLockTimeoutSql = "SET LOCAL lock_timeout = '3s'";
// At this many imported versions a call that adds one logs a warning (four fifths of the limit).
constexpr std::int64_t kImportWarnAt = kMaxImportedPacks / 5 * 4;

/// The body of the one guard function, behind both tables' triggers. It names the statement and
/// the table, never a row. This is the version 1 text: migration 1 creates the function from it and
/// the check of a version 1 schema compares the stored function with it. It is never edited: a new
/// body gets a new constant and a new migration.
constexpr std::string_view kGuardBodyV1 =
    "\nBEGIN\n"
    "  RAISE EXCEPTION 'outbound_pack_store: % on % is refused', TG_OP, TG_TABLE_NAME\n"
    "    USING ERRCODE = 'integrity_constraint_violation';\n"
    "END\n";

/// Migration 1, unqualified DDL (the runner sets the search_path). Every constraint, trigger and
/// function has a name, because the schema check at open asks for each by name.
std::string migration_v1_sql() {
    std::string sql =
        "CREATE TABLE pack ("
        "  id               BIGINT  GENERATED ALWAYS AS IDENTITY,"
        "  source           TEXT    NOT NULL,"
        "  name             TEXT    NOT NULL,"
        "  version          BIGINT  NOT NULL,"
        "  pack_format      INTEGER NOT NULL,"
        "  registry_version INTEGER NOT NULL,"
        "  digest           BYTEA   NOT NULL,"
        "  content          BYTEA   NOT NULL,"
        "  source_ref       TEXT    NOT NULL,"
        "  recorded_by      TEXT    NOT NULL,"
        "  recorded_build   TEXT    NOT NULL,"
        "  recorded_at      TIMESTAMPTZ NOT NULL DEFAULT now(),"
        "  CONSTRAINT pack_pkey PRIMARY KEY (id),"
        "  CONSTRAINT pack_source_name_version_key UNIQUE (source, name, version),"
        "  CONSTRAINT pack_digest_key UNIQUE (digest),"
        "  CONSTRAINT pack_digest_matches_content CHECK (digest = sha256(content)),"
        "  CONSTRAINT pack_content_size CHECK (octet_length(content) BETWEEN 1 AND 1048576),"
        "  CONSTRAINT pack_source_known CHECK (source IN ('shipped','imported')),"
        "  CONSTRAINT pack_recorded_by_matches_source"
        "    CHECK ((source = 'shipped') = (recorded_by = '')),"
        "  CONSTRAINT pack_version_positive CHECK (version >= 1),"
        "  CONSTRAINT pack_format_positive CHECK (pack_format >= 1),"
        "  CONSTRAINT pack_registry_version_positive CHECK (registry_version >= 1)"
        ");"
        // No cascade. '' is a definition that declares no guarantee class (a read, or a mutation
        // that is safe to send again).
        "CREATE TABLE definition ("
        "  pack_id         BIGINT  NOT NULL,"
        "  definition_id   TEXT    NOT NULL,"
        "  position        INTEGER NOT NULL,"
        "  effect          TEXT    NOT NULL,"
        "  guarantee_class TEXT    NOT NULL,"
        "  CONSTRAINT definition_pkey PRIMARY KEY (pack_id, definition_id),"
        "  CONSTRAINT definition_pack_position_key UNIQUE (pack_id, position),"
        "  CONSTRAINT definition_pack_id_fkey FOREIGN KEY (pack_id) REFERENCES pack (id),"
        "  CONSTRAINT definition_effect_known CHECK (effect IN ('read','mutation')),"
        "  CONSTRAINT definition_guarantee_class_known"
        "    CHECK (guarantee_class IN ('','receiver_dedup','none','probe_reconcile'))"
        ");"
        "CREATE FUNCTION pack_store_refuse_change() RETURNS trigger LANGUAGE plpgsql "
        "SET search_path = pg_catalog, pg_temp AS $$";
    sql += kGuardBodyV1;
    sql += "$$;";
    // A row trigger does not fire on TRUNCATE, so each table has a statement trigger for it.
    for (const char* table : {"pack", "definition"}) {
        const std::string t = table;
        sql += "CREATE TRIGGER " + t + "_no_change BEFORE UPDATE OR DELETE ON " + t +
               " FOR EACH ROW EXECUTE FUNCTION pack_store_refuse_change();"
               "CREATE TRIGGER " +
               t + "_no_truncate BEFORE TRUNCATE ON " + t +
               " FOR EACH STATEMENT EXECUTE FUNCTION pack_store_refuse_change();";
    }
    return sql;
}

const std::vector<pg::PgMigration>& migrations() {
    static const std::vector<pg::PgMigration> kMigrations = {{1, migration_v1_sql()}};
    return kMigrations;
}

// --- the schema check ------------------------------------------------------------------------
// The migration runner skips a version the store already records, so a store that lost an object
// would open. Each probe returns one text per object found. Every expected object must be there;
// for the two trigger probes, which are exact, nothing else may be. tgtype 27 is BEFORE UPDATE OR
// DELETE FOR EACH ROW, 34 is BEFORE TRUNCATE FOR EACH STATEMENT; 'O' fires in the normal session
// mode, 'D' is switched off, 'A' always and 'R' on a replica. A column also states an identity
// ('always') or a default expression when it has one, and every other column has neither.

constexpr auto kExpectedColumns = std::to_array<std::string_view>({
    "pack.id bigint not null identity always",
    "pack.source text not null",
    "pack.name text not null",
    "pack.version bigint not null",
    "pack.pack_format integer not null",
    "pack.registry_version integer not null",
    "pack.digest bytea not null",
    "pack.content bytea not null",
    "pack.source_ref text not null",
    "pack.recorded_by text not null",
    "pack.recorded_build text not null",
    "pack.recorded_at timestamp with time zone not null default now()",
    "definition.pack_id bigint not null",
    "definition.definition_id text not null",
    "definition.position integer not null",
    "definition.effect text not null",
    "definition.guarantee_class text not null",
});

constexpr auto kExpectedConstraints = std::to_array<std::string_view>({
    "pack:pack_pkey:PRIMARY KEY (id)",
    "pack:pack_source_name_version_key:UNIQUE (source, name, version)",
    "pack:pack_digest_key:UNIQUE (digest)",
    "pack:pack_digest_matches_content:CHECK",
    "pack:pack_content_size:CHECK",
    "pack:pack_source_known:CHECK",
    "pack:pack_recorded_by_matches_source:CHECK",
    "pack:pack_version_positive:CHECK",
    "pack:pack_format_positive:CHECK",
    "pack:pack_registry_version_positive:CHECK",
    "definition:definition_pkey:PRIMARY KEY (pack_id, definition_id)",
    "definition:definition_pack_position_key:UNIQUE (pack_id, position)",
    "definition:definition_pack_id_fkey:FOREIGN KEY (pack_id) REFERENCES pack(id)",
    "definition:definition_effect_known:CHECK",
    "definition:definition_guarantee_class_known:CHECK",
});

constexpr auto kExpectedTriggers = std::to_array<std::string_view>({
    "pack:pack_no_change:27:O:true",
    "pack:pack_no_truncate:34:O:true",
    "definition:definition_no_change:27:O:true",
    "definition:definition_no_truncate:34:O:true",
});

// The four internal triggers of definition_pack_id_fkey, by table and function: the check on the
// definition table and the no-action check on the pack table. Only 'O' fires in the normal mode.
constexpr auto kExpectedForeignKeyTriggers = std::to_array<std::string_view>({
    "definition:RI_FKey_check_ins:O",
    "definition:RI_FKey_check_upd:O",
    "pack:RI_FKey_noaction_del:O",
    "pack:RI_FKey_noaction_upd:O",
});

constexpr const char* kTables =
    "n.nspname = 'outbound_pack_store' AND t.relname IN ('pack','definition')";

struct Probe {
    const char* what;
    const char* sql;
    std::span<const std::string_view> expected;
    bool exact;      ///< no object besides the expected ones
    bool with_guard; ///< the statement takes the guard body as $1
};

const std::array<Probe, 4>& probes() {
    static const std::string columns =
        std::string{"SELECT t.relname || '.' || a.attname || ' ' || format_type(a.atttypid, "
                    "a.atttypmod) || CASE WHEN a.attnotnull THEN ' not null' ELSE '' END "
                    "|| CASE a.attidentity WHEN 'a' THEN ' identity always' "
                    "WHEN 'd' THEN ' identity by default' ELSE '' END "
                    "|| CASE WHEN d.adbin IS NOT NULL THEN ' default ' || pg_get_expr(d.adbin, "
                    "d.adrelid) ELSE '' END "
                    "FROM pg_attribute a JOIN pg_class t ON t.oid = a.attrelid "
                    "JOIN pg_namespace n ON n.oid = t.relnamespace "
                    "LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum "
                    "WHERE "} +
        kTables + " AND a.attnum > 0 AND NOT a.attisdropped";
    // Primary and unique keys also need a valid index; checks and the foreign key must be
    // validated. A key's text is its definition without schema name or quotes.
    static const std::string constraints =
        std::string{"SELECT t.relname || ':' || c.conname || ':' || CASE WHEN c.contype = 'c' "
                    "THEN 'CHECK' ELSE replace(replace(pg_get_constraintdef(c.oid), "
                    "'outbound_pack_store.', ''), '\"', '') END "
                    "FROM pg_constraint c JOIN pg_class t ON t.oid = c.conrelid "
                    "JOIN pg_namespace n ON n.oid = t.relnamespace WHERE "} +
        kTables +
        " AND c.contype IN ('p','u','f','c') AND c.convalidated AND (c.contype NOT IN ('p','u') "
        "OR EXISTS (SELECT 1 FROM pg_index i WHERE i.indexrelid = c.conindid AND i.indisvalid))";
    // The last field is true when the trigger has no WHEN clause and no column list, and its
    // function is the migration's: same name, schema, language, body and pinned search_path, not
    // SECURITY DEFINER.
    static const std::string triggers =
        std::string{"SELECT t.relname || ':' || g.tgname || ':' || (g.tgtype & 127)::text || ':' "
                    "|| g.tgenabled::text || ':' || (g.tgqual IS NULL AND g.tgattr::text = '' AND "
                    "p.proname = 'pack_store_refuse_change' AND p.pronamespace = t.relnamespace "
                    "AND p.prosrc = $1 AND p.proconfig = ARRAY['search_path=pg_catalog, pg_temp'] "
                    "AND NOT p.prosecdef AND l.lanname = 'plpgsql')::text "
                    "FROM pg_trigger g JOIN pg_class t ON t.oid = g.tgrelid "
                    "JOIN pg_namespace n ON n.oid = t.relnamespace "
                    "JOIN pg_proc p ON p.oid = g.tgfoid JOIN pg_language l ON l.oid = p.prolang "
                    "WHERE "} +
        kTables + " AND NOT g.tgisinternal";
    // The triggers the database made for the foreign key, found through the constraint they
    // belong to. Only the database's own foreign-key functions of pg_catalog count.
    static const std::string foreign_key_triggers =
        std::string{
            "SELECT t.relname || ':' || p.proname || ':' || g.tgenabled::text "
            "FROM pg_trigger g JOIN pg_class t ON t.oid = g.tgrelid "
            "JOIN pg_namespace n ON n.oid = t.relnamespace "
            "JOIN pg_proc p ON p.oid = g.tgfoid AND p.pronamespace = 'pg_catalog'::regnamespace "
            "WHERE "} +
        kTables +
        " AND g.tgconstraint IN (SELECT c.oid FROM pg_constraint c JOIN pg_class ct ON ct.oid = "
        "c.conrelid JOIN pg_namespace cn ON cn.oid = ct.relnamespace WHERE cn.nspname = "
        "'outbound_pack_store' AND ct.relname = 'definition' AND c.conname = "
        "'definition_pack_id_fkey')";
    static const std::array<Probe, 4> kProbes{{
        {"columns", columns.c_str(), kExpectedColumns, false, false},
        {"keys and checks", constraints.c_str(), kExpectedConstraints, false, false},
        {"triggers", triggers.c_str(), kExpectedTriggers, true, true},
        {"foreign key triggers", foreign_key_triggers.c_str(), kExpectedForeignKeyTriggers, true,
         false},
    }};
    return kProbes;
}

/// The first line of libpq's text for a failed statement: no DETAIL line, which can quote a row.
std::string failure(const pg::PgResult& res, const char* step) {
    return pg::query_failure_detail(step, PQresultErrorMessage(res.get()));
}

std::string_view text_at(const pg::PgResult& res, int row, int column) {
    return {PQgetvalue(res.get(), row, column),
            static_cast<std::size_t>(PQgetlength(res.get(), row, column))};
}

bool schema_intact(PGconn* conn) {
    for (const auto& probe : probes()) {
        std::vector<std::string> params;
        if (probe.with_guard)
            params.emplace_back(kGuardBodyV1);
        const pg::PgResult res = pg::exec_params(conn, probe.sql, params);
        if (res.status() != PGRES_TUPLES_OK) {
            spdlog::error("OutboundPackStore: the schema cannot be read: {}",
                          failure(res, probe.what));
            return false;
        }
        std::set<std::string, std::less<>> found;
        for (int row = 0; row < PQntuples(res.get()); ++row)
            found.emplace(text_at(res, row, 0));
        bool intact = true;
        for (const auto& want : probe.expected) {
            if (!found.contains(want)) {
                spdlog::error("OutboundPackStore: missing or altered ({}): {}", probe.what, want);
                intact = false;
            }
        }
        if (probe.exact) {
            for (const auto& have : found) {
                if (std::ranges::find(probe.expected, std::string_view{have}) ==
                    probe.expected.end()) {
                    spdlog::error("OutboundPackStore: found but not expected ({}): {}", probe.what,
                                  ::yuzu::log_key_token(have));
                    intact = false;
                }
            }
        }
        if (!intact) {
            spdlog::error("OutboundPackStore: the schema is not as the migration made it ({})",
                          probe.what);
            return false;
        }
    }
    return true;
}

// --- recording -------------------------------------------------------------------------------

std::string hex_text(std::string_view bytes) {
    static constexpr char kDigits[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (const char c : bytes) {
        out.push_back(kDigits[(static_cast<unsigned char>(c) >> 4) & 0xF]);
        out.push_back(kDigits[static_cast<unsigned char>(c) & 0xF]);
    }
    return out;
}

bool is_digest_hex(std::string_view text) {
    return text.size() == 64 && std::ranges::all_of(text, [](char c) {
               return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
           });
}

constexpr std::string_view fault_name(PackRecordFault fault) noexcept {
    return fault == PackRecordFault::InvalidPack ? "invalid pack" : "database";
}

bool command_ok(PGconn* conn, const char* sql, const char* step) {
    const pg::PgResult res = pg::exec_params(conn, sql, std::vector<std::string>{});
    if (res.status() == PGRES_COMMAND_OK)
        return true;
    spdlog::error("OutboundPackStore: {}", failure(res, step));
    return false;
}

/// Inserts the definitions of `pack` under `pack_id` in one statement; the position is the
/// definition's place in the pack, from 0.
bool insert_definitions(PGconn* conn, std::int64_t pack_id, const Pack& pack) {
    std::vector<std::string_view> ids;
    std::vector<std::string_view> effects;
    std::vector<std::string_view> classes;
    for (const auto& def : pack.definitions()) {
        ids.emplace_back(def.id);
        effects.emplace_back(name(def.effect));
        classes.emplace_back(def.guarantee ? name(guarantee_class(*def.guarantee))
                                           : std::string_view{});
    }
    const pg::PgResult res = pg::exec_params(
        conn,
        "INSERT INTO outbound_pack_store.definition "
        "(pack_id, definition_id, position, effect, guarantee_class) "
        "SELECT $1::bigint, d.id, (d.n - 1)::integer, d.effect, d.gclass "
        "FROM unnest($2::text[], $3::text[], $4::text[]) WITH ORDINALITY AS d(id, effect, gclass, "
        "n)",
        std::vector<std::string>{std::to_string(pack_id), pg::to_text_array(ids),
                                 pg::to_text_array(effects), pg::to_text_array(classes)});
    if (res.status() == PGRES_COMMAND_OK &&
        std::string_view{PQcmdTuples(res.get())} == std::to_string(ids.size()))
        return true;
    spdlog::error("OutboundPackStore: {}", failure(res, "definition insert failed"));
    return false;
}

/// What the pack table holds for one shipped pack.
enum class Held : std::uint8_t {
    Version, ///< a shipped row of the pack's name and version
    Digest,  ///< no such row, but a row of any source holds the pack's digest
    Nothing, ///< neither
};

struct Look {
    Held held{Held::Nothing};
    std::string stored_digest; ///< hex; set when held is Version
    bool same{false};          ///< Version only: digest, bytes and digest-of-bytes all equal
};

/// Looks the pack up in ONE statement, so one snapshot: every row that is the shipped row of its
/// name and version, or holds its digest. A row of the key is preferred; a row that only holds the
/// digest is Digest; no row is Nothing. A read, so a start that finds every pack stored takes no
/// row or insert lock and uses no id. Returns nothing, logged, when the statement fails, an answer
/// has the wrong shape, or more than one row is the key's or more than one other row holds the
/// digest.
std::optional<Look> look_up(PGconn* conn, const std::string& name, const std::string& version,
                            const std::string& digest_hex, const std::string& content_hex) {
    const pg::PgResult res = pg::exec_params(
        conn,
        "SELECT (source = 'shipped' AND name = $1 AND version = $2::bigint), "
        "encode(digest, 'hex'), content = decode($3, 'hex'), digest = sha256(content) "
        "FROM outbound_pack_store.pack WHERE (source = 'shipped' AND name = $1 AND version = "
        "$2::bigint) OR digest = decode($4, 'hex')",
        std::vector<std::string>{name, version, content_hex, digest_hex});
    const auto is_bool = [&](int row, int column) {
        return text_at(res, row, column) == "t" || text_at(res, row, column) == "f";
    };
    const int rows = res.status() == PGRES_TUPLES_OK ? PQntuples(res.get()) : -1;
    bool shaped = rows >= 0 && rows <= 2 && (rows == 0 || PQnfields(res.get()) == 4);
    int key_rows = 0;
    int key_at = -1;
    for (int row = 0; shaped && row < rows; ++row) {
        shaped = is_bool(row, 0) && is_digest_hex(text_at(res, row, 1)) && is_bool(row, 2) &&
                 is_bool(row, 3);
        if (shaped && text_at(res, row, 0) == "t") {
            ++key_rows;
            key_at = row;
        }
    }
    // At most one row is the key's and at most one other row holds the digest.
    if (!shaped || key_rows > 1 || rows - key_rows > 1) {
        spdlog::error("OutboundPackStore: {}", failure(res, "look-up failed"));
        return std::nullopt;
    }
    Look look;
    if (key_rows == 1) {
        look.held = Held::Version;
        look.stored_digest = std::string{text_at(res, key_at, 1)};
        look.same = look.stored_digest == digest_hex && text_at(res, key_at, 2) == "t" &&
                    text_at(res, key_at, 3) == "t";
    } else if (rows == 1) {
        look.held = Held::Digest;
    }
    return look;
}

// --- reading ---------------------------------------------------------------------------------

/// One column of a stored version without its bytes: the name the log gives it, and what the
/// statements select for it.
struct SummaryColumn {
    std::string_view name;
    std::string_view select;
};

/// The columns of one stored version without its bytes, in the order summary_at reads them (0 to
/// 12). The statements' select list is built from this array, so a column's place and its name
/// are one fact.
constexpr std::array<SummaryColumn, 13> kSummaryColumns{{
    {"id", "p.id"},
    {"source", "p.source"},
    {"name", "p.name"},
    {"version", "p.version"},
    {"pack_format", "p.pack_format"},
    {"registry_version", "p.registry_version"},
    {"digest", "encode(p.digest, 'hex')"},
    {"size_bytes", "octet_length(p.content)"},
    {"definition_count",
     "(SELECT count(*) FROM outbound_pack_store.definition d WHERE d.pack_id = p.id)"},
    {"source_ref", "p.source_ref"},
    {"recorded_by", "p.recorded_by"},
    {"recorded_build", "p.recorded_build"},
    {"recorded_at", "to_char(p.recorded_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')"},
}};

/// The select list of the thirteen columns.
std::string summary_select_list() {
    std::string list;
    for (const auto& column : kSummaryColumns) {
        if (!list.empty())
            list += ", ";
        list += column.select;
    }
    return list;
}

/// A whole non-negative number, or nothing.
std::optional<std::int64_t> number_at(const pg::PgResult& res, int row, int column) {
    const auto text = text_at(res, row, column);
    std::int64_t value = 0;
    const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (ec != std::errc{} || end != text.data() + text.size() || value < 0)
        return std::nullopt;
    return value;
}

/// The version at `row`, or the place in kSummaryColumns of the first column found that is not a
/// value this table's writer makes. The table's own checks refuse most of those values, and the
/// start check confirms that the checks exist. Two columns have no check: `id` (an identity column
/// can be written with OVERRIDING SYSTEM VALUE) and `recorded_at` (it can be infinite, or in the
/// year 10000 or later, which the 20-character form of the time does not fit).
std::expected<StoredPackSummary, int> summary_at(const pg::PgResult& res, int row) {
    // The numbers, each with the least value the table holds: a count may be 0, the rest are 1 up.
    struct Number {
        int column;
        std::int64_t least;
    };
    constexpr std::array<Number, 6> kNumbers{{{0, 1}, {3, 1}, {4, 1}, {5, 1}, {7, 1}, {8, 0}}};
    std::array<std::int64_t, 9> number{};
    for (const auto& [column, least] : kNumbers) {
        const auto value = number_at(res, row, column);
        if (!value || *value < least)
            return std::unexpected(column);
        number[static_cast<std::size_t>(column)] = *value;
    }
    const auto source = text_at(res, row, 1);
    if (source != "shipped" && source != "imported")
        return std::unexpected(1);
    if (!is_digest_hex(text_at(res, row, 6)))
        return std::unexpected(6);
    const auto at = text_at(res, row, 12);
    if (at.size() != 20 || at.back() != 'Z')
        return std::unexpected(12);
    const auto text = [&](int column) {
        return std::string{text_at(res, row, column)};
    };
    return StoredPackSummary{
        number[0], std::string{source}, text(2), number[3], number[4], number[5], text(6),
        number[7], number[8],           text(9), text(10),  text(11),  text(12)};
}

/// Logs a row whose column is not a value this table's writer makes, and answers Damaged. The log
/// holds the row's id as the database gave it, only when it is a whole number, and the name of
/// the column (`column` is its place in kSummaryColumns): no other value, so no text of the row.
std::unexpected<PackReadError> odd_row(const char* read, const pg::PgResult& res, int row,
                                       int column) {
    const auto id = text_at(res, row, 0);
    const auto digits = id.starts_with('-') ? id.substr(1) : id;
    const bool whole = !digits.empty() && digits.size() <= 19 &&
                       std::ranges::all_of(digits, [](char c) { return c >= '0' && c <= '9'; });
    const auto name = kSummaryColumns[static_cast<std::size_t>(column)].name;
    spdlog::error("OutboundPackStore: {}: a stored row is not what this table's writer makes (id "
                  "{}, column {})",
                  read, whole ? id : std::string_view{"not a number"}, name);
    return std::unexpected(PackReadError::Damaged);
}

/// The bytes of a bytea column, in either of the server's output forms.
std::optional<std::string> bytes_at(const pg::PgResult& res, int row, int column) {
    std::size_t length = 0;
    const std::unique_ptr<unsigned char, void (*)(void*)> raw{
        PQunescapeBytea(reinterpret_cast<const unsigned char*>(PQgetvalue(res.get(), row, column)),
                        &length),
        &PQfreemem};
    if (!raw)
        return std::nullopt;
    return std::string{reinterpret_cast<const char*>(raw.get()), length};
}

// --- importing -------------------------------------------------------------------------------

std::unexpected<PackImportFault> import_fault(PackImportError code) {
    return std::unexpected(PackImportFault{.code = code});
}

/// The one number of a one-row, one-column answer, or nothing.
std::optional<std::int64_t> single_number_at(const pg::PgResult& res) {
    if (res.status() != PGRES_TUPLES_OK || PQntuples(res.get()) != 1 || PQnfields(res.get()) != 1)
        return std::nullopt;
    return number_at(res, 0, 0);
}

/// What the pack table holds for an import: no row, or the imported row of its name and version,
/// whose digest is the bytes' (`same`) or another.
struct ImportLook {
    std::optional<StoredPackSummary> row;
    bool same{false};
};

/// Looks up, in ONE statement, every row that is the imported row of the name and version or holds
/// the digest. One row that is the version's is the only answer besides none: a row that only holds
/// the digest (a shipped row, or another name or version), two rows, a row whose digest is not its
/// bytes' or whose bytes are not the import's while the digest is, or a column the table's writer
/// does not make, is Damaged. StoreUnavailable, logged, when the statement fails or answers in the
/// wrong shape.
std::expected<ImportLook, PackImportError> import_look_up(PGconn* conn, const std::string& name,
                                                          const std::string& version,
                                                          const std::string& digest_hex,
                                                          const std::string& content_hex) {
    const std::string sql = "SELECT " + summary_select_list() +
                            ", (p.source = 'imported' AND p.name = $1 AND p.version = $2::bigint), "
                            "p.digest = decode($3, 'hex'), p.content = decode($4, 'hex'), "
                            "p.digest = sha256(p.content) FROM outbound_pack_store.pack p WHERE "
                            "(p.source = 'imported' AND p.name = $1 AND p.version = $2::bigint) OR "
                            "p.digest = decode($3, 'hex') ORDER BY p.id";
    const pg::PgResult res = pg::exec_params(
        conn, sql.c_str(), std::vector<std::string>{name, version, digest_hex, content_hex});
    const int rows = res.status() == PGRES_TUPLES_OK ? PQntuples(res.get()) : -1;
    const auto flag = [&](int row, int column) {
        return text_at(res, row, column) == "t";
    };
    bool shaped = rows >= 0 && rows <= 2 && (rows == 0 || PQnfields(res.get()) == 17);
    for (int row = 0; shaped && row < rows; ++row)
        for (int column = 13; column < 17; ++column)
            shaped = shaped && (flag(row, column) || text_at(res, row, column) == "f");
    if (!shaped) {
        spdlog::error("OutboundPackStore: {}", failure(res, "import look-up failed"));
        return std::unexpected(PackImportError::StoreUnavailable);
    }
    if (rows == 0)
        return ImportLook{};
    const bool digest = flag(0, 14);
    if (rows != 1 || !flag(0, 13) || !flag(0, 16) || (digest && !flag(0, 15))) {
        spdlog::error("OutboundPackStore: import {}: the rows of this version and digest do not "
                      "agree",
                      digest_hex);
        return std::unexpected(PackImportError::Damaged);
    }
    auto summary = summary_at(res, 0);
    if (!summary) {
        (void)odd_row("import", res, 0, summary.error());
        return std::unexpected(PackImportError::Damaged);
    }
    return ImportLook{std::move(*summary), digest};
}

/// Whether the stored version is the import's: the columns a pack states about itself.
bool holds_pack(const StoredPackSummary& s, const CheckedPackImport& checked,
                const std::string& digest_hex) {
    return s.source == "imported" && s.name == checked.pack.name() &&
           s.version == checked.pack.version() && s.pack_format == kPackFormatVersion &&
           s.registry_version == checked.pack.registry_version() && s.digest == digest_hex &&
           static_cast<std::size_t>(s.size_bytes) == checked.bytes.size() &&
           static_cast<std::size_t>(s.definition_count) == checked.pack.definitions().size();
}

} // namespace

OutboundPackStore::OutboundPackStore(pg::PgPool& pool) : pool_(pool) {
    auto lease = pool_.acquire(); // construction only
    if (!lease) {
        spdlog::error("OutboundPackStore: no database connection at construction ({})",
                      pool_.last_error());
        return;
    }
    if (!pg::PgMigrationRunner::run(lease.get(), kStoreName, migrations())) {
        spdlog::error("OutboundPackStore: schema migration failed");
        return;
    }
    if (!schema_intact(lease.get()))
        return;
    open_ = true;
    spdlog::info("OutboundPackStore initialized (schema {})", kStoreName);
}

std::expected<PackRecord, PackRecordFault>
OutboundPackStore::record_shipped(std::string_view file, std::string_view bytes,
                                  std::string_view build) {
    using Fault = PackRecordFault;
    if (!open_)
        return std::unexpected(Fault::Database);
    const auto pack = parse_pack(bytes);
    if (!pack) {
        spdlog::error("OutboundPackStore: {}: the pack is invalid ({} at {})", file,
                      pack_fault_name(pack.error().code), pack.error().where);
        return std::unexpected(Fault::InvalidPack);
    }
    const std::string digest_hex =
        hex_text({reinterpret_cast<const char*>(pack->digest().data()), pack->digest().size()});
    const std::string content_hex = hex_text(bytes);
    PackRecord record{PackRecordState::Mismatch, pack->name(), pack->version(), digest_hex, {}};
    const std::string version = std::to_string(pack->version());

    try {
        auto lease = pool_.try_acquire_for(kWriteTimeout);
        if (!lease) {
            spdlog::error("OutboundPackStore: {} {}: no database connection ({})", record.name,
                          version, pool_.last_error());
            return std::unexpected(Fault::Database);
        }
        PGconn* conn = lease.get();
        if (!command_ok(conn, "BEGIN", "begin failed"))
            return std::unexpected(Fault::Database);
        pg::PgTxn txn{conn}; // rolls back on any return or exception below
        if (!command_ok(conn, "SET TRANSACTION ISOLATION LEVEL READ COMMITTED",
                        "isolation level failed"))
            return std::unexpected(Fault::Database);

        auto look = look_up(conn, record.name, version, digest_hex, content_hex);
        if (!look)
            return std::unexpected(Fault::Database);

        bool inserted = false;
        if (look->held == Held::Nothing) {
            const pg::PgResult added = pg::exec_params(
                conn,
                "INSERT INTO outbound_pack_store.pack (source, name, version, pack_format, "
                "registry_version, digest, content, source_ref, recorded_by, recorded_build) "
                "VALUES ('shipped', $1, $2::bigint, $3::integer, $4::integer, decode($5, 'hex'), "
                "decode($6, 'hex'), $7, '', $8) ON CONFLICT DO NOTHING RETURNING id",
                std::vector<std::string>{record.name, version, std::to_string(kPackFormatVersion),
                                         std::to_string(pack->registry_version()), digest_hex,
                                         content_hex, std::string{file}, std::string{build}});
            if (added.status() != PGRES_TUPLES_OK || PQntuples(added.get()) > 1 ||
                (PQntuples(added.get()) == 1 && PQnfields(added.get()) != 1)) {
                spdlog::error("OutboundPackStore: {}", failure(added, "pack insert failed"));
                return std::unexpected(Fault::Database);
            }
            inserted = PQntuples(added.get()) == 1;
            if (inserted) {
                const auto id_text = text_at(added, 0, 0);
                std::int64_t id = 0;
                if (const auto [end, ec] =
                        std::from_chars(id_text.data(), id_text.data() + id_text.size(), id);
                    ec != std::errc{} || end != id_text.data() + id_text.size() || id < 1) {
                    spdlog::error("OutboundPackStore: {} {}: the insert returned a bad id",
                                  record.name, version);
                    return std::unexpected(Fault::Database);
                }
                if (!insert_definitions(conn, id, *pack))
                    return std::unexpected(Fault::Database);
            }
            // Look again in this transaction: the row just written, or the one another server
            // committed first (the insert waited for it), is the one compared.
            look = look_up(conn, record.name, version, digest_hex, content_hex);
            if (!look)
                return std::unexpected(Fault::Database);
            if (inserted && !(look->held == Held::Version && look->same)) {
                spdlog::error("OutboundPackStore: {} {}: the stored row differs from the one just "
                              "written",
                              record.name, version);
                return std::unexpected(Fault::Database);
            }
            if (!inserted && look->held == Held::Nothing) {
                spdlog::error("OutboundPackStore: {} {}: the insert stored no row, and no row "
                              "holds this version or these bytes; check that the sequence of "
                              "pack.id is not behind the stored ids",
                              record.name, version);
                return std::unexpected(Fault::Database);
            }
        }

        if (look->held == Held::Version) {
            record.stored_digest = look->stored_digest;
            if (look->same)
                record.state = inserted ? PackRecordState::Added : PackRecordState::AlreadyStored;
        }
        if (!txn.commit()) {
            spdlog::error("OutboundPackStore: {} {}: {}", record.name, version,
                          pg::query_failure_detail("commit failed", PQerrorMessage(conn)));
            return std::unexpected(Fault::Database);
        }
        return record;
    } catch (const std::exception& e) {
        spdlog::error("OutboundPackStore: {} {}: {}", record.name, version, e.what());
        return std::unexpected(Fault::Database);
    }
}

std::expected<StoredPackList, PackReadError> OutboundPackStore::list() const {
    if (!open_)
        return std::unexpected(PackReadError::StoreUnavailable);
    try {
        auto lease = pool_.try_acquire_for(kReadTimeout);
        if (!lease) {
            spdlog::error("OutboundPackStore: list: no database connection ({})",
                          pool_.last_error());
            return std::unexpected(PackReadError::StoreUnavailable);
        }
        // The total is a scalar subquery, so it counts the table once and the rows are not
        // buffered behind a window; it is one statement, so one snapshot.
        const std::string sql = "SELECT " + summary_select_list() +
                                ", (SELECT count(*) FROM outbound_pack_store.pack) FROM "
                                "outbound_pack_store.pack p ORDER BY p.id DESC LIMIT " +
                                std::to_string(kMaxListedPacks);
        const pg::PgResult res =
            pg::exec_params(lease.get(), sql.c_str(), std::vector<std::string>{});
        const int rows = res.status() == PGRES_TUPLES_OK ? PQntuples(res.get()) : -1;
        StoredPackList out{{}, 0};
        bool shaped =
            rows >= 0 && rows <= static_cast<int>(kMaxListedPacks) && PQnfields(res.get()) == 14;
        for (int row = 0; shaped && row < rows; ++row) {
            auto summary = summary_at(res, row);
            if (!summary)
                return odd_row("list", res, row, summary.error());
            const auto total = number_at(res, row, 13);
            shaped = total && *total >= rows &&
                     (row == 0 || (*total == out.total && summary->id < out.packs.back().id));
            if (shaped) {
                out.total = *total;
                out.packs.push_back(std::move(*summary));
            }
        }
        if (shaped)
            return out;
        spdlog::error("OutboundPackStore: {}", failure(res, "list failed"));
    } catch (const std::exception& e) {
        spdlog::error("OutboundPackStore: list: {}", e.what());
    }
    return std::unexpected(PackReadError::StoreUnavailable);
}

std::expected<StoredPack, PackReadError> OutboundPackStore::get(std::int64_t id) const {
    using Error = PackReadError;
    if (!open_)
        return std::unexpected(Error::StoreUnavailable);
    const auto unavailable = [&](const std::string& what) {
        spdlog::error("OutboundPackStore: pack {}: {}", id, what);
        return std::unexpected(Error::StoreUnavailable);
    };
    try {
        auto lease = pool_.try_acquire_for(kReadTimeout);
        if (!lease)
            return unavailable("no database connection (" + pool_.last_error() + ")");
        PGconn* conn = lease.get();
        if (!command_ok(conn, "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY", "begin failed"))
            return std::unexpected(Error::StoreUnavailable);
        pg::PgTxn txn{conn}; // one snapshot for both statements; rolls back on any return
        const std::string sql =
            "SELECT " + summary_select_list() +
            ", p.content FROM outbound_pack_store.pack p WHERE p.id = $1::bigint";
        const std::vector<std::string> key{std::to_string(id)};
        const pg::PgResult pack = pg::exec_params(conn, sql.c_str(), key);
        if (pack.status() == PGRES_TUPLES_OK && PQntuples(pack.get()) == 0)
            return std::unexpected(Error::NotFound);
        if (pack.status() != PGRES_TUPLES_OK || PQntuples(pack.get()) != 1 ||
            PQnfields(pack.get()) != 14)
            return unavailable(failure(pack, "read failed"));
        auto summary = summary_at(pack, 0);
        if (!summary)
            return odd_row("get", pack, 0, summary.error());
        auto content = bytes_at(pack, 0, 13);
        if (!content || summary->id != id ||
            static_cast<std::int64_t>(content->size()) != summary->size_bytes)
            return unavailable(failure(pack, "the bytes read do not fit the row"));
        const pg::PgResult rows = pg::exec_params(
            conn,
            "SELECT definition_id, effect, guarantee_class FROM outbound_pack_store.definition "
            "WHERE pack_id = $1::bigint ORDER BY position",
            key);
        if (rows.status() != PGRES_TUPLES_OK || PQnfields(rows.get()) != 3 ||
            PQntuples(rows.get()) != summary->definition_count)
            return unavailable(failure(rows, "definition read failed"));
        if (!txn.commit())
            return unavailable(pg::query_failure_detail("commit failed", PQerrorMessage(conn)));
        StoredPack out{std::move(*summary), {}, std::move(*content)};
        for (int row = 0; row < PQntuples(rows.get()); ++row)
            out.definitions.push_back({std::string{text_at(rows, row, 0)},
                                       std::string{text_at(rows, row, 1)},
                                       std::string{text_at(rows, row, 2)}});
        const auto actual = sha256_bytes(out.content);
        if (!actual)
            return unavailable("the digest of the bytes could not be worked out");
        const std::string actual_hex =
            hex_text({reinterpret_cast<const char*>(actual->data()), actual->size()});
        if (actual_hex != out.summary.digest) {
            spdlog::error("OutboundPackStore: pack {}: the stored bytes have digest {} and the "
                          "stored digest is {}",
                          id, actual_hex, out.summary.digest);
            return std::unexpected(Error::Damaged);
        }
        return out;
    } catch (const std::exception& e) {
        return unavailable(e.what());
    }
}

std::expected<PackImportResult, PackImportFault>
OutboundPackStore::import_pack(const CheckedPackImport& checked, const std::string& account,
                               std::string_view build) {
    using Error = PackImportError;
    const Pack& pack = checked.pack;
    if (!pack.name().starts_with(kImportedNamePrefix))
        return import_fault(Error::NameReserved);
    if (!open_)
        return import_fault(Error::StoreUnavailable);
    if (account.empty()) {
        spdlog::error("OutboundPackStore: import: there is no account to record");
        return import_fault(Error::StoreUnavailable);
    }
    // Imports on this object take turns before a connection is taken or the bytes are turned into
    // text, so a wait here holds neither. Declared before the lease, so it is released after the
    // connection goes back to the pool.
    std::unique_lock turn{import_turn_, std::defer_lock};
    const std::string digest_hex =
        hex_text({reinterpret_cast<const char*>(pack.digest().data()), pack.digest().size()});
    if (!turn.try_lock_for(kWriteTimeout)) {
        spdlog::error("OutboundPackStore: import {}: another import on this server holds the "
                      "turn",
                      digest_hex);
        return import_fault(Error::StoreUnavailable);
    }
    const std::string content_hex = hex_text(checked.bytes);
    const std::string version = std::to_string(pack.version());
    bool commit_sent = false;
    // The log names the digest of the file, never a byte of it.
    const auto unavailable = [&](const std::string& what) {
        spdlog::error("OutboundPackStore: import {}: {}", digest_hex, what);
        return import_fault(Error::StoreUnavailable);
    };
    const auto damaged = [&](const char* what) {
        spdlog::error("OutboundPackStore: import {}: {}", digest_hex, what);
        return import_fault(Error::Damaged);
    };

    try {
        auto lease = pool_.try_acquire_for(kWriteTimeout);
        if (!lease)
            return unavailable("no free connection (" + pool_.last_error() + ")");
        PGconn* conn = lease.get();
        if (!command_ok(conn, "BEGIN ISOLATION LEVEL READ COMMITTED", "begin failed"))
            return import_fault(Error::StoreUnavailable);
        pg::PgTxn txn{conn}; // rolls back on any return or exception below
        if (!command_ok(conn, kImportLockTimeoutSql, "lock timeout failed"))
            return import_fault(Error::StoreUnavailable);

        // The lock is its own statement, before the first look-up: in READ COMMITTED each later
        // statement takes its snapshot after the wait, so it sees the import that held the lock.
        // The lock timeout set above ends a wait that is too long as a failed statement.
        const pg::PgResult lock = pg::exec_params(
            conn, "SELECT pg_advisory_xact_lock(hashtextextended('outbound_pack_store:import', 0))",
            std::vector<std::string>{});
        if (lock.status() != PGRES_TUPLES_OK)
            return unavailable(failure(lock, "import lock failed"));

        auto look = import_look_up(conn, pack.name(), version, digest_hex, content_hex);
        if (!look)
            return import_fault(look.error());
        if (look->row) {
            if (!look->same) {
                PackImportFault clash{.code = Error::VersionExists};
                clash.stored_digest = look->row->digest;
                return std::unexpected(std::move(clash));
            }
            if (!holds_pack(*look->row, checked, digest_hex))
                return damaged("the stored row is not the pack it holds the digest of");
            return PackImportResult{std::move(*look->row), true};
        }

        const pg::PgResult held = pg::exec_params(
            conn, "SELECT count(*) FROM outbound_pack_store.pack WHERE source = 'imported'",
            std::vector<std::string>{});
        const auto stored = single_number_at(held);
        if (!stored)
            return unavailable(failure(held, "import count failed"));
        if (*stored >= kMaxImportedPacks)
            return import_fault(Error::PackLimit);

        const pg::PgResult added = pg::exec_params(
            conn,
            "INSERT INTO outbound_pack_store.pack (source, name, version, pack_format, "
            "registry_version, digest, content, source_ref, recorded_by, recorded_build) "
            "VALUES ('imported', $1, $2::bigint, $3::integer, $4::integer, decode($5, 'hex'), "
            "decode($6, 'hex'), $7, $8, $9) RETURNING id",
            std::vector<std::string>{pack.name(), version,
                                     std::to_string(std::uint32_t{kPackFormatVersion}),
                                     std::to_string(pack.registry_version()), digest_hex,
                                     content_hex, checked.origin, account, std::string{build}});
        const auto id = single_number_at(added);
        if (!id || *id < 1)
            return unavailable(failure(added, "pack insert failed"));
        if (!insert_definitions(conn, *id, pack))
            return import_fault(Error::StoreUnavailable);

        // Read the row back through the shared columns: what is compared is what was stored.
        auto again = import_look_up(conn, pack.name(), version, digest_hex, content_hex);
        if (!again)
            return import_fault(again.error());
        const auto& row = again->row;
        if (!row || !again->same || !holds_pack(*row, checked, digest_hex) || row->id != *id ||
            row->recorded_by != account || row->source_ref != checked.origin ||
            row->recorded_build != build)
            return damaged("the stored row differs from the one just written");
        PackImportResult out{std::move(*again->row), false};
        // From here anything that fails or throws is an unknown outcome: the commit may reach the
        // database before its answer is lost.
        commit_sent = true;
        if (txn.commit()) {
            if (*stored + 1 >= kImportWarnAt)
                spdlog::warn("OutboundPackStore: import {}: {} of {} imported versions are stored",
                             digest_hex, *stored + 1, kMaxImportedPacks);
            return out;
        }
        spdlog::error("OutboundPackStore: import {}: {}", digest_hex,
                      pg::query_failure_detail("commit failed", PQerrorMessage(conn)));
        return import_fault(Error::OutcomeUnknown);
    } catch (const std::exception& e) {
        if (commit_sent) {
            spdlog::error("OutboundPackStore: import {}: a fault after the commit was sent: {}",
                          digest_hex, e.what());
            return import_fault(Error::OutcomeUnknown);
        }
        return unavailable(e.what());
    }
}

bool record_shipped_packs(OutboundPackStore& store,
                          std::span<const std::pair<std::string, std::string>> embedded,
                          std::string_view build, yuzu::MetricsRegistry& metrics) {
    metrics.describe(kStoredPackMismatchMetric,
                     "Shipped packs with no stored version equal to the server's copy, as found "
                     "at start",
                     "gauge");
    auto& gauge = metrics.gauge(kStoredPackMismatchMetric);
    gauge.set(0);
    std::size_t mismatched = 0;
    bool recorded = true;
    for (const auto& [file, bytes] : embedded) {
        const auto record = store.record_shipped(file, bytes, build);
        if (!record) {
            spdlog::error("OutboundPackStore: {}: not recorded ({})", file,
                          fault_name(record.error()));
            recorded = false;
            break;
        }
        if (record->state != PackRecordState::Mismatch) {
            spdlog::info("OutboundPackStore: pack {} version {} {}, digest {}", record->name,
                         record->version,
                         record->state == PackRecordState::Added ? "recorded" : "already recorded",
                         record->shipped_digest);
        } else {
            ++mismatched;
            spdlog::error("OutboundPackStore: the stored copy of pack {} version {} is not the "
                          "server's: stored digest {}, server digest {}; sends use the "
                          "server's copy",
                          record->name, record->version,
                          record->stored_digest.empty() ? "none" : record->stored_digest,
                          record->shipped_digest);
        }
    }
    gauge.set(static_cast<double>(mismatched));
    return recorded;
}

} // namespace yuzu::server::outbound
