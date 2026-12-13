/**
 * imprint_db.cpp -- the open path, schema and settings of Imprint's store. See imprint_db.hpp.
 *
 * The open sequence is EchoDatabase::open's (agents/plugins/echo/src/echo_db.cpp), in the order
 * that matters: refuse a link, secure the files (Windows), open by the resolved directory, read
 * the identity of what SQLite opened, check it, and only on positive corruption evidence set it
 * aside. The Windows owner-only pass is yuzu::win::secure_db_files, shared with Echo and KvStore.
 */

#include "imprint_db.hpp"

#include <sqlite3.h>
#include <spdlog/spdlog.h>

#include <charconv>
#include <format>
#include <memory>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <win_str.hpp>
#include <win_owner_only_db_dacl.hpp> // DACL builder and file-securing pass, shared with Echo
#endif

namespace yuzu::imprint {

void DbCloser::operator()(sqlite3* db) const {
    if (db)
        sqlite3_close(db);
}

namespace {

namespace quarantine = yuzu::shared::sqlite_quarantine;

struct StmtDeleter {
    void operator()(sqlite3_stmt* s) const { sqlite3_finalize(s); }
};
using StmtPtr = std::unique_ptr<sqlite3_stmt, StmtDeleter>;

std::expected<void, std::string> exec(sqlite3* db, const char* sql) {
    if (sqlite3_exec(db, sql, nullptr, nullptr, nullptr) != SQLITE_OK)
        return std::unexpected(std::format("{}: {}", sql, sqlite3_errmsg(db)));
    return {};
}

std::expected<StmtPtr, std::string> prepare(sqlite3* db, const char* sql) {
    sqlite3_stmt* raw = nullptr;
    const int rc = sqlite3_prepare_v2(db, sql, -1, &raw, nullptr);
    StmtPtr stmt(raw);
    if (rc != SQLITE_OK)
        return std::unexpected(std::format("prepare {}: {}", sql, sqlite3_errmsg(db)));
    return stmt;
}

/// One write transaction. BEGIN IMMEDIATE, so a writer never fails later with SQLITE_BUSY_SNAPSHOT
/// without the busy handler. Dropped without commit() it rolls back.
class Txn {
public:
    static std::expected<Txn, std::string> begin(sqlite3* db) {
        if (auto r = exec(db, "BEGIN IMMEDIATE"); !r)
            return std::unexpected(std::move(r.error()));
        return Txn{db};
    }
    Txn(Txn&& other) noexcept : db_{std::exchange(other.db_, nullptr)} {}
    Txn(const Txn&) = delete;
    Txn& operator=(const Txn&) = delete;
    Txn& operator=(Txn&&) = delete;
    ~Txn() {
        if (db_ && sqlite3_get_autocommit(db_) == 0)
            sqlite3_exec(db_, "ROLLBACK", nullptr, nullptr, nullptr); // cutover-ok: the SQL statement
    }
    std::expected<void, std::string> commit() {
        auto r = exec(db_, "COMMIT");
        if (r)
            db_ = nullptr;
        return r;
    }

private:
    explicit Txn(sqlite3* db) : db_{db} {}
    sqlite3* db_;
};

struct IntegrityResult {
    IntegrityVerdict verdict;
    int rc; ///< the sqlite rc behind a non-ok verdict (SQLITE_ROW for a non-"ok" integrity row)
};

IntegrityResult check_integrity(sqlite3* db) noexcept {
    sqlite3_stmt* raw = nullptr;
    const int prc = sqlite3_prepare_v2(db, "PRAGMA integrity_check", -1, &raw, nullptr);
    StmtPtr stmt(raw);
    if (prc != SQLITE_OK)
        return {classify_integrity_rc(prc), prc};
    const int src = sqlite3_step(stmt.get());
    if (src == SQLITE_ROW) {
        const auto* txt = reinterpret_cast<const char*>(sqlite3_column_text(stmt.get(), 0));
        const bool ok = txt && std::string_view{txt} == "ok";
        return {ok ? IntegrityVerdict::ok : IntegrityVerdict::corrupt, src};
    }
    return {classify_integrity_rc(src), src};
}

/// Refuse a symbolic link (every OS) or reparse point (Windows) at imprint.db or one of its
/// sidecars: SQLite follows a link, so a local user who could plant one in the data directory would
/// steer the store's writes and the quarantine's moves at a file of their choosing. An absent path
/// is fine. Returns the refusal text.
std::optional<std::string> refuse_linked_db_files(const std::filesystem::path& db) {
    namespace fs = std::filesystem;
    for (const char* suffix : {"", "-wal", "-shm", "-journal"}) {
        fs::path file = db;
        file += suffix;
        std::error_code ec;
        const auto st = fs::symlink_status(file, ec);
        if (st.type() == fs::file_type::not_found)
            continue;
        if (ec) {
            return std::format("cannot examine {} ({}); imprint.db was not opened",
                               file.string(), ec.message());
        }
        bool linked = fs::is_symlink(st);
#ifdef _WIN32
        if (!linked) {
            const DWORD attrs = ::GetFileAttributesW(file.c_str());
            if (attrs == INVALID_FILE_ATTRIBUTES) {
                const DWORD err = ::GetLastError();
                if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND)
                    continue;
                return std::format("cannot read the attributes of {} (error {}); imprint.db was "
                                   "not opened",
                                   file.string(), err);
            }
            linked = (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        }
#endif
        if (linked) {
            return std::format("{} is a symbolic link or reparse point, and imprint.db was not "
                               "opened: remove it so the agent can create a regular file, then "
                               "restart the agent",
                               file.string());
        }
    }
    return std::nullopt;
}

constexpr const char* kCreateSchema = R"(
    CREATE TABLE IF NOT EXISTS config (
        key   TEXT PRIMARY KEY,
        value TEXT NOT NULL
    ) WITHOUT ROWID;
)";

// The settings' stored keys and their first values. The defaults are the constants Settings uses.
std::string insert_defaults_sql() {
    const Settings defaults;
    return std::format("INSERT OR IGNORE INTO config(key, value) VALUES "
                       "('schema_version', '{}'), ('enabled', '{}'), ('tags_enabled', '{}'), "
                       "('budget_bytes', '{}'), ('free_disk_floor_bytes', '{}')",
                       kSchemaVersion, defaults.enabled ? 1 : 0, defaults.tags_enabled ? 1 : 0,
                       defaults.budget_bytes, defaults.free_disk_floor_bytes);
}

} // namespace

IntegrityVerdict classify_integrity_rc(int rc) noexcept {
    const int primary = rc & 0xff; // an extended code (SQLITE_BUSY_SNAPSHOT, ...) keeps it in the low byte
    if (primary == SQLITE_BUSY || primary == SQLITE_LOCKED)
        return IntegrityVerdict::busy;
    if (primary == SQLITE_CORRUPT || primary == SQLITE_NOTADB)
        return IntegrityVerdict::corrupt;
    return IntegrityVerdict::unreadable;
}

ImprintDb::ImprintDb(std::unique_ptr<sqlite3, DbCloser> db, std::filesystem::path path)
    : db_{std::move(db)}, path_{std::move(path)} {}

ImprintDb::~ImprintDb() = default;

std::expected<std::unique_ptr<ImprintDb>, std::string>
ImprintDb::open(const std::filesystem::path& path, const OpenSeams& seams) {
    namespace fs = std::filesystem;
    const int busy_ms = seams.busy_timeout_ms > 0 ? seams.busy_timeout_ms : kBusyTimeoutMs;

    std::error_code ec;
    if (const auto parent = path.parent_path(); !parent.empty()) {
        fs::create_directories(parent, ec);
        if (ec) {
            return std::unexpected(
                std::format("failed to create directory {}: {}", parent.string(), ec.message()));
        }
    }

    if (auto refusal = refuse_linked_db_files(path))
        return std::unexpected(*refusal);

#ifdef _WIN32
    // Create or re-secure imprint.db, -wal, -shm and -journal BEFORE SQLite touches them, and
    // refuse a planted file (foreign owner or extra hard link).
    yuzu::win::OwnerOnlyDbDacl dacl;
    if (!dacl.ok()) {
        spdlog::warn("Imprint: owner-only DACL not built (error {}); imprint.db keeps the "
                     "directory's inherited ACL, and the owner and hard-link checks are skipped",
                     dacl.build_error());
    }
    const auto secure = [&]() -> std::optional<std::string> {
        auto secured = yuzu::win::secure_db_files(path, dacl, "imprint.db");
        for (const auto& note : secured.notes)
            spdlog::warn("Imprint: {}", note);
        return std::move(secured.refusal);
    };
    if (auto refusal = secure())
        return std::unexpected(*refusal);
    const std::string open_name = path.string();
#else
    // The name SQLite is given. SQLITE_OPEN_NOFOLLOW refuses a link in ANY component of it, and a
    // data directory legitimately sits behind a link on macOS (/var -> /private/var), so the
    // DIRECTORY is resolved once here and only a link at the final name trips the flag.
    const auto resolved_dir = fs::canonical(fs::absolute(path).parent_path(), ec);
    if (ec) {
        return std::unexpected(std::format("cannot resolve the directory of {}: {}",
                                           path.string(), ec.message()));
    }
    const std::string open_name = (resolved_dir / path.filename()).string();
#endif

    std::unique_ptr<sqlite3, DbCloser> guard;
    const auto open_main = [&]() -> std::expected<void, std::string> {
        if (seams.before_sqlite_open)
            seams.before_sqlite_open();
        sqlite3* opened = nullptr;
        const int orc = sqlite3_open_v2(open_name.c_str(), &opened,
                                        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE |
                                            SQLITE_OPEN_FULLMUTEX | SQLITE_OPEN_NOFOLLOW,
                                        nullptr);
        guard.reset(opened); // SQLite returns a handle even when the open fails
        if (orc != SQLITE_OK)
            return std::unexpected(opened ? sqlite3_errmsg(opened) : "unknown error");
        sqlite3_busy_timeout(opened, busy_ms);
        return {};
    };
    if (auto opened = open_main(); !opened)
        return std::unexpected(std::format("failed to open imprint.db: {}", opened.error()));

    // The identity of the file SQLite just opened, read at the name right away: the quarantine
    // below moves only this inode, so a link or a different file put at the name while the check
    // runs is refused and nothing is moved.
    const auto judged = quarantine::file_identity(path);
#ifndef _WIN32
    if (!judged) {
        return std::unexpected(std::format(
            "imprint.db could not be checked (its identity could not be read after the open): "
            "not quarantined and not opened; retried on the next start: {}",
            path.string()));
    }
#endif
    if (seams.before_integrity_check)
        seams.before_integrity_check();

    auto checked = check_integrity(guard.get());
    if (seams.integrity_rc) {
        if (const auto forced = seams.integrity_rc())
            checked = {*forced == SQLITE_OK ? IntegrityVerdict::ok : classify_integrity_rc(*forced),
                       *forced};
    }
    switch (checked.verdict) {
    case IntegrityVerdict::ok:
        break;
    case IntegrityVerdict::unreadable:
        return std::unexpected(std::format(
            "imprint.db could not be checked (sqlite rc {}): not quarantined and not opened; "
            "retried on the next start: {}",
            checked.rc, path.string()));
    case IntegrityVerdict::busy:
        return std::unexpected(std::format(
            "imprint.db is busy (another connection holds it for more than {} ms): not "
            "quarantined and not opened; retried on the next start: {}",
            busy_ms, path.string()));
    case IntegrityVerdict::corrupt: {
        guard.reset();
        const std::int64_t epoch = quarantine::now_epoch_seconds();
        const auto moved = quarantine::quarantine_corrupt_db(path, epoch, seams.quarantine_ops, judged);
        for (const auto& note : moved.notes)
            spdlog::warn("Imprint: {}", note);
        if (!moved.dest) {
            // The corrupt file could not be moved aside, so it is not reopened and trusted.
            return std::unexpected(std::format(
                "imprint.db failed integrity_check and could not be quarantined (corrupt and "
                "unmovable): {}",
                path.string()));
        }
        spdlog::error("Imprint: imprint.db failed PRAGMA integrity_check; quarantined to {} and "
                      "rebuilding an empty index",
                      moved.dest->string());
        const auto pruned =
            quarantine::prune_old_quarantines(path, *moved.dest, kKeepQuarantined);
        for (const auto& note : pruned.notes)
            spdlog::warn("Imprint: {}", note);
#ifdef _WIN32
        // A sidecar that had to be copied (not renamed) took the directory's ACL: protect it again.
        for (const auto& note : yuzu::win::secure_quarantined_sidecars(*moved.dest, dacl, "Imprint"))
            spdlog::warn("Imprint: {}", note);
#endif
        if (seams.after_quarantine)
            seams.after_quarantine();
        // The quarantine left the names free for a moment: a link planted at one of them now would
        // be followed by the reopen.
        if (auto refusal = refuse_linked_db_files(path))
            return std::unexpected(*refusal);
#ifdef _WIN32
        if (auto refusal = secure())
            return std::unexpected(*refusal);
#endif
        if (auto reopened = open_main(); !reopened) {
            return std::unexpected(
                std::format("failed to re-open imprint.db after quarantine: {}", reopened.error()));
        }
        if (const auto rechecked = check_integrity(guard.get());
            rechecked.verdict != IntegrityVerdict::ok) {
            return std::unexpected(std::format(
                "imprint.db re-created after quarantine still fails integrity_check (sqlite rc "
                "{}): {}",
                rechecked.rc, path.string()));
        }
        break;
    }
    }

    sqlite3* raw_db = guard.get();
    if (auto r = exec(raw_db, "PRAGMA journal_mode=WAL"); !r)
        return std::unexpected(std::format("failed to enable WAL mode: {}", r.error()));
    sqlite3_db_config(raw_db, SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION, 0, nullptr);

    {
        auto txn = Txn::begin(raw_db);
        if (!txn)
            return std::unexpected(std::format("failed to create the schema: {}", txn.error()));
        if (auto r = exec(raw_db, kCreateSchema); !r)
            return std::unexpected(std::format("failed to create the schema: {}", r.error()));
        if (auto r = exec(raw_db, insert_defaults_sql().c_str()); !r)
            return std::unexpected(std::format("failed to store the defaults: {}", r.error()));
        if (auto r = txn->commit(); !r)
            return std::unexpected(std::format("failed to commit the schema: {}", r.error()));
    }

    std::unique_ptr<ImprintDb> db{new ImprintDb(std::move(guard), path)};
    {
        // A file that carries another schema version is refused, not migrated.
        auto stmt = prepare(raw_db, "SELECT value FROM config WHERE key = 'schema_version'");
        if (!stmt)
            return std::unexpected(stmt.error());
        const int src = sqlite3_step(stmt->get());
        const char* v = src == SQLITE_ROW
                            ? reinterpret_cast<const char*>(sqlite3_column_text(stmt->get(), 0))
                            : nullptr;
        if (!v || std::string_view{v} != std::to_string(kSchemaVersion)) {
            return std::unexpected(std::format(
                "imprint.db has schema version {}, and this build reads version {}: not opened: {}",
                v ? v : "(unreadable)", kSchemaVersion, path.string()));
        }
    }

#ifndef _WIN32
    // Owner-only (0600) on the store and its sidecars, as Echo does. Best effort per file
    // (-wal/-shm/-journal may not exist yet); `nofollow` so a link swapped in since the check
    // above does not have its target changed.
    for (const char* suffix : {"", "-wal", "-shm", "-journal"}) {
        std::error_code pec;
        fs::permissions(path.string() + suffix, fs::perms::owner_read | fs::perms::owner_write,
                        fs::perm_options::replace | fs::perm_options::nofollow, pec);
    }
#else
    // On a fresh (0-page) database SQLite deletes the pre-created -wal and recreates it with the
    // inherited ACL on first write: this pass closes that window and refuses a file raced in.
    if (auto refusal = secure())
        return std::unexpected(*refusal);
#endif
    return db;
}

namespace {

std::expected<std::string, std::string> read_config(sqlite3* db, const char* key) {
    auto stmt = prepare(db, "SELECT value FROM config WHERE key = ?1");
    if (!stmt)
        return std::unexpected(std::move(stmt.error()));
    if (sqlite3_bind_text(stmt->get(), 1, key, -1, SQLITE_STATIC) != SQLITE_OK)
        return std::unexpected(std::format("config {}: bind: {}", key, sqlite3_errmsg(db)));
    const int rc = sqlite3_step(stmt->get());
    if (rc == SQLITE_DONE)
        return std::unexpected(std::format("config {} is missing", key));
    if (rc != SQLITE_ROW)
        return std::unexpected(std::format("config {}: {}", key, sqlite3_errmsg(db)));
    return std::string{reinterpret_cast<const char*>(sqlite3_column_text(stmt->get(), 0))};
}

std::expected<int64_t, std::string> read_int(sqlite3* db, const char* key) {
    auto text = read_config(db, key);
    if (!text)
        return std::unexpected(std::move(text.error()));
    int64_t v = 0;
    const auto* end = text->data() + text->size();
    const auto [p, ec] = std::from_chars(text->data(), end, v);
    if (ec != std::errc{} || p != end)
        return std::unexpected(std::format("config {} is not a whole number: {}", key, *text));
    return v;
}

std::expected<bool, std::string> read_flag(sqlite3* db, const char* key) {
    auto v = read_int(db, key);
    if (!v)
        return std::unexpected(std::move(v.error()));
    if (*v != 0 && *v != 1)
        return std::unexpected(std::format("config {} is not 0 or 1: {}", key, *v));
    return *v == 1;
}

} // namespace

std::expected<Settings, std::string> ImprintDb::settings() {
    std::lock_guard lock(mu_);
    Settings s;
    auto enabled = read_flag(db_.get(), "enabled");
    if (!enabled)
        return std::unexpected(std::move(enabled.error()));
    auto tags = read_flag(db_.get(), "tags_enabled");
    if (!tags)
        return std::unexpected(std::move(tags.error()));
    auto budget = read_int(db_.get(), "budget_bytes");
    if (!budget)
        return std::unexpected(std::move(budget.error()));
    auto floor = read_int(db_.get(), "free_disk_floor_bytes");
    if (!floor)
        return std::unexpected(std::move(floor.error()));
    if (*budget < 0 || *floor < 0)
        return std::unexpected("config holds a negative budget or floor");
    s.enabled = *enabled;
    s.tags_enabled = *tags;
    s.budget_bytes = *budget;
    s.free_disk_floor_bytes = *floor;
    return s;
}

std::expected<void, std::string> ImprintDb::save_settings(const Settings& s) {
    std::lock_guard lock(mu_);
    auto txn = Txn::begin(db_.get());
    if (!txn)
        return std::unexpected(std::move(txn.error()));
    auto stmt = prepare(db_.get(), "INSERT OR REPLACE INTO config(key, value) VALUES (?1, ?2)");
    if (!stmt)
        return std::unexpected(std::move(stmt.error()));
    const std::pair<const char*, std::string> rows[] = {
        {"enabled", s.enabled ? "1" : "0"},
        {"tags_enabled", s.tags_enabled ? "1" : "0"},
        {"budget_bytes", std::to_string(s.budget_bytes)},
        {"free_disk_floor_bytes", std::to_string(s.free_disk_floor_bytes)},
    };
    for (const auto& [key, value] : rows) {
        sqlite3_reset(stmt->get());
        if (sqlite3_bind_text(stmt->get(), 1, key, -1, SQLITE_STATIC) != SQLITE_OK ||
            sqlite3_bind_text(stmt->get(), 2, value.c_str(), -1, SQLITE_TRANSIENT) != SQLITE_OK ||
            sqlite3_step(stmt->get()) != SQLITE_DONE) {
            return std::unexpected(std::format("config {}: {}", key, sqlite3_errmsg(db_.get())));
        }
    }
    return txn->commit();
}

} // namespace yuzu::imprint
