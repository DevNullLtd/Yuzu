/**
 * imprint_db.cpp -- Imprint's store: the open path, schema and settings, the baseline's writes, the lookups' reads and
 * the budget's eviction. See imprint_db.hpp.
 *
 * The file is one translation unit because every method family shares the anonymous-namespace statement helpers and
 * the StoreCall guard (the one lock, the deadline and the stop refusal each call takes). The families a pure move
 * would separate are: open and quarantine; settings and the write fence; baseline writes (volumes, enumeration,
 * digests, exclusion changes); lookup reads (pending files, the answer snapshot, coverage and facts); and the byte
 * budget with eviction and trim.
 *
 * The open sequence is EchoDatabase::open's (agents/plugins/echo/src/echo_db.cpp), in the order
 * that matters: refuse a link, secure the files (Windows), open by the resolved directory, read
 * the identity of what SQLite opened, check it, and only on positive corruption evidence set it
 * aside. The Windows owner-only pass is yuzu::win::secure_db_files, shared with Echo and KvStore.
 */

#include "imprint_db.hpp"

#include "imprint_evidence.hpp"
#include "imprint_exclusions.hpp"

#include <sqlite3.h>
#include <spdlog/spdlog.h>
#include <utf8_path.hpp>

#include <algorithm>
#include <charconv>
#include <cstring>
#include <format>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <system_error>
#include <unordered_map>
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

// sqlite3_close's answer is not read, on purpose: it can only refuse (SQLITE_BUSY) while a statement
// is unfinalised, every statement here is held by a StmtDeleter that finalises it before the handle is
// released, and the caller of a destructor could do nothing with an answer.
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

int bind_one(sqlite3_stmt* s, int i, int64_t v) { return sqlite3_bind_int64(s, i, v); }
int bind_one(sqlite3_stmt* s, int i, const FileId& v) {
    return sqlite3_bind_blob(s, i, v.data(), static_cast<int>(v.size()), SQLITE_TRANSIENT);
}
int bind_one(sqlite3_stmt* s, int i, std::span<const std::uint8_t> v) {
    // An empty span binds SQL NULL: no continuity, never an empty blob.
    return v.empty() ? sqlite3_bind_null(s, i)
                     : sqlite3_bind_blob(s, i, v.data(), static_cast<int>(v.size()), SQLITE_TRANSIENT);
}
int bind_one(sqlite3_stmt* s, int i, std::string_view v) {
    // A null data pointer would bind SQL NULL, which no text column here accepts.
    return sqlite3_bind_text(s, i, v.data() ? v.data() : "", static_cast<int>(v.size()),
                             SQLITE_TRANSIENT);
}
int bind_one(sqlite3_stmt* s, int i, std::optional<int64_t> v) {
    return v ? sqlite3_bind_int64(s, i, *v) : sqlite3_bind_null(s, i);
}
/// The deepest chain of stored directories either walk up or down will follow: the walk that wrote
/// the rows is far shallower, so the bound only stops a corrupt parent cycle.
constexpr std::size_t kMaxStoredDirDepth = 4096;

/// Binds the arguments to ?1, ?2, ... in order; false when any bind fails.
template <class... A>
bool bind_all(sqlite3_stmt* s, const A&... args) {
    int i = 0;
    return ((bind_one(s, ++i, args) == SQLITE_OK) && ...);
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
/// The reparse rule is blanket on purpose: any reparse point at one of these four names is refused
/// whatever its tag, a cloud placeholder included. The store is a database SQLite writes in place,
/// so a name that is a placeholder or a mount point is a name the agent should not be writing
/// through, and telling the harmless tags from the others is a judgement made on attacker-reachable
/// metadata.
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

    -- One row per local volume (ADR-3019 D6). `state` is the D6 list exactly: `partial` is an
    -- answer verdict, never a volume state. Zero is a valid change-notification position, so the
    -- *_set / identity_established flags carry "unset", never the value 0.
    CREATE TABLE IF NOT EXISTS volumes (
        volume_id            INTEGER PRIMARY KEY,
        volume_key           TEXT NOT NULL UNIQUE,
        mount_path           TEXT NOT NULL,
        fs_type              TEXT NOT NULL,
        tag_capable          INTEGER NOT NULL DEFAULT 0 CHECK (tag_capable IN (0, 1)),
        -- What the tag work did here (D10), counted as digests are recorded and reset when the volume is replaced:
        -- tag_writes the tags written (a tag already right is not counted), tag_hits the tags a hash confirmed (a
        -- lead it matched, or a tag already right), tag_misses the leads a hash refuted, and tag_refusals the tag
        -- writes that set no tag (refused by the file or volume, failed, timed out or busy).
        tag_writes           INTEGER NOT NULL DEFAULT 0 CHECK (tag_writes >= 0),
        tag_hits             INTEGER NOT NULL DEFAULT 0 CHECK (tag_hits >= 0),
        tag_misses           INTEGER NOT NULL DEFAULT 0 CHECK (tag_misses >= 0),
        tag_refusals         INTEGER NOT NULL DEFAULT 0 CHECK (tag_refusals >= 0),
        state                TEXT NOT NULL CHECK (state IN
            ('building', 'current', 'reconciling', 'capped', 'unsupported', 'detached')),
        identity_established INTEGER NOT NULL DEFAULT 0 CHECK (identity_established IN (0, 1)),
        notify_position      BLOB,
        notify_position_set  INTEGER NOT NULL DEFAULT 0 CHECK (notify_position_set IN (0, 1)),
        coverage_generation  INTEGER NOT NULL DEFAULT 0 CHECK (coverage_generation >= 0),
        last_reconcile_at    INTEGER NOT NULL DEFAULT 0,
        state_changed_at     INTEGER NOT NULL
    );

    -- One row per directory that holds, or held, indexed entries. A directory is stored once, so a
    -- subtree can be evicted and named in coverage. The root of a volume is depth 0 with no parent.
    CREATE TABLE IF NOT EXISTS dirs (
        dir_row          INTEGER PRIMARY KEY,
        volume_id        INTEGER NOT NULL REFERENCES volumes ON DELETE CASCADE,
        parent_dir_row   INTEGER REFERENCES dirs ON DELETE CASCADE,
        name             TEXT NOT NULL,
        depth            INTEGER NOT NULL CHECK (depth >= 0),
        newest_change_at INTEGER NOT NULL DEFAULT 0,
        -- 1: a removal of this directory's subtree is in progress and must be finished before the
        -- volume is walked again (one mark on the top row, however large the subtree).
        doomed           INTEGER NOT NULL DEFAULT 0 CHECK (doomed IN (0, 1)),
        UNIQUE (volume_id, parent_dir_row, name)
    );
    CREATE INDEX IF NOT EXISTS dirs_doomed ON dirs(volume_id, dir_row) WHERE doomed = 1;
    CREATE INDEX IF NOT EXISTS dirs_coldest ON dirs(volume_id, newest_change_at, dir_row);
    -- A directory's children by parent alone: the cascade that removes a directory row, and the
    -- coalescer's subtree walk, find them here. The unique key above leads with volume_id, so without
    -- this index each directory removal reads every directory row of the store.
    CREATE INDEX IF NOT EXISTS dirs_by_parent ON dirs(parent_dir_row);

    -- One row per file content stream. file_id is a 16-byte identity (zero is a valid value) and
    -- incarnation_known says whether `incarnation` was read: the flag, not the value, carries "unset".
    CREATE TABLE IF NOT EXISTS files (
        file_row          INTEGER PRIMARY KEY,
        volume_id         INTEGER NOT NULL REFERENCES volumes ON DELETE CASCADE,
        file_id           BLOB NOT NULL CHECK (length(file_id) = 16),
        incarnation       INTEGER NOT NULL,
        incarnation_known INTEGER NOT NULL CHECK (incarnation_known IN (0, 1)),
        stream            TEXT NOT NULL DEFAULT '',
        size              INTEGER NOT NULL CHECK (size >= 0),
        mtime_ns          INTEGER NOT NULL,
        continuity        BLOB,
        sha256            BLOB CHECK (sha256 IS NULL OR length(sha256) = 32),
        hash_state        TEXT NOT NULL CHECK (hash_state IN
            ('hashed', 'pending', 'unstable', 'unreadable', 'skipped')),
        hash_reason       TEXT NOT NULL DEFAULT '',
        hashed_at         INTEGER NOT NULL DEFAULT 0,
        changed_at        INTEGER NOT NULL,
        tag_state         TEXT NOT NULL DEFAULT 'none',
        -- The digest a verified tag named when the file was seen (D10): a lead that orders the hashing of a
        -- pending row, never a digest. Cleared when the file is hashed.
        lead_sha256       BLOB CHECK (lead_sha256 IS NULL OR length(lead_sha256) = 32),
        UNIQUE (volume_id, file_id, incarnation, stream)
    );
    CREATE INDEX IF NOT EXISTS files_pending_by_lead ON files(lead_sha256, file_row)
        WHERE lead_sha256 IS NOT NULL AND hash_state = 'pending';
    CREATE INDEX IF NOT EXISTS files_by_sha256 ON files(sha256) WHERE sha256 IS NOT NULL;
    CREATE INDEX IF NOT EXISTS files_pending_by_size ON files(size) WHERE hash_state = 'pending';
    -- The files that stay partial with their reason: counted for an answer's verdict without reading the table.
    CREATE INDEX IF NOT EXISTS files_left_out ON files(hash_state)
        WHERE hash_state IN ('unreadable', 'unstable', 'skipped');

    -- One row per name of a file: a hard-linked file has several.
    CREATE TABLE IF NOT EXISTS paths (
        path_row INTEGER PRIMARY KEY,
        file_row INTEGER NOT NULL REFERENCES files ON DELETE CASCADE,
        dir_row  INTEGER NOT NULL REFERENCES dirs ON DELETE CASCADE,
        name     TEXT NOT NULL,
        UNIQUE (dir_row, name)
    );
    CREATE INDEX IF NOT EXISTS paths_by_file ON paths(file_row);

    -- One row per scope not covered (ADR-3019 D13): the source of an answer's remainder.
    CREATE TABLE IF NOT EXISTS coverage (
        coverage_row INTEGER PRIMARY KEY,
        volume_id    INTEGER NOT NULL REFERENCES volumes ON DELETE CASCADE,
        scope_path   TEXT NOT NULL,
        kind         TEXT NOT NULL CHECK (kind IN
            ('excluded', 'evicted', 'unadmitted', 'gap', 'failed')),
        reason       TEXT NOT NULL DEFAULT '',
        entries      INTEGER NOT NULL DEFAULT 0 CHECK (entries >= 0),
        recorded_at  INTEGER NOT NULL,
        -- 0: a standing row written by the policy or the plan; N: written in reconcile pass N.
        pass         INTEGER NOT NULL DEFAULT 0 CHECK (pass >= 0),
        UNIQUE (volume_id, scope_path, kind, reason)
    );

    -- Where one volume's baseline walk stands (ADR-3019 D8 item 5): a walk that stopped resumes
    -- from `walk_cursor` under the same `policy` (the canonical excluded_dirs text it was planned
    -- under) and `volume_identity` (the identity the volume had when the walk began).
    CREATE TABLE IF NOT EXISTS baseline_progress (
        volume_id       INTEGER PRIMARY KEY REFERENCES volumes ON DELETE CASCADE,
        phase           TEXT NOT NULL CHECK (phase IN ('enumerating', 'enumerated')),
        walk_cursor     TEXT NOT NULL,
        policy          TEXT NOT NULL,
        volume_identity TEXT NOT NULL DEFAULT '',
        stalls          INTEGER NOT NULL DEFAULT 0 CHECK (stalls >= 0),
        -- The pass this position belongs to: 1 is the baseline, N is the Nth reconcile pass.
        pass            INTEGER NOT NULL DEFAULT 1 CHECK (pass >= 1),
        idle_slices     INTEGER NOT NULL DEFAULT 0 CHECK (idle_slices >= 0),
        updated_at      INTEGER NOT NULL
    );

    -- The names a change batch's listings lack, held until every listing of the batch is stored (a name that moved is
    -- stored at its new path before the old one goes), then removed a bounded batch a write. `listing` is the
    -- listing's place in the batch, so a listing that starts again drops its own.
    CREATE TABLE IF NOT EXISTS held_names (
        volume_id  INTEGER NOT NULL REFERENCES volumes ON DELETE CASCADE,
        listing    INTEGER NOT NULL CHECK (listing >= 0),
        is_dir     INTEGER NOT NULL CHECK (is_dir IN (0, 1)),
        name_row   INTEGER NOT NULL,
        parent_row INTEGER NOT NULL,
        name       TEXT NOT NULL,
        PRIMARY KEY (volume_id, parent_row, is_dir, name_row, name)
    ) WITHOUT ROWID;
)";

// The settings' stored keys and their first values. The defaults are the constants Settings uses.
std::string insert_defaults_sql() {
    const Settings defaults;
    return std::format("INSERT OR IGNORE INTO config(key, value) VALUES "
                       "('schema_version', '{}'), ('enabled', '{}'), ('tags_enabled', '{}'), "
                       "('budget_bytes', '{}'), ('free_disk_floor_bytes', '{}'), "
                       "('excluded_dirs', '{}'), ('settings_generation', '0'), "
                       "('digest_after_size', '0'), ('digest_after_row', '0'), "
                       "('digest_pass_started_at', '0'), ('digest_pass_completed_at', '0')",
                       kSchemaVersion, defaults.enabled ? 1 : 0, defaults.tags_enabled ? 1 : 0,
                       defaults.budget_bytes, defaults.free_disk_floor_bytes,
                       canonical_text(defaults.excluded_dirs));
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

ImprintDb::ImprintDb(std::unique_ptr<sqlite3, DbCloser> db, std::filesystem::path path,
                     std::filesystem::path configured_dir)
    : db_{std::move(db)}, path_{std::move(path)}, configured_dir_{std::move(configured_dir)} {}

ImprintDb::~ImprintDb() {
    // A shutdown does not fold the log back into the database: the next open reads it.
    if (stop_.load() && db_)
        (void)sqlite3_db_config(db_.get(), SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, 1, nullptr);
}

void ImprintDb::request_stop() noexcept {
    stop_.store(true);
    if (db_)
        sqlite3_interrupt(db_.get()); // thread-safe on a FULLMUTEX connection
}

int ImprintDb::wait_while_busy(void* self, int waits) noexcept {
    constexpr int kNapMs = 10;
    auto& db = *static_cast<ImprintDb*>(self);
    if (db.stop_.load() || waits >= db.busy_ms_ / kNapMs)
        return 0; // the statement answers SQLITE_BUSY
    if (db.on_busy_wait_)
        db.on_busy_wait_();
    sqlite3_sleep(kNapMs);
    return 1;
}

ImprintDb::StoreCall::StoreCall(ImprintDb& db) : db_(db), lock_(db.mu_, std::defer_lock) {
    using Clock = std::chrono::steady_clock;
    constexpr std::chrono::milliseconds kPoll{50};
    const auto until = Clock::now() + db.call_deadline_;
    while (!db.stop_.load() && !lock_.try_lock_for(kPoll < db.call_deadline_ ? kPoll : db.call_deadline_) &&
           Clock::now() < until) {
    }
    if (!lock_.owns_lock() || db.stop_.load())
        return;
    progress_.emplace(db.db_.get(), [&db, until] { return db.stop_.load() || Clock::now() >= until; });
}

std::string ImprintDb::StoreCall::refusal() const {
    return db_.stop_.load() ? "imprint.db call refused: the agent is stopping"
                            : "imprint.db call refused: the store stayed busy past the call deadline";
}

std::expected<std::unique_ptr<ImprintDb>, std::string>
ImprintDb::open(const std::filesystem::path& configured, const OpenSeams& seams) {
    namespace fs = std::filesystem;
    const int busy_ms = seams.busy_timeout_ms > 0 ? seams.busy_timeout_ms : kBusyTimeoutMs;

    std::error_code ec;
    if (const auto parent = configured.parent_path(); !parent.empty()) {
        fs::create_directories(parent, ec);
        if (ec) {
            return std::unexpected(
                std::format("failed to create directory {}: {}", parent.string(), ec.message()));
        }
    }

    // The directory is resolved once, and every check and the open below take the file through that one
    // spelling: a data directory legitimately sits behind a link (macOS /var -> /private/var, a Windows
    // junction), and SQLITE_OPEN_NOFOLLOW refuses a link in any component of the name it is given.
    const auto resolved_dir = fs::canonical(fs::absolute(configured).parent_path(), ec);
    if (ec) {
        return std::unexpected(std::format("cannot resolve the directory of {}: {}",
                                           configured.string(), ec.message()));
    }
    const fs::path path = resolved_dir / configured.filename();

    if (auto refusal = refuse_linked_db_files(path))
        return std::unexpected(*refusal);

#ifdef _WIN32
    // Create or re-secure imprint.db, -wal, -shm and -journal BEFORE SQLite touches them, and
    // refuse a planted file (foreign owner or extra hard link).
    // Fail closed (the routed-concern row for imprint, clause 1): a store the pass cannot show to be
    // owner-only is not opened.
    yuzu::win::OwnerOnlyDbDacl dacl;
    if (seams.dacl_build_error || !dacl.ok()) {
        const DWORD error = seams.dacl_build_error ? static_cast<DWORD>(*seams.dacl_build_error)
                                                   : dacl.build_error();
        return std::unexpected(std::format(
            "the owner-only DACL for imprint.db was not built (error {}); imprint.db was not "
            "opened",
            error));
    }
    const auto secure = [&]() -> std::optional<std::string> {
        auto secured = yuzu::win::secure_db_files(path, dacl, "imprint.db");
        for (const auto& note : secured.notes)
            spdlog::warn("Imprint: {}", note);
        if (!secured.refusal && secured.hardening_incomplete) {
            return std::format("imprint.db at {} could not be shown to be owner-only ({}); it was "
                               "not opened",
                               path.string(), secured.incomplete_note.value_or("see the log"));
        }
        return std::move(secured.refusal);
    };
    if (auto refusal = secure())
        return std::unexpected(*refusal);
#endif
    const std::string open_name = yuzu::shared::path_to_utf8(path); // SQLite takes UTF-8 on every OS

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

    const auto checked_within = [&](sqlite3* handle) {
        std::error_code size_ec;
        const auto size = fs::file_size(path, size_ec);
        const auto allowed = seams.open_deadline.value_or(store_open_deadline(size_ec ? 0 : size));
        if (seams.on_open_deadline)
            seams.on_open_deadline(allowed);
        const auto until = std::chrono::steady_clock::now() + allowed;
        const yuzu::shared::ScopedProgressHandler limit{
            handle, [until] { return std::chrono::steady_clock::now() >= until; }};
        return check_integrity(handle);
    };
    auto checked = checked_within(guard.get());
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
        if (const auto rechecked = checked_within(guard.get());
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
    if (auto r = exec(raw_db, "PRAGMA foreign_keys=ON"); !r)
        return std::unexpected(std::format("failed to enable foreign keys: {}", r.error()));
    // Incremental auto_vacuum, BEFORE journal_mode=WAL: SQLite fixes the mode when the first table
    // is created, and the WAL switch writes page 1 of an empty file. Trim (incremental_vacuum) needs
    // it, and the byte budget is meaningless without a trim, so a failure refuses the open.
    if (auto r = exec(raw_db, "PRAGMA auto_vacuum=INCREMENTAL"); !r)
        return std::unexpected(std::format("failed to set incremental auto_vacuum: {}", r.error()));
    {
        // The pragma answers the mode it left the store in, and answers `delete` without an error where
        // WAL cannot be used: the answer is read, and anything but `wal` refuses the open.
        auto mode = prepare(raw_db, "PRAGMA journal_mode=WAL");
        if (!mode)
            return std::unexpected(std::format("failed to enable WAL mode: {}", mode.error()));
        std::string answered;
        int mrc = SQLITE_OK;
        while ((mrc = sqlite3_step(mode->get())) == SQLITE_ROW) {
            const char* text = reinterpret_cast<const char*>(sqlite3_column_text(mode->get(), 0));
            answered = text ? text : "";
        }
        if (mrc != SQLITE_DONE)
            return std::unexpected(
                std::format("failed to enable WAL mode: {}", sqlite3_errmsg(raw_db)));
        if (auto refusal = wal_mode_refusal(answered))
            return std::unexpected(std::move(*refusal));
    }
    // Cap the log file left behind after a checkpoint resets it (the budget keeps this much out of
    // the page ceiling), and keep every temporary structure in memory: the maintenance statements
    // are written to need none (tests pin it), so temporary disk space is zero by construction.
    if (auto r = exec(raw_db, std::format("PRAGMA journal_size_limit={}", kWalAllowanceBytes).c_str()); !r)
        return std::unexpected(std::format("failed to set the log size limit: {}", r.error()));
    if (auto r = exec(raw_db, "PRAGMA temp_store=MEMORY"); !r)
        return std::unexpected(std::format("failed to keep temporary storage in memory: {}", r.error()));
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

    std::unique_ptr<ImprintDb> db{new ImprintDb(std::move(guard), path, configured.parent_path())};
    db->wal_bytes_ = seams.wal_bytes;
    if (seams.max_coverage_rows > 0)
        db->max_coverage_rows_ = seams.max_coverage_rows;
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
    // Owner-only (0600) on the store and its sidecars, as Echo does, and a failure refuses the open:
    // a store that cannot be made owner-only is not used (the routed-concern row, clause 1). A sidecar
    // that does not exist yet (-wal, -shm, -journal) has nothing to harden; `nofollow` so a link
    // swapped in since the check above does not have its target changed. The handle SQLite holds is
    // released by `db` on every early return.
    for (const char* suffix : {"", "-wal", "-shm", "-journal"}) {
        fs::path file = path;
        file += suffix;
        std::error_code pec;
        if (seams.set_owner_only) {
            pec = seams.set_owner_only(file);
        } else {
            fs::permissions(file, fs::perms::owner_read | fs::perms::owner_write,
                            fs::perm_options::replace | fs::perm_options::nofollow, pec);
        }
        if (pec && !(*suffix != '\0' && pec == std::errc::no_such_file_or_directory)) {
            return std::unexpected(std::format(
                "{} could not be made owner-only ({}); imprint.db was not opened", file.string(),
                pec.message()));
        }
    }
#else
    // On a fresh (0-page) database SQLite deletes the pre-created -wal and recreates it with the
    // inherited ACL on first write: this pass closes that window and refuses a file raced in.
    if (auto refusal = secure())
        return std::unexpected(*refusal);
#endif
    if (seams.call_deadline)
        db->call_deadline_ = *seams.call_deadline;
    // From here the lock wait ends on a stop; the open above uses SQLite's timeout, and no stop can reach it.
    db->busy_ms_ = busy_ms;
    db->on_busy_wait_ = seams.on_busy_wait;
    db->between_merge_parts_ = seams.between_merge_parts;
    sqlite3_busy_handler(raw_db, &ImprintDb::wait_while_busy, db.get());
    return db;
}

namespace {

std::expected<std::string, std::string> read_config(sqlite3* db, const char* key) {
    auto stmt = prepare(db, "SELECT value FROM config WHERE key = ?1");
    if (!stmt)
        return std::unexpected(std::move(stmt.error()));
    if (!bind_all(stmt->get(), std::string_view{key}))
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

template <class Body>
auto ImprintDb::in_write_txn(Body&& body) -> decltype(body()) {
    const StoreCall call{*this};
    if (!call)
        return std::unexpected(call.refusal());
    auto txn = Txn::begin(db_.get());
    if (!txn)
        return std::unexpected(std::move(txn.error()));
    auto result = body();
    if (!result)
        return result; // the transaction rolls back: nothing is kept
    if (auto c = txn->commit(); !c)
        return std::unexpected(std::move(c.error()));
    return result;
}

std::optional<std::string> wal_mode_refusal(std::string_view answered) {
    if (answered == "wal")
        return std::nullopt;
    return std::format("imprint.db could not be put in WAL mode (it answered '{}'): not opened",
                       answered.empty() ? std::string_view{"no mode"} : answered);
}

std::expected<Settings, std::string> ImprintDb::settings() {
    const StoreCall call{*this};
    if (!call)
        return std::unexpected(call.refusal());
    return settings_locked();
}

namespace {
/// The two reasons whose rows count what a walk could not take, one row per directory. The SQL list
/// and the C++ test are built from the same two names.
#define YUZU_IMPRINT_COUNT_REASON_PLACEHOLDER "placeholder"
#define YUZU_IMPRINT_COUNT_REASON_UNREADABLE "entry_unreadable"
static_assert(std::string_view{YUZU_IMPRINT_COUNT_REASON_PLACEHOLDER} == kReasonPlaceholder);
static_assert(std::string_view{YUZU_IMPRINT_COUNT_REASON_UNREADABLE} == kReasonEntryUnreadable);
#define YUZU_IMPRINT_COUNT_REASONS \
    "('" YUZU_IMPRINT_COUNT_REASON_PLACEHOLDER "', '" YUZU_IMPRINT_COUNT_REASON_UNREADABLE "')"
constexpr bool is_count_reason(std::string_view reason) {
    return reason == YUZU_IMPRINT_COUNT_REASON_PLACEHOLDER ||
           reason == YUZU_IMPRINT_COUNT_REASON_UNREADABLE;
}
/// The two reasons a sync retracts by name: the SQL text and the constants every other file uses are one spelling.
#define YUZU_IMPRINT_REASON_ROOT_UNREADABLE "root_unreadable"
#define YUZU_IMPRINT_REASON_PLAN_PARTIAL "plan_partial"
static_assert(std::string_view{YUZU_IMPRINT_REASON_ROOT_UNREADABLE} == kReasonRootUnreadable);
static_assert(std::string_view{YUZU_IMPRINT_REASON_PLAN_PARTIAL} == kReasonPlanPartial);
} // namespace

std::expected<FencedSettings, std::string> ImprintDb::fenced_settings() {
    const StoreCall call{*this};
    if (!call)
        return std::unexpected(call.refusal());
    return fenced_read_locked();
}

std::expected<FencedSettings, std::string> ImprintDb::fenced_read_locked() {
    auto settings = settings_locked();
    if (!settings)
        return std::unexpected(std::move(settings.error()));
    auto generation = read_int(db_.get(), "settings_generation");
    if (!generation)
        return std::unexpected(std::move(generation.error()));
    WriteFence fence{canonical_text(settings->excluded_dirs), *generation};
    return FencedSettings{std::move(*settings), std::move(fence)};
}

std::expected<Settings, std::string> ImprintDb::settings_locked() {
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
    auto dirs = read_config(db_.get(), "excluded_dirs");
    if (!dirs)
        return std::unexpected(std::move(dirs.error()));
    auto parsed = parse_excluded_dirs(*dirs);
    if (!parsed)
        return std::unexpected(std::format("config excluded_dirs: {}", parsed.error()));
    s.excluded_dirs = std::move(*parsed);
    s.enabled = *enabled;
    s.tags_enabled = *tags;
    s.budget_bytes = *budget;
    s.free_disk_floor_bytes = *floor;
    return s;
}

std::expected<Settings, std::string> ImprintDb::update_settings(const SettingsChange& change) {
    const StoreCall call{*this};
    if (!call)
        return std::unexpected(call.refusal());
    if (!change.any())
        return settings_locked();
    // BEGIN IMMEDIATE: the writes and the read that answers for them are one unit, and another
    // writer waits for it.
    auto txn = Txn::begin(db_.get());
    if (!txn)
        return std::unexpected(std::move(txn.error()));
    auto stmt = prepare(db_.get(), "INSERT OR REPLACE INTO config(key, value) VALUES (?1, ?2)");
    if (!stmt)
        return std::unexpected(std::move(stmt.error()));
    std::vector<std::pair<const char*, std::string>> rows;
    if (change.enabled)
        rows.emplace_back("enabled", *change.enabled ? "1" : "0");
    if (change.tags_enabled)
        rows.emplace_back("tags_enabled", *change.tags_enabled ? "1" : "0");
    if (change.budget_bytes)
        rows.emplace_back("budget_bytes", std::to_string(*change.budget_bytes));
    if (change.free_disk_floor_bytes)
        rows.emplace_back("free_disk_floor_bytes", std::to_string(*change.free_disk_floor_bytes));
    if (change.excluded_dirs) {
        // Kept only as a list the parser accepts, in its one spelling.
        auto dirs = parse_excluded_dirs(canonical_text(*change.excluded_dirs));
        if (!dirs)
            return std::unexpected(std::format("excluded_dirs: {}", dirs.error()));
        rows.emplace_back("excluded_dirs", canonical_text(*dirs));
    }
    auto generation = read_int(db_.get(), "settings_generation");
    if (!generation)
        return std::unexpected(std::move(generation.error()));
    rows.emplace_back("settings_generation", std::to_string(*generation + 1));
    for (const auto& [key, value] : rows) {
        sqlite3_reset(stmt->get());
        if (!bind_all(stmt->get(), std::string_view{key}, std::string_view{value}) ||
            sqlite3_step(stmt->get()) != SQLITE_DONE) {
            return std::unexpected(std::format("config {}: {}", key, sqlite3_errmsg(db_.get())));
        }
    }
    auto stored = settings_locked();
    if (!stored)
        return std::unexpected(std::move(stored.error())); // the transaction rolls back: nothing is kept
    if (auto c = txn->commit(); !c)
        return std::unexpected(std::move(c.error()));
    return *stored;
}

namespace {

std::optional<std::string> column_text(sqlite3_stmt* stmt, int col) {
    const auto* t = sqlite3_column_text(stmt, col);
    if (!t)
        return std::nullopt;
    return std::string{reinterpret_cast<const char*>(t), static_cast<std::size_t>(sqlite3_column_bytes(stmt, col))};
}

std::expected<VolumeRecord, std::string> volume_from_row(sqlite3_stmt* stmt) {
    VolumeRecord v;
    v.volume_id = sqlite3_column_int64(stmt, 0);
    v.volume_key = column_text(stmt, 1).value_or("");
    v.mount_path = column_text(stmt, 2).value_or("");
    v.fs_type = column_text(stmt, 3).value_or("");
    v.tag_capable = sqlite3_column_int64(stmt, 4) != 0;
    const auto state = parse_volume_state(column_text(stmt, 5).value_or(""));
    if (!state)
        return std::unexpected(std::format("volume {} holds an unknown state", v.volume_id));
    v.state = *state;
    v.identity_established = sqlite3_column_int64(stmt, 6) != 0;
    v.notify_position_set = sqlite3_column_int64(stmt, 7) != 0;
    v.coverage_generation = sqlite3_column_int64(stmt, 8);
    v.last_reconcile_at = sqlite3_column_int64(stmt, 9);
    v.state_changed_at = sqlite3_column_int64(stmt, 10);
    v.tag_writes = sqlite3_column_int64(stmt, 11);
    v.tag_hits = sqlite3_column_int64(stmt, 12);
    v.tag_misses = sqlite3_column_int64(stmt, 13);
    v.tag_refusals = sqlite3_column_int64(stmt, 14);
    if (const auto* blob = sqlite3_column_blob(stmt, 15))
        v.notify_position.assign(static_cast<const char*>(blob), static_cast<std::size_t>(sqlite3_column_bytes(stmt, 15)));
    return v;
}

} // namespace

std::optional<VolumeState> parse_volume_state(std::string_view text) noexcept {
    for (const auto state : {VolumeState::building, VolumeState::current, VolumeState::reconciling,
                             VolumeState::capped, VolumeState::unsupported, VolumeState::detached}) {
        if (text == to_string(state))
            return state;
    }
    return std::nullopt;
}

std::expected<int64_t, std::string> ImprintDb::upsert_volume(std::string_view volume_key,
                                                             std::string_view mount_path,
                                                             std::string_view fs_type,
                                                             bool tag_capable, int64_t now) {
    const StoreCall call{*this};
    if (!call)
        return std::unexpected(call.refusal());
    return upsert_volume_locked(volume_key, mount_path, fs_type, tag_capable, now);
}

std::expected<int64_t, std::string> ImprintDb::upsert_volume_locked(std::string_view volume_key,
                                                                    std::string_view mount_path,
                                                                    std::string_view fs_type,
                                                                    bool tag_capable, int64_t now) {
    // A new volume starts `building`; a known one keeps its state and only refreshes what the
    // operating system reports about it. RETURNING answers the row id of either case.
    auto stmt = prepare(
        db_.get(),
        "INSERT INTO volumes(volume_key, mount_path, fs_type, tag_capable, state, state_changed_at) "
        "VALUES (?1, ?2, ?3, ?4, 'building', ?5) "
        "ON CONFLICT(volume_key) DO UPDATE SET mount_path = excluded.mount_path, "
        "fs_type = excluded.fs_type, tag_capable = excluded.tag_capable "
        "RETURNING volume_id");
    if (!stmt)
        return std::unexpected(std::move(stmt.error()));
    if (!bind_all(stmt->get(), volume_key, mount_path, fs_type, int64_t{tag_capable ? 1 : 0}, now))
        return std::unexpected(std::format("upsert volume: bind: {}", sqlite3_errmsg(db_.get())));
    if (sqlite3_step(stmt->get()) != SQLITE_ROW)
        return std::unexpected(std::format("upsert volume: {}", sqlite3_errmsg(db_.get())));
    const int64_t id = sqlite3_column_int64(stmt->get(), 0);
    if (sqlite3_step(stmt->get()) != SQLITE_DONE) // RETURNING completes on the last step
        return std::unexpected(std::format("upsert volume: {}", sqlite3_errmsg(db_.get())));
    return id;
}

std::expected<void, std::string> ImprintDb::set_volume_state(int64_t volume_id, VolumeState state,
                                                             int64_t now) {
    const StoreCall call{*this};
    if (!call)
        return std::unexpected(call.refusal());
    return set_volume_state_locked(volume_id, state, now);
}

std::expected<void, std::string> ImprintDb::set_volume_state_locked(int64_t volume_id,
                                                                    VolumeState state, int64_t now) {
    auto stmt = prepare(db_.get(), "UPDATE volumes SET state = ?2, state_changed_at = ?3 "
                                   "WHERE volume_id = ?1 RETURNING volume_id");
    if (!stmt)
        return std::unexpected(std::move(stmt.error()));
    if (!bind_all(stmt->get(), volume_id, std::string_view{to_string(state)}, now))
        return std::unexpected(std::format("set volume state: bind: {}", sqlite3_errmsg(db_.get())));
    const int rc = sqlite3_step(stmt->get());
    if (rc == SQLITE_DONE)
        return std::unexpected(std::format("volume {} does not exist", volume_id));
    if (rc != SQLITE_ROW || sqlite3_step(stmt->get()) != SQLITE_DONE)
        return std::unexpected(std::format("set volume state: {}", sqlite3_errmsg(db_.get())));
    return {};
}

std::expected<VolumeRecord, std::string> ImprintDb::volume(int64_t volume_id) {
    const StoreCall call{*this};
    if (!call)
        return std::unexpected(call.refusal());
    return volume_locked(volume_id);
}

std::expected<std::vector<VolumeRecord>, std::string> ImprintDb::volumes() {
    const StoreCall call{*this};
    if (!call)
        return std::unexpected(call.refusal());
    return volumes_locked();
}

std::expected<std::vector<VolumeRecord>, std::string> ImprintDb::volumes_locked() {
    auto stmt = prepare(db_.get(),
                        "SELECT volume_id, volume_key, mount_path, fs_type, tag_capable, state, "
                        "identity_established, notify_position_set, coverage_generation, "
                        "last_reconcile_at, state_changed_at, tag_writes, tag_hits, tag_misses, tag_refusals, notify_position "
                        "FROM volumes ORDER BY volume_id");
    if (!stmt)
        return std::unexpected(std::move(stmt.error()));
    std::vector<VolumeRecord> out;
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(stmt->get())) == SQLITE_ROW) {
        auto row = volume_from_row(stmt->get());
        if (!row)
            return std::unexpected(std::move(row.error()));
        out.push_back(std::move(*row));
    }
    if (rc != SQLITE_DONE)
        return std::unexpected(std::format("volumes: {}", sqlite3_errmsg(db_.get())));
    return out;
}

std::expected<std::optional<VolumeRecord>, std::string> ImprintDb::find_volume_locked(std::string_view volume_key) {
    auto stmt = prepare(db_.get(),
                        "SELECT volume_id, volume_key, mount_path, fs_type, tag_capable, state, "
                        "identity_established, notify_position_set, coverage_generation, "
                        "last_reconcile_at, state_changed_at, tag_writes, tag_hits, tag_misses, tag_refusals, notify_position "
                        "FROM volumes WHERE volume_key = ?1");
    if (!stmt)
        return std::unexpected(std::move(stmt.error()));
    if (!bind_all(stmt->get(), volume_key))
        return std::unexpected(std::format("find volume: bind: {}", sqlite3_errmsg(db_.get())));
    const int rc = sqlite3_step(stmt->get());
    if (rc == SQLITE_DONE)
        return std::optional<VolumeRecord>{};
    if (rc != SQLITE_ROW)
        return std::unexpected(std::format("find volume: {}", sqlite3_errmsg(db_.get())));
    auto row = volume_from_row(stmt->get());
    if (!row)
        return std::unexpected(std::move(row.error()));
    return std::optional<VolumeRecord>{std::move(*row)};
}

std::expected<std::optional<int64_t>, std::string> ImprintDb::root_dir(int64_t volume_id) {
    const StoreCall call{*this};
    if (!call)
        return std::unexpected(call.refusal());
    auto stmt = prepare(db_.get(), "SELECT dir_row FROM dirs WHERE volume_id = ?1 AND parent_dir_row IS NULL");
    if (!stmt)
        return std::unexpected(std::move(stmt.error()));
    if (!bind_all(stmt->get(), volume_id))
        return std::unexpected(std::format("root dir: bind: {}", sqlite3_errmsg(db_.get())));
    const int rc = sqlite3_step(stmt->get());
    if (rc == SQLITE_DONE)
        return std::optional<int64_t>{};
    if (rc != SQLITE_ROW)
        return std::unexpected(std::format("root dir: {}", sqlite3_errmsg(db_.get())));
    return std::optional<int64_t>{sqlite3_column_int64(stmt->get(), 0)};
}

std::expected<VolumeRecord, std::string> ImprintDb::volume_locked(int64_t volume_id) {
    auto stmt = prepare(db_.get(),
                        "SELECT volume_id, volume_key, mount_path, fs_type, tag_capable, state, "
                        "identity_established, notify_position_set, coverage_generation, "
                        "last_reconcile_at, state_changed_at, tag_writes, tag_hits, tag_misses, tag_refusals, notify_position "
                        "FROM volumes WHERE volume_id = ?1");
    if (!stmt)
        return std::unexpected(std::move(stmt.error()));
    if (!bind_all(stmt->get(), volume_id))
        return std::unexpected(std::format("volume: bind: {}", sqlite3_errmsg(db_.get())));
    const int rc = sqlite3_step(stmt->get());
    if (rc == SQLITE_DONE)
        return std::unexpected(std::format("volume {} does not exist", volume_id));
    if (rc != SQLITE_ROW)
        return std::unexpected(std::format("volume: {}", sqlite3_errmsg(db_.get())));
    return volume_from_row(stmt->get());
}

std::expected<std::optional<BaselineProgress>, std::string> ImprintDb::progress(int64_t volume_id) {
    const StoreCall call{*this};
    if (!call)
        return std::unexpected(call.refusal());
    auto stmt = prepare(db_.get(), "SELECT phase, walk_cursor, policy, volume_identity, stalls, "
                                   "updated_at, pass, idle_slices FROM baseline_progress WHERE volume_id = ?1");
    if (!stmt)
        return std::unexpected(std::move(stmt.error()));
    if (!bind_all(stmt->get(), volume_id))
        return std::unexpected(std::format("progress: bind: {}", sqlite3_errmsg(db_.get())));
    const int rc = sqlite3_step(stmt->get());
    if (rc == SQLITE_DONE)
        return std::optional<BaselineProgress>{};
    if (rc != SQLITE_ROW)
        return std::unexpected(std::format("progress: {}", sqlite3_errmsg(db_.get())));
    BaselineProgress out;
    const auto phase = column_text(stmt->get(), 0).value_or("");
    if (phase == "enumerating")
        out.phase = BaselinePhase::enumerating;
    else if (phase == "enumerated")
        out.phase = BaselinePhase::enumerated;
    else
        return std::unexpected(std::format("volume {} holds an unknown baseline phase", volume_id));
    out.walk_cursor = column_text(stmt->get(), 1).value_or("");
    out.policy = column_text(stmt->get(), 2).value_or("");
    out.volume_identity = column_text(stmt->get(), 3).value_or("");
    out.stalls = sqlite3_column_int64(stmt->get(), 4);
    out.updated_at = sqlite3_column_int64(stmt->get(), 5);
    out.pass = sqlite3_column_int64(stmt->get(), 6);
    out.idle_slices = sqlite3_column_int64(stmt->get(), 7);
    return std::optional<BaselineProgress>{std::move(out)};
}

namespace {

/// The pending-file columns of one row of a selection that reads them in kPendingBatchSql's order.
std::expected<PendingFile, std::string> pending_row_of(sqlite3_stmt* stmt) {
    PendingFile f;
    f.file_row = sqlite3_column_int64(stmt, 0);
    f.volume_id = sqlite3_column_int64(stmt, 1);
    if (sqlite3_column_bytes(stmt, 2) != static_cast<int>(f.file_id.size()))
        return std::unexpected(std::format("file {} holds a file id that is not 16 bytes", f.file_row));
    std::memcpy(f.file_id.data(), sqlite3_column_blob(stmt, 2), f.file_id.size());
    f.incarnation = sqlite3_column_int64(stmt, 3);
    f.incarnation_known = sqlite3_column_int64(stmt, 4) != 0;
    f.size = sqlite3_column_int64(stmt, 5);
    f.mtime_ns = sqlite3_column_int64(stmt, 6);
    if (const auto* blob = static_cast<const std::uint8_t*>(sqlite3_column_blob(stmt, 7)))
        f.continuity.assign(blob, blob + sqlite3_column_bytes(stmt, 7));
    return f;
}

} // namespace

std::expected<std::vector<PendingFile>, std::string>
ImprintDb::pending_batch(int64_t after_size, int64_t after_row, int64_t limit) {
    const StoreCall call{*this};
    if (!call)
        return std::unexpected(call.refusal());
    auto stmt = prepare(db_.get(), kPendingBatchSql);
    if (!stmt)
        return std::unexpected(std::move(stmt.error()));
    if (!bind_all(stmt->get(), after_size, after_row, limit))
        return std::unexpected(std::format("pending batch: bind: {}", sqlite3_errmsg(db_.get())));
    std::vector<PendingFile> out;
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(stmt->get())) == SQLITE_ROW) {
        auto f = pending_row_of(stmt->get());
        if (!f)
            return std::unexpected(std::move(f.error()));
        out.push_back(std::move(*f));
    }
    if (rc != SQLITE_DONE)
        return std::unexpected(std::format("pending batch: {}", sqlite3_errmsg(db_.get())));
    return name_pending_locked(std::move(out));
}

std::expected<std::vector<PendingFile>, std::string>
ImprintDb::pending_of_sizes(std::span<const int64_t> sizes, int64_t after_size, int64_t after_row, int64_t limit) {
    const StoreCall call{*this};
    if (!call)
        return std::unexpected(call.refusal());
    std::vector<int64_t> ordered(sizes.begin(), sizes.end());
    std::ranges::sort(ordered);
    ordered.erase(std::unique(ordered.begin(), ordered.end()), ordered.end());
    auto stmt = prepare(db_.get(), kPendingOfSizeSql);
    if (!stmt)
        return std::unexpected(std::move(stmt.error()));
    std::vector<PendingFile> out;
    for (const int64_t size : ordered) {
        if (size < after_size || static_cast<int64_t>(out.size()) >= limit)
            continue;
        sqlite3_reset(stmt->get());
        const int64_t room = limit - static_cast<int64_t>(out.size());
        if (!bind_all(stmt->get(), size, size == after_size ? after_row : int64_t{0}, room))
            return std::unexpected(std::format("pending of sizes: bind: {}", sqlite3_errmsg(db_.get())));
        int rc = SQLITE_OK;
        while ((rc = sqlite3_step(stmt->get())) == SQLITE_ROW) {
            auto f = pending_row_of(stmt->get());
            if (!f)
                return std::unexpected(std::move(f.error()));
            out.push_back(std::move(*f));
        }
        if (rc != SQLITE_DONE)
            return std::unexpected(std::format("pending of sizes: {}", sqlite3_errmsg(db_.get())));
    }
    return name_pending_locked(std::move(out));
}

std::expected<std::vector<PendingFile>, std::string>
ImprintDb::pending_of_leads(std::span<const Sha256Digest> digests, int64_t after_lead_row, int64_t limit) {
    const StoreCall call{*this};
    if (!call)
        return std::unexpected(call.refusal());
    auto stmt = prepare(db_.get(), kPendingOfLeadSql);
    if (!stmt)
        return std::unexpected(std::move(stmt.error()));
    // Each digest's rows come in file row order from its own index range; the first `limit` of all of them in that
    // order are the first `limit` of their merge.
    std::vector<PendingFile> out;
    for (const Sha256Digest& digest : digests) {
        sqlite3_reset(stmt->get());
        if (!bind_all(stmt->get(), std::span<const std::uint8_t>{digest}, after_lead_row, limit))
            return std::unexpected(std::format("pending of leads: bind: {}", sqlite3_errmsg(db_.get())));
        int rc = SQLITE_OK;
        while ((rc = sqlite3_step(stmt->get())) == SQLITE_ROW) {
            auto f = pending_row_of(stmt->get());
            if (!f)
                return std::unexpected(std::move(f.error()));
            out.push_back(std::move(*f));
        }
        if (rc != SQLITE_DONE)
            return std::unexpected(std::format("pending of leads: {}", sqlite3_errmsg(db_.get())));
    }
    std::ranges::sort(out, {}, &PendingFile::file_row);
    out.erase(std::unique(out.begin(), out.end(),
                          [](const PendingFile& a, const PendingFile& b) { return a.file_row == b.file_row; }),
              out.end());
    if (static_cast<int64_t>(out.size()) > limit)
        out.resize(static_cast<std::size_t>(limit));
    return name_pending_locked(std::move(out));
}

std::expected<std::vector<PendingFile>, std::string> ImprintDb::pending_of_rows(std::span<const int64_t> file_rows) {
    const StoreCall call{*this};
    if (!call)
        return std::unexpected(call.refusal());
    auto stmt = prepare(db_.get(), kPendingOfRowSql);
    if (!stmt)
        return std::unexpected(std::move(stmt.error()));
    std::vector<PendingFile> out;
    for (const int64_t row : file_rows) {
        sqlite3_reset(stmt->get());
        if (!bind_all(stmt->get(), row))
            return std::unexpected(std::format("pending of rows: bind: {}", sqlite3_errmsg(db_.get())));
        const int rc = sqlite3_step(stmt->get());
        if (rc == SQLITE_DONE)
            continue;
        if (rc != SQLITE_ROW)
            return std::unexpected(std::format("pending of rows: {}", sqlite3_errmsg(db_.get())));
        auto f = pending_row_of(stmt->get());
        if (!f)
            return std::unexpected(std::move(f.error()));
        out.push_back(std::move(*f));
    }
    return name_pending_locked(std::move(out));
}

std::expected<std::vector<PendingFile>, std::string> ImprintDb::name_pending_locked(std::vector<PendingFile> out) {
    // The path of each: its first name below its volume's mount.
    auto first_name = prepare(db_.get(), kFirstNameSql);
    if (!first_name)
        return std::unexpected(std::move(first_name.error()));
    std::unordered_map<int64_t, std::string> mounts;
    std::vector<PendingFile> named;
    for (auto& f : out) {
        sqlite3_reset(first_name->get());
        if (!bind_all(first_name->get(), f.file_row))
            return std::unexpected(std::format("pending name: bind: {}", sqlite3_errmsg(db_.get())));
        const int name_rc = sqlite3_step(first_name->get());
        if (name_rc == SQLITE_DONE)
            continue; // a row with no name has nothing to read
        if (name_rc != SQLITE_ROW)
            return std::unexpected(std::format("pending name: {}", sqlite3_errmsg(db_.get())));
        const int64_t dir_row = sqlite3_column_int64(first_name->get(), 0);
        const auto name = column_text(first_name->get(), 1).value_or("");
        auto mount = mounts.find(f.volume_id);
        if (mount == mounts.end()) {
            const auto volume = volume_locked(f.volume_id);
            if (!volume)
                return std::unexpected(std::move(volume.error()));
            mount = mounts.emplace(f.volume_id, volume->mount_path).first;
        }
        auto dir = dir_scope_locked(dir_row, mount->second);
        if (!dir)
            return std::unexpected(std::move(dir.error()));
        f.path = join_scope(*dir, name);
        named.push_back(std::move(f));
    }
    return named;
}

std::expected<DigestCursor, std::string> ImprintDb::digest_cursor() {
    const StoreCall call{*this};
    if (!call)
        return std::unexpected(call.refusal());
    DigestCursor out;
    using Key = std::pair<const char*, int64_t*>;
    for (const auto& [key, slot] : {Key{"digest_after_size", &out.after_size},
                                    Key{"digest_after_row", &out.after_row},
                                    Key{"digest_pass_started_at", &out.pass_started_at},
                                    Key{"digest_pass_completed_at", &out.pass_completed_at}}) {
        auto v = read_int(db_.get(), key);
        if (!v)
            return std::unexpected(std::move(v.error()));
        if (*v < 0)
            return std::unexpected(std::format("config {} is negative: {}", key, *v));
        *slot = *v;
    }
    return out;
}

std::expected<void, std::string> ImprintDb::record_coverage(int64_t volume_id,
                                                            std::string_view scope_path,
                                                            CoverageKind kind,
                                                            std::string_view reason,
                                                            int64_t entries, int64_t now, int64_t pass) {
    return in_write_txn([&] {
        return record_coverage_locked(volume_id, scope_path, kind, reason, entries, now, pass);
    });
}

std::expected<void, std::string>
ImprintDb::record_coverage_locked(int64_t volume_id, std::string_view scope_path, CoverageKind kind,
                                  std::string_view reason, int64_t entries, int64_t now, int64_t pass) {
    // A counted row says how many entries a walk could not take, so it needs at least one. Every other
    // row, the scope-level gaps (position_lost, directory_replaced, walk_stalled, volume_replaced,
    // coverage_full, notify_gap) and the first evicted row of a merge among them, is written with 0 on purpose:
    // there the count is "not known", and the row's existence is the fact.
    if (is_count_reason(reason) && entries <= 0) {
        return std::unexpected(
            std::format("record coverage: a '{}' row counts at least one entry, not {}", reason, entries));
    }
    auto stmt = prepare(
        db_.get(),
        "INSERT INTO coverage(volume_id, scope_path, kind, reason, entries, recorded_at, pass) "
        "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) "
        // A count adds up over the slices of one pass and is replaced by the next pass's; every other row is
        // replaced. A standing row (pass 0, written by the policy or the plan) is never taken over by a pass.
        "ON CONFLICT(volume_id, scope_path, kind, reason) DO UPDATE SET "
        "entries = CASE WHEN excluded.reason IN " YUZU_IMPRINT_COUNT_REASONS
        " AND coverage.pass = excluded.pass THEN coverage.entries + excluded.entries ELSE excluded.entries END, "
        "recorded_at = excluded.recorded_at, pass = excluded.pass "
        "WHERE coverage.pass <> 0 OR excluded.pass = 0");
    if (!stmt)
        return std::unexpected(std::move(stmt.error()));
    if (!bind_all(stmt->get(), volume_id, scope_path, std::string_view{to_string(kind)}, reason,
                  entries, now, pass))
        return std::unexpected(std::format("record coverage: bind: {}", sqlite3_errmsg(db_.get())));
    if (sqlite3_step(stmt->get()) != SQLITE_DONE)
        return std::unexpected(std::format("record coverage: {}", sqlite3_errmsg(db_.get())));
    return {};
}

std::expected<std::vector<CoverageRow>, std::string> ImprintDb::coverage(int64_t volume_id) {
    const StoreCall call{*this};
    if (!call)
        return std::unexpected(call.refusal());
    return coverage_locked(volume_id);
}

std::expected<std::vector<CoverageRow>, std::string> ImprintDb::coverage_locked(int64_t volume_id) {
    auto stmt = prepare(db_.get(), "SELECT scope_path, kind, reason, entries, recorded_at, pass FROM "
                                   "coverage WHERE volume_id = ?1 ORDER BY scope_path, kind, reason");
    if (!stmt)
        return std::unexpected(std::move(stmt.error()));
    if (!bind_all(stmt->get(), volume_id))
        return std::unexpected(std::format("coverage: bind: {}", sqlite3_errmsg(db_.get())));
    std::vector<CoverageRow> rows;
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(stmt->get())) == SQLITE_ROW) {
        CoverageRow r;
        r.scope_path = column_text(stmt->get(), 0).value_or("");
        r.kind = column_text(stmt->get(), 1).value_or("");
        r.reason = column_text(stmt->get(), 2).value_or("");
        r.entries = sqlite3_column_int64(stmt->get(), 3);
        r.recorded_at = sqlite3_column_int64(stmt->get(), 4);
        r.pass = sqlite3_column_int64(stmt->get(), 5);
        rows.push_back(std::move(r));
    }
    if (rc != SQLITE_DONE)
        return std::unexpected(std::format("coverage: {}", sqlite3_errmsg(db_.get())));
    return rows;
}

std::expected<int64_t, std::string> ImprintDb::ensure_dir(int64_t volume_id,
                                                          std::optional<int64_t> parent_dir_row,
                                                          std::string_view name, int64_t depth,
                                                          int64_t newest_change_at) {
    return in_write_txn(
        [&] { return ensure_dir_locked(volume_id, parent_dir_row, name, depth, newest_change_at); });
}

std::expected<int64_t, std::string>
ImprintDb::ensure_dir_locked(int64_t volume_id, std::optional<int64_t> parent_dir_row,
                             std::string_view name, int64_t depth, int64_t newest_change_at) {
    // `IS`, not `=`: a NULL parent (the volume root) never equals itself in the UNIQUE index, so
    // the lookup is what keeps one root row per volume. A directory already as new as the
    // sighting is read and left as it is.
    auto found = prepare(db_.get(), "SELECT dir_row, newest_change_at FROM dirs WHERE volume_id = ?1 "
                                    "AND parent_dir_row IS ?2 AND name = ?3");
    if (!found)
        return std::unexpected(std::move(found.error()));
    if (!bind_all(found->get(), volume_id, parent_dir_row, name))
        return std::unexpected(std::format("ensure dir: bind: {}", sqlite3_errmsg(db_.get())));
    int64_t dir_row = 0;
    int rc = sqlite3_step(found->get());
    if (rc == SQLITE_ROW) {
        dir_row = sqlite3_column_int64(found->get(), 0);
        const int64_t newest = sqlite3_column_int64(found->get(), 1);
        rc = sqlite3_step(found->get());
        if (rc == SQLITE_DONE && newest < newest_change_at) {
            auto raise = prepare(db_.get(), "UPDATE dirs SET newest_change_at = ?2 WHERE dir_row = ?1");
            if (!raise)
                return std::unexpected(std::move(raise.error()));
            if (!bind_all(raise->get(), dir_row, newest_change_at) || sqlite3_step(raise->get()) != SQLITE_DONE)
                return std::unexpected(std::format("ensure dir: {}", sqlite3_errmsg(db_.get())));
        }
    } else if (rc == SQLITE_DONE) {
        auto ins = prepare(db_.get(), "INSERT INTO dirs(volume_id, parent_dir_row, name, depth, "
                                      "newest_change_at) VALUES (?1, ?2, ?3, ?4, ?5) RETURNING dir_row");
        if (!ins)
            return std::unexpected(std::move(ins.error()));
        if (!bind_all(ins->get(), volume_id, parent_dir_row, name, depth, newest_change_at))
            return std::unexpected(std::format("ensure dir: bind: {}", sqlite3_errmsg(db_.get())));
        if (sqlite3_step(ins->get()) != SQLITE_ROW)
            return std::unexpected(std::format("ensure dir: {}", sqlite3_errmsg(db_.get())));
        dir_row = sqlite3_column_int64(ins->get(), 0);
        rc = sqlite3_step(ins->get());
    }
    if (rc != SQLITE_DONE)
        return std::unexpected(std::format("ensure dir: {}", sqlite3_errmsg(db_.get())));
    return dir_row;
}

namespace {

/// The rows `stmt` answers, each as its first two integer columns, with `args` bound to ?1, ?2, ...
template <class... A>
std::expected<std::vector<std::pair<int64_t, int64_t>>, std::string>
pairs_of(sqlite3* db, sqlite3_stmt* stmt, const A&... args) {
    if (!bind_all(stmt, args...))
        return std::unexpected(std::format("select: bind: {}", sqlite3_errmsg(db)));
    std::vector<std::pair<int64_t, int64_t>> rows;
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW)
        rows.emplace_back(sqlite3_column_int64(stmt, 0), sqlite3_column_int64(stmt, 1));
    if (rc != SQLITE_DONE)
        return std::unexpected(std::format("select: {}", sqlite3_errmsg(db)));
    return rows;
}

/// The rows `sql` selects, each as its first two integer columns, with `args` bound to ?1, ?2, ...
template <class... A>
std::expected<std::vector<std::pair<int64_t, int64_t>>, std::string>
select_pairs(sqlite3* db, const char* sql, const A&... args) {
    auto stmt = prepare(db, sql);
    if (!stmt)
        return std::unexpected(std::move(stmt.error()));
    return pairs_of(db, stmt->get(), args...);
}

/// Runs the write statement `stmt` that answers no row.
template <class... A>
std::expected<void, std::string> step_write(sqlite3* db, sqlite3_stmt* stmt, const char* sql, const A&... args) {
    if (!bind_all(stmt, args...) || sqlite3_step(stmt) != SQLITE_DONE)
        return std::unexpected(std::format("{}: {}", sql, sqlite3_errmsg(db)));
    return {};
}

/// Runs one write statement that answers no row.
template <class... A>
std::expected<void, std::string> run_write(sqlite3* db, const char* sql, const A&... args) {
    auto stmt = prepare(db, sql);
    if (!stmt)
        return std::unexpected(std::move(stmt.error()));
    return step_write(db, stmt->get(), sql, args...);
}

/// A walk that starts again from the root throws the earlier walk away: every row a pass wrote (the counts among
/// them) and the last clean pass that walk earned go, and nothing of it stands for the tree it will list. Standing
/// rows (pass 0), written by the policy or the plan, stay.
std::expected<void, std::string> drop_walk_state(sqlite3* db, int64_t volume_id) {
    if (auto r = run_write(db, "DELETE FROM coverage WHERE volume_id = ?1 AND pass > 0", volume_id); !r)
        return r;
    return run_write(db, "UPDATE volumes SET coverage_generation = 0 WHERE volume_id = ?1", volume_id);
}

} // namespace

std::expected<VolumeFacts, std::string> ImprintDb::volume_facts_locked(int64_t volume_id,
                                                                       std::optional<bool> cap_holds) {
    const auto record = volume_locked(volume_id);
    if (!record)
        return std::unexpected(std::move(record.error()));
    VolumeFacts f;
    f.state = record->state;
    f.coverage_generation = record->coverage_generation;
    f.capped = cap_holds.value_or(record->state == VolumeState::capped);
    // No progress row: the volume was added and its baseline has not begun.
    const auto progress = select_pairs(
        db_.get(), "SELECT pass, phase = 'enumerating' FROM baseline_progress WHERE volume_id = ?1", volume_id);
    if (!progress)
        return std::unexpected(std::move(progress.error()));
    if (!progress->empty()) {
        f.pass = progress->front().first;
        f.walking = progress->front().second != 0;
    }
    const auto doomed = select_pairs(db_.get(), "SELECT count(*), 0 FROM dirs WHERE volume_id = ?1 AND doomed = 1",
                                     volume_id);
    if (!doomed)
        return std::unexpected(std::move(doomed.error()));
    f.doomed_dirs = doomed->front().first;
    // A row is a scope the volume does not vouch for. A row of an earlier pass is retired when the current pass ends
    // (and a walk that starts again drops every pass's rows at once: `drop_walk_state`), so the rows counted are
    // the standing ones, this walk's and, until this pass ends, the previous pass's.
    const auto rows = select_pairs(
        db_.get(),
        "SELECT CASE kind WHEN 'gap' THEN 0 WHEN 'failed' THEN 1 WHEN 'evicted' THEN 2 ELSE 3 END, count(*) "
        "FROM coverage WHERE volume_id = ?1 AND kind <> 'excluded' GROUP BY 1",
        volume_id);
    if (!rows)
        return std::unexpected(std::move(rows.error()));
    for (const auto& [kind, count] : *rows) {
        (kind == 0 ? f.gaps : kind == 1 ? f.failed : kind == 2 ? f.evicted : f.unadmitted) = count;
    }
    return f;
}

std::expected<VolumeFacts, std::string> ImprintDb::settle_volume_locked(int64_t volume_id, int64_t now,
                                                                        std::optional<bool> cap_holds) {
    auto facts = volume_facts_locked(volume_id, cap_holds);
    if (!facts)
        return facts;
    const VolumeState state = volume_state_after(*facts);
    if (state != facts->state) {
        if (auto r = set_volume_state_locked(volume_id, state, now); !r)
            return std::unexpected(std::move(r.error()));
    }
    const int64_t generation = coverage_generation_after(*facts);
    if (generation != facts->coverage_generation) {
        if (auto r = run_write(db_.get(), "UPDATE volumes SET coverage_generation = ?2 WHERE volume_id = ?1",
                               volume_id, generation);
            !r)
            return std::unexpected(std::move(r.error()));
    }
    return facts;
}

std::expected<VolumeFacts, std::string> ImprintDb::volume_facts(int64_t volume_id) {
    const StoreCall call{*this};
    if (!call)
        return std::unexpected(call.refusal());
    return volume_facts_locked(volume_id);
}

std::expected<std::optional<VolumeFacts>, std::string>
ImprintDb::settle_volume_state(const WriteFence& fence, int64_t volume_id, int64_t now) {
    return in_write_txn([&]() -> std::expected<std::optional<VolumeFacts>, std::string> {
        const auto holds = fence_holds_locked(fence);
        if (!holds)
            return std::unexpected(std::move(holds.error()));
        if (!*holds)
            return std::optional<VolumeFacts>{};
        auto facts = settle_volume_locked(volume_id, now);
        if (!facts)
            return std::unexpected(std::move(facts.error()));
        return std::optional<VolumeFacts>{*facts};
    });
}

std::expected<DeviceFacts, std::string> ImprintDb::device_facts() {
    const StoreCall call{*this};
    if (!call)
        return std::unexpected(call.refusal());
    return device_facts_locked();
}

std::expected<DeviceFacts, std::string> ImprintDb::device_facts_locked() {
    DeviceFacts facts;
    const auto stored = volumes_locked();
    if (!stored)
        return std::unexpected(stored.error());
    for (const VolumeRecord& v : *stored) {
        facts.add_volume(v.state);
        // A volume the index does not walk is the reason it reads so; its rows are not counted again.
        if (v.state == VolumeState::unsupported || v.state == VolumeState::detached)
            continue;
        const auto rows = coverage_locked(v.volume_id);
        if (!rows)
            return std::unexpected(rows.error());
        for (const CoverageRow& row : *rows) {
            for (const auto kind : {CoverageKind::excluded, CoverageKind::evicted, CoverageKind::unadmitted,
                                    CoverageKind::gap, CoverageKind::failed}) {
                if (row.kind == to_string(kind))
                    facts.add(reason_of(kind, row.reason), std::max<int64_t>(row.entries, 1));
            }
        }
    }
    const auto pending = select_pairs(db_.get(), "SELECT count(*), 0 FROM files WHERE hash_state = 'pending'");
    // The list is the one the partial index `files_left_out` holds, so the scan reads that index alone.
    const auto left_out = prepare(db_.get(),
                                  "SELECT hash_state, count(*) FROM files "
                                  "WHERE hash_state IN ('unreadable', 'unstable', 'skipped') GROUP BY hash_state");
    if (!pending)
        return std::unexpected(pending.error());
    if (!left_out)
        return std::unexpected(left_out.error());
    facts.add(Reason::pending, pending->front().first);
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(left_out->get())) == SQLITE_ROW) {
        const auto* state = reinterpret_cast<const char*>(sqlite3_column_text(left_out->get(), 0));
        if (const auto reason = reason_of_hash_state(state != nullptr ? state : ""))
            facts.add(*reason, sqlite3_column_int64(left_out->get(), 1));
    }
    if (rc != SQLITE_DONE)
        return std::unexpected(std::format("device facts: {}", sqlite3_errmsg(db_.get())));
    return facts;
}

std::expected<std::vector<DigestMatch>, std::string>
ImprintDb::digest_matches_locked(const Sha256Digest& digest, std::size_t limit, const AnswerRead& read,
                                 const std::map<int64_t, std::string>& mounts) {
    // Only a file the store holds as hashed matches: a row that is pending, unreadable, unstable or skipped keeps
    // no digest it can be asked about. The partial index files_by_sha256 serves the lookup, and the rows come in
    // (file row, path row) order.
    auto stmt = prepare(db_.get(), kDigestMatchSql);
    if (!stmt)
        return std::unexpected(std::move(stmt.error()));
    if (!bind_all(stmt->get(), std::span<const std::uint8_t>{digest}, static_cast<int64_t>(limit), read.after_file,
                  read.after_path))
        return std::unexpected(std::format("digest matches: bind: {}", sqlite3_errmsg(db_.get())));
    std::vector<DigestMatch> out;
    std::vector<std::pair<int64_t, std::string>> names; // each match's directory row and name
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(stmt->get())) == SQLITE_ROW) {
        DigestMatch m;
        m.digest = digest;
        m.file_row = sqlite3_column_int64(stmt->get(), 0);
        m.path_row = sqlite3_column_int64(stmt->get(), 1);
        m.size = sqlite3_column_int64(stmt->get(), 2);
        m.hashed_at = sqlite3_column_int64(stmt->get(), 3);
        m.volume_id = sqlite3_column_int64(stmt->get(), 4);
        names.emplace_back(sqlite3_column_int64(stmt->get(), 5), column_text(stmt->get(), 6).value_or(""));
        out.push_back(std::move(m));
    }
    if (rc != SQLITE_DONE)
        return std::unexpected(std::format("digest matches: {}", sqlite3_errmsg(db_.get())));
    for (std::size_t i = 0; i < out.size(); ++i) {
        const auto mount = mounts.find(out[i].volume_id);
        if (mount == mounts.end())
            return std::unexpected(std::format("file {} names a volume the store does not hold", out[i].file_row));
        auto dir = dir_scope_locked(names[i].first, mount->second);
        if (!dir)
            return std::unexpected(std::move(dir.error()));
        out[i].path = join_scope(*dir, names[i].second);
    }
    return out;
}

std::expected<VolumeRemainder, std::string> ImprintDb::volume_remainder_locked(int64_t volume_id) {
    VolumeRemainder out;
    auto count = prepare(db_.get(), "SELECT count(*) FROM coverage WHERE volume_id = ?1");
    if (!count)
        return std::unexpected(std::move(count.error()));
    if (!bind_all(count->get(), volume_id) || sqlite3_step(count->get()) != SQLITE_ROW)
        return std::unexpected(std::format("coverage count: {}", sqlite3_errmsg(db_.get())));
    out.total = sqlite3_column_int64(count->get(), 0);
    // One past what an answer can state, so it can tell the volume holds more.
    auto stmt = prepare(db_.get(), "SELECT scope_path, kind, reason, entries, recorded_at, pass FROM coverage "
                                   "WHERE volume_id = ?1 ORDER BY scope_path, kind, reason LIMIT ?2");
    if (!stmt)
        return std::unexpected(std::move(stmt.error()));
    if (!bind_all(stmt->get(), volume_id, static_cast<int64_t>(kStoredRemainderRows)))
        return std::unexpected(std::format("coverage: bind: {}", sqlite3_errmsg(db_.get())));
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(stmt->get())) == SQLITE_ROW) {
        CoverageRow r;
        r.scope_path = column_text(stmt->get(), 0).value_or("");
        r.kind = column_text(stmt->get(), 1).value_or("");
        r.reason = column_text(stmt->get(), 2).value_or("");
        r.entries = sqlite3_column_int64(stmt->get(), 3);
        r.recorded_at = sqlite3_column_int64(stmt->get(), 4);
        r.pass = sqlite3_column_int64(stmt->get(), 5);
        out.rows.push_back(std::move(r));
    }
    if (rc != SQLITE_DONE)
        return std::unexpected(std::format("coverage: {}", sqlite3_errmsg(db_.get())));
    return out;
}

std::expected<AnswerSnapshot, std::string> ImprintDb::answer_snapshot(std::span<const Sha256Digest> digests,
                                                                      const AnswerRead& read) {
    const StoreCall call{*this};
    if (!call)
        return std::unexpected(call.refusal());
    AnswerSnapshot snap;
    auto fenced = fenced_read_locked();
    if (!fenced)
        return std::unexpected(std::move(fenced.error()));
    snap.settings = std::move(fenced->settings);
    snap.fence = std::move(fenced->fence);
    auto volumes = volumes_locked();
    if (!volumes)
        return std::unexpected(std::move(volumes.error()));
    snap.volumes = std::move(*volumes);
    std::map<int64_t, std::string> mounts;
    for (const VolumeRecord& v : snap.volumes) {
        mounts.emplace(v.volume_id, v.mount_path);
        VolumeRemainder remainder;
        if (v.state == VolumeState::current || v.state == VolumeState::capped) {
            auto rows = volume_remainder_locked(v.volume_id);
            if (!rows)
                return std::unexpected(std::move(rows.error()));
            remainder = std::move(*rows);
        }
        snap.remainders.push_back(std::move(remainder));
    }
    auto facts = device_facts_locked();
    if (!facts)
        return std::unexpected(std::move(facts.error()));
    snap.facts = *facts;
    if (read.seen_exclusions) {
        auto stmt = prepare(db_.get(), "SELECT DISTINCT scope_path FROM coverage WHERE kind = 'excluded' "
                                       "AND reason = ?1 ORDER BY scope_path");
        if (!stmt)
            return std::unexpected(std::move(stmt.error()));
        if (!bind_all(stmt->get(), kReasonOperator))
            return std::unexpected(std::format("seen exclusions: bind: {}", sqlite3_errmsg(db_.get())));
        int rc = SQLITE_OK;
        while ((rc = sqlite3_step(stmt->get())) == SQLITE_ROW)
            snap.seen_exclusions.push_back(column_text(stmt->get(), 0).value_or(""));
        if (rc != SQLITE_DONE)
            return std::unexpected(std::format("seen exclusions: {}", sqlite3_errmsg(db_.get())));
    }
    for (const Sha256Digest& digest : digests) {
        auto matches = digest_matches_locked(digest, read.quota + 1, read, mounts);
        if (!matches)
            return std::unexpected(std::move(matches.error()));
        snap.matches.push_back(std::move(*matches));
    }
    if (snap.settings.tags_enabled && !digests.empty()) {
        auto probe = prepare(db_.get(), kLeadPendingSql);
        if (!probe)
            return std::unexpected(std::move(probe.error()));
        for (const Sha256Digest& digest : digests) {
            sqlite3_reset(probe->get());
            if (!bind_all(probe->get(), std::span<const std::uint8_t>{digest}))
                return std::unexpected(std::format("leads pending: bind: {}", sqlite3_errmsg(db_.get())));
            if (sqlite3_step(probe->get()) != SQLITE_ROW)
                return std::unexpected(std::format("leads pending: {}", sqlite3_errmsg(db_.get())));
            if (sqlite3_column_int64(probe->get(), 0) != 0) {
                snap.leads_pending = true;
                break;
            }
        }
    }
    return snap;
}

/// The statements one slice's entry writes use, prepared on first use and kept for the holder's life:
/// a slice makes one and every entry of it reuses them. Keyed by the statement's text.
struct ImprintDb::SliceStmts {
    SliceStmts(sqlite3* db, std::atomic<int64_t>& prepares) : db(db), prepares(prepares) {}
    std::expected<sqlite3_stmt*, std::string> use(const char* sql) {
        auto it = cache.find(std::string_view{sql});
        if (it == cache.end()) {
            auto made = prepare(db, sql);
            if (!made)
                return std::unexpected(std::move(made.error()));
            it = cache.emplace(sql, std::move(*made)).first;
            ++prepares;
        } else {
            sqlite3_reset(it->second.get());
            sqlite3_clear_bindings(it->second.get());
        }
        return it->second.get();
    }
    template <class... A>
    std::expected<std::vector<std::pair<int64_t, int64_t>>, std::string> select(const char* sql, const A&... args) {
        auto stmt = use(sql);
        if (!stmt)
            return std::unexpected(std::move(stmt.error()));
        return pairs_of(db, *stmt, args...);
    }
    template <class... A>
    std::expected<void, std::string> write(const char* sql, const A&... args) {
        auto stmt = use(sql);
        if (!stmt)
            return std::unexpected(std::move(stmt.error()));
        return step_write(db, *stmt, sql, args...);
    }
    sqlite3* db;
    std::atomic<int64_t>& prepares;
    std::map<std::string, StmtPtr, std::less<>> cache;
};

namespace {

/// A file seen with a known incarnation replaces the row stored for it with an unknown one: the
/// unknown row takes the incarnation in place (its row and names are kept), or, when a row already
/// holds the known key, its names move to that row and it is deleted.
template <class Stmts>
std::expected<void, std::string> rekey_unknown_row(Stmts& stmts, const FileInfo& known) {
    auto unknown = stmts.select(
                                "SELECT file_row, 0 FROM files WHERE volume_id = ?1 AND file_id = ?2 "
                                "AND stream = ?3 AND incarnation_known = 0 LIMIT 1",
                                known.volume_id, known.file_id, std::string_view{known.stream});
    if (!unknown)
        return std::unexpected(std::move(unknown.error()));
    if (unknown->empty())
        return {};
    const int64_t unknown_row = unknown->front().first;
    auto holder = stmts.select(
                               "SELECT file_row, incarnation_known FROM files WHERE volume_id = ?1 "
                               "AND file_id = ?2 AND incarnation = ?3 AND stream = ?4",
                               known.volume_id, known.file_id, known.incarnation,
                               std::string_view{known.stream});
    if (!holder)
        return std::unexpected(std::move(holder.error()));
    if (holder->empty()) {
        return stmts.write("UPDATE files SET incarnation = ?2, incarnation_known = 1 "
                             "WHERE file_row = ?1",
                         unknown_row, known.incarnation);
    }
    const auto [holder_row, holder_known] = holder->front();
    if (holder_row == unknown_row || holder_known == 0) {
        // The unknown row sits at the known key's value: it only reads known from here on.
        return stmts.write("UPDATE files SET incarnation_known = 1 WHERE file_row = ?1",
                         holder_row);
    }
    if (auto r = stmts.write("UPDATE paths SET file_row = ?2 WHERE file_row = ?1", unknown_row,
                           holder_row);
        !r)
        return r;
    return stmts.write("DELETE FROM files WHERE file_row = ?1", unknown_row);
}

/// The sighting's lead as the bytes to bind; empty (bound as NULL) when its tag named none.
std::span<const std::uint8_t> lead_span(const FileInfo& f) noexcept {
    return f.lead ? std::span<const std::uint8_t>{*f.lead} : std::span<const std::uint8_t>{};
}

} // namespace

std::expected<int64_t, std::string> ImprintDb::put_file(const FileInfo& f) {
    return in_write_txn([&] {
        SliceStmts stmts{db_.get(), slice_prepares_};
        return put_file_locked(f, stmts);
    });
}

std::expected<FileInfo, std::string> ImprintDb::resolve_sighting_locked(const FileInfo& f, SliceStmts& stmts) {
    FileInfo seen = f;
    if (!seen.incarnation_known) {
        // A sighting with no incarnation of a file that has exactly one known row is that row.
        auto known = stmts.select("SELECT file_row, incarnation FROM files WHERE volume_id = ?1 AND "
                                  "file_id = ?2 AND stream = ?3 AND incarnation_known = 1 LIMIT 2",
                                  f.volume_id, f.file_id, std::string_view{f.stream});
        if (!known)
            return std::unexpected(std::move(known.error()));
        if (known->size() == 1) {
            seen.incarnation = known->front().second;
            seen.incarnation_known = true;
        }
    }
    if (seen.incarnation_known) {
        if (auto r = rekey_unknown_row(stmts, seen); !r)
            return std::unexpected(std::move(r.error()));
    }
    return seen;
}

std::expected<int64_t, std::string> ImprintDb::put_file_locked(const FileInfo& f, SliceStmts& stmts) {
    const auto seen = resolve_sighting_locked(f, stmts);
    if (!seen)
        return std::unexpected(std::move(seen.error()));
    // The row stored under the sighting's key and the evidence it holds. One walk reads one volume,
    // so the device is not stored and both sides carry the same one.
    auto stored = stmts.use("SELECT file_row, incarnation_known, continuity FROM files WHERE volume_id = ?1 "
                            "AND file_id = ?2 AND incarnation = ?3 AND stream = ?4");
    if (!stored)
        return std::unexpected(std::move(stored.error()));
    if (!bind_all(*stored, seen->volume_id, seen->file_id, seen->incarnation, std::string_view{seen->stream}))
        return std::unexpected(std::format("put file: bind: {}", sqlite3_errmsg(db_.get())));
    int64_t row = 0;
    Evidence before;
    before.file_id = seen->file_id;
    int rc = sqlite3_step(*stored);
    if (rc == SQLITE_ROW) {
        row = sqlite3_column_int64(*stored, 0);
        if (sqlite3_column_int64(*stored, 1) != 0)
            before.incarnation = seen->incarnation;
        const auto* blob = static_cast<const std::uint8_t*>(sqlite3_column_blob(*stored, 2));
        before.continuity.assign(blob, blob + sqlite3_column_bytes(*stored, 2));
        rc = sqlite3_step(*stored);
    }
    if (rc != SQLITE_DONE)
        return std::unexpected(std::format("put file: {}", sqlite3_errmsg(db_.get())));
    if (row != 0) {
        Evidence now;
        now.file_id = seen->file_id;
        if (seen->incarnation_known)
            now.incarnation = seen->incarnation;
        now.continuity = seen->continuity;
        if (judge_unchanged(before, now).result == Unchanged::same)
            return row;
        // Another size, time or object: the stored digest describes bytes the file does not hold,
        // and a row once read as a placeholder has no continuity, so a local sighting lands here too.
        // The lead is the one the sighting's tag names, or none: a lead stored for the earlier bytes is not kept.
        if (auto r = stmts.write("UPDATE files SET size = ?2, mtime_ns = ?3, continuity = ?4, changed_at = ?5, "
                                 "hash_state = 'pending', sha256 = NULL, hashed_at = 0, hash_reason = '', "
                                 "lead_sha256 = ?6 WHERE file_row = ?1",
                                 row, seen->size, seen->mtime_ns,
                                 std::span<const std::uint8_t>{seen->continuity}, seen->changed_at,
                                 lead_span(*seen));
            !r)
            return std::unexpected(std::move(r.error()));
        return row;
    }
    auto stmt = stmts.use("INSERT INTO files(volume_id, file_id, incarnation, incarnation_known, stream, size, "
                          "mtime_ns, continuity, hash_state, changed_at, lead_sha256) "
                          "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'pending', ?9, ?10) RETURNING file_row");
    if (!stmt)
        return std::unexpected(std::move(stmt.error()));
    if (!bind_all(*stmt, seen->volume_id, seen->file_id, seen->incarnation,
                  int64_t{seen->incarnation_known ? 1 : 0}, std::string_view{seen->stream}, seen->size,
                  seen->mtime_ns, std::span<const std::uint8_t>{seen->continuity}, seen->changed_at,
                  lead_span(*seen)))
        return std::unexpected(std::format("put file: bind: {}", sqlite3_errmsg(db_.get())));
    if (sqlite3_step(*stmt) != SQLITE_ROW)
        return std::unexpected(std::format("put file: {}", sqlite3_errmsg(db_.get())));
    const int64_t file_row = sqlite3_column_int64(*stmt, 0);
    if (sqlite3_step(*stmt) != SQLITE_DONE)
        return std::unexpected(std::format("put file: {}", sqlite3_errmsg(db_.get())));
    return file_row;
}

std::expected<int64_t, std::string> ImprintDb::add_path(int64_t file_row, int64_t dir_row,
                                                        std::string_view name) {
    return in_write_txn([&] {
        SliceStmts stmts{db_.get(), slice_prepares_};
        return add_path_locked(file_row, dir_row, name, stmts);
    });
}

std::expected<int64_t, std::string> ImprintDb::add_path_locked(int64_t file_row, int64_t dir_row,
                                                              std::string_view name, SliceStmts& stmts) {
    // The file the name pointed at, if any: a name taken over by another file leaves that file
    // with one name fewer, and a file with none is dropped (as remove_path drops it).
    auto held = stmts.select("SELECT file_row, path_row FROM paths WHERE dir_row = ?1 AND name = ?2", dir_row, name);
    if (!held)
        return std::unexpected(std::move(held.error()));
    if (!held->empty() && held->front().first == file_row)
        return held->front().second; // the name already points at the file: nothing to write
    auto stmt = stmts.use(
                          "INSERT INTO paths(file_row, dir_row, name) VALUES (?1, ?2, ?3) "
                          "ON CONFLICT(dir_row, name) DO UPDATE SET file_row = "
                          "excluded.file_row RETURNING path_row");
    if (!stmt)
        return std::unexpected(std::move(stmt.error()));
    if (!bind_all(*stmt, file_row, dir_row, name))
        return std::unexpected(std::format("add path: bind: {}", sqlite3_errmsg(db_.get())));
    if (sqlite3_step(*stmt) != SQLITE_ROW)
        return std::unexpected(std::format("add path: {}", sqlite3_errmsg(db_.get())));
    const int64_t path_row = sqlite3_column_int64(*stmt, 0);
    if (sqlite3_step(*stmt) != SQLITE_DONE)
        return std::unexpected(std::format("add path: {}", sqlite3_errmsg(db_.get())));
    if (!held->empty() && held->front().first != file_row) {
        if (auto r = stmts.write("DELETE FROM files WHERE file_row = ?1 AND NOT EXISTS "
                                 "(SELECT 1 FROM paths WHERE file_row = ?1)",
                                 held->front().first);
            !r)
            return std::unexpected(std::move(r.error()));
    }
    return path_row;
}

std::expected<std::optional<Settings>, std::string>
ImprintDb::fenced_settings_locked(const WriteFence& fence) {
    auto stored = settings_locked();
    if (!stored)
        return std::unexpected(std::move(stored.error()));
    if (!stored->enabled || canonical_text(stored->excluded_dirs) != fence.policy)
        return std::optional<Settings>{};
    auto generation = read_int(db_.get(), "settings_generation");
    if (!generation)
        return std::unexpected(std::move(generation.error()));
    if (*generation != fence.generation)
        return std::optional<Settings>{};
    return std::optional<Settings>{std::move(*stored)};
}

std::expected<bool, std::string> ImprintDb::fence_holds_locked(const WriteFence& fence) {
    auto held = fenced_settings_locked(fence);
    if (!held)
        return std::unexpected(std::move(held.error()));
    return held->has_value();
}

std::expected<void, std::string> ImprintDb::write_progress_locked(int64_t volume_id,
                                                                 const BaselineProgress& progress,
                                                                 int64_t now) {
    return run_write(db_.get(),
                     "INSERT INTO baseline_progress(volume_id, phase, walk_cursor, policy, "
                     "volume_identity, stalls, pass, idle_slices, updated_at) "
                     "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) "
                     "ON CONFLICT(volume_id) DO UPDATE SET phase = excluded.phase, "
                     "walk_cursor = excluded.walk_cursor, policy = excluded.policy, "
                     "volume_identity = excluded.volume_identity, stalls = excluded.stalls, "
                     "pass = excluded.pass, idle_slices = excluded.idle_slices, "
                     "updated_at = excluded.updated_at",
                     volume_id,
                     std::string_view{progress.phase == BaselinePhase::enumerated ? "enumerated"
                                                                                    : "enumerating"},
                     std::string_view{progress.walk_cursor}, std::string_view{progress.policy},
                     std::string_view{progress.volume_identity}, progress.stalls, progress.pass,
                     progress.idle_slices, now);
}

std::expected<void, std::string> ImprintDb::write_notify_position_locked(int64_t volume_id,
                                                                        std::string_view position) {
    // An empty span binds NULL: the column and its flag are cleared together.
    return run_write(db_.get(),
                     "UPDATE volumes SET notify_position = ?2, notify_position_set = (?2 IS NOT NULL) "
                     "WHERE volume_id = ?1",
                     volume_id,
                     std::span<const std::uint8_t>{reinterpret_cast<const std::uint8_t*>(position.data()),
                                                   position.size()});
}

std::expected<FencedWrite, std::string>
ImprintDb::record_notify_gap(const WriteFence& fence, int64_t volume_id, std::string_view mount_path, int64_t now) {
    return in_write_txn([&]() -> std::expected<FencedWrite, std::string> {
        const auto holds = fence_holds_locked(fence);
        if (!holds)
            return std::unexpected(std::move(holds.error()));
        if (!*holds)
            return FencedWrite::stale;
        const auto pass = select_pairs(db_.get(), "SELECT pass, 0 FROM baseline_progress WHERE volume_id = ?1",
                                       volume_id);
        if (!pass)
            return std::unexpected(std::move(pass.error()));
        // Stamped with the current pass, so the end of this pass keeps it and only a later clean one retires it.
        if (auto r = record_coverage_locked(volume_id, mount_path, CoverageKind::gap, kReasonNotifyGap, 0, now,
                                            pass->empty() ? 1 : pass->front().first);
            !r)
            return std::unexpected(std::move(r.error()));
        if (auto r = write_notify_position_locked(volume_id, {}); !r)
            return std::unexpected(std::move(r.error()));
        if (auto r = run_write(db_.get(), "DELETE FROM held_names WHERE volume_id = ?1", volume_id); !r)
            return std::unexpected(std::move(r.error()));
        if (auto r = settle_volume_locked(volume_id, now); !r)
            return std::unexpected(std::move(r.error()));
        return FencedWrite::stored;
    });
}

std::expected<FencedWrite, std::string>
ImprintDb::begin_pass(const WriteFence& fence, int64_t volume_id, std::string_view volume_identity,
                      int64_t now, std::string_view notify_position) {
    return in_write_txn([&]() -> std::expected<FencedWrite, std::string> {
        const auto holds = fence_holds_locked(fence);
        if (!holds)
            return std::unexpected(std::move(holds.error()));
        if (!*holds)
            return FencedWrite::stale;
        const auto last = select_pairs(db_.get(), "SELECT pass, 0 FROM baseline_progress WHERE volume_id = ?1",
                                       volume_id);
        if (!last)
            return std::unexpected(std::move(last.error()));
        BaselineProgress fresh;
        fresh.policy = fence.policy;
        fresh.volume_identity = std::string{volume_identity};
        fresh.pass = (last->empty() ? 0 : last->front().first) + 1;
        if (auto r = write_progress_locked(volume_id, fresh, now); !r)
            return std::unexpected(std::move(r.error()));
        if (!notify_position.empty())
            if (auto r = write_notify_position_locked(volume_id, notify_position); !r)
                return std::unexpected(std::move(r.error()));
        if (auto r = run_write(db_.get(), "DELETE FROM coverage WHERE volume_id = ?1 AND pass = ?2", volume_id,
                               fresh.pass);
            !r)
            return std::unexpected(std::move(r.error()));
        if (auto r = settle_volume_locked(volume_id, now); !r) // a volume reads current only while no pass walks
            return std::unexpected(std::move(r.error()));
        return FencedWrite::stored;
    });
}

std::expected<void, std::string> ImprintDb::write_digest_position_locked(const DigestPosition& next) {
    for (const auto& [key, value] : {std::pair<std::string_view, int64_t>{"digest_after_size", next.after_size},
                                     std::pair<std::string_view, int64_t>{"digest_after_row", next.after_row}}) {
        if (auto r = run_write(db_.get(), "INSERT OR REPLACE INTO config(key, value) VALUES (?1, ?2)",
                               key, std::to_string(value));
            !r)
            return r;
    }
    return {};
}

std::expected<DigestRecord, std::string>
ImprintDb::record_digest(const WriteFence& fence, int64_t file_row, int64_t size, int64_t mtime_ns,
                         const Sha256Digest& sha256, std::span<const std::uint8_t> continuity,
                         const TagRecord& tag, const DigestPosition& next, int64_t now) {
    return in_write_txn([&]() -> std::expected<DigestRecord, std::string> {
        const auto holds = fence_holds_locked(fence);
        if (!holds)
            return std::unexpected(std::move(holds.error()));
        if (!*holds)
            return DigestRecord::stale;
        // The lead the row holds, read before the update clears it: what the hash confirmed or refuted.
        auto held = prepare(db_.get(),
                            "SELECT volume_id, lead_sha256 FROM files WHERE file_row = ?1 AND size = ?2 AND "
                            "mtime_ns = ?3 AND hash_state = 'pending'");
        if (!held)
            return std::unexpected(std::move(held.error()));
        if (!bind_all(held->get(), file_row, size, mtime_ns))
            return std::unexpected(std::format("record digest: bind: {}", sqlite3_errmsg(db_.get())));
        int64_t volume_id = 0;
        std::optional<Sha256Digest> lead;
        int rc = sqlite3_step(held->get());
        if (rc == SQLITE_ROW) {
            volume_id = sqlite3_column_int64(held->get(), 0);
            if (sqlite3_column_bytes(held->get(), 1) == static_cast<int>(sha256.size())) {
                lead.emplace();
                std::memcpy(lead->data(), sqlite3_column_blob(held->get(), 1), lead->size());
            }
            rc = sqlite3_step(held->get());
        }
        if (rc != SQLITE_DONE)
            return std::unexpected(std::format("record digest: {}", sqlite3_errmsg(db_.get())));
        // RETURNING, never sqlite3_changes(): the answer is the row this statement updated.
        auto stmt = prepare(db_.get(),
                            "UPDATE files SET sha256 = ?2, continuity = ?3, hash_state = 'hashed', "
                            "hash_reason = '', hashed_at = ?4, tag_state = ?7, lead_sha256 = NULL "
                            "WHERE file_row = ?1 AND size = ?5 AND "
                            "mtime_ns = ?6 AND hash_state = 'pending' RETURNING file_row");
        if (!stmt)
            return std::unexpected(std::move(stmt.error()));
        if (!bind_all(stmt->get(), file_row, std::span<const std::uint8_t>{sha256}, continuity, now, size,
                      mtime_ns, std::string_view{tag.state}))
            return std::unexpected(std::format("record digest: bind: {}", sqlite3_errmsg(db_.get())));
        rc = sqlite3_step(stmt->get());
        const bool matched = rc == SQLITE_ROW;
        if (matched)
            rc = sqlite3_step(stmt->get());
        if (rc != SQLITE_DONE)
            return std::unexpected(std::format("record digest: {}", sqlite3_errmsg(db_.get())));
        if (matched) {
            const int64_t written = tag.state == "written" ? 1 : 0;
            const int64_t hit = lead ? (*lead == sha256 ? 1 : 0) : (tag.state == "kept" ? 1 : 0);
            const int64_t miss = lead && *lead != sha256 ? 1 : 0;
            const int64_t refused = is_tag_refusal(tag.state) ? 1 : 0;
            if (auto r = run_write(db_.get(),
                                   "UPDATE volumes SET tag_writes = tag_writes + ?2, tag_hits = tag_hits + ?3, "
                                   "tag_misses = tag_misses + ?4, tag_refusals = tag_refusals + ?5, "
                                   "tag_capable = CASE WHEN ?6 THEN 1 ELSE tag_capable END WHERE volume_id = ?1",
                                   volume_id, written, hit, miss, refused, int64_t{tag.capable ? 1 : 0});
                !r)
                return std::unexpected(std::move(r.error()));
        }
        if (auto r = write_digest_position_locked(next); !r)
            return std::unexpected(std::move(r.error()));
        return matched ? DigestRecord::recorded : DigestRecord::not_matching;
    });
}

std::expected<FencedWrite, std::string>
ImprintDb::set_hash_state(const WriteFence& fence, int64_t file_row, DigestState state,
                          std::string_view reason, const DigestPosition& next) {
    return in_write_txn([&]() -> std::expected<FencedWrite, std::string> {
        const auto holds = fence_holds_locked(fence);
        if (!holds)
            return std::unexpected(std::move(holds.error()));
        if (!*holds)
            return FencedWrite::stale;
        const char* name = state == DigestState::skipped      ? "skipped"
                           : state == DigestState::unreadable ? "unreadable"
                                                              : "pending";
        if (auto r = run_write(db_.get(),
                               "UPDATE files SET hash_state = ?2, hash_reason = ?3, sha256 = NULL, "
                               "continuity = CASE WHEN ?2 = 'pending' THEN continuity END "
                               "WHERE file_row = ?1 AND hash_state = 'pending'",
                               file_row, std::string_view{name}, reason);
            !r)
            return std::unexpected(std::move(r.error()));
        if (auto r = write_digest_position_locked(next); !r)
            return std::unexpected(std::move(r.error()));
        return FencedWrite::stored;
    });
}

std::expected<Rearm, std::string> ImprintDb::rearm_hashed(const WriteFence& fence, int64_t file_row,
                                                          const Sha256Digest& sha256) {
    return in_write_txn([&]() -> std::expected<Rearm, std::string> {
        const auto holds = fence_holds_locked(fence);
        if (!holds)
            return std::unexpected(std::move(holds.error()));
        if (!*holds)
            return Rearm::stale;
        // RETURNING, never sqlite3_changes(): the answer is the row this statement updated.
        auto stmt = prepare(db_.get(),
                            "UPDATE files SET hash_state = 'pending', sha256 = NULL, hashed_at = 0, hash_reason = '' "
                            "WHERE file_row = ?1 AND hash_state = 'hashed' AND sha256 = ?2 RETURNING file_row");
        if (!stmt)
            return std::unexpected(std::move(stmt.error()));
        if (!bind_all(stmt->get(), file_row, std::span<const std::uint8_t>{sha256}))
            return std::unexpected(std::format("rearm: bind: {}", sqlite3_errmsg(db_.get())));
        int rc = sqlite3_step(stmt->get());
        const bool matched = rc == SQLITE_ROW;
        if (matched)
            rc = sqlite3_step(stmt->get());
        if (rc != SQLITE_DONE)
            return std::unexpected(std::format("rearm: {}", sqlite3_errmsg(db_.get())));
        return matched ? Rearm::rearmed : Rearm::not_matching;
    });
}

std::expected<VolumeSynced, std::string> ImprintDb::apply_volume_sync(const WriteFence& fence,
                                                                      const VolumeSync& sync, int64_t now) {
    return in_write_txn([&]() -> std::expected<VolumeSynced, std::string> {
        const auto holds = fence_holds_locked(fence);
        if (!holds)
            return std::unexpected(std::move(holds.error()));
        if (!*holds)
            return VolumeSynced{true, 0};
        const auto before = find_volume_locked(sync.volume_key);
        if (!before)
            return std::unexpected(std::move(before.error()));
        if (sync.role == VolumeRole::detached && !*before)
            return VolumeSynced{false, 0};
        int64_t id = *before ? (*before)->volume_id : 0;
        // The volume's row is written only when its mount or filesystem differs from the held record, and what the
        // tag work set on it (`tag_capable`) is carried over, never reset by a sync.
        if (sync.role != VolumeRole::detached &&
            !(*before && (*before)->mount_path == sync.mount_path && (*before)->fs_type == sync.fs_type)) {
            const auto added = upsert_volume_locked(sync.volume_key, sync.mount_path, sync.fs_type,
                                                    *before && (*before)->tag_capable, now);
            if (!added)
                return std::unexpected(std::move(added.error()));
            id = *added;
        }
        // A new volume reads `building` already; a known one changes state only where its role says so.
        const bool returning = *before && ((*before)->state == VolumeState::detached ||
                                           (*before)->state == VolumeState::unsupported);
        std::optional<VolumeState> to;
        if (sync.role == VolumeRole::unsupported)
            to = VolumeState::unsupported;
        else if (sync.role == VolumeRole::detached)
            to = VolumeState::detached;
        else if (returning)
            to = VolumeState::building;
        if (to && (!*before || (*before)->state != *to)) {
            if (auto r = set_volume_state_locked(id, *to, now); !r)
                return std::unexpected(std::move(r.error()));
        }
        if (sync.progress) {
            if (auto r = write_progress_locked(id, *sync.progress, now); !r)
                return std::unexpected(std::move(r.error()));
        }
        if (auto r = doom_dirs_locked(id, sync.doomed); !r)
            return std::unexpected(std::move(r.error()));
        if (sync.reset_tags && id != 0) { // tag work proved on the volume that was here says nothing of this one
            if (auto r = run_write(db_.get(),
                                   "UPDATE volumes SET tag_capable = 0, tag_writes = 0, tag_hits = 0, "
                                   "tag_misses = 0, tag_refusals = 0 WHERE volume_id = ?1",
                                   id);
                !r)
                return std::unexpected(std::move(r.error()));
        }
        if (sync.notify_position)
            if (auto r = write_notify_position_locked(id, *sync.notify_position); !r)
                return std::unexpected(std::move(r.error()));
        if (sync.recount) { // the walk starts again: the notes below are the new walk's
            if (auto r = drop_walk_state(db_.get(), id); !r)
                return std::unexpected(std::move(r.error()));
        }
        for (const auto& note : sync.notes) {
            if (auto r = record_coverage_locked(id, note.scope_path, note.kind, note.reason, note.entries, now,
                                                note.in_pass ? 1 : 0);
                !r)
                return std::unexpected(std::move(r.error()));
        }
        if (sync.retract_root_unreadable) {
            if (auto r = run_write(db_.get(),
                                   "DELETE FROM coverage WHERE volume_id = ?1 AND kind = 'failed' AND reason = '" YUZU_IMPRINT_REASON_ROOT_UNREADABLE "'",
                                   id);
                !r)
                return std::unexpected(std::move(r.error()));
        }
        if (sync.retract_plan_partial) {
            if (auto r = run_write(db_.get(),
                                   "DELETE FROM coverage WHERE volume_id = ?1 AND kind = 'gap' AND reason = '" YUZU_IMPRINT_REASON_PLAN_PARTIAL "'",
                                   id);
                !r)
                return std::unexpected(std::move(r.error()));
        }
        // A note, a mark, a progress row or a retracted gap can change what the volume's facts say.
        if (to || sync.progress || !sync.doomed.empty() || !sync.notes.empty() || sync.retract_root_unreadable ||
            sync.retract_plan_partial || sync.recount) {
            if (auto r = settle_volume_locked(id, now); !r)
                return std::unexpected(std::move(r.error()));
        }
        return VolumeSynced{false, id};
    });
}

std::expected<FencedWrite, std::string>
ImprintDb::apply_exclusion_change(const WriteFence& fence, int64_t volume_id, const BaselineProgress& fresh,
                                  std::span<const CoverageNote> excluded, std::span<const int64_t> doomed,
                                  int64_t now) {
    return in_write_txn([&]() -> std::expected<FencedWrite, std::string> {
        const auto holds = fence_holds_locked(fence);
        if (!holds)
            return std::unexpected(std::move(holds.error()));
        if (!*holds)
            return FencedWrite::stale;
        if (auto r = run_write(db_.get(),
                               "DELETE FROM coverage WHERE volume_id = ?1 AND kind = 'excluded' AND "
                               "reason = 'operator_excluded'",
                               volume_id);
            !r)
            return std::unexpected(std::move(r.error()));
        if (auto r = drop_walk_state(db_.get(), volume_id); !r) // the walk starts again
            return std::unexpected(std::move(r.error()));
        for (const auto& note : excluded) {
            if (auto r = record_coverage_locked(volume_id, note.scope_path, note.kind, note.reason, note.entries, now, 0);
                !r)
                return std::unexpected(std::move(r.error()));
        }
        if (auto r = write_progress_locked(volume_id, fresh, now); !r)
            return std::unexpected(std::move(r.error()));
        if (auto r = doom_dirs_locked(volume_id, doomed); !r)
            return std::unexpected(std::move(r.error()));
        if (auto r = settle_volume_locked(volume_id, now); !r) // the walk starts again, with its marks set
            return std::unexpected(std::move(r.error()));
        return FencedWrite::stored;
    });
}

std::expected<FencedWrite, std::string> ImprintDb::refresh_file(const WriteFence& fence, const FileInfo& file,
                                                                 const DigestPosition& next) {
    return in_write_txn([&]() -> std::expected<FencedWrite, std::string> {
        const auto holds = fence_holds_locked(fence);
        if (!holds)
            return std::unexpected(std::move(holds.error()));
        if (!*holds)
            return FencedWrite::stale;
        SliceStmts stmts{db_.get(), slice_prepares_};
        if (auto r = put_file_locked(file, stmts); !r)
            return std::unexpected(std::move(r.error()));
        if (auto r = write_digest_position_locked(next); !r)
            return std::unexpected(std::move(r.error()));
        return FencedWrite::stored;
    });
}

std::expected<FencedWrite, std::string> ImprintDb::mark_digest_pass(const WriteFence& fence, DigestPass which,
                                                                    int64_t now) {
    return in_write_txn([&]() -> std::expected<FencedWrite, std::string> {
        const auto holds = fence_holds_locked(fence);
        if (!holds)
            return std::unexpected(std::move(holds.error()));
        if (!*holds)
            return FencedWrite::stale;
        const bool completed = which == DigestPass::completed;
        if (auto r = run_write(db_.get(), "INSERT OR REPLACE INTO config(key, value) VALUES (?1, ?2)",
                               std::string_view{completed ? "digest_pass_completed_at" : "digest_pass_started_at"},
                               std::to_string(now));
            !r)
            return std::unexpected(std::move(r.error()));
        if (completed) {
            if (auto r = write_digest_position_locked({}); !r)
                return std::unexpected(std::move(r.error()));
        }
        return FencedWrite::stored;
    });
}

std::expected<int64_t, std::string> ImprintDb::put_placeholder_locked(const FileInfo& f,
                                                                      std::string_view reason,
                                                                      SliceStmts& stmts) {
    const auto seen = resolve_sighting_locked(f, stmts);
    if (!seen)
        return std::unexpected(std::move(seen.error()));
    auto held = stmts.select("SELECT file_row, 0 FROM files WHERE volume_id = ?1 AND file_id = ?2 "
                             "AND incarnation = ?3 AND stream = ?4",
                             seen->volume_id, seen->file_id, seen->incarnation,
                             std::string_view{seen->stream});
    if (!held)
        return std::unexpected(std::move(held.error()));
    if (!held->empty()) {
        // Nothing about the file was read: a digest stays, and only a pending row reads skipped, with no
        // continuity (a local sighting of the file then stamps it again).
        const int64_t row = held->front().first;
        if (auto r = stmts.write("UPDATE files SET hash_state = 'skipped', hash_reason = ?2, continuity = NULL "
                                 "WHERE file_row = ?1 AND hash_state = 'pending'",
                                 row, reason);
            !r)
            return std::unexpected(std::move(r.error()));
        return row;
    }
    auto stmt = stmts.use(
                          "INSERT INTO files(volume_id, file_id, incarnation, incarnation_known, "
                          "stream, size, mtime_ns, hash_state, hash_reason, changed_at) "
                          "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'skipped', ?8, ?9) RETURNING file_row");
    if (!stmt)
        return std::unexpected(std::move(stmt.error()));
    if (!bind_all(*stmt, seen->volume_id, seen->file_id, seen->incarnation,
                  int64_t{seen->incarnation_known ? 1 : 0}, std::string_view{seen->stream},
                  seen->size, seen->mtime_ns, reason, seen->changed_at))
        return std::unexpected(std::format("put placeholder: bind: {}", sqlite3_errmsg(db_.get())));
    if (sqlite3_step(*stmt) != SQLITE_ROW)
        return std::unexpected(std::format("put placeholder: {}", sqlite3_errmsg(db_.get())));
    const int64_t row = sqlite3_column_int64(*stmt, 0);
    if (sqlite3_step(*stmt) != SQLITE_DONE)
        return std::unexpected(std::format("put placeholder: {}", sqlite3_errmsg(db_.get())));
    return row;
}

std::expected<EnumerationStore, std::string>
ImprintDb::apply_enumeration(const WriteFence& fence, int64_t volume_id,
                             std::span<const EnumeratedFile> entries,
                             std::span<const CoverageNote> notes, const BaselineProgress& next,
                             int64_t now, std::span<const AbsentName> removals,
                             std::span<const std::string> recount, std::span<const std::string> listed,
                             const NotifyWrite* notify) {
    if (next.policy != fence.policy)
        return std::unexpected("the next position was planned under another policy than the fence");
    // Not in_write_txn: a store that is full must keep nothing and still answer `no_space`, not a
    // value the helper would commit.
    const StoreCall call{*this};
    if (!call)
        return std::unexpected(call.refusal());
    auto txn = Txn::begin(db_.get());
    if (!txn)
        return std::unexpected(std::move(txn.error()));
    // Every store error carries SQLite's own message, and finalising a statement resets the
    // connection's error code, so the full-store answer is read from the text.
    const auto fail = [&](std::string error) -> std::expected<EnumerationStore, std::string> {
        if (error.find(sqlite3_errstr(SQLITE_FULL)) != std::string::npos)
            return EnumerationStore::no_space;
        return std::unexpected(std::move(error));
    };
    const auto holds = fence_holds_locked(fence);
    if (!holds)
        return std::unexpected(std::move(holds.error()));
    if (!*holds)
        return EnumerationStore::stale;

    // The newest change in each directory that holds an entry; a directory's ancestors are created
    // on the way. A map keeps a parent ahead of its children.
    std::map<std::string, int64_t> newest;
    for (const auto& e : entries) {
        auto& at = newest.try_emplace(e.dir, 0).first->second;
        at = std::max(at, e.file.changed_at);
    }
    std::unordered_map<std::string, int64_t> dir_rows;
    for (const auto& [path, changed] : newest) {
        auto root = ensure_dir_locked(volume_id, std::nullopt, "", 0, path.empty() ? changed : 0);
        if (!root)
            return fail(std::move(root.error()));
        dir_rows.try_emplace("", *root);
        int64_t parent = *root;
        std::string prefix;
        int64_t depth = 0;
        for (std::size_t from = 0; from < path.size();) {
            const auto cut = std::min(path.find('/', from), path.size());
            const auto name = std::string_view{path}.substr(from, cut - from);
            prefix = path.substr(0, cut);
            from = cut + 1;
            ++depth;
            if (const auto known = dir_rows.find(prefix); known != dir_rows.end() && cut != path.size()) {
                parent = known->second;
                continue;
            }
            auto row = ensure_dir_locked(volume_id, parent, name, depth, cut == path.size() ? changed : 0);
            if (!row)
                return fail(std::move(row.error()));
            dir_rows[prefix] = *row;
            parent = *row;
        }
    }
    SliceStmts stmts{db_.get(), slice_prepares_};
    for (const auto& e : entries) {
        FileInfo file = e.file;
        file.volume_id = volume_id;
        auto file_row = e.skipped_reason.empty() ? put_file_locked(file, stmts)
                                                 : put_placeholder_locked(file, e.skipped_reason, stmts);
        if (!file_row)
            return fail(std::move(file_row.error()));
        if (auto added = add_path_locked(*file_row, dir_rows.at(e.dir), e.name, stmts); !added)
            return fail(std::move(added.error()));
    }

    // The names the listings do not hold: each goes with the file it leaves without a name, and a
    // directory is marked, to be purged in bounded batches. A change batch holds its names until all of
    // it is listed (`hold_for`).
    for (const auto& gone : removals) {
        if (notify && notify->hold_for) {
            if (auto r = stmts.write("INSERT OR IGNORE INTO held_names(volume_id, listing, is_dir, name_row, "
                                     "parent_row, name) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                                     volume_id, *notify->hold_for, int64_t{gone.is_dir}, gone.row, gone.parent_row,
                                     std::string_view{gone.name});
                !r)
                return fail(std::move(r.error()));
            continue;
        }
        if (notify) { // a held name goes with its removal
            if (auto r = stmts.write("DELETE FROM held_names WHERE volume_id = ?1 AND parent_row = ?2 "
                                     "AND is_dir = ?3 AND name_row = ?4 AND name = ?5",
                                     volume_id, gone.parent_row, int64_t{gone.is_dir}, gone.row,
                                     std::string_view{gone.name});
                !r)
                return fail(std::move(r.error()));
        }
        if (gone.is_dir) {
            if (auto r = stmts.write("UPDATE dirs SET doomed = 1 WHERE dir_row = ?1 AND parent_dir_row = ?2 "
                                     "AND name = ?3 AND volume_id = ?4",
                                     gone.row, gone.parent_row, std::string_view{gone.name}, volume_id);
                !r)
                return fail(std::move(r.error()));
            continue;
        }
        const auto freed = stmts.select("DELETE FROM paths WHERE path_row = ?1 AND dir_row = ?2 AND name = ?3 "
                                        "RETURNING file_row, 0",
                                        gone.row, gone.parent_row, std::string_view{gone.name});
        if (!freed)
            return fail(std::move(freed.error()));
        for (const auto& [file_row, unused] : *freed) {
            if (auto r = stmts.write("DELETE FROM files WHERE file_row = ?1 AND NOT EXISTS "
                                     "(SELECT 1 FROM paths WHERE file_row = ?1)",
                                     file_row);
                !r)
                return fail(std::move(r.error()));
        }
    }

    // A scope the slice lists again from its start: this pass's counts for it and below are written afresh.
    for (const auto& scope : recount) {
        const std::string below = scope.ends_with('/') ? scope : scope + "/";
        if (auto r = run_write(db_.get(),
                               "DELETE FROM coverage WHERE volume_id = ?1 AND pass = ?2 AND reason IN "
                               YUZU_IMPRINT_COUNT_REASONS
                               " AND (scope_path = ?3 OR substr(scope_path, 1, length(?4)) = ?4)",
                               volume_id, next.pass, std::string_view{scope}, std::string_view{below});
            !r)
            return fail(std::move(r.error()));
    }

    for (const auto& scope : listed)
        if (auto r = run_write(db_.get(),
                               "DELETE FROM coverage WHERE volume_id = ?1 AND pass = ?2 AND reason IN "
                               YUZU_IMPRINT_COUNT_REASONS " AND scope_path = ?3",
                               volume_id, next.pass, std::string_view{scope});
            !r)
            return fail(std::move(r.error()));

    if (notify && !notify->position.empty())
        if (auto r = write_notify_position_locked(volume_id, notify->position); !r)
            return fail(std::move(r.error()));

    auto held = select_pairs(db_.get(), "SELECT count(*), 0 FROM coverage WHERE volume_id = ?1", volume_id);
    if (!held)
        return fail(std::move(held.error()));
    int64_t rows = held->front().first;
    for (const auto& note : notes) {
        CoverageNote use = note;
        const auto exists = [&](const CoverageNote& n) {
            return select_pairs(db_.get(),
                                "SELECT 1, 0 FROM coverage WHERE volume_id = ?1 AND scope_path = ?2 "
                                "AND kind = ?3 AND reason = ?4",
                                volume_id, std::string_view{n.scope_path},
                                std::string_view{to_string(n.kind)}, std::string_view{n.reason});
        };
        auto present = exists(use);
        if (!present)
            return fail(std::move(present.error()));
        if (present->empty() && rows >= max_coverage_rows_) {
            // The volume holds as many coverage rows as it may: one row on the mount says that more
            // scopes went uncovered than the table keeps.
            const auto mount = volume_locked(volume_id);
            if (!mount)
                return fail(std::move(mount.error()));
            use = CoverageNote{mount->mount_path, CoverageKind::gap, "coverage_full", 0};
            present = exists(use);
            if (!present)
                return fail(std::move(present.error()));
        }
        if (auto r = record_coverage_locked(volume_id, use.scope_path, use.kind, use.reason,
                                            use.entries, now, next.pass);
            !r)
            return fail(std::move(r.error()));
        if (present->empty())
            ++rows;
    }
    if (auto r = write_progress_locked(volume_id, next, now); !r)
        return fail(std::move(r.error()));
    const bool pass_ends = !notify && next.phase == BaselinePhase::enumerated;
    if (pass_ends) {
        // The walk reached its end (or was ended with a gap): the pass ended now. A row an earlier pass
        // wrote and this pass did not write again is not true of the tree any more; a standing row
        // (pass 0) is left to the policy or plan change that disproves it.
        if (auto r = run_write(db_.get(), "UPDATE volumes SET last_reconcile_at = ?2 WHERE volume_id = ?1",
                               volume_id, now);
            !r)
            return fail(std::move(r.error()));
        if (auto r = run_write(db_.get(), "DELETE FROM coverage WHERE volume_id = ?1 AND pass > 0 AND pass < ?2",
                               volume_id, next.pass);
            !r)
            return fail(std::move(r.error()));
    }
    // A change batch adds rows and marks on a volume that may have no pass walking, so its state is settled too.
    if (pass_ends || notify) {
        if (auto r = settle_volume_locked(volume_id, now); !r)
            return fail(std::move(r.error()));
    }
    if (auto c = txn->commit(); !c)
        return fail(std::move(c.error()));
    // A slice writes many rows with no log check of its own: fold the log back into the file now, so the
    // next admission reads a log that this slice did not grow past its allowance. A busy checkpoint is not
    // an error; the log is read again at the next admission.
    (void)sqlite3_wal_checkpoint_v2(db_.get(), nullptr, SQLITE_CHECKPOINT_TRUNCATE, nullptr, nullptr);
    return EnumerationStore::stored;
}

std::expected<std::vector<ChildDir>, std::string>
ImprintDb::child_dirs_page(int64_t volume_id, int64_t parent_dir_row, std::string_view after_name,
                           int64_t limit) {
    const StoreCall call{*this};
    if (!call)
        return std::unexpected(call.refusal());
    auto stmt = prepare(db_.get(), kChildDirsPageSql);
    if (!stmt)
        return std::unexpected(std::move(stmt.error()));
    if (!bind_all(stmt->get(), volume_id, parent_dir_row, after_name, std::max<int64_t>(limit, 1)))
        return std::unexpected(std::format("child dirs: bind: {}", sqlite3_errmsg(db_.get())));
    std::vector<ChildDir> out;
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(stmt->get())) == SQLITE_ROW)
        out.push_back({sqlite3_column_int64(stmt->get(), 0), column_text(stmt->get(), 1).value_or("")});
    if (rc != SQLITE_DONE)
        return std::unexpected(std::format("child dirs: {}", sqlite3_errmsg(db_.get())));
    return out;
}

std::expected<std::vector<AbsentName>, std::string>
ImprintDb::absent_in_range(int64_t volume_id, std::string_view rel_dir, const NameRange& range,
                           std::span<const ListedName> listed, std::size_t limit, bool skip_held) {
    const StoreCall call{*this};
    if (!call)
        return std::unexpected(call.refusal());
    // The stored directory the listing is of: the root, then one child per component.
    auto at = select_pairs(db_.get(), "SELECT dir_row, 0 FROM dirs WHERE volume_id = ?1 AND parent_dir_row IS NULL",
                           volume_id);
    if (!at)
        return std::unexpected(std::move(at.error()));
    for (std::size_t from = 0; !at->empty() && from < rel_dir.size();) {
        const auto cut = std::min(rel_dir.find('/', from), rel_dir.size());
        at = select_pairs(db_.get(),
                          "SELECT dir_row, 0 FROM dirs WHERE volume_id = ?1 AND parent_dir_row = ?2 AND name = ?3",
                          volume_id, at->front().first, rel_dir.substr(from, cut - from));
        if (!at)
            return std::unexpected(std::move(at.error()));
        from = cut + 1;
    }
    std::vector<AbsentName> out;
    if (at->empty())
        return out; // the store holds no such directory, so it holds no name in it
    const int64_t dir_row = at->front().first;
    const auto holds = [&listed](std::string_view name, bool dir) {
        auto it = std::lower_bound(listed.begin(), listed.end(), name,
                                   [](const ListedName& l, std::string_view n) { return l.name < n; });
        for (; it != listed.end() && it->name == name; ++it)
            if (dir ? it->dir : it->file)
                return true;
        return false;
    };
    const char* above = range.floor_inclusive ? ">=" : ">";
    for (const bool dirs : {false, true}) {
        // A held name is skipped by the table's key: ?1 names both the parent row and, through it, the volume.
        // ponytail: a range listed again reads its held names again, so a directory emptied of very many names costs
        // that quadratically; resume the range past the last held name if that shows up.
        const std::string held =
            skip_held ? std::format(" AND NOT EXISTS (SELECT 1 FROM held_names h WHERE h.volume_id = "
                                    "(SELECT volume_id FROM dirs WHERE dir_row = ?1) AND h.parent_row = ?1 "
                                    "AND h.is_dir = {} AND h.name_row = {}.{} AND h.name = {}.name)",
                                    dirs ? 1 : 0, dirs ? "dirs" : "paths", dirs ? "dir_row" : "path_row",
                                    dirs ? "dirs" : "paths")
                      : std::string{};
        const std::string sql = std::format(
            "SELECT {} FROM {} WHERE {} AND name {} ?2{}{} ORDER BY name",
            dirs ? "dir_row, name" : "path_row, name", dirs ? "dirs" : "paths",
            dirs ? "volume_id = ?3 AND parent_dir_row = ?1 AND doomed = 0" : "dir_row = ?1", above,
            range.through ? " AND name <= ?4" : "", held);
        auto stmt = prepare(db_.get(), sql.c_str());
        if (!stmt)
            return std::unexpected(std::move(stmt.error()));
        const bool bound = dirs ? (range.through ? bind_all(stmt->get(), dir_row, std::string_view{range.floor},
                                                            volume_id, std::string_view{*range.through})
                                                 : bind_all(stmt->get(), dir_row, std::string_view{range.floor}, volume_id))
                                : (range.through ? bind_all(stmt->get(), dir_row, std::string_view{range.floor},
                                                            int64_t{0}, std::string_view{*range.through})
                                                 : bind_all(stmt->get(), dir_row, std::string_view{range.floor}));
        if (!bound)
            return std::unexpected(std::format("absent in range: bind: {}", sqlite3_errmsg(db_.get())));
        int rc = SQLITE_OK;
        while (out.size() <= limit && (rc = sqlite3_step(stmt->get())) == SQLITE_ROW) {
            const std::string name = column_text(stmt->get(), 1).value_or("");
            if (!holds(name, dirs))
                out.push_back({dirs, sqlite3_column_int64(stmt->get(), 0), name, dir_row});
        }
        if (out.size() > limit)
            break;
        if (rc != SQLITE_DONE)
            return std::unexpected(std::format("absent in range: {}", sqlite3_errmsg(db_.get())));
    }
    return out;
}

std::expected<std::vector<AbsentName>, std::string> ImprintDb::held_names(int64_t volume_id, std::size_t limit) {
    const StoreCall call{*this};
    if (!call)
        return std::unexpected(call.refusal());
    auto stmt = prepare(db_.get(), "SELECT is_dir, name_row, name, parent_row FROM held_names WHERE volume_id = ?1 "
                                   "LIMIT ?2");
    if (!stmt)
        return std::unexpected(std::move(stmt.error()));
    if (!bind_all(stmt->get(), volume_id, static_cast<int64_t>(limit)))
        return std::unexpected(std::format("held names: bind: {}", sqlite3_errmsg(db_.get())));
    std::vector<AbsentName> out;
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(stmt->get())) == SQLITE_ROW)
        out.push_back({sqlite3_column_int64(stmt->get(), 0) != 0, sqlite3_column_int64(stmt->get(), 1),
                       column_text(stmt->get(), 2).value_or(""), sqlite3_column_int64(stmt->get(), 3)});
    if (rc != SQLITE_DONE)
        return std::unexpected(std::format("held names: {}", sqlite3_errmsg(db_.get())));
    return out;
}

std::expected<PurgeStep, std::string> ImprintDb::drop_held(const WriteFence& fence, int64_t volume_id,
                                                           int64_t batch_rows, std::optional<int64_t> listing) {
    const auto held = held_names(volume_id, 1);
    if (!held)
        return std::unexpected(held.error());
    if (held->empty())
        return PurgeStep{.done = true};
    return in_write_txn([&]() -> std::expected<PurgeStep, std::string> {
        const auto holds = fence_holds_locked(fence);
        if (!holds)
            return std::unexpected(std::move(holds.error()));
        if (!*holds)
            return PurgeStep{.stale = true};
        // At most `limit` rows, by the table's key: they bound this transaction's write-ahead log.
        const int64_t limit = std::max<int64_t>(batch_rows, 1);
        const std::string sql = std::format(
            "DELETE FROM held_names WHERE (volume_id, parent_row, is_dir, name_row, name) IN (SELECT volume_id, "
            "parent_row, is_dir, name_row, name FROM held_names WHERE volume_id = ?1{} LIMIT ?2) RETURNING 1, 0",
            listing ? " AND listing = ?3" : "");
        const auto gone = listing ? select_pairs(db_.get(), sql.c_str(), volume_id, limit, *listing)
                                  : select_pairs(db_.get(), sql.c_str(), volume_id, limit);
        if (!gone)
            return std::unexpected(std::move(gone.error()));
        const auto removed = static_cast<int64_t>(gone->size());
        return PurgeStep{.removed = removed, .done = removed < limit};
    });
}

std::expected<PurgeStep, std::string> ImprintDb::purge_dir(const WriteFence& fence, int64_t volume_id,
                                                          int64_t dir_row, bool keep_row,
                                                          int64_t batch_rows) {
    return in_write_txn([&]() -> std::expected<PurgeStep, std::string> {
        const auto holds = fence_holds_locked(fence);
        if (!holds)
            return std::unexpected(std::move(holds.error()));
        if (!*holds) {
            PurgeStep stale;
            stale.stale = true;
            return stale;
        }
        return purge_dir_locked(volume_id, dir_row, keep_row, batch_rows);
    });
}

std::expected<PurgeStep, std::string> ImprintDb::purge_dir_locked(int64_t volume_id, int64_t dir_row,
                                                                 bool keep_row, int64_t batch_rows) {
    PurgeStep step;
    const auto one_row = [&](const char* sql, auto... args) -> std::expected<std::optional<int64_t>, std::string> {
        auto rows = select_pairs(db_.get(), sql, args...);
        if (!rows)
            return std::unexpected(std::move(rows.error()));
        return rows->empty() ? std::optional<int64_t>{} : std::optional<int64_t>{rows->front().first};
    };
    const auto here = one_row("SELECT dir_row, 0 FROM dirs WHERE dir_row = ?1 AND volume_id = ?2", dir_row, volume_id);
    if (!here)
        return std::unexpected(std::move(here.error()));
    if (!*here) {
        step.done = true; // already gone
        return step;
    }
    // Down to a directory with no directory below it.
    int64_t leaf = dir_row;
    for (std::size_t hops = 0;; ++hops) {
        const auto child = one_row("SELECT dir_row, 0 FROM dirs WHERE volume_id = ?1 AND "
                                   "parent_dir_row = ?2 LIMIT 1", volume_id, leaf);
        if (!child)
            return std::unexpected(std::move(child.error()));
        if (!*child)
            break;
        if (hops >= kMaxStoredDirDepth)
            return std::unexpected(std::format("directory {} is nested past {} levels", dir_row, kMaxStoredDirDepth));
        leaf = **child;
    }
    auto removed = evict_batch_locked(leaf, batch_rows);
    if (!removed)
        return std::unexpected(std::move(removed.error()));
    step.removed = *removed;
    const auto names_left = one_row("SELECT path_row, 0 FROM paths WHERE dir_row = ?1 LIMIT 1", leaf);
    if (!names_left)
        return std::unexpected(std::move(names_left.error()));
    const bool empty = !*names_left;
    if (empty && (leaf != dir_row || !keep_row)) {
        if (auto r = run_write(db_.get(), "DELETE FROM dirs WHERE dir_row = ?1", leaf); !r)
            return std::unexpected(std::move(r.error()));
    }
    step.done = leaf == dir_row && empty;
    return step;
}

std::expected<void, std::string> ImprintDb::doom_dirs_locked(int64_t volume_id, std::span<const int64_t> dir_rows) {
    for (const int64_t row : dir_rows) {
        if (auto r = run_write(db_.get(), "UPDATE dirs SET doomed = 1 WHERE dir_row = ?1 AND volume_id = ?2", row,
                               volume_id);
            !r)
            return std::unexpected(std::move(r.error()));
    }
    return {};
}

std::expected<FencedWrite, std::string> ImprintDb::doom_dirs(const WriteFence& fence, int64_t volume_id,
                                                             std::span<const int64_t> dir_rows, int64_t now) {
    return in_write_txn([&]() -> std::expected<FencedWrite, std::string> {
        const auto holds = fence_holds_locked(fence);
        if (!holds)
            return std::unexpected(std::move(holds.error()));
        if (!*holds)
            return FencedWrite::stale;
        if (auto r = doom_dirs_locked(volume_id, dir_rows); !r)
            return std::unexpected(std::move(r.error()));
        if (auto r = settle_volume_locked(volume_id, now); !r)
            return std::unexpected(std::move(r.error()));
        return FencedWrite::stored;
    });
}

std::expected<PurgeStep, std::string> ImprintDb::purge_doomed(const WriteFence& fence, int64_t volume_id,
                                                              int64_t max_rows, int64_t now) {
    return in_write_txn([&]() -> std::expected<PurgeStep, std::string> {
        const auto holds = fence_holds_locked(fence);
        if (!holds)
            return std::unexpected(std::move(holds.error()));
        PurgeStep step;
        if (!*holds) {
            step.stale = true;
            return step;
        }
        // The top row of one doomed subtree; a volume's root row is emptied and kept.
        const auto top = select_pairs(db_.get(),
                                      "SELECT dir_row, parent_dir_row IS NULL FROM dirs WHERE volume_id = ?1 AND "
                                      "doomed = 1 ORDER BY dir_row LIMIT 1",
                                      volume_id);
        if (!top)
            return std::unexpected(std::move(top.error()));
        if (top->empty()) {
            step.done = true;
            return step;
        }
        const int64_t row = top->front().first;
        const bool keep_row = top->front().second != 0;
        auto purged = purge_dir_locked(volume_id, row, keep_row, max_rows);
        if (!purged)
            return std::unexpected(std::move(purged.error()));
        step = *purged;
        if (step.done && keep_row) {
            if (auto r = run_write(db_.get(), "UPDATE dirs SET doomed = 0 WHERE dir_row = ?1", row); !r)
                return std::unexpected(std::move(r.error()));
        }
        // Done means no doomed directory is left on the volume, not that this subtree is.
        const auto more = select_pairs(db_.get(),
                                       "SELECT count(*), 0 FROM (SELECT 1 FROM dirs WHERE volume_id = ?1 AND "
                                       "doomed = 1 LIMIT 1)",
                                       volume_id);
        if (!more)
            return std::unexpected(std::move(more.error()));
        step.done = more->front().first == 0;
        if (step.done) {
            if (auto r = settle_volume_locked(volume_id, now); !r)
                return std::unexpected(std::move(r.error()));
        }
        return step;
    });
}

std::expected<void, std::string> ImprintDb::remove_path(int64_t path_row) {
    const StoreCall call{*this};
    if (!call)
        return std::unexpected(call.refusal());
    auto txn = Txn::begin(db_.get());
    if (!txn)
        return std::unexpected(std::move(txn.error()));
    // The file goes with its last name; a hard-linked file keeps its other names.
    auto stmt = prepare(db_.get(), "DELETE FROM paths WHERE path_row = ?1 RETURNING file_row");
    if (!stmt)
        return std::unexpected(std::move(stmt.error()));
    if (!bind_all(stmt->get(), path_row))
        return std::unexpected(std::format("remove path: bind: {}", sqlite3_errmsg(db_.get())));
    int rc = sqlite3_step(stmt->get());
    if (rc == SQLITE_ROW) {
        const int64_t file_row = sqlite3_column_int64(stmt->get(), 0);
        rc = sqlite3_step(stmt->get());
        if (rc != SQLITE_DONE)
            return std::unexpected(std::format("remove path: {}", sqlite3_errmsg(db_.get())));
        auto orphan = prepare(db_.get(), "DELETE FROM files WHERE file_row = ?1 AND NOT EXISTS "
                                         "(SELECT 1 FROM paths WHERE file_row = ?1)");
        if (!orphan)
            return std::unexpected(std::move(orphan.error()));
        if (!bind_all(orphan->get(), file_row) || sqlite3_step(orphan->get()) != SQLITE_DONE)
            return std::unexpected(std::format("remove path: {}", sqlite3_errmsg(db_.get())));
    } else if (rc != SQLITE_DONE) {
        return std::unexpected(std::format("remove path: {}", sqlite3_errmsg(db_.get())));
    }
    return txn->commit();
}

namespace {

std::expected<int64_t, std::string> pragma_int(sqlite3* db, const std::string& sql) {
    auto stmt = prepare(db, sql.c_str());
    if (!stmt)
        return std::unexpected(std::move(stmt.error()));
    if (sqlite3_step(stmt->get()) != SQLITE_ROW)
        return std::unexpected(std::format("{}: {}", sql, sqlite3_errmsg(db)));
    return sqlite3_column_int64(stmt->get(), 0);
}

/// Size of `<main>-wal`: 0 when that file does not exist (a checkpointed database has none),
/// nullopt when it cannot be read. A failed measurement must not read as "no log".
std::optional<int64_t> wal_file_bytes(const std::filesystem::path& main_file) {
    namespace fs = std::filesystem;
    fs::path wal = main_file;
    wal += "-wal";
    std::error_code ec;
    const auto st = fs::status(wal, ec);
    if (st.type() == fs::file_type::not_found)
        return 0;
    if (ec || !fs::is_regular_file(st))
        return std::nullopt;
    const auto size = fs::file_size(wal, ec);
    if (ec)
        return std::nullopt;
    return static_cast<int64_t>(size);
}

} // namespace

std::expected<int64_t, std::string> ImprintDb::entry_count() {
    const StoreCall call{*this};
    if (!call)
        return std::unexpected(call.refusal());
    return pragma_int(db_.get(), "SELECT count(*) FROM paths");
}

StorageBytes ImprintDb::storage_bytes() {
    const StoreCall call{*this};
    if (!call)
        return StorageBytes{};
    return storage_bytes_locked();
}

StorageBytes ImprintDb::storage_bytes_locked() {
    StorageBytes b;
    const auto pages = pragma_int(db_.get(), "PRAGMA page_count");
    const auto free_pages = pragma_int(db_.get(), "PRAGMA freelist_count");
    const auto page_size = pragma_int(db_.get(), "PRAGMA page_size");
    const auto wal = wal_bytes_ ? wal_bytes_(path_) : wal_file_bytes(path_);
    if (!pages || !free_pages || !page_size || !wal)
        return b; // ok stays false: the figures are incomplete, never "an empty store"
    b.page_count = *pages;
    b.freelist_count = *free_pages;
    b.page_size = *page_size;
    b.wal_bytes = *wal;
    b.ok = true;
    return b;
}

std::expected<int64_t, std::string> ImprintDb::apply_budget(int64_t budget_bytes) {
    const StoreCall call{*this};
    if (!call)
        return std::unexpected(call.refusal());
    return apply_budget_locked(budget_bytes);
}

std::expected<int64_t, std::string> ImprintDb::apply_budget_locked(int64_t budget_bytes) {
    const auto page_size = pragma_int(db_.get(), "PRAGMA page_size");
    const auto pages = pragma_int(db_.get(), "PRAGMA page_count");
    if (!page_size || !pages)
        return std::unexpected(std::format("apply budget: {}", (!page_size ? page_size : pages).error()));
    // The limit never goes below the current page count: SQLite clamps a lower one, and reads 0 as
    // "report only". A lowered budget takes full effect once trim has brought the file under it
    // (trim applies this again).
    return pragma_int(db_.get(),
                      std::format("PRAGMA max_page_count={}",
                                  std::max(hard_ceiling_pages(budget_bytes, *page_size), *pages)));
}

std::expected<int64_t, std::string> ImprintDb::pragma_value(std::string_view name) {
    // The pragmas a caller asks for: the store's own settings and the page figures of the budget.
    constexpr std::string_view kReadable[] = {"auto_vacuum",   "foreign_keys", "journal_size_limit",
                                              "max_page_count", "page_count",   "page_size",
                                              "temp_store"};
    if (std::ranges::find(kReadable, name) == std::end(kReadable))
        return std::unexpected("not a readable pragma");
    const StoreCall call{*this};
    if (!call)
        return std::unexpected(call.refusal());
    return pragma_int(db_.get(), std::format("PRAGMA {}", name));
}

IndexingState ImprintDb::indexing_state_locked(const Settings& settings,
                                               std::optional<int64_t> free_disk_bytes) {
    BudgetInputs in;
    in.enabled = settings.enabled;
    in.budget_bytes = settings.budget_bytes;
    in.free_disk_floor_bytes = settings.free_disk_floor_bytes;
    in.bytes = storage_bytes_locked();
    in.free_disk_bytes = free_disk_bytes;
    return yuzu::imprint::indexing_state(in);
}

IndexingState ImprintDb::indexing_state_now(const Settings& settings,
                                            std::optional<int64_t> free_disk_bytes) {
    const StoreCall call{*this};
    if (!call)
        return IndexingState::measurement_failed;
    return indexing_state_locked(settings, free_disk_bytes);
}

std::expected<std::optional<IndexingState>, std::string>
ImprintDb::admit(const WriteFence& fence, int64_t volume_id, std::optional<int64_t> free_disk_bytes,
                 int64_t now) {
    return in_write_txn([&]() -> std::expected<std::optional<IndexingState>, std::string> {
        // The decision is made on the settings stored now, inside the transaction that writes the
        // volume state: a switch turned off or a list changed since the step read them is stale.
        const auto settings = fenced_settings_locked(fence);
        if (!settings)
            return std::unexpected(std::move(settings.error()));
        if (!*settings)
            return std::optional<IndexingState>{};
        const IndexingState decision = indexing_state_locked(**settings, free_disk_bytes);

        // The volume reads `capped` while the cap holds, and what its facts say once admission resumes: the
        // evicted scopes keep it out of `current` until a later pass has walked them again.
        auto volume = volume_locked(volume_id);
        if (!volume)
            return std::unexpected(std::move(volume.error()));
        if (decision == IndexingState::capped && volume->state != VolumeState::capped) {
            if (auto r = set_volume_state_locked(volume_id, VolumeState::capped, now); !r)
                return std::unexpected(std::move(r.error()));
        } else if (decision == IndexingState::active) {
            // Admission is open: each volume the cap held reads what its own facts say.
            const auto held = select_pairs(db_.get(), "SELECT volume_id, 0 FROM volumes WHERE state = 'capped'");
            if (!held)
                return std::unexpected(std::move(held.error()));
            for (const auto& [id, unused] : *held) {
                if (auto r = settle_volume_locked(id, now, false); !r)
                    return std::unexpected(std::move(r.error()));
            }
        }
        return std::optional<IndexingState>{decision};
    });
}

std::expected<int64_t, std::string> ImprintDb::evict_batch_locked(int64_t dir_row,
                                                                  int64_t batch_rows) {
    // The batch is selected first and deleted by row id: no sort, no temporary structure.
    std::vector<int64_t> batch;
    {
        auto sel = prepare(db_.get(), kEvictBatchSql);
        if (!sel)
            return std::unexpected(std::move(sel.error()));
        if (!bind_all(sel->get(), dir_row, std::max<int64_t>(batch_rows, 1)))
            return std::unexpected(std::format("evict: bind: {}", sqlite3_errmsg(db_.get())));
        int rc = SQLITE_OK;
        while ((rc = sqlite3_step(sel->get())) == SQLITE_ROW)
            batch.push_back(sqlite3_column_int64(sel->get(), 0));
        if (rc != SQLITE_DONE)
            return std::unexpected(std::format("evict: {}", sqlite3_errmsg(db_.get())));
    }
    // RETURNING answers each delete; sqlite3_changes() is not read (it is shared by every thread
    // that uses this FULLMUTEX connection).
    auto del = prepare(db_.get(), "DELETE FROM paths WHERE path_row = ?1 RETURNING file_row");
    auto orphan = prepare(db_.get(), "DELETE FROM files WHERE file_row = ?1 AND NOT EXISTS "
                                     "(SELECT 1 FROM paths WHERE file_row = ?1) RETURNING file_row");
    if (!del || !orphan)
        return std::unexpected(std::move(!del ? del.error() : orphan.error()));
    int64_t removed = 0;
    int rc = SQLITE_OK;
    for (const int64_t path_row : batch) {
        sqlite3_reset(del->get());
        if (!bind_all(del->get(), path_row))
            return std::unexpected(std::format("evict: bind: {}", sqlite3_errmsg(db_.get())));
        while ((rc = sqlite3_step(del->get())) == SQLITE_ROW) {
            const int64_t file_row = sqlite3_column_int64(del->get(), 0);
            ++removed;
            sqlite3_reset(orphan->get());
            if (!bind_all(orphan->get(), file_row))
                return std::unexpected(std::format("evict: bind: {}", sqlite3_errmsg(db_.get())));
            while ((rc = sqlite3_step(orphan->get())) == SQLITE_ROW) {
            }
            if (rc != SQLITE_DONE)
                return std::unexpected(std::format("evict: {}", sqlite3_errmsg(db_.get())));
        }
        if (rc != SQLITE_DONE)
            return std::unexpected(std::format("evict: {}", sqlite3_errmsg(db_.get())));
    }
    return removed;
}

std::expected<void, std::string> ImprintDb::add_evicted_locked(int64_t volume_id,
                                                               std::string_view scope,
                                                               int64_t entries, int64_t now) {
    auto cov = prepare(
        db_.get(),
        "INSERT INTO coverage(volume_id, scope_path, kind, entries, recorded_at, pass) "
        "VALUES (?1, ?2, 'evicted', ?3, ?4, COALESCE((SELECT pass FROM baseline_progress WHERE volume_id = ?1), 1)) "
        "ON CONFLICT(volume_id, scope_path, kind, reason) DO UPDATE SET "
        "entries = entries + excluded.entries, recorded_at = excluded.recorded_at, pass = excluded.pass");
    if (!cov)
        return std::unexpected(std::move(cov.error()));
    if (!bind_all(cov->get(), volume_id, scope, entries, now) ||
        sqlite3_step(cov->get()) != SQLITE_DONE)
        return std::unexpected(std::format("evict: coverage: {}", sqlite3_errmsg(db_.get())));
    return {};
}

std::expected<EvictResult, std::string> ImprintDb::evict_coldest(int64_t volume_id,
                                                                 int64_t batch_rows, int64_t now) {
    return in_write_txn([&]() -> std::expected<EvictResult, std::string> {
        auto volume = volume_locked(volume_id);
        if (!volume)
            return std::unexpected(std::move(volume.error()));
        return evict_coldest_locked(*volume, batch_rows, now);
    });
}

std::expected<EvictResult, std::string>
ImprintDb::evict_coldest_locked(const VolumeRecord& volume_record, int64_t batch_rows, int64_t now) {
    const VolumeRecord* volume = &volume_record;
    const int64_t volume_id = volume_record.volume_id;

    EvictResult result;
    auto coldest = prepare(db_.get(), kColdestDirSql);
    if (!coldest)
        return std::unexpected(std::move(coldest.error()));
    if (!bind_all(coldest->get(), volume_id))
        return std::unexpected(std::format("evict: bind: {}", sqlite3_errmsg(db_.get())));
    const int rc = sqlite3_step(coldest->get());
    if (rc == SQLITE_DONE)
        return result; // nothing indexed on this volume
    if (rc != SQLITE_ROW)
        return std::unexpected(std::format("evict: {}", sqlite3_errmsg(db_.get())));
    const int64_t dir_row = sqlite3_column_int64(coldest->get(), 0);
    sqlite3_reset(coldest->get()); // no statement is left active: a merge commits between its batches

    auto scope = dir_scope_locked(dir_row, volume->mount_path);
    if (!scope)
        return std::unexpected(std::move(scope.error()));

    auto room = make_room_locked(*volume, *scope, now);
    if (!room)
        return std::unexpected(std::move(room.error()));
    if (!*room) {
        // No coverage row can be added or merged without a row for the whole volume: admission
        // stops and the volume reads capped, the index keeping what it holds.
        if (auto r = set_volume_state_locked(volume_id, VolumeState::capped, now); !r)
            return std::unexpected(std::move(r.error()));
        result.blocked = true;
        return result;
    }

    auto removed = evict_batch_locked(dir_row, batch_rows);
    if (!removed)
        return std::unexpected(std::move(removed.error()));
    result.entries = *removed;
    if (auto r = add_evicted_locked(volume_id, *scope, result.entries, now); !r)
        return std::unexpected(std::move(r.error()));
    // The cap holds the volume that lost rows, whichever volume asked: it leaves `current` with the row it just got.
    if (auto r = settle_volume_locked(volume_id, now, true); !r)
        return std::unexpected(std::move(r.error()));
    result.evicted = true;
    result.scope = std::move(*scope);
    return result;
}

std::expected<bool, std::string> ImprintDb::make_room_locked(const VolumeRecord& volume,
                                                             const std::string& scope, int64_t now) {
    // A scope that already has its row needs no new one.
    auto count = prepare(db_.get(), "SELECT count(*), sum(scope_path = ?2 AND kind = 'evicted') "
                                    "FROM coverage WHERE volume_id = ?1");
    if (!count)
        return std::unexpected(std::move(count.error()));
    const auto rows_now = [&]() -> std::expected<std::pair<int64_t, bool>, std::string> {
        sqlite3_reset(count->get());
        if (!bind_all(count->get(), volume.volume_id, std::string_view{scope}) ||
            sqlite3_step(count->get()) != SQLITE_ROW)
            return std::unexpected(std::format("coverage count: {}", sqlite3_errmsg(db_.get())));
        const std::pair out{sqlite3_column_int64(count->get(), 0), sqlite3_column_int64(count->get(), 1) != 0};
        sqlite3_reset(count->get()); // no statement is left active: a merge commits between its batches
        return out;
    };
    // The names every group coalesced in this call may remove, in all: one call never empties more.
    int64_t names_left = kMaxCoalesceNames;
    // Every pass either frees a row or lifts one to its parent, and a row is lifted at most as many
    // times as it is deep, so the pass count is bounded by the ceiling times a generous depth.
    for (int64_t pass = 0; pass <= max_coverage_rows_ * 8; ++pass) {
        const auto now_rows = rows_now();
        if (!now_rows)
            return std::unexpected(now_rows.error());
        if (now_rows->second || now_rows->first < max_coverage_rows_)
            return true;
        auto evicted = prepare(db_.get(), kCoalesceEvictedSql);
        if (!evicted)
            return std::unexpected(std::move(evicted.error()));
        if (!bind_all(evicted->get(), volume.volume_id))
            return std::unexpected(std::format("coalesce: bind: {}", sqlite3_errmsg(db_.get())));
        std::vector<std::string> paths;
        int rc = SQLITE_OK;
        while ((rc = sqlite3_step(evicted->get())) == SQLITE_ROW)
            paths.push_back(column_text(evicted->get(), 0).value_or(""));
        if (rc != SQLITE_DONE)
            return std::unexpected(std::format("coalesce: {}", sqlite3_errmsg(db_.get())));
        sqlite3_reset(evicted->get());
        const auto parent = choose_coalesce_parent(paths, volume.mount_path);
        if (!parent)
            return false;
        auto merged = coalesce_group_locked(volume, *parent, now, names_left);
        if (!merged)
            return std::unexpected(std::move(merged.error()));
        if (!*merged)
            return false;
    }
    return false;
}

std::expected<bool, std::string> ImprintDb::coalesce_group_locked(const VolumeRecord& volume,
                                                                  const std::string& parent,
                                                                  int64_t now, int64_t& names_left) {
    // The parent's directory row, walked down from the volume root by name.
    std::vector<int64_t> dirs;
    {
        auto step = prepare(db_.get(), "SELECT dir_row FROM dirs WHERE volume_id = ?1 AND "
                                       "parent_dir_row IS ?2 AND name = ?3");
        if (!step)
            return std::unexpected(std::move(step.error()));
        std::optional<int64_t> at;
        bool known = true;
        for (const auto& part : names_below(parent, volume.mount_path)) {
            sqlite3_reset(step->get());
            if (!known)
                break;
            if (!at) { // the volume root row has no parent and an empty name
                auto root = prepare(db_.get(), "SELECT dir_row FROM dirs WHERE volume_id = ?1 AND "
                                               "parent_dir_row IS NULL AND name = ''");
                if (!root || !bind_all(root->get(), volume.volume_id))
                    return std::unexpected(std::format("coalesce: {}", sqlite3_errmsg(db_.get())));
                if (sqlite3_step(root->get()) != SQLITE_ROW) {
                    known = false;
                    break;
                }
                at = sqlite3_column_int64(root->get(), 0);
            }
            if (!bind_all(step->get(), volume.volume_id, at, std::string_view{part}))
                return std::unexpected(std::format("coalesce: bind: {}", sqlite3_errmsg(db_.get())));
            if (sqlite3_step(step->get()) != SQLITE_ROW) {
                known = false;
                break;
            }
            at = sqlite3_column_int64(step->get(), 0);
        }
        if (known && at)
            dirs.push_back(*at);
    }
    // Breadth-first over the subtree, bounded: a subtree with more directories than the bound is
    // not coalesced, so one transaction never has to empty an unbounded tree.
    auto kids = prepare(db_.get(), "SELECT dir_row FROM dirs WHERE parent_dir_row = ?1");
    if (!kids)
        return std::unexpected(std::move(kids.error()));
    for (std::size_t i = 0; i < dirs.size(); ++i) {
        if (dirs.size() > static_cast<std::size_t>(kMaxCoalesceDirs))
            return false;
        sqlite3_reset(kids->get());
        if (!bind_all(kids->get(), dirs[i]))
            return std::unexpected(std::format("coalesce: bind: {}", sqlite3_errmsg(db_.get())));
        int rc = SQLITE_OK;
        while ((rc = sqlite3_step(kids->get())) == SQLITE_ROW)
            dirs.push_back(sqlite3_column_int64(kids->get(), 0));
        if (rc != SQLITE_DONE)
            return std::unexpected(std::format("coalesce: {}", sqlite3_errmsg(db_.get())));
    }
    sqlite3_reset(kids->get());
    if (dirs.size() > static_cast<std::size_t>(kMaxCoalesceDirs))
        return false;

    // Count the names the group holds before any is deleted, reading no further than the budget left:
    // a group with more names than one call may remove is not coalesced (nothing is deleted and the
    // caller reads capped), so one transaction never has to empty an unbounded tree.
    {
        auto count = prepare(db_.get(), kCoalesceNameCountSql);
        if (!count)
            return std::unexpected(std::move(count.error()));
        int64_t held = 0;
        for (const int64_t dir_row : dirs) {
            sqlite3_reset(count->get());
            if (!bind_all(count->get(), dir_row, names_left - held + 1) ||
                sqlite3_step(count->get()) != SQLITE_ROW)
                return std::unexpected(std::format("coalesce: count: {}", sqlite3_errmsg(db_.get())));
            held += sqlite3_column_int64(count->get(), 0);
            if (held > names_left)
                return false;
        }
        names_left -= held;
    }

    // The merge is several transactions, so its log stays inside the allowance. The parent's row is stored
    // FIRST, with the children's rows folded into it: from then on the whole subtree reads as evicted, so a
    // merge that is cut short names more as uncovered than it removed, never less.
    int64_t entries = 0;
    {
        auto fold = prepare(db_.get(),
                            "DELETE FROM coverage WHERE volume_id = ?1 AND kind = 'evicted' AND "
                            "substr(scope_path, 1, length(?2)) = ?2 AND "
                            "substr(scope_path, length(?2) + 1, 1) = '/' RETURNING entries");
        if (!fold)
            return std::unexpected(std::move(fold.error()));
        if (!bind_all(fold->get(), volume.volume_id, std::string_view{parent}))
            return std::unexpected(std::format("coalesce: bind: {}", sqlite3_errmsg(db_.get())));
        int rc = SQLITE_OK;
        while ((rc = sqlite3_step(fold->get())) == SQLITE_ROW)
            entries += sqlite3_column_int64(fold->get(), 0);
        if (rc != SQLITE_DONE)
            return std::unexpected(std::format("coalesce: {}", sqlite3_errmsg(db_.get())));
    }
    // Stores what the parent's row gains, commits it with the names it counts, and starts the next one.
    const auto commit_part = [&]() -> std::expected<void, std::string> {
        if (auto r = add_evicted_locked(volume.volume_id, parent, entries, now); !r)
            return r;
        entries = 0;
        return commit_merge_part_locked();
    };
    if (auto r = commit_part(); !r)
        return std::unexpected(std::move(r.error()));
    for (const int64_t dir_row : dirs) {
        for (;;) {
            const int64_t room = kCoalesceBatchRows - entries;
            auto removed = evict_batch_locked(dir_row, room);
            if (!removed)
                return std::unexpected(std::move(removed.error()));
            entries += *removed;
            if (*removed < room)
                break; // this directory is empty
            if (auto r = commit_part(); !r)
                return std::unexpected(std::move(r.error()));
        }
    }
    if (auto r = commit_part(); !r) // the eviction that follows is its own transaction
        return std::unexpected(std::move(r.error()));
    return true;
}

std::expected<void, std::string> ImprintDb::commit_merge_part_locked() {
    if (auto r = exec(db_.get(), "COMMIT"); !r)
        return r;
    // A busy checkpoint is not an error: the log then keeps growing and admission reads it.
    (void)sqlite3_wal_checkpoint_v2(db_.get(), nullptr, SQLITE_CHECKPOINT_TRUNCATE, nullptr, nullptr);
    if (between_merge_parts_)
        between_merge_parts_();
    return exec(db_.get(), "BEGIN IMMEDIATE");
}

std::expected<std::string, std::string> ImprintDb::dir_scope_locked(int64_t dir_row,
                                                                    const std::string& mount_path) {
    // Names from the directory up to the root, then joined below the mount path. Depth is bounded
    // by the walk that wrote the rows; the bound here only stops a corrupt parent cycle.
    auto up = prepare(db_.get(), "SELECT parent_dir_row, name FROM dirs WHERE dir_row = ?1");
    if (!up)
        return std::unexpected(std::move(up.error()));
    std::vector<std::string> names;
    std::optional<int64_t> at = dir_row;
    constexpr std::size_t kMaxDepth = kMaxStoredDirDepth;
    while (at && names.size() <= kMaxDepth) {
        sqlite3_reset(up->get());
        if (!bind_all(up->get(), *at) || sqlite3_step(up->get()) != SQLITE_ROW)
            return std::unexpected(std::format("directory {} is missing: {}", *at, sqlite3_errmsg(db_.get())));
        names.push_back(column_text(up->get(), 1).value_or(""));
        at = sqlite3_column_type(up->get(), 0) == SQLITE_NULL
                 ? std::nullopt
                 : std::optional<int64_t>{sqlite3_column_int64(up->get(), 0)};
    }
    if (at)
        return std::unexpected(std::format("directory {} is nested past {} levels", dir_row, kMaxDepth));
    std::string scope = mount_path;
    for (auto it = names.rbegin(); it != names.rend(); ++it) {
        if (!it->empty()) // the root row carries an empty name
            scope = join_scope(scope, *it);
    }
    return scope;
}

std::expected<int64_t, std::string> ImprintDb::trim(int64_t batch_pages) {
    const StoreCall call{*this};
    if (!call)
        return std::unexpected(call.refusal());
    return trim_locked(batch_pages);
}

std::expected<int64_t, std::string> ImprintDb::trim_locked(int64_t batch_pages) {
    const auto before = pragma_int(db_.get(), "PRAGMA page_count");
    if (!before)
        return std::unexpected(std::move(before.error()));
    const auto sql = std::format("PRAGMA incremental_vacuum({})", std::max<int64_t>(batch_pages, 1));
    if (auto r = exec(db_.get(), sql.c_str()); !r)
        return std::unexpected(std::move(r.error()));
    const auto after = pragma_int(db_.get(), "PRAGMA page_count");
    if (!after)
        return std::unexpected(std::move(after.error()));
    return *before - *after;
}

std::expected<std::optional<int64_t>, std::string> ImprintDb::coldest_volume_locked() {
    // The volume whose coldest directory is the coldest overall: one indexed selection per volume.
    auto volumes = prepare(db_.get(), "SELECT volume_id FROM volumes ORDER BY volume_id");
    auto coldest = prepare(db_.get(), kColdestDirSql);
    if (!volumes || !coldest)
        return std::unexpected(std::move(!volumes ? volumes.error() : coldest.error()));
    std::vector<int64_t> ids;
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(volumes->get())) == SQLITE_ROW)
        ids.push_back(sqlite3_column_int64(volumes->get(), 0));
    if (rc != SQLITE_DONE)
        return std::unexpected(std::format("coldest volume: {}", sqlite3_errmsg(db_.get())));
    std::optional<int64_t> best;
    std::pair<int64_t, int64_t> best_key{};
    for (const int64_t id : ids) {
        sqlite3_reset(coldest->get());
        if (!bind_all(coldest->get(), id))
            return std::unexpected(std::format("coldest volume: bind: {}", sqlite3_errmsg(db_.get())));
        rc = sqlite3_step(coldest->get());
        if (rc == SQLITE_DONE)
            continue;
        if (rc != SQLITE_ROW)
            return std::unexpected(std::format("coldest volume: {}", sqlite3_errmsg(db_.get())));
        const std::pair<int64_t, int64_t> key{sqlite3_column_int64(coldest->get(), 1),
                                              sqlite3_column_int64(coldest->get(), 0)};
        if (!best || key < best_key) {
            best = id;
            best_key = key;
        }
    }
    return best;
}

std::expected<std::optional<EvictResult>, std::string>
ImprintDb::evict_globally_coldest_locked(int64_t batch_rows, int64_t now) {
    const auto volume_id = coldest_volume_locked();
    if (!volume_id)
        return std::unexpected(std::move(volume_id.error()));
    if (!*volume_id)
        return std::optional<EvictResult>{};
    auto volume = volume_locked(**volume_id);
    if (!volume)
        return std::unexpected(std::move(volume.error()));
    auto evicted = evict_coldest_locked(*volume, batch_rows, now);
    if (!evicted)
        return std::unexpected(std::move(evicted.error()));
    return std::optional<EvictResult>{std::move(*evicted)};
}

std::expected<MakeRoom, std::string> ImprintDb::make_room(const WriteFence& fence,
                                                          std::optional<int64_t> free_disk_bytes,
                                                          int64_t batch_rows, int64_t now) {
    auto made = in_write_txn([&]() -> std::expected<MakeRoom, std::string> {
        const auto settings = fenced_settings_locked(fence);
        if (!settings)
            return std::unexpected(std::move(settings.error()));
        if (!*settings)
            return MakeRoom::stale;
        if (indexing_state_locked(**settings, free_disk_bytes) != IndexingState::capped)
            return MakeRoom::not_capped;
        // The pages fit and the log does not: no name is evicted for a log (it is checkpointed below).
        if (!pages_at_target((*settings)->budget_bytes, storage_bytes_locked()))
            return MakeRoom::checkpointed;
        auto evicted = evict_globally_coldest_locked(batch_rows, now);
        if (!evicted)
            return std::unexpected(std::move(evicted.error()));
        return *evicted && (*evicted)->evicted ? MakeRoom::evicted : MakeRoom::nothing_to_evict;
    });
    if (made && *made == MakeRoom::checkpointed) {
        // After the commit: a checkpoint is refused inside a transaction. A busy one is not an error; the log
        // keeps its size and the next tick asks again.
        if (const StoreCall call{*this}; call)
            (void)sqlite3_wal_checkpoint_v2(db_.get(), nullptr, SQLITE_CHECKPOINT_TRUNCATE, nullptr, nullptr);
    }
    return made;
}

std::expected<BudgetStep, std::string> ImprintDb::enforce_budget(int64_t batch_rows,
                                                                 int64_t batch_pages, int64_t now) {
    const StoreCall call{*this};
    if (!call)
        return std::unexpected(call.refusal());
    BudgetStep step;
    const auto stored = settings_locked();
    if (!stored)
        return std::unexpected(std::move(stored.error()));
    const Settings& settings = *stored;
    if (!settings.enabled)
        return step; // off: the index is kept and inert, and nothing is written
    if (auto r = apply_budget_locked(settings.budget_bytes); !r)
        return std::unexpected(std::move(r.error()));
    const auto bytes = storage_bytes_locked();
    if (!bytes.ok)
        return std::unexpected("the store's size could not be read");
    if (!reduction_pending(settings.budget_bytes, bytes))
        return step;
    step.pending = true;

    if (bytes.freelist_count > 0) {
        // Free pages cost nothing to return: they go before any entry is evicted.
        auto freed = trim_locked(batch_pages);
        if (!freed)
            return std::unexpected(std::move(freed.error()));
        step.freed_pages = *freed;
    } else {
        auto txn = Txn::begin(db_.get());
        if (!txn)
            return std::unexpected(std::move(txn.error()));
        auto evicted = evict_globally_coldest_locked(batch_rows, now);
        if (!evicted)
            return std::unexpected(std::move(evicted.error()));
        if (auto c = txn->commit(); !c)
            return std::unexpected(std::move(c.error()));
        if (!*evicted) {
            step.stuck = true; // larger than the budget, with no entry to evict
            return step;
        }
        step.evicted_names = (*evicted)->entries;
        step.stuck = (*evicted)->blocked || !(*evicted)->evicted;
    }
    if (auto r = apply_budget_locked(settings.budget_bytes); !r)
        return std::unexpected(std::move(r.error()));
    step.pending = reduction_pending(settings.budget_bytes, storage_bytes_locked());
    return step;
}

} // namespace yuzu::imprint
