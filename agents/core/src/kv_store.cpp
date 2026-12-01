/**
 * kv_store.cpp -- Persistent SQLite-backed key-value storage for plugins
 *
 * Table schema:
 *   CREATE TABLE IF NOT EXISTS kv_store (
 *       plugin     TEXT NOT NULL,
 *       key        TEXT NOT NULL,
 *       value      TEXT,
 *       updated_at INTEGER,
 *       PRIMARY KEY(plugin, key)
 *   );
 *
 * All queries use parameterized SQL to prevent injection.
 * A std::mutex guards all sqlite3* access for thread safety (Darwin pitfall).
 */

#include <yuzu/agent/kv_store.hpp>

#include "kv_store_quarantine.hpp"

#include <sqlite3.h>
#include <spdlog/spdlog.h>

#ifdef _WIN32
#include <win_no_reparse_open.hpp>
#include <win_owner_only_db_dacl.hpp>
#endif

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <format>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

namespace yuzu::agent {

namespace {

int64_t now_epoch_seconds() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

// Build the LIKE operand for a prefix match: escape the wildcards SQLite's LIKE would otherwise
// interpret ('%', '_') and the escape char itself, then append '%'. Every prefix-scanning query
// pairs this with ESCAPE '\'. Extracted so the four call sites (list, list_entries,
// namespace_size, list_keys_sized) cannot drift - an unescaped '_' silently widens the scan to
// keys the caller never asked for.
std::string escape_like_prefix(std::string_view prefix) {
    std::string escaped;
    escaped.reserve(prefix.size() + 1);
    for (char c : prefix) {
        if (c == '%' || c == '_' || c == '\\')
            escaped += '\\';
        escaped += c;
    }
    escaped += '%';
    return escaped;
}

// How long the busy handler sleeps between retries of a locked database, by `count` (the number
// of retries SQLite has already made in this wait): 1, 2, 5, then 10 ms from the fourth retry on.
// SQLite's own sqlite3_busy_timeout() handler starts with the same 1, 2, 5, 10 ms and then climbs
// (15, 20, 25, 25, 25, 50, 50, then 100 ms); this one stays at 10 ms, so a lock released late in a
// long wait is noticed within about 10 ms instead of up to 100 ms later, and 10 ms is still long
// enough to keep a long wait from busy-spinning. The sleep grids differ after the fourth retry,
// so a hold of 29 to 33 ms or 49 to 53 ms can cost up to about 5 ms MORE than with SQLite's own
// handler (measured on Linux, SQLite 3.52, medians of 5: a 52 ms hold returned in 58.6 ms against
// 54.7 ms).
// The wait itself never undershoots its budget: the handler compares steady_clock readings
// and gives up only once the budget has elapsed. The sleeps do round UP on a platform with a
// coarse timer. Measured on macOS, one run of 200 sleeps per request: medians of 1.52, 3.03,
// 7.53 and 15.03 ms for 1, 2, 5 and 10 ms, so there the head of the ladder still helps and only
// the 10 ms tail rounds to about 15 ms. Windows rounds sleeps to its timer tick (about 15.6 ms
// by default; derived from the Sleep documentation, not measured here), so a wait can overshoot
// its budget by up to one tick there.
constexpr std::array<std::chrono::milliseconds, 4> kBusyRetryLadder{
    std::chrono::milliseconds{1}, std::chrono::milliseconds{2}, std::chrono::milliseconds{5},
    std::chrono::milliseconds{10}};

std::chrono::milliseconds busy_retry_sleep(int count) noexcept {
    const auto idx = count < 0 ? std::size_t{0}
                               : (std::min)(static_cast<std::size_t>(count),
                                            kBusyRetryLadder.size() - 1);
    return kBusyRetryLadder[idx];
}

struct StmtDeleter {
    void operator()(sqlite3_stmt* s) const { sqlite3_finalize(s); }
};
using StmtPtr = std::unique_ptr<sqlite3_stmt, StmtDeleter>;

// RAII: ROLLBACK on ANY early return between BEGIN and a successful COMMIT unless disarmed,
// so a hand-rolled transaction stays balanced against a future added early-return
// (cpp-safety review). Disarmed only after COMMIT succeeds. Shared by del_keys and
// rename_plugin. SQLite rolls a transaction back by itself after some statement errors
// (SQLITE_FULL, SQLITE_IOERR, SQLITE_NOMEM), and then there is nothing left to roll back, so the
// explicit ROLLBACK runs only while the connection is still inside the transaction. A ROLLBACK
// that then fails, or that leaves the connection inside a transaction, is logged: the callers
// finalize their statements first, so neither is expected, and the line makes the case visible
// rather than silent (the next BEGIN on the connection would otherwise be the first sign).
struct TxnGuard {
    sqlite3* db;
    bool committed{false};
    ~TxnGuard() {
        if (committed || sqlite3_get_autocommit(db) != 0)
            return;
        if (sqlite3_exec(db, "ROLLBACK", nullptr, nullptr, nullptr) != SQLITE_OK)
            spdlog::error("KvStore: ROLLBACK failed: {}", sqlite3_errmsg(db));
        if (sqlite3_get_autocommit(db) == 0)
            spdlog::error("KvStore: connection still inside a transaction after ROLLBACK");
    }
};

} // namespace

// The busy handler's context (see KvBusyState's declaration in kv_store.hpp).
struct KvBusyState {
    std::atomic<std::int64_t> budget_ms{0};
};

namespace {

// The wait clock of the busy handler below. Namespace-level and constinit, so it is constant
// initialised (no TLS init wrapper or guard on the hot path, enforced by the compiler) and
// trivially destructible. The wait runs entirely on the calling thread.
constexpr int kNoPreviousCount = -2; // never a count SQLite passes, so the first call restarts

struct WaitClock {
    std::chrono::steady_clock::time_point start{};
    int last_count{kNoPreviousCount};
};
constinit thread_local WaitClock t_wait;
// A non-trivial destructor would register a TLS destructor on every thread that waits.
static_assert(std::is_trivially_destructible_v<WaitClock>);

// Forget the previous handler call on this thread, so the next one restarts the clock.
void reset_wait_chain() noexcept {
    t_wait.last_count = kNoPreviousCount;
}

// sqlite3_busy_handler callback (#5604). Runs on the waiting thread WITH the connection mutex
// held, so it may ONLY read the atomic budget and sleep: no logging, no locks, no allocation.
//
// `count` is the number of retries SQLite has already made in ONE lock wait. SQLite calls the
// handler with consecutive counts 0, 1, 2, ... while a wait continues. It resets the count to 0
// when a statement step starts, at the end of a prepare, and for a PRAGMA, a checkpoint and
// sqlite3_busy_handler(); it does not reset it when a step ends. So the counts stay consecutive
// across everything inside one step, including a second lock wait (a rollback-journal step can
// wait for the writer lock and then again for EXCLUSIVE at commit).
//
// The clock restarts whenever a call does not continue the previous one on this thread: count
// <= 0, or a count other than the previous count + 1 (a fresh thread, another store). Continuity
// is judged by the count, not by elapsed time, so a scheduler stall or one of SQLite's own
// sleeps inside a wait (its WAL-index retries sleep outside this handler) does not renew the
// budget. Every public KvStore method except open() also calls reset_wait_chain() on entry
// (CallLock), so a handler call whose count happens to equal the last count of an EARLIER call,
// such as a prepare-time wait after a step that waited, restarts instead of inheriting that
// call's start. What remains is a second wait inside ONE statement step: it continues the first
// wait's count and shares its clock, so the budget is per statement step (a busy wait that
// continues within one statement step shares one budget), the same as sqlite3_busy_timeout()'s.
// One more case remains inside a single call: SQLite zeroes its count at the END of a prepare,
// not at its start (sqlite3.c 3.52), so a wait during a prepare that follows a step that waited
// continues that step's clock. That gives up earlier and never waits longer. The only prepares
// that follow a waiting step are the COMMIT and ROLLBACK of del_keys; they read no table and the
// schema is already loaded, so they are not expected to wait (not measured). No other method
// prepares after a waiting step. When the handler gives up it forgets the count too.
//
// `count <= 0` also keeps the `count - 1` below away from INT_MIN. For count == 0 it is
// redundant today (last_count is never -1: it is either kNoPreviousCount or a count SQLite
// passed), so it only guards inputs outside the contract.
//
// Returning 0 makes the pending call fail with SQLITE_BUSY. The budget is re-read on every retry,
// so lowering it from another thread cuts a wait that is already in progress, which
// sqlite3_busy_timeout() cannot do (it would block behind the connection mutex this wait holds).
int kv_busy_handler(void* ctx, int count) noexcept {
    const auto now = std::chrono::steady_clock::now();
    if (count <= 0 || count - 1 != t_wait.last_count)
        t_wait.start = now;
    t_wait.last_count = count;
    const auto* busy = static_cast<const KvBusyState*>(ctx);
    const auto limit = std::chrono::milliseconds{busy->budget_ms.load(std::memory_order_relaxed)};
    if (now - t_wait.start >= limit) {
        reset_wait_chain();
        return 0;
    }
    std::this_thread::sleep_for(busy_retry_sleep(count));
    return 1;
}

// Takes the connection mutex for one public KvStore call and starts the call with a fresh wait
// chain (see kv_busy_handler). Every method except open() uses it, so no call can continue the
// count series of an earlier one.
class [[nodiscard]] CallLock {
public:
    explicit CallLock(std::mutex& mu) : lock_{mu} { reset_wait_chain(); }
    CallLock(const CallLock&) = delete;
    CallLock& operator=(const CallLock&) = delete;
    CallLock(CallLock&&) = delete;
    CallLock& operator=(CallLock&&) = delete;

private:
    std::lock_guard<std::mutex> lock_;
};

#ifdef _WIN32
// ── Windows: protected owner-only DACL on kv_store.db and its recovery ──────────────────────────
//
// The mechanism is yuzu::win::secure_db_files (agents/shared/win_owner_only_db_dacl.hpp), shared
// with echo.db; the notes it returns are logged here, under this store's prefix.
yuzu::win::SecuredDbFiles secure_kv_db_files(const std::filesystem::path& db,
                                             yuzu::win::OwnerOnlyDbDacl& dacl) {
    auto secured = yuzu::win::secure_db_files(db, dacl, "kv_store.db");
    for (const auto& note : secured.notes)
        spdlog::warn("KvStore: {}", note);
    return secured;
}

// The refusal for a kv_store.db name that answered access denied to the pass and is not moved. The
// open fails with it, so such a name is never handed to SQLite.
std::string unexamined_main_refusal(const std::filesystem::path& db) {
    return std::format("kv_store.db at {} could not be examined (error 5), and was not opened: "
                       "check what is at that name as an administrator, then restart the agent",
                       yuzu::win::from_wide(db.c_str())); // never path::string()
}

// A Win32 error as the error_code the quarantine primitive reads: a taken name is file_exists.
std::error_code win_error_code(DWORD rc) {
    if (rc == ERROR_ALREADY_EXISTS || rc == ERROR_FILE_EXISTS)
        return std::make_error_code(std::errc::file_exists);
    return std::error_code(static_cast<int>(rc), std::system_category());
}

// Move `from` to `to` in ONE rename that never replaces: no error, or the Win32 error
// (errc::file_exists when `to` is taken). The file is never read, and nothing is left behind
// when it fails: there is no second name at any point. A holder without delete sharing refuses the
// DELETE open (32), and while this handle is open no such holder can arrive.
// The file is opened for DELETE with CreateFileW. Only when that answers access denied (the account
// has no entry on the file, and CreateFileW adds SYNCHRONIZE, which the directory cannot grant) is
// it opened through one native call asking DELETE and nothing else
// (open_file_for_delete_no_reparse). Measured on a Windows host before this was written: an
// ordinary open or rename of such a file answers error 5, while that native open succeeds and the
// rename through its handle works. The rename keeps the file's owner and access control list.
std::error_code rename_no_replace(const std::filesystem::path& from,
                                  const std::filesystem::path& to) {
    // Both names absolute: the native open takes a drive-letter path, FILE_RENAME_INFO a full one.
    std::error_code aec;
    std::filesystem::path src = std::filesystem::absolute(from, aec);
    if (aec)
        src = from;
    std::filesystem::path dst = std::filesystem::absolute(to, aec);
    if (aec)
        dst = to;

    HANDLE raw = ::CreateFileW(src.c_str(), DELETE,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                               nullptr);
    const DWORD open_err = ::GetLastError(); // read at once, before anything can overwrite it
    yuzu::win::NoReparseHandle file{raw};    // owned from this statement on
    if (raw == INVALID_HANDLE_VALUE) {
        if (open_err != ERROR_ACCESS_DENIED)
            return win_error_code(open_err); // a sharing violation (32) or other: no second try
        auto native = yuzu::win::open_file_for_delete_no_reparse(src.native());
        if (native.status != yuzu::win::NoReparseOpen::ok) {
            // The error returned is the first open's. This line says what the second one answered.
            spdlog::warn("KvStore: the delete-only open of {} failed too (NTSTATUS 0x{:08X}; 0 "
                         "means it was refused before that call)",
                         yuzu::win::from_wide(src.c_str()),
                         static_cast<std::uint32_t>(native.nt_status));
            return win_error_code(ERROR_ACCESS_DENIED);
        }
        file = std::move(native.file);
    }

    // FILE_RENAME_INFO with the name payload after the struct, as agents/core/src/updater.cpp
    // builds it, but FileRenameInfo (not Ex) and ReplaceIfExists FALSE: it must never replace.
    // FileNameLength is bytes, without the terminator.
    const std::wstring& target = dst.native();
    const std::size_t name_bytes = target.size() * sizeof(wchar_t);
    static_assert(alignof(FILE_RENAME_INFO) <= __STDCPP_DEFAULT_NEW_ALIGNMENT__);
    std::vector<std::byte> buf(offsetof(FILE_RENAME_INFO, FileName) + name_bytes + sizeof(wchar_t));
    auto* info = std::launder(reinterpret_cast<FILE_RENAME_INFO*>(buf.data()));
    info->ReplaceIfExists = FALSE;
    info->RootDirectory = nullptr;
    info->FileNameLength = static_cast<DWORD>(name_bytes);
    std::memcpy(info->FileName, target.data(), name_bytes);
    if (!::SetFileInformationByHandle(file.get(), FileRenameInfo, info,
                                      static_cast<DWORD>(buf.size())))
        return win_error_code(::GetLastError());
    return {};
}

// What the quarantine primitive is handed on Windows: the main file and a non-empty sidecar move by
// the no-replace rename above, and an empty sidecar or an old aside file is removed by
// delete_planted_file, whose last resort DeleteFileW removes a file the account has no entry on
// when the directory grants the delete. With claim set the primitive never copies: a sidecar that
// cannot be renamed is never read, and the whole move is undone. link and copy stay unset.
yuzu::shared::sqlite_quarantine::FsOps kv_move_ops() {
    yuzu::shared::sqlite_quarantine::FsOps ops;
    const auto rename = [](const std::filesystem::path& from, const std::filesystem::path& to,
                           std::error_code& ec) {
        ec = rename_no_replace(from, to);
    };
    ops.claim = rename;
    ops.move = rename;
    ops.remove = [](const std::filesystem::path& name, std::error_code& ec) {
        const DWORD rc = yuzu::win::delete_planted_file(name);
        // std::filesystem::remove treats an absent file as no error; so does this.
        const bool gone = rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND ||
                          rc == ERROR_PATH_NOT_FOUND;
        ec = gone ? std::error_code{} : win_error_code(rc);
    };
    return ops;
}

// Whether a file created beside `db` now reads back as the agent's own. Only then is a store moved
// aside. Where such a file does not read as the agent's own (measured on a Windows host on FAT32
// and exFAT, where its owner reads S-1-1-0), its owner cannot be read (that counts as not ours), or
// it cannot be created, nothing says anything about kv_store.db, and a move at every start would
// age the original out of the kept aside stores. The file is deleted when its handle closes.
bool new_file_reads_as_ours(const std::filesystem::path& db, yuzu::win::OwnerOnlyDbDacl& dacl) {
    LARGE_INTEGER ticks{};
    ::QueryPerformanceCounter(&ticks);
    std::filesystem::path scratch = db;
    scratch += std::format(".owner-probe-{}-{}", ::GetCurrentProcessId(), ticks.QuadPart);
    HANDLE raw =
        ::CreateFileW(scratch.c_str(), READ_CONTROL | DELETE,
                      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, dacl.sa(), CREATE_NEW,
                      FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, nullptr);
    const DWORD create_err = ::GetLastError();  // read at once, before anything can overwrite it
    const yuzu::win::NoReparseHandle file{raw}; // owned from this statement on
    if (raw == INVALID_HANDLE_VALUE)
        spdlog::warn("KvStore: could not create {} to test the volume (error {})",
                     yuzu::win::from_wide(scratch.c_str()), create_err);
    return file.get() != INVALID_HANDLE_VALUE && dacl.owner_probe().owner_accepted(file.get());
}

struct KvSecured {
    std::optional<std::string> refusal;
    bool moved_aside = false;
};

// Secure the four files; when kv_store.db is not the agent's own, move it aside UNREAD and secure a
// fresh one. Idempotent on every open; at most one move and one retry per open.
//  - First, before anything can create kv_store.db: a -wal or -journal with data that a stopped
//    move left behind (sidecar_left_by_a_move) refuses the open and is named. Nothing is changed.
//  - A refusal that is not about a foreign or linked kv_store.db is returned as it is, and nothing
//    is moved: a main file that could not be opened to check it, a sidecar that could be neither
//    removed nor re-created beside the agent's own kv_store.db, or a sidecar left in place beside
//    one that is not established as the agent's own.
//  - The causes of a move: positive evidence (the main file's owner is none of SYSTEM, the
//    Administrators group and the agent account, or it has a second hard link), or BOTH opens of
//    the main file answered access denied (main_access_denied) while a regular file is at the name,
//    examined without following a link. A sharing violation, a busy database, a failed owner read,
//    a link, a directory or any SQLite result never moves a file.
//  - A name that answered access denied to the pass is either moved aside (a regular file, first
//    pass only) or fails the open: it is never handed to SQLite.
//  - Nothing is moved unless a file created beside the store just now reads back as the agent's own
//    (new_file_reads_as_ours).
//  - The pass judges no sidecar of a store that is moved: it returns at a foreign or linked main
//    file and goes no further after a closed one. The sidecars go with the main file by the same
//    rename, unread. One that is not empty and cannot be moved undoes the whole move. An EMPTY one
//    that cannot be removed does not: the main file moves, the second pass then judges that
//    sidecar, and the open can fail after the move.
//  - The move then must succeed; otherwise the open fails. kv_store.db is then back at its name,
//    unless the undo itself could not finish (the warnings say where each file is).
//  - Between the move and the second pass the kv_store.db name is free. The second pass judges
//    whatever is then at the name and never moves it (never a second move): when it refuses, or the
//    name answers access denied, the open fails for this start. The next start applies these rules
//    to what it finds there.
//  - The main file moves by one rename, so a crash leaves it under exactly one name, the live one
//    or the aside one. A crash after it moved and before a sidecar did leaves that sidecar at its
//    live name beside no kv_store.db. For a -wal or -journal that holds data the next open meets
//    the first rule above and refuses, so nothing removes it; that rule does not look for a -shm
//    or for an empty sidecar, and the next open goes on past one. A crash after the move and
//    before the create leaves no file, and the next open creates one.
//  - Only kv_store.db, its three sidecars, kv_store.db.planted-<digits>[-<digits>][sidecar] and the
//    short-lived kv_store.db.owner-probe-<pid>-<ticks> are ever created, changed or removed.
KvSecured secure_or_recover_kv_db_files(const std::filesystem::path& db,
                                        yuzu::win::OwnerOnlyDbDacl& dacl) {
    if (const auto left = kv_quarantine::sidecar_left_by_a_move(db)) {
        return {std::format("{} holds data, but kv_store.db is missing or empty and the directory "
                            "holds an aside store: a move aside may have stopped part way, and "
                            "this file may hold a store's latest changes. Nothing was changed: "
                            "move this file out of the data directory and keep it, then restart "
                            "the agent",
                            yuzu::win::from_wide(left->c_str())),
                false};
    }
    auto secured = secure_kv_db_files(db, dacl);
    if (secured.refusal && !secured.main_not_ours)
        return {std::move(secured.refusal), false}; // not a foreign or linked store: never a move
    if (!secured.main_not_ours && !secured.main_access_denied)
        return {};
    if (!secured.main_not_ours && !yuzu::shared::sqlite_quarantine::is_regular_file_no_follow(db))
        return {unexamined_main_refusal(db), false}; // not a regular file there: never opened

    const std::string name = yuzu::win::from_wide(db.c_str()); // never path::string()
    const std::string why =
        secured.main_not_ours
            ? *secured.main_not_ours
            : std::string{"answers access denied (error 5), so its owner could not be read (usually "
                          "its permissions deny the agent account; a security product or a pending "
                          "delete can answer the same)"};
    const std::string refusal =
        secured.refusal
            ? *secured.refusal
            : std::format("kv_store.db at {} {}, and was not opened: check the files first, as "
                          "the upgrading guide describes, and only if its stop rule allows set "
                          "the owner of kv_store.db, kv_store.db-wal, kv_store.db-shm and "
                          "kv_store.db-journal to the Administrators group and grant the agent "
                          "account full control on them, or move the four files aside, then "
                          "restart the agent",
                          name, why);
    if (!new_file_reads_as_ours(db, dacl)) {
        // Nothing here shows that this store is not the agent's own, so this is built without
        // `refusal`: its remedy must not be offered for this store.
        return {std::format("kv_store.db at {} {}, and was not opened or moved: a file created "
                            "beside it just now does not read as the agent's own either, or could "
                            "not be created, so nothing here shows that this store is not the "
                            "agent's own. Do not remove it or change its owner: check that the "
                            "agent can create files in the data directory, and that the directory "
                            "is on a local volume that records who owns each file",
                            name, why),
                false};
    }

    spdlog::warn("KvStore: kv_store.db at {} {}; moving it aside unread", name, why);
    const auto moved =
        kv_quarantine::move_refused_store_aside(db, now_epoch_seconds(), kv_move_ops());
    for (const auto& note : moved.notes)
        spdlog::warn("KvStore: {}", note);
    if (!moved.dest) {
        return {refusal + "; kv_store.db cannot be moved aside (the warnings logged just before "
                          "this say why, and where its files are)",
                false};
    }
    spdlog::error("KvStore: kv_store.db at {} {}; it was moved aside unread to {} and a fresh "
                  "empty store will be created. Not carried over: Guardian rules, baselines, the "
                  "ordering epoch, the held policy generation, undelivered journal records and the "
                  "lost-event ledger, daily-sync state and settings, and plugin storage (the "
                  "firewall quarantine record, the saved firewall policy and the disabled-rules "
                  "list included). Of the aside stores named no later than this one, the newest {} "
                  "are kept",
                  name, why, yuzu::win::from_wide(moved.dest->c_str()),
                  kv_quarantine::kKeepRefused);
    for (const auto& pruned : moved.pruned)
        spdlog::warn("KvStore: removed old aside store {} (keeping the newest {})",
                     yuzu::win::from_wide(pruned.c_str()), kv_quarantine::kKeepRefused);
    // The pass judged no sidecar of the moved store, and a moved sidecar that passes the owner and
    // link tests may still carry an inherited ACL: protect it now.
    for (const auto& note :
         yuzu::win::secure_quarantined_sidecars(*moved.dest, dacl, "the KV store"))
        spdlog::warn("KvStore: {}", note);

    // The fresh protected main file and sidecars. Never a second move, whatever this reports.
    auto again = secure_kv_db_files(db, dacl);
    if (!again.refusal && again.main_access_denied)
        again.refusal = unexamined_main_refusal(db);
    return {std::move(again.refusal), true};
}
#endif // _WIN32

} // namespace

// Private constructor
KvStore::KvStore(sqlite3* db, std::unique_ptr<KvBusyState> busy, bool moved_aside_at_open)
    : db_{db}, busy_{std::move(busy)}, moved_aside_at_open_{moved_aside_at_open} {}

KvStore::~KvStore() {
    if (db_) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
}

KvStore::KvStore(KvStore&& other) noexcept
    : db_{other.db_}, busy_{std::move(other.busy_)},
      moved_aside_at_open_{other.moved_aside_at_open_} {
    other.db_ = nullptr;
}

KvStore& KvStore::operator=(KvStore&& other) noexcept {
    if (this != &other) {
        // Close the connection BEFORE releasing the context it points at. Defensive ordering,
        // not a measured need: closing a connection does not run the busy handler (SQLite's
        // close-time checkpoint passes no handler; 0 handler calls measured on Linux, SQLite
        // 3.52), but nothing here should rely on that staying true across SQLite versions.
        if (db_)
            sqlite3_close(db_);
        db_ = other.db_;
        busy_ = std::move(other.busy_);
        moved_aside_at_open_ = other.moved_aside_at_open_;
        other.db_ = nullptr;
    }
    return *this;
}

std::expected<KvStore, KvStoreError> KvStore::open(const std::filesystem::path& db_path) {
    // Ensure parent directory exists
    std::error_code ec;
    auto parent = db_path.parent_path();
    if (!parent.empty()) {
        std::filesystem::create_directories(parent, ec);
        if (ec) {
            return std::unexpected(KvStoreError{
                std::format("failed to create directory {}: {}", parent.string(), ec.message())});
        }
    }

    // The busy handler's context is allocated BEFORE the connection exists, so a failed
    // allocation (bad_alloc) has no sqlite3* to leak, and every later early return frees it
    // through the unique_ptr (#5604).
    auto busy = std::make_unique<KvBusyState>();
    busy->budget_ms.store(kKvStoreBusyTimeout.count(), std::memory_order_relaxed);

    // Whether THIS open moved a kv_store.db aside (Windows only); handed to the store below.
    bool moved_aside = false;
#ifdef _WIN32
    // Create or re-secure kv_store.db, -wal, -shm and -journal BEFORE SQLite touches them, and move
    // a main file that is not ours aside (see secure_or_recover_kv_db_files). The same `dacl`
    // serves the end-of-open pass below.
    yuzu::win::OwnerOnlyDbDacl dacl;
    if (!dacl.ok()) {
        // Without the DACL there is no token user to compare owners against, so the foreign-owner
        // and hard-link checks are skipped as well, and no cause is ever reported.
        spdlog::warn("KvStore: owner-only DACL not built (error {}); kv_store.db keeps the "
                     "directory's inherited ACL, and the owner and hard-link checks are skipped",
                     dacl.build_error());
    }
    {
        auto secured = secure_or_recover_kv_db_files(db_path, dacl);
        if (secured.refusal)
            return std::unexpected(KvStoreError{std::move(*secured.refusal)}); // no connection yet
        moved_aside = secured.moved_aside;
    }
#endif

    sqlite3* raw_db = nullptr;
    int rc = sqlite3_open_v2(db_path.string().c_str(), &raw_db,
                             SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
                             nullptr);
    // Owns the connection (a failed open hands one back too) until the KvStore does; `raw_db` only
    // borrows it below. Declared after `busy`, so every early return, a throw included, closes the
    // connection before the busy context is freed.
    std::unique_ptr<sqlite3, decltype(&sqlite3_close)> conn{raw_db, &sqlite3_close};
    if (rc != SQLITE_OK) {
        std::string err = raw_db ? sqlite3_errmsg(raw_db) : "unknown error";
        return std::unexpected(
            KvStoreError{std::format("failed to open kv_store.db: {}", err)});
    }

    // WAL mode for better concurrent read performance
    char* err_msg = nullptr;
    rc = sqlite3_exec(raw_db, "PRAGMA journal_mode=WAL", nullptr, nullptr, &err_msg);
    if (rc != SQLITE_OK) {
        spdlog::warn("KvStore: WAL mode failed: {}", err_msg ? err_msg : "unknown");
        sqlite3_free(err_msg);
    }

    // Durability level (UP-14): set synchronous=FULL explicitly so the level does not depend on
    // SQLite's compile-time default. If the connection already defaults to FULL (2), as the
    // measured vcpkg build does, this preserves that setting; otherwise it raises the setting
    // for every consumer of this connection (plugin KV, the Guardian journal, baselines, the
    // boot epoch). The Guardian boot-epoch claim refuses to issue an epoch
    // unless pragma_synchronous() reports FULL or EXTRA. The read-back is a defensive check of
    // this connection's setting, not proof of media durability: it cannot show that the file
    // system honours fsync. (Unlike journal_mode, a refused synchronous change is not reported
    // as SQLITE_OK with the real level; inside a transaction it fails with an error, which
    // open()'s autocommit connection cannot reach. A build without PRAGMA support returns no
    // row, so the level reads -1 and the epoch claim reports ReadFailed.) A failure here is
    // logged and the store is still returned (config drift must not kill an agent); the epoch
    // claim's own gate then refuses a store that is not FULL.
    {
        char* sync_err = nullptr;
        rc = sqlite3_exec(raw_db, "PRAGMA synchronous=FULL", nullptr, nullptr, &sync_err);
        if (rc != SQLITE_OK)
            spdlog::warn("KvStore: setting synchronous=FULL failed: {}",
                         sync_err ? sync_err : "unknown");
        sqlite3_free(sync_err);

        int level = -1;
        sqlite3_stmt* raw_stmt = nullptr;
        if (sqlite3_prepare_v2(raw_db, "PRAGMA synchronous", -1, &raw_stmt, nullptr) == SQLITE_OK) {
            StmtPtr stmt(raw_stmt);
            if (sqlite3_step(stmt.get()) == SQLITE_ROW)
                level = sqlite3_column_int(stmt.get(), 0);
        }
        if (level < 2)
            spdlog::warn("KvStore: synchronous=FULL not in effect (got {}); power-loss "
                         "durability of the journal and the boot epoch is not guaranteed",
                         level);
    }

    // Busy handling for concurrent access (#5604): a handler reading an atomic budget instead of
    // sqlite3_busy_timeout(), so GuardianEngine::stop() can lower the budget lock-free and cut a
    // wait already in progress. Starts at kKvStoreBusyTimeout, the old behaviour. Installing a
    // handler on an open connection cannot fail (SQLite returns SQLITE_OK; SQLITE_MISUSE is only
    // reachable for a closed or invalid handle), so a non-OK result is unreachable here. It is
    // logged and tolerated rather than cleaned up by hand: the store then fails a locked write at
    // once instead of waiting, and set_busy_timeout() has nothing to lower.
    rc = sqlite3_busy_handler(raw_db, &kv_busy_handler, busy.get());
    if (rc != SQLITE_OK)
        spdlog::error("KvStore: installing the busy handler failed (rc={}); a locked database "
                      "will fail writes at once",
                      rc);

    // Create table.
    //
    // `key` MUST stay BINARY-collated (SQLite's default - do NOT add COLLATE NOCASE or any
    // other collation). Guardian's durable journal mints fixed-width keys whose leading field
    // is a zero-padded timestamp precisely so that `ORDER BY key` IS chronological order, and
    // its retention pass evicts oldest-first off that ordering. A collation change here would
    // silently reorder those scans and evict the wrong audit records - with nothing in that
    // component able to detect it, because it never sees this schema (governance Gate 3
    // architect). The PRIMARY KEY's implicit index is also what makes the prefix scans
    // ordered-by-key for free; see list_keys_sized.
    const char* create_sql = R"(
        CREATE TABLE IF NOT EXISTS kv_store (
            plugin     TEXT NOT NULL,
            key        TEXT NOT NULL,
            value      TEXT,
            updated_at INTEGER,
            PRIMARY KEY(plugin, key)
        )
    )";
    err_msg = nullptr;
    rc = sqlite3_exec(raw_db, create_sql, nullptr, nullptr, &err_msg);
    if (rc != SQLITE_OK) {
        std::string err = err_msg ? err_msg : "unknown error";
        sqlite3_free(err_msg);
        return std::unexpected(
            KvStoreError{std::format("failed to create kv_store table: {}", err)});
    }

#ifdef _WIN32
    // On a fresh (0-page) database SQLite deletes the pre-created -wal and -journal and re-creates
    // them with the inherited ACL on the first write; this pass re-secures them afterwards (the
    // same as echo.db); the recorded limit of that window is closed only by the directory's own
    // ACL (#5257). It never moves the main file: the connection is open on it. A main file that
    // answers access denied fails the open here.
    {
        const auto secured = secure_kv_db_files(db_path, dacl);
        if (secured.refusal)
            return std::unexpected(KvStoreError{*secured.refusal});
        if (secured.main_access_denied)
            return std::unexpected(KvStoreError{unexamined_main_refusal(db_path)});
    }
#endif

    spdlog::info("KvStore opened: {}", db_path.string());
    return KvStore{conn.release(), std::move(busy), moved_aside};
}

void KvStore::set_busy_timeout(std::chrono::milliseconds budget) noexcept {
    // Deliberately not under mu_: a call waiting on a locked database holds the connection
    // mutex (and mu_) for its whole wait, and the point is to shorten that wait.
    if (busy_) {
        // Clamped so a caller's value can never overflow the handler's millisecond-to-clock
        // conversion (a budget beyond about 9.2e12 ms overflows int64 nanoseconds, which is
        // undefined behaviour): negative and zero both mean "do not wait".
        const auto clamped = (std::clamp)(budget, kKvStoreMinBusyTimeout, kKvStoreMaxBusyTimeout);
        busy_->budget_ms.store(clamped.count(), std::memory_order_relaxed);
    }
}

int KvStore::busy_handler_for_test(int count) noexcept {
    return busy_ ? kv_busy_handler(busy_.get(), count) : 0;
}

std::chrono::milliseconds KvStore::busy_retry_sleep_for_test(int count) noexcept {
    return busy_retry_sleep(count);
}

std::chrono::milliseconds KvStore::busy_timeout_for_test() const noexcept {
    return busy_ ? std::chrono::milliseconds{busy_->budget_ms.load(std::memory_order_relaxed)}
                 : std::chrono::milliseconds{0};
}

bool KvStore::set(std::string_view plugin, std::string_view key, std::string_view value) {
    CallLock lock(mu_);
    if (!db_)
        return false;

    const char* sql = R"(
        INSERT INTO kv_store (plugin, key, value, updated_at)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(plugin, key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
    )";

    sqlite3_stmt* raw_stmt = nullptr;
    int rc = sqlite3_prepare_v2(db_, sql, -1, &raw_stmt, nullptr);
    if (rc != SQLITE_OK) {
        spdlog::error("KvStore::set prepare failed: {}", sqlite3_errmsg(db_));
        return false;
    }
    StmtPtr stmt(raw_stmt);

    sqlite3_bind_text(stmt.get(), 1, plugin.data(), static_cast<int>(plugin.size()), SQLITE_STATIC);
    sqlite3_bind_text(stmt.get(), 2, key.data(), static_cast<int>(key.size()), SQLITE_STATIC);
    sqlite3_bind_text(stmt.get(), 3, value.data(), static_cast<int>(value.size()), SQLITE_STATIC);
    sqlite3_bind_int64(stmt.get(), 4, now_epoch_seconds());

    rc = sqlite3_step(stmt.get());
    if (rc != SQLITE_DONE) {
        spdlog::error("KvStore::set step failed: {}", sqlite3_errmsg(db_));
        return false;
    }
    return true;
}

std::optional<std::string> KvStore::get(std::string_view plugin, std::string_view key) {
    CallLock lock(mu_);
    if (!db_)
        return std::nullopt;

    const char* sql = "SELECT value FROM kv_store WHERE plugin = ? AND key = ?";

    sqlite3_stmt* raw_stmt = nullptr;
    int rc = sqlite3_prepare_v2(db_, sql, -1, &raw_stmt, nullptr);
    if (rc != SQLITE_OK) {
        spdlog::error("KvStore::get prepare failed: {}", sqlite3_errmsg(db_));
        return std::nullopt;
    }
    StmtPtr stmt(raw_stmt);

    sqlite3_bind_text(stmt.get(), 1, plugin.data(), static_cast<int>(plugin.size()), SQLITE_STATIC);
    sqlite3_bind_text(stmt.get(), 2, key.data(), static_cast<int>(key.size()), SQLITE_STATIC);

    rc = sqlite3_step(stmt.get());
    if (rc == SQLITE_ROW) {
        auto text = reinterpret_cast<const char*>(sqlite3_column_text(stmt.get(), 0));
        return std::string(text ? text : "");
    }
    return std::nullopt;
}

bool KvStore::del(std::string_view plugin, std::string_view key) {
    CallLock lock(mu_);
    if (!db_)
        return false;

    const char* sql = "DELETE FROM kv_store WHERE plugin = ? AND key = ?";

    sqlite3_stmt* raw_stmt = nullptr;
    int rc = sqlite3_prepare_v2(db_, sql, -1, &raw_stmt, nullptr);
    if (rc != SQLITE_OK) {
        spdlog::error("KvStore::del prepare failed: {}", sqlite3_errmsg(db_));
        return false;
    }
    StmtPtr stmt(raw_stmt);

    sqlite3_bind_text(stmt.get(), 1, plugin.data(), static_cast<int>(plugin.size()), SQLITE_STATIC);
    sqlite3_bind_text(stmt.get(), 2, key.data(), static_cast<int>(key.size()), SQLITE_STATIC);

    rc = sqlite3_step(stmt.get());
    if (rc != SQLITE_DONE) {
        spdlog::error("KvStore::del step failed: {}", sqlite3_errmsg(db_));
        return false;
    }
    return true;
}

bool KvStore::exists(std::string_view plugin, std::string_view key) {
    return exists_checked(plugin, key).value_or(false);
}

std::optional<bool> KvStore::exists_checked(std::string_view plugin, std::string_view key) {
    CallLock lock(mu_);
    if (!db_)
        return std::nullopt;

    const char* sql = "SELECT 1 FROM kv_store WHERE plugin = ? AND key = ? LIMIT 1";

    sqlite3_stmt* raw_stmt = nullptr;
    int rc = sqlite3_prepare_v2(db_, sql, -1, &raw_stmt, nullptr);
    if (rc != SQLITE_OK) {
        spdlog::error("KvStore::exists prepare failed: {}", sqlite3_errmsg(db_));
        return std::nullopt;
    }
    StmtPtr stmt(raw_stmt);

    sqlite3_bind_text(stmt.get(), 1, plugin.data(), static_cast<int>(plugin.size()), SQLITE_STATIC);
    sqlite3_bind_text(stmt.get(), 2, key.data(), static_cast<int>(key.size()), SQLITE_STATIC);

    rc = sqlite3_step(stmt.get());
    if (rc == SQLITE_ROW)
        return true;
    if (rc == SQLITE_DONE)
        return false;
    // BUSY / IOERR / CORRUPT / ...: the row's presence is unknown, not proven absent.
    spdlog::error("KvStore::exists step failed: {}", sqlite3_errmsg(db_));
    return std::nullopt;
}

std::vector<std::string> KvStore::list(std::string_view plugin, std::string_view prefix) {
    CallLock lock(mu_);
    std::vector<std::string> result;
    if (!db_)
        return result;

    // L6: Escape LIKE wildcards (%, _, \) in the prefix to prevent unintended matching
    const std::string escaped_prefix = escape_like_prefix(prefix);

    const char* sql = "SELECT key FROM kv_store WHERE plugin = ? AND key LIKE ? ESCAPE '\\' ORDER BY key";

    sqlite3_stmt* raw_stmt = nullptr;
    int rc = sqlite3_prepare_v2(db_, sql, -1, &raw_stmt, nullptr);
    if (rc != SQLITE_OK) {
        spdlog::error("KvStore::list prepare failed: {}", sqlite3_errmsg(db_));
        return result;
    }
    StmtPtr stmt(raw_stmt);

    sqlite3_bind_text(stmt.get(), 1, plugin.data(), static_cast<int>(plugin.size()), SQLITE_STATIC);
    sqlite3_bind_text(stmt.get(), 2, escaped_prefix.c_str(), static_cast<int>(escaped_prefix.size()), SQLITE_STATIC);

    while (sqlite3_step(stmt.get()) == SQLITE_ROW) {
        auto text = reinterpret_cast<const char*>(sqlite3_column_text(stmt.get(), 0));
        if (text)
            result.emplace_back(text);
    }
    return result;
}

int KvStore::clear(std::string_view plugin) {
    CallLock lock(mu_);
    if (!db_)
        return 0;

    const char* sql = "DELETE FROM kv_store WHERE plugin = ?";

    sqlite3_stmt* raw_stmt = nullptr;
    int rc = sqlite3_prepare_v2(db_, sql, -1, &raw_stmt, nullptr);
    if (rc != SQLITE_OK) {
        spdlog::error("KvStore::clear prepare failed: {}", sqlite3_errmsg(db_));
        return 0;
    }
    StmtPtr stmt(raw_stmt);

    sqlite3_bind_text(stmt.get(), 1, plugin.data(), static_cast<int>(plugin.size()), SQLITE_STATIC);

    rc = sqlite3_step(stmt.get());
    if (rc != SQLITE_DONE) {
        spdlog::error("KvStore::clear step failed: {}", sqlite3_errmsg(db_));
        return 0;
    }
    return sqlite3_changes(db_);
}

std::expected<std::vector<KvRow>, KvStoreError>
KvStore::list_entries(std::string_view plugin, std::string_view prefix) {
    CallLock lock(mu_);
    std::vector<KvRow> result;
    if (!db_)
        return std::unexpected(KvStoreError{"kv_store is closed"});

    const std::string escaped_prefix = escape_like_prefix(prefix);

    const char* sql =
        "SELECT key, value FROM kv_store WHERE plugin = ? AND key LIKE ? ESCAPE '\\' ORDER BY key";
    sqlite3_stmt* raw_stmt = nullptr;
    int rc = sqlite3_prepare_v2(db_, sql, -1, &raw_stmt, nullptr);
    if (rc != SQLITE_OK)
        return std::unexpected(
            KvStoreError{std::format("list_entries prepare failed: {}", sqlite3_errmsg(db_))});
    StmtPtr stmt(raw_stmt);

    sqlite3_bind_text(stmt.get(), 1, plugin.data(), static_cast<int>(plugin.size()), SQLITE_STATIC);
    sqlite3_bind_text(stmt.get(), 2, escaped_prefix.c_str(),
                      static_cast<int>(escaped_prefix.size()), SQLITE_STATIC);

    while ((rc = sqlite3_step(stmt.get())) == SQLITE_ROW) {
        const auto* ktext = reinterpret_cast<const char*>(sqlite3_column_text(stmt.get(), 0));
        // Read the value as a BLOB so an embedded NUL is preserved (a corrupt
        // value must reach the parser intact to be quarantined, not silently
        // truncated by column_text).
        const auto* vblob = static_cast<const char*>(sqlite3_column_blob(stmt.get(), 1));
        const int vbytes = sqlite3_column_bytes(stmt.get(), 1);
        result.push_back(KvRow{ktext ? std::string(ktext) : std::string{},
                               vblob ? std::string(vblob, static_cast<std::size_t>(vbytes))
                                     : std::string{}});
    }
    // A mid-scan error must NOT be mistaken for end-of-rows (the raw list()
    // while-loop cannot tell the difference - that is the bug this fixes).
    if (rc != SQLITE_DONE)
        return std::unexpected(
            KvStoreError{std::format("list_entries step failed: {}", sqlite3_errmsg(db_))});
    return result;
}

std::expected<KvNamespaceSize, KvStoreError>
KvStore::namespace_size(std::string_view plugin, std::string_view prefix) {
    CallLock lock(mu_);
    if (!db_)
        return std::unexpected(KvStoreError{"kv_store is closed"});

    const std::string escaped_prefix = escape_like_prefix(prefix);

    // octet_length(value) is the BYTE length of the value's UTF-8 encoding - matching
    // KvRow::value.size() and persist()'s value.size() accounting. It is deliberately NOT bare
    // LENGTH(): LENGTH() on a TEXT column counts CHARACTERS, under-counting a multibyte value so
    // the byte gauge reads low - the one direction that loosens the write ceiling. It is chosen
    // over the equally byte-correct LENGTH(CAST(value AS BLOB)) because octet_length keeps
    // SQLite's header-only length path (no overflow-page reads on spilled values); available
    // since SQLite 3.43 (the vendored build is far newer). COALESCE covers the empty-set SUM
    // (NULL). The aggregate always yields exactly one row.
    const char* sql = "SELECT COUNT(*), COALESCE(SUM(octet_length(value)), 0) "
                      "FROM kv_store WHERE plugin = ? AND key LIKE ? ESCAPE '\\'";
    sqlite3_stmt* raw_stmt = nullptr;
    int rc = sqlite3_prepare_v2(db_, sql, -1, &raw_stmt, nullptr);
    if (rc != SQLITE_OK)
        return std::unexpected(
            KvStoreError{std::format("namespace_size prepare failed: {}", sqlite3_errmsg(db_))});
    StmtPtr stmt(raw_stmt);

    sqlite3_bind_text(stmt.get(), 1, plugin.data(), static_cast<int>(plugin.size()), SQLITE_STATIC);
    sqlite3_bind_text(stmt.get(), 2, escaped_prefix.c_str(),
                      static_cast<int>(escaped_prefix.size()), SQLITE_STATIC);

    rc = sqlite3_step(stmt.get());
    if (rc != SQLITE_ROW)
        return std::unexpected(
            KvStoreError{std::format("namespace_size step failed: {}", sqlite3_errmsg(db_))});

    // Both columns are non-negative by construction (COUNT, and a SUM of LENGTHs), so the
    // int64 -> uint64 widening cannot wrap; clamp anyway rather than trust a corrupt page.
    const std::int64_t n = sqlite3_column_int64(stmt.get(), 0);
    const std::int64_t b = sqlite3_column_int64(stmt.get(), 1);
    return KvNamespaceSize{n > 0 ? static_cast<std::uint64_t>(n) : 0,
                           b > 0 ? static_cast<std::uint64_t>(b) : 0};
}

std::expected<std::vector<KvKeySize>, KvStoreError>
KvStore::list_keys_sized(std::string_view plugin, std::string_view prefix) {
    CallLock lock(mu_);
    std::vector<KvKeySize> result;
    if (!db_)
        return std::unexpected(KvStoreError{"kv_store is closed"});

    const std::string escaped_prefix = escape_like_prefix(prefix);

    // octet_length(value), not the value itself: the point of this method is that a scan over a
    // namespace at its byte ceiling costs the key column and a header-only length read, never the
    // value pages. See namespace_size() for why octet_length rather than LENGTH().
    const char* sql = "SELECT key, octet_length(value) FROM kv_store "
                      "WHERE plugin = ? AND key LIKE ? ESCAPE '\\' ORDER BY key";
    sqlite3_stmt* raw_stmt = nullptr;
    int rc = sqlite3_prepare_v2(db_, sql, -1, &raw_stmt, nullptr);
    if (rc != SQLITE_OK)
        return std::unexpected(
            KvStoreError{std::format("list_keys_sized prepare failed: {}", sqlite3_errmsg(db_))});
    StmtPtr stmt(raw_stmt);

    sqlite3_bind_text(stmt.get(), 1, plugin.data(), static_cast<int>(plugin.size()), SQLITE_STATIC);
    sqlite3_bind_text(stmt.get(), 2, escaped_prefix.c_str(),
                      static_cast<int>(escaped_prefix.size()), SQLITE_STATIC);

    while ((rc = sqlite3_step(stmt.get())) == SQLITE_ROW) {
        const auto* ktext = reinterpret_cast<const char*>(sqlite3_column_text(stmt.get(), 0));
        const std::int64_t b = sqlite3_column_int64(stmt.get(), 1);
        result.push_back(KvKeySize{ktext ? std::string(ktext) : std::string{},
                                   b > 0 ? static_cast<std::uint64_t>(b) : 0});
    }
    // Same mid-scan discipline as list_entries(): an error is not end-of-rows.
    if (rc != SQLITE_DONE)
        return std::unexpected(
            KvStoreError{std::format("list_keys_sized step failed: {}", sqlite3_errmsg(db_))});
    return result;
}

std::expected<std::optional<std::string>, KvStoreError>
KvStore::get_entry(std::string_view plugin, std::string_view key) {
    CallLock lock(mu_);
    if (!db_)
        return std::unexpected(KvStoreError{"kv_store is closed"});

    const char* sql = "SELECT value FROM kv_store WHERE plugin = ? AND key = ?";
    sqlite3_stmt* raw_stmt = nullptr;
    int rc = sqlite3_prepare_v2(db_, sql, -1, &raw_stmt, nullptr);
    if (rc != SQLITE_OK)
        return std::unexpected(
            KvStoreError{std::format("get_entry prepare failed: {}", sqlite3_errmsg(db_))});
    StmtPtr stmt(raw_stmt);

    sqlite3_bind_text(stmt.get(), 1, plugin.data(), static_cast<int>(plugin.size()), SQLITE_STATIC);
    sqlite3_bind_text(stmt.get(), 2, key.data(), static_cast<int>(key.size()), SQLITE_STATIC);

    rc = sqlite3_step(stmt.get());
    if (rc == SQLITE_ROW) {
        // Blob read: an embedded NUL must survive to the parser (list_entries() rationale).
        const auto* vblob = static_cast<const char*>(sqlite3_column_blob(stmt.get(), 0));
        const int vbytes = sqlite3_column_bytes(stmt.get(), 0);
        return std::optional<std::string>{
            vblob ? std::string(vblob, static_cast<std::size_t>(vbytes)) : std::string{}};
    }
    if (rc == SQLITE_DONE)
        return std::optional<std::string>{}; // absent, definitively
    return std::unexpected(
        KvStoreError{std::format("get_entry step failed: {}", sqlite3_errmsg(db_))});
}

KvInsert KvStore::insert_if_absent(std::string_view plugin, std::string_view key,
                                   std::string_view value) {
    CallLock lock(mu_);
    if (!db_)
        return KvInsert::Error;

    const char* sql = R"(
        INSERT INTO kv_store (plugin, key, value, updated_at)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(plugin, key) DO NOTHING
        RETURNING 1
    )";
    sqlite3_stmt* raw_stmt = nullptr;
    int rc = sqlite3_prepare_v2(db_, sql, -1, &raw_stmt, nullptr);
    if (rc != SQLITE_OK) {
        spdlog::error("KvStore::insert_if_absent prepare failed: {}", sqlite3_errmsg(db_));
        return KvInsert::Error;
    }
    StmtPtr stmt(raw_stmt);
    sqlite3_bind_text(stmt.get(), 1, plugin.data(), static_cast<int>(plugin.size()), SQLITE_STATIC);
    sqlite3_bind_text(stmt.get(), 2, key.data(), static_cast<int>(key.size()), SQLITE_STATIC);
    sqlite3_bind_text(stmt.get(), 3, value.data(), static_cast<int>(value.size()), SQLITE_STATIC);
    sqlite3_bind_int64(stmt.get(), 4, now_epoch_seconds());

    rc = sqlite3_step(stmt.get());
    if (rc == SQLITE_ROW) {
        // A RETURNING row means the row was inserted, but the autocommit COMMIT (WAL fsync)
        // only completes at the TERMINAL step. Drain to SQLITE_DONE so a commit failure
        // (SQLITE_FULL / SQLITE_IOERR) after the returned row surfaces here as Error instead
        // of a false Inserted that would let the caller drop a not-yet-durable record.
        rc = sqlite3_step(stmt.get());
        if (rc == SQLITE_DONE)
            return KvInsert::Inserted;
        spdlog::error("KvStore::insert_if_absent commit failed: {}", sqlite3_errmsg(db_));
        return KvInsert::Error;
    }
    if (rc == SQLITE_DONE)
        return KvInsert::Exists; // conflict: nothing inserted (no row), no durable change
    spdlog::error("KvStore::insert_if_absent step failed: {}", sqlite3_errmsg(db_));
    return KvInsert::Error;
}

KvRename KvStore::rename_key(std::string_view plugin, std::string_view from_key,
                             std::string_view to_key) {
    CallLock lock(mu_);
    if (!db_)
        return KvRename::Error;

    const char* sql = "UPDATE kv_store SET key = ? WHERE plugin = ? AND key = ? RETURNING 1";
    sqlite3_stmt* raw_stmt = nullptr;
    int rc = sqlite3_prepare_v2(db_, sql, -1, &raw_stmt, nullptr);
    if (rc != SQLITE_OK) {
        spdlog::error("KvStore::rename_key prepare failed: {}", sqlite3_errmsg(db_));
        return KvRename::Error;
    }
    StmtPtr stmt(raw_stmt);
    sqlite3_bind_text(stmt.get(), 1, to_key.data(), static_cast<int>(to_key.size()), SQLITE_STATIC);
    sqlite3_bind_text(stmt.get(), 2, plugin.data(), static_cast<int>(plugin.size()), SQLITE_STATIC);
    sqlite3_bind_text(stmt.get(), 3, from_key.data(), static_cast<int>(from_key.size()),
                      SQLITE_STATIC);

    rc = sqlite3_step(stmt.get());
    if (rc == SQLITE_ROW) {
        // Drain to the terminal step so a commit failure after the RETURNING row surfaces as
        // Error, not a false Renamed (same durability reason as insert_if_absent).
        rc = sqlite3_step(stmt.get());
        if (rc == SQLITE_DONE)
            return KvRename::Renamed;
        spdlog::error("KvStore::rename_key commit failed: {}", sqlite3_errmsg(db_));
        return KvRename::Error;
    }
    if (rc == SQLITE_DONE)
        return KvRename::NotFound; // from_key matched no row
    // Mask to the PRIMARY result code (#2303 K1). Extended result codes are off on this
    // connection today, so a bare == SQLITE_CONSTRAINT happens to match; the moment anything
    // enables sqlite3_extended_result_codes() the step would return SQLITE_CONSTRAINT_PRIMARYKEY
    // (1555) and a genuine PK conflict would silently misreport as Error. Masking makes the
    // classification independent of that setting.
    if ((rc & 0xFF) == SQLITE_CONSTRAINT)
        return KvRename::Conflict; // to_key already exists (PK), ABORT default
    spdlog::error("KvStore::rename_key step failed: {}", sqlite3_errmsg(db_));
    return KvRename::Error;
}

int KvStore::del_keys(std::string_view plugin, const std::vector<std::string>& keys) {
    CallLock lock(mu_);
    if (!db_ || keys.empty())
        return 0;

    if (sqlite3_exec(db_, "BEGIN", nullptr, nullptr, nullptr) != SQLITE_OK) {
        spdlog::error("KvStore::del_keys BEGIN failed: {}", sqlite3_errmsg(db_));
        return 0;
    }

    TxnGuard txn{db_};

    const char* sql = "DELETE FROM kv_store WHERE plugin = ? AND key = ? RETURNING 1";
    sqlite3_stmt* raw_stmt = nullptr;
    int rc = sqlite3_prepare_v2(db_, sql, -1, &raw_stmt, nullptr);
    if (rc != SQLITE_OK) {
        spdlog::error("KvStore::del_keys prepare failed: {}", sqlite3_errmsg(db_));
        return 0; // TxnGuard rolls back
    }
    StmtPtr stmt(raw_stmt);

    int deleted = 0;
    for (const auto& k : keys) {
        sqlite3_bind_text(stmt.get(), 1, plugin.data(), static_cast<int>(plugin.size()),
                          SQLITE_STATIC);
        sqlite3_bind_text(stmt.get(), 2, k.data(), static_cast<int>(k.size()), SQLITE_STATIC);
        rc = sqlite3_step(stmt.get());
        while (rc == SQLITE_ROW) { // 0 or 1 rows per key (PK), but drain defensively
            ++deleted;
            rc = sqlite3_step(stmt.get());
        }
        if (rc != SQLITE_DONE) {
            spdlog::error("KvStore::del_keys step failed: {}", sqlite3_errmsg(db_));
            return 0; // TxnGuard rolls back
        }
        sqlite3_reset(stmt.get());
        sqlite3_clear_bindings(stmt.get());
    }

    if (sqlite3_exec(db_, "COMMIT", nullptr, nullptr, nullptr) != SQLITE_OK) {
        spdlog::error("KvStore::del_keys COMMIT failed: {}", sqlite3_errmsg(db_));
        return 0; // TxnGuard rolls back
    }
    txn.committed = true;
    return deleted;
}

bool KvStore::rename_plugin(std::string_view from, std::string_view to) {
    // A misuse guard, before any lock is taken. `from == to` would copy nothing (the INSERT is
    // a no-op onto itself) and then delete every row; a name starting with `__` (a superset of
    // kReservedPluginNames: the Guardian baselines, epoch and journal, the sync state) is an
    // agent-owned namespace that a rename must never move or overwrite. The only caller passes
    // the literals tar and echo; this keeps a future caller from emptying a namespace. The
    // names are not echoed: a future caller may pass an untrusted one (CWE-117).
    if (from.empty() || to.empty() || from == to || from.starts_with("__") ||
        to.starts_with("__")) {
        spdlog::error("KvStore::rename_plugin refused: an empty, identical or `__`-prefixed name");
        return false;
    }

    CallLock lock(mu_);
    if (!db_)
        return false;

    // Steady state, every boot after the first: nothing is stored under `from`. A read needs no
    // write lock (in WAL mode a read does not wait for a writer), so look first and return
    // without BEGIN; otherwise even the zero-row INSERT/DELETE below waits out a write
    // transaction another process holds, up to the busy budget. A row written under `from`
    // after this read is moved by the next call.
    {
        sqlite3_stmt* raw_probe = nullptr;
        if (sqlite3_prepare_v2(db_, "SELECT 1 FROM kv_store WHERE plugin = ?1 LIMIT 1", -1,
                               &raw_probe, nullptr) != SQLITE_OK) {
            spdlog::error("KvStore::rename_plugin probe prepare failed: {}", sqlite3_errmsg(db_));
            return false;
        }
        StmtPtr probe(raw_probe);
        if (sqlite3_bind_text(probe.get(), 1, from.data(), static_cast<int>(from.size()),
                              SQLITE_STATIC) != SQLITE_OK) {
            spdlog::error("KvStore::rename_plugin probe bind failed: {}", sqlite3_errmsg(db_));
            return false;
        }
        const int probe_rc = sqlite3_step(probe.get());
        if (probe_rc == SQLITE_DONE)
            return true; // nothing to move
        if (probe_rc != SQLITE_ROW) {
            spdlog::error("KvStore::rename_plugin probe step failed: {}", sqlite3_errmsg(db_));
            return false;
        }
    } // the probe statement is finalized here, before BEGIN

    if (sqlite3_exec(db_, "BEGIN", nullptr, nullptr, nullptr) != SQLITE_OK) {
        spdlog::error("KvStore::rename_plugin BEGIN failed: {}", sqlite3_errmsg(db_));
        return false;
    }
    TxnGuard txn{db_};

    static constexpr const char* kSql[] = {
        "INSERT OR IGNORE INTO kv_store(plugin, key, value, updated_at) "
        "SELECT ?2, key, value, updated_at FROM kv_store WHERE plugin = ?1",
        "DELETE FROM kv_store WHERE plugin = ?1",
    };
    for (const char* sql : kSql) {
        sqlite3_stmt* raw_stmt = nullptr;
        if (sqlite3_prepare_v2(db_, sql, -1, &raw_stmt, nullptr) != SQLITE_OK) {
            spdlog::error("KvStore::rename_plugin prepare failed: {}", sqlite3_errmsg(db_));
            return false;
        }
        StmtPtr stmt(raw_stmt);
        // An unbound parameter is NULL: the copy would move nothing and the delete match nothing
        // while the call reports success, so a failed bind aborts the whole transaction.
        if (sqlite3_bind_text(stmt.get(), 1, from.data(), static_cast<int>(from.size()),
                              SQLITE_STATIC) != SQLITE_OK ||
            (sqlite3_bind_parameter_count(stmt.get()) >= 2 &&
             sqlite3_bind_text(stmt.get(), 2, to.data(), static_cast<int>(to.size()),
                               SQLITE_STATIC) != SQLITE_OK)) {
            spdlog::error("KvStore::rename_plugin bind failed: {}", sqlite3_errmsg(db_));
            return false;
        }
        if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
            spdlog::error("KvStore::rename_plugin step failed: {}", sqlite3_errmsg(db_));
            return false;
        }
    }
    if (sqlite3_exec(db_, "COMMIT", nullptr, nullptr, nullptr) != SQLITE_OK) {
        spdlog::error("KvStore::rename_plugin COMMIT failed: {}", sqlite3_errmsg(db_));
        return false;
    }
    txn.committed = true;
    return true;
}

int KvStore::pragma_synchronous() {
    CallLock lock(mu_);
    if (!db_)
        return -1;
    sqlite3_stmt* raw_stmt = nullptr;
    if (sqlite3_prepare_v2(db_, "PRAGMA synchronous", -1, &raw_stmt, nullptr) != SQLITE_OK)
        return -1;
    StmtPtr stmt(raw_stmt);
    if (sqlite3_step(stmt.get()) == SQLITE_ROW)
        return sqlite3_column_int(stmt.get(), 0);
    return -1;
}

void KvStore::enable_extended_result_codes_for_test() {
    CallLock lock(mu_);
    if (db_)
        sqlite3_extended_result_codes(db_, 1);
}

} // namespace yuzu::agent
