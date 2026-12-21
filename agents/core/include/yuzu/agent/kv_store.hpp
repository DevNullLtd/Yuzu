#pragma once

/**
 * kv_store.hpp -- Persistent key-value storage for Yuzu agent plugins
 *
 * SQLite-backed, file at {data_dir}/kv_store.db. Each plugin's keys are
 * namespaced by plugin name so plugins cannot access each other's state.
 *
 * Thread-safe: a std::mutex protects all sqlite3* operations (required
 * for macOS where SQLite's built-in threading may not suffice).
 */

#include <yuzu/plugin.h>

#include <chrono>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

struct sqlite3; // Forward declaration — avoids exposing sqlite3.h in the header

namespace yuzu::agent {

struct KvBusyState; // the busy handler's context; defined in kv_store.cpp

/// How long one KV call waits on a locked database before it fails (the busy budget open()
/// installs; see KvStore::set_busy_timeout). A call against a store another process holds locked
/// therefore costs up to this long in normal operation.
inline constexpr std::chrono::milliseconds kKvStoreBusyTimeout{5000};

/// The terminal, shorter budget GuardianEngine::stop() lowers the store to (#5604). stop() shares
/// ONE 20 s shutdown deadline with later teardown and runs several serial KV stages, so at the
/// normal 5 s budget a store held locked by another connection could push it past the deadline,
/// where hard_exit(4) kills the process with no log line. This is the unit the shutdown-time
/// budgets are counted in (guardian_baseline_persister.hpp). Every other user of the shared
/// store runs at this budget too once stop() has lowered it: plugin actions and a plugin's
/// shutdown() writes, the sync scheduler's and the license scan's writes.
inline constexpr std::chrono::milliseconds kKvStoreStopBusyTimeout{1000};

/// The range set_busy_timeout() clamps a requested budget to: no negative wait, and no budget
/// large enough to overflow the handler's millisecond-to-nanosecond clock arithmetic.
inline constexpr std::chrono::milliseconds kKvStoreMinBusyTimeout{0};
inline constexpr std::chrono::milliseconds kKvStoreMaxBusyTimeout{3'600'000}; // 1 h

struct KvStoreError {
    std::string message;
};

/// A key/value pair from list_entries(). The value is byte-exact - embedded NULs
/// survive - unlike get()/list(), which read via sqlite3_column_text and truncate
/// at the first NUL.
struct KvRow {
    std::string key;
    std::string value;
};

/// Aggregate size of a (plugin, key-prefix) row set from namespace_size().
/// `bytes` counts raw value BYTES, matching KvRow::value.size().
struct KvNamespaceSize {
    std::uint64_t count = 0;
    std::uint64_t bytes = 0;
};

/// A key with its value's BYTE length from list_keys_sized() - the row shape for a
/// scan that must size and order a namespace without paying to materialize it.
/// `bytes` matches KvRow::value.size() (see namespace_size()'s octet_length note).
struct KvKeySize {
    std::string key;
    std::uint64_t bytes = 0;
};

/// Result of insert_if_absent(): row created, already present, or op failed.
enum class KvInsert { Inserted, Exists, Error };

/// Result of rename_key(): moved, from-key absent, to-key already existed (PK
/// conflict), or op failed.
enum class KvRename { Renamed, NotFound, Conflict, Error };

/// The storage contract GuardianLifecycleJournal requires: the 8 KvStore methods it
/// calls, with signatures identical to KvStore's own. This is a NARROW seam (#4153),
/// not a general KvStore abstraction - it exists so the journal's concurrency
/// checkpoints can run against an in-memory test double instead of real SQLite I/O.
/// Production always constructs the journal with a real KvStore. A second consumer is
/// the Guardian boot-epoch claim (guardian_boot_epoch.hpp), which uses only get_entry, set
/// and pragma_synchronous. A third is the user-session bridge (agents/core/src/
/// session_bridge.hpp), which reads plugin storage values with get_entry. A fourth is the
/// Guardian baseline helpers (guardian_engine.cpp), which use only get_entry and set and take
/// the interface so a test can inject a read fault (#9077).
///
/// Contract every implementation MUST keep - the journal's multi-caller safety
/// argument (see guardian_lifecycle_journal.hpp's CONCURRENCY block) rests on it:
///   * each call serialises itself (one lock covers the whole call, exactly like
///     KvStore's single std::mutex mu_);
///   * each call returns an OWNING snapshot (a copy), never a reference into
///     internal state, and releases its lock before returning;
///   * a call never invokes a callback, blocks on another participant, or calls
///     back into the journal while holding its lock.
/// A further consumer of this interface must not weaken any of the three.
class YUZU_EXPORT IJournalStore {
public:
    virtual ~IJournalStore() = default;

    [[nodiscard]] virtual int pragma_synchronous() = 0;

    [[nodiscard]] virtual std::expected<KvNamespaceSize, KvStoreError>
    namespace_size(std::string_view plugin, std::string_view prefix) = 0;

    [[nodiscard]] virtual std::expected<std::vector<KvKeySize>, KvStoreError>
    list_keys_sized(std::string_view plugin, std::string_view prefix) = 0;

    [[nodiscard]] virtual std::expected<std::optional<std::string>, KvStoreError>
    get_entry(std::string_view plugin, std::string_view key) = 0;

    [[nodiscard]] virtual KvInsert insert_if_absent(std::string_view plugin, std::string_view key,
                                                    std::string_view value) = 0;

    [[nodiscard]] virtual KvRename rename_key(std::string_view plugin, std::string_view from_key,
                                              std::string_view to_key) = 0;

    [[nodiscard]] virtual int del_keys(std::string_view plugin,
                                       const std::vector<std::string>& keys) = 0;

    virtual bool set(std::string_view plugin, std::string_view key, std::string_view value) = 0;
};

class YUZU_EXPORT KvStore final : public IJournalStore {
public:
    /**
     * Open (or create) the KV store database at the given path.
     * Sets WAL mode and installs the busy handler with its initial budget
     * (kKvStoreBusyTimeout, 5 s). See set_busy_timeout().
     *
     * On Windows the four files (kv_store.db, -wal, -shm, -journal) carry the owner-only protected
     * DACL (SYSTEM, Administrators, the agent's account), created or re-applied on every open.
     * That protection, and the rule below that a store which is not ours is never read, are best
     * effort: a DACL that cannot be applied, or an owner that cannot be read, is logged and the
     * file is used as it is, and if the DACL cannot be built the owner and hard-link checks are
     * skipped and nothing is moved.
     *
     * A kv_store.db that is owned by another account, has a second hard link, or answers access
     * denied to every open that would show its owner (usually its permissions deny the agent
     * account; a security product or a pending delete can answer the same) is NOT read: it is
     * moved aside to kv_store.db.planted-<epoch>[-n] (error log; the agent never removes an
     * aside store) and the store opens
     * EMPTY. It is moved only after a file just created beside it reads back as the agent's own,
     * so on a volume that cannot say who owns a file nothing is moved. The open fails, with the
     * file, the reason and the remedy in the error, when that file cannot be moved aside (the
     * account may not delete it, or another process holds it open).
     *
     * A name that answers access denied is moved only when a regular file is there, and only by
     * the first check: otherwise, and when a later check of the same open gets that answer, the
     * open fails with a refusal that names it. The open also fails when kv_store.db cannot be
     * opened to check it for any other reason (nothing beside it is changed), and when a sidecar
     * that fails the owner or link test is beside an existing kv_store.db whose owner was not
     * read and that has no second hard link found (the sidecar is left in place).
     *
     * Sidecars. Beside the agent's own kv_store.db a planted one is replaced. A sidecar the agent
     * cannot examine is replaced, like any other sidecar that is not the agent's own. An entry
     * that cannot be removed fails the open with a refusal that names it. A kv_store.db that is
     * moved aside takes its sidecars with it, not judged first and never read: one that is not
     * empty and cannot be moved stops the whole move, and what had moved is moved back (if that
     * undo cannot finish, the warnings say where each file is). A move can succeed and the open
     * still fail afterwards: for a foreign-owned or hard-linked kv_store.db, for example,
     * beside an empty planted sidecar that cannot be removed. A -wal or -journal with data that a
     * stopped move left beside no kv_store.db fails the open and is not removed. For this a
     * kv_store.db whose kind or size cannot be read counts as an empty one, and the error then
     * says that the read failed, gives the error number and names no sidecar.
     *
     * A sharing violation, a busy database or any other failure never moves a file. Other
     * platforms are unchanged.
     */
    static std::expected<KvStore, KvStoreError> open(const std::filesystem::path& db_path);

    ~KvStore();

    /// True when THIS open moved a kv_store.db aside and opened an empty store (Windows only,
    /// always false elsewhere). The agent reports it as the yuzu.kv_store_reset heartbeat tag.
    [[nodiscard]] bool moved_aside_at_open() const noexcept { return moved_aside_at_open_; }

    KvStore(KvStore&& other) noexcept;
    KvStore& operator=(KvStore&& other) noexcept;

    KvStore(const KvStore&) = delete;
    KvStore& operator=(const KvStore&) = delete;

    /** Store a key-value pair for the given plugin. Returns true on success. */
    bool set(std::string_view plugin, std::string_view key, std::string_view value) override;

    /** Retrieve a value. Returns std::nullopt if the key does not exist. */
    std::optional<std::string> get(std::string_view plugin, std::string_view key);

    /** Delete a key. Returns true on success (even if key did not exist). */
    bool del(std::string_view plugin, std::string_view key);

    /** Check if a key exists. Returns true if present. A store that cannot answer (closed
     *  handle, prepare or step failure incl. SQLITE_BUSY) reads as false: this fail-OPEN
     *  form is for callers that can live with that. A caller for whom "cannot tell" must not
     *  read as "absent" uses exists_checked(). */
    bool exists(std::string_view plugin, std::string_view key);

    /** Tri-state exists: true / false when the store answered, std::nullopt when it could not
     *  (closed handle, prepare failure, or a step that is neither a row nor done -- SQLITE_BUSY
     *  after the busy budget included). This is what the plugin C ABI's
     *  yuzu_ctx_storage_exists maps to its documented negative-on-error return. */
    [[nodiscard]] std::optional<bool> exists_checked(std::string_view plugin, std::string_view key);

    /** List all keys for a plugin matching the given prefix. */
    std::vector<std::string> list(std::string_view plugin, std::string_view prefix);

    /** Delete all keys for a plugin. Returns the number of deleted rows. */
    int clear(std::string_view plugin);

    /**
     * Fallible, byte-exact, terminal-error-aware sibling of list(). Returns each
     * matching key WITH its value; distinguishes an empty result (empty vector)
     * from a DB error (unexpected) - which list()'s fail-open cannot. Values are
     * read as blobs so embedded NULs survive.
     */
    [[nodiscard]] std::expected<std::vector<KvRow>, KvStoreError>
    list_entries(std::string_view plugin, std::string_view prefix);

    /**
     * Count and total value-bytes of the (plugin, prefix) rows WITHOUT
     * materializing any value - the aggregate sibling of list_entries(), for
     * callers that only need the size of a namespace. list_entries() on a
     * journal at its hard ceiling would pull tens of MiB into RAM to learn a
     * number. Same fallible contract: an empty namespace is {0, 0} while a DB
     * error is unexpected, so a caller can tell "nothing there" from "cannot
     * tell" and fail closed on the latter.
     *
     * `bytes` sums each value's raw BYTE length, matching what list_entries()
     * reports as KvRow::value.size(). It uses octet_length(value) (byte length
     * of the UTF-8 encoding) rather than bare LENGTH(), which on a TEXT column
     * counts CHARACTERS and would silently under-count every multibyte value.
     */
    [[nodiscard]] std::expected<KvNamespaceSize, KvStoreError>
    namespace_size(std::string_view plugin, std::string_view prefix) override;

    /**
     * Per-row keys and value BYTE lengths for a (plugin, prefix) scan, WITHOUT
     * materializing any value - the per-row sibling of namespace_size() and the
     * O(work) alternative to list_entries() for a caller that selects rows by key
     * and reads only the few values it actually needs. Rows come back ORDER BY
     * key, so a key whose ordering field is a fixed-width prefix scans in that
     * field's order for free.
     *
     * Same fallible contract as list_entries(): an empty result is an empty
     * vector while a DB error is unexpected. `bytes` uses octet_length(value) for
     * byte parity with KvRow::value.size() (see namespace_size()).
     */
    [[nodiscard]] std::expected<std::vector<KvKeySize>, KvStoreError>
    list_keys_sized(std::string_view plugin, std::string_view prefix) override;

    /**
     * Fallible, byte-exact point read: the single-key sibling of list_entries().
     * nullopt means the key is ABSENT; unexpected means the read FAILED - a
     * distinction get() cannot make (it returns nullopt for both) and which a
     * caller that must not treat "cannot tell" as "not there" depends on. Reads
     * the value as a blob, so embedded NULs survive get()'s column_text
     * truncation and a corrupt value reaches the parser intact.
     */
    [[nodiscard]] std::expected<std::optional<std::string>, KvStoreError>
    get_entry(std::string_view plugin, std::string_view key) override;

    /**
     * Insert only if (plugin, key) is absent. Uses INSERT ... ON CONFLICT DO
     * NOTHING RETURNING, so it reports Inserted vs Exists WITHOUT the
     * sqlite3_changes()-after-step race (#1033) - letting a collision counter be
     * truthful.
     */
    [[nodiscard]] KvInsert insert_if_absent(std::string_view plugin, std::string_view key,
                                            std::string_view value) override;

    /**
     * Atomically rename (plugin, from_key) → (plugin, to_key) via a single UPDATE
     * of the key column, preserving the value. Conflict if to_key already exists.
     * Used for the quarantine move - never a non-atomic copy+delete.
     */
    [[nodiscard]] KvRename rename_key(std::string_view plugin, std::string_view from_key,
                                      std::string_view to_key) override;

    /**
     * Re-key every row of plugin `from` to plugin `to` in ONE transaction: copy with
     * INSERT OR IGNORE (a key already present under `to` keeps its value), then delete the
     * `from` rows. All-or-nothing; true when the move committed (including "nothing to
     * move", which is decided by a read that takes no write lock), false on error or on a
     * refused call: `from` or `to` empty, `from == to`, or either name starting with `__`
     * (the agent-owned namespaces). Used by the tar -> echo rename; kept while a pre-rename
     * install can still exist.
     */
    [[nodiscard]] bool rename_plugin(std::string_view from, std::string_view to);

    /**
     * Delete a set of keys for a plugin in ONE transaction. Returns the number
     * actually removed (via RETURNING, not sqlite3_changes()). All-or-nothing: on
     * error the transaction rolls back and 0 is returned.
     */
    [[nodiscard]] int del_keys(std::string_view plugin,
                               const std::vector<std::string>& keys) override;

    /**
     * The effective `PRAGMA synchronous` level (0=OFF, 1=NORMAL, 2=FULL,
     * 3=EXTRA), or -1 on error. The journal's power-loss-durability claim wants
     * FULL; the journal SOFT-warns on anything less (never a hard abort - config
     * drift must not kill an agent). The Guardian boot-epoch claim is stricter: it
     * REFUSES a level below FULL and treats an unreadable (-1) pragma as a failed read.
     */
    [[nodiscard]] int pragma_synchronous() override;

    /**
     * TEST-ONLY: turn on SQLite extended result codes for this connection.
     * Production code never enables them here, so rename_key's PK-conflict
     * classification uses `rc & 0xFF`; this seam lets a test exercise that
     * masking by making step() actually return the extended code
     * SQLITE_CONSTRAINT_PRIMARYKEY (1555) instead of the primary 19. Without
     * the mask that test would see Error, not Conflict.
     */
    void enable_extended_result_codes_for_test();

    /**
     * Lower (or set) the busy budget: how long one statement step of a KV call waits on a locked
     * database before it fails with SQLITE_BUSY (#5604). The budget lives in an atomic that the
     * connection's busy handler (not sqlite3_busy_timeout) reads on every retry, so this is
     * lock-free and also shortens a wait that is ALREADY in progress on another thread:
     * sqlite3_busy_timeout() from a second thread would block behind the connection mutex that
     * the waiting call holds, and would not shorten that wait.
     *
     * The value is clamped to [kKvStoreMinBusyTimeout, kKvStoreMaxBusyTimeout] (0 to 1 h): zero
     * and any negative value mean "do not wait" (a locked database fails the call at once), and
     * a larger value is the maximum.
     *
     * Cost of a call: one budget plus up to one retry sleep per lock wait (the sleep is 1 to
     * 10 ms and a platform with a coarse timer rounds it up: the 10 ms sleep measured about
     * 15 ms on macOS, one run; Windows rounds it to its tick, about 15.6 ms, derived not
     * measured).
     * In WAL mode, which open() sets, every method takes the write lock at most once, so that is
     * at most one budget per call. The budget is per statement step, the same as
     * sqlite3_busy_timeout()'s: a busy wait that continues within one statement step shares one
     * budget (a rollback-journal step can wait for the writer lock and then for EXCLUSIVE at
     * commit), and every public method except open() starts with a fresh clock. A wait during a
     * prepare that follows a step that waited in the same call also continues that clock (SQLite
     * zeroes its count at the END of a prepare): that gives up earlier, never later. The only
     * prepares that follow a waiting step are the COMMIT and ROLLBACK of del_keys; they read no
     * table and the schema is already loaded, so they are not expected to wait (not measured).
     * No other method prepares after a waiting step. In the rollback-journal fallback (WAL could
     * not be enabled) del_keys(), insert_if_absent() and rename_key() each commit in a second
     * step and so can cost two budgets (1.81 s against a 1.0 s budget measured on Linux, SQLite
     * 3.52, with a reader holding SHARED through the commit); set() and clear() stay at one.
     *
     * The bound is per statement step, not per call, on every platform: SQLite's WAL-index retry
     * sleeps happen outside the busy handler, which cannot cut them short. Measured on Linux
     * (SQLite 3.52, a 1000 ms budget, a contrived trigger: a peer process holding the WAL index
     * in recovery): set() returned after 1741 ms and 2046 ms in the first two phasings and after
     * 1.06 to 2.32 s over six more. The overshoot is phasing dependent, up to about 2.3 s
     * measured; that is not a cap. On Windows SQLite's own file-I/O retries (winRetryIoerr,
     * about 1.4 to 1.5 s per failing I/O, derived from the SQLite source, not measured here) add
     * to that.
     *
     * Production lowers it once (GuardianEngine::stop(), to kKvStoreStopBusyTimeout) and never
     * raises it: the stop budget is terminal. noexcept and never blocks. Thread-safety
     * PRECONDITION: the call must not race a concurrent move or destruction of this same
     * KvStore (the context it writes through moves with the store); concurrent set_busy_timeout()
     * calls and concurrent KV calls are fine.
     */
    void set_busy_timeout(std::chrono::milliseconds budget) noexcept;

    /// TEST-ONLY: the budget the busy handler is currently using.
    [[nodiscard]] std::chrono::milliseconds busy_timeout_for_test() const noexcept;

    /// TEST-ONLY: invoke the busy handler directly with SQLite's `count` (retries already made in
    /// this wait). Returns what SQLite would see: 1 after sleeping (retry), 0 (give up). Lets a
    /// test drive the handler's per-thread wait clock without a contended database. It does not
    /// reset the wait chain; every other public method except open() does, on entry.
    [[nodiscard]] int busy_handler_for_test(int count) noexcept;

    /// TEST-ONLY: the retry sleep the handler uses for SQLite's `count` (1, 2, 5, then 10 ms).
    [[nodiscard]] static std::chrono::milliseconds busy_retry_sleep_for_test(int count) noexcept;

private:
    /// The busy handler's context (kv_store.cpp). Heap-owned: SQLite keeps this raw pointer for
    /// the life of the connection and KvStore itself IS moved (open() returns by value, agent.cpp
    /// moves it into place), so a context at a member address would dangle after the move.
    KvStore(sqlite3* db, std::unique_ptr<KvBusyState> busy, bool moved_aside_at_open);

    sqlite3* db_{nullptr};
    std::unique_ptr<KvBusyState> busy_;
    bool moved_aside_at_open_{false};
    /// Every public method except open() takes this through CallLock (kv_store.cpp), never a bare
    /// lock_guard, so the busy handler's wait chain restarts on every call.
    std::mutex mu_;
};

} // namespace yuzu::agent
