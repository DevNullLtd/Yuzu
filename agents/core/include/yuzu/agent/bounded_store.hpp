#pragma once

/**
 * bounded_store.hpp -- a SQLite connection that agent-core owns, with a deadline on every call
 * (ADR-3008). One detached core thread per open store owns the sqlite3*: it opens, uses and
 * closes it. The caller waits with a deadline; its one SQLite call is
 * sqlite3_interrupt, on a close() it gave up on during the checkpoint. A plugin passes SQL text
 * and parameters, which are copied, and receives copied rows.
 *
 * What a caller sees (BoundedStatus):
 *   Completed  the call answered; sqlite_rc and error say what SQLite said.
 *   Busy       another call held the turn until the deadline. Nothing ran; the store stays usable.
 *   TimedOut   no answer. No rows. A write may have landed or not; it is atomic either way unless
 *              the statement asks SQLite to keep partial work (INSERT OR FAIL). A call
 *              the worker never started (its budget was spent) ran nothing and ends nothing.
 *   Abandoned  an earlier call gave up on the running worker: the handle is ended for good.
 *   Rejected   the store is closed, or setup failed (allocation, thread start).
 * One deadline covers the wait for the turn and the call. The layer logs nothing.
 *
 * The store serialises calls, not transactions: a caller that spans calls with BEGIN ... COMMIT
 * keeps its own lock around them. Closing or ending a store rolls an open transaction back.
 *
 * Closing a connection never checkpoints a WAL database by itself. close() checkpoints as a step
 * of its own that leaves the -wal file empty; destroying a store, request_stop() or giving up on a
 * call closes without one and leaves the file as it is for the next open. SQLite's automatic
 * checkpoint still runs inside an exec that commits to a large WAL: giving up on that call does
 * not cut it, and the commit has landed by then. A checkpoint running when
 * close() gives up is stopped at its next page; a write or sync already in the OS finishes first.
 *
 * Threads: exec, wal_bytes, close and request_stop may be called from any thread. Moving or
 * destroying the object while another thread is inside one of them is not allowed.
 *
 * On Linux and macOS SQLite is linked into each image, so a plugin must not also open the same
 * file through its own SQLite or any other descriptor: closing that descriptor drops the POSIX
 * locks this connection holds.
 *
 * A call the worker has started when its caller gives up can still commit afterwards: a short
 * statement, a lock retry already under way, or file I/O in the OS.
 *
 * Not bounded: the OS call itself. A blocked worker keeps its thread, descriptor and file lock
 * until the OS returns, and a thread in uninterruptible kernel I/O can hold up process exit.
 */

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/plugin.h> // YUZU_EXPORT

namespace yuzu::agent {

namespace detail {
struct BoundedStoreSeam;
}

/// A SQL NULL, integer, text or blob. A REAL column answers SQLITE_MISMATCH; a write with
/// RETURNING that meets one has been applied by then.
using StoreValue =
    std::variant<std::monostate, std::int64_t, std::string, std::vector<std::uint8_t>>;

struct StoreOpenOptions {
    bool create = false;
    /// Refuse a link anywhere in the path (SQLITE_CANTOPEN). macOS and Linux only: SQLite's
    /// Windows file layer ignores it. On macOS /var and /tmp are links, so pass a resolved path.
    bool no_follow = true;
    /// How long a statement waits for another connection's lock before it answers SQLITE_BUSY.
    /// The wait also ends 100 ms before the call's deadline, and as soon as the caller has given
    /// up. PRAGMA busy_timeout has no effect.
    int busy_timeout_ms = 0;
};

/// A zero cap admits no row: a statement that has one answers truncated.
struct StoreLimits {
    std::size_t max_rows = 0;
    std::size_t max_bytes = 0; ///< text and blob bytes, plus 8 per integer
};

struct StoreResult {
    BoundedStatus status = BoundedStatus::Rejected;
    int sqlite_rc = 0; ///< meaningful only when Completed; 0 is SQLITE_OK
    std::string error;
    std::vector<std::vector<StoreValue>> rows;
    /// A cap stopped the statement; rows holds what fitted. A write with RETURNING is applied in
    /// full however few rows came back.
    bool truncated = false;
    bool autocommit = false; ///< meaningful only when Completed: no transaction is open
};

struct StoreClosed {
    BoundedStatus status = BoundedStatus::Rejected;
    /// When Completed: SQLite's answer to the checkpoint if that failed (SQLITE_BUSY: another
    /// connection held the database), else to the close.
    int sqlite_rc = 0;
};

struct StoreSize {
    BoundedStatus status = BoundedStatus::Rejected;
    std::optional<std::uint64_t> bytes; ///< empty: there is no -wal file
    std::string error;                  ///< set when the file could not be examined
};

class BoundedStore;
struct StoreOpened;

/// The stop of BoundedStore::open, which has no store to call request_stop() on yet. The caller
/// holds it. One open at a time per object; a request stays.
class YUZU_EXPORT StoreStop {
public:
    /// Any thread; never waits for the open. A waiting open() answers TimedOut and a later one
    /// Rejected (Abandoned at the abandoned-worker cap). A request that arrives as open() answers
    /// may leave the store it returns stopped.
    void request() noexcept;

private:
    friend class BoundedStore;
    struct Watching; ///< ties the request to one open's worker

    std::mutex mtx_;
    bool requested_ = false;
    std::function<void()> cancel_; ///< set while an open waits
};

class YUZU_EXPORT BoundedStore {
public:
    BoundedStore(BoundedStore&&) noexcept;
    BoundedStore& operator=(BoundedStore&&) noexcept;
    /// Tells the worker to close the connection, without a checkpoint, and returns; never waits.
    ~BoundedStore();

    /// Starts the worker and opens `path_utf8` on it. `store` is set only when status is
    /// Completed and sqlite_rc is 0.
    [[nodiscard]] static StoreOpened open(std::string path_utf8, StoreOpenOptions options,
                                          std::chrono::milliseconds deadline, StoreStop& stop);

    /// Runs exactly one statement. SQL holding a second one is refused and neither statement is
    /// stepped; SQLite applies some PRAGMAs while preparing, so the refusal does not undo one.
    [[nodiscard]] StoreResult exec(std::string_view sql, std::span<const StoreValue> params,
                                   StoreLimits limits, std::chrono::milliseconds deadline);

    /// Rolls back, checkpoints, closes the connection and waits for the worker to finish with it.
    /// A Completed close leaves no worker; later calls are Rejected.
    [[nodiscard]] StoreClosed close(std::chrono::milliseconds deadline);

    /// Ends a waiting caller's wait (TimedOut), refuses later calls and tells the worker to close
    /// the connection once any running call returns. Never waits.
    void request_stop() noexcept;

    /// The size of the database's -wal file, read on the worker.
    [[nodiscard]] StoreSize wal_bytes(std::chrono::milliseconds deadline);

private:
    struct Impl;
    friend struct detail::BoundedStoreSeam;
    explicit BoundedStore(std::unique_ptr<Impl> impl) noexcept;

    std::unique_ptr<Impl> impl_;
};

struct StoreOpened {
    BoundedStatus status = BoundedStatus::Rejected;
    int sqlite_rc = 0;
    std::string error;
    std::optional<BoundedStore> store;
};

} // namespace yuzu::agent
