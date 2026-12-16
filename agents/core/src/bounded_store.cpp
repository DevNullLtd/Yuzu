/**
 * bounded_store.cpp -- BoundedStore (yuzu/agent/bounded_store.hpp): the SQLite calls behind it.
 * Every sqlite3_* call here runs inside a job on the store's worker thread, except the
 * sqlite3_interrupt a close() sends when it gives up.
 */

#include <yuzu/agent/bounded_store.hpp>

#include "bounded_store_seam.hpp"
#include "bounded_store_worker.hpp"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

#include <sqlite3.h>

namespace yuzu::agent {

namespace {

struct CloseDb {
    std::shared_ptr<std::atomic<int>> close_rc;
    void operator()(sqlite3* db) const noexcept {
        // Closing never checkpoints (NO_CKPT_ON_CLOSE, set at the open); it rolls a transaction
        // back. close() runs its checkpoint as a step of its own.
        close_rc->store(sqlite3_close_v2(db));
    }
};

/// A lock wait ends this long before the call's deadline, so the SQLITE_BUSY answer is in time.
constexpr std::chrono::milliseconds kBusyAnswerMargin{100};

/// What the worker thread owns. `db` is last, so it closes while the rest is still there.
struct Connection {
    const std::atomic<bool>* abandoned = nullptr;    ///< the worker's own flag
    std::shared_ptr<const detail::StoreHooks> hooks; ///< the running job's; null in production
    std::chrono::milliseconds busy_timeout{0};
    std::chrono::steady_clock::time_point busy_since; ///< when the current lock wait began
    std::chrono::steady_clock::time_point answer_by;  ///< the running call's last retry
    std::unique_ptr<sqlite3, CloseDb> db;
};

using Worker = detail::StoreWorker<Connection>;

/// Clamped: a huge deadline would overflow the clock and read as already spent.
std::chrono::steady_clock::time_point from_now(std::chrono::milliseconds deadline) {
    constexpr std::chrono::milliseconds longest = std::chrono::hours{24 * 365};
    return std::chrono::steady_clock::now() +
           std::clamp(deadline, std::chrono::milliseconds::zero(), longest);
}

/// SQLite calls this on the worker while a statement runs; non-zero ends the statement.
int stop_if_abandoned(void* context) noexcept {
    const auto* connection = static_cast<const Connection*>(context);
    if (connection->hooks && connection->hooks->progress)
        connection->hooks->progress();
    return connection->abandoned->load() ? 1 : 0;
}

/// SQLite calls this on the worker while another connection holds a lock it needs; non-zero tries
/// again. It never tries again for a caller that has given up: the write would land after it.
int wait_while_busy(void* context, int attempts) noexcept {
    auto* connection = static_cast<Connection*>(context);
    const auto now = std::chrono::steady_clock::now();
    if (attempts == 0)
        connection->busy_since = now;
    const auto until =
        std::min(connection->busy_since + connection->busy_timeout, connection->answer_by);
    if (connection->hooks && connection->hooks->busy)
        connection->hooks->busy();
    if (now >= until)
        return 0;
    std::this_thread::sleep_for(std::min<std::chrono::steady_clock::duration>(
        std::chrono::milliseconds{std::min(attempts + 1, 10)}, until - now));
    return connection->abandoned->load() ? 0 : 1;
}

/// Sets the connection up for the call that is about to run, whose deadline is `until`.
void begin_call(Connection& connection, std::shared_ptr<const detail::StoreHooks> hooks,
                std::chrono::steady_clock::time_point until) {
    connection.hooks = std::move(hooks);
    connection.answer_by = until - kBusyAnswerMargin;
    // Set for every call: a PRAGMA busy_timeout in an earlier one replaces the handler.
    sqlite3_busy_handler(connection.db.get(), &wait_while_busy, &connection);
}

/// A job that runs `work` between the seam's hooks, unless the caller has given up meanwhile.
/// `until` is the call's deadline.
template <typename Work>
Worker::Job hooked(std::shared_ptr<const detail::StoreHooks> hooks,
                   std::chrono::steady_clock::time_point until, Work work) {
    return [hooks = std::move(hooks), until,
            work = std::move(work)](Connection& connection, const std::atomic<bool>& abandoned) {
        begin_call(connection, hooks, until);
        if (hooks && hooks->before)
            hooks->before();
        const int rc = abandoned.load() ? SQLITE_INTERRUPT : work(connection);
        if (hooks && hooks->after)
            hooks->after(rc);
        return true;
    };
}

/// What close() shares with its job, so the caller can cut a checkpoint it gives up on. `db` is
/// set only while the checkpoint runs, and is read and used only under the mutex: the connection
/// cannot close under an interrupt.
struct Checkpoint {
    std::mutex mtx;
    sqlite3* db = nullptr;
    int rc = SQLITE_OK; ///< written on the worker; read after a Completed close

    /// Any thread. SQLite stops the checkpoint at its next page.
    void interrupt() {
        const std::lock_guard lock{mtx};
        if (db)
            sqlite3_interrupt(db);
    }
};

/// `db` can be interrupted for as long as this lives.
class Interruptible {
public:
    /// `abandoned` is read under the mutex, so a caller that gave up before this either is seen
    /// here or interrupts `db`.
    Interruptible(Checkpoint& shared, sqlite3* db, const std::atomic<bool>& abandoned)
        : shared_{shared} {
        const std::lock_guard lock{shared_.mtx};
        if (!abandoned.load())
            shared_.db = db;
        published_ = shared_.db != nullptr;
    }
    ~Interruptible() {
        const std::lock_guard lock{shared_.mtx};
        shared_.db = nullptr;
    }
    Interruptible(const Interruptible&) = delete;
    Interruptible& operator=(const Interruptible&) = delete;
    explicit operator bool() const noexcept { return published_; }

private:
    Checkpoint& shared_;
    bool published_ = false;
};

/// Moves the WAL into the database and empties it, unless the caller has given up. A no-op
/// outside WAL mode.
void checkpoint(sqlite3* db, const std::atomic<bool>& abandoned, Checkpoint& shared) {
    // SQLite refuses a checkpoint inside a transaction; closing would roll it back anyway.
    if (!sqlite3_get_autocommit(db))
        sqlite3_exec(db, "ROLLBACK", nullptr, nullptr, nullptr); // cutover-ok: a SQL transaction
    // A connection that has read nothing does not know the database is in WAL mode, and its
    // checkpoint would do nothing.
    if (const int rc = sqlite3_exec(db, "PRAGMA schema_version", nullptr, nullptr, nullptr);
        rc != SQLITE_OK) {
        shared.rc = rc;
        return;
    }
    if (const Interruptible running{shared, db, abandoned})
        shared.rc =
            sqlite3_wal_checkpoint_v2(db, nullptr, SQLITE_CHECKPOINT_TRUNCATE, nullptr, nullptr);
}

struct OpenAnswer {
    int rc = SQLITE_OK;
    std::string error;
};

int open_on_worker(Connection& connection, const std::atomic<bool>& abandoned,
                   const std::string& path, StoreOpenOptions options,
                   std::shared_ptr<std::atomic<int>> close_rc) {
    connection.abandoned = &abandoned;
    connection.busy_timeout = std::chrono::milliseconds{options.busy_timeout_ms};
    // An empty path would make SQLite open a private temporary database, and an embedded NUL
    // would open a shorter path than the one given.
    if (path.empty() || path.find('\0') != std::string::npos)
        return SQLITE_CANTOPEN;
    const int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX |
                      (options.create ? SQLITE_OPEN_CREATE : 0) |
                      (options.no_follow ? SQLITE_OPEN_NOFOLLOW : 0);
    sqlite3* raw = nullptr;
    const int rc = sqlite3_open_v2(path.c_str(), &raw, flags, nullptr);
    connection.db = {raw, CloseDb{std::move(close_rc)}};
    if (rc != SQLITE_OK)
        return rc;
    sqlite3_db_config(raw, SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, 1, nullptr);
    // Every 1000 virtual machine steps; no call from another thread touches the connection.
    sqlite3_progress_handler(raw, 1000, &stop_if_abandoned, &connection);
    return SQLITE_OK;
}

/// The size of the -wal file beside the database SQLite opened.
void read_wal_size(sqlite3* db, StoreSize& out) {
    const char* name = sqlite3_db_filename(db, "main");
    if (!name || !*name)
        return; // an in-memory database has no file
    const std::string wal = std::string{name} + "-wal";
    std::error_code ec;
    const auto size = std::filesystem::file_size(
        std::filesystem::path{std::u8string(wal.begin(), wal.end())}, ec);
    if (!ec)
        out.bytes = size;
    else if (ec != std::errc::no_such_file_or_directory)
        out.error = ec.message();
}

struct FinalizeStmt {
    void operator()(sqlite3_stmt* stmt) const noexcept { sqlite3_finalize(stmt); }
};
using Statement = std::unique_ptr<sqlite3_stmt, FinalizeStmt>;

/// SQLite's answer for the failure just made on `db`.
void fail(StoreResult& out, sqlite3* db, int rc) {
    out.sqlite_rc = rc;
    out.error = sqlite3_errmsg(db);
    out.rows.clear();
}

/// A failure of this layer's own.
void refuse(StoreResult& out, int rc, const char* why) {
    out.sqlite_rc = rc;
    out.error = why;
    out.rows.clear();
}

int bind_value(sqlite3_stmt* stmt, int at, const StoreValue& value) {
    // SQLITE_STATIC: the job owns the parameters for as long as the statement lives.
    if (const auto* integer = std::get_if<std::int64_t>(&value))
        return sqlite3_bind_int64(stmt, at, *integer);
    if (const auto* text = std::get_if<std::string>(&value))
        return sqlite3_bind_text64(stmt, at, text->data(), text->size(), SQLITE_STATIC,
                                   SQLITE_UTF8);
    if (const auto* blob = std::get_if<std::vector<std::uint8_t>>(&value))
        // A null pointer would bind NULL, and an empty vector may hand one out.
        return blob->empty()
                   ? sqlite3_bind_zeroblob(stmt, at, 0)
                   : sqlite3_bind_blob64(stmt, at, blob->data(), blob->size(), SQLITE_STATIC);
    return sqlite3_bind_null(stmt, at);
}

/// Copies the current row into out.rows, or sets truncated or a failure. False ends the loop.
bool take_row(sqlite3_stmt* stmt, StoreLimits limits, std::size_t& bytes, StoreResult& out) {
    const int columns = sqlite3_column_count(stmt);
    std::size_t size = 0;
    for (int i = 0; i < columns; ++i) {
        switch (sqlite3_column_type(stmt, i)) {
        case SQLITE_FLOAT:
            refuse(out, SQLITE_MISMATCH, "REAL column is not supported");
            return false;
        case SQLITE_INTEGER:
            size += sizeof(std::int64_t);
            break;
        case SQLITE_TEXT:
        case SQLITE_BLOB:
            size += static_cast<std::size_t>(sqlite3_column_bytes(stmt, i));
            break;
        default:
            break;
        }
    }
    if (out.rows.size() >= limits.max_rows || size > limits.max_bytes - bytes) {
        out.truncated = true;
        return false;
    }
    bytes += size;
    auto& row = out.rows.emplace_back();
    row.reserve(static_cast<std::size_t>(columns));
    for (int i = 0; i < columns; ++i) {
        switch (sqlite3_column_type(stmt, i)) {
        case SQLITE_INTEGER:
            row.emplace_back(static_cast<std::int64_t>(sqlite3_column_int64(stmt, i)));
            break;
        case SQLITE_TEXT: {
            const auto* text = reinterpret_cast<const char*>(sqlite3_column_text(stmt, i));
            if (!text) {
                refuse(out, SQLITE_NOMEM, "out of memory reading a text column");
                return false;
            }
            row.emplace_back(
                std::string(text, static_cast<std::size_t>(sqlite3_column_bytes(stmt, i))));
            break;
        }
        case SQLITE_BLOB: {
            const auto* blob = static_cast<const std::uint8_t*>(sqlite3_column_blob(stmt, i));
            const auto length = static_cast<std::size_t>(sqlite3_column_bytes(stmt, i));
            if (!blob && length != 0) {
                refuse(out, SQLITE_NOMEM, "out of memory reading a blob column");
                return false;
            }
            row.emplace_back(blob ? std::vector<std::uint8_t>(blob, blob + length)
                                  : std::vector<std::uint8_t>{});
            break;
        }
        default:
            row.emplace_back(std::monostate{});
            break;
        }
    }
    return true;
}

void run_statement(sqlite3* db, const std::string& sql, const std::vector<StoreValue>& params,
                   StoreLimits limits, StoreResult& out) {
    if (sql.find('\0') != std::string::npos)
        return refuse(out, SQLITE_MISUSE, "SQL holds a NUL byte");
    sqlite3_stmt* raw = nullptr;
    const char* tail = nullptr;
    int rc = sqlite3_prepare_v2(db, sql.c_str(), -1, &raw, &tail);
    const Statement stmt{raw};
    if (rc != SQLITE_OK)
        return fail(out, db, rc);
    if (!stmt)
        return refuse(out, SQLITE_MISUSE, "SQL holds no statement");
    // Whatever follows the first statement must be empty, spaces or comments.
    sqlite3_stmt* raw_next = nullptr;
    rc = sqlite3_prepare_v2(db, tail, -1, &raw_next, nullptr);
    const Statement next{raw_next};
    if (rc != SQLITE_OK || next)
        return refuse(out, SQLITE_MISUSE, "SQL holds more than one statement");
    if (static_cast<std::size_t>(sqlite3_bind_parameter_count(stmt.get())) != params.size())
        return refuse(out, SQLITE_RANGE, "parameter count does not match the statement");
    for (std::size_t i = 0; i < params.size(); ++i) {
        rc = bind_value(stmt.get(), static_cast<int>(i) + 1, params[i]);
        if (rc != SQLITE_OK)
            return fail(out, db, rc);
    }
    std::size_t bytes = 0;
    while ((rc = sqlite3_step(stmt.get())) == SQLITE_ROW) {
        if (!take_row(stmt.get(), limits, bytes, out)) {
            // Reset ends the statement here so that a commit it fails is reported.
            rc = sqlite3_reset(stmt.get());
            if (rc != SQLITE_OK)
                fail(out, db, rc);
            return;
        }
    }
    if (rc != SQLITE_DONE)
        fail(out, db, rc);
}

} // namespace

struct BoundedStore::Impl {
    std::shared_ptr<Worker> worker;
    /// What CloseDb stores; never SQLITE_OK before it has run.
    std::shared_ptr<std::atomic<int>> close_rc =
        std::make_shared<std::atomic<int>>(SQLITE_INTERNAL);
    std::shared_ptr<const detail::StoreHooks> hooks; ///< set only through the test seam

    ~Impl() {
        if (worker)
            worker->request_stop();
    }
};

struct StoreStop::Watching {
    StoreStop& stop;
    Watching(StoreStop& watched, Worker& worker) : stop{watched} {
        const std::lock_guard lock{stop.mtx_};
        stop.cancel_ = [&worker] {
            worker.request_stop();
        };
        if (stop.requested_)
            stop.cancel_();
    }
    ~Watching() {
        const std::lock_guard lock{stop.mtx_};
        stop.cancel_ = nullptr;
    }
    Watching(const Watching&) = delete;
    Watching& operator=(const Watching&) = delete;
};

void StoreStop::request() noexcept {
    const std::lock_guard lock{mtx_};
    requested_ = true;
    if (cancel_)
        cancel_();
}

BoundedStore::BoundedStore(std::unique_ptr<Impl> impl) noexcept : impl_{std::move(impl)} {}
BoundedStore::BoundedStore(BoundedStore&&) noexcept = default;
BoundedStore& BoundedStore::operator=(BoundedStore&&) noexcept = default;
BoundedStore::~BoundedStore() = default;

StoreOpened BoundedStore::open(std::string path_utf8, StoreOpenOptions options,
                               std::chrono::milliseconds deadline, StoreStop& stop) {
    StoreOpened out;
    try {
        const auto until = from_now(deadline);
        auto impl = std::make_unique<Impl>();
        out.status = Worker::start(impl->worker, detail::kDetachedThread);
        if (out.status != BoundedStatus::Completed)
            return out;
        const StoreStop::Watching watching{stop, *impl->worker}; // gone before impl is
        auto answer = std::make_shared<OpenAnswer>();
        out.status = impl->worker->run(
            until, [answer, path = std::move(path_utf8), options, close_rc = impl->close_rc](
                       Connection& connection, const std::atomic<bool>& abandoned) {
                answer->rc = open_on_worker(connection, abandoned, path, options, close_rc);
                if (answer->rc != SQLITE_OK)
                    answer->error = connection.db ? sqlite3_errmsg(connection.db.get())
                                                  : sqlite3_errstr(answer->rc);
                return answer->rc == SQLITE_OK;
            });
        if (out.status != BoundedStatus::Completed)
            return out;
        out.sqlite_rc = answer->rc;
        out.error = std::move(answer->error);
        if (out.sqlite_rc == SQLITE_OK)
            out.store = BoundedStore{std::move(impl)};
    } catch (...) {
        out.status = BoundedStatus::Rejected;
    }
    return out;
}

StoreResult BoundedStore::exec(std::string_view sql, std::span<const StoreValue> params,
                               StoreLimits limits, std::chrono::milliseconds deadline) {
    StoreResult out;
    try {
        const auto until = from_now(deadline);
        if (!impl_)
            return out;
        auto answer = std::make_shared<StoreResult>();
        auto work = [answer, sql = std::string{sql},
                     params = std::vector<StoreValue>(params.begin(), params.end()),
                     limits](Connection& connection) {
            run_statement(connection.db.get(), sql, params, limits, *answer);
            answer->autocommit = sqlite3_get_autocommit(connection.db.get()) != 0;
            return answer->sqlite_rc;
        };
        const BoundedStatus status =
            impl_->worker->run(until, hooked(impl_->hooks, until, std::move(work)));
        if (status == BoundedStatus::Completed)
            out = std::move(*answer);
        out.status = status;
    } catch (...) {
        out = {};
    }
    return out;
}

StoreSize BoundedStore::wal_bytes(std::chrono::milliseconds deadline) {
    StoreSize out;
    try {
        const auto until = from_now(deadline);
        if (!impl_)
            return out;
        auto answer = std::make_shared<StoreSize>();
        auto work = [answer](Connection& connection) {
            read_wal_size(connection.db.get(), *answer);
            return SQLITE_OK;
        };
        const BoundedStatus status =
            impl_->worker->run(until, hooked(impl_->hooks, until, std::move(work)));
        if (status == BoundedStatus::Completed)
            out = std::move(*answer);
        out.status = status;
    } catch (...) {
        out = {};
    }
    return out;
}

// floor-ok: defines the store's own close(); the sqlite3* itself is closed by CloseDb::operator()
StoreClosed BoundedStore::close(std::chrono::milliseconds deadline) {
    StoreClosed out;
    try {
        if (!impl_)
            return out;
        const auto until = from_now(deadline);
        auto shared = std::make_shared<Checkpoint>();
        out.status = impl_->worker->run(
            until, [hooks = impl_->hooks, until, shared](Connection& connection,
                                                         const std::atomic<bool>& abandoned) {
                begin_call(connection, hooks, until);
                if (hooks && hooks->before)
                    hooks->before();
                checkpoint(connection.db.get(), abandoned, *shared);
                return false;
            });
        // Only a close() that was waiting can be TimedOut, so no other caller's close is cut.
        if (out.status == BoundedStatus::TimedOut)
            shared->interrupt();
        if (out.status == BoundedStatus::Completed)
            out.sqlite_rc = shared->rc != SQLITE_OK ? shared->rc : impl_->close_rc->load();
    } catch (...) {
        out.status = BoundedStatus::Rejected;
    }
    return out;
}

void BoundedStore::request_stop() noexcept {
    if (impl_)
        impl_->worker->request_stop();
}

namespace detail {

std::function<bool(std::chrono::milliseconds)>
BoundedStoreSeam::exit_waiter_for_test(const BoundedStore& store) {
    return [worker = store.impl_->worker](std::chrono::milliseconds limit) {
        return worker->wait_exited(limit);
    };
}

int BoundedStoreSeam::live_workers_for_test() {
    return g_live_store_workers.load();
}

sqlite3_vfs* BoundedStoreSeam::default_vfs_for_test() {
    return sqlite3_vfs_find(nullptr);
}

void BoundedStoreSeam::register_default_vfs_for_test(sqlite3_vfs& vfs) {
    sqlite3_vfs_register(&vfs, 1);
}

void BoundedStoreSeam::unregister_vfs_for_test(sqlite3_vfs& vfs) {
    sqlite3_vfs_unregister(&vfs);
}

void BoundedStoreSeam::set_hooks_for_test(BoundedStore& store, StoreHooks hooks) {
    store.impl_->hooks = std::make_shared<const StoreHooks>(std::move(hooks));
}

int BoundedStoreSeam::abandoned_workers_for_test() {
    return g_abandoned_store_workers.load();
}

} // namespace detail

} // namespace yuzu::agent
