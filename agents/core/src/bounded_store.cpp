/**
 * bounded_store.cpp -- BoundedStore (yuzu/agent/bounded_store.hpp): the SQLite calls behind it.
 * Every sqlite3_* call here runs inside a job on the store's worker thread.
 */

#include <yuzu/agent/bounded_store.hpp>

#include "bounded_store_seam.hpp"
#include "bounded_store_worker.hpp"

#include <atomic>
#include <memory>
#include <string>
#include <utility>

#include <sqlite3.h>

namespace yuzu::agent {

namespace {

struct CloseDb {
    std::shared_ptr<std::atomic<int>> close_rc;
    void operator()(sqlite3* db) const noexcept { close_rc->store(sqlite3_close_v2(db)); }
};

/// What the worker thread owns.
struct Connection {
    std::unique_ptr<sqlite3, CloseDb> db;
};

using Worker = detail::StoreWorker<Connection>;

std::chrono::steady_clock::time_point from_now(std::chrono::milliseconds deadline) {
    return std::chrono::steady_clock::now() + deadline;
}

struct OpenAnswer {
    int rc = SQLITE_OK;
    std::string error;
};

int open_on_worker(Connection& connection, const std::string& path, StoreOpenOptions options,
                   std::shared_ptr<std::atomic<int>> close_rc) {
    // An empty path would make SQLite open a private temporary database, and an embedded NUL
    // would open a shorter path than the one given.
    if (path.empty() || path.find('\0') != std::string::npos)
        return SQLITE_CANTOPEN;
    const int flags = SQLITE_OPEN_READWRITE | (options.create ? SQLITE_OPEN_CREATE : 0) |
                      (options.no_follow ? SQLITE_OPEN_NOFOLLOW : 0);
    sqlite3* raw = nullptr;
    const int rc = sqlite3_open_v2(path.c_str(), &raw, flags, nullptr);
    connection.db = {raw, CloseDb{std::move(close_rc)}};
    if (rc != SQLITE_OK)
        return rc;
    return sqlite3_busy_timeout(raw, options.busy_timeout_ms);
}

} // namespace

struct BoundedStore::Impl {
    std::shared_ptr<Worker> worker;
    std::shared_ptr<std::atomic<int>> close_rc = std::make_shared<std::atomic<int>>(SQLITE_OK);

    ~Impl() {
        if (worker)
            worker->request_stop();
    }
};

BoundedStore::BoundedStore(std::unique_ptr<Impl> impl) noexcept : impl_{std::move(impl)} {}
BoundedStore::BoundedStore(BoundedStore&&) noexcept = default;
BoundedStore& BoundedStore::operator=(BoundedStore&&) noexcept = default;
BoundedStore::~BoundedStore() = default;

StoreOpened BoundedStore::open(std::string path_utf8, StoreOpenOptions options,
                               std::chrono::milliseconds deadline) {
    StoreOpened out;
    try {
        const auto until = from_now(deadline);
        auto impl = std::make_unique<Impl>();
        out.status = Worker::start(impl->worker, detail::kDetachedThread);
        if (out.status != BoundedStatus::Completed)
            return out;
        auto answer = std::make_shared<OpenAnswer>();
        out.status = impl->worker->run(
            until, [answer, path = std::move(path_utf8), options,
                    close_rc = impl->close_rc](Connection& connection, const std::atomic<bool>&) {
                answer->rc = open_on_worker(connection, path, options, close_rc);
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

StoreClosed BoundedStore::close(std::chrono::milliseconds deadline) {
    StoreClosed out;
    try {
        if (!impl_)
            return out;
        out.status = impl_->worker->run(from_now(deadline), [](Connection&, const std::atomic<bool>&) { return false; });
        if (out.status == BoundedStatus::Completed)
            out.sqlite_rc = impl_->close_rc->load();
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

int BoundedStoreSeam::live_workers_for_test() { return g_live_store_workers.load(); }

} // namespace detail

} // namespace yuzu::agent
