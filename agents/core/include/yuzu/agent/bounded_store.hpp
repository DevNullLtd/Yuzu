#pragma once

/**
 * bounded_store.hpp -- a SQLite connection that agent-core owns, with a deadline on every call
 * (ADR-3008). One detached core thread per open store owns the sqlite3*: it opens and closes it.
 * The caller waits with a deadline and never enters SQLite.
 */

#include <chrono>
#include <memory>
#include <optional>
#include <string>

#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/plugin.h> // YUZU_EXPORT

namespace yuzu::agent {

namespace detail {
struct BoundedStoreSeam;
}

struct StoreOpenOptions {
    bool create = false;
    /// Refuse a link anywhere in the path (SQLITE_CANTOPEN). macOS and Linux only: SQLite's
    /// Windows file layer ignores it. On macOS /var and /tmp are links, so pass a resolved path.
    bool no_follow = true;
    int busy_timeout_ms = 0; ///< SQLite's own lock wait, inside the call's deadline
};

struct StoreClosed {
    BoundedStatus status = BoundedStatus::Rejected;
    int sqlite_rc = 0; ///< SQLite's answer to the close, when Completed
};

class BoundedStore;
struct StoreOpened;

class YUZU_EXPORT BoundedStore {
public:
    BoundedStore(BoundedStore&&) noexcept;
    BoundedStore& operator=(BoundedStore&&) noexcept;
    /// Tells the worker to close the connection and returns; never waits.
    ~BoundedStore();

    /// Starts the worker and opens `path_utf8` on it. `store` is set only when status is
    /// Completed and sqlite_rc is 0.
    [[nodiscard]] static StoreOpened open(std::string path_utf8, StoreOpenOptions options,
                                          std::chrono::milliseconds deadline);

    /// Closes the connection and waits for the worker to finish with it. A Completed close leaves
    /// no worker; later calls are Rejected. SQLite does not report a checkpoint that failed here.
    [[nodiscard]] StoreClosed close(std::chrono::milliseconds deadline);

    /// Ends a waiting caller's wait (TimedOut), refuses later calls and tells the worker to close
    /// the connection once any running call returns. Never waits.
    void request_stop() noexcept;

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
