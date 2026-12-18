#pragma once

/// @file outbound_request_store.hpp
/// The Postgres store of queued outbound requests (PR 1.5): schema `outbound_request_store`,
/// tables `request` and `attempt`. It follows the server store contract (ADR-0012): the constructor
/// fails closed (is_open() false) and every read reports a database error as an error, never as
/// "not found" or an empty list (ADR-0036). Its own decisions are in
/// docs/adr/0078-outbound-request-store.md.
///
/// Every timestamp is authored by Postgres (`now()`); no process clock value is bound into any
/// statement, and the interface has no parameter that could carry one.
///
/// Writes here: enqueue (a new `pending` request, deduplicated by caller key, under a global queue
/// cap) and expire_due (an unsent request past its time becomes `expired`). Claim, send intent,
/// settle and reclaim are 1.6; the `attempt` table is created now and holds no row in 1.5.
///
/// Logs hold the first line of the database's error text and fault names; never a variable, a
/// caller key or a body.

#include <cstddef>
#include <cstdint>
#include <expected>
#include <string>
#include <string_view>
#include <vector>

#include "outbound_request.hpp"

namespace yuzu {
class MetricsRegistry;
}

namespace yuzu::server::pg {
class PgPool;
}

namespace yuzu::server::outbound {

/// Most requests one list_by_state or expire_due call returns.
inline constexpr std::size_t kMaxRequestPage = 1000;

class OutboundRequestStore {
public:
    template <class T> using Result = std::expected<T, RequestError>;

    /// Migrates the schema and probes it. is_open() is false when the pool gives no connection, the
    /// migration fails or the probe finds a table, column, type, default or index missing.
    explicit OutboundRequestStore(pg::PgPool& pool);

    OutboundRequestStore(const OutboundRequestStore&) = delete;
    OutboundRequestStore& operator=(const OutboundRequestStore&) = delete;
    OutboundRequestStore(OutboundRequestStore&&) = delete;
    OutboundRequestStore& operator=(OutboundRequestStore&&) = delete;
    ~OutboundRequestStore() = default;

    [[nodiscard]] bool is_open() const noexcept { return open_; }

    /// Wire the request counter and the queue gauges. Call before any write.
    void set_metrics(yuzu::MetricsRegistry* metrics);

    /// One transaction: when the caller key was used before, the first request is returned with
    /// `existing` (same payload digest, even when the queue is full) or KeyConflict (another one);
    /// otherwise a new `pending` request is inserted unless the queue is over its cap (QueueFull).
    /// Busy when the enqueue lock or a statement waited past its bound; DbError when a statement
    /// failed or the answer of the insert or the COMMIT is not known (read the request to see
    /// whether it was stored).
    [[nodiscard]] Result<EnqueueOutcome> enqueue(const NewRequest& request);

    /// The request with `id` (a uuid), or NotFound. `with_variables` also reads the canonical
    /// variable bytes, which can hold Personal-class values.
    [[nodiscard]] Result<RequestRecord> get(std::string_view id, bool with_variables = false) const;
    /// Up to `limit` (at most kMaxRequestPage) requests in `state`, oldest first. Never variables.
    [[nodiscard]] Result<std::vector<RequestRecord>> list_by_state(RequestState state,
                                                                   std::size_t limit) const;
    [[nodiscard]] Result<QueueCounts> count_queue() const;

    /// Moves up to `limit` pending or retry_wait requests whose `expires_at` has passed to
    /// `expired` (reason `expired_unsent`) and returns their ids. A `sending` request is never
    /// touched. The clock is the database's.
    [[nodiscard]] Result<std::vector<std::string>> expire_due(std::size_t limit);

private:
    void refresh_gauges() const;

    pg::PgPool& pool_;
    yuzu::MetricsRegistry* metrics_{nullptr};
    bool open_{false};
};

} // namespace yuzu::server::outbound
