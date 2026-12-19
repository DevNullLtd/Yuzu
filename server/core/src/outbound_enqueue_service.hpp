#pragma once

/// @file outbound_enqueue_service.hpp
/// The one door a submitter uses to queue an outbound request (PR 1.5). It checks the request
/// against the loaded packs and the connection, binds it to its payload, writes the attempted audit
/// row, hands it to the request store and writes the outcome audit row.
///
/// Every check here is advisory: a connection that exists and is unpaused now can be paused or
/// removed before the request is sent, so the sender (a later release) must repeat each of them on
/// the claimed row.
/// This service opens no credential and sends nothing. The caller authorises the submitter (the
/// submit surface, a later release); this service only records who it was told.
///
/// No request is stored on a refusal, and a refusal before the attempted audit row writes no row.
/// A request's variables and its caller key never reach an audit row or a log line (a row says only
/// whether there was a key); the principal and correlation id reach a row through `audit_token`.

#include <chrono>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <string>

#include "outbound_connection.hpp"
#include "outbound_render.hpp"
#include "outbound_request.hpp"

namespace yuzu {
class MetricsRegistry;
}

namespace yuzu::server::outbound {

class DefinitionCatalogue;
class OutboundConnectionStore;
class OutboundRequestStore;

struct SubmitRequest {
    std::string submitter;       ///< root principal id; the caller authorises it
    std::string audit_principal; ///< who the audit rows show
    std::string correlation_id;
    std::int64_t connection_id = 0;
    std::string pack;
    std::string definition_id;
    VariableValues variables;
    std::optional<std::string> caller_key;
    std::optional<std::chrono::seconds> ttl; ///< default kDefaultTtl, at most kMaxTtl
};

struct Accepted {
    std::string request_id;
    RequestState state = RequestState::Pending;
    bool existing = false;       ///< the same caller key and payload had been submitted before
    bool audit_persisted = true; ///< false when the outcome audit row could not be stored
};

/// What one audit row says. The service fills it; `detail` holds ids, names and a digest prefix.
struct SubmitAuditRow {
    std::string principal;
    std::string correlation_id;
    std::string action;
    /// "attempted", "success" or "failure"; the sender also writes "held", "denied" and "recorded".
    std::string result;
    std::string target_id;
    std::string detail;
};

/// Where the rows go. server.cpp wires it to the audit store; a test passes a fake. A false return
/// means the row was not stored.
using SubmitAuditSink = std::function<bool(const SubmitAuditRow&)>;

/// The store seam, so the service can be tested without a database. The real implementation
/// forwards to OutboundRequestStore and OutboundConnectionStore.
class SubmitBackend {
public:
    virtual ~SubmitBackend() = default;
    [[nodiscard]] virtual bool open() const = 0;
    [[nodiscard]] virtual std::expected<Connection, ConnectionError>
    connection(std::int64_t id) const = 0;
    [[nodiscard]] virtual std::expected<EnqueueOutcome, RequestError>
    enqueue(const NewRequest& request) = 0;
};

class OutboundEnqueueService {
public:
    /// All references must outlive the service. `audit` may be empty only in a test: an empty sink
    /// counts as an audit store that cannot store, so nothing is queued.
    OutboundEnqueueService(SubmitBackend& backend, const DefinitionCatalogue& catalogue,
                           SubmitAuditSink audit);

    OutboundEnqueueService(const OutboundEnqueueService&) = delete;
    OutboundEnqueueService& operator=(const OutboundEnqueueService&) = delete;
    OutboundEnqueueService(OutboundEnqueueService&&) = delete;
    OutboundEnqueueService& operator=(OutboundEnqueueService&&) = delete;
    ~OutboundEnqueueService() = default;

    /// Wire the refusal counter. Call before any submit.
    void set_metrics(yuzu::MetricsRegistry* metrics);

    [[nodiscard]] std::expected<Accepted, RequestError> submit(const SubmitRequest& request);

private:
    std::expected<Accepted, RequestError> refuse(RequestError error);

    SubmitBackend& backend_;
    const DefinitionCatalogue& catalogue_;
    SubmitAuditSink audit_;
    yuzu::MetricsRegistry* metrics_{nullptr};
};

/// The production backend: the two Postgres stores.
class StoreSubmitBackend final : public SubmitBackend {
public:
    StoreSubmitBackend(OutboundRequestStore& requests, const OutboundConnectionStore& connections)
        : requests_(requests), connections_(connections) {}
    [[nodiscard]] bool open() const override;
    [[nodiscard]] std::expected<Connection, ConnectionError>
    connection(std::int64_t id) const override;
    [[nodiscard]] std::expected<EnqueueOutcome, RequestError>
    enqueue(const NewRequest& request) override;

private:
    OutboundRequestStore& requests_;
    const OutboundConnectionStore& connections_;
};

} // namespace yuzu::server::outbound
