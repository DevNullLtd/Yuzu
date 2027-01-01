#pragma once

/// @file outbound_enqueue_service.hpp
/// The one door a submitter uses to queue an outbound request (PR 1.5). It checks the request
/// against the loaded packs and the connection, binds it to its payload, writes the attempted audit
/// row, hands it to the request store and writes the outcome audit row.
///
/// Every check here is advisory: a connection that exists and is unpaused now can be paused or
/// removed before the request is sent, so the sender repeats the connection checks on
/// the claimed row.
/// A definition that is a check request (a read with `matches`, the probe of a probe-and-reconcile
/// mutation) or a job poll (a read whose path or query holds a job reference, is_job_poll) is
/// refused with DefinitionNotAllowed right after it is found, before the connection is read,
/// whatever the connection allows: a submitter never queues one. The sender repeats this check on
/// the claimed row: a check request is sent only as the check of its mutation, a job poll is never
/// sent, and a queued row that names either ends `dead` with reason `definition_not_allowed`.
/// This service opens no credential and sends nothing. The caller, the submit surface, authorises
/// the submitter; this service only records who it was told.
///
/// No request is stored on a refusal, and a refusal before the attempted audit row writes no row.
/// A request's variables, its caller key and its ordering key never reach an audit row or a log
/// line (a row says only whether there was a key); the principal and correlation id reach a row
/// through `audit_token`, and the principal is cut to kMaxAuditPrincipalBytes.
///
/// An audit sink that throws is a sink that could not store: before the request is stored that
/// refuses the submit (AuditUnavailable); after it, the request stays queued and `audit_persisted`
/// is false. The insert of a new request sets its `submit_audit_owed` flag (a column of its own, so
/// the sender's flag is not involved) in the same statement; the service clears it once the success
/// row is stored. A request whose success row was not stored keeps the flag, so the reconciler
/// writes the row later. A process that stops between the insert and the clear leaves the flag set
/// and the row can then be written twice (the second is marked `reconciled=true`), never lost.
/// That repair is for a new request only: the lost row of an `existing` re-post is not repaired.

#include <chrono>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

#include "outbound_connection.hpp"
#include "outbound_render.hpp"
#include "outbound_request.hpp"
#include "outbound_request_types.hpp"

namespace yuzu {
class MetricsRegistry;
}

namespace yuzu::server::outbound {

/// Longest principal an audit row shows; the rest is cut.
inline constexpr std::size_t kMaxAuditPrincipalBytes = 128;

/// Where a submit came in. Recorded in the submit audit rows as `surface=rest` or `surface=mcp`.
enum class SubmitSurface : std::uint8_t { Rest, Mcp };

[[nodiscard]] constexpr const char* surface_name(SubmitSurface surface) noexcept {
    return surface == SubmitSurface::Mcp ? "mcp" : "rest";
}

class DefinitionCatalogue;
class OutboundConnectionStore;
class OutboundRequestStore;

/// Who the request came from, as the connection routes record it. Set by the surface from its
/// request; every submit audit row of that call carries it. Empty fields mean "no request
/// context" (the sender and the reconciler have none).
struct SubmitAttribution {
    std::string principal_class; ///< "human", "agent", "engine" or "none"
    std::string source_ip;
    std::string user_agent;
    std::string session_id;     ///< digest of the session cookie; empty for a token call
    std::string principal_role; ///< the role the caller was authorised as
};

struct SubmitRequest {
    std::string submitter;       ///< root principal id; the caller authorises it
    std::string audit_principal; ///< who the audit rows show
    std::string correlation_id;
    std::int64_t connection_id = 0;
    std::string pack;
    std::string definition_id;
    VariableValues variables;
    std::optional<std::string> caller_key;
    /// Requests of one connection, submitter and ordering key are not started until every earlier
    /// one of them has ended. The key is bound into the payload digest, so the same caller key with
    /// another ordering key is a conflict. Never shown in an audit row (a row says only whether
    /// there was one).
    std::optional<std::string> ordering_key;
    std::optional<std::chrono::seconds> ttl; ///< default kDefaultTtl, at most kMaxTtl
    SubmitSurface surface = SubmitSurface::Rest;
    /// The id of the API token the submit came in with; stored on the request row and shown (as an
    /// audit token) in the submit audit rows. At most kMaxTokenIdBytes.
    std::optional<std::string> token_id;
    /// The approval id of an MCP submit, shown in the submit audit rows. Never stored.
    std::optional<std::string> approval_id;
    /// Request attribution of the submit audit rows; empty when the caller has none.
    SubmitAttribution attribution;
    /// The place of this request in a batch, such as `3/40`, shown in its submit audit rows as
    /// `item=3/40`. Empty for a single submit. Never stored on the request.
    std::string batch_item;
};

/// A request already stored under the submit's caller key and the same payload.
struct KeyMatch {
    std::string request_id;
    RequestState state = RequestState::Pending;
};

/// What `dry_run` found. Nothing was written, stored or audited.
struct DryRunResult {
    Sha256Digest payload_digest{}; ///< the digest a ticket binds (it covers the pack)
    std::int32_t body_bytes = 0;
    std::optional<KeyMatch> existing; ///< set when the caller key was used for the same payload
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
    /// Request attribution; empty for the sender and the reconciler (no request context).
    SubmitAttribution attribution;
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
    /// Read-only key lookup, for dry_run. The default answers Unavailable: a backend that cannot
    /// look a key up fails a dry run closed.
    [[nodiscard]] virtual std::expected<std::optional<KeyHit>, RequestError>
    find_by_key(const Sha256Digest&, std::string_view) const {
        return std::unexpected(RequestError::Unavailable);
    }
    /// Read-only cap check for `requests` more requests of `body_bytes` in all; QueueFull when they
    /// do not fit. Same default as find_by_key.
    [[nodiscard]] virtual std::expected<bool, RequestError>
    has_room(std::string_view, std::int64_t /*body_bytes*/, std::int64_t /*requests*/) const {
        return std::unexpected(RequestError::Unavailable);
    }
    /// Clears the submit-row repair flag of a new request once its success row is stored (see
    /// OutboundRequestStore::mark_submit_audit_written). The default does nothing and says so.
    [[nodiscard]] virtual std::expected<bool, RequestError>
    mark_submit_audit_written(std::string_view) {
        return false;
    }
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

    /// Optional: tells dry_run whether the audit store can take a row now (the service cannot
    /// probe a sink without writing). Unset means "assume it can". Call before any submit.
    void set_audit_ready_probe(std::function<bool()> probe);

    [[nodiscard]] std::expected<Accepted, RequestError> submit(const SubmitRequest& request);

    /// Every refusal `submit` can make before it writes anything (syntax, definition, connection,
    /// variables and render, digests), plus the caller-key lookup (same payload: `existing`;
    /// another payload: KeyConflict), the cap check (QueueFull, not for an existing key) and the
    /// audit probe (AuditUnavailable). No audit row, no store write, no refusal metric. The
    /// answer is advisory: the state can change before `submit`, which decides. The approval
    /// ticket of an MCP submit uses it before it is minted and before it is consumed.
    [[nodiscard]] std::expected<DryRunResult, RequestError>
    dry_run(const SubmitRequest& request) const;

    /// Whether the queue has room for `requests` more requests of `submitter`, `body_bytes` in all.
    /// Advisory, like dry_run, which asks for one request only.
    [[nodiscard]] std::expected<bool, RequestError>
    room_for(std::string_view submitter, std::int64_t body_bytes, std::int64_t requests) const;

    /// Writes one audit row of a batch call through the service's sink. False when it was not
    /// stored; a sink that throws did not store.
    [[nodiscard]] bool write_batch_row(const SubmitAuditRow& row) const;

private:
    std::expected<Accepted, RequestError> refuse(RequestError error);

    /// The checks both submit and dry_run make: everything up to the digests.
    struct Prepared;
    [[nodiscard]] std::expected<Prepared, RequestError> prepare(const SubmitRequest& request) const;

    SubmitBackend& backend_;
    const DefinitionCatalogue& catalogue_;
    SubmitAuditSink audit_;
    std::function<bool()> audit_ready_;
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
    [[nodiscard]] std::expected<std::optional<KeyHit>, RequestError>
    find_by_key(const Sha256Digest& namespace_key, std::string_view caller_key) const override;
    [[nodiscard]] std::expected<bool, RequestError>
    has_room(std::string_view submitter, std::int64_t body_bytes,
             std::int64_t requests) const override;
    [[nodiscard]] std::expected<bool, RequestError>
    mark_submit_audit_written(std::string_view id) override;

private:
    OutboundRequestStore& requests_;
    const OutboundConnectionStore& connections_;
};

} // namespace yuzu::server::outbound
