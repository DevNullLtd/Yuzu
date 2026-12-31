#include "outbound_enqueue_service.hpp"

#include <yuzu/metrics.hpp>

#include <spdlog/spdlog.h>

#include <utility>

#include "outbound_connection.hpp"
#include "outbound_connection_store.hpp"
#include "outbound_pack.hpp"
#include "outbound_request_store.hpp"
#include "web_utils.hpp"

namespace yuzu::server::outbound {
namespace {

constexpr const char* kRefusedMetric = "yuzu_server_outbound_submit_refused_total";
constexpr const char* kSubmitAction = "outbound.request.submit";
/// A fixed 32-character stand-in, in the dry render, for the key a definition of class
/// receiver_dedup or probe_reconcile sends: the real key is not known at enqueue.
constexpr std::string_view kPlaceholderWireKey = "00000000000000000000000000000000";
/// A fixed 36-character stand-in, in the dry render, for the request id a definition with the
/// request id placeholder sends: the id is chosen by the store after this render. Same length as
/// the real id, so the rendered body size is exact.
constexpr std::string_view kPlaceholderRequestId = "00000000-0000-0000-0000-000000000000";
/// Hex characters of the payload digest an audit row shows.
constexpr std::size_t kDigestPrefixChars = 16;

} // namespace

OutboundEnqueueService::OutboundEnqueueService(SubmitBackend& backend,
                                               const DefinitionCatalogue& catalogue,
                                               SubmitAuditSink audit)
    : backend_(backend), catalogue_(catalogue), audit_(std::move(audit)) {}

void OutboundEnqueueService::set_metrics(yuzu::MetricsRegistry* metrics) {
    metrics_ = metrics;
    if (!metrics_)
        return;
    metrics_->describe(kRefusedMetric, "Outbound request submits refused, by reason", "counter");
    for (std::size_t i = 0; i < static_cast<std::size_t>(RequestError::kCount); ++i)
        metrics_->counter(
            kRefusedMetric,
            {{"reason", std::string{request_error_name(static_cast<RequestError>(i))}}});
}

std::expected<Accepted, RequestError> OutboundEnqueueService::refuse(RequestError error) {
    if (metrics_)
        metrics_->counter(kRefusedMetric, {{"reason", std::string{request_error_name(error)}}})
            .increment();
    return std::unexpected(error);
}

/// The service's own checks and their results, shared by submit and dry_run.
struct OutboundEnqueueService::Prepared {
    const RequestDefinition* definition = nullptr;
    const Pack* pack = nullptr;
    std::chrono::seconds ttl = kDefaultTtl;
    std::string variables; ///< canonical variable bytes
    std::int32_t body_bytes = 0;
    Sha256Digest ns{};
    Sha256Digest payload{};
};

namespace {

/// `text` cut to at most `max` bytes, never inside a UTF-8 sequence.
std::string clip_utf8(std::string text, std::size_t max) {
    if (text.size() <= max)
        return text;
    std::size_t cut = max;
    while (cut > 0 && (static_cast<unsigned char>(text[cut]) & 0xC0U) == 0x80U)
        --cut;
    text.resize(cut);
    return text;
}

/// The principal as an audit row shows it: made safe, then cut. Shared by the submit rows and the
/// rows of a batch call.
std::string audit_principal_text(std::string_view principal) {
    return clip_utf8(audit_token(principal), kMaxAuditPrincipalBytes);
}

/// A submitter the store can hold and an audit row can name: 1 to kMaxSubmitterBytes bytes, no
/// control byte (a NUL would also be refused by the database layer).
bool submitter_ok(const std::string& submitter) {
    if (submitter.empty() || submitter.size() > kMaxSubmitterBytes)
        return false;
    for (const char c : submitter) {
        const auto u = static_cast<unsigned char>(c);
        if (u < 0x20 || u == 0x7f)
            return false;
    }
    return true;
}

} // namespace

std::expected<OutboundEnqueueService::Prepared, RequestError>
OutboundEnqueueService::prepare(const SubmitRequest& request) const {
    using E = RequestError;
    // 1. The submitter first: a bad one is a caller fault whatever state the stores are in, so it
    // is never reported as "unavailable".
    if (!submitter_ok(request.submitter))
        return std::unexpected(E::BadSubmitter);

    // 2. The service and its stores are open.
    if (!backend_.open())
        return std::unexpected(E::Unavailable);

    // 3. Syntax.
    if (request.caller_key && !valid_caller_key(*request.caller_key))
        return std::unexpected(E::BadCallerKey);
    if (request.ordering_key && !valid_ordering_key(*request.ordering_key))
        return std::unexpected(E::BadOrderingKey);
    const std::chrono::seconds ttl = request.ttl.value_or(kDefaultTtl);
    if (ttl < std::chrono::seconds{1} || ttl > kMaxTtl)
        return std::unexpected(E::BadTtl);
    // A token id is recorded on the row, whose column holds at most kMaxTokenIdBytes.
    if (request.token_id &&
        (request.token_id->empty() || request.token_id->size() > kMaxTokenIdBytes))
        return std::unexpected(E::BadSubmitter);

    // 4. The definition is shipped.
    Prepared out;
    out.definition = catalogue_.find(request.pack, request.definition_id);
    out.pack = catalogue_.find_pack(request.pack);
    if (out.definition == nullptr || out.pack == nullptr)
        return std::unexpected(E::UnknownDefinition);
    out.ttl = ttl;
    // A check request (a read with `matches`) is never queued by a submitter, whatever the
    // connection allows, so the connection is not read to say so.
    if (out.definition->matches.has_value())
        return std::unexpected(E::DefinitionNotAllowed);
    // A read that asks about a started job is refused the same way: a submitter never queues one.
    if (is_job_poll(*out.definition))
        return std::unexpected(E::DefinitionNotAllowed);

    // 5. The connection exists, runs and allows the definition. A store error is never "not found".
    const auto connection = backend_.connection(request.connection_id);
    if (!connection)
        return std::unexpected(connection.error() == ConnectionError::NotFound
                                   ? E::UnknownConnection
                                   : E::Unavailable);
    if (connection->paused)
        return std::unexpected(E::ConnectionPaused);
    if (!connection->allows(request.pack, request.definition_id))
        return std::unexpected(E::DefinitionNotAllowed);

    // 6. The variables, and one dry render so a request the renderer would refuse is refused now.
    auto variables = canonical_variable_bytes(*out.definition, request.variables);
    if (!variables || variables->size() > kMaxVariablesBytes)
        return std::unexpected(E::BadVariables);
    {
        const RenderInput input{
            connection->spec.path_prefix,
            AuthInjection{connection->spec.auth, connection->spec.api_key_header},
            request.variables, kPlaceholderWireKey, kPlaceholderRequestId};
        const auto rendered = render(*out.definition, input);
        if (!rendered)
            return std::unexpected(rendered.error() == RenderFault::BodyTooLarge ? E::BodyTooLarge
                                                                                 : E::BadVariables);
        out.body_bytes = static_cast<std::int32_t>(rendered->body.size());
    }

    // 7. Digests. The registry version is the one the pack states, so a caller key is judged by the
    // pack and the values, whatever the highest version this server reads.
    const auto ns = namespace_key(request.submitter, request.connection_id, request.definition_id);
    const auto payload = payload_digest(
        out.pack->name(), out.pack->version(), out.pack->digest(), request.definition_id,
        request.connection_id, out.pack->registry_version(), *variables,
        request.ordering_key ? std::optional<std::string_view>{*request.ordering_key}
                             : std::nullopt);
    if (!ns || !payload)
        return std::unexpected(E::Unavailable);
    out.ns = *ns;
    out.payload = *payload;
    out.variables = std::move(*variables);
    return out;
}

void OutboundEnqueueService::set_audit_ready_probe(std::function<bool()> probe) {
    audit_ready_ = std::move(probe);
}

std::expected<DryRunResult, RequestError>
OutboundEnqueueService::dry_run(const SubmitRequest& request) const {
    using E = RequestError;
    const auto prepared = prepare(request);
    if (!prepared)
        return std::unexpected(prepared.error());
    // The attempted audit row comes first in submit, so an audit store that cannot take a row
    // refuses the submit whatever else is true.
    if (!audit_ || (audit_ready_ && !audit_ready_()))
        return std::unexpected(E::AuditUnavailable);
    DryRunResult result;
    result.payload_digest = prepared->payload;
    result.body_bytes = prepared->body_bytes;
    if (request.caller_key) {
        const auto hit = backend_.find_by_key(prepared->ns, *request.caller_key);
        if (!hit)
            return std::unexpected(hit.error());
        if (*hit) {
            // The store answers an existing key before it looks at the cap, so a hit is never
            // QueueFull.
            if ((*hit)->payload_digest_hex != to_hex(prepared->payload))
                return std::unexpected(E::KeyConflict);
            result.existing = KeyMatch{(*hit)->id, (*hit)->state};
            return result;
        }
    }
    const auto room = backend_.has_room(request.submitter, prepared->body_bytes, 1);
    if (!room)
        return std::unexpected(room.error());
    return result;
}

std::expected<bool, RequestError> OutboundEnqueueService::room_for(std::string_view submitter,
                                                                   std::int64_t body_bytes,
                                                                   std::int64_t requests) const {
    if (!submitter_ok(std::string{submitter}))
        return std::unexpected(RequestError::BadSubmitter);
    return backend_.has_room(submitter, body_bytes, requests);
}

bool OutboundEnqueueService::write_batch_row(const SubmitAuditRow& row) const {
    if (!audit_)
        return false;
    SubmitAuditRow safe = row;
    safe.principal = audit_principal_text(row.principal);
    safe.correlation_id = audit_token(row.correlation_id);
    try {
        return audit_(safe);
    } catch (...) {
        spdlog::warn("outbound_enqueue_service: the audit sink threw");
        return false;
    }
}

std::expected<Accepted, RequestError> OutboundEnqueueService::submit(const SubmitRequest& request) {
    using E = RequestError;
    auto prepared = prepare(request);
    if (!prepared)
        return refuse(prepared.error());

    // Audit first: a request that cannot be recorded is not queued. A sink that throws is a sink
    // that could not store: it never lets an exception out of submit (a request already stored
    // must still be answered as queued).
    const std::string principal = audit_principal_text(request.audit_principal);
    const std::string correlation = audit_token(request.correlation_id);
    std::string base_detail = "connection=" + std::to_string(request.connection_id) +
                              " pack=" + request.pack + " definition=" + request.definition_id +
                              " digest=" + to_hex(prepared->payload).substr(0, kDigestPrefixChars) +
                              " surface=" + surface_name(request.surface);
    if (request.token_id)
        base_detail += " token=" + audit_token(*request.token_id);
    if (request.approval_id)
        base_detail += " approval=" + audit_token(*request.approval_id);
    if (!request.batch_item.empty())
        base_detail += " item=" + audit_token(request.batch_item);
    const auto write = [&](const char* result, const std::string& target, const std::string& more) {
        if (!audit_)
            return false;
        try {
            return audit_({principal, correlation, kSubmitAction, result, target,
                           base_detail + more, request.attribution});
        } catch (...) {
            spdlog::warn("outbound_enqueue_service: the audit sink threw");
            return false;
        }
    };
    if (!write("attempted", std::to_string(request.connection_id), std::string{}))
        return refuse(E::AuditUnavailable);

    // Store.
    NewRequest row;
    row.connection_id = request.connection_id;
    row.pack = request.pack;
    row.pack_version = prepared->pack->version();
    row.pack_digest = prepared->pack->digest();
    row.definition_id = request.definition_id;
    row.submitter = request.submitter;
    row.namespace_key = prepared->ns;
    row.caller_key = request.caller_key;
    row.ordering_key = request.ordering_key;
    row.payload_digest = prepared->payload;
    row.variables = std::move(prepared->variables);
    row.body_bytes = prepared->body_bytes;
    row.ttl = prepared->ttl;
    row.token_id = request.token_id;
    const auto outcome = backend_.enqueue(row);
    if (!outcome) {
        (void)write("failure", std::to_string(request.connection_id),
                    " reason=" + std::string{request_error_name(outcome.error())});
        return refuse(outcome.error());
    }

    // Outcome row. Losing it keeps the success and says so.
    Accepted accepted;
    accepted.request_id = outcome->id;
    accepted.state = outcome->state;
    accepted.existing = outcome->existing;
    accepted.audit_persisted = write("success", outcome->id,
                                     " state=" + std::string{state_name(outcome->state)} +
                                         " existing=" + (outcome->existing ? "true" : "false") +
                                         " keyed=" + (request.caller_key ? "true" : "false") +
                                         " ordered=" + (request.ordering_key ? "true" : "false"));
    if (!accepted.audit_persisted) {
        // The request keeps the `submit_audit_owed` flag its insert set, so the reconciler writes
        // the row later; nothing more to do here, and never an error of the submit.
        spdlog::warn("outbound_enqueue_service: the outcome audit row of request {} was not stored",
                     accepted.request_id);
    } else if (!outcome->existing) {
        // The row is stored: lower the flag the insert set. An `existing` outcome set none. A
        // failure here leaves the flag, and the reconciler then writes the row once more, marked
        // `reconciled=true`; it is logged, never an error of the submit.
        try {
            const auto cleared = backend_.mark_submit_audit_written(outcome->id);
            if (!cleared)
                spdlog::warn("outbound_enqueue_service: request {}: the repair flag was not "
                             "cleared ({})",
                             accepted.request_id, request_error_name(cleared.error()));
        } catch (...) {
            spdlog::warn("outbound_enqueue_service: request {}: clearing the repair flag threw",
                         accepted.request_id);
        }
    }
    return accepted;
}

bool StoreSubmitBackend::open() const {
    return requests_.is_open() && connections_.is_open();
}

std::expected<Connection, ConnectionError> StoreSubmitBackend::connection(std::int64_t id) const {
    return connections_.get(id);
}

std::expected<EnqueueOutcome, RequestError> StoreSubmitBackend::enqueue(const NewRequest& request) {
    return requests_.enqueue(request);
}

std::expected<std::optional<KeyHit>, RequestError>
StoreSubmitBackend::find_by_key(const Sha256Digest& namespace_key,
                                std::string_view caller_key) const {
    return requests_.find_by_key(namespace_key, caller_key);
}

std::expected<bool, RequestError> StoreSubmitBackend::has_room(std::string_view submitter,
                                                               std::int64_t body_bytes,
                                                               std::int64_t requests) const {
    return requests_.has_room(submitter, body_bytes, requests);
}

std::expected<bool, RequestError>
StoreSubmitBackend::mark_submit_audit_written(std::string_view id) {
    return requests_.mark_submit_audit_written(id);
}

} // namespace yuzu::server::outbound
