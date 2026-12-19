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
/// A fixed 32-character stand-in, in the dry render, for the key a receiver-dedup definition sends:
/// the real key is not known at enqueue.
constexpr std::string_view kPlaceholderWireKey = "00000000000000000000000000000000";
/// Hex characters of the payload digest an audit row shows.
constexpr std::size_t kDigestPrefixChars = 16;

bool allows(const Connection& connection, const std::string& pack, const std::string& id) {
    for (const auto& ref : connection.spec.allowed) {
        if (ref.pack == pack && ref.id == id)
            return true;
    }
    return false;
}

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

std::expected<Accepted, RequestError> OutboundEnqueueService::submit(const SubmitRequest& request) {
    using E = RequestError;
    // 1. The service and its stores are open.
    if (!backend_.open())
        return refuse(E::Unavailable);

    // 2. Syntax.
    if (request.submitter.empty() || request.submitter.size() > kMaxSubmitterBytes)
        return refuse(E::BadSubmitter);
    if (request.caller_key && !valid_caller_key(*request.caller_key))
        return refuse(E::BadCallerKey);
    const std::chrono::seconds ttl = request.ttl.value_or(kDefaultTtl);
    if (ttl < std::chrono::seconds{1} || ttl > kMaxTtl)
        return refuse(E::BadTtl);

    // 3. The definition is shipped.
    const RequestDefinition* definition = catalogue_.find(request.pack, request.definition_id);
    const Pack* pack = catalogue_.find_pack(request.pack);
    if (definition == nullptr || pack == nullptr)
        return refuse(E::UnknownDefinition);

    // 4. The connection exists, runs and allows the definition. A store error is never "not found".
    const auto connection = backend_.connection(request.connection_id);
    if (!connection)
        return refuse(connection.error() == ConnectionError::NotFound ? E::UnknownConnection
                                                                      : E::Unavailable);
    if (connection->paused)
        return refuse(E::ConnectionPaused);
    if (!allows(*connection, request.pack, request.definition_id))
        return refuse(E::DefinitionNotAllowed);

    // 5. The variables, and one dry render so a request the renderer would refuse is refused now.
    auto variables = canonical_variable_bytes(*definition, request.variables);
    if (!variables || variables->size() > kMaxVariablesBytes)
        return refuse(E::BadVariables);
    std::int32_t body_bytes = 0;
    {
        const RenderInput input{
            connection->spec.path_prefix,
            AuthInjection{connection->spec.auth, connection->spec.api_key_header},
            request.variables, kPlaceholderWireKey};
        const auto rendered = render(*definition, input);
        if (!rendered)
            return refuse(rendered.error() == RenderFault::BodyTooLarge ? E::BodyTooLarge
                                                                        : E::BadVariables);
        body_bytes = static_cast<std::int32_t>(rendered->body.size());
    }

    // 6. Digests.
    const auto ns = namespace_key(request.submitter, request.connection_id, request.definition_id);
    const auto payload =
        payload_digest(pack->name(), pack->version(), pack->digest(), request.definition_id,
                       request.connection_id, kOutboundRegistryVersion, *variables);
    if (!ns || !payload)
        return refuse(E::Unavailable);

    // 7. Audit first: a request that cannot be recorded is not queued.
    const std::string principal = audit_token(request.audit_principal);
    const std::string correlation = audit_token(request.correlation_id);
    const std::string base_detail = "connection=" + std::to_string(request.connection_id) +
                                    " pack=" + request.pack +
                                    " definition=" + request.definition_id +
                                    " digest=" + to_hex(*payload).substr(0, kDigestPrefixChars);
    const auto write = [&](const char* result, const std::string& target, const std::string& more) {
        return audit_ &&
               audit_({principal, correlation, kSubmitAction, result, target, base_detail + more});
    };
    if (!write("attempted", std::to_string(request.connection_id), std::string{}))
        return refuse(E::AuditUnavailable);

    // 8. Store.
    NewRequest row;
    row.connection_id = request.connection_id;
    row.pack = request.pack;
    row.pack_version = pack->version();
    row.pack_digest = pack->digest();
    row.definition_id = request.definition_id;
    row.submitter = request.submitter;
    row.namespace_key = *ns;
    row.caller_key = request.caller_key;
    row.payload_digest = *payload;
    row.variables = std::move(*variables);
    row.body_bytes = body_bytes;
    row.ttl = ttl;
    const auto outcome = backend_.enqueue(row);
    if (!outcome) {
        (void)write("failure", std::to_string(request.connection_id),
                    " reason=" + std::string{request_error_name(outcome.error())});
        return refuse(outcome.error());
    }

    // 9. Outcome row. Losing it keeps the success and says so.
    Accepted accepted;
    accepted.request_id = outcome->id;
    accepted.state = outcome->state;
    accepted.existing = outcome->existing;
    accepted.audit_persisted = write("success", outcome->id,
                                     " state=" + std::string{state_name(outcome->state)} +
                                         " existing=" + (outcome->existing ? "true" : "false") +
                                         " keyed=" + (request.caller_key ? "true" : "false"));
    if (!accepted.audit_persisted)
        spdlog::warn("outbound_enqueue_service: the outcome audit row of request {} was not stored",
                     accepted.request_id);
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

} // namespace yuzu::server::outbound
