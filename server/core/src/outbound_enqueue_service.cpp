#include "outbound_enqueue_service.hpp"

#include "outbound_connection_store.hpp"
#include "outbound_request_store.hpp"

namespace yuzu::server::outbound {

OutboundEnqueueService::OutboundEnqueueService(SubmitBackend& backend,
                                               const DefinitionCatalogue& catalogue,
                                               SubmitAuditSink audit)
    : backend_(backend), catalogue_(catalogue), audit_(std::move(audit)) {}
void OutboundEnqueueService::set_metrics(yuzu::MetricsRegistry*) {}
std::expected<Accepted, RequestError> OutboundEnqueueService::refuse(RequestError error) {
    return std::unexpected(error);
}
std::expected<Accepted, RequestError> OutboundEnqueueService::submit(const SubmitRequest&) {
    return std::unexpected(RequestError::Unavailable);
}
bool StoreSubmitBackend::open() const { return false; }
std::expected<Connection, ConnectionError> StoreSubmitBackend::connection(std::int64_t) const {
    return std::unexpected(ConnectionError::StoreUnavailable);
}
std::expected<EnqueueOutcome, RequestError> StoreSubmitBackend::enqueue(const NewRequest&) {
    return std::unexpected(RequestError::Unavailable);
}

} // namespace yuzu::server::outbound
