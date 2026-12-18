#include "outbound_request_store.hpp"

namespace yuzu::server::outbound {

OutboundRequestStore::OutboundRequestStore(pg::PgPool& pool) : pool_(pool) {}
void OutboundRequestStore::set_metrics(yuzu::MetricsRegistry*) {}
void OutboundRequestStore::refresh_gauges() const {}
OutboundRequestStore::Result<EnqueueOutcome> OutboundRequestStore::enqueue(const NewRequest&) {
    return std::unexpected(RequestError::Unavailable);
}
OutboundRequestStore::Result<RequestRecord> OutboundRequestStore::get(std::string_view, bool) const {
    return std::unexpected(RequestError::Unavailable);
}
OutboundRequestStore::Result<std::vector<RequestRecord>>
OutboundRequestStore::list_by_state(RequestState, std::size_t) const {
    return std::unexpected(RequestError::Unavailable);
}
OutboundRequestStore::Result<QueueCounts> OutboundRequestStore::count_queue() const {
    return std::unexpected(RequestError::Unavailable);
}
OutboundRequestStore::Result<std::vector<std::string>> OutboundRequestStore::expire_due(std::size_t) {
    return std::unexpected(RequestError::Unavailable);
}

} // namespace yuzu::server::outbound
