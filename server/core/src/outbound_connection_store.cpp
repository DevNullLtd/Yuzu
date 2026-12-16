// Stub for the red run.
#include "outbound_connection_store.hpp"

namespace yuzu::server::outbound {

using E = ConnectionError;

OutboundConnectionStore::OutboundConnectionStore(pg::PgPool& pool, pg::SecretCodec& codec,
                                                 const DefinitionCatalogue& catalogue)
    : pool_(pool), codec_(codec), catalogue_(catalogue) {}
void OutboundConnectionStore::set_metrics(yuzu::MetricsRegistry* metrics) { metrics_ = metrics; }
OutboundConnectionStore::Result<std::int64_t>
OutboundConnectionStore::create(const ConnectionSpec&, const std::optional<CredentialInput>&) {
    return std::unexpected(E::StoreUnavailable);
}
OutboundConnectionStore::Result<Connection> OutboundConnectionStore::get(std::int64_t) const {
    return std::unexpected(E::StoreUnavailable);
}
OutboundConnectionStore::Result<std::vector<Connection>> OutboundConnectionStore::list() const {
    return std::unexpected(E::StoreUnavailable);
}
OutboundConnectionStore::Result<void>
OutboundConnectionStore::update(std::int64_t, const ConnectionSpec&,
                                const std::optional<CredentialInput>&) {
    return std::unexpected(E::StoreUnavailable);
}
OutboundConnectionStore::Result<void> OutboundConnectionStore::set_paused(std::int64_t, bool) {
    return std::unexpected(E::StoreUnavailable);
}
OutboundConnectionStore::Result<void> OutboundConnectionStore::remove(std::int64_t) {
    return std::unexpected(E::StoreUnavailable);
}
OutboundConnectionStore::Result<OpenedCredential>
OutboundConnectionStore::open_credential(const Connection&) const {
    return std::unexpected(E::StoreUnavailable);
}

} // namespace yuzu::server::outbound
