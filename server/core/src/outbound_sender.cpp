#include "outbound_sender.hpp"

#include "outbound_pack.hpp"
#include "outbound_request_store.hpp"

namespace yuzu::server::outbound {

// RED STUBS (PR 1.6): replaced by the real sender in the next commit.
bool StoreSenderBackend::open() const { return false; }
SenderBackend::RequestResult<std::vector<std::string>> StoreSenderBackend::expire_due(std::size_t) {
    return std::unexpected(RequestError::Unavailable);
}
SenderBackend::RequestResult<ReclaimCounts> StoreSenderBackend::reclaim_expired(
    std::size_t, const LeaderFence&) {
    return std::unexpected(RequestError::Unavailable);
}
SenderBackend::RequestResult<std::optional<RequestRecord>>
StoreSenderBackend::claim_next(const LeaderFence&, std::chrono::seconds) {
    return std::unexpected(RequestError::Unavailable);
}
SenderBackend::RequestResult<bool> StoreSenderBackend::record_send_intent(
    std::string_view, std::string_view, const LeaderFence&) {
    return std::unexpected(RequestError::Unavailable);
}
SenderBackend::RequestResult<bool> StoreSenderBackend::settle(std::string_view, std::string_view,
                                                              const SettleSpec&,
                                                              const LeaderFence&) {
    return std::unexpected(RequestError::Unavailable);
}
SenderBackend::RequestResult<bool> StoreSenderBackend::release_unsent(
    std::string_view, std::string_view, const ReleaseSpec&, const LeaderFence&) {
    return std::unexpected(RequestError::Unavailable);
}
SenderBackend::RequestResult<bool>
StoreSenderBackend::record_late_result(std::string_view, std::string_view, std::string_view) {
    return std::unexpected(RequestError::Unavailable);
}
SenderBackend::RequestResult<bool> StoreSenderBackend::mark_audit_written(std::string_view,
                                                                          std::int32_t) {
    return std::unexpected(RequestError::Unavailable);
}
std::expected<Connection, ConnectionError> StoreSenderBackend::connection(std::int64_t) const {
    return std::unexpected(ConnectionError::StoreUnavailable);
}
std::expected<OpenedCredential, ConnectionError>
StoreSenderBackend::open_credential(const Connection&) const {
    return std::unexpected(ConnectionError::StoreUnavailable);
}
SettleSpec map_result(ContractOutcome, SendOutcome) { return {}; }
bool AuditThrottle::admit(const std::string&, Clock::time_point) { return true; }
OutboundSender::OutboundSender(SenderDeps deps) : deps_(std::move(deps)) {}
void OutboundSender::seed_metrics() {}
std::size_t OutboundSender::tick() { return 0; }
void OutboundSender::attempt_one(const RequestRecord&, std::chrono::steady_clock::time_point) {}
std::chrono::steady_clock::time_point OutboundSender::now() const {
    return std::chrono::steady_clock::now();
}

} // namespace yuzu::server::outbound
