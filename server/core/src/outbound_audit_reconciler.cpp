#include "outbound_audit_reconciler.hpp"

namespace yuzu::server::outbound {

bool StoreReconcilerBackend::open() const {
    return false; // red: not implemented
}
ReconcilerBackend::RequestResult<AuditOwedPage>
StoreReconcilerBackend::list_audit_owed(std::size_t, std::chrono::seconds) {
    return AuditOwedPage{};
}
ReconcilerBackend::RequestResult<bool> StoreReconcilerBackend::mark_audit_written(std::string_view,
                                                                                   std::int32_t) {
    return false;
}

OutboundAuditReconciler::OutboundAuditReconciler(ReconcilerDeps deps) : deps_(std::move(deps)) {}
void OutboundAuditReconciler::seed_metrics() {}
ReconcileCounts OutboundAuditReconciler::pass() {
    return {}; // red: not implemented
}
void OutboundAuditReconciler::run() {}

} // namespace yuzu::server::outbound
