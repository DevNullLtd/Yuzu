#include "outbound_audit_reconciler.hpp"

#include <yuzu/metrics.hpp>

#include <spdlog/spdlog.h>

#include <exception>
#include <thread>
#include <utility>

#include "outbound_request_store.hpp"
#include "web_utils.hpp"

namespace yuzu::server::outbound {
namespace {

constexpr const char* kReconciledMetric = "yuzu_server_outbound_audit_reconciled_total";
constexpr std::string_view kResults[] = {"written", "skipped", "failed"};

constexpr const char* kPrincipal = "system:outbound-sender";
constexpr const char* kCorrelation = "outbound-reconciler";
constexpr const char* kOutcomeAction = "outbound.request.outcome";
constexpr const char* kSubmitAction = "outbound.request.submit";
constexpr std::size_t kDigestPrefixChars = 16; ///< as the enqueue service's own submit row

/// The submit success row of a new request whose own row was lost at enqueue (the enqueue service
/// flags such a request while it is still `pending` with no attempt). Built from stored columns
/// only: the keys of the live submit row that the store holds, then `reconciled=true`. The surface
/// and the approval id are not stored, so they are not in it.
SubmitAuditRow build_submit_row(const RequestRecord& r) {
    SubmitAuditRow row;
    row.principal = kPrincipal;
    row.correlation_id = kCorrelation;
    row.action = kSubmitAction;
    row.result = "success";
    row.target_id = r.id;
    row.detail = "connection=" + std::to_string(r.connection_id) + " pack=" + r.pack +
                 " definition=" + r.definition_id +
                 " digest=" + r.payload_digest_hex.substr(0, kDigestPrefixChars);
    if (r.token_id)
        row.detail += " token=" + audit_token(*r.token_id);
    row.detail += " state=" + std::string{state_name(r.state)} + " existing=false keyed=" +
                  (r.caller_key ? "true" : "false") + " reconciled=true";
    return row;
}

/// The row of one request, from its stored columns only; nullopt when the columns do not say what
/// to record. A new `pending` request (no attempt yet) is owed its submit row. A request that is
/// `sending`, or `pending` after an attempt, has nothing to record yet, and a settled one with no
/// reason is not one the sender settled.
std::optional<SubmitAuditRow> build_row(const RequestRecord& r) {
    if (r.state == RequestState::Pending && r.attempt_no == 0)
        return build_submit_row(r);
    if (r.state == RequestState::Pending || r.state == RequestState::Sending ||
        r.state == RequestState::kCount)
        return std::nullopt;
    if (!r.outcome_reason || r.outcome_reason->empty())
        return std::nullopt;
    const bool clean_success = r.state == RequestState::Delivered &&
                               *r.outcome_reason != reason::kDeliveredReferenceUnknown;
    SubmitAuditRow row;
    row.principal = kPrincipal;
    row.correlation_id = kCorrelation;
    row.action = kOutcomeAction;
    row.result = clean_success ? "success" : "recorded";
    row.target_id = r.id;
    // The same keys, in the same order, as the sender's own outcome row, plus `reconciled=true`.
    // Whether a reference is held is said; its value never is.
    row.detail =
        "connection=" + std::to_string(r.connection_id) + " pack=" + audit_token(r.pack) +
        " definition=" + audit_token(r.definition_id) + " attempt=" + std::to_string(r.attempt_no) +
        " state=" + std::string{state_name(r.state)} + " reason=" + audit_token(*r.outcome_reason) +
        (r.external_ref ? " has_ref=true" : " has_ref=false") + " reconciled=true";
    return row;
}

} // namespace

bool StoreReconcilerBackend::open() const {
    return requests_.is_open();
}
ReconcilerBackend::RequestResult<AuditOwedPage>
StoreReconcilerBackend::list_audit_owed(std::size_t limit, std::chrono::seconds min_age) {
    return requests_.list_audit_owed(limit, min_age);
}
ReconcilerBackend::RequestResult<bool>
StoreReconcilerBackend::mark_audit_written(std::string_view id, std::int32_t attempt_no) {
    return requests_.mark_audit_written(id, attempt_no);
}

OutboundAuditReconciler::OutboundAuditReconciler(ReconcilerDeps deps) : deps_(std::move(deps)) {}

void OutboundAuditReconciler::seed_metrics() {
    auto* m = deps_.metrics;
    if (m == nullptr)
        return;
    m->describe(kReconciledMetric,
                "Outbound outcome audit rows the reconciler handled, by result (written: the row "
                "was stored)",
                "counter");
    for (const auto result : kResults)
        m->counter(kReconciledMetric, {{"result", std::string{result}}});
}

ReconcileCounts OutboundAuditReconciler::pass() {
    ReconcileCounts counts;
    const auto count = [&](const char* result, std::size_t n = 1) {
        if (deps_.metrics && n > 0)
            deps_.metrics->counter(kReconciledMetric, {{"result", result}})
                .increment(static_cast<double>(n));
    };
    if (!deps_.backend.open() || !deps_.leader_ok || !deps_.leader_ok())
        return counts;
    auto page = deps_.backend.list_audit_owed(kReconcileBatch, kReconcileMinAge);
    if (!page) {
        spdlog::warn("outbound_reconciler: listing owed audit rows failed ({})",
                     request_error_name(page.error()));
        counts.store_error = true;
        return counts;
    }
    counts.skipped += page->unreadable;
    count("skipped", page->unreadable);
    for (const auto& request : page->rows) {
        if (deps_.stop_requested && deps_.stop_requested())
            break;
        const auto row = build_row(request);
        if (!row) {
            // Never deleted and its flag never cleared: an operator can see it in the gauge.
            ++counts.skipped;
            count("skipped");
            spdlog::warn("outbound_reconciler: request {} has no outcome to record; skipped",
                         request.id);
            continue;
        }
        bool stored = false;
        try {
            stored = deps_.audit && deps_.audit(*row);
        } catch (...) {
            stored = false;
        }
        if (!stored) {
            // The audit store is down or refusing: stop here and try again at the next pass.
            ++counts.failed;
            count("failed");
            spdlog::warn("outbound_reconciler: the audit store did not take a row; the pass stops");
            break;
        }
        const auto marked = deps_.backend.mark_audit_written(request.id, request.attempt_no);
        if (!marked) {
            // The row is written but the flag stays: the next pass writes it again, marked.
            ++counts.failed;
            count("failed");
            spdlog::warn("outbound_reconciler: request {}: the flag was not cleared ({})",
                         request.id, request_error_name(marked.error()));
            break;
        }
        // The row is stored, so it is counted `written`, whatever the flag answer: false means the
        // flag was already clear or another attempt's (nothing owed); true means this call cleared
        // it.
        ++counts.written;
        count("written");
    }
    return counts;
}

void OutboundAuditReconciler::run() {
    const auto stopping = [&] {
        return !deps_.stop_requested || deps_.stop_requested();
    };
    while (!stopping()) {
        try {
            pass();
        } catch (const std::exception& e) {
            spdlog::error("outbound_reconciler: a pass threw ({}) - continuing", e.what());
        } catch (...) {
            spdlog::error("outbound_reconciler: a pass threw an unknown exception - continuing");
        }
        const int steps = static_cast<int>(kReconcileInterval.count() * 10);
        for (int i = 0; i < steps && !stopping(); ++i)
            std::this_thread::sleep_for(std::chrono::milliseconds{100});
    }
}

} // namespace yuzu::server::outbound
