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

/// The submit success row of a request whose own row is still owed: the insert sets
/// `submit_audit_owed` and the enqueue service clears it once its own row is stored, so a request
/// that still has it set lost the row, whatever state the request is in by the time this runs, once
/// it is no longer sending. Built from stored columns only: the keys of the live submit row that
/// the store holds, with the stored submitter named (the live row's principal is the submitting
/// caller; this row's is the system principal), then `reconciled=true`. The surface and the
/// approval id are not stored, so they are not in it. The state is the request's state now, not its
/// state at submit.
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
    row.detail += " submitter=" + audit_token(r.submitter);
    row.detail += " state=" + std::string{state_name(r.state)} +
                  " existing=false keyed=" + (r.caller_key ? "true" : "false") + " reconciled=true";
    return row;
}

} // namespace

/// The outcome row of one request, from its stored columns only; nullopt when the columns do not
/// say what to record. A request that is `pending` or `sending` has no outcome to record yet, and
/// a settled one with no reason is not one the sender settled. (The submit row is separate: see
/// build_submit_row.)
std::optional<SubmitAuditRow> build_outcome_row(const RequestRecord& r) {
    if (r.state == RequestState::Pending || r.state == RequestState::Sending ||
        r.state == RequestState::kCount)
        return std::nullopt;
    if (!r.outcome_reason || r.outcome_reason->empty())
        return std::nullopt;
    const bool clean_success = is_clean_success(r.state, *r.outcome_reason);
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
        (r.external_ref ? " has_ref=true" : " has_ref=false") +
        probe_audit_suffix(*r.outcome_reason) + " reconciled=true";
    return row;
}

bool StoreReconcilerBackend::open() const {
    return requests_.is_open();
}
ReconcilerBackend::RequestResult<AuditOwedPage>
StoreReconcilerBackend::list_audit_owed(std::size_t limit, std::chrono::seconds min_age) {
    return requests_.list_audit_owed(limit, min_age);
}
ReconcilerBackend::RequestResult<bool>
StoreReconcilerBackend::mark_audit_written(std::string_view id, std::int32_t attempt_no,
                                           std::string_view outcome_reason) {
    return requests_.mark_audit_written(id, attempt_no, outcome_reason);
}
ReconcilerBackend::RequestResult<bool>
StoreReconcilerBackend::mark_submit_audit_written(std::string_view id) {
    return requests_.mark_submit_audit_written(id);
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
        // Two independent debts: the submit success row (its own flag) and the outcome row (the
        // sender's flag). Each is written, then its own flag is cleared and no other.
        const auto write_one = [&](const SubmitAuditRow& row, bool submit) {
            bool stored = false;
            try {
                stored = deps_.audit && deps_.audit(row);
            } catch (...) {
                stored = false;
            }
            if (!stored) {
                // The audit store is down or refusing: stop here and try again at the next pass.
                ++counts.failed;
                count("failed");
                spdlog::warn(
                    "outbound_reconciler: the audit store did not take a row; the pass stops");
                return false;
            }
            const auto marked =
                submit ? deps_.backend.mark_submit_audit_written(request.id)
                       : deps_.backend.mark_audit_written(request.id, request.attempt_no,
                                                          request.outcome_reason.value_or(""));
            if (!marked) {
                // The row is written but the flag stays: the next pass writes it again, marked.
                ++counts.failed;
                count("failed");
                spdlog::warn("outbound_reconciler: request {}: the flag was not cleared ({})",
                             request.id, request_error_name(marked.error()));
                return false;
            }
            // The row is stored, so it is counted `written`, whatever the flag answer: false
            // means the flag was already clear, another attempt's, or the request holds another
            // reason since the row was built (the next pass writes the row for that reason); true
            // means this call cleared it.
            ++counts.written;
            count("written");
            return true;
        };
        if (request.submit_audit_owed && !write_one(build_submit_row(request), true))
            break;
        if (!request.audit_owed)
            continue;
        const auto row = build_outcome_row(request);
        if (!row) {
            // Never deleted and its flag never cleared: an operator can see it in the gauge.
            ++counts.skipped;
            count("skipped");
            spdlog::warn("outbound_reconciler: request {} has no outcome to record; skipped",
                         request.id);
            continue;
        }
        if (!write_one(*row, false))
            break;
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
