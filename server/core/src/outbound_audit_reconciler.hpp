#pragma once

/// @file outbound_audit_reconciler.hpp
/// The `audit_owed` reconciler (PR 1.7). After a request's outcome is stored, its outcome audit
/// row may be missing: the audit store was down, or the process stopped between the settle and the
/// audit write. The request keeps `audit_owed` set; this writes the row and clears the flag.
///
/// A new request carries a second flag, `submit_audit_owed`, set by its insert and cleared once its
/// submit success row is stored; one still set was lost (or the process stopped before the clear),
/// whatever the request's state is once it is no longer sending. It is independent of `audit_owed`:
/// this writes the `outbound.request.submit` success row (`reconciled=true`) for it and clears only
/// that flag, so a request that is sent, held or settled in the meantime still gets its submit row
/// and the sender's own flag and attempt guard are untouched.
///
/// It never changes a request's state and never sends, and it has no transport, so no path from an
/// audit failure leads to a second send. A pass handles at most kReconcileBatch requests, oldest
/// first, and stops at the first audit write that fails (the next pass tries again). It leaves
/// alone a request that is `sending` (a new attempt owns it) and one settled less than
/// kReconcileMinAge ago (the sender is probably still writing its own row).
///
/// AT LEAST ONCE: the row is written, then the flag is cleared. A stop between the two writes the
/// row again on the next pass. The second row carries `reconciled=true` and the same attempt
/// number, so a reader can tell it. Making this exactly once would need the audit store and the
/// request store in one transaction, which they are not.
///
/// A request whose stored columns cannot be built into a row (a state with no outcome, no
/// reason) is counted and skipped: it is never deleted and its flag is never cleared.
///
/// The row of a check (a request whose stored reason starts `probe_`) carries ` probe=true` and,
/// when the reason records a finding, ` finding=<none|one|many>`, built by the same function as the
/// sender's row (probe_audit_suffix). The check ends in `needs_resolution` or `delivered`; nothing
/// here ever moves a request with an open check to another state.
///
/// For the outcome row, a request holds one flag, not one per attempt. The claim does not take a
/// `retry_wait` request whose flag is set, so an attempt that ended in `retry_wait` with its audit
/// write failed is not claimed again until its row is stored (by the sender, this reconciler or an
/// operator action that writes it first). The expiry of such a request keeps the stored reason
/// while the flag is set, so the reconciler writes ONE row, from the stored columns, with that
/// attempt's reason and number. The claim still takes a `pending` request that carries the flag (no
/// current path sets it, so this is a row set by hand or restored with the flag set): a give-back
/// to `retry_wait` or a reclaim of an expired claim that sent nothing keeps the stored reason while
/// the flag is set, so the reconciler writes ONE row, from the stored columns, with the earlier
/// reason; its attempt number is the later claim's, and the earlier attempt gets no row of its own.
/// A later claim that ends `dead` or `needs_resolution` writes its own reason, and the row
/// describes that outcome. The sender never claims a delivered, dead or needs-resolution request
/// again (only an operator's replay or `send_again` queues one again, as a new generation, after
/// any owed row is written), so their rows are exact. The one exception is the check of a class C
/// mutation, which the sender claims in `needs_resolution` while the request's check is open, and
/// whose outcome row is the same kind of row. No send and no state change follows from the
/// reconciler.
///
/// The job runs on the leader only (background_jobs.hpp). The row is built only from stored
/// columns: ids, names, state, reason, attempt number and whether a reference is held, never the
/// reference, a variable or any vendor text.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "outbound_enqueue_service.hpp"
#include "outbound_request.hpp"

namespace yuzu {
class MetricsRegistry;
}

namespace yuzu::server::outbound {

class OutboundRequestStore;

inline constexpr std::chrono::seconds kReconcileInterval{30};
inline constexpr std::size_t kReconcileBatch = 100;
inline constexpr std::chrono::seconds kReconcileMinAge{10};

/// The finding a stored reason records: "none", "one" or "many" for the reasons of a check that
/// read an answer, empty for every other reason (a check that could not decide, one that ended
/// without an answer, or a send).
[[nodiscard]] constexpr std::string_view probe_reason_finding(std::string_view why) noexcept {
    if (why == reason::kProbeFound || why == reason::kProbeFoundReferenceUnknown)
        return "one";
    if (why == reason::kProbeFoundNone)
        return "none";
    if (why == reason::kProbeFoundMany)
        return "many";
    return {};
}

/// The audit detail a check adds to its outcome row, derived from the stored reason alone so the
/// sender's row and the reconciler's row agree: ` probe=true` for a reason of a check (the prefix
/// `probe_`), then ` finding=<none|one|many>` when the reason records a finding. Empty for any
/// other reason.
[[nodiscard]] inline std::string probe_audit_suffix(std::string_view why) {
    if (!why.starts_with(reason::kProbePrefix))
        return {};
    std::string out = " probe=true";
    if (const auto finding = probe_reason_finding(why); !finding.empty())
        out.append(" finding=").append(finding);
    return out;
}

/// Is the outcome of `state` and `why` a clean success (audit result `success`)? A delivery whose
/// reference could not be read, by a send or by a check, is recorded, not a success. The one
/// decision for the sender's outcome row and the reconciler's.
[[nodiscard]] constexpr bool is_clean_success(RequestState state, std::string_view why) noexcept {
    return state == RequestState::Delivered && why != reason::kDeliveredReferenceUnknown &&
           why != reason::kProbeFoundReferenceUnknown;
}

/// The outcome row of one request, from its stored columns only; nullopt when the columns do not
/// say what to record (a request that is `pending` or `sending`, or one with no reason). The one
/// builder of this row: the reconciler writes it, and the operator resolution service writes it
/// for an owed row just before an operator action would change the columns it is built from.
[[nodiscard]] std::optional<SubmitAuditRow> build_outcome_row(const RequestRecord& request);

/// What one pass did.
struct ReconcileCounts {
    std::size_t written =
        0; ///< rows stored, outcome or submit (the flag was cleared or already clear)
    std::size_t skipped = 0;  ///< could not be built into a row; flag kept
    std::size_t failed = 0;   ///< audit write failed (the pass stopped), or the flag stayed set
    bool store_error = false; ///< the owed list could not be read
};

/// The store seam, so the reconciler can be tested without a database.
class ReconcilerBackend {
public:
    template <class T> using RequestResult = std::expected<T, RequestError>;
    virtual ~ReconcilerBackend() = default;
    [[nodiscard]] virtual bool open() const = 0;
    [[nodiscard]] virtual RequestResult<AuditOwedPage>
    list_audit_owed(std::size_t limit, std::chrono::seconds min_age) = 0;
    /// Clears the flag of attempt `attempt_no` while the request still holds `outcome_reason`, the
    /// reason the row was built from (false: already clear, another attempt's, or the reason has
    /// changed since, so the next pass writes the row for the reason it holds).
    [[nodiscard]] virtual RequestResult<bool>
    mark_audit_written(std::string_view id, std::int32_t attempt_no,
                       std::string_view outcome_reason) = 0;
    /// Clears `submit_audit_owed` once the submit row is stored (false: it was already clear).
    [[nodiscard]] virtual RequestResult<bool> mark_submit_audit_written(std::string_view id) = 0;
};

class StoreReconcilerBackend final : public ReconcilerBackend {
public:
    explicit StoreReconcilerBackend(OutboundRequestStore& requests) : requests_(requests) {}
    [[nodiscard]] bool open() const override;
    [[nodiscard]] RequestResult<AuditOwedPage>
    list_audit_owed(std::size_t limit, std::chrono::seconds min_age) override;
    [[nodiscard]] RequestResult<bool> mark_audit_written(std::string_view id,
                                                         std::int32_t attempt_no,
                                                         std::string_view outcome_reason) override;
    [[nodiscard]] RequestResult<bool> mark_submit_audit_written(std::string_view id) override;

private:
    OutboundRequestStore& requests_;
};

struct ReconcilerDeps {
    ReconcilerBackend& backend;
    /// One row per call; false means it was not stored.
    SubmitAuditSink audit;
    /// Has the process been asked to stop?
    std::function<bool()> stop_requested;
    /// May this process act as leader (the job's gate)? An empty callback denies the pass.
    std::function<bool()> leader_ok;
    yuzu::MetricsRegistry* metrics = nullptr;
};

class OutboundAuditReconciler {
public:
    explicit OutboundAuditReconciler(ReconcilerDeps deps);

    OutboundAuditReconciler(const OutboundAuditReconciler&) = delete;
    OutboundAuditReconciler& operator=(const OutboundAuditReconciler&) = delete;
    OutboundAuditReconciler(OutboundAuditReconciler&&) = delete;
    OutboundAuditReconciler& operator=(OutboundAuditReconciler&&) = delete;
    ~OutboundAuditReconciler() = default;

    /// Describes and pre-seeds the counter. Call before the first pass.
    void seed_metrics();

    /// One pass. Catches only an exception from the audit sink (the row then counts as not stored).
    /// Anything else a pass calls that throws propagates: a caller that must not die wraps it.
    ReconcileCounts pass();

    /// Runs a pass every kReconcileInterval until the stop flag is set (checked every 100 ms).
    void run();

private:
    ReconcilerDeps deps_;
};

} // namespace yuzu::server::outbound
