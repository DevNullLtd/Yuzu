#pragma once

/// @file access_review_inflight.hpp
/// The in-flight budget for building the access-review population (#6969). One population is
/// every grant row, fleet-wide and per management group, held in memory together with the rows
/// built from it and the response built from those. Measured 2026-11-28 at 1.02M grant rows:
/// one JSON export, in a process that had already served a smaller run, peaked at about 2.9 GB
/// resident, and 8 concurrent exports WITHOUT this bound peaked at 12.2 GB; the cost scales with
/// the row count, not with the database time. The export is unpaginated by design, so the
/// bound is on how many populations exist at once, never on how many rows one holds: a request
/// past the budget is REFUSED (a typed, retryable fault), never served a truncated list
/// (clause 3: completeness is grant-table-driven).
///
/// A `Lease` is a shared RAII handle: the slot is returned when the LAST copy is destroyed. It
/// is held by the `AccessReviewPopulation` that `build_access_review` returns, and by the one
/// view that outlives it (the Access page's `GrantsView`), so the slot stays taken for as long
/// as any holder keeps the rows (the build, the freeze insert or the serialisation) and is
/// returned on every exit path, including a handler that throws. Copying shares the slot; it
/// does not take another. The response body a handler hands to the HTTP layer outlives the
/// lease; that final copy is the one part this budget does not cover.
///
/// Lock-free (one atomic counter); no state besides the count and the immutable limit.

#include <atomic>
#include <memory>
#include <optional>

namespace yuzu::server {

/// The refusal text when the budget is spent. A constant so a caller that must treat a busy
/// refusal differently from a failed read (the export's build-duration histogram, the Access page's
/// log level) compares against it rather than matching prose. Names no subject and no surface:
/// exports, campaign opens and both pages share the budget.
inline constexpr const char* kPopulationBusyMessage =
    "too many access reviews are being built at once; retry shortly";

class AccessReviewInflightBudget {
public:
    class Lease {
    public:
        Lease() noexcept = default; ///< holds no slot
        [[nodiscard]] explicit operator bool() const noexcept { return token_ != nullptr; }

    private:
        friend class AccessReviewInflightBudget;
        std::shared_ptr<const void> token_;
    };

    /// `limit` below 1 is raised to 1: a budget of zero would refuse every request.
    explicit AccessReviewInflightBudget(int limit) noexcept : limit_(limit < 1 ? 1 : limit) {}

    AccessReviewInflightBudget(const AccessReviewInflightBudget&) = delete;
    AccessReviewInflightBudget& operator=(const AccessReviewInflightBudget&) = delete;

    /// A lease, or nullopt when `limit` leases are already out. Never blocks. If the handle's
    /// control block cannot be allocated the deleter still runs (the standard guarantees it), so
    /// the count is never leaked.
    [[nodiscard]] std::optional<Lease> try_acquire() const {
        int cur = in_flight_.load(std::memory_order_relaxed);
        while (cur < limit_) {
            if (in_flight_.compare_exchange_weak(cur, cur + 1, std::memory_order_acq_rel,
                                                 std::memory_order_relaxed)) {
                Lease l;
                l.token_ = std::shared_ptr<const void>(
                    static_cast<const void*>(this), [](const void* p) noexcept {
                        static_cast<const AccessReviewInflightBudget*>(p)->in_flight_.fetch_sub(
                            1, std::memory_order_acq_rel);
                    });
                return l;
            }
        }
        return std::nullopt;
    }

    [[nodiscard]] int limit() const noexcept { return limit_; }
    [[nodiscard]] int in_flight() const noexcept {
        return in_flight_.load(std::memory_order_acquire);
    }

private:
    int limit_;
    mutable std::atomic<int> in_flight_{0};
};

} // namespace yuzu::server
