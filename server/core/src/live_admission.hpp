#pragma once

/// @file live_admission.hpp
/// The ONE admission step of the per-device live read against the shared held-open budget
/// (`SseSurface::kLiveRead`), used by every holder of that surface: the REST route
/// `POST /api/v1/dex/devices/{id}/live`, the MCP tool `get_device_live`, the quarantine
/// release-confirm wait, and the two DEX device reads on each of REST and MCP (`POST
/// .../perf-live`, `.../procperf-live`, `get_dex_device_perf_live`, `get_dex_device_procperf_live`).
/// The surface cap constant is passed in this one place, so the holders cannot disagree about how
/// many reads may be held.
///
/// What it decides, in order:
///   1. a server that is draining (or stopping) refuses at once: outcome `shutting_down`, no lease;
///   2. otherwise the lease is taken (per principal `kPerPrincipalLiveRead`, across principals
///      `kLiveReadSurfaceCap`, both under the budget's one mutex), and an over-budget request is
///      refused with the budget's own reject token mapped onto its outcome;
///   3. the drain predicate is asked AGAIN once the lease is held: the shutdown drain counts the
///      `kLiveRead` leases after it sets its flag, so a lease it did not count was taken after
///      this second read, and is given back.
///
/// A null budget is the unmetered seam (tests only; production always wires one): it admits
/// without a lease unless the server is draining.

#include "live_outcome.hpp"
#include "stream_attach.hpp" // BudgetPrincipal: the per-token key and the creating-account ceiling
#include "stream_budget.hpp"

#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace yuzu::server::live {

/// The outcome label of a budget reject token. Anything that is not the per-principal or the
/// surface token is the global cap (the token a null `reject_reason` stands for).
[[nodiscard]] inline LiveOutcome outcome_for_reject_reason(std::string_view why) noexcept {
    // The creating account's ceiling is a per-principal limit too: the same outcome, the same
    // closed label set.
    if (why == detail::StreamBudget::kRejectPerPrincipal ||
        why == detail::StreamBudget::kRejectCreatorCeiling)
        return LiveOutcome::kOverBudgetPrincipal;
    if (why == detail::StreamBudget::kRejectSurface)
        return LiveOutcome::kOverBudgetSurface;
    return LiveOutcome::kOverBudgetGlobal;
}

struct LiveAdmission {
    /// Held for the life of the read; empty when refused or when the budget is the null seam.
    detail::StreamBudget::Lease lease;
    /// Set when the read is refused: kShuttingDown or one of the three kOverBudget* outcomes.
    std::optional<LiveOutcome> refused;
    /// The budget's reject token for an over-budget refusal (`kReject*`), empty otherwise.
    std::string_view reject_reason;
};

/// Admit one live read for `principal`. `draining` may be empty (never draining).
[[nodiscard]] inline LiveAdmission admit_live_read(detail::StreamBudget* budget,
                                                   const std::function<bool()>& draining,
                                                   const stream_attach::BudgetPrincipal& who) {
    LiveAdmission out;
    if (draining && draining()) {
        out.refused = LiveOutcome::kShuttingDown;
        return out;
    }
    if (budget == nullptr)
        return out;
    auto acquired = budget->try_acquire(
        detail::SseSurface::kLiveRead, who.key, detail::kPerPrincipalLiveRead,
        detail::StreamBudget::Admission::kEnforceCaps, detail::kLiveReadSurfaceCap, who.ceiling,
        detail::kCreatorCeilingLiveRead);
    if (!acquired.lease) {
        out.reject_reason = acquired.reject_reason != nullptr
                                ? std::string_view(acquired.reject_reason)
                                : std::string_view(detail::StreamBudget::kRejectGlobal);
        // The creating account's ceiling is a per-principal limit to a client: it is reported
        // under the documented `per_principal_stream_cap` token, so the closed reason set (REST
        // body, MCP `error.data.reason`, OpenAPI) does not grow.
        if (out.reject_reason == detail::StreamBudget::kRejectCreatorCeiling)
            out.reject_reason = detail::StreamBudget::kRejectPerPrincipal;
        out.refused = outcome_for_reject_reason(out.reject_reason);
        return out;
    }
    if (draining && draining()) {
        out.refused = LiveOutcome::kShuttingDown; // `acquired.lease` releases on the way out
        return out;
    }
    out.lease = std::move(acquired.lease);
    return out;
}

/// A plain principal name: no ceiling (a session that is not a service-scoped token).
[[nodiscard]] inline LiveAdmission admit_live_read(detail::StreamBudget* budget,
                                                   const std::function<bool()>& draining,
                                                   const std::string& principal) {
    return admit_live_read(budget, draining, stream_attach::BudgetPrincipal{principal, {}});
}

} // namespace yuzu::server::live
