#pragma once

/// @file live_service_ceiling.hpp
/// The pieces of the per-device live read that REST (`POST /api/v1/dex/devices/{id}/live`) and MCP
/// (`get_device_live`) decide the same way, so the two surfaces cannot drift: the service-token
/// CEILING over the pairs a kind dispatches, and the three-way reading of the device-OS lookup.
///
/// Not enrolled in a seam family (it names `httplib` and the session). Pure decision code otherwise:
/// the ceiling READ lives in `AuthRoutes::service_ceiling_pair` (authz_gates.cpp), reached through
/// the injected `ServiceCeilingFn`, never here.
///
/// THE CEILING. A service-scoped token is held to what the ITServiceOwner role grants, whatever its
/// minter holds (docs/auth-architecture.md, "the ceiling"). The two route gates (GuaranteedState:Read
/// and Execution:Execute) already run the ceiling, and also require the minting account to be
/// active and to hold those two pairs for the device. The kind's own pair (Inventory:Read,
/// Infrastructure:Read or UserManagement:Read) is decided at the dispatch chokepoint on the MINTER's
/// grant, and the chokepoint never sees the token's scope, so a minter holding UserManagement:Read
/// could read `users` through a token whose ceiling lacks it. `decide_live_service_ceiling` closes
/// that for every kind: it runs the ceiling on each pair `kind_grant_pairs` names. The REST route and
/// the MCP tool call it twice, before the `requested` audit row and again at the #7110
/// re-decision; the dashboard cards decide it once per request (the run route before it dispatches,
/// the result route before it reads a stored row; they write no `requested` row). The cards
/// dispatch as the system, so no user's grant is consulted at that dispatch; their run route
/// refuses a service-scoped session before it dispatches (#9163).
///
/// The name of the injected function is deliberately none of the gate-call names the api-parity
/// script counts (`perm_fn`, `scoped_perm_fn`, ...): the handlers keep exactly their two scoped
/// literal pairs, and the kind's pair is read from the table, never typed in a handler.

#include "live_model.hpp"
#include "live_outcome.hpp"
#include "scoped_gate_outcome.hpp"

#include <yuzu/server/auth_types.hpp>

#include <httplib.h>

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>

namespace yuzu::server::live {

/// What a refusing ceiling check does with the response. `kWriteResponse` writes the refusal's own
/// status, A4 body and audit row (the primary pair); `kVerdictOnly` writes nothing (a pair whose
/// refusal only omits optional data).
enum class CeilingWrite : std::uint8_t { kWriteResponse, kVerdictOnly };

/// The service-token ceiling over ONE (securable, operation) pair, for a service-scoped session.
/// `Admitted` admits; `Denied` is a definitive refusal; `Unavailable` is a failed ceiling read (or an
/// unwired store): retryable, and never an admit. Bound in server.cpp to
/// `AuthRoutes::service_ceiling_pair`. Unset means a service-scoped session is refused.
using ServiceCeilingFn = std::function<ScopedGateOutcome(
    const httplib::Request&, httplib::Response&, const auth::Session&, const std::string& securable,
    const std::string& operation, CeilingWrite write)>;

/// The result of the ceiling over every pair of one kind.
struct LiveCeilingDecision {
    enum class Result : std::uint8_t {
        /// The zero value ON PURPOSE: a value-initialised decision refuses. The primary pair was
        /// refused and its response was written (when `CeilingWrite::kWriteResponse` ran).
        kRefused = 0,
        kAdmitted,
        /// No verdict could be reached and nothing was written: the function is unwired, or the kind
        /// has no pair in the table. A service-scoped session is refused; the CALLER writes the
        /// answer (it is the one that knows its surface's envelope).
        kNoVerdict,
    };
    Result result{Result::kRefused};
    /// kRefused only: the ceiling's class, `Denied` or `Unavailable`.
    ScopedGateOutcome refusal{ScopedGateOutcome::Denied};
    /// kAdmitted only: non-empty when the kind's SECOND pair (process_tree's connections) is not
    /// admitted: the static outcome token to report as `connections_omitted_reason`. The tree is
    /// served without connections, never refused for it.
    std::string_view secondary_omit;
    [[nodiscard]] bool admitted() const noexcept { return result == Result::kAdmitted; }
};

/// The outcome label of a refused ceiling: a definitive refusal is the grant the pair needs not
/// being held (`dispatch_denied`, the word the chokepoint's own refusal of the pair uses); a ceiling
/// that could not be read is `gate_unreadable`. No new outcome word.
[[nodiscard]] constexpr LiveOutcome live_outcome_for_ceiling(ScopedGateOutcome refusal) noexcept {
    return refusal == ScopedGateOutcome::Denied ? LiveOutcome::kDispatchDenied
                                                : LiveOutcome::kGateUnreadable;
}

/// Run the ceiling for `session` over every pair of `kind_token` (a resolved table token). A session
/// that is not service-scoped is admitted (no ceiling applies). The first pair is the request's:
/// its refusal writes the response and is `kRefused`. The second pair (process_tree) is optional
/// data: a refusal or an unreadable ceiling is reported in `secondary_omit` and writes nothing; it
/// is not consulted when the first was refused.
[[nodiscard]] inline LiveCeilingDecision
decide_live_service_ceiling(const ServiceCeilingFn& ceiling, const auth::Session& session,
                            std::string_view kind_token, const httplib::Request& req,
                            httplib::Response& res) {
    LiveCeilingDecision out;
    if (session.token_scope_service.empty()) {
        out.result = LiveCeilingDecision::Result::kAdmitted;
        return out;
    }
    const auto pairs = kind_grant_pairs(kind_token);
    if (pairs.empty() || !ceiling) {
        out.result = LiveCeilingDecision::Result::kNoVerdict;
        return out;
    }
    for (std::size_t i = 0; i < pairs.size(); ++i) {
        const std::string securable(pairs[i].securable);
        const std::string operation(pairs[i].operation);
        if (i == 0) {
            const auto first = ceiling(req, res, session, securable, operation,
                                       CeilingWrite::kWriteResponse);
            if (first != ScopedGateOutcome::Admitted) {
                out.result = LiveCeilingDecision::Result::kRefused;
                out.refusal = first;
                return out;
            }
            continue;
        }
        const auto next = ceiling(req, res, session, securable, operation, CeilingWrite::kVerdictOnly);
        if (next != ScopedGateOutcome::Admitted) {
            out.secondary_omit = to_token(live_outcome_for_ceiling(next));
            break;
        }
    }
    out.result = LiveCeilingDecision::Result::kAdmitted;
    return out;
}

// ── The device OS lookup ─────────────────────────────────────────────────────────────────────────

/// How the device-OS lookup (`DeviceApi::lookup_device`) answered, for the kinds that need the OS
/// (services' columns; process_tree's second command). Four causes that used to read as one
/// `os_unknown`: the first is the only one that can be used; the rest are distinct to an operator.
enum class LiveOsState : std::uint8_t {
    kKnown,        ///< a device with an OS the server renders per-OS shapes for
    kOffline,      ///< the device is not connected (the registry holds no session for it): retryable
    kLookupFailed, ///< the lookup itself failed (it also reads the tag store): retryable
    kUnsupported,  ///< the agent registered an OS outside windows, linux and darwin: permanent
};

/// `lookup_ok` is false when the lookup returned an error; `device_found` when it returned a device.
[[nodiscard]] inline LiveOsState classify_live_os(bool lookup_ok, bool device_found,
                                                  std::string_view os) noexcept {
    if (!lookup_ok)
        return LiveOsState::kLookupFailed;
    if (!device_found)
        return LiveOsState::kOffline;
    return is_live_os(os) ? LiveOsState::kKnown : LiveOsState::kUnsupported;
}

/// The audit cause token of a state that is not usable, a fixed word (never device text). Empty for
/// `kKnown`. For services it is the `failure` row's `reason=`; for process_tree it rides in the
/// `partial` row beside the `connections_omitted` reason.
[[nodiscard]] constexpr std::string_view os_cause_token(LiveOsState state) noexcept {
    switch (state) {
    case LiveOsState::kKnown:
        return "";
    case LiveOsState::kOffline:
        return "os_offline";
    case LiveOsState::kLookupFailed:
        return "os_lookup_failed";
    case LiveOsState::kUnsupported:
        return "os_unsupported";
    }
    return "os_lookup_failed";
}

} // namespace yuzu::server::live
