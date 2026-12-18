#pragma once

/// @file four_eyes_gate.hpp
/// Four-eyes P1 (two-person integrity MVP, ADR-1009): the pure decision the dispatch chokepoint
/// (`classify_and_authorize_dispatch`, agent_registry.hpp) makes while four-eyes is enforcing.
/// No I/O, no store, no clock: the ENFORCING state is read by the caller
/// (`FourEyesState::mode`, four_eyes_state.hpp) and passed in, so a test drives every case.
///
/// THE RULE. While enforcing, a row for which `requires_second_person` is true
/// (command_capability.hpp: every Mutating or Destructive row not in `kFourEyesExemptRows`) is
/// sent only for a caller whose provenance is in the closed ADMIT set. At P1 that set has one
/// entry: `ApprovalProvenance::StoredContainmentReplay`, on a `.system = true` caller, for a
/// firewall containment pair (`yuzu::protective::is_firewall_control_plugin`, the one predicate,
/// device quarantine clause 3). Nothing else admits: not an administrator, a JIT elevation, an
/// MCP tier, a `Ticket`, `GovernedPipeline` or a plain system caller. RBAC still runs first for
/// an operator caller, so approval never substitutes for a grant.
///
/// THE EXEMPTION TABLE (`kFourEyesExemptions`) is the one record of what is exempt, four entries
/// at P1: the three system-reserved rows of `kFourEyesExemptRows` and the
/// `StoredContainmentReplay` provenance. `test_four_eyes_gate.cpp` pins it to that exact content;
/// a fifth entry is a reviewed diff (P8 adds `EmergencyContainment` with its stamping site).

#include <array>
#include <optional>
#include <string_view>

#include <yuzu/protective_actions.hpp>

#include "command_capability.hpp"
#include "dispatch_caller.hpp"
#include "dispatch_denial.hpp"

namespace yuzu::server {

/// What the chokepoint enforces. `NotEnforcing`: the four-eyes check does not run and the
/// chokepoint is exactly what it was before P1. `Enforcing`: this server's own flag is on, or
/// the durable state row says on. `StateUnknown`: the server's own flag is off and it has not
/// read the durable row successfully for longer than the stale limit, so it enforces with the
/// `FourEyesStateUnknown` reason (fail closed).
enum class FourEyesMode : uint8_t {
    NotEnforcing,
    Enforcing,
    StateUnknown,
};

[[nodiscard]] constexpr std::string_view to_string(FourEyesMode m) noexcept {
    switch (m) {
    case FourEyesMode::NotEnforcing:
        return "not_enforcing";
    case FourEyesMode::Enforcing:
        return "enforcing";
    case FourEyesMode::StateUnknown:
        return "state_unknown";
    }
    return "";
}

/// One entry of the four-eyes exemption table. `Row`: a catalogue row that is never refused
/// (plugin and action set, provenance `None`). `Provenance`: a provenance that admits the pairs
/// `admits` names (plugin and action empty).
enum class FourEyesExemptionKind : uint8_t { Row, Provenance };

struct FourEyesExemption {
    FourEyesExemptionKind kind;
    std::string_view plugin;
    std::string_view action;
    ApprovalProvenance provenance;
    std::string_view admits;
    std::string_view reason;
};

inline constexpr std::array<FourEyesExemption, kFourEyesExemptRows.size() + 1> kFourEyesExemptions =
    [] {
        std::array<FourEyesExemption, kFourEyesExemptRows.size() + 1> out{};
        std::size_t i = 0;
        for (const auto& r : kFourEyesExemptRows)
            out[i++] = {FourEyesExemptionKind::Row, r.plugin, r.action, ApprovalProvenance::None,
                        {}, r.reason};
        out[i] = {FourEyesExemptionKind::Provenance, {}, {},
                  ApprovalProvenance::StoredContainmentReplay,
                  "firewall containment pairs, system caller only",
                  "the quarantine reconciler replays the STORED quarantine record (re-apply, owed "
                  "release, exception convergence); refusing it would lift containment. The record "
                  "itself is written only by the quarantine routes, which are refused while "
                  "enforcing until the approved containment path (P9)"};
        return out;
    }();

/// The four-eyes refusal for this dispatch, or `nullopt` when the check admits it. Called by the
/// chokepoint only when `mode != NotEnforcing`, after classification, before the system early
/// return for a system caller and after RBAC for an operator caller. `cap` is the
/// catalogue-resolved row.
[[nodiscard]] inline std::optional<detail::DispatchDenial>
four_eyes_denial(const CommandCapability& cap, const DispatchCaller& caller,
                 FourEyesMode mode) {
    if (mode == FourEyesMode::NotEnforcing || !requires_second_person(cap))
        return std::nullopt;
    if (caller.system &&
        caller.approval_provenance == ApprovalProvenance::StoredContainmentReplay &&
        yuzu::protective::is_firewall_control_plugin(cap.plugin, cap.action))
        return std::nullopt;
    return detail::DispatchDenial{mode == FourEyesMode::StateUnknown
                                      ? detail::DispatchDenialReason::FourEyesStateUnknown
                                      : detail::DispatchDenialReason::SecondPersonRequired,
                                  std::string(cap.securable), cap.operation};
}

} // namespace yuzu::server
