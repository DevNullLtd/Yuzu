#pragma once

#include <array>
#include <span>

#include "../authz_model.hpp"
#include "../command_capability.hpp"

/// @file core_dispatch_capabilities.hpp
/// The ONE fragment of the command capability catalogue this package owns:
/// the system-initiated dispatches, five the SERVER issues to itself rather
/// than on a caller's behalf and one reserved for the agent to call on itself.
/// Every other `capability_decls/*.hpp` fragment (the five
/// per-group plugin.action catalogues) belongs to a different package and is
/// composed alongside this one only at the `CommandCapabilityRegistry`
/// construction site — never merged into this array.
///
/// The six rows, each `system_reserved = true` because none of them is
/// reachable via an operator-attributable RBAC decision — they run on the
/// server's own schedule/reconcile loops (or, for `__sync__.now`, behind a
/// route that gates the operator itself and then dispatches as the system),
/// or, for `components.sweep`, inside the agent:
///
///   - `echo.fleet_snapshot` (`server.cpp:2427`) — the periodic fleet-wide
///     snapshot pull. Read-only: it asks agents to report, it does not
///     change agent state.
///   - `__guard__.push_rules` (`server.cpp:2907`, `:14195`) — the Guardian
///     rule-set push/reconcile. Mutating-but-reversible: it replaces the
///     agent's active rule set, and a subsequent push replaces it again;
///     nothing about it is destructive.
///   - `asset_tags.sync` (`server.cpp:6586`) — structured tag-category sync
///     to an agent. Mutating-but-reversible for the same reason: a later
///     sync simply supersedes the prior one.
///   - `__sync__.now` (hardware_routes.cpp `POST /api/v1/hardware/{id}/sync` for ONE
///     agent, and `POST /api/v1/hardware/sync` for the devices a request names under one
///     command id, gated by the type-level Execution:Execute check, the caller's
///     visible-set intersection, a confirmation for a whole group or the fleet, the
///     fleet-administrator rule for the fleet, a per-key cooldown and a paced admission
///     that spreads the agents' reports) — operator-requested inventory sync-on-demand
///     (ADR-0016 update). Read-only: the agent re-runs a daily-sync source and reports.
///   - `__sync__.settings` (SAM-39, heartbeat reconcile in server.cpp) — the effective software
///     collection settings sent to an agent whose reported version differs. Mutating-but-
///     reversible: a later push supersedes it and a replay is idempotent.
///   - `components.sweep` — the one bounded walk for all component
///     kinds. Read-only: it returns names, versions and paths of component files under the machine
///     roots, never content, and takes no root (an operator's `root` is a parameter of the four
///     operator-dispatchable `components` actions, which have no gate of their own: owner ruling
///     2026-12-14). For the agent's daily software sync, which calls it in process once per
///     collection, with the sealed `cursor` it issued when the walk is longer than one slice; the
///     server never sends it.
namespace yuzu::server::capdecls {

namespace detail {

inline constexpr std::array<CommandCapability, 6> kCoreDispatchCapabilities{{
    {
        .plugin = "echo",
        .action = "fleet_snapshot",
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "Response",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::Low,
        .system_reserved = true,
        .execute_gate = ExecuteGate::None,
    },
    {
        .plugin = "__guard__",
        .action = "push_rules",
        .dispatch_class = DispatchClass::Mutating,
        .mutability = Mutability::Reversible,
        .securable = "GuaranteedState",
        .operation = authz::Operation::Push,
        .risk_tier = authz::RiskTier::High,
        .system_reserved = true,
        .execute_gate = ExecuteGate::None,
    },
    {
        .plugin = "asset_tags",
        .action = "sync",
        .dispatch_class = DispatchClass::Mutating,
        .mutability = Mutability::Reversible,
        .securable = "Tag",
        .operation = authz::Operation::Write,
        .risk_tier = authz::RiskTier::Medium,
        .system_reserved = true,
        .execute_gate = ExecuteGate::None,
    },
    {
        // Operator-REQUESTED but system-DISPATCHED (POST /api/v1/hardware/{id}/sync
        // RBAC-gates the operator, then dispatches as the system caller): asks the
        // agent to run its daily-sync source(s) now and report — the same thing it
        // does unprompted every 24h. Read-only like echo.fleet_snapshot: nothing on
        // the endpoint changes. The securable/operation here never admit anyone
        // (system_reserved); they name the data the report lands under.
        .plugin = "__sync__",
        .action = "now",
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "Inventory",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::Low,
        .system_reserved = true,
        .execute_gate = ExecuteGate::None,
    },
    {
        // Heartbeat-driven delivery of the effective software collection settings (SAM-39):
        // the server sends the document that applies to an agent whose reported version differs.
        // System-dispatched only; it changes how the agent schedules its own inventory
        // collection, nothing else on the endpoint, and replaying it is idempotent (the agent
        // compares versions). The securable/operation never admit anyone (system_reserved).
        .plugin = "__sync__",
        .action = "settings",
        .dispatch_class = DispatchClass::Mutating,
        .mutability = Mutability::Reversible,
        .securable = "Inventory",
        .operation = authz::Operation::Write,
        .risk_tier = authz::RiskTier::Medium,
        .system_reserved = true,
        .execute_gate = ExecuteGate::None,
    },
    {
        // One walk for all component kinds, for the agent to call in process; the server never
        // sends it, and this row is what refuses an operator who tries. Read-only: nothing on the
        // endpoint changes but the plugin's own cost keys. It takes no operator root. The securable/operation never admit
        // anyone (system_reserved); they name the data the rows are.
        .plugin = "components",
        .action = "sweep",
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "Inventory",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::Low,
        .system_reserved = true,
        .execute_gate = ExecuteGate::None,
    },
}};

// #1398: every row in kCoreDispatchCapabilities must author .execute_gate — an
// omission would value-initialize to ExecuteGate::Unspecified (the zero
// enumerator), which is a genuine compile failure here rather than a
// silent runtime gap. See ExecuteGate's doc comment in
// command_capability.hpp.
static_assert(::yuzu::server::detail::all_gates_specified(kCoreDispatchCapabilities),
              "every row in kCoreDispatchCapabilities must author .execute_gate");

} // namespace detail

/// A `std::span` view over the fixed catalogue above — one of the several
/// sources a `CommandCapabilityRegistry` is composed from. Inline function
/// over file-scope `constexpr` storage, deliberately not a `CommandCapabilityRegistry`
/// instance itself: this header only DECLARES rows, it never aggregates or
/// singleton-owns a registry.
[[nodiscard]] inline std::span<const CommandCapability> core_dispatch_capabilities() noexcept {
    return detail::kCoreDispatchCapabilities;
}

} // namespace yuzu::server::capdecls
