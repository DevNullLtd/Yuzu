#pragma once

#include <array>
#include <span>

#include "../authz_model.hpp"
#include "../command_capability.hpp"

/// @file plugin_action_catalogue_san_inventory.hpp
/// One fragment of the command capability catalogue: `san_inventory`'s two
/// actions (`agents/plugins/san_inventory/src/san_inventory_plugin.cpp`).
/// Classified by READING the implementation, not the name.
/// `securable`/`operation` reuse an EXISTING `RbacStore` `types[]`/`ops[]`
/// entry; none is minted here.
///
/// Both actions are ReadOnly/None: every OS leg answers one planned status row
/// and makes no OS call.
///
///   `fc_hba` - Fibre Channel adapters.
///   `iscsi`  - iSCSI sessions.
///
/// Grouped under the existing `Inventory` securable, the same
/// read-only-fact-collection precedent `disk_actions.*` uses.
namespace yuzu::server::capdecls {

namespace detail {

inline constexpr std::array<CommandCapability, 2> kPluginActionCatalogueSanInventory{{
    {
        .plugin = "san_inventory",
        .action = "fc_hba",
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "Inventory",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::Low,
        .system_reserved = false,
        .execute_gate = ExecuteGate::None,
    },
    {
        .plugin = "san_inventory",
        .action = "iscsi",
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "Inventory",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::Low,
        .system_reserved = false,
        .execute_gate = ExecuteGate::None,
    },
}};

// .execute_gate - an omission would value-initialize to
// ExecuteGate::Unspecified (the zero enumerator), which is a genuine compile
// failure here rather than a silent runtime gap. See ExecuteGate's doc
// comment in command_capability.hpp.
static_assert(::yuzu::server::detail::all_gates_specified(kPluginActionCatalogueSanInventory),
              "every row in kPluginActionCatalogueSanInventory must author .execute_gate");

} // namespace detail

/// A `std::span` view over the fixed catalogue above, one of the several
/// sources a `CommandCapabilityRegistry` is composed from.
[[nodiscard]] inline std::span<const CommandCapability>
plugin_action_catalogue_san_inventory() noexcept {
    return detail::kPluginActionCatalogueSanInventory;
}

} // namespace yuzu::server::capdecls
