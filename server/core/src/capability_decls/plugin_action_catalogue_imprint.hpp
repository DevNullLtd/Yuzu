#pragma once

#include <algorithm>
#include <array>
#include <span>

#include "../authz_model.hpp"
#include "../command_capability.hpp"

/// @file plugin_action_catalogue_imprint.hpp
/// One fragment of the command capability catalogue: `imprint`'s actions
/// `configure`, `find` and `status` (`agents/plugins/imprint/src/imprint_plugin.cpp`, ADR-3019). Classified by READING the
/// implementation, not the name. `securable`/`operation` reuse an EXISTING `RbacStore`
/// `types[]`/`ops[]` entry; none is minted here.
///
///   `configure` - reads, or sets, Imprint's local switch, byte budget and excluded directories
///                 (`excluded_dirs`). It writes the
///                 plugin's own store (`imprint.db`) and nothing outside the data directory, and
///                 a later configure puts every value back, so it is Mutating/Reversible.
///                 `Infrastructure:Write` and the same `AdminOrApproval` gate as
///                 `echo.configure`, the other plugin whose configure sets a local store's
///                 budget. Risk is Medium: turning the index off or lowering the budget makes
///                 the device stop keeping what it kept; it deletes nothing the operator did not
///                 size away, and nothing outside the store.
///
/// Every row carries `StoredRowTier::ForensicsRead`: the tier is per plugin, and what the plugin's answers hold
/// (the directories an operator excluded, the paths of files by digest) is read by a caller holding global
/// `Forensics:Read`, like the certificates plugin's. A row without the flag next to one with it refuses the boot.
namespace yuzu::server::capdecls {

namespace detail {

inline constexpr std::array<CommandCapability, 3> kPluginActionCatalogueImprint{{
    {
        .plugin = "imprint",
        .action = "configure",
        .dispatch_class = DispatchClass::Mutating,
        .mutability = Mutability::Reversible,
        .securable = "Infrastructure",
        .operation = authz::Operation::Write,
        .risk_tier = authz::RiskTier::Medium,
        .system_reserved = false,
        .execute_gate = ExecuteGate::AdminOrApproval,
        .stored_rows = StoredRowTier::ForensicsRead,
    },
    {
        .plugin = "imprint",
        .action = "find",
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "FileRetrieval",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::High,
        .system_reserved = false,
        .execute_gate = ExecuteGate::AdminOrApproval,
        .stored_rows = StoredRowTier::ForensicsRead,
    },
    {
        .plugin = "imprint",
        .action = "status",
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "FileRetrieval",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::Low,
        .system_reserved = false,
        .execute_gate = ExecuteGate::None,
        .stored_rows = StoredRowTier::ForensicsRead,
    },
}};

// .execute_gate - an omission would value-initialize to
// ExecuteGate::Unspecified (the zero enumerator), which is a genuine compile
// failure here rather than a silent runtime gap. See ExecuteGate's doc
// comment in command_capability.hpp.
static_assert(::yuzu::server::detail::all_gates_specified(kPluginActionCatalogueImprint),
              "every row in kPluginActionCatalogueImprint must author .execute_gate");

// One tier for the whole plugin: a row that drops the flag would put that action's stored output in the ordinary
// tier while the plugin sits in the Forensics set, and the boot derivation would refuse the catalogue. Failing here
// names the row before any server runs.
static_assert(std::ranges::all_of(kPluginActionCatalogueImprint,
                                  [](const CommandCapability& row) {
                                      return row.stored_rows == StoredRowTier::ForensicsRead;
                                  }),
              "every row in kPluginActionCatalogueImprint must carry .stored_rows = StoredRowTier::ForensicsRead");

} // namespace detail

/// A `std::span` view over the fixed catalogue above, one of the several
/// sources a `CommandCapabilityRegistry` is composed from.
[[nodiscard]] inline std::span<const CommandCapability>
plugin_action_catalogue_imprint() noexcept {
    return detail::kPluginActionCatalogueImprint;
}

} // namespace yuzu::server::capdecls
