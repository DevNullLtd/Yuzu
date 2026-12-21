#pragma once

#include <array>
#include <span>

#include "../authz_model.hpp"
#include "../command_capability.hpp"

/// @file plugin_action_catalogue_imprint.hpp
/// One fragment of the command capability catalogue: `imprint`'s one action
/// (`agents/plugins/imprint/src/imprint_plugin.cpp`, ADR-3019). Classified by READING the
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
namespace yuzu::server::capdecls {

namespace detail {

inline constexpr std::array<CommandCapability, 1> kPluginActionCatalogueImprint{{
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
    },
}};

// .execute_gate - an omission would value-initialize to
// ExecuteGate::Unspecified (the zero enumerator), which is a genuine compile
// failure here rather than a silent runtime gap. See ExecuteGate's doc
// comment in command_capability.hpp.
static_assert(::yuzu::server::detail::all_gates_specified(kPluginActionCatalogueImprint),
              "every row in kPluginActionCatalogueImprint must author .execute_gate");

} // namespace detail

/// A `std::span` view over the fixed catalogue above, one of the several
/// sources a `CommandCapabilityRegistry` is composed from.
[[nodiscard]] inline std::span<const CommandCapability>
plugin_action_catalogue_imprint() noexcept {
    return detail::kPluginActionCatalogueImprint;
}

} // namespace yuzu::server::capdecls
