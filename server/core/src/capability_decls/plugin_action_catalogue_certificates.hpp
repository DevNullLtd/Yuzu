#pragma once

#include <array>
#include <span>

#include "../authz_model.hpp"
#include "../command_capability.hpp"

/// @file plugin_action_catalogue_certificates.hpp
/// One fragment of the command capability catalogue: the `certificates` plugin's actions
/// (`agents/plugins/certificates/src/certificates_plugin.cpp`). Classified by reading the
/// implementation. The plugin's rows lived in `plugin_action_catalogue_c.hpp` until the plugin
/// gained its own fragment.
///
/// `list` and `details` read one store or keychain; `delete` removes a certificate from a
/// system/user store or keychain.
namespace yuzu::server::capdecls {

namespace detail {

inline constexpr std::array<CommandCapability, 3> kPluginActionCatalogueCertificates{{
    {
        .plugin = "certificates",
        .action = "list",
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "Security",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::Low,
        .execute_gate = ExecuteGate::None,
    },
    {
        .plugin = "certificates",
        .action = "details",
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "Security",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::Low,
        .execute_gate = ExecuteGate::None,
    },
    {
        .plugin = "certificates",
        .action = "delete",
        // Removes a certificate from a system/user store or keychain; this
        // plugin has no "restore" action and does not retain the deleted
        // cert's bytes anywhere, so a deletion cannot be undone through it.
        .dispatch_class = DispatchClass::Destructive,
        .mutability = Mutability::Irreversible,
        .securable = "Security",
        .operation = authz::Operation::Delete,
        .risk_tier = authz::RiskTier::High,
        .execute_gate = ExecuteGate::AdminOrApproval,
    },
}};

// Every row must author .execute_gate -- an omission would value-initialize to
// ExecuteGate::Unspecified (the zero enumerator), a compile failure here rather than a
// silent runtime gap. See ExecuteGate's doc comment in command_capability.hpp.
static_assert(::yuzu::server::detail::all_gates_specified(kPluginActionCatalogueCertificates),
              "every row in kPluginActionCatalogueCertificates must author .execute_gate");

} // namespace detail

/// A `std::span` view over the fixed catalogue above -- one of the several sources a
/// `CommandCapabilityRegistry` is composed from. Inline function over file-scope `constexpr`
/// storage: this header only DECLARES rows, it never aggregates or singleton-owns a registry.
[[nodiscard]] inline std::span<const CommandCapability>
plugin_action_catalogue_certificates() noexcept {
    return detail::kPluginActionCatalogueCertificates;
}

} // namespace yuzu::server::capdecls
