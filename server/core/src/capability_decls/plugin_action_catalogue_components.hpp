#pragma once

#include <array>
#include <span>

#include "../authz_model.hpp"
#include "../command_capability.hpp"

/// @file plugin_action_catalogue_components.hpp
/// One fragment of the command capability catalogue: the four operator-dispatchable read-only
/// actions of `components`
/// (`agents/plugins/components/src/components_plugin.cpp`); the fifth, `sweep`,
/// is system-reserved and its row is in core_dispatch_capabilities.hpp. Classified by READING the
/// implementation.
///
/// `java` is ReadOnly/None: it lists directories and reads bounded, link-free file bytes
/// (archive directories, two small entries per archive) under the machine roots, or under the one
/// directory a request names with the optional `root` parameter, plus the mount table, all
/// in-process with no subprocess. It writes nothing on the host beyond the plugin's own heartbeat keys.
///
/// AN OPERATOR ROOT HAS NO GATE OF ITS OWN (owner ruling, 2026-12-14: keep this tier, add no new
/// gate). What a `root` can reach is what the action already returns: the names, versions, paths, sizes
/// and modification times of component files, read from bounded headers and version entries, never
/// file content. The root itself reaches any directory the agent can read that a caller with Inventory
/// read and dispatch rights names, per-user installs included, and the answer tells that caller about the
/// paths it names: a gap row names a directory below the root that could not be read, and root_not_found,
/// root_not_directory and root_unreadable show whether a path exists, is a directory and is readable.
/// The agent refuses a root that is, or lies below, a link, a network mount, a drive that
/// is not a fixed disk or a system pseudo-filesystem path, follows no link below it, lists no name of
/// another local mount (one made after the run-start mount table was read has its directory opened and its
/// device compared first), and answers constrained when it could not read all of what the root holds.
/// Putting `root` behind a gate, or the rows behind the Forensics tier, is a security decision; the
/// rows below are pinned by tests/unit/server/test_capability_catalogue.cpp.
///
/// `native` is the same shape for shared libraries (ELF, Mach-O, PE): bounded, link-free, in-process
/// reads of the machine roots or the one `root`, no subprocess, nothing written. It is ReadOnly/None
/// and `ExecuteGate::None` like `java`; it is on by default, and an operator switches it off with
/// PUT /api/v1/plugin-config/components/kill-switch with action=native, which the dispatch
/// gate honours.
///
/// `python` and `node` are the same shape again, for interpreter installs and package trees
/// (header and package.json reads, bounded and link-free, the machine roots or the one `root`, no
/// subprocess, nothing written). Both are ReadOnly/None and `ExecuteGate::None` and ship ENABLED: there
/// is no kill-switch seed for either.
///
/// None of the four declares a `continuation_param`: the optional `cursor` parameter is the agent's own
/// sealed resume token, erased from the execution record and the approval's arguments through
/// `kUnretainedInstructionParamKeys`, and no spent approval ticket is carried over it (only
/// `files.search`, `files.find_by_hash` and `certificates.walk` declare one).
///
/// The `Inventory` securable is deliberate: the Java archives and libraries found are a
/// software-inventory fact, not a security-posture fact (Security:Read is for posture
/// plugins). Same precedent as `runtimes`.
namespace yuzu::server::capdecls {

namespace detail {

inline constexpr std::array<CommandCapability, 4> kPluginActionCatalogueComponents{{
    {
        .plugin = "components",
        .action = "java",
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "Inventory",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::Low,
        .system_reserved = false,
        .execute_gate = ExecuteGate::None,
    },
    {
        .plugin = "components",
        .action = "native",
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "Inventory",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::Low,
        .system_reserved = false,
        .execute_gate = ExecuteGate::None,
    },
    {
        .plugin = "components",
        .action = "python",
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "Inventory",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::Low,
        .system_reserved = false,
        .execute_gate = ExecuteGate::None,
    },
    {
        .plugin = "components",
        .action = "node",
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "Inventory",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::Low,
        .system_reserved = false,
        .execute_gate = ExecuteGate::None,
    },
}};

// #1398: every row in kPluginActionCatalogueComponents must author
// .execute_gate — an omission would value-initialize to
// ExecuteGate::Unspecified (the zero enumerator), which is a genuine compile
// failure here rather than a silent runtime gap. See ExecuteGate's doc
// comment in command_capability.hpp.
static_assert(
    ::yuzu::server::detail::all_gates_specified(kPluginActionCatalogueComponents),
    "every row in kPluginActionCatalogueComponents must author .execute_gate");

} // namespace detail

/// A `std::span` view over the fixed catalogue above — one of the several
/// sources a `CommandCapabilityRegistry` is composed from. Inline function
/// over file-scope `constexpr` storage: this header only DECLARES rows, it
/// never aggregates or singleton-owns a registry.
[[nodiscard]] inline std::span<const CommandCapability>
plugin_action_catalogue_components() noexcept {
    return detail::kPluginActionCatalogueComponents;
}

} // namespace yuzu::server::capdecls
