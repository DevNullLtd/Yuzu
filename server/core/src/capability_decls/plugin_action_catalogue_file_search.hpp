#pragma once

#include <array>
#include <span>

#include "../authz_model.hpp"
#include "../command_capability.hpp"

/// @file plugin_action_catalogue_file_search.hpp
/// One fragment of the command capability catalogue: `file_search`'s two actions
/// (`agents/plugins/file_search/src/file_search_plugin.cpp`). Classified by reading the
/// implementation.
///
/// `search` is ReadOnly/None -- the plugin never writes, signals or changes a file. It walks the
/// local disks of one device from a caller-named root, compares leaf names against one pattern,
/// and reports for each match the name, type, size, times and the extents of the file. A matched
/// file is opened, and a bounded read of its executable header happens only when a version or
/// product filter is present; no file content is returned or hashed. One call is one slice of the
/// search; the caller loops on the cursor.
///
/// `package_files` is ReadOnly/None too: it reads the dpkg and rpm databases for one package name and
/// reports the size, time and extents of each listed file (Linux only; the same contract, nothing is
/// read). Its row is the `search` row's but for CONTINUATION, below: the same securable, risk tier, gate
/// and stored-row tier, so what it names is withheld exactly as a search's results are.
///
/// ONE row covers each action at the top tier: data above this contract (file contents returned, hashes)
/// is a NEW action with its own row here, never a new mode of one of these.
///
/// DISPATCH securable: `FileRetrieval`, the securable the filesystem plugin's file operations
/// already use (`rbac_store.cpp`'s seeded `types[]` entry; the string below MUST equal that seed
/// literal byte-for-byte, validated by `test_capability_catalogue`'s seeded-securable-types
/// check). It is deliberately NOT `Forensics`: a `Forensics` row is single-target
/// (`dispatch_destructive_gate.hpp`'s `requires_explicit_targets` keys on the row's securable),
/// and a search must stay launchable at a fleet or a group. `AdminOrApproval` plus
/// `authz::RiskTier::High`: a listing of file names under every user's directories is
/// reconnaissance material. Ships ON by default; the plugin-config kill switch still turns it off.
///
/// STORED-ROW read tier: `StoredRowTier::ForensicsRead`. What the search stored is withheld from
/// every reader that does not hold a global `Forensics:Read`, exactly like the stored rows of a
/// plugin on the `Forensics` securable: the same set, the same SQL exclusion, the same live-output
/// and failure-text rules, and the same `response.forensics.read` audit row. The default roles
/// that read them are Administrator and ForensicsAnalyst; with RBAC off, Administrator only. The
/// consequence is deliberate: a non-administrator who launches a search under an approval cannot
/// read its stored results unless they also hold `Forensics:Read`. There is no second read tier
/// and no second permission check for this plugin.
///
/// CONTINUATION: `continuation_param = "cursor"` declares the agent-issued resume token, so ONE
/// approval covers every slice of one search (`approval_continuation.hpp`): the first slice
/// spends the approval as for any other action, and later slices that carry a cursor, from the
/// same principal with the same arguments, ride it for a bounded window. The agent answers
/// `bad_cursor`, before any read, for a cursor it did not issue for the same arguments. That is
/// `search` only: `package_files` declares NO continuation (its `offset` is not an agent-authenticated
/// token), so each of its calls is approved on its own.
namespace yuzu::server::capdecls {

namespace detail {

inline constexpr std::array<CommandCapability, 2> kPluginActionCatalogueFileSearch{{
    {
        .plugin = "file_search",
        .action = "search",
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "FileRetrieval",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::High,
        .system_reserved = false,
        .execute_gate = ExecuteGate::AdminOrApproval,
        .stored_rows = StoredRowTier::ForensicsRead,
        .continuation_param = "cursor",
    },
    {
        .plugin = "file_search",
        .action = "package_files",
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "FileRetrieval",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::High,
        .system_reserved = false,
        .execute_gate = ExecuteGate::AdminOrApproval,
        .stored_rows = StoredRowTier::ForensicsRead,
    },
}};

// Every row must author .execute_gate -- an omission would value-initialize to
// ExecuteGate::Unspecified (the zero enumerator), a compile failure here rather than a
// silent runtime gap. See ExecuteGate's doc comment in command_capability.hpp.
static_assert(::yuzu::server::detail::all_gates_specified(kPluginActionCatalogueFileSearch),
              "every row in kPluginActionCatalogueFileSearch must author .execute_gate");

// The one approval that covers a whole multi-slice search rides on this declaration. Removing it
// would silently put the cost back at one approval per slice, so it is a build failure instead.
static_assert(kPluginActionCatalogueFileSearch[0].continuation_param == "cursor",
              "the search row must declare its resume parameter (.continuation_param = \"cursor\")");
// Declaring one here would let a single approval admit calls with any offset: a security decision.
static_assert(kPluginActionCatalogueFileSearch[1].continuation_param.empty(),
              "the package_files row must declare no continuation parameter");

} // namespace detail

/// A `std::span` view over the fixed catalogue above -- one of the several sources a
/// `CommandCapabilityRegistry` is composed from. Inline function over file-scope `constexpr`
/// storage: this header only DECLARES rows, it never aggregates or singleton-owns a registry.
[[nodiscard]] inline std::span<const CommandCapability>
plugin_action_catalogue_file_search() noexcept {
    return detail::kPluginActionCatalogueFileSearch;
}

} // namespace yuzu::server::capdecls
