#pragma once

#include <algorithm>
#include <array>
#include <span>

#include "../authz_model.hpp"
#include "../command_capability.hpp"

/// @file plugin_action_catalogue_files.hpp
/// One fragment of the command capability catalogue: the `files` plugin's eighteen actions
/// (`agents/plugins/files/src/`). Classified by reading the implementation. The first two rows are
/// the two search actions described here; the sixteen actions on one path follow with their own
/// comments.
///
/// `search` is ReadOnly/None -- the plugin never writes, signals or changes a file. It walks the
/// local disks of one device from a caller-named root, compares leaf names against one pattern,
/// and reports for each match the name, type, size, times and the extents of the file. A matched
/// file is opened, and a bounded read of its executable header happens only when a version or
/// product filter is present; no file content is returned or hashed. One call is one slice of the
/// search; the caller loops on the cursor.
///
/// `package_files` is ReadOnly/None too: it reads the dpkg and rpm databases for one package name
/// and reports the size, time and extents of each listed file (Linux only; the same contract,
/// nothing is read). Its row is the `search` row's but for CONTINUATION, below: the same securable,
/// risk tier and gate.
///
/// ONE row covers each action at the top tier: data above the search contract (file contents
/// returned, hashes) is a NEW action with its own row here, never a new mode of a search action.
///
/// DISPATCH securable: `FileRetrieval`, the securable of every file operation of this plugin
/// (`rbac_store.cpp`'s seeded `types[]` entry; the string below MUST equal that seed literal
/// byte-for-byte, validated by `test_capability_catalogue`'s seeded-securable-types check). It is
/// deliberately NOT `Forensics`: a `Forensics` row is single-target
/// (`dispatch_destructive_gate.hpp`'s `requires_explicit_targets` keys on the row's securable),
/// and a search must stay launchable at a fleet or a group. `AdminOrApproval` plus
/// `authz::RiskTier::High`: a listing of file names under every user's directories is
/// reconnaissance material. Ships ON by default; the plugin-config kill switch still turns it off.
///
/// STORED-ROW read tier: every row here is `StoredRowTier::Ordinary`, so what these actions store
/// is read like any other response, at `Response:Read` within the reader's device scope. The tier
/// is per plugin, so one flagged row would withhold every other row's output too; the assert below
/// makes that a build failure.
///
/// CONTINUATION: `continuation_param = "cursor"` declares the agent-issued resume token, so ONE
/// approval covers every slice of one search (`approval_continuation.hpp`): the first slice
/// spends the approval as for any other action, and later slices that carry a cursor, from the
/// same principal with the same arguments, ride it for a bounded window. The agent answers
/// `bad_cursor`, before any read, for a cursor it did not issue for the same arguments. The walker
/// actions `search`, `search_dir` and `find_by_hash` declare it: `package_files` declares NO continuation (its
/// `offset` is not an agent-authenticated token), so each of its calls is approved on its own.
namespace yuzu::server::capdecls {

namespace detail {

inline constexpr std::array<CommandCapability, 18> kPluginActionCatalogueFiles{{
    {
        .plugin = "files",
        .action = "search",
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "FileRetrieval",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::High,
        .system_reserved = false,
        .execute_gate = ExecuteGate::AdminOrApproval,
        .continuation_param = "cursor",
    },
    {
        .plugin = "files",
        .action = "package_files",
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "FileRetrieval",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::High,
        .system_reserved = false,
        .execute_gate = ExecuteGate::AdminOrApproval,
    },

    // ── the actions on one path (agents/plugins/files/src/files_actions.cpp) ──
    // All 16 classified under the `FileRetrieval` securable — the file
    // operations surface, requiring admin role. Reads are ReadOnly/None/Read/Low. create_temp(_dir)
    // create a new, trivially-undoable resource — Mutating/Reversible/Write/Medium.
    // replace/write_content can overwrite existing content the caller may
    // have no other copy of — conservatively Mutating/Irreversible (not
    // Reversible) even though the *usual* case is a deliberate, caller-
    // supplied replacement. append only adds bytes, never destroys existing
    // content — Mutating/Reversible. delete_lines is named-explicit
    // deletion of existing file content with no undo — Destructive/
    // Irreversible/Delete/High, the same treatment as echo.purge_source.
    {
        .plugin = "files",
        .action = "exists",
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "FileRetrieval",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::Low,
        .system_reserved = false,
        .execute_gate = ExecuteGate::None,
    },
    {
        .plugin = "files",
        .action = "list_dir",
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "FileRetrieval",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::Low,
        .system_reserved = false,
        .execute_gate = ExecuteGate::None,
    },
    {
        .plugin = "files",
        .action = "file_hash",
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "FileRetrieval",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::Low,
        .system_reserved = false,
        .execute_gate = ExecuteGate::None,
    },
    {
        .plugin = "files",
        .action = "create_temp",
        .dispatch_class = DispatchClass::Mutating,
        .mutability = Mutability::Reversible,
        .securable = "FileRetrieval",
        .operation = authz::Operation::Write,
        .risk_tier = authz::RiskTier::Medium,
        .system_reserved = false,
        .execute_gate = ExecuteGate::AdminOrApproval,
    },
    {
        .plugin = "files",
        .action = "create_temp_dir",
        .dispatch_class = DispatchClass::Mutating,
        .mutability = Mutability::Reversible,
        .securable = "FileRetrieval",
        .operation = authz::Operation::Write,
        .risk_tier = authz::RiskTier::Medium,
        .system_reserved = false,
        .execute_gate = ExecuteGate::AdminOrApproval,
    },
    {
        .plugin = "files",
        .action = "read",
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "FileRetrieval",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::Low,
        .system_reserved = false,
        .execute_gate = ExecuteGate::None,
    },
    {
        .plugin = "files",
        .action = "get_acl",
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "FileRetrieval",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::Low,
        .system_reserved = false,
        .execute_gate = ExecuteGate::None,
    },
    {
        .plugin = "files",
        .action = "get_signature",
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "FileRetrieval",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::Low,
        .system_reserved = false,
        .execute_gate = ExecuteGate::None,
    },
    {
        .plugin = "files",
        .action = "find_by_hash",
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "FileRetrieval",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::Low,
        .system_reserved = false,
        .execute_gate = ExecuteGate::AdminOrApproval,
        .continuation_param = "cursor",
    },
    {
        .plugin = "files",
        .action = "search_dir",
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "FileRetrieval",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::Low,
        .system_reserved = false,
        .execute_gate = ExecuteGate::AdminOrApproval,
        .continuation_param = "cursor",
    },
    {
        .plugin = "files",
        .action = "get_version_info",
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "FileRetrieval",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::Low,
        .system_reserved = false,
        .execute_gate = ExecuteGate::None,
    },
    {
        .plugin = "files",
        .action = "search_content",
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "FileRetrieval",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::Low,
        .system_reserved = false,
        .execute_gate = ExecuteGate::None,
    },
    {
        // Conservative: overwrites matched content in place; the caller's
        // replacement text is not guaranteed to be recoverable to the prior
        // state without an external copy — Irreversible, not Reversible.
        .plugin = "files",
        .action = "replace",
        .dispatch_class = DispatchClass::Mutating,
        .mutability = Mutability::Irreversible,
        .securable = "FileRetrieval",
        .operation = authz::Operation::Write,
        .risk_tier = authz::RiskTier::Medium,
        .system_reserved = false,
        .execute_gate = ExecuteGate::AdminOrApproval,
    },
    {
        // Conservative: overwrite=true replaces the file's entire prior
        // content with no automatic backup — Irreversible, not Reversible.
        .plugin = "files",
        .action = "write_content",
        .dispatch_class = DispatchClass::Mutating,
        .mutability = Mutability::Irreversible,
        .securable = "FileRetrieval",
        .operation = authz::Operation::Write,
        .risk_tier = authz::RiskTier::Medium,
        .system_reserved = false,
        .execute_gate = ExecuteGate::AdminOrApproval,
    },
    {
        // Only adds bytes to the end of the file; no existing content is
        // ever destroyed, so — unlike replace/write_content — Reversible.
        .plugin = "files",
        .action = "append",
        .dispatch_class = DispatchClass::Mutating,
        .mutability = Mutability::Reversible,
        .securable = "FileRetrieval",
        .operation = authz::Operation::Write,
        .risk_tier = authz::RiskTier::Medium,
        .system_reserved = false,
        .execute_gate = ExecuteGate::AdminOrApproval,
    },
    {
        // Named-explicit deletion of existing file content with no undo —
        // Destructive/Irreversible/Delete, the same treatment given to
        // echo.purge_source below.
        .plugin = "files",
        .action = "delete_lines",
        .dispatch_class = DispatchClass::Destructive,
        .mutability = Mutability::Irreversible,
        .securable = "FileRetrieval",
        .operation = authz::Operation::Delete,
        .risk_tier = authz::RiskTier::High,
        .system_reserved = false,
        .execute_gate = ExecuteGate::AdminOrApproval,
    },
}};

// Every row must author .execute_gate -- an omission would value-initialize to
// ExecuteGate::Unspecified (the zero enumerator), a compile failure here rather than a
// silent runtime gap. See ExecuteGate's doc comment in command_capability.hpp.
static_assert(::yuzu::server::detail::all_gates_specified(kPluginActionCatalogueFiles),
              "every row in kPluginActionCatalogueFiles must author .execute_gate");

// The one approval that covers a whole multi-slice search rides on this declaration. Removing it
// would silently put the cost back at one approval per slice, so it is a build failure instead.
static_assert(kPluginActionCatalogueFiles[0].continuation_param == "cursor",
              "the search row must declare its resume parameter (.continuation_param = \"cursor\")");
// Declaring one here would let a single approval admit calls with any offset: a security decision.
static_assert(kPluginActionCatalogueFiles[1].continuation_param.empty(),
              "the package_files row must declare no continuation parameter");
static_assert(std::ranges::all_of(kPluginActionCatalogueFiles,
                                  [](const CommandCapability& row) {
                                      return row.stored_rows == StoredRowTier::Ordinary;
                                  }),
              "every row in kPluginActionCatalogueFiles stores ordinary rows");

} // namespace detail

/// A `std::span` view over the fixed catalogue above -- one of the several sources a
/// `CommandCapabilityRegistry` is composed from. Inline function over file-scope `constexpr`
/// storage: this header only DECLARES rows, it never aggregates or singleton-owns a registry.
[[nodiscard]] inline std::span<const CommandCapability>
plugin_action_catalogue_files() noexcept {
    return detail::kPluginActionCatalogueFiles;
}

} // namespace yuzu::server::capdecls
