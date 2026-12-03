#pragma once

#include <algorithm>
#include <array>
#include <span>

#include "../authz_model.hpp"
#include "../command_capability.hpp"

/// @file plugin_action_catalogue_interaction.hpp
/// One fragment of the command capability catalogue: the `interaction` plugin's seven actions
/// (`agents/plugins/interaction/src/interaction_plugin.cpp`). Classified by reading the
/// implementation. The five dialog and do-not-disturb rows moved here unchanged from
/// `plugin_action_catalogue_d.hpp`, except that each now also carries the stored-row read tier.
///
/// DISPATCH: `notify`, `message_box`, `input`, `survey` and `set_dnd` produce a visible or
/// persisted device-facing effect (a dialog on screen, a toggled do-not-disturb flag), so they are
/// `Mutating`, never `ReadOnly`; `Infrastructure` / `Write`, `AdminOrApproval`.
///
/// `survey_result` reads the answers an answer-later survey has collected on a device. It changes
/// nothing, so it is `ReadOnly` / `None` with no gate; the answers it returns are read through the
/// stored-row tier below. `survey_cancel` withdraws a pending survey: it closes forms and starts
/// no new asks, keeps the answers already collected and deletes nothing, but it cannot be undone
/// (a cancelled survey is not shown again), so it is `Mutating` / `Irreversible`. It needs
/// `Infrastructure:Write` and NO approval (owner decision, 2026-11-28): the sender must already be
/// allowed to dispatch to the device, and it reads no result. `survey_result` is `Operation::Read`;
/// `survey_cancel` takes the `Write` floor, so it is `Medium`, the lowest tier
/// `authz::min_risk_tier_for` allows. A policy never dispatches `survey_cancel`: the policy seam
/// (`policy_dispatch.hpp`) refuses every mutation that cannot be undone as Destructive, because a
/// policy dispatches under a system caller with no per-command audit row.
///
/// STORED-ROW read tier: EVERY row of this plugin is `StoredRowTier::ForensicsRead`. The tier is
/// per plugin, not per action (the response store records the plugin of a row, never its action;
/// `forensics_plugin_set.hpp` refuses a plugin whose rows disagree), and what this plugin stores
/// is personal data: the text a signed-in user typed and the account that gave it, with every
/// status row in the same store. The stored rows are therefore withheld from every reader that
/// does not hold a global `Forensics:Read`, with the same set, the same SQL exclusion, the same
/// live-output and failure-text rules and the same `response.forensics.read` audit row as the
/// `file_search` plugin; there is no second tier, no second permission check and no new audit
/// verb. The consequence is deliberate: an operator who dispatches a dialog or a survey under an
/// approval cannot read its results unless they also hold `Forensics:Read`. Dispatch stays on
/// `Infrastructure` (a `Forensics` row is single-target, and a dialog or survey must stay
/// launchable at a group or the fleet).
namespace yuzu::server::capdecls {

namespace detail {

inline constexpr std::array<CommandCapability, 7> kPluginActionCatalogueInteraction{{
    {
        .plugin = "interaction",
        .action = "notify",
        .dispatch_class = DispatchClass::Mutating,
        .mutability = Mutability::Reversible,
        .securable = "Infrastructure",
        .operation = authz::Operation::Write,
        .risk_tier = authz::RiskTier::Medium,
        .execute_gate = ExecuteGate::AdminOrApproval,
        .stored_rows = StoredRowTier::ForensicsRead,
    },
    {
        .plugin = "interaction",
        .action = "message_box",
        .dispatch_class = DispatchClass::Mutating,
        .mutability = Mutability::Reversible,
        .securable = "Infrastructure",
        .operation = authz::Operation::Write,
        .risk_tier = authz::RiskTier::Medium,
        .execute_gate = ExecuteGate::AdminOrApproval,
        .stored_rows = StoredRowTier::ForensicsRead,
    },
    {
        .plugin = "interaction",
        .action = "input",
        .dispatch_class = DispatchClass::Mutating,
        .mutability = Mutability::Reversible,
        .securable = "Infrastructure",
        .operation = authz::Operation::Write,
        .risk_tier = authz::RiskTier::Medium,
        .execute_gate = ExecuteGate::AdminOrApproval,
        .stored_rows = StoredRowTier::ForensicsRead,
    },
    {
        .plugin = "interaction",
        .action = "survey",
        .dispatch_class = DispatchClass::Mutating,
        .mutability = Mutability::Reversible,
        .securable = "Infrastructure",
        .operation = authz::Operation::Write,
        .risk_tier = authz::RiskTier::Medium,
        .execute_gate = ExecuteGate::AdminOrApproval,
        .stored_rows = StoredRowTier::ForensicsRead,
    },
    {
        .plugin = "interaction",
        .action = "set_dnd",
        .dispatch_class = DispatchClass::Mutating,
        .mutability = Mutability::Reversible, // persisted flag, toggled back by a later call
        .securable = "Infrastructure",
        .operation = authz::Operation::Write,
        .risk_tier = authz::RiskTier::Medium,
        .execute_gate = ExecuteGate::AdminOrApproval,
        .stored_rows = StoredRowTier::ForensicsRead,
    },
    {
        // Reads what the agent holds for one survey, by stream id or by the survey's command id
        // (one command id reaches every device a survey was sent to). A device that holds no such
        // survey answers `state|not_found` with rc 0, so a fleet read is not a wall of failures.
        .plugin = "interaction",
        .action = "survey_result",
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "Infrastructure",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::Medium,
        .execute_gate = ExecuteGate::None,
        .stored_rows = StoredRowTier::ForensicsRead,
    },
    {
        // Withdraws a pending survey: pending members become cancelled and their forms close;
        // answers already collected are kept until the 30-day purge. A second cancel changes
        // nothing and reports `cancelled_members|0`.
        .plugin = "interaction",
        .action = "survey_cancel",
        .dispatch_class = DispatchClass::Mutating,
        .mutability = Mutability::Irreversible,
        .securable = "Infrastructure",
        .operation = authz::Operation::Write,
        .risk_tier = authz::RiskTier::Medium,
        .execute_gate = ExecuteGate::None,
        .stored_rows = StoredRowTier::ForensicsRead,
    },
}};

// Every row must author .execute_gate -- an omission would value-initialize to
// ExecuteGate::Unspecified (the zero enumerator), a compile failure here rather than a
// silent runtime gap. See ExecuteGate's doc comment in command_capability.hpp.
static_assert(::yuzu::server::detail::all_gates_specified(kPluginActionCatalogueInteraction),
              "every row in kPluginActionCatalogueInteraction must author .execute_gate");

// The read tier is per plugin: one unflagged row would put the answers of every other row in this
// plugin back at Response:Read, or make `forensics_catalogue_defect` refuse boot. A build failure
// is the cheaper way to find out.
static_assert(std::ranges::all_of(kPluginActionCatalogueInteraction,
                                  [](const CommandCapability& row) {
                                      return row.stored_rows == StoredRowTier::ForensicsRead;
                                  }),
              "every row in kPluginActionCatalogueInteraction must carry "
              ".stored_rows = StoredRowTier::ForensicsRead (the tier is per plugin)");

} // namespace detail

/// A `std::span` view over the fixed catalogue above -- one of the several sources a
/// `CommandCapabilityRegistry` is composed from. Inline function over file-scope `constexpr`
/// storage: this header only DECLARES rows, it never aggregates or singleton-owns a registry.
[[nodiscard]] inline std::span<const CommandCapability>
plugin_action_catalogue_interaction() noexcept {
    return detail::kPluginActionCatalogueInteraction;
}

} // namespace yuzu::server::capdecls
