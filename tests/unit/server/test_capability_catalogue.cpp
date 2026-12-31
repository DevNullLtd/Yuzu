/**
 * test_capability_catalogue.cpp — PR1.9's cross-cutting invariant gate over
 * the WHOLE capability catalogue: the independently-authored sources
 * (the per-plugin-group `capability_decls/plugin_action_catalogue_*.hpp`
 * fragments plus the core-owned `capability_decls/core_dispatch_capabilities
 * .hpp`) composed into one `CommandCapabilityRegistry`, exactly as a real
 * dispatch chokepoint eventually will.
 *
 * Nobody who authors a single fragment can see the others, so nobody is
 * positioned to catch a row that under-declares risk for its operation, uses
 * a securable or operation that was never seeded, calls itself Destructive
 * without being Irreversible, or falsely claims `system_reserved`. This file
 * is where those checks live.
 *
 * Pure — no Postgres, no sleeps, no spawns, no clock. Every fragment is a
 * `constexpr` array over static storage; `CommandCapabilityRegistry` is a
 * plain composing view.
 */

#include "capability_decls/core_dispatch_capabilities.hpp"
#include "capability_decls/plugin_action_catalogue_a.hpp"
#include "capability_decls/plugin_action_catalogue_b.hpp"
#include "capability_decls/plugin_action_catalogue_c.hpp"
#include "capability_decls/plugin_action_catalogue_content_dist.hpp"
#include "capability_decls/plugin_action_catalogue_d.hpp"
#include "capability_decls/plugin_action_catalogue_disk_actions.hpp"
#include "capability_decls/plugin_action_catalogue_filesystem_posture.hpp"
#include "capability_decls/plugin_action_catalogue_power_health.hpp"
#include "capability_decls/plugin_action_catalogue_autoruns.hpp"
#include "capability_decls/plugin_action_catalogue_app_usage.hpp"
#include "capability_decls/plugin_action_catalogue_execution_artifacts.hpp"
#include "capability_decls/plugin_action_catalogue_windows_optional_features.hpp"
#include "capability_decls/plugin_action_catalogue_peripherals.hpp"
#include "capability_decls/plugin_action_catalogue_san_inventory.hpp"
#include "capability_decls/plugin_action_catalogue_imprint.hpp"
#include "capability_decls/plugin_action_catalogue_printing.hpp"
#include "capability_decls/plugin_action_catalogue_browser_policy.hpp"
#include "capability_decls/plugin_action_catalogue_update_source_trust.hpp"
#include "capability_decls/plugin_action_catalogue_app_control.hpp"
#include "capability_decls/plugin_action_catalogue_firmware_posture.hpp"
#include "capability_decls/plugin_action_catalogue_middleware.hpp"
#include "capability_decls/plugin_action_catalogue_components.hpp"
#include "capability_decls/plugin_action_catalogue_runtimes.hpp"
#include "capability_decls/plugin_action_catalogue_platform_security.hpp"
#include "capability_decls/plugin_action_catalogue_browser_inventory.hpp"
#include "capability_decls/plugin_action_catalogue_local_security_policy.hpp"
#include "capability_decls/plugin_action_catalogue_privacy_permissions.hpp"
#include "capability_decls/plugin_action_catalogue_system_hardening.hpp"
#include "capability_decls/plugin_action_catalogue_pkg_inventory.hpp"
#include "capability_decls/plugin_action_catalogue_mgmt_posture.hpp"
#include "capability_decls/plugin_action_catalogue_shares.hpp"
#include "capability_decls/plugin_action_catalogue_virtualization.hpp"
#include "capability_decls/plugin_action_catalogue_remote_access_audit.hpp"
#include "capability_decls/plugin_action_catalogue_process_introspect.hpp"
#include "capability_decls/plugin_action_catalogue_certificates.hpp"
#include "capability_decls/plugin_action_catalogue_files.hpp"
#include "capability_decls/plugin_action_catalogue_interaction.hpp"
#include "approval_continuation.hpp"
#include "command_capability.hpp"
#include "dispatch_destructive_gate.hpp"
#include "forensics_plugin_set.hpp"
#include "live_model.hpp" // the live kind table the pairs below are read from
#include "schedule_arming_check.hpp"
#include "sensitive_instruction_params.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility> // std::pair in kReversibleDestructive
#include <vector>

using namespace yuzu::server;

namespace {

// Mirrors rbac_store.cpp's `seed_defaults()` `types[]` (the securable types
// actually seeded into `rbac.db`) — this test file may not include or edit
// rbac_store.cpp (it is a .cpp with a live SQLite dependency, not a header,
// and this package's boundaries forbid editing it regardless), so the list
// is reproduced read-only here. If `types[]` ever changes, this mirror needs
// updating too — that is the intended failure mode: a securable this
// catalogue references but rbac_store.cpp stops seeding should fail loudly,
// not silently pass.
constexpr std::array<std::string_view, 30> kSeededSecurableTypes{{
    "Infrastructure",
    "UserManagement",
    "InstructionDefinition",
    "InstructionSet",
    "Execution",
    "Schedule",
    "Approval",
    "Tag",
    "AuditLog",
    "Response",
    "ManagementGroup",
    "ApiToken",
    "Security",
    "Policy",
    "DeviceToken",
    "SoftwareDeployment",
    "License",
    "FileRetrieval",
    "GuaranteedState",
    "Inventory",
    "AccessReview",
    "SoftwareLicensing",
    "EnginePrincipal", // #4030 Gate 8 fix: was missing (pre-existing gap,
                       // predates #4030 -- already flagged by #4029's own
                       // Gate 8 pass on its own worktree; closed here since
                       // this file is already being touched for "Workflow"
                       // below).
    "PluginConfig",
    "PluginSecret",
    "UploadGrant",
    "PowerManagement",
    "Workflow", // #4030: this PR's own new securable (rbac_store.cpp) --
                // this mirror was the third of three hand-maintained
                // copies (rbac_store.cpp's types[], mcp_server.cpp's
                // kRbacSecurables[], and this one) and was the one left
                // stale (cpp-expert, Gate 3).
    "Forensics",
    "Decommission",
}};

// Mirrors rbac_store.cpp's `seed_defaults()` `ops[]` — the full seven-value
// `authz::Operation` vocabulary that store seeds grants over.
constexpr std::array<std::string_view, 7> kSeededOperations{{
    "Read", "Write", "Execute", "Delete", "Approve", "Push", "Attest",
}};

[[nodiscard]] bool is_seeded_securable(std::string_view securable) noexcept {
    return std::find(kSeededSecurableTypes.begin(), kSeededSecurableTypes.end(), securable) !=
           kSeededSecurableTypes.end();
}

[[nodiscard]] bool is_seeded_operation(authz::Operation op) noexcept {
    const auto name = authz::to_string(op);
    return std::find(kSeededOperations.begin(), kSeededOperations.end(), name) !=
           kSeededOperations.end();
}

/// One entry per span this test composes, paired with a human label for
/// failure messages and whether the span is the core (system-reserved)
/// source — everything else is the two-way `system_reserved` boundary this
/// file enforces.
struct LabeledSpan {
    std::string_view label;
    std::span<const CommandCapability> rows;
    bool is_core;
};

[[nodiscard]] std::vector<LabeledSpan> all_labeled_sources() {
    return {
        {"content_dist", capdecls::plugin_action_catalogue_content_dist(), false},
        {"a", capdecls::plugin_action_catalogue_a(), false},
        {"b", capdecls::plugin_action_catalogue_b(), false},
        {"c", capdecls::plugin_action_catalogue_c(), false},
        {"d", capdecls::plugin_action_catalogue_d(), false},
        {"disk_actions", capdecls::plugin_action_catalogue_disk_actions(), false},
        {"filesystem_posture", capdecls::plugin_action_catalogue_filesystem_posture(), false},
        {"power_health", capdecls::plugin_action_catalogue_power_health(), false},
        {"autoruns", capdecls::plugin_action_catalogue_autoruns(), false},
        {"app_usage", capdecls::plugin_action_catalogue_app_usage(), false},
        {"execution_artifacts", capdecls::plugin_action_catalogue_execution_artifacts(), false},
        {"windows_optional_features", capdecls::plugin_action_catalogue_windows_optional_features(), false},
        {"peripherals", capdecls::plugin_action_catalogue_peripherals(), false},
        {"san_inventory", capdecls::plugin_action_catalogue_san_inventory(), false},
        {"imprint", capdecls::plugin_action_catalogue_imprint(), false},
        {"printing", capdecls::plugin_action_catalogue_printing(), false},
        {"browser_policy", capdecls::plugin_action_catalogue_browser_policy(), false},
        {"update_source_trust", capdecls::plugin_action_catalogue_update_source_trust(), false},
        {"app_control", capdecls::plugin_action_catalogue_app_control(), false},
        {"firmware_posture", capdecls::plugin_action_catalogue_firmware_posture(), false},
        {"components", capdecls::plugin_action_catalogue_components(), false},
        {"runtimes", capdecls::plugin_action_catalogue_runtimes(), false},
        {"platform_security", capdecls::plugin_action_catalogue_platform_security(), false},
        {"browser_inventory", capdecls::plugin_action_catalogue_browser_inventory(), false},
        {"local_security_policy", capdecls::plugin_action_catalogue_local_security_policy(), false},
        {"privacy_permissions", capdecls::plugin_action_catalogue_privacy_permissions(), false},
        {"system_hardening", capdecls::plugin_action_catalogue_system_hardening(), false},
        {"pkg_inventory", capdecls::plugin_action_catalogue_pkg_inventory(), false},
        {"mgmt_posture", capdecls::plugin_action_catalogue_mgmt_posture(), false},
        {"shares", capdecls::plugin_action_catalogue_shares(), false},
        {"remote_access_audit", capdecls::plugin_action_catalogue_remote_access_audit(), false},
        {"process_introspect", capdecls::plugin_action_catalogue_process_introspect(), false},
        {"files", capdecls::plugin_action_catalogue_files(), false},
        {"interaction", capdecls::plugin_action_catalogue_interaction(), false},
        {"middleware", capdecls::plugin_action_catalogue_middleware(), false},
        {"virtualization", capdecls::plugin_action_catalogue_virtualization(), false},
        {"certificates", capdecls::plugin_action_catalogue_certificates(), false},
        {"core", capdecls::core_dispatch_capabilities(), true},
    };
}

[[nodiscard]] CommandCapabilityRegistry build_registry(const std::vector<LabeledSpan>& sources) {
    // CommandCapabilityRegistry's constructor only accepts a brace-enclosed
    // std::initializer_list (see command_capability.hpp), so this can't be
    // built from the vector programmatically — it mirrors all_labeled_sources()
    // literally, thirty-five sources exactly as a live composition site would use.
    return CommandCapabilityRegistry{
        capdecls::plugin_action_catalogue_content_dist(),
        capdecls::plugin_action_catalogue_a(),
        capdecls::plugin_action_catalogue_b(),
        capdecls::plugin_action_catalogue_c(),
        capdecls::plugin_action_catalogue_d(),
        capdecls::plugin_action_catalogue_disk_actions(),
        capdecls::plugin_action_catalogue_filesystem_posture(),
        capdecls::plugin_action_catalogue_power_health(),
        capdecls::plugin_action_catalogue_autoruns(),
        capdecls::plugin_action_catalogue_app_usage(),
        capdecls::plugin_action_catalogue_execution_artifacts(),
        capdecls::plugin_action_catalogue_windows_optional_features(),
        capdecls::plugin_action_catalogue_peripherals(),
        capdecls::plugin_action_catalogue_san_inventory(),
        capdecls::plugin_action_catalogue_imprint(),
        capdecls::plugin_action_catalogue_printing(),
        capdecls::plugin_action_catalogue_browser_policy(),
        capdecls::plugin_action_catalogue_update_source_trust(),
        capdecls::plugin_action_catalogue_app_control(),
        capdecls::plugin_action_catalogue_firmware_posture(),
        capdecls::plugin_action_catalogue_components(),
        capdecls::plugin_action_catalogue_runtimes(),
        capdecls::plugin_action_catalogue_platform_security(),
        capdecls::plugin_action_catalogue_browser_inventory(),
        capdecls::plugin_action_catalogue_local_security_policy(),
        capdecls::plugin_action_catalogue_privacy_permissions(),
        capdecls::plugin_action_catalogue_system_hardening(),
        capdecls::plugin_action_catalogue_pkg_inventory(),
        capdecls::plugin_action_catalogue_mgmt_posture(),
        capdecls::plugin_action_catalogue_shares(),
        capdecls::plugin_action_catalogue_remote_access_audit(),
        capdecls::plugin_action_catalogue_process_introspect(),
        capdecls::plugin_action_catalogue_files(),
        capdecls::plugin_action_catalogue_interaction(),
        capdecls::plugin_action_catalogue_middleware(),
        capdecls::plugin_action_catalogue_virtualization(),
        capdecls::plugin_action_catalogue_certificates(),
        capdecls::core_dispatch_capabilities(),
    };
}

} // namespace

TEST_CASE("capability catalogue: every row's risk_tier is at or above its operation's floor",
          "[server][dispatch][capability]") {
    for (const auto& source : all_labeled_sources()) {
        for (const auto& row : source.rows) {
            INFO("source=" << source.label << " plugin=" << row.plugin
                            << " action=" << row.action);
            CHECK(static_cast<uint8_t>(row.risk_tier) >=
                  static_cast<uint8_t>(authz::min_risk_tier_for(row.operation)));
        }
    }
}

TEST_CASE("capability catalogue: every securable and operation is one rbac_store.cpp actually "
          "seeds",
          "[server][dispatch][capability]") {
    for (const auto& source : all_labeled_sources()) {
        for (const auto& row : source.rows) {
            INFO("source=" << source.label << " plugin=" << row.plugin
                            << " action=" << row.action << " securable=" << row.securable);
            CHECK(is_seeded_securable(row.securable));
            CHECK(is_seeded_operation(row.operation));
        }
    }
}

/// Destructive rows that are deliberately `Reversible`, with the reason. Every
/// other Destructive row must be `Irreversible`.
///
/// `command_capability.hpp:42-46` is explicit that mutability reflects "the
/// actual device-side effect, never inferred from `DispatchClass` alone", so
/// Destructive+Reversible is a legal combination rather than a contradiction —
/// but until Wave 6 every shipped Destructive row happened to be Irreversible,
/// and this case asserted that coincidence as a universal. It is kept as an
/// explicit allowlist so a NEW Destructive+Reversible row still fails loudly
/// and has to be justified here, which is the property the original assertion
/// was really providing.
constexpr std::array<std::pair<std::string_view, std::string_view>, 2> kReversibleDestructive{{
    {"power_health.set_power_plan",
     "switching the active Windows power scheme is undone by setting the previous scheme back; "
     "the action captures and emits previous_guid precisely so the operator can. It is "
     "Destructive (not Mutating) because it must inherit the destructive-targeting gate — "
     "explicit device IDs, no unapproved broadcast — not because the effect is unrecoverable."},
    {"firewall.quarantine",
     "undo of the rules and the enable state on all three legs: release restores the captured "
     "Windows profile policy and re-enables every rule quarantine disabled, deletes the nft "
     "table / iptables chain, and empties the pf anchor and releases its enable token. The "
     "macOS state flush at apply time is one-way (connections are not restored). Destructive "
     "only for the destructive-targeting gate."},
}};
// `printing.clear_queue` is deliberately NOT allowlisted here: it is
// Destructive+Irreversible. Cancelling a job has no compensating Yuzu
// dispatch (`command_capability.hpp`:42-46's "undone by a subsequent
// dispatch of the same or a compensating action" contract) — a human
// re-printing the document from their own application is real-world
// recoverability, not a `printing.*` action, unlike `set_power_plan`'s
// genuine second-dispatch undo above.

TEST_CASE("capability catalogue: every Destructive row is Irreversible unless explicitly "
          "allowlisted",
          "[server][dispatch][capability]") {
    for (const auto& source : all_labeled_sources()) {
        for (const auto& row : source.rows) {
            if (row.dispatch_class != DispatchClass::Destructive)
                continue;
            INFO("source=" << source.label << " plugin=" << row.plugin
                            << " action=" << row.action);
            const std::string pair = std::string{row.plugin} + "." + std::string{row.action};
            const bool allowlisted =
                std::find_if(kReversibleDestructive.begin(), kReversibleDestructive.end(),
                             [&](const auto& e) { return e.first == pair; }) !=
                kReversibleDestructive.end();
            if (allowlisted) {
                // The allowlist exists for Reversible rows; an allowlisted row that
                // is Irreversible means the entry is stale and should be removed.
                CHECK(row.mutability == Mutability::Reversible);
                continue;
            }
            CHECK(row.mutability == Mutability::Irreversible);
        }
    }
}

/// Exact-row pin for `system_hardening.posture` (Wave 8), the first of its fragment's two rows.
/// `Security`, the antivirus/bitlocker/firewall/autoruns class: a security-control posture read, not an inventory one.
TEST_CASE("capability catalogue: system_hardening.posture pins its exact classification",
          "[server][dispatch][capability]") {
    const auto rows = capdecls::plugin_action_catalogue_system_hardening();
    REQUIRE(rows.size() == 2);
    const auto& row = rows[0];
    CHECK(row.plugin == "system_hardening");
    CHECK(row.action == "posture");
    CHECK(row.dispatch_class == DispatchClass::ReadOnly);
    CHECK(row.mutability == Mutability::None);
    CHECK(row.securable == "Security");
    CHECK(row.operation == authz::Operation::Read);
    CHECK(row.risk_tier == authz::RiskTier::Low);
    CHECK_FALSE(row.system_reserved);
    CHECK(row.execute_gate == ExecuteGate::None);
}

/// Exact-row pin for the four `firewall` containment actions (PRQ.1). Literals, not derived
/// from the fragment, so a change to any of the seven classification fields fails here; the
/// allowlist above and the Destructive-count tests pin only the Reversible class of
/// `quarantine` and an aggregate. Checked on the fragment AND as the composed registry
/// classifies it. `quarantine` is the one Destructive row (explicit targets, no broadcast);
/// `release` and `quarantine_allow` mutate and are each other's undo; `quarantine_status`
/// only reads and carries no execute gate.
TEST_CASE("capability catalogue: firewall containment rows pin their exact classification",
          "[server][dispatch][capability]") {
    struct Expect {
        std::string_view action;
        DispatchClass dispatch_class;
        Mutability mutability;
        authz::Operation operation;
        authz::RiskTier risk_tier;
        ExecuteGate execute_gate;
    };
    const Expect expected[] = {
        {"quarantine", DispatchClass::Destructive, Mutability::Reversible,
         authz::Operation::Execute, authz::RiskTier::Critical, ExecuteGate::AdminOrApproval},
        {"release", DispatchClass::Mutating, Mutability::Reversible, authz::Operation::Execute,
         authz::RiskTier::High, ExecuteGate::AdminOrApproval},
        {"quarantine_allow", DispatchClass::Mutating, Mutability::Reversible,
         authz::Operation::Execute, authz::RiskTier::High, ExecuteGate::AdminOrApproval},
        {"quarantine_status", DispatchClass::ReadOnly, Mutability::None, authz::Operation::Read,
         authz::RiskTier::Low, ExecuteGate::None},
    };
    const auto check_row = [](const CommandCapability& r, const Expect& e) {
        CHECK(r.plugin == "firewall");
        CHECK(r.action == e.action);
        CHECK(r.dispatch_class == e.dispatch_class);
        CHECK(r.mutability == e.mutability);
        CHECK(r.securable == "Security");
        CHECK(r.operation == e.operation);
        CHECK(r.risk_tier == e.risk_tier);
        CHECK_FALSE(r.system_reserved);
        CHECK(r.execute_gate == e.execute_gate);
    };

    const auto rows = capdecls::plugin_action_catalogue_c();
    auto registry = build_registry(all_labeled_sources());
    for (const auto& e : expected) {
        INFO("action=" << e.action);
        const auto it = std::find_if(rows.begin(), rows.end(), [&](const CommandCapability& r) {
            return r.plugin == "firewall" && r.action == e.action;
        });
        REQUIRE(it != rows.end());
        check_row(*it, e);
        const auto classified = registry.classify("firewall", e.action);
        REQUIRE(classified.has_value());
        check_row(*classified, e);
    }
    // the fragment's firewall rows are exactly `state`, `rules` and these four: a fifth action
    // lands with its own classification decision, not by default
    CHECK(std::count_if(rows.begin(), rows.end(),
                        [](const CommandCapability& r) { return r.plugin == "firewall"; }) == 6);
}

/// Exact-row pin for `autoruns` (P15 Arbiter action). Both its actions are
/// ReadOnly/None with no Destructive row to protect via the allowlist above,
/// so this pins their classification directly, the same way
/// `kReversibleDestructive` protects `power_health.set_power_plan`'s fields
/// from a silent future change.
TEST_CASE("capability catalogue: autoruns.list and autoruns.catalog pin their exact "
          "classification",
          "[server][dispatch][capability]") {
    const auto rows = capdecls::plugin_action_catalogue_autoruns();
    for (const auto action : {"list", "catalog"}) {
        const auto it =
            std::find_if(rows.begin(), rows.end(), [&](const auto& r) { return r.action == action; });
        REQUIRE(it != rows.end());
        CHECK(it->dispatch_class == DispatchClass::ReadOnly);
        CHECK(it->mutability == Mutability::None);
        CHECK(it->securable == "Security");
        CHECK(it->operation == authz::Operation::Read);
        CHECK(it->execute_gate == ExecuteGate::None);
    }
}

/// Exact-row pin for `app_control` (Wave 8): both read-only posture actions, so a silent
/// reclassification (e.g. ReadOnly -> Mutating) fails here rather than passing the generic gates.
TEST_CASE("capability catalogue: app_control.wdac_policy and app_control.applocker_policy pin "
          "their exact classification",
          "[server][dispatch][capability]") {
    const auto rows = capdecls::plugin_action_catalogue_app_control();
    for (const auto action : {"wdac_policy", "applocker_policy"}) {
        const auto it = std::find_if(rows.begin(), rows.end(),
                                     [&](const auto& r) { return r.action == action; });
        REQUIRE(it != rows.end());
        CHECK(it->dispatch_class == DispatchClass::ReadOnly);
        CHECK(it->mutability == Mutability::None);
        CHECK(it->securable == "Security");
        CHECK(it->operation == authz::Operation::Read);
        CHECK(it->risk_tier == authz::RiskTier::Low);
        CHECK_FALSE(it->system_reserved);
        CHECK(it->execute_gate == ExecuteGate::None);
    }
}

/// The premise of serving a live kind over REST and MCP: the chokepoint decides the caller's
/// grant on the pair's OWN securable, and "no behaviour change for a role that can already run
/// commands" holds only while every served pair is a read with no mutation and no execute gate.
/// Every row of the live kind table (all 22 kinds, plus the process_tree secondary dispatch) is
/// pinned to ReadOnly / Mutability::None / ExecuteGate::None / low risk, on an expected securable.
TEST_CASE("capability catalogue: every live-read pair is ReadOnly, Mutability::None, ExecuteGate::None and "
          "on its recorded securable",
          "[server][dispatch][capability][live]") {
    // The pairs the SERVICE-TOKEN CEILING reads come from `live::kind_grant_pairs` (live_model.cpp),
    // not from this catalogue. This test is what keeps the two one fact: every table kind's pair is
    // the catalogue row of the (plugin, action) the kind dispatches, on the same securable and
    // operation, and process_tree's second pair is the connections kind's. A hand-kept securable
    // that drifted would check the ceiling against the wrong pair and fail open without a sound.
    const auto tokens = yuzu::server::live::dashboard_kind_tokens();
    CHECK(tokens.size() == 22);
    auto registry = build_registry(all_labeled_sources());
    const auto check_pair = [&](std::string_view plugin, std::string_view action,
                                const yuzu::server::live::LiveGrantPair& pair) {
        INFO(plugin << "/" << action);
        const auto row = registry.classify(plugin, action);
        REQUIRE(row.has_value());
        // classify() folds case, but the live route compares the dispatch record's plugin and
        // action exactly: a kind spelled in another case must fail here, not never render.
        CHECK(row->plugin == plugin);
        CHECK(row->action == action);
        CHECK(row->dispatch_class == DispatchClass::ReadOnly);
        CHECK(row->mutability == Mutability::None);
        CHECK(row->execute_gate == ExecuteGate::None);
        CHECK(row->operation == authz::Operation::Read);
        CHECK(pair.operation == "Read");
        CHECK(row->risk_tier == authz::RiskTier::Low);
        CHECK_FALSE(row->system_reserved);
        CHECK(row->securable == pair.securable);
    };
    for (const auto& token : tokens) {
        const auto lk = yuzu::server::live::resolve_dashboard_kind(token);
        REQUIRE(lk);
        INFO(token);
        const auto pairs = yuzu::server::live::kind_grant_pairs(token);
        REQUIRE_FALSE(pairs.empty());
        check_pair(lk->plugin, lk->action, pairs[0]);
        if (!lk->plugin2.empty()) {
            // process_tree's secondary dispatch is a pair of its own.
            REQUIRE(pairs.size() == 2);
            check_pair(lk->plugin2, lk->action2, pairs[1]);
        } else {
            CHECK(pairs.size() == 1);
        }
    }
    // The securables themselves, spelled out: a change here is a security decision (the ceiling and
    // the grant the dispatch chokepoint decides both move with it).
    const std::vector<std::pair<std::string, std::string>> expected_securable{
        {"uptime", "Inventory"},          {"processes", "Inventory"},
        {"process_tree", "Inventory"},    {"services", "Infrastructure"},
        {"users", "UserManagement"},      {"netconfig", "Infrastructure"},
        {"arp", "Infrastructure"},        {"dns_cache", "Infrastructure"},
        {"listening", "Infrastructure"},  {"connections", "Infrastructure"},
        {"capture_sources", "Infrastructure"}, {"disk", "Inventory"},
        {"hw_disks", "Inventory"},        {"hw_memory", "Inventory"},
        {"hw_processors", "Inventory"},   {"hw_drivers", "Inventory"},
        {"battery", "Inventory"},         {"thermal", "Inventory"},
        {"smart", "Inventory"},           {"volumes", "Inventory"},
        {"adapters", "Infrastructure"},   {"wifi", "Infrastructure"}};
    CHECK(expected_securable.size() == tokens.size());
    for (const auto& [token, securable] : expected_securable) {
        INFO(token);
        const auto pairs = yuzu::server::live::kind_grant_pairs(token);
        REQUIRE_FALSE(pairs.empty());
        CHECK(pairs[0].securable == securable);
    }
    // process_tree's second pair is the connections kind's own pair, which is its catalogue row.
    const auto conns = yuzu::server::live::kind_grant_pairs("connections");
    const auto tree = yuzu::server::live::kind_grant_pairs("process_tree");
    REQUIRE(conns.size() == 1);
    REQUIRE(tree.size() == 2);
    CHECK(tree[1] == conns[0]);
    check_pair("network_diag", "connections", conns[0]);
}

TEST_CASE("capability catalogue: system_reserved is true only for core_dispatch_capabilities.hpp "
          "rows",
          "[server][dispatch][capability]") {
    for (const auto& source : all_labeled_sources()) {
        for (const auto& row : source.rows) {
            INFO("source=" << source.label << " plugin=" << row.plugin
                            << " action=" << row.action);
            CHECK(row.system_reserved == source.is_core);
        }
    }
}

/// Exact-row pin for `update_source_trust.sources` (Wave 10 PR10.1-d). The
/// action is a read-only supply-chain-POSTURE fact under `Security`:Read with
/// no execute gate. Pinning it directly means a silent drift to a mutating
/// class, a different securable, or a gate on a facts-only read fails here.
TEST_CASE("capability catalogue: update_source_trust.sources pins its exact classification",
          "[server][dispatch][capability]") {
    const auto rows = capdecls::plugin_action_catalogue_update_source_trust();
    REQUIRE(rows.size() == 1);
    const auto& row = rows.front();
    CHECK(row.plugin == "update_source_trust");
    CHECK(row.action == "sources");
    CHECK(row.dispatch_class == DispatchClass::ReadOnly);
    CHECK(row.mutability == Mutability::None);
    CHECK(row.securable == "Security");
    CHECK(row.operation == authz::Operation::Read);
    CHECK(row.risk_tier == authz::RiskTier::Low);
    CHECK(row.system_reserved == false);
    CHECK(row.execute_gate == ExecuteGate::None);
}

/// Exact-row pin for `mgmt_posture.posture`. A read-only management-plane fact
/// under `Inventory`:Read with no execute gate. Pinning it directly means a
/// silent drift to a mutating class, a different securable, or a gate on a
/// facts-only read fails here.
TEST_CASE("capability catalogue: mgmt_posture.posture pins its exact classification",
          "[server][dispatch][capability]") {
    const auto rows = capdecls::plugin_action_catalogue_mgmt_posture();
    REQUIRE(rows.size() == 1);
    const auto& row = rows.front();
    CHECK(row.plugin == "mgmt_posture");
    CHECK(row.action == "posture");
    CHECK(row.dispatch_class == DispatchClass::ReadOnly);
    CHECK(row.mutability == Mutability::None);
    CHECK(row.securable == "Inventory");
    CHECK(row.operation == authz::Operation::Read);
    CHECK(row.risk_tier == authz::RiskTier::Low);
    CHECK(row.system_reserved == false);
    CHECK(row.execute_gate == ExecuteGate::None);
}

/// Exact-row pin for `shares.list`. A read-only listing of the shares the host serves (as
/// configured on Linux and macOS, live Server-service state on Windows) under
/// `Infrastructure`:Read with no execute gate. Pinning it directly means a silent drift to a
/// mutating class, a different securable, or a gate on a facts-only read fails here.
TEST_CASE("capability catalogue: shares.list pins its exact classification",
          "[server][dispatch][capability]") {
    const auto rows = capdecls::plugin_action_catalogue_shares();
    REQUIRE(rows.size() == 1);
    const auto& row = rows.front();
    CHECK(row.plugin == "shares");
    CHECK(row.action == "list");
    CHECK(row.dispatch_class == DispatchClass::ReadOnly);
    CHECK(row.mutability == Mutability::None);
    CHECK(row.securable == "Infrastructure");
    CHECK(row.operation == authz::Operation::Read);
    CHECK(row.risk_tier == authz::RiskTier::Low);
    CHECK(row.system_reserved == false);
    CHECK(row.execute_gate == ExecuteGate::None);
}

/// Exact-row pins for the two signed-in-user Windows reads. `printing.printer_connections` is
/// `Inventory`:Read and `network_config.mapped_drives` is `Infrastructure`:Read, both ReadOnly,
/// Low risk, no execute gate and the Ordinary stored-row tier. The generic invariants accept any valid
/// seeded securable, so without this pin a swap to another one would go unnoticed.
TEST_CASE("capability catalogue: printing.printer_connections and network_config.mapped_drives pin "
          "their exact classification",
          "[server][dispatch][capability]") {
    struct Expected {
        std::string_view plugin;
        std::string_view action;
        std::string_view securable;
    };
    constexpr Expected kExpected[] = {
        {"printing", "printer_connections", "Inventory"},
        {"network_config", "mapped_drives", "Infrastructure"},
    };
    const auto registry = build_registry(all_labeled_sources());
    for (const auto& e : kExpected) {
        const auto row = registry.classify(e.plugin, e.action);
        REQUIRE(row.has_value());
        CHECK(row->plugin == e.plugin);
        CHECK(row->action == e.action);
        CHECK(row->dispatch_class == DispatchClass::ReadOnly);
        CHECK(row->mutability == Mutability::None);
        CHECK(row->securable == e.securable);
        CHECK(row->operation == authz::Operation::Read);
        CHECK(row->risk_tier == authz::RiskTier::Low);
        CHECK_FALSE(row->system_reserved);
        CHECK(row->execute_gate == ExecuteGate::None);
        CHECK(row->stored_rows == StoredRowTier::Ordinary);
    }
}

/// Exact-row pin for `virtualization.host`. A read-only device-facts read (VM or not, which
/// hypervisor, container membership) under `Inventory`:Read with no execute gate, checked on the
/// fragment AND as the composed registry classifies it, so neither a fragment edit nor a
/// composition change can drift a facts-only read into a mutating class or behind a gate.
TEST_CASE("capability catalogue: virtualization.host pins its exact classification",
          "[server][dispatch][capability]") {
    const auto rows = capdecls::plugin_action_catalogue_virtualization();
    REQUIRE(rows.size() == 3);
    const auto& row = rows[0];
    CHECK(row.plugin == "virtualization");
    CHECK(row.action == "host");
    CHECK(row.dispatch_class == DispatchClass::ReadOnly);
    CHECK(row.mutability == Mutability::None);
    CHECK(row.securable == "Inventory");
    CHECK(row.operation == authz::Operation::Read);
    CHECK(row.risk_tier == authz::RiskTier::Low);
    CHECK(row.system_reserved == false);
    CHECK(row.execute_gate == ExecuteGate::None);

    const auto registry = build_registry(all_labeled_sources());
    const auto classified = registry.classify("virtualization", "host");
    REQUIRE(classified.has_value());
    CHECK(classified->securable == "Inventory");
    CHECK(classified->execute_gate == ExecuteGate::None);
}

/// Exact-row pin for `virtualization.wsl`. A per-user, read-only list of WSL distributions (the
/// offline arm mounts a logged-off profile's hive through the shared helper), classified exactly
/// like `installed_apps.list_per_user`: `Inventory`:Read behind `AdminOrApproval`, checked on the
/// fragment AND as the composed registry classifies it.
TEST_CASE("capability catalogue: virtualization.wsl pins its exact classification",
          "[server][dispatch][capability]") {
    const auto rows = capdecls::plugin_action_catalogue_virtualization();
    REQUIRE(rows.size() == 3);
    const auto& row = rows[1];
    CHECK(row.plugin == "virtualization");
    CHECK(row.action == "wsl");
    CHECK(row.dispatch_class == DispatchClass::ReadOnly);
    CHECK(row.mutability == Mutability::None);
    CHECK(row.securable == "Inventory");
    CHECK(row.operation == authz::Operation::Read);
    CHECK(row.risk_tier == authz::RiskTier::Low);
    CHECK(row.system_reserved == false);
    CHECK(row.execute_gate == ExecuteGate::AdminOrApproval);

    const auto registry = build_registry(all_labeled_sources());
    const auto classified = registry.classify("virtualization", "wsl");
    REQUIRE(classified.has_value());
    CHECK(classified->securable == "Inventory");
    CHECK(classified->execute_gate == ExecuteGate::AdminOrApproval);
}

/// Exact-row pin for `system_hardening.trace_sessions`: a Windows-only read of the host's ETW
/// session state (allowlisted names, counts for the rest) under `Security`:Read with no execute
/// gate (owner decision 2026-11-28), checked on the fragment AND as the composed registry
/// classifies it so neither a fragment edit nor a composition change can move it silently.
TEST_CASE("capability catalogue: system_hardening.trace_sessions pins its exact classification",
          "[server][dispatch][capability]") {
    const auto rows = capdecls::plugin_action_catalogue_system_hardening();
    REQUIRE(rows.size() == 2);
    const auto& row = rows[1];
    CHECK(row.plugin == "system_hardening");
    CHECK(row.action == "trace_sessions");
    CHECK(row.dispatch_class == DispatchClass::ReadOnly);
    CHECK(row.mutability == Mutability::None);
    CHECK(row.securable == "Security");
    CHECK(row.operation == authz::Operation::Read);
    CHECK(row.risk_tier == authz::RiskTier::Low);
    CHECK(row.system_reserved == false);
    CHECK(row.execute_gate == ExecuteGate::None);

    const auto registry = build_registry(all_labeled_sources());
    const auto classified = registry.classify("system_hardening", "trace_sessions");
    REQUIRE(classified.has_value());
    CHECK(classified->securable == "Security");
    CHECK(classified->execute_gate == ExecuteGate::None);
}

/// Exact-row pin for `virtualization.runtime_posture`. Linux-only container-runtime posture read
/// (an opt-in, operator-provided read-only socket; four fixed GET requests) under `Security`:Read
/// like `system_hardening`, no execute gate (owner decision 2026-11-08), checked on the fragment
/// AND as the composed registry classifies it so neither a fragment edit nor a composition change
/// can move it to a broader reader set or behind a gate silently.
TEST_CASE("capability catalogue: virtualization.runtime_posture pins its exact classification",
          "[server][dispatch][capability]") {
    const auto rows = capdecls::plugin_action_catalogue_virtualization();
    REQUIRE(rows.size() == 3);
    const auto& row = rows[2];
    CHECK(row.plugin == "virtualization");
    CHECK(row.action == "runtime_posture");
    CHECK(row.dispatch_class == DispatchClass::ReadOnly);
    CHECK(row.mutability == Mutability::None);
    CHECK(row.securable == "Security");
    CHECK(row.operation == authz::Operation::Read);
    CHECK(row.risk_tier == authz::RiskTier::Low);
    CHECK(row.system_reserved == false);
    CHECK(row.execute_gate == ExecuteGate::None);

    const auto registry = build_registry(all_labeled_sources());
    const auto classified = registry.classify("virtualization", "runtime_posture");
    REQUIRE(classified.has_value());
    CHECK(classified->securable == "Security");
    CHECK(classified->execute_gate == ExecuteGate::None);
}

/// Exact-row pin for `remote_access_audit.list` (Wave 11, Forensics-class): per-account SSH key
/// fingerprints on one named machine, the same Forensics/AdminOrApproval boundary as
/// privacy_permissions, checked on the fragment AND as the composed registry classifies it, so
/// neither a fragment edit nor a composition change can drift it silently.
TEST_CASE("capability catalogue: remote_access_audit.list pins its exact classification",
          "[server][dispatch][capability]") {
    const auto rows = capdecls::plugin_action_catalogue_remote_access_audit();
    REQUIRE(rows.size() == 1);
    const auto check_row = [](const CommandCapability& r) {
        CHECK(r.plugin == "remote_access_audit");
        CHECK(r.action == "list");
        CHECK(r.dispatch_class == DispatchClass::ReadOnly);
        CHECK(r.mutability == Mutability::None);
        CHECK(r.securable == "Forensics");
        CHECK(r.operation == authz::Operation::Read);
        CHECK(r.risk_tier == authz::RiskTier::High);
        CHECK(r.execute_gate == ExecuteGate::AdminOrApproval);
        CHECK_FALSE(r.system_reserved);
    };
    check_row(rows.front());
    auto registry = build_registry(all_labeled_sources());
    const auto classified = registry.classify("remote_access_audit", "list");
    REQUIRE(classified.has_value());
    check_row(*classified);
}

/// Exact-row pin for `process_introspect.inspect` (Forensics-class): the security posture of one
/// named process on one named machine, the same Forensics/AdminOrApproval boundary as
/// remote_access_audit, checked on the fragment AND as the composed registry classifies it. One
/// row covers every facet at the top tier; data above that contract is a new action, not a facet.
TEST_CASE("capability catalogue: process_introspect.inspect pins its exact classification",
          "[server][dispatch][capability]") {
    const auto rows = capdecls::plugin_action_catalogue_process_introspect();
    REQUIRE(rows.size() == 1);
    const auto check_row = [](const CommandCapability& r) {
        CHECK(r.plugin == "process_introspect");
        CHECK(r.action == "inspect");
        CHECK(r.dispatch_class == DispatchClass::ReadOnly);
        CHECK(r.mutability == Mutability::None);
        CHECK(r.securable == "Forensics");
        CHECK(r.operation == authz::Operation::Read);
        CHECK(r.risk_tier == authz::RiskTier::High);
        CHECK(r.execute_gate == ExecuteGate::AdminOrApproval);
        CHECK_FALSE(r.system_reserved);
    };
    check_row(rows.front());
    auto registry = build_registry(all_labeled_sources());
    const auto classified = registry.classify("process_introspect", "inspect");
    REQUIRE(classified.has_value());
    check_row(*classified);
}

/// Exact-row pin for `processes.inspect`: the listing actions' boundary (Inventory:Read, Low, no
/// execute gate, ordinary stored rows), checked on the fragment AND as the composed registry
/// classifies it. Data above the inspect contract is a new action with its own row, not a facet.
TEST_CASE("capability catalogue: processes.inspect pins its exact classification",
          "[server][dispatch][capability]") {
    const auto check_row = [](const CommandCapability& r) {
        CHECK(r.plugin == "processes");
        CHECK(r.action == "inspect");
        CHECK(r.dispatch_class == DispatchClass::ReadOnly);
        CHECK(r.mutability == Mutability::None);
        CHECK(r.securable == "Inventory");
        CHECK(r.operation == authz::Operation::Read);
        CHECK(r.risk_tier == authz::RiskTier::Low);
        CHECK(r.execute_gate == ExecuteGate::None);
        CHECK(r.stored_rows == StoredRowTier::Ordinary);
        CHECK_FALSE(r.system_reserved);
    };
    std::size_t found = 0;
    for (const auto& r : capdecls::plugin_action_catalogue_b()) {
        if (r.plugin == "processes" && r.action == "inspect") {
            check_row(r);
            ++found;
        }
    }
    CHECK(found == 1);
    auto registry = build_registry(all_labeled_sources());
    const auto classified = registry.classify("processes", "inspect");
    REQUIRE(classified.has_value());
    check_row(*classified);
}

/// Exact-row pin for `app_usage.foreground_switch` (ADR-3020): the one switch of the foreground
/// collector. Mutating and Reversible (the opposite call undoes it), on the single-target
/// `Forensics` securable at `Write`, `Medium` (the floor for a write), behind `AdminOrApproval`
/// (which also keeps a policy from dispatching it). Checked on the fragment AND as the composed
/// registry classifies it. Moving it off the Forensics securable would make it fleet-wide; dropping
/// the gate would let a policy or an unapproved caller start collecting on a device.
TEST_CASE("capability catalogue: app_usage.foreground_switch pins its exact classification",
          "[server][dispatch][capability]") {
    const auto rows = capdecls::plugin_action_catalogue_app_usage();
    REQUIRE(rows.size() == 4);
    const auto check_row = [](const CommandCapability& r) {
        CHECK(r.plugin == "app_usage");
        CHECK(r.action == "foreground_switch");
        CHECK(r.dispatch_class == DispatchClass::Mutating);
        CHECK(r.mutability == Mutability::Reversible);
        CHECK(r.securable == "Forensics");
        CHECK(r.operation == authz::Operation::Write);
        CHECK(r.risk_tier == authz::RiskTier::Medium);
        CHECK(r.execute_gate == ExecuteGate::AdminOrApproval);
        CHECK_FALSE(r.system_reserved);
    };
    const auto it = std::ranges::find_if(
        rows, [](const CommandCapability& r) { return r.action == "foreground_switch"; });
    REQUIRE(it != rows.end());
    check_row(*it);
    auto registry = build_registry(all_labeled_sources());
    const auto classified = registry.classify("app_usage", "foreground_switch");
    REQUIRE(classified.has_value());
    check_row(*classified);
}

/// ADR-3020 D5: the switch is on one explicit device, never a group or the fleet. The row is
/// Mutating, not Destructive, so it is the Forensics securable that puts it under the single-target
/// rule: the first Mutating row there, and the one place that pins it. A route that omits the target,
/// names two, or names a scope is refused by the shared gate. (The schedule path is a separate matter.)
TEST_CASE("capability catalogue: app_usage.foreground_switch requires one explicit target",
          "[server][dispatch][capability]") {
    auto registry = build_registry(all_labeled_sources());
    const auto classified = registry.classify("app_usage", "foreground_switch");
    REQUIRE(classified.has_value());
    CHECK(yuzu::server::requires_explicit_targets(*classified));
    using yuzu::server::DestructiveTargetingVerdict;
    const auto verdict = [&](bool agent_ids, bool scope, std::size_t count) {
        return yuzu::server::evaluate_destructive_targeting(classified, agent_ids, scope, count).verdict;
    };
    CHECK(verdict(true, false, 1) == DestructiveTargetingVerdict::Targeted);
    CHECK(verdict(false, false, 0) == DestructiveTargetingVerdict::RefuseUntargeted);
    CHECK(verdict(true, false, 2) == DestructiveTargetingVerdict::RefuseUntargeted);
    CHECK(verdict(true, true, 1) == DestructiveTargetingVerdict::RefuseUntargeted);
}

/// The schedule path dispatches by scope and never names the device, so a scheduled or queued
/// `foreground_switch` is refused at arming (a definitive denial, not a held answer), whatever the
/// store says; a Forensics read keeps the scheduled-read posture and reaches the store.
TEST_CASE("capability catalogue: a scheduled foreground_switch is refused at arming",
          "[server][dispatch][capability][schedule]") {
    auto registry = build_registry(all_labeled_sources());
    const auto sw = registry.classify("app_usage", "foreground_switch");
    const auto rd = registry.classify("app_usage", "foreground");
    REQUIRE(sw.has_value());
    REQUIRE(rd.has_value());
    CHECK(yuzu::server::forensics_write_names_one_device(*sw));
    CHECK_FALSE(yuzu::server::forensics_write_names_one_device(*rd));
    const auto armed = yuzu::server::schedule_arming_permitted(registry, nullptr, "alice", "app_usage",
                                                               "foreground_switch", {{"state", "on"}});
    REQUIRE(armed.has_value()); // a denial, never "unavailable: held and tried again"
    CHECK_FALSE(*armed);
    const auto read = yuzu::server::schedule_arming_permitted(registry, nullptr, "alice", "app_usage",
                                                              "foreground", {});
    CHECK_FALSE(read.has_value()); // the read reaches the store, which is absent here: held
}

/// Exact-row pin for the `files` rows. `search` and `package_files`: dispatched under the existing
/// `FileRetrieval` securable with AdminOrApproval (NOT the single-target Forensics securable, so a
/// search stays launchable at a group or the fleet), High risk, and ordinary stored rows. The
/// generic invariants accept ANY seeded securable and ANY stored-row tier, so without this pin a
/// silent re-typing or a changed tier ships green. The two rows differ in the continuation
/// parameter only: `package_files` declares none, so each of its calls is approved on its own.
/// Checked on the fragment AND as the composed registry classifies it. One row covers each action
/// at the top tier; contents or a hash would be a new action.
TEST_CASE("capability catalogue: the files rows pin their exact classification",
          "[server][dispatch][capability]") {
    const auto rows = capdecls::plugin_action_catalogue_files();
    REQUIRE(rows.size() == 18);
    const auto check_row = [](const CommandCapability& r, std::string_view action,
                              std::string_view continuation) {
        CHECK(r.plugin == "files");
        CHECK(r.action == action);
        CHECK(r.dispatch_class == DispatchClass::ReadOnly);
        CHECK(r.mutability == Mutability::None);
        CHECK(r.securable == "FileRetrieval");
        CHECK(r.securable != kForensicsSecurable);
        CHECK(r.operation == authz::Operation::Read);
        CHECK(r.risk_tier == authz::RiskTier::High);
        CHECK(r.execute_gate == ExecuteGate::AdminOrApproval);
        CHECK(r.stored_rows == StoredRowTier::Ordinary);
        // The resume parameter that lets ONE approval cover every slice of a search.
        CHECK(r.continuation_param == continuation);
        CHECK(approval_continuation::covered_param(r) == continuation);
        CHECK_FALSE(r.system_reserved);
    };
    auto registry = build_registry(all_labeled_sources());
    const std::array<std::pair<std::string_view, std::string_view>, 2> expected{
        {{"search", "cursor"}, {"package_files", ""}}};
    for (std::size_t i = 0; i < expected.size(); ++i) {
        const auto [action, continuation] = expected[i];
        INFO("action=" << action);
        check_row(rows[i], action, continuation);
        const auto classified = registry.classify("files", action);
        REQUIRE(classified.has_value());
        check_row(*classified, action, continuation);
    }
    // The actions on one path: the same securable and tier; the ones that create, change or hash a
    // set of files wait for an administrator or an approval.
    const std::array<std::string_view, 8> gated{"create_temp", "create_temp_dir", "find_by_hash",
                                                "search_dir",  "replace",         "write_content",
                                                "append",      "delete_lines"};
    for (std::size_t i = expected.size(); i < rows.size(); ++i) {
        const auto& r = rows[i];
        INFO("action=" << r.action);
        CHECK(r.plugin == "files");
        CHECK(r.securable == "FileRetrieval");
        CHECK(r.stored_rows == StoredRowTier::Ordinary);
        const bool walks = r.action == "find_by_hash" || r.action == "search_dir";
        CHECK(r.continuation_param == (walks ? "cursor" : ""));
        CHECK(approval_continuation::covered_param(r) == (walks ? "cursor" : ""));
        CHECK((r.execute_gate == ExecuteGate::AdminOrApproval) ==
              (std::ranges::find(gated, r.action) != gated.end()));
    }
}

/// Exact-row pin for the certificates rows: every one is on the existing `Security` securable at
/// its own gate and every one carries the Forensics read flag, because the tier is per plugin. `discover`
/// is an ordinary `Security:Read` row and declares no continuation parameter (its sealed
/// cursor is the agent's, never retained by the server). `scan` is a read at Medium risk gated
/// AdminOrApproval (it opens files nobody named) and declares no continuation parameter either: a spent
/// ticket covers one dispatch, a resumed slice is another. `walk` reads every local disk after those places, is
/// gated AdminOrApproval at High risk, and is the one certificates row that declares `cursor` as its continuation
/// parameter: one approval covers the slices of one walk.
/// The generic invariants accept ANY stored-row tier, so without this pin a dropped flag on one
/// row would only surface as a boot refusal.
TEST_CASE("capability catalogue: the certificates rows pin their exact classification and tier",
          "[server][dispatch][capability][forensics]") {
    const auto rows = capdecls::plugin_action_catalogue_certificates();
    REQUIRE(rows.size() == 5);
    const auto check_row = [](const CommandCapability& r, std::string_view action, DispatchClass dc,
                              Mutability m, authz::Operation op, authz::RiskTier risk,
                              ExecuteGate gate, std::string_view continuation = {}) {
        INFO("action=" << action);
        CHECK(r.plugin == "certificates");
        CHECK(r.action == action);
        CHECK(r.dispatch_class == dc);
        CHECK(r.mutability == m);
        CHECK(r.securable == "Security");
        CHECK(r.operation == op);
        CHECK(r.risk_tier == risk);
        CHECK(r.execute_gate == gate);
        CHECK(r.stored_rows == StoredRowTier::ForensicsRead);
        CHECK(r.continuation_param == continuation);
        CHECK_FALSE(r.system_reserved);
    };
    auto registry = build_registry(all_labeled_sources());
    for (const auto& r : rows) {
        const auto classified = registry.classify(r.plugin, r.action);
        REQUIRE(classified.has_value());
        if (r.action == "walk")
            check_row(*classified, r.action, DispatchClass::ReadOnly, Mutability::None, authz::Operation::Read,
                      authz::RiskTier::High, ExecuteGate::AdminOrApproval, "cursor");
        else if (r.action == "discover" || r.action == "protocols")
            check_row(*classified, r.action, DispatchClass::ReadOnly, Mutability::None,
                      authz::Operation::Read, authz::RiskTier::Low, ExecuteGate::None);
        else if (r.action == "scan")
            check_row(*classified, r.action, DispatchClass::ReadOnly, Mutability::None, authz::Operation::Read,
                      authz::RiskTier::Medium, ExecuteGate::AdminOrApproval);
        else
            check_row(*classified, r.action, DispatchClass::Destructive, Mutability::Irreversible,
                      authz::Operation::Delete, authz::RiskTier::High, ExecuteGate::AdminOrApproval);
    }
}

/// Exact-row pins for the `interaction` plugin's seven rows, each in the stored-row tier and none in
/// fragment d; `survey_result` is a read and `survey_cancel` needs Infrastructure Write and no
/// approval (owner decisions). Every row is in the Forensics read tier, because the tier is per
/// plugin and the answers name the
/// account that gave them. The generic invariants accept ANY seeded securable, gate and tier, so
/// without this pin a dropped flag (answers readable at Response:Read) or a re-typed gate ships
/// green. Checked on the fragment AND as the composed registry classifies each row.
TEST_CASE("capability catalogue: the interaction rows pin their exact classification and read tier",
          "[server][dispatch][capability]") {
    struct Expected {
        std::string_view action;
        DispatchClass dispatch_class;
        Mutability mutability;
        authz::Operation operation;
        authz::RiskTier risk_tier;
        ExecuteGate gate;
    };
    constexpr Expected kExpected[] = {
        {"notify", DispatchClass::Mutating, Mutability::Reversible, authz::Operation::Write,
         authz::RiskTier::Medium, ExecuteGate::AdminOrApproval},
        {"message_box", DispatchClass::Mutating, Mutability::Reversible, authz::Operation::Write,
         authz::RiskTier::Medium, ExecuteGate::AdminOrApproval},
        {"input", DispatchClass::Mutating, Mutability::Reversible, authz::Operation::Write,
         authz::RiskTier::Medium, ExecuteGate::AdminOrApproval},
        {"survey", DispatchClass::Mutating, Mutability::Reversible, authz::Operation::Write,
         authz::RiskTier::Medium, ExecuteGate::AdminOrApproval},
        {"set_dnd", DispatchClass::Mutating, Mutability::Reversible, authz::Operation::Write,
         authz::RiskTier::Medium, ExecuteGate::AdminOrApproval},
        {"survey_result", DispatchClass::ReadOnly, Mutability::None, authz::Operation::Read,
         authz::RiskTier::Medium, ExecuteGate::None},
        {"survey_cancel", DispatchClass::Mutating, Mutability::Irreversible,
         authz::Operation::Write, authz::RiskTier::Medium, ExecuteGate::None},
    };

    const auto rows = capdecls::plugin_action_catalogue_interaction();
    REQUIRE(rows.size() == std::size(kExpected));
    const auto registry = build_registry(all_labeled_sources());
    const auto check_row = [](const CommandCapability& r, const Expected& e) {
        CHECK(r.plugin == "interaction");
        CHECK(r.action == e.action);
        CHECK(r.dispatch_class == e.dispatch_class);
        CHECK(r.mutability == e.mutability);
        // Dispatch stays on Infrastructure, never the single-target Forensics securable, so a
        // dialog or a survey stays launchable at a group or the fleet.
        CHECK(r.securable == "Infrastructure");
        CHECK(r.securable != kForensicsSecurable);
        CHECK(r.operation == e.operation);
        CHECK(r.risk_tier == e.risk_tier);
        CHECK(r.execute_gate == e.gate);
        CHECK(r.stored_rows == StoredRowTier::ForensicsRead);
        CHECK_FALSE(r.system_reserved);
    };
    for (std::size_t i = 0; i < rows.size(); ++i) {
        INFO("action=" << kExpected[i].action);
        check_row(rows[i], kExpected[i]);
        const auto classified = registry.classify("interaction", kExpected[i].action);
        REQUIRE(classified.has_value());
        check_row(*classified, kExpected[i]);
    }

    // The tier is per plugin: the registry that composes these rows is sound, and interaction is
    // in the set derived from it.
    CHECK_FALSE(forensics_catalogue_defect(registry).has_value());
    const auto set = derive_forensics_plugin_set(registry);
    REQUIRE(set.has_value());
    CHECK(set->contains("interaction"));

    // Fragment d holds no interaction row: a second copy would be Ambiguous.
    for (const auto& row : capdecls::plugin_action_catalogue_d())
        CHECK(row.plugin != "interaction");
}

/// The continuation declaration is an authority: a row that declares one lets a single approval
/// admit more than one dispatch. It is therefore pinned to exactly the one row that needs it (a new
/// declaring row must be acknowledged HERE), every declaring row must be one `covered_param`
/// actually honours (a read gated None or AdminOrApproval: a declaration on a mutating or
/// AlwaysApproval row would be dead text that reads as a promise), and every declared parameter
/// must be one the server never retains (`kUnretainedInstructionParamKeys`), so a request copy
/// never holds a resume token.
TEST_CASE("capability catalogue: only the files walker actions and certificates.walk declare a continuation "
          "parameter, and every declaring row is one the cover honours and the server never retains",
          "[server][dispatch][capability]") {
    std::size_t declaring = 0;
    for (const auto& source : all_labeled_sources()) {
        for (const auto& row : source.rows) {
            if (row.continuation_param.empty())
                continue;
            ++declaring;
            INFO("source=" << source.label << " plugin=" << row.plugin << " action=" << row.action
                           << " continuation_param=" << row.continuation_param);
            const bool files_walk = row.plugin == "files" && (row.action == "search" ||
                                    row.action == "find_by_hash" || row.action == "search_dir");
            CHECK((files_walk || (row.plugin == "certificates" && row.action == "walk")));
            CHECK(approval_continuation::covered_param(row) == row.continuation_param);
            CHECK(is_unretained_instruction_param_key(row.continuation_param));
            // Never a secret key: a resume token must not make a form mask its field.
            CHECK_FALSE(is_redacted_instruction_param_key(row.continuation_param));
        }
    }
    CHECK(declaring == 4);
}

/// ADR-3011: a row that takes a delivered secret declares `secret_param`, and every such row must
/// carry the approval gate and the PluginSecret escalation on that same parameter. The compile-time
/// sweep already refuses a malformed one; this pins it at run time across every source (so a
/// fragment that skipped the sweep is still caught) and pins the reference consumer.
TEST_CASE("capability catalogue: every row with a secret_param is well formed, and "
          "example.secret_check is the reference consumer",
          "[server][dispatch][capability][dispatch_secrets]") {
    std::size_t declaring = 0;
    for (const auto& source : all_labeled_sources()) {
        for (const auto& row : source.rows) {
            if (row.secret_param.empty())
                continue;
            ++declaring;
            INFO("source=" << source.label << " plugin=" << row.plugin << " action=" << row.action
                           << " secret_param=" << row.secret_param);
            CHECK(secret_row_well_formed(row));
            CHECK((row.execute_gate == ExecuteGate::AdminOrApproval ||
                   row.execute_gate == ExecuteGate::AlwaysApproval));
            CHECK(row.param_escalation_key == row.secret_param);
            CHECK(row.param_escalation_securable == "PluginSecret");
        }
    }
    CHECK(declaring >= 1);

    auto registry = build_registry(all_labeled_sources());
    auto ref = registry.classify("example", "secret_check");
    REQUIRE(ref.has_value());
    CHECK(ref->execute_gate == ExecuteGate::AdminOrApproval);
    CHECK(ref->secret_param == "secret_ref");
    CHECK(ref->dispatch_class == DispatchClass::ReadOnly);
}

/// ADR-3011 D5 for `certificates.scan`: the one keystore password is a delivered secret named by
/// `keystore_secret_ref`. The row keeps its gate, base securable and operation, and a dispatch that names the
/// reference is judged under PluginSecret:Read; one that does not is judged under Security:Read.
TEST_CASE("capability catalogue: certificates.scan takes its keystore password as a delivered secret, and only it and "
          "example.secret_check do",
          "[server][dispatch][capability][dispatch_secrets]") {
    auto registry = build_registry(all_labeled_sources());
    const auto scan = registry.classify("certificates", "scan");
    REQUIRE(scan.has_value());
    CHECK(scan->secret_param == "keystore_secret_ref");
    CHECK(scan->param_escalation_key == "keystore_secret_ref");
    CHECK(scan->param_escalation_securable == "PluginSecret");
    CHECK(scan->execute_gate == ExecuteGate::AdminOrApproval);
    CHECK(scan->securable == "Security");
    CHECK(scan->operation == authz::Operation::Read);
    CHECK(scan->dispatch_class == DispatchClass::ReadOnly);
    CHECK(secret_row_well_formed(*scan));
    using Params = std::unordered_map<std::string, std::string>;
    const Params none, blank{{"keystore_secret_ref", ""}}, other{{"cursor", "x"}}, named{{"keystore_secret_ref", "it_ks"}};
    CHECK(effective_securable(*scan, nullptr) == "Security"); // the parameters are unknown: the row's own securable
    CHECK(effective_securable(*scan, &none) == "Security");
    CHECK(effective_securable(*scan, &blank) == "Security");
    CHECK(effective_securable(*scan, &other) == "Security");
    CHECK(effective_securable(*scan, &named) == "PluginSecret");
    // the other certificates actions take no secret
    for (const char* action : {"discover", "protocols", "walk", "delete"}) {
        const auto row = registry.classify("certificates", action);
        REQUIRE(row.has_value());
        CHECK(row->secret_param.empty());
    }
    // exactly two rows in the catalogue declare a secret parameter
    std::vector<std::string> declaring;
    for (const auto& source : all_labeled_sources())
        for (const auto& row : source.rows)
            if (!row.secret_param.empty())
                declaring.push_back(std::string(row.plugin) + "." + std::string(row.action));
    std::ranges::sort(declaring);
    CHECK(declaring == std::vector<std::string>{"certificates.scan", "example.secret_check"});
}

/// ADR-3011 D5 / the secret-row invariant: a row that takes a delivered secret is judged under
/// `PluginSecret:Read` and nothing else. Synthetic rows, each broken in exactly one way.
TEST_CASE("capability catalogue: secret_row_well_formed pins PluginSecret:Read, the gate and the key",
          "[server][dispatch][capability][dispatch_secrets]") {
    constexpr CommandCapability good{
        .plugin = "synthetic",
        .action = "take_secret",
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "Inventory",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::Medium,
        .system_reserved = false,
        .execute_gate = ExecuteGate::AdminOrApproval,
        .param_escalation_key = "ref",
        .param_escalation_securable = "PluginSecret",
        .secret_param = "ref",
    };
    STATIC_REQUIRE(secret_row_well_formed(good));
    const auto verdict = [&](auto mutate) {
        CommandCapability r = good;
        mutate(r);
        return secret_row_well_formed(r);
    };
    CHECK(verdict([](CommandCapability& r) { r.execute_gate = ExecuteGate::AlwaysApproval; }));
    CHECK_FALSE(verdict([](CommandCapability& r) { r.operation = authz::Operation::Write; }));
    CHECK_FALSE(verdict([](CommandCapability& r) { r.operation = authz::Operation::Execute; }));
    CHECK_FALSE(verdict([](CommandCapability& r) { r.securable = "PluginSecret"; }));
    CHECK_FALSE(verdict([](CommandCapability& r) { r.execute_gate = ExecuteGate::None; }));
    CHECK_FALSE(verdict([](CommandCapability& r) { r.param_escalation_key = "other"; }));
    CHECK_FALSE(verdict([](CommandCapability& r) { r.param_escalation_securable = "Inventory"; }));
    CHECK_FALSE(verdict([](CommandCapability& r) { r.secret_param = {}; }));

    // The dispatch-time copy of a row has its securable REPLACED by the escalation, so the attach
    // step judges it with secret_cap_well_formed: it accepts that copy and still refuses the
    // other defects, while the catalogue-row predicate refuses a base securable of PluginSecret.
    CommandCapability escalated = good;
    escalated.securable = "PluginSecret";
    CHECK(secret_cap_well_formed(escalated));
    CHECK_FALSE(secret_row_well_formed(escalated));
    escalated.operation = authz::Operation::Write;
    CHECK_FALSE(secret_cap_well_formed(escalated));
    escalated.operation = authz::Operation::Read;
    escalated.execute_gate = ExecuteGate::None;
    CHECK_FALSE(secret_cap_well_formed(escalated));
}

TEST_CASE("capability catalogue: classify() resolves every declared plugin.action across every "
          "source",
          "[server][dispatch][capability]") {
    auto registry = build_registry(all_labeled_sources());
    for (const auto& source : all_labeled_sources()) {
        for (const auto& row : source.rows) {
            INFO("source=" << source.label << " plugin=" << row.plugin
                            << " action=" << row.action);
            auto result = registry.classify(row.plugin, row.action);
            REQUIRE(result.has_value());
            CHECK(result->plugin == row.plugin);
            CHECK(result->action == row.action);
        }
    }
}

/// Exact-row pin for `pkg_inventory` (Wave 10 PR10.1-c; `store_packages` added
/// with the Linux legs). All three actions are zero-subprocess filesystem reads: ReadOnly/None under the Inventory
/// securable, no execute gate. Pinning the fields directly means a future
/// reclassification (e.g. to Security or a gated tier) fails here loudly.
TEST_CASE("capability catalogue: pkg_inventory.managers, .packages and .store_packages pin their "
          "exact classification",
          "[server][dispatch][capability]") {
    const auto rows = capdecls::plugin_action_catalogue_pkg_inventory();
    REQUIRE(rows.size() == 3);
    for (const auto action : {"managers", "packages", "store_packages"}) {
        const auto it =
            std::find_if(rows.begin(), rows.end(), [&](const auto& r) { return r.action == action; });
        REQUIRE(it != rows.end());
        CHECK(it->plugin == "pkg_inventory");
        CHECK(it->dispatch_class == DispatchClass::ReadOnly);
        CHECK(it->mutability == Mutability::None);
        CHECK(it->securable == "Inventory");
        CHECK(it->operation == authz::Operation::Read);
        CHECK(it->risk_tier == authz::RiskTier::Low);
        CHECK(it->execute_gate == ExecuteGate::None);
    }
}

TEST_CASE("capability catalogue: a locally-constructed duplicate span makes the registry report "
          "Ambiguous, never first-wins",
          "[server][dispatch][capability]") {
    // Deliberately collides with content_dist's real `content_dist.stage` row
    // — a locally-constructed fixture, never an edit to the fragment itself
    // (this package may not touch capability_decls/*.hpp).
    static constexpr std::array<CommandCapability, 1> kDuplicateStageSpan{{
        {
            .plugin = "content_dist",
            .action = "stage",
            .dispatch_class = DispatchClass::ReadOnly,
            .mutability = Mutability::None,
            .securable = "Response",
            .operation = authz::Operation::Read,
            .risk_tier = authz::RiskTier::Low,
            .system_reserved = false,
        },
    }};

    CommandCapabilityRegistry registry{
        capdecls::plugin_action_catalogue_content_dist(),
        capdecls::plugin_action_catalogue_a(),
        capdecls::plugin_action_catalogue_b(),
        capdecls::plugin_action_catalogue_c(),
        capdecls::plugin_action_catalogue_d(),
        capdecls::plugin_action_catalogue_disk_actions(),
        capdecls::plugin_action_catalogue_filesystem_posture(),
        capdecls::core_dispatch_capabilities(),
        std::span<const CommandCapability>(kDuplicateStageSpan),
    };

    auto result = registry.classify("content_dist", "stage");
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == ClassificationError::Ambiguous);

    // A different content_dist action, untouched by the duplicate, still
    // resolves normally — ambiguity is per plugin.action, not registry-wide.
    auto other = registry.classify("content_dist", "list_staged");
    REQUIRE(other.has_value());
    CHECK(other->dispatch_class == DispatchClass::ReadOnly);
}

/// Exact-row pin for `browser_policy.policies` (Wave 10 PR10.2-b). The action
/// is a read-only inventory fact under `Inventory`:Read with no execute gate
/// (operator-authored browser policy is not user-identifying data, so no
/// Forensics classification and no kill switch). Pinning it directly means a
/// silent drift to a mutating class, a different securable, or a gate on a
/// facts-only read fails here.
TEST_CASE("capability catalogue: browser_policy.policies pins its exact classification",
          "[server][dispatch][capability]") {
    const auto rows = capdecls::plugin_action_catalogue_browser_policy();
    REQUIRE(rows.size() == 1);
    const auto& row = rows.front();
    CHECK(row.plugin == "browser_policy");
    CHECK(row.action == "policies");
    CHECK(row.dispatch_class == DispatchClass::ReadOnly);
    CHECK(row.mutability == Mutability::None);
    CHECK(row.securable == "Inventory");
    CHECK(row.operation == authz::Operation::Read);
    CHECK(row.risk_tier == authz::RiskTier::Low);
    CHECK(row.system_reserved == false);
    CHECK(row.execute_gate == ExecuteGate::None);
}

/// Exact-row pin for `firmware_posture.firmware` (Wave 8), the only row of its fragment.
/// `Security`, the antivirus/bitlocker/firewall class: a read-only security posture plugin.
TEST_CASE("capability catalogue: firmware_posture.firmware pins its exact classification",
          "[server][dispatch][capability]") {
    const auto rows = capdecls::plugin_action_catalogue_firmware_posture();
    REQUIRE(rows.size() == 1);
    const auto& row = rows[0];
    CHECK(row.plugin == "firmware_posture");
    CHECK(row.action == "firmware");
    CHECK(row.dispatch_class == DispatchClass::ReadOnly);
    CHECK(row.mutability == Mutability::None);
    CHECK(row.securable == "Security");
    CHECK(row.operation == authz::Operation::Read);
    CHECK(row.risk_tier == authz::RiskTier::Low);
    CHECK_FALSE(row.system_reserved);
    CHECK(row.execute_gate == ExecuteGate::None);
}

// The composed registry resolves the declared action and refuses an undeclared one: a second,
// unreviewed `firmware_posture` action must be classified by its own row, never inherited.
TEST_CASE("capability catalogue: firmware_posture classifies `firmware` and refuses an unknown action",
          "[server][dispatch][capability]") {
    const auto registry = build_registry(all_labeled_sources());
    auto known = registry.classify("firmware_posture", "firmware");
    REQUIRE(known.has_value());
    CHECK(known->securable == "Security");
    auto unknown = registry.classify("firmware_posture", "unknown");
    REQUIRE_FALSE(unknown.has_value());
    CHECK(unknown.error() == ClassificationError::Unclassified);
}

/// Exact-row pin for `runtimes`: both actions are ReadOnly/None on the
/// `Inventory` securable (a software-inventory fact, not a posture fact). The
/// generic invariants above accept ANY seeded securable and ANY dispatch
/// class, so without this pin a silent change to `Mutating` or `Security`
/// ships green (an orchestrator probe confirmed it). Appended at the end of
/// the file so sibling plugins' pins do not collide textually.
TEST_CASE("capability catalogue: runtimes.dotnet, runtimes.jvm and runtimes.python pin their exact "
          "classification",
          "[server][dispatch][capability]") {
    const auto rows = capdecls::plugin_action_catalogue_runtimes();
    REQUIRE(rows.size() == 3);
    for (const auto action : {"dotnet", "jvm", "python"}) {
        const auto it =
            std::find_if(rows.begin(), rows.end(), [&](const auto& r) { return r.action == action; });
        REQUIRE(it != rows.end());
        CHECK(it->plugin == "runtimes");
        CHECK(it->dispatch_class == DispatchClass::ReadOnly);
        CHECK(it->mutability == Mutability::None);
        CHECK(it->securable == "Inventory");
        CHECK(it->operation == authz::Operation::Read);
        CHECK(it->risk_tier == authz::RiskTier::Low);
        CHECK_FALSE(it->system_reserved);
        CHECK(it->execute_gate == ExecuteGate::None);
    }
}

/// Exact-row pin for `components.java`, `.native`, `.python` and `.node`, the four rows of
/// its fragment. `Inventory` (a software-inventory fact), not `Infrastructure`: all four are seeded
/// securables, so the generic invariants accept either and only this pin catches a silent
/// re-typing. `native` is on by default and switched off by the action-level kill switch, so its gate
/// stays None: a gate here would be a second, different off-switch. `python` and `node` ship enabled, gate None.
TEST_CASE("capability catalogue: components's four rows pin their exact classification",
          "[server][dispatch][capability]") {
    const auto rows = capdecls::plugin_action_catalogue_components();
    REQUIRE(rows.size() == 4);
    const char* const kActions[] = {"java", "native", "python", "node"};
    for (std::size_t i = 0; i < 4; ++i) {
        const auto& row = rows[i];
        INFO("action " << kActions[i]);
        CHECK(row.plugin == "components");
        CHECK(row.action == kActions[i]);
        CHECK(row.dispatch_class == DispatchClass::ReadOnly);
        CHECK(row.mutability == Mutability::None);
        CHECK(row.securable == "Inventory");
        CHECK(row.operation == authz::Operation::Read);
        CHECK(row.risk_tier == authz::RiskTier::Low);
        CHECK_FALSE(row.system_reserved);
        CHECK(row.execute_gate == ExecuteGate::None);
    }
}

/// The five `components` rows together, the operator root's ruling in code: reading a named directory is
/// the read the rows already are (names, versions and paths), so the rows stay ReadOnly, ungated,
/// `Inventory`-typed and in the tier they store in, and none declares a continuation (the sealed `cursor` is
/// the agent's own, erased from records, and covers no spent approval). `sweep` alone is system-reserved.
/// Moving a row to a gate, the Forensics tier or a continuation is a security decision (owner ruling
/// 2026-12-14); this case is what makes it a visible diff.
TEST_CASE("capability catalogue: the five components rows keep today's tier, no gate and no continuation",
          "[server][dispatch][capability]") {
    std::vector<CommandCapability> rows;
    for (const auto& r : capdecls::plugin_action_catalogue_components())
        rows.push_back(r);
    const auto core = capdecls::core_dispatch_capabilities();
    const auto sweep = std::find_if(core.begin(), core.end(), [](const auto& r) {
        return r.plugin == "components" && r.action == "sweep";
    });
    REQUIRE(sweep != core.end());
    rows.push_back(*sweep);
    REQUIRE(rows.size() == 5);
    for (const auto& row : rows) {
        INFO("action " << row.action);
        CHECK(row.plugin == "components");
        CHECK(row.dispatch_class == DispatchClass::ReadOnly);
        CHECK(row.mutability == Mutability::None);
        CHECK(row.securable == "Inventory");
        CHECK(row.operation == authz::Operation::Read);
        CHECK(row.risk_tier == authz::RiskTier::Low);
        CHECK(row.execute_gate == ExecuteGate::None);
        CHECK(row.stored_rows == StoredRowTier::Ordinary);
        CHECK(row.continuation_param.empty());
        CHECK(row.system_reserved == (row.action == "sweep"));
    }
}

/// Exact-row pin for `platform_security` (Wave 8): both rows read fixed boot-integrity
/// / code-signing state, no write, so ReadOnly/None on the `Security` securable, the
/// antivirus/bitlocker/firewall class (2026-09-21 decision). Pinned literally:
/// re-typing a row as Inventory, Destructive or a non-None gate fails here.
TEST_CASE("capability catalogue: platform_security rows pin their exact classification",
          "[server][dispatch][capability]") {
    const auto rows = capdecls::plugin_action_catalogue_platform_security();
    REQUIRE(rows.size() == 2);
    const char* const kActions[] = {"secure_boot", "code_integrity"};
    for (std::size_t i = 0; i < 2; ++i) {
        const auto& row = rows[i];
        INFO("action " << kActions[i]);
        CHECK(row.plugin == "platform_security");
        CHECK(row.action == kActions[i]);
        CHECK(row.dispatch_class == DispatchClass::ReadOnly);
        CHECK(row.mutability == Mutability::None);
        CHECK(row.securable == "Security");
        CHECK(row.operation == authz::Operation::Read);
        CHECK(row.risk_tier == authz::RiskTier::Low);
        CHECK_FALSE(row.system_reserved);
        CHECK(row.execute_gate == ExecuteGate::None);
    }
}

/// Exact-row pin for `browser_inventory` (Wave 10 Forensics-class plugin,
/// P2a-3), the same way `kReversibleDestructive` protects
/// `power_health.set_power_plan`'s fields and the autoruns pin above
/// protects autoruns' — a field-for-field copy of execution_artifacts'
/// Forensics/AdminOrApproval boundary (see the catalogue fragment's file
/// header) must not silently drift.
TEST_CASE("capability catalogue: browser_inventory's two actions pin their exact "
          "classification",
          "[server][dispatch][capability]") {
    const auto rows = capdecls::plugin_action_catalogue_browser_inventory();
    for (const auto action : {"browsers", "profiles"}) {
        const auto it =
            std::find_if(rows.begin(), rows.end(), [&](const auto& r) { return r.action == action; });
        REQUIRE(it != rows.end());
        CHECK(it->dispatch_class == DispatchClass::ReadOnly);
        CHECK(it->mutability == Mutability::None);
        CHECK(it->securable == "Forensics");
        CHECK(it->operation == authz::Operation::Read);
        CHECK(it->risk_tier == authz::RiskTier::High);
        CHECK(it->execute_gate == ExecuteGate::AdminOrApproval);
        CHECK_FALSE(it->system_reserved);
    }
}

/// Exact-row pin for the four `local_security_policy` rows: read-only posture class, so
/// `Security` (the antivirus/bitlocker/firewall/autoruns class), never Inventory. Literals,
/// not derived from the fragment, so a securable/gate/tier change fails here. `sudoers` is
/// Medium risk tier (the owner's 2026-09-22 decision): its rows carry the NOPASSWD flag and
/// the command allowlist, a map of where an account could already run something as root
/// without a password; the other three are Low.
TEST_CASE("capability catalogue: local_security_policy rows pin their exact classification",
          "[server][dispatch][capability]") {
    const auto rows = capdecls::plugin_action_catalogue_local_security_policy();
    REQUIRE(rows.size() == 4);
    const char* const expected[4] = {"password_policy", "lockout_policy", "audit_policy",
                                     "sudoers"};
    for (std::size_t i = 0; i < 4; ++i) {
        const auto& row = rows[i];
        INFO("action=" << expected[i]);
        CHECK(row.plugin == "local_security_policy");
        CHECK(row.action == expected[i]);
        CHECK(row.dispatch_class == DispatchClass::ReadOnly);
        CHECK(row.mutability == Mutability::None);
        CHECK(row.securable == "Security");
        CHECK(row.operation == authz::Operation::Read);
        CHECK(row.risk_tier == (i == 3 ? authz::RiskTier::Medium : authz::RiskTier::Low));
        CHECK_FALSE(row.system_reserved);
        CHECK(row.execute_gate == ExecuteGate::None);
    }

    auto registry = build_registry(all_labeled_sources());
    const auto sudoers = registry.classify("local_security_policy", "sudoers");
    REQUIRE(sudoers.has_value());
    CHECK(sudoers->risk_tier == authz::RiskTier::Medium);
    CHECK_FALSE(registry.classify("local_security_policy", "set_policy").has_value());
}

/// Exact-row pin for `privacy_permissions` (Wave 8 PR8.5, Forensics-class): the same
/// field-for-field copy of execution_artifacts' Forensics/AdminOrApproval boundary as the
/// browser_inventory pin above, checked on the fragment AND as the composed registry
/// classifies it, so neither a fragment edit nor a composition change can drift it silently.
TEST_CASE("capability catalogue: privacy_permissions.permissions pins its exact classification",
          "[server][dispatch][capability]") {
    const auto rows = capdecls::plugin_action_catalogue_privacy_permissions();
    REQUIRE(rows.size() == 1);
    const auto check_row = [](const CommandCapability& r) {
        CHECK(r.plugin == "privacy_permissions");
        CHECK(r.action == "permissions");
        CHECK(r.dispatch_class == DispatchClass::ReadOnly);
        CHECK(r.mutability == Mutability::None);
        CHECK(r.securable == "Forensics");
        CHECK(r.operation == authz::Operation::Read);
        CHECK(r.risk_tier == authz::RiskTier::High);
        CHECK(r.execute_gate == ExecuteGate::AdminOrApproval);
        CHECK_FALSE(r.system_reserved);
    };
    check_row(rows.front());
    auto registry = build_registry(all_labeled_sources());
    const auto classified = registry.classify("privacy_permissions", "permissions");
    REQUIRE(classified.has_value());
    check_row(*classified);
}

// #4990: the stored-response read tier excludes exactly the plugins this derivation returns, so a
// Forensics row the derivation misses would leave that plugin's stored output readable at the
// lower Response:Read tier. The derivation reads the composed registry; this case proves it
// covers every catalogue row on the Forensics securable and pins the resulting set.
TEST_CASE("capability catalogue: every Forensics-securable plugin is in the response-tier plugin "
          "set",
          "[server][dispatch][capability][responses][forensics]") {
    const auto registry = build_registry(all_labeled_sources());
    const auto set = derive_forensics_plugin_set(registry);
    REQUIRE(set.has_value());

    std::size_t forensics_rows = 0;
    for (const auto& source : all_labeled_sources()) {
        for (const auto& row : source.rows) {
            if (row.securable != kForensicsSecurable)
                continue;
            ++forensics_rows;
            INFO("source=" << source.label << " plugin=" << row.plugin << " action=" << row.action);
            std::string lower(row.plugin);
            for (auto& c : lower)
                c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            CHECK(std::ranges::binary_search(set->names(), lower));
        }
    }
    CHECK(forensics_rows > 0);
    // The row count is pinned too: a new Forensics ACTION on an existing plugin changes no plugin
    // name, so the set below would not notice it, but it widens what the tier's audit and error
    // handling must cover. Update this number in the same change that adds the row.
    CHECK(forensics_rows == 12);

    // A NEW Forensics plugin must be acknowledged HERE (and in test_response_tier_filter.cpp):
    // its stored rows become Forensics-tier on every operator read, which is a user-visible
    // change for anyone who holds Response:Read but not Forensics:Read.
    // Plus the unresolved-provenance sentinel (#4990): a response whose command id has no server
    // dispatch record is stored under it and is Forensics-tier everywhere.
    // `imprint`, `interaction` and `certificates` are Forensics-tier through the stored-row flag on their rows
    // (their dispatch securables are Infrastructure, Infrastructure and Security, so none is one of the
    // `forensics_rows` counted above). Every certificates result, already stored ones
    // included, is read under the tier from this build on: docs/user-manual/upgrading.md records
    // it.
    CHECK(set->names() == std::vector<std::string>{"app_usage", "browser_inventory", "certificates",
                                                   "execution_artifacts", "imprint",
                                                   "interaction", "privacy_permissions", "process_introspect",
                                                   "remote_access_audit", "~unverified"});
    CHECK(set->contains(kUnverifiedProvenanceLabel));

    // Every plugin whose row asks for the Forensics read tier is in the set too, and its dispatch
    // securable is not the single-target one (that is what the flag is for).
    std::size_t flagged_rows = 0;
    for (const auto& source : all_labeled_sources()) {
        for (const auto& row : source.rows) {
            if (row.stored_rows != StoredRowTier::ForensicsRead)
                continue;
            ++flagged_rows;
            INFO("source=" << source.label << " plugin=" << row.plugin << " action=" << row.action);
            CHECK(row.securable != kForensicsSecurable);
            std::string lower(row.plugin);
            for (auto& c : lower)
                c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            CHECK(std::ranges::binary_search(set->names(), lower));
        }
    }
    // The five certificates rows, the seven interaction rows and the three imprint rows (the tier is per plugin).
    CHECK(flagged_rows == 15);
}

// #4990: the unresolved-provenance sentinel "~unverified" is safe as a stored plugin label only
// because no real plugin can carry that name. Nothing else enforces it (the boot soundness check
// reads only the Forensics-securable rows), so every catalogue plugin name is pinned here to the
// tilde-free alphabet, over all rows of all sources.
TEST_CASE("capability catalogue: no plugin name can collide with the unverified provenance label",
          "[server][dispatch][capability][responses][forensics]") {
    std::size_t rows = 0;
    for (const auto& source : all_labeled_sources()) {
        for (const auto& row : source.rows) {
            ++rows;
            INFO("source=" << source.label << " plugin=" << row.plugin);
            CHECK(std::string_view{row.plugin}.find('~') == std::string_view::npos);
        }
    }
    CHECK(rows > 0);
    CHECK(kUnverifiedProvenanceLabel.front() == '~');
}

/// Exact-row pin for `middleware.ibm_mq`: ReadOnly/None on the `Inventory` securable (an
/// installed-software fact, not a posture fact). The generic invariants accept ANY seeded
/// securable and ANY dispatch class, so without this pin a silent re-typing ships green.
TEST_CASE("capability catalogue: middleware.ibm_mq pins its exact classification",
          "[server][dispatch][capability]") {
    const auto rows = capdecls::plugin_action_catalogue_middleware();
    REQUIRE(rows.size() == 1);
    const auto& row = rows.front();
    CHECK(row.plugin == "middleware");
    CHECK(row.action == "ibm_mq");
    CHECK(row.dispatch_class == DispatchClass::ReadOnly);
    CHECK(row.mutability == Mutability::None);
    CHECK(row.securable == "Inventory");
    CHECK(row.operation == authz::Operation::Read);
    CHECK(row.risk_tier == authz::RiskTier::Low);
    CHECK(row.system_reserved == false);
    CHECK(row.execute_gate == ExecuteGate::None);
}

/// Exact-row pin for `msi_packages.installer_records` (SAM-46): a read-only report of what
/// Windows Installer recorded per product (registry values and the cached package's Property
/// table; nothing is executed), `Inventory`:Read with no execute gate, checked on the fragment
/// AND as the composed registry classifies it, so a re-typing cannot drift it into a mutating
/// class or behind a gate unnoticed.
TEST_CASE("capability catalogue: msi_packages.installer_records pins its exact classification",
          "[server][dispatch][capability]") {
    const auto rows = capdecls::plugin_action_catalogue_d();
    const auto it = std::find_if(rows.begin(), rows.end(), [](const auto& r) {
        return r.plugin == "msi_packages" && r.action == "installer_records";
    });
    REQUIRE(it != rows.end());
    CHECK(it->dispatch_class == DispatchClass::ReadOnly);
    CHECK(it->mutability == Mutability::None);
    CHECK(it->securable == "Inventory");
    CHECK(it->operation == authz::Operation::Read);
    CHECK(it->risk_tier == authz::RiskTier::Low);
    CHECK(it->system_reserved == false);
    CHECK(it->execute_gate == ExecuteGate::None);

    const auto registry = build_registry(all_labeled_sources());
    const auto classified = registry.classify("msi_packages", "installer_records");
    REQUIRE(classified.has_value());
    CHECK(classified->securable == "Inventory");
    CHECK(classified->execute_gate == ExecuteGate::None);
}

/// Exact-row pin for `san_inventory`: both actions are ReadOnly/None on the `Inventory` securable
/// with no execute gate. The generic invariants above accept any seeded securable and any dispatch
/// class, so only this pin catches a silent re-typing.
TEST_CASE("capability catalogue: san_inventory.fc_hba and san_inventory.iscsi pin their exact "
          "classification",
          "[server][dispatch][capability]") {
    const auto rows = capdecls::plugin_action_catalogue_san_inventory();
    REQUIRE(rows.size() == 2);
    for (const auto action : {"fc_hba", "iscsi"}) {
        INFO("action " << action);
        const auto it =
            std::find_if(rows.begin(), rows.end(), [&](const auto& r) { return r.action == action; });
        REQUIRE(it != rows.end());
        CHECK(it->plugin == "san_inventory");
        CHECK(it->dispatch_class == DispatchClass::ReadOnly);
        CHECK(it->mutability == Mutability::None);
        CHECK(it->securable == "Inventory");
        CHECK(it->operation == authz::Operation::Read);
        CHECK(it->risk_tier == authz::RiskTier::Low);
        CHECK_FALSE(it->system_reserved);
        CHECK(it->execute_gate == ExecuteGate::None);
    }
}

/// Exact-row pins for the imprint rows. `configure` writes the plugin's own store and, with `tags_enabled`, permits
/// attributes on files that no action removes, so it is Mutating/Irreversible on `Infrastructure:Write` at Medium
/// risk, behind the same
/// `AdminOrApproval` gate as `echo.configure`. The generic invariants accept any seeded securable
/// and any gate, so only this pin catches the gate being dropped.
TEST_CASE("capability catalogue: imprint.configure pins its exact classification and gate",
          "[server][dispatch][capability]") {
    const auto rows = capdecls::plugin_action_catalogue_imprint();
    REQUIRE(rows.size() == 3);
    const auto& r = rows[0];
    CHECK(r.plugin == "imprint");
    CHECK(r.action == "configure");
    CHECK(r.dispatch_class == DispatchClass::Mutating);
    CHECK(r.mutability == Mutability::Irreversible);
    CHECK(r.securable == "Infrastructure");
    CHECK(r.operation == authz::Operation::Write);
    CHECK(r.risk_tier == authz::RiskTier::Medium);
    CHECK_FALSE(r.system_reserved);
    CHECK(r.execute_gate == ExecuteGate::AdminOrApproval);
    CHECK(r.stored_rows == StoredRowTier::ForensicsRead); // the tier is per plugin: every imprint row carries it
}

/// Exact-row pin for `imprint.find`: it reads the stored index of the device (the attribute a hash it queues may set is
/// the baseline's own write, recorded in the catalogue header), so it is ReadOnly/None on
/// `FileRetrieval:Read` at High risk behind `AdminOrApproval`, like the files walker's reads, and it declares no
/// continuation: each request, `after=` ones included, is approved on its own.
TEST_CASE("capability catalogue: imprint.find pins its exact classification, gate and tier",
          "[server][dispatch][capability]") {
    const auto rows = capdecls::plugin_action_catalogue_imprint();
    REQUIRE(rows.size() == 3);
    const auto& r = rows[1];
    CHECK(r.plugin == "imprint");
    CHECK(r.action == "find");
    CHECK(r.dispatch_class == DispatchClass::ReadOnly);
    CHECK(r.mutability == Mutability::None);
    CHECK(r.securable == "FileRetrieval");
    CHECK(r.operation == authz::Operation::Read);
    CHECK(r.risk_tier == authz::RiskTier::High);
    CHECK_FALSE(r.system_reserved);
    CHECK(r.execute_gate == ExecuteGate::AdminOrApproval);
    CHECK(r.stored_rows == StoredRowTier::ForensicsRead);
    CHECK(r.continuation_param.empty());
}

/// Exact-row pin for `imprint.status`: it reads the store's own state and coverage, so it is ReadOnly/None on
/// `FileRetrieval:Read` at Low risk with no gate, and its rows are as Forensics-tier as every other imprint row.
TEST_CASE("capability catalogue: imprint.status pins its exact classification, gate and tier",
          "[server][dispatch][capability]") {
    const auto rows = capdecls::plugin_action_catalogue_imprint();
    REQUIRE(rows.size() == 3);
    const auto& r = rows[2];
    CHECK(r.plugin == "imprint");
    CHECK(r.action == "status");
    CHECK(r.dispatch_class == DispatchClass::ReadOnly);
    CHECK(r.mutability == Mutability::None);
    CHECK(r.securable == "FileRetrieval");
    CHECK(r.operation == authz::Operation::Read);
    CHECK(r.risk_tier == authz::RiskTier::Low);
    CHECK_FALSE(r.system_reserved);
    CHECK(r.execute_gate == ExecuteGate::None);
    CHECK(r.stored_rows == StoredRowTier::ForensicsRead);
    CHECK(r.continuation_param.empty());
}
