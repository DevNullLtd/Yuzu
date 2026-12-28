#pragma once

/// @file agent_registry.hpp
/// Agent session tracking, scope evaluation, and fleet health aggregation.

#include <algorithm>
#include <atomic>
#include <chrono>
#include <deque>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <ranges>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include <grpcpp/grpcpp.h>
#include <nlohmann/json.hpp>
#include <spdlog/spdlog.h>

#include <yuzu/metrics.hpp>
#include <yuzu/protective_actions.hpp>
#include "agent.grpc.pb.h"
#include "approval_continuation.hpp" // covered_param, bind_parameters (the approval binding)
#include "command_capability.hpp"
#include "command_capability_parsers.hpp"
#include "dispatch_caller.hpp"
#include "dex_types.hpp" // DexObserverState (pure enum)
#include "dispatch_denial.hpp"
#include "four_eyes_gate.hpp" // four-eyes P1: FourEyesMode, four_eyes_denial (the pure check)
#include "dispatch_secrets.hpp" // ADR-3011: SecretOpenFn, attach_dispatch_secrets, wipe_secrets
#include "event_bus.hpp"
#include "offline_endpoint_store.hpp" // HA WS-5: PresenceIdentity is a value member (presence_cache_)
#include "ota_transfer_watchdog.hpp"  // AgentRegistry::write_watchdog_ bounds command writes
#include "scope_eval_error.hpp" // #4981 PR-1: ScopeEvalError, evaluate_scope's typed failure surface
#include "scope_engine.hpp"

// Forward declarations
namespace yuzu::server {
class TagStore;
class CustomPropertiesStore;
class ResultSetStore;
class DeviceTokenStore;
/// PLAN (p8/PR1.9c): forward-declared so `ClassifiedCommand` below can name
/// it as the only PRODUCTION friend able to construct one — the full
/// definition lives entirely in server.cpp (`ServerImpl` has no separate
/// header; `Server`'s factory is the only public surface).
class ServerImpl;
} // namespace yuzu::server

namespace yuzu::server::detail {

namespace pb = ::yuzu::agent::v1;

/// CC-03 (`proto/yuzu/gateway/v1/gateway.proto`'s `StreamStatusNotification.
/// wire_capabilities` doc comment): the ONE literal a gateway build must
/// advertise on every CONNECTED notification before the server will route a
/// dispatch-tagged `CommandRequest` to an agent behind it — proof the
/// gateway's vendored `agent.proto` carries `CommandRequest.dispatch_tag = 9`
/// and forwards it untouched. Named here (not re-typed at each call site)
/// because `gateway_service_impl.cpp` reads it off the wire and this file's
/// own send path checks for it — a second, independently spelled copy is
/// exactly the kind of drift this file's #1788 doc comments warn about
/// elsewhere.
inline constexpr std::string_view kGatewayWireCapabilityDispatchTagV1{"command_dispatch_tag_v1"};

// ── Dispatch classification + authorization (PR1.9c) ─────────────────────────
//
// The chokepoint invariant this section exists to hold: it must be
// IMPOSSIBLE to put a `CommandRequest` on the wire without BOTH a
// classification decision (does this `plugin.action` pair exist, and what is
// it?) AND an authorization decision (may `caller` issue it?). Provenance,
// not syntax (peer finding PLAN-011): a syntactically valid `dispatch_tag` on
// a hand-built `pb::CommandRequest` proves nothing on its own, because
// `encode_dispatch_tag` is a public, pure helper — so the guarantee below is
// a TYPE invariant (`ClassifiedCommand`'s private constructor), never a
// string check alone.

/// The pure classify+authorize DECISION `ServerImpl::build_classified_command`
/// is built around, extracted so it is directly unit-testable without a live
/// `ServerImpl`/`RbacStore`/database — the same reasoning
/// `dispatch_confined_arms.hpp` and `dispatch_target_shape.hpp` give for their
/// own extractions: a from-scratch copy inside a test is how a shared rule
/// silently drifts from what production actually enforces.
///
/// `has_permission` is injected rather than a live `RbacStore*` so this
/// function's job stays exactly one question — "is `principal` granted
/// `operation` on `securable`, right now" — and every HTTP/session-layer
/// nuance stays OUTSIDE it, owned by whatever binds the callback. Never
/// memoize the callback's answer across calls (ADR-0012 §4) — this function
/// itself never does, and neither may a caller.
///
/// WHAT THE PRODUCTION BINDER ACTUALLY HANDLES TODAY (server.cpp): legacy-open
/// (a loaded-and-disabled RbacStore admits, as every other dispatch-adjacent
/// read here does) and a raw `RbacStore::check_permission`. It does NOT apply
/// JIT elevation: `auth::effective_role` elevates a cookie session to admin for
/// its window, and the elevation-aware surface gate (`require_permission`)
/// admits on that, but this callback receives only a principal STRING and
/// resolves that principal's BASE grants. So a JIT-elevated operator can clear
/// the surface gate and then be denied `Forbidden` here for a securable their
/// base role lacks. That is FAIL-CLOSED — it denies, never over-permits — but
/// it is a real gap in the elevated-dispatch workflow rather than a design
/// choice, and whether elevated authority SHOULD reach dispatch is a security
/// decision that needs its own review. Tracked; do not silently widen this
/// callback to close it.
///
/// System arm (PLAN item 2): `caller.system == true` is trusted BY
/// CONSTRUCTION — `DispatchCaller::system` is set explicitly only at
/// background/system call sites, never derived from external input
/// (`dispatch_caller.hpp`) — so it is routed under an explicit system
/// identity rather than a caller-attributable RBAC decision, which is
/// exactly what `system_reserved` rows are FOR
/// (`capability_decls/core_dispatch_capabilities.hpp`). What a system caller
/// is NOT excused from is classification itself: an unclassified or
/// ambiguous `plugin.action` is refused for a system caller exactly as for an
/// operator one — "route under an identity", never "skip the chokepoint".
///
/// Four-eyes arm (P1, `four_eyes_gate.hpp`): `four_eyes` is the server's enforcing state. When it
/// is `NotEnforcing` (the default) no four-eyes code runs and this function is what it was
/// before P1. Otherwise `four_eyes_denial` runs BEFORE the system early return for a system
/// caller and right AFTER the RBAC check for an operator caller (approval never substitutes for
/// a grant), and a row that changes a device is refused unless the caller's provenance is in the
/// closed admit set. The default is `NotEnforcing` so the existing tests are unchanged; every
/// production caller passes the server's state explicitly
/// (`tests/test_four_eyes_chokepoint_wiring_lexical.py` fails on one that does not; that gate is
/// best effort: a macro, an alias or a call through a function pointer is invisible to it).
[[nodiscard]] inline std::expected<CommandCapability, DispatchDenial>
classify_and_authorize_dispatch(
    const CommandCapabilityRegistry& registry, const DispatchCaller& caller,
    std::string_view plugin, std::string_view action,
    const std::function<bool(std::string_view principal, std::string_view securable,
                             authz::Operation operation)>& has_permission,
    const std::unordered_map<std::string, std::string>* parameters = nullptr,
    FourEyesMode four_eyes = FourEyesMode::NotEnforcing) {
    auto classified = registry.classify(plugin, action);
    if (!classified) {
        return std::unexpected(DispatchDenial{
            classified.error() == ClassificationError::Ambiguous ? DispatchDenialReason::Ambiguous
                                                                  : DispatchDenialReason::Unclassified,
            {}, authz::Operation::Read});
    }
    CommandCapability cap = *classified;
    // sg10 / UP-1: a parameter key with a control byte, a NUL or invalid UTF-8 is a DENIAL, never
    // a truncation: the agent's C-string key would match a name the server's exact lookup missed.
    // Judged for system callers too, before their early return.
    if (parameters != nullptr && !parameters_well_formed(*parameters))
        return std::unexpected(DispatchDenial{DispatchDenialReason::Forbidden,
                                              std::string(effective_securable(cap, parameters)),
                                              cap.operation});
    // sg10: a row that escalates its securable on a parameter (`CommandCapability::
    // param_escalation_key`) is judged, and reported, under the escalated securable when the
    // parameter is supplied and non-empty. `parameters == nullptr` means the caller does not know
    // them (the MCP/REST pre-dispatch DRY RUN): the escalation is then NOT evaluated here and is
    // enforced at the send path, `ServerImpl::build_classified_command`, which always passes them, and
    // at schedule/outbox arming (`schedule_arming_permitted`), which judges the same rule at fire
    // and at delivery. A `.system = true` caller (below) skips the permission check entirely.
    cap.securable = effective_securable(cap, parameters);

    // #1398 defense in depth: see DispatchDenialReason::Unclassified's doc
    // comment — every fragment's compile-time sweep should make this
    // unreachable, so reaching it means that sweep is broken, not that this
    // row is ordinarily unclassified. Checked before the system-caller early
    // return: an unclassified/ambiguous plugin.action is refused for a
    // system caller exactly as for an operator one (see this function's own
    // "System arm" doc comment above), and an Unspecified gate is the same
    // shape of classification failure.
    if (cap.execute_gate == ExecuteGate::Unspecified) {
        return std::unexpected(
            DispatchDenial{DispatchDenialReason::Unclassified, {}, authz::Operation::Read});
    }

    // Four-eyes P1: a system caller is judged BEFORE its early return (owner ruling R-2: no
    // system-caller bypass). Only the stored-containment replay is admitted, on a containment
    // pair; the three system-reserved rows are not in scope (`requires_second_person`).
    if (four_eyes != FourEyesMode::NotEnforcing && caller.system) {
        if (auto refused = four_eyes_denial(cap, caller, four_eyes))
            return std::unexpected(std::move(*refused));
    }

    if (caller.system) {
        // sg10 RULE for every `.system = true` dispatch (policy evaluator, preflight, canned
        // panels): a system caller holds no grant, so
        // a PARAMETER-ESCALATED securable (`cap.securable` above differs from the row's own) has no one to
        // prove it and is REFUSED, never admitted by the early return. Operator-authored
        // parameters therefore cannot ride a system dispatch past an escalation. A system dispatch with
        // NO escalating parameter (policy evaluator, triggers, pre-flight, canned panels) is
        // unaffected. Schedule and outbox dispatches are not system dispatches: they re-resolve the
        // arming principal and are authorised against the escalated securable at arming
        // (`schedule_arming_permitted`) and again here as that caller.
        if (cap.securable != classified->securable)
            return std::unexpected(
                DispatchDenial{DispatchDenialReason::Forbidden, std::string(cap.securable),
                               cap.operation});
        return cap;
    }

    // No anonymous operator dispatch (PLAN item 2): an empty principal must
    // never reach `has_permission`, where a legacy-open store would admit it
    // by accident — `RbacStore::check_permission` has no notion of "no such
    // caller", only of "no matching role_permissions row".
    if (caller.principal.empty())
        return std::unexpected(
            DispatchDenial{DispatchDenialReason::AnonymousOperator, std::string(cap.securable),
                           cap.operation});

    // A `system_reserved` row is dispatchable ONLY under a system caller
    // (PLAN item 2) — never caller-attributable, so an operator is refused
    // here regardless of what RBAC says about them; consulting
    // `has_permission` for a row that by definition names no legitimate
    // operator grant would be a category error, not a stricter check.
    if (cap.system_reserved)
        return std::unexpected(
            DispatchDenial{DispatchDenialReason::Forbidden, std::string(cap.securable),
                           cap.operation});

    if (!has_permission(caller.principal, cap.securable, cap.operation))
        return std::unexpected(
            DispatchDenial{DispatchDenialReason::Forbidden, std::string(cap.securable),
                           cap.operation});

    // Four-eyes P1: an operator caller, after RBAC. No operator provenance admits an in-scope row
    // at P1 (`StoredContainmentReplay` admits a system caller only); administrator, elevation,
    // `Ticket` and `GovernedPipeline` are all refused.
    if (four_eyes != FourEyesMode::NotEnforcing) {
        if (auto refused = four_eyes_denial(cap, caller, four_eyes))
            return std::unexpected(std::move(*refused));
    }

    // #1398: the approval-gate dimension, checked LAST — after RBAC, never
    // instead of it. Approval proves an additional decision was made on top
    // of a grant the caller already holds; it can never substitute for a
    // missing one. `AdminOrApproval` additionally admits an effective-admin
    // caller with no approval provenance at all (mirrors the governed
    // `POST /api/instructions/:id/execute` path's own `role-gated` bypass);
    // `AlwaysApproval` admits ONLY a caller carrying real provenance,
    // effective-admin or not.
    // `StoredContainmentReplay` (four-eyes P1) is deliberately NOT approval provenance here: it
    // is a system-caller replay marker, never an approval, so an operator caller carrying it is
    // judged as if it carried none.
    const bool has_provenance = caller.approval_provenance == ApprovalProvenance::Ticket ||
                                caller.approval_provenance == ApprovalProvenance::GovernedPipeline;
    // Gate 3 (cpp-expert): a `switch` with no `default:`, not an if-chain —
    // matches `to_string(DispatchDenialReason)`'s own no-`default:` doctrine
    // above, so a future 5th `ExecuteGate` value is a `-Werror=switch` build
    // failure here instead of a silent "no approval required" fallthrough.
    switch (cap.execute_gate) {
        case ExecuteGate::Unspecified:
            // Unreachable in practice — the check earlier in this function
            // already denies `Unspecified` before this point is reached.
            // Enumerated explicitly (not folded into a `default:`, which
            // would defeat the switch-exhaustiveness protection above) so
            // this arm stays defense-in-depth rather than dead code that
            // silently permits if the earlier check is ever removed.
            return std::unexpected(
                DispatchDenial{DispatchDenialReason::ApprovalRequired, std::string(cap.securable),
                               cap.operation});
        case ExecuteGate::None:
            break;
        case ExecuteGate::AdminOrApproval:
            if (!has_provenance && !caller.principal_is_admin) {
                return std::unexpected(DispatchDenial{DispatchDenialReason::ApprovalRequired,
                                                       std::string(cap.securable), cap.operation});
            }
            break;
        case ExecuteGate::AlwaysApproval:
            if (!has_provenance) {
                return std::unexpected(DispatchDenial{DispatchDenialReason::ApprovalRequired,
                                                       std::string(cap.securable), cap.operation});
            }
            break;
    }

    return cap;
}

/// The frozen v1 dispatch-tag wire grammar (`command_capability_parsers.hpp`),
/// composed once so `ServerImpl::build_classified_command` and this file's own
/// tests always stamp/verify a tag the IDENTICAL way — `encode_dispatch_tag` +
/// `compute_plan_hash` are p1-owned pure helpers; this is the one place p8
/// composes them, so a test can call this directly rather than re-deriving the
/// composition from scratch.
[[nodiscard]] inline std::string
compute_dispatch_tag(const CommandCapability& cap, std::string_view plugin, std::string_view action,
                     const std::map<std::string, std::string>& parameters,
                     std::string_view target_arm, std::string_view execution_id) {
    return encode_dispatch_tag(
        cap.dispatch_class, cap.mutability,
        compute_plan_hash(plugin, action, parameters, target_arm, execution_id));
}

/// The injected kill-switch decision (#5294). `nullopt` = killed for every OS
/// OR degraded (the store performs the fail-closed collapse); a value =
/// allowed, holding the agent OS values whose per-OS switch is OFF (empty = no
/// OS withheld). The production binders wrap
/// `PluginConfigStore::kill_switch_decision`.
using KillSwitchFn = std::function<std::optional<std::unordered_set<std::string>>(
    std::string_view plugin, std::string_view action)>;

class ClassifiedCommand; // Forward decl — completed below; needed as an
                         // incomplete type by the declaration immediately
                         // following.

/// Forward declaration so `ClassifiedCommand` can friend it below — the
/// definition (which needs the completed class) follows the class. Default
/// arguments live here, the one declaration every caller and the friend
/// grant both see; the out-of-class definition repeats none of them (a
/// second default-argument set on the same declaration is ill-formed).
[[nodiscard]] inline std::expected<ClassifiedCommand, DispatchDenial> finalize_classified_command(
    const CommandCapability& cap,
    const KillSwitchFn& action_allowed,
    std::string_view raw_plugin, std::string_view raw_action, const std::string& command_id,
    const std::unordered_map<std::string, std::string>& parameters = {},
    const std::string& payload = {}, int stagger_seconds = 0, int delay_seconds = 0,
    const std::string& target_arm = {}, const std::string& execution_id = {},
    const SecretOpenFn& open_secret = {}, std::string_view continuation_binding = {});

/// PLAN item 3 (PLAN-011, provenance not syntax): the type-level guarantee
/// that a `pb::CommandRequest` reaching `AgentRegistry::send_to`/`send_to_all`
/// passed through `ServerImpl::build_classified_command` — a syntactically
/// valid `dispatch_tag` proves nothing on its own, since `encode_dispatch_tag`
/// is a public, pure helper any caller could stamp onto a hand-built proto.
/// The guarantee is therefore a TYPE invariant: PRIVATE constructor, no public
/// setter, no public conversion that yields a mutable `pb::CommandRequest` —
/// only `ServerImpl` (production), `finalize_classified_command` (production,
/// below), and `ClassifiedCommandTestAccess` (tests, mirroring
/// `EngineLivenessTestAccess` in `engine_principal_store.hpp`) may construct
/// one. A caller that hand-builds a protobuf cannot reach the registry at
/// all: there is no overload of `send_to`/`send_to_all` that accepts one.
class ClassifiedCommand {
public:
    /// Read-only view of the wire command. Deliberately a named accessor
    /// returning `const&`, never a conversion operator — a conversion would
    /// let a `ClassifiedCommand` silently decay to a mutable
    /// `pb::CommandRequest` at a call site that forgot which type it held.
    [[nodiscard]] const pb::CommandRequest& wire() const noexcept { return cmd_; }

    /// Agent OS values whose per-OS kill switch is OFF for this command's
    /// plugin/action (#5294); empty = no OS withheld. Dispatch turns this
    /// into a per-target filter via `AgentRegistry::ids_with_os`.
    [[nodiscard]] const std::unordered_set<std::string>& kill_switched_os() const noexcept {
        return kill_switched_os_;
    }

    /// ADR-3011 D4: how many targets of THIS dispatch the send path refused a secret to (a
    /// gateway-routed session, the HA directory route, an unbound stream), counted by
    /// `refuse_secret_route` through every copy of the command. The dispatch site reads it after
    /// the fan-out and writes ONE aggregate `command.dispatch_withheld` audit row when it is
    /// non-zero (reason `secret_route_refused`), so a refusal is audited as well as counted. Zero
    /// for a command that carries no secret.
    [[nodiscard]] std::size_t secret_refusals() const noexcept {
        return secret_refusals_ ? secret_refusals_->load(std::memory_order_relaxed) : 0;
    }

    /// Counts one refused target. Called only by `refuse_secret_route` (agent_registry.cpp), the
    /// one place a send path refuses a secret; it changes nothing on the wire message, so it
    /// weakens none of this type's invariants.
    void note_secret_refusal() const noexcept {
        if (secret_refusals_)
            secret_refusals_->fetch_add(1, std::memory_order_relaxed);
    }

    /// ADR-3011: the delivered secret values (when the command carries any) are zeroed when the
    /// command is destroyed. Copy and move CONSTRUCTION stay (a copy wipes its own values on its
    /// own destruction); ASSIGNMENT is deleted, because it would replace a secret-bearing message
    /// without running the wipe. If a production site ever needs to assign one, write a wiping
    /// `operator=` and test it; never restore the default.
    ~ClassifiedCommand() { wipe_secrets(cmd_); }
    ClassifiedCommand(const ClassifiedCommand&) = default;
    ClassifiedCommand(ClassifiedCommand&&) noexcept = default;
    ClassifiedCommand& operator=(const ClassifiedCommand&) = delete;
    ClassifiedCommand& operator=(ClassifiedCommand&&) = delete;

private:
    friend class yuzu::server::ServerImpl;
    friend struct ClassifiedCommandTestAccess;
    friend std::expected<ClassifiedCommand, DispatchDenial> finalize_classified_command(
        const CommandCapability&, const KillSwitchFn&,
        std::string_view, std::string_view, const std::string&,
        const std::unordered_map<std::string, std::string>&, const std::string&, int, int,
        const std::string&, const std::string&, const SecretOpenFn&, std::string_view);

    explicit ClassifiedCommand(pb::CommandRequest cmd,
                               std::unordered_set<std::string> kill_switched_os = {})
        : cmd_(std::move(cmd)), kill_switched_os_(std::move(kill_switched_os)),
          // Allocated only for a command that carries a secret (attach is the last step before
          // construction); the defaulted copy and move constructors share it.
          secret_refusals_(carries_secrets(cmd_)
                               ? std::make_shared<std::atomic<std::size_t>>(0)
                               : nullptr) {}

    pb::CommandRequest cmd_;
    std::unordered_set<std::string> kill_switched_os_;
    std::shared_ptr<std::atomic<std::size_t>> secret_refusals_;
};

static_assert(!std::is_copy_assignable_v<ClassifiedCommand> &&
                  !std::is_move_assignable_v<ClassifiedCommand>,
              "ClassifiedCommand assignment would skip the secret wipe (ADR-3011)");

/// #3687 (Gate 6 governance fix): the per-action kill-switch DECISION
/// `finalize_classified_command` applies (below), extracted to its own
/// function for the IDENTICAL reason `finalize_classified_command` itself was
/// extracted from `ServerImpl::build_classified_command` — see that
/// function's own doc comment immediately below: "a from-scratch copy inside
/// a test/caller is how a shared rule silently drifts from what production
/// actually enforces". This PR's own first round reintroduced that exact
/// shape once already (the MCP pre-dispatch dry run's production wiring,
/// `server.cpp`, re-expressed this boolean inline instead of sharing code —
/// caught by governance, this extraction is the fix), which is the concrete
/// proof this class of drift is not hypothetical.
///
/// `action_allowed`'s contract is IDENTICAL to `classify_and_authorize_
/// dispatch`'s `has_permission`: injected, not looked up — the production
/// binders bind `PluginConfigStore::kill_switch_decision` (the one-statement
/// read `action_allowed` itself wraps), fail-closed by that store's own
/// contract (a closed store, a lease timeout, or a query failure all return
/// nullopt, i.e. "not allowed"). An empty/unset callback means no kill-switch
/// store is wired at all (legacy-open for THIS gate ONLY, mirroring how an
/// absent `plugin_config_store_` behaves in `server.cpp`) — never call this
/// with a callback that unconditionally returns `true` "to be safe"; that
/// reintroduces exactly the ZERO-callers gap `finalize_classified_command`'s
/// own extraction (M6, wave1 remediation) closed.
///
/// Returns the OS values withheld by a per-OS switch (empty when none, and
/// when `action_allowed` is unset — legacy-open) when the action is allowed;
/// a populated `DispatchDenial` (always `DispatchDenialReason::KillSwitched`)
/// otherwise. Every caller of
/// `classify_and_authorize_dispatch` that also needs the kill-switch
/// dimension — today `finalize_classified_command` and the MCP pre-dispatch
/// dry run (server.cpp's `authorize_dispatch_fn_` production closure) — calls
/// this directly rather than re-deriving the condition.
///
/// Protective-action exemption: a PROTECTIVE action
/// (`yuzu::protective::is_protective_action` — the firewall plugin's four
/// containment actions plus `__guard__.push_rules`) is never refused here: the callback is
/// not consulted (so a degraded store's nullopt cannot refuse it) and the
/// returned OS set is empty, which means no `ids_with_os` presence read and no
/// send-time OS withhold downstream.
[[nodiscard]] inline std::expected<std::unordered_set<std::string>, DispatchDenial>
kill_switch_denial(const CommandCapability& cap, const KillSwitchFn& action_allowed) {
    // Protective-action exemption: a protective action is never refused by
    // enablement. Decided before `action_allowed` is consulted so a
    // switched-off row, a per-OS row and a degraded store (nullopt) all yield
    // "allowed, no OS withheld".
    if (yuzu::protective::is_protective_action(cap.plugin, cap.action))
        return std::unordered_set<std::string>{};
    if (!action_allowed)
        return std::unordered_set<std::string>{};
    auto decision = action_allowed(cap.plugin, cap.action);
    if (!decision) {
        return std::unexpected(DispatchDenial{DispatchDenialReason::KillSwitched,
                                              std::string(cap.securable), cap.operation});
    }
    return std::move(*decision);
}

/// Four-eyes P2 (Gate 8r): the reader `four_eyes_denial_or_kill_switch` takes, built from the
/// three-state `PluginConfigStore::kill_switch_decision_checked` answer. A switch READ as off
/// stays nullopt (killed for every OS); a failed read answers "allowed" (an empty set), so a store
/// outage keeps the four-eyes reason instead of reading as a switched-off action. Never use this
/// as a dispatch gate: an admitted pair takes the fail-closed `kill_switch_decision`.
template <class Error>
[[nodiscard]] std::optional<std::unordered_set<std::string>>
kill_switch_read_as_off(std::expected<std::optional<std::unordered_set<std::string>>, Error> read) {
    if (!read)
        return std::unordered_set<std::string>{};
    return std::move(*read);
}

/// Four-eyes P2 (F1): the answer a dispatch dry run gives for a pair
/// `classify_and_authorize_dispatch` refused. When the refusal is four-eyes'
/// (`second_person_required` or `four_eyes_state_unknown`) and the kill switch ALSO refuses the
/// pair on every OS, the kill switch's refusal is given instead: four-eyes allowing the pair would
/// not make it run, so the four-eyes reason would point the operator at the wrong cause. Every
/// other refusal, an unclassified pair, and a pair the kill switch allows (or withholds on some OS
/// only) keep `denial`. The result is always a refusal; nothing is admitted here. `action_allowed`
/// answers nullopt only for a switch it READ as off: the production caller (server.cpp's dry run)
/// passes a reader that answers "allowed" for a failed read, so a store outage keeps the four-eyes
/// reason (the fail-closed `kill_switch_decision` would answer nullopt for both).
[[nodiscard]] inline DispatchDenial
four_eyes_denial_or_kill_switch(const CommandCapabilityRegistry& registry, std::string_view plugin,
                                std::string_view action, DispatchDenial denial,
                                const KillSwitchFn& action_allowed) {
    if (denial.reason != DispatchDenialReason::SecondPersonRequired &&
        denial.reason != DispatchDenialReason::FourEyesStateUnknown)
        return denial;
    const auto cap = registry.classify(plugin, action);
    if (!cap)
        return denial;
    if (auto killed = kill_switch_denial(*cap, action_allowed); !killed)
        return std::move(killed.error());
    return denial;
}

/// The composition step `ServerImpl::build_classified_command` runs AFTER
/// `classify_and_authorize_dispatch` succeeds — extracted for the identical
/// reason that function was: a from-scratch copy inside a test is how a
/// shared rule silently drifts from what production actually enforces, and
/// until this extraction NOTHING unit-tested it directly (M6, wave1
/// remediation). Two behaviours live here, both revert-survivor-sensitive:
///
/// 1. **The per-action kill switch** — delegates to `kill_switch_denial`
///    (above); see that function's own doc comment for the injection
///    contract.
/// 2. **BR-009 canonical wire names.** The wire command is built from `cap`'s
///    catalogue-resolved spelling (`cap.plugin`/`cap.action`), never the
///    caller's raw strings — `classify()` is case-insensitive but the agent
///    matches case-SENSITIVELY, so a caller passing `plugin="Echo"` would
///    otherwise be authorized here and rejected on the endpoint. `raw_plugin`/
///    `raw_action` are threaded through ONLY into the dispatch-tag hash
///    (`compute_dispatch_tag`), unchanged from what `build_classified_command`
///    always passed there — the hash and the wire fields are deliberately
///    fed different spellings and this preserves that, rather than "fixing"
///    it as part of an unrelated extraction.
[[nodiscard]] inline std::expected<ClassifiedCommand, DispatchDenial> finalize_classified_command(
    const CommandCapability& cap,
    const KillSwitchFn& action_allowed,
    std::string_view raw_plugin, std::string_view raw_action, const std::string& command_id,
    const std::unordered_map<std::string, std::string>& parameters,
    const std::string& payload, int stagger_seconds, int delay_seconds,
    const std::string& target_arm, const std::string& execution_id,
    const SecretOpenFn& open_secret, std::string_view continuation_binding) {
    auto kill_switched_os = kill_switch_denial(cap, action_allowed);
    if (!kill_switched_os) {
        return std::unexpected(kill_switched_os.error());
    }

    pb::CommandRequest cmd;
    cmd.set_command_id(command_id);
    cmd.set_plugin(std::string(cap.plugin));
    cmd.set_action(std::string(cap.action));
    // A covered row (`continuation_param`) carries the server's approval binding and never a
    // caller-typed one (`approval_continuation::bind_parameters`); every other row's parameters
    // are used untouched. The bound map feeds the wire copy, the tag and the secret attach.
    const bool covered = !approval_continuation::covered_param(cap).empty();
    const auto bound = covered ? approval_continuation::bind_parameters(parameters,
                                                                       continuation_binding)
                               : std::unordered_map<std::string, std::string>{};
    const auto& wire_parameters = covered ? bound : parameters;
    for (const auto& [k, v] : wire_parameters)
        (*cmd.mutable_parameters())[k] = v;
    if (!payload.empty())
        cmd.set_payload(payload);
    if (stagger_seconds > 0)
        cmd.set_stagger_seconds(stagger_seconds);
    if (delay_seconds > 0)
        cmd.set_delay_seconds(delay_seconds);

    const std::map<std::string, std::string> ordered_params(wire_parameters.begin(),
                                                            wire_parameters.end());
    cmd.set_dispatch_tag(
        compute_dispatch_tag(cap, raw_plugin, raw_action, ordered_params, target_arm, execution_id));

    // ADR-3011: LAST, after classify, authorize, the kill switch and the tag: the one place a
    // secret is opened. It enters the wire message only, never `parameters` or the tag above.
    if (auto attached = attach_dispatch_secrets(cap, wire_parameters, open_secret, cmd); !attached) {
        return std::unexpected(std::move(attached.error()));
    }

    return ClassifiedCommand(std::move(cmd), std::move(*kill_switched_os));
}

/// Test-only door to the private constructor above (#2367 pattern — mirrors
/// `EngineLivenessTestAccess`, `engine_principal_store.hpp`, identical
/// rationale). Declared here; the definition is deliberately withheld from
/// every production translation unit and lives ONLY in
/// `tests/unit/server/classified_command_test_access.cpp`, a TU that links
/// into the test binary and is never added to server_core's (or any other
/// production target's) source list. Production code MUST go through
/// `ServerImpl::build_classified_command` — if a production TU ever
/// referenced `ClassifiedCommandTestAccess::make`, it would still COMPILE
/// (the declaration is visible via this header) but FAIL TO LINK, because no
/// production link line carries the definition. That is what upgrades
/// "test-only" from a doc-comment convention to a structural,
/// compile/link-time-enforced control, exactly as #2367 did for
/// `EngineLivenessTestAccess`. This exists only so a unit test can construct
/// a `ClassifiedCommand` fixture without a live
/// `ServerImpl`/`RbacStore`/`CommandCapabilityRegistry`, and so the ONE
/// pre-existing test that threads a real `pb::CommandRequest` through
/// `wire_and_dispatch_confined` into a REAL `AgentRegistry`
/// (`test_dispatch_confined_arms.cpp`'s K-1 case) keeps compiling against
/// `send_to`'s narrowed signature.
struct ClassifiedCommandTestAccess {
    [[nodiscard]] static ClassifiedCommand make(pb::CommandRequest cmd,
                                                std::unordered_set<std::string> kill_switched_os = {});
};

// -- Plugin metadata ----------------------------------------------------------

struct PluginMeta {
    std::string name;
    std::string version;
    std::string description;
    std::vector<std::string> actions;
};

// -- Command writes on a direct agent stream ----------------------------------

/// The write boundary of a direct agent's Subscribe stream: the interface type (which the live
/// `grpc::ServerReaderWriter` derives from), so a test can stand a fake in for it.
using AgentCommandStream =
    grpc::ServerReaderWriterInterface<pb::CommandRequest, pb::CommandResponse>;

/// Deadline for one command write: kStreamWriteDeadline per started kStreamWriteDeadlineUnitBytes
/// of the serialised command (the rate the update-download chunk bound allows), for at most
/// kStreamWriteDeadlineMaxUnits units. That cap is the maximum, enforced here rather than assumed
/// from a size limit elsewhere.
// ponytail: no flag; add one when an operator reports a cancel on a healthy slow link.
inline constexpr std::chrono::seconds kStreamWriteDeadline{30};
inline constexpr std::size_t kStreamWriteDeadlineUnitBytes{64 * 1024};
inline constexpr std::size_t kStreamWriteDeadlineMaxUnits{64};

[[nodiscard]] constexpr std::chrono::seconds stream_write_deadline(std::size_t wire_bytes) {
    const std::size_t units = wire_bytes / kStreamWriteDeadlineUnitBytes +
                              (wire_bytes % kStreamWriteDeadlineUnitBytes != 0 ? 1u : 0u);
    return kStreamWriteDeadline * static_cast<int>(std::clamp<std::size_t>(
                                      units, 1u, kStreamWriteDeadlineMaxUnits));
}

// -- Agent session (one per connected agent) ----------------------------------
//
// IMMUTABILITY CONTRACT: the identity fields (agent_id..scopable_tags) are
// fully populated BEFORE the session is installed in the registry and are
// never mutated afterwards — re-registration REPLACES the shared_ptr, it
// does not edit in place. Lock-free readers (scope evaluation, the DEX perf
// provider) depend on this — NONE of them reads `gateway_node`,
// `gateway_wire_capabilities`, or `gateway_stream_home_id` (verified: their
// readers are AgentRegistry::deliver (behind send_to/send_to_all),
// `send_via_directory`, `has_remote_presence`,
// `lacks_local_delivery_path`/`needs_directory_consult` (#5685 hp-1, via
// `no_delivery_path`, which only TRY-locks `stream_mu`) and
// agent_registry.cpp's own gateway_stream_home_id() accessor, all under
// `stream_mu`), which is exactly why those three are NOT in this list.
// Post-publication writes are
// confined to stream/server_context/peer_cert_pem, gateway_node +
// gateway_wire_capabilities + gateway_stream_home_id (all under stream_mu —
// the trio published together by set_gateway_route, M1 review fix +
// #4324; an earlier revision wrote gateway_node under the registry mu_
// instead, which both raced stream_mu's readers and contradicted this
// comment) and the atomics last_activity_epoch_ms and
// presence_plugins_published and presence_plugins_retry_after_ms (written by HeartbeatIngestion). `session_id` is ALSO
// rewritten in place after publication, by AgentRegistry::map_session (and by
// set_stream, which shares its body) under
// AgentRegistry::mu_ (an exception to the identity-field rule above): read
// it only through session_is()/session_id_of(), never through a
// get_session()/find_by_session() pointer after the lock is released (#5684).
//
// LOCKS. Each session has two, with different jobs:
//   stream_mu  guards the post-publication connection fields named above. It is held to read or
//              write them, never across a stream write.
//   write_mu   serialises writes on the stream and is the ONLY lock held across one. Every write
//              is registered with the registry's write watchdog, which cancels the stream when
//              the write is still in flight at its deadline (stream_write_deadline).
// A sender takes write_mu, reads the fields under stream_mu, releases stream_mu, then writes.
// detach_stream unpublishes the stream, waits for write_mu, then clears the stream's context and
// certificate if they are still its own: a stream's handler returns only once no write can still
// be using that stream or its context, and detach_stream does not clear the context and
// certificate while a write is still using the stream. (set_stream and clear_stream_if_session
// replace or clear the published fields at once.)
// reap_stale_sessions try-locks write_mu and never waits on it: a session with a command write in
// flight is left to that write's deadline.
// ORDER: write_mu -> stream_mu -> gw_pending_mu_; write_mu -> the watchdog's own mutex;
// AgentRegistry::mu_ -> stream_mu (set_stream). Never hold mu_ or stream_mu while waiting for
// write_mu; never take mu_ under stream_mu or write_mu. Code that takes only mu_ and stream_mu, or
// only try-locks write_mu, never waits on a stream write.
// (Governance G3 cpp-safety — keep it true.)

struct AgentSession {
    std::string agent_id;
    // Unique per connection — used to prevent stale cleanup races. Rewritten in place by
    // map_session/set_stream under AgentRegistry::mu_: read only via session_is()/session_id_of().
    std::string session_id;
    std::string hostname;
    std::string os;
    std::string arch;
    std::string agent_version;
    std::vector<std::string> plugin_names;
    std::vector<PluginMeta> plugin_meta;
    /// True when the inventory reported the retired plugin name `tar` and no `echo` (set once in
    /// register_agent, before the session is published). Counted by retired_tar_only_count().
    bool retired_tar_only = false;
    std::unordered_map<std::string, std::string> scopable_tags;
    std::string gateway_node; // Non-empty if agent is connected via gateway
    /// HA WS-4 4.3: the gateway cluster this session's most recent CONNECTED
    /// `StreamStatusNotification` announced (`request.cluster_id()`),
    /// published by `set_gateway_route` under `stream_mu` alongside
    /// `gateway_node`/capabilities/`gateway_stream_home_id` — same lock,
    /// same call, for the same atomic-publish reason (see `gateway_node`'s
    /// sibling comments). Read by `send_to`/`send_to_all` to stamp
    /// `GatewayPendingCmd::cluster_id` so `forward_gateway_pending` dials the
    /// owning cluster instead of always the single legacy stub. Empty for a
    /// direct (non-gateway) agent, or a gateway build predating 4.3 that
    /// never sets `StreamStatusNotification.cluster_id`.
    std::string cluster_id;

    // Stream pointer -- valid only while Subscribe() RPC is active.
    AgentCommandStream* stream = nullptr;
    grpc::ServerContext* server_context = nullptr; // for timeout cancellation
    // PR3 H-1: the client leaf PEM presented when this Subscribe stream was
    // established, captured so a background sweep can re-evaluate revocation on
    // the long-lived stream (the establishment gate only runs once). Empty when
    // the agent presented no client cert. Guarded by stream_mu alongside stream/
    // server_context.
    std::string peer_cert_pem;
    /// ADR-3011: true only when the Subscribe call that attached the current stream presented the
    /// agent's own verified client certificate (`AgentServiceImpl::stream_identity_bound`). Stored
    /// by `set_stream` in the same `stream_mu` hold as the stream pointer and cleared with it, so
    /// the send path reads the flag and the stream together and cannot judge one connection and
    /// write another. Default false: every `set_stream` caller that does not say so stays
    /// fail-closed for a secret-bearing command.
    bool stream_identity_bound = false;
    /// PLAN item 5 (CC-03): the literal wire-capability strings this agent's
    /// gateway advertised on its most recent CONNECTED
    /// `StreamStatusNotification` — empty for a direct (non-gateway) agent
    /// and for a gateway build too old to advertise any. Guarded by
    /// `stream_mu` alongside the other post-publication, connection-lifetime
    /// fields above: a reconnect (a fresh CONNECTED) REPLACES this set, it is
    /// never merged with a prior connection's advertisement (PLAN item 5).
    std::unordered_set<std::string> gateway_wire_capabilities;
    /// HA WS-4 #4324: the opaque per-connection-instance id (minted once per
    /// gateway-side `yuzu_gw_agent` process, task 1 of #4324) this session's
    /// most recent CONNECTED `StreamStatusNotification` carried — published
    /// by `set_gateway_route` under `stream_mu` alongside `gateway_node`/
    /// `gateway_wire_capabilities`, same lock, same call, for the same
    /// atomic-publish reason (see that field's comment). Empty for a direct
    /// (non-gateway) agent, or a gateway build predating #4324. Read by
    /// `gateway_stream_home_id()` to fence a stale DISCONNECTED from a
    /// torn-down home against a NEWER re-home reusing the same `session_id`
    /// (`GatewayUpstreamServiceImpl::NotifyStreamStatus`).
    std::string gateway_stream_home_id;
    std::mutex stream_mu;
    /// Serialises writes on `stream`; the only lock held across one (LOCKS, above).
    std::mutex write_mu;
    /// Governance F2: command ids of CONTAINMENT commands (`is_firewall_control_plugin`; a
    /// `__guard__` reply never reaches the ingest gate on the direct path, so it is not recorded)
    /// written to this session's direct stream and not yet answered terminally. The server's own dispatch record:
    /// `AgentRegistry::take_protective_answer` consumes an id on the first terminal answer, which
    /// alone may take the ingest gate's protective route. Bounded at
    /// `kMaxProtectiveAwaiting` (the oldest id is forgotten: its answer then takes the ordinary
    /// route). A leaf lock: nothing is taken under it.
    std::mutex protective_mu;
    std::deque<std::string> protective_awaiting;

    /// #5685 follow-up: set once this session's `plugin_names` reached the durable presence row
    /// (a successful `OfflineEndpointStore::upsert` that carried them), so later heartbeats skip
    /// re-sending a list that only changes at re-registration (a new session starts false).
    std::atomic<bool> presence_plugins_published{false};
    /// steady_clock ms before which a failed publish is not retried (a backoff, so an unhealthy
    /// store or an unpublishable list costs no database round trip per heartbeat).
    std::atomic<std::int64_t> presence_plugins_retry_after_ms{0};

    // Last activity timestamp -- updated on Subscribe reads and Heartbeats.
    // Atomic to avoid acquiring the registry mutex on every stream Read.
    std::atomic<int64_t> last_activity_epoch_ms{
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count()};
};

// -- Agent registry -----------------------------------------------------------

class AgentRegistry {
public:
    /// `write_sweep_interval` is how often the write watchdog looks for a command write past its
    /// deadline; 0 starts no sweeper thread (tests, which drive
    /// `write_watchdog_for_test().sweep_once()` themselves).
    explicit AgentRegistry(EventBus& bus, yuzu::MetricsRegistry& metrics,
                           std::chrono::milliseconds write_sweep_interval =
                               std::chrono::milliseconds{1000});

    /// Register (or re-register) an agent. On re-registration, first revokes any device tokens
    /// bound to this agent_id (W1.5 / #823, corrected by #3401 — see `revoke_by_device`) BEFORE
    /// installing the new session, so a briefly-impersonated agent (mTLS-disabled flow, #779)
    /// cannot keep replaying a token issued to the legitimate agent. First-time registrations
    /// (no prior entry) skip the revoke, preserving the operator workflow of pre-issuing a token
    /// for an agent_id that has not registered yet.
    ///
    /// Fails closed (ADR-0012 §1): if a wired device-token store reports a genuine revoke
    /// failure, the registration is REFUSED — `unexpected(msg)` — and nothing changes (no
    /// session installed, no management-group membership, no topology invalidation). A caller
    /// MUST NOT install a session after a refusal. The revoke runs OFF the registry mutex (see
    /// the .cpp for the two-phase structure, precedent `sweep_revoked`) — only the map
    /// read/write is held under `mu_`, not the blocking Postgres round-trip.
    ///
    /// Also refused, same way, if superseded: because the revoke runs off-lock, a second
    /// `register_agent` call for the same `agent_id` can install its session while this call's
    /// revoke is still in flight. Phase 2 re-checks the map entry against the pointer this call
    /// observed in phase 1 — a mismatch means a newer registration already won, and THIS call
    /// yields rather than overwriting a live session with a stale one (its own revoke already
    /// committed, so nothing is lost by not installing). This restores the ordering the old
    /// single-locked implementation gave for free; it does not add a NEW guarantee beyond that.
    ///
    /// Follow-up (HA WS-4 4.2b, post-merge review #4344, MEDIUM finding 1): on success, returns
    /// the `shared_ptr<AgentSession>` this call just installed — pointer identity a caller can
    /// hand to `remove_agent_if_same` for an identity-guarded rollback if a LATER step in its own
    /// registration flow (e.g. `GatewayRouteStore::register_fresh`) fails after this call already
    /// installed the session. session_id is still empty at this point (mapped later by
    /// `map_session`), so identity — not session_id string equality — is the only safe key for
    /// that rollback; see `remove_agent_if_same`.
    [[nodiscard]] std::expected<std::shared_ptr<AgentSession>, std::string>
    register_agent(const pb::AgentInfo& info);

    /// Attach a direct agent's Subscribe stream. A non-empty `session_id` is mapped in the same
    /// `mu_` hold (as `map_session` does it), so the stream and the session id are published
    /// together. Returns the session attached to, which the handler passes to `detach_stream`;
    /// nullptr for an unknown agent.
    std::shared_ptr<AgentSession> set_stream(const std::string& agent_id,
                                             AgentCommandStream* stream,
                                             grpc::ServerContext* context = nullptr,
                                             const std::string& peer_cert_pem = {},
                                             const std::string& session_id = {},
                                             bool identity_bound = false);

    /// A stream's handler calls this on every exit path before it returns. It unpublishes `stream`
    /// if that is still the session's stream (a finished stream is cleared by identity), waits for
    /// write_mu, then clears the stream's context and certificate if they are still its own, so a
    /// send already using the stream has returned when this does, and this call does not clear the
    /// context and certificate while that write is still using the stream. Takes no registry-wide
    /// lock, so it also covers a session a re-registration has since replaced. A null session is a
    /// no-op; safe to call more than once.
    void detach_stream(const std::shared_ptr<AgentSession>& session,
                       const AgentCommandStream* stream) noexcept;

    /// TEST ONLY: the watchdog that bounds command writes.
    OtaTransferWatchdog& write_watchdog_for_test() { return write_watchdog_; }

    void clear_stream(const std::string& agent_id);

    /// PR3 H-1: re-evaluate revocation on every live Subscribe stream and tear
    /// down (TryCancel) any whose presented client leaf is now revoked. The
    /// establishment gate (`Subscribe`) only checks once; a long-lived stream
    /// would otherwise keep dispatching to a revoked/compromised agent until it
    /// voluntarily reconnects (which a hostile agent never does). Driven
    /// periodically from the reaper thread and callable immediately after an
    /// operator revoke (PR4) for prompt teardown. `is_revoked(peer_pem)` returns
    /// true iff that leaf is on the CRL; sessions with no presented cert are
    /// skipped. The predicate is evaluated OFF stream_mu (it reads ca_store);
    /// teardown re-acquires the lock and re-checks the cert is unchanged.
    /// Returns the `agent_id`s whose streams were cancelled (so the caller can
    /// emit a per-teardown audit row — the registry holds no AuditStore). Null
    /// predicate → no-op (empty).
    std::vector<std::string>
    sweep_revoked(const std::function<bool(const std::string& peer_cert_pem)>& is_revoked);

    /// Update last_activity timestamp for an agent (called on heartbeat + subscribe reads).
    void touch_activity(const std::string& agent_id);

    /// Cancel Subscribe streams for agents that haven't heartbeated within the timeout. A session
    /// with a command write in flight is left alone; the write deadline bounds that write.
    void reap_stale_sessions(std::chrono::seconds timeout);

    void remove_agent(const std::string& agent_id);

    /// Remove an agent only if its current session_id matches (prevents stale
    /// Subscribe cleanup from clobbering a newer reconnection). Returns true
    /// iff the CURRENT session was removed, false on a session mismatch
    /// (no-op — a newer connection has already taken over).
    ///
    /// HA WS-5 governance hardening (external review finding, 2026-09-22):
    /// the return value is load-bearing for the caller's durable-presence
    /// mirror (presence_departure.hpp, used by agent_service_impl.cpp /
    /// gateway_service_impl.cpp), which
    /// must fire OfflineEndpointStore::remove_if_session ONLY when this
    /// returns true. The durable row's own session_id column is
    /// heartbeat-driven, not registration-driven (see heartbeat_ingestion.cpp)
    /// — so on an ordinary same-replica reconnect (S1 disconnects, S2
    /// registers, S2 hasn't heartbeated yet), the durable row can still read
    /// S1's session_id even though S1 is already locally superseded by S2.
    /// A caller that fires the durable clear unconditionally (using S1's
    /// own session_id, which still legitimately matches the stale row) would
    /// clear a LIVE agent's presence — a false-negative other replicas'
    /// evaluate_scope()/all_ids() would silently inherit. Bool was `void`
    /// before this fix; every caller was already local to this repo (grep
    /// verified two call sites, both updated in the same change).
    [[nodiscard]] bool remove_agent_if_session(const std::string& agent_id,
                                               const std::string& session_id);

    /// HA WS-4 4.2b follow-up (post-merge review #4344, MEDIUM finding 1): remove an agent ONLY
    /// if the CURRENTLY installed session is the exact object `install` returned — pointer
    /// identity, not session_id (which is empty until `map_session` runs, so a string key cannot
    /// discriminate here). Ghost-session rollback: a caller whose `register_agent` succeeded but
    /// a LATER step in its own registration flow failed (e.g. gateway `register_fresh`) calls
    /// this with the shared_ptr `register_agent` returned, tearing the just-installed session
    /// back down. A concurrent `register_agent` for the same `agent_id` that has already
    /// superseded `installed` by the time this runs is left alone — this call is a no-op, exactly
    /// like `remove_agent_if_session`'s own supersede tolerance.
    void remove_agent_if_same(const std::string& agent_id,
                              const std::shared_ptr<AgentSession>& installed);

    /// Clear stream only if the session_id matches the current session.
    void clear_stream_if_session(const std::string& agent_id, const std::string& session_id);

    /// PLAN item 5 (CC-03) / M1 (review finding, post-merge round): record
    /// the gateway node AND the literal wire-capability strings it
    /// advertised for `agent_id` on a CONNECTED `StreamStatusNotification` —
    /// called by `GatewayUpstreamServiceImpl::NotifyStreamStatus`. ONE call,
    /// not two: both fields are published together under `stream_mu`, the
    /// SAME lock `send_to`/`send_to_all` read them under (agent_registry.cpp)
    /// — this used to be two setters in two different lock domains (`node`
    /// under the registry `mu_` only), which was both a C++ data race on
    /// `gateway_node` and let a reader observe `node` present with
    /// capabilities not yet replaced (a false gateway-capability denial).
    /// `capabilities` is ALWAYS a full replace, never a merge: a reconnect
    /// (fresh CONNECTED) behind an upgraded — or downgraded — gateway build
    /// must not keep stacking capabilities the new connection never
    /// advertised. No-op if `agent_id` is not currently registered.
    ///
    /// `stream_home_id` (HA WS-4 #4324) is published in the SAME call, under
    /// the SAME lock, for the SAME reason `node`/`capabilities` are — see
    /// `AgentSession::gateway_stream_home_id`'s comment. Defaults to empty so
    /// every pre-#4324 call site (tests, any caller not yet threading the
    /// wire field through) keeps compiling and behaving exactly as before.
    ///
    /// `cluster_id` (HA WS-4 4.3) is published in the SAME call, under the
    /// SAME lock, for the SAME reason — see `AgentSession::cluster_id`'s
    /// comment. Defaults to empty so every pre-4.3 call site keeps compiling
    /// and behaving exactly as before (empty means "single-cluster / legacy
    /// stub", see `forward_gateway_pending`).
    ///
    /// HA WS-4 4.4 post-build adversarial review (PR #4636 FortitudeEtc,
    /// BLOCKER 2): `session_id` is now REQUIRED and checked against the
    /// currently-installed session before anything is written — mirroring
    /// `gateway_stream_home_id`'s own guard two members below, which already
    /// had this check while this setter did not. Without it, a delayed
    /// CONNECTED for a session already superseded by a genuine newer
    /// registration (`NotifyStreamStatus`'s OWN session check only confirms
    /// `session_id` is SOME live entry for this `agent_id` in
    /// `gateway_sessions_`, not that it is the CURRENT one) could clobber the
    /// live session's `gateway_node`/capabilities/`stream_home_id` before the
    /// durable store even had a chance to reject the corresponding
    /// `announce_connected` write. Returns `false` (no-op, nothing written)
    /// when `agent_id` is unknown OR its currently-installed session's id
    /// does not equal `session_id` — the caller must treat `false` as a
    /// stale/rejected publish, not a silent success.
    [[nodiscard]] bool set_gateway_route(const std::string& agent_id, const std::string& session_id,
                                         const std::string& node,
                                         std::vector<std::string> capabilities,
                                         std::string stream_home_id = {},
                                         std::string cluster_id = {});

    /// pr-rev finding (FortitudeEtc/Codex+Kimi, BLOCKER, 2026-09-22): the
    /// #4669 affinity pre-check (`has_cluster_affinity_conflict`,
    /// `gateway_service_impl.cpp`) is READ-ONLY and fails OPEN on a degraded
    /// read, so `set_gateway_route` can publish a claimed placement BEFORE
    /// the durable `announce_connected` write gets a chance to definitively
    /// refuse it as a `cluster_affinity_violation`. Before this method, that
    /// definitive refusal only emitted a metric+audit — the ALREADY-PUBLISHED
    /// in-memory placement (the actual dispatch target `send_to`/`send_to_all`
    /// read) was never rolled back, so a rogue's cluster could persist as the
    /// live dispatch target indefinitely with no reconciliation, even though
    /// the durable store correctly refused to record it. This reverts EXACTLY
    /// what `set_gateway_route` just published for `session_id` — ALL FOUR
    /// fields it sets together (`gateway_node`/`gateway_wire_capabilities`/
    /// `gateway_stream_home_id`/`cluster_id`), back to the "no confirmed
    /// placement yet" state — session-guarded the SAME way `set_gateway_route`
    /// is, under the SAME lock, so a legitimate LATER publish for a newer
    /// session can never be the one accidentally reverted. Returns `false`
    /// (no-op) when `agent_id` is unknown or `session_id` no longer matches
    /// the currently-installed session (already superseded — nothing to
    /// revert). Call this ONLY in direct response to a definitive
    /// `cluster_affinity_violation` on the write that follows the publish
    /// this same call sequence made; it is not a general-purpose clear.
    bool unpublish_gateway_route(const std::string& agent_id, const std::string& session_id);

    /// HA WS-4 #4324: the `stream_home_id` most recently published for
    /// `agent_id` via `set_gateway_route`, IFF the presented `session_id`
    /// still matches the CURRENTLY installed session — mirrors
    /// `remove_agent_if_session`'s own session guard. Returns `nullopt` when
    /// the agent is unknown, or when its currently-installed session's id
    /// does not equal `session_id` (a genuinely different/superseded
    /// session, already correctly handled by the legacy session-id guards on
    /// `clear_stream_if_session`/`remove_agent_if_session`/
    /// `GatewayRouteStore::deregister` — this accessor has nothing additional
    /// to fence in that case). A present-but-empty result IS meaningful: it
    /// means this session matched but was never stamped with a home id
    /// (legacy/no-fence). Read under `stream_mu`, the same lock
    /// `set_gateway_route` publishes under.
    [[nodiscard]] std::optional<std::string>
    gateway_stream_home_id(const std::string& agent_id, const std::string& session_id) const;

    /// PLAN item 5: drop every advertised wire capability for `agent_id`.
    /// Called on DISCONNECTED. `clear_stream_if_session` also clears this set
    /// (a session whose stream is gone has nothing live to route through),
    /// so a caller that reaches disconnection via that path needs no
    /// separate call.
    void clear_gateway_wire_capabilities(const std::string& agent_id);

    /// PLAN item 5: true iff `agent_id` is currently registered AND its most
    /// recent gateway CONNECTED notification advertised `capability`
    /// literally. False for an unknown agent, a direct (non-gateway) agent,
    /// or a gateway build that never advertised it — every one of those is
    /// "cannot prove this gateway forwards a tagged command", the fail-closed
    /// direction `send_to`/`send_to_all`'s routed-path check depends on.
    [[nodiscard]] bool gateway_has_wire_capability(const std::string& agent_id,
                                                   std::string_view capability) const;

    /// #826: record a peer-IP (e.g. `1.2.3.4`, no port, no scheme) as a
    /// trusted gateway. Populated by `GatewayUpstreamServiceImpl` when a
    /// gateway successfully proxy-registers an agent — the gateway's own
    /// peer becomes "known good" for the TTL window.
    ///
    /// Subscribe's peer-mismatch check (`agent_service_impl.cpp`) consults
    /// this map IN ADDITION to checking that the Subscribe peer IP equals
    /// the Register peer IP. A peer that is NEITHER the original Register
    /// peer NOR a recorded trusted gateway is always rejected, even when
    /// `--gateway-mode` is on (the old code skipped the check entirely
    /// under gateway-mode — the #826 vulnerability).
    ///
    /// **W1.3 R2 / UP-2 / UP-3.** The set used to be `unordered_set` with
    /// no eviction; in a churn-heavy NAT environment the map grew
    /// unboundedly, and an attacker who briefly controlled a routable IP
    /// would keep trust for the lifetime of the process. The map now
    /// records `peer_ip → last_seen` and lookups also require the entry to
    /// be within the TTL window (default 1 h). On every insert we
    /// opportunistically sweep stale entries; if at the entry cap (1024),
    /// we evict the oldest entry first to make room for the new one. Each
    /// successful insert/refresh emits the `yuzu_trusted_gateway_peer_set_size`
    /// gauge so the operator can dashboard the set's health.
    void note_trusted_gateway_peer(std::string_view peer_ip);

    /// Returns true if `peer_ip` was previously recorded via
    /// `note_trusted_gateway_peer` AND the entry is still within the TTL
    /// window. Empty `peer_ip` always returns false — a defence-in-depth
    /// guard so a caller that fails to extract the IP cannot accidentally
    /// satisfy the trusted check.
    bool is_trusted_gateway_peer(std::string_view peer_ip) const;

    /// W1.3 R2: trusted-gateway TTL (eviction window for an entry that
    /// has not been refreshed). Hard-coded for this PR — operator-tunable
    /// flag is tracked as a follow-up.
    static constexpr auto kTrustedGatewayTtl = std::chrono::hours(1);

    /// W1.3 R2: cap on the number of trusted-gateway entries the registry
    /// will hold simultaneously. At cap, the oldest entry is evicted on
    /// insert. 1024 is comfortable headroom for any realistic deployment
    /// (load-balanced gateway clusters have O(tens) of peers); the cap
    /// exists strictly as a memory-DoS guard.
    static constexpr std::size_t kTrustedGatewayCap = 1024;

    /// Test hook: number of entries currently in the trusted-gateway map.
    /// Mirrors `yuzu_trusted_gateway_peer_set_size` for unit tests that
    /// don't want to scrape the Prometheus surface.
    std::size_t trusted_gateway_peer_count() const;

    /// Test hook: subtract `offset` from every entry's last_seen, then
    /// re-publish the gauge. Pushes entries toward (or past) the TTL
    /// boundary without sleeping. Production code MUST NOT call this —
    /// no caller in `server/core/src/**` references it.
    void expire_trusted_gateway_for_test(std::chrono::seconds offset);

    /// Test hook: age the live-presence cache by one full `kPresenceCacheTtl`, so the next
    /// `live_presence()` call sees a cache at least a TTL old and re-reads through the
    /// presence reader instead of serving the cached copy — through the same `>=
    /// kPresenceCacheTtl` comparison production uses, without sleeping. Works on a
    /// never-fetched cache too (it is already stale). Production code MUST NOT call this
    /// — no caller in `server/core/src/**` references it.
    void expire_presence_cache_for_test();

    /// Test hook: age every cached plugin-capability entry by `by`, so a test can place an entry
    /// inside or beyond `kMaxStaleServe` without sleeping.
    void age_plugin_cache_for_test(std::chrono::seconds by);

    /// W1.5 / #823: install the device-token store so `register_agent`
    /// revokes any device tokens bound to a previous incarnation of the
    /// same agent_id whenever a re-registration is detected. Optional —
    /// if never called, register_agent behaves as before and stale
    /// tokens survive re-registration. Wiring lives behind a setter rather
    /// than the constructor to avoid disturbing the existing AgentRegistry
    /// construction sites, and because production `server.cpp` does not
    /// yet construct a DeviceTokenStore (the call site exists in tests
    /// today; the invariant lands now so it can't be forgotten when the
    /// production wiring catches up).
    ///
    /// Thread contract: holds the registry mutex so a concurrent
    /// `register_agent` cannot observe a partially-installed pointer.
    /// In practice the only caller is the startup wiring path, but the
    /// lock costs nothing and removes a footgun. `register_agent` itself
    /// only reads this pointer under `mu_` — the revoke call it makes
    /// through it runs OFF the lock (#3401; see the .cpp).
    void set_device_token_store(DeviceTokenStore* store);

    /// Test hook: fires once, synchronously, in the calling thread between `register_agent`'s
    /// phase 1 (revoke) and phase 2 (install) — the exact window in which a concurrent
    /// registration for the same `agent_id` can complete and install its own session. Setting
    /// this to a callback that itself calls `register_agent` again deterministically exercises
    /// the supersede-detection path without real threads or timing (mirrors the
    /// `inject_*_fault_for_test` seams in `mcp_stream.hpp`). Cleared after firing — a callback
    /// that re-arms it will recurse. Production code MUST NOT call this — no caller in
    /// `server/core/src/**` references it.
    ///
    /// Single-threaded test use only: the member this sets is read/moved/cleared inside
    /// `register_agent` with no synchronization of its own (guarded neither by `mu_` nor a
    /// dedicated lock — deliberately, since the whole point of this hook is a same-thread,
    /// synchronous interleave rather than a real race). Setting it from one thread while another
    /// thread's `register_agent` call may read or fire it is a data race; every test using this
    /// hook must do so single-threaded (set, call the one `register_agent` that fires it, done).
    void set_register_agent_interleave_hook_for_test(std::function<void()> hook);

    // PLAN item 3 (provenance not syntax): only a `ClassifiedCommand` — mintable
    // ONLY by `ServerImpl::build_classified_command` (or the test-only door) —
    // can reach either of these. A hand-built `pb::CommandRequest` has no
    // overload to bind to; this is a compile-time invariant, not a runtime
    // check (`tests/unit/server/test_dispatch_chokepoint.cpp` pins it).
    //
    // Send a command to a specific agent. Returns false if agent not found,
    // the defensive dispatch_tag check fails, the routed-path gateway-capability
    // check refuses it (PLAN item 5), or the write itself failed. For gateway
    // agents (no local stream), adds to gateway_pending and returns true.
    bool send_to(const std::string& agent_id, const ClassifiedCommand& cmd);

    // Send command to all connected agents. Returns count of agents actually
    // reached — an agent refused by the defensive tag check or the routed-path
    // gateway-capability check (PLAN item 5) is silently excluded from the count,
    // never treated as an error for the other recipients.
    int send_to_all(const ClassifiedCommand& cmd);

    // WS-4 4.2b Task C: fallback-ONLY queue for an agent this replica has NO
    // local session for at all — or (#5685 hp-1) one whose local session
    // `lacks_local_delivery_path` (the precondition every caller must have
    // already established — this method does not itself check `agents_`,
    // except to apply the #5294 per-OS kill switch to a local session's OS).
    // The caller (`GatewayRouteFallback`, dispatch_route_fallback.hpp) has
    // already resolved `cluster_id` from a BATCHED GatewayRouteStore
    // directory read. Mirrors `send_to`'s existing gateway_node branch: the
    // same defensive `tag_is_valid` check, the same `gw_pending_` queue —
    // just keyed off a directory-resolved cluster rather than a live
    // session's advertised `gateway_node`. Returns false only on a
    // malformed dispatch tag (the defensive check); queuing itself cannot
    // fail. Returns false too when the #5294 kill switch withholds the local
    // session's OS. NEVER call this for an agent whose local session CAN
    // deliver — `send_to` is the sole path for that (this method has no
    // capability advertisement to check).
    bool send_via_directory(const std::string& agent_id, const ClassifiedCommand& cmd,
                            const std::string& cluster_id);

    struct GatewayPendingCmd {
        std::string agent_id;
        // Unwrapped to the raw wire type on purpose: by the time a command is
        // queued here, `send_to`/`send_to_all` have already required a
        // `ClassifiedCommand` to reach this point — the provenance guarantee
        // has already done its job, and `forward_gateway_pending` (server.cpp)
        // only re-wraps this into a `SendCommandRequest`, never re-decides
        // classification or authorization.
        pb::CommandRequest cmd;
        /// WS-4 4.2b Task C introduced this field for the GatewayRouteStore
        /// directory FALLBACK path (`send_via_directory`) alone, "carried
        /// through for 4.3, inert until then." WS-4 4.3 makes it live and
        /// extends population to the far more common `send_to`/`send_to_all`
        /// gateway-session path too (`AgentSession::cluster_id`, stamped by
        /// `set_gateway_route`) — `nullopt` now means "no cluster identity
        /// available" (a direct agent, or a gateway build predating 4.1/4.3),
        /// not "not the fallback path." `forward_gateway_pending`
        /// (server.cpp) resolves this against the configured per-cluster
        /// stub map; `nullopt`/empty resolves to the legacy single stub.
        std::optional<std::string> cluster_id;
    };

    std::vector<GatewayPendingCmd> drain_gateway_pending();

    /// Governance F2: protective command ids remembered per session (`AgentSession::protective_awaiting`).
    static constexpr std::size_t kMaxProtectiveAwaiting = 64;
    /// True, once, when `command_id` is a protective command this server wrote to `agent_id`'s
    /// current direct stream and has not yet seen answered terminally: the caller then admits
    /// the answer on the ingest gate's protective route. Consumes the record. Never decided from
    /// the frame's own plugin or action.
    [[nodiscard]] bool take_protective_answer(const std::string& agent_id,
                                              const std::string& command_id);

    bool has_any() const;

    // HA WS-5 governance hardening (external review finding, 2026-09-22):
    // has_any() above is LOCAL-ONLY (!agents_.empty()) and predates presence
    // entirely — two REST dispatch entrypoints (command_routes.cpp,
    // server.cpp's forward_legacy_command) use it as a cheap pre-dispatch
    // 503-short-circuit, which on a replica holding zero local sessions but
    // a healthy presence-visible fleet (the ordinary HA topology this slice
    // exists to support) rejected every dispatch with "no agent connected"
    // BEFORE all_ids()/evaluate_scope() or any presence lookup ever ran —
    // deterministic, not a race. This is the presence-aware replacement:
    // local_any first (cheap, matches has_any()'s existing fast path when
    // true), then live_presence() (already cached, kPresenceCacheTtl) only
    // when the fleet looks empty locally.
    [[nodiscard]] bool has_any_reachable() const;

    std::string display_name(const std::string& agent_id) const;

    // Build JSON array of all agents for the web UI (structured).
    nlohmann::json to_json_obj() const;

    // Build JSON array as a serialized string.
    std::string to_json() const;

    // Per-action description map: "plugin.action" -> human-readable description.
    static const std::unordered_map<std::string, std::string>& action_descriptions();

    /// WP06 F31: the predicate that decides which agent-reported (plugin, action) pairs may appear
    /// in the served plugin catalogue (`help_json` and the dashboard help): the server's
    /// capability catalogue (`CommandCapabilityRegistry::classify`). UNSET = nothing agent-reported
    /// is served (fail closed). Does not touch `plugin_names` (Echo gating, heartbeat logic).
    using CatalogueFilterFn = std::function<bool(std::string_view plugin, std::string_view action)>;
    void set_catalogue_filter(CatalogueFilterFn fn);

    // Build help catalog: deduplicated plugin metadata across all agents.
    std::string help_json() const;

    // Render help table as HTML fragment (thead + tbody rows).
    std::string help_html(std::string_view filter = "") const;

    // Render autocomplete dropdown items as HTML.
    std::string autocomplete_html(std::string_view query) const;

    // Render command palette instruction results as HTML.
    std::string palette_html(std::string_view query) const;

    // Get list of all agent IDs. HA WS-5 (ADR-2002 §7a): merges in any
    // cross-replica presence row (see configure_presence below) for an id
    // this replica has no local session for — local ids always take
    // precedence, no id is ever duplicated. Unconfigured (no presence store
    // wired), this is byte-identical to the pre-WS-5 local-only behavior.
    std::vector<std::string> all_ids(bool* degraded = nullptr) const;

    // The ids of the sessions held ON THIS REPLICA only, under the same lock all_ids() takes, and
    // with NO presence read at all: nothing here can fail, be truncated or hit Postgres. The
    // Hardware list uses it for the part of "online" the database cannot know (a session whose
    // row has not recorded a session id yet) and takes the rest of "online" from the roster read
    // itself (#7566), so a failed or truncated presence read can no longer turn connected devices
    // into Offline. Everything that must see other replicas' agents keeps using all_ids().
    [[nodiscard]] std::vector<std::string> local_ids() const;

    // Count of `all_ids()` (local sessions UNION cached durable presence)
    // without materialising the id list. Unlike `all_ids()`, a degraded
    // presence read is a typed `std::unexpected` — never a silently
    // local-only count — because the Home readout renders "unavailable", not
    // a smaller number. For an exact online count past the cap use
    // `OfflineEndpointStore::fleet_state_counts().live` (SQL COUNT). NOTE: a presence set past
    // `OfflineEndpointStore::kQueryRowCap` is `Truncated` and therefore
    // unavailable here; not measured at fleet scale. NOT CONFINED: a fleet-wide
    // count — callers must hold the fleet-read gate AND have `scope == nullopt`.
    [[nodiscard]] std::expected<std::size_t, PresenceReadError> known_agent_count() const;

    // Local-only agent count, under the SAME lock all_ids() uses — never
    // includes presence. Exposed for tests/diagnostics; NOT used by
    // dispatch_confined_arms.hpp's fast-path gate (see has_remote_presence
    // below and its own doc comment for why a two-call size comparison is
    // racy and this single-call membership check replaced it, governance
    // Gate 4 unhappy-path finding, 2026-09-22).
    [[nodiscard]] std::size_t local_agent_count() const;

    // HA WS-5 governance hardening (Gate 4 unhappy-path finding, 2026-09-22):
    // returns true iff ANY of `ids` is NOT in the local live registry, under
    // ONE lock acquisition against the registry's CURRENT state — replaces
    // the two-call `known_agent_ids().size() == local_agent_count()`
    // comparison `confined_broadcast`'s fast-path gate originally used.
    // That comparison raced: `local_agent_count()` and `known_agent_ids()`
    // (→ all_ids()) are two SEPARATE lock acquisitions, so concurrent local
    // registry churn between them could make the SIZES coincidentally match
    // while the SETS differ (a local disconnect and a presence addition
    // canceling out numerically) — silently taking the fast path
    // (`send_to_all_unfiltered`, which re-walks a FRESH local snapshot and
    // has no per-id directory-fallback hook) while `ids` genuinely contained
    // a presence-only id, with no `not_sent` entry and no metric to catch
    // it. This method instead does a DIRECT membership check against `ids`
    // (already fetched by the caller) — self-correcting in the safe
    // direction: if an id in `ids` was presence-only at fetch time but has
    // since genuinely registered locally, this correctly reports "no longer
    // remote" and the fast path (which walks the CURRENT registry) reaches
    // it anyway.
    //
    // #5685 hp-1: ALSO true when an id has a local session that
    // `lacks_local_delivery_path` — `send_to_all` skips such a session, so the
    // unfiltered fast path would silently drop an agent the directory can reach.
    [[nodiscard]] bool has_remote_presence(const std::vector<std::string>& ids) const;

    /// HA WS-5 #5685 hp-1: true iff this replica holds a session for `agent_id`
    /// that `send_to` cannot deliver on: an EMPTY `gateway_node` AND no
    /// Subscribe stream. That is the state a non-owning replica's CONNECTED
    /// leaves behind (the CONNECTED was handled elsewhere, so the local
    /// session never learns its placement), and it shadowed the directory
    /// fallback, which used to consult the store only on a TOTAL local miss.
    /// It is exactly the state in which `send_to` returns false, so routing
    /// such an id to the directory can change no outcome that used to succeed:
    /// a direct agent has a stream, a gateway agent has a `gateway_node`. False
    /// for an unknown id (that is a plain local miss, handled by the caller).
    /// Takes `mu_` only to copy the session pointer, then only TRY-locks
    /// `stream_mu` (never both at once): a held `stream_mu` means the
    /// connection fields are being read or published, and is reported as HAVING
    /// a path. `stream_mu` is never held across a stream write, so a caller of
    /// this never waits on one.
    [[nodiscard]] bool lacks_local_delivery_path(const std::string& agent_id) const;

    /// What `GatewayRouteFallback::prepare` asks per candidate, in ONE registry lookup: true when
    /// there is no local session at all, or the session `lacks_local_delivery_path`.
    [[nodiscard]] bool needs_directory_consult(const std::string& agent_id) const;

    // HA WS-5 (ADR-2002 §7a): wires the durable cross-replica presence store
    // that all_ids()/evaluate_scope() merge in for ids absent from the local
    // live registry. `ttl` bounds how stale a presence row may be and still
    // count as live — pass the same window `reap_stale_sessions` uses
    // (`cfg_.session_timeout`), so a single replica's presence-derived
    // liveness window matches its own local one. Called once during server
    // wiring; unset (default) = local-only behavior, unchanged from
    // pre-WS-5. Non-owning — the caller (ServerImpl) outlives this registry.
    void configure_presence(OfflineEndpointStore* store, std::chrono::seconds ttl);

    /// Injectable presence read (the single `query_live_ids` seam). Tests feed
    /// a stub; the store overload binds `store->query_live_ids`. The reader runs
    /// under `presence_cache_mu_` (non-recursive), so it must not call back into
    /// the registry (`all_ids`, `evaluate_scope`, `ids_with_os`,
    /// `has_remote_presence`) or it self-deadlocks.
    using PresenceReadFn = std::function<
        std::expected<std::vector<PresenceIdentity>, PresenceReadError>(std::chrono::seconds)>;
    /// Injectable "live ids whose recorded plugin list lacks `plugin`" read (the
    /// `query_live_ids_without_plugin` seam). Bound by the store overload of `configure_presence`;
    /// tests may feed a stub through `configure_presence_plugin_reader`.
    using PluginMissingReadFn = std::function<
        std::expected<std::vector<PluginAbsence>, PresenceReadError>(std::chrono::seconds,
                                                                     std::string_view)>;
    void configure_presence_plugin_reader(PluginMissingReadFn reader,
                                          std::chrono::seconds ttl = std::chrono::hours{1});
    /// Injectable CONFIRMATION read for a plugin-absence verdict (#5685 follow-up): given the
    /// (agent, session) claims of the candidates, the ids whose ROUTABLE directory row
    /// (`agent_routes`) still names that session; `nullopt` is a degraded read. Production binds
    /// `make_route_session_confirmer(GatewayRouteStore&)` (plugin_absence_confirmation.hpp) in
    /// `server.cpp`. It runs with NO registry lock held and must not call back into the registry.
    /// Unset (or degraded) means no cross-replica absence is ever withheld: fail open. Counted on
    /// `yuzu_server_plugin_absence_confirm_total{outcome}` (seeded here).
    using RouteSessionReadFn = RouteSessionConfirmFn;
    void configure_route_session_reader(RouteSessionReadFn reader);
    /// Test-facing overload: assigns the reader AND the TTL it is called with.
    void configure_presence(PresenceReadFn reader, std::chrono::seconds ttl);

    // Look up the agent_id that was registered for a given Subscribe call.
    std::string find_agent_by_stream(
        grpc::ServerReaderWriter<pb::CommandRequest, pb::CommandResponse>* stream) const;

    std::size_t agent_count() const;

    /// Server-held sessions whose agent reports the retired `tar` plugin and no `echo` (not an
    /// Echo agent: its corruption signal is never read). A count over this replica's sessions,
    /// so a true zero; published by the health sweep as yuzu_fleet_retired_tar_plugin_agents.
    std::size_t retired_tar_only_count() const;

    // Map a session_id to an agent_id (gateway registration; a direct Subscribe maps through
    // set_stream).
    void map_session(const std::string& session_id, const std::string& agent_id);

    // Look up agent session by session_id (for heartbeat validation).
    std::shared_ptr<AgentSession> find_by_session(std::string_view session_id) const;

    // Get a session by agent_id (for scope evaluation).
    std::shared_ptr<AgentSession> get_session(const std::string& agent_id) const;

    /// True iff the registry's current session for `agent_id` carries `session_id`.
    /// Compares under `mu_` — reading `get_session(...)->session_id` after the lock is
    /// released races the owner's session replacement.
    [[nodiscard]] bool session_is(const std::string& agent_id, const std::string& session_id) const;
    /// Copy of the current session id for `agent_id` (empty if none), read under `mu_`.
    [[nodiscard]] std::string session_id_of(const std::string& agent_id) const;

    // #3424/#3511: ids POSITIVELY known to lack `plugin`, for
    // dispatch_confined_arms's plugin-presence filter. One locked pass over
    // every session, same shape as all_ids() above. An agent with an EMPTY
    // plugin_names (never registered with a plugin list -- a fresh
    // registration race, a degraded AgentInfo, or any future caller that
    // legitimately omits it) is never included: absence of DATA is not
    // evidence of absence of the PLUGIN, and the caller-visible effect of a
    // false positive here (a dispatch silently withheld from a real, present
    // agent) is worse than the caller-visible effect of a false negative (the
    // pre-existing #3511 behaviour: the agent finds out itself, same as
    // today). plugin_names is populated once at register_agent from the
    // agent's self-reported inventory and never refreshed until the agent's
    // next re-register -- a plugin installed since is not visible here until
    // then; documented at the call site, not re-litigated per caller.
    //
    // Protective-action exemption: a protective (plugin, action) pair
    // (yuzu::protective) always yields the empty set -- the registration-time
    // inventory is stale until reconnect, so it must never strand a
    // quarantine/Guardian dispatch; a device that genuinely lacks the plugin
    // answers "plugin not found" itself, which is observable, unlike a
    // server-side withhold.
    //
    // #5685 follow-up: ALSO merges ids with NO local session whose durable presence row records a
    // plugin list lacking `plugin` (`OfflineEndpointStore::query_live_ids_without_plugin`), so a
    // replica that does not own an agent's session still reports plugin_not_found for it. Local
    // wins (a local session is judged by its own list, as in `ids_with_os`); an agent with no
    // recorded list is unknown and fails open; a degraded read fails open too (the cached
    // failure is served for `kPresenceCacheTtl`, the store counts it).
    //
    // A cross-replica absence is only a CANDIDATE (cached for `kPresenceCacheTtl`): it is withheld
    // only while the agent's ROUTABLE directory row, read per call through the
    // `RouteSessionReadFn`, still names the session that published the list. A re-registered
    // agent's row names the new session, so the old list stops applying at once; no row, an
    // unroutable row, a degraded read or an unwired reader fail open.
    std::unordered_set<std::string> ids_missing_plugin(std::string_view plugin,
                                                       std::string_view action) const;

    // #5294: ids whose KNOWN agent OS (local session `os`, else the
    // cross-replica presence row's `os`; local wins) is in `os_values` -- the
    // targets a per-OS kill switch withholds. Empty `os_values` -> empty set
    // with NO presence read (zero cost for every dispatch without a per-OS
    // row). An id with an empty `os` everywhere is never included (absence of
    // data is not a killed OS). A degraded presence read with a non-empty
    // `os_values` returns the error: the caller refuses the dispatch rather
    // than silently narrowing enforcement to this replica's local sessions.
    [[nodiscard]] std::expected<std::unordered_set<std::string>, PresenceReadError>
    ids_with_os(const std::unordered_set<std::string>& os_values) const;

    // Evaluate a scope expression against all agents (local + cross-replica
    // presence), return matching agent IDs. `rs_store` resolves the
    // `from_result_set:<id>` scope kind (capability §30) to per-device
    // membership, scoped to `principal`: a referenced set that `principal`
    // does not own now ABORTS the whole evaluation (#4981 PR-1 Finding A/A3 —
    // see the Kind list below; it no longer silently resolves to an empty,
    // non-matching membership, closing the TOCTOU window a fail-open
    // "not-owned == not-found" collapse left between a caller's own
    // pre-dispatch ownership gate and this preload). Pass the dispatching
    // operator as `principal` on every command path. Leaving `rs_store` null
    // (with `principal` empty) is safe ONLY for a scope expression that
    // contains NO from_result_set: atom — that is a CALLER OBLIGATION, not an
    // invariant this function can supply: nothing filters the atom out of a
    // parsed expression, so a no-store call site whose expression might carry
    // one (e.g. an operator-authored rule scope) must treat an error as
    // "unresolvable here — match nothing" (governance H1, 2026-07-29). A
    // caller that never wires a ResultSetStore/principal by design (the
    // Guardian push paths) should call `evaluate_scope_local` below instead,
    // which shares this resolver but is guaranteed never to fail for a
    // presence reason.
    // Aliases must be pre-resolved
    // to canonical ids by the caller. A genuinely offline/decommissioned
    // agent (absent from BOTH the local live registry and — HA WS-5,
    // ADR-2002 §7a — cross-replica presence, when configured via
    // configure_presence) drops silently; an agent connected to a DIFFERENT
    // replica no longer drops merely for that reason — see
    // configure_presence's doc comment.
    //
    // Returns `std::unexpected<ScopeEvalError>` (ADR-0036 + 2026-07-26 B2
    // fail-closed contract, widened per governance H1 2026-07-29, again per
    // ADR-0045, and again per #4981 PR-1 Findings A+B) — see
    // `scope_eval_error.hpp`'s `ScopeEvalError::Kind` for the authoritative
    // case list (this comment used to enumerate five nullopt cases directly;
    // that list is now the enum, so it cannot drift from the code):
    //   - Kind::Unresolvable — a from_result_set:/props.<key> atom is present
    //     but the respective store (`rs_store`/`props_store`) is null: the
    //     atom cannot be resolved AT ALL here. (Previously this silently
    //     evaluated the atom false; under a NOT combinator that inverted to a
    //     fleet-wide match.)
    //   - Kind::PrincipalUnresolved — a from_result_set: atom is present but
    //     `principal` is empty (e.g. a dispatch path that recovers the
    //     principal from an execution row's `dispatched_by` and that lookup
    //     missed). A real store exists but there is no owner to resolve
    //     against.
    //   - Kind::StoreDegraded — a wired store's preload hit a genuine
    //     Postgres error mid-scan (`member_set_owned`, tag/props bulk
    //     `get_values_for_keys`) — NEVER a partial/degraded membership map.
    //   - Kind::OwnerCheckFailed — a referenced result set is absent,
    //     expired, or not owned by `principal` (#4981 PR-1 A1/A3 — collapsed
    //     from `ResultSetError::NotFound`/`NotOwner` so a caller can never
    //     distinguish the two). `detail` carries the failing result-set id.
    //   - Kind::PresenceDegraded — the cross-replica presence read
    //     (`live_presence()`) could not answer (#4981 PR-1 Finding B). Never
    //     produced by `evaluate_scope_local`, which never consults presence.
    // All five are the same fail-open shape: under a NOT combinator, an atom
    // that resolves "no match" silently INVERTS to "matches every agent" — a
    // fleet-wide dispatch/arm, not a theoretical hardening gap. Every caller
    // that dispatches/enforces/targets on this result MUST treat an error as
    // "abort — do not proceed" (dispatch paths) or "match nothing" (push
    // paths, where arming nothing is the safe direction). NARROW: a scope
    // with NEITHER a from_result_set: NOR a props.<key> atom is completely
    // unaffected — value_or({}) is safe there.
    // `touch_referenced_result_sets` (#4981 PR-3, defaulted so every existing
    // call site compiles unchanged with zero behavior change): every OTHER
    // real dispatch/enforcement caller (command_routes.cpp's Scope arm,
    // wire_and_dispatch_confined, PolicyEvaluator::resolve_targets) leaves
    // this at its default `true`, preserving the existing
    // `rs_store->touch(rsid)` TTL-keep-alive side effect on every owned
    // `from_result_set:` reference this evaluation resolves (see the
    // from_result_set: preload block in the .cpp for the touch itself). The
    // ONE caller that passes `false` is the shared `preview_scope_targets`
    // evaluation closure (server.cpp's `scope_evaluate_fn`, bound into both
    // REST `POST /api/v1/scope/preview` and MCP `preview_scope_targets`) —
    // a read-only preview must not extend a result set's TTL merely for
    // being referenced in a dry-run scope check.
    std::expected<std::vector<std::string>, ScopeEvalError>
    evaluate_scope(const yuzu::scope::Expression& expr, const TagStore* tag_store,
                   const CustomPropertiesStore* props_store = nullptr,
                   ResultSetStore* rs_store = nullptr, std::string_view principal = {},
                   bool touch_referenced_result_sets = true) const;

    // #4981 PR-1 (Finding B, regression-prevention step B4): a sibling entry
    // point for a caller that by DESIGN never wires a ResultSetStore or a
    // principal — today the three Guardian push/reconcile call sites
    // (server.cpp: the heartbeat reconcile path and the two toggle-push
    // paths), which dispatch LOCAL-ONLY via send_system_reserved/send_to and
    // converge agents to exactly the pushed set on every full_sync push (see
    // guardian_push_builder.hpp), so presence was never relevant to them.
    // Shares the SAME resolver body as evaluate_scope (ONE implementation,
    // per the DRIFT CONTRACT discipline in the .cpp — never a second copy),
    // parameterized to skip the presence merge entirely: this can never
    // return `Kind::PresenceDegraded`, so a sustained presence-store outage
    // can never make this function silently disarm/re-arm a scoped Guardian
    // rule on every heartbeat. Matches every OTHER `Kind` exactly as
    // evaluate_scope does (from_result_set:/props.<key> atoms with no store
    // wired still abort `Unresolvable`, etc).
    std::expected<std::vector<std::string>, ScopeEvalError>
    evaluate_scope_local(const yuzu::scope::Expression& expr, const TagStore* tag_store,
                        const CustomPropertiesStore* props_store = nullptr) const;

    // Single-agent membership: is `agent_id` a member of `expr` under the
    // evaluate_scope_local population (sessions on THIS replica only, no
    // ResultSetStore, no principal, presence never consulted)? Built for a
    // caller that already knows the one agent it is deciding for (the Guardian
    // heartbeat reconcile) and must not build the whole fleet's matching-id
    // vector or run the fleet-wide tag/props scans to find out. Cost: one
    // brief mu_ lookup plus, only when the expression references tag:<key> /
    // props.<key>, one PK read per store for that agent. mu_ is NEVER held
    // across a store read.
    //
    // This is a SYSTEM targeting computation for the `__guard__` push path, NOT
    // an operator dispatch decision: operator surfaces decide who is reached
    // through dispatch_confined_arms.
    //
    // Resolution shares evaluate_scope_impl's per-attribute resolver
    // (resolve_scope_attribute in the .cpp), so for every agent a successful
    // result equals "id is in evaluate_scope_local(expr, tag_store,
    // props_store)" (tests/unit/server/test_agent_registry_scope_for_agent.cpp
    // asserts this for every scope_kind_catalog() kind and the combinators).
    //
    // Results:
    //   - true / false -- member / not a member.
    //   - false when `agent_id` is empty, longer than auth::kMaxAgentIdLength or contains a
    //     NUL byte (checked after the Unresolvable checks below), decided BEFORE any session
    //     lookup or store read (defence in
    //     depth; the evaluator does not rely on the stores' own guards).
    //   - false when `agent_id` has no session on this replica (LocalOnly
    //     never includes presence-only ids), WITHOUT any store read. This
    //     differs from evaluate_scope_local only in that a degraded store is
    //     not surfaced for an agent that has no session to decide about.
    //   - Kind::Unresolvable -- the expression has a from_result_set: atom
    //     (no ResultSetStore can be wired here), or a props.<key> atom with
    //     `props_store == nullptr`. Checked BEFORE the session lookup and
    //     without I/O, so it is returned for any agent id, exactly as
    //     evaluate_scope_local returns it for any fleet. A null `tag_store`
    //     with a tag:<key> atom does NOT abort: the session's scopable_tags
    //     are the fallback source (same as evaluate_scope_local).
    //   - Kind::StoreDegraded -- the agent's TagStore::get_tag_map or
    //     CustomPropertiesStore::get_property_map read failed. NEVER mapped to
    //     false: under a NOT combinator a swallowed read failure inverts to
    //     "member" (the ADR-0036 hazard). The caller must abort, not narrow.
    //   - Never PresenceDegraded, OwnerCheckFailed or PrincipalUnresolved.
    // Store-first tag precedence (#3295) is unchanged: a TagStore row for the
    // key wins, scopable_tags is consulted only when the store has no row.
    std::expected<bool, ScopeEvalError>
    evaluate_scope_for_agent(const std::string& agent_id, const yuzu::scope::Expression& expr,
                             const TagStore* tag_store,
                             const CustomPropertiesStore* props_store = nullptr) const;

private:
    mutable std::mutex mu_;
    std::unordered_map<std::string, std::shared_ptr<AgentSession>> agents_;
    // The served plugin catalogue (WP06 F31), recomputed only when `catalogue_gen_` moved.
    std::function<bool(std::string_view, std::string_view)> catalogue_filter_;
    std::uint64_t catalogue_gen_{0};
    mutable std::uint64_t catalogue_cache_gen_{~std::uint64_t{0}};
    mutable std::vector<PluginMeta> catalogue_cache_;
    [[nodiscard]] const std::vector<PluginMeta>& catalogue_locked() const;
    /// Entries of agents_ with retired_tar_only, kept at every insert, replace and erase (guarded
    /// by mu_), so the health sweep reads it in O(1) instead of scanning the fleet under the
    /// routing lock.
    std::size_t retired_tar_only_n_ = 0;
    std::unordered_map<std::string, std::string> session_to_agent_;
    EventBus& bus_;
    yuzu::MetricsRegistry& metrics_;

    /// `map_session`'s body. Caller holds `mu_`.
    void map_session_locked(const std::string& session_id, const std::string& agent_id);
    /// The one send path of `send_to` and `send_to_all`: queue `cmd` for a gateway-routed session,
    /// or write it on the direct stream under `deadline`. Returns whether it was queued, or what
    /// the write returned. Caller holds `s.write_mu`.
    bool deliver(AgentSession& s, const std::string& agent_id, const ClassifiedCommand& cmd,
                 std::chrono::seconds deadline);
    /// Cancels a direct stream whose command write is still in flight at its deadline. This
    /// registry's own instance, so the bound cannot be left unwired.
    OtaTransferWatchdog write_watchdog_;

    /// HA WS-5 (ADR-2002 §7a). Empty = presence unconfigured (local-only
    /// behavior, unchanged from pre-WS-5). Set once via configure_presence
    /// during server wiring, read (without mu_ held — a Postgres round trip
    /// must never run under the same lock register_agent/send_to/
    /// evaluate_scope contend on) by all_ids() and evaluate_scope(). The
    /// production binding borrows the `OfflineEndpointStore*` non-owning:
    /// server teardown nulls it via `configure_presence(nullptr, ...)` BEFORE
    /// `offline_endpoint_store_.reset()` (test_store_wiring_order.cpp).
    /// Protective-action exemption: the one `query_live_ids` caller path.
    PresenceReadFn presence_reader_;
    std::chrono::seconds presence_ttl_{90};

    /// HA WS-5 governance hardening (Gate 3 performance + sre, 2026-09-22):
    /// a bare `query_live_ids(...)` on every all_ids()/
    /// evaluate_scope() call put a synchronous Postgres round trip on paths
    /// that were previously pure in-memory on EVERY deployment — presence is
    /// wired unconditionally at boot whenever `OfflineEndpointStore`
    /// constructs, not gated behind an HA/2nd-replica signal (none exists).
    /// This collapses arbitrarily many callers within `kPresenceCacheTtl` of
    /// each other into ONE Postgres query, on the SAME read-cache mutex
    /// (deliberately separate from `mu_` — the whole point of keeping the
    /// Postgres read off `mu_` is defeated if a second lock serializes it
    /// against that one instead). A `kPresenceCacheTtl`-stale read is
    /// harmless here specifically because presence is already an
    /// eventually-consistent, over-inclusion-safe signal (bounded by
    /// `presence_ttl_`, itself ~90s) — a few extra seconds of read staleness
    /// on top of that is a negligible relative addition, never a new
    /// correctness class. `live_presence()` is the ONLY caller of
    /// `query_live_ids` (via `presence_reader_`); all_ids()/evaluate_scope() must
    /// route through it, never call query_live_ids directly.
    ///
    /// #4981 PR-1 (Finding B2): the cache holds the `std::expected` itself,
    /// negative-caching a degraded read for the SAME `kPresenceCacheTtl`
    /// window a success is cached for. Without this, a SUSTAINED
    /// presence-store outage would make every single `evaluate_scope`/
    /// `all_ids()` call within the outage pay the full query-acquire-timeout
    /// cost (`kQueryAcquireTimeout`, offline_endpoint_store.cpp) — e.g. the
    /// policy evaluator's per-tick sweep over N policies would pay N × that
    /// timeout, every tick, for the whole outage.
    static constexpr std::chrono::seconds kPresenceCacheTtl{3};
    mutable std::mutex presence_cache_mu_;
    mutable std::expected<std::vector<PresenceIdentity>, PresenceReadError> presence_cache_{
        std::vector<PresenceIdentity>{}};
    mutable std::chrono::steady_clock::time_point presence_cache_at_{};

    /// #5685 follow-up (plugin-capability visibility): the cross-replica "live ids whose published
    /// plugin list lacks `plugin`" read and its per-plugin cache (a success OR a failure, held for
    /// `kPresenceCacheTtl`). A DEDICATED mutex, never `presence_cache_mu_`: the reader is a
    /// Postgres query and runs with NO registry lock held (single-flight per plugin through
    /// `missing_plugin_inflight_`), so it can never stall `live_presence()` or an unrelated
    /// dispatch. A cached failure is a null pointer (callers fail open). The result is shared, not
    /// copied, because it can be fleet-sized.
    using MissingPluginIds = std::shared_ptr<const std::vector<PluginAbsence>>;
    struct MissingPluginCacheEntry {
        std::chrono::steady_clock::time_point at{};
        MissingPluginIds ids;
    };
    static constexpr std::size_t kMissingPluginCacheMax = 64;
    /// A refresh in flight lets other callers serve the previous entry only while it is this
    /// recent; an older one fails open instead.
    static constexpr std::chrono::seconds kMaxStaleServe{30};
    mutable std::mutex missing_plugin_mu_;
    PluginMissingReadFn presence_missing_plugin_reader_;
    RouteSessionReadFn route_session_reader_; ///< guarded by `missing_plugin_mu_`
    /// At most this many confirmation reads may be in flight at once. Each holds a pool lease and
    /// builds fleet-sized arrays, and the pool is shared with presence upserts, lease renewals and
    /// registration, so a dispatch burst must not be able to take it over. A caller past the cap
    /// is shed: it withholds nothing (fail open) and is counted `outcome="shed"`.
    static constexpr int kMaxConcurrentConfirms = 2;
    mutable std::atomic<int> confirms_in_flight_{0};
    /// Steady-clock ms of the last warn for a degraded or shed confirmation (rate limit).
    /// Starts one interval in the past so the FIRST warning is never suppressed, whatever the
    /// steady clock reads at process start.
    mutable std::atomic<std::int64_t> confirm_warn_at_ms_{-60'000};
    std::chrono::seconds missing_plugin_ttl_{};
    mutable std::unordered_map<std::string, MissingPluginCacheEntry> missing_plugin_cache_;
    mutable std::unordered_set<std::string> missing_plugin_inflight_;

    /// Returns the cached (or freshly-fetched, if stale/first-call) live
    /// presence set — or the cached/fresh `PresenceReadError` on a degraded
    /// read (#4981 PR-1 Finding B). Always acquires `presence_cache_mu_` first, so
    /// `configure_presence` can never race a read; when presence is unconfigured
    /// (`presence_reader_` empty) it then returns success-empty — the common
    /// single-replica case pays one uncontended mutex acquisition plus the
    /// pointer check, and can never fail this way.
    std::expected<std::vector<PresenceIdentity>, PresenceReadError> live_presence() const;

    /// Cached cross-replica "live ids lacking `plugin`" read; null when no reader is wired or the
    /// read degraded (callers fail open). Takes only `missing_plugin_mu_`, never across the read.
    MissingPluginIds missing_plugin_from_presence(std::string_view plugin) const;

    /// Row count of the cached live-presence set (refreshing it like `live_presence()` does, but
    /// without copying it out); 0 when presence is not wired, nullopt on a degraded read.
    std::optional<std::size_t> presence_row_count() const;
    /// Refreshes `presence_cache_` when stale. Caller holds `presence_cache_mu_`.
    void refresh_presence_cache_locked() const;

    // #4981 PR-1 (Finding B4): which agent population evaluate_scope_impl
    // considers. `LocalOnly` skips the live_presence() call AND the
    // presence-merge loop entirely — it is the reason evaluate_scope_local
    // can never return Kind::PresenceDegraded. Kept file-private (not part of
    // the public evaluate_scope/evaluate_scope_local split callers see).
    enum class ScopePopulation { Fleet, LocalOnly };

    // Shared resolver body for evaluate_scope/evaluate_scope_local — see the
    // DRIFT CONTRACT comment on resolve_scope_attribute in agent_registry.cpp
    // (the ONE per-attribute resolver, shared with evaluate_scope_for_agent):
    // this is the ONE implementation the two public entry points wrap, never
    // a second copy. `touch_referenced_result_sets`
    // is an ORTHOGONAL axis to `population` (#4981 PR-3) — see evaluate_scope's
    // own doc comment above; evaluate_scope_local always passes `true` here,
    // which is a no-op in practice since it also always passes a null
    // `rs_store`, so the touch call site can never execute for LocalOnly.
    std::expected<std::vector<std::string>, ScopeEvalError>
    evaluate_scope_impl(const yuzu::scope::Expression& expr, const TagStore* tag_store,
                        const CustomPropertiesStore* props_store, ResultSetStore* rs_store,
                        std::string_view principal, ScopePopulation population,
                        bool touch_referenced_result_sets) const;

    std::mutex gw_pending_mu_;
    std::vector<GatewayPendingCmd> gw_pending_;

    /// #826 + W1.3 R2: trusted gateway peer-IPs → last_seen timestamp
    /// (steady_clock). Lookups are read-mostly (every Subscribe consults
    /// the map, inserts happen only on ProxyRegister success). Could be a
    /// `shared_mutex`, but the map is small (capped at
    /// `kTrustedGatewayCap`) and contention is negligible — keep a plain
    /// `mutex` for simplicity.
    ///
    /// Map (not set) so insert/refresh-on-existing-key updates the
    /// last_seen timestamp in-place, and stale entries can be swept by
    /// last_seen. Eviction policy: TTL (kTrustedGatewayTtl) at lookup
    /// time; opportunistic sweep on every insert; oldest-first eviction
    /// when at cap.
    mutable std::mutex trusted_gateway_mu_;
    std::unordered_map<std::string, std::chrono::steady_clock::time_point>
        trusted_gateway_peer_ips_;

    /// W1.3 R2: shared eviction-and-publish helper called by
    /// `note_trusted_gateway_peer`. Sweeps any entry older than
    /// kTrustedGatewayTtl, then if the map is at kTrustedGatewayCap
    /// removes the single oldest entry. Caller MUST hold
    /// `trusted_gateway_mu_`. Republishes the Prometheus gauge after the
    /// edit lands.
    void sweep_and_publish_trusted_gateway_locked();

    /// W1.5 / #823: optional device-token store used by `register_agent`
    /// to revoke stale tokens on re-registration. Guarded by `mu_` (set
    /// via `set_device_token_store`, read inside `register_agent`).
    ///
    /// Non-owning. `AgentRegistry` never constructs, destroys, or extends the lifetime of the
    /// pointee — the owner (test-scoped `DeviceTokenStore` instances only, today; the server's
    /// long-lived one once a wiring PR lands) MUST outlive this registry, or call
    /// `set_device_token_store(nullptr)` before its own destruction. There is NO production
    /// caller of `set_device_token_store` today (`server.cpp` never invokes it; the pointer stays
    /// `nullptr` in production, matching this store's own dormancy record). Once a wiring PR adds
    /// one, it MUST be one-time startup wiring, before any `register_agent` call can race it — a
    /// re-call mid-lifetime would need the same care `set_stream`/`clear_stream` already take
    /// around a session's raw pointers.
    DeviceTokenStore* device_token_store_{nullptr};

    /// Test-only, see `set_register_agent_interleave_hook_for_test`.
    std::function<void()> register_agent_interleave_hook_for_test_;
};

// -- Scope kind discovery catalog ---------------------------------------------
//
// One row per scope-expression ATTRIBUTE kind the `evaluate_scope` resolver
// (agent_registry.cpp, `resolve_scope_attribute`) knows
// how to answer. Deliberately colocated with `evaluate_scope` rather than in
// the discovery module (`discover_routes.cpp`) so a reviewer touching the
// resolver sees this list in the same diff hunk / file.
//
// Does NOT cover the two GROUND kinds (`__all__`, `group:<name>`) — those are
// short-circuited by call sites BEFORE a scope expression ever reaches
// yuzu::scope::parse/evaluate (see docs/scope-walking-design.md §"Scope kind"
// and the `scope != "__all__"` guards in server.cpp / dashboard_routes.cpp),
// so they are never seen by this resolver and are listed separately by the
// discovery route.
//
// DRIFT CONTRACT: any NEW `if (key == ...)` / `key.starts_with(...)` branch
// added to `resolve_scope_attribute` MUST get a matching entry here. The
// `test_discovery_routes.cpp` CROSS-CHECK test exercises `evaluate_scope` for
// every entry below (proving the enumerator is a SUBSET of what the resolver
// honors) and confirms a made-up kind resolves to no match (proving the
// resolver doesn't silently accept everything) — but it cannot detect a
// resolver branch that was added without a matching entry here. Keep both in
// sync by inspection when editing the resolver.
struct ScopeKindInfo {
    std::string kind;        ///< e.g. "tag:<key>"
    std::string syntax;      ///< e.g. "tag:<key> <op> <value>"
    std::string example;     ///< e.g. "tag:department == \"finance\""
    std::string description;
};

/// Every scope-expression ATTRIBUTE kind (post-ground-kind) the resolver
/// answers. Built once (static local) and cached; pure after construction.
const std::vector<ScopeKindInfo>& scope_kind_catalog();

// -- AgentHealthStore ---------------------------------------------------------
// Aggregates per-agent heartbeat status_tags into fleet-wide Prometheus metrics.

/// The ONE staleness window for every read of AgentHealthStore's per-agent heartbeat data: the
/// 15 s sweep's prune (recompute_metrics), perf_snapshot, net_snapshot and the per-device
/// guardian_backend accessors. An agent whose last heartbeat is older than this is not counted
/// anywhere, so a gauge and the device field that mirrors it apply the same freshness test
/// (#2240; the POPULATIONS still differ, see guardian_backend_for). A literal at each site is the
/// drift this constant removes.
inline constexpr std::chrono::seconds kAgentHealthStaleness{90};

/// Bulk guardian_backend_for takes mu_ in slices of kGuardianBackendSlice ids and pauses
/// kGuardianBackendPause between slices with the lock RELEASED, so a heartbeat upsert waits for one
/// slice and not the whole list. That bounds the stall caused by THIS accessor only: the 15 s
/// recompute_metrics sweep, perf_snapshot and net_snapshot still hold mu_ for a whole pass
/// (recompute_metrics about 1.2 s at 500k).
/// MEASURED on a prototype copy of this logic (not the committed code): 500k ids, 30 tags per
/// agent, the two production files built -O2 on Linux, idle 32-core box, ONE closed-loop writer.
/// Unsliced, one call held mu_ about 150-200 ms and stalled an upsert by about as long. Slices
/// alone did NOT help (std::mutex is unfair: the releasing thread re-takes it before the woken
/// writer runs) and neither did yield(). Slices plus a 50 us sleep took the worst upsert stall to
/// 2-4 ms for about 15-20 ms more per call; that sleep actually lasted about 100 us (Linux timer
/// slack). A separate model with 16-64 open-loop writers at the heartbeat rate gave a worst stall
/// of 9-20 ms. The pause is therefore load-bearing: do not remove it as a dead sleep.
/// PLATFORM: only Linux was measured; other non-Windows builds (macOS) sleep unmeasured. MSVC
/// rounds sleep_for up to a scheduler tick (1-15.6 ms) and nothing in the server raises the timer
/// resolution, which would add up to about 1.9 s per call at 500k, so _WIN32 busy-waits on
/// steady_clock instead (about 6 ms of CPU per 500k call, a true 50 us window). On Linux the same
/// spin measured somewhat worse than the sleep (worst stall about 9-22 ms at 16-64 writers).
/// WINDOWS (MSVC 14.44, Windows 11, 16 hardware threads), measured on a MODEL of the store with
/// 500k ids, not on the production store: sleep_for(50 us) lasted 15.8 ms, so a sleep-based pause
/// added about 1.9 s per call; the spin lasted 50 us. With 4 writers at about 38k upserts/s the
/// spin call took 63 ms (unsliced 55 ms) and the worst upsert stall fell from 55 ms to 1.3 ms;
/// with 16 writers at about 32k/s, 162 ms and 4.7 ms. One writer in a tight loop, far above the
/// heartbeat rate (about 17k/s at 500k agents on a 30 s interval), starves the reader (every
/// slice waits for the lock): 1.5 s per call. The production store's unit tests pass on Windows.
/// Slices are not a point-in-time snapshot, which list_devices never was (the registry lock is
/// released before the health lock is taken).
inline constexpr std::size_t kGuardianBackendSlice = 4096;
inline constexpr std::chrono::microseconds kGuardianBackendPause{50};
static_assert(kGuardianBackendSlice > 0, "a zero slice would never advance the bulk loop");
static_assert(kGuardianBackendPause >= std::chrono::microseconds{1} &&
                  kGuardianBackendPause <= std::chrono::milliseconds{1},
              "the pause must be real (it is what lets ingest in) and must stay small (it is paid "
              "once per slice on the request thread)");

/// The heartbeat tag the agent's DEX crash and hang observer reports ("1" armed, "0" disarmed).
/// Emitted on Windows, Linux and macOS agents with the observer enabled; absent otherwise. The
/// fleet gauge and `AgentHealthStore::dex_observer_for` read this one constant.
inline constexpr std::string_view kDexObserverArmedTag = "yuzu.dex_observer_armed";

struct AgentHealthSnapshot {
    std::string agent_id;
    std::unordered_map<std::string, std::string> status_tags;
    std::chrono::steady_clock::time_point last_seen;
};

class AgentHealthStore {
public:
    void upsert(const std::string& agent_id,
                const google::protobuf::Map<std::string, std::string>& tags);

    /// #1567: receives an echo.db corruption CANDIDATE `(agent_id, corruption_total,
    /// quarantine_last)` when a heartbeat carries a valid
    /// `yuzu.plugin.echo.db_corruption_total` (> 0) and `db_quarantine_last`, and
    /// on EVERY such heartbeat. The store deliberately does NOT dedup (its
    /// memory is per-process and pruned every ~90 s): the sink
    /// (EchoCorruptionAuditGate) owns durable dedup and its own rate limit; a
    /// failed write is retried after the gate's degraded window, and a
    /// candidate skipped because that agent's lookup was already in flight (or
    /// the in-flight set is at its bound) is retried on the next heartbeat --
    /// see echo_corruption_audit.hpp for the distinction.
    /// This is the store's first plugin-specific side-effecting hook -- a
    /// second consumer of the same "surface a candidate, let an injected sink
    /// durably dedup it" shape should generalize this to a small named-sink
    /// registry rather than adding a second `set_<plugin>_sink`. Invoked
    /// OUTSIDE mu_.
    using CorruptionSink =
        std::function<void(const std::string& agent_id, int64_t corruption_total,
                           const std::string& quarantine_last)>;
    void set_corruption_sink(CorruptionSink sink);

    /// Bounds the `plugin` label of `yuzu_fleet_plugin_init_failed` to these names (lowercase, as
    /// `catalogue_plugin_names` returns them; plugin_init_failed_labels.hpp). The heartbeat tag is
    /// agent-supplied, so an agent must never choose the labels: a well-formed token that is not in
    /// the set is summed under `plugin="unknown"` and counted in
    /// `yuzu_fleet_plugin_init_failed_rejected`. A store that is never given a set (production
    /// always gives one) fails closed: every name reads as unknown. Call once at boot, before the
    /// first sweep.
    void set_known_plugins(std::vector<std::string> names);

    void remove(const std::string& agent_id);

    void recompute_metrics(yuzu::MetricsRegistry& metrics, std::chrono::seconds staleness);

    /// Per-agent snapshots carrying ONLY the yuzu.perf_* heartbeat tags
    /// (dex_perf_rules.hpp keys) + agent_id, excluding entries staler than
    /// `staleness` (the same contract recompute_metrics prunes by — pass the
    /// same value so the /dex Performance read model and the Prometheus gauges
    /// see the same population). Deliberately NOT a general-purpose accessor:
    /// the copy runs under the heartbeat-upsert mutex, so it copies the
    /// minimum (G3 performance S1). Do NOT call on a hot path.
    std::vector<AgentHealthSnapshot> perf_snapshot(std::chrono::seconds staleness) const;

    /// Like perf_snapshot, but copies the NETWORK heartbeat facts
    /// (network_perf_rules.hpp kNetTag* keys) PLUS the perf tags the
    /// co-occurrence pressure check reads — the minimum the /network read model
    /// needs. Same staleness contract as recompute_metrics (pass the same value
    /// so the dashboard and the yuzu_fleet_net_* gauges see the same population).
    std::vector<AgentHealthSnapshot> net_snapshot(std::chrono::seconds staleness) const;

    /// #2240: the per-device twin of the yuzu_fleet_guardian_backend gauge. Same table, same
    /// strict parse (guardian_backend_fleet_tags.hpp) and same staleness contract as
    /// recompute_metrics, so the gauge and the device field cannot disagree on classification or
    /// on the freshness test; pass kAgentHealthStaleness. Two differences remain. POPULATION: the
    /// gauge counts every health-store snapshot within the window, including an agent that has just
    /// disconnected (remove() has no production caller, so the sweep prune is the only eviction),
    /// while the device surfaces list only registry-connected rows. SAMPLING: the gauge is
    /// republished every 15 s sweep, these read the live store. So after a disconnect the gauge can
    /// still count the agent for up to about 105 s (window plus one sweep), and the two can differ in
    /// either direction for up to one sweep (a null field does not by itself mean the gauge has
    /// stopped counting the agent, and a non-null field can precede the gauge's first count).
    /// CLOCK: last_seen (the tag rides every beat today; a status-beat split must move this and the
    /// gauge together - see the header).
    ///
    /// `guardian_backend_for` returns one entry per input id, ALIGNED by index: the token
    /// (a view into the header's constexpr table, static storage, safe after mu_ is released)
    /// or nullopt for an id that is unknown to the store, stale, has no tag or an empty one, or
    /// carries a rejected value. nullopt NEVER means `legacy`. It does one hash lookup per id with
    /// no string copies, taking mu_ per kGuardianBackendSlice ids with a pause between slices
    /// (kGuardianBackendPause: a sleep or a busy-wait by platform, see the constants).
    /// Only DeviceApi::list_devices() calls it (REST /api/v1/devices and MCP list_agents); the
    /// callers that discard the field use list_devices_basic() or connected_count().
    /// Because mu_ is released between slices an entry can be refreshed or pruned mid-call: each
    /// id is read consistently, the list is not one snapshot.
    /// `guardian_backend_of` is the O(1) point lookup for lookup_device (#3564: no scan, so a miss
    /// costs the same as a hit). Neither may be called from a hot path; both are for
    /// Infrastructure:Read device reads.
    [[nodiscard]] std::vector<std::optional<std::string_view>>
    guardian_backend_for(std::span<const std::string> agent_ids,
                         std::chrono::seconds staleness) const;
    [[nodiscard]] std::optional<std::string_view>
    guardian_backend_of(const std::string& agent_id, std::chrono::seconds staleness) const;

    /// The DEX observer state of each input id, ALIGNED by index (duplicates and all), read with
    /// the same slicing, pause and staleness contract as `guardian_backend_for`; pass
    /// kAgentHealthStaleness. Tag "1" is Armed, "0" is Disarmed; an absent tag, any other value,
    /// an unknown id or a stale snapshot is NoneReported (an agent that opted out and one on a
    /// build with no observer are indistinguishable: neither sends the tag). Counts only reach
    /// the Apps page, never an id. Not for a hot path.
    [[nodiscard]] std::vector<DexObserverState>
    dex_observer_for(std::span<const std::string> agent_ids, std::chrono::seconds staleness) const;

private:
    /// The one sliced read loop behind `guardian_backend_for` and `dex_observer_for`: for each id,
    /// in order, `fn(snapshot_or_null, now)` runs with mu_ held, mu_ is released between slices.
    template <typename Fn>
    void for_each_snapshot_sliced(std::span<const std::string> agent_ids, Fn&& fn) const;

    mutable std::mutex mu_;
    std::unordered_map<std::string, AgentHealthSnapshot> snapshots_;
    CorruptionSink corruption_sink_;
    std::set<std::string, std::less<>> known_plugins_; // guarded by mu_; empty = nothing known

    /// C1: per-OS twin of recompute_metrics' four yuzu_fleet_perf_* exports —
    /// yuzu_fleet_perf_os_{reporting,cpu_pct,commit_pct,disk_lat_ms}{os[,stat]},
    /// cleared then rebuilt every sweep (absent-not-zero), mirroring the
    /// existing yuzu_fleet_net_*{os} pattern. Pure export over data
    /// recompute_metrics already accumulated — no snapshots_/mu_ access, so
    /// it's static. `*_os` maps are non-const: set_stats-style helpers sort
    /// their vector in place.
    static void recompute_perf_os_gauges(
        yuzu::MetricsRegistry& metrics,
        std::unordered_map<std::string, int>& reporting_os,
        std::unordered_map<std::string, std::vector<double>>& cpu_os,
        std::unordered_map<std::string, std::vector<double>>& commit_os,
        std::unordered_map<std::string, std::vector<double>>& disk_lat_os);
};

/// #7658: the fleet-health sweep's own health, so a rollup gone stale is visible. Both are
/// unlabelled and per core replica.
inline constexpr const char* kHealthSweepFailuresCounter =
    "yuzu_server_health_sweep_failures_total";
inline constexpr const char* kHealthSweepFailuresHelp =
    "Cumulative fleet-health sweeps (the 15 s recompute_metrics pass) that threw and were "
    "contained, per core replica. A failed sweep can leave the yuzu_fleet_* families half "
    "published for up to one interval; the thread and the process continue and the next tick "
    "runs the sweep again. A non-zero increase() means the fleet rollups were stale for that "
    "interval; no shipped alert reads it";
inline constexpr const char* kHealthSweepLastSuccessGauge =
    "yuzu_fleet_health_sweep_last_success_timestamp_seconds";
inline constexpr const char* kHealthSweepLastSuccessHelp =
    "Unix time in seconds at which the last SUCCESSFUL fleet-health sweep finished, per core "
    "replica. Set at the end of every sweep that completed and never cleared, so it is absent "
    "only until the first success. time() minus this value is how stale the yuzu_fleet_* "
    "rollups are; it stops advancing while sweeps keep throwing";

/// Time-based log limiter for run_health_sweep_contained: the first failure logs, then at most
/// one line per `kHealthSweepLogInterval`, so a persistent fault cannot flood the log at the 15 s
/// cadence. Nothing resets on success (a flapping fault stays rate-limited). Lock-free.
class HealthSweepLogLimiter {
public:
    static constexpr std::chrono::minutes kHealthSweepLogInterval{5};

    /// True when a line may be logged at `now`; records it as the last logged time. Failures are
    /// counted regardless (see `total`).
    bool should_log(std::chrono::steady_clock::time_point now) noexcept {
        total_.fetch_add(1, std::memory_order_relaxed);
        const auto now_ns =
            std::chrono::duration_cast<std::chrono::nanoseconds>(now.time_since_epoch()).count();
        auto last = last_log_ns_.load(std::memory_order_relaxed);
        for (;;) {
            if (last != kNever &&
                now_ns - last < std::chrono::nanoseconds{kHealthSweepLogInterval}.count())
                return false;
            if (last_log_ns_.compare_exchange_weak(last, now_ns, std::memory_order_relaxed))
                return true;
        }
    }
    /// Failures seen by this limiter (logged or not), for the log line only.
    std::uint64_t total() const noexcept { return total_.load(std::memory_order_relaxed); }

private:
    static constexpr std::int64_t kNever = INT64_MIN;
    std::atomic<std::int64_t> last_log_ns_{kNever};
    std::atomic<std::uint64_t> total_{0};
};

/// Runs one fleet-health sweep body (server.cpp's recompute thread passes
/// `AgentHealthStore::recompute_metrics`) so that a throw (for example an allocation failure in a
/// labelled series) is CONTAINED: it ends that sweep only, never the thread or the process, and the
/// next tick runs the sweep again. Returns true when the sweep completed. Every caught failure
/// (std::exception or not) increments `kHealthSweepFailuresCounter` once; the log is rate-limited
/// by `limiter` (first failure, then at most once per five minutes). Never throws.
template <class Sweep>
inline bool run_health_sweep_contained(Sweep&& sweep, yuzu::MetricsRegistry& metrics,
                                       HealthSweepLogLimiter& limiter) noexcept {
    const char* what = nullptr;
    std::string detail_text;
    try {
        sweep();
        return true;
    } catch (const std::exception& e) {
        what = "exception";
        try {
            detail_text = e.what();
        } catch (...) {}
    } catch (...) {
        what = "unknown exception";
    }
    try {
        metrics.counter(kHealthSweepFailuresCounter).increment();
    } catch (...) {}
    if (limiter.should_log(std::chrono::steady_clock::now())) {
        try {
            spdlog::error("Fleet health sweep failed ({}{}{}); the next sweep will run (failure "
                          "#{} since start)",
                          what, detail_text.empty() ? "" : ": ", detail_text, limiter.total());
        } catch (...) {}
    }
    return false;
}

} // namespace yuzu::server::detail
