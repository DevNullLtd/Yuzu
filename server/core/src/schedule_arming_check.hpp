#pragma once

/// @file schedule_arming_check.hpp
/// The ONE decision rule for re-verifying a schedule's arming principal at
/// fire time (D7/PLAN-003, BR-003).
///
/// WHY THIS FILE EXISTS — it replaces a MIRROR, and mirrors drift. The rule
/// previously lived inline in server.cpp's `ScheduleRunner::Deps.arming_check`
/// lambda, with a hand-copied second version in
/// `tests/unit/server/test_operator_surface_twins.cpp` carrying the comment
/// "any change to the real lambda's decision rule must be mirrored here too,
/// or this test stops proving anything about the shipped seam". It had already
/// stopped: the BR-003 `system_reserved` branch — the confused-deputy fix —
/// landed in the lambda and never reached the copy, so the fix was untested
/// and freely revertible while the test stayed green. A shared pure function
/// makes that class of drift unrepresentable, matching the single-copy
/// discipline `dispatch_confined_arms.hpp` already applies to the dispatch
/// intersection.
///
/// FAIL-CLOSED on every unresolved input. A schedule must never dispatch
/// under authority the server cannot presently confirm:
///   * an unclassified or ambiguous `plugin.action` — ADR-0033 §2, "a missing
///     or unparseable classification means the capability does not exist",
///     never a permissive default;
///   * a `system_reserved` capability (BR-003) — a schedule is OPERATOR-
///     authored and fires through the outbox as the arming principal's re-resolved
///     (non-system) caller. The chokepoint refuses a system_reserved row to
///     every non-system caller too, but a definition that ships
///     operator-referencable (`echo.fleet_snapshot`) would otherwise be armed
///     and then fail at every fire; refused here, where the operator's
///     provenance is still known;
///   * a `Forensics` row that writes (`forensics_write_names_one_device`): it names exactly one
///     device, and a schedule or a queued occurrence dispatches by scope, so it is never armed;
///   * a missing or unopened `RbacStore` (UNAVAILABLE: the occurrence is held, not denied).
///
/// ONE `rbac_enforcement_label()` snapshot picks the rule. The inputs that arm are those of a
/// branch on `rbac_enforcement_in_effect()`, which is true for every label but `kDisabled`: only a
/// "no" read on `kDegraded` is answered UNAVAILABLE. On `kDegraded` (the cached flag says
/// RBAC is off and cannot be confirmed) the grant is read: a held grant permits, and no grant is
/// UNAVAILABLE (`kRbacErrEnforcementUnconfirmed`), never a denial, because RBAC may be off, where
/// the legacy rule can permit what no grant does.
///
/// RBAC legacy-open (the snapshot is `kDisabled`: off, on a fresh view) applies the legacy rule of
/// `require_permission` for non-Read operations (a mirror of it for this seam, not a call into
/// it): a READ-class pair admits any human, but every NON-Read pair needs the
/// principal's CURRENT legacy admin role (a creator demoted from admin, or whose JIT elevation
/// lapsed, no longer arms a mutating schedule). An engine principal (`engine:<slug>`) is never admitted there: its only authority
/// is an explicit RBAC grant (#6204). The admin answer is a LAZY INPUT (`LegacyAdminFn`: the caller reads the
/// creator's role from the auth store AT FIRE TIME, never cached, only when needed) and the
/// result is tri-state - `unexpected` means the store could not answer and the caller HOLDS. This is the ONLY place the schedule seam applies that rule: the
/// dispatch permission binder's and the visibility composer's legacy-open admits are
/// deliberately left as they are (other surfaces rely on route-level gates), because this check
/// runs first at every fire and `derive_dispatch_caller_for_username` stamps
/// `principal_is_admin` fresh for the AdminOrApproval pairs. Do not "fix" it a second way.

#include "command_capability.hpp"
#include "dispatch_destructive_gate.hpp" // forensics_write_names_one_device
#include "rbac_store.hpp"

#include <yuzu/server/auth_db.hpp>

#include <expected>
#include <functional>
#include <cstdint>
#include <string>
#include <unordered_map>

namespace yuzu::server {

/// The arming decision: `true` = may arm, `false` = DENIED, `unexpected(why)` = the answer could NOT
/// be determined (a transient auth-store or RBAC-store fault, or no grant held while the RBAC
/// enforcement state is unconfirmed): the caller HOLDS the occurrence and retries, it never records
/// "authority denied" for an infrastructure fault. A plain `bool` converts to it, so
/// a callback returning `bool` is a valid arming check.
using ArmingResult = std::expected<bool, std::string>;

/// The most UNAVAILABLE arming answers one background tick spends before it stops asking. Each
/// costs up to a pooled-connection timeout on the single shared tick thread; with the store
/// evidently down, a tick that kept asking per held schedule would starve everything behind it
/// (and the outbox delivery sharing that thread). The remaining occurrences stay due: nothing is
/// advanced, denied or lost; the next tick asks the ones not currently held.
/// The count is per TICK, not per streak, in both consumers (the outbox delivery loop and the
/// schedule runner): an available answer does not reset it, so a flaky read that alternates
/// answers still stops the tick at this many unavailable ones, and the rows behind are left for
/// the next tick. The two differ only in how an asked row is kept from being asked at once again
/// (the outbox reschedules it with a back-off; the runner holds it for `kArmingHoldSeconds`). A
/// per-row attempt ceiling is a separate decision.
inline constexpr int kMaxArmingUnavailablePerTick = 3;

/// How long a scheduled occurrence whose arming answer was UNAVAILABLE is left alone before it is
/// asked again. The scheduler skips a held schedule WITHOUT asking and WITHOUT spending the per-tick
/// cap, so the schedules behind it (a Read-pair one needs no store read at all) still run during
/// the outage. Nothing is advanced, denied or lost: when the hold lapses the schedule is asked again.
inline constexpr std::int64_t kArmingHoldSeconds = 90;

/// The creator's CURRENT legacy admin role, evaluated LAZILY (only when the decision needs it:
/// RBAC off, a non-Read pair, a non-engine principal), so the auth store is not read for a Read
/// pair or under enforced RBAC. `unexpected` = the store could not answer.
using LegacyAdminFn = std::function<ArmingResult()>;

/// The arming answer for a creator whose auth-store lookup FAILED with `e`. An account that does
/// not exist, or a stored name the store will never accept, can never resolve: a definitive DENIAL
/// (the caller audits it and advances), not a fault - holding on it would re-ask forever. Any
/// other error is a store fault: UNAVAILABLE (held).
[[nodiscard]] inline ArmingResult legacy_admin_lookup_failure(AuthDBError e) {
    if (e == AuthDBError::UserNotFound || e == AuthDBError::InvalidUsername)
        return false;
    return std::unexpected(std::string("auth store error"));
}

/// One auth-store read of a stored username. An EMPTY function means no auth store is wired.
using StoredUserRead = std::function<std::expected<auth::UserEntry, AuthDBError>(const std::string&)>;

/// The CURRENT administrator answer for a stored creator, from ONE auth-store read (#9239). The
/// schedule arming check, the dispatch-caller derivation and the file search job tick all answer
/// through it, so the three cannot drift. `unwired` is the answer when no auth store is wired
/// (the arming check denies; the job tick holds); an empty name is a denial and reads nothing.
/// Pure with respect to its inputs: the read is the caller's.
[[nodiscard]] inline ArmingResult stored_creator_is_admin(const std::string& username,
                                                          const StoredUserRead& read_user,
                                                          const ArmingResult& unwired) {
    if (!read_user)
        return unwired;
    if (username.empty())
        return false;
    const auto user = read_user(username);
    if (user)
        return user->role == auth::Role::admin;
    return legacy_admin_lookup_failure(user.error());
}

/// Does the account of a stored creator still exist, from ONE auth-store read? The file search job
/// tick asks it when the dispatch chokepoint refuses a slice as an anonymous operator. true = it
/// resolves, whatever its role; false = no such account or a deactivated one, a name the store will
/// never accept, or an empty name (which reads nothing); unexpected = the store could not answer.
/// `unwired` is the answer when no auth store is wired. Pure with respect to its inputs: the read
/// is the caller's.
[[nodiscard]] inline ArmingResult stored_creator_exists(const std::string& username,
                                                        const StoredUserRead& read_user,
                                                        const ArmingResult& unwired) {
    if (!read_user)
        return unwired;
    if (username.empty())
        return false;
    const auto user = read_user(username);
    if (user)
        return true;
    return legacy_admin_lookup_failure(user.error());
}

/// Decide whether `principal` may still arm `plugin.action` with `parameters`. `rbac` may be
/// null (UNAVAILABLE). The securable judged is `effective_securable(cap, &parameters)`, the SAME
/// rule `classify_and_authorize_dispatch` applies on the send path: a scheduled / outbox dispatch
/// fires as the arming principal's re-resolved (NOT system) caller, so the send chokepoint asks
/// that principal for the escalated securable too; the arming check refuses earlier, at fire and
/// at delivery, so a schedule or queued command the principal could not send never arms
/// (`windows_updates.patch_connectivity` + `targets` is `Infrastructure`).
/// Pure with respect to its inputs - no metrics, no logging,
/// no audit: the caller owns those, so this can be exercised directly in a
/// unit test with a real registry and a `:memory:` store.
[[nodiscard]] inline ArmingResult schedule_arming_permitted(const CommandCapabilityRegistry& registry,
                                                            const RbacStore* rbac,
                                                            const std::string& principal,
                                                            const std::string& plugin,
                                                            const std::string& action,
                                                            const std::unordered_map<std::string, std::string>& parameters,
                                                            const LegacyAdminFn& legacy_admin = {}) {
    const auto classified = registry.classify(plugin, action);
    if (!classified)
        return false;
    if (!parameters_well_formed(parameters))
        return false; // UP-1: never arm on a key the agent would truncate
    if (classified->system_reserved)
        return false;
    // A Forensics write (the foreground switch) names exactly one device; an occurrence is by scope.
    if (forensics_write_names_one_device(*classified))
        return false;
    // A missing or unopened store cannot ANSWER: HOLD (never a recorded denial for an
    // infrastructure fault). Nothing is dispatched either way.
    if (rbac == nullptr || !rbac->is_open())
        return std::unexpected(std::string("rbac store not available"));
    // ONE snapshot per decision: never this read plus a second enforcement read.
    const RbacEnforcementLabel enforcement = rbac_enforcement_label(rbac);
    if (enforcement == RbacEnforcementLabel::kDisabled) {
        // Legacy-open (RBAC off): never an engine principal; a non-Read pair needs the creator's
        // CURRENT admin role (the same rule `require_permission`'s legacy branch applies to
        // non-Read operations). Read pairs never consult the auth store.
        if (yuzu::server::authz::is_engine_principal_name(principal))
            return false;
        if (classified->operation == yuzu::server::authz::Operation::Read)
            return true;
        return legacy_admin ? legacy_admin() : ArmingResult{false};
    }
    // Enforced, or unconfirmed (`kDegraded`): the grant is read. A pool timeout, an open breaker or
    // a query error is UNAVAILABLE (held); the Boolean `check_permission` would fold it into false.
    auto granted = rbac->check_permission_checked(
        principal, std::string(effective_securable(*classified, &parameters)),
        std::string(yuzu::server::authz::to_string(classified->operation)));
    // A "no" is a denial only on a confirmed view; a "yes" and a failed read pass through.
    if (enforcement == RbacEnforcementLabel::kDegraded && granted && !*granted)
        return std::unexpected(std::string(kRbacErrEnforcementUnconfirmed));
    return granted;
}

} // namespace yuzu::server
