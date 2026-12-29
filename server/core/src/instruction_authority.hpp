#pragma once

/// @file instruction_authority.hpp
/// The request principal's authority over ONE instruction id, shared by every surface that stores
/// a policy fragment (`POST /api/policy-fragments`, `POST /api/product-packs`). A fragment's
/// check / postCheck / fix instruction later runs through the evaluator as the SYSTEM caller: at
/// fire time the dispatch gate (G01) refuses every approval-gated, Destructive or reserved pair,
/// but nobody's per-action RBAC or per-device visibility is consulted.
/// The closure resolves the instruction id to its (plugin, action), runs the SHARED
/// `authorize_dispatch` dry run for the request's principal as a NON-system caller, and reports
/// the pair it resolved. server.cpp defines it ONCE and hands the same closure to every storing
/// surface; an unwired closure REFUSES (fail closed). A new route that stores a fragment must take
/// this closure and pass the resulting pairs to `PolicyStore::create_fragment`, which has no
/// default for them.
///
/// The pair is TWO fields, `plugin` and `action`, never one joined string: both parts may contain
/// '.', so `("a.b","c")` and `("a","b.c")` would join to the same text.
///
/// An outage is never a denial. When a store the decision depends on cannot be read (the
/// instruction store, the RBAC store behind a `forbidden` answer, the plugin-config store behind
/// a `kill_switched` answer), the closure answers 503, and every surface audits a 503 as an
/// `error` with reason `authorization_unavailable`, never as `denied`.

#include "authz_model.hpp"
#include "dispatch_denial.hpp"
#include "forensics_visibility.hpp"
#include "policy_restricted_verdict.hpp"

#include <httplib.h>
#include <nlohmann/json.hpp>

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

namespace yuzu::server {

struct InstructionAuthority {
    bool ok{false};
    int status{403};     ///< HTTP status to answer when !ok (400 unknown, 401, 403 refused, 503)
    std::string message; ///< operator-facing refusal text when !ok
    std::string plugin;  ///< the plugin the instruction id resolved to (when ok, or a 403 refusal)
    std::string action;  ///< the action the instruction id resolved to (when ok, or a 403 refusal)
    /// When `status` is 403 from the dispatch dry run: its reason token (`forbidden`,
    /// `kill_switched`, ...), for the audit row. Empty otherwise.
    std::string denial_reason;
};

/// How a surface audits a refused `InstructionAuthority`, decided by its status alone. Fragment
/// create, re-approve and pack install record its result and reason. Remediate records its result
/// (`error` for an outage, `denied` otherwise) with a fix-specific reason for the same status
/// (`fix_instruction_authorization_unavailable`, `_unauthenticated`, `_unknown`, `_changed`,
/// `_not_authorized`).
struct AuthorityRefusalAudit {
    std::string_view result; ///< audit result: `error` for an outage, `denied` otherwise
    std::string_view reason; ///< audit reason token
    bool retryable{false};   ///< the answer may change on retry (an outage)
};

[[nodiscard]] constexpr AuthorityRefusalAudit classify_authority_refusal(int status) noexcept {
    switch (status) {
        case 503: return {"error", "authorization_unavailable", true};
        case 400: return {"denied", "instruction_unknown", false};
        case 401: return {"denied", "unauthenticated", false};
        default: return {"denied", "instruction_not_authorized", false};
    }
}

/// Whether a dispatch dry-run refusal is really an outage: a `forbidden` answer while the RBAC
/// read behind it could not be confirmed, or a `kill_switched` answer while the kill-switch read
/// could not be confirmed (the shared gate reads a degraded config store as "disabled"), or a
/// `four_eyes_state_unknown` answer (the four-eyes state could not be read). Every other reason
/// is a definite answer.
[[nodiscard]] constexpr bool dispatch_denial_is_outage(detail::DispatchDenialReason reason,
                                                       bool rbac_read_unavailable,
                                                       bool kill_switch_read_unavailable) noexcept {
    switch (reason) {
        case detail::DispatchDenialReason::Forbidden: return rbac_read_unavailable;
        case detail::DispatchDenialReason::KillSwitched: return kill_switch_read_unavailable;
        case detail::DispatchDenialReason::Unclassified:
        case detail::DispatchDenialReason::Ambiguous:
        case detail::DispatchDenialReason::AnonymousOperator:
        case detail::DispatchDenialReason::ApprovalRequired:
        // The secret refusals (ADR-3011) come from the reference check and the secret opener
        // (dispatch_secrets.hpp), not from this dry run; a caller that meets one gets a definite
        // answer, worded by `describe_dispatch_denial`.
        case detail::DispatchDenialReason::SecretNotConfigured:
        case detail::DispatchDenialReason::SecretUnavailable:
        case detail::DispatchDenialReason::SecretNotUtf8: return false;
        // Four-eyes P1: a second-person refusal is a definite answer; an unreadable four-eyes
        // state is an outage (the server enforces until a read of the state succeeds).
        case detail::DispatchDenialReason::SecondPersonRequired: return false;
        case detail::DispatchDenialReason::FourEyesStateUnknown: return true;
    }
    return false;
}

/// How long a client should wait before retrying an `authorization_unavailable` answer.
inline constexpr std::int64_t kAuthorizationRetryAfterMs = 5000;

using AuthorizeInstructionFn =
    std::function<InstructionAuthority(const httplib::Request&, const std::string& instruction_id)>;

/// #9402: whether the request's principal may create a policy that uses a fragment, given the
/// fragment's stored pair snapshot. `nullopt` means they may; a refusal is answered with its status
/// and audited like an authoriser refusal. An unwired function REFUSES a fragment that has a
/// snapshot (fail closed). See `restricted_binding_refusal`.
using PolicyBindingRefusalFn = std::function<std::optional<InstructionAuthority>(
    const httplib::Request&, const std::string& instruction_pairs)>;

/// The devices the request's principal may execute on (`derive_exec_visible`, through the same
/// `derive_dispatch_caller` the closure above uses). In `visible`, `nullopt` means unfiltered and
/// present-empty means none; a request with no principal resolves to NONE. `available` is false
/// when an RBAC read the answer depends on failed: `visible` is then deny-all, and the route
/// answers 503 rather than "outside your visible device scope". An UNWIRED function must never be
/// read as unfiltered: the operator remediation route substitutes deny-all for it.
struct CallerVisibility {
    bool available{false};
    authz::VisibleSet visible{authz::deny_all()};
};
using CallerVisibleFn = std::function<CallerVisibility(const httplib::Request&)>;

/// WP06 F4: the reads `derive_exec_visible` makes for a session, each as a lazy callable, so
/// `decide_exec_visible_reads_available` can tell an outage from a definite answer from the SAME
/// reads. It never takes the cached enforcement label
/// (`rbac_enforcement_label()` is reserved by routed A2/A1 clause 4): `enforcement_in_effect` is
/// `rbac_enforcement_in_effect()`, the input `derive_exec_visible` itself uses.
struct ExecVisibleReads {
    bool enforcement_in_effect{true}; ///< `rbac_enforcement_in_effect(store)`; a null store is true
    bool store_open{false};           ///< the RBAC store exists and is open
    bool engine{false};
    bool elevated{false};             ///< `auth::is_elevated(session)`
    /// `check_permission_checked(user, "Execution", "Execute")`: nullopt = the read failed.
    std::function<std::optional<bool>()> global_grant;
    /// `visible_agents_for_permission(...)` answered (an empty set is an answer).
    std::function<bool()> scoped_read_ok;
    /// A service-scoped session. The grant reads above are then the minting account's, and the
    /// two reads below come first.
    bool service_scoped{false};
    /// The service's tagged agents could be read.
    std::function<bool()> tag_read_ok;
    /// The minting account's state: true active, false not active, nullopt = the read failed.
    std::function<std::optional<bool>()> minter_active;
};

/// True when the answer `derive_exec_visible` would give rests on reads that succeeded, so the
/// remediate route may use it; false is an outage (503 `visibility_unavailable`). It can only
/// refuse a request `derive_exec_visible` would have decided: when it returns true the route uses
/// `derive_exec_visible`'s own answer unchanged. A read is made only when the decision needs it;
/// for a service-scoped session the tag read and the minting account's read come first, before
/// the enforcement check.
[[nodiscard]] inline bool decide_exec_visible_reads_available(const ExecVisibleReads& r) {
    if (r.service_scoped) {
        if (!r.tag_read_ok || !r.tag_read_ok())
            return false;
        if (!r.minter_active)
            return false;
        const auto active = r.minter_active();
        if (!active)
            return false;
        if (!*active)
            return true; // a definite "none": no grant read can change it
    }
    if (!r.enforcement_in_effect)
        return true; // legacy-open: decided without a read
    if (!r.store_open)
        return false; // a missing or closed store refuses everyone, an elevated human included
    if (!r.service_scoped && !r.engine && r.elevated)
        return true; // a human admitted by JIT elevation is unfiltered without a read
    if (!r.global_grant)
        return false;
    const auto global = r.global_grant();
    if (!global)
        return false;
    if (*global)
        return true;
    return r.scoped_read_ok && r.scoped_read_ok();
}

/// WP06 F4: whether a `forbidden` dispatch dry run rests on an RBAC read that failed. Called only
/// after the dry run has refused, so both answers refuse: true selects 503, false 403. A closed or
/// missing store is unavailable; a denial that names no securable was not decided by a grant
/// read; otherwise the checked read of the named grant decides (`grant_read_ok` false = failed).
/// Residual: a denial caused by a stale enforcement view over an open store (an engine principal's
/// `engine_grant_checked` refuses an unconfirmed view) reads as a definite 403 when the grant read
/// itself succeeds. Both answers refuse.
[[nodiscard]] inline bool decide_rbac_read_unavailable(bool store_open, bool securable_named,
                                                       const std::function<bool()>& grant_read_ok) {
    if (!store_open)
        return true;
    if (!securable_named)
        return false;
    return !(grant_read_ok && grant_read_ok());
}

/// #9402: a policy check on a Forensics-tier action stores a verdict, one bit per device chosen by
/// the check's compliance expression, so whoever picks what such a check asks can learn something
/// about restricted answers. Storing a fragment that checks such an action, and creating a policy
/// that uses one, therefore need the global `Forensics:Read` permission (there is no scoped
/// Forensics read tier). The denial reason the audit row carries:
inline constexpr std::string_view kForensicsReadRequiredReason = "forensics_read_required";

namespace detail {
[[nodiscard]] inline InstructionAuthority forensics_authority_unavailable() {
    InstructionAuthority out;
    out.status = 503;
    out.message = "Forensics:Read could not be checked, try again";
    return out;
}
} // namespace detail

/// The refusal, if any, for a principal that stores a check on `plugin`.`action`. `nullopt` means
/// allowed. Arms, in order: an unwired set refuses (503); a plugin that is not Forensics-tier is
/// allowed and `resolve` is never called; an empty `resolve` refuses (503); a resolver that could
/// not answer refuses (503); any present answer, empty or not, refuses (403,
/// `kForensicsReadRequiredReason`); the global grant (no subset) is allowed. `resolve` is the
/// production resolver's own answer type, so the mapping from a grant to an answer is here and
/// nowhere else.
[[nodiscard]] inline std::optional<InstructionAuthority>
restricted_verdict_refusal(const ForensicsPluginSet* set, std::string_view plugin, std::string_view action,
                           const std::function<ForensicsVisibility()>& resolve) {
    if (!set)
        return detail::forensics_authority_unavailable();
    if (!stored_row_is_restricted(set, plugin))
        return std::nullopt;
    if (!resolve)
        return detail::forensics_authority_unavailable();
    const auto visible = resolve();
    if (!visible)
        return detail::forensics_authority_unavailable();
    if (!*visible)
        return std::nullopt; // a global Forensics:Read
    InstructionAuthority out;
    out.status = 403;
    out.denial_reason = std::string(kForensicsReadRequiredReason);
    out.message = "a policy check on " + std::string(plugin) + "." + std::string(action) +
                  " needs the global Forensics:Read permission";
    return out;
}

/// The same decision over a fragment's stored pair snapshot (`{"<id>":{"plugin":"p","action":"a"}}`):
/// the first entry on a Forensics-tier plugin decides. An empty or non-object snapshot is allowed
/// (dispatch refuses a fragment with no snapshot); an entry with no string plugin counts as an
/// empty plugin, which is restricted.
[[nodiscard]] inline std::optional<InstructionAuthority>
restricted_binding_refusal(const ForensicsPluginSet* set, std::string_view instruction_pairs_json,
                           const std::function<ForensicsVisibility()>& resolve) {
    if (instruction_pairs_json.empty())
        return std::nullopt;
    const auto snap = nlohmann::json::parse(instruction_pairs_json, nullptr, false);
    if (!snap.is_object())
        return std::nullopt;
    const auto str_of = [](const nlohmann::json& entry, const char* key) -> std::string {
        if (!entry.is_object())
            return {};
        const auto it = entry.find(key);
        return it != entry.end() && it->is_string() ? it->get<std::string>() : std::string{};
    };
    for (const auto& [id, entry] : snap.items()) {
        const auto plugin = str_of(entry, "plugin");
        if (!stored_row_is_restricted(set, plugin))
            continue;
        return restricted_verdict_refusal(set, plugin, str_of(entry, "action"), resolve);
    }
    return std::nullopt;
}

} // namespace yuzu::server
