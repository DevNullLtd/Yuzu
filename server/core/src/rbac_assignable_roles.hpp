#pragma once

#include <string>
#include <string_view>

/// @file rbac_assignable_roles.hpp
/// The closed set of built-in RBAC role names assignable via A2 — the
/// global human role-assignment surface
/// (`.claude/plans/rbac-industry-leading-DELIVERY-PLAN.md` §2):
/// `POST/DELETE /api/v1/rbac/roles/{name}/assignments` (rest_api_v1.cpp) and
/// its MCP twins `assign_rbac_role`/`unassign_rbac_role` (mcp_server.cpp).
///
/// WHY THIS EXISTS (adversarial-review finding, PR1/A2 "Should fix" #1): of
/// the seeded roles, `ITServiceOwner` is excluded from this fleet-wide
/// surface — see `rbac_admin_predicate.hpp` / the A2 route's own doc comment
/// for the full reasoning (its 93-permission grant is the ceiling of a
/// service-scoped token, and no route assigns it to a person). Before this file
/// existed, the route/tool handlers rejected ONLY `ITServiceOwner` and a
/// genuinely-unknown role name — any OTHER existing role, including an
/// `is_system=false` CUSTOM role, was silently accepted, contradicting the
/// shipped docs' own claim of a closed role set
/// (`docs/user-manual/rbac.md` "Fleet-Wide Role Assignment"). `RbacStore::
/// create_role` has zero production route callers today (a custom role can
/// only exist via direct SQL against a live database), so this was not a
/// live escalation path — but the code must still enforce what the docs
/// promise, not merely happen to agree with it while nothing exercises the
/// gap.
///
/// THE RULE: a role name is assignable through A2 iff it is one of these seven
/// literals — EXACTLY the 8 seeded roles (`rbac_store.cpp`'s
/// `seed_defaults()`) minus `ITServiceOwner`. Not "any existing role in the
/// store", not "any `is_system` role" — a closed, hand-maintained list, so a
/// future 9th seeded role does NOT become assignable here by default.
///
/// `ForensicsAnalyst` (#4990) is the read-only delegable tier for Forensics-class
/// response rows (Forensics:Read, Response:Read, Execution:Read, Inventory:Read; no
/// Execute, no write). It is fleet-wide assignable ONLY: management-group scoped
/// assignment is deliberately not offered (the scoped route's own allow-list stays
/// Operator/Viewer, and the group store refuses every other built-in role), and being
/// `is_system` it is structurally refused for engine
/// principals by `RbacStore::assign_role`.
///
/// EXTEND this, never fork it — REST route validation
/// (`rest_api_v1.cpp`) and `assign_rbac_role`'s MCP tool `role` input schema
/// `enum` (mcp_server.cpp's `kTools` entry) must both agree with this ONE
/// list. The MCP schema enum is a hand-typed JSON string literal (this
/// codebase's existing convention for every MCP input schema — there is no
/// C++-to-JSON-schema generation step anywhere in this file), so it cannot
/// include this header directly; `test_rbac_role_assignment.cpp`'s
/// "rbac_assignable_roles.hpp's kRbacAssignableRoles matches
/// assign_rbac_role's MCP tool schema role enum exactly" test asserts the
/// two stay in sync, by parsing the SERVED schema (mcp_server_testonly.hpp's
/// `input_schemas_for_test()`), not a second hand-copied literal.
/// `unassign_rbac_role`'s `role` field accepts any role name, including one
/// granted out of band (e.g. ITServiceOwner, or a custom role assigned by
/// direct SQL) that `assign_rbac_role` could never have created, within the
/// clean-text rule (`rbac_text_is_clean`, rbac_text.hpp: no NUL, other control
/// byte or DEL). So this sync guarantee is scoped to `assign_rbac_role` only;
/// there is no enum on the unassign side for it to drift from.
namespace yuzu::server {

inline constexpr std::string_view kRbacAssignableRoles[] = {
    "Administrator", "PlatformEngineer", "Operator", "ApiTokenManager", "Viewer", "Reviewer",
    "ForensicsAnalyst",
};

/// True iff `role_name` is one of the seven names above.
[[nodiscard]] inline bool is_rbac_assignable_role(std::string_view role_name) noexcept {
    for (auto r : kRbacAssignableRoles)
        if (r == role_name)
            return true;
    return false;
}

/// The M1 uniform-rejection audit reason for a `role_name` that fails
/// `is_rbac_assignable_role` — ONLY call this when it does. Doomgoose
/// external review, PR #4985 MINOR "duplicated role-rejection reason
/// string": this exact ITServiceOwner-specific-vs-generic text was
/// duplicated verbatim between the REST route (`rest_api_v1.cpp`) and the
/// MCP tool handler (`mcp_server.cpp`). EXTEND this, never fork a second
/// copy. `role_name_for_audit` is embedded in the generic branch's message
/// VERBATIM — this function does NOT neutralize it itself, by design, so it
/// can never silently double-neutralize a caller's own choice or silently
/// skip one: EVERY caller passes an already-`audit_token`-neutralized value
/// (REST's established CRLF/control-byte-safety convention, `web_utils.hpp`).
/// MCP's `role` input is ALSO schema-enum-constrained before this is ever
/// reached (security-guardian re-review, PR #4985 fix round: verified
/// reachable only via the `supervised` tier, which runs the schema
/// validator — every other tier is denied earlier, including an empty
/// `mcp_tier` via the dedicated `#4309` guard) — but that reachability
/// proof lives in a DIFFERENT file (`mcp_server.cpp`) and guard, so MCP
/// wraps too rather than leaving this function's safety silently dependent
/// on a guard elsewhere staying exactly as-is.
[[nodiscard]] inline std::string rbac_role_rejection_reason(std::string_view role_name,
                                                             std::string_view role_name_for_audit) {
    if (role_name == "ITServiceOwner")
        return "ITServiceOwner: requires group-scoped confinement, not supported fleet-wide";
    return std::string(role_name_for_audit) + ": not one of the 7 fleet-wide-assignable roles";
}

} // namespace yuzu::server
