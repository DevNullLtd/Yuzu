#pragma once

#include <array>
#include <cstddef>
#include <string_view>

namespace yuzu::server::mcp {

/// MCP authorization tiers (compiled-in, not configurable).
///
/// Tier check runs BEFORE RBAC: even if the token's RBAC role is Administrator,
/// a "readonly" tier blocks all writes/executes/deletes.
///
///   readonly   — read-only access to all data, EXCEPT the #520/#4031
///                server-administration set (Enrollment, OidcConfig — denied
///                at every tier below, not just readonly)
///   operator   — readonly + tag writes + auto-approved instruction execution
///   supervised — operator + all executions + destructive ops (via approval
///                workflow), EXCEPT the same #520/#4031 server-administration
///                set, which stays denied even at this tier

/// Returns true if the MCP tier permits (securable_type, operation).
/// An empty tier string is refused for every principal at /mcp/v1/ admission
/// (mcp_admission.hpp), so no tool handler is reached with one. This branch is retained
/// for non-MCP transports and as defence in depth: it allows everything (defers to RBAC).
inline bool tier_allows(std::string_view mcp_tier,
                        std::string_view securable_type,
                        std::string_view operation) {
    if (mcp_tier.empty()) return true;  // non-MCP transport / defence in depth (see above)

    // ── #520/#4028/#4031: MCP tokens must never administer the server ────
    //
    // `AuthRoutes::require_admin()` (auth_routes.cpp:577-606) unconditionally
    // denies ANY non-empty mcp_tier before it even looks at role — "MCP
    // tokens are for fleet management (queries, instruction execution) and
    // must not be used to administer the server itself (settings, users,
    // TLS, OIDC)" (that function's own comment). A DIFFERENT function,
    // `AuthRoutes::require_permission()` (auth_routes.cpp:638-, the one that
    // actually calls THIS function), separately promises tier enforcement
    // "applies on all transports... so a token cannot bypass the tier by
    // switching endpoints" — but that promise is only as strong as
    // `tier_allows()` itself, which it delegates to. It did NOT hold once
    // #4028's Settings read-twins and #4031's Enrollment/OidcConfig read
    // twins migrated their routes off `require_admin` (which rejected every
    // mcp_tier token outright) onto `require_permission`: this function
    // (the chokepoint every REST/MCP permission check funnels through, per
    // the ROUND-3 FINDING below) had no securable-type awareness at any
    // tier, so a "readonly"-tier token — or "supervised", which allows
    // everything unconditionally further down — could reach these
    // server-administration routes purely because `tier_allows()` only ever
    // checked the OPERATION ("Read"), never the SECURABLE. Deny all of them
    // explicitly, at every tier, before any tier-specific branch runs —
    // mirroring require_admin's unconditional posture for this same class
    // of surface. Directory is deliberately NOT included here: AD/Entra
    // directory-synced user listing has real MCP twins
    // (list_directory_users/get_directory_status) by design and must stay
    // reachable at readonly tier. AccessReview/UserManagement/EnginePrincipal
    // are a DIFFERENT, already-accepted category (authorization-topology
    // reads, not server-administration) that deliberately keeps
    // admin-MCP-token reachability — see docs/auth-architecture.md.
    //
    // Per the ROUND-3 FINDING below (a distinct prior incident, same
    // lesson): a route-local or tool-local exception is structurally
    // unreachable here, because this function is the single chokepoint both
    // `AuthRoutes::require_permission`/`require_scoped_permission` (every
    // REST transport) and mcp_server.cpp's generic C8 gate (the MCP
    // transport) consult for EVERY call — so the fix belongs HERE, not at
    // any individual route's call sites.
    if (securable_type == "TlsConfig" || securable_type == "PluginSigning" ||
        securable_type == "ServerConfig" || securable_type == "AnalyticsConfig" ||
        securable_type == "Enrollment" || securable_type == "OidcConfig") {
        return false;
    }

    // ── readonly: only Read operations ──────────────────────────────────
    if (mcp_tier == "readonly") {
        return operation == "Read";
    }

    // ── operator: Read + limited Write/Delete on tags ───────────────────
    //
    // ROUND-3 FINDING (security-critical, corrected twice):
    //
    // Attempt 1 added `if (securable_type == "ApiToken" && operation ==
    // "Write") return true;` here to admit rotate_api_token/
    // confirm_api_token_rotation at the operator tier. That was WRONG:
    // tier_allows() is keyed on (securable_type, operation), not on the
    // tool/route — `AuthRoutes::require_permission`/`require_scoped_permission`
    // (auth_routes.cpp) consult this SAME function for EVERY transport, so
    // the rule admitted every ApiToken:Write surface, not just the two
    // rotation tools: REST `POST /api/v1/tokens` (create_token, ApiToken:Write
    // and nothing else) and its settings twin `POST /api/settings/api-tokens`
    // both widened to operator-tier tokens. The escalation completes because
    // mcp_tier is CALLER-CHOSEN at token creation and an OMITTED mcp_tier
    // mints an untiered, perpetual token — after which every future call
    // skips this function entirely (`tier_allows` returns true immediately
    // when `mcp_tier` is empty). Neither compensating control saves it: MFA
    // step-up short-circuits true for api_token/mcp_token principals, and
    // with RBAC off (the default) the legacy fallback passes because a
    // tiered token carries its CREATOR's role — normally an admin's.
    //
    // Attempt 2 tried a TOOL-SCOPED exception instead — special-casing
    // `tier == "operator"` at the two tools' own call sites in
    // mcp_server.cpp, leaving `tier_allows()` itself supervised-only for
    // ApiToken:Write. That is structurally unreachable: mcp_server.cpp's
    // generic C8 gate resolves tier admission from `kToolSecurity`'s
    // (securable_type, operation) pair for EVERY known-registered tool
    // BEFORE any per-tool handler code runs, so a call-site-local exception
    // never executes — the generic gate denies first, using the SAME
    // ApiToken:Write pair every other ApiToken:Write route/tool uses.
    //
    // The fix is a DISTINCT OPERATION, `ApiToken:Rotate` — mapped ONLY by
    // rotate_api_token/confirm_api_token_rotation's `kToolSecurityRows`
    // entries (mcp_server.cpp) and the REST rotate/confirm routes' `perm_fn`
    // calls (rest_api_v1.cpp), never by `POST /api/v1/tokens` create or its
    // settings twin, which stay on plain `ApiToken:Write`. An operator-tier
    // allowance on `ApiToken:Rotate` here cannot touch `ApiToken:Write` at
    // all, on any transport, by construction — the two operations are
    // different strings, so no shared lookup can conflate them. This also
    // gives TRUE REST/MCP parity (an operator-tier token can now reach REST
    // rotate/confirm too), closing the asymmetry the tool-scoped attempt
    // would have left on record. See `docs/mcp-server.md`'s "Human
    // API-token rotation tools" note and `rbac_store.cpp`'s seed_defaults()
    // for the RBAC-on grant population (Administrator + ApiTokenManager,
    // matching the pre-existing ApiToken:Write holder set).
    if (mcp_tier == "operator") {
        if (operation == "Read") return true;
        if (securable_type == "Tag" && (operation == "Write" || operation == "Delete"))
            return true;
        if (securable_type == "Execution" && operation == "Execute")
            return true;  // Operator tier executes without approval (auto-approved)
        if (securable_type == "ApiToken" && operation == "Rotate")
            return true;  // rotate_api_token/confirm_api_token_rotation ONLY — see above
        return false;
    }

    // ── supervised: all operations (but destructive ones go through approval) ─
    if (mcp_tier == "supervised") {
        return true;  // Approval enforcement is in requires_approval()
    }

    return false;  // Unknown tier → deny
}

/// (securable, operation) pairs exempt from the supervised-tier approval ticket on EVERY transport
/// (MCP and the REST mirror alike, because `requires_approval()` itself consults this table).
/// CLOSED, pair-keyed; adding a row is a security decision recorded here and at the
/// `kToolSecurityRows` comment of each tool that maps to it, and the MCP row of
/// `.claude/routed-concerns-access-control.md` names this table. It is the second of the closed
/// exemption lists beside the tool-keyed `kApprovalExemptTools` below.
///
///   AccessReview:Attest (owner ruling 2026-11-16/17): the attestation IS the control. Recording
///     an access-review decision is its own audited, reviewer-gated act (a reviewer cannot attest
///     their own grants, #4752) and the decision is APPENDED, never overwritten; asking a second
///     human to approve a reviewer's attestation would put an approval ticket in front of the
///     very control that reviews approvals. Exempt today by the absence of a rule, so this row
///     preserves that.
///   Approval:Approve (owner ruling 2026-11-17): required, not merely safe. approve_request and
///     reject_request carry an `approval_id` that names the approval being DECIDED, so a ticket
///     gate would misread it as the call's own ticket. The MCP handler refuses every bearer
///     token as an approver outright, so the exemption admits no tier-bearing token to decide
///     anything.
struct ApprovalExemptPair {
    std::string_view securable_type;
    std::string_view operation;
};
inline constexpr std::array<ApprovalExemptPair, 2> kApprovalExemptPairs = {{
    {"AccessReview", "Attest"},
    {"Approval", "Approve"},
}};

[[nodiscard]] constexpr bool approval_exempt_pair(std::string_view securable_type,
                                                  std::string_view operation) {
    for (const auto& p : kApprovalExemptPairs) {
        if (p.securable_type == securable_type && p.operation == operation)
            return true;
    }
    return false;
}

namespace detail {
[[nodiscard]] constexpr bool exempt_pairs_well_formed() {
    for (std::size_t i = 0; i < kApprovalExemptPairs.size(); ++i) {
        // A Read pair is never ticketed, so a Read row would be a dead entry that reads as a
        // decision; and a duplicate is a copy-paste that hides which row was meant.
        if (kApprovalExemptPairs[i].operation == "Read")
            return false;
        for (std::size_t j = i + 1; j < kApprovalExemptPairs.size(); ++j) {
            if (kApprovalExemptPairs[i].securable_type == kApprovalExemptPairs[j].securable_type &&
                kApprovalExemptPairs[i].operation == kApprovalExemptPairs[j].operation)
                return false;
        }
    }
    return true;
}
} // namespace detail
static_assert(kApprovalExemptPairs.size() == 2,
              "kApprovalExemptPairs is a CLOSED list of two: adding a row is a security decision "
              "(amend the routed MCP row and each tool's kToolSecurityRows comment with it)");
static_assert(detail::exempt_pairs_well_formed(),
              "kApprovalExemptPairs holds a Read row or a duplicate");

/// Returns true if this (securable_type, operation) must go through the
/// approval workflow when invoked via MCP, regardless of the token's RBAC role.
///
/// This is checked AFTER tier_allows() returns true.
inline bool requires_approval(std::string_view mcp_tier,
                              std::string_view securable_type,
                              std::string_view operation) {
    // An empty tier is refused at /mcp/v1/ admission (mcp_admission.hpp); this branch is
    // retained for non-MCP transports and as defence in depth.
    if (mcp_tier.empty()) return false;

    // readonly tokens can't do anything that needs approval
    if (mcp_tier == "readonly") return false;

    // ── supervised tier: ONE rule ────────────────────────────────────────
    // A ticket is required for every operation that is not `Read`, unless the pair is on
    // `kApprovalExemptPairs`. The rule is keyed on the pair and it fails CLOSED on an operation
    // string it does not know: a new or unrecognised non-Read operation needs a ticket.
    // Do NOT layer a default under per-pair rules and do NOT add a pair-by-pair list back: a new
    // pair is covered by this rule, and an exemption is a row on `kApprovalExemptPairs` (or a
    // name on `kApprovalExemptTools`), each a security decision recorded where it is declared.
    //
    // Record of the per-pair decisions this rule replaced, kept because several carried a
    // reason that still binds the code around them:
    //  * Execution:Execute, any Delete, Policy:Write, Security:Write, Security:Execute (device
    //    isolation: the kToolSecurity mapping for quarantine_device and this rule move together,
    //    and AuthRoutes::require_permission mirrors the rule on every non-MCP transport, so a
    //    supervised token cannot reach POST/DELETE /api/v1/quarantine unticketed, #520/#1796),
    //    UserManagement:Write, ManagementGroup:Write, Workflow:Execute (owner ruling 2026-10-30),
    //    RevocationSource:Write (ADR-0070 R1: registering a source adds an egress target and a
    //    reset reopens the CRL replay window), OutboundRequest:Execute (a submit queues a call to
    //    an external service; the approver must hold the same permission, approval_routes.cpp),
    //    ApiToken:Write (minting a new credential can set expires_at and the tier up to the
    //    caller's own authority, #2146 B4), InstructionDefinition:Write (an unticketed update can
    //    flip approval_mode to `auto`) and ProductPack:Write (a second way to author a
    //    definition): all gated before, all still gated.
    //  * Reversed by owner ruling: ApiToken:Rotate (rotation is self-service,
    //    authority-inheriting and lifetime-neutral, which was the reason to leave it unticketed;
    //    the tier now asks for a ticket anyway, and the operator tier keeps ticket-free rotation
    //    in tier_allows()) and InstructionSet:Write (a set carries no authorization consumer,
    //    which was the reason to leave it unticketed; every non-read pair is ticketed now,
    //    including the Infrastructure:Write and Inventory:Write tools).
    //  * OutboundRequest:Write (cancel, resolve, replay and preview_outbound_request and their REST
    //    routes; the preview changes nothing but is not on the approval-exempt list): an operator ends a queued request or settles one whose send outcome is unknown,
    //    and a resolve may queue a second send. Ticketed by this rule.
    if (mcp_tier == "supervised") {
        if (operation == "Read") return false;
        return !approval_exempt_pair(securable_type, operation);
    }

    // ── operator tier: tag deletes require approval, executions are auto-approved ──
    if (mcp_tier == "operator") {
        if (securable_type == "Tag" && operation == "Delete") return true;
        // Execution/Execute is auto-approved for operator tier (no approval needed).
    }

    return false;
}

/// Render hint: would a call to this pair by a token of this tier be refused for want of an
/// approval ticket on a non-MCP transport? A page that draws a control only when the caller may
/// use it asks THIS instead of probing the gate: the gate writes one `auth.approval_required`
/// denial row per probe for a token caller (a probe never withholds a token caller's row), so a
/// render of a fragment would write rows for a question nobody asked as an access attempt. An
/// empty tier (a cookie session, an untiered token) is never gated here. A hint only: the action
/// route keeps its own gate. ONE copy: extend, never fork.
[[nodiscard]] inline bool approval_gated_hint(std::string_view mcp_tier,
                                              std::string_view securable_type,
                                              std::string_view operation) {
    return !mcp_tier.empty() && requires_approval(mcp_tier, securable_type, operation);
}

/// Returns true if the given string is a valid MCP tier name.
inline bool is_valid_tier(std::string_view tier) {
    return tier.empty() || tier == "readonly" || tier == "operator" || tier == "supervised";
}

/// MCP tools exempt from the supervised-tier approval ticket although their (securable,
/// operation) pair is one `requires_approval()` gates. CLOSED LIST; adding a name is a security
/// decision recorded where the tool is classified, never a convenience.
///
/// Why this is a tool-name list and not a distinct operation (the `ApiToken:Rotate` route):
/// `requires_approval()` is keyed on the pair alone and `AuthRoutes::require_permission` mirrors
/// it on every non-MCP transport, so a pair-level carve-out would also relax every REST route
/// that shares the pair. The exemption is read ONLY by the generic C8 gate in mcp_server.cpp (and
/// the boot-time and metric-seeding derivations that must agree with it) via
/// `requires_approval_for_tool()`, so the REST mirror is untouched: a supervised-tier MCP token
/// that calls the REST twin of an exempt tool is still refused there. That asymmetry (MCP looser
/// than REST for these tools) is deliberate and is documented in docs/mcp-server.md.
///
///   cancel_execution (Execution:Execute): owner ruling 2026-10-30 (Dave). It only marks a
///     tracker row cancelled: it sends NOTHING to any device and does not stop or recall a
///     command a device already received, so it is NOT a stop of a running effect. It is exempt
///     because it starts no new work and so adds no device risk; it does not make anything
///     safe on a device. The handler still gates on
///     Execution:Execute then Execution:Read, admits a confined caller only with COMPLETE cohort
///     visibility, and audits an `attempted` row before the effect.
///
///   create_file_search_job (Execution:Execute): owner ruling 2026-12-11. A create takes exactly
///     ONE approval, and it is the job's own, which names the search and its device list: a
///     generic `mcp.<tool>` ticket on top would be a second one. The handler passes
///     `ApprovalRule::approval_always` at the supervised tier, so every create there, an
///     administrator's included, asks for the job's approval; at the operator tier the job runner
///     decides as on REST.
///
///   cancel_file_search_job (Execution:Execute): owner ruling 2026-12-11. It stops further work
///     and sends nothing to a device. The handler gates on Execution:Execute, the job's own lookup
///     admits only its creator or an administrator, and a row is stored before the change.
inline constexpr std::array<std::string_view, 3> kApprovalExemptTools = {
    "cancel_execution", "create_file_search_job", "cancel_file_search_job"};

[[nodiscard]] constexpr bool tool_exempt_from_approval(std::string_view tool) {
    for (const auto t : kApprovalExemptTools) {
        if (t == tool)
            return true;
    }
    return false;
}

/// MCP tools that need an approval ticket whatever `requires_approval()` says about their
/// (securable, operation) pair: the supervised rule tickets every non-Read pair today, and an entry
/// here keeps the tool's ticket independent of it (a later pair exemption cannot unticket the
/// tool). CLOSED LIST, name-keyed for the reason `kApprovalExemptTools` is:
/// `AuthRoutes::require_permission` mirrors the pair-keyed rule on every non-MCP transport, so a
/// pair-level entry would also gate every REST route that shares the pair. The entry is read ONLY
/// through `requires_approval_for_tool()`, so the REST mirror is untouched.
///
///   deploy_guardian_baseline (GuaranteedState:Push): a deploy replaces what every agent enforces,
///     so the MCP tool needs a ticket bound to the exact member set, each member's enforcement
///     mode and definition, and for a redeploy the dropped previous members. The tool's own gate
///     waives the ticket for ONE call when every member Guard (enabled or not) and every dropped
///     previous member is in audit (observe-only) mode, decided per call from a fresh read and
///     re-checked inside the deploy at snapshot time (mcp_baseline_lifecycle_gate.hpp). The REST
///     twin has no ticket; it refuses an MCP-tier credential instead.
inline constexpr std::array<std::string_view, 1> kApprovalForcedTools = {"deploy_guardian_baseline"};

/// A tool is exempt or forced, never both: `requires_approval_for_tool` reads the exempt list first,
/// so a name on both would be silently exempt.
[[nodiscard]] constexpr bool approval_lists_are_disjoint() {
    for (const auto e : kApprovalExemptTools) {
        for (const auto f : kApprovalForcedTools) {
            if (e == f)
                return false;
        }
    }
    return true;
}
static_assert(approval_lists_are_disjoint(),
              "kApprovalExemptTools and kApprovalForcedTools must share no tool name");

[[nodiscard]] constexpr bool tool_forced_approval(std::string_view tool) {
    for (const auto t : kApprovalForcedTools) {
        if (t == tool)
            return true;
    }
    return false;
}

/// `requires_approval()` for a named tool: false for the tools on `kApprovalExemptTools`, true for
/// the tools on `kApprovalForcedTools` at every tier that reaches the gate.
/// Every MCP-side consumer of the approval rule (the C8 gate, the boot validator, the metric
/// pre-seeding list) goes through this one function so they cannot disagree about an exempt or a
/// forced tool.
[[nodiscard]] inline bool requires_approval_for_tool(std::string_view mcp_tier,
                                                     std::string_view tool,
                                                     std::string_view securable_type,
                                                     std::string_view operation) {
    if (tool_exempt_from_approval(tool))
        return false;
    return tool_forced_approval(tool) || requires_approval(mcp_tier, securable_type, operation);
}

} // namespace yuzu::server::mcp
