#pragma once

#include <array>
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

    // ── supervised tier: destructive operations always require approval ──
    if (mcp_tier == "supervised") {
        if (securable_type == "Execution" && operation == "Execute") return true;
        if (operation == "Delete") return true;
        if (securable_type == "Policy" && operation == "Write") return true;
        if (securable_type == "Security" && operation == "Write") return true;
        // Security:Execute is live device isolation (quarantine) — as destructive
        // as it gets. This rule and the kToolSecurity mapping
        // {"quarantine_device", {"Security","Execute"}} in mcp_server.cpp move
        // TOGETHER (see the invariant note above kToolSecurity): the mapping
        // keys the C8 ticket gate on this rule, and AuthRoutes::require_permission
        // mirrors this SAME rule on non-MCP transports, so a supervised token
        // cannot bypass the ticket flow via POST/DELETE /api/v1/quarantine
        // (#520; PR #1796 review C2 closed the Write/Execute mismatch that made
        // that REST bypass possible).
        if (securable_type == "Security" && operation == "Execute") return true;
        if (securable_type == "UserManagement" && operation == "Write") return true;
        if (securable_type == "ManagementGroup" && operation == "Write") return true;
        // Workflow:Execute (execute_workflow / POST /api/v1/workflows/{id}/execute and the legacy
        // POST /api/workflows/{id}/execute): a workflow fans several steps out to the fleet in
        // one call, with no per-step human look. Owner ruling 2026-10-30: a supervised token
        // needs an approval ticket for it, like every other fleet execution at this tier.
        // Before this line a supervised token passed Workflow:Execute with NO ticket. Because
        // AuthRoutes::require_permission mirrors this rule on every non-MCP transport, a
        // supervised-tier token is now also refused (403; use the MCP ticket flow, i.e. the
        // execute_workflow tool) on both REST execute routes (#520). The operator tier stays DENIED by tier_allows()
        // above, which admits only Execution:Execute among execute operations.
        if (securable_type == "Workflow" && operation == "Execute") return true;

        // RevocationSource:Write (ADR-0070 R1, slice 2b-1a): register, replace, remove and reset
        // the anti-rollback marks of a registered CRL source. Registering a source adds an
        // egress target the server will fetch from, and a reset reopens the CRL replay window,
        // so a supervised MCP token held by an administrator must not do either with no
        // ticket. This is a DELIBERATE addition to the supervised list (removal, reset and
        // registration are all a `Write`, never a `Delete`, so the `Delete` rule above does not
        // cover them). (REST refuses an MCP-tier token outright, so on the REST routes
        // this entry is defence in depth, not the gate.)
        if (securable_type == "RevocationSource" && operation == "Write") return true;

        // OutboundRequest:Execute (submit_outbound_request / POST /api/v1/outbound/requests): a
        // submit queues a call to an external service that the sender then makes, so a supervised
        // MCP token needs an approval ticket for it, and the approver must hold the same
        // permission (approval_routes.cpp). Because AuthRoutes::require_permission mirrors this
        // rule on every non-MCP transport, a supervised-tier token is also refused (403) on the
        // REST submit and is pointed at the MCP tool. The operator and readonly tiers never reach
        // it: tier_allows() admits only Read there. OutboundRequest:Read is DELIBERATELY ABSENT
        // (a read needs no ticket).
        if (securable_type == "OutboundRequest" && operation == "Execute")
            return true;

        // OutboundRequest:Write (cancel_outbound_request, resolve_outbound_request,
        // replay_outbound_request and preview_outbound_request, and the REST routes POST
        // /api/v1/outbound/requests/{id}/cancel, .../resolve and .../replay and GET
        // .../preview): an operator ends a queued request, settles one whose send outcome is
        // unknown, sends a dead one again, or reads the rendered next send, and a send_again
        // resolve or a replay queues a second send. The four tools need an approval ticket at the
        // supervised tier (the preview is read-only but shows rendered values the Read views never
        // show, so it is not exempt), and the REST routes refuse a supervised-tier token as the
        // submit does (this rule is shared by AuthRoutes::require_permission). Operator and
        // readonly tokens never reach it: tier_allows() admits only Read there.
        if (securable_type == "OutboundRequest" && operation == "Write") return true;

        // ApiToken:Write (create_api_token / POST /api/v1/tokens) gates here too
        // (gov security-guardian finding, #2146 B4 fix round): minting a NEW
        // credential is a genuinely different risk shape from ApiToken:Rotate
        // below -- it can set an arbitrary `expires_at` (including 0/perpetual)
        // and `mcp_tier`/`scope_service` up to the caller's own authority, none
        // of which is inherited/pinned from a predecessor the way rotation's
        // successor is. Before this entry, a supervised MCP token -- and, since
        // this rule is shared by AuthRoutes::require_permission, an equally-
        // tiered REST caller of POST /api/v1/tokens -- could self-mint a fresh,
        // untiered, non-expiring bearer token with no human in the loop and no
        // MFA step-up (unlike the dashboard's own token-creation form). Adding
        // it here closes both transports via the one shared policy table.
        if (securable_type == "ApiToken" && operation == "Write") return true;

        // InstructionDefinition:Write (create_definition / update_definition / import_definition /
        // save_definition_yaml, the v1 REST routes and the legacy POST/PUT /api/instructions and
        // /api/v1/definitions/{id}/response-templates): an unticketed update can flip a
        // definition's approval_mode from `always` to `auto`, or repoint its plugin/action,
        // after which an existing schedule (schedule_runner.cpp) or an operator-tier
        // Execution:Execute run of that definition needs no human. A supervised token therefore
        // needs a ticket for every definition write, so the write is the one place a human is
        // asked. That holds only while no sibling path creates definitions unticketed, which is
        // why ProductPack:Write sits directly below. Because AuthRoutes::require_permission
        // mirrors this rule on every non-MCP transport, a supervised-tier token is also refused
        // (403) on those REST routes; the response-templates routes have no MCP tool, so there it
        // can only use an untiered credential or a browser session. InstructionSet:Write is
        // deliberately NOT gated: a set carries no authorization consumer. Delete is already
        // gated by the rule above. validate_definition_yaml is InstructionDefinition:Read and
        // stays ungated.
        if (securable_type == "InstructionDefinition" && operation == "Write") return true;

        // ProductPack:Write (POST /api/product-packs; there is no MCP tool for it): a pack install
        // creates instruction definitions whose approval_mode, plugin and action come from the
        // pack's own YAML. Unticketed it would be a second way to author a definition with
        // approval_mode `auto` that bypasses the InstructionDefinition:Write gate above (owner
        // ruling, batch C fix round). Uninstall is ProductPack:Delete and already gated by the
        // Delete rule. AuthRoutes::require_permission mirrors this rule, so a supervised-tier
        // token gets a 403 on the install route and, with no MCP tool to take a ticket, can only
        // install through an untiered credential or a browser session.
        if (securable_type == "ProductPack" && operation == "Write") return true;

        // ApiToken:Rotate is DELIBERATELY ABSENT — recorded here rather than
        // left silent-by-omission (PR #2974 review).
        //
        // It is destructive by the usual test: it revokes a predecessor and
        // reveals a fresh raw secret. What makes it different from the entries
        // above is that it cannot move authority or reach another principal:
        //
        //   * self-service only — `requesting_user == principal_id` in the
        //     store, no admin override, so a supervised token can only ever
        //     rotate a token the SAME principal already owns;
        //   * authority-inheriting — the successor inherits the predecessor's
        //     (mcp_tier, scope_service) verbatim, and the caller's must EQUAL
        //     the predecessor's, so nothing is gained;
        //   * lifetime-neutral — the successor inherits `expires_at`, so it
        //     cannot be used to extend a credential quietly.
        //
        // So the worst a supervised token achieves unapproved is replacing one
        // of its own secrets with an equally-scoped one that dies at the same
        // instant. Requiring four-eyes for that would gate routine credential
        // hygiene — the CC6.3 behaviour this exists to encourage — behind an
        // admin, on the tier most likely to be automating it.
        //
        // If that trade is ever revisited, the entry goes HERE and the
        // `kToolSecurity` mapping for rotate_api_token /
        // confirm_api_token_rotation must move with it — see the invariant
        // note above `kToolSecurity`, and note `AuthRoutes::require_permission`
        // mirrors this rule on non-MCP transports, so a partial change would
        // open the same REST bypass #520/#1796 closed for quarantine.
    }

    // ── operator tier: tag deletes require approval, executions are auto-approved ──
    if (mcp_tier == "operator") {
        if (securable_type == "Tag" && operation == "Delete") return true;
        // Execution/Execute is auto-approved for operator tier (no approval needed).
    }

    return false;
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

/// MCP tools that need an approval ticket although their (securable, operation) pair is not one
/// `requires_approval()` gates. CLOSED LIST, name-keyed for the reason `kApprovalExemptTools` is:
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
