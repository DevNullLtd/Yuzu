#!/usr/bin/env python3
"""Self-test for tests/test_service_minter_authority_wiring_lexical.py.

A gate that has never been seen to fail proves nothing. This runs the gate against in-memory
mutations of the real server sources (nothing on disk is touched):

  * the unmodified tree is clean, and so is a re-wrapped, re-commented copy of it;
  * every mutation below is named by the requirement id it targets;
  * every id the gate evaluates has at least one mutation that turns it red, so a new pin without a
    mutation fails here and so does a pin that can no longer fire;
  * a comment, a string literal or an `#if 0` block holding a required statement does not satisfy it.

Stdlib only.

Usage: python3 -I tests/test_service_minter_authority_wiring_lexical_selftest.py
"""
from __future__ import annotations

import importlib.util
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location(
    "service_minter_authority_wiring_lexical",
    os.path.join(HERE, "test_service_minter_authority_wiring_lexical.py"))
g = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = g
spec.loader.exec_module(g)

FAILURES: list[str] = []


def expect(cond: bool, what: str) -> None:
    if not cond:
        FAILURES.append(what)
        print(f"FAIL: {what}", file=sys.stderr)


def _find(text: str, snippet: str, start: int = 0) -> re.Match[str] | None:
    """`snippet` in raw source from `start`, however it is wrapped."""
    tokens = re.findall(r"\w+|[^\w\s]", snippet)
    return re.compile(r"\s*".join(map(re.escape, tokens))).search(text, start)


def _span(text: str, anchor: str, old: str) -> tuple[int, int] | None:
    a = _find(text, anchor) if anchor else None
    if anchor and a is None:
        return None
    m = _find(text, old, a.start() if a else 0)
    return (m.start(), m.end()) if m else None


def replace(anchor: str, old: str, new: str):
    def apply(text: str) -> str | None:
        s = _span(text, anchor, old)
        return None if s is None else text[:s[0]] + new + text[s[1]:]
    return apply


def before(anchor: str, old: str, extra: str):
    def apply(text: str) -> str | None:
        s = _span(text, anchor, old)
        return None if s is None else text[:s[0]] + extra + " " + text[s[0]:]
    return apply


def append(extra: str):
    return lambda text: text + "\n" + extra + "\n"


def move_account_check_after_grants(text: str) -> str | None:
    """G2: the whole account check moved below authorize_list_read."""
    first = _span(text, FLEET, "const auto account = authz::minter_account_state(")
    last = _span(text, FLEET, ": authz::GateFailure::Forbidden); } }")
    grants = _span(text, FLEET, "mgmt_group_store_); if (mgmt_authz.read_failed) {")
    if not (first and last and grants):
        return None
    # `last` ends after the refusal block's brace and the service block's brace: keep the latter.
    cut_end = text.rindex("}", first[0], last[1])
    moved = text[first[0]:cut_end]
    at = text.index(";", grants[0]) + 1
    return text[:first[0]] + text[cut_end:at] + moved + text[at:]


def move_after(old: str, anchor: str):
    """The statement `old` moved to just after the statement that starts with `anchor`."""
    def apply(text: str) -> str | None:
        s = _span(text, "", old)
        if s is None:
            return None
        moved, rest = text[s[0]:s[1]], text[:s[0]] + text[s[1]:]
        a = _find(rest, anchor)
        if a is None:
            return None
        depth, i = 0, a.start()
        while i < len(rest):
            depth += {"(": 1, ")": -1, "{": 1, "}": -1}.get(rest[i], 0)
            if rest[i] == ";" and depth == 0:
                break
            i += 1
        return rest[:i + 1] + " " + moved + rest[i + 1:]
    return apply


A, R, Z, S, M, E, F = (g.AUTHORITY, g.AUTH_ROUTES, g.GATES, g.SERVER, g.MODEL, g.EAV, g.FACTS)

STATE = "MinterAccountState minter_account_state("
SSO = "MinterAccountState sso_minter_state("
CHECK = "MinterResult service_minter_check("
SCOPED = "ScopedGateOutcome AuthRoutes::require_scoped_permission_outcome("
FLEET = "AuthRoutes::require_fleet_read("
GLOBAL = "bool AuthRoutes::require_permission_impl("
PAIR = "bool dispatch_permission_for_caller("
COMPOSE = "VisibleSet compose_exec_visible(const ExecVisibleFacts& f)"
DERIVE = "VisibleSet derive_exec_visible(const auth::Session& sess)"
SOURCES = "ExecVisibleSources exec_visible_sources()"
CALLER = "DispatchCaller derive_dispatch_caller(const auth::Session& sess)"
PROBE = "bool exec_visible_reads_available(const auth::Session& sess)"
GATHER = ("VisibleSet gather_exec_visible(const auth::Session& sess, const ExecVisibleSources& src, "
          "bool* read_failed)")
READS = ("bool exec_visible_reads_available(const auth::Session& sess, "
         "const ExecVisibleSources& src)")
SERVICE = "if (!session->token_scope_service.empty()) {"
ELEVATED = "if (auth::is_elevated(*session) && session->token_scope_service.empty())"
ACCOUNT = "const auto account = authz::minter_account_state(auth_mgr_, scim_store_, session->username);"
SCIM = "auth_routes_->set_scim_store(scim_store_if_enabled());"
SCIM_EXPR = "cfg_.scim_enable ? scim_store_.get() : nullptr"

# (expected id, file, mutation). A mutation returns None when its text is not found.
MUTATIONS = [
    ("one-definition-minter_account_state", Z,
     append("int minter_account_state(int a) { return a; }")),
    ("one-definition-service_minter_check", R,
     append("int service_minter_check(int a) { return a; }")),
    ("one-definition-sso_minter_state", M, append("int sso_minter_state(int a) { return a; }")),
    ("one-definition-gather_exec_visible", M,
     append("int gather_exec_visible(int a) { return a; }")),

    ("account-state-body", A, replace("", STATE, "MinterAccountState account_state_renamed(")),
    ("account-state-engine", A,
     replace(STATE, 'minter.empty() || minter.starts_with("engine:")', "minter.empty()")),
    ("account-state-sso", A,
     replace(STATE, 'minter.starts_with("saml:")', 'minter.starts_with("sam1:")')),
    ("account-state-local-read", A,
     replace(STATE, "if (role)", "if (role || minter == admin)")),
    ("account-state-local-error", A,
     replace(STATE, ": MinterAccountState::Unavailable;", ": MinterAccountState::Active;")),
    ("account-state-one-active", A,
     before(STATE, "const auto role", "if (scim == nullptr) return MinterAccountState::Active;")),

    ("sso-body", A, replace("", SSO, "MinterAccountState sso_state_renamed(")),
    ("sso-uses-issuance-gate", A,
     replace(SSO, "switch (decide_issuance(scim, minter))", "switch (decide_other(scim, minter))")),
    ("sso-admit-no-store", A,
     replace(SSO, "if (!auth_mgr.has_auth_db()) return MinterAccountState::Active;",
             "if (!auth_mgr.has_auth_db()) return MinterAccountState::Inactive;")),
    ("sso-admit-unstorable-scim-only", A,
     replace(SSO, "if (!is_valid_principal(minter)) return MinterAccountState::Active;",
             "if (!is_valid_principal(minter)) return MinterAccountState::Inactive;")),
    ("sso-admit-row-active", A,
     replace(SSO, "if (role) return MinterAccountState::Active;",
             "if (role) return MinterAccountState::Inactive;")),
    ("sso-admit-row-gone", A,
     replace(SSO, "GetUserRoleError::NotFound) return MinterAccountState::Inactive;",
             "GetUserRoleError::NotFound) return MinterAccountState::Active;")),
    ("sso-admit-row-unreadable", A,
     replace(SSO, "warn_account_unreadable(minter); return MinterAccountState::Unavailable;",
             "warn_account_unreadable(minter); return MinterAccountState::Active;")),
    ("sso-map-refused", A,
     replace(SSO, "case IssuanceVerdict::kRefused: return MinterAccountState::Inactive;",
             "case IssuanceVerdict::kRefused: return MinterAccountState::Active;")),
    ("sso-map-unavailable", A,
     replace(SSO, "warn_link_unreadable(minter); return MinterAccountState::Unavailable;",
             "warn_link_unreadable(minter); return MinterAccountState::Active;")),
    ("sso-map-fallthrough", A,
     replace(SSO, "} return MinterAccountState::Inactive;",
             "} return MinterAccountState::Unavailable;")),
    ("no-second-scim-rule", A,
     before(SSO, "switch (", "if (scim) (void)scim->linked_resource_active_for_principal(minter);")),

    ("stream-key-rest", g._SRC + "rest_api_v1.cpp",
     replace("", "stream_attach::budget_principal(*session)", "session->username")),
    ("stream-key-mcp", g._SRC + "mcp_server.cpp",
     replace("", "stream_attach::budget_principal(*session)", "session->username")),
    ("stream-key-dashboard", g._SRC + "workflow_routes.cpp",
     replace("", "stream_attach::budget_principal(*session)", "session->username")),

    ("check-body", A, replace("", CHECK, "MinterResult minter_check_renamed(")),
    ("check-account-first", A,
     replace(CHECK, "if (account != MinterAccountState::Active)",
             "if (account == MinterAccountState::Inactive && agent_id.empty())")),
    ("check-no-early-grant-read", A,
     before(CHECK, "const MinterAccountState account",
            "if (rbac.check_permission(minter, securable, operation)) return {};")),
    ("check-admit-needs-grant", A, replace(CHECK, "if (*granted)", "if (granted.has_value())")),
    ("check-one-admit", A,
     before(CHECK, "const bool scoped",
            "if (minter == admin) return {MinterVerdict::Admit, nullptr, nullptr};")),

    ("g1-body", R, replace("", SCOPED, "ScopedGateOutcome AuthRoutes::scoped_renamed(")),
    ("g1-service-branch", R,
     replace(SCOPED, SERVICE, "if (session->token_scope_service.size() > 0) {")),
    ("g1-minter-call", R,
     replace(SCOPED, "session->username, securable_type, operation, agent_id);",
             "session->username, securable_type, operation, std::string{});")),
    ("g1-refusal-then-admit", R,
     replace(SCOPED, "if (minter.verdict != authz::MinterVerdict::Admit) {",
             "if (minter.verdict == authz::MinterVerdict::DenyGrant) {")),
    ("g1-after-tag-match", R,
     replace(SCOPED, "if (agent_service != session->token_scope_service) {",
             "if (agent_service.empty()) {")),
    ("g1-one-admit", R,
     before(SCOPED, "if (!tag_store_) {",
            "if (agent_id == securable_type) return ScopedGateOutcome::Admitted;")),
    ("g1-earlier-admits", R,
     before(SCOPED, SERVICE + " const std::string perm",
            "if (!session->mcp_tier.empty()) return ScopedGateOutcome::Admitted;")),
    ("g1-earlier-elevated", R, replace(SCOPED, ELEVATED, "if (auth::is_elevated(*session))")),
    ("g1-earlier-engine", R,
     replace(SCOPED, "!service_scope_admits(securable_type, operation)) {",
             "operation == securable_type) {")),

    ("g2-body", Z, replace("", FLEET, "AuthRoutes::fleet_read_renamed(")),
    ("g2-service-branch", Z,
     replace(FLEET, SERVICE + " const auto ceiling",
             "if (session->token_scope_service.size() > 0) { const auto ceiling")),
    ("g2-account-call", Z,
     replace(FLEET, "scim_store_, session->username);", "nullptr, session->username);")),
    ("g2-account-unconditional", Z,
     replace(FLEET, ACCOUNT, "if (!session->mcp_tier.empty()) { " + ACCOUNT + " }")),
    ("g2-refusal", Z,
     replace(FLEET, "if (account != authz::MinterAccountState::Active) {",
             "if (account == authz::MinterAccountState::Inactive) {")),
    ("g2-refusal-responds", Z,
     replace("if (account != authz::MinterAccountState::Active) {", "refuse_service_minter(",
             "note_minter(")),
    ("g2-refusal-names-token", Z,
     replace(FLEET, "authz::MinterRefusalForm::kGate, session->api_token_id);",
             "authz::MinterRefusalForm::kGate, session->username);")),
    ("g2-refusal-returns", Z,
     replace(FLEET, "return std::unexpected(unavailable ?", "(void)std::unexpected(unavailable ?")),
    ("g2-order", Z, move_account_check_after_grants),
    ("g2-no-admit-in-branch", Z,
     before(FLEET, ACCOUNT,
            "if (!session->mcp_tier.empty()) return admit_fleet_read(req, res);")),
    ("g2-earlier-admits", Z,
     before(FLEET, SERVICE + " const auto ceiling",
            "if (!session->mcp_tier.empty()) return admit_fleet_read(req, res);")),
    ("g2-earlier-elevated", Z, replace(FLEET, ELEVATED, "if (auth::is_elevated(*session))")),
    ("g2-earlier-engine", Z,
     replace(FLEET, "refuse_service_scoped_unrestricted(", "note_service_scoped(")),

    ("g3-body", R, replace("", GLOBAL, "bool AuthRoutes::permission_renamed(")),
    ("g3-service-branch", R,
     replace(GLOBAL, SERVICE, "if (session->token_scope_service.size() > 0) {")),
    ("g3-minter-check", R,
     replace(GLOBAL, "authz::MinterRefusalForm::kAllowList, session->api_token_id); return false;",
             "authz::MinterRefusalForm::kAllowList, session->api_token_id);")),
    ("g3-one-admit", R,
     before(GLOBAL, "if (!service_scope_admits(securable_type, operation)) {",
            "if (operation == securable_type) return true;")),

    ("d1-body", E, replace("", PAIR, "bool pair_renamed(")),
    ("d1-minter-grant", E,
     replace(PAIR, "return dispatch_permission(rbac, principal, securable, op);",
             "return service_scoped || dispatch_permission(rbac, principal, securable, op);")),

    ("d2-compose-body", M, replace("", COMPOSE, "VisibleSet compose_renamed()")),
    ("d2-compose-service-first", M,
     before(COMPOSE, "if (f.service_scoped) {", "if (f.elevated) return std::nullopt;")),
    ("d2-compose-minter-active", M,
     replace(COMPOSE, "f.minter_active.value_or(false)", "f.minter_active.value_or(true)")),
    ("d2-compose-minter-set", M,
     replace(COMPOSE, "VisibleSet{f.scoped_visible", "VisibleSet{f.service_tagged")),
    ("d2-compose-meet", M, replace(COMPOSE, "return meet(tagged, minter);", "return tagged;")),
    ("d2-compose-two-returns", M,
     before(COMPOSE, "const VisibleSet minter", "if (f.elevated) return tagged;")),

    ("d2-derive-forwards", S,
     replace(DERIVE, "return yuzu::server::authz::gather_exec_visible(sess, exec_visible_sources());",
             "return std::nullopt;")),
    ("d2-sources", S,
     replace(SOURCES, ".scim = scim_store_if_enabled(),", ".scim = scim_store_.get(),")),
    ("d2-sources", S, replace(SOURCES, ".tags = tag_store_.get(),", ".tags = nullptr,")),
    ("d2-session-caller", S,
     replace(CALLER, ".exec_visible = derive_exec_visible(sess),", ".exec_visible = std::nullopt,")),
    ("d3-probe-forwards", S,
     before(PROBE, "return yuzu::server::authz::exec_visible_reads_available(", "return true;")),

    ("d2-gather-body", F, replace("", GATHER, "VisibleSet gather_renamed()")),
    ("d2-gather-one-write-service_scoped", F,
     before(GATHER, "return compose_exec_visible(facts);", "facts.service_scoped = false;")),
    ("d2-gather-one-write-service_tagged", F,
     before(GATHER, "return compose_exec_visible(facts);", "facts.service_tagged.reset();"
            " facts.service_tagged = {};")),
    ("d2-gather-one-write-minter_active", F,
     before(GATHER, "return compose_exec_visible(facts);", "facts.minter_active = true;")),
    ("d2-gather-one-write-global_grant", F,
     before(GATHER, "return compose_exec_visible(facts);", "facts.global_grant = true;")),
    ("d2-gather-one-write-scoped_visible", F,
     before(GATHER, "return compose_exec_visible(facts);",
            "facts.scoped_visible = facts.service_tagged;")),
    ("d2-gather-composes", F,
     replace(GATHER, "return compose_exec_visible(facts);", "return std::nullopt;")),
    ("d2-gather-one-return", F,
     before(GATHER, "facts.principal_is_engine =", "if (facts.elevated) return std::nullopt;")),
    ("d2-gather-global-pair", F,
     replace(GATHER, 'check_permission_checked(sess.username, "Execution", "Execute")',
             'check_permission_checked(sess.username, "Response", "Read")')),
    ("d2-gather-scoped-pair", F,
     replace(GATHER, 'visible_agents_for_permission(sess.username, "Execution", "Execute",',
             'visible_agents_for_permission(sess.username, "Execution", "Read",')),
    ("d3-gather-body", F, replace("", READS, "bool reads_renamed()")),
    ("d3-global-pair", F,
     replace(READS, 'check_permission_checked(sess.username, "Execution", "Execute")',
             'check_permission_checked(sess.username, "Execution", "Read")')),
    ("d3-scoped-pair", F,
     replace(READS, '"Execution", "Execute", src.mgmt)', '"Response", "Read", src.mgmt)')),

    ("scim-store-gated", S,
     replace("", SCIM, "auth_routes_->set_scim_store(scim_store_.get());")),
    ("scim-enabled-one-expression", S,
     replace("", SCIM, "auth_routes_->set_scim_store(" + SCIM_EXPR + ");")),
    ("scim-enabled-helper", S,
     replace("", "return " + SCIM_EXPR + ";", "return scim_store_.get();")),
    ("scim-store-one-writer", S,
     replace("", SCIM, SCIM + " auth_routes_->set_scim_store(nullptr);")),

    # A required statement that survives only in a comment, a string or dead code does not count.
    ("g1-minter-call", R,
     replace(SCOPED, "const auto minter =", "authz::MinterResult minter{}; // const auto minter =")),
    ("d2-derive-forwards", S,
     replace(DERIVE, "return yuzu::server::authz::gather_exec_visible(sess, exec_visible_sources());",
             'spdlog::info("return yuzu::server::authz::gather_exec_visible(sess, '
             'exec_visible_sources());"); return std::nullopt;')),
    ("g2-account-call", Z, replace(FLEET, ACCOUNT, "\n#if 0\n" + ACCOUNT + "\n#endif\n")),
]


def main() -> int:
    sources = g.load_sources(g.ROOT)
    clean = g.evaluate(sources)
    expect(not clean.out, f"the unmodified tree must be clean, got {[i for i, _ in clean.out]}")

    rewrapped = dict(sources)
    for rel in (A, R, Z, S, M, E, F):
        rewrapped[rel] = re.sub(r";\n", ";   // re-wrapped\n\n", sources[rel])
    found = g.problems(rewrapped)
    expect(not found, f"re-wrapping and commenting must stay clean, got {[i for i, _ in found]}")

    covered = set()
    for rid, rel, mutate in MUTATIONS:
        mutated = mutate(sources[rel])
        if mutated is None or mutated == sources[rel]:
            expect(False, f"{rid}: the mutation did not apply to {rel}")
            continue
        got = {i for i, _ in g.problems({**sources, rel: mutated})}
        covered.add(rid)
        expect(rid in got, f"{rid}: mutation of {rel} was not named (gate reported {sorted(got)})")

    for rid in sorted(clean.seen - covered):
        expect(False, f"{rid}: the gate evaluates this id but no mutation turns it red")
    for rid in sorted(covered - clean.seen):
        expect(False, f"{rid}: a mutation targets an id the gate never evaluates")

    if FAILURES:
        return 1
    print(f"OK: {len(MUTATIONS)} mutations caught, all {len(clean.seen)} requirement ids proven red")
    return 0


if __name__ == "__main__":
    sys.exit(main())
