#!/usr/bin/env python3
"""Static lexical gate: a service-scoped token stays bounded by the account that minted it.

A service-scoped API token may do to a device only what its minter can do to that device now, and
never more than the ITServiceOwner ceiling. The decision is `authz::service_minter_check` /
`authz::minter_account_state` (server/core/src/service_minter_authority.{hpp,cpp}); it binds only
while the gates and the dispatch-reach code keep asking it. The reads behind the dispatch reach are
in exec_visible_facts.{hpp,cpp}, with behaviour tests (tests/unit/server/test_exec_visible_facts.cpp);
`ServerImpl` cannot be built in a unit test, so this gate is what notices it no longer forwards to
them with the production stores. BEST-EFFORT TRIPWIRE, not a control-flow proof: matching
runs on comment-free, `#if 0`-free source with string contents blanked (tests/cpp_lex_helper), so a
comment or a log message cannot satisfy a pin.

Pinned (each requirement has an id, printed on failure):
  * one definition each of `minter_account_state`, `service_minter_check`, `sso_minter_state` and
    `gather_exec_visible` under server/;
  * `minter_account_state`: an empty or `engine:` minter is Inactive, an `oidc:`/`saml:` one goes to
    `sso_minter_state`, a local one reads `get_user_role`, and only a returned role is Active;
  * `sso_minter_state`: decides through `decide_issuance` (the token-issuance gate's rule, no second
    SCIM rule in the file) with the frozen verdict mapping;
  * `service_minter_check`: the account state is decided before either grant read, and the one
    `Admit` follows a granted read;
  * G1 `require_scoped_permission_outcome`: the service branch ends with the minter check, its
    refusal and only then the admit; no other admit in the branch, and only the elevated and engine
    admits before it;
  * G2 `require_fleet_read`: the service branch asks `minter_account_state` after the ceiling and
    before `authorize_list_read`, refuses every answer but Active and itself holds no admit; before
    it, only the elevated and engine admits;
  * G3 `require_permission_impl`: the allow-list branch ends with the fleet-wide minter check;
  * D1 `dispatch_permission_for_caller` still ends in the minter's own grant;
  * D2 `compose_exec_visible`'s service branch refuses an account not known active and legacy-open
    RBAC and otherwise returns `meet(tagged, minter)`; `ServerImpl::derive_exec_visible` is
    `gather_exec_visible` over `exec_visible_sources()`, which hands it the production stores and the
    SCIM store only when SCIM is enabled; a session-derived dispatch caller takes that set;
    `gather_exec_visible` writes each service fact once, asks `Execution:Execute` and returns through
    the composer;
  * D3 `ServerImpl::exec_visible_reads_available` is the free function of the same name over the same
    sources, and that asks `Execution:Execute` too;
  * the SCIM store `AuthRoutes` reads is null when SCIM is not enabled;

LIMITS. A reshaped but equivalent statement fails here (update the pin and the self-test in the same
reviewed change). NOT detected: an admit reached through a caller of these functions, a wrong value
flowing into a pinned call, a new admit path in another function, a pinned block made unreachable by
an earlier non-admit edit, and whether a refusal writes the right status or body (the behaviour tests
do that). The self-test, tests/test_service_minter_authority_wiring_lexical_selftest.py, mutates the
sources in memory and requires every id to go red.

Usage: python3 -I tests/test_service_minter_authority_wiring_lexical.py [repo-root]
"""
from __future__ import annotations

import functools
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cpp_lex_helper as lexh  # noqa: E402

TAG = "test_service_minter_authority_wiring_lexical"
_SRC = "server/core/src/"
AUTHORITY = _SRC + "service_minter_authority.cpp"
AUTH_ROUTES = _SRC + "auth_routes.cpp"
GATES = _SRC + "authz_gates.cpp"
SERVER = _SRC + "server.cpp"
MODEL = _SRC + "authz_model.hpp"
EAV = _SRC + "engine_aware_visibility.hpp"
FACTS = _SRC + "exec_visible_facts.cpp"
DEFINED_ONCE = {"minter_account_state": AUTHORITY, "service_minter_check": AUTHORITY,
                "sso_minter_state": AUTHORITY, "gather_exec_visible": FACTS}


def _tighten(text: str) -> str:
    """Drop the spaces around punctuation, so wrapping and alignment cannot break a pin."""
    return re.sub(r" ?([^\w \"']) ?", r"\1", text).strip()


@functools.lru_cache(maxsize=None)
def canon(src: str) -> str:
    """Comment-free text, string contents blanked, whitespace normalised."""
    return _tighten(lexh.code_only(src))


@functools.lru_cache(maxsize=None)
def canon_strings(src: str) -> str:
    """As `canon` with string contents kept (for the principal-prefix literals)."""
    return _tighten(re.sub(r"\s+", " ", lexh.live_text(src)))


def _close(text: str, open_idx: int) -> int:
    depth = 0
    for i in range(open_idx, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return -1


def _depth(text: str, idx: int) -> int:
    return text.count("{", 0, idx) - text.count("}", 0, idx)


class Gate:
    def __init__(self, sources: dict[str, str]):
        self.sources = sources
        self.out: list[tuple[str, str]] = []
        self.seen: set[str] = set()  # every id evaluated; the self-test must turn each one red

    def fail(self, rid: str, why: str) -> None:
        self.out.append((rid, f"{rid}: {why}"))

    def need(self, rid: str, ok: bool, why: str) -> None:
        self.seen.add(rid)
        if not ok:
            self.fail(rid, why)

    def body(self, rid: str, rel: str, header: str, strings: bool = False) -> str | None:
        """The brace body of the ONE function whose header starts with `header`. A renamed, moved or
        duplicated function is a failure (`rid`), never a vacuous pass."""
        self.seen.add(rid)
        src = self.sources.get(rel)
        if src is None:
            self.fail(rid, f"{rel} is missing")
            return None
        text = canon_strings(src) if strings else canon(src)
        h = canon_strings(header) if strings else canon(header)
        if text.count(h) != 1:
            self.fail(rid, f"{rel}: expected exactly one `{header}`, found {text.count(h)}")
            return None
        start = text.find("{", text.find(h))
        end = _close(text, start) if start >= 0 else -1
        if end < 0:
            self.fail(rid, f"{rel}: no brace body after `{header}`")
            return None
        return text[start + 1:end]

    def block(self, rid: str, body: str, opener: str, containing: str = "") -> str | None:
        """The body of the ONE block that `opener` (ending in `{`) starts at the function's own brace
        depth, and that mentions `containing`."""
        self.seen.add(rid)
        o = canon(opener)
        found = []
        i = body.find(o)
        while i >= 0:
            start = i + len(o) - 1
            inner = body[start + 1:_close(body, start)]
            if _depth(body, i) == 0 and canon(containing) in inner:
                found.append(inner)
            i = body.find(o, i + 1)
        if len(found) != 1:
            self.fail(rid, f"expected exactly one `{opener}` block at function depth, found {len(found)}")
            return None
        return found[0]

    def has(self, rid: str, hay: str, snippet: str, why: str) -> None:
        self.need(rid, canon(snippet) in hay, why)

    def starts(self, rid: str, hay: str, snippet: str, why: str) -> None:
        self.need(rid, hay.startswith(canon(snippet)), why)

    def ends(self, rid: str, hay: str, snippet: str, why: str) -> None:
        self.need(rid, hay.endswith(canon(snippet)), why)

    def count(self, rid: str, hay: str, snippet: str, want: int, why: str) -> None:
        got = hay.count(canon(snippet))
        self.need(rid, got == want, f"expected {want} of `{snippet}`, found {got}: {why}")

    def ordered(self, rid: str, hay: str, snippets: list[str], why: str) -> None:
        self.seen.add(rid)
        pos = 0
        for s in snippets:
            i = hay.find(canon(s), pos)
            if i < 0:
                self.fail(rid, f"`{s}` missing or out of order: {why}")
                return
            pos = i + len(canon(s))

    # -- the decision file ---------------------------------------------------------------------

    def definitions(self) -> None:
        for name, home in DEFINED_ONCE.items():
            pat = re.compile(r"\b" + name + r"\([^;{}()]*\)(?:const|noexcept)*\{")
            sites = []
            for rel, src in sorted(self.sources.items()):
                if name in src:
                    sites += [rel] * len(pat.findall(canon(src)))
            self.need(f"one-definition-{name}", sites == [home],
                      f"`{name}` must be defined exactly once, in {home}; found {sites}")

    def account_state(self) -> None:
        hdr = "MinterAccountState minter_account_state("
        lit = self.body("account-state-body", AUTHORITY, hdr, strings=True)
        if lit is not None:
            for rid, snippet, why in (
                ("account-state-engine",
                 'if(minter.empty()||minter.starts_with("engine:"))return MinterAccountState::Inactive;',
                 "an empty or engine: minter must be Inactive"),
                ("account-state-sso",
                 'if(minter.starts_with("oidc:")||minter.starts_with("saml:"))'
                 "return sso_minter_state(auth_mgr,scim,minter);",
                 "an SSO minter must be decided by sso_minter_state"),
            ):
                # String-kept text on both sides: the prefixes are the pin.
                self.need(rid, _tighten(snippet) in lit, why)
        b = self.body("account-state-body", AUTHORITY, hdr)
        if b is None:
            return
        self.has("account-state-local-read", b,
                 "const auto role = auth_mgr.get_user_role(minter); if (role) "
                 "return MinterAccountState::Active;",
                 "a local minter is Active only when the active-accounts read returns a role")
        self.ends("account-state-local-error", b,
                  "return role.error() == auth::AuthManager::GetUserRoleError::NotFound "
                  "? MinterAccountState::Inactive : MinterAccountState::Unavailable;",
                  "no account is Inactive, a failed read is Unavailable, neither is Active")
        self.count("account-state-one-active", b, "MinterAccountState::Active", 1,
                   "there is exactly one way to be Active here")

    def sso_state(self) -> None:
        b = self.body("sso-body", AUTHORITY, "MinterAccountState sso_minter_state(")
        if b is None:
            return
        self.starts("sso-uses-issuance-gate", b, "switch (decide_issuance(scim, minter)) {",
                    "an SSO minter must be decided by the token-issuance gate's decide_issuance")
        # kAdmit is not a bare mapping: an identity the SCIM rule admits must also have an
        # active account row (owner ruling 2026-12-22), read through the principal-aware lookup.
        for rid, snippet, why in (
            ("sso-admit-no-store",
             "case IssuanceVerdict::kAdmit: { if (!auth_mgr.has_auth_db()) "
             "return MinterAccountState::Active;",
             "a manager with no account store keeps the SCIM answer (Active)"),
            ("sso-admit-unstorable-scim-only",
             "if (!auth_mgr.has_auth_db()) return MinterAccountState::Active; "
             "if (!is_valid_principal(minter)) return MinterAccountState::Active;",
             "an id the account store can never hold has no row and keeps the SCIM answer"),
            ("sso-admit-row-active",
             "const auto role = auth_mgr.get_user_role(minter); if (role) "
             "return MinterAccountState::Active;",
             "an admitted SSO identity is Active only when its account row is"),
            ("sso-admit-row-gone",
             "if (role.error() == auth::AuthManager::GetUserRoleError::NotFound) "
             "return MinterAccountState::Inactive;",
             "a deactivated or missing account row must be Inactive"),
            ("sso-admit-row-unreadable",
             "warn_account_unreadable(minter); return MinterAccountState::Unavailable; }",
             "an unreadable account row must be Unavailable, never Active"),
        ):
            self.has(rid, b, snippet, why)
        for rid, case, state in (("sso-map-refused", "kRefused", "Inactive"),
                                 ("sso-map-unavailable", "kUnavailable", "Unavailable")):
            log = "warn_link_unreadable(minter); " if case == "kUnavailable" else ""
            self.has(rid, b,
                     f"case IssuanceVerdict::{case}: {log}return MinterAccountState::{state};",
                     f"{case} must map to {state}")
        self.ends("sso-map-fallthrough", b, "} return MinterAccountState::Inactive;",
                  "an out-of-range verdict must refuse")
        src = canon(self.sources[AUTHORITY])
        second = re.findall(r"linked_resource_active|verdict_for_link_state|\bscim(?:->|\.)", src)
        self.need("no-second-scim-rule", not second,
                  f"the decision file must not read SCIM itself (found {second}); extend "
                  "decide_issuance, or update this gate with the reviewed change that splits it")

    def minter_check(self) -> None:
        b = self.body("check-body", AUTHORITY, "MinterResult service_minter_check(")
        if b is None:
            return
        self.ordered("check-account-first", b, [
            "const MinterAccountState account = minter_account_state(auth_mgr, scim, minter);",
            'if (account == MinterAccountState::Unavailable) return {MinterVerdict::Degraded, "account",',
            "if (account != MinterAccountState::Active) return {MinterVerdict::DenyInactive,",
            "rbac.check_scoped_permission_checked(minter, securable, operation, agent_id, mgmt)",
            "rbac.check_permission_checked(minter, securable, operation)",
        ], "the account state is decided first, then the minter's own grant")
        self.count("check-no-early-grant-read", b, "rbac.check_", 2,
                   "exactly the scoped and the fleet-wide grant read, both after the account state")
        self.has("check-admit-needs-grant", b, "if (*granted) return {MinterVerdict::Admit,",
                 "Admit must follow a granted read")
        self.count("check-one-admit", b, "MinterVerdict::Admit", 1, "there is exactly one Admit")

    # -- admit gates ----------------------------------------------------------------------------

    def g1(self) -> None:
        b = self.body("g1-body", AUTH_ROUTES,
                      "ScopedGateOutcome AuthRoutes::require_scoped_permission_outcome(")
        if b is None:
            return
        opener = "if (!session->token_scope_service.empty()) {"
        svc = self.block("g1-service-branch", b, opener)
        if svc is None:
            return
        self.has("g1-minter-call", svc,
                 "const auto minter = authz::service_minter_check(auth_mgr_, scim_store_, "
                 "*rbac_store_, mgmt_group_store_, session->username, securable_type, operation, "
                 "agent_id);",
                 "the per-device gate must ask the minter check for this agent")
        self.ends("g1-refusal-then-admit", svc,
                  "agent_id); if (minter.verdict != authz::MinterVerdict::Admit) { "
                  'refuse_service_minter(req, res, "", "", agent_id, perm, minter, '
                  "authz::MinterRefusalForm::kGate, session->api_token_id); "
                  "return minter.verdict == authz::MinterVerdict::Degraded "
                  "? ScopedGateOutcome::Unavailable : ScopedGateOutcome::Denied; } "
                  "return ScopedGateOutcome::Admitted;",
                  "the service branch must end: minter check, refusal of every verdict but Admit, admit")
        self.ordered("g1-after-tag-match", svc, [
            "if (agent_service != session->token_scope_service) {", "authz::service_minter_check(",
        ], "the minter check runs after the service-tag match")
        self.count("g1-one-admit", svc, "ScopedGateOutcome::Admitted", 1,
                   "no other admit in the service branch")
        before = b[:b.find("{" + svc + "}")]
        self.count("g1-earlier-admits", before, "ScopedGateOutcome::Admitted", 2,
                   "only the elevated and engine admits precede the service branch")
        self.has("g1-earlier-elevated", before,
                 "if (auth::is_elevated(*session) && session->token_scope_service.empty()) "
                 "return ScopedGateOutcome::Admitted;",
                 "the elevated admit must exclude a service-scoped session")
        self.has("g1-earlier-engine", before,
                 "if (!session->token_scope_service.empty() && "
                 "!service_scope_admits(securable_type, operation)) {",
                 "the engine admit must stay behind its service-scope refusal")

    def g2(self) -> None:
        b = self.body("g2-body", GATES, "AuthRoutes::require_fleet_read(")
        if b is None:
            return
        opener = "if (!session->token_scope_service.empty()) {"
        svc = self.block("g2-service-branch", b, opener, containing="authz::service_ceiling_check(")
        if svc is None:
            return
        call = ("const auto account = authz::minter_account_state(auth_mgr_, scim_store_, "
                "session->username);")
        self.has("g2-account-call", svc, call, "the fleet-read gate must ask the minter's account state")
        i = svc.find(canon(call))
        self.need("g2-account-unconditional", i < 0 or _depth(svc, i) == 0,
                  "the account read must run for every service-scoped request, not under another if")
        refusal = self.block("g2-refusal", svc, "if (account != authz::MinterAccountState::Active) {")
        if refusal is not None:
            self.has("g2-refusal-responds", refusal, "refuse_service_minter(",
                     "the refusal must write the response")
            self.has("g2-refusal-names-token", refusal,
                     "authz::MinterRefusalForm::kGate, session->api_token_id);",
                     "the fleet-read refusal must pass the refused token's id, not a username or an empty string")
            self.ends("g2-refusal-returns", refusal,
                      "return std::unexpected(unavailable ? authz::GateFailure::Degraded "
                      ": authz::GateFailure::Forbidden);",
                      "every state but Active must leave the gate unadmitted")
        self.count("g2-no-admit-in-branch", svc, "admit_fleet_read(", 0,
                   "nothing admits from inside the service branch")
        self.ordered("g2-order", b, [
            "authz::service_ceiling_check(", "authz::minter_account_state(", "authorize_list_read(",
        ], "ceiling, then the account state, then the minter's grants")
        before = b[:b.find("{" + svc + "}")]
        self.count("g2-earlier-admits", before, "admit_fleet_read(", 2,
                   "only the elevated and engine admits precede the service branch")
        self.has("g2-earlier-elevated", before,
                 "if (auth::is_elevated(*session) && session->token_scope_service.empty()) "
                 "return admit_fleet_read(",
                 "the elevated admit must exclude a service-scoped session")
        self.ordered("g2-earlier-engine", before, [
            "if (session->is_engine()) {", "if (!session->token_scope_service.empty()) {",
            "refuse_service_scoped_unrestricted(", "return std::unexpected(",
            "return admit_fleet_read(",
        ], "the engine admit must stay behind its service-scope refusal")

    def g3(self) -> None:
        b = self.body("g3-body", AUTH_ROUTES, "bool AuthRoutes::require_permission_impl(")
        if b is None:
            return
        svc = self.block("g3-service-branch", b, "if (!session->token_scope_service.empty()) {")
        if svc is None:
            return
        self.ends("g3-minter-check", svc,
                  "const auto minter = authz::service_minter_check(auth_mgr_, scim_store_, "
                  "*rbac_store_, mgmt_group_store_, session->username, securable_type, operation, "
                  '""); if (minter.verdict != authz::MinterVerdict::Admit) { '
                  'refuse_service_minter(req, res, "", "", "", perm, minter, '
                  "authz::MinterRefusalForm::kAllowList, session->api_token_id); return false; } return true;",
                  "the allow-list branch must end: fleet-wide minter check, refusal, admit")
        self.count("g3-one-admit", svc, "return true;", 1, "no other admit in the service branch")

    # -- dispatch reach -------------------------------------------------------------------------

    def d1(self) -> None:
        b = self.body("d1-body", EAV, "bool dispatch_permission_for_caller(")
        if b is not None:
            self.ends("d1-minter-grant", b,
                      "return dispatch_permission(rbac, principal, securable, op);",
                      "the chokepoint's per-pair check must still end in the minter's own grant")

    def compose(self) -> None:
        b = self.body("d2-compose-body", MODEL,
                      "VisibleSet compose_exec_visible(const ExecVisibleFacts& f)")
        if b is None:
            return
        self.starts("d2-compose-service-first", b, "if (f.service_scoped) {",
                    "the service branch must be decided first")
        svc = self.block("d2-compose-service-first", b, "if (f.service_scoped) {")
        if svc is None:
            return
        self.starts("d2-compose-minter-active", svc,
                    "if (!f.minter_active.value_or(false) || f.legacy_open) "
                    "return std::unordered_set<std::string>{};",
                    "an account not known active, or legacy-open RBAC, must reach nothing")
        self.has("d2-compose-minter-set", svc,
                 "const VisibleSet minter = f.global_grant ? VisibleSet{} : "
                 "VisibleSet{f.scoped_visible.value_or(std::unordered_set<std::string>{})};",
                 "the minter's reach is TOP only on a global grant, else its scoped set (absent = empty)")
        self.ends("d2-compose-meet", svc, "return meet(tagged, minter);",
                  "the service set must be the tagged set met with the minter's reach")
        self.count("d2-compose-two-returns", svc, "return", 2, "deny-all or the meet, nothing else")

    def forwarders(self) -> None:
        for rid, header, stmt, why in (
                ("d2-derive-forwards",
                 "VisibleSet derive_exec_visible(const auth::Session& sess)",
                 "return yuzu::server::authz::gather_exec_visible(sess, exec_visible_sources());",
                 "derive_exec_visible must be the tested gathering over the production sources"),
                ("d2-sources", "ExecVisibleSources exec_visible_sources()",
                 "return {.auth_mgr = auth_mgr_, "
                 ".scim = scim_store_if_enabled(), "
                 ".rbac = rbac_store_.get(), .mgmt = mgmt_group_store_.get(), "
                 ".tags = tag_store_.get(), .metrics = &metrics_};",
                 "the gathering must get the production stores, SCIM only when enabled"),
                ("d3-probe-forwards",
                 "bool exec_visible_reads_available(const auth::Session& sess)",
                 "return yuzu::server::authz::exec_visible_reads_available("
                 "sess, exec_visible_sources());",
                 "the probe must be the tested one over the same sources")):
            b = self.body(rid, SERVER, header)
            if b is not None:
                self.need(rid, b == canon(stmt), why)

    def session_caller(self) -> None:
        b = self.body("d2-session-caller", SERVER,
                      "DispatchCaller derive_dispatch_caller(const auth::Session& sess)")
        if b is not None:
            self.has("d2-session-caller", b, ".exec_visible = derive_exec_visible(sess),",
                     "a session-derived dispatch caller must take the minter-bounded visible set")

    def gathering(self) -> None:
        hdr = ("VisibleSet gather_exec_visible(const auth::Session& sess, "
               "const ExecVisibleSources& src, bool* read_failed)")
        b = self.body("d2-gather-body", FACTS, hdr)
        lit = self.body("d2-gather-body", FACTS, hdr, strings=True)
        if b is not None and lit is not None:
            for fact in ("service_scoped", "service_tagged", "minter_active", "global_grant",
                         "scoped_visible"):
                self.count(f"d2-gather-one-write-{fact}", b, f"facts.{fact} =", 1,
                           f"one writer of the {fact} fact")
            self.ends("d2-gather-composes", b, "return compose_exec_visible(facts);",
                      "the answer is the composer's")
            self.need("d2-gather-one-return", len(re.findall(r"\breturn\b", b)) == 1,
                      "gather_exec_visible returns once, through the composer")
            # String-kept text on both sides: the permission pair is the pin.
            for rid, snippet in (
                    ("d2-gather-global-pair",
                     'src.rbac->check_permission_checked(sess.username, "Execution", "Execute"))'),
                    ("d2-gather-scoped-pair",
                     'src.rbac->visible_agents_for_permission(sess.username, "Execution", '
                     '"Execute",')):
                self.need(rid, _tighten(snippet) in lit, "the minter must be asked Execution:Execute")
        lit = self.body("d3-gather-body", FACTS,
                        "bool exec_visible_reads_available(const auth::Session& sess, "
                        "const ExecVisibleSources& src)", strings=True)
        if lit is not None:
            for rid, snippet in (
                    ("d3-global-pair",
                     'src.rbac->check_permission_checked(sess.username, "Execution", "Execute");'),
                    ("d3-scoped-pair",
                     '->visible_agents_for_permission(sess.username, "Execution", "Execute", '
                     "src.mgmt)")):
                self.need(rid, _tighten(snippet) in lit, "the probe must ask Execution:Execute")

    def scim_wiring(self) -> None:
        src = self.sources.get(SERVER, "")
        text = canon(src)
        stmt = "auth_routes_->set_scim_store(scim_store_if_enabled());"
        self.has("scim-store-gated", text, stmt,
                 "AuthRoutes (the gates' SCIM store) must get the SCIM-if-enabled store")
        self.count("scim-enabled-one-expression", text,
                   "cfg_.scim_enable ? scim_store_.get() : nullptr", 1,
                   "the null-when-SCIM-is-off decision is made in one helper, never at a site")
        self.has("scim-enabled-helper", text,
                 "ScimStore* scim_store_if_enabled() const { "
                 "return cfg_.scim_enable ? scim_store_.get() : nullptr; }",
                 "the one expression must live in the scim_store_if_enabled helper")
        self.count("scim-store-one-writer", text, "auth_routes_->set_scim_store(", 1,
                   "one place wires it")

    def stream_keys(self) -> None:
        """The held-open stream surfaces a service-scoped token reaches key on `budget_principal`
        (its own allowance plus the creating account's ceiling), not on the minting username."""
        for rid, rel, want in (("stream-key-rest", _SRC + "rest_api_v1.cpp", 4),
                               ("stream-key-mcp", _SRC + "mcp_server.cpp", 2),
                               ("stream-key-dashboard", _SRC + "workflow_routes.cpp", 1)):
            if rel not in self.sources:
                self.fail(rid, f"{rel} is missing")
                continue
            self.count(rid, canon(self.sources[rel]), "stream_attach::budget_principal(", want,
                       "the /api/v1/events stream, the dashboard execution stream and every "
                       "live read must lease under budget_principal")


def evaluate(sources: dict[str, str]) -> Gate:
    """Run every check over {repo-relative path: text}."""
    g = Gate(sources)
    for check in (g.definitions, g.account_state, g.sso_state, g.minter_check, g.g1, g.g2, g.g3,
                  g.d1, g.compose, g.forwarders, g.session_caller, g.gathering,
                  g.scim_wiring, g.stream_keys):
        check()
    return g


def problems(sources: dict[str, str]) -> list[tuple[str, str]]:
    """(id, message) per violated requirement; [] when clean."""
    return evaluate(sources).out


def load_sources(root: pathlib.Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for p in sorted((root / "server").rglob("*")):
        if p.suffix in (".cpp", ".hpp", ".h", ".cc") and p.is_file():
            out[p.relative_to(root).as_posix()] = p.read_text(encoding="utf-8", errors="replace")
    return out


def main(argv: list[str]) -> int:
    root = pathlib.Path(argv[1]).resolve() if len(argv) > 1 else ROOT
    sources = load_sources(root)
    if not sources:
        print(f"::error::{TAG}: no server sources under {root}", file=sys.stderr)
        return 1
    found = problems(sources)
    for _rid, msg in found:
        print(f"::error::{TAG}: {msg} (a service-scoped token must stay bounded by its minting "
              "account; if the code was legitimately restructured, update this gate and its "
              "self-test in the same reviewed change)", file=sys.stderr)
    if found:
        return 1
    print(f"OK: {TAG}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
