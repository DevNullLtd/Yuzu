#!/usr/bin/env python3
"""SSO administrator token authority tripwire (#5182): one place decides that an API token acts as
its owner's administrator, and it is wired from one setting.

BEST-EFFORT LEXICAL, NOT A CONTROL-FLOW PROOF. It reads the non-test C++ under server/core/src
after comments and string-literal contents are blanked. The behaviour is pinned by
test_token_admin_authority.cpp; this backstops the shapes a behaviour test cannot see, such as a
second call site that nothing drives.

CHECK 1 (one owner read). Outside the RBAC store and its query owner, the only member call of
  `sso_principal_admin_authority(` is in `AuthRoutes::synthesize_token_session`.
CHECK 2 (one token row read). Outside the token store, the only member call of
  `token_row_authoritative(` is in the same function, after the owner read, and its argument is
  `api_token.token_id` (the row of the session being built, never another credential's).
CHECK 3 (no borrowed authority). That function names none of `is_rbac_administrator`,
  `is_elevated`, `effective_role`, and handles the service-scoped token before either read.
CHECK 4 (one predicate). `token_admin_eligibility(` is called exactly once in auth_routes.cpp (a
  lambda, used for the cached token and for the row just read), three times in api_token_store.cpp (the
  requested token, the calling bearer and a rotation successor), and nowhere else outside its header.
CHECK 5 (one setting, asserted). server.cpp passes
  `make_token_admin_policy(cfg_.sso_admin_token_max_lifetime_days)` to the token store and
  asserts `sso_admin_token_policy_wired()` in run() before the web server starts; main.cpp calls
  `token_authority_options_error(` once; auth_routes.cpp
  builds its policy from the same field.

LIMITS: a call through an alias, a pointer to member or a macro, and any control-flow path that
reaches a pinned call with a wrong value are NOT detected.

Stdlib only. Exit 0 = pass. `--selftest` mutates the sources in memory and requires every mutation
to fail the matching check.

Usage: python3 -I tests/test_token_admin_authority_tripwire.py [--selftest]
"""
from __future__ import annotations

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cpp_lex_helper as lex  # noqa: E402

REPO_ROOT = os.path.dirname(HERE)
SRC = "server/core/src/"
AUTH_ROUTES_CPP = SRC + "auth_routes.cpp"
STORE_CPP = SRC + "api_token_store.cpp"
SERVER_CPP = SRC + "server.cpp"
MAIN_CPP = SRC + "main.cpp"
ELIGIBILITY_HPP = SRC + "token_admin_eligibility.hpp"
_EXTS = (".cpp", ".hpp", ".h", ".cc")

OWNER_READ_HOMES = {SRC + n for n in ("rbac_store.cpp", "rbac_store.hpp",
                                      "rbac_admin_authority_owner.cpp",
                                      "rbac_admin_authority_owner.hpp")}
ROW_READ_HOMES = {STORE_CPP, SRC + "api_token_store.hpp"}
ELIGIBILITY_CALLS = {AUTH_ROUTES_CPP: 1, STORE_CPP: 3}
POLICY_FIELD = r"make_token_admin_policy\s*\(\s*cfg_\s*\.\s*sso_admin_token_max_lifetime_days\s*\)"


def _src_files() -> list[str]:
    out = []
    for dirpath, _dirs, files in os.walk(os.path.join(REPO_ROOT, SRC)):
        for f in files:
            if f.endswith(_EXTS):
                out.append(os.path.relpath(os.path.join(dirpath, f), REPO_ROOT).replace(os.sep, "/"))
    return sorted(out)


def _read_disk(rel: str) -> str:
    with open(os.path.join(REPO_ROOT, rel), encoding="utf-8", errors="replace") as fh:
        return fh.read()


def _body_span(code: str, header: str) -> tuple[int, int] | None:
    """Span of the brace-balanced body following `header` (a regex for the definition head)."""
    m = re.search(header, code)
    if not m:
        return None
    i = code.find("{", m.end())
    if i < 0:
        return None
    depth = 0
    for j in range(i, len(code)):
        if code[j] == "{":
            depth += 1
        elif code[j] == "}":
            depth -= 1
            if depth == 0:
                return i, j + 1
    return None


def check(code: dict[str, str]) -> list[str]:
    """`code` maps a repo-relative path to its source with comments and strings blanked."""
    fails: list[str] = []
    ar = code.get(AUTH_ROUTES_CPP, "")
    span = _body_span(ar, r"AuthRoutes::synthesize_token_session\s*\(")
    if span is None:
        return ["CHECK 1: could not find AuthRoutes::synthesize_token_session"]
    body = ar[span[0]:span[1]]

    # CHECK 1 and 2
    positions = {}
    for tag, name, homes in (("CHECK 1", "sso_principal_admin_authority", OWNER_READ_HOMES),
                             ("CHECK 2", "token_row_authoritative", ROW_READ_HOMES)):
        call = re.compile(r"(?:->|\.)\s*" + name + r"\s*\(")
        sites = [(rel, m.start()) for rel, c in code.items() if rel not in homes
                 for m in call.finditer(c)]
        if len(sites) != 1 or sites[0][0] != AUTH_ROUTES_CPP or not span[0] <= sites[0][1] < span[1]:
            fails.append(f"{tag}: {name}( must be called exactly once outside its store, inside "
                         f"synthesize_token_session; found {[s[0] for s in sites]}")
        else:
            positions[name] = sites[0][1]
    if len(positions) == 2:
        if positions["sso_principal_admin_authority"] > positions["token_row_authoritative"]:
            fails.append("CHECK 2: the token row read must follow the owner read")
        if not re.search(r"token_row_authoritative\s*\(\s*api_token\s*\.\s*token_id\s*\)", body):
            fails.append("CHECK 2: token_row_authoritative( must read api_token.token_id")

    # CHECK 3
    for name in ("is_rbac_administrator", "is_elevated", "effective_role"):
        if re.search(r"\b" + name + r"\b", body):
            fails.append(f"CHECK 3: synthesize_token_session must not name {name}")
    scoped = re.search(r"\btoken_scope_service\b", body)
    first_read = min((p - span[0] for p in positions.values()), default=len(body))
    if not scoped or scoped.start() > first_read:
        fails.append("CHECK 3: the service-scoped token must be handled before the added reads")

    # CHECK 4
    for rel, c in code.items():
        if rel == ELIGIBILITY_HPP:
            continue
        n = len(re.findall(r"\btoken_admin_eligibility\s*\(", c))
        if n != ELIGIBILITY_CALLS.get(rel, 0):
            fails.append(f"CHECK 4: {rel} calls token_admin_eligibility( {n} time(s), expected "
                         f"{ELIGIBILITY_CALLS.get(rel, 0)}")

    # CHECK 5
    srv = code.get(SERVER_CPP, "")
    if (len(re.findall(r"\bset_sso_admin_token_policy\s*\(", srv)) != 1
            or not re.search(r"set_sso_admin_token_policy\s*\(\s*" + POLICY_FIELD, srv)):
        fails.append("CHECK 5: server.cpp must call set_sso_admin_token_policy( exactly once, from "
                     "cfg_.sso_admin_token_max_lifetime_days")
    run = _body_span(srv, r"\bvoid\s+run\s*\(\s*\)\s*override\b")
    run_body = srv[run[0]:run[1]] if run else ""
    wired = run_body.find("sso_admin_token_policy_wired(")
    serve = run_body.find("start_web_server(")
    if wired < 0 or serve < 0 or wired > serve:
        fails.append("CHECK 5: run() must assert sso_admin_token_policy_wired() before "
                     "start_web_server(")
    if len(re.findall(r"\btoken_authority_options_error\s*\(", code.get(MAIN_CPP, ""))) != 1:
        fails.append("CHECK 5: main.cpp must call token_authority_options_error( exactly once")
    if not re.search(POLICY_FIELD, body):
        fails.append("CHECK 5: synthesize_token_session must build its policy from "
                     "cfg_.sso_admin_token_max_lifetime_days")
    return fails


def _selftest(code: dict[str, str]) -> list[str]:
    problems = [f"baseline fails: {f}" for f in check(code)]
    owner = "sso_principal_admin_authority("
    mutations = [
        ("a second owner read", SERVER_CPP, lambda s: s + "\nvoid x(){ r->" + owner + "a); }\n",
         "CHECK 1"),
        ("the owner read removed", AUTH_ROUTES_CPP,
         lambda s: s.replace("->" + owner, "->removed(", 1), "CHECK 1"),
        ("a second token row read", SERVER_CPP,
         lambda s: s + "\nvoid x(){ t->token_row_authoritative(a); }\n", "CHECK 2"),
        ("the row read takes another id", AUTH_ROUTES_CPP,
         lambda s: s.replace("token_row_authoritative(api_token.token_id)",
                             "token_row_authoritative(other_id)", 1), "CHECK 2"),
        ("elevation consulted", AUTH_ROUTES_CPP,
         lambda s: s.replace("synth.role = auth::Role::admin;",
                             "synth.role = auth::effective_role(synth);", 1), "CHECK 3"),
        ("a third eligibility call", AUTH_ROUTES_CPP,
         lambda s: s + "\nvoid x(){ token_admin_eligibility(a); }\n", "CHECK 4"),
        ("the bearer half of the create refusal removed", STORE_CPP,
         lambda s: s.replace("token_admin_eligibility(caller_row", "removed(caller_row", 1),
         "CHECK 4"),
        ("the setter fed from a constant", SERVER_CPP,
         lambda s: s.replace("make_token_admin_policy(cfg_.sso_admin_token_max_lifetime_days)",
                             "make_token_admin_policy(90)", 1), "CHECK 5"),
        ("the boot assertion removed", SERVER_CPP,
         lambda s: s.replace("sso_admin_token_policy_wired()", "true", 1), "CHECK 5"),
        ("the boot option check removed", MAIN_CPP,
         lambda s: s.replace("token_authority_options_error(", "removed(", 1), "CHECK 5"),
        ("the row read before the owner read", AUTH_ROUTES_CPP,
         lambda s: s.replace("->sso_principal_admin_authority(", "->removed(", 1).replace(
             "synth.role = auth::Role::admin;",
             "rbac_store_->sso_principal_admin_authority();", 1), "CHECK 2"),
        ("the synthesis policy fed from a constant", AUTH_ROUTES_CPP,
         lambda s: s.replace("make_token_admin_policy(cfg_.sso_admin_token_max_lifetime_days)",
                             "make_token_admin_policy(90)", 1), "CHECK 5"),
    ]
    for name, rel, mutate, want in mutations:
        mutated = dict(code)
        mutated[rel] = mutate(code[rel])
        if mutated[rel] == code[rel]:
            problems.append(f"mutation '{name}' did not change {rel}")
        elif not any(f.startswith(want) for f in check(mutated)):
            problems.append(f"mutation '{name}' was not caught by {want}")
    return problems


def main(argv: list[str]) -> int:
    code = {rel: lex.code_only(_read_disk(rel)) for rel in _src_files()}
    fails = _selftest(code) if "--selftest" in argv else check(code)
    for f in fails:
        print(f, file=sys.stderr)
    if not fails:
        print("token admin authority tripwire: OK")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
