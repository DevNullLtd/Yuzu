#!/usr/bin/env python3
"""Token issuance hardening tripwire: production API-token issuance goes through the checked,
caller-aware store entry points, and the pre-lock gate is wired.

BEST-EFFORT LEXICAL, NOT A CONTROL-FLOW PROOF. It reads the non-test C++ under server/core/src
after comments and string-literal contents are blanked, and pins the shapes this change introduced.
It backstops what the types cannot: `ApiTokenStore::create_token` / `rotate_token` (the unchecked,
interactive-caller forms kept for the engine arm and for tests) must not creep back onto a
production route, and an unwired issuance gate is invisible at the HTTP surface (the store admits
when the gate is unset), so the wiring is pinned here and asserted at boot by server.cpp.

CHECK 1 (no unchecked issuance on a route). Every member call `X->create_token(` / `X.create_token(`
  / `X->rotate_token(` under server/core/src is a frozen (file, receiver) entry with a count: the two
  engine mints (rest_api_v1.cpp, mcp_server.cpp, deliberately NOT covered, marked with a comment),
  and the three callers of unrelated stores (AuthDB enrolment tokens, DeviceTokenStore). A new
  route calling `create_token` / `rotate_token` on the ApiTokenStore fails until reviewed.
CHECK 2 (checked entry points). Every call of `create_token_for(` / `rotate_token_for(` outside
  api_token_store.{hpp,cpp} has `IssuanceCaller::from_session_fields(` as its first argument, and the
  exact (file, callee) set is frozen. `IssuanceCaller::interactive(` / `::bearer(` are named only
  in api_token_store.cpp, token_issuance_caller.hpp and (as a comment-free code token) nowhere
  else: a route never constructs a caller by hand.
CHECK 3 (gate wiring). server.cpp calls `set_issuance_gate(` exactly once, with a body that calls
  `decide_issuance(` and hands it `scim_store_if_enabled()`, whose one body returns a null store
  when SCIM is disabled (`cfg_.scim_enable ? ... : nullptr`); asserts `issuance_gate_wired()` exactly once, inside `run()` and BEFORE its
  `start_web_server(` call (the serve point: an assertion beside the wiring would be deleted with
  it); api_token_store.cpp calls `run_issuance_gate(` from both `create_token_impl` and
  `rotate_token_impl`.
CHECK 4 (the recheck is under the lock). In `create_token_impl` and `rotate_token_impl` the
  `lock_principal_read_committed(` call (the pin-and-lock helper) precedes the first
  `recheck_bearer_caller(` call, which precedes the INSERT.
CHECK 7 (every principal lock goes through the pin). In api_token_store.cpp the only principal
  lock is `kPrincipalLockSql`, the 64-bit `pg_advisory_xact_lock(hashtextextended('api_token_store:
  principal:' || $1, 0))`, executed only inside `lock_principal_read_committed`, which runs
  `pin_read_committed(` (`SET TRANSACTION ISOLATION LEVEL READ COMMITTED`) BEFORE the lock; the
  32-bit `hashtext(` form (a key two unrelated principals can share) fails here, as does a bare
  `pg_[try_]advisory_xact_lock(hashtext(` anywhere in the file, and the
  helper is called from at least 8 sites (mint, rotate, token and engine confirm, engine rotate,
  the pair resolution after a revoke, the sweep re-assert, `revoke_for_principal`), each as the
  FIRST statement of its transaction lambda: a bare lock, or a statement before the pin, at a
  database default of REPEATABLE READ or SERIALIZABLE takes its snapshot before it waits.
CHECK 6 (the counters reach /metrics). server.cpp describes each of the six issuance counters once
  and publishes each from its own accessor (`gauge("<name>").set(static_cast<double>(
  api_token_store_->issuance_<x>()))`), so a counter that is incremented in the store but never
  published, or published from a neighbour's accessor, fails here.
CHECK 5 (the session carries the token id). `synthesize_token_session` assigns `api_token_id` exactly
  twice (the human and the engine branch) from `api_token.token_id`.

LIMITS: a call through an alias, a pointer to member or a macro, a caller built in one function and
passed through another, and any control-flow path that reaches a pinned call with a wrong value are
NOT detected. The compensating controls are the store's behaviour tests and the routed-concern review.

Stdlib only. Exit 0 = pass. `--selftest` mutates the sources in memory and requires every mutation
to fail the matching check.

Usage: python3 -I tests/test_token_issuance_tripwire.py [--selftest]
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
STORE_CPP = SRC + "api_token_store.cpp"
STORE_HPP = SRC + "api_token_store.hpp"
CALLER_HPP = SRC + "token_issuance_caller.hpp"
SERVER_CPP = SRC + "server.cpp"
AUTH_ROUTES_CPP = SRC + "auth_routes.cpp"
_EXTS = (".cpp", ".hpp", ".h", ".cc")

# CHECK 1: (file, receiver) -> (callee, count). The reason is why the call is not a route issuing a
# credential for an authenticated session.
UNCHECKED_CALLS: dict[tuple[str, str], tuple[str, int, str]] = {
    (SRC + "rest_api_v1.cpp", "token_store->create_token("): (
        "create_token", 1, "engine credential mint (admin names the principal); NOT covered, marked"),
    (SRC + "rest_api_v1.cpp", "device_token_store->create_token("): (
        "create_token", 1, "DeviceTokenStore, a different store"),
    (SRC + "mcp_server.cpp", "engine_credential_store_->create_token("): (
        "create_token", 1, "engine credential mint; NOT covered, marked"),
    (SRC + "auth.cpp", "db.create_token("): ("create_token", 1, "AuthDB enrolment token"),
    (SRC + "main.cpp", "auth_db->create_token("): ("create_token", 1, "AuthDB enrolment token"),
}

# CHECK 2: (file, callee) -> count of calls.
CHECKED_CALLS: dict[tuple[str, str], int] = {
    (SRC + "rest_api_v1.cpp", "create_token_for"): 1,
    (SRC + "rest_api_v1.cpp", "rotate_token_for"): 1,
    (SRC + "mcp_server.cpp", "create_token_for"): 1,
    (SRC + "mcp_server.cpp", "rotate_token_for"): 1,
    (SRC + "settings_routes.cpp", "create_token_for"): 1,
}
CALLER_CONSTRUCTION_FILES = {STORE_CPP, CALLER_HPP}

# CHECK 6: metric name -> the ApiTokenStore accessor that must feed it.
ISSUANCE_COUNTERS: dict[str, str] = {
    "yuzu_server_token_issuance_caller_invalid_total": "issuance_caller_invalid",
    "yuzu_server_token_issuance_gate_refused_total": "issuance_gate_refused",
    "yuzu_server_token_issuance_gate_unavailable_total": "issuance_gate_unavailable",
    "yuzu_server_token_issuance_store_unavailable_total": "issuance_store_unavailable",
    "yuzu_server_token_issuance_bearer_lifetime_refused_total": "issuance_bearer_lifetime_refused",
    "yuzu_server_token_issuance_bearer_admin_ineligible_total": "issuance_bearer_admin_ineligible",
}


def _src_files(read) -> list[str]:
    out = []
    for dirpath, _dirs, files in os.walk(os.path.join(REPO_ROOT, SRC)):
        for f in files:
            if f.endswith(_EXTS):
                out.append(os.path.relpath(os.path.join(dirpath, f), REPO_ROOT).replace(os.sep, "/"))
    return sorted(out)


def _read_disk(rel: str) -> str:
    with open(os.path.join(REPO_ROOT, rel), encoding="utf-8", errors="replace") as fh:
        return fh.read()


def _function_body(code: str, header: str) -> str | None:
    """Text of the brace-balanced body following `header` (a regex matching the definition head)."""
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
                return code[i:j + 1]
    return None


def _first_arg_window(code: str, open_idx: int) -> str:
    """The call's argument list text up to the first top-level comma."""
    depth = 0
    out = []
    for ch in code[open_idx:]:
        if ch in "([{":
            depth += 1
            if depth == 1:
                continue
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                break
        elif ch == "," and depth == 1:
            break
        out.append(ch)
    return "".join(out)


def check(read=_read_disk, files=None) -> list[str]:
    fails: list[str] = []
    rels = files if files is not None else _src_files(read)
    code = {rel: lex.code_only(read(rel)) for rel in rels}
    # Comments removed, string contents KEPT (the lock and the INSERT live in SQL literals).
    live = {rel: re.sub(r"\s+", " ", lex.live_text(read(rel))) for rel in (STORE_CPP, SERVER_CPP) if rel in rels}

    # CHECK 1
    seen1: dict[tuple[str, str], int] = {}
    for rel, c in code.items():
        if rel in (STORE_CPP, STORE_HPP):
            continue
        for m in re.finditer(r"([A-Za-z_][A-Za-z0-9_]*)\s*(->|\.)\s*(create_token|rotate_token)\s*\(", c):
            key = (rel, f"{m.group(1)}{m.group(2)}{m.group(3)}(")
            seen1[key] = seen1.get(key, 0) + 1
    for key, n in seen1.items():
        if key not in UNCHECKED_CALLS:
            fails.append(f"CHECK 1: unreviewed unchecked issuance call {key[1]} in {key[0]} (x{n}); "
                         "use create_token_for / rotate_token_for with IssuanceCaller::from_session_fields")
        elif UNCHECKED_CALLS[key][1] != n:
            fails.append(f"CHECK 1: {key[0]} {key[1]} count {n} != frozen {UNCHECKED_CALLS[key][1]}")
    for key in UNCHECKED_CALLS:
        if key[0] in code and key not in seen1:
            fails.append(f"CHECK 1: stale frozen entry {key}")

    # CHECK 2
    seen2: dict[tuple[str, str], int] = {}
    for rel, c in code.items():
        if rel in (STORE_CPP, STORE_HPP):
            continue
        for m in re.finditer(r"\b(create_token_for|rotate_token_for)\s*\(", c):
            key = (rel, m.group(1))
            seen2[key] = seen2.get(key, 0) + 1
            first = _first_arg_window(c, m.end() - 1)
            if not re.search(r"IssuanceCaller\s*::\s*from_session_fields\s*\(", first):
                fails.append(f"CHECK 2: {rel} {m.group(1)}( first argument is not "
                             "IssuanceCaller::from_session_fields(...)")
        if rel not in CALLER_CONSTRUCTION_FILES:
            for m in re.finditer(r"IssuanceCaller\s*::\s*(interactive|bearer)\s*\(", c):
                fails.append(f"CHECK 2: {rel} constructs IssuanceCaller::{m.group(1)}( by hand")
    for key, n in seen2.items():
        if CHECKED_CALLS.get(key) != n:
            fails.append(f"CHECK 2: {key[0]} {key[1]} count {n} != frozen {CHECKED_CALLS.get(key)}")
    for key in CHECKED_CALLS:
        if key[0] in code and key not in seen2:
            fails.append(f"CHECK 2: stale frozen entry {key}")

    # CHECK 3
    srv = code.get(SERVER_CPP, "")
    if len(re.findall(r"\bset_issuance_gate\s*\(", srv)) != 1:
        fails.append("CHECK 3: server.cpp must call set_issuance_gate( exactly once")
    else:
        body = srv[srv.index("set_issuance_gate("):]
        if "decide_issuance(" not in body[:400]:
            fails.append("CHECK 3: the set_issuance_gate( body must call decide_issuance(")
        elif not re.search(r"decide_issuance\(\s*scim_store_if_enabled\(\)\s*,", body[:400]):
            fails.append("CHECK 3: the gate must pass decide_issuance( the SCIM-if-enabled store "
                         "(scim_store_if_enabled(), null when SCIM is disabled)")
        elif not re.search(r"scim_store_if_enabled\(\)\s*const\s*\{\s*return\s+cfg_\s*\.\s*scim_enable"
                           r"\s*\?\s*scim_store_\s*\.\s*get\(\)\s*:\s*nullptr\s*;", srv):
            fails.append("CHECK 3: scim_store_if_enabled() must return a null store when SCIM is "
                         "disabled (cfg_.scim_enable ? scim_store_.get() : nullptr)")
    if len(re.findall(r"\bissuance_gate_wired\s*\(", srv)) != 1:
        fails.append("CHECK 3: server.cpp must assert issuance_gate_wired() exactly once")
    else:
        run_body = _function_body(srv, r"\bvoid\s+run\s*\(\s*\)\s*override\b")
        if run_body is None:
            fails.append("CHECK 3: could not find ServerImpl::run() in server.cpp")
        else:
            wired = run_body.find("issuance_gate_wired(")
            serve = run_body.find("start_web_server(")
            if wired < 0:
                fails.append("CHECK 3: the issuance_gate_wired() assertion must sit inside run()")
            elif serve < 0 or wired > serve:
                fails.append("CHECK 3: the issuance_gate_wired() assertion must precede "
                             "start_web_server( in run()")
    store = live.get(STORE_CPP, "")
    for fn in ("create_token_impl", "rotate_token_impl"):
        body = _function_body(store, r"ApiTokenStore::" + fn + r"\s*\(")
        if body is None:
            fails.append(f"CHECK 3/4: could not find ApiTokenStore::{fn}")
            continue
        if not re.search(r"\brun_issuance_gate\s*\(", body):
            fails.append(f"CHECK 3: {fn} does not call run_issuance_gate(")
        lock = body.find("lock_principal_read_committed(")
        rech = body.find("recheck_bearer_caller(")
        ins = body.find("INSERT INTO api_token_store.api_tokens")
        gate = body.find("run_issuance_gate(")
        if min(lock, rech, ins, gate) < 0:
            fails.append(f"CHECK 4: {fn} lost the pinned lock, the recheck, the gate or the INSERT")
        elif not (gate < lock < rech < ins):
            fails.append(f"CHECK 4: {fn} order must be gate < pinned advisory lock < recheck < INSERT")
        elif fn == "create_token_impl":
            # The bearer expiry recheck and the new row's created_at take their `now` AFTER the
            # lock wait: a clock read before a queued wait would carry a stale time into both.
            clock = body.find("now_epoch(", lock)
            if not (lock < clock < rech):
                fails.append("CHECK 4: create_token_impl must read now_epoch() between the pinned "
                             "advisory lock and the recheck")

    # CHECK 7
    helper = _function_body(store, r"PrincipalLock\s+lock_principal_read_committed\s*\(")
    if helper is None:
        fails.append("CHECK 7: could not find lock_principal_read_committed in api_token_store.cpp")
    else:
        pin = helper.find("pin_read_committed(")
        lk = helper.find("kPrincipalLockSql")
        if pin < 0 or lk < 0 or pin > lk:
            fails.append("CHECK 7: lock_principal_read_committed must call pin_read_committed( "
                         "BEFORE it executes kPrincipalLockSql")
        if not re.search(r"kPrincipalLockSql\s*=\s*\"SELECT pg_advisory_xact_lock\("
                         r"hashtextextended\('api_token_store:principal:' \|\| \$1, 0\)\)\"",
                         store):
            fails.append("CHECK 7: kPrincipalLockSql must be the 64-bit pg_advisory_xact_lock("
                         "hashtextextended('api_token_store:principal:' || $1, 0)) (the 32-bit "
                         "hashtext key lets unrelated principals share a lock)")
        if "SET TRANSACTION ISOLATION LEVEL READ COMMITTED" not in (
                _function_body(store, r"\bbool\s+pin_read_committed\s*\(") or ""):
            fails.append("CHECK 7: pin_read_committed must run SET TRANSACTION ISOLATION LEVEL "
                         "READ COMMITTED")
        rest = store.replace(helper, "", 1)
        outside = len(re.findall(r"exec(?:_params)?\s*\([^;]*\bkPrincipalLockSql\b", rest))
        if outside:
            fails.append(f"CHECK 7: kPrincipalLockSql is executed {outside} time(s) outside "
                         "lock_principal_read_committed; take the principal lock through "
                         "the helper")
        bare = len(re.findall(r"pg_(?:try_)?advisory_xact_lock\s*\(\s*hashtext\s*\(", rest))
        if bare:
            fails.append(f"CHECK 7: {bare} bare pg_[try_]advisory_xact_lock(hashtext( outside "
                         "lock_principal_read_committed; take the principal lock through the helper")
        # The definition's own head ("PrincipalLock lock_principal_read_committed(") is not a call.
        calls = len(re.findall(r"(?<!PrincipalLock )\block_principal_read_committed\s*\(", rest))
        if calls < 8:
            fails.append(f"CHECK 7: lock_principal_read_committed is called from {calls} sites, "
                         "expected at least 8 (every principal-lock transaction)")
        # Each call is the FIRST statement of its transaction lambda (optionally bound to a
        # local, switched on or tested): nothing may run, and so take a snapshot, before the pin.
        first = (r"\[[^\]]*\]\s*\([^()]*\)\s*(?:->\s*bool\s*)?\{ ?"
                 r"(?:const auto \w+ = |switch \(|if \()?$")
        for m in re.finditer(r"(?<!PrincipalLock )\block_principal_read_committed\s*\(", rest):
            if not re.search(first, rest[max(0, m.start() - 160):m.start()]):
                fails.append("CHECK 7: a lock_principal_read_committed( call is not the first "
                             "statement of its transaction lambda: "
                             + rest[max(0, m.start() - 60):m.start() + 40])
        # Both response texts of a failed principal lock contain "rotation lock":
        # engine_store_error_class.hpp classifies that substring as retryable.
        note = _function_body(store, r"\bnote_principal_lock_failure\s*\(") or ""
        for text in ("failed to set rotation lock isolation level",
                     "failed to acquire rotation lock"):
            if f'"{text}"' not in note:
                fails.append(f"CHECK 7: note_principal_lock_failure must answer \"{text}\" "
                             "(a text without \"rotation lock\" is not classified retryable)")

    # CHECK 6
    srv_live = live.get(SERVER_CPP, "")
    for name, accessor in ISSUANCE_COUNTERS.items():
        if len(re.findall(r'\.describe\(\s*"' + re.escape(name) + r'"', srv_live)) != 1:
            fails.append(f"CHECK 6: server.cpp must describe {name} exactly once")
        pub = (r'\.gauge\(\s*"' + re.escape(name) + r'"\s*\)\s*\.set\(\s*static_cast<double>\(\s*'
               r'api_token_store_\s*->\s*' + accessor + r'\s*\(\s*\)')
        if len(re.findall(pub, srv_live)) != 1:
            fails.append(f"CHECK 6: server.cpp must publish {name} from api_token_store_->{accessor}() "
                         "exactly once")

    # CHECK 5
    ar = code.get(AUTH_ROUTES_CPP, "")
    body = _function_body(ar, r"AuthRoutes::synthesize_token_session\s*\(")
    if body is None:
        fails.append("CHECK 5: could not find AuthRoutes::synthesize_token_session")
    elif len(re.findall(r"\bsynth\s*\.\s*api_token_id\s*=\s*api_token\s*\.\s*token_id\s*;", body)) != 2:
        fails.append("CHECK 5: synthesize_token_session must set api_token_id from api_token.token_id "
                     "exactly twice (human and engine branch)")
    return fails


def _selftest() -> list[str]:
    real = {rel: _read_disk(rel) for rel in _src_files(_read_disk)}

    def run(mut_file: str, fn) -> list[str]:
        src = dict(real)
        src[mut_file] = fn(src[mut_file])
        return check(read=lambda rel: src[rel], files=[f for f in pinned if f in src])

    base = check(read=lambda rel: real[rel], files=list(real))
    problems = [f"baseline fails: {f}" for f in base]
    # Every mutation below targets a file the checks pin by name. The baseline above scans the whole
    # tree (CHECK 1 needs that); the mutated runs scan just the pinned files, which keeps the
    # selftest well inside its meson timeout (re-lexing the whole tree for each mutation did not).
    pinned = sorted({k[0] for k in UNCHECKED_CALLS} | {k[0] for k in CHECKED_CALLS} |
                    {STORE_CPP, STORE_HPP, CALLER_HPP, SERVER_CPP, AUTH_ROUTES_CPP})
    mutations = [
        ("new unchecked create_token on a route", SRC + "settings_routes.cpp",
         lambda s: s + "\nvoid x(){ api_token_store_->create_token(a,b,c); }\n", "CHECK 1"),
        ("create_token_for loses from_session_fields", SRC + "rest_api_v1.cpp",
         lambda s: s.replace("IssuanceCaller::from_session_fields(session->auth_source, session->api_token_id), name,",
                             "IssuanceCaller::interactive(), name,", 1), "CHECK 2"),
        ("route builds an interactive caller", SRC + "mcp_server.cpp",
         lambda s: s + "\nauto c = IssuanceCaller::interactive();\n", "CHECK 2"),
        ("gate wiring removed", SERVER_CPP,
         lambda s: s.replace("set_issuance_gate(", "set_issuance_gate_removed(", 1), "CHECK 3"),
        ("boot assertion removed", SERVER_CPP,
         lambda s: s.replace("issuance_gate_wired()", "true", 1), "CHECK 3"),
        ("boot assertion runs after the web server starts", SERVER_CPP,
         lambda s: re.sub(r"(void run\(\) override \{)", r"\1 start_web_server();", s, count=1),
         "CHECK 3"),
        ("SCIM-disabled null store dropped from the gate", SERVER_CPP,
         lambda s: s.replace("return cfg_.scim_enable ? scim_store_.get() : nullptr;", "return scim_store_.get();", 1),
         "CHECK 3"),
        ("pinned lock removed from the issuance transaction", STORE_CPP,
         lambda s: s.replace("switch (lock_principal_read_committed(", "switch (lock_principal_removed(", 1),
         "CHECK 4"),
        ("create_token_impl reads the clock before the lock wait again", STORE_CPP,
         lambda s: s.replace("const auto now = now_epoch();\n        std::optional<ApiToken> "
                             "caller_row;", "const auto now = int64_t{0};\n        "
                             "std::optional<ApiToken> caller_row;", 1), "CHECK 4"),
        ("a lock-failure text loses the retryable substring", STORE_CPP,
         lambda s: s.replace("failed to acquire rotation lock", "failed to acquire the lock", 1),
         "CHECK 7"),
        ("a bare principal advisory lock outside the helper", STORE_CPP,
         lambda s: s + '\nvoid x(){ exec("SELECT pg_advisory_xact_lock(hashtext($1))"); }\n', "CHECK 7"),
        ("the principal lock narrows back to the 32-bit hashtext key", STORE_CPP,
         lambda s: s.replace("hashtextextended('api_token_store:principal:' || $1, 0)",
                             "hashtext($1)", 1), "CHECK 7"),
        ("the principal lock SQL is executed outside the helper", STORE_CPP,
         lambda s: s + '\nvoid x(){ pg::exec_params(c, kPrincipalLockSql, {}); }\n', "CHECK 7"),
        ("a bare TRY principal advisory lock outside the helper", STORE_CPP,
         lambda s: s + '\nvoid x(){ exec("SELECT pg_try_advisory_xact_lock(hashtext($1))"); }\n', "CHECK 7"),
        ("the helper stops pinning READ COMMITTED before the lock", STORE_CPP,
         lambda s: s.replace("if (!pin_read_committed(conn))", "if (false)", 1), "CHECK 7"),
        ("the pin stops being READ COMMITTED", STORE_CPP,
         lambda s: s.replace("SET TRANSACTION ISOLATION LEVEL READ COMMITTED",
                             "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ", 1), "CHECK 7"),
        ("a principal-lock site stops using the helper", STORE_CPP,
         lambda s: s.replace("const auto lock = lock_principal_read_committed(conn, principal_id);",
                             "const auto lock = lock_principal_removed(conn, principal_id);", 1),
         "CHECK 7"),
        ("a statement runs before a principal lock", STORE_CPP,
         lambda s: s.replace("const auto lock = lock_principal_read_committed(conn, principal_id);",
                             "(void)PQexec(conn, \"SELECT 1\");\n"
                             "        const auto lock = "
                             "lock_principal_read_committed(conn, principal_id);",
                             1), "CHECK 7"),
        ("a counter is no longer published", SERVER_CPP,
         lambda s: s.replace('metrics_.gauge("yuzu_server_token_issuance_store_unavailable_total")',
                             'metrics_.gauge("yuzu_server_token_issuance_store_unavailable_total_x")', 1),
         "CHECK 6"),
        ("a counter is published from a neighbour's accessor", SERVER_CPP,
         lambda s: s.replace("api_token_store_->issuance_store_unavailable()",
                             "api_token_store_->issuance_gate_unavailable()", 1), "CHECK 6"),
        ("session loses api_token_id", AUTH_ROUTES_CPP,
         lambda s: s.replace("synth.api_token_id = api_token.token_id;", "", 1), "CHECK 5"),
    ]
    for name, f, fn, expect in mutations:
        fails = run(f, fn)
        if not any(expect in x for x in fails):
            problems.append(f"mutation not caught ({expect}): {name}")
    return problems


def main(argv: list[str]) -> int:
    if "--selftest" in argv:
        problems = _selftest()
    else:
        problems = check()
    for p in problems:
        print("FAIL:", p)
    if not problems:
        print("token issuance tripwire: OK" + (" (selftest)" if "--selftest" in argv else ""))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
