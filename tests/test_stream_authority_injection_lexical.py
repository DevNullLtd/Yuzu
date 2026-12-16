#!/usr/bin/env python3
"""Pin: the stream-recheck session injection in auth_routes.cpp stays one function wide (#7815).

`AuthRoutes::stream_authorities` rechecks a held-open SSE stream by running the unchanged
`require_fleet_read` under a file-local probe scope that carries an INJECTED, already-validated
session and a stream-recheck marker. While the marker is set `require_auth` returns the injected
session instead of resolving the request, and `audit_log` withholds every row. That is safe only
while the marker can be set from exactly one place that no request path reaches. This gate pins,
on code with comments and string literals blanked:

  1. `stream_recheck = true` occurs exactly once in server/core/src, inside the body of
     `AuthRoutes::fleet_read_for_stream_recheck(`;
  2. `injected_session` occurs only in the `AuditProbeScope` definition, the body of
     `AuthRoutes::require_auth(` (the one read, guarded by the marker) and the body of
     `AuthRoutes::fleet_read_for_stream_recheck(` (the one write);
  3. `stream_recheck` is READ only in `require_auth` and `audit_log`;
  4. `fleet_read_for_stream_recheck(` has exactly one call, inside
     `AuthRoutes::read_stream_scope(`, and `read_stream_scope(` has exactly one call, inside
     `AuthRoutes::stream_authorities(`; neither is named outside auth_routes.{cpp,hpp};
  5. `AuditProbeScope` is named in no file other than auth_routes.cpp (it stays file-local, so no
     other translation unit can build a scope).

WHAT THIS DOES NOT PROVE (a lexical gate is not a C++ parser): a mechanism reached through a
macro, another type that mimics the scope, or a call kept in place but made unreachable passes it.
The behavioural cases in tests/unit/server/test_stream_authority.cpp (the injected session does
not outlive the call, a request cannot reach it, no audit row is written) are the real control;
this gate only catches the marker or the injected session spreading to a second site.

Usage: python3 -I tests/test_stream_authority_injection_lexical.py
Self-test: python3 -I tests/test_stream_authority_injection_lexical.py --selftest
"""
import functools
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cpp_lex_helper as lexh  # noqa: E402

SRC = ROOT / "server" / "core"
HOME = "server/core/src/auth_routes.cpp"
SUFFIXES = {".hpp", ".cpp", ".h", ".cc"}


@functools.lru_cache(maxsize=None)
def code_of(text: str) -> str:
    """`lexh.code_only`, cached on the source text: the selftest re-checks the whole tree once per
    mutation, and only the mutated file differs (lexing everything again cost most of the suite
    timeout)."""
    return lexh.code_only(text)


def body_of(code: str, header: str):
    """(start, end) of the brace body of the ONE function whose header text is `header`."""
    hits = [m.start() for m in re.finditer(re.escape(header), code)]
    if len(hits) != 1:
        return None
    i = code.find("{", hits[0])
    if i < 0:
        return None
    depth = 0
    for j in range(i, len(code)):
        if code[j] == "{":
            depth += 1
        elif code[j] == "}":
            depth -= 1
            if depth == 0:
                return i, j
    return None


def occurrences(code: str, token: str):
    return [m.start() for m in re.finditer(r"(?<![A-Za-z0-9_])" + re.escape(token), code)]


def check(files):
    """`files` maps repo-relative path -> source text. Returns a list of failure strings."""
    fails = []
    code = {rel: code_of(text) for rel, text in files.items()}
    home = code.get(HOME)
    if home is None:
        return ["%s not found" % HOME]

    fleet = body_of(home, "AuthRoutes::fleet_read_for_stream_recheck(")
    req_auth = body_of(home, "AuthRoutes::require_auth(")
    audit = body_of(home, "AuthRoutes::audit_log(")
    scope_read = body_of(home, "AuthRoutes::read_stream_scope(")
    stream = body_of(home, "AuthRoutes::stream_authorities(")
    scope = body_of(home, "struct AuditProbeScope {")
    for name, b in (("fleet_read_for_stream_recheck", fleet), ("require_auth", req_auth),
                    ("audit_log", audit), ("read_stream_scope", scope_read),
                    ("stream_authorities", stream),
                    ("struct AuditProbeScope", scope)):
        if b is None:
            fails.append("could not find exactly one definition of %s" % name)
    if fails:
        return fails

    def inside(pos, b):
        return b[0] <= pos <= b[1]

    # 1. the marker is set once, in the one function.
    sets = []
    for rel, c in code.items():
        for m in re.finditer(r"(?<![A-Za-z0-9_])stream_recheck\s*=\s*true", c):
            sets.append((rel, m.start()))
    if len(sets) != 1 or sets[0][0] != HOME or not inside(sets[0][1], fleet):
        fails.append("(1) `stream_recheck = true` must occur exactly once, inside "
                     "AuthRoutes::fleet_read_for_stream_recheck (found %d)" % len(sets))

    # 2. the injected session: definition, the one read, the one write.
    for rel, c in code.items():
        for pos in occurrences(c, "injected_session"):
            if rel != HOME or not (inside(pos, scope) or inside(pos, req_auth) or
                                   inside(pos, fleet)):
                fails.append("(2) `injected_session` used outside AuditProbeScope, require_auth "
                             "and fleet_read_for_stream_recheck (%s)" % rel)
                break

    # 3. the marker is read in require_auth and audit_log only (the declaration and the one
    #    assignment are the other two mentions).
    for rel, c in code.items():
        for pos in occurrences(c, "stream_recheck"):
            if rel != HOME:
                fails.append("(3) `stream_recheck` named outside auth_routes.cpp (%s)" % rel)
                break
            if not (inside(pos, scope) or inside(pos, req_auth) or inside(pos, audit) or
                    inside(pos, fleet)):
                fails.append("(3) `stream_recheck` read outside require_auth/audit_log")
                break

    # 4. one caller of the recheck gate, and one caller of that caller.
    calls = [m.start() for m in re.finditer(r"(?<![A-Za-z0-9_:])fleet_read_for_stream_recheck\s*\(",
                                            home)]
    if len(calls) != 1 or not inside(calls[0], scope_read):
        fails.append("(4) `fleet_read_for_stream_recheck(` must be called exactly once, inside "
                     "AuthRoutes::read_stream_scope (found %d)" % len(calls))
    reads = [m.start() for m in re.finditer(r"(?<![A-Za-z0-9_:])read_stream_scope\s*\(", home)]
    if len(reads) != 1 or not inside(reads[0], stream):
        fails.append("(4) `read_stream_scope(` must be called exactly once, inside "
                     "AuthRoutes::stream_authorities (found %d)" % len(reads))
    for rel, c in code.items():
        for name in ("fleet_read_for_stream_recheck", "read_stream_scope"):
            if rel != HOME and name in c and not rel.endswith("auth_routes.hpp"):
                fails.append("(4) %s named outside its home (%s)" % (name, rel))

    # 5. the scope type stays file-local.
    for rel, c in code.items():
        if rel != HOME and "AuditProbeScope" in c:
            fails.append("(5) AuditProbeScope named outside auth_routes.cpp (%s)" % rel)
    return fails


def load():
    files = {}
    for path in sorted(SRC.rglob("*")):
        if path.suffix in SUFFIXES and path.is_file():
            files[path.relative_to(ROOT).as_posix()] = path.read_text(encoding="utf-8", errors="replace")
    return files


def selftest():
    """Mutate the real sources in memory; every mutation must make `check` fail."""
    base = load()
    assert check(base) == [], check(base)
    failures = []

    def mutate(label, rel, old, new, count=1):
        text = base[rel]
        if text.count(old) < 1:
            failures.append("selftest cannot find %r for %s" % (old, label))
            return
        files = dict(base)
        files[rel] = text.replace(old, new, count)
        if not check(files):
            failures.append("mutation not caught: " + label)

    mutate("second marker site", HOME, "bool stream_recheck = false;",
           "bool stream_recheck = false; bool leak() { stream_recheck = true; return true; }")
    decl = "std::vector<StreamAuthority> answers(targets.size());"
    mutate("marker set in stream_authorities", HOME, decl,
           "AuditProbeScope sneak; sneak.stream_recheck = true; " + decl)
    mutate("second caller of the scope read", HOME, "bool AuthRoutes::audit_log(",
           "void leak_read() { read_stream_scope(); }\n"
           "bool AuthRoutes::audit_log(")
    mutate("scope type leaked to a header", "server/core/src/auth_routes.hpp",
           "class AuthRoutes {", "struct AuditProbeScope; class AuthRoutes {")
    mutate("injected read outside require_auth", HOME, "bool AuthRoutes::audit_log(",
           "bool leak_injected() { return g_probe_scope->injected_session.has_value(); }\n"
           "bool AuthRoutes::audit_log(")
    mutate("scope read named in another file", "server/core/src/authz_gates.cpp",
           "namespace yuzu::server",
           "void leak_scope(AuthRoutes& a) { a.read_stream_scope(); }\nnamespace yuzu::server")
    if failures:
        print("\n".join(failures))
        return 1
    print("OK: %d mutations caught" % 6)
    return 0


def main():
    if "--selftest" in sys.argv:
        return selftest()
    fails = check(load())
    if fails:
        print("\n".join("FAIL: " + f for f in fails))
        return 1
    print("OK: the stream-recheck injection is one function wide")
    return 0


if __name__ == "__main__":
    sys.exit(main())
