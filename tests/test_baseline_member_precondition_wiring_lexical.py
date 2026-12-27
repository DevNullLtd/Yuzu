#!/usr/bin/env python3
"""Lexical gate: the REST and MCP Baseline update twins ask for the version token with members.

A call that replaces a Baseline's member list must carry the version token (REST `If-Match`, MCP
`if_match`). The shared operation enforces that only when the caller sets
`BaselineOpsDeps::members_need_precondition`; a twin that forgets the line would silently accept
a members-only update with no token. The gate requires an executable assignment of `true` in the
REST write handler's file and in the MCP write closure's file, and none in the dashboard route
file (the dashboard edit handler refuses a save without its own token before the shared
operation is called, so it never relies on the flag).

LIMITS. Lexical: it proves the line exists in the file, not that it is on the path of the right
handler. The behaviour is pinned by the REST and MCP unit tests (428 and -32602 with members and
no token); this gate catches the line being dropped from a file the tests do not build the same
way (the MCP test harness mirrors the server's closure by hand).
"""
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC = REPO_ROOT / "server" / "core" / "src"
SETS = re.compile(r"\.members_need_precondition\s*=\s*true\s*;")


_LEX = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"', re.DOTALL)


def code_only(text: str) -> str:
    """Drop // and /* */ comments and string literal contents, enough for this one pattern.

    One left-to-right pass, so whichever of a comment or a string starts first wins: a quote
    inside a comment and a comment marker inside a string both stay inert."""
    return _LEX.sub(lambda m: '""' if m.group(0).startswith('"') else " ", text)


def sets_flag(text: str) -> bool:
    return bool(SETS.search(code_only(text)))


def selftest() -> None:
    assert sets_flag("deps.members_need_precondition = true;")
    assert not sets_flag("// deps.members_need_precondition = true;")
    assert not sets_flag('auto s = "deps.members_need_precondition = true;";')
    assert not sets_flag("deps.members_need_precondition = false;")
    assert not sets_flag("/* deps.members_need_precondition = true; */")
    assert not sets_flag("/*\n deps.members_need_precondition = true;\n*/\nint x = 1;")
    assert not sets_flag("/* it's */ // deps.members_need_precondition = true;")
    assert sets_flag('log("a // b"); deps.members_need_precondition = true;')
    assert sets_flag("/* note */ deps.members_need_precondition = true;")


def main() -> int:
    selftest()
    failures = []
    for name in ("rest_api_v1.cpp", "server.cpp"):
        if not sets_flag((SRC / name).read_text(encoding="utf-8")):
            failures.append(f"{name}: no `members_need_precondition = true;` (a members-only update would need no token)")
    if sets_flag((SRC / "guardian_routes.cpp").read_text(encoding="utf-8")):
        failures.append("guardian_routes.cpp: the dashboard form must leave the flag off")
    for f in failures:
        print("FAIL:", f)
    if failures:
        return 1
    print("OK: REST and MCP twins require the version token with members; the dashboard does not")
    return 0


if __name__ == "__main__":
    sys.exit(main())
