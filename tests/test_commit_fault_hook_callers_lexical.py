#!/usr/bin/env python3
"""Pin: nothing outside tests/ may call ManagementGroupStore::set_commit_fault_for_test.

That member is a test-only fault injection into the group delete transaction (it can make an
unacknowledged COMMIT, a thrown exception or a lock set that never settles happen on demand, so a
production caller would turn a safety path into a switch). It is declared in
server/core/src/management_group_store.hpp and read inside management_group_store.cpp; the only
callers allowed are under tests/. This gate scans every C and C++ source outside tests/, vcpkg,
build trees and .git for the name, on code with comments and string literals blanked, and fails on
any use other than the declaration in the store header itself.

WHAT THIS DOES NOT PROVE (a lexical gate is not a C++ parser): a call reached through a macro, a
name built at run time or another overload added under a different name is not seen; it pins the
one name and the one declaration site.

Usage: python3 -I tests/test_commit_fault_hook_callers_lexical.py
Self-test: python3 -I tests/test_commit_fault_hook_callers_lexical.py --selftest
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cpp_lex_helper as lexh  # noqa: E402

NAME = "set_commit_fault_for_test"
SUFFIXES = {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".m", ".mm"}
SKIP_DIRS = {".git", "vcpkg_installed", "node_modules", "tests", "build", "build-linux",
             "build-windows", "build-macos", "build-ci", "subprojects"}
DECLARATION = "server/core/src/management_group_store.hpp"


def offenders(files):
    """`files` maps repo-relative path -> text. Returns the paths that use NAME in code."""
    out = []
    for rel, text in sorted(files.items()):
        code = lexh.code_only(text)
        if NAME not in code:
            continue
        if rel == DECLARATION and code.count(NAME) == 1:
            continue  # the declaration, once
        out.append(rel)
    return out


def collect():
    files = {}
    for path in ROOT.rglob("*"):
        if path.suffix not in SUFFIXES or not path.is_file():
            continue
        rel = path.relative_to(ROOT)
        if any(part in SKIP_DIRS or part.startswith("build") for part in rel.parts):
            continue
        try:
            files[rel.as_posix()] = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
    return files


def selftest():
    ok_decl = f"class S {{ void {NAME}(int f); }};"
    assert offenders({DECLARATION: ok_decl}) == []
    assert offenders({"server/core/src/x.cpp": f"void f(S& s) {{ s.{NAME}(1); }}"}) == ["server/core/src/x.cpp"]
    assert offenders({DECLARATION: ok_decl + f"\nvoid g(S& s) {{ s.{NAME}(2); }}"}) == [DECLARATION]
    assert offenders({"a.cpp": f"// {NAME}\n/* {NAME} */ const char* s = \"{NAME}\";"}) == []
    return 0


def main():
    if "--selftest" in sys.argv:
        selftest()
        print("OK: the commit fault hook gate catches a call, a second use in the header, and "
              "ignores comments and string literals")
        return 0
    selftest()
    bad = offenders(collect())
    if bad:
        for rel in bad:
            print(f"::error::{rel}: uses {NAME}, which is test-only (tests/ may call it, "
                  f"nothing else may)", file=sys.stderr)
        return 1
    print(f"OK: {NAME} has no caller outside tests/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
