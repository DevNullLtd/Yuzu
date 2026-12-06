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
import os
import pathlib
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cpp_lex_helper as lexh  # noqa: E402

NAME = "set_commit_fault_for_test"
SUFFIXES = {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".m", ".mm"}
# Exact directory NAMES, matched at any depth (a prefix match on "build" would hide a source
# directory such as build_info, which stays scanned): vcpkg, VCS, dependency and per-OS build
# trees, and every directory named tests (its callers are allowed), wherever it sits in the tree.
SKIP_DIRS = {".git", "vcpkg_installed", "node_modules", "tests", "build", "build-linux",
             "build-windows", "build-macos", "build-ci", "build-tsan", "build-asan", "build-ubsan",
             "build-coverage", "subprojects", "__pycache__"}
DECLARATION = "server/core/src/management_group_store.hpp"


def offenders(files):
    """`files` maps repo-relative path -> text. Returns the paths that use NAME in code."""
    out = []
    for rel, text in sorted(files.items()):
        if NAME not in text:
            continue  # the cheap test first: only a file that names it is worth lexing
        code = lexh.code_only(text)
        if NAME not in code:
            continue
        if rel == DECLARATION and code.count(NAME) == 1:
            continue  # the declaration, once
        out.append(rel)
    return out


def collect(root=ROOT):
    """Walk the tree once, pruning excluded directories in place so they are never entered."""
    files = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            if os.path.splitext(name)[1] not in SUFFIXES:
                continue
            path = pathlib.Path(dirpath) / name
            rel = path.relative_to(root).as_posix()
            try:
                files[rel] = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
    return files


def selftest():
    ok_decl = f"class S {{ void {NAME}(int f); }};"
    assert offenders({DECLARATION: ok_decl}) == []
    assert offenders({"server/core/src/x.cpp": f"void f(S& s) {{ s.{NAME}(1); }}"}) == ["server/core/src/x.cpp"]
    assert offenders({DECLARATION: ok_decl + f"\nvoid g(S& s) {{ s.{NAME}(2); }}"}) == [DECLARATION]
    assert offenders({"a.cpp": f"// {NAME}\n/* {NAME} */ const char* s = \"{NAME}\";"}) == []
    # The walk prunes by EXACT directory name, at any depth: build_info and tests_helper stay
    # scanned, while build, tests and a nested tests directory are skipped.
    call = f"void f(S& s) {{ s.{NAME}(1); }}\n"
    with tempfile.TemporaryDirectory(prefix="yuzu_test_commit_fault_") as tmp:
        base = pathlib.Path(tmp)
        for rel in ("build_info/a.cpp", "tests_helper/b.cpp", "src/build_info/c.cpp",
                    "build/d.cpp", "tests/e.cpp", "src/tests/f.cpp", "src/build-linux/g.cpp"):
            (base / rel).parent.mkdir(parents=True, exist_ok=True)
            (base / rel).write_text(call, encoding="utf-8")
        seen = sorted(offenders(collect(base)))
        assert seen == ["build_info/a.cpp", "src/build_info/c.cpp", "tests_helper/b.cpp"], seen
    return 0


def main():
    if "--selftest" in sys.argv:
        selftest()
        print("OK: the commit fault hook gate catches a call, a second use in the header, and "
              "ignores comments and string literals, and prunes by exact directory name")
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
