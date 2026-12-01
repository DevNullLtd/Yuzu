#!/usr/bin/env python3
"""Lexical gate for the WP06 F4 authorised-pair snapshot (runs without a build).

Two properties, both about what a storing path is allowed to say:

1. Every PRODUCTION caller of `PolicyStore::create_fragment` passes a snapshot it derived, never
   an empty literal. `create_fragment` has no default for the snapshot, so a new storing path
   cannot omit it; this closes the other door, writing `""` to satisfy the compiler. The two
   production callers (the fragment route and pack install) pass `""` only in the interim commits
   before their authorisation lands, so this test is RED until then.
2. `policy_fragments` has exactly the writers this change knows about: `create_fragment`'s INSERT,
   the migration steps, and (once it exists) the re-approve UPDATE. Anything else is a new way to
   store or rewrite a snapshot and needs a decision, not a silent addition.

Run: python3 -I tests/test_policy_snapshot_wiring_lexical.py
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "server" / "core" / "src"

CALL = re.compile(r"create_fragment\s*\(")
EMPTY_SNAPSHOT = re.compile(r'""\s*\)|/\*\s*instruction_pairs\s*=\s*\*/\s*""')
WRITE_SQL = re.compile(r"(INSERT\s+INTO|UPDATE)\s+(?:policy_store\.)?policy_fragments\b", re.I)

# Files allowed to hold a write to policy_fragments, and how many writes each may hold.
ALLOWED_WRITERS = {
    "policy_store.cpp": 3,  # create_fragment INSERT, migration v5 UPDATE, re-approve UPDATE (when it lands)
}


def balanced(text, start):
    depth, i = 1, start
    while i < len(text):
        c = text[i]
        if c == '"':
            i += 1
            while text[i] != '"':
                i += 2 if text[i] == "\\" else 1
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise ValueError("unbalanced")


def production_calls():
    for path in sorted(SRC.glob("*.cpp")):
        text = path.read_text(encoding="utf-8")
        for m in CALL.finditer(text):
            # Skip the definition and declarations: a call has a receiver before it.
            before = text[max(0, m.start() - 3):m.start()]
            if not (before.endswith("->") or before.endswith(".")):
                continue
            end = balanced(text, m.end())
            yield path.name, text[:m.start()].count("\n") + 1, text[m.end():end]


def main():
    failures = []

    calls = list(production_calls())
    if not calls:
        failures.append("found no production caller of create_fragment (the scan is broken)")
    for name, line, args in calls:
        if EMPTY_SNAPSHOT.search(args + ")"):
            failures.append(f"{name}:{line}: create_fragment is passed an empty snapshot literal")

    writers = {}
    for path in sorted(SRC.glob("*.cpp")) + sorted(SRC.glob("*.hpp")):
        n = len(WRITE_SQL.findall(path.read_text(encoding="utf-8")))
        if n:
            writers[path.name] = n
    for name, n in writers.items():
        allowed = ALLOWED_WRITERS.get(name, 0)
        if n > allowed:
            failures.append(f"{name}: {n} write(s) to policy_fragments, {allowed} allowed")

    if failures:
        print("policy snapshot wiring: FAIL")
        for f in failures:
            print("  " + f)
        return 1
    print(f"policy snapshot wiring: ok ({len(calls)} production call(s), writers {writers})")
    return 0


sys.exit(main())
