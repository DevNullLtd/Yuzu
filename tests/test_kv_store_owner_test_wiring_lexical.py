#!/usr/bin/env python3
"""Static lexical gate over the two Windows callers of the positive owner test,
`EchoDbOwnerProbe::owner_accepted()`: agents/core/src/kv_store.cpp and
agents/shared/win_owner_only_db_dacl.hpp.

The probe has a Windows unit case of its own (tests/unit/test_kv_store.cpp), but no unit seam makes
the owner read fail at either caller, and `!foreign_owner(...)` is also true when the owner could not
be read: KvStore would then move a store aside, and the shared pass would count the main file as the
agent's own, without having read an owner. This gate pins:

  1. kv_store.cpp: `return file.get() != INVALID_HANDLE_VALUE &&
     dacl.owner_probe().owner_accepted(file.get());` exactly once, and it is the only `return` in
     new_file_reads_as_ours().
  2. win_owner_only_db_dacl.hpp: `if (is_main && why.empty() && probe.owner_accepted(h.get()))
     main_ours = true;` exactly once, and `main_ours = true;` exactly twice (the other one is for a
     main file the pass has just created).
  3. Neither file negates a `foreign_owner(` call.

`//` comments are stripped and whitespace is collapsed before matching, so line wrapping and comment
text cannot satisfy or break a check. Lexical only: code disabled by `#if 0` or wrapped in `/* */`
still matches, a `foreign_owner(` result that is stored first and negated later is not seen, and
neither is a change of control flow that leaves the pinned statements as they are (review-enforced):
for example an early `return result;` in secure_db_files(), or the first `main_ours = true;` moved
out of its `if (!existed)` block. The self-test applies in-memory mutations and requires each to go
red; one whose pattern no longer matches fails as stale.

Usage: python3 tests/test_kv_store_owner_test_wiring_lexical.py
"""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCES = {
    "kv_store.cpp": ROOT / "agents" / "core" / "src" / "kv_store.cpp",
    "win_owner_only_db_dacl.hpp": ROOT / "agents" / "shared" / "win_owner_only_db_dacl.hpp",
}
TAG = "test_kv_store_owner_test_wiring_lexical"

# Whole statements, on normalised text.
MOVE_RETURN = ("return file.get() != INVALID_HANDLE_VALUE && "
               "dacl.owner_probe().owner_accepted(file.get());")
MAIN_OWNED = "if (is_main && why.empty() && probe.owner_accepted(h.get())) main_ours = true;"
NEGATED = r"![ (]*(?:[A-Za-z_]\w*(?:\(\))?(?:\.|->|::))*foreign_owner\("

MOVE_PROBLEM = "new_file_reads_as_ours() must have exactly one `return`"
MAIN_PROBLEM = "must set `main_ours` from probe.owner_accepted()"
NEGATED_PROBLEM = "negates a foreign_owner( call"


def normalise(src):
    """Strip // comments, join lines, collapse whitespace, also the space inside parentheses."""
    t = re.sub(r"[ \t\n\r\f\v]+", " ", re.sub(r"//.*", "", src))
    return t.replace("( ", "(").replace(" )", ")")


def function_of(text, signature):
    """From `signature` to the brace that closes its body, or "" when there is none."""
    start = text.find(signature)
    if start < 0:
        return ""
    depth = 0
    for i in range(start, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[start:i + 1]
    return ""


def problems(sources):
    """One message per violated invariant; [] when clean. `sources` maps a SOURCES key to text."""
    out = []
    kv = normalise(sources["kv_store.cpp"])
    header = normalise(sources["win_owner_only_db_dacl.hpp"])

    body = function_of(kv, "bool new_file_reads_as_ours(")
    if kv.count(MOVE_RETURN) != 1 or MOVE_RETURN not in body or \
            len(re.findall(r"\breturn\b", body)) != 1:
        out.append(f"kv_store.cpp: {MOVE_PROBLEM}, `{MOVE_RETURN}`")
    if header.count(MAIN_OWNED) != 1 or header.count("main_ours = true;") != 2:
        out.append(f"win_owner_only_db_dacl.hpp {MAIN_PROBLEM}: `{MAIN_OWNED}` exactly once, and "
                   "`main_ours = true;` exactly twice")
    for name, text in (("kv_store.cpp", kv), ("win_owner_only_db_dacl.hpp", header)):
        if re.search(NEGATED, text):
            out.append(f"{name} {NEGATED_PROBLEM}, which is also true when the owner could not be "
                       "read; use owner_accepted()")
    return out


# (file, pattern, replacement, what the gate must report). Each must substitute exactly once.
MUTATIONS = [
    # The move's test back in its negated form.
    ("kv_store.cpp", r"dacl\.owner_probe\(\)\.owner_accepted\(file\.get\(\)\)",
     "!dacl.owner_probe().foreign_owner(file.get())", [MOVE_PROBLEM, NEGATED_PROBLEM]),
    # The pass's test with its owner clause dropped.
    ("win_owner_only_db_dacl.hpp", r" && probe\.owner_accepted\(h\.get\(\)\)", "", [MAIN_PROBLEM]),
    # The pass's test in the negated form.
    ("win_owner_only_db_dacl.hpp", r"probe\.owner_accepted\(h\.get\(\)\)",
     "!probe.foreign_owner(h.get())", [MAIN_PROBLEM, NEGATED_PROBLEM]),
    # An early exit ahead of the move's test.
    ("kv_store.cpp", r"(bool new_file_reads_as_ours\([^{]*\{)", r"\1 return true;",
     [MOVE_PROBLEM]),
]


class KvStoreOwnerTestWiringLexical(unittest.TestCase):
    def setUp(self):
        self.sources = {name: path.read_text(encoding="utf-8") for name, path in SOURCES.items()}

    def test_source_is_clean(self):
        p = problems(self.sources)
        for m in p:
            print(f"\n::error::{TAG}: {m} (if the code was legitimately restructured, update this "
                  "gate)", file=sys.stderr)
        self.assertEqual(p, [])

    def test_mutations_are_caught(self):
        for i, (name, pattern, replacement, expected) in enumerate(MUTATIONS, 1):
            with self.subTest(mutation=i, file=name):
                mutated, n = re.subn(pattern, replacement, self.sources[name])
                self.assertEqual(n, 1, "mutation changed nothing (stale pattern)")
                p = problems({**self.sources, name: mutated})
                for want in expected:
                    self.assertTrue(any(want in m for m in p), f"expected {want!r} in {p}")


if __name__ == "__main__":
    sys.exit(0 if unittest.main(exit=False).result.wasSuccessful() else 1)
