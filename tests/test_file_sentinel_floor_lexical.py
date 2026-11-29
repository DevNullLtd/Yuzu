#!/usr/bin/env python3
"""Static lexical gate: the File parent-watch floor is independent of the periodic check (#7877 F2).

The File mechanism's parent-directory watch (the "sentinel") spaces its identity checks by a
fixed floor of its own. The floor must never be derived from the periodic identity check's
interval, which an operator can set to 0: a floor read from that interval would be 0 there, and
every notification overflow would launch a check with no spacing at all. The pure functions in
agents/core/src/spark_file_sentinel.hpp take the floor as a parameter, so the Catch2 cases
cannot see where a caller gets it from. Pinned here, in that header:

  1. it never names the periodic check's setting at all: the text `path_verify` does not occur
     anywhere in the file, comments INCLUDED (a comment is where a future edit would first
     justify reading it);
  2. the floor is declared exactly once as
     `inline constexpr std::chrono::milliseconds kSentinelFloor{<positive integer literal>};`
     and is followed by `static_assert(kSentinelFloor.count() > 0`;
  3. it stays a pure, portable header: it includes no Windows header and tests no platform
     macro, so the Linux and macOS cases keep compiling the same text Windows compiles.

Robustness: check 1 runs on the raw text on purpose. Checks 2 and 3 strip comments (string
literals kept) and collapse whitespace first, so a comment quoting a pattern cannot satisfy it.
Carries an in-memory mutation self-test; a mutation whose anchor no longer matches fails loudly
(stale anchor) rather than passing vacuously.

WHAT THIS CANNOT PROVE: it is lexical and it reads one file. It does not prove that
spark_file.cpp passes this floor (and not some other value) to the pure functions, and it does
not look at spark_file.cpp at all: the mechanism code that holds the floor in an atomic for the
test control does not exist yet, and a check of a function that is not there would pass
vacuously. That check (the floor accessor reads only its own atomic) is owed with the Windows
mechanism change, as are the Windows cases that observe the floor at interval 0.

Usage: python3 tests/test_file_sentinel_floor_lexical.py
"""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HEADER = ROOT / "agents" / "core" / "src" / "spark_file_sentinel.hpp"
HINT = (" (this gate pins the File parent-watch floor; if the header was legitimately"
        " restructured, update the patterns AND the MUTATIONS in"
        " tests/test_file_sentinel_floor_lexical.py)")

FORBIDDEN = "path_verify"

_TOKEN = re.compile(r'"(?:\\.|[^"\\\n])*"|//[^\n]*|/\*.*?\*/', re.S)


def normalise(src):
    """Strip comments (string literals kept) and collapse whitespace."""
    def repl(m):
        tok = m.group(0)
        return tok if tok.startswith('"') else " "
    return re.sub(r"\s+", " ", _TOKEN.sub(repl, src)).strip()


FLOOR_DECL = re.compile(
    r"inline constexpr std::chrono::milliseconds kSentinelFloor\{\s*([0-9][0-9']*)\s*\};")
FLOOR_ASSERT = re.compile(r"static_assert\(\s*kSentinelFloor\.count\(\) > 0\b")
WINDOWS_INCLUDE = re.compile(
    r"#\s*include\s*[<\"](?:windows|winnt|winbase|windef|fileapi|ioapiset|winternl)\.h[>\"]",
    re.I)
PLATFORM_MACRO = re.compile(r"\b(?:_WIN32|_WIN64|__linux__|__APPLE__|_MSC_VER)\b")


def header_problems(raw):
    """Every way `raw` (the header's text) breaks the gate; an empty list means it holds."""
    problems = []
    if FORBIDDEN in raw:
        line = raw[:raw.index(FORBIDDEN)].count("\n") + 1
        problems.append(
            f"the header names `{FORBIDDEN}` (line {line}): the sentinel floor must not depend on"
            " the periodic check's interval, and the header must not mention that setting even"
            " in a comment")
    src = normalise(raw)
    decls = FLOOR_DECL.findall(src)
    if len(decls) != 1:
        problems.append(
            f"expected exactly one `inline constexpr std::chrono::milliseconds kSentinelFloor{{N}};`"
            f" with an integer literal, found {len(decls)}")
    elif int(decls[0].replace("'", "")) <= 0:
        problems.append(f"kSentinelFloor is {decls[0]}: it must be a positive literal")
    if len(re.findall(r"\bkSentinelFloor\s*[{=]", src)) != 1:
        problems.append("kSentinelFloor is defined or assigned more than once")
    if not FLOOR_ASSERT.search(src):
        problems.append("missing `static_assert(kSentinelFloor.count() > 0, ...)`")
    if WINDOWS_INCLUDE.search(src):
        problems.append("the header includes a Windows header: it must stay portable")
    m = PLATFORM_MACRO.search(src)
    if m:
        problems.append(f"the header tests the platform macro `{m.group(0)}`: it must compile"
                        " the same text on every platform")
    return problems


# (label, anchor in the real header, replacement). Each must turn the gate red.
MUTATIONS = [
    ("the floor read from the periodic interval",
     "inline constexpr std::chrono::milliseconds kSentinelFloor{5'000};",
     "inline std::chrono::milliseconds kSentinelFloor{path_verify_interval()};"),
    ("the periodic setting named in a comment only",
     "/// The minimum spacing between two sentinel-driven identity checks",
     "/// (see path_verify_interval) The minimum spacing between two sentinel-driven identity checks"),
    ("a zero floor",
     "kSentinelFloor{5'000};",
     "kSentinelFloor{0};"),
    ("a floor that is not a literal",
     "kSentinelFloor{5'000};",
     "kSentinelFloor{kSomeOtherInterval};"),
    ("the positive static_assert removed",
     "static_assert(kSentinelFloor.count() > 0,",
     "static_assert(kSentinelFloor.count() >= 0,"),
    ("a second definition of the floor",
     "static_assert(kSentinelFloor.count() > 0,",
     "inline std::chrono::milliseconds kSentinelFloor = {}; "
     "static_assert(kSentinelFloor.count() > 0,"),
    ("a Windows header included",
     "#include <algorithm>",
     "#include <windows.h>\n#include <algorithm>"),
    ("a platform macro tested",
     "#include <algorithm>",
     "#ifdef _WIN32\n#endif\n#include <algorithm>"),
]


class SentinelFloorLexical(unittest.TestCase):
    def setUp(self):
        self.raw = HEADER.read_text(encoding="utf-8")

    def test_header_holds(self):
        problems = header_problems(self.raw)
        self.assertEqual(problems, [], "\n".join(problems) + HINT)

    def test_mutations_turn_the_gate_red(self):
        for label, anchor, replacement in MUTATIONS:
            with self.subTest(mutation=label):
                self.assertEqual(
                    self.raw.count(anchor), 1,
                    f"stale mutation anchor for '{label}': {anchor!r} occurs"
                    f" {self.raw.count(anchor)} times in the header" + HINT)
                mutated = self.raw.replace(anchor, replacement)
                self.assertNotEqual(header_problems(mutated), [],
                                    f"mutation '{label}' was not caught" + HINT)

    def test_comment_cannot_satisfy_the_declaration_check(self):
        # The declaration moved into a comment must not count as the declaration.
        anchor = "inline constexpr std::chrono::milliseconds kSentinelFloor{5'000};"
        self.assertEqual(self.raw.count(anchor), 1)
        mutated = self.raw.replace(anchor, "// " + anchor)
        self.assertTrue(any("exactly one" in p for p in header_problems(mutated)))


if __name__ == "__main__":
    sys.exit(unittest.main(verbosity=1))
