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

And in agents/core/src/spark_file.cpp (the Windows mechanism, read as text on every platform):

  4. the floor accessor `sentinel_floor()` is defined exactly once and its body is exactly
     `return std::chrono::milliseconds(sentinel_floor_ms_.load(std::memory_order_relaxed));`:
     it reads its own atomic and nothing else;
  5. `sentinel_floor_ms_` is declared once, seeded from `fsn::kSentinelFloor.count()`, and is
     stored to at exactly one site, which is guarded by `c.sentinel_floor.count() > 0` (the
     test control can shorten or lengthen the floor but never make it zero).

WHAT THIS CANNOT PROVE: it is lexical. It does not prove that spark_file.cpp passes
`sentinel_floor()` (and not some other value) at every call of the pure functions; the Windows
cases that observe the floor with the periodic check off are the pin for that.

Usage: python3 tests/test_file_sentinel_floor_lexical.py
"""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HEADER = ROOT / "agents" / "core" / "src" / "spark_file_sentinel.hpp"
MECHANISM = ROOT / "agents" / "core" / "src" / "spark_file.cpp"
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


ACCESSOR = re.compile(
    r"std::chrono::milliseconds sentinel_floor\(\) const \{ (.*?) \}")
ACCESSOR_BODY = ("return std::chrono::milliseconds("
                 "sentinel_floor_ms_.load(std::memory_order_relaxed));")
ATOM_DECL = "std::atomic<std::int64_t> sentinel_floor_ms_{fsn::kSentinelFloor.count()};"
ATOM_STORE = re.compile(r"sentinel_floor_ms_\s*\.\s*store\(|sentinel_floor_ms_\s*=[^=]")
GUARDED_STORE = ("if (c.sentinel_floor.count() > 0) "
                 "sentinel_floor_ms_.store(c.sentinel_floor.count(), std::memory_order_relaxed);")


def mechanism_problems(raw):
    """Every way spark_file.cpp's text breaks checks 4 and 5."""
    problems = []
    src = normalise(raw)
    bodies = ACCESSOR.findall(src)
    if len(bodies) != 1:
        problems.append(f"expected exactly one `sentinel_floor() const` definition, found {len(bodies)}")
    elif bodies[0].strip() != ACCESSOR_BODY:
        problems.append("sentinel_floor() must return its own atomic and nothing else; its body is: "
                        + bodies[0].strip())
    if src.count(ATOM_DECL) != 1:
        problems.append("expected exactly one `" + ATOM_DECL + "`")
    stores = ATOM_STORE.findall(src)
    if len(stores) != 1:
        problems.append(f"sentinel_floor_ms_ must be written at exactly one site, found {len(stores)}")
    if src.count(GUARDED_STORE) != 1:
        problems.append("the one store to sentinel_floor_ms_ must be `" + GUARDED_STORE + "`")
    return problems


MECH_MUTATIONS = [
    ("the accessor reads the periodic interval",
     "return std::chrono::milliseconds(sentinel_floor_ms_.load(std::memory_order_relaxed));",
     "return path_verify_interval();"),
    ("the accessor takes the smaller of the floor and the periodic interval",
     "return std::chrono::milliseconds(sentinel_floor_ms_.load(std::memory_order_relaxed));",
     "return (std::min)(std::chrono::milliseconds(sentinel_floor_ms_.load("
     "std::memory_order_relaxed)), path_verify_interval());"),
    ("the atomic seeded from the periodic default",
     "std::atomic<std::int64_t> sentinel_floor_ms_{fsn::kSentinelFloor.count()};",
     "std::atomic<std::int64_t> sentinel_floor_ms_{kFilePathVerifyInterval.count()};"),
    ("the control can store zero",
     "if (c.sentinel_floor.count() > 0) // zero or negative: unchanged, so the floor is never zero",
     "if (c.sentinel_floor.count() >= 0)"),
    ("a second store that copies the periodic interval",
     "sentinel_fail_hook_ = std::move(c.sentinel_fail_hook); // only under mu_",
     "sentinel_floor_ms_.store(path_verify_ms_.load()); "
     "sentinel_fail_hook_ = std::move(c.sentinel_fail_hook);"),
]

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

    def test_mechanism_floor_accessor_holds(self):
        problems = mechanism_problems(MECHANISM.read_text(encoding="utf-8"))
        self.assertEqual(problems, [], "\n".join(problems) + HINT)

    def test_mechanism_mutations_turn_the_gate_red(self):
        raw = MECHANISM.read_text(encoding="utf-8")
        for label, anchor, replacement in MECH_MUTATIONS:
            with self.subTest(mutation=label):
                self.assertEqual(raw.count(anchor), 1,
                                 f"stale mutation anchor for '{label}': {anchor!r}" + HINT)
                self.assertNotEqual(mechanism_problems(raw.replace(anchor, replacement)), [],
                                    f"mutation '{label}' was not caught" + HINT)

    def test_comment_cannot_satisfy_the_declaration_check(self):
        # The declaration moved into a comment must not count as the declaration.
        anchor = "inline constexpr std::chrono::milliseconds kSentinelFloor{5'000};"
        self.assertEqual(self.raw.count(anchor), 1)
        mutated = self.raw.replace(anchor, "// " + anchor)
        self.assertTrue(any("exactly one" in p for p in header_problems(mutated)))


if __name__ == "__main__":
    sys.exit(unittest.main(verbosity=1))
