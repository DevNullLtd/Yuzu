#!/usr/bin/env python3
"""ADR-0073 D1 completeness gate: every status-tag key the agent core can emit is classified.

`common/include/yuzu/status_tag_classes.hpp` classifies a key it does not list as STATE by
default, so an unlisted plugin fact degrades to "sent on change" rather than being dropped. That
default must never hide a key the agent CORE emits: a new interval-like key added without a table
edit would silently become a state key, and a state key whose value moves every beat churns the
digest on every heartbeat. D1: "A unit test fails if any key the agent core can emit is not
explicitly listed." This is that test.

What it checks, over every `.cpp`/`.hpp`/`.h` under `agents/core/src` and `agents/core/include`:

  1. Every complete key literal (a string literal, raw strings included, whose content starts
     `yuzu.`, holds no whitespace, and does not end in `.` or `_`) is listed EXACTLY in the header's kIntervalKeys or kStateKeys. A declared prefix does not
     excuse a complete static key: static keys are listed one by one.
  2. Every prefix literal (one ending in `.` or `_`, the head of a key built by concatenation) is
     one of the header's kStatePrefixes.
  3. Every key the header lists, and every prefix it declares, still appears as a literal in the
     agent core (no stale entries).
  4. kStateKeys is in byte order and has no duplicates; the interval and state lists are disjoint.

The header's three lists are read between their `// BEGIN <name>` and `// END <name>` markers.

Lexical only. Comments (`//` and `/* */`) are removed by a small scanner that knows string,
character (including u/U/L/u8-prefixed) and raw-string literals and C++14 digit separators
(`1'000`), so a `//` inside a string does not hide the rest of the line.
Blind spots: a key spelled without the `yuzu.` literal at its head (for example assembled from two
variables or a format string), a key emitted outside agents/core (plugins reach the heartbeat only
through `yuzu.plugin.<p>.` facts, plugin_heartbeat_tags.hpp), a literal inside `#if 0`, and
adjacent-literal concatenation (`"yuzu." "x"` is seen as the prefix `yuzu.`). A
`"yuzu.` literal that is not a tag key at all would have to be listed too: a loud false-red, never
a false-green. The self-test applies in-memory mutations and requires each to be caught.

Usage: python3 tests/test_status_tag_classes_complete.py
"""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HEADER = ROOT / "common" / "include" / "yuzu" / "status_tag_classes.hpp"
SCAN_DIRS = [ROOT / "agents" / "core" / "src", ROOT / "agents" / "core" / "include"]
SUFFIXES = {".cpp", ".hpp", ".h"}
TAG = "test_status_tag_classes_complete"

RAW_OPEN = re.compile(r'(?:u8|[uUL])?R"([^ ()\\\t\n]{0,16})\(')


def string_literals(text):
    """The contents of every string literal in C/C++ source, comments skipped.

    A small scanner, not a regex over lines: it tracks // and /* */ comments, ordinary string and
    character literals (with escapes) and raw strings R"d(...)d", so a `//` inside a string is
    not taken for a comment and a literal inside a block comment is not taken for code.
    """
    out = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
        elif c == '"' or c == "R":
            m = RAW_OPEN.match(text, i) if c == "R" or text[i - 1:i] in ("u", "U", "L", "8") else None
            if c == "R" and m:
                close = ")" + m.group(1) + '"'
                j = text.find(close, m.end())
                end = n if j < 0 else j
                out.append(text[m.end():end])
                i = n if j < 0 else j + len(close)
            elif c == '"':
                j = i + 1
                buf = []
                while j < n and text[j] != '"' and text[j] != "\n":
                    if text[j] == "\\" and j + 1 < n:
                        buf.append(text[j:j + 2])
                        j += 2
                    else:
                        buf.append(text[j])
                        j += 1
                out.append("".join(buf))
                i = j + 1
            else:
                i += 1
        elif c == "'" and re.search(r"(?<![A-Za-z0-9_.])[0-9][A-Za-z0-9_.']*$", text[max(0, i - 64):i]):
            i += 1  # a C++14 digit separator: the token before it is a number (1'000, 0x1'F)
        elif c == "'":
            j = i + 1
            while j < n and text[j] != "'" and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            i = j + 1
        else:
            i += 1
    return out


def header_list(text, name):
    m = re.search(r"// BEGIN %s\b(.*?)// END %s\b" % (name, name), text, re.S)
    if not m:
        return None
    # Only the lines that are list entries: `    "yuzu.x",`
    return re.findall(r'^\s*"([^"]+)",\s*$', m.group(1), re.M)


def agent_literals(files):
    """{literal: [path, ...]}: every string literal under the scanned sources that starts `yuzu.`."""
    found = {}
    for path, text in files:
        for lit in string_literals(text):
            # A key has no whitespace; a literal with any is prose (a log or error message).
            if lit.startswith("yuzu.") and not any(ch.isspace() for ch in lit):
                found.setdefault(lit, []).append(path)
    return found


def problems(header_text, files):
    out = []
    interval = header_list(header_text, "kIntervalKeys")
    state = header_list(header_text, "kStateKeys")
    prefixes = header_list(header_text, "kStatePrefixes")
    for name, lst in (("kIntervalKeys", interval), ("kStateKeys", state),
                      ("kStatePrefixes", prefixes)):
        if not lst:
            out.append("%s: no entries found between its BEGIN/END markers" % name)
    if out:
        return out
    if len(interval) != 6:
        out.append("kIntervalKeys has %d entries; ADR-0073 D1 names exactly six" % len(interval))
    if state != sorted(state, key=lambda s: s.encode()):
        out.append("kStateKeys is not in byte order")
    if len(set(state)) != len(state):
        out.append("kStateKeys has duplicates")
    both = set(interval) & set(state)
    if both:
        out.append("keys in both classes: %s" % sorted(both))
    exact = set(interval) | set(state)

    lits = agent_literals(files)
    if not lits:
        out.append("no `\"yuzu.` literal found under agents/core: the scan is broken")
        return out
    for lit, where in sorted(lits.items()):
        if lit.endswith(".") or lit.endswith("_"):
            if lit not in prefixes:
                out.append("prefix literal %r (%s) is not a declared kStatePrefixes entry"
                           % (lit, where[0]))
        elif lit not in exact:
            out.append("key %r (%s) is not listed in kIntervalKeys or kStateKeys" % (lit, where[0]))
    for k in sorted(exact):
        if k not in lits:
            out.append("listed key %r no longer appears in agents/core (stale entry)" % k)
    for p in prefixes:
        if p not in lits:
            out.append("declared prefix %r no longer appears in agents/core (stale entry)" % p)
    return out


def load():
    header_text = HEADER.read_text(encoding="utf-8")
    files = []
    for d in SCAN_DIRS:
        for p in sorted(d.rglob("*")):
            if p.suffix in SUFFIXES and p.is_file():
                files.append((str(p.relative_to(ROOT)), p.read_text(encoding="utf-8",
                                                                    errors="replace")))
    return header_text, files


class SelfTest(unittest.TestCase):
    """Each mutation of the real inputs must produce at least one problem."""

    def setUp(self):
        self.header, self.files = load()

    def test_clean_tree_passes(self):
        self.assertEqual(problems(self.header, self.files), [])

    def test_new_unlisted_key_is_caught(self):
        files = self.files + [("agents/core/src/new.cpp", 'tags["yuzu.brand_new_key"] = "1";')]
        self.assertTrue(any("brand_new_key" in p for p in problems(self.header, files)))

    def test_new_prefix_is_caught(self):
        files = self.files + [("agents/core/src/new.cpp", 'tags["yuzu.family." + n] = v;')]
        self.assertTrue(any("yuzu.family." in p for p in problems(self.header, files)))

    def test_key_dropped_from_header_is_caught(self):
        header = self.header.replace('    "yuzu.healthy",\n', "", 1)
        self.assertNotEqual(header, self.header, "stale mutation: yuzu.healthy entry not found")
        self.assertTrue(any("yuzu.healthy" in p for p in problems(header, self.files)))

    def test_stale_header_entry_is_caught(self):
        header = self.header.replace('    "yuzu.healthy",\n',
                                     '    "yuzu.healthy",\n    "yuzu.hm_gone",\n', 1)
        self.assertTrue(any("yuzu.hm_gone" in p for p in problems(header, self.files)))

    def test_unsorted_state_list_is_caught(self):
        header = self.header.replace('    "yuzu.agent_version",\n    "yuzu.arch",\n',
                                     '    "yuzu.arch",\n    "yuzu.agent_version",\n', 1)
        self.assertNotEqual(header, self.header, "stale mutation: first two state keys moved")
        self.assertTrue(any("byte order" in p for p in problems(header, self.files)))

    def test_comment_mention_does_not_count(self):
        files = self.files + [("agents/core/src/new.cpp",
                               '// see "yuzu.only_in_a_comment"\n/* and "yuzu.in_a_block" */')]
        self.assertEqual(problems(self.header, files), [])

    def test_slashes_inside_a_string_do_not_hide_a_key(self):
        files = self.files + [("agents/core/src/new.cpp",
                               'f("http://x", tags["yuzu.after_a_url"]);')]
        self.assertTrue(any("after_a_url" in p for p in problems(self.header, files)))

    def test_digit_separator_does_not_hide_a_key(self):
        files = self.files + [("agents/core/src/new.cpp",
                               'auto x = 1\'000; tags["yuzu.after_a_separator"] = v;')]
        self.assertTrue(any("after_a_separator" in p for p in problems(self.header, files)))

    def test_keyword_before_char_literal_is_still_a_literal(self):
        # case'"': is a character literal after a keyword, not a digit separator.
        files = self.files + [("agents/core/src/new.cpp",
                               'switch (c) { case\'"\': break; } tags["yuzu.after_a_case"] = v;')]
        self.assertTrue(any("after_a_case" in p for p in problems(self.header, files)))

    def test_prefixed_char_literal_is_still_a_literal(self):
        # u'"' is a character literal holding a quote; it must not open a string.
        files = self.files + [("agents/core/src/new.cpp",
                               'char16_t q = u\'"\'; tags["yuzu.after_a_char16"] = v;')]
        self.assertTrue(any("after_a_char16" in p for p in problems(self.header, files)))

    def test_raw_string_and_hyphen_keys_are_seen(self):
        files = self.files + [("agents/core/src/new.cpp",
                               'tags[R"(yuzu.raw_key)"] = "1"; tags["yuzu.has-hyphen"] = "1";')]
        found = problems(self.header, files)
        self.assertTrue(any("raw_key" in p for p in found))
        self.assertTrue(any("has-hyphen" in p for p in found))

    def test_stale_prefix_is_caught(self):
        header = self.header.replace('    "yuzu.sync.",\n', '    "yuzu.sync.",\n    "yuzu.gone.",\n', 1)
        self.assertNotEqual(header, self.header, "stale mutation: yuzu.sync. prefix not found")
        self.assertTrue(any("yuzu.gone." in p for p in problems(header, self.files)))

    def test_duplicate_and_overlap_are_caught(self):
        dup = self.header.replace('    "yuzu.healthy",\n', '    "yuzu.healthy",\n    "yuzu.healthy",\n', 1)
        self.assertTrue(any("duplicates" in p for p in problems(dup, self.files)))
        overlap = self.header.replace('    "yuzu.healthy",\n',
                                      '    "yuzu.healthy",\n    "yuzu.perf_cpu_pct",\n', 1)
        self.assertTrue(any("both classes" in p for p in problems(overlap, self.files)))

    def test_interval_count_change_is_caught(self):
        header = self.header.replace('    "yuzu.perf_cpu_pct",\n', "", 1)
        self.assertNotEqual(header, self.header, "stale mutation: interval entry not found")
        self.assertTrue(any("exactly six" in p for p in problems(header, self.files)))


def main():
    header_text, files = load()
    found = problems(header_text, files)
    if found:
        for p in found:
            print("%s: FAIL: %s" % (TAG, p))
        print("%s: update common/include/yuzu/status_tag_classes.hpp in the change that emits the key"
              % TAG)
        return 1
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(SelfTest)
    result = unittest.TextTestRunner(stream=sys.stderr, verbosity=1).run(suite)
    if not result.wasSuccessful():
        print("%s: FAIL: self-test" % TAG)
        return 1
    print("%s: OK (%d files scanned)" % (TAG, len(files)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
