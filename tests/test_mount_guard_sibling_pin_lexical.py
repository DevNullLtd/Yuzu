#!/usr/bin/env python3
"""Static lexical gate over the Linux mount-table consumers of five plugins.

The shared reader (agents/shared/mount_table_read.hpp) is the one place that streams the mount table to its own bounds.
Each production binding below takes its table from it:

  * remote_access_audit and virtualization pass `whole_mounts(read_network_mounts())`, the composition that answers
    nullopt when the table is not had in full;
  * the runtimes and middleware parser headers build their production config from `whole_mounts(read_mounts())`, where
    `read_mounts` defaults to `read_network_mounts`, so a table not had in full refuses the walk;
  * the files plugin passes `read_network_mounts()` to `mount_list_from(read.complete, ...)`, which discards a
    partial table.

No file holds a private reader: no `kMountinfoCap`, no `read_strict_network_mounts`, and no open or read call that
names a mountinfo path.

Robustness: `//` and `/* */` comments are blanked (string and character literals are kept) and whitespace is
collapsed, so a commented-out binding cannot satisfy a pin. Lexical only. The self-test feeds mutated source and
requires problems() to be non-empty for each; a mutation whose pattern is absent from the source fails loudly (stale pattern).

Usage: python3 tests/test_mount_guard_sibling_pin_lexical.py
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NS = r"yuzu::shared::fs_walk::"
WHOLE = re.compile(r"\b" + NS + r"whole_mounts\(\s*" + NS + r"read_network_mounts\(\s*\)\s*\)")
READ = re.compile(r"\b" + NS + r"read_network_mounts\(\s*\)")
CONFIG_WHOLE = re.compile(r"\b" + NS + r"whole_mounts\(\s*read_mounts\(\s*\)\s*\)")
CONFIG_DEFAULT = re.compile(r"\(\s*\*\s*read_mounts\s*\)\s*\(\s*\)\s*=\s*&\s*" + NS + r"read_network_mounts\b")
LIST_FROM = re.compile(r"\bmount_list_from\(\s*read\.complete\s*,\s*std::move\(\s*read\.mounts\s*\)\s*\)")
PRIVATE = (
    ("kMountinfoCap", re.compile(r"\bkMountinfoCap\b")),
    ("read_strict_network_mounts", re.compile(r"\bread_strict_network_mounts\b")),
    ("an open or read call naming mountinfo",
     re.compile(r"\b(?:open|openat|ifstream|fopen|read_source)\s*\([^;]*mountinfo")),
)
PINNED = {  # file -> (label, the patterns the file must all hold; None: the files plugin's two-part binding)
    "agents/plugins/remote_access_audit/src/remote_access_audit_linux.cpp": ("whole_mounts(read_network_mounts())", (WHOLE,)),
    "agents/plugins/virtualization/src/virtualization_linux.cpp": ("whole_mounts(read_network_mounts())", (WHOLE,)),
    "agents/plugins/runtimes/src/runtimes_linux_parsers.hpp": (
        "whole_mounts(read_mounts()) with the shared default reader", (CONFIG_WHOLE, CONFIG_DEFAULT)),
    "agents/plugins/middleware/src/middleware_linux_parsers.hpp": (
        "whole_mounts(read_mounts()) with the shared default reader", (CONFIG_WHOLE, CONFIG_DEFAULT)),
    "agents/plugins/files/src/files_actions.cpp": ("read_network_mounts() then mount_list_from(read.complete, ...)", None),
}
HINT = (" (this gate pins the mount-table consumers to the shared reader; if a binding was legitimately"
        " restructured, update tests/test_mount_guard_sibling_pin_lexical.py)")

_BLANK = re.compile(r'"(?:\\.|[^"\\])*"|' + r"'(?:\\.|[^'\\])'" + r"|//[^\n]*|/\*.*?\*/", re.S)


def normalise(src):
    """Blank // and /* */ comments (literals kept), then collapse whitespace."""
    kept = _BLANK.sub(lambda m: m.group(0) if m.group(0)[0] in "\"'" else " ", src)
    return re.sub(r"\s+", " ", kept)


def problems(rel, src):
    t = normalise(src)
    label, pats = PINNED[rel]
    out = []
    if pats is not None:
        for pat in pats:
            if not pat.search(t):
                out.append(f"{rel}: must read the mount table through {label}")
    else:
        if not READ.search(t):
            out.append(f"{rel}: must call {NS}read_network_mounts()")
        if not LIST_FROM.search(t):
            out.append(f"{rel}: must hand the read to {label}")
    for name, rx in PRIVATE:
        if rx.search(t):
            out.append(f"{rel}: holds a private mount-table reader ({name})")
    return out


def mutate(src, old, new):
    """Replace every `old`; an absent pattern fails loudly."""
    assert old in src, f"stale mutation pattern: {old!r}"
    return src.replace(old, new)


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


class MountGuardSiblingPin(unittest.TestCase):
    def test_bindings_are_pinned(self):
        for rel in PINNED:
            with self.subTest(file=rel):
                self.assertEqual(problems(rel, read(rel)), [], HINT)

    def test_mutations_are_caught(self):
        for rel, (_, pats) in PINNED.items():
            src = read(rel)
            if pats is not None:
                cases = {
                    "composition removed": mutate(src, "whole_mounts(", "("),
                    "composition only in a comment": re.sub(pats[0], lambda m: "/* " + m.group(0) + " */ nullptr", src),
                }
                if NS + "read_network_mounts()" in src:
                    cases["reader removed"] = mutate(src, NS + "read_network_mounts()", "std::vector<int>{}")
                else:  # a parser header: the production reader is the default of its injected one
                    cases["default reader replaced"] = mutate(src, "= &" + NS + "read_network_mounts", "= nullptr")
            else:
                cases = {
                    "reader removed": mutate(src, NS + "read_network_mounts()", "MountRead{}"),
                    "completeness flag dropped": mutate(src, "mount_list_from(read.complete,", "mount_list_from(true,"),
                }
            cases["private cap added"] = src + "\nstatic constexpr int kMountinfoCap = 1;\n"
            cases["strict reader added"] = src + "\nvoid f() { read_strict_network_mounts(); }\n"
            cases["direct open added"] = src + '\nvoid g() { auto f = ::fopen("/proc/self/mountinfo", "r"); }\n'
            for name, mutated in cases.items():
                with self.subTest(file=rel, mutation=name):
                    self.assertNotEqual(problems(rel, mutated), [], f"mutation not caught: {name}")

    def test_comment_does_not_satisfy_the_pin(self):
        rel = "agents/plugins/remote_access_audit/src/remote_access_audit_linux.cpp"
        self.assertNotEqual(problems(rel, "// " + NS + "whole_mounts(" + NS + "read_network_mounts())\n"), [])


if __name__ == "__main__":
    unittest.main()
