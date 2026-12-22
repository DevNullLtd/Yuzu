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

No file of those five holds a private reader: no `kMountinfoCap`, no `read_strict_network_mounts`, and no open or read
call that names a mountinfo path.

The three Linux certificates shells (protocols, scan, discover) are the strict consumers: each binds the strict read
(`read_strict_network_mounts`, an optional that is empty when the table cannot be had in full) and hands that optional on
unchanged, so a table that cannot be had in full refuses every read instead of reading as "no network mounts". A shell
holds no lenient reader, and no member access on the strict read's own call result (`.value_or(...)` there would turn an
unreadable table into an empty one). The guarded `make_fs_ops(mounts.value_or(...))` of protocols_linux.cpp is reached only
after `list_config_dir` has answered `mount_table_unreadable`, so it is not forbidden and the unmodified file is the
gate's positive control.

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
STRICT = r"\b" + NS + r"read_strict_network_mounts\s*\("
SHELL_FORBIDDEN = (PRIVATE[0], PRIVATE[2]) + (  # kMountinfoCap and an open naming mountinfo; the strict read itself is required here
    ("a lenient reader (read_network_mounts)", re.compile(r"\bread_network_mounts\s*\(")),
    ("a lenient reader (read_mount_table)", re.compile(r"\bread_mount_table\s*\(")),
    ("a member access on the strict read's own result",
     re.compile(r"\bread_strict_network_mounts\s*\([^()]*\)\s*\.\s*(?:value_or|value|or_else)\b")),
)
CERT = "agents/plugins/certificates/src/"
PINNED = {  # file -> (label, the patterns the file must all hold; None: the files plugin's two-part binding, forbidden)
    "agents/plugins/remote_access_audit/src/remote_access_audit_linux.cpp": (
        "whole_mounts(read_network_mounts())", (WHOLE,), PRIVATE),
    "agents/plugins/virtualization/src/virtualization_linux.cpp": (
        "whole_mounts(read_network_mounts())", (WHOLE,), PRIVATE),
    "agents/plugins/runtimes/src/runtimes_linux_parsers.hpp": (
        "whole_mounts(read_mounts()) with the shared default reader", (CONFIG_WHOLE, CONFIG_DEFAULT), PRIVATE),
    "agents/plugins/middleware/src/middleware_linux_parsers.hpp": (
        "whole_mounts(read_mounts()) with the shared default reader", (CONFIG_WHOLE, CONFIG_DEFAULT), PRIVATE),
    "agents/plugins/files/src/files_actions.cpp": (
        "read_network_mounts() then mount_list_from(read.complete, ...)", None, PRIVATE),
    CERT + "protocols_linux.cpp": ("the strict read, its optional handed to make_posix_boundaries", (
        re.compile(r"\bconst RefusedMounts mounts = " + NS + r"read_strict_network_mounts\(16 \* 1024 \* 1024\);"),
        re.compile(r"\bmake_posix_boundaries\(mounts,")), SHELL_FORBIDDEN),
    CERT + "certificates_scan_linux.cpp": ("the strict read bound to the scan inputs", (
        re.compile(r"\bin\.network_mounts = " + NS + r"read_strict_network_mounts\(kMountTableCap\);"),), SHELL_FORBIDDEN),
    CERT + "certificates_discover_linux.cpp": ("the strict read handed to linux_store_plan", (
        re.compile(r"\blinux_store_plan\(\s*" + NS + r"read_strict_network_mounts\(kMountTableCap\)\s*,"),), SHELL_FORBIDDEN),
}
STRICT_SHELLS = tuple(rel for rel in PINNED if rel.startswith(CERT))
HINT = (" (this gate pins the mount-table consumers to the shared reader; if a binding was legitimately"
        " restructured, update tests/test_mount_guard_sibling_pin_lexical.py)")

_BLANK = re.compile(r'"(?:\\.|[^"\\])*"|' + r"'(?:\\.|[^'\\])'" + r"|//[^\n]*|/\*.*?\*/", re.S)


def normalise(src):
    """Blank // and /* */ comments (literals kept), then collapse whitespace."""
    kept = _BLANK.sub(lambda m: m.group(0) if m.group(0)[0] in "\"'" else " ", src)
    return re.sub(r"\s+", " ", kept)


def problems(rel, src):
    t = normalise(src)
    label, pats, forbidden = PINNED[rel]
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
    for name, rx in forbidden:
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
        for rel, (_, pats, _) in PINNED.items():
            if rel in STRICT_SHELLS:
                continue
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

    def test_certificates_shell_mutations_are_caught(self):
        strict = NS + "read_strict_network_mounts("
        fallback = ".value_or(std::vector<std::string>{})"
        for rel in STRICT_SHELLS:
            src = read(rel)
            call = re.search(re.escape(strict) + r"[^()]*\)", src).group(0)
            cases = {
                "reader swapped for read_network_mounts": mutate(src, strict, NS + "read_network_mounts("),
                "reader swapped for read_mount_table": mutate(src, strict, NS + "read_mount_table("),
                "fallback on the strict read's result": mutate(src, call, call + fallback),
                "binding only in a comment": re.sub(r"(" + re.escape(call) + r")", r"/* \1 */ nullptr", src, count=1),
            }
            if rel.endswith("protocols_linux.cpp"):
                cases["optional replaced by a fallback at the boundaries"] = mutate(
                    src, "make_posix_boundaries(mounts,", "make_posix_boundaries(mounts" + fallback + ",")
            for name, mutated in cases.items():
                with self.subTest(file=rel, mutation=name):
                    self.assertNotEqual(problems(rel, mutated), [], f"mutation not caught: {name}")

    def test_protocols_guarded_value_or_is_not_forbidden(self):
        rel = CERT + "protocols_linux.cpp"
        self.assertIn("mounts.value_or(", read(rel))  # the positive control: reached only after mount_table_unreadable
        self.assertEqual(problems(rel, read(rel)), [])

    def test_comment_does_not_satisfy_the_pin(self):
        rel = "agents/plugins/remote_access_audit/src/remote_access_audit_linux.cpp"
        self.assertNotEqual(problems(rel, "// " + NS + "whole_mounts(" + NS + "read_network_mounts())\n"), [])


if __name__ == "__main__":
    unittest.main()
