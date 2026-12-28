#!/usr/bin/env python3
"""Static lexical gate over the host's mount-table consumers: the shared-reader bindings, the call pins and the tree scan.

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

Call pins: the consumers that call the shared reader or its matchers directly are pinned file by file, and each pin fails
under a named mutation. They are `own_proc_visibility` in agent core (`read_proc_visibility`), `disk_actions` on Linux
(`read_mount_table`), the virtualization data-root and socket-bind tests (`touches_network_mount`, `under_network_mount`,
no matcher of their own), and the `ioc` and `procfetch` checked opens (`PosixFs` built from `guard.refused_mounts()`, never
default-constructed, and `ioc` answering a refused mount as `network_or_device`).

macOS reader pin: `privacy_permissions` binds its `MountFetch` seam to `read_macos_network_mounts` and calls no `getmntinfo*`
itself, and the shared macOS reader makes exactly one OS call, `getmntinfo_r_np(MNT_NOWAIT)`.

The three Linux certificates shells (protocols, scan, discover) are the strict consumers: each binds the strict read
(`read_strict_network_mounts`, an optional that is empty when the table cannot be had in full) and hands that optional on
unchanged, so a table that cannot be had in full refuses every read instead of reading as "no network mounts". A shell
holds no lenient reader, and no member access on the strict read's own call result (`.value_or(...)` there would turn an
unreadable table into an empty one). The guarded `make_fs_ops(mounts.value_or(...))` of protocols_linux.cpp is reached only
after `list_config_dir` has answered `mount_table_unreadable`, so it is not forbidden and the unmodified file is the
gate's positive control.

Tree scan: outside agents/shared, no file of agents/, server/, sdk/ or common/ names a mount-table reader of its own
(`getmntinfo*`, `getfsstat*`, `setmntent`, `getmntent*`, a /proc mountinfo or mounts path, /etc/mtab, a bare "mountinfo"
argument of an open or read call). The readers that are not yet on the shared reader sit on the frozen ALLOWED list with
the exact number of hits per token; a count above the frozen one fails (a new direct read in a listed file), a count below
it fails (stale: lower it, or delete the entry at zero), so the list only shrinks. The scan is lexical: a path assembled at
run time is not seen.

Robustness: `//` and `/* */` comments are blanked (string and character literals are kept) and whitespace is
collapsed, so a commented-out binding cannot satisfy a pin. Lexical only. The self-test feeds mutated source and
requires problems() to be non-empty for each; a mutation whose pattern is absent from the source fails loudly (stale pattern).

Usage: python3 tests/test_mount_guard_sibling_pin_lexical.py
"""
import re
import unittest
from collections import Counter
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
MOUNTINFO_LITERAL = (("a mountinfo literal", re.compile(r'"(?:[^"\n]*/)?mountinfo"')),)
# Consumers that call the shared reader directly: file -> the mutations (name, old, new) each of which must fail the pin.
OWN_PROC_VISIBILITY = "sh::fs_walk::read_proc_visibility(proc_fd, sh::kMountInfoCap)"
CALL_PINS = {
    "agents/core/src/open_descriptor_read.cpp": [
        ("the shared reader dropped", OWN_PROC_VISIBILITY, "sh::ProcVisibility::unknown"),
        ("the bound dropped", "read_proc_visibility(proc_fd, sh::kMountInfoCap)", "read_proc_visibility(proc_fd)"),
        ("a mountinfo literal of its own", "return " + OWN_PROC_VISIBILITY, 'static const char* k = "mountinfo"; return ' + OWN_PROC_VISIBILITY),
    ],
}
DISK_READ = NS + "read_mount_table({})"
PINNED["agents/plugins/disk_actions/src/disk_actions_linux.cpp"] = (
    "the Reader's mounts() as one call to the shared read_mount_table",
    (re.compile(r"\b" + re.escape(DISK_READ)),), MOUNTINFO_LITERAL + (("a private cap", re.compile(r"\bkMountTableCap\b")),))
CALL_PINS["agents/plugins/disk_actions/src/disk_actions_linux.cpp"] = [
    ("the shared reader dropped", DISK_READ, "std::optional<yuzu::shared::MountTable>{}"),
    ("a lenient network read instead", DISK_READ, NS + "read_network_mounts()"),
    ("a mountinfo literal of its own", "mounts() const {", 'mounts() const { static const char* k = "/proc/self/mountinfo";'),
    ("a private cap", "mounts() const {", "mounts() const { constexpr int kMountTableCap = 1;"),
]
MACOS_PLUGIN = "agents/plugins/privacy_permissions/src/privacy_permissions_macos.cpp"
PINNED[MACOS_PLUGIN] = (
    "the MountFetch seam bound to the shared read_macos_network_mounts",
    (re.compile(r"\bMountFetch = std::optional<std::vector<std::string>> \(\*\)\(\);"),
     re.compile(r"&\s*yuzu::shared::read_macos_network_mounts\b")),
    (("getmntinfo", re.compile(r"\bgetmntinfo\w*"), True),))
CALL_PINS[MACOS_PLUGIN] = [
    ("the shared reader dropped", "&yuzu::shared::read_macos_network_mounts", "nullptr"),
    ("a direct getmntinfo call", "&yuzu::shared::read_macos_network_mounts", "&::getmntinfo_r_np"),
    ("the seam widened back to the raw call", "std::optional<std::vector<std::string>> (*)();", "int (*)(struct statfs**, int);"),
]
VIRT = "agents/plugins/virtualization/src/"
OWN_MATCHERS = (("a plugin-local mount matcher", re.compile(r"\bpath_(?:touches_mount|is_or_under)\b"), True),)
PINNED[VIRT + "virtualization_legs.hpp"] = (
    "the data-root test through the shared touches_network_mount",
    (re.compile(r"\byuzu::shared::touches_network_mount\(root, fs\.network_mounts\)"),), OWN_MATCHERS)
PINNED[VIRT + "virtualization_runtime_parsers.hpp"] = (
    "the socket-bind test through the shared under_network_mount",
    (re.compile(r"\byuzu::shared::under_network_mount\(d, std::span<const std::string>\{&s, 1\}\)"),), OWN_MATCHERS)
CALL_PINS[VIRT + "virtualization_legs.hpp"] = [
    ("the shared matcher dropped", "yuzu::shared::touches_network_mount(root, fs.network_mounts)", "false"),
    ("a plugin-local matcher back", "const bool on_network", "bool path_touches_mount(); const bool on_network"),
]
CALL_PINS[VIRT + "virtualization_runtime_parsers.hpp"] = [
    ("the shared matcher dropped", "yuzu::shared::under_network_mount(d, std::span<const std::string>{&s, 1})", "false"),
    ("a plugin-local matcher back", "inline bool mount_exposes_runtime_socket", "inline bool path_is_or_under(); inline bool mount_exposes_runtime_socket"),
]
DEFAULT_POSIXFS = (("a default-constructed PosixFs", re.compile(r"\bPosixFs(?:\s+\w+)?\s*(?:\{\s*\}|;)"), True),)
IOC = "agents/plugins/ioc/src/"
PINNED[IOC + "ioc_plugin.cpp"] = (
    "the checked open built from the guard's refused mounts",
    (re.compile(r"\bPosixFs fs\{guard\.refused_mounts\(\)\};"),), DEFAULT_POSIXFS)
CALL_PINS[IOC + "ioc_plugin.cpp"] = [
    ("a default-constructed PosixFs", "PosixFs fs{guard.refused_mounts()};", "PosixFs fs;"),
    ("an empty mount set", "PosixFs fs{guard.refused_mounts()};", "PosixFs fs{};"),
    ("the mounts of another set", "PosixFs fs{guard.refused_mounts()};", "PosixFs fs{std::vector<std::string>{}};"),
]
PINNED[IOC + "ioc_examined.hpp"] = (
    "a refused mount answered as network_or_device",
    (re.compile(r"\bstatus == ReadStatus::mount_refused\) return \{false, \"network_or_device\"\};"),), ())
CALL_PINS[IOC + "ioc_examined.hpp"] = [
    ("the mount answer dropped", 'return {false, "network_or_device"};', 'return {false, "unreadable"};'),
]
PROCFETCH = "agents/plugins/procfetch/src/procfetch_plugin.cpp"
PINNED[PROCFETCH] = (
    "the checked open built from the guard's refused mounts",
    (re.compile(r"\bPosixFs\{guard\.refused_mounts\(\)\}\.open_checked\("),), DEFAULT_POSIXFS)
CALL_PINS[PROCFETCH] = [
    ("a default-constructed PosixFs", "PosixFs{guard.refused_mounts()}.open_checked(", "PosixFs{}.open_checked("),
    ("a named default-constructed PosixFs", "PosixFs{guard.refused_mounts()}.open_checked(", "PosixFs fs; fs.open_checked("),
]
# The one call of the shared macOS reader: the OS mount call is made in exactly one place, with the non-blocking flag.
MACOS_READER = "agents/shared/macos_network_mounts.hpp"
ONE_MACOS_CALL = "::getmntinfo_r_np(&raw, MNT_NOWAIT)"
# The direct readers not yet on the shared reader: path -> ({token: hits}, why it is not migrated here). Shrink only.
_SHARED_NEXT = "own mount-table read; moves onto the shared reader in a later change"
ALLOWED = {
    "agents/core/src/dex_linux_collector.cpp": (Counter({"/proc/mounts": 1}), _SHARED_NEXT),
    "agents/plugins/echo/src/echo_mapdrive_collector.cpp": (
        Counter({"getfsstat": 2, "/proc/mounts": 1}), _SHARED_NEXT),
    "agents/plugins/echo/src/echo_removable_collector.cpp": (Counter({"/proc/mounts": 1}), _SHARED_NEXT),
    "agents/plugins/echo/src/echo_removable_diskarb.mm": (Counter({"getfsstat": 2}), _SHARED_NEXT),
    "agents/plugins/files/src/files_actions.cpp": (Counter({"getmntinfo_r_np": 1}), _SHARED_NEXT),
    "agents/plugins/filesystem_posture/src/filesystem_posture_linux.cpp": (
        Counter({"/proc/self/mountinfo": 1}), _SHARED_NEXT),
    "agents/plugins/process_introspect/src/process_introspect_linux.cpp": (
        Counter({"/proc/self/mountinfo": 1}), _SHARED_NEXT),
    "agents/plugins/vuln_scan/src/config_checks.hpp": (Counter({"/proc/mounts": 1}), _SHARED_NEXT),
}
PINNED["agents/core/src/open_descriptor_read.cpp"] = (
    "own_proc_visibility as one call to the shared proc-visibility reader",
    (re.compile(r"\bsh::fs_walk::read_proc_visibility\(proc_fd, sh::kMountInfoCap\)"),), MOUNTINFO_LITERAL)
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
    code = re.sub(r"\s+", " ", _BLANK.sub(" ", src))  # literals blanked too: a token string is not a call
    for name, rx, *in_code in forbidden:
        if rx.search(code if in_code else t):
            out.append(f"{rel}: holds a private mount-table reader ({name})")
    return out


SCAN_ROOTS = ("agents", "server", "sdk", "common")
SCAN_SUFFIXES = (".cpp", ".hpp", ".h", ".mm", ".m")
# Cheap pre-filter: a file holding none of these substrings cannot hit either rule.
_ANY_HINT = re.compile(r"getmntinfo|getfsstat|setmntent|getmntent|mountinfo|/mounts|/etc/mtab")
_IDENT = re.compile(r"\b(getmntinfo(?:_r_np|64)?|getfsstat(?:64)?|setmntent|getmntent(?:_r)?)\b")
_LITERAL = re.compile(r'"((?:\\.|[^"\\])*)"')
_ADJACENT = re.compile(r'"((?:\\.|[^"\\])*)"\s*"((?:\\.|[^"\\])*)"')
_MOUNT_PATH = re.compile(r"^(?:/(?:[^\s\"]*/)?(?:mountinfo|mounts)|/etc/mtab)$")
_BARE_ARG = re.compile(r'\b\w*(?:open|read)\w*\s*\([^;(){}]*"mountinfo"', re.I)


def direct_reads(src):
    """Counter of direct mount-table reads in `src`: an identifier (comments and literals blanked), a mount-table path
    literal, or a bare "mountinfo" argument of an open or read call (comments blanked, adjacent literals joined)."""
    hits = Counter()
    if not _ANY_HINT.search(src):
        return hits
    for m in _IDENT.finditer(_BLANK.sub(" ", src)):
        hits[m.group(1)] += 1
    text = _BLANK.sub(lambda m: m.group(0) if m.group(0)[0] in "\"'" else " ", src)
    joined = _ADJACENT.sub(lambda m: '"' + m.group(1) + m.group(2) + '"', text)
    while joined != text:
        text, joined = joined, _ADJACENT.sub(lambda m: '"' + m.group(1) + m.group(2) + '"', joined)
    for m in _LITERAL.finditer(text):
        if _MOUNT_PATH.match(m.group(1)):
            hits[m.group(1)] += 1
    hits["mountinfo"] += len(_BARE_ARG.findall(text))
    return +hits


def scan_tree():
    found = {}
    for top in SCAN_ROOTS:
        for path in (ROOT / top).rglob("*"):
            rel = path.relative_to(ROOT).as_posix()
            if path.suffix in SCAN_SUFFIXES and not rel.startswith("agents/shared/") and path.is_file():
                hits = direct_reads(path.read_text(encoding="utf-8", errors="replace"))
                if hits:
                    found[rel] = hits
    return found


def tree_problems(rel, hits):
    frozen = ALLOWED[rel][0] if rel in ALLOWED else Counter()
    if hits == frozen:
        return []
    if rel not in ALLOWED:
        return [f"{rel}: reads the mount table directly ({dict(hits)}); use the shared reader (agents/shared/mount_table_read.hpp)"]
    out = []
    for token in sorted(set(hits) | set(frozen)):
        if hits[token] > frozen[token]:
            out.append(f"{rel}: {hits[token]} direct read(s) naming {token}, {frozen[token]} frozen: a new direct read")
        elif hits[token] < frozen[token]:
            out.append(f"{rel}: {hits[token]} direct read(s) naming {token}, {frozen[token]} frozen: stale, lower the count"
                       " (delete the entry at zero)")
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
            if rel in STRICT_SHELLS or rel in CALL_PINS:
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

    def test_call_pin_mutations_are_caught(self):
        for rel, mutations in CALL_PINS.items():
            src = read(rel)
            self.assertEqual(problems(rel, src), [])
            for name, old, new in mutations:
                with self.subTest(file=rel, mutation=name):
                    self.assertNotEqual(problems(rel, mutate(src, old, new)), [], f"mutation not caught: {name}")
            with self.subTest(file=rel, mutation="the call only in a comment"):
                self.assertNotEqual(problems(rel, "// " + OWN_PROC_VISIBILITY + "\n"), [])

    def test_the_macos_reader_makes_the_one_non_blocking_call(self):
        t = normalise(read(MACOS_READER))
        self.assertEqual(t.count(ONE_MACOS_CALL), 1)
        self.assertEqual(len(re.findall(r"\bgetmntinfo\w*", _BLANK.sub(" ", read(MACOS_READER)))), 1)
        self.assertEqual(normalise(mutate(read(MACOS_READER), "MNT_NOWAIT)", "MNT_WAIT)")).count(ONE_MACOS_CALL), 0)

    def test_the_migrated_readers_are_not_on_the_list(self):
        for rel in CALL_PINS:
            self.assertNotIn(rel, ALLOWED)

    def test_protocols_guarded_value_or_is_not_forbidden(self):
        rel = CERT + "protocols_linux.cpp"
        self.assertIn("mounts.value_or(", read(rel))  # the positive control: reached only after mount_table_unreadable
        self.assertEqual(problems(rel, read(rel)), [])

    def test_no_direct_reader_outside_the_list(self):
        found = scan_tree()
        for rel in sorted(set(found) | set(ALLOWED)):
            with self.subTest(file=rel):
                self.assertEqual(tree_problems(rel, found.get(rel, Counter())), [], HINT)

    def test_tree_scan_mutations_are_caught(self):
        unlisted = "agents/plugins/virtualization/src/virtualization_linux.cpp"
        base = read(unlisted)
        self.assertEqual(tree_problems(unlisted, direct_reads(base)), [])
        appended = {
            "getfsstat identifier": "\nint f() { return getfsstat(nullptr, 0, 0); }\n",
            "function pointer reference": "\nauto p = ::getmntinfo_r_np;\n",
            "setmntent identifier": "\nauto q = setmntent(\"/x\", \"r\");\n",
            "mountinfo path literal": '\nconst char* a = "/proc/self/mountinfo";\n',
            "mounts path literal": '\nconst char* a = "/proc/mounts";\n',
            "mtab path literal": '\nconst char* a = "/etc/mtab";\n',
            "path split across literals": '\nconst char* a = "/proc/self/"\n  "mountinfo";\n',
            "bare mountinfo argument": '\nvoid g() { fd = openat(dir, "mountinfo", 0); }\n',
        }
        for name, extra in appended.items():
            with self.subTest(mutation=name):
                self.assertNotEqual(tree_problems(unlisted, direct_reads(base + extra)), [], f"not caught: {name}")

    def test_listed_file_counts_are_exact(self):
        rel = "agents/plugins/process_introspect/src/process_introspect_linux.cpp"
        src = read(rel)
        self.assertEqual(tree_problems(rel, direct_reads(src)), [])
        for name, extra in {"identifier": "\nint f() { return getfsstat(nullptr, 0, 0); }\n",
                            "path literal": '\nconst char* a = "/proc/self/mountinfo";\n'}.items():
            with self.subTest(second_read=name):
                self.assertNotEqual(tree_problems(rel, direct_reads(src + extra)), [], f"not caught: {name}")
        with self.subTest(stale="one read removed"):
            self.assertNotEqual(tree_problems(rel, direct_reads(mutate(src, '"/proc/self/mountinfo"', '"/x"'))), [])
        with self.subTest(stale="all reads removed"):
            self.assertNotEqual(tree_problems(rel, Counter()), [])

    def test_a_count_above_zero_that_falls_is_stale(self):
        rel = "agents/plugins/echo/src/echo_removable_diskarb.mm"  # frozen at two getfsstat calls
        src = read(rel)
        self.assertEqual(tree_problems(rel, direct_reads(src)), [])
        one_left = direct_reads(mutate(src, "getfsstat(nullptr, 0, MNT_NOWAIT)", "stat_mounts(nullptr, 0, MNT_NOWAIT)"))
        self.assertEqual(one_left["getfsstat"], 1)  # two falls to one, not to zero
        self.assertNotEqual(tree_problems(rel, one_left), [])

    def test_negative_controls_are_not_reads(self):
        controls = (
            '\n// reads /proc/self/mountinfo and calls getmntinfo_r_np(&raw, MNT_NOWAIT)\n',
            '\nconst auto t = make_token("linux", "mountinfo", Cause::unreadable);\n',
            '\nconst char* tok = "mounts:getmntinfo_failed";\n',
            '\nconst char* names[] = {"fd", "fdinfo", "mountinfo", "cwd"};\n',
            '\nconst char* d = "walk /opt; network mounts skipped via " "/proc/self/mountinfo";\n',
        )
        for extra in controls:
            with self.subTest(control=extra.strip()):
                self.assertEqual(direct_reads("void f();" + extra), Counter())
        reserved = "agents/plugins/files/src/filesystem_reserved_paths.hpp"
        self.assertEqual(direct_reads(read(reserved)), Counter())

    def test_comment_does_not_satisfy_the_pin(self):
        rel = "agents/plugins/remote_access_audit/src/remote_access_audit_linux.cpp"
        self.assertNotEqual(problems(rel, "// " + NS + "whole_mounts(" + NS + "read_network_mounts())\n"), [])


if __name__ == "__main__":
    unittest.main()
