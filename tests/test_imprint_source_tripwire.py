#!/usr/bin/env python3
"""Imprint source tripwire (ADR-3019, ADR-3008): what the plugin's own text may not contain.

Over agents/plugins/imprint/src/*.{cpp,hpp}, with comments and string/char literals blanked.

What this build reads: the store (through sqlite), the directories and file stamps of the volumes it
indexes (through the shared walker over agent core's bounded reads) and the digests of those files (agent
core's too). The calls the plugin does make of the device's volumes have ONE
home file, named below; a call anywhere else is a finding.

  (a) no directory enumeration of its own: opendir, readdir, scandir, fts, nftw, getdents,
      getattrlistbulk, FindFirstFile/FindNextFile, NtQueryDirectoryFile and std::filesystem's
      (recursive_)directory_iterator. The one shared walker (`walk_ordered`) is called only in
      imprint_baseline.cpp;
  (a2) the volume list is read only in imprint_fs_win.cpp.
      The mount table, every listing, stamp and hash are agent core's (yuzu/agent/walk_read.hpp, ADR-3008), so the plugin names
      none of the walker's legs, hashers or opens: PosixFs, open_checked, match_facts, hash_stream_bounded,
      WinDirLeg, open_file_attributes_at, hash_file_handle_bounded, ScopedExposedPlaceholderView,
      read_mount_table, hash_fd_regular, open_file_read_at, open_file_no_reparse;
  (b) no process spawn: system, popen, fork, vfork, exec*, posix_spawn, CreateProcess*, ShellExecute*,
      WinExec, and no include of the argv runner;
  (c) no detached thread (`.detach(` or `->detach(`), and no thread of any other spelling than the
      one std::thread member of the maintenance worker (std::jthread, std::async, pthread_create,
      CreateThread, _beginthread*, dispatch_async): exactly one `std::thread`, in
      imprint_maintenance.hpp;
  (d) no file-content open in plugin text: no fstream, fopen, freopen, openat, creat, a global
      ::open, CreateFile*, mmap, and no spelling of the agent-core content read. The store is
      opened through sqlite and no other file is read;
  (e) the worker joins in its destructor: the maintenance header holds a `join` call;
  (f) the two entries the agent calls, `init` and `execute`, each run their body inside the shared
      containment (`contained(` or `execute_contained(`), so no exception crosses the C ABI;
  (g) no write to a file's mode, owner, flags, security descriptor, attributes, extended attributes or
      times: chmod, fchmod*, lchmod, chown*, chflags*, SetFileSecurity, Set*SecurityInfo, SetFileAttributes,
      SetFileTime, SetFileInformationByHandle, NtSetInformationFile, NtSetEaFile, *setxattr, *removexattr,
      setattrlist*, utime*, futimes, futimens, utimensat. A walk that indexes a device changes none of what
      it reads; the plugin's own store is made owner-only by ONE `fs::permissions` call, whose only home is
      imprint_db.cpp (a read of a mode, `.permissions()`, is not a write).

  (h2) no bounded call is made without the flag a shutdown sets: the free-space probe is never called with a
      null flag, so a configure's probe ends with the plugin;
  (h) no cancel flag is ever cleared: a step's flag is set by a committed configure or by shutdown, and a hash
      worker that outlives its caller keeps that flag, so a `store(false` or `exchange(false` on an atomic in
      plugin text is a finding;

  (i) a lookup reads only the store: imprint_find.hpp, imprint_rows.hpp and the bodies of `do_find` and `do_status`
      make no log call (a lookup's digests are never written to a log, and a refusal names a closed token only), no
      call that makes a filesystem, a scope or a plan (make_unit_fs, plan_of_host, make_fs_scope), no hash and no
      digest step (hash, digest_one, digest_files), and no sleep: the waiting is the queue's own condition
      variable. A file is read again only by the worker, on the lookup's behalf (ADR-3019 D12).

  (j) the plugin seals, verifies and names no tag call: no include of walk_tag.hpp or file_tag_codec.hpp (the
      tag rules and the codec are agent core's, run inside the walk's own hash), no `.mac(` or `.verify(` call
      on a key, and no privilege name (a backup-intent open flag, a token open, a privilege adjustment or a
      privilege constant). The plugin holds the device tag key and hands it to the walk; it reads no byte of it.

  (k) a hash in flight stops when the tag switch goes off (ADR-3019 D14): the step makes its cancel flag with
      `flags.begin(`, that same flag is the last argument of `make_boundary(` (so the tag key open, every stamp
      and every hash take it), and a committed configure calls `steps->interrupt()` after `update_settings(`,
      which sets it.

Stated limits: lexical only. A call through a wrapper with another name is not seen; (d) does not
see sqlite's own opens. The self-tests plant each violation in memory and require it flagged, and
require comments and literals not to be sites.
"""
import functools
import pathlib
import re
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "agents" / "plugins" / "imprint" / "src"
THREAD_HOME = "imprint_maintenance.hpp"

WALK = re.compile(
    r"\b(opendir|fdopendir|readdir(?:_r)?|scandir|fts_open|fts_read|nftw|ftw|getdents(?:64)?"
    r"|getattrlistbulk|FindFirstFile(?:Ex)?[AW]?|FindNextFile[AW]?|NtQueryDirectoryFile(?:Ex)?"
    r"|(?:recursive_)?directory_iterator)\b")
SPAWN = re.compile(
    r"\b(system|_wsystem|popen|_popen|fork|vfork|execl|execlp|execle|execv|execvp|execve|fexecve"
    r"|_?wexec\w+|posix_spawnp?|CreateProcess(?:AsUser|WithLogon|WithToken)?[AW]?"
    r"|ShellExecute(?:Ex)?[AW]?|WinExec)\s*\(")
RUNNER = re.compile(r'^[ \t]*#[ \t]*include[ \t]*[<"][^<>"\n]*\b(?:subprocess_runner|argv_runner)\w*\.hpp[>"]', re.M)
DETACH = re.compile(r"(?:\.|->)\s*detach\s*\(")
OTHER_THREAD = re.compile(
    r"\b(std::jthread|std::async|pthread_create|CreateThread|_beginthread(?:ex)?|dispatch_async)\b")
STD_THREAD = re.compile(r"\bstd::thread\b")
FILE_OPEN = re.compile(
    r"\b(std::[iow]?fstream|[iow]?fstream|fopen|_wfopen|freopen|openat|creat|CreateFile(?:2|[AW])?|mmap"
    r"|read_file_content_chunk)\b|(?<![\w>)\]])::\s*open\s*\(")
# The tag rules, the codec and the key's two calls are agent core's; a plugin holds the key and passes it on.
TAG_INCLUDE = re.compile(r'^[ \t]*#[ \t]*include[ \t]*[<"][^<>"\n]*\b(?:walk_tag|file_tag_codec)\.hpp[>"]', re.M)
KEY_CALL = re.compile(r"(?:\.|->)\s*(?:mac|verify)\s*\(")
PRIVILEGE = re.compile(
    r"\b(FILE_FLAG_BACKUP_SEMANTICS|AdjustTokenPrivileges|LookupPrivilegeValue\w*|OpenProcessToken|OpenThreadToken"
    r"|Se[A-Z]\w*Privilege|SE_\w+_NAME)\b")
# The free-space probe of a stalled volume never returns: agent core's bounded read_free_space is the one.
SPACE = re.compile(r"\b(filesystem::space|fs::space|statvfs|fstatvfs|f?statfs(?:64)?|GetDiskFreeSpace(?:Ex)?[AW]?)\b")
# `space(` with no qualifier is std::filesystem::space after a using-declaration; `x.space(` and `p->space(` are members.
BARE_SPACE = re.compile(r"(?<![.>\w:])space\s*\(")
JOIN = re.compile(r"\bjoin\s*\(")
META_WRITE = re.compile(
    r"\b(chmod|fchmod(?:at)?|lchmod|chown|fchown(?:at)?|lchown|chflags|fchflags|lchflags"
    r"|SetFileSecurity[AW]?|SetNamedSecurityInfo[AW]?|SetKernelObjectSecurity|SetSecurityInfo"
    r"|SetFileAttributes(?:Transacted)?[AW]?|SetFileTime|SetFileInformationByHandle|NtSetInformationFile|NtSetEaFile"
    r"|[fl]?setxattr|[fl]?removexattr|setattrlist\w*|fsetattrlist|utimes?|futimes|lutimes|futimens|utimensat)\s*\(")
# `fs::permissions(` writes a mode; `.permissions()` and `->permissions()` read one. Its one home is the store's file
# securing, and the home holds exactly one call.
PERMISSIONS_WRITE = re.compile(r"(?<![.>\w])permissions\s*\(")
PERMISSIONS_HOME = "imprint_db.cpp"
# A cancel flag is set and never cleared (ADR-3008: a worker that outlives its caller keeps the flag it was started under).
NULL_FLAG_PROBE = re.compile(r"\bfree_disk_bytes\s*\([^;]*\b(?:nullptr|NULL|0)\s*\)")
FLAG_CLEARED = re.compile(r"(?:\.|->)\s*(?:store|exchange)\s*\(\s*(?:false|0)\b")
# A lookup (`find`, `status`) reads the store and nothing else: no log line, no filesystem, no hash, no sleep.
LOOKUP_FILES = ("imprint_find.hpp", "imprint_rows.hpp")
LOOKUP_ENTRIES = (r"\bint\s+do_find\s*\(", r"\bint\s+do_status\s*\(")
LOOKUP_FORBIDDEN = re.compile(
    r"\b(spdlog|make_unit_fs|plan_of_host|make_fs_scope|digest_one|digest_files|sleep_for|sleep_until)\b"
    r"|\b(?:log_(?:info|warn|error|debug)|hash|hash_file)\s*\(")
# Names with one home file each. A name is a site wherever it is spelled in code, other than its home.
HOMES = (
    ("walk_ordered", "imprint_baseline.cpp"),
    ("read_volumes", "imprint_fs_win.cpp"),
    ("read_usn_journal", "imprint_fs_win.cpp"),
    ("read_usn_journal_position", "imprint_fs_win.cpp"),
)
HOME_NAME = {n: re.compile(rf"\b{n}\b") for n, _ in HOMES}
# The walker's legs, the hashers and the opens are agent core's (walk_read.cpp): no plugin text names them.
NOWHERE = ("hash_fd_regular", "open_file_read_at", "open_file_no_reparse", "PosixFs", "open_checked", "match_facts",
           "hash_stream_bounded", "WinDirLeg", "open_file_attributes_at", "hash_file_handle_bounded",
           "ScopedExposedPlaceholderView", "read_mount_table", "TagKey::rotate")
NOWHERE_NAME = {n: re.compile(rf"\b{n}\b") for n in NOWHERE}
# The one key replacement has no caller: adding one is a security decision (ADR-3019 D10), so no plugin text names it,
# `rotate_for_test` included, and a space around `::` does not hide it.
NOWHERE_NAME["TagKey::rotate"] = re.compile(r"\bTagKey\s*::\s*rotate\w*")
PLUGIN_HOME = "imprint_plugin.cpp"
# The step's flag: made by `flags.begin(`, handed on as the boundary's last argument, set by a committed configure.
FLAG_MADE = re.compile(r"\bCancelFlag\s+(\w+)\s*=\s*flags\s*\.\s*begin\s*\(")
MAKE_BOUNDARY = re.compile(r"\bmake_boundary\s*\(")
UPDATE_SETTINGS = re.compile(r"\bupdate_settings\s*\(")
STOP_LOAD_CALL = re.compile(r"\bstop_load\s*\(\s*\)")
STEP_INTERRUPT = re.compile(r"\bsteps\s*->\s*interrupt\s*\(")
# The ABI entries and the containment each must call inside its body.
ENTRIES = (
    ("init", re.compile(r"\bResult<void>\s+init\s*\("), re.compile(r"\bcontained\s*\(")),
    ("execute", re.compile(r"\bint\s+execute\s*\("), re.compile(r"\b(?:execute_)?contained\s*\(")),
)
TOKEN = re.compile(
    r"//(?:\\\n|[^\n])*"                                                 # line comment
    r"|/\*.*?(?:\*/|\Z)"                                                 # block comment
    r'|\b(?:u8|[uUL])?R"(?P<d>[^ ()\\\n]{0,16})\(.*?(?:\)(?P=d)"|\Z)'    # raw string
    r"|(?P<num>\b\d(?:'?\w)*)"                                           # 1'000 opens no char
    r'|"(?:\\.|[^"\\\n])*"?'                                             # string
    r"|'(?:\\.|[^'\\\n])*'?",                                            # char
    re.S)


@functools.lru_cache(maxsize=None)
def blank(text):
    """Blank comments and literals in one left-to-right pass; offsets and newlines are kept."""
    return TOKEN.sub(lambda m: m["num"] or re.sub(r"[^\n]", " ", m[0]), text)


def body_after(code, start):
    """The text of the brace block that opens after `start` (code is blanked, so braces are real)."""
    open_at = code.find("{", start)
    if open_at < 0:
        return ""
    depth = 0
    for i in range(open_at, len(code)):
        depth += (code[i] == "{") - (code[i] == "}")
        if depth == 0:
            return code[open_at:i + 1]
    return code[open_at:]


def last_argument(code, open_paren):
    """The last top-level argument of the call whose `(` is at `open_paren` (code is blanked)."""
    depth, start = 0, open_paren + 1
    for i in range(open_paren, len(code)):
        c = code[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                return code[start:i].strip()
        elif c == "," and depth == 1:
            start = i + 1
    return ""


def sources():
    return {p.name: p.read_text(encoding="utf-8", errors="replace")
            for ext in ("*.cpp", "*.hpp") for p in SRC.glob(ext)}


@functools.lru_cache(maxsize=None)
def file_findings(name, raw):
    """The findings one file's own text gives, and how many times it names std::thread. A function of
    (name, text) alone and cached, so a planted edit to one file rescans only that file."""
    found = []
    code = blank(raw)
    for m in WALK.finditer(code):
        found.append(f"{name}: names {m[1]}: Imprint walks no directory in this change")
    for m in SPAWN.finditer(code):
        found.append(f"{name}: calls {m[1]}: the plugin spawns no process")
    if RUNNER.search(raw):  # raw: an include path in quotes is a literal that blank() would hide
        found.append(f"{name}: includes the argv runner: the plugin spawns no process")
    if TAG_INCLUDE.search(raw):  # raw: an include path in quotes is a literal that blank() would hide
        found.append(f"{name}: includes the tag rules or the tag codec: they are agent core's")
    for m in KEY_CALL.finditer(code):
        found.append(f"{name}: calls {m[0].strip(' .>-(')} on a key: the plugin seals and verifies no tag")
    for m in PRIVILEGE.finditer(code):
        found.append(f"{name}: names {m[1]}: the plugin enables and asks for no privilege")
    if DETACH.search(code):
        found.append(f"{name}: detaches a thread, which can outlive the plugin (ADR-3008)")
    for m in OTHER_THREAD.finditer(code):
        found.append(f"{name}: names {m[1]}: the one thread is the worker's std::thread")
    n = len(STD_THREAD.findall(code))
    if n and name != THREAD_HOME:
        found.append(f"{name}: names std::thread outside {THREAD_HOME}")
    for m in SPACE.finditer(code):
        found.append(f"{name}: names {m[1]}: the free-space probe is agent core's (ADR-3008)")
    for _ in BARE_SPACE.finditer(code):
        found.append(f"{name}: calls space(: the free-space probe is agent core's (ADR-3008)")
    for m in FILE_OPEN.finditer(code):
        found.append(f"{name}: names {(m[1] or '::open')}: Imprint opens no file but its store")
    for m in META_WRITE.finditer(code):
        found.append(f"{name}: calls {m[1]}: Imprint changes no mode, owner, flag, security descriptor, "
                     "attribute or time of any file")
    for m in NULL_FLAG_PROBE.finditer(code):
        found.append(f"{name}: probes free space with no cancel flag: a shutdown could not end it")
    for m in FLAG_CLEARED.finditer(code):
        found.append(f"{name}: clears an atomic flag: a cancel flag is set and never cleared (ADR-3008)")
    writes = len(PERMISSIONS_WRITE.findall(code))
    if name != PERMISSIONS_HOME and writes:
        found.append(f"{name}: calls permissions(, which only {PERMISSIONS_HOME} may call (the store's owner-only mode)")
    if name == PERMISSIONS_HOME and writes != 1:
        found.append(f"{name}: calls permissions( {writes} times; the store's owner-only mode is set by exactly one call")
    for ident, home in HOMES:
        if name != home and HOME_NAME[ident].search(code):
            found.append(f"{name}: names {ident}, which only {home} may name")
    for ident, pattern in NOWHERE_NAME.items():
        if pattern.search(code):
            found.append(f"{name}: names {ident}, which no plugin text may name")
    return tuple(found), n


def problems(srcs):
    found, threads = [], 0
    for name, raw in sorted(srcs.items()):
        hits, n = file_findings(name, raw)
        found.extend(hits)
        threads += n
    plugin = blank(srcs.get(PLUGIN_HOME, ""))
    lookups = [(name, blank(srcs.get(name, ""))) for name in LOOKUP_FILES]
    for entry in LOOKUP_ENTRIES:
        m = re.search(entry, plugin)
        if not m:
            found.append(f"{PLUGIN_HOME}: no {entry} body found: the lookup pin cannot see it")
            continue
        lookups.append((f"{PLUGIN_HOME} {m[0].split()[1].rstrip('(')}", body_after(plugin, m.end())))
    for where, code in lookups:
        for m in LOOKUP_FORBIDDEN.finditer(code):
            found.append(f"{where}: names {m[0].strip()}: a lookup reads the store and nothing else (no log, filesystem, hash or sleep)")
    for entry, signature, containment in ENTRIES:
        m = signature.search(plugin)
        if not m:
            found.append(f"{PLUGIN_HOME}: no {entry}( entry found: the containment pin cannot see it")
        elif not containment.search(body_after(plugin, m.end())):
            found.append(f"{PLUGIN_HOME}: {entry} runs outside the shared containment: an exception "
                         f"would cross the plugin ABI")
    # A load ends through one function: it interrupts the store before it joins the worker (ADR-3019 D6), and both
    # shutdown and the handler of a failed init call it.
    m = re.search(r"\bvoid\s+stop_load\s*\(", plugin)
    teardown = body_after(plugin, m.end()) if m else ""
    stop, join = teardown.find("request_stop("), teardown.find("worker.reset(")
    if stop < 0 or join < 0 or stop > join:
        found.append(f"{PLUGIN_HOME}: stop_load does not call request_stop( on the store before it joins the worker")
    # It drops the lookup queue's owner first, which closes the queue and ends a lookup waiting on its ticket.
    queue = teardown.find("lookups_.reset(")
    if queue < 0 or queue > join:
        found.append(f"{PLUGIN_HOME}: stop_load does not call lookups_.reset( before it joins the worker: a lookup "
                     "waiting on its ticket would be ended by nothing")
    for caller, signature in (("shutdown", r"\bvoid\s+shutdown\s*\("), ("init", r"\bResult<void>\s+init\s*\(")):
        entry = re.search(signature, plugin)
        if not entry or not STOP_LOAD_CALL.search(body_after(plugin, entry.end())):
            found.append(f"{PLUGIN_HOME}: {caller} does not call stop_load(: a load that ends there would leave its "
                         "worker or its queue running")
    # The step's flag reaches the boundary, and a committed configure sets it (ADR-3019 D14).
    made = FLAG_MADE.search(plugin)
    boundary = MAKE_BOUNDARY.search(plugin)
    if not made:
        found.append(f"{PLUGIN_HOME}: no step flag made with flags.begin(: a switch turned off could not stop a hash in flight")
    elif not boundary:
        found.append(f"{PLUGIN_HOME}: no make_boundary( call found: the step's flag cannot be seen reaching the boundary")
    elif last_argument(plugin, boundary.end() - 1) != made[1]:
        found.append(f"{PLUGIN_HOME}: make_boundary( does not take the step's flag `{made[1]}` as its last argument: "
                     "a switch turned off could not stop a hash in flight")
    settings, interrupt = UPDATE_SETTINGS.search(plugin), STEP_INTERRUPT.search(plugin)
    if not settings or not interrupt or interrupt.start() < settings.start():
        found.append(f"{PLUGIN_HOME}: a committed configure does not call steps->interrupt( after update_settings(: "
                     "the step in flight would never see the new switch")
    if threads != 1:
        found.append(f"plugin text names std::thread {threads} times; exactly one, in {THREAD_HOME}")
    if not JOIN.search(blank(srcs.get(THREAD_HOME, ""))):
        found.append(f"{THREAD_HOME}: no join( call: the worker must join its thread")
    return found


class ImprintSourceTripwire(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srcs = sources()

    def run_gate(self, edits=None):
        return problems({**self.srcs, **(edits or {})})

    def assert_flagged(self, name, text, needle):
        hits = self.run_gate(edits={name: self.srcs.get(name, "") + "\n" + text})
        self.assertTrue(any(needle in h for h in hits), f"{needle!r} not flagged in {hits}")

    def test_tree(self):
        self.assertIn("imprint_plugin.cpp", self.srcs)
        self.assertIn(THREAD_HOME, self.srcs)
        self.assertEqual(self.run_gate(), [])

    def test_selftest_planted_violations_are_caught(self):
        plants = (
            ("imprint_db.cpp", "void f(){ opendir(p); }", "opendir"),
            ("imprint_db.cpp", "void f(){ auto d = readdir(h); }", "readdir"),
            ("imprint_db.cpp", "void f(){ nftw(p, cb, 4, 0); }", "nftw"),
            ("imprint_db.cpp", "void f(){ FindFirstFileW(p, &d); }", "FindFirstFileW"),
            ("imprint_db.cpp", "void f(){ for (auto& e : fs::recursive_directory_iterator(p)) {} }",
             "directory_iterator"),
            ("imprint_db.cpp", "void f(){ for (auto& e : fs::directory_iterator(p)) {} }",
             "directory_iterator"),
            ("imprint_db.cpp", "void f(){ system(\"ls\"); }", "system"),
            ("imprint_db.cpp", "void f(){ popen(c, \"r\"); }", "popen"),
            ("imprint_db.cpp", "void f(){ posix_spawn(&p, a, 0, 0, v, e); }", "posix_spawn"),
            ("imprint_db.cpp", "void f(){ CreateProcessW(a, b, 0, 0, 0, 0, 0, 0, &s, &i); }",
             "CreateProcessW"),
            ("imprint_db.cpp", '#include <yuzu/agent/subprocess_runner.hpp>', "argv runner"),
            ("imprint_db.cpp", '#include <yuzu/agent/walk_tag.hpp>', "tag rules"),
            ("imprint_db.cpp", '#include "file_tag_codec.hpp"', "tag rules"),
            ("imprint_db.cpp", "void f(){ auto m = key.mac(msg); }", "calls mac on a key"),
            ("imprint_db.cpp", "void f(){ auto v = key_->verify(msg, tag); }", "calls verify on a key"),
            ("imprint_db.cpp", "void f(){ auto h = CreateFileW(p, 0, 0, 0, 3, FILE_FLAG_BACKUP_SEMANTICS, 0); }",
             "FILE_FLAG_BACKUP_SEMANTICS"),
            ("imprint_db.cpp", "void f(){ AdjustTokenPrivileges(t, 0, &n, 0, 0, 0); }", "AdjustTokenPrivileges"),
            ("imprint_db.cpp", "void f(){ OpenProcessToken(p, 0x20, &t); }", "OpenProcessToken"),
            ("imprint_db.cpp", "void f(){ auto n = SE_BACKUP_NAME; }", "SE_BACKUP_NAME"),
            ("imprint_db.cpp", "void f(){ t.detach(); }", "detaches"),
            ("imprint_db.cpp", "void f(){ t->detach(); }", "detaches"),
            ("imprint_db.cpp", "void f(){ std::jthread t; }", "std::jthread"),
            ("imprint_db.cpp", "void f(){ auto x = std::async(g); }", "std::async"),
            ("imprint_db.cpp", "void f(){ pthread_create(&t, 0, g, 0); }", "pthread_create"),
            ("imprint_db.cpp", "std::thread second_;", "outside"),
            ("imprint_db.cpp", "void f(){ std::ifstream in(p); }", "fstream"),
            ("imprint_db.cpp", "void f(){ fopen(p, \"rb\"); }", "fopen"),
            ("imprint_db.cpp", "void f(){ int fd = ::open(p, 0); }", "::open"),
            ("imprint_db.cpp", "void f(){ CreateFileW(p, 0, 0, 0, 3, 0, 0); }", "CreateFileW"),
            ("imprint_db.cpp", "void f(){ mmap(0, n, 1, 2, fd, 0); }", "mmap"),
            ("imprint_plugin.cpp", "void f(){ auto i = std::filesystem::space(p, ec); }", "names filesystem::space"),
            ("imprint_plugin.cpp", "void f(){ struct statfs s; statfs(p, &s); }", "names statfs"),
            ("imprint_plugin.cpp", "void f(){ struct statfs64 s; fstatfs(fd, &s); }", "names fstatfs"),
            ("imprint_plugin.cpp", "void f(){ using std::filesystem::space; auto i = space(p, ec); }", "calls space("),
            ("imprint_plugin.cpp", "void f(){ auto i = space (p); }", "calls space("),
            ("imprint_db.cpp", "void f(){ read_file_content_chunk(p, {}, 0, 4, d); }",
             "read_file_content_chunk"),
            ("imprint_db.cpp", "void f(){ ::chmod(p, 0644); }", "calls chmod"),
            ("imprint_db.cpp", "void f(){ fchmod(fd, 0644); }", "calls fchmod"),
            ("imprint_db.cpp", "void f(){ fchmodat(d, p, 0644, 0); }", "calls fchmodat"),
            ("imprint_db.cpp", "void f(){ lchmod(p, 0644); }", "calls lchmod"),
            ("imprint_db.cpp", "void f(){ fchown(fd, 0, 0); }", "calls fchown"),
            ("imprint_db.cpp", "void f(){ chflags(p, 0); }", "calls chflags"),
            ("imprint_db.cpp", "void f(){ SetFileSecurityW(p, 4, sd); }", "calls SetFileSecurityW"),
            ("imprint_db.cpp", "void f(){ SetNamedSecurityInfoW(p, 1, 4, 0, 0, a, 0); }", "calls SetNamedSecurityInfoW"),
            ("imprint_db.cpp", "void f(){ SetSecurityInfo(h, 1, 4, 0, 0, a, 0); }", "calls SetSecurityInfo"),
            ("imprint_db.cpp", "void f(){ SetFileAttributesW(p, 2); }", "calls SetFileAttributesW"),
            ("imprint_db.cpp", "void f(){ SetFileTime(h, 0, 0, 0); }", "calls SetFileTime"),
            ("imprint_db.cpp", "void f(){ SetFileInformationByHandle(h, 4, b, 8); }", "calls SetFileInformationByHandle"),
            ("imprint_db.cpp", "void f(){ NtSetEaFile(h, io, b, 8); }", "calls NtSetEaFile"),
            ("imprint_db.cpp", "void f(){ NtSetInformationFile(h, io, b, 8, 4); }", "calls NtSetInformationFile"),
            ("imprint_db.cpp", "void f(){ setxattr(p, n, v, 1, 0, 0); }", "calls setxattr"),
            ("imprint_db.cpp", "void f(){ lsetxattr(p, n, v, 1, 0); }", "calls lsetxattr"),
            ("imprint_db.cpp", "void f(){ fsetxattr(fd, n, v, 1, 0); }", "calls fsetxattr"),
            ("imprint_db.cpp", "void f(){ removexattr(p, n); }", "calls removexattr"),
            ("imprint_db.cpp", "void f(){ setattrlist(p, &a, b, 8, 0); }", "calls setattrlist"),
            ("imprint_db.cpp", "void f(){ utime(p, &t); }", "calls utime"),
            ("imprint_db.cpp", "void f(){ utimes(p, t); }", "calls utimes"),
            ("imprint_db.cpp", "void f(){ futimens(fd, t); }", "calls futimens"),
            ("imprint_db.cpp", "void f(){ utimensat(d, p, t, 0); }", "calls utimensat"),
            ("imprint_fs_win.cpp", "void f(){ fs::permissions(p, fs::perms::none); }", "calls permissions("),
            ("imprint_fs_posix.cpp", "void f(){ std::filesystem::permissions(p, m, ec); }", "calls permissions("),
            ("imprint_baseline.cpp", "void f(){ permissions(p, m); }", "calls permissions("),
            ("imprint_plugin.cpp", "void f(){ auto b = free_disk_bytes(db.path(), nullptr); }", "no cancel flag"),
            ("imprint_plugin.cpp", "void f(){ cancel_->store(false); }", "clears an atomic flag"),
            ("imprint_maintenance.cpp", "void f(){ flag.exchange(false); }", "clears an atomic flag"),
            ("imprint_maintenance.cpp", "void f(){ flag->store( 0 ); }", "clears an atomic flag"),
        )
        for name, text, needle in plants:
            with self.subTest(plant=needle):
                self.assert_flagged(name, text, needle)

    def test_selftest_the_store_securing_is_the_one_permissions_call(self):
        home = PERMISSIONS_HOME
        self.assertEqual(len(PERMISSIONS_WRITE.findall(blank(self.srcs[home]))), 1)  # else the home below is vacuous
        # a second call in the home is a finding, spelled either way, and none at all is one too
        for text in ("void g(){ fs::permissions(p, m, ec); }", "void g(){ permissions(p, m); }"):
            with self.subTest(second=text):
                self.assert_flagged(home, text, "calls permissions( 2 times")
        self.assertTrue(any("calls permissions( 0 times" in h for h in
                            self.run_gate(edits={home: self.srcs[home].replace("permissions(", "permissions_x(")})))
        # a mode READ is no write, wherever it is
        for text in ("void f(){ auto m = fs::status(p).permissions(); }", "void f(){ auto m = st->permissions(); }"):
            with self.subTest(read=text):
                self.assertEqual(self.run_gate(edits={"imprint_baseline.cpp": self.srcs["imprint_baseline.cpp"] + "\n" + text}), [])

    def test_selftest_each_homed_name_is_caught_away_from_its_home(self):
        for ident, home in HOMES:
            with self.subTest(name=ident):
                self.assert_flagged("imprint_db.cpp", f"void f(){{ auto x = {ident}(a); }}", f"names {ident}")
                # at its home it is no finding, and another home does not clear it
                self.assertEqual(self.run_gate(edits={home: self.srcs.get(home, "") + f"\nvoid g(){{ {ident}(a); }}\n"}),
                                 [])
                other = "imprint_fs_win.cpp" if home != "imprint_fs_win.cpp" else "imprint_fs_posix.cpp"
                self.assert_flagged(other, f"void f(){{ {ident}(a); }}", f"names {ident}")

    def test_selftest_the_forbidden_reads_are_caught_everywhere(self):
        homes = {h for _, h in HOMES} | {"imprint_db.cpp"}
        for ident in NOWHERE:
            for home in sorted(homes):
                with self.subTest(name=ident, file=home):
                    self.assert_flagged(home, f"void f(){{ {ident}(a); }}", f"names {ident}")

    def test_selftest_a_second_or_missing_thread_is_caught(self):
        without = {THREAD_HOME: blank(self.srcs[THREAD_HOME]).replace("std::thread", "std::string")}
        self.assertTrue(any("exactly one" in h for h in self.run_gate(edits=without)))
        two = {THREAD_HOME: self.srcs[THREAD_HOME] + "\nstd::thread other_;\n"}
        self.assertTrue(any("exactly one" in h for h in self.run_gate(edits=two)))

    def test_selftest_an_entry_outside_the_containment_is_caught(self):
        plugin = self.srcs[PLUGIN_HOME]
        for entry, needle in (("init", "imprint::contained("), ("execute", "imprint::execute_contained(")):
            with self.subTest(entry=entry):
                self.assertIn(needle, plugin)
                bare = plugin.replace(needle, needle.replace("contained(", "contained_x("), 1)
                hits = self.run_gate(edits={PLUGIN_HOME: bare})
                self.assertTrue(any(f"{entry} runs outside" in h for h in hits), hits)
        missing = self.run_gate(edits={PLUGIN_HOME: "// nothing here\n"})
        self.assertTrue(any("no init(" in h for h in missing))

    def test_selftest_a_lookup_that_logs_hashes_or_touches_the_filesystem_is_caught(self):
        plugin = self.srcs[PLUGIN_HOME]
        for name in ("imprint_find.hpp", "imprint_rows.hpp"):
            for text, needle in (("void f(){ spdlog::info(\"x\"); }", "spdlog"),
                                 ("void f(){ auto fs = make_unit_fs(u); }", "make_unit_fs"),
                                 ("void f(){ auto p = plan_of_host(); }", "plan_of_host"),
                                 ("void f(){ auto g = make_fs_scope(); }", "make_fs_scope"),
                                 ("void f(){ auto a = unit.hash(path, d); }", "hash"),
                                 ("void f(){ digest_one(c, s, p, l, v, f, n, nullptr); }", "digest_one"),
                                 ("void f(){ std::this_thread::sleep_for(s); }", "sleep_for")):
                with self.subTest(file=name, plant=needle):
                    self.assert_flagged(name, text, f"names {needle}")
        for entry in ("do_find", "do_status"):
            self.assertRegex(plugin, rf"\bint\s+{entry}\s*\(")
            for text, needle in (("spdlog::warn(\"x\");", "spdlog"), ("auto h = file.hash(p, d);", "hash"),
                                 ("auto s = make_unit_fs(u);", "make_unit_fs")):
                with self.subTest(entry=entry, plant=needle):
                    planted = re.sub(rf"(\bint\s+{entry}\s*\([^)]*\)\s*\{{)", lambda m: m[1] + "\n" + text, plugin, count=1)
                    self.assertNotEqual(planted, plugin)
                    self.assertTrue(any(f"names {needle}" in h for h in self.run_gate(edits={PLUGIN_HOME: planted})))
        # `hash` as a plain word, a name that merely contains it, a comment and a literal are no site
        clean = ("// hash( spdlog digest_one\nauto a = \"hash( spdlog::info\";\n"
                 "void f(){ auto hashed_at = 1; auto rehash = true; request.rehash = rehash; x.hashing(); }\n")
        self.assertEqual(self.run_gate(edits={"imprint_find.hpp": self.srcs["imprint_find.hpp"] + "\n" + clean}), [])

    def test_selftest_a_shutdown_that_does_not_stop_the_store_is_caught(self):
        edit = {PLUGIN_HOME: self.srcs[PLUGIN_HOME].replace("db->request_stop();", "")}
        self.assertTrue(any("request_stop(" in h for h in self.run_gate(edits=edit)))

    def test_selftest_a_shutdown_that_does_not_close_the_lookup_queue_is_caught(self):
        plugin = self.srcs[PLUGIN_HOME]
        self.assertEqual(plugin.count("lookups_.reset();"), 1)
        hits = self.run_gate(edits={PLUGIN_HOME: plugin.replace("lookups_.reset();", "")})
        self.assertTrue(any("lookups_.reset(" in h for h in hits), hits)

    def test_selftest_a_failed_init_or_a_shutdown_that_does_not_end_the_load_is_caught(self):
        plugin = self.srcs[PLUGIN_HOME]
        for label, old, new in (
                ("init", "stop_load(); // first", "// first"),
                ("shutdown", "{ stop_load(); }", "{ }")):
            with self.subTest(plant=label):
                self.assertEqual(plugin.count(old), 1, old)
                hits = self.run_gate(edits={PLUGIN_HOME: plugin.replace(old, new)})
                self.assertTrue(any(f"{label} does not call stop_load(" in h for h in hits), hits)

    def test_selftest_a_step_flag_that_does_not_reach_the_boundary_is_caught(self):
        plugin = self.srcs[PLUGIN_HOME]
        code = blank(plugin)
        self.assertEqual(last_argument(code, MAKE_BOUNDARY.search(code).end() - 1), "cancel")
        for label, old, new, needle in (
                ("a null flag", "}, cancel);", "}, nullptr);", "last argument"),
                ("another flag", "}, cancel);", "}, shutdown);", "last argument"),
                ("no step flag", "flags.begin(", "flags.begun(", "no step flag made"),
                ("no interrupt", "steps->interrupt();", "steps->interrupted();", "steps->interrupt("),
                ("no boundary", "imprint::make_boundary(", "imprint::make_boundary_x(", "no make_boundary(")):
            with self.subTest(plant=label):
                self.assertEqual(plugin.count(old), 1, old)
                hits = self.run_gate(edits={PLUGIN_HOME: plugin.replace(old, new)})
                self.assertTrue(any(needle in h for h in hits), f"{needle!r} not flagged in {hits}")
        # an interrupt before the settings are written pins nothing of the committed switch
        early = plugin.replace("steps->interrupt();", "", 1).replace(
            "auto settings = changed", "steps->interrupt(); auto settings = changed", 1)
        self.assertTrue(any("steps->interrupt(" in h for h in self.run_gate(edits={PLUGIN_HOME: early})))

    def test_selftest_a_worker_with_no_join_is_caught(self):
        edit = {THREAD_HOME: re.sub(r"\bjoin\s*\(", "joinx(", self.srcs[THREAD_HOME])}
        self.assertTrue(any("no join(" in h for h in self.run_gate(edits=edit)))

    def test_selftest_comments_and_literals_are_not_sites(self):
        text = ('// opendir(p) system(c) std::async fopen(x) mmap( walk_ordered( hash_fd_regular(\n'
                'auto n = "open_checked( open_file_read_at( read_volumes(";\n'
                '/* readdir(h)\n posix_spawn( ::open( std::thread */\n'
                'auto s = "FindFirstFileW( popen( std::ifstream t.detach(";\n'
                'auto r = R"x(nftw( CreateProcessW( )x";\n'
                '// #include <subprocess_runner.hpp>\n'
                'auto t = "#include <subprocess_runner.hpp>";\n'
                'void f() { my_system(); Imprint::open(p); db.open(p); auto d = std::string("detached"); }\n'
                'enum class S { detached };\n'
                '// chmod(p, 0) SetFileSecurityW( setxattr( utimes( fs::permissions(\n'
                'auto m = "fchmod( SetFileAttributesW( NtSetEaFile( futimens( permissions(";\n'
                'void g() { my_chmod(); set_utime(); mode.permissions(); x.space(); p->space(); my_space(1); }\n'
                '// statfs( fstatfs( space(\nauto q = "statfs( space(";\n'
                '// key.mac(m) key->verify(m, t) SE_BACKUP_NAME AdjustTokenPrivileges FILE_FLAG_BACKUP_SEMANTICS\n'
                '// #include <yuzu/agent/walk_tag.hpp>\n'
                'auto k = "key.mac( key.verify( OpenProcessToken #include <file_tag_codec.hpp>";\n'
                'void i() { my_mac(); verify_all(); x.mac_len(); auto d = state_of(k); }\n'
                '// cancel_->store(false);\nauto c = "flag.store(false)";\nvoid h(){ flag->store(true); }\n')
        self.assertEqual(self.run_gate(edits={"imprint_db.cpp": self.srcs["imprint_db.cpp"] + "\n" + text}), [])


if __name__ == "__main__":
    sys.exit(unittest.main(argv=[sys.argv[0]]) or 0)
