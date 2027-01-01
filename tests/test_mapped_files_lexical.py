#!/usr/bin/env python3
"""Lexical gate for the mapped-file units (agent core, ADR-3012).

A mapped-file listing names the files a process has mapped as code; it reads no memory of the
process. What the units may call is pinned in source text:
  (a) mapped_file_read.cpp: the one libproc flavour is PROC_PIDREGIONPATHINFO, in one call shape, and
      rusage is V2; the task-port and Mach bans are the open-descriptor gate's BAN_NAMES (one list);
      no stream type and no open, read or readlink is spelled. The /proc files of the Linux leg are
      `stat` and `maps`, and no other, and /proc and each process directory are opened by the
      no-follow openers only. Each OS binding asks time_budget_spent for its time check;
  (b) mapped_file_read_win.cpp: one OpenProcess with PROCESS_QUERY_LIMITED_INFORMATION and no other process
      right; no memory read or write, handle duplicate, module snapshot, Nt call, remote thread or
      privilege call; one VirtualQueryEx and one GetMappedFileNameW call site;
  (c) mapped_file_hash.cpp: one checked open per OS leg; no libproc, no process call, no write, seek
      or map; this unit and mapped_file_read.cpp build their callable inside contained_setup, once.
      The hash runs on the descriptor hash's slot and names none of its own. The attribute-only open
      it and the Windows listing use (win_no_reparse_open.hpp) asks FILE_READ_ATTRIBUTES and
      SYNCHRONIZE only, shares everything and follows no reparse point;
  (d) the pure headers name no OS call and no Windows type;
  (e) no plugin names the test seams, and the exported functions take no std::function and no default
      argument.
The plugin rule for the two exported names is in tests/test_bounded_os_call_lexical.py.

Best-effort: a name built by a macro or through a function pointer is not seen. Every check has a
planted mutant in self_check(), so a check that stops matching fails the gate.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import test_open_descriptors_lexical as descriptors  # noqa: E402

lex = descriptors.lex

TU = "agents/core/src/mapped_file_read.cpp"
WIN_TU = "agents/core/src/mapped_file_read_win.cpp"
HASH_TU = "agents/core/src/mapped_file_hash.cpp"
PUBLIC = "agents/core/include/yuzu/agent/mapped_file_read.hpp"
LINUX = "agents/shared/mapped_files_linux.hpp"
NT_OPEN = "agents/shared/win_no_reparse_open.hpp"
PURE = ("agents/shared/mapped_files.hpp", LINUX, "agents/shared/mapped_files_macos.hpp",
        "agents/shared/mapped_files_win.hpp")
FILES = (TU, WIN_TU, HASH_TU, PUBLIC, NT_OPEN, *PURE)

REGION_CALL = re.compile(r"::\s*proc_pidinfo\s*\(\s*static_cast\s*<\s*int\s*>\s*\(\s*pid\s*\)\s*,\s*"
                         r"PROC_PIDREGIONPATHINFO\s*,\s*address\s*,\s*&\s*info\s*,\s*sizeof\s+info\s*\)")
RUSAGE_CALL = re.compile(r"::\s*proc_pid_rusage\s*\(\s*static_cast\s*<\s*int\s*>\s*\(\s*pid\s*\)\s*,\s*"
                         r"RUSAGE_INFO_V2\s*,")
# A call spelled by itself or through `::`; `source.read(` is the injected boundary.
FILE_CALL = re.compile(r"(?<![\w.>])(?:::\s*)?\b(open|openat|fopen|read|pread|readlink|readlinkat)\s*\(")
SOURCE_READ = re.compile(r"\bsource\s*\.\s*read\s*\(([^,)]*)")
PROC_LITERALS = re.compile(rf'"(?:[^"\n]*/)?({"|".join(e for e in descriptors.PROC_ENTRIES if e != "maps")})"')

WIN_OPEN = re.compile(r"::\s*OpenProcess\s*\(\s*PROCESS_QUERY_LIMITED_INFORMATION\s*,\s*FALSE\s*,\s*pid\s*\)")
WIN_BANNED = re.compile(
    r"\b(ReadProcessMemory|WriteProcessMemory|DuplicateHandle|CreateToolhelp32Snapshot|"
    r"EnumProcessModules\w*|GetModuleFileNameEx\w*|(?:Nt|Zw)[A-Z]\w*|CreateRemoteThread\w*|"
    r"VirtualAllocEx\w*|VirtualProtectEx|QueueUserAPC\w*|WriteFile\w*|ReadFile\w*|DeviceIoControl|"
    r"TerminateProcess|OpenProcessToken|AdjustToken\w+|LookupPrivilege\w+|SetThreadToken|"
    r"Impersonate\w+|OpenThread\w*)\b")

HASH_BANNED = re.compile(r"\b(proc_\w+|OpenProcess\w*|PROCESS_\w+|ptrace|kill|write\w*|pwrite|lseek|"
                         r"ftruncate|unlink|rename|mmap|MapViewOfFile\w*|WriteFile\w*|SetFilePointer\w*|"
                         r"CreateFile\w*|ofstream|fstream)\b")

# The one attribute-only open of a mapped file's name, and what it asks for.
NT_OPEN_HEAD = "open_nt_name_for_attributes(const std::wstring& name)"
NT_OPEN_ARGS = ("nullptr,name,FILE_READ_ATTRIBUTES|SYNCHRONIZE,"
                "FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,kFileOpen,"
                "kFileNonDirectoryFile|kFileSynchronousIoNonalert|kFileOpenReparsePoint")

# A directory is opened by the two no-follow openers and in no other way.
PROC_DIR_OPEN = re.compile(r'\bopen_dir_no_follow\s*\(\s*"/proc"\s*\)')
PID_DIR_OPEN = re.compile(r"\bopen_dir_no_follow_at\s*\(\s*proc\.dir\.fd\(\)\s*,")
PROC_ROOT = re.compile(r'"/proc[/"]')
OTHER_DIR_OPEN = re.compile(r"\b(opendir|fdopendir|open_dir|open_dir_at|directory_iterator|"
                            r"recursive_directory_iterator|realpath|canonical)\b")

# A pure header calls nothing global and names no OS call or Windows type.
PURE_BANNED = re.compile(
    r"(?<![\w>])(::\s*\w+)\s*\(|\b(HANDLE|DWORD|BOOL|FILETIME|WCHAR|wchar_t|ULONG|"
    r"MEMORY_BASIC_INFORMATION|BY_HANDLE_FILE_INFORMATION|proc_(?:pid|list|region)\w*|PROC_PID\w+|OpenProcess\w*|"
    r"VirtualQueryEx|GetMappedFileNameW|ifstream|fstream)\b")
PURE_INCLUDE = re.compile(r"#\s*include\s*[<\"](windows\.h|libproc\.h|unistd\.h|fcntl\.h|psapi\.h|sys/[^>\"]*)[>\"]")

SEAM = re.compile(r"\b(mapped_file_read_seam|read_mapped_files_for_test)\b")
SIGNATURE = re.compile(r"\b(?:read_mapped_files|hash_mapped_file)\s*\([^;{)]*(std::function|=)")


def findings(srcs: dict[str, str], plugins: dict[str, str]) -> list[str]:
    errs: list[str] = []

    def flag(path: str, what: str):
        errs.append(f"{path}: {what}")

    def once(path: str, code: str, pattern: re.Pattern, what: str):
        if len(pattern.findall(code)) != 1:
            flag(path, f"{what}: expected exactly once")

    # (a)
    ident = lex(srcs[TU], keep_strings=False)
    for m in descriptors.BANS.finditer(ident):
        flag(TU, f"names {m[1]}")
    for m in descriptors.MACH_INCLUDE.finditer(lex(srcs[TU])):
        flag(TU, f"includes {m[1]}")
    for m in descriptors.PROC_PID.finditer(ident):
        if m[0] != "PROC_PIDREGIONPATHINFO":
            flag(TU, f"names the flavour {m[0]}")
    for m in descriptors.RUSAGE.finditer(ident):
        if m[0] != "RUSAGE_INFO_V2":
            flag(TU, f"names the rusage flavour {m[0]}")
    for name, shape in (("proc_pidinfo", REGION_CALL), ("proc_pid_rusage", RUSAGE_CALL)):
        if len(re.findall(rf"\b{name}\b", ident)) != 1 or not shape.search(ident):
            flag(TU, f"{name}: one call of the pinned shape, and no other spelling")
    if re.search(r"\bproc_pidfdinfo\b", ident):
        flag(TU, "names proc_pidfdinfo")
    for m in descriptors.LINUX_STREAMS.finditer(ident):
        flag(TU, f"names the stream type {m[1]}")
    for m in FILE_CALL.finditer(ident):
        flag(TU, f"calls {m[1]}")
    for path in (TU, LINUX):
        for m in PROC_LITERALS.finditer(lex(srcs[path])):
            flag(path, f"names the /proc entry {m[1]}")
    for m in SOURCE_READ.finditer(lex(srcs[LINUX])):
        if m[1].strip() not in ('"stat"', '"maps"'):
            flag(LINUX, f"reads {m[1].strip()}: only stat and maps")

    text = lex(srcs[TU])
    once(TU, text, PROC_DIR_OPEN, "open_dir_no_follow of /proc")
    once(TU, text, PID_DIR_OPEN, "open_dir_no_follow_at of a process directory")
    once(TU, text, PROC_ROOT, "the /proc root")
    for m in OTHER_DIR_OPEN.finditer(ident):
        flag(TU, f"opens a directory with {m[1]}")
    if len(re.findall(r"\btime_budget_spent\b", ident)) != 2:
        flag(TU, "time_budget_spent: expected once for each OS binding")

    # (b)
    win = lex(srcs[WIN_TU], keep_strings=False)
    once(WIN_TU, win, re.compile(r"\bOpenProcess\b"), "OpenProcess")
    once(WIN_TU, win, WIN_OPEN, "OpenProcess with PROCESS_QUERY_LIMITED_INFORMATION")
    for m in re.finditer(r"\bPROCESS_\w+", win):
        if m[0] != "PROCESS_QUERY_LIMITED_INFORMATION":
            flag(WIN_TU, f"asks the right {m[0]}")
    for m in WIN_BANNED.finditer(win):
        flag(WIN_TU, f"names {m[1]}")
    for name in ("VirtualQueryEx", "GetMappedFileNameW", "open_nt_name_for_attributes",
                 "time_budget_spent"):
        once(WIN_TU, win, re.compile(rf"\b{name}\b"), name)

    # (c)
    hashing = lex(srcs[HASH_TU], keep_strings=False)
    for name in ("open_checked_detail", "open_nt_name_for_attributes", "run_on_descriptor_hash_slot"):
        once(HASH_TU, hashing, re.compile(rf"\b{name}\b"), name)
    for m in re.finditer(r"\b(SingleFlightSlot|new_slot|bounded_single_flight|run_bounded_read)\b",
                         hashing):
        flag(HASH_TU, f"names {m[1]}: a slot of its own")
    for m in FILE_CALL.finditer(hashing):
        flag(HASH_TU, f"calls {m[1]}")
    for m in HASH_BANNED.finditer(hashing):
        flag(HASH_TU, f"names {m[1]}")

    for path in (TU, HASH_TU):
        once(path, lex(srcs[path], keep_strings=False), re.compile(r"\bcontained_setup\b"),
             "contained_setup")

    body = lex(srcs[NT_OPEN], keep_strings=False).partition(NT_OPEN_HEAD)[2].partition("\n}")[0]
    asked = re.findall(r"\bopen_relative\s*\(([^()]*)\)", body)
    if [re.sub(r"\s+", "", a) for a in asked] != [NT_OPEN_ARGS]:
        flag(NT_OPEN, f"open_nt_name_for_attributes does not ask exactly {NT_OPEN_ARGS}")

    # (d)
    for path in PURE:
        for m in PURE_BANNED.finditer(lex(srcs[path], keep_strings=False)):
            flag(path, f"a pure header names {m[1] or m[2]}")
        for m in PURE_INCLUDE.finditer(lex(srcs[path])):
            flag(path, f"a pure header includes {m[1]}")

    # (e)
    for path, text in plugins.items():
        for m in SEAM.finditer(lex(text)):
            flag(path, f"a plugin names {m[1]}, a seam for test binaries")
    for path in (PUBLIC, TU, HASH_TU):
        for m in SIGNATURE.finditer(lex(srcs[path], keep_strings=False)):
            flag(path, f"an exported function takes {m[1]!r}")
    return errs


def self_check(srcs: dict[str, str]) -> list[str]:
    """Every planted mutant must be flagged by the check it is planted for."""
    added = [  # (file, a line added to it, what the finding says)
        (TU, "int f = task_for_pid(0);", "names task_for_pid"),
        (TU, "auto k = mach_vm_read(0);", "names mach_vm_read"),
        (TU, "#include <mach/mach_vm.h>", "includes mach/mach_vm.h"),
        (TU, "int f = PROC_PIDVNODEPATHINFO;", "PROC_PIDVNODEPATHINFO"),
        (TU, "int f = RUSAGE_INFO_V4;", "RUSAGE_INFO_V4"),
        (TU, "auto* p = &proc_pidinfo;", "proc_pidinfo: one call"),
        (TU, "auto* p = &proc_pid_rusage;", "proc_pid_rusage: one call"),
        (TU, "int n = proc_pidfdinfo(1, 2, 3, 0, 0);", "names proc_pidfdinfo"),
        (TU, "std::ifstream in(name);", "stream type ifstream"),
        (TU, "int fd = ::open(path, 0);", "calls open"),
        (TU, "auto n = readlink(a, b, c);", "calls readlink"),
        (TU, 'const char* p = "/proc/self/mem";', "/proc entry mem"),
        (LINUX, 'const char* p = "environ";', "/proc entry environ"),
        (LINUX, 'auto r = source.read("status", 1);', "only stat and maps"),
        (WIN_TU, "auto h = ::OpenProcess(PROCESS_VM_READ, FALSE, pid);", "OpenProcess: expected"),
        (WIN_TU, "DWORD r = PROCESS_VM_READ;", "asks the right PROCESS_VM_READ"),
        (WIN_TU, "::ReadProcessMemory(h, a, b, n, 0);", "names ReadProcessMemory"),
        (WIN_TU, "::DuplicateHandle(a, b, c, d, 0, 0, 0);", "names DuplicateHandle"),
        (WIN_TU, "::CreateToolhelp32Snapshot(8, pid);", "names CreateToolhelp32Snapshot"),
        (WIN_TU, "::EnumProcessModulesEx(h, m, 1, &n, 3);", "names EnumProcessModulesEx"),
        (WIN_TU, "::GetModuleFileNameExW(h, m, b, n);", "names GetModuleFileNameExW"),
        (WIN_TU, "NtQueryVirtualMemory(h);", "names NtQueryVirtualMemory"),
        (WIN_TU, "::CreateRemoteThread(h, 0, 0, 0, 0, 0, 0);", "names CreateRemoteThread"),
        (WIN_TU, "::AdjustTokenPrivileges(t, 0, 0, 0, 0, 0);", "names AdjustTokenPrivileges"),
        (WIN_TU, "::VirtualQueryEx(h, a, &i, n);", "VirtualQueryEx: expected"),
        (WIN_TU, "::GetMappedFileNameW(h, a, b, n);", "GetMappedFileNameW: expected"),
        (HASH_TU, "auto f = fs.open_checked_detail(path);", "open_checked_detail: expected"),
        (TU, "auto s = bounded_run::contained_setup(make);", "contained_setup: expected"),
        (HASH_TU, "auto s = bounded_run::contained_setup(make);", "contained_setup: expected"),
        (TU, 'DIR* d = ::opendir("/proc/self");', "opens a directory with opendir"),
        (TU, 'const char* root = "/proc/";', "the /proc root"),
        (TU, "bool late = sh::time_budget_spent(a, b, c);", "time_budget_spent: expected"),
        (WIN_TU, "bool late = sh::time_budget_spent(a, b, c);", "time_budget_spent: expected"),
        (WIN_TU, "auto f = yuzu::win::open_nt_name_for_attributes(n);",
         "open_nt_name_for_attributes: expected"),
        (HASH_TU, "auto r = detail::run_on_descriptor_hash_slot(a, b, c, d);",
         "run_on_descriptor_hash_slot: expected"),
        (HASH_TU, "auto& slot = bounded_run::new_slot();", "a slot of its own"),
        (HASH_TU, "int fd = ::open(path, 0);", "calls open"),
        (HASH_TU, "int n = proc_pidinfo(1, 2, 3, 0, 0);", "names proc_pidinfo"),
        (HASH_TU, "::write(fd, b, n);", "names write"),
        (HASH_TU, "::lseek(fd, 0, 0);", "names lseek"),
        (HASH_TU, "void* p = ::mmap(0, n, 1, 1, fd, 0);", "names mmap"),
        (PURE[0], "int n = ::getpid();", "names ::getpid"),
        (LINUX, "#include <unistd.h>", "includes unistd.h"),
        (PURE[2], "int n = proc_listallpids(0, 0);", "names proc_listallpids"),
        (PURE[3], "HANDLE h{};", "names HANDLE"),
        (PUBLIC, "int hash_mapped_file(int r, int d = 3);", "takes '='"),
        (TU, "int read_mapped_files(std::function<void()> f);", "takes 'std::function'"),
    ]
    errs = []
    for path, line, needle in added:
        got = findings({**srcs, path: srcs[path] + "\n" + line + "\n"}, {})
        if not any(g.startswith(path + ":") and needle in g for g in got):
            errs.append(f"self-check: {line!r} in {path} was not flagged as {needle!r}: {got}")
    head, mark, tail = srcs[NT_OPEN].partition(NT_OPEN_HEAD)
    changed = [  # (file, what is replaced, its replacement, what the finding says)
        (TU, "PROC_PIDREGIONPATHINFO, address", "PROC_PIDREGIONPATHINFO, 0", "proc_pidinfo: one"),
        (TU, "RUSAGE_INFO_V2,", "RUSAGE_INFO_V0,", "proc_pid_rusage: one"),
        (TU, "sh::time_budget_spent(started, deadline, std::chrono::steady_clock::now())", "false",
         "time_budget_spent: expected"),
        (WIN_TU, "sh::time_budget_spent(started, deadline, std::chrono::steady_clock::now())", "false",
         "time_budget_spent: expected"),
        (TU, 'open_dir_no_follow("/proc")', 'open_dir("/proc")', "open_dir_no_follow of /proc"),
        (TU, "open_dir_no_follow_at(", "open_dir_at(", "open_dir_no_follow_at of a process"),
    ]
    mutants = [(path, srcs[path].replace(old, new, 1), old, needle) for path, old, new, needle in changed]
    mutants += [(NT_OPEN, head + mark + tail.replace(old, new, 1), old, "does not ask exactly")
                for old, new in (("| SYNCHRONIZE", "| FILE_READ_DATA | SYNCHRONIZE"),
                                 ("| FILE_SHARE_DELETE", ""), ("| kFileOpenReparsePoint", ""))]
    for path, weakened, old, needle in mutants:
        if weakened == srcs[path] or not any(needle in g for g in findings({**srcs, path: weakened}, {})):
            errs.append(f"self-check: a change of {old!r} in {path} was not flagged as {needle!r}")
    for line in ('#include "mapped_file_read_seam.hpp"', "auto r = read_mapped_files_for_test(s, f, d);"):
        if not findings(srcs, {"agents/plugins/x/src/x.cpp": line}):
            errs.append(f"self-check: a plugin with {line!r} was not flagged")
    return errs


def main() -> int:
    missing = [p for p in FILES if not (ROOT / p).is_file()]
    if missing:
        print(f"FAIL: not found, the gate would pass vacuously: {missing}")
        return 1
    srcs = {p: (ROOT / p).read_text(encoding="utf-8", errors="replace") for p in FILES}
    errs = findings(srcs, descriptors.plugin_texts()) or self_check(srcs)
    for e in errs:
        print("FAIL:", e)
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
