#!/usr/bin/env python3
"""Lexical tripwire: the process_introspect plugin must never request a task port, and on Windows
never more than one limited-rights process handle.

A Mach task port is a write-capable handle on the target process. The macOS leg reads another
process through libproc only (one proc_pidinfo(PROC_PIDTBSDINFO) call, made in agent-core's bounded
snapshot unit, which this gate scans too, plus one proc_pid_rusage(RUSAGE_INFO_V0) call there for
the monotonic start stamp) and the boot identity through one sysctlbyname name. The Windows leg
opens ONE process handle, in the same agent-core unit, with
PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE and never inheritable. Nothing in the plugin may
widen either without a new design note
(.claude/routed-concerns-software-estate.md, process_introspect row, clause 6).

Best-effort text pins over the plugin's C/C++ sources and agent-core's proc_snapshot_read.cpp
(the libproc TU), read through cpp_lex_helper.lex (comments
removed, adjacent string literals joined): a name built at run time or reached by indirection is
not caught. Checks, over each file named in SOURCES below (the plugin's sources, by name, plus
proc_snapshot_read.cpp; a missing file or an empty list fails, and a new source joins the list):
  1. no whole-word task or Mach VM call (task_for_pid and its variants, every (mach_)vm_*
     identifier, task_threads, task_info, processor_set_tasks*, ...);
  2. no #include <mach/...>, no dlsym or dlopen, no ptrace, no ReadProcessMemory, no subprocess
     runner, no kill, syscall or __proc_info, no pbi_comm or pbi_name (the process name in
     proc_bsdinfo is never stored), no string literal ending /mem. Raw spawns (popen, system,
     fork, exec*, posix_spawn) are gated over every plugin by
     scripts/ci/check-plugin-spawn-lexical.sh, not here;
  3. libproc allow-list: every proc_* identifier is one of proc_pidinfo, proc_pid_rusage,
     proc_bsdinfo, proc_info
     (the include path), proc_snapshot_read (the agent-core header) or proc_visibility (the
     Linux helper), and the only PROC_PID* tokens are PROC_PIDTBSDINFO and
     PROC_PIDTBSDINFO_SIZE, and the only RUSAGE_INFO_* token is RUSAGE_INFO_V0; every
     proc_pidinfo is a call of the form proc_pidinfo(<pid>, PROC_PIDTBSDINFO, ...) and every
     proc_pid_rusage a call of the form proc_pid_rusage(<pid>, RUSAGE_INFO_V0, ...) (a numeric or
     variable flavour, or the bare name, fails; the pid argument holds no comma or
     parenthesis);
  4. sysctl allow-list: the only sysctlbyname name is kern.bootsessionuuid, no bare
     (uncalled) sysctlbyname, no MIB-form sysctl( call, no sysctlnametomib, no KERN_PROC* /
     KERN_ARGMAX token (the argv and environment read);
  5. non-vacuity: proc_snapshot_read.cpp exists and contains proc_pidinfo, PROC_PIDTBSDINFO,
     proc_pid_rusage, RUSAGE_INFO_V0 and OpenProcess, and processes_inspect_macos.cpp and
     processes_inspect_windows.cpp exist and call read_proc_snapshot_bounded, so a rename cannot
     make the gate pass on nothing;
  6. in the agent-core TU (proc_snapshot_read.cpp) only: the include set stays within
     LIBPROC_INCLUDES and proc_pidinfo and proc_pid_rusage are each called exactly once; in the
     plugin's macOS and Windows shells: no libproc call at all (they go through agent-core) and
     each include set stays within MACOS_INCLUDES / WINDOWS_INCLUDES;
  7. Windows bans: no DuplicateHandle, no Nt*/Zw* call, no toolhelp snapshot, token, privilege,
     thread-open, memory, remote-thread, terminate, set-priority or set-affinity call, no
     process-text read (image path or module name), no K32* or EnumProcess*, no
     SeDebugPrivilege / SE_DEBUG_NAME (strings included), and the only PROCESS_* token is
     PROCESS_QUERY_LIMITED_INFORMATION;
  8. Windows calls: in the agent-core TU OpenProcess, GetProcessId, GetProcessTimes,
     GetPriorityClass, GetProcessAffinityMask and WaitForSingleObject each appear exactly once, and OpenProcess only
     as OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, <pid>) (the pid
     argument holds no comma or parenthesis); in the plugin directory none of the six appears
     outside a string. In the agent-core TU every call of an uppercase-initial name (the Win32
     spelling, with or without ::) is one of the six, GetLastError or the ProcSnapshot type, so
     a direct `Name(` call of any other uppercase-initial name fails here. Best-effort: a
     lowercase-initial, templated or indirect call is not seen.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cpp_lex_helper as lexh  # noqa: E402

PLUGIN = ROOT / "agents/plugins/processes/src"
PLUGIN_TU_PATH = ROOT / "agents/plugins/process_introspect/src/process_introspect_plugin.cpp"
MACOS_TU = "processes_inspect_macos.cpp"
WINDOWS_TU = "processes_inspect_windows.cpp"
LIBPROC_TU_PATH = ROOT / "agents/core/src/proc_snapshot_read.cpp"
LIBPROC_TU = LIBPROC_TU_PATH.name
# The files scanned. A named list, not a directory walk: the directory may hold sources this
# gate does not govern.
SOURCES = tuple(PLUGIN / n for n in (
    "processes_inspect_parsers.hpp",
    "processes_inspect_legs.hpp",
    "processes_inspect_linux.cpp",
    MACOS_TU,
    WINDOWS_TU,
)) + (PLUGIN_TU_PATH, LIBPROC_TU_PATH)

TASK_CALLS = re.compile(
    r"\b(task_for_pid|task_read_for_pid|task_inspect_for_pid|task_name_for_pid|"
    r"processor_set_tasks\w*|(?:mach_)?vm_\w+|task_threads|task_info)\b")
MACH_INCLUDE = re.compile(r"#\s*(?:include|import)\s*[<\"]mach/")
OTHER_BANS = re.compile(r"\b(dlsym|dlopen|ptrace|ReadProcessMemory|run_bounded_subprocess|"
                        r"subprocess_runner|kill|syscall|__proc_info|pbi_comm|pbi_name)\b")
MEM_LITERAL = re.compile(r'"[^"\n]*/mem"')
PROC_PID_TOKEN = re.compile(r"\bPROC_PID\w*")
PROC_PID_ALLOWED = {"PROC_PIDTBSDINFO", "PROC_PIDTBSDINFO_SIZE"}
PROC_PIDINFO = re.compile(r"\bproc_pidinfo\b")
PROC_PIDINFO_CALL = re.compile(r"proc_pidinfo\s*\(\s*[^,()]*,\s*PROC_PIDTBSDINFO\s*,")
RUSAGE_TOKEN = re.compile(r"\bRUSAGE_INFO_\w+")
RUSAGE_ALLOWED = {"RUSAGE_INFO_V0"}
PROC_PID_RUSAGE = re.compile(r"\bproc_pid_rusage\b")
PROC_PID_RUSAGE_CALL = re.compile(r"proc_pid_rusage\s*\(\s*[^,()]*,\s*RUSAGE_INFO_V0\s*,")
PROC_IDENT = re.compile(r"\bproc_\w+")
# proc_snapshot_read is the agent-core header name in the include path.
PROC_ALLOWED = {"proc_pidinfo", "proc_pid_rusage", "proc_bsdinfo", "proc_info", "proc_visibility",
                "proc_snapshot_read"}
SYSCTLBYNAME = re.compile(r"\bsysctlbyname\s*\(\s*(\"[^\"\n]*\"|[^,)]*)")
SYSCTLBYNAME_BARE = re.compile(r"\bsysctlbyname\b(?!\s*\()")
SYSCTL_ALLOWED = '"kern.bootsessionuuid"'
SYSCTL_BANS = re.compile(r"\bsysctl\s*\(|\bsysctlnametomib\b|\bKERN_PROC\w*|\bKERN_ARGMAX\b")
INCLUDE = re.compile(r"#\s*(?:include|import)\s*([<\"][^>\"\n]+[>\"])")
MACOS_INCLUDES = {'"processes_inspect_legs.hpp"', "<sys/sysctl.h>",
                  "<yuzu/agent/proc_snapshot_read.hpp>", "<cerrno>", "<cstring>"}
WINDOWS_INCLUDES = {'"processes_inspect_legs.hpp"', "<yuzu/agent/proc_snapshot_read.hpp>"}
LIBPROC_INCLUDES = {"<yuzu/agent/proc_snapshot_read.hpp>", "<cerrno>", "<libproc.h>",
                    "<sys/proc_info.h>", "<sys/resource.h>", "<cstring>", "<windows.h>",
                    '"guard_win_handle.hpp"'}
TU_INCLUDES = {MACOS_TU: MACOS_INCLUDES, WINDOWS_TU: WINDOWS_INCLUDES,
               LIBPROC_TU: LIBPROC_INCLUDES}
WIN_BANS = re.compile(
    r"\b(DuplicateHandle|(?:Nt|Zw)[A-Z]\w*|CreateToolhelp32Snapshot|OpenProcessToken|"
    r"AdjustTokenPrivileges|LookupPrivilegeValue\w*|OpenThread|WriteProcessMemory|VirtualQueryEx|"
    r"VirtualAllocEx|VirtualProtectEx|CreateRemoteThread\w*|TerminateProcess|SetPriorityClass|"
    r"SetProcessAffinityMask\w*|QueryFullProcessImageName\w*|GetProcessImageFileName\w*|"
    r"GetModuleFileNameEx\w*|K32\w+|EnumProcess\w*)\b")
WIN_PRIVILEGE = re.compile(r"\b(SeDebugPrivilege|SE_DEBUG_NAME)\b")
PROCESS_RIGHT = re.compile(r"\bPROCESS_\w+")
PROCESS_RIGHT_ALLOWED = "PROCESS_QUERY_LIMITED_INFORMATION"
# Each exactly once in the agent-core TU, never in the plugin.
WIN_CALLS = ("OpenProcess", "GetProcessId", "GetProcessTimes", "GetPriorityClass",
             "GetProcessAffinityMask", "WaitForSingleObject")
# Every uppercase-initial name in call position in the agent-core TU (Win32 names carry no prefix,
# so unlike PROC_ALLOWED this cannot key on one): the six, GetLastError, and the ProcSnapshot type
# of the std::function binding.
UPPER_CALL = re.compile(r"\b([A-Z]\w*)\s*\(")
UPPER_CALL_ALLOWED = {*WIN_CALLS, "GetLastError", "ProcSnapshot"}
OPEN_PROCESS = re.compile(r"\bOpenProcess\b")
OPEN_PROCESS_CALL = re.compile(
    r"OpenProcess\s*\(\s*PROCESS_QUERY_LIMITED_INFORMATION\s*\|\s*SYNCHRONIZE\s*,\s*FALSE\s*,"
    r"\s*[^,()]*\)")


def findings(name: str, src: str) -> list[str]:
    """One message per violation in one source file's text (comments removed)."""
    code = lexh.lex(src)
    ident = lexh.lex(src, keep_strings=False)
    out = []
    for m in TASK_CALLS.finditer(ident):
        out.append(f"{name}: names {m.group(0)} (no task port, no Mach VM read)")
    if MACH_INCLUDE.search(code):
        out.append(f"{name}: includes a <mach/...> header")
    for m in OTHER_BANS.finditer(ident):
        out.append(f"{name}: names {m.group(0)}")
    if MEM_LITERAL.search(code):
        out.append(f"{name}: has a string literal ending /mem")
    for m in PROC_PID_TOKEN.finditer(ident):
        if m.group(0) not in PROC_PID_ALLOWED:
            out.append(f"{name}: libproc flavour {m.group(0)} is not on the allow-list")
    for m in PROC_PIDINFO.finditer(ident):
        if not PROC_PIDINFO_CALL.match(ident, m.start()):
            out.append(f"{name}: proc_pidinfo is not called as "
                       "proc_pidinfo(pid, PROC_PIDTBSDINFO, ...)")
    for m in RUSAGE_TOKEN.finditer(ident):
        if m.group(0) not in RUSAGE_ALLOWED:
            out.append(f"{name}: rusage flavour {m.group(0)} is not on the allow-list")
    for m in PROC_PID_RUSAGE.finditer(ident):
        if not PROC_PID_RUSAGE_CALL.match(ident, m.start()):
            out.append(f"{name}: proc_pid_rusage is not called as "
                       "proc_pid_rusage(pid, RUSAGE_INFO_V0, ...)")
    for m in PROC_IDENT.finditer(ident):
        if m.group(0) not in PROC_ALLOWED:
            out.append(f"{name}: names {m.group(0)} (not on the libproc allow-list)")
    for m in SYSCTLBYNAME.finditer(code):
        if m.group(1).strip() != SYSCTL_ALLOWED:
            out.append(f"{name}: sysctlbyname({m.group(1).strip()}...) is not kern.bootsessionuuid")
    for m in SYSCTLBYNAME_BARE.finditer(ident):
        out.append(f"{name}: sysctlbyname is named without being called")
    for m in SYSCTL_BANS.finditer(ident):
        out.append(f"{name}: uses {m.group(0).strip()} (only sysctlbyname of kern.bootsessionuuid)")
    for m in WIN_BANS.finditer(ident):
        out.append(f"{name}: names {m.group(0)}")
    for m in WIN_PRIVILEGE.finditer(code):
        out.append(f"{name}: names {m.group(0)} (no privilege is ever enabled)")
    for m in PROCESS_RIGHT.finditer(ident):
        if m.group(0) != PROCESS_RIGHT_ALLOWED:
            out.append(f"{name}: names {m.group(0)} (only {PROCESS_RIGHT_ALLOWED})")
    for call in WIN_CALLS:
        want = 1 if name == LIBPROC_TU else 0
        if len(re.findall(rf"\b{call}\b", ident)) != want:
            out.append(f"{name}: {call} must appear exactly {want} time(s)")
    for m in OPEN_PROCESS.finditer(ident):
        if not OPEN_PROCESS_CALL.match(ident, m.start()):
            out.append(f"{name}: OpenProcess is not called as OpenProcess("
                       "PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid)")
    if name == LIBPROC_TU:
        for m in UPPER_CALL.finditer(ident):
            if m.group(1) not in UPPER_CALL_ALLOWED:
                out.append(f"{name}: calls {m.group(1)}, outside the Win32 call allow-list")
    if name in TU_INCLUDES:
        for m in INCLUDE.finditer(code):
            if m.group(1) not in TU_INCLUDES[name]:
                out.append(f"{name}: includes {m.group(1)}, outside its include allow-list")
        want = 1 if name == LIBPROC_TU else 0
        if len(PROC_PIDINFO.findall(ident)) != want:
            out.append(f"{name}: proc_pidinfo must be called exactly {want} time(s)")
        if len(PROC_PID_RUSAGE.findall(ident)) != want:
            out.append(f"{name}: proc_pid_rusage must be called exactly {want} time(s)")
    return out


def read_source(path: pathlib.Path) -> str | None:
    return path.read_text(encoding="utf-8", errors="replace") if path.is_file() else None


def scan(sources, read=read_source) -> list[str]:
    """Violations over the named sources; a missing file or an empty list is one."""
    if not sources:
        return ["no sources named: the gate would pass vacuously"]
    out = []
    for path in sources:
        text = read(path)
        if text is None:
            out.append(f"{path.name}: named source not found")
        else:
            out += findings(path.name, text)
    return out


def self_check() -> list[str]:
    """The matcher must flag the bad shapes and pass the good ones, or the gate is a no-op."""
    errs = []
    bad_shapes = (
        '#include <mach/mach.h>',
        '#import <mach/mach.h>',
        'auto p = "/proc/1/mem";',
        'proc_pidinfo(pid, PROC_PIDREGIONPATHINFO, 0, &x, n);',
        'proc_pidinfo(pid, 4, 0, &x, n);',
        'proc_pidinfo(pid, flavor, 0, &x, n);',
        'proc_pidinfo(pid, PROC_PIDTBSDINFO_SIZE, 0, &x, n);',
        'proc_pid_rusage(pid, RUSAGE_INFO_V4, &r);',
        'proc_pid_rusage(pid, 4, &r);',
        'proc_pid_rusage(pid, flavor, &r);',
        'auto f = proc_pid_rusage;',
        'int f = RUSAGE_INFO_CURRENT;',
        'auto f = proc_pidinfo;',
        'proc_pidfdinfo(pid, fd, PROC_PIDFDVNODEINFO, &x, n);',
        'sysctlbyname("kern.procargs2", b, &n, nullptr, 0);',
        'sysctlbyname(name, b, &n, nullptr, 0);',
        'sysctl(mib, 4, b, &n, nullptr, 0);',
        'int m[2] = {CTL_KERN, KERN_PROC};',
        'int m = KERN_ARGMAX;',
        'proc_terminate(pid, &rc, &sig);',
        'int n = proc_listallpids(buf, size);',
        'syscall(SYS_kill, pid, 9);',
        'kill(pid, SIGKILL);',
        '__proc_info(2, pid, 0, 0, buf, n);',
        'auto f = &sysctlbyname;',
        'auto n = pbi.pbi_comm;',
        'auto n = pbi.pbi_name;',
        'vm_write(task, a, d, n);',
        'vm_protect(task, a, n, 0, prot);',
    )
    for bad in bad_shapes:
        if not findings("self", bad):
            errs.append(f"self-check: did not flag {bad!r}")
    # Rules that apply to the agent-core TU only: an extra include, a second or missing call. Each
    # bad shape is the TU's good shape with one defect, so only the rule under test can flag it.
    macos_call = "proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &pbi, PROC_PIDTBSDINFO_SIZE);\n"
    rusage_call = "proc_pid_rusage(pid, RUSAGE_INFO_V0, &r);\n"
    open_call = ("::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, "
                 "target);\n")
    queries = ("::GetProcessId(h);\n", "::GetProcessTimes(h, &c, &e, &k, &u);\n",
               "::GetPriorityClass(h);\n", "::GetProcessAffinityMask(h, &p, &s);\n",
               "::WaitForSingleObject(h, 0);\n")
    win_calls = open_call + "".join(queries)
    libproc_good = ('#include <yuzu/agent/proc_snapshot_read.hpp>\n#include <cerrno>\n'
                    '#include <libproc.h>\n#include <sys/proc_info.h>\n'
                    '#include <sys/resource.h>\n#include <cstring>\n#include <windows.h>\n'
                    '#include "guard_win_handle.hpp"\n' + macos_call + rusage_call + win_calls)
    core_bad = [
        '#include <unistd.h>\n' + libproc_good,
        '#include "macos_socket_walk.hpp"\n' + libproc_good,
        '#include <tlhelp32.h>\n' + libproc_good,
        '#include <winternl.h>\n' + libproc_good,
        libproc_good + macos_call,
        libproc_good + rusage_call,
        libproc_good.replace(macos_call, ""),
        libproc_good.replace(rusage_call, ""),
        libproc_good + open_call,
        libproc_good.replace("SYNCHRONIZE, FALSE", "SYNCHRONIZE, TRUE"),
        libproc_good.replace("PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE", "mask"),
        libproc_good.replace("PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE",
                             "PROCESS_QUERY_LIMITED_INFORMATION"),
        libproc_good.replace("PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE",
                             "PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE | WRITE_DAC"),
        libproc_good.replace("FALSE, target)", "FALSE, pid_of(x))"),
        libproc_good + "auto f = &OpenProcess;\n",
        libproc_good + '::CreateFileW(L"x", 0, 0, nullptr);\n',
        libproc_good + 'ReadFile(h, b, n, &r, nullptr);\n',
    ]
    for call in (open_call, *queries):
        core_bad.append(libproc_good.replace(call, ""))
    for call in queries:
        core_bad.append(libproc_good + call)
    for bad in core_bad:
        if bad == libproc_good or not findings(LIBPROC_TU, bad):
            errs.append(f"self-check: did not flag {bad!r} as the agent-core TU")
    # The plugin directory never makes any of the six calls, and names no other process right.
    for bad in (open_call, *queries, 'int m = PROCESS_VM_READ;', 'int m = PROCESS_DUP_HANDLE;',
                'int m = PROCESS_QUERY_INFORMATION;', 'int m = PROCESS_ALL_ACCESS;',
                'auto n = L"SeDebugPrivilege";'):
        if not findings("self", bad):
            errs.append(f"self-check: did not flag {bad!r}")
    # The plugin's macOS and Windows shells make no libproc call of their own, and keep their
    # include sets.
    for bad in (macos_call, rusage_call, '#include <libproc.h>\n', '#include <unistd.h>\n'):
        if not findings(MACOS_TU, bad):
            errs.append(f"self-check: did not flag {bad!r} as the macOS shell")
    for bad in (macos_call, open_call, '#include <windows.h>\n', '#include <tlhelp32.h>\n',
                '#include "guard_win_handle.hpp"\n'):
        if not findings(WINDOWS_TU, bad):
            errs.append(f"self-check: did not flag {bad!r} as the Windows shell")
    # Every banned name, spelled out here and not read back from the regexes above, so a typo in
    # any one regex alternative leaves its name unflagged and fails (a prefix such as mach_vm_
    # stands for its family).
    banned_names = (
        "task_for_pid", "task_read_for_pid", "task_inspect_for_pid", "task_name_for_pid",
        "processor_set_tasks", "processor_set_tasks_with_flavor", "mach_vm_region", "mach_vm_read",
        "vm_region", "vm_region_64", "vm_region_recurse", "vm_region_recurse_64", "vm_read",
        "vm_read_list", "vm_read_overwrite", "task_threads", "task_info",
        "vm_write", "vm_protect", "dlsym", "dlopen", "ptrace", "ReadProcessMemory",
        "run_bounded_subprocess", "subprocess_runner", "kill", "syscall", "__proc_info",
        "pbi_comm", "pbi_name", "proc_pidpath", "proc_name", "proc_regionfilename",
        "proc_pidfdinfo", "proc_listpids", "proc_listallpids", "proc_terminate",
        "sysctlnametomib",
        "DuplicateHandle", "NtQueryObject", "NtQuerySystemInformation",
        "NtQueryInformationProcess", "NtSuspendProcess", "ZwQueryObject",
        "CreateToolhelp32Snapshot", "OpenProcessToken", "AdjustTokenPrivileges",
        "LookupPrivilegeValueW", "SeDebugPrivilege", "SE_DEBUG_NAME", "OpenThread",
        "WriteProcessMemory", "VirtualQueryEx", "VirtualAllocEx", "VirtualProtectEx",
        "CreateRemoteThread", "CreateRemoteThreadEx", "TerminateProcess", "SetPriorityClass",
        "SetProcessAffinityMask", "QueryFullProcessImageNameW", "GetProcessImageFileNameW",
        "GetModuleFileNameExW", "K32GetProcessImageFileNameW", "EnumProcesses",
        "EnumProcessModules",
    )
    for name in banned_names:
        if not findings("self", f"{name}(x);"):
            errs.append(f"self-check: did not flag the banned name {name!r}")
    good_shapes = (
        'proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &pbi, PROC_PIDTBSDINFO_SIZE);',
        'proc_pid_rusage(pid, RUSAGE_INFO_V0, &r);',
        'struct proc_bsdinfo pbi;',
        'sysctlbyname("kern.bootsessionuuid", buf, &len, nullptr, 0);',
        '// task_for_pid is banned\nint x;',
        '/* mach_vm_region too */ int y;',
        'auto d = "libproc proc_pidinfo, no task port";',
        'auto t = "task_for_pid in a descriptor string";',
        '#include <libproc.h>\n#include <sys/sysctl.h>',
        'auto m = "kill the process";\nint kill_switched = 1;',
        'bool v = proc_visibility(m) == ProcVisibility::visible;',
        'auto d = "OpenProcess with PROCESS_QUERY_LIMITED_INFORMATION, then GetProcessId";',
    )
    for good in good_shapes:
        got = findings("self", good)
        if got:
            errs.append(f"self-check: flagged {good!r}: {got}")
    got = findings(LIBPROC_TU, libproc_good)
    if got:
        errs.append(f"self-check: flagged the agent-core TU's own shape: {got}")
    macos_good = ('#include "processes_inspect_legs.hpp"\n#include <sys/sysctl.h>\n'
                  '#include <yuzu/agent/proc_snapshot_read.hpp>\n#include <cerrno>\n'
                  '#include <cstring>\nread_proc_snapshot_bounded(pid, d);\n')
    got = findings(MACOS_TU, macos_good)
    if got:
        errs.append(f"self-check: flagged the macOS shell's own shape: {got}")
    windows_good = ('#include "processes_inspect_legs.hpp"\n'
                    '#include <yuzu/agent/proc_snapshot_read.hpp>\n'
                    'read_proc_snapshot_bounded(pid, d);\n')
    got = findings(WINDOWS_TU, windows_good)
    if got:
        errs.append(f"self-check: flagged the Windows shell's own shape: {got}")
    # Only the named files are scanned: the same banned call is reported in one and not outside.
    texts = {pathlib.Path("named.cpp"): "int x;", pathlib.Path("outside.cpp"): "dlopen(x);"}
    if scan([pathlib.Path("named.cpp")], texts.get):
        errs.append("self-check: reported a file outside the named set")
    if not scan([pathlib.Path("outside.cpp")], texts.get):
        errs.append("self-check: did not report a banned call in a named file")
    if not scan([], texts.get) or not scan([pathlib.Path("absent.cpp")], texts.get):
        errs.append("self-check: an empty or missing source set passed")
    return errs


def main() -> int:
    errs = self_check()
    if errs:
        for e in errs:
            print("FAIL:", e)
        return 1
    if not all(p.is_file() for p in SOURCES):
        for e in scan(SOURCES):
            print("FAIL:", e)
        return 1
    for name in (MACOS_TU, WINDOWS_TU):
        code = lexh.lex((PLUGIN / name).read_text(encoding="utf-8", errors="replace"), keep_strings=False)
        if "read_proc_snapshot_bounded" not in code:
            errs.append(f"{name}: no longer calls read_proc_snapshot_bounded: the gate would "
                        "pass vacuously")
    libproc_code = lexh.lex(LIBPROC_TU_PATH.read_text(encoding="utf-8", errors="replace"),
                            keep_strings=False)
    for needed in ("proc_pidinfo", "PROC_PIDTBSDINFO", "proc_pid_rusage", "RUSAGE_INFO_V0",
                   "OpenProcess"):
        if needed not in libproc_code:
            errs.append(f"{LIBPROC_TU}: no longer contains {needed}: the gate would pass vacuously")
    errs += scan(SOURCES)
    for e in errs:
        print("FAIL:", e)
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
