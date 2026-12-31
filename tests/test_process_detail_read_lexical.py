#!/usr/bin/env python3
"""Lexical gate for the full-listing process detail reader (agent core).

The reader looks at EVERY process on the host, so what it may do is pinned in source text:
  * Windows: one OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION only, on the listed pid, one
    OpenProcessToken with TOKEN_QUERY on that handle, and three token queries (integrity level,
    elevation, user), each on that token; what `token` is bound to and which answer the owner SID
    comes from are pinned; no current-process or thread token, no impersonation, no account lookup,
    no privilege, no memory, thread, terminate or image-path call, nothing opens a file;
  * macOS: libproc reads only, each call naming an allow-listed flavour; no task port, no Mach VM,
    no path call; a descriptor is counted, never described, and the descriptor table's size is never
    read;
  * Linux: /proc is walked through enumerate_proc_pids and read through the no-follow, descriptor
    relative route; no exe, cmdline, environ, maps or mem;
  * the core TU calls no Nt*/Zw* function and reads one sysctl by name (whether the agent runs
    translated), and makes one bounded read, on its own slot, with the caller's deadline and a time
    budget counted from the call with that deadline;
  * the public header includes exactly the four headers named here and keeps std::function, default
    arguments and test seams out;
  * neither agent core nor the shared headers include a plugin header;
  * one plugin file names the reader: the shell of processes.detail. Another plugin that reads every
    process on the host is a new action with its own review;
  * the macOS image path behind a detail row is agent-core's read_process_image_path, never a
    proc_pidpath call in plugin text;
  * that read's own TU makes one path call, proc_pidpath on the asked pid into its own buffer, and no
    other libproc or process call.

Best-effort: a name built by a macro or through a function pointer is not seen. Every check has a
planted mutant in self_check(), so a check that stops matching fails the gate.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cpp_lex_helper as lexh  # noqa: E402

TU = "agents/core/src/process_detail_read.cpp"
PUBLIC = "agents/core/include/yuzu/agent/process_detail_read.hpp"
SHARED = ("agents/shared/proc_perf.hpp", "agents/shared/process_detail.hpp",
          "agents/shared/process_detail_win.hpp")

PROCESS_RIGHT = re.compile(r"\bPROCESS_\w+")
# One type name rather than a right: GetProcessInformation's information class, which the
# architecture of an ARM64 host's process needs.
PROCESS_NAME_ALLOWED = {"PROCESS_QUERY_LIMITED_INFORMATION", "PROCESS_INFORMATION_CLASS"}
OPEN_PROCESS = re.compile(r"\bOpenProcess\b")
OPEN_PROCESS_CALL = re.compile(
    r"\bOpenProcess\s*\(\s*PROCESS_QUERY_LIMITED_INFORMATION\s*,\s*FALSE\s*,\s*pid\s*\)")
OPEN_TOKEN = re.compile(r"\bOpenProcessToken\b")
OPEN_TOKEN_CALL = re.compile(
    r"\bOpenProcessToken\s*\(\s*process\.get\(\)\s*,\s*TOKEN_QUERY\s*,")
TOKEN_NAME = re.compile(r"\bTOKEN_\w+")
TOKEN_ALLOWED = {"TOKEN_QUERY", "TOKEN_MANDATORY_LABEL", "TOKEN_ELEVATION", "TOKEN_USER"}
# The information classes read from a token, each by one call on the listed process's own token.
TOKEN_CLASS = re.compile(r"\bToken[A-Z]\w*")
TOKEN_CLASS_ALLOWED = {"TokenIntegrityLevel", "TokenElevation", "TokenIsElevated", "TokenUser"}
TOKEN_READ = re.compile(r"\bGetTokenInformation\b")
TOKEN_READ_CALL = re.compile(r"\bGetTokenInformation\s*\(\s*token\.get\(\)\s*,\s*(\w+)\s*,")
TOKEN_CLASSES_READ = ["TokenElevation", "TokenIntegrityLevel", "TokenUser"]
# What the call shapes above cannot see: what `token` is bound to, and where the owner SID is from.
TOKEN_BINDING = re.compile(r"\btoken\s*\{\s*opened\s*\?\s*raw_token\s*:\s*nullptr\s*\}")
OWNER_SID = re.compile(r"\bowner_sid_from_token_user\s*\(\s*got_user\s*!=\s*0\s*,\s*user_err\s*,"
                       r"\s*token_user\s*,\s*facts\s*\)")
BANS = re.compile(
    r"\b(AdjustTokenPrivileges|LookupPrivilegeValue\w*|SeDebugPrivilege|SE_DEBUG_NAME|"
    r"DuplicateHandle|ReadProcessMemory|VirtualQueryEx|OpenThread|CreateRemoteThread\w*|"
    r"TerminateProcess|QueryFullProcessImageName\w*|GetProcessImageFileName\w*|"
    r"GetModuleFileNameEx\w*|CreateFile\w*|K32\w+|EnumProcess\w*|"
    r"LookupAccountSid\w*|LookupAccountName\w*|LsaLookup\w*|ConvertSidToStringSid\w*|getpwuid\w*|"
    r"NtQueryInformationToken|ZwQueryInformationToken|RtlConvertSidToUnicodeString|"
    r"GetCurrent\w*Token|OpenThreadToken|SetThreadToken|Impersonate\w+|"
    r"task_for_pid|task_read_for_pid|task_inspect_for_pid|task_name_for_pid|"
    r"processor_set_tasks\w*|task_threads|task_info|(?:mach_)?vm_\w+|ptrace|"
    r"proc_pidpath|proc_regionfilename|proc_pidfdinfo|proc_fd|proc_fdtype|pbi_nfiles)\b")
# The token user query fills this buffer, by its own size: the SID check reads nothing outside it.
TOKEN_USER_CALL = re.compile(
    r"\bGetTokenInformation\s*\(\s*token\.get\(\)\s*,\s*TokenUser\s*,\s*token_user\s*,\s*"
    r"sizeof\s+token_user\s*,\s*&size\s*\)")
TOKEN_USER_BUFFER = re.compile(
    r"\btoken_user\s*\[\s*sizeof\s*\(\s*TOKEN_USER\s*\)\s*\+\s*SECURITY_MAX_SID_SIZE\s*\]")
# The pid the handle is opened on is the listed one, and nothing reassigns it.
CONST_PID = re.compile(r"\bread_handle_facts\s*\(\s*const\s+std::uint32_t\s+pid\s*\)\s*\{")
# The one Rtl function, resolved by name in the Windows header: the Win32 code of a failed snapshot
# query. Matched with strings kept, because GetProcAddress takes the name as one.
RTL_NAME = re.compile(r"\bRtl[A-Z]\w*")
RTL_ALLOWED = {"RtlNtStatusToDosError"}
# The core TU only: the Windows header names the ntdll listing call by design.
TU_BANS = re.compile(r"\b((?:Nt|Zw)[A-Z]\w*|sysctl(?!\.h)|KERN_PROC\w*)\b")
# The one sysctl: whether the agent itself runs translated. Matched with strings kept.
SYSCTL_NAME = re.compile(r"\bsysctlbyname\b")
SYSCTL_CALL = re.compile(r'\bsysctlbyname\s*\(\s*"sysctl\.proc_translated"\s*,')
MACH_INCLUDE = re.compile(r"#\s*(?:include|import)\s*[<\"](mach/[^>\"]*)[>\"]")
MACH_ALLOWED = {"mach/mach_time.h", "mach/machine.h"}
PROC_PID = re.compile(r"\bPROC_PID\w*")
PROC_PID_ALLOWED = {"PROC_PIDTASKALLINFO", "PROC_PIDTBSDINFO", "PROC_PIDARCHINFO",
                    "PROC_PIDLISTFDS", "PROC_PIDLISTFD_SIZE"}
RUSAGE = re.compile(r"\bRUSAGE_INFO_\w+")
RUSAGE_ALLOWED = {"RUSAGE_INFO_V2"}
# Every use of a libproc read is a call whose second argument is an allowed flavour, so a number, a
# variable or a bare reference to the function is a finding.
LIBPROC_NAME = re.compile(r"\b(proc_pidinfo|proc_pid_rusage)\b")
PID_ARGUMENT = r"(?:static_cast\s*<\s*int\s*>\s*\(\s*\w+\s*\)|\w+)"
LIBPROC_CALL = {
    "proc_pidinfo": re.compile(
        rf"proc_pidinfo\s*\(\s*{PID_ARGUMENT}\s*,\s*"
        r"(?:PROC_PIDTASKALLINFO|PROC_PIDTBSDINFO|PROC_PIDARCHINFO|PROC_PIDLISTFDS)\s*,"),
    "proc_pid_rusage": re.compile(
        rf"proc_pid_rusage\s*\(\s*{PID_ARGUMENT}\s*,\s*RUSAGE_INFO_V2\s*,"),
}
# One session read, on the row's own pid; the assembly calls it inside the identity bracket.
GETSID = re.compile(r"\bgetsid\b")
GETSID_CALL = re.compile(r"\bgetsid\s*\(\s*static_cast\s*<\s*pid_t\s*>\s*\(\s*pid\s*\)\s*\)")
# The BSD info flavour answers for a zombie only with the argument 1.
BSD_CALL = re.compile(
    rf"proc_pidinfo\s*\(\s*{PID_ARGUMENT}\s*,\s*PROC_PIDTBSDINFO\s*,\s*1\s*,")
LINUX_BANS = re.compile(r"\b(ifstream|fopen|readlink)\b")
# A thread is reached from the held /proc/<pid> descriptor, task/ first, neither hop by path.
TASK_LITERAL = re.compile(r'"task"')
TASK_ROUTE = re.compile(r'\bopen_dir_no_follow_at\s*\(\s*pid_dirfd\s*,\s*"task"\s*\)')
TID_ROUTE = re.compile(
    r"\bopen_dir_no_follow_at\s*\(\s*task\.dir\.fd\(\)\s*,\s*entry->d_name\s*\)")
# A literal that is one of these /proc entries, or a path that ends in one.
LINUX_LITERALS = re.compile(r'"(?:[^"\n]*/)?(exe|cmdline|environ|maps|mem)"')
OWN_WALK = re.compile(r"\b(readdir|fdopendir|closedir)\b")
INCLUDE = re.compile(r"#\s*(?:include|import)\s*[<\"]([^>\"\n]+)[>\"]")
HEADER_BANS = re.compile(r"\b(std\s*::\s*function|\w+_for_test)\b")
DEFAULT_ARGUMENT = re.compile(r"\bread_process_(?:details|image_path)\s*\([^;{]*=")
NEEDED = ("OpenProcess", "proc_pidinfo", "proc_listallpids", "run_bounded_read")
PUBLIC_INCLUDES = {"chrono", "cstdint", "optional", "process_detail.hpp", "yuzu/agent/bounded_status.hpp", "yuzu/plugin.h"}
BOUNDED_READ = re.compile(r"\brun_bounded_read\s*<")
BOUNDED_READ_CALL = re.compile(r"\brun_bounded_read\s*<\s*ProcessDetailRead\s*>\s*\(\s*"
                               r"g_process_detail_slot\s*,\s*deadline\s*,")
SLOT_DEFINITION = re.compile(r"\bSingleFlightSlot\s*&\s*g_process_detail_slot\s*=")
# The time budget starts at the call, on the calling thread, and is asked with the unscaled deadline.
TIME_BUDGET_CALL = re.compile(r"\btime_budget_spent\s*\(\s*started\s*,\s*deadline\s*,")
BUDGET_STARTED_AT_CALL = re.compile(
    r"const\s+auto\s+started\s*=\s*std::chrono::steady_clock::now\s*\(\s*\)\s*;\s*"
    r"return\s+run\s*\(\s*deadline\s*,\s*\[\s*pid\s*,\s*started\s*,\s*deadline\s*\]")
PLUGINS = "agents/plugins"
IMAGE_TU = "agents/core/src/process_image_path_read.cpp"
IMAGE_PATH_CALL = re.compile(r"\bproc_pidpath\s*\(\s*static_cast\s*<\s*int\s*>\s*\(\s*pid\s*\)\s*,\s*path\.data\(\)\s*,")
IMAGE_OTHER_CALL = re.compile(r"\b(proc_(?!pidpath\b)\w+|OpenProcess\w*|task_for_pid|ReadProcessMemory)\b")
PLUGIN_SUFFIXES = {".cpp", ".hpp", ".h", ".cc", ".mm", ".m"}
READER = re.compile(r"\bread_process_(?:details|image_path)\b|\bprocess_detail_read\.hpp\b")
READER_ALLOWED = "agents/plugins/processes/src/processes_plugin.cpp"
APPLE_IMAGE = re.compile(r"\bImageFact\s+detail_row_image\b.*?#\s*elif\s+defined\s*\(\s*__APPLE__\s*\)"
                         r"(.*?)#\s*else\b", re.S)


def plugin_findings(plugins: dict[str, str]) -> list[str]:
    """One message per plugin file that names the reader. `plugins` maps a path to its text."""
    out = []
    named = {name for name, src in plugins.items() if READER.search(lexh.lex(src))}
    for name in sorted(named - {READER_ALLOWED}):
        out.append(f"{name}: a plugin names the process reader; only {READER_ALLOWED} may")
    if READER_ALLOWED not in named:
        out.append(f"{READER_ALLOWED}: does not name the process reader: the gate would pass vacuously")
    return out


def plugin_texts() -> dict[str, str]:
    """The plugin sources that mention the reader at all."""
    found = {}
    for path in sorted((ROOT / PLUGINS).rglob("*")):
        if path.suffix not in PLUGIN_SUFFIXES or not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if "process_detail" in text or "process_image_path" in text:
            found[path.relative_to(ROOT).as_posix()] = text
    return found


def image_findings(shell: str) -> list[str]:
    """The macOS branch of the shell's detail_row_image reads the image path through agent core."""
    branch = APPLE_IMAGE.search(lexh.lex(shell))
    if not branch or not re.search(r"\bread_process_image_path\s*\(", branch.group(1)):
        return [f"{READER_ALLOWED}: detail_row_image does not read the macOS image path through agent core"]
    if re.search(r"\b(resolve_exe_path|proc_pidpath)\b", branch.group(1)):
        return [f"{READER_ALLOWED}: detail_row_image calls proc_pidpath in plugin text on macOS"]
    return []


def findings(tu: str, public: str, shared: dict[str, str]) -> list[str]:
    """One message per violation. The arguments are source texts; comments are not matched."""
    out = []
    sources = {TU: tu, PUBLIC: public, **shared}
    for name, src in sources.items():
        code = lexh.lex(src)
        ident = lexh.lex(src, keep_strings=False)
        for m in BANS.finditer(ident):
            out.append(f"{name}: names {m.group(1)}")
        for m in RTL_NAME.finditer(code):
            if m.group(0) not in RTL_ALLOWED or name != SHARED[2]:
                out.append(f"{name}: names {m.group(0)}")
        for m in MACH_INCLUDE.finditer(code):
            if m.group(1) not in MACH_ALLOWED:
                out.append(f"{name}: includes <{m.group(1)}>")
        for m in PROC_PID.finditer(ident):
            if m.group(0) not in PROC_PID_ALLOWED:
                out.append(f"{name}: libproc flavour {m.group(0)} is not on the allow-list")
        for m in RUSAGE.finditer(ident):
            if m.group(0) not in RUSAGE_ALLOWED:
                out.append(f"{name}: rusage flavour {m.group(0)} is not on the allow-list")
        for m in LIBPROC_NAME.finditer(ident):
            if not LIBPROC_CALL[m.group(1)].match(ident, m.start()):
                out.append(f"{name}: {m.group(1)} is not called with an allowed flavour")
        for m in LINUX_BANS.finditer(ident):
            out.append(f"{name}: names {m.group(1)} (/proc is read descriptor-relative only)")
        for m in LINUX_LITERALS.finditer(code):
            out.append(f'{name}: names the /proc entry "{m.group(1)}"')
        for m in PROCESS_RIGHT.finditer(ident):
            if m.group(0) not in PROCESS_NAME_ALLOWED:
                out.append(f"{name}: names the process right {m.group(0)}")
        for m in TOKEN_NAME.finditer(ident):
            if m.group(0) not in TOKEN_ALLOWED:
                out.append(f"{name}: names the token right {m.group(0)}")
        for m in TOKEN_CLASS.finditer(ident):
            if m.group(0) not in TOKEN_CLASS_ALLOWED:
                out.append(f"{name}: names the token class {m.group(0)}")
        reads = len(TOKEN_CLASSES_READ) if name == TU else 0
        if len(TOKEN_READ.findall(ident)) != reads:
            out.append(f"{name}: GetTokenInformation must appear exactly {reads} time(s)")
        elif reads and sorted(TOKEN_READ_CALL.findall(ident)) != TOKEN_CLASSES_READ:
            out.append(f"{name}: GetTokenInformation does not read each class once from token.get()")
        for m in INCLUDE.finditer(code):
            path = m.group(1)
            if "plugins/" in path or path.rsplit("/", 1)[-1].startswith("echo_"):
                out.append(f"{name}: includes a plugin header ({path})")
        want = 1 if name == TU else 0
        for what, any_use, good_call in (("OpenProcess", OPEN_PROCESS, OPEN_PROCESS_CALL),
                                         ("OpenProcessToken", OPEN_TOKEN, OPEN_TOKEN_CALL)):
            if len(any_use.findall(ident)) != want:
                out.append(f"{name}: {what} must appear exactly {want} time(s)")
            elif want and not good_call.search(ident):
                out.append(
                    f"{name}: {what} is not called with the limited right on the listed process")

    ident = lexh.lex(tu, keep_strings=False)
    if not re.search(r"\b(read_file_no_follow_at|bind_proc_dir)\b", ident):
        out.append(f"{TU}: reads /proc without the no-follow descriptor-relative route")
    if not re.search(r"\benumerate_proc_pids\b", ident):
        out.append(f"{TU}: does not walk /proc through enumerate_proc_pids")
    for m in OWN_WALK.finditer(ident):
        out.append(f"{TU}: walks a directory itself ({m.group(1)})")
    for m in TU_BANS.finditer(ident):
        out.append(f"{TU}: names {m.group(1)}")
    code = lexh.lex(tu)
    if len(SYSCTL_NAME.findall(code)) != 1 or not SYSCTL_CALL.search(code):
        out.append(f"{TU}: names sysctlbyname other than once for sysctl.proc_translated")
    if len(GETSID.findall(ident)) != 1 or not GETSID_CALL.search(ident):
        out.append(f"{TU}: the session id is not read by one getsid call on the row's pid")
    if len(BSD_CALL.findall(ident)) != 1:
        out.append(f"{TU}: the BSD info record is not read once with the zombie argument")
    if not TOKEN_BINDING.search(ident):
        out.append(f"{TU}: `token` is not bound to the opened token handle")
    if not OWNER_SID.search(ident):
        out.append(f"{TU}: the owner SID is not read from the TokenUser answer")
    if not TOKEN_USER_CALL.search(ident) or not TOKEN_USER_BUFFER.search(ident):
        out.append(f"{TU}: the TokenUser query does not fill token_user by its own size")
    if not CONST_PID.search(ident):
        out.append(f"{TU}: read_handle_facts does not take the listed pid as a const")
    if len(BOUNDED_READ.findall(ident)) != 1 or not BOUNDED_READ_CALL.search(ident):
        out.append(f"{TU}: not exactly one bounded read on its slot with the caller's deadline")
    if len(SLOT_DEFINITION.findall(ident)) != 1:
        out.append(f"{TU}: g_process_detail_slot is not defined exactly once")
    if len(TIME_BUDGET_CALL.findall(ident)) != 1:
        out.append(f"{TU}: time_budget_spent(started, deadline, ...) must be asked exactly once, "
                   "with the caller's deadline")
    if len(BUDGET_STARTED_AT_CALL.findall(ident)) != 1:
        out.append(f"{TU}: the time budget is not counted from the call: `started` must be read from "
                   "steady_clock::now() in read_process_details straight before `return run(deadline, ...)`")
    for needed in NEEDED:
        if not re.search(rf"\b{needed}\b", ident):
            out.append(f"{TU}: does not contain {needed}: the gate would pass vacuously")

    detail_code = lexh.lex(shared[SHARED[1]])
    if len(TASK_LITERAL.findall(detail_code)) != 1 or not TASK_ROUTE.search(detail_code):
        out.append(f"{SHARED[1]}: task/ is not opened no-follow from the held pid descriptor")
    if not TID_ROUTE.search(detail_code):
        out.append(f"{SHARED[1]}: a thread is not opened no-follow from the held task/ descriptor")

    included = set(INCLUDE.findall(lexh.lex(public)))
    if included != PUBLIC_INCLUDES:
        out.append(f"{PUBLIC}: includes {sorted(included)}, not exactly {sorted(PUBLIC_INCLUDES)}")
    for m in HEADER_BANS.finditer(lexh.lex(public, keep_strings=False)):
        out.append(f"{PUBLIC}: names {m.group(1)}")
    if DEFAULT_ARGUMENT.search(lexh.lex(public, keep_strings=False)):
        out.append(f"{PUBLIC}: read_process_details has a default argument")
    return out


def image_tu_findings(src: str) -> list[str]:
    """The one TU behind read_process_image_path: one path call of the pinned shape and no other."""
    ident = lexh.lex(src, keep_strings=False)
    out = [f"{IMAGE_TU}: names {m.group(1)}" for m in IMAGE_OTHER_CALL.finditer(ident)]
    if len(re.findall(r"\bproc_pidpath\b", ident)) != 1 or not IMAGE_PATH_CALL.search(ident):
        out.append(f"{IMAGE_TU}: proc_pidpath is not called exactly once on the asked pid")
    return out


def self_check(tu: str, public: str, shared: dict[str, str]) -> list[str]:
    """Every planted mutant must be flagged by the check it is planted for."""
    shell = {READER_ALLOWED: "#include <yuzu/agent/process_detail_read.hpp>\n"}
    second = "agents/plugins/x/src/x.cpp"
    for name, plugins, expected in (
            ("a second plugin including the header",
             {**shell, second: '#include "yuzu/agent/process_detail_read.hpp"\n'}, f"{second}: a plugin"),
            ("a second plugin calling the reader",
             {**shell, second: "auto r = yuzu::agent::read_process_details(d);\n"}, f"{second}: a plugin"),
            ("a header of the processes plugin",
             {**shell, "agents/plugins/processes/src/x.hpp": "auto p = &read_process_details;\n"},
             "x.hpp: a plugin"),
            ("no reader in the shell", {READER_ALLOWED: "int f();\n"}, "vacuously")):
        if not any(expected in f for f in plugin_findings(plugins)):
            return [f"self-check: did not flag the plugin mutant: {name}"]
    if plugin_findings({**shell, second: "// read_process_details is agent-core's\nint f();\n"}):
        return ["self-check: flagged a comment that names the reader"]
    image = (ROOT / IMAGE_TU).read_text(encoding="utf-8", errors="replace")
    for extra, expected in (("int n = proc_pidpath(1, b, 1);", "exactly once"),
                            ("int n = proc_pidinfo(1, 2, 3, 0, 0);", "names proc_pidinfo")):
        if not any(expected in f for f in image_tu_findings(image + "\n" + extra + "\n")):
            return [f"self-check: did not flag the image TU mutant: {extra}"]
    real = (ROOT / READER_ALLOWED).read_text(encoding="utf-8", errors="replace")
    for name, old, new, expected in (
            ("no core read of the macOS image path", "agent::read_process_image_path(",
             "agent::other_read(", "through agent core"),
            ("proc_pidpath beside the core read", "return std::move(read.path);",
             "return resolve_exe_path(pid, tally);", "in plugin text")):
        if old not in real or not any(expected in f for f in image_findings(real.replace(old, new))):
            return [f"self-check: did not flag the plugin mutant: {name}"]
    win = SHARED[2]
    detail = SHARED[1]

    def add(text: str):
        return lambda src: src + "\n" + text + "\n"

    def swap(old: str, new: str):
        def apply(src: str) -> str:
            if old not in src:
                raise AssertionError(f"self-check anchor {old!r} not found")
            return src.replace(old, new)
        return apply

    tu_mutants = [
        ("a second open", add("OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);"),
         "OpenProcess must appear exactly 1"),
        ("a wider open", swap("PROCESS_QUERY_LIMITED_INFORMATION", "PROCESS_ALL_ACCESS"),
         "process right PROCESS_ALL_ACCESS"),
        ("a wider right named beside the class", add("DWORD r = PROCESS_QUERY_INFORMATION;"),
         "process right PROCESS_QUERY_INFORMATION"),
        ("a combined open right",
         swap("PROCESS_QUERY_LIMITED_INFORMATION, FALSE",
              "PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE"),
         "OpenProcess is not called with the limited right"),
        ("a second token open", add("OpenProcessToken(h, TOKEN_QUERY, &t);"),
         "OpenProcessToken must appear exactly 1"),
        ("a wider token right", swap("TOKEN_QUERY", "TOKEN_DUPLICATE"),
         "token right TOKEN_DUPLICATE"),
        ("an extra ptrace flavour", add("proc_pidinfo(1, PROC_PIDVNODEPATHINFO, 0, 0, 0);"),
         "PROC_PIDVNODEPATHINFO"),
        ("a descriptor flavour", add("int f = PROC_PIDFDVNODEINFO;"), "PROC_PIDFDVNODEINFO"),
        ("a second session read", add("auto s = getsid(0);"), "one getsid call"),
        ("a session read of another pid",
         swap("getsid(static_cast<pid_t>(pid))", "getsid(0)"), "one getsid call"),
        ("another BSD info flavour", add("int f = PROC_PIDT_SHORTBSDINFO;"),
         "PROC_PIDT_SHORTBSDINFO"),
        ("a BSD read without the zombie argument",
         swap("PROC_PIDTBSDINFO, 1,", "PROC_PIDTBSDINFO, 0,"), "zombie argument"),
        ("another rusage flavour", swap("RUSAGE_INFO_V2", "RUSAGE_INFO_V4"), "RUSAGE_INFO_V4"),
        ("a /mem literal", add('open("/proc/1/mem", 0);'), 'entry "mem"'),
        ("a /proc path to environ", add('open("/proc/1/environ", 0);'), 'entry "environ"'),
        ("a mach VM include", add("#include <mach/mach_vm.h>"), "mach/mach_vm.h"),
        ("another sysctl name", swap('"sysctl.proc_translated"', '"kern.procargs2"'),
         "names sysctlbyname other than once"),
        ("an Rtl name in the core TU", add('resolve("RtlNtStatusToDosError");'),
         "names RtlNtStatusToDosError"),
        ("a stream read", add('std::ifstream f("/proc/1/stat");'), "names ifstream"),
        ("a path readlink", add("readlink(p, b, n);"), "names readlink"),
        ("the cmdline entry", add('read(fd, "cmdline");'), 'entry "cmdline"'),
        ("an own walk", add("while (readdir(d)) {}"), "walks a directory itself (readdir)"),
        ("a plugin include", add('#include "../../plugins/echo/src/echo_proc_perf.hpp"'),
         "plugin header"),
        ("no pid walk", swap("enumerate_proc_pids", "list_pids"), "enumerate_proc_pids"),
        ("no descriptor-relative route", swap("bind_proc_dir", "bind_path"), "no-follow"),
        ("no libproc listing", swap("proc_listallpids", "list_all"), "vacuously"),
        ("a numeric libproc flavour", add("proc_pidinfo(1, 9, 0, 0, 0);"), "allowed flavour"),
        ("a variable libproc flavour", add("proc_pidinfo(1, flavour, 0, 0, 0);"),
         "allowed flavour"),
        ("a bare libproc reference", add("auto* fn = &proc_pidinfo;"), "allowed flavour"),
        ("a numeric rusage flavour", add("proc_pid_rusage(1, 2, &info);"), "allowed flavour"),
        ("a token right joined by a number",
         swap("TOKEN_QUERY, &raw_token", "TOKEN_QUERY | 0x0002, &raw_token"),
         "OpenProcessToken is not called with the limited right"),
        ("a fourth token query",
         add("GetTokenInformation(token.get(), TokenElevation, &e, sizeof e, &size);"),
         "GetTokenInformation must appear exactly 3"),
        ("the token owner in place of its user",
         swap("token.get(), TokenUser", "token.get(), TokenOwner"), "token class TokenOwner"),
        ("another token class", swap("TokenElevation, &elevation", "TokenGroups, &elevation"),
         "token class TokenGroups"),
        ("a variable token class",
         swap("token.get(), TokenElevation", "token.get(), wanted"), "each class once"),
        ("one class queried twice",
         swap("token.get(), TokenElevation", "token.get(), TokenIntegrityLevel"),
         "each class once"),
        ("a query of this process's token",
         swap("token.get(), TokenElevation", "GetCurrentProcessToken(), TokenElevation"),
         "each class once"),
        ("a token open on this process",
         swap("OpenProcessToken(process.get()", "OpenProcessToken(GetCurrentProcess()"),
         "OpenProcessToken is not called with the limited right"),
        ("the token bound to this process's token",
         swap("opened ? raw_token : nullptr", "GetCurrentProcessToken()"), "`token` is not bound"),
        ("the token bound to the thread's effective token",
         swap("opened ? raw_token : nullptr", "GetCurrentThreadEffectiveToken()"),
         "names GetCurrentThreadEffectiveToken"),
        ("the raw handle set to this process's token",
         swap("HANDLE raw_token = nullptr;", "HANDLE raw_token = GetCurrentProcessToken();"),
         "names GetCurrentProcessToken"),
        ("another pid opened", swap("FALSE, pid)", "FALSE, self_pid)"),
         "OpenProcess is not called with the limited right"),
        ("the owner SID taken from the label",
         swap("user_err, token_user, facts", "user_err, label, facts"), "owner SID is not read"),
        ("a TokenUser answer of another size",
         swap("sizeof token_user, &size", "4096, &size"), "by its own size"),
        ("a shorter TokenUser buffer",
         swap("sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]", "sizeof(TOKEN_USER)]"), "by its own size"),
        ("a pid that can be reassigned",
         swap("read_handle_facts(const std::uint32_t pid)", "read_handle_facts(std::uint32_t pid)"),
         "as a const"),
        ("a constant deadline",
         swap("g_process_detail_slot, deadline,",
              "g_process_detail_slot, kProcessDetailDeadline,"), "one bounded read"),
        ("another slot",
         swap("g_process_detail_slot, deadline,", "g_other_slot, deadline,"), "one bounded read"),
        ("a second slot definition",
         add("SingleFlightSlot& g_process_detail_slot = other;"), "defined exactly once"),
        ("a halved time budget",
         swap("time_budget_spent(started, deadline,", "time_budget_spent(started, deadline / 2,"),
         "asked exactly once"),
        ("the budget arguments swapped",
         swap("time_budget_spent(started, deadline,", "time_budget_spent(deadline, started,"),
         "asked exactly once"),
        ("a second budget check", add("bool x = time_budget_spent(started, deadline, now);"),
         "asked exactly once"),
        ("the budget started inside the worker",
         swap("const auto started = std::chrono::steady_clock::now();\n    return run(deadline, "
              "[pid, started, deadline] {",
              "return run(deadline, [pid, deadline] {\n        const auto started = "
              "std::chrono::steady_clock::now();"), "not counted from the call"),
        ("a halved deadline for the driver",
         swap("return run(deadline, [pid, started", "return run(deadline / 2, [pid, started"),
         "not counted from the call"),
    ]
    tu_mutants += [(f"core TU names {n}", add(f"{n}(x);"), f"names {n}") for n in (
        "NtReadVirtualMemory", "ZwReadVirtualMemory", "sysctl", "sysctlbyname", "KERN_PROCARGS2")]
    tu_mutants += [(f"banned {n}", add(f"{n}(x);"), f"names {n}") for n in (
        "AdjustTokenPrivileges", "LookupPrivilegeValueW", "SeDebugPrivilege", "SE_DEBUG_NAME",
        "DuplicateHandle", "ReadProcessMemory", "VirtualQueryEx", "OpenThread",
        "CreateRemoteThreadEx", "TerminateProcess", "QueryFullProcessImageNameW",
        "GetProcessImageFileNameW", "GetModuleFileNameExW", "CreateFileW",
        "K32EnumProcesses", "EnumProcessModules", "EnumProcesses", "task_for_pid", "task_read_for_pid",
        "task_inspect_for_pid", "task_name_for_pid", "processor_set_tasks", "task_threads",
        "task_info", "mach_vm_read", "vm_region", "ptrace", "proc_pidpath", "proc_regionfilename",
        "proc_pidfdinfo", "proc_fd", "proc_fdtype", "pbi_nfiles", "LookupAccountSidW",
        "LookupAccountNameW", "getpwuid", "getpwuid_r", "LsaLookupSids2", "ConvertSidToStringSidW", "OpenThreadToken",
        "NtQueryInformationToken", "ZwQueryInformationToken", "RtlConvertSidToUnicodeString",
        "SetThreadToken", "ImpersonateLoggedOnUser")]

    errs = []
    got = findings(tu, public, shared)
    if got:
        errs.append(f"self-check: the real sources are not clean: {got}")
    for name, mutate, expected in tu_mutants:
        if not any(expected in f for f in findings(mutate(tu), public, shared)):
            errs.append(f"self-check: did not flag the mutant: {name}")
    for name, mutate, expected in (
            ("driver include", add("#include <yuzu/agent/bounded_single_flight.hpp>"),
             "not exactly"),
            ("another read header", add("#include <yuzu/agent/proc_snapshot_read.hpp>"),
             "not exactly"),
            ("std::function", add("std::function<void()> hook;"), "std::function"),
            ("default argument",
             swap("std::chrono::milliseconds deadline);",
                  "std::chrono::milliseconds deadline = kProcessDetailDeadline);"),
             "default argument"),
            ("test seam", add("void read_process_details_for_test();"), "_for_test")):
        if not any(expected in f for f in findings(tu, mutate(public), shared)):
            errs.append(f"self-check: did not flag the header mutant: {name}")
    for name, path, mutate, expected in (
            ("table size in a header", detail, add("int n = info.pbi_nfiles;"), "pbi_nfiles"),
            ("plugin include in a header", detail, add('#include "echo_proc_perf.hpp"'),
             "plugin header"),
            ("open in a header", win, add("OpenProcess(0, FALSE, pid);"),
             "OpenProcess must appear exactly 0"),
            ("task/ opened by path", detail,
             swap('open_dir_no_follow_at(pid_dirfd, "task")', 'open_dir_no_follow("task")'),
             "task/ is not opened"),
            ("a second task/ name", detail, add('auto p = base + "task";'), "task/ is not opened"),
            ("a thread opened by path", detail,
             swap("open_dir_no_follow_at(task.dir.fd(), entry->d_name)",
                  "open_dir_no_follow(entry->d_name)"), "a thread is not opened"),
            ("another Rtl name in a header", win,
             add('resolve("RtlAdjustPrivilege");'), "names RtlAdjustPrivilege"),
            ("token query in a header", win,
             add("GetTokenInformation(t, TokenElevation, &e, sizeof e, &n);"),
             "GetTokenInformation must appear exactly 0")):
        mutated = dict(shared, **{path: mutate(shared[path])})
        if not any(expected in f for f in findings(tu, public, mutated)):
            errs.append(f"self-check: did not flag the shared mutant: {name}")
    return errs


def main() -> int:
    missing = [p for p in (TU, PUBLIC, IMAGE_TU, *SHARED) if not (ROOT / p).is_file()]
    if missing:
        print(f"FAIL: not found, the gate would pass vacuously: {missing}")
        return 1

    def read(path: str) -> str:
        return (ROOT / path).read_text(encoding="utf-8", errors="replace")

    tu, public = read(TU), read(PUBLIC)
    shared = {p: read(p) for p in SHARED}
    errs = findings(tu, public, shared) + plugin_findings(plugin_texts())
    errs += image_findings(read(READER_ALLOWED))
    errs += image_tu_findings(read(IMAGE_TU))
    errs = errs or self_check(tu, public, shared)
    for e in errs:
        print("FAIL:", e)
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
