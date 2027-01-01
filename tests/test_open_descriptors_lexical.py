#!/usr/bin/env python3
"""Lexical gate for the open-descriptor reader (agent core, ADR-3012).

The reader describes what a process has open and never reads it, so what it may call is pinned in
source text:
  * macOS: libproc only, every call naming an allow-listed flavour (the descriptor list, the vnode,
    pipe and socket records of one descriptor, rusage V2); no task port, no Mach VM, no path call;
  * Linux: /proc is walked and read through held descriptors only (the no-follow route); the one
    link-text call is readlinkat and the one type/inode/link-count call is statx, each made once and
    asking only for the fields the assembly uses; nothing opens, reads, receives, maps or controls a
    descriptor's target, and no /proc entry that holds contents is named;
  * Windows: this TU forwards to the Windows TU with the caller's start and unscaled deadline and
    names no process, handle or file call;
  * Windows handle calls live in one TU of their own: two process rights, one duplicate with no
    access, made by the factory the probe lane calls and owned by its probe job, no hand close,
    three queries with the retired flag read between them, one more for a regular disk file's index (after the
    name, decoded by the returned length), and a closed list of entry points. No
    other source under agents/ takes a right to another process's handles; the pure headers name no
    Windows type; the probe lane makes a job only after it admits it, detaches and never joins;
  * the TU names no mount-table path: the hidepid judge reads this process's mountinfo through the shared
    reader, `fs_walk::read_proc_visibility(proc_fd, sh::kMountInfoCap)`, called once (agents/shared/mount_table_read.hpp);
  * one bounded read, on the TU's own slot, with the caller's deadline;
  * a name that fills its buffer is a cut name (ADR-3012 D5): the Linux link text and the macOS
    vnode path are each compared with `>=` against the buffer, written once, so a name of exactly
    the buffer's size is never read as whole;
  * the time budget is counted from the call: the start is taken from the steady clock in
    read_open_descriptors, before the driver and its slot wait, and every OS leg asks
    time_budget_spent(started, deadline, ...) with the caller's deadline unscaled;
  * the public header includes exactly the six headers named here and keeps std::function, default
    arguments and the test seam out;
  * no plugin is spelled in the files, and no plugin names the reader, its public header or its test
    seam: READER_ALLOWED, the plugin files that may, holds the processes plugin (its `open_files` action)
    and a plugin that needs the reader adds its file there in the change that adds the action
    (ADR-3008);
  * the processes plugin takes the digest-cache token of an action once, in `do_open_files`, outside
    the lambda that hashes, and gives a hash request that token and no other;
  * the descriptor hash's own TU (open_descriptor_hash.cpp, ADR-3008 D6) opens the file behind a
    descriptor once per OS leg (Linux: an O_PATH pin of the held fd entry, then one read-only open
    through /proc/self/fd; macOS: one checked open of the vnode path), reads only the data
    descriptor, stats only the pin and the data descriptor, and calls no write, seek, map, duplicate or
    process call; on Windows the order is the reopen, the volume, the name, the named-stream test and
    then the shared hash body, with the cache asked on the identity of the data stamp alone. The
    plugin rule for it (`hash_open_descriptor`) is in tests/test_bounded_os_call_lexical.py. Its pure header
    (open_descriptors_hash.hpp) is scanned with the same lists and holds ::read, ::fstat and ::fstatfs once each;
    both ban every call of the reader's list but the ones they pin by count.

Best-effort: a name built by a macro or through a function pointer is not seen. Every check has a
planted mutant in self_check(), so a check that stops matching fails the gate.
"""
import functools
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cpp_lex_helper as lexh  # noqa: E402


# The self-checks lex the same few sources thousands of times: one lexing per distinct text and mode.
lex = functools.lru_cache(maxsize=None)(lexh.lex)

TU = "agents/core/src/open_descriptor_read.cpp"
WIN_TU = "agents/core/src/open_descriptor_read_win.cpp"
PUBLIC = "agents/core/include/yuzu/agent/open_descriptor_read.hpp"
HASH_TU = "agents/core/src/open_descriptor_hash.cpp"
WIN_CORE = "agents/shared/open_descriptors_win.hpp"
LANE = "agents/core/src/open_descriptor_probe_lane.hpp"
# open_descriptors.hpp is the umbrella over the model, Linux and macOS headers: every rule scans all four.
SHARED = ("agents/shared/open_descriptors.hpp", "agents/shared/proc_net_sockets.hpp",
          "agents/shared/proc_visibility.hpp", WIN_CORE, LANE,
          "agents/shared/open_descriptors_model.hpp", "agents/shared/open_descriptors_linux.hpp",
          "agents/shared/open_descriptors_macos.hpp")
AGENTS = "agents"
PLUGINS = "agents/plugins"
PLUGIN_SUFFIXES = {".cpp", ".hpp", ".h", ".mm", ".m"}

# Every ban list is a tuple of (regex, sample): the regexes build the pattern, and the self-check plants
# each sample once, so an alternative that stops matching fails the gate (#10230).
BAN_NAMES = (
    ("task_for_pid", "task_for_pid"), ("task_read_for_pid", "task_read_for_pid"),
    ("task_inspect_for_pid", "task_inspect_for_pid"), ("task_name_for_pid", "task_name_for_pid"),
    (r"processor_set_tasks\w*", "processor_set_tasks"), ("task_threads", "task_threads"),
    ("task_info", "task_info"), (r"vm_\w+", "vm_read"), (r"mach_vm_\w+", "mach_vm_read"),
    ("ptrace", "ptrace"), ("proc_pidpath", "proc_pidpath"),
    ("proc_regionfilename", "proc_regionfilename"), ("proc_name", "proc_name"),
    ("proc_listpids", "proc_listpids"), ("proc_listpidspath", "proc_listpidspath"),
    ("proc_pidfileportinfo", "proc_pidfileportinfo"), ("sysctl", "sysctl"),
    ("sysctlbyname", "sysctlbyname"), (r"OpenProcess\w*", "OpenProcess"),
    ("DuplicateHandle", "DuplicateHandle"), (r"PROCESS_\w+", "PROCESS_QUERY_INFORMATION"),
    (r"Nt[A-Z]\w*", "NtQuerySystemInformation"), (r"Zw[A-Z]\w*", "ZwQueryObject"),
    (r"CreateFile\w*", "CreateFileW"), (r"ReadFile\w*", "ReadFile"),
    ("DeviceIoControl", "DeviceIoControl"), ("ReadProcessMemory", "ReadProcessMemory"),
    ("CreateToolhelp32Snapshot", "CreateToolhelp32Snapshot"), ("process_vm_readv", "process_vm_readv"),
    ("pidfd_getfd", "pidfd_getfd"), ("pidfd_open", "pidfd_open"),
)


def alternatives(table) -> str:
    return "|".join(regex for regex, _ in table)


BANS = re.compile(rf"\b({alternatives(BAN_NAMES)})\b")
MACH_INCLUDE = re.compile(r"#\s*(?:include|import)\s*[<\"](mach/[^>\"]*)[>\"]")
PROC_PID = re.compile(r"\bPROC_PID\w*")
PROC_PID_ALLOWED = {"PROC_PIDLISTFDS", "PROC_PIDLISTFD_SIZE", "PROC_PIDFDVNODEPATHINFO",
                    "PROC_PIDFDPIPEINFO", "PROC_PIDFDSOCKETINFO"}
RUSAGE = re.compile(r"\bRUSAGE_INFO_\w+")
RUSAGE_ALLOWED = {"RUSAGE_INFO_V2"}
# Every use of a libproc read is a call whose flavour argument is an allowed one, so a number, a
# variable or a bare reference to the function is a finding.
LIBPROC_NAME = re.compile(r"\b(proc_pidinfo|proc_pidfdinfo|proc_pid_rusage)\b")
ARGUMENT = r"(?:static_cast\s*<\s*int\s*>\s*\(\s*\w+\s*\)|\w+)"
LIBPROC_CALL = {
    "proc_pidinfo": re.compile(rf"proc_pidinfo\s*\(\s*{ARGUMENT}\s*,\s*PROC_PIDLISTFDS\s*,"),
    "proc_pidfdinfo": re.compile(
        rf"proc_pidfdinfo\s*\(\s*{ARGUMENT}\s*,\s*{ARGUMENT}\s*,\s*"
        r"(?:PROC_PIDFDVNODEPATHINFO|PROC_PIDFDPIPEINFO|PROC_PIDFDSOCKETINFO)\s*,"),
    "proc_pid_rusage": re.compile(rf"proc_pid_rusage\s*\(\s*{ARGUMENT}\s*,\s*RUSAGE_INFO_V2\s*,"),
}
# A call to the syscall or stdio name, qualified (any file) or bare (the TU and the public header,
# which hold no callable of that name). `read(` as a member or a parameter's call is not matched.
LINUX_SYSCALLS = (
    ("openat", "openat"), ("openat2", "openat2"), ("open", "open"), ("creat", "creat"),
    ("fopen", "fopen"), ("freopen", "freopen"), ("read", "read"), ("pread", "pread"),
    ("pread64", "pread64"), ("readv", "readv"), ("preadv", "preadv"), ("recv", "recv"),
    ("recvfrom", "recvfrom"), ("recvmsg", "recvmsg"), ("ioctl", "ioctl"), ("mmap", "mmap"),
    ("readlink", "readlink"), ("fcntl", "fcntl"), ("lseek", "lseek"), ("fstat", "fstat"),
    ("getsockopt", "getsockopt"), ("sendmsg", "sendmsg"), ("splice", "splice"), ("flock", "flock"),
    (r"pidfd_\w+", "pidfd_send_signal"),
)
LINUX_SYSCALL = rf"(?:{alternatives(LINUX_SYSCALLS)})"
LINUX_QUALIFIED = re.compile(rf"(?<![\w>])::\s*({LINUX_SYSCALL})\s*\(")
LINUX_BARE = re.compile(rf"(?<![\w.>:])({LINUX_SYSCALL})\s*\(")
STREAM_NAMES = ("ifstream", "ofstream", "fstream", "FILE")
LINUX_STREAMS = re.compile(rf"\b({'|'.join(STREAM_NAMES)})\b")
WALK_NAMES = ("opendir", "fdopendir", "readdir", "readdir_r", "closedir", "scandir", "ftw", "nftw")
OWN_WALK = re.compile(rf"\b({'|'.join(WALK_NAMES)})\b")
# A literal that is one of these /proc entries, or a path that ends in one.
PROC_ENTRIES = ("exe", "cmdline", "environ", "maps", "mem", "fdinfo")
LINUX_LITERALS = re.compile(rf'"(?:[^"\n]*/)?({"|".join(PROC_ENTRIES)})"')
READLINKAT_CALL = re.compile(r"\breadlinkat\s*\(")
STATX_CALL = re.compile(r"\bstatx\s*\(")
STATX_NAME = re.compile(r"\b(?:AT_)?STATX_\w+|\bAT_(?:NO_AUTOMOUNT|EMPTY_PATH|SYMLINK_NOFOLLOW|SYMLINK_FOLLOW)\b")
STATX_ALLOWED = {"STATX_TYPE", "STATX_INO", "STATX_NLINK", "AT_STATX_DONT_SYNC", "AT_NO_AUTOMOUNT"}
INCLUDE = re.compile(r"#\s*(?:include|import)\s*[<\"]([^>\"\n]+)[>\"]")
HEADER_BANS = re.compile(r"\b(std\s*::\s*function|\w+_for_test)\b")
DEFAULT_ARGUMENT = re.compile(r"\bread_open_descriptors\s*\([^;{]*=")
# The TU names no mount table: the hidepid judge reads it through the shared reader, bounded by kMountInfoCap.
MOUNTINFO_NAME = re.compile(r'"mountinfo"')
SHARED_VISIBILITY_READ = re.compile(r"\bsh\s*::\s*fs_walk\s*::\s*read_proc_visibility\s*\(\s*proc_fd\s*,\s*sh\s*::\s*kMountInfoCap\s*\)")
# A named pid /proc answers "no such file" for is judged by the mount options only when the pid
# was asked for by name (`only`) and the answer was "absent"; a listed pid was shown to the agent.
NAMED_PID_HIDEPID = re.compile(
    r"const\s+bool\s+absent\s*=\s*sh::linux_errno_cause\s*\(\s*dir\.err\s*\)\s*==\s*"
    r"sh::FieldCause::exited\s*;\s*return\s+sh::settle_unopened_pid\s*\(\s*pid\s*,\s*dir\.err\s*,\s*"
    r"only\s*&&\s*absent\s*\?\s*detail\s*::\s*own_proc_visibility\s*\(\s*proc\.dir\.fd\s*\(\s*\)\s*\)\s*:\s*"
    r"sh::ProcVisibility::visible\s*\)\s*;")
NEEDED = ("proc_pidinfo", "proc_pidfdinfo", "proc_pid_rusage", "proc_listallpids",
          "bind_proc_dir", "open_dir_no_follow_at", "walk_dir_capped", "readlinkat", "statx",
          "stx_mask", "AT_NO_AUTOMOUNT", "run_bounded_read", "read_proc_visibility",
          "read_windows_descriptors")
WINDOWS_FORWARD = re.compile(r"\breturn\s+detail::read_windows_descriptors\s*\(\s*only\s*,\s*started"
                             r"\s*,\s*deadline\s*\)\s*;")
PUBLIC_INCLUDES = {"chrono", "cstdint", "optional", "open_descriptors.hpp",
                   "yuzu/agent/bounded_status.hpp", "yuzu/plugin.h"}
BOUNDED_READ = re.compile(r"\brun_bounded_read\s*<")
BOUNDED_READ_CALL = re.compile(r"\brun_bounded_read\s*<\s*OpenDescriptorRead\s*>\s*\(\s*"
                               r"g_open_descriptor_slot\s*,\s*deadline\s*,")
# The stalled-handle count is logged by the caller, after the read and only for an answer it has:
# a worker that outlived its deadline would log late.
STALLED_LOG = re.compile(r"\bout\s*\.\s*list\s*=\s*owned\s*\(\s*\)\s*;\s*return\s+out\s*;\s*\}\s*\)\s*;\s*"
                         r"if\s*\(\s*read\s*\.\s*status\s*==\s*BoundedStatus\s*::\s*Completed\s*\)")
# A name that fills its buffer was cut: readlinkat gives no other sign, and the path buffer must
# leave room for its terminator. Each comparison is `>=`, written once.
LINK_NAME_FULL = re.compile(
    r"\bout\.full\s*=\s*static_cast\s*<\s*std::size_t\s*>\s*\(\s*n\s*\)\s*>=\s*out\.target\.size\s*\(\s*\)\s*;")
PATH_NAME_FULL = re.compile(
    r"\bout\.path_full\s*=\s*length\s*\+\s*1\s*>=\s*sizeof\s+info\.pvip\.vip_path\s*;")
# The deadline is held to [0, kOpenDescriptorsDeadline] once, at the entry, and the start of the
# time budget is read in read_open_descriptors straight before the one call that
# hands the reader to the driver, and carried into read_all by value with the unscaled deadline.
TIME_BUDGET_CALL = re.compile(r"\btime_budget_spent\s*\(\s*started\s*,\s*deadline\s*,")
BUDGET_STARTED_AT_CALL = re.compile(
    r"const\s+auto\s+deadline\s*=\s*clamp_open_descriptors_deadline\s*\(\s*requested\s*\)\s*;\s*"
    r"const\s+auto\s+started\s*=\s*std::chrono::steady_clock::now\s*\(\s*\)\s*;\s*"
    r"return\s+run\s*\(\s*deadline\s*,\s*\[\s*pid\s*,\s*started\s*,\s*deadline\s*\]\s*"
    r"\{\s*return\s+read_all\s*\(\s*pid\s*,\s*started\s*,\s*deadline\s*\)\s*;\s*\}\s*\)\s*;")
SLOT_DEFINITION = re.compile(r"\bSingleFlightSlot\s*&\s*g_open_descriptor_slot\s*=")
SEAM = re.compile(r"\b(?:read_open_descriptors_for_test|parked_descriptor_probes_for_test|"
                  r"open_descriptor_read_seam)\b")
# The reader and its public header are agent-core's: a plugin that names either is a plugin that
# reads another process's descriptors, which is a new action with its own review (ADR-3012 D8).
READER = re.compile(r"\bread_open_descriptors\b|\bopen_descriptor_read\.hpp\b")
PROCESSES_PLUGIN = "agents/plugins/processes/src/processes_plugin.cpp"
# the processes plugin's `open_files` action lists descriptors, then hashes the files behind them
READER_ALLOWED: set[str] = {PROCESSES_PLUGIN}

# The token that scopes the descriptor hash's digest cache to ONE action. The core cache outlives an action and is
# emptied only by a different token, so a token that is a constant, or one taken per hash, serves one action's
# digests to the next (or never serves a hit): the plugin takes it once per action, in the function that runs it.
TOKEN_ALLOCATOR = re.compile(r"\bnew_descriptor_hash_action_token\s*\(")
TOKEN_DECLARATION = re.compile(r"\bconst\s+std::uint64_t\s+action_token\s*=\s*"
                               r"yuzu::agent::new_descriptor_hash_action_token\s*\(\s*\)\s*;")
TOKEN_ASSIGNMENT = re.compile(r"\baction_token\s*=(?!=)\s*([^;]*);")
OPEN_FILES_SHELL = re.compile(r"\bint\s+do_open_files\s*\(")


# ── the Windows leg's own TU ────────────────────────────────────────────────
# The one place that duplicates another process's handle, so its calls are pinned by shape.
WIN_BAN_NAMES = (
    (r"ReadFile\w*", "ReadFile"), (r"WriteFile\w*", "WriteFile"), ("DeviceIoControl", "DeviceIoControl"),
    ("ReadProcessMemory", "ReadProcessMemory"), ("WriteProcessMemory", "WriteProcessMemory"),
    (r"OpenThread\w*", "OpenThread"), ("OpenProcessToken", "OpenProcessToken"),
    (r"AdjustToken\w+", "AdjustTokenPrivileges"), (r"LookupPrivilege\w+", "LookupPrivilegeValueW"),
    ("SetThreadToken", "SetThreadToken"), (r"Impersonate\w+", "ImpersonateLoggedOnUser"),
    ("TerminateThread", "TerminateThread"), ("SuspendThread", "SuspendThread"),
    ("TerminateProcess", "TerminateProcess"), (r"CreateRemoteThread\w*", "CreateRemoteThreadEx"),
    (r"CreateThread\w*", "CreateThread"), (r"_beginthread\w*", "_beginthreadex"),
    (r"Sleep\w*", "Sleep"), (r"WaitFor\w+", "WaitForSingleObject"), ("SwitchToThread", "SwitchToThread"),
    (r"GetTickCount\w*", "GetTickCount64"), (r"QueryPerformance\w+", "QueryPerformanceCounter"),
    ("thread", "thread"), ("jthread", "jthread"), ("this_thread", "this_thread"), ("async", "async"),
    (r"DUPLICATE_\w+", "DUPLICATE_SAME_ACCESS"), ("CloseHandle", "CloseHandle"),
    # The reopen asks attribute rights only: no data right, no seek, no mapping, no lock.
    (r"SetFilePointer\w*", "SetFilePointerEx"), (r"MapViewOfFile\w*", "MapViewOfFileEx"),
    (r"CreateFileMapping\w*", "CreateFileMappingW"), (r"LockFile\w*", "LockFileEx"),
    ("FILE_READ_DATA", "FILE_READ_DATA"), ("GENERIC_READ", "GENERIC_READ"),
)
WIN_BANS = re.compile(rf"\b({alternatives(WIN_BAN_NAMES)})\b")
# A hand-written release, and an Nt call that does not go through the resolved entry points.
WIN_RELEASE = re.compile(r"(?:\.|->)\s*reset\s*\(|\bclose_handle_\s*\(")
WIN_DIRECT_NT = re.compile(r"\b(?:Nt|Zw|Rtl)[A-Z]\w*\s*\(")
WIN_OPEN = re.compile(r"::\s*OpenProcess\s*\(\s*PROCESS_DUP_HANDLE\s*\|\s*"
                      r"PROCESS_QUERY_LIMITED_INFORMATION\s*,\s*FALSE\s*,")
# No access, not inheritable, no options, and owned from the next statement.
WIN_DUPLICATE = re.compile(
    r"::\s*DuplicateHandle\s*\(\s*process\s*,[^;]*?,\s*::\s*GetCurrentProcess\s*\(\s*\)\s*,"
    r"\s*&raw\s*,\s*0\s*,\s*FALSE\s*,\s*0\s*\)\s*;\s*"
    r"KernelHandle\s+duplicate\s*\{\s*copied\s*\?\s*raw\s*:\s*nullptr\s*\}\s*;")
# Made only by the factory the lane calls once a probe thread can take the job, so no other thread
# holds a duplicate: the factory's first statement asks for it, and the one function that makes it
# starts with the call.
WIN_FACTORY = re.compile(r"\blane\s*\.\s*ask\s*\(\s*key\s*,\s*kDescriptorProbeStall\s*,\s*\[\s*&\s*\]"
                         r"\s*\(\s*\)\s*noexcept\s*->\s*std\s*::\s*optional\s*<\s*WinProbeJob\s*>\s*\{"
                         r"\s*KernelHandle\s+duplicate\s*=\s*duplicate_for_probe\s*\(\s*process\s*,\s*entry\s*\.\s*"
                         r"value\s*,\s*refused\s*\)\s*;\s*if\s*\(\s*!\s*duplicate\s*\)\s*return\s+std\s*::\s*nullopt\s*;")
WIN_DUPLICATE_FN = re.compile(r"\bKernelHandle\s+duplicate_for_probe\s*\(\s*HANDLE\s+process\s*,\s*std\s*::\s*uint64_t\s+value"
                              r"\s*,\s*std\s*::\s*uint32_t\s*&\s*err\s*\)\s*noexcept\s*\{\s*HANDLE\s+raw\s*=\s*nullptr\s*;"
                              r"\s*const\s+BOOL\s+copied\s*=\s*::\s*DuplicateHandle\b")
# A kernel object address is read nowhere in this TU: the probe key is the handle's own identity,
# and a second handle of one object is found by comparing duplicates.
WIN_OBJECT_READ = re.compile(r"\b(?:entry|key)\s*\.\s*object\b")
WIN_OBJECT_KEY = re.compile(r"\bProbeKey\s+key\s*\{\s*entry\s*\.\s*pid\s*,\s*created\s*,\s*entry\s*\.\s*value\s*\}")
WIN_JOB_OWNS = re.compile(r"\breturn\s+WinProbeJob\s*\{\s*std\s*::\s*move\s*\(\s*held\s*\)\s*,\s*std\s*::\s*move\s*\(\s*"
                          r"duplicate\s*\)\s*,")
# The job names its duplicate as it takes it, and the name is the member before the duplicate, so it is
# destroyed after the close: the value stays named while the close runs.
WIN_HELD_MADE = re.compile(r"\bmake_unique\s*<\s*HeldProbeHandle\s*>\s*\(\s*g_probe_registry\s*\)")
WIN_HELD_NAMED = re.compile(
    r"\bheld\s*->\s*hold\s*\(\s*::\s*GetCurrentProcessId\s*\(\s*\)\s*,\s*reinterpret_cast\s*<\s*std\s*::\s*"
    r"uintptr_t\s*>\s*\(\s*duplicate\s*\.\s*get\s*\(\s*\)\s*\)\s*\)\s*;\s*return\s+WinProbeJob\s*\{\s*std\s*::\s*"
    r"move\s*\(\s*held\s*\)\s*,\s*std\s*::\s*move\s*\(\s*duplicate\s*\)")
WIN_HELD_ORDER = re.compile(r"\bstd\s*::\s*unique_ptr\s*<\s*HeldProbeHandle\s*>\s*held\s*;\s*"
                            r"KernelHandle\s+duplicate\s*;")
WIN_STUCK_FIRST = re.compile(r"\blane\s*\.\s*stuck\s*\(\s*key\s*\).*?\bduplicate_for_probe\s*\(\s*process\b", re.S)
# A handle that was not asked about, or did not answer, reads stalled: never as a described one.
WIN_STUCK_ANSWER = re.compile(r"\bif\s*\(\s*lane\s*\.\s*stuck\s*\(\s*key\s*\)\s*\)\s*return\s*\{\s*\.stalled"
                              r"\s*=\s*true\s*\}\s*;")
WIN_LANE_ANSWER = re.compile(
    r"\bif\s*\(\s*answered\s*\)\s*return\s+answered\s*->\s*stuck\s*\?\s*sh\s*::\s*WinDescribe\s*\{\s*"
    r"\.stalled\s*=\s*true\s*\}\s*:\s*sh\s*::\s*WinDescribe\s*\{\s*\.facts\s*=\s*std\s*::\s*move\s*\(\s*"
    r"answered\s*->\s*facts\s*\)\s*\}\s*;\s*if\s*\(\s*answered\s*\.\s*error\s*\(\s*\)\s*==\s*ProbeMiss\s*::\s*no_job\s*\)\s*return\s*\{\s*"
    r"\.duplicate_err\s*=\s*refused\s*\}\s*;\s*return\s*\{\s*\.stalled\s*=\s*true\s*\}\s*;")
# A retired probe makes no query, and a duplicate of the object a stuck probe holds is answered stuck
# on the lane thread, before the first query (ADR-3008 D3): the retired flag and the one comparison
# are read in `run`, ahead of `query`, which holds every Nt call, and the factory that makes the
# duplicate never names the comparison.
WIN_RUN = re.compile(
    r"\bProbeAnswer\s+run\s*\(\s*const\s+std\s*::\s*atomic\s*<\s*bool\s*>\s*&\s*retired\s*\)\s*noexcept"
    r"\s*\{\s*if\s*\(\s*retired\s*\)\s*return\s*\{\s*\}\s*;\s*const\s+auto\s+same_object\s*=\s*\[\s*this\s*\]\s*\(\s*void\s*\*\s*a\s*,\s*void\s*\*\s*b\s*\)"
    r"\s*noexcept\s*\{\s*return\s+nt\s*\.\s*compare\s*\(\s*a\s*,\s*b\s*\)\s*!=\s*FALSE\s*;\s*\}\s*;\s*"
    r"if\s*\(\s*held\s*&&\s*held\s*->\s*same_as_parked\s*\(\s*duplicate\s*\.\s*get\s*\(\s*\)\s*,\s*"
    r"same_object\s*\)\s*\)\s*return\s*\{\s*\.stuck\s*=\s*true\s*\}\s*;\s*"
    r"return\s*\{\s*\.facts\s*=\s*query\s*\(\s*retired\s*\)\s*\}\s*;")
WIN_COMPARISON = re.compile(r"\b(?:same_as_parked|compare|CompareObjectHandles)\b")
# The retired flag is read between the queries: after the device type, after the standard information
# (where the helper that makes those two hands back to the name query), and the name is asked last.
WIN_QUERY_ORDER = re.compile(
    r"nt\.volume\s*\(.*?if\s*\(\s*retired\s*\)\s*return\s*;"
    r".*?nt\.file\s*\(.*?if\s*\(\s*out\.device_status\s*!=\s*0\s*\|\|\s*retired\s*\)\s*return\s+out\s*;"
    r".*?nt\.object\s*\(", re.S)
# Each query is asked of the job's own duplicate, with its one information class (a changed handle or
# class is a different question of a different object).
WIN_NT_CALLS = (
    ("volume", r"\bnt\s*\.\s*volume\s*\(\s*duplicate\s*\.\s*get\s*\(\s*\)\s*,\s*&io\s*,\s*&device\s*,\s*"
               r"sizeof\s+device\s*,\s*kFileFsDeviceInformation\s*\)", "kFileFsDeviceInformation", 4),
    ("file", r"\bnt\s*\.\s*file\s*\(\s*duplicate\s*\.\s*get\s*\(\s*\)\s*,\s*&io\s*,\s*&standard\s*,\s*"
             r"sizeof\s+standard\s*,\s*kFileStandardInformation\s*\)", "kFileStandardInformation", 5),
    ("volume serial", r"\bnt\s*\.\s*volume\s*\(\s*duplicate\s*\.\s*get\s*\(\s*\)\s*,\s*&vio\s*,\s*volume\s*,\s*"
                      r"sizeof\s+volume\s*,\s*kFileFsVolumeInformation\s*\)", "kFileFsVolumeInformation", 1),
    ("file index", r"\bnt\s*\.\s*file\s*\(\s*duplicate\s*\.\s*get\s*\(\s*\)\s*,\s*&io\s*,\s*index\s*,\s*"
                   r"sizeof\s+index\s*,\s*kFileInternalInformation\s*\)", "kFileInternalInformation", 6),
    ("object", r"\bnt\s*\.\s*object\s*\(\s*duplicate\s*\.\s*get\s*\(\s*\)\s*,\s*kObjectNameInformation\s*,\s*"
               r"info\s*,\s*sizeof\s+info\s*,\s*&needed\s*\)", "kObjectNameInformation", 1),
)
# A regular disk file's index (ADR-3012 D4, G1): asked once, on the probe thread, of the job's own duplicate, after
# the name, while the job is not retired and only for the kind the facts name `file`, and decoded from the bytes the
# call returned (the status block's length, never the buffer's size); an answer that is not exactly the class's size
# marks the index unread.
WIN_FILE_ID = re.compile(
    r"\bif\s*\(\s*!\s*retired\s*&&\s*sh\s*::\s*win_kind_of\s*\(\s*out\s*\)\s*==\s*sh\s*::\s*DescriptorKind\s*::\s*file\s*\)\s*\{"
    r"\s*alignas\s*\(\s*8\s*\)\s*unsigned\s+char\s+index\s*\[\s*sh\s*::\s*file_internal_information\s*::\s*kSize\s*\]\s*;"
    r"\s*IO_STATUS_BLOCK\s+io\s*\{\s*\}\s*;"
    r"\s*const\s+NTSTATUS\s+status\s*=\s*nt\s*\.\s*file\s*\(\s*duplicate\s*\.\s*get\s*\(\s*\)\s*,\s*&io\s*,\s*index\s*,"
    r"\s*sizeof\s+index\s*,\s*kFileInternalInformation\s*\)\s*;"
    r"\s*if\s*\(\s*status\s*==\s*0\s*&&\s*io\s*\.\s*Information\s*==\s*sizeof\s+index\s*\)"
    r"\s*out\s*\.\s*file_id\s*=\s*sh\s*::\s*decode_file_index\s*\(\s*std\s*::\s*span\s*<\s*const\s+unsigned\s+char\s*>"
    r"\s*\{\s*index\s*,\s*io\s*\.\s*Information\s*\}\s*\)\s*;"
    r"\s*else\s*out\s*\.\s*file_index_unread\s*=\s*true\s*;")
WIN_NT_CALLS_RE = {member: re.compile(shape) for member, shape, _, _ in WIN_NT_CALLS}
WIN_SNAPSHOT = re.compile(r"\bkSystemExtendedHandleInformation\s*=\s*64\s*;")
WIN_SNAPSHOT_CALL = re.compile(r"\bnt\.query_system\s*\(\s*kSystemExtendedHandleInformation\s*,")
# The snapshot's ceiling (ADR-3012 D6): the buffer grows only to what snapshot_capacity_for allows.
WIN_SNAPSHOT_CAPACITY = re.compile(
    r"\bif\s*\(\s*status\s*==\s*kStatusMismatch\s*\)\s*\{\s*"
    r"const\s+auto\s+capacity\s*=\s*sh::snapshot_capacity_for\s*\(\s*needed\s*\)\s*;\s*"
    r"if\s*\(\s*!\s*capacity\s*\)\s*return\s+failed\s*\(\s*status\s*\)\s*;\s*"
    r"buf\.resize\s*\(\s*\*\s*capacity\s*\)\s*;\s*continue\s*;\s*\}")
# The handle snapshot's buffer (ADR-3012 D6) is one vector of 1 MiB that only the capped resize grows,
# and the capped block runs only for a length mismatch, inside the retry loop. `buf` is named nowhere
# else: any other member, an assignment or a second buffer would raise the ceiling.
WIN_SNAPSHOT_FUNCTION = re.compile(r"\bHandleSnapshot\s+fetch_system_handle_snapshot\s*\(\s*const\s+NtApi\s*&\s*nt\s*\)\s*\{")
WIN_SNAPSHOT_BUFFER = re.compile(r"\bstd\s*::\s*vector\s*<\s*unsigned\s+char\s*>\s*buf\s*\(\s*std\s*::\s*size_t\s*\{\s*1\s*\}"
                                 r"\s*<<\s*20\s*\)\s*;")
WIN_SNAPSHOT_USE = re.compile(r"\bbuf\s*\.\s*(?:data|size|resize)\b|\bstd\s*::\s*move\s*\(\s*buf\s*\)")
WIN_SNAPSHOT_LOOP = re.compile(r"\bfor\s*\(\s*int\s+attempt\s*=\s*0\s*;\s*attempt\s*<\s*6\s*;\s*\+\+\s*attempt\s*\)\s*\{")
# No branch is dead: a guard written `if (false)` would leave a check in the text that never runs.
WIN_DEAD_BRANCH = re.compile(r"\bif\s*(?:constexpr\s*)?\(\s*(?:false|0|nullptr)\s*\)")
# One describe can wait out a whole stall, so the budget counts it first.
WIN_BUDGET = re.compile(r"\btime_budget_spent\s*\(\s*started\s*,\s*deadline\s*,\s*"
                        r"std::chrono::steady_clock::now\s*\(\s*\)\s*\+\s*kDescriptorProbeStall\s*\)")
WIN_REGISTRY = re.compile(r"\bg_probe_registry\s*=\s*\*\s*new\s+std::shared_ptr\s*<\s*ProbeRegistry\s*>")
WIN_NUL = re.compile(r'\bCreateFileW\s*\(\s*L"NUL"\s*,\s*0\s*,')
# The parked cap of the ADR, on the one lane of a listing.
WIN_CAP = re.compile(r"\bProbeLane\s*<\s*WinProbeJob\s*>\s*lane\s*\{\s*g_probe_registry\s*,\s*"
                     r"kMaxParkedDescriptorProbes\s*\}")
WIN_CAP_VALUE = re.compile(r"\bkMaxParkedDescriptorProbes\s*=\s*32\s*;")
# The stall wait of the ADR (D5).
WIN_STALL_VALUE = re.compile(r"\bkDescriptorProbeStall\s*\{\s*250\s*\}\s*;")
# The reopen of one handle (ADR-3008 D6, ADR-3012 D8): its own lane on the shared registry with the one parked
# cap, a stall under the base deadline of a hash, the one reopen with the two attribute rights, and a job that
# compares its duplicate with the parked ones on the lane thread before any query.
WIN_REOPEN_CAP = re.compile(r"\bProbeLane\s*<\s*WinReopenJob\s*>\s*reopen_lane\s*\{\s*g_probe_registry\s*,\s*"
                            r"kMaxParkedDescriptorProbes\s*\}")
WIN_REOPEN_STALL_VALUE = re.compile(r"\bkDescriptorReopenStall\s*\{\s*1000\s*\}\s*;")
WIN_REOPEN_STALL_BELOW = re.compile(r"\bstatic_assert\s*\(\s*kDescriptorReopenStall\s*<\s*kDescriptorHashBaseDeadline\s*,")
WIN_REOPEN_FACTORY = re.compile(
    r"\breopen_lane\s*\.\s*ask\s*\(\s*key\s*,\s*\(\s*std\s*::\s*min\s*\)\s*\(\s*kDescriptorReopenStall\s*,\s*left\s*\)"
    r"\s*,\s*\[\s*&\s*\]\s*\(\s*\)\s*noexcept\s*->\s*std\s*::\s*optional\s*<\s*WinReopenJob\s*>\s*\{"
    r"\s*KernelHandle\s+duplicate\s*=\s*duplicate_for_probe\s*\(\s*binding\s*\.\s*process\s*\.\s*get\s*\(\s*\)\s*,"
    r"\s*handle_value\s*,\s*duplicate_err\s*\)\s*;\s*if\s*\(\s*!\s*duplicate\s*\)\s*return\s+std\s*::\s*nullopt\s*;")
WIN_REOPEN_STUCK = re.compile(r"\bif\s*\(\s*reopen_lane\s*\.\s*stuck\s*\(\s*key\s*\)\s*\)\s*return\s+refused\s*\(\s*"
                              r"Outcome\s*::\s*stalled\s*\)\s*;")
WIN_REOPEN_CALL = re.compile(
    r"\bKernelHandle\s+reopened\s*\{\s*::\s*ReOpenFile\s*\(\s*duplicate\s*\.\s*get\s*\(\s*\)\s*,\s*"
    r"FILE_READ_ATTRIBUTES\s*\|\s*SYNCHRONIZE\s*,\s*FILE_SHARE_READ\s*\|\s*FILE_SHARE_WRITE\s*\|\s*FILE_SHARE_DELETE\s*,"
    r"\s*FILE_FLAG_OPEN_REPARSE_POINT\s*\)\s*\}\s*;")
WIN_REOPEN_RUN = re.compile(
    r"\bReopenedFile\s+run\s*\(\s*const\s+std\s*::\s*atomic\s*<\s*bool\s*>\s*&\s*retired\s*\)\s*noexcept"
    r"\s*\{\s*if\s*\(\s*retired\s*\)\s*return\s*\{\s*\}\s*;\s*const\s+auto\s+same_object\s*=\s*\[\s*this\s*\]\s*\(\s*void\s*\*\s*a"
    r"\s*,\s*void\s*\*\s*b\s*\)\s*noexcept\s*\{\s*return\s+nt\s*\.\s*compare\s*\(\s*a\s*,\s*b\s*\)\s*!=\s*FALSE\s*;\s*\}\s*;\s*"
    r"if\s*\(\s*held\s*&&\s*held\s*->\s*same_as_parked\s*\(\s*duplicate\s*\.\s*get\s*\(\s*\)\s*,\s*same_object\s*\)\s*\)\s*"
    r"return\s*\{\s*\.outcome\s*=\s*sh\s*::\s*DescriptorHashOutcome\s*::\s*stalled\s*\}\s*;\s*"
    r"sh\s*::\s*WinFileFacts\s+facts\s*;\s*query_device_and_standard\s*\(")
# The order of reopen_descriptor_file (ADR-3012 D8): the process is opened and its identity settled BEFORE the handle
# snapshot is read, so the held process handle keeps the pid from another process across the snapshot and a replaced
# or ended process answers pid_reused or exited, never descriptor_closed; then an absent value is a closed one.
WIN_REOPEN_FN = re.compile(r"\bReopenedFile\s+reopen_descriptor_file\s*\(")
WIN_REOPEN_STEPS = (
    ("opens the process", r"\bbinding\s*\.\s*open\s*\(\s*pid\s*\)"),
    ("reads the process's life", r"\bbinding\s*\.\s*life\s*\(\s*\)"),
    ("answers a replaced process as pid_reused",
     r"\bif\s*\(\s*life\s*\.\s*created\s*!=\s*created\s*\)\s*return\s+refused\s*\(\s*Outcome\s*::\s*pid_reused\s*\)\s*;"),
    ("answers an ended process as exited",
     r"\bif\s*\(\s*life\s*\.\s*exited\s*!=\s*0\s*\)\s*return\s+refused\s*\(\s*Outcome\s*::\s*exited\s*\)\s*;"),
    ("takes the handle snapshot", r"\bfetch_system_handle_snapshot\s*\(\s*\*\s*nt\s*\)"),
    ("answers an absent value as descriptor_closed", r"\brefused\s*\(\s*Outcome\s*::\s*descriptor_closed\s*\)"),
)
# A running process leaves its exit time unwritten.
WIN_ZEROED = re.compile(r"\bFILETIME\s+created\s*\{\s*\}\s*,\s*exited\s*\{\s*\}")
# The exit code decides whether a process ran at the sample, and the exit time is read, once, only
# for one whose code says it exited (GetProcessTimes leaves it undefined for a running process).
WIN_EXIT_CODE = re.compile(
    r"\bDWORD\s+code\s*=\s*0\s*;\s*if\s*\(\s*!\s*::\s*GetExitCodeProcess\s*\(\s*process\s*\.\s*get"
    r"\s*\(\s*\)\s*,\s*&code\s*\)\s*\)\s*return\s*\{\s*\.err\s*=\s*::\s*GetLastError\s*\(\s*\)\s*\}\s*;")
WIN_EXIT_STAMP = re.compile(
    r"\bcode\s*==\s*STILL_ACTIVE\s*\?\s*0\s*:\s*std::max\s*<\s*std::uint64_t\s*>\s*\(\s*"
    r"filetime_bits\s*\(\s*exited\s*\)\s*,\s*1\s*\)")
WIN_EXIT_ORDER = re.compile(
    r"\A(?:(?!\bfiletime_bits\s*\(\s*exited\s*\)).)*\bGetExitCodeProcess\b", re.S)
# Both are read after the process snapshot, before any process is opened.
WIN_ORDER = re.compile(r"\bfetch_system_process_snapshot\s*\(\s*\).*?\bread_endpoint_tables\s*\(\s*\)"
                       r".*?\bfetch_system_handle_snapshot\s*\(\s*\*\s*nt\s*\)", re.S)
WIN_LITERALS = {"ntdll.dll", "kernelbase.dll", "NUL", "NtQuerySystemInformation",
                "NtQueryVolumeInformationFile", "NtQueryInformationFile", "NtQueryObject",
                "RtlNtStatusToDosError", "CompareObjectHandles"}


def braced(ident: str, start: int) -> tuple[int, int]:
    """The span of the `{...}` block whose opening brace is the first at or after `start`, or an
    empty span when there is none."""
    open_at = ident.find("{", start)
    if open_at < 0:
        return (0, 0)
    depth = 0
    for at in range(open_at, len(ident)):
        depth += {"{": 1, "}": -1}.get(ident[at], 0)
        if depth == 0:
            return (open_at, at + 1)
    return (0, 0)


def factory_body(ident: str) -> str:
    """The text of the lambda the lane calls to make the duplicate (empty when it is not found)."""
    m = WIN_FACTORY.search(ident)
    return ident[slice(*braced(ident, m.start()))] if m else ""


def reopen_factory_body(ident: str) -> str:
    """The text of the lambda the reopen lane calls to make its duplicate (empty when it is not found)."""
    m = WIN_REOPEN_FACTORY.search(ident)
    return ident[slice(*braced(ident, m.start()))] if m else ""


def snapshot_findings(ident: str) -> list[str]:
    """The rules for the handle snapshot buffer, over the text of its function."""
    fn = WIN_SNAPSHOT_FUNCTION.search(ident)
    if not fn:
        return [f"{WIN_TU}: fetch_system_handle_snapshot is not found"]
    begin, end = braced(ident, fn.start())
    body = ident[begin:end]
    out = []
    if len(WIN_SNAPSHOT_BUFFER.findall(body)) != 1 or len(re.findall(r"\bstd\s*::\s*vector\b", body)) != 1:
        out.append(f"{WIN_TU}: the snapshot buffer is one vector, of 1 MiB at the start")
    rest = WIN_SNAPSHOT_BUFFER.sub("", WIN_SNAPSHOT_USE.sub("", body))
    if re.search(r"\bbuf\b", rest):
        out.append(f"{WIN_TU}: the snapshot buffer is used only through data, size, move and the one resize")
    if len(re.findall(r"\bbuf\s*\.\s*resize\b", body)) != 1:
        out.append(f"{WIN_TU}: the snapshot buffer is resized once")
    block = WIN_SNAPSHOT_CAPACITY.search(body)
    loop = WIN_SNAPSHOT_LOOP.search(body)
    if not block or len(WIN_SNAPSHOT_CAPACITY.findall(body)) != 1:
        out.append(f"{WIN_TU}: the snapshot buffer grows only to a capped capacity, under a length mismatch")
    elif not loop or not (loop.end() <= block.start() and block.end() <= braced(body, loop.start())[1]):
        out.append(f"{WIN_TU}: the capped resize is inside the retry loop")
    return out


def reopen_order_findings(ident: str) -> list[str]:
    """The order of reopen_descriptor_file, over the text of its function."""
    fn = WIN_REOPEN_FN.search(ident)
    if not fn:
        return [f"{WIN_TU}: reopen_descriptor_file is not found"]
    begin, end = braced(ident, fn.start())
    body = ident[begin:end]
    out, at = [], []
    for what, pattern in WIN_REOPEN_STEPS:
        found = [m.start() for m in re.finditer(pattern, body)]
        if len(found) != 1:
            out.append(f"{WIN_TU}: reopen_descriptor_file {what}, written once")
        at += found
    if not out and at != sorted(at):
        out.append(f"{WIN_TU}: reopen_descriptor_file opens the process and settles pid_reused and exited before it "
                   "reads the handle snapshot, then answers an absent value as descriptor_closed")
    return out


def win_findings(win: str) -> list[str]:
    """The Windows TU's call shapes. The argument is its source text."""
    out = []
    code = lex(win)
    ident = lex(win, keep_strings=False)

    def once(pattern, what: str, text: str = ident, jobs: int = 1):
        """`jobs` is how many probe jobs the TU has that make the call: the listing's and the reopen's."""
        if len(re.findall(pattern, text)) != jobs:
            out.append(f"{WIN_TU}: {what}, written " + ("once" if jobs == 1 else "once in each probe job"))

    for pattern in (WIN_BANS, WIN_RELEASE, WIN_DIRECT_NT):
        for m in pattern.finditer(ident):
            out.append(f"{WIN_TU}: names {m.group(0)}")
    once(r"\bOpenProcess\w*", "one OpenProcess")
    once(WIN_OPEN, "the process is opened with its two rights, not inheritable")
    if re.findall(r"\bPROCESS_\w+", ident) != ["PROCESS_DUP_HANDLE", "PROCESS_QUERY_LIMITED_INFORMATION"]:
        out.append(f"{WIN_TU}: names a process right beyond its two rights")
    once(r"\bDuplicateHandle\w*", "one DuplicateHandle")
    once(WIN_DUPLICATE, "the duplicate has no access, is not inheritable and is owned at once")
    once(WIN_FACTORY, "the duplicate is made by the factory the lane calls")
    once(WIN_DUPLICATE_FN, "the duplicate is made by the one function that starts with the call")
    once(r"\bduplicate_for_probe\s*\(\s*process\b", "the duplicate is asked for")
    once(WIN_JOB_OWNS, "the probe job takes the duplicate")
    once(WIN_HELD_MADE, "the duplicate's name is in the probe registry", jobs=2)
    once(WIN_HELD_NAMED, "the duplicate is named before the job takes it")
    once(WIN_HELD_ORDER, "the duplicate's name is destroyed after its close", jobs=2)
    if WIN_OBJECT_READ.search(ident):
        out.append(f"{WIN_TU}: reads a kernel object address")
    once(WIN_OBJECT_KEY, "the probe key is the pid, creation stamp and value of the handle")
    if not WIN_STUCK_FIRST.search(ident):
        out.append(f"{WIN_TU}: a stuck object is skipped before it is duplicated")
    once(WIN_STUCK_ANSWER, "a stuck handle reads stalled")
    once(WIN_LANE_ANSWER, "a handle the lane did not take or did not answer reads stalled")
    for member in ("query_system", "object"):
        once(rf"(?:\.|->)\s*{member}\s*\(", f"one {member} query")
    once(r"(?:\.|->)\s*volume\s*\(", "one device type query and one volume serial query, each written once", jobs=2)
    if len(re.findall(r"(?:\.|->)\s*file\s*\(", ident)) != 2:
        out.append(f"{WIN_TU}: two file queries, the standard information and the file index, written once each")
    once(WIN_FILE_ID, "a regular disk file's index is asked of the job's duplicate after the name, decoded by "
                      "the returned length")
    asked = [m.start() for m in (WIN_NT_CALLS_RE["object"].search(ident), WIN_FILE_ID.search(ident)) if m]
    if len(asked) == 2 and asked != sorted(asked):
        out.append(f"{WIN_TU}: the file index is asked after the name")
    once(r"\bnt\s*\.\s*compare\s*\(", "one handle comparison", jobs=2)
    for member, shape, const, value in WIN_NT_CALLS:
        once(shape, f"the {member} query is asked of the job's duplicate with {const}")
        once(rf"\bconstexpr\s+ULONG\s+{const}\s*=\s*{value}\s*;", f"{const} is {value}")
    once(r'"CompareObjectHandles"', "the comparison is resolved by name", code)
    once(r"\bsame_as_parked\s*\(", "one same_as_parked", jobs=2)
    once(WIN_RUN, "the lane thread reads retired and compares the duplicate with the parked ones "
                  "before any query")
    if WIN_COMPARISON.search(factory_body(ident)):
        out.append(f"{WIN_TU}: the factory names a comparison")
    if not WIN_QUERY_ORDER.search(ident):
        out.append(f"{WIN_TU}: the retired flag is read before the second and the third query")
    once(WIN_SNAPSHOT, "the handle snapshot class is 64")
    once(WIN_SNAPSHOT_CALL, "the snapshot call names that class")
    out += snapshot_findings(ident)
    for m in WIN_DEAD_BRANCH.finditer(ident):
        out.append(f"{WIN_TU}: a dead branch ({m.group(0)})")
    once(r"\btime_budget_spent\b", "one time budget check")
    once(WIN_BUDGET, "the time budget adds the stall to now")
    once(WIN_REGISTRY, "the probe registry is never destroyed (bound through *new)")
    once(WIN_CAP, "the listing's one lane takes the parked cap")
    once(WIN_CAP_VALUE, "the parked cap is 32")
    once(WIN_STALL_VALUE, "the stall wait is 250 ms")
    once(r"\bProbeLane\s*<\s*\w+\s*>\s*\w+\s*\{", "a probe lane is made", jobs=2)
    once(WIN_REOPEN_CAP, "the reopen's one lane takes the parked cap")
    once(WIN_REOPEN_STALL_VALUE, "the reopen stall wait is 1000 ms")
    once(WIN_REOPEN_STALL_BELOW, "the reopen stall stays under the base deadline of a hash")
    once(WIN_REOPEN_FACTORY, "the reopen's duplicate is made first by the factory its lane calls, "
                             "within the stall or the time left")
    once(WIN_REOPEN_STUCK, "a stuck handle reads stalled before the reopen")
    once(WIN_REOPEN_RUN, "the reopen job compares its duplicate with the parked ones before any query")
    out += reopen_order_findings(ident)
    if len(re.findall(r"\bduplicate_for_probe\s*\(", ident)) != 3:  # its definition and the two factories' calls
        out.append(f"{WIN_TU}: duplicate_for_probe is called by the two factories only")
    if WIN_COMPARISON.search(reopen_factory_body(ident)):
        out.append(f"{WIN_TU}: the reopen factory names a comparison")
    once(r"\bReOpenFile\b", "one ReOpenFile")
    once(WIN_REOPEN_CALL, "the reopen asks the two attribute rights, shares everything and follows no link")
    if re.findall(r"\bFILE_(?:READ|WRITE)_\w+|\bSYNCHRONIZE\b", ident) != ["FILE_READ_ATTRIBUTES", "SYNCHRONIZE"]:
        out.append(f"{WIN_TU}: names an access right beyond the reopen's two attribute rights")
    once(WIN_ZEROED, "the exit time is zeroed before an identity sample")
    once(r"\bGetExitCodeProcess\b", "one GetExitCodeProcess")
    once(WIN_EXIT_CODE, "the exit code is asked, and its failure ends the sample")
    once(WIN_EXIT_STAMP, "the exit time is taken only when the code says exited, and never zero")
    once(r"\bfiletime_bits\s*\(\s*exited\s*\)", "the exit time is read once")
    if not WIN_EXIT_ORDER.search(ident):
        out.append(f"{WIN_TU}: the exit code is asked before the exit time is read")
    if not WIN_ORDER.search(ident):
        out.append(f"{WIN_TU}: the endpoint tables and the handle snapshot follow the process snapshot")
    once(r"\bCreateFile\w*", "one file open")
    once(WIN_NUL, "the one file open is NUL with no access", code)
    body = re.sub(r"\bstatic_assert\s*\([^;]*;", "", code)
    body = "\n".join(l for l in body.splitlines() if not l.lstrip().startswith("#include"))
    for m in re.finditer(r'"([^"\n]*)"', body):
        if m.group(1) not in WIN_LITERALS:
            out.append(f'{WIN_TU}: the literal "{m.group(1)}" is not on the allow-list')
    return out


def win_self_check(win: str) -> list[str]:
    """Every planted mutant of the Windows TU must be flagged."""
    def add(text: str):
        return lambda src: src + "\n" + text + "\n"

    def swap(old: str, new: str, last: bool = False):
        def apply(src: str) -> str:
            at = src.rfind(old) if last else src.find(old)
            if at < 0:
                raise AssertionError(f"self-check anchor {old!r} not found")
            return src[:at] + new + src[at + len(old):]
        return apply

    dup = "&raw, 0, FALSE, 0)"
    held = "std::unique_ptr<HeldProbeHandle> held;"

    def file_id_before_name(src: str) -> str:
        """The file index block moved ahead of the name query: the order the gate refuses."""
        block = WIN_FILE_ID.search(src)
        if not block:
            raise AssertionError("self-check anchor: the file index block not found")
        moved = src[:block.start()] + src[block.end():]
        name = moved.index("alignas(UNICODE_STRING) unsigned char info[kNameInfoBytes];")
        return moved[:name] + block.group(0) + "\n        " + moved[name:]

    def snapshot_before_process(src: str) -> str:
        """The reopen's snapshot block moved ahead of its process open: the order the gate refuses."""
        process = src.index("    ProcessBinding binding;\n    if (const std::uint32_t err = binding.open(pid)")
        first = src.index("    const KernelHandle probe = open_null_device();\n"
                          "    const HandleSnapshot snapshot = fetch_system_handle_snapshot(*nt);\n"
                          "    const sh::WinFileHandles files")
        closed = "        return refused(Outcome::descriptor_closed);\n"
        last = src.index(closed, first) + len(closed)
        return src[:process] + src[first:last] + "\n" + src[process:first] + src[last:]

    errs = []
    for name, mutate, expected in (
            ("a second OpenProcess", add("::OpenProcess(0, FALSE, 1);"), "one OpenProcess"),
            ("an extra right", swap("PROCESS_DUP_HANDLE | ", "PROCESS_VM_READ | PROCESS_DUP_HANDLE | "),
             "beyond its two rights"),
            ("an inheritable process handle", swap("LIMITED_INFORMATION, FALSE", "LIMITED_INFORMATION, TRUE"),
             "not inheritable"),
            ("a second DuplicateHandle", add("::DuplicateHandle(a, b, c, &d, 0, FALSE, 0);"),
             "one DuplicateHandle"),
            ("the source's access", swap(dup, "&raw, 0, FALSE, DUPLICATE_SAME_ACCESS)"),
             "DUPLICATE_SAME_ACCESS"),
            ("some access", swap(dup, "&raw, GENERIC_READ, FALSE, 0)"), "has no access"),
            ("an inheritable duplicate", swap(dup, "&raw, 0, TRUE, 0)"), "has no access"),
            ("a use before the owner", swap("KernelHandle duplicate{", "use(raw); KernelHandle duplicate{"),
             "owned at once"),
            ("a job without the duplicate",
             swap("std::move(held), std::move(duplicate)", "std::move(held), KernelHandle{}"),
             "takes the duplicate"),
            ("an unnamed duplicate", swap("held->hold(", "held->skip("), "is named before"),
            ("a name in another registry",
             swap("HeldProbeHandle>(g_probe_registry)", "HeldProbeHandle>(other)"), "in the probe registry"),
            ("a name destroyed before the close",
             lambda s: swap("KernelHandle duplicate;", held, last=True)(swap(held, "KernelHandle duplicate;")(s)),
             "destroyed after its close"),
            ("an object address in a log", add("log(entry.object);"), "reads a kernel object address"),
            ("a key's address in a log", add("log(key.object);"), "reads a kernel object address"),
            ("a key with the address", swap("ProbeKey key{entry.pid,", "ProbeKey key{entry.object, entry.pid,"),
             "probe key is the pid"),
            ("a key without the creation stamp", swap("entry.pid, created, entry.value}", "entry.pid, 0, entry.value}"),
             "probe key is the pid"),
            ("a second asker of the duplicate", add("duplicate_for_probe(process, 1, e);"), "the duplicate is asked for"),
            ("a statement before the duplicate call", swap("HANDLE raw = nullptr;", "wait(); HANDLE raw = nullptr;"),
             "starts with the call"),
            ("a duplicate made outside the factory",
             swap("std::optional<WinProbeJob> {", "std::optional<WinProbeJob> { return {}; }, [&] {"),
             "made by the factory"),
            ("no stuck check", swap("lane.stuck(key)", "false"), "stuck object"),
            ("a stuck handle read as described", swap("return {.stalled = true};", "return {};"),
             "stuck handle reads stalled"),
            ("an unanswered handle read as described",
             swap("return {.stalled = true};", "return {};", last=True), "did not answer reads stalled"),
            ("a failed duplication read as stalled",
             swap("return {.duplicate_err = refused};", "return {.stalled = true};"),
             "did not answer reads stalled"),
            ("the comparison made by the factory",
             swap("held->hold(::GetCurrentProcessId(),",
                  "(void)held->same_as_parked(duplicate.get(), same); held->hold(::GetCurrentProcessId(),"),
             "the factory names a comparison"),
            ("the comparison after the first query",
             lambda src: re.sub(
                 r"(if \(held && held->same_as_parked\(duplicate\.get\(\), same_object\)\)\s*"
                 r"return \{\.stuck = true\};)(\s*)(return \{\.facts = query\(retired\)\};)",
                 r"auto first = query(retired);\2\1\2return {.facts = std::move(first)};", src),
             "before any query"),
            ("a second comparison", add("nt.compare(x, y);"), "one handle comparison"),
            ("a second comparison by name", add('p = "CompareObjectHandles";'), "resolved by name"),
            ("a second same_as_parked", add("held->same_as_parked(p, q);"), "one same_as_parked"),
            ("no comparison", swap("held->same_as_parked(duplicate.get(), same_object)", "false"),
             "before any query"),
            ("a reset of an owner", add("duplicate.reset();"), "names .reset("),
            ("no retired read before the first query",
             lambda src: re.sub(r"if \(retired\)(\s*return \{\};)", r"if (false)\1", src, count=1),
             "before any query"),
            ("no retired read before the second query",
             lambda src: re.sub(r"if \(retired\)(\s*return;)", r"if (false)\1", src, count=1),
             "retired flag"),
            ("no retired read before the third query", swap("|| retired)", "|| false)"), "retired flag"),
            ("a second name query", add("nt.object(h, 1, b, n, &x);"), "one object query"),
            ("another snapshot class", swap("HandleInformation = 64", "HandleInformation = 51"),
             "class is 64"),
            ("a second system query", add("nt.query_system(5, b, n, &x);"), "one query_system query"),
            ("an uncapped snapshot buffer", swap("resize(*capacity)", "resize(needed)"), "capped capacity"),
            ("a second resize of the snapshot buffer",
             swap("buf.resize(*capacity);", "buf.resize(*capacity); buf.resize(needed);"), "resized once"),
            ("an assign to the snapshot buffer",
             swap("buf.resize(*capacity);", "buf.resize(*capacity); buf.assign(8, 0);"), "used only through"),
            ("a reserve of the snapshot buffer",
             swap("buf.resize(*capacity);", "buf.resize(*capacity); buf.reserve(needed);"), "used only through"),
            ("a second snapshot vector",
             swap("std::vector<unsigned char> buf(", "std::vector<unsigned char> spare(8); "
                                                     "std::vector<unsigned char> buf("), "one vector"),
            ("the capped block under a dead branch",
             swap("buf.resize(*capacity);", "if (false) { buf.resize(*capacity); }"), "dead branch"),
            ("a raised initial snapshot size", swap("std::size_t{1} << 20", "std::size_t{1} << 24"),
             "one vector"),
            ("the capped block outside the length mismatch",
             swap("if (status == kStatusMismatch) {", "if (status != 0) {"), "under a length mismatch"),
            ("the capped block outside the retry loop",
             swap("attempt < 6; ++attempt) {", "attempt < 6; ++attempt) { }\n {"), "inside the retry loop"),
            ("a changed handle of the volume query", swap("nt.volume(duplicate.get()", "nt.volume(other.get()"),
             "volume query is asked"),
            ("a changed class of the volume query",
             swap("sizeof device, kFileFsDeviceInformation)", "sizeof device, kFileStandardInformation)"),
             "volume query is asked"),
            ("a changed value of the volume class",
             swap("kFileFsDeviceInformation = 4;", "kFileFsDeviceInformation = 3;"), "kFileFsDeviceInformation is 4"),
            ("a changed handle of the file query", swap("nt.file(duplicate.get()", "nt.file(other.get()"),
             "file query is asked"),
            ("a changed class of the file query",
             swap("sizeof standard, kFileStandardInformation)", "sizeof standard, kFileFsDeviceInformation)"),
             "file query is asked"),
            ("a changed value of the file class",
             swap("kFileStandardInformation = 5;", "kFileStandardInformation = 6;"),
             "kFileStandardInformation is 5"),
            ("a changed handle of the object query", swap("nt.object(duplicate.get()", "nt.object(other.get()"),
             "object query is asked"),
            ("a changed class of the object query",
             swap("nt.object(duplicate.get(), kObjectNameInformation,", "nt.object(duplicate.get(), 2,"),
             "object query is asked"),
            ("a changed value of the object class",
             swap("kObjectNameInformation = 1;", "kObjectNameInformation = 2;"), "kObjectNameInformation is 1"),
            ("a budget without the stall", swap(" + kDescriptorProbeStall", ""), "adds the stall"),
            ("a second budget check", add("bool b = time_budget_spent(started, deadline, now);"),
             "one time budget check"),
            ("a lane without the cap", swap("g_probe_registry, kMaxParkedDescriptorProbes", "g_probe_registry, 4096"),
             "takes the parked cap"),
            ("another cap", swap("DescriptorProbes = 32", "DescriptorProbes = 4096"), "cap is 32"),
            ("another stall", swap("ProbeStall{250}", "ProbeStall{5000}"), "stall wait is 250"),
            ("the snapshot class as a number",
             swap("nt.query_system(kSystemExtendedHandleInformation,", "nt.query_system(64,"), "names that class"),
            ("a hand release", add("close_handle_(raw);"), "names close_handle_("),
            ("an unzeroed exit time", swap("exited{},", "exited,"), "is zeroed"),
            ("no exit code asked", swap("::GetExitCodeProcess(", "::GetExitCodeThread("),
             "one GetExitCodeProcess"),
            ("the exit code test removed", swap("code == STILL_ACTIVE ? 0 :", "false ? 0 :"),
             "only when the code says exited"),
            ("the exit time read before the exit code",
             swap("DWORD code = 0;", "auto early = filetime_bits(exited); DWORD code = 0;"),
             "asked before the exit time"),
            ("a second exit time read", add("auto again = filetime_bits(exited);"),
             "the exit time is read once"),
            ("a zero exit stamp", swap("std::max<std::uint64_t>(filetime_bits(exited), 1)", "filetime_bits(exited)"),
             "never zero"),
            ("no endpoint tables after the processes", swap("tables = read_endpoint_tables()", "tables = no_tables"),
             "follow the process snapshot"),
            ("a destroyed registry", swap("*new std::shared_ptr<ProbeRegistry>", "std::shared_ptr<ProbeRegistry>"),
             "never destroyed"),
            ("another entry point", add('x = "NtReadVirtualMemory";'), "allow-list"),
            ("NUL opened for reading", swap('L"NUL", 0,', 'L"NUL", GENERIC_READ,'), "NUL with no access"),
            ("another file open", add("CreateFileW(p, 0, 0, 0, 0, 0, 0);"), "one file open"),
            ("a direct Nt call", add("NtClose(h);"), "names NtClose("),
            # the reopen of a handle (attribute rights only, its own lane, its own stall, its own comparison)
            ("a data right on the reopen",
             swap("FILE_READ_ATTRIBUTES | SYNCHRONIZE,", "FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,"),
             "names FILE_READ_DATA"),
            ("a generic read on the reopen", swap("FILE_READ_ATTRIBUTES | SYNCHRONIZE,", "GENERIC_READ | SYNCHRONIZE,"),
             "names GENERIC_READ"),
            ("another attribute right on the reopen",
             swap("FILE_READ_ATTRIBUTES | SYNCHRONIZE,", "FILE_READ_ATTRIBUTES | FILE_READ_EA | SYNCHRONIZE,"),
             "beyond the reopen's two"),
            ("a write right on the reopen",
             swap("FILE_READ_ATTRIBUTES | SYNCHRONIZE,", "FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE,"),
             "beyond the reopen's two"),
            ("a reopen without SYNCHRONIZE", swap("FILE_READ_ATTRIBUTES | SYNCHRONIZE,", "FILE_READ_ATTRIBUTES,"),
             "beyond the reopen's two"),
            ("a second ReOpenFile", add("::ReOpenFile(h, FILE_READ_ATTRIBUTES | SYNCHRONIZE, 7, 0);"), "one ReOpenFile"),
            ("a reopen that follows a link", swap("FILE_FLAG_OPEN_REPARSE_POINT)}", "0)}"), "follows no link"),
            ("a reopen that shares less",
             swap("FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,", "FILE_SHARE_READ,", last=True),
             "shares everything"),
            ("a reopen of another handle", swap("::ReOpenFile(duplicate.get()", "::ReOpenFile(other.get()"),
             "shares everything"),
            ("a seek on the reopened handle", add("SetFilePointerEx(h, o, &n, FILE_CURRENT);"),
             "names SetFilePointerEx"),
            ("a lock on the reopened handle", add("LockFileEx(h, 0, 0, 1, 0, &o);"), "names LockFileEx"),
            ("a reopen lane without the cap",
             swap("reopen_lane{g_probe_registry, kMaxParkedDescriptorProbes}", "reopen_lane{g_probe_registry, 4096}"),
             "reopen's one lane takes the parked cap"),
            ("a third lane", add("ProbeLane<WinProbeJob> third{g_probe_registry, 32};"), "a probe lane is made"),
            ("another reopen stall", swap("kDescriptorReopenStall{1000}", "kDescriptorReopenStall{5000}"),
             "reopen stall wait is 1000"),
            ("a reopen stall past the base deadline",
             swap("static_assert(kDescriptorReopenStall < kDescriptorHashBaseDeadline,", "static_assert(true,"),
             "under the base deadline"),
            ("a reopen asked with no time bound", swap("(std::min)(kDescriptorReopenStall, left)", "left"),
             "made first by the factory its lane calls"),
            ("a statement before the reopen duplicate",
             swap("KernelHandle duplicate = duplicate_for_probe(binding.process.get(),",
                  "wait(); KernelHandle duplicate = duplicate_for_probe(binding.process.get(),"),
             "made first by the factory its lane calls"),
            ("a reopen duplicate of another process",
             swap("duplicate_for_probe(binding.process.get(), handle_value, duplicate_err)",
                  "duplicate_for_probe(other, handle_value, duplicate_err)"),
             "made first by the factory its lane calls"),
            ("a third duplicate asker", add("duplicate_for_probe(binding.process.get(), 1, e);"),
             "called by the two factories only"),
            ("no stuck check before the reopen", swap("reopen_lane.stuck(key)", "false"),
             "stalled before the reopen"),
            ("a stuck reopen read as refused",
             swap("if (reopen_lane.stuck(key))\n        return refused(Outcome::stalled);",
                  "if (reopen_lane.stuck(key))\n        return refused(Outcome::failed);"),
             "stalled before the reopen"),
            ("the reopen comparison made by its factory",
             swap("held->hold(::GetCurrentProcessId(), reinterpret_cast<std::uintptr_t>(duplicate.get()));\n"
                  "            return WinReopenJob",
                  "(void)held->same_as_parked(duplicate.get(), same);\n            return WinReopenJob"),
             "the reopen factory names a comparison"),
            ("the reopen comparison after its first query",
             lambda src: re.sub(
                 r"(if \(held && held->same_as_parked\(duplicate\.get\(\), same_object\)\)\s*"
                 r"return \{\.outcome = sh::DescriptorHashOutcome::stalled\};)(\s*)(sh::WinFileFacts facts;)(\s*)"
                 r"(query_device_and_standard\(nt, duplicate, retired, facts\);)", r"\3\4\5\2\1", src),
             "reopen job compares"),
            ("no comparison in the reopen job",
             lambda src: re.sub(r"if \(held && held->same_as_parked\(duplicate\.get\(\), same_object\)\)"
                                r"(\s*return \{\.outcome)", r"if (false)\1", src),
             "reopen job compares"),
            ("a reopen job with no retired read first",
             lambda src: re.sub(r"(ReopenedFile run\(const std::atomic<bool>& retired\) noexcept \{\s*)if \(retired\)",
                                r"\1if (false)", src),
             "reopen job compares"),
            ("a file index asked of every kind",
             swap("if (!retired && sh::win_kind_of(out) == sh::DescriptorKind::file)", "if (!retired)"),
             "a regular disk file's index is asked"),
            ("a file index asked of a directory",
             swap("sh::win_kind_of(out) == sh::DescriptorKind::file", "sh::win_kind_of(out) == sh::DescriptorKind::directory"),
             "a regular disk file's index is asked"),
            ("a file index asked of a retired probe",
             swap("if (!retired && sh::win_kind_of(out) == sh::DescriptorKind::file)",
                  "if (sh::win_kind_of(out) == sh::DescriptorKind::file)"),
             "a regular disk file's index is asked"),
            ("a file index decoded from the buffer's size",
             swap("std::span<const unsigned char>{index, io.Information}", "std::span<const unsigned char>{index, sizeof index}"),
             "a regular disk file's index is asked"),
            ("a file index with no returned-length bound",
             swap("if (status == 0 && io.Information == sizeof index)", "if (status == 0)"),
             "a regular disk file's index is asked"),
            ("a file index whose failed answer is not marked unread",
             swap("else\n                out.file_index_unread = true;", ""),
             "a regular disk file's index is asked"),
            ("a file index of another class",
             swap("sizeof index, kFileInternalInformation)", "sizeof index, kFileStandardInformation)"),
             "kFileInternalInformation"),
            ("a second file index query", add("nt.file(duplicate.get(), &io, index, sizeof index, kFileInternalInformation);"),
             "two file queries"),
            ("a file index asked before the name", file_id_before_name, "file index is asked after the name"),
            ("the handle snapshot read before the process is opened", snapshot_before_process,
             "settles pid_reused and exited before it reads the handle snapshot"),
            ("a replaced process not answered as pid_reused",
             swap("return refused(Outcome::pid_reused);", "return refused(Outcome::failed);"),
             "as pid_reused, written once"),
            ("an ended process not answered as exited",
             swap("if (life.exited != 0)\n        return refused(Outcome::exited);",
                  "if (life.exited != 0)\n        return refused(Outcome::failed);"),
             "as exited, written once"),
            ("a second handle snapshot in the reopen",
             swap("if (std::ranges::find(own.handles", "(void)fetch_system_handle_snapshot(*nt);\n    if (std::ranges::find(own.handles"),
             "takes the handle snapshot, written once")):
        if not any(expected in f for f in win_findings(mutate(win))):
            errs.append(f"self-check: did not flag the Windows mutant: {name}")
    for _, sample in WIN_BAN_NAMES:  # one mutant per alternative of the ban list (#10230)
        if not any(f"names {sample}" in f for f in win_findings(add(f"auto x = {sample};")(win))):
            errs.append(f"self-check: did not flag the Windows mutant: the banned name {sample}")
    return errs


# ── the descriptor hash's own TU (agent core, ADR-3008 D6) ───────────────────
# The hash reads the file behind one descriptor of another process, so what it may call is pinned by shape: one
# pin and one data open per OS leg (Linux: an O_PATH open of the held /proc/<pid>/fd entry, then ONE O_RDONLY open
# through /proc/self/fd/<pin>; macOS: ONE checked open of the vnode path), one reader of the data descriptor per
# leg, a stat only of the pin and the data descriptor, no write, seek, map, duplicate or process call, and on
# Windows the order: reopen, the volume, the name, the named-stream test, then the shared hash body.
# Every call the reader's list (LINUX_SYSCALLS) bans is banned here too, but the four this TU pins by count (the
# one open, the one openat, the one readlink of the pin's name, the stat helpers' fstat), and the two copy calls
# neither list held.
_HASH_OWN_BANS = (
    ("pread", "pread"), ("preadv", "preadv"), ("mmap", "mmap"), ("lseek", "lseek"), ("write", "write"),
    ("ftruncate", "ftruncate"), ("dup", "dup"), ("dup2", "dup2"), ("dup3", "dup3"), ("fcntl", "fcntl"),
    ("pidfd_getfd", "pidfd_getfd"), ("recvmsg", "recvmsg"), ("ptrace", "ptrace"),
    ("process_vm_readv", "process_vm_readv"), ("task_for_pid", "task_for_pid"), ("read", "read"),
)
HASH_PINNED_SYSCALLS = {"open", "openat", "readlink", "fstat"}
HASH_POSIX_BANS = _HASH_OWN_BANS + tuple(
    entry for entry in (*LINUX_SYSCALLS, ("sendfile", "sendfile"), ("copy_file_range", "copy_file_range"))
    if entry[0] not in HASH_PINNED_SYSCALLS and entry not in _HASH_OWN_BANS)
HASH_WORD_BANS = (
    (r"ReadFile\w*", "ReadFile"), (r"SetFilePointer\w*", "SetFilePointerEx"),
    (r"MapViewOfFile\w*", "MapViewOfFileEx"), (r"CreateFileMapping\w*", "CreateFileMappingW"),
    ("OpenProcess", "OpenProcess"), ("DuplicateHandle", "DuplicateHandle"), (r"CreateFile\w*", "CreateFileW"),
    (r"PROCESS_\w+", "PROCESS_QUERY_INFORMATION"),
)
HASH_STAT_NAMES = (("fstat", "fstat"), ("fstatfs", "fstatfs"), ("fstatat", "fstatat"), ("statfs", "statfs"),
                   ("statx", "statx"), ("lstat", "lstat"), ("stat", "stat"))
HASH_FLAG_NAMES = (("O_WRONLY", "O_WRONLY"), ("O_RDWR", "O_RDWR"), ("O_CREAT", "O_CREAT"), ("O_TRUNC", "O_TRUNC"),
                   ("O_APPEND", "O_APPEND"), ("O_TMPFILE", "O_TMPFILE"), ("O_EXCL", "O_EXCL"))
# A call of the name, qualified or bare, never a member (`x.read(...)`) or a longer name.
HASH_CALLS = re.compile(rf"(?<![\w.>])({alternatives(HASH_POSIX_BANS)})\s*\(")
HASH_WORDS = re.compile(rf"\b({alternatives(HASH_WORD_BANS)})\b")
HASH_STATS = re.compile(rf"(?<![\w.>])({alternatives(HASH_STAT_NAMES)})\s*\(")
HASH_FLAGS = re.compile(rf"\b({alternatives(HASH_FLAG_NAMES)})\b")
# What the stat helpers may be asked of: the pin and the data descriptor, each held by a guard built straight after
# the call that returned it.
HASH_FACTS_CALL = re.compile(r"\bposix_(?:file_facts|fs_trusted)\s*\(")
HASH_FACTS_OWN = re.compile(r"\bposix_(?:file_facts|fs_trusted)\s*\(\s*"
                            r"(?:pin_\.get\s*\(\s*\)|data_\.get\s*\(\s*\)|data_fd\s*\(\s*\)|data_\s*->\s*file\.fd\s*\(\s*\))\s*\)")
HASH_READ_NAME = re.compile(r"\bposix_read_retrying\b")
HASH_READER = re.compile(
    r"\.read\s*=\s*\[this\]\s*\(\s*std::span<unsigned\s+char>\s*buf\s*\)\s*->\s*std::ptrdiff_t\s*\{\s*return\s+"
    r"static_cast<std::ptrdiff_t>\s*\(\s*sh::posix_read_retrying\s*\(\s*(data_\.get\s*\(\s*\)|data_fd\s*\(\s*\))\s*,\s*"
    r"buf\.data\s*\(\s*\)\s*,\s*buf\.size\s*\(\s*\)\s*\)\s*\)\s*;\s*\}")
HASH_OPEN_CALL = re.compile(r"(?<![\w.>])open\s*\(")
HASH_OPENAT = re.compile(r"\bopenat\w*\s*\(")
HASH_OPEN_PIN = re.compile(r"\bopenat_retry\s*\(\s*fd_dir_\.dir\.fd\s*\(\s*\)\s*,\s*name\.c_str\s*\(\s*\)\s*,\s*"
                           r"O_PATH\s*\|\s*O_CLOEXEC\s*\)")
HASH_OPEN_DATA = re.compile(r"::\s*open\s*\(\s*own_path\s*\(\s*\)\s*\.\s*c_str\s*\(\s*\)\s*,\s*O_RDONLY\s*\|\s*O_NONBLOCK"
                            r"\s*\|\s*O_NOCTTY\s*\|\s*O_CLOEXEC\s*\)")
HASH_OPEN_CHECKED = re.compile(r"\bopen_checked_detail\s*\(")
HASH_OPEN_CHECKED_PATH = re.compile(r"\bopen_checked_detail\s*\(\s*path_\s*\)")
HASH_OWN_PATH = re.compile(r'"/proc/self/fd/"')
# The hidepid judgement is the reader's one definition (open_descriptor_proc_visibility.hpp): this TU names no
# mount table and asks that function of the open /proc directory, once.
HASH_MOUNTINFO = re.compile(r'"(?:[^"\n]*/)?mountinfo"')
HASH_VISIBILITY = re.compile(r"\bdetail\s*::\s*own_proc_visibility\s*\(\s*proc\.dir\.fd\s*\(\s*\)\s*\)")
HASH_VISIBILITY_NAME = re.compile(r"\bown_proc_visibility\b")
HASH_READLINK = re.compile(r"(?<![\w.>])readlink\s*\(")
HASH_READLINK_PIN = re.compile(r"::\s*readlink\s*\(\s*own_path\s*\(\s*\)\s*\.\s*c_str\s*\(\s*\)\s*,")
HASH_PROC_PID_ALLOWED = {"PROC_PIDLISTFDS", "PROC_PIDLISTFD_SIZE", "PROC_PIDFDVNODEPATHINFO"}
HASH_RUSAGE_ALLOWED = {"RUSAGE_INFO_V0"}
HASH_LIBPROC_CALL = {
    "proc_pidinfo": LIBPROC_CALL["proc_pidinfo"],
    "proc_pidfdinfo": re.compile(rf"proc_pidfdinfo\s*\(\s*{ARGUMENT}\s*,\s*{ARGUMENT}\s*,\s*PROC_PIDFDVNODEPATHINFO\s*,"),
    "proc_pid_rusage": re.compile(rf"proc_pid_rusage\s*\(\s*{ARGUMENT}\s*,\s*RUSAGE_INFO_V0\s*,"),
}
# Windows: the order of the leg and the one answer the cache is asked from.
HASH_WIN_VOLUME = re.compile(r"::\s*GetVolumeInformationByHandleW\s*\(\s*own\s*,")
HASH_WIN_TRUSTED = re.compile(r"if\s*\(\s*!\s*sh::stamp_trusted_windows_volume\s*\(\s*volume_name\s*\)\s*\)\s*"
                              r"return\s+refusal\s*\(\s*sh::DescriptorHashOutcome::unverifiable_filesystem\s*\)\s*;")
HASH_WIN_NAME = re.compile(r"::\s*GetFileInformationByHandleEx\s*\(\s*own\s*,\s*FileNameInfo\s*,\s*buffer\.data\s*\(\s*\)\s*,"
                           r"\s*static_cast<DWORD>\s*\(\s*buffer\.size\s*\(\s*\)\s*\)\s*\)")
HASH_WIN_STREAM = re.compile(r"if\s*\(\s*!\s*sh::names_default_stream\s*\(\s*name\s*\)\s*\)\s*"
                             r"return\s+refusal\s*\(\s*sh::DescriptorHashOutcome::named_stream\s*\)\s*;")
HASH_WIN_REOPEN = re.compile(r"detail::reopen_descriptor_file\s*\(\s*request\.pid\s*,\s*request\.start_token\s*,\s*"
                             r"request\.descriptor\s*,\s*stop_at\s*\)")
HASH_WIN_REOPEN_OK = re.compile(r"if\s*\(\s*reopened\.outcome\s*!=\s*sh::DescriptorHashOutcome::ok\s*\)\s*"
                                r"return\s+refusal\s*\(\s*sh::identity_change_first\s*\(\s*reopened\.outcome\s*,"
                                r"\s*request\.expected_object_id\s*\)\s*,")
HASH_WIN_OWN = re.compile(r"const\s+HANDLE\s+own\s*=\s*reopened\.file\.get\s*\(\s*\)\s*;")
HASH_WIN_REFUSAL = re.compile(r"if\s*\(\s*auto\s+refused\s*=\s*refuse_own_handle\s*\(\s*own\s*,\s*request\.expected_object_id\s*,"
                              r"\s*request\.expected_object_dev\s*\)\s*\)"
                              r"\s*return\s+\*refused\s*;")
# The object id and volume serial the listing saw (a request without either is refused) are compared with the file index of the agent's OWN attribute handle,
# before the name, stream and volume refusals and before the cache is asked or the data right is taken (ADR-3012 D4).
HASH_WIN_ID = re.compile(
    r"if\s*\(\s*expected_object_id\s*==\s*0\s*\|\|\s*expected_object_dev\s*==\s*0\s*\)\s*return\s+refusal\s*\(\s*sh::DescriptorHashOutcome::descriptor_reused\s*\)\s*;\s*"
    r"BY_HANDLE_FILE_INFORMATION\s+file\s*\{\s*\}\s*;\s*"
    r"if\s*\(\s*!\s*::\s*GetFileInformationByHandle\s*\(\s*own\s*,\s*&file\s*\)\s*\)\s*return\s+refusal\s*\(\s*"
    r"sh::DescriptorHashOutcome::failed\s*,\s*static_cast\s*<\s*int\s*>\s*\(\s*::\s*GetLastError\s*\(\s*\)\s*\)\s*\)\s*;\s*"
    r"const\s+std::uint64_t\s+index\s*=\s*\(\s*std::uint64_t\s*\{\s*file\.nFileIndexHigh\s*\}\s*<<\s*32\s*\)\s*\|\s*"
    r"file\.nFileIndexLow\s*;\s*if\s*\(\s*!\s*sh::same_listed_object\s*\(\s*index\s*,\s*"
    r"file\.dwVolumeSerialNumber\s*,\s*expected_object_id\s*,\s*expected_object_dev\s*\)\s*\)\s*return\s+refusal\s*\(\s*"
    r"sh::DescriptorHashOutcome::descriptor_reused\s*\)\s*;")
HASH_WIN_HASH = re.compile(r"win::detail::hash_held_file_on_worker\s*\(\s*own\s*,\s*request\.max_bytes\s*,\s*stop_at\s*,"
                           r"\s*nullptr\s*,\s*token\s*!=\s*0\s*\?\s*&cache\s*:\s*nullptr\s*\)")
HASH_WIN_LOOKUP = re.compile(r"g_action_cache\.lookup\s*\(\s*token\s*,\s*sh::descriptor_identity_key\s*\(\s*stamp\s*\)\s*\)")
HASH_WIN_REMEMBER = re.compile(r"g_action_cache\.remember\s*\(\s*token\s*,\s*sh::descriptor_identity_key\s*\(\s*stamp\s*\)"
                               r"\s*,\s*hex\s*\)")

# The hash's pure header (agents/shared/open_descriptors_hash.hpp) holds the three OS calls the TU's shared flow
# needs, each written once: the retrying read, the stat and the filesystem-magic read. It is not a member of
# SHARED (the reader's rules would ban them); it is scanned with the hash TU's lists instead, and its own
# allowance is pinned by count. `read(buf, len)` is its caller's reader, a template parameter and no OS call.
HASH_SHARED = "agents/shared/open_descriptors_hash.hpp"
HASH_SHARED_HELD = ("read", "fstat", "fstatfs")
HASH_SHARED_BANS = tuple(
    entry for entry in (*HASH_POSIX_BANS, *(e for e in LINUX_SYSCALLS if e[0] in HASH_PINNED_SYSCALLS))
    if entry[0] not in HASH_SHARED_HELD)
HASH_SHARED_CALLS = re.compile(rf"(?<![\w.>])({alternatives(HASH_SHARED_BANS)})\s*\(")
HASH_SHARED_STATS = re.compile(
    rf"(?<![\w.>])({alternatives(tuple(e for e in HASH_STAT_NAMES if e[0] not in HASH_SHARED_HELD))})\s*\(")
HASH_SHARED_ANY = {name: re.compile(rf"(?<![\w.>]){name}\s*\(") for name in HASH_SHARED_HELD}
HASH_SHARED_QUALIFIED = {name: re.compile(rf"(?<![\w.>])::\s*{name}\s*\(") for name in HASH_SHARED_HELD}
HASH_SHARED_READER = re.compile(r"(?<![\w.>:])read\s*\(\s*buf\s*,\s*len\s*\)")


def hash_findings(hash_tu: str) -> list[str]:
    """The descriptor hash TU's call shapes. The argument is its source text; comments are not matched."""
    out = []
    code = lex(hash_tu)
    ident = lex(hash_tu, keep_strings=False)

    def once(pattern, what: str, text: str = ident, n: int = 1):
        if len(re.findall(pattern, text)) != n:
            out.append(f"{HASH_TU}: {what}, written " + ("once" if n == 1 else f"{n} times"))

    for m in BANS.finditer(ident):
        out.append(f"{HASH_TU}: names {m.group(1)}")
    for m in HASH_WORDS.finditer(ident):
        out.append(f"{HASH_TU}: names {m.group(1)}")
    for m in HASH_CALLS.finditer(ident):
        out.append(f"{HASH_TU}: calls {m.group(1)} (the file is opened and read once, through the data descriptor)")
    for m in HASH_STATS.finditer(ident):
        out.append(f"{HASH_TU}: stats a descriptor itself ({m.group(1)}): only the pin and the data descriptor "
                   "are stat-ed, through posix_file_facts and posix_fs_trusted")
    for m in HASH_FLAGS.finditer(ident):
        out.append(f"{HASH_TU}: names the write flag {m.group(1)}")
    for m in PROC_PID.finditer(ident):
        if m.group(0) not in HASH_PROC_PID_ALLOWED:
            out.append(f"{HASH_TU}: libproc flavour {m.group(0)} is not on the allow-list")
    for m in RUSAGE.finditer(ident):
        if m.group(0) not in HASH_RUSAGE_ALLOWED:
            out.append(f"{HASH_TU}: rusage flavour {m.group(0)} is not on the allow-list")
    for m in LIBPROC_NAME.finditer(ident):
        if not HASH_LIBPROC_CALL[m.group(1)].match(ident, m.start()):
            out.append(f"{HASH_TU}: {m.group(1)} is not called with an allowed flavour")
    for m in MACH_INCLUDE.finditer(code):
        out.append(f"{HASH_TU}: includes <{m.group(1)}>")

    # One reader of the data descriptor per OS leg (Linux, then macOS), and no other read of anything.
    once(HASH_READ_NAME, "posix_read_retrying names exactly the two legs' readers", n=2)
    if [m.group(1) for m in HASH_READER.finditer(ident)] != ["data_.get()", "data_fd()"]:
        out.append(f"{HASH_TU}: each leg's reader must read the data descriptor only (`.read = [this](...) -> "
                   "std::ptrdiff_t { return static_cast<std::ptrdiff_t>(sh::posix_read_retrying(<data fd>, "
                   "buf.data(), buf.size())); }`), Linux then macOS")
    if len(HASH_FACTS_CALL.findall(ident)) != len(HASH_FACTS_OWN.findall(ident)):
        out.append(f"{HASH_TU}: stat of a descriptor other than the pin or the data descriptor")
    once(HASH_FACTS_CALL, "posix_file_facts and posix_fs_trusted are asked of the pin and the data descriptors only",
         n=7)
    # One pin and one data open on Linux, one checked open on macOS.
    once(HASH_OPEN_CALL, "one open call", n=1)
    once(HASH_OPENAT, "one openat call, the pin's", n=1)
    once(r"\bO_PATH\b", "one O_PATH", n=1)
    once(r"\bO_RDONLY\b", "one O_RDONLY", n=1)
    once(HASH_OPEN_PIN, "the pin is an O_PATH open of the held fd entry")
    once(HASH_OPEN_DATA, "the data open is a non-blocking read-only open through the pin's /proc/self/fd name")
    once(HASH_OWN_PATH, "the data open's name is /proc/self/fd/<pin>", code)
    for m in HASH_MOUNTINFO.finditer(code):
        out.append(f"{HASH_TU}: names the mount table: the hidepid judgement is detail::own_proc_visibility, "
                   "defined once in the reader's TU")
    once(HASH_VISIBILITY_NAME, "one own_proc_visibility call")
    once(HASH_VISIBILITY, "a vanished pid is judged by detail::own_proc_visibility on the open /proc directory")
    once(HASH_READLINK, "one readlink call, the memfd test's")
    once(HASH_READLINK_PIN, "the one readlink reads the link text of the pin's /proc/self/fd name")
    once(HASH_OPEN_CHECKED, "one checked open of the macOS vnode path")
    once(HASH_OPEN_CHECKED_PATH, "the macOS data open is the checked open of the vnode path the pin named")

    # Windows: this TU makes no foreign-handle call (the bans above); the leg's order is pinned here.
    once(HASH_WIN_VOLUME, "the volume of the agent's own handle is asked")
    once(HASH_WIN_TRUSTED, "a volume that is not NTFS is unverifiable_filesystem")
    once(HASH_WIN_NAME, "the name of the agent's own handle is asked with FileNameInfo into the fixed buffer")
    once(HASH_WIN_STREAM, "a name that is not the default data stream is named_stream")
    once(HASH_WIN_ID, "the listing's object id is compared with the file index of the agent's own handle, "
                      "and a mismatch is descriptor_reused")
    once(r"\bGetFileInformationByHandle\b", "one file index query")
    once(HASH_WIN_REOPEN, "the reopen is asked with the listing's pid, start token and handle value")
    once(HASH_WIN_REOPEN_OK, "the reopen's answer is judged before its handle is used")
    once(HASH_WIN_OWN, "the agent's own handle is the reopened file's")
    once(HASH_WIN_REFUSAL, "the own handle's refusals are returned")
    once(HASH_WIN_HASH, "the shared hash body is called on the own handle, with a cache only for a token")
    once(HASH_WIN_LOOKUP, "the cache is asked on the identity of the data stamp")
    once(HASH_WIN_REMEMBER, "the cache stores on the identity of the data stamp")
    once(r"\bGetFileInformationByHandleEx\b", "one name query")
    once(r"\bGetVolumeInformationByHandleW\b", "one volume query")
    once(r"\bhash_held_file_on_worker\b", "one hash body")
    once(r"\breopen_descriptor_file\b", "one reopen")
    once(r"\bnames_default_stream\b", "one named-stream test")
    at = [m.start() for m in (HASH_WIN_ID.search(ident), HASH_WIN_NAME.search(ident), HASH_WIN_STREAM.search(ident),
                              HASH_WIN_VOLUME.search(ident), HASH_WIN_TRUSTED.search(ident), HASH_WIN_REOPEN.search(ident),
                              HASH_WIN_REOPEN_OK.search(ident), HASH_WIN_OWN.search(ident),
                              HASH_WIN_REFUSAL.search(ident), HASH_WIN_HASH.search(ident)) if m]
    if len(at) == 10 and at != sorted(at):
        out.append(f"{HASH_TU}: the Windows leg's order is file index, name, named-stream test, volume, then the reopen, its "
                   "judgment, the own handle's refusals and last the hash body: a named stream is refused before "
                   "the cache and before any data-right open")
    return out


def hash_self_check(hash_tu: str) -> list[str]:
    """Every planted mutant of the hash TU must be flagged."""
    def add(text: str):
        return lambda src: src + "\n" + text + "\n"

    def swap(old: str, new: str, count: int = 1):
        def apply(src: str) -> str:
            if old not in src:
                raise AssertionError(f"self-check anchor {old!r} not found")
            return src.replace(old, new, count)
        return apply

    refusal = "if (auto refused = refuse_own_handle(own, request.expected_object_id, request.expected_object_dev))\n        return *refused;\n"

    def refuse_after_the_hash(src: str) -> str:
        if refusal not in src:
            raise AssertionError("self-check anchor: the own handle's refusals not found")
        return src.replace(refusal, "", 1).replace("DescriptorHashRead out;\n    out.outcome = descriptor_outcome_of",
                                                   refusal + "DescriptorHashRead out;\n    out.outcome = descriptor_outcome_of", 1)

    def id_after_the_stream(src: str) -> str:
        """The index compare moved behind the named-stream refusal: the order the gate refuses."""
        block = HASH_WIN_ID.search(src)
        if not block:
            raise AssertionError("self-check anchor: the file index compare not found")
        moved = src[:block.start()] + src[block.end():]
        anchor = "return refusal(sh::DescriptorHashOutcome::named_stream);"
        at = moved.index(anchor) + len(anchor)
        return moved[:at] + "\n    " + block.group(0) + moved[at:]

    mutants = [
        ("a second reader", add("sh::posix_read_retrying(data_.get(), b, n);"), "exactly the two legs' readers"),
        ("a reader of the pin", swap("posix_read_retrying(data_.get()", "posix_read_retrying(pin_.get()"),
         "data descriptor only"),
        ("a reader of the macOS pin", swap("posix_read_retrying(data_fd()", "posix_read_retrying(pin_.get()"),
         "data descriptor only"),
        ("a stat of the process directory", add("sh::posix_file_facts(pid_dir_.dir.fd());"),
         "other than the pin or the data descriptor"),
        ("an fs magic of the fd directory", add("sh::posix_fs_trusted(fd_dir_.dir.fd());"),
         "other than the pin or the data descriptor"),
        ("a stat of the pin made twice", add("sh::posix_file_facts(pin_.get());"), "asked of the pin and the data"),
        ("a second open", add("::open(p, 0);"), "one open call"),
        ("a second openat", add("::openat(d, n, 0);"), "one openat call"),
        ("a second O_PATH", add("int f = O_PATH;"), "one O_PATH"),
        ("a second O_RDONLY", add("int f = O_RDONLY;"), "one O_RDONLY"),
        ("a pin that is not O_PATH", swap("O_PATH | O_CLOEXEC", "O_RDONLY | O_CLOEXEC"), "the pin is an O_PATH open"),
        ("a data open of another name", swap("::open(own_path().c_str()", "::open(path_.c_str()"),
         "non-blocking read-only open"),
        ("a data open that can block", swap("O_RDONLY | O_NONBLOCK", "O_RDONLY"), "non-blocking read-only open"),
        ("another own path", swap('"/proc/self/fd/"', '"/proc/self/cwd/"'), "/proc/self/fd/<pin>"),
        ("a mount table of its own", add('auto m = "mountinfo";'), "names the mount table"),
        ("a mount table by path", add('auto m = "/proc/self/mountinfo";'), "names the mount table"),
        ("a second visibility call", add("detail::own_proc_visibility(proc.dir.fd());"), "one own_proc_visibility call"),
        ("a local visibility judge", add("sh::ProcVisibility own_proc_visibility(int fd) { return {}; }"),
         "one own_proc_visibility call"),
        ("a visibility judge of another directory",
         swap("detail::own_proc_visibility(proc.dir.fd())", "detail::own_proc_visibility(pid_dir.dir.fd())"),
         "judged by detail::own_proc_visibility"),
        ("a second readlink", add("::readlink(p, b, n);"), "one readlink call"),
        ("a readlink of another path", swap("::readlink(own_path().c_str()", "::readlink(path_.c_str()"),
         "link text of the pin's"),
        ("a second checked open", add("sh::fs_walk::PosixFs{}.open_checked_detail(other);"), "one checked open"),
        ("a checked open of another path", swap("open_checked_detail(path_)", "open_checked_detail(other_)"),
         "vnode path the pin named"),
        ("an extra libproc flavour", add("proc_pidinfo(1, PROC_PIDVNODEPATHINFO, 0, 0, 0);"), "PROC_PIDVNODEPATHINFO"),
        ("a path flavour", add("int f = PROC_PIDPATHINFO;"), "PROC_PIDPATHINFO"),
        ("another rusage flavour", swap("RUSAGE_INFO_V0", "RUSAGE_INFO_V4"), "RUSAGE_INFO_V4"),
        ("a numeric libproc flavour", add("proc_pidinfo(1, 9, 0, 0, 0);"), "allowed flavour"),
        ("a variable fd flavour", add("proc_pidfdinfo(1, 2, flavour, 0, 0);"), "allowed flavour"),
        ("a mach VM include", add("#include <mach/mach_vm.h>"), "mach/mach_vm.h"),
        # Windows
        ("a second volume query", add("::GetVolumeInformationByHandleW(own, 0, 0, 0, 0, 0, 0, 0);"),
         "one volume query"),
        ("a volume asked of another handle", swap("::GetVolumeInformationByHandleW(own,", "::GetVolumeInformationByHandleW(other,"),
         "volume of the agent's own handle"),
        ("a volume that is not judged", swap("!sh::stamp_trusted_windows_volume(volume_name)", "false"),
         "not NTFS is unverifiable_filesystem"),
        ("a volume refused as another cause",
         swap("return refusal(sh::DescriptorHashOutcome::unverifiable_filesystem);", "return refusal(sh::DescriptorHashOutcome::failed);"),
         "not NTFS is unverifiable_filesystem"),
        ("a second name query", add("::GetFileInformationByHandleEx(own, FileNameInfo, b, 8);"), "one name query"),
        ("another name class", swap("own, FileNameInfo,", "own, FileStandardInfo,"), "FileNameInfo into the fixed buffer"),
        ("a name asked of another handle", swap("::GetFileInformationByHandleEx(own,", "::GetFileInformationByHandleEx(other,"),
         "FileNameInfo into the fixed buffer"),
        ("a named stream not refused", swap("!sh::names_default_stream(name)", "false"), "named_stream"),
        ("a named stream refused as another cause",
         swap("return refusal(sh::DescriptorHashOutcome::named_stream);", "return refusal(sh::DescriptorHashOutcome::failed);"),
         "named_stream"),
        ("a second named-stream test", add("sh::names_default_stream(n);"), "one named-stream test"),
        ("the reopen asked with another token", swap("reopen_descriptor_file(request.pid, request.start_token,", "reopen_descriptor_file(request.pid, 0,"),
         "reopen is asked with"),
        ("the reopen's answer not judged", swap("if (reopened.outcome != sh::DescriptorHashOutcome::ok)", "if (false)"),
         "judged before its handle is used"),
        ("a second reopen", add("detail::reopen_descriptor_file(1, 2, 3, stop_at);"), "one reopen"),
        ("the own handle's refusals not returned", swap(refusal, ""), "refusals are returned"),
        ("the listing's object id not passed", swap("refuse_own_handle(own, request.expected_object_id, request.expected_object_dev)", "refuse_own_handle(own, 0, request.expected_object_dev)"),
         "refusals are returned"),
        ("an object id never compared", swap("if (expected_object_id == 0 || expected_object_dev == 0)", "if (false)"), "file index of the agent's own handle"),
        ("an object id of 0 passed", swap("if (expected_object_id == 0 || expected_object_dev == 0)", "if (expected_object_dev == 0)"), "file index of the agent's own handle"),
        ("a volume serial of 0 passed", swap("if (expected_object_id == 0 || expected_object_dev == 0)", "if (expected_object_id == 0)"), "file index of the agent's own handle"),
        ("an index asked of another handle", swap("::GetFileInformationByHandle(own, &file)", "::GetFileInformationByHandle(other, &file)"),
         "file index of the agent's own handle"),
        ("an index that must differ", swap("if (!sh::same_listed_object(index,", "if (sh::same_listed_object(index,"),
         "file index of the agent's own handle"),
        ("a mismatch refused as another cause",
         swap("return refusal(sh::DescriptorHashOutcome::descriptor_reused);", "return refusal(sh::DescriptorHashOutcome::changed);"),
         "file index of the agent's own handle"),
        ("a second index query", add("::GetFileInformationByHandle(own, &file);"), "one file index query"),
        ("the index compared after the stream test", id_after_the_stream, "order is file index"),
        ("the own handle's refusals after the hash", refuse_after_the_hash, "order is file index"),
        ("a second hash body", add("win::detail::hash_held_file_on_worker(own, 1, stop_at, nullptr, nullptr);"),
         "one hash body"),
        ("a cache for every request", swap("stop_at, nullptr, token != 0 ? &cache : nullptr)", "stop_at, nullptr, &cache)"), "with a cache only for a token"),
        ("a hash of another handle", swap("hash_held_file_on_worker(own,", "hash_held_file_on_worker(reopened.file.get(),"),
         "shared hash body is called on the own handle"),
        ("a cache lookup on a path", swap("g_action_cache.lookup(token, sh::descriptor_identity_key(stamp))",
                                          "g_action_cache.lookup(token, name)"), "cache is asked on the identity"),
        ("a cache store on a path", swap("g_action_cache.remember(token, sh::descriptor_identity_key(stamp), hex)",
                                         "g_action_cache.remember(token, name, hex)"), "cache stores on the identity"),
    ]
    # One mutant per alternative of every ban list (#10230): the samples are the lists' own.
    mutants += [(f"the banned name {sample}", add(f"auto x = {sample};"), f"names {sample}") for _, sample in BAN_NAMES]
    mutants += [(f"the banned name {sample}", add(f"auto x = {sample};"), f"names {sample}")
                for _, sample in HASH_WORD_BANS]
    mutants += [(f"a qualified call of {sample}", add(f"::{sample}(fd, b, n);"), f"calls {sample} (")
                for _, sample in HASH_POSIX_BANS]
    mutants += [(f"a bare call of {sample}", add(f"{sample}(fd, b, n);"), f"calls {sample} (")
                for _, sample in HASH_POSIX_BANS]
    mutants += [(f"a qualified call of {sample}", add(f"::{sample}(fd, &st);"), f"stats a descriptor itself ({sample})")
                for _, sample in HASH_STAT_NAMES]
    mutants += [(f"the write flag {sample}", add(f"int f = {sample};"), f"names the write flag {sample}")
                for _, sample in HASH_FLAG_NAMES]
    errs = []
    got = hash_findings(hash_tu)
    if got:
        errs.append(f"self-check: the real hash TU is not clean: {got}")
    for name, mutate, expected in mutants:
        if not any(expected in f for f in hash_findings(mutate(hash_tu))):
            errs.append(f"self-check: did not flag the hash TU mutant: {name}")
    quiet = "// ::read(fd, b, n); pread(fd); mmap(0); CreateFileW(p); O_PATH O_RDWR\n" \
            'const char* x = "write( ptrace( OpenProcess";\n'
    if hash_findings(hash_tu + quiet) != hash_findings(hash_tu):
        errs.append("self-check: flagged a comment or a literal in the hash TU")
    return errs


def hash_shared_findings(header: str) -> list[str]:
    """The hash header's call shapes. The argument is its source text; comments are not matched."""
    out = []
    code = lex(header)
    ident = lex(header, keep_strings=False)
    for pattern in (BANS, HASH_WORDS, HASH_FLAGS):
        for m in pattern.finditer(ident):
            out.append(f"{HASH_SHARED}: names {m.group(1)}")
    for m in HASH_SHARED_CALLS.finditer(ident):
        out.append(f"{HASH_SHARED}: calls {m.group(1)} (the header holds ::read, ::fstat and ::fstatfs once each)")
    for m in HASH_SHARED_STATS.finditer(ident):
        out.append(f"{HASH_SHARED}: stats a descriptor itself ({m.group(1)}): only ::fstat and ::fstatfs, once each")
    for m in MACH_INCLUDE.finditer(code):
        out.append(f"{HASH_SHARED}: includes <{m.group(1)}>")
    for m in PROC_PID.finditer(ident):
        out.append(f"{HASH_SHARED}: names the libproc flavour {m.group(0)}: libproc is the TU's")
    for m in RUSAGE.finditer(ident):
        out.append(f"{HASH_SHARED}: names the rusage flavour {m.group(0)}: libproc is the TU's")
    for m in LIBPROC_NAME.finditer(ident):
        out.append(f"{HASH_SHARED}: names {m.group(1)}: libproc is the TU's")
    for m in FOREIGN_RIGHT.finditer(code):
        out.append(f"{HASH_SHARED}: names {m.group(1)}: only {WIN_TU} reaches another process's handles")
    if FOREIGN_SOURCE.search(ident):
        out.append(f"{HASH_SHARED}: duplicates a handle from another process: only {WIN_TU} may")
    # Its own allowance, pinned by count: ::read once (and read(buf, len), its caller's reader, once), ::fstat once,
    # ::fstatfs once.
    for name in HASH_SHARED_HELD:
        total = len(HASH_SHARED_ANY[name].findall(ident))
        want = 2 if name == "read" else 1
        if total != want:
            out.append(f"{HASH_SHARED}: calls {name} {total} times (the header holds ::read, ::fstat and "
                       f"::fstatfs once each, and read(buf, len) is its caller's reader)")
        if len(HASH_SHARED_QUALIFIED[name].findall(ident)) != 1:
            out.append(f"{HASH_SHARED}: ::{name} must be written once, qualified")
    if len(HASH_SHARED_READER.findall(ident)) != 1:
        out.append(f"{HASH_SHARED}: read(buf, len) must be written once, the reader its caller passed")
    return out


def hash_shared_self_check(header: str) -> list[str]:
    """Every planted mutant of the hash header must be flagged."""
    def add(text: str):
        return lambda src: src + "\n" + text + "\n"

    def swap(old: str, new: str):
        def apply(src: str) -> str:
            if old not in src:
                raise AssertionError(f"self-check anchor {old!r} not found")
            return src.replace(old, new, 1)
        return apply

    mutants = [
        ("a second ::read", add("::read(fd, b, n);"), "calls read 3 times"),
        ("a bare read of a descriptor", add("read(fd, b, n);"), "calls read 3 times"),
        ("the read made unqualified", swap("::read(fd, buf, len)", "read(fd, buf, len)"), "::read must be written once"),
        ("no read of a descriptor", swap("::read(fd, buf, len)", "0"), "calls read 1 times"),
        ("another reader of the caller's", swap("const long long n = read(buf, len);", "const long long n = read(buf, len + 1);"), "the reader its caller passed"),
        ("a second ::fstat", add("::fstat(fd, &st);"), "calls fstat 2 times"),
        ("no ::fstat", swap("::fstat(fd, &st)", "0"), "calls fstat 0 times"),
        ("a second ::fstatfs", add("::fstatfs(fd, &sf);"), "calls fstatfs 2 times"),
        ("no ::fstatfs", swap("::fstatfs(fd, &sf)", "0"), "calls fstatfs 0 times"),
        ("a Mach include", add("#include <mach/mach_vm.h>"), "mach/mach_vm.h"),
        ("a libproc flavour", add("int f = PROC_PIDLISTFDS;"), "libproc flavour PROC_PIDLISTFDS"),
        ("a rusage flavour", add("int f = RUSAGE_INFO_V0;"), "rusage flavour RUSAGE_INFO_V0"),
        ("a libproc call", add("proc_pidinfo(1, PROC_PIDLISTFDS, 0, 0, 0);"), "names proc_pidinfo"),
        ("a duplication from another process",
         add("::DuplicateHandle(process, h, GetCurrentProcess(), &d, 0, FALSE, 0);"), "from another process"),
    ]
    mutants += [(f"the right {right}", add(f"auto r = {right};"), f"{right}: only") for right in FOREIGN_RIGHTS]
    mutants += [(f"the banned name {sample}", add(f"auto x = {sample};"), f"names {sample}") for _, sample in BAN_NAMES]
    mutants += [(f"the banned name {sample}", add(f"auto x = {sample};"), f"names {sample}")
                for _, sample in HASH_WORD_BANS]
    mutants += [(f"a qualified call of {sample}", add(f"::{sample}(fd, b, n);"), f"calls {sample} (")
                for _, sample in HASH_SHARED_BANS]
    mutants += [(f"a bare call of {sample}", add(f"{sample}(fd, b, n);"), f"calls {sample} (")
                for _, sample in HASH_SHARED_BANS]
    mutants += [(f"a qualified call of {sample}", add(f"::{sample}(fd, &st);"), f"stats a descriptor itself ({sample})")
                for sample, _ in HASH_STAT_NAMES if sample not in HASH_SHARED_HELD]
    mutants += [(f"the write flag {sample}", add(f"int f = {sample};"), f"names {sample}")
                for _, sample in HASH_FLAG_NAMES]
    errs = []
    got = hash_shared_findings(header)
    if got:
        errs.append(f"self-check: the real hash header is not clean: {got}")
    for name, mutate, expected in mutants:
        if not any(expected in f for f in hash_shared_findings(mutate(header))):
            errs.append(f"self-check: did not flag the hash header mutant: {name}")
    quiet = "// ::open(fd); pread(fd); mmap(0); CreateFileW(p); O_RDWR; ::read(fd, b, n);\n" \
            'const char* x = "write( ptrace( OpenProcess ::fstat(";\n'
    if hash_shared_findings(header + quiet) != hash_shared_findings(header):
        errs.append("self-check: flagged a comment or a literal in the hash header")
    return errs


# ── the pure headers, the probe lane, and the rest of agents/ ───────────────
# The model and the Windows assembly are tested on every host: no Windows header or type.
PORTABLE = (SHARED[0], WIN_CORE, *SHARED[5:])
WINDOWS_TEXT = re.compile(r"#\s*include\s*<(?:windows|winsock2|ws2tcpip|winternl|winioctl|iphlpapi)\.h>|"
                          r"\b(?:HANDLE|DWORD|NTSTATUS)\b")
# The lane's thread is detached once and never joined, and it releases nothing by hand or log.
LANE_BANS = re.compile(r"(?:\.|->)\s*join\s*\(|\bjthread\b|\basync\b|\bspdlog\b|\bCloseHandle\b|"
                       r"\b(?:TerminateThread|SuspendThread|AdjustTokenPrivileges|SetThreadToken|"
                       r"ImpersonateLoggedOnUser)\b")
# One planted sample per alternative of LANE_BANS (join through either member access).
LANE_BAN_SAMPLES = (("thread.join();", "join("), ("thread->join();", "join("),
                    ("std::jthread t;", "jthread"), ("auto f = std::async(g);", "async"),
                    ("spdlog::warn(x);", "spdlog"), ("::CloseHandle(h);", "CloseHandle"),
                    ("::TerminateThread(h, 1);", "TerminateThread"), ("::SuspendThread(h);", "SuspendThread"),
                    ("::AdjustTokenPrivileges(t, 0, 0, 0, 0, 0);", "AdjustTokenPrivileges"),
                    ("::SetThreadToken(0, t);", "SetThreadToken"),
                    ("::ImpersonateLoggedOnUser(t);", "ImpersonateLoggedOnUser"))
LANE_DETACH = re.compile(r"(?:\.|->)\s*detach\s*\(")
# A job is made once, after the cap and the thread were checked: what a refused one would own is
# released on the caller's thread.
LANE_MAKE = re.compile(r"\bmake\s*\(\s*\)")
LANE_ADMISSION = re.compile(r"\bconst\s+auto\s+admission\s*=\s*registry_\s*->\s*admit\s*\(\s*max_parked_\s*\)\s*;"
                            r"\s*if\s*\(\s*!\s*admission\s*\|\|\s*\(\s*!\s*state_\s*&&\s*!\s*start\s*\(\s*\)\s*\)"
                            r"\s*\)\s*return\s+std\s*::\s*unexpected\s*\(\s*ProbeMiss\s*::\s*no_lane\s*\)\s*;"
                            r".*?\bmake\s*\(\s*\)", re.S)
# The cap is one reservation across every lane of a registry: the parked threads and the asks in
# flight are counted together, so two lanes cannot each park up to it.
LANE_RESERVATION = re.compile(r"\bif\s*\(\s*parked_\s*\+\s*asking_\s*>=\s*max\s*\)\s*return\s+std\s*::\s*nullopt\s*;"
                              r"\s*\+\+\s*asking_\s*;")
# A right to another process's handles, and a duplication whose source is not this process.
FOREIGN_RIGHTS = ("PROCESS_DUP_HANDLE", "PROCESS_ALL_ACCESS", "NtDuplicateObject", "ZwDuplicateObject")
FOREIGN_RIGHT = re.compile(rf"\b({'|'.join(FOREIGN_RIGHTS)})\b")
FOREIGN_SOURCE = re.compile(r"\bDuplicateHandle\s*\((?!\s*(?:::\s*)?GetCurrentProcess\s*\(\s*\)\s*,)")


def scope_findings(shared: dict[str, str], others: dict[str, str]) -> list[str]:
    """`others` is every source under agents/ that names a duplication, the Windows TU apart."""
    out = []
    for name in PORTABLE:
        for m in WINDOWS_TEXT.finditer(lex(shared[name], keep_strings=False)):
            out.append(f"{name}: a portable header names {m.group(0)}")
    lane = lex(shared[LANE], keep_strings=False)
    for m in LANE_BANS.finditer(lane):
        out.append(f"{LANE}: names {m.group(0)}")
    if len(LANE_DETACH.findall(lane)) != 1:
        out.append(f"{LANE}: exactly one detach")
    if len(LANE_MAKE.findall(lane)) != 1 or not LANE_ADMISSION.search(lane):
        out.append(f"{LANE}: a job is made once, only after the lane admitted it")
    if len(LANE_RESERVATION.findall(lane)) != 1:
        out.append(f"{LANE}: the cap counts the parked threads and the asks in flight together")
    for path in INCLUDE.findall(lex(shared[LANE])):
        if "." in path or "/" in path:
            out.append(f"{LANE}: includes {path}: the lane is std only")
    for name, src in others.items():
        for m in FOREIGN_RIGHT.finditer(lex(src)):
            out.append(f"{name}: names {m.group(1)}: only {WIN_TU} reaches another process's handles")
        if FOREIGN_SOURCE.search(lex(src, keep_strings=False)):
            out.append(f"{name}: duplicates a handle from another process: only {WIN_TU} may")
    return out


def scope_self_check(shared: dict[str, str]) -> list[str]:
    """Every planted mutant of a header or of another agent source must be flagged."""
    errs = []
    for name, path, text, expected in (
            ("a Windows include", SHARED[0], "#include <windows.h>", "portable header"),
            ("a Windows type", WIN_CORE, "HANDLE held;", "portable header"),
            ("a second detach", LANE, "thread.detach();", "one detach"),
            ("an OS header", LANE, "#include <windows.h>", "std only"),
            *((f"the lane ban {sample}", LANE, sample, expected) for sample, expected in LANE_BAN_SAMPLES)):
        mutated = dict(shared, **{path: shared[path] + "\n" + text + "\n"})
        if not any(expected in f for f in scope_findings(mutated, {})):
            errs.append(f"self-check: did not flag the scope mutant: {name}")
    made = "std::optional<Job> made = make();"
    for name, mutate, expected in (
            ("a job made before admission",
             lambda src: src.replace(made, "").replace("const auto admission", made + " const auto admission"),
             "only after the lane"),
            ("an admission past the cap", lambda src: src.replace("admit(max_parked_)", "admit(max_parked_ + 1)"),
             "only after the lane"),
            ("an ask that is never admitted", lambda src: src.replace("!admission ||", ""), "only after the lane"),
            ("a cap that counts the parked alone", lambda src: src.replace("parked_ + asking_ >= max", "parked_ >= max"),
             "asks in flight"),
            ("a cap one past", lambda src: src.replace("parked_ + asking_ >= max", "parked_ + asking_ > max"),
             "asks in flight"),
            ("an ask not counted", lambda src: src.replace("++asking_;", ""), "asks in flight")):
        mutated = dict(shared, **{LANE: mutate(shared[LANE])})
        if mutated[LANE] == shared[LANE] or not any(expected in f for f in scope_findings(mutated, {})):
            errs.append(f"self-check: did not flag the lane mutant: {name}")
    other = "agents/core/src/x.cpp"
    for name, text, expected in (
            *((f"the right {right}", f"auto r = {right};", f"names {right}") for right in FOREIGN_RIGHTS),
            ("a foreign source", "::DuplicateHandle(process, h, GetCurrentProcess(), &d, 0, FALSE, 0);",
             "from another process")):
        if not any(expected in f for f in scope_findings(shared, {other: text})):
            errs.append(f"self-check: did not flag the scope mutant: {name}")
    own = ("::DuplicateHandle(::GetCurrentProcess(), h, ::GetCurrentProcess(), &d, 0, FALSE, 0);"
           " // PROCESS_DUP_HANDLE")
    if scope_findings(shared, {other: own}):
        errs.append("self-check: flagged a duplication of this process's own handle")
    return errs


def agent_texts() -> dict[str, str]:
    """The sources under agents/ that mention a duplication or a right to one."""
    found = {}
    for path in sorted((ROOT / AGENTS).rglob("*")):
        if path.suffix not in PLUGIN_SUFFIXES or not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        name = path.relative_to(ROOT).as_posix()
        if name != WIN_TU and ("Duplicate" in text or "PROCESS_" in text):
            found[name] = text
    return found


def action_token_findings(code: str) -> list[str]:
    """The processes plugin's digest-cache token: one allocator call, in do_open_files, at the top level
    of its body (not in the hash lambda), and every hash request takes that token and no other."""
    name = PROCESSES_PLUGIN
    shell = OPEN_FILES_SHELL.search(code)
    if not shell:
        return [f"{name}: has no do_open_files: the action token pin would pass vacuously"]
    lo, hi = braced(code, shell.end())
    calls = [m.start() for m in TOKEN_ALLOCATOR.finditer(code)]
    out = []
    if len(calls) != 1 or not lo <= calls[0] < hi:
        out.append(f"{name}: calls new_descriptor_hash_action_token {len(calls)} times: an action takes its "
                   "digest-cache token once, inside do_open_files")
    else:
        before = code[lo:calls[0]]
        if before.count("{") - before.count("}") != 1:
            out.append(f"{name}: takes the action token inside a nested block: it is taken once, outside "
                       "the lambda that hashes")
    if len(TOKEN_DECLARATION.findall(code)) != 1:
        out.append(f"{name}: does not declare `const std::uint64_t action_token` from the allocator once")
    for m in TOKEN_ASSIGNMENT.finditer(TOKEN_DECLARATION.sub("", code)):
        if " ".join(m[1].split()) != "action_token":
            out.append(f"{name}: sets action_token from `{m[1].strip()}`: from the action's one token only")
    return out


def findings(tu: str, public: str, shared: dict[str, str], plugins: dict[str, str]) -> list[str]:
    """One message per violation. The arguments are source texts; comments are not matched."""
    out = []
    sources = {TU: tu, PUBLIC: public, **shared}
    for name, src in sources.items():
        code = lex(src)
        ident = lex(src, keep_strings=False)
        for m in BANS.finditer(ident):
            out.append(f"{name}: names {m.group(1)}")
        for m in MACH_INCLUDE.finditer(code):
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
        for m in LINUX_QUALIFIED.finditer(ident):
            out.append(f"{name}: calls ::{m.group(1)} (a descriptor is described, never opened or read)")
        for m in LINUX_STREAMS.finditer(ident):
            out.append(f"{name}: names {m.group(1)} (/proc is read descriptor-relative only)")
        for m in LINUX_LITERALS.finditer(code):
            out.append(f'{name}: names the /proc entry "{m.group(1)}"')
        for m in STATX_NAME.finditer(ident):
            if m.group(0) not in STATX_ALLOWED:
                out.append(f"{name}: asks statx for {m.group(0)}")
        for m in INCLUDE.finditer(code):
            path = m.group(1)
            if "plugins/" in path or path.rsplit("/", 1)[-1].startswith("echo_"):
                out.append(f"{name}: includes a plugin header ({path})")
        if name in SHARED:
            for m in SEAM.finditer(code):
                out.append(f"{name}: names the test seam ({m.group(0)})")

    ident = lex(tu, keep_strings=False)
    for src_name, src in ((TU, tu), (PUBLIC, public)):
        for m in LINUX_BARE.finditer(lex(src, keep_strings=False)):
            out.append(f"{src_name}: calls {m.group(1)} (a descriptor is described, never opened or read)")
    for m in OWN_WALK.finditer(ident):
        out.append(f"{TU}: walks a directory itself ({m.group(1)})")
    if not re.search(r"\b(read_file_no_follow_at|bind_proc_dir)\b", ident):
        out.append(f"{TU}: reads /proc without the no-follow descriptor-relative route")
    if len(READLINKAT_CALL.findall(ident)) != 1:
        out.append(f"{TU}: readlinkat must be called exactly once")
    if len(STATX_CALL.findall(ident)) != 1:
        out.append(f"{TU}: statx must be called exactly once")
    if len(BOUNDED_READ.findall(ident)) != 1 or not BOUNDED_READ_CALL.search(ident):
        out.append(f"{TU}: not exactly one bounded read on its slot with the caller's deadline")
    if not STALLED_LOG.search(ident):
        out.append(f"{TU}: the worker must only fill the list, and the caller log a completed read")
    if len(LINK_NAME_FULL.findall(ident)) != 1:
        out.append(f"{TU}: the Linux link text must be marked cut by "
                   "`out.full = static_cast<std::size_t>(n) >= out.target.size()`, written once")
    if len(PATH_NAME_FULL.findall(ident)) != 1:
        out.append(f"{TU}: the macOS vnode path must be marked cut by "
                   "`out.path_full = length + 1 >= sizeof info.pvip.vip_path`, written once")
    if len(TIME_BUDGET_CALL.findall(ident)) != 2:
        out.append(f"{TU}: time_budget_spent(started, deadline, ...) must be asked exactly twice, "
                   "once per OS leg, with the caller's deadline")
    if len(BUDGET_STARTED_AT_CALL.findall(ident)) != 1:
        out.append(f"{TU}: the time budget is not counted from the call: `started` must be read from "
                   "steady_clock::now() in read_open_descriptors straight before `return run(deadline, ...)`, "
                   "after `deadline` is the caller's clamped to the cap, "
                   "outside the worker, and passed to read_all with the unscaled deadline")
    if len(WINDOWS_FORWARD.findall(ident)) != 1:
        out.append(f"{TU}: the Windows leg must forward `only, started, deadline` as given, written once")
    if len(SLOT_DEFINITION.findall(ident)) != 1:
        out.append(f"{TU}: g_open_descriptor_slot is not defined exactly once")
    if MOUNTINFO_NAME.search(lex(tu)):
        out.append(f'{TU}: "mountinfo" must not be named: the hidepid judge reads the table through the shared reader')
    if len(SHARED_VISIBILITY_READ.findall(ident)) != 1:
        out.append(f"{TU}: own_proc_visibility must be exactly one call to "
                   "sh::fs_walk::read_proc_visibility(proc_fd, sh::kMountInfoCap), written once")
    if len(NAMED_PID_HIDEPID.findall(ident)) != 1:
        out.append(f"{TU}: an unopened pid must be settled with `only && absent ? detail::own_proc_visibility(...) "
                   ": visible`, written once (a named pid is judged by the mount options, a listed one is not)")
    for needed in NEEDED:
        if not re.search(rf"\b{needed}\b", ident):
            out.append(f"{TU}: does not contain {needed}: the gate would pass vacuously")

    included = set(INCLUDE.findall(lex(public)))
    if included != PUBLIC_INCLUDES:
        out.append(f"{PUBLIC}: includes {sorted(included)}, not exactly {sorted(PUBLIC_INCLUDES)}")
    public_ident = lex(public, keep_strings=False)
    for m in HEADER_BANS.finditer(public_ident):
        out.append(f"{PUBLIC}: names {m.group(1)}")
    if DEFAULT_ARGUMENT.search(public_ident):
        out.append(f"{PUBLIC}: read_open_descriptors has a default argument")

    for name, src in plugins.items():
        code = lex(src)
        for m in SEAM.finditer(code):
            out.append(f"{name}: a plugin names the test seam ({m.group(0)})")
        if name not in READER_ALLOWED:
            for m in READER.finditer(code):
                out.append(f"{name}: a plugin names the descriptor reader ({m.group(0)}): only a file "
                           "in READER_ALLOWED may, added on purpose in the change that adds its action")
        if name == PROCESSES_PLUGIN:
            out.extend(action_token_findings(code))
    return out


def self_check(tu: str, public: str, shared: dict[str, str], plugins: dict[str, str]) -> list[str]:
    """Every planted mutant must be flagged by the check it is planted for."""
    opened = SHARED[0]
    net = SHARED[1]
    judge = SHARED[2]

    def add(text: str):
        return lambda src: src + "\n" + text + "\n"

    def swap(old: str, new: str, count: int = -1):
        def apply(src: str) -> str:
            if old not in src:
                raise AssertionError(f"self-check anchor {old!r} not found")
            return src.replace(old, new, count)
        return apply

    plugin = {"agents/plugins/x/src/x.cpp": "int f() { return 0; }\n"}
    tu_mutants = [
        ("an extra libproc flavour", add("proc_pidinfo(1, PROC_PIDVNODEPATHINFO, 0, 0, 0);"),
         "PROC_PIDVNODEPATHINFO"),
        ("a path flavour", add("int f = PROC_PIDPATHINFO;"), "PROC_PIDPATHINFO"),
        ("a different fd flavour", swap("PROC_PIDFDPIPEINFO", "PROC_PIDFDKQUEUEINFO"),
         "PROC_PIDFDKQUEUEINFO"),
        ("another rusage flavour", swap("RUSAGE_INFO_V2", "RUSAGE_INFO_V4"), "RUSAGE_INFO_V4"),
        ("a numeric libproc flavour", add("proc_pidinfo(1, 9, 0, 0, 0);"), "allowed flavour"),
        ("a variable libproc flavour", add("proc_pidfdinfo(1, 2, flavour, 0, 0);"),
         "allowed flavour"),
        ("a bare libproc reference", add("auto* fn = &proc_pidfdinfo;"), "allowed flavour"),
        ("a numeric rusage flavour", add("proc_pid_rusage(1, 2, &info);"), "allowed flavour"),
        ("a mach VM include", add("#include <mach/mach_vm.h>"), "mach/mach_vm.h"),
        ("a second readlinkat", add("::readlinkat(d, n, b, 1);"), "readlinkat must be called exactly once"),
        ("a second statx", add("::statx(d, n, 0, 0, &s);"), "statx must be called exactly once"),
        ("a wider statx", swap("STATX_TYPE | STATX_INO | STATX_NLINK", "STATX_ALL"),
         "asks statx for STATX_ALL"),
        ("a size field", add("auto m = STATX_SIZE;"), "asks statx for STATX_SIZE"),
        ("a syncing statx", swap("AT_STATX_DONT_SYNC", "AT_STATX_FORCE_SYNC"),
         "asks statx for AT_STATX_FORCE_SYNC"),
        ("a statx that may trigger an automount", swap("AT_NO_AUTOMOUNT", "0"), "AT_NO_AUTOMOUNT"),
        ("a statx on the empty path", swap("AT_NO_AUTOMOUNT", "AT_EMPTY_PATH"),
         "asks statx for AT_EMPTY_PATH"),
        ("a statx that follows no link", add("int f = AT_SYMLINK_NOFOLLOW;"),
         "asks statx for AT_SYMLINK_NOFOLLOW"),
        ("no mask use", swap("stx_mask", "stx_unused"), "stx_mask"),
        ("no no-follow route", swap("bind_proc_dir", "bind_path"), "no-follow"),
        ("a mountinfo of its own", add('x = "mountinfo";'), "must not be named"),
        ("the text judge in place of the shared reader",
         swap("sh::fs_walk::read_proc_visibility(proc_fd, sh::kMountInfoCap)", "sh::proc_visibility(\"\")"),
         "exactly one call"),
        ("the shared reader without its bound",
         swap("read_proc_visibility(proc_fd, sh::kMountInfoCap)", "read_proc_visibility(proc_fd)"), "exactly one call"),
        ("a second shared read",
         add("auto v = sh::fs_walk::read_proc_visibility(proc_fd, sh::kMountInfoCap);"), "exactly one call"),
        ("no hidepid judge", swap("read_proc_visibility(", "visible_of("), "vacuously"),
        ("the named-pid hidepid judge always visible",
         swap("only && absent ? detail::own_proc_visibility(proc.dir.fd())", "only && absent ? sh::ProcVisibility::visible"),
         "unopened pid must be settled"),
        ("the named-pid hidepid judge ignoring absence",
         swap("only && absent ?", "only ?"), "unopened pid must be settled"),
        ("the named-pid hidepid judge on every pid",
         swap("only && absent ?", "absent ?"), "unopened pid must be settled"),
        ("no libproc listing", swap("proc_listallpids", "list_all"), "vacuously"),
        ("a stalled count logged in the worker", swap("return out;\n        });", "spdlog::warn(\"x\");\n            return out;\n        });"),
         "caller log a completed read"),
        ("no fd walk", swap("walk_dir_capped", "walk_all"), "vacuously"),
        ("a plugin include", add('#include "../../plugins/echo/src/echo_proc_perf.hpp"'),
         "plugin header"),
        ("a constant deadline",
         swap("g_open_descriptor_slot, deadline,",
              "g_open_descriptor_slot, kOpenDescriptorsDeadline,"), "one bounded read"),
        ("another slot",
         swap("g_open_descriptor_slot, deadline,", "g_other_slot, deadline,"), "one bounded read"),
        ("a second bounded read",
         add("run_bounded_read<OpenDescriptorRead>(g_open_descriptor_slot, deadline, \"x\", f);"),
         "one bounded read"),
        ("a link name cut only past the buffer",
         swap("static_cast<std::size_t>(n) >= out.target.size()",
              "static_cast<std::size_t>(n) > out.target.size()"), "link text must be marked cut"),
        ("a link name cut test removed",
         swap("static_cast<std::size_t>(n) >= out.target.size()", "false"),
         "link text must be marked cut"),
        ("a vnode path cut only past the buffer",
         swap("length + 1 >= sizeof info.pvip.vip_path", "length + 1 > sizeof info.pvip.vip_path"),
         "vnode path must be marked cut"),
        ("a vnode path with no room for its terminator",
         swap("length + 1 >= sizeof info.pvip.vip_path", "length >= sizeof info.pvip.vip_path"),
         "vnode path must be marked cut"),
        ("a second link name test",
         add("out.full = static_cast<std::size_t>(n) >= out.target.size();"),
         "link text must be marked cut"),
        ("the budget started inside the worker",
         swap("const auto started = std::chrono::steady_clock::now();\n    return run(deadline, "
              "[pid, started, deadline] { return read_all(pid, started, deadline); });",
              "return run(deadline, [pid, deadline] {\n        const auto started = "
              "std::chrono::steady_clock::now();\n        return read_all(pid, started, deadline); });"),
         "not counted from the call"),
        ("the caller's deadline used unclamped",
         swap("const auto deadline = clamp_open_descriptors_deadline(requested);",
              "const auto deadline = requested;"), "not counted from the call"),
        ("a halved deadline for the driver", swap("return run(deadline, [pid", "return run(deadline / 2, [pid"),
         "not counted from the call"),
        ("a constant deadline for the driver",
         swap("return run(deadline, [pid", "return run(kOpenDescriptorsDeadline, [pid"),
         "not counted from the call"),
        ("a halved budget in one leg",
         swap("time_budget_spent(started, deadline,", "time_budget_spent(started, deadline / 2,", 1),
         "asked exactly twice"),
        ("the budget arguments swapped in one leg",
         swap("time_budget_spent(started, deadline,", "time_budget_spent(deadline, started,", 1),
         "asked exactly twice"),
        ("a third budget check", add("bool x = time_budget_spent(started, deadline, now);"),
         "asked exactly twice"),
        ("a halved deadline on Windows",
         swap("read_windows_descriptors(only, started, deadline)",
              "read_windows_descriptors(only, started, deadline / 2)"), "Windows leg must forward"),
        ("a second slot definition",
         add("SingleFlightSlot& g_open_descriptor_slot = other;"), "defined exactly once"),
    ]
    # One mutant per alternative of every ban list (#10230): the samples are the lists' own.
    tu_mutants += [(f"the banned name {sample}", add(f"auto x = {sample};"), f"names {sample}")
                   for _, sample in BAN_NAMES]
    tu_mutants += [(f"a qualified call of {sample}", add(f"::{sample}(fd, b, n);"), f"calls ::{sample}")
                   for _, sample in LINUX_SYSCALLS]
    tu_mutants += [(f"a bare call of {sample}", add(f"{sample}(fd, b, n);"), f"calls {sample} (")
                   for _, sample in LINUX_SYSCALLS]
    tu_mutants += [(f"the stream {name}", add(f"{name} f;"), f"names {name} (/proc")
                   for name in STREAM_NAMES]
    tu_mutants += [(f"the walk {name}", add(f"{name}(d);"), f"walks a directory itself ({name})")
                   for name in WALK_NAMES]
    tu_mutants += [(f'the /proc entry {name}', add(f'x = "{name}";'), f'entry "{name}"')
                   for name in PROC_ENTRIES]

    errs = []
    got = findings(tu, public, shared, plugin)
    if got:
        errs.append(f"self-check: the real sources are not clean: {got}")
    for name, mutate, expected in tu_mutants:
        if not any(expected in f for f in findings(mutate(tu), public, shared, plugin)):
            errs.append(f"self-check: did not flag the mutant: {name}")
    for name, mutate, expected in (
            ("driver include", add("#include <yuzu/agent/bounded_single_flight.hpp>"), "not exactly"),
            ("a seventh include", add("#include <vector>"), "not exactly"),
            ("std::function", add("std::function<void()> hook;"), "std::function"),
            ("default argument",
             swap("milliseconds deadline);", "milliseconds deadline = kOpenDescriptorsDeadline);"),
             "default argument"),
            ("test seam", add("void read_open_descriptors_for_test();"), "_for_test"),
            ("a bare open", add("void f() { open(p, 0); }"), "calls open"),
            ("a plugin include", add('#include "echo_proc_perf.hpp"'), "plugin header")):
        if not any(expected in f for f in findings(tu, mutate(public), shared, plugin)):
            errs.append(f"self-check: did not flag the header mutant: {name}")
    for _, sample in LINUX_SYSCALLS:
        mutated = dict(shared, **{opened: add(f"::{sample}(fd, b, n);")(shared[opened])})
        if not any(f"calls ::{sample} (" in f for f in findings(tu, public, mutated, plugin)):
            errs.append(f"self-check: did not flag a qualified call of {sample} in the assembly")
    for name, path, mutate, expected in (
            ("an open in the net parser", net, add("::open(p, 0);"), "calls ::open"),
            ("a task port in the assembly", opened, add("task_for_pid(a, b, &t);"),
             "names task_for_pid"),
            ("a libproc flavour in the assembly", opened, add("PROC_PIDVNODEPATHINFO;"),
             "PROC_PIDVNODEPATHINFO"),
            ("a plugin include in the assembly", opened, add('#include "echo_proc_perf.hpp"'),
             "plugin header"),
            ("the seam in the net parser", net, add("read_open_descriptors_for_test();"),
             "names the test seam"),
            ("an open process in the net parser", net, add("OpenProcess(0, FALSE, 1);"),
             "names OpenProcess"),
            ("a read in the visibility judge", judge, add("::read(fd, b, n);"), "calls ::read"),
            ("a task port in the visibility judge", judge, add("task_for_pid(a, b, &t);"),
             "names task_for_pid")):
        mutated = dict(shared, **{path: mutate(shared[path])})
        if not any(expected in f for f in findings(tu, public, mutated, plugin)):
            errs.append(f"self-check: did not flag the shared mutant: {name}")
    for name, text, expected in (
            ("a plugin spelling the seam", "auto r = read_open_descriptors_for_test(d, f);",
             "a plugin names the test seam"),
            ("a plugin spelling the parked count", "auto n = parked_descriptor_probes_for_test(w);",
             "a plugin names the test seam"),
            ("a plugin including the seam", '#include "open_descriptor_read_seam.hpp"',
             "a plugin names the test seam"),
            ("a plugin calling the reader", "auto r = yuzu::agent::read_open_descriptors(p, d);",
             "a plugin names the descriptor reader"),
            ("a plugin including the public header",
             "#include <yuzu/agent/open_descriptor_read.hpp>", "a plugin names the descriptor reader"),
            ("a plugin quoting the public header",
             '#include "yuzu/agent/open_descriptor_read.hpp"', "a plugin names the descriptor reader")):
        # Through the real selection: a file the selection drops is never read.
        mutated = {n: t for n, t in {"agents/plugins/x/src/x.cpp": text}.items() if mentions_reader(t)}
        if not any(expected in f for f in findings(tu, public, shared, mutated)):
            errs.append(f"self-check: did not flag the plugin mutant: {name}")
    real = plugins.get(PROCESSES_PLUGIN)
    if real is None:
        errs.append("self-check: the processes plugin does not name the reader: the action token pin is vacuous")
    for name, old, new, expected in (
            ("a literal token", "request.action_token = action_token;", "request.action_token = 7;",
             "sets action_token from `7`"),
            ("a token taken in the hash lambda", "request.action_token = action_token;",
             "request.action_token = yuzu::agent::new_descriptor_hash_action_token();",
             "calls new_descriptor_hash_action_token 2 times"),
            ("a token taken in a nested block",
             "const std::uint64_t action_token = yuzu::agent::new_descriptor_hash_action_token();",
             "{ const std::uint64_t action_token = yuzu::agent::new_descriptor_hash_action_token(); }",
             "takes the action token inside a nested block"),
            ("a token declared another way", "const std::uint64_t action_token =", "auto action_token =",
             "does not declare `const std::uint64_t action_token`")) if real else ():
        if old not in real:
            errs.append(f"self-check anchor {old!r} not found in the processes plugin")
        elif not any(expected in f for f in findings(
                tu, public, shared, {**plugins, PROCESSES_PLUGIN: real.replace(old, new, 1)})):
            errs.append(f"self-check: did not flag the token mutant: {name}")
    quiet = {"agents/plugins/x/src/x.cpp":
             "// read_open_descriptors is agent-core's, in open_descriptor_read.hpp\nint f() { return 0; }\n"}
    if findings(tu, public, shared, quiet):
        errs.append("self-check: flagged a comment that names the reader")
    return errs


def mentions_reader(text: str) -> bool:
    """Whether a plugin source can name the reader or a test seam: the names the checks match, so a
    file that spells only one seam (parked_descriptor_probes_for_test has no `open_descriptor` in it)
    is still read. Comments count here, and the checks then ignore them."""
    return bool(SEAM.search(text) or READER.search(text))


def plugin_texts() -> dict[str, str]:
    """The plugin sources that mention the reader or a seam; the others cannot name either."""
    found = {}
    for path in sorted((ROOT / PLUGINS).rglob("*")):
        if path.suffix not in PLUGIN_SUFFIXES or not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if mentions_reader(text):
            found[path.relative_to(ROOT).as_posix()] = text
    return found


def main() -> int:
    missing = [p for p in (TU, WIN_TU, HASH_TU, HASH_SHARED, PUBLIC, *SHARED) if not (ROOT / p).is_file()]
    if missing:
        print(f"FAIL: not found, the gate would pass vacuously: {missing}")
        return 1

    def read(path: str) -> str:
        return (ROOT / path).read_text(encoding="utf-8", errors="replace")

    tu, public = read(TU), read(PUBLIC)
    shared = {p: read(p) for p in SHARED}
    win = read(WIN_TU)
    hash_tu = read(HASH_TU)
    hash_header = read(HASH_SHARED)
    others = agent_texts()
    if not others:
        print("FAIL: no agent source duplicates a handle: the repo-wide rule would pass vacuously")
        return 1
    plugins = plugin_texts()
    errs = (findings(tu, public, shared, plugins) + win_findings(win) + hash_findings(hash_tu)
            + hash_shared_findings(hash_header) + scope_findings(shared, others)
            or self_check(tu, public, shared, plugins) + win_self_check(win) + hash_self_check(hash_tu)
            + hash_shared_self_check(hash_header) + scope_self_check(shared))
    for e in errs:
        print("FAIL:", e)
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
