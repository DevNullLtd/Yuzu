/**
 * process_detail_read.cpp -- read_process_details() (process_detail_read.hpp): the bounded shell,
 * with its own single-flight slot, that binds each OS's calls to the pure row and list assembly in
 * process_detail.hpp and process_detail_win.hpp. The worker owns every descriptor and handle and
 * the caller receives copied rows. Processes are read with limited rights only: no memory, no image
 * path, no command line, and a descriptor is counted, never described. On Windows the owner is the
 * SID of the token's user; no account name is looked up.
 */

#include <yuzu/agent/process_detail_read.hpp>

#include "bounded_run.hpp"
#include "process_detail_read_seam.hpp"

#include <bounded_wait.hpp> // time_budget_spent (agents/shared)

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <optional>
#include <utility>
#include <vector>

#if defined(_WIN32)
#include <process_detail_win.hpp> // <windows.h>, the snapshot fetch and walker

#include "guard_win_handle.hpp"
#elif defined(__APPLE__)
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <string>

#include <open_descriptors_macos.hpp> // mac_pid_in_range

#include <libproc.h>
#include <mach/machine.h>
#include <mach/mach_time.h>
#include <sys/proc_info.h>
#include <sys/resource.h>
#include <sys/sysctl.h>
#include <unistd.h> // getsid
#else
#include <cerrno>
#include <ctime>
#include <string>

#include <unistd.h>

#include <proc_visibility.hpp> // ProcVisibility (agents/shared)

#include "open_descriptor_proc_visibility.hpp" // detail::own_proc_visibility
#endif

namespace yuzu::agent {

namespace {

// Process-wide: one listing in flight.
SingleFlightSlot& g_process_detail_slot = bounded_run::new_slot();

namespace sh = yuzu::shared;
using bounded_run::failed_errno;

#if defined(_WIN32)

static_assert(sh::kMachineUnknown == IMAGE_FILE_MACHINE_UNKNOWN);
static_assert(sh::kMachineI386 == IMAGE_FILE_MACHINE_I386);
static_assert(sh::kMachineArmNt == IMAGE_FILE_MACHINE_ARMNT);
static_assert(sh::kMachineAmd64 == IMAGE_FILE_MACHINE_AMD64);
static_assert(sh::kMachineArm64 == IMAGE_FILE_MACHINE_ARM64);
static_assert(sh::kWinAccessDenied == ERROR_ACCESS_DENIED);
static_assert(sh::kWinInvalidParameter == ERROR_INVALID_PARAMETER);
static_assert(sh::kWinInvalidData == ERROR_INVALID_DATA);
static_assert(sh::kMaxSidBytes == SECURITY_MAX_SID_SIZE);
static_assert(sh::kWinInvalidSid == ERROR_INVALID_SID);
// owner_sid_from_token_user reads the SID pointer from the first bytes of the answer.
static_assert(offsetof(TOKEN_USER, User) == 0 && offsetof(SID_AND_ATTRIBUTES, Sid) == 0);
#if defined(NTDDI_WIN10_CO) && NTDDI_VERSION >= NTDDI_WIN10_CO && !defined(__MINGW32__)
static_assert(sh::kProcessMachineTypeInfo == ProcessMachineTypeInfo);
#endif

using KernelHandle = detail::ScopedWinHandle<&detail::close_handle_>;

/// The handle-only facts of one pid. Each failed call keeps its own error; deciding what a
/// failure means, and whether the handle names the listed process, is settle_windows_row.
sh::WinHandleFacts read_handle_facts(const std::uint32_t pid) {
    sh::WinHandleFacts facts;
    const KernelHandle process{::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid)};
    if (!process) {
        facts.open_err = ::GetLastError();
        return facts;
    }

    FILETIME created{}, exited{}, kernel{}, user{};
    if (!::GetProcessTimes(process.get(), &created, &exited, &kernel, &user)) {
        facts.times_err = ::GetLastError();
        return facts;
    }
    facts.creation_filetime =
        (static_cast<std::uint64_t>(created.dwHighDateTime) << 32) | created.dwLowDateTime;

    HANDLE raw_token = nullptr;
    const BOOL opened = ::OpenProcessToken(process.get(), TOKEN_QUERY, &raw_token);
    const DWORD token_err = opened ? 0 : ::GetLastError();
    const KernelHandle token{opened ? raw_token : nullptr};
    if (!opened) {
        facts.token_err = token_err;
    } else {
        alignas(TOKEN_MANDATORY_LABEL)
            unsigned char label[sizeof(TOKEN_MANDATORY_LABEL) + SECURITY_MAX_SID_SIZE]{};
        DWORD size = 0;
        if (!::GetTokenInformation(token.get(), TokenIntegrityLevel, label, sizeof label, &size)) {
            facts.integrity_err = ::GetLastError();
        } else {
            const PSID sid = reinterpret_cast<const TOKEN_MANDATORY_LABEL*>(label)->Label.Sid;
            const unsigned count = *::GetSidSubAuthorityCount(sid);
            if (count == 0)
                facts.integrity_err = ERROR_INVALID_DATA;
            else
                facts.integrity_rid = *::GetSidSubAuthority(sid, count - 1);
        }
        TOKEN_ELEVATION elevation{};
        if (!::GetTokenInformation(token.get(), TokenElevation, &elevation, sizeof elevation,
                                   &size))
            facts.elevation_err = ::GetLastError();
        else
            facts.elevated = elevation.TokenIsElevated != 0;
        // The largest answer a TOKEN_USER can have: the struct, then the SID it points into.
        alignas(TOKEN_USER) unsigned char token_user[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]{};
        const BOOL got_user =
            ::GetTokenInformation(token.get(), TokenUser, token_user, sizeof token_user, &size);
        const DWORD user_err = got_user ? 0 : ::GetLastError();
        sh::owner_sid_from_token_user(got_user != 0, user_err, token_user, facts);
    }

    // IsWow64Process2 is resolved at run time: a static import of an export that kernel32 does not
    // hold stops yuzu_agent_core.dll loading. Without it arch is unreadable, while integrity and
    // elevation keep their values. The cast gives GetProcAddress's FARPROC the documented signature.
    using IsWow64Process2Fn = BOOL(WINAPI*)(HANDLE, USHORT*, USHORT*);
    static const IsWow64Process2Fn is_wow64_process2 = []() -> IsWow64Process2Fn {
        const HMODULE kernel32 = ::GetModuleHandleW(L"kernel32.dll");
        return kernel32 ? reinterpret_cast<IsWow64Process2Fn>(
                              ::GetProcAddress(kernel32, "IsWow64Process2"))
                        : nullptr;
    }();

    USHORT process_machine = 0, native_machine = 0;
    if (!is_wow64_process2) {
        facts.wow64_err = ERROR_PROC_NOT_FOUND;
    } else if (!is_wow64_process2(process.get(), &process_machine, &native_machine)) {
        facts.wow64_err = ::GetLastError();
    } else {
        facts.process_machine = process_machine;
        facts.native_machine = native_machine;
        // A process that is not WoW64 on a host that is neither x64 nor x86 (ARM64) is native or an
        // emulated x64 one: ask which. No entry point or a failed call leaves machine_info 0, which
        // reads unknown; an x64 host makes no extra call.
        if (process_machine == sh::kMachineUnknown && native_machine != sh::kMachineAmd64 &&
            native_machine != sh::kMachineI386) {
            using GetProcessInformationFn =
                BOOL(WINAPI*)(HANDLE, PROCESS_INFORMATION_CLASS, LPVOID, DWORD);
            static const GetProcessInformationFn get_process_information =
                []() -> GetProcessInformationFn {
                const HMODULE kernel32 = ::GetModuleHandleW(L"kernel32.dll");
                return kernel32 ? reinterpret_cast<GetProcessInformationFn>(
                                      ::GetProcAddress(kernel32, "GetProcessInformation"))
                                : nullptr;
            }();
            sh::WinProcessMachineInfo info;
            if (get_process_information &&
                get_process_information(process.get(),
                                        static_cast<PROCESS_INFORMATION_CLASS>(
                                            sh::kProcessMachineTypeInfo),
                                        &info, sizeof info))
                facts.machine_info = info.process_machine;
        }
    }
    return facts;
}

sh::ProcessDetailList read_all(std::optional<std::uint32_t> only,
                               const std::function<bool()>& out_of_time) {
    return sh::assemble_windows_list(sh::fetch_process_snapshot(), out_of_time,
                                     read_handle_facts, only);
}

#elif defined(__APPLE__)

static_assert(sh::kMacCpuX86 == CPU_TYPE_X86);
static_assert(sh::kMacCpuX86_64 == CPU_TYPE_X86_64);
static_assert(sh::kMacCpuArm == CPU_TYPE_ARM);
static_assert(sh::kMacCpuArm64 == CPU_TYPE_ARM64);

void copy_bsd_info(const proc_bsdinfo& info, sh::MacBsd& out) {
    out.ppid = info.pbi_ppid;
    out.uid = info.pbi_uid;
    out.ruid = info.pbi_ruid;
    out.status = info.pbi_status;
    out.tdev = info.e_tdev;
    out.start_sec = info.pbi_start_tvsec;
    out.start_usec = info.pbi_start_tvusec;
    // The registered name is longer than comm and empty when none is registered.
    out.name.assign(info.pbi_name, ::strnlen(info.pbi_name, sizeof info.pbi_name));
    if (out.name.empty())
        out.name.assign(info.pbi_comm, ::strnlen(info.pbi_comm, sizeof info.pbi_comm));
}

/// The libproc reads. `descriptors` is one buffer reused across pids; its entries are counted and
/// never read. Every call clears errno first and takes it straight after.
sh::MacProcSource bind_libproc(std::vector<proc_fdinfo>& descriptors) {
    sh::MacProcSource source;
    source.rusage = [](std::uint32_t pid) {
        sh::MacRusage out;
        if (!sh::mac_pid_in_range(pid)) { // the signed `int` pid of libproc names no such process
            out.err = ESRCH;
            return out;
        }
        rusage_info_v2 info{};
        errno = 0;
        if (::proc_pid_rusage(static_cast<int>(pid), RUSAGE_INFO_V2,
                              reinterpret_cast<rusage_info_t*>(&info)) != 0) {
            out.err = failed_errno();
            return out;
        }
        out.start_abstime = info.ri_proc_start_abstime;
        out.phys_footprint = info.ri_phys_footprint;
        out.diskio_read = info.ri_diskio_bytesread;
        out.diskio_written = info.ri_diskio_byteswritten;
        out.exit_abstime = info.ri_proc_exit_abstime;
        return out;
    };
    source.taskall = [](std::uint32_t pid) {
        sh::MacTaskAll out;
        proc_taskallinfo info{};
        errno = 0;
        if (::proc_pidinfo(static_cast<int>(pid), PROC_PIDTASKALLINFO, 0, &info, sizeof info) <
            static_cast<int>(sizeof info)) {
            out.err = failed_errno();
            return out;
        }
        copy_bsd_info(info.pbsd, out);
        out.resident = info.ptinfo.pti_resident_size;
        out.total_user = info.ptinfo.pti_total_user;
        out.total_system = info.ptinfo.pti_total_system;
        out.threadnum = info.ptinfo.pti_threadnum;
        return out;
    };
    source.bsd = [](std::uint32_t pid) {
        sh::MacBsd out;
        if (!sh::mac_pid_in_range(pid)) {
            out.err = ESRCH;
            return out;
        }
        proc_bsdinfo info{};
        errno = 0;
        // The argument 1 asks for a zombie too: with 0 this flavour answers "no such process" for one.
        if (::proc_pidinfo(static_cast<int>(pid), PROC_PIDTBSDINFO, 1, &info, sizeof info) <
            static_cast<int>(sizeof info)) {
            out.err = failed_errno();
            return out;
        }
        copy_bsd_info(info, out);
        return out;
    };
    source.fds = [&descriptors](std::uint32_t pid) {
        sh::MacFdList out;
        errno = 0;
        const int size =
            ::proc_pidinfo(static_cast<int>(pid), PROC_PIDLISTFDS, 0, nullptr, 0);
        if (size <= 0)
            return sh::settle_mac_fd_probe(size, errno);
        const std::size_t capacity = std::min(
            static_cast<std::size_t>(size) / PROC_PIDLISTFD_SIZE, sh::kFdCountCap);
        descriptors.resize(capacity);
        // libproc answers 0 both for an error and for an empty list: errno tells them apart.
        errno = 0;
        const int filled =
            ::proc_pidinfo(static_cast<int>(pid), PROC_PIDLISTFDS, 0, descriptors.data(),
                           static_cast<int>(capacity * PROC_PIDLISTFD_SIZE));
        if (filled <= 0 && errno != 0) {
            out.err = errno;
            return out;
        }
        out.capacity = static_cast<std::uint32_t>(capacity);
        out.count = static_cast<std::uint32_t>(
            filled > 0 ? static_cast<std::size_t>(filled) / PROC_PIDLISTFD_SIZE : 0);
        return out;
    };
    source.arch = [](std::uint32_t pid) {
        sh::MacArch out;
        proc_archinfo info{};
        errno = 0;
        if (::proc_pidinfo(static_cast<int>(pid), PROC_PIDARCHINFO, 0, &info, sizeof info) <
            static_cast<int>(sizeof info)) {
            out.err = failed_errno();
            return out;
        }
        out.cputype = info.p_cputype;
        return out;
    };
    source.session = [](std::uint32_t pid) {
        sh::MacSessionId out;
        errno = 0;
        const pid_t id = ::getsid(static_cast<pid_t>(pid));
        if (id < 0)
            out.err = failed_errno();
        else
            out.id = static_cast<std::uint32_t>(id);
        return out;
    };
    return source;
}

sh::ProcessDetailList read_all(std::optional<std::uint32_t> only,
                               const std::function<bool()>& out_of_time) {
    // One call, no size probe: a full buffer is then exactly the row cap. A named pid is not looked
    // up in the list: the row read answers for it (ESRCH is no row, EPERM a refused one).
    std::vector<int> pids(only ? 0 : sh::kMaxProcessDetailRows + 1);
    errno = 0;
    const int returned =
        only ? 0
             : ::proc_listallpids(pids.data(), static_cast<int>(pids.size() * sizeof(int)));
    const sh::PidEnumeration listed =
        only ? sh::single_pid_enumeration(*only)
             : sh::settle_mac_pid_list(returned, errno, pids, sh::kMaxProcessDetailRows);

    mach_timebase_info_data_t timebase{};
    ::mach_timebase_info(&timebase);
    // A name the kernel does not hold, or any other failure, means not translated.
    int translated = 0;
    std::size_t translated_size = sizeof translated;
    if (::sysctlbyname("sysctl.proc_translated", &translated, &translated_size, nullptr, 0) != 0)
        translated = 0;
    const sh::MacHostFacts host{timebase.numer, timebase.denom, translated == 1};

    std::vector<proc_fdinfo> descriptors;
    const sh::MacProcSource source = bind_libproc(descriptors);
    return sh::assemble_posix_list(
        listed, out_of_time,
        [&](std::uint32_t pid, sh::ProcessDetail& row, sh::ProcAccessTally& tally) {
            return sh::assemble_macos_row(pid, source, host, row, tally);
        });
}

#else // Linux

sh::ProcessDetailList read_all(std::optional<std::uint32_t> only,
                               const std::function<bool()>& out_of_time) {
    const sh::DirOpen proc = sh::open_dir_no_follow("/proc");
    if (!proc.opened()) {
        sh::ProcessDetailList failed;
        failed.fault = sh::ListFault::os_error;
        failed.list_error = proc.err;
        return failed;
    }
    const sh::PidEnumeration listed = only ? sh::single_pid_enumeration(*only)
                                           : sh::enumerate_proc_pids(proc.dir.get(),
                                                                     sh::kMaxProcessDetailRows);

    sh::LinuxHostFacts host;
    host.clk_tck = ::sysconf(_SC_CLK_TCK);
    host.page_size = ::sysconf(_SC_PAGESIZE);
    timespec real{}, boot{};
    if (::clock_gettime(CLOCK_REALTIME, &real) == 0 && ::clock_gettime(CLOCK_BOOTTIME, &boot) == 0)
        host.boot_unix_ms = (static_cast<std::int64_t>(real.tv_sec) - boot.tv_sec) * 1000 +
                            (real.tv_nsec - boot.tv_nsec) / 1'000'000;

    return sh::assemble_posix_list(
        listed, out_of_time,
        [&](std::uint32_t pid, sh::ProcessDetail& row, sh::ProcAccessTally& tally) {
            // Everything below is read through this one descriptor, so a recycled pid cannot mix in.
            const sh::DirOpen dir =
                sh::open_dir_no_follow_at(proc.dir.fd(), std::to_string(pid).c_str());
            if (!dir.opened()) {
                const sh::FieldCause cause = sh::linux_errno_cause(dir.err);
                // A pid that is gone is believed only where /proc hides nothing from this account.
                const bool may_hide = only && cause == sh::FieldCause::exited &&
                                      detail::own_proc_visibility(proc.dir.fd()) !=
                                          sh::ProcVisibility::visible;
                return sh::settle_named_pid_open(pid, cause, may_hide, row, tally);
            }
            return sh::assemble_linux_row(pid, sh::bind_proc_dir(dir.dir.fd(), out_of_time), host,
                                          row, tally);
        });
}

#endif

// The driver is instantiated here so every byte the detached thread runs is agent-core text. The
// worker owns the reader it is handed, so nothing of the caller's frame is touched after it
// returns. A reader that throws answers a completed read that is not a listing: fault exception.
ProcessDetailRead run(std::chrono::milliseconds deadline,
                      std::function<sh::ProcessDetailList()> reader) {
    return bounded_run::run_bounded_read<ProcessDetailRead>(
        g_process_detail_slot, deadline, "process_detail", [owned = std::move(reader)] {
            ProcessDetailRead out;
            try {
                out.list = owned();
            } catch (...) {
                out.list = {};
                out.list.fault = sh::ListFault::exception;
            }
            return out;
        });
}

} // namespace

ProcessDetailRead read_process_details(std::optional<std::uint32_t> pid,
                                       std::chrono::milliseconds deadline) {
    // Read on the calling thread, so the wait for the slot counts against the budget as it does
    // against the deadline. The worker captures the values: it can outlive this frame.
    const auto started = std::chrono::steady_clock::now();
    return run(deadline, [pid, started, deadline] {
        return read_all(pid, [started, deadline] {
            return sh::time_budget_spent(started, deadline, std::chrono::steady_clock::now());
        });
    });
}

ProcessDetailRead
read_process_details_for_test(std::chrono::milliseconds deadline,
                              const std::function<sh::ProcessDetailList()>& reader) {
    return run(deadline, reader);
}

} // namespace yuzu::agent
