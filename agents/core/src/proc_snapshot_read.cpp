// proc_snapshot_read.cpp -- bounded read of one process (macOS libproc, Windows process handle).
// See proc_snapshot_read.hpp for why this lives in agent-core rather than in the
// processes plugin, whose inspect action calls it.

#include <yuzu/agent/proc_snapshot_read.hpp>

#include <cerrno>

#if defined(__APPLE__)
#include <libproc.h>
#include <sys/proc_info.h>
#include <sys/resource.h>

#include <cstring>
#elif defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include "guard_win_handle.hpp"
#endif

#include "bounded_run.hpp" // after the platform headers: its logging headers see the macros above

namespace yuzu::agent {

namespace {

// Process-wide: one read in flight. Never destroyed, so an abandoned worker's releaser never
// touches a destroyed mutex.
ProcSnapshotSlot& g_snapshot_slot = *new ProcSnapshotSlot;

#if defined(__APPLE__)

ProcSnapshot read_snapshot(int pid) {
    ProcSnapshot out;
    struct proc_bsdinfo pbi;
    std::memset(&pbi, 0, sizeof(pbi));
    errno = 0;
    const int n = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &pbi, PROC_PIDTBSDINFO_SIZE);
    if (n != PROC_PIDTBSDINFO_SIZE) {
        out.err = errno != 0 ? errno : EIO;
        return out;
    }
    // Second call, same worker: the monotonic start stamp. If the pid were recycled between the
    // two calls the pair is mixed: a supplied token then fails (never matches), and an unguarded
    // inspect hands out a token that matches no process, which a later call reads as pid_reused.
    // It needs a pid wrap inside the gap between these two calls; a second proc_pidinfo and a
    // stamp compare would close it.
    struct rusage_info_v0 ru;
    std::memset(&ru, 0, sizeof(ru));
    errno = 0;
    if (proc_pid_rusage(pid, RUSAGE_INFO_V0, reinterpret_cast<rusage_info_t*>(&ru)) != 0) {
        out.err = errno != 0 ? errno : EIO;
        return out;
    }
    out.start_sec = pbi.pbi_start_tvsec;
    out.start_usec = pbi.pbi_start_tvusec;
    out.nice = pbi.pbi_nice;
    out.start_abstime = ru.ri_proc_start_abstime;
    return out;
}

#elif defined(_WIN32)

static_assert(kWinErrorAccessDenied == ERROR_ACCESS_DENIED);
static_assert(kWinErrorInvalidParameter == ERROR_INVALID_PARAMETER);
static_assert(kWinIdlePriorityClass == IDLE_PRIORITY_CLASS);
static_assert(kWinBelowNormalPriorityClass == BELOW_NORMAL_PRIORITY_CLASS);
static_assert(kWinNormalPriorityClass == NORMAL_PRIORITY_CLASS);
static_assert(kWinAboveNormalPriorityClass == ABOVE_NORMAL_PRIORITY_CLASS);
static_assert(kWinHighPriorityClass == HIGH_PRIORITY_CLASS);
static_assert(kWinRealtimePriorityClass == REALTIME_PRIORITY_CLASS);

ProcSnapshot read_snapshot(int pid) {
    ProcSnapshot out;
    const DWORD target = static_cast<DWORD>(pid);
    // The one open: the limited pair, never inheritable; the code enables or adjusts no privilege.
    const detail::ScopedWinHandle<&detail::close_handle_> process{
        ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, target)};
    if (!process) {
        const DWORD e = ::GetLastError();
        out.win_open_err = e != 0 ? e : ERROR_GEN_FAILURE; // a failed open never reads as opened
        return out;
    }
    // Zero timeout: returns at once.
    const auto exited = [&process, &out] {
        const DWORD w = ::WaitForSingleObject(process.get(), 0);
        if (w != WAIT_OBJECT_0 && w != WAIT_TIMEOUT)
            out.win_wait_failed = true;
        return w == WAIT_OBJECT_0;
    };
    // A pid with low bits set opens the process it rounds down to; the decision compares.
    out.win_opened_pid = ::GetProcessId(process.get());
    out.win_exited_before = exited();
    FILETIME created{}, ended{}, kernel{}, user{};
    if (::GetProcessTimes(process.get(), &created, &ended, &kernel, &user))
        out.win_creation_filetime =
            (static_cast<std::uint64_t>(created.dwHighDateTime) << 32) | created.dwLowDateTime;
    out.win_priority_class = ::GetPriorityClass(process.get());
    DWORD_PTR process_mask = 0;
    DWORD_PTR system_mask = 0;
    if (::GetProcessAffinityMask(process.get(), &process_mask, &system_mask)) {
        out.win_affinity_ok = true;
        out.win_process_affinity = process_mask;
        out.win_system_affinity = system_mask;
    }
    out.win_exited_after = exited();
    return out;
}

#else

ProcSnapshot read_snapshot(int) {
    ProcSnapshot out;
    out.err = ENOSYS; // Linux builds only: neither consumer (the macOS, Windows legs) calls this
    return out;
}

#endif

// Both exports: one bounded read through the one slot. The shared shell logs an abandoned read
// and its late return; a busy slot answers at once. The driver is instantiated here, so every byte
// the detached thread runs is agent-core text.
template <typename Reader>
ProcSnapshotResult snapshot_through_shell(int pid, std::chrono::milliseconds deadline,
                                          Reader reader) {
    return bounded_run::run_bounded_read<ProcSnapshotResult>(
        g_snapshot_slot, deadline, SlotWait::none, "process snapshot read",
        [pid, reader = std::move(reader)]() mutable {
            ProcSnapshotResult out;
            out.snap = reader(pid);
            return out;
        });
}

} // namespace

ProcSnapshotResult read_proc_snapshot_bounded(int pid, std::chrono::milliseconds deadline) {
    return snapshot_through_shell(pid, deadline, read_snapshot);
}

ProcSnapshotResult
read_proc_snapshot_bounded_for_test(int pid, std::chrono::milliseconds deadline,
                                    const std::function<ProcSnapshot(int)>& reader) {
    return snapshot_through_shell(pid, deadline, reader);
}

} // namespace yuzu::agent
