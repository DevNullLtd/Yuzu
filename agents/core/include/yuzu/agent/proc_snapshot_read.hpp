#pragma once

/**
 * proc_snapshot_read.hpp -- bounded, abandonable read of ONE process for the macOS (libproc, SRE-1,
 * UP-3) and Windows (one limited-rights process handle) legs of the process_introspect plugin.
 *
 * WHY THIS LIVES IN AGENT-CORE
 * ----------------------------
 * proc_pidinfo takes a reference on the target through proc_find, which waits uninterruptibly
 * while the target is inside the kernel exec switch; the call has no deadline and cannot be
 * cancelled. On Windows no document bounds OpenProcess (driver object callbacks run inside it)
 * or the queries on the handle. Bounding the WAIT needs a detached thread
 * (`yuzu::shared::bounded_call_ex`), and a detached thread whose code lives in a plugin shared
 * object is killed by dlclose() of that plugin. Same argument, and same answer, as
 * bundle_id_read.hpp / passwd_lookup.hpp / dism_bounded_call.hpp: the bounded body lives here, in
 * agent-core, which is never unloaded. The plugin calls the exported functions ONLY and never
 * instantiates the template: an instantiation inside a plugin image puts the detached worker's
 * text back in a dlclose()-able object.
 *
 * ONE READ, ONE THREAD, ONE IN FLIGHT
 * -----------------------------------
 * A process-wide slot admits one read at a time. While a read is in flight the next call answers
 * at once instead of stacking another thread: Busy when the read is healthy (a concurrent
 * dispatch, retry shortly), Abandoned when an earlier call hit its deadline and its worker is
 * still blocked in the kernel (on Windows it also holds the target's process handle until the
 * call returns). The slot and the driver are the shared ones
 * (bounded_single_flight.hpp, which states the release and recovery rules).
 *
 * WHAT IS READ
 * ------------
 * Numbers and flags only, never process text. The plugin's lexical gate
 * (tests/test_process_introspect_no_task_port_lexical.py) scans this unit's source too.
 *
 * macOS: public libproc only: one proc_pidinfo(PROC_PIDTBSDINFO) for the wall-clock start stamp
 * and the nice value, then one proc_pid_rusage(RUSAGE_INFO_V0) for ri_proc_start_abstime, the
 * monotonic (mach absolute time) start stamp that a wall-clock step cannot move (UP-3). No task
 * port.
 *
 * Windows: one OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE), never inherited and
 * never with another right; the code enables or adjusts no privilege. On that handle GetProcessId,
 * WaitForSingleObject(0), GetProcessTimes, GetPriorityClass, GetProcessAffinityMask and
 * WaitForSingleObject(0) again.
 */

#include <chrono>
#include <cstdint>
#include <functional>
#include <utility>

#include <yuzu/agent/bounded_single_flight.hpp>
#include <yuzu/plugin.h> // YUZU_EXPORT

namespace yuzu::agent {

/// The numbers one read yields. Numbers and flags only: a text member must not be added.
struct ProcSnapshot {
    int err = 0; ///< errno of the failing call; 0 when both succeeded
    std::uint64_t start_sec = 0;
    std::uint64_t start_usec = 0;
    std::int32_t nice = 0;
    std::uint64_t start_abstime = 0; ///< mach absolute time at process start (monotonic)
    // Windows only; zero elsewhere.
    std::uint32_t win_open_err = 0;   ///< GetLastError of OpenProcess; 0 when it opened
    std::uint32_t win_opened_pid = 0; ///< GetProcessId of the opened handle
    bool win_wait_failed = false;     ///< either wait answered neither signaled nor timeout
    bool win_exited_before = false;   ///< signaled at the wait before the queries
    bool win_exited_after = false;    ///< signaled at the wait after the queries
    std::uint64_t win_creation_filetime = 0; ///< 0 when GetProcessTimes failed
    std::uint32_t win_priority_class = 0;    ///< 0 when GetPriorityClass failed
    bool win_affinity_ok = false;            ///< GetProcessAffinityMask succeeded
    std::uint64_t win_process_affinity = 0;
    std::uint64_t win_system_affinity = 0;
};

/// Mirrors of the Win32 values the pure Windows decision reads, so it compiles on every OS;
/// proc_snapshot_read.cpp static_asserts each against its SDK macro.
inline constexpr std::uint32_t kWinErrorAccessDenied = 5;
inline constexpr std::uint32_t kWinErrorInvalidParameter = 87;
inline constexpr std::uint32_t kWinIdlePriorityClass = 0x40;
inline constexpr std::uint32_t kWinBelowNormalPriorityClass = 0x4000;
inline constexpr std::uint32_t kWinNormalPriorityClass = 0x20;
inline constexpr std::uint32_t kWinAboveNormalPriorityClass = 0x8000;
inline constexpr std::uint32_t kWinHighPriorityClass = 0x80;
inline constexpr std::uint32_t kWinRealtimePriorityClass = 0x100;

/// The shared statuses (bounded_status.hpp). A Completed read may still carry a nonzero snap.err.
using ProcSnapshotStatus = BoundedStatus;

struct ProcSnapshotResult {
    ProcSnapshotStatus status = ProcSnapshotStatus::Rejected;
    ProcSnapshot snap; ///< meaningful only when status == Completed
};

/// The reads answer in microseconds; this only bounds a kernel wait that never ends.
inline constexpr std::chrono::milliseconds kProcSnapshotDeadline{5000};

using ProcSnapshotSlot = SingleFlightSlot;

namespace detail {

/// Header-only so tests can instantiate it in their own image. `reader` is a callable
/// `ProcSnapshot(int pid)`; `slot` must outlive any abandoned worker (never destroyed).
template <typename Reader>
ProcSnapshotResult bounded_proc_snapshot(ProcSnapshotSlot& slot, int pid,
                                         std::chrono::milliseconds deadline, Reader reader) {
    const auto flight = bounded_single_flight(
        slot, deadline, SlotWait::none,
        [pid, reader = std::move(reader)]() mutable -> ProcSnapshot { return reader(pid); });
    ProcSnapshotResult out;
    out.status = flight.status;
    if (flight.value)
        out.snap = *flight.value;
    return out;
}

} // namespace detail

/// Read one process in ONE bounded call. Linux builds answer Completed with err = ENOSYS.
/// Out-of-line (agent-core only).
YUZU_EXPORT ProcSnapshotResult read_proc_snapshot_bounded(int pid,
                                                          std::chrono::milliseconds deadline);

/// Test seam: same driver and process-wide slot, injected reader. No default
/// arguments (see keychain_read.hpp).
YUZU_EXPORT ProcSnapshotResult read_proc_snapshot_bounded_for_test(
    int pid, std::chrono::milliseconds deadline,
    const std::function<ProcSnapshot(int)>& reader);

} // namespace yuzu::agent
