/**
 * process_introspect_windows.cpp -- the Windows shell: binds the bounded agent-core read, decides
 * nothing and makes no OS call of its own.
 *
 * The one process handle and every query on it live in agent-core
 * (agents/core/src/proc_snapshot_read.cpp): nothing documents a time bound on OpenProcess or the
 * queries, so they run on ONE agent-core worker with a deadline and one single-flight slot, and no
 * plugin text starts a thread (ADR-3008). The handle carries
 * PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE only; numbers and flags are all that leave
 * agent-core. The access mask, the single open and the banned calls are pinned best-effort by
 * tests/test_process_introspect_no_task_port_lexical.py. Every decision, including every Win32
 * error comparison and every deadline answer, is in process_introspect_legs.hpp
 * (inspect_windows), unit-tested on every OS.
 */
#if defined(_WIN32)

#include "process_introspect_legs.hpp"

#include <yuzu/agent/proc_snapshot_read.hpp>

namespace yuzu::process_introspect {

int run_windows(yuzu::CommandContext& ctx, const Request& req) {
    WinSource src;
    // parse_pid caps the pid at INT32_MAX.
    src.snapshot = [pid = static_cast<int>(req.pid)] {
        return yuzu::agent::read_proc_snapshot_bounded(pid, yuzu::agent::kProcSnapshotDeadline);
    };
    report(ctx, inspect_windows(req, src));
    return 0;
}

} // namespace yuzu::process_introspect

#endif // _WIN32
