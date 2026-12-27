#pragma once

/**
 * open_descriptors.hpp -- what a process has open, and every decision that builds the listing. The
 * agent-core reader (agent core's open_descriptor_read.hpp) binds the system calls; the code here
 * is fed by an injected source, so it is tested with fixtures on every host.
 *
 * A descriptor is DESCRIBED, never read: the kind comes from the object's mode (never from the
 * name text), the name is what the OS names it, and nothing of the target is opened or read, so a
 * pipe keeps its bytes and a file keeps its offset. Names are the target's own text, byte for byte;
 * a consumer escapes them. A name the OS refused or could not give is a closed cause on the row.
 *
 * Each process ends in exactly one ProcessOutcome. Rows exist only for `complete` and the five
 * partial values; refused, exited, changed_during_read, leader_exited and unreadable give none. The
 * first of descriptor cap, list cap, time budget or enumeration error to occur is the outcome;
 * `partial_name_cap` (a name that filled the name buffer: the row is kept, its name `oversized`) is
 * reported only when none of them occurred. The errno of the first failing call is kept.
 *
 * One identity check: rows of a process are returned only when ONE closing identity read, taken
 * after the last descriptor was described, shows the same live process as the opening read.
 *   Linux: both /proc/<pid>/stat reads, through the one held directory descriptor, parse, show the
 *     same start ticks, and neither shows state Z or X or the exiting flag.
 *   macOS: both proc_pid_rusage reads answer, show the same start stamp, and neither carries an exit
 *     stamp (rusage answers for an exited process its parent has not reaped, so an answer alone is
 *     not proof of life).
 *   Windows (open_descriptors_win.hpp; a descriptor there is a File handle, described through a
 *     duplicate with no access): the creation time of the process snapshot and of both samples of
 *     the opened process is one, and neither sample carries an exit time.
 * Rows that pass are a snapshot. Limits of that snapshot: an execve between the reads is not seen
 * (the rows can mix descriptors from before and after it); a descriptor that closes and is reused
 * between its two Linux reads can pair one path's name with another object's kind; a socket join is
 * keyed on a 32-bit inode and a false join needs that counter to wrap inside one call; on a network
 * filesystem the link count is a cached value, so `link_state` can be stale or `unknown`.
 *
 * Linux names a socket's endpoints from the agent's own /proc/<pid>/net tables, read once before
 * any process is walked. A socket those four tables do not hold is `not_in_tables`: a UNIX-domain,
 * netlink or other non-IP socket, a socket of another network namespace, a socket opened after the
 * tables were read, or one a concurrent change hid from that read. It is not proof that the socket
 * is not an IP socket. A table that is unreadable or past its cap makes the sockets it would have
 * named `unavailable`. A /proc mounted with hidepid=2 or above, read
 * without CAP_SYS_PTRACE, gives a shorter list of every process with nothing refused: that cannot
 * be flagged. A named pid that /proc answers "no such file" for is `exited` only where its mount
 * options show every process (proc_visibility.hpp), else `unreadable`.
 *
 * This header is the umbrella: the row model is open_descriptors_model.hpp, the assemblers are
 * open_descriptors_linux.hpp and open_descriptors_macos.hpp, and the list over an enumeration is here.
 */

#include <open_descriptors_linux.hpp>
#include <open_descriptors_macos.hpp>
#include <open_descriptors_model.hpp>
#include <process_detail.hpp>

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <utility>
#include <vector>

namespace yuzu::shared {

// ── the list ────────────────────────────────────────────────────────────────

/// The endpoints a joined row or a `pid_endpoints` entry names, in first-use order, with those
/// indices rewritten to match: a listing for one pid carries that pid's endpoints, not the whole
/// host's tables. One path on every OS.
inline std::vector<SocketEndpoint> compact_endpoints(std::vector<ProcessDescriptors>& processes,
                                                     std::vector<SocketEndpoint> all) {
    constexpr std::uint32_t kUnused = UINT32_MAX;
    std::vector<std::uint32_t> remap(all.size(), kUnused);
    std::vector<SocketEndpoint> kept;
    const auto take = [&](std::uint32_t& index) {
        if (index >= all.size())
            return;
        if (remap[index] == kUnused) {
            remap[index] = static_cast<std::uint32_t>(kept.size());
            kept.push_back(std::move(all[index]));
        }
        index = remap[index];
    };
    for (auto& process : processes) {
        for (auto& row : process.rows)
            if (row.endpoint_state == EndpointState::joined)
                take(row.endpoint_index);
        for (auto& index : process.pid_endpoints)
            take(index);
    }
    return kept;
}

/// The list over an enumeration: `describe` builds one process. A failed enumeration, or one that
/// holds no pid, answers `failed` with no processes. The list stops early, keeping what it has, when
/// a process that keeps its rows reports on the budget that the time budget is spent or the list's
/// row or name-byte cap is full (`DescriptorBudget::stopped`), whatever outcome that process
/// reports; the processes not reached are counted in `not_read`.
inline OpenDescriptorList assemble_descriptor_list(
    const PidEnumeration& pids, EndpointJoin join, DescriptorBudget budget,
    const std::function<ProcessDescriptors(std::uint32_t pid, DescriptorBudget&, EndpointJoin&)>&
        describe) {
    OpenDescriptorList out;
    // A real listing holds the caller: an enumeration with no pid is not one.
    if (pids.error != 0 || pids.pids.empty()) {
        out.list_error = pids.error != 0 ? pids.error : EIO;
        return out;
    }
    out.outcome = pids.more ? ListOutcome::cut_process_cap : ListOutcome::listed;
    out.processes.reserve(pids.pids.size());
    for (std::size_t i = 0; i < pids.pids.size(); ++i) {
        if (time_spent(budget)) {
            out.outcome = ListOutcome::cut_time_budget;
            out.not_read = pids.pids.size() - i;
            break;
        }
        ProcessDescriptors process = describe(pids.pids[i], budget, join);
        out.refused += process.refused;
        out.processes.push_back(std::move(process));
        if (budget.stopped != ListOutcome::listed) {
            out.outcome = budget.stopped;
            out.not_read = pids.pids.size() - i - 1;
            break;
        }
    }
    out.endpoint_tables_complete = join.tables_complete;
    out.endpoints = compact_endpoints(out.processes, std::move(join.endpoints));
    return out;
}

} // namespace yuzu::shared
