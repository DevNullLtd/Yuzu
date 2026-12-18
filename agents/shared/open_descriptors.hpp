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
 * This header is the umbrella: the row model is open_descriptors_model.hpp and the Linux assembler is
 * open_descriptors_linux.hpp; the macOS assembler and the list over an enumeration are here.
 */

#include <open_descriptors_linux.hpp>
#include <open_descriptors_model.hpp>

#include <process_detail.hpp>
#include <proc_access.hpp>
#include <proc_perf.hpp>
#include <proc_stat.hpp>
#include <proc_visibility.hpp>

#if !defined(_WIN32)
#include <proc_net_sockets.hpp>
#endif

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace yuzu::shared {

// ── macOS ───────────────────────────────────────────────────────────────────
// Plain mirrors of the libproc records. `err` is the errno of that one call, 0 when it answered.

/// proc_pid_rusage: the start stamp, and the exit stamp, which is non-zero for a process that has
/// exited and whose parent has not yet reaped it.
struct MacLife {
    int err{0};
    std::uint64_t start_abstime{0};
    std::uint64_t exit_abstime{0};
};

inline constexpr std::uint32_t kMacFdVnode = 1, kMacFdSocket = 2, kMacFdPipe = 6;

struct MacFdEntry {
    std::uint32_t fd{0};
    std::uint32_t type{0}; ///< PROX_FDTYPE_*
};

/// One PROC_PIDLISTFDS call into a buffer of the capacity asked for. 0 entries with `err` 0 is an
/// empty table.
struct MacFdListing {
    int err{0};
    std::vector<MacFdEntry> entries;
};

struct MacVnodeFd {
    int err{0};
    std::uint32_t mode{0};
    std::uint32_t nlink{0};
    std::uint64_t ino{0};
    bool path_full{false}; ///< the path buffer filled
    std::string path;
};

struct MacPipeFd {
    int err{0};
    std::uint64_t handle{0};
};

struct MacSocketFd {
    int err{0};
    std::uint64_t id{0};
    bool ip{false}; ///< an IPv4 or IPv6 TCP or UDP socket: `endpoint` is its endpoints
    SocketEndpoint endpoint{};
};

struct MacFdSource {
    std::function<MacLife(std::uint32_t pid)> rusage;
    std::function<MacFdListing(std::uint32_t pid, std::size_t capacity)> list_fds;
    std::function<MacVnodeFd(std::uint32_t pid, std::uint32_t fd)> vnode;
    std::function<MacPipeFd(std::uint32_t pid, std::uint32_t fd)> pipe;
    std::function<MacSocketFd(std::uint32_t pid, std::uint32_t fd)> socket;
};

namespace detail {

constexpr std::string_view mac_fd_label(std::uint32_t type) {
    switch (type) {
    case 0:
        return "atalk";
    case 3:
        return "pshm";
    case 4:
        return "psem";
    case 5:
        return "kqueue";
    case 7:
        return "fsevents";
    case 9:
        return "netpolicy";
    case 10:
        return "channel";
    case 11:
        return "nexus";
    default:
        return "other";
    }
}

} // namespace detail

/// One process through libproc, every read between two rusage calls.
inline ProcessDescriptors assemble_macos_descriptors(std::uint32_t pid, const MacFdSource& source,
                                                     DescriptorBudget& budget, EndpointJoin& join) {
    using enum ProcessOutcome;
    ProcessDescriptors out;
    out.pid = pid;
    detail::ErrorLog errors;
    detail::RowAccount account{budget};
    const std::size_t endpoints_before = join.endpoints.size();
    const auto finish = [&](ProcessOutcome outcome) {
        out.outcome = outcome;
        out.error = errors.first;
        out.refused = errors.tally.refused;
        if (!outcome_has_rows(outcome)) {
            account.give_back();
            join.truncate(endpoints_before); // the endpoints of rows that are not returned
            out.rows.clear();
        }
        return std::move(out);
    };
    // ESRCH is the only "gone" (ENOENT is a failed read, not a gone process).
    const auto after_failure = [&](int err, ProcessOutcome gone) {
        errors.note(err);
        const FieldCause cause = classify_macos_errno(err);
        return finish(cause == FieldCause::exited              ? gone
                      : cause == FieldCause::permission_denied ? refused
                                                               : unreadable);
    };

    const MacLife first = source.rusage(pid);
    if (first.err != 0)
        return after_failure(first.err, exited);
    out.start_token = first.start_abstime;
    if (first.exit_abstime != 0) // exited, not yet reaped: no descriptor list is asked for
        return finish(exited);

    const MacFdListing list = source.list_fds(pid, budget.per_process + 1);
    if (list.err != 0)
        return after_failure(list.err, changed_during_read);
    ProcessOutcome cut = complete;
    const auto note_cut = [&cut, &budget](ProcessOutcome outcome) {
        if (cut == complete)
            cut = outcome;
        detail::note_list_stop(budget, outcome);
    };
    // A full buffer is the cap: the entry past it is the proof that more exist.
    const std::size_t count = std::min(list.entries.size(), budget.per_process);
    if (list.entries.size() > budget.per_process)
        note_cut(partial_descriptor_cap);

    bool gone = false;
    for (std::size_t i = 0; i < count && !gone; ++i) {
        if (i != 0 && i % 64 == 0 && time_spent(budget)) {
            note_cut(partial_time_budget);
            break;
        }
        if (budget.rows_left == 0) {
            note_cut(partial_list_cap);
            break;
        }
        const MacFdEntry entry = list.entries[i];
        const std::size_t endpoints_mark = join.endpoints.size();
        OpenDescriptor row;
        row.number = entry.fd;
        int err = 0;
        switch (entry.type) {
        case kMacFdVnode: {
            const MacVnodeFd v = source.vnode(pid, entry.fd);
            err = v.err;
            if (err != 0)
                break;
            row.kind = kind_of_mode(v.mode);
            row.object_id = v.ino;
            row.link_state = v.nlink == 0 ? LinkState::unlinked : LinkState::linked;
            if (v.path_full) {
                row.name = std::unexpected(FieldCause::oversized);
                account.name_cap = true;
            } else if (v.path.empty()) {
                row.name = std::unexpected(FieldCause::unreadable);
            } else {
                row.name = v.path;
            }
            break;
        }
        case kMacFdPipe: {
            const MacPipeFd p = source.pipe(pid, entry.fd);
            err = p.err;
            row.kind = DescriptorKind::pipe;
            row.object_id = p.handle;
            row.name = std::string{}; // a pipe has no name: empty by proof, not unread
            break;
        }
        case kMacFdSocket: {
            const MacSocketFd s = source.socket(pid, entry.fd);
            err = s.err;
            row.kind = DescriptorKind::socket;
            row.object_id = s.id;
            row.name = std::string{};
            if (err != 0)
                break;
            if (s.ip) {
                row.endpoint_state = EndpointState::joined;
                row.endpoint_index = join.intern(s.id, s.endpoint);
            } else {
                row.endpoint_state = EndpointState::not_ip;
            }
            break;
        }
        default:
            row.name = std::string{detail::mac_fd_label(entry.type)};
            break;
        }
        if (err != 0) {
            const FieldCause cause = classify_macos_errno(err);
            if (err == EBADF || err == ENOTSUP) { // the descriptor closed or changed under the read
                ++out.vanished;
                continue;
            }
            if (cause == FieldCause::exited) { // ESRCH ends the walk
                errors.note(err);
                gone = true;
                continue;
            }
            // Any other cause is that one name's: the row is kept, with the cause as its name.
            errors.note(err);
            row.name = std::unexpected(cause);
            if (row.kind == DescriptorKind::socket)
                row.endpoint_state = EndpointState::unavailable;
        }
        if (!account.take(row)) {
            join.truncate(endpoints_mark); // this row is not returned: nor is its endpoint
            note_cut(partial_list_cap);
            break;
        }
        out.rows.push_back(std::move(row));
    }
    if (gone)
        return finish(changed_during_read);

    const MacLife last = source.rusage(pid);
    if (last.err != 0)
        return after_failure(last.err, changed_during_read);
    if (last.start_abstime != first.start_abstime || last.exit_abstime != 0)
        return finish(changed_during_read);
    return finish(cut != complete ? cut : account.name_cap ? partial_name_cap : complete);
}

// ── the list ────────────────────────────────────────────────────────────────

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
    out.endpoints = std::move(join.endpoints);
    return out;
}

} // namespace yuzu::shared
