#pragma once

/**
 * open_descriptors_macos.hpp -- one macOS process's descriptors over plain mirrors of the libproc
 * answers. open_descriptors.hpp includes it. Portable: the source is fed by fixtures on every host.
 */

#include <open_descriptors_model.hpp>
#include <process_detail.hpp>

#include <algorithm>
#include <array>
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
    std::array<std::uint8_t, 16> image_uuid{}; ///< of the image the process runs; an exec changes it
};

/// Whether a number is one libproc can be asked about: its calls take a signed `int` pid, so a larger
/// number names no process and is never passed to them.
[[nodiscard]] constexpr bool mac_pid_in_range(std::uint32_t pid) noexcept {
    return pid <= 0x7fffffffu;
}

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

/// A device number as fstat reports it: macOS dev_t is a signed 32-bit value, widened with its sign.
/// The listing and the hash both name a device through this, so one object reads as one object.
[[nodiscard]] constexpr std::uint64_t mac_device_identity(std::uint32_t raw) noexcept {
    return static_cast<std::uint64_t>(static_cast<std::int64_t>(static_cast<std::int32_t>(raw)));
}

struct MacVnodeFd {
    int err{0};
    std::uint32_t mode{0};
    std::uint32_t nlink{0};
    std::uint64_t ino{0};
    std::uint64_t dev{0};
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
        return std::move(out); // `out` is a by-reference capture: a plain return would copy the rows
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
            row.object_dev = v.dev;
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
            // A refusal is counted as one; any other failed read leaves the descriptor unread, so the
            // process is not complete (a kind or digest filter cannot rule the row out).
            if (cause != FieldCause::permission_denied)
                note_cut(partial_enumeration_error);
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

} // namespace yuzu::shared
