#pragma once

/**
 * open_descriptors_linux.hpp -- one Linux process's descriptors over an injected /proc source, and the
 * read of the agent's own /proc/net tables into the socket endpoint join. open_descriptors.hpp includes
 * it. Portable: the source is fed by fixtures on every host, and only the /proc/net join is POSIX-only.
 */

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

// ── Linux ───────────────────────────────────────────────────────────────────

/// The statx field bits this reader uses, equal to the SDK's STATX_TYPE, STATX_NLINK and STATX_INO
/// (the core TU asserts it). A field is used only when its bit is set in the answer's mask.
inline constexpr std::uint32_t kStatxType = 0x1, kStatxNlink = 0x4, kStatxIno = 0x100;

/// A plain mirror of the statx answer. `err` is that call's errno, 0 when it answered.
struct LinuxFdStat {
    int err{0};
    std::uint32_t mask{0};
    std::uint16_t mode{0};
    std::uint64_t ino{0};
    std::uint64_t dev{0}; ///< st_dev of the object
    std::uint32_t nlink{0};
};

/// The text of one descriptor's link. `full` means the answer filled the buffer.
struct LinuxFdLink {
    int err{0};
    bool full{false};
    std::string target{};
};

/// The descriptor numbers under /proc/<pid>/fd, at most the cap asked for. `err` with no
/// `enumeration_error` is the failure to open the directory.
struct LinuxFdList {
    int err{0};
    bool enumeration_error{false};
    bool capped{false};
    std::vector<std::uint32_t> fds{};
};

struct LinuxFdSource {
    std::function<RawRead(const char* name, std::size_t cap)> read; ///< a file of /proc/<pid>
    std::function<LinuxFdList(std::size_t cap)> list_fds;
    std::function<LinuxFdLink(std::uint32_t fd)> readlink;
    std::function<LinuxFdStat(std::uint32_t fd)> stat;
};

namespace detail {

/// `socket:[N]` or `pipe:[N]` and nothing else: the text the kernel gives a socket or a pipe.
inline std::optional<std::pair<DescriptorKind, std::uint64_t>> kernel_named(std::string_view text) {
    DescriptorKind kind = DescriptorKind::socket;
    if (text.starts_with("socket:["))
        text.remove_prefix(8);
    else if (text.starts_with("pipe:[")) {
        kind = DescriptorKind::pipe;
        text.remove_prefix(6);
    } else
        return std::nullopt;
    if (!text.ends_with(']'))
        return std::nullopt;
    text.remove_suffix(1);
    const auto number = proc_perf::detail::parse_number<std::uint64_t>(text);
    if (!number)
        return std::nullopt;
    return std::pair{kind, *number};
}

/// A leader that is zombie or dead, or has started to exit.
inline bool leaving(const proc_perf::LinuxPidStat& stat) {
    return stat.state == 'Z' || stat.state == 'X' || stat.state == 'x' ||
           (stat.flags && (*stat.flags & kPfExitingFlag) != 0);
}

inline int errno_of(const RawRead& read) {
    return read.error == RawRead::Err::io && read.err != 0 ? read.err : EIO;
}

/// How many more times a source call is made after it answers EINTR (a signal landed in it: the
/// call has said nothing about the descriptor). The call after the last one that still answers
/// EINTR is the ordinary errno path.
inline constexpr int kInterruptedReadRetries = 3;
static_assert(kInterruptedReadRetries > 0);

/// Makes `call` (a source call whose answer carries `err`) and, while it answers EINTR, up to
/// kInterruptedReadRetries more times.
template <typename Call>
auto retry_interrupted(Call&& call) {
    auto answer = call();
    for (int retries = 0; answer.err == EINTR && retries < kInterruptedReadRetries; ++retries)
        answer = call();
    return answer;
}

} // namespace detail

/// A pid whose /proc/<pid> directory could not be opened. "No such file" is the answer for a pid
/// that does not exist and for one that /proc hides from this account (hidepid=2 or above), so the
/// pid is `exited` only where /proc is known to show every process; where it hides them, or its
/// mount options could not be read, the pid is `unreadable` and the errno stays. A pid the full
/// enumeration listed was shown to the agent: that path passes `visible`.
inline ProcessDescriptors settle_unopened_pid(std::uint32_t pid, int err,
                                              ProcVisibility visibility) {
    ProcessDescriptors out;
    out.pid = pid;
    out.error = err != 0 ? err : EIO;
    switch (linux_errno_cause(out.error)) {
    case FieldCause::exited:
        out.outcome = visibility == ProcVisibility::visible ? ProcessOutcome::exited
                                                            : ProcessOutcome::unreadable;
        break;
    case FieldCause::permission_denied:
        out.outcome = ProcessOutcome::refused;
        out.refused = 1;
        break;
    default:
        out.outcome = ProcessOutcome::unreadable;
    }
    return out;
}

/// One process through an open /proc/<pid>. The descriptors are described between two stat reads
/// and the rows are returned only when the closing read shows the same live process.
inline ProcessDescriptors assemble_linux_descriptors(std::uint32_t pid, const LinuxFdSource& source,
                                                     DescriptorBudget& budget,
                                                     const EndpointJoin& join) {
    using enum ProcessOutcome;
    ProcessDescriptors out;
    out.pid = pid;
    detail::ErrorLog errors;
    detail::RowAccount account{budget};
    const auto finish = [&](ProcessOutcome outcome) {
        out.outcome = outcome;
        out.error = errors.first;
        out.refused = errors.tally.refused;
        if (!outcome_has_rows(outcome)) {
            account.give_back();
            out.rows.clear();
        }
        return std::move(out); // `out` is a by-reference capture: a plain return would copy the rows
    };

    const RawRead first = source.read("stat", kStatCap);
    if (first.error != RawRead::Err::none) {
        errors.note(detail::errno_of(first));
        const FieldCause cause = cause_of(first);
        return finish(cause == FieldCause::exited              ? exited
                      : cause == FieldCause::permission_denied ? refused
                                                               : unreadable);
    }
    const auto opening = proc_perf::parse_linux_pid_stat_fields(first.data);
    const auto started = parse_stat_start_ticks(first.data);
    if (!opening || !started) {
        errors.note(EIO);
        return finish(unreadable);
    }
    out.start_token = *started;
    if (detail::leaving(*opening))
        return finish(opening->num_threads.value_or(0) > 1 ? leader_exited : exited);

    const LinuxFdList list =
        detail::retry_interrupted([&] { return source.list_fds(budget.per_process); });
    if (list.err != 0 && !list.enumeration_error) { // /proc/<pid>/fd would not open
        errors.note(list.err);
        return finish(detail::outcome_after_open(linux_errno_cause(list.err)));
    }
    ProcessOutcome cut = complete; // the first of a cap, the budget or an error
    const auto note_cut = [&cut, &budget](ProcessOutcome outcome) {
        if (cut == complete)
            cut = outcome;
        detail::note_list_stop(budget, outcome);
    };
    if (list.enumeration_error) {
        errors.note(list.err);
        note_cut(partial_enumeration_error);
    }
    if (list.capped)
        note_cut(partial_descriptor_cap);

    for (std::size_t i = 0; i < list.fds.size(); ++i) {
        if (i != 0 && i % 64 == 0 && time_spent(budget)) {
            note_cut(partial_time_budget);
            break;
        }
        if (budget.rows_left == 0) {
            note_cut(partial_list_cap);
            break;
        }
        const std::uint32_t fd = list.fds[i];
        const LinuxFdLink link = detail::retry_interrupted([&] { return source.readlink(fd); });
        if (link.err != 0) {
            if (linux_errno_cause(link.err) == FieldCause::exited) {
                ++out.vanished;
            } else {
                errors.note(link.err);
                note_cut(partial_enumeration_error);
                ++out.unlisted;
            }
            continue;
        }
        const LinuxFdStat st = detail::retry_interrupted([&] { return source.stat(fd); });
        if (st.err != 0 || (st.mask & (kStatxType | kStatxIno)) != (kStatxType | kStatxIno)) {
            if (st.err != 0 && linux_errno_cause(st.err) == FieldCause::exited) {
                ++out.vanished;
            } else { // a failed call, or an answer without the type or the inode
                errors.note(st.err != 0 ? st.err : EIO);
                note_cut(partial_enumeration_error);
                ++out.unlisted;
            }
            continue;
        }

        OpenDescriptor row;
        row.number = fd;
        row.kind = kind_of_mode(st.mode);
        row.object_id = st.ino;
        row.object_dev = st.dev;
        // The name and the kind are two calls: a kernel-named object must agree with its stat.
        if (const auto named = detail::kernel_named(link.target);
            named && (named->first != row.kind || named->second != st.ino)) {
            ++out.vanished;
            continue;
        }
        if ((st.mask & kStatxNlink) != 0)
            row.link_state = st.nlink == 0 ? LinkState::unlinked : LinkState::linked;
        if (link.full) {
            row.name = std::unexpected(FieldCause::oversized);
            account.name_cap = true;
        } else {
            row.name = link.target;
        }
        if (row.kind == DescriptorKind::socket) {
            const auto joined = join.index_of.find(st.ino);
            if (joined != join.index_of.end()) {
                row.endpoint_state = EndpointState::joined;
                row.endpoint_index = joined->second;
            } else {
                row.endpoint_state = join.tables_complete ? EndpointState::not_in_tables
                                                          : EndpointState::unavailable;
            }
        }
        if (!account.take(row)) {
            note_cut(partial_list_cap);
            break;
        }
        out.rows.push_back(std::move(row));
    }

    const RawRead last = source.read("stat", kStatCap);
    if (last.error != RawRead::Err::none) {
        errors.note(detail::errno_of(last));
        return finish(detail::outcome_after_open(cause_of(last)));
    }
    const auto closing = proc_perf::parse_linux_pid_stat_fields(last.data);
    const auto ended = parse_stat_start_ticks(last.data);
    if (!closing || !ended) {
        errors.note(EIO);
        return finish(unreadable);
    }
    if (!same_process(started, ended))
        return finish(changed_during_read);
    if (detail::leaving(*closing))
        return finish(closing->num_threads.value_or(0) > 1 ? leader_exited : changed_during_read);
    // An empty list is a proven empty table when the process held no memory at the opening read (a
    // kernel thread) or still holds some at the closing read: a daemon that closed every descriptor
    // keeps its memory. An exit releases the memory before the descriptors, so memory held at the
    // opening read and gone, or unreadable, at the closing read is a process caught leaving.
    if (list.fds.empty() && cut == complete && opening->rss_pages != std::int64_t{0} &&
        !(closing->rss_pages && *closing->rss_pages != 0))
        return finish(changed_during_read);
    return finish(cut != complete ? cut : account.name_cap ? partial_name_cap : complete);
}

#if !defined(_WIN32)

/// The agent's own /proc/<pid>/net tables as one join, by socket inode. `read` returns one table
/// read, bounded by the cap given. A table that is unreadable or past its cap, or that holds a line
/// that is not a line of the table, makes the join incomplete: the sockets it holds are then
/// `unavailable` rather than `not_in_tables`. An IPv6 table that does not exist is an IPv6-less
/// host, not a failed read. A line with inode 0 (a TIME_WAIT or SYN_RECV entry) belongs to no
/// descriptor.
inline EndpointJoin read_endpoint_join(
    const std::function<RawRead(const char* table, std::size_t cap)>& read) {
    struct Table {
        const char* name;
        bool tcp, ipv6;
    };
    EndpointJoin join;
    for (const Table& table : {Table{"tcp", true, false}, Table{"tcp6", true, true},
                               Table{"udp", false, false}, Table{"udp6", false, true}}) {
        const RawRead file = read(table.name, kProcNetTableCap);
        if (file.error != RawRead::Err::none) {
            if (!(table.ipv6 && file.error == RawRead::Err::io && file.err == ENOENT))
                join.tables_complete = false;
            continue;
        }
        std::string_view text = file.data;
        bool header = true;
        for (auto nl = text.find('\n'); nl != std::string_view::npos; nl = text.find('\n')) {
            const std::string_view line = text.substr(0, nl);
            text.remove_prefix(nl + 1);
            if (header) { // the column names
                header = false;
                continue;
            }
            const auto entry = proc_net::parse_proc_net_line(line, table.tcp, table.ipv6);
            if (!entry) {
                join.tables_complete = false;
                continue;
            }
            if (entry->inode == 0)
                continue;
            join.intern(entry->inode,
                        SocketEndpoint{std::string{table.name}, entry->local_addr,
                                       entry->local_port, entry->remote_addr, entry->remote_port,
                                       std::string{entry->state}});
        }
        if (!text.empty() || header) // a last line with no newline, or no header at all
            join.tables_complete = false;
    }
    return join;
}

#endif // !defined(_WIN32)

} // namespace yuzu::shared
