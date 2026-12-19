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
 */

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

// ── the row model ───────────────────────────────────────────────────────────

inline constexpr std::size_t kMaxDescriptorsPerProcess = 65536;
inline constexpr std::size_t kMaxDescriptorRows = 262144;                  ///< over the whole list
inline constexpr std::size_t kMaxDescriptorNameBytes = std::size_t{32} << 20; ///< over the whole list
inline constexpr std::size_t kDescriptorNameCap = 4096;                    ///< one name
inline constexpr std::size_t kProcNetTableCap = std::size_t{8} << 20;      ///< one /proc/net table
inline constexpr std::size_t kMountInfoCap = std::size_t{1} << 20;         ///< this process's mount table

enum class DescriptorKind : std::uint8_t { file, directory, pipe, socket, device, other };

/// Whether the object still has a name in the filesystem.
enum class LinkState : std::uint8_t { linked, unlinked, unknown };

/// What a socket's endpoint answer is: `none` for a descriptor that is not a socket. `not_ip` is
/// the OS's own word that the socket is not an IPv4 or IPv6 TCP or UDP one (macOS). `not_in_tables`
/// is Linux's answer for a socket in none of the four tables read once at the start of the call: a
/// UNIX-domain, netlink or other non-IP socket, a socket in another network namespace, a socket
/// opened after the tables were read, or one a concurrent table change hid from that read; not
/// proof that it is not an IP socket. On Windows it says the process owns no endpoint in the four
/// owner-pid tables. `unavailable`: the answer could not be read. `pid_only` (Windows, which gives
/// no socket identity): the socket's process has endpoints, listed in its `pid_endpoints`, and
/// which of them is this socket's is not known.
enum class EndpointState : std::uint8_t {
    none,
    joined,
    not_ip,
    not_in_tables,
    unavailable,
    pid_only
};

struct SocketEndpoint {
    std::string proto; ///< "tcp" | "tcp6" | "udp" | "udp6"
    std::string local_addr;
    std::uint16_t local_port{0};
    std::string remote_addr;
    std::uint16_t remote_port{0};
    std::string state; ///< TCP state name; empty for UDP
};

struct OpenDescriptor {
    std::uint64_t number{0}; ///< the descriptor number
    DescriptorKind kind{DescriptorKind::other};
    Field<std::string> name; ///< the target's text byte for byte; empty is a value (a pipe)
    std::uint64_t object_id{0}; ///< inode (Linux, macOS vnode), pipe handle or socket id
    LinkState link_state{LinkState::unknown};
    EndpointState endpoint_state{EndpointState::none};
    std::uint32_t endpoint_index{0}; ///< into OpenDescriptorList::endpoints when joined
};

enum class ProcessOutcome : std::uint8_t {
    complete,
    partial_descriptor_cap,
    partial_list_cap,
    partial_time_budget,
    partial_enumeration_error,
    partial_name_cap,
    refused,
    exited,
    changed_during_read,
    leader_exited,
    unreadable
};

constexpr bool outcome_has_rows(ProcessOutcome outcome) {
    return outcome <= ProcessOutcome::partial_name_cap;
}

struct ProcessDescriptors {
    std::uint32_t pid{0};
    std::uint64_t start_token{0}; ///< identity: start ticks, start stamp or creation time, by OS
    ProcessOutcome outcome{ProcessOutcome::unreadable};
    int error{0};                 ///< first failing call's errno (Windows: Win32 code), 0 if none
    std::size_t vanished{0};      ///< descriptors that closed or changed under the read: no row
    std::size_t refused{0};       ///< reads the OS refused
    std::vector<OpenDescriptor> rows;
    /// Into OpenDescriptorList::endpoints: what the OS attributes to the pid and not to one handle
    /// (Windows; empty elsewhere).
    std::vector<std::uint32_t> pid_endpoints;
    /// Rows of handles that were not described: the describe did not answer in time, the handle
    /// matched a probe that is still stuck or is a duplicate a probe holds, or no probe thread was
    /// available (Windows).
    std::size_t stalled{0};
};

enum class ListOutcome : std::uint8_t {
    listed,
    cut_process_cap, ///< more processes than kMaxProcessDetailRows
    cut_list_cap,    ///< the row or name-byte cap of the list stopped it
    cut_time_budget, ///< the time budget stopped it
    failed,          ///< the process enumeration failed or held no process
    unsupported      ///< this OS has no leg
};

struct OpenDescriptorList {
    ListOutcome outcome{ListOutcome::failed};
    int list_error{0};
    std::size_t not_read{0}; ///< processes never reached because the list stopped early
    std::size_t refused{0};
    bool endpoint_tables_complete{true};
    std::vector<SocketEndpoint> endpoints;
    std::vector<ProcessDescriptors> processes;
};

/// What is left of the list's budgets, shared by every process of one call.
struct DescriptorBudget {
    std::size_t per_process{kMaxDescriptorsPerProcess};
    std::size_t rows_left{kMaxDescriptorRows};
    std::size_t name_bytes_left{kMaxDescriptorNameBytes};
    /// Checked before each process and every 64 descriptors (Windows: before every handle).
    std::function<bool()> out_of_time;
    /// The limit of the whole list that stopped a process, whatever else cut that process first:
    /// `cut_list_cap` or `cut_time_budget`. `listed` while none has. The list reads it, so a process
    /// cut by its own cap or an error still ends the list when the list's cap or time is spent.
    ListOutcome stopped{ListOutcome::listed};
};

inline bool time_spent(const DescriptorBudget& budget) {
    return budget.out_of_time && budget.out_of_time();
}

/// True once three quarters of `deadline`, counted from `started`, have elapsed: the point after
/// which the reader takes no new process or descriptor, so the partial answer returns inside the
/// caller's wait instead of being thrown away as TimedOut. Written as `elapsed >= deadline -
/// deadline / 4`, so it multiplies nothing and no deadline overflows it.
[[nodiscard]] constexpr bool time_budget_spent(std::chrono::steady_clock::time_point started,
                                               std::chrono::milliseconds deadline,
                                               std::chrono::steady_clock::time_point now) noexcept {
    return std::chrono::duration_cast<std::chrono::milliseconds>(now - started) >=
           deadline - deadline / 4;
}

/// The endpoints of sockets, and which socket each belongs to. Rows point into `endpoints`, so a
/// socket held by parent and child gives each its own row on the same endpoint.
struct EndpointJoin {
    std::vector<SocketEndpoint> endpoints;
    std::unordered_map<std::uint64_t, std::uint32_t> index_of; ///< socket identity -> endpoint
    bool tables_complete{true}; ///< false: a socket missing from `index_of` is unavailable

    std::uint32_t intern(std::uint64_t id, SocketEndpoint endpoint) {
        const auto [it, added] =
            index_of.try_emplace(id, static_cast<std::uint32_t>(endpoints.size()));
        if (added)
            endpoints.push_back(std::move(endpoint));
        return it->second;
    }

    /// Takes out the endpoints added after the join held `mark` of them, and their sockets: a
    /// process or row that returns nothing leaves no endpoint behind that no row names.
    void truncate(std::size_t mark) {
        if (endpoints.size() <= mark)
            return;
        std::erase_if(index_of, [mark](const auto& entry) { return entry.second >= mark; });
        endpoints.erase(endpoints.begin() + static_cast<std::ptrdiff_t>(mark), endpoints.end());
    }
};

namespace detail {

inline constexpr std::uint32_t kModeTypeMask = 0170000, kModeFile = 0100000, kModeDir = 0040000,
                               kModeFifo = 0010000, kModeSocket = 0140000, kModeChar = 0020000,
                               kModeBlock = 0060000;

/// The first failing call's errno and one counted refusal for it; a read that failed without an
/// errno of its own (oversized, a link) is EIO.
struct ErrorLog {
    int first{0};
    ProcAccessTally tally;
    void note(int err) {
        if (first == 0)
            first = err != 0 ? err : EIO;
        tally.note(err);
    }
};

/// How a call that failed for `err` ends a process after its identity was established: the
/// process went away, the OS refused, or anything else.
constexpr ProcessOutcome outcome_after_open(FieldCause cause) {
    return cause == FieldCause::exited              ? ProcessOutcome::changed_during_read
           : cause == FieldCause::permission_denied ? ProcessOutcome::refused
                                                    : ProcessOutcome::unreadable;
}

/// A process that reaches a limit of the whole list (its row or name-byte cap, the time budget)
/// records it on the budget, even when an earlier cut of its own is the outcome it reports.
inline void note_list_stop(DescriptorBudget& budget, ProcessOutcome cut) {
    if (cut == ProcessOutcome::partial_list_cap)
        budget.stopped = ListOutcome::cut_list_cap;
    else if (cut == ProcessOutcome::partial_time_budget)
        budget.stopped = ListOutcome::cut_time_budget;
}

/// The one place a row's budget is taken, and given back when its process returns no rows.
struct RowAccount {
    DescriptorBudget& budget;
    std::size_t rows{0};
    std::size_t name_bytes{0};
    bool name_cap{false};

    /// False when the list's row or name-byte cap is full.
    bool take(const OpenDescriptor& row) {
        const std::size_t bytes = row.name ? row.name->size() : 0;
        if (budget.rows_left == 0 || bytes > budget.name_bytes_left)
            return false;
        --budget.rows_left;
        budget.name_bytes_left -= bytes;
        ++rows;
        name_bytes += bytes;
        return true;
    }
    /// A process that returns no rows leaves the budget as it found it, a stop included.
    void give_back() {
        budget.rows_left += rows;
        budget.name_bytes_left += name_bytes;
        rows = 0;
        name_bytes = 0;
        budget.stopped = ListOutcome::listed;
    }
};

} // namespace detail

constexpr DescriptorKind kind_of_mode(std::uint32_t mode) {
    switch (mode & detail::kModeTypeMask) {
    case detail::kModeFile:
        return DescriptorKind::file;
    case detail::kModeDir:
        return DescriptorKind::directory;
    case detail::kModeFifo:
        return DescriptorKind::pipe;
    case detail::kModeSocket:
        return DescriptorKind::socket;
    case detail::kModeChar:
    case detail::kModeBlock:
        return DescriptorKind::device;
    default:
        return DescriptorKind::other;
    }
}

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
        return std::move(out);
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

    const LinuxFdList list = source.list_fds(budget.per_process);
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
        const LinuxFdLink link = source.readlink(fd);
        if (link.err != 0) {
            if (linux_errno_cause(link.err) == FieldCause::exited) {
                ++out.vanished;
            } else {
                errors.note(link.err);
                note_cut(partial_enumeration_error);
            }
            continue;
        }
        const LinuxFdStat st = source.stat(fd);
        if (st.err != 0 || (st.mask & (kStatxType | kStatxIno)) != (kStatxType | kStatxIno)) {
            if (st.err != 0 && linux_errno_cause(st.err) == FieldCause::exited) {
                ++out.vanished;
            } else { // a failed call, or an answer without the type or the inode
                errors.note(st.err != 0 ? st.err : EIO);
                note_cut(partial_enumeration_error);
            }
            continue;
        }

        OpenDescriptor row;
        row.number = fd;
        row.kind = kind_of_mode(st.mode);
        row.object_id = st.ino;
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
    // No descriptor at all while the process holds memory reads the same as an exec by another
    // thread, so it is not a proven empty table. A zombie or a kernel thread holds no memory.
    if (list.fds.empty() && cut == complete && opening->rss_pages != std::int64_t{0})
        return finish(changed_during_read);
    return finish(cut != complete ? cut : account.name_cap ? partial_name_cap : complete);
}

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
