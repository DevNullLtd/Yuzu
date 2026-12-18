#pragma once

/**
 * open_descriptors_model.hpp -- the portable row model of the open descriptor list: kinds, rows,
 * per-process and list outcomes, the budget and the endpoint join. Split out of open_descriptors.hpp
 * (the umbrella include); the text is unchanged. The OS assemblers are open_descriptors_linux.hpp and
 * open_descriptors_macos.hpp, and the Windows one is open_descriptors_win.hpp.
 */

#include <process_detail.hpp>
#include <proc_access.hpp>
#include <proc_perf.hpp>
#include <proc_stat.hpp>
#include <proc_visibility.hpp>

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

} // namespace yuzu::shared
