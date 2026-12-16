#pragma once

/**
 * open_descriptors_win.hpp -- the Windows side of the open descriptor listing
 * (open_descriptors.hpp). No Windows call or type: the agent-core reader binds them, and this text
 * is tested with fixtures on every host.
 *
 * The listing starts from one system handle snapshot. A kernel object address in it is an in-memory
 * key only: it never reaches a row, a log line or an error.
 */

#include <open_descriptors.hpp>
#include <process_detail_win.hpp> // detail::load_at, snapshot_capacity_for, win_cause

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::shared {

// ── the handle snapshot ─────────────────────────────────────────────────────

/// x64 SYSTEM_HANDLE_INFORMATION_EX offsets: a header that starts with the entry count, then the
/// entries.
namespace syshandle {
inline constexpr std::size_t kHeaderSize = 16, kEntrySize = 40, kObject = 0, kUniqueProcessId = 8,
                             kHandleValue = 16, kObjectTypeIndex = 30;
} // namespace syshandle

/// The most memory the handle snapshot may take: the ceiling snapshot_capacity_for holds.
inline constexpr std::size_t kMaxSystemHandleSnapshotBytes = kMaxSystemProcessSnapshotBytes;

struct WinHandleEntry {
    std::uint64_t object{0}; ///< kernel object address, 0 for a caller that may not read it
    std::uint64_t value{0};  ///< the handle value in its process
    std::uint32_t pid{0};
    std::uint16_t type{0}; ///< object type index
};

enum class HandleWalkEnd {
    malformed, ///< no header, a count the buffer cannot hold, or a pid wider than 32 bits
    empty,     ///< a well-formed snapshot with no entry
    complete   ///< every entry was passed on
};

/// Calls `each(entry)` for the entries of `buf`. What was passed on is a listing only when the
/// answer is `complete`.
template <class Each>
HandleWalkEnd walk_handle_snapshot(std::span<const unsigned char> buf, Each&& each) {
    using detail::load_at;
    if (buf.size() < syshandle::kHeaderSize)
        return HandleWalkEnd::malformed;
    const auto count = load_at<std::uint64_t>(buf, 0);
    if (count > (buf.size() - syshandle::kHeaderSize) / syshandle::kEntrySize)
        return HandleWalkEnd::malformed;
    for (std::size_t i = 0; i < count; ++i) {
        const auto at = buf.subspan(syshandle::kHeaderSize + i * syshandle::kEntrySize);
        const auto pid = load_at<std::uint64_t>(at, syshandle::kUniqueProcessId);
        if (pid > std::numeric_limits<std::uint32_t>::max())
            return HandleWalkEnd::malformed;
        each(WinHandleEntry{.object = load_at<std::uint64_t>(at, syshandle::kObject),
                            .value = load_at<std::uint64_t>(at, syshandle::kHandleValue),
                            .pid = static_cast<std::uint32_t>(pid),
                            .type = load_at<std::uint16_t>(at, syshandle::kObjectTypeIndex)});
    }
    return count == 0 ? HandleWalkEnd::empty : HandleWalkEnd::complete;
}

/// The object type index of this process's handle `own_handle`: the reader holds NUL open there, so
/// the index is the File type's. Nothing when the snapshot is not a listing or lacks the handle.
inline std::optional<std::uint16_t> file_type_index(std::span<const unsigned char> buf,
                                                    std::uint32_t own_pid,
                                                    std::uint64_t own_handle) {
    std::optional<std::uint16_t> found;
    const HandleWalkEnd end = walk_handle_snapshot(buf, [&](const WinHandleEntry& entry) {
        if (entry.pid == own_pid && entry.value == own_handle)
            found = entry.type;
    });
    return end == HandleWalkEnd::complete ? found : std::nullopt;
}

// ── the File handles of each pid ────────────────────────────────────────────

/// A handle value as a handle table holds it: non-zero and a multiple of four, which the
/// current-process and current-thread pseudo-handles are not. No other value is duplicated.
constexpr bool handle_value_is_plain(std::uint64_t value) {
    return value != 0 && value % 4 == 0;
}

/// The File handles of one snapshot, sorted by pid and then value. `listed` false: the snapshot is
/// not a listing, or lacks the probe handle that names the File type; there are no entries then.
struct WinFileHandles {
    bool listed{false};
    std::vector<WinHandleEntry> entries;
};
static_assert(kMaxSystemHandleSnapshotBytes / syshandle::kEntrySize * sizeof(WinHandleEntry) <=
                  kMaxSystemHandleSnapshotBytes,
              "the collected handles stay under the snapshot ceiling");

inline WinFileHandles collect_file_handles(std::span<const unsigned char> buf,
                                           std::uint32_t own_pid, std::uint64_t own_handle) {
    WinFileHandles out;
    const std::optional<std::uint16_t> type = file_type_index(buf, own_pid, own_handle);
    if (!type)
        return out;
    walk_handle_snapshot(buf, [&](const WinHandleEntry& entry) {
        if (entry.type == *type && handle_value_is_plain(entry.value))
            out.entries.push_back(entry);
    });
    std::ranges::sort(out.entries, {},
                      [](const WinHandleEntry& e) { return std::pair{e.pid, e.value}; });
    out.listed = true;
    return out;
}

/// One process's File handles: at most the cap asked for, and whether more exist.
struct WinPidHandles {
    std::span<const WinHandleEntry> handles;
    bool more{false};
};

inline WinPidHandles handles_of(const WinFileHandles& all, std::uint32_t pid,
                                std::size_t per_process_cap) {
    const auto range = std::ranges::equal_range(all.entries, pid, {}, &WinHandleEntry::pid);
    const std::size_t count = range.size();
    return {{range.begin(), std::min(count, per_process_cap)}, count > per_process_cap};
}

// ── one File handle's facts ─────────────────────────────────────────────────

/// The NTSTATUS values the listing tells apart. A type mismatch and an invalid handle convert to
/// one Win32 code, so a raw status is what separates them.
inline constexpr std::uint32_t kNtUnsuccessful = 0xC0000001, kNtNotImplemented = 0xC0000002,
                               kNtInfoLengthMismatch = 0xC0000004, kNtInvalidParameter = 0xC000000D,
                               kNtInvalidDeviceRequest = 0xC0000010, kNtBufferTooSmall = 0xC0000023,
                               kNtObjectPathInvalid = 0xC0000039, kNtBufferOverflow = 0x80000005;

/// The FILE_DEVICE_* values the kind table reads.
inline constexpr std::uint32_t kWinDevCdRom = 0x02, kWinDevCdRomFs = 0x03, kWinDevDisk = 0x07,
                               kWinDevDiskFs = 0x08, kWinDevMailslot = 0x0C,
                               kWinDevNamedPipe = 0x11, kWinDevNetworkFs = 0x14,
                               kWinDevUnknown = 0x22, kWinDevVirtualDisk = 0x24;

/// What the queries on one duplicated handle answered: each query's raw NTSTATUS and its Win32
/// code. The name is asked for only when the type query answered. A query not made reads as failed.
struct WinFileFacts {
    std::uint32_t device_status{kNtUnsuccessful}; ///< the device type query
    std::uint32_t device_win32{0};
    std::uint32_t device_type{0};
    std::uint32_t standard_status{kNtUnsuccessful}; ///< the standard information query
    std::uint32_t standard_win32{0};
    bool directory{false};
    bool delete_pending{false};
    std::uint32_t links{0};
    std::uint32_t name_status{kNtUnsuccessful}; ///< the object name query
    std::uint32_t name_win32{0};
    std::u16string name{}; ///< owned: it outlives the probe that read it
};

/// The kind from numbers only, never from the name. A socket is the named-pipe device type whose
/// standard query answers "not implemented". A disk object that refuses the standard query is a
/// volume or a raw disk: a device, not a file. What the facts cannot separate is `other`.
constexpr DescriptorKind win_kind_of(const WinFileFacts& facts) {
    using enum DescriptorKind;
    if (facts.device_status != 0)
        return other;
    switch (facts.device_type) {
    case kWinDevNamedPipe:
        if (facts.standard_status == 0)
            return pipe;
        return facts.standard_status == kNtNotImplemented ? socket : other;
    case kWinDevMailslot:
    case kWinDevUnknown:
        return other;
    case kWinDevCdRom:
    case kWinDevCdRomFs:
    case kWinDevDisk:
    case kWinDevDiskFs:
    case kWinDevNetworkFs:
    case kWinDevVirtualDisk:
        if (facts.standard_status == 0)
            return facts.directory ? directory : file;
        return facts.standard_status == kNtInvalidDeviceRequest ||
                       facts.standard_status == kNtInvalidParameter
                   ? device
                   : other;
    default:
        return device;
    }
}

/// One row from a handle's facts. A name past the name cap in UTF-8, or one that overflowed the
/// query's buffer, is `oversized` and marks the account. An anonymous pipe has no name: empty by
/// proof. There is no object id: the kernel object address is not one to report.
inline OpenDescriptor settle_windows_row(std::uint64_t number, const WinFileFacts& facts,
                                         detail::RowAccount& account) {
    OpenDescriptor row;
    row.number = number;
    row.kind = win_kind_of(facts);
    if (facts.device_status != 0) { // no name was asked for
        row.name = std::unexpected(win_cause(facts.device_win32));
        return row;
    }
    if (row.kind == DescriptorKind::file || row.kind == DescriptorKind::directory)
        row.link_state =
            facts.delete_pending || facts.links == 0 ? LinkState::unlinked : LinkState::linked;

    bool oversized = facts.name_status == kNtBufferOverflow ||
                     facts.name_status == kNtBufferTooSmall ||
                     facts.name_status == kNtInfoLengthMismatch;
    std::string text;
    if (facts.name_status == 0) {
        text = binary_header::utf16_to_utf8(facts.name);
        oversized = text.size() > kDescriptorNameCap;
    }
    if (oversized) {
        row.name = std::unexpected(FieldCause::oversized);
        account.name_cap = true;
    } else if (facts.name_status == 0 ||
               (row.kind == DescriptorKind::pipe && facts.name_status == kNtObjectPathInvalid)) {
        row.name = std::move(text);
    } else {
        row.name = std::unexpected(win_cause(facts.name_win32));
    }
    return row;
}

// ── the owner-pid TCP and UDP tables ────────────────────────────────────────

/// Largest owner-pid table accepted.
inline constexpr std::size_t kWinEndpointTableCap = std::size_t{8} << 20;

/// A MIB_TCP_STATE number under the names the Linux leg uses; any other number is "UNKNOWN".
constexpr std::string_view win_tcp_state_str(std::uint32_t state) {
    constexpr std::array<std::string_view, 11> names{
        "CLOSE",     "LISTEN",     "SYN_SENT", "SYN_RECV", "ESTABLISHED", "FIN_WAIT1",
        "FIN_WAIT2", "CLOSE_WAIT", "CLOSING",  "LAST_ACK", "TIME_WAIT"};
    return state >= 1 && state <= names.size() ? names[state - 1] : "UNKNOWN";
}

struct WinEndpoint {
    std::uint32_t pid{0};
    SocketEndpoint endpoint;
};

/// What the four tables hold, every table row its own endpoint: two sockets of one process can
/// have equal addresses, and nothing here ties a row to a socket handle.
struct WinEndpointTables {
    bool complete{true};           ///< false: a table was missing, short or over the cap
    std::vector<WinEndpoint> rows; ///< sorted by pid, table order kept inside a pid

    std::span<const WinEndpoint> endpoints_of(std::uint32_t pid) const {
        const auto [first, last] = std::ranges::equal_range(rows, pid, {}, &WinEndpoint::pid);
        return {first, last};
    }
};

namespace detail {

/// Byte offsets in one MIB_*ROW_OWNER_PID. The rows follow a 32-bit count.
struct WinTableLayout {
    std::string_view proto;
    std::size_t row, address_bytes, local_addr, local_port, pid;
    bool tcp;
    std::size_t remote_addr, remote_port, state;
};
inline constexpr std::array<WinTableLayout, 4> kWinTables{{
    {"tcp", 24, 4, 4, 8, 20, true, 12, 16, 0},
    {"tcp6", 56, 16, 0, 20, 52, true, 24, 44, 48},
    {"udp", 12, 4, 0, 4, 8, false, 0, 0, 0},
    {"udp6", 28, 16, 0, 20, 24, false, 0, 0, 0},
}};

} // namespace detail

/// Renders the 4 or 16 address bytes of a row.
using WinAddressText = std::function<std::string(std::span<const unsigned char>)>;

/// `tables` in the order TCP, TCP6, UDP, UDP6; an empty span is a table that could not be read.
inline WinEndpointTables
parse_win_endpoint_tables(const std::array<std::span<const unsigned char>, 4>& tables,
                          const WinAddressText& text) {
    constexpr std::size_t kCountBytes = sizeof(std::uint32_t);
    WinEndpointTables out;
    for (std::size_t t = 0; t < tables.size(); ++t) {
        const std::span<const unsigned char> buf = tables[t];
        const detail::WinTableLayout& at = detail::kWinTables[t];
        if (buf.size() < kCountBytes || buf.size() > kWinEndpointTableCap) {
            out.complete = false;
            continue;
        }
        const std::size_t count = detail::load_at<std::uint32_t>(buf, 0);
        if (count > (buf.size() - kCountBytes) / at.row) {
            out.complete = false;
            continue;
        }
        for (std::size_t i = 0; i < count; ++i) {
            const auto row = buf.subspan(kCountBytes + i * at.row, at.row);
            const auto port = [row](std::size_t off) { // network byte order
                return static_cast<std::uint16_t>(row[off] << 8 | row[off + 1]);
            };
            WinEndpoint found;
            found.pid = detail::load_at<std::uint32_t>(row, at.pid);
            found.endpoint.proto = at.proto;
            found.endpoint.local_addr = text(row.subspan(at.local_addr, at.address_bytes));
            found.endpoint.local_port = port(at.local_port);
            if (at.tcp) {
                found.endpoint.remote_addr = text(row.subspan(at.remote_addr, at.address_bytes));
                found.endpoint.remote_port = port(at.remote_port);
                found.endpoint.state =
                    win_tcp_state_str(detail::load_at<std::uint32_t>(row, at.state));
            }
            out.rows.push_back(std::move(found));
        }
    }
    std::ranges::stable_sort(out.rows, {}, &WinEndpoint::pid);
    return out;
}

/// The endpoint answer of a socket row. `endpoints` counts those of the socket's process.
constexpr EndpointState win_socket_endpoint_state(bool tables_complete, std::size_t endpoints) {
    if (!tables_complete)
        return EndpointState::unavailable;
    return endpoints > 0 ? EndpointState::pid_only : EndpointState::not_in_tables;
}

// ── refusals by native code ─────────────────────────────────────────────────

/// The other codes a listing tells apart. A type mismatch and an invalid handle are one Win32 code,
/// so only the raw status separates them.
inline constexpr std::uint32_t kWinInvalidHandle = 6, kWinGenFailure = 31;
inline constexpr std::uint32_t kNtAccessDenied = 0xC0000022, kNtInvalidHandle = 0xC0000008,
                               kNtObjectTypeMismatch = 0xC0000024;

/// One process's failing calls as Win32 codes: the first is kept and each access refusal counted.
struct WinErrorLog {
    std::uint32_t first{0};
    std::size_t refused{0};

    void note(std::uint32_t win32) {
        if (first == 0)
            first = win32 != 0 ? win32 : kWinGenFailure;
        if (win_cause(win32) == FieldCause::permission_denied)
            ++refused;
    }
};

} // namespace yuzu::shared
