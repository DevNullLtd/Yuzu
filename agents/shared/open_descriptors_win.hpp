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
#include <win_tcp_state.hpp>      // win_tcp_state_name, win_tcp_listening

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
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
/// `error` is then the Win32 code of the call that could not fetch it (0: it was fetched and is not
/// a listing).
struct WinFileHandles {
    bool listed{false};
    std::uint32_t error{0};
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

/// FILE_REMOTE_DEVICE, in the characteristics the device type query answers with.
inline constexpr std::uint32_t kWinFileRemoteDevice = 0x10;

/// FILE_INTERNAL_INFORMATION (FileInternalInformation, class 6): one 8-byte IndexNumber, the file index.
namespace file_internal_information {
inline constexpr std::size_t kIndexNumber = 0, kSize = 8;
} // namespace file_internal_information

/// The file index in a FileInternalInformation answer, decoded from the bytes the call RETURNED (the
/// status block's length), never from the buffer it was given: 0 for an answer that is not the whole
/// 8-byte record, which reads as "no file index".
[[nodiscard]] inline std::uint64_t decode_file_index(std::span<const unsigned char> answer) noexcept {
    namespace fi = file_internal_information;
    return answer.size() == fi::kSize ? detail::load_at<std::uint64_t>(answer, fi::kIndexNumber) : 0;
}

/// FILE_FS_VOLUME_INFORMATION (FileFsVolumeInformation, class 1): the creation time (8 bytes), the 4-byte volume
/// serial, the label's length (4 bytes) and the label. The 16 bytes through the label's length are the fixed
/// part, and the serial ends at byte 12: that is the least the decoder needs. A longer label makes the call
/// answer a buffer overflow with the fixed part filled.
namespace file_fs_volume_information {
inline constexpr std::size_t kSerial = 8, kFixedSize = 12;
} // namespace file_fs_volume_information

/// The volume serial in a FileFsVolumeInformation answer, decoded from the bytes the call RETURNED: 0 for an
/// answer that ends before the serial does (fewer than kFixedSize bytes), which reads as "no volume".
[[nodiscard]] inline std::uint64_t decode_volume_serial(std::span<const unsigned char> answer) noexcept {
    namespace fv = file_fs_volume_information;
    return answer.size() >= fv::kFixedSize ? detail::load_at<std::uint32_t>(answer, fv::kSerial) : 0;
}

/// What the queries on one duplicated handle answered: each query's raw NTSTATUS and its Win32
/// code. The name is asked for only when the type query answered. A query not made reads as failed.
struct WinFileFacts {
    std::uint32_t device_status{kNtUnsuccessful}; ///< the device type query
    std::uint32_t device_win32{0};
    std::uint32_t device_type{0};
    std::uint32_t device_characteristics{0}; ///< FILE_REMOTE_DEVICE and the like
    std::uint32_t standard_status{kNtUnsuccessful}; ///< the standard information query
    std::uint32_t standard_win32{0};
    bool directory{false};
    bool delete_pending{false};
    std::uint32_t links{0};
    std::uint32_t name_status{kNtUnsuccessful}; ///< the object name query
    std::uint32_t name_win32{0};
    std::u16string name{}; ///< owned: it outlives the probe that read it
    std::uint64_t file_id{0}; ///< a disk file's file index (class 6); 0 when not asked, refused or short
    std::uint64_t volume_serial{0}; ///< the volume's serial (class 1); 0 when not asked, refused or short
    bool volume_unread{false};      ///< a disk file whose volume query was asked and did not answer
    bool file_index_unread{false};  ///< a disk file whose file index query was asked and did not answer in full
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

/// A handle whose standard query failed for a reason the kind table does not expect, so it settled as `other` with
/// no cause on the row. The classes the table reads as designed answers are not this: a socket (`not implemented`),
/// a volume or raw disk (`invalid device request`, `invalid parameter`), a mailslot or unknown device (`other` by
/// type), and a refusal (counted as a refusal). A disk file, directory or pipe answers the query with success.
constexpr bool win_standard_unread(const WinFileFacts& facts) {
    return facts.device_status == 0 && facts.standard_status != 0 &&
           facts.standard_win32 != kWinAccessDenied && facts.device_type != kWinDevMailslot &&
           facts.device_type != kWinDevUnknown && win_kind_of(facts) == DescriptorKind::other;
}

/// x64 UNICODE_STRING, the head of an ObjectNameInformation answer: the byte length of the text at
/// 0 and the absolute address of its first character at 8.
namespace unicode_string {
inline constexpr std::size_t kLength = 0, kBuffer = 8, kSize = 16;
} // namespace unicode_string

/// The name of an ObjectNameInformation answer, copied into `out` (empty for an object with no
/// name). `answer` is the bytes the call RETURNED, never the buffer it was given: nothing past them
/// is read. `base` is the address of `answer`'s first byte, since the string's pointer is absolute.
/// False, with `out` untouched, when the text is of odd length or does not lie wholly inside
/// `answer` after the string header. The caller reserves `out`, so this allocates nothing.
inline bool copy_object_name(std::span<const unsigned char> answer, std::uint64_t base,
                             std::u16string& out) noexcept {
    namespace us = unicode_string;
    if (answer.size() < us::kSize)
        return false;
    const auto length = detail::load_at<std::uint16_t>(answer, us::kLength);
    if (length == 0) {
        out.clear();
        return true;
    }
    const auto text = detail::load_at<std::uint64_t>(answer, us::kBuffer);
    if (length % sizeof(char16_t) != 0 || length > answer.size() - us::kSize || text < base ||
        text - base < us::kSize || text - base > answer.size() - length)
        return false;
    out.resize(length / sizeof(char16_t));
    std::memcpy(out.data(), answer.data() + (text - base), length);
    return true;
}

/// One row from a handle's facts. A name past the name cap in UTF-8, or one that overflowed the
/// query's buffer, is `oversized` and marks the account. An anonymous pipe has no name, and a pipe
/// client whose server closed answers the name query with the same status: both read the empty name.
/// The object id of a disk file is its file index, when its query answered; every other kind has none: the
/// kernel object address is not one to report.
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
    if (row.kind == DescriptorKind::file) {
        row.object_id = facts.file_id;
        row.object_dev = facts.volume_serial;
    }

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
    std::size_t local_scope, remote_scope; ///< the IPv6 zone ids; unread for a 4-byte address
};
inline constexpr std::array<WinTableLayout, 4> kWinTables{{
    {"tcp", 24, 4, 4, 8, 20, true, 12, 16, 0, 0, 0},
    {"tcp6", 56, 16, 0, 20, 52, true, 24, 44, 48, 16, 40},
    {"udp", 12, 4, 0, 4, 8, false, 0, 0, 0, 0, 0},
    {"udp6", 28, 16, 0, 20, 24, false, 0, 0, 0, 16, 0},
}};

} // namespace detail

/// Renders the 4 or 16 address bytes of a row.
using WinAddressText = std::function<std::string(std::span<const unsigned char>)>;

/// An IPv6 address as text with its zone: `%<scope id>` for a non-zero scope, so two link-local
/// endpoints on different interfaces are not equal. A zero scope adds nothing.
inline std::string win_zoned_address(std::string text, std::uint32_t scope) {
    if (scope != 0)
        text += '%' + std::to_string(scope);
    return text;
}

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
            const bool ipv6 = at.address_bytes == 16;
            found.endpoint.local_addr = text(row.subspan(at.local_addr, at.address_bytes));
            if (ipv6)
                found.endpoint.local_addr = win_zoned_address(
                    std::move(found.endpoint.local_addr),
                    detail::load_at<std::uint32_t>(row, at.local_scope));
            found.endpoint.local_port = port(at.local_port);
            // A UDP row leaves the remote empty: its table has none.
            if (at.tcp) {
                const auto state = detail::load_at<std::uint32_t>(row, at.state);
                found.endpoint.state = win_tcp_state_name(state);
                // A listener has no peer, whatever its row holds: the zero address and port 0.
                const bool listening = win_tcp_listening(state);
                static constexpr std::array<unsigned char, 16> kNoPeer{};
                found.endpoint.remote_addr =
                    text(listening ? std::span<const unsigned char>{kNoPeer}.first(at.address_bytes)
                                   : row.subspan(at.remote_addr, at.address_bytes));
                if (ipv6 && !listening)
                    found.endpoint.remote_addr = win_zoned_address(
                        std::move(found.endpoint.remote_addr),
                        detail::load_at<std::uint32_t>(row, at.remote_scope));
                found.endpoint.remote_port = listening ? 0 : port(at.remote_port);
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

// ── one process ─────────────────────────────────────────────────────────────

/// One identity sample of the bound process, its two FILETIMEs.
struct WinLife {
    std::uint32_t err{0};
    std::uint64_t created{0};
    std::uint64_t exited{0}; ///< 0 while it runs, by the exit code; never 0 for a process that exited
};

/// What one handle answered. `stalled`: the describe gave no answer, so `facts` is not read.
struct WinDescribe {
    std::uint32_t duplicate_err{0};
    bool stalled{false};
    WinFileFacts facts{};
};

/// The boundary of one process. `open` binds the pid (0, or the Win32 code), `life` samples the
/// bound process, `describe` duplicates one of its handles and queries the duplicate.
struct WinHandleSource {
    std::function<std::uint32_t(std::uint32_t pid)> open;
    std::function<WinLife()> life;
    std::function<WinDescribe(const WinHandleEntry&, std::uint64_t created)> describe;
};

// The races of a listing, and what each one answers:
//   W1  the pid is gone before it is opened               exited
//   W2  the creation stamp is not the listed one          exited, nothing duplicated
//   W3  the first sample carries an exit stamp            exited, nothing duplicated
//   W4  the open is refused                               refused, counted
//   W5  a handle closes before it is duplicated           no row, vanished
//   W6  its value is reused for a non-File object         no row, vanished
//   W7  its value is reused for another File              a row for what the value names when it
//                                                         is described, all from one duplicate
//   W8  the duplicate is refused                          no row, refused, a partial outcome
//   W9  the describe does not answer                      a row of kind other, stalled
//   W10 the process exits or changes before the closing sample   changed_during_read, no rows, no
//                                                         refused count
//   W11 a handle opens after the handle snapshot          not listed (the snapshot is the only
//                                                         input of the walk: no case can show it)
//   W12 the pid is not in the process snapshot            exited
// The endpoint tables are read after the process snapshot and before any closing sample, so an
// entry of a pid whose identity holds is that process's.

/// One process. `listed_created` is its creation stamp in the process snapshot, empty when the
/// snapshot does not hold the pid. No handle is asked for before the identity holds. The time
/// budget is asked before every handle: one describe can wait out a whole stall.
inline ProcessDescriptors
assemble_windows_descriptors(std::uint32_t pid, std::optional<std::uint64_t> listed_created,
                             const WinPidHandles& handles, const WinEndpointTables& tables,
                             const WinHandleSource& source, DescriptorBudget& budget,
                             EndpointJoin& join) {
    using enum ProcessOutcome;
    ProcessDescriptors out;
    out.pid = pid;
    WinErrorLog errors;
    detail::RowAccount account{budget};
    const std::span<const WinEndpoint> own_endpoints = tables.endpoints_of(pid);
    const auto finish = [&](ProcessOutcome outcome) {
        out.outcome = outcome;
        out.error = static_cast<int>(errors.first);
        // A refusal during the walk of a process that then changed or exited is not a fact about
        // its descriptors: only an outcome with rows, or the open's own refusal, carries the count.
        out.refused = outcome_has_rows(outcome) || outcome == refused ? errors.refused : 0;
        if (!outcome_has_rows(outcome)) {
            account.give_back();
            out.rows.clear();
            out.stalled = 0;
        } else { // the OS attributes these to the pid, so no row needs to name them
            for (const WinEndpoint& own : own_endpoints) {
                out.pid_endpoints.push_back(static_cast<std::uint32_t>(join.endpoints.size()));
                join.endpoints.push_back(own.endpoint);
            }
        }
        return std::move(out); // `out` is a by-reference capture: a plain return would copy the rows
    };
    const auto after_failure = [&](std::uint32_t err) {
        errors.note(err);
        // OpenProcess answers "invalid parameter" for a pid that no process has.
        return finish(err == kWinInvalidParameter ? exited
                                                  : detail::outcome_after_open(win_cause(err)));
    };

    if (!listed_created)
        return finish(exited);
    out.start_token = *listed_created;
    if (const std::uint32_t err = source.open(pid); err != 0)
        return after_failure(err);
    const WinLife first = source.life();
    if (first.err != 0)
        return after_failure(first.err);
    if (first.created != *listed_created || first.exited != 0)
        return finish(exited);

    ProcessOutcome cut = complete;
    const auto note_cut = [&cut, &budget](ProcessOutcome outcome) {
        if (cut == complete)
            cut = outcome;
        detail::note_list_stop(budget, outcome);
    };
    if (handles.more)
        note_cut(partial_descriptor_cap);

    for (const WinHandleEntry& handle : handles.handles) {
        if (time_spent(budget)) {
            note_cut(partial_time_budget);
            break;
        }
        if (budget.rows_left == 0) {
            note_cut(partial_list_cap);
            break;
        }
        const WinDescribe got = source.describe(handle, first.created);
        if (got.duplicate_err == kWinInvalidHandle) { // closed since the snapshot
            ++out.vanished;
            continue;
        }
        if (got.duplicate_err != 0) {
            errors.note(got.duplicate_err);
            note_cut(partial_enumeration_error);
            continue;
        }
        OpenDescriptor row;
        row.number = handle.value;
        if (got.stalled) {
            note_cut(partial_enumeration_error);
        } else if (got.facts.device_status == kNtObjectTypeMismatch) { // the value was reused
            ++out.vanished;
            continue;
        } else {
            row = settle_windows_row(handle.value, got.facts, account);
            if (got.facts.device_status != 0) {
                errors.note(got.facts.device_win32);
                // The kind is unknown: a refusal is counted as one, any other failure is a gap.
                if (win_cause(got.facts.device_win32) != FieldCause::permission_denied)
                    note_cut(partial_enumeration_error);
            } else {
                // A file whose volume or file index could not be read has no identity to compare: the process is partial.
                if (got.facts.volume_unread || got.facts.file_index_unread)
                    note_cut(partial_enumeration_error);
                // The standard query fails by design on sockets and devices: a refusal is counted, and a failure
                // that left the handle's kind unknown is a gap.
                if (got.facts.standard_win32 == kWinAccessDenied)
                    errors.note(got.facts.standard_win32);
                if (win_standard_unread(got.facts))
                    note_cut(partial_enumeration_error);
                if (!row.name && row.name.error() != FieldCause::oversized)
                    errors.note(got.facts.name_win32);
            }
            if (row.kind == DescriptorKind::socket)
                row.endpoint_state =
                    win_socket_endpoint_state(tables.complete, own_endpoints.size());
        }
        if (!account.take(row)) {
            note_cut(partial_list_cap);
            break;
        }
        out.stalled += got.stalled ? 1 : 0;
        out.rows.push_back(std::move(row));
    }

    const WinLife last = source.life();
    if (last.err != 0)
        return after_failure(last.err);
    if (last.created != first.created || last.exited != 0)
        return finish(changed_during_read);
    return finish(cut != complete ? cut : account.name_cap ? partial_name_cap : complete);
}

// ── the list ────────────────────────────────────────────────────────────────

/// The pids of one listing and their creation stamps, from the process snapshot.
struct WinListedPids {
    PidEnumeration pids;
    std::unordered_map<std::uint32_t, std::uint64_t> created;
};

/// The process `only`, or every process but the Idle entry. A walk that is not a list is an
/// enumeration error, never an absent pid; a full row cap sets `more`. A named pid the snapshot
/// lacks is still asked for, with no stamp.
inline WinListedPids settle_windows_pids(const SysProcWalk& walk,
                                         std::optional<std::uint32_t> only) {
    WinListedPids out;
    if (walk.end == WalkEnd::malformed) {
        out.pids.error = kWinInvalidData;
        return out;
    }
    if (only)
        out.pids.pids = {*only};
    out.pids.more = walk.end == WalkEnd::row_cap;
    for (const SysProcRow& entry : walk.rows) {
        if (entry.pid == 0 || (only && entry.pid != *only))
            continue;
        out.created.emplace(entry.pid, static_cast<std::uint64_t>(entry.create_time_100ns));
        if (!only)
            out.pids.pids.push_back(entry.pid);
    }
    return out;
}

/// The whole listing. `created` is the process snapshot's creation stamps by pid. A handle snapshot
/// that was not a listing answers `failed` with no process, never processes with nothing open, and
/// so does an enumeration with no pid; each carries a Win32 code.
inline OpenDescriptorList
assemble_windows_descriptor_list(const PidEnumeration& pids,
                                 const std::unordered_map<std::uint32_t, std::uint64_t>& created,
                                 const WinFileHandles& files, const WinEndpointTables& tables,
                                 const WinHandleSource& source, DescriptorBudget budget) {
    if (!files.listed) {
        OpenDescriptorList out;
        out.list_error = static_cast<int>(files.error != 0 ? files.error : kWinInvalidData);
        return out;
    }
    if (pids.error == 0 && pids.pids.empty()) { // this process is one: an empty list is a failure
        OpenDescriptorList out;
        out.list_error = static_cast<int>(kWinGenFailure);
        return out;
    }
    EndpointJoin join;
    join.tables_complete = tables.complete;
    return assemble_descriptor_list(
        pids, std::move(join), std::move(budget),
        [&](std::uint32_t pid, DescriptorBudget& left, EndpointJoin& into) {
            const auto it = created.find(pid);
            return assemble_windows_descriptors(
                pid, it != created.end() ? std::optional{it->second} : std::nullopt,
                handles_of(files, pid, left.per_process), tables, source, left, into);
        });
}

} // namespace yuzu::shared
