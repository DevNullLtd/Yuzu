#pragma once

/**
 * process_detail_win.hpp -- the Windows side of the process listing: a walker of the
 * SystemProcessInformation buffer and the settling of the handle-only facts. Everything outside the
 * `_WIN32` block is portable and tested with fixture buffers on every host.
 *
 * One snapshot entry gives name, pid, parent, session, create time, kernel and user time, working
 * set, private bytes (PrivatePageCount), thread and handle counts and all-transfer I/O bytes. Only
 * integrity, elevation, the owner and architecture need a handle, and they are attached only when
 * that handle's creation time equals the entry's. State comes from the entry's thread records (see
 * `windows_proc_state`). The owner is the SID of the process token's user,
 * as text; no account name is looked up. These four read `exited` when the open answers 87 or the
 * handle's creation time differs from the listed one; any other failed call reports that call's own
 * cause, except a missing or failed `GetProcessInformation` machine-type query, which reads arch `unknown`.
 * Controlling terminal and uids are `unsupported`.
 * The offsets are the x64 layout. The snapshot is bounded at 64 MiB (`kMaxSystemProcessSnapshotBytes`,
 * less 64 KiB of headroom for processes that start meanwhile): a table the system reports as larger
 * is refused, never read in part.
 */

#include <binary_header_pe.hpp> // utf16_to_utf8
#include <process_detail.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#if defined(_WIN32)
// The two macros are defined only for these includes, and only when the includer has not: a header
// must not leave a macro of its own defined (a later `#define NOMINMAX` in the includer would
// redefine it).
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#define YUZU_PROCESS_DETAIL_WIN_LEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#define YUZU_PROCESS_DETAIL_WIN_NOMINMAX
#endif
#include <windows.h>
#include <winternl.h> // SYSTEM_PROCESS_INFORMATION (public/partial), NTSTATUS
#ifdef YUZU_PROCESS_DETAIL_WIN_LEAN
#undef WIN32_LEAN_AND_MEAN
#undef YUZU_PROCESS_DETAIL_WIN_LEAN
#endif
#ifdef YUZU_PROCESS_DETAIL_WIN_NOMINMAX
#undef NOMINMAX
#undef YUZU_PROCESS_DETAIL_WIN_NOMINMAX
#endif
#endif

namespace yuzu::shared {

// ── the snapshot walk ───────────────────────────────────────────────────────

/// The most memory the process snapshot may take, in total.
inline constexpr std::size_t kMaxSystemProcessSnapshotBytes = std::size_t{64} << 20;

/// The buffer to ask for when the kernel says it needs `needed` bytes: that, plus headroom for the
/// processes that start before the next call. Nothing when that is past the ceiling.
inline std::optional<std::size_t> snapshot_capacity_for(std::uint64_t needed) {
    constexpr std::size_t kHeadroom = std::size_t{1} << 16;
    if (needed > kMaxSystemProcessSnapshotBytes - kHeadroom)
        return std::nullopt;
    return static_cast<std::size_t>(needed) + kHeadroom;
}

/// What the snapshot fetch answered. `bytes` holds the snapshot only when `fault` is none.
struct SnapshotFetch {
    ListFault fault{ListFault::none};
    int os_error{0}; ///< with os_error: the Win32 code of the failing query
    std::vector<unsigned char> bytes;
};

/// The snapshot, fetched through `query(buffer, size, needed)`: one system call that answers its
/// NTSTATUS and writes the size it needs into `needed`. `win32_of` is the Win32 code of a failing
/// NTSTATUS. A table that needs more than `kMaxSystemProcessSnapshotBytes` is over_ceiling.
template <typename Query, typename Win32Of>
SnapshotFetch fetch_snapshot_with(Query&& query, Win32Of&& win32_of) {
    constexpr std::uint32_t kStatusInfoLengthMismatch = 0xC0000004;
    // Buffer-growth loop: the process list changes between the size probe and the fill, so re-ask
    // with headroom until it fits (bounded attempts). Only a successful (status 0) fill is returned:
    // after a STATUS_INFO_LENGTH_MISMATCH the buffer holds partial kernel writes and each resize()
    // moved storage, so every kernel-written ImageName.Buffer would dangle.
    std::vector<unsigned char> buf(1 << 18); // 256 KiB start
    std::int32_t status = 0;
    for (int attempt = 0; attempt < 6; ++attempt) {
        std::uint64_t needed = 0;
        status = query(buf.data(), buf.size(), needed);
        if (static_cast<std::uint32_t>(status) == kStatusInfoLengthMismatch) {
            const auto capacity = snapshot_capacity_for(needed);
            if (!capacity)
                return {ListFault::over_ceiling, 0, {}};
            buf.resize(*capacity);
            continue;
        }
        if (status != 0)
            return {ListFault::os_error, win32_of(status), {}};
        // A move: the storage, and so the name pointers, stay put.
        return {ListFault::none, 0, std::move(buf)};
    }
    // Never successfully filled: the contents are undefined, and the code is the last answer's.
    return {ListFault::os_error, win32_of(status), {}};
}

/// x64 SYSTEM_PROCESS_INFORMATION offsets.
namespace sysproc {
inline constexpr std::size_t kNextEntryOffset = 0, kNumberOfThreads = 4, kCreateTime = 32,
                             kUserTime = 40, kKernelTime = 48, kImageNameLength = 56,
                             kImageNameBuffer = 64, kUniqueProcessId = 80, kParentProcessId = 88,
                             kHandleCount = 96, kSessionId = 100, kWorkingSetSize = 144,
                             kPrivatePageCount = 200, kReadTransferCount = 232,
                             kWriteTransferCount = 240, kHeaderSize = 256;
} // namespace sysproc

/// x64 SYSTEM_THREAD_INFORMATION: an entry's header is followed by one for each of its threads.
/// The values are KTHREAD_STATE's and KWAIT_REASON's.
namespace systhread {
inline constexpr std::size_t kSize = 80, kState = 68, kWaitReason = 72;
inline constexpr std::uint32_t kReady = 1, kRunning = 2, kStandby = 3, kWaiting = 5,
                               kDeferredReady = 7;
inline constexpr std::uint32_t kSuspended = 5, kWrSuspended = 12;
} // namespace systhread

struct SysProcRow {
    std::uint32_t pid{0}, ppid{0}, threads{0}, handles{0}, session{0};
    /// Of `threads`: ready or on a processor, and waiting because they are suspended.
    std::uint32_t runnable_threads{0}, suspended_threads{0};
    std::int64_t create_time_100ns{0};
    std::uint64_t cpu_100ns{0}, working_set{0}, private_bytes{0}, io_read_bytes{0},
        io_write_bytes{0};
    std::u16string name;
};

/// Exactly one of these ends every walk.
enum class WalkEnd {
    malformed,   ///< the buffer is empty or an entry does not fit it
    end_of_list, ///< the last entry was read
    row_cap      ///< the row cap is full and a further entry exists
};

struct SysProcWalk {
    std::vector<SysProcRow> rows;
    WalkEnd end{WalkEnd::malformed};
};

namespace detail {
template <typename T> T load_at(std::span<const unsigned char> buf, std::size_t off) {
    T value{};
    std::memcpy(&value, buf.data() + off, sizeof value);
    return value;
}
} // namespace detail

/// `base_address` is the address the kernel saw for `buf`: the name pointers in it are absolute.
/// With `only`, the whole buffer is still walked and checked, and only that pid's entry is kept:
/// the row cap counts kept rows, so a named pid past the first `max_rows` entries is still found.
inline SysProcWalk parse_system_process_buffer(std::span<const unsigned char> buf,
                                               std::uint64_t base_address, std::size_t max_rows,
                                               std::optional<std::uint32_t> only) {
    using detail::load_at;
    SysProcWalk out;
    std::size_t off = 0;
    while (off < buf.size() && buf.size() - off >= sysproc::kHeaderSize) {
        if (out.rows.size() >= max_rows) {
            out.end = WalkEnd::row_cap;
            return out;
        }
        const auto entry = buf.subspan(off);
        SysProcRow row;
        row.pid = static_cast<std::uint32_t>(
            load_at<std::uint64_t>(entry, sysproc::kUniqueProcessId));
        row.ppid = static_cast<std::uint32_t>(
            load_at<std::uint64_t>(entry, sysproc::kParentProcessId));
        row.threads = load_at<std::uint32_t>(entry, sysproc::kNumberOfThreads);
        row.handles = load_at<std::uint32_t>(entry, sysproc::kHandleCount);
        row.session = load_at<std::uint32_t>(entry, sysproc::kSessionId);
        row.create_time_100ns = load_at<std::int64_t>(entry, sysproc::kCreateTime);
        row.cpu_100ns = load_at<std::uint64_t>(entry, sysproc::kKernelTime) +
                        load_at<std::uint64_t>(entry, sysproc::kUserTime);
        row.working_set = load_at<std::uint64_t>(entry, sysproc::kWorkingSetSize);
        row.private_bytes = load_at<std::uint64_t>(entry, sysproc::kPrivatePageCount);
        row.io_read_bytes = load_at<std::uint64_t>(entry, sysproc::kReadTransferCount);
        row.io_write_bytes = load_at<std::uint64_t>(entry, sysproc::kWriteTransferCount);

        // The thread array lies between the header and the next entry, or the end of the buffer.
        const std::size_t next = load_at<std::uint32_t>(entry, sysproc::kNextEntryOffset);
        const std::size_t extent =
            next >= sysproc::kHeaderSize && next <= entry.size() ? next : entry.size();
        if (row.threads > (extent - sysproc::kHeaderSize) / systhread::kSize)
            return out;
        const bool keep = !only || row.pid == *only;
        for (std::size_t i = 0; keep && i < row.threads; ++i) {
            const std::size_t at = sysproc::kHeaderSize + i * systhread::kSize;
            const auto state = load_at<std::uint32_t>(entry, at + systhread::kState);
            const auto reason = load_at<std::uint32_t>(entry, at + systhread::kWaitReason);
            if (state == systhread::kReady || state == systhread::kRunning ||
                state == systhread::kStandby || state == systhread::kDeferredReady)
                ++row.runnable_threads;
            else if (state == systhread::kWaiting &&
                     (reason == systhread::kSuspended || reason == systhread::kWrSuspended))
                ++row.suspended_threads;
        }

        // The name is copied only when its whole (pointer, length) span lies inside the buffer.
        const auto length = load_at<std::uint16_t>(entry, sysproc::kImageNameLength);
        const auto pointer = load_at<std::uint64_t>(entry, sysproc::kImageNameBuffer);
        if (keep && length != 0 && length % 2 == 0 && pointer >= base_address && length <= buf.size() &&
            pointer - base_address <= buf.size() - length) {
            row.name.resize(length / 2);
            std::memcpy(row.name.data(), buf.data() + (pointer - base_address), length);
        }
        if (keep)
            out.rows.push_back(std::move(row));

        if (next == 0) {
            out.end = WalkEnd::end_of_list;
            return out;
        }
        if (next < sysproc::kHeaderSize || next > buf.size() - off)
            return out;
        off += next;
    }
    return out;
}

inline SysProcWalk parse_system_process_buffer(std::span<const unsigned char> buf,
                                               std::uint64_t base_address, std::size_t max_rows) {
    return parse_system_process_buffer(buf, base_address, max_rows, std::nullopt);
}

// ── the token user's SID ────────────────────────────────────────────────────

/// The largest binary SID: an 8-byte head and 15 sub-authorities.
inline constexpr std::size_t kMaxSidBytes = 68;

/// A binary SID as its `S-1-...` text; nothing when the bytes are not exactly one SID. The bytes
/// follow the binary layout of MS-DTYP 2.4.2.2, where the sub-authority count is 0 to 15. The text
/// follows the string form of 2.4.2.1, except that a count of 0 is written `S-1-<authority>`
/// although that grammar asks for at least one sub-authority: a SID the OS accepts as valid is
/// formatted, not refused.
inline std::optional<std::string> format_sid(std::span<const unsigned char> sid) {
    if (sid.size() < 8 || sid[0] != 1 || sid[1] > 15 || sid.size() != 8u + 4u * sid[1])
        return std::nullopt;
    std::uint64_t authority = 0; // big-endian
    for (std::size_t i = 2; i < 8; ++i)
        authority = (authority << 8) | sid[i];
    std::string out = "S-1-";
    if (authority < (std::uint64_t{1} << 32)) {
        out += std::to_string(authority);
    } else {
        out += "0x";
        for (int shift = 44; shift >= 0; shift -= 4)
            out += "0123456789abcdef"[(authority >> shift) & 0xF];
    }
    for (std::size_t off = 8; off < sid.size(); off += 4) {
        std::uint32_t sub = 0; // little-endian
        for (std::size_t i = 4; i-- > 0;)
            sub = (sub << 8) | sid[off + i];
        out += '-';
        out += std::to_string(sub);
    }
    return out;
}

// ── handle facts and the list ───────────────────────────────────────────────

/// What the handle reads of one pid answered. Every *_err is that call's own GetLastError
/// (0 = success), except that owner_err is kWinInvalidSid when the query answered bytes that do not
/// hold one SID.
struct WinHandleFacts {
    std::uint32_t open_err{0};
    std::uint32_t times_err{0};
    std::uint64_t creation_filetime{0};
    std::uint32_t token_err{0};
    std::uint32_t integrity_err{0};
    std::uint32_t integrity_rid{0};
    std::uint32_t elevation_err{0};
    bool elevated{false};
    std::uint32_t owner_err{0};
    std::uint32_t owner_sid_len{0}; ///< bytes of `owner_sid` that hold the token user's SID
    std::array<unsigned char, kMaxSidBytes> owner_sid{};
    std::uint32_t wow64_err{0};
    std::uint16_t process_machine{0};
    std::uint16_t native_machine{0};
    std::uint16_t machine_info{0}; ///< named by GetProcessInformation; 0 = not asked or no answer
};

/// What GetProcessInformation(ProcessMachineTypeInfo) writes: the documented 8-byte layout.
struct WinProcessMachineInfo {
    std::uint16_t process_machine{0};
    std::uint16_t res0{0};
    std::uint32_t attributes{0};
};
static_assert(sizeof(WinProcessMachineInfo) == 8);
/// The SDK's ProcessMachineTypeInfo (the enumerator's position in PROCESS_INFORMATION_CLASS).
inline constexpr int kProcessMachineTypeInfo = 9;

inline constexpr std::uint16_t kMachineUnknown = 0, kMachineI386 = 0x014c, kMachineArmNt = 0x01c4,
                               kMachineAmd64 = 0x8664, kMachineArm64 = 0xAA64;
inline constexpr std::uint32_t kWinAccessDenied = 5, kWinInvalidParameter = 87,
                               kWinInvalidSid = 1337;
inline constexpr int kWinInvalidData = 13;

/// The owner facts of one TokenUser query. `query_ok` and `error` are the call's answer and its
/// GetLastError, `answer` its whole buffer: a TOKEN_USER, whose first member points at the SID inside
/// the same buffer. The SID is copied only when it is structurally one (revision 1, at most 15
/// sub-authorities, all of its 8 + 4n bytes inside the buffer); anything else is kWinInvalidSid.
inline void owner_sid_from_token_user(bool query_ok, std::uint32_t error,
                                      std::span<const unsigned char> answer,
                                      WinHandleFacts& facts) {
    facts.owner_sid_len = 0;
    if (!query_ok) {
        facts.owner_err = error != 0 ? error : kWinInvalidSid;
        return;
    }
    facts.owner_err = kWinInvalidSid;
    if (answer.size() < sizeof(std::uintptr_t))
        return;
    const auto pointer = detail::load_at<std::uintptr_t>(answer, 0);
    const auto base = reinterpret_cast<std::uintptr_t>(answer.data());
    if (pointer < base || pointer - base > answer.size())
        return;
    const auto sid = answer.subspan(static_cast<std::size_t>(pointer - base));
    if (sid.size() < 8 || sid[0] != 1 || sid[1] > 15)
        return;
    const std::size_t length = 8u + 4u * sid[1];
    if (length > sid.size() || length > facts.owner_sid.size())
        return;
    // Clamped, so the copy stays inside both buffers whatever the check above says.
    std::memcpy(facts.owner_sid.data(), sid.data(),
                std::min({length, sid.size(), facts.owner_sid.size()}));
    facts.owner_sid_len = static_cast<std::uint32_t>(length);
    facts.owner_err = 0;
}

constexpr FieldCause win_cause(std::uint32_t err) {
    return err == kWinAccessDenied ? FieldCause::permission_denied : FieldCause::unreadable;
}

/// IsWow64Process2 answers the process machine only for a WoW64 process. An x64 or x86 host runs
/// every other process natively, so the host's machine is the process's. On any other host (ARM64)
/// a process that is not WoW64 is native or an emulated x64 one, and only `machine_info`, what
/// GetProcessInformation(ProcessMachineTypeInfo) named, tells which; with no answer it is unknown.
inline ProcArch windows_arch(std::uint16_t process_machine, std::uint16_t native_machine,
                             std::uint16_t machine_info) {
    std::uint16_t machine = process_machine;
    if (machine == kMachineUnknown &&
        (native_machine == kMachineAmd64 || native_machine == kMachineI386))
        machine = native_machine;
    else if (machine == kMachineUnknown)
        machine = machine_info;
    switch (machine) {
    case kMachineI386:
        return ProcArch::x86;
    case kMachineAmd64:
        return ProcArch::x64;
    case kMachineArm64:
        return ProcArch::arm64;
    case kMachineArmNt:
        return ProcArch::arm;
    default:
        return ProcArch::unknown;
    }
}

/// FILETIME (100 ns since 1601) to Unix milliseconds; a time before 1970 has no value.
inline Field<std::int64_t> filetime_to_unix_ms(std::int64_t filetime) {
    constexpr std::int64_t kEpochDelta = 116'444'736'000'000'000;
    Field<std::int64_t> out;
    if (filetime >= kEpochDelta)
        out = (filetime - kEpochDelta) / 10'000;
    return out;
}

/// The state of a process from its threads: running when one is ready or on a processor, stopped
/// when every one waits suspended, otherwise sleeping. An entry with no thread records has none.
inline Field<ProcState> windows_proc_state(const SysProcRow& entry) {
    if (entry.threads == 0)
        return std::unexpected(FieldCause::unsupported);
    if (entry.runnable_threads != 0)
        return ProcState::running;
    return entry.suspended_threads == entry.threads ? ProcState::stopped : ProcState::sleeping;
}

/// One row from a snapshot entry and its handle facts (`facts` is null when none were read).
inline void settle_windows_row(const SysProcRow& entry, const WinHandleFacts* facts,
                               ProcessDetail& row, ProcAccessTally& tally) {
    row = ProcessDetail{};
    row.pid = entry.pid;
    row.name = proc_perf::sanitize_comm(binary_header::utf16_to_utf8(entry.name));
    row.ppid = entry.ppid;
    if (entry.create_time_100ns != 0) {
        row.start_token = static_cast<std::uint64_t>(entry.create_time_100ns);
        row.start_unix_ms = filetime_to_unix_ms(entry.create_time_100ns);
    }
    row.cpu_time_100ns = entry.cpu_100ns;
    row.resident_bytes = entry.working_set;
    row.private_bytes = entry.private_bytes;
    row.threads = entry.threads;
    row.handles = entry.handles;
    row.io_read_bytes = entry.io_read_bytes;
    row.io_write_bytes = entry.io_write_bytes;
    row.session_id = entry.session;
    row.state = windows_proc_state(entry);
    row.controlling_tty = std::unexpected(FieldCause::unsupported);
    row.real_uid = std::unexpected(FieldCause::unsupported);
    row.effective_uid = std::unexpected(FieldCause::unsupported);

    if (facts == nullptr || entry.create_time_100ns == 0)
        return; // integrity, elevation, owner and architecture stay unreadable

    const auto handle_fields = [&row](FieldCause cause) {
        row.integrity_rid = std::unexpected(cause);
        row.elevated = std::unexpected(cause);
        row.owner_sid = std::unexpected(cause);
        row.arch = std::unexpected(cause);
    };
    // One failed call: its cause, and one refusal when the OS denied it.
    const auto failed = [&tally](std::uint32_t err) {
        const FieldCause cause = win_cause(err);
        note_cause(tally, cause);
        return cause;
    };

    if (facts->open_err != 0) {
        handle_fields(facts->open_err == kWinInvalidParameter ? FieldCause::exited
                                                              : failed(facts->open_err));
        return;
    }
    if (facts->times_err != 0) { // identity not established: no handle value is attached
        handle_fields(failed(facts->times_err));
        return;
    }
    if (facts->creation_filetime != static_cast<std::uint64_t>(entry.create_time_100ns)) {
        handle_fields(FieldCause::exited); // the listed process is gone; this handle is another one
        return;
    }
    if (facts->token_err != 0) {
        const FieldCause cause = failed(facts->token_err);
        row.integrity_rid = std::unexpected(cause);
        row.elevated = std::unexpected(cause);
        row.owner_sid = std::unexpected(cause);
    } else {
        if (facts->integrity_err != 0)
            row.integrity_rid = std::unexpected(failed(facts->integrity_err));
        else
            row.integrity_rid = facts->integrity_rid;
        if (facts->elevation_err != 0)
            row.elevated = std::unexpected(failed(facts->elevation_err));
        else
            row.elevated = facts->elevated;
        // A SID that does not format stays `unreadable`: never an empty string.
        if (facts->owner_err != 0)
            row.owner_sid = std::unexpected(failed(facts->owner_err));
        else if (facts->owner_sid_len <= kMaxSidBytes)
            if (auto text = format_sid(std::span{facts->owner_sid}.first(facts->owner_sid_len)))
                row.owner_sid = std::move(*text);
    }
    if (facts->wow64_err != 0)
        row.arch = std::unexpected(failed(facts->wow64_err));
    else
        row.arch = windows_arch(facts->process_machine, facts->native_machine, facts->machine_info);
}

/// The list over a walk: `facts` is called once for each row that has a create time, and
/// `out_of_time` is asked before each process. A malformed walk answers not listed with NO rows; the
/// row cap keeps its rows and sets `truncated`. With `only` (the walk was parsed for that pid) a
/// pid the walk does not hold is one `exited` and no row, never the fault of an empty host.
inline ProcessDetailList
assemble_windows_list(const SysProcWalk& walk, const std::function<bool()>& out_of_time,
                      const std::function<WinHandleFacts(std::uint32_t pid)>& facts,
                      std::optional<std::uint32_t> only) {
    ProcessDetailList out;
    if (walk.end == WalkEnd::malformed) {
        out.fault = ListFault::malformed;
        out.list_error = kWinInvalidData;
        return out;
    }
    out.listed = true;
    out.truncated = walk.end == WalkEnd::row_cap;
    ProcAccessTally tally;
    out.rows.reserve(walk.rows.size());
    for (const SysProcRow& entry : walk.rows) {
        if (entry.pid == 0)
            continue; // the Idle entry is not a process
        if (out_of_time()) {
            out.cut_time_budget = true;
            break;
        }
        ProcessDetail row;
        if (entry.create_time_100ns != 0) {
            const WinHandleFacts read = facts(entry.pid);
            settle_windows_row(entry, &read, row, tally);
        } else {
            settle_windows_row(entry, nullptr, row, tally);
        }
        out.rows.push_back(std::move(row));
    }
    if (out.rows.empty() && !out.cut_time_budget && only) {
        out.exited = 1;
        return out;
    }
    if (out.rows.empty() && !out.cut_time_budget) { // the Idle entry alone: a real one holds the caller
        out = {};
        out.fault = ListFault::empty;
        return out;
    }
    out.refused = tally.refused;
    return out;
}

inline ProcessDetailList
assemble_windows_list(const SysProcWalk& walk, const std::function<bool()>& out_of_time,
                      const std::function<WinHandleFacts(std::uint32_t pid)>& facts) {
    return assemble_windows_list(walk, out_of_time, facts, std::nullopt);
}

/// The list over a fetch: a failed fetch is not listed and carries its own fault and code.
inline ProcessDetailList
assemble_windows_list(const SnapshotFetch& fetch, const std::function<bool()>& out_of_time,
                      const std::function<WinHandleFacts(std::uint32_t pid)>& facts,
                      std::optional<std::uint32_t> only) {
    if (fetch.fault != ListFault::none) {
        ProcessDetailList out;
        out.fault = fetch.fault;
        out.list_error = fetch.os_error;
        return out;
    }
    return assemble_windows_list(
        parse_system_process_buffer(fetch.bytes, reinterpret_cast<std::uintptr_t>(fetch.bytes.data()),
                                    kMaxProcessDetailRows, only),
        out_of_time, facts, only);
}

inline ProcessDetailList
assemble_windows_list(const SnapshotFetch& fetch, const std::function<bool()>& out_of_time,
                      const std::function<WinHandleFacts(std::uint32_t pid)>& facts) {
    return assemble_windows_list(fetch, out_of_time, facts, std::nullopt);
}

#if defined(_WIN32)

// ── the snapshot fetch ──────────────────────────────────────────────────────

// winternl.h publishes only part of SYSTEM_PROCESS_INFORMATION: CreateTime, UserTime and
// KernelTime sit inside its Reserved1 block and rest on the documented, Vista-stable layout. These
// pin the published members to the walker's offsets, so an SDK divergence fails the build.
static_assert(sizeof(void*) == 8, "the process snapshot offsets are the x64 layout");
static_assert(offsetof(SYSTEM_PROCESS_INFORMATION, NumberOfThreads) == sysproc::kNumberOfThreads);
static_assert(offsetof(SYSTEM_PROCESS_INFORMATION, ImageName) == sysproc::kImageNameLength);
static_assert(offsetof(SYSTEM_PROCESS_INFORMATION, UniqueProcessId) == sysproc::kUniqueProcessId);
static_assert(offsetof(SYSTEM_PROCESS_INFORMATION, HandleCount) == sysproc::kHandleCount);
static_assert(offsetof(SYSTEM_PROCESS_INFORMATION, SessionId) == sysproc::kSessionId);
static_assert(offsetof(SYSTEM_PROCESS_INFORMATION, PrivatePageCount) == sysproc::kPrivatePageCount);
static_assert(sizeof(SYSTEM_THREAD_INFORMATION) == systhread::kSize);
static_assert(offsetof(SYSTEM_THREAD_INFORMATION, ThreadState) == systhread::kState);
static_assert(offsetof(SYSTEM_THREAD_INFORMATION, WaitReason) == systhread::kWaitReason);
#if defined(__MINGW32__) // mingw's winternl.h (the syntax check) names the same members otherwise
static_assert(offsetof(SYSTEM_PROCESS_INFORMATION, VirtualMemoryCounters) +
                  offsetof(VM_COUNTERS, WorkingSetSize) ==
              sysproc::kWorkingSetSize);
static_assert(offsetof(SYSTEM_PROCESS_INFORMATION, IoCounters) == 208);
#else
static_assert(offsetof(SYSTEM_PROCESS_INFORMATION, WorkingSetSize) == sysproc::kWorkingSetSize);
static_assert(offsetof(SYSTEM_PROCESS_INFORMATION, Reserved7) == 208); // the I/O counters
#endif

/// NtQuerySystemInformation(SystemProcessInformation) in a buffer of its own, or why there is none.
/// The name pointers inside are absolute pointers into the returned buffer.
inline SnapshotFetch fetch_process_snapshot() {
    using NtQsiFn = NTSTATUS(WINAPI*)(SYSTEM_INFORMATION_CLASS, PVOID, ULONG, PULONG);
    using ToDosErrorFn = ULONG(WINAPI*)(NTSTATUS);
    static const ToDosErrorFn to_dos_error = []() -> ToDosErrorFn {
        HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
        return ntdll ? reinterpret_cast<ToDosErrorFn>(
                           ::GetProcAddress(ntdll, "RtlNtStatusToDosError"))
                     : nullptr;
    }();
    static const NtQsiFn nt_qsi = []() -> NtQsiFn {
        HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
        return ntdll ? reinterpret_cast<NtQsiFn>(
                           ::GetProcAddress(ntdll, "NtQuerySystemInformation"))
                     : nullptr;
    }();
    if (!nt_qsi)
        return {ListFault::os_error, static_cast<int>(ERROR_PROC_NOT_FOUND), {}};
    return fetch_snapshot_with(
        [](unsigned char* buf, std::size_t size, std::uint64_t& needed) {
            ULONG wanted = 0;
            const NTSTATUS status =
                nt_qsi(SystemProcessInformation, buf, static_cast<ULONG>(size), &wanted);
            needed = wanted;
            return static_cast<std::int32_t>(status);
        },
        [](std::int32_t status) {
            return to_dos_error ? static_cast<int>(to_dos_error(static_cast<NTSTATUS>(status)))
                                : static_cast<int>(ERROR_GEN_FAILURE);
        });
}

/// The snapshot bytes alone, empty on any failure: for a caller that names no cause.
inline std::vector<unsigned char> fetch_system_process_snapshot() {
    return fetch_process_snapshot().bytes;
}

#endif // defined(_WIN32)

} // namespace yuzu::shared
