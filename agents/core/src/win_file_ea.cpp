// win_file_ea.cpp -- read_tag_ea_bounded() and write_tag_ea_bounded(): bounded read and write of the one file
// tag attribute on a file the caller holds open. See yuzu/agent/win_file_ea.hpp for what one call does, what it
// refuses and why this lives in agent-core.

#include <yuzu/agent/win_file_ea.hpp>

#include "bounded_run.hpp"
#include "win_held_file.hpp" // duplicate_held, facts_of (Windows only)

#include <fs_walk_win.hpp> // content_read_refusal: pure above its Windows guard
#include <ntfs_ea_parsers.hpp>
#ifdef _WIN32
#include <win_no_reparse_open.hpp> // NoReparseHandle: the owner of each handle
#endif

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstring>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <span>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace yuzu::agent::win {

namespace {

namespace fr = yuzu::shared::fs_read;
using Outcome = FileEaOutcome;
using Clock = std::chrono::steady_clock;

using detail::kErrorAccessDenied;
using detail::kErrorLockViolation;
using detail::kErrorSharingViolation;
using detail::outcome_of;
using detail::refusal_of;

[[nodiscard]] FileEaResult answer(Outcome why, std::uint32_t os_error = 0, std::uint32_t nt_status = 0) {
    FileEaResult out;
    out.outcome = why;
    out.os_error = os_error;
    out.nt_status = nt_status;
    return out;
}

/// What the first stage of a call yields: the facts of a handle that may be used, or the answer to give.
using Judged = std::expected<HandleHashFacts, FileEaResult>;

/// The held handle's facts, judged on its attributes BEFORE any attribute-right open.
Judged judge_held(const FileEaOps& ops) {
    const auto held = ops.held_facts();
    if (!held)
        return std::unexpected(answer(outcome_of(held.error(), Outcome::unknown), held.error()));
    if (const auto why = refusal_of<Outcome>(*held))
        return std::unexpected(answer(*why));
    return *held;
}

/// The ONE attribute-right open, then the same judgment on the handle the queries will use: a file can gain a
/// recall attribute between the first judgment and the open. The reopened handle must be the file the caller
/// holds. `stop_at` is the call's own deadline, checked before the open.
Judged open_judged(const FileEaOps& ops, const HandleHashFacts& held, Clock::time_point stop_at) {
    if (Clock::now() >= stop_at)
        return std::unexpected(answer(Outcome::timeout));
    if (const auto err = ops.reopen(); err != 0)
        return std::unexpected(answer(outcome_of(err, Outcome::reopen_failed), err));
    auto ea = ops.ea_facts();
    if (!ea)
        return std::unexpected(answer(outcome_of(ea.error(), Outcome::unknown), ea.error()));
    if (const auto why = refusal_of<Outcome>(*ea))
        return std::unexpected(answer(*why));
    if (ea->stamp.dev != held.stamp.dev || ea->stamp.id != held.stamp.id)
        return std::unexpected(answer(Outcome::changed));
    return *ea;
}

/// What one query answered, decoded over only the bytes the OS says it returned: ok (the value), absent,
/// truncated, unsupported, or query_failed with the status it answered.
FileEaResult decode_reply(const EaQueryReply& reply) {
    namespace ea = yuzu::shared::ntfs_ea;
    switch (ea::classify_ea_status(reply.nt_status)) {
    case ea::EaStatus::success:
        break;
    case ea::EaStatus::no_attribute:
        return answer(Outcome::absent);
    case ea::EaStatus::overflow:
        return answer(Outcome::truncated);
    case ea::EaStatus::not_supported:
        return answer(Outcome::unsupported, 0, reply.nt_status);
    default:
        return answer(Outcome::query_failed, 0, reply.nt_status);
    }
    // Success: a count past the buffer, a zero count, a record that does not decode over the returned bytes
    // (a length reaching past them included) or another attribute's record cannot be trusted.
    const auto bytes = ea::returned_prefix(reply.storage, reply.returned);
    if (!bytes || bytes->empty())
        return answer(Outcome::query_failed, 0, reply.nt_status);
    const auto value = ea::decode_full_ea(*bytes, kFileTagEaName);
    if (!value)
        return answer(Outcome::query_failed, 0, reply.nt_status);
    if (value->empty()) // the OS answers a zero-length value for an attribute that is not there
        return answer(Outcome::absent);
    if (value->size() > kFileTagEaMaxValueBytes)
        return answer(Outcome::truncated);
    FileEaResult out = answer(Outcome::ok);
    out.value.assign(*value);
    return out;
}

/// One NtQueryEaFile for the one name, then the stamp again on the same handle: the answer holds only if the
/// file did not move while it was read (`before` is the stamp the handle showed when it was opened). A failed
/// stamp query keeps its cause and code. Shared by the read and the compare before a write.
FileEaResult stamped_query(const FileEaOps& ops, const fr::FileStamp& before) {
    FileEaResult out = decode_reply(ops.query());
    if (out.outcome != Outcome::ok && out.outcome != Outcome::absent && out.outcome != Outcome::truncated)
        return out;
    const auto after = ops.ea_facts();
    if (!after)
        return answer(outcome_of(after.error(), Outcome::unknown), after.error());
    if (after->stamp != before)
        return answer(Outcome::changed);
    out.stamp = after->stamp;
    return out;
}

/// Everything a read does after the handle is duplicated, on the bounded worker.
FileEaResult read_flow(const FileEaOps& ops, Clock::time_point stop_at) {
    const auto held = judge_held(ops);
    if (!held)
        return held.error();
    const auto ea = open_judged(ops, *held, stop_at);
    if (!ea)
        return ea.error();
    return stamped_query(ops, ea->stamp);
}

/// What a write asks: the bytes to store and the stamp the caller's hash returned for the file.
struct WriteRequest {
    std::string value;
    fr::FileStamp expected;
    std::shared_ptr<const std::atomic<bool>> cancel; ///< the caller's stop flag: a copy the worker owns; null never cancels
};

/// The one set of one record, then the stamp again. The call's own stop point is checked first: a worker that
/// the driver has already given up on sets nothing. The set moves the change time, so the stamp after it holds
/// when the file is still the one that was hashed (volume, id, size and last-write time as `expected` had them).
FileEaResult set_flow(const FileEaOps& ops, std::string_view record, const fr::FileStamp& expected,
                      Clock::time_point stop_at, const std::atomic<bool>* cancel) {
    namespace ea = yuzu::shared::ntfs_ea;
    if (Clock::now() >= stop_at)
        return answer(Outcome::timeout);
    // The caller's stop flag, read immediately before the one set. A set already issued to the OS completes.
    if (cancel != nullptr && cancel->load())
        return answer(Outcome::cancelled);
    const auto status = ops.set(record);
    switch (ea::classify_ea_status(status)) {
    case ea::EaStatus::success:
        break;
    case ea::EaStatus::space_full:
        return answer(Outcome::ea_limit, 0, status);
    case ea::EaStatus::access_denied:
        return answer(Outcome::access_denied, 0, status);
    case ea::EaStatus::write_protected:
        return answer(Outcome::read_only, 0, status);
    case ea::EaStatus::sharing_violation:
        return answer(Outcome::sharing_violation, 0, status);
    case ea::EaStatus::not_supported:
        return answer(Outcome::unsupported, 0, status);
    default:
        return answer(Outcome::set_failed, 0, status);
    }
    const auto after = ops.ea_facts();
    if (!after)
        return answer(outcome_of(after.error(), Outcome::unknown), after.error());
    const auto& now = after->stamp;
    if (now.dev != expected.dev || now.id != expected.id || now.size != expected.size ||
        now.mtime_s != expected.mtime_s || now.mtime_ns != expected.mtime_ns)
        return answer(Outcome::changed);
    FileEaResult out = answer(Outcome::ok);
    out.stamp = now;
    return out;
}

/// A write needs the held and the attribute handle to show `expected`, and the bytes stored to differ from
/// `value`; the first thing that is not so answers, and nothing has been written.
FileEaResult write_flow(const FileEaOps& ops, const WriteRequest& request, Clock::time_point stop_at) {
    const auto held = judge_held(ops);
    if (!held)
        return held.error();
    if (held->stamp != request.expected) // before any attribute-right open
        return answer(Outcome::changed);
    const auto ea = open_judged(ops, *held, stop_at);
    if (!ea)
        return ea.error();
    if (ea->stamp != request.expected)
        return answer(Outcome::changed);
    FileEaResult have = stamped_query(ops, request.expected);
    switch (have.outcome) {
    case Outcome::ok:
        if (have.value == request.value) { // already stored: nothing to write
            FileEaResult same = answer(Outcome::unchanged);
            same.stamp = have.stamp;
            return same;
        }
        break;
    case Outcome::absent:
    case Outcome::truncated: // a value that does not fit is replaced, never read
        break;
    default:
        return have; // changed, unsupported, a failed query or stamp: no set
    }
    const auto record = yuzu::shared::ntfs_ea::encode_full_ea(kFileTagEaName, request.value);
    if (!record)
        return answer(Outcome::invalid_value);
    return set_flow(ops, *record, request.expected, stop_at, request.cancel.get());
}

/// One call, built on the calling thread. The worker owns it: it can outlive the call.
struct Call {
    std::unique_ptr<FileEaOps> ops;
    std::optional<WriteRequest> write; ///< empty for a read
};

FileEaResult run_flow(const Call& call, Clock::time_point stop_at) {
    return call.write ? write_flow(*call.ops, *call.write, stop_at) : read_flow(*call.ops, stop_at);
}

/// A value no OS call is made for: an empty one would delete the attribute, and one past the cap is not a tag.
/// Answered Completed, before any setup, handle or worker.
[[nodiscard]] std::optional<FileEaResult> refuse_value(std::string_view value) {
    if (!value.empty() && value.size() <= kFileTagEaMaxValueBytes)
        return std::nullopt;
    FileEaResult out = answer(Outcome::invalid_value);
    out.status = BoundedStatus::Completed;
    return out;
}

/// What a write passes to `run`: borrowed for the call, copied into the worker's own state on the calling thread.
struct WriteView {
    std::string_view value;
    const fr::FileStamp& expected;
    std::shared_ptr<const std::atomic<bool>> cancel;
};

/// The one flow behind the exported functions and the test seams. The driver is instantiated here so every
/// byte the detached thread runs is agent-core text. `make` builds the ops on the calling thread, and the
/// write request (if any) is copied there too: a setup that throws (std::bad_alloc) or builds no ops answers
/// Rejected with no worker started (ADR-3008 D2).
template <typename Make>
FileEaResult run(SingleFlightSlot& slot, Make&& make, const WriteView* write, std::chrono::milliseconds deadline,
                 detail::ExposeView expose) {
    // Both ends: a huge budget would overflow the clock below, and so would the most negative one.
    deadline = (std::clamp)(deadline, std::chrono::milliseconds::zero(), kFileEaDeadline);
    // Taken before the driver's own, so the worker's checks end no later than the driver gives up.
    const auto stop_at = Clock::now() + deadline;
    auto call = bounded_run::contained_setup([&make, write] {
        Call built{make(), std::nullopt};
        if (write)
            built.write = WriteRequest{std::string(write->value), write->expected, write->cancel};
        return built;
    });
    if (!call || !call->ops)
        return FileEaResult{};
    // The setup above is part of the call: the driver gets what is left of the caller's deadline (zero when the
    // setup spent it, which the driver answers TimedOut with no worker), never a fresh whole one.
    const auto left = (std::max)(std::chrono::ceil<std::chrono::milliseconds>(stop_at - Clock::now()),
                                 std::chrono::milliseconds::zero());
    // One call in flight; a second waits inside its own deadline. The worker owns everything it touches.
    auto flight = ::yuzu::agent::detail::bounded_single_flight(
        slot, left, SlotWait::within_deadline, [call = std::move(*call), stop_at, expose = std::move(expose)]() mutable {
            // Moved into a local: the ops (and with them both handles) end with this body, before the driver
            // frees the slot, however late the OS returns. A moved-from unique_ptr is empty, so no other copy
            // of the closures is left to close them later or elsewhere.
            const Call mine = std::move(call);
            try {
                // The cloud-files view of this thread, held for the whole call: a file's recall attributes are
                // judged under it, as the handle hash judges them. A worker that cannot have it judges nothing.
                const std::shared_ptr<void> view = expose ? expose() : nullptr;
                if (expose && !view)
                    return answer(Outcome::unsupported);
                return run_flow(mine, stop_at);
            } catch (...) {
                return answer(Outcome::unknown); // a throw in the worker is never read as a timeout
            }
        });
    FileEaResult out = flight.value ? std::move(*flight.value) : FileEaResult{};
    out.status = flight.status; // a call that did not complete keeps no answer
    return out;
}

#ifdef _WIN32

static_assert(kErrorAccessDenied == ERROR_ACCESS_DENIED);
static_assert(kErrorSharingViolation == ERROR_SHARING_VIOLATION);
static_assert(kErrorLockViolation == ERROR_LOCK_VIOLATION);

namespace ntfs = yuzu::shared::ntfs_ea;

// Process-wide: one attribute call in flight, read or write.
SingleFlightSlot& g_file_ea_slot = bounded_run::new_slot();

/// The NTSTATUS an invalid argument answers (stable value; <ntstatus.h> collides with <winnt.h>'s macros).
constexpr std::uint32_t kNtInvalidParameter = 0xC000000D;

// ntdll's two attribute calls: the SDK's user-mode headers do not declare them, so they are resolved by name,
// once (as resolve_ntcreatefile is in win_no_reparse_open.hpp). A member that is null means this system does
// not export it, and the call that needs it answers `unsupported`.
using NtQueryEaFileFn = NTSTATUS(NTAPI*)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, BOOLEAN, PVOID, ULONG, PULONG,
                                         BOOLEAN);
using NtSetEaFileFn = NTSTATUS(NTAPI*)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG);

struct NtEaApi {
    NtQueryEaFileFn NtQueryEaFile = nullptr;
    NtSetEaFileFn NtSetEaFile = nullptr;
};

const NtEaApi& nt_ea_api() {
    static const NtEaApi api = [] {
        NtEaApi found;
        if (const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll")) {
            found.NtQueryEaFile = reinterpret_cast<NtQueryEaFileFn>(
                reinterpret_cast<void*>(GetProcAddress(ntdll, "NtQueryEaFile")));
            found.NtSetEaFile = reinterpret_cast<NtSetEaFileFn>(
                reinterpret_cast<void*>(GetProcAddress(ntdll, "NtSetEaFile")));
        }
        return found;
    }();
    return api;
}

/// Whole ULONGs for `bytes`: the OS reads and writes the attribute buffers from ULONG-aligned memory.
constexpr std::size_t ulongs_for(std::size_t bytes) noexcept {
    return (bytes + sizeof(ULONG) - 1) / sizeof(ULONG);
}

/// The list that names the one attribute, and the record that sets it at the longest value.
constexpr std::size_t kGetListBytes = ntfs::kGetHeaderBytes + kFileTagEaName.size() + 1;
constexpr std::size_t kSetRecordBytes = ntfs::kFullHeaderBytes + kFileTagEaName.size() + 1 + kFileTagEaMaxValueBytes;
static_assert(!kFileTagEaName.empty() && kFileTagEaName.size() <= ntfs::kMaxNameBytes);
static_assert(kFileTagEaMaxValueBytes <= ntfs::kMaxValueBytes);
static_assert(kEaQueryBufferBytes % sizeof(ULONG) == 0);
// A record for a value of the cap fits the query buffer: only a longer one can be `truncated` by it.
static_assert(kSetRecordBytes <= kEaQueryBufferBytes);

/// Which rights the one attribute-right open asks for.
enum class EaAccess { read, write };

/// What one call owns. The ops hold the only references to it, so the handles close when the ops end: on the
/// worker, inside its body (before the slot is freed, however late the OS returns), or on the calling thread
/// when the worker never ran. The query and set buffers are fixed, zeroed and ULONG-aligned from construction,
/// which is on the calling thread, so no OS call on the worker waits on an allocation of its buffer. The handles
/// are declared last: they close first.
struct OsFile {
    std::array<ULONG, kEaQueryBufferBytes / sizeof(ULONG)> query_buffer{};
    std::array<ULONG, ulongs_for(kGetListBytes)> get_list{};
    std::array<ULONG, ulongs_for(kSetRecordBytes)> set_buffer{};
    ULONG get_list_bytes = 0;
    yuzu::win::NoReparseHandle held; ///< the duplicate of the caller's handle: queried, never written through
    yuzu::win::NoReparseHandle ea;   ///< the ReOpenFile handle: a file object of its own, with its own rights
};

/// The OS calls of one attribute call, over the duplicate `held_in` of the caller's handle. The handle is
/// move-only and is emptied into the one owner at once: a by-value parameter can outlive the call on some
/// ABIs, and a second owner would close it on the calling thread after the worker is done. A throw here
/// (std::bad_alloc) is a setup that failed: the duplicate closes with this parameter, on the calling thread.
std::unique_ptr<FileEaOps> os_ops(yuzu::win::NoReparseHandle held_in, EaAccess access) {
    const auto os = std::make_shared<OsFile>();
    os->held = std::move(held_in);
    const std::string list = ntfs::encode_get_ea(kFileTagEaName).value();
    if (list.size() > sizeof(os->get_list))
        throw std::length_error("attribute list does not fit its buffer");
    std::memcpy(os->get_list.data(), list.data(), list.size());
    os->get_list_bytes = static_cast<ULONG>(list.size());

    auto ops = std::make_unique<FileEaOps>();
    ops->held_facts = [os] { return detail::facts_of(os->held.get()); };
    ops->reopen = [os, access]() -> std::uint32_t {
        // The one attribute-right open. ReOpenFile makes a new file object on the same file, so the caller's
        // handle and position are never used; attribute rights only (no data right), no backup semantics, no
        // privilege.
        DWORD rights = FILE_READ_EA | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
        if (access == EaAccess::write)
            rights |= FILE_WRITE_EA;
        yuzu::win::NoReparseHandle opened{ReOpenFile(os->held.get(), rights,
                                                     FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                                     FILE_FLAG_OPEN_REPARSE_POINT)};
        if (opened.get() == INVALID_HANDLE_VALUE)
            return GetLastError();
        os->ea = std::move(opened);
        return 0;
    };
    ops->ea_facts = [os] { return detail::facts_of(os->ea.get()); };
    ops->query = [os]() -> EaQueryReply {
        const NtEaApi& nt = nt_ea_api();
        if (nt.NtQueryEaFile == nullptr)
            return EaQueryReply{ntfs::kNtEasNotSupported, 0, {}};
        os->query_buffer.fill(0); // nothing of an earlier answer can be read as this one's
        IO_STATUS_BLOCK iosb{};
        const NTSTATUS status = nt.NtQueryEaFile(os->ea.get(), &iosb, os->query_buffer.data(),
                                                 static_cast<ULONG>(sizeof(os->query_buffer)), TRUE,
                                                 os->get_list.data(), os->get_list_bytes, nullptr, TRUE);
        return EaQueryReply{static_cast<std::uint32_t>(status), static_cast<std::uint64_t>(iosb.Information),
                            std::as_bytes(std::span<const ULONG>(os->query_buffer))};
    };
    ops->set = [os](std::string_view record) -> std::uint32_t {
        const NtEaApi& nt = nt_ea_api();
        if (nt.NtSetEaFile == nullptr)
            return ntfs::kNtEasNotSupported;
        if (record.size() > sizeof(os->set_buffer))
            return kNtInvalidParameter;
        os->set_buffer.fill(0);
        std::memcpy(os->set_buffer.data(), record.data(), record.size());
        IO_STATUS_BLOCK iosb{};
        return static_cast<std::uint32_t>(
            nt.NtSetEaFile(os->ea.get(), &iosb, os->set_buffer.data(), static_cast<ULONG>(record.size())));
    };
    return ops;
}

/// One call on the caller's handle: duplicated here, on the calling thread, into an owner, so the worker holds
/// a handle of its own that stays valid however long it lives and whatever the caller does with theirs.
FileEaResult run_on_handle(void* file_handle, EaAccess access, const WriteView* write,
                           std::chrono::milliseconds deadline) {
    auto duplicate = detail::duplicate_held(file_handle);
    if (!duplicate) {
        FileEaResult out = answer(outcome_of(duplicate.error(), Outcome::unknown), duplicate.error());
        out.status = BoundedStatus::Completed;
        return out;
    }
    yuzu::win::NoReparseHandle held = std::move(*duplicate);
    return run(
        g_file_ea_slot, [&held, access] { return os_ops(std::move(held), access); }, write, deadline,
        detail::expose_placeholder_view);
}

#else

/// This build has no handle to read an attribute of: answered before any worker starts.
FileEaResult no_handle_here() {
    FileEaResult out = answer(Outcome::unsupported);
    out.status = BoundedStatus::Completed;
    return out;
}

#endif // _WIN32

} // namespace

FileEaResult read_tag_ea_bounded([[maybe_unused]] void* file_handle,
                                 [[maybe_unused]] std::chrono::milliseconds deadline) {
#ifdef _WIN32
    return run_on_handle(file_handle, EaAccess::read, nullptr, deadline);
#else
    return no_handle_here();
#endif
}

FileEaResult write_tag_ea_bounded([[maybe_unused]] void* file_handle, std::string_view value,
                                  [[maybe_unused]] const fr::FileStamp& expected,
                                  [[maybe_unused]] std::shared_ptr<const std::atomic<bool>> cancel,
                                  [[maybe_unused]] std::chrono::milliseconds deadline) {
    if (auto refused = refuse_value(value))
        return *refused;
#ifdef _WIN32
    const WriteView write{value, expected, std::move(cancel)};
    return run_on_handle(file_handle, EaAccess::write, &write, deadline);
#else
    return no_handle_here();
#endif
}

FileEaResult read_tag_ea_for_test(SingleFlightSlot& slot, const FileEaSetup& setup,
                                  std::chrono::milliseconds deadline) {
    return run(slot, setup, nullptr, deadline, nullptr);
}

FileEaResult read_tag_ea_unexposed_for_test(SingleFlightSlot& slot, const FileEaSetup& setup,
                                            std::chrono::milliseconds deadline) {
    return run(slot, setup, nullptr, deadline, [] { return std::shared_ptr<void>{}; });
}

FileEaResult write_tag_ea_for_test(SingleFlightSlot& slot, const FileEaSetup& setup, std::string_view value,
                                   const fr::FileStamp& expected, std::shared_ptr<const std::atomic<bool>> cancel,
                                   std::chrono::milliseconds deadline) {
    if (auto refused = refuse_value(value))
        return *refused;
    const WriteView write{value, expected, std::move(cancel)};
    return run(slot, setup, &write, deadline, nullptr);
}

} // namespace yuzu::agent::win
