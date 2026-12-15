// win_file_ea.cpp -- read_tag_ea_bounded() and write_tag_ea_bounded(): bounded read and write of the one file
// tag attribute on a file the caller holds open. See yuzu/agent/win_file_ea.hpp for what one call does, what it
// refuses and why this lives in agent-core.

#include <yuzu/agent/win_file_ea.hpp>

#include "win_bounded_run.hpp"

#include <fs_walk_win.hpp> // content_read_refusal: pure above its Windows guard
#include <ntfs_ea_parsers.hpp>

#include <algorithm>
#include <chrono>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace yuzu::agent::win {

namespace {

namespace fr = yuzu::shared::fs_read;
using Outcome = FileEaOutcome;
using Clock = std::chrono::steady_clock;

// The OS errors every open and query can answer that keep a value of their own.
constexpr std::uint32_t kErrorAccessDenied = 5;      // ERROR_ACCESS_DENIED
constexpr std::uint32_t kErrorSharingViolation = 32; // ERROR_SHARING_VIOLATION
constexpr std::uint32_t kErrorLockViolation = 33;    // ERROR_LOCK_VIOLATION

/// The outcome of a failed OS call: a refusal for rights or for another handle's hold keeps its own value at
/// every stage; any other code is the stage's `otherwise`, and the result keeps the code.
[[nodiscard]] constexpr Outcome outcome_of(std::uint32_t os_error, Outcome otherwise) noexcept {
    switch (os_error) {
    case kErrorAccessDenied:
        return Outcome::access_denied;
    case kErrorSharingViolation:
    case kErrorLockViolation:
        return Outcome::sharing_violation;
    default:
        return otherwise;
    }
}

/// The refusal a handle's facts call for, from its attributes alone; nullopt when it may be used.
[[nodiscard]] std::optional<Outcome> refusal_of(const HandleHashFacts& facts) noexcept {
    if (!facts.disk_file)
        return Outcome::not_regular;
    switch (yuzu::shared::fs_walk::content_read_refusal(facts.attributes)) {
    case fr::ReadStatus::not_regular:
        return Outcome::not_regular;
    case fr::ReadStatus::placeholder:
        return Outcome::placeholder;
    case fr::ReadStatus::link:
        return Outcome::link;
    default:
        return std::nullopt;
    }
}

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
    if (const auto why = refusal_of(*held))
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
    if (const auto why = refusal_of(*ea))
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
};

/// The one set of one record, then the stamp again. The call's own stop point is checked first: a worker that
/// the driver has already given up on sets nothing. The set moves the change time, so the stamp after it holds
/// when the file is still the one that was hashed (volume, id, size and last-write time as `expected` had them).
FileEaResult set_flow(const FileEaOps& ops, std::string_view record, const fr::FileStamp& expected,
                      Clock::time_point stop_at) {
    namespace ea = yuzu::shared::ntfs_ea;
    if (Clock::now() >= stop_at)
        return answer(Outcome::timeout);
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
    return set_flow(ops, *record, request.expected, stop_at);
}

/// One call, built on the calling thread. The worker owns it: it can outlive the call.
struct Call {
    std::unique_ptr<FileEaOps> ops;
    std::optional<WriteRequest> write; ///< empty for a read
};

FileEaResult run_flow(const Call& call, Clock::time_point stop_at) {
    return call.write ? write_flow(*call.ops, *call.write, stop_at) : read_flow(*call.ops, stop_at);
}

/// What a write passes to `run`: borrowed for the call, copied into the worker's own state on the calling thread.
struct WriteView {
    std::string_view value;
    const fr::FileStamp& expected;
};

/// The one flow behind the exported functions and the test seams. The driver is instantiated here so every
/// byte the detached thread runs is agent-core text. `make` builds the ops on the calling thread, and the
/// write request (if any) is copied there too: a setup that throws (std::bad_alloc) or builds no ops answers
/// Rejected with no worker started (ADR-3008 D2).
template <typename Make>
FileEaResult run(SingleFlightSlot& slot, Make&& make, const WriteView* write, std::chrono::milliseconds deadline) {
    // Both ends: a huge budget would overflow the clock below, and so would the most negative one.
    deadline = (std::clamp)(deadline, std::chrono::milliseconds::zero(), kFileEaDeadline);
    // Taken before the driver's own, so the worker's checks end no later than the driver gives up.
    const auto stop_at = Clock::now() + deadline;
    auto call = detail::contained_setup([&make, write] {
        Call built{make(), std::nullopt};
        if (write)
            built.write = WriteRequest{std::string(write->value), write->expected};
        return built;
    });
    if (!call || !call->ops)
        return FileEaResult{};
    // One call in flight; a second waits inside its own deadline. The worker owns everything it touches.
    auto flight = ::yuzu::agent::detail::bounded_single_flight(
        slot, deadline, SlotWait::within_deadline, [call = std::move(*call), stop_at]() mutable {
            // Moved into a local: the ops (and with them both handles) end with this body, before the driver
            // frees the slot, however late the OS returns. A moved-from unique_ptr is empty, so no other copy
            // of the closures is left to close them later or elsewhere.
            const Call mine = std::move(call);
            try {
                return run_flow(mine, stop_at);
            } catch (...) {
                return answer(Outcome::unknown); // a throw in the worker is never read as a timeout
            }
        });
    FileEaResult out = flight.value ? std::move(*flight.value) : FileEaResult{};
    out.status = flight.status; // a call that did not complete keeps no answer
    return out;
}

} // namespace

FileEaResult read_tag_ea_for_test(SingleFlightSlot& slot, const FileEaSetup& setup,
                                  std::chrono::milliseconds deadline) {
    return run(slot, setup, nullptr, deadline);
}

FileEaResult write_tag_ea_for_test(SingleFlightSlot& slot, const FileEaSetup& setup, std::string_view value,
                                   const fr::FileStamp& expected, std::chrono::milliseconds deadline) {
    if (value.empty() || value.size() > kFileTagEaMaxValueBytes) { // an empty set would delete the attribute
        FileEaResult refused = answer(Outcome::invalid_value);
        refused.status = BoundedStatus::Completed;
        return refused;
    }
    const WriteView write{value, expected};
    return run(slot, setup, &write, deadline);
}

} // namespace yuzu::agent::win
