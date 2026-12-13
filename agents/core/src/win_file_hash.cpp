// win_file_hash.cpp -- hash_file_handle_bounded(): bounded, cancellable SHA-256 of a file the caller holds
// open. See yuzu/agent/win_file_hash.hpp for what one call does, what it refuses and why this lives in
// agent-core.

#include <yuzu/agent/win_file_hash.hpp>

#include "win_bounded_run.hpp"

#include <bounded_file_hash.hpp>
#include <fs_walk_win.hpp> // content_read_refusal: pure above its Windows guard

#include <algorithm>
#include <cstddef>
#include <utility>

namespace yuzu::agent::win {

namespace {

namespace fr = yuzu::shared::fs_read;
using Outcome = HandleHashOutcome;

// The OS errors every open and read can answer that keep a value of their own (static_asserted against
// the SDK in the Windows section).
constexpr std::uint32_t kErrorAccessDenied = 5;      // ERROR_ACCESS_DENIED
constexpr std::uint32_t kErrorSharingViolation = 32; // ERROR_SHARING_VIOLATION
constexpr std::uint32_t kErrorLockViolation = 33;    // ERROR_LOCK_VIOLATION

/// The outcome of a failed OS call: a refusal for rights or for another handle's hold keeps its own value
/// at every stage; any other code is the stage's `otherwise`, and the caller keeps the code.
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

/// The refusal a handle's facts call for, from its attributes alone; nullopt when it may be read.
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

/// Everything a call does after the handle is duplicated, on the bounded worker. `stop_at` is the call's
/// own deadline, checked between chunks; `cancel` may be null.
HandleHashResult hash_open_file(const HandleHashOps& ops, std::uint64_t max_bytes,
                                yuzu::shared::HashClock::time_point stop_at, const std::atomic<bool>* cancel) {
    HandleHashResult out;
    const auto stop = [&out](Outcome why, std::uint32_t os_error = 0) {
        out.outcome = why;
        out.os_error = os_error;
        return out;
    };
    const auto cancelled = [cancel] { return cancel != nullptr && cancel->load(); };
    if (cancelled())
        return stop(Outcome::cancelled);

    std::uint32_t err = 0;
    const auto held = ops.held_facts(err);
    if (!held)
        return stop(outcome_of(err, Outcome::unknown), err);
    // Judged on the held handle's attributes BEFORE any data-right open.
    if (const auto why = refusal_of(*held))
        return stop(*why);
    if (held->stamp.size > max_bytes)
        return stop(Outcome::oversize);

    // The ONE data-right open, then the same judgment on the handle the reads will use: a file can gain
    // a recall attribute between the first judgment and the open.
    err = ops.reopen();
    if (err != 0)
        return stop(outcome_of(err, Outcome::reopen_failed), err);
    const auto data = ops.data_facts(err);
    if (!data)
        return stop(outcome_of(err, Outcome::unknown), err);
    if (const auto why = refusal_of(*data))
        return stop(*why);
    // The reopened handle must be the file the caller holds.
    if (data->stamp.dev != held->stamp.dev || data->stamp.id != held->stamp.id)
        return stop(Outcome::changed);
    if (data->stamp.size > max_bytes)
        return stop(Outcome::oversize);

    // Sequential 64 KiB chunks. The OS is trusted for the shape of its answer, never for the bound: a count
    // past the request is clamped to it, and a request one byte past the stamped size is how a file that
    // grew is seen.
    const std::uint64_t size = data->stamp.size;
    std::uint64_t at = 0;
    Outcome cause = Outcome::read_failed; // why `read` last answered -1
    std::uint32_t cause_error = 0;
    const auto read = [&](unsigned char* buf, std::size_t len) -> long long {
        if (cancelled()) {
            cause = Outcome::cancelled;
            return -1;
        }
        const std::uint64_t left = size - at;
        const std::size_t want = left < len ? static_cast<std::size_t>(left) + 1 : len;
        std::uint32_t read_error = 0;
        const auto got = ops.read(at, reinterpret_cast<char*>(buf), want, read_error);
        if (!got) {
            cause = outcome_of(read_error, Outcome::read_failed);
            cause_error = read_error;
            return -1;
        }
        const std::size_t n = (std::min)(*got, want);
        if (n > left) { // the file ran past its stamped size
            cause = Outcome::changed;
            return -1;
        }
        at += n;
        return static_cast<long long>(n);
    };
    const auto hashed = yuzu::shared::hash_stream_bounded(read, max_bytes, stop_at);
    out.bytes_hashed = at;
    switch (hashed.status) {
    case yuzu::shared::HashStatus::ok:
        break;
    case yuzu::shared::HashStatus::unreadable:
        return stop(cause, cause_error);
    case yuzu::shared::HashStatus::timeout:
        return stop(Outcome::timeout);
    case yuzu::shared::HashStatus::oversize:
        return stop(Outcome::oversize);
    default:
        return stop(Outcome::unknown);
    }
    if (at != size) // the file ended short of its stamp
        return stop(Outcome::changed);
    // The stamp again after the last read: any difference means the bytes read are not one version of the file.
    const auto after = ops.data_facts(err);
    if (!after)
        return stop(outcome_of(err, Outcome::unknown), err);
    if (after->stamp != data->stamp)
        return stop(Outcome::changed);
    out.outcome = Outcome::ok;
    out.hex = hashed.hex;
    out.stamp = data->stamp;
    return out;
}

/// The one flow behind the exported function and the test seam. The driver is instantiated here so every
/// byte the detached thread runs is agent-core text.
HandleHashResult run(SingleFlightSlot& slot, HandleHashOps ops, std::uint64_t max_bytes,
                     std::chrono::milliseconds deadline, std::shared_ptr<const std::atomic<bool>> cancel) {
    deadline = (std::min)(deadline, kHandleHashDeadlineCeiling);
    // Taken before the driver's own, so the worker's loop ends no later than the driver gives up.
    const auto stop_at = yuzu::shared::HashClock::now() + deadline;
    // The worker owns its copies of everything it touches: it can outlive this call. One call in flight:
    // a second answers Busy at once and starts no worker.
    auto flight = ::yuzu::agent::detail::bounded_single_flight(
        slot, deadline, SlotWait::none,
        [ops = std::move(ops), max_bytes, stop_at, cancel = std::move(cancel)] {
            return hash_open_file(ops, max_bytes, stop_at, cancel.get());
        });
    HandleHashResult out = flight.value ? std::move(*flight.value) : HandleHashResult{};
    out.status = flight.status; // a call that did not complete keeps no answer
    return out;
}

} // namespace

HandleHashResult hash_file_handle_bounded(void* /*file_handle*/, std::uint64_t /*max_bytes*/,
                                          std::chrono::milliseconds /*deadline*/,
                                          std::shared_ptr<const std::atomic<bool>> /*cancel*/,
                                          HashIoMode /*io_mode*/) {
    // This build has no handle to hash: answered before any worker starts.
    HandleHashResult out;
    out.status = BoundedStatus::Completed;
    out.outcome = HandleHashOutcome::unsupported;
    return out;
}

HandleHashResult hash_file_handle_for_test(SingleFlightSlot& slot, HandleHashOps ops, std::uint64_t max_bytes,
                                           std::chrono::milliseconds deadline,
                                           std::shared_ptr<const std::atomic<bool>> cancel) {
    return run(slot, std::move(ops), max_bytes, deadline, std::move(cancel));
}

} // namespace yuzu::agent::win
