/**
 * test_open_descriptor_hash.cpp -- yuzu::agent::hash_open_descriptor (open_descriptor_hash.hpp).
 *
 * The injected-body cases run on every OS over a slot of their own (win::detail::new_slot(), never
 * destroyed), so the case that blocks a body opens its gate with a ScopeExit and waits for the slot
 * to recover. Ordering comes from promises; anything an abandonable body touches is captured BY
 * VALUE. Nothing here opens a file or another process.
 *
 * TEST-EFFICIENCY JUSTIFICATION (runtime depends on a clock): the deadline on a detached worker is
 * the property under test (a few 200-300 ms waits); no disk, network or process is used.
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/open_descriptor_hash.hpp>

#include "open_descriptor_hash_seam.hpp"
#include "win_bounded_run.hpp" // new_slot (agents/core/src)
#include "test_helpers.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <future>
#include <limits>
#include <memory>
#include <string>

using namespace std::chrono_literals;
using yuzu::agent::BoundedStatus;
using yuzu::agent::DescriptorHashBody;
using yuzu::agent::DescriptorHashRead;
using yuzu::agent::DescriptorHashRequest;
using yuzu::agent::descriptor_hash_deadline;
using yuzu::agent::descriptor_hash_field;
using yuzu::agent::hash_open_descriptor_for_test;
using yuzu::agent::SingleFlightSlot;
using yuzu::shared::DescriptorHashOutcome;
namespace sh = yuzu::shared;

// The numbers ADR-3008 states for this call. A change to one is a change to that document, and it
// fails here until the code and the document agree.
static_assert(yuzu::agent::kDescriptorHashByteCeiling == std::uint64_t{512} * 1024 * 1024);
static_assert(yuzu::agent::kDescriptorHashBaseDeadline == 2000ms);
static_assert(yuzu::agent::kDescriptorHashFloorBytesPerSecond == std::uint64_t{4} * 1024 * 1024);
static_assert(yuzu::agent::kDescriptorHashDeadlineCeiling == 130000ms);

namespace {

SingleFlightSlot& fresh_slot() {
    return yuzu::agent::win::detail::new_slot();
}

DescriptorHashRead completed_with(DescriptorHashOutcome outcome) {
    DescriptorHashRead out;
    out.outcome = outcome;
    return out;
}

bool slot_recovered(SingleFlightSlot& slot) {
    return yuzu::test::spin_until([&slot] {
        return yuzu::agent::hash_open_descriptor_for_test(
                   slot, [](const DescriptorHashRequest&, auto) { return completed_with(DescriptorHashOutcome::ok); },
                   {}, 5000ms)
                   .status == BoundedStatus::Completed;
    });
}

} // namespace

TEST_CASE("a default DescriptorHashRead is not an answer", "[open_descriptors][bounded_os_call][agent]") {
    const DescriptorHashRead read;
    CHECK(read.status != BoundedStatus::Completed);
    CHECK(read.outcome == DescriptorHashOutcome::failed);
    CHECK(read.hex.empty());
    CHECK_FALSE(read.from_cache);
}

TEST_CASE("the test seam hands back the injected answer as Completed",
          "[open_descriptors][bounded_os_call][agent]") {
    SingleFlightSlot& slot = fresh_slot();
    const auto read = hash_open_descriptor_for_test(
        slot,
        [](const DescriptorHashRequest& request, auto) {
            DescriptorHashRead out = completed_with(DescriptorHashOutcome::ok);
            out.hex = std::string(64, 'a');
            out.bytes = request.pid; // proves the request reaches the body
            return out;
        },
        DescriptorHashRequest{.pid = 7}, 5000ms);
    REQUIRE(read.status == BoundedStatus::Completed);
    CHECK(read.outcome == DescriptorHashOutcome::ok);
    CHECK(read.bytes == 7);
    CHECK(descriptor_hash_field(read) == std::string(64, 'a'));
}

TEST_CASE("a never-returning hash times out, then Abandoned without a body, then recovers",
          "[open_descriptors][bounded_os_call][agent]") {
    SingleFlightSlot& slot = fresh_slot();
    std::promise<void> gate;
    bool gate_open = false;
    const auto release = [&] {
        if (!gate_open) {
            gate_open = true;
            gate.set_value();
        }
    };
    // A failing REQUIRE must not leave a worker wedged on the slot.
    yuzu::test::ScopeExit opener{release};
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto calls = std::make_shared<std::atomic<int>>(0);
    const DescriptorHashBody stalled = [opened = gate.get_future().share(), entered, calls](
                                           const DescriptorHashRequest&, auto) {
        if (++*calls == 1)
            entered->set_value();
        opened.wait();
        return completed_with(DescriptorHashOutcome::ok);
    };

    const auto first = hash_open_descriptor_for_test(slot, stalled, {}, 200ms);
    CHECK(first.status == BoundedStatus::TimedOut);
    CHECK(first.outcome == DescriptorHashOutcome::failed); // never "ok, nothing to say"
    CHECK(first.hex.empty());
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    const auto second = hash_open_descriptor_for_test(slot, stalled, {}, 5000ms);
    CHECK(second.status == BoundedStatus::Abandoned);
    CHECK(calls->load() == 1); // the second call started no body
    CHECK(descriptor_hash_field(second) == "hash_unavailable:abandoned_call_pending");

    release();
    CHECK(slot_recovered(slot));
}

TEST_CASE("a zero or negative deadline starts no body and a huge one is clamped",
          "[open_descriptors][bounded_os_call][agent]") {
    SingleFlightSlot& slot = fresh_slot();
    auto calls = std::make_shared<std::atomic<int>>(0);
    const DescriptorHashBody counted = [calls](const DescriptorHashRequest&, auto) {
        ++*calls;
        return completed_with(DescriptorHashOutcome::ok);
    };
    CHECK(hash_open_descriptor_for_test(slot, counted, {}, 0ms).status == BoundedStatus::TimedOut);
    CHECK(hash_open_descriptor_for_test(slot, counted, {}, -5ms).status == BoundedStatus::TimedOut);
    CHECK(hash_open_descriptor_for_test(slot, counted, {}, std::chrono::milliseconds::min()).status ==
          BoundedStatus::TimedOut);
    CHECK(calls->load() == 0);

    // The largest deadline is the ceiling: the body is told to stop no later than that, and a healthy
    // call completes (no overflow in the addition to the clock).
    auto stop = std::make_shared<std::chrono::steady_clock::time_point>();
    const auto before = std::chrono::steady_clock::now();
    const auto read = hash_open_descriptor_for_test(
        slot,
        [stop](const DescriptorHashRequest&, std::chrono::steady_clock::time_point stop_at) {
            *stop = stop_at;
            return completed_with(DescriptorHashOutcome::ok);
        },
        {}, std::chrono::milliseconds::max());
    REQUIRE(read.status == BoundedStatus::Completed);
    CHECK(*stop > before);
    CHECK(*stop <= std::chrono::steady_clock::now() + yuzu::agent::kDescriptorHashDeadlineCeiling);
}

TEST_CASE("the request's byte limit is clamped to the ceiling before the body sees it",
          "[open_descriptors][bounded_os_call][agent]") {
    SingleFlightSlot& slot = fresh_slot();
    auto seen = std::make_shared<std::uint64_t>(0);
    const DescriptorHashBody record = [seen](const DescriptorHashRequest& request, auto) {
        *seen = request.max_bytes;
        return completed_with(DescriptorHashOutcome::ok);
    };
    const auto ask = [&](std::uint64_t max_bytes) {
        DescriptorHashRequest request;
        request.max_bytes = max_bytes;
        REQUIRE(hash_open_descriptor_for_test(slot, record, request, 5000ms).status == BoundedStatus::Completed);
        return *seen;
    };
    CHECK(ask(std::numeric_limits<std::uint64_t>::max()) == yuzu::agent::kDescriptorHashByteCeiling);
    CHECK(ask(yuzu::agent::kDescriptorHashByteCeiling + 1) == yuzu::agent::kDescriptorHashByteCeiling);
    CHECK(ask(yuzu::agent::kDescriptorHashByteCeiling) == yuzu::agent::kDescriptorHashByteCeiling);
    CHECK(ask(4096) == 4096);
    CHECK(ask(0) == 0); // a limit of nothing is kept: only an empty file then hashes
}

TEST_CASE("a caller queued behind a running hash is answered inside its own deadline",
          "[open_descriptors][bounded_os_call][agent]") {
    SingleFlightSlot& slot = fresh_slot();
    std::promise<void> gate;
    bool gate_open = false;
    const auto release = [&] {
        if (!gate_open) {
            gate_open = true;
            gate.set_value();
        }
    };
    yuzu::test::ScopeExit opener{release};
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto calls = std::make_shared<std::atomic<int>>(0);
    const DescriptorHashBody running = [opened = gate.get_future().share(), entered, calls](
                                           const DescriptorHashRequest&, auto) {
        if (++*calls == 1)
            entered->set_value();
        opened.wait();
        return completed_with(DescriptorHashOutcome::ok);
    };
    // The first call is healthy and well inside its own deadline when the second one asks.
    auto first = std::async(std::launch::async,
                            [&] { return hash_open_descriptor_for_test(slot, running, {}, 60s); });
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    const auto begun = std::chrono::steady_clock::now();
    const auto queued = hash_open_descriptor_for_test(slot, running, {}, 300ms);
    const auto waited = std::chrono::steady_clock::now() - begun;
    CHECK(queued.status == BoundedStatus::Busy); // it waited for the slot, then gave up on it
    CHECK(waited >= 250ms);                     // the wait is inside the call and spends its deadline
    CHECK(waited < 30s);                        // never the first call's deadline
    CHECK(calls->load() == 1);

    release();
    CHECK(first.get().status == BoundedStatus::Completed);
}

TEST_CASE("descriptor_hash_field gives a digest only for a completed ok answer",
          "[open_descriptors][bounded_os_call][agent]") {
    const std::string digest(64, 'b');

    // Every status that is not Completed carries the driver's cause, whatever else is set.
    for (const auto status : {BoundedStatus::TimedOut, BoundedStatus::Busy, BoundedStatus::Abandoned,
                              BoundedStatus::Rejected}) {
        DescriptorHashRead read;
        read.status = status;
        read.outcome = DescriptorHashOutcome::ok;
        read.hex = digest;
        const std::string field = descriptor_hash_field(read);
        INFO(static_cast<int>(status));
        CHECK(field == sh::hash_unavailable(yuzu::agent::bounded_cause(status)));
        CHECK(field.find(digest) == std::string::npos);
    }
    DescriptorHashRead timed;
    timed.status = BoundedStatus::TimedOut;
    CHECK(descriptor_hash_field(timed) == "hash_unavailable:deadline_exceeded");
    timed.status = BoundedStatus::Busy;
    CHECK(descriptor_hash_field(timed) == "hash_unavailable:call_in_progress");

    DescriptorHashRead ok;
    ok.status = BoundedStatus::Completed;
    ok.outcome = DescriptorHashOutcome::ok;
    ok.hex = digest;
    CHECK(descriptor_hash_field(ok) == digest);
    ok.hex.clear(); // an ok answer without a digest is not an answer
    CHECK(descriptor_hash_field(ok) == "hash_unavailable:failed");

    // Every refusal carries its own token, and a digest set beside one is never shown.
    for (int i = 0; i <= static_cast<int>(DescriptorHashOutcome::failed); ++i) {
        const auto outcome = static_cast<DescriptorHashOutcome>(i);
        if (outcome == DescriptorHashOutcome::ok)
            continue;
        DescriptorHashRead refused;
        refused.status = BoundedStatus::Completed;
        refused.outcome = outcome;
        refused.hex = digest;
        INFO(sh::descriptor_hash_cause(outcome));
        CHECK(descriptor_hash_field(refused) ==
              "hash_unavailable:" + std::string{sh::descriptor_hash_cause(outcome)});
    }
}

TEST_CASE("descriptor_hash_deadline is the base plus the bytes at the floor rate, at most the ceiling",
          "[open_descriptors][bounded_os_call][agent]") {
    constexpr std::uint64_t kMiB = 1024 * 1024;
    CHECK(descriptor_hash_deadline(0) == 2000ms);
    CHECK(descriptor_hash_deadline(1) == 2001ms); // rounded up, never truncated to the base
    CHECK(descriptor_hash_deadline(4 * kMiB) == 3000ms);
    CHECK(descriptor_hash_deadline(4 * kMiB + 1) == 3001ms);
    CHECK(descriptor_hash_deadline(64 * kMiB) == 18000ms);
    CHECK(descriptor_hash_deadline(yuzu::agent::kDescriptorHashByteCeiling) == 130000ms);
    CHECK(descriptor_hash_deadline(yuzu::agent::kDescriptorHashByteCeiling + 1) == 130000ms);
    CHECK(descriptor_hash_deadline(std::numeric_limits<std::uint64_t>::max()) == 130000ms);

    // Never shorter for a larger file, and never past the ceiling.
    std::chrono::milliseconds last{0};
    for (std::uint64_t size = 0; size <= yuzu::agent::kDescriptorHashByteCeiling + kMiB; size += kMiB / 2 + 1) {
        const auto deadline = descriptor_hash_deadline(size);
        CHECK(deadline >= last);
        CHECK(deadline <= yuzu::agent::kDescriptorHashDeadlineCeiling);
        last = deadline;
    }
}
