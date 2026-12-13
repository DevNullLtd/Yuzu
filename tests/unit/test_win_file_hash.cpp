/**
 * test_win_file_hash.cpp -- yuzu::agent::win::hash_file_handle_bounded (agent-core).
 *
 * The injected-ops cases run on every OS through hash_file_handle_for_test, each on a slot of its
 * own, so a case that blocks a worker never holds the production slot. Ordering comes from
 * promises; anything an abandonable worker touches is captured BY VALUE.
 *
 * TEST-EFFICIENCY JUSTIFICATION (runtime depends on a clock and thread creation): the deadline on a
 * detached worker is the property under test (a few 100-200 ms waits). The Windows real-file cases
 * hash files of a few bytes under the temp directory.
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/bounded_single_flight.hpp>
#include <yuzu/agent/win_file_hash.hpp>

#include "test_bounded_return.hpp"
#include "test_helpers.hpp"
#include "win_bounded_run.hpp" // agents/core/src

#include <fs_walk_win.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <future>
#include <limits>
#include <memory>
#include <optional>

using namespace std::chrono_literals;
using yuzu::agent::BoundedStatus;
using yuzu::agent::SingleFlightSlot;
using yuzu::agent::win::handle_hash_deadline;
using yuzu::agent::win::HandleHashFacts;
using yuzu::agent::win::HandleHashOps;
using yuzu::agent::win::HandleHashOutcome;
using yuzu::agent::win::HandleHashResult;
using yuzu::agent::win::hash_file_handle_bounded;
using yuzu::agent::win::hash_file_handle_for_test;
using yuzu::agent::win::HashIoMode;
using yuzu::agent::win::kHandleHashBaseDeadline;
using yuzu::agent::win::kHandleHashDeadlineCeiling;
using yuzu::agent::win::kHandleHashFloorBytesPerSecond;
namespace fsw = yuzu::shared::fs_walk;

namespace {
constexpr std::uint64_t kMiB = 1024ull * 1024;
constexpr auto kNeverHit = 60s;

/// How often each OS call ran. Shared with the ops, so it outlives an abandoned worker.
struct Calls {
    std::atomic<int> held{0};
    std::atomic<int> reopen{0};
    std::atomic<int> data{0};
    std::atomic<int> read{0};
};

HandleHashFacts regular_file(std::uint64_t size) {
    HandleHashFacts f;
    f.disk_file = true;
    f.stamp.dev = 7;
    f.stamp.id = 42;
    f.stamp.size = size;
    f.stamp.mtime_s = 1000;
    f.stamp.ctime_s = 1000;
    return f;
}

/// Ops over a healthy file whose facts are `facts`: the data handle shows the same facts and the file
/// reads as empty.
HandleHashOps counted_ops(const std::shared_ptr<Calls>& calls, const HandleHashFacts& facts) {
    HandleHashOps ops;
    ops.held_facts = [calls, facts](std::uint32_t&) -> std::optional<HandleHashFacts> {
        ++calls->held;
        return facts;
    };
    ops.reopen = [calls]() -> std::uint32_t {
        ++calls->reopen;
        return 0;
    };
    ops.data_facts = [calls, facts](std::uint32_t&) -> std::optional<HandleHashFacts> {
        ++calls->data;
        return facts;
    };
    ops.read = [calls](std::uint64_t, char*, std::size_t, std::uint32_t&) -> std::optional<std::size_t> {
        ++calls->read;
        return std::size_t{0};
    };
    return ops;
}

/// A slot of the case's own, never destroyed: an abandoned worker may outlive the case.
SingleFlightSlot& fresh_slot() {
    return yuzu::agent::win::detail::new_slot();
}

/// True once the slot admits and completes a call again.
bool slot_recovered(SingleFlightSlot& slot) {
    return yuzu::test::spin_until([&slot] {
        auto calls = std::make_shared<Calls>();
        return hash_file_handle_for_test(slot, counted_ops(calls, regular_file(1)), 100, kNeverHit, nullptr)
                   .status == BoundedStatus::Completed;
    });
}

/// A call that was refused or failed: Completed with `why`, and never a digest.
void check_ended(const HandleHashResult& r, HandleHashOutcome why) {
    CHECK(r.status == BoundedStatus::Completed);
    CHECK(r.outcome == why);
    CHECK(r.hex.empty());
    CHECK(r.bytes_hashed == 0);
}

/// An open gate-controlled stall of the held-facts query: the first call into it announces itself on
/// `entered`, then waits for `opened`.
HandleHashOps stalled_ops(const std::shared_ptr<Calls>& calls, std::shared_future<void> opened,
                          std::shared_ptr<std::promise<void>> entered) {
    HandleHashOps ops = counted_ops(calls, regular_file(1));
    ops.held_facts = [opened = std::move(opened), entered = std::move(entered),
                      calls](std::uint32_t&) -> std::optional<HandleHashFacts> {
        if (++calls->held == 1)
            entered->set_value();
        opened.wait();
        return regular_file(1);
    };
    return ops;
}
} // namespace

static_assert(handle_hash_deadline(0) == kHandleHashBaseDeadline);
static_assert(handle_hash_deadline((std::numeric_limits<std::uint64_t>::max)()) == kHandleHashDeadlineCeiling);

TEST_CASE("handle_hash_deadline is the base plus the size over the floor rate, rounded up",
          "[win_file_hash][bounded_os_call][agent]") {
    CHECK(handle_hash_deadline(0) == kHandleHashBaseDeadline);
    CHECK(handle_hash_deadline(1) == kHandleHashBaseDeadline + 1ms); // a partial millisecond rounds up
    CHECK(handle_hash_deadline(kHandleHashFloorBytesPerSecond) == kHandleHashBaseDeadline + 1000ms);
    CHECK(handle_hash_deadline(10 * kHandleHashFloorBytesPerSecond) == kHandleHashBaseDeadline + 10000ms);
}

TEST_CASE("handle_hash_deadline never shrinks with the size, is never zero and never passes the ceiling",
          "[win_file_hash][bounded_os_call][agent]") {
    auto previous = 0ms;
    for (const std::uint64_t size : {0ull, 1ull, 4095ull, kMiB, 64 * kMiB, 1024 * kMiB, 4096 * kMiB,
                                     1ull << 40, 1ull << 62, (std::numeric_limits<std::uint64_t>::max)()}) {
        const auto d = handle_hash_deadline(size);
        CHECK(d > 0ms);
        CHECK(d >= previous);
        CHECK(d <= kHandleHashDeadlineCeiling);
        previous = d;
    }
    // A file whose healthy read time passes the ceiling is held to the ceiling.
    CHECK(handle_hash_deadline(1ull << 62) == kHandleHashDeadlineCeiling);
}

#ifndef _WIN32
TEST_CASE("a build with no handle to hash answers unsupported, with no digest and no worker",
          "[win_file_hash][bounded_os_call][agent]") {
    const auto r = hash_file_handle_bounded(nullptr, kMiB, 5s, nullptr, HashIoMode::normal);
    CHECK(r.status == BoundedStatus::Completed);
    CHECK(r.outcome == HandleHashOutcome::unsupported);
    CHECK(r.hex.empty());
    CHECK(r.bytes_hashed == 0);
    CHECK(r.os_error == 0);
}
#endif

TEST_CASE("a handle that is not a plain disk file is refused before any data-right open",
          "[win_file_hash][bounded_os_call][agent]") {
    struct Refusal {
        const char* name;
        std::uint32_t attributes;
        bool disk_file;
        HandleHashOutcome why;
    };
    const Refusal table[] = {
        {"directory", fsw::kAttrDirectory, true, HandleHashOutcome::not_regular},
        {"device", fsw::kAttrDevice, true, HandleHashOutcome::not_regular},
        {"not a disk file", 0, false, HandleHashOutcome::not_regular},
        {"reparse point", fsw::kAttrReparsePoint, true, HandleHashOutcome::link},
        {"offline", fsw::kAttrOffline, true, HandleHashOutcome::placeholder},
        {"recall on open", fsw::kAttrRecallOnOpen, true, HandleHashOutcome::placeholder},
        {"recall on data access", fsw::kAttrRecallOnDataAccess, true, HandleHashOutcome::placeholder},
        {"placeholder that is also a reparse point", fsw::kAttrReparsePoint | fsw::kAttrRecallOnOpen, true,
         HandleHashOutcome::placeholder},
    };
    for (const auto& c : table) {
        INFO(c.name);
        auto calls = std::make_shared<Calls>();
        HandleHashFacts facts = regular_file(10);
        facts.attributes = c.attributes;
        facts.disk_file = c.disk_file;
        const auto r = hash_file_handle_for_test(fresh_slot(), counted_ops(calls, facts), 100, kNeverHit, nullptr);
        check_ended(r, c.why);
        CHECK(calls->held == 1);
        CHECK(calls->reopen == 0); // no data right was ever asked for
        CHECK(calls->data == 0);
        CHECK(calls->read == 0);
    }
}

TEST_CASE("a file larger than the cap is oversize before any open or read",
          "[win_file_hash][bounded_os_call][agent]") {
    auto calls = std::make_shared<Calls>();
    const auto r = hash_file_handle_for_test(fresh_slot(), counted_ops(calls, regular_file(101)), 100, kNeverHit,
                                             nullptr);
    check_ended(r, HandleHashOutcome::oversize);
    CHECK(calls->reopen == 0);
    CHECK(calls->read == 0);
}

TEST_CASE("a failed query keeps its own cause and its OS code, never ok",
          "[win_file_hash][bounded_os_call][agent]") {
    struct Failure {
        std::uint32_t os_error;
        HandleHashOutcome why;
    };
    for (const Failure f : {Failure{5, HandleHashOutcome::access_denied},
                            Failure{32, HandleHashOutcome::sharing_violation},
                            Failure{33, HandleHashOutcome::sharing_violation},
                            Failure{1117, HandleHashOutcome::unknown}, // an unmapped code is unknown, with its code
                            Failure{0, HandleHashOutcome::unknown}}) {
        INFO(f.os_error);
        auto calls = std::make_shared<Calls>();
        HandleHashOps ops = counted_ops(calls, regular_file(1));
        ops.held_facts = [calls, f](std::uint32_t& os_error) -> std::optional<HandleHashFacts> {
            ++calls->held;
            os_error = f.os_error;
            return std::nullopt;
        };
        const auto r = hash_file_handle_for_test(fresh_slot(), std::move(ops), 100, kNeverHit, nullptr);
        check_ended(r, f.why);
        CHECK(r.os_error == f.os_error);
        CHECK(calls->reopen == 0);
    }
}

TEST_CASE("a cancel set before the call ends it cancelled with no OS call",
          "[win_file_hash][bounded_os_call][agent]") {
    auto calls = std::make_shared<Calls>();
    const auto cancel = std::make_shared<std::atomic<bool>>(true);
    const auto r = hash_file_handle_for_test(fresh_slot(), counted_ops(calls, regular_file(1)), 100, kNeverHit,
                                             cancel);
    check_ended(r, HandleHashOutcome::cancelled);
    CHECK(calls->held == 0);
}

TEST_CASE("a never-returning query times out, then Abandoned, then recovers",
          "[win_file_hash][bounded_os_call][agent]") {
    auto& slot = fresh_slot();
    std::promise<void> gate;
    bool gate_open = false;
    const auto release = [&] {
        if (!gate_open) {
            gate_open = true;
            gate.set_value();
        }
    };
    // A failing REQUIRE must not leave a worker wedged: it holds the slot.
    yuzu::test::ScopeExit opener{[&] {
        release();
        slot_recovered(slot);
    }};
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto calls = std::make_shared<Calls>();
    const HandleHashOps stalled = stalled_ops(calls, gate.get_future().share(), entered);

    HandleHashResult first;
    yuzu::test::must_return_within(10s, "handle hash, never returns", [&] {
        first = hash_file_handle_for_test(slot, stalled, 100, 200ms, nullptr);
    });
    CHECK(first.status == BoundedStatus::TimedOut);
    CHECK(first.hex.empty());
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    HandleHashResult second;
    yuzu::test::must_return_within(10s, "handle hash on an abandoned slot", [&] {
        second = hash_file_handle_for_test(slot, stalled, 100, kNeverHit, nullptr);
    });
    CHECK(second.status == BoundedStatus::Abandoned);
    CHECK(second.hex.empty());
    CHECK(calls->held == 1); // the second call started no worker

    release();
    REQUIRE(slot_recovered(slot));
}

TEST_CASE("a 1 ms budget is a bounded TimedOut, never an unbounded wait",
          "[win_file_hash][bounded_os_call][agent]") {
    auto& slot = fresh_slot();
    std::promise<void> gate;
    bool gate_open = false;
    const auto release = [&] {
        if (!gate_open) {
            gate_open = true;
            gate.set_value();
        }
    };
    yuzu::test::ScopeExit opener{[&] {
        release();
        slot_recovered(slot);
    }};
    auto entered = std::make_shared<std::promise<void>>();
    auto calls = std::make_shared<Calls>();
    HandleHashResult r;
    yuzu::test::must_return_within(10s, "handle hash with a 1 ms budget", [&] {
        r = hash_file_handle_for_test(slot, stalled_ops(calls, gate.get_future().share(), entered), 100, 1ms,
                                      nullptr);
    });
    CHECK(r.status == BoundedStatus::TimedOut);
    CHECK(r.hex.empty());
    release();
    REQUIRE(slot_recovered(slot));
}

TEST_CASE("a second call while one is in flight answers Busy at once and starts no worker",
          "[win_file_hash][bounded_os_call][agent]") {
    auto& slot = fresh_slot();
    std::promise<void> gate;
    bool gate_open = false;
    const auto release = [&] {
        if (!gate_open) {
            gate_open = true;
            gate.set_value();
        }
    };
    // Declared BEFORE the guard: locals die in reverse order, so the guard opens the gate before an
    // async future's destructor waits for its call.
    std::future<HandleHashResult> first;
    yuzu::test::ScopeExit opener{[&] {
        release();
        slot_recovered(slot);
    }};
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto healthy_calls = std::make_shared<Calls>();
    const HandleHashOps healthy = stalled_ops(healthy_calls, gate.get_future().share(), entered);
    first = std::async(std::launch::async,
                       [&] { return hash_file_handle_for_test(slot, healthy, 100, kNeverHit, nullptr); });
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    auto other_calls = std::make_shared<Calls>();
    HandleHashResult second;
    yuzu::test::must_return_within(10s, "handle hash behind a healthy one", [&] {
        second = hash_file_handle_for_test(slot, counted_ops(other_calls, regular_file(1)), 100, kNeverHit,
                                           nullptr);
    });
    CHECK(second.status == BoundedStatus::Busy);
    CHECK(second.hex.empty());
    CHECK(other_calls->held == 0);

    release();
    CHECK(first.get().status == BoundedStatus::Completed);
}

TEST_CASE("a call refused by the outstanding-call ceiling is Rejected, runs no op and frees the slot",
          "[win_file_hash][bounded_os_call][agent]") {
    // The ceiling counts the abandoned workers of THIS image (agent-core's), so the calls that fill it
    // are calls of this function on slots of their own, each stalled in its query.
    std::promise<void> gate;
    const auto opened = gate.get_future().share();
    bool gate_open = false;
    yuzu::test::ScopeExit opener{[&] {
        if (!gate_open) {
            gate_open = true;
            gate.set_value();
        }
        slot_recovered(fresh_slot()); // later cases need admissions again, so wait for the workers to end
    }};
    bool refused = false;
    for (int i = 0; i < 200 && !refused; ++i) {
        auto& slot = fresh_slot();
        auto calls = std::make_shared<Calls>();
        auto entered = std::make_shared<std::promise<void>>();
        auto entered_f = entered->get_future();
        // The ops hold the only reference to the token: once a refused call is over they are gone, on
        // the calling thread, because the worker never ran.
        auto token = std::make_shared<int>(0);
        const std::weak_ptr<int> owner = token;
        auto make_ops = [&, token = std::move(token)]() mutable {
            HandleHashOps ops = stalled_ops(calls, opened, entered);
            ops.reopen = [token = std::move(token)]() -> std::uint32_t { return 0; };
            return ops;
        };
        // A temporary, never a named local: a moved-from std::function can keep its closure alive.
        const auto r = hash_file_handle_for_test(slot, make_ops(), 100, 20ms, nullptr);
        if (r.status == BoundedStatus::Rejected) {
            refused = true;
            CHECK(r.hex.empty());
            CHECK(calls->held == 0);
            CHECK(owner.expired());
            CHECK(slot.try_acquire().result == SingleFlightSlot::Acquire::acquired); // the caller freed it
            slot.release();
        } else {
            REQUIRE(r.status == BoundedStatus::TimedOut);
            REQUIRE(entered_f.wait_for(5s) == std::future_status::ready); // its worker is parked
        }
    }
    CHECK(refused);
}

TEST_CASE("the data-right open is made once, after the judgment, and its failure keeps its own cause",
          "[win_file_hash][bounded_os_call][agent]") {
    struct Failure {
        std::uint32_t os_error;
        HandleHashOutcome why;
    };
    for (const Failure f : {Failure{5, HandleHashOutcome::access_denied},
                            Failure{32, HandleHashOutcome::sharing_violation},
                            Failure{33, HandleHashOutcome::sharing_violation},
                            Failure{1117, HandleHashOutcome::reopen_failed}}) {
        INFO(f.os_error);
        auto calls = std::make_shared<Calls>();
        HandleHashOps ops = counted_ops(calls, regular_file(10));
        ops.reopen = [calls, f]() -> std::uint32_t {
            ++calls->reopen;
            return f.os_error;
        };
        const auto r = hash_file_handle_for_test(fresh_slot(), std::move(ops), 100, kNeverHit, nullptr);
        check_ended(r, f.why);
        CHECK(r.os_error == f.os_error);
        CHECK(calls->reopen == 1);
        CHECK(calls->data == 0);
        CHECK(calls->read == 0);
    }
}

TEST_CASE("the data handle is judged again before the first read",
          "[win_file_hash][bounded_os_call][agent]") {
    // The held handle was plain; the reopened one shows what the file became in between.
    struct Change {
        const char* name;
        std::uint32_t attributes;
        HandleHashOutcome why;
    };
    for (const Change& c : {Change{"recall on open", fsw::kAttrRecallOnOpen, HandleHashOutcome::placeholder},
                            Change{"offline", fsw::kAttrOffline, HandleHashOutcome::placeholder},
                            Change{"reparse point", fsw::kAttrReparsePoint, HandleHashOutcome::link},
                            Change{"directory", fsw::kAttrDirectory, HandleHashOutcome::not_regular}}) {
        INFO(c.name);
        auto calls = std::make_shared<Calls>();
        HandleHashFacts later = regular_file(10);
        later.attributes = c.attributes;
        HandleHashOps ops = counted_ops(calls, regular_file(10));
        ops.data_facts = [calls, later](std::uint32_t&) -> std::optional<HandleHashFacts> {
            ++calls->data;
            return later;
        };
        const auto r = hash_file_handle_for_test(fresh_slot(), std::move(ops), 100, kNeverHit, nullptr);
        check_ended(r, c.why);
        CHECK(calls->reopen == 1);
        CHECK(calls->read == 0);
    }
}

TEST_CASE("a data handle on another file, or one that grew past the cap, is refused before the first read",
          "[win_file_hash][bounded_os_call][agent]") {
    struct Moved {
        const char* name;
        std::uint64_t dev;
        std::uint64_t id;
        std::uint64_t size;
        HandleHashOutcome why;
    };
    for (const Moved& m : {Moved{"another file id", 7, 43, 10, HandleHashOutcome::changed},
                           Moved{"another volume", 8, 42, 10, HandleHashOutcome::changed},
                           Moved{"grew past the cap", 7, 42, 101, HandleHashOutcome::oversize}}) {
        INFO(m.name);
        auto calls = std::make_shared<Calls>();
        HandleHashFacts later = regular_file(m.size);
        later.stamp.dev = m.dev;
        later.stamp.id = m.id;
        HandleHashOps ops = counted_ops(calls, regular_file(10));
        ops.data_facts = [calls, later](std::uint32_t&) -> std::optional<HandleHashFacts> {
            ++calls->data;
            return later;
        };
        const auto r = hash_file_handle_for_test(fresh_slot(), std::move(ops), 100, kNeverHit, nullptr);
        check_ended(r, m.why);
        CHECK(calls->read == 0);
    }
}

TEST_CASE("a failed query of the data handle keeps its own cause and its OS code",
          "[win_file_hash][bounded_os_call][agent]") {
    auto calls = std::make_shared<Calls>();
    HandleHashOps ops = counted_ops(calls, regular_file(10));
    ops.data_facts = [calls](std::uint32_t& os_error) -> std::optional<HandleHashFacts> {
        ++calls->data;
        os_error = 1117;
        return std::nullopt;
    };
    const auto r = hash_file_handle_for_test(fresh_slot(), std::move(ops), 100, kNeverHit, nullptr);
    check_ended(r, HandleHashOutcome::unknown);
    CHECK(r.os_error == 1117);
    CHECK(calls->read == 0);
}
