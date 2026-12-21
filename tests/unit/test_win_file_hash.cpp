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

#include "busy_device_load.hpp"
#include "device_load_read.hpp" // set_device_load_for_test

#include "test_bounded_return.hpp"
#include "test_helpers.hpp"
#include "bounded_run.hpp" // agents/core/src
#include "win_held_file.hpp" // agents/core/src: HeldHashCache, the cache seam
#include "win_junction_test_support.hpp" // empty off Windows
#include "test_getenv.hpp"

#include <fs_walk_win.hpp>
#include <sha256.hpp>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <malloc.h> // _aligned_malloc: a page-aligned buffer for the unbuffered write of the measurement
#endif

#include <expected>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <initializer_list>
#include <limits>
#include <memory>
#include <new>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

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
using yuzu::agent::win::hash_file_handle_setup_for_test;
using yuzu::agent::win::HashIoMode;
using yuzu::agent::win::kHandleHashBaseDeadline;
using yuzu::agent::win::kHandleHashDeadlineCeiling;
using yuzu::agent::win::kHandleHashFloorBytesPerSecond;
using yuzu::agent::win::detail::hash_file_handle_with_cache_for_test;
using yuzu::agent::win::detail::HeldHashCache;
namespace fsw = yuzu::shared::fs_walk;

namespace {
constexpr std::uint64_t kMiB = 1024ull * 1024;
constexpr auto kNeverHit = 60s;

/// A pace that does not pace: a full duty and a load check no case lives long enough to reach.
const yuzu::shared::file_search::GovernorLimits kUnpaced = [] {
    yuzu::shared::file_search::GovernorLimits g;
    g.duty_percent = 100;
    g.load.interval = yuzu::shared::file_search::kMaxSlice;
    return g;
}();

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
/// reads as empty. The seam takes the ops by owning pointer: a moved-from one holds nothing.
std::unique_ptr<HandleHashOps> counted_ops(const std::shared_ptr<Calls>& calls, const HandleHashFacts& facts) {
    auto ops = std::make_unique<HandleHashOps>();
    ops->held_facts = [calls, facts]() -> std::expected<HandleHashFacts, std::uint32_t> {
        ++calls->held;
        return facts;
    };
    ops->reopen = [calls]() -> std::uint32_t {
        ++calls->reopen;
        return 0;
    };
    ops->data_facts = [calls, facts]() -> std::expected<HandleHashFacts, std::uint32_t> {
        ++calls->data;
        return facts;
    };
    ops->read = [calls](std::uint64_t, char*, std::size_t) -> std::expected<std::size_t, std::uint32_t> {
        ++calls->read;
        return std::size_t{0};
    };
    return ops;
}

/// The bytes of a file: a repeating pattern, so a chunk mix-up changes the digest.
std::shared_ptr<const std::string> file_content(std::size_t size) {
    auto bytes = std::make_shared<std::string>(size, '\0');
    for (std::size_t i = 0; i < size; ++i)
        (*bytes)[i] = static_cast<char>('a' + (i * 7 + i / 251) % 26);
    return bytes;
}

using ReadLog = std::vector<std::pair<std::uint64_t, std::size_t>>; // (offset, length) of every request

/// Ops over a file whose stamp says `stamped_size` bytes and whose reads serve `content`, logging each
/// request. The log is read after the call completed.
std::unique_ptr<HandleHashOps> serving_ops(const std::shared_ptr<Calls>& calls,
                                           std::shared_ptr<const std::string> content, std::uint64_t stamped_size,
                                           std::shared_ptr<ReadLog> log) {
    auto ops = counted_ops(calls, regular_file(stamped_size));
    ops->read = [calls, content = std::move(content), log = std::move(log)](
                   std::uint64_t at, char* buf, std::size_t len) -> std::expected<std::size_t, std::uint32_t> {
        ++calls->read;
        if (log)
            log->emplace_back(at, len);
        if (at >= content->size())
            return std::size_t{0};
        const std::size_t n = (std::min)(len, content->size() - static_cast<std::size_t>(at));
        std::memcpy(buf, content->data() + at, n);
        return n;
    };
    return ops;
}

/// A slot of the case's own, never destroyed: an abandoned worker may outlive the case.
SingleFlightSlot& fresh_slot() {
    return yuzu::agent::bounded_run::new_slot();
}

/// True once the slot admits and completes a call again.
bool slot_recovered(SingleFlightSlot& slot) {
    return yuzu::test::spin_until([&slot] {
        auto calls = std::make_shared<Calls>();
        return hash_file_handle_for_test(slot, counted_ops(calls, regular_file(1)), 100, kNeverHit, nullptr, kUnpaced)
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
std::unique_ptr<HandleHashOps> stalled_ops(const std::shared_ptr<Calls>& calls, std::shared_future<void> opened,
                                           std::shared_ptr<std::promise<void>> entered) {
    auto ops = counted_ops(calls, regular_file(1));
    ops->held_facts = [opened = std::move(opened), entered = std::move(entered),
                      calls]() -> std::expected<HandleHashFacts, std::uint32_t> {
        if (++calls->held == 1)
            entered->set_value();
        opened.wait();
        return regular_file(1);
    };
    return ops;
}

/// Where and when a Sentinel was destroyed. Shared with the test, so it outlives an abandoned worker.
struct Destroyed {
    std::atomic<bool> done{false};
    std::thread::id thread;
    bool slot_held = false; ///< the slot was still held (busy or abandoned) at that moment
};

/// Stands for a handle: owned only by the ops of one call, so it is destroyed when the last of their
/// closures is. It records the thread it was destroyed on and whether `slot` was still held.
struct Sentinel {
    std::shared_ptr<Destroyed> record;
    SingleFlightSlot& slot;
    Sentinel(std::shared_ptr<Destroyed> r, SingleFlightSlot& s) : record(std::move(r)), slot(s) {}
    Sentinel(const Sentinel&) = delete;
    Sentinel& operator=(const Sentinel&) = delete;
    ~Sentinel() {
        record->slot_held = slot.try_acquire().result != SingleFlightSlot::Acquire::acquired;
        if (!record->slot_held)
            slot.release(); // the probe took it: give it back
        record->thread = std::this_thread::get_id();
        record->done = true;
    }
};

/// Gives `ops` a Sentinel that only their closures own, and says where it was destroyed.
std::shared_ptr<Destroyed> own_a_sentinel(HandleHashOps& ops, SingleFlightSlot& slot) {
    auto where = std::make_shared<Destroyed>();
    ops.reopen = [sentinel = std::make_shared<Sentinel>(where, slot), inner = std::move(ops.reopen)] {
        return inner();
    };
    return where;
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
    for (const std::uint64_t size : std::initializer_list<std::uint64_t>{
             0, 1, 4095, kMiB, 64 * kMiB, 1024 * kMiB, 4096 * kMiB, std::uint64_t{1} << 40, std::uint64_t{1} << 62,
             (std::numeric_limits<std::uint64_t>::max)()}) {
        const auto d = handle_hash_deadline(size);
        CHECK(d > 0ms);
        CHECK(d >= previous);
        CHECK(d <= kHandleHashDeadlineCeiling);
        previous = d;
    }
    // A file whose healthy read time passes the ceiling is held to the ceiling.
    CHECK(handle_hash_deadline(1ull << 62) == kHandleHashDeadlineCeiling);
}

TEST_CASE("the cancel flag is made by agent-core, starts false and is its own for each call",
          "[win_file_hash][bounded_os_call][agent]") {
    const auto a = yuzu::agent::win::make_hash_cancel_flag();
    const auto b = yuzu::agent::win::make_hash_cancel_flag();
    REQUIRE(a != nullptr);
    REQUIRE(b != nullptr);
    CHECK(a != b);
    CHECK_FALSE(a->load());
    a->store(true);
    CHECK(a->load());
    CHECK_FALSE(b->load());
}

#ifndef _WIN32
TEST_CASE("a build with no handle to hash answers unsupported, with no digest and no worker",
          "[win_file_hash][bounded_os_call][agent]") {
    const auto r = hash_file_handle_bounded(fresh_slot(), nullptr, kMiB, 5s, nullptr, HashIoMode::normal, kUnpaced);
    CHECK(r.status == BoundedStatus::Completed);
    CHECK(r.outcome == HandleHashOutcome::unsupported);
    CHECK(r.hex.empty());
    CHECK(r.bytes_hashed == 0);
    CHECK(r.os_error == 0);
}
#endif

TEST_CASE("a paced handle hash reads the device's load between its reads", "[win_file_hash][bounded_os_call][agent]") {
    const auto content = file_content(4 * kMiB);
    auto calls = std::make_shared<Calls>();
    yuzu::shared::file_search::GovernorLimits pace;
    pace.work_quantum = 1ms;
    pace.load.interval = 1ms;
    pace.load.busy_pause = 1ms;
    yuzu::test::busy_load_reads = 0;
    yuzu::agent::detail::set_device_load_for_test(&yuzu::test::counted_busy_reading, true);
    const yuzu::test::ScopeExit restore{[] { yuzu::agent::detail::set_device_load_for_test(nullptr, false); }};
    const auto r = hash_file_handle_for_test(fresh_slot(), serving_ops(calls, content, content->size(), nullptr),
                                             8 * kMiB, kNeverHit, nullptr, pace);
    CHECK(r.outcome == HandleHashOutcome::ok);
    CHECK(yuzu::test::busy_load_reads.load() > 0);
}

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
        const auto r = hash_file_handle_for_test(fresh_slot(), counted_ops(calls, facts), 100, kNeverHit, nullptr, kUnpaced);
        check_ended(r, c.why);
        CHECK(calls->held == 1);
        CHECK(calls->reopen == 0); // no data right was ever asked for
        CHECK(calls->data == 0);
        CHECK(calls->read == 0);
    }
}

TEST_CASE("a worker whose thread cannot show cloud files as they are reads nothing",
          "[win_file_hash][bounded_os_call][agent]") {
    using yuzu::agent::win::hash_file_handle_unexposed_for_test;
    auto calls = std::make_shared<Calls>();
    const auto r = hash_file_handle_unexposed_for_test(fresh_slot(), counted_ops(calls, regular_file(10)), 100,
                                                       kNeverHit, nullptr, kUnpaced);
    check_ended(r, HandleHashOutcome::unsupported);
    CHECK(calls->held == 0);
    CHECK(calls->reopen == 0);
    CHECK(calls->data == 0);
    CHECK(calls->read == 0);
}

TEST_CASE("a file larger than the cap is oversize before any open or read",
          "[win_file_hash][bounded_os_call][agent]") {
    auto calls = std::make_shared<Calls>();
    const auto r = hash_file_handle_for_test(fresh_slot(), counted_ops(calls, regular_file(101)), 100, kNeverHit,
                                             nullptr, kUnpaced);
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
        auto ops = counted_ops(calls, regular_file(1));
        ops->held_facts = [calls, f]() -> std::expected<HandleHashFacts, std::uint32_t> {
            ++calls->held;
            return std::unexpected(f.os_error);
        };
        const auto r = hash_file_handle_for_test(fresh_slot(), std::move(ops), 100, kNeverHit, nullptr, kUnpaced);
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
                                             cancel, kUnpaced);
    check_ended(r, HandleHashOutcome::cancelled);
    CHECK(calls->held == 0);
}

TEST_CASE("a cancel that comes while the held handle is queried ends the call before the data-right open",
          "[win_file_hash][bounded_os_call][agent]") {
    auto calls = std::make_shared<Calls>();
    const auto cancel = std::make_shared<std::atomic<bool>>(false);
    auto ops = counted_ops(calls, regular_file(10));
    ops->held_facts = [calls, cancel]() -> std::expected<HandleHashFacts, std::uint32_t> {
        ++calls->held;
        *cancel = true; // asked for during the query
        return regular_file(10);
    };
    const auto r = hash_file_handle_for_test(fresh_slot(), std::move(ops), 100, kNeverHit, cancel, kUnpaced);
    check_ended(r, HandleHashOutcome::cancelled);
    CHECK(calls->held == 1);
    CHECK(calls->reopen == 0);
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
    const auto opened = gate.get_future().share();

    HandleHashResult first;
    yuzu::test::must_return_within(10s, "handle hash, never returns", [&] {
        first = hash_file_handle_for_test(slot, stalled_ops(calls, opened, entered), 100, 200ms, nullptr, kUnpaced);
    });
    CHECK(first.status == BoundedStatus::TimedOut);
    CHECK(first.hex.empty());
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    HandleHashResult second;
    auto never_run = stalled_ops(calls, opened, entered);
    const auto where = own_a_sentinel(*never_run, slot);
    yuzu::test::must_return_within(10s, "handle hash on an abandoned slot", [&] {
        second = hash_file_handle_for_test(slot, std::move(never_run), 100, kNeverHit, nullptr, kUnpaced);
    });
    CHECK(second.status == BoundedStatus::Abandoned);
    CHECK(second.hex.empty());
    CHECK(calls->held == 1); // the second call started no worker
    // The call never ran, so its unused ops end on the calling thread (ADR-3008 D3).
    REQUIRE(where->done.load());
    CHECK(where->thread == std::this_thread::get_id());

    release();
    REQUIRE(slot_recovered(slot));
    // The worker released from the stalled query found its own stop point passed: no data-right open.
    CHECK(calls->reopen == 0);
}

TEST_CASE("a hash that never returns holds its own slot and leaves another slot hashing",
          "[win_file_hash][bounded_os_call][agent]") {
    auto& stuck = fresh_slot();
    auto& other = fresh_slot();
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
        slot_recovered(stuck);
    }};
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto calls = std::make_shared<Calls>();
    const auto opened = gate.get_future().share();

    HandleHashResult first;
    yuzu::test::must_return_within(10s, "handle hash, never returns", [&] {
        first = hash_file_handle_for_test(stuck, stalled_ops(calls, opened, entered), 100, 200ms, nullptr, kUnpaced);
    });
    CHECK(first.status == BoundedStatus::TimedOut);
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    auto other_calls = std::make_shared<Calls>();
    const auto healthy =
        hash_file_handle_for_test(other, counted_ops(other_calls, regular_file(0)), 100, kNeverHit, nullptr, kUnpaced);
    CHECK(healthy.status == BoundedStatus::Completed);
    CHECK(healthy.outcome == HandleHashOutcome::ok);
    auto again_calls = std::make_shared<Calls>();
    CHECK(hash_file_handle_for_test(stuck, counted_ops(again_calls, regular_file(0)), 100, kNeverHit, nullptr, kUnpaced)
              .status == BoundedStatus::Abandoned);
    release();
    CHECK(slot_recovered(stuck));
}

TEST_CASE("a worker blocked in a read whose caller gave up makes no further read once it is released",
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
    auto calls = std::make_shared<Calls>();
    const auto opened = gate.get_future().share();
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto ops = counted_ops(calls, regular_file(300000));
    ops->read = [calls, opened, entered](std::uint64_t, char* buf, std::size_t len) -> std::expected<std::size_t, std::uint32_t> {
        if (++calls->read == 1) {
            entered->set_value();
            opened.wait();
        }
        std::memset(buf, 'x', len);
        return len;
    };
    HandleHashResult first;
    yuzu::test::must_return_within(10s, "handle hash stalled in a read", [&] {
        first = hash_file_handle_for_test(slot, std::move(ops), 300000, 200ms, nullptr, kUnpaced);
    });
    CHECK(first.status == BoundedStatus::TimedOut);
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);
    auto later = std::make_shared<Calls>();
    CHECK(hash_file_handle_for_test(slot, counted_ops(later, regular_file(0)), 100, kNeverHit, nullptr, kUnpaced).status ==
          BoundedStatus::Abandoned);
    release();
    REQUIRE(slot_recovered(slot));
    // the released worker found its deadline passed between two chunks and read no more
    CHECK(calls->read == 1);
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
                                      nullptr, kUnpaced);
    });
    CHECK(r.status == BoundedStatus::TimedOut);
    CHECK(r.hex.empty());
    release();
    REQUIRE(slot_recovered(slot));
}

TEST_CASE("a budget that is not positive is TimedOut at once: no op runs and the slot stays free",
          "[win_file_hash][bounded_os_call][agent]") {
    // The most negative budget would overflow the clock's own unit if it were added as given.
    for (const auto budget : {0ms, -1ms, std::chrono::milliseconds::min()}) {
        INFO(budget.count());
        auto& slot = fresh_slot();
        auto calls = std::make_shared<Calls>();
        auto ops = counted_ops(calls, regular_file(1));
        const auto where = own_a_sentinel(*ops, slot);
        const auto r = hash_file_handle_for_test(slot, std::move(ops), 100, budget, nullptr, kUnpaced);
        CHECK(r.status == BoundedStatus::TimedOut);
        CHECK(r.hex.empty());
        CHECK(calls->held == 0);
        REQUIRE(where->done.load()); // never admitted: the unused ops end on the calling thread
        CHECK(where->thread == std::this_thread::get_id());
        CHECK(slot.try_acquire().result == SingleFlightSlot::Acquire::acquired);
        slot.release();
    }
}

TEST_CASE("the largest budget is held to the ceiling: the call completes and the clock does not overflow",
          "[win_file_hash][bounded_os_call][agent]") {
    // Added to the clock as given, the largest budget wraps to a stop point in the past and ends the call TimedOut.
    const auto abc = std::make_shared<const std::string>("abc");
    const auto r = hash_file_handle_for_test(fresh_slot(), serving_ops(std::make_shared<Calls>(), abc, 3, nullptr), 3,
                                             std::chrono::milliseconds::max(), nullptr, kUnpaced);
    CHECK(r.status == BoundedStatus::Completed);
    CHECK(r.outcome == HandleHashOutcome::ok);
    CHECK(r.hex == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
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
    auto healthy = stalled_ops(healthy_calls, gate.get_future().share(), entered);
    first = std::async(std::launch::async, [&] {
        return hash_file_handle_for_test(slot, std::move(healthy), 100, kNeverHit, nullptr, kUnpaced);
    });
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    auto other_calls = std::make_shared<Calls>();
    auto other = counted_ops(other_calls, regular_file(1));
    const auto where = own_a_sentinel(*other, slot);
    HandleHashResult second;
    yuzu::test::must_return_within(10s, "handle hash behind a healthy one", [&] {
        second = hash_file_handle_for_test(slot, std::move(other), 100, kNeverHit, nullptr, kUnpaced);
    });
    CHECK(second.status == BoundedStatus::Busy);
    CHECK(second.hex.empty());
    CHECK(other_calls->held == 0);
    // The call never ran, so its unused ops end on the calling thread.
    REQUIRE(where->done.load());
    CHECK(where->thread == std::this_thread::get_id());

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
            auto ops = stalled_ops(calls, opened, entered);
            ops->reopen = [token = std::move(token)]() -> std::uint32_t { return 0; };
            return ops;
        };
        const auto r = hash_file_handle_for_test(slot, make_ops(), 100, 20ms, nullptr, kUnpaced);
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

TEST_CASE("a setup that throws std::bad_alloc answers Rejected with no digest, runs no op and leaves the slot free",
          "[win_file_hash][bounded_os_call][agent]") {
    auto& slot = fresh_slot();
    auto calls = std::make_shared<Calls>();
    // The ops are built, then the setup fails: what it built is destroyed on the calling thread.
    std::weak_ptr<int> owner;
    bool built = false;
    const auto throwing = [&calls, &owner, &built]() -> std::unique_ptr<HandleHashOps> {
        auto token = std::make_shared<int>(0);
        owner = token;
        built = true;
        auto ops = counted_ops(calls, regular_file(3));
        ops->reopen = [token]() -> std::uint32_t { return 0; };
        throw std::bad_alloc();
    };
    HandleHashResult r;
    yuzu::test::must_return_within(10s, "handle hash with a setup that throws", [&] {
        r = hash_file_handle_setup_for_test(slot, throwing, 100, kNeverHit, nullptr, kUnpaced);
    });
    CHECK(r.status == BoundedStatus::Rejected);
    CHECK(r.hex.empty());
    CHECK(r.bytes_hashed == 0);
    CHECK(calls->held + calls->reopen + calls->data + calls->read == 0);
    REQUIRE(built);
    CHECK(owner.expired());
    CHECK(slot.try_acquire().result == SingleFlightSlot::Acquire::acquired); // no worker holds it
    slot.release();
    CHECK(slot_recovered(slot)); // and a later call completes on it

    // Any other exception from the setup is contained the same way.
    const auto other = hash_file_handle_setup_for_test(
        slot, []() -> std::unique_ptr<HandleHashOps> { throw std::runtime_error("setup"); }, 100, kNeverHit, nullptr, kUnpaced);
    CHECK(other.status == BoundedStatus::Rejected);
}

TEST_CASE("a setup that returns no ops answers Rejected", "[win_file_hash][bounded_os_call][agent]") {
    auto& slot = fresh_slot();
    const auto r = hash_file_handle_setup_for_test(
        slot, []() -> std::unique_ptr<HandleHashOps> { return nullptr; }, 100, kNeverHit, nullptr, kUnpaced);
    CHECK(r.status == BoundedStatus::Rejected);
    CHECK(r.hex.empty());
    CHECK(slot.try_acquire().result == SingleFlightSlot::Acquire::acquired);
    slot.release();

    // A setup that does build ops runs the same call as the plain seam.
    auto calls = std::make_shared<Calls>();
    const auto ok = hash_file_handle_setup_for_test(
        slot, [&calls] { return counted_ops(calls, regular_file(0)); }, 100, kNeverHit, nullptr, kUnpaced);
    CHECK(ok.status == BoundedStatus::Completed);
    CHECK(ok.outcome == HandleHashOutcome::ok);
    CHECK(calls->held == 1);
}

TEST_CASE("the ops, and so the handles, are destroyed on the worker thread before the slot is freed",
          "[win_file_hash][bounded_os_call][agent]") {
    // A completed hash, and a refusal: both end on the worker, which destroys the ops before it returns.
    for (const bool refused : {false, true}) {
        INFO((refused ? "refused" : "hashed"));
        auto& slot = fresh_slot();
        auto calls = std::make_shared<Calls>();
        auto facts = regular_file(3);
        facts.disk_file = !refused;
        auto ops = serving_ops(calls, std::make_shared<const std::string>("abc"), 3, nullptr);
        ops->held_facts = [facts]() -> std::expected<HandleHashFacts, std::uint32_t> { return facts; };
        const auto where = own_a_sentinel(*ops, slot);
        const auto r = hash_file_handle_for_test(slot, std::move(ops), 3, kNeverHit, nullptr, kUnpaced);
        CHECK(r.outcome == (refused ? HandleHashOutcome::not_regular : HandleHashOutcome::ok));
        REQUIRE(where->done.load()); // gone by the time the call returns
        CHECK(where->thread != std::this_thread::get_id());
        CHECK(where->slot_held);
    }
}

TEST_CASE("an abandoned worker destroys its ops after the OS returns and before it frees the slot",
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
    auto entered_f = entered->get_future();
    auto ops = stalled_ops(std::make_shared<Calls>(), gate.get_future().share(), entered);
    const auto where = own_a_sentinel(*ops, slot);
    HandleHashResult r;
    yuzu::test::must_return_within(10s, "handle hash, never returns", [&] {
        r = hash_file_handle_for_test(slot, std::move(ops), 100, 200ms, nullptr, kUnpaced);
    });
    CHECK(r.status == BoundedStatus::TimedOut);
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);
    CHECK_FALSE(where->done.load()); // the worker still holds them: the caller has gone and closed nothing

    release();
    REQUIRE(slot_recovered(slot));
    REQUIRE(where->done.load());
    CHECK(where->thread != std::this_thread::get_id());
    CHECK(where->slot_held); // destroyed while the worker still held the slot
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
        auto ops = counted_ops(calls, regular_file(10));
        ops->reopen = [calls, f]() -> std::uint32_t {
            ++calls->reopen;
            return f.os_error;
        };
        const auto r = hash_file_handle_for_test(fresh_slot(), std::move(ops), 100, kNeverHit, nullptr, kUnpaced);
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
        auto ops = counted_ops(calls, regular_file(10));
        ops->data_facts = [calls, later]() -> std::expected<HandleHashFacts, std::uint32_t> {
            ++calls->data;
            return later;
        };
        const auto r = hash_file_handle_for_test(fresh_slot(), std::move(ops), 100, kNeverHit, nullptr, kUnpaced);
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
        auto ops = counted_ops(calls, regular_file(10));
        ops->data_facts = [calls, later]() -> std::expected<HandleHashFacts, std::uint32_t> {
            ++calls->data;
            return later;
        };
        const auto r = hash_file_handle_for_test(fresh_slot(), std::move(ops), 100, kNeverHit, nullptr, kUnpaced);
        check_ended(r, m.why);
        CHECK(calls->read == 0);
    }
}

TEST_CASE("a failed query of the data handle keeps its own cause and its OS code",
          "[win_file_hash][bounded_os_call][agent]") {
    auto calls = std::make_shared<Calls>();
    auto ops = counted_ops(calls, regular_file(10));
    ops->data_facts = [calls]() -> std::expected<HandleHashFacts, std::uint32_t> {
        ++calls->data;
        return std::unexpected(std::uint32_t{1117});
    };
    const auto r = hash_file_handle_for_test(fresh_slot(), std::move(ops), 100, kNeverHit, nullptr, kUnpaced);
    check_ended(r, HandleHashOutcome::unknown);
    CHECK(r.os_error == 1117);
    CHECK(calls->read == 0);
}

namespace {

/// What a cache hook was asked and told. Shared with the hook, so it outlives an abandoned worker; it is read
/// after the call has completed.
struct CacheLog {
    std::atomic<int> lookups{0};
    std::atomic<int> stores{0};
    yuzu::shared::fs_read::FileStamp looked_up;
    yuzu::shared::fs_read::FileStamp stored_at;
    std::string stored_hex;
};

/// A cache that answers `hit` to every lookup and logs both of its calls.
HeldHashCache logged_cache(const std::shared_ptr<CacheLog>& log, std::optional<std::string> hit) {
    return HeldHashCache{
        .lookup = [log, hit = std::move(hit)](const yuzu::shared::fs_read::FileStamp& stamp) {
            ++log->lookups;
            log->looked_up = stamp;
            return hit;
        },
        .store = [log](const yuzu::shared::fs_read::FileStamp& stamp, const std::string& hex) {
            ++log->stores;
            log->stored_at = stamp;
            log->stored_hex = hex;
        }};
}

constexpr const char* kStoredDigest = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
constexpr const char* kAbcVector = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

} // namespace

TEST_CASE("a cache hit is answered only after the data-right open and its checks, with no read",
          "[win_file_hash][bounded_os_call][agent]") {
    auto calls = std::make_shared<Calls>();
    auto log = std::make_shared<CacheLog>();
    const auto r = hash_file_handle_with_cache_for_test(fresh_slot(), counted_ops(calls, regular_file(10)),
                                                        logged_cache(log, kStoredDigest), 100, kNeverHit, nullptr,
                                                        kUnpaced);
    CHECK(r.status == BoundedStatus::Completed);
    CHECK(r.outcome == HandleHashOutcome::ok);
    CHECK(r.hex == kStoredDigest);
    CHECK(r.bytes_hashed == 0);
    CHECK(r.stamp == regular_file(10).stamp);
    CHECK(calls->held == 1);
    CHECK(calls->reopen == 1); // the hit came after the one data-right open
    CHECK(calls->data == 1);   // and after the data handle was judged
    CHECK(calls->read == 0);
    CHECK(log->lookups == 1);
    CHECK(log->looked_up == regular_file(10).stamp); // asked with the data handle's stamp
    CHECK(log->stores == 0);
}

TEST_CASE("the cache is not asked when the file is refused before the first read",
          "[win_file_hash][bounded_os_call][agent]") {
    // Every refusal the flow makes before its one lookup, each with its own cause kept.
    struct Refusal {
        const char* name;
        HandleHashOutcome why;
        std::function<void(HandleHashOps&, const std::shared_ptr<Calls>&)> shape;
        std::uint64_t held_size;
    };
    const std::vector<Refusal> refusals{
        {"held file over the cap", HandleHashOutcome::oversize, [](HandleHashOps&, const auto&) {}, 101},
        {"failed data-right open", HandleHashOutcome::access_denied,
         [](HandleHashOps& ops, const std::shared_ptr<Calls>& calls) {
             ops.reopen = [calls]() -> std::uint32_t {
                 ++calls->reopen;
                 return 5;
             };
         },
         10},
        {"data handle with a recall attribute", HandleHashOutcome::placeholder,
         [](HandleHashOps& ops, const std::shared_ptr<Calls>& calls) {
             HandleHashFacts later = regular_file(10);
             later.attributes = fsw::kAttrRecallOnOpen;
             ops.data_facts = [calls, later]() -> std::expected<HandleHashFacts, std::uint32_t> {
                 ++calls->data;
                 return later;
             };
         },
         10},
        {"data handle on another file", HandleHashOutcome::changed,
         [](HandleHashOps& ops, const std::shared_ptr<Calls>& calls) {
             HandleHashFacts later = regular_file(10);
             later.stamp.id = 43;
             ops.data_facts = [calls, later]() -> std::expected<HandleHashFacts, std::uint32_t> {
                 ++calls->data;
                 return later;
             };
         },
         10},
        {"data handle past the cap", HandleHashOutcome::oversize,
         [](HandleHashOps& ops, const std::shared_ptr<Calls>& calls) {
             ops.data_facts = [calls]() -> std::expected<HandleHashFacts, std::uint32_t> {
                 ++calls->data;
                 return regular_file(101);
             };
         },
         10}};
    for (const Refusal& refusal : refusals) {
        INFO(refusal.name);
        auto calls = std::make_shared<Calls>();
        auto log = std::make_shared<CacheLog>();
        auto ops = counted_ops(calls, regular_file(refusal.held_size));
        refusal.shape(*ops, calls);
        const auto r = hash_file_handle_with_cache_for_test(fresh_slot(), std::move(ops),
                                                            logged_cache(log, kStoredDigest), 100, kNeverHit, nullptr,
                                                            kUnpaced);
        check_ended(r, refusal.why);
        CHECK(log->lookups == 0);
        CHECK(log->stores == 0);
        CHECK(calls->read == 0);
    }
}

TEST_CASE("a cache miss hashes the file and stores its digest once; nothing else is stored",
          "[win_file_hash][bounded_os_call][agent]") {
    SECTION("an ok hash is stored with the stamp it was taken at") {
        auto calls = std::make_shared<Calls>();
        auto log = std::make_shared<CacheLog>();
        const auto abc = std::make_shared<const std::string>("abc");
        const auto r = hash_file_handle_with_cache_for_test(fresh_slot(), serving_ops(calls, abc, 3, nullptr),
                                                            logged_cache(log, std::nullopt), 3, kNeverHit, nullptr,
                                                            kUnpaced);
        CHECK(r.outcome == HandleHashOutcome::ok);
        CHECK(r.hex == kAbcVector);
        CHECK(r.bytes_hashed == 3);
        CHECK(log->lookups == 1);
        CHECK(log->stores == 1);
        CHECK(log->stored_hex == kAbcVector);
        CHECK(log->stored_at == regular_file(3).stamp);
    }
    SECTION("a failed read stores nothing") {
        auto calls = std::make_shared<Calls>();
        auto log = std::make_shared<CacheLog>();
        auto ops = serving_ops(calls, std::make_shared<const std::string>("abc"), 3, nullptr);
        ops->read = [](std::uint64_t, char*, std::size_t) -> std::expected<std::size_t, std::uint32_t> {
            return std::unexpected(std::uint32_t{1117});
        };
        const auto r = hash_file_handle_with_cache_for_test(fresh_slot(), std::move(ops),
                                                            logged_cache(log, std::nullopt), 3, kNeverHit, nullptr,
                                                            kUnpaced);
        check_ended(r, HandleHashOutcome::read_failed);
        CHECK(log->lookups == 1);
        CHECK(log->stores == 0);
    }
    SECTION("a file that changed during the read stores nothing") {
        auto calls = std::make_shared<Calls>();
        auto log = std::make_shared<CacheLog>();
        auto ops = serving_ops(calls, std::make_shared<const std::string>("abc"), 3, nullptr);
        ops->data_facts = [calls]() -> std::expected<HandleHashFacts, std::uint32_t> {
            HandleHashFacts f = regular_file(3);
            f.stamp.mtime_s += ++calls->data; // another stamp at every query
            return f;
        };
        const auto r = hash_file_handle_with_cache_for_test(fresh_slot(), std::move(ops),
                                                            logged_cache(log, std::nullopt), 3, kNeverHit, nullptr,
                                                            kUnpaced);
        CHECK(r.outcome == HandleHashOutcome::changed);
        CHECK(r.hex.empty());
        CHECK(log->stores == 0);
    }
}

TEST_CASE("a file is hashed whole in sequential 64 KiB chunks and answers its digest and stamp",
          "[win_file_hash][bounded_os_call][agent]") {
    const auto content = file_content(200000);
    auto calls = std::make_shared<Calls>();
    auto log = std::make_shared<ReadLog>();
    const auto r = hash_file_handle_for_test(fresh_slot(), serving_ops(calls, content, 200000, log), 200000,
                                             kNeverHit, nullptr, kUnpaced);
    CHECK(r.status == BoundedStatus::Completed);
    CHECK(r.outcome == HandleHashOutcome::ok);
    CHECK(r.hex == yuzu::shared::sha256_hex(*content));
    CHECK(r.bytes_hashed == 200000);
    CHECK(r.os_error == 0);
    CHECK(r.stamp == regular_file(200000).stamp);
    // Each request starts where the last ended and asks for at most one buffer, and the last asks one
    // byte past the stamped size, which is how a file that grew is seen.
    const ReadLog expected{{0, 65536}, {65536, 65536}, {131072, 65536}, {196608, 3393}, {200000, 1}};
    CHECK(*log == expected);
    CHECK(calls->data == 2); // the judgment, and the stamp after the last read
}

TEST_CASE("the known vectors: abc, an empty file, and a file exactly at the cap",
          "[win_file_hash][bounded_os_call][agent]") {
    const auto abc = std::make_shared<const std::string>("abc");
    const auto empty = std::make_shared<const std::string>();
    const auto r1 = hash_file_handle_for_test(fresh_slot(), serving_ops(std::make_shared<Calls>(), abc, 3, nullptr),
                                              3, kNeverHit, nullptr, kUnpaced);
    CHECK(r1.outcome == HandleHashOutcome::ok);
    CHECK(r1.hex == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    const auto r2 = hash_file_handle_for_test(
        fresh_slot(), serving_ops(std::make_shared<Calls>(), empty, 0, nullptr), 0, kNeverHit, nullptr, kUnpaced);
    CHECK(r2.outcome == HandleHashOutcome::ok);
    CHECK(r2.hex == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    CHECK(r2.bytes_hashed == 0);
}

TEST_CASE("short reads are followed to the end of the file",
          "[win_file_hash][bounded_os_call][agent]") {
    const auto content = file_content(10000);
    auto calls = std::make_shared<Calls>();
    auto ops = serving_ops(calls, content, 10000, nullptr);
    ops->read = [content](std::uint64_t at, char* buf, std::size_t len) -> std::expected<std::size_t, std::uint32_t> {
        if (at >= content->size())
            return std::size_t{0};
        const std::size_t n = (std::min)({len, std::size_t{1000}, content->size() - static_cast<std::size_t>(at)});
        std::memcpy(buf, content->data() + at, n);
        return n;
    };
    const auto r = hash_file_handle_for_test(fresh_slot(), std::move(ops), 10000, kNeverHit, nullptr, kUnpaced);
    CHECK(r.outcome == HandleHashOutcome::ok);
    CHECK(r.hex == yuzu::shared::sha256_hex(*content));
    CHECK(r.bytes_hashed == 10000);
}

TEST_CASE("a count past the request is clamped to it, and the total never passes the stamped size",
          "[win_file_hash][bounded_os_call][agent]") {
    const auto content = file_content(150000);
    auto calls = std::make_shared<Calls>();
    auto ops = serving_ops(calls, content, 150000, nullptr);
    // Over-reports every full chunk by 5000 bytes it never wrote.
    ops->read = [content](std::uint64_t at, char* buf, std::size_t len) -> std::expected<std::size_t, std::uint32_t> {
        if (at >= content->size())
            return std::size_t{0};
        const std::size_t n = (std::min)(len, content->size() - static_cast<std::size_t>(at));
        std::memcpy(buf, content->data() + at, n);
        return n == len ? n + 5000 : n;
    };
    const auto r = hash_file_handle_for_test(fresh_slot(), std::move(ops), 150000, kNeverHit, nullptr, kUnpaced);
    CHECK(r.outcome == HandleHashOutcome::ok);
    CHECK(r.hex == yuzu::shared::sha256_hex(*content));
    CHECK(r.bytes_hashed == 150000);
}

TEST_CASE("a file that runs past its stamped size, or ends short of it, is changed with no digest",
          "[win_file_hash][bounded_os_call][agent]") {
    // Grew: 100 bytes are stamped, 150 are there.
    const auto r1 = hash_file_handle_for_test(
        fresh_slot(), serving_ops(std::make_shared<Calls>(), file_content(150), 100, nullptr), 1000, kNeverHit,
        nullptr, kUnpaced);
    check_ended(r1, HandleHashOutcome::changed);
    // Shrank: 100 bytes are stamped, 60 are there, and the stamp after still says 100.
    const auto r2 = hash_file_handle_for_test(
        fresh_slot(), serving_ops(std::make_shared<Calls>(), file_content(60), 100, nullptr), 1000, kNeverHit,
        nullptr, kUnpaced);
    CHECK(r2.status == BoundedStatus::Completed);
    CHECK(r2.outcome == HandleHashOutcome::changed);
    CHECK(r2.hex.empty());
    CHECK(r2.bytes_hashed == 60);
}

TEST_CASE("a stamp that differs after the last read is changed with no digest, whichever field moved",
          "[win_file_hash][bounded_os_call][agent]") {
    using Stamp = yuzu::shared::fs_read::FileStamp;
    struct Move {
        const char* field;
        void (*apply)(Stamp&);
    };
    const Move moves[] = {
        {"size", [](Stamp& s) { ++s.size; }},
        {"mtime_s", [](Stamp& s) { ++s.mtime_s; }},
        {"mtime_ns", [](Stamp& s) { ++s.mtime_ns; }},
        {"ctime_s", [](Stamp& s) { ++s.ctime_s; }},
        {"ctime_ns", [](Stamp& s) { ++s.ctime_ns; }},
        {"id", [](Stamp& s) { ++s.id; }},
        {"dev", [](Stamp& s) { ++s.dev; }},
    };
    for (const auto& move : moves) {
        INFO(move.field);
        auto calls = std::make_shared<Calls>();
        const auto content = file_content(100);
        auto ops = serving_ops(calls, content, 100, nullptr);
        // The first query (the judgment on the data handle) is true; the one after the read is not.
        ops->data_facts = [calls, apply = move.apply]() -> std::expected<HandleHashFacts, std::uint32_t> {
            HandleHashFacts facts = regular_file(100);
            if (++calls->data > 1)
                apply(facts.stamp);
            return facts;
        };
        const auto r = hash_file_handle_for_test(fresh_slot(), std::move(ops), 1000, kNeverHit, nullptr, kUnpaced);
        CHECK(r.status == BoundedStatus::Completed);
        CHECK(r.outcome == HandleHashOutcome::changed);
        CHECK(r.hex.empty());
        CHECK(r.bytes_hashed == 100); // all of it was read, and none of it is offered
    }
}

TEST_CASE("a failed read keeps its own cause and OS code and offers no digest",
          "[win_file_hash][bounded_os_call][agent]") {
    struct Failure {
        std::uint32_t os_error;
        HandleHashOutcome why;
    };
    for (const Failure f : {Failure{5, HandleHashOutcome::access_denied},
                            Failure{32, HandleHashOutcome::sharing_violation},
                            Failure{1117, HandleHashOutcome::read_failed}}) {
        INFO(f.os_error);
        const auto content = file_content(200000);
        auto calls = std::make_shared<Calls>();
        auto ops = serving_ops(calls, content, 200000, nullptr);
        ops->read = [calls, f](std::uint64_t, char* buf, std::size_t len) -> std::expected<std::size_t, std::uint32_t> {
            if (++calls->read == 2) // the second chunk fails
                return std::unexpected(f.os_error);
            std::memset(buf, 'x', len);
            return len;
        };
        const auto r = hash_file_handle_for_test(fresh_slot(), std::move(ops), 200000, kNeverHit, nullptr, kUnpaced);
        CHECK(r.status == BoundedStatus::Completed);
        CHECK(r.outcome == f.why);
        CHECK(r.os_error == f.os_error);
        CHECK(r.hex.empty());
        CHECK(r.bytes_hashed == 65536);
    }
}

TEST_CASE("a cancel set while reading stops at the next chunk with no digest",
          "[win_file_hash][bounded_os_call][agent]") {
    const auto content = file_content(300000);
    auto calls = std::make_shared<Calls>();
    const auto cancel = std::make_shared<std::atomic<bool>>(false);
    auto ops = serving_ops(calls, content, 300000, nullptr);
    ops->read = [calls, cancel](std::uint64_t, char* buf, std::size_t len) -> std::expected<std::size_t, std::uint32_t> {
        if (++calls->read == 2)
            *cancel = true; // asked for between the second and the third chunk
        std::memset(buf, 'x', len);
        return len;
    };
    const auto r = hash_file_handle_for_test(fresh_slot(), std::move(ops), 300000, kNeverHit, cancel, kUnpaced);
    CHECK(r.status == BoundedStatus::Completed);
    CHECK(r.outcome == HandleHashOutcome::cancelled);
    CHECK(r.hex.empty());
    CHECK(r.bytes_hashed == 131072); // two chunks were read before the flag was seen
    CHECK(calls->read == 2);
}

TEST_CASE("the deadline is checked between chunks: a reader that never ends stops its own worker",
          "[win_file_hash][bounded_os_call][agent]") {
    auto& slot = fresh_slot();
    auto calls = std::make_shared<Calls>();
    // A file of a terabyte that serves zeros for ever: only the deadline ends the call.
    auto ops = counted_ops(calls, regular_file(1ull << 40));
    ops->read = [calls](std::uint64_t, char* buf, std::size_t len) -> std::expected<std::size_t, std::uint32_t> {
        ++calls->read;
        std::memset(buf, 0, len);
        return len;
    };
    HandleHashResult r;
    yuzu::test::must_return_within(10s, "handle hash of a reader that never ends", [&] {
        r = hash_file_handle_for_test(slot, std::move(ops), 1ull << 41, 150ms, nullptr, kUnpaced);
    });
    // The worker's own deadline and the driver's fall within microseconds of each other, so the call
    // ends as `timeout` (the worker saw it first) or TimedOut (the driver did): either way no digest.
    CHECK(((r.status == BoundedStatus::TimedOut) ||
           (r.status == BoundedStatus::Completed && r.outcome == HandleHashOutcome::timeout)));
    CHECK(r.hex.empty());
    // The worker ended by itself, between two chunks: the slot is free again without anything opened.
    CHECK(slot_recovered(slot));
}

#ifdef _WIN32

// ---- real files: the Windows body over handles the OS opened ----

namespace {

/// Owns a handle the test opened.
struct TestHandle {
    HANDLE h;
    explicit TestHandle(HANDLE x) : h(x) {}
    TestHandle(const TestHandle&) = delete;
    TestHandle& operator=(const TestHandle&) = delete;
    ~TestHandle() {
        if (h != INVALID_HANDLE_VALUE)
            CloseHandle(h);
    }
    [[nodiscard]] bool ok() const { return h != INVALID_HANDLE_VALUE; }
};

constexpr DWORD kAllShares = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

/// A new file `name` of `bytes` under the scratch directory `dir`, which is created here.
std::filesystem::path make_file(const yuzu::test::TempDir& dir, const std::string& name, const std::string& bytes) {
    std::filesystem::create_directories(dir.path);
    const auto path = dir.path / name;
    std::ofstream out(path, std::ios::binary);
    out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    return path;
}

/// The call under test, over the handle the test holds.
HandleHashResult hash_of(HANDLE h, HashIoMode mode = HashIoMode::normal) {
    return hash_file_handle_bounded(fresh_slot(), h, 1024 * kMiB, 30s, nullptr, mode, kUnpaced);
}

/// Writes `mib` MiB to a new file at `path` with no cache (unbuffered, written through), so the file's first
/// read comes from the disk. An unbuffered write needs an aligned buffer.
bool write_uncached(const std::filesystem::path& path, std::uint64_t mib) {
    const TestHandle file{CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                                      FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH, nullptr)};
    const std::unique_ptr<void, void (*)(void*)> block{_aligned_malloc(static_cast<std::size_t>(kMiB), 4096),
                                                       [](void* p) { _aligned_free(p); }};
    if (!file.ok() || !block)
        return false;
    std::memset(block.get(), 'm', static_cast<std::size_t>(kMiB));
    for (std::uint64_t i = 0; i < mib; ++i) {
        DWORD written = 0;
        if (!WriteFile(file.h, block.get(), static_cast<DWORD>(kMiB), &written, nullptr) || written != kMiB)
            return false;
    }
    return true;
}

constexpr const char* kAbcDigest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

} // namespace

TEST_CASE("a held file handle is hashed to the known vector and the caller's position and bytes do not move",
          "[win_file_hash][bounded_os_call][agent]") {
    const yuzu::test::TempDir dir{"yuzu_test_file_hash_"};
    const auto path = make_file(dir, "abc.bin", "abc");
    const TestHandle file{CreateFileW(path.c_str(), GENERIC_READ, kAllShares, nullptr, OPEN_EXISTING,
                                      FILE_ATTRIBUTE_NORMAL, nullptr)};
    REQUIRE(file.ok());
    LARGE_INTEGER one{};
    one.QuadPart = 1;
    REQUIRE(SetFilePointerEx(file.h, one, nullptr, FILE_BEGIN));

    for (const HashIoMode mode : {HashIoMode::normal, HashIoMode::background}) {
        const auto r = hash_of(file.h, mode);
        CHECK(r.status == BoundedStatus::Completed);
        CHECK(r.outcome == HandleHashOutcome::ok);
        CHECK(r.hex == kAbcDigest);
        CHECK(r.bytes_hashed == 3);
        CHECK(r.stamp.size == 3);
    }

    LARGE_INTEGER zero{};
    LARGE_INTEGER where{};
    REQUIRE(SetFilePointerEx(file.h, zero, &where, FILE_CURRENT));
    CHECK(where.QuadPart == 1); // the caller's file position is where the caller left it
    char next = 0;
    DWORD got = 0;
    REQUIRE(ReadFile(file.h, &next, 1, &got, nullptr));
    CHECK(got == 1);
    CHECK(next == 'b'); // and its next read continues from there
    std::ifstream again(path, std::ios::binary);
    const std::string bytes((std::istreambuf_iterator<char>(again)), std::istreambuf_iterator<char>());
    CHECK(bytes == "abc");
}

TEST_CASE("the stamp's volume is the 64-bit volume serial the file id query answers",
          "[win_file_hash][bounded_os_call][agent]") {
    const yuzu::test::TempDir dir{"yuzu_test_file_hash_"};
    const auto path = make_file(dir, "abc.bin", "abc");
    const TestHandle file{CreateFileW(path.c_str(), GENERIC_READ, kAllShares, nullptr, OPEN_EXISTING,
                                      FILE_ATTRIBUTE_NORMAL, nullptr)};
    REQUIRE(file.ok());
    FILE_ID_INFO id{};
    REQUIRE(GetFileInformationByHandleEx(file.h, FileIdInfo, &id, sizeof(id)));
    const auto r = hash_of(file.h);
    REQUIRE(r.outcome == HandleHashOutcome::ok);
    CHECK(r.stamp.dev == id.VolumeSerialNumber);
}

TEST_CASE("an attribute-only handle is enough: the data right is the call's own open",
          "[win_file_hash][bounded_os_call][agent]") {
    const yuzu::test::TempDir dir{"yuzu_test_file_hash_"};
    const auto path = make_file(dir, "abc.bin", "abc");
    const TestHandle file{CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES | SYNCHRONIZE, kAllShares, nullptr,
                                      OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)};
    REQUIRE(file.ok());
    const auto r = hash_of(file.h);
    CHECK(r.outcome == HandleHashOutcome::ok);
    CHECK(r.hex == kAbcDigest);
}

TEST_CASE("the held-file entry hashes a handle its caller keeps, asks the cache after its open and closes only its own",
          "[win_file_hash][bounded_os_call][agent]") {
    const yuzu::test::TempDir dir{"yuzu_test_file_hash_"};
    const auto path = make_file(dir, "abc.bin", "abc");
    auto log = std::make_shared<CacheLog>();
    {
        const TestHandle file{CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES | SYNCHRONIZE, kAllShares, nullptr,
                                          OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)};
        REQUIRE(file.ok());
        const auto stop_at = std::chrono::steady_clock::now() + 30s;
        const auto miss = logged_cache(log, std::nullopt);
        const auto first = yuzu::agent::win::detail::hash_held_file_on_worker(file.h, 1024, stop_at, nullptr, &miss);
        CHECK(first.outcome == HandleHashOutcome::ok);
        CHECK(first.hex == kAbcDigest);
        CHECK(first.bytes_hashed == 3);
        CHECK(log->stores == 1);
        CHECK(log->stored_hex == kAbcDigest);
        // the handle is the caller's still: a second call over it is answered from the cache, with no read
        const auto hit = logged_cache(log, kStoredDigest);
        const auto second = yuzu::agent::win::detail::hash_held_file_on_worker(file.h, 1024, stop_at, nullptr, &hit);
        CHECK(second.outcome == HandleHashOutcome::ok);
        CHECK(second.hex == kStoredDigest);
        CHECK(second.bytes_hashed == 0);
        // and no cache is no cache
        const auto bare = yuzu::agent::win::detail::hash_held_file_on_worker(file.h, 1024, stop_at, nullptr, nullptr);
        CHECK(bare.outcome == HandleHashOutcome::ok);
        CHECK(bare.hex == kAbcDigest);
    }
    // the test's handle is closed: the entry's own data handle must be too
    const TestHandle exclusive{CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                                           FILE_ATTRIBUTE_NORMAL, nullptr)};
    CHECK(exclusive.ok());
}

TEST_CASE("when the call returns, every handle it opened is closed: a share-none open of the file succeeds",
          "[win_file_hash][bounded_os_call][agent]") {
    const yuzu::test::TempDir dir{"yuzu_test_file_hash_"};
    const auto path = make_file(dir, "abc.bin", "abc");
    // A hashed file (the duplicate and the data handle) and an oversize one (the duplicate alone).
    for (const std::uint64_t cap : {std::uint64_t{1024}, std::uint64_t{1}}) {
        INFO(cap);
        {
            const TestHandle file{CreateFileW(path.c_str(), GENERIC_READ, kAllShares, nullptr, OPEN_EXISTING,
                                              FILE_ATTRIBUTE_NORMAL, nullptr)};
            REQUIRE(file.ok());
            const auto r = hash_file_handle_bounded(fresh_slot(), file.h, cap, 30s, nullptr, HashIoMode::normal, kUnpaced);
            CHECK(r.outcome == (cap == 1 ? HandleHashOutcome::oversize : HandleHashOutcome::ok));
        } // the test's own handle is closed: nothing else may still hold the file
        const TestHandle exclusive{CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                                               FILE_ATTRIBUTE_NORMAL, nullptr)};
        CHECK(exclusive.ok());
    }
}

TEST_CASE("a directory handle and a file with the offline attribute are refused",
          "[win_file_hash][bounded_os_call][agent]") {
    const yuzu::test::TempDir dir{"yuzu_test_file_hash_"};
    const auto path = make_file(dir, "offline.bin", "abc");
    const TestHandle directory{CreateFileW(dir.path.c_str(), GENERIC_READ, kAllShares, nullptr, OPEN_EXISTING,
                                           FILE_FLAG_BACKUP_SEMANTICS, nullptr)};
    REQUIRE(directory.ok());
    check_ended(hash_of(directory.h), HandleHashOutcome::not_regular);

    REQUIRE(SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_OFFLINE));
    const TestHandle file{CreateFileW(path.c_str(), GENERIC_READ, kAllShares, nullptr, OPEN_EXISTING,
                                      FILE_ATTRIBUTE_NORMAL, nullptr)};
    REQUIRE(file.ok());
    check_ended(hash_of(file.h), HandleHashOutcome::placeholder);
}

TEST_CASE("a junction opened as the reparse point itself is not_regular: the directory bit is judged first",
          "[win_file_hash][bounded_os_call][agent]") {
    const yuzu::test::TempDir dir{"yuzu_test_file_hash_"};
    std::filesystem::create_directories(dir.path / "target");
    REQUIRE(yuzu::test::create_junction(dir.path / "junc", dir.path / "target"));
    const TestHandle junction{CreateFileW((dir.path / "junc").c_str(), FILE_READ_ATTRIBUTES | SYNCHRONIZE, kAllShares,
                                          nullptr, OPEN_EXISTING,
                                          FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr)};
    REQUIRE(junction.ok());
    check_ended(hash_of(junction.h), HandleHashOutcome::not_regular);
}

TEST_CASE("a file symbolic link opened as the reparse point itself is link",
          "[win_file_hash][bounded_os_call][agent]") {
    const yuzu::test::TempDir dir{"yuzu_test_file_hash_"};
    const auto target = make_file(dir, "abc.bin", "abc");
    std::error_code ec;
    std::filesystem::create_symlink(target, dir.path / "abc_link.bin", ec); // may need a privilege
    if (ec) {
        WARN("symbolic-link case skipped: the account cannot create a symbolic link");
        return;
    }
    const TestHandle symlink_handle{CreateFileW((dir.path / "abc_link.bin").c_str(), FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                                                kAllShares, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT,
                                                nullptr)};
    REQUIRE(symlink_handle.ok());
    check_ended(hash_of(symlink_handle.h), HandleHashOutcome::link);
}

TEST_CASE("a file another handle holds against readers answers sharing_violation with its code",
          "[win_file_hash][bounded_os_call][agent]") {
    const yuzu::test::TempDir dir{"yuzu_test_file_hash_"};
    const auto path = make_file(dir, "held.bin", "abc");
    // A writer that shares writes but not reads: only an attribute-only handle can still be opened.
    const TestHandle writer{CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                                        FILE_ATTRIBUTE_NORMAL, nullptr)};
    REQUIRE(writer.ok());
    const TestHandle file{CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES | SYNCHRONIZE, kAllShares, nullptr,
                                      OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)};
    REQUIRE(file.ok());
    const auto r = hash_of(file.h);
    check_ended(r, HandleHashOutcome::sharing_violation);
    CHECK(r.os_error == ERROR_SHARING_VIOLATION);
}

TEST_CASE("a null or invalid handle is unknown with ERROR_INVALID_HANDLE, never a digest",
          "[win_file_hash][bounded_os_call][agent]") {
    for (void* handle : {static_cast<void*>(nullptr), static_cast<void*>(INVALID_HANDLE_VALUE)}) {
        const auto r = hash_file_handle_bounded(fresh_slot(), handle, kMiB, 5s, nullptr, HashIoMode::normal, kUnpaced);
        check_ended(r, HandleHashOutcome::unknown);
        CHECK(r.os_error == ERROR_INVALID_HANDLE);
    }
}

TEST_CASE("a handle that is not a disk file (a pipe) is unknown with the OS code and reads nothing",
          "[win_file_hash][bounded_os_call][agent]") {
    HANDLE read_end = INVALID_HANDLE_VALUE;
    HANDLE write_end = INVALID_HANDLE_VALUE;
    REQUIRE(CreatePipe(&read_end, &write_end, nullptr, 0));
    const TestHandle reader{read_end};
    const TestHandle writer{write_end};
    const auto r = hash_of(reader.h);
    CHECK(r.status == BoundedStatus::Completed);
    CHECK(r.outcome == HandleHashOutcome::unknown);
    CHECK(r.os_error != 0);
    CHECK(r.hex.empty());
    CHECK(r.bytes_hashed == 0);
}

TEST_CASE("a handle value that is not open in the process fails the duplicate: unknown with its code, slot free",
          "[win_file_hash][bounded_os_call][agent]") {
    const yuzu::test::TempDir dir{"yuzu_test_file_hash_"};
    const auto path = make_file(dir, "abc.bin", "abc");
    HANDLE stale = INVALID_HANDLE_VALUE;
    {
        const TestHandle file{CreateFileW(path.c_str(), GENERIC_READ, kAllShares, nullptr, OPEN_EXISTING,
                                          FILE_ATTRIBUTE_NORMAL, nullptr)};
        REQUIRE(file.ok());
        stale = file.h;
    } // closed here: the value names no handle any more
    DWORD flags = 0;
    REQUIRE_FALSE(GetHandleInformation(stale, &flags));
    const auto r = hash_of(stale);
    check_ended(r, HandleHashOutcome::unknown);
    CHECK(r.os_error == ERROR_INVALID_HANDLE);

    // The failed duplicate never reached the driver: the next call on the slot completes.
    const TestHandle file{CreateFileW(path.c_str(), GENERIC_READ, kAllShares, nullptr, OPEN_EXISTING,
                                      FILE_ATTRIBUTE_NORMAL, nullptr)};
    REQUIRE(file.ok());
    CHECK(hash_of(file.h).outcome == HandleHashOutcome::ok);
}

// Real-host measurement for ADR-3008 D6, run by hand on a Windows host: `yuzu_agent_tests "[win_file_hash_measure]"`.
// Run it once on an idle host and once while another process saturates the same volume (that run may be stopped
// after the 1 GiB lines). The files go under YUZU_TEST_FILE_HASH_RATE_DIR, which must name a directory outside any
// antivirus exclusion; unset, it is a yuzu_test_ directory under the temp path, which is inside the Defender
// exclusion, and the printed `dir=` line says which one ran. Each size and mode gets a freshly written file,
// written with no cache, so its first pass is a cold read and its second a warm one; one line per size, mode and
// pass says which. The deadline constants are set from the slowest healthy idle rate with at least 4x margin; a saturated disk is a recorded limit.
TEST_CASE("hash rate of a held handle by size and I/O mode", "[.][win_file_hash_measure]") {
    const char* const root = yuzu::test::get_env("YUZU_TEST_FILE_HASH_RATE_DIR");
    const auto salted = yuzu::test::unique_temp_path("yuzu_test_file_hash_rate_");
    const auto dir = (root != nullptr && *root != '\0') ? std::filesystem::path{root} / salted.filename() : salted;
    std::filesystem::create_directories(dir);
    yuzu::test::ScopeExit cleanup{[&] {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }};
    WARN("file_hash_rate dir=" << dir.string());
    for (const std::uint64_t mib : {1ull, 64ull, 1024ull, 4096ull}) {
        for (const HashIoMode mode : {HashIoMode::normal, HashIoMode::background}) {
            const char* const mode_name = mode == HashIoMode::normal ? "normal" : "background";
            const auto path = dir / ("rate_" + std::to_string(mib) + "_" + mode_name + ".bin");
            REQUIRE(write_uncached(path, mib));
            const TestHandle file{CreateFileW(path.c_str(), GENERIC_READ, kAllShares, nullptr, OPEN_EXISTING,
                                              FILE_ATTRIBUTE_NORMAL, nullptr)};
            REQUIRE(file.ok());
            for (const auto& [pass, cache] : {std::pair{"first", "cold"}, std::pair{"second", "warm"}}) {
                const auto start = std::chrono::steady_clock::now();
                const auto r = hash_file_handle_bounded(fresh_slot(), file.h, 8192 * kMiB, kHandleHashDeadlineCeiling, nullptr, mode, kUnpaced);
                const double seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
                WARN("file_hash_rate size_mib=" << mib << " mode=" << mode_name << " pass=" << pass << " cache=" << cache
                                                << " status=" << static_cast<int>(r.status)
                                                << " outcome=" << static_cast<int>(r.outcome) << " seconds=" << seconds
                                                << " mib_per_s=" << static_cast<double>(mib) / (seconds > 0 ? seconds : 1e-9));
                CHECK(r.outcome == HandleHashOutcome::ok);
            }
        }
    }
}

#endif // _WIN32
