/**
 * test_win_file_ea.cpp -- yuzu::agent::win::read_tag_ea_bounded and write_tag_ea_bounded (agent-core).
 *
 * The injected-ops cases run on every OS through read_tag_ea_for_test and write_tag_ea_for_test, each on a
 * slot of its own, so a case that blocks a worker never holds the production slot. Ordering comes from
 * promises; anything an abandonable worker touches is captured BY VALUE.
 *
 * TEST-EFFICIENCY JUSTIFICATION (runtime depends on a clock and thread creation): the deadline on a detached
 * worker is the property under test (a few 100-200 ms waits). The Windows real-file cases use files of a few
 * bytes under the temp directory.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - refusal: judging the held handle after the attribute-right open, or not at all, fails the refusal case
 *    (it counts the opens, queries and sets); a failed facts query that loses its cause or code fails the
 *    cause case.
 *  - setup: a setup that throws and is not contained, or a worker that throws and answers TimedOut, fails the
 *    setup and throw cases; neither leaves the slot held.
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/bounded_single_flight.hpp>
#include <yuzu/agent/win_file_ea.hpp>

#include "test_bounded_return.hpp"
#include "test_helpers.hpp"
#include "bounded_run.hpp" // agents/core/src
#include "win_junction_test_support.hpp" // empty off Windows
#include "test_getenv.hpp"

#include <ntfs_ea_parsers.hpp>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <aclapi.h>   // the deny entry of the access-denied case
#include <lmcons.h>   // UNLEN: the account name the measurement reports
#include <winternl.h> // NTSTATUS, IO_STATUS_BLOCK (after windows.h)

#include <fs_walk_win.hpp> // content_stamp: the stamp a handle shows
#endif

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <expected>
#include <filesystem>
#include <fstream>
#include <future>
#include <iterator>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

using namespace std::chrono_literals;
using yuzu::agent::BoundedStatus;
using yuzu::agent::SingleFlightSlot;
using yuzu::agent::win::EaQueryReply;
using yuzu::agent::win::FileEaOps;
using yuzu::agent::win::FileEaOutcome;
using yuzu::agent::win::FileEaResult;
using yuzu::agent::win::FileEaSetup;
using yuzu::agent::win::HandleHashFacts;
using yuzu::agent::win::read_tag_ea_bounded;
using yuzu::agent::win::read_tag_ea_for_test;
using yuzu::agent::win::read_tag_ea_unexposed_for_test;
using yuzu::agent::win::write_tag_ea_bounded;
using yuzu::agent::win::write_tag_ea_for_test;
using yuzu::shared::fs_read::FileStamp;

namespace {
constexpr auto kNeverHit = 60s;
// The deadline of a case that stalls its worker on purpose. The worker has to start, pass its own stop point and
// reach the stalled call before the caller gives up, and the seam has no clock to inject, so the budget is long
// next to the scheduling delay of a loaded host.
constexpr auto kStallDeadline = 1s;
constexpr std::size_t kTagNameBytes = yuzu::agent::win::kFileTagEaName.size();

// FILE_ATTRIBUTE_* values the refusal cases set (stable Windows constants).
constexpr std::uint32_t kAttrDirectory = 0x10;
constexpr std::uint32_t kAttrReparsePoint = 0x400;
constexpr std::uint32_t kAttrOffline = 0x1000;
constexpr std::uint32_t kAttrRecallOnOpen = 0x40000;
constexpr std::uint32_t kAttrRecallOnDataAccess = 0x400000;

/// How often each OS call ran. Shared with the ops, so it outlives an abandoned worker.
struct Calls {
    std::atomic<int> held{0};
    std::atomic<int> reopen{0};
    std::atomic<int> ea_facts{0};
    std::atomic<int> query{0};
    std::atomic<int> set{0};
    std::atomic<int> tick{0};    ///< a sequence number for the order of the calls
    std::atomic<int> held_at{0}; ///< the tick of the first held-facts query
    std::atomic<int> reopen_at{0};
    std::atomic<int> ea_facts_at{0};
    std::string record;          ///< the record the last set was handed (read after the call returns)
    int attribute_calls() const { return reopen + ea_facts + query + set; }
};

HandleHashFacts regular_file(std::uint64_t size = 3) {
    HandleHashFacts f;
    f.disk_file = true;
    f.stamp.dev = 7;
    f.stamp.id = 42;
    f.stamp.size = size;
    f.stamp.mtime_s = 1000;
    f.stamp.ctime_s = 1000;
    return f;
}

/// Ops over a healthy file whose facts are `facts`. Every call is counted.
std::unique_ptr<FileEaOps> counted_ops(const std::shared_ptr<Calls>& calls, const HandleHashFacts& facts) {
    auto ops = std::make_unique<FileEaOps>();
    ops->held_facts = [calls, facts]() -> std::expected<HandleHashFacts, std::uint32_t> {
        if (++calls->held == 1)
            calls->held_at = ++calls->tick;
        return facts;
    };
    ops->reopen = [calls]() -> std::uint32_t {
        if (++calls->reopen == 1)
            calls->reopen_at = ++calls->tick;
        return 0;
    };
    ops->ea_facts = [calls, facts]() -> std::expected<HandleHashFacts, std::uint32_t> {
        if (++calls->ea_facts == 1)
            calls->ea_facts_at = ++calls->tick;
        return facts;
    };
    ops->query = [calls]() -> EaQueryReply {
        ++calls->query;
        return EaQueryReply{0xC0000052, 0, {}};
    };
    ops->set = [calls](std::string_view record) -> std::uint32_t {
        ++calls->set;
        calls->record.assign(record);
        return 0;
    };
    return ops;
}

FileEaSetup setup_of(const std::shared_ptr<Calls>& calls, const HandleHashFacts& facts) {
    return [calls, facts] { return counted_ops(calls, facts); };
}

/// A slot of the case's own, never destroyed: an abandoned worker may outlive the case.
SingleFlightSlot& fresh_slot() {
    return yuzu::agent::bounded_run::new_slot();
}

/// True once the slot admits and completes a call again.
bool slot_recovered(SingleFlightSlot& slot) {
    return yuzu::test::spin_until([&slot] {
        auto calls = std::make_shared<Calls>();
        return read_tag_ea_for_test(slot, setup_of(calls, regular_file()), kNeverHit).status ==
               BoundedStatus::Completed;
    });
}

/// A call that was refused or failed: Completed with `why`, and never a value.
void check_ended(const FileEaResult& r, FileEaOutcome why) {
    CHECK(r.status == BoundedStatus::Completed);
    CHECK(r.outcome == why);
    CHECK(r.value.empty());
}

/// A gate-controlled stall of the held-facts query: the first call into it announces itself on `entered`, then
/// waits for `opened`.
std::unique_ptr<FileEaOps> stalled_ops(const std::shared_ptr<Calls>& calls, std::shared_future<void> opened,
                                       std::shared_ptr<std::promise<void>> entered) {
    auto ops = counted_ops(calls, regular_file());
    ops->held_facts = [opened = std::move(opened), entered = std::move(entered),
                      calls]() -> std::expected<HandleHashFacts, std::uint32_t> {
        if (++calls->held == 1)
            entered->set_value();
        opened.wait();
        return regular_file();
    };
    return ops;
}

/// Where and when a Sentinel was destroyed. Shared with the test, so it outlives an abandoned worker.
struct Destroyed {
    std::atomic<bool> done{false};
    std::thread::id thread;
    bool slot_held = false; ///< the slot was still held (busy or abandoned) at that moment
};

/// Stands for a handle: owned only by the ops of one call, so it is destroyed when the last of their closures
/// is. It records the thread it was destroyed on and whether `slot` was still held.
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
std::shared_ptr<Destroyed> own_a_sentinel(FileEaOps& ops, SingleFlightSlot& slot) {
    auto where = std::make_shared<Destroyed>();
    ops.reopen = [sentinel = std::make_shared<Sentinel>(where, slot), inner = std::move(ops.reopen)] {
        return inner();
    };
    return where;
}

/// A gate a stalled call waits on. It opens when the test opens it and, if the test never does (a failing
/// REQUIRE), when it goes out of scope, so no worker is left waiting on it.
struct OpenGate {
    std::promise<void> promise;
    std::shared_future<void> opened = promise.get_future().share();
    bool is_open = false;
    OpenGate() = default;
    OpenGate(const OpenGate&) = delete;
    OpenGate& operator=(const OpenGate&) = delete;
    ~OpenGate() { open(); }
    void open() {
        if (!is_open) {
            is_open = true;
            promise.set_value();
        }
    }
};

/// The fixed query buffer of a fake OS: zeroed, with a record laid at its start.
struct Buffer {
    std::array<std::byte, yuzu::agent::win::kEaQueryBufferBytes> bytes{};
};

std::shared_ptr<Buffer> buffer_with(std::string_view record) {
    auto buffer = std::make_shared<Buffer>();
    std::memcpy(buffer->bytes.data(), record.data(), record.size());
    return buffer;
}

/// The record the OS returns for the attribute `name` holding `value`.
std::string record_of(std::string_view value, std::string_view name = yuzu::agent::win::kFileTagEaName) {
    return *yuzu::shared::ntfs_ea::encode_full_ea(name, value);
}

/// Ops whose query answers `nt_status` and `returned` over `buffer`; the rest is a healthy file.
std::unique_ptr<FileEaOps> replying_ops(const std::shared_ptr<Calls>& calls, std::uint32_t nt_status,
                                        std::uint64_t returned, std::shared_ptr<Buffer> buffer) {
    auto ops = counted_ops(calls, regular_file());
    ops->query = [calls, nt_status, returned, buffer = std::move(buffer)]() -> EaQueryReply {
        ++calls->query;
        return EaQueryReply{nt_status, returned, std::span<const std::byte>(buffer->bytes)};
    };
    return ops;
}

/// A read whose one query answers `nt_status` and `returned` bytes of `buffer`.
FileEaResult read_reply(std::uint32_t nt_status, std::uint64_t returned, std::shared_ptr<Buffer> buffer) {
    auto calls = std::make_shared<Calls>();
    return read_tag_ea_for_test(
        fresh_slot(), [&] { return replying_ops(calls, nt_status, returned, buffer); }, kNeverHit);
}

/// A read of the record `record` in full.
FileEaResult read_record(const std::string& record) {
    return read_reply(0, record.size(), buffer_with(record));
}

/// A write of `value` over a file that holds `current` (nullopt: no attribute); the stamp the caller hashed is
/// `expected`. The query answers `current` as the OS would.
FileEaResult write_over(const std::shared_ptr<Calls>& calls, std::string_view value,
                        std::optional<std::string_view> current, const FileStamp& expected) {
    const auto reply = [&](std::uint32_t nt_status, std::uint64_t returned, std::shared_ptr<Buffer> buffer) {
        return write_tag_ea_for_test(
            fresh_slot(), [=] { return replying_ops(calls, nt_status, returned, buffer); }, value, expected, nullptr,
            kNeverHit);
    };
    if (!current)
        return reply(0xC0000052, 0, buffer_with(""));
    const std::string record = record_of(*current);
    return reply(0, record.size(), buffer_with(record));
}

FileEaResult write_over(const std::shared_ptr<Calls>& calls, std::string_view value,
                        std::optional<std::string_view> current) {
    return write_over(calls, value, current, regular_file().stamp);
}

/// A file that remembers: the attribute it stores, and a change time a landed set advances. Its set waits on
/// `gate` first, so a case can hold a write inside the OS call and then let it land or fail.
struct FakeFile {
    std::mutex mu;
    std::optional<std::string> stored;
    std::int64_t ctime_s = 1000;
    std::uint32_t set_status = 0; ///< what the set answers when released; anything but 0 stores nothing
    OpenGate gate;
    std::promise<void> entered; ///< the first set announces itself here
    std::atomic<int> sets{0};
    std::shared_ptr<Buffer> buffer = std::make_shared<Buffer>();

    FileStamp stamp() {
        const std::lock_guard<std::mutex> lock(mu);
        auto f = regular_file().stamp;
        f.ctime_s = ctime_s;
        return f;
    }
    std::optional<std::string> value() {
        const std::lock_guard<std::mutex> lock(mu);
        return stored;
    }
};

std::unique_ptr<FileEaOps> ops_over(const std::shared_ptr<FakeFile>& file, const std::shared_ptr<Calls>& calls) {
    auto ops = counted_ops(calls, regular_file());
    const auto facts = [file]() -> std::expected<HandleHashFacts, std::uint32_t> {
        auto f = regular_file();
        f.stamp = file->stamp();
        return f;
    };
    ops->held_facts = [calls, facts] {
        ++calls->held;
        return facts();
    };
    ops->ea_facts = [calls, facts] {
        ++calls->ea_facts;
        return facts();
    };
    ops->query = [calls, file]() -> EaQueryReply {
        ++calls->query;
        const std::lock_guard<std::mutex> lock(file->mu);
        if (!file->stored)
            return EaQueryReply{0xC0000052, 0, {}};
        const std::string record = record_of(*file->stored);
        std::memcpy(file->buffer->bytes.data(), record.data(), record.size());
        return EaQueryReply{0, record.size(), std::span<const std::byte>(file->buffer->bytes)};
    };
    ops->set = [calls, file](std::string_view record) -> std::uint32_t {
        ++calls->set;
        if (++file->sets == 1)
            file->entered.set_value();
        file->gate.opened.wait();
        const std::lock_guard<std::mutex> lock(file->mu);
        if (file->set_status != 0)
            return file->set_status;
        // The value follows the header, the name and its NUL.
        file->stored = std::string(record.substr(yuzu::shared::ntfs_ea::kFullHeaderBytes + kTagNameBytes + 1));
        file->ctime_s += 1;
        return 0;
    };
    return ops;
}

FileEaSetup setup_over(const std::shared_ptr<FakeFile>& file, const std::shared_ptr<Calls>& calls) {
    return [file, calls] { return ops_over(file, calls); };
}
} // namespace

TEST_CASE("read: a handle that is not a plain disk file is refused before any attribute-right open",
          "[win_file_ea][bounded_os_call][agent]") {
    struct Row {
        std::uint32_t attributes;
        bool disk_file;
        FileEaOutcome why;
    };
    const Row rows[] = {
        {0, false, FileEaOutcome::not_regular}, // a pipe or a device handle
        {kAttrDirectory, true, FileEaOutcome::not_regular},
        {kAttrOffline, true, FileEaOutcome::placeholder},
        {kAttrRecallOnOpen, true, FileEaOutcome::placeholder},
        {kAttrRecallOnDataAccess, true, FileEaOutcome::placeholder},
        {kAttrReparsePoint | kAttrOffline, true, FileEaOutcome::placeholder}, // a placeholder is a reparse point too
        {kAttrReparsePoint, true, FileEaOutcome::link},                       // a junction or a file symbolic link
    };
    for (const auto& row : rows) {
        INFO(row.attributes << " disk=" << row.disk_file);
        auto calls = std::make_shared<Calls>();
        auto facts = regular_file();
        facts.attributes = row.attributes;
        facts.disk_file = row.disk_file;
        const auto r = read_tag_ea_for_test(fresh_slot(), setup_of(calls, facts), kNeverHit);
        check_ended(r, row.why);
        CHECK(calls->held == 1);
        CHECK(calls->attribute_calls() == 0); // no attribute-right open, no query, no set
    }
}

TEST_CASE("read: a failed facts query keeps its cause and OS code", "[win_file_ea][bounded_os_call][agent]") {
    struct Failure {
        std::uint32_t os_error;
        FileEaOutcome why;
    };
    for (const Failure f : {Failure{5, FileEaOutcome::access_denied}, Failure{32, FileEaOutcome::sharing_violation},
                            Failure{33, FileEaOutcome::sharing_violation}, Failure{1117, FileEaOutcome::unknown}}) {
        INFO(f.os_error);
        auto calls = std::make_shared<Calls>();
        const auto r = read_tag_ea_for_test(
            fresh_slot(),
            [calls, f] {
                auto ops = counted_ops(calls, regular_file());
                ops->held_facts = [calls, f]() -> std::expected<HandleHashFacts, std::uint32_t> {
                    ++calls->held;
                    return std::unexpected(f.os_error);
                };
                return ops;
            },
            kNeverHit);
        check_ended(r, f.why);
        CHECK(r.os_error == f.os_error);
        CHECK(calls->attribute_calls() == 0);
    }
}

TEST_CASE("read: a setup that throws std::bad_alloc is Rejected, runs no op and leaves the slot free",
          "[win_file_ea][bounded_os_call][agent]") {
    auto& slot = fresh_slot();
    auto calls = std::make_shared<Calls>();
    // The ops are built, then the setup fails: what it built is destroyed on the calling thread.
    std::weak_ptr<int> owner;
    bool built = false;
    const FileEaSetup throwing = [&calls, &owner, &built]() -> std::unique_ptr<FileEaOps> {
        auto token = std::make_shared<int>(0);
        owner = token;
        built = true;
        auto ops = counted_ops(calls, regular_file());
        ops->reopen = [token]() -> std::uint32_t { return 0; };
        throw std::bad_alloc();
    };
    FileEaResult r;
    yuzu::test::must_return_within(10s, "tag read with a setup that throws", [&] {
        r = read_tag_ea_for_test(slot, throwing, kNeverHit);
    });
    CHECK(r.status == BoundedStatus::Rejected);
    CHECK(r.value.empty());
    REQUIRE(built);
    CHECK(owner.expired());
    CHECK(calls->held + calls->attribute_calls() == 0);
    CHECK(slot.try_acquire().result == SingleFlightSlot::Acquire::acquired); // no worker holds it
    slot.release();
    CHECK(slot_recovered(slot));

    // Ops that are not there are a setup that failed too.
    const auto none = read_tag_ea_for_test(slot, [] { return std::unique_ptr<FileEaOps>{}; }, kNeverHit);
    CHECK(none.status == BoundedStatus::Rejected);
}

TEST_CASE("read: a worker whose thread cannot be given the exposed cloud-files view answers unsupported and asks the "
          "OS nothing",
          "[win_file_ea][bounded_os_call][agent]") {
    auto& slot = fresh_slot();
    auto calls = std::make_shared<Calls>();
    const auto r = read_tag_ea_unexposed_for_test(slot, setup_of(calls, regular_file()), kNeverHit);
    check_ended(r, FileEaOutcome::unsupported);
    CHECK(calls->held + calls->attribute_calls() == 0);
    CHECK(slot_recovered(slot)); // the worker returned and freed its slot
}

TEST_CASE("read and write: a setup that outlasts the call's deadline is TimedOut, with no worker and no op call",
          "[win_file_ea][bounded_os_call][agent]") {
    for (const bool write : {false, true}) {
        INFO((write ? "write" : "read"));
        auto& slot = fresh_slot();
        auto calls = std::make_shared<Calls>();
        // Returns once the clock has passed the call's own 1 ms deadline: it waits on a condition nobody
        // signals, up to a time that is later than the call's deadline whenever the setup began.
        const FileEaSetup slow = [&calls] {
            std::mutex gate;
            std::condition_variable never;
            std::unique_lock lock{gate};
            never.wait_until(lock, std::chrono::steady_clock::now() + 5ms, [] { return false; });
            return counted_ops(calls, regular_file());
        };
        const auto r = write ? write_tag_ea_for_test(slot, slow, "tag", regular_file().stamp, nullptr, 1ms)
                             : read_tag_ea_for_test(slot, slow, 1ms);
        CHECK(r.status == BoundedStatus::TimedOut);
        CHECK(r.value.empty());
        CHECK(calls->held + calls->attribute_calls() == 0);
        CHECK(slot.try_acquire().result == SingleFlightSlot::Acquire::acquired); // no worker holds it
        slot.release();
    }
}

TEST_CASE("read: an op that throws on the worker is Completed/unknown, never TimedOut, and the slot is free",
          "[win_file_ea][bounded_os_call][agent]") {
    auto& slot = fresh_slot();
    for (const bool alloc : {false, true}) {
        INFO((alloc ? "std::bad_alloc" : "std::runtime_error"));
        auto calls = std::make_shared<Calls>();
        const auto r = read_tag_ea_for_test(
            slot,
            [calls, alloc] {
                auto ops = counted_ops(calls, regular_file());
                ops->held_facts = [alloc]() -> std::expected<HandleHashFacts, std::uint32_t> {
                    if (alloc)
                        throw std::bad_alloc();
                    throw std::runtime_error("held_facts");
                };
                return ops;
            },
            kNeverHit);
        check_ended(r, FileEaOutcome::unknown);
        CHECK(slot_recovered(slot));
    }
}

TEST_CASE("read: 0 ms, -1 ms and milliseconds::min() are TimedOut at once; milliseconds::max() completes",
          "[win_file_ea][bounded_os_call][agent]") {
    // The most negative budget would overflow the clock's own unit if it were added as given.
    for (const auto budget : {0ms, -1ms, std::chrono::milliseconds::min()}) {
        INFO(budget.count());
        auto& slot = fresh_slot();
        auto calls = std::make_shared<Calls>();
        const auto where = std::make_shared<std::shared_ptr<Destroyed>>();
        const auto r = read_tag_ea_for_test(
            slot,
            [&] {
                auto ops = counted_ops(calls, regular_file());
                *where = own_a_sentinel(*ops, slot);
                return ops;
            },
            budget);
        CHECK(r.status == BoundedStatus::TimedOut);
        CHECK(r.value.empty());
        CHECK(calls->held == 0); // no op ran
        REQUIRE((*where)->done.load()); // never admitted: the unused ops end on the calling thread
        CHECK((*where)->thread == std::this_thread::get_id());
        CHECK(slot.try_acquire().result == SingleFlightSlot::Acquire::acquired); // and the slot is free
        slot.release();
    }
    // Added to the clock as given, the largest budget wraps to a stop point in the past and ends the call
    // TimedOut: it is held to the ceiling instead, so a healthy call completes.
    auto calls = std::make_shared<Calls>();
    const auto r = read_tag_ea_for_test(fresh_slot(), setup_of(calls, regular_file()),
                                        std::chrono::milliseconds::max());
    CHECK(r.status == BoundedStatus::Completed);
    CHECK(r.outcome == FileEaOutcome::absent); // the healthy fake has no attribute
    CHECK(calls->held == 1);
}

TEST_CASE("read: a stalled query is TimedOut, then Abandoned, then the slot recovers",
          "[win_file_ea][bounded_os_call][agent]") {
    auto& slot = fresh_slot();
    OpenGate gate;
    yuzu::test::ScopeExit opener{[&] {
        gate.open();
        slot_recovered(slot);
    }};
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto calls = std::make_shared<Calls>();

    FileEaResult first;
    yuzu::test::must_return_within(10s, "tag read, never returns", [&] {
        first = read_tag_ea_for_test(slot, [&] { return stalled_ops(calls, gate.opened, entered); },
                                     kStallDeadline);
    });
    CHECK(first.status == BoundedStatus::TimedOut);
    CHECK(first.value.empty());
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    FileEaResult second;
    std::shared_ptr<Destroyed> where;
    yuzu::test::must_return_within(10s, "tag read on an abandoned slot", [&] {
        second = read_tag_ea_for_test(
            slot,
            [&] {
                auto ops = stalled_ops(calls, gate.opened, entered);
                where = own_a_sentinel(*ops, slot);
                return ops;
            },
            kNeverHit);
    });
    CHECK(second.status == BoundedStatus::Abandoned);
    CHECK(calls->held == 1); // the second call started no worker
    // The call never ran, so its unused ops end on the calling thread (ADR-3008 D3).
    REQUIRE(where);
    REQUIRE(where->done.load());
    CHECK(where->thread == std::this_thread::get_id());

    gate.open();
    REQUIRE(slot_recovered(slot));
    // The worker released from the stalled query found its own stop point passed: no attribute-right open.
    CHECK(calls->reopen == 0);
}

TEST_CASE("read: a call that finds a healthy call in flight waits inside its own deadline, then answers Busy",
          "[win_file_ea][bounded_os_call][agent]") {
    auto& slot = fresh_slot();
    OpenGate gate;
    // Declared BEFORE the guard: locals die in reverse order, so the guard opens the gate before an async
    // future's destructor waits for its call.
    std::future<FileEaResult> first;
    yuzu::test::ScopeExit opener{[&] {
        gate.open();
        slot_recovered(slot);
    }};
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto healthy_calls = std::make_shared<Calls>();
    first = std::async(std::launch::async, [&] {
        return read_tag_ea_for_test(slot, [&] { return stalled_ops(healthy_calls, gate.opened, entered); },
                                    kNeverHit);
    });
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    auto other_calls = std::make_shared<Calls>();
    std::shared_ptr<Destroyed> where;
    FileEaResult second;
    yuzu::test::must_return_within(10s, "tag read behind a healthy one", [&] {
        second = read_tag_ea_for_test(
            slot,
            [&] {
                auto ops = counted_ops(other_calls, regular_file());
                where = own_a_sentinel(*ops, slot);
                return ops;
            },
            150ms);
    });
    CHECK(second.status == BoundedStatus::Busy);
    CHECK(second.value.empty());
    CHECK(other_calls->held == 0);
    REQUIRE(where);
    REQUIRE(where->done.load()); // never admitted: its ops end on the calling thread
    CHECK(where->thread == std::this_thread::get_id());

    gate.open();
    CHECK(first.get().status == BoundedStatus::Completed);
}

TEST_CASE("read: ops end on the worker before the slot is freed; after the OS returns when abandoned",
          "[win_file_ea][bounded_os_call][agent]") {
    // A call that completes and a refusal both end on the worker, which destroys the ops before it returns.
    for (const bool refused : {false, true}) {
        INFO((refused ? "refused" : "completed"));
        auto& slot = fresh_slot();
        auto calls = std::make_shared<Calls>();
        auto facts = regular_file();
        facts.disk_file = !refused;
        std::shared_ptr<Destroyed> where;
        const auto r = read_tag_ea_for_test(
            slot,
            [&] {
                auto ops = counted_ops(calls, facts);
                where = own_a_sentinel(*ops, slot);
                return ops;
            },
            kNeverHit);
        CHECK(r.status == BoundedStatus::Completed);
        REQUIRE(where);
        REQUIRE(where->done.load()); // gone by the time the call returns
        CHECK(where->thread != std::this_thread::get_id());
        CHECK(where->slot_held);
    }

    // An abandoned worker destroys its ops after the OS returns, and before it frees the slot.
    auto& slot = fresh_slot();
    OpenGate gate;
    yuzu::test::ScopeExit opener{[&] {
        gate.open();
        slot_recovered(slot);
    }};
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    std::shared_ptr<Destroyed> where;
    FileEaResult r;
    yuzu::test::must_return_within(10s, "tag read, never returns", [&] {
        r = read_tag_ea_for_test(
            slot,
            [&] {
                auto ops = stalled_ops(std::make_shared<Calls>(), gate.opened, entered);
                where = own_a_sentinel(*ops, slot);
                return ops;
            },
            kStallDeadline);
    });
    CHECK(r.status == BoundedStatus::TimedOut);
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);
    REQUIRE(where);
    CHECK_FALSE(where->done.load()); // the worker still holds them: the caller has gone and closed nothing

    gate.open();
    REQUIRE(slot_recovered(slot));
    REQUIRE(where->done.load());
    CHECK(where->thread != std::this_thread::get_id());
    CHECK(where->slot_held); // destroyed while the worker still held the slot
}

TEST_CASE("read: one re-open, after the judgment, then the handle is judged before and after the query",
          "[win_file_ea][bounded_os_call][agent]") {
    auto calls = std::make_shared<Calls>();
    const auto r = read_tag_ea_for_test(fresh_slot(), setup_of(calls, regular_file()), kNeverHit);
    CHECK(r.status == BoundedStatus::Completed);
    CHECK(calls->held == 1);
    CHECK(calls->reopen == 1);
    CHECK(calls->query == 1);
    CHECK(calls->ea_facts == 2); // once before the query, once after it for the stamp
    CHECK(calls->held_at < calls->reopen_at); // the held handle is judged first
    CHECK(calls->reopen_at < calls->ea_facts_at);
}

TEST_CASE("read: a failed attribute-right open keeps its cause and code, and nothing is queried",
          "[win_file_ea][bounded_os_call][agent]") {
    struct Failure {
        std::uint32_t os_error;
        FileEaOutcome why;
    };
    for (const Failure f : {Failure{5, FileEaOutcome::access_denied}, Failure{32, FileEaOutcome::sharing_violation},
                            Failure{33, FileEaOutcome::sharing_violation}, Failure{1117, FileEaOutcome::reopen_failed}}) {
        INFO(f.os_error);
        auto calls = std::make_shared<Calls>();
        const auto r = read_tag_ea_for_test(
            fresh_slot(),
            [calls, f] {
                auto ops = counted_ops(calls, regular_file());
                ops->reopen = [calls, f]() -> std::uint32_t {
                    ++calls->reopen;
                    return f.os_error;
                };
                return ops;
            },
            kNeverHit);
        check_ended(r, f.why);
        CHECK(r.os_error == f.os_error);
        CHECK(calls->reopen == 1);
        CHECK(calls->ea_facts == 0);
        CHECK(calls->query == 0);
    }
}

TEST_CASE("read: a failed facts query on the attribute handle keeps its cause and code",
          "[win_file_ea][bounded_os_call][agent]") {
    struct Failure {
        std::uint32_t os_error;
        FileEaOutcome why;
    };
    for (const Failure f : {Failure{5, FileEaOutcome::access_denied}, Failure{32, FileEaOutcome::sharing_violation},
                            Failure{1117, FileEaOutcome::unknown}}) {
        INFO(f.os_error);
        auto calls = std::make_shared<Calls>();
        const auto r = read_tag_ea_for_test(
            fresh_slot(),
            [calls, f] {
                auto ops = counted_ops(calls, regular_file());
                ops->ea_facts = [calls, f]() -> std::expected<HandleHashFacts, std::uint32_t> {
                    ++calls->ea_facts;
                    return std::unexpected(f.os_error);
                };
                return ops;
            },
            kNeverHit);
        check_ended(r, f.why);
        CHECK(r.os_error == f.os_error);
        CHECK(calls->query == 0);
    }
}

TEST_CASE("read: the attribute handle is judged again, and a refusal makes no query",
          "[win_file_ea][bounded_os_call][agent]") {
    // The held handle was plain; the re-opened one shows what the file became in between.
    struct Change {
        const char* name;
        std::uint32_t attributes;
        FileEaOutcome why;
    };
    for (const Change& c : {Change{"recall on open", kAttrRecallOnOpen, FileEaOutcome::placeholder},
                            Change{"offline", kAttrOffline, FileEaOutcome::placeholder},
                            Change{"reparse point", kAttrReparsePoint, FileEaOutcome::link},
                            Change{"directory", kAttrDirectory, FileEaOutcome::not_regular}}) {
        INFO(c.name);
        auto calls = std::make_shared<Calls>();
        auto changed = regular_file();
        changed.attributes = c.attributes;
        const auto r = read_tag_ea_for_test(
            fresh_slot(),
            [calls, changed] {
                auto ops = counted_ops(calls, regular_file());
                ops->ea_facts = [calls, changed]() -> std::expected<HandleHashFacts, std::uint32_t> {
                    ++calls->ea_facts;
                    return changed;
                };
                return ops;
            },
            kNeverHit);
        check_ended(r, c.why);
        CHECK(calls->reopen == 1);
        CHECK(calls->query == 0);
        CHECK(calls->set == 0);
    }
}

TEST_CASE("read: a handle that is another file than the held one is changed", "[win_file_ea][bounded_os_call][agent]") {
    for (const bool other_volume : {false, true}) {
        INFO((other_volume ? "another volume" : "another file id"));
        auto calls = std::make_shared<Calls>();
        auto other = regular_file();
        (other_volume ? other.stamp.dev : other.stamp.id) += 1;
        const auto r = read_tag_ea_for_test(
            fresh_slot(),
            [calls, other] {
                auto ops = counted_ops(calls, regular_file());
                ops->ea_facts = [calls, other]() -> std::expected<HandleHashFacts, std::uint32_t> {
                    ++calls->ea_facts;
                    return other;
                };
                return ops;
            },
            kNeverHit);
        check_ended(r, FileEaOutcome::changed);
        CHECK(calls->query == 0);
    }
}

TEST_CASE("read: ok returns the value and the stamp", "[win_file_ea][bounded_os_call][agent]") {
    const auto r = read_record(record_of("payload"));
    CHECK(r.status == BoundedStatus::Completed);
    CHECK(r.outcome == FileEaOutcome::ok);
    CHECK(r.value == "payload");
    CHECK(r.stamp == regular_file().stamp);
    CHECK(r.nt_status == 0);

    // The cap itself is a value; the value reads back byte for byte, a NUL inside it included.
    const std::string cap(yuzu::agent::win::kFileTagEaMaxValueBytes, 'v');
    CHECK(read_record(record_of(cap)).value == cap);
    const std::string with_nul = std::string("a\0b", 3);
    CHECK(read_record(record_of(with_nul)).value == with_nul);
}

TEST_CASE("read: absent for both no-attribute statuses and a zero-length value",
          "[win_file_ea][bounded_os_call][agent]") {
    for (const std::uint32_t status : {0xC0000052u, 0xC0000051u}) {
        INFO(status);
        const auto r = read_reply(status, 0, buffer_with(""));
        check_ended(r, FileEaOutcome::absent);
        CHECK(r.stamp == regular_file().stamp);
    }
    // The OS answers a record with no value for a name the file does not carry.
    check_ended(read_record(record_of("")), FileEaOutcome::absent);
}

TEST_CASE("read: truncated for an overflow and for an over-cap value, with no bytes returned",
          "[win_file_ea][bounded_os_call][agent]") {
    for (const std::uint32_t status : {0x80000005u, 0xC0000023u})
        check_ended(read_reply(status, 0, buffer_with("")), FileEaOutcome::truncated);
    // A value over the cap that fits the query buffer: not returned, not cut.
    check_ended(read_record(record_of(std::string(yuzu::agent::win::kFileTagEaMaxValueBytes + 1, 'v'))),
                FileEaOutcome::truncated);
}

TEST_CASE("read: unsupported keeps its status; another status is query_failed with its status",
          "[win_file_ea][bounded_os_call][agent]") {
    for (const std::uint32_t status : {0xC000004Fu, 0xC0000010u}) {
        const auto r = read_reply(status, 0, buffer_with(""));
        check_ended(r, FileEaOutcome::unsupported);
        CHECK(r.nt_status == status);
    }
    for (const std::uint32_t status : {0xC0000022u, 0xC0000043u, 0xC0000001u, 0xC0000050u}) {
        INFO(status);
        const auto r = read_reply(status, 0, buffer_with(""));
        check_ended(r, FileEaOutcome::query_failed);
        CHECK(r.nt_status == status);
    }
}

TEST_CASE("read: a malformed or foreign record on success is query_failed", "[win_file_ea][bounded_os_call][agent]") {
    std::string no_nul = record_of("payload");
    no_nul[8 + yuzu::agent::win::kFileTagEaName.size()] = 'X'; // the NUL after the name
    check_ended(read_record(no_nul), FileEaOutcome::query_failed);
    // Another attribute's record is never taken for ours.
    check_ended(read_record(record_of("payload", "OTHER.NAME")), FileEaOutcome::query_failed);
    check_ended(read_record(std::string("\0\0", 2)), FileEaOutcome::query_failed); // shorter than its header
}

TEST_CASE("read: only the bytes the OS says it returned are decoded", "[win_file_ea][bounded_os_call][agent]") {
    const std::string record = record_of("payload");
    // The whole record sits in the 512-byte buffer, but the OS says it wrote fewer bytes than the record has.
    for (const std::uint64_t returned : {std::uint64_t{1}, std::uint64_t{7}, std::uint64_t{8},
                                         std::uint64_t{20}, std::uint64_t{record.size() - 1}}) {
        INFO(returned);
        const auto r = read_reply(0, returned, buffer_with(record));
        check_ended(r, FileEaOutcome::query_failed);
        CHECK(r.nt_status == 0);
    }
    // A zero count on success, and a count past the buffer, are failures, never an empty or clamped decode.
    check_ended(read_reply(0, 0, buffer_with(record)), FileEaOutcome::query_failed);
    check_ended(read_reply(0, yuzu::agent::win::kEaQueryBufferBytes + 1, buffer_with(record)),
                FileEaOutcome::query_failed);
    check_ended(read_reply(0, ~std::uint64_t{0}, buffer_with(record)), FileEaOutcome::query_failed);
    // The exact count decodes, and so does a count that leaves bytes after the record (a later entry).
    CHECK(read_reply(0, record.size(), buffer_with(record)).outcome == FileEaOutcome::ok);
    CHECK(read_reply(0, record.size() + 4, buffer_with(record)).outcome == FileEaOutcome::ok);
}

TEST_CASE("read: a stamp that moves during the read is changed; a failed stamp query keeps its cause",
          "[win_file_ea][bounded_os_call][agent]") {
    const auto moving = [](auto change) {
        auto calls = std::make_shared<Calls>();
        return read_tag_ea_for_test(
            fresh_slot(),
            [calls, change] {
                auto ops = counted_ops(calls, regular_file());
                ops->ea_facts = [calls, change]() -> std::expected<HandleHashFacts, std::uint32_t> {
                    auto facts = regular_file();
                    if (++calls->ea_facts == 2) // the stamp after the query
                        return change(facts);
                    return facts;
                };
                return ops;
            },
            kNeverHit);
    };
    check_ended(moving([](HandleHashFacts f) -> std::expected<HandleHashFacts, std::uint32_t> {
                    f.stamp.size += 1;
                    return f;
                }),
                FileEaOutcome::changed);
    check_ended(moving([](HandleHashFacts f) -> std::expected<HandleHashFacts, std::uint32_t> {
                    f.stamp.mtime_s += 1;
                    return f;
                }),
                FileEaOutcome::changed);
    check_ended(moving([](HandleHashFacts f) -> std::expected<HandleHashFacts, std::uint32_t> {
                    f.stamp.ctime_s += 1;
                    return f;
                }),
                FileEaOutcome::changed);
    const auto denied = moving([](const HandleHashFacts&) -> std::expected<HandleHashFacts, std::uint32_t> {
        return std::unexpected(5);
    });
    check_ended(denied, FileEaOutcome::access_denied);
    CHECK(denied.os_error == 5);
    const auto failed = moving([](const HandleHashFacts&) -> std::expected<HandleHashFacts, std::uint32_t> {
        return std::unexpected(1117);
    });
    check_ended(failed, FileEaOutcome::unknown);
    CHECK(failed.os_error == 1117);
}

TEST_CASE("write: an empty or over-cap value is invalid_value before any setup or OS call",
          "[win_file_ea][bounded_os_call][agent]") {
    for (const std::string& value : {std::string{}, std::string(yuzu::agent::win::kFileTagEaMaxValueBytes + 1, 'v'),
                                     std::string(70000, 'v')}) {
        INFO(value.size());
        std::atomic<int> setups{0};
        const auto r = write_tag_ea_for_test(
            fresh_slot(),
            [&setups] {
                ++setups;
                return counted_ops(std::make_shared<Calls>(), regular_file());
            },
            value, regular_file().stamp, nullptr, kNeverHit);
        CHECK(r.status == BoundedStatus::Completed);
        CHECK(r.outcome == FileEaOutcome::invalid_value);
        CHECK(setups == 0);
    }
    // The longest value and a single byte are values: they reach the set.
    for (const std::size_t size : {std::size_t{1}, yuzu::agent::win::kFileTagEaMaxValueBytes}) {
        auto calls = std::make_shared<Calls>();
        const std::string value(size, 'v');
        CHECK(write_over(calls, value, std::nullopt).outcome == FileEaOutcome::ok);
        CHECK(calls->set == 1);
        CHECK(calls->record == record_of(value));
    }
}

TEST_CASE("write: a setup that throws std::bad_alloc is Rejected, runs no op and leaves the slot free",
          "[win_file_ea][bounded_os_call][agent]") {
    auto& slot = fresh_slot();
    auto calls = std::make_shared<Calls>();
    // The ops are built, then the setup fails: what it built is destroyed on the calling thread. The copy of
    // the request is made inside the same contained setup (win_file_ea.cpp, `run`).
    std::weak_ptr<int> owner;
    bool built = false;
    const FileEaSetup throwing = [&calls, &owner, &built]() -> std::unique_ptr<FileEaOps> {
        auto token = std::make_shared<int>(0);
        owner = token;
        built = true;
        auto ops = counted_ops(calls, regular_file());
        ops->reopen = [token]() -> std::uint32_t { return 0; };
        throw std::bad_alloc();
    };
    FileEaResult r;
    yuzu::test::must_return_within(10s, "tag write with a setup that throws", [&] {
        r = write_tag_ea_for_test(slot, throwing, "payload", regular_file().stamp, nullptr, kNeverHit);
    });
    CHECK(r.status == BoundedStatus::Rejected);
    CHECK(r.value.empty());
    REQUIRE(built);
    CHECK(owner.expired());
    CHECK(calls->held + calls->attribute_calls() == 0);
    CHECK(slot.try_acquire().result == SingleFlightSlot::Acquire::acquired); // no worker holds it
    slot.release();
    CHECK(slot_recovered(slot));

    // Ops that are not there are a setup that failed too.
    const auto none = write_tag_ea_for_test(slot, [] { return std::unique_ptr<FileEaOps>{}; }, "payload",
                                            regular_file().stamp, nullptr, kNeverHit);
    CHECK(none.status == BoundedStatus::Rejected);
}

TEST_CASE("write: an op that throws on the worker is Completed/unknown, never TimedOut, and the slot is free",
          "[win_file_ea][bounded_os_call][agent]") {
    auto& slot = fresh_slot();
    for (const bool at_set : {false, true}) {
        for (const bool alloc : {false, true}) {
            INFO((at_set ? "the set" : "the comparison query")
                 << (alloc ? " std::bad_alloc" : " std::runtime_error"));
            auto calls = std::make_shared<Calls>();
            const auto r = write_tag_ea_for_test(
                slot,
                [calls, at_set, alloc] {
                    auto ops = counted_ops(calls, regular_file());
                    const auto raise = [alloc] {
                        if (alloc)
                            throw std::bad_alloc();
                        throw std::runtime_error("op");
                    };
                    if (at_set) {
                        ops->set = [calls, raise](std::string_view) -> std::uint32_t {
                            ++calls->set;
                            raise();
                            return 0;
                        };
                    } else {
                        ops->query = [calls, raise]() -> EaQueryReply {
                            ++calls->query;
                            raise();
                            return {};
                        };
                    }
                    return ops;
                },
                "payload", regular_file().stamp, nullptr, kNeverHit);
            check_ended(r, FileEaOutcome::unknown);
            CHECK(calls->set == (at_set ? 1 : 0)); // a throw before the set makes none
            CHECK(slot_recovered(slot));
        }
    }
}

TEST_CASE("write: a held stamp that differs from expected is changed before the attribute-right open",
          "[win_file_ea][bounded_os_call][agent]") {
    const auto expected = regular_file().stamp;
    const auto differs = [&](auto change) {
        auto stamp = expected;
        change(stamp);
        return stamp;
    };
    const FileStamp others[] = {
        differs([](FileStamp& f) { f.dev += 1; }),      differs([](FileStamp& f) { f.id += 1; }),
        differs([](FileStamp& f) { f.size += 1; }),     differs([](FileStamp& f) { f.mtime_s += 1; }),
        differs([](FileStamp& f) { f.mtime_ns += 1; }), differs([](FileStamp& f) { f.ctime_s += 1; }),
        differs([](FileStamp& f) { f.ctime_ns += 1; }),
    };
    for (const auto& stamp : others) {
        auto calls = std::make_shared<Calls>();
        const auto r = write_over(calls, "tag", std::nullopt, stamp);
        check_ended(r, FileEaOutcome::changed);
        CHECK(calls->held == 1);
        CHECK(calls->reopen == 0);
        CHECK(calls->query == 0);
        CHECK(calls->set == 0);
    }
}

TEST_CASE("write: a refusal of the held handle is answered before the stamp is compared",
          "[win_file_ea][bounded_os_call][agent]") {
    auto calls = std::make_shared<Calls>();
    auto facts = regular_file();
    facts.attributes = kAttrOffline;
    auto other = regular_file().stamp;
    other.size += 1;
    const auto r = write_tag_ea_for_test(fresh_slot(), setup_of(calls, facts), "tag", other, nullptr, kNeverHit);
    check_ended(r, FileEaOutcome::placeholder);
    CHECK(calls->reopen == 0);
    CHECK(calls->set == 0);
}

TEST_CASE("write: an attribute handle that shows another file or another stamp is changed with no query",
          "[win_file_ea][bounded_os_call][agent]") {
    const auto with_ea_facts = [](auto change) {
        auto calls = std::make_shared<Calls>();
        const auto r = write_tag_ea_for_test(
            fresh_slot(),
            [calls, change] {
                auto ops = counted_ops(calls, regular_file());
                ops->ea_facts = [calls, change]() -> std::expected<HandleHashFacts, std::uint32_t> {
                    ++calls->ea_facts;
                    auto facts = regular_file();
                    change(facts);
                    return facts;
                };
                return ops;
            },
            "tag", regular_file().stamp, nullptr, kNeverHit);
        check_ended(r, FileEaOutcome::changed);
        CHECK(calls->reopen == 1);
        CHECK(calls->query == 0);
        CHECK(calls->set == 0);
    };
    with_ea_facts([](HandleHashFacts& f) { f.stamp.id += 1; });  // another file
    with_ea_facts([](HandleHashFacts& f) { f.stamp.dev += 1; }); // another volume
    with_ea_facts([](HandleHashFacts& f) { f.stamp.ctime_ns += 1; });
    with_ea_facts([](HandleHashFacts& f) { f.stamp.size += 1; });
}

TEST_CASE("write: a stamp that moves during the comparison read is changed or its failure, and nothing is set",
          "[win_file_ea][bounded_os_call][agent]") {
    using Moved = std::expected<HandleHashFacts, std::uint32_t>;
    // Each row runs over an absent attribute and over stored bytes equal to the value: equal bytes never mask a
    // stamp that moved while they were read.
    for (const auto& stored : {std::optional<std::string>{}, std::optional<std::string>{"tag"}}) {
        INFO((stored ? "stored bytes equal the value" : "no attribute stored"));
        const std::string record = stored ? record_of(*stored) : std::string{};
        const auto moving = [&](auto change) {
            auto calls = std::make_shared<Calls>();
            const auto buffer = buffer_with(record);
            const auto r = write_tag_ea_for_test(
                fresh_slot(),
                [calls, change, buffer, size = record.size(), nt_status = stored ? 0u : 0xC0000052u] {
                    auto ops = replying_ops(calls, nt_status, size, buffer);
                    ops->ea_facts = [calls, change]() -> Moved {
                        auto facts = regular_file();
                        if (++calls->ea_facts == 2) // the stamp after the query
                            return change(facts);
                        return facts;
                    };
                    return ops;
                },
                "tag", regular_file().stamp, nullptr, kNeverHit);
            CHECK(calls->set == 0);
            return r;
        };
        struct Move {
            const char* what;
            void (*apply)(FileStamp&);
        };
        const Move moves[] = {
            {"size", [](FileStamp& f) { f.size += 1; }},
            {"last-write seconds", [](FileStamp& f) { f.mtime_s += 1; }},
            {"last-write nanoseconds", [](FileStamp& f) { f.mtime_ns += 1; }},
            {"change time seconds", [](FileStamp& f) { f.ctime_s += 1; }},
            {"change time nanoseconds", [](FileStamp& f) { f.ctime_ns += 1; }},
        };
        for (const Move& move : moves) {
            INFO(move.what);
            check_ended(moving([apply = move.apply](HandleHashFacts f) -> Moved {
                            apply(f.stamp);
                            return f;
                        }),
                        FileEaOutcome::changed);
        }
        const auto denied = moving([](const HandleHashFacts&) -> Moved { return std::unexpected(5); });
        check_ended(denied, FileEaOutcome::access_denied);
        CHECK(denied.os_error == 5);
        const auto failed = moving([](const HandleHashFacts&) -> Moved { return std::unexpected(1117); });
        check_ended(failed, FileEaOutcome::unknown);
        CHECK(failed.os_error == 1117);
    }
}

TEST_CASE("write: the stored bytes already equal the value is unchanged with the stamp read, and no set",
          "[win_file_ea][bounded_os_call][agent]") {
    auto calls = std::make_shared<Calls>();
    const auto r = write_over(calls, "payload", "payload");
    check_ended(r, FileEaOutcome::unchanged);
    CHECK(r.stamp == regular_file().stamp);
    CHECK(r.value.empty());
    CHECK(calls->set == 0);
    CHECK(calls->query == 1);
}

TEST_CASE("write: an absent, a different or an over-cap stored value continues to the set with one record",
          "[win_file_ea][bounded_os_call][agent]") {
    const auto expected_record = record_of("payload");
    const auto written = [&](std::optional<std::string_view> current) {
        auto calls = std::make_shared<Calls>();
        const auto r = write_over(calls, "payload", current);
        CHECK(r.outcome == FileEaOutcome::ok);
        CHECK(calls->set == 1);
        CHECK(calls->record == expected_record);
    };
    written(std::nullopt);
    written("other");
    written("payloa"); // a prefix is not the same bytes
    written("payload2");
    const std::string over(yuzu::agent::win::kFileTagEaMaxValueBytes + 1, 'v');
    written(over); // a value over the cap is replaced, never read

    // An overflow status is the same: the stored value did not fit, and the write replaces it.
    auto calls = std::make_shared<Calls>();
    const auto r = write_tag_ea_for_test(
        fresh_slot(), [&] { return replying_ops(calls, 0x80000005, 0, buffer_with("")); }, "payload",
        regular_file().stamp, nullptr, kNeverHit);
    CHECK(r.outcome == FileEaOutcome::ok);
    CHECK(calls->set == 1);
}

TEST_CASE("write: a query that cannot say what is stored ends the call with no set",
          "[win_file_ea][bounded_os_call][agent]") {
    const auto ended = [](std::uint32_t nt_status, std::uint64_t returned, std::shared_ptr<Buffer> buffer) {
        auto calls = std::make_shared<Calls>();
        auto r = write_tag_ea_for_test(
            fresh_slot(), [=] { return replying_ops(calls, nt_status, returned, buffer); }, "payload",
            regular_file().stamp, nullptr, kNeverHit);
        CHECK(calls->set == 0);
        return r;
    };
    const auto unsupported = ended(0xC000004F, 0, buffer_with(""));
    check_ended(unsupported, FileEaOutcome::unsupported);
    CHECK(unsupported.nt_status == 0xC000004F);
    const auto failed = ended(0xC0000022, 0, buffer_with(""));
    check_ended(failed, FileEaOutcome::query_failed);
    CHECK(failed.nt_status == 0xC0000022);
    const std::string record = record_of("x", "OTHER.NAME");
    check_ended(ended(0, record.size(), buffer_with(record)), FileEaOutcome::query_failed);
    check_ended(ended(0, 0, buffer_with("")), FileEaOutcome::query_failed);
}

TEST_CASE("write: a failed set keeps its status", "[win_file_ea][bounded_os_call][agent]") {
    auto calls = std::make_shared<Calls>();
    const auto r = write_tag_ea_for_test(
        fresh_slot(),
        [calls] {
            auto ops = counted_ops(calls, regular_file());
            ops->set = [calls](std::string_view) -> std::uint32_t {
                ++calls->set;
                return 0xC0000001;
            };
            return ops;
        },
        "payload", regular_file().stamp, nullptr, kNeverHit);
    check_ended(r, FileEaOutcome::set_failed);
    CHECK(r.nt_status == 0xC0000001);
}

TEST_CASE("write: each status the set answers has its own outcome and keeps its status",
          "[win_file_ea][bounded_os_call][agent]") {
    struct Row {
        std::uint32_t nt_status;
        FileEaOutcome why;
    };
    const Row rows[] = {
        {0xC0000050, FileEaOutcome::ea_limit},          // STATUS_EA_TOO_LARGE
        {0xC0000022, FileEaOutcome::access_denied},     // STATUS_ACCESS_DENIED
        {0xC00000A2, FileEaOutcome::read_only},         // STATUS_MEDIA_WRITE_PROTECTED
        {0xC0000043, FileEaOutcome::sharing_violation}, // STATUS_SHARING_VIOLATION
        {0xC000004F, FileEaOutcome::unsupported},       // STATUS_EAS_NOT_SUPPORTED
        {0xC0000010, FileEaOutcome::unsupported},       // STATUS_INVALID_DEVICE_REQUEST
        {0xC0000001, FileEaOutcome::set_failed},        // unlisted
        {0x80000005, FileEaOutcome::set_failed},        // a read status is no write success
    };
    for (const auto& row : rows) {
        INFO(row.nt_status);
        auto calls = std::make_shared<Calls>();
        const auto r = write_tag_ea_for_test(
            fresh_slot(),
            [calls, row] {
                auto ops = counted_ops(calls, regular_file());
                ops->set = [calls, row](std::string_view) -> std::uint32_t {
                    ++calls->set;
                    return row.nt_status;
                };
                return ops;
            },
            "payload", regular_file().stamp, nullptr, kNeverHit);
        check_ended(r, row.why);
        CHECK(r.nt_status == row.nt_status);
        CHECK(calls->set == 1);
        CHECK(calls->ea_facts == 2); // no stamp is taken after a set that failed
    }
}

TEST_CASE("write: ok carries the stamp taken after the set; the moved change time is the write itself",
          "[win_file_ea][bounded_os_call][agent]") {
    auto calls = std::make_shared<Calls>();
    const auto r = write_tag_ea_for_test(
        fresh_slot(),
        [calls] {
            auto ops = counted_ops(calls, regular_file());
            ops->ea_facts = [calls]() -> std::expected<HandleHashFacts, std::uint32_t> {
                auto facts = regular_file();
                if (++calls->ea_facts == 3) // after the set: the change time moved, nothing else did
                    facts.stamp.ctime_s += 5;
                return facts;
            };
            return ops;
        },
        "payload", regular_file().stamp, nullptr, kNeverHit);
    check_ended(r, FileEaOutcome::ok);
    CHECK(calls->set == 1);
    CHECK(r.stamp.ctime_s == regular_file().stamp.ctime_s + 5);
    CHECK(r.stamp.size == regular_file().stamp.size);
}

TEST_CASE("write: a file that is not the one hashed after the set is changed, or the failure of that stamp",
          "[win_file_ea][bounded_os_call][agent]") {
    const auto after_set = [](auto change) {
        auto calls = std::make_shared<Calls>();
        const auto r = write_tag_ea_for_test(
            fresh_slot(),
            [calls, change] {
                auto ops = counted_ops(calls, regular_file());
                ops->ea_facts = [calls, change]() -> std::expected<HandleHashFacts, std::uint32_t> {
                    auto facts = regular_file();
                    if (++calls->ea_facts == 3)
                        return change(facts);
                    return facts;
                };
                return ops;
            },
            "payload", regular_file().stamp, nullptr, kNeverHit);
        CHECK(calls->set == 1);
        return r;
    };
    using Moved = std::expected<HandleHashFacts, std::uint32_t>;
    check_ended(after_set([](HandleHashFacts f) -> Moved { f.stamp.id += 1; return f; }), FileEaOutcome::changed);
    check_ended(after_set([](HandleHashFacts f) -> Moved { f.stamp.dev += 1; return f; }), FileEaOutcome::changed);
    check_ended(after_set([](HandleHashFacts f) -> Moved { f.stamp.size += 1; return f; }), FileEaOutcome::changed);
    check_ended(after_set([](HandleHashFacts f) -> Moved { f.stamp.mtime_s += 1; return f; }),
                FileEaOutcome::changed);
    check_ended(after_set([](HandleHashFacts f) -> Moved { f.stamp.mtime_ns += 1; return f; }),
                FileEaOutcome::changed);
    const auto denied = after_set([](const HandleHashFacts&) -> Moved { return std::unexpected(5); });
    check_ended(denied, FileEaOutcome::access_denied);
    CHECK(denied.os_error == 5);
    const auto failed = after_set([](const HandleHashFacts&) -> Moved { return std::unexpected(1117); });
    check_ended(failed, FileEaOutcome::unknown);
    CHECK(failed.os_error == 1117);
    CHECK(failed.stamp == FileStamp{}); // the attribute is written (after_set checks the one set), and no stamp returns
}

TEST_CASE("write: a same-size rewrite inside the comparison-to-set window, last-write time kept, answers ok with the stamp "
          "read after the set",
          "[win_file_ea][bounded_os_call][agent]") {
    // The residual the header states: the comparison is not atomic with the set, and the check after the set does
    // not compare the change time. The set op stands for the rewrite landing first: the file keeps its size and
    // last-write time and its change time moves.
    auto calls = std::make_shared<Calls>();
    auto moved = regular_file();
    moved.stamp.ctime_s += 7;
    const auto r = write_tag_ea_for_test(
        fresh_slot(),
        [calls, moved] {
            auto ops = counted_ops(calls, regular_file());
            ops->ea_facts = [calls, moved]() -> std::expected<HandleHashFacts, std::uint32_t> {
                if (++calls->ea_facts == 3) // the stamp after the set
                    return moved;
                return regular_file();
            };
            return ops;
        },
        "payload", regular_file().stamp, nullptr, kNeverHit);
    check_ended(r, FileEaOutcome::ok);
    CHECK(calls->set == 1);
    CHECK(r.stamp == moved.stamp); // the stamp read after the set, whatever the bytes the tag now covers
}

TEST_CASE("write: a stop flag set during the comparison read is cancelled and the set is never called",
          "[win_file_ea][bounded_os_call][agent]") {
    const auto cancel = std::make_shared<std::atomic<bool>>(false);
    auto calls = std::make_shared<Calls>();
    const auto r = write_tag_ea_for_test(
        fresh_slot(),
        [calls, cancel] {
            auto ops = counted_ops(calls, regular_file());
            ops->query = [calls, cancel]() -> EaQueryReply {
                ++calls->query;
                *cancel = true; // the stop comes while the stored bytes are read
                return EaQueryReply{0xC0000052, 0, {}};
            };
            return ops;
        },
        "payload", regular_file().stamp, cancel, kNeverHit);
    check_ended(r, FileEaOutcome::cancelled);
    CHECK(calls->query == 1);
    CHECK(calls->set == 0);
}

TEST_CASE("write: a stop flag set inside the set op is too late: the set completes and answers ok",
          "[win_file_ea][bounded_os_call][agent]") {
    const auto cancel = std::make_shared<std::atomic<bool>>(false);
    auto calls = std::make_shared<Calls>();
    const auto r = write_tag_ea_for_test(
        fresh_slot(),
        [calls, cancel] {
            auto ops = counted_ops(calls, regular_file());
            ops->set = [calls, cancel](std::string_view) -> std::uint32_t {
                ++calls->set;
                *cancel = true; // the set is already issued to the OS
                return 0;
            };
            return ops;
        },
        "payload", regular_file().stamp, cancel, kNeverHit);
    check_ended(r, FileEaOutcome::ok);
    CHECK(calls->set == 1);
}

TEST_CASE("write: a stop flag already set before the call makes no set; a null flag writes",
          "[win_file_ea][bounded_os_call][agent]") {
    const auto raised = std::make_shared<std::atomic<bool>>(true);
    auto stopped = std::make_shared<Calls>();
    check_ended(write_tag_ea_for_test(fresh_slot(), setup_of(stopped, regular_file()), "payload",
                                      regular_file().stamp, raised, kNeverHit),
                FileEaOutcome::cancelled);
    CHECK(stopped->set == 0);
    auto free = std::make_shared<Calls>();
    check_ended(write_tag_ea_for_test(fresh_slot(), setup_of(free, regular_file()), "payload",
                                      regular_file().stamp, nullptr, kNeverHit),
                FileEaOutcome::ok);
    CHECK(free->set == 1);
}

TEST_CASE("write: a gate guard that leaves scope unopened releases the worker it blocked",
          "[win_file_ea][bounded_os_call][agent]") {
    auto& slot = fresh_slot();
    auto file = std::make_shared<FakeFile>();
    auto entered_f = file->entered.get_future();
    {
        // The guard of the two late-landing cases below, left to run without the test opening the gate.
        const yuzu::test::ScopeExit open_gate{[&file] { file->gate.open(); }};
        const auto r = write_tag_ea_for_test(slot, setup_over(file, std::make_shared<Calls>()), "payload",
                                             file->stamp(), nullptr, kStallDeadline);
        CHECK(r.status == BoundedStatus::TimedOut);
        REQUIRE(entered_f.wait_for(5s) == std::future_status::ready); // the worker is inside the set
    }
    CHECK(slot_recovered(slot)); // the worker came out of the set, so its slot is free again
}

TEST_CASE("write: a worker released past its deadline from a stalled query sets nothing",
          "[win_file_ea][bounded_os_call][agent]") {
    auto& slot = fresh_slot();
    auto calls = std::make_shared<Calls>();
    OpenGate gate;
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    FileEaResult r;
    yuzu::test::must_return_within(10s, "tag write, never returns", [&] {
        r = write_tag_ea_for_test(
            slot,
            [&] {
                auto ops = counted_ops(calls, regular_file());
                ops->query = [calls, opened = gate.opened, entered]() -> EaQueryReply {
                    if (++calls->query == 1)
                        entered->set_value();
                    opened.wait();
                    return EaQueryReply{0xC0000052, 0, {}};
                };
                return ops;
            },
            "payload", regular_file().stamp, nullptr, kStallDeadline);
    });
    CHECK(r.status == BoundedStatus::TimedOut);
    CHECK(r.value.empty());
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    gate.open();
    REQUIRE(slot_recovered(slot));
    CHECK(calls->set == 0); // the worker found its own stop point passed
}

TEST_CASE("write: a set that lands after TimedOut leaves the retry changed, then unchanged once it is hashed again",
          "[win_file_ea][bounded_os_call][agent]") {
    auto& slot = fresh_slot();
    auto file = std::make_shared<FakeFile>();
    // The worker holds the last reference to `file`, so the gate's own destructor cannot open it: this guard does,
    // when the case ends however it ends.
    const yuzu::test::ScopeExit open_gate{[&file] { file->gate.open(); }};
    const auto hashed = file->stamp();
    auto entered_f = file->entered.get_future();

    FileEaResult first;
    yuzu::test::must_return_within(10s, "tag write, blocked in the set", [&] {
        first = write_tag_ea_for_test(slot, setup_over(file, std::make_shared<Calls>()), "payload", hashed, nullptr,
                                      kStallDeadline);
    });
    CHECK(first.status == BoundedStatus::TimedOut);
    CHECK(first.value.empty());
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    // The worker is still inside the OS call: the next call is answered Abandoned and touches nothing.
    auto blocked = std::make_shared<Calls>();
    const auto second = write_tag_ea_for_test(slot, setup_over(file, blocked), "payload", hashed, nullptr, kNeverHit);
    CHECK(second.status == BoundedStatus::Abandoned);
    CHECK(blocked->held + blocked->attribute_calls() == 0);

    file->gate.open(); // the set lands
    REQUIRE(slot_recovered(slot));
    REQUIRE(file->value() == "payload");
    CHECK(file->stamp().ctime_s == hashed.ctime_s + 1);

    // A retry with the stamp from before the write: the file is not the one that was hashed.
    auto retry = std::make_shared<Calls>();
    const auto changed = write_tag_ea_for_test(slot, setup_over(file, retry), "payload", hashed, nullptr, kNeverHit);
    check_ended(changed, FileEaOutcome::changed);
    CHECK(retry->held == 1);
    CHECK(retry->reopen == 0);
    CHECK(retry->query == 0);
    CHECK(retry->set == 0);

    // The file is hashed again (a read returns the stamp the digest would bind); the write that follows finds
    // the stored bytes equal and sets nothing.
    const auto seen = read_tag_ea_for_test(slot, setup_over(file, std::make_shared<Calls>()), kNeverHit);
    CHECK(seen.status == BoundedStatus::Completed);
    CHECK(seen.outcome == FileEaOutcome::ok);
    CHECK(seen.value == "payload");
    CHECK(seen.stamp.ctime_s == hashed.ctime_s + 1);
    auto again = std::make_shared<Calls>();
    const auto same = write_tag_ea_for_test(slot, setup_over(file, again), "payload", seen.stamp, nullptr, kNeverHit);
    check_ended(same, FileEaOutcome::unchanged);
    CHECK(same.stamp == seen.stamp);
    CHECK(again->set == 0);
    CHECK(file->sets == 1); // the one set that was ever made
}

TEST_CASE("write: a set that fails after TimedOut stores nothing, and the retry with the same stamp writes",
          "[win_file_ea][bounded_os_call][agent]") {
    auto& slot = fresh_slot();
    auto file = std::make_shared<FakeFile>();
    const yuzu::test::ScopeExit open_gate{[&file] { file->gate.open(); }}; // see the case above
    file->set_status = 0xC0000001;
    const auto hashed = file->stamp();
    auto entered_f = file->entered.get_future();

    const auto first = write_tag_ea_for_test(slot, setup_over(file, std::make_shared<Calls>()), "payload", hashed,
                                             nullptr, kStallDeadline);
    CHECK(first.status == BoundedStatus::TimedOut);
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);
    file->gate.open();
    REQUIRE(slot_recovered(slot));
    CHECK_FALSE(file->value().has_value());
    CHECK(file->stamp() == hashed);

    // Nothing landed, so the stamp still matches: the retry is a first write.
    auto retry = std::make_shared<Calls>();
    {
        const std::lock_guard<std::mutex> lock(file->mu);
        file->set_status = 0;
    }
    const auto written = write_tag_ea_for_test(slot, setup_over(file, retry), "payload", hashed, nullptr, kNeverHit);
    check_ended(written, FileEaOutcome::ok);
    CHECK(retry->set == 1);
    CHECK(file->value() == "payload");
    CHECK(written.stamp.ctime_s == hashed.ctime_s + 1);
}

#ifndef _WIN32
TEST_CASE("read: a build with no handle to read answers unsupported, with no worker and no value",
          "[win_file_ea][bounded_os_call][agent]") {
    const auto r = read_tag_ea_bounded(nullptr, 5s);
    CHECK(r.status == BoundedStatus::Completed);
    CHECK(r.outcome == FileEaOutcome::unsupported);
    CHECK(r.value.empty());
    CHECK(r.os_error == 0);
    CHECK(r.nt_status == 0);
}
#endif

TEST_CASE("write: the exported call refuses an empty or over-cap value on every OS, with no OS call",
          "[win_file_ea][bounded_os_call][agent]") {
    for (const std::string& value : {std::string{}, std::string(yuzu::agent::win::kFileTagEaMaxValueBytes + 1, 'v')}) {
        INFO(value.size());
        const auto r = write_tag_ea_bounded(nullptr, value, regular_file().stamp, nullptr, 5s);
        CHECK(r.status == BoundedStatus::Completed);
        CHECK(r.outcome == FileEaOutcome::invalid_value);
        CHECK(r.os_error == 0);
    }
}

#ifndef _WIN32
TEST_CASE("write: a build with no handle to write answers unsupported, with no worker",
          "[win_file_ea][bounded_os_call][agent]") {
    const auto r = write_tag_ea_bounded(nullptr, "tag", regular_file().stamp, nullptr, 5s);
    CHECK(r.status == BoundedStatus::Completed);
    CHECK(r.outcome == FileEaOutcome::unsupported);
    CHECK(r.os_error == 0);
    CHECK(r.nt_status == 0);
}
#endif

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

/// The handle the caller of the call under test holds: data rights, every share mode.
TestHandle open_for_read(const std::filesystem::path& path) {
    return TestHandle{CreateFileW(path.c_str(), GENERIC_READ, kAllShares, nullptr, OPEN_EXISTING,
                                  FILE_ATTRIBUTE_NORMAL, nullptr)};
}

/// A handle with `rights` and the attribute rights, every share mode; `flags` are CreateFileW's.
TestHandle open_with(const std::filesystem::path& path, DWORD rights, DWORD flags = FILE_ATTRIBUTE_NORMAL) {
    return TestHandle{CreateFileW(path.c_str(), rights | FILE_READ_ATTRIBUTES | SYNCHRONIZE, kAllShares, nullptr,
                                  OPEN_EXISTING, flags, nullptr)};
}

/// The handle a real caller holds when it only identifies the file: attribute rights and nothing else.
TestHandle open_attribute_only(const std::filesystem::path& path) {
    return open_with(path, 0);
}

/// The stamp a handle shows: what the hash returns for it, and what the calls compare against `expected`.
FileStamp stamp_of(HANDLE h) {
    const auto stamp = yuzu::shared::fs_walk::content_stamp(h);
    REQUIRE(stamp.has_value());
    return *stamp;
}

/// The stamp of the file at `path`, taken through a handle of its own opened by name.
FileStamp stamp_by_name(const std::filesystem::path& path) {
    const auto handle = open_attribute_only(path);
    REQUIRE(handle.ok());
    return stamp_of(handle.h);
}

/// True when the change time of `after` is later than that of `before`.
bool change_time_advanced(const FileStamp& before, const FileStamp& after) {
    return std::pair{after.ctime_s, after.ctime_ns} > std::pair{before.ctime_s, before.ctime_ns};
}

/// `w` as ASCII, a '?' for anything else: for a log line only.
std::string ascii_of(const std::wstring& w) {
    std::string out;
    for (const wchar_t c : w)
        out.push_back(c < 0x80 ? static_cast<char>(c) : '?');
    return out;
}

/// FILE_SUPPORTS_EXTENDED_ATTRIBUTES: the volume flag that says a file system keeps extended attributes.
constexpr DWORD kVolumeKeepsAttributes = 0x00800000;

/// What the volume under a handle says about itself: its file system name and its flags.
struct VolumeInfo {
    bool known = false; ///< false when the OS would not answer
    DWORD flags = 0;
    std::string file_system; ///< ASCII, for a log line only
    [[nodiscard]] bool keeps_attributes() const { return known && (flags & kVolumeKeepsAttributes) != 0; }
};

VolumeInfo volume_info(HANDLE h) {
    VolumeInfo out;
    wchar_t fs_name[MAX_PATH + 1] = {};
    if (GetVolumeInformationByHandleW(h, nullptr, 0, nullptr, nullptr, &out.flags, fs_name, MAX_PATH)) {
        out.known = true;
        out.file_system = ascii_of(fs_name);
    }
    return out;
}

/// True when the file system under `h` is NTFS: the one the last-write time and named-stream pins below were
/// measured on. Elsewhere those pins are not made, and the WARN names the file system.
bool pins_hold_here(HANDLE h, const char* pin) {
    const auto volume = volume_info(h);
    if (volume.known && volume.file_system == "NTFS")
        return true;
    WARN(pin << " not pinned: file_system=" << (volume.known ? volume.file_system : std::string("unknown")));
    return false;
}

/// A new file for a case that reads or writes the tag attribute. The case SKIPs, with a WARN naming the file
/// system, when the scratch volume keeps no extended attributes: there the calls answer `unsupported`, which
/// the volume case pins on its own, and a case built on a stored attribute cannot say what it pins. A volume
/// that will not answer is a failure, not a skip.
std::filesystem::path make_ea_file(const yuzu::test::TempDir& dir, const std::string& name,
                                   const std::string& bytes) {
    const auto path = make_file(dir, name, bytes);
    const TestHandle on_volume{CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES | SYNCHRONIZE, kAllShares, nullptr,
                                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)};
    REQUIRE(on_volume.ok());
    const auto volume = volume_info(on_volume.h);
    REQUIRE(volume.known);
    if (!volume.keeps_attributes()) {
        WARN("the scratch volume keeps no extended attributes (file_system=" << volume.file_system
             << "): the case is skipped");
        SKIP("the scratch volume keeps no extended attributes");
    }
    return path;
}

} // namespace

TEST_CASE("read: a handle that is null or invalid is unknown with ERROR_INVALID_HANDLE and runs no worker",
          "[win_file_ea][bounded_os_call][agent]") {
    for (void* handle : {static_cast<void*>(nullptr), static_cast<void*>(INVALID_HANDLE_VALUE)}) {
        const auto r = read_tag_ea_bounded(handle, 5s);
        check_ended(r, FileEaOutcome::unknown);
        CHECK(r.os_error == static_cast<std::uint32_t>(ERROR_INVALID_HANDLE));
    }
}

TEST_CASE("read and write: a handle value that is not open in the process is unknown with ERROR_INVALID_HANDLE",
          "[win_file_ea][bounded_os_call][agent]") {
    const yuzu::test::TempDir dir{"yuzu_test_file_ea_"};
    const auto path = make_ea_file(dir, "abc.bin", "abc");
    HANDLE stale = INVALID_HANDLE_VALUE;
    {
        const auto file = open_for_read(path);
        REQUIRE(file.ok());
        stale = file.h;
    } // closed here: the value names no handle any more
    DWORD flags = 0;
    // The handle table is the process's, not the volume's: this precondition does not vary with the file system.
    REQUIRE_FALSE(GetHandleInformation(stale, &flags));

    const auto read = read_tag_ea_bounded(stale, 5s);
    check_ended(read, FileEaOutcome::unknown);
    CHECK(read.os_error == static_cast<std::uint32_t>(ERROR_INVALID_HANDLE));
    const auto write = write_tag_ea_bounded(stale, "tag", regular_file().stamp, nullptr, 5s);
    check_ended(write, FileEaOutcome::unknown);
    CHECK(write.os_error == static_cast<std::uint32_t>(ERROR_INVALID_HANDLE));

    // The failed duplicate never reached the driver: the next call on the slot completes.
    const auto file = open_for_read(path);
    REQUIRE(file.ok());
    check_ended(read_tag_ea_bounded(file.h, 5s), FileEaOutcome::absent);
}

TEST_CASE("read and write: a handle that is not a disk file (a pipe) is unknown with the OS code, and runs no attribute-right open",
          "[win_file_ea][bounded_os_call][agent]") {
    HANDLE read_end = INVALID_HANDLE_VALUE;
    HANDLE write_end = INVALID_HANDLE_VALUE;
    REQUIRE(CreatePipe(&read_end, &write_end, nullptr, 0));
    const TestHandle reader{read_end};
    const TestHandle writer{write_end};
    const auto read = read_tag_ea_bounded(reader.h, 5s);
    check_ended(read, FileEaOutcome::unknown);
    CHECK(read.os_error != 0);
    const auto write = write_tag_ea_bounded(writer.h, "tag", regular_file().stamp, nullptr, 5s);
    check_ended(write, FileEaOutcome::unknown);
    CHECK(write.os_error != 0);
}

TEST_CASE("read: a file with no attribute is absent, with the file's stamp, and the caller's handle is untouched",
          "[win_file_ea][bounded_os_call][agent]") {
    const yuzu::test::TempDir dir{"yuzu_test_file_ea_"};
    const auto path = make_ea_file(dir, "abc.bin", "abc");
    const auto file = open_for_read(path);
    REQUIRE(file.ok());
    LARGE_INTEGER one{};
    one.QuadPart = 1;
    REQUIRE(SetFilePointerEx(file.h, one, nullptr, FILE_BEGIN));

    const auto r = read_tag_ea_bounded(file.h, 5s);
    check_ended(r, FileEaOutcome::absent);
    CHECK(r.stamp.size == 3);

    LARGE_INTEGER zero{};
    LARGE_INTEGER where{};
    REQUIRE(SetFilePointerEx(file.h, zero, &where, FILE_CURRENT));
    CHECK(where.QuadPart == 1); // the caller's file position is where the caller left it
    std::ifstream again(path, std::ios::binary);
    const std::string bytes((std::istreambuf_iterator<char>(again)), std::istreambuf_iterator<char>());
    CHECK(bytes == "abc");
}

TEST_CASE("read: an attribute-only handle is enough: no data right is needed or used",
          "[win_file_ea][bounded_os_call][agent]") {
    const yuzu::test::TempDir dir{"yuzu_test_file_ea_"};
    const auto path = make_ea_file(dir, "abc.bin", "abc");
    const TestHandle file{CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES | SYNCHRONIZE, kAllShares, nullptr,
                                      OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)};
    REQUIRE(file.ok());
    check_ended(read_tag_ea_bounded(file.h, 5s), FileEaOutcome::absent);
}

TEST_CASE("read: a directory handle and a file with the offline attribute are refused before any attribute-right open",
          "[win_file_ea][bounded_os_call][agent]") {
    const yuzu::test::TempDir dir{"yuzu_test_file_ea_"};
    const auto path = make_file(dir, "offline.bin", "abc");
    const TestHandle directory{CreateFileW(dir.path.c_str(), GENERIC_READ, kAllShares, nullptr, OPEN_EXISTING,
                                           FILE_FLAG_BACKUP_SEMANTICS, nullptr)};
    REQUIRE(directory.ok());
    check_ended(read_tag_ea_bounded(directory.h, 5s), FileEaOutcome::not_regular);

    REQUIRE(SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_OFFLINE));
    const auto file = open_for_read(path);
    REQUIRE(file.ok());
    check_ended(read_tag_ea_bounded(file.h, 5s), FileEaOutcome::placeholder);
}

TEST_CASE("read: when the call returns every handle it opened is closed, and the slot admits the next call",
          "[win_file_ea][bounded_os_call][agent]") {
    const yuzu::test::TempDir dir{"yuzu_test_file_ea_"};
    const auto path = make_ea_file(dir, "abc.bin", "abc");
    for (int round = 0; round < 2; ++round) {
        INFO(round);
        {
            const auto file = open_for_read(path);
            REQUIRE(file.ok());
            check_ended(read_tag_ea_bounded(file.h, 5s), FileEaOutcome::absent);
        } // the test's own handle is closed: nothing else may still hold the file
        const TestHandle exclusive{CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                                               FILE_ATTRIBUTE_NORMAL, nullptr)};
        CHECK(exclusive.ok());
    }
}

namespace {

/// A tag-sized value with every kind of byte in it: a NUL and a high byte included.
std::string tag_bytes() {
    std::string v(50, '\0');
    for (std::size_t i = 0; i < v.size(); ++i)
        v[i] = static_cast<char>((i * 37 + 11) & 0xFF);
    v[3] = '\0';
    v[4] = static_cast<char>(0xFF);
    return v;
}

/// The file system stamps with the coarse system clock: a write made in the tick a file was created in would
/// carry the change time the file already had. Waits for the clock to move, so every stamp the cases below
/// compare differs when it should. It ends within one tick; nothing under test is waited for.
void wait_for_clock_tick() {
    FILETIME first{};
    GetSystemTimeAsFileTime(&first);
    FILETIME now{};
    do {
        std::this_thread::yield();
        GetSystemTimeAsFileTime(&now);
    } while (now.dwLowDateTime == first.dwLowDateTime && now.dwHighDateTime == first.dwHighDateTime);
}

} // namespace

TEST_CASE("read: the stamp's volume is the 64-bit volume serial the file id query answers",
          "[win_file_ea][bounded_os_call][agent]") {
    const yuzu::test::TempDir dir{"yuzu_test_file_ea_"};
    const auto path = make_ea_file(dir, "abc.bin", "abc");
    const auto file = open_attribute_only(path);
    REQUIRE(file.ok());
    FILE_ID_INFO id{};
    REQUIRE(GetFileInformationByHandleEx(file.h, FileIdInfo, &id, sizeof(id)));
    const auto r = read_tag_ea_bounded(file.h, 5s);
    check_ended(r, FileEaOutcome::absent);
    CHECK(r.stamp.dev == id.VolumeSerialNumber);
}

TEST_CASE("write: a tag written through a held handle reads back byte for byte with the stamp the write returns",
          "[win_file_ea][bounded_os_call][agent]") {
    const yuzu::test::TempDir dir{"yuzu_test_file_ea_"};
    const auto path = make_ea_file(dir, "abc.bin", "abc");
    const auto file = open_attribute_only(path); // what a real caller holds: no data right
    REQUIRE(file.ok());

    const auto before = read_tag_ea_bounded(file.h, 5s);
    check_ended(before, FileEaOutcome::absent);
    wait_for_clock_tick();
    const auto named_before = stamp_by_name(path);

    const std::string tag = tag_bytes();
    const auto written = write_tag_ea_bounded(file.h, tag, before.stamp, nullptr, 5s);
    check_ended(written, FileEaOutcome::ok);
    CHECK(written.stamp.id == before.stamp.id);
    CHECK(written.stamp.size == before.stamp.size);
    CHECK_FALSE(written.stamp == before.stamp); // the write moved the change time
    // Read by name, through a handle of the test's own: an attribute write leaves the last-write time as it was
    // and moves the change time.
    const auto named_after = stamp_by_name(path);
    if (pins_hold_here(file.h, "the last-write time kept by an attribute write")) {
        REQUIRE(named_after.mtime_s == named_before.mtime_s);
        REQUIRE(named_after.mtime_ns == named_before.mtime_ns);
    }
    REQUIRE(change_time_advanced(named_before, named_after));

    const auto back = read_tag_ea_bounded(file.h, 5s);
    CHECK(back.status == BoundedStatus::Completed);
    CHECK(back.outcome == FileEaOutcome::ok);
    CHECK(back.value == tag);
    CHECK(back.stamp == written.stamp);

    // The file's bytes are as they were.
    std::ifstream again(path, std::ios::binary);
    const std::string bytes((std::istreambuf_iterator<char>(again)), std::istreambuf_iterator<char>());
    CHECK(bytes == "abc");
}

TEST_CASE("write: the same bytes again are unchanged, and a stamp from before the write is changed whatever the bytes",
          "[win_file_ea][bounded_os_call][agent]") {
    const yuzu::test::TempDir dir{"yuzu_test_file_ea_"};
    const auto path = make_ea_file(dir, "abc.bin", "abc");
    const auto file = open_attribute_only(path);
    REQUIRE(file.ok());
    const auto before = read_tag_ea_bounded(file.h, 5s);
    check_ended(before, FileEaOutcome::absent);
    wait_for_clock_tick();

    const std::string tag = tag_bytes();
    const auto written = write_tag_ea_bounded(file.h, tag, before.stamp, nullptr, 5s);
    check_ended(written, FileEaOutcome::ok);

    // The stamp the write returned names the file as it is: the same bytes are already there.
    const auto same = write_tag_ea_bounded(file.h, tag, written.stamp, nullptr, 5s);
    check_ended(same, FileEaOutcome::unchanged);
    CHECK(same.stamp == written.stamp);
    CHECK(stamp_by_name(path) == written.stamp); // and nothing was set: the change time did not move

    // The stamp from before the write names a file the write changed: changed, even for the same bytes
    // and for other ones, and nothing is written.
    check_ended(write_tag_ea_bounded(file.h, tag, before.stamp, nullptr, 5s), FileEaOutcome::changed);
    check_ended(write_tag_ea_bounded(file.h, "other", before.stamp, nullptr, 5s), FileEaOutcome::changed);
    const auto back = read_tag_ea_bounded(file.h, 5s);
    CHECK(back.outcome == FileEaOutcome::ok);
    CHECK(back.value == tag);

    // Other bytes with the current stamp replace the attribute.
    const auto replaced = write_tag_ea_bounded(file.h, "other", written.stamp, nullptr, 5s);
    check_ended(replaced, FileEaOutcome::ok);
    CHECK(read_tag_ea_bounded(file.h, 5s).value == "other");
}

TEST_CASE("write: a file that grew after it was hashed is changed and keeps no attribute",
          "[win_file_ea][bounded_os_call][agent]") {
    const yuzu::test::TempDir dir{"yuzu_test_file_ea_"};
    const auto path = make_ea_file(dir, "abc.bin", "abc");
    const auto file = open_attribute_only(path);
    REQUIRE(file.ok());
    const auto hashed = read_tag_ea_bounded(file.h, 5s);
    check_ended(hashed, FileEaOutcome::absent);
    {
        std::ofstream more(path, std::ios::binary | std::ios::app);
        more.write("def", 3);
    }
    check_ended(write_tag_ea_bounded(file.h, tag_bytes(), hashed.stamp, nullptr, 5s), FileEaOutcome::changed);
    check_ended(read_tag_ea_bounded(file.h, 5s), FileEaOutcome::absent);
}

TEST_CASE("write: a directory handle and an offline file are refused with nothing written",
          "[win_file_ea][bounded_os_call][agent]") {
    const yuzu::test::TempDir dir{"yuzu_test_file_ea_"};
    const auto path = make_ea_file(dir, "offline.bin", "abc");
    const auto file = open_for_read(path);
    REQUIRE(file.ok());
    const auto hashed = read_tag_ea_bounded(file.h, 5s);
    check_ended(hashed, FileEaOutcome::absent);

    const TestHandle directory{CreateFileW(dir.path.c_str(), GENERIC_READ, kAllShares, nullptr, OPEN_EXISTING,
                                           FILE_FLAG_BACKUP_SEMANTICS, nullptr)};
    REQUIRE(directory.ok());
    check_ended(write_tag_ea_bounded(directory.h, tag_bytes(), hashed.stamp, nullptr, 5s), FileEaOutcome::not_regular);

    REQUIRE(SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_OFFLINE));
    const auto offline = open_for_read(path);
    REQUIRE(offline.ok());
    check_ended(write_tag_ea_bounded(offline.h, tag_bytes(), hashed.stamp, nullptr, 5s), FileEaOutcome::placeholder);
    REQUIRE(SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL));
    check_ended(read_tag_ea_bounded(file.h, 5s), FileEaOutcome::absent);
}

TEST_CASE("write: when the call returns every handle it opened is closed: a share-none open succeeds",
          "[win_file_ea][bounded_os_call][agent]") {
    const yuzu::test::TempDir dir{"yuzu_test_file_ea_"};
    const auto path = make_ea_file(dir, "abc.bin", "abc");
    {
        const auto file = open_for_read(path);
        REQUIRE(file.ok());
        const auto hashed = read_tag_ea_bounded(file.h, 5s);
        check_ended(hashed, FileEaOutcome::absent);
        wait_for_clock_tick();
        check_ended(write_tag_ea_bounded(file.h, tag_bytes(), hashed.stamp, nullptr, 5s), FileEaOutcome::ok);
    }
    const TestHandle exclusive{CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                                           FILE_ATTRIBUTE_NORMAL, nullptr)};
    CHECK(exclusive.ok());
}

namespace {

using NtSetEaFileFn = NTSTATUS(NTAPI*)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG);
using NtQueryEaFileFn = NTSTATUS(NTAPI*)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, BOOLEAN, PVOID, ULONG, PULONG,
                                         BOOLEAN);

template <typename Fn>
Fn ntdll_export(const char* name) {
    const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    return ntdll == nullptr ? nullptr : reinterpret_cast<Fn>(reinterpret_cast<void*>(GetProcAddress(ntdll, name)));
}

/// `bytes` in memory the OS can read a record from: ULONG-aligned, padded with zeros to whole ULONGs.
std::vector<ULONG> aligned_copy(std::string_view bytes) {
    std::vector<ULONG> out((bytes.size() + sizeof(ULONG) - 1) / sizeof(ULONG), 0);
    std::memcpy(out.data(), bytes.data(), bytes.size());
    return out;
}

/// Sets one attribute by hand, as another writer of the file would: the call under test is not used. Answers
/// the NTSTATUS of the set.
std::uint32_t set_ea_by_hand(const std::filesystem::path& path, std::string_view name, std::string_view value) {
    static const auto nt_set = ntdll_export<NtSetEaFileFn>("NtSetEaFile");
    REQUIRE(nt_set != nullptr);
    const auto handle = open_with(path, FILE_READ_EA | FILE_WRITE_EA);
    REQUIRE(handle.ok());
    const auto record = yuzu::shared::ntfs_ea::encode_full_ea(name, value);
    REQUIRE(record.has_value());
    auto storage = aligned_copy(*record);
    IO_STATUS_BLOCK iosb{};
    return static_cast<std::uint32_t>(
        nt_set(handle.h, &iosb, storage.data(), static_cast<ULONG>(record->size())));
}

/// What the file holds under `name`, read by hand with a buffer that takes the whole attribute space; nullopt
/// when the OS answers anything but success.
std::optional<std::string> get_ea_by_hand(const std::filesystem::path& path, std::string_view name,
                                          DWORD flags = FILE_ATTRIBUTE_NORMAL) {
    static const auto nt_query = ntdll_export<NtQueryEaFileFn>("NtQueryEaFile");
    REQUIRE(nt_query != nullptr);
    const auto handle = open_with(path, FILE_READ_EA, flags);
    REQUIRE(handle.ok());
    const auto list = yuzu::shared::ntfs_ea::encode_get_ea(name);
    REQUIRE(list.has_value());
    auto list_storage = aligned_copy(*list);
    std::vector<ULONG> out(70000 / sizeof(ULONG), 0);
    IO_STATUS_BLOCK iosb{};
    const NTSTATUS status = nt_query(handle.h, &iosb, out.data(), static_cast<ULONG>(out.size() * sizeof(ULONG)),
                                     TRUE, list_storage.data(), static_cast<ULONG>(list->size()), nullptr, TRUE);
    if (status != 0) {
        // The only other answer a healthy volume gives is that the file has no such attribute.
        INFO(status);
        REQUIRE(yuzu::shared::ntfs_ea::classify_ea_status(static_cast<std::uint32_t>(status)) ==
                yuzu::shared::ntfs_ea::EaStatus::no_attribute);
        return std::nullopt;
    }
    const auto bytes = yuzu::shared::ntfs_ea::returned_prefix(std::as_bytes(std::span<const ULONG>(out)),
                                                              static_cast<std::uint64_t>(iosb.Information));
    REQUIRE(bytes.has_value());
    const auto value = yuzu::shared::ntfs_ea::decode_full_ea(*bytes, name);
    REQUIRE(value.has_value());
    return std::string(*value);
}

/// True when the file `path` names (opened with `flags`) keeps no attribute under the tag name: the OS answers
/// that there is none, or a record with no value.
bool holds_no_tag(const std::filesystem::path& path, DWORD flags = FILE_ATTRIBUTE_NORMAL) {
    const auto stored = get_ea_by_hand(path, yuzu::agent::win::kFileTagEaName, flags);
    return !stored || stored->empty();
}

} // namespace

TEST_CASE("read: a value over the cap or over the buffer is truncated with no bytes, and a write replaces it",
          "[win_file_ea][bounded_os_call][agent]") {
    const yuzu::test::TempDir dir{"yuzu_test_file_ea_"};
    const auto path = make_ea_file(dir, "abc.bin", "abc");
    const auto file = open_for_read(path);
    REQUIRE(file.ok());
    const std::string tag = tag_bytes();
    // 129 is one past the cap, 400 fits the 512-byte query buffer, 1000 and 30000 do not.
    for (const std::size_t size : {std::size_t{129}, std::size_t{400}, std::size_t{1000}, std::size_t{30000}}) {
        INFO(size);
        REQUIRE(set_ea_by_hand(path, yuzu::agent::win::kFileTagEaName, std::string(size, 'v')) == 0);
        const auto seen = read_tag_ea_bounded(file.h, 5s);
        check_ended(seen, FileEaOutcome::truncated);
        CHECK(seen.stamp.size == 3);

        const auto written = write_tag_ea_bounded(file.h, tag, seen.stamp, nullptr, 5s);
        check_ended(written, FileEaOutcome::ok);
        const auto back = read_tag_ea_bounded(file.h, 5s);
        CHECK(back.outcome == FileEaOutcome::ok);
        CHECK(back.value == tag);
    }
}

TEST_CASE("write: a write behind a refusal leaves the attribute and the file as they were",
          "[win_file_ea][bounded_os_call][agent]") {
    const yuzu::test::TempDir dir{"yuzu_test_file_ea_"};
    const auto path = make_ea_file(dir, "abc.bin", "abc");
    const auto file = open_for_read(path);
    REQUIRE(file.ok());
    const std::string tag = tag_bytes();
    const auto first = read_tag_ea_bounded(file.h, 5s);
    check_ended(first, FileEaOutcome::absent);
    check_ended(write_tag_ea_bounded(file.h, tag, first.stamp, nullptr, 5s), FileEaOutcome::ok);

    REQUIRE(SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_OFFLINE));
    const auto offline = open_for_read(path);
    REQUIRE(offline.ok());
    const auto held_back = read_tag_ea_bounded(offline.h, 5s);
    check_ended(held_back, FileEaOutcome::placeholder);
    check_ended(write_tag_ea_bounded(offline.h, "other", held_back.stamp, nullptr, 5s), FileEaOutcome::placeholder);

    REQUIRE(SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL));
    CHECK(get_ea_by_hand(path, yuzu::agent::win::kFileTagEaName) == tag);
    std::ifstream again(path, std::ios::binary);
    const std::string bytes((std::istreambuf_iterator<char>(again)), std::istreambuf_iterator<char>());
    CHECK(bytes == "abc");
}

TEST_CASE("read and write: a junction or a file symbolic link opened as the reparse point itself is refused and "
          "nothing holds the attribute",
          "[win_file_ea][bounded_os_call][agent]") {
    const yuzu::test::TempDir dir{"yuzu_test_file_ea_"};
    const auto file = make_ea_file(dir, "abc.bin", "abc");
    std::filesystem::create_directories(dir.path / "target_dir");
    REQUIRE(yuzu::test::create_junction(dir.path / "junc", dir.path / "target_dir"));

    struct Row {
        const char* what;
        std::filesystem::path link;
        DWORD link_flags; ///< opens the link itself
        std::filesystem::path target;
        DWORD target_flags;
        FileEaOutcome why;
    };
    // A junction is a directory first: the directory bit is judged before the reparse tag.
    std::vector<Row> rows{{"junction", dir.path / "junc", FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                           dir.path / "target_dir", FILE_FLAG_BACKUP_SEMANTICS, FileEaOutcome::not_regular}};
    std::error_code ec;
    std::filesystem::create_symlink(file, dir.path / "abc_link.bin", ec); // may need a privilege
    if (ec)
        WARN("symbolic-link row skipped: the account cannot create a symbolic link");
    else
        rows.push_back({"file symbolic link", dir.path / "abc_link.bin", FILE_FLAG_OPEN_REPARSE_POINT, file,
                        FILE_ATTRIBUTE_NORMAL, FileEaOutcome::link});

    const std::string tag = tag_bytes();
    for (const Row& row : rows) {
        INFO(row.what);
        const auto link = open_with(row.link, 0, row.link_flags);
        REQUIRE(link.ok());
        const auto shown = stamp_of(link.h);
        check_ended(read_tag_ea_bounded(link.h, 5s), row.why);
        check_ended(write_tag_ea_bounded(link.h, tag, shown, nullptr, 5s), row.why);
        // The refusal comes before any attribute-right open (the injected cases count the opens); here the
        // observable is that neither the link itself nor what it points at holds the attribute afterwards.
        CHECK(holds_no_tag(row.link, row.link_flags));
        CHECK(holds_no_tag(row.target, row.target_flags));
    }
}

namespace {

/// Grows the attribute `name` to the largest value the file's attribute space takes, by bisecting on the
/// OS's own refusal: the byte after it does not fit. Answers that length.
std::size_t fill_attribute_space(const std::filesystem::path& path, std::string_view name) {
    std::size_t fits = 0;
    std::size_t most = 65535; // the longest value a record's two-byte length can name
    while (fits < most) {
        const std::size_t next = fits + (most - fits + 1) / 2;
        if (set_ea_by_hand(path, name, std::string(next, 'f')) == 0)
            fits = next;
        else
            most = next - 1;
    }
    REQUIRE(set_ea_by_hand(path, name, std::string(fits, 'f')) == 0);
    return fits;
}

/// Denies the account this test runs as the right to write attributes of `path`, keeping every other entry
/// of its access list.
void deny_attribute_writes(const std::filesystem::path& path) {
    HANDLE raw_token = nullptr;
    REQUIRE(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw_token));
    const TestHandle token{raw_token};
    DWORD needed = 0;
    GetTokenInformation(token.h, TokenUser, nullptr, 0, &needed);
    std::vector<unsigned char> user_bytes(needed);
    REQUIRE(GetTokenInformation(token.h, TokenUser, user_bytes.data(), needed, &needed));
    const auto* user = reinterpret_cast<const TOKEN_USER*>(user_bytes.data());

    PACL current = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    REQUIRE(GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, &current,
                                  nullptr, &descriptor) == ERROR_SUCCESS);
    const std::unique_ptr<void, void (*)(void*)> descriptor_owner{descriptor, [](void* p) { LocalFree(p); }};

    EXPLICIT_ACCESSW deny{};
    deny.grfAccessPermissions = FILE_WRITE_EA;
    deny.grfAccessMode = DENY_ACCESS;
    deny.grfInheritance = NO_INHERITANCE;
    deny.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    deny.Trustee.TrusteeType = TRUSTEE_IS_USER;
    deny.Trustee.ptstrName = reinterpret_cast<LPWSTR>(user->User.Sid);
    PACL changed = nullptr;
    REQUIRE(SetEntriesInAclW(1, &deny, current, &changed) == ERROR_SUCCESS);
    const std::unique_ptr<void, void (*)(void*)> changed_owner{changed, [](void* p) { LocalFree(p); }};
    std::wstring name = path.wstring();
    REQUIRE(SetNamedSecurityInfoW(name.data(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, changed,
                                  nullptr) == ERROR_SUCCESS);
}

} // namespace

TEST_CASE("write: another attribute of the file is byte-identical after the write",
          "[win_file_ea][bounded_os_call][agent]") {
    const yuzu::test::TempDir dir{"yuzu_test_file_ea_"};
    const auto path = make_ea_file(dir, "abc.bin", "abc");
    const std::string other(300, '\x5a');
    REQUIRE(set_ea_by_hand(path, "OTHER.ATTR", other) == 0);
    const auto file = open_for_read(path);
    REQUIRE(file.ok());
    const auto hashed = read_tag_ea_bounded(file.h, 5s);
    check_ended(hashed, FileEaOutcome::absent);

    const std::string tag = tag_bytes();
    check_ended(write_tag_ea_bounded(file.h, tag, hashed.stamp, nullptr, 5s), FileEaOutcome::ok);
    CHECK(get_ea_by_hand(path, "OTHER.ATTR") == other);
    CHECK(get_ea_by_hand(path, yuzu::agent::win::kFileTagEaName) == tag);

    // A second write replaces only the tag.
    const auto seen = read_tag_ea_bounded(file.h, 5s);
    check_ended(write_tag_ea_bounded(file.h, "other tag", seen.stamp, nullptr, 5s), FileEaOutcome::ok);
    CHECK(get_ea_by_hand(path, "OTHER.ATTR") == other);
    CHECK(get_ea_by_hand(path, yuzu::agent::win::kFileTagEaName) == "other tag");
}

TEST_CASE("write: a file whose attribute space is full answers ea_limit and nothing is removed to make room",
          "[win_file_ea][bounded_os_call][agent]") {
    const yuzu::test::TempDir dir{"yuzu_test_file_ea_"};
    const auto path = make_ea_file(dir, "abc.bin", "abc");
    const std::size_t filler = fill_attribute_space(path, "FILLER.ATTR");
    INFO(filler);
    const auto file = open_for_read(path);
    REQUIRE(file.ok());
    const auto hashed = read_tag_ea_bounded(file.h, 5s);
    check_ended(hashed, FileEaOutcome::absent);

    const auto r = write_tag_ea_bounded(file.h, tag_bytes(), hashed.stamp, nullptr, 5s);
    check_ended(r, FileEaOutcome::ea_limit);
    INFO(r.nt_status);
    CHECK(get_ea_by_hand(path, "FILLER.ATTR") == std::string(filler, 'f'));
    check_ended(read_tag_ea_bounded(file.h, 5s), FileEaOutcome::absent);
}

TEST_CASE("write: a deny entry for attribute writes answers access_denied at the open, and the read still answers",
          "[win_file_ea][bounded_os_call][agent]") {
    const yuzu::test::TempDir dir{"yuzu_test_file_ea_"};
    const auto path = make_ea_file(dir, "abc.bin", "abc");
    const auto file = open_for_read(path);
    REQUIRE(file.ok());
    deny_attribute_writes(path); // changes the file's change time: the stamp is read after it
    const auto hashed = read_tag_ea_bounded(file.h, 5s);
    check_ended(hashed, FileEaOutcome::absent);

    const auto r = write_tag_ea_bounded(file.h, tag_bytes(), hashed.stamp, nullptr, 5s);
    check_ended(r, FileEaOutcome::access_denied);
    CHECK(r.os_error == static_cast<std::uint32_t>(ERROR_ACCESS_DENIED));
    CHECK(r.nt_status == 0); // refused by the open, before any attribute call
    check_ended(read_tag_ea_bounded(file.h, 5s), FileEaOutcome::absent);
}

namespace {

/// The names of every stream of `path` (the default one included), sorted; empty when the volume lists none.
std::vector<std::wstring> stream_names(const std::filesystem::path& path) {
    std::vector<std::wstring> names;
    WIN32_FIND_STREAM_DATA data{};
    const HANDLE find = FindFirstStreamW(path.c_str(), FindStreamInfoStandard, &data, 0);
    if (find == INVALID_HANDLE_VALUE)
        return names;
    do {
        names.emplace_back(data.cStreamName);
    } while (FindNextStreamW(find, &data));
    FindClose(find);
    std::sort(names.begin(), names.end());
    return names;
}

/// All of the stream `path` names (a file path, or a file path and a stream name), as bytes.
std::string stream_bytes(const std::wstring& path) {
    const TestHandle handle{CreateFileW(path.c_str(), GENERIC_READ, kAllShares, nullptr, OPEN_EXISTING,
                                        FILE_ATTRIBUTE_NORMAL, nullptr)};
    std::string out;
    if (!handle.ok())
        return out;
    char buffer[256];
    DWORD got = 0;
    while (ReadFile(handle.h, buffer, sizeof(buffer), &got, nullptr) && got != 0)
        out.append(buffer, got);
    return out;
}

} // namespace

TEST_CASE("read and write: a handle on a named stream answers query_failed and leaves every stream as it was",
          "[win_file_ea][bounded_os_call][agent]") {
    constexpr std::uint32_t kStatusInvalidParameter = 0xC000000D; // STATUS_INVALID_PARAMETER
    const yuzu::test::TempDir dir{"yuzu_test_file_ea_"};
    const auto path = make_ea_file(dir, "abc.bin", "abc");
    const std::filesystem::path stream_path = path.wstring() + L":side";
    {
        const auto probe = open_attribute_only(path);
        REQUIRE(probe.ok());
        if (!pins_hold_here(probe.h, "the answer for a handle on a named stream"))
            SKIP("the named-stream answer was measured on NTFS only");
        const TestHandle created{CreateFileW(stream_path.c_str(), GENERIC_WRITE, kAllShares, nullptr, CREATE_NEW,
                                             FILE_ATTRIBUTE_NORMAL, nullptr)};
        if (!created.ok())
            SKIP("named streams are not available on this volume");
        DWORD put = 0;
        REQUIRE(WriteFile(created.h, "stream-bytes", 12, &put, nullptr));
    }
    const auto names_before = stream_names(path);
    REQUIRE(names_before.size() == 2);
    const auto default_before = stamp_by_name(path);

    // The caller holds the stream through an attribute-only handle, and `expected` is the stamp that handle shows,
    // as a caller that hashed the stream would hold it. A handle on a stream is a precondition on the caller
    // (win_file_ea.hpp): the attribute query is refused for it, so the read is query_failed and the write, which
    // compares through the same query first, makes no set.
    const auto on_stream = open_attribute_only(stream_path);
    REQUIRE(on_stream.ok());
    const auto expected = stamp_of(on_stream.h);
    const auto read = read_tag_ea_bounded(on_stream.h, 5s);
    REQUIRE(read.status == BoundedStatus::Completed);
    REQUIRE(read.outcome == FileEaOutcome::query_failed);
    REQUIRE(read.nt_status == kStatusInvalidParameter);
    REQUIRE(read.value.empty());
    const auto write = write_tag_ea_bounded(on_stream.h, tag_bytes(), expected, nullptr, 5s);
    REQUIRE(write.status == BoundedStatus::Completed);
    REQUIRE(write.outcome == FileEaOutcome::query_failed);
    REQUIRE(write.nt_status == kStatusInvalidParameter);

    // No stream was made, removed or altered, and the file holds no attribute.
    REQUIRE(stream_names(path) == names_before);
    REQUIRE(stream_bytes(path.wstring()) == "abc");
    REQUIRE(stream_bytes(stream_path.wstring()) == "stream-bytes");
    const auto default_after = stamp_by_name(path);
    REQUIRE(default_after.size == default_before.size);
    REQUIRE(default_after.mtime_s == default_before.mtime_s);
    REQUIRE(default_after.mtime_ns == default_before.mtime_ns);
    const auto on_default = open_attribute_only(path);
    REQUIRE(on_default.ok());
    check_ended(read_tag_ea_bounded(on_default.h, 5s), FileEaOutcome::absent);
}

namespace {

/// What the measurement records about the volume and the account a run was made under.
std::string volume_and_account(const TestHandle& file) {
    std::ostringstream out;
    if (const auto volume = volume_info(file.h); volume.known)
        out << "file_system=" << volume.file_system << " flags=0x" << std::hex << volume.flags << std::dec;
    else
        out << "file_system=unknown os_error=" << GetLastError();
    wchar_t account[UNLEN + 1] = {};
    DWORD account_chars = UNLEN + 1;
    out << " account=" << (GetUserNameW(account, &account_chars) ? ascii_of(account) : std::string("unknown"));
    return out.str();
}

std::string describe(const FileEaResult& r) {
    std::ostringstream out;
    out << "status=" << static_cast<int>(r.status) << " outcome=" << static_cast<int>(r.outcome)
        << " os_error=" << r.os_error << " nt_status=0x" << std::hex << r.nt_status;
    return out.str();
}

/// min, median, 99th percentile and max of `ms` (sorted here), in milliseconds.
std::string spread(std::vector<double> ms) {
    std::sort(ms.begin(), ms.end());
    std::ostringstream out;
    out << "n=" << ms.size() << " min=" << ms.front() << " median=" << ms[ms.size() / 2]
        << " p99=" << ms[(ms.size() * 99) / 100] << " max=" << ms.back() << " (ms)";
    return out.str();
}

} // namespace

// Real-host measurement for ADR-3008 D6, run by hand on a Windows host: `yuzu_agent_tests "[win_file_ea_measure]"`.
// It times the read and the write of one tag on a healthy volume, and reports the volume, the account and the
// spread through the test log. The call's deadline is kFileEaDeadline; the figure there is set from the slowest
// healthy time seen here with at least 4x margin, and a saturated volume is a recorded limit. Run it once on an
// idle host and once while another process loads the same volume.
TEST_CASE("time of the tag attribute read and write on a held handle", "[.][win_file_ea_measure]") {
    const yuzu::test::TempDir dir{"yuzu_test_file_ea_rate_"};
    const auto path = make_ea_file(dir, "rate.bin", "abc");
    const auto file = open_for_read(path);
    REQUIRE(file.ok());
    WARN("file_ea_rate dir=" << ascii_of(dir.path.wstring()) << " " << volume_and_account(file));

    constexpr int kRounds = 200;
    std::vector<double> reads;
    std::vector<double> writes;
    for (int i = 0; i < kRounds; ++i) {
        const auto read_start = std::chrono::steady_clock::now();
        const auto seen = read_tag_ea_bounded(file.h, yuzu::agent::win::kFileEaDeadline);
        reads.push_back(std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - read_start).count());
        REQUIRE(seen.status == BoundedStatus::Completed);

        std::string value = tag_bytes();
        value[0] = static_cast<char>(i); // a different value each round, so every write sets
        const auto write_start = std::chrono::steady_clock::now();
        const auto written = write_tag_ea_bounded(file.h, value, seen.stamp, nullptr, yuzu::agent::win::kFileEaDeadline);
        writes.push_back(std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - write_start).count());
        INFO(describe(written));
        REQUIRE(written.status == BoundedStatus::Completed);
        CHECK(written.outcome == FileEaOutcome::ok);
    }
    WARN("file_ea_rate read " << spread(reads));
    WARN("file_ea_rate write " << spread(writes));
}

// Real-host check of one volume, run by hand: `YUZU_TEST_FILE_EA_DIR=<a directory on the volume> yuzu_agent_tests
// "[win_file_ea_volume]"`. It makes one small file there, runs the read, the write and the read again, and
// reports each answer through the test log. What it requires follows the volume's own flags: a volume that keeps
// no extended attributes answers `unsupported` to all three calls, with no value (never `ok` or `absent`); any
// other volume answers the round trip.
TEST_CASE("the tag attribute calls on a chosen volume", "[.][win_file_ea_volume]") {
    const char* const root = yuzu::test::get_env("YUZU_TEST_FILE_EA_DIR");
    if (root == nullptr || *root == '\0')
        SKIP("YUZU_TEST_FILE_EA_DIR names a directory on the volume to measure");
    const auto salted = yuzu::test::unique_temp_path("yuzu_test_file_ea_volume_");
    const auto dir = std::filesystem::path{root} / salted.filename();
    std::filesystem::create_directories(dir);
    yuzu::test::ScopeExit cleanup{[&] {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }};
    const auto path = dir / "volume.bin";
    {
        std::ofstream out(path, std::ios::binary);
        out.write("abc", 3);
    }
    const auto file = open_for_read(path);
    REQUIRE(file.ok());
    const auto volume = volume_info(file.h);
    REQUIRE(volume.known);
    WARN("file_ea_volume dir=" << root << " " << volume_and_account(file));

    // `expected` is the stamp the handle shows, as a caller's hash returns it: a read that answers `unsupported`
    // returns no stamp, so it cannot supply one here.
    const auto expected = stamp_of(file.h);
    const std::string tag = tag_bytes();
    const auto first = read_tag_ea_bounded(file.h, yuzu::agent::win::kFileEaDeadline);
    WARN("file_ea_volume read " << describe(first));
    const auto written = write_tag_ea_bounded(file.h, tag, expected, nullptr, yuzu::agent::win::kFileEaDeadline);
    WARN("file_ea_volume write " << describe(written));
    const auto back = read_tag_ea_bounded(file.h, yuzu::agent::win::kFileEaDeadline);
    WARN("file_ea_volume read after the write " << describe(back) << " value_bytes=" << back.value.size());

    for (const auto* answer : {&first, &written, &back})
        REQUIRE(answer->status == BoundedStatus::Completed);
    if (!volume.keeps_attributes()) {
        for (const auto* answer : {&first, &written, &back}) {
            REQUIRE(answer->outcome == FileEaOutcome::unsupported);
            REQUIRE(answer->value.empty());
        }
    } else {
        REQUIRE(first.outcome == FileEaOutcome::absent);
        REQUIRE(written.outcome == FileEaOutcome::ok);
        REQUIRE(back.outcome == FileEaOutcome::ok);
        REQUIRE(back.value == tag);
    }
}

#endif // _WIN32
