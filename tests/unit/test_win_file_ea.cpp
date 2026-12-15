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
#include "win_bounded_run.hpp" // agents/core/src

#include <atomic>
#include <chrono>
#include <cstdint>
#include <expected>
#include <memory>
#include <new>
#include <stdexcept>
#include <string>
#include <utility>

using namespace std::chrono_literals;
using yuzu::agent::BoundedStatus;
using yuzu::agent::SingleFlightSlot;
using yuzu::agent::win::EaQueryReply;
using yuzu::agent::win::FileEaOps;
using yuzu::agent::win::FileEaOutcome;
using yuzu::agent::win::FileEaResult;
using yuzu::agent::win::FileEaSetup;
using yuzu::agent::win::HandleHashFacts;
using yuzu::agent::win::read_tag_ea_for_test;

namespace {
constexpr auto kNeverHit = 60s;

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
        ++calls->held;
        return facts;
    };
    ops->reopen = [calls]() -> std::uint32_t {
        ++calls->reopen;
        return 0;
    };
    ops->ea_facts = [calls, facts]() -> std::expected<HandleHashFacts, std::uint32_t> {
        ++calls->ea_facts;
        return facts;
    };
    ops->query = [calls]() -> EaQueryReply {
        ++calls->query;
        return EaQueryReply{0xC0000052, 0, {}};
    };
    ops->set = [calls](std::string_view) -> std::uint32_t {
        ++calls->set;
        return 0;
    };
    return ops;
}

FileEaSetup setup_of(const std::shared_ptr<Calls>& calls, const HandleHashFacts& facts) {
    return [calls, facts] { return counted_ops(calls, facts); };
}

/// A slot of the case's own, never destroyed: an abandoned worker may outlive the case.
SingleFlightSlot& fresh_slot() {
    return yuzu::agent::win::detail::new_slot();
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
