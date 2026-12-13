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

#include <yuzu/agent/win_file_hash.hpp>

#include <chrono>
#include <cstdint>
#include <limits>

using namespace std::chrono_literals;
using yuzu::agent::BoundedStatus;
using yuzu::agent::win::handle_hash_deadline;
using yuzu::agent::win::hash_file_handle_bounded;
using yuzu::agent::win::HandleHashOutcome;
using yuzu::agent::win::HashIoMode;
using yuzu::agent::win::kHandleHashBaseDeadline;
using yuzu::agent::win::kHandleHashDeadlineCeiling;
using yuzu::agent::win::kHandleHashFloorBytesPerSecond;

namespace {
constexpr std::uint64_t kMiB = 1024ull * 1024;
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
