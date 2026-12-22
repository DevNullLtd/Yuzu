/**
 * test_processes_open_files_answer.cpp -- what the processes plugin's `open_files` action decides
 * from a descriptor listing and the hashes of its files (processes_open_files_answer.hpp).
 */

#include <catch2/catch_test_macros.hpp>

#include <processes_open_files_answer.hpp>

#include <chrono>
#include <string>
#include <vector>

namespace pr = yuzu::processes;
using namespace std::chrono_literals;
using yuzu::agent::BoundedStatus;
using yuzu::agent::DescriptorHashRead;
using yuzu::shared::DescriptorHashOutcome;

namespace {

DescriptorHashRead digest(std::string hex) {
    DescriptorHashRead read;
    read.status = BoundedStatus::Completed;
    read.outcome = DescriptorHashOutcome::ok;
    read.hex = std::move(hex);
    return read;
}

DescriptorHashRead refused(DescriptorHashOutcome outcome) {
    DescriptorHashRead read;
    read.status = BoundedStatus::Completed;
    read.outcome = outcome;
    return read;
}

DescriptorHashRead unanswered(BoundedStatus status) {
    DescriptorHashRead read;
    read.status = status;
    return read;
}

/// What a call was asked.
struct Asked {
    std::uint64_t max_bytes{0};
    std::chrono::milliseconds deadline{0};
};

} // namespace

TEST_CASE("open_files hash: a digest passes through and costs nothing", "[processes][agent]") {
    yuzu::shared::HelperBudget budget{2};
    std::vector<Asked> asked;
    const auto hash = pr::hash_descriptor_within(budget, 120000ms, [&](std::uint64_t bytes,
                                                                          std::chrono::milliseconds d) {
        asked.push_back({bytes, d});
        return digest(std::string(64, 'a'));
    });
    CHECK(hash.field == std::string(64, 'a'));
    CHECK_FALSE(hash.budget_cut);
    REQUIRE(asked.size() == 1);
    CHECK(budget.stuck() == 0);
}

TEST_CASE("open_files hash: the deadline is the core's rule for the limit, never more than the time left",
          "[processes][agent]") {
    for (const auto left : {2001ms, 3000ms, 30000ms, 120000ms, 130000ms, 600000ms}) {
        yuzu::shared::HelperBudget budget{2};
        std::vector<Asked> asked;
        (void)pr::hash_descriptor_within(budget, left, [&](std::uint64_t bytes, std::chrono::milliseconds d) {
            asked.push_back({bytes, d});
            return digest(std::string(64, 'b'));
        });
        INFO(left.count());
        REQUIRE(asked.size() == 1);
        CHECK(asked[0].max_bytes == yuzu::agent::descriptor_hash_bytes_within(left));
        CHECK(asked[0].deadline == yuzu::agent::descriptor_hash_deadline(asked[0].max_bytes));
        CHECK(asked[0].deadline <= left);
        CHECK(asked[0].max_bytes <= yuzu::agent::kDescriptorHashByteCeiling);
    }
    // A fresh 120 s action: 472 MiB.
    yuzu::shared::HelperBudget budget{2};
    std::uint64_t limit = 0;
    (void)pr::hash_descriptor_within(budget, 120000ms, [&](std::uint64_t bytes, std::chrono::milliseconds) {
        limit = bytes;
        return digest(std::string(64, 'c'));
    });
    CHECK(limit == std::uint64_t{472} * 1024 * 1024);
}

TEST_CASE("open_files hash: at or under the base deadline nothing starts", "[processes][agent]") {
    for (const auto left : {-5ms, 0ms, 1ms, 1999ms, 2000ms}) {
        yuzu::shared::HelperBudget budget{2};
        bool called = false;
        const auto hash = pr::hash_descriptor_within(budget, left, [&](std::uint64_t, std::chrono::milliseconds) {
            called = true;
            return digest(std::string(64, 'd'));
        });
        INFO(left.count());
        CHECK_FALSE(called);
        CHECK(hash.field == "hash_unavailable:skipped");
        CHECK(hash.budget_cut);
        CHECK(budget.stuck() == 0);
    }
}

TEST_CASE("open_files hash: the third call is never made after two that did not complete",
          "[processes][agent]") {
    yuzu::shared::HelperBudget budget{2};
    int calls = 0;
    const auto call = [&](std::uint64_t, std::chrono::milliseconds) {
        ++calls;
        return unanswered(BoundedStatus::TimedOut);
    };
    CHECK(pr::hash_descriptor_within(budget, 120000ms, call).field == "hash_unavailable:deadline_exceeded");
    CHECK(pr::hash_descriptor_within(budget, 120000ms, call).field == "hash_unavailable:deadline_exceeded");
    CHECK(calls == 2);
    const auto third = pr::hash_descriptor_within(budget, 120000ms, call);
    CHECK(calls == 2);
    CHECK(third.field == "hash_unavailable:skipped");
    CHECK(third.budget_cut);
}

TEST_CASE("open_files hash: a call that was refused or abandoned carries its bounded cause",
          "[processes][agent]") {
    struct Case {
        BoundedStatus status;
        const char* field;
    };
    for (const Case c : {Case{BoundedStatus::Busy, "hash_unavailable:call_in_progress"},
                         Case{BoundedStatus::Abandoned, "hash_unavailable:abandoned_call_pending"},
                         Case{BoundedStatus::Rejected, "hash_unavailable:deadline_exceeded"}}) {
        yuzu::shared::HelperBudget budget{2};
        const auto hash = pr::hash_descriptor_within(budget, 120000ms, [&](std::uint64_t, std::chrono::milliseconds) {
            return unanswered(c.status);
        });
        CHECK(hash.field == c.field);
        CHECK_FALSE(hash.budget_cut);
        CHECK(budget.stuck() == 1);
    }
}

TEST_CASE("open_files hash: a refusal that completed costs the cap nothing", "[processes][agent]") {
    yuzu::shared::HelperBudget budget{2};
    for (int i = 0; i < 5; ++i) {
        const auto hash = pr::hash_descriptor_within(budget, 120000ms, [](std::uint64_t, std::chrono::milliseconds) {
            return refused(DescriptorHashOutcome::permission_denied);
        });
        CHECK(hash.field == "hash_unavailable:permission_denied");
        CHECK_FALSE(hash.budget_cut);
    }
    CHECK(budget.stuck() == 0);
}

TEST_CASE("open_files hash: too_large under a limit the time left set is a budget cut, not under the ceiling's",
          "[processes][agent]") {
    yuzu::shared::HelperBudget budget{2};
    const auto too_large = [](std::uint64_t, std::chrono::milliseconds) {
        return refused(DescriptorHashOutcome::too_large);
    };
    const auto reduced = pr::hash_descriptor_within(budget, 30000ms, too_large);
    CHECK(reduced.field == "hash_unavailable:too_large");
    CHECK(reduced.budget_cut);
    // With the time for the ceiling, a file over it is simply too large.
    const auto whole = pr::hash_descriptor_within(budget, 130000ms, too_large);
    CHECK(whole.field == "hash_unavailable:too_large");
    CHECK_FALSE(whole.budget_cut);
}
