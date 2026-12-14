/**
 * test_imprint_budget.cpp -- the pure budget decisions of the Imprint plugin (ADR-3019 D8):
 * page ceilings, the admission target, the free-disk floor, the smallest workable budget and the
 * choice of which evicted siblings to coalesce. No SQLite and no filesystem.
 */
#include <catch2/catch_test_macros.hpp>

#include "imprint_budget.hpp"

#include <limits>
#include <string>
#include <vector>

using namespace yuzu::imprint;

namespace {

constexpr int64_t kPage = 4096;

StorageBytes bytes_of(int64_t pages, int64_t free_pages = 0, int64_t wal = 0) {
    StorageBytes b;
    b.page_count = pages;
    b.freelist_count = free_pages;
    b.page_size = kPage;
    b.wal_bytes = wal;
    b.ok = true;
    return b;
}

BudgetInputs inputs_for(int64_t budget, const StorageBytes& bytes, int64_t free_disk = 100 * kGiB) {
    BudgetInputs in;
    in.budget_bytes = budget;
    in.bytes = bytes;
    in.free_disk_bytes = free_disk;
    return in;
}

} // namespace

TEST_CASE("imprint budget: the largest budget an operator can state derives a ceiling and a target",
          "[imprint][budget]") {
    // ADR-3019 D8 item 2: "any size". The top of the range must not wrap to a small ceiling.
    constexpr int64_t kMax = std::numeric_limits<int64_t>::max();
    const int64_t ceiling = hard_ceiling_pages(kMax, kPage);
    CHECK(ceiling == (kMax - kWalAllowanceBytes) / kPage);
    CHECK(ceiling > hard_ceiling_pages(kDefaultBudgetBytes, kPage));
    CHECK(admission_target_pages(kMax, kPage) == ceiling - kMaintenanceHeadroomBytes / kPage);

    // A store of the default's size is nowhere near it: active, never capped or pending.
    BudgetInputs in;
    in.budget_bytes = kMax;
    in.free_disk_bytes = 100 * kGiB;
    in.bytes.page_count = 1000;
    in.bytes.page_size = kPage;
    in.bytes.ok = true;
    CHECK(indexing_state(in) == IndexingState::active);
}

TEST_CASE("imprint budget: ceiling and admission target come from the budget less the log and "
          "the headroom",
          "[imprint][budget]") {
    // 4 GiB less the 16 MiB log allowance, in whole pages.
    CHECK(hard_ceiling_pages(kDefaultBudgetBytes, kPage) ==
          (kDefaultBudgetBytes - kWalAllowanceBytes) / kPage);
    // The headroom (32 MiB = 8192 pages of 4 KiB) sits below the ceiling.
    CHECK(admission_target_pages(kDefaultBudgetBytes, kPage) ==
          hard_ceiling_pages(kDefaultBudgetBytes, kPage) - kMaintenanceHeadroomBytes / kPage);

    // A budget that is not a multiple of the page size rounds the ceiling down, never up.
    const int64_t odd_budget = 100 * kMiB + 123;
    const int64_t odd_ceiling = hard_ceiling_pages(odd_budget, kPage);
    CHECK(odd_ceiling * kPage <= odd_budget - kWalAllowanceBytes);
    CHECK((odd_ceiling + 1) * kPage > odd_budget - kWalAllowanceBytes);

    // The headroom is rounded UP to whole pages, so a page size that does not divide it still
    // keeps at least the stated headroom free.
    const int64_t odd_page = 3000;
    const int64_t gap = hard_ceiling_pages(kDefaultBudgetBytes, odd_page) -
                        admission_target_pages(kDefaultBudgetBytes, odd_page);
    CHECK(gap * odd_page >= kMaintenanceHeadroomBytes);

    // Nothing to derive from a budget that does not cover the log, or an unreadable page size.
    CHECK(hard_ceiling_pages(kWalAllowanceBytes, kPage) == 0);
    CHECK(admission_target_pages(kWalAllowanceBytes, kPage) == 0);
    CHECK(hard_ceiling_pages(kDefaultBudgetBytes, 0) == 0);
}

TEST_CASE("imprint budget: indexing is admitted only below the admission target",
          "[imprint][budget]") {
    const int64_t budget = 128 * kMiB;
    const int64_t target = admission_target_pages(budget, kPage);
    CHECK(indexing_state(inputs_for(budget, bytes_of(target - 1))) == IndexingState::active);
    CHECK(indexing_state(inputs_for(budget, bytes_of(target))) == IndexingState::capped);
    // Free pages are reusable: a file at the ceiling that is mostly free pages still admits.
    CHECK(indexing_state(inputs_for(budget, bytes_of(hard_ceiling_pages(budget, kPage), 16384))) ==
          IndexingState::active);
    // The log is not part of the page count, so it never moves the admission target, and a log inside
    // its allowance can never trip the budget: 16 MiB of log under a file at the target is within it.
    CHECK(indexing_state(inputs_for(budget, bytes_of(target - 1, 0, kWalAllowanceBytes))) ==
          IndexingState::active);
}

TEST_CASE("imprint budget: file and log together over the budget never read active",
          "[imprint][budget]") {
    // ADR-3019 D8 item 2: the budget covers the database, its log and its temporary space. A log
    // that has outgrown its allowance (a checkpoint held back) pushes the store over it, and no
    // eviction can shrink a log, so admission stops and the state reads capped.
    const int64_t budget = 128 * kMiB;
    const int64_t target = admission_target_pages(budget, kPage);
    CHECK(indexing_state(inputs_for(budget, bytes_of(target - 1, 0, 50 * kMiB))) ==
          IndexingState::capped);
    // The boundary: file plus log equal to the budget is within it, one byte over is not.
    const auto at_budget = bytes_of(target - 1, 0, budget - (target - 1) * kPage);
    REQUIRE(at_budget.physical_bytes() == budget);
    CHECK(indexing_state(inputs_for(budget, at_budget)) == IndexingState::active);
    auto over = at_budget;
    over.wal_bytes += 1;
    CHECK(indexing_state(inputs_for(budget, over)) == IndexingState::capped);
    // The reduction and the switch still outrank it.
    auto off = inputs_for(budget, over);
    off.enabled = false;
    CHECK(indexing_state(off) == IndexingState::off);
}

TEST_CASE("imprint budget: the free-disk floor pauses admission and nothing else",
          "[imprint][budget]") {
    const int64_t budget = 128 * kMiB;
    const auto low = inputs_for(budget, bytes_of(10), kDefaultFreeDiskFloorBytes - 1);
    CHECK(indexing_state(low) == IndexingState::paused_low_disk);
    CHECK(indexing_state(inputs_for(budget, bytes_of(10), kDefaultFreeDiskFloorBytes)) ==
          IndexingState::active);

    // A probe that failed is read as under the floor, never as plenty.
    auto unknown = inputs_for(budget, bytes_of(10));
    unknown.free_disk_bytes.reset();
    CHECK(indexing_state(unknown) == IndexingState::paused_low_disk);

    // A cap and a pending reduction outrank the floor: they are what eviction and trim act on.
    CHECK(indexing_state(inputs_for(budget, bytes_of(admission_target_pages(budget, kPage)), 0)) ==
          IndexingState::capped);
    CHECK(indexing_state(inputs_for(budget, bytes_of(hard_ceiling_pages(budget, kPage) + 1), 0)) ==
          IndexingState::budget_reduction_pending);
}

TEST_CASE("imprint budget: the smallest workable budget is 64 MiB", "[imprint][budget]") {
    CHECK(indexing_state(inputs_for(kMinBudgetBytes - 1, bytes_of(1))) ==
          IndexingState::disabled_budget_too_small);
    CHECK(indexing_state(inputs_for(kMinBudgetBytes, bytes_of(1))) == IndexingState::active);
    CHECK(std::string{to_string(IndexingState::disabled_budget_too_small)} ==
          "disabled_budget_too_small");
}

TEST_CASE("imprint budget: off and a failed measurement are never read as active",
          "[imprint][budget]") {
    auto off = inputs_for(kDefaultBudgetBytes, bytes_of(1));
    off.enabled = false;
    CHECK(indexing_state(off) == IndexingState::off);

    auto failed = inputs_for(kDefaultBudgetBytes, StorageBytes{});
    CHECK_FALSE(failed.bytes.ok);
    CHECK(indexing_state(failed) == IndexingState::measurement_failed);
    CHECK_FALSE(reduction_pending(kDefaultBudgetBytes, failed.bytes));
}

TEST_CASE("imprint budget: a lowered budget is pending until the file complies",
          "[imprint][budget]") {
    const int64_t ceiling = hard_ceiling_pages(64 * kMiB, kPage);
    CHECK(reduction_pending(64 * kMiB, bytes_of(ceiling + 1)));
    CHECK_FALSE(reduction_pending(64 * kMiB, bytes_of(ceiling)));
}

TEST_CASE("imprint budget: coalescing picks the largest sibling group and never the volume root",
          "[imprint][budget]") {
    const std::vector<std::string> evicted = {
        "/vol/a/x", "/vol/a/y", "/vol/a/z", // three siblings under /vol/a
        "/vol/b/x", "/vol/b/y",             // two under /vol/b
        "/vol/c",                           // a depth-1 row: its parent is the root
    };
    CHECK(choose_coalesce_parent(evicted, "/vol") == "/vol/a");

    // A tie goes to the parent that sorts first, however the rows are ordered.
    const std::vector<std::string> tied = {"/vol/b/1", "/vol/b/2", "/vol/a/1", "/vol/a/2"};
    CHECK(choose_coalesce_parent(tied, "/vol") == "/vol/a");
    const std::vector<std::string> tied_reversed = {"/vol/a/2", "/vol/a/1", "/vol/b/2", "/vol/b/1"};
    CHECK(choose_coalesce_parent(tied_reversed, "/vol") == "/vol/a");

    // Only depth-1 rows: every parent is the root, so nothing may be replaced.
    CHECK_FALSE(choose_coalesce_parent({"/vol/a", "/vol/b", "/vol/c"}, "/vol").has_value());
    // The same on a root that carries a trailing separator, and on a Windows-shaped path (one spelling: '/').
    CHECK_FALSE(choose_coalesce_parent({"/vol/a", "/vol/b"}, "/vol/").has_value());
    CHECK_FALSE(choose_coalesce_parent({"/a", "/b"}, "/").has_value());
    CHECK(choose_coalesce_parent({"C:/u/a", "C:/u/b"}, "C:/") == "C:/u");
    CHECK_FALSE(choose_coalesce_parent({"C:/a", "C:/b"}, "C:/").has_value());
    // A row outside the volume is not a candidate.
    CHECK_FALSE(choose_coalesce_parent({"/other/a/x", "/other/a/y"}, "/vol").has_value());
    CHECK_FALSE(choose_coalesce_parent({}, "/vol").has_value());
}

TEST_CASE("imprint budget: a scope path is joined and split on '/' as plain bytes", "[imprint][budget]") {
    CHECK(join_scope("/vol/a", "d") == "/vol/a/d");
    CHECK(join_scope("/", "usr") == "/usr");
    CHECK(join_scope("C:/", "Users") == "C:/Users");
    CHECK(join_scope("C:/Users", "caf\xC3\xA9") == "C:/Users/caf\xC3\xA9");
    CHECK(names_below("/vol/a/x/y", "/vol/a") == std::vector<std::string>{"x", "y"});
    CHECK(names_below("/vol/a/x", "/vol/a/") == std::vector<std::string>{"x"});
    CHECK(names_below("/usr/lib", "/") == std::vector<std::string>{"usr", "lib"});
    CHECK(names_below("C:/u/caf\xC3\xA9", "C:/") == std::vector<std::string>{"u", "caf\xC3\xA9"});
    CHECK(names_below("/vol/a", "/vol/a").empty());
    CHECK(names_below("/vol/ab", "/vol/a").empty()); // a component boundary, not a prefix
    CHECK(names_below("/other/x", "/vol").empty());
    CHECK(names_below("/vol/a/x", "").empty());
}
