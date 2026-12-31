/**
 * test_mapped_files.cpp -- the account of one process's mapped files (agents/shared/mapped_files.hpp):
 * what counts as one file, and the caps.
 */

#include <catch2/catch_test_macros.hpp>

#include <mapped_files.hpp>

#include <string>
#include <vector>

namespace sh = yuzu::shared;
using enum sh::ProcessOutcome;

namespace {

sh::MappedFile file(std::string path, std::uint64_t ino, std::uint64_t dev = 1) {
    return {.path = std::move(path), .dev = dev, .ino = ino, .link = sh::LinkState::linked};
}

} // namespace

// The numbers of one listing: a change to one is a change to ADR-3008 D6 and ADR-3012 D6.
static_assert(sh::kMaxMappedFilesPerProcess == 4096);
static_assert(sh::kMapsReadCap == std::size_t{16} * 1024 * 1024);
static_assert(sh::kMaxRegionSteps == 1048576);

TEST_CASE("mapped account: one file is one device, id and name", "[mapped_files][agent]") {
    sh::DescriptorBudget budget;
    sh::MappedAccount account{budget};
    std::vector<sh::OpenDescriptor> rows;
    CHECK(account.add(file("/lib/a.so", 10), rows) == complete);
    CHECK(account.add(file("/lib/a.so", 10), rows) == complete); // the same file again
    CHECK(rows.size() == 1);
    CHECK(account.add(file("/lib/a.so", 11), rows) == complete);
    CHECK(account.add(file("/lib/a.so", 10, 2), rows) == complete);
    CHECK(account.add(file("/lib/b.so", 10), rows) == complete);
    REQUIRE(rows.size() == 4);
    CHECK(account.size() == 4);
    CHECK(rows[0].kind == sh::DescriptorKind::mapped);
    CHECK(rows[0].object_id == 10);
    CHECK(rows[0].object_dev == 1);
    CHECK(rows[0].link_state == sh::LinkState::linked);
    CHECK(budget.rows_left == sh::kMaxDescriptorRows - 4);
}

TEST_CASE("mapped account: a duplicate and a refused candidate leave its size unchanged",
          "[mapped_files][agent]") {
    sh::DescriptorBudget budget;
    budget.per_process = 2;
    sh::MappedAccount account{budget};
    std::vector<sh::OpenDescriptor> rows;
    REQUIRE(account.add(file("/a", 1), rows) == complete);
    REQUIRE(account.add(file("/b", 2), rows) == complete);
    const auto left = budget.name_bytes_left;
    CHECK(account.add(file("/a", 1), rows) == complete);
    CHECK(account.add(file("/c", 3), rows) == partial_descriptor_cap);
    CHECK(account.size() == 2);
    CHECK(rows.size() == 2);
    CHECK(budget.name_bytes_left == left);
}

TEST_CASE("mapped account: one process holds 4,096 distinct files and no more",
          "[mapped_files][agent]") {
    sh::DescriptorBudget budget;
    sh::MappedAccount account{budget};
    std::vector<sh::OpenDescriptor> rows;
    for (std::uint64_t ino = 1; ino <= sh::kMaxMappedFilesPerProcess; ++ino)
        REQUIRE(account.add(file("/a", ino), rows) == complete);
    CHECK(account.add(file("/a", sh::kMaxMappedFilesPerProcess + 1), rows) ==
          partial_descriptor_cap);
    CHECK(rows.size() == sh::kMaxMappedFilesPerProcess);
}

TEST_CASE("mapped account: the list's row and name-byte caps answer list_cap",
          "[mapped_files][agent]") {
    std::vector<sh::OpenDescriptor> rows;
    sh::DescriptorBudget no_rows;
    no_rows.rows_left = 0;
    sh::MappedAccount first{no_rows};
    CHECK(first.add(file("/a", 1), rows) == partial_list_cap);
    sh::DescriptorBudget no_bytes;
    no_bytes.name_bytes_left = 1;
    sh::MappedAccount second{no_bytes};
    CHECK(second.add(file("/a", 1), rows) == partial_list_cap);
    CHECK(first.size() + second.size() == 0);
    CHECK(rows.empty());
}

TEST_CASE("mapped account: a cut name is noted, and give_back restores the budget",
          "[mapped_files][agent]") {
    sh::DescriptorBudget budget;
    sh::MappedAccount account{budget};
    std::vector<sh::OpenDescriptor> rows;
    REQUIRE(account.add(file("/a", 1), rows) == complete);
    CHECK_FALSE(account.name_cap());
    sh::MappedFile cut{.path = std::unexpected(sh::FieldCause::oversized), .dev = 1, .ino = 2};
    REQUIRE(account.add(cut, rows) == complete);
    CHECK(account.name_cap());
    account.give_back();
    CHECK(account.size() == 0);
    CHECK(budget.rows_left == sh::kMaxDescriptorRows);
    CHECK(budget.name_bytes_left == sh::kMaxDescriptorNameBytes);
}
