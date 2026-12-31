/**
 * test_mapped_files_macos.cpp -- one macOS process's mapped files over plain mirrors of the libproc
 * region answers (agents/shared/mapped_files_macos.hpp). Fixtures only, so it runs on every host.
 */

#include <catch2/catch_test_macros.hpp>

#include <mapped_files_macos.hpp>

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

using namespace yuzu::shared;

namespace {

constexpr std::uint32_t kPid = 4242;

MacRegion region(std::uint64_t address, std::string path, std::uint64_t ino = 9,
                 std::uint32_t protection = 5) {
    return {.address = address, .size = 0x1000, .protection = protection, .dev = 1, .ino = ino,
            .nlink = 1, .path = std::move(path)};
}

/// One process: the rusage answers in order (the last repeats) and the regions in address order.
/// Past the last one the answer is EINVAL, as libproc's is.
struct FakeProc {
    std::vector<MacLife> lives{{.start_abstime = 7}};
    std::vector<MacRegion> regions{region(0x1000, "/bin/a")};
    std::size_t life_calls{0};
    std::size_t region_calls{0};

    MacRegionSource source() {
        return {[this](std::uint32_t) { return lives[std::min(life_calls++, lives.size() - 1)]; },
                [this](std::uint32_t, std::uint64_t address) {
                    ++region_calls;
                    for (const auto& r : regions)
                        if (r.err != 0 || r.address >= address)
                            return r;
                    return MacRegion{.err = EINVAL};
                }};
    }
};

ProcessDescriptors run(FakeProc& fake, DescriptorBudget& budget, std::uint32_t pid = kPid) {
    return assemble_macos_mapped(pid, fake.source(), budget);
}

ProcessDescriptors run(FakeProc& fake) {
    DescriptorBudget budget;
    return run(fake, budget);
}

} // namespace

TEST_CASE("macOS mapped: a pid above INT_MAX is exited with no source call",
          "[mapped_files][agent]") {
    FakeProc fake;
    DescriptorBudget budget;
    const auto p = run(fake, budget, 0x80000000u);
    CHECK(p.outcome == ProcessOutcome::exited);
    CHECK(fake.life_calls + fake.region_calls == 0);
}

TEST_CASE("macOS mapped: an executable region of a vnode is a row, one per file",
          "[mapped_files][agent]") {
    FakeProc fake;
    fake.regions = {region(0x1000, "/bin/a"), region(0x2000, "/bin/a"),
                    region(0x3000, "/lib/data", 10, 1), region(0x4000, "/lib/anon", 0),
                    region(0x6000, "/lib/b", 12)};
    fake.regions.back().nlink = 0;
    fake.regions.back().dev = 0x80000001u;
    const auto p = run(fake);
    CHECK(p.outcome == ProcessOutcome::complete);
    CHECK(p.start_token == 7);
    REQUIRE(p.rows.size() == 2);
    CHECK(*p.rows[0].name == "/bin/a");
    CHECK(p.rows[0].kind == DescriptorKind::mapped);
    CHECK(p.rows[0].object_id == 9);
    CHECK(p.rows[1].link_state == LinkState::unlinked);
    CHECK(p.rows[1].object_dev == mac_device_identity(0x80000001u)); // sign-widened, as fstat
}

TEST_CASE("macOS mapped: an executable vnode region with no path is unlisted, and the walk goes on",
          "[mapped_files][agent]") {
    FakeProc fake;
    fake.regions = {region(0x1000, "/bin/a"), region(0x2000, "", 11), region(0x3000, "/lib/b", 12)};
    const auto p = run(fake);
    CHECK(p.outcome == ProcessOutcome::partial_enumeration_error);
    CHECK(p.unlisted == 1);
    CHECK(p.error == EIO);
    REQUIRE(p.rows.size() == 2);
    CHECK(*p.rows[0].name == "/bin/a");
    CHECK(*p.rows[1].name == "/lib/b");
}

TEST_CASE("macOS mapped: a path that fills its buffer is a cut name", "[mapped_files][agent]") {
    FakeProc fake;
    fake.regions[0].path_full = true;
    const auto p = run(fake);
    CHECK(p.outcome == ProcessOutcome::partial_name_cap);
    REQUIRE(p.rows.size() == 1);
    CHECK_FALSE(p.rows[0].name.has_value());
}

TEST_CASE("macOS mapped: a refusal gives no rows, another error keeps them as partial",
          "[mapped_files][agent]") {
    FakeProc refused;
    refused.regions = {MacRegion{.err = EPERM}};
    CHECK(run(refused).outcome == ProcessOutcome::refused);
    CHECK(run(refused).refused == 1);

    // The second query fails: the first row stays, and the process is partial.
    FakeProc broken;
    broken.regions = {region(0x1000, "/bin/a")};
    auto source = broken.source();
    int calls = 0;
    source.region = [&](std::uint32_t, std::uint64_t) {
        return ++calls == 1 ? region(0x1000, "/bin/a") : MacRegion{.err = EIO};
    };
    DescriptorBudget budget;
    const auto p = assemble_macos_mapped(kPid, source, budget);
    CHECK(p.outcome == ProcessOutcome::partial_enumeration_error);
    CHECK(p.unlisted == 1);
    CHECK(p.rows.size() == 1);
}

TEST_CASE("macOS mapped: a step that does not advance is an enumeration error",
          "[mapped_files][agent]") {
    for (const std::uint64_t size : {std::uint64_t{0}, ~std::uint64_t{0} - 0x500}) {
        FakeProc fake;
        fake.regions[0].size = size; // zero, and a sum that wraps below the queried address
        const auto p = run(fake);
        CHECK(p.outcome == ProcessOutcome::partial_enumeration_error);
        CHECK(p.unlisted == 1);
        CHECK(fake.region_calls == 1);
    }
}

TEST_CASE("macOS mapped: the step cap ends the walk", "[mapped_files][agent]") {
    DescriptorBudget budget;
    std::size_t calls = 0;
    const MacRegionSource endless{
        [](std::uint32_t) { return MacLife{.start_abstime = 7}; },
        [&calls](std::uint32_t, std::uint64_t address) {
            ++calls;
            return MacRegion{.address = address, .size = 1};
        }};
    CHECK(assemble_macos_mapped(kPid, endless, budget).outcome ==
          ProcessOutcome::partial_descriptor_cap);
    CHECK(calls == kMaxRegionSteps);
}

TEST_CASE("macOS mapped: the time budget is asked every 64 steps and stops the list",
          "[mapped_files][agent]") {
    FakeProc fake;
    fake.regions.clear();
    for (std::uint64_t i = 1; i <= 100; ++i)
        fake.regions.push_back(region(i * 0x1000, "/lib/" + std::to_string(i), i));
    DescriptorBudget budget;
    int asked = 0;
    budget.out_of_time = [&asked] { return ++asked > 1; };
    const auto p = run(fake, budget);
    CHECK(p.outcome == ProcessOutcome::partial_time_budget);
    CHECK(p.rows.size() == 64);
    CHECK(budget.stopped == ListOutcome::cut_time_budget);
}

TEST_CASE("macOS mapped: a changed start or an exit stamp returns no rows",
          "[mapped_files][agent]") {
    for (const MacLife last : {MacLife{.start_abstime = 8},
                               MacLife{.start_abstime = 7, .exit_abstime = 1},
                               MacLife{.start_abstime = 7, .image_uuid = {1}}}) { // an exec
        FakeProc fake;
        fake.lives = {{.start_abstime = 7}, last};
        DescriptorBudget budget;
        const auto p = run(fake, budget);
        CHECK(p.outcome == ProcessOutcome::changed_during_read);
        CHECK(p.rows.empty());
        CHECK(budget.rows_left == kMaxDescriptorRows);
    }
    FakeProc same_image;
    same_image.lives = {{.start_abstime = 7, .image_uuid = {2}}};
    const auto kept = run(same_image);
    CHECK(kept.outcome == ProcessOutcome::complete);
    CHECK(kept.rows.size() == 1);
    FakeProc zombie;
    zombie.lives = {{.start_abstime = 7, .exit_abstime = 1}};
    CHECK(run(zombie).outcome == ProcessOutcome::exited);
    CHECK(zombie.region_calls == 0);
    FakeProc gone;
    gone.lives = {{.err = ESRCH}};
    CHECK(run(gone).outcome == ProcessOutcome::exited);
}
