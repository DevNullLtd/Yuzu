/**
 * test_mapped_files_linux.cpp -- the Linux side of the mapped-file read: one /proc/<pid>/maps line,
 * and one process assembled over an injected source. Fixture strings only, so it runs on every host.
 */

#include <catch2/catch_test_macros.hpp>

#include <mapped_files_linux.hpp>
#include <open_descriptors.hpp>

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

using namespace yuzu::shared;

namespace {

constexpr std::uint32_t kPid = 4242;

std::string stat_line(std::uint64_t start = 987654, char state = 'S', int threads = 1) {
    return "4242 (bash) " + std::string(1, state) +
           " 4200 4242 4100 34816 4242 4194304 100 0 0 0 250 50 0 0 20 0 " + std::to_string(threads) +
           " 0 " + std::to_string(start) + " 12345678 100 18446744073709551615 1 1\n";
}

/// A stat line that also holds fields 26 to 28, where the image is loaded.
std::string image_stat(std::string_view mark) {
    return "4242 (a) b) S 4200 4242 4100 34816 4242 4194304 100 0 0 0 250 50 0 0 20 0 1 0 987654 "
           "12345678 100 18446744073709551615 " +
           std::string{mark} + " 0 0\n";
}

RawRead ok(std::string data) { return {RawRead::Err::none, 0, std::move(data)}; }
RawRead io_error(int err) { return {RawRead::Err::io, err, {}}; }

std::string line(std::string_view path, std::uint64_t inode = 77, std::string_view perms = "r-xp") {
    return "00400000-0040b000 " + std::string{perms} + " 00000000 fd:01 " + std::to_string(inode) +
           (path.empty() ? std::string{} : "                    " + std::string{path}) + "\n";
}

/// One process: the stat answers in order (the last repeats) and the maps answer.
struct FakeProc {
    std::vector<RawRead> stats{ok(stat_line())};
    RawRead maps = ok(line("/usr/bin/bash"));
    std::size_t stat_calls{0};

    LinuxMapsSource source() {
        return {[this](const char* name, std::size_t cap) {
            if (std::string_view{name} == "maps") {
                CHECK(cap == kMapsReadCap);
                return maps;
            }
            REQUIRE(std::string_view{name} == "stat");
            return stats[std::min(stat_calls++, stats.size() - 1)];
        }};
    }
};

ProcessDescriptors run(FakeProc& fake, DescriptorBudget& budget) {
    return assemble_linux_mapped(kPid, fake.source(), budget);
}

ProcessDescriptors run(FakeProc& fake) {
    DescriptorBudget budget;
    return run(fake, budget);
}

} // namespace

TEST_CASE("maps line: an executable line with an inode and a path is a mapped file",
          "[mapped_files][agent]") {
    const auto parsed = parse_maps_line(
        "7f00-7f10 r-xp 00001000 08:02 1234      /opt/a dir/lib x.so");
    REQUIRE(parsed);
    REQUIRE(*parsed);
    CHECK(*(*parsed)->path == "/opt/a dir/lib x.so");
    CHECK((*parsed)->ino == 1234);
    CHECK((*parsed)->dev == 0x802);
    CHECK((*parsed)->link == LinkState::linked);
    // Not executable, inode 0, no path, and the kernel's own names give no row.
    for (const char* none : {"7f00-7f10 r--p 00000000 08:02 1234 /lib/x.so",
                             "7f00-7f10 r-xp 00000000 08:02 0 /lib/x.so",
                             "7f00-7f10 r-xp 00000000 00:00 0 ",
                             "7f00-7f10 rwxp 00000000 00:00 0",
                             "7f00-7f10 r-xp 00000000 00:00 0                  [vdso]",
                             "7f00-7f10 r-xp 00000000 00:00 5                  [heap]"}) {
        INFO(none);
        const auto skipped = parse_maps_line(none);
        REQUIRE(skipped);
        CHECK_FALSE(*skipped);
    }
}

TEST_CASE("maps line: the device is the st_dev encoding of major:minor", "[mapped_files][agent]") {
    static_assert(linux_st_dev(0xfd, 1) == 0xfd01);
    static_assert(linux_st_dev(0x103, 5) == 0x10305);
    static_assert(linux_st_dev(8, 0x100) == 0x100800);
    static_assert(linux_st_dev(0x1000, 0) == 0x0000100000000000ULL);
}

TEST_CASE("maps line: an escaped newline is a newline, and a deleted file stays in the text",
          "[mapped_files][agent]") {
    const auto parsed =
        parse_maps_line("7f00-7f10 r-xp 00000000 08:02 9 /tmp/a\\012b.so (deleted)");
    REQUIRE(parsed);
    REQUIRE(*parsed);
    CHECK(*(*parsed)->path == "/tmp/a\nb.so (deleted)");
    CHECK((*parsed)->link == LinkState::unlinked);
}

TEST_CASE("maps line: anything that is not a maps line is an error", "[mapped_files][agent]") {
    for (const char* bad : {"", "garbage", "7f00-7f10 r-xp 00000000 08:02",
                            "7f00 r-xp 00000000 08:02 9 /a", "7f00-7f10 r-x 00000000 08:02 9 /a",
                            "7f00-7f10 r-xp zz 08:02 9 /a", "7f00-7f10 r-xp 00000000 0802 9 /a",
                            "7f00-7f10 r-xp 00000000 08:02 x /a",
                            "7f00-7f10 r-xp 00000000 100000000:02 9 /a", // a major over 32 bits
                            "7f00-7f10 r-xp 00000000 08:100000000 9 /a"}) {
        INFO(bad);
        CHECK_FALSE(parse_maps_line(bad));
    }
}

TEST_CASE("linux mapped: the rows of one process, one per file", "[mapped_files][agent]") {
    FakeProc fake;
    fake.maps = ok(line("/usr/bin/bash") + line("/usr/bin/bash") + line("/lib/a.so", 78) +
                   line("/lib/data", 79, "rw-p") + line("", 0) + line("[heap]", 0));
    const auto p = run(fake);
    CHECK(p.outcome == ProcessOutcome::complete);
    CHECK(p.start_token == 987654);
    REQUIRE(p.rows.size() == 2);
    CHECK(p.rows[0].kind == DescriptorKind::mapped);
    CHECK(*p.rows[1].name == "/lib/a.so");
    // A kernel thread has an empty maps file: complete, with no row.
    FakeProc kernel;
    kernel.maps = ok("");
    const auto empty = run(kernel);
    CHECK(empty.outcome == ProcessOutcome::complete);
    CHECK(empty.rows.empty());
}

TEST_CASE("linux mapped: a process that cannot be read ends with its cause",
          "[mapped_files][agent]") {
    FakeProc refused;
    refused.maps = io_error(EACCES);
    CHECK(run(refused).outcome == ProcessOutcome::refused);
    CHECK(run(refused).refused == 1);

    FakeProc gone;
    gone.stats = {io_error(ENOENT)};
    CHECK(run(gone).outcome == ProcessOutcome::exited);

    FakeProc recycled;
    recycled.stats = {ok(stat_line()), ok(stat_line(1))};
    DescriptorBudget budget;
    const auto changed = run(recycled, budget);
    CHECK(changed.outcome == ProcessOutcome::changed_during_read);
    CHECK(changed.rows.empty());
    CHECK(budget.rows_left == kMaxDescriptorRows); // the budget is given back

    FakeProc mid_read;
    mid_read.maps = io_error(ESRCH);
    CHECK(run(mid_read).outcome == ProcessOutcome::changed_during_read);

    FakeProc exiting;
    exiting.stats = {ok(stat_line(987654, 'Z'))};
    CHECK(run(exiting).outcome == ProcessOutcome::exited);
}

TEST_CASE("linux stat: the image mark is fields 26 to 28 after the last parenthesis",
          "[mapped_files][agent]") {
    CHECK(parse_stat_image_mark(image_stat("4194304 5242880 140000")) == "4194304 5242880 140000 ");
    CHECK_FALSE(parse_stat_image_mark(stat_line())); // ends at field 27
    CHECK_FALSE(parse_stat_image_mark("4242 bash S"));
}

TEST_CASE("linux mapped: an exec during the walk gives no rows", "[mapped_files][agent]") {
    FakeProc exec;
    exec.stats = {ok(image_stat("4194304 5242880 140000")), ok(image_stat("8388608 9437184 140000"))};
    DescriptorBudget budget;
    const auto changed = run(exec, budget);
    CHECK(changed.outcome == ProcessOutcome::changed_during_read);
    CHECK(changed.rows.empty());
    CHECK(budget.rows_left == kMaxDescriptorRows);

    FakeProc shorter; // one read holds the fields and the other does not
    shorter.stats = {ok(image_stat("4194304 5242880 140000")), ok(stat_line())};
    CHECK(run(shorter).outcome == ProcessOutcome::changed_during_read);

    FakeProc same;
    same.stats = {ok(image_stat("4194304 5242880 140000"))};
    const auto kept = run(same);
    CHECK(kept.outcome == ProcessOutcome::complete);
    CHECK(kept.rows.size() == 1);
}

TEST_CASE("linux mapped: a leader that left while other threads run reads leader_exited",
          "[mapped_files][agent]") {
    FakeProc opening;
    opening.stats = {ok(stat_line(987654, 'Z', 3))};
    CHECK(run(opening).outcome == ProcessOutcome::leader_exited);

    FakeProc closing;
    closing.stats = {ok(stat_line()), ok(stat_line(987654, 'Z', 3))};
    DescriptorBudget budget;
    const auto p = run(closing, budget);
    CHECK(p.outcome == ProcessOutcome::leader_exited);
    CHECK(p.rows.empty());
    CHECK(budget.rows_left == kMaxDescriptorRows);
}

TEST_CASE("linux mapped: an oversized file and a malformed or cut line are partial",
          "[mapped_files][agent]") {
    FakeProc oversized;
    oversized.maps = {RawRead::Err::oversized, 0, {}};
    const auto big = run(oversized);
    CHECK(big.outcome == ProcessOutcome::partial_descriptor_cap);
    CHECK(big.rows.empty());

    FakeProc malformed;
    malformed.maps = ok("nonsense\n" + line("/a"));
    const auto bad = run(malformed);
    CHECK(bad.outcome == ProcessOutcome::partial_enumeration_error);
    CHECK(bad.unlisted == 1);
    CHECK(bad.rows.size() == 1);

    FakeProc cut;
    cut.maps = ok(line("/a") + "00400000-0040b000 r-xp 00000000 fd:01 9 /cut");
    const auto last = run(cut);
    CHECK(last.outcome == ProcessOutcome::partial_enumeration_error);
    CHECK(last.unlisted == 1);
    CHECK(last.rows.size() == 1);
}

TEST_CASE("linux mapped: a name at the cap is oversized", "[mapped_files][agent]") {
    FakeProc fake;
    fake.maps = ok(line("/" + std::string(kDescriptorNameCap, 'a')));
    const auto p = run(fake);
    CHECK(p.outcome == ProcessOutcome::partial_name_cap);
    REQUIRE(p.rows.size() == 1);
    CHECK_FALSE(p.rows[0].name.has_value());
}

TEST_CASE("linux mapped: the process cap, the list cap and the time budget stop the walk",
          "[mapped_files][agent]") {
    std::string many;
    for (std::uint64_t i = 1; i <= 100; ++i)
        many += line("/lib/" + std::to_string(i), i);

    FakeProc fake;
    fake.maps = ok(many);
    DescriptorBudget per_process;
    per_process.per_process = 3;
    const auto capped = run(fake, per_process);
    CHECK(capped.outcome == ProcessOutcome::partial_descriptor_cap);
    CHECK(capped.rows.size() == 3);

    DescriptorBudget list;
    list.rows_left = 2;
    const auto full = run(fake, list);
    CHECK(full.outcome == ProcessOutcome::partial_list_cap);
    CHECK(full.rows.size() == 2);
    CHECK(list.stopped == ListOutcome::cut_list_cap);

    DescriptorBudget late;
    late.out_of_time = [] { return true; };
    const auto timed = run(fake, late);
    CHECK(timed.outcome == ProcessOutcome::partial_time_budget);
    CHECK(timed.rows.size() == 64); // asked every 64 lines
    CHECK(late.stopped == ListOutcome::cut_time_budget);
}

TEST_CASE("linux mapped: two processes share one deadline, and a named pid holds only its rows",
          "[mapped_files][agent]") {
    FakeProc fake;
    int asked = 0;
    DescriptorBudget budget;
    budget.out_of_time = [&asked] { return ++asked > 1; };
    PidEnumeration pids;
    pids.pids = {10, 11, 12};
    const auto list = assemble_descriptor_list(
        pids, {}, budget, [&](std::uint32_t pid, DescriptorBudget& left, EndpointJoin&) {
            return assemble_linux_mapped(pid, fake.source(), left);
        });
    CHECK(list.outcome == ListOutcome::cut_time_budget);
    CHECK(list.processes.size() == 1);
    CHECK(list.not_read == 2);

    pids.pids = {11};
    const auto one = assemble_descriptor_list(
        pids, {}, {}, [&](std::uint32_t pid, DescriptorBudget& left, EndpointJoin&) {
            return assemble_linux_mapped(pid, fake.source(), left);
        });
    REQUIRE(one.processes.size() == 1);
    CHECK(one.processes[0].pid == 11);
    CHECK(one.processes[0].rows.size() == 1);
}
