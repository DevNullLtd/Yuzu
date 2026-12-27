/**
 * test_open_descriptors_macos.cpp -- the macOS side of the open descriptor read: one process's
 * descriptors assembled over plain mirrors of the libproc answers, the two rusage samples that
 * decide whether rows are returned, and the endpoints taken from the socket answers. No libproc
 * type and no process, so it runs on every host; the fake lister honours the capacity it is given.
 */

#include <catch2/catch_test_macros.hpp>

#include <open_descriptors.hpp>

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <utility>
#include <vector>

using namespace yuzu::shared;

namespace {

constexpr std::uint32_t kPid = 777;
constexpr std::uint32_t kRegular = 0100644, kDirectory = 040755, kFifo = 010600, kChar = 020666;
constexpr std::uint64_t kStart = 5000;

MacLife alive(std::uint64_t start = kStart) { return {.err = 0, .start_abstime = start, .exit_abstime = 0}; }
MacLife unreaped(std::uint64_t start = kStart) { return {.err = 0, .start_abstime = start, .exit_abstime = 9999}; }
MacLife life_error(int err) { return {.err = err}; }

struct FakeMac {
    std::vector<MacLife> lives{alive(), alive()};
    std::vector<MacFdEntry> entries;
    int list_err{0};
    std::map<std::uint32_t, MacVnodeFd> vnodes;
    std::map<std::uint32_t, MacPipeFd> pipes;
    std::map<std::uint32_t, MacSocketFd> sockets;
    std::size_t rusage_calls{0}, list_calls{0}, capacity_seen{0};

    FakeMac& vnode(std::uint32_t fd, std::string path, std::uint32_t mode = kRegular,
                   std::uint64_t ino = 0, std::uint32_t nlink = 1) {
        entries.push_back({fd, kMacFdVnode});
        vnodes[fd] = {.mode = mode, .nlink = nlink, .ino = ino != 0 ? ino : 100 + fd, .dev = 21, .path = std::move(path)};
        return *this;
    }
    FakeMac& pipe(std::uint32_t fd, std::uint64_t handle) {
        entries.push_back({fd, kMacFdPipe});
        pipes[fd] = {.handle = handle};
        return *this;
    }
    FakeMac& tcp(std::uint32_t fd, std::uint64_t id, std::uint16_t port) {
        entries.push_back({fd, kMacFdSocket});
        sockets[fd] = {.id = id, .ip = true, .endpoint = {"tcp", "127.0.0.1", port, "0.0.0.0", 0, "LISTEN"}};
        return *this;
    }
    FakeMac& other(std::uint32_t fd, std::uint32_t type) {
        entries.push_back({fd, type});
        return *this;
    }

    MacFdSource source() {
        MacFdSource s;
        s.rusage = [this](std::uint32_t pid) {
            CHECK(pid == kPid);
            return lives[std::min(rusage_calls++, lives.size() - 1)];
        };
        s.list_fds = [this](std::uint32_t, std::size_t capacity) {
            ++list_calls;
            capacity_seen = capacity;
            MacFdListing out;
            out.err = list_err;
            out.entries.assign(entries.begin(), entries.begin() + static_cast<std::ptrdiff_t>(std::min(capacity, entries.size())));
            return out;
        };
        s.vnode = [this](std::uint32_t, std::uint32_t fd) { return vnodes.at(fd); };
        s.pipe = [this](std::uint32_t, std::uint32_t fd) { return pipes.at(fd); };
        s.socket = [this](std::uint32_t, std::uint32_t fd) { return sockets.at(fd); };
        return s;
    }
};

ProcessDescriptors run(FakeMac& fake, DescriptorBudget& budget, EndpointJoin& join) {
    return assemble_macos_descriptors(kPid, fake.source(), budget, join);
}

ProcessDescriptors run(FakeMac& fake) {
    DescriptorBudget budget;
    EndpointJoin join;
    return run(fake, budget, join);
}

std::vector<std::uint64_t> numbers(const ProcessDescriptors& p) {
    std::vector<std::uint64_t> out;
    for (const auto& row : p.rows)
        out.push_back(row.number);
    return out;
}

const OpenDescriptor& row_of(const ProcessDescriptors& p, std::uint64_t number) {
    const auto it = std::find_if(p.rows.begin(), p.rows.end(),
                                 [&](const auto& r) { return r.number == number; });
    REQUIRE(it != p.rows.end());
    return *it;
}

} // namespace

TEST_CASE("macos descriptors: a clean walk returns every row with its kind, name, id and link state",
          "[open_descriptors][agent]") {
    FakeMac fake;
    fake.vnode(3, "/etc/hosts", kRegular, 11)
        .vnode(4, "/tmp", kDirectory, 12)
        .vnode(5, "/dev/null", kChar, 13)
        .vnode(6, "/run/fifo", kFifo, 14)
        .vnode(7, "/tmp/gone", kRegular, 15, 0)
        .pipe(8, 0xABCDEF)
        .tcp(9, 900, 8080)
        .other(10, 5)    // kqueue
        .other(11, 3)    // pshm
        .other(12, 42);  // a type this reader has no name for
    const auto p = run(fake);
    CHECK(p.outcome == ProcessOutcome::complete);
    CHECK(p.start_token == kStart);
    CHECK(p.error == 0);
    CHECK(p.rows.size() == 10);
    CHECK(row_of(p, 3).kind == DescriptorKind::file);
    CHECK(*row_of(p, 3).name == "/etc/hosts");
    CHECK(row_of(p, 3).object_id == 11);
    CHECK(row_of(p, 3).object_dev == 21);
    CHECK(row_of(p, 3).link_state == LinkState::linked);
    CHECK(row_of(p, 4).kind == DescriptorKind::directory);
    CHECK(row_of(p, 5).kind == DescriptorKind::device);
    CHECK(row_of(p, 6).kind == DescriptorKind::pipe); // a named FIFO is a vnode
    CHECK(row_of(p, 7).link_state == LinkState::unlinked);
    // An anonymous pipe has no name: empty by proof, and its handle is its id.
    CHECK(row_of(p, 8).kind == DescriptorKind::pipe);
    REQUIRE(row_of(p, 8).name.has_value());
    CHECK(row_of(p, 8).name->empty());
    CHECK(row_of(p, 8).object_id == 0xABCDEF);
    // libproc gives a pipe and a socket no link count, so their link state is unknown (ADR-3012 D7).
    CHECK(row_of(p, 8).link_state == LinkState::unknown);
    CHECK(row_of(p, 9).kind == DescriptorKind::socket);
    CHECK(row_of(p, 9).object_id == 900);
    CHECK(row_of(p, 9).link_state == LinkState::unknown);
    // A socket has no name either: the name is the empty value, not an unread one.
    REQUIRE(row_of(p, 9).name.has_value());
    CHECK(row_of(p, 9).name->empty());
    // Every other type is `other` with a fixed label.
    CHECK(row_of(p, 10).kind == DescriptorKind::other);
    CHECK(*row_of(p, 10).name == "kqueue");
    CHECK(*row_of(p, 11).name == "pshm");
    CHECK(*row_of(p, 12).name == "other");
    CHECK(fake.capacity_seen == kMaxDescriptorsPerProcess + 1);
    CHECK(fake.rusage_calls == 2);
}

TEST_CASE("MAC-01a the first sample decides a process that is gone or refused", "[open_descriptors][agent]") {
    SECTION("ESRCH is exited") {
        FakeMac fake;
        fake.lives = {life_error(ESRCH)};
        const auto p = run(fake);
        CHECK(p.outcome == ProcessOutcome::exited);
        CHECK(p.error == ESRCH);
        CHECK(fake.list_calls == 0);
    }
    SECTION("EPERM is refused and counted") {
        FakeMac fake;
        fake.lives = {life_error(EPERM)};
        const auto p = run(fake);
        CHECK(p.outcome == ProcessOutcome::refused);
        CHECK(p.refused == 1);
        CHECK(p.error == EPERM);
    }
    SECTION("ENOENT is a failed read, never a gone process") {
        FakeMac fake;
        fake.lives = {life_error(ENOENT)};
        const auto p = run(fake);
        CHECK(p.outcome == ProcessOutcome::unreadable);
        CHECK(p.refused == 0);
    }
}

TEST_CASE("MAC-01b an exited process its parent has not reaped is exited, and no list is asked for",
          "[open_descriptors][agent]") {
    FakeMac fake;
    fake.vnode(3, "/a");
    fake.lives = {unreaped()};
    const auto p = run(fake);
    CHECK(p.outcome == ProcessOutcome::exited);
    CHECK(p.rows.empty());
    CHECK(p.start_token == kStart);
    CHECK(fake.list_calls == 0);
}

TEST_CASE("MAC-02 and MAC-04 a process that exits mid-walk returns no row; macOS has no leader state",
          "[open_descriptors][agent]") {
    SECTION("MAC-02a fdinfo ESRCH, closing sample ESRCH") {
        FakeMac fake;
        fake.vnode(3, "/a").vnode(4, "/b");
        fake.vnodes[4].err = ESRCH;
        fake.lives = {alive(), life_error(ESRCH)};
        const auto p = run(fake);
        CHECK(p.outcome == ProcessOutcome::changed_during_read);
        CHECK(p.rows.empty());
        CHECK(p.error == ESRCH);
    }
    SECTION("MAC-02b the walk completes and the closing sample carries an exit stamp") {
        FakeMac fake;
        fake.vnode(3, "/a").vnode(4, "/b");
        fake.lives = {alive(), unreaped()};
        const auto p = run(fake);
        CHECK(p.outcome == ProcessOutcome::changed_during_read);
        CHECK(p.rows.empty());
    }
    SECTION("MAC-02c fdinfo ESRCH, closing sample carries an exit stamp") {
        FakeMac fake;
        fake.vnode(3, "/a").vnode(4, "/b");
        fake.vnodes[3].err = ESRCH;
        fake.lives = {alive(), unreaped()};
        const auto p = run(fake);
        CHECK(p.outcome == ProcessOutcome::changed_during_read);
        CHECK(p.rows.empty());
    }
    SECTION("MAC-02d fdinfo ESRCH ends the walk even when both samples show a live process") {
        FakeMac fake;
        fake.vnode(3, "/a").vnode(4, "/b");
        fake.vnodes[4].err = ESRCH;
        const auto p = run(fake);
        CHECK(p.outcome == ProcessOutcome::changed_during_read);
        CHECK(p.rows.empty());
        CHECK(p.error == ESRCH);
    }
    SECTION("the list call itself answers ESRCH") {
        FakeMac fake;
        fake.list_err = ESRCH;
        const auto p = run(fake);
        CHECK(p.outcome == ProcessOutcome::changed_during_read);
        CHECK(p.error == ESRCH);
    }
    SECTION("the list call is refused") {
        FakeMac fake;
        fake.list_err = EPERM;
        const auto p = run(fake);
        CHECK(p.outcome == ProcessOutcome::refused);
        CHECK(p.refused == 1);
    }
}

TEST_CASE("MAC-03 an exec between the two samples keeps the start stamp: the rows are returned (ADR-3012 D4)",
          "[open_descriptors][agent]") {
    FakeMac fake;
    fake.vnode(3, "/before-exec").vnode(4, "/after-exec");
    fake.lives = {alive(555), alive(555)}; // an exec changes neither the stamp nor the exit stamp
    const auto p = run(fake);
    CHECK(p.outcome == ProcessOutcome::complete);
    CHECK(p.rows.size() == 2);
    CHECK(p.start_token == 555);
}

TEST_CASE("MAC-05 an empty table is complete only when the list answered with no error", "[open_descriptors][agent]") {
    FakeMac empty;
    const auto p = run(empty);
    CHECK(p.outcome == ProcessOutcome::complete);
    CHECK(p.rows.empty());
    FakeMac failed;
    failed.list_err = EIO;
    CHECK(run(failed).outcome == ProcessOutcome::unreadable);
    FakeMac failed_and_gone;
    failed_and_gone.list_err = EIO;
    failed_and_gone.lives = {alive(), unreaped()};
    CHECK(run(failed_and_gone).error == EIO);
}

TEST_CASE("MAC-06 a different start stamp at the close is another process", "[open_descriptors][agent]") {
    FakeMac fake;
    fake.vnode(3, "/a");
    fake.lives = {alive(100), alive(200)};
    const auto p = run(fake);
    CHECK(p.outcome == ProcessOutcome::changed_during_read);
    CHECK(p.rows.empty());
    CHECK(p.start_token == 100);
}

TEST_CASE("MAC-07 and MAC-08 a descriptor that closes or changes type drops its row and is counted",
          "[open_descriptors][agent]") {
    FakeMac fake;
    fake.vnode(3, "/a").vnode(4, "/b").vnode(5, "/c").pipe(6, 1);
    fake.vnodes[3].err = EBADF;
    fake.vnodes[4].err = ENOTSUP;
    const auto p = run(fake);
    CHECK(p.outcome == ProcessOutcome::complete);
    CHECK(p.vanished == 2);
    CHECK(numbers(p) == std::vector<std::uint64_t>{5, 6});
    CHECK(p.error == 0);
}

TEST_CASE("an error on one descriptor keeps the row with the cause as its name", "[open_descriptors][agent]") {
    FakeMac fake;
    fake.vnode(3, "/a").vnode(4, "/b").vnode(5, "/c").tcp(6, 900, 80);
    fake.vnodes[3].err = EPERM;
    fake.vnodes[4].err = ENOENT; // a vnode path that could not be read: never "exited"
    fake.sockets[6].err = EACCES;
    const auto p = run(fake);
    CHECK(p.outcome == ProcessOutcome::partial_enumeration_error); // ENOENT left a descriptor unread
    CHECK(p.rows.size() == 4);
    REQUIRE_FALSE(row_of(p, 3).name.has_value());
    CHECK(row_of(p, 3).name.error() == FieldCause::permission_denied);
    REQUIRE_FALSE(row_of(p, 4).name.has_value());
    CHECK(row_of(p, 4).name.error() == FieldCause::unreadable);
    CHECK(row_of(p, 5).name.has_value());
    CHECK(row_of(p, 6).kind == DescriptorKind::socket);
    CHECK(row_of(p, 6).endpoint_state == EndpointState::unavailable);
    CHECK(p.refused == 2);
    CHECK(p.error == EPERM); // the first failing call's
}

TEST_CASE("a refusal alone keeps the process complete; an I/O error on one descriptor does not",
          "[open_descriptors][agent]") {
    FakeMac refused;
    refused.vnode(3, "/a").vnode(4, "/b");
    refused.vnodes[3].err = EPERM;
    const auto only_refused = run(refused);
    CHECK(only_refused.outcome == ProcessOutcome::complete);
    CHECK(only_refused.refused == 1);

    FakeMac io;
    io.vnode(3, "/a").vnode(4, "/b");
    io.vnodes[3].err = EIO;
    const auto p = run(io);
    CHECK(p.outcome == ProcessOutcome::partial_enumeration_error);
    CHECK(p.rows.size() == 2); // the row stays, with the cause as its name
    CHECK(p.error == EIO);
}

TEST_CASE("the closing sample refused gives refused with no rows; refusals already counted are kept",
          "[open_descriptors][agent]") {
    FakeMac fake;
    fake.vnode(3, "/a").vnode(4, "/b");
    fake.vnodes[3].err = EPERM;
    fake.lives = {alive(), life_error(EPERM)};
    const auto p = run(fake);
    CHECK(p.outcome == ProcessOutcome::refused);
    CHECK(p.rows.empty());
    CHECK(p.refused == 2);
}

TEST_CASE("vnode names: an empty path is unreadable and a full buffer is oversized", "[open_descriptors][agent]") {
    FakeMac fake;
    fake.vnode(3, "").vnode(4, "/some/very/long/path").vnode(5, "/ok");
    fake.vnodes[4].path_full = true;
    const auto p = run(fake);
    CHECK(p.outcome == ProcessOutcome::partial_name_cap);
    REQUIRE_FALSE(row_of(p, 3).name.has_value());
    CHECK(row_of(p, 3).name.error() == FieldCause::unreadable);
    REQUIRE_FALSE(row_of(p, 4).name.has_value());
    CHECK(row_of(p, 4).name.error() == FieldCause::oversized);
    CHECK(row_of(p, 4).object_id == 104); // the row is kept with its identity
    CHECK(p.rows.size() == 3);
}

TEST_CASE("MAC-09 socket endpoints come from the socket answer; a socket held by two processes is one endpoint",
          "[open_descriptors][agent]") {
    FakeMac fake;
    fake.tcp(3, 900, 8080);
    fake.entries.push_back({4, kMacFdSocket});
    fake.sockets[4] = {.id = 901, .ip = true,
                       .endpoint = {"udp", "127.0.0.1", 5000, "127.0.0.1", 5001, ""}}; // connected UDP
    fake.entries.push_back({5, kMacFdSocket});
    fake.sockets[5] = {.id = 902, .ip = true,
                       .endpoint = {"udp", "0.0.0.0", 5002, "0.0.0.0", 0, ""}}; // unconnected UDP
    fake.entries.push_back({6, kMacFdSocket});
    fake.sockets[6] = {.id = 903, .ip = false}; // AF_UNIX
    DescriptorBudget budget;
    EndpointJoin join;
    const auto p = run(fake, budget, join);
    CHECK(p.outcome == ProcessOutcome::complete);
    CHECK(row_of(p, 3).endpoint_state == EndpointState::joined);
    CHECK(join.endpoints.at(row_of(p, 3).endpoint_index).local_port == 8080);
    CHECK(join.endpoints.at(row_of(p, 3).endpoint_index).state == "LISTEN");
    const auto& connected = join.endpoints.at(row_of(p, 4).endpoint_index);
    CHECK(connected.remote_addr == "127.0.0.1");
    CHECK(connected.remote_port == 5001);
    const auto& unconnected = join.endpoints.at(row_of(p, 5).endpoint_index);
    CHECK(unconnected.remote_addr == "0.0.0.0"); // what socket_info_of yields: the zero address
    CHECK(unconnected.remote_port == 0);
    CHECK(row_of(p, 6).endpoint_state == EndpointState::not_ip);
    CHECK(join.endpoints.size() == 3);

    PidEnumeration pids;
    pids.pids = {10, 11};
    FakeMac a, b;
    a.tcp(3, 900, 8080);
    b.tcp(7, 900, 8080);
    a.lives = b.lives = {alive(), alive()};
    const auto list = assemble_descriptor_list(
        pids, {}, {}, [&](std::uint32_t pid, DescriptorBudget& bud, EndpointJoin& j) {
            auto& fake_for = pid == 10 ? a : b;
            auto source = fake_for.source();
            source.rusage = [&](std::uint32_t) { return alive(); };
            return assemble_macos_descriptors(pid, source, bud, j);
        });
    REQUIRE(list.processes.size() == 2);
    CHECK(list.endpoints.size() == 1);
    CHECK(list.processes[0].rows.at(0).endpoint_index == list.processes[1].rows.at(0).endpoint_index);
}

TEST_CASE("MAC-09b a process or row that returns nothing leaves no endpoint in the join",
          "[open_descriptors][agent]") {
    DescriptorBudget budget;
    EndpointJoin join;

    SECTION("a process rejected at its closing identity read") {
        FakeMac gone;
        gone.tcp(3, 900, 8080).tcp(4, 901, 9090);
        gone.lives = {alive(1), alive(2)};
        CHECK(run(gone, budget, join).outcome == ProcessOutcome::changed_during_read);
        CHECK(join.endpoints.empty());
        CHECK(join.index_of.empty());
        // The next process starts the join from the same place: its endpoint is the first.
        FakeMac next;
        next.tcp(3, 901, 9090);
        const auto p = run(next, budget, join);
        REQUIRE(p.outcome == ProcessOutcome::complete);
        CHECK(row_of(p, 3).endpoint_index == 0);
        CHECK(join.endpoints.size() == 1);
        CHECK(join.endpoints[0].local_port == 9090);
    }
    SECTION("an endpoint an earlier process added stays when a later process is rejected") {
        FakeMac first;
        first.tcp(3, 900, 8080);
        REQUIRE(run(first, budget, join).outcome == ProcessOutcome::complete);
        FakeMac later;
        later.tcp(3, 900, 8080).tcp(4, 901, 9090);
        later.lives = {alive(1), alive(2)};
        CHECK(run(later, budget, join).outcome == ProcessOutcome::changed_during_read);
        REQUIRE(join.endpoints.size() == 1);
        CHECK(join.endpoints[0].local_port == 8080);
        CHECK(join.index_of.size() == 1);
        CHECK(join.index_of.count(900) == 1);
    }
    SECTION("a row the list's cap refuses is not joined") {
        FakeMac fake;
        fake.tcp(3, 900, 8080).tcp(4, 901, 9090);
        budget.rows_left = 1;
        const auto p = run(fake, budget, join);
        CHECK(p.outcome == ProcessOutcome::partial_list_cap);
        REQUIRE(p.rows.size() == 1);
        CHECK(row_of(p, 3).endpoint_index == 0);
        REQUIRE(join.endpoints.size() == 1);
        CHECK(join.endpoints[0].local_port == 8080);
        CHECK(join.index_of.size() == 1);
    }
}

// ── MAC-10 .. MAC-12: caps and budget ───────────────────────────────────────

TEST_CASE("MAC-10 a list that fills the cap+1 buffer is partial_descriptor_cap", "[open_descriptors][agent]") {
    FakeMac fake;
    for (std::uint32_t fd = 3; fd < 8; ++fd)
        fake.vnode(fd, "/f");
    DescriptorBudget budget;
    budget.per_process = 3;
    EndpointJoin join;
    const auto p = run(fake, budget, join);
    CHECK(p.outcome == ProcessOutcome::partial_descriptor_cap);
    CHECK(p.rows.size() == 3);
    CHECK(fake.capacity_seen == 4);

    FakeMac exact;
    for (std::uint32_t fd = 3; fd < 6; ++fd)
        exact.vnode(fd, "/f");
    DescriptorBudget same;
    same.per_process = 3;
    EndpointJoin other;
    CHECK(run(exact, same, other).outcome == ProcessOutcome::complete); // exactly the cap is not past it
}

TEST_CASE("MAC-11 the time budget is partial_time_budget and outranks a full name buffer",
          "[open_descriptors][agent]") {
    FakeMac fake;
    for (std::uint32_t fd = 3; fd < 203; ++fd)
        fake.vnode(fd, "/f");
    fake.vnodes[3].path_full = true;
    std::size_t checks = 0;
    DescriptorBudget budget;
    budget.out_of_time = [&] { return ++checks >= 2; };
    EndpointJoin join;
    const auto p = run(fake, budget, join);
    CHECK(p.outcome == ProcessOutcome::partial_time_budget);
    CHECK(p.rows.size() == 128);
}

TEST_CASE("MAC-12 the list row and name-byte caps are partial_list_cap; budget is returned with no rows",
          "[open_descriptors][agent]") {
    FakeMac rows;
    for (std::uint32_t fd = 3; fd < 8; ++fd)
        rows.vnode(fd, "/f");
    DescriptorBudget row_budget;
    row_budget.rows_left = 2;
    EndpointJoin join;
    const auto a = run(rows, row_budget, join);
    CHECK(a.outcome == ProcessOutcome::partial_list_cap);
    CHECK(a.rows.size() == 2);

    FakeMac bytes;
    bytes.vnode(3, "/abcde").vnode(4, "/fghij");
    DescriptorBudget byte_budget;
    byte_budget.name_bytes_left = 8;
    EndpointJoin join2;
    const auto b = run(bytes, byte_budget, join2);
    CHECK(b.outcome == ProcessOutcome::partial_list_cap);
    CHECK(numbers(b) == std::vector<std::uint64_t>{3});

    FakeMac changed;
    changed.vnode(3, "/abcde");
    changed.lives = {alive(1), alive(2)};
    DescriptorBudget kept;
    kept.rows_left = 10;
    kept.name_bytes_left = 100;
    EndpointJoin join3;
    CHECK(run(changed, kept, join3).outcome == ProcessOutcome::changed_during_read);
    CHECK(kept.rows_left == 10);
    CHECK(kept.name_bytes_left == 100);
}

TEST_CASE("MAC-12b a process already cut by the per-process cap still ends the list at the list's cap or time",
          "[open_descriptors][agent]") {
    PidEnumeration pids;
    pids.pids = {1, 2, 3};
    std::vector<FakeMac> procs(3);
    for (auto& proc : procs)
        for (std::uint32_t fd = 3; fd < 9; ++fd)
            proc.vnode(fd, "/f");
    const auto walk = [&](DescriptorBudget budget) {
        return assemble_descriptor_list(
            pids, {}, std::move(budget),
            [&](std::uint32_t pid, DescriptorBudget& left, EndpointJoin& join) {
                auto source = procs[pid - 1].source();
                source.rusage = [](std::uint32_t) { return alive(); };
                return assemble_macos_descriptors(pid, source, left, join);
            });
    };
    DescriptorBudget budget;
    budget.per_process = 4; // four of the six are read: the descriptor cap

    SECTION("the list's row cap") {
        budget.rows_left = 3; // the fourth finds the list full
        const auto list = walk(budget);
        CHECK(list.outcome == ListOutcome::cut_list_cap);
        REQUIRE(list.processes.size() == 1);
        CHECK(list.processes[0].outcome == ProcessOutcome::partial_descriptor_cap);
        CHECK(list.not_read == 2);
    }
    SECTION("the time budget") {
        for (std::uint32_t fd = 9; fd < 130; ++fd)
            procs[0].vnode(fd, "/f");
        budget.per_process = 100;
        std::size_t checks = 0;
        budget.out_of_time = [&] { return ++checks >= 2; }; // before process 1, then at descriptor 64
        const auto list = walk(budget);
        CHECK(list.outcome == ListOutcome::cut_time_budget);
        REQUIRE(list.processes.size() == 1);
        CHECK(list.processes[0].outcome == ProcessOutcome::partial_descriptor_cap);
        CHECK(list.not_read == 2);
    }
}

TEST_CASE("macos descriptors: one device number names one device in the listing and the hash",
          "[open_descriptors][agent]") {
    // vst_dev arrives as uint32; fstat widens the same bits as a signed dev_t.
    constexpr std::uint32_t kHighBit = 0x80000001u;
    CHECK(mac_device_identity(kHighBit) ==
          static_cast<std::uint64_t>(static_cast<std::int64_t>(static_cast<std::int32_t>(kHighBit))));
    CHECK(mac_device_identity(kHighBit) == 0xFFFFFFFF80000001ull);
    CHECK(mac_device_identity(0x01000004u) == 0x01000004ull);
}
