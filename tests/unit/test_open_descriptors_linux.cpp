/**
 * test_open_descriptors_linux.cpp -- the Linux side of the open descriptor read: one process's
 * descriptors assembled over an injected source, the socket endpoint join over fixture tables, and
 * the list over a pid enumeration. Fixture strings and plain mirrors only, so it runs on every
 * host; the fake lister honours the cap it is given. No file, process or socket is opened.
 */

#include <catch2/catch_test_macros.hpp>

#include <open_descriptors.hpp>

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

using namespace yuzu::shared;

namespace {

constexpr std::uint32_t kPid = 4242;
constexpr std::uint16_t kRegular = 0100644, kDirectory = 040755, kFifo = 010600, kSock = 0140777,
                        kChar = 020666, kBlock = 060660;

// pid, comm, then fields 3.. : state ppid pgrp session tty_nr tpgid flags minflt cminflt majflt
// cmajflt utime stime cutime cstime priority nice num_threads itrealvalue starttime vsize rss ...
std::string stat_line(char state = 'S', unsigned threads = 1, std::uint64_t start = 987654,
                      std::int64_t rss = 100, std::uint64_t flags = 4194304) {
    return "4242 (bash) " + std::string(1, state) + " 4200 4242 4100 34816 4242 " +
           std::to_string(flags) + " 100 0 0 0 250 50 0 0 20 0 " + std::to_string(threads) + " 0 " +
           std::to_string(start) + " 12345678 " + std::to_string(rss) +
           " 18446744073709551615 1 1\n";
}

RawRead ok(std::string data) { return {RawRead::Err::none, 0, std::move(data)}; }
RawRead io_error(int err) { return {RawRead::Err::io, err, {}}; }

constexpr std::uint32_t kAllBits = kStatxType | kStatxNlink | kStatxIno;

LinuxFdStat stat_of(std::uint16_t mode, std::uint64_t ino, std::uint32_t nlink = 1,
                    std::uint32_t mask = kAllBits) {
    return {.err = 0, .mask = mask, .mode = mode, .ino = ino, .dev = 70, .nlink = nlink};
}

LinuxFdStat stat_error(int err) { return {.err = err}; }

/// One process: the answers of /proc/<pid>/stat in order (the last repeats), the descriptors and
/// what each answers. The lister honours the cap it is given.
struct FakeProc {
    std::vector<RawRead> stats{ok(stat_line()), ok(stat_line())};
    std::vector<std::uint32_t> fds;
    std::map<std::uint32_t, LinuxFdLink> links;
    std::map<std::uint32_t, LinuxFdStat> stats_by_fd;
    std::optional<LinuxFdList> list_override; ///< a failed or errored listing
    std::size_t stat_calls{0};
    std::size_t cap_seen{0};

    FakeProc& file(std::uint32_t fd, std::string name, std::uint64_t ino = 0,
                   std::uint32_t nlink = 1) {
        fds.push_back(fd);
        links[fd] = {.target = std::move(name)};
        stats_by_fd[fd] = stat_of(kRegular, ino != 0 ? ino : 1000 + fd, nlink);
        return *this;
    }
    FakeProc& object(std::uint32_t fd, std::string name, std::uint16_t mode, std::uint64_t ino) {
        fds.push_back(fd);
        links[fd] = {.target = std::move(name)};
        stats_by_fd[fd] = stat_of(mode, ino);
        return *this;
    }
    FakeProc& socket(std::uint32_t fd, std::uint64_t ino) {
        return object(fd, "socket:[" + std::to_string(ino) + "]", kSock, ino);
    }

    LinuxFdSource source() {
        LinuxFdSource s;
        s.read = [this](const char* name, std::size_t) {
            REQUIRE(std::string{name} == "stat");
            return stats[std::min(stat_calls++, stats.size() - 1)];
        };
        s.list_fds = [this](std::size_t cap) {
            cap_seen = cap;
            if (list_override)
                return *list_override;
            LinuxFdList out;
            out.capped = fds.size() > cap;
            out.fds.assign(fds.begin(), fds.begin() + static_cast<std::ptrdiff_t>(std::min(cap, fds.size())));
            return out;
        };
        s.readlink = [this](std::uint32_t fd) { return links.at(fd); };
        s.stat = [this](std::uint32_t fd) { return stats_by_fd.at(fd); };
        return s;
    }
};

/// The budget is the caller's: a test reads back what the process left of it.
ProcessDescriptors run(FakeProc& fake, DescriptorBudget& budget, const EndpointJoin& join = {}) {
    return assemble_linux_descriptors(kPid, fake.source(), budget, join);
}

ProcessDescriptors run(FakeProc& fake, const EndpointJoin& join = {}) {
    DescriptorBudget budget;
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

TEST_CASE("kind_of_mode: the kind comes from the mode's type bits", "[open_descriptors][agent]") {
    CHECK(kind_of_mode(kRegular) == DescriptorKind::file);
    CHECK(kind_of_mode(kDirectory) == DescriptorKind::directory);
    CHECK(kind_of_mode(kFifo) == DescriptorKind::pipe);
    CHECK(kind_of_mode(kSock) == DescriptorKind::socket);
    CHECK(kind_of_mode(kChar) == DescriptorKind::device);
    CHECK(kind_of_mode(kBlock) == DescriptorKind::device);
    CHECK(kind_of_mode(0120777) == DescriptorKind::other); // a symlink inode
    CHECK(kind_of_mode(0) == DescriptorKind::other);
    CHECK(kind_of_mode(0777) == DescriptorKind::other); // permission bits alone name no kind
}

TEST_CASE("linux descriptors: a clean walk returns every row with its kind, name, id and link state",
          "[open_descriptors][agent]") {
    FakeProc fake;
    fake.file(3, "/etc/hosts", 11)
        .object(4, "/run/fifo", kFifo, 12)
        .object(5, "/dev/null", kChar, 13)
        .object(6, "/tmp", kDirectory, 14)
        .object(7, "pipe:[501]", kFifo, 501)
        .file(8, "/tmp/gone (deleted)", 15, 0);
    const auto p = run(fake);
    CHECK(p.outcome == ProcessOutcome::complete);
    CHECK(p.pid == kPid);
    CHECK(p.start_token == 987654);
    CHECK(p.error == 0);
    CHECK(numbers(p) == std::vector<std::uint64_t>{3, 4, 5, 6, 7, 8});
    CHECK(row_of(p, 3).kind == DescriptorKind::file);
    CHECK(*row_of(p, 3).name == "/etc/hosts");
    CHECK(row_of(p, 3).object_id == 11);
    CHECK(row_of(p, 3).object_dev == 70);
    CHECK(row_of(p, 3).link_state == LinkState::linked);
    CHECK(row_of(p, 4).kind == DescriptorKind::pipe);
    CHECK(row_of(p, 5).kind == DescriptorKind::device);
    CHECK(row_of(p, 6).kind == DescriptorKind::directory);
    CHECK(*row_of(p, 7).name == "pipe:[501]");
    CHECK(row_of(p, 7).object_id == 501);
    // nlink 0 is the one source of `unlinked`; the name keeps its text.
    CHECK(row_of(p, 8).link_state == LinkState::unlinked);
    CHECK(*row_of(p, 8).name == "/tmp/gone (deleted)");
    CHECK(fake.cap_seen == kMaxDescriptorsPerProcess);
}

TEST_CASE("linux descriptors: a name is kept byte for byte and never decides the kind",
          "[open_descriptors][agent]") {
    FakeProc fake;
    const std::string planted = std::string{"/tmp/a\nb|c\x1b[31m\xff"} + std::string(1, '\0') + "z";
    fake.file(3, planted, 21);
    fake.file(4, "/tmp/socket:[100]", 22);  // a regular file whose name looks like a socket
    fake.file(5, "/tmp/x (deleted)", 23, 1); // a live file literally named so
    const auto p = run(fake);
    CHECK(p.outcome == ProcessOutcome::complete);
    CHECK(*row_of(p, 3).name == planted);
    CHECK(row_of(p, 4).kind == DescriptorKind::file);
    CHECK(row_of(p, 4).endpoint_state == EndpointState::none);
    CHECK(row_of(p, 5).link_state == LinkState::linked);
    // A memfd is a file with no name in any filesystem; type bits no kind owns read as other.
    FakeProc more;
    more.file(3, "/memfd:work (deleted)", 31, 0);
    more.object(4, "anon_inode:[eventpoll]", 0, 32);
    const auto q = run(more);
    CHECK(row_of(q, 3).kind == DescriptorKind::file);
    CHECK(row_of(q, 3).link_state == LinkState::unlinked);
    CHECK(row_of(q, 4).kind == DescriptorKind::other);
}

// ── LX-01 .. LX-06: the identity check ──────────────────────────────────────

TEST_CASE("LX-01 exit before the open: no row and the process is exited", "[open_descriptors][agent]") {
    for (const int err : {ESRCH, ENOENT}) {
        FakeProc fake;
        fake.stats = {io_error(err)};
        const auto p = run(fake);
        CHECK(p.outcome == ProcessOutcome::exited);
        CHECK(p.rows.empty());
        CHECK(p.error == err);
    }
    const auto gone = settle_unopened_pid(kPid, ENOENT, ProcVisibility::visible);
    CHECK(gone.outcome == ProcessOutcome::exited);
    CHECK(gone.error == ENOENT);
    // A zombie and a dead process (either spelling of the dead state) hold nothing: they are
    // exited, not an empty listing.
    for (const char state : {'Z', 'X', 'x'}) {
        FakeProc fake;
        fake.stats = {ok(stat_line(state, 1, 987654, 0))};
        const auto p = run(fake);
        CHECK(p.outcome == ProcessOutcome::exited);
        CHECK(p.rows.empty());
    }
}

TEST_CASE("LX-01b a named pid that /proc answers no-such-file for is exited only where /proc shows every process",
          "[open_descriptors][agent]") {
    // The verdict is the judge's answer over this process's mount table.
    const std::string visible_mounts = "26 25 0:23 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw\n";
    const std::string hidden_mounts =
        "26 25 0:23 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw,hidepid=2\n";
    CHECK(proc_visibility(visible_mounts) == ProcVisibility::visible);
    CHECK(proc_visibility(hidden_mounts) == ProcVisibility::hidden);
    const std::string no_mounts; // the mount table could not be read, or lists no /proc
    CHECK(proc_visibility(no_mounts) == ProcVisibility::unknown);

    for (const int err : {ENOENT, ESRCH}) {
        const auto gone = settle_unopened_pid(kPid, err, proc_visibility(visible_mounts));
        CHECK(gone.outcome == ProcessOutcome::exited);
        CHECK(gone.error == err);
        for (const auto* mounts : {&hidden_mounts, &no_mounts}) {
            const auto p = settle_unopened_pid(kPid, err, proc_visibility(*mounts));
            CHECK(p.outcome == ProcessOutcome::unreadable);
            CHECK(p.error == err); // the errno stays
            CHECK(p.refused == 0);
            CHECK(p.rows.empty());
        }
    }
    // A refusal and any other failure do not depend on what /proc shows.
    for (const auto verdict : {ProcVisibility::visible, ProcVisibility::hidden, ProcVisibility::unknown}) {
        const auto refused = settle_unopened_pid(kPid, EACCES, verdict);
        CHECK(refused.outcome == ProcessOutcome::refused);
        CHECK(refused.refused == 1);
        CHECK(settle_unopened_pid(kPid, EMFILE, verdict).outcome == ProcessOutcome::unreadable);
    }
}

TEST_CASE("an open that the kernel refuses is refused with a counted refusal; other causes are unreadable",
          "[open_descriptors][agent]") {
    const auto refused = settle_unopened_pid(kPid, EACCES, ProcVisibility::visible);
    CHECK(refused.outcome == ProcessOutcome::refused);
    CHECK(refused.refused == 1);
    CHECK(refused.error == EACCES);
    CHECK(settle_unopened_pid(kPid, EPERM, ProcVisibility::visible).refused == 1);
    const auto other = settle_unopened_pid(kPid, EMFILE, ProcVisibility::visible);
    CHECK(other.outcome == ProcessOutcome::unreadable);
    CHECK(other.refused == 0);
    CHECK(settle_unopened_pid(kPid, 0, ProcVisibility::visible).error == EIO);

    // The first stat, then the fd directory.
    FakeProc fake;
    fake.stats = {io_error(EACCES)};
    const auto first = run(fake);
    CHECK(first.outcome == ProcessOutcome::refused);
    CHECK(first.refused == 1);
    FakeProc dir;
    dir.list_override = LinuxFdList{.err = EACCES};
    const auto fd_dir = run(dir);
    CHECK(fd_dir.outcome == ProcessOutcome::refused);
    CHECK(fd_dir.refused == 1);
    CHECK(fd_dir.error == EACCES);
    FakeProc vanished;
    vanished.list_override = LinuxFdList{.err = ENOENT};
    CHECK(run(vanished).outcome == ProcessOutcome::changed_during_read);
    FakeProc broken;
    broken.stats = {ok("not a stat line")};
    const auto off_shape = run(broken);
    CHECK(off_shape.outcome == ProcessOutcome::unreadable);
    CHECK(off_shape.error == EIO);
    FakeProc big;
    big.stats = {RawRead{RawRead::Err::oversized, 0, {}}};
    CHECK(run(big).outcome == ProcessOutcome::unreadable);
}

TEST_CASE("LX-02 exit mid-walk: the closing read fails and no row is returned", "[open_descriptors][agent]") {
    FakeProc fake;
    fake.file(3, "/a").file(4, "/b");
    fake.stats = {ok(stat_line()), io_error(ESRCH)};
    const auto p = run(fake);
    CHECK(p.outcome == ProcessOutcome::changed_during_read);
    CHECK(p.rows.empty());
    CHECK(p.error == ESRCH);
}

TEST_CASE("LX-03 execve between the reads: the same start ticks return the rows (a stated snapshot limit)",
          "[open_descriptors][agent]") {
    FakeProc fake;
    fake.file(3, "/before-exec").file(4, "/after-exec");
    fake.stats = {ok(stat_line('S', 1, 555, 100)), ok(stat_line('R', 1, 555, 9000))};
    const auto p = run(fake);
    CHECK(p.outcome == ProcessOutcome::complete);
    CHECK(p.rows.size() == 2);
}

TEST_CASE("LX-04 a leader that exits while threads run is leader_exited, seen at either read",
          "[open_descriptors][agent]") {
    SECTION("seen at the opening read") {
        FakeProc fake;
        fake.file(3, "/a");
        fake.stats = {ok(stat_line('Z', 3, 987654, 0)), ok(stat_line())};
        const auto p = run(fake);
        CHECK(p.outcome == ProcessOutcome::leader_exited);
        CHECK(p.rows.empty());
    }
    SECTION("seen only at the closing read, as state Z") {
        FakeProc fake;
        fake.file(3, "/a");
        fake.stats = {ok(stat_line()), ok(stat_line('Z', 3, 987654, 0))};
        const auto p = run(fake);
        CHECK(p.outcome == ProcessOutcome::leader_exited);
        CHECK(p.rows.empty());
    }
    SECTION("seen only at the closing read, as the exiting flag") {
        FakeProc fake;
        fake.file(3, "/a");
        fake.stats = {ok(stat_line()), ok(stat_line('S', 2, 987654, 100, 4194304 | kPfExitingFlag))};
        const auto p = run(fake);
        CHECK(p.outcome == ProcessOutcome::leader_exited);
        CHECK(p.rows.empty());
    }
    SECTION("a single-threaded process that starts to exit during the walk changed under it") {
        FakeProc fake;
        fake.file(3, "/a");
        fake.stats = {ok(stat_line()), ok(stat_line('S', 1, 987654, 100, 4194304 | kPfExitingFlag))};
        const auto p = run(fake);
        CHECK(p.outcome == ProcessOutcome::changed_during_read);
        CHECK(p.rows.empty());
    }
}

TEST_CASE("LX-05 an empty table is complete unless memory was released during the read",
          "[open_descriptors][agent]") {
    SECTION("no resident memory (a kernel thread): complete and empty") {
        FakeProc fake;
        fake.stats = {ok(stat_line('S', 1, 987654, 0)), ok(stat_line('S', 1, 987654, 0))};
        const auto p = run(fake);
        CHECK(p.outcome == ProcessOutcome::complete);
        CHECK(p.rows.empty());
    }
    SECTION("a daemon that holds memory at both reads and no descriptor: complete and empty (#10228)") {
        FakeProc fake;
        const auto p = run(fake);
        CHECK(p.outcome == ProcessOutcome::complete);
        CHECK(p.rows.empty());
        CHECK(p.error == 0);
    }
    SECTION("memory released between the reads is a process leaving, not an empty table (#10228)") {
        FakeProc fake;
        fake.stats = {ok(stat_line('S', 1, 987654, 100)), ok(stat_line('S', 1, 987654, 0))};
        const auto p = run(fake);
        CHECK(p.outcome == ProcessOutcome::changed_during_read);
        CHECK(p.rows.empty());
    }
    SECTION("an unparsed resident size proves nothing") {
        FakeProc fake;
        fake.stats = {ok("4242 (bash) S 4200 4242 4100 34816 4242 4194304 100 0 0 0 250 50 0 0 20 0 1 0 987654\n")};
        const auto p = run(fake);
        CHECK(p.outcome != ProcessOutcome::complete);
    }
}

TEST_CASE("LX-06 a different start time at the close is another process", "[open_descriptors][agent]") {
    FakeProc fake;
    fake.file(3, "/a");
    fake.stats = {ok(stat_line('S', 1, 111)), ok(stat_line('S', 1, 222))};
    const auto p = run(fake);
    CHECK(p.outcome == ProcessOutcome::changed_during_read);
    CHECK(p.rows.empty());
    CHECK(p.start_token == 111);
    FakeProc broken;
    broken.file(3, "/a");
    broken.stats = {ok(stat_line()), ok("garbage")};
    const auto unreadable = run(broken);
    CHECK(unreadable.outcome == ProcessOutcome::unreadable);
    CHECK(unreadable.rows.empty()); // the rows read between the two stat reads are not returned
}

// ── LX-07, LX-08: a descriptor that goes away or changes ────────────────────

TEST_CASE("LX-07 a descriptor that closes mid-walk gives no row and is counted", "[open_descriptors][agent]") {
    FakeProc fake;
    fake.file(3, "/a").file(4, "/b").file(5, "/c");
    fake.links[3] = {.err = ENOENT};
    fake.stats_by_fd[4] = stat_error(ENOENT);
    const auto p = run(fake);
    CHECK(p.outcome == ProcessOutcome::complete);
    CHECK(p.vanished == 2);
    CHECK(numbers(p) == std::vector<std::uint64_t>{5});
    CHECK(p.error == 0);
}

TEST_CASE("LX-08 a kernel-named object must agree with its stat; a path-named one is kept",
          "[open_descriptors][agent]") {
    FakeProc fake;
    fake.object(3, "socket:[77]", kSock, 78);   // another inode: the number was reused
    fake.object(4, "socket:[79]", kRegular, 79); // another kind
    fake.object(5, "pipe:[80]", kFifo, 81);
    fake.object(6, "pipe:[82]", kFifo, 82);     // agrees
    fake.object(7, "/tmp/a-dir", kDirectory, 83); // path-named: the name and kind are not cross-checked
    fake.object(8, "socket:[x]", kSock, 84);    // not a kernel name: kept as given
    const auto p = run(fake);
    CHECK(p.outcome == ProcessOutcome::complete);
    CHECK(p.vanished == 3);
    CHECK(numbers(p) == std::vector<std::uint64_t>{6, 7, 8});
    CHECK(row_of(p, 7).kind == DescriptorKind::directory);
}

namespace {

/// Counts of source calls, and how many of the first calls of each kind answer EINTR.
struct Interrupts {
    int list{0}, link{0}, stat{0};
    int list_calls{0}, link_calls{0}, stat_calls{0};
};

ProcessDescriptors run_interrupted(FakeProc& fake, Interrupts& n) {
    LinuxFdSource s = fake.source();
    s.list_fds = [&, inner = s.list_fds](std::size_t cap) {
        return n.list_calls++ < n.list ? LinuxFdList{.err = EINTR} : inner(cap);
    };
    s.readlink = [&, inner = s.readlink](std::uint32_t fd) {
        return n.link_calls++ < n.link ? LinuxFdLink{.err = EINTR} : inner(fd);
    };
    s.stat = [&, inner = s.stat](std::uint32_t fd) {
        return n.stat_calls++ < n.stat ? stat_error(EINTR) : inner(fd);
    };
    DescriptorBudget budget;
    return assemble_linux_descriptors(kPid, s, budget, {});
}

} // namespace

TEST_CASE("an interrupted source call is asked again, up to three more times (#10226)",
          "[open_descriptors][agent]") {
    static_assert(detail::kInterruptedReadRetries == 3);
    const auto make = [] {
        FakeProc fake;
        fake.file(3, "/a").file(4, "/b");
        return fake;
    };
    FakeProc clean = make();
    const auto expected = run(clean);
    REQUIRE(expected.outcome == ProcessOutcome::complete);
    REQUIRE(numbers(expected) == std::vector<std::uint64_t>{3, 4});

    for (const int times : {1, 3}) { // one EINTR from each call, then three: the same rows as none
        FakeProc fake = make();
        Interrupts n{.list = times, .link = times, .stat = times};
        const auto p = run_interrupted(fake, n);
        CHECK(p.outcome == ProcessOutcome::complete);
        CHECK(p.error == 0);
        CHECK(numbers(p) == numbers(expected));
        CHECK(n.list_calls == times + 1);
        CHECK(n.link_calls == times + 2); // the first descriptor, then the second
        CHECK(n.stat_calls == times + 2);
    }
}

TEST_CASE("a fourth EINTR is the ordinary errno path (#10226)", "[open_descriptors][agent]") {
    const auto make = [] {
        FakeProc fake;
        fake.file(3, "/a").file(4, "/b");
        return fake;
    };
    { // the descriptor's link: it is cut as an enumeration error, the next descriptor is read
        FakeProc fake = make();
        Interrupts n{.link = 4};
        const auto p = run_interrupted(fake, n);
        CHECK(p.outcome == ProcessOutcome::partial_enumeration_error);
        CHECK(p.error == EINTR);
        CHECK(numbers(p) == std::vector<std::uint64_t>{4});
        CHECK(n.link_calls == 5);
    }
    { // its stat
        FakeProc fake = make();
        Interrupts n{.stat = 4};
        const auto p = run_interrupted(fake, n);
        CHECK(p.outcome == ProcessOutcome::partial_enumeration_error);
        CHECK(p.error == EINTR);
        CHECK(numbers(p) == std::vector<std::uint64_t>{4});
        CHECK(n.stat_calls == 5);
    }
    { // the listing: nothing is read, and the process is not complete
        FakeProc fake = make();
        Interrupts n{.list = 4};
        const auto p = run_interrupted(fake, n);
        CHECK(p.outcome == ProcessOutcome::unreadable);
        CHECK(p.error == EINTR);
        CHECK(p.rows.empty());
        CHECK(n.list_calls == 4);
        CHECK(n.link_calls == 0);
    }
}

// ── LX-09: the socket join ──────────────────────────────────────────────────

namespace {

SocketEndpoint listener(std::uint16_t port) {
    return {"tcp", "127.0.0.1", port, "0.0.0.0", 0, "LISTEN"};
}

#if !defined(_WIN32)
// read_endpoint_join (open_descriptors.hpp) reads the /proc/net tables and exists on POSIX only: the
// cases that call it, and the fixture lines only they use, are not built on Windows.
RawRead table_of(std::initializer_list<std::string> lines) {
    std::string text =
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
    for (const auto& line : lines)
        text += line + "\n";
    return ok(std::move(text));
}

const std::string kTcpListen = "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 "
                               "00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0";
const std::string kUdpBound = "  12: 0100007F:0035 00000000:0000 07 00000000:00000000 00:00000000 "
                              "00000000   100        0 5551 2 0000000000000000 0";
const std::string kTimeWait = "   5: 0100007F:1F90 0100007F:D431 06 00000000:00000000 03:000001A9 "
                              "00000000     0        0 0 3 0000000000000000";
#endif // !defined(_WIN32)

} // namespace

TEST_CASE("LX-09a two pids holding one socket point at one endpoint", "[open_descriptors][agent]") {
    EndpointJoin join;
    join.intern(12345, listener(8080));
    PidEnumeration pids;
    pids.pids = {10, 11};
    std::vector<FakeProc> procs(2);
    for (auto& proc : procs) {
        proc.socket(3, 12345);
        proc.stats = {ok(stat_line()), ok(stat_line())};
    }
    const auto list = assemble_descriptor_list(
        pids, join, {}, [&](std::uint32_t pid, DescriptorBudget& budget, EndpointJoin& j) {
            return assemble_linux_descriptors(pid, procs[pid - 10].source(), budget, j);
        });
    REQUIRE(list.outcome == ListOutcome::listed);
    REQUIRE(list.processes.size() == 2);
    REQUIRE(list.endpoints.size() == 1);
    for (const auto& p : list.processes) {
        const auto& r = row_of(p, 3);
        CHECK(r.kind == DescriptorKind::socket);
        CHECK(r.endpoint_state == EndpointState::joined);
        CHECK(list.endpoints.at(r.endpoint_index).local_port == 8080);
    }
    CHECK(list.endpoint_tables_complete);
}

TEST_CASE("LX-09a2 the list keeps only the endpoints a row names and renumbers them",
          "[open_descriptors][agent]") {
    EndpointJoin join;
    join.intern(111, listener(1111)); // held by no listed process
    join.intern(222, listener(2222));
    join.intern(333, listener(3333)); // held by no listed process
    join.intern(444, listener(4444));
    PidEnumeration pids;
    pids.pids = {10, 11};
    std::vector<FakeProc> procs(2);
    procs[0].socket(3, 444).socket(4, 222);
    procs[1].socket(3, 222);
    for (auto& proc : procs)
        proc.stats = {ok(stat_line()), ok(stat_line())};
    const auto list = assemble_descriptor_list(
        pids, join, {}, [&](std::uint32_t pid, DescriptorBudget& budget, EndpointJoin& j) {
            return assemble_linux_descriptors(pid, procs[pid - 10].source(), budget, j);
        });
    REQUIRE(list.endpoints.size() == 2);
    const auto& first = list.processes.at(0);
    const auto& second = list.processes.at(1);
    CHECK(list.endpoints.at(row_of(first, 3).endpoint_index).local_port == 4444);
    CHECK(list.endpoints.at(row_of(first, 4).endpoint_index).local_port == 2222);
    CHECK(list.endpoints.at(row_of(second, 3).endpoint_index).local_port == 2222);
    CHECK(row_of(first, 4).endpoint_index == row_of(second, 3).endpoint_index);
}

TEST_CASE("LX-09a2b the list renumbers a process's pid_endpoints with the rows' endpoints",
          "[open_descriptors][agent]") {
    EndpointJoin join;
    join.intern(1, listener(1111)); // named by no process
    join.intern(2, listener(2222)); // a pid endpoint of both processes
    join.intern(3, listener(3333)); // named by no process
    join.intern(4, listener(4444)); // a row's endpoint and a pid endpoint of the first process
    PidEnumeration pids;
    pids.pids = {10, 11};
    const auto list = assemble_descriptor_list(
        pids, join, {}, [](std::uint32_t pid, DescriptorBudget&, EndpointJoin&) {
            ProcessDescriptors process;
            process.pid = pid;
            process.outcome = ProcessOutcome::complete;
            if (pid == 10) {
                OpenDescriptor row;
                row.number = 3;
                row.kind = DescriptorKind::socket;
                row.endpoint_state = EndpointState::joined;
                row.endpoint_index = 3;
                process.rows.push_back(row);
                process.pid_endpoints = {1, 3};
            } else {
                process.pid_endpoints = {1};
            }
            return process;
        });
    // First use: the first process's row, then its pid endpoints in order, then the second process.
    REQUIRE(list.endpoints.size() == 2);
    CHECK(list.endpoints.at(0).local_port == 4444);
    CHECK(list.endpoints.at(1).local_port == 2222);
    const auto& first = list.processes.at(0);
    CHECK(first.rows.at(0).endpoint_index == 0);
    CHECK(first.pid_endpoints == std::vector<std::uint32_t>{1, 0});
    CHECK(list.processes.at(1).pid_endpoints == std::vector<std::uint32_t>{1});
}

TEST_CASE("LX-09a3 a process with no socket gets no endpoint from the host's tables",
          "[open_descriptors][agent]") {
    EndpointJoin join;
    join.intern(111, listener(1111));
    PidEnumeration pids;
    pids.pids = {10};
    FakeProc fake;
    fake.file(3, "/etc/hosts");
    const auto list = assemble_descriptor_list(
        pids, join, {}, [&](std::uint32_t pid, DescriptorBudget& budget, EndpointJoin& j) {
            return assemble_linux_descriptors(pid, fake.source(), budget, j);
        });
    CHECK(list.endpoints.empty());
}

TEST_CASE("LX-09b a socket in no table is not_in_tables; LX-09c an incomplete table makes it unavailable",
          "[open_descriptors][agent]") {
    FakeProc fake;
    fake.socket(3, 999);
    EndpointJoin complete;
    complete.intern(12345, listener(8080));
    // The tables hold inode 12345 only: a UNIX-domain socket, another namespace's socket and one
    // opened after the tables were read all read the same, and none of them is proof of not-IP.
    CHECK(row_of(run(fake, complete), 3).endpoint_state == EndpointState::not_in_tables);

    EndpointJoin unread = complete;
    unread.tables_complete = false;
    FakeProc again;
    again.socket(3, 999).socket(4, 12345);
    const auto p = run(again, unread);
    CHECK(row_of(p, 3).endpoint_state == EndpointState::unavailable);
    CHECK(row_of(p, 4).endpoint_state == EndpointState::joined); // a socket the tables do hold still joins
}

#if !defined(_WIN32)

TEST_CASE("LX-09c a table past its cap or unreadable clears endpoint_tables_complete on the list",
          "[open_descriptors][agent]") {
    const auto join = read_endpoint_join([&](const char* table, std::size_t cap) {
        CHECK(cap == kProcNetTableCap);
        if (std::string{table} == "tcp")
            return RawRead{RawRead::Err::oversized, 0, {}};
        return table_of({});
    });
    CHECK_FALSE(join.tables_complete);
    PidEnumeration pids;
    pids.pids = {10};
    FakeProc fake;
    fake.socket(3, 12345);
    const auto list = assemble_descriptor_list(
        pids, join, {}, [&](std::uint32_t pid, DescriptorBudget& budget, EndpointJoin& j) {
            return assemble_linux_descriptors(pid, fake.source(), budget, j);
        });
    CHECK_FALSE(list.endpoint_tables_complete);
    CHECK(row_of(list.processes.at(0), 3).endpoint_state == EndpointState::unavailable);
}

#endif // !defined(_WIN32)

TEST_CASE("LX-09d the join reads the stat's inode, never the link text", "[open_descriptors][agent]") {
    EndpointJoin join;
    join.intern(100, listener(1));
    FakeProc fake;
    fake.object(3, "/tmp/socket:[100]", kRegular, 100); // a file whose name looks like a socket
    fake.object(4, "socket:[100]", kSock, 100);
    const auto p = run(fake, join);
    CHECK(row_of(p, 3).endpoint_state == EndpointState::none);
    CHECK(row_of(p, 4).endpoint_state == EndpointState::joined);
}

#if !defined(_WIN32)

TEST_CASE("read_endpoint_join: four tables become one join keyed by inode", "[open_descriptors][agent]") {
    const std::string tcp6 =
        "   3: 00000000000000000000000001000000:0050 00000000000000000000000000000000:0000 0A "
        "00000000:00000000 00:00000000 00000000     0        0 777 2 0000000000000000 20 4 30 10 -1";
    const std::string udp6 =
        "   1: 00000000000000000000000001000000:0035 00000000000000000000000000000000:0000 07 "
        "00000000:00000000 00:00000000 00000000     0        0 9 2 0000000000000000 0";
    std::vector<std::string> asked;
    const auto join = read_endpoint_join([&](const char* table, std::size_t) {
        asked.push_back(table);
        const std::string name = table;
        if (name == "tcp")
            return table_of({kTcpListen, kTimeWait});
        if (name == "tcp6")
            return table_of({tcp6});
        if (name == "udp")
            return table_of({kUdpBound});
        return table_of({udp6});
    });
    CHECK(asked == std::vector<std::string>{"tcp", "tcp6", "udp", "udp6"});
    CHECK(join.tables_complete);
    REQUIRE(join.endpoints.size() == 4); // the TIME_WAIT entry holds no descriptor and is not joined
    const auto& tcp = join.endpoints.at(join.index_of.at(12345));
    CHECK(tcp.proto == "tcp");
    CHECK(tcp.local_addr == "127.0.0.1");
    CHECK(tcp.local_port == 8080);
    CHECK(tcp.state == "LISTEN");
    CHECK(join.endpoints.at(join.index_of.at(777)).proto == "tcp6");
    CHECK(join.endpoints.at(join.index_of.at(777)).local_addr == "::1");
    const auto& udp = join.endpoints.at(join.index_of.at(5551));
    CHECK(udp.proto == "udp");
    CHECK(udp.state.empty());
    CHECK(join.endpoints.at(join.index_of.at(9)).proto == "udp6");
    CHECK(join.index_of.count(0) == 0);
}

TEST_CASE("read_endpoint_join: a link-local and a global IPv6 socket join and the tables stay complete",
          "[open_descriptors][agent]") {
    // fe80::1 and 2001:db8::1 as the kernel prints them: the upper 64 bits are not zero.
    const std::string tcp6 =
        "   4: 000080FE000000000000000001000000:01BB B80D0120000000000000000001000000:C351 01 "
        "00000000:00000000 02:000A7C2B 00000000     0        0 888 2 0000000000000000 20 4 30 10 -1";
    const std::string udp6 =
        "   2: B80D0120000000000000000001000000:0035 000080FE000000000000000001000000:9C40 01 "
        "00000000:00000000 00:00000000 00000000     0        0 999 2 0000000000000000 0";
    const auto join = read_endpoint_join([&](const char* table, std::size_t) {
        const std::string name = table;
        return name == "tcp6" ? table_of({tcp6}) : name == "udp6" ? table_of({udp6}) : table_of({});
    });
    CHECK(join.tables_complete);
    REQUIRE(join.endpoints.size() == 2);
    const auto& tcp = join.endpoints.at(join.index_of.at(888));
    CHECK(tcp.proto == "tcp6");
    CHECK(tcp.local_addr == "fe80::1");
    CHECK(tcp.remote_addr == "2001:db8::1");
    const auto& udp = join.endpoints.at(join.index_of.at(999));
    CHECK(udp.proto == "udp6");
    CHECK(udp.local_addr == "2001:db8::1");
    CHECK(udp.remote_addr == "fe80::1");
}

TEST_CASE("read_endpoint_join: what makes a join incomplete", "[open_descriptors][agent]") {
    const auto join_with = [](auto answer_for) {
        return read_endpoint_join([&](const char* table, std::size_t) { return answer_for(std::string{table}); });
    };
    const auto empty_table = [] { return table_of({}); };
    SECTION("an IPv6 table that does not exist is a host without IPv6") {
        const auto join = join_with([&](const std::string& t) {
            return t.back() == '6' ? io_error(ENOENT) : empty_table();
        });
        CHECK(join.tables_complete);
    }
    SECTION("an IPv4 table that does not exist is not") {
        const auto join = join_with([&](const std::string& t) {
            return t == "tcp" ? io_error(ENOENT) : empty_table();
        });
        CHECK_FALSE(join.tables_complete);
    }
    SECTION("a refused table") {
        const auto join = join_with([&](const std::string& t) {
            return t == "udp6" ? io_error(EACCES) : empty_table();
        });
        CHECK_FALSE(join.tables_complete);
    }
    SECTION("a line that is not a line of the table") {
        const auto join = join_with([&](const std::string& t) {
            return t == "udp" ? table_of({kUdpBound, "   2: garbage"}) : empty_table();
        });
        CHECK_FALSE(join.tables_complete);
        CHECK(join.index_of.count(5551) == 1); // the good line is still joined
    }
    SECTION("a last line with no newline is never accepted") {
        const auto join = join_with([&](const std::string& t) {
            if (t != "tcp")
                return empty_table();
            auto text = table_of({kTcpListen});
            text.data.pop_back();
            return text;
        });
        CHECK_FALSE(join.tables_complete);
        CHECK(join.index_of.empty());
    }
    SECTION("a table with no header at all") {
        const auto join = join_with([&](const std::string& t) {
            return t == "tcp" ? ok("") : empty_table();
        });
        CHECK_FALSE(join.tables_complete);
    }
}

#endif // !defined(_WIN32)

// ── LX-10 .. LX-15: caps, budget and errors ─────────────────────────────────

TEST_CASE("LX-10 the per-process cap is partial_descriptor_cap", "[open_descriptors][agent]") {
    FakeProc fake;
    for (std::uint32_t fd = 3; fd < 8; ++fd)
        fake.file(fd, "/f" + std::to_string(fd));
    DescriptorBudget budget;
    budget.per_process = 3;
    const auto p = run(fake, budget);
    CHECK(p.outcome == ProcessOutcome::partial_descriptor_cap);
    CHECK(p.rows.size() == 3);
    CHECK(fake.cap_seen == 3);
    // Exactly at the cap is complete.
    FakeProc exact;
    for (std::uint32_t fd = 3; fd < 6; ++fd)
        exact.file(fd, "/f" + std::to_string(fd));
    CHECK(run(exact, budget).outcome == ProcessOutcome::complete);
}

TEST_CASE("LX-11 the list row cap is partial_list_cap and is shared by every process", "[open_descriptors][agent]") {
    FakeProc fake;
    for (std::uint32_t fd = 3; fd < 8; ++fd)
        fake.file(fd, "/f" + std::to_string(fd));
    DescriptorBudget budget;
    budget.rows_left = 2;
    const auto p = run(fake, budget);
    CHECK(p.outcome == ProcessOutcome::partial_list_cap);
    CHECK(p.rows.size() == 2);
    CHECK(budget.rows_left == 0);
    FakeProc exact;
    exact.file(3, "/a").file(4, "/b");
    DescriptorBudget fit;
    fit.rows_left = 2;
    CHECK(run(exact, fit).outcome == ProcessOutcome::complete);
}

TEST_CASE("LX-12 the list name-byte cap is partial_list_cap", "[open_descriptors][agent]") {
    FakeProc fake;
    fake.file(3, "/abcde").file(4, "/fghij").file(5, "/k");
    DescriptorBudget budget;
    budget.name_bytes_left = 10;
    const auto p = run(fake, budget);
    CHECK(p.outcome == ProcessOutcome::partial_list_cap);
    CHECK(numbers(p) == std::vector<std::uint64_t>{3});
    CHECK(budget.name_bytes_left == 4);
}

TEST_CASE("a process that returns no rows gives its share of the list budget back", "[open_descriptors][agent]") {
    FakeProc fake;
    fake.file(3, "/abcde").file(4, "/fghij");
    fake.stats = {ok(stat_line('S', 1, 111)), ok(stat_line('S', 1, 222))};
    DescriptorBudget budget;
    budget.rows_left = 10;
    budget.name_bytes_left = 100;
    CHECK(run(fake, budget).outcome == ProcessOutcome::changed_during_read);
    CHECK(budget.rows_left == 10);
    CHECK(budget.name_bytes_left == 100);

    // A stop the process reached with those rows is given back with them.
    FakeProc full;
    full.file(3, "/a").file(4, "/b");
    full.stats = {ok(stat_line('S', 1, 111)), ok(stat_line('S', 1, 222))};
    DescriptorBudget small;
    small.rows_left = 1;
    CHECK(run(full, small).outcome == ProcessOutcome::changed_during_read);
    CHECK(small.rows_left == 1);
    CHECK(small.stopped == ListOutcome::listed);
}

TEST_CASE("LX-13 the time budget is partial_time_budget, checked every 64 descriptors", "[open_descriptors][agent]") {
    FakeProc fake;
    for (std::uint32_t fd = 3; fd < 203; ++fd)
        fake.file(fd, "/f");
    std::size_t checks = 0;
    DescriptorBudget budget;
    budget.out_of_time = [&] { return ++checks >= 2; };
    const auto p = run(fake, budget);
    CHECK(p.outcome == ProcessOutcome::partial_time_budget);
    CHECK(p.rows.size() == 128);
    CHECK(checks == 2);
}

TEST_CASE("LX-14 a readdir error mid-walk is partial_enumeration_error with its errno", "[open_descriptors][agent]") {
    FakeProc fake;
    fake.file(3, "/a").file(4, "/b");
    LinuxFdList list;
    list.fds = {3, 4};
    list.err = EIO;
    list.enumeration_error = true;
    fake.list_override = list;
    const auto p = run(fake);
    CHECK(p.outcome == ProcessOutcome::partial_enumeration_error);
    CHECK(p.error == EIO);
    CHECK(p.rows.size() == 2);
}

TEST_CASE("LX-15 a full link buffer keeps the row with an oversized name: partial_name_cap",
          "[open_descriptors][agent]") {
    FakeProc fake;
    fake.file(3, "/a").file(4, std::string(kDescriptorNameCap, 'x'));
    fake.links[4].full = true;
    const auto p = run(fake);
    CHECK(p.outcome == ProcessOutcome::partial_name_cap);
    CHECK(p.rows.size() == 2);
    REQUIRE_FALSE(row_of(p, 4).name.has_value());
    CHECK(row_of(p, 4).name.error() == FieldCause::oversized);
    CHECK(row_of(p, 3).name.has_value());
}

TEST_CASE("LX-15b a cap, the budget or an error outranks partial_name_cap", "[open_descriptors][agent]") {
    SECTION("the time budget") {
        FakeProc fake;
        for (std::uint32_t fd = 3; fd < 100; ++fd)
            fake.file(fd, "/f");
        fake.links[3].full = true;
        DescriptorBudget budget;
        budget.out_of_time = [] { return true; };
        CHECK(run(fake, budget).outcome == ProcessOutcome::partial_time_budget);
    }
    SECTION("the per-process cap") {
        FakeProc fake;
        fake.file(3, "/a").file(4, "/b");
        fake.links[3].full = true;
        DescriptorBudget budget;
        budget.per_process = 1;
        CHECK(run(fake, budget).outcome == ProcessOutcome::partial_descriptor_cap);
    }
    SECTION("an earlier error") {
        FakeProc fake;
        fake.file(3, "/a").file(4, "/b");
        fake.links[3].full = true;
        fake.stats_by_fd[4] = stat_error(EIO);
        const auto p = run(fake);
        CHECK(p.outcome == ProcessOutcome::partial_enumeration_error);
        CHECK(p.error == EIO);
    }
}

TEST_CASE("the list stops at a list cap or the time budget and counts the processes it never reached",
          "[open_descriptors][agent]") {
    PidEnumeration pids;
    pids.pids = {1, 2, 3, 4};
    const auto stopping = [&](ProcessOutcome outcome) {
        return assemble_descriptor_list(pids, {}, {}, [&](std::uint32_t pid, DescriptorBudget& budget, EndpointJoin&) {
            ProcessDescriptors p;
            p.pid = pid;
            p.outcome = pid == 2 ? outcome : ProcessOutcome::complete;
            p.refused = 1;
            detail::note_list_stop(budget, p.outcome); // what a process reports of the list's limits
            return p;
        });
    };
    const auto capped = stopping(ProcessOutcome::partial_list_cap);
    CHECK(capped.outcome == ListOutcome::cut_list_cap);
    CHECK(capped.processes.size() == 2);
    CHECK(capped.not_read == 2);
    CHECK(capped.refused == 2);
    const auto timed = stopping(ProcessOutcome::partial_time_budget);
    CHECK(timed.outcome == ListOutcome::cut_time_budget);
    CHECK(timed.not_read == 2);
    const auto all = stopping(ProcessOutcome::complete);
    CHECK(all.outcome == ListOutcome::listed);
    CHECK(all.processes.size() == 4);
    CHECK(all.not_read == 0);

    DescriptorBudget spent;
    spent.out_of_time = [] { return true; };
    const auto none = assemble_descriptor_list(pids, {}, spent, [](std::uint32_t, DescriptorBudget&, EndpointJoin&) {
        return ProcessDescriptors{};
    });
    CHECK(none.outcome == ListOutcome::cut_time_budget);
    CHECK(none.processes.empty());
    CHECK(none.not_read == 4);
}

TEST_CASE("a process already cut by its own cap or an error still ends the list at the list's cap or time",
          "[open_descriptors][agent]") {
    PidEnumeration pids;
    pids.pids = {1, 2, 3};
    const auto walk = [&](std::vector<FakeProc>& procs, DescriptorBudget budget) {
        return assemble_descriptor_list(
            pids, {}, std::move(budget),
            [&](std::uint32_t pid, DescriptorBudget& left, EndpointJoin& join) {
                return assemble_linux_descriptors(pid, procs[pid - 1].source(), left, join);
            });
    };
    std::vector<FakeProc> procs(3);
    for (auto& proc : procs)
        for (std::uint32_t fd = 3; fd < 7; ++fd)
            proc.file(fd, "/f" + std::to_string(fd));
    const auto stopped_at_first = [](const OpenDescriptorList& list, ListOutcome outcome,
                                     ProcessOutcome first) {
        CHECK(list.outcome == outcome);
        REQUIRE(list.processes.size() == 1);
        CHECK(list.processes[0].outcome == first); // the process names its own first cut
        CHECK(list.not_read == 2);
    };

    SECTION("the per-process cap, then the list's row cap") {
        DescriptorBudget budget;
        budget.per_process = 4; // four of the six are listed: the descriptor cap
        budget.rows_left = 3;   // the fourth finds the list full
        for (std::uint32_t fd = 7; fd < 9; ++fd)
            procs[0].file(fd, "/f" + std::to_string(fd));
        stopped_at_first(walk(procs, budget), ListOutcome::cut_list_cap,
                         ProcessOutcome::partial_descriptor_cap);
    }
    SECTION("a readdir error, then the list's row cap") {
        LinuxFdList listing;
        listing.fds = {3, 4, 5, 6};
        listing.err = EIO;
        listing.enumeration_error = true;
        procs[0].list_override = listing;
        DescriptorBudget budget;
        budget.rows_left = 3;
        stopped_at_first(walk(procs, budget), ListOutcome::cut_list_cap,
                         ProcessOutcome::partial_enumeration_error);
    }
    SECTION("the list's name-byte cap after the per-process cap") {
        DescriptorBudget budget;
        budget.per_process = 4;
        budget.name_bytes_left = 9; // "/f3" "/f4" "/f5" fit; "/f6" does not
        for (std::uint32_t fd = 7; fd < 9; ++fd)
            procs[0].file(fd, "/f" + std::to_string(fd));
        stopped_at_first(walk(procs, budget), ListOutcome::cut_list_cap,
                         ProcessOutcome::partial_descriptor_cap);
    }
    SECTION("the per-process cap, then the time budget") {
        for (std::uint32_t fd = 7; fd < 130; ++fd)
            procs[0].file(fd, "/f");
        DescriptorBudget budget;
        budget.per_process = 100;
        std::size_t checks = 0;
        budget.out_of_time = [&] { return ++checks >= 2; }; // before process 1, then at descriptor 64
        stopped_at_first(walk(procs, budget), ListOutcome::cut_time_budget,
                         ProcessOutcome::partial_descriptor_cap);
    }
    SECTION("the time budget spent in the last process still ends the list as cut") {
        pids.pids = {1};
        for (std::uint32_t fd = 7; fd < 130; ++fd)
            procs[0].file(fd, "/f");
        DescriptorBudget budget;
        budget.per_process = 100;
        std::size_t checks = 0;
        budget.out_of_time = [&] { return ++checks >= 2; };
        const auto list = walk(procs, budget);
        CHECK(list.outcome == ListOutcome::cut_time_budget);
        CHECK(list.not_read == 0);
        CHECK(list.processes.at(0).outcome == ProcessOutcome::partial_descriptor_cap);
    }
}

TEST_CASE("the list: a failed or empty enumeration is failed, more pids than the cap is cut_process_cap",
          "[open_descriptors][agent]") {
    const auto describe = [](std::uint32_t pid, DescriptorBudget&, EndpointJoin&) {
        ProcessDescriptors p;
        p.pid = pid;
        p.outcome = ProcessOutcome::complete;
        return p;
    };
    PidEnumeration failed;
    failed.error = EMFILE;
    failed.pids = {1, 2};
    const auto a = assemble_descriptor_list(failed, {}, {}, describe);
    CHECK(a.outcome == ListOutcome::failed);
    CHECK(a.list_error == EMFILE);
    CHECK(a.processes.empty());
    const auto b = assemble_descriptor_list(PidEnumeration{}, {}, {}, describe);
    CHECK(b.outcome == ListOutcome::failed);
    CHECK(b.list_error == EIO);
    PidEnumeration more;
    more.pids = {1};
    more.more = true;
    const auto c = assemble_descriptor_list(more, {}, {}, describe);
    CHECK(c.outcome == ListOutcome::cut_process_cap);
    CHECK(c.processes.size() == 1);
}

// ── LX-16 .. LX-18: the cause that is kept when the walk goes on or ends early ─

TEST_CASE("LX-16 refused, then the process exits: the first errno and the refusal survive the early return",
          "[open_descriptors][agent]") {
    FakeProc fake;
    fake.file(3, "/a").file(4, "/b");
    fake.links[3] = {.err = EACCES};
    fake.stats = {ok(stat_line()), io_error(ESRCH)};
    const auto p = run(fake);
    CHECK(p.outcome == ProcessOutcome::changed_during_read);
    CHECK(p.error == EACCES);
    CHECK(p.refused == 1);
    CHECK(p.rows.empty());
}

TEST_CASE("LX-17 refused, then the process changes: the refusal survives", "[open_descriptors][agent]") {
    FakeProc fake;
    fake.file(3, "/a").file(4, "/b");
    fake.stats_by_fd[3] = stat_error(EPERM);
    fake.stats = {ok(stat_line('S', 1, 111)), ok(stat_line('S', 1, 222))};
    const auto p = run(fake);
    CHECK(p.outcome == ProcessOutcome::changed_during_read);
    CHECK(p.error == EPERM);
    CHECK(p.refused == 1);
}

TEST_CASE("LX-18 EACCES then ENOENT: the refusal is the cause, the vanished one is only counted",
          "[open_descriptors][agent]") {
    FakeProc fake;
    fake.file(3, "/a").file(4, "/b").file(5, "/c");
    fake.links[3] = {.err = EACCES};
    fake.links[4] = {.err = ENOENT};
    const auto p = run(fake);
    CHECK(p.outcome == ProcessOutcome::partial_enumeration_error);
    CHECK(p.error == EACCES);
    CHECK(p.refused == 1);
    CHECK(p.unlisted == 1);
    CHECK(p.vanished == 1);
    CHECK(numbers(p) == std::vector<std::uint64_t>{5});
}

// ── LX-19: a stat answer is used only for the fields its mask carries ───────

TEST_CASE("LX-19a a stat answer without the type bit gives no row and an error; the others keep theirs",
          "[open_descriptors][agent]") {
    FakeProc fake;
    fake.file(3, "/a").file(4, "/b");
    fake.stats_by_fd[3] = stat_of(kRegular, 1003, 1, kStatxIno | kStatxNlink);
    const auto p = run(fake);
    CHECK(p.outcome == ProcessOutcome::partial_enumeration_error);
    CHECK(p.error == EIO);
    CHECK(p.unlisted == 1);
    CHECK(numbers(p) == std::vector<std::uint64_t>{4});
}

TEST_CASE("LX-19b a stat answer without the inode bit does the same, and such a socket is never joined",
          "[open_descriptors][agent]") {
    EndpointJoin join;
    join.intern(0, listener(1)); // an inode the kernel did not fill reads as 0
    FakeProc fake;
    fake.socket(3, 0).file(4, "/b");
    fake.stats_by_fd[3] = stat_of(kSock, 0, 1, kStatxType | kStatxNlink);
    const auto p = run(fake, join);
    CHECK(p.outcome == ProcessOutcome::partial_enumeration_error);
    CHECK(p.error == EIO);
    CHECK(numbers(p) == std::vector<std::uint64_t>{4});
}

TEST_CASE("LX-19c a stat answer without the link-count bit keeps the row with an unknown link state",
          "[open_descriptors][agent]") {
    FakeProc fake;
    fake.file(3, "/a", 5, 0);
    fake.stats_by_fd[3] = stat_of(kRegular, 5, 0, kStatxType | kStatxIno); // nlink 0 in the struct, bit unset
    const auto p = run(fake);
    CHECK(p.outcome == ProcessOutcome::complete);
    CHECK(row_of(p, 3).link_state == LinkState::unknown);
}

TEST_CASE("LX-19d a link count is read only when its bit is set", "[open_descriptors][agent]") {
    FakeProc fake;
    fake.file(3, "/a", 5, 0).file(4, "/b", 6, 2);
    const auto p = run(fake);
    CHECK(row_of(p, 3).link_state == LinkState::unlinked);
    CHECK(row_of(p, 4).link_state == LinkState::linked);
}

TEST_CASE("a stat call that fails for another cause is an error and the walk goes on", "[open_descriptors][agent]") {
    FakeProc fake;
    fake.file(3, "/a").file(4, "/b");
    fake.stats_by_fd[3] = stat_error(EIO);
    const auto p = run(fake);
    CHECK(p.outcome == ProcessOutcome::partial_enumeration_error);
    CHECK(p.error == EIO);
    CHECK(numbers(p) == std::vector<std::uint64_t>{4});
}

// ── the model fields the Windows listing fills ──────────────────────────────

TEST_CASE("the endpoint states keep their numbers and the per-process Windows fields start empty",
          "[open_descriptors][agent]") {
    static_assert(static_cast<int>(EndpointState::none) == 0);
    static_assert(static_cast<int>(EndpointState::joined) == 1);
    static_assert(static_cast<int>(EndpointState::not_ip) == 2);
    static_assert(static_cast<int>(EndpointState::not_in_tables) == 3);
    static_assert(static_cast<int>(EndpointState::unavailable) == 4);
    static_assert(static_cast<int>(EndpointState::pid_only) == 5);
    const ProcessDescriptors process;
    CHECK(process.pid_endpoints.empty());
    CHECK(process.stalled == 0);
}
