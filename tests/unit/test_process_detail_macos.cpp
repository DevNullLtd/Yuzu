/**
 * test_process_detail_macos.cpp -- the macOS side of the process detail read over plain record
 * mirrors: the field mapping, the errno classes, the rusage bracket, the descriptor count and the
 * pid list. No libproc header, so it runs on every host.
 */

#include <catch2/catch_test_macros.hpp>

#include <process_detail.hpp>

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <vector>

using yuzu::shared::Field;
using yuzu::shared::FieldCause;
using yuzu::shared::kFdCountCap;
using yuzu::shared::MacArch;
using yuzu::shared::MacFdList;
using yuzu::shared::MacHostFacts;
using yuzu::shared::MacProcSource;
using yuzu::shared::MacRusage;
using yuzu::shared::MacTaskAll;
using yuzu::shared::ProcAccessTally;
using yuzu::shared::ProcArch;
using yuzu::shared::ProcessDetail;
using yuzu::shared::ProcState;
using yuzu::shared::RowOutcome;
using yuzu::shared::MacBsd;

namespace {

using Order = std::vector<std::string>;

MacTaskAll task_failed(int err) {
    MacTaskAll t;
    t.err = err;
    return t;
}

/// The BSD record of another process: pid 1's child, started at the same second as task().
MacBsd bsd_info(std::uint32_t status) {
    MacBsd b;
    b.ppid = 1;
    b.uid = 0;
    b.ruid = 0;
    b.status = status;
    b.tdev = yuzu::shared::kMacNoDevice;
    b.start_sec = 1'700'000'000;
    b.start_usec = 250'000;
    b.name = "other";
    return b;
}

const MacRusage kRusage{0, 1000, 5000, 10, 20};

MacTaskAll task() {
    MacTaskAll t;
    t.ppid = 1;
    t.uid = 501;
    t.ruid = 502;
    t.status = 2;
    t.tdev = 268435457;
    t.start_sec = 1'700'000'000;
    t.start_usec = 250'000;
    t.resident = 8192;
    t.total_user = 6000;
    t.total_system = 3000;
    t.threadnum = 4;
    t.name = "a|b";
    return t;
}

struct FakeMac {
    std::vector<MacRusage> rusage{kRusage}; ///< answered in order; the last repeats
    MacTaskAll taskall = task();
    MacFdList fds{0, 12, 64};
    MacArch arch{0, yuzu::shared::kMacCpuArm64};
    MacHostFacts host{125, 3};
    std::vector<MacBsd> bsd{MacBsd{.err = EPERM}}; ///< answered in order; the last repeats
    yuzu::shared::MacSessionId session{0, 77};
    std::size_t rusage_calls{0};
    std::size_t bsd_calls{0};
    std::size_t other_calls{0};
    std::vector<std::string> order; ///< every read, in the order it was made
};

struct Assembled {
    RowOutcome outcome{};
    ProcessDetail row;
    ProcAccessTally tally;
};

Assembled assemble(FakeMac& fake, std::uint32_t pid = 900) {
    MacProcSource source;
    source.rusage = [&fake](std::uint32_t) {
        fake.order.emplace_back("rusage");
        return fake.rusage[std::min(fake.rusage_calls++, fake.rusage.size() - 1)];
    };
    source.taskall = [&fake](std::uint32_t) {
        ++fake.other_calls;
        fake.order.emplace_back("task");
        return fake.taskall;
    };
    source.fds = [&fake](std::uint32_t) {
        ++fake.other_calls;
        fake.order.emplace_back("fds");
        return fake.fds;
    };
    source.arch = [&fake](std::uint32_t) {
        ++fake.other_calls;
        fake.order.emplace_back("arch");
        return fake.arch;
    };
    source.session = [&fake](std::uint32_t) {
        ++fake.other_calls;
        fake.order.emplace_back("session");
        return fake.session;
    };
    source.bsd = [&fake](std::uint32_t) {
        fake.order.emplace_back("bsd");
        return fake.bsd[std::min(fake.bsd_calls++, fake.bsd.size() - 1)];
    };
    Assembled a;
    a.outcome = yuzu::shared::assemble_macos_row(pid, source, fake.host, a.row, a.tally);
    return a;
}

template <typename T> std::optional<T> got(const Field<T>& field) {
    return field ? std::optional<T>{*field} : std::nullopt;
}

template <typename T> std::optional<FieldCause> cause(const Field<T>& field) {
    return field ? std::nullopt : std::optional<FieldCause>{field.error()};
}

bool every_field_is(const ProcessDetail& d, FieldCause expected) {
    ProcessDetail copy = d;
    bool all = true;
    yuzu::shared::for_each_field(copy, [&](const auto& f) { all = all && cause(f) == expected; });
    return all;
}

} // namespace

TEST_CASE("macos: four good records give every macOS field", "[process_detail][agent]") {
    FakeMac fake;
    const auto a = assemble(fake);
    REQUIRE(a.outcome == RowOutcome::row);
    CHECK(a.row.pid == 900u);
    CHECK(a.row.name == "a_b");
    CHECK(got(a.row.ppid) == 1u);
    CHECK(got(a.row.start_token) == 1000u);
    CHECK(got(a.row.start_unix_ms) == 1'700'000'000'250);
    CHECK(got(a.row.cpu_time_100ns) == 3750u);
    CHECK(got(a.row.resident_bytes) == 8192u);
    CHECK(got(a.row.private_bytes) == 5000u);
    CHECK(got(a.row.threads) == 4u);
    CHECK(got(a.row.handles) == 12u);
    CHECK(got(a.row.io_read_bytes) == 10u);
    CHECK(got(a.row.io_write_bytes) == 20u);
    CHECK(got(a.row.state) == ProcState::running);
    CHECK(got(a.row.controlling_tty) == 268435457u);
    CHECK(got(a.row.real_uid) == 502u);
    CHECK(got(a.row.effective_uid) == 501u);
    CHECK(got(a.row.arch) == ProcArch::arm64);
    CHECK(got(a.row.session_id) == 77u);
    CHECK(cause(a.row.integrity_rid) == FieldCause::unsupported);
    CHECK(cause(a.row.elevated) == FieldCause::unsupported);
    CHECK(cause(a.row.owner_sid) == FieldCause::unsupported);
    CHECK(a.tally.refused == 0);
}

TEST_CASE("macos: CPU time goes through the timebase and saturates", "[process_detail][agent]") {
    FakeMac fake;
    fake.host = {1, 1};
    CHECK(got(assemble(fake).row.cpu_time_100ns) == 90u);
    fake.taskall.total_user = std::numeric_limits<std::uint64_t>::max();
    CHECK(got(assemble(fake).row.cpu_time_100ns) ==
          std::numeric_limits<std::uint64_t>::max() / 100);
}

TEST_CASE("macos: CPU time has a value natively and no source under translation",
          "[process_detail][agent]") {
    FakeMac fake;
    fake.host = {125, 3, false};
    CHECK(got(assemble(fake).row.cpu_time_100ns) == 3750u); // 9000 ticks * 125 / 3 = 375000 ns
    fake.host = {125, 3, true};
    const auto a = assemble(fake);
    REQUIRE(a.outcome == RowOutcome::row);
    CHECK(cause(a.row.cpu_time_100ns) == FieldCause::unsupported);
    CHECK(got(a.row.resident_bytes) == 8192u);
}

TEST_CASE("macos: process status, CPU type and no controlling terminal",
          "[process_detail][agent]") {
    const std::vector<std::pair<std::uint32_t, ProcState>> states{
        {1, ProcState::idle},    {2, ProcState::running}, {3, ProcState::sleeping},
        {4, ProcState::stopped}, {5, ProcState::zombie},  {99, ProcState::unknown}};
    for (const auto& [status, state] : states) {
        FakeMac fake;
        fake.taskall.status = status;
        CHECK(got(assemble(fake).row.state) == state);
    }
    const std::vector<std::pair<std::int32_t, ProcArch>> types{
        {0x01000007, ProcArch::x64}, {0x0100000c, ProcArch::arm64}, {7, ProcArch::x86},
        {12, ProcArch::arm},         {18, ProcArch::unknown}};
    for (const auto& [type, arch] : types) {
        FakeMac fake;
        fake.arch.cputype = type;
        CHECK(got(assemble(fake).row.arch) == arch);
    }
    FakeMac fake;
    fake.taskall.tdev = yuzu::shared::kMacNoDevice;
    CHECK(got(assemble(fake).row.controlling_tty) == 0u);
}

TEST_CASE("macos: the descriptor count, and a list that filled its buffer",
          "[process_detail][agent]") {
    FakeMac fake;
    fake.fds = {0, 0, 20};
    CHECK(got(assemble(fake).row.handles) == 0u);
    fake.fds = {0, 20, 20};
    CHECK(cause(assemble(fake).row.handles) == FieldCause::unreadable);
    fake.fds = {0, static_cast<std::uint32_t>(kFdCountCap),
                static_cast<std::uint32_t>(kFdCountCap)};
    CHECK(cause(assemble(fake).row.handles) == FieldCause::oversized);
}

TEST_CASE("macos: a failed descriptor list marks only handles", "[process_detail][agent]") {
    const std::vector<std::pair<int, FieldCause>> cases{{EPERM, FieldCause::permission_denied},
                                                        {ESRCH, FieldCause::exited},
                                                        {EIO, FieldCause::unreadable}};
    for (const auto& [err, expected] : cases) {
        FakeMac fake;
        fake.fds = {err, 0, 0};
        const auto a = assemble(fake);
        REQUIRE(a.outcome == RowOutcome::row);
        CHECK(cause(a.row.handles) == expected);
        CHECK(got(a.row.threads) == 4u);
        CHECK(got(a.row.arch) == ProcArch::arm64);
        CHECK(a.tally.refused == (err == EPERM ? 1u : 0u));
    }
}

TEST_CASE("macos: a failed first rusage with no BSD record settles the row and reads nothing else",
          "[process_detail][agent]") {
    FakeMac gone;
    gone.rusage = {{ESRCH}};
    CHECK(assemble(gone).outcome == RowOutcome::exited);
    CHECK(gone.other_calls == 0);

    FakeMac refused;
    refused.rusage = {{EPERM}};
    const auto a = assemble(refused);
    REQUIRE(a.outcome == RowOutcome::unidentified);
    CHECK(every_field_is(a.row, FieldCause::permission_denied));
    CHECK(cause(a.row.owner_sid) == FieldCause::permission_denied);
    CHECK(a.tally.refused == 1);

    FakeMac missing;
    missing.rusage = {{ENOENT}};
    const auto b = assemble(missing);
    REQUIRE(b.outcome == RowOutcome::unidentified);
    CHECK(every_field_is(b.row, FieldCause::unreadable));
}

TEST_CASE("macos: an empty size probe is no descriptor only when the call set no errno",
          "[process_detail][agent]") {
    FakeMac none;
    none.fds = yuzu::shared::settle_mac_fd_probe(0, 0);
    const auto a = assemble(none);
    REQUIRE(a.outcome == RowOutcome::row);
    REQUIRE(a.row.handles.has_value());
    CHECK(*a.row.handles == 0u);

    CHECK(yuzu::shared::settle_mac_fd_probe(0, EPERM).err == EPERM);
    CHECK(yuzu::shared::settle_mac_fd_probe(0, ESRCH).err == ESRCH);
    CHECK(yuzu::shared::settle_mac_fd_probe(-1, 0).err == EIO);
    FakeMac refused;
    refused.fds = yuzu::shared::settle_mac_fd_probe(0, EPERM);
    CHECK(cause(assemble(refused).row.handles) == FieldCause::permission_denied);
}

TEST_CASE("macos: a failed closing rusage is never torn", "[process_detail][agent]") {
    FakeMac refused;
    refused.rusage = {kRusage, {EPERM}};
    const auto a = assemble(refused);
    REQUIRE(a.outcome == RowOutcome::unidentified);
    CHECK(a.row.name.empty());
    CHECK(every_field_is(a.row, FieldCause::permission_denied));
    CHECK(a.tally.refused == 1);

    FakeMac broken;
    broken.rusage = {kRusage, {EIO}};
    const auto b = assemble(broken);
    REQUIRE(b.outcome == RowOutcome::unidentified);
    CHECK(every_field_is(b.row, FieldCause::unreadable));

    FakeMac gone;
    gone.rusage = {kRusage, {ESRCH}};
    CHECK(assemble(gone).outcome == RowOutcome::exited);
}

TEST_CASE("macos: a refused read is counted when the closing rusage ends the row",
          "[process_detail][agent]") {
    FakeMac task_only;
    task_only.taskall = task_failed(EPERM);
    task_only.rusage = {kRusage, {ESRCH}};
    const auto a = assemble(task_only);
    CHECK(a.outcome == RowOutcome::exited);
    CHECK(a.tally.refused == 1);

    FakeMac all_three;
    all_three.taskall = task_failed(EPERM);
    all_three.fds = {EPERM, 0, 0};
    all_three.arch = {EPERM, 0};
    all_three.rusage = {kRusage, {ESRCH}};
    const auto b = assemble(all_three);
    CHECK(b.outcome == RowOutcome::exited);
    CHECK(b.tally.refused == 3);
}

TEST_CASE("macos: a different start stamp is torn", "[process_detail][agent]") {
    FakeMac fake;
    fake.rusage = {kRusage, {0, 1001, 5000, 10, 20}};
    CHECK(assemble(fake).outcome == RowOutcome::torn);
}

TEST_CASE("macos: a refused task read marks only its own fields", "[process_detail][agent]") {
    FakeMac fake;
    fake.taskall = task_failed(EPERM);
    const auto a = assemble(fake);
    REQUIRE(a.outcome == RowOutcome::row);
    for (const auto& c : {cause(a.row.ppid), cause(a.row.start_unix_ms),
                          cause(a.row.cpu_time_100ns), cause(a.row.resident_bytes),
                          cause(a.row.threads), cause(a.row.state), cause(a.row.controlling_tty),
                          cause(a.row.real_uid), cause(a.row.effective_uid)})
        CHECK(c == FieldCause::permission_denied);
    CHECK(got(a.row.start_token) == 1000u);
    CHECK(got(a.row.private_bytes) == 5000u);
    CHECK(got(a.row.handles) == 12u);
    CHECK(got(a.row.arch) == ProcArch::arm64);
    CHECK(a.tally.refused == 1);
}

TEST_CASE("macos: a zombie is listed from its BSD record, inside the rusage bracket",
          "[process_detail][agent]") {
    FakeMac fake;
    fake.taskall = task_failed(ESRCH);
    fake.fds = {ESRCH, 0, 0};
    fake.arch = {ESRCH, 0};
    fake.bsd = {bsd_info(5)};
    const auto a = assemble(fake);
    REQUIRE(a.outcome == RowOutcome::row);
    CHECK(fake.order == Order{"rusage", "task", "bsd", "fds", "arch", "session", "rusage"});
    CHECK(a.row.name == "other");
    CHECK(got(a.row.state) == ProcState::zombie);
    CHECK(got(a.row.ppid) == 1u);
    for (const auto& c : {cause(a.row.cpu_time_100ns), cause(a.row.resident_bytes),
                          cause(a.row.threads), cause(a.row.handles), cause(a.row.arch)})
        CHECK(c == FieldCause::exited);
    CHECK(got(a.row.start_token) == 1000u);
    CHECK(a.tally.refused == 0);

    FakeMac unread;
    unread.taskall = task_failed(ESRCH);
    CHECK(assemble(unread).outcome == RowOutcome::exited); // no BSD record: no row
}

TEST_CASE("macos: the session id is read inside the bracket and pid 0 has none",
          "[process_detail][agent]") {
    FakeMac fake;
    const auto a = assemble(fake);
    REQUIRE(a.outcome == RowOutcome::row);
    CHECK(fake.order == Order{"rusage", "task", "fds", "arch", "session", "rusage"});
    CHECK(got(a.row.session_id) == 77u);

    fake.session = {ESRCH, 0};
    CHECK(cause(assemble(fake).row.session_id) == FieldCause::exited);
    fake.session = {EPERM, 0};
    const auto refused = assemble(fake);
    CHECK(cause(refused.row.session_id) == FieldCause::permission_denied);
    CHECK(refused.tally.refused == 1);

    FakeMac kernel;
    const auto k = assemble(kernel, 0); // getsid(0) would answer for the caller
    REQUIRE(k.outcome == RowOutcome::row);
    CHECK(cause(k.row.session_id) == FieldCause::unsupported);
    CHECK(kernel.order == Order{"rusage", "task", "fds", "arch", "rusage"});
}

TEST_CASE("macos: an exit stamp at the first read is a zombie, at the closing read exited",
          "[process_detail][agent]") {
    MacRusage stamped = kRusage;
    stamped.exit_abstime = 2000;

    FakeMac zombie;
    zombie.rusage = {stamped};
    zombie.bsd = {bsd_info(5)};
    const auto a = assemble(zombie);
    REQUIRE(a.outcome == RowOutcome::row);
    CHECK(zombie.order == Order{"rusage", "bsd", "fds", "arch", "session", "rusage"});
    CHECK(got(a.row.state) == ProcState::zombie);
    CHECK(cause(a.row.resident_bytes) == FieldCause::exited);

    FakeMac unread;
    unread.rusage = {stamped};
    CHECK(assemble(unread).outcome == RowOutcome::exited);

    FakeMac during;
    during.rusage = {kRusage, stamped};
    CHECK(assemble(during).outcome == RowOutcome::exited);
}

TEST_CASE("macos: a refused task read is filled from the BSD record and stays counted",
          "[process_detail][agent]") {
    FakeMac fake;
    fake.taskall = task_failed(EPERM);
    fake.bsd = {bsd_info(3)};
    const auto a = assemble(fake);
    REQUIRE(a.outcome == RowOutcome::row);
    CHECK(fake.order == Order{"rusage", "task", "bsd", "fds", "arch", "session", "rusage"});
    CHECK(a.row.name == "other");
    CHECK(got(a.row.ppid) == 1u);
    CHECK(got(a.row.real_uid) == 0u);
    CHECK(got(a.row.effective_uid) == 0u);
    CHECK(got(a.row.state) == ProcState::sleeping);
    CHECK(got(a.row.controlling_tty) == 0u);
    CHECK(got(a.row.start_unix_ms) == 1'700'000'000'250);
    for (const auto& c :
         {cause(a.row.cpu_time_100ns), cause(a.row.resident_bytes), cause(a.row.threads)})
        CHECK(c == FieldCause::permission_denied);
    CHECK(a.tally.refused == 1);
}

TEST_CASE("macos: with no rusage stamp the row lies between two BSD reads",
          "[process_detail][agent]") {
    FakeMac fake;
    fake.rusage = {{EPERM}};
    fake.bsd = {bsd_info(2)};
    const auto a = assemble(fake);
    REQUIRE(a.outcome == RowOutcome::row);
    CHECK(fake.order == Order{"rusage", "bsd", "fds", "arch", "session", "bsd"});
    CHECK(a.row.name == "other");
    CHECK(got(a.row.state) == ProcState::running);
    CHECK(got(a.row.handles) == 12u);
    for (const auto& c : {cause(a.row.start_token), cause(a.row.private_bytes),
                          cause(a.row.io_read_bytes), cause(a.row.io_write_bytes),
                          cause(a.row.cpu_time_100ns), cause(a.row.resident_bytes),
                          cause(a.row.threads)})
        CHECK(c == FieldCause::permission_denied);
    CHECK(a.tally.refused == 1);

    FakeMac zombie;
    zombie.rusage = {{ESRCH}};
    zombie.bsd = {bsd_info(5)};
    const auto z = assemble(zombie);
    REQUIRE(z.outcome == RowOutcome::row);
    CHECK(got(z.row.state) == ProcState::zombie);
    CHECK(cause(z.row.start_token) == FieldCause::exited);
    CHECK(cause(z.row.resident_bytes) == FieldCause::exited);
}

TEST_CASE("macos: the closing BSD read decides a row with no rusage stamp",
          "[process_detail][agent]") {
    const auto closing = [](MacBsd last) {
        FakeMac fake;
        fake.rusage = {{EPERM}};
        fake.bsd = {bsd_info(2), std::move(last)};
        return assemble(fake);
    };
    CHECK(closing(MacBsd{.err = ESRCH}).outcome == RowOutcome::exited);
    MacBsd second = bsd_info(2);
    ++second.start_sec;
    CHECK(closing(second).outcome == RowOutcome::torn);
    MacBsd microsecond = bsd_info(2);
    ++microsecond.start_usec;
    CHECK(closing(microsecond).outcome == RowOutcome::torn);
    const auto failed = closing(MacBsd{.err = EIO});
    REQUIRE(failed.outcome == RowOutcome::unidentified);
    CHECK(every_field_is(failed.row, FieldCause::unreadable));

    FakeMac gone;
    gone.rusage = {{ESRCH}};
    gone.bsd = {MacBsd{.err = ESRCH}};
    CHECK(assemble(gone).outcome == RowOutcome::exited);
    CHECK(gone.order == Order{"rusage", "bsd"});
}

TEST_CASE("macos: a failed architecture read marks only arch", "[process_detail][agent]") {
    FakeMac fake;
    fake.arch = {EIO, 0};
    const auto a = assemble(fake);
    REQUIRE(a.outcome == RowOutcome::row);
    CHECK(cause(a.row.arch) == FieldCause::unreadable);
    CHECK(got(a.row.handles) == 12u);
    CHECK(got(a.row.threads) == 4u);
}

TEST_CASE("macos: a named pid the OS answers ESRCH for is no row, and EPERM is a refused row",
          "[process_detail][agent]") {
    const auto pids = yuzu::shared::single_pid_enumeration(900);
    const auto list_of = [&](FakeMac& fake) {
        return yuzu::shared::assemble_posix_list(
            pids, [] { return false; },
            [&](std::uint32_t pid, ProcessDetail& row, ProcAccessTally& tally) {
                MacProcSource source;
                source.rusage = [&fake](std::uint32_t) { return fake.rusage.front(); };
                source.bsd = [&fake](std::uint32_t) { return fake.bsd.front(); };
                return yuzu::shared::assemble_macos_row(pid, source, fake.host, row, tally);
            });
    };
    FakeMac gone;
    gone.rusage = {{ESRCH}};
    const auto absent = list_of(gone);
    CHECK(absent.listed);
    CHECK(absent.rows.empty());
    CHECK(absent.exited == 1);

    FakeMac refused;
    refused.rusage = {{EPERM}};
    const auto denied = list_of(refused);
    REQUIRE(denied.rows.size() == 1);
    CHECK(denied.rows[0].pid == 900u);
    CHECK(every_field_is(denied.rows[0], FieldCause::permission_denied));
    CHECK(denied.refused == 1);
}

TEST_CASE("macos: a full pid buffer is the row cap; a failed call is not a list",
          "[process_detail][agent]") {
    const std::vector<int> buf{0, 1, -1, 7, 9};
    const auto full = yuzu::shared::settle_mac_pid_list(5, 0, buf, 4);
    CHECK(full.pids == std::vector<std::uint32_t>{0, 1, 7});
    CHECK(full.more);
    CHECK(full.error == 0);

    const auto within = yuzu::shared::settle_mac_pid_list(5, 0, buf, 5);
    CHECK(within.pids == std::vector<std::uint32_t>{0, 1, 7, 9});
    CHECK_FALSE(within.more);

    CHECK(yuzu::shared::settle_mac_pid_list(-1, EPERM, buf, 4).error == EPERM);
    CHECK(yuzu::shared::settle_mac_pid_list(0, 0, buf, 4).error == EIO);
}
