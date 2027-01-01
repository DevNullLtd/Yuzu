/**
 * test_process_detail_linux.cpp -- the Linux side of the process detail read: the /proc parsers, the
 * row assembly over an injected source, and the pid list assembly. Fixture strings only, so it runs
 * on every host; the cases that need a real directory are POSIX-only.
 */

#include <catch2/catch_test_macros.hpp>

#include <process_detail.hpp>

#include "test_helpers.hpp"

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace pp = yuzu::shared::proc_perf;
using yuzu::shared::FdCount;
using yuzu::shared::Field;
using yuzu::shared::FieldCause;
using yuzu::shared::LinuxHostFacts;
using yuzu::shared::LinuxProcSource;
using yuzu::shared::ListFault;
using yuzu::shared::PidEnumeration;
using yuzu::shared::ProcAccessTally;
using yuzu::shared::ProcessDetail;
using yuzu::shared::ProcessDetailList;
using yuzu::shared::ProcState;
using yuzu::shared::RawRead;
using yuzu::shared::RowOutcome;

namespace {

// pid, comm, then fields 3.. : state ppid pgrp session tty_nr tpgid flags minflt cminflt majflt
// cmajflt utime stime cutime cstime priority nice num_threads itrealvalue starttime vsize rss ...
const std::string kStat = "4242 (bash) S 4200 4242 4100 34816 4242 4194304 100 0 0 0 250 50 0 0 "
                          "20 0 3 0 987654 12345678 2048 18446744073709551615 1 1\n";

const std::string kStatus = "Name:\tbash\nUid:\t1000\t1001\t1000\t1000\nRssAnon:\t     512 kB\n";
const std::string kIo = "rchar: 9\nread_bytes: 4096\nwrite_bytes: 0\ncancelled_write_bytes: 7\n";
const LinuxHostFacts kHost{100, 4096, std::int64_t{1'700'000'000'000}};
const std::function<bool()> never = [] { return false; };

std::string replaced(std::string text, const std::string& from, const std::string& to) {
    text.replace(text.find(from), from.size(), to);
    return text;
}

RawRead ok(std::string data) { return {RawRead::Err::none, 0, std::move(data)}; }
RawRead io_error(int err) { return {RawRead::Err::io, err, {}}; }
RawRead failed(RawRead::Err error) { return {error, 0, {}}; }

/// Answers each file name from its own list, in order; the last answer repeats. It honours the cap
/// it is asked with, as the bound reader does.
struct FakeProc {
    std::map<std::string, std::vector<RawRead>> reads{
        {"stat", {ok(kStat)}}, {"status", {ok(kStatus)}}, {"io", {ok(kIo)}}};
    FdCount fds{.count = 7};
    std::map<std::string, std::size_t> calls;
    std::map<std::string, std::size_t> caps; ///< the largest cap each name was asked with
    FakeProc* thread{nullptr}; ///< what live_thread() answers
    int thread_asked{0};

    LinuxProcSource source() {
        LinuxProcSource s;
        s.read = [this](const char* name, std::size_t cap) {
            caps[name] = std::max(caps[name], cap);
            const auto& answers = reads.at(name);
            const RawRead& answer = answers[std::min(calls[name]++, answers.size() - 1)];
            return answer.data.size() > cap ? failed(RawRead::Err::oversized) : answer;
        };
        s.count_fds = [this] { return fds; };
        s.live_thread = [this]() -> std::optional<yuzu::shared::LinuxThreadSource> {
            ++thread_asked;
            if (thread == nullptr)
                return std::nullopt;
            return static_cast<yuzu::shared::LinuxThreadSource>(thread->source());
        };
        return s;
    }
};

struct Assembled {
    RowOutcome outcome{};
    ProcessDetail row;
    ProcAccessTally tally;
};

Assembled assemble(FakeProc& fake) {
    Assembled a;
    a.outcome = yuzu::shared::assemble_linux_row(4242, fake.source(), kHost, a.row, a.tally);
    return a;
}

template <typename T> std::optional<FieldCause> cause(const Field<T>& field) {
    return field ? std::nullopt : std::optional<FieldCause>{field.error()};
}

/// The value, or nothing: comparing a Field with a value directly is ambiguous in C++20.
template <typename T> std::optional<T> got(const Field<T>& field) {
    return field ? std::optional<T>{*field} : std::nullopt;
}

// The structured binding pins the member count: a new member breaks the build here.
std::vector<std::optional<FieldCause>> causes(const ProcessDetail& d) {
    const auto& [pid, name, ppid, start_token, start_unix_ms, cpu, resident, private_bytes, threads,
                 handles, io_read, io_write, state, session, tty, real_uid, effective_uid, rid,
                 elevated, arch, owner_sid] = d;
    return {cause(ppid),          cause(start_token), cause(start_unix_ms), cause(cpu),
            cause(resident),      cause(private_bytes), cause(threads),     cause(handles),
            cause(io_read),       cause(io_write),    cause(state),         cause(session),
            cause(tty),           cause(real_uid),    cause(effective_uid), cause(rid),
            cause(elevated),      cause(arch),        cause(owner_sid)};
}

bool every_field_is(const ProcessDetail& d, FieldCause expected) {
    const auto all = causes(d);
    return std::all_of(all.begin(), all.end(), [&](const auto& c) { return c == expected; });
}

} // namespace

TEST_CASE("stat: a well-formed line yields every field the row needs", "[process_detail][agent]") {
    const auto s = pp::parse_linux_pid_stat_fields(kStat);
    REQUIRE(s);
    CHECK(s->name == "bash");
    CHECK(s->state == 'S');
    CHECK(s->ppid == 4200u);
    CHECK(s->session == 4100u);
    CHECK(s->tty_nr == 34816u);
    CHECK(s->flags == 4194304u);
    CHECK(s->utime == 250u);
    CHECK(s->stime == 50u);
    CHECK(s->num_threads == 3u);
    CHECK(s->starttime == 987654u);
    CHECK(s->rss_pages == 2048);
}

TEST_CASE("stat: a comm holding spaces, a ')' and a newline still parses",
          "[process_detail][agent]") {
    const std::string text = replaced(kStat, "(bash)", "(a) b\n(c))");
    const auto s = pp::parse_linux_pid_stat_fields(text);
    REQUIRE(s);
    CHECK(s->name == "a) b\\n(c)");
    CHECK(s->ppid == 4200u);
    REQUIRE(s->starttime);
    CHECK(s->starttime == yuzu::shared::parse_stat_start_ticks(text));
    CHECK(pp::parse_linux_pid_stat_fields(kStat)->starttime ==
          yuzu::shared::parse_stat_start_ticks(kStat));
}

TEST_CASE("stat: empty, truncated and diagnostic text are not a stat line",
          "[process_detail][agent]") {
    CHECK_FALSE(pp::parse_linux_pid_stat_fields(""));
    CHECK_FALSE(pp::parse_linux_pid_stat_fields(kStat.substr(0, kStat.find(" 987654"))));
    CHECK_FALSE(pp::parse_linux_pid_stat_fields("No such process"));
}

TEST_CASE("stat: a malformed state or tty token leaves only that member empty",
          "[process_detail][agent]") {
    const std::string text = replaced(replaced(kStat, ") S ", ") SS "), " 34816 ", " tty ");
    const auto s = pp::parse_linux_pid_stat_fields(text);
    REQUIRE(s);
    CHECK_FALSE(s->state);
    CHECK_FALSE(s->tty_nr);
    CHECK(s->ppid == 4200u);

    const auto clean = pp::parse_linux_pid_stat(4242, kStat, 100, 4096);
    const auto dirty = pp::parse_linux_pid_stat(4242, text, 100, 4096);
    REQUIRE(clean);
    REQUIRE(dirty);
    CHECK(dirty->name == clean->name);
    CHECK(dirty->cpu_100ns == clean->cpu_100ns);
    CHECK(dirty->create_time_100ns == clean->create_time_100ns);
    CHECK(dirty->ws_bytes == clean->ws_bytes);
    CHECK(dirty->is_kthread == clean->is_kthread);
}

TEST_CASE("stat: a utime above 2^64 - 1 leaves utime empty", "[process_detail][agent]") {
    const auto s =
        pp::parse_linux_pid_stat_fields(replaced(kStat, " 250 ", " 18446744073709551616 "));
    REQUIRE(s);
    CHECK_FALSE(s->utime);
    CHECK(s->stime == 50u);
}

TEST_CASE("status: the uid pair and RssAnon; the first Uid line wins", "[process_detail][agent]") {
    const auto f = yuzu::shared::parse_linux_status_fields(kStatus + "Uid:\t5\t6\n");
    CHECK(f.real_uid == 1000u);
    CHECK(f.effective_uid == 1001u);
    CHECK(f.rss_anon_bytes == 512u * 1024u);
}

TEST_CASE("status: a Groups line of 65,536 gids before RssAnon still yields RssAnon",
          "[process_detail][agent]") {
    std::string text = "Uid:\t1\t1\t1\t1\nGroups:\t";
    for (int i = 0; i < 65536; ++i)
        text += "4294967295 ";
    text += "\nRssAnon:\t     512 kB\n";
    CHECK(text.size() < yuzu::shared::kStatusCap);
    CHECK(yuzu::shared::parse_linux_status_fields(text).rss_anon_bytes == 512u * 1024u);
}

TEST_CASE("status: a short or non-numeric Uid line leaves both uids empty",
          "[process_detail][agent]") {
    for (const char* text : {"Uid:\t1000\n", "Uid:\t1000\tx\n", "", "No such process\n"}) {
        const auto f = yuzu::shared::parse_linux_status_fields(text);
        CHECK_FALSE(f.real_uid);
        CHECK_FALSE(f.effective_uid);
        CHECK_FALSE(f.rss_anon_bytes);
    }
}

TEST_CASE("io: block I/O bytes; 0 is a value, a missing or cut line is not",
          "[process_detail][agent]") {
    const auto f = yuzu::shared::parse_linux_io_fields(kIo);
    CHECK(f.read_bytes == 4096u);
    CHECK(f.write_bytes == 0u);
    const auto zero = yuzu::shared::parse_linux_io_fields("read_bytes: 0\nwrite_bytes: 5");
    CHECK(zero.read_bytes == 0u);
    CHECK_FALSE(zero.write_bytes);
    FakeProc fake;
    fake.reads["io"] = {ok("write_bytes: 5\n")};
    const auto a = assemble(fake);
    CHECK(cause(a.row.io_read_bytes) == FieldCause::unreadable);
    CHECK(got(a.row.io_write_bytes) == 5u);
}

TEST_CASE("assemble: good sources give every Linux field a value", "[process_detail][agent]") {
    FakeProc fake;
    const auto a = assemble(fake);
    REQUIRE(a.outcome == RowOutcome::row);
    CHECK(a.row.pid == 4242u);
    CHECK(a.row.name == "bash");
    CHECK(got(a.row.ppid) == 4200u);
    CHECK(got(a.row.start_token) == 987654u);
    CHECK(got(a.row.start_unix_ms) == 1'700'000'000'000 + 9'876'540);
    CHECK(got(a.row.cpu_time_100ns) == 300u * 100'000u);
    CHECK(got(a.row.resident_bytes) == 2048u * 4096u);
    CHECK(got(a.row.private_bytes) == 512u * 1024u);
    CHECK(got(a.row.threads) == 3u);
    CHECK(got(a.row.handles) == 7u);
    CHECK(got(a.row.io_read_bytes) == 4096u);
    CHECK(got(a.row.io_write_bytes) == 0u);
    CHECK(got(a.row.state) == ProcState::sleeping);
    CHECK(got(a.row.session_id) == 4100u);
    CHECK(got(a.row.controlling_tty) == 34816u);
    CHECK(got(a.row.real_uid) == 1000u);
    CHECK(got(a.row.effective_uid) == 1001u);
    CHECK(cause(a.row.arch) == FieldCause::unsupported);
    CHECK(cause(a.row.integrity_rid) == FieldCause::unsupported);
    CHECK(cause(a.row.elevated) == FieldCause::unsupported);
    CHECK(cause(a.row.owner_sid) == FieldCause::unsupported);
    CHECK(a.tally.refused == 0);
}

TEST_CASE("assemble: a first stat that is gone is exited with no row", "[process_detail][agent]") {
    for (const int err : {ENOENT, ESRCH}) {
        FakeProc fake;
        fake.reads["stat"] = {io_error(err)};
        CHECK(assemble(fake).outcome == RowOutcome::exited);
    }
}

TEST_CASE("assemble: a refused first stat is a row of permission_denied",
          "[process_detail][agent]") {
    FakeProc fake;
    fake.reads["stat"] = {io_error(EACCES)};
    const auto a = assemble(fake);
    REQUIRE(a.outcome == RowOutcome::unidentified);
    CHECK(a.row.pid == 4242u);
    CHECK(a.row.name.empty());
    CHECK(every_field_is(a.row, FieldCause::permission_denied));
    CHECK(a.tally.refused == 1);
}

TEST_CASE("assemble: an oversized, linked or off-shape first stat names its own cause",
          "[process_detail][agent]") {
    const std::vector<std::pair<RawRead, FieldCause>> cases{
        {failed(RawRead::Err::oversized), FieldCause::oversized},
        {failed(RawRead::Err::other), FieldCause::unreadable},
        {ok("No such process"), FieldCause::unreadable},
    };
    for (const auto& [read, expected] : cases) {
        FakeProc fake;
        fake.reads["stat"] = {read};
        const auto a = assemble(fake);
        REQUIRE(a.outcome == RowOutcome::unidentified);
        CHECK(every_field_is(a.row, expected));
        CHECK(a.tally.refused == 0);
    }
}

TEST_CASE("assemble: a refused status then an exit keeps the refusal count",
          "[process_detail][agent]") {
    FakeProc fake;
    fake.reads["status"] = {io_error(EACCES)};
    fake.reads["stat"] = {ok(kStat), io_error(ENOENT)};
    const auto a = assemble(fake);
    CHECK(a.outcome == RowOutcome::exited);
    CHECK(a.tally.refused == 1);
}

TEST_CASE("assemble: a refused closing stat is a row of permission_denied, never torn",
          "[process_detail][agent]") {
    FakeProc fake;
    fake.reads["stat"] = {ok(kStat), io_error(EACCES)};
    const auto a = assemble(fake);
    REQUIRE(a.outcome == RowOutcome::unidentified);
    CHECK(a.row.name.empty());
    CHECK(every_field_is(a.row, FieldCause::permission_denied));
    CHECK(a.tally.refused == 1);
}

TEST_CASE("assemble: any other failed closing stat names its cause and is never torn",
          "[process_detail][agent]") {
    const std::vector<std::pair<RawRead, FieldCause>> cases{
        {failed(RawRead::Err::oversized), FieldCause::oversized},
        {io_error(EIO), FieldCause::unreadable},
        {ok("No such process"), FieldCause::unreadable},
        // Cut after the start time: the identity reads, the other fields do not.
        {ok(kStat.substr(0, kStat.find(" 12345678"))), FieldCause::unreadable},
    };
    for (const auto& [read, expected] : cases) {
        FakeProc fake;
        fake.reads["stat"] = {ok(kStat), read};
        const auto a = assemble(fake);
        REQUIRE(a.outcome == RowOutcome::unidentified);
        CHECK(every_field_is(a.row, expected));
    }
}

TEST_CASE("assemble: a refused io marks only the io fields", "[process_detail][agent]") {
    FakeProc fake;
    fake.reads["io"] = {io_error(EACCES)};
    const auto a = assemble(fake);
    REQUIRE(a.outcome == RowOutcome::row);
    CHECK(cause(a.row.io_read_bytes) == FieldCause::permission_denied);
    CHECK(cause(a.row.io_write_bytes) == FieldCause::permission_denied);
    CHECK(got(a.row.private_bytes) == 512u * 1024u);
    CHECK(got(a.row.handles) == 7u);
    CHECK(a.tally.refused == 1);
}

TEST_CASE("assemble: a missing io file of a live process is unsupported, not an exit",
          "[process_detail][agent]") {
    FakeProc live;
    live.reads["io"] = {io_error(ENOENT)};
    const auto a = assemble(live);
    REQUIRE(a.outcome == RowOutcome::row);
    CHECK(cause(a.row.io_read_bytes) == FieldCause::unsupported);
    CHECK(cause(a.row.io_write_bytes) == FieldCause::unsupported);
    CHECK(a.tally.refused == 0);

    FakeProc gone;
    gone.reads["io"] = {io_error(ENOENT)};
    gone.reads["stat"] = {ok(kStat), io_error(ENOENT)};
    CHECK(assemble(gone).outcome == RowOutcome::exited);
}

TEST_CASE("assemble: differing start ticks are torn, whatever the names",
          "[process_detail][agent]") {
    FakeProc fake;
    fake.reads["stat"] = {ok(kStat), ok(replaced(kStat, " 987654 ", " 987655 "))};
    CHECK(assemble(fake).outcome == RowOutcome::torn);
    FakeProc renamed;
    renamed.reads["stat"] = {ok(kStat),
                             ok(replaced(replaced(kStat, " 987654 ", " 987655 "), "(bash)", "(sleep)"))};
    CHECK(assemble(renamed).outcome == RowOutcome::torn);
}

TEST_CASE("assemble: a name that changed under one start time leaves an unidentified row",
          "[process_detail][agent]") {
    FakeProc fake;
    fake.reads["stat"] = {ok(kStat), ok(replaced(kStat, "(bash)", "(sleep)"))};
    const auto a = assemble(fake);
    REQUIRE(a.outcome == RowOutcome::unidentified);
    CHECK(a.row.pid == 4242u);
    CHECK(a.row.name.empty());
    CHECK(every_field_is(a.row, FieldCause::unreadable));
}

TEST_CASE("assemble: a kernel thread keeps its row when its name changes",
          "[process_detail][agent]") {
    // kStat's flags with PF_KTHREAD (0x00200000) set.
    const std::string worker = replaced(kStat, " 4194304 ", " 6291456 ");
    FakeProc fake;
    fake.reads["stat"] = {ok(worker), ok(replaced(worker, "(bash)", "(kworker/0:1)"))};
    const auto a = assemble(fake);
    REQUIRE(a.outcome == RowOutcome::row);
    CHECK(a.row.name == "bash");
    // The flag on one read only is not a kernel thread.
    FakeProc first_only;
    first_only.reads["stat"] = {ok(worker), ok(replaced(kStat, "(bash)", "(sleep)"))};
    CHECK(assemble(first_only).outcome == RowOutcome::unidentified);
    FakeProc last_only;
    last_only.reads["stat"] = {ok(kStat), ok(replaced(worker, "(bash)", "(sleep)"))};
    CHECK(assemble(last_only).outcome == RowOutcome::unidentified);
}

TEST_CASE("assemble: an oversized or linked status marks uid and private only",
          "[process_detail][agent]") {
    const std::vector<std::pair<RawRead::Err, FieldCause>> cases{
        {RawRead::Err::oversized, FieldCause::oversized},
        {RawRead::Err::other, FieldCause::unreadable},
    };
    for (const auto& [error, expected] : cases) {
        FakeProc fake;
        fake.reads["status"] = {failed(error)};
        const auto a = assemble(fake);
        REQUIRE(a.outcome == RowOutcome::row);
        CHECK(cause(a.row.real_uid) == expected);
        CHECK(cause(a.row.effective_uid) == expected);
        CHECK(cause(a.row.private_bytes) == expected);
        CHECK(got(a.row.resident_bytes) == 2048u * 4096u);
        CHECK(got(a.row.threads) == 3u);
    }
}

TEST_CASE("assemble: every read is asked for its documented cap and no more",
          "[process_detail][agent]") {
    FakeProc fake;
    assemble(fake);
    CHECK(fake.caps == std::map<std::string, std::size_t>{{"stat", yuzu::shared::kStatCap},
                                                          {"status", yuzu::shared::kStatusCap},
                                                          {"io", yuzu::shared::kIoCap}});

    // One byte past the status cap is oversized; at the cap it is read.
    std::string status = kStatus;
    status.resize(yuzu::shared::kStatusCap, ' ');
    fake.reads["status"] = {ok(status)};
    CHECK(got(assemble(fake).row.real_uid) == 1000u);
    fake.reads["status"] = {ok(status + " ")};
    CHECK(cause(assemble(fake).row.real_uid) == FieldCause::oversized);
}

TEST_CASE("assemble: no RssAnon is 0 without resident pages and unsupported with them",
          "[process_detail][agent]") {
    FakeProc kthread;
    kthread.reads["status"] = {ok("Uid:\t0\t0\t0\t0\n")};
    kthread.reads["stat"] = {ok(replaced(kStat, " 2048 ", " 0 "))};
    CHECK(got(assemble(kthread).row.private_bytes) == 0u);

    FakeProc resident;
    resident.reads["status"] = {ok("Uid:\t0\t0\t0\t0\n")};
    CHECK(cause(assemble(resident).row.private_bytes) == FieldCause::unsupported);
}

TEST_CASE("assemble: a zombie leader with live threads has no resident, private or handle source",
          "[process_detail][agent]") {
    const std::string leader = replaced(replaced(kStat, ") S ", ") Z "), " 2048 ", " 0 ");
    FakeProc fake;
    fake.reads["stat"] = {ok(leader)};
    fake.reads["status"] = {ok("Uid:\t1000\t1001\t1000\t1000\n")};
    fake.fds = {.count = 0};
    const auto live = assemble(fake);
    REQUIRE(live.outcome == RowOutcome::row);
    CHECK(cause(live.row.resident_bytes) == FieldCause::unsupported);
    CHECK(cause(live.row.private_bytes) == FieldCause::unsupported);
    CHECK(cause(live.row.handles) == FieldCause::unsupported);
    CHECK(got(live.row.cpu_time_100ns) == 300u * 100'000u);
    CHECK(got(live.row.threads) == 3u);
    CHECK(got(live.row.state) == ProcState::zombie);
    CHECK(got(live.row.real_uid) == 1000u);
    CHECK(got(live.row.effective_uid) == 1001u);

    // One thread: a real zombie, whose zeroes are values.
    fake.reads["stat"] = {ok(replaced(leader, " 3 0 987654 ", " 1 0 987654 "))};
    const auto dead = assemble(fake);
    CHECK(got(dead.row.resident_bytes) == 0u);
    CHECK(got(dead.row.private_bytes) == 0u);
    CHECK(got(dead.row.handles) == 0u);
}

TEST_CASE("assemble: a zombie leader's memory and descriptors come from a thread that runs",
          "[process_detail][agent]") {
    const std::string leader = replaced(replaced(kStat, ") S ", ") Z "), " 2048 ", " 0 ");
    FakeProc thread;
    thread.reads["stat"] = {ok(replaced(kStat, " 2048 ", " 4096 "))};
    thread.reads["status"] = {ok("RssAnon:\t 1024 kB\n")};
    thread.fds = {.count = 12};
    FakeProc fake;
    fake.reads["stat"] = {ok(leader)};
    fake.fds = {.count = 0};
    fake.thread = &thread;

    const auto a = assemble(fake);
    REQUIRE(a.outcome == RowOutcome::row);
    CHECK(got(a.row.resident_bytes) == 4096u * 4096u);
    CHECK(got(a.row.private_bytes) == 1024u * 1024u);
    CHECK(got(a.row.handles) == 12u);
    CHECK(got(a.row.state) == ProcState::zombie);
    CHECK(got(a.row.cpu_time_100ns) == 300u * 100'000u); // the process's own, not the thread's

    thread.reads["status"] = {io_error(EIO)};
    const auto no_status = assemble(fake);
    CHECK(got(no_status.row.resident_bytes) == 4096u * 4096u);
    CHECK(cause(no_status.row.private_bytes) == FieldCause::unsupported);

    for (const FdCount fds : {FdCount{.err = EACCES}, FdCount{.count = 0}}) {
        thread.fds = fds;
        CHECK(cause(assemble(fake).row.handles) == FieldCause::unsupported);
    }
    thread.fds = {.cut = true, .count = 64};
    CHECK(cause(assemble(fake).row.handles) == FieldCause::budget_exhausted);
    thread.fds = {.capped = true, .count = 12};
    CHECK(cause(assemble(fake).row.handles) == FieldCause::oversized);

    // A thread that cannot be read, or that is going too, answers nothing.
    for (const RawRead& answer : {io_error(ESRCH), ok("garbage"), ok(leader),
                                  ok(replaced(kStat, " 4194304 ", " 4194308 "))}) {
        thread.reads["stat"] = {answer};
        const auto none = assemble(fake);
        CHECK(cause(none.row.resident_bytes) == FieldCause::unsupported);
        CHECK(cause(none.row.private_bytes) == FieldCause::unsupported);
        CHECK(cause(none.row.handles) == FieldCause::unsupported);
    }
}

TEST_CASE("assemble: only a leader that is a zombie at the first read asks for a thread",
          "[process_detail][agent]") {
    FakeProc thread;
    FakeProc fake;
    fake.thread = &thread;
    assemble(fake); // a live leader
    fake.reads["stat"] = {ok(kStat), ok(replaced(kStat, ") S ", ") Z "))};
    fake.calls.clear();
    const auto late = assemble(fake); // a zombie only at the closing read
    CHECK(cause(late.row.resident_bytes) == FieldCause::unsupported);
    fake.reads["stat"] = {ok(replaced(replaced(kStat, ") S ", ") Z "), " 3 0 987654 ", " 1 0 987654 "))};
    fake.calls.clear();
    assemble(fake); // a single-threaded zombie
    CHECK(fake.thread_asked == 0);
}

TEST_CASE("assemble: a leader exiting in either stat read has no memory or handle source",
          "[process_detail][agent]") {
    const std::string zombie = replaced(kStat, ") S ", ") Z ");
    const std::vector<std::pair<std::string, std::string>> samples{
        {kStat, zombie},                                            // the closing read only
        {zombie, replaced(zombie, " 3 0 987654 ", " 1 0 987654 ")}, // the first read only
        {kStat, replaced(kStat, " 4194304 ", " 4194308 ")},         // exiting, not yet state Z
    };
    for (const auto& [first, closing] : samples) {
        FakeProc fake;
        fake.reads["stat"] = {ok(first), ok(closing)};
        fake.fds = {.count = 0};
        const auto a = assemble(fake);
        REQUIRE(a.outcome == RowOutcome::row);
        CHECK(cause(a.row.resident_bytes) == FieldCause::unsupported);
        CHECK(cause(a.row.private_bytes) == FieldCause::unsupported);
        CHECK(cause(a.row.handles) == FieldCause::unsupported);
        CHECK(got(a.row.cpu_time_100ns) == 300u * 100'000u);
        CHECK(got(a.row.threads) == 3u);
        CHECK(got(a.row.real_uid) == 1000u);
        CHECK(got(a.row.effective_uid) == 1001u);
    }
}

TEST_CASE("assemble: a single-threaded exit seen in either stat read gives exited",
          "[process_detail][agent]") {
    const std::string one = replaced(kStat, " 3 0 987654 ", " 1 0 987654 ");
    const std::string exiting = replaced(one, " 4194304 ", " 4194308 "); // the exiting flag
    const std::string zombie = replaced(one, ") S ", ") Z ");
    const std::vector<std::pair<std::string, std::string>> samples{
        {exiting, exiting}, // exiting at both reads
        {exiting, zombie},  // exiting at the first read, a zombie at the closing one
        {one, exiting},     // the exit began during the reads
        {one, zombie},      // the exit finished during the reads
        {kStat, zombie},    // the other threads went too
    };
    for (const auto& [first, closing] : samples) {
        INFO(first << closing);
        FakeProc fake;
        fake.reads["stat"] = {ok(first), ok(closing)};
        const auto a = assemble(fake);
        REQUIRE(a.outcome == RowOutcome::row);
        CHECK(cause(a.row.resident_bytes) == FieldCause::exited);
        CHECK(cause(a.row.private_bytes) == FieldCause::exited);
        CHECK(cause(a.row.handles) == FieldCause::exited);
        CHECK(got(a.row.cpu_time_100ns) == 300u * 100'000u);
        CHECK(got(a.row.real_uid) == 1000u);
        CHECK(got(a.row.io_read_bytes) == 4096u);
    }
}

TEST_CASE("assemble: a zero count from a process with resident memory has no source",
          "[process_detail][agent]") {
    const std::string one = replaced(kStat, " 3 0 987654 ", " 1 0 987654 ");
    const std::vector<std::pair<std::string, std::string>> samples{
        {kStat, one},                           // execve from a thread other than the leader
        {one, one},                             // the same, the thread started after the first read
    };
    for (const auto& [first, closing] : samples) {
        FakeProc fake;
        fake.reads["stat"] = {ok(first), ok(closing)};
        fake.fds = {.count = 0};
        const auto a = assemble(fake);
        REQUIRE(a.outcome == RowOutcome::row);
        CHECK(cause(a.row.handles) == FieldCause::unsupported);
        CHECK(got(a.row.resident_bytes) == 2048u * 4096u);
    }
}

TEST_CASE("assemble: the descriptor count, or the cause of not counting",
          "[process_detail][agent]") {
    FakeProc fake;
    fake.reads["stat"] = {ok(replaced(kStat, " 2048 ", " 0 "))};
    fake.fds = {.count = 0};
    CHECK(got(assemble(fake).row.handles) == 0u);

    fake.fds = {.err = EACCES};
    const auto refused = assemble(fake);
    CHECK(cause(refused.row.handles) == FieldCause::permission_denied);
    CHECK(refused.tally.refused == 1);

    fake.fds = {.capped = true, .count = yuzu::shared::kFdCountCap};
    CHECK(cause(assemble(fake).row.handles) == FieldCause::oversized);

    // A walk that failed part-way: its errno is the cause, never the short count.
    fake.fds = {.err = EIO, .count = 3};
    CHECK(cause(assemble(fake).row.handles) == FieldCause::unreadable);
    fake.fds = {.err = EACCES, .count = 3};
    const auto walk_refused = assemble(fake);
    CHECK(cause(walk_refused.row.handles) == FieldCause::permission_denied);
    CHECK(walk_refused.tally.refused == 1);
    fake.fds = {.cut = true, .count = 64}; // a short count is never a value
    CHECK(cause(assemble(fake).row.handles) == FieldCause::budget_exhausted);
}

TEST_CASE("a default-constructed row has no field with a value", "[process_detail][agent]") {
    CHECK(every_field_is(ProcessDetail{}, FieldCause::unreadable));
}

TEST_CASE("list: a failed enumeration is not listed and has no rows", "[process_detail][agent]") {
    const PidEnumeration pids{.pids = {1, 2}, .error = EIO};
    const auto list = yuzu::shared::assemble_posix_list(
        pids, never, [](std::uint32_t, ProcessDetail&, ProcAccessTally&) { return RowOutcome::row; });
    CHECK_FALSE(list.listed);
    CHECK(list.fault == ListFault::os_error);
    CHECK(list.list_error == EIO);
    CHECK(list.rows.empty());
}

TEST_CASE("list: an enumeration with no pid is not a listing", "[process_detail][agent]") {
    const auto list = yuzu::shared::assemble_posix_list(
        PidEnumeration{}, never,
        [](std::uint32_t, ProcessDetail&, ProcAccessTally&) { return RowOutcome::row; });
    CHECK_FALSE(list.listed);
    CHECK(list.fault == ListFault::empty);
    CHECK(list.list_error == 0); // no call failed
    CHECK(list.rows.empty());
}

TEST_CASE("list: a spent time budget keeps the rows read and takes no further process",
          "[process_detail][agent]") {
    const PidEnumeration pids{.pids = {1, 2, 3, 4}};
    int asked = 0, taken = 0;
    const auto row_of = [&](std::uint32_t pid, ProcessDetail& row, ProcAccessTally&) {
        ++taken;
        row.pid = pid;
        return RowOutcome::row;
    };
    const auto list = yuzu::shared::assemble_posix_list(pids, [&] { return ++asked > 2; }, row_of);
    CHECK(list.listed);
    CHECK(list.fault == ListFault::none);
    CHECK(list.cut_time_budget);
    CHECK_FALSE(list.truncated);
    CHECK(taken == 2);
    REQUIRE(list.rows.size() == 2);
    CHECK(list.rows.back().pid == 2);

    // A cut inside the last process's own read marks the listing, with no further question asked.
    const auto inside = yuzu::shared::assemble_posix_list(
        pids, never, [](std::uint32_t pid, ProcessDetail& row, ProcAccessTally&) {
            row.pid = pid;
            if (pid == 4)
                row.handles = std::unexpected(FieldCause::budget_exhausted);
            return RowOutcome::row;
        });
    CHECK(inside.cut_time_budget);
    CHECK(inside.rows.size() == 4);

    const auto none = yuzu::shared::assemble_posix_list(pids, [] { return true; }, row_of);
    CHECK(none.listed);
    CHECK(none.cut_time_budget);
    CHECK(none.rows.empty());
}

TEST_CASE("list: a row with no identity is kept and counted", "[process_detail][agent]") {
    const PidEnumeration pids{.pids = {1, 2, 3}};
    const auto list = yuzu::shared::assemble_posix_list(
        pids, never, [](std::uint32_t pid, ProcessDetail& row, ProcAccessTally& tally) {
            if (pid == 2)
                return yuzu::shared::settle_unidentified(pid, FieldCause::resource_exhausted, row,
                                                         tally);
            row.pid = pid;
            return RowOutcome::row;
        });
    CHECK(list.unidentified == 1);
    REQUIRE(list.rows.size() == 3);
    CHECK(list.rows[1].pid == 2);
    CHECK(list.refused == 0);
}

TEST_CASE("descriptor and memory exhaustion have their own cause on every read",
          "[process_detail][agent]") {
    for (const int code : {EMFILE, ENFILE, ENOMEM}) {
        INFO("errno " << code);
        CHECK(yuzu::shared::linux_errno_cause(code) == FieldCause::resource_exhausted);
    }
    FakeProc first;
    first.reads["stat"] = {io_error(EMFILE)};
    const auto unopened = assemble(first);
    CHECK(unopened.outcome == RowOutcome::unidentified);
    CHECK(every_field_is(unopened.row, FieldCause::resource_exhausted));

    FakeProc status;
    status.reads["status"] = {io_error(EMFILE)};
    const auto no_status = assemble(status);
    REQUIRE(no_status.outcome == RowOutcome::row);
    CHECK(cause(no_status.row.real_uid) == FieldCause::resource_exhausted);
    CHECK(cause(no_status.row.private_bytes) == FieldCause::resource_exhausted);
    CHECK(no_status.tally.refused == 0);

    FakeProc fds;
    fds.fds = {.err = EMFILE};
    CHECK(cause(assemble(fds).row.handles) == FieldCause::resource_exhausted);
}

TEST_CASE("list: a named pid that is gone is no row, and is an unreadable row where /proc hides pids",
          "[process_detail][agent]") {
    const auto pids = yuzu::shared::single_pid_enumeration(4242);
    REQUIRE(pids.pids == std::vector<std::uint32_t>{4242});
    CHECK(pids.error == 0);
    CHECK_FALSE(pids.more);
    const auto list_with = [&](bool proc_may_hide, FieldCause open_cause) {
        return yuzu::shared::assemble_posix_list(
            pids, never, [&](std::uint32_t pid, ProcessDetail& row, ProcAccessTally& tally) {
                return yuzu::shared::settle_named_pid_open(pid, open_cause, proc_may_hide, row, tally);
            });
    };

    const auto gone = list_with(false, FieldCause::exited);
    CHECK(gone.listed);
    CHECK(gone.rows.empty());
    CHECK(gone.exited == 1);

    const auto hidden = list_with(true, FieldCause::exited);
    CHECK(hidden.listed);
    CHECK(hidden.exited == 0);
    CHECK(hidden.unidentified == 1);
    REQUIRE(hidden.rows.size() == 1);
    CHECK(hidden.rows[0].pid == 4242u);
    CHECK(every_field_is(hidden.rows[0], FieldCause::unreadable));

    // A refusal is a refusal whether or not /proc may hide: only "gone" is doubted.
    const auto refused = list_with(true, FieldCause::permission_denied);
    REQUIRE(refused.rows.size() == 1);
    CHECK(every_field_is(refused.rows[0], FieldCause::permission_denied));
    CHECK(refused.refused == 1);
}

TEST_CASE("list: the row cap is listed and truncated; outcomes are kept or counted",
          "[process_detail][agent]") {
    const PidEnumeration pids{.pids = {1, 2, 3}, .more = true};
    const auto list = yuzu::shared::assemble_posix_list(
        pids, never, [](std::uint32_t pid, ProcessDetail& row, ProcAccessTally& tally) {
            row.pid = pid;
            if (pid == 2) {
                tally.note(EACCES);
                return RowOutcome::exited;
            }
            return pid == 3 ? RowOutcome::torn : RowOutcome::row;
        });
    CHECK(list.listed);
    CHECK(list.fault == ListFault::none);
    CHECK(list.truncated);
    REQUIRE(list.rows.size() == 1);
    CHECK(list.rows[0].pid == 1u);
    CHECK(list.exited == 1);
    CHECK(list.torn == 1);
    CHECK(list.refused == 1);
}

#if !defined(_WIN32)

namespace {

void write_file(const std::filesystem::path& path, const std::string& text) {
    std::ofstream(path, std::ios::binary) << text;
}

} // namespace

TEST_CASE("enumerate_proc_pids returns the numeric names, up to the row cap",
          "[process_detail][agent]") {
    yuzu::test::TempDir tmp{"yuzu_test_pd_pids_"};
    for (const char* name : {"1", "42", "4294967295", "4294967296", "self", "12a", "net"})
        std::filesystem::create_directories(tmp.path / name);

    const auto all = yuzu::shared::open_dir_no_follow(tmp.path.string());
    REQUIRE(all.opened());
    auto pids = yuzu::shared::enumerate_proc_pids(all.dir.get(), 100);
    std::sort(pids.pids.begin(), pids.pids.end());
    CHECK(pids.pids == std::vector<std::uint32_t>{1, 42, 4294967295u});
    CHECK_FALSE(pids.more);
    CHECK(pids.error == 0);

    const auto capped = yuzu::shared::open_dir_no_follow(tmp.path.string());
    REQUIRE(capped.opened());
    const auto two = yuzu::shared::enumerate_proc_pids(capped.dir.get(), 2);
    CHECK(two.pids.size() == 2);
    CHECK(two.more);
}

TEST_CASE("enumerate_proc_pids: a readdir that fails part-way leaves no listing",
          "[process_detail][agent]") {
    yuzu::test::TempDir tmp{"yuzu_test_pd_eio_"};
    std::filesystem::create_directories(tmp.path);
    const auto dir = yuzu::shared::open_dir_no_follow(tmp.path.string());
    REQUIRE(dir.opened());
    dirent first{}, second{};
    std::snprintf(first.d_name, sizeof first.d_name, "1");
    std::snprintf(second.d_name, sizeof second.d_name, "2");
    int calls = 0;
    const auto pids = yuzu::shared::enumerate_proc_pids(dir.dir.get(), 100, [&](DIR*) -> dirent* {
        switch (calls++) {
        case 0:
            return &first;
        case 1:
            return &second;
        default:
            errno = EIO;
            return nullptr;
        }
    });
    CHECK(pids.error == EIO);
    const auto list = yuzu::shared::assemble_posix_list(
        pids, never, [](std::uint32_t, ProcessDetail&, ProcAccessTally&) { return RowOutcome::row; });
    CHECK_FALSE(list.listed);
    CHECK(list.fault == ListFault::os_error);
    CHECK(list.rows.empty());
}

TEST_CASE("count_fd_names: the names, the cap and a failed readdir", "[process_detail][agent]") {
    yuzu::test::TempDir tmp{"yuzu_test_pd_fds_"};
    for (const char* name : {"0", "1", "2"})
        std::filesystem::create_directories(tmp.path / name);
    const auto count = [&tmp](std::size_t cap) {
        const auto dir = yuzu::shared::open_dir_no_follow(tmp.path.string());
        REQUIRE(dir.opened());
        return yuzu::shared::count_fd_names(dir.dir.get(), cap, never);
    };
    const FdCount all = count(10);
    CHECK(all.count == 3);
    CHECK_FALSE(all.capped);
    CHECK(all.err == 0);
    const FdCount capped = count(2);
    CHECK(capped.count == 2);
    CHECK(capped.capped);

    const auto dir = yuzu::shared::open_dir_no_follow(tmp.path.string());
    REQUIRE(dir.opened());
    dirent first{};
    std::snprintf(first.d_name, sizeof first.d_name, "0");
    const auto failing = [&](int code) {
        int calls = 0;
        return yuzu::shared::count_fd_names(dir.dir.get(), 10, never, [&](DIR*) -> dirent* {
            if (calls++ == 0)
                return &first;
            errno = code;
            return nullptr;
        });
    };
    CHECK(failing(EIO).err == EIO);
    CHECK(failing(EACCES).err == EACCES);
}

TEST_CASE("count_fd_names: the time budget is asked again before every 64 further names",
          "[process_detail][agent]") {
    yuzu::test::TempDir tmp{"yuzu_test_pd_budget_"};
    std::filesystem::create_directories(tmp.path);
    const auto dir = yuzu::shared::open_dir_no_follow(tmp.path.string());
    REQUIRE(dir.opened());
    int asked = 0;
    // `names` names, and a budget that is spent from the `spent_at`-th question on (0 = never).
    const auto count = [&](int names, int spent_at) {
        asked = 0;
        int served = 0;
        dirent entry{};
        std::snprintf(entry.d_name, sizeof entry.d_name, "7");
        return yuzu::shared::count_fd_names(
            dir.dir.get(), 1000, [&] { return ++asked >= spent_at && spent_at != 0; },
            [&](DIR*) -> dirent* { return served++ < names ? &entry : nullptr; });
    };
    const FdCount exactly = count(64, 1); // no 65th name: nothing to cut
    CHECK_FALSE(exactly.cut);
    CHECK(exactly.count == 64);
    CHECK(asked == 0);
    const FdCount one_more = count(65, 1);
    CHECK(one_more.cut);
    CHECK(one_more.count == 64);
    const FdCount second = count(200, 2);
    CHECK(second.cut);
    CHECK(second.count == 128);
    const FdCount whole = count(200, 0);
    CHECK_FALSE(whole.cut);
    CHECK(whole.count == 200);
    CHECK(asked == 3);
}

TEST_CASE("bind_proc_dir: a planted link is refused", "[process_detail][agent]") {
    yuzu::test::TempDir tmp{"yuzu_test_pd_link_"};
    std::filesystem::create_directories(tmp.path / "fd");
    write_file(tmp.path / "stat", kStat);
    write_file(tmp.path / "io", kIo);
    write_file(tmp.path / "elsewhere", kStatus);
    std::filesystem::create_symlink(tmp.path / "elsewhere", tmp.path / "status");

    const auto dir = yuzu::shared::open_dir_no_follow(tmp.path.string());
    REQUIRE(dir.opened());
    ProcessDetail row;
    ProcAccessTally tally;
    const auto outcome = yuzu::shared::assemble_linux_row(
        4242, yuzu::shared::bind_proc_dir(dir.dir.fd()), kHost, row, tally);
    REQUIRE(outcome == RowOutcome::row);
    CHECK(got(row.start_token) == 987654u);
    CHECK(got(row.io_read_bytes) == 4096u);
    CHECK(cause(row.real_uid) == FieldCause::unreadable);
    CHECK(cause(row.effective_uid) == FieldCause::unreadable);
    CHECK(cause(row.private_bytes) == FieldCause::unreadable);
}

TEST_CASE("bind_proc_dir: a zombie leader is answered by a thread found under task/",
          "[process_detail][agent]") {
    namespace fs = std::filesystem;
    const std::string leader = replaced(replaced(kStat, ") S ", ") Z "), " 2048 ", " 0 ");
    yuzu::test::TempDir tmp{"yuzu_test_pd_task_"};
    const auto proc_dir = [](const fs::path& dir, const std::string& stat,
                             const std::string& status) {
        fs::create_directories(dir / "fd" / "0");
        write_file(dir / "stat", stat);
        write_file(dir / "status", status);
        write_file(dir / "io", kIo);
    };
    const fs::path pid = tmp.path / "pid";
    proc_dir(pid, leader, "Uid:\t1000\t1001\t1000\t1000\n");
    proc_dir(pid / "task" / "4242", leader, "");
    fs::create_directories(pid / "task" / "not-a-thread");
    proc_dir(pid / "task" / "4243", kStat, kStatus);

    const auto read = [&] {
        const auto dir = yuzu::shared::open_dir_no_follow(pid.string());
        REQUIRE(dir.opened());
        ProcessDetail row;
        ProcAccessTally tally;
        REQUIRE(yuzu::shared::assemble_linux_row(4242, yuzu::shared::bind_proc_dir(dir.dir.fd()),
                                                 kHost, row, tally) == RowOutcome::row);
        return row;
    };
    const ProcessDetail live = read();
    CHECK(got(live.resident_bytes) == 2048u * 4096u);
    CHECK(got(live.private_bytes) == 512u * 1024u);
    CHECK(live.handles.has_value()); // the number is the temp filesystem's own

    // No thread that runs.
    write_file(pid / "task" / "4243" / "stat", leader);
    CHECK(cause(read().resident_bytes) == FieldCause::unsupported);

    // A task/ that is a link is not walked.
    write_file(pid / "task" / "4243" / "stat", kStat);
    fs::rename(pid / "task", tmp.path / "elsewhere");
    fs::create_directory_symlink(tmp.path / "elsewhere", pid / "task");
    CHECK(cause(read().resident_bytes) == FieldCause::unsupported);
    CHECK(cause(read().private_bytes) == FieldCause::unsupported);
}

#endif // !defined(_WIN32)
