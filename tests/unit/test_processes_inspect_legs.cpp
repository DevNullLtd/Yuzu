/**
 * test_processes_inspect_legs.cpp -- the OS-free decision seam of the processes inspect action:
 * the pure errno classifiers, inspect_linux over an in-memory fake /proc that returns RAW errnos
 * (so the real classification arms run), inspect_macos over an in-memory fake libproc and sysctl
 * (the MacFake cases), inspect_windows over a fake agent-core snapshot (the WinFake cases at the
 * end), report's status/result pairing and execute_inspect's validation and containment. Compiles and runs on every OS; no host file is read and nothing
 * is spawned.
 *
 * The fakes are the injected boundary: the /proc fake records every read name and whether
 * boot_id and mountinfo were called, so the read-order rules (identity first, stat last, mount
 * table only on the not-found open path) are asserted, not assumed; MacFake counts its two
 * calls and WinFake its one, so the one-snapshot rule is asserted too.
 *
 * Tagged [processes_inspect] ONLY: a carved tag would move a case to another shard.
 */
#include <catch2/catch_test_macros.hpp>

#include "local_dispatcher.hpp"

#include "pkg_inventory_test_support.hpp"
#include "processes_inspect_legs.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <deque>
#include <map>
#include <new>
#include <regex>
#include <set>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

using namespace yuzu::processes::inspect;
using yuzu::test::pkg_inventory_support::captured_rows;

namespace {

// ---- fixtures: LABELLED FIXTURES in the documented kernel layout (see the parsers test) -------

std::string make_stat(std::uint64_t starttime, int nice = 0, unsigned rt = 0, unsigned policy = 0,
                      char state = 'S') {
    std::vector<std::string> f(42, "0");
    f[3] = std::string(1, state);
    f[19] = std::to_string(nice);
    f[22] = std::to_string(starttime);
    f[40] = std::to_string(rt);
    f[41] = std::to_string(policy);
    std::string s = "4242 (sleep)";
    for (int i = 3; i <= 52 && i <= 41; ++i)
        s += ' ' + f[static_cast<std::size_t>(i)];
    return s + '\n';
}

const std::string kBootId = "0123abcd-4567-89ab-cdef-0123456789ab\n";
const std::string kToken = "0123abcd.987654";

const std::string kStatus =
    "Name:\tsleep\nSigPnd:\t0000000000000000\nShdPnd:\t0000000000000001\n"
    "SigBlk:\t0000000000010000\nSigIgn:\t0000000000384004\nSigCgt:\t0000000180000000\n"
    "CapInh:\t0000000000000000\nCapPrm:\t000001ffffffffff\nCapEff:\t000001ffffffffff\n"
    "CapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\n"
    "Seccomp_filters:\t3\nCpus_allowed_list:\t0-15\n";

const std::string kLimits =
    "Limit                     Soft Limit           Hard Limit           Units     \n"
    "Max cpu time              unlimited            unlimited            seconds   \n"
    "Max open files            1024                 1048576              files     \n"
    "Max nice priority         0                    0                    \n";

const std::string kProcVisible =
    "23 28 0:21 / /proc rw,nosuid,nodev,noexec,relatime shared:13 - proc proc rw\n";
const std::string kProcHidden =
    "23 28 0:21 / /proc rw,nosuid,nodev,noexec,relatime shared:13 - proc proc rw,hidepid=invisible\n";

RawRead ok(std::string data) { return RawRead{std::move(data), RawErr::none, 0}; }
RawRead io(int err) { return RawRead{{}, RawErr::io, err}; }
RawRead raw(RawErr e) { return RawRead{{}, e, 0}; }

/// The fake /proc. Each name holds a queue of results consumed in order; the last repeats.
struct Fake {
    int open_errno = 0;
    mutable std::map<std::string, std::deque<RawRead>> files; ///< consumed by the const reader
    RawRead boot = ok(kBootId);
    RawRead mount = ok(kProcVisible);
    mutable std::vector<std::string> reads; ///< names read from the pid directory, in order
    mutable std::vector<std::size_t> read_caps; ///< the byte cap requested with each read
    mutable int boot_calls = 0;
    mutable int mount_calls = 0;

    Fake() {
        set("stat", ok(make_stat(987654)));
        set("status", ok(kStatus));
        set("limits", ok(kLimits));
        set("oom_score", ok("100\n"));
        set("oom_score_adj", ok("-5\n"));
    }
    void set(const std::string& name, RawRead r) {
        files[name].clear();
        files[name].push_back(std::move(r));
    }
    void then(const std::string& name, RawRead r) { files[name].push_back(std::move(r)); }

    ProcSource src() const {
        ProcSource s;
        s.open_errno = open_errno;
        s.read = [this](const char* name, std::size_t cap) {
            reads.emplace_back(name);
            read_caps.push_back(cap);
            auto it = files.find(name);
            if (it == files.end())
                return io(ENOENT);
            auto& q = it->second;
            RawRead r = q.front();
            if (q.size() > 1)
                q.pop_front();
            return r;
        };
        s.boot_id = [this] {
            ++boot_calls;
            return boot;
        };
        s.mountinfo = [this] {
            ++mount_calls;
            return mount;
        };
        return s;
    }
};

Request req(Facet f, const std::string& start_time = {}) { return Request{4242, f, start_time}; }

Inspection run(const Fake& fk, Facet f, const std::string& start_time = {}) {
    return inspect_linux(req(f, start_time), fk.src());
}

bool has_token(const Inspection& r, const std::string& t) {
    return r.reason.find(t) != std::string::npos;
}

std::vector<std::string> facet_rows(const Inspection& r) {
    return r.rows.size() > 1 ? std::vector<std::string>(r.rows.begin() + 1, r.rows.end())
                             : std::vector<std::string>{};
}

std::string tok(const std::string& s) { return "linux:processes:inspect:" + s; }

constexpr Facet kAll[] = {Facet::resource_limits, Facet::sigmasks, Facet::caps,
                          Facet::seccomp,         Facet::oom,      Facet::sched};

// ---- the seam as the host sees it ---------------------------------------------------------

const Inspection* g_report_input = nullptr;
int report_exec(YuzuCommandContext* raw_ctx, const char*, const YuzuParam*, std::size_t) {
    yuzu::CommandContext ctx{raw_ctx};
    report(ctx, *g_report_input);
    return 0;
}

struct ExecArgs {
    const char* action = "inspect";
    const char* pid = "4242";
    const char* facet = "oom";
    const char* start_time = "";
    LegFn leg = nullptr;
    int leg_calls = 0;
} g_exec;

int counting_leg(yuzu::CommandContext& ctx, const Request&) {
    ++g_exec.leg_calls;
    report(ctx, Inspection{StatusState::supported, {}, {"target|4242|0123abcd.1|oom"}});
    return 0;
}
int throwing_leg(yuzu::CommandContext&, const Request&) { throw std::runtime_error("probe"); }
// A leg that has already written output when it throws (a bad_alloc part-way through a report).
int status_then_throwing_leg(yuzu::CommandContext& ctx, const Request&) {
    ctx.write_output("status|inspect|supported|-");
    throw std::bad_alloc();
}
int status_row_then_throwing_leg(yuzu::CommandContext& ctx, const Request&) {
    ctx.write_output("status|inspect|supported|-");
    ctx.write_output("target|4242|0123abcd.1|oom");
    throw std::bad_alloc();
}

int exec_exec(YuzuCommandContext* raw_ctx, const char*, const YuzuParam*, std::size_t) {
    yuzu::CommandContext ctx{raw_ctx};
    return execute_inspect(ctx, g_exec.action, g_exec.pid, g_exec.facet, g_exec.start_time,
                           g_exec.leg, "linux:leg:exception");
}

yuzu::agent::LocalDispatcher::Result dispatch(YuzuPluginDescriptor& d) {
    yuzu::agent::LocalDispatcher dispatcher;
    return dispatcher.run(&d, "inspect");
}

// ---- the bounded fault sweep (see the TEST_CASE) -------------------------------------------

/// One injected fault: the read slot and the errno it answers.
using Fault = std::pair<std::string, int>;

/// The slots of one inspection in read order. "stat" is the identity read, "stat_reread" the last
/// one; "mountinfo" is consulted only when the directory open is not found.
std::vector<std::string> sweep_slots(Facet f) {
    std::vector<std::string> s{"open", "stat", "boot_id"};
    switch (f) {
    case Facet::resource_limits:
        s.emplace_back("limits");
        break;
    case Facet::oom:
        s.emplace_back("oom_score");
        s.emplace_back("oom_score_adj");
        break;
    case Facet::sigmasks:
    case Facet::caps:
    case Facet::seccomp:
    case Facet::sched:
        s.emplace_back("status");
        break;
    }
    s.emplace_back("stat_reread");
    s.emplace_back("mountinfo");
    return s;
}

void inject(Fake& fk, const std::string& slot, int err) {
    if (slot == "open")
        fk.open_errno = err;
    else if (slot == "boot_id")
        fk.boot = io(err);
    else if (slot == "mountinfo")
        fk.mount = io(err);
    else if (slot == "stat")
        fk.files["stat"].front() = io(err);
    else if (slot == "stat_reread")
        fk.files["stat"].back() = io(err);
    else
        fk.set(slot, io(err));
}

int fault_of(const std::vector<Fault>& faults, const char* slot) {
    for (const auto& [s, e] : faults)
        if (s == slot)
            return e;
    return 0;
}

/// Every reason token the plugin may emit for `f`, as literals: a unit test does no source-tree
/// file I/O, so this is not read from the README. A token outside the set escaped the vocabulary.
std::set<std::string> closed_tokens(Facet f) {
    std::set<std::string> s;
    for (const char* t : {"no_such_process", "no_such_process_or_hidden", "permission_denied",
                          "identity_unreadable", "pid_reused", "torn_read"})
        s.insert(tok(t));
    for (const char* c :
         {"permission_denied", "read_failed", "oversized", "malformed", "unknown_row"})
        s.insert(tok(std::string{facet_name(f)} + ':' + c));
    return s;
}

std::string describe_faults(Facet f, const std::vector<Fault>& faults) {
    std::string d{facet_name(f)};
    for (const auto& [s, e] : faults)
        d += ' ' + s + '=' + std::to_string(e);
    return d;
}

/// Invariants only; never a re-implementation of the decision table.
void check_sweep_invariants(const Fake& fk, const Inspection& r, Facet f,
                            const std::vector<Fault>& faults) {
    INFO(describe_faults(f, faults));
    // reason.empty() iff supported; a refusal that read nothing carries no rows.
    CHECK(r.reason.empty() == (r.status == StatusState::supported));
    if (r.status == StatusState::supported) {
        REQUIRE(r.rows.size() >= 2);
        CHECK(r.rows.front().rfind("target|", 0) == 0);
    }
    if (r.status == StatusState::unavailable)
        CHECK(r.rows.empty());
    if (!r.rows.empty())
        CHECK(r.rows.front().rfind("target|", 0) == 0);
    // Every comma-joined reason token is in the closed vocabulary.
    const auto allowed = closed_tokens(f);
    std::size_t from = 0;
    while (!r.reason.empty() && from <= r.reason.size()) {
        const std::size_t comma = r.reason.find(',', from);
        const std::string t = r.reason.substr(from, comma == std::string::npos ? comma : comma - from);
        INFO("token: " << t);
        CHECK(allowed.count(t) == 1);
        if (comma == std::string::npos)
            break;
        from = comma + 1;
    }
    // No read after a refused identity slot, and the mount table only for a not-found open.
    if (fault_of(faults, "open") != 0) {
        CHECK(fk.reads.empty());
        CHECK(fk.boot_calls == 0);
    } else if (fault_of(faults, "stat") != 0) {
        CHECK(fk.reads == std::vector<std::string>{"stat"});
        CHECK(fk.boot_calls == 0);
    } else if (fault_of(faults, "boot_id") != 0) {
        CHECK(fk.reads == std::vector<std::string>{"stat"});
        CHECK(fk.boot_calls == 1);
    }
    CHECK(fk.mount_calls == (fault_of(faults, "open") == ENOENT ? 1 : 0));
    // The README's bound: at most five bounded reads (the mount table replaces them all when the
    // open is not found).
    CHECK(fk.reads.size() + static_cast<std::size_t>(fk.boot_calls + fk.mount_calls) <= 5);
}

void sweep_case(Facet f, const std::vector<Fault>& faults) {
    Fake fk;
    fk.then("stat", ok(make_stat(987654))); // two stat results: the identity read, then the re-read
    for (const auto& [slot, err] : faults)
        inject(fk, slot, err);
    const auto r = run(fk, f);
    check_sweep_invariants(fk, r, f, faults);
}

} // namespace

TEST_CASE("processes inspect classify_macos_errno maps only ESRCH to not found", "[processes_inspect]") {
    static_assert(classify_macos_errno(ESRCH) == ReadState::not_found);
    CHECK(classify_macos_errno(0) == ReadState::ok);
    CHECK(classify_macos_errno(ESRCH) == ReadState::not_found);
    CHECK(classify_macos_errno(ENOENT) == ReadState::io); // never "the process is gone"
    CHECK(classify_macos_errno(EACCES) == ReadState::denied);
    CHECK(classify_macos_errno(EPERM) == ReadState::denied);
    CHECK(classify_macos_errno(EIO) == ReadState::io);
}

TEST_CASE("processes inspect classify_open_errno covers every arm", "[processes_inspect]") {
    static_assert(classify_open_errno(0) == ReadState::ok);
    CHECK(classify_open_errno(0) == ReadState::ok);
    CHECK(classify_open_errno(ENOENT) == ReadState::not_found);
    CHECK(classify_open_errno(ESRCH) == ReadState::not_found);
    CHECK(classify_open_errno(EACCES) == ReadState::denied);
    CHECK(classify_open_errno(EPERM) == ReadState::denied);
    CHECK(classify_open_errno(EIO) == ReadState::io);
    CHECK(classify_open_errno(ENOTDIR) == ReadState::io);
}

TEST_CASE("processes inspect classify_read covers every arm", "[processes_inspect]") {
    CHECK(classify_read(RawErr::none, 0) == ReadState::ok);
    CHECK(classify_read(RawErr::none, EIO) == ReadState::ok); // errno is meaningful for io only
    CHECK(classify_read(RawErr::oversized, 0) == ReadState::oversized);
    CHECK(classify_read(RawErr::io, ENOENT) == ReadState::not_found);
    CHECK(classify_read(RawErr::io, ESRCH) == ReadState::not_found);
    CHECK(classify_read(RawErr::io, EACCES) == ReadState::denied);
    CHECK(classify_read(RawErr::io, EPERM) == ReadState::denied);
    CHECK(classify_read(RawErr::io, EIO) == ReadState::io);
    CHECK(classify_read(RawErr::io, 0) == ReadState::io);
    CHECK(classify_read(RawErr::symlink_refused, 0) == ReadState::io);
    CHECK(classify_read(RawErr::not_regular, 0) == ReadState::io);
}

TEST_CASE("processes inspect happy path per facet", "[processes_inspect]") {
    const std::map<Facet, std::vector<std::string>> expected{
        {Facet::resource_limits,
         {"limit|cpu_time|unlimited|unlimited|seconds", "limit|open_files|1024|1048576|count",
          "limit|nice_priority|0|0|none"}},
        {Facet::sigmasks,
         {"sigmask|pending|0000000000000000", "sigmask|shared_pending|0000000000000001",
          "sigmask|blocked|0000000000010000", "sigmask|ignored|0000000000384004",
          "sigmask|caught|0000000180000000"}},
        {Facet::caps,
         {"cap|inheritable|0000000000000000", "cap|permitted|000001ffffffffff",
          "cap|effective|000001ffffffffff", "cap|bounding|000001ffffffffff",
          "cap|ambient|0000000000000000"}},
        {Facet::seccomp, {"seccomp|filter|3|1"}},
        {Facet::oom, {"oom|100|-5"}},
        {Facet::sched, {"sched|other|0|0|0-15"}},
    };
    for (Facet f : kAll) {
        INFO("facet: " << facet_name(f));
        const Fake fk;
        const auto r = run(fk, f);
        CHECK(r.status == StatusState::supported);
        CHECK(r.reason.empty());
        REQUIRE_FALSE(r.rows.empty());
        CHECK(r.rows.front() == "target|4242|" + kToken + "|" + std::string{facet_name(f)});
        CHECK(facet_rows(r) == expected.at(f));
        CHECK(fk.mount_calls == 0);
    }
}

TEST_CASE("processes inspect a not-found open reads the mount table once", "[processes_inspect]") {
    for (int err : {ENOENT, ESRCH}) {
        Fake fk;
        fk.open_errno = err;
        const auto r = run(fk, Facet::oom);
        CHECK(r.status == StatusState::unavailable);
        CHECK(r.reason == tok("no_such_process"));
        CHECK(r.rows.empty());
        CHECK(fk.reads.empty());
        CHECK(fk.boot_calls == 0);
        CHECK(fk.mount_calls == 1);
    }
}

TEST_CASE("processes inspect a hidden /proc never asserts the process is gone",
          "[processes_inspect]") {
    for (const char* opt : {"rw,hidepid=2", "rw,hidepid=invisible", "rw,hidepid=ptraceable"}) {
        Fake fk;
        fk.open_errno = ENOENT;
        fk.mount = ok("23 28 0:21 / /proc rw shared:13 - proc proc " + std::string{opt} + "\n");
        const auto r = run(fk, Facet::oom);
        INFO(opt);
        CHECK(r.status == StatusState::unavailable);
        CHECK(r.reason == tok("no_such_process_or_hidden"));
        CHECK(r.rows.empty());
        CHECK(fk.reads.empty());
    }
    // An unreadable, oversized or /proc-less mount table is the weaker answer, never a bare gone.
    for (const RawRead& m : {io(EACCES), io(EIO), raw(RawErr::oversized),
                             ok("1 2 0:1 / /sys rw - sysfs sysfs rw\n"), ok(""),
                             ok("23 28 0:21 / /proc rw - tmpfs tmpfs rw\n")}) {
        Fake fk;
        fk.open_errno = ENOENT;
        fk.mount = m;
        const auto r = run(fk, Facet::oom);
        CHECK(r.reason == tok("no_such_process_or_hidden"));
        CHECK(r.rows.empty());
        CHECK(fk.reads.empty());
        CHECK(fk.mount_calls == 1);
    }
}

TEST_CASE("processes inspect a refused or failed open reads nothing and skips the mount table",
          "[processes_inspect]") {
    for (int err : {EACCES, EPERM}) {
        Fake fk;
        fk.open_errno = err;
        const auto r = run(fk, Facet::caps);
        CHECK(r.status == StatusState::permission_denied);
        CHECK(r.reason == tok("permission_denied"));
        CHECK(r.rows.empty());
        CHECK(fk.reads.empty());
        CHECK(fk.mount_calls == 0);
    }
    Fake fk;
    fk.open_errno = EIO;
    const auto r = run(fk, Facet::caps);
    CHECK(r.status == StatusState::unavailable);
    CHECK(r.reason == tok("identity_unreadable"));
    CHECK(fk.reads.empty());
    CHECK(fk.mount_calls == 0);
}

TEST_CASE("processes inspect identity failures are mapped and nothing else is read",
          "[processes_inspect]") {
    struct Case {
        RawRead stat;
        StatusState state;
        const char* reason;
    };
    const Case cases[] = {
        {io(ENOENT), StatusState::unavailable, "no_such_process"}, // opened, then exited
        {io(ESRCH), StatusState::unavailable, "no_such_process"},
        {io(EACCES), StatusState::permission_denied, "permission_denied"},
        {io(EIO), StatusState::unavailable, "identity_unreadable"},
        {raw(RawErr::oversized), StatusState::unavailable, "identity_unreadable"},
        {ok("garbage"), StatusState::unavailable, "identity_unreadable"},
        {ok(""), StatusState::unavailable, "identity_unreadable"},
    };
    for (const auto& c : cases) {
        Fake fk;
        fk.set("stat", c.stat);
        const auto r = run(fk, Facet::oom);
        CHECK(r.status == c.state);
        CHECK(r.reason == tok(c.reason));
        CHECK(r.rows.empty());
        CHECK(fk.reads == std::vector<std::string>{"stat"});
        CHECK(fk.mount_calls == 0); // the directory opened: never the mount table
    }
    for (const RawRead& b : {io(EIO), io(ENOENT), raw(RawErr::oversized), ok(""), ok("ZZZZZZZZ-")}) {
        Fake fk;
        fk.boot = b;
        const auto r = run(fk, Facet::oom);
        CHECK(r.status == StatusState::unavailable);
        CHECK(r.reason == tok("identity_unreadable"));
        CHECK(fk.reads == std::vector<std::string>{"stat"});
    }
    // A refused boot_id is a refusal, not an unreadable identity (also for a visible pid), and
    // nothing further is read.
    for (const RawRead& b : {io(EACCES), io(EPERM)}) {
        Fake fk;
        fk.boot = b;
        const auto r = run(fk, Facet::oom);
        CHECK(r.status == StatusState::permission_denied);
        CHECK(r.reason == tok("permission_denied"));
        CHECK(r.rows.empty());
        CHECK(fk.reads == std::vector<std::string>{"stat"});
        CHECK(fk.boot_calls == 1);
        CHECK(fk.mount_calls == 0);
    }
}

TEST_CASE("processes inspect a start_time guard refuses a reused pid before reading anything else",
          "[processes_inspect]") {
    {
        Fake fk;
        const auto r = run(fk, Facet::caps, "0123abcd.1");
        CHECK(r.status == StatusState::unavailable);
        CHECK(r.reason == tok("pid_reused"));
        CHECK(r.rows.empty());
        CHECK(fk.reads == std::vector<std::string>{"stat"});
    }
    {
        // A token from another boot is a different process as far as this boot is concerned.
        Fake fk;
        const auto r = run(fk, Facet::caps, "ffffffff.987654");
        CHECK(r.reason == tok("pid_reused"));
    }
    {
        Fake fk;
        CHECK(run(fk, Facet::caps, kToken).status == StatusState::supported);
        Fake fk2;
        CHECK(run(fk2, Facet::caps, "").status == StatusState::supported);
    }
}

TEST_CASE("processes inspect a torn read discards every row", "[processes_inspect]") {
    {
        Fake fk; // the second stat fails
        fk.then("stat", io(ESRCH));
        const auto r = run(fk, Facet::oom);
        CHECK(r.status == StatusState::unavailable);
        CHECK(r.reason == tok("torn_read"));
        CHECK(r.rows.empty());
    }
    {
        Fake fk; // the second stat answers a different start time: the pid was recycled
        fk.then("stat", ok(make_stat(1)));
        const auto r = run(fk, Facet::oom);
        CHECK(r.reason == tok("torn_read"));
        CHECK(r.rows.empty());
    }
    {
        Fake fk; // the second stat is unparseable
        fk.then("stat", ok("garbage"));
        CHECK(run(fk, Facet::oom).reason == tok("torn_read"));
    }
    {
        // One oom file absent beside a readable one, stat stable: the half-built row is discarded
        // and the answer is torn_read. Pinned current behaviour (issue #8085): a file that is
        // absent for good reads as transient, exactly like a process that exited.
        Fake adj_gone;
        adj_gone.set("oom_score_adj", io(ENOENT));
        const auto a = run(adj_gone, Facet::oom);
        CHECK(a.status == StatusState::unavailable);
        CHECK(a.reason == tok("torn_read"));
        CHECK(a.rows.empty());
        Fake score_gone;
        score_gone.set("oom_score", io(ENOENT));
        const auto b = run(score_gone, Facet::oom);
        CHECK(b.status == StatusState::unavailable);
        CHECK(b.reason == tok("torn_read"));
        CHECK(b.rows.empty());
    }
    for (Facet f : kAll) { // a facet source vanishing after identity means the process exited
        Fake fk;
        for (const char* n : {"status", "limits", "oom_score", "oom_score_adj"})
            fk.set(n, io(ENOENT));
        const auto r = run(fk, f);
        INFO(facet_name(f));
        CHECK(r.status == StatusState::unavailable);
        CHECK(r.reason == tok("torn_read"));
        CHECK(r.rows.empty());
    }
}

TEST_CASE("processes inspect read order: stat first and last, a facet reads only its own sources",
          "[processes_inspect]") {
    const std::map<Facet, std::vector<std::string>> expected{
        {Facet::resource_limits, {"stat", "limits", "stat"}},
        {Facet::sigmasks, {"stat", "status", "stat"}},
        {Facet::caps, {"stat", "status", "stat"}},
        {Facet::seccomp, {"stat", "status", "stat"}},
        {Facet::oom, {"stat", "oom_score", "oom_score_adj", "stat"}},
        {Facet::sched, {"stat", "status", "stat"}},
    };
    for (Facet f : kAll) {
        const Fake fk;
        (void)run(fk, f);
        INFO(facet_name(f));
        CHECK(fk.reads == expected.at(f));
        CHECK(fk.boot_calls == 1);
    }
}

TEST_CASE("processes inspect requests exact source caps", "[processes_inspect]") {
    // LITERALS, never the constants under test: the README publishes these numbers, so a cap
    // that moves must fail here. boot_id and mountinfo are nullary at the boundary, so their
    // two caps are pinned as constants instead.
    const std::map<std::string, std::size_t> expected_cap{{"stat", 4096},
                                                          {"status", 16384},
                                                          {"limits", 8192},
                                                          {"oom_score", 64},
                                                          {"oom_score_adj", 64}};
    for (Facet f : kAll) {
        INFO(facet_name(f));
        const Fake fk;
        const auto r = run(fk, f);
        REQUIRE(r.status == StatusState::supported);
        REQUIRE(fk.reads.size() >= 2);
        REQUIRE(fk.read_caps.size() == fk.reads.size());
        CHECK(fk.reads.front() == "stat");
        CHECK(fk.reads.back() == "stat");
        for (std::size_t i = 0; i < fk.reads.size(); ++i) {
            INFO("read " << i << ": " << fk.reads[i]);
            const auto it = expected_cap.find(fk.reads[i]);
            REQUIRE(it != expected_cap.end());
            CHECK(fk.read_caps[i] == it->second);
        }
    }
    static_assert(kBootIdCap == 64);
    static_assert(kMountinfoCap == 1024 * 1024);
}

TEST_CASE("processes inspect partial reads are constrained, all-denied is permission_denied",
          "[processes_inspect]") {
    {
        Fake fk;
        fk.set("oom_score_adj", io(EACCES));
        const auto r = run(fk, Facet::oom);
        CHECK(r.status == StatusState::constrained);
        CHECK(facet_rows(r) == std::vector<std::string>{"oom|100|-"});
        CHECK(has_token(r, tok("oom:permission_denied")));
    }
    {
        Fake fk;
        fk.set("oom_score", io(EACCES));
        fk.set("oom_score_adj", io(EPERM));
        const auto r = run(fk, Facet::oom);
        CHECK(r.status == StatusState::permission_denied);
        CHECK(r.rows.size() == 1); // only the target row
    }
    {
        Fake fk; // one denied + one failed with zero rows is NOT permission_denied
        fk.set("oom_score", io(EACCES));
        fk.set("oom_score_adj", io(EIO));
        const auto r = run(fk, Facet::oom);
        CHECK(r.status == StatusState::constrained);
        CHECK(r.rows.size() == 1);
        CHECK(has_token(r, tok("oom:permission_denied")));
        CHECK(has_token(r, tok("oom:read_failed")));
    }
    {
        Fake fk;
        fk.set("limits", raw(RawErr::oversized));
        const auto r = run(fk, Facet::resource_limits);
        CHECK(r.status == StatusState::constrained);
        CHECK(has_token(r, tok("resource_limits:oversized")));
    }
    {
        Fake fk; // sched keeps its stat-derived fields when status cannot be read
        fk.set("status", io(EACCES));
        const auto r = run(fk, Facet::sched);
        CHECK(r.status == StatusState::constrained);
        CHECK(facet_rows(r) == std::vector<std::string>{"sched|other|0|0|-"});
        CHECK(has_token(r, tok("sched:permission_denied")));
    }
}

TEST_CASE("processes inspect every required key is required", "[processes_inspect]") {
    {
        Fake fk; // Seccomp missing
        fk.set("status", ok("Cpus_allowed_list:\t0\nNoNewPrivs:\t0\n"));
        const auto r = run(fk, Facet::seccomp);
        CHECK(r.status == StatusState::constrained);
        CHECK(has_token(r, tok("seccomp:malformed")));
        CHECK(facet_rows(r) == std::vector<std::string>{"seccomp|-|-|0"});
    }
    {
        Fake fk; // CapAmb missing: four rows and a token
        std::string st = kStatus;
        st.erase(st.find("CapAmb:"), std::string{"CapAmb:\t0000000000000000\n"}.size());
        fk.set("status", ok(st));
        const auto r = run(fk, Facet::caps);
        CHECK(r.status == StatusState::constrained);
        CHECK(has_token(r, tok("caps:malformed")));
        CHECK(facet_rows(r).size() == 4);
    }
    {
        Fake fk; // the 128-signal shape: 32-digit masks
        std::string st;
        for (const char* k : {"SigPnd", "ShdPnd", "SigBlk", "SigIgn", "SigCgt"})
            st += std::string{k} + ":\t" + std::string(32, '0') + "\n";
        fk.set("status", ok(st));
        const auto r = run(fk, Facet::sigmasks);
        CHECK(r.status == StatusState::constrained);
        CHECK(has_token(r, tok("sigmasks:malformed")));
        CHECK(facet_rows(r).empty());
    }
    {
        Fake fk; // Cpus_allowed_list missing
        std::string st = kStatus;
        st.erase(st.find("Cpus_allowed_list:"));
        fk.set("status", ok(st));
        const auto r = run(fk, Facet::sched);
        CHECK(r.status == StatusState::constrained);
        CHECK(has_token(r, tok("sched:malformed")));
        CHECK(facet_rows(r) == std::vector<std::string>{"sched|other|0|0|-"});
    }
    {
        Fake fk; // optional keys missing: supported, dashes, no token
        fk.set("status", ok("Seccomp:\t0\nCpus_allowed_list:\t0\n"));
        const auto r = run(fk, Facet::seccomp);
        CHECK(r.status == StatusState::supported);
        CHECK(facet_rows(r) == std::vector<std::string>{"seccomp|disabled|-|-"});
    }
    {
        Fake fk; // an optional key present but invalid is malformed
        fk.set("status", ok("Seccomp:\t0\nNoNewPrivs:\t7\nCpus_allowed_list:\t0\n"));
        const auto r = run(fk, Facet::seccomp);
        CHECK(r.status == StatusState::constrained);
        CHECK(has_token(r, tok("seccomp:malformed")));
    }
    {
        Fake fk; // an unparseable oom value
        fk.set("oom_score", ok("abc\n"));
        const auto r = run(fk, Facet::oom);
        CHECK(r.status == StatusState::constrained);
        CHECK(has_token(r, tok("oom:malformed")));
        CHECK(facet_rows(r) == std::vector<std::string>{"oom|-|-5"});
    }
}

TEST_CASE("processes inspect limits: unknown row and empty file", "[processes_inspect]") {
    {
        Fake fk;
        fk.set("limits", ok(kLimits + "Max invented 1 2 bytes\n"));
        const auto r = run(fk, Facet::resource_limits);
        CHECK(r.status == StatusState::constrained);
        CHECK(has_token(r, tok("resource_limits:unknown_row")));
        CHECK(facet_rows(r).size() == 3); // the known rows are kept
    }
    {
        Fake fk; // the kernel's answer for a target being reaped
        fk.set("limits", ok(""));
        const auto r = run(fk, Facet::resource_limits);
        CHECK(r.status == StatusState::constrained);
        CHECK(has_token(r, tok("resource_limits:malformed")));
        CHECK(facet_rows(r).empty());
    }
    {
        Fake fk; // the header and only lines this plugin does not know: both rules fire
        fk.set("limits", ok("Limit                     Soft Limit           Hard Limit           Units     \n"
                            "Max invented              1                    2                    bytes     \n"));
        const auto r = run(fk, Facet::resource_limits);
        CHECK(r.status == StatusState::constrained);
        CHECK(has_token(r, tok("resource_limits:malformed")));
        CHECK(has_token(r, tok("resource_limits:unknown_row")));
        CHECK(facet_rows(r).empty());
    }
}

TEST_CASE("processes inspect null-delivery sweep: no facet is supported on zero bytes",
          "[processes_inspect]") {
    for (Facet f : kAll) {
        Fake fk;
        for (const char* n : {"status", "limits", "oom_score", "oom_score_adj"})
            fk.set(n, ok(""));
        const auto r = run(fk, f);
        INFO(facet_name(f));
        CHECK(r.status == StatusState::constrained);
        CHECK(has_token(r, tok(std::string{facet_name(f)} + ":malformed")));
    }
}

TEST_CASE("processes inspect supported implies at least one facet row", "[processes_inspect]") {
    // Sweep: every combination of one broken source per facet. Whatever the outcome, a supported
    // answer always carries a facet row.
    const std::vector<RawRead> breaks = {ok(""), ok("garbage\n"), io(EACCES), io(EIO),
                                         raw(RawErr::oversized), raw(RawErr::not_regular)};
    for (Facet f : kAll)
        for (const char* src : {"status", "limits", "oom_score", "oom_score_adj"})
            for (const auto& b : breaks) {
                Fake fk;
                fk.set(src, b);
                const auto r = run(fk, f);
                if (r.status == StatusState::supported)
                    CHECK(facet_rows(r).size() >= 1);
            }
}

TEST_CASE("processes inspect bounded fault sweep over the read sequence", "[processes_inspect]") {
    // Up to two simultaneous faults at any slots of any facet's read sequence, each one of the
    // errnos a host under pressure produces. Whatever happens, the answer keeps its shape.
    constexpr int kErrnos[] = {EMFILE, ENFILE, ENOMEM, EIO, EACCES, ENOENT};
    for (Facet f : kAll) {
        const auto slots = sweep_slots(f);
        sweep_case(f, {});
        for (std::size_t a = 0; a < slots.size(); ++a)
            for (int ea : kErrnos) {
                sweep_case(f, std::vector<Fault>{{slots[a], ea}});
                for (std::size_t b = a + 1; b < slots.size(); ++b)
                    for (int eb : kErrnos)
                        sweep_case(f, std::vector<Fault>{{slots[a], ea}, {slots[b], eb}});
            }
    }
    // Pinned current behaviour (issue #8085): descriptor exhaustion is not told apart from a
    // permanent failure. EMFILE at the stat re-read reads as a torn read, and EMFILE at the
    // directory open as an unreadable identity.
    {
        Fake fk;
        fk.then("stat", io(EMFILE));
        const auto r = run(fk, Facet::oom);
        CHECK(r.status == StatusState::unavailable);
        CHECK(r.reason == tok("torn_read"));
        CHECK(r.rows.empty());
    }
    {
        Fake fk;
        fk.open_errno = EMFILE;
        const auto r = run(fk, Facet::oom);
        CHECK(r.status == StatusState::unavailable);
        CHECK(r.reason == tok("identity_unreadable"));
        CHECK(r.rows.empty());
        CHECK(fk.reads.empty());
        CHECK(fk.mount_calls == 0);
    }
}

TEST_CASE("processes inspect a zombie stat state is neither read nor emitted",
          "[processes_inspect]") {
    // A labelled fixture, not a real zombie: parse_stat never reads the state token, so a stat
    // line carrying Z answers exactly as one carrying S (supported, target row first, no state
    // field). Pinned pending issue #8068; what a real zombie's /proc files do is a Linux host
    // probe, not this test.
    for (Facet f : kAll) {
        INFO(facet_name(f));
        const Fake live;
        Fake zombie;
        zombie.set("stat", ok(make_stat(987654, 0, 0, 0, 'Z')));
        const auto a = run(live, f);
        const auto b = run(zombie, f);
        CHECK(b.status == StatusState::supported);
        CHECK(b.reason.empty());
        REQUIRE_FALSE(b.rows.empty());
        CHECK(b.rows.front() == "target|4242|" + kToken + "|" + std::string{facet_name(f)});
        CHECK(b.rows == a.rows);
    }
}

TEST_CASE("processes inspect a leg that throws after writing ends on the exception row",
          "[processes_inspect]") {
    // Pinned shape (issue #8086): rows a leg wrote before it threw stay in front of the exception
    // status row, so the response can open with a `supported` status row. Consumers read the typed
    // result status, which is UNAVAILABLE / UNKNOWN here, and the LAST row.
    YuzuPluginDescriptor d{};
    d.execute = &exec_exec;
    const std::vector<std::string> tail{"status|inspect|unsupported|linux:leg:exception"};
    struct Case {
        LegFn leg;
        std::vector<std::string> before;
    };
    const Case cases[] = {
        {&status_then_throwing_leg, {"status|inspect|supported|-"}},
        {&status_row_then_throwing_leg,
         {"status|inspect|supported|-", "target|4242|0123abcd.1|oom"}},
    };
    for (const auto& c : cases) {
        g_exec = ExecArgs{};
        g_exec.leg = c.leg;
        const auto r = dispatch(d);
        std::vector<std::string> expected = c.before;
        expected.insert(expected.end(), tail.begin(), tail.end());
        CHECK(r.rc == 0); // contained, never unwound
        CHECK(captured_rows(r.captured) == expected);
        CHECK(r.result_status == YUZU_RESULT_STATUS_UNAVAILABLE);
        CHECK(r.result_completeness == YUZU_RESULT_COMPLETENESS_UNKNOWN);
        CHECK(r.result_provenance == "linux:leg:exception");
    }
}

TEST_CASE("processes inspect parse_request", "[processes_inspect]") {
    CHECK(parse_request("4242", "caps", "").has_value());
    CHECK(parse_request("4242", "caps", kToken).has_value());
    CHECK(parse_request("4242", "caps", "")->start_time.empty());
    CHECK(parse_request("", "caps", "").error() == "processes:inspect:invalid_pid");
    CHECK(parse_request("0", "caps", "").error() == "processes:inspect:invalid_pid");
    CHECK(parse_request("4242", "", "").error() == "processes:inspect:invalid_facet");
    CHECK(parse_request("4242", "all", "").error() == "processes:inspect:invalid_facet");
    CHECK(parse_request("4242", "caps", "zz").error() == "processes:inspect:invalid_start_time");
    CHECK(parse_request("4242", "caps", "0123ABCD.1").error() ==
          "processes:inspect:invalid_start_time");
}

TEST_CASE("processes inspect execute_inspect: validation, dispatch and containment",
          "[processes_inspect]") {
    YuzuPluginDescriptor d{};
    d.execute = &exec_exec;

    g_exec = ExecArgs{};
    g_exec.leg = &counting_leg;
    {
        g_exec.action = "other";
        const auto r = dispatch(d);
        CHECK(r.rc == 1);
        CHECK(captured_rows(r.captured) == std::vector<std::string>{"unknown action: other"});
        CHECK(g_exec.leg_calls == 0);
    }
    for (const auto& bad : std::vector<std::pair<const char*, const char*>>{
             {"pid", "processes:inspect:invalid_pid"},
             {"facet", "processes:inspect:invalid_facet"},
             {"start_time", "processes:inspect:invalid_start_time"}}) {
        g_exec = ExecArgs{};
        g_exec.leg = &counting_leg;
        if (std::string{bad.first} == "pid")
            g_exec.pid = "abc";
        else if (std::string{bad.first} == "facet")
            g_exec.facet = "all";
        else
            g_exec.start_time = "zz";
        const auto r = dispatch(d);
        CHECK(r.rc == 1);
        CHECK(captured_rows(r.captured) == std::vector<std::string>{std::string{"status|inspect|unavailable|"} + bad.second});
        CHECK(r.result_status == YUZU_RESULT_STATUS_UNAVAILABLE);
        CHECK(g_exec.leg_calls == 0); // the leg never runs on invalid input
    }
    {
        g_exec = ExecArgs{};
        g_exec.leg = &throwing_leg;
        const auto r = dispatch(d);
        CHECK(r.rc == 0); // contained, never unwound
        CHECK(captured_rows(r.captured) ==
              std::vector<std::string>{"status|inspect|unsupported|linux:leg:exception"});
        CHECK(r.result_status == YUZU_RESULT_STATUS_UNAVAILABLE);
        CHECK(r.result_completeness == YUZU_RESULT_COMPLETENESS_UNKNOWN);
        CHECK(r.result_provenance == "linux:leg:exception");
    }
    {
        g_exec = ExecArgs{};
        g_exec.leg = &counting_leg;
        const auto r = dispatch(d);
        CHECK(r.rc == 0);
        CHECK(g_exec.leg_calls == 1);
    }
}

TEST_CASE("processes inspect report pairs each state with its result status", "[processes_inspect]") {
    struct Case {
        StatusState state;
        const char* token;
        YuzuResultStatus status;
        YuzuResultCompleteness completeness;
    };
    const Case cases[] = {
        {StatusState::supported, "supported", YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_FULL},
        {StatusState::constrained, "constrained", YUZU_RESULT_STATUS_CONSTRAINED,
         YUZU_RESULT_COMPLETENESS_PARTIAL},
        // Deliberate: the pairing every other plugin uses for a refused read.
        {StatusState::permission_denied, "permission_denied", YUZU_RESULT_STATUS_PERMISSION_DENIED,
         YUZU_RESULT_COMPLETENESS_PARTIAL},
        {StatusState::unavailable, "unavailable", YUZU_RESULT_STATUS_UNAVAILABLE,
         YUZU_RESULT_COMPLETENESS_UNKNOWN},
        {StatusState::unsupported, "unsupported", YUZU_RESULT_STATUS_UNAVAILABLE,
         YUZU_RESULT_COMPLETENESS_UNKNOWN},
    };
    YuzuPluginDescriptor d{};
    d.execute = &report_exec;
    for (const auto& c : cases) {
        const bool supported = c.state == StatusState::supported;
        const Inspection in{c.state, supported ? std::string{} : tok("x:y"), {"target|1|0123abcd.1|oom"}};
        g_report_input = &in;
        const auto r = dispatch(d);
        INFO(c.token);
        const auto rows = captured_rows(r.captured);
        REQUIRE(rows.size() == 2);
        CHECK(rows[0] == std::string{"status|inspect|"} + c.token + "|" + (supported ? "-" : tok("x:y")));
        CHECK(rows[1] == "target|1|0123abcd.1|oom");
        CHECK(r.result_status == c.status);
        CHECK(r.result_completeness == c.completeness);
        CHECK(r.result_provenance == (supported ? std::string{} : tok("x:y")));
    }
}

// ---- inspect_macos over an in-memory fake libproc / sysctl ---------------------------------------

namespace {

const std::string kMacBoot = "0123ABCD-4567-89AB-CDEF-0123456789AB";
// The number is mac_identity_number(1700000000, 123456, kMacAbstime), a 64-bit fold computed by an
// independent implementation (not read back from the code under test).
constexpr std::uint64_t kMacAbstime = 10088783211851ULL;
const std::string kMacToken = "0123abcd.5209951589045475912";

/// The fake kernel: records every call so the one-snapshot rule is asserted, not assumed.
struct MacFake {
    MacBsdInfo info{0, 1700000000, 123456, 7, kMacAbstime};
    RawRead boot = ok(kMacBoot);
    mutable int bsd_calls = 0;
    mutable int boot_calls = 0;

    MacSource src() const {
        MacSource s;
        s.bsdinfo = [this] {
            ++bsd_calls;
            return info;
        };
        s.boot_session = [this] {
            ++boot_calls;
            return boot;
        };
        return s;
    }
};

Inspection run_mac(const MacFake& fk, Facet f, const std::string& start_time = {}) {
    return inspect_macos(req(f, start_time), fk.src());
}

const std::string kMacTokPrefix = "macos:processes:inspect:";

} // namespace

TEST_CASE("processes inspect macOS: sched answers the nice value from one snapshot",
          "[processes_inspect]") {
    const MacFake fk;
    const auto r = run_mac(fk, Facet::sched);
    CHECK(r.status == StatusState::constrained);
    CHECK(r.reason == kMacTokPrefix + "sched:nice_only");
    REQUIRE(r.rows.size() == 2);
    CHECK(r.rows[0] == "target|4242|" + kMacToken + "|sched");
    CHECK(r.rows[1] == "sched|-|7|-|-");
    CHECK(fk.bsd_calls == 1);
    CHECK(fk.boot_calls == 1);
}

TEST_CASE("processes inspect macOS: the other five facets answer unsupported and read nothing",
          "[processes_inspect]") {
    struct Case {
        Facet facet;
        const char* token;
    };
    const Case cases[] = {
        {Facet::resource_limits, "resource_limits:not_exposed_by_libproc"},
        {Facet::sigmasks, "sigmasks:not_exposed_by_libproc"},
        {Facet::oom, "oom:not_exposed_by_libproc"},
        {Facet::caps, "caps:no_os_equivalent"},
        {Facet::seccomp, "seccomp:no_os_equivalent"},
    };
    // These five plus sched are every facet: a facet added without a macOS ruling fails here
    // rather than answering a permanent unsupported by default.
    CHECK(std::size(cases) + 1 == kFacetNames.size());
    for (const auto& c : cases) {
        for (const std::string& st : {std::string{}, kMacToken}) {
            const MacFake fk;
            const auto r = run_mac(fk, c.facet, st);
            INFO(c.token);
            CHECK(r.status == StatusState::unsupported);
            CHECK(r.reason == kMacTokPrefix + c.token);
            CHECK(r.rows.empty());
            CHECK(fk.bsd_calls == 0);
            CHECK(fk.boot_calls == 0);
        }
    }
}

TEST_CASE("processes inspect macOS: a read errno is classified once", "[processes_inspect]") {
    struct Case {
        int err;
        StatusState state;
        const char* cause;
    };
    const Case cases[] = {
        {ESRCH, StatusState::unavailable, "no_such_process"},
        {EPERM, StatusState::permission_denied, "permission_denied"},
        {EACCES, StatusState::permission_denied, "permission_denied"},
        {EIO, StatusState::unavailable, "identity_unreadable"},
        {EINVAL, StatusState::unavailable, "identity_unreadable"},
        // ENOENT is not an answer proc_pidinfo documents; it must never read as "the process is gone".
        {ENOENT, StatusState::unavailable, "identity_unreadable"},
    };
    for (const auto& c : cases) {
        MacFake fk;
        fk.info.err = c.err;
        const auto r = run_mac(fk, Facet::sched);
        INFO(c.err);
        CHECK(r.status == c.state);
        CHECK(r.reason == kMacTokPrefix + c.cause);
        CHECK(r.rows.empty());
        CHECK(fk.bsd_calls == 1);
        CHECK(fk.boot_calls == 0);
    }
}

TEST_CASE("processes inspect macOS: identity that cannot be built is identity_unreadable",
          "[processes_inspect]") {
    const std::string unreadable = kMacTokPrefix + "identity_unreadable";
    {
        MacFake fk;
        fk.info.start_usec = 1000000;
        const auto r = run_mac(fk, Facet::sched);
        CHECK(r.status == StatusState::unavailable);
        CHECK(r.reason == unreadable);
        CHECK(fk.boot_calls == 0);
    }
    {
        MacFake fk;
        fk.info.start_sec = 0;
        CHECK(run_mac(fk, Facet::sched).reason == unreadable);
    }
    {
        MacFake fk;
        fk.boot = io(EIO);
        const auto r = run_mac(fk, Facet::sched);
        CHECK(r.status == StatusState::unavailable);
        CHECK(r.reason == unreadable);
    }
    {
        MacFake fk;
        fk.boot = io(EPERM);
        const auto r = run_mac(fk, Facet::sched);
        CHECK(r.status == StatusState::permission_denied);
        CHECK(r.reason == kMacTokPrefix + "permission_denied");
    }
    {
        MacFake fk;
        fk.boot = ok("0123ABCG-4567");
        CHECK(run_mac(fk, Facet::sched).reason == unreadable);
    }
    // A boot-session read that fails, is empty, or is refused for a too-small buffer (ENOMEM,
    // what a value over the 64-byte buffer gives) never builds an identity.
    for (const RawRead& boot : {io(ENOENT), ok(""), io(ENOMEM)}) {
        MacFake fk;
        fk.boot = boot;
        const auto r = run_mac(fk, Facet::sched);
        CHECK(r.status == StatusState::unavailable);
        CHECK(r.reason == unreadable);
        CHECK(r.rows.empty());
    }
    {
        MacFake fk;
        fk.boot = ok("ABCDEF01-4567");
        const auto r = run_mac(fk, Facet::sched);
        REQUIRE(r.rows.size() == 2);
        // folded to lower case
        CHECK(r.rows[0] == "target|4242|abcdef01.5209951589045475912|sched");
    }
}

TEST_CASE("processes inspect macOS: the start_time guard", "[processes_inspect]") {
    {
        const MacFake fk;
        const auto r = run_mac(fk, Facet::sched, kMacToken);
        CHECK(r.status == StatusState::constrained);
        REQUIRE(r.rows.size() == 2);
        CHECK(r.rows[0] == "target|4242|" + kMacToken + "|sched");
    }
    {
        const MacFake fk;
        const auto r = run_mac(fk, Facet::sched, "0123abcd.1");
        CHECK(r.status == StatusState::unavailable);
        CHECK(r.reason == kMacTokPrefix + "pid_reused");
        CHECK(r.rows.empty());
        CHECK(fk.bsd_calls == 1);
        CHECK(fk.boot_calls == 1);
    }
    {
        // The same start number under another boot session is another process.
        const MacFake fk;
        const auto r = run_mac(fk, Facet::sched, "ffffffff.5209951589045475912");
        CHECK(r.status == StatusState::unavailable);
        CHECK(r.reason == kMacTokPrefix + "pid_reused");
        CHECK(r.rows.empty());
    }
}

TEST_CASE("processes inspect macOS: every bounded-call status maps to its own answer",
          "[processes_inspect]") {
    using yuzu::agent::ProcSnapshotStatus;
    using Bound = MacBsdInfo::Bound;
    // One line per status, so swapping two branches of mac_bound_from fails here.
    CHECK(mac_bound_from(ProcSnapshotStatus::Completed) == Bound::answered);
    CHECK(mac_bound_from(ProcSnapshotStatus::TimedOut) == Bound::deadline_exceeded);
    CHECK(mac_bound_from(ProcSnapshotStatus::Rejected) == Bound::deadline_exceeded);
    CHECK(mac_bound_from(ProcSnapshotStatus::Busy) == Bound::call_in_progress);
    CHECK(mac_bound_from(ProcSnapshotStatus::Abandoned) == Bound::abandoned_pending);
    // An unlisted status fails closed.
    CHECK(mac_bound_from(static_cast<ProcSnapshotStatus>(99)) == Bound::deadline_exceeded);
}

TEST_CASE("processes inspect macOS: a bounded call that did not answer is never an empty ok",
          "[processes_inspect]") {
    struct Case {
        MacBsdInfo::Bound bound;
        const char* cause;
    };
    const Case cases[] = {
        {MacBsdInfo::Bound::deadline_exceeded, "deadline_exceeded"},
        {MacBsdInfo::Bound::abandoned_pending, "abandoned_call_pending"},
        // A healthy read of another dispatch is its own retryable answer, never "abandoned".
        {MacBsdInfo::Bound::call_in_progress, "call_in_progress"},
    };
    for (const auto& c : cases) {
        MacFake fk;
        fk.info.bound = c.bound;
        // Numbers a fake might still carry must not leak into an answer.
        for (const std::string& st : {std::string{}, kMacToken}) {
            const auto r = run_mac(fk, Facet::sched, st);
            INFO(c.cause);
            CHECK(r.status == StatusState::constrained);
            CHECK(r.reason == kMacTokPrefix + c.cause);
            CHECK(r.rows.empty());
        }
        CHECK(fk.boot_calls == 0); // no identity was built
    }
    // The unsupported facets still answer before any read, so the bound never reaches them.
    MacFake fk;
    fk.info.bound = MacBsdInfo::Bound::deadline_exceeded;
    CHECK(run_mac(fk, Facet::caps).status == StatusState::unsupported);
    CHECK(fk.bsd_calls == 0);
}

TEST_CASE("processes inspect macOS: the monotonic start stamp is part of the identity (UP-3)",
          "[processes_inspect]") {
    // The residual this closes: pid recycled, wall clock stepped back, new wall start equal to
    // the old one to the microsecond. The wall stamps match; only the monotonic stamp differs.
    // Expected token computed by an independent implementation.
    MacFake recycled;
    recycled.info.start_abstime = kMacAbstime + 1;
    const auto r = run_mac(recycled, Facet::sched, kMacToken);
    CHECK(r.status == StatusState::unavailable);
    CHECK(r.reason == kMacTokPrefix + "pid_reused");
    CHECK(r.rows.empty());
    // Unguarded, the same process answers its own (different) token.
    const auto u = run_mac(recycled, Facet::sched);
    REQUIRE(u.rows.size() == 2);
    CHECK(u.rows[0] == "target|4242|0123abcd.14632038698758070891|sched");
    // A zero monotonic stamp is an unset or failed read, never an identity.
    MacFake unset;
    unset.info.start_abstime = 0;
    const auto z = run_mac(unset, Facet::sched);
    CHECK(z.status == StatusState::unavailable);
    CHECK(z.reason == kMacTokPrefix + "identity_unreadable");
    CHECK(z.rows.empty());
    CHECK(unset.boot_calls == 0);
    // The token keeps its contract: the shape the request validator accepts, 29 bytes at most.
    // An array, not a braced list: UINT64_MAX is `unsigned long` on LP64 glibc and a list of
    // mixed types does not deduce.
    for (const std::uint64_t ab : std::array<std::uint64_t, 3>{1, 10088783211851ULL, UINT64_MAX}) {
        MacFake fk;
        fk.info.start_abstime = ab;
        const auto t = run_mac(fk, Facet::sched);
        REQUIRE(t.rows.size() == 2);
        const std::string head = "target|4242|";
        const std::string tail = "|sched";
        const std::string token =
            t.rows[0].substr(head.size(), t.rows[0].size() - head.size() - tail.size());
        CHECK(valid_start_time_token(token));
        CHECK(token.size() <= 29);
    }
}

TEST_CASE("processes inspect macOS: nice value edges", "[processes_inspect]") {
    {
        MacFake fk;
        fk.info.nice = -5;
        const auto r = run_mac(fk, Facet::sched);
        REQUIRE(r.rows.size() == 2);
        CHECK(r.rows[1] == "sched|-|-5|-|-");
    }
    {
        MacFake fk;
        fk.info.nice = 21;
        const auto r = run_mac(fk, Facet::sched);
        CHECK(r.status == StatusState::constrained);
        CHECK(r.reason == kMacTokPrefix + "sched:malformed");
        REQUIRE(r.rows.size() == 1); // the target row only
        CHECK(r.rows[0].starts_with("target|"));
    }
}

TEST_CASE("processes inspect macOS: no fault ever reads as supported or torn", "[processes_inspect]") {
    static const std::regex shape{R"(^[a-z_]+(\|[a-z0-9_.,:-]+)*$)"};
    std::vector<MacFake> fakes(13);
    fakes[1].info.err = ESRCH;
    fakes[2].info.err = EPERM;
    fakes[3].info.err = EIO;
    fakes[4].info.start_sec = 0;
    fakes[5].boot = io(EPERM);
    fakes[6].boot = ok("zzzzzzzz");
    fakes[7].info.nice = 99;
    fakes[8].info.err = EACCES;
    fakes[9].info.err = EINVAL;
    fakes[10].info.start_usec = 1000000;
    fakes[11].boot = io(EIO);
    fakes[12].info.bound = MacBsdInfo::Bound::deadline_exceeded;
    // "" is no guard; the well-formed token "0123abcd.1" never matches a fake's own, so it
    // sweeps the pid_reused branch.
    for (const std::string& start_time : {std::string{}, std::string{"0123abcd.1"}}) {
        for (const auto& fk : fakes) {
            for (const auto& name : kFacetNames) {
                const auto f = parse_facet(name);
                REQUIRE(f.has_value());
                const auto r = run_mac(fk, *f, start_time);
                INFO(name);
                INFO(start_time);
                CHECK(r.status != StatusState::supported);
                CHECK(r.reason.find("torn_read") == std::string::npos);
                // refuse and facet_token default to the Linux prefix, so a forgotten argument
                // would compile and emit a linux: token on macOS.
                CHECK(r.reason.starts_with(kMacTokPrefix));
                if (r.status == StatusState::constrained &&
                    !r.reason.ends_with("deadline_exceeded"))
                    CHECK_FALSE(r.rows.empty());
                else
                    CHECK(r.rows.empty());
                for (const auto& row : r.rows)
                    CHECK(std::regex_match(row, shape));
            }
        }
    }
}

TEST_CASE("processes inspect macOS: MacBsdInfo carries numbers only", "[processes_inspect]") {
    // A further member (a process-name field, say) breaks this structured binding. `bound` is an
    // enum, not data from the target.
    MacBsdInfo b;
    const auto& [err, start_sec, start_usec, nice, start_abstime, bound] = b;
    static_assert(std::is_enum_v<decltype(MacBsdInfo::bound)>);
    static_assert(std::is_same_v<decltype(MacBsdInfo::err), int>);
    static_assert(std::is_same_v<decltype(MacBsdInfo::start_sec), std::uint64_t>);
    static_assert(std::is_same_v<decltype(MacBsdInfo::start_usec), std::uint64_t>);
    static_assert(std::is_same_v<decltype(MacBsdInfo::nice), std::int32_t>);
    CHECK(err == 0);
    CHECK(start_sec == 0);
    CHECK(start_usec == 0);
    CHECK(nice == 0);
    CHECK(start_abstime == 0);
    CHECK(bound == MacBsdInfo::Bound::answered);
}

// ---- Windows -------------------------------------------------------------------------------

namespace {

constexpr std::uint64_t kWinFiletime = 133000000000000001ULL;
const std::string kWinToken = "00000000.133000000000000001";
const std::string kWinTokPrefix = "windows:processes:inspect:";

/// A complete read of pid 4242: opened, alive at both waits, Normal class, CPUs 0-7.
yuzu::agent::ProcSnapshotResult win_complete() {
    yuzu::agent::ProcSnapshotResult r;
    r.status = yuzu::agent::ProcSnapshotStatus::Completed;
    r.snap.win_opened_pid = 4242;
    r.snap.win_creation_filetime = kWinFiletime;
    r.snap.win_priority_class = yuzu::agent::kWinNormalPriorityClass;
    r.snap.win_affinity_ok = true;
    r.snap.win_process_affinity = 0xFF;
    r.snap.win_system_affinity = 0xFF;
    return r;
}

/// The fake agent-core read: counts its calls.
struct WinFake {
    yuzu::agent::ProcSnapshotResult result = win_complete();
    mutable int calls = 0;

    WinSource src() const {
        WinSource s;
        s.snapshot = [this] {
            ++calls;
            return result;
        };
        return s;
    }
};

Inspection run_win(const WinFake& fk, Facet f, const std::string& start_time = {}) {
    return inspect_windows(req(f, start_time), fk.src());
}

/// One refusal: the state, the token and no row at all.
void check_win_refusal(const WinFake& fk, StatusState state, const std::string& cause,
                       const std::string& start_time = {}) {
    const auto r = run_win(fk, Facet::sched, start_time);
    INFO(cause);
    CHECK(r.status == state);
    CHECK(r.reason == kWinTokPrefix + cause);
    CHECK(r.rows.empty());
    CHECK(fk.calls == 1);
}

} // namespace

TEST_CASE("processes inspect Windows: sched answers the class and CPU list from one snapshot",
          "[processes_inspect]") {
    const WinFake fk;
    const auto r = run_win(fk, Facet::sched);
    CHECK(r.status == StatusState::constrained);
    CHECK(r.reason == kWinTokPrefix + "sched:class_and_affinity");
    CHECK(r.rows == std::vector<std::string>{"target|4242|" + kWinToken + "|sched",
                                             "sched|win_normal|-|-|0-7"});
    CHECK(fk.calls == 1);
}

TEST_CASE("processes inspect Windows: the other five facets answer unsupported and read nothing",
          "[processes_inspect]") {
    struct Case {
        Facet facet;
        const char* token;
    };
    const Case cases[] = {
        {Facet::resource_limits, "resource_limits:not_exposed_for_another_process"},
        {Facet::sigmasks, "sigmasks:no_os_equivalent"},
        {Facet::caps, "caps:no_os_equivalent"},
        {Facet::seccomp, "seccomp:no_os_equivalent"},
        {Facet::oom, "oom:no_os_equivalent"},
    };
    // These five plus sched are every facet.
    CHECK(std::size(cases) + 1 == kFacetNames.size());
    for (const auto& c : cases) {
        for (const std::string& st : {std::string{}, kWinToken}) {
            const WinFake fk;
            const auto r = run_win(fk, c.facet, st);
            INFO(c.token);
            CHECK(r.status == StatusState::unsupported);
            CHECK(r.reason == kWinTokPrefix + c.token);
            CHECK(r.rows.empty());
            CHECK(fk.calls == 0);
        }
    }
}

TEST_CASE("processes inspect Windows: a bounded call that did not answer is never an empty ok",
          "[processes_inspect]") {
    using yuzu::agent::ProcSnapshotStatus;
    const std::pair<ProcSnapshotStatus, const char*> cases[] = {
        {ProcSnapshotStatus::TimedOut, "deadline_exceeded"},
        {ProcSnapshotStatus::Rejected, "deadline_exceeded"},
        {ProcSnapshotStatus::Busy, "call_in_progress"},
        {ProcSnapshotStatus::Abandoned, "abandoned_call_pending"},
    };
    for (const auto& [status, cause] : cases) {
        WinFake fk; // the numbers a fake still carries must not leak into an answer
        fk.result.status = status;
        check_win_refusal(fk, StatusState::constrained, cause);
    }
}

TEST_CASE("processes inspect Windows: the open error is classified once", "[processes_inspect]") {
    CHECK(classify_win_open_error(0) == ReadState::ok);
    struct Case {
        std::uint32_t err;
        StatusState state;
        const char* cause;
    };
    const Case cases[] = {
        {5, StatusState::permission_denied, "permission_denied"},
        {87, StatusState::unavailable, "no_such_process"},
        {6, StatusState::unavailable, "identity_unreadable"},
        {31, StatusState::unavailable, "identity_unreadable"},
        {1, StatusState::unavailable, "identity_unreadable"},
    };
    for (const auto& c : cases) {
        WinFake fk;
        fk.result.snap = {};
        fk.result.snap.win_open_err = c.err;
        check_win_refusal(fk, c.state, c.cause);
    }
}

TEST_CASE("processes inspect Windows: an identity the handle cannot give is refused",
          "[processes_inspect]") {
    {
        WinFake fk; // a pid with low bits set opens the process it rounds down to
        fk.result.snap.win_opened_pid = 4240;
        check_win_refusal(fk, StatusState::unavailable, "no_such_process");
    }
    {
        WinFake fk; // GetProcessId answered 0
        fk.result.snap.win_opened_pid = 0;
        check_win_refusal(fk, StatusState::unavailable, "identity_unreadable");
    }
    {
        WinFake fk;
        fk.result.snap.win_exited_before = true;
        fk.result.snap.win_exited_after = true;
        check_win_refusal(fk, StatusState::unavailable, "no_such_process");
    }
    {
        WinFake fk;
        fk.result.snap.win_wait_failed = true;
        check_win_refusal(fk, StatusState::unavailable, "identity_unreadable");
    }
    {
        WinFake fk;
        fk.result.snap.win_creation_filetime = 0;
        check_win_refusal(fk, StatusState::unavailable, "identity_unreadable");
    }
}

TEST_CASE("processes inspect Windows: the start_time guard", "[processes_inspect]") {
    {
        const WinFake fk;
        const auto r = run_win(fk, Facet::sched, kWinToken);
        CHECK(r.status == StatusState::constrained);
        REQUIRE(r.rows.size() == 2);
        CHECK(r.rows[0] == "target|4242|" + kWinToken + "|sched");
    }
    for (const char* other : {"00000000.133000000000000002", "0123abcd.133000000000000001"}) {
        const WinFake fk;
        check_win_refusal(fk, StatusState::unavailable, "pid_reused", other);
    }
    {
        WinFake fk; // another process answers as reused even if it also exited during the read
        fk.result.snap.win_exited_after = true;
        check_win_refusal(fk, StatusState::unavailable, "pid_reused", "00000000.1");
    }
}

TEST_CASE("processes inspect Windows: a process that exits during the read is a torn read",
          "[processes_inspect]") {
    for (const std::string& st : {std::string{}, kWinToken}) {
        WinFake fk;
        fk.result.snap.win_exited_after = true;
        check_win_refusal(fk, StatusState::unavailable, "torn_read", st);
    }
}

TEST_CASE("processes inspect Windows: a sched value that cannot be reported keeps the target row",
          "[processes_inspect]") {
    const auto target_only = [](const WinFake& fk, const char* cause) {
        const auto r = run_win(fk, Facet::sched);
        INFO(cause);
        CHECK(r.status == StatusState::constrained);
        CHECK(r.reason == kWinTokPrefix + "sched:" + cause);
        CHECK(r.rows == std::vector<std::string>{"target|4242|" + kWinToken + "|sched"});
    };
    {
        WinFake fk;
        fk.result.snap.win_priority_class = 0;
        target_only(fk, "unreadable");
    }
    {
        WinFake fk;
        fk.result.snap.win_affinity_ok = false;
        fk.result.snap.win_process_affinity = 0;
        fk.result.snap.win_system_affinity = 0;
        target_only(fk, "unreadable");
    }
    {
        WinFake fk;
        fk.result.snap.win_priority_class = 0x60;
        target_only(fk, "malformed");
    }
    {
        WinFake fk;
        fk.result.snap.win_process_affinity = 0;
        target_only(fk, "malformed");
    }
}

TEST_CASE("processes inspect Windows: both affinity masks zero reads a dash CPU list",
          "[processes_inspect]") {
    WinFake fk;
    fk.result.snap.win_process_affinity = 0;
    fk.result.snap.win_system_affinity = 0;
    const auto r = run_win(fk, Facet::sched);
    CHECK(r.status == StatusState::constrained);
    CHECK(r.reason == kWinTokPrefix + "sched:affinity_outside_primary_group");
    CHECK(r.rows == std::vector<std::string>{"target|4242|" + kWinToken + "|sched",
                                             "sched|win_normal|-|-|-"});
}

TEST_CASE("processes inspect Windows: no input answers supported", "[processes_inspect]") {
    static const std::regex shape{R"(^[a-z_]+(\|[a-z0-9_.,:-]+)*$)"};
    std::vector<WinFake> fakes(11);
    fakes[1].result.status = yuzu::agent::ProcSnapshotStatus::TimedOut;
    fakes[2].result.snap.win_open_err = 5;
    fakes[3].result.snap.win_opened_pid = 0;
    fakes[4].result.snap.win_wait_failed = true;
    fakes[5].result.snap.win_exited_before = true;
    fakes[6].result.snap.win_exited_after = true;
    fakes[7].result.snap.win_creation_filetime = 0;
    fakes[8].result.snap.win_priority_class = 0;
    fakes[9].result.snap.win_affinity_ok = false;
    fakes[10].result.snap = {};
    for (const std::string& start_time : {std::string{}, std::string{"00000000.1"}}) {
        for (const auto& fk : fakes) {
            for (const auto& name : kFacetNames) {
                const auto f = parse_facet(name);
                REQUIRE(f.has_value());
                const auto r = run_win(fk, *f, start_time);
                INFO(name);
                INFO(start_time);
                CHECK(r.status != StatusState::supported);
                // refuse and facet_token default to the Linux prefix.
                CHECK(r.reason.starts_with(kWinTokPrefix));
                if (r.status == StatusState::constrained &&
                    !r.reason.ends_with("deadline_exceeded"))
                    CHECK_FALSE(r.rows.empty());
                else
                    CHECK(r.rows.empty());
                for (const auto& row : r.rows)
                    CHECK(std::regex_match(row, shape));
            }
        }
    }
}
