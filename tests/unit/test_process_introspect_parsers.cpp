/**
 * test_process_introspect_parsers.cpp -- the pure core of the process_introspect plugin: request
 * grammar, start-time token, /proc/<pid>/stat, the /proc mount-table hidepid check,
 * /proc/<pid>/status, /proc/<pid>/limits, the oom values and the row formatters, plus the macOS
 * pure functions (the per-facet answer, boot-session prefix, start number, nice, sched row).
 *
 * FIXTURES. Each is labelled where it is declared, in one of two kinds.
 *   REAL CAPTURE     -- pasted byte for byte, never edited, from a throwaway root-owned `sleep 600`
 *                       (and, for the stat line whose comm holds spaces and parentheses, a process
 *                       renamed to "(a) (b)" with prctl) on Ubuntu 26.04.1 LTS under WSL2, kernel
 *                       6.18.58.1-microsoft-standard-WSL2 x86_64, taken 2026-11-17: the stat line,
 *                       the status and limits files, and the /proc lines of /proc/self/mountinfo.
 *                       The values asserted against them were counted by hand from the captured
 *                       text, not produced by make_stat.
 *   LABELLED FIXTURE -- written to the documented kernel layout (proc(5), kernel 6.x) for the
 *                       cases a healthy host never prints (every hidepid value, short, malformed,
 *                       hostile or oversized input); none of these was captured.
 * The plugin's own end-to-end capture is the plugin-capture sample
 * (agents/plugins/process_introspect/docs/samples/linux.txt). No host is read and nothing is
 * spawned here.
 *
 * Tagged [process_introspect] ONLY: a carved tag would move a case to another shard.
 */
#include <catch2/catch_test_macros.hpp>

#include "process_introspect_parsers.hpp"

#include <algorithm>
#include <cstdint>
#include <initializer_list>
#include <iterator>
#include <optional>
#include <regex>
#include <string>
#include <utility>
#include <vector>

using namespace yuzu::process_introspect;

namespace {

std::string join_lines(std::initializer_list<const char*> lines) {
    std::string out;
    for (const char* l : lines) {
        out += l;
        out += '\n';
    }
    return out;
}

/// A /proc/<pid>/stat line in the kernel 6.x layout: "<pid> (<comm>) S" then 49 more fields.
/// Field numbers are proc(5)'s; the helper sets the four the parser reads.
std::string make_stat(const std::string& comm, int nice, std::uint64_t starttime,
                      unsigned rt_priority, unsigned policy, int field_count = 52,
                      const std::string& start_override = {}) {
    std::vector<std::string> f(static_cast<std::size_t>(std::max(field_count, 41) + 1), "0");
    f[3] = "S";
    f[19] = std::to_string(nice);
    f[22] = start_override.empty() ? std::to_string(starttime) : start_override;
    f[40] = std::to_string(rt_priority);
    f[41] = std::to_string(policy);
    std::string s = "4242 (" + comm + ")";
    for (int i = 3; i <= field_count; ++i)
        s += ' ' + f[static_cast<std::size_t>(i)];
    return s + '\n';
}

// LABELLED FIXTURE (kernel 6.x layout): /proc/<pid>/status of a quiet root-less process.
const std::string kStatus = join_lines({
    "Name:\tsleep",
    "Umask:\t0022",
    "State:\tS (sleeping)",
    "Tgid:\t4242",
    "Threads:\t1",
    "SigQ:\t0/62311",
    "SigPnd:\t0000000000000000",
    "ShdPnd:\t0000000000000001",
    "SigBlk:\t0000000000010000",
    "SigIgn:\t0000000000384004",
    "SigCgt:\t0000000180000000",
    "CapInh:\t0000000000000000",
    "CapPrm:\t000001ffffffffff",
    "CapEff:\t000001ffffffffff",
    "CapBnd:\t000001ffffffffff",
    "CapAmb:\t0000000000000000",
    "NoNewPrivs:\t1",
    "Seccomp:\t2",
    "Seccomp_filters:\t3",
    "Speculation_Store_Bypass:\tthread vulnerable",
    "Cpus_allowed:\tffff",
    "Cpus_allowed_list:\t0-15",
});

// LABELLED FIXTURE: /proc/<pid>/limits, 16 rows.
const std::string kLimits = join_lines({
    "Limit                     Soft Limit           Hard Limit           Units     ",
    "Max cpu time              unlimited            unlimited            seconds   ",
    "Max file size             unlimited            unlimited            bytes     ",
    "Max data size             unlimited            unlimited            bytes     ",
    "Max stack size            8388608              unlimited            bytes     ",
    "Max core file size        0                    unlimited            bytes     ",
    "Max resident set          unlimited            unlimited            bytes     ",
    "Max processes             62311                62311                processes ",
    "Max open files            1024                 1048576              files     ",
    "Max locked memory         8388608              8388608              bytes     ",
    "Max address space         unlimited            unlimited            bytes     ",
    "Max file locks            unlimited            unlimited            locks     ",
    "Max pending signals       62311                62311                signals   ",
    "Max msgqueue size         819200               819200               bytes     ",
    "Max nice priority         0                    0                    ",
    "Max realtime priority     0                    0                    ",
    "Max realtime timeout      unlimited            unlimited            us        ",
});

// LABELLED FIXTURE: the /proc line of /proc/self/mountinfo with no hidepid option.
const std::string kProcLine =
    "23 28 0:21 / /proc rw,nosuid,nodev,noexec,relatime shared:13 - proc proc rw\n";

// REAL CAPTURE (host: file header): /proc/75/stat of a root-owned `sleep 600`, one line.
const std::string kRealStat =
    "75 (sleep) S 43 0 0 0 -1 4194304 512 0 0 0 0 0 0 0 25 5 1 0 15539926 "
    "18075648 2028 18446744073709551615 94570880647168 94570885690349 140732851420640 "
    "0 0 0 0 6 0 1 0 0 17 6 0 0 0 0 0 94570889964016 94570891452280 94571785936896 "
    "140732851428499 140732851428509 140732851428509 140732851429353 0\n";

// REAL CAPTURE: /proc/46/stat of a process renamed to "(a) (b)" with prctl(PR_SET_NAME), so the
// comm field holds spaces and parentheses.
const std::string kRealStatParens =
    "46 ((a) (b)) S 43 0 0 34816 0 4194304 1172 0 2 0 1 0 0 0 25 5 1 0 "
    "15558638 17960960 2762 18446744073709551615 4333568 8024065 140721991279280 "
    "0 0 0 0 16781318 0 1 0 0 17 3 0 0 0 0 0 11038136 11672456 477278208 "
    "140721991281601 140721991281654 140721991281654 140721991282663 0\n";

// REAL CAPTURE: /proc/75/status of the same sleeper. Tabs, and the trailing space after `Groups:`,
// are as the kernel printed them.
const std::string kRealStatus = join_lines({
    "Name:\tsleep",
    "Umask:\t0022",
    "State:\tS (sleeping)",
    "Tgid:\t75",
    "Ngid:\t0",
    "Pid:\t75",
    "PPid:\t43",
    "TracerPid:\t0",
    "Uid:\t0\t0\t0\t0",
    "Gid:\t0\t0\t0\t0",
    "FDSize:\t256",
    "Groups:\t ",
    "NStgid:\t75",
    "NSpid:\t75",
    "NSpgid:\t0",
    "NSsid:\t0",
    "Kthread:\t0",
    "VmPeak:\t   17652 kB",
    "VmSize:\t   17652 kB",
    "VmLck:\t       0 kB",
    "VmPin:\t       0 kB",
    "VmHWM:\t    8288 kB",
    "VmRSS:\t    8288 kB",
    "RssAnon:\t    1264 kB",
    "RssFile:\t    7024 kB",
    "RssShmem:\t       0 kB",
    "VmData:\t     292 kB",
    "VmStk:\t     132 kB",
    "VmExe:\t    4928 kB",
    "VmLib:\t    3972 kB",
    "VmPTE:\t      80 kB",
    "VmSwap:\t       0 kB",
    "HugetlbPages:\t       0 kB",
    "CoreDumping:\t0",
    "THP_enabled:\t1",
    "untag_mask:\t0xffffffffffffffff",
    "Threads:\t1",
    "SigQ:\t2/63937",
    "SigPnd:\t0000000000000000",
    "ShdPnd:\t0000000000000000",
    "SigBlk:\t0000000000000000",
    "SigIgn:\t0000000000000006",
    "SigCgt:\t0000000000000000",
    "CapInh:\t0000000000000000",
    "CapPrm:\t000001ffffffffff",
    "CapEff:\t000001ffffffffff",
    "CapBnd:\t000001ffffffffff",
    "CapAmb:\t0000000000000000",
    "NoNewPrivs:\t0",
    "Seccomp:\t0",
    "Seccomp_filters:\t0",
    "Speculation_Store_Bypass:\tthread vulnerable",
    "SpeculationIndirectBranch:\tconditional enabled",
    "Cpus_allowed:\tffff",
    "Cpus_allowed_list:\t0-15",
    "Mems_allowed:\t00000000,00000000,00000000,00000000,00000000,00000000,"
    "00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,"
    "00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,"
    "00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,"
    "00000000,00000001",
    "Mems_allowed_list:\t0",
    "voluntary_ctxt_switches:\t1",
    "nonvoluntary_ctxt_switches:\t0",
});

// REAL CAPTURE: /proc/75/limits of the same sleeper. The padding after each row, and the empty
// Units column of the two priority rows, are as the kernel printed them.
const std::string kRealLimits = join_lines({
    "Limit                     Soft Limit           Hard Limit           Units     ",
    "Max cpu time              unlimited            unlimited            seconds   ",
    "Max file size             unlimited            unlimited            bytes     ",
    "Max data size             unlimited            unlimited            bytes     ",
    "Max stack size            8388608              unlimited            bytes     ",
    "Max core file size        0                    unlimited            bytes     ",
    "Max resident set          unlimited            unlimited            bytes     ",
    "Max processes             63937                63937                processes ",
    "Max open files            1024                 1048576              files     ",
    "Max locked memory         67108864             67108864             bytes     ",
    "Max address space         unlimited            unlimited            bytes     ",
    "Max file locks            unlimited            unlimited            locks     ",
    "Max pending signals       63937                63937                signals   ",
    "Max msgqueue size         819200               819200               bytes     ",
    "Max nice priority         0                    0                    ",
    "Max realtime priority     0                    0                    ",
    "Max realtime timeout      unlimited            unlimited            us        ",
});

// REAL CAPTURE: the /proc lines of /proc/self/mountinfo in the capture host's private mount namespace.
// Two nested proc mounts, neither with hidepid; the last one is the one that counts.
const std::string kRealMountinfo = join_lines({
    "431 413 0:61 / /proc rw,nosuid,nodev,noexec,noatime - proc proc rw",
    "616 431 0:85 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw",
});

std::string proc_line_with(const std::string& super_opts, const std::string& fstype = "proc",
                           const std::string& point = "/proc") {
    return "23 28 0:21 / " + point + " rw,nosuid,nodev,noexec,relatime shared:13 - " + fstype +
           " proc " + super_opts + "\n";
}

} // namespace

TEST_CASE("process_introspect parse_pid accepts the grammar and nothing else", "[process_introspect]") {
    CHECK(parse_pid("1") == 1u);
    CHECK(parse_pid("2147483647") == 2147483647u);
    for (const char* bad : {"", "0", "01", "+1", "-1", " 1", "1 ", "0x10", "2147483648",
                            "12345678901", "1a", "1\n", "abc"})
        CHECK_FALSE(parse_pid(bad).has_value());
}

TEST_CASE("process_introspect parse_facet round-trips the six names and nothing else",
          "[process_introspect]") {
    for (std::size_t i = 0; i < kFacetNames.size(); ++i) {
        const auto f = parse_facet(kFacetNames[i]);
        REQUIRE(f.has_value());
        CHECK(static_cast<std::size_t>(*f) == i);
        CHECK(facet_name(*f) == kFacetNames[i]);
    }
    for (const char* bad : {"", "unknown", "Caps", "CAPS", "all", "caps,oom", "caps ", "limits"})
        CHECK_FALSE(parse_facet(bad).has_value());
}

TEST_CASE("process_introspect start-time token grammar", "[process_introspect]") {
    CHECK(boot_prefix("0123abcd-0000-0000-0000-000000000000") == "0123abcd");
    CHECK_FALSE(boot_prefix("0123abc").has_value());
    CHECK_FALSE(boot_prefix("0123ABCD-").has_value());
    CHECK_FALSE(boot_prefix("0123abcg-").has_value());
    CHECK_FALSE(boot_prefix("").has_value());

    CHECK(start_time_token("0123abcd", 987654) == "0123abcd.987654");
    CHECK(valid_start_time_token("0123abcd.987654"));
    CHECK(valid_start_time_token("0123abcd.18446744073709551615"));
    CHECK_FALSE(valid_start_time_token("0123ABCD.1"));       // upper-case hex
    CHECK_FALSE(valid_start_time_token("0123abcd.1|x"));     // pipe
    CHECK_FALSE(valid_start_time_token("0123abcd.1\n"));     // newline
    CHECK_FALSE(valid_start_time_token("0123abcd1"));        // missing dot
    CHECK_FALSE(valid_start_time_token("0123abcd."));        // no digits
    CHECK_FALSE(valid_start_time_token("0123abcd.123456789012345678901")); // 21 digits
    CHECK_FALSE(valid_start_time_token("0123abc.1"));        // 7 hex
    CHECK_FALSE(valid_start_time_token(""));
}

TEST_CASE("process_introspect parse_stat reads the four fields", "[process_introspect]") {
    const auto st = parse_stat(make_stat("sleep", -5, 987654, 10, 2));
    REQUIRE(st.has_value());
    CHECK(st->starttime == 987654u);
    CHECK(st->nice == -5);
    CHECK(st->rt_priority == 10u);
    CHECK(st->policy == 2u);
}

TEST_CASE("process_introspect parse_stat reads the REAL CAPTURE at the proc(5) positions",
          "[process_introspect]") {
    // Counted by hand from kRealStat, not through make_stat. After `(sleep)` the tokens are fields
    // 3 onward: 3 `S`, 18 priority `25`, 19 nice `5` (priority is 20 + nice), 20 num_threads `1`,
    // 22 starttime `15539926`, 40 rt_priority `0`, 41 policy `0`. The line has 52 fields. This
    // sleeper ran at the default policy, so 40 and 41 are zero here; make_stat covers non-zero.
    const auto st = parse_stat(kRealStat);
    REQUIRE(st.has_value());
    CHECK(st->nice == 5);
    CHECK(st->starttime == 15539926u);
    CHECK(st->rt_priority == 0u);
    CHECK(st->policy == 0u);
}

TEST_CASE("process_introspect parse_stat reads the REAL CAPTURE whose comm is `(a) (b)`",
          "[process_introspect]") {
    // Same positions, counted by hand from kRealStatParens after its closing `)`: 19 nice `5`,
    // 22 starttime `15558638`, 40 `0`, 41 `0`. The comm's own spaces and parentheses must not
    // shift any index: a split at the first `)` or at spaces would read another token.
    const auto st = parse_stat(kRealStatParens);
    REQUIRE(st.has_value());
    CHECK(st->starttime == 15558638u);
    CHECK(st->nice == 5);
    CHECK(st->rt_priority == 0u);
    CHECK(st->policy == 0u);
}

TEST_CASE("process_introspect parse_stat survives a comm with spaces and parentheses",
          "[process_introspect]") {
    for (const char* comm : {"a b", "x) S 1 2 3", "(((", "))) (", "a (b) c"}) {
        INFO("comm: " << comm);
        const auto st = parse_stat(make_stat(comm, 3, 55, 0, 0));
        REQUIRE(st.has_value());
        CHECK(st->starttime == 55u);
        CHECK(st->nice == 3);
    }
}

TEST_CASE("process_introspect parse_stat refuses short, non-numeric and out-of-range input",
          "[process_introspect]") {
    // proc(5) field 41 (policy) is the 39th token after comm; one field fewer is short.
    CHECK_FALSE(parse_stat(make_stat("x", 0, 1, 0, 0, 40)).has_value());
    CHECK(parse_stat(make_stat("x", 0, 1, 0, 0, 41)).has_value());
    CHECK_FALSE(parse_stat(make_stat("x", 20, 1, 0, 0)).has_value());   // nice 20
    CHECK_FALSE(parse_stat(make_stat("x", -21, 1, 0, 0)).has_value());  // nice -21
    CHECK_FALSE(parse_stat(make_stat("x", 0, 1, 100, 0)).has_value());  // rt_priority 100
    CHECK_FALSE(parse_stat(make_stat("x", 0, 1, 0, 0, 52, "zz")).has_value()); // non-numeric starttime
    CHECK_FALSE(parse_stat("").has_value());
    CHECK_FALSE(parse_stat("no parentheses here").has_value());
    CHECK_FALSE(parse_stat(") (").has_value());
}

TEST_CASE("process_introspect policy_token", "[process_introspect]") {
    CHECK(policy_token(0) == "other");
    CHECK(policy_token(1) == "fifo");
    CHECK(policy_token(2) == "rr");
    CHECK(policy_token(3) == "batch");
    CHECK(policy_token(5) == "idle");
    CHECK(policy_token(6) == "deadline");
    CHECK(policy_token(7) == "ext");
    CHECK(policy_token(4) == "unknown");
    CHECK(policy_token(99) == "unknown");
}

TEST_CASE("process_introspect proc_visibility: no hidepid is visible", "[process_introspect]") {
    CHECK(proc_visibility(kProcLine) == ProcVisibility::visible); // LABELLED FIXTURE
    for (const char* v : {"rw,hidepid=0", "rw,hidepid=off", "rw,hidepid=1", "rw,hidepid=noaccess"})
        CHECK(proc_visibility(proc_line_with(v)) == ProcVisibility::visible);
}

TEST_CASE("process_introspect proc_visibility: the REAL CAPTURE with nested proc mounts is visible",
          "[process_introspect]") {
    // Two counting lines, the second covering the first; neither carries hidepid.
    CHECK(proc_visibility(kRealMountinfo) == ProcVisibility::visible);
}

TEST_CASE("process_introspect proc_visibility: hidepid 2 and above, and unknown values, hide",
          "[process_introspect]") {
    for (const char* v : {"rw,hidepid=2", "rw,hidepid=invisible", "rw,hidepid=4",
                          "rw,hidepid=ptraceable", "rw,hidepid=something_new", "rw,gid=1,hidepid=2",
                          "hidepid=2,rw"})
        CHECK(proc_visibility(proc_line_with(v)) == ProcVisibility::hidden);
}

TEST_CASE("process_introspect hidepid_visibility: the super-options value table", "[process_introspect]") {
    CHECK(yuzu::shared::hidepid_visibility("") == ProcVisibility::visible);
    CHECK(yuzu::shared::hidepid_visibility("rw,relatime") == ProcVisibility::visible);
    for (const char* v : {"hidepid=0", "hidepid=off", "hidepid=1", "hidepid=noaccess", "rw,gid=1,hidepid=1"})
        CHECK(yuzu::shared::hidepid_visibility(v) == ProcVisibility::visible);
    for (const char* v : {"hidepid=2", "hidepid=invisible", "hidepid=4", "hidepid=ptraceable", "hidepid=something_new",
                          "rw,gid=1,hidepid=2", "hidepid=2,rw", "hidepid="})
        CHECK(yuzu::shared::hidepid_visibility(v) == ProcVisibility::hidden);
}

TEST_CASE("process_introspect proc_visibility: only a proc filesystem at /proc counts",
          "[process_introspect]") {
    // A /proc mount point whose filesystem type is not proc is ignored.
    CHECK(proc_visibility(proc_line_with("rw,hidepid=2", "tmpfs")) == ProcVisibility::unknown);
    // binfmt_misc under /proc/sys is a different mount point.
    CHECK(proc_visibility("40 23 0:35 / /proc/sys/fs/binfmt_misc rw,relatime shared:14 - binfmt_misc "
                          "binfmt_misc rw,hidepid=2\n") == ProcVisibility::unknown);
    // The LAST counting line wins: a later mount covers an earlier one.
    CHECK(proc_visibility(proc_line_with("rw,hidepid=2") + kProcLine) == ProcVisibility::visible);
    CHECK(proc_visibility(kProcLine + proc_line_with("rw,hidepid=2")) == ProcVisibility::hidden);
    // A line without the " - " separator is ignored.
    CHECK(proc_visibility("23 28 0:21 / /proc rw proc proc rw,hidepid=2\n") == ProcVisibility::unknown);
    CHECK(proc_visibility("") == ProcVisibility::unknown);
    CHECK(proc_visibility("1 2 0:1 / /sys rw - sysfs sysfs rw\n") == ProcVisibility::unknown);
}

TEST_CASE("process_introspect parse_status reads every key", "[process_introspect]") {
    const auto s = parse_status(kStatus);
    CHECK(s.sig_pnd.presence == Presence::ok);
    CHECK(s.shd_pnd.value == "0000000000000001");
    CHECK(s.sig_blk.value == "0000000000010000");
    CHECK(s.sig_ign.value == "0000000000384004");
    CHECK(s.sig_cgt.value == "0000000180000000");
    CHECK(s.cap_inh.value == "0000000000000000");
    CHECK(s.cap_prm.value == "000001ffffffffff");
    CHECK(s.cap_eff.value == "000001ffffffffff");
    CHECK(s.cap_bnd.value == "000001ffffffffff");
    CHECK(s.cap_amb.value == "0000000000000000");
    CHECK(s.no_new_privs.presence == Presence::ok);
    CHECK(s.no_new_privs.value == 1u);
    CHECK(s.seccomp.value == 2u);
    CHECK(s.seccomp_filters.value == 3u);
    CHECK(s.cpus_allowed_list.value == "0-15");
}

TEST_CASE("process_introspect parse_status reads every required key of the REAL CAPTURE",
          "[process_introspect]") {
    const auto s = parse_status(kRealStatus);
    for (const TextField* f : {&s.sig_pnd, &s.shd_pnd, &s.sig_blk, &s.sig_ign, &s.sig_cgt,
                               &s.cap_inh, &s.cap_prm, &s.cap_eff, &s.cap_bnd, &s.cap_amb,
                               &s.cpus_allowed_list})
        CHECK(f->presence == Presence::ok);
    CHECK(s.seccomp.presence == Presence::ok);
    CHECK(s.no_new_privs.presence == Presence::ok);
    CHECK(s.seccomp_filters.presence == Presence::ok);
    // Values read off the captured text: a root sleeper with the full capability set and nothing
    // blocked or caught; SIGINT and SIGQUIT are ignored (0x6).
    CHECK(s.sig_ign.value == "0000000000000006");
    CHECK(s.sig_blk.value == "0000000000000000");
    CHECK(s.cap_prm.value == "000001ffffffffff");
    CHECK(s.cap_eff.value == "000001ffffffffff");
    CHECK(s.cap_bnd.value == "000001ffffffffff");
    CHECK(s.cap_inh.value == "0000000000000000");
    CHECK(s.cap_amb.value == "0000000000000000");
    CHECK(s.seccomp.value == 0u);
    CHECK(s.seccomp_filters.value == 0u);
    CHECK(s.no_new_privs.value == 0u);
    CHECK(s.cpus_allowed_list.value == "0-15");
}

TEST_CASE("process_introspect parse_status: masks are exactly 16 lower-case hex digits",
          "[process_introspect]") {
    for (const char* bad : {"000000000000000", "00000000000000000", "000001FFFFFFFFFF",
                            "00000000000000g0", "", "0x00000000000000"}) {
        const auto s = parse_status(std::string{"SigBlk:\t"} + bad + "\n");
        INFO("mask: " << bad);
        CHECK(s.sig_blk.presence == Presence::invalid);
        CHECK(s.sig_blk.value.empty());
    }
}

TEST_CASE("process_introspect parse_status reports absent and invalid separately",
          "[process_introspect]") {
    const auto none = parse_status("Name:\tx\n");
    for (const TextField* f : {&none.sig_pnd, &none.shd_pnd, &none.sig_blk, &none.sig_ign,
                               &none.sig_cgt, &none.cap_inh, &none.cap_prm, &none.cap_eff,
                               &none.cap_bnd, &none.cap_amb, &none.cpus_allowed_list})
        CHECK(f->presence == Presence::absent);
    CHECK(none.seccomp.presence == Presence::absent);
    CHECK(none.no_new_privs.presence == Presence::absent);
    CHECK(none.seccomp_filters.presence == Presence::absent);

    const auto bad = parse_status("Seccomp:\tx\nCpus_allowed_list:\t0-a\nNoNewPrivs:\t2\n");
    CHECK(bad.seccomp.presence == Presence::invalid);
    CHECK(bad.cpus_allowed_list.presence == Presence::invalid);
    CHECK(bad.no_new_privs.presence == Presence::invalid);
}

TEST_CASE("process_introspect parse_status: each of the ten mask keys fills its own field only",
          "[process_introspect]") {
    struct Key {
        const char* name;
        TextField StatusFields::*field;
        const char* value; // unique to this key, so a swapped assignment cannot pass
    };
    const Key keys[] = {
        {"SigPnd", &StatusFields::sig_pnd, "0000000000000001"},
        {"ShdPnd", &StatusFields::shd_pnd, "0000000000000002"},
        {"SigBlk", &StatusFields::sig_blk, "0000000000000003"},
        {"SigIgn", &StatusFields::sig_ign, "0000000000000004"},
        {"SigCgt", &StatusFields::sig_cgt, "0000000000000005"},
        {"CapInh", &StatusFields::cap_inh, "0000000000000006"},
        {"CapPrm", &StatusFields::cap_prm, "0000000000000007"},
        {"CapEff", &StatusFields::cap_eff, "0000000000000008"},
        {"CapBnd", &StatusFields::cap_bnd, "0000000000000009"},
        {"CapAmb", &StatusFields::cap_amb, "000000000000000a"},
    };
    for (const Key& k : keys) {
        for (const bool valid : {false, true}) {
            const auto s =
                parse_status(std::string{k.name} + ":\t" + (valid ? k.value : "not-hex") + "\n");
            for (const Key& other : keys) {
                const TextField& f = s.*other.field;
                INFO("key present: " << k.name << (valid ? " (valid)" : " (invalid)")
                                     << ", field checked: " << other.name);
                if (&other == &k) {
                    CHECK(f.presence == (valid ? Presence::ok : Presence::invalid));
                    CHECK(f.value == (valid ? std::string{k.value} : std::string{}));
                } else {
                    CHECK(f.presence == Presence::absent);
                    CHECK(f.value.empty());
                }
            }
        }
    }
}

TEST_CASE("process_introspect parse_status Seccomp values", "[process_introspect]") {
    CHECK(parse_status("Seccomp:\t0\n").seccomp.value == 0u);
    CHECK(parse_status("Seccomp:\t1\n").seccomp.value == 1u);
    CHECK(parse_status("Seccomp:\t2\n").seccomp.value == 2u);
    CHECK(parse_status("Seccomp:\t3\n").seccomp.presence == Presence::invalid);
    CHECK(seccomp_token(0) == "disabled");
    CHECK(seccomp_token(1) == "strict");
    CHECK(seccomp_token(2) == "filter");
}

TEST_CASE("process_introspect parse_status Cpus_allowed_list bound", "[process_introspect]") {
    const auto at = [](std::size_t n) {
        return parse_status("Cpus_allowed_list:\t" + std::string(n, '1') + "\n").cpus_allowed_list;
    };
    CHECK(at(4096).presence == Presence::ok);
    CHECK(at(4097).presence == Presence::invalid);
    CHECK(at(1).presence == Presence::ok);
    CHECK(parse_status("Cpus_allowed_list:\t0-3,8,10-11\n").cpus_allowed_list.presence == Presence::ok);
}

TEST_CASE("process_introspect parse_status: the first occurrence wins", "[process_introspect]") {
    const auto s = parse_status("SigBlk:\t0000000000000001\nSigBlk:\tffffffffffffffff\n"
                                "Seccomp:\t0\nSeccomp:\t2\nSigIgn:\tbad\nSigIgn:\t0000000000000002\n");
    CHECK(s.sig_blk.value == "0000000000000001");
    CHECK(s.seccomp.value == 0u);
    CHECK(s.sig_ign.presence == Presence::invalid); // the first, invalid, line decides
}

TEST_CASE("process_introspect parse_limits reads the 16 rows with units from the table",
          "[process_introspect]") {
    const auto p = parse_limits(kLimits);
    REQUIRE(p.header_seen);
    CHECK(p.unknown_rows == 0);
    REQUIRE(p.rows.size() == 16);
    CHECK(p.rows[0].name == "cpu_time");
    CHECK(p.rows[0].soft == "unlimited");
    CHECK(p.rows[0].unit == "seconds");
    CHECK(p.rows[3].name == "stack_size");
    CHECK(p.rows[3].soft == "8388608");
    CHECK(p.rows[3].hard == "unlimited");
    CHECK(p.rows[6].unit == "count"); // the kernel says `processes`; the unit is OUR token
    CHECK(p.rows[7].soft == "1024");
    CHECK(p.rows[7].hard == "1048576");
    CHECK(p.rows[13].name == "nice_priority");
    CHECK(p.rows[13].unit == "none"); // the kernel prints no unit here
    CHECK(p.rows[15].unit == "microseconds");
}

TEST_CASE("process_introspect parse_limits reads the REAL CAPTURE: header, 16 rows, none unknown",
          "[process_introspect]") {
    const auto p = parse_limits(kRealLimits);
    REQUIRE(p.header_seen);
    CHECK(p.unknown_rows == 0);
    REQUIRE(p.rows.size() == 16);
    CHECK(p.rows[3].name == "stack_size");
    CHECK(p.rows[3].soft == "8388608");
    CHECK(p.rows[3].hard == "unlimited");
    CHECK(p.rows[6].soft == "63937");
    CHECK(p.rows[6].unit == "count"); // the kernel says `processes`; the unit is OUR token
    CHECK(p.rows[7].soft == "1024");
    CHECK(p.rows[7].hard == "1048576");
    CHECK(p.rows[8].soft == "67108864"); // locked memory
    CHECK(p.rows[13].unit == "none");    // the kernel prints no unit on the two priority rows
    CHECK(p.rows[14].unit == "none");
    CHECK(p.rows[15].unit == "microseconds");
}

TEST_CASE("process_introspect parse_limits counts what it cannot place and echoes none of it",
          "[process_introspect]") {
    const auto p = parse_limits(
        "Limit Soft Limit Hard Limit Units\n"
        "Max cpu time unlimited unlimited seconds\n"
        "Max invented thing 1 2 bytes\n"
        "Max open files notanumber 5 files\n"
        "Max processes 1\n");
    REQUIRE(p.header_seen);
    CHECK(p.rows.size() == 1);
    CHECK(p.unknown_rows == 3);
    for (const auto& r : p.rows)
        CHECK(format_limit(r).find("invented") == std::string::npos);
}

TEST_CASE("process_introspect parse_limits: no header means nothing is parsed", "[process_introspect]") {
    // The kernel returns an EMPTY file for a target being reaped.
    for (const char* in : {"", "\n", "Max cpu time unlimited unlimited seconds\n",
                           "garbage\nMax cpu time unlimited unlimited seconds\n"}) {
        const auto p = parse_limits(in);
        CHECK_FALSE(p.header_seen);
        CHECK(p.rows.empty());
    }
}

TEST_CASE("process_introspect parse_oom_value", "[process_introspect]") {
    CHECK(parse_oom_value("0\n") == 0);
    CHECK(parse_oom_value("-1000\n") == -1000);
    CHECK(parse_oom_value("1000") == 1000);
    for (const char* bad : {"", "\n", "abc", "99999999999\n", "1\n2\n", "1 \n", " 1"})
        CHECK_FALSE(parse_oom_value(bad).has_value());
}

TEST_CASE("process_introspect formatters emit only validated shapes", "[process_introspect]") {
    const auto st = parse_stat(make_stat("sleep", -5, 987654, 10, 2));
    const auto ss = parse_status(kStatus);
    const auto lp = parse_limits(kLimits);
    REQUIRE((st && lp.header_seen));

    std::vector<std::string> rows;
    rows.push_back(format_target(4242, "0123abcd.987654", Facet::caps));
    for (const auto& r : lp.rows)
        rows.push_back(format_limit(r));
    rows.push_back(format_mask("sigmask", "blocked", ss.sig_blk.value));
    rows.push_back(format_mask("cap", "effective", ss.cap_eff.value));
    rows.push_back(format_seccomp(ss));
    rows.push_back(format_seccomp(StatusFields{}));
    rows.push_back(format_oom(500, -1000));
    rows.push_back(format_oom(std::nullopt, std::nullopt));
    rows.push_back(format_sched(*st, ss.cpus_allowed_list));
    rows.push_back(format_sched(*st, TextField{}));

    // The no-free-text invariant: lower-case tokens, then `|`-separated numeric/hex/token fields.
    static const std::regex shape{R"(^[a-z_]+(\|[a-z0-9_.,-]+)*$)"};
    for (const auto& r : rows) {
        INFO("row: " << r);
        CHECK(std::regex_match(r, shape));
    }
    CHECK(rows.front() == "target|4242|0123abcd.987654|caps");
    CHECK(format_seccomp(ss) == "seccomp|filter|3|1");
    CHECK(format_seccomp(StatusFields{}) == "seccomp|-|-|-");
    CHECK(format_oom(500, -1000) == "oom|500|-1000");
    CHECK(format_oom(std::nullopt, 5) == "oom|-|5");
    CHECK(format_sched(*st, ss.cpus_allowed_list) == "sched|rr|-5|10|0-15");
    CHECK(format_sched(*st, TextField{}) == "sched|rr|-5|10|-");
    CHECK(format_mask("sigmask", "blocked", "0000000000010000") ==
          "sigmask|blocked|0000000000010000");
    CHECK(format_mask("cap", "effective", "000001ffffffffff") == "cap|effective|000001ffffffffff");
}

TEST_CASE("process_introspect: a process name never reaches any row", "[process_introspect]") {
    const std::string comm = "SECRETNAME";
    const auto st = parse_stat(make_stat(comm, 0, 1, 0, 0));
    REQUIRE(st.has_value());
    const auto ss = parse_status("Name:\t" + comm + "\n" + kStatus);
    for (const auto& row : {format_sched(*st, ss.cpus_allowed_list), format_seccomp(ss),
                            format_oom(1, 2), format_target(1, "0123abcd.1", Facet::sched)})
        CHECK(row.find("SECRETNAME") == std::string::npos);
}

// ---- macOS pure core -----------------------------------------------------------------------

TEST_CASE("process_introspect: mac_facet_answer rules every facet", "[process_introspect]") {
    struct Expect {
        std::string_view facet;
        MacFacetAnswer answer;
    };
    const Expect expected[] = {
        {"resource_limits", MacFacetAnswer::not_exposed_by_libproc},
        {"sigmasks", MacFacetAnswer::not_exposed_by_libproc},
        {"caps", MacFacetAnswer::no_os_equivalent},
        {"seccomp", MacFacetAnswer::no_os_equivalent},
        {"oom", MacFacetAnswer::not_exposed_by_libproc},
        {"sched", MacFacetAnswer::nice_only},
    };
    // Every Facet value is covered, each with an explicit expectation.
    REQUIRE(std::size(expected) == kFacetNames.size());
    for (const auto& e : expected) {
        const auto f = parse_facet(e.facet);
        REQUIRE(f.has_value());
        INFO(e.facet);
        CHECK(mac_facet_answer(*f) == e.answer);
    }
}

TEST_CASE("process_introspect: boot_session_prefix folds an upper-case UUID", "[process_introspect]") {
    const std::string upper = "0123ABCD-4567-89AB-CDEF-0123456789AB";
    const auto p = boot_session_prefix(upper);
    REQUIRE(p.has_value());
    CHECK(*p == "0123abcd");
    CHECK(boot_prefix("0123abcd-4567") == p);
    CHECK(boot_session_prefix("0123abcd-4567-89ab") == std::optional<std::string>{"0123abcd"});
    CHECK_FALSE(boot_session_prefix("0123ABC").has_value());
    CHECK_FALSE(boot_session_prefix("").has_value());
    CHECK_FALSE(boot_session_prefix("0123ABCG-4567").has_value());
    CHECK_FALSE(boot_session_prefix("0123abcg-4567").has_value());
    CHECK_FALSE(boot_session_prefix("0123-BCD-4567").has_value());
}

TEST_CASE("process_introspect: mac_identity_number folds both start stamps",
          "[process_introspect]") {
    // Golden values from an independent FNV-1a implementation over the little-endian bytes of
    // (sec * 1e6 + usec) and the monotonic stamp.
    CHECK(mac_identity_number(1700000000, 123456, 10088783211851ULL) ==
          std::optional<std::uint64_t>{5209951589045475912ULL});
    CHECK(mac_identity_number(1700000000, 123456, 10088783211852ULL) ==
          std::optional<std::uint64_t>{14632038698758070891ULL});
    CHECK(mac_identity_number(1700000000, 123456, 1) ==
          std::optional<std::uint64_t>{7205747533825640742ULL});
    // Same wall stamp, different monotonic stamp: different numbers (the UP-3 case).
    CHECK(mac_identity_number(5, 5, 100) != mac_identity_number(5, 5, 101));
    // Same monotonic stamp, different wall stamp: different numbers.
    CHECK(mac_identity_number(5, 5, 100) != mac_identity_number(5, 6, 100));
    // An unusable wall stamp or a zero monotonic stamp is refused, never folded.
    CHECK_FALSE(mac_identity_number(0, 5, 100).has_value());
    CHECK_FALSE(mac_identity_number(1, 1000000, 100).has_value());
    CHECK_FALSE(mac_identity_number(1, 0, 0).has_value());
    // Always fits the token's 1-20 digit field.
    CHECK(std::to_string(*mac_identity_number(1, 0, UINT64_MAX)).size() <= 20);
}

TEST_CASE("process_introspect: mac_start_number joins sec and usec", "[process_introspect]") {
    CHECK(mac_start_number(1700000000, 123456) == std::optional<std::uint64_t>{1700000000123456ULL});
    CHECK(mac_start_number(1, 0) == std::optional<std::uint64_t>{1000000ULL});
    CHECK(mac_start_number(1, 999999) == std::optional<std::uint64_t>{1999999ULL});
    CHECK_FALSE(mac_start_number(0, 5).has_value());
    CHECK_FALSE(mac_start_number(1, 1000000).has_value());
    CHECK_FALSE(mac_start_number(UINT64_MAX, 0).has_value());
    CHECK_FALSE(mac_start_number(UINT64_MAX / 1000000ULL + 1, 0).has_value());
    const auto n = mac_start_number(1700000000, 42);
    REQUIRE(n.has_value());
    CHECK(valid_start_time_token(start_time_token("0123abcd", *n)));
}

TEST_CASE("process_introspect: mac_nice accepts only -20..20", "[process_introspect]") {
    for (const int ok : {0, 20, -5, -20})
        CHECK(mac_nice(ok) == std::optional<int>{ok});
    for (const int bad : {21, -21, 128})
        CHECK_FALSE(mac_nice(bad).has_value());
}

TEST_CASE("process_introspect: format_sched_nice_only emits dashes for what libproc lacks",
          "[process_introspect]") {
    CHECK(format_sched_nice_only(0) == "sched|-|0|-|-");
    CHECK(format_sched_nice_only(7) == "sched|-|7|-|-");
    CHECK(format_sched_nice_only(-5) == "sched|-|-5|-|-");
}

// ---- Windows pure core ---------------------------------------------------------------------

TEST_CASE("process_introspect: win_facet_answer rules every facet", "[process_introspect]") {
    struct Expect {
        std::string_view facet;
        WinFacetAnswer answer;
    };
    const Expect expected[] = {
        {"resource_limits", WinFacetAnswer::not_exposed_for_another_process},
        {"sigmasks", WinFacetAnswer::no_os_equivalent},
        {"caps", WinFacetAnswer::no_os_equivalent},
        {"seccomp", WinFacetAnswer::no_os_equivalent},
        {"oom", WinFacetAnswer::no_os_equivalent},
        {"sched", WinFacetAnswer::class_and_affinity},
    };
    REQUIRE(std::size(expected) == kFacetNames.size());
    for (const auto& e : expected) {
        const auto f = parse_facet(e.facet);
        REQUIRE(f.has_value());
        INFO(e.facet);
        CHECK(win_facet_answer(*f) == e.answer);
    }
}

TEST_CASE("process_introspect: win_priority_token maps the six classes only",
          "[process_introspect]") {
    // The Win32 values as numbers, so a wrong mirrored constant fails here on every OS.
    const std::pair<std::uint32_t, std::string_view> known[] = {
        {0x40, "win_idle"},           {0x4000, "win_below_normal"}, {0x20, "win_normal"},
        {0x8000, "win_above_normal"}, {0x80, "win_high"},           {0x100, "win_realtime"},
    };
    for (const auto& [cls, token] : known) {
        INFO(token);
        CHECK(win_priority_token(cls) == std::optional<std::string_view>{token});
    }
    for (const std::uint32_t bad : {0U, 1U, 0x60U, 0x00100000U})
        CHECK_FALSE(win_priority_token(bad).has_value());
}

TEST_CASE("process_introspect: win_cpu_list writes the Linux list shape", "[process_introspect]") {
    CHECK(win_cpu_list(0x1) == "0");
    CHECK(win_cpu_list(0x3) == "0-1");
    CHECK(win_cpu_list(0xFF) == "0-7");
    CHECK(win_cpu_list(0x15) == "0,2,4");
    CHECK(win_cpu_list(0xF2) == "1,4-7");
    CHECK(win_cpu_list(std::uint64_t{1} << 63) == "63");
    CHECK(win_cpu_list(~std::uint64_t{0}) == "0-63");
    CHECK(win_cpu_list(0).empty());
}

TEST_CASE("process_introspect: a Windows creation FILETIME fits the start-time token",
          "[process_introspect]") {
    for (const std::uint64_t ft : {std::uint64_t{1}, std::uint64_t{133000000000000001ULL},
                                   ~std::uint64_t{0}})
        CHECK(valid_start_time_token(start_time_token(kWinBootPart, ft)));
    CHECK(start_time_token(kWinBootPart, 133000000000000001ULL) == "00000000.133000000000000001");
}

TEST_CASE("process_introspect: format_sched_win emits dashes for what Windows lacks",
          "[process_introspect]") {
    CHECK(format_sched_win("win_normal", "0-7") == "sched|win_normal|-|-|0-7");
    CHECK(format_sched_win("win_idle", "-") == "sched|win_idle|-|-|-");
}
