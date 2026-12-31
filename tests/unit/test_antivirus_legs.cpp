/**
 * test_antivirus_legs.cpp -- the antivirus plugin's POSIX decisions (antivirus_legs.hpp) over an
 * injected host: process probes, install-path probes, runner failures, file probes. Portable: no
 * disk, no process, no clock. The sysext table is format-faithful and constructed.
 */
#include <catch2/catch_test_macros.hpp>

#include "antivirus_legs.hpp"
#include "sync_source_protection.hpp"

#include <algorithm>
#include <cerrno>
#include <map>
#include <set>
#include <string>
#include <vector>

using namespace yuzu::antivirus;
using yuzu::agent::TerminationReason;
using yuzu::shared::ProcVisibility;
using yuzu::shared::StatusLevel;

namespace {

constexpr const char* kPgrep = "/usr/bin/pgrep";
constexpr const char* kSysextCtl = "/usr/bin/systemextensionsctl";

/// The lines of /proc/<pid>/status the leg reads.
std::string proc_status(char state, unsigned ruid = 0, unsigned euid = 0) {
    const std::string e = std::to_string(euid);
    return std::string("Name:\tvendor\nState:\t") + state + " (x)\nUid:\t" + std::to_string(ruid) +
           "\t" + e + "\t" + e + "\t" + e + "\n";
}

struct Rig {
    std::map<std::string, yuzu::agent::SubprocessResult> answers; // joined argv -> answer
    std::set<std::string> present;                                // existing paths
    std::set<std::string> unreadable;                             // paths a stat could not examine
    std::map<std::string, std::int64_t> times;                    // path -> epoch seconds
    std::map<std::string, yuzu::agent::BoundedStatus> unanswered; // path -> a stat that did not answer
    std::vector<std::string> calls;                               // every joined argv, in order
    std::map<std::string, std::string> stats;                     // pid -> /proc status text
    std::set<std::string> stat_failures;                          // pids whose stat cannot be read
    ProcVisibility visibility = ProcVisibility::visible;          // what /proc shows

    Host host() {
        Host h;
        h.pgrep = kPgrep;
        h.read_status = [this](const std::string& pid) -> std::optional<std::string> {
            if (stat_failures.count(pid) > 0)
                return std::nullopt;
            const auto it = stats.find(pid);
            return it != stats.end() ? it->second : proc_status('S');
        };
        h.proc_visibility = [this] { return visibility; };
        h.run = [this](const std::vector<std::string>& argv, const yuzu::agent::SubprocessOptions&) {
            std::string key;
            for (const auto& a : argv)
                key += (key.empty() ? "" : " ") + a;
            calls.push_back(key);
            if (const auto it = answers.find(key); it != answers.end())
                return it->second;
            // An unscripted pgrep finds nothing and an unscripted PlistBuddy cannot read a bundle
            // (both exit 1); an unscripted systemextensionsctl lists nothing (exit 0).
            if (argv[0] == kSysextCtl)
                return exited("0 extension(s)\n");
            return exited("", 1);
        };
        h.probe_file = [this](const std::string& p) {
            FileStat f;
            if (const auto it = unanswered.find(p); it != unanswered.end())
                return file_stat(it->second, 0, 0);
            if (unreadable.count(p) > 0)
                f.presence = Presence::unreadable;
            else if (const auto it = times.find(p); it != times.end())
                f = {Presence::present, it->second};
            else if (present.count(p) > 0)
                f.presence = Presence::present;
            return f;
        };
        return h;
    }

    static yuzu::agent::SubprocessResult exited(std::string out, int code = 0) {
        yuzu::agent::SubprocessResult r;
        r.tool_ran = true;
        r.exit_code = code;
        r.termination_reason = TerminationReason::exited;
        r.output = out;
        std::size_t pos = 0;
        while (pos < out.size()) {
            auto eol = out.find('\n', pos);
            if (eol == std::string::npos)
                eol = out.size();
            r.lines.push_back(out.substr(pos, eol - pos));
            pos = eol + 1;
        }
        return r;
    }
    static yuzu::agent::SubprocessResult ended(TerminationReason why) {
        yuzu::agent::SubprocessResult r;
        r.termination_reason = why;
        return r;
    }
    void running(const std::string& argv_tail) { answers[std::string(kPgrep) + " " + argv_tail] = exited("4242\n"); }
    void runs(const std::string& argv, yuzu::agent::SubprocessResult r) { answers[argv] = std::move(r); }
};

const char* const kXProtectPlist = kXProtectInfoPlist;
const std::string kPlistBuddy = "/usr/libexec/PlistBuddy -c Print :CFBundleShortVersionString ";

constexpr const char* kEdrSysextList =
    "2 extension(s)\n"
    "--- com.apple.system_extension.endpoint_security\n"
    "enabled\tactive\tteamID\tbundleID (version)\tname\t[state]\n"
    "*\t*\tX9E956P446\tcom.crowdstrike.falcon.Agent (7.16.0/507.16.0)\tCrowdStrike Falcon\t"
    "[activated enabled]\n"
    "\t\t2107VB2A4L\tcom.sophos.endpoint.scanextension (10.7.8/1)\tSophos Scan Extension\t"
    "[activated waiting for user]\n";

std::vector<std::string> only_pgrep(const Rig& r) {
    std::vector<std::string> out;
    for (const auto& c : r.calls)
        if (c.starts_with(kPgrep))
            out.push_back(c);
    return out;
}

// What the sync reader makes of an answer, written the way the plugin writes it.
yuzu::agent::ProtectionSection read_back(const Answer& a, const char* section, const char* action) {
    std::string text = yuzu::shared::format_status_row(action, a.level, a.token) + "\n";
    for (const auto& r : a.rows)
        text += r + "\n";
    return yuzu::agent::parse_protection_rows(section, action, text);
}

// A failed read constrains the answer with its one closed token, and the sync reader keeps the
// section status-only.
void check_failed_read(const Answer& a, const char* section, const char* action) {
    CHECK(a.level == StatusLevel::constrained);
    CHECK(a.token == "antivirus:probe_failed");
    REQUIRE(a.typed.has_value());
    CHECK(a.typed->status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(a.typed->completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    const auto read = read_back(a, section, action);
    CHECK(read.level == "constrained");
    CHECK(read.reason == "antivirus:probe_failed");
    CHECK(read.rows.empty());
}

} // namespace

TEST_CASE("a stat error is absent only for not-found and not-a-directory", "[antivirus][legs]") {
    CHECK(presence_from_errno(ENOENT) == Presence::absent);
    CHECK(presence_from_errno(ENOTDIR) == Presence::absent);
    for (const int err : {EACCES, ELOOP, EIO, ENAMETOOLONG}) {
        CAPTURE(err);
        CHECK(presence_from_errno(err) == Presence::unreadable);
    }
}

TEST_CASE("linux products: an install path that cannot be examined is a failed read",
          "[antivirus][legs]") {
    Rig rig;
    rig.running("-x clamd");
    rig.unreadable.insert("/opt/CrowdStrike");
    check_failed_read(linux_products(rig.host()), "av_product", "products");
}

TEST_CASE("linux status: a ClamAV file that cannot be examined is a failed read, not a dash",
          "[antivirus][legs]") {
    Rig rig;
    rig.times["/var/lib/clamav/daily.cvd"] = 1788656400;
    rig.unreadable.insert("/var/lib/clamav/daily.cld");
    const auto a = linux_status(rig.host());
    check_failed_read(a, "av_status", "status");
    CHECK(a.rows.empty());
    CHECK(rig.calls.empty());
}

TEST_CASE("a bounded stat's answer counts only when the call completed", "[antivirus][legs]") {
    using B = yuzu::agent::BoundedStatus;
    CHECK(file_stat(B::Completed, 0, 7).presence == Presence::present);
    CHECK(file_stat(B::Completed, 0, 7).mtime == 7);
    CHECK(file_stat(B::Completed, ENOENT, 7).presence == Presence::absent);
    CHECK(file_stat(B::Completed, EACCES, 7).presence == Presence::unreadable);
    for (const B status : {B::TimedOut, B::Busy, B::Abandoned, B::Rejected}) {
        CAPTURE(static_cast<int>(status));
        const auto f = file_stat(status, 0, 7);
        CHECK(f.presence == Presence::unreadable);
        CHECK(f.mtime == 0);
        CHECK(yuzu::agent::carries_bounded_cause(stat_cause_token(status)));
        CHECK(std::string_view(stat_cause_token(status)).ends_with(yuzu::agent::bounded_cause(status)));
        CHECK(yuzu::shared::protection_reason_ok(stat_cause_token(status)));
    }
}

TEST_CASE("a stat that did not answer is the forwarded failure, whatever a tool did",
          "[antivirus][legs]") {
    Rig linux_rig;
    linux_rig.unanswered["/opt/CrowdStrike"] = yuzu::agent::BoundedStatus::TimedOut;
    linux_rig.runs(std::string(kPgrep) + " -x clamd", Rig::ended(TerminationReason::spawn_error));
    const auto products = linux_products(linux_rig.host());
    CHECK(products.token == "antivirus:deadline_exceeded");
    REQUIRE(products.typed.has_value());
    CHECK(products.typed->status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(products.typed->completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(yuzu::agent::carries_bounded_cause(products.typed->provenance));

    Rig status_rig;
    status_rig.unanswered["/var/lib/clamav/daily.cvd"] = yuzu::agent::BoundedStatus::Abandoned;
    const auto status = linux_status(status_rig.host());
    CHECK(status.token == "antivirus:abandoned_call_pending");
    CHECK(status.rows.empty());

    Rig mac_rig;
    mac_rig.unanswered[kXProtectPlist] = yuzu::agent::BoundedStatus::Busy;
    const auto mac = macos_status(mac_rig.host());
    CHECK(mac.token == "antivirus:call_in_progress");
    CHECK(mac.rows.empty());
    CHECK(mac_rig.calls.empty());
}

TEST_CASE("macos products: an install path that cannot be examined is a failed read",
          "[antivirus][legs]") {
    Rig rig;
    rig.unreadable.insert("/Library/Sentinel/sentinelctl");
    check_failed_read(macos_products(rig.host()), "av_product", "products");
}

TEST_CASE("linux products: a defunct process is not a running product", "[antivirus][legs]") {
    Rig rig;
    rig.runs(std::string(kPgrep) + " -x falcon-sensor", Rig::exited("4242\n4243\n"));
    rig.present.insert("/opt/CrowdStrike");
    rig.stats["4242"] = proc_status('Z');
    rig.stats["4243"] = ""; // exited since pgrep listed it
    CHECK(linux_products(rig.host()).rows ==
          std::vector<std::string>{"av_product|CrowdStrike Falcon|installed"});

    rig.stats["4243"] = proc_status('S');
    CHECK(linux_products(rig.host()).rows ==
          std::vector<std::string>{"av_product|CrowdStrike Falcon|active"});
}

TEST_CASE("linux products: only a root or system account's process is a vendor's",
          "[antivirus][legs]") {
    Rig rig;
    rig.runs(std::string(kPgrep) + " -x falcon-sensor", Rig::exited("4242\n"));
    rig.present.insert("/opt/CrowdStrike");
    const auto row = [&](unsigned ruid, unsigned euid) {
        rig.stats["4242"] = proc_status('S', ruid, euid);
        return linux_products(rig.host()).rows;
    };
    const std::vector<std::string> installed{"av_product|CrowdStrike Falcon|installed"};
    CHECK(row(999, 999) == std::vector<std::string>{"av_product|CrowdStrike Falcon|active"});
    CHECK(row(1000, 1000) == installed);
    CHECK(row(1001, 0) == installed); // a set-uid program an ordinary account started
    CHECK(row(0, 1001) == installed);

    rig.present.clear();
    CHECK(row(1001, 0).empty());
}

TEST_CASE("linux products: a process status without its lines is a failed read",
          "[antivirus][legs]") {
    for (const char* text : {"Name:\tvendor\n", "Name:\tvendor\nState:\tS (x)\n",
                             "Name:\tvendor\nState:\tS (x)\nUid:\t0\n"}) {
        CAPTURE(text);
        Rig rig;
        rig.runs(std::string(kPgrep) + " -x falcon-sensor", Rig::exited("4242\n"));
        rig.stats["4242"] = text;
        check_failed_read(linux_products(rig.host()), "av_product", "products");
    }
}

TEST_CASE("macos products: pgrep is asked for root's processes only", "[antivirus][legs]") {
    Rig rig;
    auto host = rig.host();
    host.read_status = nullptr; // as the plugin builds it on macOS
    const auto want = std::string(kPgrep) + " -x -u 0 -U 0 falcond";
    rig.runs(want, Rig::exited("4242\n"));
    rig.present.insert("/Applications/Falcon.app");
    const auto rows = macos_products(host).rows;
    CHECK(std::find(rows.begin(), rows.end(), "av_product|CrowdStrike Falcon|active") !=
          rows.end());
    CHECK(std::find(rig.calls.begin(), rig.calls.end(), want) != rig.calls.end());
}

TEST_CASE("linux products: a process status that cannot be read is a failed read, not an exit",
          "[antivirus][legs]") {
    Rig rig;
    rig.runs(std::string(kPgrep) + " -x falcon-sensor", Rig::exited("4242\n"));
    rig.present.insert("/opt/CrowdStrike");
    rig.stat_failures.insert("4242");
    const auto a = linux_products(rig.host());
    CHECK(a.level == StatusLevel::constrained);
    CHECK(a.token == "antivirus:probe_failed");
}

TEST_CASE("linux products: pgrep answers 0 or 1, any other exit is a failed read",
          "[antivirus][legs]") {
    for (const int code : {2, 3, 127, -1}) {
        CAPTURE(code);
        Rig rig;
        rig.runs(std::string(kPgrep) + " -x clamd", Rig::exited("", code));
        const auto a = linux_products(rig.host());
        check_failed_read(a, "av_product", "products");
        CHECK(a.rows.empty());
    }
}

TEST_CASE("linux products: a pgrep cut short is not a product running, whatever it printed",
          "[antivirus][legs]") {
    Rig rig;
    auto cut = Rig::ended(TerminationReason::deadline);
    cut.output = "4242\n";
    cut.lines = {"4242"};
    rig.runs(std::string(kPgrep) + " -x clamd", cut);
    const auto a = linux_products(rig.host());
    CHECK(a.rows.empty());
    CHECK(a.level == StatusLevel::constrained);
    CHECK(a.token == "subprocess_runner:deadline");
    const auto read = read_back(a, "av_product", "products");
    CHECK(read.level == "constrained");
    CHECK(read.rows.empty());
}

TEST_CASE("linux products: a capped pgrep listing with no live pid is a failed read",
          "[antivirus][legs]") {
    Rig rig;
    auto capped = Rig::exited("4242\n");
    capped.output_truncated = true;
    rig.runs(std::string(kPgrep) + " -x clamd", capped);
    rig.stats["4242"] = proc_status('Z');
    check_failed_read(linux_products(rig.host()), "av_product", "products");

    // The cut last line is another process's pid, and that one is a live system process.
    capped.output = "4242\n42";
    rig.runs(std::string(kPgrep) + " -x clamd", capped);
    check_failed_read(linux_products(rig.host()), "av_product", "products");
}

TEST_CASE("macos products: a systemextensionsctl that exits non-zero is a failed read, unparsed",
          "[antivirus][legs]") {
    Rig rig;
    rig.runs(std::string(kSysextCtl) + " list", Rig::exited(kEdrSysextList, 1));
    const auto a = macos_products(rig.host());
    check_failed_read(a, "av_product", "products");
    CHECK(a.rows == std::vector<std::string>{"av_product|XProtect|unknown"});
}

TEST_CASE("macos products: a listing that was not read whole is a failed read", "[antivirus][legs]") {
    auto capped = Rig::exited(kEdrSysextList);
    capped.output_truncated = true;
    const std::string edr = kEdrSysextList;
    const std::string short_row = edr.substr(0, edr.rfind("\t\t2107VB2A4L")) + "\t\t2107VB2A4L\tcut\n";
    for (const auto& listing : {capped, Rig::exited(short_row), Rig::exited("")}) {
        CAPTURE(listing.output, listing.output_truncated);
        Rig rig;
        rig.runs(std::string(kSysextCtl) + " list", listing);
        check_failed_read(macos_products(rig.host()), "av_product", "products");
    }
}

TEST_CASE("macos products: a listing of no extensions is an answer", "[antivirus][legs]") {
    Rig rig;
    rig.runs(kPlistBuddy + kXProtectPlist, Rig::exited("5351\n"));
    const auto a = macos_products(rig.host());
    CHECK(a.level == StatusLevel::supported);
    CHECK(a.token.empty());
}

TEST_CASE("macos products: a pgrep exit that is not an answer is a failed read", "[antivirus][legs]") {
    Rig rig;
    rig.runs(std::string(kPgrep) + " -x falcond", Rig::exited("", 2));
    check_failed_read(macos_products(rig.host()), "av_product", "products");
}

TEST_CASE("macos status: a bundle that cannot be examined keeps the bundle token",
          "[antivirus][legs]") {
    Rig rig;
    rig.unreadable.insert(kXProtectPlist);
    const auto a = macos_status(rig.host());
    CHECK(a.level == StatusLevel::constrained);
    CHECK(a.token == "xprotect:bundle_unreadable");
    CHECK_FALSE(a.typed.has_value());
    CHECK(a.rows.empty());
}

TEST_CASE("linux products: a running daemon is active, an install path alone is installed",
          "[antivirus][legs]") {
    Rig rig;
    rig.running("-x clamd");
    rig.present.insert("/usr/sbin/clamd");
    rig.present.insert("/opt/CrowdStrike");
    const auto a = linux_products(rig.host());
    CHECK(a.level == StatusLevel::supported);
    CHECK_FALSE(a.typed.has_value());
    REQUIRE(a.rows.size() == 2);
    CHECK(a.rows[0] == "av_product|ClamAV|active");
    CHECK(a.rows[1] == "av_product|CrowdStrike Falcon|installed");
    const auto section = read_back(a, "av_product", "products");
    CHECK(section.level == "ok");
    CHECK(section.rows.size() == 2);
}

TEST_CASE("a process name with no vendor install is unknown, never active", "[antivirus][legs]") {
    Rig linux_rig;
    linux_rig.running("-x falcon-sensor");
    const auto a = linux_products(linux_rig.host());
    CHECK(a.level == StatusLevel::supported);
    CHECK(a.rows == std::vector<std::string>{"av_product|CrowdStrike Falcon|unknown"});

    Rig mac_rig;
    mac_rig.runs(kPlistBuddy + kXProtectPlist, Rig::exited("5351\n"));
    mac_rig.running("-x falcond");
    const auto b = macos_products(mac_rig.host());
    CHECK(std::count(b.rows.begin(), b.rows.end(), "av_product|CrowdStrike Falcon|unknown") == 1);
}

TEST_CASE("linux products: nothing found is supported with zero rows", "[antivirus][legs]") {
    Rig rig;
    const auto a = linux_products(rig.host());
    CHECK(a.level == StatusLevel::supported);
    CHECK(a.rows.empty());
    CHECK(read_back(a, "av_product", "products").level == "ok");
}

TEST_CASE("linux products: every install path probe yields installed and runs only pgrep",
          "[antivirus][legs]") {
    for (const char* path : {"/usr/sbin/clamd", "/usr/local/sbin/clamd", "/opt/CrowdStrike",
                             "/opt/sophos-av", "/opt/sophos-spl/bin/wdctl",
                             "/opt/sentinelone/bin/sentinelctl", "/opt/eset/efs/sbin/lic"}) {
        CAPTURE(path);
        Rig rig;
        rig.present.insert(path);
        const auto a = linux_products(rig.host());
        REQUIRE(a.rows.size() == 1);
        CHECK(a.rows[0].ends_with("|installed"));
        CHECK(only_pgrep(rig).size() == rig.calls.size()); // no vendor binary was run
    }
}

TEST_CASE("linux products: a running process beats a path for the same product", "[antivirus][legs]") {
    Rig rig;
    rig.running("-x sophos_watchdog");
    rig.present.insert("/opt/sophos-av");
    const auto a = linux_products(rig.host());
    REQUIRE(a.rows.size() == 1);
    CHECK(a.rows[0] == "av_product|Sophos|active");
}

TEST_CASE("process probes name the exact process: no command-line match on either OS",
          "[antivirus][legs]") {
    Rig linux_rig;
    CHECK(linux_products(linux_rig.host()).level == StatusLevel::supported);
    Rig mac_rig;
    mac_rig.runs(kPlistBuddy + kXProtectPlist, Rig::exited("5351\n"));
    CHECK(macos_products(mac_rig.host()).level == StatusLevel::supported);

    CHECK(std::count(linux_rig.calls.begin(), linux_rig.calls.end(),
                     std::string(kPgrep) + " -x sophos_watchdog") == 1);
    for (const auto* rig : {&linux_rig, &mac_rig})
        for (const auto& c : rig->calls) {
            CAPTURE(c);
            CHECK(c.find(" -f") == std::string::npos);
        }
    // macOS reads Sophos from its install path alone: no process name is established there.
    for (const auto& c : mac_rig.calls) {
        CAPTURE(c);
        CHECK(c.find("sophos") == std::string::npos);
    }
}

TEST_CASE("runner failures: the worst one is forwarded once, whatever order they happen in",
          "[antivirus][legs]") {
    Rig rig;
    rig.runs(std::string(kPgrep) + " -x clamd", Rig::ended(TerminationReason::spawn_error));
    rig.runs(std::string(kPgrep) + " -x falcon-sensor", Rig::ended(TerminationReason::deadline));
    rig.runs(std::string(kPgrep) + " -x sophos_watchdog",
             Rig::ended(TerminationReason::line_limit));
    const auto a = linux_products(rig.host());
    CHECK(a.level == StatusLevel::constrained);
    CHECK(a.token == "subprocess_runner:deadline");
    REQUIRE(a.typed.has_value());
    CHECK(a.typed->status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(a.typed->completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(std::string(a.typed->provenance) == "subprocess_runner:deadline");
}

TEST_CASE("runner failures: the rank is deadline, cancelled, signaled, spawn_error, line_limit",
          "[antivirus][legs]") {
    const std::vector<std::pair<TerminationReason, std::string>> ranked = {
        {TerminationReason::deadline, "subprocess_runner:deadline"},
        {TerminationReason::cancelled, "subprocess_runner:cancelled"},
        {TerminationReason::signaled, "subprocess_runner:signaled"},
        {TerminationReason::spawn_error, "subprocess_runner:spawn_error"},
        {TerminationReason::line_limit, "subprocess_runner:line_limit"}};
    for (std::size_t hi = 0; hi < ranked.size(); ++hi)
        for (std::size_t lo = hi + 1; lo < ranked.size(); ++lo) {
            Rig rig;
            rig.runs(std::string(kPgrep) + " -x clamd", Rig::ended(ranked[lo].first));
            rig.runs(std::string(kPgrep) + " -x falcon-sensor", Rig::ended(ranked[hi].first));
            CHECK(linux_products(rig.host()).token == ranked[hi].second);
        }
}

TEST_CASE("runner failures: a failed read still reads back as a status-only section",
          "[antivirus][legs]") {
    Rig rig;
    rig.present.insert("/opt/CrowdStrike");
    rig.runs(std::string(kPgrep) + " -x clamd", Rig::ended(TerminationReason::spawn_error));
    const auto a = linux_products(rig.host());
    CHECK(a.typed->status == YUZU_RESULT_STATUS_UNAVAILABLE);
    const auto section = read_back(a, "av_product", "products");
    CHECK(section.level == "constrained");
    CHECK(section.rows.empty());
}

TEST_CASE("linux status: the newer ClamAV database file gives the date and nothing is spawned",
          "[antivirus][legs]") {
    Rig rig;
    rig.times["/var/lib/clamav/daily.cvd"] = 86400;
    rig.times["/var/lib/clamav/daily.cld"] = 1788656400; // 2026-09-06
    const auto a = linux_status(rig.host());
    CHECK(a.level == StatusLevel::supported);
    REQUIRE(a.rows.size() == 1);
    CHECK(a.rows[0] == "av_status|unknown|2026-09-06");
    CHECK(rig.calls.empty());
    CHECK(read_back(a, "av_status", "status").level == "ok");
}

TEST_CASE("linux status: no database file is a dash", "[antivirus][legs]") {
    Rig rig;
    const auto a = linux_status(rig.host());
    REQUIRE(a.rows.size() == 1);
    CHECK(a.rows[0] == "av_status|unknown|-");
    CHECK(rig.calls.empty());
}

TEST_CASE("macos products: XProtect version readable is active, unreadable is unknown",
          "[antivirus][legs]") {
    Rig rig;
    rig.runs(kPlistBuddy + kXProtectPlist, Rig::exited("5351\n"));
    auto a = macos_products(rig.host());
    CHECK(a.rows == std::vector<std::string>{"av_product|XProtect|active", "xprotect_version|5351|-"});

    Rig bare;
    a = macos_products(bare.host());
    CHECK(a.level == StatusLevel::constrained);
    CHECK(a.token == "xprotect:bundle_unreadable");
    CHECK(a.rows == std::vector<std::string>{"av_product|XProtect|unknown"});
    CHECK(read_back(a, "av_product", "products").rows.empty());
}

TEST_CASE("macos: a pipe in a bundle version cannot add a field", "[antivirus][legs]") {
    Rig rig;
    rig.present.insert(kXProtectPlist);
    rig.runs(kPlistBuddy + kXProtectPlist, Rig::exited("53|51\n"));
    const auto products = macos_products(rig.host());
    CHECK(std::count(products.rows.begin(), products.rows.end(), "xprotect_version|53 51|-") == 1);
    const auto status = macos_status(rig.host());
    CHECK(std::count(status.rows.begin(), status.rows.end(), "definition_version|53 51|-") == 1);
}

TEST_CASE("macos: a trailing backslash in a bundle version cannot take the next separator",
          "[antivirus][legs]") {
    Rig rig;
    rig.present.insert(kXProtectPlist);
    rig.runs(kPlistBuddy + kXProtectPlist, Rig::exited("53\\\n"));
    const auto products = macos_products(rig.host());
    CHECK(std::count(products.rows.begin(), products.rows.end(), "xprotect_version|53/|-") == 1);
    const auto status = macos_status(rig.host());
    CHECK(std::count(status.rows.begin(), status.rows.end(), "definition_version|53/|-") == 1);
}

TEST_CASE("macos products: a version from a failed or multi-line bundle read is not used",
          "[antivirus][legs]") {
    auto capped = Rig::exited("5351\n");
    capped.output_truncated = true;
    for (const auto& reply : {Rig::exited("5351\n", 1), capped,
                              Rig::exited("5351\nav_product|Fake|active\n")}) {
        CAPTURE(reply.output, reply.exit_code, reply.output_truncated);
        Rig rig;
        rig.runs(kPlistBuddy + kXProtectPlist, reply);
        const auto a = macos_products(rig.host());
        CHECK(a.rows == std::vector<std::string>{"av_product|XProtect|unknown"});
        CHECK(a.token == "xprotect:bundle_unreadable");
    }
}

TEST_CASE("macos products: a row with an empty team, bundle or state field is a failed read",
          "[antivirus][legs]") {
    for (const char* row : {"*\t*\t\tcom.vendor.edr (1/1)\tVendor EDR\t[activated enabled]\n",
                            "*\t*\tTEAM\t\tVendor EDR\t[activated enabled]\n",
                            "*\t*\tTEAM\tcom.vendor.edr (1/1)\tVendor EDR\t[]\n"}) {
        CAPTURE(row);
        Rig rig;
        rig.runs(kPlistBuddy + kXProtectPlist, Rig::exited("5351\n"));
        rig.runs(std::string(kSysextCtl) + " list",
                 Rig::exited(std::string("1 extension(s)\n"
                                         "--- com.apple.system_extension.endpoint_security\n") +
                             row));
        const auto a = macos_products(rig.host());
        CHECK(a.token == "antivirus:probe_failed");
        CHECK(a.rows == std::vector<std::string>{"av_product|XProtect|active",
                                                 "xprotect_version|5351|-"});
        CHECK(read_back(a, "av_product", "products").rows.empty());
    }
}

TEST_CASE("macos products: endpoint-security extensions, their detail lines and a path-only vendor",
          "[antivirus][legs]") {
    Rig rig;
    rig.runs(kPlistBuddy + kXProtectPlist, Rig::exited("5351\n"));
    rig.runs(std::string(kSysextCtl) + " list", Rig::exited(kEdrSysextList));
    rig.present.insert("/Library/Sentinel/sentinelctl");
    rig.present.insert("/Applications/Falcon.app"); // already named by the extension registry
    const auto a = macos_products(rig.host());
    CHECK(a.level == StatusLevel::supported);
    CHECK(a.rows == std::vector<std::string>{
                        "av_product|XProtect|active",
                        "av_product|CrowdStrike Falcon|active",
                        "av_product|Sophos Scan Extension|installed",
                        "av_product|SentinelOne|installed",
                        "xprotect_version|5351|-",
                        "edr|com.crowdstrike.falcon.Agent|7.16.0/507.16.0",
                        "edr|com.sophos.endpoint.scanextension|10.7.8/1",
                    });
    // Falcon is named by the registry, so it is not probed again.
    for (const auto& c : rig.calls)
        CHECK(c != std::string(kPgrep) + " -x falcond");
    CHECK(read_back(a, "av_product", "products").level == "ok");
}

TEST_CASE("macos products: an extension that only mentions a vendor keyword suppresses no probe",
          "[antivirus][legs]") {
    Rig rig;
    rig.runs(std::string(kSysextCtl) + " list",
             Rig::exited("1 extension(s)\n"
                         "--- com.apple.system_extension.endpoint_security\n"
                         "*\t*\tTEAM\tcom.other.falconsentinel (1/1)\tSophos Falcon Sentinel\t"
                         "[activated enabled]\n"));
    rig.present.insert("/Applications/Falcon.app");
    rig.present.insert("/Library/Sophos Anti-Virus");
    rig.present.insert("/Library/Sentinel/sentinelctl");
    const auto a = macos_products(rig.host());
    for (const char* row : {"av_product|CrowdStrike Falcon|installed", "av_product|Sophos|installed",
                            "av_product|SentinelOne|installed"}) {
        CAPTURE(row);
        CHECK(std::count(a.rows.begin(), a.rows.end(), row) == 1);
    }
}

TEST_CASE("macos products: a vendor the registry does not name is probed by process, then path",
          "[antivirus][legs]") {
    Rig rig;
    rig.running("-x falcond");
    rig.present.insert("/Applications/Falcon.app");
    rig.present.insert("/Library/Sophos Anti-Virus");
    const auto a = macos_products(rig.host());
    CHECK(std::count(a.rows.begin(), a.rows.end(), "av_product|CrowdStrike Falcon|active") == 1);
    CHECK(std::count(a.rows.begin(), a.rows.end(), "av_product|Sophos|installed") == 1);
}

TEST_CASE("macos products: a deadline in the registry read is the forwarded failure",
          "[antivirus][legs]") {
    Rig rig;
    rig.runs(std::string(kSysextCtl) + " list", Rig::ended(TerminationReason::deadline));
    const auto a = macos_products(rig.host());
    CHECK(a.level == StatusLevel::constrained);
    CHECK(a.token == "subprocess_runner:deadline");
}

TEST_CASE("macos status: the bundle's file time gives the date, detail versions follow",
          "[antivirus][legs]") {
    Rig rig;
    rig.times[kXProtectPlist] = 1788656400;
    rig.runs(kPlistBuddy + kXProtectPlist, Rig::exited("5351\n"));
    const auto a = macos_status(rig.host());
    CHECK(a.level == StatusLevel::supported);
    CHECK(a.rows == std::vector<std::string>{"av_status|unknown|2026-09-06", "definition_version|5351|-"});
    CHECK(read_back(a, "av_status", "status").level == "ok");
}

TEST_CASE("macos status: an unreadable bundle is constrained and spawns nothing", "[antivirus][legs]") {
    Rig rig;
    const auto a = macos_status(rig.host());
    CHECK(a.level == StatusLevel::constrained);
    CHECK(a.token == "xprotect:bundle_unreadable");
    CHECK(a.rows.empty());
    CHECK(rig.calls.empty());
    CHECK_FALSE(a.typed.has_value());
    const auto section = read_back(a, "av_status", "status");
    CHECK(section.level == "constrained");
    CHECK(section.reason == "xprotect:bundle_unreadable");
}

TEST_CASE("macos status: a bundle that is there and gives no version constrains the answer",
          "[antivirus][legs]") {
    for (const char* unread : {kXProtectInfoPlist, kXProtectAppInfoPlist, kMrtAppInfoPlist}) {
        CAPTURE(unread);
        Rig rig;
        rig.times[kXProtectPlist] = 1788656400;
        rig.runs(kPlistBuddy + kXProtectPlist, Rig::exited("5351\n"));
        rig.present.insert(unread);
        rig.runs(kPlistBuddy + unread, Rig::exited("", 1));
        const auto a = macos_status(rig.host());
        CHECK(a.level == StatusLevel::constrained);
        CHECK(a.token == "xprotect:bundle_unreadable");
        CHECK(a.rows.front() == "av_status|unknown|2026-09-06");
    }
}

TEST_CASE("every state a leg can emit is in the schema vocabulary", "[antivirus][legs]") {
    Rig rig;
    rig.running("-x clamd");
    rig.present.insert("/opt/CrowdStrike");
    rig.runs(std::string(kSysextCtl) + " list", Rig::exited(kEdrSysextList));
    rig.runs(kPlistBuddy + kXProtectPlist, Rig::exited("5351\n"));
    rig.present.insert("/Library/Sentinel/sentinelctl");
    for (const auto& a : {linux_products(rig.host()), macos_products(rig.host())})
        for (const auto& row : a.rows)
            if (row.starts_with("av_product|"))
                CHECK(yuzu::shared::protection_in(yuzu::shared::kProtectionProductStates,
                                                  std::string_view(row).substr(row.rfind('|') + 1)));
}

// ── Windows: the decisions over a query outcome (the WMI call itself is the Windows shell) ───────

TEST_CASE("every reason token the legs write is one the reader accepts", "[antivirus][legs]") {
    for (const std::string_view token :
         {kTokenProductsTruncated, kTokenProductUnnamed, kTokenBundleUnreadable,
          std::string_view(kTokenProbeFailed), std::string_view(kTokenSecurityCenterUnavailable),
          std::string_view(kTokenSecurityCenterTruncated),
          std::string_view(kTokenDefenderUnavailable), std::string_view(kTokenSecurityCenterDenied),
          std::string_view(kTokenDefenderDenied), std::string_view(kTokenNoStatusInstance),
          std::string_view(kTokenDefenderTruncated), std::string_view(kTokenRealtimeUnreadable)}) {
        CAPTURE(token);
        CHECK(yuzu::shared::protection_reason_ok(token));
    }
}

TEST_CASE("windows products: a failed Security Center query is UNAVAILABLE and status-only",
          "[antivirus][legs]") {
    const auto a = wsc_products_answer("wmi_query_failed_0x80041001", false, {});
    CHECK(a.level == StatusLevel::constrained);
    CHECK(a.token == "antivirus:securitycenter2_unavailable");
    REQUIRE(a.typed.has_value());
    CHECK(a.typed->status == YUZU_RESULT_STATUS_UNAVAILABLE);
    CHECK(a.typed->completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(std::string(a.typed->provenance) == a.token);
    CHECK(a.rows.empty());
    const auto read = read_back(a, "av_product", "products");
    CHECK(read.level == "constrained");
    CHECK(read.reason == a.token);
    CHECK(read.rows.empty());
}

TEST_CASE("windows: a refused WMI query is permission denied, never unavailable",
          "[antivirus][legs]") {
    for (const char* error : {"wmi_connect_failed_0x80041003", "wmi_query_failed_0x80070005"}) {
        CAPTURE(error);
        const auto products = wsc_products_answer(error, false, {});
        CHECK(products.level == StatusLevel::constrained);
        CHECK(products.token == "antivirus:securitycenter2_access_denied");
        REQUIRE(products.typed.has_value());
        CHECK(products.typed->status == YUZU_RESULT_STATUS_PERMISSION_DENIED);
        CHECK(read_back(products, "av_product", "products").reason == products.token);

        const auto status = defender_status_answer(error, false, {});
        CHECK(status.level == StatusLevel::constrained);
        CHECK(status.token == "antivirus:defender_access_denied");
        REQUIRE(status.typed.has_value());
        CHECK(status.typed->status == YUZU_RESULT_STATUS_PERMISSION_DENIED);
        CHECK(status.rows.empty());
    }
}

TEST_CASE("windows products: a truncated result is CONSTRAINED with its rows",
          "[antivirus][legs]") {
    const auto a = wsc_products_answer(
        std::nullopt, true, {{{"displayName", "Windows Defender"}, {"productState", "266240"}}});
    CHECK(a.level == StatusLevel::constrained);
    CHECK(a.token == "antivirus:securitycenter2_truncated");
    REQUIRE(a.typed.has_value());
    CHECK(a.typed->status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(a.typed->completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(a.rows == std::vector<std::string>{"av_product|Windows Defender|active"});
    const auto read = read_back(a, "av_product", "products");
    CHECK(read.level == "constrained");
    CHECK(read.reason == a.token);
    CHECK(read.rows.empty());
}

TEST_CASE("windows products: a complete result is one product per row, zero rows is supported",
          "[antivirus][legs]") {
    const auto a =
        wsc_products_answer(std::nullopt, false,
                            {{{"displayName", "Windows Defender"}, {"productState", "266240"}},
                             {{"displayName", "Other AV"}, {"productState", "262144"}}});
    CHECK(a.level == StatusLevel::supported);
    CHECK_FALSE(a.typed.has_value());
    CHECK(a.rows == std::vector<std::string>{"av_product|Windows Defender|active",
                                             "av_product|Other AV|inactive"});
    const auto read = read_back(a, "av_product", "products");
    CHECK(read.level == "ok");
    CHECK(read.rows.size() == 2);

    const auto none = wsc_products_answer(std::nullopt, false, {});
    CHECK(none.level == StatusLevel::supported);
    CHECK(none.rows.empty());
    CHECK(read_back(none, "av_product", "products").level == "ok");
}

TEST_CASE("windows products: an instance with no name constrains the answer", "[antivirus][legs]") {
    for (const bool alone : {true, false}) {
        CAPTURE(alone);
        WmiRows rows{{{"productState", "266240"}}};
        if (!alone)
            rows.push_back({{"displayName", "Other AV"}, {"productState", "262144"}});
        const auto a = wsc_products_answer(std::nullopt, false, rows);
        CHECK(a.level == StatusLevel::constrained);
        CHECK(a.token == "antivirus:product_unnamed");
        const auto read = read_back(a, "av_product", "products");
        CHECK(read.level == "constrained");
        CHECK(read.reason == a.token);
    }
}

TEST_CASE("windows status: a failed Defender query is UNAVAILABLE and status-only",
          "[antivirus][legs]") {
    const auto a = defender_status_answer("wmi_query_failed_0x80041001", false, {});
    CHECK(a.level == StatusLevel::constrained);
    CHECK(a.token == "antivirus:defender_namespace_unavailable");
    REQUIRE(a.typed.has_value());
    CHECK(a.typed->status == YUZU_RESULT_STATUS_UNAVAILABLE);
    CHECK(a.typed->completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(std::string(a.typed->provenance) == a.token);
    CHECK(a.rows.empty());
    const auto read = read_back(a, "av_status", "status");
    CHECK(read.level == "constrained");
    CHECK(read.reason == a.token);
}

TEST_CASE("windows: a WMI deadline is the deadline cause, not a missing namespace",
          "[antivirus][legs]") {
    for (const auto& a : {wsc_products_answer("wmi_deadline_exceeded", false, {}),
                          defender_status_answer("wmi_deadline_exceeded", false, {})}) {
        CHECK(a.level == StatusLevel::constrained);
        CHECK(a.token == "antivirus:deadline_exceeded");
        REQUIRE(a.typed.has_value());
        CHECK(a.typed->status == YUZU_RESULT_STATUS_CONSTRAINED);
        CHECK(a.typed->completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    }
}

TEST_CASE("windows status: no status instance is constrained, not a row", "[antivirus][legs]") {
    const auto a = defender_status_answer(std::nullopt, false, {});
    CHECK(a.level == StatusLevel::constrained);
    CHECK(a.token == "defender:no_status_instance");
    CHECK_FALSE(a.typed.has_value());
    CHECK(a.rows.empty());
    const auto read = read_back(a, "av_status", "status");
    CHECK(read.level == "constrained");
    CHECK(read.reason == a.token);
}

TEST_CASE("windows status: the schema row first, then the detail lines of the first instance",
          "[antivirus][legs]") {
    const auto a =
        defender_status_answer(std::nullopt, false,
                               {{{"RealTimeProtectionEnabled", "true"},
                                 {"AntivirusSignatureVersion", "1.417.123.0"},
                                 {"AntivirusSignatureLastUpdated", "20260817120000.000000+000"},
                                 {"QuickScanEndTime", "20260816083000.000000+000"}}});
    CHECK(a.level == StatusLevel::supported);
    CHECK_FALSE(a.typed.has_value());
    CHECK(a.rows == std::vector<std::string>{"av_status|enabled|2026-08-17",
                                             "definition_version|1.417.123.0|-",
                                             "last_quick_scan|20260816083000.000000+000|-"});
    const auto read = read_back(a, "av_status", "status");
    CHECK(read.level == "ok");
    REQUIRE(read.rows.size() == 1);
    CHECK(read.rows[0][0] == "enabled");
}

TEST_CASE("windows status: a truncated result or an unreadable realtime property is constrained",
          "[antivirus][legs]") {
    const std::map<std::string, std::string> on{{"RealTimeProtectionEnabled", "true"}};
    const auto capped = defender_status_answer(std::nullopt, true, {on});
    CHECK(capped.token == "antivirus:defender_status_truncated");
    REQUIRE(capped.typed.has_value());
    CHECK(capped.typed->status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(capped.typed->completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(capped.rows == std::vector<std::string>{"av_status|enabled|-"});

    for (const auto& row : {std::map<std::string, std::string>{},
                            std::map<std::string, std::string>{{"RealTimeProtectionEnabled", ""}}}) {
        const auto a = defender_status_answer(std::nullopt, false, {row});
        CHECK(a.level == StatusLevel::constrained);
        CHECK(a.token == "defender:realtime_unreadable");
        CHECK(a.rows == std::vector<std::string>{"av_status|unknown|-"});
        CHECK(read_back(a, "av_status", "status").reason == a.token);
    }
}

TEST_CASE("linux products: a /proc that hides other accounts' processes constrains the answer",
          "[antivirus][legs]") {
    for (const auto view : {ProcVisibility::hidden, ProcVisibility::unknown}) {
        CAPTURE(static_cast<int>(view));
        Rig rig;
        rig.present = {"/usr/sbin/clamd", "/opt/sentinelone/bin/sentinelctl"};
        rig.visibility = view;
        const auto a = linux_products(rig.host());
        CHECK(a.level == StatusLevel::constrained);
        CHECK(a.token == kTokenProcessesHidden);
        // ClamAV has a process to look for, SentinelOne is judged by its install alone.
        CHECK(a.rows == std::vector<std::string>{"av_product|ClamAV|unknown",
                                                 "av_product|SentinelOne|installed"});
    }
    // A process that is seen keeps its state; the answer stays constrained.
    Rig seen;
    seen.present = {"/usr/sbin/clamd"};
    seen.visibility = ProcVisibility::hidden;
    seen.answers["/usr/bin/pgrep -x clamd"] = Rig::exited("812\n");
    const auto running = linux_products(seen.host());
    CHECK(running.token == kTokenProcessesHidden);
    CHECK(running.rows == std::vector<std::string>{"av_product|ClamAV|active"});
    // A read that failed outranks the hidden view.
    seen.answers["/usr/bin/pgrep -x clamd"] = Rig::exited("", 3);
    CHECK(linux_products(seen.host()).token == kTokenProbeFailed);

    Rig open;
    open.present = {"/usr/sbin/clamd"};
    const auto a = linux_products(open.host());
    CHECK(a.level == StatusLevel::supported);
    CHECK(a.rows == std::vector<std::string>{"av_product|ClamAV|installed"});
}
