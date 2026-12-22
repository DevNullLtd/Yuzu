/// @file test_live_model.cpp
/// Pure-unit tests for live_model.{hpp,cpp}: the ONE live-read kind table and the
/// plugin-output parsers hoisted out of device_routes.cpp (#2146). The route-level
/// render pins live in test_device_routes.cpp; these pin the pure functions directly.

#include "live_model.hpp"
#include "live_outcome.hpp"
#include "openapi_spec_access.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstdint>
#include <fstream>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

#if defined(__linux__)
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

using namespace yuzu::server;
namespace live = yuzu::server::live;

namespace {

const std::vector<std::string>& all_kinds() {
    static const std::vector<std::string> k = {
        "uptime",      "processes",  "process_tree",  "services",      "users",
        "netconfig",   "arp",        "dns_cache",     "listening",     "connections",
        "capture_sources", "disk",   "hw_disks",      "hw_memory",     "hw_processors",
        "hw_drivers",  "battery",    "thermal",       "smart",         "volumes",
        "adapters",    "wifi"};
    return k;
}

} // namespace

TEST_CASE("live kind table: one table, 22 dashboard kinds", "[live][model]") {
    REQUIRE(all_kinds().size() == 22);
    std::set<std::string> seen_pairs;
    for (const auto& k : all_kinds()) {
        CAPTURE(k);
        const auto lk = live::resolve_dashboard_kind(k);
        REQUIRE(lk);
        CHECK_FALSE(lk->plugin.empty());
        CHECK_FALSE(lk->action.empty());
        CHECK_FALSE(lk->label.empty());
        // Each kind keeps its own audit verb (works-council countability).
        CHECK(lk->audit_action == "device.live." + k);
        // A secondary dispatch is declared as a pair or not at all.
        CHECK(lk->plugin2.empty() == lk->action2.empty());
        // Generic pipe-row kinds declare a prefix and columns together (services declares its columns
        // per OS, through `os_shapes`).
        CHECK(lk->row_prefix.empty() == (lk->columns.empty() && lk->os_shapes.empty()));
        seen_pairs.insert(lk->plugin + "/" + lk->action + "/" + lk->plugin2 + "/" + lk->action2);
    }
    // No two kinds resolve to the same dispatch (process_tree and processes differ by action).
    CHECK(seen_pairs.size() == 22);
}

// #9164: the dashboard result poll admits a stored row when its server-recorded plugin equals the
// kind's plugin and decides the service-token ceiling on the SUPPLIED kind. That is only sound while
// the kinds that share a plugin share the securables they are held to: a plugin whose kinds fell
// under different securables would let a session whose ceiling holds one kind read the other's
// output with a command id it did not dispatch. This pins the property for the table as it stands.
// It says nothing about OTHER actions of the same plugin that are not a kind (the stored row carries
// the plugin, not the action: tracked as a follow-up).
TEST_CASE("live kind table: kinds that share a plugin share the securables they are held to",
          "[live][model][security][ceiling]") {
    std::map<std::string, std::set<std::pair<std::string, std::string>>> by_plugin;
    for (const auto& k : all_kinds()) {
        CAPTURE(k);
        const auto lk = live::resolve_dashboard_kind(k);
        REQUIRE(lk);
        const auto pairs = live::kind_grant_pairs(k);
        REQUIRE_FALSE(pairs.empty());
        // The primary pair is the kind's own plugin's; the secondary belongs to plugin2.
        by_plugin[lk->plugin].insert({std::string(pairs.front().securable),
                                      std::string(pairs.front().operation)});
        if (!lk->plugin2.empty()) {
            REQUIRE(pairs.size() == 2);
            by_plugin[lk->plugin2].insert({std::string(pairs.back().securable),
                                           std::string(pairs.back().operation)});
        }
    }
    for (const auto& [plugin, pairs] : by_plugin) {
        CAPTURE(plugin);
        CHECK(pairs.size() == 1);
    }
}

// CO-2: the 22 `device.live.<kind>` audit verbs, written out as literals. The works-council
// access-audit posture counts each kind separately, so a renamed token must not rename its
// verb silently: this list is compared to the table both as a set and per token.
TEST_CASE("live kind table: the 22 audit verbs are pinned as literals", "[live][model][audit]") {
    const std::vector<std::pair<std::string, std::string>> expected = {
        {"uptime", "device.live.uptime"},
        {"processes", "device.live.processes"},
        {"process_tree", "device.live.process_tree"},
        {"services", "device.live.services"},
        {"users", "device.live.users"},
        {"netconfig", "device.live.netconfig"},
        {"arp", "device.live.arp"},
        {"dns_cache", "device.live.dns_cache"},
        {"listening", "device.live.listening"},
        {"connections", "device.live.connections"},
        {"capture_sources", "device.live.capture_sources"},
        {"disk", "device.live.disk"},
        {"hw_disks", "device.live.hw_disks"},
        {"hw_memory", "device.live.hw_memory"},
        {"hw_processors", "device.live.hw_processors"},
        {"hw_drivers", "device.live.hw_drivers"},
        {"battery", "device.live.battery"},
        {"thermal", "device.live.thermal"},
        {"smart", "device.live.smart"},
        {"volumes", "device.live.volumes"},
        {"adapters", "device.live.adapters"},
        {"wifi", "device.live.wifi"}};
    REQUIRE(expected.size() == 22);
    std::set<std::string> expected_verbs;
    std::set<std::string> table_verbs;
    for (const auto& [token, verb] : expected) {
        CAPTURE(token);
        expected_verbs.insert(verb);
        const auto lk = live::resolve_dashboard_kind(token);
        REQUIRE(lk);
        CHECK(lk->audit_action == verb);
        table_verbs.insert(lk->audit_action);
    }
    CHECK(expected_verbs.size() == 22);
    CHECK(table_verbs == expected_verbs);
}

// QE-4: the table is private and has no enumerator, so this cannot prove the row count. It
// runs through the public resolvers: every pinned token resolves, and a fixed list of made-up
// neighbours of the pinned tokens (a plausible 23rd kind, the DEX perf names, singular/plural
// and case variants) does not. A 23rd row whose token is not in that list is not detected.
TEST_CASE("live kind table: the 22 pinned tokens resolve and listed neighbours do not", "[live][model]") {
    std::size_t resolved = 0;
    for (const auto& k : all_kinds())
        if (live::resolve_dashboard_kind(k))
            ++resolved;
    CHECK(resolved == 22);
    for (const char* k : {"hw_battery", "hw_thermal", "hw_smart", "hw_volumes", "hw_wifi",
                          "hw_adapters", "service", "user", "disks", "process", "connection",
                          "listen", "dns", "capture", "perf", "perf_hourly", "uptime2", "Disk",
                          "WIFI", "hw_"}) {
        CAPTURE(k);
        CHECK_FALSE(live::resolve_dashboard_kind(k));
        CHECK_FALSE(live::resolve_rest_kind(k));
    }
}

TEST_CASE("live kind table: escaped_rows is exactly the ten kinds whose writers escape",
          "[live][model]") {
    // hw_memory and hw_processors (#7040: the hardware cpu and dimm rows), smart and volumes
    // (disk_actions' format_*_row) and thermal (power_health's format_thermal_line) write every
    // free-text field through safe_output_field, which escapes a pipe as `\|`; so does wifi (every
    // free cell of the connected row goes through `sof` on all three legs, wifi_plugin.cpp). The
    // network_config adapters, ip_addresses, arp and dns_cache rows write every text field through
    // yuzu::shared::row_field (#8152), which escapes a pipe the same way. hw_disks and
    // hw_drivers write raw text (a Windows model or driver name is not escaped) and battery has
    // no free text. Any kind on the escape-aware split whose writer does not escape would let a
    // trailing backslash swallow the next separator, so the set is pinned exactly, in both
    // directions.
    std::set<std::string> escaped;
    for (const auto& k : all_kinds()) {
        const auto d = live::resolve_dashboard_kind(k);
        REQUIRE(d);
        if (d->escaped_rows)
            escaped.insert(k);
    }
    // users, listening and connections write raw text (an account, host or alias name is not
    // escaped), so they stay on the plain split.
    CHECK(escaped == std::set<std::string>{"hw_memory", "hw_processors", "thermal", "smart",
                                           "volumes", "wifi", "adapters", "netconfig", "arp",
                                           "dns_cache"});
    // The escape flag is independent of REST eligibility: the kinds that carry it are served
    // and their rows are split on an unescaped pipe by the shared parser.
    for (const char* k : {"hw_memory", "hw_processors", "thermal", "smart", "volumes", "wifi",
                          "adapters", "netconfig", "arp", "dns_cache"})
        CHECK(live::resolve_dashboard_kind(k)->rest_v1);
}

TEST_CASE("live kind table: REST subset is exactly the twenty-two served kinds", "[live][model]") {
    std::set<std::string> rest;
    for (const auto& k : all_kinds())
        if (live::resolve_rest_kind(k))
            rest.insert(k);
    // This exact-set pin is the tripwire for a positional mis-port of a boolean into LiveKind
    // (the hazard #8122 raised for `escaped_rows`): a positional `true` after `columns` would
    // silently bind to `rest_v1` and widen the REST surface to a kind that is not meant to be
    // served, which this check turns into a failure. Do not loosen it to a subset check.
    CHECK(rest == std::set<std::string>{"uptime", "processes", "process_tree", "services", "users",
                                        "netconfig", "arp", "dns_cache", "listening", "connections",
                                        "capture_sources", "disk", "hw_disks", "hw_memory",
                                        "hw_processors", "hw_drivers", "battery", "thermal", "smart",
                                        "volumes", "adapters", "wifi"});
    // All 22 dashboard kinds are served: the REST view is the whole table.
    CHECK(rest.size() == all_kinds().size());
    // The token list the surfaces print is the table's own, in TABLE order (the dashboard's
    // historical order, which is also the order of kAllKindLabels): both published kind enums
    // (OpenAPI, MCP) are written in this order.
    CHECK(live::rest_kind_tokens() ==
          std::vector<std::string>{"uptime", "processes", "process_tree", "services", "users",
                                   "netconfig", "arp", "dns_cache", "listening", "connections",
                                   "capture_sources", "disk", "hw_disks", "hw_memory",
                                   "hw_processors", "hw_drivers", "battery", "thermal", "smart",
                                   "volumes", "adapters", "wifi"});
    CHECK(live::rest_kind_list("|") ==
          "uptime|processes|process_tree|services|users|netconfig|arp|dns_cache|listening|"
          "connections|capture_sources|disk|hw_disks|hw_memory|hw_processors|hw_drivers|battery|"
          "thermal|smart|volumes|adapters|wifi");
    // The REST view is the SAME row as the dashboard view, not a second table.
    for (const char* k : {"uptime", "processes", "hw_disks", "volumes"}) {
        const auto d = live::resolve_dashboard_kind(k);
        const auto r = live::resolve_rest_kind(k);
        REQUIRE(d);
        REQUIRE(r);
        CHECK(d->plugin == r->plugin);
        CHECK(d->action == r->action);
        CHECK(d->audit_action == r->audit_action);
    }
    const auto up = live::resolve_rest_kind("uptime");
    REQUIRE(up);
    CHECK(up->plugin == "os_info");
    CHECK(up->action == "uptime");
    const auto pr = live::resolve_rest_kind("processes");
    REQUIRE(pr);
    CHECK(pr->plugin == "processes");
    CHECK(pr->action == "list_hashed");
}

TEST_CASE("live kind table: unknown or malformed tokens resolve to nothing", "[live][model]") {
    for (const char* k : {"", "UPTIME", "Uptime", "uptime ", " uptime", "process_tree/", "dex_perf",
                          "dex_procperf", "echo", "../uptime", "uptime\n"}) {
        CAPTURE(k);
        CHECK_FALSE(live::resolve_dashboard_kind(k));
        CHECK_FALSE(live::resolve_rest_kind(k));
    }
    // process_tree is served like every other kind, but only as its exact token.
    CHECK(live::resolve_rest_kind("process_tree"));
}

TEST_CASE("live kind table: process_tree carries the secondary connections dispatch",
          "[live][model]") {
    const auto lk = live::resolve_dashboard_kind("process_tree");
    REQUIRE(lk);
    CHECK(lk->plugin == "processes");
    CHECK(lk->action == "list_tree");
    CHECK(lk->plugin2 == "network_diag");
    CHECK(lk->action2 == "connections");
    // Served on REST and MCP, slow class (the tree hashes every image under the plugin's 120 s
    // budget), 2000 nodes on MCP (the output schema's maxItems for the kind is this value).
    CHECK(lk->rest_v1);
    CHECK(lk->slow);
    CHECK(lk->mcp_max_rows == 2000);
    CHECK(lk->audit_action == "device.live.process_tree");
    // It is the ONLY kind with a second command.
    for (const auto& k : all_kinds())
        CHECK((k == "process_tree") == !live::resolve_dashboard_kind(k)->plugin2.empty());
}

TEST_CASE("live process_tree connections plan: only a pid-reporting OS is asked", "[live][model]") {
    // Windows reports the owning pid and macOS the socket walk's pid: the join is sound.
    for (const char* os : {"windows", "darwin"}) {
        CAPTURE(os);
        const auto plan = live::plan_process_tree_connections(os);
        CHECK(plan.dispatch);
        CHECK(plan.skip_reason.empty());
    }
    // Linux writes the socket INODE where the join needs a pid: never asked (owner ruling).
    const auto lin = live::plan_process_tree_connections("linux");
    CHECK_FALSE(lin.dispatch);
    CHECK(lin.skip_reason == "no_pid_attribution");
    CHECK(live::kConnectionsNoPidAttribution == "no_pid_attribution");
    // An OS outside the agent's closed vocabulary is never guessed at, and never refuses the tree.
    for (const char* os : {"", "?", "macos", "Windows", "WINDOWS", "Darwin", "freebsd", " linux", "linux "}) {
        CAPTURE(os);
        const auto plan = live::plan_process_tree_connections(os);
        CHECK_FALSE(plan.dispatch);
        CHECK(plan.skip_reason == "os_unknown");
    }
    CHECK(live::kConnectionsOsUnknown == "os_unknown");
}

TEST_CASE("live helpers: split_lines and pipe_fields", "[live][model]") {
    CHECK(live::split_lines("a\r\n\nb\nc") == std::vector<std::string>{"a", "b", "c"});
    CHECK(live::split_lines("").empty());
    CHECK(live::pipe_fields("a||c|") == std::vector<std::string>{"a", "", "c", ""});
    CHECK(live::pipe_fields("") == std::vector<std::string>{""});
}

TEST_CASE("live parsers: processes and uptime", "[live][model]") {
    const auto p = live::parse_processes("proc|4|System||\nproc|xx|n|h|p\nproc|5\nproc|7|a|b\n");
    REQUIRE(p.size() == 3);
    CHECK(p[0].pid == 4);
    CHECK(p[0].name == "System");
    CHECK(p[1].pid == 0); // unparseable pid keeps the row at 0
    CHECK(p[2].name == "a");
    CHECK(p[2].sha256 == "b");
    const auto u = live::parse_uptime("uptime_display|1d\nuptime_seconds|86400\nuptime_seconds|bad\n");
    REQUIRE(u.display);
    CHECK(*u.display == "1d");
    REQUIRE(u.seconds);
    CHECK(*u.seconds == 86400);
    CHECK_FALSE(live::parse_uptime("garbage").display);
}

TEST_CASE("live parsers: process tree guards uint32 narrowing", "[live][model][security]") {
    const auto nodes = live::parse_process_tree(
        "proc|4|0|System||\nproc|4294967296|4|huge|x|y\nproc|9|4294967296|ppidhuge|\n"
        "proc|zz|0|bad|\nproc|1|2\n");
    // The over-UINT32_MAX pid row and the unparseable-pid row are dropped; the over-range
    // ppid becomes the root sentinel 0 rather than truncating.
    REQUIRE(nodes.size() == 2);
    CHECK(nodes[0].pid == 4);
    CHECK(nodes[1].pid == 9);
    CHECK(nodes[1].ppid == 0);
    const auto conns = live::parse_process_conns(
        "conn|tcp|1.1.1.1|80|2.2.2.2|443|800\nconn|tcp|1|2|3|4|4294967296\nconn|tcp|1|2|3\n");
    REQUIRE(conns.size() == 1);
    CHECK(conns[0].pid == 800);
    CHECK(conns[0].remote_addr == "2.2.2.2");
    CHECK(conns[0].remote_port == 443);
    CHECK(conns[0].local_port == 80);
}

TEST_CASE("live parsers: the tree and connection parsers report a cut, never a silent stop",
          "[live][model][security]") {
    // At exactly kMaxLiveRows rows nothing was cut; one further data row is a cut and the parse stops.
    const auto run_tree = [](std::size_t n, std::vector<std::string>* skipped, std::size_t* dropped) {
        std::string in;
        for (std::size_t i = 0; i < n; ++i)
            in += "proc|" + std::to_string(i + 1) + "|0|n|h|p\n";
        bool capped = false;
        const auto nodes = live::parse_process_tree(in, skipped, dropped, &capped);
        return std::pair{nodes.size(), capped};
    };
    CHECK(run_tree(live::kMaxLiveRows - 1, nullptr, nullptr) ==
          std::pair<std::size_t, bool>{live::kMaxLiveRows - 1, false});
    CHECK(run_tree(live::kMaxLiveRows, nullptr, nullptr) ==
          std::pair<std::size_t, bool>{live::kMaxLiveRows, false});
    CHECK(run_tree(live::kMaxLiveRows + 1, nullptr, nullptr) ==
          std::pair<std::size_t, bool>{live::kMaxLiveRows, true});
    const auto run_conns = [](std::size_t n) {
        std::string in;
        for (std::size_t i = 0; i < n; ++i)
            in += "conn|tcp|1.1.1.1|1|2.2.2.2|2|9\n";
        bool capped = false;
        const auto conns = live::parse_process_conns(in, nullptr, nullptr, &capped);
        return std::pair{conns.size(), capped};
    };
    CHECK(run_conns(live::kMaxLiveRows) == std::pair<std::size_t, bool>{live::kMaxLiveRows, false});
    CHECK(run_conns(live::kMaxLiveRows + 1) == std::pair<std::size_t, bool>{live::kMaxLiveRows, true});
    // A caller that passes no out-parameter keeps the old behaviour (the dashboard).
    CHECK(live::parse_process_tree("proc|1|0|a|\n").size() == 1);

    SECTION("every line that made no row is a kept skipped line") {
        std::vector<std::string> skipped;
        std::size_t dropped = 0;
        bool capped = false;
        const auto nodes = live::parse_process_tree(
            "error|boom\nproc|4|0|System||\nproc|4294967296|4|huge|x|y\nproc|zz|0|bad|\nproc|1|2\n"
            "garbage\n",
            &skipped, &dropped, &capped);
        REQUIRE(nodes.size() == 1);
        CHECK(skipped == std::vector<std::string>{"error|boom", "proc|4294967296|4|huge|x|y",
                                                  "proc|zz|0|bad|", "proc|1|2", "garbage"});
        CHECK(dropped == 0);
        CHECK_FALSE(capped);
        std::vector<std::string> cskipped;
        const auto conns = live::parse_process_conns(
            "listen|tcp|0.0.0.0|22|9\nconn|tcp|1|2|3\nconn|tcp|1|2|3|4|4294967296\nconn|tcp|1|2|3|4|x\n"
            "conn|tcp|1.1.1.1|80|2.2.2.2|443|800\n",
            &cskipped, nullptr, nullptr);
        REQUIRE(conns.size() == 1);
        CHECK(cskipped.size() == 4);
    }
    SECTION("skipped lines past the bound are counted, not kept") {
        std::string in;
        for (std::size_t i = 0; i < live::kMaxLiveRows + 5; ++i)
            in += "note " + std::to_string(i) + "\n";
        in += "proc|1|0|a|\n";
        std::vector<std::string> skipped;
        std::size_t dropped = 0;
        const auto nodes = live::parse_process_tree(in, &skipped, &dropped, nullptr);
        CHECK(nodes.size() == 1);
        CHECK(skipped.size() == live::kMaxLiveRows);
        CHECK(dropped == 5);
        std::string cin;
        for (std::size_t i = 0; i < live::kMaxLiveRows + 3; ++i)
            cin += "note\n";
        std::vector<std::string> cs;
        std::size_t cd = 0;
        (void)live::parse_process_conns(cin, &cs, &cd, nullptr);
        CHECK(cs.size() == live::kMaxLiveRows);
        CHECK(cd == 3);
    }
}

TEST_CASE("live parsers: services shapes follow the device OS, then the sniff", "[live][model]") {
    SECTION("Windows 5-field with a numeric display name stays Windows when the OS is known") {
        const auto s = live::parse_services("svc|wuauserv|123|Stopped|Manual\n", "windows");
        REQUIRE(s.rows.size() == 1);
        CHECK(s.rows[0].display == "123");
        CHECK(s.rows[0].status == "Stopped");
        CHECK(s.running == 0);
    }
    SECTION("macOS 5-field: pid column is not the display name") {
        const auto s = live::parse_services("svc|com.a|1234|running|auto\n", "Darwin");
        REQUIRE(s.rows.size() == 1);
        CHECK(s.rows[0].display.empty());
        CHECK(s.rows[0].status == "running");
        CHECK(s.running == 1);
    }
    SECTION("unknown OS, 4-field: numeric or dash pid column sniffs as macOS") {
        const auto s = live::parse_services("svc|a|12|running\nsvc|b|-|stopped\nsvc|c|running|desc\n", "");
        REQUIRE(s.rows.size() == 3);
        CHECK(s.rows[0].status == "running");
        CHECK(s.rows[1].status == "stopped");
        CHECK(s.rows[2].status == "running");
        CHECK(s.rows[2].display == "desc");
        CHECK(s.running == 2);
    }
    // QE-2: the OS and the pid-column sniff disagree. A known OS wins over the sniff, so the
    // result differs from what the unknown-OS sniff would give for the same row.
    SECTION("known Linux, 4-field row with a numeric column 2: the Linux shape wins over the sniff") {
        // The sniff alone would call `12` a macOS pid (status=running, display empty).
        const auto s = live::parse_services("svc|a|12|running\n", "linux");
        REQUIRE(s.rows.size() == 1);
        CHECK(s.rows[0].name == "a");
        CHECK(s.rows[0].status == "12");      // Linux svc|name|status|description
        CHECK(s.rows[0].display == "running"); // the description column
        CHECK(s.rows[0].startup.empty());
        CHECK(s.running == 0); // "12" does not contain "run"
    }
    SECTION("known macOS, 4-field row: macOS shape even for an OS string in another case") {
        for (const char* os : {"darwin", "macos", "Darwin", "MacOS"}) {
            CAPTURE(os);
            const auto s = live::parse_services("svc|com.a|1234|running\n", os);
            REQUIRE(s.rows.size() == 1);
            CHECK(s.rows[0].name == "com.a");
            CHECK(s.rows[0].status == "running"); // svc|label|pid|status
            CHECK(s.rows[0].display.empty());
            CHECK(s.running == 1);
        }
    }
    SECTION("known macOS, 4-field row whose pid column is a non-numeric word") {
        // The sniff would read `word` as a Linux status; the known OS says macOS.
        const auto s = live::parse_services("svc|com.b|word|stopped\n", "darwin");
        REQUIRE(s.rows.size() == 1);
        CHECK(s.rows[0].status == "stopped");
        CHECK(s.rows[0].display.empty());
        CHECK(s.running == 0);
    }
    SECTION("unknown OS, 5-field row with a numeric column 2 defaults to the Windows shape (UP-5/UP-6)") {
        const auto s = live::parse_services("svc|x|123|Stopped|Manual\n", "");
        REQUIRE(s.rows.size() == 1);
        CHECK(s.rows[0].name == "x");
        CHECK(s.rows[0].display == "123"); // not misread as a macOS pid
        CHECK(s.rows[0].status == "Stopped");
        CHECK(s.rows[0].startup == "Manual");
        CHECK(s.running == 0);
    }
    SECTION("unknown OS, 5-field row with a dash in column 2 also defaults to the Windows shape") {
        const auto s = live::parse_services("svc|x|-|Stopped|Manual\n", "");
        REQUIRE(s.rows.size() == 1);
        CHECK(s.rows[0].name == "x");
        CHECK(s.rows[0].display == "-");
        CHECK(s.rows[0].status == "Stopped");
        CHECK(s.rows[0].startup == "Manual");
        CHECK(s.running == 0);
    }
    SECTION("rows of the wrong arity are skipped; a longer row keeps the leading shape") {
        CHECK(live::parse_services("svc|only\nsvc|a|b\nother|x\n", "").rows.empty());
    }
}

TEST_CASE("live parsers: disk clamps percent and ignores unmeasured volumes",
          "[live][model][security]") {
    const auto d = live::parse_disk("disk|C:|1000|400|60\ndisk|D:|0|0|150\ndisk|E:|500|100|-5\n"
                                    "disk|short\n");
    REQUIRE(d.rows.size() == 3);
    CHECK(d.rows[1].percent_used == 100); // clamped
    CHECK(d.rows[2].percent_used == 0);   // clamped
    CHECK(d.worst_used == 60);            // D: has total 0, so it cannot drive the figure
    CHECK(live::parse_disk("disk|C:|0|0|50\n").worst_used == -1);
}

TEST_CASE("live parsers: capture sources only list what the agent reported", "[live][model]") {
    const auto c = live::parse_capture_sources(
        "config|process_enabled|true\nconfig|process_rows|42\nconfig|tcp_enabled|false\n"
        "config|bogus_enabled|true\nconfig|dns_enabled|true\nconfig|dns_rows|nan\n");
    REQUIRE(c.rows.size() == 3);
    CHECK(c.on == 2);
    CHECK(c.rows[0].name == "process");
    CHECK(c.rows[0].live_rows == 42);
    CHECK(c.rows[1].name == "tcp");
    CHECK(c.rows[1].live_rows == -1);
    CHECK(c.rows[2].name == "dns");
    CHECK(c.rows[2].live_rows == -1); // unparseable count stays unknown
}

TEST_CASE("live parsers: small typed kinds", "[live][model]") {
    const auto users = live::parse_users("user|alice|h|t|s\nuser|bob\nuser\n");
    REQUIRE(users.size() == 2);
    CHECK(users[1].host.empty());
    const auto nets = live::parse_netconfig("ip|eth0|10.0.0.5|24|10.0.0.1\nip|lo|127.0.0.1|8|0.0.0.0\n"
                                            "ip|x|1.1.1.1|bad|-\nip|short\n");
    REQUIRE(nets.size() == 3);
    CHECK(nets[0].gateway == "10.0.0.1");
    CHECK(nets[1].gateway.empty());
    CHECK(nets[2].prefix == 0);
    const auto arp = live::parse_arp("arp|eth0|10.0.0.2|-|static\narp|a|b\n");
    REQUIRE(arp.size() == 1);
    CHECK(arp[0].mac.empty());
    const auto dns = live::parse_dns_cache("cache_entry|a.example|A\ncache_entry|not_available|x\n"
                                           "cache_entry|only\n");
    REQUIRE(dns.size() == 1);
    CHECK(dns[0].name == "a.example");
    const auto lis = live::parse_listening("listen|tcp|0.0.0.0|22|100\nlisten|tcp|::|nan\nlisten|tcp\n");
    REQUIRE(lis.size() == 2);
    CHECK(lis[0].pid == 100);
    CHECK(lis[1].port == 0);
    const auto conn = live::parse_connections("conn|tcp|a|1|b|2|9\nconn|tcp|a|1|b\n");
    REQUIRE(conn.size() == 1);
    CHECK(conn[0].local == "a:1");
    CHECK(conn[0].remote == "b:2");
    CHECK(conn[0].state == "ESTABLISHED");
}

TEST_CASE("live parsers: generic rows pad, trim and preserve foreign lines", "[live][model]") {
    const auto lk = live::resolve_dashboard_kind("hw_disks");
    REQUIRE(lk);
    const auto g = live::parse_generic_rows(
        *lk, "disk|0|Model|931|SSD|NVMe\ndisk|1|short\nwarning|odd line\ndisk|2|a|b|c|d|extra\n");
    REQUIRE(g.rows.size() == 3);
    CHECK(g.rows[0] == std::vector<std::string>{"0", "Model", "931", "SSD", "NVMe"});
    CHECK(g.rows[1] == std::vector<std::string>{"1", "short", "", "", ""}); // padded
    CHECK(g.rows[2].size() == 5);                                           // trimmed
    REQUIRE(g.raw_rows.size() == 1);
    CHECK(g.raw_rows[0] == "warning|odd line");
}

TEST_CASE("live parsers: generic rows and users stop at kMaxLiveRows", "[live][model][security]") {
    const auto lk = live::resolve_dashboard_kind("hw_memory");
    REQUIRE(lk);
    std::string big;
    for (std::size_t i = 0; i < live::kMaxLiveRows + 50; ++i)
        big += "dimm|0|1|DDR4|1\n";
    CHECK(live::parse_generic_rows(*lk, big).rows.size() == live::kMaxLiveRows);
    std::string big_users;
    for (std::size_t i = 0; i < live::kMaxLiveRows + 50; ++i)
        big_users += "user|u\n";
    CHECK(live::parse_users(big_users).size() == live::kMaxLiveRows);
}

// QE-3: every parser that applies kMaxLiveRows, at cap-1, cap and cap+1 input rows. The
// boundary rows catch a `>=` that became `>` (one row too many) or a cap that stopped one
// short. parse_processes and parse_capture_sources are NOT capped by kMaxLiveRows (bounded by
// the ingest size cap instead), so they are not in this table.
TEST_CASE("live parsers: each capped parser holds the kMaxLiveRows boundary", "[live][model][security]") {
    struct Capped {
        const char* name;
        const char* line; // one valid row, newline-terminated
        std::function<std::size_t(const std::string&)> parse;
    };
    const auto hw = live::resolve_dashboard_kind("hw_memory");
    REQUIRE(hw);
    const std::vector<Capped> table = {
        {"services", "svc|n|d|running|auto\n",
         [](const std::string& o) { return live::parse_services(o, "windows").rows.size(); }},
        {"disk", "disk|C:|100|50|50\n",
         [](const std::string& o) { return live::parse_disk(o).rows.size(); }},
        {"connections", "conn|tcp|1.1.1.1|1|2.2.2.2|2|9\n",
         [](const std::string& o) { return live::parse_connections(o).size(); }},
        {"process_conns", "conn|tcp|1.1.1.1|1|2.2.2.2|2|9\n",
         [](const std::string& o) { return live::parse_process_conns(o).size(); }},
        {"process_tree", "proc|4|0|n|h|p\n",
         [](const std::string& o) { return live::parse_process_tree(o).size(); }},
        {"users", "user|u|h|t|s\n",
         [](const std::string& o) { return live::parse_users(o).size(); }},
        {"netconfig", "ip|eth0|10.0.0.5|24|10.0.0.1\n",
         [](const std::string& o) { return live::parse_netconfig(o).size(); }},
        {"arp", "arp|eth0|10.0.0.2|aa:bb|dynamic\n",
         [](const std::string& o) { return live::parse_arp(o).size(); }},
        {"dns_cache", "cache_entry|a.example|A\n",
         [](const std::string& o) { return live::parse_dns_cache(o).size(); }},
        {"listening", "listen|tcp|0.0.0.0|22|100\n",
         [](const std::string& o) { return live::parse_listening(o).size(); }},
        {"generic rows", "dimm|0|1|DDR4|1\n",
         [&hw](const std::string& o) { return live::parse_generic_rows(*hw, o).rows.size(); }},
    };
    for (const auto& c : table) {
        CAPTURE(c.name);
        for (const std::size_t n : {live::kMaxLiveRows - 1, live::kMaxLiveRows, live::kMaxLiveRows + 1}) {
            CAPTURE(n);
            std::string input;
            input.reserve(n * 40);
            for (std::size_t i = 0; i < n; ++i)
                input += c.line;
            CHECK(c.parse(input) == std::min(n, live::kMaxLiveRows));
        }
    }
}

TEST_CASE("parse_generic_rows: escaped_rows kinds split on an unescaped pipe, others stay raw",
          "[live][model][generic]") {
    // #7040: the cpu row writes a literal pipe as `\|`; the escape-aware split keeps it in its
    // cell and unescapes it, so no column shifts.
    const auto cpu = live::resolve_dashboard_kind("hw_processors");
    REQUIRE(cpu);
    const auto g = live::parse_generic_rows(*cpu, "cpu|0|Intel\\|X|4|8|3000\n");
    REQUIRE(g.rows.size() == 1);
    REQUIRE(g.rows[0].size() == 5);
    CHECK(g.rows[0][0] == "0");
    CHECK(g.rows[0][1] == "Intel|X");
    CHECK(g.rows[0][4] == "3000");
    // hw_memory is the other escaped kind: a pipe in the DIMM slot stays in its cell.
    const auto mem = live::resolve_dashboard_kind("hw_memory");
    REQUIRE(mem);
    const auto m = live::parse_generic_rows(*mem, "dimm|Bank\\|0|8192|DDR4|3200\n");
    REQUIRE(m.rows.size() == 1);
    REQUIRE(m.rows[0].size() == 4);
    CHECK(m.rows[0][0] == "Bank|0");
    CHECK(m.rows[0][1] == "8192");
    CHECK(m.rows[0][3] == "3200");
    // hw_disks keeps the raw split: a field ending in a backslash must NOT swallow the separator.
    const auto disk = live::resolve_dashboard_kind("hw_disks");
    REQUIRE(disk);
    const auto d = live::parse_generic_rows(*disk, "disk|0|Mod\\|120|SSD|NVMe\n");
    REQUIRE(d.rows.size() == 1);
    CHECK(d.rows[0][1] == "Mod\\");
    CHECK(d.rows[0][2] == "120");
}

// A pipe in a field the plugin escaped must stay inside its cell for the three kinds whose writer
// is safe_output_field. Before these kinds declared escaped_rows the raw split shifted every cell
// after the pipe and dropped the tail with no note.
TEST_CASE("parse_generic_rows: smart, volumes and thermal keep an escaped pipe inside its cell",
          "[live][model][generic]") {
    const auto smart = live::resolve_dashboard_kind("smart");
    REQUIRE(smart);
    // A model name with a pipe: eight columns, the tail (health, pct_used, detail) not shifted.
    const auto s = live::parse_generic_rows(
        *smart, "smart|disk0|Vendor\\|Model X|nvme|ssd|ok|5|100|-\n");
    REQUIRE(s.rows.size() == 1);
    REQUIRE(s.rows[0].size() == 8);
    CHECK(s.rows[0][0] == "disk0");
    CHECK(s.rows[0][1] == "Vendor|Model X");
    CHECK(s.rows[0][4] == "ok");
    CHECK(s.rows[0][5] == "5");
    CHECK(s.rows[0][7] == "-");
    // The detail column is last and carries two escaped pipes: no extra cell is created.
    const auto s2 = live::parse_generic_rows(
        *smart, "smart|disk1|M|sata|hdd|unknown|-|-|a\\|b\\|c\n");
    REQUIRE(s2.rows.size() == 1);
    CHECK(s2.rows[0][7] == "a|b|c");

    const auto vol = live::resolve_dashboard_kind("volumes");
    REQUIRE(vol);
    const auto v = live::parse_generic_rows(
        *vol, "volume|Back\\|up|/Volumes/Back\\|up,/mnt/x|disk2s1|apfs|1000204886016|-\n");
    REQUIRE(v.rows.size() == 1);
    REQUIRE(v.rows[0].size() == 6);
    CHECK(v.rows[0][0] == "Back|up");
    CHECK(v.rows[0][1] == "/Volumes/Back|up,/mnt/x");
    CHECK(v.rows[0][2] == "disk2s1");
    CHECK(v.rows[0][4] == "1000204886016");
    CHECK(v.rows[0][5] == "-");

    const auto th = live::resolve_dashboard_kind("thermal");
    REQUIRE(th);
    const auto t = live::parse_generic_rows(*th, "thermal|ok|zone\\|0|45.5\n");
    REQUIRE(t.rows.size() == 1);
    REQUIRE(t.rows[0].size() == 3);
    CHECK(t.rows[0][1] == "zone|0");
    CHECK(t.rows[0][2] == "45.5");

    // Extra UNESCAPED pipes (a writer that did not escape, or a forged row) are trimmed to the
    // declared width exactly as before, never an out-of-range access.
    const auto extra = live::parse_generic_rows(*th, "thermal|ok|z|1.0|x|y|z\n");
    REQUIRE(extra.rows.size() == 1);
    CHECK(extra.rows[0].size() == 3);
}

// A line of nothing but pipes under a kind's prefix: the split stops at the declared columns, so the
// work and the memory are bounded by the column count and not by the line (it used to build one
// string per pipe, ~28 bytes each, for every such line of a multi-MiB answer).
TEST_CASE("parse_generic_rows: a pipe-only line builds no more cells than the declared columns",
          "[live][model][generic][security]") {
    const std::string mib_of_pipes(1024 * 1024, '|');
    for (const char* k : {"hw_disks", "hw_memory", "smart", "volumes", "thermal", "battery"}) {
        CAPTURE(k);
        const auto kind = live::resolve_dashboard_kind(k);
        REQUIRE(kind);
        const auto g = live::parse_generic_rows(*kind, kind->row_prefix + mib_of_pipes + "\n");
        REQUIRE(g.rows.size() == 1);
        CHECK(g.rows[0].size() == kind->columns.size());
        // No spare capacity: the vector was reserved for the prefix plus the columns and no more.
        CHECK(g.rows[0].capacity() <= kind->columns.size() + 1);
        for (const auto& cell : g.rows[0])
            CHECK(cell.empty());
        CHECK(g.raw_rows.empty());
    }
    // The kept cells are unchanged by the bound: a row longer than the columns keeps the first ones.
    const auto th = live::resolve_dashboard_kind("thermal");
    const auto g = live::parse_generic_rows(*th, "thermal|ok|zone|1.5|x|y|z|w\n");
    REQUIRE(g.rows.size() == 1);
    CHECK(g.rows[0] == std::vector<std::string>{"ok", "zone", "1.5"});
    // pipe_fields: a bound stops the split, unbounded keeps every field.
    CHECK(live::pipe_fields("a|b|c|d", 2) == std::vector<std::string>{"a", "b"});
    CHECK(live::pipe_fields("a|b|c|d", 4) == std::vector<std::string>{"a", "b", "c", "d"});
    CHECK(live::pipe_fields("a|b", 5) == std::vector<std::string>{"a", "b"});
    CHECK(live::pipe_fields("a|b|c|d") == std::vector<std::string>{"a", "b", "c", "d"});
    CHECK(live::pipe_fields("").size() == 1);
    // parse_disk reads five fields and stops there.
    const auto d = live::parse_disk("disk|/|10|5|50|" + mib_of_pipes + "\n");
    REQUIRE(d.rows.size() == 1);
    CHECK(d.rows[0].percent_used == 50);
}

// What parse_generic_rows ACTUALLY does with its two bounds (the code applies two checks, not
// one shared cap): a raw (foreign-prefix) line is kept only while rows + raw_rows is below
// kMaxLiveRows, and a data row is kept until rows alone reaches kMaxLiveRows, then parsing
// stops. So the combined total can reach 2 x kMaxLiveRows. This records the current
// behaviour (the comments in live_model.{hpp,cpp} state the same); it is not a design claim.
TEST_CASE("live parsers: generic rows bound rows and raw rows by two separate checks",
          "[live][model][security]") {
    const auto lk = live::resolve_dashboard_kind("hw_memory");
    REQUIRE(lk);
    constexpr std::size_t kCap = live::kMaxLiveRows;
    const auto repeat = [](const char* line, std::size_t n) {
        std::string s;
        for (std::size_t i = 0; i < n; ++i)
            s += line;
        return s;
    };
    SECTION("raw lines alone stop at the cap") {
        for (const std::size_t n : {kCap - 1, kCap, kCap + 1}) {
            CAPTURE(n);
            const auto g = live::parse_generic_rows(*lk, repeat("warning|x\n", n));
            CHECK(g.rows.empty());
            CHECK(g.raw_rows.size() == std::min(n, kCap));
        }
    }
    SECTION("a full raw set does not stop the data rows: the total reaches 2 x cap") {
        const auto g = live::parse_generic_rows(
            *lk, repeat("warning|x\n", kCap + 10) + repeat("dimm|0|1|DDR4|1\n", kCap + 10));
        CHECK(g.raw_rows.size() == kCap);
        CHECK(g.rows.size() == kCap);
        CHECK(g.rows.size() + g.raw_rows.size() == 2 * kCap);
    }
    SECTION("data rows first leave no room for raw lines once rows reach the cap") {
        const auto g = live::parse_generic_rows(
            *lk, repeat("dimm|0|1|DDR4|1\n", kCap) + repeat("warning|x\n", 10));
        CHECK(g.rows.size() == kCap);
        CHECK(g.raw_rows.empty()); // parsing stopped at the cap, the trailing raw lines were not read
    }
    SECTION("raw lines are admitted only while the combined count is below the cap") {
        const auto g = live::parse_generic_rows(
            *lk, repeat("dimm|0|1|DDR4|1\n", kCap - 5) + repeat("warning|x\n", 20));
        CHECK(g.rows.size() == kCap - 5);
        CHECK(g.raw_rows.size() == 5); // (kCap - 5) + 5 == kCap, the 6th raw line is dropped
    }
}

// ── Per-kind JSON-surface fields (the kind table's empty / status-row / cap decisions) ───────

TEST_CASE("live kind table: status_rows exist only on generic kinds, and every generic kind's tests are in range",
          "[live][model][notes]") {
    for (const auto& k : all_kinds()) {
        const auto d = live::resolve_dashboard_kind(k);
        REQUIRE(d);
        CAPTURE(k);
        if (d->columns.empty() && d->os_shapes.empty()) {
            CHECK(d->status_rows.empty());
            continue;
        }
        // A kind with per-OS shapes names its status rows against the narrowest of its shapes.
        std::size_t width = d->columns.size();
        for (const auto& shape : d->os_shapes)
            width = width == 0 ? shape.columns.size() : std::min(width, shape.columns.size());
        for (const auto& conj : d->status_rows) {
            CHECK_FALSE(conj.empty());
            for (const auto& t : conj)
                CHECK(t.column < width);
        }
    }
    // The kinds that name status rows are exactly these (a new generic kind states its own).
    std::set<std::string> with;
    for (const auto& k : all_kinds())
        if (!live::resolve_dashboard_kind(k)->status_rows.empty())
            with.insert(k);
    CHECK(with == std::set<std::string>{"services", "hw_disks", "hw_memory", "hw_processors",
                                        "hw_drivers", "battery", "thermal", "smart", "volumes",
                                        "adapters", "wifi"});
}

TEST_CASE("live kind table: empty_is_normal and the MCP row caps are the recorded per-kind decisions",
          "[live][model][notes]") {
    std::set<std::string> normal;
    for (const auto& k : all_kinds())
        if (live::resolve_dashboard_kind(k)->empty_is_normal)
            normal.insert(k);
    CHECK(normal == std::set<std::string>{"users", "netconfig", "arp", "dns_cache", "listening",
                                          "connections", "hw_drivers", "battery", "thermal", "smart",
                                          "volumes", "wifi"});
    const std::map<std::string, std::size_t> caps{
        {"processes", 1000}, {"hw_drivers", 1000}, {"disk", 16},     {"hw_disks", 256},
        {"hw_memory", 256},  {"hw_processors", 256}, {"battery", 64}, {"thermal", 256},
        {"smart", 128},      {"volumes", 256},     {"adapters", 256}, {"wifi", 16},
        {"users", 256},      {"netconfig", 1000},  {"arp", 1000},     {"dns_cache", 1000},
        {"listening", 1000}, {"connections", 1000},   {"services", 1000},  {"capture_sources", 64},
        {"process_tree", 2000}};
    for (const auto& [k, cap] : caps) {
        CAPTURE(k);
        CHECK(live::resolve_dashboard_kind(k)->mcp_max_rows == cap);
    }
}

TEST_CASE("live kind table: no_output_is_normal is exactly the five kinds whose legs write nothing when empty",
          "[live][model][notes]") {
    // Evidence is the producing plugin source: users (users_plugin.cpp do_logged_on writes one row per
    // session and nothing else), listening and connections (network_diag_plugin.cpp writes neither a
    // status nor an `error|` line on any path) and netconfig and arp (an empty table writes nothing;
    // a failed read declares itself through `error|` or a typed status). Every other kind's leg always
    // writes at least one line. The set is pinned in both directions: a kind joining it re-opens the
    // "a silently failed read reads as 200 count 0" residual for that kind.
    std::set<std::string> no_output;
    for (const auto& k : all_kinds()) {
        const auto d = live::resolve_dashboard_kind(k);
        REQUIRE(d);
        CAPTURE(k);
        if (d->no_output_is_normal) {
            no_output.insert(k);
            // The flag only relaxes the no-line test: it is meaningless without empty_is_normal.
            CHECK(d->empty_is_normal);
        }
    }
    CHECK(no_output == std::set<std::string>{"users", "netconfig", "arp", "listening", "connections"});
}

TEST_CASE("live kind table: each newly served kind declares its recorded row, grant class and retry class",
          "[live][model][notes]") {
    struct Row {
        const char* kind;
        const char* plugin;
        const char* action;
        const char* prefix;
        std::vector<std::string> columns;
        bool slow;
    };
    const std::vector<Row> rows = {
        {"users", "users", "logged_on", "user", {"user", "host_or_domain", "logon_type", "session"}, false},
        {"netconfig", "network_config", "ip_addresses", "ip", {"adapter", "address", "prefix_len", "gateway"}, false},
        {"arp", "network_config", "arp", "arp", {"iface", "ip", "mac", "type"}, false},
        {"dns_cache", "network_config", "dns_cache", "cache_entry", {"name", "record_type"}, true},
        {"listening", "network_diag", "listening", "listen", {"proto", "address", "port", "pid_or_inode"}, false},
        {"connections", "network_diag", "connections", "conn",
         {"proto", "local_address", "local_port", "remote_address", "remote_port", "pid_or_inode"}, false},
        {"adapters", "network_config", "adapters", "adapter", {"name", "mac", "speed_mbps", "status"}, false},
        {"wifi", "wifi", "connected", "connected",
         {"ssid", "signal", "security", "bssid", "interface_or_channel"}, true}};
    for (const auto& r : rows) {
        CAPTURE(r.kind);
        const auto lk = live::resolve_rest_kind(r.kind);
        REQUIRE(lk);
        CHECK(lk->plugin == r.plugin);
        CHECK(lk->action == r.action);
        CHECK(lk->row_prefix == r.prefix);
        CHECK(lk->columns == r.columns);
        CHECK(lk->slow == r.slow);
        CHECK(lk->plugin2.empty());
        CHECK(lk->audit_action == std::string("device.live.") + r.kind);
    }
}

TEST_CASE("wifi: the No wireless interface sentinel is a status row of the wifi kind",
          "[live][model]") {
    const auto lk = live::resolve_rest_kind("wifi");
    REQUIRE(lk);
    // The plugin's rows carry the channel and noise cells beyond the five declared columns.
    const auto g = live::parse_generic_rows(
        *lk, "connected|none|No wireless interface|0|none|none|-|-\n"
             "connected|none|Not connected|0|none|none|-|-\n"
             "connected|home|80|WPA2-PSK|AA:BB:CC:0D:0E:0F|Intel AX200|36|-\n");
    REQUIRE(g.rows.size() == 3);
    CHECK(live::is_status_row(*lk, g.rows[0]));
    CHECK(live::is_status_row(*lk, g.rows[1]));
    CHECK_FALSE(live::is_status_row(*lk, g.rows[2]));
}

TEST_CASE("wifi: a seven-cell connected row is served as its first five cells", "[live][model]") {
    const auto lk = live::resolve_rest_kind("wifi");
    REQUIRE(lk);
    const auto g = live::parse_generic_rows(
        *lk, "connected|home|80|WPA2-PSK|AA:BB:CC:0D:0E:0F|Intel AX200|36|-92\n");
    REQUIRE(g.rows.size() == 1);
    CHECK(g.rows[0] == std::vector<std::string>{"home", "80", "WPA2-PSK", "AA:BB:CC:0D:0E:0F",
                                                "Intel AX200"});
}

TEST_CASE("is_status_row: a conjunction needs every test, a negated test means differs, a missing column is empty",
          "[live][model][notes]") {
    live::LiveKind k;
    k.status_rows = {{{0, "a", true}, {1, "b", true}}, {{2, "x", false}}};
    CHECK(live::is_status_row(k, {"a", "b", "c"}));
    CHECK_FALSE(live::is_status_row(k, {"a", "z", "x"}));   // first needs both, second needs != x
    CHECK(live::is_status_row(k, {"q", "q", "y"}));          // second entry: column 2 differs from x
    CHECK(live::is_status_row(k, {"q", "q"}));               // a missing column reads as "", which differs from x
    CHECK_FALSE(live::is_status_row(k, {"q", "q", "x"}));
    live::LiveKind none;
    CHECK_FALSE(live::is_status_row(none, {"a"}));
}

TEST_CASE("live parsers: the cap-hit signal is set only when a further row existed", "[live][model][cap]") {
    const auto lk = live::resolve_dashboard_kind("battery");
    REQUIRE(lk);
    const auto rows = [](std::size_t n) {
        std::string s;
        for (std::size_t i = 0; i < n; ++i)
            s += "battery|1|ok|1|-1|-1|-1\n";
        return s;
    };
    CHECK_FALSE(live::parse_generic_rows(*lk, rows(live::kMaxLiveRows - 1)).rows_capped);
    CHECK_FALSE(live::parse_generic_rows(*lk, rows(live::kMaxLiveRows)).rows_capped);
    const auto over = live::parse_generic_rows(*lk, rows(live::kMaxLiveRows + 1));
    CHECK(over.rows_capped);
    CHECK(over.rows.size() == live::kMaxLiveRows);

    std::string disks;
    for (std::size_t i = 0; i < live::kMaxLiveRows; ++i)
        disks += "disk|/|10|5|50\n";
    CHECK_FALSE(live::parse_disk(disks).rows_capped);
    CHECK(live::parse_disk(disks + "disk|/|10|5|50\n").rows_capped);
    // A short (unparsed) row past the bound is not a further row.
    CHECK_FALSE(live::parse_disk(disks + "disk|/|10\n").rows_capped);
}

TEST_CASE("live parsers: skipped lines are reported in order and bounded", "[live][model][notes]") {
    std::vector<std::string> skipped;
    (void)live::parse_processes("a\nproc|1|x\nproc|2\nb\n", &skipped);
    CHECK(skipped == std::vector<std::string>{"a", "proc|2", "b"});
    skipped.clear();
    (void)live::parse_uptime("uptime_display|1d\nuptime_seconds|zz\nother|1\nplain\n", &skipped);
    CHECK(skipped == std::vector<std::string>{"uptime_seconds|zz", "other|1", "plain"});
    skipped.clear();
    std::string many;
    for (std::size_t i = 0; i < live::kMaxLiveRows + 10; ++i)
        many += "z\n";
    (void)live::parse_processes(many, &skipped);
    CHECK(skipped.size() == live::kMaxLiveRows);
    // No sink: the parsers behave as before.
    CHECK(live::parse_processes("proc|1|x\n").size() == 1);
}

// C1-CODEX-02 / K5: a skipped (non-data) line past the kMaxLiveRows keep bound is COUNTED, not
// silently lost, so the note total a renderer reports is the true total.
TEST_CASE("live parsers: skipped lines dropped at the bound are counted, for every bespoke parser and the generic path",
          "[live][model][notes]") {
    constexpr std::size_t kCap = live::kMaxLiveRows;
    constexpr std::size_t kExtra = 7;
    const auto repeat = [](const char* line, std::size_t n) {
        std::string s;
        for (std::size_t i = 0; i < n; ++i)
            s += line;
        return s;
    };
    SECTION("processes") {
        std::vector<std::string> skipped;
        std::size_t dropped = 0;
        const auto rows = live::parse_processes(repeat("z\n", kCap + kExtra) + "proc|1|x\n", &skipped, &dropped);
        CHECK(rows.size() == 1);
        CHECK(skipped.size() == kCap);
        CHECK(dropped == kExtra);
    }
    SECTION("uptime") {
        std::vector<std::string> skipped;
        std::size_t dropped = 0;
        const auto u = live::parse_uptime(repeat("plain\n", kCap + kExtra) + "uptime_display|1d\n", &skipped, &dropped);
        CHECK(u.display == "1d");
        CHECK(skipped.size() == kCap);
        CHECK(dropped == kExtra);
    }
    SECTION("disk") {
        std::vector<std::string> skipped;
        std::size_t dropped = 0;
        const auto d = live::parse_disk(repeat("z\n", kCap + kExtra) + "disk|/|10|5|50\n", &skipped, &dropped);
        CHECK(d.rows.size() == 1);
        CHECK(skipped.size() == kCap);
        CHECK(dropped == kExtra);
    }
    SECTION("one line past the bound drops exactly one, and it is counted") {
        std::vector<std::string> skipped;
        std::size_t dropped = 0;
        const auto rows = live::parse_processes(repeat("z\n", kCap + 1) + "proc|1|x\n", &skipped, &dropped);
        CHECK(rows.size() == 1);
        CHECK(skipped.size() == kCap);
        CHECK(dropped == 1);
        std::vector<std::string> u_skipped;
        std::size_t u_dropped = 0;
        (void)live::parse_uptime(repeat("plain\n", kCap + 1) + "uptime_display|1d\n", &u_skipped, &u_dropped);
        CHECK(u_skipped.size() == kCap);
        CHECK(u_dropped == 1);
        std::vector<std::string> d_skipped;
        std::size_t d_dropped = 0;
        (void)live::parse_disk(repeat("z\n", kCap + 1) + "disk|/|10|5|50\n", &d_skipped, &d_dropped);
        CHECK(d_skipped.size() == kCap);
        CHECK(d_dropped == 1);
    }
    SECTION("exactly the bound drops nothing, and no sink counts nothing") {
        std::vector<std::string> skipped;
        std::size_t dropped = 0;
        (void)live::parse_processes(repeat("z\n", kCap), &skipped, &dropped);
        CHECK(dropped == 0);
        std::size_t untouched = 0;
        (void)live::parse_processes(repeat("z\n", kCap + kExtra), nullptr, &untouched);
        CHECK(untouched == 0); // a caller that keeps nothing counts nothing
    }
    SECTION("generic raw lines") {
        const auto lk = live::resolve_dashboard_kind("battery");
        REQUIRE(lk);
        const auto g = live::parse_generic_rows(*lk, repeat("junk\n", kCap + kExtra) + "battery|1|ok|50|-1|-1|-1\n");
        CHECK(g.rows.size() == 1);
        CHECK(g.raw_rows.size() == kCap);
        CHECK(g.raw_rows_capped);
        CHECK(g.raw_rows_dropped == kExtra);
        const auto none = live::parse_generic_rows(*lk, repeat("junk\n", kCap));
        CHECK_FALSE(none.raw_rows_capped);
        CHECK(none.raw_rows_dropped == 0);
    }
}

// ── The published REST contract is pinned to the kind table ──────────────────────────────────
//
// The OpenAPI document is a hand-kept literal, so its `kind` enums and the sentence that names the
// kinds where no data row is normal are checked against the table in both directions: serving
// another kind, or flipping `empty_is_normal`, fails here until the document follows.

namespace {

// Names in "a, b, c and d" (the prose list the published descriptions use), in order.
std::vector<std::string> split_name_list(std::string text) {
    std::vector<std::string> out;
    std::size_t pos = 0;
    while (pos < text.size()) {
        const auto comma = text.find(", ", pos);
        const auto and_ = text.find(" and ", pos);
        const auto cut = std::min(comma, and_);
        if (cut == std::string::npos) {
            out.push_back(text.substr(pos));
            break;
        }
        out.push_back(text.substr(pos, cut - pos));
        pos = cut + (cut == comma ? 2 : 5);
    }
    return out;
}

std::vector<std::string> empty_is_normal_tokens_in_table_order() {
    std::vector<std::string> out;
    for (const auto& k : live::rest_kind_tokens())
        if (live::resolve_rest_kind(k)->empty_is_normal)
            out.push_back(k);
    return out;
}

std::vector<std::string> enum_of(const nlohmann::json& schema) {
    std::vector<std::string> out;
    for (const auto& v : schema.at("enum"))
        out.push_back(v.get<std::string>());
    return out;
}

} // namespace

TEST_CASE("live kind table: the OpenAPI kind enums and the empty-answer sentence follow the table",
          "[live][model][openapi]") {
    const auto spec = nlohmann::json::parse(openapi_spec_json());
    const auto& post = spec.at("paths").at("/dex/devices/{id}/live").at("post");
    // The `kind` query parameter.
    std::vector<std::string> param_enum;
    for (const auto& prm : post.at("parameters"))
        if (prm.at("name") == "kind") {
            CHECK(prm.at("in") == "query");
            CHECK(prm.at("required") == true);
            param_enum = enum_of(prm.at("schema"));
        }
    CHECK(param_enum == live::rest_kind_tokens());
    // The `kind` of the response object.
    const auto& result = spec.at("components").at("schemas").at("DexLiveResult");
    CHECK(enum_of(result.at("properties").at("kind")) == live::rest_kind_tokens());
    // result_status: the closed vocabulary, in severity order, and always present.
    std::vector<std::string> statuses;
    for (const auto s : live::kAllLiveResultStatuses)
        statuses.emplace_back(live::to_token(s));
    CHECK(enum_of(result.at("properties").at("result_status")) == statuses);
    CHECK(result.at("required") == nlohmann::json::array({"kind", "result_status"}));
    // The "empty rows mean the read failed" wording names every status that says so (all but
    // undeclared and ok), in the order of the vocabulary: permission_denied included.
    std::string failed_statuses;
    for (std::size_t i = 2; i < statuses.size(); ++i)
        failed_statuses += (i == 2 ? "" : (i + 1 == statuses.size() ? " or " : ", ")) + statuses[i];
    CHECK(result.at("properties").at("result_status").at("description").get<std::string>().find(
              failed_statuses + " with empty rows means the read failed") != std::string::npos);
    CHECK(post.at("description").get<std::string>().find("a " + failed_statuses +
                                                         " answer with empty rows is a read that failed") !=
          std::string::npos);
    // The operation says which kinds answer 200 with no data row: exactly the table's set.
    const std::string description = post.at("description").get<std::string>();
    const std::string lead = "For ";
    const std::string tail = " an answer with no data row is a 200 with count 0";
    const auto end = description.find(tail);
    REQUIRE(end != std::string::npos);
    const auto start = description.rfind(lead, end);
    REQUIRE(start != std::string::npos);
    CHECK(split_name_list(description.substr(start + lead.size(), end - start - lead.size())) ==
          empty_is_normal_tokens_in_table_order());
    // The same sentence names the kinds where no line at all is also a normal answer: exactly the
    // table's `no_output_is_normal` set, in table order.
    {
        const std::string no_output_lead = "that is still a 200 with count 0 for ";
        const std::string no_output_tail = " (their plugins write nothing";
        const auto e2 = description.find(no_output_tail);
        REQUIRE(e2 != std::string::npos);
        const auto s2 = description.rfind(no_output_lead, e2);
        REQUIRE(s2 != std::string::npos);
        std::vector<std::string> expected;
        for (const auto& k : live::rest_kind_tokens())
            if (live::resolve_rest_kind(k)->no_output_is_normal)
                expected.push_back(k);
        CHECK(split_name_list(description.substr(s2 + no_output_lead.size(),
                                                 e2 - s2 - no_output_lead.size())) == expected);
    }
    // The 400 text the route answers lists the same kinds.
    CHECK(live::rest_kind_list("|") ==
          "uptime|processes|process_tree|services|users|netconfig|arp|dns_cache|listening|"
          "connections|capture_sources|disk|hw_disks|hw_memory|hw_processors|hw_drivers|battery|thermal|smart|"
          "volumes|adapters|wifi");
    // The shapes only services and capture_sources carry: the OS of a services answer and the
    // sources of a capture_sources answer, both in the response schema.
    CHECK(enum_of(result.at("properties").at("os")) == std::vector<std::string>{"windows", "linux", "darwin"});
    const auto& src = result.at("properties").at("sources");
    CHECK(src.at("type") == "array");
    CHECK(src.at("items").at("required") == nlohmann::json::array({"name", "enabled", "rows"}));
    CHECK(enum_of(src.at("items").at("properties").at("enabled")) ==
          std::vector<std::string>{"true", "false", "errored"});
    // The description names both kinds with their grant and the unreadable-OS refusal.
    const auto& desc = post.at("description").get<std::string>();
    CHECK(desc.find("Infrastructure:Read for adapters, services, netconfig, arp, dns_cache, listening, "
                    "connections, capture_sources and wifi") != std::string::npos);
    CHECK(desc.find("last_exit_status is launchctl's last exit code and pid - means not running") !=
          std::string::npos);
    const auto& r503 = post.at("responses").at("503").at("description").get<std::string>();
    CHECK(r503.find("the operating system read that it needs before it sends anything failed") !=
          std::string::npos);
    CHECK(r503.find("failure audit row reason=os_lookup_failed") != std::string::npos);
    CHECK(r503.find("the device is not connected (no_agents_reached, failure audit row "
                    "reason=os_offline)") != std::string::npos);
    // The permanent cause is its own status with no retry hint, and the ceiling is stated.
    CHECK(post.at("responses").at("422").at("description").get<std::string>().find(
              "(reason os_unsupported)") != std::string::npos);
    CHECK(desc.find("A service-scoped token is also held to the ITServiceOwner role on every pair the "
                    "kind dispatches, whatever its minter holds: users is outside that role") !=
          std::string::npos);
    CHECK(desc.find("the partial audit row names os_cause=os_offline, os_lookup_failed or os_unsupported") !=
          std::string::npos);
}

TEST_CASE("kAllKindLabels: unknown is the last entry and every other entry is a table token",
          "[live][model][outcome]") {
    // Mirrors the static_assert in live_outcome.hpp (kind_label stops one short of the last entry).
    CHECK(live::kAllKindLabels.back() == "unknown");
    CHECK(live::kAllKindLabels.size() == all_kinds().size() + 1);
    for (std::size_t i = 0; i + 1 < live::kAllKindLabels.size(); ++i)
        CHECK(live::kAllKindLabels[i] != "unknown");
}

// ── C2 (services and capture_sources): per-OS shapes, the absorb rule and the capture-source parser ─────

TEST_CASE("live kind table: services carries per-OS shapes and no columns of its own; capture_sources is bespoke",
          "[live][model][services]") {
    const auto sv = live::resolve_rest_kind("services");
    REQUIRE(sv);
    CHECK(sv->plugin == "services");
    CHECK(sv->action == "list");
    CHECK(sv->audit_action == "device.live.services");
    CHECK(sv->row_prefix == "svc");
    CHECK(sv->columns.empty()); // the columns come from the device OS, never a default
    CHECK(sv->plugin2.empty());
    CHECK(sv->slow);
    CHECK_FALSE(sv->empty_is_normal);
    CHECK_FALSE(sv->no_output_is_normal);
    CHECK_FALSE(sv->escaped_rows); // the agent writes the display name and the description raw
    CHECK(sv->mcp_max_rows == 1000);
    REQUIRE(sv->os_shapes.size() == 3);
    const auto shape = [&](const char* os) -> const live::LiveOsShape& {
        for (const auto& s : sv->os_shapes)
            if (s.os == os)
                return s;
        FAIL("no shape for " << os);
        return sv->os_shapes.front();
    };
    CHECK(shape("windows").columns == std::vector<std::string>{"name", "display_name", "status", "startup"});
    CHECK(shape("linux").columns == std::vector<std::string>{"name", "status", "description"});
    CHECK(shape("darwin").columns ==
          std::vector<std::string>{"label", "pid", "last_exit_status", "startup"});
    // No shape claims a run state: the macOS columns name the launchctl facts as they are.
    for (const auto& s : sv->os_shapes)
        for (const auto& c : s.columns)
            CHECK(c != "state");
    // The absorb rule of each shape leaves room for its anchored tail.
    for (const auto& s : sv->os_shapes) {
        CAPTURE(s.os);
        REQUIRE(s.absorb_column != live::kNoAbsorb);
        CHECK(s.absorb_column + 1 + s.absorb_tail <= s.columns.size());
    }
    CHECK(shape("windows").absorb_column == 1);
    CHECK(shape("windows").absorb_tail == 2);
    CHECK(shape("linux").absorb_column == 2);
    CHECK(shape("linux").absorb_tail == 0);
    CHECK(shape("darwin").absorb_column == 0);
    CHECK(shape("darwin").absorb_tail == 3);
    // The macOS agent's own row-cap sentinel is a status row on every shape.
    REQUIRE(sv->status_rows.size() == 1);
    CHECK(sv->status_rows[0].size() == 1);
    CHECK(sv->status_rows[0][0].column == 0);
    CHECK(sv->status_rows[0][0].value == "__truncated__");
    // No other kind has per-OS shapes, and only `users` has an absorb rule of its own (CPP-1).
    for (const auto& k : all_kinds()) {
        const auto d = live::resolve_dashboard_kind(k);
        REQUIRE(d);
        CAPTURE(k);
        CHECK(d->os_shapes.empty() == (std::string_view(k) != "services"));
        CHECK((d->absorb_column == live::kNoAbsorb) == (std::string_view(k) != "users"));
    }
    const auto users = live::resolve_rest_kind("users");
    REQUIRE(users);
    CHECK(users->absorb_column == 1); // host_or_domain
    CHECK(users->absorb_tail == 2);   // logon_type, session
    CHECK(users->absorb_column + 1 + users->absorb_tail <= users->columns.size());

    const auto cs = live::resolve_rest_kind("capture_sources");
    REQUIRE(cs);
    CHECK(cs->plugin == "echo");
    CHECK(cs->action == "status");
    CHECK(cs->audit_action == "device.live.capture_sources");
    CHECK(cs->columns.empty());
    CHECK(cs->os_shapes.empty());
    CHECK_FALSE(cs->slow);
    CHECK_FALSE(cs->empty_is_normal);
    CHECK(cs->mcp_max_rows == 64);
}

TEST_CASE("resolve_kind_for_os: a shape per OS, never a guess, and a kind without shapes is unchanged",
          "[live][model][services]") {
    const auto sv = live::resolve_rest_kind("services");
    REQUIRE(sv);
    for (const char* os : {"windows", "linux", "darwin"}) {
        CAPTURE(os);
        CHECK(live::is_live_os(os));
        const auto r = live::resolve_kind_for_os(*sv, os);
        REQUIRE(r);
        CHECK_FALSE(r->columns.empty());
        CHECK(r->absorb_column != live::kNoAbsorb);
        CHECK(r->plugin == "services");
    }
    // The vocabulary is the agent's compile-time one: nothing else, in any case or spelling.
    for (const char* os : {"", "?", "Windows", "LINUX", "macos", "Darwin", "freebsd", "windows ", " linux"}) {
        CAPTURE(os);
        CHECK_FALSE(live::is_live_os(os));
        CHECK_FALSE(live::resolve_kind_for_os(*sv, os));
    }
    // A kind with no shapes is returned as it is, whatever the OS text is.
    const auto up = live::resolve_rest_kind("hw_memory");
    REQUIRE(up);
    for (const char* os : {"", "linux", "anything"}) {
        const auto r = live::resolve_kind_for_os(*up, os);
        REQUIRE(r);
        CHECK(r->columns == up->columns);
        CHECK(r->absorb_column == live::kNoAbsorb);
    }
}

namespace {
// The cells of every data row `parse_generic_rows` builds for `os`, one vector per row.
std::vector<std::vector<std::string>> services_rows(const char* os, const std::string& output,
                                                      std::vector<std::string>* raw = nullptr) {
    const auto sv = live::resolve_rest_kind("services");
    REQUIRE(sv);
    const auto resolved = live::resolve_kind_for_os(*sv, os);
    REQUIRE(resolved);
    const auto g = live::parse_generic_rows(*resolved, output);
    if (raw)
        *raw = g.raw_rows;
    return g.rows;
}
using Rows = std::vector<std::vector<std::string>>;
} // namespace

TEST_CASE("services rows: Windows display names with pipes stay in their column (absorb from both ends)",
          "[live][model][services][absorb]") {
    // svc|name|display_name|status|startup. The agent writes the display name raw.
    CHECK(services_rows("windows", "svc|wuauserv|Windows Update|running|automatic\n") ==
          Rows{{"wuauserv", "Windows Update", "running", "automatic"}});
    // A pipe, several pipes and a leading or trailing pipe in the display name: status and startup
    // are read from the END of the row, so they never shift.
    CHECK(services_rows("windows",
                        "svc|Fabrikam|Fab|rikam Sync | Service|running|automatic\n"
                        "svc|X1|a||b|stopped|manual\n"
                        "svc|X2||lead|stopped|disabled\n"
                        "svc|X3|trail||stopped|manual\n"
                        "svc|X4|a|b|c|d|e|f|start_pending|boot\n") ==
          Rows{{"Fabrikam", "Fab|rikam Sync | Service", "running", "automatic"},
               {"X1", "a||b", "stopped", "manual"},
               {"X2", "|lead", "stopped", "disabled"},
               {"X3", "trail|", "stopped", "manual"},
               {"X4", "a|b|c|d|e|f", "start_pending", "boot"}});
    // A short row is padded, not absorbed (a row at exactly the width is untouched).
    CHECK(services_rows("windows", "svc|n|d\nsvc|n|d|running|auto\n") ==
          Rows{{"n", "d", "", ""}, {"n", "d", "running", "auto"}});
}

TEST_CASE("services rows: Linux descriptions with pipes stay in the description",
          "[live][model][services][absorb]") {
    // svc|name|status|description. The description is the last cell and takes every surplus cell.
    CHECK(services_rows("linux", "svc|sshd.service|running|OpenSSH server daemon\n") ==
          Rows{{"sshd.service", "running", "OpenSSH server daemon"}});
    CHECK(services_rows("linux",
                        "svc|odd.service|exited|a | b | c\n"
                        "svc|x.service|failed|\n"
                        "svc|y.service|running|a||b\n"
                        "svc|z.service|dead|||\n") ==
          Rows{{"odd.service", "exited", "a | b | c"},
               {"x.service", "failed", ""},
               {"y.service", "running", "a||b"},
               {"z.service", "dead", "||"}});
    // A Linux description with a pipe makes a FIVE-field row, which is NOT the Windows shape here:
    // the device OS decides the shape, and the row keeps its three Linux columns.
    const auto rows = services_rows("linux", "svc|a.service|running|one|two\n");
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].size() == 3);
    CHECK(rows[0][2] == "one|two");
}

TEST_CASE("services rows: macOS exposes pid and last_exit_status and never a state",
          "[live][model][services][absorb]") {
    // svc|label|pid|last_exit_status|startup
    CHECK(services_rows("darwin",
                        "svc|com.apple.Finder|421|0|automatic\n"
                        "svc|com.apple.mdworker|-|-9|disabled\n"
                        "svc|com.vendor.job|-|0|unknown\n") ==
          Rows{{"com.apple.Finder", "421", "0", "automatic"},
               {"com.apple.mdworker", "-", "-9", "disabled"},
               {"com.vendor.job", "-", "0", "unknown"}});
    // An older agent wrote four fields (no startup): padded, startup reads empty.
    CHECK(services_rows("darwin", "svc|com.old|12|0\n") == Rows{{"com.old", "12", "0", ""}});
    // A malformed row with surplus cells: the label (the one cell that is text) absorbs them, so the
    // three cells after it keep their columns.
    CHECK(services_rows("darwin", "svc|com|evil|12|0|automatic\n") ==
          Rows{{"com|evil", "12", "0", "automatic"}});
    // The cap sentinel the agent writes is a row in the table of cells; the kind's status-row test
    // (not the parser) turns it into a note.
    const auto sv = live::resolve_rest_kind("services");
    const auto rows = services_rows("darwin", "svc|__truncated__|-|512|-\n");
    REQUIRE(rows.size() == 1);
    CHECK(live::is_status_row(*sv, rows[0]));
    CHECK_FALSE(live::is_status_row(*sv, {"com.apple.Finder", "421", "0", "automatic"}));
}

TEST_CASE("absorb: the rule applies only to a kind that declares it, only to a longer row, and never to an escaped kind",
          "[live][model][services][absorb]") {
    // A kind with no absorb rule trims a surplus cell, as ever.
    const auto netconfig = live::resolve_rest_kind("netconfig");
    REQUIRE(netconfig);
    const auto g = live::parse_generic_rows(*netconfig, "ip|d|a|b|c|e|f\n");
    REQUIRE(g.rows.size() == 1);
    CHECK(g.rows[0] == std::vector<std::string>{"d", "a", "b", "c"});
    // A kind that is escape-aware never absorbs: its pipes are escaped, so a surplus cell is a defect.
    live::LiveKind esc = *live::resolve_rest_kind("services");
    esc.columns = {"name", "status", "description"};
    esc.absorb_column = 2;
    esc.absorb_tail = 0;
    esc.escaped_rows = true;
    const auto e = live::parse_generic_rows(esc, "svc|a|b|c|d\n");
    REQUIRE(e.rows.size() == 1);
    CHECK(e.rows[0] == std::vector<std::string>{"a", "b", "c"});
    // An inconsistent rule (head plus tail wider than the columns) is ignored, never an out-of-range read.
    live::LiveKind bad = *live::resolve_rest_kind("services");
    bad.columns = {"a", "b"};
    bad.absorb_column = 1;
    bad.absorb_tail = 3;
    const auto b = live::parse_generic_rows(bad, "svc|1|2|3|4|5\n");
    REQUIRE(b.rows.size() == 1);
    CHECK(b.rows[0].size() == 2);
    // A line made of pipes is bounded by its own length and builds exactly the declared cells.
    const std::string pipes(5000, '|');
    const auto lin = live::resolve_kind_for_os(*live::resolve_rest_kind("services"), "linux");
    REQUIRE(lin);
    const auto p = live::parse_generic_rows(*lin, "svc" + pipes + "\n");
    REQUIRE(p.rows.size() == 1);
    CHECK(p.rows[0].size() == 3);
    CHECK(p.rows[0][2].size() == 4997); // every pipe after the first two cells is description text
}

TEST_CASE("parse_capture_status: the agent's own tri-state per source, in the agent's order, with the qualifying lines as notes",
          "[live][model][capture]") {
    const std::string out =
        "storage_state|ok\n"
        "db_health|ok|0\n"
        "record_count|12\n"
        "config|schema_version|7\n"
        "config|warehouse_tables_ok|true\n"
        "config|process_enabled|true\n"
        "config|process_paused_at|0\n"
        "config|process_rows|120\n"
        "config|process_oldest_ts|1700000000\n"
        "config|dns_enabled|errored\n"
        "config|dns_rows|7\n"
        "config|usage_enabled|false\n"
        "config|arp_enabled|true\n"
        "config|netqual_boot_rows|4\n"
        "config|network_capture_method|etw\n";
    const auto st = live::parse_capture_status(out);
    REQUIRE(st.sources.size() == 4);
    CHECK(st.sources[0].name == "process");
    CHECK(st.sources[0].enabled == "true");
    CHECK(st.sources[0].rows == 120);
    // `errored` is reported as it is: the dashboard card shows it as off, the API does not.
    CHECK(st.sources[1].name == "dns");
    CHECK(st.sources[1].enabled == "errored");
    CHECK(st.sources[1].rows == 7);
    CHECK(st.sources[2].name == "usage");
    CHECK(st.sources[2].enabled == "false");
    CHECK(st.sources[2].rows == -1); // no `_rows` line: unknown, not zero
    CHECK(st.sources[3].name == "arp");
    CHECK(st.notes.empty()); // a healthy store qualifies nothing
    CHECK_FALSE(st.capped);
}

TEST_CASE("parse_capture_status: a value outside the tri-state, a repeated key, an odd name, a bad count and an unhealthy store are notes",
          "[live][model][capture]") {
    const std::string out =
        "config|tcp_enabled|maybe\n"            // not a tri-state value: no source, a note
        "config|process_enabled|true\n"
        "config|process_enabled|false\n"        // a repeat: the first wins, a note
        "config|Bad Name_enabled|true\n"        // not a plausible source name: a note
        "config|arp_enabled|true\n"
        "config|arp_rows|abc\n"                 // not a number: rows unknown, a note
        "config|dns_enabled|false\n"
        "config|dns_rows|-5\n"                  // negative: rows unknown, a note
        "storage_state|degraded\n"
        "db_health|quarantined|1700000001\n"
        "config|warehouse_tables_ok|false\n";
    const auto st = live::parse_capture_status(out);
    REQUIRE(st.sources.size() == 3);
    CHECK(st.sources[0].name == "process");
    CHECK(st.sources[0].enabled == "true");
    CHECK(st.sources[1].name == "arp");
    CHECK(st.sources[1].rows == -1);
    CHECK(st.sources[2].name == "dns");
    CHECK(st.sources[2].rows == -1);
    const std::vector<std::string> expect{
        "config|tcp_enabled|maybe",
        "config|process_enabled|false",
        "config|Bad Name_enabled|true",
        "storage_state|degraded",
        "db_health|quarantined|1700000001",
        "config|warehouse_tables_ok|false",
        "config|arp_rows: not a number; rows unknown",
        "config|dns_rows: not a number; rows unknown"};
    CHECK(st.notes == expect);
    // Nothing at all (or only lines of other kinds) yields no source: the caller reads that as an
    // agent that did not answer the question.
    CHECK(live::parse_capture_status("").sources.empty());
    CHECK(live::parse_capture_status("record_count|1\nconfig|x|y\n").sources.empty());
}

TEST_CASE("parse_capture_status: the source list is bounded by the parser cap",
          "[live][model][capture][cap]") {
    std::string out;
    for (std::size_t i = 0; i < live::kMaxLiveRows + 3; ++i)
        out += "config|s" + std::to_string(i) + "_enabled|true\n";
    const auto st = live::parse_capture_status(out);
    CHECK(st.sources.size() == live::kMaxLiveRows);
    CHECK(st.capped);
}

// ── users absorb, the adapters unknown-speed sentinel, tree parser bounds ──

TEST_CASE("users rows: a pipe in ut_host or ut_user never moves a cell into logon_type or session",
          "[live][model][users][absorb]") {
    const auto users = live::resolve_rest_kind("users");
    REQUIRE(users);
    const auto rows = [&](const std::string& out) {
        const auto g = live::parse_generic_rows(*users, out);
        std::vector<std::vector<std::string>> r(g.rows.begin(), g.rows.end());
        return r;
    };
    using Rows = std::vector<std::vector<std::string>>;
    // The CPP-1 wire example: a host written as `x|console|1` (raw utmp text) used to give
    // logon_type `console` and session `1` to a remote pts session.
    CHECK(rows("user|alice|x|console|1|remote|pts/0\n") ==
          Rows{{"alice", "x|console|1", "remote", "pts/0"}});
    // Hostile pipes in the host: one, several, leading, trailing, adjacent.
    CHECK(rows("user|a|h|1|remote|pts/1\n"
               "user|b||h|remote|pts/2\n"
               "user|c|h||remote|pts/3\n"
               "user|d|h||||remote|pts/4\n") ==
          Rows{{"a", "h|1", "remote", "pts/1"},
               {"b", "|h", "remote", "pts/2"},
               {"c", "h|", "remote", "pts/3"},
               {"d", "h|||", "remote", "pts/4"}});
    // A pipe in ut_user shifts the user/host split only: the two anchored cells stay put.
    const auto u = rows("user|al|ice|host|console|tty1\n");
    REQUIRE(u.size() == 1);
    CHECK(u[0][2] == "console");
    CHECK(u[0][3] == "tty1");
    // The shapes of all three OS legs (Linux `local` or a host, macOS `local` or a paren host,
    // Windows a domain or `local`) are four cells and are untouched, and a short row is padded.
    CHECK(rows("user|root|local|console|tty1\nuser|bob|10.0.0.5|remote|pts/0\n"
               "user|carol|CORP|console|2\nuser|dan\n") ==
          Rows{{"root", "local", "console", "tty1"},
               {"bob", "10.0.0.5", "remote", "pts/0"},
               {"carol", "CORP", "console", "2"},
               {"dan", "", "", ""}});
}

TEST_CASE("adapters rows: the Windows all-ones speed sentinel reads 0, any other speed is kept",
          "[live][model][adapters]") {
    // UINT64_MAX / 10^6 with integer division: what the Windows agent writes for an adapter with no link.
    static_assert(UINT64_MAX / 1'000'000ULL == 18446744073709ULL);
    CHECK(live::kUnknownLinkSpeedMbps == "18446744073709");
    const auto adapters = live::resolve_rest_kind("adapters");
    REQUIRE(adapters);
    CHECK(adapters->unknown_speed_column == 2);
    const auto g = live::parse_generic_rows(
        *adapters,
        "adapter|Ethernet|AA:BB:CC:DD:EE:FF|1000|up|ethernet\n"
        "adapter|Wi-Fi 2|-|18446744073709|down|ethernet\n"
        "adapter|Odd|-|18446744073710|down|other\n"
        "adapter|Odd2|-|184467440737090|down|other\n"
        "adapter|tun0|-|0|unknown|tunnel\n"
        "adapter|18446744073709|18446744073709|5|up|other\n");
    REQUIRE(g.rows.size() == 6);
    CHECK(g.rows[0][2] == "1000");
    CHECK(g.rows[1][2] == "0");              // the sentinel
    CHECK(g.rows[2][2] == "18446744073710"); // one above: the device's own number
    CHECK(g.rows[3][2] == "184467440737090");
    CHECK(g.rows[4][2] == "0");
    CHECK(g.rows[5][0] == "18446744073709"); // other columns are never mapped
    CHECK(g.rows[5][1] == "18446744073709");
    // No other kind maps a speed.
    for (const auto& k : all_kinds()) {
        const auto d = live::resolve_dashboard_kind(k);
        REQUIRE(d);
        CAPTURE(k);
        CHECK((d->unknown_speed_column == live::kNoAbsorb) == (std::string_view(k) != "adapters"));
    }
}

TEST_CASE("network_config rows: an escaped pipe stays in its cell (#8152)", "[live][model][generic]") {
    // adapters: a name with a pipe keeps the MAC, speed and status columns, and the sixth field the
    // agent writes (the adapter kind) is cut by the four declared columns.
    const auto adapters = live::resolve_rest_kind("adapters");
    REQUIRE(adapters);
    const auto g = live::parse_generic_rows(
        *adapters, "adapter|Eth\\|1|AA:BB:CC:DD:EE:FF|1000|up|ethernet\n");
    REQUIRE(g.rows.size() == 1);
    REQUIRE(g.rows[0].size() == 4);
    CHECK(g.rows[0][0] == "Eth|1");
    CHECK(g.rows[0][1] == "AA:BB:CC:DD:EE:FF");
    CHECK(g.rows[0][2] == "1000");
    CHECK(g.rows[0][3] == "up");
    // the typed parsers behind the dashboard decode the same way
    const auto nets = live::parse_netconfig("ip|Eth\\|1|10.0.0.5|24|10.0.0.1\n");
    REQUIRE(nets.size() == 1);
    CHECK(nets[0].adapter == "Eth|1");
    CHECK(nets[0].prefix == 24);
    CHECK(nets[0].gateway == "10.0.0.1");
    const auto arp = live::parse_arp("arp|Eth\\|1|10.0.0.2|aa:bb|dynamic\n");
    REQUIRE(arp.size() == 1);
    CHECK(arp[0].iface == "Eth|1");
    CHECK(arp[0].mac == "aa:bb");
    const auto dns = live::parse_dns_cache("cache_entry|a\\|b.example|A|0|\n");
    REQUIRE(dns.size() == 1);
    CHECK(dns[0].name == "a|b.example");
    CHECK(dns[0].record_type == "A");
}

TEST_CASE("process tree parsers: a line of pipes builds at most the cells they read",
          "[live][model][tree][security]") {
    const std::string pipes(1u << 20, '|');
    // A pipe-only line has no pid: it is a skipped line, not a node or a connection.
    std::vector<std::string> skipped;
    std::size_t dropped = 0;
    CHECK(live::parse_process_tree("proc" + pipes + "\n", &skipped, &dropped).empty());
    CHECK(skipped.size() == 1);
    skipped.clear();
    CHECK(live::parse_process_conns("conn" + pipes + "\n", &skipped, &dropped).empty());
    CHECK(skipped.size() == 1);
    // A valid row followed by a flood of pipes keeps fields 0 to 5 exactly (the path ends at the next
    // pipe, as before the bound), and a valid connection likewise.
    const auto nodes = live::parse_process_tree("proc|5|1|name|hash|/p/x" + pipes + "\n");
    REQUIRE(nodes.size() == 1);
    CHECK(nodes[0].pid == 5);
    CHECK(nodes[0].ppid == 1);
    CHECK(nodes[0].name == "name");
    CHECK(nodes[0].sha256 == "hash");
    CHECK(nodes[0].path == "/p/x");
    const auto conns = live::parse_process_conns("conn|tcp|1.1.1.1|80|2.2.2.2|443|77" + pipes + "\n");
    REQUIRE(conns.size() == 1);
    CHECK(conns[0].pid == 77);
    CHECK(conns[0].remote_addr == "2.2.2.2");
    CHECK(conns[0].remote_port == 443);
    // A four-cell proc row and a seven-cell conn row are the minimum, unchanged.
    CHECK(live::parse_process_tree("proc|1|0|n\n").size() == 1);
    CHECK(live::parse_process_conns("conn|tcp|a|1|b|2|9\n").size() == 1);
    CHECK(live::parse_process_conns("conn|tcp|a|1|b|2\n").empty());
}

#if defined(__linux__) && !defined(__SANITIZE_ADDRESS__) && !defined(__SANITIZE_THREAD__) && \
    !defined(__SANITIZE_UNDEFINED__)
#if defined(__has_feature)
#if !__has_feature(address_sanitizer) && !__has_feature(thread_sanitizer)
#define YUZU_LIVE_MODEL_RLIMIT_TEST 1
#endif
#else
#define YUZU_LIVE_MODEL_RLIMIT_TEST 1
#endif
#endif
#ifdef YUZU_LIVE_MODEL_RLIMIT_TEST
// The allocation bound itself: the pipe-only line is parsed in a child whose address space may grow by
// only 160 MiB. Parsing one 16 MiB line into every cell (unbounded pipe_fields) needs 16 M strings of
// 32 bytes, about 512 MiB, which the limit refuses; the bounded parse needs a few copies of the line.
TEST_CASE("process tree parsers: a 16 MiB pipe-only line parses inside a bounded address space",
          "[live][model][tree][security][rlimit]") {
    const std::string pipes(16u << 20, '|');
    const std::string tree_in = "proc" + pipes + "\n";
    const std::string conn_in = "conn" + pipes + "\n";
    std::ifstream statm("/proc/self/statm");
    unsigned long pages = 0;
    statm >> pages;
    const auto here = static_cast<rlim_t>(pages) * static_cast<rlim_t>(::sysconf(_SC_PAGESIZE));
    // Only the SOFT limit is lowered, and never above the hard limit the process already has: raising
    // the hard limit is refused to an unprivileged process, and a hard limit already below the
    // headroom this test needs cannot exercise the bound at all, so the test skips rather than fails.
    rlimit current{};
    REQUIRE(::getrlimit(RLIMIT_AS, &current) == 0);
    const rlim_t wanted = here + (160ull << 20);
    if (current.rlim_max != RLIM_INFINITY && current.rlim_max < wanted)
        SKIP("the address-space hard limit is below the headroom this test needs");
    const rlimit lim{std::min(wanted, current.rlim_max), current.rlim_max};
    const pid_t child = ::fork();
    REQUIRE(child >= 0);
    if (child == 0) {
        if (::setrlimit(RLIMIT_AS, &lim) != 0)
            ::_exit(3);
        try {
            const auto n = live::parse_process_tree(tree_in);
            const auto c = live::parse_process_conns(conn_in);
            ::_exit(n.empty() && c.empty() ? 0 : 1);
        } catch (...) {
            ::_exit(2); // std::bad_alloc: the parse was not bounded
        }
    }
    int status = 0;
    REQUIRE(::waitpid(child, &status, 0) == child);
    CHECK(WIFEXITED(status));
    CHECK(WEXITSTATUS(status) == 0);
}
#endif

TEST_CASE("capture status parser: a flood of unique source names is capped, and the cap is reported",
          "[live][model][capture][security]") {
    std::string out;
    for (std::size_t i = 0; i < live::kMaxLiveRows + 50; ++i)
        out += "config|s" + std::to_string(i) + "_enabled|true\nconfig|s" + std::to_string(i) + "_rows|7\n";
    // Bad `_rows` values for a flood of names add notes only up to the same bound.
    for (std::size_t i = 0; i < live::kMaxLiveRows + 50; ++i)
        out += "config|x" + std::to_string(i) + "_rows|nan\n";
    const auto st = live::parse_capture_status(out);
    CHECK(st.capped);
    CHECK(st.sources.size() == live::kMaxLiveRows);
    CHECK(st.sources[0].name == "s0");
    CHECK(st.sources[0].rows == 7);
    CHECK(st.notes.size() <= live::kMaxLiveRows);
    // A repeated key is still a note and the first line still wins.
    const auto rep = live::parse_capture_status("config|a_enabled|true\nconfig|a_enabled|false\n");
    REQUIRE(rep.sources.size() == 1);
    CHECK(rep.sources[0].enabled == "true");
    CHECK(rep.notes.size() == 1);
    CHECK_FALSE(rep.capped);
}

// A qualifying note line past the parser's own bound is COUNTED and cuts the answer (ADR-1005 C2
// "Bounds"), as a skipped line does for every other kind: it never just vanishes.
TEST_CASE("capture status parser: qualifying note lines past the bound are counted and cut the answer",
          "[live][model][capture][cap]") {
    constexpr std::size_t kCap = live::kMaxLiveRows;
    const auto build = [](std::size_t n) {
        std::string s = "config|dns_enabled|true\n";
        for (std::size_t i = 0; i < n; ++i)
            s += "storage_state|degraded\n";
        return s;
    };
    const auto over = live::parse_capture_status(build(kCap + 5));
    CHECK(over.capped);
    CHECK(over.notes.size() == kCap);
    CHECK(over.notes_dropped == 5);
    CHECK(over.sources.size() == 1);
    // One line past the bound is the smallest cut.
    const auto one = live::parse_capture_status(build(kCap + 1));
    CHECK(one.capped);
    CHECK(one.notes_dropped == 1);
    // Exactly the bound is not a cut.
    const auto at = live::parse_capture_status(build(kCap));
    CHECK_FALSE(at.capped);
    CHECK(at.notes.size() == kCap);
    CHECK(at.notes_dropped == 0);
    // The not-a-number `_rows` notes appended after the loop count the same way.
    std::string rows = build(kCap);
    rows += "config|dns_rows|nan\n";
    const auto late = live::parse_capture_status(rows);
    CHECK(late.capped);
    CHECK(late.notes_dropped == 1);
}

// The DEX group guide is the discovery projection an agentic worker reads before the operation
// schema: it must name every served kind and the right audit-verb count, or the three kinds added
// after it was written look unavailable (C2 adversarial review, C2/K1).
TEST_CASE("live kind table: the DEX group guide names every served kind and the audit-verb count",
          "[live][model][openapi]") {
    // The default document is lean: the group guides ride only in the with-guides projection.
    const auto spec = nlohmann::json::parse(yuzu::server::openapi_spec_with_guides_json());
    const nlohmann::json* dex = nullptr;
    for (const auto& t : spec.at("tags"))
        if (t.at("name") == "DEX")
            dex = &t;
    REQUIRE(dex != nullptr);
    const auto& guide = dex->at("x-yuzu-guide");
    std::string live_text;
    for (const auto& g : guide.at("good_to_know"))
        if (g.at("label") == "Live read")
            live_text = g.at("text").get<std::string>();
    REQUIRE_FALSE(live_text.empty());
    const auto& kinds = live::rest_kind_tokens();
    for (const auto& k : kinds) {
        INFO(k);
        CHECK(live_text.find(k) != std::string::npos);
    }
    const std::string whole = guide.dump();
    CHECK(whole.find("one verb for each of the twenty-two served kinds") != std::string::npos);
    CHECK(kinds.size() == 22);
    CHECK(whole.find("nineteen") == std::string::npos);
}

// ── the per-kind grant pairs (the service-token ceiling reads them) ───────────────────────────────

TEST_CASE("kind_grant_pairs: every kind of the table names its pair, a Read on its securable; process_tree names two",
          "[live][model][ceiling]") {
    for (const auto& token : live::dashboard_kind_tokens()) {
        INFO(token);
        const auto pairs = live::kind_grant_pairs(token);
        REQUIRE_FALSE(pairs.empty()); // a kind added without a pair would never reach the ceiling
        for (const auto& p : pairs)
            CHECK(p.operation == "Read");
        CHECK(pairs.size() == (token == "process_tree" ? 2u : 1u));
    }
    const auto tree = live::kind_grant_pairs("process_tree");
    REQUIRE(tree.size() == 2);
    CHECK(tree[0] == live::LiveGrantPair{"Inventory", "Read"});         // the tree's own command
    CHECK(tree[1] == live::LiveGrantPair{"Infrastructure", "Read"});   // network_diag/connections
    CHECK(live::kind_grant_pairs("users") ==
          std::vector<live::LiveGrantPair>{{"UserManagement", "Read"}});
    // A token that is not a kind has no pair: a caller refuses it, never admits it.
    CHECK(live::kind_grant_pairs("").empty());
    CHECK(live::kind_grant_pairs("not_a_kind").empty());
    CHECK(live::kind_grant_pairs("USERS").empty()); // exact match, as the kind resolvers
}
