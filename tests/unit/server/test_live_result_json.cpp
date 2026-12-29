/// @file test_live_result_json.cpp
/// live_result_json.{hpp,cpp}: the ONE `data` JSON builder shared by the REST live route and the
/// MCP tool. Pins the wire shape (key order included, because the REST body is byte-compared by
/// clients), the row cap and `truncated` flag, the short row forms, the per-kind `empty` rule, the
/// bounded `notes`, and the refusal of a kind that has no renderer.

#include "live_model.hpp"
#include "live_result_json.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <array>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace live = yuzu::server::live;
using json = nlohmann::json;

TEST_CASE("live_result_json: uptime renders display and seconds in wire order", "[live][json]") {
    const auto r = live::live_result_json("uptime", "uptime_display|3d 4h\nuptime_seconds|273600\n");
    REQUIRE(r);
    CHECK(r->body == R"({"kind":"uptime","result_status":"undeclared","uptime_display":"3d 4h","uptime_seconds":273600,"notes":[]})");
    CHECK_FALSE(r->truncated);
    CHECK(r->count == 0);
}

TEST_CASE("live_result_json: uptime with only one field, and with empty output", "[live][json]") {
    const auto only_seconds = live::live_result_json("uptime", "uptime_seconds|42\n");
    REQUIRE(only_seconds);
    CHECK(only_seconds->body == R"({"kind":"uptime","result_status":"undeclared","uptime_seconds":42,"notes":[]})");

    const auto empty = live::live_result_json("uptime", "");
    REQUIRE(empty);
    CHECK(empty->body == R"({"kind":"uptime","result_status":"undeclared","notes":[]})");
    CHECK(empty->empty);
}

TEST_CASE("live_result_json: processes renders the full and the short row forms", "[live][json]") {
    const std::string out =
        "proc|100|sshd|aabbcc|/usr/sbin/sshd\n"
        "proc|200|bash|ddeeff\n"
        "proc|300|init\n";
    const auto r = live::live_result_json("processes", out);
    REQUIRE(r);
    CHECK(r->count == 3);
    CHECK_FALSE(r->truncated);
    const auto j = json::parse(r->body);
    CHECK(j["kind"] == "processes");
    REQUIRE(j["processes"].size() == 3);
    CHECK(j["processes"][0] == json{{"pid", 100}, {"name", "sshd"}, {"sha256", "aabbcc"}, {"path", "/usr/sbin/sshd"}});
    CHECK(j["processes"][1] == json{{"pid", 200}, {"name", "bash"}, {"sha256", "ddeeff"}, {"path", ""}});
    CHECK(j["processes"][2] == json{{"pid", 300}, {"name", "init"}, {"sha256", ""}, {"path", ""}});
    // Row key order is part of the wire shape.
    CHECK(r->body.find(R"({"kind":"processes","result_status":"undeclared","processes":[{"pid":100,"name":"sshd","sha256":"aabbcc","path":"/usr/sbin/sshd"})") == 0);
}

TEST_CASE("live_result_json: empty processes output renders an empty list and is flagged empty", "[live][json]") {
    const auto r = live::live_result_json("processes", "");
    REQUIRE(r);
    CHECK(r->body == R"({"kind":"processes","result_status":"undeclared","processes":[],"notes":[],"count":0})");
    CHECK(r->count == 0);
    CHECK_FALSE(r->truncated);
    // Both surfaces answer an empty result as outcome device_error, never a 200 success.
    CHECK(r->empty);
}

TEST_CASE("live_result_json: the empty flag is set only when nothing usable was rendered", "[live][json]") {
    SECTION("processes") {
        CHECK(live::live_result_json("processes", "")->empty);
        CHECK(live::live_result_json("processes", "garbage\nnot a row\n")->empty); // lines the parser skips
        CHECK_FALSE(live::live_result_json("processes", "proc|1|init\n")->empty);
    }
    SECTION("uptime") {
        CHECK(live::live_result_json("uptime", "")->empty);
        CHECK(live::live_result_json("uptime", "unrelated|1\n")->empty);
        CHECK(live::live_result_json("uptime", "uptime_seconds|notanumber\n")->empty); // unparseable value
        CHECK_FALSE(live::live_result_json("uptime", "uptime_seconds|42\n")->empty);
        CHECK_FALSE(live::live_result_json("uptime", "uptime_display|3d\n")->empty);
        CHECK_FALSE(live::live_result_json("uptime", "uptime_display|3d\nuptime_seconds|1\n")->empty);
    }
    SECTION("a row cap that cuts rows never makes a non-empty result empty") {
        const auto r = live::live_result_json("processes", "proc|1|a\nproc|2|b\n", 1);
        REQUIRE(r);
        CHECK(r->truncated);
        CHECK_FALSE(r->empty);
    }
    SECTION("the detail text is the ruled one") {
        CHECK(live::kLiveNoUsableDataDetail == "the device returned no usable live data");
    }
}

TEST_CASE("live_result_json: CRLF device output renders without a carriage return anywhere", "[live][json]") {
    const auto r = live::live_result_json("processes", "proc|1|a|h|/p1\r\nproc|2|b|h|/p2\r\n");
    REQUIRE(r);
    CHECK(r->count == 2);
    CHECK(r->body.find('\r') == std::string::npos);
    CHECK(r->body.find("\\r") == std::string::npos);
    const auto j = json::parse(r->body);
    CHECK(j["processes"][0]["path"] == "/p1");
    CHECK(j["processes"][1]["path"] == "/p2");
}

TEST_CASE("live_result_json: row cap cuts the rows and sets truncated", "[live][json]") {
    std::string out;
    for (int i = 1; i <= 25; ++i)
        out += "proc|" + std::to_string(i) + "|p" + std::to_string(i) + "\n";

    SECTION("no cap (REST) keeps every row") {
        const auto r = live::live_result_json("processes", out, 0);
        REQUIRE(r);
        CHECK(r->count == 25);
        CHECK_FALSE(r->truncated);
    }
    SECTION("a cap below the row count truncates to the first rows") {
        const auto r = live::live_result_json("processes", out, 10);
        REQUIRE(r);
        CHECK(r->count == 10);
        CHECK(r->truncated);
        const auto j = json::parse(r->body);
        REQUIRE(j["processes"].size() == 10);
        CHECK(j["processes"][0]["pid"] == 1);
        CHECK(j["processes"][9]["pid"] == 10);
    }
    SECTION("a cap equal to the row count is not truncation") {
        const auto r = live::live_result_json("processes", out, 25);
        REQUIRE(r);
        CHECK(r->count == 25);
        CHECK_FALSE(r->truncated);
    }
    SECTION("a cap above the row count is not truncation") {
        const auto r = live::live_result_json("processes", out, 1000);
        REQUIRE(r);
        CHECK(r->count == 25);
        CHECK_FALSE(r->truncated);
    }
}

TEST_CASE("live_result_json: a kind with no renderer is refused, never rendered as processes",
          "[live][json]") {
    // services has a renderer only for a device OS it has a shape for (see the services cases
    // below); process_tree renders with or without the connections context.
    CHECK(live::live_result_json("process_tree", "proc|1|0|a|b|c\n"));
    CHECK_FALSE(live::live_result_json("services", ""));
    CHECK_FALSE(live::live_result_json("", ""));
    CHECK_FALSE(live::live_result_json("UPTIME", ""));
    CHECK_FALSE(live::live_result_json("nope", "proc|1|a\n"));
}

TEST_CASE("live_result_json: every dashboard kind renders, and a kind that needs the device OS renders only with one",
          "[live][json]") {
    // If a kind is flagged rest_v1 in live_model without teaching the builder, this fails. A kind
    // with per-OS shapes (services) renders for a device OS, which the caller supplies.
    for (const auto& kind : live::dashboard_kind_tokens()) {
        CAPTURE(kind);
        if (live::resolve_rest_kind(kind))
            CHECK(live::live_result_json(kind, "", 0, live::LiveResultStatus::kUndeclared, {"linux"}));
    }
    // The renderers: uptime, processes, process_tree, disk, capture_sources, services (given an OS)
    // and every generic (`columns`) kind: every one of the 22 kinds has one (the typed dashboard
    // cards of users, netconfig, arp, dns_cache, listening and connections are unchanged: they declare
    // columns for the JSON side).
    std::set<std::string> none;
    for (const auto& kind : live::dashboard_kind_tokens())
        if (!live::live_result_json(kind, "", 0, live::LiveResultStatus::kUndeclared, {"linux"}))
            none.insert(kind);
    CHECK(none.empty());
    // Without an OS the services kind has no renderer, and no other kind needs one.
    std::set<std::string> needs_os;
    for (const auto& kind : live::dashboard_kind_tokens())
        if (live::resolve_rest_kind(kind) && !live::live_result_json(kind, ""))
            needs_os.insert(kind);
    CHECK(needs_os == std::set<std::string>{"services"});
}

TEST_CASE("live_result_json: agent bytes that are not valid UTF-8 never make invalid JSON", "[live][json]") {
    const std::string out = std::string("proc|7|bad\xff") + "name|ab|/p\xc3\n";
    const auto r = live::live_result_json("processes", out);
    REQUIRE(r);
    CHECK_NOTHROW(json::parse(r->body));
}

TEST_CASE("live_result_json: quotes, backslashes and controls in a field are escaped", "[live][json]") {
    const auto r = live::live_result_json("processes", "proc|9|a\"b\\c|h|/p\ta\n");
    REQUIRE(r);
    const auto j = json::parse(r->body);
    CHECK(j["processes"][0]["name"] == "a\"b\\c");
    CHECK(j["processes"][0]["path"] == "/p\ta");
}

// ── Notes: the bounded non-data lines every kind returns ─────────────────────────────────────

TEST_CASE("live_result_json: notes carry lines that built no data row, on every kind", "[live][json][notes]") {
    SECTION("uptime: an unparseable seconds value and a foreign line") {
        const auto r = live::live_result_json("uptime", "uptime_seconds|unknown\nuptime_display|3d\nweird|x\nno bar\n");
        REQUIRE(r);
        const auto j = json::parse(r->body);
        CHECK(j["notes"] == json::array({"uptime_seconds|unknown", "weird|x", "no bar"}));
        CHECK_FALSE(r->empty); // the display is usable
    }
    SECTION("processes: an error| line in the middle of the output") {
        const auto r = live::live_result_json("processes", "proc|1|a\nerror|partial failure\nproc|2|b\nproc|3\n");
        REQUIRE(r);
        const auto j = json::parse(r->body);
        CHECK(j["processes"].size() == 2);
        CHECK(j["notes"] == json::array({"error|partial failure", "proc|3"}));
        CHECK(j["count"] == 2);
    }
    SECTION("a clean answer has an empty notes array, always present") {
        const auto j = json::parse(live::live_result_json("processes", "proc|1|a\n")->body);
        CHECK(j["notes"].is_array());
        CHECK(j["notes"].empty());
        CHECK_FALSE(j.contains("notes_omitted"));
    }
}

TEST_CASE("live_result_json: notes are bounded in count and bytes, and the omitted count is stated",
          "[live][json][notes]") {
    std::string out = "proc|1|a\n";
    for (int i = 0; i < 20; ++i)
        out += "junk" + std::to_string(i) + "\n";
    const auto r = live::live_result_json("processes", out);
    REQUIRE(r);
    const auto j = json::parse(r->body);
    CHECK(j["notes"].size() == live::kLiveMaxNotes);
    CHECK(live::kLiveMaxNotes == 16);
    CHECK(j["notes_omitted"] == 4);
    CHECK(j["notes"][0] == "junk0");

    // A long note is cut to kLiveNoteMaxBytes on a character boundary.
    const std::string longline = std::string(300, 'a');
    const auto j2 = json::parse(live::live_result_json("processes", longline + "\n")->body);
    CHECK(j2["notes"][0].get<std::string>().size() == live::kLiveNoteMaxBytes);
    CHECK(live::kLiveNoteMaxBytes == 256);
    // 255 ASCII bytes then a two-byte character: the cut backs up over it (255 bytes kept).
    const std::string two = std::string(255, 'b') + "\xc3\xa9" + "tail";
    const auto j3 = json::parse(live::live_result_json("processes", two + "\n")->body);
    CHECK(j3["notes"][0].get<std::string>() == std::string(255, 'b'));
    // Invalid bytes are replaced before the cut, so the body stays valid JSON.
    CHECK_NOTHROW(json::parse(live::live_result_json("processes", "bad\xff\xfe\n")->body));
    // A very long line made of invalid bytes: the cut comes first, so the note is still valid
    // UTF-8 within the bound (each invalid byte is three bytes once replaced, 85 of them fit).
    const auto j4 = json::parse(
        live::live_result_json("processes", std::string(1024 * 1024, '\xff') + "\n")->body);
    const auto n4 = j4["notes"][0].get<std::string>();
    CHECK(n4.size() <= live::kLiveNoteMaxBytes);
    CHECK(n4.size() == 255);
    CHECK(n4.substr(0, 3) == "\xef\xbf\xbd");
}

// ── The generic (physical-kit) kinds ─────────────────────────────────────────────────────────

TEST_CASE("live_result_json: a generic kind renders columns, rows, raw_rows, notes and count in wire order",
          "[live][json][generic]") {
    const std::string out =
        "disk|0|Samsung SSD 980|931|nvme|nvme\n"
        "disk|1|WD Blue|1863|ssd|sata\n"
        "warning|smartctl missing\n";
    const auto r = live::live_result_json("hw_disks", out);
    REQUIRE(r);
    CHECK(r->count == 2);
    CHECK_FALSE(r->empty);
    CHECK_FALSE(r->truncated);
    CHECK(r->body ==
          R"({"kind":"hw_disks","result_status":"undeclared","columns":["index","model","size_gb","media_type","interface"],)"
          R"("rows":[["0","Samsung SSD 980","931","nvme","nvme"],["1","WD Blue","1863","ssd","sata"]],)"
          R"("raw_rows":["warning|smartctl missing"],"notes":["warning|smartctl missing"],"count":2})");
}

TEST_CASE("live_result_json: a status row is a note, not a data row", "[live][json][generic]") {
    SECTION("thermal: unavailable and constrained are notes, ok rows are data") {
        const auto a = live::live_result_json("thermal", "thermal|unavailable|pdh_open_failed\n");
        REQUIRE(a);
        const auto ja = json::parse(a->body);
        CHECK(ja["rows"].empty());
        CHECK(ja["notes"] == json::array({"thermal|unavailable|pdh_open_failed"}));
        CHECK(ja["count"] == 0);
        CHECK_FALSE(a->empty); // thermal: an empty data set is a normal answer

        const auto c = live::live_result_json("thermal", "thermal|constrained|no_thermal_zones_exposed\n");
        CHECK(json::parse(c->body)["notes"] == json::array({"thermal|constrained|no_thermal_zones_exposed"}));

        const auto ok = live::live_result_json("thermal", "thermal|ok|acpitz|41.0\nthermal|ok|x86_pkg_temp|52.5\n");
        const auto jok = json::parse(ok->body);
        CHECK(jok["count"] == 2);
        CHECK(jok["notes"].empty());
        CHECK(jok["rows"][1] == json::array({"ok", "x86_pkg_temp", "52.5"}));
    }
    SECTION("battery: present=0 is a note, present=1 is data") {
        const auto none = live::live_result_json("battery", "battery|0|unknown|-1|-1|-1|-1\n");
        REQUIRE(none);
        const auto jn = json::parse(none->body);
        CHECK(jn["count"] == 0);
        CHECK(jn["notes"] == json::array({"battery|0|unknown|-1|-1|-1|-1"}));
        CHECK_FALSE(none->empty);
        const auto has = live::live_result_json("battery", "battery|1|charging|83|-1|312|91\n");
        CHECK(json::parse(has->body)["count"] == 1);
        CHECK(json::parse(has->body)["notes"].empty());
    }
    SECTION("smart and volumes: the Linux placeholder row (identity `-`) is a note") {
        const auto s = live::live_result_json(
            "smart", "smart|-|-|unknown|unknown|unsupported|-|-|drive health is not implemented\n");
        REQUIRE(s);
        CHECK(json::parse(s->body)["count"] == 0);
        CHECK(json::parse(s->body)["notes"].size() == 1);
        CHECK_FALSE(s->empty);
        const auto v = live::live_result_json("volumes", "volume|-|-|-|-|-|not implemented\n");
        REQUIRE(v);
        CHECK(json::parse(v->body)["count"] == 0);
        CHECK_FALSE(v->empty);
        const auto real = live::live_result_json("volumes", "volume|C:|C:/|PhysicalDrive0|NTFS|248158093312|-\n");
        CHECK(json::parse(real->body)["count"] == 1);
    }
    SECTION("smart: a macOS device with no BSD name but a real model is a data row, not a placeholder") {
        // disk_actions_macos.cpp writes device `-` for an IOBlockStorageDevice that resolved no BSD
        // name, keeping its model: it must not be reported as a note.
        const auto real = live::live_result_json(
            "smart", "smart|-|APPLE SSD AP0512|nvme|ssd|unknown|-|-|no smart data\n");
        REQUIRE(real);
        CHECK(json::parse(real->body)["count"] == 1);
        CHECK(json::parse(real->body)["rows"][0][1] == "APPLE SSD AP0512");
        CHECK(json::parse(real->body)["notes"].empty());
        // The macOS no-device placeholder and the IOKit-failure row both have device and model `-`.
        const auto none = live::live_result_json(
            "smart", "smart|-|-|unknown|unknown|unsupported|-|-|no block storage devices found\n");
        CHECK(json::parse(none->body)["count"] == 0);
        CHECK(json::parse(none->body)["notes"].size() == 1);
        const auto failed = live::live_result_json(
            "smart", "smart|-|-|unknown|unknown|unknown|-|-|IOServiceGetMatchingServices failed\n");
        CHECK(json::parse(failed->body)["count"] == 0);
        CHECK(json::parse(failed->body)["notes"].size() == 1);
        // A real drive row beside the placeholder keeps only itself as data.
        const auto mixed = live::live_result_json(
            "smart", "smart|disk0|Samsung|nvme|ssd|ok|5|100|-\nsmart|-|-|unknown|unknown|unsupported|-|-|x\n");
        CHECK(json::parse(mixed->body)["count"] == 1);
        CHECK(json::parse(mixed->body)["notes"].size() == 1);
    }
    SECTION("hw_drivers: the sentinel and the plugin's truncation marker are notes") {
        const auto s = live::live_result_json("hw_drivers", "driver|0|unknown||||\n");
        REQUIRE(s);
        CHECK(json::parse(s->body)["count"] == 0);
        CHECK(json::parse(s->body)["notes"] == json::array({"driver|0|unknown"}));
        CHECK_FALSE(s->empty); // drivers: no data row is normal (macOS, a module-less kernel)
        const auto t = live::live_result_json("hw_drivers",
                                              "driver|0|nvme|1.0|2024-01-01|MS|SCSIAdapter\ndriver|1|__truncated__||||\n");
        const auto jt = json::parse(t->body);
        CHECK(jt["count"] == 1);
        CHECK(jt["notes"] == json::array({"driver|1|__truncated__"}));
    }
    SECTION("hw_memory: only the unknown sentinels are status rows; total with a size is data") {
        const auto total = live::live_result_json("hw_memory", "dimm|total|16384|unknown|0|-|-|-\n");
        CHECK(json::parse(total->body)["count"] == 1);
        const auto bad = live::live_result_json("hw_memory", "dimm|total|unknown|unknown|0|-|-|-\n");
        CHECK(json::parse(bad->body)["count"] == 0);
        const auto none = live::live_result_json("hw_memory", "dimm|unknown|0|unknown|0|-|-|-\n");
        CHECK(json::parse(none->body)["count"] == 0);
    }
}

TEST_CASE("live_result_json: the per-kind empty rule", "[live][json][generic]") {
    // Kinds where every healthy device has data: only status lines (or nothing) is an error.
    CHECK(live::live_result_json("hw_disks", "")->empty);
    CHECK(live::live_result_json("hw_disks", "disk|0|unknown|0|unknown|unknown\n")->empty);
    CHECK(live::live_result_json("hw_memory", "dimm|unknown|0|unknown|0|-|-|-\n")->empty);
    CHECK(live::live_result_json("hw_processors", "cpu|0|unknown|0|0|0|-|-\n")->empty);
    CHECK(live::live_result_json("disk", "")->empty);
    CHECK(live::live_result_json("disk", "error|nope\n")->empty);
    CHECK_FALSE(live::live_result_json("hw_processors", "cpu|0|Intel i7|8|16|3600|-|-\n")->empty);
    // Kinds where no data row is a normal answer: 200 with count 0 when the device wrote at least one
    // line (a status row or a foreign line says why there is no data row).
    for (const char* kind : {"hw_drivers", "battery", "thermal", "smart", "volumes", "wifi", "dns_cache"}) {
        CAPTURE(kind);
        const auto lk = live::resolve_dashboard_kind(kind);
        REQUIRE(lk);
        const auto with_line = live::live_result_json(kind, "warning|nothing to report\n");
        CHECK_FALSE(with_line->empty);
        CHECK(with_line->count == 0);
        // A device that wrote NO line at all is not a normal empty answer: every plugin leg writes at
        // least one line (a data row, a sentinel or a status row), so a terminal success with no
        // output did not answer the question. This used to be a 200 with count 0 on the first five;
        // both surfaces now answer it as device_error. (users, netconfig, arp, listening and
        // connections differ: their legs write nothing when empty, see the no-output case below.)
        CHECK(live::live_result_json(kind, "")->empty);
        CHECK(live::live_result_json(kind, "\n\r\n")->empty);
        CHECK(live::live_result_json(kind, "")->count == 0);
    }
    // The flag is the table's, not a literal here.
    for (const char* kind : {"hw_drivers", "battery", "thermal", "smart", "volumes", "wifi", "dns_cache"})
        CHECK(live::resolve_dashboard_kind(kind)->empty_is_normal);
    for (const char* kind : {"hw_disks", "hw_memory", "hw_processors", "disk", "uptime", "processes",
                             "adapters"})
        CHECK_FALSE(live::resolve_dashboard_kind(kind)->empty_is_normal);
}

TEST_CASE("live_result_json: no_output_is_normal makes a device that wrote no line at all a 200 with count 0",
          "[live][json][generic][no_output]") {
    // Mutation check: removing the `no_output_is_normal` handling in render_generic turns every
    // CHECK_FALSE(...->empty) here into a failure, and CHECK(...->empty) on a kind without the flag
    // (below) pins that the flag, not the shape of the input, decides.
    const auto flagged = [](const char* kind) {
        const auto lk = live::resolve_dashboard_kind(kind);
        REQUIRE(lk);
        CHECK(lk->empty_is_normal);
        CHECK(lk->no_output_is_normal);
    };
    for (const char* kind : {"users", "netconfig", "arp", "listening", "connections"}) {
        CAPTURE(kind);
        flagged(kind);
        for (const char* nothing : {"", "\n", "\r\n\n"}) {
            const auto r = live::live_result_json(kind, nothing);
            REQUIRE(r);
            CHECK_FALSE(r->empty);
            CHECK(r->count == 0);
            CHECK_FALSE(r->truncated);
            const auto j = json::parse(r->body);
            CHECK(j["rows"].empty());
            CHECK(j["raw_rows"].empty());
            CHECK(j["notes"].empty());
            CHECK(j["count"] == 0);
            CHECK(j["kind"] == kind);
            // The residual is visible on the wire: nothing in the body says the read was proved.
            CHECK(j["result_status"] == "undeclared");
        }
    }
    // The same input on every kind WITHOUT the flag is still an error: the rule did not widen.
    for (const char* kind : {"hw_drivers", "battery", "thermal", "smart", "volumes", "wifi", "dns_cache",
                             "adapters", "hw_disks", "hw_memory", "hw_processors"}) {
        CAPTURE(kind);
        CHECK_FALSE(live::resolve_dashboard_kind(kind)->no_output_is_normal);
        CHECK(live::live_result_json(kind, "")->empty);
    }
    // A foreign line is still a note on a flagged kind (it is a line), and a typed-status degrade
    // that wrote nothing keeps its status in the body for the caller to read.
    const auto degraded = live::live_result_json("listening", "", 0, live::LiveResultStatus::kUnavailable);
    REQUIRE(degraded);
    CHECK_FALSE(degraded->empty);
    CHECK(json::parse(degraded->body)["result_status"] == "unavailable");
}

TEST_CASE("live_result_json: the flat-table kinds render their wire format from the plugin sources",
          "[live][json][generic][c2]") {
    const auto render = [](const char* kind, const std::string& out,
                           live::LiveResultStatus st = live::LiveResultStatus::kUndeclared) {
        const auto r = live::live_result_json(kind, out, 0, st);
        REQUIRE(r);
        return std::make_pair(*r, json::parse(r->body));
    };
    SECTION("users: Linux, macOS and Windows rows, column 3 is a host or a domain") {
        const auto [r, j] = render("users",
                                   "user|alice|local|console|tty1\n"
                                   "user|bob|10.0.0.5|remote|pts/0\n"
                                   "user|carol|CORP|console|2\n");
        CHECK(r.count == 3);
        CHECK(j["columns"] == json::array({"user", "host_or_domain", "logon_type", "session"}));
        CHECK(j["rows"][1] == json::array({"bob", "10.0.0.5", "remote", "pts/0"}));
        CHECK(j["rows"][2] == json::array({"carol", "CORP", "console", "2"}));
        // Not an escaping kind: a pipe inside a host is absorbed by the host cell, and the two cells
        // after it are read from the end of the row (CPP-1), so logon_type and session never shift.
        const auto [r2, j2] = render("users", "user|d|a|b|c|e\n");
        CHECK(j2["rows"][0] == json::array({"d", "a|b", "c", "e"}));
    }
    SECTION("netconfig, arp and listening/connections rows") {
        const auto [r, j] = render("netconfig", "ip|eth0|10.0.0.5|24|10.0.0.1\nip|eth0|fe80::1|64|-\n");
        CHECK(r.count == 2);
        CHECK(j["columns"] == json::array({"adapter", "address", "prefix_len", "gateway"}));
        CHECK(j["rows"][1] == json::array({"eth0", "fe80::1", "64", "-"}));
        const auto [ra, ja] = render("arp",
                                     "arp|eth0|10.0.0.1|aa:bb:cc:dd:ee:ff|dynamic\n"
                                     "arp|-|10.0.0.2|11:22:33:44:55:66|-\n"
                                     "arp|Ethernet 2|fe80::2|-|incomplete\n");
        CHECK(ra.count == 3);
        CHECK(ja["rows"][1] == json::array({"-", "10.0.0.2", "11:22:33:44:55:66", "-"}));
        const auto [rl, jl] = render("listening",
                                     "listen|tcp|0.0.0.0|22|1234\n"
                                     "listen|tcp|00000000000000000000000000000000|22|99887\n"
                                     "listen|tcp|*|443|812\n");
        CHECK(rl.count == 3);
        CHECK(jl["columns"] == json::array({"proto", "address", "port", "pid_or_inode"}));
        // Linux writes the socket INODE in the last column and a raw hex IPv6 address.
        CHECK(jl["rows"][1] == json::array({"tcp", "00000000000000000000000000000000", "22", "99887"}));
        const auto [rc, jc] = render("connections",
                                     "conn|tcp|10.0.0.5|51234|93.184.216.34|443|4321\n");
        CHECK(rc.count == 1);
        CHECK(jc["columns"] == json::array({"proto", "local_address", "local_port", "remote_address",
                                            "remote_port", "pid_or_inode"}));
        CHECK(jc["rows"][0] ==
              json::array({"tcp", "10.0.0.5", "51234", "93.184.216.34", "443", "4321"}));
    }
    SECTION("arp: a device `error|` line is a note here (the poll decides it as device_error before parsing)") {
        const auto [r, j] = render("arp", "error|/proc/net/arp unreadable\n");
        CHECK(r.count == 0);
        CHECK(j["notes"] == json::array({"error|/proc/net/arp unreadable"}));
    }
    SECTION("dns_cache: Windows rows trim the placeholder cells; the sentinels are notes") {
        const auto [r, j] = render("dns_cache",
                                   "cache_entry|example.com|A|0|\ncache_entry|example.org|AAAA|0|\n");
        CHECK(r.count == 2);
        CHECK(j["columns"] == json::array({"name", "record_type"}));
        CHECK(j["rows"][1] == json::array({"example.org", "AAAA"}));
        const auto [re, je] = render("dns_cache", "dns_cache|empty\n");
        CHECK_FALSE(re.empty);
        CHECK(re.count == 0);
        CHECK(je["notes"] == json::array({"dns_cache|empty"}));
    }
    SECTION("dns_cache: a Windows read that could not run is a 200 count 0 that says unavailable") {
        for (const char* reason : {"dnsapi.dll not found", "DnsGetCacheDataTable not found",
                                   "query failed"}) {
            const std::string row = std::string("dns_cache|not_available|") + reason;
            const auto [r, j] = render("dns_cache", row + "\n", live::LiveResultStatus::kUnavailable);
            CAPTURE(reason);
            CHECK_FALSE(r.empty);
            CHECK(r.count == 0);
            CHECK(j["result_status"] == "unavailable");
            CHECK(j["notes"] == json::array({row}));
        }
    }
    SECTION("dns_cache on Linux and macOS is never a device_error and says what it can") {
        // Linux: `resolvectl cache` is not a verb on the one host observed (systemd 259) and
        // `systemd-resolve` is gone, so the leg ends in the UNAVAILABLE sentinel
        // (network_config_plugin.cpp do_dns_cache). The answer is a 200 with count 0, the
        // sentinel in the notes and result_status `unavailable`: a caller reading result_status
        // first is told the cache could not be read.
        const auto [r, j] = render("dns_cache", "dns_cache|not_available|no systemd-resolved\n",
                                   live::LiveResultStatus::kUnavailable);
        CHECK_FALSE(r.empty);
        CHECK(r.count == 0);
        CHECK(j["result_status"] == "unavailable");
        CHECK(j["notes"] == json::array({"dns_cache|not_available|no systemd-resolved"}));
        CHECK(j["raw_rows"] == json::array({"dns_cache|not_available|no systemd-resolved"}));
        // A Linux host where only `systemd-resolve --statistics` answers: `dns_stats|` lines, NO status.
        // A 200 count 0 whose only signal is the notes (a ledger residual: the agent declares nothing).
        const auto [rs, js] = render("dns_cache", "dns_stats|Current Cache Size: 0\n");
        CHECK_FALSE(rs.empty);
        CHECK(rs.count == 0);
        CHECK(js["result_status"] == "undeclared");
        CHECK(js["notes"] == json::array({"dns_stats|Current Cache Size: 0"}));
        // macOS: a permanent capability gap reported with status ok; the sentinel is the only signal.
        const auto [rm, jm] = render("dns_cache",
                                     "dns_cache|unsupported|macOS does not expose DNS resolver cache contents\n");
        CHECK(rm.count == 0);
        CHECK(jm["result_status"] == "undeclared");
        CHECK(jm["notes"].size() == 1);
        // Linux with a working older resolvectl: one raw cell per line, the record type column is empty.
        const auto [rl, jl] = render("dns_cache", "cache_entry|example.com IN A 93.184.216.34\n");
        CHECK(jl["rows"][0] == json::array({"example.com IN A 93.184.216.34", ""}));
    }
    SECTION("adapters: rows are data; the Windows status rows are notes and leave no data row") {
        const auto [r, j] = render("adapters",
                                   "adapter|eth0|aa:bb:cc:dd:ee:ff|1000|up|ethernet\n"
                                   "adapter|tun0|-|0|unknown|tunnel\n"); // a tunnel reads `-|0|unknown`: data
        CHECK(r.count == 2);
        CHECK(j["columns"] == json::array({"name", "mac", "speed_mbps", "status"}));
        CHECK(j["rows"][1] == json::array({"tun0", "-", "0", "unknown"}));
        const auto [rn, jn] = render("adapters", "adapter|No adapters found|-|0|unknown|-\n");
        CHECK(rn.count == 0);
        CHECK(rn.empty); // every reachable device has an adapter: device_error, not an empty answer
        // the note is the row cut to the declared columns: the kind cell is not carried
        CHECK(jn["notes"] == json::array({"adapter|No adapters found|-|0|unknown"}));
        const auto [re, je] = render("adapters", "adapter|Error enumerating adapters|-|0|unknown|-\n");
        CHECK(re.empty);
        CHECK(je["notes"].size() == 1);
        // A macOS getifaddrs failure writes nothing with rc 0: device_error, never an empty answer.
        CHECK(live::live_result_json("adapters", "")->empty);
    }
    SECTION("adapters: the Windows all-ones speed sentinel (an adapter with no link) reads 0") {
        // The Windows agent writes UINT64_MAX / 10^6 for an adapter with no link (X1); Linux and macOS
        // write 0 for unknown. The server maps that exact value, golden below, and nothing else.
        const auto [r, j] = render("adapters",
                                   "adapter|Ethernet|AA:BB:CC:DD:EE:FF|1000|up|ethernet\n"
                                   "adapter|Wi-Fi|-|18446744073709|down|ethernet\n"
                                   "adapter|Other|-|18446744073710|down|other\n");
        CHECK(r.count == 3);
        CHECK(j["rows"][0] == json::array({"Ethernet", "AA:BB:CC:DD:EE:FF", "1000", "up"}));
        CHECK(j["rows"][1] == json::array({"Wi-Fi", "-", "0", "down"}));
        CHECK(j["rows"][2] == json::array({"Other", "-", "18446744073710", "down"}));
        CHECK(r.body.find("18446744073709,") == std::string::npos);
    }
    SECTION("wifi: an escaped pipe in an SSID stays in one cell; both status rows are notes") {
        const auto [r, j] = render("wifi",
                                   "connected|Home\\|Net|-52|WPA2|AA:BB:CC:DD:EE:FF|Intel AX201|36|-\n");
        CHECK(r.count == 1);
        CHECK(j["columns"] == json::array({"ssid", "signal", "security", "bssid", "interface_or_channel"}));
        CHECK(j["rows"][0] ==
              json::array({"Home|Net", "-52", "WPA2", "AA:BB:CC:DD:EE:FF", "Intel AX201"}));
        const auto [rn, jn] = render("wifi", "connected|none|Not connected|0|none|none|-|-\n");
        CHECK_FALSE(rn.empty); // wired desktop: a normal answer
        CHECK(rn.count == 0);
        // The note is the five declared cells; the plugin's channel and noise cells are not served.
        CHECK(jn["notes"] == json::array({"connected|none|Not connected|0|none|none"}));
        const auto [ru, ju] = render(
            "wifi",
            "connected|unknown|Wi-Fi connection state could not be determined (WlanOpenHandle failed)|0|none|none|-|-\n",
            live::LiveResultStatus::kUnavailable);
        CHECK_FALSE(ru.empty);
        CHECK(ru.count == 0);
        CHECK(ju["result_status"] == "unavailable");
        CHECK(ju["notes"].size() == 1);
        // macOS: the SSID can be withheld and column 5 is a channel number, both data.
        const auto [rm, jm] = render("wifi", "connected|<ssid-withheld>|-60|WPA3|-|36|36|-92\n");
        CHECK(rm.count == 1);
        CHECK(jm["rows"][0][4] == "36");
    }
}

TEST_CASE("live_result_json: disk renders filesystems in bytes", "[live][json][disk]") {
    const auto r = live::live_result_json("disk", "disk|C:\\|500107862016|123456789|75\n");
    REQUIRE(r);
    CHECK(r->count == 1);
    CHECK(r->body ==
          R"({"kind":"disk","result_status":"undeclared","filesystems":[{"path":"C:\\","total_bytes":500107862016,)"
          R"("free_bytes":123456789,"percent_used":75}],"notes":[],"count":1})");
    // A short row is a note, and the clamp keeps percent in range.
    const auto j = json::parse(live::live_result_json("disk", "disk|/|10|5\ndisk|/data|100|1|250\n")->body);
    CHECK(j["count"] == 1);
    CHECK(j["filesystems"][0]["percent_used"] == 100);
    CHECK(j["notes"] == json::array({"disk|/|10|5"}));
}

// ── Cap-hit: truncated is truthful, and exactly the bound is not a hit ──────────────────────

TEST_CASE("live_result_json: a generic kind's parser bound sets truncated only when a further row existed",
          "[live][json][generic][cap]") {
    const auto make = [](std::size_t n) {
        std::string out;
        for (std::size_t i = 0; i < n; ++i)
            out += "battery|1|ok|" + std::to_string(i % 100) + "|-1|-1|-1\n";
        return out;
    };
    SECTION("exactly kMaxLiveRows rows is not truncation") {
        const auto r = live::live_result_json("battery", make(live::kMaxLiveRows));
        REQUIRE(r);
        CHECK(r->count == live::kMaxLiveRows);
        CHECK_FALSE(r->truncated);
    }
    SECTION("one more row is") {
        const auto r = live::live_result_json("battery", make(live::kMaxLiveRows + 1));
        REQUIRE(r);
        CHECK(r->count == live::kMaxLiveRows);
        CHECK(r->truncated);
    }
    SECTION("a typed kind (disk) reports its bound the same way") {
        std::string out;
        for (std::size_t i = 0; i < live::kMaxLiveRows + 1; ++i)
            out += "disk|/v" + std::to_string(i) + "|10|5|50\n";
        CHECK(live::live_result_json("disk", out)->truncated);
        out.resize(out.rfind("disk|/v"));
        CHECK_FALSE(live::live_result_json("disk", out)->truncated);
    }
    SECTION("a dropped raw line is truncation too") {
        std::string out;
        for (std::size_t i = 0; i < live::kMaxLiveRows + 1; ++i)
            out += "junk" + std::to_string(i) + "\n";
        const auto r = live::live_result_json("battery", out);
        REQUIRE(r);
        CHECK(r->truncated);
    }
    SECTION("max_rows cuts rows and raw_rows and sets truncated") {
        const auto r = live::live_result_json("battery", make(5) + "x1\nx2\nx3\n", 2);
        REQUIRE(r);
        const auto j = json::parse(r->body);
        CHECK(r->truncated);
        CHECK(j["rows"].size() == 2);
        CHECK(j["raw_rows"].size() == 2);
        CHECK(j["count"] == 2);
        // Notes still list every non-data line the parser kept.
        CHECK(j["notes"].size() == 3);
    }
}

// C1-CODEX-02 / K5: lines that are not data rows and fill the parser's own bound are a cut answer
// (truncated), and notes_omitted counts every one of them, never just the ones the parser kept.
TEST_CASE("live_result_json: a flood of non-data lines past the parser bound is truncated and notes_omitted is the true total",
          "[live][json][notes][cap]") {
    constexpr std::size_t kCap = live::kMaxLiveRows;
    constexpr std::size_t kExtra = 5;
    const auto flood = [](std::size_t n) {
        std::string s;
        for (std::size_t i = 0; i < n; ++i)
            s += "z\n";
        return s;
    };
    const struct {
        const char* kind;
        const char* valid; // one valid data row
    } cases[] = {{"processes", "proc|1|a\n"},
                 {"uptime", "uptime_display|1d\n"},
                 {"disk", "disk|/|10|5|50\n"},
                 {"battery", "battery|1|ok|50|-1|-1|-1\n"}};
    for (const auto& c : cases) {
        DYNAMIC_SECTION(c.kind) {
            const auto over = live::live_result_json(c.kind, flood(kCap + kExtra) + c.valid);
            REQUIRE(over);
            CHECK(over->truncated);
            CHECK(over->count <= 1);
            const auto j = json::parse(over->body);
            CHECK(j["notes"].size() == live::kLiveMaxNotes);
            // Every non-data line is a note: kCap + kExtra in all, kLiveMaxNotes of them listed.
            CHECK(j["notes_omitted"] == kCap + kExtra - live::kLiveMaxNotes);

            // One line past the bound is the smallest cut: exactly one line dropped, and it is
            // counted, so the answer is truncated and notes_omitted is the true total.
            const auto one = live::live_result_json(c.kind, flood(kCap + 1) + c.valid);
            REQUIRE(one);
            CHECK(one->truncated);
            CHECK(json::parse(one->body)["notes_omitted"] == kCap + 1 - live::kLiveMaxNotes);

            // Exactly the bound is not a cut: the count is still the true total, and nothing is truncated.
            const auto at = live::live_result_json(c.kind, flood(kCap) + c.valid);
            REQUIRE(at);
            CHECK_FALSE(at->truncated);
            CHECK(json::parse(at->body)["notes_omitted"] == kCap - live::kLiveMaxNotes);
        }
    }
}

// capture_sources keeps key/value lines, so its flood is a valid source plus qualifying note lines:
// the same contract as the generic kinds above (the true total in notes_omitted, a cut past the bound).
TEST_CASE("live_result_json: capture_sources note lines past the parser bound are truncated and notes_omitted is the true total",
          "[live][json][notes][cap][capture]") {
    constexpr std::size_t kCap = live::kMaxLiveRows;
    const auto flood = [](std::size_t n) {
        std::string s = "config|dns_enabled|true\n";
        for (std::size_t i = 0; i < n; ++i)
            s += "storage_state|degraded\n";
        return s;
    };
    const auto over = live::live_result_json("capture_sources", flood(kCap + 5));
    REQUIRE(over);
    CHECK(over->truncated);
    CHECK(over->count == 1);
    const auto j = json::parse(over->body);
    CHECK(j["notes"].size() == live::kLiveMaxNotes);
    CHECK(j["notes_omitted"] == kCap + 5 - live::kLiveMaxNotes);

    const auto one = live::live_result_json("capture_sources", flood(kCap + 1));
    REQUIRE(one);
    CHECK(one->truncated);
    CHECK(json::parse(one->body)["notes_omitted"] == kCap + 1 - live::kLiveMaxNotes);

    const auto at = live::live_result_json("capture_sources", flood(kCap));
    REQUIRE(at);
    CHECK_FALSE(at->truncated);
    CHECK(json::parse(at->body)["notes_omitted"] == kCap - live::kLiveMaxNotes);
}

TEST_CASE("live_result_json: generic cells are the device's text, escaped and valid JSON", "[live][json][generic]") {
    const auto r = live::live_result_json("hw_disks", "disk|0|Fa\"ke\\Disk\xff|1|ssd|nvme\n");
    REQUIRE(r);
    const auto j = json::parse(r->body);
    CHECK(j["rows"][0][1].get<std::string>().find("Fa\"ke\\Disk") == 0);
    // The escape-aware split (hw_memory) keeps an escaped pipe in one cell.
    const auto m = live::live_result_json("hw_memory", "dimm|DIMM\\|A|8192|DDR4|3200|-|-|-\n");
    REQUIRE(m);
    CHECK(json::parse(m->body)["rows"][0][0] == "DIMM|A");
}

// ── result_status: the plugin's own typed grade, on every kind ──────────────────────────────

TEST_CASE("live_result_json: every served kind carries result_status right after kind, defaulting to undeclared",
          "[live][json][status]") {
    for (const auto& token : live::rest_kind_tokens()) {
        CAPTURE(token);
        const auto lk = live::resolve_rest_kind(token);
        REQUIRE(lk);
        // One well-formed line per kind so every renderer has something to render.
        std::string line;
        if (token == "uptime")
            line = "uptime_seconds|10\n";
        else if (token == "processes")
            line = "proc|1|init\n";
        else if (token == "disk")
            line = "disk|/|10|5|50\n";
        else
            line = lk->row_prefix + "|x\n";
        const auto def = live::live_result_json(token, line, 0, live::LiveResultStatus::kUndeclared, {"linux"});
        REQUIRE(def);
        const auto j = json::parse(def->body);
        REQUIRE(j.contains("result_status"));
        CHECK(j["result_status"] == "undeclared");
        // Position: kind first, result_status second (the body is ordered).
        CHECK(def->body.find(R"({"kind":")" + token + R"(","result_status":")") == 0);
        for (const auto status : live::kAllLiveResultStatuses) {
            const auto r = live::live_result_json(token, line, 0, status, {"linux"});
            REQUIRE(r);
            CHECK(json::parse(r->body)["result_status"] == std::string(live::to_token(status)));
        }
    }
}

TEST_CASE("LiveResultStatus: the wire values map to the closed vocabulary and the severity order is total",
          "[live][json][status]") {
    // agent.proto PluginResultStatus: 0 undeclared, 1 ok, 2 unavailable, 3 permission_denied, 4 constrained.
    using S = live::LiveResultStatus;
    CHECK(live::live_result_status_from_wire(0) == S::kUndeclared);
    CHECK(live::live_result_status_from_wire(1) == S::kOk);
    CHECK(live::live_result_status_from_wire(2) == S::kUnavailable);
    CHECK(live::live_result_status_from_wire(3) == S::kPermissionDenied);
    CHECK(live::live_result_status_from_wire(4) == S::kConstrained);
    // A value outside the declared range (a negative one, or a status a newer agent adds) reads as
    // constrained: it could not be graded complete, so it never reads as the least severe value.
    for (const int v : {-3, -1, 5, 7, 99, 1 << 20})
        CHECK(live::live_result_status_from_wire(v) == S::kConstrained);
    // Least to most severe: undeclared < ok < constrained < unavailable < permission_denied.
    CHECK(live::kAllLiveResultStatuses ==
          std::array<S, 5>{S::kUndeclared, S::kOk, S::kConstrained, S::kUnavailable, S::kPermissionDenied});
    for (std::size_t i = 0; i < live::kAllLiveResultStatuses.size(); ++i)
        for (std::size_t j = 0; j < live::kAllLiveResultStatuses.size(); ++j) {
            const auto a = live::kAllLiveResultStatuses[i];
            const auto b = live::kAllLiveResultStatuses[j];
            CHECK(live::worse(a, b) == (i >= j ? a : b));
        }
    // The tokens are the closed, lowercase vocabulary the schemas declare.
    std::set<std::string> tokens;
    for (const auto s : live::kAllLiveResultStatuses)
        tokens.insert(std::string(live::to_token(s)));
    CHECK(tokens == std::set<std::string>{"undeclared", "ok", "constrained", "unavailable",
                                          "permission_denied"});
}

// ── C2: services (the shape follows the device OS) and capture_sources ──────────────────────────────

namespace {
json render_services(const char* os, const std::string& out, std::size_t max_rows = 0,
                     bool* truncated = nullptr, bool* empty = nullptr, std::size_t* count = nullptr) {
    const auto r = live::live_result_json("services", out, max_rows, live::LiveResultStatus::kOk, {os});
    REQUIRE(r);
    if (truncated)
        *truncated = r->truncated;
    if (empty)
        *empty = r->empty;
    if (count)
        *count = r->count;
    return json::parse(r->body);
}
} // namespace

TEST_CASE("live_result_json: services echoes the OS and renders that OS's columns, byte for byte",
          "[live][json][services]") {
    SECTION("windows") {
        const auto r = live::live_result_json(
            "services", "svc|wuauserv|Windows Update|running|automatic\nsvc|Fabrikam|Fab|rikam | Sync|stopped|manual\n",
            0, live::LiveResultStatus::kOk, {"windows"});
        REQUIRE(r);
        CHECK(r->body ==
              R"({"kind":"services","result_status":"ok","os":"windows","columns":["name","display_name","status","startup"],)"
              R"("rows":[["wuauserv","Windows Update","running","automatic"],["Fabrikam","Fab|rikam | Sync","stopped","manual"]],)"
              R"("raw_rows":[],"notes":[],"count":2})");
        CHECK(r->count == 2);
        CHECK_FALSE(r->truncated);
        CHECK_FALSE(r->empty);
    }
    SECTION("linux") {
        const auto r = live::live_result_json(
            "services", "svc|sshd.service|running|OpenSSH server daemon\nsvc|odd.service|exited|a | b | c\n",
            0, live::LiveResultStatus::kUndeclared, {"linux"});
        REQUIRE(r);
        CHECK(r->body ==
              R"({"kind":"services","result_status":"undeclared","os":"linux","columns":["name","status","description"],)"
              R"("rows":[["sshd.service","running","OpenSSH server daemon"],["odd.service","exited","a | b | c"]],)"
              R"("raw_rows":[],"notes":[],"count":2})");
    }
    SECTION("darwin: pid and last_exit_status, no derived state") {
        const auto r = live::live_result_json(
            "services",
            "svc|com.apple.Finder|421|0|automatic\nsvc|com.apple.mdworker|-|-9|disabled\nsvc|com.old|12|0\n",
            0, live::LiveResultStatus::kOk, {"darwin"});
        REQUIRE(r);
        CHECK(r->body ==
              R"({"kind":"services","result_status":"ok","os":"darwin","columns":["label","pid","last_exit_status","startup"],)"
              R"("rows":[["com.apple.Finder","421","0","automatic"],["com.apple.mdworker","-","-9","disabled"],["com.old","12","0",""]],)"
              R"("raw_rows":[],"notes":[],"count":3})");
        // Not a single key or column states a run state.
        const auto j = json::parse(r->body);
        for (const auto& key : {"state", "running", "stopped", "status"})
            CHECK_FALSE(j.contains(key));
        for (const auto& c : j["columns"])
            CHECK(c != "status");
    }
}

TEST_CASE("live_result_json: services never guesses a shape; an OS outside the agent's vocabulary has no renderer",
          "[live][json][services]") {
    const std::string out = "svc|a|b|c|d\n";
    for (const char* os : {"", "?", "macos", "Darwin", "WINDOWS", "freebsd", " linux"}) {
        CAPTURE(os);
        CHECK_FALSE(live::live_result_json("services", out, 0, live::LiveResultStatus::kOk, {os}));
    }
    // A kind that has no per-OS shapes ignores the OS entirely and never echoes it.
    const auto r = live::live_result_json("users", "user|a|b|c|d\n", 0, live::LiveResultStatus::kOk, {"linux"});
    REQUIRE(r);
    CHECK_FALSE(json::parse(r->body).contains("os"));
}

TEST_CASE("live_result_json: the services cap sentinel is a note, not a row and not a truncation; an empty list is device_error",
          "[live][json][services]") {
    bool truncated = true, empty = true;
    std::size_t count = 0;
    const auto j = render_services("darwin", "svc|com.a|1|0|automatic\nsvc|__truncated__|-|512|-\n", 0,
                                   &truncated, &empty, &count);
    CHECK(count == 1);
    CHECK(j["rows"].size() == 1);
    CHECK(j["notes"] == json::array({"svc|__truncated__|-|512|-"}));
    CHECK_FALSE(truncated); // the agent's own cap is a note, as hw_drivers' marker is
    CHECK_FALSE(empty);
    // Only the sentinel, or nothing at all: no data row, and services never has an empty-normal answer.
    for (const char* only : {"svc|__truncated__|-|512|-\n", ""}) {
        CAPTURE(only);
        bool e = false;
        (void)render_services("darwin", only, 0, nullptr, &e);
        CHECK(e);
    }
    // A foreign line is a raw row and a note (the row prefix is `svc`).
    const auto k = render_services("linux", "warning|scm unreadable\nsvc|a.service|running|x\n");
    CHECK(k["raw_rows"] == json::array({"warning|scm unreadable"}));
    CHECK(k["notes"] == json::array({"warning|scm unreadable"}));
}

TEST_CASE("live_result_json: services honours the row cap like every generic kind",
          "[live][json][services]") {
    std::string out;
    for (int i = 0; i < 12; ++i)
        out += "svc|s" + std::to_string(i) + ".service|running|d\n";
    bool truncated = false;
    std::size_t count = 0;
    const auto j = render_services("linux", out, 10, &truncated, nullptr, &count);
    CHECK(truncated);
    CHECK(count == 10);
    CHECK(j["rows"].size() == 10);
    bool t2 = true;
    (void)render_services("linux", out, 12, &t2);
    CHECK_FALSE(t2);
}

TEST_CASE("live_result_json: capture_sources renders the agent's tri-state per source, byte for byte",
          "[live][json][capture]") {
    const std::string out =
        "storage_state|ok\n"
        "config|process_enabled|true\nconfig|process_paused_at|0\nconfig|process_rows|120\nconfig|process_oldest_ts|1\n"
        "config|dns_enabled|errored\nconfig|dns_rows|7\n"
        "config|usage_enabled|false\n";
    const auto r = live::live_result_json("capture_sources", out, 0, live::LiveResultStatus::kOk);
    REQUIRE(r);
    CHECK(r->body ==
          R"({"kind":"capture_sources","result_status":"ok","sources":[)"
          R"({"name":"process","enabled":"true","rows":120},{"name":"dns","enabled":"errored","rows":7},)"
          R"({"name":"usage","enabled":"false","rows":null}],"notes":[],"count":3})");
    CHECK(r->count == 3);
    CHECK_FALSE(r->truncated);
    CHECK_FALSE(r->empty);
    // No generic keys and no os field.
    const auto j = json::parse(r->body);
    for (const auto& key : {"columns", "rows", "raw_rows", "os"})
        CHECK_FALSE(j.contains(key));
}

TEST_CASE("live_result_json: capture_sources with no source is empty, odd lines are notes, the row cap truncates",
          "[live][json][capture]") {
    // An old agent that reports no `_enabled` key did not answer the question.
    const auto none = live::live_result_json("capture_sources", "storage_state|ok\nrecord_count|3\n");
    REQUIRE(none);
    CHECK(none->empty);
    CHECK(none->count == 0);
    // A tri-state value outside the vocabulary is a note and builds no source.
    const auto odd = live::live_result_json("capture_sources", "config|tcp_enabled|maybe\nconfig|dns_enabled|true\n");
    REQUIRE(odd);
    CHECK_FALSE(odd->empty);
    CHECK(odd->count == 1);
    CHECK(json::parse(odd->body)["notes"] == json::array({"config|tcp_enabled|maybe"}));
    // The MCP row cap cuts the sources and flags the answer; exactly the cap is not a cut.
    std::string many;
    for (int i = 0; i < 70; ++i)
        many += "config|s" + std::to_string(i) + "_enabled|true\n";
    const auto cut = live::live_result_json("capture_sources", many, 64);
    REQUIRE(cut);
    CHECK(cut->truncated);
    CHECK(cut->count == 64);
    const auto exact = live::live_result_json("capture_sources", many, 70);
    REQUIRE(exact);
    CHECK_FALSE(exact->truncated);
    // Agent text is untrusted: invalid bytes in a note still make valid JSON.
    const auto bad = live::live_result_json("capture_sources", "config|a\xff_enabled|\xfe\nconfig|dns_enabled|true\n");
    REQUIRE(bad);
    CHECK_NOTHROW(json::parse(bad->body));
}

// ── C2: process_tree (the tree, with the connections joined by pid when they were read) ───────────

namespace {
using LCR = live::LiveConnectionsRead;

// One tree render: the tree's output, the connections as `conns` (read) or omitted with `why`.
std::optional<live::LiveResultJson> render_tree(const std::string& out, std::optional<LCR> conns,
                                                std::size_t max_rows = 0) {
    return live::live_result_json("process_tree", out, max_rows, live::LiveResultStatus::kOk,
                                  live::LiveRenderContext{.agent_os = "windows",
                                                          .connections = std::move(conns)});
}
LCR conns_read(const std::string& out, live::LiveResultStatus st = live::LiveResultStatus::kOk) {
    return LCR{.omitted_reason = {}, .output = out, .result_status = st};
}
LCR conns_omitted(const std::string& why) { return LCR{.omitted_reason = why}; }
std::vector<std::pair<int, int>> pid_depth(const json& d) {
    std::vector<std::pair<int, int>> v;
    for (const auto& p : d["processes"])
        v.emplace_back(p["pid"].get<int>(), p["depth"].get<int>());
    return v;
}
} // namespace

TEST_CASE("live_result_json: process_tree is a flat depth-first list with ppid and depth, wire key order pinned",
          "[live][json][tree]") {
    // Wire order is not the tree order: a child is listed before its parent, siblings out of pid order.
    const auto r = render_tree(
        "proc|30|10|c|hc|/c\nproc|10|1|b|hb|/b\nproc|1|0|init|hi|/i\nproc|20|10|d|hd|/d\nproc|50|1|e|he|/e\n",
        conns_read(""));
    REQUIRE(r);
    const auto d = json::parse(r->body);
    CHECK(pid_depth(d) == std::vector<std::pair<int, int>>{{1, 0}, {10, 1}, {20, 2}, {30, 2}, {50, 1}});
    CHECK(d["processes"][1]["ppid"] == 1);
    CHECK(d["processes"][2]["ppid"] == 10);
    CHECK(r->count == 5);
    CHECK_FALSE(r->truncated);
    CHECK_FALSE(r->empty);
    CHECK(d["kind"] == "process_tree");
    CHECK(d["result_status"] == "ok");
    CHECK(d["count"] == 5);
    // The key order is part of the wire shape.
    CHECK(r->body.rfind(R"({"kind":"process_tree","result_status":"ok","processes":[{"pid":1,"ppid":0,"depth":0,"name":"init","sha256":"hi","path":"/i"},)", 0) == 0);
    const auto tail = r->body.substr(r->body.find("],\"connections_omitted\""));
    CHECK(tail == R"(],"connections_omitted":false,"connections_result_status":"ok","connections_unattributed":0,"notes":[],"count":5})");
}

TEST_CASE("live_result_json: process_tree roots, orphans, cycles and duplicate pids each appear exactly once",
          "[live][json][tree]") {
    SECTION("ppid 0, self-parent and an absent parent are roots; a node with an absent parent is not lost") {
        const auto r = render_tree("proc|5|5|self|\nproc|7|999|orphan|\nproc|2|0|zero|\nproc|6|2|kid|\n",
                                   conns_read(""));
        REQUIRE(r);
        CHECK(pid_depth(json::parse(r->body)) ==
              std::vector<std::pair<int, int>>{{2, 0}, {6, 1}, {5, 0}, {7, 0}});
    }
    SECTION("an ancestry cycle terminates, and every member is shown as a root of its own walk") {
        const auto r = render_tree("proc|1|0|init|\nproc|10|11|a|\nproc|11|10|b|\nproc|12|11|c|\n", conns_read(""));
        REQUIRE(r);
        const auto got = pid_depth(json::parse(r->body));
        // init, then the first unreached pid (10) as a root; 11 is its child via the cycle, 12 under 11.
        CHECK(got == std::vector<std::pair<int, int>>{{1, 0}, {10, 0}, {11, 1}, {12, 2}});
        CHECK(r->count == 4);
    }
    SECTION("a duplicate pid is listed twice, its children once") {
        const auto r = render_tree("proc|1|0|init|\nproc|4|1|a|\nproc|4|1|a2|\nproc|9|4|kid|\n", conns_read(""));
        REQUIRE(r);
        const auto d = json::parse(r->body);
        CHECK(d["processes"].size() == 4);
        std::size_t kids = 0;
        for (const auto& p : d["processes"])
            kids += p["pid"] == 9 ? 1 : 0;
        CHECK(kids == 1);
    }
    SECTION("a 20000-deep chain does not recurse (iterative walk)") {
        std::string chain;
        for (int i = 1; i <= 20000; ++i)
            chain += "proc|" + std::to_string(i) + "|" + std::to_string(i - 1) + "|n|\n";
        const auto r = render_tree(chain, conns_read(""));
        REQUIRE(r);
        CHECK(r->count == 20000);
        CHECK_FALSE(r->truncated);
        const auto d = json::parse(r->body);
        CHECK(d["processes"][19999]["depth"] == 19999);
    }
}

TEST_CASE("live_result_json: process_tree joins connections by pid, with a per-node cap that is not a cut",
          "[live][json][tree]") {
    const auto r = render_tree(
        "proc|1|0|init|\nproc|10|1|svc|h|/s\nproc|20|1|idle|\n",
        conns_read("conn|tcp|10.0.0.1|5000|1.2.3.4|443|10\nconn|tcp|10.0.0.1|5001|5.6.7.8|80|10\n"
                   "conn|tcp|10.0.0.1|5002|9.9.9.9|22|777\nconn|tcp|bad\nnoise\n",
                   live::LiveResultStatus::kConstrained));
    REQUIRE(r);
    const auto d = json::parse(r->body);
    CHECK(d["connections_omitted"] == false);
    CHECK_FALSE(d.contains("connections_omitted_reason"));
    CHECK(d["connections_result_status"] == "constrained"); // the connections' own grade
    CHECK(d["result_status"] == "ok");                       // the tree's
    CHECK(d["connections_unattributed"] == 1);               // pid 777 is no listed process
    const auto& svc = d["processes"][1];
    REQUIRE(svc["pid"] == 10);
    REQUIRE(svc["connections"].size() == 2);
    CHECK(svc["connections"][0] == json({{"local_port", 5000}, {"remote_addr", "1.2.3.4"}, {"remote_port", 443}}));
    CHECK(svc["connections_total"] == 2);
    // A node with no connection has neither key (absent means none when connections_omitted is false).
    CHECK_FALSE(d["processes"][0].contains("connections"));
    CHECK_FALSE(d["processes"][2].contains("connections_total"));
    // The two lines that made no connection row are one counted note, not 2 note lines of device text.
    CHECK(d["notes"] == json::array({"connections: 2 output lines were not connection rows"}));

    SECTION("a node over kLiveTreeMaxConnsPerNode shows the cap and the true total, and is not truncated") {
        std::string many;
        for (int i = 0; i < 40; ++i)
            many += "conn|tcp|10.0.0.1|" + std::to_string(6000 + i) + "|1.1.1.1|443|10\n";
        const auto cut = render_tree("proc|10|0|svc|\n", conns_read(many));
        REQUIRE(cut);
        const auto cd = json::parse(cut->body);
        CHECK(cd["processes"][0]["connections"].size() == live::kLiveTreeMaxConnsPerNode);
        CHECK(cd["processes"][0]["connections_total"] == 40);
        CHECK_FALSE(cut->truncated); // a connection cut never refuses the REST answer
        CHECK_FALSE(cd["notes"].empty());
        CHECK(cd["notes"][0].get<std::string>().rfind("connections: 24 not shown", 0) == 0);
    }
    SECTION("the attached connections are bounded by the node cap, so the body is bounded at the maxima") {
        // 40 processes, each with 16 connections = 640; a cap of 30 rows allows at most 30 attached.
        std::string tree, many;
        for (int p = 1; p <= 40; ++p) {
            tree += "proc|" + std::to_string(p) + "|0|n|\n";
            for (int i = 0; i < 16; ++i)
                many += "conn|tcp|1.1.1.1|1|2.2.2.2|2|" + std::to_string(p) + "\n";
        }
        const auto cut = render_tree(tree, conns_read(many), 30);
        REQUIRE(cut);
        const auto cd = json::parse(cut->body);
        std::size_t attached = 0;
        for (const auto& p : cd["processes"])
            attached += p.contains("connections") ? p["connections"].size() : 0;
        CHECK(attached <= 30);
        CHECK(cut->truncated); // 40 nodes cut to 30
        CHECK(cd["processes"].size() == 30);
    }
}

TEST_CASE("live_result_json: process_tree omits the connections with a closed reason, never joins them",
          "[live][json][tree]") {
    const std::string tree = "proc|1|0|init|\nproc|10|1|svc|\n";
    // A pid equal to a Linux socket inode must not attach: the omitted reason wins over any output.
    const std::string would_join = "conn|tcp|10.0.0.1|5000|1.2.3.4|443|10\n";
    for (const char* why : {"no_pid_attribution", "os_unknown", "dispatch_denied", "plugin_not_found",
                            "kill_switched_os", "quarantined", "timeout", "incomplete", "device_failed",
                            "device_error", "output_too_large", "store_degraded", "shutting_down"}) {
        CAPTURE(why);
        const auto r = render_tree(tree, LCR{.omitted_reason = why, .output = would_join});
        REQUIRE(r);
        const auto d = json::parse(r->body);
        CHECK(d["connections_omitted"] == true);
        CHECK(d["connections_omitted_reason"] == why);
        CHECK_FALSE(d.contains("connections_result_status"));
        CHECK_FALSE(d.contains("connections_unattributed"));
        CHECK_FALSE(d["processes"][1].contains("connections"));
        CHECK(r->connections_omitted);
        CHECK(r->connections_omitted_reason == why);
        CHECK(r->count == 2); // the tree is whole
        CHECK_FALSE(r->truncated);
        CHECK_FALSE(r->empty);
    }
    // A context with no connections at all reads as not read, never as "there are none".
    const auto absent = render_tree(tree, std::nullopt);
    REQUIRE(absent);
    CHECK(json::parse(absent->body)["connections_omitted_reason"] == "unavailable");
    // The other kinds carry no omission fields.
    const auto up = live::live_result_json("uptime", "uptime_seconds|1\n");
    REQUIRE(up);
    CHECK_FALSE(up->connections_omitted);
    CHECK(up->connections_omitted_reason.empty());
}

TEST_CASE("live_result_json: process_tree cuts are signalled, a connections cut is an omission",
          "[live][json][tree]") {
    SECTION("a further node past the parser bound is truncated") {
        std::string in;
        for (std::size_t i = 0; i < live::kMaxLiveRows + 1; ++i)
            in += "proc|" + std::to_string(i + 1) + "|0|n|\n";
        const auto r = render_tree(in, conns_read(""));
        REQUIRE(r);
        CHECK(r->truncated);
        CHECK(r->count == live::kMaxLiveRows);
        const auto exact = render_tree(in.substr(0, in.rfind("proc|")), conns_read(""));
        REQUIRE(exact);
        CHECK_FALSE(exact->truncated);
    }
    SECTION("more non-data lines than the parser keeps is truncated, and notes_omitted counts them") {
        std::string in = "proc|1|0|a|\n";
        for (std::size_t i = 0; i < live::kMaxLiveRows + 4; ++i)
            in += "noise " + std::to_string(i) + "\n";
        const auto r = render_tree(in, conns_read(""));
        REQUIRE(r);
        CHECK(r->truncated);
        const auto d = json::parse(r->body);
        CHECK(d["notes"].size() == live::kLiveMaxNotes);
        CHECK(d["notes_omitted"] == live::kMaxLiveRows + 4 - live::kLiveMaxNotes);
    }
    SECTION("max_rows keeps a depth-first prefix, so every kept node's parent is kept") {
        const auto r = render_tree("proc|1|0|a|\nproc|2|1|b|\nproc|3|2|c|\nproc|4|1|d|\nproc|5|0|e|\n",
                                   conns_read(""), 3);
        REQUIRE(r);
        CHECK(r->truncated);
        CHECK(r->count == 3);
        CHECK(pid_depth(json::parse(r->body)) == std::vector<std::pair<int, int>>{{1, 0}, {2, 1}, {3, 2}});
        const auto whole = render_tree("proc|1|0|a|\nproc|2|1|b|\nproc|3|2|c|\n", conns_read(""), 3);
        REQUIRE(whole);
        CHECK_FALSE(whole->truncated);
    }
    SECTION("a connections list past its own parser bound is an omission (output_too_large), the tree stays whole") {
        std::string many;
        for (std::size_t i = 0; i < live::kMaxLiveRows + 1; ++i)
            many += "conn|tcp|1.1.1.1|1|2.2.2.2|2|10\n";
        const auto r = render_tree("proc|10|0|n|\n", conns_read(many));
        REQUIRE(r);
        CHECK_FALSE(r->truncated);
        CHECK(r->connections_omitted);
        CHECK(r->connections_omitted_reason == "output_too_large");
        CHECK_FALSE(json::parse(r->body)["processes"][0].contains("connections"));
    }
}

TEST_CASE("live_result_json: process_tree with no process row is empty, and text from the device stays valid JSON",
          "[live][json][tree]") {
    const auto none = render_tree("", conns_read(""));
    REQUIRE(none);
    CHECK(none->empty);
    CHECK(none->count == 0);
    const auto only_notes = render_tree("error|no access\n", conns_read(""));
    REQUIRE(only_notes);
    CHECK(only_notes->empty);
    CHECK(json::parse(only_notes->body)["notes"] == json::array({"error|no access"}));
    // Invalid UTF-8 in a name, a path and a remote address is replaced, never a broken body.
    const auto bad = render_tree("proc|10|0|n\xff|h|/p\xfe\n", conns_read("conn|tcp|1|2|3\xff|4|10\n"));
    REQUIRE(bad);
    CHECK_NOTHROW(json::parse(bad->body));
    CHECK_FALSE(bad->empty);
}

// ── process_tree bounds ─────────────────────────────────────────────────────────────────────────────

namespace {
std::string dup_pid_tree(std::size_t n) {
    std::string t;
    for (std::size_t i = 0; i < n; ++i)
        t += "proc|7|0|n|\n";
    return t;
}
std::size_t count_of(const std::string& hay, const std::string& needle) {
    std::size_t c = 0;
    for (auto p = hay.find(needle); p != std::string::npos; p = hay.find(needle, p + needle.size()))
        ++c;
    return c;
}
} // namespace

TEST_CASE("live_result_json: process_tree lists a pid's connections once, however many nodes share the pid",
          "[live][json][tree][security]") {
    constexpr std::size_t kNodes = 64;
    // One connection line near the 1 MiB secondary read cap whose remote address is the bulk of it.
    const std::size_t big = (1u << 20) - 64;
    for (const char fill : {'A', '\x01', '\xff'}) {
        CAPTURE(static_cast<int>(static_cast<unsigned char>(fill)));
        const std::string conn = "conn|tcp|1.1.1.1|1|" + std::string(big, fill) + "|2|7\n";
        const auto r = render_tree(dup_pid_tree(kNodes), conns_read(conn));
        REQUIRE(r);
        // Unfixed this body was kNodes x the line (about 64 MiB, 6x that for control bytes). Fixed it is
        // the nodes plus ONE address clamped to kLiveTreeMaxAddrBytes (6 bytes per control byte or
        // replacement character at most).
        CHECK(r->body.size() < 64u * 1024u);
        const auto d = json::parse(r->body);
        REQUIRE(d["processes"].size() == kNodes);
        std::size_t listed = 0;
        for (const auto& p : d["processes"]) {
            CHECK(p["connections_total"] == 1); // information is not lost on any node
            if (p.contains("connections")) {
                ++listed;
                REQUIRE(p["connections"].size() == 1);
                CHECK(p["connections"][0]["remote_addr"].get<std::string>().size() <=
                      6 * live::kLiveTreeMaxAddrBytes);
            }
        }
        CHECK(listed == 1);
        CHECK(d["processes"][0].contains("connections")); // the first node of the pid
        CHECK_FALSE(r->truncated); // a connection cut never refuses the REST answer
        bool says_shared = false, says_cut = false;
        for (const auto& n : d["notes"]) {
            says_shared = says_shared || n.get<std::string>().find("share a pid") != std::string::npos;
            says_cut = says_cut || n.get<std::string>().find("cut to their byte bound") != std::string::npos;
        }
        CHECK(says_shared);
        CHECK(says_cut);
    }
}

TEST_CASE("live_result_json: process_tree sixteen fat connections on one pid stay bounded",
          "[live][json][tree][security]") {
    const std::size_t each = (1u << 20) / 16 - 64;
    std::string conns;
    for (int i = 0; i < 16; ++i)
        conns += "conn|tcp|1.1.1.1|" + std::to_string(1000 + i) + "|" + std::string(each, 'B') + "|2|7\n";
    const auto r = render_tree(dup_pid_tree(64), conns_read(conns));
    REQUIRE(r);
    CHECK(r->body.size() < 128u * 1024u);
    const auto d = json::parse(r->body);
    CHECK(d["processes"][0]["connections"].size() == 16);
    CHECK(d["processes"][0]["connections_total"] == 16);
    CHECK(count_of(r->body, "\"connections\":") == 1); // key appears on the first node only
}

TEST_CASE("live_result_json: every free-text field of a node is cut to its byte bound on a character boundary",
          "[live][json][tree][security]") {
    // A name of 3-byte characters whose bound falls inside one, and an oversized hash and path.
    std::string name;
    for (std::size_t i = 0; i < 2000; ++i)
        name += "\xe2\x82\xac"; // U+20AC
    const auto r = render_tree("proc|1|0|" + name + "|" + std::string(500, 'h') + "|" +
                                   std::string(live::kLiveTreeMaxPathBytes + 100, 'p') + "\n",
                               conns_read(""));
    REQUIRE(r);
    const auto d = json::parse(r->body);
    const auto& p = d["processes"][0];
    CHECK(p["name"].get<std::string>().size() <= live::kLiveTreeMaxNameBytes);
    CHECK(p["name"].get<std::string>().size() % 3 == 0); // never ends inside a character
    CHECK(p["sha256"].get<std::string>().size() == live::kLiveTreeMaxHashBytes);
    CHECK(p["path"].get<std::string>().size() == live::kLiveTreeMaxPathBytes);
    CHECK(d["notes"][0].get<std::string>() == "process_tree: 3 text fields were cut to their byte bound");
    CHECK_FALSE(r->truncated);
}

TEST_CASE("live_result_json: process_tree has a total byte bound; a cut list is truncated and says so",
          "[live][json][tree][security]") {
    // 2500 nodes of about 5 KiB each is about 13 MB of device text: past kLiveTreeMaxBodyBytes (8 MiB).
    std::string tree;
    const std::string path(live::kLiveTreeMaxPathBytes, 'p');
    const std::string name(live::kLiveTreeMaxNameBytes, 'n');
    for (int i = 1; i <= 2500; ++i)
        tree += "proc|" + std::to_string(i) + "|0|" + name + "||" + path + "\n";
    const auto r = render_tree(tree, conns_read(""));
    REQUIRE(r);
    CHECK(r->truncated);
    CHECK(r->count < 2500);
    CHECK(r->count > 1000);
    const auto d = json::parse(r->body);
    CHECK(d["processes"].size() == r->count);
    CHECK(d["count"] == r->count);
    CHECK(r->body.size() < live::kLiveTreeMaxBodyBytes + 64u * 1024u);
    CHECK(d["notes"][0].get<std::string>().rfind("processes: the list was cut at 8388608 bytes", 0) == 0);
    // The bound is on the rendered bytes, so control bytes (6 bytes each as \u0001) hit it sooner.
    std::string ctl;
    const std::string ctl_path(live::kLiveTreeMaxPathBytes, '\x01');
    for (int i = 1; i <= 600; ++i)
        ctl += "proc|" + std::to_string(i) + "|0|n||" + ctl_path + "\n";
    const auto rc = render_tree(ctl, conns_read(""));
    REQUIRE(rc);
    CHECK(rc->truncated);
    CHECK(rc->count < 600);
    CHECK(rc->body.size() < live::kLiveTreeMaxBodyBytes + 64u * 1024u);
    // A tree under the bound is untouched.
    CHECK_FALSE(render_tree(dup_pid_tree(500), conns_read(""))->truncated);
}

TEST_CASE("live_result_json: process_tree counts a field cut on its CLEANED size, and the counters exclude the node cut at the byte bound",
          "[live][json][tree][security]") {
    const auto note_with = [](const json& d, const std::string& needle) -> std::string {
        for (const auto& n : d["notes"])
            if (n.get<std::string>().find(needle) != std::string::npos)
                return n.get<std::string>();
        return {};
    };
    SECTION("a name within its bound as received but past it once invalid bytes become U+FFFD") {
        // Each 0xFF byte is replaced by U+FFFD (three bytes): half the bound of them is 1.5x the bound.
        const std::string name(live::kLiveTreeMaxNameBytes / 2, '\xff');
        const auto r = render_tree("proc|1|0|" + name + "|\n", conns_read(""));
        REQUIRE(r);
        const auto d = json::parse(r->body);
        CHECK(d["processes"][0]["name"].get<std::string>().size() <= live::kLiveTreeMaxNameBytes);
        CHECK(note_with(d, "text fields were cut") == "process_tree: 1 text fields were cut to their byte bound");
        // A name that is exactly within its bound after cleaning is not counted.
        const auto ok = render_tree("proc|1|0|" + std::string(live::kLiveTreeMaxNameBytes / 3, '\xff') + "|\n",
                                    conns_read(""));
        REQUIRE(ok);
        CHECK(note_with(json::parse(ok->body), "text fields were cut").empty());
    }
    SECTION("fields_cut and repeat_pid_nodes describe the nodes shown, not the one dropped at the cut") {
        // Every node shares pid 7 (the first carries the connections, the rest are repeats), has a
        // name over its bound (one cut each) and a fat path, so the 8 MiB bound drops one node.
        const std::string name(live::kLiveTreeMaxNameBytes + 10, 'n');
        const std::string path(live::kLiveTreeMaxPathBytes, 'p');
        std::string tree;
        for (int i = 0; i < 2500; ++i)
            tree += "proc|7|0|" + name + "||" + path + "\n";
        const auto r = render_tree(tree, conns_read("conn|tcp|1.1.1.1|1000|8.8.8.8|443|7\n"));
        REQUIRE(r);
        REQUIRE(r->truncated);
        REQUIRE(r->count > 1000);
        REQUIRE(r->count < 2500);
        const auto d = json::parse(r->body);
        CHECK(note_with(d, "text fields were cut") ==
              "process_tree: " + std::to_string(r->count) + " text fields were cut to their byte bound");
        CHECK(note_with(d, "nodes share a pid").rfind("connections: " + std::to_string(r->count - 1) + " nodes share a pid", 0) == 0);
    }
}

TEST_CASE("order_process_tree: duplicate pids cost no extra stack, and the order and depths are unchanged",
          "[live][json][tree][security]") {
    SECTION("the CH-2 shape: one pid listed many times, each with a distinct parent") {
        // proc|1|0|a ; proc|100+i|1|k ; proc|1|100+i|b : unfixed the walk held about n^2 entries.
        constexpr int n = 800;
        std::string tree = "proc|1|0|a|\n";
        for (int i = 1; i <= n; ++i)
            tree += "proc|" + std::to_string(100 + i) + "|1|k|\n";
        for (int i = 1; i <= n; ++i)
            tree += "proc|1|" + std::to_string(100 + i) + "|b|\n";
        const auto nodes = live::parse_process_tree(tree);
        REQUIRE(nodes.size() == 1 + 2 * n);
        live::ProcessTreeWalkStats st;
        const auto order = live::order_process_tree(nodes, &st);
        CHECK(order.size() == nodes.size()); // every node exactly once
        CHECK(st.max_stack <= nodes.size());
        CHECK(st.pushes <= nodes.size() + 1);
        // The same through the renderer.
        const auto r = render_tree(tree, conns_read(""));
        REQUIRE(r);
        CHECK(r->count == nodes.size());
    }
    SECTION("duplicates of one pid expand its children once; order and depth as before") {
        const auto nodes = live::parse_process_tree("proc|1|0|init|\nproc|4|1|a|\nproc|4|1|a2|\nproc|9|4|kid|\n");
        live::ProcessTreeWalkStats st;
        const auto order = live::order_process_tree(nodes, &st);
        std::vector<std::pair<std::size_t, std::size_t>> got;
        for (const auto& o : order)
            got.emplace_back(nodes[o.index].pid, o.depth);
        using P = std::pair<std::size_t, std::size_t>;
        CHECK(got == std::vector<P>{{1, 0}, {4, 1}, {9, 2}, {4, 1}});
        CHECK(st.pushes == nodes.size());
        CHECK(st.max_stack <= nodes.size());
    }
    SECTION("a doubled list (every row delivered twice) is linear") {
        std::string once;
        for (int i = 1; i <= 500; ++i)
            once += "proc|" + std::to_string(i) + "|" + std::to_string(i / 2) + "|n|\n";
        const auto nodes = live::parse_process_tree(once + once);
        live::ProcessTreeWalkStats st;
        const auto order = live::order_process_tree(nodes, &st);
        CHECK(order.size() == nodes.size());
        CHECK(st.pushes <= nodes.size());
        CHECK(st.max_stack <= nodes.size());
    }
    SECTION("all rows one pid with ppid 0, and self-parent duplicates") {
        std::string same, self;
        for (int i = 0; i < 1000; ++i) {
            same += "proc|3|0|n|\n";
            self += "proc|3|3|n|\n";
        }
        for (const auto& in : {same, self}) {
            const auto nodes = live::parse_process_tree(in);
            live::ProcessTreeWalkStats st;
            CHECK(live::order_process_tree(nodes, &st).size() == 1000);
            CHECK(st.max_stack <= nodes.size());
        }
    }
}
