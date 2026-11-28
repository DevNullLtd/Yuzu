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
#include <set>
#include <string>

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
    // process_tree and services are real dashboard kinds with no renderer in this unit.
    CHECK_FALSE(live::live_result_json("process_tree", "proc|1|a|b|c|d\n"));
    CHECK_FALSE(live::live_result_json("services", ""));
    CHECK_FALSE(live::live_result_json("", ""));
    CHECK_FALSE(live::live_result_json("UPTIME", ""));
    CHECK_FALSE(live::live_result_json("nope", "proc|1|a\n"));
}

TEST_CASE("live_result_json: every rest_v1 kind renders, and the kinds with no renderer are exactly the typed dashboard kinds",
          "[live][json]") {
    // If a kind is flagged rest_v1 in live_model without teaching the builder, this fails.
    for (const auto& kind : live::dashboard_kind_tokens()) {
        CAPTURE(kind);
        if (live::resolve_rest_kind(kind))
            CHECK(live::live_result_json(kind, ""));
    }
    // The renderers: uptime, processes, disk and every generic (`columns`) kind. Exactly these
    // typed kinds have none yet.
    std::set<std::string> none;
    for (const auto& kind : live::dashboard_kind_tokens())
        if (!live::live_result_json(kind, ""))
            none.insert(kind);
    CHECK(none == std::set<std::string>{"process_tree", "services", "users", "netconfig", "arp",
                                        "dns_cache", "listening", "connections",
                                        "capture_sources"});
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
    for (const char* kind : {"hw_drivers", "battery", "thermal", "smart", "volumes"}) {
        CAPTURE(kind);
        const auto lk = live::resolve_dashboard_kind(kind);
        REQUIRE(lk);
        const auto with_line = live::live_result_json(kind, "warning|nothing to report\n");
        CHECK_FALSE(with_line->empty);
        CHECK(with_line->count == 0);
        // A device that wrote NO line at all is not a normal empty answer: every plugin leg writes at
        // least one line (a data row, a sentinel or a status row), so a terminal success with no
        // output did not answer the question. This used to be a 200 with count 0 on these five kinds;
        // both surfaces now answer it as device_error.
        CHECK(live::live_result_json(kind, "")->empty);
        CHECK(live::live_result_json(kind, "\n\r\n")->empty);
        CHECK(live::live_result_json(kind, "")->count == 0);
    }
    // The flag is the table's, not a literal here.
    for (const char* kind : {"hw_drivers", "battery", "thermal", "smart", "volumes"})
        CHECK(live::resolve_dashboard_kind(kind)->empty_is_normal);
    for (const char* kind : {"hw_disks", "hw_memory", "hw_processors", "disk", "uptime", "processes"})
        CHECK_FALSE(live::resolve_dashboard_kind(kind)->empty_is_normal);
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
        const auto def = live::live_result_json(token, line);
        REQUIRE(def);
        const auto j = json::parse(def->body);
        REQUIRE(j.contains("result_status"));
        CHECK(j["result_status"] == "undeclared");
        // Position: kind first, result_status second (the body is ordered).
        CHECK(def->body.find(R"({"kind":")" + token + R"(","result_status":")") == 0);
        for (const auto status : live::kAllLiveResultStatuses) {
            const auto r = live::live_result_json(token, line, 0, status);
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
