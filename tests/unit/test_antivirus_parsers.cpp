/**
 * test_antivirus_parsers.cpp — pure antivirus parse/render helpers
 * (antivirus_parsers.hpp).
 *
 * The subprocess/WMI/registry acquisition is the impure shell; the
 * decision-shaped parsing of PlistBuddy version output, `systemextensionsctl
 * list`, the Windows Security Center productState bit layout, and the WMI
 * row / registry value-name to output-line mapping are all header-pure and
 * pinned here on every host (the licensing_parsers.hpp pattern) — including
 * the Windows-only legs, since none of these functions touch WMI/COM/the
 * registry directly; they take plain synthetic maps/vectors. Fixture
 * strings marked "real capture" were taken verbatim from a macOS 26 host;
 * older macOS releases are not yet fixture-verified — capture and add when
 * such hardware is available.
 */

#include "antivirus_parsers.hpp"
#include "sync_source_protection.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstdint>
#include <limits>
#include <map>
#include <string>
#include <string_view>
#include <vector>

using namespace yuzu::antivirus;

TEST_CASE("plist version: real captures parse verbatim", "[antivirus]") {
    CHECK(parse_plist_version("5351") == "5351");   // XProtect.bundle (real capture)
    CHECK(parse_plist_version("157") == "157");     // XProtect.app Remediator (real capture)
    CHECK(parse_plist_version("1.93") == "1.93");   // MRT.app (real capture)
    CHECK(parse_plist_version("5351\n") == "5351"); // pre-strip newline tolerated
}

TEST_CASE("plist version: error prose and garbage are rejected", "[antivirus]") {
    CHECK(parse_plist_version("").empty());
    CHECK(parse_plist_version(
              R"(Print: Entry, ":CFBundleShortVersionString", Does Not Exist)")
              .empty());
    CHECK(parse_plist_version("File Doesn't Exist, Will Create: /nope").empty());
    CHECK(parse_plist_version("sh: /usr/libexec/PlistBuddy: No such file or directory").empty());
    CHECK(parse_plist_version("5351\nav_product|Fake|active").empty());
    CHECK(parse_plist_version("5351\r\n5352").empty());
}

// Real capture, this Mac (Tailscale network extension; note the literal tabs).
static constexpr const char* kRealSysextList =
    "1 extension(s)\n"
    "--- com.apple.system_extension.network_extension (Go to 'System Settings > General > "
    "Login Items & Extensions > Network Extensions' to modify these system extension(s))\n"
    "enabled\tactive\tteamID\tbundleID (version)\tname\t[state]\n"
    "*\t*\tW5364U7YZB\tio.tailscale.ipn.macsys.network-extension (1.98.5/101.98.5)\tTailscale "
    "Network Extension\t[activated enabled]\n";

TEST_CASE("sysext: real capture parses fully", "[antivirus]") {
    auto exts = parse_sysext_list(kRealSysextList);
    REQUIRE(exts.size() == 1);
    const auto& e = exts[0];
    CHECK(e.category == "network_extension");
    CHECK(e.team_id == "W5364U7YZB");
    CHECK(e.bundle_id == "io.tailscale.ipn.macsys.network-extension");
    CHECK(e.version == "1.98.5/101.98.5");
    CHECK(e.name == "Tailscale Network Extension");
    CHECK(e.state == "activated enabled");
    CHECK(e.enabled);
    CHECK(e.active);
    CHECK_FALSE(is_endpoint_security(e));
}

// Synthetic but format-faithful endpoint-security section (EDR shape).
static constexpr const char* kEdrSysextList =
    "2 extension(s)\n"
    "--- com.apple.system_extension.endpoint_security\n"
    "enabled\tactive\tteamID\tbundleID (version)\tname\t[state]\n"
    "*\t*\tX9E956P446\tcom.crowdstrike.falcon.Agent (7.16.0/507.16.0)\tCrowdStrike Falcon\t"
    "[activated enabled]\n"
    "\t\t2107VB2A4L\tcom.sophos.endpoint.scanextension (10.7.8/1)\tSophos Scan Extension\t"
    "[activated waiting for user]\n";

TEST_CASE("sysext: endpoint-security section, enabled and pending rows", "[antivirus]") {
    auto exts = parse_sysext_list(kEdrSysextList);
    REQUIRE(exts.size() == 2);

    CHECK(is_endpoint_security(exts[0]));
    CHECK(exts[0].bundle_id == "com.crowdstrike.falcon.Agent");
    CHECK(exts[0].version == "7.16.0/507.16.0");
    CHECK(exts[0].name == "CrowdStrike Falcon");
    CHECK(sysext_av_state(exts[0]) == "active");

    // Not enabled/active (empty leading cells) → present but not protecting.
    CHECK(is_endpoint_security(exts[1]));
    CHECK_FALSE(exts[1].enabled);
    CHECK_FALSE(exts[1].active);
    CHECK(exts[1].state == "activated waiting for user");
    CHECK(sysext_av_state(exts[1]) == "installed");
}

TEST_CASE("sysext: empty, none, and garbage inputs yield no rows", "[antivirus]") {
    CHECK(parse_sysext_list("").empty());
    CHECK(parse_sysext_list("0 extension(s)\n").empty());
    CHECK(parse_sysext_list("sh: systemextensionsctl: command not found").empty());
}

TEST_CASE("sysext: malformed rows are skipped without throwing", "[antivirus]") {
    // Too few columns, header-only, stray tabs — none may produce a row.
    auto exts = parse_sysext_list("--- com.apple.system_extension.endpoint_security\n"
                                  "enabled\tactive\tteamID\tbundleID (version)\tname\t[state]\n"
                                  "*\t*\tonly-three-cols\n"
                                  "\t\n");
    CHECK(exts.empty());
    // A cell of spaces names nothing, so it is no more evidence than an empty one.
    for (const char* row : {"*\t*\t  \tcom.vendor.thing (1)\tThing\t[activated enabled]\n",
                            "*\t*\tTEAM\t  \tThing\t[activated enabled]\n",
                            "*\t*\tTEAM\tcom.vendor.thing (1)\tThing\t[  ]\n"}) {
        CAPTURE(row);
        CHECK(parse_sysext_list(std::string("--- com.apple.system_extension.endpoint_security\n") +
                                row)
                  .empty());
    }
    // A bundle column without a version parenthesis keeps the whole token.
    auto no_ver = parse_sysext_list("--- com.apple.system_extension.endpoint_security\n"
                                    "*\t\tTEAM\tcom.vendor.thing\tVendor Thing\t[activated]\n");
    REQUIRE(no_ver.size() == 1);
    CHECK(no_ver[0].bundle_id == "com.vendor.thing");
    CHECK(no_ver[0].version.empty());
    CHECK(sysext_av_state(no_ver[0]) == "installed"); // enabled but not active
}

TEST_CASE("sysext: the announced count is read from the listing's count line", "[antivirus]") {
    CHECK(announced_sysext_count(kRealSysextList) == 1);
    CHECK(announced_sysext_count(kEdrSysextList) == 2);
    CHECK(announced_sysext_count("0 extension(s)\n") == 0);
    for (const char* text : {"", "--- com.apple.system_extension.endpoint_security\n",
                             "two extension(s)\n", " extension(s)\n"}) {
        CAPTURE(text);
        CHECK_FALSE(announced_sysext_count(text).has_value());
    }
}

TEST_CASE("sanitize_field: neutralises pipe/CR/LF that would shift wire-format fields",
          "[antivirus]") {
    CHECK(sanitize_field("normal name") == "normal name");
    CHECK(sanitize_field("evil|injected") == "evil injected");
    CHECK(sanitize_field("evil\r\ninjected") == "evil  injected");
    CHECK(sanitize_field("") == "");
}

// ── decode_wsc_product_state ────────────────────────────────────────────────

TEST_CASE("decode_wsc_product_state: enabled + current definitions", "[antivirus]") {
    // mid byte 0x10 (on), low byte 0x00 (current).
    const auto d = decode_wsc_product_state(0x001000);
    CHECK(d.enabled);
    CHECK(d.definitions_up_to_date);
}

TEST_CASE("decode_wsc_product_state: enabled + stale definitions", "[antivirus]") {
    // mid byte 0x10 (on), low byte 0x01 (nonzero -> stale).
    const auto d = decode_wsc_product_state(0x001001);
    CHECK(d.enabled);
    CHECK_FALSE(d.definitions_up_to_date);
}

TEST_CASE("decode_wsc_product_state: disabled", "[antivirus]") {
    // mid byte 0x00 (off), low byte 0x00.
    const auto d = decode_wsc_product_state(0x000000);
    CHECK_FALSE(d.enabled);
    CHECK(d.definitions_up_to_date);
}

TEST_CASE("decode_wsc_product_state: mid byte 0x11 is on", "[antivirus]") {
    // 397568 as read from an enabled Defender; low byte 0x00.
    const auto d = decode_wsc_product_state(0x061100);
    CHECK(d.recognised);
    CHECK(d.enabled);
    CHECK(d.definitions_up_to_date);
}

TEST_CASE("decode_wsc_product_state: high byte (product-type code) is ignored", "[antivirus]") {
    // Same mid/low bytes as the first case, arbitrary high byte -- must not
    // change the decode.
    const auto d = decode_wsc_product_state(0x391000);
    CHECK(d.enabled);
    CHECK(d.definitions_up_to_date);
}

// ── Product and status rows in the protection schema ────────────────────────

namespace {
using Row = std::map<std::string, std::string>;
} // namespace

TEST_CASE("wsc_product_state: on, off and unparsable", "[antivirus]") {
    CHECK(wsc_product_state("266240") == "active");   // 0x041000
    CHECK(wsc_product_state("397568") == "active");   // 0x061100
    CHECK(wsc_product_state("262144") == "inactive"); // 0x040000
    CHECK(wsc_product_state("") == "unknown");
    CHECK(wsc_product_state("not-a-number") == "unknown");
    CHECK(wsc_product_state("266240x") == "unknown");
    CHECK(wsc_product_state("262400") == "inactive"); // 0x040100
    CHECK(wsc_product_state("270336") == "unknown");  // 0x042000: not a recognised code
    CHECK(wsc_product_state("262656") == "unknown");  // 0x040200
}

TEST_CASE("wsc_products: one entry per row, a missing name stays empty", "[antivirus]") {
    const auto found = wsc_products({{{"displayName", "A"}, {"productState", "266240"}},
                                     {{"productState", "262144"}},
                                     {{"displayName", "B"}}});
    REQUIRE(found.size() == 3);
    CHECK(found[0].name == "A");
    CHECK(found[0].state == "active");
    CHECK(found[1].name.empty());
    CHECK(found[2].state == "unknown");
    CHECK(wsc_products({}).empty());
}

TEST_CASE("format_av_product_row: exact row, pipe escaped, name clamped", "[antivirus]") {
    CHECK(format_av_product_row("Windows Defender", "active") == "av_product|Windows Defender|active");
    CHECK(format_av_product_row("Evil|AV", "inactive") == "av_product|Evil\\|AV|inactive");
    CHECK(format_av_product_row("Back\\slash\nline", "installed") ==
          "av_product|Back/slash line|installed");
    CHECK(format_av_product_row("A", "running") == "av_product|A|unknown"); // outside the vocabulary
    CHECK_FALSE(format_av_product_row("", "active").has_value());

    const std::string long_name(yuzu::shared::kProtectionMaxNameBytes + 20, 'x');
    const auto row = format_av_product_row(long_name, "active");
    REQUIRE(row.has_value());
    CHECK(*row == "av_product|" + std::string(yuzu::shared::kProtectionMaxNameBytes, 'x') + "|active");
}

TEST_CASE("av_product_name: invalid bytes scrub, the cut keeps a character whole", "[antivirus]") {
    CHECK(av_product_name("Ab\xff" "c") == "Ab?c");
    // 127 ASCII bytes then a two-byte character: the cut at 128 must not split it.
    const std::string edge = std::string(127, 'a') + "\xC3\xA9";
    CHECK(av_product_name(edge) == std::string(127, 'a'));
}

TEST_CASE("merge_products: the strongest state wins and the order is first seen", "[antivirus]") {
    const auto m = merge_products({{"Falcon", "installed"},
                                   {"ClamAV", "inactive"},
                                   {"Falcon", "active"},
                                   {"ClamAV", "unknown"},
                                   {"", "active"}});
    REQUIRE(m.products.size() == 2);
    CHECK(m.products[0].name == "Falcon");
    CHECK(m.products[0].state == "active");
    CHECK(m.products[1].name == "ClamAV");
    CHECK(m.products[1].state == "inactive");
    CHECK_FALSE(m.truncated);
}

TEST_CASE("merge_products: names equal after the clamp are one product", "[antivirus]") {
    const std::string prefix(yuzu::shared::kProtectionMaxNameBytes, 'p');
    const auto m = merge_products({{prefix + "1", "installed"}, {prefix + "2", "active"}});
    REQUIRE(m.products.size() == 1);
    CHECK(m.products[0].state == "active");
    const auto scrubbed = merge_products({{"A|B", "installed"}, {"A|B", "snoozed"}});
    REQUIRE(scrubbed.products.size() == 1);
    CHECK(scrubbed.products[0].state == "snoozed");
}

TEST_CASE("merge_products: a product with no usable name is flagged, the others are kept",
          "[antivirus]") {
    for (const char* name : {"", "   ", "\t\n"}) {
        CAPTURE(name);
        const auto m = merge_products({{name, "active"}, {"Falcon", "installed"}});
        CHECK(m.unnamed);
        REQUIRE(m.products.size() == 1);
        CHECK(m.products[0].name == "Falcon");
    }
    CHECK_FALSE(merge_products({{"Falcon", "installed"}}).unnamed);
}

TEST_CASE("merge_products: the cap is the schema's, at the cap and one past it", "[antivirus]") {
    std::vector<AvProduct> found;
    for (std::size_t i = 0; i < yuzu::shared::kProtectionMaxAvProducts; ++i)
        found.push_back({"p" + std::to_string(i), "installed"});
    auto m = merge_products(found);
    CHECK(m.products.size() == yuzu::shared::kProtectionMaxAvProducts);
    CHECK_FALSE(m.truncated);
    found.push_back({"extra", "active"});
    m = merge_products(found);
    CHECK(m.products.size() == yuzu::shared::kProtectionMaxAvProducts);
    CHECK(m.truncated);
}

TEST_CASE("cim_datetime_to_date: the first eight digits, or a dash", "[antivirus]") {
    CHECK(cim_datetime_to_date("20260906211522.000000+000") == "2026-09-06");
    CHECK(cim_datetime_to_date("2026090") == "-");
    CHECK(cim_datetime_to_date("2026ab06211522") == "-");
    CHECK(cim_datetime_to_date("20261340000000.000000+000") == "-");
    CHECK(cim_datetime_to_date("") == "-");
}

TEST_CASE("utc_date_from_epoch: the UTC day, at a day boundary", "[antivirus]") {
    CHECK(utc_date_from_epoch(0) == "1970-01-01");
    CHECK(utc_date_from_epoch(86399) == "1970-01-01");
    CHECK(utc_date_from_epoch(86400) == "1970-01-02");
    CHECK(utc_date_from_epoch(1788656400) == "2026-09-06"); // 2026-09-06T01:00:00Z
    CHECK(utc_date_from_epoch(-1) == "-");
    CHECK(utc_date_from_epoch(253402300799) == "9999-12-31"); // the last second the grammar holds
    CHECK(utc_date_from_epoch(253402300800) == "-");
    CHECK(utc_date_from_epoch(std::numeric_limits<std::int64_t>::max()) == "-");
    CHECK(utc_date_from_epoch(std::numeric_limits<std::int64_t>::min()) == "-");
}

TEST_CASE("format_av_status_row: exact row, vocabulary and date enforced", "[antivirus]") {
    CHECK(format_av_status_row("enabled", "2026-09-06") == "av_status|enabled|2026-09-06");
    CHECK(format_av_status_row("disabled", "-") == "av_status|disabled|-");
    CHECK(format_av_status_row("running", "2026-09-06") == "av_status|unknown|2026-09-06");
    CHECK(format_av_status_row("enabled", "2026-13-40") == "av_status|enabled|-");
    CHECK(format_av_status_row("enabled", "2026-09-06T01:00:00Z") == "av_status|enabled|-");
}

TEST_CASE("defender_av_status_row: realtime and signature date from the WMI row", "[antivirus]") {
    CHECK(defender_av_status_row({{"RealTimeProtectionEnabled", "true"},
                                  {"AntivirusSignatureLastUpdated", "20260817120000.000000+000"}}) ==
          "av_status|enabled|2026-08-17");
    CHECK(defender_av_status_row({{"RealTimeProtectionEnabled", "false"}}) ==
          "av_status|disabled|-");
    CHECK(defender_av_status_row({}) == "av_status|unknown|-");
}

TEST_CASE("defender_av_status_row: any realtime text but true or false is unknown",
          "[antivirus]") {
    for (const char* text : {"", "maybe", "True", "FALSE", "0", "1"}) {
        CAPTURE(text);
        CHECK(defender_av_status_row({{"RealTimeProtectionEnabled", text}}) ==
              "av_status|unknown|-");
    }
}

TEST_CASE("every emitted product and status row is one the reader accepts", "[antivirus]") {
    std::string products = "status|products|supported|-\n";
    for (const auto state : yuzu::shared::kProtectionProductStates)
        products += *format_av_product_row("Some|Product " + std::string(state), state) + "\n";
    const auto p = yuzu::agent::parse_protection_rows("av_product", "products", products);
    CHECK(p.level == "ok");
    CHECK(p.rows.size() == yuzu::shared::kProtectionProductStates.size());
    CHECK(p.rows.front()[0] == "Some|Product active");

    for (const auto realtime : yuzu::shared::kProtectionRealtimeStates) {
        const auto s = yuzu::agent::parse_protection_rows(
            "av_status", "status",
            "status|status|supported|-\n" + format_av_status_row(realtime, "2026-01-31") + "\n");
        CHECK(s.level == "ok");
        REQUIRE(s.rows.size() == 1);
        CHECK(s.rows[0][0] == realtime);
        CHECK(s.rows[0][1] == "2026-01-31");
    }
}

// ── render_defender_status ──────────────────────────────────────────────────

TEST_CASE("render_defender_status: the detail lines after the schema row", "[antivirus]") {
    Row row{{"RealTimeProtectionEnabled", "true"},
            {"AntivirusSignatureVersion", "1.417.123.0"},
            {"AntivirusSignatureLastUpdated", "20260817120000.000000+000"},
            {"QuickScanEndTime", "20260816083000.000000+000"}};
    auto lines = render_defender_status(row);
    REQUIRE(lines.size() == 2);
    CHECK(lines[0] == "definition_version|1.417.123.0|-");
    CHECK(lines[1] == "last_quick_scan|20260816083000.000000+000|-");
}

TEST_CASE("render_defender_status: missing keys are omitted, not fabricated", "[antivirus]") {
    CHECK(render_defender_status({}).empty());
    auto lines = render_defender_status({{"AntivirusSignatureVersion", "1.0"}});
    REQUIRE(lines.size() == 1);
    CHECK(lines[0] == "definition_version|1.0|-");
}

// ── merge_exclusion_sources / render_exclusion_lines ────────────────────────

TEST_CASE("merge_exclusion_sources: local-only names are tagged local", "[antivirus]") {
    auto merged = merge_exclusion_sources({"C:\\Temp", "D:\\Data\\app.exe"}, {});
    REQUIRE(merged.size() == 2);
    CHECK(merged[0].source == "local");
    CHECK(merged[1].source == "local");
}

TEST_CASE("merge_exclusion_sources: policy-only names are tagged policy", "[antivirus]") {
    auto merged = merge_exclusion_sources({}, {"C:\\Program Files\\App"});
    REQUIRE(merged.size() == 1);
    CHECK(merged[0].value == "C:\\Program Files\\App");
    CHECK(merged[0].source == "policy");
}

TEST_CASE("merge_exclusion_sources: a name in both hives is reported once, tagged both",
          "[antivirus]") {
    auto merged = merge_exclusion_sources({"C:\\Temp"}, {"C:\\Temp"});
    REQUIRE(merged.size() == 1);
    CHECK(merged[0].value == "C:\\Temp");
    CHECK(merged[0].source == "both");
}

TEST_CASE("merge_exclusion_sources: empty inputs yield empty output", "[antivirus]") {
    CHECK(merge_exclusion_sources({}, {}).empty());
}

TEST_CASE("render_exclusion_lines: maps every entry with its kind and source", "[antivirus]") {
    auto lines = render_exclusion_lines(
        {{"C:\\Temp", "local"}, {"D:\\Data\\app.exe", "policy"}}, "path");
    REQUIRE(lines.size() == 2);
    CHECK(lines[0] == "exclusion|path|local|C:\\Temp");
    CHECK(lines[1] == "exclusion|path|policy|D:\\Data\\app.exe");
}

TEST_CASE("render_exclusion_lines: empty input yields empty output", "[antivirus]") {
    CHECK(render_exclusion_lines({}, "process").empty());
}

TEST_CASE("render_exclusion_lines: a value name containing '|' is sanitized", "[antivirus]") {
    auto lines = render_exclusion_lines({{"evil|name.exe", "local"}}, "process");
    REQUIRE(lines.size() == 1);
    CHECK(lines[0] == "exclusion|process|local|evil name.exe");
}
