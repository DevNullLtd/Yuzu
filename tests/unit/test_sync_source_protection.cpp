// Protection daily-sync tests (ADR-0016): the row schema validators, the answer parser, the typed
// result precedence, the report blob and the source's bounded collection. Pure: every plugin
// answer is a fixture string or a fake descriptor, every bounded call is a scripted runner, and
// nothing here waits on a clock.

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include "bounded_collectors.hpp"
#include "services_parsers.hpp" // the services plugin's `svc|` row writers
#include "sync_canonical.hpp" // sha256_hex
#include "sync_scheduler.hpp"
#include "sync_source_protection.hpp"

#include <bitlocker_linux_parsers.hpp>
#include <bitlocker_macos_leg.hpp>
#include <bitlocker_windows_wmi.hpp>
#include <constraint_accumulator.hpp>
#include <inventory_status_row.hpp>
#include "antivirus_parsers.hpp"

#include <protection_row_schema.hpp>
#include <yuzu/plugin.h>

#include <array>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace yuzu::shared;
using yuzu::agent::parse_protection_rows;
using yuzu::agent::ProtectionSection;
using yuzu::agent::protection_section_of;
using yuzu::agent::LocalDispatcher;
using yuzu::agent::render_protection_blob;
using yuzu::agent::kProtectionWorstCaseBlobBytes;
using yuzu::agent::CollectorCallResult;
using yuzu::agent::SyncScheduler;
using yuzu::agent::CollectorEnabledSet;
using yuzu::agent::CollectorRunner;
using yuzu::agent::CollectorWorkers;
using yuzu::agent::kProtectionActionLimit;
using yuzu::agent::make_protection_source;
using yuzu::agent::ProtectionPlugins;
using yuzu::shared::BoundedCallStatus;

TEST_CASE("protection schema: volume ids a plugin may report", "[sync][protection][schema]") {
    const auto id = GENERATE(as<std::string>{}, "C:", "z:", "sda3", "dm-0", "disk3s1",
                             "nvme0n1p3", "8d3c0f1a-52b6-4c1e-9a3f-0b7d2e1c4a55",
                             std::string(64, 'a'));
    CHECK(protection_volume_id_ok(id));
}

TEST_CASE("protection schema: volume ids that are paths, labels or too long are refused",
          "[sync][protection][schema]") {
    const auto id = GENERATE(as<std::string>{}, "/Volumes/x", "\\\\?\\Volume{1}\\",
                             "C:\\Users\\x", "\\\\server\\share", "C:foo", "a:b", "..", ".",
                             "-dash", "my disk", "", std::string(65, 'a'), "C:/", "a/b");
    CHECK_FALSE(protection_volume_id_ok(id));
}

TEST_CASE("protection schema: a definitions date is a real calendar date",
          "[sync][protection][schema]") {
    CHECK(protection_date_ok("2026-12-01"));
    CHECK(protection_date_ok("2024-02-29"));
    CHECK_FALSE(protection_date_ok("2026-02-31"));
    CHECK_FALSE(protection_date_ok("2025-02-29"));
    CHECK_FALSE(protection_date_ok("2026-13-01"));
    CHECK_FALSE(protection_date_ok("2026-12-01T10:00:00Z")); // a timestamp
    CHECK_FALSE(protection_date_ok("2026-12-01 10:00"));     // a scan-time shape
    CHECK_FALSE(protection_date_ok("1969-12-31"));
    CHECK_FALSE(protection_date_ok("+026-12-01"));
    CHECK_FALSE(protection_date_ok("2026/12/01"));
    CHECK_FALSE(protection_date_ok(""));
}

TEST_CASE("protection schema: method and reason shapes", "[sync][protection][schema]") {
    CHECK(protection_method_ok("-")); // the plugin names no method
    CHECK(protection_method_ok("xts_aes_128"));
    CHECK(protection_method_ok("aes_xts_plain64"));
    CHECK(protection_method_ok(std::string(32, 'm')));
    CHECK_FALSE(protection_method_ok(std::string(33, 'm')));
    CHECK_FALSE(protection_method_ok(""));
    CHECK_FALSE(protection_method_ok("--"));
    CHECK_FALSE(protection_method_ok("XTS_AES_128")); // one lower-case token per method
    CHECK_FALSE(protection_method_ok("xts-aes-128"));
    CHECK_FALSE(protection_method_ok("xts aes"));
    CHECK_FALSE(protection_method_ok(" lead"));
    CHECK_FALSE(protection_method_ok("a|b"));
    CHECK_FALSE(protection_method_ok("a\x1f" "b"));

    CHECK(protection_reason_ok("-"));
    CHECK(protection_reason_ok("agent:rows_dropped=3"));
    CHECK(protection_reason_ok("host:output_dropped,x.y_z"));
    CHECK(protection_reason_ok(std::string(64, 'r')));
    CHECK_FALSE(protection_reason_ok(std::string(65, 'r')));
    CHECK_FALSE(protection_reason_ok(""));
    CHECK_FALSE(protection_reason_ok("a b"));
    CHECK_FALSE(protection_reason_ok("a|b"));
    CHECK_FALSE(protection_reason_ok("a\x1f" "b"));
    CHECK_FALSE(protection_reason_ok("a\x1e" "b"));
    CHECK_FALSE(protection_reason_ok("a\nb"));
}

TEST_CASE("protection schema: the closed vocabularies", "[sync][protection][schema]") {
    CHECK(protection_in(kProtectionLevels, "ok"));
    CHECK(protection_in(kProtectionLevels, "permission_denied"));
    CHECK_FALSE(protection_in(kProtectionLevels, "OK"));
    for (const char* v : {"active", "snoozed", "inactive", "installed", "unknown"})
        CHECK(protection_in(kProtectionProductStates, v));
    for (const char* v : {"enabled", "disabled", "running", ""})
        CHECK_FALSE(protection_in(kProtectionProductStates, v));
    for (const char* v : {"enabled", "disabled", "unknown"})
        CHECK(protection_in(kProtectionRealtimeStates, v));
    for (const char* v :
         {"encrypted", "suspended", "encrypting", "decrypting", "not_encrypted", "unknown"})
        CHECK(protection_in(kProtectionEncryptionStates, v));
    for (const char* v : {"decrypted", "paused", ""})
        CHECK_FALSE(protection_in(kProtectionEncryptionStates, v));
}

TEST_CASE("protection schema: watched service names and states", "[sync][protection][schema]") {
    for (const std::string& name :
         {std::string("sshd"), std::string("sshd.service"), std::string("getty@tty1"),
          std::string("com.example.agent"), std::string("SQL Server"),
          std::string("MSSQL$SQLEXPRESS"), std::string("a:b_c-d"), std::string(96, 'n')}) {
        CAPTURE(name);
        CHECK(protection_service_name_ok(name));
    }
    for (const std::string& name : {std::string{}, std::string(97, 'n'), std::string(" sshd"),
                                    std::string("sshd "), std::string("a|b"), std::string("a=b"),
                                    std::string("a\\b"), std::string("a/b"), std::string("a\nb"),
                                    std::string("a\x1f"
                                                "b"),
                                    std::string("a\0b", 3), std::string("caf\xc3\xa9")}) {
        CAPTURE(name);
        CHECK_FALSE(protection_service_name_ok(name));
    }
    CHECK(kProtectionMaxWatchedServices == 16);
}

// ── antivirus answers ───────────────────────────────────────────────────────

namespace {
using Rows = std::vector<std::vector<std::string>>;

ProtectionSection parse_products(const std::string& text) {
    return parse_protection_rows("av_product", "products", text);
}
ProtectionSection parse_status(const std::string& text) {
    return parse_protection_rows("av_status", "status", text);
}
constexpr const char* kProductsOk = "status|products|supported|-\n";
constexpr const char* kStatusOk = "status|status|supported|-\n";
} // namespace

TEST_CASE("protection parse: a product name with an escaped pipe survives split and unescape",
          "[sync][protection][parse]") {
    const auto s = parse_products(std::string(kProductsOk) + "av_product|Acme\\|Guard|active\n");
    REQUIRE(s.level == "ok");
    REQUIRE(s.rows == Rows{{"Acme|Guard", "active"}});
}

TEST_CASE("protection parse: every product state and realtime state is accepted",
          "[sync][protection][parse]") {
    for (const auto st : kProtectionProductStates) {
        const auto s =
            parse_products(std::string(kProductsOk) + "av_product|P|" + std::string(st) + "\n");
        CHECK(s.level == "ok");
        CHECK(s.rows == Rows{{"P", std::string(st)}});
    }
    for (const auto st : kProtectionRealtimeStates) {
        const auto s =
            parse_status(std::string(kStatusOk) + "av_status|" + std::string(st) + "|2026-12-01\n");
        CHECK(s.level == "ok");
        CHECK(s.rows == Rows{{std::string(st), "2026-12-01"}});
    }
    const auto no_date = parse_status(std::string(kStatusOk) + "av_status|enabled|-\n");
    CHECK(no_date.rows == Rows{{"enabled", "-"}});
}

TEST_CASE("protection parse: a name is clamped at 128 bytes after the unescape",
          "[sync][protection][parse]") {
    const std::string at(128, 'n');
    const auto exact = parse_products(std::string(kProductsOk) + "av_product|" + at + "|active\n");
    REQUIRE(exact.level == "ok");
    CHECK(exact.rows.front().front() == at);
    const auto over =
        parse_products(std::string(kProductsOk) + "av_product|" + at + "n|active\n");
    REQUIRE(over.level == "ok");
    CHECK(over.rows.front().front() == at);
}

TEST_CASE("protection parse: out-of-vocabulary and malformed rows drop the section's rows",
          "[sync][protection][parse]") {
    const auto bad_state = parse_products(std::string(kProductsOk) +
                                          "av_product|A|active\nav_product|B|bogus\n");
    CHECK(bad_state.level == "unavailable");
    CHECK(bad_state.reason == "agent:rows_dropped=1");
    CHECK(bad_state.rows.empty());

    const auto bad_date = parse_status(std::string(kStatusOk) + "av_status|enabled|2026-02-31\n");
    CHECK(bad_date.reason == "agent:rows_dropped=1");
    const auto stamp =
        parse_status(std::string(kStatusOk) + "av_status|enabled|2026-12-01T10:00:00Z\n");
    CHECK(stamp.reason == "agent:rows_dropped=1");
    const auto extra = parse_products(std::string(kProductsOk) + "av_product|A|active|x\n");
    CHECK(extra.reason == "agent:rows_dropped=1");
    const auto empty_name = parse_products(std::string(kProductsOk) + "av_product||active\n");
    CHECK(empty_name.reason == "agent:rows_dropped=1");
}

TEST_CASE("protection parse: the same product twice drops the section's rows",
          "[sync][protection][parse]") {
    for (const char* second : {"av_product|Dup|active\n", "av_product|Dup|inactive\n"}) {
        const auto s = parse_products(std::string(kProductsOk) + "av_product|Dup|active\n" + second);
        CHECK(s.level == "unavailable");
        CHECK(s.reason == "agent:rows_dropped=1");
        CHECK(s.rows.empty());
    }
}

TEST_CASE("protection parse: two av_status rows give the same result in either order",
          "[sync][protection][parse]") {
    const auto ab = parse_status(std::string(kStatusOk) +
                                 "av_status|enabled|2026-12-01\nav_status|disabled|-\n");
    const auto ba = parse_status(std::string(kStatusOk) +
                                 "av_status|disabled|-\nav_status|enabled|2026-12-01\n");
    CHECK(ab.level == "unavailable");
    CHECK(ab.reason == "agent:rows_dropped=1");
    CHECK(ab.rows.empty());
    CHECK(ab.level == ba.level);
    CHECK(ab.reason == ba.reason);
    CHECK(ab.rows == ba.rows);
}

TEST_CASE("protection parse: the product row cap holds at 16 and refuses 17",
          "[sync][protection][parse]") {
    const auto answer = [](int n) {
        std::string t = kProductsOk;
        for (int i = 0; i < n; ++i)
            t += "av_product|P" + std::to_string(i) + "|active\n";
        return t;
    };
    const auto at = parse_products(answer(16));
    CHECK(at.level == "ok");
    CHECK(at.rows.size() == 16);
    const auto over = parse_products(answer(17));
    CHECK(over.level == "unavailable");
    CHECK(over.reason == "agent:row_cap");
    CHECK(over.rows.empty());
}

TEST_CASE("protection parse: exactly one status row is required", "[sync][protection][parse]") {
    const auto none = parse_products("av_product|A|active\n");
    CHECK(none.level == "unavailable");
    CHECK(none.reason == "agent:no_status_row");
    CHECK(none.rows.empty());
    const auto two = parse_products(std::string(kProductsOk) + kProductsOk + "av_product|A|active\n");
    CHECK(two.level == "unavailable");
    CHECK(two.reason == "agent:bad_status");
    CHECK(two.rows.empty());
    const auto other_action = parse_products("status|status|supported|-\nav_product|A|active\n");
    CHECK(other_action.reason == "agent:no_status_row");
    const auto bad = parse_products("status|products|maybe|-\nav_product|A|active\n");
    CHECK(bad.level == "unavailable");
    CHECK(bad.reason == "agent:bad_status");
    CHECK(bad.rows.empty());
    // A status row of the wrong width is a bad status, with or without data rows.
    // A full valid status row followed by a short same-action row with no data rows is refused
    // too, not read as the valid row alone.
    for (const std::string text :
         {std::string("status|products|supported\n"), std::string("status|products\n"),
          std::string("status|products|supported\nav_product|A|active\n"),
          std::string(kProductsOk) + "status|products\n"}) {
        const auto narrow = parse_products(text);
        CHECK(narrow.level == "unavailable");
        CHECK(narrow.reason == "agent:bad_status");
        CHECK(narrow.rows.empty());
    }
}

TEST_CASE("protection parse: a status row with a field past the fourth is a bad status",
          "[sync][protection][parse]") {
    for (const std::string text :
         {std::string("status|products|supported|-|extra\nav_product|A|active\n"),
          std::string("status|products|supported|-|a|b|c|d\nav_product|A|active\n"),
          std::string("status|products|constrained|deadline|extra\n"),
          std::string(kProductsOk) + "status|products|supported|-|extra\n"}) {
        CAPTURE(text);
        const auto wide = parse_products(text);
        CHECK(wide.level == "unavailable");
        CHECK(wide.reason == "agent:bad_status");
        CHECK(wide.rows.empty());
    }
}

TEST_CASE("protection parse: the antivirus plugin's own rows read back as av_product and av_status",
          "[sync][protection][parse]") {
    // Products: the Windows mapper's rows, the macOS detail lines, and a pipe in a name.
    std::string text = std::string(kProductsOk);
    for (const auto& p : yuzu::antivirus::merge_products(yuzu::antivirus::wsc_products(
             {{{"displayName", "Windows Defender"}, {"productState", "266240"}},
              {{"displayName", "Evil|AV"}, {"productState", "397568"}},
              {{"displayName", "Old AV"}, {"productState", "262144"}}})).products)
        text += *yuzu::antivirus::format_av_product_row(p.name, p.state) + "\n";
    text += "xprotect_version|5351|-\nedr|com.vendor.agent|1.2\n";
    const auto products = parse_products(text);
    CHECK(products.level == "ok");
    CHECK(products.rows == std::vector<std::vector<std::string>>{
                               {"Evil|AV", "active"}, {"Old AV", "inactive"},
                               {"Windows Defender", "active"}});

    // Status: Defender's row and the detail line that follows it.
    const auto status = parse_status(
        std::string(kStatusOk) +
        yuzu::antivirus::defender_av_status_row({{"RealTimeProtectionEnabled", "true"},
                                                 {"AntivirusSignatureLastUpdated",
                                                  "20260906211522.000000+000"}}) +
        "\ndefinition_version|1.417.123.0|-\n");
    CHECK(status.level == "ok");
    CHECK(status.rows == std::vector<std::vector<std::string>>{{"enabled", "2026-09-06"}});

    // An unknown realtime state and a missing date are still schema rows.
    const auto unknown = parse_status(std::string(kStatusOk) +
                                      yuzu::antivirus::format_av_status_row("unknown", "-") + "\n");
    CHECK(unknown.rows == std::vector<std::vector<std::string>>{{"unknown", "-"}});
}

namespace {
// Lines between `== action=<action>` and its `[result_status]` line of a committed real capture.
// A missing sample or an empty section is a failure, never a skip.
std::string antivirus_capture_section(const char* os, std::string_view action) {
    const auto path = std::filesystem::path(YUZU_PLUGIN_SRC_DIR) / "antivirus" / "docs" / "samples" /
                      (std::string(os) + ".txt");
    REQUIRE(std::filesystem::exists(path));
    std::ifstream in(path);
    std::string line, out;
    bool on = false;
    const std::string want = "== action=" + std::string(action);
    while (std::getline(in, line)) {
        if (line.rfind("== action=", 0) == 0) {
            on = (line == want);
        } else if (line.rfind("[result_status]", 0) == 0) {
            on = false;
        } else if (on) {
            out += line + '\n';
        }
    }
    REQUIRE_FALSE(out.empty());
    return out;
}
} // namespace

TEST_CASE("protection parse: every committed antivirus capture reads as an ok schema answer",
          "[sync][protection][parse][capture]") {
    for (const char* os : {"windows", "macos", "linux"}) {
        CAPTURE(os);
        const auto products = parse_products(antivirus_capture_section(os, "products"));
        CHECK(products.level == "ok");
        CHECK(products.reason.empty());
        const auto status = parse_status(antivirus_capture_section(os, "status"));
        CHECK(status.level == "ok");
        CHECK(status.reason.empty());
    }
}

TEST_CASE("protection parse: constrained and unsupported answers are status-only",
          "[sync][protection][parse]") {
    const auto c = parse_products("status|products|constrained|wmi:denied\nav_product|A|active\n");
    CHECK(c.level == "constrained");
    CHECK(c.reason == "wmi:denied");
    CHECK(c.rows.empty());
    const auto u = parse_products("status|products|unsupported|-\nav_product|A|active\n");
    CHECK(u.level == "unsupported");
    CHECK(u.reason.empty());
    CHECK(u.rows.empty());
    // A token outside the reason grammar is sanitised, never carried raw.
    const auto raw = parse_products("status|products|constrained|a b\\|c\n");
    CHECK(protection_reason_ok(raw.reason));
}

TEST_CASE("protection parse: rows of a kind outside the schema are skipped",
          "[sync][protection][parse]") {
    const auto s = parse_status(std::string(kStatusOk) +
                                "av_status|enabled|2026-12-01\ndefinition_version|9.9|-\n"
                                "last_quick_scan|2026-12-02T01:00:00Z|-\n");
    REQUIRE(s.level == "ok");
    CHECK(s.rows == Rows{{"enabled", "2026-12-01"}});
}

// ── disk encryption answers ─────────────────────────────────────────────────

namespace {
ProtectionSection parse_state(const std::string& text) {
    return parse_protection_rows("encryption", "state", text);
}
constexpr const char* kStateOk = "status|state|supported|-\n";
} // namespace

TEST_CASE("protection parse: encryption rows are read and sorted by volume",
          "[sync][protection][parse]") {
    const auto s = parse_state(std::string(kStateOk) +
                               "encryption|D:|not_encrypted|xts_aes_256\nencryption|C:|encrypted|xts_aes_128\n");
    REQUIRE(s.level == "ok");
    CHECK(s.rows == Rows{{"C:", "encrypted", "xts_aes_128"}, {"D:", "not_encrypted", "xts_aes_256"}});
    for (const auto st : kProtectionEncryptionStates) {
        const auto one =
            parse_state(std::string(kStateOk) + "encryption|sda3|" + std::string(st) + "|aes_xts\n");
        CHECK(one.level == "ok");
    }
}

TEST_CASE("protection parse: a refused volume id never reaches the row set",
          "[sync][protection][parse]") {
    for (const char* vol : {"/Volumes/x", "C:foo", "a:b", "..", "my disk", "C:\\Users\\x"}) {
        const auto s = parse_state(std::string(kStateOk) + "encryption|C:|encrypted|aes\nencryption|" +
                                   vol + "|encrypted|aes\n");
        CHECK(s.level == "unavailable");
        CHECK(s.reason == "agent:rows_dropped=1");
        CHECK(s.rows.empty());
    }
    const auto long_id = parse_state(std::string(kStateOk) + "encryption|" + std::string(65, 'a') +
                                     "|encrypted|aes\n");
    CHECK(long_id.rows.empty());
    const auto exact = parse_state(std::string(kStateOk) + "encryption|" + std::string(64, 'a') +
                                   "|encrypted|aes\n");
    CHECK(exact.rows.size() == 1);
}

TEST_CASE("protection parse: encryption state, method and duplicate volumes",
          "[sync][protection][parse]") {
    CHECK(parse_state(std::string(kStateOk) + "encryption|C:|bogus|aes\n").reason ==
          "agent:rows_dropped=1");
    CHECK(parse_state(std::string(kStateOk) + "encryption|C:|encrypted|a|b\n").reason ==
          "agent:rows_dropped=1");
    CHECK(parse_state(std::string(kStateOk) + "encryption|C:|encrypted|\n").reason ==
          "agent:rows_dropped=1");
    // `-` is the method of a volume the plugin names none for; any other shape outside the grammar
    // drops the row.
    const auto none = parse_state(std::string(kStateOk) + "encryption|C:|not_encrypted|-\n");
    CHECK(none.level == "ok");
    CHECK(none.rows == Rows{{"C:", "not_encrypted", "-"}});
    for (const char* method : {"AES", "aes xts", "aes-xts", "--"})
        CHECK(parse_state(std::string(kStateOk) + "encryption|C:|encrypted|" + method + "\n")
                  .reason == "agent:rows_dropped=1");
    CHECK(parse_state(std::string(kStateOk) + "encryption|C:|encrypted|" + std::string(32, 'a') + "\n")
              .level == "ok");
    CHECK(parse_state(std::string(kStateOk) + "encryption|C:|encrypted|" + std::string(33, 'a') + "\n")
              .reason == "agent:rows_dropped=1");
    const auto dup = parse_state(std::string(kStateOk) +
                                 "encryption|C:|encrypted|aes\nencryption|C:|not_encrypted|aes\n");
    CHECK(dup.level == "unavailable");
    CHECK(dup.reason == "agent:rows_dropped=1");
    CHECK(dup.rows.empty());
}

TEST_CASE("protection parse: the volume row cap holds at 64 and refuses 65",
          "[sync][protection][parse]") {
    const auto answer = [](int n) {
        std::string t = kStateOk;
        for (int i = 0; i < n; ++i)
            t += "encryption|vol" + std::to_string(i) + "|encrypted|aes\n";
        return t;
    };
    CHECK(parse_state(answer(64)).rows.size() == 64);
    const auto over = parse_state(answer(65));
    CHECK(over.reason == "agent:row_cap");
    CHECK(over.rows.empty());
}

namespace {

// The answer the bitlocker plugin writes for `rows`: the real status row writer, then the rows.
std::string bitlocker_answer(const std::vector<std::string>& rows) {
    std::string text = yuzu::shared::format_status_row("state", yuzu::shared::StatusLevel::supported, "") + "\n";
    for (const auto& row : rows)
        text += row + "\n";
    return text;
}

} // namespace

TEST_CASE("protection parse: each OS leg's bitlocker rows parse to the expected encryption section",
          "[sync][protection][parse]") {
    // Windows: a lettered volume and a GUID-only volume, through the real mapping and a canned
    // WMI executor.
    namespace win = yuzu::bitlocker::windows;
    win::EncryptableVolume lettered;
    lettered.device_id = "\\\\?\\Volume{aaaaaaaa-0000-0000-0000-000000000000}\\";
    lettered.drive_letter = "C:";
    lettered.protection_status_raw = "1";
    win::EncryptableVolume guid_only = lettered;
    guid_only.drive_letter.clear();
    guid_only.device_id = "\\\\?\\Volume{bbbbbbbb-0000-0000-0000-000000000000}\\";
    guid_only.protection_status_raw = "0";
    yuzu::shared::ConstraintAccumulator constraint;
    const auto windows_rows = win::acquire_state_rows(
        {lettered, guid_only},
        [](const std::string&, const std::string& method) -> std::optional<win::WmiRow> {
            if (method == "GetConversionStatus")
                return win::WmiRow{{"ReturnValue", "0"}, {"ConversionStatus", "1"}};
            return win::WmiRow{{"ReturnValue", "0"}, {"EncryptionMethod", "7"}};
        },
        constraint);
    CHECK_FALSE(constraint.any_failure());
    const auto w = parse_state(bitlocker_answer(windows_rows));
    CHECK(w.level == "ok");
    CHECK(w.rows == Rows{{"C:", "encrypted", "xts_aes_256"},
                         {"bbbbbbbb-0000-0000-0000-000000000000", "suspended", "xts_aes_256"}});

    // Linux: two LUKS devices.
    yuzu::shared::ConstraintAccumulator linux_constraint;
    const auto l = parse_state(bitlocker_answer(
        yuzu::bitlocker::linux_dm::luks_state_rows({"sda3", "dm-0"}, {}, {}, {}, linux_constraint)));
    CHECK(l.level == "ok");
    CHECK(l.rows == Rows{{"dm-0", "encrypted", "-"}, {"sda3", "encrypted", "-"}});

    // macOS: the leg over an injected runner, a Data volume and a Preboot volume.
    const auto leg = yuzu::bitlocker::macos::run_state_leg([](const std::vector<std::string>& argv) {
        yuzu::agent::SubprocessResult r;
        r.tool_ran = true;
        r.exit_code = 0;
        r.termination_reason = yuzu::agent::TerminationReason::exited;
        r.output = argv.front() == "/usr/bin/fdesetup"
                       ? "FileVault is On.\n"
                       : "+-> Volume disk3s5 00000000-0000-0000-0000-000000000035\n"
                         "|   APFS Volume Disk (Role):   disk3s5 (Data)\n"
                         "|   FileVault:                 Yes (Unlocked)\n"
                         "+-> Volume disk3s2 00000000-0000-0000-0000-000000000032\n"
                         "|   APFS Volume Disk (Role):   disk3s2 (Preboot)\n"
                         "|   FileVault:                 No\n";
        return r;
    });
    const auto m = parse_state(bitlocker_answer(leg.rows));
    CHECK(m.level == "ok");
    CHECK(m.rows == Rows{{"disk3s5", "encrypted", "-"}});
}

TEST_CASE("protection parse: an answer with no volume is an ok, empty section",
          "[sync][protection][parse]") {
    const auto s = parse_state(bitlocker_answer({}));
    CHECK(s.level == "ok");
    CHECK(s.rows.empty());
}

TEST_CASE("protection parse: constrained and unsupported encryption answers are status-only",
          "[sync][protection][parse]") {
    const auto c = parse_state("status|state|constrained|wmi:denied\nencryption|C:|encrypted|aes\n");
    CHECK(c.level == "constrained");
    CHECK(c.reason == "wmi:denied");
    CHECK(c.rows.empty());
    const auto u = parse_state("status|state|unsupported|os:no_encryption\nencryption|C:|encrypted|aes\n");
    CHECK(u.level == "unsupported");
    CHECK(u.reason == "os:no_encryption");
    CHECK(u.rows.empty());
}

namespace {
// Lines between `== action=<action>` and its `[result_status]` line of a committed real capture.
// A missing sample or an empty section is a failure, never a skip.
std::string bitlocker_capture_section(const char* os, std::string_view action) {
    const auto path = std::filesystem::path(YUZU_PLUGIN_SRC_DIR) / "bitlocker" / "docs" / "samples" /
                      (std::string(os) + ".txt");
    REQUIRE(std::filesystem::exists(path));
    std::ifstream in(path);
    std::string line, out;
    bool on = false;
    const std::string want = "== action=" + std::string(action);
    while (std::getline(in, line)) {
        if (line.rfind("== action=", 0) == 0) {
            on = (line == want);
        } else if (line.rfind("[result_status]", 0) == 0) {
            on = false;
        } else if (on) {
            out += line + '\n';
        }
    }
    REQUIRE_FALSE(out.empty());
    return out;
}
} // namespace

TEST_CASE("protection parse: every committed bitlocker capture reads as an ok schema answer",
          "[sync][protection][parse][capture]") {
    for (const char* os : {"windows", "macos", "linux"}) {
        CAPTURE(os);
        const auto state = parse_state(bitlocker_capture_section(os, "state"));
        CHECK(state.level == "ok");
        CHECK(state.reason.empty());
    }
}

// ── typed result precedence ─────────────────────────────────────────────────

namespace {
LocalDispatcher::Result answer(std::string text, YuzuResultStatus st, YuzuResultCompleteness c,
                               std::string provenance = {}) {
    LocalDispatcher::Result r;
    r.captured = std::move(text);
    r.result_status = st;
    r.result_completeness = c;
    r.result_provenance = std::move(provenance);
    return r;
}
const std::string kGoodProducts = std::string(kProductsOk) + "av_product|A|active\n";
ProtectionSection products_of(const LocalDispatcher::Result& r, bool loaded = true,
                              bool enabled = true) {
    return protection_section_of(loaded, enabled, r, "av_product", "products");
}
void expect(const ProtectionSection& s, std::string_view level, std::string_view reason,
            bool rows = false) {
    CHECK(s.level == level);
    CHECK(s.reason == reason);
    CHECK(s.rows.empty() == !rows);
}
} // namespace

TEST_CASE("protection section: the rungs of the typed result, one case each",
          "[sync][protection][typed]") {
    const auto ok_full = answer(kGoodProducts, YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_FULL);
    expect(products_of(ok_full, true, false), "disabled", "switched_off");
    expect(products_of(ok_full, false, true), "unavailable", "agent:plugin_not_loaded");

    auto rc = ok_full;
    rc.rc = 3;
    expect(products_of(rc), "unavailable", "agent:rc=3");
    rc.rc = 1;
    rc.captured = "unknown action: products";
    expect(products_of(rc), "unavailable", "agent:action_absent");

    auto cut = ok_full;
    cut.truncated = true;
    expect(products_of(cut), "unavailable", "agent:truncated");

    expect(products_of(answer(kGoodProducts, YUZU_RESULT_STATUS_UNAVAILABLE,
                              YUZU_RESULT_COMPLETENESS_FULL, "wmi:down")),
           "unavailable", "wmi:down");
    expect(products_of(answer(kGoodProducts, YUZU_RESULT_STATUS_PERMISSION_DENIED,
                              YUZU_RESULT_COMPLETENESS_FULL, "host:denied")),
           "permission_denied", "host:denied");
    expect(products_of(answer(kGoodProducts, YUZU_RESULT_STATUS_CONSTRAINED,
                              YUZU_RESULT_COMPLETENESS_FULL, "host:limited")),
           "constrained", "host:limited");
    expect(products_of(answer(kGoodProducts, YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_PARTIAL,
                              "wsc:truncated")),
           "constrained", "wsc:truncated");
    expect(products_of(answer(kGoodProducts, YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_PARTIAL)),
           "constrained", "agent:partial");
    expect(products_of(answer(kGoodProducts, YUZU_RESULT_STATUS_UNDECLARED,
                              YUZU_RESULT_COMPLETENESS_UNKNOWN)),
           "unavailable", "agent:result_undeclared");
    expect(products_of(answer(kGoodProducts, YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_UNKNOWN)),
           "unavailable", "agent:result_undeclared");
    expect(products_of(answer(kGoodProducts, YUZU_RESULT_STATUS_UNDECLARED,
                              YUZU_RESULT_COMPLETENESS_FULL)),
           "unavailable", "agent:result_undeclared");
}

TEST_CASE("protection section: only OK with FULL completeness reaches the rows",
          "[sync][protection][typed]") {
    const auto s = products_of(answer(kGoodProducts, YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_FULL));
    expect(s, "ok", "", true);
    CHECK(s.rows == Rows{{"A", "active"}});
    // OK + FULL with an unsupported status row is unsupported; with no status row it is unavailable.
    expect(products_of(answer("status|products|unsupported|os:none\n", YUZU_RESULT_STATUS_OK,
                              YUZU_RESULT_COMPLETENESS_FULL)),
           "unsupported", "os:none");
    expect(products_of(answer("av|Zed AV|running\n", YUZU_RESULT_STATUS_OK,
                              YUZU_RESULT_COMPLETENESS_FULL)),
           "unavailable", "agent:no_status_row");
}

TEST_CASE("protection section: a typed result outranks a supported status row",
          "[sync][protection][typed]") {
    // PARTIAL with a `supported` row and valid rows: constrained, no rows.
    expect(products_of(answer(kGoodProducts, YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_PARTIAL,
                              "x:y")),
           "constrained", "x:y");
    // CONSTRAINED with `supported`: constrained, no rows.
    expect(products_of(answer(kGoodProducts, YUZU_RESULT_STATUS_CONSTRAINED,
                              YUZU_RESULT_COMPLETENESS_FULL)),
           "constrained", "");
    // A failure outranks a typed OK + FULL.
    auto failed = answer(kGoodProducts, YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_FULL);
    failed.rc = 2;
    expect(products_of(failed), "unavailable", "agent:rc=2");
}

TEST_CASE("protection section: a provenance outside the reason grammar is sanitised",
          "[sync][protection][typed]") {
    const auto s = products_of(answer("", YUZU_RESULT_STATUS_UNAVAILABLE,
                                      YUZU_RESULT_COMPLETENESS_FULL, std::string("a b|c\x1f") + std::string(80, 'x')));
    CHECK(protection_reason_ok(s.reason));
}

// ── watched services ────────────────────────────────────────────────────────

namespace {
using yuzu::agent::ServiceListOs;
using yuzu::agent::watched_service_rows;
const std::vector<std::string> kWatched = {"Spooler", "sshd"};
} // namespace

TEST_CASE("protection services: one row per watched name, listed or not",
          "[sync][protection][services]") {
    // Each text is in the services plugin's own line format for that OS.
    const auto linux_rows = watched_service_rows(ServiceListOs::systemd,
                                                 "svc|sshd.service|running|OpenSSH server|daemon\n"
                                                 "svc|cron.service|running|Regular jobs\n",
                                                 kWatched);
    CHECK(linux_rows.level == "ok");
    CHECK(linux_rows.rows == Rows{{"Spooler", "not_found"}, {"sshd", "running"}});

    const auto windows_rows =
        watched_service_rows(ServiceListOs::windows,
                             "svc|spooler|Print | Spool\\|running|automatic\r\n"
                             "svc|SSHD|OpenSSH|stopped|manual\r\n",
                             kWatched);
    CHECK(windows_rows.rows == Rows{{"Spooler", "running"}, {"sshd", "stopped"}});

    const auto mac_rows = watched_service_rows(ServiceListOs::launchd,
                                               "svc|sshd|412|0|automatic\n"
                                               "svc|Spooler|-|78|disabled\n"
                                               "svc|spooler|7|0|automatic\n",
                                               kWatched);
    CHECK(mac_rows.rows == Rows{{"Spooler", "stopped"}, {"sshd", "running"}});

    const auto dead =
        watched_service_rows(ServiceListOs::systemd, "svc|sshd.service|dead|x\n", kWatched);
    CHECK(dead.rows == Rows{{"Spooler", "not_found"}, {"sshd", "stopped"}});
}

TEST_CASE("protection services: the rows the services plugin writes read back on each OS",
          "[sync][protection][services]") {
    namespace svc = yuzu::services;
    const auto read = [](ServiceListOs os, const std::string& up, const std::string& down) {
        return watched_service_rows(os, up + "\n" + down + "\n", kWatched).rows;
    };
    const Rows expected{{"Spooler", "stopped"}, {"sshd", "running"}};

    CHECK(read(ServiceListOs::windows,
               svc::windows_service_row("sshd", "OpenSSH", "running", "automatic"),
               svc::windows_service_row("Spooler", "Print Spooler", "stopped", "manual")) ==
          expected);
    CHECK(read(ServiceListOs::systemd,
               svc::systemd_service_row("sshd.service", "running", "OpenSSH | server"),
               svc::systemd_service_row("Spooler.service", "dead", "")) == expected);
    CHECK(read(ServiceListOs::launchd, svc::launchd_service_row("sshd", "412", "0", "automatic"),
               svc::launchd_service_row("Spooler", "-", "78", "disabled")) == expected);

    // A unit the plugin leaves out (not installed, not running) reads not_found.
    std::string text;
    for (const auto& e : svc::parse_systemctl_list_units(
             "sshd.service not-found inactive dead sshd.service\n"
             "cron.service loaded active running Regular jobs\n"))
        text += svc::systemd_service_row(e.name, e.status, e.description) + "\n";
    CHECK(watched_service_rows(ServiceListOs::systemd, text, kWatched).rows ==
          Rows{{"Spooler", "not_found"}, {"sshd", "not_found"}});

    // Another service's display name never reads as a row of its own.
    CHECK(watched_service_rows(
              ServiceListOs::windows,
              svc::windows_service_row("x", "y\nsvc|sshd|z|running|automatic", "stopped", "manual") +
                  "\n",
              kWatched)
              .rows == Rows{{"Spooler", "not_found"}, {"sshd", "not_found"}});
}

TEST_CASE("protection services: a systemd alias reads the state of its unit",
          "[sync][protection][services]") {
    namespace svc = yuzu::services;
    const std::string text = svc::systemd_service_row("ssh.service", "running", "OpenSSH") + "\n" +
                             svc::systemd_service_row("mariadb.service", "dead", "MariaDB") + "\n" +
                             svc::systemd_alias_row("sshd.service", "ssh.service") + "\n" +
                             svc::systemd_alias_row("mysqld.service", "mariadb.service") + "\n" +
                             svc::systemd_alias_row("gone.service", "absent.service") + "\n";
    const std::vector<std::string> watched = {"gone", "mysqld", "sshd", "sshd.service"};
    CHECK(watched_service_rows(ServiceListOs::systemd, text, watched).rows ==
          Rows{{"gone", "not_found"},
               {"mysqld", "stopped"},
               {"sshd", "running"},
               {"sshd.service", "running"}});

    const auto bad = watched_service_rows(ServiceListOs::systemd,
                                          text + "alias|sshd.service\n", watched);
    CHECK(bad.rows.empty());
    CHECK(bad.level + "|" + bad.reason == "unavailable|agent:rows_dropped=1");

    // Windows and launchd read no alias row, a short one included.
    const std::vector<std::string> one = {"sshd"};
    CHECK(watched_service_rows(ServiceListOs::windows,
                               "svc|ssh|OpenSSH|running|automatic\nalias|sshd|ssh\nalias|x\n", one)
              .rows == Rows{{"sshd", "not_found"}});
    CHECK(watched_service_rows(ServiceListOs::launchd,
                               "svc|ssh|412|0|automatic\nalias|sshd|ssh\nalias|x\n", one)
              .rows == Rows{{"sshd", "not_found"}});
}

TEST_CASE("protection services: a name with a unit type suffix is never completed with .service",
          "[sync][protection][services]") {
    const std::string text = "svc|a.socket.service|running|unrelated\n"
                             "svc|b.service.service|running|unrelated\n"
                             "svc|php8.2-fpm.service|running|FPM\n"
                             "alias|b.service.service|b.service.service\n";
    const std::vector<std::string> watched = {"a.socket", "b.service", "php8.2-fpm"};
    CHECK(watched_service_rows(ServiceListOs::systemd, text, watched).rows ==
          Rows{{"a.socket", "not_found"}, {"b.service", "not_found"}, {"php8.2-fpm", "running"}});
}

TEST_CASE("protection services: a job labelled like the cap row is a job",
          "[sync][protection][services]") {
    const std::vector<std::string> watched = {"__truncated__", "sshd"};
    const auto s = watched_service_rows(ServiceListOs::launchd,
                                        "svc|__truncated__|-|0|unknown\nsvc|sshd|1|0|automatic\n",
                                        watched);
    CHECK(s.level == "ok");
    CHECK(s.rows == Rows{{"__truncated__", "stopped"}, {"sshd", "running"}});
}

TEST_CASE("protection services: an answer that cannot be trusted carries no rows",
          "[sync][protection][services]") {
    const auto read = [](ServiceListOs os, const std::string& text) {
        const auto s = watched_service_rows(os, text, kWatched);
        CHECK(s.rows.empty());
        return s.level + "|" + s.reason;
    };
    CHECK(read(ServiceListOs::launchd, "svc|sshd|1|0|automatic\nsvc|__truncated__|-|900|-\n") ==
          "constrained|agent:truncated");
    CHECK(read(ServiceListOs::launchd, "svc|sshd|1|0\n") == "unavailable|agent:rows_dropped=1");
    CHECK(read(ServiceListOs::launchd, "svc|sshd|1|0|automatic|x\n") ==
          "unavailable|agent:rows_dropped=1");
    CHECK(read(ServiceListOs::windows, "svc|sshd|OpenSSH|running\n") ==
          "unavailable|agent:rows_dropped=1");
    CHECK(read(ServiceListOs::systemd, "svc|sshd.service|running\n") ==
          "unavailable|agent:rows_dropped=1");
    CHECK(read(ServiceListOs::systemd, "") == "unavailable|agent:empty_list");
    CHECK(read(ServiceListOs::windows, "error|unsupported platform\n") ==
          "unavailable|agent:empty_list");

    const auto none = watched_service_rows(ServiceListOs::systemd, "", {});
    CHECK(none.level == "ok");
    CHECK(none.rows.empty());
}

// ── the report blob ─────────────────────────────────────────────────────────

namespace {
ProtectionSection ok_section(Rows rows) {
    ProtectionSection s;
    s.level = "ok";
    s.rows = std::move(rows);
    return s;
}
ProtectionSection status_section(std::string level, std::string reason) {
    ProtectionSection s;
    s.level = std::move(level);
    s.reason = std::move(reason);
    return s;
}
// The report whose bytes the server's parser test pins: tests/unit/server/test_protection_ingestion.cpp.
constexpr std::string_view kPinnedBlob = "cfg\x1f"
                                         "schema\x1f"
                                         "2\x1e"
                                         "st\x1f"
                                         "av_product\x1f"
                                         "ok\x1f"
                                         "-\x1e"
                                         "av_product\x1f"
                                         "Acme Guard\x1f"
                                         "active\x1e"
                                         "av_product\x1f"
                                         "Zed AV\x1f"
                                         "inactive\x1e"
                                         "st\x1f"
                                         "av_status\x1f"
                                         "ok\x1f"
                                         "-\x1e"
                                         "av_status\x1f"
                                         "enabled\x1f"
                                         "2026-12-01\x1e"
                                         "st\x1f"
                                         "encryption\x1f"
                                         "constrained\x1f"
                                         "host:limited\x1e"
                                         "st\x1f"
                                         "service\x1f"
                                         "ok\x1f"
                                         "-\x1e"
                                         "service\x1f"
                                         "Spooler\x1f"
                                         "not_found\x1e"
                                         "service\x1f"
                                         "sshd\x1f"
                                         "running\x1e";
} // namespace

TEST_CASE("protection blob: the pinned byte literal", "[sync][protection][blob]") {
    const std::array<ProtectionSection, 4> sections = {
        ok_section({{"Zed AV", "inactive"}, {"Acme Guard", "active"}}),
        ok_section({{"enabled", "2026-12-01"}}), status_section("constrained", "host:limited"),
        ok_section({{"sshd", "running"}, {"Spooler", "not_found"}})};
    CHECK(render_protection_blob(sections) == kPinnedBlob);
}

TEST_CASE("protection blob: row order does not move the bytes", "[sync][protection][blob]") {
    const std::array<ProtectionSection, 4> a = {
        ok_section({{"B", "active"}, {"A", "active"}, {"C", "unknown"}}), ok_section({}),
        ok_section({{"D:", "encrypted", "aes"}, {"C:", "not_encrypted", "aes"}}), ok_section({})};
    const std::array<ProtectionSection, 4> b = {
        ok_section({{"C", "unknown"}, {"A", "active"}, {"B", "active"}}), ok_section({}),
        ok_section({{"C:", "not_encrypted", "aes"}, {"D:", "encrypted", "aes"}}), ok_section({})};
    CHECK(render_protection_blob(a) == render_protection_blob(b));
}

TEST_CASE("protection blob: a status-only section carries no rows", "[sync][protection][blob]") {
    ProtectionSection s = status_section("unavailable", "agent:rows_dropped=2");
    s.rows = {{"A", "active"}}; // never reachable from the parser; the renderer still sends none
    const std::array<ProtectionSection, 4> sections = {
        s, status_section("disabled", "switched_off"), status_section("unsupported", ""),
        status_section("unsupported", "")};
    const std::string blob = render_protection_blob(sections);
    CHECK(blob.find("av_product\x1f" "A") == std::string::npos);
    CHECK(blob.find("st\x1f" "av_product\x1f" "unavailable\x1f" "agent:rows_dropped=2\x1e") !=
          std::string::npos);
    CHECK(blob.find("st\x1f" "encryption\x1f" "unsupported\x1f" "-\x1e") != std::string::npos);
}

TEST_CASE("protection blob: a reason outside the grammar is written inside it",
          "[sync][protection][blob]") {
    const std::string raw = std::string("a\x1f" "b\x1e" "c|d e\n\x01") + std::string(80, 'x');
    const std::array<ProtectionSection, 4> sections = {
        status_section("unavailable", raw), status_section("unavailable", ""),
        status_section("unavailable", ""), status_section("unavailable", "")};
    const std::string blob = render_protection_blob(sections);
    const std::string head = "st\x1f" "av_product\x1f" "unavailable\x1f";
    const auto at = blob.find(head);
    REQUIRE(at != std::string::npos);
    const auto from = at + head.size();
    const auto reason = blob.substr(from, blob.find('\x1e', from) - from);
    CHECK(protection_reason_ok(reason));
    CHECK(reason.size() == 64);
}

TEST_CASE("protection blob: the worst case stays under the cap", "[sync][protection][blob]") {
    Rows products;
    for (int i = 0; i < 16; ++i)
        products.push_back({std::string(127, 'a') + static_cast<char>('a' + i), "installed"});
    Rows volumes;
    for (int i = 0; i < 64; ++i)
        volumes.push_back({std::string(63, 'v') + static_cast<char>('a' + i % 26), "not_encrypted",
                           std::string(32, 'm')});
    Rows services;
    for (std::size_t i = 0; i < kProtectionMaxWatchedServices; ++i)
        services.push_back({std::string(95, 's') + static_cast<char>('a' + i), "not_found"});
    const std::array<ProtectionSection, 4> sections = {ok_section(products),
                                                       ok_section({{"unknown", "2026-12-01"}}),
                                                       ok_section(volumes), ok_section(services)};
    const std::string blob = render_protection_blob(sections);
    CHECK(blob.size() <= kProtectionWorstCaseBlobBytes);
    CHECK(blob.size() * 10 <= kProtectionMaxBlobBytes * 8);
}

// ── collect() through fake plugin descriptors ───────────────────────────────

namespace {
// Scripted answer of one action: its captured text and typed result.
struct Scripted {
    std::string text;
    YuzuResultStatus status{YUZU_RESULT_STATUS_OK};
    YuzuResultCompleteness completeness{YUZU_RESULT_COMPLETENESS_FULL};
    int rc{0};
    std::string provenance;
};
std::map<std::string, Scripted> g_pa[3]; // 0 antivirus, 1 bitlocker, 2 services, by action
std::vector<std::string> g_pa_dispatched;
std::vector<std::string> g_pa_params; // `<action> <key>=<value>`, for every parameter passed

template <int I>
int pa_execute(YuzuCommandContext* ctx, const char* action, const YuzuParam* params,
               std::size_t count) {
    g_pa_dispatched.emplace_back(action);
    for (std::size_t i = 0; i < count; ++i)
        g_pa_params.push_back(std::string(action) + ' ' + params[i].key + '=' + params[i].value);
    const auto it = g_pa[I].find(action);
    if (it == g_pa[I].end())
        return 1;
    yuzu_ctx_write_output(ctx, it->second.text.c_str());
    yuzu_ctx_set_result_status(ctx, it->second.status, it->second.completeness,
                               it->second.provenance.c_str());
    return it->second.rc;
}

const char* const kAvActions[] = {"products", "status", nullptr};
const char* const kBlActions[] = {"state", nullptr};
const char* const kSvcActions[] = {"list", nullptr};
#define YUZU_PA_FAKE(var, plugin_name, actions, idx)                                           \
    const YuzuPluginDescriptor var = {YUZU_PLUGIN_ABI_VERSION, plugin_name, "1.0.0",          \
                                      "test fake",             actions,     nullptr,           \
                                      nullptr,                 pa_execute<idx>, nullptr}
YUZU_PA_FAKE(kFakeAv, "antivirus", kAvActions, 0);
YUZU_PA_FAKE(kFakeBl, "bitlocker", kBlActions, 1);
YUZU_PA_FAKE(kFakeSvc, "services", kSvcActions, 2);
#undef YUZU_PA_FAKE

void reset_protection_fakes() {
    g_pa[0].clear();
    g_pa[1].clear();
    g_pa[2].clear();
    g_pa_dispatched.clear();
    g_pa_params.clear();
    g_pa[0]["products"] = {std::string(kProductsOk) + "av_product|Acme Guard|active\n"};
    g_pa[0]["status"] = {std::string(kStatusOk) + "av_status|enabled|2026-12-01\n"};
    g_pa[1]["state"] = {std::string(kStateOk) + "encryption|C:|encrypted|xts_aes_128\n"};
    // sshd running, in this host's `services.list` format.
#if defined(_WIN32)
    const char* list = "svc|sshd|OpenSSH SSH Server|running|automatic\n";
#elif defined(__APPLE__)
    const char* list = "svc|sshd|412|0|automatic\n";
#else
    const char* list = "svc|sshd.service|running|OpenSSH server daemon\n";
#endif
    g_pa[2]["list"] = {list};
}

// A scripted bounded call: every limit it was handed, and a fixed outcome per call number.
struct Calls {
    std::vector<std::chrono::milliseconds> limits;
    std::map<std::size_t, BoundedCallStatus> outcome; // call number (1-based) -> not Completed
    CollectorRunner runner() {
        return [this](std::chrono::milliseconds limit,
                      std::function<LocalDispatcher::Result()> fn) -> CollectorCallResult {
            limits.push_back(limit);
            const auto it = outcome.find(limits.size());
            if (it != outcome.end())
                return {std::nullopt, it->second};
            return {fn(), BoundedCallStatus::Completed};
        };
    }
};

struct Rig {
    std::shared_ptr<CollectorWorkers> workers = std::make_shared<CollectorWorkers>();
    std::shared_ptr<CollectorEnabledSet> enabled = std::make_shared<CollectorEnabledSet>();
    Calls calls;
    // The applied watch list; nullopt while no settings document is applied.
    std::optional<std::vector<std::string>> watched = std::vector<std::string>{};
    yuzu::agent::SyncSource source(ProtectionPlugins p = {&kFakeAv, &kFakeBl, &kFakeSvc}) {
        return make_protection_source(
            p, workers, enabled, [this] { return watched; }, calls.runner());
    }
};
bool dispatched(const char* action) {
    for (const auto& a : g_pa_dispatched)
        if (a == action)
            return true;
    return false;
}
} // namespace

TEST_CASE("protection collect: rows from all three actions reach the blob",
          "[sync][protection][collect]") {
    reset_protection_fakes();
    Rig rig;
    const auto got = rig.source().collect();
    REQUIRE(got.has_value());
    CHECK(got->first == "cfg\x1f"
                        "schema\x1f"
                        "2\x1e"
                        "st\x1f"
                        "av_product\x1f"
                        "ok\x1f"
                        "-\x1e"
                        "av_product\x1f"
                        "Acme Guard\x1f"
                        "active\x1e"
                        "st\x1f"
                        "av_status\x1f"
                        "ok\x1f"
                        "-\x1e"
                        "av_status\x1f"
                        "enabled\x1f"
                        "2026-12-01\x1e"
                        "st\x1f"
                        "encryption\x1f"
                        "ok\x1f"
                        "-\x1e"
                        "encryption\x1f"
                        "C:\x1f"
                        "encrypted\x1f"
                        "xts_aes_128\x1e"
                        "st\x1f"
                        "service\x1f"
                        "ok\x1f"
                        "-\x1e");
    CHECK(got->second == yuzu::agent::sha256_hex(got->first));
    CHECK(rig.workers->outstanding() == 0);
}

TEST_CASE("protection collect: the runner is called three times, each with the action limit",
          "[sync][protection][collect]") {
    reset_protection_fakes();
    Rig rig;
    REQUIRE(rig.source().collect().has_value());
    REQUIRE(rig.calls.limits.size() == 3);
    for (const auto limit : rig.calls.limits)
        CHECK(limit == std::chrono::milliseconds{kProtectionActionLimit});
    CHECK(std::chrono::seconds{kProtectionActionLimit} == std::chrono::seconds{60});
}

TEST_CASE("protection collect: swapped descriptors dispatch nothing", "[sync][protection][collect]") {
    reset_protection_fakes();
    Rig rig;
    const auto got = rig.source({&kFakeBl, &kFakeAv}).collect();
    REQUIRE(got.has_value());
    CHECK(g_pa_dispatched.empty());
    CHECK(rig.calls.limits.empty());
    CHECK(got->first.find("st\x1f" "av_product\x1f" "unavailable\x1f" "agent:plugin_not_loaded") !=
          std::string::npos);
    CHECK(got->first.find("st\x1f" "encryption\x1f" "unavailable\x1f" "agent:plugin_not_loaded") !=
          std::string::npos);
}

TEST_CASE("protection collect: a missing plugin reports not loaded and the other still sends",
          "[sync][protection][collect]") {
    reset_protection_fakes();
    Rig rig;
    const auto got = rig.source({&kFakeAv, nullptr}).collect();
    REQUIRE(got.has_value());
    CHECK(got->first.find("av_product\x1f" "Acme Guard") != std::string::npos);
    CHECK(got->first.find("st\x1f" "encryption\x1f" "unavailable\x1f" "agent:plugin_not_loaded") !=
          std::string::npos);
    CHECK_FALSE(dispatched("state"));
}

TEST_CASE("protection collect: both plugins missing send a status-only report",
          "[sync][protection][collect]") {
    reset_protection_fakes();
    Rig rig;
    const auto got = rig.source({nullptr, nullptr}).collect();
    REQUIRE(got.has_value());
    for (const char* section : {"av_product", "av_status", "encryption"})
        CHECK(got->first.find(std::string("st\x1f") + section +
                              "\x1f" "unavailable\x1f" "agent:plugin_not_loaded\x1e") !=
              std::string::npos);
    CHECK(rig.calls.limits.empty());
}

TEST_CASE("protection collect: a switched-off plugin is read as disabled and never dispatched",
          "[sync][protection][collect]") {
    reset_protection_fakes();
    Rig rig;
    rig.enabled->set({{"antivirus", false}});
    const auto got = rig.source().collect();
    REQUIRE(got.has_value());
    CHECK(got->first.find("st\x1f" "av_product\x1f" "disabled\x1f" "switched_off\x1e") !=
          std::string::npos);
    CHECK(got->first.find("st\x1f" "av_status\x1f" "disabled\x1f" "switched_off\x1e") !=
          std::string::npos);
    CHECK(got->first.find("st\x1f" "encryption\x1f" "ok\x1f") != std::string::npos);
    CHECK_FALSE(dispatched("products"));
    CHECK_FALSE(dispatched("status"));
    CHECK(dispatched("state"));
    CHECK(rig.calls.limits.size() == 1);

    reset_protection_fakes();
    Rig rig2;
    rig2.enabled->set({{"bitlocker", false}});
    const auto got2 = rig2.source().collect();
    REQUIRE(got2.has_value());
    CHECK(got2->first.find("st\x1f" "encryption\x1f" "disabled\x1f" "switched_off\x1e") !=
          std::string::npos);
    CHECK_FALSE(dispatched("state"));
    CHECK(rig2.calls.limits.size() == 2);
}

TEST_CASE("protection collect: a plugin that answers outside the schema gives a status-only section",
          "[sync][protection][collect]") {
    reset_protection_fakes();
    g_pa[1]["state"] = {"volume|C:|Fully Encrypted|100|XTS-AES 128|On\n", YUZU_RESULT_STATUS_UNDECLARED,
                        YUZU_RESULT_COMPLETENESS_UNKNOWN};
    Rig rig;
    const auto got = rig.source().collect();
    REQUIRE(got.has_value());
    CHECK(got->first.find("st\x1f" "encryption\x1f" "unavailable\x1f" "agent:result_undeclared\x1e") !=
          std::string::npos);
    CHECK(got->first.find("encryption\x1f" "C:") == std::string::npos);
}

TEST_CASE("protection collect: an empty watch list is ok with no rows and reads nothing",
          "[sync][protection][collect]") {
    reset_protection_fakes();
    Rig rig;
    const auto got = rig.source().collect();
    REQUIRE(got.has_value());
    CHECK(got->first.ends_with("st\x1f"
                               "service\x1f"
                               "ok\x1f"
                               "-\x1e"));
    CHECK_FALSE(dispatched("list"));
}

TEST_CASE("protection collect: with no settings applied the service section keeps the stored rows",
          "[sync][protection][collect]") {
    reset_protection_fakes();
    Rig rig;
    rig.watched = std::nullopt;
    const auto got = rig.source().collect();
    REQUIRE(got.has_value());
    CHECK(got->first.ends_with("st\x1f"
                               "service\x1f"
                               "unavailable\x1f"
                               "agent:awaiting_settings\x1e"));
    CHECK_FALSE(dispatched("list"));
    // The other three sections are sent with their rows.
    CHECK(got->first.find("av_product\x1f"
                          "Acme Guard\x1f") != std::string::npos);
    CHECK(got->first.find("av_status\x1f"
                          "enabled\x1f") != std::string::npos);
    CHECK(got->first.find("encryption\x1f"
                          "C:\x1f") != std::string::npos);
    CHECK(rig.calls.limits.size() == 3);
}

TEST_CASE("protection collect: each watched service gets exactly one row",
          "[sync][protection][collect]") {
    reset_protection_fakes();
    Rig rig;
    rig.watched = {"Spooler", "sshd"};
    const auto got = rig.source().collect();
    REQUIRE(got.has_value());
    CHECK(got->first.ends_with("st\x1f"
                               "service\x1f"
                               "ok\x1f"
                               "-\x1e"
                               "service\x1f"
                               "Spooler\x1f"
                               "not_found\x1e"
                               "service\x1f"
                               "sshd\x1f"
                               "running\x1e"));
    CHECK(rig.calls.limits.size() == 4);
    for (const auto limit : rig.calls.limits)
        CHECK(limit == kProtectionActionLimit);
    // `services.list` alone takes a parameter: the watched names.
    CHECK(g_pa_params == std::vector<std::string>{"list resolve=Spooler,sshd"});
}

TEST_CASE("protection collect: a service read that cannot answer is status-only",
          "[sync][protection][collect]") {
    reset_protection_fakes();
    Rig rig;
    rig.watched = {"sshd"};
    const auto tail = [&rig](ProtectionPlugins p = {&kFakeAv, &kFakeBl, &kFakeSvc}) {
        const auto got = rig.source(p).collect();
        REQUIRE(got.has_value());
        return got->first.substr(got->first.find("st\x1f"
                                                 "service\x1f"));
    };
    const auto status = [](const std::string& level, const std::string& reason) {
        return "st\x1f"
               "service\x1f" +
               level + "\x1f" + reason + "\x1e";
    };
    CHECK(tail({&kFakeAv, &kFakeBl, nullptr}) == status("unavailable", "agent:plugin_not_loaded"));
    rig.enabled->set({{"services", false}});
    CHECK(tail() == status("disabled", "switched_off"));
    CHECK_FALSE(dispatched("list"));
    rig.enabled->set({});
    g_pa[2]["list"].rc = 1;
    CHECK(tail() == status("unavailable", "agent:rc=1"));
    g_pa[2]["list"].rc = 0;
    // Rows the plugin did not declare complete are never read, so no name reads not_found.
    g_pa[2]["list"].status = YUZU_RESULT_STATUS_UNDECLARED;
    g_pa[2]["list"].completeness = YUZU_RESULT_COMPLETENESS_UNKNOWN;
    CHECK(tail() == status("unavailable", "agent:result_undeclared"));
    g_pa[2]["list"].text = std::string(LocalDispatcher::kCaptureMaxBytes + 1, 'x');
    CHECK(tail() == status("constrained", "agent:truncated"));
}

// ── a call that does not answer ─────────────────────────────

TEST_CASE("protection collect: an unanswered call skips the cycle and names the call",
          "[sync][protection][skip]") {
    struct Case {
        std::size_t call;
        BoundedCallStatus status;
        const char* reason;
    };
    for (const auto& c : {Case{1, BoundedCallStatus::TimedOut, "antivirus.products:timed_out"},
                          Case{2, BoundedCallStatus::Rejected, "antivirus.status:rejected"},
                          Case{3, BoundedCallStatus::TimedOut, "bitlocker.state:timed_out"}}) {
        CAPTURE(c.call);
        reset_protection_fakes();
        Rig rig;
        rig.watched = {"sshd"};
        rig.calls.outcome[c.call] = c.status;
        auto src = rig.source();
        CHECK_FALSE(src.collect().has_value());
        CHECK(src.skip_reason() == c.reason);
        CHECK(src.skip_backoff);
        CHECK(rig.calls.limits.size() == c.call); // no later call was made
        CHECK(rig.workers->outstanding() == 0);
        // The next cycle starts clean.
        rig.calls.outcome.clear();
        REQUIRE(src.collect().has_value());
        CHECK(src.skip_reason().empty());
    }
}

TEST_CASE("protection collect: a plugin busy on another dispatch reads busy; the other plugin is free",
          "[sync][protection][skip]") {
    reset_protection_fakes();
    Rig rig;
    auto src = rig.source();
    {
        auto held = CollectorWorkers::admit(rig.workers, "antivirus");
        REQUIRE(static_cast<bool>(held));
        CHECK_FALSE(src.collect().has_value());
        CHECK(src.skip_reason() == "antivirus.products:busy");
        CHECK(rig.calls.limits.empty()); // refused before any worker was asked for
        auto other = CollectorWorkers::admit(rig.workers, "bitlocker");
        CHECK(static_cast<bool>(other)); // bitlocker's flag is its own
    }
    {
        auto held = CollectorWorkers::admit(rig.workers, "bitlocker");
        REQUIRE(static_cast<bool>(held));
        CHECK_FALSE(src.collect().has_value());
        CHECK(src.skip_reason() == "bitlocker.state:busy");
        CHECK(dispatched("products"));
        CHECK(dispatched("status"));
    }
    CHECK(src.collect().has_value());
}

TEST_CASE("protection collect: a plugin read that did not complete skips the cycle",
          "[sync][protection][skip]") {
    // The provenance strings the bitlocker legs write: the Linux scan's three and a Windows reason.
    for (const char* provenance :
         {"luks:deadline_exceeded", "luks:call_in_progress", "luks:abandoned_call_pending",
          "bitlocker:volume_method_failed,bitlocker:deadline_exceeded",
          // The cut-short read need not be the last token of the list.
          "bitlocker:deadline_exceeded,bitlocker:volume_method_failed",
          "subprocess_runner:signaled,bitlocker:volume_method_failed"}) {
        CAPTURE(provenance);
        reset_protection_fakes();
        g_pa[1]["state"].provenance = provenance;
        g_pa[1]["state"].status = YUZU_RESULT_STATUS_CONSTRAINED;
        g_pa[1]["state"].completeness = YUZU_RESULT_COMPLETENESS_PARTIAL;
        Rig rig;
        auto src = rig.source();
        CHECK_FALSE(src.collect().has_value());
        CHECK(src.skip_reason() == "bitlocker.state:bounded");
    }
}

TEST_CASE("protection collect: a runner failure token skips the cycle or sends, by class",
          "[sync][protection][skip]") {
    struct Case {
        const char* provenance;
        YuzuResultStatus status;
        YuzuResultCompleteness completeness;
        bool skipped;
        const char* section_level; // when sent
    };
    const Case cases[] = {
        {"subprocess_runner:deadline", YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL,
         true, ""},
        {"subprocess_runner:cancelled", YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL,
         true, ""},
        {"subprocess_runner:signaled", YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL,
         true, ""},
        {"subprocess_runner:spawn_error", YUZU_RESULT_STATUS_UNAVAILABLE,
         YUZU_RESULT_COMPLETENESS_PARTIAL, false, "unavailable"},
        {"subprocess_runner:line_limit", YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_PARTIAL, false,
         "constrained"},
    };
    for (const int plugin : {0, 1}) {
        for (const auto& c : cases) {
            CAPTURE(plugin, c.provenance);
            reset_protection_fakes();
            const char* action = plugin == 0 ? "products" : "state";
            g_pa[plugin][action].provenance = c.provenance;
            g_pa[plugin][action].status = c.status;
            g_pa[plugin][action].completeness = c.completeness;
            Rig rig;
            auto src = rig.source();
            const auto got = src.collect();
            if (c.skipped) {
                CHECK_FALSE(got.has_value());
                CHECK(src.skip_reason() == std::string(plugin == 0 ? "antivirus.products" : "bitlocker.state") +
                                               ":bounded");
            } else {
                REQUIRE(got.has_value());
                const std::string section = plugin == 0 ? "av_product" : "encryption";
                CHECK(got->first.find("st\x1f" + section + "\x1f" + c.section_level + "\x1f" +
                                      c.provenance + "\x1e") != std::string::npos);
            }
        }
    }
}

TEST_CASE("protection collect: an unanswered service read marks only its own section",
          "[sync][protection][skip]") {
    // The three sections with their rows, then the service section as a status with none.
    const std::string expected = "cfg\x1f"
                                 "schema\x1f"
                                 "2\x1e"
                                 "st\x1f"
                                 "av_product\x1f"
                                 "ok\x1f"
                                 "-\x1e"
                                 "av_product\x1f"
                                 "Acme Guard\x1f"
                                 "active\x1e"
                                 "st\x1f"
                                 "av_status\x1f"
                                 "ok\x1f"
                                 "-\x1e"
                                 "av_status\x1f"
                                 "enabled\x1f"
                                 "2026-12-01\x1e"
                                 "st\x1f"
                                 "encryption\x1f"
                                 "ok\x1f"
                                 "-\x1e"
                                 "encryption\x1f"
                                 "C:\x1f"
                                 "encrypted\x1f"
                                 "xts_aes_128\x1e"
                                 "st\x1f"
                                 "service\x1f"
                                 "unavailable\x1f"
                                 "agent:no_answer\x1e";
    for (const char* how : {"timed_out", "rejected", "busy", "bounded"}) {
        CAPTURE(how);
        reset_protection_fakes();
        Rig rig;
        rig.watched = {"sshd"};
        const std::string_view cause{how};
        if (cause == "timed_out")
            rig.calls.outcome[4] = BoundedCallStatus::TimedOut;
        else if (cause == "rejected")
            rig.calls.outcome[4] = BoundedCallStatus::Rejected;
        else if (cause == "bounded")
            g_pa[2]["list"] = {"", YUZU_RESULT_STATUS_CONSTRAINED,
                               YUZU_RESULT_COMPLETENESS_PARTIAL, 1, "subprocess_runner:deadline"};
        auto held = cause == "busy" ? CollectorWorkers::admit(rig.workers, "services")
                                    : decltype(CollectorWorkers::admit(rig.workers, "services")){};
        auto src = rig.source();
        const auto got = src.collect();
        REQUIRE(got.has_value());
        CHECK(got->first == expected);
        CHECK(got->second == yuzu::agent::sha256_hex(expected));
        CHECK(src.skip_reason().empty());
    }
}

TEST_CASE("protection collect: the teardown barrier waits for a parked protection worker",
          "[sync][protection][skip]") {
    reset_protection_fakes();
    Rig rig;
    // A worker still inside the plugin holds its flag until it returns; the barrier counts it.
    auto parked = CollectorWorkers::admit(rig.workers, "antivirus");
    REQUIRE(static_cast<bool>(parked));
    CHECK(rig.workers->outstanding() == 1);
    CHECK_FALSE(yuzu::agent::drain_collector_workers(*rig.workers, std::chrono::milliseconds{0},
                                                     [](std::size_t) {}));
    parked = {};
    CHECK(rig.workers->outstanding() == 0);
    CHECK(yuzu::agent::drain_collector_workers(*rig.workers, std::chrono::milliseconds{0},
                                               [](std::size_t) {}));
}

namespace {
// A real SyncScheduler over the protection source, its sends and KV in memory.
struct SchedRig {
    Rig rig;
    struct Rpc {
        std::string hash;
        std::string blob;
    };
    std::vector<Rpc> rpcs;
    std::map<std::string, std::string> kv;
    std::unique_ptr<SyncScheduler> sched;

    explicit SchedRig(ProtectionPlugins plugins = {&kFakeAv, &kFakeBl, &kFakeSvc}) {
        reset_protection_fakes();
        sched = std::make_unique<SyncScheduler>(
            "agent-1",
            [this](const std::string& k) {
                const auto it = kv.find(k);
                return it == kv.end() ? std::string{} : it->second;
            },
            [this](const std::string& k, const std::string& v) { kv[k] = v; },
            [this](const std::vector<std::pair<std::string, std::string>>& hashes,
                   const std::vector<std::pair<std::string, std::string>>& blobs)
                -> std::optional<std::vector<std::string>> {
                Rpc rpc;
                for (const auto& [name, h] : hashes)
                    if (name == "protection")
                        rpc.hash = h;
                for (const auto& [name, b] : blobs)
                    if (name == "protection")
                        rpc.blob = b;
                rpcs.push_back(std::move(rpc));
                return std::vector<std::string>{};
            });
        sched->add_source(rig.source(plugins));
    }
    std::string key(const char* field) const { return SyncScheduler::kv_key("protection", field); }
    // A live agent wakes at least every kMaxTickSeconds.
    std::int64_t walk(std::int64_t from, std::int64_t to, std::size_t want_rpcs) {
        std::int64_t t = from;
        while (t < to && rpcs.size() < want_rpcs) {
            t = std::min(t + SyncScheduler::kMaxTickSeconds.count(), to);
            sched->tick(t);
        }
        return t;
    }
};
constexpr std::int64_t kStart = 1000;
constexpr std::int64_t kTwoDays = 2 * 86400;
} // namespace

TEST_CASE("protection scheduler: a section that does not answer sends nothing and keeps the last hash",
          "[sync][protection][skip]") {
    SchedRig r;
    r.sched->tick(kStart);
    std::int64_t t = r.walk(kStart, kStart + kTwoDays, 1);
    REQUIRE(r.rpcs.size() == 1);
    REQUIRE_FALSE(r.rpcs[0].blob.empty());
    const std::string h0 = r.rpcs[0].hash;
    REQUIRE(r.kv.at(r.key("last_hash")) == h0);

    // The next day's first call (the fourth in all) does not answer.
    r.rig.calls.outcome[4] = BoundedCallStatus::TimedOut;
    while (r.kv.at(r.key("skip_streak")) == "0" && t < kStart + 4 * 86400) {
        t += SyncScheduler::kMaxTickSeconds.count();
        r.sched->tick(t);
    }
    CHECK(r.rpcs.size() == 1);
    CHECK(r.kv.at(r.key("last_hash")) == h0);
    CHECK(r.kv.at(r.key("skip_streak")) == "1");
    CHECK(r.kv.at(r.key("last_skip")) == "antivirus.products:timed_out");
    // skip_backoff: the retry is one hour out, not a day.
    CHECK(std::stoll(r.kv.at(r.key("next_fire"))) == t + SyncScheduler::kSkipRetryBase.count());
}

TEST_CASE("protection scheduler: a forced cycle records no skip on its own tick",
          "[sync][protection][skip]") {
    SchedRig r;
    r.sched->tick(kStart);
    std::int64_t t = r.walk(kStart, kStart + kTwoDays, 1);
    REQUIRE(r.rpcs.size() == 1);

    // The forced attempt is call 4 and the scheduled attempt after it is call 5; neither answers.
    r.rig.calls.outcome[4] = BoundedCallStatus::TimedOut;
    r.rig.calls.outcome[5] = BoundedCallStatus::TimedOut;
    REQUIRE_FALSE(r.sched->request_now("protection", std::chrono::seconds{0}).empty());
    t += 60;
    r.sched->tick(t);
    CHECK(r.rig.calls.limits.size() == 4);
    CHECK(r.rpcs.size() == 1);
    CHECK(r.kv.at(r.key("skip_streak")) == "0"); // no skip recorded by the forced pass
    t += SyncScheduler::kMinTickSeconds.count();
    r.sched->tick(t);
    CHECK(r.rig.calls.limits.size() == 5);
    CHECK(r.rpcs.size() == 1);
    CHECK(r.kv.at(r.key("skip_streak")) == "1");
    CHECK(r.kv.at(r.key("last_skip")) == "antivirus.products:timed_out");
}

TEST_CASE("protection scheduler: a host with neither plugin sends its status-only report and records no skip",
          "[sync][protection][skip]") {
    SchedRig r({nullptr, nullptr});
    r.sched->tick(kStart);
    r.walk(kStart, kStart + kTwoDays, 1);
    REQUIRE(r.rpcs.size() == 1);
    for (const char* section : {"av_product", "av_status", "encryption"})
        CHECK(r.rpcs[0].blob.find(std::string("st\x1f") + section +
                                  "\x1f" "unavailable\x1f" "agent:plugin_not_loaded\x1e") !=
              std::string::npos);
    CHECK(r.kv.at(r.key("last_hash")) == r.rpcs[0].hash);
    CHECK(r.kv.at(r.key("skip_streak")) == "0");
    CHECK(r.kv.at(r.key("last_skip")).empty());
    CHECK(r.rig.calls.limits.empty());
}
