// Protection daily-sync tests (ADR-0016): the row schema validators, the answer parser, the typed
// result precedence, the report blob and the source's bounded collection. Pure: every plugin
// answer is a fixture string or a fake descriptor, every bounded call is a scripted runner, and
// nothing here waits on a clock.

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include "sync_source_protection.hpp"

#include <protection_row_schema.hpp>

#include <string>
#include <string_view>
#include <vector>

using namespace yuzu::shared;
using yuzu::agent::parse_protection_rows;
using yuzu::agent::ProtectionSection;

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
    CHECK(protection_method_ok("XTS-AES 128"));
    CHECK(protection_method_ok("aes-xts-plain64"));
    CHECK(protection_method_ok(std::string(32, 'm')));
    CHECK_FALSE(protection_method_ok(std::string(33, 'm')));
    CHECK_FALSE(protection_method_ok(""));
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
    CHECK(protection_in(kProtectionProductStates, "snoozed"));
    CHECK_FALSE(protection_in(kProtectionProductStates, "running"));
    CHECK(protection_in(kProtectionRealtimeStates, "unknown"));
    CHECK(protection_in(kProtectionEncryptionStates, "decrypting"));
    CHECK_FALSE(protection_in(kProtectionEncryptionStates, ""));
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
    const auto s = parse_products(std::string(kProductsOk) + "av_product|Acme\\|Guard|enabled\n");
    REQUIRE(s.level == "ok");
    REQUIRE(s.rows == Rows{{"Acme|Guard", "enabled"}});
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
    const auto exact = parse_products(std::string(kProductsOk) + "av_product|" + at + "|enabled\n");
    REQUIRE(exact.level == "ok");
    CHECK(exact.rows.front().front() == at);
    const auto over =
        parse_products(std::string(kProductsOk) + "av_product|" + at + "n|enabled\n");
    REQUIRE(over.level == "ok");
    CHECK(over.rows.front().front() == at);
}

TEST_CASE("protection parse: out-of-vocabulary and malformed rows drop the section's rows",
          "[sync][protection][parse]") {
    const auto bad_state = parse_products(std::string(kProductsOk) +
                                          "av_product|A|enabled\nav_product|B|bogus\n");
    CHECK(bad_state.level == "unavailable");
    CHECK(bad_state.reason == "agent:rows_dropped=1");
    CHECK(bad_state.rows.empty());

    const auto bad_date = parse_status(std::string(kStatusOk) + "av_status|enabled|2026-02-31\n");
    CHECK(bad_date.reason == "agent:rows_dropped=1");
    const auto stamp =
        parse_status(std::string(kStatusOk) + "av_status|enabled|2026-12-01T10:00:00Z\n");
    CHECK(stamp.reason == "agent:rows_dropped=1");
    const auto extra = parse_products(std::string(kProductsOk) + "av_product|A|enabled|x\n");
    CHECK(extra.reason == "agent:rows_dropped=1");
    const auto empty_name = parse_products(std::string(kProductsOk) + "av_product||enabled\n");
    CHECK(empty_name.reason == "agent:rows_dropped=1");
}

TEST_CASE("protection parse: the same product twice drops the section's rows",
          "[sync][protection][parse]") {
    for (const char* second : {"av_product|Dup|enabled\n", "av_product|Dup|disabled\n"}) {
        const auto s = parse_products(std::string(kProductsOk) + "av_product|Dup|enabled\n" + second);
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
            t += "av_product|P" + std::to_string(i) + "|enabled\n";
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
    const auto none = parse_products("av_product|A|enabled\n");
    CHECK(none.level == "unavailable");
    CHECK(none.reason == "agent:no_status_row");
    CHECK(none.rows.empty());
    const auto two = parse_products(std::string(kProductsOk) + kProductsOk + "av_product|A|enabled\n");
    CHECK(two.reason == "agent:no_status_row");
    CHECK(two.rows.empty());
    const auto other_action = parse_products("status|status|supported|-\nav_product|A|enabled\n");
    CHECK(other_action.reason == "agent:no_status_row");
    const auto bad = parse_products("status|products|maybe|-\nav_product|A|enabled\n");
    CHECK(bad.level == "unavailable");
    CHECK(bad.reason == "agent:bad_status");
    CHECK(bad.rows.empty());
}

TEST_CASE("protection parse: the answers the plugins give in this build carry no schema rows",
          "[sync][protection][parse]") {
    // Windows, Linux and macOS shapes of antivirus products and status.
    for (const char* text : {"av|Defender|enabled|current\n", "av|ClamAV|running\nav_count|0\n",
                             "av|XProtect|active\nxprotect_version|2200\n"}) {
        const auto s = parse_products(text);
        CHECK(s.level == "unavailable");
        CHECK(s.rows.empty());
    }
    for (const char* text :
         {"realtime_protection|enabled\ndefinition_version|1.2\nlast_update|2026-12-01\n",
          "status|not_available\n", "status|unknown\ndefinition_version|x\n"}) {
        const auto s = parse_status(text);
        CHECK(s.level == "unavailable");
        CHECK(s.reason == "agent:no_status_row");
        CHECK(s.rows.empty());
    }
}

TEST_CASE("protection parse: constrained and unsupported answers are status-only",
          "[sync][protection][parse]") {
    const auto c = parse_products("status|products|constrained|wmi:denied\nav_product|A|enabled\n");
    CHECK(c.level == "constrained");
    CHECK(c.reason == "wmi:denied");
    CHECK(c.rows.empty());
    const auto u = parse_products("status|products|unsupported|-\nav_product|A|enabled\n");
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
                                "av_status|enabled|2026-12-01\ndefinition_version|9.9\n"
                                "last_quick_scan|2026-12-02T01:00:00Z\n");
    REQUIRE(s.level == "ok");
    CHECK(s.rows == Rows{{"enabled", "2026-12-01"}});
}
