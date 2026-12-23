// Protection daily-sync tests (ADR-0016): the row schema validators, the answer parser, the typed
// result precedence, the report blob and the source's bounded collection. Pure: every plugin
// answer is a fixture string or a fake descriptor, every bounded call is a scripted runner, and
// nothing here waits on a clock.

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <protection_row_schema.hpp>

#include <string>
#include <string_view>

using namespace yuzu::shared;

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
