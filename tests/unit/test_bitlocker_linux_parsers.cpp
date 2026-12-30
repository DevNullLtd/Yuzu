/**
 * test_bitlocker_linux_parsers.cpp -- bitlocker_linux_parsers.hpp: the AM-12 row of a LUKS block
 * device, the row cap and the rule for a device that was not probed. Portable and unguarded: pure
 * string and errno handling, no filesystem I/O.
 */
#include "bitlocker_linux_parsers.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cerrno>
#include <string>
#include <vector>

using namespace yuzu::bitlocker::linux_dm;

TEST_CASE("format_state_row: a LUKS device is an encrypted volume with no method",
          "[agent][bitlocker_linux_parsers]") {
    CHECK(format_state_row("sda3", "encrypted") == "encryption|sda3|encrypted|-");
    CHECK(format_state_row("nvme0n1p3", "encrypted") == "encryption|nvme0n1p3|encrypted|-");
    CHECK(format_state_row("dm-0", "encrypted") == "encryption|dm-0|encrypted|-");
}

TEST_CASE("format_state_row: a name the schema refuses gets no row", "[agent][bitlocker_linux_parsers]") {
    for (const std::string name : {"", "/dev/sda3", "my disk", "a|b", "-sda"}) {
        CAPTURE(name);
        CHECK_FALSE(format_state_row(name, "encrypted").has_value());
    }
    CHECK_FALSE(format_state_row(std::string(65, 'a'), "encrypted").has_value());
}

TEST_CASE("luks_state_rows: rows in device order, a refused name skipped and the answer constrained",
          "[agent][bitlocker_linux_parsers]") {
    yuzu::shared::ConstraintAccumulator clean;
    CHECK(luks_state_rows({"sda3", "dm-1"}, {}, {}, {}, clean) ==
          std::vector<std::string>{"encryption|sda3|encrypted|-", "encryption|dm-1|encrypted|-"});
    CHECK_FALSE(clean.any_failure());

    yuzu::shared::ConstraintAccumulator none;
    CHECK(luks_state_rows({}, {}, {}, {}, none).empty());
    CHECK_FALSE(none.any_failure());

    yuzu::shared::ConstraintAccumulator refused;
    CHECK(luks_state_rows({"sda3", "/dev/x"}, {}, {}, {}, refused) ==
          std::vector<std::string>{"encryption|sda3|encrypted|-"});
    CHECK(refused.reason() == "bitlocker:volume_id_unreadable");
}

TEST_CASE("luks_state_rows: a device with no valid primary header is an unknown row, constrained",
          "[agent][bitlocker_linux_parsers]") {
    yuzu::shared::ConstraintAccumulator damaged;
    CHECK(luks_state_rows({"sda3"}, {"sdb"}, {}, {}, damaged) ==
          std::vector<std::string>{"encryption|sda3|encrypted|-", "encryption|sdb|unknown|-"});
    CHECK(damaged.reason() == "bitlocker:luks_primary_header_invalid");
}

TEST_CASE("luks_state_rows: a device under re-encryption is an unknown row, constrained",
          "[bitlocker_linux_parsers]") {
    yuzu::shared::ConstraintAccumulator constraint;
    CHECK(luks_state_rows({"sda3"}, {}, {"sdb"}, {}, constraint) ==
          std::vector<std::string>{"encryption|sda3|encrypted|-", "encryption|sdb|unknown|-"});
    CHECK(constraint.reason() == "bitlocker:luks_reencryption_in_progress");
}

TEST_CASE("luks_state_rows: a device with the null cipher is an unknown row, constrained",
          "[agent][bitlocker_linux_parsers]") {
    yuzu::shared::ConstraintAccumulator constraint;
    CHECK(luks_state_rows({"sda3"}, {}, {}, {"sdb"}, constraint) ==
          std::vector<std::string>{"encryption|sda3|encrypted|-", "encryption|sdb|unknown|-"});
    CHECK(constraint.reason() == "bitlocker:luks_null_cipher");
}

TEST_CASE("luks_state_rows: the row cap holds at the schema's limit and constrains past it",
          "[agent][bitlocker_linux_parsers]") {
    const auto names = [](std::size_t n) {
        std::vector<std::string> v;
        for (std::size_t i = 0; i < n; ++i)
            v.push_back("sd" + std::to_string(i));
        return v;
    };
    yuzu::shared::ConstraintAccumulator at_cap;
    CHECK(luks_state_rows(names(yuzu::shared::kProtectionMaxVolumes), {}, {}, {}, at_cap).size() ==
          yuzu::shared::kProtectionMaxVolumes);
    CHECK_FALSE(at_cap.any_failure());

    yuzu::shared::ConstraintAccumulator over_cap;
    CHECK(luks_state_rows(names(yuzu::shared::kProtectionMaxVolumes + 1), {}, {}, {}, over_cap).size() ==
          yuzu::shared::kProtectionMaxVolumes);
    CHECK(over_cap.reason() == "bitlocker:volume_rows_capped");
}

TEST_CASE("record_unread: only EACCES or EPERM on a listed device is a refusal",
          "[agent][bitlocker_linux_parsers]") {
    yuzu::shared::ConstraintAccumulator nothing;
    CHECK_FALSE(record_unread(false, {}, nothing));
    CHECK_FALSE(nothing.any_failure());

    for (const int err : {EACCES, EPERM}) {
        CAPTURE(err);
        yuzu::shared::ConstraintAccumulator constraint;
        CHECK(record_unread(false, {err}, constraint));
    }
}

TEST_CASE("record_unread: every part of the scan that did not complete is its own closed token",
          "[agent][bitlocker_linux_parsers]") {
    const auto reason_of = [](bool listing_failed, std::vector<int> unread) {
        yuzu::shared::ConstraintAccumulator constraint;
        CHECK_FALSE(record_unread(listing_failed, unread, constraint));
        return constraint.reason();
    };
    CHECK(reason_of(true, {}) == "bitlocker:block_listing_failed");
    // A listed device with no /dev node is a device not read.
    CHECK(reason_of(false, {ENOENT}) == "bitlocker:device_open_failed");
    CHECK(reason_of(false, {EIO, ENXIO}) == "bitlocker:device_open_failed");
    CHECK(reason_of(true, {EBUSY}) ==
          "bitlocker:block_listing_failed,bitlocker:device_open_failed");
}

TEST_CASE("scan_refusal: a scan that did not complete or was refused yields no row",
          "[agent][bitlocker_linux_parsers]") {
    using yuzu::bitlocker::linux_dm::ScanRefusal;
    for (const std::string failure :
         {"luks:deadline_exceeded", "luks:call_in_progress", "luks:abandoned_call_pending",
          "luks:unsupported"}) {
        CAPTURE(failure);
        yuzu::shared::ConstraintAccumulator constraint;
        CHECK(scan_refusal(failure, false, {}, constraint) ==
              ScanRefusal{YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL,
                          failure});
    }
    yuzu::shared::ConstraintAccumulator refused;
    CHECK(scan_refusal("", false, {EACCES}, refused) ==
          ScanRefusal{YUZU_RESULT_STATUS_PERMISSION_DENIED, YUZU_RESULT_COMPLETENESS_PARTIAL,
                      "bitlocker:block_devices_unreadable"});
    // A device missed for another reason leaves the rows as the answer, and it is constrained.
    yuzu::shared::ConstraintAccumulator missed;
    CHECK_FALSE(scan_refusal("", false, {EIO}, missed).has_value());
    CHECK(missed.reason() == "bitlocker:device_open_failed");
    yuzu::shared::ConstraintAccumulator clean;
    CHECK_FALSE(scan_refusal("", false, {}, clean).has_value());
    CHECK_FALSE(clean.any_failure());
}
