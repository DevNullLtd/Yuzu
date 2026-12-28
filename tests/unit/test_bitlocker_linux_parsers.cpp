/**
 * test_bitlocker_linux_parsers.cpp -- bitlocker_linux_parsers.hpp: the AM-12 row of a LUKS block
 * device, the row cap and the refused-open rule. Portable and unguarded: pure string handling and
 * an injected open, no filesystem I/O.
 */
#include "bitlocker_linux_parsers.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cerrno>
#include <map>
#include <string>
#include <vector>

using namespace yuzu::bitlocker::linux_dm;

TEST_CASE("format_state_row: a LUKS device is an encrypted volume with no method",
          "[agent][bitlocker_linux_parsers]") {
    CHECK(format_state_row("sda3") == "encryption|sda3|encrypted|-");
    CHECK(format_state_row("nvme0n1p3") == "encryption|nvme0n1p3|encrypted|-");
    CHECK(format_state_row("dm-0") == "encryption|dm-0|encrypted|-");
}

TEST_CASE("format_state_row: a name the schema refuses gets no row", "[agent][bitlocker_linux_parsers]") {
    for (const std::string name : {"", "/dev/sda3", "my disk", "a|b", "-sda"}) {
        CAPTURE(name);
        CHECK_FALSE(format_state_row(name).has_value());
    }
    CHECK_FALSE(format_state_row(std::string(65, 'a')).has_value());
}

TEST_CASE("luks_state_rows: rows in device order, a refused name skipped and the answer constrained",
          "[agent][bitlocker_linux_parsers]") {
    yuzu::shared::ConstraintAccumulator clean;
    CHECK(luks_state_rows({"sda3", "dm-1"}, clean) ==
          std::vector<std::string>{"encryption|sda3|encrypted|-", "encryption|dm-1|encrypted|-"});
    CHECK_FALSE(clean.any_failure());

    yuzu::shared::ConstraintAccumulator none;
    CHECK(luks_state_rows({}, none).empty());
    CHECK_FALSE(none.any_failure());

    yuzu::shared::ConstraintAccumulator refused;
    CHECK(luks_state_rows({"sda3", "/dev/x"}, refused) ==
          std::vector<std::string>{"encryption|sda3|encrypted|-"});
    CHECK(refused.reason() == "bitlocker:volume_id_unreadable");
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
    CHECK(luks_state_rows(names(yuzu::shared::kProtectionMaxVolumes), at_cap).size() ==
          yuzu::shared::kProtectionMaxVolumes);
    CHECK_FALSE(at_cap.any_failure());

    yuzu::shared::ConstraintAccumulator over_cap;
    CHECK(luks_state_rows(names(yuzu::shared::kProtectionMaxVolumes + 1), over_cap).size() ==
          yuzu::shared::kProtectionMaxVolumes);
    CHECK(over_cap.reason() == "bitlocker:volume_rows_capped");
}

TEST_CASE("devices_refused: only EACCES or EPERM on an existing device is a refusal",
          "[agent][bitlocker_linux_parsers]") {
    const auto refused = [](std::vector<std::string> names, std::map<std::string, int> errnos) {
        yuzu::shared::ConstraintAccumulator constraint;
        return devices_refused(names, [&](const std::string& n) { return errnos[n]; }, constraint);
    };
    CHECK_FALSE(refused({"sda", "sda1"}, {}));                    // every device opened
    CHECK_FALSE(refused({}, {}));                                 // no devices
    CHECK(refused({"sda", "sda1"}, {{"sda1", EACCES}}));          // one of them refused
    CHECK(refused({"sda"}, {{"sda", EPERM}}));
    CHECK_FALSE(refused({"sda", "sr0", "ram0"}, {{"sda", ENOENT}, {"sr0", ENXIO}, {"ram0", EBUSY}}));
}

TEST_CASE("devices_refused: an open that fails any other way is a device not read, and constrains",
          "[agent][bitlocker_linux_parsers]") {
    const auto reason_of = [](std::vector<std::string> names, std::map<std::string, int> errnos) {
        yuzu::shared::ConstraintAccumulator constraint;
        CHECK_FALSE(
            devices_refused(names, [&](const std::string& n) { return errnos[n]; }, constraint));
        return constraint.reason();
    };
    CHECK(reason_of({"sda", "sda1"}, {}).empty());
    CHECK(reason_of({"sda"}, {{"sda", ENOENT}}).empty()); // the node vanished: nothing to read
    CHECK(reason_of({"sr0"}, {{"sr0", ENXIO}}) == "bitlocker:device_open_failed");
    CHECK(reason_of({"sda", "sdb"}, {{"sda", EBUSY}, {"sdb", EIO}}) == "bitlocker:device_open_failed");
}

TEST_CASE("record_scan_failures: every read that did not complete is its own closed token",
          "[agent][bitlocker_linux_parsers]") {
    const auto reason_of = [](ScanFacts facts) {
        yuzu::shared::ConstraintAccumulator constraint;
        record_scan_failures(facts, constraint);
        return constraint.reason();
    };
    CHECK(reason_of({}).empty());
    CHECK(reason_of({.listing_failed = true}) == "bitlocker:block_listing_failed");
    CHECK(reason_of({.probe_failed = true}) == "bitlocker:blkid_probe_failed");
    CHECK(reason_of({.device_dropped = true}) == "bitlocker:luks_device_dropped");
    CHECK(reason_of({true, true, true}) ==
          "bitlocker:block_listing_failed,bitlocker:blkid_probe_failed,bitlocker:luks_device_dropped");
}
