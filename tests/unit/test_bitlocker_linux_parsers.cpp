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
        return devices_refused(names, [&](const std::string& n) { return errnos[n]; });
    };
    CHECK_FALSE(refused({"sda", "sda1"}, {}));                    // every device opened
    CHECK_FALSE(refused({}, {}));                                 // no devices
    CHECK(refused({"sda", "sda1"}, {{"sda1", EACCES}}));          // one of them refused
    CHECK(refused({"sda"}, {{"sda", EPERM}}));
    CHECK_FALSE(refused({"sda", "sr0", "ram0"}, {{"sda", ENOENT}, {"sr0", ENXIO}, {"ram0", EBUSY}}));
}
