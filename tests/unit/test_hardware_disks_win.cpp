/**
 * test_hardware_disks_win.cpp — the pure half of the Windows `disks` leg
 * (hardware_disks_win.hpp): bus and media tokens, the row, and the in-flight token that bounds the
 * drive probe.
 *
 * Portable: bus types are plain integers (the plugin static_asserts them against the SDK enum), so
 * these run on every host.
 */

#include "hardware_disks_win.hpp"

#include "disk_actions_legs.hpp" // the sibling bus vocabulary this one must agree with

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <cstdint>
#include <optional>
#include <utility>

using namespace yuzu::hardware::windisk;
namespace da = yuzu::disk_actions;

TEST_CASE("hardware disks: bus_token names the STORAGE_BUS_TYPE values",
          "[hardware][disks][windows]") {
    CHECK(bus_token(17) == "nvme");
    CHECK(bus_token(11) == "sata");
    CHECK(bus_token(3) == "sata");
    CHECK(bus_token(7) == "usb");
    CHECK(bus_token(10) == "sas");
    CHECK(bus_token(1) == "scsi");
    CHECK(bus_token(8) == "raid");
    CHECK(bus_token(9) == "iscsi");
    CHECK(bus_token(12) == "sd");
    CHECK(bus_token(13) == "mmc");
    CHECK(bus_token(14) == "virtual");
    CHECK(bus_token(15) == "virtual");
    CHECK(bus_token(16) == "spaces");
    CHECK(bus_token(0) == "unknown");
    CHECK(bus_token(99) == "unknown");
}

TEST_CASE("hardware disks: bus_token agrees with disk_actions.smart",
          "[hardware][disks][windows]") {
    // The integers are the ones disk_actions_win.cpp's bus_from_storage_type maps to each Bus.
    const std::pair<std::uint32_t, da::Bus> smart[] = {
        {17, da::Bus::Nvme},    {11, da::Bus::Sata},    {3, da::Bus::Sata},
        {7, da::Bus::Usb},      {10, da::Bus::Sas},     {14, da::Bus::Virtual},
        {15, da::Bus::Virtual}, {0, da::Bus::Unknown}};
    for (const auto& [bus_type, bus] : smart) {
        CAPTURE(bus_type);
        CHECK(bus_token(bus_type) == da::bus_token(bus));
    }
}

TEST_CASE("hardware disks: media comes from the seek penalty, Removable from WMI",
          "[hardware][disks][windows]") {
    CHECK(media_token(false, "Removable Media") == "Removable");
    CHECK(media_token(true, "Removable media other than floppy") == "Removable");
    CHECK(media_token(std::nullopt, "Removable Media") == "Removable");
    CHECK(media_token(false, "Fixed hard disk media") == "SSD");
    CHECK(media_token(true, "Fixed hard disk media") == "HDD");
    CHECK(media_token(std::nullopt, "Fixed hard disk media") == "unknown"); // never HDD from text
    CHECK(media_token(std::nullopt, "") == "unknown");
}

TEST_CASE("hardware disks: row with a drive that answered", "[hardware][disks][windows]") {
    CHECK(format_disk_row(0, "KINGSTON OM8TAP41024K1-A00", 953, "Fixed hard disk media",
                          DiskIdentity{17, false}) ==
          "disk|0|KINGSTON OM8TAP41024K1-A00|953|SSD|nvme");
}

TEST_CASE("hardware disks: row with a drive that did not answer", "[hardware][disks][windows]") {
    // Index, model and size are written as before; the WMI stack label is never a fallback.
    CHECK(format_disk_row(64, "Generic Disk", 931, "Fixed hard disk media", std::nullopt) ==
          "disk|64|Generic Disk|931|unknown|unknown");
    CHECK(format_disk_row(1, "", 0, "Removable Media", std::nullopt) ==
          "disk|1||0|Removable|unknown");
}

TEST_CASE("hardware disks: the in-flight token follows its owner", "[hardware][disks][windows]") {
    std::atomic<bool> flag{false};

    SECTION("a refused call destroys the closure unrun, and the next acquire succeeds") {
        auto token = try_acquire_in_flight(flag);
        REQUIRE(token != nullptr);
        CHECK(try_acquire_in_flight(flag) == nullptr);
        {
            const auto unrun = [held = std::move(token)] {};
            CHECK(flag.load());
        }
        CHECK_FALSE(flag.load());
        CHECK(try_acquire_in_flight(flag) != nullptr);
    }

    SECTION("a moved-from token clears nothing; the final owner clears it once") {
        {
            auto first = try_acquire_in_flight(flag);
            auto owner = std::move(first);
            first.reset();
            CHECK(flag.load());
            owner.reset();
            CHECK_FALSE(flag.load());
            flag.store(true); // a later holder: nothing left over may clear it
        }
        CHECK(flag.load());
    }
}
