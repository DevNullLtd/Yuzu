/// @file test_hardware_derived_facts.cpp
/// Tests for the PURE hardware derivation header (hardware_derived_facts.hpp): device type from
/// a stored chassis name, device type and marketing name from a model identifier, CPU family
/// and generation from a CPU model string. Every input is a literal string; nothing here
/// touches a store, a section or the network.

#include "hardware_derived_facts.hpp"

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <string>
#include <string_view>
#include <utility>

using namespace yuzu::server;

namespace {

struct ChassisCase {
    std::string_view name;
    std::string_view device_type;
};

// The agents' chassis names (agents/shared/smbios_parsers.hpp) and the class each maps to.
constexpr std::array<ChassisCase, 18> kMappedChassis{{
    {"Desktop", kDeviceTypeDesktop},
    {"Low Profile Desktop", kDeviceTypeDesktop},
    {"Mini Tower", kDeviceTypeDesktop},
    {"Tower", kDeviceTypeDesktop},
    {"All in One", kDeviceTypeDesktop},
    {"Space-saving", kDeviceTypeDesktop},
    {"Mini PC", kDeviceTypeDesktop},
    {"Stick PC", kDeviceTypeDesktop},
    {"Portable", kDeviceTypeLaptop},
    {"Laptop", kDeviceTypeLaptop},
    {"Notebook", kDeviceTypeLaptop},
    {"Sub Notebook", kDeviceTypeLaptop},
    {"Convertible", kDeviceTypeLaptop},
    {"Detachable", kDeviceTypeLaptop},
    {"Tablet", kDeviceTypeTablet},
    {"Main Server Chassis", kDeviceTypeServer},
    {"Rack Mount Chassis", kDeviceTypeServer},
    {"Blade", kDeviceTypeServer},
}};

} // namespace

TEST_CASE("derived facts: device type from chassis maps every named chassis",
          "[hardware][derived]") {
    REQUIRE(kMappedChassis.size() == 18);
    for (const auto& c : kMappedChassis) {
        INFO(c.name);
        const auto t = device_type_from_chassis(c.name);
        REQUIRE(t.has_value());
        CHECK(*t == c.device_type);
    }
}

TEST_CASE("derived facts: device type from chassis refuses everything else",
          "[hardware][derived]") {
    constexpr std::array<std::string_view, 23> unmapped{
        "Other", "Unknown", "Pizza Box", "Hand Held", "Docking Station", "Lunch Box",
        "Expansion Chassis", "SubChassis", "Bus Expansion Chassis", "Peripheral Chassis",
        "RAID Chassis", "Sealed-case PC", "Multi-system chassis", "Compact PCI", "Advanced TCA",
        "Blade Enclosure", "IoT Gateway", "Embedded PC", "",
        "laptop",       // wrong case
        "Notebook ",    // trailing space
        " Notebook",    // leading space
        "Desktop\n"};   // trailing control byte
    REQUIRE(unmapped.size() == 23);
    for (const auto n : unmapped) {
        INFO(n);
        CHECK_FALSE(device_type_from_chassis(n).has_value());
    }
    const std::string over(kDerivationMaxInputBytes + 1, 'x');
    CHECK_FALSE(device_type_from_chassis(over).has_value());
    // A mapped name padded past the cap is refused before any compare.
    const std::string padded = "Desktop" + std::string(kDerivationMaxInputBytes, ' ');
    CHECK_FALSE(device_type_from_chassis(padded).has_value());
}

TEST_CASE("derived facts: kDerivedSource is the wire word", "[hardware][derived]") {
    CHECK(kDerivedSource == "derived");
}
