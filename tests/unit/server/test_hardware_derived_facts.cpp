/// @file test_hardware_derived_facts.cpp
/// Tests for the PURE hardware derivation header (hardware_derived_facts.hpp): device type from
/// a stored chassis name, device type and marketing name from a model identifier, CPU family
/// and generation from a CPU model string. Every input is a literal string; nothing here
/// touches a store, a section or the network.

#include "hardware_derived_facts.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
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

TEST_CASE("derived facts: model identifier table is well formed", "[hardware][derived]") {
    REQUIRE(kModelIdentifiers.size() == 47);
    for (std::size_t i = 0; i < kModelIdentifiers.size(); ++i) {
        const auto& row = kModelIdentifiers[i];
        INFO(row.identifier);
        CHECK(derived_detail::identifier_prefix(row.identifier).has_value());
        CHECK((row.device_type == kDeviceTypeLaptop || row.device_type == kDeviceTypeDesktop));
        CHECK_FALSE(row.marketing_name.empty());
        CHECK(row.marketing_name.size() <= kDeviceCiMaxFieldLen);
        // No identifier appears twice.
        const auto dup = std::count_if(kModelIdentifiers.begin(), kModelIdentifiers.end(),
                                       [&](const ModelIdentifierRow& o) {
                                           return o.identifier == row.identifier;
                                       });
        CHECK(dup == 1);
    }
}

TEST_CASE("derived facts: marketing name is an exact table hit", "[hardware][derived]") {
    CHECK(marketing_name_from_model_identifier("Mac16,10") == "Mac mini (2024)");
    CHECK(marketing_name_from_model_identifier("MacBookAir10,1") == "MacBook Air (M1, 2020)");
    CHECK(marketing_name_from_model_identifier("Mac14,8") == "Mac Pro (2023)");
    constexpr std::array<std::string_view, 9> nearMisses{
        "Mac14,2 ", "mac14,2", "Mac14,20", "Mac14", "MacBookPro18,3x", "Mac99,1", "",
        "MacBookPro16,1", // grammar-valid, absent from the table: no marketing name
        "Mac14,2\n"};
    REQUIRE(nearMisses.size() == 9);
    for (const auto n : nearMisses) {
        INFO(n);
        CHECK_FALSE(marketing_name_from_model_identifier(n).has_value());
    }
    const std::string over(kDerivationMaxInputBytes + 1, 'M');
    CHECK_FALSE(marketing_name_from_model_identifier(over).has_value());
}

TEST_CASE("derived facts: device type from a model identifier", "[hardware][derived]") {
    // Table hits.
    CHECK(device_type_from_model_identifier("Mac16,10") == kDeviceTypeDesktop);
    CHECK(device_type_from_model_identifier("Mac14,2") == kDeviceTypeLaptop);
    // Prefix grammar outside the table.
    CHECK(device_type_from_model_identifier("MacBookPro16,1") == kDeviceTypeLaptop);
    CHECK(device_type_from_model_identifier("MacBookAir9,1") == kDeviceTypeLaptop);
    CHECK(device_type_from_model_identifier("MacBook10,1") == kDeviceTypeLaptop);
    CHECK(device_type_from_model_identifier("iMac20,1") == kDeviceTypeDesktop);
    CHECK(device_type_from_model_identifier("iMacPro1,1") == kDeviceTypeDesktop);
    CHECK(device_type_from_model_identifier("Macmini8,1") == kDeviceTypeDesktop);
    CHECK(device_type_from_model_identifier("MacPro7,1") == kDeviceTypeDesktop);
    // Digit bounds: one and two digits on each side are accepted.
    CHECK(device_type_from_model_identifier("iMac1,1") == kDeviceTypeDesktop);
    CHECK(device_type_from_model_identifier("iMac12,12") == kDeviceTypeDesktop);
    constexpr std::array<std::string_view, 14> refused{
        "Mac99,1",       // a bare Mac<N>,<M> outside the table
        "iMac123,1",     // three digits before the comma
        "iMac1,123",     // three digits after the comma
        "iMac,1",        // zero digits before the comma
        "iMac1,",        // zero digits after the comma
        "iMac-1,1",      // sign
        "iMacx,1",       // non-numeric
        "iMac11",        // no comma
        "iMac11;1",      // wrong separator
        "iMac11,1 ",     // trailing space
        "imac11,1",      // wrong case
        "MacBookPro",    // no digits
        "Macmini8,1x",   // trailing byte
        ""};
    REQUIRE(refused.size() == 14);
    for (const auto n : refused) {
        INFO(n);
        CHECK_FALSE(device_type_from_model_identifier(n).has_value());
    }
    const std::string over = "iMac1,1" + std::string(kDerivationMaxInputBytes, ' ');
    CHECK_FALSE(device_type_from_model_identifier(over).has_value());
}
