/// @file test_hardware_derived_facts.cpp
/// Tests for the PURE hardware derivation header (hardware_derived_facts.hpp): device type from
/// a stored chassis name, device type and marketing name from a model identifier, CPU family
/// and generation from a CPU model string. Every input is a literal string; nothing here
/// touches a store, a section or the network.

#include "hardware_derived_facts.hpp"
#include "smbios_parsers.hpp" // the chassis names the agents write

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

// The server keys on the strings the agents write: every mapped name is one the shared SMBIOS
// table emits, so a rename there fails here instead of serving a null device type.
TEST_CASE("derived facts: every mapped chassis name is a name the agents write",
          "[hardware][derived]") {
    const auto& agent_names = yuzu::shared::smbios::kChassisTypeNames;
    for (const auto& c : kMappedChassis) {
        INFO(c.name);
        CHECK(std::ranges::find(agent_names, c.name) != agent_names.end());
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
    REQUIRE(kModelIdentifiers.size() == 65);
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
    // Names exactly as the manufacturer's identify-your-Mac pages publish them.
    CHECK(marketing_name_from_model_identifier("Mac15,3") == "MacBook Pro (14-inch, Nov 2023)");
    CHECK(marketing_name_from_model_identifier("Mac15,4") == "iMac (24-inch, 2023, Two ports)");
    CHECK(marketing_name_from_model_identifier("Mac17,16") == "Mac mini (M5 Pro)");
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
    CHECK(device_type_from_model_identifier("Mac17,3") == kDeviceTypeLaptop);
    CHECK(device_type_from_model_identifier("Mac17,14") == kDeviceTypeDesktop);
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

namespace {

struct LineageCase {
    std::string_view model;
    std::string_view family;
    int generation; // 0 = no generation derived
};

} // namespace

TEST_CASE("derived facts: cpu lineage yields family and generation", "[hardware][derived]") {
    // Literal model strings as the agents report them.
    constexpr std::array<LineageCase, 14> cases{{
        {"Intel(R) Core(TM) i7-8565U CPU @ 1.80GHz", "Core i7", 8},
        {"Intel(R) Core(TM) i7-1185G7 @ 3.00GHz", "Core i7", 11},
        {"Intel(R) Core(TM) i5-10210U CPU @ 1.60GHz", "Core i5", 10},
        {"Intel(R) Core(TM) i7-1068NG7 CPU @ 2.30GHz", "Core i7", 10},
        {"13th Gen Intel(R) Core(TM) i9-13900KF", "Core i9", 13},
        {"Intel(R) Core(TM) Ultra 7 155H", "Core Ultra 7", 1},
        {"Intel(R) Core(TM) Ultra 7 265KF", "Core Ultra 7", 2},
        {"AMD Ryzen 7 5800X 8-Core Processor", "Ryzen 7", 5},
        {"AMD Ryzen 7 PRO 4750U with Radeon Graphics", "Ryzen 7", 4},
        {"AMD Ryzen 9 7945HX3D", "Ryzen 9", 7},
        {"Apple M4", "Apple M4", 4},
        {"Apple M2 Pro", "Apple M2", 2},
        {"Apple M1 Max", "Apple M1", 1},
        {"Apple M2 Ultra", "Apple M2", 2},
    }};
    REQUIRE(cases.size() == 14);
    for (const auto& c : cases) {
        INFO(c.model);
        const auto l = cpu_lineage_from_model(c.model);
        REQUIRE(l.has_value());
        CHECK(l->family == c.family);
        REQUIRE(l->generation.has_value());
        CHECK(*l->generation == c.generation);
    }
}

TEST_CASE("derived facts: cpu lineage yields the family alone", "[hardware][derived]") {
    constexpr std::array<LineageCase, 20> cases{{
        {"Intel(R) Core(TM) i5 CPU 750 @ 2.67GHz", "Core i5", 0},
        {"Intel Core i5-123", "Core i5", 0},
        {"Intel Core i5-1234567", "Core i5", 0},
        {"Intel Core i3-N305", "Core i3", 0},
        {"Intel Core i7-7Y75", "Core i7", 0},
        {"Intel Core i5-15999U", "Core i5", 0},
        {"Intel Core i7-8565ABCD", "Core i7", 0},
        {"Intel Core Ultra 7 155HXK", "Core Ultra 7", 0},
        {"Intel Core Ultra 7", "Core Ultra 7", 0},
        {"AMD Ryzen 7 58000X", "Ryzen 7", 0},
        {"AMD Ryzen 7 0800X", "Ryzen 7", 0},
        {"AMD Ryzen 5 220", "Ryzen 5", 0},
        {"AMD Ryzen 7", "Ryzen 7", 0},
        {"Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz", "Xeon", 0},
        {"Intel(R) Pentium(R) CPU G4560 @ 3.50GHz", "Pentium", 0},
        {"Intel(R) Celeron(R) N4020 CPU @ 1.10GHz", "Celeron", 0},
        {"Intel(R) Atom(TM) CPU N270 @ 1.60GHz", "Atom", 0},
        {"AMD Ryzen Threadripper 3970X 32-Core Processor", "Ryzen Threadripper", 0},
        {"AMD EPYC 7763 64-Core Processor", "EPYC", 0},
        {"AMD Athlon 3000G with Radeon Graphics", "Athlon", 0},
    }};
    REQUIRE(cases.size() == 20);
    for (const auto& c : cases) {
        INFO(c.model);
        const auto l = cpu_lineage_from_model(c.model);
        REQUIRE(l.has_value());
        CHECK(l->family == c.family);
        CHECK_FALSE(l->generation.has_value());
    }
}

TEST_CASE("derived facts: cpu lineage yields nothing outside the closed rules",
          "[hardware][derived]") {
    constexpr std::array<std::string_view, 33> none{
        "Intel Core i50", "Intel Core i5garbage", "Intel Core i5-8250u", "Intel Core i5-8250U!",
        "Intel Core i5-", "Intel Core i4-8250U", "Intel Core m3-7Y30", "Intel Core Processor",
        "Intel Core", "Intel Core Ultra 4 155H", "Intel Core Ultra 7 155garbage",
        "Intel Core Ultra", "AMD Ryzen 7 5800garbage", "AMD Ryzen AI 9 HX 370",
        "AMD Ryzen 6 5600X", "AMD Ryzen", "AMD Ryzen Embedded V1605B",
        // two markers, the same marker twice included
        "Intel Xeon Core i5-8250U", "AMD Ryzen 7 5800X Core i7-8700", "Intel Core i5-8250U Core",
        "Intel Core i5-8250U Core i7-8700",
        // not markers
        "Intel(R) Core(TM)2 Duo CPU E8400", "8-Core Processor", "AMD Athlon(tm) II X2",
        // Apple
        "Apple M", "Apple M0", "Apple M123", "Apple M2 Extreme", "Apple M2  Pro",
        "Apple M2 Xeon",
        // no rule
        "", "unknown", "-"};
    REQUIRE(none.size() == 33);
    for (const auto n : none) {
        INFO(n);
        CHECK_FALSE(cpu_lineage_from_model(n).has_value());
    }
}

TEST_CASE("derived facts: cpu lineage bounds", "[hardware][derived]") {
    const std::string atCap(kCpuModelTokenMaxLen, '1');
    const std::string overCap(kCpuModelTokenMaxLen + 1, '1');
    // A model token of exactly the cap is read; its digit run fits no generation rule.
    for (const std::string_view head : {"Intel Core Ultra 7 ", "AMD Ryzen 7 ", "Intel Core i5-"}) {
        INFO(head);
        const auto atL = cpu_lineage_from_model(std::string(head) + atCap);
        REQUIRE(atL.has_value());
        CHECK_FALSE(atL->generation.has_value());
        CHECK_FALSE(cpu_lineage_from_model(std::string(head) + overCap).has_value());
    }
    // An input one byte over the cap is refused without parsing.
    const std::string base = "AMD Ryzen 7 5800X ";
    const std::string over = base + std::string(kDerivationMaxInputBytes + 1 - base.size(), 'x');
    REQUIRE(over.size() == kDerivationMaxInputBytes + 1);
    CHECK_FALSE(cpu_lineage_from_model(over).has_value());
    const std::string atLimit = base + std::string(kDerivationMaxInputBytes - base.size(), 'x');
    CHECK(cpu_lineage_from_model(atLimit).has_value());
}

TEST_CASE("derived facts: a stored chassis type decides the device type alone",
          "[hardware][derived]") {
    // A Mac model identifier that would derive "desktop" never overrides the stored chassis.
    const auto laptop = derive_device_facts("Notebook", "Mac16,10", std::nullopt);
    REQUIRE(laptop.device_type.has_value());
    CHECK(*laptop.device_type == kDeviceTypeLaptop);
    // An unmapped stored chassis yields no device type and the model rung does not run.
    const auto unmapped = derive_device_facts("Other", "Mac16,10", std::nullopt);
    CHECK_FALSE(unmapped.device_type.has_value());
    // The marketing name still comes from the model table.
    REQUIRE(unmapped.marketing_name.has_value());
    CHECK(*unmapped.marketing_name == "Mac mini (2024)");
    // No chassis stored: the model rung runs.
    const auto viaModel = derive_device_facts(std::nullopt, "Mac16,10", std::nullopt);
    REQUIRE(viaModel.device_type.has_value());
    CHECK(*viaModel.device_type == kDeviceTypeDesktop);
}

TEST_CASE("derived facts: nothing in, nothing derived", "[hardware][derived]") {
    const auto none = derive_device_facts(std::nullopt, std::nullopt, std::nullopt);
    CHECK_FALSE(none.device_type.has_value());
    CHECK_FALSE(none.cpu_family.has_value());
    CHECK_FALSE(none.cpu_generation.has_value());
    CHECK_FALSE(none.marketing_name.has_value());
}

TEST_CASE("derived facts: per-OS fixtures", "[hardware][derived]") {
    // macOS: model identifier and CPU brand string as the macOS estate reports them.
    const auto mac = derive_device_facts(std::nullopt, "Mac16,10", "Apple M4");
    REQUIRE(mac.device_type.has_value());
    CHECK(*mac.device_type == "desktop");
    REQUIRE(mac.cpu_family.has_value());
    CHECK(*mac.cpu_family == "Apple M4");
    REQUIRE(mac.cpu_generation.has_value());
    CHECK(*mac.cpu_generation == 4);
    REQUIRE(mac.marketing_name.has_value());
    CHECK(*mac.marketing_name == "Mac mini (2024)");

    // Linux: SMBIOS chassis name; the model is a DMI product string, never in the table.
    const auto linux_ = derive_device_facts("Notebook", "20XW0055GE",
                                            "Intel(R) Core(TM) i7-1185G7 @ 3.00GHz");
    REQUIRE(linux_.device_type.has_value());
    CHECK(*linux_.device_type == "laptop");
    REQUIRE(linux_.cpu_family.has_value());
    CHECK(*linux_.cpu_family == "Core i7");
    REQUIRE(linux_.cpu_generation.has_value());
    CHECK(*linux_.cpu_generation == 11);
    CHECK_FALSE(linux_.marketing_name.has_value());

    // Windows: SMBIOS chassis name and the processor name string.
    const auto win = derive_device_facts("Desktop", std::nullopt,
                                         "AMD Ryzen 7 5800X 8-Core Processor");
    REQUIRE(win.device_type.has_value());
    CHECK(*win.device_type == "desktop");
    REQUIRE(win.cpu_family.has_value());
    CHECK(*win.cpu_family == "Ryzen 7");
    REQUIRE(win.cpu_generation.has_value());
    CHECK(*win.cpu_generation == 5);
    CHECK_FALSE(win.marketing_name.has_value());
}
