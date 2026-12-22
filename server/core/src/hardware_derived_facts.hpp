#pragma once

/// @file hardware_derived_facts.hpp
/// PURE derivation of the hardware facts the server serves beside the stored scalars: device
/// type, CPU family and generation, and a marketing name. Every function here maps already
/// normalised strings to a table constant (or a constant plus one validated digit) and never
/// echoes agent input, so a derived cell is either exactly what a rule defines or null.
/// Nothing here reads a section, a verdict or a digest: derived cells are computed at read time
/// from the stored values and sit outside `content_hash` and `changed_at`.

#include "device_ci_kinds.hpp" // kDeviceCiMaxFieldLen

#include <array>
#include <cstddef>
#include <optional>
#include <string_view>

namespace yuzu::server {

/// The `*_source` value of every derived cell. The one place the wire word is spelled.
inline constexpr std::string_view kDerivedSource = "derived";

inline constexpr std::string_view kDeviceTypeLaptop = "laptop";
inline constexpr std::string_view kDeviceTypeDesktop = "desktop";
inline constexpr std::string_view kDeviceTypeServer = "server";
inline constexpr std::string_view kDeviceTypeTablet = "tablet";

/// An input longer than this is refused before any comparison or parse.
inline constexpr std::size_t kDerivationMaxInputBytes = kDeviceCiMaxFieldLen;

namespace derived_detail {

/// Chassis names as the agents write them (agents/shared/smbios_parsers.hpp
/// kChassisTypeNames); the server does not include agents/shared, so it keys on the strings.
/// A name absent from every list (Other, Unknown, Pizza Box, Hand Held, ...) derives nothing.
inline constexpr std::array<std::string_view, 8> kDesktopChassis{
    "Desktop", "Low Profile Desktop", "Mini Tower", "Tower",
    "All in One", "Space-saving", "Mini PC", "Stick PC"};
inline constexpr std::array<std::string_view, 6> kLaptopChassis{
    "Portable", "Laptop", "Notebook", "Sub Notebook", "Convertible", "Detachable"};
inline constexpr std::array<std::string_view, 3> kServerChassis{
    "Main Server Chassis", "Rack Mount Chassis", "Blade"};

template <std::size_t N>
constexpr bool contains(const std::array<std::string_view, N>& names, std::string_view s) noexcept {
    for (const auto n : names)
        if (n == s)
            return true;
    return false;
}

constexpr bool is_digit(char c) noexcept {
    return c >= '0' && c <= '9';
}

constexpr bool is_alpha(char c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

/// True for 1 or 2 digits and nothing else.
constexpr bool is_one_or_two_digits(std::string_view s) noexcept {
    if (s.empty() || s.size() > 2)
        return false;
    for (const char c : s)
        if (!is_digit(c))
            return false;
    return true;
}

/// The model-identifier grammar `<letters><1-2 digits>,<1-2 digits>`, matched against the WHOLE
/// string. Returns the letters (the family prefix, e.g. "MacBookPro") or nullopt.
constexpr std::optional<std::string_view> identifier_prefix(std::string_view s) noexcept {
    const auto comma = s.find(',');
    if (comma == std::string_view::npos || !is_one_or_two_digits(s.substr(comma + 1)))
        return std::nullopt;
    const auto head = s.substr(0, comma);
    std::size_t digits = 0;
    while (digits < head.size() && is_digit(head[head.size() - 1 - digits]))
        ++digits;
    if (digits < 1 || digits > 2 || digits == head.size())
        return std::nullopt;
    const auto prefix = head.substr(0, head.size() - digits);
    for (const char c : prefix)
        if (!is_alpha(c))
            return std::nullopt;
    return prefix;
}

} // namespace derived_detail

/// One row of the model-identifier table: the identifier a Mac reports, its device type and the
/// product name the manufacturer publishes for it.
struct ModelIdentifierRow {
    std::string_view identifier;
    std::string_view device_type;
    std::string_view marketing_name;
};

// ponytail: static table of Apple silicon identifiers; a model absent here derives its device
// type from the prefix grammar and no marketing name. A reader for other models is the follow-up
// to this table, not part of it.
inline constexpr std::array<ModelIdentifierRow, 47> kModelIdentifiers{{
    {"MacBookAir10,1", kDeviceTypeLaptop, "MacBook Air (M1, 2020)"},
    {"Mac14,2", kDeviceTypeLaptop, "MacBook Air (M2, 2022)"},
    {"Mac14,15", kDeviceTypeLaptop, "MacBook Air (15-inch, M2, 2023)"},
    {"Mac15,12", kDeviceTypeLaptop, "MacBook Air (13-inch, M3, 2024)"},
    {"Mac15,13", kDeviceTypeLaptop, "MacBook Air (15-inch, M3, 2024)"},
    {"Mac16,12", kDeviceTypeLaptop, "MacBook Air (13-inch, M4, 2025)"},
    {"Mac16,13", kDeviceTypeLaptop, "MacBook Air (15-inch, M4, 2025)"},
    {"MacBookPro17,1", kDeviceTypeLaptop, "MacBook Pro (13-inch, M1, 2020)"},
    {"MacBookPro18,3", kDeviceTypeLaptop, "MacBook Pro (14-inch, 2021)"},
    {"MacBookPro18,4", kDeviceTypeLaptop, "MacBook Pro (14-inch, 2021)"},
    {"MacBookPro18,1", kDeviceTypeLaptop, "MacBook Pro (16-inch, 2021)"},
    {"MacBookPro18,2", kDeviceTypeLaptop, "MacBook Pro (16-inch, 2021)"},
    {"Mac14,7", kDeviceTypeLaptop, "MacBook Pro (13-inch, M2, 2022)"},
    {"Mac14,5", kDeviceTypeLaptop, "MacBook Pro (14-inch, 2023)"},
    {"Mac14,9", kDeviceTypeLaptop, "MacBook Pro (14-inch, 2023)"},
    {"Mac14,6", kDeviceTypeLaptop, "MacBook Pro (16-inch, 2023)"},
    {"Mac14,10", kDeviceTypeLaptop, "MacBook Pro (16-inch, 2023)"},
    {"Mac15,3", kDeviceTypeLaptop, "MacBook Pro (14-inch, M3, Nov 2023)"},
    {"Mac15,6", kDeviceTypeLaptop, "MacBook Pro (14-inch, Nov 2023)"},
    {"Mac15,8", kDeviceTypeLaptop, "MacBook Pro (14-inch, Nov 2023)"},
    {"Mac15,10", kDeviceTypeLaptop, "MacBook Pro (14-inch, Nov 2023)"},
    {"Mac15,7", kDeviceTypeLaptop, "MacBook Pro (16-inch, Nov 2023)"},
    {"Mac15,9", kDeviceTypeLaptop, "MacBook Pro (16-inch, Nov 2023)"},
    {"Mac15,11", kDeviceTypeLaptop, "MacBook Pro (16-inch, Nov 2023)"},
    {"Mac16,1", kDeviceTypeLaptop, "MacBook Pro (14-inch, M4, 2024)"},
    {"Mac16,6", kDeviceTypeLaptop, "MacBook Pro (14-inch, 2024)"},
    {"Mac16,8", kDeviceTypeLaptop, "MacBook Pro (14-inch, 2024)"},
    {"Mac16,5", kDeviceTypeLaptop, "MacBook Pro (16-inch, 2024)"},
    {"Mac16,7", kDeviceTypeLaptop, "MacBook Pro (16-inch, 2024)"},
    {"iMac21,1", kDeviceTypeDesktop, "iMac (24-inch, M1, 2021)"},
    {"iMac21,2", kDeviceTypeDesktop, "iMac (24-inch, M1, 2021)"},
    {"Mac15,4", kDeviceTypeDesktop, "iMac (24-inch, 2023)"},
    {"Mac15,5", kDeviceTypeDesktop, "iMac (24-inch, 2023)"},
    {"Mac16,2", kDeviceTypeDesktop, "iMac (24-inch, 2024)"},
    {"Mac16,3", kDeviceTypeDesktop, "iMac (24-inch, 2024)"},
    {"Macmini9,1", kDeviceTypeDesktop, "Mac mini (M1, 2020)"},
    {"Mac14,3", kDeviceTypeDesktop, "Mac mini (2023)"},
    {"Mac14,12", kDeviceTypeDesktop, "Mac mini (2023)"},
    {"Mac16,10", kDeviceTypeDesktop, "Mac mini (2024)"},
    {"Mac16,11", kDeviceTypeDesktop, "Mac mini (2024)"},
    {"Mac13,1", kDeviceTypeDesktop, "Mac Studio (2022)"},
    {"Mac13,2", kDeviceTypeDesktop, "Mac Studio (2022)"},
    {"Mac14,13", kDeviceTypeDesktop, "Mac Studio (2023)"},
    {"Mac14,14", kDeviceTypeDesktop, "Mac Studio (2023)"},
    {"Mac15,14", kDeviceTypeDesktop, "Mac Studio (2025)"},
    {"Mac16,9", kDeviceTypeDesktop, "Mac Studio (2025)"},
    {"Mac14,8", kDeviceTypeDesktop, "Mac Pro (2023)"},
}};

namespace derived_detail {

[[nodiscard]] constexpr const ModelIdentifierRow* find_model(std::string_view identifier) noexcept {
    for (const auto& row : kModelIdentifiers)
        if (row.identifier == identifier)
            return &row;
    return nullptr;
}

} // namespace derived_detail

/// The device type a stored chassis name maps to: exact, case-sensitive; nullopt for every
/// other name, for the empty string and for an input over `kDerivationMaxInputBytes`.
[[nodiscard]] constexpr std::optional<std::string_view>
device_type_from_chassis(std::string_view chassis) noexcept {
    if (chassis.size() > kDerivationMaxInputBytes)
        return std::nullopt;
    if (derived_detail::contains(derived_detail::kDesktopChassis, chassis))
        return kDeviceTypeDesktop;
    if (derived_detail::contains(derived_detail::kLaptopChassis, chassis))
        return kDeviceTypeLaptop;
    if (derived_detail::contains(derived_detail::kServerChassis, chassis))
        return kDeviceTypeServer;
    if (chassis == "Tablet")
        return kDeviceTypeTablet;
    return std::nullopt;
}

/// The marketing name for a model identifier: an exact table hit, else nullopt. An input over
/// `kDerivationMaxInputBytes` yields nothing.
[[nodiscard]] constexpr std::optional<std::string_view>
marketing_name_from_model_identifier(std::string_view identifier) noexcept {
    if (identifier.size() > kDerivationMaxInputBytes)
        return std::nullopt;
    if (const auto* row = derived_detail::find_model(identifier))
        return row->marketing_name;
    return std::nullopt;
}

/// The device type for a model identifier: the table row first, else the whole-string prefix
/// grammar (`MacBookPro`, `MacBookAir`, `MacBook` -> laptop; `iMacPro`, `iMac`, `Macmini`,
/// `MacPro` -> desktop). A bare `Mac<N>,<M>` resolves only through the table.
[[nodiscard]] constexpr std::optional<std::string_view>
device_type_from_model_identifier(std::string_view identifier) noexcept {
    if (identifier.size() > kDerivationMaxInputBytes)
        return std::nullopt;
    if (const auto* row = derived_detail::find_model(identifier))
        return row->device_type;
    const auto prefix = derived_detail::identifier_prefix(identifier);
    if (!prefix)
        return std::nullopt;
    for (const std::string_view laptop : {"MacBookPro", "MacBookAir", "MacBook"})
        if (*prefix == laptop)
            return kDeviceTypeLaptop;
    for (const std::string_view desktop : {"iMacPro", "iMac", "Macmini", "MacPro"})
        if (*prefix == desktop)
            return kDeviceTypeDesktop;
    return std::nullopt;
}

} // namespace yuzu::server
