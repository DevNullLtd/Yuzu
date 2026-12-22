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

} // namespace yuzu::server
