#pragma once

/**
 * wifi_win.hpp -- the Windows `list_networks` and `connected` decisions, pure so every host
 * tests them. The OS reads are agent-core's (yuzu/agent/win_wlan.hpp); this file only turns what
 * they answered into rows and a result status.
 */

#include <cstdint>
#include <string>

namespace yuzu::wifi::win {

// DOT11_AUTH_ALGORITHM, DOT11_BSS_TYPE and WLAN_INTERFACE_STATE values this file names. The
// plugin TU static_asserts every one against the SDK.
inline constexpr std::uint32_t kAuthOpen = 1;
inline constexpr std::uint32_t kAuthSharedKey = 2;
inline constexpr std::uint32_t kAuthWpa = 3;
inline constexpr std::uint32_t kAuthWpaPsk = 4;
inline constexpr std::uint32_t kAuthWpaNone = 5;
inline constexpr std::uint32_t kAuthRsna = 6;
inline constexpr std::uint32_t kAuthRsnaPsk = 7;
inline constexpr std::uint32_t kAuthWpa3Ent192 = 8;
inline constexpr std::uint32_t kAuthWpa3Sae = 9;
inline constexpr std::uint32_t kAuthOwe = 10;
inline constexpr std::uint32_t kAuthWpa3Ent = 11;

inline constexpr std::uint32_t kBssInfrastructure = 1;
inline constexpr std::uint32_t kBssIndependent = 2;

inline constexpr std::uint32_t kStateConnected = 1;

/// The SECURITY cell for a DOT11_AUTH_ALGORITHM value; a number this build does not name reads
/// `Unknown(<n>)`, never a bare `Unknown` that hides which value the driver reported.
inline std::string auth_algorithm_name(std::uint32_t auth) {
    switch (auth) {
    case kAuthOpen:
        return "Open";
    case kAuthSharedKey:
        return "WEP-Shared";
    case kAuthWpa:
        return "WPA-Enterprise";
    case kAuthWpaPsk:
        return "WPA-PSK";
    case kAuthWpaNone:
        return "WPA-None";
    case kAuthRsna:
        return "WPA2-Enterprise";
    case kAuthRsnaPsk:
        return "WPA2-PSK";
    case kAuthWpa3Ent192:
        return "WPA3-Enterprise-192";
    case kAuthWpa3Sae:
        return "WPA3-SAE";
    case kAuthOwe:
        return "OWE";
    case kAuthWpa3Ent:
        return "WPA3-Enterprise";
    default:
        return "Unknown(" + std::to_string(auth) + ")";
    }
}

/// The BSS-type cell for a DOT11_BSS_TYPE value.
inline std::string bss_type_name(std::uint32_t bss) {
    switch (bss) {
    case kBssInfrastructure:
        return "Infrastructure";
    case kBssIndependent:
        return "Ad-hoc";
    default:
        return "Unknown(" + std::to_string(bss) + ")";
    }
}

} // namespace yuzu::wifi::win
