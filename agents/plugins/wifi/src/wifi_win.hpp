#pragma once

/**
 * wifi_win.hpp -- the Windows `list_networks` and `connected` decisions, pure so every host
 * tests them. The OS reads are agent-core's (yuzu/agent/win_wlan.hpp); this file only turns what
 * they answered into rows and a result status.
 */

#include <cstdint>
#include <format>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "wifi_parsers.hpp" // WifiConnectedRow, format_connected_row, format_connected_status

#include <yuzu/agent/win_wlan.hpp>
#include <yuzu/plugin.h>         // YuzuResultStatus, YuzuResultCompleteness
#include <yuzu/string_utils.hpp> // yuzu::util::safe_output_field (plg-H1)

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

/// The result status an answer asks the plugin to set; none for a plain complete answer.
struct Status {
    YuzuResultStatus status = YUZU_RESULT_STATUS_UNDECLARED;
    YuzuResultCompleteness completeness = YUZU_RESULT_COMPLETENESS_UNKNOWN;
    std::string provenance;
};

/// What one action writes: its rows, its return code and the status to set. A read that did not
/// complete is NOT given a status here: the plugin forwards its bounded cause
/// (forward_bounded_failure), so the unanswered cause keeps its own token.
struct Answer {
    std::vector<std::string> rows;
    int rc = 0;
    std::optional<Status> status;
};

namespace detail {

// An SSID is up to 32 raw octets and may hold NUL: the Linux D-Bus leg's encoding, `<hidden>` or
// `<hex:...>` where the bytes are not printable UTF-8.
inline std::string display_ssid(const std::string& ssid) {
    return ssid_bytes_to_display({ssid.begin(), ssid.end()});
}

inline Status unavailable(std::string provenance) {
    return {YUZU_RESULT_STATUS_UNAVAILABLE, YUZU_RESULT_COMPLETENESS_PARTIAL, std::move(provenance)};
}
inline Status constrained(std::string provenance) {
    return {YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL, std::move(provenance)};
}

inline std::string list_status_row(std::string_view text) {
    return std::format("wifi|error|{}|0|0|none", text);
}

} // namespace detail

/// `list_networks` rows (`wifi|ssid|signal|security|bss_type|connected`) from one bounded read.
///
/// A failure is never an empty airspace. One status per answer, by fixed precedence: open
/// failure, enumeration failure (each distinct from zero interfaces), every interface failing,
/// some interface failing (the healthy interfaces' rows are kept), the interface cap, the
/// network cap. Return code 0 throughout: the status carries the failure.
inline Answer list_networks_answer(const yuzu::agent::win::WlanRead& read) {
    using yuzu::agent::BoundedStatus;
    Answer out;
    if (read.status != BoundedStatus::Completed) {
        out.rows.push_back(detail::list_status_row("Wi-Fi scan did not complete"));
        return out;
    }
    if (read.open_error != 0) {
        out.rows.push_back(detail::list_status_row("Cannot open WLAN handle"));
        out.status = detail::unavailable("wifi:wlan_open_handle_failed");
        return out;
    }
    if (read.enum_error != 0) {
        out.rows.push_back(detail::list_status_row("Cannot enumerate wireless interfaces"));
        out.status = detail::unavailable("wifi:wlan_enum_interfaces_failed");
        return out;
    }
    if (read.interfaces.empty()) {
        out.rows.push_back(detail::list_status_row("No wireless interfaces found"));
        return out;
    }
    std::size_t failed = 0;
    bool network_cap = false;
    for (const auto& wi : read.interfaces) {
        if (wi.read_error != 0) {
            ++failed;
            continue;
        }
        network_cap = network_cap || wi.truncated;
        for (const auto& n : wi.networks) {
            out.rows.push_back(std::format(
                "wifi|{}|{}|{}|{}|{}", yuzu::util::safe_output_field(detail::display_ssid(n.ssid)),
                n.signal_quality, auth_algorithm_name(n.auth_algorithm), bss_type_name(n.bss_type),
                n.connected ? "true" : "false"));
        }
    }
    if (failed == read.interfaces.size()) {
        out.rows.push_back(detail::list_status_row("Wi-Fi scan failed on every wireless interface"));
        out.status = detail::unavailable("wifi:wlan_get_available_network_list_failed");
    } else if (failed != 0) {
        out.status = detail::constrained("wifi:wlan_get_available_network_list_failed");
    } else if (read.interfaces_truncated) {
        out.status = detail::constrained("wifi:wlan_interface_cap");
    } else if (network_cap) {
        out.status = detail::constrained("wifi:wlan_network_cap");
    }
    return out;
}

/// `connected` rows from one bounded read: one seven-cell record per connected interface, or one
/// status row (`none` or `unknown`) at the same width. The channel is `-` when its own query
/// failed or the driver reported 0, and such a row makes the answer partial; the noise is always `-`
/// (the WLAN service reports none).
///
/// A failed read is never a disconnected station. One status per answer, by fixed precedence:
/// open failure, enumeration failure, a connected interface whose query failed, the interface cap,
/// a row with no channel.
/// A cut interface list with no connected interface found is `unknown`, never `Not connected`.
/// Return code 0 throughout: the status carries the failure.
inline Answer connected_answer(const yuzu::agent::win::WlanRead& read) {
    using yuzu::agent::BoundedStatus;
    const auto unknown = [](std::string_view why) {
        return format_connected_status("unknown",
                                       "Wi-Fi connection state could not be determined (" +
                                           std::string{why} + ")");
    };
    Answer out;
    if (read.status != BoundedStatus::Completed) {
        out.rows.push_back(unknown("the WLAN read did not complete"));
        return out;
    }
    if (read.open_error != 0) {
        out.rows.push_back(unknown("WlanOpenHandle failed"));
        out.status = detail::unavailable("wifi:wlan_open_handle_failed");
        return out;
    }
    if (read.enum_error != 0) {
        out.rows.push_back(unknown("WlanEnumInterfaces failed"));
        out.status = detail::unavailable("wifi:wlan_enum_interfaces_failed");
        return out;
    }
    bool query_failed = false;
    bool channel_unread = false;
    for (const auto& wi : read.interfaces) {
        if (wi.state != kStateConnected)
            continue;
        if (!wi.has_connection) {
            query_failed = true;
            continue;
        }
        const auto& c = wi.connection;
        WifiConnectedRow row;
        row.ssid = detail::display_ssid(c.ssid);
        row.signal = std::to_string(c.signal_quality);
        row.security = auth_algorithm_name(c.auth_algorithm);
        row.bssid = std::format("{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}", c.bssid[0], c.bssid[1],
                                c.bssid[2], c.bssid[3], c.bssid[4], c.bssid[5]);
        row.connection = wi.description;
        row.channel = c.channel_error == 0 ? channel_cell(std::to_string(c.channel)) : "-";
        channel_unread = channel_unread || row.channel == "-";
        out.rows.push_back(format_connected_row(row));
    }
    const bool found = !out.rows.empty();
    if (query_failed) {
        if (!found)
            out.rows.push_back(unknown("WlanQueryInterface failed"));
        out.status = found ? detail::constrained("wifi:wlan_query_interface_failed")
                           : detail::unavailable("wifi:wlan_query_interface_failed");
    } else if (read.interfaces_truncated) {
        if (!found)
            out.rows.push_back(unknown("more wireless interfaces than the read keeps"));
        out.status = detail::constrained("wifi:wlan_interface_cap");
    } else if (channel_unread) {
        out.status = detail::constrained("wifi:channel_unavailable");
    } else if (!found) {
        out.rows.push_back(read.interfaces.empty()
                               ? format_connected_status("none", "No wireless interface")
                               : format_connected_status("none", "Not connected"));
    }
    return out;
}

} // namespace yuzu::wifi::win
