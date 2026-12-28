#pragma once

/**
 * win_wlan.hpp -- bounded read of the Windows WLAN service: the visible networks and the
 * current connections, with the channel of each.
 *
 * WHY THIS LIVES IN AGENT-CORE
 * ----------------------------
 * WlanOpenHandle, WlanEnumInterfaces, WlanGetAvailableNetworkList and WlanQueryInterface are
 * calls into the WLAN service with no deadline. Bounding the wait needs a detached worker, whose
 * code must not live in a plugin the agent can unload (see bounded_single_flight.hpp). Plugins
 * call the exported functions only.
 *
 * Each read has its own process-wide slot, so one read in flight per function. A second caller of
 * the same read waits for a healthy call inside its own deadline; after a deadline hit, callers of
 * that read are answered Abandoned until the blocked worker returns, and the other read is
 * unaffected. Every other field of the result is meaningful only when status == Completed. The
 * result owns all of its data: nothing points into an OS buffer.
 */

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/plugin.h> // YUZU_EXPORT

namespace yuzu::agent::win {

/// Interfaces and networks per interface a read keeps; the entry past a cap is cut and the result
/// says so (interfaces_truncated, WlanInterface::truncated).
inline constexpr std::size_t kMaxWlanInterfaces = 64;
inline constexpr std::size_t kMaxWlanNetworks = 1024;

/// One entry of an interface's available-network list.
struct WlanNetwork {
    std::string ssid; ///< raw bytes, at most 32 (the 802.11 limit); not necessarily UTF-8
    std::uint32_t signal_quality = 0;  ///< 0 to 100
    std::uint32_t auth_algorithm = 0;  ///< the DOT11_AUTH_ALGORITHM value
    std::uint32_t bss_type = 0;        ///< the DOT11_BSS_TYPE value
    bool connected = false;            ///< the network is the one this interface is joined to
};

/// The current association of one connected interface.
struct WlanConnection {
    std::string ssid; ///< raw bytes, at most 32
    std::uint32_t signal_quality = 0; ///< 0 to 100
    std::uint32_t auth_algorithm = 0; ///< the DOT11_AUTH_ALGORITHM value
    std::array<std::uint8_t, 6> bssid{};
    std::uint32_t channel_error = 0; ///< Win32 error of the channel-number query; 0 means channel is valid
    std::uint32_t channel = 0;       ///< the channel number; 0 when the driver reports none
};

/// One wireless interface. Which of networks / connection is filled depends on the read.
struct WlanInterface {
    std::string description; ///< UTF-8
    std::uint32_t state = 0; ///< the WLAN_INTERFACE_STATE value
    /// Win32 error of this interface's own query (the network list, or the current-connection
    /// query); 0 when it answered. A failing interface leaves the rest of the result intact.
    std::uint32_t read_error = 0;
    bool truncated = false; ///< the network list was cut at kMaxWlanNetworks
    std::vector<WlanNetwork> networks;
    bool has_connection = false;
    WlanConnection connection;
};

struct WlanRead {
    BoundedStatus status = BoundedStatus::Rejected;
    std::uint32_t open_error = 0; ///< Win32 error of WlanOpenHandle; the read stops there
    std::uint32_t enum_error = 0; ///< Win32 error of WlanEnumInterfaces; the read stops there
    bool interfaces_truncated = false; ///< the interface list was cut at kMaxWlanInterfaces
    std::vector<WlanInterface> interfaces;
};

inline constexpr std::chrono::milliseconds kWlanDeadline{5000};

/// Every interface with its available networks, in ONE bounded call. Non-Windows builds answer
/// Completed with open_error = 120 (ERROR_CALL_NOT_IMPLEMENTED). Out-of-line (agent-core only).
YUZU_EXPORT WlanRead read_wlan_networks(std::chrono::milliseconds deadline);

/// Every interface; each one in the connected state also carries its current connection and
/// channel, in ONE bounded call. Same non-Windows answer. Out-of-line (agent-core only).
YUZU_EXPORT WlanRead read_wlan_connections(std::chrono::milliseconds deadline);

/// Test seam: same driver, injected reader, on its OWN process-wide slot (a reader that never
/// returns never abandons a slot the real reads use). The reader must own everything it
/// touches. No default arguments (see keychain_read.hpp).
YUZU_EXPORT WlanRead read_wlan_for_test(std::chrono::milliseconds deadline,
                                        const std::function<WlanRead()>& reader);

} // namespace yuzu::agent::win
