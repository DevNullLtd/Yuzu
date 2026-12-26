// win_wlan.cpp -- bounded read of the WLAN service. See yuzu/agent/win_wlan.hpp for why this
// lives in agent-core.

#include <yuzu/agent/win_wlan.hpp>

#include "bounded_run.hpp"

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <wlanapi.h>

#include <algorithm>
#include <memory>
#include <type_traits>

#include "win_str.hpp" // yuzu::win::from_wide (agents/shared)

#endif

namespace yuzu::agent::win {

namespace {

// Process-wide, one per function (ADR-3008 D2): a read that never returns abandons only its own
// slot, so the other read keeps answering. The test seam has its own too. Never destroyed
// (bounded_run::new_slot).
SingleFlightSlot& g_wlan_networks_slot = bounded_run::new_slot();
SingleFlightSlot& g_wlan_connections_slot = bounded_run::new_slot();
SingleFlightSlot& g_wlan_test_slot = bounded_run::new_slot();

#ifdef _WIN32

/// RAII owners of what the WLAN calls hand out.
struct WlanApiUnload {
    void operator()(HMODULE m) const noexcept { ::FreeLibrary(m); }
};
struct WlanClose {
    void operator()(HANDLE h) const noexcept { ::WlanCloseHandle(h, nullptr); }
};
struct WlanFree {
    void operator()(void* p) const noexcept { ::WlanFreeMemory(p); }
};

std::string ssid_bytes(const DOT11_SSID& ssid) {
    const std::size_t len = std::min<std::size_t>(ssid.uSSIDLength, DOT11_SSID_MAX_LENGTH);
    return std::string(reinterpret_cast<const char*>(ssid.ucSSID), len);
}

void read_networks(HANDLE client, const WLAN_INTERFACE_INFO& info, WlanInterface& out) {
    PWLAN_AVAILABLE_NETWORK_LIST raw = nullptr;
    out.read_error = ::WlanGetAvailableNetworkList(client, &info.InterfaceGuid, 0, nullptr, &raw);
    const std::unique_ptr<WLAN_AVAILABLE_NETWORK_LIST, WlanFree> list{raw};
    if (out.read_error != ERROR_SUCCESS)
        return;
    if (!list) { // a success that handed back nothing is not an empty airspace
        out.read_error = ERROR_INVALID_DATA;
        return;
    }
    const std::size_t total = list->dwNumberOfItems;
    out.truncated = total > kMaxWlanNetworks;
    for (std::size_t j = 0; j < std::min(total, kMaxWlanNetworks); ++j) {
        const WLAN_AVAILABLE_NETWORK& net = list->Network[j];
        WlanNetwork n;
        n.ssid = ssid_bytes(net.dot11Ssid);
        n.signal_quality = net.wlanSignalQuality;
        n.auth_algorithm = static_cast<std::uint32_t>(net.dot11DefaultAuthAlgorithm);
        n.bss_type = static_cast<std::uint32_t>(net.dot11BssType);
        n.connected = (net.dwFlags & WLAN_AVAILABLE_NETWORK_CONNECTED) != 0;
        out.networks.push_back(std::move(n));
    }
}

void read_connection(HANDLE client, const WLAN_INTERFACE_INFO& info, WlanInterface& out) {
    PWLAN_CONNECTION_ATTRIBUTES raw = nullptr;
    DWORD size = 0;
    WLAN_OPCODE_VALUE_TYPE type{};
    out.read_error = ::WlanQueryInterface(client, &info.InterfaceGuid,
                                          wlan_intf_opcode_current_connection, nullptr, &size,
                                          reinterpret_cast<PVOID*>(&raw), &type);
    const std::unique_ptr<WLAN_CONNECTION_ATTRIBUTES, WlanFree> attrs{raw};
    if (out.read_error != ERROR_SUCCESS)
        return;
    if (!attrs) {
        out.read_error = ERROR_INVALID_DATA;
        return;
    }
    WlanConnection& c = out.connection;
    c.ssid = ssid_bytes(attrs->wlanAssociationAttributes.dot11Ssid);
    c.signal_quality = attrs->wlanAssociationAttributes.wlanSignalQuality;
    c.auth_algorithm = static_cast<std::uint32_t>(attrs->wlanSecurityAttributes.dot11AuthAlgorithm);
    std::copy_n(attrs->wlanAssociationAttributes.dot11Bssid, c.bssid.size(), c.bssid.begin());
    out.has_connection = true;

    // The channel is a second query on the same interface; its failure leaves the connection
    // readable and is reported on its own.
    PVOID raw_channel = nullptr;
    DWORD channel_size = 0;
    c.channel_error = ::WlanQueryInterface(client, &info.InterfaceGuid,
                                           wlan_intf_opcode_channel_number, nullptr, &channel_size,
                                           &raw_channel, &type);
    const std::unique_ptr<void, WlanFree> channel{raw_channel};
    if (c.channel_error != ERROR_SUCCESS)
        return;
    if (!channel || channel_size < sizeof(ULONG)) {
        c.channel_error = ERROR_INVALID_DATA;
        return;
    }
    c.channel = *static_cast<const ULONG*>(channel.get());
}

WlanRead read_raw(bool with_connections) {
    WlanRead out;
    // wlanapi.dll is delay-loaded (agents/core/meson.build), so a host without the Wireless LAN
    // Service feature still loads agent-core. Loading it from System32 here, before the first
    // WLAN call, is what the delay-load helper then finds by name; a host without it answers
    // through open_error. The helper's own load keeps the module resident after this guard.
    HMODULE raw_module = ::LoadLibraryExW(L"wlanapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    const DWORD load_error = raw_module ? ERROR_SUCCESS : ::GetLastError();
    const std::unique_ptr<std::remove_pointer_t<HMODULE>, WlanApiUnload> wlanapi{raw_module};
    if (!wlanapi) {
        out.open_error = load_error != ERROR_SUCCESS ? load_error : ERROR_MOD_NOT_FOUND;
        return out;
    }
    HANDLE raw_client = nullptr;
    DWORD negotiated_version = 0;
    out.open_error = ::WlanOpenHandle(2, nullptr, &negotiated_version, &raw_client);
    const std::unique_ptr<void, WlanClose> client{raw_client};
    if (out.open_error != ERROR_SUCCESS)
        return out;

    PWLAN_INTERFACE_INFO_LIST raw_list = nullptr;
    out.enum_error = ::WlanEnumInterfaces(client.get(), nullptr, &raw_list);
    const std::unique_ptr<WLAN_INTERFACE_INFO_LIST, WlanFree> list{raw_list};
    if (out.enum_error == ERROR_SUCCESS && !list)
        out.enum_error = ERROR_INVALID_DATA; // answered success and no list
    if (out.enum_error != ERROR_SUCCESS)
        return out;

    const std::size_t total = list->dwNumberOfItems;
    out.interfaces_truncated = total > kMaxWlanInterfaces;
    for (std::size_t i = 0; i < std::min(total, kMaxWlanInterfaces); ++i) {
        const WLAN_INTERFACE_INFO& info = list->InterfaceInfo[i];
        WlanInterface wi;
        wi.description = yuzu::win::from_wide(info.strInterfaceDescription);
        wi.state = static_cast<std::uint32_t>(info.isState);
        if (!with_connections)
            read_networks(client.get(), info, wi);
        else if (info.isState == wlan_interface_state_connected)
            read_connection(client.get(), info, wi);
        out.interfaces.push_back(std::move(wi));
    }
    return out;
}

#else

WlanRead read_raw(bool) {
    WlanRead out;
    out.open_error = 120; // ERROR_CALL_NOT_IMPLEMENTED: no WLAN service on this OS
    return out;
}

#endif

} // namespace

// The driver is instantiated here so every byte the detached thread runs is agent-core text.

WlanRead read_wlan_networks(std::chrono::milliseconds deadline) {
    return bounded_run::run_bounded_read<WlanRead>(
        g_wlan_networks_slot, deadline, "wlan_networks", [] { return read_raw(false); });
}

WlanRead read_wlan_connections(std::chrono::milliseconds deadline) {
    return bounded_run::run_bounded_read<WlanRead>(
        g_wlan_connections_slot, deadline, "wlan_connections", [] { return read_raw(true); });
}

WlanRead read_wlan_for_test(std::chrono::milliseconds deadline,
                            const std::function<WlanRead()>& reader) {
    return bounded_run::run_bounded_read<WlanRead>(g_wlan_test_slot, deadline, "wlan_test", reader);
}

} // namespace yuzu::agent::win
