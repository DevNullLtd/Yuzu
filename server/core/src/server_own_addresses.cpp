#include "server_own_addresses.hpp"

#ifdef _WIN32
// clang-format off
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
// clang-format on
#pragma comment(lib, "iphlpapi.lib")
#else
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif

#include <cstring>
#include <memory>
#include <utility>

namespace yuzu::server::net {

namespace {

// Every unicast address on every local interface, or nullopt when the OS could not say.
std::optional<std::vector<std::string>> interface_addresses() {
    std::vector<std::string> out;
    char buf[INET6_ADDRSTRLEN];
    const auto add = [&](const sockaddr* sa, std::size_t len) {
        // Copy into a local of the right type (length-checked): the OS buffer's alignment is its
        // own business, so no pointer is cast to sockaddr_in / sockaddr_in6.
        if (sa == nullptr)
            return;
        if (sa->sa_family == AF_INET && len >= sizeof(sockaddr_in)) {
            sockaddr_in v{};
            std::memcpy(&v, sa, sizeof(v));
            if (::inet_ntop(AF_INET, &v.sin_addr, buf, sizeof(buf)) != nullptr)
                out.emplace_back(buf);
        } else if (sa->sa_family == AF_INET6 && len >= sizeof(sockaddr_in6)) {
            sockaddr_in6 v{};
            std::memcpy(&v, sa, sizeof(v));
            if (::inet_ntop(AF_INET6, &v.sin6_addr, buf, sizeof(buf)) != nullptr)
                out.emplace_back(buf);
        }
    };
#ifdef _WIN32
    // Start at 16 KiB and retry on a size race (the adapter list can grow between the sizing call
    // and the fill), as agents/core/src/network_interfaces.cpp does.
    // The buffer is a vector of the OS struct itself, so the cast the API requires has a stated
    // alignment basis (operator new storage for IP_ADAPTER_ADDRESSES), not a byte array's.
    ULONG size = 16 * 1024;
    std::vector<IP_ADAPTER_ADDRESSES> mem;
    ULONG rc = ERROR_BUFFER_OVERFLOW;
    for (int attempt = 0; attempt < 4 && rc == ERROR_BUFFER_OVERFLOW; ++attempt) {
        mem.assign((size + sizeof(IP_ADAPTER_ADDRESSES) - 1) / sizeof(IP_ADAPTER_ADDRESSES),
                   IP_ADAPTER_ADDRESSES{});
        size = static_cast<ULONG>(mem.size() * sizeof(IP_ADAPTER_ADDRESSES));
        rc = GetAdaptersAddresses(AF_UNSPEC, 0, nullptr, mem.data(), &size);
    }
    if (rc != NO_ERROR)
        return std::nullopt;
    for (auto* a = mem.data(); a != nullptr; a = a->Next)
        for (auto* u = a->FirstUnicastAddress; u != nullptr; u = u->Next)
            add(u->Address.lpSockaddr, u->Address.iSockaddrLength > 0
                                           ? static_cast<std::size_t>(u->Address.iSockaddrLength)
                                           : 0U);
#else
    struct ifaddrs* list = nullptr;
    if (::getifaddrs(&list) != 0)
        return std::nullopt;
    std::unique_ptr<struct ifaddrs, decltype(&::freeifaddrs)> guard(list, ::freeifaddrs);
    // ifa_addr points at a sockaddr_in / sockaddr_in6 / sockaddr_ll chosen by sa_family. The
    // server builds on Linux only (ADR-0035), where the length is implied by the family (there is
    // no sa_len), so `add` is handed the minimum the family requires after reading sa_family from
    // the base type.
    for (const struct ifaddrs* i = list; i != nullptr; i = i->ifa_next) {
        if (i->ifa_addr == nullptr)
            continue;
        const std::size_t len = i->ifa_addr->sa_family == AF_INET    ? sizeof(sockaddr_in)
                                : i->ifa_addr->sa_family == AF_INET6 ? sizeof(sockaddr_in6)
                                                                     : 0U;
        add(i->ifa_addr, len);
    }
#endif
    return out;
}

} // namespace

OwnAddressesFn make_own_addresses_fn(std::vector<std::string> listen_specs) {
    return [specs = std::move(listen_specs)]() {
        return own_address_set(interface_addresses(), specs);
    };
}

} // namespace yuzu::server::net
