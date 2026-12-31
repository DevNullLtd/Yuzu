#include "server_own_addresses.hpp"

#include "bounded_resolver.hpp"
#include "oidc_egress_policy.hpp"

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

#include <algorithm>
#include <cstring>
#include <memory>
#include <utility>

namespace yuzu::server::net {

namespace eg = ::yuzu::server::oidc::egress;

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

// "host", "host:port", "[v6]:port" or a bare IPv6 literal -> the host part.
std::string spec_host(std::string spec) {
    if (!spec.empty() && spec.front() == '[') {
        const auto close = spec.find(']');
        return close == std::string::npos ? spec.substr(1) : spec.substr(1, close - 1);
    }
    const auto first = spec.find(':');
    if (first == std::string::npos)
        return spec;
    if (spec.find(':', first + 1) != std::string::npos)
        return spec; // a bare IPv6 literal
    return spec.substr(0, first);
}

bool is_wildcard(const std::string& host) {
    return host.empty() || host == "0.0.0.0" || host == "::";
}

} // namespace

OwnAddressesFn make_own_addresses_fn(std::vector<std::string> listen_specs, LookupFn lookup,
                                     std::shared_ptr<ResolverPool> pool) {
    return [specs = std::move(listen_specs), lookup = std::move(lookup),
            pool = std::move(pool)](std::chrono::milliseconds budget)
               -> std::expected<std::vector<std::string>, OwnAddressesError> {
        using Err = OwnAddressesError;
        const auto until = std::chrono::steady_clock::now() + budget;
        std::vector<std::string> out;
        std::optional<std::vector<std::string>> ifaces; // read once, only if a wildcard needs it
        for (const auto& spec : specs) {
            if (spec.empty())
                continue; // a disabled listener (for example no gateway upstream address)
            const std::string host = spec_host(spec);
            if (is_wildcard(host)) {
                // A wildcard bind is every address on every local interface.
                if (!ifaces)
                    ifaces = interface_addresses();
                if (!ifaces)
                    return std::unexpected(Err::kUnavailable);
                out.insert(out.end(), ifaces->begin(), ifaces->end());
            } else if (eg::classify_literal(host).has_value()) {
                out.push_back(host);
            } else {
                // A listen host that is a name: its addresses are the server's own. If it cannot be
                // resolved the set is incomplete, so the answer is "unknown", never "fewer".
                // Inside the caller's budget: a slow listen-host lookup cannot stretch the check.
                const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
                    until - std::chrono::steady_clock::now());
                if (left <= std::chrono::milliseconds{0})
                    return std::unexpected(Err::kUnavailable);
                const auto r =
                    bounded_resolve(host, std::min(kPerLookupBudget, left), lookup, pool);
                if (r.status != ResolveStatus::kOk)
                    return std::unexpected(r.status == ResolveStatus::kBusy ? Err::kBusy
                                                                            : Err::kUnavailable);
                out.insert(out.end(), r.addresses.begin(), r.addresses.end());
            }
        }
        return out;
    };
}

} // namespace yuzu::server::net
