// outbound_destination.hpp -- the OS glue between a caller-named host and the pure address policy
// (outbound_address_policy.hpp). ONE answer rule for every agent sink that connects to a
// destination the caller names (netprobe icmp/tcp, network_actions.ping, wol.check,
// content_dist.stage, discovery.scan_subnet; #8277):
//
//   resolve ALL answers ONCE, judge ALL of them under a `DestinationPolicy`, refuse if ANY is
//   refused, and connect only to an address that was judged (never resolve the name again: a
//   second lookup is the DNS-rebinding window). An empty or failed lookup fails CLOSED.
//
// EXTEND outbound_address_policy.hpp for a new class or tier, never classify a sockaddr here.
// No thread is started: the lookup is a blocking getaddrinfo on the command worker with NO
// deadline of its own (ADR-3008: a plugin never bounds a blocking OS call with a detached thread),
// so a blackholed resolver holds that worker for the resolver's timeout, once per lookup. That is
// the residual `http_client` documents; for `network_actions.ping` it is a wait the tool's own
// bounded subprocess did not have. On Windows the caller's process must already have started
// Winsock (netprobe and wol start it themselves; the others rely on the agent process): without
// it the lookup fails and reads as `unresolved`, which fails closed.
#pragma once

#include "outbound_address_policy.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif

namespace yuzu::shared::outbound {

/// One vetted address, ready to hand to socket()/connect() once a port is set.
struct VettedSock {
    sockaddr_storage addr{};
    int addr_len{0};
    int family{0};
};

enum class DestStatus : std::uint8_t {
    ok,
    unresolved, ///< the lookup failed or answered nothing (fail closed)
    refused,    ///< at least one answer is not accepted under the policy
};

struct VettedTargets {
    DestStatus status{DestStatus::unresolved};
    /// Connect order: IPv4 first, then IPv6, each in resolver order. Only meaningful when ok.
    std::vector<VettedSock> addrs;
    /// First vetted address of `family`, or nullptr.
    [[nodiscard]] const VettedSock* first_of(int family) const noexcept {
        for (const auto& a : addrs)
            if (a.family == family)
                return &a;
        return nullptr;
    }
};

namespace detail {
/// Deleter for the one `getaddrinfo` list (paired with the ANSI `getaddrinfo` on every OS).
struct AddrInfoFree {
    void operator()(addrinfo* p) const noexcept { ::freeaddrinfo(p); }
};

[[nodiscard]] inline bool to_resolved_address(const sockaddr_storage& ss, ResolvedAddress& out) {
    out = ResolvedAddress{};
    if (ss.ss_family == AF_INET) {
        const auto* s = reinterpret_cast<const sockaddr_in*>(&ss);
        out.is_v6 = false;
        std::memcpy(out.bytes.data(), &s->sin_addr, 4);
        return true;
    }
    if (ss.ss_family == AF_INET6) {
        const auto* s = reinterpret_cast<const sockaddr_in6*>(&ss);
        out.is_v6 = true;
        std::memcpy(out.bytes.data(), &s->sin6_addr, 16);
        return true;
    }
    return false;
}
} // namespace detail

/// Judge already-resolved sockaddrs (pure over the OS structs; the resolver is the caller's).
[[nodiscard]] inline VettedTargets vet_sockaddrs(const DestinationPolicy& policy,
                                                 const std::vector<VettedSock>& answers) {
    VettedTargets out;
    if (answers.empty())
        return out; // unresolved
    std::vector<ResolvedAddress> bytes;
    bytes.reserve(answers.size());
    for (const auto& a : answers) {
        ResolvedAddress r;
        if (!detail::to_resolved_address(a.addr, r))
            return out; // a family this policy cannot judge: fail closed as unresolved
        bytes.push_back(r);
    }
    if (vet_addresses_under(policy, bytes).status != VetStatus::ok) {
        out.status = DestStatus::refused;
        return out;
    }
    out.status = DestStatus::ok;
    for (const auto& a : answers)
        if (a.family == AF_INET)
            out.addrs.push_back(a);
    for (const auto& a : answers)
        if (a.family != AF_INET)
            out.addrs.push_back(a);
    return out;
}

/// Resolve `host` ONCE (both families), judge every answer, return the vetted answers. `host` is
/// the bare name or literal, no port, no brackets.
[[nodiscard]] inline VettedTargets vet_destination(const std::string& host,
                                                   const DestinationPolicy& policy) {
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* raw = nullptr;
    if (host.empty() || ::getaddrinfo(host.c_str(), nullptr, &hints, &raw) != 0 || raw == nullptr)
        return {};
    // Adopted immediately: the copy loop below allocates and may throw, and the list must not leak.
    const std::unique_ptr<addrinfo, detail::AddrInfoFree> list{raw};
    std::vector<VettedSock> answers;
    for (const addrinfo* p = list.get(); p != nullptr; p = p->ai_next) {
        if (p->ai_addr == nullptr || p->ai_addrlen == 0 ||
            static_cast<std::size_t>(p->ai_addrlen) > sizeof(sockaddr_storage))
            continue;
        VettedSock v;
        std::memcpy(&v.addr, p->ai_addr, static_cast<std::size_t>(p->ai_addrlen));
        v.addr_len = static_cast<int>(p->ai_addrlen);
        v.family = p->ai_family;
        answers.push_back(v);
    }
    return vet_sockaddrs(policy, answers);
}

/// The endpoint-wide opt-in as the agent publishes it in the plugin config
/// (`agent.allow_loopback_destinations`, "true"/"false"). Anything but "true" is OFF.
[[nodiscard]] constexpr bool loopback_opt_in(std::string_view config_value) noexcept {
    return config_value == "true";
}

/// Closed refusal causes, the only text a refused destination may put on the wire (never the
/// address, the class or the resolver's answer).
inline constexpr const char* kCauseRefused = "destination_refused";
inline constexpr const char* kCauseUnresolved = "destination_unresolved";
[[nodiscard]] constexpr const char* cause_token(DestStatus s) noexcept {
    return s == DestStatus::refused ? kCauseRefused : kCauseUnresolved;
}

} // namespace yuzu::shared::outbound
