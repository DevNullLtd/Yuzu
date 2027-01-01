#pragma once

/// @file server_own_addresses.hpp
/// This server's own addresses, and the comparison of a destination address with them. Two
/// callers share it: the registered-CRL-source check (revocation_source_service.cpp) and the
/// outbound connection guard (outbound_destination_guard.hpp, `AddressRules`). EXTEND it, never
/// copy it into a second own-address rule.
///
/// The pure half is inline here: `IpAddr`, `parse_ip_addr`, `embedded_ipv4_forms`,
/// `is_own_address`, `spec_host` and `own_address_set`. A test program that includes this header
/// links without server_own_addresses.cpp and can use all of it. Only `make_own_addresses_fn`,
/// which reads the host's interfaces, lives in the .cpp.
///
/// COMPARISON. An address is the server's own when it equals an own address, or when it holds one
/// as an embedded IPv4 address: IPv4-mapped (::ffff:a.b.c.d, folded into the IPv4 address by
/// `parse_ip_addr`), SIIT (::ffff:0:a.b.c.d), IPv4-compatible (::a.b.c.d), 6to4 (2002::/16), the
/// well-known NAT64 prefix 64:ff9b::/96 and every prefix the caller passes in. A prefix nobody
/// declared is not recognised. The set does not hold an address the server only has behind a
/// translator, a load balancer or a container host, or an address of another replica, the
/// database or the gateway.
///
/// OWN ADDRESSES. `make_own_addresses_fn` answers every unicast address of every local network
/// interface, read on every call, plus each listen option whose host is a numeric address other
/// than the all-zero address. No name is looked up: a listen host that is a name, a gRPC URI
/// (`dns:`, `unix:`) or anything else that is not a numeric address adds nothing. A listen name
/// whose address is on no interface is therefore not known; giving the numeric address in the
/// listen option makes it known. When the interfaces cannot be read, or the read gives no
/// address, the answer is nullopt, never a partial set: a caller fails closed. An address the
/// kernel accepts only through a local route, not on an interface, is known only when it is a
/// numeric listen address.

#include "oidc_egress_policy.hpp"

#include <algorithm>
#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <vector>

namespace yuzu::server::net {

/// An IP address as 16 bytes plus a family flag. An IPv4 address keeps its four bytes first and
/// `v4` set. Ordered, so it can key a `std::set`.
struct IpAddr {
    std::array<std::uint8_t, 16> b{};
    bool v4{false};
    friend auto operator<=>(const IpAddr& a, const IpAddr& c) {
        if (auto r = a.v4 <=> c.v4; r != 0)
            return r;
        return a.b <=> c.b;
    }
    friend bool operator==(const IpAddr&, const IpAddr&) = default;
};

/// A numeric address (the resolver's output or a literal), zone stripped. An IPv4-mapped IPv6
/// address is normalised to the IPv4 address so it compares equal to a local IPv4 address.
[[nodiscard]] inline std::optional<IpAddr> parse_ip_addr(std::string s) {
    namespace eg = ::yuzu::server::oidc::egress;
    if (const auto pct = s.find('%'); pct != std::string::npos)
        s.resize(pct);
    IpAddr a;
    if (s.find(':') != std::string::npos) {
        const auto v6 = eg::parse_ipv6(s);
        if (!v6)
            return std::nullopt;
        const bool mapped =
            std::all_of(v6->begin(), v6->begin() + 10, [](std::uint8_t x) { return x == 0; }) &&
            (*v6)[10] == 0xff && (*v6)[11] == 0xff;
        if (mapped) {
            a.v4 = true;
            std::copy(v6->begin() + 12, v6->end(), a.b.begin());
        } else {
            std::copy(v6->begin(), v6->end(), a.b.begin());
        }
        return a;
    }
    const auto v4 = eg::parse_ipv4(s);
    if (!v4)
        return std::nullopt;
    a.v4 = true;
    std::copy(v4->begin(), v4->end(), a.b.begin());
    return a;
}

/// The IPv4 addresses an IPv6 address stands for: SIIT (::ffff:0:a.b.c.d), IPv4-compatible
/// (::a.b.c.d), 6to4 (2002::/16, the next 32 bits), NAT64 (the well-known 64:ff9b::/96 and every
/// prefix in `prefixes`). An IPv4 address stands for nothing else.
[[nodiscard]] inline std::vector<IpAddr>
embedded_ipv4_forms(const IpAddr& a,
                    std::span<const ::yuzu::server::oidc::egress::Nat64Prefix> prefixes) {
    namespace eg = ::yuzu::server::oidc::egress;
    std::vector<IpAddr> out;
    if (a.v4)
        return out;
    const auto push = [&](const eg::Ipv4& v) {
        IpAddr e;
        e.v4 = true;
        std::copy(v.begin(), v.end(), e.b.begin());
        out.push_back(e);
    };
    if (a.b[0] == 0x20 && a.b[1] == 0x02) // 6to4
        push(eg::Ipv4{a.b[2], a.b[3], a.b[4], a.b[5]});
    const auto zero = [&a](std::size_t from, std::size_t to) {
        return std::all_of(a.b.begin() + static_cast<std::ptrdiff_t>(from),
                           a.b.begin() + static_cast<std::ptrdiff_t>(to),
                           [](std::uint8_t x) { return x == 0; });
    };
    const bool siit = zero(0, 8) && a.b[8] == 0xff && a.b[9] == 0xff && zero(10, 12);
    if (siit || zero(0, 12)) // SIIT, IPv4-compatible
        push(eg::Ipv4{a.b[12], a.b[13], a.b[14], a.b[15]});
    eg::Ipv6 raw{};
    std::copy(a.b.begin(), a.b.end(), raw.begin());
    const eg::Nat64Prefix wk{{0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, 96};
    if (const auto v = eg::embedded_ipv4(raw, wk))
        push(*v);
    for (const auto& p : prefixes)
        if (const auto v = eg::embedded_ipv4(raw, p))
            push(*v);
    return out;
}

/// True when `a`, or an IPv4 address it embeds, is in `own`.
[[nodiscard]] inline bool
is_own_address(const IpAddr& a, const std::set<IpAddr>& own,
               std::span<const ::yuzu::server::oidc::egress::Nat64Prefix> prefixes) {
    if (own.contains(a))
        return true;
    const auto forms = embedded_ipv4_forms(a, prefixes);
    return std::ranges::any_of(forms, [&own](const IpAddr& e) { return own.contains(e); });
}

/// This server's own addresses, or nullopt when they could not be determined. Called on every use,
/// so a later address change is seen.
using OwnAddressesFn = std::function<std::optional<std::set<IpAddr>>()>;

/// "host", "host:port", "[v6]:port" or a bare IPv6 literal -> the host part.
[[nodiscard]] inline std::string spec_host(std::string spec) {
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

/// The set from the interface addresses (numeric text, nullopt = the OS could not say) and the
/// configured listen options. nullopt when the interface read failed, gave no address, or holds
/// an entry that is not an address. A listen option adds its host only when that is a numeric
/// address; an empty option (a disabled listener) and every other host add nothing. The
/// all-zero address, in any spelling that parses to it, never enters the set.
[[nodiscard]] inline std::optional<std::set<IpAddr>>
own_address_set(const std::optional<std::vector<std::string>>& interface_texts,
                const std::vector<std::string>& listen_specs) {
    if (!interface_texts || interface_texts->empty())
        return std::nullopt;
    std::set<IpAddr> own;
    const auto add = [&own](const IpAddr& a) {
        if (!std::ranges::all_of(a.b, [](std::uint8_t x) { return x == 0; }))
            own.insert(a);
    };
    for (const auto& t : *interface_texts) {
        const auto a = parse_ip_addr(t);
        if (!a)
            return std::nullopt;
        add(*a);
    }
    for (const auto& spec : listen_specs)
        if (const auto a = parse_ip_addr(spec_host(spec)))
            add(*a);
    if (own.empty())
        return std::nullopt;
    return own;
}

/// The production reader: the live interface list and `listen_specs` (the configured listener
/// options) through `own_address_set`.
[[nodiscard]] OwnAddressesFn make_own_addresses_fn(std::vector<std::string> listen_specs);

} // namespace yuzu::server::net
