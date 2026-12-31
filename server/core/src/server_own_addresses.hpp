#pragma once

/// @file server_own_addresses.hpp
/// This server's own addresses, and the comparison of a destination address with them. Two
/// callers share it: the registered-CRL-source check (revocation_source_service.cpp) and the
/// outbound connection guard (outbound_destination_guard.hpp, `AddressRules`). EXTEND it, never
/// copy it into a second own-address rule.
///
/// The pure half is inline here: `IpAddr`, `parse_ip_addr`, `embedded_ipv4_forms` and
/// `is_own_address`. A test program that includes this header links without
/// server_own_addresses.cpp and can use all of it. Only `make_own_addresses_fn`, which reads the
/// host's interfaces and resolves listen names, lives in the .cpp.
///
/// COMPARISON. An address is the server's own when it equals an own address, or when it holds one
/// as an embedded IPv4 address: IPv4-mapped (::ffff:a.b.c.d, folded into the IPv4 address by
/// `parse_ip_addr`), SIIT (::ffff:0:a.b.c.d), IPv4-compatible (::a.b.c.d), 6to4 (2002::/16), the
/// well-known NAT64 prefix 64:ff9b::/96 and every prefix the caller passes in. A prefix nobody
/// declared is not recognised. The set does not hold an address the server only has behind a
/// translator, a load balancer or a container host, or an address of another replica, the
/// database or the gateway.
///
/// OWN ADDRESSES. `make_own_addresses_fn` answers every address the server is bound to or
/// listening on. A wildcard listen address is every unicast address of every local interface; a
/// listen name is what it resolves to. When the set cannot be determined the answer is an error,
/// never a partial set: a caller fails closed.

#include "bounded_resolver.hpp"
#include "oidc_egress_policy.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <vector>

namespace yuzu::server::net {

/// The time one name lookup may take.
inline constexpr std::chrono::milliseconds kPerLookupBudget{5000};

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

/// Why the own-address set could not be determined. kBusy = a listen-name lookup was refused
/// because the resolver pool was at its cap; kUnavailable = any other cause (interface
/// enumeration failed, or a listen name did not resolve, ran out of time or failed).
enum class OwnAddressesError { kUnavailable, kBusy };

/// Every address the server is bound to or listening on, as numeric text. The argument bounds the
/// listen-name lookups in total. An error means the set could not be determined.
using OwnAddressesFn = std::function<std::expected<std::vector<std::string>, OwnAddressesError>(
    std::chrono::milliseconds)>;

/// The production reader. `listen_specs` are the configured listener addresses ("host",
/// "host:port", "[v6]:port" or a bare IPv6 literal; an empty spec is a disabled listener and is
/// skipped). `lookup` replaces the system resolver for a listen name and `pool` replaces the
/// process resolver pool it resolves in (tests only; empty = the system resolver and the process
/// pool).
[[nodiscard]] OwnAddressesFn make_own_addresses_fn(std::vector<std::string> listen_specs,
                                                   LookupFn lookup = {},
                                                   std::shared_ptr<ResolverPool> pool = {});

} // namespace yuzu::server::net
