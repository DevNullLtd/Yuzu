/**
 * test_server_own_addresses.cpp -- server_own_addresses.hpp: the comparison of an address with this
 * server's own addresses (pure, inline), the set built from an interface list and the listen specs
 * (`own_address_set`, pure), and the live reader (`make_own_addresses_fn`). Documentation addresses
 * throughout. The live cases compare the reader with the interface list this file reads for itself.
 * They need a loopback interface that is up and has an address. Each one reads the list before and
 * after the reader and compares only when the two lists agree, so an address that appears or goes
 * away during the test is never mistaken for a fault of the reader; after a few tries without
 * agreement the case fails.
 */
#include "server_own_addresses.hpp"

#include <catch2/catch_test_macros.hpp>

#ifndef _WIN32
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <type_traits>
#include <vector>

using namespace yuzu::server::net;
namespace eg = yuzu::server::oidc::egress;

namespace {

IpAddr ip(const std::string& text) {
    const auto a = parse_ip_addr(text);
    REQUIRE(a.has_value());
    return *a;
}

std::set<IpAddr> own_of(std::initializer_list<const char*> texts) {
    std::set<IpAddr> s;
    for (const char* t : texts)
        s.insert(ip(t));
    return s;
}

std::set<IpAddr> plus(std::set<IpAddr> s, const char* text) {
    s.insert(ip(text));
    return s;
}

eg::Nat64Prefix prefix(const std::string& text) {
    const auto p = eg::parse_nat64_prefix(text);
    REQUIRE(p.has_value());
    return *p;
}

using Texts = std::optional<std::vector<std::string>>;

Texts texts(std::vector<std::string> v) {
    return Texts{std::move(v)};
}

bool all_zero(const IpAddr& a) {
    return std::ranges::all_of(a.b, [](std::uint8_t x) { return x == 0; });
}

bool is_loopback(const IpAddr& a) {
    return a == ip("127.0.0.1") || a == ip("::1");
}

// The interface list, read here from the OS with no use of the code under test: every unicast IPv4
// and IPv6 address of every interface, an IPv4-mapped address folded to IPv4 as `parse_ip_addr`
// does. nullopt on a host this file has no reader for.
std::optional<std::set<IpAddr>> interfaces_read_by_the_test() {
#ifdef _WIN32
    return std::nullopt;
#else
    struct ifaddrs* raw = nullptr;
    if (::getifaddrs(&raw) != 0)
        return std::nullopt;
    const std::unique_ptr<struct ifaddrs, decltype(&::freeifaddrs)> list(raw, ::freeifaddrs);
    std::set<IpAddr> out;
    for (const struct ifaddrs* i = list.get(); i != nullptr; i = i->ifa_next) {
        if (i->ifa_addr == nullptr)
            continue;
        IpAddr a;
        if (i->ifa_addr->sa_family == AF_INET) {
            sockaddr_in v{};
            std::memcpy(&v, i->ifa_addr, sizeof(v));
            a.v4 = true;
            std::memcpy(a.b.data(), &v.sin_addr, 4);
        } else if (i->ifa_addr->sa_family == AF_INET6) {
            sockaddr_in6 v{};
            std::memcpy(&v, i->ifa_addr, sizeof(v));
            std::memcpy(a.b.data(), &v.sin6_addr, 16);
            const bool mapped =
                std::all_of(a.b.begin(), a.b.begin() + 10, [](std::uint8_t x) { return x == 0; }) &&
                a.b[10] == 0xff && a.b[11] == 0xff;
            if (mapped) {
                IpAddr folded;
                folded.v4 = true;
                std::copy(a.b.begin() + 12, a.b.end(), folded.b.begin());
                a = folded;
            }
        } else {
            continue;
        }
        out.insert(a);
    }
    return out;
#endif
}

// Two answers of one reader, with the interface list the test read before and after them. The
// list is `interfaces` only when the two reads of it agreed.
struct LiveRead {
    std::set<IpAddr> interfaces;
    std::optional<std::set<IpAddr>> first;
    std::optional<std::set<IpAddr>> second;
};

constexpr int kLiveTries = 5;

// Reads the interface list, asks the reader twice, reads the list again, and returns when the two
// lists are equal. A few tries are made; if the list never holds still, or the test cannot read it,
// the case fails here with a message.
LiveRead read_while_interfaces_hold(const OwnAddressesFn& reader) {
    for (int attempt = 0; attempt < kLiveTries; ++attempt) {
        const auto before = interfaces_read_by_the_test();
        auto first = reader();
        auto second = reader();
        const auto after = interfaces_read_by_the_test();
        if (!before || !after)
            FAIL("the test could not read the interface list with getifaddrs");
        if (*before == *after)
            return LiveRead{*before, std::move(first), std::move(second)};
    }
    FAIL("the interface list changed during every one of " << kLiveTries
                                                           << " tries, so no comparison was made");
    return {};
}

constexpr std::span<const eg::Nat64Prefix> kNoPrefixes{};

// 192.0.2.44 under each form, written out by hand. A /64 prefix keeps the IPv4 octets in bytes 9 to
// 12 (RFC 6052 section 2.2), a /96 prefix in the last four.
constexpr const char* kPrefix64 = "2001:db8:122:344::/64";
constexpr const char* kPrefix96 = "2001:db8:122:344::/96";
constexpr const char* kUnder64 = "2001:db8:122:344:c0:2:2c00:0";
constexpr const char* kUnder96 = "2001:db8:122:344::c000:22c";

} // namespace

TEST_CASE("own addresses: parse_ip_addr reads both families, strips a zone and folds IPv4-mapped",
          "[server_own_addresses]") {
    CHECK(ip("192.0.2.44").v4);
    CHECK_FALSE(ip("2001:db8::7").v4);
    CHECK(ip("::ffff:192.0.2.44") == ip("192.0.2.44"));
    CHECK(ip("fe80::1%eth0") == ip("fe80::1"));
    CHECK_FALSE(parse_ip_addr("not-an-address").has_value());
    CHECK_FALSE(parse_ip_addr("192.0.2.256").has_value());
    CHECK_FALSE(parse_ip_addr("2001:db8::zz").has_value());
    CHECK_FALSE(parse_ip_addr("").has_value());
    // The family is part of the key: 0.0.0.1 is not ::1.
    CHECK(ip("0.0.0.1") != ip("::1"));
    CHECK(own_of({"192.0.2.44", "::ffff:192.0.2.44", "2001:db8::7"}).size() == 2);
}

TEST_CASE("own addresses: embedded_ipv4_forms decodes each form and nothing else",
          "[server_own_addresses]") {
    const auto v4 = ip("192.0.2.44");
    const auto forms = [](const std::string& t, std::span<const eg::Nat64Prefix> p = kNoPrefixes) {
        return embedded_ipv4_forms(ip(t), p);
    };
    CHECK(forms("192.0.2.44").empty());
    CHECK(forms("2001:db8::7").empty());
    CHECK(forms("2001:db8::1").empty());
    CHECK(forms("2002:c000:22c::1") == std::vector<IpAddr>{v4});  // 6to4
    CHECK(forms("::ffff:0:c000:22c") == std::vector<IpAddr>{v4}); // SIIT
    CHECK(forms("::c000:22c") == std::vector<IpAddr>{v4});        // IPv4-compatible
    CHECK(forms("64:ff9b::c000:22c") == std::vector<IpAddr>{v4}); // well-known NAT64
    // A declared prefix adds its own form; an undeclared one is not recognised.
    const std::array<eg::Nat64Prefix, 1> only64{prefix(kPrefix64)};
    const std::array<eg::Nat64Prefix, 1> only96{prefix(kPrefix96)};
    CHECK(forms(kUnder64, only64) == std::vector<IpAddr>{v4});
    CHECK(forms(kUnder96, only96) == std::vector<IpAddr>{v4});
    CHECK(forms(kUnder64).empty());
    CHECK(forms(kUnder96).empty());
    // The /96 prefix does not decode an address that only matches the /64 prefix. The /64 prefix
    // matches the first 64 bits of the /96 form too, so it reads other octets from it: one form,
    // and not the own address.
    CHECK(forms(kUnder64, only96).empty());
    CHECK(forms(kUnder96, only64) == std::vector<IpAddr>{ip("0.0.0.192")});
}

TEST_CASE("own addresses: is_own_address compares the address and every form it embeds",
          "[server_own_addresses]") {
    const auto own = own_of({"192.0.2.44", "2001:db8::7"});
    const std::array<eg::Nat64Prefix, 2> declared{prefix(kPrefix64), prefix(kPrefix96)};
    for (const char* t : {"192.0.2.44", "::ffff:192.0.2.44", "2001:db8::7", "2002:c000:22c::1",
                          "::ffff:0:c000:22c", "::c000:22c", "64:ff9b::c000:22c"}) {
        INFO(t);
        CHECK(is_own_address(ip(t), own, kNoPrefixes));
    }
    for (const char* t :
         {"192.0.2.45", "2001:db8::8", "2002:c000:22d::1", "64:ff9b::c000:22d", "2001:db8::1"}) {
        INFO(t);
        CHECK_FALSE(is_own_address(ip(t), own, kNoPrefixes));
    }
    // A prefix form is recognised only when the prefix is passed.
    CHECK_FALSE(is_own_address(ip(kUnder64), own, kNoPrefixes));
    CHECK(is_own_address(ip(kUnder64), own, declared));
    CHECK(is_own_address(ip(kUnder96), own, declared));
    // An address that embeds nothing in the set is not own, and an empty set holds nothing.
    CHECK_FALSE(is_own_address(ip("2002:c000:22d::1"), own, declared));
    CHECK_FALSE(is_own_address(ip("192.0.2.44"), {}, declared));
}

TEST_CASE("own addresses: the set is the interface list plus each numeric listen address",
          "[server_own_addresses]") {
    const auto ifaces = texts({"127.0.0.1", "::1", "198.51.100.9", "fe80::1%eth0"});
    const std::set<IpAddr> base = own_of({"127.0.0.1", "::1", "198.51.100.9", "fe80::1"});
    // No listen option: the interfaces alone.
    REQUIRE(own_address_set(ifaces, {}).has_value());
    CHECK(*own_address_set(ifaces, {}) == base);
    // A numeric listen address that is on no interface is added: IPv4 with a port, bracketed IPv6
    // with a port, a bare IPv6 literal, an IPv4-mapped one (folded to IPv4) and a bare IPv4.
    auto want = base;
    want.insert(ip("192.0.2.44"));
    want.insert(ip("2001:db8::7"));
    want.insert(ip("2001:db8::8"));
    want.insert(ip("192.0.2.45"));
    const auto got = own_address_set(
        ifaces, {"192.0.2.44:50051", "[2001:db8::7]:8080", "2001:db8::8", "[::ffff:192.0.2.45]:1"});
    REQUIRE(got.has_value());
    CHECK(*got == want);
    CHECK(*own_address_set(ifaces, {"192.0.2.44"}) == plus(base, "192.0.2.44"));
    // A listen address that is already on an interface changes nothing, and a disabled listener
    // (empty spec) adds nothing.
    CHECK(*own_address_set(ifaces, {"198.51.100.9:1", "", "[::1]:2"}) == base);
}

TEST_CASE("own addresses: a listen option that is not a numeric address adds nothing",
          "[server_own_addresses]") {
    const auto ifaces = texts({"127.0.0.1", "198.51.100.9"});
    const auto base = *own_address_set(ifaces, {});
    // A name, a gRPC URI and text that is not an address: each adds nothing.
    for (const char* spec :
         {"listener.test:1", "listener.test", "dns:///192.0.2.44:1", "dns:///[::1]:1", "unix:/x",
          "unix:///run/yuzu.sock", "0:1", "192.0.2.256:1", "[2001:db8::zz]:1", "garbage"}) {
        INFO(spec);
        const auto got = own_address_set(ifaces, {spec});
        REQUIRE(got.has_value());
        CHECK(*got == base);
    }
}

TEST_CASE("own addresses: an all-zero address never enters the set", "[server_own_addresses]") {
    const auto ifaces = texts({"127.0.0.1", "198.51.100.9"});
    const auto base = *own_address_set(ifaces, {});
    // The all-zero address in every spelling: bare, with a port, bracketed, compressed or written
    // out, and IPv4-mapped. The set holds the interfaces and nothing else.
    for (const char* spec :
         {"0.0.0.0", "0.0.0.0:1", "[::]:1", "::", "::0", "[::0]:1", "0:0:0:0:0:0:0:0",
          "[0:0:0:0:0:0:0:0]:1", "[::ffff:0.0.0.0]:1", "::ffff:0.0.0.0", ":1", ""}) {
        INFO(spec);
        const auto got = own_address_set(ifaces, {spec});
        REQUIRE(got.has_value());
        CHECK(*got == base);
    }
    // The same holds beside a real listen address, and for an all-zero entry in the interface list.
    CHECK(*own_address_set(ifaces, {"0.0.0.0:1", "192.0.2.44:2", "[::]:3"}) ==
          plus(base, "192.0.2.44"));
    const auto with_zero = own_address_set(texts({"0.0.0.0", "::", "127.0.0.1"}), {});
    REQUIRE(with_zero.has_value());
    CHECK(*with_zero == own_of({"127.0.0.1"}));
    // A host whose interface list holds only an all-zero address has read no address at all.
    CHECK_FALSE(own_address_set(texts({"0.0.0.0"}), {}).has_value());
}

TEST_CASE("own addresses: an interface list that cannot be read or holds no address makes the set "
          "unknown",
          "[server_own_addresses][security]") {
    const std::vector<std::vector<std::string>> specs{
        {}, {"0.0.0.0:1"}, {"192.0.2.44:1"}, {"listener.test:1", "[2001:db8::7]:1"}};
    for (const auto& s : specs) {
        // Not readable, or readable and empty: unknown, whatever the listen options hold. A numeric
        // listen address does not make a set out of nothing.
        CHECK_FALSE(own_address_set(std::nullopt, s).has_value());
        CHECK_FALSE(own_address_set(texts({}), s).has_value());
        // One entry that is not an address makes the whole list untrusted, wherever it stands.
        CHECK_FALSE(own_address_set(texts({"garbage"}), s).has_value());
        CHECK_FALSE(own_address_set(texts({"garbage", "127.0.0.1"}), s).has_value());
        CHECK_FALSE(own_address_set(texts({"127.0.0.1", "garbage"}), s).has_value());
        CHECK_FALSE(own_address_set(texts({"127.0.0.1", "", "198.51.100.9"}), s).has_value());
        CHECK_FALSE(own_address_set(texts({"192.0.2.256"}), s).has_value());
    }
}

TEST_CASE("own addresses: the reader answers the interface list, whatever the listen options are",
          "[server_own_addresses]") {
    if (!interfaces_read_by_the_test())
        SKIP("this file reads the interface list only where getifaddrs exists");
    const std::vector<std::vector<std::string>> options{
        {},
        {"0.0.0.0:1"},
        {"[::]:1"},
        {":1"},
        {"[::0]:1"},
        {"::0"},
        {"0:0:0:0:0:0:0:0"},
        {"[::ffff:0.0.0.0]:1"},
        {"0:1"},
        {"00.0.0.0:1"},
        {"listener.test:1"},
        {"dns:///0.0.0.0:1"},
        {"unix:/x"},
        {"0.0.0.0:1", "[::]:2", "", "unix:/x", "listener.test:3"}};
    for (const auto& specs : options) {
        INFO((specs.empty() ? std::string("(none)") : specs.front()));
        const auto live = read_while_interfaces_hold(make_own_addresses_fn(specs));
        REQUIRE_FALSE(live.interfaces.empty());
        REQUIRE(live.first.has_value());
        CHECK(*live.first == live.interfaces);
        CHECK(std::ranges::any_of(*live.first, is_loopback));
        CHECK(std::ranges::none_of(*live.first, all_zero));
        // The reader reads every time it is asked, and its answer does not depend on the call.
        CHECK(live.second == live.first);
    }
}

TEST_CASE("own addresses: the reader adds each numeric listen address to the interface list",
          "[server_own_addresses]") {
    if (!interfaces_read_by_the_test())
        SKIP("this file reads the interface list only where getifaddrs exists");
    const auto live = read_while_interfaces_hold(make_own_addresses_fn(
        {"192.0.2.44:50051", "[2001:db8::7]:8080", "2001:db8::8", "listener.test:1", "0.0.0.0:2"}));
    REQUIRE(live.first.has_value());
    auto want = live.interfaces;
    for (const char* t : {"192.0.2.44", "2001:db8::7", "2001:db8::8"})
        want.insert(ip(t));
    CHECK(*live.first == want);
}

TEST_CASE("own addresses: no listen option reaches a resolver", "[server_own_addresses]") {
    // The reader takes the listen options and nothing else: it has no lookup function and no
    // resolver pool to call, so a listen name can only add nothing.
    static_assert(std::is_invocable_v<decltype(&make_own_addresses_fn), std::vector<std::string>>);
    static_assert(
        !std::is_invocable_v<decltype(&make_own_addresses_fn), std::vector<std::string>, int>);
    const auto got = own_address_set(texts({"127.0.0.1"}), {"listener.test:1"});
    REQUIRE(got.has_value());
    CHECK(*got == own_of({"127.0.0.1"}));
}
