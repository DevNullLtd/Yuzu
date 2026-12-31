/**
 * test_server_own_addresses.cpp -- server_own_addresses.hpp: the comparison of an address with this
 * server's own addresses (pure, inline) and the reader that builds the own-address set from the
 * listen specs. Documentation addresses throughout; the resolver is injected, so nothing here
 * touches DNS. A wildcard listen address reads the host's interfaces, so those cases assert only
 * what holds on any host.
 */
#include "server_own_addresses.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <memory>
#include <set>
#include <string>
#include <thread>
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

eg::Nat64Prefix prefix(const std::string& text) {
    const auto p = eg::parse_nat64_prefix(text);
    REQUIRE(p.has_value());
    return *p;
}

ResolveResult answer(std::vector<std::string> a) {
    ResolveResult r;
    r.status = a.empty() ? ResolveStatus::kNotFound : ResolveStatus::kOk;
    r.addresses = std::move(a);
    return r;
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

TEST_CASE("own addresses: the reader answers the literals of the listen specs",
          "[server_own_addresses]") {
    const auto fn = make_own_addresses_fn(
        {"192.0.2.44:50051", "[2001:db8::7]:8080", "2001:db8::8", "198.51.100.9"});
    const auto got = fn(std::chrono::seconds(5));
    REQUIRE(got.has_value());
    CHECK(*got ==
          std::vector<std::string>{"192.0.2.44", "2001:db8::7", "2001:db8::8", "198.51.100.9"});
    // A disabled listener (empty spec) contributes nothing and is not a wildcard.
    const auto disabled = make_own_addresses_fn({"", "192.0.2.44:1"})(std::chrono::seconds(5));
    REQUIRE(disabled.has_value());
    CHECK(*disabled == std::vector<std::string>{"192.0.2.44"});
    // No listener at all is a set of nothing, not an error.
    const auto none = make_own_addresses_fn({})(std::chrono::seconds(5));
    REQUIRE(none.has_value());
    CHECK(none->empty());
}

TEST_CASE("own addresses: a wildcard listen address is every local interface address",
          "[server_own_addresses]") {
    // The interface list is the host's, so only what holds on any host is asserted: a wildcard
    // contributes at least the loopback interface, and a literal beside it stays in the answer.
    for (const char* spec : {"0.0.0.0:50051", "[::]:50051", ":50051", ""}) {
        INFO(spec);
        const auto got = make_own_addresses_fn({spec, "192.0.2.44:1"})(std::chrono::seconds(5));
        REQUIRE(got.has_value());
        CHECK(std::ranges::count(*got, "192.0.2.44") >= 1);
        if (std::string(spec).empty()) {
            CHECK(*got == std::vector<std::string>{"192.0.2.44"});
        } else {
            CHECK(got->size() > 1);
            // The wildcard is expanded, not passed on as the text of the wildcard address.
            CHECK(std::ranges::count(*got, "0.0.0.0") == 0);
            CHECK(std::ranges::count(*got, "::") == 0);
        }
    }
}

TEST_CASE("own addresses: a listen name is what it resolves to, in either position",
          "[server_own_addresses]") {
    std::atomic<int> runs{0};
    const LookupFn lookup = [&runs](const std::string& host) {
        ++runs;
        return host == "listener.test" ? answer({"192.0.2.44", "2001:db8::7"}) : answer({});
    };
    const auto first = make_own_addresses_fn({"listener.test:1", "198.51.100.9:2"},
                                             lookup)(std::chrono::seconds(5));
    REQUIRE(first.has_value());
    CHECK(*first == std::vector<std::string>{"192.0.2.44", "2001:db8::7", "198.51.100.9"});
    const auto last = make_own_addresses_fn({"198.51.100.9:2", "listener.test:1"},
                                            lookup)(std::chrono::seconds(5));
    REQUIRE(last.has_value());
    CHECK(*last == std::vector<std::string>{"198.51.100.9", "192.0.2.44", "2001:db8::7"});
    CHECK(runs.load() == 2);
}

TEST_CASE("own addresses: a listen name that does not resolve makes the set unknown, never smaller",
          "[server_own_addresses]") {
    const LookupFn lookup = [](const std::string&) {
        return answer({});
    };
    // The name fails whether it comes first or last, and a literal beside it does not rescue it.
    for (const auto& specs : {std::vector<std::string>{"listener.test:1"},
                              std::vector<std::string>{"listener.test:1", "192.0.2.44:1"},
                              std::vector<std::string>{"192.0.2.44:1", "listener.test:1"}}) {
        const auto got = make_own_addresses_fn(specs, lookup)(std::chrono::seconds(5));
        REQUIRE_FALSE(got.has_value());
        CHECK(got.error() == OwnAddressesError::kUnavailable);
    }
}

TEST_CASE("own addresses: a refused lookup is busy, and the lookup is not started",
          "[server_own_addresses]") {
    std::atomic<int> runs{0};
    const LookupFn lookup = [&runs](const std::string&) {
        ++runs;
        return answer({"192.0.2.44"});
    };
    const auto full = std::make_shared<ResolverPool>(0);
    const auto got =
        make_own_addresses_fn({"listener.test:1"}, lookup, full)(std::chrono::seconds(5));
    REQUIRE_FALSE(got.has_value());
    CHECK(got.error() == OwnAddressesError::kBusy);
    CHECK(runs.load() == 0);
}

TEST_CASE("own addresses: the listen-name lookups stay inside the budget",
          "[server_own_addresses]") {
    // The worker outlives the call, so what it touches is shared, never a local of the test.
    const auto runs = std::make_shared<std::atomic<int>>(0);
    const LookupFn slow = [runs](const std::string&) {
        ++*runs;
        std::this_thread::sleep_for(std::chrono::milliseconds(1500));
        return answer({"192.0.2.44"});
    };
    const auto pool = std::make_shared<ResolverPool>();
    // A lookup that outlasts the budget is unknown, and the caller is back before it ends.
    const auto t0 = std::chrono::steady_clock::now();
    const auto late =
        make_own_addresses_fn({"listener.test:1"}, slow, pool)(std::chrono::milliseconds(50));
    CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::milliseconds(1000));
    REQUIRE_FALSE(late.has_value());
    CHECK(late.error() == OwnAddressesError::kUnavailable);
    // No budget left at all: the name is not looked up. First wait until the first worker has
    // started, so its own count cannot land after the reading below.
    for (int i = 0; i < 500 && runs->load() == 0; ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    const int before = runs->load();
    // A lookup that was started is counted by the pool at once, whether or not its worker has run.
    const auto counted = pool->outcome_counts();
    const auto none =
        make_own_addresses_fn({"listener.test:1"}, slow, pool)(std::chrono::milliseconds(0));
    REQUIRE_FALSE(none.has_value());
    CHECK(none.error() == OwnAddressesError::kUnavailable);
    CHECK(runs->load() == before);
    CHECK(pool->outcome_counts() == counted);
}
