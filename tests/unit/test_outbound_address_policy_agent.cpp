/**
 * test_outbound_address_policy_agent.cpp -- #8277: the agent `DestinationPolicy` (never-probeable
 * tier, loopback behind the endpoint-wide opt-in) and the resolve-once / judge-all answer rule
 * (agents/shared/outbound_address_policy.hpp, outbound_destination.hpp). Pure: the sockaddrs are
 * built by hand, no resolver and no socket.
 */
#include <outbound_destination.hpp>

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <cstring>
#include <string>
#include <type_traits>
#include <vector>

namespace ob = yuzu::shared::outbound;

// A caller states its tier: the policy has no default constructor (a new caller cannot inherit one).
static_assert(!std::is_default_constructible_v<ob::DestinationPolicy>);

namespace {

#ifdef _WIN32
// getaddrinfo needs Winsock started even for a numeric literal.
struct WinsockForTest {
    WinsockForTest() {
        WSADATA d;
        (void)::WSAStartup(MAKEWORD(2, 2), &d);
    }
    ~WinsockForTest() { ::WSACleanup(); }
};
#endif

ob::VettedSock v4(std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d) {
    ob::VettedSock v;
    auto* s = reinterpret_cast<sockaddr_in*>(&v.addr);
    s->sin_family = AF_INET;
    const std::uint8_t bytes[4] = {a, b, c, d};
    std::memcpy(&s->sin_addr, bytes, 4);
    v.addr_len = static_cast<int>(sizeof(sockaddr_in));
    v.family = AF_INET;
    return v;
}

ob::VettedSock v6(const std::array<std::uint8_t, 16>& b) {
    ob::VettedSock v;
    auto* s = reinterpret_cast<sockaddr_in6*>(&v.addr);
    s->sin6_family = AF_INET6;
    std::memcpy(&s->sin6_addr, b.data(), 16);
    v.addr_len = static_cast<int>(sizeof(sockaddr_in6));
    v.family = AF_INET6;
    return v;
}

constexpr auto kStrict = ob::DestinationPolicy::never_probeable_tier(false);
constexpr auto kLoop = ob::DestinationPolicy::never_probeable_tier(true);

} // namespace

TEST_CASE("agent destination policy: per-class rule, loopback only behind the opt-in",
          "[agent][outbound][destination][security][8277]") {
    using C = ob::AddressClass;
    // Accepted under every policy: public and the internal-network classes.
    for (auto c : {C::Public, C::Private, C::OtherNonGlobal}) {
        CHECK(ob::judge(kStrict, c));
        CHECK(ob::judge(kLoop, c));
    }
    // The never-allowed tier has no switch.
    for (auto c : {C::Unspecified, C::LinkLocal, C::Multicast, C::Reserved, C::CloudMetadata}) {
        CHECK_FALSE(ob::judge(kStrict, c));
        CHECK_FALSE(ob::judge(kLoop, c));
    }
    // Loopback follows the flag, and only loopback does.
    CHECK_FALSE(ob::judge(kStrict, C::Loopback));
    CHECK(ob::judge(kLoop, C::Loopback));
}

TEST_CASE("agent destination policy: built on never_probeable, so the two cannot drift",
          "[agent][outbound][destination][security][8277]") {
    // Every class: judge(kLoop, c) is exactly !never_probeable(c) except loopback, which the
    // opt-in opens; judge(kStrict, c) is exactly !never_probeable(c).
    for (unsigned v = 0; v < 256; ++v) {
        const auto c = static_cast<ob::AddressClass>(v);
        CHECK(ob::judge(kStrict, c) == !ob::never_probeable(c));
        CHECK(ob::judge(kLoop, c) ==
              (c == ob::AddressClass::Loopback ? true : !ob::never_probeable(c)));
    }
}

TEST_CASE("agent destination policy: ONE answer rule, every answer judged, any refusal refuses",
          "[agent][outbound][destination][security][8277]") {
    // One public, one metadata answer: refused, never "use the public one".
    auto r = ob::vet_sockaddrs(kLoop, {v4(8, 8, 8, 8), v4(169, 254, 169, 254)});
    CHECK(r.status == ob::DestStatus::refused);
    CHECK(r.addrs.empty());
    // One private + one loopback: refused strict, accepted under the opt-in.
    CHECK(ob::vet_sockaddrs(kStrict, {v4(10, 0, 0, 5), v4(127, 0, 0, 1)}).status ==
          ob::DestStatus::refused);
    CHECK(ob::vet_sockaddrs(kLoop, {v4(10, 0, 0, 5), v4(127, 0, 0, 1)}).status ==
          ob::DestStatus::ok);
    // Single-address metadata endpoints inside otherwise-allowed blocks.
    CHECK(ob::vet_sockaddrs(kLoop, {v4(100, 100, 100, 200)}).status == ob::DestStatus::refused);
    CHECK(ob::vet_sockaddrs(kLoop, {v4(168, 63, 129, 16)}).status == ob::DestStatus::refused);
    CHECK(ob::vet_sockaddrs(kLoop, {v4(100, 100, 100, 201)}).status == ob::DestStatus::ok);
    // IPv4-mapped metadata is judged by the embedded address.
    std::array<std::uint8_t, 16> mapped{};
    mapped[10] = 0xff;
    mapped[11] = 0xff;
    mapped[12] = 169;
    mapped[13] = 254;
    mapped[14] = 169;
    mapped[15] = 254;
    CHECK(ob::vet_sockaddrs(kLoop, {v6(mapped)}).status == ob::DestStatus::refused);
}

TEST_CASE("agent destination policy: empty and unjudgeable answers fail closed",
          "[agent][outbound][destination][security][8277]") {
    CHECK(ob::vet_sockaddrs(kLoop, {}).status == ob::DestStatus::unresolved);
    ob::VettedSock unknown;
    unknown.family = AF_UNIX;
    unknown.addr.ss_family = AF_UNIX;
    unknown.addr_len = 2;
    CHECK(ob::vet_sockaddrs(kLoop, {v4(8, 8, 8, 8), unknown}).status == ob::DestStatus::unresolved);
    // The literal resolver path: an empty host never resolves.
    CHECK(ob::vet_destination("", kLoop).status == ob::DestStatus::unresolved);
}

TEST_CASE("agent destination policy: vetted answers come back IPv4 first, in resolver order",
          "[agent][outbound][destination][8277]") {
    std::array<std::uint8_t, 16> g{};
    g[0] = 0x20;
    g[1] = 0x01;
    g[2] = 0x48; // 2001:4860::1 style public v6
    g[3] = 0x60;
    g[15] = 1;
    const auto r = ob::vet_sockaddrs(kStrict, {v6(g), v4(1, 1, 1, 1), v4(8, 8, 8, 8)});
    REQUIRE(r.status == ob::DestStatus::ok);
    REQUIRE(r.addrs.size() == 3);
    CHECK(r.addrs[0].family == AF_INET);
    CHECK(r.addrs[1].family == AF_INET);
    CHECK(r.addrs[2].family == AF_INET6);
    CHECK(r.first_of(AF_INET) == &r.addrs[0]);
    CHECK(r.first_of(AF_INET6) == &r.addrs[2]);
}

TEST_CASE("agent destination policy: literal numeric hosts resolve without DNS and are judged",
          "[agent][outbound][destination][security][8277]") {
#ifdef _WIN32
    const WinsockForTest winsock;
#endif
    CHECK(ob::vet_destination("127.0.0.1", kStrict).status == ob::DestStatus::refused);
    CHECK(ob::vet_destination("127.0.0.1", kLoop).status == ob::DestStatus::ok);
    CHECK(ob::vet_destination("169.254.169.254", kLoop).status == ob::DestStatus::refused);
    CHECK(ob::vet_destination("::1", kStrict).status == ob::DestStatus::refused);
    CHECK(ob::vet_destination("10.1.2.3", kStrict).status == ob::DestStatus::ok);
}

TEST_CASE("agent destination policy: opt-in parsing and refusal tokens are closed",
          "[agent][outbound][destination][8277]") {
    CHECK(ob::loopback_opt_in("true"));
    for (const char* off : {"", "false", "1", "yes", "TRUE", "on"})
        CHECK_FALSE(ob::loopback_opt_in(off));
    CHECK(std::string(ob::cause_token(ob::DestStatus::refused)) == "destination_refused");
    CHECK(std::string(ob::cause_token(ob::DestStatus::unresolved)) == "destination_unresolved");
}

TEST_CASE("agent destination policy: IPv4-mapped IPv6 answers are judged by the embedded address",
          "[agent][outbound][destination][security][8277]") {
    const auto mapped = [](std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d) {
        return v6({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d});
    };
    CHECK(ob::vet_sockaddrs(kStrict, {mapped(127, 0, 0, 1)}).status == ob::DestStatus::refused);
    CHECK(ob::vet_sockaddrs(kLoop, {mapped(127, 0, 0, 1)}).status == ob::DestStatus::ok);
    CHECK(ob::vet_sockaddrs(kLoop, {mapped(169, 254, 169, 254)}).status == ob::DestStatus::refused);
    CHECK(ob::vet_sockaddrs(kStrict, {mapped(10, 0, 0, 1)}).status == ob::DestStatus::ok);
}

TEST_CASE(
    "agent destination policy: the added cloud metadata addresses are refused under every policy",
    "[agent][outbound][destination][security][8277]") {
#ifdef _WIN32
    const WinsockForTest winsock;
#endif
    // 192.0.0.192 and the three IPv6 forms: refused with and without the loopback opt-in.
    for (const char* host : {"192.0.0.192", "fd00:ec2::", "fd00:ec2::253", "fd00:ec2::254",
                             "fd00:ec2:ffff:ffff:ffff:ffff:ffff:ffff", "fd20:ce::254",
                             "fd00:c1::a9fe:a9fe", "::ffff:192.0.0.192", "::ffff:0:c000:c0",
                             "::c000:c0", "64:ff9b::c000:c0", "2002:c000:c0::1"}) {
        CAPTURE(host);
        CHECK(ob::vet_destination(host, kStrict).status == ob::DestStatus::refused);
        CHECK(ob::vet_destination(host, kLoop).status == ob::DestStatus::refused);
    }
    // The neighbours on both sides keep their class: accepted, as internal destinations are.
    for (const char* host :
         {"192.0.0.191", "192.0.0.193", "fd00:ec1:ffff:ffff:ffff:ffff:ffff:ffff",
          "fd00:ec3::", "fd20:ce::253", "fd20:ce::255", "fd00:c1::a9fe:a9fd", "fd00:c1::a9fe:a9ff",
          "::ffff:192.0.0.191", "::ffff:192.0.0.193", "64:ff9b::c000:bf", "2002:c000:c1::1"}) {
        CAPTURE(host);
        CHECK(ob::vet_destination(host, kStrict).status == ob::DestStatus::ok);
    }
    // A mixed answer is refused as a whole, whichever position the metadata address takes.
    CHECK(ob::vet_sockaddrs(kLoop, {v4(8, 8, 8, 8), v4(192, 0, 0, 192)}).status ==
          ob::DestStatus::refused);
    CHECK(ob::vet_sockaddrs(kLoop, {v4(192, 0, 0, 192), v4(8, 8, 8, 8)}).status ==
          ob::DestStatus::refused);
    CHECK(ob::vet_sockaddrs(kLoop, {v4(192, 0, 0, 191), v4(192, 0, 0, 193)}).status ==
          ob::DestStatus::ok);
}
