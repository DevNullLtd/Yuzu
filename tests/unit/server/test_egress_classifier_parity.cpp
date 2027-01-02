/**
 * test_egress_classifier_parity.cpp -- the agent-side address classifier
 * (agents/shared/outbound_address_policy.hpp, used by http_client and windows_updates) is a SUBSET
 * twin of the server's oidc_egress_policy.hpp. The two cannot share a header (the agent cannot
 * include the server tree), so this pins them together: over one table (plus a structured sweep)
 * both must agree on
 *   - "is this address Public" (what http_client may connect to), and
 *   - "is this address in the never-allowed tier" (loopback excluded: the server tier is
 *     unspecified, link-local, cloud metadata, multicast, reserved).
 * A change to either classifier that is not mirrored fails here.
 */
#include "oidc_egress_policy.hpp"

#include <outbound_address_policy.hpp>

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace srv = yuzu::server::oidc::egress;
namespace agt = yuzu::shared::outbound;

namespace {

bool server_public(srv::AddressClass c) { return c == srv::AddressClass::Public; }
bool server_never(srv::AddressClass c) {
    return srv::decision(c, /*allow_private=*/true) == srv::Verdict::Refuse;
}
bool agent_never_excluding_loopback(agt::AddressClass c) {
    // The agent tier `never_probeable` also holds Loopback (windows_updates refuses loopback
    // targets); the server's never-allowed tier does not (loopback is the operator opt-in there).
    return agt::never_probeable(c) && c != agt::AddressClass::Loopback;
}

void agree_v4(std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d) {
    const auto s = srv::classify_ipv4({a, b, c, d});
    const auto g = agt::classify_ipv4({a, b, c, d});
    INFO(int(a) << "." << int(b) << "." << int(c) << "." << int(d));
    CHECK(server_public(s) == agt::is_public(g));
    CHECK(server_never(s) == agent_never_excluding_loopback(g));
    CHECK((s == srv::AddressClass::Loopback) == (g == agt::AddressClass::Loopback));
}

void agree_v6(const std::array<std::uint8_t, 16>& x) {
    const auto s = srv::classify_ipv6(x);
    const auto g = agt::classify_ipv6(x);
    std::string hex;
    for (const auto byte : x) {
        static constexpr char kHex[] = "0123456789abcdef";
        hex += kHex[byte >> 4];
        hex += kHex[byte & 15];
    }
    INFO(hex);
    CHECK(server_public(s) == agt::is_public(g));
    CHECK(server_never(s) == agent_never_excluding_loopback(g));
    CHECK((s == srv::AddressClass::Loopback) == (g == agt::AddressClass::Loopback));
}

} // namespace

TEST_CASE("egress parity: IPv4 sweep across every first octet and the special blocks",
          "[egress_parity][security]") {
    const unsigned second[] = {0, 1, 2, 15, 16, 31, 32, 63, 64, 99, 100, 127, 128, 168, 169, 253, 254, 255};
    const unsigned third[] = {0, 1, 2, 99, 100, 113, 129, 254};
    const unsigned fourth[] = {0, 1, 16, 170, 200, 254, 255};
    for (unsigned a = 0; a < 256; ++a)
        for (const auto b : second)
            for (const auto c : third)
                for (const auto d : fourth)
                    agree_v4(a, b, c, d);
}

TEST_CASE("egress parity: the named IPv4 special addresses", "[egress_parity][security]") {
    agree_v4(100, 100, 100, 200); // Alibaba metadata
    agree_v4(168, 63, 129, 16);   // Azure WireServer
    agree_v4(168, 63, 129, 17);
    agree_v4(169, 254, 169, 254); // AWS/GCP/Azure IMDS
    agree_v4(192, 0, 0, 170);
    agree_v4(192, 0, 0, 0);   // Oracle metadata address 192.0.0.192, its neighbours and the block
    agree_v4(192, 0, 0, 191); // edges: only the one address is metadata
    agree_v4(192, 0, 0, 192);
    agree_v4(192, 0, 0, 193);
    agree_v4(192, 0, 0, 255);
    agree_v4(192, 0, 1, 192);
    agree_v4(198, 18, 0, 1);
    agree_v4(198, 19, 255, 255);
    agree_v4(203, 0, 113, 5);
    agree_v4(255, 255, 255, 255);
    agree_v4(192, 88, 99, 1); // 6to4 relay anycast: neither side lists it as non-global
    // The pinned expectations, so a parity-preserving mistake on BOTH sides still fails.
    CHECK(agt::classify_ipv4({168, 63, 129, 16}) == agt::AddressClass::CloudMetadata);
    CHECK(srv::classify_ipv4({168, 63, 129, 16}) == srv::AddressClass::CloudMetadata);
    CHECK(agt::classify_ipv4({100, 100, 100, 200}) == agt::AddressClass::CloudMetadata);
    CHECK(srv::classify_ipv4({100, 100, 100, 200}) == srv::AddressClass::CloudMetadata);
    CHECK(agt::classify_ipv4({192, 0, 0, 192}) == agt::AddressClass::CloudMetadata);
    CHECK(srv::classify_ipv4({192, 0, 0, 192}) == srv::AddressClass::CloudMetadata);
    CHECK(agt::classify_ipv4({192, 0, 0, 191}) == agt::AddressClass::OtherNonGlobal);
    CHECK(srv::classify_ipv4({192, 0, 0, 191}) == srv::AddressClass::OtherNonGlobal);
    CHECK(agt::classify_ipv4({192, 0, 0, 193}) == agt::AddressClass::OtherNonGlobal);
    CHECK(srv::classify_ipv4({192, 0, 0, 193}) == srv::AddressClass::OtherNonGlobal);
}

TEST_CASE("egress parity: IPv6 prefixes, embedded-IPv4 forms and the AWS IMDS address",
          "[egress_parity][security]") {
    std::vector<std::array<std::uint8_t, 16>> table;
    const auto add = [&](std::initializer_list<unsigned> bytes) {
        std::array<std::uint8_t, 16> a{};
        std::size_t i = 0;
        for (const auto b : bytes)
            a[i++] = static_cast<std::uint8_t>(b);
        table.push_back(a);
    };
    add({});                                                           // ::
    add({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});            // ::1
    add({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1});    // v4-mapped loopback
    add({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 169, 254, 169, 254});
    add({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 8, 8, 8, 8});
    add({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 8, 8, 8});            // v4-compatible
    add({0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 8, 8, 8, 8});
    add({0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 169, 254, 169, 254});
    add({0x00, 0x64, 0xff, 0x9b, 0, 1, 0, 0, 0, 0, 0, 0, 8, 8, 8, 8});
    add({0x20, 0x02, 8, 8, 8, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});      // 6to4 public
    add({0x20, 0x02, 169, 254, 169, 254, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});
    add({0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});
    add({0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});
    add({0xfc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});
    add({0xfd, 0x00, 0x0e, 0xc2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x54}); // AWS IMDS v6
    add({0xfd, 0x00, 0x0e, 0xc2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x55});
    add({0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});
    add({0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11});
    add({0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}); // doc
    add({0x3f, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});       // doc RFC 9637
    add({0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});       // Teredo
    add({0x20, 0x01, 0, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02}); // service anycast (Public)
    add({0x20, 0x01, 0, 0x03, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});    // AMT (Public)
    add({0x20, 0x01, 0, 0x04, 0x01, 0x12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}); // AS112 (Public)
    add({0x20, 0x01, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});    // ORCHIDv2 (Public)
    add({0x20, 0x01, 0, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});    // benchmarking (non-global)
    add({0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});
    // SIIT (::ffff:0:a.b.c.d) and IPv4-compatible (::a.b.c.d) addresses: both twins decode the embedded
    // address (never wider than non-global), so the rows are unconditional: a decode lost by ONE twin
    // fails parity here, and one lost by both is caught by the pinned expectations below and in
    // test_local_path_policy.cpp / test_oidc_egress_policy.cpp.
    add({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 169, 254, 169, 254});       // ::a9fe:a9fe
    add({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 127, 0, 0, 1});             // ::7f00:1
    add({0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 169, 254, 169, 254}); // SIIT ::ffff:0:a9fe:a9fe
    add({0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 8, 8, 8, 8});         // SIIT public embedded
    add({0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 10, 0, 0, 5});        // SIIT private embedded
    // Cloud metadata IPv6 blocks and addresses: first, last and one past each edge, plus the
    // IPv4 metadata address 192.0.0.192 in every embedding form and its neighbours.
    const std::size_t metadata_from = table.size();
    add({0xfd, 0x00, 0x0e, 0xc1, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
         0xff});
    add({0xfd, 0x00, 0x0e, 0xc2}); // fd00:ec2::
    add({0xfd, 0x00, 0x0e, 0xc2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x53});
    add({0xfd, 0x00, 0x0e, 0xc2, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12});
    add({0xfd, 0x00, 0x0e, 0xc2, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
         0xff});
    add({0xfd, 0x00, 0x0e, 0xc3}); // fd00:ec3::
    add({0xfd, 0x01, 0x0e, 0xc2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x54});
    add({0xfc, 0x00, 0x0e, 0xc2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x54});
    add({0xfd, 0x20, 0x00, 0xce, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x53}); // fd20:ce::253
    add({0xfd, 0x20, 0x00, 0xce, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x54}); // fd20:ce::254
    add({0xfd, 0x20, 0x00, 0xce, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x55});
    add({0xfd, 0x20, 0x00, 0xce, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x02, 0x54});
    add({0xfd, 0x20, 0x00, 0xcd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x54});
    add({0xfd, 0x20, 0x00, 0xcf, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x54});
    add({0xfd, 0x21, 0x00, 0xce, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x54});
    add({0xfd, 0x00, 0x00, 0xc1, 0, 0, 0, 0, 0, 0, 0, 0, 0xa9, 0xfe, 0xa9,
         0xfd}); // fd00:c1::a9fe:a9fd
    add({0xfd, 0x00, 0x00, 0xc1, 0, 0, 0, 0, 0, 0, 0, 0, 0xa9, 0xfe, 0xa9,
         0xfe}); // fd00:c1::a9fe:a9fe
    add({0xfd, 0x00, 0x00, 0xc1, 0, 0, 0, 0, 0, 0, 0, 0, 0xa9, 0xfe, 0xa9, 0xff});
    add({0xfd, 0x00, 0x00, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0xa9, 0xfe, 0xa9, 0xfe});
    add({0xfd, 0x00, 0x00, 0xc2, 0, 0, 0, 0, 0, 0, 0, 0, 0xa9, 0xfe, 0xa9, 0xfe});
    add({0xfd, 0x01, 0x00, 0xc1, 0, 0, 0, 0, 0, 0, 0, 0, 0xa9, 0xfe, 0xa9, 0xfe});
    add({0xfd, 0x00, 0x00, 0xc1, 0, 0, 0, 0, 0, 1, 0, 0, 0xa9, 0xfe, 0xa9, 0xfe});
    for (const unsigned last : {191u, 192u, 193u}) {
        add({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 0, last});       // mapped
        add({0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 192, 0, 0, last});       // SIIT
        add({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 0, last});             // compatible
        add({0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 0, last}); // NAT64
        add({0x20, 0x02, 192, 0, 0, last, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});       // 6to4
    }
    for (const auto& a : table)
        agree_v6(a);
    CHECK(agt::classify_ipv6(table[13]) == agt::AddressClass::Private); // fc00::1
    CHECK(agt::classify_ipv6({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 169, 254, 169, 254}) ==
          agt::AddressClass::LinkLocal);
    CHECK(srv::classify_ipv6({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 169, 254, 169, 254}) ==
          srv::AddressClass::LinkLocal);
    CHECK(agt::classify_ipv6({0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 169, 254, 169, 254}) ==
          agt::AddressClass::LinkLocal);
    CHECK(srv::classify_ipv6({0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 169, 254, 169, 254}) ==
          srv::AddressClass::LinkLocal);
    CHECK(agt::classify_ipv6(table[14]) == agt::AddressClass::CloudMetadata);
    CHECK(srv::classify_ipv6(table[14]) == srv::AddressClass::CloudMetadata);

    // Pinned expectations for the added metadata rows (table[metadata_from + n]), so a change made
    // to both twins alike still fails: the block, the two single addresses and the IPv4 forms.
    const auto both = [&](std::size_t n, agt::AddressClass agent_cls,
                          srv::AddressClass server_cls) {
        INFO("row " << n);
        CHECK(agt::classify_ipv6(table[metadata_from + n]) == agent_cls);
        CHECK(srv::classify_ipv6(table[metadata_from + n]) == server_cls);
    };
    const auto meta_a = agt::AddressClass::CloudMetadata;
    const auto meta_s = srv::AddressClass::CloudMetadata;
    const auto ula_a = agt::AddressClass::Private;
    const auto ula_s = srv::AddressClass::UniqueLocal;
    both(0, ula_a, ula_s);   // just below fd00:ec2::/32
    both(1, meta_a, meta_s); // first of the block
    both(2, meta_a, meta_s); // ::253 is inside the block
    both(3, meta_a, meta_s);
    both(4, meta_a, meta_s); // last of the block
    both(5, ula_a, ula_s);   // just past it
    both(6, ula_a, ula_s);
    both(7, ula_a, ula_s);
    both(8, ula_a, ula_s); // Google: neighbours are unique-local, the address is not
    both(9, meta_a, meta_s);
    both(10, ula_a, ula_s);
    both(11, ula_a, ula_s);
    both(12, ula_a, ula_s);
    both(13, ula_a, ula_s);
    both(14, ula_a, ula_s);
    both(15, ula_a, ula_s); // Oracle
    both(16, meta_a, meta_s);
    both(17, ula_a, ula_s);
    both(18, ula_a, ula_s);
    both(19, ula_a, ula_s);
    both(20, ula_a, ula_s);
    both(21, ula_a, ula_s);
    // 192.0.0.191, .192 and .193 in the five embedding forms (rows 22..36, five per address): the
    // middle one is metadata on both twins, its neighbours are OtherNonGlobal on both.
    for (std::size_t i = 0; i < 15; ++i) {
        const bool is_metadata = i / 5 == 1;
        INFO("form " << i);
        const auto a = agt::classify_ipv6(table[metadata_from + 22 + i]);
        const auto s = srv::classify_ipv6(table[metadata_from + 22 + i]);
        CHECK((a == agt::AddressClass::CloudMetadata) == is_metadata);
        CHECK((s == srv::AddressClass::CloudMetadata) == is_metadata);
        if (!is_metadata) {
            CHECK(a == agt::AddressClass::OtherNonGlobal);
            CHECK(s == srv::AddressClass::OtherNonGlobal);
        }
    }
}
