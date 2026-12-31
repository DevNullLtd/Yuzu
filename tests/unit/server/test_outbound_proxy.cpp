/**
 * test_outbound_proxy.cpp: the forward proxy setting (server/core/src/outbound_proxy.hpp, which
 * has no caller): the shape of HOST:PORT, the shape of user:password, the one Basic header
 * value, the wipe of the credential on every path, and the address rule for sending a sign-in in
 * clear.
 *
 * Pure: no socket, no file, no Postgres. The Base64 expectations come from OpenSSL's own encoder,
 * not from the module under test.
 */

#include "../../../server/core/src/outbound_proxy.hpp"

#include <catch2/catch_test_macros.hpp>

#include <openssl/evp.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace ob = yuzu::server::outbound;
using yuzu::server::SecureBuffer;

// ── What the interface promises at compile time ──────────────────────────────

static_assert(!std::is_copy_constructible_v<ob::OutboundProxy>);
static_assert(!std::is_copy_assignable_v<ob::OutboundProxy>);
static_assert(!std::is_default_constructible_v<ob::OutboundProxy>);
static_assert(std::is_same_v<decltype(ob::OutboundProxy::make(std::string_view{},
                                                              std::declval<std::string&>())),
                             std::expected<std::shared_ptr<const ob::OutboundProxy>, std::string>>);
static_assert(noexcept(ob::proxy_sign_in_allowed(std::string_view{})));
static_assert(ob::kMaxProxyCredentialBytes == 762);

namespace {

constexpr std::string_view kBadAddress =
    "--outbound-proxy must be HOST:PORT: a DNS name, an IPv4 address or a [IPv6] address, then a "
    "port from 1 to 65535, with no scheme, path or user name";
constexpr std::string_view kBadCredential =
    "--outbound-proxy-credential-file must hold user:password: a user name, a colon, then the "
    "password, in printable ASCII only";
constexpr std::string_view kLongCredential =
    "--outbound-proxy-credential-file holds a credential longer than 762 bytes";

std::string text_of(const SecureBuffer& b) {
    return std::string(reinterpret_cast<const char*>(b.data()), b.size());
}

/// Base64 by OpenSSL's own encoder (padded, no line breaks).
std::string base64_of(std::string_view in) {
    std::string out(4 * ((in.size() + 2) / 3) + 1, '\0');
    const int n = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(out.data()),
                                  reinterpret_cast<const unsigned char*>(in.data()),
                                  static_cast<int>(in.size()));
    REQUIRE(n >= 0);
    out.resize(static_cast<std::size_t>(n));
    return out;
}

/// `make` with a credential copy; the copy is wiped by the call.
std::expected<std::shared_ptr<const ob::OutboundProxy>, std::string>
made(std::string_view host_port, std::string_view credential = {}) {
    std::string c(credential);
    return ob::OutboundProxy::make(host_port, c);
}

} // namespace

// ── HOST:PORT ────────────────────────────────────────────────────────────────

TEST_CASE("outbound_proxy: a name, an IPv4 address and a bracketed IPv6 address each make a proxy",
          "[outbound_proxy]") {
    struct Row {
        const char* in;
        const char* address;
        std::uint16_t port;
    };
    const Row rows[] = {
        {"proxy.example.com:3128", "proxy.example.com:3128", 3128},
        {"Proxy.Example.COM:3128", "proxy.example.com:3128", 3128}, // lower case
        {"proxy:1", "proxy:1", 1},                                  // the smallest port
        {"proxy:65535", "proxy:65535", 65535},                      // the largest port
        {"a-b_c.d:8080", "a-b_c.d:8080", 8080},                     // hyphen and underscore
        {"10.0.0.7:8080", "10.0.0.7:8080", 8080},                   // IPv4 literal
        {"127.0.0.1:3128", "127.0.0.1:3128",
         3128}, // shape only: the address is judged by the caller
        {"[fd00::1]:3128", "[fd00::1]:3128", 3128}, // IPv6 literal
        {"[FD00::A]:3128", "[fd00::a]:3128", 3128}, // lower case
        {"[::1]:3128", "[::1]:3128", 3128},
        {"[::ffff:10.0.0.7]:3128", "[::ffff:10.0.0.7]:3128", 3128},
    };
    for (const auto& r : rows) {
        INFO(r.in);
        const auto p = made(r.in);
        REQUIRE(p.has_value());
        CHECK((*p)->address() == r.address);
        CHECK((*p)->port() == r.port);
        CHECK_FALSE((*p)->signs_in());
        CHECK((*p)->authorization().empty());
    }
}

TEST_CASE("outbound_proxy: every other shape of HOST:PORT is refused with one fixed text",
          "[outbound_proxy]") {
    const std::string long_label(64, 'a');
    const std::string long_name = std::string(60, 'a') + "." + std::string(60, 'b') + "." +
                                  std::string(60, 'c') + "." + std::string(60, 'd') + "." +
                                  std::string(20, 'e') + ":80";
    const std::vector<std::string> bad = {
        "",
        "proxy",       // no port
        "proxy:",      // empty port
        ":3128",       // empty host
        "proxy:0",     // port 0
        "proxy:65536", // over the range
        "proxy:99999",
        "proxy:123456",     // too many digits
        "proxy:4294967297", // ten digits that wrap to 1 in 32 bits
        "proxy:03128",      // a leading zero
        "proxy:+80",
        "proxy:-80",
        "proxy:8o",
        "proxy: 80",
        "http://proxy:3128", // a scheme
        "https://proxy:3128",
        "user:pw@proxy:3128", // userinfo
        "user@proxy:3128",
        "proxy:3128/", // a path
        "proxy:3128/x",
        "proxy/x:3128",
        "proxy:3128?x",
        "proxy:3128#x",
        "pro xy:3128", // a space
        " proxy:3128",
        "proxy:3128 ",
        "proxy\t:3128",
        "proxy\n:3128",
        std::string("pro\0xy:3128", 11),
        "pr\x7f"
        "oxy:3128",
        "pr\xC3\xA9xy:3128", // a byte above 0x7e
        "proxy.:3128",       // a trailing dot
        ".proxy:3128",
        "pro..xy:3128",
        "-proxy:3128",
        "proxy-:3128",
        "pro-.xy:3128",
        "pro$xy:3128",
        "pro:xy:3128", // an IPv6 address needs brackets
        "fd00::1:3128",
        "::1:3128",
        "[fd00::1]", // brackets with no port
        "[fd00::1]:",
        "[fd00::1]3128",
        "[fd00::1]:3128x",
        "[]:3128",
        "[fd00::1:3128",
        "fd00::1]:3128",
        "[fd00::1%eth0]:3128", // a zone id
        "[fe80::1%25eth0]:3128",
        "[10.0.0.1]:3128", // an IPv4 address in brackets
        "[proxy]:3128",
        "[gggg::1]:3128",
        "[1:2:3:4:5:6:7:8:9]:3128",
        "0x7f.0x1:3128", // an address in disguise (hex parts: no digits-only last label)
        "0xa9fea9fe:3128",
        "0X7F.0X0.0X0.0X1:3128",
        "0x7f.1:3128",
        "2130706433:3128",
        "127.1:3128",
        "1.2.3:3128",
        "010.0.0.1:3128",
        "0177.0.0.1:3128",
        "0:3128",
        "1.2.3.4.5:3128",
        "256.1.1.1:3128",
        long_label + ":80", // a label over 63 bytes
        long_name,          // a name over 253 bytes
    };
    for (const auto& in : bad) {
        INFO(in);
        const auto p = made(in);
        REQUIRE_FALSE(p.has_value());
        // The error is fixed text: it names the option and never the input.
        CHECK(p.error() == kBadAddress);
    }
}

TEST_CASE("outbound_proxy: a name of 253 bytes is a name and one of 254 is not",
          "[outbound_proxy]") {
    const auto label = [](std::size_t n) {
        return std::string(n, 'a');
    };
    const std::string at = label(63) + "." + label(63) + "." + label(63) + "." + label(61);
    REQUIRE(at.size() == 253);
    CHECK(made(at + ":80").has_value());
    const std::string over = label(63) + "." + label(63) + "." + label(63) + "." + label(62);
    REQUIRE(over.size() == 254);
    CHECK_FALSE(made(over + ":80").has_value());
    CHECK(made(label(63) + ":80").has_value());
    CHECK_FALSE(made(label(64) + ":80").has_value());
}

TEST_CASE("outbound_proxy: the error text names the option and holds no byte of either argument",
          "[outbound_proxy][security]") {
    const auto bad_credential = made("proxy:3128", "no-colon-secret");
    REQUIRE_FALSE(bad_credential.has_value());
    CHECK(bad_credential.error() == kBadCredential);
    CHECK(bad_credential.error().find("--outbound-proxy-credential-file") != std::string::npos);
    CHECK(bad_credential.error().find("no-colon-secret") == std::string::npos);
    CHECK(bad_credential.error().find("proxy:3128") == std::string::npos);

    const auto bad_address = made("secret-host:99999", "user:secret-password");
    REQUIRE_FALSE(bad_address.has_value());
    CHECK(bad_address.error().find("--outbound-proxy") != std::string::npos);
    CHECK(bad_address.error().find("secret-host") == std::string::npos);
    CHECK(bad_address.error().find("secret-password") == std::string::npos);

    const auto too_long = made("proxy:3128", "u:" + std::string(ob::kMaxProxyCredentialBytes, 'x'));
    REQUIRE_FALSE(too_long.has_value());
    CHECK(too_long.error() == kLongCredential);
    CHECK(too_long.error().find("--outbound-proxy-credential-file") != std::string::npos);
    CHECK(too_long.error().find("xxxx") == std::string::npos);
}

// ── user:password ────────────────────────────────────────────────────────────

TEST_CASE("outbound_proxy: the header is Basic and the Base64 of user:password",
          "[outbound_proxy]") {
    SECTION("the example of RFC 7617") {
        const auto p = made("10.0.0.7:3128", "Aladdin:open sesame");
        REQUIRE(p.has_value());
        CHECK((*p)->signs_in());
        CHECK(text_of((*p)->authorization()) == "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==");
    }
    SECTION("every padding length, against OpenSSL's encoder") {
        for (const std::string& cred : std::vector<std::string>{
                 "u:", "u:a", "u:ab", "u:abc", "user:pass", "a:b:c:d", "user:p@ss w0rd~!",
                 "u:" + std::string(100, 'z'), "u:>?>?>?>?", "u:???????", "u:>>>>>>"}) {
            INFO(cred);
            const auto p = made("10.0.0.7:3128", cred);
            REQUIRE(p.has_value());
            CHECK(text_of((*p)->authorization()) == "Basic " + base64_of(cred));
        }
    }
    SECTION("the password may hold a colon and may be empty; the first colon ends the user") {
        const auto colon = made("10.0.0.7:3128", "user:pa:ss");
        REQUIRE(colon.has_value());
        CHECK(text_of((*colon)->authorization()) == "Basic " + base64_of("user:pa:ss"));
        const auto empty = made("10.0.0.7:3128", "user:");
        REQUIRE(empty.has_value());
        CHECK((*empty)->signs_in());
        CHECK(text_of((*empty)->authorization()) == "Basic " + base64_of("user:"));
    }
    SECTION("an empty credential is no sign-in") {
        const auto p = made("10.0.0.7:3128", "");
        REQUIRE(p.has_value());
        CHECK_FALSE((*p)->signs_in());
        CHECK((*p)->authorization().empty());
    }
}

TEST_CASE("outbound_proxy: a credential that is not user:password in printable ASCII is refused",
          "[outbound_proxy]") {
    const std::vector<std::string> bad = {
        "nocolon",
        "user",
        ":password", // no user
        ":",
        "us\ner:pw", // a control byte in the user
        "user:p\nw", // a control byte in the password
        "user:pw\n", // a trailing newline
        "user:pw\r\n",
        "user:p\tw",
        "user:p\x01w",
        "user:p\x1fw", // the byte just below the space
        "user:p\x7fw", // DEL
        "user:p\x80w", // a byte above 0x7e
        "user:p\xC3\xA9w",
        std::string("user:p\0w", 8),
    };
    for (const auto& c : bad) {
        INFO(c);
        const auto p = made("10.0.0.7:3128", c);
        REQUIRE_FALSE(p.has_value());
        CHECK(p.error() == kBadCredential);
    }
}

TEST_CASE(
    "outbound_proxy: the longest credential fits the header limit and one byte more is refused",
    "[outbound_proxy]") {
    const std::string longest = "u:" + std::string(ob::kMaxProxyCredentialBytes - 2, 'p');
    REQUIRE(longest.size() == ob::kMaxProxyCredentialBytes);
    const auto ok = made("10.0.0.7:3128", longest);
    REQUIRE(ok.has_value());
    const auto header = (*ok)->authorization();
    CHECK(header.size() <= ob::kMaxProxyAuthorizationBytes);
    CHECK(header.size() == 6 + 4 * ((longest.size() + 2) / 3));
    CHECK(text_of(header) == "Basic " + base64_of(longest));

    const auto over = made("10.0.0.7:3128", longest + "p");
    REQUIRE_FALSE(over.has_value());
    CHECK(over.error() == kLongCredential);
}

TEST_CASE("outbound_proxy: the longest credential's header is accepted by the tunnel as it is",
          "[outbound_proxy]") {
    const std::string longest = "u:" + std::string(ob::kMaxProxyCredentialBytes - 2, 'p');
    const auto p = made("10.0.0.7:3128", longest);
    REQUIRE(p.has_value());
    // The header the proxy hands out goes into the tunnel whole: one byte more would be refused.
    const auto tunnel =
        ob::ProxyTunnel::make("10.0.0.7", (*p)->port(), (*p)->authorization(),
                              std::chrono::steady_clock::now() + std::chrono::seconds(5));
    REQUIRE(tunnel != nullptr);
    CHECK((tunnel->fault() == ob::TunnelFault::NotStarted));
}

TEST_CASE("outbound_proxy: authorization() is a fresh copy each time and the proxy keeps its own",
          "[outbound_proxy][security]") {
    const auto p = made("10.0.0.7:3128", "user:secret");
    REQUIRE(p.has_value());
    SecureBuffer first = (*p)->authorization();
    const std::string expected = text_of(first);
    CHECK(expected == "Basic " + base64_of("user:secret"));
    // Wiping or destroying a copy never touches the proxy's own value.
    first.wipe();
    CHECK(first.empty());
    const SecureBuffer second = (*p)->authorization();
    CHECK(text_of(second) == expected);
    const SecureBuffer third = (*p)->authorization();
    CHECK(third.data() != second.data());
    CHECK(text_of(third) == expected);
}

// ── the wipe ─────────────────────────────────────────────────────────────────

namespace {

/// A heap string holding `text` followed by bytes the caller keeps in the capacity, so a wipe of
/// `size()` bytes only would leave them. Returns the string with `size() == text.size()`.
std::string with_residue(std::string_view text) {
    std::string s;
    s.reserve(200);
    s.assign(text);
    s.append(std::string(80, 'R')); // residue past the text
    s.resize(text.size());
    return s;
}

/// Every byte of the string's buffer, size() to capacity() included, is zero.
void expect_buffer_zero(const char* at, std::size_t capacity) {
    bool all_zero = true;
    for (std::size_t i = 0; i < capacity; ++i)
        all_zero = all_zero && at[i] == '\0';
    CHECK(all_zero);
}

} // namespace

TEST_CASE("outbound_proxy: make wipes the credential, the capacity included, on every path",
          "[outbound_proxy][security]") {
    struct Row {
        const char* host_port;
        const char* credential;
        bool ok;
    };
    const Row rows[] = {
        {"10.0.0.7:3128", "user:a-secret-password-0123456789", true},
        {"10.0.0.7:3128", "", true},
        {"not a host", "user:a-secret-password-0123456789", false},        // a bad address
        {"10.0.0.7:3128", "no-colon-a-secret-password-0123456789", false}, // a bad credential
        {"10.0.0.7:3128", ":a-secret-password-0123456789-no-user", false},
        {"10.0.0.7:3128", "user:a-secret-\npassword-0123456789", false},
    };
    for (const auto& r : rows) {
        INFO(r.host_port << " / " << r.credential);
        std::string credential = with_residue(r.credential);
        const char* buffer = credential.data();
        const std::size_t capacity = credential.capacity();
        REQUIRE(capacity >= 100);
        const auto p = ob::OutboundProxy::make(r.host_port, credential);
        CHECK(p.has_value() == r.ok);
        CHECK(credential.empty());
        // The same buffer: nothing reallocated, and every byte of it was cleansed.
        CHECK(credential.data() == buffer);
        expect_buffer_zero(buffer, capacity);
    }
    SECTION("a credential over the limit") {
        std::string credential =
            with_residue("u:" + std::string(ob::kMaxProxyCredentialBytes, 'x'));
        const char* buffer = credential.data();
        const std::size_t capacity = credential.capacity();
        const auto p = ob::OutboundProxy::make("10.0.0.7:3128", credential);
        CHECK_FALSE(p.has_value());
        CHECK(credential.empty());
        expect_buffer_zero(buffer, capacity);
    }
    SECTION("a short credential held inside the string object") {
        std::string credential = "u:p";
        const char* buffer = credential.data();
        const std::size_t capacity = credential.capacity();
        const auto p = ob::OutboundProxy::make("10.0.0.7:3128", credential);
        REQUIRE(p.has_value());
        CHECK(credential.empty());
        expect_buffer_zero(buffer, capacity);
        // the proxy still signs in: its own copy is not the caller's string
        CHECK(text_of((*p)->authorization()) == "Basic " + base64_of("u:p"));
    }
}

// ── the sign-in address rule ─────────────────────────────────────────────────

TEST_CASE("outbound_proxy: a sign-in may go to RFC 1918 and unique-local addresses only",
          "[outbound_proxy][security]") {
    for (const char* a : {"10.0.0.1", "10.255.255.255", "172.16.0.1", "172.31.255.255",
                          "192.168.0.1", "192.168.255.255", "fc00::1", "fd00::1", "fdff:ffff::1",
                          "::ffff:10.0.0.1", "::ffff:192.168.1.1"}) {
        INFO(a);
        CHECK(ob::proxy_sign_in_allowed(a));
    }
    // A limit of the rule, pinned as it is: a NAT64 prefix that the operator chose inside
    // fc00::/7 counts as private, although a translator sends the connect on to the embedded
    // address (here 8.8.8.8).
    CHECK(ob::proxy_sign_in_allowed("fd00:64::808:808"));
    for (const char* a :
         {"9.255.255.255",
          "11.0.0.1", // around 10/8
          "172.15.255.255",
          "172.32.0.1", // around 172.16/12
          "192.167.255.255",
          "192.169.0.1", // around 192.168/16
          "127.0.0.1",
          "0.0.0.0",
          "100.64.0.1", // loopback, unspecified, carrier-grade NAT
          "169.254.169.254",
          "169.254.1.1", // link-local, metadata
          "8.8.8.8",
          "93.184.216.34", // public
          "192.0.2.1",
          "224.0.0.1",
          "255.255.255.255",
          "::1",
          "::",
          "fe80::1",
          "fec0::1",
          "ff02::1",
          "2001:db8::1",
          "2606:4700::1111", // documentation, public
          "fbff::1",
          "fe00::1",       // either side of fc00::/7
          "fd00:ec2::254", // the metadata address inside fc00::/7
          "::ffff:8.8.8.8",
          "::ffff:127.0.0.1", // mapped, not private
          "64:ff9b::a00:1",
          "2002:a00:1::",        // translated forms of 10.0.0.1
          "::10.0.0.1",          // IPv4-compatible
          "64:ff9b::ffff:a00:1", // bytes 10 and 11 as a mapped address, the rest not
          "",
          "proxy.example",
          "localhost", // a name is never an address
          "10.0.0.1:3128",
          "[fd00::1]",
          "[fd00::1]:80", // not a bare address
          "10.0.0",
          "10.0.0.256",
          "010.0.0.1",
          "0x0a.0.0.1",
          "10.0.0.1 ",
          " 10.0.0.1",
          "fd00::1%eth0",
          "fd00::g",
          "fd00:::1",
          "10.0.0.1\n"}) {
        INFO(a);
        CHECK_FALSE(ob::proxy_sign_in_allowed(a));
    }
}
