/// @file outbound_proxy.cpp
/// A forward proxy setting (outbound_proxy.hpp, no caller): the shape of `HOST:PORT`, the shape of
/// `user:password`, the one `Basic` header value, and the sign-in address rule.
///
/// The credential is encoded once, into the header value, and the caller's string is wiped on every
/// path out of `make`. The header is built straight into a wiping buffer: no intermediate
/// `std::string` ever holds the Base64 text or the plain credential after `make` returns.

#include "outbound_proxy.hpp"

#include "oidc_egress_policy.hpp"
#include "outbound_destination_guard.hpp"

#include <yuzu/secure_zero.hpp>

#include <cstring>
#include <memory>
#include <optional>

namespace yuzu::server::outbound {
namespace {

namespace egress = yuzu::server::oidc::egress;

// The fixed text of every error: it names the option and nothing the caller passed.
constexpr const char* kBadAddress =
    "--outbound-proxy must be HOST:PORT: a DNS name, an IPv4 address or a [IPv6] address, then a "
    "port from 1 to 65535, with no scheme, path or user name";
constexpr const char* kBadCredential =
    "--outbound-proxy-credential-file must hold user:password: a user name, a colon, then the "
    "password, in printable ASCII only";
constexpr const char* kLongCredential =
    "--outbound-proxy-credential-file holds a credential longer than 762 bytes";

/// Zeroes and empties `s` when it goes out of scope, on every path. The bytes past `size()` up to
/// `capacity()` are zeroed too: a string that was read in pieces may have held the secret there
/// before it shrank.
class WipeOnExit {
public:
    explicit WipeOnExit(std::string& s) noexcept : s_(s) {}
    ~WipeOnExit() {
        s_.resize(s_.capacity()); // never reallocates: the size grows to the capacity
        ::yuzu::secure_zero(s_);
    }
    WipeOnExit(const WipeOnExit&) = delete;
    WipeOnExit& operator=(const WipeOnExit&) = delete;

private:
    std::string& s_;
};

[[nodiscard]] constexpr bool is_digit(char c) noexcept {
    return c >= '0' && c <= '9';
}
[[nodiscard]] constexpr bool is_alnum(char c) noexcept {
    return is_digit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

/// A DNS name: labels of 1..63 letters, digits, '-' or '_' (a name used on an internal network may
/// carry an underscore), not starting or ending with '-', joined by single dots, 253 bytes at most,
/// no trailing dot, and a last label that is not all digits (that is a number, not a name).
[[nodiscard]] bool dns_name_ok(std::string_view h) noexcept {
    if (h.empty() || h.size() > 253)
        return false;
    const auto last = h.substr(h.rfind('.') == std::string_view::npos ? 0 : h.rfind('.') + 1);
    bool digits_only = !last.empty();
    for (const char c : last)
        digits_only = digits_only && is_digit(c);
    if (digits_only)
        return false;
    std::size_t label = 0;
    char prev = '.';
    for (const char c : h) {
        if (c == '.') {
            if (label == 0 || prev == '-')
                return false;
            label = 0;
        } else if (is_alnum(c) || c == '-' || c == '_') {
            if (label == 0 && c == '-')
                return false;
            if (++label > 63)
                return false;
        } else {
            return false;
        }
        prev = c;
    }
    return label != 0 && prev != '-';
}

[[nodiscard]] char lower(char c) noexcept {
    return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
}

/// A port in 1..65535: 1 to 5 digits, no sign, no leading zero.
[[nodiscard]] std::optional<std::uint16_t> parse_port(std::string_view t) noexcept {
    if (t.empty() || t.size() > 5 || t.front() == '0')
        return std::nullopt;
    unsigned v = 0;
    for (const char c : t) {
        if (!is_digit(c))
            return std::nullopt;
        v = v * 10 + static_cast<unsigned>(c - '0');
    }
    if (v == 0 || v > 65535)
        return std::nullopt;
    return static_cast<std::uint16_t>(v);
}

struct Parsed {
    std::string address; ///< lower case `host:port` or `[v6]:port`
    std::uint16_t port = 0;
};

[[nodiscard]] std::optional<Parsed> parse_address(std::string_view hp) {
    if (hp.empty() || hp.size() > 300)
        return std::nullopt;
    for (const char c : hp) {
        const auto u = static_cast<unsigned char>(c);
        if (u <= 0x20 || u >= 0x7f)
            return std::nullopt;
    }
    std::string host;
    std::string_view port_text;
    if (hp.front() == '[') {
        const auto close = hp.find(']');
        if (close == std::string_view::npos || close == 1 || close + 1 >= hp.size() ||
            hp[close + 1] != ':')
            return std::nullopt;
        host.assign(hp.substr(1, close - 1));
        for (char& c : host)
            c = lower(c);
        // The text is checked, not normalised: no zone id, no brackets inside, but `::1` and
        // `0:0:0:0:0:0:0:1` both pass. `address()` is the lower-cased input.
        if (!egress::parse_ipv6(host))
            return std::nullopt;
        port_text = hp.substr(close + 2);
    } else {
        const auto colon = hp.rfind(':');
        if (colon == std::string_view::npos)
            return std::nullopt;
        host.assign(hp.substr(0, colon));
        for (char& c : host)
            c = lower(c);
        port_text = hp.substr(colon + 1);
        // A second colon is an IPv6 address without brackets, and an '@' or '/' is userinfo or a
        // path: neither is a name (dns_name_ok refuses both), and the IPv4 parser refuses them too.
        if (!egress::parse_ipv4(host)) {
            if (!dns_name_ok(host))
                return std::nullopt;
            // A spelling the operating system's resolver reads as a number by itself
            // (`0x7f.0x1`, `0xa9fea9fe`, `127.0.0.0x1`) is an address in disguise, not a name.
            if (yuzu::server::detail::resolver_reads_as_numeric_host(host))
                return std::nullopt;
        }
    }
    const auto port = parse_port(port_text);
    if (!port)
        return std::nullopt;
    Parsed out;
    out.port = *port;
    out.address = host.find(':') != std::string::npos ? "[" + host + "]" : host;
    out.address += ':' + std::to_string(*port);
    return out;
}

/// Base64 of `in`, written into a wiping buffer after the 6 bytes of `Basic `.
[[nodiscard]] SecureBuffer basic_header(std::string_view in) {
    static constexpr std::string_view kAlphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    static constexpr std::string_view kScheme = "Basic ";
    SecureBuffer out(kScheme.size() + (in.size() + 2) / 3 * 4);
    std::memcpy(out.data(), kScheme.data(), kScheme.size());
    std::uint8_t* at = out.data() + kScheme.size();
    for (std::size_t i = 0; i < in.size(); i += 3) {
        const std::size_t left = in.size() - i;
        const unsigned b0 = static_cast<unsigned char>(in[i]);
        const unsigned b1 = left > 1 ? static_cast<unsigned char>(in[i + 1]) : 0U;
        const unsigned b2 = left > 2 ? static_cast<unsigned char>(in[i + 2]) : 0U;
        const unsigned v = (b0 << 16) | (b1 << 8) | b2;
        *at++ = static_cast<std::uint8_t>(kAlphabet[(v >> 18) & 63]);
        *at++ = static_cast<std::uint8_t>(kAlphabet[(v >> 12) & 63]);
        *at++ = static_cast<std::uint8_t>(left > 1 ? kAlphabet[(v >> 6) & 63] : '=');
        *at++ = static_cast<std::uint8_t>(left > 2 ? kAlphabet[v & 63] : '=');
    }
    return out;
}

} // namespace

std::expected<std::shared_ptr<const OutboundProxy>, std::string>
OutboundProxy::make(std::string_view host_port, std::string& credential) {
    const WipeOnExit wipe(credential);
    // The credential is read below through `cred`, a view of the caller's string: nothing copies
    // it.
    const std::string_view cred(credential.data(), credential.size());
    try {
        const auto parsed = parse_address(host_port);
        if (!parsed)
            return std::unexpected(std::string(kBadAddress));
        SecureBuffer header;
        if (!cred.empty()) {
            if (cred.size() > kMaxProxyCredentialBytes)
                return std::unexpected(std::string(kLongCredential));
            const auto colon = cred.find(':');
            if (colon == std::string_view::npos || colon == 0)
                return std::unexpected(std::string(kBadCredential));
            for (const char c : cred) {
                const auto u = static_cast<unsigned char>(c);
                if (u < 0x20 || u > 0x7e)
                    return std::unexpected(std::string(kBadCredential));
            }
            header = basic_header(cred);
            if (header.size() > kMaxProxyAuthorizationBytes)
                return std::unexpected(std::string(kLongCredential));
        }
        // The constructor is private, so std::make_shared cannot be used.
        return std::shared_ptr<const OutboundProxy>(
            new OutboundProxy(parsed->address, parsed->port, std::move(header)));
    } catch (...) {
        return std::unexpected(std::string(kBadAddress));
    }
}

SecureBuffer OutboundProxy::authorization() const {
    return authorization_.empty() ? SecureBuffer() : SecureBuffer(authorization_.span());
}

bool proxy_sign_in_allowed(std::string_view address) noexcept {
    if (address.find(':') == std::string_view::npos) {
        const auto v4 = egress::parse_ipv4(address);
        return v4 && egress::classify_ipv4(*v4) == egress::AddressClass::Private;
    }
    const auto v6 = egress::parse_ipv6(address);
    if (!v6)
        return false;
    const auto& a = *v6;
    // fc00::/7, except the cloud metadata addresses the classifier refuses
    if ((a[0] & 0xfe) == 0xfc)
        return egress::classify_ipv6(a) == egress::AddressClass::UniqueLocal;
    // ::ffff:a.b.c.d: the connect lands on the IPv4 address
    bool mapped = a[10] == 0xff && a[11] == 0xff;
    for (std::size_t i = 0; i < 10 && mapped; ++i)
        mapped = a[i] == 0;
    return mapped && egress::classify_ipv4(egress::Ipv4{a[12], a[13], a[14], a[15]}) ==
                         egress::AddressClass::Private;
}

} // namespace yuzu::server::outbound
