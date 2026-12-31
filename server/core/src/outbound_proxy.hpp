#pragma once

/// @file outbound_proxy.hpp
/// A forward proxy setting: the address of one proxy and an optional sign-in, checked once and then
/// immutable (`std::shared_ptr<const OutboundProxy>`).
///
/// NOT USED YET. Nothing in the server uses this unit: no option sets a proxy, no setting names
/// one, and no request goes through one. Every outbound request goes direct. The error texts name
/// `--outbound-proxy` and `--outbound-proxy-credential-file`, the names the options will have.
///
/// THE CREDENTIAL. `make` takes the credential by reference and wipes it before it returns, on
/// every path. The object keeps only the finished `Basic <base64>` header value, in a wiping
/// buffer, and hands out a fresh copy per attempt (`authorization`). Nothing here logs, and no
/// error text holds a byte of it. The proxy would see the header in clear, so a caller must offer
/// a sign-in only to an address `proxy_sign_in_allowed` accepts, and must apply it to every address
/// the proxy's name resolves to.
///
/// ADDRESS. `address()` is `host:port` (`[v6]:port`), lower case, free of any credential and safe
/// to log. `make` checks the shape only. It does not judge the address: a loopback or link-local
/// proxy is a shape that parses, so a caller must judge each resolved address before connecting.
///
/// Pure of I/O except OpenSSL's cleanse.

#include "outbound_tunnel.hpp"
#include "secure_buffer.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

namespace yuzu::server::outbound {

/// Most bytes of `user:password`: the `Basic <base64>` value must fit kMaxProxyAuthorizationBytes
/// ("Basic " is 6 bytes, and every 3 credential bytes make 4 Base64 bytes).
inline constexpr std::size_t kMaxProxyCredentialBytes = (kMaxProxyAuthorizationBytes - 6) / 4 * 3;
static_assert(kMaxProxyCredentialBytes == 762);
static_assert(6 + (kMaxProxyCredentialBytes + 2) / 3 * 4 <= kMaxProxyAuthorizationBytes);
static_assert(6 + (kMaxProxyCredentialBytes + 1 + 2) / 3 * 4 > kMaxProxyAuthorizationBytes);

class OutboundProxy {
public:
    /// `host_port`: a DNS name, an IPv4 literal or a `[v6]` literal, then `:` and a port
    /// in 1..65535; both parts are required. No scheme, path, userinfo, space or control byte, no
    /// leading zero in the port, and no numeric spelling the resolver would read as an address of
    /// its own
    /// (`0x7f.1`, `2130706433`).
    /// `credential`: empty (no sign-in) or `user:password`, the user non-empty and without a colon
    /// (the first colon ends it), every byte 0x20..0x7e, at most kMaxProxyCredentialBytes. The
    /// password may be empty. `credential` is wiped (OPENSSL_cleanse, then cleared) before this
    /// returns, whatever the answer. The error is fixed text that names the option and holds no
    /// byte of either argument.
    [[nodiscard]] static std::expected<std::shared_ptr<const OutboundProxy>, std::string>
    make(std::string_view host_port, std::string& credential);

    OutboundProxy(const OutboundProxy&) = delete;
    OutboundProxy& operator=(const OutboundProxy&) = delete;

    /// `host:port` or `[v6]:port`, lower case. Safe to log.
    [[nodiscard]] const std::string& address() const noexcept { return address_; }
    [[nodiscard]] std::uint16_t port() const noexcept { return port_; }
    [[nodiscard]] bool signs_in() const noexcept { return !authorization_.empty(); }

    /// `Basic <base64>` for ONE attempt (a copy the caller hands to the tunnel, which wipes it);
    /// empty when `!signs_in()`.
    [[nodiscard]] SecureBuffer authorization() const;

private:
    OutboundProxy(std::string address, std::uint16_t port, SecureBuffer authorization) noexcept
        : address_(std::move(address)), port_(port), authorization_(std::move(authorization)) {}

    std::string address_;
    std::uint16_t port_;
    SecureBuffer authorization_;
};

/// May the credential go to `address` in clear? True only for an IPv4 address in RFC 1918 (10/8,
/// 172.16/12, 192.168/16), an IPv4-mapped one of those, or an IPv6 address in fc00::/7. `address`
/// is one IP literal as a resolver answer or a literal host spells it (no brackets, no zone, no
/// port). A name, an unparsable text, and every other address, translated forms included
/// (`64:ff9b::a00:1`, `2002:a00:1::`), is false.
[[nodiscard]] bool proxy_sign_in_allowed(std::string_view address) noexcept;

} // namespace yuzu::server::outbound
