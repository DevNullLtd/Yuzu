#pragma once

/// @file outbound_credential_injection.hpp
/// Attaching the connection's credential to one prepared request (PR 1.1c-2). The renderer
/// (outbound_render.hpp) holds no secret and only records the scheme and the auth header name
/// (AuthInjection); this is the one place in the engine that puts a credential into a request, as
/// exactly one more header, at send time. Header only.
///
/// The header is `Authorization` for `Basic`, `BearerStatic` and `OAuth2ClientCredentials`, and
/// `auth.header_name` for `ApiKeyHeader` (which must pass connection_header_allowed: a request
/// header name that is not reserved, or X-Api-Key). `None` adds nothing and succeeds. A header of
/// that name already on the request, in any letter case, is refused: this never edits or replaces a
/// header.
///
///   Basic:         value `Basic ` + base64(user `:` secret), RFC 7617. `user` may be empty and
///                  may hold any byte except `:`; `secret` must not be empty.
///   BearerStatic:  value `Bearer ` + secret.
///   OAuth2ClientCredentials: value `Bearer ` + the access token, which the caller passes as
///                  `secret` (the client id and client secret never come here).
///   ApiKeyHeader:  value = secret.
/// For the last three the secret must be non-empty and every byte in 0x21 to 0x7E. A header value
/// over kMaxHeaderValueBytes is refused as BadCredentialBytes. Each scheme works out the final
/// length of the value from the sizes of the spans (`detail::value_fits`) and refuses an oversized
/// one before anything is allocated or copied (a size that would overflow is oversized); the
/// length is never checked after the value has been built.
///
/// All or nothing: on a fault the request is unchanged. No fault carries a credential byte: the
/// fault is a one-byte code. The credential is read from caller-owned spans. This function builds
/// two strings from it: the `user:secret` text (Basic only) and the header value. Each is reserved
/// to its final size before it is filled, and each fill copies the span's bytes with
/// `std::string::append(const char*, size_t)`, never the iterator-pair overloads, which build a
/// third, hidden string of the bytes. So no fill reallocates and no hidden copy is made, and no
/// heap block this function frees holds credential bytes (tests/unit/server/
/// test_outbound_injection_freed.cpp scans every block freed during a call, with a credential
/// longer than the small-string buffer, for libstdc++ on Linux). The `user:secret` text is zeroed
/// with yuzu::secure_zero when it goes out of scope. The header value is zeroed the same way when
/// the function ends by a fault or an exception, because nothing has been moved from it then. On
/// success it is moved into the request's new header, and the guard then zeroes only what the
/// moved-from string still holds. When the final value is short enough for the string's
/// small-string buffer (15 characters in libstdc++), the move copies the bytes and leaves them in
/// the moved-from string's inline buffer (libstdc++ resets only its length and first character),
/// and secure_zero, which wipes the string's current length, wipes nothing. That is a known limit
/// of this function, alongside the copies httplib makes. A longer value moves by taking over its
/// heap block: the block is then owned by the header, so no copy of it remains in the moved-from
/// string. After success the request holds the secret by value in its new header: the caller is to
/// wipe that header after the send returns, and copies that httplib makes of it are not reachable
/// from here.
///
/// This function changes its argument in place (docs/cpp-conventions.md forbids output parameters
/// in new code). The reason: it adds one header to a request the caller owns, without copying a
/// request that then holds a secret; the all-or-nothing rule above is what keeps the in-place
/// change safe.
///
/// This function does not look at the request's URL: a credential is attached to an `http`
/// request as readily as to an `https` one.
///
/// Pure apart from the include of the transport's request type: no httplib, no store, no secret
/// type, no logging. The base64 encoder is private to this file (namespace detail).

#include <yuzu/secure_zero.hpp>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <string_view>
#include <utility>

#include "outbound_registry.hpp"
#include "outbound_render.hpp"
#include "outbound_request_definition.hpp"
#include "outbound_transport.hpp"

namespace yuzu::server::outbound {

/// Why a credential was not attached. `kCount` is the number of codes, not a code. A one-byte
/// code: it cannot carry any part of a credential.
enum class InjectFault : std::uint8_t {
    BasicUserColon,     ///< a Basic user name holds `:` (RFC 7617)
    HeaderPresent,      ///< the request already has a header of that name
    BadHeaderName,      ///< the ApiKeyHeader name fails connection_header_allowed
    BadCredentialBytes, ///< empty secret, a byte the scheme does not allow, or too long a value
    Unimplemented,      ///< a scheme with no case (the sweep tests catch this)
    kCount,
};

/// The credential, borrowed for one call: the user name (Basic only) and the secret. Spans, so
/// this header needs no secret type.
struct CredentialView {
    std::span<const std::uint8_t> user;
    std::span<const std::uint8_t> secret;
};

namespace detail {

/// The longest `user:secret` text a Basic value can carry: the value is `Basic ` (6 bytes) and
/// four base64 characters for each started group of three bytes, within kMaxHeaderValueBytes.
inline constexpr std::size_t kMaxBasicJoinedBytes = (kMaxHeaderValueBytes - 6) / 4 * 3;
/// The bytes `Bearer ` adds before a token.
inline constexpr std::size_t kBearerPrefixBytes = 7;

/// Whether the header value of `scheme` for a user of `user_bytes` and a secret of `secret_bytes`
/// is at most kMaxHeaderValueBytes. It works from the two sizes alone and compares each against a
/// limit that has the other size taken off, so no sum is formed and no size can overflow: a size
/// that is not the length of any real span is simply too big. Only Basic uses the user. False for
/// a scheme that has no value.
[[nodiscard]] constexpr bool value_fits(AuthScheme scheme, std::size_t user_bytes,
                                        std::size_t secret_bytes) noexcept {
    switch (scheme) {
    case AuthScheme::Basic:
        // `user:secret` is user_bytes + 1 + secret_bytes bytes long.
        return user_bytes < kMaxBasicJoinedBytes &&
               secret_bytes <= kMaxBasicJoinedBytes - 1 - user_bytes;
    case AuthScheme::BearerStatic:
    case AuthScheme::OAuth2ClientCredentials:
        return secret_bytes <= kMaxHeaderValueBytes - kBearerPrefixBytes;
    case AuthScheme::ApiKeyHeader:
        return secret_bytes <= kMaxHeaderValueBytes;
    case AuthScheme::None:
    case AuthScheme::kCount:
        break;
    }
    return false;
}

/// Zeroes the bytes the string holds (its current length) when the guard goes out of scope, by
/// every route. A string that has been moved from has length 0, so the guard reaches none of its
/// bytes: a heap block it gave up is no longer its own, and an inline (small-string) buffer it
/// kept still holds them.
class ZeroOnExit {
public:
    explicit ZeroOnExit(std::string& s) noexcept : s_(s) {}
    ~ZeroOnExit() { ::yuzu::secure_zero(s_); }
    ZeroOnExit(const ZeroOnExit&) = delete;
    ZeroOnExit& operator=(const ZeroOnExit&) = delete;
    ZeroOnExit(ZeroOnExit&&) = delete;
    ZeroOnExit& operator=(ZeroOnExit&&) = delete;

private:
    std::string& s_;
};

/// Appends the RFC 4648 section 4 base64 text of `bytes` (with `=` padding) to `out`.
inline void append_base64(std::string& out, std::string_view bytes) {
    constexpr std::string_view kAlphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const auto at = [&](std::size_t i) {
        return std::uint32_t{static_cast<unsigned char>(bytes[i])};
    };
    std::size_t i = 0;
    for (; i + 3 <= bytes.size(); i += 3) {
        const std::uint32_t n = (at(i) << 16) | (at(i + 1) << 8) | at(i + 2);
        out.push_back(kAlphabet[(n >> 18) & 0x3F]);
        out.push_back(kAlphabet[(n >> 12) & 0x3F]);
        out.push_back(kAlphabet[(n >> 6) & 0x3F]);
        out.push_back(kAlphabet[n & 0x3F]);
    }
    const std::size_t rest = bytes.size() - i;
    if (rest == 0)
        return;
    std::uint32_t n = at(i) << 16;
    if (rest == 2)
        n |= at(i + 1) << 8;
    out.push_back(kAlphabet[(n >> 18) & 0x3F]);
    out.push_back(kAlphabet[(n >> 12) & 0x3F]);
    out.push_back(rest == 2 ? kAlphabet[(n >> 6) & 0x3F] : '=');
    out.push_back('=');
}

/// Appends `bytes` to `out` as pointer and size (`std::string::append(const char*, size_t)`).
/// Never the iterator-pair overloads: for a span of `uint8_t` those build a hidden temporary
/// string of the bytes and free it unzeroed. A `char` pointer may alias any object, so reading the
/// bytes through it is allowed. `out` is reserved by the caller, so this never reallocates.
inline void append_bytes(std::string& out, std::span<const std::uint8_t> bytes) {
    if (!bytes.empty())
        out.append(reinterpret_cast<const char*>(bytes.data()), bytes.size());
}

[[nodiscard]] inline bool has_header(const Headers& headers, std::string_view name) noexcept {
    for (const auto& h : headers) {
        if (ascii_iequals(h.first, name))
            return true;
    }
    return false;
}

/// The value of the credential header for `scheme`, or the fault. `value` holds credential bytes.
/// The caller's guard zeroes it on a fault or an exception; after the caller moves it into the
/// request, the guard zeroes only what the moved-from string still holds (see the file comment).
[[nodiscard]] inline std::expected<void, InjectFault>
build_value(AuthScheme scheme, const CredentialView& credential, std::string& value) {
    switch (scheme) {
    case AuthScheme::Basic: {
        for (const auto b : credential.user) {
            if (b == static_cast<std::uint8_t>(':'))
                return std::unexpected(InjectFault::BasicUserColon);
        }
        if (credential.secret.empty())
            return std::unexpected(InjectFault::BadCredentialBytes);
        if (!value_fits(scheme, credential.user.size(), credential.secret.size()))
            return std::unexpected(InjectFault::BadCredentialBytes);
        std::string joined;
        const ZeroOnExit wipe_joined{joined};
        joined.reserve(credential.user.size() + 1 + credential.secret.size());
        append_bytes(joined, credential.user);
        joined.push_back(':');
        append_bytes(joined, credential.secret);
        value.reserve(6 + (joined.size() + 2) / 3 * 4);
        value = "Basic ";
        append_base64(value, joined);
        return {};
    }
    case AuthScheme::BearerStatic:
    case AuthScheme::OAuth2ClientCredentials:
        if (!value_fits(scheme, 0, credential.secret.size()) ||
            !visible_ascii_secret(credential.secret))
            return std::unexpected(InjectFault::BadCredentialBytes);
        value.reserve(kBearerPrefixBytes + credential.secret.size());
        value = "Bearer ";
        append_bytes(value, credential.secret);
        return {};
    case AuthScheme::ApiKeyHeader:
        if (!value_fits(scheme, 0, credential.secret.size()) ||
            !visible_ascii_secret(credential.secret))
            return std::unexpected(InjectFault::BadCredentialBytes);
        value.reserve(credential.secret.size());
        append_bytes(value, credential.secret);
        return {};
    case AuthScheme::None:
    case AuthScheme::kCount:
        break;
    }
    return std::unexpected(InjectFault::Unimplemented);
}

} // namespace detail

/// Adds the credential header to `request` as the file comment says. `auth` is what render()
/// returned in RenderedRequest::auth (carried by PreparedSend). All or nothing.
[[nodiscard]] inline std::expected<void, InjectFault>
inject_credential(PreparedRequest& request, const AuthInjection& auth,
                  const CredentialView& credential) {
    std::string_view name;
    switch (auth.scheme) {
    case AuthScheme::None:
        return {};
    case AuthScheme::Basic:
    case AuthScheme::BearerStatic:
    case AuthScheme::OAuth2ClientCredentials:
        name = "Authorization";
        break;
    case AuthScheme::ApiKeyHeader:
        if (!connection_header_allowed(auth.header_name))
            return std::unexpected(InjectFault::BadHeaderName);
        name = auth.header_name;
        break;
    case AuthScheme::kCount:
        break;
    }
    if (name.empty())
        return std::unexpected(InjectFault::Unimplemented);
    if (detail::has_header(request.headers, name))
        return std::unexpected(InjectFault::HeaderPresent);

    // The guard zeroes `value` in full on a fault or an exception. After the move below it zeroes
    // only what the moved-from string holds: a short value (small-string buffer) stays there.
    std::string value;
    const detail::ZeroOnExit wipe_value{value};
    if (auto built = detail::build_value(auth.scheme, credential, value); !built.has_value())
        return built;
    request.headers.emplace_back(std::string{name}, std::move(value));
    return {};
}

// --- contract rows ---------------------------------------------------------------------------
// One table per enum that inject_credential dispatches on. rows_complete proves each enumerator
// has a row at compile time; the two tests named in each row exercise every enumerator through
// inject_credential; the seam lexical gate checks each title is a real test case.

inline constexpr ContractRow kRowsAuthScheme[] = {
    {static_cast<std::uint8_t>(AuthScheme::None), "T-SWEEP auth scheme: every scheme injects",
     "T-AUTH auth scheme: refusals per scheme"},
    {static_cast<std::uint8_t>(AuthScheme::Basic), "T-SWEEP auth scheme: every scheme injects",
     "T-AUTH auth scheme: refusals per scheme"},
    {static_cast<std::uint8_t>(AuthScheme::BearerStatic),
     "T-SWEEP auth scheme: every scheme injects", "T-AUTH auth scheme: refusals per scheme"},
    {static_cast<std::uint8_t>(AuthScheme::ApiKeyHeader),
     "T-SWEEP auth scheme: every scheme injects", "T-AUTH auth scheme: refusals per scheme"},
    {static_cast<std::uint8_t>(AuthScheme::OAuth2ClientCredentials),
     "T-SWEEP auth scheme: every scheme injects", "T-AUTH auth scheme: refusals per scheme"},
};
static_assert(rows_complete<AuthScheme>(kRowsAuthScheme));

} // namespace yuzu::server::outbound
