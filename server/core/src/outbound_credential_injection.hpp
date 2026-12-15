#pragma once

/// @file outbound_credential_injection.hpp
/// Attaching the connection's credential to one prepared request (PR 1.1c-2). The renderer
/// (outbound_render.hpp) holds no secret and only records the scheme and the auth header name
/// (AuthInjection); this is the one place that puts a credential into a request, as exactly one
/// more header, at send time. Header only.
///
/// The header is `Authorization` for `Basic` and `BearerStatic`, and `auth.header_name` for
/// `ApiKeyHeader` (which must pass the request header name rule of a definition,
/// is_request_header_name, and not be reserved, header_reserved). `None` adds nothing and
/// succeeds. A header of that name already on the request, in any letter case, is refused: this
/// never edits or replaces a header.
///
///   Basic:         value `Basic ` + base64(user `:` secret), RFC 7617. `user` may be empty and
///                  may hold any byte except `:`; `secret` must not be empty.
///   BearerStatic:  value `Bearer ` + secret.
///   ApiKeyHeader:  value = secret.
/// For the last two the secret must be non-empty and every byte in 0x21 to 0x7E.
///
/// All or nothing: on a fault the request is unchanged. No fault carries a credential byte: the
/// fault is a one-byte code. The credential is read from caller-owned spans and is never stored
/// here. The temporaries this function builds from it (the `user:secret` text, and the header
/// value until it is moved into the request) are zeroed with yuzu::secure_zero when the function
/// ends, including when it ends by an exception. After success the request holds the secret by
/// value in its new header: the caller wipes that header after the send returns (1.7), and copies
/// that httplib makes of it are not reachable from here.
///
/// This function changes its argument in place (docs/cpp-conventions.md forbids output parameters
/// in new code). The reason: the request is built by the caller, and the credential must be added
/// without making a second copy of a request that then holds a secret; the all-or-nothing rule
/// above is what keeps the in-place change safe.
///
/// The cleartext rule (no credential on an `http` URL) is not checked here; it belongs to whoever
/// chooses the connection's scheme.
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
    BadHeaderName,      ///< the ApiKeyHeader name is not a request header name, or is reserved
    BadCredentialBytes, ///< an empty secret, or a byte outside what the scheme allows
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

/// Zeroes the string it holds when it goes out of scope, by every route.
class ZeroOnExit {
  public:
    explicit ZeroOnExit(std::string& s) noexcept;
    ~ZeroOnExit();
    ZeroOnExit(const ZeroOnExit&) = delete;
    ZeroOnExit& operator=(const ZeroOnExit&) = delete;
    ZeroOnExit(ZeroOnExit&&) = delete;
    ZeroOnExit& operator=(ZeroOnExit&&) = delete;

  private:
    std::string& s_;
};

/// Appends the RFC 4648 section 4 base64 text of `bytes` (with `=` padding) to `out`.
void append_base64(std::string& out, std::string_view bytes);

} // namespace detail

/// Adds the credential header to `request` as the file comment says. `auth` is what render()
/// returned in RenderedRequest::auth (carried by PreparedSend). All or nothing.
[[nodiscard]] std::expected<void, InjectFault>
inject_credential(PreparedRequest& request, const AuthInjection& auth,
                  const CredentialView& credential);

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
};
static_assert(rows_complete<AuthScheme>(kRowsAuthScheme));

} // namespace yuzu::server::outbound
