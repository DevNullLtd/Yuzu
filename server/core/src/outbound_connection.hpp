#pragma once

/// @file outbound_connection.hpp
/// An outbound connection (PR 1.3): the one destination, the authentication scheme and the request
/// definitions an administrator allows for it, and the rules that decide whether a write of it is
/// accepted. Pure: no I/O, no DNS, no store, no codec and no transport type. A connection holds no
/// secret: a credential is a call-time argument (CredentialInput) that the store seals
/// (outbound_connection_store.hpp).
///
/// Every connection is `https`, and its destination must be a public address
/// (DestinationPolicy::public_only, outbound_destination_guard.hpp). A literal host is judged here,
/// when the connection is written; a name is not looked up, so a sender must judge every resolved
/// answer. The pause flag and the allowed list are stored data: nothing here enforces them at send
/// time (the sender repeats them, outbound_sender.hpp).

#include <compare>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "outbound_destination_guard.hpp"
#include "outbound_registry.hpp"
#include "outbound_tls.hpp"

namespace yuzu::server::outbound {

class DefinitionCatalogue;

// Connection bounds. They are limits of what an administrator may store, not of what a definition
// may hold, so they are not registry bounds.

/// Longest path prefix, in bytes.
inline constexpr std::size_t kMaxPathPrefixBytes = 1024;
/// Longest host, in bytes.
inline constexpr std::size_t kMaxHostBytes = 253;
/// Most definitions one connection may allow.
inline constexpr std::size_t kMaxAllowedDefinitions = 256;
/// Most connections the store holds.
inline constexpr std::size_t kMaxConnections = 1000;
/// Longest Basic user name, in bytes.
inline constexpr std::size_t kMaxCredentialUserBytes = 256;
/// Longest secret, in bytes. The header value the secret becomes is also held to
/// kMaxHeaderValueBytes (validate_credential), which is tighter for Basic and BearerStatic.
inline constexpr std::size_t kMaxCredentialSecretBytes = 4096;
/// Longest token endpoint path, in bytes (the same bound as the path prefix).
inline constexpr std::size_t kMaxTokenPathBytes = kMaxPathPrefixBytes;
/// Longest OAuth scope, in bytes.
inline constexpr std::size_t kMaxOAuthScopeBytes = 256;
/// Most extra form fields a token request may carry.
inline constexpr std::size_t kMaxOAuthExtraFields = 8;
/// Longest extra form field name, in bytes.
inline constexpr std::size_t kMaxOAuthFieldNameBytes = 64;
/// Longest extra form field value, in bytes.
inline constexpr std::size_t kMaxOAuthFieldValueBytes = 256;
/// Fewest bytes of a client secret that the token path, the scope and an extra field value are
/// compared against (a shorter secret would match by chance inside an ordinary value).
inline constexpr std::size_t kOAuthSecretEchoMinBytes = 8;

/// One request definition, by the name of its pack and its id.
struct DefinitionRef {
    std::string pack;
    std::string id;
    auto operator<=>(const DefinitionRef&) const = default;
};

/// One constant form field of a token request. Stored and returned in the clear: never a secret.
struct OAuthField {
    std::string name;
    std::string value;
    bool operator==(const OAuthField&) const = default;
};

/// How the client id and secret reach the token endpoint: `basic` is an Authorization header,
/// `form` is two form fields of the request body.
enum class OAuthClientAuth : std::uint8_t { Basic, Form };

/// Stable name of a client authentication style: "basic" or "form"; "unknown" outside the enum.
[[nodiscard]] constexpr std::string_view name(OAuthClientAuth v) noexcept {
    switch (v) {
    case OAuthClientAuth::Basic:
        return "basic";
    case OAuthClientAuth::Form:
        return "form";
    }
    return "unknown";
}

/// The style named `text`, or nullopt.
[[nodiscard]] constexpr std::optional<OAuthClientAuth>
oauth_client_auth_from_name(std::string_view text) noexcept {
    for (const auto v : {OAuthClientAuth::Basic, OAuthClientAuth::Form}) {
        if (name(v) == text)
            return v;
    }
    return std::nullopt;
}

/// The token endpoint of an `oauth2_client_credentials` connection. Every member is at its default
/// (an empty OAuthSettings) for any other scheme. The endpoint is always `https`: there is no
/// scheme field.
struct OAuthSettings {
    std::string token_host; ///< lower-case DNS name or IP literal, no brackets (as `host`)
    std::uint16_t token_port = 443;
    std::string token_path; ///< canonical path of the endpoint, no query
    OAuthClientAuth client_auth = OAuthClientAuth::Basic;
    std::string scope;             ///< "" or space-separated scope tokens
    std::vector<OAuthField> extra; ///< constant form fields, in sending order
    bool operator==(const OAuthSettings&) const = default;
};

/// What an administrator states. Holds no secret.
struct ConnectionSpec {
    std::string slug; ///< `[a-z][a-z0-9_]{0,63}` (is_identifier); cannot be changed
    std::string host; ///< lower-case DNS name or IP literal, no brackets
    std::uint16_t port = 443;
    std::string path_prefix; ///< "" or a canonical path such as "/a/b"
    AuthScheme auth = AuthScheme::None;
    std::string api_key_header; ///< ApiKeyHeader only, otherwise empty
    std::vector<DefinitionRef> allowed;
    /// "" (this connection alone) or `[a-z][a-z0-9_]{0,63}`: connections with the same text share
    /// one quota group (outbound_quota_groups.hpp). Data an administrator states, never derived.
    std::string quota_group;
    OAuthSettings oauth; ///< oauth2_client_credentials only, otherwise empty
    /// The TLS trust settings; empty: the operating system's trust store, any key, TLS 1.2 and up.
    std::optional<TlsSettings> tls;
    bool operator==(const ConnectionSpec&) const = default;
};

/// A stored connection. No secret and no sealed blob.
struct Connection {
    std::int64_t id = 0;
    ConnectionSpec spec; ///< a store read returns `allowed` sorted by pack, then id
    bool paused = false;
    std::int64_t revision = 0;   ///< moves with every update; update takes the one the caller read
    std::int64_t created_at = 0; ///< seconds since the epoch, written by the database
    std::int64_t updated_at = 0;
    /// When a next credential was staged, in seconds since the epoch (database clock); empty when
    /// none is staged. The next credential itself is never part of a connection.
    std::optional<std::int64_t> next_staged_at;
    /// Moves with every stage, discard and promote, and with every update that drops a staged
    /// credential. No call moves it back, so a caller acts only on the staged credential it read; a
    /// database restored from a backup does, so numbers read before a restore are not to be used.
    /// Staging does not move `revision`.
    std::int64_t next_revision = 0;

    /// `host:port`, with an IPv6 literal in brackets.
    [[nodiscard]] std::string host_port() const;
    /// The address tier a sender must vet this connection's addresses under.
    [[nodiscard]] DestinationPolicy destination_policy() const;
    /// Is (pack, id) in the allowed list? An empty list allows nothing.
    [[nodiscard]] bool allows(std::string_view pack, std::string_view id) const;
};

/// A credential as given to one call: the user name (Basic only) and the secret. Borrowed.
struct CredentialInput {
    std::span<const std::uint8_t> user;
    std::span<const std::uint8_t> secret;
};

/// Why a connection operation was refused. `kCount` is the number of codes, not a code.
enum class ConnectionError : std::uint8_t {
    BadSlug,
    BadHost,
    DestinationRefused, ///< a literal that is not a public address, or a numeric spelling of one
    BadPort,
    BadPathPrefix,
    BadAuthHeader,
    BadOAuth, ///< oauth settings missing for oauth2_client_credentials, present for another scheme,
              ///< or not valid
    BadCredential,
    CredentialRequired,
    CredentialNotWanted,
    UnknownDefinition,
    DuplicateDefinition,
    TooManyDefinitions,
    AuthHeaderClash, ///< the key header is also a header of an allowed definition
    BadQuotaGroup,   ///< not empty and not `[a-z][a-z0-9_]{0,63}`
    BadTls,          ///< TLS settings that validate_tls refuses
    TlsRequired,     ///< a replace that says nothing about the TLS settings the connection has
    SlugTaken,
    SlugImmutable,
    TooManyConnections,
    NotFound,
    Changed, ///< an update committed since the caller read the row (its revision moved), or, for
             ///< the next credential, its `next_revision` moved; pause and resume also change the
             ///< row but do not move the revision
    StoreUnavailable,
    DbError,
    CredentialUnavailable, ///< the sealed credential could not be opened (decrypt failure)
    CredentialMismatch,    ///< opened, but sealed for another destination than the row names
    CredentialMissing,     ///< a scheme other than none, and no sealed credential in the row
    NextMissing,           ///< promote, discard or test, and no next credential is staged
    NextUnusable, ///< promote or test, and the staged credential does not open, is not sealed for
                  ///< the row's destination, or is not valid for the row: one answer for every
                  ///< cause
    CurrentUnusable, ///< stage, and the current credential is missing, does not open, or was sealed
                     ///< for another destination than the row names: one answer for the three
                     ///< causes
    TestNotSupported, ///< credential test, and the scheme has no token endpoint to ask
    TestTooSoon,      ///< credential test, and one of this connection ran within the last minute or
                      ///< is running
    TestBusy,         ///< credential test, and the server already runs as many as it allows
    BadClientKey,     ///< a write, and the key file or the certificate cannot be used on this server
    ClientKeyUnavailable,     ///< credential test, and the client key file cannot be used
    ClientCertificateExpired, ///< credential test, and our client certificate is out of date
    kCount,
};

/// The two numbers a stage, promote or discard committed: the row's `revision` and `next_revision`
/// as that call's own UPDATE left them (read with RETURNING in the same transaction). They are
/// never read by a later statement, so another call's write cannot change them.
struct CredentialNumbers {
    std::int64_t revision = 0;
    std::int64_t next_revision = 0;
    bool operator==(const CredentialNumbers&) const = default;
};

/// What a successful update did besides replacing the specification.
struct UpdateResult {
    /// A staged next credential existed and the update dropped it, because the update did not keep
    /// the stored credential.
    bool staged_dropped = false;
};

/// Stable snake_case name of an error, for logs, audit rows and the public `error.reason` of the
/// REST answers, so a name is not to be changed. "unknown" for kCount and beyond.
[[nodiscard]] constexpr std::string_view connection_error_name(ConnectionError error) noexcept {
    using E = ConnectionError;
    switch (error) {
    case E::BadSlug:
        return "bad_slug";
    case E::BadHost:
        return "bad_host";
    case E::DestinationRefused:
        return "destination_refused";
    case E::BadPort:
        return "bad_port";
    case E::BadPathPrefix:
        return "bad_path_prefix";
    case E::BadAuthHeader:
        return "bad_auth_header";
    case E::BadOAuth:
        return "bad_oauth";
    case E::BadCredential:
        return "bad_credential";
    case E::CredentialRequired:
        return "credential_required";
    case E::CredentialNotWanted:
        return "credential_not_wanted";
    case E::UnknownDefinition:
        return "unknown_definition";
    case E::DuplicateDefinition:
        return "duplicate_definition";
    case E::TooManyDefinitions:
        return "too_many_definitions";
    case E::AuthHeaderClash:
        return "auth_header_clash";
    case E::BadQuotaGroup:
        return "bad_quota_group";
    case E::BadTls:
        return "bad_tls";
    case E::TlsRequired:
        return "tls_required";
    case E::SlugTaken:
        return "slug_taken";
    case E::SlugImmutable:
        return "slug_immutable";
    case E::TooManyConnections:
        return "too_many_connections";
    case E::NotFound:
        return "not_found";
    case E::Changed:
        return "changed";
    case E::StoreUnavailable:
        return "store_unavailable";
    case E::DbError:
        return "db_error";
    case E::CredentialUnavailable:
        return "credential_unavailable";
    case E::CredentialMismatch:
        return "credential_mismatch";
    case E::CredentialMissing:
        return "credential_missing";
    case E::NextMissing:
        return "next_missing";
    case E::NextUnusable:
        return "next_unusable";
    case E::CurrentUnusable:
        return "current_unusable";
    case E::TestNotSupported:
        return "test_not_supported";
    case E::TestTooSoon:
        return "test_too_soon";
    case E::TestBusy:
        return "test_busy";
    case E::BadClientKey:
        return "bad_client_key";
    case E::ClientKeyUnavailable:
        return "client_key_unavailable";
    case E::ClientCertificateExpired:
        return "client_certificate_expired";
    case E::kCount:
        break;
    }
    return "unknown";
}

/// The first fault of `spec`, or nullopt. Every allowed definition must be in `catalogue`. The
/// token host of an oauth2_client_credentials connection is judged like the host. Does not look
/// anything up in DNS.
[[nodiscard]] std::optional<ConnectionError>
validate_connection(const ConnectionSpec& spec, const DefinitionCatalogue& catalogue);

/// validate_connection for a spec read from the store: the same rules, except that the certificates
/// of a client chain are not judged for key type and size, client use, order or signature
/// (validate_stored_tls). A stored chain that the policy of a write refuses is still a connection:
/// its requests are held when the client identity cannot be loaded, never ended. Writes use
/// validate_connection.
[[nodiscard]] std::optional<ConnectionError>
validate_stored_connection(const ConnectionSpec& spec, const DefinitionCatalogue& catalogue);

/// The fault of `credential` for `scheme`, or nullopt. `None` takes no credential and every other
/// scheme needs one. A credential whose header value would be over kMaxHeaderValueBytes is refused.
/// For oauth2_client_credentials `user` is the client id (one or more visible ASCII bytes, no
/// ':') and `secret` is the client secret (visible ASCII, 1 to kMaxCredentialSecretBytes).
[[nodiscard]] std::optional<ConnectionError>
validate_credential(AuthScheme scheme, const std::optional<CredentialInput>& credential);

/// validate_credential for the scheme of `spec`, plus the rules that need the whole spec, for
/// oauth2_client_credentials: with client authentication `basic` the client id and the secret are
/// unreserved characters only (`A-Za-z0-9-._~`, so the form-encoded and the raw reading of them
/// are the same bytes) and the Authorization header they make is within kMaxHeaderValueBytes;
/// `form` takes any visible ASCII. A token path, a scope or an extra field value that holds the
/// client secret (of at least kOAuthSecretEchoMinBytes bytes) is BadOAuth, checked only when
/// `credential` is present. The client id is not compared. Any other scheme: the same answer as
/// above.
[[nodiscard]] std::optional<ConnectionError>
validate_credential(const ConnectionSpec& spec, const std::optional<CredentialInput>& credential);

/// The TLS settings for the token endpoint of `spec`. The connection's own settings, client
/// certificate included, when the token host and port are the connection's; otherwise only its
/// version floor (nullopt when that is the default), because the CA bundle, the pins and the
/// client certificate describe the connection's host and no other.
[[nodiscard]] std::optional<TlsSettings> token_endpoint_tls(const ConnectionSpec& spec);

/// The extra form fields as one canonical fragment, `a=b&c=d`, every name and value
/// percent-encoded (space is `%20`), in order; "" for none. This is how the store holds them.
[[nodiscard]] std::string oauth_extra_encode(const std::vector<OAuthField>& extra);

/// The fields of a fragment oauth_extra_encode made, or nullopt when it is anything else (a
/// malformed escape, a pair with no `=`, an empty name).
[[nodiscard]] std::optional<std::vector<OAuthField>> oauth_extra_decode(std::string_view fragment);

/// A string that is equal for two snapshots of a connection exactly when these are equal: id,
/// revision, host, port, path prefix, token host, token port, token path and scheme name (the
/// destination fields the sealed credential is bound to, plus the row's id and revision), and the
/// TLS settings (the CA bundle, the pins, the version floor, the client certificate and the key
/// name). Each is
/// written as its length, a colon and its bytes, so no two different sets of fields give the same
/// string. Holds no secret.
[[nodiscard]] std::string oauth_fingerprint(const Connection& connection);

} // namespace yuzu::server::outbound
