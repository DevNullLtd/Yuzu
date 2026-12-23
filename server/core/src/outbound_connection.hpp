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

/// One request definition, by the name of its pack and its id.
struct DefinitionRef {
    std::string pack;
    std::string id;
    auto operator<=>(const DefinitionRef&) const = default;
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
    BadCredential,
    CredentialRequired,
    CredentialNotWanted,
    UnknownDefinition,
    DuplicateDefinition,
    TooManyDefinitions,
    AuthHeaderClash, ///< the key header is also a header of an allowed definition
    BadQuotaGroup,   ///< not empty and not `[a-z][a-z0-9_]{0,63}`
    SlugTaken,
    SlugImmutable,
    TooManyConnections,
    NotFound,
    Changed, ///< an update committed since the caller read the row (its revision moved); pause and
             ///< resume also change the row but do not move the revision
    StoreUnavailable,
    DbError,
    CredentialUnavailable, ///< the sealed credential could not be opened (decrypt failure)
    CredentialMismatch,    ///< opened, but sealed for another destination than the row names
    CredentialMissing,     ///< a scheme other than none, and no sealed credential in the row
    kCount,
};

/// Stable snake_case name of an error, for logs. "unknown" for kCount and beyond.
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
    case E::kCount:
        break;
    }
    return "unknown";
}

/// The first fault of `spec`, or nullopt. Every allowed definition must be in `catalogue`. Does
/// not look anything up in DNS.
[[nodiscard]] std::optional<ConnectionError>
validate_connection(const ConnectionSpec& spec, const DefinitionCatalogue& catalogue);

/// The fault of `credential` for `scheme`, or nullopt. `None` takes no credential and every other
/// scheme needs one. A credential whose header value would be over kMaxHeaderValueBytes is refused.
[[nodiscard]] std::optional<ConnectionError>
validate_credential(AuthScheme scheme, const std::optional<CredentialInput>& credential);

} // namespace yuzu::server::outbound
