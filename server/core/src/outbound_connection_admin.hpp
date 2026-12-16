#pragma once

/// @file outbound_connection_admin.hpp
/// What the administration of outbound connections (PR 1.4) shares between its transports
/// (outbound_connection_routes.hpp for REST, mcp_tools_outbound.cpp for MCP): reading a request
/// body, judging the destination when a connection is written, the JSON views, the refusal of each
/// store error and the audit detail. It holds no store and logs nothing; this header includes no
/// store header, so an MCP tool may include it.
///
/// Credential bytes: a body's user name and secret are copied into wiping buffers and the strings
/// of the parsed `credential` object are zeroed. The request body the HTTP library holds, and any
/// copy the JSON parser made while reading it, are not wiped.

#include <nlohmann/json.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

#include "outbound_connection.hpp"
#include "secure_buffer.hpp"

namespace yuzu::server::outbound {

/// Largest create or replace body, in bytes. body_cap_policy.hpp carries the same figure.
inline constexpr std::size_t kConnectionBodyMaxBytes = 96u * 1024;
/// The audit target type of every connection row.
inline constexpr std::string_view kConnectionTargetType = "OutboundConnection";
/// Longest wait for the name lookup of a new or changed host.
inline constexpr std::chrono::milliseconds kHostLookupTimeout{3000};
/// Lookups an admin write may have outstanding at once (a pool of its own).
inline constexpr int kHostLookupPoolSize = 4;

enum class BodyMode : std::uint8_t { Create, Replace };

/// A credential as read from a body, held in wiping buffers.
struct BodyCredential {
    SecureBuffer user;
    SecureBuffer secret;
    /// Borrows from this object.
    [[nodiscard]] CredentialInput input() const noexcept { return {user.span(), secret.span()}; }
};

/// A create or replace body.
struct ConnectionRequest {
    ConnectionSpec spec;
    std::int64_t revision = 0; ///< Replace only: the revision the caller read
    std::optional<BodyCredential> credential;
};

/// A refused body. `message` is fixed text naming at most a field, never a value.
struct BodyFault {
    std::string_view message;
};

/// Read `body` strictly (no duplicate keys, no unknown keys, no wrong types). It checks shape
/// only; validate_connection and validate_credential judge the values.
[[nodiscard]] std::expected<ConnectionRequest, BodyFault>
parse_connection_body(std::string_view body, BodyMode mode);

/// What a store or validation error answers.
struct Refusal {
    int status;
    std::string_view message;     ///< fixed text, naming at most a field
    std::string_view remediation; ///< may be empty
    bool retryable;               ///< a retry hint is sent
    bool caller_fault;            ///< audit result "denied", otherwise "failure"
};

[[nodiscard]] Refusal refusal_of(ConnectionError error) noexcept;

/// What the destination check found when a connection is written.
enum class HostVerdict : std::uint8_t {
    Allowed,
    Refused,    ///< an address that is not public
    Unresolved, ///< no answer, or one that cannot be judged
    Busy,       ///< this server's lookup pool is full
};

/// Judge `https://host:port` of `spec` under DestinationPolicy::public_only. A literal needs no
/// lookup. A name is looked up once through `pool` with `lookup` (empty = the system resolver)
/// and every answer is judged. Advisory: a sender must vet again at send time.
[[nodiscard]] HostVerdict judge_host(const ConnectionSpec& spec, net::LookupFn lookup,
                                     const std::shared_ptr<net::ResolverPool>& pool);

/// The full view (REST reads and write replies). No secret, user name or sealed blob.
[[nodiscard]] nlohmann::json connection_view(const Connection& connection,
                                             const DefinitionCatalogue& catalogue);

/// The MCP projection: id, slug, paused, auth_scheme, origin (scheme, host, port) and the allowed
/// definitions. No path prefix, header name or has_credential.
[[nodiscard]] nlohmann::json connection_projection(const Connection& connection);

/// What a write did to the credential.
enum class CredentialChange : std::uint8_t { Set, Kept, None };

/// The detail of an attempted, success or failure row. With `before` (a replace) it also names
/// the definitions added and removed, bounded. It holds no secret, user name or raw path prefix.
[[nodiscard]] std::string connection_audit_detail(std::string_view cid, const ConnectionSpec& spec,
                                                  CredentialChange credential,
                                                  const ConnectionSpec* before = nullptr);

/// The detail of a row for a request that was refused: the reason and, when known, the slug.
[[nodiscard]] std::string refusal_audit_detail(std::string_view cid, std::string_view reason,
                                               std::string_view slug = {});

} // namespace yuzu::server::outbound
