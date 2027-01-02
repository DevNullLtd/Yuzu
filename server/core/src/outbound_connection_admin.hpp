#pragma once

/// @file outbound_connection_admin.hpp
/// What the administration of outbound connections (PR 1.4) shares between its transports
/// (outbound_connection_routes.hpp for REST, mcp_tools_outbound.cpp for MCP): reading a request
/// body, judging the destination when a connection is written, the JSON views, the refusal of each
/// store error and the audit detail. It holds no store and logs nothing; this header includes no
/// store header, so an MCP tool may include it.
///
/// Credential bytes: a body's user name and secret (a create, a replace or a stage) are copied
/// into wiping buffers, and the strings of the parsed `credential` object and the parsed
/// `tls.ca_pem`, `tls.client_cert_pem` and `tls.client_key` text are zeroed. The request body the HTTP library holds, and any copy the JSON
/// parser made while reading it, are not wiped.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

#include "outbound_client_identity.hpp" // ClientIdentityFault
#include "outbound_connection.hpp"
#include "secure_buffer.hpp"

namespace yuzu::server::outbound {

struct TrialResult; // outbound_credential_trial.hpp

/// Largest body of any connection write (create, replace, stage, test, promote or discard), in
/// bytes. body_cap_policy.hpp carries the same figure.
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
    /// Did the body hold `tls` (an object, or null for none)? A replace of a connection that has
    /// TLS settings must say what becomes of them (ConnectionError::TlsRequired).
    bool tls_stated = false;
    std::optional<BodyCredential> credential;
};

/// A refused body. `message` is fixed text naming at most a field, never a value.
struct BodyFault {
    std::string_view message;
};

/// Read `body` strictly (no duplicate keys, no unknown keys, no wrong types). It checks shape
/// only; validate_connection and validate_credential judge the values. The `oauth` object is read
/// into `spec.oauth` when, and only when, the scheme is oauth2_client_credentials; its
/// `token_host` defaults to the connection's host and its `token_port` to 443, so a parsed spec
/// always holds explicit values.
[[nodiscard]] std::expected<ConnectionRequest, BodyFault>
parse_connection_body(std::string_view body, BodyMode mode);

/// The four operations on a staged credential, each a POST under `.../credential/`. A test changes
/// nothing.
enum class CredentialOp : std::uint8_t { Stage, Promote, Discard, Test };

/// A stage, promote, discard or test body. The numbers are the caller's own: the store compares
/// them, so a route must pass these and never the numbers of a read it made itself.
struct CredentialRequest {
    std::int64_t revision = 0; ///< Stage, Promote and Test: the revision the caller read (1 up)
    std::int64_t next_revision = 0; ///< every operation: the staged-credential counter (from 0)
    std::optional<BodyCredential> credential; ///< Stage only
};

/// Read a stage (`revision`, `next_revision`, `credential`), promote or test (`revision`,
/// `next_revision`) or discard (`next_revision`) body strictly: one object, unique keys, exactly
/// the keys of the operation. It checks shape only; validate_credential judges the credential
/// against the stored scheme.
[[nodiscard]] std::expected<CredentialRequest, BodyFault>
parse_credential_body(std::string_view body, CredentialOp op);

/// What a store or validation error answers.
struct Refusal {
    int status;
    std::string_view message;     ///< fixed text, naming at most a field
    std::string_view remediation; ///< may be empty
    bool retryable;               ///< a retry hint is sent
    bool caller_fault;            ///< audit result "denied", otherwise "failure"
};

[[nodiscard]] Refusal refusal_of(ConnectionError error) noexcept;

/// The fixed text of a write refused because the client identity could not be loaded: it says
/// whether the certificate is out of date or the key cannot be used, and names no path.
[[nodiscard]] std::string_view client_identity_fault_text(ClientIdentityFault fault) noexcept;

/// What the destination check found when a connection is written.
enum class HostVerdict : std::uint8_t {
    Allowed,
    Refused,             ///< an address that is not public, or one of this server's own
    Unresolved,          ///< no answer, or one that cannot be judged
    Busy,                ///< this server's lookup pool is full
    OwnAddressesUnknown, ///< this server's own addresses could not be determined
};

/// Judge `https://host:port` of `spec` under DestinationPolicy::public_only. A literal needs no
/// lookup. A name is looked up once through `pool` with `lookup` (empty = the system resolver)
/// and every answer is judged. `rules` is required: null means no extra rules; with rules an
/// address that is this server's own is Refused, and an own-address set that cannot be determined
/// is OwnAddressesUnknown. Advisory: a sender must vet again at send time.
[[nodiscard]] HostVerdict judge_host(const ConnectionSpec& spec, net::LookupFn lookup,
                                     const std::shared_ptr<net::ResolverPool>& pool,
                                     const AddressRules* rules);

/// Judge `https://token_host:token_port` of `spec.oauth` exactly as judge_host judges the
/// connection's own destination. Only meaningful for oauth2_client_credentials.
[[nodiscard]] HostVerdict judge_token_host(const ConnectionSpec& spec, net::LookupFn lookup,
                                           const std::shared_ptr<net::ResolverPool>& pool,
                                           const AddressRules* rules);

/// Does a replace that omits the credential have to send it again? True when the stored and the
/// new spec are both oauth2_client_credentials and the client authentication moves to `basic`:
/// the stored secret cannot be re-judged against the unreserved-character rule without the caller
/// sending it.
[[nodiscard]] bool oauth_credential_must_be_resent(const ConnectionSpec& stored,
                                                   const ConnectionSpec& replacement) noexcept;

/// The full view (REST reads and write replies). No secret, user name or sealed blob. It carries
/// `has_next_credential`, `next_staged_at` (null when nothing is staged) and `next_revision`. For
/// oauth2_client_credentials it also carries `oauth`: token_host, token_port, token_path,
/// client_auth, scope and extra_fields. The client id and secret are never part of a view. `tls` is
/// null, or the CA bundle with one entry per certificate, the pins, the version floor, the client
/// certificate text (`client_cert_pem`, public), `client_certificate` (null, or its sha256,
/// not_before and not_after) and the key's name `client_key`.
[[nodiscard]] nlohmann::json connection_view(const Connection& connection,
                                             const DefinitionCatalogue& catalogue);

/// The MCP projection: id, slug, paused, auth_scheme, origin (scheme, host, port) and the allowed
/// definitions, and `tls` (null, or whether there is a custom CA, the number of pins, the version
/// floor, whether there is a client certificate and its expiry). No path prefix, header name,
/// has_credential, token endpoint, certificate, key name or pin.
[[nodiscard]] nlohmann::json connection_projection(const Connection& connection);

/// Appended to the success row of a replace that dropped a staged credential.
inline constexpr std::string_view kStagedDroppedNote = " staged_credential=dropped";

/// The detail of the success row of a stage, promote or discard: `attempted` (the detail of the
/// attempted row) plus ` new_revision=<n> new_next_revision=<n>`, the numbers that call committed.
/// A promote row links to its stage row: the stage's `new_next_revision` is the promote's
/// `next_revision`.
[[nodiscard]] std::string credential_success_detail(std::string_view attempted,
                                                    const CredentialNumbers& numbers);

/// The detail of the outcome row of a test that ran: `attempted` plus
/// ` test_result=<result> status_class=<class>`. Both texts are fixed names.
[[nodiscard]] std::string credential_test_detail(std::string_view attempted,
                                                 const TrialResult& outcome);

/// The reply of a test that ran: `id`, the two numbers that were tested, `result` and
/// `status_class`. Nothing else the token endpoint said is in it.
[[nodiscard]] nlohmann::json credential_test_view(std::int64_t id, const CredentialNumbers& tested,
                                                  const TrialResult& outcome);

/// What a write did to the credential.
enum class CredentialChange : std::uint8_t { Set, Kept, Removed, None };

/// The detail of an attempted, success or failure row. With `before` (a replace) it also names
/// the definitions added and removed, bounded. For oauth2_client_credentials it also names the
/// token endpoint (scheme, host and port, plus a fingerprint of the whole URL) and the client
/// authentication. `tls=` names the TLS settings by counts, the floor, the start of the trust
/// digest and, with a client certificate, the start of its SHA-256, the key's name and its expiry;
/// a replace that changes them adds `tls_before=`. It holds no secret, user name, scope, extra
/// field, raw path prefix, certificate or pin.
[[nodiscard]] std::string connection_audit_detail(std::string_view cid, const ConnectionSpec& spec,
                                                  CredentialChange credential,
                                                  const ConnectionSpec* before = nullptr);

/// The detail of a stage, test, promote or discard row: the correlation id, the slug, the scheme,
/// the revision (when the body carries one) and the staged-credential counter. No user name, secret
/// or sealed value.
[[nodiscard]] std::string credential_audit_detail(std::string_view cid, const ConnectionSpec& spec,
                                                  std::optional<std::int64_t> revision,
                                                  std::int64_t next_revision);

/// The detail of a row for a request that was refused: the reason and, when known, the slug.
[[nodiscard]] std::string refusal_audit_detail(std::string_view cid, std::string_view reason,
                                               std::string_view slug = {});

} // namespace yuzu::server::outbound
