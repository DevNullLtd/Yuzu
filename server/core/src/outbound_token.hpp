#pragma once

/// @file outbound_token.hpp
/// Access tokens for connections that authenticate with the OAuth 2.0 client credentials grant
/// (RFC 6749 section 4.4). A connection of that scheme holds a client id and a client secret in its
/// sealed credential (user = client id, secret = client secret) and names a token endpoint. This
/// module asks that endpoint for an access token, keeps the token in memory, asks again shortly
/// before it expires and hands the sender the token bytes to inject as `Authorization: Bearer`.
///
/// THE REQUEST. One `POST` of `application/x-www-form-urlencoded` to the connection's token URL
/// (always `https`; the scheme is a configuration value only so a test can reach a plain loopback
/// listener). The body is `grant_type=client_credentials`, then `scope` when the connection has
/// one, then, for client authentication `form`, `client_id` and `client_secret`, then the
/// connection's extra fields in stored order. For client authentication `basic` the client id and
/// secret travel only in `Authorization: Basic base64(id ":" secret)`; both must then consist of
/// unreserved characters only (A-Z a-z 0-9 - . _ ~), so form-encoding them first (RFC 6749 section
/// 2.3.1) changes nothing. The call goes through `OutboundTransport::send`, so the destination
/// policy, the DNS vetting of every answer, the refusal to follow redirects and the transport's
/// timeouts apply to it exactly as to a resource call. Nothing is put in a URL query.
///
/// THE ANSWER. Only HTTP 200 with a JSON object body of at most kMaxTokenResponseBytes is read,
/// by the engine's strict parser. `access_token` (visible ASCII, at most kMaxAccessTokenBytes) and
/// `token_type` (`bearer` in any letter case) are required; `expires_in` is an integer from 1 to
/// 86,400 seconds and, when absent, is taken as kDefaultTokenLifetime. Every other member
/// (`scope`, `refresh_token`, `instance_url`, ...) is ignored: it is never stored and never
/// logged, and a URL the vendor returns never selects a destination.
///
/// WHAT A FAILURE LOOKS LIKE. Nothing is sent to the resource when no token can be had. A fault
/// other than `Credential` is a hold on the request; a `Credential` fault gets the refusal the
/// sender gives for that credential error, which ends the request when the credential is missing
/// or does not match. A call to an endpoint that has the connection's own host and port carries
/// the connection's client certificate (its key file is read for each call, never cached); a call
/// to any other endpoint carries none and reads no key:
///   - `Credential`: the sealed credential could not be opened; `credential_error` says why.
///   - `Unavailable`: the endpoint was unreachable or slow, answered 5xx, 408, 425 or 429, or the
///     call's outcome is not known. The wait is the engine's backoff (kBackoffBase doubling to
///     kBackoffCap, with the injected jitter), raised to the answer's Retry-After when it gave one
///     (only an answer with one of these statuses is read for it).
///   - `Refused`: any other 4xx (the client credentials or a policy of the endpoint), or a stored
///     credential that the connection's client authentication cannot send (no call is made then).
///     The wait is kAuthHold. The status alone decides, never an error code or text in the body.
///   - `InvalidResponse`: a 200 whose body the parser refuses, or any other status the table does
///     not name (a 2xx other than 200, a 3xx). The wait is the backoff alone: the answer's
///     Retry-After is not read.
///   - `ClientKeyUnavailable`, `ClientCertificateExpired`: our client key could not be loaded or
///     our client certificate is out of date. No call is made, so there is no fetch note, no wait
///     and nothing remembered: the next caller reads the key file again.
/// A failure other than `Credential` is remembered per connection until its wait is over: a caller
/// that arrives inside the wait is given the stored fault and the time left without any call, so a
/// queue of requests behind a broken endpoint makes one call per wait, not one per request. A
/// `Credential` fault is not remembered: the next caller opens the sealed credential again.
///
/// CACHE AND SINGLE-FLIGHT. One entry per connection id, in memory only, never persisted. An entry
/// is used only while its fingerprint (`oauth_fingerprint`, outbound_connection.hpp) equals the
/// one of the connection snapshot the caller holds: any change of a field the sealed credential is
/// bound to, of the token endpoint or of the revision drops the entry (and its failure memory), so
/// the next call opens the sealed credential again and its own checks run. When several callers
/// miss on one connection at once, one of them fetches and the others wait for its result (at most
/// `Config::wait_timeout`; a caller that times out is given `Unavailable` and never starts a fetch
/// of its own). The fetch itself runs outside the source's lock.
///
/// SECRETS. Tokens live in `SecureBuffer`. The Basic header value and the form body are built at
/// their final size, sent, and zeroed on every path; the response body is zeroed after it is
/// parsed. Known limit: copies the HTTP library and the JSON parser make while they work are not
/// reachable from here. A `TokenLease` holds its own copy of the token, so dropping a cache entry
/// does not change a lease in use. No fault, metric label or audit text carries a client id, a
/// secret, a token, a header, a body or any text the token endpoint sent; the faults are fixed
/// names plus a status class.
///
/// THREADS. Every member function may be called from several threads at once. The source must
/// outlive every call in flight, and its transport, open function and metrics registry must
/// outlive the source.

#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

#include "outbound_backoff.hpp"
#include "outbound_client_identity.hpp"
#include "outbound_connection.hpp"
#include "outbound_connection_store.hpp"
#include "outbound_destination_guard.hpp"
#include "outbound_transport.hpp"
#include "secure_buffer.hpp"

namespace yuzu {
class MetricsRegistry;
} // namespace yuzu

namespace yuzu::server::outbound {

// --- bounds ------------------------------------------------------------------------------------

/// The whole token call, from the start of the send: the transport's `Deadline`.
inline constexpr std::chrono::seconds kTokenFetchDeadline{10};
/// How long a caller waits for another caller's fetch of the same connection.
inline constexpr std::chrono::seconds kTokenWaitTimeout{15};
/// The wait a caller is told to keep after its own wait for another fetch timed out.
inline constexpr std::chrono::seconds kTokenWaitFault{5};
/// The lifetime taken for a token whose answer has no `expires_in` (RFC 6749 section 5.1 makes
/// the member RECOMMENDED, not required).
inline constexpr std::chrono::seconds kDefaultTokenLifetime{300};
/// The longest lifetime accepted from `expires_in`: 24 hours.
inline constexpr std::chrono::seconds kMaxTokenLifetime{24 * 3600};
/// The longest margin kept before a token's expiry (see `token_margin`).
inline constexpr std::chrono::seconds kTokenMarginCap{120};
/// Largest answer body read, in bytes. The transport's own cap is larger.
inline constexpr std::size_t kMaxTokenResponseBytes = 16 * 1024;
/// Longest access token: `Bearer ` plus the token fits kMaxHeaderValueBytes.
inline constexpr std::size_t kMaxAccessTokenBytes = kMaxHeaderValueBytes - 7;

// --- faults ------------------------------------------------------------------------------------

/// Why no token could be had. `kCount` is the number of kinds, not a kind.
enum class TokenFaultKind : std::uint8_t {
    Credential,
    Unavailable,
    Refused,
    InvalidResponse,
    ClientKeyUnavailable,
    ClientCertificateExpired,
    kCount
};

/// Stable snake_case name of a kind, for logs. "unknown" for kCount and beyond.
[[nodiscard]] constexpr std::string_view token_fault_kind_name(TokenFaultKind kind) noexcept {
    switch (kind) {
    case TokenFaultKind::Credential:
        return "credential";
    case TokenFaultKind::Unavailable:
        return "unavailable";
    case TokenFaultKind::Refused:
        return "refused";
    case TokenFaultKind::InvalidResponse:
        return "invalid_response";
    case TokenFaultKind::ClientKeyUnavailable:
        return "client_key_unavailable";
    case TokenFaultKind::ClientCertificateExpired:
        return "client_certificate_expired";
    case TokenFaultKind::kCount:
        break;
    }
    return "unknown";
}

/// What one HTTP call to a token endpoint came to, for the audit row of that call. Both texts are
/// fixed literals: `result` is one of ok, refused, unavailable, invalid_response and
/// `status_class` one of 2xx, 3xx, 4xx, 5xx, none.
struct TokenFetchNote {
    std::string_view result;
    std::string_view status_class;
};

/// A token could not be had. `credential_error` is meaningful only for kind `Credential` (it is
/// `ConnectionError::kCount` otherwise). `retry_in` is how long to wait before asking again; it is
/// zero for `Credential`, and at least one second for the other kinds. `fetch` is set only on the
/// fault of the caller whose own call made the HTTP request (never on a caller that took a stored
/// fault or another caller's result), so one call is audited once.
struct TokenFault {
    TokenFaultKind kind = TokenFaultKind::Unavailable;
    ConnectionError credential_error = ConnectionError::kCount;
    std::chrono::seconds retry_in{0};
    std::optional<TokenFetchNote> fetch;
};

// --- lease -------------------------------------------------------------------------------------

/// One access token for one send: its own copy of the bytes, in a wiping buffer, and the
/// generation of the cache entry it came from. Move-only. A span from `bytes()` must not outlive
/// the lease.
class TokenLease {
public:
    TokenLease(const TokenLease&) = delete;
    TokenLease& operator=(const TokenLease&) = delete;
    TokenLease(TokenLease&&) noexcept = default;
    TokenLease& operator=(TokenLease&&) noexcept = default;
    ~TokenLease() = default;

    [[nodiscard]] std::span<const std::uint8_t> bytes() const noexcept { return token_.span(); }
    [[nodiscard]] std::uint64_t generation() const noexcept { return generation_; }
    /// Set only when this caller's own call made the HTTP request that produced the token.
    [[nodiscard]] const std::optional<TokenFetchNote>& fetch() const noexcept { return fetch_; }

private:
    friend class OAuthTokenSource;
    TokenLease(SecureBuffer token, std::uint64_t generation,
               std::optional<TokenFetchNote> fetch) noexcept
        : token_(std::move(token)), generation_(generation), fetch_(fetch) {}

    SecureBuffer token_;
    std::uint64_t generation_ = 0;
    std::optional<TokenFetchNote> fetch_;
};

/// What to do about a token the resource refused.
///  - `Refresh`: the token had been accepted before, so it most likely expired or was revoked: it
///    is dropped and the next attempt fetches another.
///  - `Hold`: the token was never accepted (or is no longer the cached one): it is dropped and the
///    caller keeps its full hold.
enum class RejectAction : std::uint8_t { Refresh, Hold };

// --- pure parts (declared here so the unit tests reach them without a network) -----------------

/// The token request for `oauth`, to `url_scheme` (`https` in production) and judged under
/// `policy`; nullopt when `client_id` and `client_secret` cannot be sent as the connection's client
/// authentication says: either is empty or has a byte outside 0x21-0x7E, the id holds `:`, a size
/// is over kMaxCredentialUserBytes / kMaxCredentialSecretBytes, or (client authentication `basic`)
/// either holds a byte that is not an unreserved character. Secret-bearing strings in the result
/// are reserved at their final size before they are filled; the caller zeroes them.
[[nodiscard]] std::optional<PreparedRequest>
build_token_request(const OAuthSettings& oauth, std::string_view url_scheme,
                    const DestinationPolicy& policy, std::span<const std::uint8_t> client_id,
                    std::span<const std::uint8_t> client_secret);

/// Why an answer body was refused. `kCount` is the number of faults, not a fault.
enum class TokenParseFault : std::uint8_t {
    TooLarge,       ///< over kMaxTokenResponseBytes
    NotJson,        ///< the strict parser refused the text
    NotObject,      ///< valid JSON, but the top level is not an object
    NoAccessToken,  ///< `access_token` absent
    BadAccessToken, ///< not a string, empty, over kMaxAccessTokenBytes, or a byte outside 0x21-0x7E
    BadTokenType,   ///< `token_type` absent, not a string, or not `bearer` in any letter case
    BadExpiresIn,   ///< present but not an integer from 1 to kMaxTokenLifetime seconds
    kCount,
};

/// Stable snake_case name of a fault, for tests and logs. "unknown" for kCount and beyond.
[[nodiscard]] constexpr std::string_view token_parse_fault_name(TokenParseFault fault) noexcept {
    switch (fault) {
    case TokenParseFault::TooLarge:
        return "too_large";
    case TokenParseFault::NotJson:
        return "not_json";
    case TokenParseFault::NotObject:
        return "not_object";
    case TokenParseFault::NoAccessToken:
        return "no_access_token";
    case TokenParseFault::BadAccessToken:
        return "bad_access_token";
    case TokenParseFault::BadTokenType:
        return "bad_token_type";
    case TokenParseFault::BadExpiresIn:
        return "bad_expires_in";
    case TokenParseFault::kCount:
        break;
    }
    return "unknown";
}

/// An accepted answer: the token bytes and how long the endpoint says they last.
struct ParsedToken {
    SecureBuffer token;
    std::chrono::seconds lifetime{kDefaultTokenLifetime};
};

/// Reads the body of a 200 answer under the rules in the file comment. Every string value the JSON
/// tree held is zeroed before this returns, on success and on every refusal; the caller zeroes
/// `body`. Not zeroed: object keys, and the working buffers of the JSON library.
[[nodiscard]] std::expected<ParsedToken, TokenParseFault>
parse_token_response(std::string_view body);

/// How long before its end a token of `lifetime` stops being used: the smaller of
/// kTokenMarginCap and a quarter of the lifetime. A cached token is reused while the clock is
/// before `fetched_at + lifetime - margin`; a token just fetched is used for the attempt that
/// fetched it, whatever its lifetime.
[[nodiscard]] constexpr std::chrono::steady_clock::duration
token_margin(std::chrono::seconds lifetime) noexcept {
    const auto life = std::chrono::duration_cast<std::chrono::steady_clock::duration>(lifetime);
    const auto cap =
        std::chrono::duration_cast<std::chrono::steady_clock::duration>(kTokenMarginCap);
    const auto quarter = life / 4;
    return quarter < cap ? quarter : cap;
}

/// The detail text of the audit row for one token call:
/// `connection=<id> result=<result> status_class=<class>`. Nothing else is ever put in it.
[[nodiscard]] std::string token_fetch_audit_detail(std::int64_t connection_id,
                                                   const TokenFetchNote& note);

/// What one call to a token endpoint came to. `kind` is meaningful only when `token` is empty.
struct TokenCall {
    std::optional<ParsedToken> token;
    TokenFaultKind kind = TokenFaultKind::Unavailable;
    std::optional<RetryAfter> retry_after;
    /// Set when an HTTP call was made. Empty when the credential cannot be sent under the client
    /// authentication of `oauth` (kind `Refused`): no call is made then.
    std::optional<TokenFetchNote> note;
};

/// Asks the token endpoint of `oauth` for one token with `credential` (user = client id, secret =
/// client secret): one send, no retry, `deadline` for the whole call. It classifies the answer as
/// the file comment says. The one place that sends a token request: the token source uses it for a
/// send, and the test of a staged credential (outbound_credential_trial.hpp) uses it with a
/// transport of its own. It holds no state and touches no cache. The request and the answer body
/// are zeroed on every path. `tls` is what token_endpoint_tls gives for the connection, and
/// `identity` is what load_token_identity gave for that `tls` (empty when it names no client
/// certificate).
[[nodiscard]] TokenCall call_token_endpoint(OutboundTransport& transport,
                                            const OAuthSettings& oauth, std::string_view url_scheme,
                                            const DestinationPolicy& policy,
                                            const std::optional<TlsSettings>& tls,
                                            const OpenedCredential& credential,
                                            std::chrono::milliseconds deadline,
                                            const ClientIdentityPtr& identity = {});

/// The identity one call carries: a fresh load from `source` when `tls` names a client
/// certificate, an empty pointer when it names none. A certificate named with no source is
/// `KeyUnavailable`: a call is never made when the identity its settings name could not be loaded.
[[nodiscard]] std::expected<ClientIdentityPtr, ClientIdentityFault>
load_client_identity(const ClientIdentitySource* source, const std::optional<TlsSettings>& tls);

/// load_client_identity for a token call of `spec`: its token endpoint's settings
/// (token_endpoint_tls), so a call to any host but the connection's own reads no key.
[[nodiscard]] std::expected<ClientIdentityPtr, ClientIdentityFault>
load_token_identity(const ClientIdentitySource* source, const ConnectionSpec& spec);

// --- the source --------------------------------------------------------------------------------

class OAuthTokenSource {
public:
    using Clock = std::chrono::steady_clock;
    using OpenFn =
        std::function<std::expected<OpenedCredential, ConnectionError>(const Connection&)>;

    struct Config {
        /// The transport a token call goes through. Must outlive the source.
        OutboundTransport& transport;
        /// Opens the sealed credential of a connection snapshot (user = client id, secret =
        /// client secret). Called outside the source's lock.
        OpenFn open;
        /// The clock of the cache and of the failure waits. Empty: the steady clock.
        std::function<Clock::time_point()> now;
        /// The backoff's random source. Empty: no jitter (the wait is the ceiling).
        JitterFn jitter;
        /// May be null. `seed_metrics` describes and pre-seeds the four series on it.
        yuzu::MetricsRegistry* metrics = nullptr;
        /// `https` in production.
        std::string url_scheme = "https";
        /// Test seam, empty in production: the address tier the call is judged under. Empty: the
        /// connection's own (`Connection::destination_policy`).
        std::optional<DestinationPolicy> policy;
        /// Test seam: the total deadline of one call (kTokenFetchDeadline in production).
        std::chrono::milliseconds fetch_deadline{kTokenFetchDeadline};
        /// Test seam: how long a caller waits for another caller's fetch (kTokenWaitTimeout in
        /// production).
        std::chrono::milliseconds wait_timeout{kTokenWaitTimeout};
        /// Where the client key of a call to the connection's own host is read. May be null: a
        /// call whose settings name a client certificate is then a `ClientKeyUnavailable` fault.
        const ClientIdentitySource* client_identities = nullptr;
    };

    explicit OAuthTokenSource(Config config);
    ~OAuthTokenSource();

    OAuthTokenSource(const OAuthTokenSource&) = delete;
    OAuthTokenSource& operator=(const OAuthTokenSource&) = delete;
    OAuthTokenSource(OAuthTokenSource&&) = delete;
    OAuthTokenSource& operator=(OAuthTokenSource&&) = delete;

    /// Describes the four series and pre-seeds every label value at 0 (a no-op without a
    /// registry): `yuzu_server_outbound_token_fetches_total{result}`,
    /// `yuzu_server_outbound_token_cache_total{result}`,
    /// `yuzu_server_outbound_token_rejections_total{action}` and
    /// `yuzu_server_outbound_tokens_cached`. None has a connection label.
    void seed_metrics();

    /// A token for `snapshot` (a connection of scheme OAuth2ClientCredentials; any other scheme
    /// is a `Credential` fault `CredentialMismatch`). A fresh cached token is returned without
    /// opening the credential. Otherwise one caller opens the credential and calls the token
    /// endpoint, and the others wait for its result. An exception thrown before the result is
    /// handed to the waiters (from the open function, the transport, the clock, a metric update or
    /// an allocation) gives the entry, if it still belongs to this fetch, an `Unavailable` fault
    /// with a wait of `kTokenWaitFault`, wakes the waiters and propagates to this caller. If the
    /// lock cannot be taken again, or the clock throws during that reset, the waiters are not woken
    /// and are given `Unavailable` when their wait ends. Once the result is handed over the
    /// waiters are woken and the cached token gauge is published; an exception from that publish
    /// propagates to this caller, who is given no lease or fault, and the entry keeps the result,
    /// which the waiters read once the lock is released.
    [[nodiscard]] std::expected<TokenLease, TokenFault> acquire(const Connection& snapshot);

    /// The resource refused the token of `generation` (a response that said the credential was not
    /// accepted). See RejectAction. The entry is dropped either way when it still holds that
    /// generation.
    [[nodiscard]] RejectAction report_rejected(std::int64_t connection_id,
                                               std::uint64_t generation);

    /// The resource answered with the token of `generation` and did not refuse the credential:
    /// the token is marked proven.
    void report_accepted(std::int64_t connection_id, std::uint64_t generation);

    /// Drops the entry of a connection that no longer exists (its token is zeroed). The sender
    /// calls it when it next meets a request for the removed connection; an entry never reached
    /// that way leaves when the cache bound evicts it or the source is destroyed.
    void forget(std::int64_t connection_id);

    /// How many entries hold a token now.
    [[nodiscard]] std::size_t cached() const;

private:
    /// One connection's state. `fetching` is true while one caller's call is in flight;
    /// `fetch_id` names that call and `completed_id` the last one that ended on this entry, so a
    /// waiter can tell its call ended.
    struct Entry {
        std::string fingerprint;
        SecureBuffer token;
        Clock::time_point usable_until{};
        std::uint64_t generation = 0;
        bool proven = false;
        bool fetching = false;
        std::uint64_t fetch_id = 0;
        std::uint64_t completed_id = 0;
        std::optional<TokenFault> last_fault; ///< the last call's fault; empty after a success
        int failures = 0;                     ///< consecutive failed calls
        Clock::time_point not_before{};       ///< no call before this after a failure
    };

    struct Fetched;
    class FetchGuard;

    [[nodiscard]] Clock::time_point now_() const;
    [[nodiscard]] Fetched fetch(const Connection& snapshot);
    void count(const char* metric, const char* label_key, const char* label);
    void publish_locked();
    [[nodiscard]] bool make_room_locked(Clock::time_point now);
    [[nodiscard]] TokenFault stored_fault_locked(const Entry& entry, Clock::time_point now) const;
    [[nodiscard]] static TokenLease make_lease(const Entry& entry,
                                               std::optional<TokenFetchNote> note);

    Config cfg_;
    mutable std::mutex mu_;
    std::condition_variable cv_;
    std::map<std::int64_t, Entry> entries_;
    std::uint64_t next_fetch_id_ = 0;
};

} // namespace yuzu::server::outbound
