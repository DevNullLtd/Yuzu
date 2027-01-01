#pragma once

/// @file outbound_credential_trial.hpp
/// The test of a staged OAuth client credential, for an administrator who is about to promote it.
/// It asks the connection's own token endpoint for one token with the staged client id and secret,
/// exactly as a send would (call_token_endpoint, outbound_token.hpp), wipes the token and reports
/// one of four fixed results. It stores nothing, and a promote does not look at the result.
///
/// A result of `ok` means that the endpoint issued a token the sender would accept. It does not
/// say that the resource accepts that token, or what the client may do there.
///
/// SEPARATE FROM THE SENDER. The trial has a transport of its own and no OAuthTokenSource, so a
/// test neither reads nor changes the sender's token cache, failure memory, pacing or circuit
/// breaker, and the sender's transport may be destroyed while a test runs. An endpoint that
/// cancels earlier tokens when it issues a new one can still disturb a live send.
///
/// LIMITS, in memory and per process: one call per connection per kTrialInterval, counted from the
/// start of the call, and kMaxConcurrentTrials at once. A test that ends before its call is made
/// (the credential does not open, for example) does not use up the interval. A restart clears both.
///
/// SECRETS. In `run`, the opened credential, the request it builds, the returned body, the
/// strings of the parsed answer and the token are in wiping storage and are wiped when `run`
/// ends. Working copies made on the way, in the transport and inside the HTTP, TLS and JSON
/// libraries, are not wiped. The module logs the
/// connection id and the fixed result only, and no result carries text from the endpoint.
///
/// THREADS. Every member function may be called from several threads at once. The trial must
/// outlive every Permit and every call in flight, and whatever `open` borrows must outlive the
/// trial.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>

#include "outbound_client_identity.hpp"
#include "outbound_connection.hpp"
#include "outbound_connection_store.hpp"
#include "outbound_destination_guard.hpp"

namespace yuzu::server::outbound {

class OutboundTransport;

/// Shortest time between the starts of two token calls of one connection.
inline constexpr std::chrono::seconds kTrialInterval{60};
/// Most tests at once: each holds an HTTP worker for the length of its token call.
inline constexpr std::size_t kMaxConcurrentTrials = 2;
/// The retry hint of a test refused because kMaxConcurrentTrials are running, and of a test
/// refused because one of the same connection is running and has not yet made its call.
inline constexpr std::chrono::seconds kTrialBusyRetry{10};

/// What a test that ran came to. Both texts are fixed literals: `result` is one of ok, refused,
/// unavailable, invalid_response and `status_class` one of 2xx, 3xx, 4xx, 5xx, none.
struct TrialResult {
    std::string_view result;
    std::string_view status_class;
};

/// Why a test was not admitted, and when to ask again (zero: no hint).
struct TrialDenied {
    ConnectionError error = ConnectionError::TestBusy;
    std::chrono::milliseconds retry_after{0};
};

class CredentialTrial {
public:
    using Clock = std::chrono::steady_clock;
    using OpenFn = std::function<std::expected<OpenedNext, ConnectionError>(
        std::int64_t id, std::int64_t revision, std::int64_t next_revision)>;

    struct Config {
        /// Opens the staged credential (OutboundConnectionStore::open_next).
        OpenFn open;
        /// The trial's own transport. Not null.
        std::unique_ptr<OutboundTransport> transport;
        /// True once the server is stopping: no test starts then. Empty: never.
        std::function<bool()> stopping;
        /// The clock of the limits. Empty: the steady clock.
        std::function<Clock::time_point()> now;
        /// `https` in production.
        std::string url_scheme = "https";
        /// Test seam, empty in production: the address tier the call is judged under. Empty: the
        /// connection's own (`Connection::destination_policy`).
        std::optional<DestinationPolicy> policy;
        /// Test seam: the deadline of the call. Empty: kTokenFetchDeadline.
        std::optional<std::chrono::milliseconds> deadline;
        /// Where the client key is read, as a send reads it. May be null: a connection whose
        /// token call carries a client certificate then ends in `ClientKeyUnavailable`.
        const ClientIdentitySource* client_identities = nullptr;
    };

    /// The right to run one test of one connection. Gives its place back when it is destroyed;
    /// the interval is used up only when `run` made the call. Move-only.
    class Permit {
    public:
        Permit(const Permit&) = delete;
        Permit& operator=(const Permit&) = delete;
        Permit(Permit&& other) noexcept;
        Permit& operator=(Permit&&) = delete;
        ~Permit();

    private:
        friend class CredentialTrial;
        Permit(CredentialTrial& trial, std::int64_t id) noexcept : trial_(&trial), id_(id) {}
        CredentialTrial* trial_; ///< null once moved from
        std::int64_t id_;
    };

    explicit CredentialTrial(Config config);
    ~CredentialTrial();
    CredentialTrial(const CredentialTrial&) = delete;
    CredentialTrial& operator=(const CredentialTrial&) = delete;
    CredentialTrial(CredentialTrial&&) = delete;
    CredentialTrial& operator=(CredentialTrial&&) = delete;

    /// Admit one test of connection `id`. `TestTooSoon` when a test of it is running or its
    /// interval is not over. The hint is the time left of the interval once the call has started,
    /// running or not (at least one millisecond), and kTrialBusyRetry for a running test whose
    /// call has not started;
    /// `TestBusy` when kMaxConcurrentTrials are running; `StoreUnavailable` once the server is
    /// stopping. The caller writes its audit row between this and `run`.
    [[nodiscard]] std::expected<Permit, TrialDenied> admit(std::int64_t id);

    /// Open the staged credential the two numbers name and make the one token call. An error is
    /// the one `open` gave, `NextUnusable` when the credential cannot be sent as the connection's
    /// client authentication says, `ClientKeyUnavailable` or `ClientCertificateExpired` when the
    /// token call is to carry our client certificate and the key cannot be loaded, or
    /// `StoreUnavailable` once the server is stopping: no call was made. An exception gives the
    /// place back (through the permit) and propagates.
    [[nodiscard]] std::expected<TrialResult, ConnectionError>
    run(Permit permit, std::int64_t revision, std::int64_t next_revision);

private:
    /// One connection with a test running or an interval that is not over.
    struct Slot {
        bool running = false;
        std::optional<Clock::time_point> called_at; ///< the start of the last call
    };

    [[nodiscard]] Clock::time_point now_() const;
    void release(std::int64_t id) noexcept;

    Config cfg_;
    std::mutex mu_;
    std::map<std::int64_t, Slot> slots_; ///< pruned on every admit
    std::size_t running_ = 0;
};

} // namespace yuzu::server::outbound
