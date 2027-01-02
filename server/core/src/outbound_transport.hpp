#pragma once

/// @file outbound_transport.hpp
/// The server's outbound HTTP transport (PR 0.2): one call sends one prepared request to one
/// operator-named destination, bounded by a total deadline, and reports what is known about
/// whether the request reached the peer. Linux only (ADR-0035).
///
/// LAYERING (EC6). The transport reports transport facts only: no packs, vendors, outcome rules,
/// guarantee classes or retry policy. `SendOutcome::Definite` is reason `Complete`: a final
/// response (status >= 200) was read to its end with a body within the cap and no error. For a 2xx
/// the classifier also requires that the request body was fully written and acknowledged by the
/// server host's kernel (or was empty) and that the response body was identity-encoded. For a
/// non-2xx it requires neither: bytes may still be unacknowledged (an early 413 answered over an
/// unread body is `Definite`) and a non-identity body is dropped. `Definite` never means "the
/// server acted on the body" (known limit, spike verdict requirement 12). Rule matching on the
/// status is the sender's (Stage 1).
///
/// INTERFACE TYPES ARE PLAIN. No httplib type appears here and this header does not include
/// httplib.h or outbound_send_classify.hpp (tests/test_outbound_transport_lexical.py). The
/// implementation, its single client construction site and the classification are in
/// outbound_transport.cpp.
///
/// DEADLINE. The design is that `send` returns by `Deadline::at + 500 ms` (EC2): the destination
/// lookup, the connect, the exchange and the close guard's drain wait all count against the same
/// deadline, a watchdog cuts each attempt's socket at D (and every 50 ms after), and the guard's
/// wait is cut to D + 500 ms. The tests assert D + 750 ms (the 500 ms plus 250 ms of scheduling
/// slack) on the paths they time; it is not asserted for every path. Local work that cutting the
/// socket cannot interrupt, such as httplib loading the CA bundle during the TLS setup after the
/// connect, is not bounded by it.
///
/// PRECONDITION. SIGPIPE is ignored process-wide. The transport does not set it: the server's
/// httplib::Server constructor does, and so do the test fixtures that load
/// outbound_test_support.hpp or construct a fake vendor Listener. The watchdog cuts a stalled call
/// with `shutdown(SHUT_RDWR)`, and a later library write to that socket must fail with EPIPE.
///
/// THREADS. `HttplibOutboundTransport::send` may be called from several threads at once; the
/// transport keeps no per-call state in the object (A-NN9). Each attempt whose close
/// guard is ready (up to `kMaxDeliveryConnectAddresses` attempts in one call, one after another)
/// runs one watchdog thread of its own and joins it before the attempt ends; an attempt whose
/// guard is not ready, or whose thread cannot start, runs none.
///
/// CALLER OBLIGATIONS. The transport must outlive every `send` in flight: destroying it while a
/// `send` runs is not supported. The `MetricsRegistry` passed to the constructor, and every
/// function a `TransportConfig` or the constructor supplied (`lookup`, `fault_hook`), must outlive
/// the transport, and those functions must be safe to call from several threads at once, because
/// concurrent `send` calls share them.

#include "bounded_resolver.hpp"
#include "outbound_client_identity.hpp"
#include "outbound_close_guard.hpp"
#include "outbound_destination_guard.hpp"
#include "outbound_send_outcome.hpp"
#include "outbound_tls.hpp"

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu {
class MetricsRegistry;
} // namespace yuzu

namespace yuzu::server::outbound {

/// Header lines in order, duplicates kept. Plain on purpose: no httplib type in the interface.
using Headers = std::vector<std::pair<std::string, std::string>>;

/// One request, fully prepared by the caller. There is no per-request response cap: the
/// transport's cap is `OutboundBodyCap::StatusOnly`, fixed in outbound_transport.cpp (B1).
///
/// Validated at the start of `send` (NotSent `InvalidRequest`, before any lookup or client):
///  - `url`: `http://` or `https://` with a host (`url_delivery_parts`); anything else is refused
///    (httplib would otherwise fall back to plain HTTP on port 80, A-NN4).
///  - `method`: GET, POST, PUT, PATCH, DELETE or HEAD, exactly (A-NN6).
///  - `tls`, `client_identity`: for `https://`, both name a client certificate or neither does.
///  - `headers`: no Expect, Accept-Encoding, Host, Content-Length, Transfer-Encoding or
///    Connection, compared case-insensitively; no CR, LF or NUL in a name or a value; no
///    Content-Type when `content_type` is set (A-NN7).
struct PreparedRequest {
    std::string url;
    std::string method;
    Headers headers;
    std::string body;
    std::string content_type;
    /// Which destination addresses the caller accepts. Required: `DestinationPolicy` has no
    /// default, so a request cannot inherit another caller's tier by omission.
    DestinationPolicy policy;
    /// The TLS trust settings of this request; empty: the transport's defaults (the operating
    /// system's trust store, any key, TLS 1.2 and up). Settings that cannot be applied end the call
    /// NotSent: they are never dropped. Not used for an `http://` URL.
    std::optional<TlsSettings> tls{};
    /// Our certificate and key for this request, loaded by the caller for this attempt. Held
    /// exactly when `tls` names a client certificate (`client_identity_present`): an https request
    /// where one is there and the other is not ends NotSent `InvalidRequest`, before any lookup.
    /// An identity that cannot be put on the connection ends the call NotSent. One that is put on
    /// it is shown to the vendor only when the vendor asks for a certificate and accepts the key's
    /// signature type; otherwise the request is sent without it, and nothing here reports that.
    std::shared_ptr<const ClientIdentity> client_identity{};
};

/// The total deadline of one call: an absolute point on the steady clock.
struct Deadline {
    std::chrono::steady_clock::time_point at;
};

/// What the call learned. Built once, after the watchdog is joined and before the close guard
/// decides the release, so the guard's wait cannot change it (R7). The guard has no access to it.
struct SendCore {
    SendOutcome outcome = SendOutcome::NotSent;
    OutcomeReason reason = OutcomeReason::InvalidRequest;
    int status = 0; ///< HTTP status of the final response; 0 when none was read
    Headers response_headers;
    /// The response body, at most the transport cap. Empty when the body was not identity-encoded
    /// (its bytes are discarded, A-NB2b). Complete only when `reason == Complete`.
    std::string response_body;
    bool body_not_identity = false; ///< the final response carried a non-identity Content-Encoding

    friend bool operator==(const SendCore&, const SendCore&) = default;
};

/// The call's result. `core` is held by value and moved once (A-NN5).
struct SendResult {
    SendCore core;
    /// The close guard's record of the last attempt's release, complete at return (the guard is
    /// released before `send` returns). Its reason code is logged as well.
    ///  - `release.decision`: the latched decision. `CleanReason::NotMarked` when the call never
    ///    reached `mark_clean` (every outcome other than `Complete`, and every call that
    ///    constructed no client).
    ///  - `release.annotation`: `ReleaseAnnotation::RstAfterClean` when a CLEAN release saw the
    ///    kernel RST the SHUT_RDWR known limit describes (verdict requirement 8); the decision
    ///    stays CLEAN and the outcome is unchanged.
    ReleaseRecord release;
    /// Attempts for which the transport began building an httplib client (a throw from the
    /// client's own constructor still counts). 0 when none was: an invalid request, a refused or
    /// unresolved destination, a deadline already reached, a close guard that was not ready, or a
    /// watchdog thread that could not start.
    std::uint8_t attempts = 0;
};

/// The transport interface the sender (Stage 1) depends on.
class OutboundTransport {
public:
    virtual ~OutboundTransport() = default;
    [[nodiscard]] virtual SendResult send(const PreparedRequest& request, Deadline deadline) = 0;
};

/// Points inside one attempt where `TransportConfig::fault_hook` is called (test seam).
enum class TransportHook : std::uint8_t {
    SocketOptions,   ///< set_socket_options, before the guard's adopt
    HeaderWriter,    ///< in the header writer after its deadline check, before any byte is written
    UploadProgress,  ///< req.upload_progress
    ResponseHandler, ///< req.response_handler
    ContentReceiver, ///< the content receiver
    Logger,          ///< the client logger
};

/// Construction-time configuration. Checked by `transport_config_error`; the constructor throws
/// `std::invalid_argument` when it is not empty.
struct TransportConfig {
    /// Whole seconds, >= 1 s (spike surface rule S6, R3.4): a sub-second value turns httplib's
    /// DNS timeout off and is refused, as is any value that is not a whole number of seconds.
    std::chrono::milliseconds connect_timeout{std::chrono::seconds(5)};
    std::chrono::milliseconds read_timeout{std::chrono::seconds(10)};  ///< > 0
    std::chrono::milliseconds write_timeout{std::chrono::seconds(10)}; ///< > 0
    /// The close guard's D_drain (expected RTT + 200 ms); clamped by the guard to
    /// [kDrainFloor, kDrainCeiling] and cut to the call's D + 500 ms.
    std::chrono::milliseconds d_drain{kDrainDefault};
    /// `set_tcp_nodelay`. Provisional default: R11 asks for the Nagle / delayed-ACK stall to be
    /// measured; the measurement decides it.
    bool tcp_nodelay = true;
    /// PEM CA bundle file for server verification; empty = the OS trust store.
    std::string ca_cert_path;
    /// Extra destination rules (outbound_destination_guard.hpp): the prefixes declared with
    /// `--oidc-nat64-prefix` and this server's own addresses. Null = none. The own-address check
    /// refuses a destination that is one of the server's own addresses. When the server's
    /// network interfaces cannot be read, the call is NotSent `DestinationResolverBusy`: nothing
    /// is sent and the caller may retry.
    std::shared_ptr<const AddressRules> address_rules;
    /// TEST-ONLY SEAM: null in production, where nothing sets it. When set, it is called at each
    /// `TransportHook` point of an attempt and may throw. A throw after a client exists ends the
    /// call as Ambiguous `ExceptionDuringSend`, with no further address tried (S12). A throw from
    /// the `SocketOptions` wrapper happens inside httplib's socket creation, before the library
    /// holds the descriptor. The wrapper must therefore catch it, have the close guard refuse the
    /// connect and report it after `send()` returns, so the socket is not leaked (G5).
    std::function<void(TransportHook)> fault_hook;
};

/// Empty when `cfg` is valid; otherwise a fixed ASCII description of the first problem.
[[nodiscard]] std::string_view transport_config_error(const TransportConfig& cfg) noexcept;

/// The httplib 0.59.0 implementation (spike verdict GO, surface plan §2.1, requirements 1-13).
class HttplibOutboundTransport final : public OutboundTransport {
public:
    /// `lookup` and `pool` default to the system resolver and `delivery_resolver_pool()` (the
    /// shared delivery pool, as webhook / offload / ClickHouse); injectable for tests. `metrics`
    /// may be null; when set, the constructor seeds the outcome family and every `send` counts
    /// once in it.
    explicit HttplibOutboundTransport(TransportConfig cfg, net::LookupFn lookup = {},
                                      std::shared_ptr<net::ResolverPool> pool = {},
                                      yuzu::MetricsRegistry* metrics = nullptr);
    ~HttplibOutboundTransport() override;

    HttplibOutboundTransport(const HttplibOutboundTransport&) = delete;
    HttplibOutboundTransport& operator=(const HttplibOutboundTransport&) = delete;

    [[nodiscard]] SendResult send(const PreparedRequest& request, Deadline deadline) override;

private:
    TransportConfig cfg_;
    net::LookupFn lookup_;
    std::shared_ptr<net::ResolverPool> pool_;
    yuzu::MetricsRegistry* metrics_ = nullptr;
};

/// `yuzu_server_outbound_send_outcomes_total{outcome}`: one increment per `send`, labelled from
/// `kSendOutcomeLabels`. The reason goes to logs only.
inline constexpr const char* kSendOutcomesMetric = "yuzu_server_outbound_send_outcomes_total";
/// The label key of `kSendOutcomesMetric`.
inline constexpr const char* kSendOutcomesLabel = "outcome";

/// Describes the family with an ASCII HELP and pre-seeds all four outcome series to 0.
void seed_outbound_send_outcome_metrics(yuzu::MetricsRegistry& metrics);

} // namespace yuzu::server::outbound
