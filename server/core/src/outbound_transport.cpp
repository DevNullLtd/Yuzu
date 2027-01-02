/// @file outbound_transport.cpp
/// The httplib 0.59.0 outbound transport (PR 0.2): `HttplibOutboundTransport::send` and its single
/// client construction site. Interface and contract: outbound_transport.hpp. Sources: the interface
/// spec draft 2 §2.3 with the draft 2.1 amendments and rulings, and the spike verdict (run
/// h0.59.0) requirements 1-13: M4 with C5, S11, S12, S13.
///
/// ONE CALL, STEP BY STEP.
///  1. T0. D already reached: NotSent `DeadlineBeforeConnect`. Then the request is validated
///     (NotSent `InvalidRequest`); nothing below runs for an invalid request.
///  2. The destination is vetted once (`vet_delivery_destination`, bounded by min(3 s, D - now)),
///     before any client exists (R5.8). With `TransportConfig::address_rules` it is also judged
///     against this server's own addresses; a refusal logs one throttled warning with the class
///     label and no address, and when the addresses cannot be read the call is NotSent
///     `DestinationResolverBusy` and logs one throttled warning.
///  3. One guarded attempt per vetted address (at most `kMaxDeliveryConnectAddresses`), while
///     now < D. Each attempt: close guard (an unready guard, `reserved()` false, builds no client:
///     NotSent `LocalResourceUnavailable`), watchdog thread (it calls `CloseGuard::cut()` only),
///     the client, the hooks, `send()`, join the watchdog, the facts, `classify`, `mark_clean` (a
///     `Complete` call only, with the classifier's `response_complete`), then the release. Every
///     adopt after the header writer fired is refused by the guard itself (A-G4 rev 1): the
///     transport calls `mark_request_written()` on entry to the writer and has no refusal path
///     of its own for a socket. The one thing the writer does before that call is a deadline
///     check (M2): with D reached it writes nothing, never calls `mark_request_written()` and
///     the attempt ends NotSent `DeadlineDuringConnect`.
///  4. The loop advances only on `PreWriteError` that is not a local failure (R4, N6).
///  5. The result is logged (outcome, reason, guard code) and counted once.
///
/// WHAT IS SENT. The request target is the URL's path and query as `url_delivery_parts` returns
/// them (a missing path becomes "/", a fragment is dropped), not re-encoded
/// (`set_path_encode(false)`, A-PE1); httplib sends a query only when it is non-empty, so a lone
/// trailing "?" is not sent. httplib is given the vetted IP literal for a name
/// (`set_hostname_addr_map`, S11), so it never resolves; a literal host needs no map (N11).
///
/// TLS TRUST SETTINGS (`PreparedRequest::tls`, https only). A custom CA bundle replaces every other
/// trust source of the client (`configure` does not set the process-wide CA file for it, and the
/// system store is switched off): the client's store is then read back and must hold exactly the
/// bundle's certificates. The version floor is set on the client's TLS context and the result is
/// checked. Key pins use the one session verifier, which answers only "no decision" (the library's
/// chain and host name checks then run) or "rejected": it never accepts, because an accept would
/// skip those checks. Our own certificate and key, when the settings name them, come from the
/// request's identity and go onto the client's context in the same step; an identity that cannot
/// be applied is a setting that cannot be applied. A setting that cannot be applied ends the
/// attempt NotSent `LocalResourceUnavailable`, before `send`: nothing falls back to other trust,
/// and an identity that cannot be put on the context is never replaced by none. A refusal by the
/// chain, the host name, a pin or the floor ends the connection during or right after the
/// handshake, before any request byte.
///
/// OUR CERTIFICATE IS SHOWN ONLY WHEN ASKED. The certificate and key are always put on the
/// connection, but the vendor receives the certificate only when it asks for one and accepts the
/// key's signature type. A vendor that does not ask, or asks for signature types that exclude our
/// key's, is sent the request without it, and nothing here reports that. A vendor that asks during
/// the first handshake and refuses our certificate sends a TLS alert, and the transport adds no
/// rule for it: under TLS 1.2 it comes before our side of the handshake ends (NotSent, no request
/// byte); under TLS 1.3 it comes after, when the request may already be written (Ambiguous). A
/// vendor that asks later, by renegotiation under TLS 1.2, can refuse after the request was
/// written; that send is unclear.

#include "outbound_transport.hpp"

#include "outbound_client_identity.hpp"
#include "outbound_http_client.hpp"
#include "outbound_send_classify.hpp"
#include "outbound_tls.hpp"
#include "refusal_throttle.hpp"
#include "sha256_hex.hpp"

#include <httplib.h>
#include <spdlog/spdlog.h>
#include <yuzu/metrics.hpp>

#include <sys/types.h>

#include <algorithm>
#include <charconv>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

namespace yuzu::server::outbound {

namespace {

using Clock = std::chrono::steady_clock;
using std::chrono::milliseconds;

/// The receiver's response cap (owner ruling 2026-12-13: StatusOnly, one site). The ONE
/// `harden_outbound_client` call below names the same member; the lexical gate
/// (tests/test_outbound_transport_lexical.py, A-NS5) checks that the two agree.
inline constexpr OutboundBodyCap kTransportBodyCap = OutboundBodyCap::StatusOnly;
inline constexpr std::size_t kCapBytes = static_cast<std::size_t>(kTransportBodyCap);

/// EC2: the design is that a call returns by D + 500 ms; the close guard's wait is cut to it (S6).
inline constexpr milliseconds kHardEndAfterDeadline{500};
/// The lookup bound of the existing delivery sites, cut to what is left of D (spec step 2).
inline constexpr milliseconds kMaxResolveTimeout{3000};
/// The watchdog repeats its cut until it is stopped (H3:908-913).
inline constexpr milliseconds kWatchdogRepeat{50};

// ── Request validation (S9, A-NN4, A-NN6, A-NN7) ─────────────────────────────

[[nodiscard]] bool allowed_method(std::string_view m) noexcept {
    return m == "GET" || m == "POST" || m == "PUT" || m == "PATCH" || m == "DELETE" || m == "HEAD";
}

[[nodiscard]] bool ascii_iequals(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size())
        return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        const auto lo = [](char c) {
            return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
        };
        if (lo(a[i]) != lo(b[i]))
            return false;
    }
    return true;
}

/// Request headers the transport owns: Expect (E2-empty), Accept-Encoding (identity), Host (from
/// the URL), Content-Length / Transfer-Encoding (from the body) and Connection (keep-alive off).
[[nodiscard]] bool forbidden_header(std::string_view name) noexcept {
    for (const std::string_view f :
         {"Expect", "Accept-Encoding", "Host", "Content-Length", "Transfer-Encoding", "Connection"})
        if (ascii_iequals(name, f))
            return true;
    return false;
}

[[nodiscard]] bool has_cr_lf_nul(std::string_view s) noexcept {
    return s.find_first_of(std::string_view("\r\n\0", 3)) != std::string_view::npos;
}

/// A byte the request target or authority may not carry raw: controls, space, DEL and non-ASCII
/// (the target is sent as given, so it must already be percent-encoded).
[[nodiscard]] bool has_unsafe_url_byte(std::string_view s) noexcept {
    for (const char c : s) {
        const auto u = static_cast<unsigned char>(c);
        if (u <= 0x20 || u >= 0x7f)
            return true;
    }
    return false;
}

/// Where the call connects and what it asks for.
struct Target {
    std::string scheme; ///< "http" or "https"
    std::string base;   ///< scheme://host_port: the client's argument
    std::string host;   ///< bare host: the addr-map key and the vetted name
    std::string path;   ///< request target: path and query as the URL policy returns them
};

/// A-NN4: `http://` or `https://`, a host, an optional port in 1..65535, no userinfo. httplib's
/// own parser must read the same host from `base`, so the address that is vetted is the one the
/// client connects to (httplib::Client would otherwise fall back to plain HTTP on port 80, or leave
/// its implementation unset for a bad port).
[[nodiscard]] std::optional<Target> parse_target(std::string_view url) {
    if (!url.starts_with("http://") && !url.starts_with("https://"))
        return std::nullopt;
    if (has_unsafe_url_byte(url))
        return std::nullopt;
    auto parts = url_delivery_parts(url);
    if (parts.host_port.empty() || parts.host_port.find('@') != std::string::npos)
        return std::nullopt;
    Target t;
    t.scheme = parts.scheme;
    t.base = parts.scheme + "://" + parts.host_port;
    t.host = yuzu::server::detail::bare_host(parts.host_port);
    t.path = std::move(parts.path);
    if (t.host.empty() || t.path.empty() || t.path.front() != '/')
        return std::nullopt;
    httplib::detail::UrlComponents uc;
    if (!httplib::detail::parse_url(t.base, uc) || uc.host != t.host || uc.scheme != t.scheme ||
        !uc.path.empty() || !uc.query.empty())
        return std::nullopt;
    int port = 0;
    if (!uc.port.empty() && !httplib::detail::parse_port(uc.port, port))
        return std::nullopt;
    return t;
}

[[nodiscard]] bool headers_valid(const PreparedRequest& r) {
    if (has_cr_lf_nul(r.content_type) || !httplib::detail::fields::is_field_value(r.content_type))
        return false;
    for (const auto& [name, value] : r.headers) {
        if (name.empty() || has_cr_lf_nul(name) || has_cr_lf_nul(value) || forbidden_header(name))
            return false;
        if (!r.content_type.empty() && ascii_iequals(name, "Content-Type"))
            return false;
        // What httplib would refuse at write time (InvalidHeaders) is refused here, before any
        // client exists.
        if (!httplib::detail::fields::is_field_valid(name, value))
            return false;
    }
    return true;
}

// ── Results ──────────────────────────────────────────────────────────────────

[[nodiscard]] SendCore core_of(OutcomeReason r) {
    SendCore c;
    c.reason = r;
    c.outcome = outcome_of(r);
    return c;
}

// ── The per-attempt watchdog (S13 design, H3:891-936; A-NS8: SHUT_RDWR) ───────

/// Cuts the guarded socket at D and every 50 ms after, until stopped. It calls `CloseGuard::cut()`
/// and nothing else: the guard shuts the adopted socket down under its own mutex (a no-op before
/// an adopt and after the close), and never lends its descriptor number to this thread (A-G2).
/// `cut()` is read after `stop()` (the thread is joined). The caller stops it BEFORE `mark_clean`
/// and before the guard is destroyed (A-G5): a cut during or after the guard's destruction is
/// undefined behaviour.
class Watchdog {
public:
    Watchdog(Clock::time_point at, CloseGuard& guard) noexcept : at_(at), guard_(guard) {}
    ~Watchdog() { stop(); }
    Watchdog(const Watchdog&) = delete;
    Watchdog& operator=(const Watchdog&) = delete;

    /// Throws std::system_error when no thread can be created (the caller reports
    /// LocalResourceUnavailable: no client exists yet).
    void start() {
        th_ = std::thread([this] { run(); });
    }

    /// Idempotent. Must run before the facts are read and before the guard's wait (B4).
    void stop() noexcept {
        {
            std::lock_guard lk(mu_);
            done_ = true;
        }
        cv_.notify_all();
        if (th_.joinable())
            th_.join();
    }

    /// A-NB1 `watchdog_cut`: at least one shutdown was issued on an adopted socket. Read only
    /// after `stop()`.
    [[nodiscard]] bool cut() const noexcept { return cut_; }

private:
    void run() {
        std::unique_lock lk(mu_);
        if (cv_.wait_until(lk, at_, [&] { return done_; }))
            return;
        while (!done_) {
            if (guard_.cut()) {
                cut_ = true;
            }
            cv_.wait_for(lk, kWatchdogRepeat, [&] { return done_; });
        }
    }

    const Clock::time_point at_;
    CloseGuard& guard_;
    std::mutex mu_;
    std::condition_variable cv_;
    bool done_ = false;
    bool cut_ = false;
    std::thread th_;
};

// ── One attempt ──────────────────────────────────────────────────────────────

/// Read-only inputs of one call, shared by its attempts.
struct Call {
    const TransportConfig& cfg;
    const PreparedRequest& request;
    const Target& target;
    Clock::time_point t0;
    Clock::time_point deadline;
};

/// What the hooks of one attempt record. Every hook runs on the calling thread (inside `send()`);
/// only the watchdog runs elsewhere, and it touches none of this.
struct AttemptState {
    bool header_writer_fired = false;
    bool upload_progress_fired = false;
    std::size_t handed = 0;  ///< highest upload_progress `current`
    bool hook_threw = false; ///< the test seam threw (SocketOptions: caught, connect refused)
    bool handler_ran = false;
    int handler_status = 0;
    bool ack_sampled = false;
    bool unacked_zero = false;
    /// The sample found no connected socket: TCP_CLOSE, SYN_SENT or not a TCP socket.
    bool sample_closed = false;
    bool body_not_identity = false;
    bool close_delimited = false;
    /// M1: a Transfer-Encoding whose final coding is not chunked came with a Content-Length
    /// header. httplib reads the length (0: it tolerates that value) and no body byte, but under
    /// RFC 9112 6.3 the body runs to the close, so the framing is not trusted.
    bool framing_untrusted = false;
    /// M2: the header writer found D reached and wrote nothing (no `mark_request_written()`).
    bool header_refused_at_deadline = false;
    std::optional<std::uint64_t> declared_length;
    std::size_t received = 0; ///< body bytes httplib handed to the receiver
    std::string body;         ///< at most kCapBytes, identity bodies only
};

struct AttemptResult {
    SendCore core = core_of(OutcomeReason::LocalResourceUnavailable);
    ReleaseRecord release{};
    httplib::Error error = httplib::Error::Success;
    bool client_constructed = false;
    bool watchdog_cut = false;
};

/// A throw from the test seam is recorded, then propagates out of `send()` to the attempt
/// boundary (S12). httplib releases its socket on the way out (its scope guard disconnects).
void call_hook(const TransportConfig& cfg, AttemptState& st, TransportHook h) {
    if (!cfg.fault_hook)
        return;
    try {
        cfg.fault_hook(h);
    } catch (...) {
        st.hook_threw = true;
        throw;
    }
}

/// J.3 sample at the final's arrival (A-NS2: the first sample wins).
///
/// A-NS2 rev 1: "all acknowledged" is only a reading of a connected socket. The guard reports 0
/// for a socket in TCP_CLOSE (a peer reset before the sample) and for one in SYN_SENT, and for
/// no socket at all, whatever bytes were queued; none of those three is an acknowledgement, so
/// none counts as settled-zero. `ack_sampled` stays true: classify then takes its
/// body-not-acknowledged branch (FinalMidBody), the fail-closed outcome.
void sample_ack(AttemptState& st, const CloseGuard& guard) noexcept {
    if (st.ack_sampled)
        return;
    const UnackedReading u = read_unacked_payload(guard.fd());
    st.ack_sampled = true;
    st.sample_closed = u.no_socket || never_connected(u.state);
    st.unacked_zero = u.settled && u.value == 0 && !st.sample_closed;
}

[[nodiscard]] std::optional<std::uint64_t> content_length(const httplib::Response& r) {
    if (!r.has_header("Content-Length"))
        return std::nullopt;
    const std::string v = r.get_header_value("Content-Length");
    std::uint64_t n = 0;
    const auto [end, ec] = std::from_chars(v.data(), v.data() + v.size(), n);
    if (ec != std::errc{} || end != v.data() + v.size())
        return std::nullopt;
    return n;
}

void prepare_request(const Call& call, httplib::Request& req) {
    const auto& r = call.request;
    req.method = r.method;
    req.path = call.target.path;
    for (const auto& [name, value] : r.headers)
        req.headers.emplace(name, value);
    if (!r.content_type.empty())
        req.set_header("Content-Type", r.content_type);
    // E2-empty: an empty Expect field line, so httplib never adds `Expect: 100-continue` itself
    // (>= 1024 B) and never takes the Expect path (M3 is not used).
    req.set_header("Expect", "");
    req.body = r.body;
    // S12 / B3: the max timeout counts from the call's entry, every attempt included. The
    // send(Request&, ...) path never sets it (verdict requirement 3).
    req.start_time_ = call.t0;
}

void install_request_hooks(const Call& call, httplib::Request& req, AttemptState& st,
                           const CloseGuard& guard) {
    const TransportConfig& cfg = call.cfg;
    req.upload_progress = [&cfg, &st](std::size_t current, std::size_t /*total*/) {
        st.upload_progress_fired = true;
        call_hook(cfg, st, TransportHook::UploadProgress);
        st.handed = std::max(st.handed, current);
        return true;
    };
    req.response_handler = [&cfg, &st, &guard](const httplib::Response& r) {
        call_hook(cfg, st, TransportHook::ResponseHandler);
        sample_ack(st, guard);
        st.handler_ran = true;
        st.handler_status = r.status;
        st.body_not_identity = !response_is_identity_encoded(r); // S8, on every status
        // httplib frames a chunked body by its chunks and ignores Content-Length (it tolerates a
        // `Content-Length: 0` beside chunked), so no length is declared for it (L1).
        const bool chunked = httplib::detail::is_chunked_transfer_encoding(r.headers);
        st.declared_length = chunked ? std::nullopt : content_length(r);
        st.close_delimited = !r.has_header("Content-Length") && !chunked;
        // M1: httplib 0.59.0 refuses a Transfer-Encoding with a Content-Length above 0, except for
        // a 304 (Error::Read from has_conflicting_content_length, httplib.h:8472-8481 and
        // 16356-16363), before this handler runs, but lets a Content-Length of 0 through and then
        // reads no body byte (read_content takes the length branch, httplib.h:8573-8580). Under
        // RFC 9112 6.3 a response whose final coding is not chunked runs to the close, so what
        // httplib read as an empty body is not known to be one: the response is not complete
        // (`gather_facts`).
        st.framing_untrusted =
            !chunked && r.has_header("Transfer-Encoding") && r.has_header("Content-Length");
        if (st.declared_length && !st.body_not_identity)
            st.body.reserve(
                static_cast<std::size_t>(std::min<std::uint64_t>(*st.declared_length, kCapBytes)));
        return true; // the status is kept whatever the body does
    };
    // The cap itself is enforced by httplib (harden_outbound_client); this receiver only keeps
    // the bytes, and always lets the read finish (A-NB2b: a non-identity body is discarded).
    req.content_receiver = [&cfg, &st](const char* data, std::size_t len, std::size_t /*off*/,
                                       std::size_t /*total*/) {
        call_hook(cfg, st, TransportHook::ContentReceiver);
        st.received += len;
        if (!st.body_not_identity && st.body.size() < kCapBytes)
            st.body.append(data, std::min(len, kCapBytes - st.body.size()));
        return true;
    };
}

// ── TLS trust settings ───────────────────────────────────────────────────────

/// The certificates of a client's trust store, as the library lists them. Each is freed when this
/// goes out of scope. The list has room for the most certificates a bundle may hold before the
/// library fills it, so a store loaded from a bundle never grows the list; the default constructor
/// is delegated to, so the destructor also runs if the list does grow and cannot.
class StoreCerts {
public:
    StoreCerts() = default;
    explicit StoreCerts(httplib::tls::ctx_t ctx) : StoreCerts() {
        certs_.reserve(kMaxCaCertificates);
        (void)httplib::tls::get_ca_certs(ctx, certs_);
    }
    ~StoreCerts() {
        for (const auto cert : certs_)
            httplib::tls::free_cert(cert);
    }
    StoreCerts(const StoreCerts&) = delete;
    StoreCerts& operator=(const StoreCerts&) = delete;
    [[nodiscard]] const std::vector<httplib::tls::cert_t>& certs() const noexcept { return certs_; }

private:
    std::vector<httplib::tls::cert_t> certs_;
};

/// Does the trust store of `ctx` hold exactly the certificates of `bundle`, and nothing else? The
/// library ignores a failed load, so the store is read back rather than trusted.
[[nodiscard]] bool store_holds_exactly(httplib::tls::ctx_t ctx, std::string_view bundle) {
    const auto expected = describe_ca_bundle(bundle);
    if (expected.empty())
        return false;
    std::set<std::string> want;
    for (const auto& e : expected)
        want.insert(e.sha256);
    const StoreCerts held(ctx);
    std::set<std::string> have;
    for (const auto cert : held.certs()) {
        std::vector<unsigned char> der;
        if (!httplib::tls::get_cert_der(cert, der))
            return false;
        // `unsigned char` bytes viewed as `char`: the view ends with `der`.
        const auto digest = yuzu::server::sha256_hex(
            std::string_view(reinterpret_cast<const char*>(der.data()), der.size()));
        if (!digest)
            return false;
        have.insert(*digest);
    }
    return have == want;
}

[[nodiscard]] std::optional<httplib::tls::Version> floor_version(TlsFloor floor) noexcept {
    if (floor == TlsFloor::Tls12)
        return httplib::tls::Version::TLS1_2;
    if (floor == TlsFloor::Tls13)
        return httplib::tls::Version::TLS1_3;
    return std::nullopt;
}

/// Applies the request's TLS settings to a client built for an https target. False when any of
/// them cannot be applied; the attempt then ends before `send` and nothing falls back to other
/// trust. The pin list is read by the verifier for as long as the client lives: it belongs to the
/// request, which outlives every attempt.
[[nodiscard]] bool apply_tls(httplib::Client& cli, const Call& call) noexcept {
    try {
        const TlsSettings& tls = *call.request.tls;
        const auto ctx = cli.tls_context();
        if (ctx == nullptr)
            return false;
        if (!tls.ca_pem.empty()) {
            cli.enable_system_ca(false);
            cli.load_ca_cert_store(tls.ca_pem.data(), tls.ca_pem.size());
            if (!store_holds_exactly(ctx, tls.ca_pem))
                return false;
        }
        const auto version = floor_version(tls.min_version);
        if (!version || !httplib::tls::set_min_version(ctx, *version))
            return false;
        // Our certificate and key: an identity that cannot be put on the context ends the attempt.
        if (call.request.client_identity &&
            !apply_client_identity(static_cast<ssl_ctx_st*>(ctx), *call.request.client_identity))
            return false;
        if (!tls.spki_pins.empty()) {
            // The only session verifier of this file. It answers "no decision" (the library's
            // chain and host name checks then run) or "rejected", never an accept.
            cli.set_session_verifier([&pins = tls.spki_pins, host = url_log_host(call.request.url)](
                                         httplib::tls::session_t session) {
                if (peer_key_is_pinned(static_cast<const ssl_st*>(session), pins))
                    return httplib::SSLVerifierResponse::NoDecisionMade;
                spdlog::warn("OutboundTransport: send to {}: no key pin matched the server "
                             "certificate",
                             host);
                return httplib::SSLVerifierResponse::CertificateRejected;
            });
        }
        return true;
    } catch (...) {
        return false;
    }
}

/// Every setter of the tested surface (spec §2.3 step 4b) other than the construction-site three.
/// False when the request's TLS settings cannot be applied: no socket exists then.
[[nodiscard]] bool configure(httplib::Client& cli, const Call& call, const std::string& ip,
                             AttemptState& st, CloseGuard& guard) {
    const TransportConfig& cfg = call.cfg;
    cli.set_follow_location(false); // EC1
    cli.set_compress(false);        // S3
    cli.set_keep_alive(false);      // S5
    cli.set_tcp_nodelay(cfg.tcp_nodelay);
    // S6: whole seconds >= 1 (transport_config_error). The deadline is the watchdog's.
    cli.set_connection_timeout(
        static_cast<time_t>(
            std::chrono::duration_cast<std::chrono::seconds>(cfg.connect_timeout).count()),
        0);
    cli.set_read_timeout(cfg.read_timeout);
    cli.set_write_timeout(cfg.write_timeout);
    // S12: the TOTAL from T0 (B3), rounded up so httplib's own bound never ends before D.
    cli.set_max_timeout(
        static_cast<time_t>(std::chrono::ceil<milliseconds>(call.deadline - call.t0).count()));
    // S9: verification on; the TLS 1.2 floor is 0.59.0's default (N4).
    cli.enable_server_certificate_verification(true);
    cli.enable_server_hostname_verification(true);
    // The process-wide CA file is a test seam; a connection's own bundle replaces it.
    const bool tls_applies = call.target.scheme == "https" && call.request.tls.has_value();
    const bool own_ca = tls_applies && !call.request.tls->ca_pem.empty();
    if (!own_ca && !cfg.ca_cert_path.empty())
        cli.set_ca_cert_path(cfg.ca_cert_path);
    if (tls_applies && !apply_tls(cli, call))
        return false;
    // S11: a name connects to its vetted address only; a literal needs no map (N11).
    if (!ip.empty())
        cli.set_hostname_addr_map({{call.target.host, ip}});

    // After socket(), before connect(): every socket goes to the guard. The reconnect refusal (M4)
    // is the guard's alone (A-G4 rev 1): once the header writer below has called
    // `mark_request_written()`, `adopt` refuses every later socket (an AF_UNIX socket is put under
    // the library's number, so its connect fails) and records `resend_refused`. A refused adopt
    // never reads as NotSent: `exchange` takes the record's flags into the facts.
    cli.set_socket_options([&cfg, &st, &guard](socket_t sock) {
        if (cfg.fault_hook) {
            try {
                cfg.fault_hook(TransportHook::SocketOptions);
            } catch (...) {
                // G5: httplib does not hold this descriptor yet, so the throw must not leave
                // here. The connect is refused through the guard (test seam only: the call ends
                // as ExceptionDuringSend, the record's flags are not read) and the throw is
                // reported after send() returns.
                st.hook_threw = true;
                guard.mark_request_written();
                (void)guard.adopt(sock);
                return;
            }
        }
        (void)guard.adopt(sock); // false: refused or failed; the record says which (see exchange)
    });

    // M2: with D reached the head is not written. The writer fills httplib's buffer and httplib
    // flushes it to the socket right after the writer returns, so this check is the last one before
    // the first request byte; the watchdog covers the rest. Returning -1 makes httplib fail the
    // request locally with Error::Write, writing no request byte and reading no response
    // (httplib.h:12639-12652, 15996-16004, 16271-16280). `exchange` then reports NotSent
    // `DeadlineDuringConnect`. The check comes before `mark_request_written()` and the flag below,
    // so a refused write leaves `header_writer_fired` false and the guard unmarked.
    //
    // C5: otherwise the flag is set on ENTRY, before a byte is written (A-NN8: the writer writes
    // the head), and so is the guard's note that the request may now be on the wire (A-G4 rev 1).
    cli.set_header_writer([&cfg, &st, &guard, deadline = call.deadline](
                              httplib::Stream& s, httplib::Headers& headers) -> ssize_t {
        if (Clock::now() >= deadline) {
            st.header_refused_at_deadline = true;
            return -1;
        }
        guard.mark_request_written();
        st.header_writer_fired = true;
        call_hook(cfg, st, TransportHook::HeaderWriter);
        ssize_t n = 0;
        std::string line;
        for (const auto& [name, value] : headers) {
            line.assign(name).append(": ").append(value).append("\r\n");
            const auto w = s.write(line.data(), line.size());
            if (w < 0)
                return w;
            n += w;
        }
        const auto w = s.write("\r\n", 2);
        if (w < 0)
            return w;
        return n + w;
    });

    // S3 / requirement 9: the transport is the only logger installer on a client it just built
    // (harden_outbound_client installs none). httplib logs a completed response, 204 and HEAD
    // included, where response_handler does not run; the sample is taken only then (A-NS2).
    cli.set_logger([&cfg, &st, &guard](const httplib::Request&, const httplib::Response& r) {
        call_hook(cfg, st, TransportHook::Logger);
        if (st.handler_ran)
            return;
        sample_ack(st, guard);
        st.body_not_identity = !response_is_identity_encoded(r);
    });
    return true;
}

/// A-NS0: the ONE place httplib's status becomes `SendFacts::status`. httplib's "no status" is -1
/// (`Response::status` default); any value below 100 is no status either. Both are stored as 0,
/// the only value classify step 1 turns into NotSent, so a pre-write failure stays PreWriteError.
/// A value of 100 or more is kept as read: whether it is final and complete is classify's rule
/// (`response_complete` needs 200 or more, A-S4 rev 3), not the transport's.
[[nodiscard]] constexpr int status_fact(int httplib_status) noexcept {
    return httplib_status < 100 ? 0 : httplib_status;
}

/// The facts, gathered after the watchdog is joined (B4). `rec` is the guard's record: the
/// refusals it made are request-thread events, complete once `send()` has returned.
[[nodiscard]] SendFacts gather_facts(const Call& call, const AttemptState& st,
                                     const ReleaseRecord& rec, bool send_ok, httplib::Error err,
                                     const httplib::Response& res, bool watchdog_cut) {
    SendFacts f;
    f.send_ok = send_ok;
    f.error = err;
    f.header_writer_fired = st.header_writer_fired;
    f.upload_progress_fired = st.upload_progress_fired;
    // A-G4 rev 1: the guard refused a socket because the request may have left. Never NotSent.
    f.reconnect_refused = rec.resend_refused;
    f.deadline_fired = !send_ok && Clock::now() >= call.deadline;
    f.watchdog_cut = watchdog_cut;
    f.body_close_delimited = st.handler_ran && st.close_delimited;
    // S2: the handler's status, else what httplib read (204 / HEAD / a read after a failed write).
    f.status = status_fact(st.handler_ran ? st.handler_status : res.status);
    const std::size_t body_size = call.request.body.size();
    f.request_body_empty = body_size == 0;
    // An empty body has nothing to hand over, so it counts as handed once the request head may
    // have left (the header writer ran); before that nothing has been handed, and a pre-write
    // failure (a refused connect) of a GET or a DELETE stays NotSent (classify step 1).
    f.body_handed = f.request_body_empty ? st.header_writer_fired : st.handed >= body_size;
    f.ack_sampled = st.ack_sampled;
    f.unacked_zero_at_final = st.unacked_zero;
    if (!send_ok && st.handler_ran) {
        // A-NN2: a declared length over the cap, or, only when no length was declared (chunked or
        // close-delimited), the read refused within one receive buffer of the cap (httplib refuses
        // the read that would pass it). A length at or under the cap promises no byte past it, so
        // a failure near the cap is a truncation or a read failure there (L1).
        const std::size_t got = std::min(st.received, kCapBytes);
        f.body_over_cap = (st.declared_length && *st.declared_length > kCapBytes) ||
                          (!st.declared_length && err == httplib::Error::Read &&
                           kCapBytes - got < CPPHTTPLIB_RECV_BUFSIZ);
        f.body_truncated =
            !f.body_over_cap && st.declared_length && st.received < *st.declared_length;
        f.body_read_failed = !f.body_over_cap && !f.body_truncated;
    }
    // M1: the length and the coding disagree about where the body ends, so even a `true` from
    // send() does not make the response complete. The facts read as an unreadable body, so the
    // outcome matches what httplib's own refusal of a conflicting length gives (after a 2xx on a
    // request with no body to hand over: SuccessBodyReadFailed; any other status:
    // ErrorNotAllowListed).
    if (st.framing_untrusted)
        f.body_read_failed = true;
    f.body_not_identity = st.body_not_identity;
    return f;
}

/// The client scope: construction, configuration, send, facts, core, and (success only) the
/// guard's mark_clean. The client is destroyed when this returns, before the guard is released
/// (J.5, A-NN10).
void exchange(const Call& call, const std::string& ip, CloseGuard& guard, Watchdog& wd,
              const ReleaseRecord& rec, AttemptResult& out) {
    AttemptState st;
    httplib::Request req;
    httplib::Response res;
    httplib::Error err = httplib::Error::Success;
    prepare_request(call, req);
    install_request_hooks(call, req, st, guard);

    out.client_constructed = true;
    httplib::Client cli(call.target.base);
    harden_outbound_client(cli, OutboundBodyCap::StatusOnly);
    cli.set_path_encode(false); // A-PE1: the target is already encoded; send it as given
    if (!configure(cli, call, ip, st, guard)) {
        // No socket exists yet: nothing was sent, and the settings are not dropped.
        spdlog::warn("OutboundTransport: send to {}: the TLS trust settings could not be applied",
                     url_log_host(call.request.url));
        out.core = core_of(OutcomeReason::LocalResourceUnavailable);
        return;
    }

    bool send_ok = false;
    bool threw = false;
    try {
        send_ok = cli.send(req, res, err); // S1: send(Request&, Response&, Error&) only
    } catch (...) {
        threw = true;
    }
    wd.stop(); // B4: no fact may change after this
    out.error = err;
    out.watchdog_cut = wd.cut();

    if (threw || st.hook_threw) {
        out.core = core_of(OutcomeReason::ExceptionDuringSend); // S12: no facts after a throw
        return;
    }
    // A-NN3 / A-S2b: a socket the guard could not hold (its dup failed) is a local failure, but
    // only while no request byte can have left. Once the header writer fired, classify's normal
    // result stands. A refused RESEND (`resend_refused`) is not this: it goes to classify as
    // `reconnect_refused` and is never NotSent.
    if (rec.adopt_failed && !st.header_writer_fired) {
        out.core = core_of(OutcomeReason::LocalResourceUnavailable);
        return;
    }
    // M2: the header writer found D reached and wrote nothing. httplib failed the request locally
    // (Error::Write, no response read), so this is not a classifier case: no request byte was
    // written and `mark_request_written()` was never called.
    if (st.header_refused_at_deadline) {
        out.core = core_of(OutcomeReason::DeadlineDuringConnect);
        return;
    }
    const SendFacts f = gather_facts(call, st, rec, send_ok, err, res, out.watchdog_cut);
    SendCore core = core_of(classify(f));
    core.status = f.status;
    core.response_headers.reserve(res.headers.size());
    for (const auto& [name, value] : res.headers)
        core.response_headers.emplace_back(name, value);
    core.body_not_identity = st.body_not_identity;
    if (!st.body_not_identity)
        core.response_body = std::move(st.body);
    out.core = std::move(core); // R7: complete before the guard decides anything

    // A socket the acknowledgement sample found in TCP_CLOSE (a reset before the sample), in
    // SYN_SENT or not a TCP socket reads 0 unacknowledged bytes whatever was queued, and the guard
    // would label its release CLEAN_IMMEDIATE (0.2a follow-up). That reading is no acknowledgement,
    // so no CLEAN close is asked for then: the release stays abortive (`NotMarked`) and the
    // outcome, already fixed, does not change. The state is the one the sample read, before the
    // library closed its socket: after that close TCP_CLOSE is also what an orderly close ends in
    // (our FIN acknowledged), so a reading taken here could not tell the two apart. A reset that
    // arrives after the sample is not seen by this check.
    if (out.core.reason == OutcomeReason::Complete && !st.sample_closed) {
        // The watchdog is joined (above). A-G6: the guard refuses CLEAN unless the classifier's own
        // `response_complete` holds, so the real value is passed, not a constant.
        (void)guard.mark_clean(DrainParams{.send_ok = send_ok,
                                           .response_complete = response_complete(f),
                                           .body_handed = f.body_handed,
                                           .d_drain = call.cfg.d_drain,
                                           .hard_end = call.deadline + kHardEndAfterDeadline});
    }
}

/// One guarded attempt (spec step 4a-g). The record is complete when this returns.
[[nodiscard]] AttemptResult run_attempt(const Call& call, const std::string& ip) {
    AttemptResult out;
    ReleaseRecord rec;
    {
        CloseGuard guard(rec); // declared before the client: destroyed after it on every path
        if (guard.reserved()) {
            Watchdog wd(call.deadline, guard);
            bool started = false;
            try {
                wd.start();
                started = true;
            } catch (const std::system_error&) {
                // No watchdog thread: no client is constructed (S4).
            }
            if (started) {
                try {
                    exchange(call, ip, guard, wd, rec, out);
                } catch (...) {
                    // A throw outside send() (an allocation while configuring): the client, if
                    // any, is already destroyed by the unwinding.
                    out.core =
                        core_of(out.client_constructed ? OutcomeReason::ExceptionDuringSend
                                                       : OutcomeReason::LocalResourceUnavailable);
                }
                wd.stop();
            }
        }
        // J.5: the client of this attempt was destroyed when exchange() returned (and with
        // keep-alive off httplib closed its socket before send() returned), so the library's
        // descriptor is closed before the guard releases its dup. The guard records the check.
        guard.release([]() noexcept {});
    }
    out.release = rec;
    return out;
}

// ── The call ─────────────────────────────────────────────────────────────────

void log_result(const PreparedRequest& request, const SendResult& r) {
    const auto level =
        r.core.outcome == SendOutcome::Definite ? spdlog::level::debug : spdlog::level::info;
    spdlog::log(level,
                "OutboundTransport: send to {}: outcome {} reason {} status {} attempts {} "
                "release {} annotation {} drain {}",
                url_log_host(request.url),
                kSendOutcomeLabels[static_cast<std::size_t>(r.core.outcome)],
                reason_name(r.core.reason), r.core.status, static_cast<int>(r.attempts),
                clean_reason_name(r.release.decision.reason), annotation_name(r.release.annotation),
                drain_end_name(r.release.drain_end));
    // A-G7: the guard could not put its refusal socket under the library's and shut the socket
    // down instead (that result is not checked). Treated as: no request byte can leave, a
    // connection may exist. The outcome is classified as usual and the metric is not labelled by
    // it; this warning and `SendResult::release` (the last attempt's record) are the record.
    if (r.release.refusal_failed)
        spdlog::warn("OutboundTransport: send to {}: the guard's refusal failed (errno {}) and it "
                     "shut the library's socket down instead: treated as no request byte can "
                     "leave, a connection may exist",
                     url_log_host(request.url), r.release.refusal_errno);
    // TCP_INFO figures: debug only.
    spdlog::debug("OutboundTransport: release detail: abortive {} unacked_at_mark {} recvq_at_mark "
                  "{} wait_us {} drained {}",
                  r.release.abortive, r.release.decision.at_mark.value,
                  r.release.decision.recvq_at_mark, r.release.decision.wait.count(),
                  r.release.drained);
}

/// One warning per destination host text per window (the refusal throttle of the delivery
/// callers). It names the host as `url_log_host` shows it and no address.
void warn_own_addresses_unknown(std::string_view url) {
    static RefusalThrottle throttle;
    const std::string host = url_log_host(url);
    if (throttle.admit(static_cast<std::int64_t>(std::hash<std::string>{}(host))))
        spdlog::warn("OutboundTransport: send to {}: this server's network interfaces could not "
                     "be read; nothing was sent and the send may be retried",
                     host);
}

/// The same throttle for a refused destination. It names the closed class label and no address.
void warn_destination_refused(std::string_view url, const char* refused_class) {
    static RefusalThrottle throttle;
    const std::string host = url_log_host(url);
    if (throttle.admit(static_cast<std::int64_t>(std::hash<std::string>{}(host))))
        spdlog::warn("OutboundTransport: send to {}: destination refused ({}); nothing was sent",
                     host, refused_class);
}

void send_call(const TransportConfig& cfg, const net::LookupFn& lookup,
               const std::shared_ptr<net::ResolverPool>& pool, const PreparedRequest& request,
               Deadline deadline, SendResult& out) {
    const auto t0 = Clock::now();
    if (t0 >= deadline.at) {
        out.core = core_of(OutcomeReason::DeadlineBeforeConnect);
        return;
    }
    const auto target = parse_target(request.url);
    if (!target || !allowed_method(request.method) || !headers_valid(request) ||
        (target->scheme == "https" &&
         !client_identity_present(request.tls, request.client_identity))) {
        out.core = core_of(OutcomeReason::InvalidRequest);
        return;
    }

    // Step 2: vet once, before any client (R5.8). The bound is rounded up, so a lookup cut by
    // the deadline returns at or after D and reads as DeadlineBeforeConnect (N2).
    const auto left = std::chrono::ceil<milliseconds>(deadline.at - Clock::now());
    const auto vetted =
        vet_delivery_destination(request.url, request.policy, std::min(kMaxResolveTimeout, left),
                                 lookup, pool, cfg.address_rules.get());
    switch (vetted.verdict) {
    case DestinationVerdict::Refused:
        warn_destination_refused(request.url, vetted.refused_class);
        out.core = core_of(OutcomeReason::DestinationRefused);
        return;
    case DestinationVerdict::OwnAddressesUnknown:
        warn_own_addresses_unknown(request.url);
        out.core = core_of(OutcomeReason::DestinationResolverBusy);
        return;
    case DestinationVerdict::ResolverBusy:
        out.core = core_of(OutcomeReason::DestinationResolverBusy);
        return;
    case DestinationVerdict::Unresolved:
        out.core = core_of(Clock::now() >= deadline.at ? OutcomeReason::DeadlineBeforeConnect
                                                       : OutcomeReason::DestinationUnresolved);
        return;
    case DestinationVerdict::Allow:
        break;
    }
    if (Clock::now() >= deadline.at) {
        out.core = core_of(OutcomeReason::DeadlineBeforeConnect);
        return;
    }

    // Step 3: a literal host is one target with no map.
    std::vector<std::string> targets =
        vetted.pinned_ips.empty() ? std::vector<std::string>{std::string{}} : vetted.pinned_ips;
    if (targets.size() > kMaxDeliveryConnectAddresses) {
        spdlog::warn("OutboundTransport: {} vetted addresses for {}, trying the first {} only",
                     targets.size(), url_log_host(request.url), kMaxDeliveryConnectAddresses);
        targets.resize(kMaxDeliveryConnectAddresses);
    }

    const Call call{cfg, request, *target, t0, deadline.at};
    std::optional<AttemptResult> last;
    for (const auto& ip : targets) {
        if (Clock::now() >= deadline.at)
            break;
        AttemptResult a = run_attempt(call, ip);
        if (a.client_constructed)
            ++out.attempts;
        const bool advance =
            a.core.reason == OutcomeReason::PreWriteError && !local_failure(a.error);
        last = std::move(a);
        if (!advance)
            break;
    }
    if (!last) {
        out.core = core_of(OutcomeReason::DeadlineBeforeConnect);
        return;
    }
    // A-NN1 / A-NN1b: the loop ended on a pre-write error the watchdog cut.
    if (last->core.reason == OutcomeReason::PreWriteError && last->watchdog_cut)
        last->core = core_of(OutcomeReason::DeadlineDuringConnect);
    out.core = std::move(last->core);
    out.release = last->release;
}

} // namespace

std::string_view transport_config_error(const TransportConfig& cfg) noexcept {
    using std::chrono::seconds;
    if (cfg.connect_timeout < seconds(1))
        return "connect_timeout must be at least 1 s";
    if (cfg.connect_timeout % seconds(1) != milliseconds(0))
        return "connect_timeout must be a whole number of seconds";
    if (cfg.read_timeout <= milliseconds(0))
        return "read_timeout must be positive";
    if (cfg.write_timeout <= milliseconds(0))
        return "write_timeout must be positive";
    if (cfg.d_drain < milliseconds(0))
        return "d_drain must not be negative";
    return {};
}

void seed_outbound_send_outcome_metrics(yuzu::MetricsRegistry& metrics) {
    metrics.describe(kSendOutcomesMetric,
                     "Outbound HTTP transport sends by outcome: not_sent (no request byte can have "
                     "left), ambiguous, definite (a complete response) or effect_assumed (a 2xx "
                     "was read but the response did not complete)",
                     "counter");
    for (const char* label : kSendOutcomeLabels)
        (void)metrics.counter(kSendOutcomesMetric, {{kSendOutcomesLabel, label}});
}

HttplibOutboundTransport::HttplibOutboundTransport(TransportConfig cfg, net::LookupFn lookup,
                                                   std::shared_ptr<net::ResolverPool> pool,
                                                   yuzu::MetricsRegistry* metrics)
    : cfg_(std::move(cfg)), lookup_(std::move(lookup)),
      pool_(pool ? std::move(pool) : delivery_resolver_pool()), metrics_(metrics) {
    if (const auto e = transport_config_error(cfg_); !e.empty())
        throw std::invalid_argument(std::string(e));
    if (metrics_)
        seed_outbound_send_outcome_metrics(*metrics_);
}

HttplibOutboundTransport::~HttplibOutboundTransport() = default;

SendResult HttplibOutboundTransport::send(const PreparedRequest& request, Deadline deadline) {
    SendResult out;
    try {
        send_call(cfg_, lookup_, pool_, request, deadline, out);
    } catch (...) {
        // Outside any attempt (vetting, planning), or a throw run_attempt does not catch (it
        // catches only std::system_error from Watchdog::start(), and what exchange() throws).
        // No attempt counted a client: local_resource_unavailable (not_sent); else ambiguous.
        out.core = core_of(out.attempts > 0 ? OutcomeReason::ExceptionDuringSend
                                            : OutcomeReason::LocalResourceUnavailable);
    }
    log_result(request, out);
    if (metrics_)
        metrics_
            ->counter(kSendOutcomesMetric,
                      {{kSendOutcomesLabel,
                        kSendOutcomeLabels[static_cast<std::size_t>(out.core.outcome)]}})
            .increment();
    return out;
}

} // namespace yuzu::server::outbound
