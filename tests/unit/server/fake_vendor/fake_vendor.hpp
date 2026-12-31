#pragma once

/// @file fake_vendor.hpp
/// Fake vendor base fixture: a scripted loopback HTTP / HTTPS server for the PR 0.2 outbound
/// transport tests (requirement R5.3). Linux only, like the server (ADR-0035).
///
/// WHAT IT IS FOR. Tests of the outbound transport point a client at a `Listener` and script what
/// the server does on each accepted connection: how much it reads, how long it waits, and then how
/// it answers, closes (FIN, TLS close_notify) or resets (RST). After the exchange the test reads
/// the server-side ground truth (`ConnectionRecord`): connections accepted, application bytes
/// received (after TLS decryption), whether a full request head and body arrived, the heads
/// themselves, whether a TLS handshake completed and which alert the client sent. The client's own
/// view is never the evidence: the ground truth is what reached the server.
///
/// WHY RAW SOCKETS AND OPENSSL, NOT httplib::Server: the fault paths need control httplib::Server
/// does not give: an RST in the middle of a request, a read that is held, a head read without the
/// body, a dripped or endless response. The behaviour is ported from the PR 0.2 spike's fake
/// servers (the spike's code is not in this repository), not invented.
/// This fixture does not depend on the transport under test.
///
/// SIGPIPE. Every Listener constructor sets SIGPIPE to SIG_IGN process-wide
/// (`ignore_sigpipe_process_wide`), exactly what httplib::Server's constructor already does in this
/// binary, so neither the fixture nor a transport writing to a closed fixture socket can kill the
/// test process. That is a process-wide change of signal disposition, made by every Listener
/// constructor and left in place. The fixture threads also block SIGPIPE for themselves.
///
/// THREADING. One accept thread per listener plus one thread per accepted connection. No Catch2
/// assertion runs on those threads; the test thread reads snapshots (`connections()`), which are
/// copied under the listener's mutex. Every wait has a timeout. The server-side loops check the
/// stop flag between waits, and the read, write, drip and hold loops are bounded by
/// `ListenerOptions::connection_cap`. Each wait is bounded: the loops poll or sleep in slices of at
/// most 20 ms; a blocking socket or TLS call on an accepted socket (::send, SSL_write,
/// SSL_accept, SSL_shutdown) by that socket's 50 ms send and receive timeouts; and a few waits are
/// longer: the ClientHello read of the DripServerHello handshake fault (one poll of up to 2 s,
/// also ended by `stop()`'s socket shutdown), the wait of up to 1 s for the accept loop to close
/// the listening socket when a script asks for that, and `send_close_notify` (up to 50 rounds of
/// one SSL_shutdown call and a poll of at most 20 ms, with no stop-flag check on the way round).
/// `stop()` shuts every live socket down (SHUT_RDWR), waits at most `stop_join_timeout` and
/// detaches a thread that has not finished by then (memory-safe: each thread holds the shared
/// state, and the detach is reported on stderr, with `stop()` returning false), so a failing test
/// cannot hang the binary in teardown.
///
/// TLS PKI. Generated at test time, never read from the repository (`make_test_pki`): a CA and
/// leaves built with the server's own x509_ca primitives, through `gwpeer::make_ca`
/// (tests/unit/server/gateway_peer_test_pki.hpp). EC P-256 leaves, valid for one day. The CA is
/// also written to a per-process temp file (`TestPki::ca_path`, `yuzu_test_` prefix) for clients
/// that take a CA file path; the file is removed when the last copy of the TestPki goes away.

#include <signal.h>
#include <unistd.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace yuzu::test::fake_vendor {

namespace detail {
struct ListenerCore;
struct TempFileGuard;
} // namespace detail

using Ms = std::chrono::milliseconds;
using Clock = std::chrono::steady_clock;

/// The most request-body bytes a `ConnectionRecord` keeps in `request_body`.
inline constexpr std::size_t kMaxRecordedBody = 16 * 1024;

/// A move-only owner of one POSIX descriptor: closed exactly once, by `reset()` or the destructor.
/// File-local to the test fixtures (the agent-side `ScopedFd` is not reachable from the server
/// tests). `release()` hands the number to the caller, who must name its new owner at once.
class OwnedFd {
public:
    OwnedFd() noexcept = default;
    explicit OwnedFd(int fd) noexcept : fd_(fd) {}
    OwnedFd(const OwnedFd&) = delete;
    OwnedFd& operator=(const OwnedFd&) = delete;
    OwnedFd(OwnedFd&& o) noexcept : fd_(o.release()) {}
    OwnedFd& operator=(OwnedFd&& o) noexcept {
        if (this != &o)
            reset(o.release());
        return *this;
    }
    ~OwnedFd() { reset(); }

    [[nodiscard]] int get() const noexcept { return fd_; }
    [[nodiscard]] bool valid() const noexcept { return fd_ >= 0; }
    [[nodiscard]] int release() noexcept {
        const int f = fd_;
        fd_ = -1;
        return f;
    }
    /// Closes the held descriptor (if any) and takes `fd` (or none).
    void reset(int fd = -1) noexcept {
        if (fd_ >= 0)
            ::close(fd_);
        fd_ = fd;
    }

private:
    int fd_ = -1;
};

/// The name the valid leaf is issued for (RFC 6761 reserves `.test`). Clients map it to
/// 127.0.0.1 themselves (for httplib: `set_hostname_addr_map`); no resolver is involved.
inline constexpr const char* kTestHostname = "vendor.test";
/// The only name in the hostname-mismatch leaf (no IP SAN either).
inline constexpr const char* kMismatchHostname = "not-the-vendor.test";
/// The cloud metadata URL a hostile 3xx points at (test T6).
inline constexpr const char* kMetadataUrl = "http://169.254.169.254/latest/meta-data/";

// ── Test PKI ─────────────────────────────────────────────────────────────────

struct TestPki {
    std::string ca_pem; ///< the trust anchor a verifying client loads
    /// SAN DNS `vendor.test`, `localhost`; SAN IP 127.0.0.1; issued by `ca_pem`.
    std::string leaf_cert_pem, leaf_key_pem;
    /// SAN DNS `not-the-vendor.test` only; issued by `ca_pem` (trusted, wrong name).
    std::string mismatch_cert_pem, mismatch_key_pem;
    /// An unrelated CA, never given to clients, and a leaf it issued with the valid leaf's SANs.
    std::string untrusted_ca_pem;
    std::string untrusted_cert_pem, untrusted_key_pem;
    /// `ca_pem` written to a temp file, for a client configured with a CA file path
    /// (`ca_cert_path`). Lives as long as any copy of this TestPki.
    std::string ca_path;
    std::shared_ptr<const detail::TempFileGuard> ca_file_guard;
};

/// signal(SIGPIPE, SIG_IGN). Called by every Listener constructor; idempotent.
void ignore_sigpipe_process_wide();

/// Builds a fresh PKI. Call it on the test thread (it uses Catch2 REQUIRE through
/// gwpeer::make_ca); throws std::runtime_error when a leaf cannot be issued.
[[nodiscard]] TestPki make_test_pki();
/// One PKI per test process, built on first use (thread-safe static initialisation).
[[nodiscard]] const TestPki& shared_test_pki();

/// What the TLS listener presents and which protocol versions it allows.
enum class TlsProfile {
    Valid,            ///< valid leaf; TLS 1.2 and up (max: ListenerOptions::tls_max_version)
    Untrusted,        ///< leaf from the untrusted CA (T2a)
    HostnameMismatch, ///< trusted leaf for the wrong name (T2b)
    Tls10Only,        ///< valid leaf; min = max = TLS 1.0, cipher list `DEFAULT:@SECLEVEL=0` (T2d)
    Tls11Only,        ///< valid leaf; min = max = TLS 1.1, cipher list `DEFAULT:@SECLEVEL=0` (T2c)
};

// ── Scripts ──────────────────────────────────────────────────────────────────

/// What the server reads before it acts.
enum class Read {
    Nothing, ///< read nothing (the request stays in the kernel / TLS buffers)
    Bytes,   ///< read exactly `Script::read_bytes` application bytes (fewer if the client stops)
    Head,    ///< read exactly the request head, up to and including the blank line; no body byte
    Request, ///< the head, then the body (Content-Length or chunked), up to `Script::max_body`
};

/// Whether to send `HTTP/1.1 100 Continue` after the head (before any body read).
enum class Continue100 {
    Never,
    IfExpected, ///< only when the head carries `Expect: 100-continue` (RFC 9110 §10.1.1 list rules)
    Always,
};

/// Whether a TLS listener asks the client for a certificate.
enum class ClientAuth {
    None,     ///< no CertificateRequest
    Optional, ///< asks; a client with no certificate is served; one with a certificate must pass
    Required, ///< asks; a client with no certificate, or one that does not pass, is refused
};

/// How a connection's TLS handshake goes. The two fault modes work on the raw socket (no OpenSSL
/// on the server side) and run on a plain listener as well; after them the connection ends.
enum class Handshake {
    Normal,          ///< TLS listeners: SSL_accept; plain listeners: nothing
    DripServerHello, ///< read the ClientHello (one read), then drip a canned TLS 1.2 ServerHello,
                     ///< `Script::response.drip_interval` per byte (200 ms if unset), endlessly
                     ///< (Stage 2 T5a)
    SlowReadClientHello, ///< read the ClientHello one byte per `Script::handshake_read_interval`
                         ///< (never, when zero) and never answer
};

/// What the server does once the read phase (and `Script::pause`) is over.
enum class Action {
    Respond,         ///< write `Script::response`, then do `Script::after`
    CloseGracefully, ///< TLS: close_notify; plain: FIN. Then read until the client closes
    Fin,             ///< TCP FIN (shutdown SHUT_WR) even over TLS (no close_notify); then read
    Reset,           ///< RST: SO_LINGER {1,0} and close, no TLS shutdown
    Hold,            ///< write nothing, read nothing, until the client closes or the cap
};

/// How the response body is delimited on the wire.
enum class Framing {
    Length,         ///< `Content-Length:` = declared_length, else body + filler size
    Chunked,        ///< `Transfer-Encoding: chunked`; each piece is one chunk; `0` chunk at the end
    CloseDelimited, ///< no length header; the end of the body is the close
    NoBody,         ///< no length header and no body (204, 304, 1xx)
};

/// What the server does after the response has been written.
enum class After {
    CloseGracefully, ///< TLS: close_notify; plain: FIN. Then read until the client closes
    Fin,             ///< FIN without close_notify, then read until the client closes
    LateCloseNotify, ///< wait `Script::late_close_delay` (not reading), then as CloseGracefully
    Hold,            ///< no close and no read, until the client closes or the cap
    Reset,           ///< RST right after the response
};

struct Response {
    int status = 200;
    std::string reason; ///< empty: the standard phrase for `status`
    /// Extra header lines, written in order before the framing header. Use it for `Location`,
    /// `Content-Encoding`, duplicates or anything malformed; nothing here is validated.
    std::vector<std::pair<std::string, std::string>> headers;
    std::string body; ///< sent verbatim (e.g. raw br / gzip bytes with a Content-Encoding header)
    Framing framing = Framing::Length;
    /// Length framing only: the Content-Length written, whatever is actually sent (a lie, T7c; a
    /// truncation, T7g; 2^62 and up, T7e). Unset: body.size() + filler_bytes.
    std::optional<std::uint64_t> declared_length;
    /// After `body`, this many generated bytes ('x'), in 64 KiB pieces (a body over a size, T7a).
    std::uint64_t filler_bytes = 0;
    /// After body and filler, keep sending 64 KiB pieces until the client closes, a write fails,
    /// the cap or stop (T7b endless chunked, T7c lying length, T7d close-delimited).
    bool endless = false;
    bool connection_close = true; ///< add `Connection: close`
    /// Drip: write `drip_chunk` bytes, then wait `drip_interval`, and so on (T4a-d). Zero: no drip.
    Ms drip_interval{0};
    std::size_t drip_chunk = 1;
    /// With drip on: true drips the status line and headers too (T4a/T4b); false writes the head
    /// at once and drips only the body (T4c/T4d).
    bool drip_head = true;
    /// Raw mode: ignore status / headers / body / framing; write `raw_prefix` at once, then
    /// `raw_repeat` over and over until the client closes, a write fails, the cap or stop: dripped
    /// with drip_interval / drip_chunk when set, else as fast as the socket takes it (a flood, in
    /// 64 KiB writes of whole units). Empty `raw_repeat`: the prefix only, then `Script::after`.
    /// Used for T4a/b/c/d (drip in the status line, a header, a body) and T4f (floods).
    /// `ConnectionRecord::status_sent` stays -1 in raw mode.
    bool raw = false;
    std::string raw_prefix;
    std::string raw_repeat;
};

/// One connection's behaviour. Phases, in order: TLS handshake (TLS listeners); the read phase
/// (`read`, with `continue_100` after the head); `close_listener_after_read`; `pause` (no reading);
/// then `action` (and, for Respond, `after`). A read phase that ends because the client closed,
/// reset or errored ends the connection (no action); one that times out (`read_timeout`) goes on
/// to the action.
struct Script {
    Read read = Read::Request;
    std::uint64_t read_bytes = 0;                                       ///< Read::Bytes
    std::uint64_t max_body = std::numeric_limits<std::uint64_t>::max(); ///< Read::Request
    Ms read_timeout{5000};
    Continue100 continue_100 = Continue100::Never;
    Ms continue_delay{0}; ///< wait this long before the 100 (T9f late 100)
    /// Read::Request: read the body `body_read_chunk` bytes at a time with `body_read_interval`
    /// between reads (T5b slow drain); zero: as fast as it arrives. The read phase still ends at
    /// `read_timeout` (then the action runs: with Action::Hold the server has stopped reading).
    std::uint64_t body_read_chunk = 0;
    Ms body_read_interval{0};
    Handshake handshake = Handshake::Normal;
    Ms handshake_read_interval{200}; ///< Handshake::SlowReadClientHello
    /// Close the listening socket after the read phase, before the action, so a resend is refused
    /// (T8c). `stop()` and later scripts are unaffected; connections already accepted continue.
    bool close_listener_after_read = false;
    Ms pause{0}; ///< hold: read nothing for this long before the action (T3b, T9e timing)
    Action action = Action::Respond;
    Response response;
    After after = After::CloseGracefully;
    Ms late_close_delay{300}; ///< After::LateCloseNotify
    Ms drain_for{2000};       ///< the longest read-until-the-client-closes phase (spike: 2 s)

    /// Read the request, answer 200 with `body` (Content-Length), close gracefully.
    [[nodiscard]] static Script ok(std::string body = "ok");
    /// Read the request, answer `r`, close gracefully.
    [[nodiscard]] static Script respond(Response r);
    /// Early final (T9e, EF-<code>): read the head only, answer `status` (200: body "ok"; 204: no
    /// body; others: Content-Length 0) and hold, never reading the body.
    [[nodiscard]] static Script early_final(int status);
    /// Read the request, answer `status` with `Location: location` and an empty body (T6).
    [[nodiscard]] static Script redirect(int status, std::string location);
    /// Read per `r`, then RST (T3a-c, T9d-i, T1e iii).
    [[nodiscard]] static Script reset_after(Read r);
    /// Read per `r`, then FIN without close_notify (T8f; T9d-ii over TLS).
    [[nodiscard]] static Script fin_after(Read r);
    /// Read per `r`, then close_notify (plain: FIN) (T8a, T8b with max_body, T8d with Nothing).
    [[nodiscard]] static Script close_notify_after(Read r);
    /// Read per `r`, then say nothing until the client closes or the cap (T4e silent server).
    [[nodiscard]] static Script hold_after(Read r);

    // Spike shapes (the spike's fake servers, verbatim patterns), all after reading the
    // whole request:
    /// T4a: "HTTP/1.1 200 OOOO..." dripped, one byte per `interval`, endlessly.
    [[nodiscard]] static Script drip_status_line(Ms interval = Ms(200));
    /// T4b: "HTTP/1.1 200 OK\r\n" at once, then one header line "X-Drip: aaaa..." dripped.
    [[nodiscard]] static Script drip_headers(Ms interval = Ms(200));
    /// T4c (Length: Content-Length 1000000, "b" dripped), T4d (Chunked: "1\r\nb\r\n" dripped),
    /// and a close-delimited body (CloseDelimited: no length, "b" dripped).
    [[nodiscard]] static Script drip_body(Framing framing, Ms interval = Ms(200));
    /// T4f-i: endless "HTTP/1.1 100 Continue\r\n\r\n", as fast as the socket takes it.
    [[nodiscard]] static Script flood_100_continue();
    /// T4f-ii: "HTTP/1.1 200 OK\r\n" then endless bare-LF header lines "X-F: y\n".
    [[nodiscard]] static Script flood_bare_lf_headers();
    /// T5b shape: read the head and `body_bytes` of the body, then stop reading and hold (with
    /// ListenerOptions::rcvbuf pinned, an 8 MiB upload then stalls in the client's send queue).
    [[nodiscard]] static Script stop_reading_after(std::uint64_t body_bytes);
    /// T10a (401, WWW-Authenticate) / T10b (407, Proxy-Authenticate): a Digest challenge with a
    /// fresh 16-hex-digit nonce, realm "spike", qop "auth", empty body.
    [[nodiscard]] static Script digest_challenge(int status);
    /// A 2xx carrying two different Content-Length lines (2 and 4) over a 4-byte body "okok".
    [[nodiscard]] static Script conflicting_content_length(int status = 200);
    /// An OAuth token endpoint answer: 200, `application/json`, a body of `access_token`,
    /// `token_type` "Bearer" and, unless `expires_in` is empty, `expires_in`; `extra_members` is
    /// raw JSON member text (for example `"scope":"read"`) appended after them as is.
    [[nodiscard]] static Script token_response(std::string access_token,
                                               std::optional<std::int64_t> expires_in = 1799,
                                               std::string extra_members = {});
    /// Stage 2 T5a: Handshake::DripServerHello.
    [[nodiscard]] static Script drip_server_hello(Ms interval = Ms(200));
    /// Handshake::SlowReadClientHello (zero interval: the ClientHello is never read).
    [[nodiscard]] static Script slow_read_client_hello(Ms interval = Ms(200));
};

// ── Ground truth ─────────────────────────────────────────────────────────────

/// Server-side facts about one accepted connection. Byte counts are APPLICATION bytes: after TLS
/// decryption on a TLS listener, never TLS record bytes (except `raw_bytes_after_tls_error`).
struct ConnectionRecord {
    std::size_t index = 0; ///< 1-based accept order on this listener
    int script_index = -1; ///< index into the script list; -1: the fallback script
    Clock::time_point accepted_at{}, action_at{}, finished_at{};
    bool finished = false; ///< the connection's thread is done and the socket closed

    // TLS (all empty / false / -1 on a plain listener)
    bool tls = false;
    bool tls_handshake_done = false;
    std::string tls_version, tls_cipher;
    /// OpenSSL's reason for the first TLS failure: the handshake ("timeout" / "stop" when it never
    /// finished), or a later read that failed.
    std::string tls_error;
    /// first alert the client sent, close_notify excluded (70 = protocol_version)
    int client_alert = -1;
    int server_alert = -1; ///< first alert this server sent, close_notify excluded
    bool client_close_notify = false;
    /// SHA-256 of each certificate the client showed (lowercase hex of the DER): its own first,
    /// then the rest of its chain. Empty when none was shown or the handshake did not finish.
    std::vector<std::string> client_chain_sha256;
    /// The server sent a CertificateRequest. With `client_chain_sha256` empty it tells a client
    /// that was not asked from one that was asked and showed nothing.
    bool client_cert_requested = false;

    // What arrived
    std::uint64_t app_bytes_received = 0;  ///< every application byte read, drain included
    std::uint64_t app_bytes_at_action = 0; ///< ... when the action started (before any response)
    /// TLS only: raw bytes read after a TLS read failed during a drain (no longer decryptable).
    std::uint64_t raw_bytes_after_tls_error = 0;
    bool head_complete = false;
    bool head_too_large = false; ///< 64 KiB without a blank line; reading the head stopped there
    std::string request_head;    ///< verbatim, blank line included (up to 64 KiB)
    std::optional<std::uint64_t> declared_content_length;
    bool request_chunked = false;
    /// The request body as it arrived, at most `kMaxRecordedBody` bytes (the rest is counted in
    /// `body_bytes_received` but not kept). A chunked body is kept with its chunk framing.
    std::string request_body;
    std::uint64_t body_bytes_received = 0;  ///< application bytes after the head
    std::uint64_t body_bytes_at_action = 0; ///< ... when the action started
    /// Content-Length reached; chunked: the `0` chunk and its blank line seen (no trailers, no
    /// chunk extensions); no length and not chunked: true once the head is complete.
    bool body_complete = false;
    bool read_timed_out = false; ///< the read phase hit `read_timeout` and went on to the action
    bool expect_100 = false;
    bool sent_100 = false;

    // What this server sent
    int status_sent = -1; ///< set once the whole response head is written
    std::uint64_t app_bytes_sent = 0;
    bool response_complete = false; ///< every scripted response byte written (never for endless)
    bool close_notify_sent = false;
    bool fin_sent = false;
    bool rst_sent = false;
    bool listener_close_requested = false;
    /// Handshake fault modes: raw bytes read from the client (the ClientHello, as TLS records).
    std::uint64_t handshake_raw_bytes_received = 0;

    /// Kernel view (the server-side tcp_info snapshot, spike check J4). `tcpi_bytes_received`
    /// from getsockopt(TCP_INFO) on the server socket: TCP payload bytes, so TLS record bytes on a
    /// TLS listener (compare with app_bytes_received only on plain listeners). The client's FIN is
    /// NOT included: Linux counts it as one byte of sequence space (the raw value reads payload + 1
    /// once the FIN has arrived), so it is subtracted and reported in `kernel_fin_counted`.
    /// Taken when the action starts and when the connection ends (just before close); unset when
    /// the sample failed. kernel_tcp_state is tcpi_state at the end sample (7 = CLOSE after an RST
    /// from the client, 8 = CLOSE_WAIT after its FIN).
    std::optional<std::uint64_t> kernel_bytes_received_at_action;
    std::optional<std::uint64_t> kernel_bytes_received;
    /// The end sample as the kernel reported it (payload plus the FIN when `kernel_fin_counted`).
    std::optional<std::uint64_t> kernel_bytes_received_raw;
    bool kernel_fin_counted = false; ///< the client's FIN was in the end sample's raw count
    int kernel_tcp_state = -1;

    // How it ended
    bool peer_closed = false; ///< EOF from the client (FIN or close_notify)
    /// ECONNRESET / EPIPE. Also set when the end sample finds TCP_CLOSE after the EOF was read and
    /// the server sent no FIN: a reset that followed the client's FIN (`peer_closed` is then set
    /// too).
    bool peer_reset = false;
    /// "peer-closed", "peer-reset", "rst-sent", "cap", "stop", "drain-timeout", "write-failed",
    /// "read-error", "handshake-failed", "exception" or "done".
    std::string end_reason;
};

/// The state of one connection at the instant of `Listener::snapshot_now()`: the spike's
/// "snapshot at the client's return" (Stage 2 J4, the T5b / no-go 8 rule "no payload arrived after
/// return"). Compare it with the final `ConnectionRecord` of the same index: a final
/// `kernel_bytes_received_raw` (or `app_bytes_received`) above the snapshot's means bytes reached
/// the server after the snapshot; a growth of one in the raw count can be the client's FIN alone
/// (see `check_no_payload_after_return` in outbound_test_support.hpp).
struct ConnectionSnapshot {
    std::size_t index = 0;
    Clock::time_point taken_at{};
    bool live = false; ///< false: the connection had already finished (end sample reported)
    /// tcpi_bytes_received now (live), or the end sample (finished), without the client's FIN
    /// (see ConnectionRecord::kernel_bytes_received); unset if the sample failed.
    std::optional<std::uint64_t> kernel_bytes_received;
    bool kernel_fin_counted = false; ///< the client's FIN had arrived (and was subtracted)
    /// The same sample as the kernel reported it, the FIN's sequence byte included when it had
    /// arrived. In state CLOSE the FIN cannot be told from an RST, so `kernel_fin_counted` may be
    /// false there although the raw count holds it; the raw count is exact.
    std::optional<std::uint64_t> kernel_bytes_received_raw;
    int kernel_tcp_state = -1;
    std::uint64_t app_bytes_received = 0; ///< application bytes read by the server so far
};

// ── Listeners ────────────────────────────────────────────────────────────────

struct ListenerOptions {
    bool tls = false;
    TlsProfile tls_profile = TlsProfile::Valid;
    const TestPki* pki = nullptr; ///< nullptr: shared_test_pki(); must outlive the constructor call
    int tls_max_version = 0;      ///< 0: library maximum (Valid / Untrusted / HostnameMismatch)
    int tls_min_version = 0;      ///< 0: TLS 1.2 (Valid / Untrusted / HostnameMismatch)
    /// Whether the listener asks for a client certificate, and the authority (PEM, one or more
    /// certificates) it checks one against. Ignored on a plain listener. An empty `client_ca_pem` with a request for a certificate trusts nobody.
    ClientAuth client_auth = ClientAuth::None;
    std::string client_ca_pem;
    /// The signature algorithms the listener names in its request for a certificate, in OpenSSL's
    /// list syntax (for example "ECDSA+SHA256:RSA+SHA256"); empty: the library's own list. A client
    /// whose key does not sign with one of them has nothing acceptable to show.
    std::string client_sigalgs;
    int rcvbuf = 0;               ///< SO_RCVBUF on the listening socket (inherited); 0: default
    int backlog = 64;
    Ms connection_cap{10000}; ///< hard bound on one connection's life, from accept
    Ms handshake_timeout{5000};
    Ms stop_join_timeout{5000};
    std::size_t max_connections = 64; ///< later connections are accepted and closed at once
    std::vector<Script> scripts;      ///< the Nth accepted connection gets scripts[N-1] ...
    Script fallback = Script::ok();   ///< ... and every one past the list gets this
};

/// A loopback listener on 127.0.0.1, ephemeral port, started by the constructor. Two listeners
/// are fully independent (L1 and L2 of the redirect tests are two of these).
class Listener {
public:
    explicit Listener(ListenerOptions opts = {});
    ~Listener();
    Listener(const Listener&) = delete;
    Listener& operator=(const Listener&) = delete;

    [[nodiscard]] bool ok() const; ///< bound, listening and the accept thread running
    [[nodiscard]] const std::string& error() const;
    [[nodiscard]] int port() const;
    [[nodiscard]] bool tls() const;
    [[nodiscard]] int rcvbuf_actual() const; ///< SO_RCVBUF as the kernel reports it
    /// `http(s)://127.0.0.1:<port><path>`.
    [[nodiscard]] std::string url(const std::string& path = "/") const;
    /// `http(s)://vendor.test:<port><path>` (the client maps the name to 127.0.0.1).
    [[nodiscard]] std::string host_url(const std::string& path = "/") const;

    /// Replaces the script list for connections accepted from now on; the accept count is not
    /// reset, so the list is matched against the absolute accept index.
    void set_scripts(std::vector<Script> scripts);

    [[nodiscard]] std::size_t accepted() const;
    [[nodiscard]] std::size_t rejected_over_limit() const;
    [[nodiscard]] bool listener_closed() const;
    [[nodiscard]] std::vector<ConnectionRecord> connections() const;
    /// Same as connections(); the name the Part B tests use next to snapshot_now().
    [[nodiscard]] std::vector<ConnectionRecord> records() const;
    /// Call right after the transport's send() returns: per accepted connection (index order),
    /// the kernel's tcpi_bytes_received sampled now on the server socket (end sample for a
    /// connection already closed) and the application bytes read at this instant.
    [[nodiscard]] std::vector<ConnectionSnapshot> snapshot_now() const;
    [[nodiscard]] std::optional<ConnectionRecord> connection(std::size_t index) const; ///< 1-based

    /// Waits until `pred(connections)` holds (re-checked on every server-side update) or timeout.
    [[nodiscard]] bool
    wait_until(const std::function<bool(const std::vector<ConnectionRecord>&)>& pred,
               Ms timeout) const;
    [[nodiscard]] bool wait_for_accepted(std::size_t n, Ms timeout) const;
    /// At least `n` connections accepted and the first `n` all finished.
    [[nodiscard]] bool wait_for_finished(std::size_t n, Ms timeout) const;

    /// Idempotent. True when every thread was joined within `stop_join_timeout`; false when one
    /// had to be detached (reported on stderr). Ground truth stays readable after stop().
    bool stop();

private:
    std::shared_ptr<detail::ListenerCore> core_;
    std::thread acceptor_;
    std::string error_;
    bool ok_ = false;
    bool stopped_ = false;
    bool stop_result_ = true;
};

/// A port that refuses connections: a socket bound to 127.0.0.1:0 and never listened on, held
/// open so the port cannot be reused while the object lives. A SYN to it gets an RST
/// (ECONNREFUSED) (T1e i, R5.8 shapes).
class RefusedPort {
public:
    RefusedPort();
    ~RefusedPort();
    RefusedPort(const RefusedPort&) = delete;
    RefusedPort& operator=(const RefusedPort&) = delete;
    [[nodiscard]] bool ok() const { return fd_.valid() && port_ > 0; }
    [[nodiscard]] int port() const { return port_; }

private:
    OwnedFd fd_;
    int port_ = 0;
};

/// Black hole (Stage 2 T1b, T1e ii): a full accept backlog. listen(fd, 0) plus one filler
/// connection that completes and is never accepted; Linux then drops every further SYN to the
/// port (accept queue full), so a client sees SYN retransmits and no SYN-ACK until its connect
/// timeout. `filler_port()` is the filler's source port, for excluding it from a capture.
class BlackHole {
public:
    BlackHole();
    ~BlackHole();
    BlackHole(const BlackHole&) = delete;
    BlackHole& operator=(const BlackHole&) = delete;
    [[nodiscard]] bool ok() const { return lfd_.valid() && filler_.valid() && port_ > 0; }
    [[nodiscard]] int port() const { return port_; }
    [[nodiscard]] int filler_port() const { return filler_port_; }

private:
    OwnedFd lfd_;
    OwnedFd filler_;
    int port_ = 0;
    int filler_port_ = 0;
};

/// Blocks SIGPIPE on the calling thread for the object's life and discards a SIGPIPE raised
/// meanwhile, so a test-thread SSL_write to a closed peer returns EPIPE instead of killing the
/// process. For test clients; the fixture's own threads block SIGPIPE themselves.
class ScopedSigpipeBlock {
public:
    ScopedSigpipeBlock();
    ~ScopedSigpipeBlock();
    ScopedSigpipeBlock(const ScopedSigpipeBlock&) = delete;
    ScopedSigpipeBlock& operator=(const ScopedSigpipeBlock&) = delete;

private:
    sigset_t old_{};
    bool was_blocked_ = false;
};

} // namespace yuzu::test::fake_vendor
