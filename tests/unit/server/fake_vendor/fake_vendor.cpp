/**
 * fake_vendor.cpp: the fake vendor base fixture (see fake_vendor.hpp for the contract).
 *
 * Ported from the PR 0.2 spike's fake servers (their accept loop, connection handler and helpers;
 * the spike's code is not in this repository). The main changes against the spike:
 *  - one Script per connection (the spike had one mode per server, with "connection 1 differs"
 *    hard-coded for T8): the Nth accepted connection gets the Nth script;
 *  - the head is read exactly (MSG_PEEK / SSL_peek up to the blank line), so "the body was never
 *    read" is a fact the record can state; the spike read the head with 4 KiB reads and counted
 *    the over-read as body;
 *  - the read, write, drip and hold loops check the stop flag between waits and are bounded by a
 *    per-connection cap; each wait is bounded: polls and sleeps in slices of at most 20 ms,
 *    blocking socket and TLS calls on an accepted socket by its 50 ms send and receive timeouts,
 *    and a few waits are longer (the handshake-fault ClientHello poll, up to 2 s; the
 *    listening-socket close, up to 1 s; send_close_notify, up to 50 rounds of one SSL_shutdown
 *    call and a poll of at most 20 ms, with no stop-flag check on the way round); stop() shuts
 *    live sockets down and detaches a thread it cannot join in time (the spike's finish() joined
 *    unbounded).
 */

#include "fake_vendor.hpp"

#include "../../test_helpers.hpp"
#include "../gateway_peer_test_pki.hpp"

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <climits>
#include <csignal>
#include <condition_variable>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <format>
#include <fstream>
#include <iostream>
#include <mutex>
#include <random>
#include <map>
#include <sstream>
#include <stdexcept>
#include <type_traits>

namespace yuzu::test::fake_vendor {

namespace pki = yuzu::server::pki;

// ── PKI ──────────────────────────────────────────────────────────────────────

namespace detail {

/// Removes the CA temp file when the last TestPki copy referring to it goes away.
struct TempFileGuard {
    std::filesystem::path path;
    explicit TempFileGuard(std::filesystem::path p) : path(std::move(p)) {}
    ~TempFileGuard() {
        std::error_code ec;
        std::filesystem::remove(path, ec);
    }
    TempFileGuard(const TempFileGuard&) = delete;
    TempFileGuard& operator=(const TempFileGuard&) = delete;
};

} // namespace detail

void ignore_sigpipe_process_wide() {
    std::signal(SIGPIPE, SIG_IGN);
}

namespace {

pki::KeyAndCert issue_server_leaf(const gwpeer::TestCa& ca, const std::string& cn,
                                  std::vector<std::string> dns, std::vector<std::string> ips) {
    pki::LeafParams lp;
    lp.subject.common_name = cn;
    lp.subject.organization = "YuzuTest";
    lp.san.dns = std::move(dns);
    lp.san.ips = std::move(ips);
    lp.validity = pki::validity_days_from_now(1);
    lp.usage.server_auth = true;
    auto kc = pki::issue_leaf(ca.cert_pem, ca.key_pem, pki::KeyAlgo::EcP256, lp);
    if (!kc)
        throw std::runtime_error("fake_vendor: issue_leaf failed for " + cn);
    return *kc;
}

} // namespace

TestPki make_test_pki() {
    const auto ca = gwpeer::make_ca("Yuzu Fake Vendor Test CA");
    const auto other = gwpeer::make_ca("Yuzu Fake Vendor Untrusted CA");
    TestPki p;
    p.ca_pem = ca.cert_pem;
    auto leaf = issue_server_leaf(ca, kTestHostname, {kTestHostname, "localhost"}, {"127.0.0.1"});
    p.leaf_cert_pem = leaf.cert_pem;
    p.leaf_key_pem = leaf.private_key_pem;
    auto mismatch = issue_server_leaf(ca, kMismatchHostname, {kMismatchHostname}, {});
    p.mismatch_cert_pem = mismatch.cert_pem;
    p.mismatch_key_pem = mismatch.private_key_pem;
    p.untrusted_ca_pem = other.cert_pem;
    auto untrusted =
        issue_server_leaf(other, kTestHostname, {kTestHostname, "localhost"}, {"127.0.0.1"});
    p.untrusted_cert_pem = untrusted.cert_pem;
    p.untrusted_key_pem = untrusted.private_key_pem;
    // `yuzu_test_` prefix: the shared-runner temp naming rule
    // (docs/testing/unit-test-conventions.md).
    auto path = yuzu::test::unique_temp_path("yuzu_test_fake_vendor_ca_");
    path += ".pem";
    {
        std::ofstream f(path, std::ios::binary | std::ios::trunc);
        f << p.ca_pem;
        if (!f)
            throw std::runtime_error("fake_vendor: cannot write the CA file " + path.string());
    }
    p.ca_file_guard = std::make_shared<const detail::TempFileGuard>(path);
    p.ca_path = path.string();
    return p;
}

const TestPki& shared_test_pki() {
    static const TestPki pki_once = make_test_pki();
    return pki_once;
}

// ── Script builders ──────────────────────────────────────────────────────────

Script Script::ok(std::string body) {
    Script s;
    s.response.body = std::move(body);
    return s;
}

Script Script::respond(Response r) {
    Script s;
    s.response = std::move(r);
    return s;
}

Script Script::token_response(std::string access_token, std::optional<std::int64_t> expires_in,
                              std::string extra_members) {
    std::string body = "{\"access_token\":\"" + access_token + "\",\"token_type\":\"Bearer\"";
    if (expires_in)
        body += ",\"expires_in\":" + std::to_string(*expires_in);
    if (!extra_members.empty())
        body += "," + extra_members;
    body += "}";
    Response r;
    r.headers.emplace_back("Content-Type", "application/json");
    r.body = std::move(body);
    return respond(std::move(r));
}

Script Script::early_final(int status) {
    Script s;
    s.read = Read::Head;
    s.response.status = status;
    if (status == 200)
        s.response.body = "ok";
    else if (status == 204)
        s.response.framing = Framing::NoBody;
    s.after = After::Hold;
    return s;
}

Script Script::redirect(int status, std::string location) {
    Script s;
    s.response.status = status;
    s.response.headers.emplace_back("Location", std::move(location));
    return s;
}

Script Script::reset_after(Read r) {
    Script s;
    s.read = r;
    s.action = Action::Reset;
    return s;
}

Script Script::fin_after(Read r) {
    Script s;
    s.read = r;
    s.action = Action::Fin;
    return s;
}

Script Script::close_notify_after(Read r) {
    Script s;
    s.read = r;
    s.action = Action::CloseGracefully;
    return s;
}

Script Script::hold_after(Read r) {
    Script s;
    s.read = r;
    s.action = Action::Hold;
    return s;
}

Script Script::drip_status_line(Ms interval) {
    Script s;
    s.response.raw = true;
    s.response.raw_repeat = "HTTP/1.1 200 " + std::string(80, 'O');
    s.response.drip_interval = interval;
    return s;
}

Script Script::drip_headers(Ms interval) {
    Script s;
    s.response.raw = true;
    s.response.raw_prefix = "HTTP/1.1 200 OK\r\n";
    s.response.raw_repeat = "X-Drip: " + std::string(99, 'a');
    s.response.drip_interval = interval;
    return s;
}

Script Script::drip_body(Framing framing, Ms interval) {
    Script s;
    s.response.raw = true;
    s.response.drip_interval = interval;
    switch (framing) {
    case Framing::Chunked:
        s.response.raw_prefix =
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
        s.response.raw_repeat = "1\r\nb\r\n";
        break;
    case Framing::CloseDelimited:
    case Framing::NoBody:
        s.response.raw_prefix = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n";
        s.response.raw_repeat = "b";
        break;
    case Framing::Length:
        s.response.raw_prefix =
            "HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\nConnection: close\r\n\r\n";
        s.response.raw_repeat = "b";
        break;
    }
    return s;
}

Script Script::flood_100_continue() {
    Script s;
    s.response.raw = true;
    s.response.raw_repeat = "HTTP/1.1 100 Continue\r\n\r\n";
    return s;
}

Script Script::flood_bare_lf_headers() {
    Script s;
    s.response.raw = true;
    s.response.raw_prefix = "HTTP/1.1 200 OK\r\n";
    s.response.raw_repeat = "X-F: y\n";
    return s;
}

Script Script::stop_reading_after(std::uint64_t body_bytes) {
    Script s;
    s.read = Read::Request;
    s.max_body = body_bytes;
    s.action = Action::Hold;
    return s;
}

Script Script::digest_challenge(int status) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::random_device rd;
    std::string nonce;
    for (int i = 0; i < 16; ++i)
        nonce += kHex[rd() % 16];
    Script s;
    s.response.status = status;
    s.response.headers.emplace_back(status == 407 ? "Proxy-Authenticate" : "WWW-Authenticate",
                                    "Digest realm=\"spike\", nonce=\"" + nonce +
                                        "\", qop=\"auth\"");
    return s;
}

Script Script::conflicting_content_length(int status) {
    Script s;
    s.response.status = status;
    s.response.headers.emplace_back("Content-Length", "2");
    s.response.body = "okok"; // the framing adds "Content-Length: 4"
    return s;
}

Script Script::drip_server_hello(Ms interval) {
    Script s;
    s.handshake = Handshake::DripServerHello;
    s.response.drip_interval = interval;
    return s;
}

Script Script::slow_read_client_hello(Ms interval) {
    Script s;
    s.handshake = Handshake::SlowReadClientHello;
    s.handshake_read_interval = interval;
    return s;
}

// ── Shared listener state ────────────────────────────────────────────────────

namespace detail {

struct SslCtxDel {
    void operator()(SSL_CTX* c) const noexcept { SSL_CTX_free(c); }
};

struct SslDel {
    void operator()(SSL* s) const noexcept { SSL_free(s); }
};

/// A connection thread and its owner: a joinable thread never reaches a destructor or an
/// assignment unretired (`std::terminate` otherwise). `retire()` joins a thread that has set `done`
/// and detaches one that has not. `Listener::stop()` calls it after waiting `stop_join_timeout`
/// (the bounded-stop fallback described there); the destructor and the move assignment call it as
/// a backstop for a thread `stop()` never reached.
struct ConnThread {
    std::thread th;
    std::shared_ptr<std::atomic<bool>> done;

    ConnThread(std::thread t, std::shared_ptr<std::atomic<bool>> d) noexcept
        : th(std::move(t)), done(std::move(d)) {}
    ConnThread(ConnThread&&) noexcept = default;
    ConnThread& operator=(ConnThread&& o) noexcept {
        if (this != &o) {
            retire();
            th = std::move(o.th);
            done = std::move(o.done);
        }
        return *this;
    }
    ConnThread(const ConnThread&) = delete;
    ConnThread& operator=(const ConnThread&) = delete;
    ~ConnThread() { retire(); }

    /// True when the thread was joined (or there was none); false when it was detached.
    bool retire() noexcept {
        if (!th.joinable())
            return true;
        if (done != nullptr && done->load()) {
            try {
                th.join();
                return true;
            } catch (...) {}
        }
        th.detach(); // it holds the shared core, so detaching is memory-safe
        return false;
    }
};

/// Everything the accept thread and the connection threads touch. Held by shared_ptr from every
/// thread, so a thread stop() had to detach never outlives what it uses.
struct ListenerCore {
    ListenerOptions opts;
    std::unique_ptr<SSL_CTX, SslCtxDel> ctx;
    OwnedFd lfd; // the listening socket
    int port = 0;
    int rcvbuf_actual = -1;
    std::atomic<bool> stop{false};
    std::atomic<bool> close_listener_req{false};

    mutable std::mutex mu;
    mutable std::condition_variable cv;
    std::vector<Script> scripts;           // guarded by mu
    std::vector<ConnectionRecord> records; // guarded by mu; records[i] is connection i + 1
    std::map<int, std::size_t> live_fds;   // guarded by mu; fd -> 1-based connection index
    /// Per connection (index - 1): application bytes read so far, updated on every read, so
    /// snapshot_now() sees the instant value rather than the last published record.
    std::vector<std::shared_ptr<std::atomic<std::uint64_t>>> app_rx; // guarded by mu
    std::vector<ConnThread> threads;                                 // guarded by mu
    std::size_t running = 0;                                         // guarded by mu
    std::size_t rejected = 0;                                        // guarded by mu
    bool listener_closed = false;                                    // guarded by mu
};

} // namespace detail

namespace {

using detail::ListenerCore;

constexpr int kSliceMs = 20;
constexpr std::size_t kMaxHead = 64 * 1024;
constexpr std::size_t kPiece = 64 * 1024;

/// One kernel sample of a server socket. `payload` is tcpi_bytes_received without the peer's FIN:
/// the kernel counts the FIN as one byte of sequence space (verified on Linux: after the client's
/// close() the value is the payload plus 1), so the raw value would read one high on every
/// connection whose client has closed.
struct KernelSample {
    std::uint64_t raw = 0;     ///< tcpi_bytes_received as the kernel reports it
    std::uint64_t payload = 0; ///< raw without the FIN
    bool fin = false;          ///< the peer's FIN was counted in `raw`
    int state = -1;            ///< tcpi_state
};

/// A test-local, ABI-pinned prefix of the Linux kernel's uapi `struct tcp_info`
/// (include/uapi/linux/tcp.h), through `tcpi_bytes_received`. glibc's `struct tcp_info` in
/// <netinet/tcp.h> lags the kernel's and is reported not to reach `tcpi_bytes_received` on glibc
/// 2.39 (Ubuntu 24.04); this struct does not depend on it. The
/// field order and widths are the kernel's; the first eight bytes are plain bytes (the kernel packs
/// bitfields into the last two, which are never read). The kernel appends fields only, so the
/// prefix is stable. It follows the approach of `yuzu::agent::LinuxTcpInfo`
/// (agents/core/include/yuzu/agent/linux_tcp_info.hpp), whose prefix ends at `tcpi_segs_out`.
struct KernelTcpInfoPrefix {
    std::uint8_t tcpi_state;
    std::uint8_t tcpi_ca_state;
    std::uint8_t tcpi_retransmits;
    std::uint8_t tcpi_probes;
    std::uint8_t tcpi_backoff;
    std::uint8_t tcpi_options;
    std::uint8_t tcpi_wscale;      // bitfields in the kernel, not read
    std::uint8_t tcpi_app_limited; // bitfields in the kernel, not read

    std::uint32_t tcpi_rto;
    std::uint32_t tcpi_ato;
    std::uint32_t tcpi_snd_mss;
    std::uint32_t tcpi_rcv_mss;

    std::uint32_t tcpi_unacked;
    std::uint32_t tcpi_sacked;
    std::uint32_t tcpi_lost;
    std::uint32_t tcpi_retrans;
    std::uint32_t tcpi_fackets;

    std::uint32_t tcpi_last_data_sent;
    std::uint32_t tcpi_last_ack_sent;
    std::uint32_t tcpi_last_data_recv;
    std::uint32_t tcpi_last_ack_recv;

    std::uint32_t tcpi_pmtu;
    std::uint32_t tcpi_rcv_ssthresh;
    std::uint32_t tcpi_rtt;
    std::uint32_t tcpi_rttvar;
    std::uint32_t tcpi_snd_ssthresh;
    std::uint32_t tcpi_snd_cwnd;
    std::uint32_t tcpi_advmss;
    std::uint32_t tcpi_reordering;

    std::uint32_t tcpi_rcv_rtt;
    std::uint32_t tcpi_rcv_space;

    std::uint32_t tcpi_total_retrans;

    std::uint64_t tcpi_pacing_rate;
    std::uint64_t tcpi_max_pacing_rate;
    std::uint64_t tcpi_bytes_acked;
    std::uint64_t tcpi_bytes_received;
};

// The two fields the fixture reads, and the neighbours that fix the layout between them. A
// compiler that lays the struct out differently fails the build here instead of reading a wrong
// offset.
static_assert(offsetof(KernelTcpInfoPrefix, tcpi_state) == 0, "tcpi_state offset drift");
static_assert(offsetof(KernelTcpInfoPrefix, tcpi_rto) == 8, "tcpi_rto offset drift");
static_assert(offsetof(KernelTcpInfoPrefix, tcpi_lost) == 32, "tcpi_lost offset drift");
static_assert(offsetof(KernelTcpInfoPrefix, tcpi_rtt) == 68, "tcpi_rtt offset drift");
static_assert(offsetof(KernelTcpInfoPrefix, tcpi_total_retrans) == 100,
              "tcpi_total_retrans offset drift");
static_assert(offsetof(KernelTcpInfoPrefix, tcpi_pacing_rate) == 104,
              "tcpi_pacing_rate offset drift");
static_assert(offsetof(KernelTcpInfoPrefix, tcpi_bytes_acked) == 120,
              "tcpi_bytes_acked offset drift");
static_assert(offsetof(KernelTcpInfoPrefix, tcpi_bytes_received) == 128,
              "tcpi_bytes_received offset drift");
static_assert(sizeof(KernelTcpInfoPrefix) == 136, "tcp_info prefix size drift");
static_assert(std::is_standard_layout_v<KernelTcpInfoPrefix>,
              "offsetof needs a standard-layout type");

/// The bytes the kernel must have written for `tcpi_bytes_received` to be valid: getsockopt()
/// stores at most the length it is given and sets the length it wrote, so a kernel older than the
/// field returns less.
constexpr socklen_t kTcpInfoNeeded =
    static_cast<socklen_t>(offsetof(KernelTcpInfoPrefix, tcpi_bytes_received) +
                           sizeof(KernelTcpInfoPrefix::tcpi_bytes_received));

/// tcp_info of `fd`, read through KernelTcpInfoPrefix (not glibc's struct tcp_info). False when
/// getsockopt fails or reports fewer bytes than `tcpi_bytes_received` needs: the sample is then
/// unavailable, as for any other failed read. The peer's FIN is known from the state (CLOSE_WAIT,
/// LAST_ACK, CLOSING, TIME_WAIT) or, once the socket reads CLOSE (an RST, or a FIN that arrived
/// after our own FIN), from `peer_eof`: the application has read the EOF. A FIN that arrived after
/// ours and has not been read yet is not told apart from an RST and is not subtracted.
bool kernel_sample(int fd, bool peer_eof, KernelSample& out) {
    KernelTcpInfoPrefix ti{};
    socklen_t l = sizeof(ti);
    if (::getsockopt(fd, IPPROTO_TCP, TCP_INFO, &ti, &l) != 0 || l < kTcpInfoNeeded)
        return false;
    out.raw = ti.tcpi_bytes_received;
    out.state = ti.tcpi_state;
    switch (ti.tcpi_state) {
    case TCP_CLOSE_WAIT:
    case TCP_LAST_ACK:
    case TCP_CLOSING:
    case TCP_TIME_WAIT:
        out.fin = true;
        break;
    case TCP_CLOSE:
        out.fin = peer_eof;
        break;
    default:
        out.fin = false;
        break;
    }
    out.fin = out.fin && out.raw > 0;
    out.payload = out.raw - (out.fin ? 1 : 0);
    return true;
}

/// The spike's T5a canned TLS 1.2 ServerHello record, dripped byte by byte.
constexpr unsigned char kServerHello[] = {
    0x16, 0x03, 0x03, 0x00, 0x51, 0x02, 0x00, 0x00, 0x4d, 0x03, 0x03, 0x5a, 0x5a, 0x5a, 0x5a,
    0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a,
    0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x20, 0x11,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x11, 0xc0, 0x2f, 0x00, 0x00, 0x05, 0xff, 0x01, 0x00, 0x01, 0x00};

void block_sigpipe_on_this_thread() {
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGPIPE);
    pthread_sigmask(SIG_BLOCK, &s, nullptr);
}

int slice_ms(Clock::time_point until) {
    auto left = std::chrono::duration_cast<Ms>(until - Clock::now()).count();
    return static_cast<int>(std::clamp<long long>(left, 0, kSliceMs));
}

const char* reason_phrase(int c) {
    switch (c) {
    case 100:
        return "Continue";
    case 200:
        return "OK";
    case 201:
        return "Created";
    case 202:
        return "Accepted";
    case 204:
        return "No Content";
    case 301:
        return "Moved Permanently";
    case 302:
        return "Found";
    case 303:
        return "See Other";
    case 304:
        return "Not Modified";
    case 307:
        return "Temporary Redirect";
    case 308:
        return "Permanent Redirect";
    case 400:
        return "Bad Request";
    case 401:
        return "Unauthorized";
    case 403:
        return "Forbidden";
    case 404:
        return "Not Found";
    case 413:
        return "Content Too Large";
    case 417:
        return "Expectation Failed";
    case 429:
        return "Too Many Requests";
    case 500:
        return "Internal Server Error";
    case 502:
        return "Bad Gateway";
    case 503:
        return "Service Unavailable";
    default:
        return "Status";
    }
}

/// RFC 9110 §10.1.1: 100-continue as one element of a comma-separated list, case-insensitive,
/// across every Expect field line. Ported verbatim in behaviour from the spike's fake server.
bool expects_100(const std::string& head) {
    std::istringstream is(head);
    std::string line;
    while (std::getline(is, line)) {
        if (line.size() < 7 || strncasecmp(line.c_str(), "Expect:", 7) != 0)
            continue;
        std::istringstream ts(line.substr(7));
        std::string tok;
        while (std::getline(ts, tok, ',')) {
            auto a = tok.find_first_not_of(" \t\r");
            auto b = tok.find_last_not_of(" \t\r");
            if (a != std::string::npos &&
                strcasecmp(tok.substr(a, b - a + 1).c_str(), "100-continue") == 0)
                return true;
        }
    }
    return false;
}

/// First field value for `name` (case-insensitive), trimmed; nullopt when absent.
std::optional<std::string> header_value(const std::string& head, const char* name) {
    std::istringstream is(head);
    std::string line;
    const std::size_t nl = std::strlen(name);
    while (std::getline(is, line)) {
        if (line.size() > nl && strncasecmp(line.c_str(), name, nl) == 0 && line[nl] == ':') {
            std::string v = line.substr(nl + 1);
            auto a = v.find_first_not_of(" \t");
            auto b = v.find_last_not_of(" \t\r");
            if (a == std::string::npos)
                return std::string{};
            return v.substr(a, b - a + 1);
        }
    }
    return std::nullopt;
}

bool contains_token_ci(const std::string& v, const char* tok) {
    std::string lv = v;
    for (auto& ch : lv)
        ch = static_cast<char>(::tolower(static_cast<unsigned char>(ch)));
    return lv.find(tok) != std::string::npos;
}

/// SSL info callback: records the first non-close_notify alert in each direction.
struct Alerts {
    int read_alert = -1;
    int write_alert = -1;
    bool read_close_notify = false;
    bool cert_requested = false; ///< this server wrote a CertificateRequest
};

/// SSL message callback: notes that this server wrote a CertificateRequest.
void request_cb(int write_p, int /*version*/, int content_type, const void* buf, std::size_t len,
                SSL* ssl, void* /*arg*/) {
    if (write_p != 1 || content_type != SSL3_RT_HANDSHAKE || len < 1 ||
        static_cast<const unsigned char*>(buf)[0] != SSL3_MT_CERTIFICATE_REQUEST)
        return;
    if (auto* a = static_cast<Alerts*>(SSL_get_app_data(ssl)))
        a->cert_requested = true;
}

void alert_cb(const SSL* ssl, int where, int ret) {
    if ((where & SSL_CB_ALERT) == 0)
        return;
    auto* a = static_cast<Alerts*>(SSL_get_app_data(ssl));
    if (a == nullptr)
        return;
    const int desc = ret & 0xff;
    if ((where & SSL_CB_READ) != 0) {
        if (desc == SSL_AD_CLOSE_NOTIFY)
            a->read_close_notify = true;
        else if (a->read_alert < 0)
            a->read_alert = desc;
    } else if ((where & SSL_CB_WRITE) != 0) {
        if (desc != SSL_AD_CLOSE_NOTIFY && a->write_alert < 0)
            a->write_alert = desc;
    }
}

std::string last_ssl_error(const char* fallback) {
    unsigned long e = ERR_peek_last_error();
    std::string out = fallback;
    if (e != 0) {
        char buf[256];
        ERR_error_string_n(e, buf, sizeof(buf));
        out = buf;
    }
    ERR_clear_error();
    return out;
}

bool use_pem_pair(SSL_CTX* ctx, const std::string& cert_pem, const std::string& key_pem) {
    namespace gp = yuzu::test::gwpeer::detail;
    const gp::BioU cb{BIO_new_mem_buf(cert_pem.data(), static_cast<int>(cert_pem.size()))};
    const gp::X509U x{cb ? PEM_read_bio_X509(cb.get(), nullptr, nullptr, nullptr) : nullptr};
    const gp::BioU kb{BIO_new_mem_buf(key_pem.data(), static_cast<int>(key_pem.size()))};
    const gp::PkeyU k{kb ? PEM_read_bio_PrivateKey(kb.get(), nullptr, nullptr, nullptr) : nullptr};
    return x != nullptr && k != nullptr && SSL_CTX_use_certificate(ctx, x.get()) == 1 &&
           SSL_CTX_use_PrivateKey(ctx, k.get()) == 1 && SSL_CTX_check_private_key(ctx) == 1;
}

/// Makes the listener ask for a client certificate and trust the certificates of
/// `o.client_ca_pem`, and no others. No CA name list is sent, so a client offers its certificate
/// whoever issued it. False and `err` set on failure.
bool use_client_authority(SSL_CTX* ctx, const ListenerOptions& o, std::string& err) {
    namespace gp = yuzu::test::gwpeer::detail;
    X509_STORE* store = SSL_CTX_get_cert_store(ctx);
    const gp::BioU bio{
        BIO_new_mem_buf(o.client_ca_pem.data(), static_cast<int>(o.client_ca_pem.size()))};
    while (store != nullptr && bio) {
        const gp::X509U x{PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr)};
        if (!x)
            break;
        if (X509_STORE_add_cert(store, x.get()) != 1) {
            err = last_ssl_error("loading the client authority failed");
            return false;
        }
    }
    ERR_clear_error(); // the end of the bundle is the read that finds no certificate
    int mode = SSL_VERIFY_PEER;
    if (o.client_auth == ClientAuth::Required)
        mode |= SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
    SSL_CTX_set_verify(ctx, mode, nullptr);
    SSL_CTX_set_verify_depth(ctx, 4);
    if (!o.client_sigalgs.empty() && SSL_CTX_set1_client_sigalgs_list(ctx, o.client_sigalgs.c_str()) != 1) {
        err = last_ssl_error("client signature algorithms setup failed");
        return false;
    }
    static constexpr unsigned char kSidCtx[] = "yuzu_test_fake_vendor";
    if (SSL_CTX_set_session_id_context(ctx, kSidCtx, sizeof(kSidCtx) - 1) != 1) {
        err = last_ssl_error("session id context setup failed");
        return false;
    }
    return true;
}

/// SHA-256 of the DER of `x`, lowercase hex; empty when it cannot be made.
std::string cert_sha256_hex(const X509* x) {
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    if (x == nullptr || X509_digest(x, EVP_sha256(), md, &n) != 1)
        return {};
    std::string out;
    for (unsigned int i = 0; i < n; ++i)
        out += std::format("{:02x}", md[i]);
    return out;
}

/// The server SSL_CTX for a profile. Empty pointer and `err` set on failure.
std::unique_ptr<SSL_CTX, detail::SslCtxDel> make_server_ctx(const ListenerOptions& o,
                                                            const TestPki& p, std::string& err) {
    std::unique_ptr<SSL_CTX, detail::SslCtxDel> ctx(SSL_CTX_new(TLS_server_method()));
    if (!ctx) {
        err = last_ssl_error("SSL_CTX_new failed");
        return ctx;
    }
    const std::string* cert = &p.leaf_cert_pem;
    const std::string* key = &p.leaf_key_pem;
    if (o.tls_profile == TlsProfile::Untrusted) {
        cert = &p.untrusted_cert_pem;
        key = &p.untrusted_key_pem;
    } else if (o.tls_profile == TlsProfile::HostnameMismatch) {
        cert = &p.mismatch_cert_pem;
        key = &p.mismatch_key_pem;
    }
    if (!use_pem_pair(ctx.get(), *cert, *key)) {
        err = last_ssl_error("loading the fixture certificate failed");
        ctx.reset();
        return ctx;
    }
    // A bare TCP FIN reads as EOF (ZERO_RETURN) instead of a hard error; whether the client sent
    // close_notify first is recorded from the alert callback (client_close_notify).
    SSL_CTX_set_options(ctx.get(), SSL_OP_IGNORE_UNEXPECTED_EOF);
    SSL_CTX_set_session_cache_mode(ctx.get(), SSL_SESS_CACHE_OFF);
    SSL_CTX_set_num_tickets(ctx.get(), 0); // no post-handshake NewSessionTicket writes
    if (o.tls_profile == TlsProfile::Tls10Only || o.tls_profile == TlsProfile::Tls11Only) {
        const int v = o.tls_profile == TlsProfile::Tls10Only ? TLS1_VERSION : TLS1_1_VERSION;
        // TLS 1.0 / 1.1 need security level 0 in OpenSSL 3 (SHA-1 handshake signatures).
        SSL_CTX_set_security_level(ctx.get(), 0);
        if (SSL_CTX_set_cipher_list(ctx.get(), "DEFAULT:@SECLEVEL=0") != 1 ||
            SSL_CTX_set_min_proto_version(ctx.get(), v) != 1 ||
            SSL_CTX_set_max_proto_version(ctx.get(), v) != 1) {
            err = last_ssl_error("legacy TLS profile setup failed");
            ctx.reset();
            return ctx;
        }
    } else {
        const int min_version = o.tls_min_version != 0 ? o.tls_min_version : TLS1_2_VERSION;
        if (SSL_CTX_set_min_proto_version(ctx.get(), min_version) != 1 ||
            SSL_CTX_set_max_proto_version(ctx.get(), o.tls_max_version) != 1) {
            err = last_ssl_error("TLS version setup failed");
            ctx.reset();
            return ctx;
        }
    }
    if (o.client_auth != ClientAuth::None && !use_client_authority(ctx.get(), o, err))
        ctx.reset();
    return ctx;
}

// ── One connection ───────────────────────────────────────────────────────────

enum class Rd { Data, Eof, Reset, Error, Timeout, Stopped };

class Session {
public:
    /// Takes ownership of the accepted descriptor `fd`: closed in `finish()` (at the point the
    /// record needs the close to have happened) or, if `run()` never gets that far, by the
    /// destructor. `fd_` is the same number, kept as a plain int for the many read sites; it is
    /// not used after `finish()` has closed it.
    Session(std::shared_ptr<ListenerCore> core, OwnedFd fd, std::size_t index, int script_index,
            Script script, std::shared_ptr<std::atomic<bool>> done,
            std::shared_ptr<std::atomic<std::uint64_t>> app_rx)
        : core_(std::move(core)), fd_owner_(std::move(fd)), fd_(fd_owner_.get()),
          script_(std::move(script)), done_(std::move(done)), app_rx_(std::move(app_rx)) {
        rec_.index = index;
        rec_.script_index = script_index;
        rec_.accepted_at = Clock::now();
        rec_.tls = core_->ctx != nullptr;
        cap_ = rec_.accepted_at + core_->opts.connection_cap;
    }

    void run() {
        block_sigpipe_on_this_thread();
        try {
            body();
        } catch (...) {
            rec_.end_reason = "exception";
        }
        finish();
    }

private:
    // ── publication ──
    void publish() {
        rec_.client_alert = alerts_.read_alert;
        rec_.server_alert = alerts_.write_alert;
        rec_.client_close_notify = alerts_.read_close_notify;
        rec_.client_cert_requested = alerts_.cert_requested;
        {
            std::lock_guard lk(core_->mu);
            core_->records[rec_.index - 1] = rec_;
        }
        core_->cv.notify_all();
    }

    void end(const char* reason) {
        if (rec_.end_reason.empty())
            rec_.end_reason = reason;
    }

    void end_from(Rd r) {
        switch (r) {
        case Rd::Eof:
            rec_.peer_closed = true;
            end("peer-closed");
            break;
        case Rd::Reset:
            rec_.peer_reset = true;
            end("peer-reset");
            break;
        case Rd::Error:
            end("read-error");
            break;
        case Rd::Timeout:
            end("cap");
            break;
        case Rd::Stopped:
            end("stop");
            break;
        case Rd::Data:
            break;
        }
    }

    void finish() {
        rec_.finished = true;
        rec_.finished_at = Clock::now();
        end("done");
        {
            std::lock_guard lk(core_->mu);
            core_->live_fds.erase(fd_); // before close(): stop() must never shut a reused number
        }
        ssl_.reset(); // SSL_free never writes: a TLS shutdown is only ever an explicit step
        {
            KernelSample ks;
            if (kernel_sample(fd_, rec_.peer_closed, ks)) {
                rec_.kernel_bytes_received = ks.payload;
                rec_.kernel_bytes_received_raw = ks.raw;
                rec_.kernel_fin_counted = ks.fin;
                rec_.kernel_tcp_state = ks.state;
                // A reset after the FIN was already read: the read side saw the end of the stream
                // and stopped, so the reset (EPIPE, the kernel's answer in CLOSE_WAIT) is only
                // visible as the state. The server has not closed its side yet (the close is
                // below) and sent no FIN, so TCP_CLOSE after a read EOF is taken to be a reset.
                if (ks.state == TCP_CLOSE && rec_.peer_closed && !rec_.fin_sent)
                    rec_.peer_reset = true;
            }
        }
        fd_owner_.reset();
        rec_.client_alert = alerts_.read_alert;
        rec_.server_alert = alerts_.write_alert;
        rec_.client_close_notify = alerts_.read_close_notify;
        rec_.client_cert_requested = alerts_.cert_requested;
        {
            std::lock_guard lk(core_->mu);
            core_->records[rec_.index - 1] = rec_;
            done_->store(true);
            --core_->running;
        }
        core_->cv.notify_all();
    }

    [[nodiscard]] bool stopping() const { return core_->stop.load(); }

    // ── accounting of every application byte read ──
    void account_body(const char* d, std::size_t n) {
        rec_.body_bytes_received += n;
        if (rec_.request_body.size() < kMaxRecordedBody)
            rec_.request_body.append(d, std::min(n, kMaxRecordedBody - rec_.request_body.size()));
        if (rec_.request_chunked) {
            tail_.append(d, n);
            if (tail_.find("\r\n0\r\n\r\n") != std::string::npos)
                rec_.body_complete = true;
            if (tail_.size() > 16)
                tail_.erase(0, tail_.size() - 16);
        } else if (rec_.declared_content_length) {
            rec_.body_complete = rec_.body_bytes_received >= *rec_.declared_content_length;
        }
    }

    void on_head_complete() {
        rec_.head_complete = true;
        rec_.request_head = head_buf_;
        rec_.expect_100 = expects_100(head_buf_);
        if (auto te = header_value(head_buf_, "Transfer-Encoding");
            te && contains_token_ci(*te, "chunked")) {
            rec_.request_chunked = true;
            tail_ = "\r\n"; // so a body that is only "0\r\n\r\n" matches
        } else if (auto cl = header_value(head_buf_, "Content-Length")) {
            rec_.declared_content_length = std::strtoull(cl->c_str(), nullptr, 10);
            rec_.body_complete = *rec_.declared_content_length == 0;
        } else {
            rec_.body_complete = true; // no body declared
        }
    }

    void account_in(const char* d, std::size_t n) {
        rec_.app_bytes_received += n;
        app_rx_->store(rec_.app_bytes_received);
        if (rec_.head_complete || rec_.head_too_large) {
            if (rec_.head_complete)
                account_body(d, n);
            return;
        }
        const std::size_t before = head_buf_.size();
        head_buf_.append(d, n);
        const std::size_t from = before >= 3 ? before - 3 : 0;
        const auto p = head_buf_.find("\r\n\r\n", from);
        if (p != std::string::npos) {
            std::string rest = head_buf_.substr(p + 4);
            head_buf_.resize(p + 4);
            on_head_complete();
            if (!rest.empty())
                account_body(rest.data(), rest.size());
        } else if (head_buf_.size() > kMaxHead) {
            rec_.head_too_large = true;
            rec_.request_head = head_buf_.substr(0, kMaxHead);
        }
    }

    // ── bounded I/O ──
    /// One read (or peek) of up to `cap_n` bytes. Data is accounted only when not peeking.
    Rd read_some(char* buf, std::size_t cap_n, Clock::time_point until, std::size_t& n,
                 bool peek = false) {
        const Rd r = read_some_raw(buf, cap_n, until, n, peek);
        // stop() shuts the socket down, which reads as EOF / reset: that is "stop", not the client.
        return (r != Rd::Data && stopping()) ? Rd::Stopped : r;
    }

    Rd read_some_raw(char* buf, std::size_t cap_n, Clock::time_point until, std::size_t& n,
                     bool peek) {
        n = 0;
        until = std::min(until, cap_);
        const int want = static_cast<int>(std::min<std::size_t>(cap_n, INT_MAX));
        for (;;) {
            if (stopping())
                return Rd::Stopped;
            if (Clock::now() >= until)
                return Rd::Timeout;
            if (!ssl_ || SSL_pending(ssl_.get()) == 0) {
                pollfd p{fd_, POLLIN, 0};
                if (::poll(&p, 1, slice_ms(until)) <= 0)
                    continue;
            }
            if (ssl_ != nullptr) {
                ERR_clear_error();
                const int r =
                    peek ? SSL_peek(ssl_.get(), buf, want) : SSL_read(ssl_.get(), buf, want);
                if (r > 0) {
                    n = static_cast<std::size_t>(r);
                    if (!peek)
                        account_in(buf, n);
                    return Rd::Data;
                }
                const int e = SSL_get_error(ssl_.get(), r);
                if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE)
                    continue;
                if (e == SSL_ERROR_ZERO_RETURN) {
                    ERR_clear_error();
                    return Rd::Eof;
                }
                if (e == SSL_ERROR_SYSCALL && (errno == ECONNRESET || errno == EPIPE)) {
                    ERR_clear_error();
                    return Rd::Reset;
                }
                if (e == SSL_ERROR_SYSCALL &&
                    (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
                    continue;
                {
                    std::string why = last_ssl_error("SSL read failed");
                    if (rec_.tls_error.empty())
                        rec_.tls_error = std::move(why);
                }
                return Rd::Error;
            }
            const ssize_t r = ::recv(fd_, buf, static_cast<std::size_t>(want), peek ? MSG_PEEK : 0);
            if (r > 0) {
                n = static_cast<std::size_t>(r);
                if (!peek)
                    account_in(buf, n);
                return Rd::Data;
            }
            if (r == 0)
                return Rd::Eof;
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
                continue;
            if (errno == ECONNRESET || errno == EPIPE)
                return Rd::Reset;
            return Rd::Error;
        }
    }

    bool write_all(const char* d, std::size_t n) {
        std::size_t off = 0;
        while (off < n) {
            if (stopping()) {
                end("stop");
                return false;
            }
            if (Clock::now() >= cap_) {
                end("cap");
                return false;
            }
            const std::size_t len = std::min<std::size_t>(n - off, 1u << 20);
            if (ssl_ != nullptr) {
                ERR_clear_error();
                const int r = SSL_write(ssl_.get(), d + off, static_cast<int>(len));
                if (r > 0) {
                    off += static_cast<std::size_t>(r);
                    rec_.app_bytes_sent += static_cast<std::uint64_t>(r);
                    continue;
                }
                const int e = SSL_get_error(ssl_.get(), r);
                if (e == SSL_ERROR_WANT_WRITE || e == SSL_ERROR_WANT_READ ||
                    (e == SSL_ERROR_SYSCALL &&
                     (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))) {
                    pollfd p{fd_, POLLOUT, 0};
                    ::poll(&p, 1, kSliceMs);
                    continue;
                }
                ERR_clear_error();
                if (stopping()) {
                    end("stop");
                    return false;
                }
                if (e == SSL_ERROR_SYSCALL && (errno == EPIPE || errno == ECONNRESET))
                    rec_.peer_reset = true;
                end("write-failed");
                return false;
            }
            const ssize_t r = ::send(fd_, d + off, len, MSG_NOSIGNAL);
            if (r > 0) {
                off += static_cast<std::size_t>(r);
                rec_.app_bytes_sent += static_cast<std::uint64_t>(r);
                continue;
            }
            if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
                pollfd p{fd_, POLLOUT, 0};
                ::poll(&p, 1, kSliceMs);
                continue;
            }
            if (stopping()) {
                end("stop");
                return false;
            }
            if (r < 0 && (errno == EPIPE || errno == ECONNRESET))
                rec_.peer_reset = true;
            end("write-failed");
            return false;
        }
        return true;
    }

    /// The client is gone (FIN, RST or error seen on the raw socket), without reading anything.
    [[nodiscard]] bool peer_gone() const {
        if (stopping())
            return false; // our own SHUT_RDWR from stop(); the caller's stop check handles it
        pollfd p{fd_, POLLRDHUP, 0};
        if (::poll(&p, 1, 0) <= 0)
            return false;
        return (p.revents & (POLLRDHUP | POLLHUP | POLLERR)) != 0;
    }

    /// Records how the client ended the connection after a poll showed RDHUP, HUP or ERR, without
    /// reading: a reset that came with no FIN before it (SO_ERROR is ECONNRESET) is `peer_reset`;
    /// anything else, a FIN or a FIN followed by a reset (EPIPE), is `peer_closed`.
    void note_peer_end() {
        int e = 0;
        socklen_t len = sizeof e;
        if (::getsockopt(fd_, SOL_SOCKET, SO_ERROR, &e, &len) == 0 && e == ECONNRESET) {
            rec_.peer_reset = true;
            end("peer-reset");
            return;
        }
        rec_.peer_closed = true;
        end("peer-closed");
    }

    /// Sleeps `d` (bounded by the cap), reading nothing. False when stopped.
    bool pause(Ms d) {
        const auto until = std::min(Clock::now() + d, cap_);
        while (Clock::now() < until) {
            if (stopping()) {
                end("stop");
                return false;
            }
            std::this_thread::sleep_for(Ms(slice_ms(until)));
        }
        return true;
    }

    /// Reads nothing and writes nothing until the client closes, the cap or stop.
    void hold() {
        for (;;) {
            if (stopping()) {
                end("stop");
                return;
            }
            if (Clock::now() >= cap_) {
                end("cap");
                return;
            }
            pollfd p{fd_, POLLRDHUP, 0};
            if (::poll(&p, 1, slice_ms(cap_)) > 0 &&
                (p.revents & (POLLRDHUP | POLLHUP | POLLERR)) != 0) {
                if (stopping())
                    continue; // our own SHUT_RDWR; the loop head records "stop"
                note_peer_end();
                return;
            }
        }
    }

    // ── phases ──
    /// What the client showed: its own certificate, then the others of its chain (a server's
    /// chain view leaves the client's own out, so a repeat is skipped either way).
    void note_client_chain() {
        const X509* leaf = SSL_get0_peer_certificate(ssl_.get());
        if (leaf == nullptr)
            return;
        auto& out = rec_.client_chain_sha256;
        out.push_back(cert_sha256_hex(leaf));
        const STACK_OF(X509)* rest = SSL_get_peer_cert_chain(ssl_.get());
        for (int i = 0; rest != nullptr && i < sk_X509_num(rest); ++i) {
            auto d = cert_sha256_hex(sk_X509_value(rest, i));
            if (d != out.front())
                out.push_back(std::move(d));
        }
    }

    bool tls_accept() {
        ssl_.reset(SSL_new(core_->ctx.get()));
        if (!ssl_) {
            rec_.tls_error = last_ssl_error("SSL_new failed");
            end("handshake-failed");
            return false;
        }
        SSL_set_fd(ssl_.get(), fd_);
        SSL_set_app_data(ssl_.get(), &alerts_);
        SSL_set_info_callback(ssl_.get(), alert_cb);
        SSL_set_msg_callback(ssl_.get(), request_cb);
        SSL_set_mode(ssl_.get(),
                     SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
        const auto until = std::min(Clock::now() + core_->opts.handshake_timeout, cap_);
        for (;;) {
            ERR_clear_error();
            const int r = SSL_accept(ssl_.get());
            if (r == 1)
                break;
            const int e = SSL_get_error(ssl_.get(), r);
            const bool retry = e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE ||
                               (e == SSL_ERROR_SYSCALL &&
                                (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR));
            if (retry && !stopping() && Clock::now() < until) {
                pollfd p{fd_, POLLIN, 0};
                ::poll(&p, 1, slice_ms(until));
                continue;
            }
            if (retry) {
                rec_.tls_error = stopping() ? "stop" : "timeout";
                ERR_clear_error();
            } else {
                rec_.tls_error =
                    last_ssl_error(e == SSL_ERROR_SYSCALL ? "connection closed during the handshake"
                                                          : "handshake failed");
            }
            end(stopping() ? "stop" : "handshake-failed");
            publish();
            return false;
        }
        rec_.tls_handshake_done = true;
        rec_.tls_version = SSL_get_version(ssl_.get());
        const SSL_CIPHER* c = SSL_get_current_cipher(ssl_.get());
        rec_.tls_cipher = c != nullptr ? SSL_CIPHER_get_name(c) : "";
        note_client_chain();
        publish();
        return true;
    }

    /// Read exactly up to the head's blank line: peek, then consume no further than it.
    Rd read_head(Clock::time_point until) {
        char b[4096];
        while (!rec_.head_complete && !rec_.head_too_large) {
            std::size_t n = 0;
            Rd r = read_some(b, sizeof(b), until, n, /*peek=*/true);
            if (r != Rd::Data)
                return r;
            const std::size_t keep = std::min<std::size_t>(head_buf_.size(), 3);
            std::string probe = head_buf_.substr(head_buf_.size() - keep);
            probe.append(b, n);
            const auto p = probe.find("\r\n\r\n");
            const std::size_t take = p == std::string::npos ? n : p + 4 - keep;
            std::size_t got = 0;
            r = read_some(b, take, until, got);
            if (r != Rd::Data)
                return r;
        }
        publish();
        return Rd::Data;
    }

    Rd read_bytes(std::uint64_t want, Clock::time_point until) {
        char b[16384];
        while (rec_.app_bytes_received < want) {
            std::size_t n = 0;
            const auto left = want - rec_.app_bytes_received;
            const Rd r = read_some(b, std::min<std::uint64_t>(sizeof(b), left), until, n);
            if (r != Rd::Data)
                return r;
        }
        publish();
        return Rd::Data;
    }

    Rd read_body(Clock::time_point until) {
        char b[16384];
        while (!rec_.body_complete && rec_.body_bytes_received < script_.max_body) {
            std::uint64_t lim = script_.max_body - rec_.body_bytes_received;
            if (!rec_.request_chunked && rec_.declared_content_length)
                lim = std::min(lim, *rec_.declared_content_length - rec_.body_bytes_received);
            if (script_.body_read_chunk > 0)
                lim = std::min(lim, script_.body_read_chunk);
            std::size_t n = 0;
            const Rd r = read_some(b, std::min<std::uint64_t>(sizeof(b), lim), until, n);
            if (r != Rd::Data)
                return r;
            if (script_.body_read_interval.count() > 0) {
                // T5b slow drain: one chunk per interval (a chunk over 16 KiB takes several reads)
                chunk_got_ += n;
                if (chunk_got_ >= script_.body_read_chunk || script_.body_read_chunk == 0) {
                    chunk_got_ = 0;
                    publish();
                    const auto wake = std::min(Clock::now() + script_.body_read_interval, until);
                    while (Clock::now() < wake) {
                        if (stopping())
                            return Rd::Stopped;
                        std::this_thread::sleep_for(Ms(slice_ms(wake)));
                    }
                    if (Clock::now() >= until)
                        return Rd::Timeout;
                }
            }
        }
        publish();
        return Rd::Data;
    }

    bool maybe_send_100() {
        const bool send = script_.continue_100 == Continue100::Always ||
                          (script_.continue_100 == Continue100::IfExpected && rec_.expect_100);
        if (!send)
            return true;
        if (script_.continue_delay.count() > 0 && !pause(script_.continue_delay))
            return false;
        static constexpr char k100[] = "HTTP/1.1 100 Continue\r\n\r\n";
        if (!write_all(k100, sizeof(k100) - 1))
            return false;
        rec_.sent_100 = true;
        publish();
        return true;
    }

    /// False: the connection is over (EOF / reset / error / stop); a timeout returns true.
    bool read_phase() {
        const auto until = Clock::now() + script_.read_timeout;
        Rd r = Rd::Data;
        switch (script_.read) {
        case Read::Nothing:
            return true;
        case Read::Bytes:
            r = read_bytes(script_.read_bytes, until);
            break;
        case Read::Head:
            r = read_head(until);
            if (r == Rd::Data && !maybe_send_100())
                return false;
            break;
        case Read::Request:
            r = read_head(until);
            if (r == Rd::Data && !maybe_send_100())
                return false;
            if (r == Rd::Data && rec_.head_complete)
                r = read_body(until);
            break;
        }
        if (r == Rd::Data)
            return true;
        if (r == Rd::Timeout && Clock::now() < cap_) {
            rec_.read_timed_out = true;
            publish();
            return true;
        }
        end_from(r);
        return false;
    }

    void request_listener_close() {
        rec_.listener_close_requested = true;
        core_->close_listener_req.store(true);
        std::unique_lock lk(core_->mu);
        core_->cv.wait_for(lk, Ms(1000),
                           [this] { return core_->listener_closed || core_->stop.load(); });
    }

    // ── response ──
    std::string build_head(const Response& r) const {
        std::string h = "HTTP/1.1 " + std::to_string(r.status) + " " +
                        (r.reason.empty() ? std::string(reason_phrase(r.status)) : r.reason) +
                        "\r\n";
        for (const auto& [k, v] : r.headers)
            h += k + ": " + v + "\r\n";
        switch (r.framing) {
        case Framing::Length:
            h += "Content-Length: " +
                 std::to_string(r.declared_length ? *r.declared_length
                                                  : r.body.size() + r.filler_bytes) +
                 "\r\n";
            break;
        case Framing::Chunked:
            h += "Transfer-Encoding: chunked\r\n";
            break;
        case Framing::CloseDelimited:
        case Framing::NoBody:
            break;
        }
        if (r.connection_close)
            h += "Connection: close\r\n";
        h += "\r\n";
        return h;
    }

    /// Writes `n` bytes, dripped when `drip`: `drip_chunk` bytes per step, and `drip_interval`
    /// between one step and the next. The gap is waited out BEFORE a step (`drip_next_`), never
    /// after the last one, so a body that has been written whole is recorded as complete at once
    /// instead of racing the client's close. The client's close is watched during the gap.
    bool emit(const char* d, std::size_t n, const Response& r, bool drip) {
        if (!drip || n == 0)
            return write_all(d, n);
        const std::size_t step = std::max<std::size_t>(r.drip_chunk, 1);
        for (std::size_t i = 0; i < n; i += step) {
            if (!wait_drip_gap())
                return false;
            if (!write_all(d + i, std::min(step, n - i)))
                return false;
            drip_next_ = std::min(Clock::now() + r.drip_interval, cap_);
        }
        return true;
    }

    /// Waits until `drip_next_` (the previous step's gap), watching stop, the cap and the client.
    bool wait_drip_gap() {
        while (Clock::now() < drip_next_) {
            if (stopping()) {
                end("stop");
                return false;
            }
            if (peer_gone()) {
                note_peer_end();
                return false;
            }
            std::this_thread::sleep_for(Ms(std::min(slice_ms(drip_next_), 10)));
        }
        if (Clock::now() >= cap_) {
            end("cap");
            return false;
        }
        return true;
    }

    bool piece(const char* d, std::size_t n, const Response& r, bool drip) {
        if (r.framing != Framing::Chunked)
            return emit(d, n, r, drip);
        const std::string sz = std::format("{:x}\r\n", n);
        return emit(sz.data(), sz.size(), r, drip) && emit(d, n, r, drip) &&
               emit("\r\n", 2, r, drip);
    }

    /// Raw mode: the prefix at once, then the repeat unit until the client goes, a write fails,
    /// the cap or stop. Undripped, units are batched into 64 KiB writes (the spike's flood()).
    bool send_raw(const Response& r) {
        if (!write_all(r.raw_prefix.data(), r.raw_prefix.size()))
            return false;
        publish();
        if (r.raw_repeat.empty()) {
            rec_.response_complete = true;
            return true;
        }
        const bool drip = r.drip_interval.count() > 0;
        std::string unit = r.raw_repeat;
        if (!drip)
            while (unit.size() < kPiece)
                unit += r.raw_repeat;
        for (;;) {
            if (peer_gone()) {
                note_peer_end();
                return false;
            }
            if (!emit(unit.data(), unit.size(), r, drip))
                return false;
        }
    }

    bool send_response(const Response& r) {
        if (r.raw)
            return send_raw(r);
        const bool drip = r.drip_interval.count() > 0;
        const std::string head = build_head(r);
        if (!emit(head.data(), head.size(), r, drip && r.drip_head))
            return false;
        rec_.status_sent = r.status;
        publish();
        if (r.framing == Framing::NoBody) {
            rec_.response_complete = true;
            return true;
        }
        if (!r.body.empty() && !piece(r.body.data(), r.body.size(), r, drip))
            return false;
        const std::string filler(kPiece, 'x');
        for (std::uint64_t left = r.filler_bytes; left > 0;) {
            const std::size_t k = static_cast<std::size_t>(std::min<std::uint64_t>(left, kPiece));
            if (!piece(filler.data(), k, r, drip))
                return false;
            left -= k;
        }
        if (r.endless) {
            for (;;) {
                if (peer_gone()) {
                    note_peer_end();
                    return false;
                }
                if (!piece(filler.data(), filler.size(), r, drip))
                    return false;
            }
        }
        if (r.framing == Framing::Chunked && !emit("0\r\n\r\n", 5, r, drip))
            return false;
        rec_.response_complete = true;
        publish();
        return true;
    }

    // ── closes ──
    void send_close_notify() {
        if (!ssl_) {
            ::shutdown(fd_, SHUT_WR);
            rec_.fin_sent = true;
            return;
        }
        for (int i = 0; i < 50; ++i) {
            ERR_clear_error();
            const int r = SSL_shutdown(ssl_.get());
            if (r >= 0)
                break;
            const int e = SSL_get_error(ssl_.get(), r);
            if (e != SSL_ERROR_WANT_WRITE && e != SSL_ERROR_WANT_READ)
                break;
            pollfd p{fd_, POLLOUT, 0};
            ::poll(&p, 1, kSliceMs);
        }
        ERR_clear_error();
        rec_.close_notify_sent = true;
    }

    void send_fin() {
        ::shutdown(fd_, SHUT_WR);
        rec_.fin_sent = true;
    }

    void send_rst() {
        linger l{1, 0};
        ::setsockopt(fd_, SOL_SOCKET, SO_LINGER, &l, sizeof(l));
        rec_.rst_sent = true; // the RST leaves at close(), in finish()
        end("rst-sent");
    }

    /// Reads (and counts) until the client closes, `drain_for`, the cap or stop.
    void drain() {
        publish();
        const auto until = Clock::now() + script_.drain_for;
        char b[16384];
        for (;;) {
            std::size_t n = 0;
            const Rd r = read_some(b, sizeof(b), until, n);
            if (r == Rd::Data)
                continue;
            if (r == Rd::Timeout) {
                end(Clock::now() >= cap_ ? "cap" : "drain-timeout");
                return;
            }
            if (r == Rd::Error && ssl_ != nullptr) {
                raw_drain(until);
                return;
            }
            end_from(r);
            return;
        }
    }

    /// TLS read failed mid-drain: count the remaining raw bytes until EOF.
    void raw_drain(Clock::time_point until) {
        until = std::min(until, cap_);
        char b[16384];
        while (Clock::now() < until) {
            if (stopping()) {
                end("stop");
                return;
            }
            pollfd p{fd_, POLLIN, 0};
            if (::poll(&p, 1, slice_ms(until)) <= 0)
                continue;
            const ssize_t r = ::recv(fd_, b, sizeof(b), 0);
            if (r > 0) {
                rec_.raw_bytes_after_tls_error += static_cast<std::uint64_t>(r);
                continue;
            }
            if (stopping())
                continue; // the loop head records "stop"
            if (r == 0) {
                rec_.peer_closed = true;
                end("peer-closed");
                return;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
                continue;
            rec_.peer_reset = errno == ECONNRESET;
            end(rec_.peer_reset ? "peer-reset" : "read-error");
            return;
        }
        end("drain-timeout");
    }

    /// Handshake fault modes, on the raw socket (no OpenSSL on this side).
    void handshake_fault() {
        char b[4096];
        if (script_.handshake == Handshake::DripServerHello) {
            // Read (and discard) the ClientHello first, so the drip starts after it.
            pollfd p{fd_, POLLIN, 0};
            if (::poll(&p, 1, 2000) > 0) {
                const ssize_t r = ::recv(fd_, b, sizeof(b), 0);
                if (r > 0)
                    rec_.handshake_raw_bytes_received += static_cast<std::uint64_t>(r);
            }
            Response r;
            r.drip_interval = script_.response.drip_interval.count() > 0
                                  ? script_.response.drip_interval
                                  : Ms(200);
            r.drip_chunk = 1;
            rec_.action_at = Clock::now();
            publish();
            const auto* hello = reinterpret_cast<const char*>(kServerHello);
            for (;;) {
                if (peer_gone()) {
                    rec_.peer_closed = true;
                    end("peer-closed");
                    return;
                }
                if (!emit(hello, sizeof(kServerHello), r, true))
                    return;
            }
        }
        // SlowReadClientHello: one byte per interval, never an answer.
        rec_.action_at = Clock::now();
        publish();
        for (;;) {
            if (script_.handshake_read_interval.count() == 0) {
                hold();
                return;
            }
            if (!pause(script_.handshake_read_interval))
                return;
            if (stopping()) {
                end("stop");
                return;
            }
            if (Clock::now() >= cap_) {
                end("cap");
                return;
            }
            const ssize_t r = ::recv(fd_, b, 1, MSG_DONTWAIT);
            if (r > 0) {
                rec_.handshake_raw_bytes_received += 1;
                publish();
                continue;
            }
            if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
                continue;
            if (stopping()) {
                end("stop"); // our own SHUT_RDWR, not the client
                return;
            }
            if (r == 0) {
                rec_.peer_closed = true;
                end("peer-closed");
                return;
            }
            rec_.peer_reset = errno == ECONNRESET;
            end(rec_.peer_reset ? "peer-reset" : "read-error");
            return;
        }
    }

    void body() {
        // Short socket timeouts (50 ms): a blocking socket or OpenSSL call on this socket returns
        // (WANT_READ / WANT_WRITE for OpenSSL) within one timeout, so the loops re-check the stop
        // flag and their deadlines between calls.
        timeval tv{0, 50 * 1000};
        ::setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        ::setsockopt(fd_, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        publish();
        if (script_.handshake != Handshake::Normal) {
            handshake_fault();
            return;
        }
        if (rec_.tls && !tls_accept())
            return;
        if (!read_phase())
            return;
        if (script_.close_listener_after_read)
            request_listener_close();
        if (script_.pause.count() > 0 && !pause(script_.pause))
            return;
        rec_.action_at = Clock::now();
        rec_.app_bytes_at_action = rec_.app_bytes_received;
        rec_.body_bytes_at_action = rec_.body_bytes_received;
        {
            KernelSample ks;
            if (kernel_sample(fd_, rec_.peer_closed, ks))
                rec_.kernel_bytes_received_at_action = ks.payload;
        }
        publish();
        switch (script_.action) {
        case Action::Respond:
            break;
        case Action::CloseGracefully:
            send_close_notify();
            drain();
            return;
        case Action::Fin:
            send_fin();
            drain();
            return;
        case Action::Reset:
            send_rst();
            return;
        case Action::Hold:
            hold();
            return;
        }
        if (!send_response(script_.response))
            return;
        switch (script_.after) {
        case After::CloseGracefully:
            send_close_notify();
            drain();
            return;
        case After::Fin:
            send_fin();
            drain();
            return;
        case After::LateCloseNotify:
            if (!pause(script_.late_close_delay))
                return;
            send_close_notify();
            drain();
            return;
        case After::Hold:
            hold();
            return;
        case After::Reset:
            send_rst();
            return;
        }
    }

    std::shared_ptr<ListenerCore> core_;
    OwnedFd fd_owner_;
    int fd_; ///< fd_owner_'s number; declared after it, so it is set from the owner
    std::unique_ptr<SSL, detail::SslDel>
        ssl_; ///< freed in finish(), before the descriptor is closed
    Script script_;
    std::shared_ptr<std::atomic<bool>> done_;
    std::shared_ptr<std::atomic<std::uint64_t>> app_rx_;
    Clock::time_point cap_{};
    ConnectionRecord rec_;
    Alerts alerts_;
    std::string head_buf_;
    std::string tail_;
    std::uint64_t chunk_got_ = 0;
    Clock::time_point drip_next_{}; ///< the earliest time of the next dripped write
};

// ── Accept loop ──────────────────────────────────────────────────────────────

void close_listening_socket(ListenerCore& core) {
    std::lock_guard lk(core.mu);
    core.lfd.reset();
    core.listener_closed = true;
}

/// Takes ownership of `fd` and keeps it until the connection thread has started: it is then in
/// the thread's Session, which closes it exactly once (a refused or failed spawn closes it here, in
/// the owner's destructor). Every allocation that can throw happens before anything shared is
/// changed or the thread exists, so a throw leaves the listener's records as they were; the
/// `threads` slot is reserved first, so adding the started thread to it cannot throw. Only the
/// thread's own construction can still fail, and that is rolled back below.
void spawn_connection(const std::shared_ptr<ListenerCore>& core, OwnedFd fd) {
    // The response head and body are separate writes. With Nagle on, the body waits for the
    // client's delayed ACK (about 40 ms on Linux), which makes every timed script run late and
    // lets a later write (a "late" close_notify) overtake the client's own close. Observed on the
    // R8 case: the late close_notify arrived with the body, before the client closed.
    const int one = 1;
    (void)::setsockopt(fd.get(), IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    std::unique_lock lk(core->mu);
    if (core->records.size() >= core->opts.max_connections) {
        ++core->rejected;
        return; // the owner `fd` closes the descriptor on return
    }
    const std::size_t idx = core->records.size() + 1;
    const int sidx = idx - 1 < core->scripts.size() ? static_cast<int>(idx - 1) : -1;
    Script sc = sidx >= 0 ? core->scripts[static_cast<std::size_t>(sidx)] : core->opts.fallback;
    ConnectionRecord rec;
    rec.index = idx;
    rec.script_index = sidx;
    rec.accepted_at = Clock::now();
    rec.tls = core->ctx != nullptr;
    auto app_rx = std::make_shared<std::atomic<std::uint64_t>>(0);
    auto done = std::make_shared<std::atomic<bool>>(false);
    // Reserve first: these three can throw (bad_alloc) and leave the listener unchanged; after
    // them the push_backs below do not reallocate.
    core->records.reserve(idx);
    core->app_rx.reserve(idx);
    core->threads.reserve(idx);
    const int raw = fd.get();
    core->live_fds.emplace(raw, idx); // strong guarantee: a throw changes nothing
    core->records.push_back(std::move(rec));
    core->app_rx.push_back(app_rx);
    ++core->running;
    try {
        // The OwnedFd is moved into the thread's callable: if the thread cannot be created the
        // callable is destroyed with it and closes the descriptor; if it starts, the Session owns
        // it.
        std::thread th(
            [core, fd = std::move(fd), idx, sidx, sc = std::move(sc), done, app_rx]() mutable {
                Session s(core, std::move(fd), idx, sidx, std::move(sc), done, app_rx);
                s.run();
            });
        core->threads.emplace_back(std::move(th), done); // reserved above: cannot reallocate
    } catch (...) {
        // Only a failed thread construction gets here (std::system_error); no Session exists, so
        // nothing else decrements `running` or closes the descriptor.
        core->live_fds.erase(raw);
        --core->running;
        core->records.back().finished = true;
        core->records.back().end_reason = "exception";
        lk.unlock();
        core->cv.notify_all();
        return;
    }
    lk.unlock();
    core->cv.notify_all();
}

void accept_loop(std::shared_ptr<ListenerCore> core) {
    block_sigpipe_on_this_thread();
    while (!core->stop.load()) {
        if (core->close_listener_req.load()) {
            bool open = false;
            {
                std::lock_guard lk(core->mu);
                open = core->lfd.valid();
            }
            if (open) {
                close_listening_socket(*core);
                core->cv.notify_all();
            }
            std::this_thread::sleep_for(Ms(kSliceMs));
            continue;
        }
        // The number given to poll is read in one critical section, under the mutex that
        // close_listening_socket() holds while it resets the descriptor, and is used after the
        // section ends and can be stale. poll only waits and consumes nothing: a closed or reused
        // number costs at most one early wakeup or one wait of a slice. The number given to
        // accept4() is read and used in one critical section of its own, only if the descriptor is
        // valid there. The socket is non-blocking, so accept4() returns at once under the lock, and
        // no reset can run between that read and that call. Poll's number never reaches accept4().
        int lfd = -1;
        {
            std::lock_guard lk(core->mu);
            lfd = core->lfd.get();
        }
        if (lfd < 0) {
            std::this_thread::sleep_for(Ms(kSliceMs));
            continue;
        }
        pollfd p{lfd, POLLIN, 0};
        if (::poll(&p, 1, kSliceMs) <= 0)
            continue;
        OwnedFd fd;
        {
            std::lock_guard lk(core->mu);
            if (core->lfd.valid())
                fd.reset(::accept4(core->lfd.get(), nullptr, nullptr, SOCK_CLOEXEC));
        }
        if (!fd.valid())
            continue;
        spawn_connection(core, std::move(fd));
    }
    close_listening_socket(*core);
    core->cv.notify_all();
}

} // namespace

// ── Listener ─────────────────────────────────────────────────────────────────

Listener::Listener(ListenerOptions opts) : core_(std::make_shared<detail::ListenerCore>()) {
    ignore_sigpipe_process_wide();
    core_->opts = std::move(opts);
    core_->scripts = core_->opts.scripts;
    auto fail = [this](std::string what) {
        error_ = std::move(what);
        core_->lfd.reset();
    };
    if (core_->opts.tls) {
        const TestPki& p = core_->opts.pki != nullptr ? *core_->opts.pki : shared_test_pki();
        std::string err;
        core_->ctx = make_server_ctx(core_->opts, p, err);
        if (!core_->ctx) {
            fail("TLS context: " + err);
            return;
        }
    }
    core_->lfd.reset(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));
    if (!core_->lfd.valid()) {
        fail(std::string("socket: ") + std::strerror(errno));
        return;
    }
    if (core_->opts.rcvbuf > 0) {
        int v = core_->opts.rcvbuf;
        ::setsockopt(core_->lfd.get(), SOL_SOCKET, SO_RCVBUF, &v, sizeof(v));
    }
    {
        int v = 0;
        socklen_t vl = sizeof(v);
        if (::getsockopt(core_->lfd.get(), SOL_SOCKET, SO_RCVBUF, &v, &vl) == 0)
            core_->rcvbuf_actual = v;
    }
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = 0;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (::bind(core_->lfd.get(), reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0) {
        fail(std::string("bind: ") + std::strerror(errno));
        return;
    }
    if (::listen(core_->lfd.get(), core_->opts.backlog) != 0) {
        fail(std::string("listen: ") + std::strerror(errno));
        return;
    }
    socklen_t al = sizeof(a);
    if (::getsockname(core_->lfd.get(), reinterpret_cast<sockaddr*>(&a), &al) != 0) {
        fail(std::string("getsockname: ") + std::strerror(errno));
        return;
    }
    core_->port = ntohs(a.sin_port);
    try {
        acceptor_ = std::thread(accept_loop, core_);
    } catch (const std::exception& e) {
        fail(std::string("accept thread: ") + e.what());
        return;
    }
    ok_ = true;
}

Listener::~Listener() {
    stop();
}

bool Listener::ok() const {
    return ok_;
}
const std::string& Listener::error() const {
    return error_;
}
int Listener::port() const {
    return core_->port;
}
bool Listener::tls() const {
    return core_->opts.tls;
}
int Listener::rcvbuf_actual() const {
    return core_->rcvbuf_actual;
}

std::string Listener::url(const std::string& path) const {
    return std::string(tls() ? "https" : "http") + "://127.0.0.1:" + std::to_string(port()) + path;
}

std::string Listener::host_url(const std::string& path) const {
    return std::string(tls() ? "https" : "http") + "://" + kTestHostname + ":" +
           std::to_string(port()) + path;
}

void Listener::set_scripts(std::vector<Script> scripts) {
    std::lock_guard lk(core_->mu);
    core_->scripts = std::move(scripts);
}

std::size_t Listener::accepted() const {
    std::lock_guard lk(core_->mu);
    return core_->records.size();
}

std::size_t Listener::rejected_over_limit() const {
    std::lock_guard lk(core_->mu);
    return core_->rejected;
}

bool Listener::listener_closed() const {
    std::lock_guard lk(core_->mu);
    return core_->listener_closed;
}

std::vector<ConnectionSnapshot> Listener::snapshot_now() const {
    std::vector<ConnectionSnapshot> out;
    std::lock_guard lk(core_->mu);
    out.reserve(core_->records.size());
    for (const auto& r : core_->records) {
        ConnectionSnapshot s;
        s.index = r.index;
        s.taken_at = Clock::now();
        s.app_bytes_received = r.app_bytes_received;
        if (r.index >= 1 && r.index <= core_->app_rx.size())
            s.app_bytes_received = core_->app_rx[r.index - 1]->load();
        if (r.finished) {
            s.kernel_bytes_received = r.kernel_bytes_received; // the end sample, taken before close
            s.kernel_bytes_received_raw = r.kernel_bytes_received_raw;
            s.kernel_fin_counted = r.kernel_fin_counted;
            s.kernel_tcp_state = r.kernel_tcp_state;
        } else {
            s.live = true;
        }
        out.push_back(s);
    }
    // Live sockets: sample the kernel now. Safe under mu: a connection removes its fd from
    // live_fds (under mu) before it closes it, so no fd here can have been reused.
    for (const auto& [fd, idx] : core_->live_fds) {
        if (idx == 0 || idx > out.size())
            continue;
        KernelSample ks;
        if (kernel_sample(fd, core_->records[idx - 1].peer_closed, ks)) {
            out[idx - 1].kernel_bytes_received = ks.payload;
            out[idx - 1].kernel_bytes_received_raw = ks.raw;
            out[idx - 1].kernel_fin_counted = ks.fin;
            out[idx - 1].kernel_tcp_state = ks.state;
        }
    }
    return out;
}

std::vector<ConnectionRecord> Listener::records() const {
    return connections();
}

std::vector<ConnectionRecord> Listener::connections() const {
    std::lock_guard lk(core_->mu);
    return core_->records;
}

std::optional<ConnectionRecord> Listener::connection(std::size_t index) const {
    std::lock_guard lk(core_->mu);
    if (index == 0 || index > core_->records.size())
        return std::nullopt;
    return core_->records[index - 1];
}

bool Listener::wait_until(const std::function<bool(const std::vector<ConnectionRecord>&)>& pred,
                          Ms timeout) const {
    std::unique_lock lk(core_->mu);
    return core_->cv.wait_for(lk, timeout, [&] { return pred(core_->records); });
}

bool Listener::wait_for_accepted(std::size_t n, Ms timeout) const {
    return wait_until([n](const std::vector<ConnectionRecord>& r) { return r.size() >= n; },
                      timeout);
}

bool Listener::wait_for_finished(std::size_t n, Ms timeout) const {
    return wait_until(
        [n](const std::vector<ConnectionRecord>& r) {
            if (r.size() < n)
                return false;
            return std::all_of(r.begin(), r.begin() + static_cast<std::ptrdiff_t>(n),
                               [](const ConnectionRecord& c) { return c.finished; });
        },
        timeout);
}

bool Listener::stop() {
    if (stopped_)
        return stop_result_;
    stopped_ = true;
    core_->stop.store(true);
    if (acceptor_.joinable())
        acceptor_
            .join(); // never blocks: the accept loop polls in 20 ms slices on a non-blocking fd
    std::vector<detail::ConnThread> threads;
    {
        std::unique_lock lk(core_->mu);
        for (const auto& [fd, idx] : core_->live_fds)
            ::shutdown(fd, SHUT_RDWR);
        core_->cv.notify_all();
        core_->cv.wait_for(lk, core_->opts.stop_join_timeout,
                           [this] { return core_->running == 0; });
        threads = std::move(core_->threads);
        core_->threads.clear();
    }
    // Join every thread that finished. One that did not finish within stop_join_timeout is
    // detached rather than joined: joining it could block the test process for ever, and it is
    // memory-safe because the thread holds the shared core (its own shared_ptr) and nothing else of
    // the Listener. That is the fixture's only detach; it is reported below and stop() returns
    // false, so a test that depends on a clean stop fails visibly. ConnThread::retire() does the
    // join-or-detach, and its destructor does the same for a thread this loop never reached.
    std::size_t stuck = 0;
    for (auto& t : threads) {
        if (t.th.joinable() && !t.retire())
            ++stuck;
    }
    if (stuck != 0)
        std::cerr << std::format(
            "fake_vendor: {} connection thread(s) did not finish within {} ms; detached\n", stuck,
            core_->opts.stop_join_timeout.count());
    stop_result_ = stuck == 0;
    return stop_result_;
}

// ── RefusedPort / BlackHole ──────────────────────────────────────────────────

namespace {

int bind_loopback_ephemeral(int fd) {
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = 0;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0)
        return 0;
    socklen_t al = sizeof(a);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&a), &al) != 0)
        return 0;
    return ntohs(a.sin_port);
}

} // namespace

RefusedPort::RefusedPort() {
    fd_.reset(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    if (fd_.valid())
        port_ = bind_loopback_ephemeral(fd_.get()); // bound, never listen()ed: a SYN gets an RST
}

RefusedPort::~RefusedPort() = default;

BlackHole::BlackHole() {
    lfd_.reset(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    if (!lfd_.valid())
        return;
    port_ = bind_loopback_ephemeral(lfd_.get());
    if (port_ == 0 || ::listen(lfd_.get(), 0) != 0) {
        lfd_.reset();
        port_ = 0;
        return;
    }
    filler_.reset(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    if (!filler_.valid())
        return;
    timeval tv{2,
               0}; // the filler's connect completes at once (backlog 0 admits one); bound it anyway
    ::setsockopt(filler_.get(), SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(static_cast<std::uint16_t>(port_));
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (::connect(filler_.get(), reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0) {
        filler_.reset();
        return;
    }
    sockaddr_in l{};
    socklen_t ll = sizeof(l);
    if (::getsockname(filler_.get(), reinterpret_cast<sockaddr*>(&l), &ll) == 0)
        filler_port_ = ntohs(l.sin_port);
}

// The members close in reverse declaration order: the filler first, then the listener.
BlackHole::~BlackHole() = default;

// ── ScopedSigpipeBlock ───────────────────────────────────────────────────────

ScopedSigpipeBlock::ScopedSigpipeBlock() {
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGPIPE);
    pthread_sigmask(SIG_BLOCK, &s, &old_);
    was_blocked_ = sigismember(&old_, SIGPIPE) == 1;
}

ScopedSigpipeBlock::~ScopedSigpipeBlock() {
    if (!was_blocked_) {
        sigset_t pend;
        sigemptyset(&pend);
        if (sigpending(&pend) == 0 && sigismember(&pend, SIGPIPE) == 1) {
            sigset_t s;
            sigemptyset(&s);
            sigaddset(&s, SIGPIPE);
            const timespec zero{0, 0};
            (void)sigtimedwait(&s, nullptr, &zero);
        }
    }
    pthread_sigmask(SIG_SETMASK, &old_, nullptr);
}

} // namespace yuzu::test::fake_vendor
