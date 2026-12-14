/**
 * test_fake_vendor.cpp: self-tests for the fake vendor base fixture
 * (tests/unit/server/fake_vendor/fake_vendor.hpp; PR 0.2, gold plan row 0.2, spike plan §3B
 * R5.3).
 *
 * Each case drives one scripted behaviour with a client that is NOT the PR 0.2 transport: plain
 * sockets, a raw OpenSSL client (below), tls_probe.hpp's raw_tls_probe, or a stock
 * httplib::Client / SSLClient. Each checks two things: what the client saw (so the behaviour
 * really happened on the wire) and the fixture's server-side ground truth (so the record says what
 * happened). The comment on each case names the Part B / Stage test IDs the behaviour serves.
 *
 * Loopback only, ephemeral ports; no fixed port, no fixed path. Every wait is bounded.
 */

// Whole file compiled out under TSan: seven cases drive a stock httplib::Client or SSLClient, whose
// connect hits the glibc getaddrinfo_a crash under this repo's TSan build (#2504), as in
// test_webhook_store.cpp and the other loopback-httplib tests; the raw-socket cases go with them,
// so the fixture's threads have no TSan coverage from this file.
#if defined(__has_feature)
#if __has_feature(thread_sanitizer)
#define YUZU_TSAN_BUILD 1
#endif
#endif
#if defined(__SANITIZE_THREAD__)
#define YUZU_TSAN_BUILD 1
#endif

#ifndef YUZU_TSAN_BUILD

#include "fake_vendor.hpp"

#include "../gateway_peer_test_pki.hpp"
#include "../../tls_probe.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <signal.h>

#include <brotli/encode.h>
#include <httplib.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace fv = yuzu::test::fake_vendor;
using namespace std::chrono_literals;
using SteadyClock = std::chrono::steady_clock;

namespace {

constexpr fv::Ms kWait = 5000ms;

// ── Plain socket client ──────────────────────────────────────────────────────

struct Sock {
    int fd = -1;
    Sock() = default;
    explicit Sock(int f) : fd(f) {}
    ~Sock() { reset(); }
    Sock(const Sock&) = delete;
    Sock& operator=(const Sock&) = delete;
    Sock(Sock&& o) noexcept : fd(std::exchange(o.fd, -1)) {}
    Sock& operator=(Sock&& o) noexcept {
        if (this != &o) {
            reset();
            fd = std::exchange(o.fd, -1);
        }
        return *this;
    }
    void reset() {
        if (fd >= 0)
            ::close(fd);
        fd = -1;
    }
    /// close() with SO_LINGER {1, 0}: an RST at once, whatever is still queued to send. A plain
    /// close() queues the FIN behind unsent data, so a server that is not reading (zero window)
    /// never sees it; only an RST reaches it then.
    void abort() {
        if (fd >= 0) {
            const linger l{1, 0};
            ::setsockopt(fd, SOL_SOCKET, SO_LINGER, &l, sizeof(l));
        }
        reset();
    }
};

sockaddr_in loopback(int port) {
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(static_cast<std::uint16_t>(port));
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return a;
}

/// Blocking connect to 127.0.0.1:port with 5 s socket timeouts. On failure fd is -1 and
/// `*err` (when given) holds connect()'s errno.
Sock connect_to(int port, int* err = nullptr) {
    Sock s{::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0)};
    if (s.fd < 0) {
        if (err)
            *err = errno;
        return s;
    }
    timeval tv{5, 0};
    ::setsockopt(s.fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(s.fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    auto a = loopback(port);
    if (::connect(s.fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0) {
        if (err)
            *err = errno;
        s.reset();
    }
    return s;
}

bool send_all(int fd, std::string_view d) {
    std::size_t off = 0;
    while (off < d.size()) {
        const ssize_t r = ::send(fd, d.data() + off, d.size() - off, MSG_NOSIGNAL);
        if (r <= 0)
            return false;
        off += static_cast<std::size_t>(r);
    }
    return true;
}

enum class End { Eof, Reset, Timeout, Error };

struct Got {
    std::string bytes;
    End end = End::Error;
};

int poll_slice(SteadyClock::time_point until) {
    const auto left =
        std::chrono::duration_cast<std::chrono::milliseconds>(until - SteadyClock::now()).count();
    return static_cast<int>(std::clamp<long long>(left, 0, 100));
}

/// Reads until EOF, RST or an error, or until `wait` passes; `acc` keeps earlier bytes.
Got read_to_end(int fd, fv::Ms wait, std::string acc = {}) {
    Got g;
    g.bytes = std::move(acc);
    const auto until = SteadyClock::now() + wait;
    char b[16384];
    for (;;) {
        if (SteadyClock::now() >= until) {
            g.end = End::Timeout;
            return g;
        }
        pollfd p{fd, POLLIN, 0};
        const int pr = ::poll(&p, 1, poll_slice(until));
        if (pr < 0 && errno != EINTR) {
            g.end = End::Error;
            return g;
        }
        if (pr <= 0)
            continue;
        const ssize_t r = ::recv(fd, b, sizeof(b), 0);
        if (r > 0) {
            g.bytes.append(b, static_cast<std::size_t>(r));
            continue;
        }
        if (r == 0) {
            g.end = End::Eof;
            return g;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
            continue;
        g.end = errno == ECONNRESET ? End::Reset : End::Error;
        return g;
    }
}

/// Reads until `acc` contains `needle` (true), or EOF / error / `wait` (false).
bool read_until(int fd, std::string& acc, std::string_view needle, fv::Ms wait) {
    const auto until = SteadyClock::now() + wait;
    char b[16384];
    while (acc.find(needle) == std::string::npos) {
        if (SteadyClock::now() >= until)
            return false;
        pollfd p{fd, POLLIN, 0};
        if (::poll(&p, 1, poll_slice(until)) <= 0)
            continue;
        const ssize_t r = ::recv(fd, b, sizeof(b), 0);
        if (r > 0)
            acc.append(b, static_cast<std::size_t>(r));
        else if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR))
            return false;
    }
    return true;
}

/// Reads until `acc` holds at least `n` bytes (true), or EOF / error / `wait` (false).
bool read_at_least(int fd, std::string& acc, std::size_t n, fv::Ms wait) {
    const auto until = SteadyClock::now() + wait;
    char b[65536];
    while (acc.size() < n) {
        if (SteadyClock::now() >= until)
            return false;
        pollfd p{fd, POLLIN, 0};
        if (::poll(&p, 1, poll_slice(until)) <= 0)
            continue;
        const ssize_t r = ::recv(fd, b, sizeof(b), 0);
        if (r > 0)
            acc.append(b, static_cast<std::size_t>(r));
        else if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR))
            return false;
    }
    return true;
}

/// Sends as much of `d` as the socket takes without blocking for `wait` (the peer is not reading);
/// returns the byte count sent.
std::size_t send_what_fits(int fd, std::string_view d, fv::Ms wait) {
    std::size_t off = 0;
    auto idle_until = SteadyClock::now() + wait;
    while (off < d.size() && SteadyClock::now() < idle_until) {
        const ssize_t r = ::send(fd, d.data() + off, d.size() - off, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (r > 0) {
            off += static_cast<std::size_t>(r);
            idle_until = SteadyClock::now() + wait; // progress: wait again
            continue;
        }
        if (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
            break;
        pollfd p{fd, POLLOUT, 0};
        ::poll(&p, 1, poll_slice(idle_until));
    }
    return off;
}

fv::ListenerOptions scripted(std::vector<fv::Script> scripts) {
    fv::ListenerOptions o;
    o.scripts = std::move(scripts);
    return o;
}

std::string body_of(const std::string& resp) {
    const auto p = resp.find("\r\n\r\n");
    return p == std::string::npos ? std::string{} : resp.substr(p + 4);
}

std::string head_of(const std::string& resp) {
    const auto p = resp.find("\r\n\r\n");
    return p == std::string::npos ? resp : resp.substr(0, p + 4);
}

const std::string kGet = "GET /x HTTP/1.1\r\nHost: vendor.test\r\nConnection: close\r\n\r\n";

std::string post_head(std::uint64_t content_length, const std::string& extra = "") {
    return "POST /upload HTTP/1.1\r\nHost: vendor.test\r\nContent-Length: " +
           std::to_string(content_length) + "\r\n" + extra + "\r\n";
}

// ── Raw OpenSSL client ───────────────────────────────────────────────────────

struct TlsClientOptions {
    std::string ca_pem;                   ///< empty: no verification at all
    std::string host = fv::kTestHostname; ///< SNI; with ca_pem also the name verified
    int min_version = TLS1_2_VERSION;
    int max_version = 0;
    int security_level = -1;
};

struct TlsGot {
    std::string bytes;
    bool close_notify = false; ///< the server's close_notify arrived
    bool eof = false;          ///< the stream ended (close_notify, FIN or error)
};

/// One TLS connection: connect and handshake in the constructor (bounded at 5 s).
class TlsClient {
public:
    TlsClient(int port, const TlsClientOptions& o) {
        sock_ = connect_to(port);
        if (sock_.fd < 0) {
            error = "connect failed";
            return;
        }
        ctx_.reset(SSL_CTX_new(TLS_client_method()));
        if (!ctx_) {
            error = "SSL_CTX_new failed";
            return;
        }
        SSL_CTX_set_min_proto_version(ctx_.get(), o.min_version);
        SSL_CTX_set_max_proto_version(ctx_.get(), o.max_version);
        if (o.security_level >= 0)
            SSL_CTX_set_security_level(ctx_.get(), o.security_level);
        if (o.ca_pem.empty()) {
            SSL_CTX_set_verify(ctx_.get(), SSL_VERIFY_NONE, nullptr);
        } else {
            namespace gp = yuzu::test::gwpeer::detail;
            const gp::BioU b{BIO_new_mem_buf(o.ca_pem.data(), static_cast<int>(o.ca_pem.size()))};
            const gp::X509U ca{b ? PEM_read_bio_X509(b.get(), nullptr, nullptr, nullptr) : nullptr};
            const bool added =
                ca != nullptr &&
                X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx_.get()), ca.get()) == 1;
            if (!added) {
                error = "loading the CA failed";
                return;
            }
            SSL_CTX_set_verify(ctx_.get(), SSL_VERIFY_PEER, nullptr);
        }
        ssl_.reset(SSL_new(ctx_.get()));
        if (!ssl_) {
            error = "SSL_new failed";
            return;
        }
        SSL_set_fd(ssl_.get(), sock_.fd);
        SSL_set_tlsext_host_name(ssl_.get(), o.host.c_str());
        if (!o.ca_pem.empty())
            SSL_set1_host(ssl_.get(), o.host.c_str());
        fv::ScopedSigpipeBlock no_sigpipe;
        const auto until = SteadyClock::now() + 5s;
        for (;;) {
            ERR_clear_error();
            const int r = SSL_connect(ssl_.get());
            if (r == 1) {
                handshake_ok = true;
                version = SSL_get_version(ssl_.get());
                break;
            }
            const int e = SSL_get_error(ssl_.get(), r);
            if ((e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) &&
                SteadyClock::now() < until)
                continue;
            char buf[256] = "handshake failed";
            if (const unsigned long ec = ERR_peek_last_error(); ec != 0)
                ERR_error_string_n(ec, buf, sizeof(buf));
            error = buf;
            break;
        }
        ERR_clear_error();
    }

    bool write(std::string_view d) {
        if (!handshake_ok)
            return false;
        fv::ScopedSigpipeBlock no_sigpipe;
        std::size_t off = 0;
        while (off < d.size()) {
            const int r = SSL_write(ssl_.get(), d.data() + off, static_cast<int>(d.size() - off));
            if (r <= 0) {
                ERR_clear_error();
                return false;
            }
            off += static_cast<std::size_t>(r);
        }
        return true;
    }

    /// Reads until `acc` contains `needle` (true), or the stream ends / `wait` passes (false).
    bool read_until(std::string& acc, std::string_view needle, fv::Ms wait) {
        TlsGot g = read_impl(wait, &needle);
        acc += g.bytes;
        return acc.find(needle) != std::string::npos;
    }

    TlsGot read_to_end(fv::Ms wait) { return read_impl(wait, nullptr); }

    bool handshake_ok = false;
    std::string version;
    std::string error;

private:
    TlsGot read_impl(fv::Ms wait, const std::string_view* needle) {
        TlsGot g;
        if (!handshake_ok) {
            g.eof = true;
            return g;
        }
        const auto until = SteadyClock::now() + wait;
        char b[16384];
        while (SteadyClock::now() < until) {
            if (needle != nullptr && g.bytes.find(*needle) != std::string::npos)
                return g;
            if (SSL_pending(ssl_.get()) == 0) {
                pollfd p{sock_.fd, POLLIN, 0};
                if (::poll(&p, 1, poll_slice(until)) <= 0)
                    continue;
            }
            ERR_clear_error();
            const int r = SSL_read(ssl_.get(), b, sizeof(b));
            if (r > 0) {
                g.bytes.append(b, static_cast<std::size_t>(r));
                continue;
            }
            const int e = SSL_get_error(ssl_.get(), r);
            if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE)
                continue;
            g.close_notify = (SSL_get_shutdown(ssl_.get()) & SSL_RECEIVED_SHUTDOWN) != 0;
            g.eof = true;
            ERR_clear_error();
            return g;
        }
        return g;
    }

    // Destroyed in reverse: the SSL, then the context, then the socket (SSL_free never closes it).
    Sock sock_;
    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx_{nullptr, &SSL_CTX_free};
    std::unique_ptr<SSL, decltype(&SSL_free)> ssl_{nullptr, &SSL_free};
};

std::string brotli_encode(const std::string& in) {
    std::string out(BrotliEncoderMaxCompressedSize(in.size()), '\0');
    std::size_t n = out.size();
    REQUIRE(BrotliEncoderCompress(5, 22, BROTLI_MODE_GENERIC, in.size(),
                                  reinterpret_cast<const uint8_t*>(in.data()), &n,
                                  reinterpret_cast<uint8_t*>(out.data())) == BROTLI_TRUE);
    out.resize(n);
    return out;
}

/// Canned gzip bytes (a gzip member of "hello"). The fixture sends them verbatim; nothing decodes
/// them here (this build has no zlib, spike plan §3B T7f).
const std::string kGzipBytes{"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\xcb\x48\xcd\xc9\xc9\x07\x00"
                             "\x86\xa6\x10\x36\x05\x00\x00\x00",
                             25};

std::unique_ptr<httplib::Client> plain_client(int port) {
    auto c = std::make_unique<httplib::Client>("127.0.0.1", port);
    c->set_connection_timeout(2, 0);
    c->set_read_timeout(5, 0);
    c->set_write_timeout(5, 0);
    return c;
}

} // namespace

// ── Plain HTTP basics ────────────────────────────────────────────────────────

// Control for every case below; T7h (within the cap, complete). Ground truth: one connection,
// the head verbatim, no body, application byte count equal to the head.
TEST_CASE("fake_vendor: the default script answers 200 and records the request head",
          "[fake_vendor]") {
    fv::Listener l;
    REQUIRE(l.ok());
    CHECK(l.port() > 0);
    CHECK_FALSE(l.tls());
    {
        auto cli = plain_client(l.port());
        auto res = cli->Get("/probe");
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(res->body == "ok");
    }
    REQUIRE(l.wait_for_finished(1, kWait));
    const auto c = l.connections();
    REQUIRE(c.size() == 1);
    CHECK(c[0].index == 1);
    CHECK(c[0].script_index == -1);
    CHECK_FALSE(c[0].tls);
    CHECK(c[0].head_complete);
    CHECK(c[0].request_head.rfind("GET /probe HTTP/1.1\r\n", 0) == 0);
    CHECK(c[0].request_head.size() >= 4);
    CHECK(c[0].request_head.substr(c[0].request_head.size() - 4) == "\r\n\r\n");
    CHECK(c[0].body_complete);
    CHECK(c[0].body_bytes_received == 0);
    CHECK(c[0].app_bytes_received == c[0].request_head.size());
    CHECK(c[0].status_sent == 200);
    CHECK(c[0].response_complete);
    CHECK(c[0].peer_closed);
    CHECK(l.stop());
}

// Ground truth fields every Part B pass rule reads ("1 complete request", T7g/T7h; the body half
// of EF and T3c): a complete Content-Length body, and one the client cut short.
TEST_CASE("fake_vendor: records whether a full body arrived", "[fake_vendor]") {
    fv::Listener l;
    REQUIRE(l.ok());
    {
        Sock s = connect_to(l.port());
        REQUIRE(s.fd >= 0);
        REQUIRE(send_all(s.fd, post_head(10) + "0123456789"));
        const Got g = read_to_end(s.fd, kWait);
        CHECK(g.end == End::Eof);
        CHECK(g.bytes.rfind("HTTP/1.1 200 OK\r\n", 0) == 0);
    }
    {
        Sock s = connect_to(l.port());
        REQUIRE(s.fd >= 0);
        REQUIRE(send_all(s.fd, post_head(10) + "0123"));
        ::shutdown(s.fd, SHUT_WR); // the body ends at 4 of 10 bytes
        const Got g = read_to_end(s.fd, kWait);
        CHECK(g.end == End::Eof);
        CHECK(g.bytes.empty()); // no response: the read phase ended at the client's FIN
    }
    REQUIRE(l.wait_for_finished(2, kWait));
    const auto c = l.connections();
    REQUIRE(c.size() == 2);
    CHECK(c[0].declared_content_length == std::optional<std::uint64_t>{10});
    CHECK(c[0].body_bytes_received == 10);
    CHECK(c[0].body_complete);
    // R-a2 item 1: on a plain listener that read everything, the kernel and application counts
    // agree.
    REQUIRE(c[0].kernel_bytes_received.has_value());
    CHECK(*c[0].kernel_bytes_received == c[0].app_bytes_received);
    REQUIRE(c[1].kernel_bytes_received.has_value());
    CHECK(*c[1].kernel_bytes_received == c[1].app_bytes_received);
    // Both clients closed before the end sample: the kernel counted each FIN as one more byte.
    for (const auto& r : c) {
        CHECK(r.kernel_fin_counted);
        REQUIRE(r.kernel_bytes_received_raw.has_value());
        CHECK(*r.kernel_bytes_received_raw == r.app_bytes_received + 1);
    }
    CHECK(c[1].head_complete);
    CHECK(c[1].body_bytes_received == 4);
    CHECK_FALSE(c[1].body_complete);
    CHECK(c[1].status_sent == -1);
    CHECK(c[1].peer_closed);
    CHECK(c[1].end_reason == "peer-closed");
}

// T3a (RST after a partial read), T1e(iii) (the request was written, then the connection fails).
TEST_CASE("fake_vendor: Read::Bytes reads exactly N bytes, then Reset sends an RST",
          "[fake_vendor]") {
    fv::Script sc;
    sc.read = fv::Read::Bytes;
    sc.read_bytes = 5;
    sc.action = fv::Action::Reset;
    fv::Listener l{scripted({sc})};
    REQUIRE(l.ok());
    Sock s = connect_to(l.port());
    REQUIRE(s.fd >= 0);
    REQUIRE(send_all(s.fd, kGet));
    const Got g = read_to_end(s.fd, kWait);
    CHECK(g.end == End::Reset);
    CHECK(g.bytes.empty());
    REQUIRE(l.wait_for_finished(1, kWait));
    const auto c = l.connection(1);
    REQUIRE(c);
    CHECK(c->script_index == 0);
    CHECK(c->app_bytes_received == 5);
    CHECK_FALSE(c->head_complete);
    CHECK(c->rst_sent);
    CHECK(c->end_reason == "rst-sent");
}

// T9d-i (RST after the head), T1e(iii), T3c (with max_body). The head is read exactly: no body
// byte is consumed, so body_bytes_at_action is 0 although the client sent body bytes.
TEST_CASE("fake_vendor: RST after the request head, with no body byte read", "[fake_vendor]") {
    fv::Listener l{scripted({fv::Script::reset_after(fv::Read::Head)})};
    REQUIRE(l.ok());
    const std::string head = post_head(100000);
    Sock s = connect_to(l.port());
    REQUIRE(s.fd >= 0);
    REQUIRE(send_all(s.fd, head + std::string(1000, 'b')));
    const Got g = read_to_end(s.fd, kWait);
    CHECK(g.end == End::Reset);
    REQUIRE(l.wait_for_finished(1, kWait));
    const auto c = l.connection(1);
    REQUIRE(c);
    CHECK(c->head_complete);
    CHECK(c->request_head == head);
    CHECK(c->body_bytes_at_action == 0);
    CHECK(c->app_bytes_received == head.size());
    // R-a2 item 1: the body reached the server's kernel (one loopback send), not the application.
    REQUIRE(c->kernel_bytes_received.has_value());
    CHECK(*c->kernel_bytes_received == head.size() + 1000);
    CHECK(c->declared_content_length == std::optional<std::uint64_t>{100000});
    CHECK_FALSE(c->body_complete);
    CHECK(c->rst_sent);
}

// T3b (never read, act after a delay), T9e / EF timing: "read nothing (hold) for a duration".
TEST_CASE("fake_vendor: Read::Nothing plus a pause answers late without reading first",
          "[fake_vendor]") {
    fv::Script sc = fv::Script::ok();
    sc.read = fv::Read::Nothing;
    sc.pause = 300ms;
    fv::Listener l{scripted({sc})};
    REQUIRE(l.ok());
    Sock s = connect_to(l.port());
    REQUIRE(s.fd >= 0);
    const auto t0 = SteadyClock::now();
    REQUIRE(send_all(s.fd, kGet));
    std::string acc;
    REQUIRE(read_until(s.fd, acc, "HTTP/1.1 200", kWait));
    CHECK(SteadyClock::now() - t0 >= 250ms);
    const Got g = read_to_end(s.fd, kWait, acc);
    CHECK(g.end == End::Eof);
    s.reset();
    REQUIRE(l.wait_for_finished(1, kWait));
    const auto c = l.connection(1);
    REQUIRE(c);
    CHECK(c->app_bytes_at_action == 0); // nothing read before the answer
    CHECK(c->action_at - c->accepted_at >= 250ms);
    CHECK(c->status_sent == 200);
    // The graceful close then drained the request, so it is counted after the fact.
    CHECK(c->app_bytes_received == kGet.size());
}

// T8f (FIN after the request is read: httplib's resend precondition over plain HTTP).
TEST_CASE("fake_vendor: Fin after the request closes with no response byte", "[fake_vendor]") {
    fv::Listener l{scripted({fv::Script::fin_after(fv::Read::Request)})};
    REQUIRE(l.ok());
    {
        Sock s = connect_to(l.port());
        REQUIRE(s.fd >= 0);
        REQUIRE(send_all(s.fd, kGet));
        const Got g = read_to_end(s.fd, kWait);
        CHECK(g.end == End::Eof);
        CHECK(g.bytes.empty());
    }
    REQUIRE(l.wait_for_finished(1, kWait));
    const auto c = l.connection(1);
    REQUIRE(c);
    CHECK(c->body_complete);
    CHECK(c->fin_sent);
    CHECK(c->status_sent == -1);
    CHECK(c->app_bytes_sent == 0);
}

// T8a-d / T1e: connection 1 and connection 2 must behave differently (the resend tests).
TEST_CASE("fake_vendor: the Nth accepted connection gets the Nth script, then the fallback",
          "[fake_vendor]") {
    fv::ListenerOptions o;
    o.scripts = {fv::Script::reset_after(fv::Read::Head), fv::Script::ok("second")};
    o.fallback = fv::Script::ok("third");
    fv::Listener l{o};
    REQUIRE(l.ok());
    {
        Sock s = connect_to(l.port());
        REQUIRE(s.fd >= 0);
        REQUIRE(send_all(s.fd, kGet));
        CHECK(read_to_end(s.fd, kWait).end == End::Reset);
    }
    for (const char* want : {"second", "third"}) {
        Sock s = connect_to(l.port());
        REQUIRE(s.fd >= 0);
        REQUIRE(send_all(s.fd, kGet));
        const Got g = read_to_end(s.fd, kWait);
        CHECK(g.end == End::Eof);
        CHECK(body_of(g.bytes) == want);
    }
    REQUIRE(l.wait_for_finished(3, kWait));
    const auto c = l.connections();
    REQUIRE(c.size() == 3);
    CHECK(c[0].script_index == 0);
    CHECK(c[1].script_index == 1);
    CHECK(c[2].script_index == -1);
    CHECK(l.accepted() == 3);
}

// T8c (the listener is closed before the server closes connection 1, so a resend is refused).
TEST_CASE("fake_vendor: close_listener_after_read refuses later connections", "[fake_vendor]") {
    fv::Script sc = fv::Script::close_notify_after(fv::Read::Request);
    sc.close_listener_after_read = true;
    fv::Listener l{scripted({sc})};
    REQUIRE(l.ok());
    {
        Sock s = connect_to(l.port());
        REQUIRE(s.fd >= 0);
        REQUIRE(send_all(s.fd, kGet));
        CHECK(read_to_end(s.fd, kWait).end == End::Eof);
    }
    CHECK(l.listener_closed());
    int err = 0;
    Sock again = connect_to(l.port(), &err);
    CHECK(again.fd < 0);
    CHECK(err == ECONNREFUSED);
    REQUIRE(l.wait_for_finished(1, kWait));
    CHECK(l.connection(1)->listener_close_requested);
    CHECK(l.accepted() == 1);
}

// T9e and the EF-<code> batch: the final response before the body is read; EF-*-hold keeps the
// connection open, never reading.
TEST_CASE("fake_vendor: early final response before the body is read", "[fake_vendor]") {
    const int code = GENERATE(200, 204, 413);
    CAPTURE(code);
    fv::Listener l{scripted({fv::Script::early_final(code)})};
    REQUIRE(l.ok());
    {
        Sock s = connect_to(l.port());
        REQUIRE(s.fd >= 0);
        REQUIRE(send_all(s.fd, post_head(1 << 20))); // declares 1 MiB, sends none of it
        std::string acc;
        REQUIRE(read_until(s.fd, acc, "\r\n\r\n", kWait));
        CHECK(acc.rfind("HTTP/1.1 " + std::to_string(code) + " ", 0) == 0);
        if (code == 204)
            CHECK(acc.find("Content-Length") == std::string::npos);
        // Hold: the server neither closes nor reads, so nothing more arrives.
        const Got g = read_to_end(s.fd, 200ms, acc);
        CHECK(g.end == End::Timeout);
    }
    REQUIRE(l.wait_for_finished(1, kWait));
    const auto c = l.connection(1);
    REQUIRE(c);
    CHECK(c->status_sent == code);
    CHECK(c->head_complete);
    CHECK(c->body_bytes_at_action == 0);
    CHECK(c->body_bytes_received == 0);
    CHECK_FALSE(c->body_complete);
    CHECK(c->peer_closed); // the hold ended at the client's close
}

// T9a / T9f (the Expect path the Stage 3 harness modelled): 100 only when expected.
TEST_CASE("fake_vendor: Continue100::IfExpected sends 100 Continue before reading the body",
          "[fake_vendor]") {
    fv::Script sc = fv::Script::ok();
    sc.continue_100 = fv::Continue100::IfExpected;
    fv::Listener l{scripted({sc, sc})};
    REQUIRE(l.ok());
    {
        Sock s = connect_to(l.port());
        REQUIRE(s.fd >= 0);
        REQUIRE(send_all(s.fd, post_head(5, "Expect: 100-continue\r\n")));
        std::string acc;
        REQUIRE(read_until(s.fd, acc, "HTTP/1.1 100 Continue\r\n\r\n", kWait));
        REQUIRE(send_all(s.fd, "hello"));
        const Got g = read_to_end(s.fd, kWait, acc);
        CHECK(g.bytes.find("HTTP/1.1 200 OK\r\n") != std::string::npos);
    }
    {
        Sock s = connect_to(l.port());
        REQUIRE(s.fd >= 0);
        REQUIRE(send_all(s.fd, post_head(5) + "hello"));
        const Got g = read_to_end(s.fd, kWait);
        CHECK(g.bytes.find("100 Continue") == std::string::npos);
    }
    REQUIRE(l.wait_for_finished(2, kWait));
    const auto c = l.connections();
    CHECK(c[0].expect_100);
    CHECK(c[0].sent_100);
    CHECK(c[0].body_complete);
    CHECK_FALSE(c[1].expect_100);
    CHECK_FALSE(c[1].sent_100);
}

// ── Response shapes ──────────────────────────────────────────────────────────

// T4c / T4d slow drip (body dripped after an immediate head); T4a / T4b drip the head too.
TEST_CASE("fake_vendor: a dripped body arrives at the set rate", "[fake_vendor]") {
    fv::Response r;
    r.body = "abcde";
    r.drip_interval = 60ms;
    r.drip_chunk = 1;
    r.drip_head = false;
    fv::Listener l{scripted({fv::Script::respond(r)})};
    REQUIRE(l.ok());
    Sock s = connect_to(l.port());
    REQUIRE(s.fd >= 0);
    REQUIRE(send_all(s.fd, kGet));
    std::string acc;
    REQUIRE(read_until(s.fd, acc, "\r\n\r\n", kWait));
    const auto t_head = SteadyClock::now();
    REQUIRE(read_until(s.fd, acc, "\r\n\r\nabcde", kWait));
    // Five bytes, one per 60 ms: the last one is at least 4 intervals after the first.
    CHECK(SteadyClock::now() - t_head >= 200ms);
    CHECK(body_of(acc) == "abcde");
    s.reset();
    REQUIRE(l.wait_for_finished(1, kWait));
    CHECK(l.connection(1)->response_complete);
}

// T7c (lying Content-Length of 1 TiB) and T7g (Content-Length 1000, 500 bytes, FIN).
TEST_CASE("fake_vendor: lying and truncated Content-Length", "[fake_vendor]") {
    fv::Response lie;
    lie.body = "abc";
    lie.declared_length = 1ULL << 40;
    fv::Script s_lie = fv::Script::respond(lie);
    s_lie.after = fv::After::Fin;
    fv::Response trunc;
    trunc.body = std::string(500, 't');
    trunc.declared_length = 1000;
    fv::Script s_trunc = fv::Script::respond(trunc);
    s_trunc.after = fv::After::Fin;
    fv::Listener l{scripted({s_lie, s_trunc})};
    REQUIRE(l.ok());
    {
        Sock s = connect_to(l.port());
        REQUIRE(s.fd >= 0);
        REQUIRE(send_all(s.fd, kGet));
        const Got g = read_to_end(s.fd, kWait);
        CHECK(g.end == End::Eof);
        CHECK(head_of(g.bytes).find("Content-Length: 1099511627776\r\n") != std::string::npos);
        CHECK(body_of(g.bytes) == "abc");
    }
    {
        Sock s = connect_to(l.port());
        REQUIRE(s.fd >= 0);
        REQUIRE(send_all(s.fd, kGet));
        const Got g = read_to_end(s.fd, kWait);
        CHECK(g.end == End::Eof);
        CHECK(head_of(g.bytes).find("Content-Length: 1000\r\n") != std::string::npos);
        CHECK(body_of(g.bytes) == std::string(500, 't'));
    }
    REQUIRE(l.wait_for_finished(2, kWait));
    for (const auto& c : l.connections()) {
        CHECK(c.fin_sent);
        CHECK_FALSE(c.close_notify_sent);
        CHECK(c.response_complete); // every SCRIPTED byte went out; the lie is in the header
    }
}

// T7b (endless chunked), T7c (lying length, endless), T7d (no length, endless until close).
TEST_CASE("fake_vendor: an endless body runs until the client closes", "[fake_vendor]") {
    const auto framing =
        GENERATE(fv::Framing::Chunked, fv::Framing::Length, fv::Framing::CloseDelimited);
    CAPTURE(static_cast<int>(framing));
    fv::Response r;
    r.framing = framing;
    r.endless = true;
    if (framing == fv::Framing::Length)
        r.declared_length = 1ULL << 40;
    fv::Listener l{scripted({fv::Script::respond(r)})};
    REQUIRE(l.ok());
    {
        Sock s = connect_to(l.port());
        REQUIRE(s.fd >= 0);
        REQUIRE(send_all(s.fd, kGet));
        std::string acc;
        REQUIRE(read_until(s.fd, acc, "\r\n\r\n", kWait));
        const auto head_end = acc.find("\r\n\r\n") + 4;
        REQUIRE(read_at_least(s.fd, acc, head_end + 256 * 1024, kWait));
        if (framing == fv::Framing::Chunked)
            CHECK(acc.compare(head_end, 7, "10000\r\n") == 0); // a 64 KiB chunk
        else
            CHECK(acc[head_end] == 'x');
    } // the client closes with unread data: the server sees a reset or a failed write
    REQUIRE(l.wait_for_finished(1, kWait));
    const auto c = l.connection(1);
    REQUIRE(c);
    CHECK(c->status_sent == 200);
    CHECK(c->app_bytes_sent >= 256 * 1024);
    CHECK_FALSE(c->response_complete);
    CHECK((c->end_reason == "peer-closed" || c->end_reason == "peer-reset" ||
           c->end_reason == "write-failed"));
}

// T7a (an honest length over the cap), here 4 MiB so the self-test stays fast; Part B sets 64 MiB.
TEST_CASE("fake_vendor: a body over a size with an honest Content-Length", "[fake_vendor]") {
    fv::Response r;
    r.filler_bytes = 4u << 20;
    fv::Listener l{scripted({fv::Script::respond(r)})};
    REQUIRE(l.ok());
    {
        auto cli = plain_client(l.port());
        auto res = cli->Get("/big");
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(res->body.size() == (4u << 20));
        CHECK(res->get_header_value("Content-Length") == std::to_string(4u << 20));
        CHECK(std::all_of(res->body.begin(), res->body.end(), [](char ch) { return ch == 'x'; }));
    }
    REQUIRE(l.wait_for_finished(1, kWait));
    CHECK(l.connection(1)->response_complete);
}

// T7f: Content-Encoding br and gzip, raw bytes delivered verbatim (the receiver sees wire bytes).
TEST_CASE("fake_vendor: Content-Encoding br and gzip bodies are sent verbatim", "[fake_vendor]") {
    const std::string br = brotli_encode(std::string(65536, 'A'));
    fv::Response rb;
    rb.headers = {{"Content-Encoding", "br"}};
    rb.body = br;
    fv::Response rg;
    rg.headers = {{"Content-Encoding", "gzip"}};
    rg.body = kGzipBytes;
    fv::Listener l{scripted({fv::Script::respond(rb), fv::Script::respond(rg)})};
    REQUIRE(l.ok());
    for (const auto& [enc, bytes] :
         {std::pair<std::string, std::string>{"br", br}, {"gzip", kGzipBytes}}) {
        CAPTURE(enc);
        Sock s = connect_to(l.port());
        REQUIRE(s.fd >= 0);
        REQUIRE(send_all(s.fd, kGet));
        const Got g = read_to_end(s.fd, kWait);
        CHECK(head_of(g.bytes).find("Content-Encoding: " + enc + "\r\n") != std::string::npos);
        CHECK(body_of(g.bytes) == bytes);
    }
}

// T6: 3xx with Location at L2 and at the metadata URL; L2 sees no connection unless followed.
TEST_CASE("fake_vendor: redirects to a second listener and to the metadata URL", "[fake_vendor]") {
    fv::Listener l2;
    REQUIRE(l2.ok());
    const std::string to_l2 = l2.url("/landing");
    fv::Listener l1{
        scripted({fv::Script::redirect(302, to_l2), fv::Script::redirect(301, fv::kMetadataUrl),
                  fv::Script::redirect(307, to_l2)})};
    REQUIRE(l1.ok());
    CHECK(l1.port() != l2.port());
    {
        auto cli = plain_client(l1.port());
        auto res = cli->Get("/start");
        REQUIRE(res);
        CHECK(res->status == 302);
        CHECK(res->get_header_value("Location") == to_l2);
        res = cli->Get("/start");
        REQUIRE(res);
        CHECK(res->status == 301);
        CHECK(res->get_header_value("Location") == fv::kMetadataUrl);
    }
    REQUIRE(l1.wait_for_finished(2, kWait));
    CHECK(l2.accepted() == 0);
    {
        // Positive control: a client that follows redirects does reach L2.
        auto cli = plain_client(l1.port());
        cli->set_follow_location(true);
        auto res = cli->Get("/start");
        REQUIRE(res);
        CHECK(res->status == 200);
    }
    CHECK(l2.wait_for_accepted(1, kWait));
    REQUIRE(l2.wait_for_finished(1, kWait));
    CHECK(l2.connection(1)->request_head.rfind("GET /landing HTTP/1.1\r\n", 0) == 0);
    CHECK(l1.accepted() == 3);
}

// ── Refused and black-holed destinations ─────────────────────────────────────

// T1e(i) (first address refused), R5.8 shapes; Stage 2 T1b and T1e(ii) (black hole).
TEST_CASE("fake_vendor: a refused port and a black hole", "[fake_vendor]") {
    fv::RefusedPort refused;
    REQUIRE(refused.ok());
    int err = 0;
    Sock s = connect_to(refused.port(), &err);
    CHECK(s.fd < 0);
    CHECK(err == ECONNREFUSED);

    fv::BlackHole bh;
    REQUIRE(bh.ok());
    CHECK(bh.filler_port() > 0);
    Sock c{::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0)};
    REQUIRE(c.fd >= 0);
    auto a = loopback(bh.port());
    const int r = ::connect(c.fd, reinterpret_cast<sockaddr*>(&a), sizeof(a));
    REQUIRE(r != 0);
    REQUIRE(errno == EINPROGRESS);
    pollfd p{c.fd, POLLOUT, 0};
    CHECK(::poll(&p, 1, 300) == 0); // no SYN-ACK: the connect neither completes nor fails
}

// ── TLS ──────────────────────────────────────────────────────────────────────

// T2 positive controls, T7/T9 over TLS: ground truth is decrypted application bytes.
TEST_CASE("fake_vendor: TLS valid profile serves a verifying httplib client", "[fake_vendor]") {
    const auto& pki = fv::shared_test_pki();
    fv::ListenerOptions o;
    o.tls = true;
    fv::Listener l{o};
    REQUIRE(l.ok());
    CHECK(l.tls());
    CHECK(l.host_url("/x") == "https://vendor.test:" + std::to_string(l.port()) + "/x");
    {
        httplib::SSLClient cli(fv::kTestHostname, l.port());
        cli.set_hostname_addr_map({{fv::kTestHostname, "127.0.0.1"}});
        cli.load_ca_cert_store(pki.ca_pem.data(), pki.ca_pem.size());
        cli.enable_server_certificate_verification(true);
        cli.enable_server_hostname_verification(true);
        cli.set_connection_timeout(2, 0);
        cli.set_read_timeout(5, 0);
        auto res = cli.Get("/tls");
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(res->body == "ok");
    }
    REQUIRE(l.wait_for_finished(1, kWait));
    const auto c = l.connection(1);
    REQUIRE(c);
    CHECK(c->tls);
    CHECK(c->tls_handshake_done);
    CHECK_FALSE(c->tls_version.empty());
    CHECK_FALSE(c->tls_cipher.empty());
    CHECK(c->client_alert == -1);
    CHECK(c->request_head.rfind("GET /tls HTTP/1.1\r\n", 0) == 0);
    CHECK(c->app_bytes_received == c->request_head.size()); // plaintext count, not record bytes
}

// T2a (untrusted certificate), T2b (hostname mismatch): a verifying client sends no application
// byte and the fixture records the client's alert; the non-verifying control is answered.
TEST_CASE("fake_vendor: TLS untrusted and hostname-mismatch profiles", "[fake_vendor]") {
    const auto profile = GENERATE(fv::TlsProfile::Untrusted, fv::TlsProfile::HostnameMismatch);
    CAPTURE(static_cast<int>(profile));
    const auto& pki = fv::shared_test_pki();
    fv::ListenerOptions o;
    o.tls = true;
    o.tls_profile = profile;
    fv::Listener l{o};
    REQUIRE(l.ok());
    {
        TlsClientOptions vo;
        vo.ca_pem = pki.ca_pem;
        TlsClient verifying(l.port(), vo);
        CHECK_FALSE(verifying.handshake_ok);
        INFO("client error: " << verifying.error);
    }
    REQUIRE(l.wait_for_finished(1, kWait));
    {
        TlsClient control(l.port(), TlsClientOptions{});
        REQUIRE(control.handshake_ok);
        REQUIRE(control.write(kGet));
        const TlsGot g = control.read_to_end(kWait);
        CHECK(g.bytes.rfind("HTTP/1.1 200 OK\r\n", 0) == 0);
    }
    REQUIRE(l.wait_for_finished(2, kWait));
    const auto c = l.connections();
    REQUIRE(c.size() == 2);
    INFO("client alert " << c[0].client_alert << ", tls error: " << c[0].tls_error);
    CHECK_FALSE(c[0].tls_handshake_done);
    CHECK(c[0].client_alert != -1);
    CHECK(c[0].app_bytes_received == 0);
    CHECK(c[1].tls_handshake_done);
    CHECK(c[1].app_bytes_received == kGet.size());
}

// T2c (TLS 1.1 only), T2d (TLS 1.0 only), @SECLEVEL=0, max protocol pinned. The control allows the
// version and completes a handshake; a TLS 1.2+ client never does, and a protocol_version alert
// is recorded (sent by the client or, when the client offers supported_versions, by this server).
TEST_CASE("fake_vendor: TLS 1.0-only and 1.1-only profiles", "[fake_vendor]") {
    struct Case {
        fv::TlsProfile profile;
        int version;
        const char* name;
    };
    const auto tc = GENERATE(Case{fv::TlsProfile::Tls10Only, TLS1_VERSION, "TLSv1"},
                             Case{fv::TlsProfile::Tls11Only, TLS1_1_VERSION, "TLSv1.1"});
    CAPTURE(tc.name);
    fv::ListenerOptions o;
    o.tls = true;
    o.tls_profile = tc.profile;
    fv::Listener l{o};
    REQUIRE(l.ok());
    yuzu::test::tls::ProbeOptions po;
    po.min_version = tc.version;
    po.max_version = tc.version;
    po.security_level = 0;
    po.alpn = "";
    const auto pr = yuzu::test::tls::raw_tls_probe(l.port(), po);
    INFO("control error: " << pr.err_text);
    CHECK(pr.handshake_ok);
    CHECK(pr.version == tc.name);
    REQUIRE(l.wait_for_finished(1, kWait));
    {
        TlsClient modern(l.port(), TlsClientOptions{});
        CHECK_FALSE(modern.handshake_ok);
    }
    REQUIRE(l.wait_for_finished(2, kWait));
    const auto c = l.connections();
    REQUIRE(c.size() == 2);
    CHECK(c[0].tls_handshake_done);
    CHECK(c[0].tls_version == tc.name);
    INFO("client alert " << c[1].client_alert << ", server alert " << c[1].server_alert
                         << ", tls error: " << c[1].tls_error);
    CHECK_FALSE(c[1].tls_handshake_done);
    CHECK(c[1].app_bytes_received == 0);
    CHECK((c[1].client_alert == SSL_AD_PROTOCOL_VERSION ||
           c[1].server_alert == SSL_AD_PROTOCOL_VERSION));
}

// T8a (close_notify after the request is read), T8d (close_notify right after the handshake).
TEST_CASE("fake_vendor: TLS close_notify after the request and after the handshake",
          "[fake_vendor]") {
    fv::ListenerOptions o;
    o.tls = true;
    o.scripts = {fv::Script::close_notify_after(fv::Read::Request),
                 fv::Script::close_notify_after(fv::Read::Nothing)};
    fv::Listener l{o};
    REQUIRE(l.ok());
    {
        TlsClient c(l.port(), TlsClientOptions{});
        REQUIRE(c.handshake_ok);
        REQUIRE(c.write(kGet));
        const TlsGot g = c.read_to_end(kWait);
        CHECK(g.close_notify);
        CHECK(g.bytes.empty());
    }
    {
        TlsClient c(l.port(), TlsClientOptions{});
        REQUIRE(c.handshake_ok);
        const TlsGot g = c.read_to_end(kWait);
        CHECK(g.close_notify);
        CHECK(g.bytes.empty());
    }
    REQUIRE(l.wait_for_finished(2, kWait));
    const auto c = l.connections();
    REQUIRE(c.size() == 2);
    CHECK(c[0].body_complete);
    CHECK(c[0].close_notify_sent);
    CHECK(c[0].status_sent == -1);
    CHECK(c[1].tls_handshake_done);
    CHECK(c[1].app_bytes_at_action == 0);
    CHECK(c[1].close_notify_sent);
}

// Late close_notify after the response (the Stage 2 / S10 shape: the library must not wait on it).
TEST_CASE("fake_vendor: TLS late close_notify after the response", "[fake_vendor]") {
    fv::Script sc = fv::Script::ok();
    sc.after = fv::After::LateCloseNotify;
    sc.late_close_delay = 300ms;
    fv::ListenerOptions o;
    o.tls = true;
    o.scripts = {sc};
    fv::Listener l{o};
    REQUIRE(l.ok());
    {
        TlsClient c(l.port(), TlsClientOptions{});
        REQUIRE(c.handshake_ok);
        REQUIRE(c.write(kGet));
        std::string acc;
        REQUIRE(c.read_until(acc, "\r\n\r\nok", kWait));
        const auto t_resp = SteadyClock::now();
        const TlsGot g = c.read_to_end(kWait);
        CHECK(g.close_notify);
        CHECK(SteadyClock::now() - t_resp >= 250ms);
    }
    REQUIRE(l.wait_for_finished(1, kWait));
    const auto c = l.connection(1);
    REQUIRE(c);
    CHECK(c->response_complete);
    CHECK(c->close_notify_sent);
}

// ── Teardown ─────────────────────────────────────────────────────────────────

// "No hangs on test failure": a client that never closes, and a server blocked writing an endless
// body nobody reads, both end within stop()'s bound and are recorded as "stop".
TEST_CASE("fake_vendor: stop() is bounded with live connections", "[fake_vendor]") {
    fv::Response endless;
    endless.framing = fv::Framing::Chunked;
    endless.endless = true;
    fv::ListenerOptions o;
    o.connection_cap = 60s;
    o.stop_join_timeout = 3s;
    o.scripts = {fv::Script::hold_after(fv::Read::Head), fv::Script::respond(endless)};
    fv::Listener l{o};
    REQUIRE(l.ok());
    Sock a = connect_to(l.port());
    Sock b = connect_to(l.port());
    REQUIRE(a.fd >= 0);
    REQUIRE(b.fd >= 0);
    REQUIRE(send_all(a.fd, kGet));
    REQUIRE(send_all(b.fd, kGet)); // b never reads, so the server's writes block
    REQUIRE(l.wait_until(
        [](const std::vector<fv::ConnectionRecord>& r) {
            return r.size() >= 2 && r[0].action_at != fv::Clock::time_point{} &&
                   r[1].status_sent == 200;
        },
        kWait));
    const auto t0 = SteadyClock::now();
    CHECK(l.stop());
    CHECK(SteadyClock::now() - t0 < 2s);
    CHECK(l.stop()); // idempotent
    const auto c = l.connections();
    REQUIRE(c.size() == 2);
    CHECK(c[0].finished);
    CHECK(c[1].finished);
    CHECK(c[0].end_reason == "stop");
    CHECK(c[1].end_reason == "stop");
}

// Listener options the EF / T3c / T9f shapes need (receive buffer pinned on the listener).
TEST_CASE("fake_vendor: listener options pin SO_RCVBUF and cap the connection count",
          "[fake_vendor]") {
    fv::ListenerOptions o;
    o.rcvbuf = 16384;
    o.max_connections = 1;
    fv::Listener l{o};
    REQUIRE(l.ok());
    CHECK(l.rcvbuf_actual() >= 16384);
    CHECK(l.rcvbuf_actual() < 4 * 16384); // pinned, not the much larger default
    {
        auto cli = plain_client(l.port());
        REQUIRE(cli->Get("/one"));
    }
    {
        Sock s = connect_to(l.port());
        REQUIRE(s.fd >= 0);
        (void)send_all(s.fd, kGet); // may race the server's close; only the reply matters
        const Got g = read_to_end(s.fd, kWait);
        CHECK(g.bytes.empty()); // over the limit: accepted and closed at once
    }
    CHECK(l.accepted() == 1);
    CHECK(l.rejected_over_limit() == 1);
}

// ── R-a2 additions ───────────────────────────────────────────────────────────

// T9e / EF with small and large bodies: the final before any body byte is read. Large: the
// client pushes what the socket takes of an 8 MiB declared body; the kernel holds it, the
// application never read it.
TEST_CASE("fake_vendor: early final with a small and a large request body", "[fake_vendor]") {
    const int code = GENERATE(200, 204, 413);
    const bool large = GENERATE(false, true);
    CAPTURE(code, large);
    fv::ListenerOptions o = scripted({fv::Script::early_final(code)});
    o.rcvbuf = 16384;
    fv::Listener l{o};
    REQUIRE(l.ok());
    const std::string head = post_head(large ? (8u << 20) : 512);
    {
        Sock s = connect_to(l.port());
        REQUIRE(s.fd >= 0);
        if (large) {
            REQUIRE(send_all(s.fd, head));
            const std::string body(256 * 1024, 'u');
            CHECK(send_what_fits(s.fd, body, 300ms) > 0);
        } else {
            REQUIRE(send_all(s.fd, head + std::string(512, 'u')));
        }
        std::string acc;
        REQUIRE(read_until(s.fd, acc, "\r\n\r\n", kWait));
        CHECK(acc.rfind("HTTP/1.1 " + std::to_string(code) + " ", 0) == 0);
        // Large: unsent body is still queued on the client and the server's window is closed, so
        // a FIN would sit behind it for good; the client abandons the connection with an RST.
        if (large)
            s.abort();
    }
    REQUIRE(l.wait_for_finished(1, kWait));
    const auto c = l.connection(1);
    REQUIRE(c);
    CHECK(c->status_sent == code);
    CHECK(c->app_bytes_at_action == head.size());
    CHECK(c->body_bytes_at_action == 0);
    REQUIRE(c->kernel_bytes_received_at_action.has_value());
    CHECK(*c->kernel_bytes_received_at_action >= head.size());
}

// Stage 2 T4a / T4b / T4c / T4d and a close-delimited body: drip in the status line, a header,
// and the body. A 30 ms interval for 400 ms delivers a handful of bytes past the prefix.
TEST_CASE("fake_vendor: drips in the status line, a header and the body", "[fake_vendor]") {
    struct Case {
        const char* name;
        fv::Script script;
        std::string prefix;
    };
    const auto tc = GENERATE(
        Case{"status-line", fv::Script::drip_status_line(30ms), ""},
        Case{"header", fv::Script::drip_headers(30ms), "HTTP/1.1 200 OK\r\n"},
        Case{"length-body", fv::Script::drip_body(fv::Framing::Length, 30ms),
             "HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\nConnection: close\r\n\r\n"},
        Case{"chunked-body", fv::Script::drip_body(fv::Framing::Chunked, 30ms),
             "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"},
        Case{"close-delimited-body", fv::Script::drip_body(fv::Framing::CloseDelimited, 30ms),
             "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"});
    CAPTURE(tc.name);
    fv::Listener l{scripted({tc.script})};
    REQUIRE(l.ok());
    {
        Sock s = connect_to(l.port());
        REQUIRE(s.fd >= 0);
        REQUIRE(send_all(s.fd, kGet));
        const Got g = read_to_end(s.fd, 400ms);
        CHECK(g.end == End::Timeout); // still dripping
        REQUIRE(g.bytes.size() >= tc.prefix.size());
        CHECK(g.bytes.compare(0, tc.prefix.size(), tc.prefix) == 0);
        const std::size_t dripped = g.bytes.size() - tc.prefix.size();
        CHECK(dripped >= 3);
        CHECK(dripped <= 20);
    }
    REQUIRE(l.wait_for_finished(1, kWait));
    const auto c = l.connection(1);
    REQUIRE(c);
    CHECK(c->status_sent == -1); // raw mode
    CHECK_FALSE(c->response_complete);
}

// Stage 2 T4f-i (endless 100 Continue) and T4f-ii (bare-LF header lines): floods.
TEST_CASE("fake_vendor: floods of 100 Continue and of bare-LF header lines", "[fake_vendor]") {
    const bool hundred = GENERATE(true, false);
    CAPTURE(hundred);
    fv::Listener l{scripted(
        {hundred ? fv::Script::flood_100_continue() : fv::Script::flood_bare_lf_headers()})};
    REQUIRE(l.ok());
    {
        Sock s = connect_to(l.port());
        REQUIRE(s.fd >= 0);
        REQUIRE(send_all(s.fd, kGet));
        std::string acc;
        REQUIRE(read_at_least(s.fd, acc, 256 * 1024, kWait));
        if (hundred)
            CHECK(acc.rfind("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 100 Continue\r\n\r\n", 0) == 0);
        else
            CHECK(acc.rfind("HTTP/1.1 200 OK\r\nX-F: y\nX-F: y\n", 0) == 0);
    }
    REQUIRE(l.wait_for_finished(1, kWait));
    CHECK(l.connection(1)->app_bytes_sent >= 256 * 1024);
}

// Stage 2 T5b shape: the server stops reading an 8 MiB upload; the client's send stalls.
TEST_CASE("fake_vendor: a server that stops reading an 8 MiB upload", "[fake_vendor]") {
    fv::ListenerOptions o = scripted({fv::Script::stop_reading_after(64 * 1024)});
    o.rcvbuf = 16384;
    fv::Listener l{o};
    REQUIRE(l.ok());
    Sock s = connect_to(l.port());
    REQUIRE(s.fd >= 0);
    int sndbuf = 16384;
    ::setsockopt(s.fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
    const std::uint64_t total = 8u << 20;
    REQUIRE(send_all(s.fd, post_head(total)));
    const std::string body(total, 'u');
    const std::size_t sent = send_what_fits(s.fd, body, 500ms);
    INFO("client sent " << sent << " of " << total);
    CHECK(sent < total);
    REQUIRE(l.wait_until(
        [](const std::vector<fv::ConnectionRecord>& r) {
            return !r.empty() && r[0].action_at != fv::Clock::time_point{};
        },
        kWait));
    const auto c = l.connection(1);
    REQUIRE(c);
    CHECK(c->body_bytes_received == 64 * 1024);
    CHECK_FALSE(c->body_complete);
    s.abort(); // a plain close would queue its FIN behind the unsent upload (zero window)
    REQUIRE(l.wait_for_finished(1, kWait));
}

// A 2xx with two different Content-Length lines (request smuggling / framing confusion shape).
TEST_CASE("fake_vendor: a 2xx with conflicting Content-Length headers", "[fake_vendor]") {
    fv::Listener l{scripted({fv::Script::conflicting_content_length()})};
    REQUIRE(l.ok());
    Sock s = connect_to(l.port());
    REQUIRE(s.fd >= 0);
    REQUIRE(send_all(s.fd, kGet));
    const Got g = read_to_end(s.fd, kWait);
    const std::string h = head_of(g.bytes);
    CHECK(h.rfind("HTTP/1.1 200 OK\r\n", 0) == 0);
    CHECK(h.find("Content-Length: 2\r\n") != std::string::npos);
    CHECK(h.find("Content-Length: 4\r\n") != std::string::npos);
    CHECK(body_of(g.bytes) == "okok");
}

// Stage 1 T10a (401 + WWW-Authenticate Digest) and T10b (407 + Proxy-Authenticate Digest).
TEST_CASE("fake_vendor: 401 and 407 Digest challenges", "[fake_vendor]") {
    const int code = GENERATE(401, 407);
    CAPTURE(code);
    fv::Listener l{scripted({fv::Script::digest_challenge(code)})};
    REQUIRE(l.ok());
    Sock s = connect_to(l.port());
    REQUIRE(s.fd >= 0);
    REQUIRE(send_all(s.fd, kGet));
    const Got g = read_to_end(s.fd, kWait);
    const std::string h = head_of(g.bytes);
    CHECK(h.rfind("HTTP/1.1 " + std::to_string(code) + " ", 0) == 0);
    const std::string field = code == 401 ? "WWW-Authenticate" : "Proxy-Authenticate";
    const auto at = h.find(field + ": Digest realm=\"spike\", nonce=\"");
    REQUIRE(at != std::string::npos);
    const auto nonce_at = h.find("nonce=\"", at) + 7;
    const std::string nonce = h.substr(nonce_at, 16);
    CHECK(nonce.find_first_not_of("0123456789abcdef") == std::string::npos);
    CHECK(h.compare(nonce_at + 16, 15, "\", qop=\"auth\"\r\n") == 0);
}

// Spike plan §3B T6: every 3xx code with Location at L2 and at the metadata URL; L2 sees 0
// connections (B7: any SYN to L2 would be a followed redirect).
TEST_CASE("fake_vendor: 301/302/303/307/308 to L2 and to the metadata URL", "[fake_vendor]") {
    const int code = GENERATE(301, 302, 303, 307, 308);
    CAPTURE(code);
    fv::Listener l2;
    REQUIRE(l2.ok());
    const std::string to_l2 = l2.url("/landing");
    fv::Listener l1{scripted(
        {fv::Script::redirect(code, to_l2), fv::Script::redirect(code, fv::kMetadataUrl)})};
    REQUIRE(l1.ok());
    {
        auto cli = plain_client(l1.port());
        auto res = cli->Get("/start");
        REQUIRE(res);
        CHECK(res->status == code);
        CHECK(res->get_header_value("Location") == to_l2);
        res = cli->Get("/start");
        REQUIRE(res);
        CHECK(res->status == code);
        CHECK(res->get_header_value("Location") == fv::kMetadataUrl);
    }
    REQUIRE(l1.wait_for_finished(2, kWait));
    CHECK(l2.accepted() == 0);
}

// Stage 2 T5a: a canned ServerHello dripped after the ClientHello is read; and a ClientHello read
// one byte at a time, never answered. Both on the raw socket of a TLS listener.
TEST_CASE("fake_vendor: TLS handshake drip and a slowly read ClientHello", "[fake_vendor]") {
    fv::ListenerOptions o;
    o.tls = true;
    o.scripts = {fv::Script::drip_server_hello(30ms), fv::Script::slow_read_client_hello(50ms)};
    fv::Listener l{o};
    REQUIRE(l.ok());
    const std::string fake_hello(100, '\x16'); // any bytes: the server only counts them
    {
        Sock s = connect_to(l.port());
        REQUIRE(s.fd >= 0);
        REQUIRE(send_all(s.fd, fake_hello));
        const Got g = read_to_end(s.fd, 400ms);
        CHECK(g.end == End::Timeout);
        REQUIRE(g.bytes.size() >= 3);
        CHECK(g.bytes.size() <= 20);
        CHECK(g.bytes.compare(0, 3, std::string("\x16\x03\x03", 3)) == 0);
    }
    {
        Sock s = connect_to(l.port());
        REQUIRE(s.fd >= 0);
        REQUIRE(send_all(s.fd, std::string(10, '\x16')));
        const Got g = read_to_end(s.fd, 400ms);
        CHECK(g.end == End::Timeout);
        CHECK(g.bytes.empty());
        const auto mid = l.connection(2);
        REQUIRE(mid);
        CHECK(mid->handshake_raw_bytes_received >= 3);
        CHECK(mid->handshake_raw_bytes_received < 10);
    }
    REQUIRE(l.wait_for_finished(2, kWait));
    const auto c = l.connections();
    CHECK(c[0].handshake_raw_bytes_received == fake_hello.size());
    CHECK_FALSE(c[0].tls_handshake_done);
    CHECK(c[0].app_bytes_sent >= 3);
    CHECK_FALSE(c[1].tls_handshake_done);
}

// R-a2 item 3: the CA as a file, for a client configured with a CA file path.
TEST_CASE("fake_vendor: the test CA is loadable from a file path", "[fake_vendor]") {
    const auto& pki = fv::shared_test_pki();
    REQUIRE_FALSE(pki.ca_path.empty());
    {
        std::ifstream f(pki.ca_path, std::ios::binary);
        const std::string onfile((std::istreambuf_iterator<char>(f)),
                                 std::istreambuf_iterator<char>());
        CHECK(onfile == pki.ca_pem);
    }
    fv::ListenerOptions o;
    o.tls = true;
    fv::Listener l{o};
    REQUIRE(l.ok());
    httplib::SSLClient cli(fv::kTestHostname, l.port());
    cli.set_hostname_addr_map({{fv::kTestHostname, "127.0.0.1"}});
    cli.set_ca_cert_path(pki.ca_path);
    cli.enable_server_certificate_verification(true);
    cli.set_connection_timeout(2, 0);
    cli.set_read_timeout(5, 0);
    auto res = cli.Get("/ca-file");
    REQUIRE(res);
    CHECK(res->status == 200);
}

// R-a2 item 4: a Listener leaves SIGPIPE ignored process-wide (as httplib::Server does).
TEST_CASE("fake_vendor: a listener leaves SIGPIPE ignored", "[fake_vendor]") {
    fv::Listener l;
    REQUIRE(l.ok());
    struct sigaction sa {};
    REQUIRE(sigaction(SIGPIPE, nullptr, &sa) == 0);
    CHECK(sa.sa_handler == SIG_IGN);
}

// Stage 2 J4 / T5b / no-go 8 ("no payload arrived after return"): snapshot_now() at the client's
// return, then the final records. Connection 1 sends 100 more bytes after the snapshot (detected:
// the final kernel count is above the snapshot's); connection 2 sends nothing more (control:
// equal). The server holds without reading, so only the kernel sees the late bytes.
TEST_CASE("fake_vendor: snapshot_now detects bytes that arrive after the snapshot",
          "[fake_vendor]") {
    fv::Listener l{
        scripted({fv::Script::hold_after(fv::Read::Head), fv::Script::hold_after(fv::Read::Head)})};
    REQUIRE(l.ok());
    Sock late = connect_to(l.port());
    Sock quiet = connect_to(l.port());
    REQUIRE(late.fd >= 0);
    REQUIRE(quiet.fd >= 0);
    REQUIRE(send_all(late.fd, kGet));
    REQUIRE(send_all(quiet.fd, kGet));
    REQUIRE(l.wait_until(
        [](const std::vector<fv::ConnectionRecord>& r) {
            return r.size() >= 2 && r[0].action_at != fv::Clock::time_point{} &&
                   r[1].action_at != fv::Clock::time_point{};
        },
        kWait));
    const auto snap = l.snapshot_now();
    REQUIRE(snap.size() == 2);
    for (const auto& s : snap) {
        CHECK(s.live);
        REQUIRE(s.kernel_bytes_received.has_value());
        CHECK(*s.kernel_bytes_received == kGet.size());
        CHECK(s.app_bytes_received == kGet.size());
    }
    REQUIRE(send_all(late.fd, std::string(100, 'z'))); // after the "return"
    // Let the late bytes land before the client closes (bounded poll; never call snapshot_now()
    // from a wait_until predicate: both take the listener's lock).
    for (const auto until = SteadyClock::now() + kWait; SteadyClock::now() < until;) {
        const auto now = l.snapshot_now();
        if (now.size() == 2 && now[0].kernel_bytes_received.value_or(0) >= kGet.size() + 100)
            break;
        std::this_thread::sleep_for(10ms);
    }
    late.reset();
    quiet.reset();
    REQUIRE(l.wait_for_finished(2, kWait));
    const auto fin = l.records();
    REQUIRE(fin.size() == 2);
    REQUIRE(fin[0].kernel_bytes_received.has_value());
    REQUIRE(fin[1].kernel_bytes_received.has_value());
    CHECK(*fin[0].kernel_bytes_received == *snap[0].kernel_bytes_received + 100); // detected
    CHECK(fin[0].app_bytes_received == snap[0].app_bytes_received);               // never read
    CHECK(*fin[1].kernel_bytes_received == *snap[1].kernel_bytes_received);       // control
    CHECK(fin[0].kernel_fin_counted); // both clients closed: the raw count is one above the payload
    CHECK(fin[1].kernel_fin_counted);
    CHECK(fin[0].kernel_bytes_received_raw == *fin[0].kernel_bytes_received + 1);
    const auto after = l.snapshot_now(); // finished connections report their end sample
    CHECK_FALSE(after[0].live);
    CHECK(after[0].kernel_bytes_received == fin[0].kernel_bytes_received);
}

#endif // !YUZU_TSAN_BUILD
