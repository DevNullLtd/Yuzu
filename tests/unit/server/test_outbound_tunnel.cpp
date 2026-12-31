/**
 * test_outbound_tunnel.cpp: the CONNECT exchange with a forward proxy that runs inside a TLS
 * client's handshake (server/core/src/outbound_tunnel.hpp).
 *
 * Every case runs the module as a caller would: a plain OpenSSL client SSL_CTX is armed with a
 * ProxyTunnel and an SSL is bound to one end of a socketpair. A scripted proxy thread holds the
 * other end. It reads the CONNECT up to its blank line, answers as the case says and then closes,
 * reads to the end of the stream, or becomes a real OpenSSL TLS server on the same socket (with a
 * certificate made in memory), so a handshake and an application round trip can run through the
 * tunnel.
 *
 * Nothing here uses a fixed port, a file or an HTTP library. Every wait has an absolute bound, and
 * a case that checks how long a run took allows seconds of slack. Every thread is joined on every
 * path (a test that fails mid-way still stops and joins its proxy), and SIGPIPE is blocked on the
 * threads that write to a socket the other side has shut down.
 */

#include "../../../server/core/src/outbound_tunnel.hpp"

// The interface header names OpenSSL's and the HTTP library's types, if at all, as forward
// declarations only (it includes secure_buffer.hpp, which brings openssl/crypto.h and nothing
// more).
#ifdef OPENSSL_SSL_H
#error "outbound_tunnel.hpp must not include openssl/ssl.h"
#endif
#ifdef CPPHTTPLIB_HTTPLIB_H
#error "outbound_tunnel.hpp must not include httplib.h"
#endif

#include <catch2/catch_test_macros.hpp>
#include <catch2/catch_tostring.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <fcntl.h>
#include <linux/sockios.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

namespace ob = yuzu::server::outbound;
using yuzu::server::SecureBuffer;
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

template <> struct Catch::StringMaker<ob::TunnelFault> {
    static std::string convert(ob::TunnelFault f) { return std::string(ob::name(f)); }
};

// ── What the interface promises at compile time ──────────────────────────────

static_assert(ob::kMaxTunnelHeadBytes == 8192);
static_assert(ob::kMaxProxyAuthorizationBytes == 1024);
static_assert(std::is_same_v<std::underlying_type_t<ob::TunnelFault>, std::uint8_t>);
static_assert(!std::is_copy_constructible_v<ob::ProxyTunnel>);
static_assert(!std::is_copy_assignable_v<ob::ProxyTunnel>);
static_assert(!std::is_move_constructible_v<ob::ProxyTunnel>);
static_assert(!std::is_move_assignable_v<ob::ProxyTunnel>);
static_assert(!std::is_default_constructible_v<ob::ProxyTunnel>);
static_assert(std::is_same_v<decltype(ob::ProxyTunnel::make(std::string_view{}, std::uint16_t{},
                                                            SecureBuffer{}, Clock::time_point{})),
                             std::unique_ptr<ob::ProxyTunnel>>);
static_assert(noexcept(ob::name(ob::TunnelFault::None)));
static_assert(ob::name(ob::TunnelFault::Refused) == "refused"); // usable in a constant expression

namespace {

// ── Bounds ───────────────────────────────────────────────────────────────────

/// Longest any helper waits for anything. A healthy run never comes near it.
constexpr auto kBound = 10s;
/// The deadline given to a tunnel in a case that is not about the deadline.
constexpr auto kWindow = 5s;

constexpr std::string_view kPing = "ping-from-client-0123456789";
constexpr std::string_view kPong = "pong-from-server-0123456789";
/// The byte a case queues on the client's socket before the CONNECT (see `fill_send_queue`).
constexpr char kFiller = 'z';

// ── Small owners ─────────────────────────────────────────────────────────────

struct SslCtxFree {
    void operator()(SSL_CTX* c) const noexcept { SSL_CTX_free(c); }
};
using CtxPtr = std::unique_ptr<SSL_CTX, SslCtxFree>;
struct SslFree {
    void operator()(SSL* s) const noexcept { SSL_free(s); }
};
using SslPtr = std::unique_ptr<SSL, SslFree>;
struct BioFree {
    void operator()(BIO* b) const noexcept { BIO_free(b); }
};
using BioPtr = std::unique_ptr<BIO, BioFree>;

/// Owns one file descriptor and closes it when it goes out of scope, also when a REQUIRE or a
/// constructor throws. File-local: this file is built
/// alone by the mutation script, so it cannot share a helper with another test file.
class OwnedFd {
public:
    OwnedFd() noexcept = default;
    explicit OwnedFd(int fd) noexcept : fd_(fd) {}
    OwnedFd(OwnedFd&& o) noexcept : fd_(std::exchange(o.fd_, -1)) {}
    OwnedFd& operator=(OwnedFd&& o) noexcept {
        if (this != &o) {
            reset();
            fd_ = std::exchange(o.fd_, -1);
        }
        return *this;
    }
    OwnedFd(const OwnedFd&) = delete;
    OwnedFd& operator=(const OwnedFd&) = delete;
    ~OwnedFd() { reset(); }

    [[nodiscard]] int get() const noexcept { return fd_; }
    void reset() noexcept {
        if (fd_ >= 0)
            ::close(fd_);
        fd_ = -1;
    }

private:
    int fd_ = -1;
};

SecureBuffer buffer_of(std::string_view s) {
    SecureBuffer b(s.size());
    if (!s.empty())
        std::memcpy(b.data(), s.data(), s.size());
    return b;
}

/// Blocks SIGPIPE on the calling thread for its lifetime. Create it before any proxy thread: a
/// thread inherits the mask. OpenSSL writes with write(), so a socket the module has shut down
/// would otherwise kill the test process.
class SigpipeGuard {
public:
    SigpipeGuard() {
        sigset_t s;
        sigemptyset(&s);
        sigaddset(&s, SIGPIPE);
        pthread_sigmask(SIG_BLOCK, &s, &old_);
    }
    ~SigpipeGuard() {
        sigset_t s;
        sigemptyset(&s);
        sigaddset(&s, SIGPIPE);
        const timespec none{0, 0};
        while (sigtimedwait(&s, nullptr, &none) == SIGPIPE) {}
        pthread_sigmask(SIG_SETMASK, &old_, nullptr);
    }
    SigpipeGuard(const SigpipeGuard&) = delete;
    SigpipeGuard& operator=(const SigpipeGuard&) = delete;

private:
    sigset_t old_{};
};

// ── Waiting ──────────────────────────────────────────────────────────────────

enum class Wait { Ready, Timeout, Stopped };

/// Polls `fd` (and `stop_fd` when >= 0) until `until`. An error or hang-up counts as Ready: the
/// caller's next read or write says what it was.
Wait wait_fd(int fd, short events, Clock::time_point until, int stop_fd = -1) {
    for (;;) {
        const auto left = until - Clock::now();
        const long ms =
            left <= Clock::duration::zero()
                ? 0
                : static_cast<long>(std::chrono::ceil<std::chrono::milliseconds>(left).count());
        pollfd p[2] = {{fd, events, 0}, {stop_fd, POLLIN, 0}};
        const int r = ::poll(p, stop_fd >= 0 ? 2 : 1, static_cast<int>(std::min<long>(ms, 1000)));
        if (r > 0)
            return (stop_fd >= 0 && p[1].revents != 0) ? Wait::Stopped : Wait::Ready;
        if (r < 0 && errno != EINTR)
            return Wait::Ready;
        if (Clock::now() >= until)
            return Wait::Timeout;
    }
}

// ── One socketpair ───────────────────────────────────────────────────────────

class SocketPair {
public:
    SocketPair() {
        int sv[2];
        if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0)
            throw std::runtime_error("socketpair");
        client_ = OwnedFd(sv[0]);
        proxy_ = OwnedFd(sv[1]);
        // A backstop for a blocking OpenSSL read; the module itself never blocks.
        const timeval tv{10, 0};
        for (const int fd : sv) {
            ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
            ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
        }
    }
    SocketPair(const SocketPair&) = delete;
    SocketPair& operator=(const SocketPair&) = delete;

    [[nodiscard]] int client() const noexcept { return client_.get(); }
    /// The proxy thread owns its end from here on.
    [[nodiscard]] OwnedFd take_proxy() noexcept { return std::move(proxy_); }

private:
    OwnedFd client_;
    OwnedFd proxy_;
};

// ── A certificate made in memory ─────────────────────────────────────────────

struct Identity {
    EVP_PKEY* key = nullptr;
    X509* cert = nullptr;
    Identity() = default;
    Identity(Identity&& o) noexcept
        : key(std::exchange(o.key, nullptr)), cert(std::exchange(o.cert, nullptr)) {}
    Identity(const Identity&) = delete;
    Identity& operator=(const Identity&) = delete;
    ~Identity() {
        X509_free(cert);
        EVP_PKEY_free(key);
    }
};

const Identity& identity() {
    static const Identity id = [] {
        Identity i;
        i.key = EVP_EC_gen("P-256");
        i.cert = X509_new();
        if (i.key == nullptr || i.cert == nullptr)
            throw std::runtime_error("identity");
        X509_set_version(i.cert, 2);
        ASN1_INTEGER_set(X509_get_serialNumber(i.cert), 1);
        X509_gmtime_adj(X509_getm_notBefore(i.cert), -3600);
        X509_gmtime_adj(X509_getm_notAfter(i.cert), 86400);
        X509_set_pubkey(i.cert, i.key);
        X509_NAME* n = X509_get_subject_name(i.cert);
        X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC,
                                   reinterpret_cast<const unsigned char*>("tunnel-test"), -1, -1,
                                   0);
        X509_set_issuer_name(i.cert, n);
        if (X509_sign(i.cert, i.key, EVP_sha256()) == 0)
            throw std::runtime_error("identity sign");
        return i;
    }();
    return id;
}

// ── The scripted proxy ───────────────────────────────────────────────────────

enum class Then {
    Close,     // close the socket at once
    ReadToEof, // read until the peer's end of stream, counting the bytes
    Tls,       // become a TLS server on the socket
};

struct TlsServer {
    int version = 0;           // 0: the library default; else TLS1_2_VERSION or TLS1_3_VERSION
    bool hrr = false;          // accept only P-256: a client offering X25519 first gets a retry
    bool extra_ticket = false; // TLS 1.3: send one more ticket after the handshake
    bool key_update = false;   // TLS 1.3: ask the client to update its keys
    bool renegotiate = false;  // TLS 1.2: ask the client for a renegotiation
    bool echo = false;         // after the first reply, send every later message back
};

struct Script {
    bool connect = true;                      // false: speak TLS at once, no CONNECT is read
    std::size_t read_only = 0;                // > 0: read only this much of the head, then close
    std::string answer;                       // sent after the head; empty: no answer
    bool bytewise = false;                    // send the answer one byte per send
    bool shutdown_client_after_head = false;  // this thread cuts the client's socket
    char filler = 0;                          // != 0: read and drop leading bytes of this value
    std::chrono::milliseconds drain_after{0}; // wait this long before the first read
    bool hold = false;                        // read nothing until the peer has hung up
    Then then = Then::ReadToEof;
    TlsServer tls;
};

/// What the proxy saw. Read only after the thread is joined.
struct Seen {
    std::string head; // the bytes of the CONNECT read, through the blank line
    bool head_complete = false;
    bool not_connect = false; // the first bytes were not a CONNECT
    /// Bytes already queued from the client when the answer went out; with `hold`, all it sent.
    std::size_t early = 0;
    std::size_t after = 0;     // bytes read after the head (ReadToEof)
    bool eof = false;          // the peer's end of stream was read (ReadToEof)
    std::size_t discarded = 0; // leading filler bytes dropped before the head
    bool tls_ok = false;
    int hellos = 0;            // ClientHellos the TLS server received
    unsigned long tls_err = 0; // first TLS error on the server side
    std::string app_in;        // what the TLS server decrypted
};

void count_hello(int write_p, int, int content_type, const void* buf, std::size_t len, SSL*,
                 void* arg) {
    if (write_p == 0 && content_type == SSL3_RT_HANDSHAKE && len >= 1 &&
        static_cast<const unsigned char*>(buf)[0] == SSL3_MT_CLIENT_HELLO)
        ++*static_cast<int*>(arg);
}

class ScriptedProxy {
public:
    /// Owns `proxy_end`: it is closed on every path, a constructor that throws included.
    ScriptedProxy(OwnedFd proxy_end, int client_fd, Script script)
        : end_(std::move(proxy_end)), fd_(end_.get()), client_fd_(client_fd),
          stop_fd_(::eventfd(0, EFD_CLOEXEC)), script_(std::move(script)) {
        if (stop_fd_.get() < 0)
            throw std::runtime_error("eventfd");
        thread_ = std::thread([this] { run(); });
    }
    ~ScriptedProxy() {
        const std::uint64_t one = 1;
        [[maybe_unused]] const auto w = ::write(stop_fd_.get(), &one, sizeof one);
        ::shutdown(client_fd_, SHUT_RDWR); // frees a blocking TLS read; the client fd outlives us
        join();
    }
    ScriptedProxy(const ScriptedProxy&) = delete;
    ScriptedProxy& operator=(const ScriptedProxy&) = delete;

    /// Waits for the script to end on its own (it sees the socket go away or closes it).
    void join() {
        if (thread_.joinable())
            thread_.join();
    }
    /// Cuts the client's socket (as a client that is done would), then joins.
    const Seen& finish() {
        ::shutdown(client_fd_, SHUT_RDWR);
        join();
        return seen_;
    }
    [[nodiscard]] const Seen& seen() const { return seen_; }

private:
    enum class Head { Complete, NotConnect, Eof, Timeout, Stopped, Partial };

    void run() {
        // The local owns the proxy end while the script runs and closes it when the script ends,
        // so the client reads the end of the stream then.
        const OwnedFd end = std::move(end_);
        try {
            body();
        } catch (...) {
            seen_.not_connect = true;
        }
    }

    void body() {
        if (script_.hold) {
            // Reads nothing until the client has hung up: with no event asked for, poll reports
            // only that. Then counts all the client ever sent.
            (void)wait_fd(fd_, 0, Clock::now() + kBound, stop_fd_.get());
            char buf[4096];
            for (ssize_t n = 0; (n = ::recv(fd_, buf, sizeof buf, MSG_DONTWAIT)) > 0;)
                seen_.early += static_cast<std::size_t>(n);
            return;
        }
        if (script_.drain_after > 0ms &&
            wait_fd(stop_fd_.get(), POLLIN, Clock::now() + script_.drain_after) != Wait::Timeout)
            return; // stopped before the wait was over
        if (!script_.connect) {
            serve_tls();
            return;
        }
        const Head h = read_head();
        seen_.head_complete = h == Head::Complete;
        seen_.not_connect = h == Head::NotConnect;
        if (h != Head::Complete)
            return;
        if (script_.shutdown_client_after_head)
            ::shutdown(client_fd_, SHUT_RDWR);
        if (!script_.answer.empty() && !send_answer())
            return;
        switch (script_.then) {
        case Then::Close:
            return;
        case Then::ReadToEof:
            read_to_eof();
            return;
        case Then::Tls:
            serve_tls();
            return;
        }
    }

    /// One byte per recv, so nothing after the blank line is taken. A first byte that cannot
    /// start a CONNECT ends the read at once (a client that skipped the exchange sends TLS).
    Head read_head() {
        static constexpr std::string_view kStart = "CONNECT ";
        const auto until = Clock::now() + kBound;
        for (;;) {
            if (script_.read_only != 0 && seen_.head.size() >= script_.read_only)
                return Head::Partial;
            if (seen_.head.ends_with("\r\n\r\n"))
                return Head::Complete;
            if (seen_.head.size() >= 4096)
                return Head::NotConnect;
            switch (wait_fd(fd_, POLLIN, until, stop_fd_.get())) {
            case Wait::Timeout:
                return Head::Timeout;
            case Wait::Stopped:
                return Head::Stopped;
            case Wait::Ready:
                break;
            }
            char c = 0;
            const ssize_t n = ::recv(fd_, &c, 1, MSG_DONTWAIT);
            if (n == 1) {
                if (script_.filler != 0 && seen_.head.empty() && c == script_.filler) {
                    ++seen_.discarded; // the bytes the case queued ahead of the CONNECT
                    continue;
                }
                seen_.head.push_back(c);
                if (seen_.head.size() <= kStart.size() &&
                    kStart.substr(0, seen_.head.size()) != seen_.head)
                    return Head::NotConnect;
                continue;
            }
            if (n < 0 && (errno == EINTR || errno == EAGAIN))
                continue;
            return Head::Eof;
        }
    }

    [[nodiscard]] std::size_t queued_from_client() const {
        char buf[256];
        const ssize_t n = ::recv(fd_, buf, sizeof buf, MSG_PEEK | MSG_DONTWAIT);
        return n > 0 ? static_cast<std::size_t>(n) : 0;
    }

    bool send_all(std::string_view data) {
        const auto until = Clock::now() + kBound;
        std::size_t off = 0;
        while (off < data.size()) {
            const ssize_t n =
                ::send(fd_, data.data() + off, data.size() - off, MSG_NOSIGNAL | MSG_DONTWAIT);
            if (n > 0) {
                off += static_cast<std::size_t>(n);
                continue;
            }
            if (n < 0 && errno == EINTR)
                continue;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) &&
                wait_fd(fd_, POLLOUT, until, stop_fd_.get()) == Wait::Ready)
                continue;
            return false;
        }
        return true;
    }

    /// Waits until the client has taken what was sent (the bytes the peer has not read are
    /// counted by the sending socket). Bounded; where the count is not available it does not wait.
    void wait_taken(Clock::time_point until) const {
        for (;;) {
            int queued = 0;
            if (::ioctl(fd_, SIOCOUTQ, &queued) != 0 || queued == 0 || Clock::now() >= until)
                return;
            std::this_thread::yield();
        }
    }

    bool send_answer() {
        if (!script_.bytewise) {
            seen_.early = queued_from_client();
            return send_all(script_.answer);
        }
        const auto taken_by = Clock::now() + 2s;
        for (std::size_t i = 0; i < script_.answer.size(); ++i) {
            if (i + 1 == script_.answer.size()) {
                // Everything but the last byte is out. A client that went on without the answer
                // would have sent its first TLS byte by now: give it a short window to show it.
                // This is an observation window, not synchronisation: nothing depends on it.
                (void)wait_fd(fd_, POLLIN, Clock::now() + 20ms, stop_fd_.get());
                seen_.early = queued_from_client();
            }
            if (!send_all(std::string_view(script_.answer).substr(i, 1)))
                return false;
            wait_taken(taken_by);
        }
        return true;
    }

    void read_to_eof() {
        const auto until = Clock::now() + kBound;
        for (;;) {
            if (wait_fd(fd_, POLLIN, until, stop_fd_.get()) != Wait::Ready)
                return;
            char buf[512];
            const ssize_t n = ::recv(fd_, buf, sizeof buf, MSG_DONTWAIT);
            if (n > 0) {
                seen_.after += static_cast<std::size_t>(n);
                continue;
            }
            if (n == 0) {
                seen_.eof = true;
                return;
            }
            if (errno == EINTR || errno == EAGAIN)
                continue;
            return;
        }
    }

    void serve_tls() {
        const CtxPtr ctx(SSL_CTX_new(TLS_server_method()));
        if (!ctx)
            return;
        const TlsServer& cfg = script_.tls;
        if (cfg.version != 0) {
            SSL_CTX_set_min_proto_version(ctx.get(), cfg.version);
            SSL_CTX_set_max_proto_version(ctx.get(), cfg.version);
        }
        if (cfg.hrr && SSL_CTX_set1_groups_list(ctx.get(), "P-256") != 1)
            return;
        if (SSL_CTX_use_certificate(ctx.get(), identity().cert) != 1 ||
            SSL_CTX_use_PrivateKey(ctx.get(), identity().key) != 1)
            return;
        const SslPtr ssl(SSL_new(ctx.get()));
        if (!ssl)
            return;
        SSL_set_fd(ssl.get(), fd_);
        SSL_set_msg_callback(ssl.get(), count_hello);
        SSL_set_msg_callback_arg(ssl.get(), &seen_.hellos);
        ERR_clear_error();
        if (SSL_accept(ssl.get()) != 1) {
            seen_.tls_err = ERR_get_error();
            return;
        }
        seen_.tls_ok = true;
        char buf[256];
        while (seen_.app_in.size() < kPing.size()) {
            const int n =
                SSL_read(ssl.get(), buf, static_cast<int>(kPing.size() - seen_.app_in.size()));
            if (n <= 0)
                return;
            seen_.app_in.append(buf, static_cast<std::size_t>(n));
        }
        if (cfg.extra_ticket && SSL_new_session_ticket(ssl.get()) != 1)
            return;
        if (cfg.key_update && SSL_key_update(ssl.get(), SSL_KEY_UPDATE_REQUESTED) != 1)
            return;
        if (cfg.renegotiate) {
            if (SSL_renegotiate(ssl.get()) != 1 || SSL_do_handshake(ssl.get()) != 1)
                return;
        }
        if (SSL_write(ssl.get(), kPong.data(), static_cast<int>(kPong.size())) !=
            static_cast<int>(kPong.size()))
            return;
        // Until the client is done: anything it still sends is recorded.
        for (;;) {
            const int n = SSL_read(ssl.get(), buf, sizeof buf);
            if (n <= 0)
                return;
            seen_.app_in.append(buf, static_cast<std::size_t>(n));
            if (cfg.echo && SSL_write(ssl.get(), buf, n) != n)
                return;
        }
    }

    OwnedFd end_;  // the proxy end; run() moves it into a local that closes it
    const int fd_; // the same descriptor, for the script's own calls
    int client_fd_;
    OwnedFd stop_fd_;
    Script script_;
    Seen seen_;
    std::thread thread_; // last: it starts in the constructor body
};

// ── The client side ──────────────────────────────────────────────────────────

CtxPtr client_ctx(int version = 0, bool hrr = false) {
    CtxPtr ctx(SSL_CTX_new(TLS_client_method()));
    REQUIRE(ctx);
    if (version != 0) {
        REQUIRE(SSL_CTX_set_min_proto_version(ctx.get(), version) == 1);
        REQUIRE(SSL_CTX_set_max_proto_version(ctx.get(), version) == 1);
    }
    // X25519 first: the client offers only that key share, the server accepts only P-256.
    if (hrr)
        REQUIRE(SSL_CTX_set1_groups_list(ctx.get(), "X25519:P-256") == 1);
    return ctx;
}

void make_nonblocking(int fd) {
    const int fl = ::fcntl(fd, F_GETFL);
    REQUIRE(fl != -1);
    REQUIRE(::fcntl(fd, F_SETFL, fl | O_NONBLOCK) == 0);
}

/// True when `rc` of an SSL call was "try again after the socket is ready" and it became ready.
bool retry_after_wait(SSL* ssl, int rc, int fd, Clock::time_point until) {
    const int e = SSL_get_error(ssl, rc);
    if (e == SSL_ERROR_WANT_READ)
        return wait_fd(fd, POLLIN, until) == Wait::Ready;
    if (e == SSL_ERROR_WANT_WRITE)
        return wait_fd(fd, POLLOUT, until) == Wait::Ready;
    return false;
}

bool ssl_connect(SSL* ssl, int fd) {
    const auto until = Clock::now() + kBound;
    for (;;) {
        ERR_clear_error();
        const int rc = SSL_connect(ssl);
        if (rc == 1)
            return true;
        if (!retry_after_wait(ssl, rc, fd, until))
            return false;
    }
}

bool ssl_write_all(SSL* ssl, int fd, std::string_view data) {
    const auto until = Clock::now() + kBound;
    std::size_t off = 0;
    while (off < data.size()) {
        ERR_clear_error();
        const int rc = SSL_write(ssl, data.data() + off, static_cast<int>(data.size() - off));
        if (rc > 0) {
            off += static_cast<std::size_t>(rc);
            continue;
        }
        if (!retry_after_wait(ssl, rc, fd, until))
            return false;
    }
    return true;
}

std::optional<std::string> ssl_read_exact(SSL* ssl, int fd, std::size_t n) {
    const auto until = Clock::now() + kBound;
    std::string out;
    while (out.size() < n) {
        char buf[256];
        ERR_clear_error();
        const int rc = SSL_read(ssl, buf, static_cast<int>(std::min(sizeof buf, n - out.size())));
        if (rc > 0) {
            out.append(buf, static_cast<std::size_t>(rc));
            continue;
        }
        if (!retry_after_wait(ssl, rc, fd, until))
            return std::nullopt;
    }
    return out;
}

/// The descriptor must still be open (the library owns it) and shut down: a write fails with
/// EPIPE. The probe sends nothing when the socket is shut down; call it only after a fault.
bool is_open_fd(int fd) {
    return ::fcntl(fd, F_GETFD) != -1;
}
bool is_shut_down(int fd) {
    const char x = 'x';
    return ::send(fd, &x, 1, MSG_NOSIGNAL | MSG_DONTWAIT) < 0 && errno == EPIPE;
}

// ── One complete run: tunnel, client, proxy ──────────────────────────────────

struct Opts {
    std::string address = "192.0.2.7";
    std::uint16_t port = 8443;
    std::string auth;
    Clock::duration window = kWindow; // the tunnel's deadline, from just before the handshake
    bool nonblocking = false;
    int version = 0; // both sides
    bool hrr = false;
    bool roundtrip = true;        // after a handshake that worked, send a message, read the reply
    bool cut_write_first = false; // shut the client's write side before the handshake
    bool fill_send_queue = false; // queue filler on the client's socket until a send would block
};

struct Outcome {
    bool connected = false;
    ob::TunnelFault fault = ob::TunnelFault::NotStarted;
    bool open = false;
    ob::TunnelFault fault_after = ob::TunnelFault::NotStarted; // read again after the round trip
    bool open_after = false;
    int status = -1;
    std::size_t prefilled = 0; // filler bytes queued before the handshake
    Clock::time_point deadline;
    Clock::time_point finished; // when SSL_connect returned
    unsigned long ssl_err = 0;
    bool fd_open = false;
    bool fd_shut_down = false;
    bool roundtrip_ok = false;
    std::string reply; // what the client read from the tunnel
    Seen seen;
};

/// Shrinks the send buffer of `fd` and queues `kFiller` bytes until one more send would block.
/// Returns the number of bytes queued.
std::size_t fill_send_queue(int fd) {
    const int small = 1; // the kernel raises it to its minimum
    REQUIRE(::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &small, sizeof small) == 0);
    const std::string chunk(512, kFiller);
    std::size_t queued = 0;
    for (int i = 0; i < 4096; ++i) {
        const ssize_t n = ::send(fd, chunk.data(), chunk.size(), MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n < 0) {
            REQUIRE((errno == EAGAIN || errno == EWOULDBLOCK));
            REQUIRE(queued > 0);
            return queued;
        }
        queued += static_cast<std::size_t>(n);
    }
    FAIL("the send queue did not fill");
    return queued;
}

bool is_hung_up_fault(ob::TunnelFault f) {
    return f != ob::TunnelFault::None && f != ob::TunnelFault::NotStarted;
}

Outcome run(Script script, const Opts& o = {}) {
    const SigpipeGuard guard;
    if (o.version != 0)
        script.tls.version = o.version;
    script.tls.hrr = script.tls.hrr || o.hrr;

    const CtxPtr ctx = client_ctx(o.version, o.hrr);
    Outcome out;
    SocketPair sp;
    const bool expect_hang_up_from_module = script.then != Then::Tls;
    // The socket is made ready before the proxy starts, so that `drain_after` counts from a full
    // queue.
    if (o.nonblocking)
        make_nonblocking(sp.client());
    if (o.cut_write_first)
        ::shutdown(sp.client(), SHUT_WR);
    if (o.fill_send_queue)
        out.prefilled = fill_send_queue(sp.client());
    ScriptedProxy proxy(sp.take_proxy(), sp.client(), std::move(script));
    // The deadline starts here, after the socket and the proxy are ready: only making and arming
    // the tunnel and the SSL come between it and the handshake.
    out.deadline = Clock::now() + o.window;
    auto tun = ob::ProxyTunnel::make(o.address, o.port, buffer_of(o.auth), out.deadline);
    REQUIRE(tun);
    REQUIRE(tun->arm(ctx.get()));
    const SslPtr ssl(SSL_new(ctx.get()));
    REQUIRE(ssl);
    REQUIRE(SSL_set_fd(ssl.get(), sp.client()) == 1);

    out.connected = ssl_connect(ssl.get(), sp.client());
    out.finished = Clock::now();
    out.ssl_err = ERR_peek_last_error();
    out.fault = tun->fault();
    out.open = tun->open();
    out.status = tun->status();

    if (out.connected && o.roundtrip) {
        if (ssl_write_all(ssl.get(), sp.client(), kPing)) {
            if (auto r = ssl_read_exact(ssl.get(), sp.client(), kPong.size())) {
                out.reply = *r;
                out.roundtrip_ok = out.reply == kPong;
            }
        }
    }
    out.fault_after = tun->fault();
    out.open_after = tun->open();
    if (is_hung_up_fault(out.fault)) {
        out.fd_open = is_open_fd(sp.client());
        out.fd_shut_down = is_shut_down(sp.client());
    }
    // A faulted tunnel has shut the socket: the proxy sees the end of the stream by itself.
    // Otherwise the client is done and says so.
    if (is_hung_up_fault(out.fault) && expect_hang_up_from_module)
        proxy.join();
    else
        proxy.finish();
    out.seen = proxy.seen();
    return out;
}

Script answer_then(std::string answer, Then then = Then::ReadToEof) {
    Script s;
    s.answer = std::move(answer);
    s.then = then;
    return s;
}

Script tls_proxy() {
    return answer_then("HTTP/1.1 200 Connection established\r\n\r\n", Then::Tls);
}

std::string ok_head(int code, std::string_view reason = "OK", std::string_view extra = "") {
    return "HTTP/1.1 " + std::to_string(code) + " " + std::string(reason) + "\r\n" +
           std::string(extra) + "\r\n";
}

/// A head of exactly `total` bytes: a status line, one padded header and the blank line.
std::string head_of_size(std::size_t total) {
    const std::string line = "HTTP/1.1 200 OK\r\n";
    const std::string key = "X-Pad: ";
    const std::size_t fixed = line.size() + key.size() + 2 + 2;
    REQUIRE(total >= fixed);
    std::string h = line + key + std::string(total - fixed, 'a') + "\r\n\r\n";
    REQUIRE(h.size() == total);
    return h;
}

ob::TunnelFault fault_for(int status) {
    if (status >= 200 && status <= 299)
        return ob::TunnelFault::None;
    return status == 407 ? ob::TunnelFault::SignIn : ob::TunnelFault::Refused;
}

/// A faulted tunnel: nothing but the CONNECT left the client, the descriptor is still open and
/// shut down, and the proxy saw the end of the stream.
void check_refused_cleanly(const Outcome& o) {
    CHECK_FALSE(o.connected);
    CHECK_FALSE(o.open);
    CHECK(o.seen.head_complete);
    CHECK(o.fd_open);
    CHECK(o.fd_shut_down);
    CHECK(o.seen.eof);
    CHECK(o.seen.after == 0);
}

std::unique_ptr<ob::ProxyTunnel> make_plain(std::string_view address, std::uint16_t port = 443,
                                            std::string_view auth = {}) {
    return ob::ProxyTunnel::make(address, port, buffer_of(auth), Clock::now() + kWindow);
}

int g_foreign_calls = 0; // only the thread running the test touches it
void foreign_info_callback(const SSL*, int, int) {
    ++g_foreign_calls;
}

} // namespace

// ═════════════════════════════════════════════════════════════════════════════
// Values and construction
// ═════════════════════════════════════════════════════════════════════════════

TEST_CASE("tunnel: fault names are stable, distinct and snake_case", "[outbound_tunnel]") {
    using F = ob::TunnelFault;
    const std::vector<std::pair<F, std::string_view>> all = {
        {F::None, "none"},
        {F::NotStarted, "not_started"},
        {F::AlreadyHooked, "already_hooked"},
        {F::NoSocket, "no_socket"},
        {F::WriteFailed, "write_failed"},
        {F::ReadFailed, "read_failed"},
        {F::Closed, "closed"},
        {F::Deadline, "deadline"},
        {F::HeadTooLarge, "head_too_large"},
        {F::Malformed, "malformed"},
        {F::Refused, "refused"},
        {F::SignIn, "sign_in"},
        {F::SecondSession, "second_session"},
    };
    REQUIRE(all.size() == 13);
    for (std::size_t i = 0; i < all.size(); ++i) {
        INFO("value " << i);
        CHECK(static_cast<std::size_t>(all[i].first) == i); // the order the interface lists
        CHECK(ob::name(all[i].first) == all[i].second);
        for (const char c : ob::name(all[i].first))
            CHECK(((c >= 'a' && c <= 'z') || c == '_'));
        for (std::size_t j = i + 1; j < all.size(); ++j)
            CHECK(ob::name(all[i].first) != ob::name(all[j].first));
    }
    CHECK(ob::name(static_cast<F>(13)) == "unknown");
    CHECK(ob::name(static_cast<F>(200)) == "unknown");
    CHECK(ob::name(static_cast<F>(255)) == "unknown");
}

TEST_CASE("tunnel: a made tunnel has not started and has no status", "[outbound_tunnel]") {
    for (const std::string_view a : {"192.0.2.7", "2001:db8::1"}) {
        INFO(a);
        auto t = make_plain(a);
        REQUIRE(t);
        CHECK(t->fault() == ob::TunnelFault::NotStarted);
        CHECK_FALSE(t->open());
        CHECK(t->status() == 0);
    }
}

TEST_CASE("tunnel: make accepts IP literals, an empty or full credential and any port",
          "[outbound_tunnel]") {
    for (const std::string_view a : {"192.0.2.7", "0.0.0.0", "255.255.255.255", "::", "::1",
                                     "2001:db8::1", "2001:DB8:0:0:0:0:0:1", "::ffff:192.0.2.1",
                                     "fe80::1", "2001:0db8:0000:0000:0000:ff00:0042:8329"}) {
        INFO(a);
        CHECK(make_plain(a));
    }
    for (const std::uint16_t p : {std::uint16_t{1}, std::uint16_t{80}, std::uint16_t{65535}})
        CHECK(make_plain("192.0.2.7", p));
    // Every printable byte is allowed, spaces and the edges of the range included.
    std::string all_printable;
    for (int c = 0x20; c <= 0x7e; ++c)
        all_printable.push_back(static_cast<char>(c));
    CHECK(make_plain("192.0.2.7", 443, all_printable));
    CHECK(make_plain("192.0.2.7", 443, " "));
    CHECK(make_plain("192.0.2.7", 443, "~"));
    CHECK(make_plain("192.0.2.7", 443, "Basic dXNlcjpwYXNz"));
}

TEST_CASE("tunnel: make refuses anything that is not an IP literal", "[outbound_tunnel]") {
    const std::vector<std::string> bad = {
        "",
        " ",
        "example.com",
        "localhost",
        "proxy",
        "[::1]",
        "[2001:db8::1]",
        "[192.0.2.7]",
        "::1]",
        "[::1",
        "fe80::1%eth0",
        "fe80::1%1",
        "fe80::1%",
        "192.0.2.7:443",
        "[::1]:443",
        "192.0.2.7 ",
        " 192.0.2.7",
        "192.0.2.7\r\n",
        "192.0.2.7\n",
        "192.0.2.7\t",
        "192.0.2",
        "192.0.2.7.8",
        "256.0.0.1",
        "192.0.2.-1",
        "192.0.2.",
        ".192.0.2.7",
        "127.1",
        "2130706433",
        "0x7f.0.0.1",
        "::g",
        ":::1",
        "1::2::3",
        "2001:db8::1::",
        "12345::1",
        "192.0.2.7/24",
        "192.0.2.7,10.0.0.1",
        "http://192.0.2.7",
        std::string("192.0.2.7\0", 10),
        std::string("192.0.2.7\0x", 11),
        std::string("\0", 1),
        std::string("::1\0", 4),
        "192.0.2.7\xff",
        "\xc3\xa9",
    };
    for (const auto& a : bad) {
        INFO("address of " << a.size() << " bytes: " << a);
        CHECK_FALSE(make_plain(a));
    }
}

TEST_CASE("tunnel: make takes an address text of 45 bytes and refuses a longer one",
          "[outbound_tunnel]") {
    // The longest text of an IPv6 address the parser reads: an IPv4-mapped one with every group
    // written in full.
    const std::string longest = "0000:0000:0000:0000:0000:ffff:255.255.255.255";
    REQUIRE(longest.size() == 45);
    CHECK(make_plain(longest));
    CHECK_FALSE(make_plain(longest + "0"));  // 46 bytes
    CHECK_FALSE(make_plain(longest + "00")); // 47 bytes
    CHECK_FALSE(make_plain(std::string(4096, '1')));
    CHECK_FALSE(make_plain(std::string(4096, ':')));
}

TEST_CASE("tunnel: make refuses port 0", "[outbound_tunnel]") {
    CHECK_FALSE(make_plain("192.0.2.7", 0));
    CHECK_FALSE(make_plain("2001:db8::1", 0));
    CHECK_FALSE(make_plain("192.0.2.7", 0, "Basic dXNlcjpwYXNz"));
}

TEST_CASE("tunnel: make refuses a credential with a byte outside 0x20..0x7e", "[outbound_tunnel]") {
    const std::string clean = "Basic dXNlcjpwYXNz";
    // Every byte value, put alone and at the start, the middle and the end of a value.
    for (int c = 0; c < 256; ++c) {
        const bool allowed = c >= 0x20 && c <= 0x7e;
        const char ch = static_cast<char>(c);
        for (const std::string& v : {std::string(1, ch), clean + ch, ch + clean,
                                     clean.substr(0, 5) + ch + clean.substr(5)}) {
            INFO("byte " << c << " in a value of " << v.size() << " bytes");
            CHECK(static_cast<bool>(make_plain("192.0.2.7", 443, v)) == allowed);
        }
    }
    // The ones the exchange depends on, by name.
    CHECK_FALSE(make_plain("192.0.2.7", 443, std::string("a\r\nX-Injected: 1")));
    CHECK_FALSE(make_plain("192.0.2.7", 443, std::string("a\rb")));
    CHECK_FALSE(make_plain("192.0.2.7", 443, std::string("a\nb")));
    CHECK_FALSE(make_plain("192.0.2.7", 443, std::string("a\0b", 3)));
    CHECK_FALSE(make_plain("192.0.2.7", 443, std::string("a\x7f")));
    CHECK_FALSE(make_plain("192.0.2.7", 443, std::string("a\x80")));
    CHECK_FALSE(make_plain("192.0.2.7", 443, std::string("a\xff")));
}

TEST_CASE("tunnel: make bounds the credential at exactly kMaxProxyAuthorizationBytes",
          "[outbound_tunnel]") {
    const std::string at(ob::kMaxProxyAuthorizationBytes, 'a');
    const std::string over(ob::kMaxProxyAuthorizationBytes + 1, 'a');
    const std::string under(ob::kMaxProxyAuthorizationBytes - 1, 'a');
    CHECK(make_plain("192.0.2.7", 443, under));
    CHECK(make_plain("192.0.2.7", 443, at));
    CHECK_FALSE(make_plain("192.0.2.7", 443, over));
    CHECK_FALSE(make_plain("192.0.2.7", 443, std::string(100000, 'a')));
    // One bad byte as the last byte of a value at the bound is still refused.
    CHECK_FALSE(make_plain("192.0.2.7", 443, at.substr(0, at.size() - 1) + '\n'));
}

// ═════════════════════════════════════════════════════════════════════════════
// The request
// ═════════════════════════════════════════════════════════════════════════════

TEST_CASE("tunnel: the CONNECT request is exact", "[outbound_tunnel]") {
    struct Row {
        std::string address;
        std::uint16_t port;
        std::string auth;
        std::string expected;
    };
    const std::vector<Row> rows = {
        {"192.0.2.7", 8443, "", "CONNECT 192.0.2.7:8443 HTTP/1.1\r\nHost: 192.0.2.7:8443\r\n\r\n"},
        {"10.0.0.1", 1, "", "CONNECT 10.0.0.1:1 HTTP/1.1\r\nHost: 10.0.0.1:1\r\n\r\n"},
        {"255.255.255.255", 65535, "",
         "CONNECT 255.255.255.255:65535 HTTP/1.1\r\nHost: 255.255.255.255:65535\r\n\r\n"},
        {"0.0.0.0", 443, "", "CONNECT 0.0.0.0:443 HTTP/1.1\r\nHost: 0.0.0.0:443\r\n\r\n"},
        {"192.0.2.7", 8443, "Basic dXNlcjpwYXNz",
         "CONNECT 192.0.2.7:8443 HTTP/1.1\r\nHost: 192.0.2.7:8443\r\n"
         "Proxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n"},
        // IPv6: in brackets, and written in the canonical form whatever the input looked like.
        {"2001:db8::1", 443, "",
         "CONNECT [2001:db8::1]:443 HTTP/1.1\r\nHost: [2001:db8::1]:443\r\n\r\n"},
        {"2001:DB8:0:0:0:0:0:1", 443, "",
         "CONNECT [2001:db8::1]:443 HTTP/1.1\r\nHost: [2001:db8::1]:443\r\n\r\n"},
        {"2001:0db8:0000:0000:0000:ff00:0042:8329", 8080, "",
         "CONNECT [2001:db8::ff00:42:8329]:8080 HTTP/1.1\r\n"
         "Host: [2001:db8::ff00:42:8329]:8080\r\n\r\n"},
        {"0:0:0:0:0:0:0:1", 8443, "", "CONNECT [::1]:8443 HTTP/1.1\r\nHost: [::1]:8443\r\n\r\n"},
        {"::", 1, "", "CONNECT [::]:1 HTTP/1.1\r\nHost: [::]:1\r\n\r\n"},
        {"FE80::1", 3128, "", "CONNECT [fe80::1]:3128 HTTP/1.1\r\nHost: [fe80::1]:3128\r\n\r\n"},
        {"::ffff:192.0.2.1", 443, "",
         "CONNECT [::ffff:192.0.2.1]:443 HTTP/1.1\r\nHost: [::ffff:192.0.2.1]:443\r\n\r\n"},
        {"2001:DB8:0:0:0:0:0:1", 65535, "Basic dXNlcjpwYXNz",
         "CONNECT [2001:db8::1]:65535 HTTP/1.1\r\nHost: [2001:db8::1]:65535\r\n"
         "Proxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n"},
        // The value is sent as given, spaces and all.
        {"192.0.2.7", 443, "  two  spaces ",
         "CONNECT 192.0.2.7:443 HTTP/1.1\r\nHost: 192.0.2.7:443\r\n"
         "Proxy-Authorization:   two  spaces \r\n\r\n"},
    };
    for (const auto& r : rows) {
        INFO(r.address << " port " << r.port);
        Opts o;
        o.address = r.address;
        o.port = r.port;
        o.auth = r.auth;
        const auto out = run(answer_then(ok_head(200), Then::Close), o);
        CHECK(out.seen.head == r.expected);
        CHECK(out.seen.head_complete);
        CHECK(out.fault == ob::TunnelFault::None);
        CHECK(out.open);
        CHECK(out.status == 200);
    }
}

TEST_CASE("tunnel: a credential at the bound is sent whole, once", "[outbound_tunnel]") {
    const std::string value(ob::kMaxProxyAuthorizationBytes, 'k');
    Opts o;
    o.auth = value;
    const auto out = run(answer_then(ok_head(200), Then::Close), o);
    REQUIRE(out.seen.head_complete);
    CHECK(out.seen.head == "CONNECT 192.0.2.7:8443 HTTP/1.1\r\nHost: 192.0.2.7:8443\r\n"
                           "Proxy-Authorization: " +
                               value + "\r\n\r\n");
    CHECK(out.open);
}

TEST_CASE("tunnel: no credential means no Proxy-Authorization line", "[outbound_tunnel]") {
    const auto out = run(answer_then(ok_head(200), Then::Close));
    REQUIRE(out.seen.head_complete);
    CHECK(out.seen.head.find("Proxy-Authorization") == std::string::npos);
    CHECK(out.seen.head.find("Authorization") == std::string::npos);
}

TEST_CASE("tunnel: the credential is in the CONNECT once and never inside the tunnel",
          "[outbound_tunnel]") {
    const std::string marker = "Basic Q1JFRF9NQVJLRVJfNDI=";
    auto occurrences = [&](const std::string& hay) {
        std::size_t n = 0;
        for (auto at = hay.find(marker); at != std::string::npos; at = hay.find(marker, at + 1))
            ++n;
        return n;
    };
    for (const int version : {TLS1_2_VERSION, TLS1_3_VERSION}) {
        INFO("version " << version);
        Opts o;
        o.auth = marker;
        o.version = version;
        const auto out = run(tls_proxy(), o);
        REQUIRE(out.connected);
        REQUIRE(out.roundtrip_ok);
        CHECK(occurrences(out.seen.head) == 1);
        CHECK(out.seen.head.ends_with("Proxy-Authorization: " + marker + "\r\n\r\n"));
        // What the TLS server decrypted is only what the client wrote, and the reply is only
        // what the server wrote.
        CHECK(out.seen.app_in == kPing);
        CHECK(out.reply == kPong);
        CHECK(occurrences(out.seen.app_in) == 0);
        CHECK(occurrences(out.reply) == 0);
    }
    // A refused tunnel: the credential went out once, in the CONNECT, and nothing followed.
    Opts o;
    o.auth = marker;
    const auto refused = run(answer_then(ok_head(407, "Proxy Authentication Required",
                                                 "Proxy-Authenticate: Basic realm=\"x\"\r\n")),
                             o);
    CHECK(refused.fault == ob::TunnelFault::SignIn);
    CHECK(occurrences(refused.seen.head) == 1);
    CHECK(refused.seen.after == 0);
}

// ═════════════════════════════════════════════════════════════════════════════
// A handshake and a round trip through the tunnel
// ═════════════════════════════════════════════════════════════════════════════

TEST_CASE("tunnel: a TLS handshake and a round trip run through the tunnel", "[outbound_tunnel]") {
    const int version = GENERATE(TLS1_2_VERSION, TLS1_3_VERSION);
    const bool nonblocking = GENERATE(false, true);
    const std::string address = GENERATE(as<std::string>{}, "192.0.2.7", "2001:db8::1");
    INFO("version " << version << ", nonblocking " << nonblocking << ", address " << address);
    Opts o;
    o.version = version;
    o.nonblocking = nonblocking;
    o.address = address;
    o.auth = "Basic dXNlcjpwYXNz";
    const auto out = run(tls_proxy(), o);
    REQUIRE(out.connected);
    CHECK(out.fault == ob::TunnelFault::None);
    CHECK(out.open);
    CHECK(out.status == 200);
    CHECK(out.roundtrip_ok);
    CHECK(out.fault_after == ob::TunnelFault::None); // open after the round trip, too
    CHECK(out.open_after);
    CHECK(out.seen.tls_ok);
    CHECK(out.seen.hellos == 1);
    CHECK(out.seen.app_in == kPing);
    // Exactly one CONNECT: one head, and the TLS server never met a second one in its stream.
    CHECK(out.seen.head_complete);
    CHECK(out.seen.head.starts_with("CONNECT "));
    CHECK(out.seen.head.find("CONNECT", 1) == std::string::npos);
    CHECK(out.seen.app_in.find("CONNECT") == std::string::npos);
}

TEST_CASE("tunnel: TLS 1.3 post-handshake messages do not start a second exchange",
          "[outbound_tunnel]") {
    const bool nonblocking = GENERATE(false, true);
    const bool key_update = GENERATE(false, true);
    INFO("nonblocking " << nonblocking << ", " << (key_update ? "key update" : "new ticket"));
    Script s = tls_proxy(); // the server sends its two tickets after the handshake in any case
    s.tls.extra_ticket = !key_update; // one more ticket, or
    s.tls.key_update = key_update;    // a request that the client update its keys
    Opts o;
    o.version = TLS1_3_VERSION;
    o.nonblocking = nonblocking;
    const auto out = run(s, o);
    REQUIRE(out.connected);
    CHECK(out.roundtrip_ok);
    CHECK(out.open);
    CHECK(out.fault == ob::TunnelFault::None);
    // The new ticket or the key update is read with the reply, so look again after the round trip.
    CHECK(out.open_after);
    CHECK(out.fault_after == ob::TunnelFault::None);
    CHECK(out.seen.hellos == 1);
    CHECK(out.seen.app_in == kPing);
}

TEST_CASE("tunnel: a HelloRetryRequest does not start a second exchange", "[outbound_tunnel]") {
    const bool nonblocking = GENERATE(false, true);
    INFO("nonblocking " << nonblocking);
    Opts o;
    o.version = TLS1_3_VERSION;
    o.hrr = true;
    o.nonblocking = nonblocking;
    const auto out = run(tls_proxy(), o);
    REQUIRE(out.connected);
    CHECK(out.seen.hellos == 2); // the retry happened
    CHECK(out.roundtrip_ok);
    CHECK(out.open);
    CHECK(out.fault == ob::TunnelFault::None);
    CHECK(out.open_after);
    CHECK(out.fault_after == ob::TunnelFault::None);
    CHECK(out.status == 200);
    CHECK(out.seen.head.starts_with("CONNECT "));
    CHECK(out.seen.head.find("CONNECT", 1) == std::string::npos);
    CHECK(out.seen.app_in == kPing);
}

TEST_CASE("tunnel: a TLS 1.2 renegotiation does not start a second exchange", "[outbound_tunnel]") {
    const bool nonblocking = GENERATE(false, true);
    INFO("nonblocking " << nonblocking);
    Script s = tls_proxy();
    s.tls.renegotiate = true;
    Opts o;
    o.version = TLS1_2_VERSION;
    o.nonblocking = nonblocking;
    const auto out = run(s, o);
    REQUIRE(out.connected);
    CHECK(out.seen.hellos == 2); // the renegotiation happened, on the same session
    CHECK(out.roundtrip_ok);
    CHECK(out.open);
    CHECK(out.fault == ob::TunnelFault::None);
    CHECK(out.open_after); // the renegotiation runs while the reply is read
    CHECK(out.fault_after == ob::TunnelFault::None);
    CHECK(out.seen.app_in == kPing);
    CHECK(out.seen.app_in.find("CONNECT") == std::string::npos);
}

TEST_CASE("tunnel: the first TLS byte follows the answer, not the CONNECT", "[outbound_tunnel]") {
    const bool nonblocking = GENERATE(false, true);
    INFO("nonblocking " << nonblocking);
    // The answer goes out whole.
    {
        Opts o;
        o.nonblocking = nonblocking;
        const auto out = run(tls_proxy(), o);
        REQUIRE(out.connected);
        CHECK(out.seen.early == 0);
    }
    // And one byte at a time: nothing has been queued from the client before the last byte.
    {
        Script s = tls_proxy();
        s.bytewise = true;
        Opts o;
        o.nonblocking = nonblocking;
        const auto out = run(s, o);
        REQUIRE(out.connected);
        CHECK(out.seen.early == 0);
        CHECK(out.roundtrip_ok);
    }
}

TEST_CASE("tunnel: an answer split byte by byte is read whole", "[outbound_tunnel]") {
    const bool nonblocking = GENERATE(false, true);
    INFO("nonblocking " << nonblocking);
    Opts o;
    o.nonblocking = nonblocking;
    SECTION("2xx opens") {
        Script s = answer_then(ok_head(200, "OK", "Proxy-Agent: x\r\nX-Long: yyyyyyyyyyyyyyyy\r\n"),
                               Then::Close);
        s.bytewise = true;
        const auto out = run(s, o);
        CHECK(out.fault == ob::TunnelFault::None);
        CHECK(out.open);
        CHECK(out.status == 200);
        CHECK(out.seen.early == 0);
    }
    SECTION("a refusal is a refusal") {
        Script s = answer_then(ok_head(403, "Forbidden", "X-Why: no\r\n"));
        s.bytewise = true;
        const auto out = run(s, o);
        CHECK(out.fault == ob::TunnelFault::Refused);
        CHECK(out.status == 403);
        check_refused_cleanly(out);
    }
    SECTION("407") {
        Script s = answer_then(ok_head(407, "Proxy Authentication Required"));
        s.bytewise = true;
        const auto out = run(s, o);
        CHECK(out.fault == ob::TunnelFault::SignIn);
        CHECK(out.status == 407);
        check_refused_cleanly(out);
    }
    SECTION("malformed") {
        Script s = answer_then("HTTP/2 200 OK\r\n\r\n");
        s.bytewise = true;
        const auto out = run(s, o);
        CHECK(out.fault == ob::TunnelFault::Malformed);
        check_refused_cleanly(out);
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// The status
// ═════════════════════════════════════════════════════════════════════════════

TEST_CASE("tunnel: every status from 100 to 599 gets its fault", "[outbound_tunnel]") {
    for (int code = 100; code <= 599; ++code) {
        INFO("status " << code);
        const auto want = fault_for(code);
        const bool opens = want == ob::TunnelFault::None;
        // A tunnel that opens has nothing more to say to the proxy; one that does not leaves the
        // proxy reading, to see that the socket is shut down and that nothing else arrives.
        const auto out =
            run(answer_then(ok_head(code, "Reason"), opens ? Then::Close : Then::ReadToEof));
        REQUIRE(out.fault == want);
        CHECK(out.open == opens);
        CHECK(out.status == code);
        if (!opens)
            check_refused_cleanly(out);
    }
}

TEST_CASE("tunnel: the statuses that sit on a boundary, with headers and in both modes",
          "[outbound_tunnel]") {
    const bool nonblocking = GENERATE(false, true);
    for (const int code :
         {100, 101, 199, 200, 204, 299, 300, 301, 399, 400, 407, 408, 499, 500, 599}) {
        INFO("status " << code << ", nonblocking " << nonblocking);
        Opts o;
        o.nonblocking = nonblocking;
        const auto want = fault_for(code);
        // Headers are not interpreted: none of these changes what the status says.
        const auto out =
            run(answer_then(ok_head(code, "R",
                                    "Content-Length: 12345\r\nConnection: close\r\n"
                                    "Proxy-Authenticate: Basic\r\nLocation: /x\r\n"
                                    "Transfer-Encoding: chunked\r\n"),
                            want == ob::TunnelFault::None ? Then::Close : Then::ReadToEof),
                o);
        CHECK(out.fault == want);
        CHECK(out.status == code);
    }
}

TEST_CASE("tunnel: HTTP/1.0 and a status line without a reason are accepted", "[outbound_tunnel]") {
    const std::vector<std::string> good = {
        "HTTP/1.0 200 Connection established\r\n\r\n",
        "HTTP/1.1 200 Connection established\r\n\r\n",
        "HTTP/1.1 200\r\n\r\n",
        "HTTP/1.0 200\r\n\r\n",
        "HTTP/1.1 200 \r\n\r\n",
        "HTTP/1.1 200 OK extra words and \"quotes\" \xc3\xa9\r\n\r\n",
        "HTTP/1.1 200 OK\r\nProxy-Agent: a\r\nProxy-Agent: b\r\n\r\n",
        "HTTP/1.1 200 OK\r\nX-Bad Header Without Colon\r\n\r\n",
    };
    for (const auto& g : good) {
        INFO(g);
        const auto out = run(answer_then(g, Then::Close));
        CHECK(out.fault == ob::TunnelFault::None);
        CHECK(out.open);
        CHECK(out.status == 200);
    }
    const auto old = run(answer_then("HTTP/1.0 403 Forbidden\r\n\r\n"));
    CHECK(old.fault == ob::TunnelFault::Refused);
    CHECK(old.status == 403);
}

TEST_CASE("tunnel: a malformed status line is Malformed", "[outbound_tunnel]") {
    const std::vector<std::string> bad = {
        "HTTP/2 200 OK\r\n\r\n",
        "HTTP/2.0 200 OK\r\n\r\n",
        "HTTP/1.2 200 OK\r\n\r\n",
        "HTTP/0.9 200 OK\r\n\r\n",
        "HTTP/1 200 OK\r\n\r\n",
        "HTTP/1.1200 OK\r\n\r\n",   // no space after the version
        "HTTP/1.1  200 OK\r\n\r\n", // two spaces
        "HTTP/1.1\t200 OK\r\n\r\n",
        "http/1.1 200 OK\r\n\r\n",  // the name is case sensitive
        " HTTP/1.1 200 OK\r\n\r\n", // leading space
        "HTTP/1.1 20 OK\r\n\r\n",   // two digits
        "HTTP/1.1 2 OK\r\n\r\n",
        "HTTP/1.1 2000 OK\r\n\r\n", // four digits
        "HTTP/1.1 20000\r\n\r\n",
        "HTTP/1.1 000 OK\r\n\r\n", // first digit 0
        "HTTP/1.1 099 OK\r\n\r\n",
        "HTTP/1.1 600 OK\r\n\r\n", // first digit above 5
        "HTTP/1.1 699 OK\r\n\r\n",
        "HTTP/1.1 999 OK\r\n\r\n",
        "HTTP/1.1 20x OK\r\n\r\n",
        "HTTP/1.1 +200 OK\r\n\r\n",
        "HTTP/1.1 -200 OK\r\n\r\n",
        "HTTP/1.1 2 0 0 OK\r\n\r\n",
        "HTTP/1.1 200OK\r\n\r\n",   // a letter right after the digits
        "HTTP/1.1 200\tOK\r\n\r\n", // a tab right after the digits
        "HTTP/1.1 200;\r\n\r\n",
        "HTTP/1.1 \r\n\r\n", // no status
        "HTTP/1.1\r\n\r\n",
        "HTTP/1.1 OK 200\r\n\r\n",
        "OK\r\n\r\n",
        "hello there\r\n\r\n",
        "<html>\r\n\r\n",
        "CONNECT 192.0.2.7:8443 HTTP/1.1\r\n\r\n",
        "\r\n\r\n",                                              // a blank line first
        std::string("\x16\x03\x03\x00\x02\x02\x28\r\n\r\n", 11), // a TLS alert record
        "200 OK\r\n\r\n",
    };
    for (const auto& b : bad) {
        INFO("answer of " << b.size() << " bytes: " << b);
        const auto out = run(answer_then(b));
        CHECK(out.fault == ob::TunnelFault::Malformed);
        CHECK(out.status == 0);
        check_refused_cleanly(out);
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// The size of the head
// ═════════════════════════════════════════════════════════════════════════════

TEST_CASE("tunnel: a head of exactly 8192 bytes is accepted, 8193 is refused",
          "[outbound_tunnel]") {
    const bool nonblocking = GENERATE(false, true);
    INFO("nonblocking " << nonblocking);
    Opts o;
    o.nonblocking = nonblocking;
    SECTION("8191") {
        const auto out =
            run(answer_then(head_of_size(ob::kMaxTunnelHeadBytes - 1), Then::Close), o);
        CHECK(out.fault == ob::TunnelFault::None);
        CHECK(out.status == 200);
    }
    SECTION("8192") {
        const auto out = run(answer_then(head_of_size(ob::kMaxTunnelHeadBytes), Then::Close), o);
        CHECK(out.fault == ob::TunnelFault::None);
        CHECK(out.open);
        CHECK(out.status == 200);
    }
    SECTION("8193") {
        const auto out = run(answer_then(head_of_size(ob::kMaxTunnelHeadBytes + 1)), o);
        CHECK(out.fault == ob::TunnelFault::HeadTooLarge);
        check_refused_cleanly(out);
    }
    SECTION("far past the bound, with no blank line") {
        const auto out = run(answer_then("HTTP/1.1 200 OK\r\n" + std::string(20000, 'a')), o);
        CHECK(out.fault == ob::TunnelFault::HeadTooLarge);
        CHECK_FALSE(out.open);
        CHECK(out.fd_open);
        CHECK(out.fd_shut_down);
    }
}

TEST_CASE("tunnel: a refusal with a head at the bound is a refusal, not a size fault",
          "[outbound_tunnel]") {
    std::string h = head_of_size(ob::kMaxTunnelHeadBytes);
    h.replace(9, 3, "403");
    const auto out = run(answer_then(h));
    CHECK(out.fault == ob::TunnelFault::Refused);
    CHECK(out.status == 403);
}

// ═════════════════════════════════════════════════════════════════════════════
// Nothing after the blank line is taken
// ═════════════════════════════════════════════════════════════════════════════

TEST_CASE("tunnel: bytes after the blank line are left for OpenSSL", "[outbound_tunnel]") {
    const bool nonblocking = GENERATE(false, true);
    INFO("nonblocking " << nonblocking);
    // A TLS fatal alert (handshake_failure) in the same send as the head. If the module took
    // those seven bytes with the head, the client would wait for a server hello that never comes
    // and the error would not be the alert.
    const std::string alert("\x15\x03\x03\x00\x02\x02\x28", 7);
    Opts o;
    o.nonblocking = nonblocking;
    // The proxy stays to take the ClientHello, so that the alert is what the client reads next.
    const auto out = run(answer_then(ok_head(200) + alert), o);
    CHECK(out.fault == ob::TunnelFault::None); // the tunnel is open: the handshake is what fails
    CHECK(out.open);
    CHECK(out.status == 200);
    REQUIRE_FALSE(out.connected);
    CHECK(ERR_GET_REASON(out.ssl_err) == SSL_AD_REASON_OFFSET + SSL3_AD_HANDSHAKE_FAILURE);
}

// ═════════════════════════════════════════════════════════════════════════════
// A proxy that goes away, a socket that fails
// ═════════════════════════════════════════════════════════════════════════════

TEST_CASE("tunnel: a proxy that closes before the blank line is Closed", "[outbound_tunnel]") {
    const bool nonblocking = GENERATE(false, true);
    INFO("nonblocking " << nonblocking);
    Opts o;
    o.nonblocking = nonblocking;
    SECTION("with nothing") {
        const auto out = run(answer_then("", Then::Close), o);
        CHECK(out.fault == ob::TunnelFault::Closed);
        CHECK(out.status == 0);
        CHECK_FALSE(out.open);
        CHECK_FALSE(out.connected);
        CHECK(out.fd_open);
        CHECK(out.fd_shut_down);
    }
    SECTION("in the middle of the status line") {
        const auto out = run(answer_then("HTTP/1.1 20", Then::Close), o);
        CHECK(out.fault == ob::TunnelFault::Closed);
        CHECK(out.fd_open);
        CHECK(out.fd_shut_down);
    }
    SECTION("after the status line") {
        const auto out = run(answer_then("HTTP/1.1 200 OK\r\n", Then::Close), o);
        CHECK(out.fault == ob::TunnelFault::Closed);
    }
    SECTION("in the middle of a header") {
        const auto out = run(answer_then("HTTP/1.1 200 OK\r\nX-Header: val", Then::Close), o);
        CHECK(out.fault == ob::TunnelFault::Closed);
    }
    SECTION("one byte short of the blank line") {
        const auto out = run(answer_then("HTTP/1.1 200 OK\r\n\r", Then::Close), o);
        CHECK(out.fault == ob::TunnelFault::Closed);
        CHECK_FALSE(out.open);
    }
    SECTION("after a head that ends in bare line feeds, which are not a blank line") {
        const auto out = run(answer_then("HTTP/1.1 200 OK\n\n", Then::Close), o);
        CHECK(out.fault == ob::TunnelFault::Closed);
    }
    SECTION("after a head that ends in a CR LF LF") {
        const auto out = run(answer_then("HTTP/1.1 200 OK\r\n\n", Then::Close), o);
        CHECK(out.fault == ob::TunnelFault::Closed);
    }
}

TEST_CASE("tunnel: a socket whose peer resets reads as ReadFailed", "[outbound_tunnel]") {
    // The proxy reads one byte of the CONNECT and closes with the rest unread: the peer's next
    // read fails with a connection reset, not a clean end of stream.
    Script s;
    s.read_only = 1;
    s.then = Then::Close;
    const auto out = run(s);
    CHECK(out.fault == ob::TunnelFault::ReadFailed);
    CHECK_FALSE(out.open);
    CHECK_FALSE(out.connected);
    CHECK(out.fd_open);
    CHECK(out.fd_shut_down);
}

TEST_CASE("tunnel: a socket that cannot be written is WriteFailed", "[outbound_tunnel]") {
    const bool nonblocking = GENERATE(false, true);
    INFO("nonblocking " << nonblocking);
    Opts o;
    o.nonblocking = nonblocking;
    o.cut_write_first = true;
    const auto out = run(answer_then(""), o);
    CHECK(out.fault == ob::TunnelFault::WriteFailed);
    CHECK_FALSE(out.open);
    CHECK_FALSE(out.connected);
    CHECK(out.status == 0);
    CHECK(out.fd_open);
    CHECK(out.fd_shut_down);
    CHECK(out.seen.head.empty()); // not one byte of the CONNECT arrived
}

// ═════════════════════════════════════════════════════════════════════════════
// A send queue with no room
// ═════════════════════════════════════════════════════════════════════════════

TEST_CASE("tunnel: a CONNECT that has to wait for room in the send queue arrives whole and once",
          "[outbound_tunnel]") {
    const bool nonblocking = GENERATE(false, true);
    INFO("nonblocking " << nonblocking);
    // The client's queue is full when the exchange starts, so the first send finds no room. The
    // proxy reads nothing for a while, drops the filler ahead of the CONNECT, and then answers.
    // The delay keeps the queue full while the first send runs. If the client is slower than that,
    // the send finds room and the result is the same.
    Script s = tls_proxy();
    s.filler = kFiller;
    s.drain_after = 300ms;
    Opts o;
    o.nonblocking = nonblocking;
    o.fill_send_queue = true;
    const auto out = run(s, o);
    REQUIRE(out.prefilled > 0);
    REQUIRE(out.connected);
    CHECK(out.fault == ob::TunnelFault::None);
    CHECK(out.open);
    CHECK(out.status == 200);
    CHECK(out.roundtrip_ok);
    CHECK(out.seen.discarded == out.prefilled); // all of the filler was ahead of the CONNECT
    CHECK(out.seen.head == "CONNECT 192.0.2.7:8443 HTTP/1.1\r\nHost: 192.0.2.7:8443\r\n\r\n");
    CHECK(out.seen.early == 0);
    CHECK(out.seen.hellos == 1);
    CHECK(out.seen.app_in == kPing);
}

TEST_CASE("tunnel: a send queue that is never drained ends at the deadline with the socket shut",
          "[outbound_tunnel]") {
    const bool nonblocking = GENERATE(false, true);
    INFO("nonblocking " << nonblocking);
    Script s;
    s.hold = true; // the proxy never reads
    Opts o;
    o.nonblocking = nonblocking;
    o.window = 300ms;
    o.fill_send_queue = true;
    const auto out = run(s, o);
    REQUIRE(out.prefilled > 0);
    CHECK(out.fault == ob::TunnelFault::Deadline);
    CHECK_FALSE(out.open);
    CHECK_FALSE(out.connected);
    CHECK(out.status == 0);
    CHECK(out.finished >= out.deadline);     // not before the deadline
    CHECK(out.finished < out.deadline + 5s); // and not long after it
    CHECK(out.fd_open);
    CHECK(out.fd_shut_down);
    CHECK(out.seen.early == out.prefilled); // the filler, and not one byte of a CONNECT
}

// ═════════════════════════════════════════════════════════════════════════════
// The deadline
// ═════════════════════════════════════════════════════════════════════════════

TEST_CASE("tunnel: a proxy that stays silent runs into the deadline", "[outbound_tunnel]") {
    const bool nonblocking = GENERATE(false, true);
    INFO("nonblocking " << nonblocking);
    Opts o;
    o.nonblocking = nonblocking;
    o.window = 1s; // long enough that the CONNECT is sent before the deadline
    SECTION("no answer at all") {
        const auto out = run(answer_then(""), o);
        CHECK(out.fault == ob::TunnelFault::Deadline);
        CHECK(out.finished >= out.deadline);     // not before the deadline
        CHECK(out.finished < out.deadline + 5s); // a generous upper bound
        CHECK(out.status == 0);
        check_refused_cleanly(out);
    }
    SECTION("an answer that stops in the middle") {
        const auto out = run(answer_then("HTTP/1.1 200 OK\r\nX-Header: v\r\n"), o);
        CHECK(out.fault == ob::TunnelFault::Deadline);
        CHECK(out.finished >= out.deadline);
        CHECK(out.finished < out.deadline + 5s);
        check_refused_cleanly(out);
    }
    SECTION("an answer that stops in the middle of the blank line") {
        const auto out = run(answer_then("HTTP/1.1 200 OK\r\n\r"), o);
        CHECK(out.fault == ob::TunnelFault::Deadline);
        CHECK_FALSE(out.open);
    }
    SECTION("a service that is not a proxy: a banner, then silence with the socket held open") {
        const auto out = run(answer_then("SSH-2.0-OpenSSH_9.6\r\n"), o);
        CHECK(out.fault == ob::TunnelFault::Deadline);
        CHECK(out.status == 0);
        CHECK(out.finished >= out.deadline);
        CHECK(out.finished < out.deadline + 5s);
        // The CONNECT went out, nothing followed it (no ClientHello), and the socket is shut.
        check_refused_cleanly(out);
    }
}

TEST_CASE("tunnel: a deadline that has already passed is a Deadline and sends nothing",
          "[outbound_tunnel]") {
    const bool nonblocking = GENERATE(false, true);
    INFO("nonblocking " << nonblocking);
    Opts o;
    o.nonblocking = nonblocking;
    o.window = -1s;
    o.auth = "Basic Q1JFRF9NQVJLRVJfNDI=";
    // The proxy would answer well, but the time to hear it is gone: not one byte reaches it, so
    // neither the CONNECT nor the credential leaves.
    const auto out = run(answer_then(ok_head(200), Then::Close), o);
    CHECK(out.fault == ob::TunnelFault::Deadline);
    CHECK_FALSE(out.open);
    CHECK_FALSE(out.connected);
    CHECK(out.status == 0);
    CHECK(out.fd_open);
    CHECK(out.fd_shut_down);
    CHECK(out.seen.head.empty());
    CHECK_FALSE(out.seen.head_complete);
    CHECK(out.seen.after == 0);
    CHECK(out.finished < out.deadline + 5s);
}

TEST_CASE("tunnel: a socket shut down from another thread during the wait is Closed",
          "[outbound_tunnel]") {
    const bool nonblocking = GENERATE(false, true);
    INFO("nonblocking " << nonblocking);
    Opts o;
    o.nonblocking = nonblocking;
    o.window = 30s; // far away: it must not be what ends the wait
    Script s;
    s.shutdown_client_after_head = true; // the proxy thread cuts the client's socket
    const auto start = Clock::now();
    const auto out = run(s, o);
    CHECK(out.fault == ob::TunnelFault::Closed);
    CHECK_FALSE(out.open);
    CHECK(out.finished - start < 5s);
    CHECK(out.fd_open);
    CHECK(out.fd_shut_down);
}

// ═════════════════════════════════════════════════════════════════════════════
// A refused tunnel sends no TLS byte
// ═════════════════════════════════════════════════════════════════════════════

TEST_CASE("tunnel: a refused tunnel sends nothing after the CONNECT", "[outbound_tunnel]") {
    const bool nonblocking = GENERATE(false, true);
    for (const std::string& answer :
         {ok_head(403, "Forbidden"), ok_head(407, "Proxy Authentication Required"),
          ok_head(503, "Unavailable"), ok_head(100, "Continue"), ok_head(302, "Found"),
          std::string("HTTP/2 200 OK\r\n\r\n")}) {
        INFO("answer " << answer << ", nonblocking " << nonblocking);
        Opts o;
        o.nonblocking = nonblocking;
        const auto out = run(answer_then(answer), o);
        // The proxy read to the end of the stream: it saw the CONNECT and then the socket shut
        // down, with no ClientHello in between and none after.
        REQUIRE(out.seen.head_complete);
        check_refused_cleanly(out);
        CHECK(out.seen.head.starts_with("CONNECT 192.0.2.7:8443 HTTP/1.1\r\n"));
    }
}

TEST_CASE("tunnel: when the proxy fails the exchange the descriptor stays open and is shut down",
          "[outbound_tunnel]") {
    struct Row {
        Script script;
        Opts opts;
        ob::TunnelFault want;
    };
    std::vector<Row> rows;
    {
        Opts o;
        o.window = 1s;
        rows.push_back({answer_then(""), o, ob::TunnelFault::Deadline});
    }
    rows.push_back({answer_then("", Then::Close), {}, ob::TunnelFault::Closed});
    rows.push_back({answer_then(head_of_size(ob::kMaxTunnelHeadBytes + 1)),
                    {},
                    ob::TunnelFault::HeadTooLarge});
    rows.push_back({answer_then("nonsense\r\n\r\n"), {}, ob::TunnelFault::Malformed});
    rows.push_back({answer_then(ok_head(502)), {}, ob::TunnelFault::Refused});
    rows.push_back({answer_then(ok_head(407)), {}, ob::TunnelFault::SignIn});
    for (auto& r : rows) {
        INFO("fault " << ob::name(r.want));
        const auto out = run(r.script, r.opts);
        CHECK(out.fault == r.want);
        CHECK_FALSE(out.open);
        CHECK(out.fd_open);
        CHECK(out.fd_shut_down);
        CHECK(out.seen.after == 0); // no ClientHello followed the CONNECT
    }
}

TEST_CASE("tunnel: open() is true exactly while the fault is None", "[outbound_tunnel]") {
    for (const int code : {200, 204, 299, 300, 407, 500}) {
        INFO("status " << code);
        const auto out =
            run(answer_then(ok_head(code), code < 300 ? Then::Close : Then::ReadToEof));
        CHECK(out.fault == fault_for(code));
        CHECK(out.open == (out.fault == ob::TunnelFault::None));
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// arm()
// ═════════════════════════════════════════════════════════════════════════════

TEST_CASE("tunnel: arm refuses a context that already has an info callback", "[outbound_tunnel]") {
    const SigpipeGuard guard;
    const CtxPtr ctx = client_ctx();
    g_foreign_calls = 0;
    SSL_CTX_set_info_callback(ctx.get(), foreign_info_callback);
    auto tun = make_plain("192.0.2.7");
    REQUIRE(tun);
    CHECK_FALSE(tun->arm(ctx.get()));
    CHECK(tun->fault() == ob::TunnelFault::AlreadyHooked);
    CHECK_FALSE(tun->open());
    CHECK(SSL_CTX_get_info_callback(ctx.get()) == foreign_info_callback); // left as it was

    // A handshake on that context goes on as it would: no CONNECT, the other callback runs.
    Script s;
    s.connect = false;
    s.then = Then::Tls;
    SocketPair sp;
    ScriptedProxy proxy(sp.take_proxy(), sp.client(), s);
    const SslPtr ssl(SSL_new(ctx.get()));
    REQUIRE(ssl);
    REQUIRE(SSL_set_fd(ssl.get(), sp.client()) == 1);
    CHECK(ssl_connect(ssl.get(), sp.client()));
    CHECK(g_foreign_calls > 0);
    CHECK(tun->fault() == ob::TunnelFault::AlreadyHooked); // the tunnel took no part
    const auto& seen = proxy.finish();
    CHECK(seen.head.empty());
    CHECK(seen.tls_ok);
}

TEST_CASE("tunnel: arm refuses a null context", "[outbound_tunnel]") {
    auto tun = make_plain("192.0.2.7");
    REQUIRE(tun);
    CHECK_FALSE(tun->arm(nullptr));
    CHECK_FALSE(tun->open());
    // It can still be armed on a real context afterwards.
    const CtxPtr ctx = client_ctx();
    CHECK(tun->arm(ctx.get()));
}

TEST_CASE("tunnel: arm works once; a second call is refused and changes nothing",
          "[outbound_tunnel]") {
    const SigpipeGuard guard;
    const CtxPtr ctx = client_ctx();
    const CtxPtr other = client_ctx();
    auto tun = make_plain("192.0.2.7", 8443);
    REQUIRE(tun);
    REQUIRE(tun->arm(ctx.get()));
    CHECK_FALSE(tun->arm(ctx.get()));                         // the same context again
    CHECK_FALSE(tun->arm(other.get()));                       // another context
    CHECK(SSL_CTX_get_info_callback(other.get()) == nullptr); // that one was left alone
    CHECK_FALSE(tun->arm(nullptr));

    // The first arming still works end to end, with one CONNECT.
    SocketPair sp;
    ScriptedProxy proxy(sp.take_proxy(), sp.client(), tls_proxy());
    const SslPtr ssl(SSL_new(ctx.get()));
    REQUIRE(ssl);
    REQUIRE(SSL_set_fd(ssl.get(), sp.client()) == 1);
    REQUIRE(ssl_connect(ssl.get(), sp.client()));
    CHECK(ssl_write_all(ssl.get(), sp.client(), kPing));
    CHECK(ssl_read_exact(ssl.get(), sp.client(), kPong.size()) == std::string(kPong));
    CHECK(tun->open());
    CHECK(tun->status() == 200);
    const auto& seen = proxy.finish();
    CHECK(seen.head == "CONNECT 192.0.2.7:8443 HTTP/1.1\r\nHost: 192.0.2.7:8443\r\n\r\n");
}

TEST_CASE("tunnel: a second tunnel cannot arm a context another tunnel armed",
          "[outbound_tunnel]") {
    const SigpipeGuard guard;
    const CtxPtr ctx = client_ctx();
    auto first = make_plain("192.0.2.7", 8443);
    auto second = make_plain("192.0.2.8", 9443);
    REQUIRE(first);
    REQUIRE(second);
    REQUIRE(first->arm(ctx.get()));
    CHECK_FALSE(second->arm(ctx.get()));
    CHECK(second->fault() == ob::TunnelFault::AlreadyHooked);
    CHECK_FALSE(second->open());

    SocketPair sp;
    ScriptedProxy proxy(sp.take_proxy(), sp.client(), tls_proxy());
    const SslPtr ssl(SSL_new(ctx.get()));
    REQUIRE(ssl);
    REQUIRE(SSL_set_fd(ssl.get(), sp.client()) == 1);
    REQUIRE(ssl_connect(ssl.get(), sp.client()));
    CHECK(first->open());
    CHECK(second->fault() == ob::TunnelFault::AlreadyHooked);
    const auto& seen = proxy.finish();
    CHECK(seen.head == "CONNECT 192.0.2.7:8443 HTTP/1.1\r\nHost: 192.0.2.7:8443\r\n\r\n");
}

TEST_CASE("tunnel: a session with memory BIOs has no socket", "[outbound_tunnel]") {
    const CtxPtr ctx = client_ctx();
    auto tun = make_plain("192.0.2.7");
    REQUIRE(tun);
    REQUIRE(tun->arm(ctx.get()));
    const SslPtr ssl(SSL_new(ctx.get()));
    REQUIRE(ssl);
    BioPtr in(BIO_new(BIO_s_mem())); // owned here until SSL_set_bio takes it
    BioPtr out(BIO_new(BIO_s_mem()));
    REQUIRE(in);
    REQUIRE(out);
    SSL_set_bio(ssl.get(), in.release(), out.release()); // the SSL owns both from here
    SSL_set_connect_state(ssl.get());
    ERR_clear_error();
    (void)SSL_do_handshake(ssl.get());
    ERR_clear_error();
    CHECK(tun->fault() == ob::TunnelFault::NoSocket);
    CHECK_FALSE(tun->open());
    CHECK(tun->status() == 0);
}

// ═════════════════════════════════════════════════════════════════════════════
// A second session on the same context
// ═════════════════════════════════════════════════════════════════════════════

TEST_CASE("tunnel: a second session on the context is refused and sends nothing",
          "[outbound_tunnel]") {
    const bool free_first = GENERATE(false, true);
    const bool nonblocking = GENERATE(false, true);
    INFO("first session freed before the second: " << free_first << ", nonblocking "
                                                   << nonblocking);
    const SigpipeGuard guard;
    const CtxPtr ctx = client_ctx();
    auto tun = make_plain("192.0.2.7", 8443);
    REQUIRE(tun);
    REQUIRE(tun->arm(ctx.get()));

    // The first session opens, carries a message each way and stays up.
    SocketPair sp1;
    Script first = tls_proxy();
    first.tls.echo = true; // every later message comes back
    ScriptedProxy proxy1(sp1.take_proxy(), sp1.client(), first);
    SslPtr ssl1(SSL_new(ctx.get()));
    REQUIRE(ssl1);
    REQUIRE(SSL_set_fd(ssl1.get(), sp1.client()) == 1);
    REQUIRE(ssl_connect(ssl1.get(), sp1.client()));
    REQUIRE(tun->open());
    REQUIRE(ssl_write_all(ssl1.get(), sp1.client(), kPing));
    REQUIRE(ssl_read_exact(ssl1.get(), sp1.client(), kPong.size()) == std::string(kPong));
    CHECK(tun->open());
    CHECK(tun->status() == 200);
    if (free_first)
        ssl1.reset(); // its address may be reused by the next SSL

    SocketPair sp2;
    ScriptedProxy proxy2(sp2.take_proxy(), sp2.client(), answer_then(""));
    const SslPtr ssl2(SSL_new(ctx.get()));
    REQUIRE(ssl2);
    REQUIRE(SSL_set_fd(ssl2.get(), sp2.client()) == 1);
    if (nonblocking)
        make_nonblocking(sp2.client());
    CHECK_FALSE(ssl_connect(ssl2.get(), sp2.client()));
    CHECK(tun->fault() == ob::TunnelFault::SecondSession);
    CHECK_FALSE(tun->open());
    CHECK(tun->status() == 200); // the first answer is kept
    CHECK(is_open_fd(sp2.client()));
    CHECK(is_shut_down(sp2.client()));
    proxy2.join();                     // the proxy sees the socket shut down by itself
    CHECK(proxy2.seen().head.empty()); // not even a CONNECT
    CHECK_FALSE(proxy2.seen().head_complete);
    CHECK_FALSE(proxy2.seen().not_connect);
    CHECK(proxy2.seen().after == 0);

    // The first socket was not touched: while its session lives it carries a round trip.
    if (!free_first) {
        CHECK(ssl_write_all(ssl1.get(), sp1.client(), kPing));
        CHECK(ssl_read_exact(ssl1.get(), sp1.client(), kPing.size()) == std::string(kPing));
    }
    const auto& seen1 = proxy1.finish();
    CHECK(seen1.hellos == 1);
    CHECK(seen1.app_in ==
          (free_first ? std::string(kPing) : std::string(kPing) + std::string(kPing)));
}

TEST_CASE("tunnel: a second session is refused whatever address the first one had",
          "[outbound_tunnel]") {
    // Sessions are told apart by what is stored on the SSL, not by its address: free and
    // allocate again many times, so that an address is reused at least some of the time.
    const SigpipeGuard guard;
    for (int round = 0; round < 24; ++round) {
        INFO("round " << round);
        const CtxPtr ctx = client_ctx();
        auto tun = make_plain("192.0.2.7", 8443);
        REQUIRE(tun);
        REQUIRE(tun->arm(ctx.get()));
        {
            SocketPair sp;
            ScriptedProxy proxy(sp.take_proxy(), sp.client(), tls_proxy());
            const SslPtr ssl(SSL_new(ctx.get()));
            REQUIRE(ssl);
            REQUIRE(SSL_set_fd(ssl.get(), sp.client()) == 1);
            REQUIRE(ssl_connect(ssl.get(), sp.client()));
            (void)proxy.finish();
        } // the first SSL is freed here, then the next one is allocated
        SocketPair sp2;
        ScriptedProxy proxy2(sp2.take_proxy(), sp2.client(), answer_then(""));
        const SslPtr ssl2(SSL_new(ctx.get()));
        REQUIRE(ssl2);
        REQUIRE(SSL_set_fd(ssl2.get(), sp2.client()) == 1);
        CHECK_FALSE(ssl_connect(ssl2.get(), sp2.client()));
        CHECK(tun->fault() == ob::TunnelFault::SecondSession);
        CHECK_FALSE(tun->open());
        proxy2.join();
        CHECK(proxy2.seen().head.empty());
    }
}

TEST_CASE("tunnel: a second session after an earlier fault also reads SecondSession",
          "[outbound_tunnel]") {
    const SigpipeGuard guard;
    const CtxPtr ctx = client_ctx();
    auto tun = make_plain("192.0.2.7", 8443);
    REQUIRE(tun);
    REQUIRE(tun->arm(ctx.get()));

    SocketPair sp1;
    ScriptedProxy proxy1(sp1.take_proxy(), sp1.client(), answer_then(ok_head(403)));
    const SslPtr ssl1(SSL_new(ctx.get()));
    REQUIRE(ssl1);
    REQUIRE(SSL_set_fd(ssl1.get(), sp1.client()) == 1);
    CHECK_FALSE(ssl_connect(ssl1.get(), sp1.client()));
    CHECK(tun->fault() == ob::TunnelFault::Refused);
    CHECK(tun->status() == 403);
    proxy1.join();

    SocketPair sp2;
    ScriptedProxy proxy2(sp2.take_proxy(), sp2.client(), answer_then(""));
    const SslPtr ssl2(SSL_new(ctx.get()));
    REQUIRE(ssl2);
    REQUIRE(SSL_set_fd(ssl2.get(), sp2.client()) == 1);
    CHECK_FALSE(ssl_connect(ssl2.get(), sp2.client()));
    CHECK(tun->fault() == ob::TunnelFault::SecondSession);
    CHECK_FALSE(tun->open());
    CHECK(tun->status() == 403); // the first answer is kept
    CHECK(is_open_fd(sp2.client()));
    CHECK(is_shut_down(sp2.client()));
    proxy2.join();
    CHECK(proxy2.seen().head.empty());
}

TEST_CASE("tunnel: a second session after a 407 reads SecondSession, the credential goes out once",
          "[outbound_tunnel]") {
    const std::string marker = "Basic Q1JFRF9NQVJLRVJfNDI=";
    const SigpipeGuard guard;
    const CtxPtr ctx = client_ctx();
    auto tun = make_plain("192.0.2.7", 8443, marker);
    REQUIRE(tun);
    REQUIRE(tun->arm(ctx.get()));

    SocketPair sp1;
    ScriptedProxy proxy1(sp1.take_proxy(), sp1.client(),
                         answer_then(ok_head(407, "Proxy Authentication Required")));
    const SslPtr ssl1(SSL_new(ctx.get()));
    REQUIRE(ssl1);
    REQUIRE(SSL_set_fd(ssl1.get(), sp1.client()) == 1);
    CHECK_FALSE(ssl_connect(ssl1.get(), sp1.client()));
    CHECK(tun->fault() == ob::TunnelFault::SignIn);
    CHECK(tun->status() == 407);
    proxy1.join();

    SocketPair sp2;
    ScriptedProxy proxy2(sp2.take_proxy(), sp2.client(), answer_then(""));
    const SslPtr ssl2(SSL_new(ctx.get()));
    REQUIRE(ssl2);
    REQUIRE(SSL_set_fd(ssl2.get(), sp2.client()) == 1);
    CHECK_FALSE(ssl_connect(ssl2.get(), sp2.client()));
    CHECK(tun->fault() == ob::TunnelFault::SecondSession);
    CHECK_FALSE(tun->open());
    CHECK(tun->status() == 407); // the cause of the first fault is kept
    CHECK(is_open_fd(sp2.client()));
    CHECK(is_shut_down(sp2.client()));
    proxy2.join();
    CHECK(proxy2.seen().head.empty()); // the second socket never saw the credential

    // The credential was written once, in the first CONNECT.
    const std::string& head = proxy1.seen().head;
    const auto first_at = head.find(marker);
    REQUIRE(first_at != std::string::npos);
    CHECK(head.find(marker, first_at + 1) == std::string::npos);
}

TEST_CASE("tunnel: a session that never starts a handshake leaves the tunnel as it was",
          "[outbound_tunnel]") {
    const CtxPtr ctx = client_ctx();
    auto tun = make_plain("192.0.2.7");
    REQUIRE(tun);
    REQUIRE(tun->arm(ctx.get()));
    {
        const SslPtr ssl(SSL_new(ctx.get()));
        REQUIRE(ssl);
    }
    CHECK(tun->fault() == ob::TunnelFault::NotStarted);
    CHECK_FALSE(tun->open());
    CHECK(tun->status() == 0);
}
