#pragma once

/// @file outbound_test_support.hpp
/// Shared helpers for the PR 0.2 outbound transport tests (test_outbound_transport.cpp,
/// test_outbound_transport_partb.cpp). Linux only, like the server (ADR-0035).
///
/// What is here:
///  - request, deadline, config and lookup builders for `HttplibOutboundTransport`;
///  - `timed_send`: one call with its wall-clock figures, for the D + 500 ms bound (EC2);
///  - ground truth that is not the client's own view: the fake vendor's records (tests/unit/
///    server/fake_vendor/), plus three small raw-socket helpers the fixture does not offer
///    (`BlackHoleAt`, `PendingCounter`, `Ipv6OneShot`), which bind a chosen loopback address so
///    two vetted addresses of one name can share a port (T1e);
///  - process facts: thread and descriptor counts (G5), `/proc/self/statm` sampling (B5);
///  - Catch2 printers for the outcome enums, so a failed CHECK names the reason.
///
/// SIGPIPE is ignored process-wide as soon as a test TU including this header is loaded
/// (`kSigpipeIgnored`): the transport's precondition (A-NS8), as healthcheck_probe.cpp does.
///
/// Part B repetition counts: the spike's N (20 for timing rows, 5 for single-shot rows) unless
/// YUZU_TEST_OUTBOUND_PARTB_N is set to a positive integer, which replaces every N (a quick
/// N = 1 pass first, then the full one).

#include "../../../server/core/src/outbound_client_identity.hpp"
#include "../../../server/core/src/outbound_transport.hpp"
#include "fake_vendor/fake_vendor.hpp"
#include "gateway_peer_test_pki.hpp"
#include "../test_getenv.hpp"
#include "../test_helpers.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/catch_tostring.hpp>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <format>
#include <fstream>
#include <initializer_list>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace yuzu::test::outbound {

namespace ob = yuzu::server::outbound;
namespace fv = yuzu::test::fake_vendor;
namespace net = yuzu::server::net;
using Clock = std::chrono::steady_clock;
using Ms = std::chrono::milliseconds;

// ── Process set-up ───────────────────────────────────────────────────────────

inline bool ignore_sigpipe() {
    std::signal(SIGPIPE, SIG_IGN);
    return true;
}
/// Evaluated at static initialisation of the test binary (A-NS8 precondition).
inline const bool kSigpipeIgnored = ignore_sigpipe();

// ── Bounds ───────────────────────────────────────────────────────────────────

/// EC2: the design is that a call returns by D + 500 ms; the tests assert that bound plus
/// `kSchedSlack` on the paths they time.
inline constexpr Ms kReturnBound{500};
/// Scheduling slack on top of a bound, for a loaded CI host. Bounds are asserted, never exact
/// times; a run that needs more than this is a finding, not noise.
inline constexpr Ms kSchedSlack{250};
/// B5: C + 8 MiB with C = OutboundBodyCap::StatusOnly (1 MiB). The 8 MiB is one thread stack: the
/// transport's watchdog thread.
inline constexpr long kB5LimitKb = 1024 + 8 * 1024;
/// Address space of one new thread's stack plus its guard page, in kB (8196 with glibc's default
/// 8 MiB stack). The spike measured the client in its own process; here the fake vendor's
/// connection thread for the judged request lives in the same process, so its stack is in the
/// VmSize growth too (two new 8392704-byte stack mappings per judged request, observed with
/// strace). `check_b5` in the Part B file allows exactly that one stack on top of `kB5LimitKb`.
[[nodiscard]] inline long thread_stack_vsz_kb() {
    // pthread_getattr_default_np initialises the attribute; the guard destroys it on every path.
    struct Attr {
        pthread_attr_t a;
        bool live = false;
        ~Attr() {
            if (live)
                (void)::pthread_attr_destroy(&a);
        }
    } attr;
    std::size_t stack = 0;
    std::size_t guard = 0;
    if (::pthread_getattr_default_np(&attr.a) != 0)
        return 8196;
    attr.live = true;
    const bool ok = ::pthread_attr_getstacksize(&attr.a, &stack) == 0 &&
                    ::pthread_attr_getguardsize(&attr.a, &guard) == 0;
    return ok ? static_cast<long>((stack + guard) / 1024) : 8196;
}
/// How long a test waits for the fixture to settle (connections finished, threads gone).
inline constexpr Ms kSettle{5000};
/// G4 quiet period after a return: nothing may reach a server afterwards.
inline constexpr Ms kQuiet{400};

/// Part B N: the spike's value, or YUZU_TEST_OUTBOUND_PARTB_N when set to a positive integer.
[[nodiscard]] inline int partb_n(int spike_n) {
    if (const char* v = yuzu::test::get_env("YUZU_TEST_OUTBOUND_PARTB_N"); v && *v) {
        const int n = std::atoi(v);
        if (n > 0)
            return n;
    }
    return spike_n;
}
inline constexpr int kNTiming = 20;
inline constexpr int kNSingle = 5;

// ── Builders ─────────────────────────────────────────────────────────────────

[[nodiscard]] inline ob::Deadline deadline_in(Ms d) {
    return ob::Deadline{Clock::now() + d};
}

/// The baseline config: connect timeout 1 s (whole seconds), read/write 5 s, D_drain 250 ms, the
/// fixture CA as the trust anchor.
[[nodiscard]] inline ob::TransportConfig test_config() {
    ob::TransportConfig c;
    c.connect_timeout = std::chrono::seconds(1);
    c.read_timeout = std::chrono::seconds(5);
    c.write_timeout = std::chrono::seconds(5);
    c.d_drain = Ms(250);
    c.tcp_nodelay = true;
    c.ca_cert_path = fv::shared_test_pki().ca_path;
    return c;
}

[[nodiscard]] inline ob::PreparedRequest request(std::string url, std::string method = "GET",
                                                 std::string body = {},
                                                 std::string content_type = {}) {
    return ob::PreparedRequest{.url = std::move(url),
                               .method = std::move(method),
                               .headers = {},
                               .body = std::move(body),
                               .content_type = std::move(content_type),
                               .policy = yuzu::server::DestinationPolicy::legacy_delivery()};
}

[[nodiscard]] inline ob::PreparedRequest post(std::string url, std::string body,
                                              std::string content_type = "application/json") {
    return request(std::move(url), "POST", std::move(body), std::move(content_type));
}

// ── Lookups (S11: the transport resolves through the destination guard only) ──

[[nodiscard]] inline net::LookupFn fixed_lookup(std::vector<std::string> addrs) {
    return [addrs = std::move(addrs)](const std::string&) {
        return net::ResolveResult{net::ResolveStatus::kOk, addrs};
    };
}

[[nodiscard]] inline net::LookupFn not_found_lookup() {
    return [](const std::string&) {
        return net::ResolveResult{net::ResolveStatus::kNotFound, {}};
    };
}

/// A lookup that answers `addrs` after `delay`, or (with `delay` < 0) only when released. Shared
/// state, so a resolver worker that outlives the call stays memory-safe; the destructor releases.
class GatedLookup {
public:
    GatedLookup(std::vector<std::string> addrs, Ms delay) : s_(std::make_shared<State>()) {
        s_->addrs = std::move(addrs);
        s_->delay = delay;
    }
    ~GatedLookup() { release(); }
    GatedLookup(const GatedLookup&) = delete;
    GatedLookup& operator=(const GatedLookup&) = delete;

    [[nodiscard]] net::LookupFn fn() const {
        return [s = s_](const std::string&) {
            s->calls.fetch_add(1);
            std::unique_lock lk(s->mu);
            if (s->delay.count() < 0)
                s->cv.wait(lk, [&] { return s->released; });
            else
                s->cv.wait_for(lk, s->delay, [&] { return s->released; });
            s->answered_at = Clock::now();
            return net::ResolveResult{net::ResolveStatus::kOk, s->addrs};
        };
    }
    void release() {
        {
            std::lock_guard lk(s_->mu);
            s_->released = true;
        }
        s_->cv.notify_all();
    }
    [[nodiscard]] int calls() const { return s_->calls.load(); }

private:
    struct State {
        std::mutex mu;
        std::condition_variable cv;
        bool released = false;
        Ms delay{0};
        std::vector<std::string> addrs;
        std::atomic<int> calls{0};
        Clock::time_point answered_at{};
    };
    std::shared_ptr<State> s_;
};

// ── One timed call ───────────────────────────────────────────────────────────

struct Timed {
    ob::SendResult r;
    Clock::time_point started_at{};
    Clock::time_point returned_at{};
    [[nodiscard]] Ms elapsed() const {
        return std::chrono::duration_cast<Ms>(returned_at - started_at);
    }
};

[[nodiscard]] inline Timed timed_send(ob::OutboundTransport& t, const ob::PreparedRequest& req,
                                      ob::Deadline d) {
    Timed out;
    out.started_at = Clock::now();
    out.r = t.send(req, d);
    out.returned_at = Clock::now();
    return out;
}

/// EC2 with slack: returned by D + 500 ms (+ kSchedSlack).
[[nodiscard]] inline bool within_hard_end(const Timed& t, ob::Deadline d) {
    return t.returned_at <= d.at + kReturnBound + kSchedSlack;
}

[[nodiscard]] inline long ms_after_deadline(const Timed& t, ob::Deadline d) {
    return static_cast<long>(std::chrono::duration_cast<Ms>(t.returned_at - d.at).count());
}

[[nodiscard]] inline bool one_of(ob::OutcomeReason r,
                                 std::initializer_list<ob::OutcomeReason> set) {
    for (const auto x : set)
        if (x == r)
            return true;
    return false;
}

#define YUZU_CHECK_SEND(res, want_outcome, want_reason)                                            \
    do {                                                                                           \
        CHECK((res).core.outcome == (want_outcome));                                               \
        CHECK((res).core.reason == (want_reason));                                                 \
    } while (false)

// ── Ground truth helpers ─────────────────────────────────────────────────────

/// One line per connection, for INFO().
[[nodiscard]] inline std::string describe(const std::vector<fv::ConnectionRecord>& cs) {
    std::ostringstream o;
    for (const auto& c : cs) {
        o << "#" << c.index << " app_rx=" << c.app_bytes_received
          << " body_rx=" << c.body_bytes_received << " head=" << c.head_complete
          << " body_complete=" << c.body_complete << " kernel_rx="
          << (c.kernel_bytes_received ? std::to_string(*c.kernel_bytes_received) : "unset")
          << " kernel_rx_at_action="
          << (c.kernel_bytes_received_at_action ? std::to_string(*c.kernel_bytes_received_at_action)
                                                : "unset")
          << " tcp_state=" << c.kernel_tcp_state << " app_tx=" << c.app_bytes_sent
          << " status_sent=" << c.status_sent << " tls_done=" << c.tls_handshake_done
          << " client_alert=" << c.client_alert << " end=" << c.end_reason
          << " peer_reset=" << c.peer_reset << " peer_closed=" << c.peer_closed << "\n";
    }
    return o.str();
}

/// The kernel's view must be at least what the application read (plain listeners only: on TLS
/// the kernel counts record bytes). A missing sample is a fixture failure, not a pass.
inline void check_kernel_view_plain(const fv::ConnectionRecord& c) {
    REQUIRE(c.kernel_bytes_received.has_value());
    CHECK(*c.kernel_bytes_received >= c.app_bytes_received);
}

/// No-go 8 / T5b: nothing reached the server after the call returned. `at_return` is
/// `Listener::snapshot_now()` taken right after `send()` returned (never inside a wait_until
/// predicate: same lock); `final_records` is `Listener::records()` after the connections
/// finished. The kernel's tcpi_bytes_received of every connection must not have grown. An empty
/// `at_return` fails: there would be no connection to compare.
///
/// The raw counts are compared, not the fixture's payload figures. The fixture subtracts the
/// client's FIN (one byte of sequence space) by the socket state, and in state CLOSE it cannot
/// tell an RST from a FIN followed by an RST until the server thread has read the end of the
/// stream, so a snapshot in that state could read one byte above the end figure. The raw count is
/// exact. The one growth allowed is that single FIN byte: it needs a snapshot taken in a state
/// before the FIN (ESTABLISHED, FIN_WAIT1, FIN_WAIT2) and a final record that shows the client's
/// FIN arrived. Any other growth, a payload byte included, fails.
inline void check_no_payload_after_return(const std::vector<fv::ConnectionSnapshot>& at_return,
                                          const std::vector<fv::ConnectionRecord>& final_records) {
    // An empty snapshot would make the loop below pass without comparing anything.
    REQUIRE_FALSE(at_return.empty());
    for (const auto& s : at_return) {
        INFO("connection #" << s.index << " live at return: " << s.live);
        REQUIRE(s.index >= 1);
        REQUIRE(s.index <= final_records.size());
        const auto& f = final_records[s.index - 1];
        REQUIRE(s.kernel_bytes_received_raw.has_value());
        REQUIRE(f.kernel_bytes_received_raw.has_value());
        const auto raw_s = *s.kernel_bytes_received_raw;
        const auto raw_f = *f.kernel_bytes_received_raw;
        INFO("snapshot raw " << raw_s << " state " << s.kernel_tcp_state << ", final raw " << raw_f
                             << " state " << f.kernel_tcp_state << " peer_closed " << f.peer_closed
                             << " fin_counted " << f.kernel_fin_counted);
        REQUIRE(raw_f >= raw_s);
        if (raw_f == raw_s)
            continue;
        const bool before_fin = s.kernel_tcp_state == TCP_ESTABLISHED ||
                                s.kernel_tcp_state == TCP_FIN_WAIT1 ||
                                s.kernel_tcp_state == TCP_FIN_WAIT2;
        const bool fin_seen = f.peer_closed || f.kernel_fin_counted;
        CHECK(raw_f - raw_s == 1);
        CHECK(before_fin);
        CHECK(fin_seen);
    }
}

/// Waits for `n` connections to finish, then for the G4 quiet period, and returns the records.
[[nodiscard]] inline std::vector<fv::ConnectionRecord> settled(const fv::Listener& l,
                                                               std::size_t n) {
    if (n > 0)
        (void)l.wait_for_finished(n, kSettle);
    std::this_thread::sleep_for(kQuiet);
    return l.connections();
}

// ── Client certificates (made at run time, never committed) ──────────────────

namespace gwpeer = yuzu::test::gwpeer;

/// SHA-256 of the DER of the first certificate in `pem`, lowercase hex, by OpenSSL's own calls and
/// not by the module under test.
[[nodiscard]] inline std::string cert_sha256(const std::string& pem) {
    const auto x = gwpeer::detail::load_x509(pem);
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    REQUIRE(X509_digest(x.get(), EVP_sha256(), md, &n) == 1);
    std::string out;
    for (unsigned int i = 0; i < n; ++i)
        out += std::format("{:02x}", md[i]);
    return out;
}

/// `cert_pem` with its signature made again, by `issuer_key_pem`, over SHA-1. The key and the names
/// are the same; a security level of 1 or more refuses the result as a chain member.
[[nodiscard]] inline std::string resign_with_sha1(const std::string& cert_pem,
                                                  const std::string& issuer_key_pem) {
    const auto x = gwpeer::detail::load_x509(cert_pem);
    const auto k = gwpeer::detail::load_private_key(issuer_key_pem);
    REQUIRE(X509_sign(x.get(), k.get(), EVP_sha1()) > 0);
    const gwpeer::detail::BioU out{BIO_new(BIO_s_mem())};
    REQUIRE(out);
    REQUIRE(PEM_write_bio_X509(out.get(), x.get()) == 1);
    char* data = nullptr;
    const long len = BIO_get_mem_data(out.get(), &data);
    REQUIRE(len > 0);
    return std::string(data, static_cast<std::size_t>(len));
}

/// A client chain: a root, an intermediate under it and a leaf the intermediate issued, for client
/// use only. `chain` is the canonical text a connection stores: the leaf, then the intermediate.
struct ClientPki {
    gwpeer::TestCa root, inter;
    gwpeer::TestLeaf leaf;
    std::string chain;
    std::string leaf_sha256, inter_sha256;
};

[[nodiscard]] inline ClientPki make_client_pki() {
    ClientPki p;
    p.root = gwpeer::make_ca("Yuzu Client Test Root");
    p.inter = gwpeer::make_intermediate(p.root, "Yuzu Client Test Intermediate");
    p.leaf = gwpeer::make_agent_leaf(p.inter, "yuzu-test-client");
    const auto chain = ob::canonical_client_chain(p.leaf.cert_pem + p.inter.cert_pem);
    REQUIRE(chain.has_value());
    p.chain = *chain;
    p.leaf_sha256 = cert_sha256(p.leaf.cert_pem);
    p.inter_sha256 = cert_sha256(p.inter.cert_pem);
    return p;
}

/// The settings of a connection that presents `pki.chain` with the key file named `key`.
[[nodiscard]] inline ob::TlsSettings client_settings(const ClientPki& pki, std::string key) {
    ob::TlsSettings s;
    s.client_cert_pem = pki.chain;
    s.client_key = std::move(key);
    return s;
}

/// A private folder of key files (owner only, as the loader demands) and the identity source over
/// it. Removed with the object.
class ClientKeyFolder {
public:
    ClientKeyFolder() : dir_("yuzu_test_client_keys_"), source_(made(dir_.path)) {}

    /// Writes `<name>.key`, mode 0600, which must not exist.
    void put(const std::string& name, const std::string& key_pem) const {
        const auto path = dir_.path / (name + ".key");
        fv::OwnedFd fd(::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
        REQUIRE(fd.valid());
        for (std::size_t off = 0; off < key_pem.size();) {
            const auto n = ::write(fd.get(), key_pem.data() + off, key_pem.size() - off);
            REQUIRE(n > 0);
            off += static_cast<std::size_t>(n);
        }
    }

    /// The identity of `settings`; a fault fails the test.
    [[nodiscard]] ob::ClientIdentityPtr load(const ob::TlsSettings& settings) const {
        auto r = source_.load(settings);
        if (!r.has_value())
            FAIL("the test identity could not be loaded: " + std::string(ob::name(r.error())));
        return *r;
    }

    [[nodiscard]] const std::filesystem::path& path() const { return dir_.path; }

private:
    static const std::filesystem::path& made(const std::filesystem::path& p) {
        std::filesystem::create_directories(p);
        std::filesystem::permissions(p, std::filesystem::perms::owner_all,
                                     std::filesystem::perm_options::replace);
        return p;
    }

    yuzu::test::TempDir dir_;
    ob::FileClientIdentitySource source_;
};

// ── Raw-socket helpers the fixture does not offer ────────────────────────────

namespace detail {
/// A listening IPv4 socket on `ip:port`; an invalid OwnedFd on any failure (the socket is closed
/// by its owner on those paths).
inline fv::OwnedFd bind_listen(const char* ip, int port, int backlog, int* bound_port = nullptr) {
    fv::OwnedFd fd{::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0)};
    if (!fd.valid())
        return {};
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(static_cast<std::uint16_t>(port));
    if (::inet_pton(AF_INET, ip, &a.sin_addr) != 1 ||
        ::bind(fd.get(), reinterpret_cast<sockaddr*>(&a), sizeof a) != 0 ||
        ::listen(fd.get(), backlog) != 0)
        return {};
    if (bound_port) {
        socklen_t len = sizeof a;
        ::getsockname(fd.get(), reinterpret_cast<sockaddr*>(&a), &len);
        *bound_port = ntohs(a.sin_port);
    }
    return fd;
}
} // namespace detail

/// A black hole at `ip:port` (Stage 2 T1b / T1e ii): listen(fd, 0) plus one filler connection that
/// is never accepted, so Linux drops every further SYN (accept queue full). Binds a chosen
/// loopback address, so it can share a port with a fixture Listener on 127.0.0.1.
class BlackHoleAt {
public:
    BlackHoleAt(const char* ip, int port) {
        lfd_ = detail::bind_listen(ip, port, 0);
        if (!lfd_.valid())
            return;
        filler_.reset(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_port = htons(static_cast<std::uint16_t>(port));
        ::inet_pton(AF_INET, ip, &a.sin_addr);
        ok_ = filler_.valid() &&
              ::connect(filler_.get(), reinterpret_cast<sockaddr*>(&a), sizeof a) == 0;
        // Let the filler's handshake complete so the queue is full before the test connects.
        std::this_thread::sleep_for(Ms(20));
    }
    BlackHoleAt(const BlackHoleAt&) = delete;
    BlackHoleAt& operator=(const BlackHoleAt&) = delete;
    [[nodiscard]] bool ok() const { return ok_; }

private:
    fv::OwnedFd lfd_;
    fv::OwnedFd filler_;
    bool ok_ = false;
};

/// A listening socket at `ip:port` that never answers. `drain()` accepts every completed
/// connection without blocking and reads what each carried, so a test can prove that a second
/// address got 0 connections and 0 bytes (T1e iii, S12, SSLLoadingCerts).
class PendingCounter {
public:
    PendingCounter(const char* ip, int port) {
        fd_ = detail::bind_listen(ip, port, 16);
        // SOCK_NONBLOCK on accept4 applies to the accepted socket, not to the listener: without
        // this the second accept4 in drain() would block for ever on an empty queue.
        if (fd_.valid() &&
            ::fcntl(fd_.get(), F_SETFL, ::fcntl(fd_.get(), F_GETFL, 0) | O_NONBLOCK) != 0)
            fd_.reset();
    }
    PendingCounter(const PendingCounter&) = delete;
    PendingCounter& operator=(const PendingCounter&) = delete;
    [[nodiscard]] bool ok() const { return fd_.valid(); }

    struct Seen {
        int connections = 0;
        std::uint64_t bytes = 0;
    };
    [[nodiscard]] Seen drain() {
        for (;;) {
            const fv::OwnedFd c{
                ::accept4(fd_.get(), nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC)};
            if (!c.valid())
                break;
            ++seen_.connections;
            char buf[4096];
            for (;;) {
                const ssize_t n = ::recv(c.get(), buf, sizeof buf, MSG_DONTWAIT);
                if (n <= 0)
                    break;
                seen_.bytes += static_cast<std::uint64_t>(n);
            }
        }
        return seen_;
    }

private:
    fv::OwnedFd fd_;
    Seen seen_{};
};

/// A one-shot plain HTTP server on [::1]: accepts one connection, reads the head, answers
/// `200` with body "ok" and closes. `ok()` is false when the host has no IPv6 loopback.
class Ipv6OneShot {
public:
    Ipv6OneShot() {
        fd_.reset(::socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0));
        if (!fd_.valid())
            return;
        sockaddr_in6 a{};
        a.sin6_family = AF_INET6;
        a.sin6_addr = in6addr_loopback;
        socklen_t len = sizeof a;
        if (::bind(fd_.get(), reinterpret_cast<sockaddr*>(&a), sizeof a) != 0 ||
            ::listen(fd_.get(), 4) != 0 ||
            ::getsockname(fd_.get(), reinterpret_cast<sockaddr*>(&a), &len) != 0) {
            fd_.reset();
            return;
        }
        port_ = ntohs(a.sin6_port);
        // fd_ is an owner member, so if this constructor throws the already-built members (fd_)
        // are destroyed and the descriptor closes; the destructor below joins the thread first.
        th_ = std::thread([this] { serve(); });
    }
    ~Ipv6OneShot() {
        stop_ = true;
        if (th_.joinable())
            th_.join();
    }
    Ipv6OneShot(const Ipv6OneShot&) = delete;
    Ipv6OneShot& operator=(const Ipv6OneShot&) = delete;
    [[nodiscard]] bool ok() const { return fd_.valid() && port_ > 0; }
    [[nodiscard]] int port() const { return port_; }
    [[nodiscard]] int accepted() const { return accepted_.load(); }
    [[nodiscard]] std::string head() const {
        std::lock_guard lk(mu_);
        return head_;
    }

private:
    void serve() {
        const auto end = Clock::now() + Ms(5000);
        while (!stop_ && Clock::now() < end) {
            pollfd p{fd_.get(), POLLIN, 0};
            if (::poll(&p, 1, 20) <= 0)
                continue;
            // Owned from the accept: every exit below (including a throw out of the appends)
            // closes it. A throw still ends the process (an exception out of the thread function
            // is std::terminate), but no descriptor is leaked on the way.
            const fv::OwnedFd c{::accept4(fd_.get(), nullptr, nullptr, SOCK_CLOEXEC)};
            if (!c.valid())
                continue;
            accepted_.fetch_add(1);
            std::string got;
            char buf[2048];
            while (got.find("\r\n\r\n") == std::string::npos && Clock::now() < end) {
                pollfd q{c.get(), POLLIN, 0};
                if (::poll(&q, 1, 20) <= 0)
                    continue;
                const ssize_t n = ::recv(c.get(), buf, sizeof buf, 0);
                if (n <= 0)
                    break;
                got.append(buf, static_cast<std::size_t>(n));
            }
            {
                std::lock_guard lk(mu_);
                head_ = got;
            }
            static constexpr std::string_view kResp =
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
            (void)::send(c.get(), kResp.data(), kResp.size(), MSG_NOSIGNAL);
            ::shutdown(c.get(), SHUT_WR);
            std::this_thread::sleep_for(Ms(50));
            return; // `c` closes here, after the 50 ms the client needs to read the answer
        }
    }
    fv::OwnedFd fd_; // declared before th_: destroyed after the thread has been joined
    int port_ = 0;
    std::thread th_;
    std::atomic<bool> stop_{false};
    std::atomic<int> accepted_{0};
    mutable std::mutex mu_;
    std::string head_;
};

// ── Process facts (G5, B5) ───────────────────────────────────────────────────

[[nodiscard]] inline std::size_t count_dir(const char* path) {
    std::size_t n = 0;
    std::error_code ec;
    for (auto it = std::filesystem::directory_iterator(path, ec);
         !ec && it != std::filesystem::directory_iterator(); it.increment(ec))
        ++n;
    return n;
}
[[nodiscard]] inline std::size_t thread_count() {
    return count_dir("/proc/self/task");
}
/// Counted the same way every time (the iterator's own descriptor is included each time).
[[nodiscard]] inline std::size_t fd_count() {
    return count_dir("/proc/self/fd");
}

/// Waits until both counts are back at (or below) the given baseline; false on timeout.
[[nodiscard]] inline bool back_to(std::size_t threads, std::size_t fds, Ms timeout = kSettle) {
    const auto end = Clock::now() + timeout;
    while (Clock::now() < end) {
        if (thread_count() <= threads && fd_count() <= fds)
            return true;
        std::this_thread::sleep_for(Ms(10));
    }
    return thread_count() <= threads && fd_count() <= fds;
}

/// `/proc/self/statm` fields 1 (VmSize) and 2 (RSS), in KiB.
inline void statm_kb(long& size_kb, long& rss_kb) {
    size_kb = rss_kb = 0;
    std::ifstream f("/proc/self/statm"); // closed by its destructor on every path
    long s = 0, r = 0;
    if (f >> s >> r) {
        const long pg = ::sysconf(_SC_PAGESIZE) / 1024;
        size_kb = s * pg;
        rss_kb = r * pg;
    }
}

/// The spike's MemSampler, with this rule: the sampler thread is
/// started first, then one uncounted warm-up run of the same arm, then `rebase()` before each
/// judged run. Peak growth is from that baseline.
class MemSampler {
public:
    MemSampler() {
        rebase();
        th_ = std::thread([this] {
            while (!stop_.load()) {
                long s = 0, r = 0;
                statm_kb(s, r);
                raise(peak_size_, s);
                raise(peak_rss_, r);
                std::this_thread::sleep_for(Ms(2));
            }
        });
    }
    ~MemSampler() {
        stop_ = true;
        if (th_.joinable())
            th_.join();
    }
    MemSampler(const MemSampler&) = delete;
    MemSampler& operator=(const MemSampler&) = delete;

    void rebase() {
        long s = 0, r = 0;
        statm_kb(s, r);
        base_size_ = s;
        base_rss_ = r;
        peak_size_ = s;
        peak_rss_ = r;
    }
    /// Takes one more sample on the caller's thread, then reports.
    [[nodiscard]] long rss_growth_kb() {
        sample_now();
        return peak_rss_.load() - base_rss_.load();
    }
    [[nodiscard]] long vsize_growth_kb() {
        sample_now();
        return peak_size_.load() - base_size_.load();
    }

private:
    static void raise(std::atomic<long>& peak, long v) {
        long cur = peak.load();
        while (v > cur && !peak.compare_exchange_weak(cur, v)) {}
    }
    void sample_now() {
        long s = 0, r = 0;
        statm_kb(s, r);
        raise(peak_size_, s);
        raise(peak_rss_, r);
    }
    std::atomic<bool> stop_{false};
    std::atomic<long> base_size_{0}, base_rss_{0}, peak_size_{0}, peak_rss_{0};
    std::thread th_;
};

// ── Metrics ──────────────────────────────────────────────────────────────────

/// The value of `yuzu_server_outbound_send_outcomes_total{outcome="<label>"}` in a scrape; -1 when
/// the series is absent.
[[nodiscard]] inline double outcome_series(const std::string& scrape, std::string_view label) {
    const std::string key = std::string(ob::kSendOutcomesMetric) + "{" + ob::kSendOutcomesLabel +
                            "=\"" + std::string(label) + "\"} ";
    std::istringstream in(scrape);
    for (std::string line; std::getline(in, line);)
        if (line.rfind(key, 0) == 0)
            return std::stod(line.substr(key.size()));
    return -1;
}

} // namespace yuzu::test::outbound

// ── Catch2 printers: a failed CHECK names the outcome and reason ──────────────

template <> struct Catch::StringMaker<yuzu::server::outbound::OutcomeReason> {
    static std::string convert(yuzu::server::outbound::OutcomeReason r) {
        return std::string(yuzu::server::outbound::reason_name(r));
    }
};

template <> struct Catch::StringMaker<yuzu::server::outbound::SendOutcome> {
    static std::string convert(yuzu::server::outbound::SendOutcome o) {
        const auto i = static_cast<std::size_t>(o);
        return i < yuzu::server::outbound::kSendOutcomeLabels.size()
                   ? std::string(yuzu::server::outbound::kSendOutcomeLabels[i])
                   : std::string("?");
    }
};

template <> struct Catch::StringMaker<yuzu::server::outbound::CleanReason> {
    static std::string convert(yuzu::server::outbound::CleanReason r) {
        return std::string(yuzu::server::outbound::clean_reason_name(r));
    }
};

template <> struct Catch::StringMaker<yuzu::server::outbound::ReleaseAnnotation> {
    static std::string convert(yuzu::server::outbound::ReleaseAnnotation a) {
        return std::string(yuzu::server::outbound::annotation_name(a));
    }
};

template <> struct Catch::StringMaker<yuzu::server::outbound::DrainEnd> {
    static std::string convert(yuzu::server::outbound::DrainEnd e) {
        return std::string(yuzu::server::outbound::drain_end_name(e));
    }
};
