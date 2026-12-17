/**
 * test_outbound_close_guard.cpp: the outbound transport's close guard
 * (server/core/src/outbound_close_guard.hpp, spike rule S13).
 *
 * Ported from the pre-merge spike's S13 guard test (rules J.8, J.2-A1,
 * review 3), plus the outbound transport PR's requirements: the mark_clean latch, the bounded wait,
 * the J.5 release order, RST_AFTER_CLEAN, the reserved descriptor and the structural "no access to
 * the outcome".
 *
 * Real loopback TCP sockets on ephemeral ports (no fixed port), plain HTTP only: the guard does not
 * depend on TLS. "The library" is played by the test, which closes its own fd the way httplib does,
 * except in the httplib cases at the end. Every case's mutant is listed in
 * tests/unit/server/mutants/outbound_close_guard_mutants.py, which builds this file against
 * patched COPIES of the header.
 */

#include "../../../server/core/src/outbound_close_guard.hpp"

#include <catch2/catch_test_macros.hpp>

#include <httplib.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>

#include <arpa/inet.h>
#include <poll.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/wait.h>

// The three J.8 cases at the end drive a loopback httplib::Client, which hits the glibc
// getaddrinfo_a crash under this repo's TSan build (#2504); they are compiled out there, as in the
// other loopback-httplib server tests (test_webhook_store.cpp and others). The guard's own cases
// use raw sockets and stay. This file is only partly guarded, so it does not carry the "Whole file
// compiled out under TSan" marker of tests/test_tsan_whole_file_guard.py.
#if defined(__has_feature)
#if __has_feature(thread_sanitizer)
#define YUZU_TSAN_BUILD 1
#endif
#endif
#if defined(__SANITIZE_THREAD__)
#define YUZU_TSAN_BUILD 1
#endif

using namespace yuzu::server::outbound;
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

namespace {

/// How long a check waits for the peer to see an RST or a FIN. It returns as soon as either
/// arrives (both are sent synchronously on loopback), so this only bounds a failing case.
constexpr auto kPeerWait = 2s;

/// How long the fake server in the httplib cases waits for the client to connect. It returns as
/// soon as the connection is queued, so this only bounds a case whose client never connects.
constexpr int kAcceptWaitMs = 5000;

/// A D_drain long enough that a loaded runner cannot run out of it before a CLEAN outcome the
/// case expects (the floor is only for cases that expect ABORT).
constexpr auto kLongDrain = kDrainCeiling;

/// A hard end far enough away that only D_drain bounds the wait.
Clock::time_point far_end() {
    return Clock::now() + 10s;
}

/// Every fact good: send() returned true, the response is complete, the body was handed (A-G6).
DrainParams ok_params(std::chrono::milliseconds d) {
    return DrainParams{.send_ok = true,
                       .response_complete = true,
                       .body_handed = true,
                       .d_drain = d,
                       .hard_end = far_end()};
}

long ms(std::chrono::microseconds us) {
    return static_cast<long>(us.count() / 1000);
}

void ignore_sigpipe() {
    static const bool once = [] {
        ::signal(SIGPIPE, SIG_IGN);
        return true;
    }();
    (void)once;
}

/// The socket calls take a `sockaddr*`. `sockaddr_in` is the IPv4 member of that family of layouts,
/// the caller passes `sizeof` the object it points at, and the pointer is only handed to the
/// syscall, never read through as another type: the POSIX idiom, so the cast is isolated here.
sockaddr* as_sockaddr(sockaddr_in& a) noexcept {
    return reinterpret_cast<sockaddr*>(&a);
}
const sockaddr* as_sockaddr(const sockaddr_in& a) noexcept {
    return reinterpret_cast<const sockaddr*>(&a);
}

/// Closes the descriptor it owns on scope exit, also when a REQUIRE unwinds; `reset()` closes it
/// early (idempotent). File-local: the agent-side `ScopedFd` is not reachable from the server
/// tree, and this file is built standalone by the mutation script (only the header and this file
/// are copied), so it cannot include tests/unit/test_helpers.hpp's `ScopeExit`.
struct OwnedFd {
    int fd = -1;
    explicit OwnedFd(int f) noexcept : fd(f) {}
    OwnedFd(const OwnedFd&) = delete;
    OwnedFd& operator=(const OwnedFd&) = delete;
    void reset() noexcept {
        if (fd >= 0)
            ::close(fd);
        fd = -1;
    }
    /// Gives the descriptor up (no close): hands ownership to the caller.
    [[nodiscard]] int release() noexcept { return std::exchange(fd, -1); }
    ~OwnedFd() { reset(); }
};

int bound_port(int fd) {
    sockaddr_in a{};
    socklen_t len = sizeof a;
    REQUIRE(::getsockname(fd, as_sockaddr(a), &len) == 0);
    return ntohs(a.sin_port);
}

sockaddr_in loopback(int port) {
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(static_cast<uint16_t>(port));
    ::inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    return a;
}

/// A bound, listening socket and its ephemeral port.
struct Listener {
    int fd = -1;
    int port = 0;
};

/// A listener on 127.0.0.1, ephemeral port. `rcvbuf` > 0 shrinks the accepted socket's buffer.
Listener make_listener(int rcvbuf) {
    OwnedFd l{::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0)}; // closed if a REQUIRE throws
    REQUIRE(l.fd >= 0);
    if (rcvbuf > 0)
        ::setsockopt(l.fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof rcvbuf);
    const sockaddr_in a = loopback(0);
    REQUIRE(::bind(l.fd, as_sockaddr(a), sizeof a) == 0);
    REQUIRE(::listen(l.fd, 4) == 0);
    const int port = bound_port(l.fd);
    return Listener{l.release(), port};
}

int connect_to(int port) {
    OwnedFd c{::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0)}; // closed if a REQUIRE throws
    REQUIRE(c.fd >= 0);
    const int one = 1;
    ::setsockopt(c.fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    const sockaddr_in a = loopback(port);
    REQUIRE(::connect(c.fd, as_sockaddr(a), sizeof a) == 0);
    return c.release();
}

/// One connection: `c` is "the library's" client fd, `s` the server's end.
struct Conn {
    int l = -1;
    int c = -1;
    int s = -1;
    explicit Conn(int rcvbuf = 0) {
        ignore_sigpipe();
        // A throwing constructor does not run ~Conn: the locals own each descriptor until all
        // three exist, so a failing REQUIRE leaks none of them.
        const Listener lst = make_listener(rcvbuf);
        OwnedFd lo{lst.fd};
        OwnedFd co{connect_to(lst.port)};
        OwnedFd so{::accept(lo.fd, nullptr, nullptr)};
        REQUIRE(so.fd >= 0);
        l = lo.release();
        c = co.release();
        s = so.release();
    }
    Conn(const Conn&) = delete;
    Conn& operator=(const Conn&) = delete;
    /// The library closes its own fd.
    void close_client() noexcept {
        if (c >= 0)
            ::close(c);
        c = -1;
    }
    ~Conn() {
        close_client();
        if (s >= 0)
            ::close(s);
        if (l >= 0)
            ::close(l);
    }
};

/// How the peer saw the end within `ms`: "RST", "FIN" (EOF), or "open".
std::string peer_end(int s, std::chrono::milliseconds within) {
    const auto dl = Clock::now() + within;
    char b[65536];
    for (;;) {
        int e = 0;
        socklen_t el = sizeof e;
        ::getsockopt(s, SOL_SOCKET, SO_ERROR, &e, &el);
        if (e == ECONNRESET || e == EPIPE)
            return "RST";
        const ssize_t n = ::recv(s, b, sizeof b, MSG_DONTWAIT);
        if (n == 0)
            return "FIN";
        if (n < 0 && (errno == ECONNRESET || errno == EPIPE))
            return "RST";
        if (Clock::now() >= dl)
            return "open";
        if (n < 0)
            std::this_thread::sleep_for(1ms);
    }
}

long outq(int fd) {
    int v = 0;
    ::ioctl(fd, SIOCOUTQ, &v);
    return v;
}

/// True when `fd` is open and has FD_CLOEXEC; a failed fcntl (-1) is "not set", never "set".
bool is_cloexec(int fd) {
    const int fl = ::fcntl(fd, F_GETFD);
    return fl >= 0 && (fl & FD_CLOEXEC) != 0;
}

/// A new, unconnected TCP socket: the library's socket as it is in `set_socket_options`, before
/// connect(). Returns the raw number (-1 on failure, which the caller REQUIREs away).
int make_tcp_socket() {
    const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    REQUIRE(fd >= 0);
    return fd;
}

/// SO_LINGER of the socket `fd` names. The option belongs to the open file, so a descriptor the
/// test still holds shows what the guard's dup set on it.
linger linger_of(int fd) {
    linger lg{-1, -1};
    socklen_t len = sizeof lg;
    REQUIRE(::getsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, &len) == 0);
    return lg;
}

/// A send queue that stays unacknowledged: small send buffer filled against a receiver that never
/// reads (window shut), past the peer's delayed ACK, so what remains is durable.
long fill_durable(int c, int sndbuf = 4096) {
    ::setsockopt(c, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof sndbuf);
    const int fl = ::fcntl(c, F_GETFL);
    ::fcntl(c, F_SETFL, fl | O_NONBLOCK);
    char blk[1024];
    std::memset(blk, 'z', sizeof blk);
    for (int round = 0; round < 3; ++round) {
        while (::send(c, blk, sizeof blk, MSG_NOSIGNAL) > 0) {}
        std::this_thread::sleep_for(100ms);
    }
    ::fcntl(c, F_SETFL, fl);
    return outq(c);
}

/// A peer thread that reads (and discards) after `delay`, every `period`, `chunk` bytes at a time,
/// until destroyed. Joined in the destructor, so a failing REQUIRE cannot leave it running.
/// `gated`: the delay starts when the test calls `go()`, not when the thread starts, so a test can
/// start it on the line before the call it times, however long thread start-up or the main thread
/// were descheduled before that.
class PeerReader {
public:
    PeerReader(int s, std::chrono::milliseconds delay, std::chrono::milliseconds period = 1ms,
               std::size_t chunk = 65536, bool gated = false)
        : go_(!gated), th_([this, s, delay, period, chunk] {
              while (!stop_ && !go_)
                  std::this_thread::sleep_for(1ms);
              const auto start = Clock::now() + delay;
              while (!stop_ && Clock::now() < start)
                  std::this_thread::sleep_for(1ms);
              std::string b(chunk, '\0');
              while (!stop_) {
                  ::recv(s, b.data(), b.size(), MSG_DONTWAIT);
                  std::this_thread::sleep_for(period);
              }
          }) {}
    PeerReader(const PeerReader&) = delete;
    PeerReader& operator=(const PeerReader&) = delete;
    void go() { go_ = true; }
    void stop() {
        stop_ = true;
        if (th_.joinable())
            th_.join();
    }
    ~PeerReader() { stop(); }

private:
    std::atomic<bool> stop_{false};
    std::atomic<bool> go_;
    std::thread th_;
};

/// Child result codes. Success is the non-zero sentinel kChildOk, never 0 (as kLowFdOk in
/// test_oidc_provider.cpp): a child that dies silently with status 0, for instance a sanitizer
/// runtime that cannot start, must not read as a pass.
constexpr int kChildOk = 42;
enum ChildFail : int {
    kChildRlimit = 10,      ///< getrlimit / setrlimit failed
    kChildProbe = 11,       ///< could not find the lowest free number
    kChildReserved = 12,    ///< reserved() true with no descriptor free
    kChildRecord = 13,      ///< ReleaseRecord::reserved true
    kChildAdoptOk = 14,     ///< adopt returned true
    kChildNotFailed = 15,   ///< ReleaseRecord::adopt_failed false
    kChildConnected = 16,   ///< the refused socket still connected
    kChildReason = 17,      ///< mark_clean gave another reason
    kChildCloexec = 18,     ///< the refused socket lost FD_CLOEXEC
    kChildPolls = 19,       ///< an unreserved guard polled more than once
    kChildSettled = 20,     ///< an unreserved guard's reading settled
    kChildSent = 22,        ///< a send on the refused socket succeeded
    kChildLeaked = 23,      ///< the peer received an application byte
    kChildAccept = 24,      ///< the peer's accept failed after a successful connect
    kChildNoFlag = 25,      ///< ReleaseRecord::refusal_failed false after a failed refusal
    kChildErrno = 26,       ///< ReleaseRecord::refusal_errno is not the dup3 failure (EBADF)
    kChildNotAbortive = 27, ///< the release of the adopted socket was not abortive
    kChildSetup = 28,       ///< the child's own setup (connect, accept, adopt of the first) failed
    kChildFlagged = 29, ///< refusal_failed set although the refusal did not fail or was not tried
    kChildNoRst = 30,   ///< the earlier connection's peer did not see the RST
};

/// What a forked child gets: a socket made before the fork, and a listener with its port.
struct ChildArgs {
    int sock = -1;
    int listener = -1;
    int port = 0;
};
using ChildFn = void (*)(const ChildArgs&);

/// First call in every forked child. The child is a copy of the multi-threaded test process, so it
/// inherits Catch2's fatal-signal handlers: a crash in it would run them (a bogus failure block and
/// the listeners' run-end teardown, which test_oidc_provider.cpp:3205-3210 records as having
/// dropped the parent's Postgres templates). Restoring the default action makes a crash a plain
/// signal that run_child reports as -2. sigaction and sigemptyset are async-signal-safe.
///
/// fork, not posix_spawn (as test_oidc_provider.cpp uses): the children need the socket and
/// listener made before the fork and run the header under test in-process with only syscalls and
/// the guard (no allocation, no Catch2); a spawned copy of the test binary would rebuild all of
/// that through a hidden Catch case and an environment variable. The server is Linux only
/// (ADR-0035), so there is no fork-safety divergence to avoid.
void reset_fatal_signals_in_child() noexcept {
    for (const int sig : {SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT, SIGTERM, SIGINT}) {
        struct sigaction sa {};
        sa.sa_handler = SIG_DFL;
        ::sigemptyset(&sa.sa_mask);
        ::sigaction(sig, &sa, nullptr);
    }
}

/// Lowers RLIMIT_NOFILE so exactly `free_after` descriptors can still be opened: the lowest free
/// number plus `free_after` becomes the limit. Returns the saved limits; _exits on failure.
/// Syscalls only.
rlimit lower_nofile_leaving(int free_after) {
    rlimit saved{};
    if (::getrlimit(RLIMIT_NOFILE, &saved) != 0)
        ::_exit(kChildRlimit);
    const int probe = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (probe < 0)
        ::_exit(kChildProbe);
    ::close(probe); // `probe` is the lowest free number
    rlimit lim = saved;
    lim.rlim_cur = static_cast<rlim_t>(probe + free_after);
    if (::setrlimit(RLIMIT_NOFILE, &lim) != 0)
        ::_exit(kChildRlimit);
    return saved;
}

/// Construction failure (A-G3). The guard is built with `free_after` descriptors left (0: not even
/// the reservation can be made; 1: the reservation succeeds and the refusal socket cannot). It must
/// say so (`reserved()` false, record false), and `adopt` must refuse and fail closed. The child
/// then does what the transport must do and builds no client: it makes no connection, and the
/// peer's listener has none pending. Only syscalls and the guard run in a child (the parent may
/// have other threads); a child ends with _exit.
[[noreturn]] void construction_failure_child(const ChildArgs& a, int free_after) {
    const rlimit saved = lower_nofile_leaving(free_after);
    ReleaseRecord r;
    CloseGuard g(r);
    if (::setrlimit(RLIMIT_NOFILE, &saved) != 0)
        ::_exit(kChildRlimit);
    if (g.reserved())
        ::_exit(kChildReserved);
    if (r.reserved)
        ::_exit(kChildRecord);
    if (g.adopt(a.sock)) // must fail closed
        ::_exit(kChildAdoptOk);
    if (!r.adopt_failed)
        ::_exit(kChildNotFailed);
    if (r.refusal_failed) // a guard that is not ready tried no refusal
        ::_exit(kChildFlagged);
    if (g.adopt(a.sock)) // sticky
        ::_exit(kChildAdoptOk);
    const CleanDecision d = g.mark_clean(ok_params(kDrainFloor));
    if (d.reason != CleanReason::AbortAdoptFailed)
        ::_exit(kChildReason);
    pollfd lp{a.listener, POLLIN, 0}; // nothing connected, so nothing can have been sent
    if (::poll(&lp, 1, 0) != 0)
        ::_exit(kChildLeaked);
    ::_exit(kChildOk);
}
[[noreturn]] void no_reserve_child(const ChildArgs& a) {
    reset_fatal_signals_in_child();
    construction_failure_child(a, 0);
}
[[noreturn]] void no_refusal_socket_child(const ChildArgs& a) {
    reset_fatal_signals_in_child();
    construction_failure_child(a, 1);
}

/// The refusal with the descriptors exhausted (A-G3). The guard is built, then the limit is lowered
/// to the reserved number, so a failed dup onto it (adopt fails) meets no free descriptor. The
/// refusal socket was made at construction, so the library's connect still fails, and no
/// application byte reaches the peer.
[[noreturn]] void refusal_exhausted_child(const ChildArgs& a) {
    reset_fatal_signals_in_child();
    rlimit saved{};
    if (::getrlimit(RLIMIT_NOFILE, &saved) != 0)
        ::_exit(kChildRlimit);
    ReleaseRecord r;
    CloseGuard g(r);
    if (!g.reserved())
        ::_exit(kChildReserved);
    rlimit lim = saved;
    lim.rlim_cur = static_cast<rlim_t>(g.fd()); // every number below it is in use
    if (::setrlimit(RLIMIT_NOFILE, &lim) != 0)
        ::_exit(kChildRlimit);
    if (g.adopt(a.sock))
        ::_exit(kChildAdoptOk);
    if (!r.adopt_failed)
        ::_exit(kChildNotFailed);
    if (r.refusal_failed) // the refusal socket did go in place
        ::_exit(kChildFlagged);
    // The refusal socket is not inheritable (S8): dup3(O_CLOEXEC), not dup2.
    if (!is_cloexec(a.sock))
        ::_exit(kChildCloexec);
    const sockaddr_in to = loopback(a.port);
    if (::connect(a.sock, as_sockaddr(to), sizeof to) == 0)
        ::_exit(kChildConnected);
    if (::send(a.sock, "x", 1, MSG_NOSIGNAL) >= 0)
        ::_exit(kChildSent);
    if (::setrlimit(RLIMIT_NOFILE, &saved) != 0)
        ::_exit(kChildRlimit);
    pollfd lp{a.listener, POLLIN, 0}; // the peer sees no connection at all
    if (::poll(&lp, 1, 100) != 0)
        ::_exit(kChildLeaked);
    const CleanDecision d = g.mark_clean(ok_params(kDrainFloor));
    if (d.reason != CleanReason::AbortAdoptFailed)
        ::_exit(kChildReason);
    ::_exit(kChildOk);
}

/// The refusal's last resort (A-G7). RLIMIT_NOFILE is lowered to the library socket's number, so
/// `dup3` of the refusal socket onto it fails with EBADF. The guard must say so
/// (`refusal_failed`, `refusal_errno`), and the library's socket must still carry no byte: a
/// `shutdown(SHUT_RDWR)` was issued on it. `earlier` true: a first connection was adopted and the
/// request counted as sent, so the second socket is a refused resend and the release is abortive;
/// false: the adopt itself fails (the dup onto the reservation is above the limit too), nothing
/// was adopted. Syscalls and the guard only.
[[noreturn]] void refusal_failed_child(const ChildArgs& a, bool earlier) {
    reset_fatal_signals_in_child();
    rlimit saved{};
    if (::getrlimit(RLIMIT_NOFILE, &saved) != 0)
        ::_exit(kChildRlimit);
    ReleaseRecord r;
    int first_peer = -1;
    int second_peer = -1;
    {
        CloseGuard g(r);
        if (!g.reserved())
            ::_exit(kChildReserved);
        const sockaddr_in to = loopback(a.port);
        if (earlier) {
            const int first = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
            if (first < 0 || ::connect(first, as_sockaddr(to), sizeof to) != 0)
                ::_exit(kChildSetup);
            first_peer = ::accept(a.listener, nullptr, nullptr);
            if (first_peer < 0 || !g.adopt(first))
                ::_exit(kChildSetup);
            ::close(first); // the library's close; the guard's dup holds the connection
        }
        // Every number from the library socket up is now out of range for dup3.
        rlimit lim = saved;
        lim.rlim_cur = static_cast<rlim_t>(a.sock);
        if (::setrlimit(RLIMIT_NOFILE, &lim) != 0)
            ::_exit(kChildRlimit);
        if (g.adopt(a.sock))
            ::_exit(kChildAdoptOk);
        if (earlier ? !r.resend_refused : !r.adopt_failed)
            ::_exit(kChildNotFailed);
        if (!r.refusal_failed)
            ::_exit(kChildNoFlag);
        if (r.refusal_errno != EBADF)
            ::_exit(kChildErrno);
        // The library goes on: connect may or may not complete, but no byte may be sent.
        const int rc = ::connect(a.sock, as_sockaddr(to), sizeof to);
        if (::send(a.sock, "xyz", 3, MSG_NOSIGNAL) >= 0)
            ::_exit(kChildSent);
        if (::setrlimit(RLIMIT_NOFILE, &saved) != 0)
            ::_exit(kChildRlimit);
        pollfd lp{a.listener, POLLIN, 0};
        if (rc == 0 && ::poll(&lp, 1, 100) == 1)
            second_peer = ::accept(a.listener, nullptr, nullptr);
        if (rc == 0 && second_peer < 0)
            ::_exit(kChildAccept); // connect completed, so the kernel queued it for accept
        if (second_peer >= 0) { // accepted: it must read no byte (EOF or nothing within the wait)
            pollfd sp{second_peer, POLLIN, 0};
            (void)::poll(&sp, 1, 100);
            char b[8];
            if (::recv(second_peer, b, sizeof b, MSG_DONTWAIT) > 0)
                ::_exit(kChildLeaked);
        }
        const CleanDecision d = g.mark_clean(ok_params(kDrainFloor));
        if (d.reason != CleanReason::AbortAdoptFailed)
            ::_exit(kChildReason);
    } // the release runs here
    if (earlier) {
        if (!r.abortive)
            ::_exit(kChildNotAbortive);
        pollfd fp{first_peer, POLLIN, 0};
        (void)::poll(&fp, 1, 1000);
        char b[8];
        if (::recv(first_peer, b, sizeof b, MSG_DONTWAIT) >= 0 || errno != ECONNRESET)
            ::_exit(kChildNoRst);
    }
    ::_exit(kChildOk);
}
[[noreturn]] void refusal_failed_resend_child(const ChildArgs& a) {
    refusal_failed_child(a, true);
}
[[noreturn]] void refusal_failed_adopt_child(const ChildArgs& a) {
    refusal_failed_child(a, false);
}

/// A guard that could not reserve a descriptor and never adopted: A-G1, mark_clean gives
/// ABORT_NOT_ADOPTED at once, before any reading.
[[noreturn]] void unreserved_unsettled_child(const ChildArgs&) {
    reset_fatal_signals_in_child();
    const rlimit saved = lower_nofile_leaving(0);
    ReleaseRecord r;
    CloseGuard g(r);
    if (::setrlimit(RLIMIT_NOFILE, &saved) != 0)
        ::_exit(kChildRlimit);
    if (g.reserved())
        ::_exit(kChildReserved);
    const CleanDecision d = g.mark_clean(ok_params(kDrainFloor));
    if (d.reason != CleanReason::AbortNotAdopted)
        ::_exit(kChildReason);
    if (d.at_mark.settled)
        ::_exit(kChildSettled);
    if (d.wait_polls != 0)
        ::_exit(kChildPolls);
    ::_exit(kChildOk);
}

/// Forks `fn` (a socket and a listener made before the fork) and waits up to 10 s. Returns the
/// child's exit status, -1 when it did not end in time, -2 when it was killed by a signal.
/// Run in a child: lowering RLIMIT_NOFILE in the shared test process could make another thread's
/// open() fail with EMFILE.
int run_child(ChildFn fn) {
    ignore_sigpipe();
    ChildArgs a;
    const Listener lst = make_listener(0);
    OwnedFd listener{lst.fd}; // closed at scope exit, after the child is reaped
    a.listener = listener.fd;
    a.port = lst.port;
    OwnedFd sock{::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0)}; // made before the limit
    a.sock = sock.fd;
    const pid_t pid = a.sock >= 0 ? ::fork() : -1;
    if (pid == 0) {
        fn(a);
        ::_exit(kChildProbe); // fn is [[noreturn]] in practice
    }
    int status = 0;
    pid_t got = 0;
    if (pid > 0) {
        const auto dl = Clock::now() + 10s;
        for (;;) {
            got = ::waitpid(pid, &status, WNOHANG);
            if (got == pid)
                break;
            if (got < 0 && errno != EINTR)
                break; // ECHILD (SIGCHLD ignored) or another failure: the child is not ours to wait
                       // on
            if (got == 0 && Clock::now() >= dl)
                break;
            std::this_thread::sleep_for(5ms);
        }
        if (got != pid) { // timed out or waitpid failed: kill, reap (retrying EINTR), report -1
            ::kill(pid, SIGKILL);
            while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
        }
    }
    REQUIRE(pid > 0);
    if (got != pid)
        return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -2;
}

std::string header_code_without_comments() {
    std::ifstream in(std::string(YUZU_SERVER_SRC_DIR) + "/outbound_close_guard.hpp");
    REQUIRE(in.good());
    std::string out, line;
    while (std::getline(in, line)) {
        const auto cut = line.find("//");
        out += line.substr(0, cut);
        out += '\n';
    }
    return out;
}

} // namespace

// ---------------------------------------------------------------------------------------------
// J.3: the FIN-aware unacked measure.

TEST_CASE("close guard J.3: fin_outstanding is 1 only in FIN_WAIT1, CLOSING and LAST_ACK",
          "[outbound_close_guard]") {
    struct Row {
        int st;
        int want;
    };
    const Row rows[] = {{TCP_ESTABLISHED, 0}, {TCP_SYN_SENT, 0},   {TCP_SYN_RECV, 0},
                        {TCP_FIN_WAIT1, 1},   {TCP_FIN_WAIT2, 0},  {TCP_TIME_WAIT, 0},
                        {TCP_CLOSE, 0},       {TCP_CLOSE_WAIT, 0}, {TCP_LAST_ACK, 1},
                        {TCP_LISTEN, 0},      {TCP_CLOSING, 1}};
    for (const auto& r : rows) {
        INFO("tcp state " << r.st);
        CHECK(fin_outstanding(r.st) == r.want);
    }
}

TEST_CASE("close guard J.3: before our FIN every queued byte is payload (no FIN subtracted)",
          "[outbound_close_guard]") {
    // The unconditional -1 undercounts here by one byte, the unsafe direction: with one byte
    // queued it would read 0 and release CLEAN.
    Conn p(2048);
    const long q = fill_durable(p.c);
    const UnackedReading u = read_unacked_payload(p.c);
    INFO("queued " << q << " outq " << u.outq << " unacked " << u.value);
    REQUIRE(q > 0);
    CHECK(u.settled);
    CHECK(u.state == TCP_ESTABLISHED);
    CHECK(u.outq > 0);
    CHECK(u.value == u.outq);
}

TEST_CASE("close guard J.3: in FIN_WAIT1 only the FIN is subtracted", "[outbound_close_guard]") {
    // Payload the peer never acknowledges (window shut, past its delayed ACK), then our FIN. One
    // settled reading is checked against itself, and against the durable queue sampled before the
    // FIN (window shut, so `q` cannot move): SIOCOUTQ counts our FIN as one unit, the kernel fact
    // the guard's -1 rests on. If it did not, the guard would under-count by one byte.
    Conn p(2048);
    const long q = fill_durable(p.c);
    REQUIRE(q > 0);
    ::shutdown(p.c, SHUT_WR);
    const UnackedReading u = read_unacked_payload(p.c);
    INFO("queued " << q << " state " << u.state << " outq " << u.outq << " unacked " << u.value);
    CHECK(u.settled);
    CHECK(u.state == TCP_FIN_WAIT1);
    CHECK(u.outq > 1);            // payload is still queued behind the FIN
    CHECK(u.outq == q + 1);       // the FIN is exactly one unit of SIOCOUTQ
    CHECK(u.value == u.outq - 1); // exactly the FIN is subtracted
    CHECK(u.value == q);          // and what is left is the payload
}

TEST_CASE("close guard J.3: FIN acknowledged and nothing queued reads 0",
          "[outbound_close_guard]") {
    Conn p;
    ::shutdown(p.c, SHUT_WR);
    UnackedReading u = read_unacked_payload(p.c);
    for (int i = 0; i < 2000 && u.state != TCP_FIN_WAIT2; ++i) {
        std::this_thread::sleep_for(1ms);
        u = read_unacked_payload(p.c);
    }
    CHECK(u.state == TCP_FIN_WAIT2);
    CHECK(u.value == 0);
}

TEST_CASE("close guard J.3: never connected (not a socket, refused) reads 0",
          "[outbound_close_guard]") {
    OwnedFd dn{::open("/dev/null", O_RDONLY | O_CLOEXEC)};
    REQUIRE(dn.fd >= 0);
    const UnackedReading u1 = read_unacked_payload(dn.fd);
    dn.reset();
    CHECK(u1.settled);
    CHECK(u1.no_socket);
    CHECK(u1.value == 0);

    // Bound, not listening: the connect is refused and the socket reads CLOSE.
    OwnedFd holder{::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0)};
    REQUIRE(holder.fd >= 0);
    const sockaddr_in any = loopback(0);
    REQUIRE(::bind(holder.fd, as_sockaddr(any), sizeof any) == 0);
    const sockaddr_in a = loopback(bound_port(holder.fd));
    OwnedFd c{::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0)};
    REQUIRE(c.fd >= 0);
    CHECK(::connect(c.fd, as_sockaddr(a), sizeof a) != 0);
    const UnackedReading u2 = read_unacked_payload(c.fd);
    c.reset();
    holder.reset();
    CHECK(u2.settled);
    CHECK(u2.state == TCP_CLOSE);
    CHECK(u2.value == 0);
}

TEST_CASE("close guard S5: a reading that did not settle is never zero", "[outbound_close_guard]") {
    // J.3: unsettled is never CLEAN. The value is -1, not 0, and `settled` is false.
    const UnackedReading bad_fd = read_unacked_payload(-1);
    CHECK_FALSE(bad_fd.settled);
    CHECK_FALSE(bad_fd.no_socket);
    CHECK(bad_fd.value == -1);

    Conn p;
    const UnackedReading no_tries = read_unacked_payload(p.c, 0); // no attempt: nothing settled
    CHECK_FALSE(no_tries.settled);
    CHECK(no_tries.value == -1);
    CHECK(no_tries.tries == 0);
    const UnackedReading control = read_unacked_payload(p.c, 1); // the same socket, one try
    CHECK(control.settled);
    CHECK(control.value == 0);
}

TEST_CASE("close guard S5: a failed SIOCINQ read is -1, never a quiet queue",
          "[outbound_close_guard]") {
    OwnedFd dn{::open("/dev/null", O_RDONLY | O_CLOEXEC)};
    REQUIRE(dn.fd >= 0);
    CHECK(recv_queue_bytes(dn.fd) == -1); // not a socket: the ioctl fails
    dn.reset();
    CHECK(recv_queue_bytes(-1) == 0); // nothing reserved or adopted: documented, unsettled first
    Conn p;
    CHECK(recv_queue_bytes(p.c) == 0);
}

// ---------------------------------------------------------------------------------------------
// Behaviour 1: starts not-CLEAN; every unmarked path is RST.

TEST_CASE("close guard B1: an exception unwinding through an unmarked guard releases with RST",
          "[outbound_close_guard]") {
    Conn p;
    ReleaseRecord r;
    try {
        CloseGuard g(r);
        REQUIRE(g.adopt(p.c));
        p.close_client(); // the library closes its own fd
        throw std::runtime_error("send threw");
    } catch (const std::runtime_error&) {}
    const std::string e = peer_end(p.s, kPeerWait);
    CHECK(e == "RST");
    CHECK(r.released);
    CHECK(r.abortive);
    CHECK(r.decision.reason == CleanReason::NotMarked);
}

TEST_CASE("close guard B1: an early return without mark_clean releases with RST, ABORT_NOT_MARKED",
          "[outbound_close_guard]") {
    Conn p;
    ReleaseRecord r;
    const auto f = [&]() -> int {
        CloseGuard g(r);
        REQUIRE(g.adopt(p.c));
        p.close_client();
        return 7;
    };
    CHECK(f() == 7);
    const std::string e = peer_end(p.s, kPeerWait);
    CHECK(e == "RST");
    CHECK(r.abortive);
    CHECK(clean_reason_name(r.decision.reason) == "ABORT_NOT_MARKED");
    CHECK_FALSE(r.decision.clean());
}

TEST_CASE("close guard B1: payload queued before our FIN is never CLEAN",
          "[outbound_close_guard]") {
    Conn p(2048);
    const long q = fill_durable(p.c);
    REQUIRE(q > 0);
    ReleaseRecord r;
    CleanDecision d;
    {
        CloseGuard g(r);
        REQUIRE(g.adopt(p.c));
        p.close_client();
        d = g.mark_clean(ok_params(kDrainFloor));
    }
    const std::string e = peer_end(p.s, kPeerWait);
    INFO("unacked at mark " << d.at_mark.value << " reason " << clean_reason_name(d.reason));
    CHECK_FALSE(d.clean());
    CHECK(d.reason == CleanReason::AbortUnackedTimeout);
    CHECK(r.abortive);
    CHECK(e == "RST");
}

// ---------------------------------------------------------------------------------------------
// Behaviour 3: wait, settle, judge once (J.2-A1); the drain (J.6); bounds; RST_AFTER_CLEAN.

TEST_CASE("close guard J.6: a CLEAN release drains unread data and ends with FIN",
          "[outbound_close_guard]") {
    Conn p;
    const char hello[] = "server bytes the client never read, e.g. a close_notify";
    ::send(p.s, hello, sizeof hello, 0);
    ::shutdown(p.s, SHUT_WR);
    std::this_thread::sleep_for(5ms);
    ReleaseRecord r;
    CleanDecision d;
    {
        CloseGuard g(r);
        REQUIRE(g.adopt(p.c));
        ::shutdown(p.c, SHUT_RDWR); // as httplib 0.59.0 does before its close
        p.close_client();
        d = g.mark_clean(ok_params(kLongDrain));
    }
    const std::string e = peer_end(p.s, kPeerWait);
    INFO("drained " << r.drained << " end " << drain_end_name(r.drain_end));
    CHECK(d.clean());
    CHECK_FALSE(r.abortive);
    CHECK(r.drained == static_cast<long>(sizeof hello));
    CHECK(r.drain_end == DrainEnd::PeerClosed);
    CHECK(r.annotation == ReleaseAnnotation::None);
    CHECK(e == "FIN");
}

TEST_CASE("close guard J.6 control: without the drain, unread data draws a kernel RST",
          "[outbound_close_guard]") {
    Conn p;
    ::send(p.s, "unread", 6, 0);
    std::this_thread::sleep_for(5ms);
    p.close_client();
    CHECK(peer_end(p.s, kPeerWait) == "RST");
}

TEST_CASE("close guard J.6: a drain stops at kRecvDrainCap", "[outbound_close_guard]") {
    // Under the cap at the decision (so CLEAN), over it by the release: the drain reads the cap
    // and no more, and says so. The unread rest draws a kernel RST at the close, which is why the
    // drain is bounded at all.
    Conn p;
    const std::string part(40 * 1024, 'd');
    const auto queued = [](int fd, long want) {
        for (int i = 0; i < 5000 && recv_queue_bytes(fd) < want; ++i)
            std::this_thread::sleep_for(1ms);
        return recv_queue_bytes(fd) >= want;
    };
    ::send(p.s, part.data(), part.size(), MSG_NOSIGNAL);
    REQUIRE(queued(p.c, static_cast<long>(part.size())));
    ReleaseRecord r;
    CleanDecision d;
    {
        CloseGuard g(r);
        REQUIRE(g.adopt(p.c));
        p.close_client();
        d = g.mark_clean(ok_params(kLongDrain));
        REQUIRE(d.clean());
        ::send(p.s, part.data(), part.size(), MSG_NOSIGNAL);
        REQUIRE(queued(g.fd(), kRecvDrainCap + 1));
    }
    INFO("drained " << r.drained << " end " << drain_end_name(r.drain_end));
    CHECK(r.drain_end == DrainEnd::Cap);
    CHECK(r.drained == kRecvDrainCap);
    CHECK(r.decision.clean()); // the decision is unchanged
}

namespace {

/// What one "payload unacked at the first poll, acknowledged during the wait" run left behind.
struct WaitRun {
    CleanDecision d;
    ReleaseRecord r;
    std::string peer;
    int attempts = 0;
};

/// At most this many fresh connections are tried; it bounds attempts, not time.
constexpr int kWaitAttempts = 5;

/// The peer reads `reader_delay` after go(), which comes on the line before mark_clean. If the main
/// thread is descheduled for longer than that between go() and the guard's first poll, the first
/// poll already finds the queue acknowledged and the decision is CLEAN_IMMEDIATE after one poll:
/// the event the case needs (the first poll saw unacked payload, `wait_polls > 1`) did not happen,
/// and nothing is wrong with the guard. The run is then repeated on a fresh connection. The event
/// is read off the decision's own values; no sleep or wall-clock bound stands in for it.
WaitRun run_clean_after_wait(std::chrono::milliseconds reader_delay) {
    WaitRun w;
    for (int attempt = 1; attempt <= kWaitAttempts; ++attempt) {
        w.attempts = attempt;
        w.r = ReleaseRecord{};
        Conn p(2048);
        REQUIRE(fill_durable(p.c) > 0);
        {
            PeerReader rd(p.s, reader_delay, 1ms, 65536, /*gated=*/true);
            {
                CloseGuard g(w.r);
                REQUIRE(g.adopt(p.c));
                p.close_client();
                rd.go();
                w.d = g.mark_clean(ok_params(kLongDrain));
            }
            rd.stop();
        }
        w.peer = peer_end(p.s, kPeerWait);
        if (w.d.wait_polls > 1 || w.d.reason != CleanReason::CleanImmediate)
            break; // the first poll saw payload (or something else went wrong: the checks say so)
    }
    return w;
}

} // namespace

TEST_CASE("close guard J.2-A1: bytes acked during the wait give CLEAN_AFTER_WAIT and a FIN",
          "[outbound_close_guard]") {
    const WaitRun w = run_clean_after_wait(100ms);
    const CleanDecision& d = w.d;
    const ReleaseRecord& r = w.r;
    const std::string& e = w.peer;
    INFO("attempts " << w.attempts << ", wait " << ms(d.wait) << " ms, polls " << d.wait_polls
                     << ", drain " << ms(r.drain_time) << " ms, end " << drain_end_name(r.drain_end)
                     << ", peer " << e);
    CHECK(d.reason == CleanReason::CleanAfterWait);
    CHECK(clean_reason_name(d.reason) == "CLEAN_AFTER_WAIT");
    CHECK(d.wait_polls > 1); // a value, not a duration: the first poll found payload unacked
    CHECK_FALSE(r.abortive);
    // One shared deadline, checked on the values the guard used, not on a wall-clock window.
    CHECK(d.deadline == d.marked_at + d.budget);
    CHECK(r.drain_deadline == d.deadline);
    CHECK(r.drain_end == DrainEnd::Deadline); // the peer never closes
    CHECK(r.drain_ended >= r.drain_deadline);
    CHECK(e == "FIN");
}

TEST_CASE("close guard J.2-A1: still unacked at D_drain gives ABORT_UNACKED_TIMEOUT, no later",
          "[outbound_close_guard]") {
    Conn p(2048);
    const long q = fill_durable(p.c);
    REQUIRE(q > 0);
    ReleaseRecord r;
    CleanDecision d;
    // Wall clock is the only observable of "the wait ends at D_drain": the real wait is about
    // 200 ms, the bound 1100 ms, a 10 x D_drain wait 2000 ms.
    const auto dd = 200ms;
    const auto bound = 1100ms;
    {
        CloseGuard g(r);
        REQUIRE(g.adopt(p.c));
        p.close_client();
        d = g.mark_clean(ok_params(dd));
    }
    const std::string e = peer_end(p.s, kPeerWait);
    INFO("wait " << ms(d.wait) << " ms, unacked at mark " << d.at_mark.value);
    CHECK_FALSE(d.clean());
    CHECK(clean_reason_name(d.reason) == "ABORT_UNACKED_TIMEOUT");
    CHECK(d.budget == dd);
    CHECK(d.deadline == d.marked_at + d.budget);
    CHECK(d.wait >= dd); // lower bound: the loop leaves only at or after the deadline
    CHECK(d.wait < bound);
    CHECK(r.abortive);
    CHECK(e == "RST");
}

TEST_CASE("close guard J.7: decided ABORT, the queue then drains before release: still RST",
          "[outbound_close_guard]") {
    Conn p(2048);
    const long q = fill_durable(p.c);
    REQUIRE(q > 0);
    ReleaseRecord r;
    CleanDecision d;
    long outq_before_release = -1;
    {
        CloseGuard g(r);
        REQUIRE(g.adopt(p.c));
        p.close_client();
        d = g.mark_clean(ok_params(kDrainFloor));
        PeerReader rd(p.s, 0ms); // the peer reads: the queue is acknowledged now
        for (int i = 0; i < 10000; ++i) {
            outq_before_release = outq(g.fd());
            if (outq_before_release == 0)
                break;
            std::this_thread::sleep_for(1ms);
        }
        rd.stop();
    }
    const std::string e = peer_end(p.s, kPeerWait);
    CHECK(d.reason == CleanReason::AbortUnackedTimeout);
    CHECK(outq_before_release == 0);
    CHECK(r.at_release.value == 0);
    CHECK(r.decision.reason == CleanReason::AbortUnackedTimeout);
    CHECK(r.abortive);
    CHECK(e == "RST");
}

TEST_CASE("close guard J.2-A1: a receive queue over 64 KiB gives ABORT_RECVQ_OVER_CAP",
          "[outbound_close_guard]") {
    Conn p;
    const std::string big(80 * 1024, 'y');
    ::send(p.s, big.data(), big.size(), MSG_NOSIGNAL);
    long inq = 0;
    for (int i = 0; i < 5000 && inq < static_cast<long>(big.size()); ++i) {
        inq = recv_queue_bytes(p.c);
        std::this_thread::sleep_for(1ms);
    }
    REQUIRE(inq == static_cast<long>(big.size()));
    ReleaseRecord r;
    CleanDecision d;
    {
        CloseGuard g(r);
        REQUIRE(g.adopt(p.c));
        p.close_client();
        d = g.mark_clean(ok_params(kDrainFloor));
    }
    const std::string e = peer_end(p.s, kPeerWait);
    CHECK(d.reason == CleanReason::AbortRecvqOverCap);
    CHECK(clean_reason_name(d.reason) == "ABORT_RECVQ_OVER_CAP");
    CHECK(d.recvq_at_mark == inq);
    CHECK(d.at_mark.value == 0);
    CHECK(r.abortive);
    CHECK(e == "RST");
}

TEST_CASE("close guard J.2: send failed and body not handed are refused at once, with RST",
          "[outbound_close_guard]") {
    ReleaseRecord r1, r2;
    std::string e1, e2;
    {
        Conn p;
        {
            CloseGuard g(r1);
            REQUIRE(g.adopt(p.c));
            p.close_client();
            auto p = ok_params(kDrainFloor);
            p.send_ok = false;
            (void)g.mark_clean(p);
        }
        e1 = peer_end(p.s, kPeerWait);
    }
    {
        Conn p;
        {
            CloseGuard g(r2);
            REQUIRE(g.adopt(p.c));
            p.close_client();
            auto p = ok_params(kDrainFloor);
            p.body_handed = false;
            (void)g.mark_clean(p);
        }
        e2 = peer_end(p.s, kPeerWait);
    }
    CHECK(clean_reason_name(r1.decision.reason) == "ABORT_SEND_FAILED");
    CHECK(r1.decision.wait_polls == 0);
    CHECK(r1.abortive);
    CHECK(e1 == "RST");
    CHECK(clean_reason_name(r2.decision.reason) == "ABORT_BODY_NOT_HANDED");
    CHECK(r2.decision.wait_polls == 0);
    CHECK(r2.abortive);
    CHECK(e2 == "RST");
}

TEST_CASE("close guard J.2-A1: a queue that shrinks but is not empty at D_drain is ABORT then",
          "[outbound_close_guard]") {
    // Review 3: neither "progress re-arms the deadline" nor "progress counts as CLEAN".
    Conn p(2048);
    // The reader takes at most 256 bytes per 4 ms (64 KiB/s, slower under load, never faster), so
    // in 200 ms it frees at most about 13 KiB of a queue over 32 KiB: the real code cannot reach 0.
    const long q = fill_durable(p.c, 65536);
    REQUIRE(q > 32 * 1024);
    ReleaseRecord r;
    CleanDecision d;
    const auto dd = 200ms;
    {
        PeerReader rd(p.s, 0ms, 4ms, 256);
        {
            CloseGuard g(r);
            REQUIRE(g.adopt(p.c));
            p.close_client();
            d = g.mark_clean(ok_params(dd));
        }
        rd.stop();
    }
    const std::string e = peer_end(p.s, kPeerWait);
    INFO("queued " << q << " at mark " << d.at_mark.value << " wait " << ms(d.wait) << " ms");
    CHECK(d.at_mark.value > 0);
    CHECK(d.reason == CleanReason::AbortUnackedTimeout);
    CHECK(d.deadline == d.marked_at + d.budget); // no re-arm on progress
    CHECK(d.wait >= dd);
    CHECK(r.abortive);
    CHECK(e == "RST");
}

TEST_CASE("close guard J.2-A1: the wait and the drain share one D_drain deadline",
          "[outbound_close_guard]") {
    // The peer starts reading late and never closes: the drain must use the deadline the wait
    // armed. Checked on the deadline values the guard recorded, not on durations.
    const WaitRun w = run_clean_after_wait(120ms); // 120 ms from go(), as above
    const CleanDecision& d = w.d;
    const ReleaseRecord& r = w.r;
    INFO("attempts " << w.attempts << ", wait " << ms(d.wait) << " ms, drain " << ms(r.drain_time)
                     << " ms, end " << drain_end_name(r.drain_end));
    CHECK(d.clean());
    CHECK(d.reason == CleanReason::CleanAfterWait);
    CHECK(d.wait_polls > 1); // the wait used part of the budget: a value, not a duration
    CHECK(d.deadline == d.marked_at + d.budget);
    CHECK(r.drain_deadline == d.deadline);
    CHECK(r.drain_end == DrainEnd::Deadline);
    CHECK(r.drain_ended >= r.drain_deadline);
    CHECK_FALSE(r.abortive);
}

TEST_CASE("close guard: D_drain is floored and capped, then bounded by the hard end",
          "[outbound_close_guard]") {
    STATIC_REQUIRE(kDrainFloor == 50ms);
    STATIC_REQUIRE(kDrainDefault == 250ms);
    STATIC_REQUIRE(kDrainCeiling == 1000ms);
    STATIC_REQUIRE(kReturnMargin == 50ms);
    CHECK(clamp_drain(0ms) == kDrainFloor);
    CHECK(clamp_drain(-5ms) == kDrainFloor);
    CHECK(clamp_drain(300ms) == 300ms);
    CHECK(clamp_drain(std::chrono::hours(1)) == kDrainCeiling);
    const auto t = Clock::now();
    CHECK(bounded_drain(300ms, t, t + 10s) == 300ms);
    CHECK(bounded_drain(1000ms, t, t + 501ms) == 451ms);
    CHECK(bounded_drain(300ms, t, t + 20ms) == 0ms); // inside the margin: no budget
    CHECK(bounded_drain(300ms, t, t - 1s) == 0ms);   // already past: never negative
    CHECK(bounded_drain(0ms, t, t + 10s) == kDrainFloor);

    // A 0 ms request against an unacked peer still waits the floor.
    Conn p(2048);
    REQUIRE(fill_durable(p.c) > 0);
    ReleaseRecord r;
    CleanDecision d;
    {
        CloseGuard g(r);
        REQUIRE(g.adopt(p.c));
        p.close_client();
        d = g.mark_clean(ok_params(0ms));
    }
    CHECK(d.d_drain_clamped == kDrainFloor);
    CHECK(d.budget == kDrainFloor);
    CHECK(d.deadline == d.marked_at + kDrainFloor);
    CHECK(d.wait >= kDrainFloor);
    CHECK(d.reason == CleanReason::AbortUnackedTimeout);
}

TEST_CASE("close guard: a CLEAN request 1 ms before D with an unacked peer returns by D + 500 ms",
          "[outbound_close_guard]") {
    Conn p(2048);
    REQUIRE(fill_durable(p.c) > 0);
    const auto D = Clock::now() + 1ms;
    const auto hard_end = D + 500ms;
    ReleaseRecord r;
    CleanDecision d;
    {
        CloseGuard g(r);
        REQUIRE(g.adopt(p.c));
        p.close_client();
        auto p = ok_params(kDrainCeiling);
        p.hard_end = hard_end;
        d = g.mark_clean(p);
    }
    const auto done = Clock::now();
    // The bound is checked on the deadline the guard armed: it ends its wait and drain by
    // hard_end - kReturnMargin. The measured return is logged only, because a loaded runner can
    // deschedule the thread past any wall-clock window.
    INFO("budget " << d.budget.count() << " ms, wait " << ms(d.wait) << " ms, returned "
                   << std::chrono::duration_cast<std::chrono::milliseconds>(done - D).count()
                   << " ms after D");
    CHECK(d.budget < kDrainCeiling);
    CHECK(d.budget <= 500ms - kReturnMargin);
    CHECK(d.deadline == d.marked_at + d.budget);
    CHECK(d.deadline <= hard_end - kReturnMargin);
    CHECK(d.reason == CleanReason::AbortUnackedTimeout);
    CHECK(r.abortive);
}

TEST_CASE("close guard: past the hard end nothing is waited for", "[outbound_close_guard]") {
    Conn p(2048);
    REQUIRE(fill_durable(p.c) > 0);
    ReleaseRecord r;
    CleanDecision d;
    const auto t0 = Clock::now();
    {
        CloseGuard g(r);
        REQUIRE(g.adopt(p.c));
        p.close_client();
        auto p = ok_params(kDrainDefault);
        p.hard_end = t0 - 1ms;
        d = g.mark_clean(p);
    }
    CHECK(d.budget == 0ms);
    CHECK(d.deadline == d.marked_at);
    CHECK(d.wait_polls == 1); // one poll, then the deadline had already passed
    CHECK(d.reason == CleanReason::AbortUnackedTimeout);
    CHECK(r.abortive);
}

TEST_CASE("close guard: an RST after a CLEAN decision (SHUT_RDWR limit) is RST_AFTER_CLEAN, still "
          "CLEAN",
          "[outbound_close_guard]") {
    // httplib 0.59.0 shuts the socket down with SHUT_RDWR before closing it; peer data arriving
    // after that resets the connection in the kernel. Accepted and classified, never an error.
    Conn p;
    ReleaseRecord r;
    CleanDecision d;
    {
        CloseGuard g(r);
        REQUIRE(g.adopt(p.c));
        ::shutdown(p.c, SHUT_RDWR);
        p.close_client();
        d = g.mark_clean(ok_params(kLongDrain));
        REQUIRE(d.clean());
        ::send(p.s, "late close_notify", 17, MSG_NOSIGNAL); // the peer answers late
        std::this_thread::sleep_for(20ms);
    }
    INFO("drain end " << drain_end_name(r.drain_end));
    CHECK(r.drain_end == DrainEnd::RstObserved);
    CHECK(r.annotation == ReleaseAnnotation::RstAfterClean);
    CHECK(annotation_name(r.annotation) == "RST_AFTER_CLEAN");
    CHECK(r.decision.clean()); // the decision is unchanged
    CHECK(r.decision.reason == d.reason);
    CHECK_FALSE(r.abortive);
}

// ---------------------------------------------------------------------------------------------
// Behaviour 2: mark_clean is latched.

TEST_CASE("close guard B2: ABORT first, the peer then reads, a second call still returns ABORT "
          "and the release is RST",
          "[outbound_close_guard]") {
    // Review 3 S2, the reviewer's case.
    Conn p(2048);
    REQUIRE(fill_durable(p.c) > 0);
    ReleaseRecord r;
    CleanDecision first, second;
    {
        CloseGuard g(r);
        REQUIRE(g.adopt(p.c));
        p.close_client();
        first = g.mark_clean(ok_params(kDrainFloor));
        {
            PeerReader rd(p.s, 0ms);
            for (int i = 0; i < 10000 && outq(g.fd()) != 0; ++i)
                std::this_thread::sleep_for(1ms);
            rd.stop();
        }
        REQUIRE(outq(g.fd()) == 0);
        second = g.mark_clean(ok_params(kDrainFloor));
    }
    const std::string e = peer_end(p.s, kPeerWait);
    CHECK(first.reason == CleanReason::AbortUnackedTimeout);
    CHECK(second.reason == CleanReason::AbortUnackedTimeout);
    // No second wait: the second call hands back the first call's recorded values.
    CHECK(second.wait == first.wait);
    CHECK(second.wait_polls == first.wait_polls);
    CHECK(second.marked_at == first.marked_at);
    CHECK(second.deadline == first.deadline);
    CHECK(r.decision.reason == CleanReason::AbortUnackedTimeout);
    CHECK(r.abortive);
    CHECK(e == "RST");
}

TEST_CASE("close guard B2: CLEAN first, a second call changes nothing and re-arms no deadline",
          "[outbound_close_guard]") {
    Conn p;
    ReleaseRecord r;
    CleanDecision first, second;
    const auto dd = 150ms;
    {
        CloseGuard g(r);
        REQUIRE(g.adopt(p.c));
        p.close_client();
        first = g.mark_clean(ok_params(dd));
        std::this_thread::sleep_for(120ms); // any delay works: nothing below is a duration
        auto bad = ok_params(dd);
        bad.send_ok = false;
        bad.response_complete = false;
        bad.body_handed = false;
        second = g.mark_clean(bad);
    } // the peer never closes: the drain runs to the FIRST call's deadline
    const std::string e = peer_end(p.s, kPeerWait);
    CHECK(first.reason == CleanReason::CleanImmediate);
    CHECK(second.reason == CleanReason::CleanImmediate);
    CHECK(second.deadline == first.deadline);
    CHECK(r.decision.reason == CleanReason::CleanImmediate);
    CHECK(first.deadline == first.marked_at + first.budget);
    CHECK(r.drain_deadline == first.deadline); // a re-armed deadline would be about 120 ms later
    CHECK(r.drain_end == DrainEnd::Deadline);
    CHECK_FALSE(r.abortive);
    CHECK(e == "FIN");
}

TEST_CASE("close guard B2: mark_clean after the release returns the latched decision and changes "
          "nothing",
          "[outbound_close_guard]") {
    Conn p;
    ReleaseRecord r;
    CloseGuard g(r);
    REQUIRE(g.adopt(p.c));
    p.close_client();
    g.release([]() noexcept {}); // released without ever being marked: the abortive default
    REQUIRE(g.fd() == -1);
    const CleanDecision d = g.mark_clean(ok_params(kLongDrain));
    CHECK(d.reason == CleanReason::NotMarked);
    CHECK(d.wait_polls == 0); // no wait on a released guard
    CHECK(g.fd() == -1);
    CHECK(r.decision.reason == CleanReason::NotMarked);
    CHECK(r.abortive);
    CHECK(peer_end(p.s, kPeerWait) == "RST");
}

// ---------------------------------------------------------------------------------------------
// Behaviour 4: the library's fd is closed before the guard's dup (J.5).

TEST_CASE("close guard B4: release runs the library close first, then releases the dup",
          "[outbound_close_guard]") {
    Conn p;
    ReleaseRecord r;
    bool dup_open_during_library_close = false;
    bool dup_was_same_socket = false;
    {
        CloseGuard g(r);
        REQUIRE(g.adopt(p.c));
        const int dup_no = g.fd();
        struct stat sc {};
        REQUIRE(::fstat(p.c, &sc) == 0);
        g.release([&]() noexcept {
            struct stat sd {};
            dup_open_during_library_close = ::fstat(dup_no, &sd) == 0;
            dup_was_same_socket = dup_open_during_library_close && sd.st_ino == sc.st_ino;
            p.close_client();
        });
        CHECK(g.fd() == -1);
    }
    const std::string e = peer_end(p.s, kPeerWait);
    CHECK(dup_open_during_library_close);
    CHECK(dup_was_same_socket);
    CHECK(r.library_close_called);
    CHECK(r.lib_fd == LibFdState::Closed);
    CHECK(p.c == -1);
    CHECK(r.abortive);
    CHECK(e == "RST"); // the dup's close was the last one, so the RST went at once
}

TEST_CASE("close guard B4: released while the library still holds the fd: recorded, RST waits",
          "[outbound_close_guard]") {
    Conn p1;
    ReleaseRecord r1;
    {
        CloseGuard g(r1);
        REQUIRE(g.adopt(p1.c));
        p1.close_client();
    }
    Conn p2;
    ReleaseRecord r2;
    {
        CloseGuard g(r2);
        REQUIRE(g.adopt(p2.c));
    } // the library fd is still open: the contract is broken
    const std::string before = peer_end(p2.s, 100ms);
    p2.close_client(); // the RST comes only now, at a close the guard does not control
    const std::string after = peer_end(p2.s, kPeerWait);
    CHECK(r1.lib_fd == LibFdState::Closed);
    CHECK_FALSE(r1.library_close_called);
    CHECK(r2.lib_fd == LibFdState::StillOpen);
    CHECK(before == "open");
    CHECK(after == "RST");
}

// ---------------------------------------------------------------------------------------------
// A-G2: cut() is the watchdog's only way in; it shares a mutex with adopt and the close.

TEST_CASE("close guard A-G2: cut() before adopt is a no-op, after adopt it shuts the socket down",
          "[outbound_close_guard]") {
    Conn p;
    ReleaseRecord r;
    CloseGuard g(r);
    CHECK_FALSE(g.cut()); // only the /dev/null reservation: nothing to cut
    CHECK(peer_end(p.s, 50ms) == "open");
    REQUIRE(g.adopt(p.c));
    p.close_client(); // the library's fd is gone; the guard's dup holds the socket
    CHECK(g.cut());
    CHECK(peer_end(p.s, kPeerWait) == "FIN"); // SHUT_RDWR sent our FIN
}

TEST_CASE("close guard A-G2: cut() after the close is a no-op and never touches a reused number",
          "[outbound_close_guard]") {
    Conn p;
    ReleaseRecord r;
    CloseGuard g(r);
    REQUIRE(g.adopt(p.c));
    g.release([&]() noexcept { p.close_client(); });
    REQUIRE(r.released);
    // New sockets take the lowest free numbers, likely the one the guard just closed.
    Conn q;
    CHECK_FALSE(g.cut());
    CHECK(peer_end(q.s, 50ms) == "open"); // q's connection was not shut down
    REQUIRE(::send(q.c, "x", 1, MSG_NOSIGNAL) == 1);
}

TEST_CASE("close guard A-G2: a second thread cuts while the main thread adopts, marks and releases",
          "[outbound_close_guard]") {
    // For TSan: cut() reads the guard's descriptor and flags, the main thread writes them. No sleep
    // orders the two: the cutter announces itself, then cuts in a loop until told to stop. The case
    // does not pass unless the race was exercised: after the adopt the main thread waits (bounded)
    // for a cut that reached the adopted socket, then releases while the cutter keeps cutting.
    Conn p;
    ReleaseRecord r;
    CloseGuard g(r);
    std::atomic<bool> started{false};
    std::atomic<long> cuts{0};
    std::jthread cutter([&](std::stop_token st) {
        started = true;
        while (!st.stop_requested()) {
            if (g.cut())
                ++cuts;
        }
    }); // declared after `g`: joined first on any exit
    while (!started)
        std::this_thread::yield();
    REQUIRE(g.adopt(p.c));
    const auto give_up = Clock::now() + kPeerWait; // bounds a failing case only
    while (cuts.load() == 0 && Clock::now() < give_up)
        std::this_thread::yield();
    const long landed = cuts.load(); // a cut reached the adopted socket before the release
    g.release([&]() noexcept { p.close_client(); });
    cutter.request_stop();
    cutter.join();
    CHECK(r.released);
    CHECK(g.fd() == -1);
    CHECK_FALSE(g.cut()); // after the close
    INFO("cuts that reached the adopted socket: " << cuts.load());
    CHECK(landed > 0);
}

// ---------------------------------------------------------------------------------------------
// R-a additions: the reserved descriptor, adopt failure, the second adopt.

TEST_CASE("close guard R-a: the descriptor is reserved at construction", "[outbound_close_guard]") {
    ReleaseRecord r;
    CloseGuard g(r);
    CHECK(g.reserved());
    CHECK(r.reserved);
    CHECK(g.fd() >= 0);
}

TEST_CASE("close guard A-G3: no descriptor to reserve: reserved() is false, adopt refuses, no byte",
          "[outbound_close_guard]") {
    const int rc = run_child(no_reserve_child);
    INFO("child result " << rc << " (" << kChildOk << " = every check held)");
    CHECK(rc == kChildOk);
    CHECK(clean_reason_name(CleanReason::AbortAdoptFailed) == "ABORT_ADOPT_FAILED");
}

TEST_CASE("close guard A-G3: the refusal socket cannot be made: construction failure is reported",
          "[outbound_close_guard]") {
    // One descriptor is free: the /dev/null reservation succeeds and the AF_UNIX refusal socket
    // does not. The guard must say it is not ready, with no exception, before any client exists.
    const int rc = run_child(no_refusal_socket_child);
    INFO("child result " << rc << " (" << kChildOk << " = every check held)");
    CHECK(rc == kChildOk);
}

TEST_CASE("close guard A-G3: with the descriptors exhausted the refusal still refuses, no byte",
          "[outbound_close_guard]") {
    // The refusal socket was made at construction, so a failed adopt needs no new descriptor and
    // there is no shutdown fallback: the connect fails and the peer sees no connection.
    const int rc = run_child(refusal_exhausted_child);
    INFO("child result " << rc << " (" << kChildOk << " = every check held)");
    CHECK(rc == kChildOk);
}

TEST_CASE("close guard A-G7: the refusal socket cannot be put in place after a refused resend: "
          "shutdown fallback, flagged, no byte, abortive",
          "[outbound_close_guard]") {
    // RLIMIT_NOFILE at the library socket's number: dup3 onto it fails with EBADF. The guard falls
    // back to shutdown(SHUT_RDWR) on the library's socket and records refusal_failed + errno.
    const int rc = run_child(refusal_failed_resend_child);
    INFO("child result " << rc << " (" << kChildOk << " = every check held)");
    CHECK(rc == kChildOk);
}

TEST_CASE("close guard A-G7: the refusal socket cannot be put in place after a failed adopt: "
          "shutdown fallback, flagged, no byte",
          "[outbound_close_guard]") {
    const int rc = run_child(refusal_failed_adopt_child);
    INFO("child result " << rc << " (" << kChildOk << " = every check held)");
    CHECK(rc == kChildOk);
}

TEST_CASE("close guard A-G1: an unreserved guard that never adopted is ABORT_NOT_ADOPTED, never "
          "CLEAN",
          "[outbound_close_guard]") {
    // No socket was ever adopted: refused at once, no reading, no wait.
    const int rc = run_child(unreserved_unsettled_child);
    INFO("child result " << rc << " (" << kChildOk << " = every check held)");
    CHECK(rc == kChildOk);
}

TEST_CASE("close guard R-a: a replacement for a socket that never connected is taken, with RST "
          "linger on the earlier dup",
          "[outbound_close_guard]") {
    // Review 3: the earlier dup is never drained out by the kernel after the return. Since A-G4 a
    // replacement is taken only when the earlier socket never connected, so no peer can see the
    // RST; the linger is on the socket, and the test still holds the library's descriptor to read
    // it.
    OwnedFd a{make_tcp_socket()};
    OwnedFd b{make_tcp_socket()};
    ReleaseRecord r;
    {
        CloseGuard g(r);
        REQUIRE(g.adopt(a.fd));
        CHECK(linger_of(a.fd).l_onoff == 0);
        REQUIRE(g.adopt(b.fd));
        const linger lg = linger_of(a.fd);
        CHECK(lg.l_onoff == 1);
        CHECK(lg.l_linger == 0);
        CHECK(linger_of(b.fd).l_onoff ==
              0); // the new socket is the guard's now, set at its release
    }
    CHECK(r.replaced_abortive == 1);
    CHECK(r.adopted);
    CHECK_FALSE(r.resend_refused);
    CHECK_FALSE(r.adopt_failed);
    CHECK(linger_of(b.fd).l_onoff == 1); // the release of the last dup is abortive
}

TEST_CASE("close guard A-G4: a first socket whose connect was refused is replaced",
          "[outbound_close_guard]") {
    // The first address refused the connection (the socket reads CLOSE and has no peer): the
    // request did not leave, so the library may try the next address.
    OwnedFd holder{make_tcp_socket()}; // bound, not listening: connect is refused
    const sockaddr_in any = loopback(0);
    REQUIRE(::bind(holder.fd, as_sockaddr(any), sizeof any) == 0);
    const sockaddr_in to = loopback(bound_port(holder.fd));
    OwnedFd a{make_tcp_socket()};
    OwnedFd b{make_tcp_socket()};
    ReleaseRecord r;
    bool second = false;
    {
        CloseGuard g(r);
        REQUIRE(g.adopt(a.fd));
        REQUIRE(::connect(a.fd, as_sockaddr(to), sizeof to) != 0);
        second = g.adopt(b.fd);
    }
    CHECK(second);
    CHECK(r.replaced_abortive == 1);
    CHECK_FALSE(r.resend_refused);
    CHECK_FALSE(r.adopt_failed);
}

TEST_CASE("close guard A-G4: a replacement for a connected socket is refused, and the library's "
          "socket cannot connect",
          "[outbound_close_guard]") {
    // The first socket reached its peer, so the request may have left: a second connection must
    // not carry it (a resend). The refusal is not an adopt failure, it is recorded on its own, and
    // it is sticky.
    Conn a;
    const Listener lst = make_listener(0);
    OwnedFd l{lst.fd};
    OwnedFd later{make_tcp_socket()};
    OwnedFd third{make_tcp_socket()};
    ReleaseRecord r;
    CleanDecision d;
    bool second = true;
    bool third_ok = true;
    int later_connect = 0;
    {
        CloseGuard g(r);
        REQUIRE(g.adopt(a.c));
        a.close_client(); // the guard's dup holds the connected socket
        second = g.adopt(later.fd);
        const sockaddr_in to = loopback(lst.port);
        later_connect = ::connect(later.fd, as_sockaddr(to), sizeof to);
        third_ok = g.adopt(third.fd);
        d = g.mark_clean(ok_params(kDrainFloor));
    }
    pollfd lp{l.fd, POLLIN, 0}; // nothing connected to the listener
    const int pending = ::poll(&lp, 1, 0);
    CHECK_FALSE(second);
    CHECK(later_connect != 0); // refused: its connect fails
    CHECK(pending == 0);
    CHECK_FALSE(third_ok); // sticky
    CHECK(r.resend_refused);
    CHECK_FALSE(r.refusal_failed); // the refusal socket went in place: no fallback
    CHECK_FALSE(r.adopt_failed);   // distinct from a failed adopt
    CHECK(r.adopted);
    CHECK(r.replaced_abortive == 0);
    CHECK_FALSE(d.clean());
    CHECK(d.reason == CleanReason::AbortAdoptFailed); // every later decision is ABORT
    CHECK(r.abortive);
    CHECK(peer_end(a.s, kPeerWait) == "RST"); // the connected socket is released with RST
}

TEST_CASE("close guard A-G4: the refusal is a latch: a first connection that is reset later does "
          "not reopen the door",
          "[outbound_close_guard]") {
    // A reset connection reads CLOSE and has no peer, which `getpeername` answers like a socket
    // that never connected. Once a replacement was refused the refusal is sticky, so the answer is
    // not asked again.
    Conn a;
    OwnedFd later{make_tcp_socket()};
    OwnedFd third{make_tcp_socket()};
    ReleaseRecord r;
    bool second = true;
    bool third_ok = true;
    int state = -1;
    {
        CloseGuard g(r);
        REQUIRE(g.adopt(a.c));
        a.close_client();
        second = g.adopt(later.fd);
        const linger rst{1, 0};
        ::setsockopt(a.s, SOL_SOCKET, SO_LINGER, &rst, sizeof rst);
        ::close(a.s); // the peer resets the connection
        a.s = -1;
        for (int i = 0; i < 5000 && state != TCP_CLOSE; ++i) {
            state = read_unacked_payload(g.fd()).state;
            if (state != TCP_CLOSE)
                std::this_thread::sleep_for(1ms);
        }
        third_ok = g.adopt(third.fd);
    }
    CHECK_FALSE(second);
    CHECK(state == TCP_CLOSE); // the case did create the reset connection
    CHECK_FALSE(third_ok);
    CHECK(r.resend_refused);
    CHECK(r.replaced_abortive == 0);
}

TEST_CASE("close guard A-G4: when the earlier socket cannot be asked, the replacement is refused",
          "[outbound_close_guard]") {
    // Fail closed: any getpeername failure other than ENOTCONN refuses. A descriptor that is not a
    // socket (ENOTSOCK) stands in for "the answer is unknown".
    OwnedFd dn{::open("/dev/null", O_RDONLY | O_CLOEXEC)};
    REQUIRE(dn.fd >= 0);
    OwnedFd later{make_tcp_socket()};
    ReleaseRecord r;
    bool second = true;
    {
        CloseGuard g(r);
        REQUIRE(g.adopt(dn.fd)); // dup3 of any descriptor works
        second = g.adopt(later.fd);
    }
    CHECK_FALSE(second);
    CHECK(r.resend_refused);
    CHECK_FALSE(r.adopt_failed);
}

TEST_CASE(
    "close guard A-G4: mark_request_written refuses every later adopt, even a never-connected "
    "first socket's replacement",
    "[outbound_close_guard]") {
    {
        OwnedFd a{make_tcp_socket()};
        OwnedFd b{make_tcp_socket()};
        const Listener lst = make_listener(0);
        OwnedFd l{lst.fd};
        ReleaseRecord r;
        bool second = true;
        int connect_rc = 0;
        {
            CloseGuard g(r);
            REQUIRE(g.adopt(a.fd));   // never connected: a replacement would be taken...
            g.mark_request_written(); // ...but the request may have left
            second = g.adopt(b.fd);
            const sockaddr_in to = loopback(lst.port);
            connect_rc = ::connect(b.fd, as_sockaddr(to), sizeof to);
        }
        pollfd lp{l.fd, POLLIN, 0};
        CHECK_FALSE(second);
        CHECK(connect_rc != 0);
        CHECK(::poll(&lp, 1, 0) == 0);
        CHECK(r.resend_refused);
        CHECK_FALSE(r.adopt_failed);
        CHECK(r.replaced_abortive == 0);
    }
    {
        // Before any adopt: the first socket is refused too.
        OwnedFd a{make_tcp_socket()};
        ReleaseRecord r;
        bool first = true;
        CleanDecision d;
        {
            CloseGuard g(r);
            g.mark_request_written();
            first = g.adopt(a.fd);
            d = g.mark_clean(ok_params(kDrainFloor));
        }
        CHECK_FALSE(first);
        CHECK(r.resend_refused);
        CHECK_FALSE(r.adopted);
        CHECK_FALSE(d.clean());
        CHECK(d.reason == CleanReason::AbortAdoptFailed);
    }
}

TEST_CASE("close guard A-G6: an incomplete response is never CLEAN: refused at once, with RST",
          "[outbound_close_guard]") {
    const auto run = [](const DrainParams& p, ReleaseRecord& r) {
        Conn c;
        {
            CloseGuard g(r);
            REQUIRE(g.adopt(c.c));
            c.close_client();
            (void)g.mark_clean(p);
        }
        return peer_end(c.s, kPeerWait);
    };
    ReleaseRecord r1, r2, r3, r4;
    auto p1 = ok_params(kDrainFloor);
    p1.response_complete = false;
    const std::string e1 = run(p1, r1);
    // The default claims nothing: a caller that never sets the field is refused.
    DrainParams p2;
    p2.send_ok = true;
    p2.body_handed = true;
    p2.hard_end = far_end();
    const std::string e2 = run(p2, r2);
    // Check order: send_ok, then response_complete, then body_handed.
    auto p3 = ok_params(kDrainFloor);
    p3.send_ok = false;
    p3.response_complete = false;
    (void)run(p3, r3);
    auto p4 = ok_params(kDrainFloor);
    p4.response_complete = false;
    p4.body_handed = false;
    (void)run(p4, r4);
    CHECK(r1.decision.reason == CleanReason::AbortResponseIncomplete);
    CHECK(clean_reason_name(r1.decision.reason) == "ABORT_RESPONSE_INCOMPLETE");
    CHECK(r1.decision.wait_polls == 0); // refused at once, nothing is read
    CHECK_FALSE(r1.decision.clean());
    CHECK(r1.abortive);
    CHECK(e1 == "RST");
    CHECK(r2.decision.reason == CleanReason::AbortResponseIncomplete);
    CHECK(e2 == "RST");
    CHECK(r3.decision.reason == CleanReason::AbortSendFailed);
    CHECK(r4.decision.reason == CleanReason::AbortResponseIncomplete);
}

TEST_CASE("close guard S2: a failed adopt is sticky: a later socket is refused too",
          "[outbound_close_guard]") {
    // Spec A-S2: once adopt has failed, no later adopt on the guard may succeed, or a connection
    // could carry the request while adopt_failed (-> not_sent) is set.
    const Listener lst = make_listener(0);
    OwnedFd l{lst.fd};
    const int port = lst.port;
    ReleaseRecord r;
    CleanDecision d;
    int later_connect = 0;
    bool later_adopt = true;
    {
        CloseGuard g(r);
        REQUIRE(g.reserved());
        CHECK_FALSE(g.adopt(-1)); // not a descriptor: the dup fails
        CHECK(r.adopt_failed);
        OwnedFd later{::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0)};
        REQUIRE(later.fd >= 0);
        later_adopt = g.adopt(later.fd); // a good socket, after the failure
        const sockaddr_in to = loopback(port);
        later_connect = ::connect(later.fd, as_sockaddr(to), sizeof to);
        later.reset();
        d = g.mark_clean(ok_params(kDrainFloor));
    }
    l.reset();
    CHECK_FALSE(later_adopt);
    CHECK(later_connect != 0); // refused: its connect fails
    CHECK_FALSE(r.adopted);
    CHECK(r.adopt_failed);
    CHECK(d.reason == CleanReason::AbortAdoptFailed);
}

TEST_CASE("close guard S2: a failed replacement is not counted as a replaced attempt",
          "[outbound_close_guard]") {
    // The earlier dup is only replaced when the dup of the new socket succeeds. The first socket
    // never connected, so the replacement passes the resend check (A-G4) and fails at the dup.
    OwnedFd a{make_tcp_socket()};
    ReleaseRecord r;
    {
        CloseGuard g(r);
        REQUIRE(g.adopt(a.fd));
        CHECK_FALSE(g.adopt(-1));
        CHECK(linger_of(a.fd).l_onoff == 1); // the earlier attempt's dup is released with RST
    }
    CHECK(r.adopted);
    CHECK(r.adopt_failed);
    CHECK_FALSE(r.resend_refused);
    CHECK(r.replaced_abortive == 0);
}

TEST_CASE("close guard S8: the guard's dup is close-on-exec after every adopt",
          "[outbound_close_guard]") {
    // dup3(O_CLOEXEC): a forked child must not inherit the socket and hold the RST back.
    OwnedFd a{make_tcp_socket()};
    OwnedFd b{make_tcp_socket()};
    ReleaseRecord r;
    CloseGuard g(r);
    CHECK(is_cloexec(g.fd())); // the reservation
    REQUIRE(g.adopt(a.fd));
    CHECK(is_cloexec(g.fd()));
    REQUIRE(g.adopt(b.fd)); // a never connected: the replacement is taken (A-G4)
    CHECK(is_cloexec(g.fd()));
}

TEST_CASE("close guard A-G1: a guard that never adopted is ABORT_NOT_ADOPTED and closes only its "
          "reserved descriptor",
          "[outbound_close_guard]") {
    ReleaseRecord r;
    int reserved_no = -1;
    CleanDecision d;
    {
        CloseGuard g(r);
        reserved_no = g.fd();
        REQUIRE(reserved_no >= 0);
        d = g.mark_clean(ok_params(kDrainFloor));
    }
    // A-G1: a guard that never adopted a socket cannot vouch for any connection: never CLEAN.
    CHECK(d.reason == CleanReason::AbortNotAdopted);
    CHECK_FALSE(d.clean());
    CHECK(d.wait_polls == 0); // refused at once, nothing is read
    CHECK(r.decision.reason == CleanReason::AbortNotAdopted);
    CHECK(r.released);
    CHECK_FALSE(r.adopted);
    CHECK_FALSE(r.abortive);
    CHECK(r.lib_fd == LibFdState::NotAdopted);
    CHECK(::fcntl(reserved_no, F_GETFD) == -1); // the reserved descriptor was closed
}

// ---------------------------------------------------------------------------------------------
// Behaviour 5: no way to read or change the call's outcome.

TEST_CASE("close guard B5: the API carries only the guard's own values", "[outbound_close_guard]") {
    STATIC_REQUIRE(std::is_same_v<decltype(&CloseGuard::mark_clean),
                                  CleanDecision (CloseGuard::*)(const DrainParams&) noexcept>);
    STATIC_REQUIRE(std::is_same_v<decltype(&CloseGuard::mark_request_written),
                                  void (CloseGuard::*)() noexcept>);
    STATIC_REQUIRE(std::is_trivially_copyable_v<DrainParams>);
    STATIC_REQUIRE(std::is_trivially_copyable_v<CleanDecision>);
    STATIC_REQUIRE(std::is_trivially_copyable_v<ReleaseRecord>);
    STATIC_REQUIRE_FALSE(std::is_copy_constructible_v<CloseGuard>);
    STATIC_REQUIRE_FALSE(std::is_move_constructible_v<CloseGuard>);
    STATIC_REQUIRE(std::is_nothrow_destructible_v<CloseGuard>);
    // The only constructor takes the guard's own record.
    STATIC_REQUIRE(std::is_constructible_v<CloseGuard, ReleaseRecord&>);
    STATIC_REQUIRE_FALSE(std::is_default_constructible_v<CloseGuard>);
    // DrainParams is exactly the three facts send() and the response fixed and the two times.
    const DrainParams p{.send_ok = true,
                        .response_complete = true,
                        .body_handed = false,
                        .d_drain = 7ms,
                        .hard_end = Clock::time_point{}};
    CHECK(p.send_ok);
    CHECK(p.response_complete);
    CHECK_FALSE(p.body_handed);
    // A-G6: fail closed. A default DrainParams claims nothing.
    const DrainParams none{};
    CHECK_FALSE(none.send_ok);
    CHECK_FALSE(none.response_complete);
    CHECK_FALSE(none.body_handed);
}

TEST_CASE("close guard B5: the header names no outcome or library type", "[outbound_close_guard]") {
    const std::string code = header_code_without_comments();
    for (const char* banned : {"outbound_send_outcome", "outbound_transport", "httplib",
                               "SendFacts", "SendResult", "SendOutcome", "OutcomeReason"}) {
        INFO("banned token: " << banned);
        CHECK(code.find(banned) == std::string::npos);
    }
}

TEST_CASE("close guard: reason codes keep the spike's names", "[outbound_close_guard]") {
    CHECK(clean_reason_name(CleanReason::CleanImmediate) == "CLEAN_IMMEDIATE");
    CHECK(clean_reason_name(CleanReason::CleanAfterWait) == "CLEAN_AFTER_WAIT");
    CHECK(clean_reason_name(CleanReason::AbortUnackedTimeout) == "ABORT_UNACKED_TIMEOUT");
    CHECK(clean_reason_name(CleanReason::AbortUnsettled) == "ABORT_UNSETTLED");
    CHECK(clean_reason_name(CleanReason::AbortRecvqOverCap) == "ABORT_RECVQ_OVER_CAP");
    CHECK(clean_reason_name(CleanReason::AbortSendFailed) == "ABORT_SEND_FAILED");
    CHECK(clean_reason_name(CleanReason::AbortBodyNotHanded) == "ABORT_BODY_NOT_HANDED");
    CHECK(clean_reason_name(CleanReason::NotMarked) == "ABORT_NOT_MARKED");
    CHECK(clean_reason_name(CleanReason::AbortAdoptFailed) == "ABORT_ADOPT_FAILED");
    CHECK(clean_reason_name(CleanReason::AbortNotAdopted) == "ABORT_NOT_ADOPTED");
    CHECK(clean_reason_name(CleanReason::AbortResponseIncomplete) == "ABORT_RESPONSE_INCOMPLETE");
    CHECK(annotation_name(ReleaseAnnotation::None) == "NONE");
    CHECK(is_clean(CleanReason::CleanImmediate));
    CHECK(is_clean(CleanReason::CleanAfterWait));
    for (int i = 0; i < static_cast<int>(CleanReason::kCount); ++i) {
        const auto rr = static_cast<CleanReason>(i);
        if (rr != CleanReason::CleanImmediate && rr != CleanReason::CleanAfterWait) {
            INFO("reason " << i);
            CHECK_FALSE(is_clean(rr));
        }
    }
}

// ---------------------------------------------------------------------------------------------
// J.8 through httplib: 204 and HEAD (response_handler is not called for either). Compiled out
// under TSan (#2504, see the top of the file).

#ifndef YUZU_TSAN_BUILD

namespace {

/// Joins the fake server's thread and then closes the connection it accepted, on every exit of
/// the scope that owns them (a joinable std::thread destructed without join calls terminate).
struct ServerThreadGuard {
    std::thread& th;
    std::atomic<int>& fd;
    ServerThreadGuard(std::thread& t, std::atomic<int>& f) noexcept : th(t), fd(f) {}
    ServerThreadGuard(const ServerThreadGuard&) = delete;
    ServerThreadGuard& operator=(const ServerThreadGuard&) = delete;
    ~ServerThreadGuard() {
        if (th.joinable())
            th.join();
        const int s = fd.exchange(-1);
        if (s >= 0)
            ::close(s);
    }
};

struct HttpOutcome {
    bool ret = false;
    bool handler_called = false;
    bool body_handed = false;
    std::string peer;
    ReleaseRecord rec;
};

/// One request through httplib with the guard adopted in set_socket_options and released with
/// `release([&] { client.reset(); })`, the shape the transport (next PR) is to use. The fake server
/// answers 204 (POST) or 200 with Content-Length 5 (HEAD); `early` answers before reading the body
/// and keeps the connection open.
HttpOutcome http_case(const char* method, std::size_t body, bool early) {
    ignore_sigpipe();
    const Listener lst = make_listener(early ? 4096 : 0);
    const OwnedFd lsn{lst.fd};
    const int l = lst.fd;
    const int port = lst.port;
    std::atomic<int> srv_fd{-1};
    std::thread st([&] {
        // Bounded: a client that never connects (the guard refused it) must fail the case by
        // its checks, not hang here in accept(). A real connect on loopback is ready at once.
        pollfd pf{l, POLLIN, 0};
        const int ready = ::poll(&pf, 1, kAcceptWaitMs);
        const int s = ready > 0 ? ::accept(l, nullptr, nullptr) : -1;
        srv_fd = s;
        if (s < 0)
            return;
        std::string buf;
        char b[4096];
        while (buf.find("\r\n\r\n") == std::string::npos) {
            const ssize_t n = ::recv(s, b, sizeof b, 0);
            if (n <= 0)
                return;
            buf.append(b, static_cast<std::size_t>(n));
        }
        std::size_t cl = 0;
        const auto at = buf.find("Content-Length: ");
        if (at != std::string::npos)
            cl = std::strtoull(buf.c_str() + at + 16, nullptr, 10);
        std::size_t got = buf.size() - (buf.find("\r\n\r\n") + 4);
        if (!early)
            while (got < cl) {
                const ssize_t n = ::recv(s, b, sizeof b, 0);
                if (n <= 0)
                    break;
                got += static_cast<std::size_t>(n);
            }
        const std::string resp =
            std::strcmp(method, "HEAD") == 0
                ? "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\n"
                : "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";
        ::send(s, resp.data(), resp.size(), MSG_NOSIGNAL);
        if (!early)
            ::shutdown(s, SHUT_WR);
    });
    // Declared right after the thread, so it destructs first on any exit (also a throw from the
    // client or a REQUIRE): joins the server thread, then closes the connection it accepted. The
    // thread ends on its own: its accept is bounded by kAcceptWaitMs and its recv returns 0 or an
    // error once the client side is closed.
    const ServerThreadGuard server_guard{st, srv_fd};
    HttpOutcome out;
    {
        CloseGuard g(out.rec);
        std::optional<httplib::Client> cli;
        cli.emplace("127.0.0.1", port);
        cli->set_keep_alive(false);
        cli->set_read_timeout(2, 0);
        cli->set_write_timeout(2, 0);
        cli->set_socket_options([&](socket_t sock) {
            if (early) {
                const int v = 1 << 20;
                ::setsockopt(sock, SOL_SOCKET, SO_SNDBUF, &v, sizeof v);
            }
            (void)g.adopt(sock);
        });
        httplib::Request req;
        req.method = method;
        req.path = "/close-guard";
        req.body.assign(body, 'x');
        req.set_header("Expect", ""); // S8 (E2): Expect off, as the outbound transport sends
        std::size_t up_max = 0;
        req.upload_progress = [&](std::size_t w, std::size_t) {
            up_max = w;
            return true;
        };
        req.response_handler = [&](const httplib::Response&) {
            out.handler_called = true;
            return true;
        };
        httplib::Response res;
        httplib::Error err = httplib::Error::Success;
        out.ret = cli->send(req, res, err);
        out.body_handed = up_max == body;
        if (out.ret) {
            // The test plays the transport: a returned send with a received response is complete.
            auto p = ok_params(kLongDrain);
            p.send_ok = out.ret;
            p.response_complete = out.ret;
            p.body_handed = out.body_handed;
            (void)g.mark_clean(p);
        }
        g.release([&]() noexcept { cli.reset(); });
    }
    st.join();
    out.peer = srv_fd >= 0 ? peer_end(srv_fd, kPeerWait) : "none";
    return out; // server_guard closes the accepted connection, then `lsn` the listener
}

} // namespace

TEST_CASE("close guard J.8: 204 after the whole request is CLEAN and ends with FIN",
          "[outbound_close_guard]") {
    const HttpOutcome o = http_case("POST", 512, false);
    INFO("reason " << clean_reason_name(o.rec.decision.reason) << " peer " << o.peer);
    CHECK(o.ret);
    CHECK_FALSE(o.handler_called);
    CHECK(o.body_handed);
    CHECK(o.rec.decision.at_mark.value == 0);
    CHECK(o.rec.decision.clean());
    CHECK(o.rec.lib_fd == LibFdState::Closed);
    CHECK(o.peer == "FIN");
}

TEST_CASE("close guard J.8: HEAD is CLEAN and ends with FIN", "[outbound_close_guard]") {
    const HttpOutcome o = http_case("HEAD", 0, false);
    INFO("reason " << clean_reason_name(o.rec.decision.reason) << " peer " << o.peer);
    CHECK(o.ret);
    CHECK_FALSE(o.handler_called);
    CHECK(o.rec.decision.clean());
    CHECK(o.rec.lib_fd == LibFdState::Closed);
    CHECK(o.peer == "FIN");
}

TEST_CASE("close guard J.8: an early 204 with body bytes unacknowledged is RST",
          "[outbound_close_guard]") {
    // 64 KiB against the fake server's 4096-byte receive buffer is unacknowledged at the final; a
    // body of 256 KiB would also need a send buffer that large, or send() blocks (N9).
    const HttpOutcome o = http_case("POST", 64 * 1024, true);
    INFO("reason " << clean_reason_name(o.rec.decision.reason) << " unacked at mark "
                   << o.rec.decision.at_mark.value << " peer " << o.peer);
    CHECK(o.ret);
    CHECK(o.body_handed);
    CHECK(o.rec.decision.at_mark.value > 0);
    CHECK(o.rec.decision.reason == CleanReason::AbortUnackedTimeout);
    CHECK(o.rec.abortive);
    CHECK(o.rec.lib_fd == LibFdState::Closed);
    CHECK(o.peer == "RST");
}

#endif // !YUZU_TSAN_BUILD
