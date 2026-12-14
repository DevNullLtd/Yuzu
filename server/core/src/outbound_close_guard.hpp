#pragma once

/// @file outbound_close_guard.hpp
/// The close guard of the outbound transport (spike rule S13; spike-plan §0 J.S and §7), added
/// before the transport itself. Port of the pre-merge spike's S13 close guard.
/// Linux only (the server is, ADR-0035).
///
/// WHAT IT DECIDES. Only how the connection's socket is released: a normal close (FIN) or an
/// abortive one (`SO_LINGER {1, 0}`: the kernel discards the send queue and sends RST). It never
/// reads or changes the call's outcome: its inputs are three booleans (`send_ok`,
/// `response_complete`, `body_handed`) and two times, its outputs are its own `CleanDecision` and
/// `ReleaseRecord`, and this header includes no outcome or library type.
///
/// RULES (spike-plan §0 J.S).
///  - J.1 / J.4 RAII. The guard starts not-CLEAN. The release happens in the destructor (or in
///    `release`). If a socket was adopted, the release is abortive on every path that did not call
///    `mark_clean` with a CLEAN result, exceptions and early returns included. If none was
///    adopted there is nothing to abort: the record shows `abortive == false`. The decision is
///    never CLEAN either way.
///  - J.2 / J.2-A1. `mark_clean` is the success path's only call. It refuses at once when `send()`
///    did not return true, the response is not complete (A-G6) or the whole body was not handed to
///    the library; the reason is the first check that fails: `AbortSendFailed`,
///    `AbortResponseIncomplete`, `AbortBodyNotHanded`, then `AbortAdoptFailed` (a failed or refused
///    adopt), and `AbortNotAdopted` only when no socket was adopted and those checks pass. If
///    `mark_clean` never ran the reason is `NotMarked`. Otherwise it WAITS for
///    the FIN-aware unacknowledged payload (J.3) to reach 0, on one deadline that the J.6 drain
///    then shares; settles; and judges every condition ONCE, the receive queue (SIOCINQ, at most
///    `kRecvDrainCap`) included.
///  - LATCH (review 3 S2). The first `mark_clean` decides. A later call returns that decision and
///    re-arms nothing: no second wait, no new deadline, no change of release.
///  - J.3. unacked payload = SIOCOUTQ - fin_outstanding, where fin_outstanding is 1 only in
///    FIN_WAIT1, CLOSING and LAST_ACK. Read TCP_INFO, SIOCOUTQ, TCP_INFO; retried (bounded) when
///    the state moved; unsettled is never CLEAN. Never connected (not a TCP socket, SYN_SENT,
///    CLOSE) reads 0. TLS records count as payload.
///  - J.5 ORDER. SO_LINGER belongs to the socket and acts at its LAST close, so the library's fd
///    must be closed before the guard's dup is. The order the transport is to follow:
///    join the watchdog (it must never cut during the wait), record the outcome, `mark_clean`
///    (success only), then `release(close_library)`, where `close_library` destroys the client.
///    `release` runs it first and only then releases the dup, so the order cannot be inverted at
///    the call site.
///    Every release records whether the library's fd still named the same socket (`LibFdState`).
///    The destructor-only path (an exception) cannot call the library; declare the guard BEFORE
///    the client so the client is destroyed first; the record then shows `library_close_called ==
///    false` and the `lib_fd` state.
///  - J.6. A CLEAN release drains the receive queue (at most `kRecvDrainCap`) until the peer's
///    FIN, an RST, or the shared deadline, then closes normally.
///  - J.7. The decision is taken once. The release-time queue is recorded, never used to re-decide.
///  - KNOWN LIMIT (review 3 N1). httplib 0.59.0 shuts the socket down with SHUT_RDWR before it
///    closes it, so peer data arriving after that (typically the server's TLS close_notify) draws
///    a kernel RST that the drain cannot prevent. Accepted and classified: the release records the
///    annotation `RST_AFTER_CLEAN`; the decision stays CLEAN and it is never an error.
///
/// THE WAIT IS BOUNDED. `mark_clean`'s deadline is now + `bounded_drain(d_drain, now, hard_end)`:
/// the caller's D_drain clamped to [`kDrainFloor`, `kDrainCeiling`], then cut so the guard aims to
/// finish `kReturnMargin` before `hard_end` (the caller passes D + 500 ms), and never negative.
/// The wait and the drain aim to end by that deadline. Each checks the clock once per round of
/// about 1 ms, so they can overshoot it by about one round plus scheduling delay; and the drain
/// starts when the caller calls `release`, which may already be past the deadline, and still runs
/// one pass.
///
/// RESERVED DESCRIPTORS (A-G3). The constructor reserves two descriptors: `/dev/null`, so taking
/// the dup with `dup3` onto it cannot fail with EMFILE, and an AF_UNIX socket for the refusal. If
/// either cannot be made the guard is NOT READY: `reserved()` is false (and `ReleaseRecord::
/// reserved`), nothing is held, and no exception is thrown. Check `reserved()` BEFORE constructing
/// any client and treat false as not sent (NotSent / LocalResourceUnavailable): no client, no
/// connection, no byte. `adopt` on a guard that is not ready returns false and is sticky, but it
/// has nothing to put under the library's socket, so it cannot stop a connect: the check above is
/// the contract.
/// A ready guard whose `adopt` fails (the dup onto the reservation) fails closed and `adopt`
/// returns false: the library's socket is replaced by a `dup3` of the refusal socket, so its
/// connect fails (the spike's M4 refusal). That needs no new descriptor, so exhaustion cannot make
/// it fail for want of one. A failed adopt is sticky: every later adopt on the guard is refused
/// too (spec A-S2). The refusal works only on a ready guard (`reserved()` true); on a guard that
/// is not ready nothing is refused, so the caller must have built no client.
/// LAST RESORT (A-G7). The result of that `dup3` is checked (EINTR is retried). It can still fail,
/// e.g. with EBADF if RLIMIT_NOFILE is lowered to or below the library's descriptor number, or on
/// the kernel's EBUSY race. Then the guard calls `shutdown(library_socket, SHUT_RDWR)` on the
/// library's socket and records `ReleaseRecord::refusal_failed` and `refusal_errno`. The shutdown
/// is not a refusal of the connect: on the kernel this was written on (Linux 7.0) the library's
/// connect can still complete (the peer then sees a connection and no byte, and no FIN while the
/// library holds the socket), and the first send on it fails with EPIPE. The guard cannot know
/// that the shutdown took effect (its result is not checked). The refusal socket stays the normal
/// path; the fallback is for the case it cannot be used.
///
/// THREADS (A-G2, A-G5). The request thread calls every member except `cut()`. The watchdog calls
/// `cut()` from its own thread and never `fd()`: the descriptor number is not lent to other
/// threads. `cut()`, `adopt()` and the close in `release_impl()` take one mutex, so while the guard
/// is alive a cut never reaches a closed or reused number: after the close, or before an adopt,
/// `cut()` does nothing. That is all the mutex guarantees. It does NOT make a cut safe against the
/// guard's destruction (the mutex dies with the guard), and a cut during the wait would make
/// `mark_clean`'s reading meaningless. THE RULE: the caller stops and JOINS the watchdog before
/// `mark_clean` and before the guard is destroyed (and so before `release`). A `cut()` that is
/// still running, or starts, during or after the guard's destruction is undefined behaviour.
///
/// NO RESEND (A-G4). A guard must refuse any socket once the request may have left. `adopt` takes a
/// REPLACEMENT only when `getpeername` on the guard's dup of the earlier socket fails with
/// ENOTCONN; a connected socket, or any other `getpeername` failure, makes it refuse the new
/// socket and latch (fail closed). A connection the peer reset also reads ENOTCONN, so that test
/// does not show the request never left. The caller closes that case: the request thread must call
/// `mark_request_written()` before any request byte can be on the wire; after it every adopt is
/// refused. A refusal sets `ReleaseRecord::resend_refused` (distinct from `adopt_failed`) and
/// every later decision is ABORT. The refusal never yields "not sent": the request facts already
/// say the request was sent, and the classifier is unchanged for this.

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <mutex>
#include <string_view>
#include <thread>
#include <type_traits>

#include <fcntl.h>
#include <linux/sockios.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

namespace yuzu::server::outbound {

/// Receive-queue bytes a CLEAN release may drain (J.6). More than this at the decision is ABORT:
/// the close would draw a kernel RST anyway.
inline constexpr long kRecvDrainCap = 64L * 1024;

/// D_drain bounds. The caller supplies D_drain (expected RTT + 200 ms, J.2-A1; default 250 ms).
///  - floor 50 ms: the only value the spike validated (loopback, Stage 2).
///  - ceiling 1000 ms: an RTT of up to 800 ms; past that a CLEAN release is not worth the wait.
///  - margin 50 ms: what the guard leaves before the caller's hard end (D + 500 ms, EC2) for the
///    rest of the return path.
inline constexpr std::chrono::milliseconds kDrainFloor{50};
inline constexpr std::chrono::milliseconds kDrainDefault{250};
inline constexpr std::chrono::milliseconds kDrainCeiling{1000};
inline constexpr std::chrono::milliseconds kReturnMargin{50};

/// J.3 settle retries.
inline constexpr int kUnackedSettleTries = 5;

/// D_drain clamped to [kDrainFloor, kDrainCeiling].
[[nodiscard]] constexpr std::chrono::milliseconds
clamp_drain(std::chrono::milliseconds requested) noexcept {
    return std::clamp(requested, kDrainFloor, kDrainCeiling);
}

/// The budget `mark_clean` arms: min(clamp_drain(requested), hard_end - now - kReturnMargin),
/// never below 0. Accepted range: `hard_end` and `now` are real steady-clock readings a few
/// seconds apart (the caller's D + 500 ms). `time_point::min()` as "no deadline" would overflow the
/// subtraction; `max()` would not (the result is clamped), but a caller still passes a finite hard
/// end.
[[nodiscard]] constexpr std::chrono::milliseconds
bounded_drain(std::chrono::milliseconds requested, std::chrono::steady_clock::time_point now,
              std::chrono::steady_clock::time_point hard_end) noexcept {
    const auto left =
        std::chrono::duration_cast<std::chrono::milliseconds>(hard_end - now) - kReturnMargin;
    return std::max(std::chrono::milliseconds{0}, std::min(clamp_drain(requested), left));
}

/// Why the release is CLEAN or abortive (J.2-A1 (d); the spike's names, plus ABORT_ADOPT_FAILED).
enum class CleanReason : std::uint8_t {
    NotMarked,           ///< mark_clean never ran: the default (abortive if adopted)
    CleanImmediate,      ///< unacked 0 at the first poll
    CleanAfterWait,      ///< unacked reached 0 during the wait
    AbortUnackedTimeout, ///< payload still unacknowledged at the deadline
    AbortUnsettled,      ///< the J.3 reading did not settle
    AbortRecvqOverCap,   ///< receive queue over kRecvDrainCap
    AbortSendFailed,     ///< send() did not return true
    AbortBodyNotHanded,  ///< the whole body was not handed to the library
    AbortAdoptFailed,    ///< a socket of this request could not be guarded (adopt failed)
    AbortNotAdopted, ///< none adopted, and the earlier checks passed: no reading to vouch (A-G1)
    AbortResponseIncomplete, ///< the response is not complete: no CLEAN close (A-G6)
    kCount
};

[[nodiscard]] constexpr std::string_view clean_reason_name(CleanReason r) noexcept {
    switch (r) {
    case CleanReason::NotMarked:
        return "ABORT_NOT_MARKED";
    case CleanReason::CleanImmediate:
        return "CLEAN_IMMEDIATE";
    case CleanReason::CleanAfterWait:
        return "CLEAN_AFTER_WAIT";
    case CleanReason::AbortUnackedTimeout:
        return "ABORT_UNACKED_TIMEOUT";
    case CleanReason::AbortUnsettled:
        return "ABORT_UNSETTLED";
    case CleanReason::AbortRecvqOverCap:
        return "ABORT_RECVQ_OVER_CAP";
    case CleanReason::AbortSendFailed:
        return "ABORT_SEND_FAILED";
    case CleanReason::AbortBodyNotHanded:
        return "ABORT_BODY_NOT_HANDED";
    case CleanReason::AbortAdoptFailed:
        return "ABORT_ADOPT_FAILED";
    case CleanReason::AbortNotAdopted:
        return "ABORT_NOT_ADOPTED";
    case CleanReason::AbortResponseIncomplete:
        return "ABORT_RESPONSE_INCOMPLETE";
    case CleanReason::kCount:
        break;
    }
    return "UNKNOWN";
}

[[nodiscard]] constexpr bool is_clean(CleanReason r) noexcept {
    return r == CleanReason::CleanImmediate || r == CleanReason::CleanAfterWait;
}

/// How a CLEAN drain ended (J.6).
enum class DrainEnd : std::uint8_t { None, PeerClosed, Deadline, Cap, Error, RstObserved };

[[nodiscard]] constexpr std::string_view drain_end_name(DrainEnd e) noexcept {
    switch (e) {
    case DrainEnd::None:
        return "none";
    case DrainEnd::PeerClosed:
        return "peer_closed";
    case DrainEnd::Deadline:
        return "deadline";
    case DrainEnd::Cap:
        return "cap";
    case DrainEnd::Error:
        return "error";
    case DrainEnd::RstObserved:
        return "rst_observed";
    }
    return "unknown";
}

/// Annotation on a release; never changes the decision (the SHUT_RDWR known limit).
enum class ReleaseAnnotation : std::uint8_t { None, RstAfterClean };

[[nodiscard]] constexpr std::string_view annotation_name(ReleaseAnnotation a) noexcept {
    return a == ReleaseAnnotation::RstAfterClean ? "RST_AFTER_CLEAN" : "NONE";
}

/// J.5, per release: did the library's fd number still name the guarded socket?
enum class LibFdState : std::uint8_t {
    NotAdopted, ///< nothing was adopted
    Closed,     ///< closed, or the number now names another file: the dup was the last reference
    StillOpen,  ///< the library still held the socket: contract violation, the RST waits for it
};

/// J.3: one FIN-aware reading of a socket's send queue.
[[nodiscard]] constexpr int fin_outstanding(int tcp_state) noexcept {
    return (tcp_state == TCP_FIN_WAIT1 || tcp_state == TCP_CLOSING || tcp_state == TCP_LAST_ACK)
               ? 1
               : 0;
}

[[nodiscard]] constexpr bool never_connected(int tcp_state) noexcept {
    return tcp_state == TCP_SYN_SENT || tcp_state == TCP_CLOSE;
}

struct UnackedReading {
    long value = -1; ///< unacked payload bytes; -1 when not settled
    int state = -1;  ///< tcpi_state of the settled reading
    long outq = -1;  ///< raw SIOCOUTQ of the settled reading
    bool settled = false;
    bool no_socket = false; ///< not a TCP socket (nothing adopted)
    int tries = 0;
};

namespace close_guard_detail {

/// `tcpi_state` of the socket, or the errno of the failed `getsockopt` (EBADF, ENOTSOCK, ...).
[[nodiscard]] inline std::expected<int, int> tcp_state(int fd) noexcept {
    tcp_info ti{};
    socklen_t len = sizeof ti;
    if (::getsockopt(fd, IPPROTO_TCP, TCP_INFO, &ti, &len) != 0)
        return std::unexpected(errno);
    return static_cast<int>(ti.tcpi_state);
}

inline void set_linger_abort(int fd) noexcept {
    const linger lg{1, 0};
    (void)::setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
}

/// True when both numbers name the same open file (J.5).
[[nodiscard]] inline bool same_file(int a, int b) noexcept {
    struct stat sa {};
    struct stat sb {};
    if (a < 0 || b < 0 || ::fstat(a, &sa) != 0 || ::fstat(b, &sb) != 0)
        return false;
    return sa.st_ino == sb.st_ino && sa.st_dev == sb.st_dev;
}

/// A pending RST on the socket (consumes SO_ERROR).
[[nodiscard]] inline bool pending_reset(int fd) noexcept {
    int e = 0;
    socklen_t len = sizeof e;
    if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &len) != 0)
        return false;
    return e == ECONNRESET || e == EPIPE;
}

/// The spike's M4 refusal: put a copy of the guard's AF_UNIX refusal socket (made in the
/// constructor, A-G3) under the library's number so its connect fails. No new descriptor is
/// needed. The result of dup3 is checked (A-G7): on EINTR it is retried; on any other failure
/// (e.g. EBADF with RLIMIT_NOFILE at or below `library_socket`) the last resort runs,
/// `shutdown(library_socket, SHUT_RDWR)`, whose result is not checked: it returns ENOTCONN on an
/// unconnected socket, which is the expected case, but still marks the socket shut down. Observed
/// on the kernel this was written on (Linux 7.0): the library's connect then can still complete,
/// and its first send fails with EPIPE, so no byte reaches the peer. Returns the expected value
/// (void) when the refusal socket is in place, or when nothing was tried (no refusal socket: the
/// guard is not ready, so nothing is refused and the caller must have built no client);
/// otherwise the unexpected value is the errno of the failed dup3 (the shutdown fallback has
/// run).
[[nodiscard]] inline std::expected<void, int> refuse_connect(int refusal_socket,
                                                             int library_socket) noexcept {
    if (refusal_socket < 0)
        return {};
    int rc = -1;
    int err = 0;
    do {
        // dup3, not dup2 + fcntl: no inheritable window
        rc = ::dup3(refusal_socket, library_socket, O_CLOEXEC);
        err = errno; // read before anything else can change it
    } while (rc < 0 && err == EINTR);
    if (rc >= 0)
        return {};
    (void)::shutdown(library_socket, SHUT_RDWR);
    return std::unexpected(err);
}

} // namespace close_guard_detail

/// J.3 reading, settled with a bounded retry.
[[nodiscard]] inline UnackedReading
read_unacked_payload(int fd, int max_tries = kUnackedSettleTries) noexcept {
    UnackedReading u;
    for (int t = 1; t <= max_tries; ++t) {
        u.tries = t;
        const auto r1 = close_guard_detail::tcp_state(fd);
        if (!r1) {
            const int e1 = r1.error();
            if (e1 == ENOTSOCK || e1 == EOPNOTSUPP || e1 == ENOPROTOOPT) {
                u.no_socket = true;
                u.value = 0;
                u.settled = true;
            }
            return u; // EBADF or anything else: unsettled
        }
        const int s1 = *r1;
        int q = 0;
        if (::ioctl(fd, SIOCOUTQ, &q) != 0)
            return u;
        const auto r2 = close_guard_detail::tcp_state(fd);
        if (!r2 || *r2 != s1)
            continue; // the state moved (or the read failed) between the reads: retry
        u.state = s1;
        u.outq = q;
        if (never_connected(s1)) {
            u.value = 0;
            u.settled = true;
            return u;
        }
        const long v = static_cast<long>(q) - fin_outstanding(s1);
        if (v < 0)
            continue; // a FIN state with an empty queue: inconsistent pair, retry
        u.value = v;
        u.settled = true;
        return u;
    }
    u.value = -1;
    u.settled = false;
    return u;
}

/// Bytes waiting in the receive queue (SIOCINQ); -1 when the read fails (never CLEAN). A negative
/// descriptor (nothing reserved or adopted) has nothing queued: 0. That case is unsettled in the
/// J.3 reading first, so it is never CLEAN either.
[[nodiscard]] inline long recv_queue_bytes(int fd) noexcept {
    if (fd < 0)
        return 0;
    int v = 0;
    return ::ioctl(fd, SIOCINQ, &v) == 0 ? v : -1;
}

/// `mark_clean`'s inputs: facts `send()` already fixed, and the time budget. Values only.
struct DrainParams {
    bool send_ok = false; ///< send() returned true
    /// The classifier's response_complete(facts) (A-G6). False by default: fail closed.
    bool response_complete = false;
    bool body_handed = false; ///< upload progress reached the body size
    std::chrono::milliseconds d_drain = kDrainDefault;
    /// D + 500 ms. A default (epoch) value leaves no budget: nothing is waited for.
    std::chrono::steady_clock::time_point hard_end{};
};

/// The latched decision. The guard's own facts only.
struct CleanDecision {
    CleanReason reason = CleanReason::NotMarked;
    std::chrono::milliseconds d_drain_clamped{0}; ///< clamp_drain(requested)
    std::chrono::milliseconds budget{0};          ///< bounded_drain(...): what was armed
    std::chrono::microseconds wait{0};            ///< how long the wait took
    int wait_polls = 0;
    UnackedReading at_mark{};
    long recvq_at_mark = -1;
    /// When mark_clean started, and the deadline it left armed (marked_at + budget unless
    /// something re-armed it). For logs, and for tests that check values instead of wall clocks.
    std::chrono::steady_clock::time_point marked_at{};
    std::chrono::steady_clock::time_point deadline{};
    [[nodiscard]] constexpr bool clean() const noexcept { return is_clean(reason); }
};

/// What a release did, for logs. Written by the guard, which reads back `drained`,
/// `drain_ended` and `replaced_abortive` as its own state.
struct ReleaseRecord {
    CleanDecision decision{}; ///< copy of the latched decision
    bool reserved = false;    ///< both descriptors were reserved at construction (ready)
    bool adopted = false;
    /// An adopt failed closed. On a ready guard the refusal was attempted: see `refusal_failed`.
    bool adopt_failed = false;
    /// A socket was refused as a resend: the request may have left (A-G4). On a ready guard the
    /// refusal was attempted: see `refusal_failed`.
    bool resend_refused = false;
    /// The dup3 of the refusal socket over the library's socket failed (A-G7), so the guard fell
    /// back to `shutdown(SHUT_RDWR)` on it. Set on a ready guard only (a guard that is not ready
    /// tries no refusal); it comes with `adopt_failed` or `resend_refused`, never alone. Not set
    /// when the refusal went in place.
    bool refusal_failed = false;
    int refusal_errno = 0; ///< errno of that failed dup3 (the last one, if several refusals failed)
    int replaced_abortive = 0; ///< earlier dups given linger {1, 0} before the replacement (J.1)
    bool released = false;
    bool abortive = false;
    bool library_close_called = false; ///< release(close_library) ran the callback first
    LibFdState lib_fd = LibFdState::NotAdopted;
    UnackedReading at_release{}; ///< J.7: recorded only
    long drained = 0;
    std::chrono::microseconds drain_time{0};
    std::chrono::steady_clock::time_point drain_deadline{}; ///< the deadline the drain used
    std::chrono::steady_clock::time_point drain_ended{};    ///< when the drain stopped
    DrainEnd drain_end = DrainEnd::None;
    ReleaseAnnotation annotation = ReleaseAnnotation::None;
};

/// The guard is the RAII owner of its reserved descriptor (the destructor releases it; copy and
/// move are deleted), and the descriptor is a raw int and not a `ScopedFd` for two reasons:
///  1. The agent-side `ScopedFd` (agents/core/include/yuzu/agent/scoped_fd.hpp) is not reachable
///     from the server tree (an agent-side header of another build target, as the comments at
///     gateway_peer_pinset.cpp and legacy_sqlite_probe.hpp say), and `common/include/` takes no
///     I/O type. Server code in this tree keeps file-local owners instead.
///  2. The close comes at the end of `release_impl()`, after the at-release reading and the linger
///     or drain; only `fd_ = -1` and `record_.released` follow it, and `fd()` reads -1 after it.
///     `release(close_library)` closes the LIBRARY's fd first and this dup second (J.5), and `dup3`
///     re-targets this one number onto each library socket. A raw int keeps that whole sequence in
///     this class; it is a choice, not a claim that no owner type could be made to do it.
class CloseGuard {
public:
    /// `record` must outlive the guard; it is reset here.
    explicit CloseGuard(ReleaseRecord& record) noexcept
        : record_(record), fd_(::open("/dev/null", O_RDONLY | O_CLOEXEC)) {
        record_ = ReleaseRecord{};
        if (fd_ >= 0) {
            refusal_fd_ = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
            if (refusal_fd_ < 0) { // not ready: hold nothing (A-G3)
                ::close(fd_);
                fd_ = -1;
            }
        }
        record_.reserved = fd_ >= 0;
    }
    ~CloseGuard() { release_impl(); }

    CloseGuard(const CloseGuard&) = delete;
    CloseGuard& operator=(const CloseGuard&) = delete;
    CloseGuard(CloseGuard&&) = delete;
    CloseGuard& operator=(CloseGuard&&) = delete;

    /// False when the guard could not reserve its descriptors (A-G3): construct no client, the
    /// call is not sent (NotSent / LocalResourceUnavailable). Nothing is held then.
    [[nodiscard]] bool reserved() const noexcept { return fd_ >= 0; }

    /// The dup's number, for the request thread only (tests, logs). -1 after the release. Other
    /// threads use `cut()`: this number is not lent to them (A-G2).
    [[nodiscard]] int fd() const noexcept { return fd_; }

    /// The watchdog's cut (A-G2): `shutdown(SHUT_RDWR)` on the adopted socket, under the mutex
    /// shared with `adopt` and the close. Returns true when a shutdown was issued; false (a no-op)
    /// before an adopt and after the release. Safe from another thread while the guard lives; the
    /// caller joins that thread before the guard is destroyed (THREADS, A-G5). Needs SIGPIPE
    /// ignored process-wide, as the server's `httplib::Server` does: the next TLS write after the
    /// cut would otherwise kill the process.
    bool cut() noexcept {
        const std::lock_guard<std::mutex> lock(mu_);
        if (!adopted_ || fd_ < 0)
            return false;
        (void)::shutdown(fd_, SHUT_RDWR);
        return true;
    }

    /// The request thread's note that the request's first byte may now be on the wire (A-G4): from
    /// here on every `adopt` is refused. Call it before the first write, or when the header writer
    /// fires; it cannot be undone.
    void mark_request_written() noexcept {
        const std::lock_guard<std::mutex> lock(mu_); // against adopt() and cut()
        request_written_ = true;
    }

    /// httplib's `set_socket_options` callback: after socket(), before connect(). A second adopt
    /// (another address) is taken only when `getpeername` on the guard's dup of the earlier socket
    /// fails with ENOTCONN (A-G4) and the request was not marked written; a connection the peer
    /// reset also reads ENOTCONN, so `mark_request_written()` before any byte is what closes the
    /// resend case. A taken replacement first gives the earlier dup linger {1, 0} (J.1); that
    /// socket has no live connection, so no RST reaches a peer. Otherwise the new socket is refused
    /// as a resend (`ReleaseRecord::resend_refused`, STICKY, every later decision ABORT). On a
    /// failed dup the library's socket is refused (see RESERVED DESCRIPTORS above) and every later
    /// decision is ABORT. A failed adopt is STICKY (spec A-S2): every later adopt on this guard is
    /// refused too. A refusal is a `dup3` of the refusal socket over the library's socket
    /// (retried on EINTR). If that dup3 fails, the guard shuts the library's socket down instead
    /// and sets `ReleaseRecord::refusal_failed` (A-G7); `adopt` returns false either way. A refusal
    /// works only on a ready guard (`reserved()` true): on a guard that is not ready nothing is
    /// refused (no `refusal_failed` either), and the caller must have built no client.
    [[nodiscard]] bool adopt(int library_socket) noexcept {
        const std::lock_guard<std::mutex> lock(mu_); // against cut(): adopted_ and the dup target
        if (adopt_failed_ || resend_refused_) {
            refuse(library_socket);
            return false;
        }
        const bool replacing = adopted_ && fd_ >= 0;
        if (request_written_ || (replacing && !earlier_never_connected())) {
            resend_refused_ = true; // fail closed: the request may have left on the earlier socket
            record_.resend_refused = true;
            refuse(library_socket);
            return false;
        }
        // The earlier dup must carry the linger BEFORE the replacement closes it.
        if (replacing)
            close_guard_detail::set_linger_abort(fd_);
        int rc = -1;
        if (fd_ >= 0) {
            do {
                // dup3 makes the copy close-on-exec in the same call; the numbers always differ.
                rc = ::dup3(library_socket, fd_, O_CLOEXEC);
            } while (rc < 0 && errno == EINTR);
        }
        if (rc < 0) {
            adopt_failed_ = true;
            record_.adopt_failed = true;
            refuse(library_socket);
            return false;
        }
        if (replacing)
            ++record_.replaced_abortive;
        adopted_ = true;
        record_.adopted = true;
        lib_fd_ = library_socket;
        return true;
    }

    /// J.2 / J.2-A1, success path only. LATCHED: the first call decides; a later call (or a call
    /// after the release) returns the decision already taken and re-arms nothing.
    CleanDecision mark_clean(const DrainParams& p) noexcept {
        if (marked_ || released_)
            return decision_;
        marked_ = true;
        using Clock = std::chrono::steady_clock;
        const auto t0 = Clock::now();
        CleanDecision d;
        d.marked_at = t0;
        d.d_drain_clamped = clamp_drain(p.d_drain);
        d.budget = bounded_drain(p.d_drain, t0, p.hard_end);
        deadline_ = t0 + d.budget;
        if (!p.send_ok) {
            d.reason = CleanReason::AbortSendFailed;
            return latch(d);
        }
        if (!p.response_complete) { // A-G6: a CLEAN close needs a complete response
            d.reason = CleanReason::AbortResponseIncomplete;
            return latch(d);
        }
        if (!p.body_handed) {
            d.reason = CleanReason::AbortBodyNotHanded;
            return latch(d);
        }
        if (adopt_failed_ || resend_refused_) {
            d.reason = CleanReason::AbortAdoptFailed;
            return latch(d);
        }
        if (!adopted_) {
            // A-G1: nothing was adopted (the library's socket never reached `adopt`), so no reading
            // of ours describes the connection. A release reason like the others, never a CLEAN.
            d.reason = CleanReason::AbortNotAdopted;
            return latch(d);
        }
        bool waited = false;
        for (;;) {
            const UnackedReading u = read_unacked_payload(fd_);
            ++d.wait_polls;
            if (u.settled && u.value == 0)
                break;
            if (Clock::now() >= deadline_)
                break;
            waited = true;
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        d.wait = std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - t0);
        // Settle (J.3 retry), then judge every condition once.
        d.at_mark = read_unacked_payload(fd_);
        d.recvq_at_mark = d.at_mark.no_socket ? 0 : recv_queue_bytes(fd_);
        const bool unacked_ok = d.at_mark.settled && d.at_mark.value == 0;
        const bool recvq_ok = d.recvq_at_mark >= 0 && d.recvq_at_mark <= kRecvDrainCap;
        if (unacked_ok && recvq_ok)
            d.reason = waited ? CleanReason::CleanAfterWait : CleanReason::CleanImmediate;
        else if (!d.at_mark.settled)
            d.reason = CleanReason::AbortUnsettled;
        else if (!unacked_ok)
            d.reason = CleanReason::AbortUnackedTimeout;
        else
            d.reason = CleanReason::AbortRecvqOverCap;
        return latch(d);
    }

    /// J.5: runs `close_library` (destroy the client, so the library closes its fd) FIRST, then
    /// releases the dup as decided. Idempotent; the destructor does the same without the callback.
    template <typename F>
        requires std::is_nothrow_invocable_v<F&>
    void release(F&& close_library) noexcept {
        if (released_)
            return;
        record_.library_close_called = true;
        close_library();
        release_impl();
    }

private:
    /// A-G4: `getpeername` on the earlier adopted socket fails with ENOTCONN. Any other answer,
    /// success included, is "may have connected". A connection the peer reset also reads ENOTCONN,
    /// so this does not prove the request never left; `mark_request_written()` closes that case.
    /// Called with `mu_` held.
    [[nodiscard]] bool earlier_never_connected() const noexcept {
        sockaddr_storage peer{};
        socklen_t len = sizeof peer;
        // sockaddr_storage is the family-independent buffer the call is specified for.
        const int rc = ::getpeername(fd_, reinterpret_cast<sockaddr*>(&peer), &len);
        return rc != 0 && errno == ENOTCONN;
    }

    void refuse(int library_socket) noexcept {
        const auto r = close_guard_detail::refuse_connect(refusal_fd_, library_socket);
        if (!r) { // dup3 failed, the shutdown fallback ran (A-G7)
            record_.refusal_failed = true;
            record_.refusal_errno = r.error();
        }
    }

    CleanDecision latch(CleanDecision d) noexcept {
        d.deadline = deadline_;
        decision_ = d;
        record_.decision = d;
        return d;
    }

    void release_impl() noexcept {
        if (released_)
            return;
        released_ = true;
        if (refusal_fd_ >= 0) {
            ::close(refusal_fd_);
            refusal_fd_ = -1;
        }
        if (fd_ >= 0) {
            if (adopted_) {
                record_.at_release = read_unacked_payload(fd_); // J.7: recorded only
                record_.lib_fd = close_guard_detail::same_file(fd_, lib_fd_) ? LibFdState::StillOpen
                                                                             : LibFdState::Closed;
                if (decision_.clean()) {
                    drain();
                } else {
                    close_guard_detail::set_linger_abort(fd_);
                    record_.abortive = true;
                }
            }
            const std::lock_guard<std::mutex> lock(mu_); // against cut(): no cut after the close
            ::close(fd_);
            fd_ = -1;
        }
        record_.released = true;
    }

    void drain() noexcept {
        using Clock = std::chrono::steady_clock;
        const auto t0 = Clock::now();
        const auto dl = deadline_; // J.2-A1: the one deadline mark_clean armed
        record_.drain_deadline = dl;
        char buf[4096];
        bool rst = false;
        const auto pass = [&] {
            while (record_.drained < kRecvDrainCap) {
                const long want = std::min<long>(sizeof buf, kRecvDrainCap - record_.drained);
                const ssize_t n = ::recv(fd_, buf, static_cast<std::size_t>(want), MSG_DONTWAIT);
                if (n > 0) {
                    record_.drained += n;
                    continue;
                }
                if (n < 0 && (errno == ECONNRESET || errno == EPIPE))
                    rst = true;
                break;
            }
        };
        DrainEnd end = DrainEnd::None;
        for (;;) {
            pass();
            if (rst) {
                end = DrainEnd::RstObserved;
                break;
            }
            if (record_.drained >= kRecvDrainCap) {
                end = DrainEnd::Cap;
                break;
            }
            const auto sr = close_guard_detail::tcp_state(fd_);
            if (!sr) {
                end = DrainEnd::Error;
                break;
            }
            const int st = *sr;
            // Our FIN is already out (the library shut the socket down), so the peer's FIN shows
            // as CLOSING / TIME_WAIT (the full socket reads CLOSE), or CLOSE_WAIT / LAST_ACK if it
            // came first. A recv() of 0 is no EOF signal here: after SHUT_RD it returns 0 at once.
            if (st == TCP_CLOSE_WAIT || st == TCP_LAST_ACK || st == TCP_CLOSING ||
                st == TCP_CLOSE || st == TCP_TIME_WAIT) {
                pass();
                end = (rst || close_guard_detail::pending_reset(fd_)) ? DrainEnd::RstObserved
                                                                      : DrainEnd::PeerClosed;
                break;
            }
            if (Clock::now() >= dl) {
                end = DrainEnd::Deadline;
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        record_.drain_end = end;
        if (end == DrainEnd::RstObserved)
            record_.annotation = ReleaseAnnotation::RstAfterClean; // the decision stays CLEAN
        record_.drain_ended = Clock::now();
        record_.drain_time =
            std::chrono::duration_cast<std::chrono::microseconds>(record_.drain_ended - t0);
    }

    ReleaseRecord& record_;
    int fd_ = -1;
    int refusal_fd_ = -1; ///< AF_UNIX socket for the refusal, made in the constructor (A-G3)
    int lib_fd_ = -1;
    bool adopted_ = false;
    bool adopt_failed_ = false;
    bool resend_refused_ = false;  ///< A-G4, sticky
    bool request_written_ = false; ///< A-G4: mark_request_written() was called
    bool marked_ = false;
    bool released_ = false;
    std::mutex mu_; ///< cut() against adopt() and the close (A-G2)
    CleanDecision decision_{};
    std::chrono::steady_clock::time_point deadline_{};
};

} // namespace yuzu::server::outbound
