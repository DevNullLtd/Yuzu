#pragma once

/// @file outbound_tunnel.hpp
/// The CONNECT exchange with a forward proxy, run inside a TLS client's handshake. Linux only.
///
/// NO CALLER. No outbound REST engine request goes through a proxy; nothing calls this unit. A
/// caller must also judge the address it asks the proxy for, and the proxy's own address, before
/// using it.
///
/// HOW. The HTTP library connects a TCP socket to the proxy. OpenSSL then calls the info callback
/// that `arm` installs, at the start of the handshake and before the first TLS byte. The callback
/// sends `CONNECT <address>:<port>`, reads the proxy's answer and returns, so the handshake goes
/// on inside the tunnel, or it records a fault and shuts the socket down in the cases named under
/// WHAT IT READS.
///
/// WHAT IT WRITES. Exactly `CONNECT a:p HTTP/1.1`, `Host: a:p`, an optional `Proxy-Authorization`
/// and the blank line. `a` is written from the parsed IP address (an IPv6 one in brackets); the
/// class cannot carry a host name.
///
/// WHAT IT READS. One byte per `recv`, up to the first CR LF CR LF, so nothing after it is
/// taken from the socket. A 2xx status opens the tunnel; no header is interpreted. Every other
/// outcome of the exchange is a `TunnelFault`, and the socket the exchange ran on is shut down
/// (never closed: the library owns it), with these exceptions. `AlreadyHooked` from `arm` (it
/// refused and nothing ran) and `NoSocket` (there is no descriptor) shut nothing. `SecondSession`
/// shuts only the second session's socket. A TLS failure after the exchange is not a fault here:
/// `open()` stays true.
///
/// THREADS. The request thread runs the callback and reads the state. Another thread may shut
/// the socket down, never close it. The callback then reads WriteFailed, Closed or Deadline, or,
/// if the cut lands after the answer, ends as that answer decides (for a 2xx: None, on a dead
/// socket).
///
/// LIFETIME. `arm` stores `this` in the context's ex data, so the tunnel must outlive every use
/// of the context. It cannot be copied or moved. The module logs nothing and never returns the
/// credential.
///
/// CALLER OBLIGATIONS.
///  - Write no request unless the handshake succeeded AND `open()` is true. `open()` speaks only of
///    the exchange.
///  - Verify the certificate against the target's name with the connection's own trust settings.
///    The proxy is not trusted.
///  - If `arm` returns false, give the connection up.
///  - Ignore SIGPIPE process-wide: after a fault OpenSSL writes with `write()`, which raises it on
///    a socket that was shut down.
///  - Apply `proxy_sign_in_allowed` to the address you connect to before you pass a credential.
///  - Connect only to an address that was judged, and judge every address a name resolves to.
///  - One tunnel per context, one SSL, one connection and one thread at a time. A second
///    handshake on the same SSL does not run the exchange. Do not call SSL_clear or SSL_dup on
///    that SSL, and do not set a per-SSL info callback: it replaces the context's.
///  - Declare the tunnel before the client, so that it outlives the client.
///  - A fault is not proof that nothing was sent: a second session on the context can set one
///    after a request was written. Your own record of the write decides.

#include "secure_buffer.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string_view>
#include <utility>

struct ssl_ctx_st; // OpenSSL's SSL_CTX
struct ssl_st;     // OpenSSL's SSL

namespace yuzu::server::outbound {

/// Largest status line, headers and blank line of the proxy's answer. Exactly this many is
/// accepted.
inline constexpr std::size_t kMaxTunnelHeadBytes = 8192;
/// Longest Proxy-Authorization value.
inline constexpr std::size_t kMaxProxyAuthorizationBytes = 1024;

/// Why a tunnel is not open.
enum class TunnelFault : std::uint8_t {
    None,          ///< the tunnel is open
    NotStarted,    ///< no handshake has started (the initial state)
    AlreadyHooked, ///< the context has an info callback, or a slot could not be made or set
    NoSocket,      ///< the session has no socket descriptor
    WriteFailed,   ///< the request could not be written
    ReadFailed,    ///< the answer could not be read
    Closed,        ///< the proxy closed before the blank line, or the socket was shut down locally
    Deadline,      ///< the deadline had passed before a send or read, or while waiting; a failed
                   ///< send or read, or a close, noticed after it also reads as this
    HeadTooLarge,  ///< no blank line within kMaxTunnelHeadBytes
    Malformed,     ///< the status line is not `HTTP/1.0|1.1`, a space, three digits starting 1 to
                   ///< 5, then a space or CR
    Refused,       ///< three digits starting 1 to 5, outside 2xx, other than 407 (1xx included)
    SignIn,        ///< 407
    SecondSession, ///< a second TLS session on the same context: the attempt must not go on
};

/// Stable snake_case name of a fault; "unknown" outside the enum.
[[nodiscard]] constexpr std::string_view name(TunnelFault f) noexcept {
    constexpr std::array<std::string_view, 13> kNames = {
        "none",        "not_started", "already_hooked", "no_socket",      "write_failed",
        "read_failed", "closed",      "deadline",       "head_too_large", "malformed",
        "refused",     "sign_in",     "second_session"};
    static_assert(kNames.size() == static_cast<std::size_t>(TunnelFault::SecondSession) + 1);
    const auto i = static_cast<std::size_t>(f);
    return i < kNames.size() ? kNames[i] : "unknown";
}

/// One CONNECT exchange for one TLS context. Neither copyable nor movable.
class ProxyTunnel {
public:
    ~ProxyTunnel() = default;
    ProxyTunnel(const ProxyTunnel&) = delete;
    ProxyTunnel& operator=(const ProxyTunnel&) = delete;
    ProxyTunnel(ProxyTunnel&&) = delete;
    ProxyTunnel& operator=(ProxyTunnel&&) = delete;

    /// `address` is an IP literal (inet_pton, IPv4 or IPv6): a name, brackets or a scope id give
    /// null. `port` is not 0. `authorization` is the whole Proxy-Authorization value, empty for
    /// none, only bytes 0x20..0x7e and at most kMaxProxyAuthorizationBytes. `deadline` bounds the
    /// whole exchange. Null means refused.
    [[nodiscard]] static std::unique_ptr<ProxyTunnel>
    make(std::string_view address, std::uint16_t port, SecureBuffer authorization,
         std::chrono::steady_clock::time_point deadline) noexcept;

    /// Installs the callback on `ctx`, once. False for a null context, a second call, or a
    /// context that already has an info callback or whose slots cannot be made (fault
    /// AlreadyHooked).
    [[nodiscard]] bool arm(ssl_ctx_st* ctx) noexcept;

    /// True only while fault() is None. It speaks only of the exchange, not of the TLS handshake
    /// that follows.
    [[nodiscard]] bool open() const noexcept { return fault_ == TunnelFault::None; }
    [[nodiscard]] TunnelFault fault() const noexcept { return fault_; }
    /// The proxy's status; 0 when none was read or the status line was malformed. After
    /// SecondSession it keeps the first answer.
    [[nodiscard]] int status() const noexcept { return status_; }

private:
    ProxyTunnel(SecureBuffer request, std::chrono::steady_clock::time_point deadline) noexcept
        : request_(std::move(request)), deadline_(deadline) {}

    static void on_info(const ssl_st* ssl, int where, int ret) noexcept;
    void fail(TunnelFault f, int fd) noexcept;
    void exchange(int fd) noexcept;

    SecureBuffer request_; ///< the whole request, credential included; wiped once written or failed
    std::chrono::steady_clock::time_point deadline_;
    TunnelFault fault_ = TunnelFault::NotStarted;
    int status_ = 0;
    bool armed_ = false;
};

} // namespace yuzu::server::outbound
