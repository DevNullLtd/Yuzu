/// @file outbound_tunnel.cpp
/// The CONNECT exchange with a forward proxy (outbound_tunnel.hpp).
///
/// Everything the OpenSSL callback reaches is noexcept and allocates nothing of its own: the answer
/// is read into a fixed buffer, and the only allocation, the request, is made in `make`. Both
/// directions use MSG_DONTWAIT and poll up to the deadline, so the exchange never blocks, whether
/// the library left the descriptor blocking or not.

#include "outbound_tunnel.hpp"

#include <openssl/crypto.h>
#include <openssl/ssl.h>

#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <memory>
#include <span>
#include <string>

namespace yuzu::server::outbound {
namespace {

using Clock = std::chrono::steady_clock;

/// Waits for `events` on `fd`; false when the deadline passed or the wait failed.
bool wait_for(int fd, short events, Clock::time_point deadline) noexcept {
    for (;;) {
        const auto ms = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now());
        if (ms.count() <= 0)
            return false;
        pollfd p{fd, events, 0};
        const int r = ::poll(&p, 1, static_cast<int>(std::min<std::int64_t>(ms.count(), 60'000)));
        if (r > 0)
            return true;
        if (r < 0 && errno != EINTR)
            return false;
    }
}

/// A failed read or write that is noticed at or after the deadline is a deadline fault.
TunnelFault fault_at(TunnelFault base, Clock::time_point deadline) noexcept {
    return Clock::now() >= deadline ? TunnelFault::Deadline : base;
}

/// The status of a head that ends in a blank line, or -1 if its status line is malformed.
int parse_status(std::string_view h) noexcept {
    const auto digit = [&](std::size_t i) {
        return h[i] >= '0' && h[i] <= '9';
    };
    if (h.size() < 13 || (h.substr(0, 8) != "HTTP/1.0" && h.substr(0, 8) != "HTTP/1.1") ||
        h[8] != ' ' || !digit(9) || !digit(10) || !digit(11) || h[9] < '1' || h[9] > '5' ||
        (h[12] != ' ' && h[12] != '\r'))
        return -1;
    return (h[9] - '0') * 100 + (h[10] - '0') * 10 + (h[11] - '0');
}

/// Extra-data slots, made once. A negative value means the slot could not be made.
int ctx_slot() noexcept {
    static const int kSlot = SSL_CTX_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);
    return kSlot;
}
int ssl_slot() noexcept {
    static const int kSlot = SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);
    return kSlot;
}

/// Cleanses the answer buffer when the exchange ends, on every path: a proxy may echo the
/// credential back into the head.
class HeadCleanse {
public:
    explicit HeadCleanse(std::array<char, kMaxTunnelHeadBytes>& head) noexcept : head_(head) {}
    ~HeadCleanse() { OPENSSL_cleanse(head_.data(), head_.size()); }
    HeadCleanse(const HeadCleanse&) = delete;
    HeadCleanse& operator=(const HeadCleanse&) = delete;

private:
    std::array<char, kMaxTunnelHeadBytes>& head_;
};

} // namespace

std::unique_ptr<ProxyTunnel> ProxyTunnel::make(std::string_view address, std::uint16_t port,
                                               SecureBuffer authorization,
                                               Clock::time_point deadline) noexcept {
    try {
        const std::span<const std::uint8_t> auth = authorization.span();
        if (port == 0 || auth.size() > kMaxProxyAuthorizationBytes || address.empty() ||
            address.size() >= INET6_ADDRSTRLEN || address.find('\0') != std::string_view::npos)
            return nullptr;
        for (const std::uint8_t b : auth) {
            if (b < 0x20 || b > 0x7e)
                return nullptr;
        }
        char text[INET6_ADDRSTRLEN] = {};
        char out[INET6_ADDRSTRLEN] = {};
        std::memcpy(text, address.data(), address.size());
        in_addr a4{};
        in6_addr a6{};
        std::string authority;
        if (::inet_pton(AF_INET, text, &a4) == 1 &&
            ::inet_ntop(AF_INET, &a4, out, sizeof out) != nullptr) {
            authority = out;
        } else if (::inet_pton(AF_INET6, text, &a6) == 1 &&
                   ::inet_ntop(AF_INET6, &a6, out, sizeof out) != nullptr) {
            authority = std::string("[") + out + "]";
        } else {
            return nullptr;
        }
        authority += ':' + std::to_string(port);
        const std::string_view cred(reinterpret_cast<const char*>(auth.data()), auth.size());
        const std::array<std::string_view, 8> parts = {"CONNECT ",
                                                       authority,
                                                       " HTTP/1.1\r\nHost: ",
                                                       authority,
                                                       "\r\n",
                                                       cred.empty() ? "" : "Proxy-Authorization: ",
                                                       cred,
                                                       cred.empty() ? "\r\n" : "\r\n\r\n"};
        std::size_t total = 0;
        for (const auto p : parts)
            total += p.size();
        SecureBuffer request(total);
        std::size_t off = 0;
        for (const auto p : parts) {
            if (!p.empty())
                std::memcpy(request.data() + off, p.data(), p.size());
            off += p.size();
        }
        authorization.wipe();
        // The constructor is private, so std::make_unique cannot be used.
        return std::unique_ptr<ProxyTunnel>(new ProxyTunnel(std::move(request), deadline));
    } catch (...) {
        return nullptr;
    }
}

bool ProxyTunnel::arm(ssl_ctx_st* ctx) noexcept {
    if (ctx == nullptr || armed_)
        return false;
    armed_ = true;
    if (ctx_slot() < 0 || ssl_slot() < 0 || SSL_CTX_get_info_callback(ctx) != nullptr ||
        SSL_CTX_set_ex_data(ctx, ctx_slot(), this) != 1) {
        fail(TunnelFault::AlreadyHooked, -1);
        return false;
    }
    SSL_CTX_set_info_callback(ctx, &ProxyTunnel::on_info);
    return true;
}

void ProxyTunnel::fail(TunnelFault f, int fd) noexcept {
    fault_ = f;
    request_.wipe();
    if (fd >= 0)
        ::shutdown(fd, SHUT_RDWR); // never close: the library owns the descriptor
}

void ProxyTunnel::on_info(const ssl_st* ssl, int where, int /*ret*/) noexcept {
    // `arm` made both slots, so a negative one cannot happen here; the check only keeps it safe.
    if ((where & SSL_CB_HANDSHAKE_START) == 0 || ctx_slot() < 0 || ssl_slot() < 0)
        return;
    auto* self = static_cast<ProxyTunnel*>(SSL_CTX_get_ex_data(SSL_get_SSL_CTX(ssl), ctx_slot()));
    if (self == nullptr || SSL_get_ex_data(ssl, ssl_slot()) == self)
        return; // not ours, or a later start on the session that already ran
    const int fd = SSL_get_fd(ssl);
    if (self->fault_ != TunnelFault::NotStarted) {
        self->fail(TunnelFault::SecondSession, fd);
        return;
    }
    // OpenSSL hands the callback its own mutable session as a const pointer, so the const is cast
    // away here.
    if (SSL_set_ex_data(const_cast<ssl_st*>(ssl), ssl_slot(), self) != 1)
        self->fail(TunnelFault::AlreadyHooked, fd);
    else if (fd < 0)
        self->fail(TunnelFault::NoSocket, -1);
    else
        self->exchange(fd);
}

void ProxyTunnel::exchange(int fd) noexcept {
    for (std::size_t off = 0; off < request_.size();) {
        if (Clock::now() >= deadline_) // checked before every send, the first included
            return fail(TunnelFault::Deadline, fd);
        const ssize_t w =
            ::send(fd, request_.data() + off, request_.size() - off, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (w > 0) {
            off += static_cast<std::size_t>(w);
        } else if (w < 0 && errno == EINTR) {
            continue;
        } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (!wait_for(fd, POLLOUT, deadline_))
                return fail(fault_at(TunnelFault::WriteFailed, deadline_), fd);
        } else {
            return fail(fault_at(TunnelFault::WriteFailed, deadline_), fd);
        }
    }
    request_.wipe(); // written: the credential is no longer needed
    std::array<char, kMaxTunnelHeadBytes> head;
    const HeadCleanse cleanse(head);
    std::size_t n = 0;
    for (;;) {
        if (n == head.size())
            return fail(TunnelFault::HeadTooLarge, fd);
        if (Clock::now() >= deadline_)
            return fail(TunnelFault::Deadline, fd);
        const ssize_t r = ::recv(fd, &head[n], 1, MSG_DONTWAIT);
        if (r == 1) {
            if (++n >= 4 && std::memcmp(&head[n - 4], "\r\n\r\n", 4) == 0)
                break;
        } else if (r == 0) {
            return fail(fault_at(TunnelFault::Closed, deadline_), fd);
        } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
            if (!wait_for(fd, POLLIN, deadline_))
                return fail(fault_at(TunnelFault::ReadFailed, deadline_), fd);
        } else if (errno != EINTR) {
            return fail(fault_at(TunnelFault::ReadFailed, deadline_), fd);
        }
    }
    const int status = parse_status(std::string_view(head.data(), n));
    if (status < 0)
        return fail(TunnelFault::Malformed, fd);
    status_ = status;
    if (status < 200 || status > 299)
        return fail(status == 407 ? TunnelFault::SignIn : TunnelFault::Refused, fd);
    fault_ = TunnelFault::None;
}

} // namespace yuzu::server::outbound
