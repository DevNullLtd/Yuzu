#pragma once

// session_unix_channel.hpp -- HelperChannel (session_bridge.hpp) over one connected stream socket.
// POSIX, so it compiles and is tested on macOS and Linux; the Linux backend hands it the accepted or
// dialled descriptor. It moves bytes only: the one wire decoder is read_frame in session_bridge.cpp.
//
// The channel makes its descriptor non-blocking and waits with poll to an absolute deadline, so no call
// blocks past its deadline (a blocking send is not bounded by MSG_DONTWAIT on every kernel).
// close() ends the stream with one shutdown, made by the destructor of the object that owns the
// stream's live state (StreamEnd), never by a call written in close() itself; the descriptor is closed
// only by ScopedFd, after the stream has ended.

#ifndef _WIN32

#include "session_bridge.hpp"

#include <yuzu/agent/scoped_fd.hpp>

#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <optional>
#include <span>
#include <utility>

namespace yuzu::agent {

class UnixChannel final : public HelperChannel {
public:
    /// `sock` is a connected stream socket. `peer_session` is the session the operating system says the
    /// peer is in, or nullopt.
    UnixChannel(ScopedFd sock, std::optional<std::uint32_t> peer_session)
        : sock_{std::move(sock)}, peer_session_{peer_session} {
        const int flags = ::fcntl(sock_.get(), F_GETFL);
        // A descriptor that cannot be made non-blocking cannot honour a deadline: the channel is closed.
        if (flags < 0 || ::fcntl(sock_.get(), F_SETFL, flags | O_NONBLOCK) < 0)
            closed_.store(true);
#ifdef SO_NOSIGPIPE
        const int on = 1;
        (void)::setsockopt(sock_.get(), SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on));
#endif
        live_.emplace(sock_.get());
    }

    [[nodiscard]] std::optional<std::uint32_t> peer_session_id() override { return peer_session_; }

    [[nodiscard]] ChannelStatus send(std::span<const std::byte> data,
                                     std::chrono::steady_clock::time_point until) override {
        const std::lock_guard lock(send_mu_);
        std::size_t sent = 0;
        while (sent < data.size()) {
            if (closed_.load())
                return ChannelStatus::closed;
            const ssize_t n = ::send(sock_.get(), data.data() + sent, data.size() - sent, kNoSignal);
            if (n >= 0) {
                sent += static_cast<std::size_t>(n);
                continue;
            }
            if (errno == EINTR)
                continue;
            if (errno != EAGAIN && errno != EWOULDBLOCK)
                // The peer is gone (EPIPE, ECONNRESET): closed. Nothing is torn down here, so recv()
                // still returns what the peer sent before it left.
                return ChannelStatus::closed;
            const Wait wait = wait_for(POLLOUT, until);
            if (wait != Wait::ready)
                return wait == Wait::timeout ? ChannelStatus::timeout : ChannelStatus::closed;
        }
        return ChannelStatus::ok;
    }

    [[nodiscard]] ChannelRead recv(std::span<std::byte> buffer,
                                   std::chrono::steady_clock::time_point until) override {
        if (buffer.empty())
            return {ChannelStatus::closed, 0}; // a caller bug, and a loop on it must end
        const std::lock_guard lock(recv_mu_);
        for (;;) {
            if (closed_.load())
                return {ChannelStatus::closed, 0};
            const ssize_t n = ::recv(sock_.get(), buffer.data(), buffer.size(), 0);
            if (n > 0)
                return {ChannelStatus::ok, static_cast<std::size_t>(n)};
            if (n == 0)
                return {ChannelStatus::closed, 0}; // end of stream, after every queued byte
            if (errno == EINTR)
                continue;
            if (errno != EAGAIN && errno != EWOULDBLOCK)
                return {ChannelStatus::closed, 0};
            const Wait wait = wait_for(POLLIN, until);
            if (wait != Wait::ready)
                return {wait == Wait::timeout ? ChannelStatus::timeout : ChannelStatus::closed, 0};
        }
    }

    /// Ends the stream: a blocked send() or recv() in another thread returns, and the peer sees end of
    /// stream. Safe from any thread and repeatable; never blocks on a send or a receive.
    void close() noexcept override {
        closed_.store(true);
        const std::lock_guard lock(live_mu_);
        live_.reset();
    }

private:
#ifdef MSG_NOSIGNAL
    static constexpr int kNoSignal = MSG_NOSIGNAL;
#else
    static constexpr int kNoSignal = 0; // SO_NOSIGPIPE is set on the socket instead
#endif

    /// The live part of the stream: its destructor is the one shutdown.
    struct StreamEnd {
        explicit StreamEnd(int fd) noexcept : fd_{fd} {}
        StreamEnd(const StreamEnd&) = delete;
        StreamEnd& operator=(const StreamEnd&) = delete;
        ~StreamEnd() { ::shutdown(fd_, SHUT_RDWR); }
        int fd_;
    };

    enum class Wait { ready, timeout, closed };

    /// Waits until the descriptor can be tried again or `until` has passed, whichever is first: a poll
    /// to the deadline, repeated while a signal interrupts it or the clamped timeout ran out short of a
    /// far deadline. A deadline already passed is timeout (the call that came here found nothing ready).
    [[nodiscard]] Wait wait_for(short events, std::chrono::steady_clock::time_point until) const {
        using Clock = std::chrono::steady_clock;
        for (;;) {
            if (closed_.load())
                return Wait::closed;
            int timeout_ms = -1; // time_point::max(): no deadline
            if (until != Clock::time_point::max()) {
                const auto left = std::chrono::ceil<std::chrono::milliseconds>(until - Clock::now());
                if (left.count() <= 0)
                    return Wait::timeout;
                // clamped: a deadline more than INT_MAX milliseconds away must not wrap to a negative
                // poll timeout, which poll() reads as unbounded
                timeout_ms = static_cast<int>(
                    std::min<std::chrono::milliseconds::rep>(left.count(), INT_MAX));
            }
            pollfd pfd{sock_.get(), events, 0};
            const int ready = ::poll(&pfd, 1, timeout_ms);
            if (ready > 0)
                return Wait::ready;
            if (ready < 0 && errno != EINTR)
                return Wait::closed;
        }
    }

    ScopedFd sock_;                     // declared before live_: the stream ends, then the fd closes
    const std::optional<std::uint32_t> peer_session_;
    std::mutex send_mu_;
    std::mutex recv_mu_;
    std::mutex live_mu_;
    std::optional<StreamEnd> live_;
    std::atomic<bool> closed_{false};
};

} // namespace yuzu::agent

#endif // !_WIN32
