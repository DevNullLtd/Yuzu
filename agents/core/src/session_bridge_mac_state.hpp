#pragma once

// session_bridge_mac_state.hpp -- the concurrency core of the macOS session channel, with no XPC or
// operating-system type, so it is tested on every OS. Three small monitors and one wrapper:
//
//   FrameInbox   whole frames from the peer, bounded, drained by recv(); a frame is acknowledged to the
//                peer only once it is in here, so a peer that stops reading costs its sender one frame
//                and its deadline, never an unbounded queue in the XPC library.
//   AckWaiter    the sender's wait for that acknowledgement; one per frame sent.
//   PeerWaiters  the daemon's wait for the helper it just started to dial in, keyed by user id.
//   contained()  the body of every XPC block and handler: nothing escapes into the XPC library.
//
// Every wait takes an absolute deadline (time_point::max() means none) and returns at it. The state
// objects are held by shared_ptr by every handler and block that touches them, so one that runs after
// its owner has gone finds the state alive.

#include "session_bridge.hpp" // ChannelStatus, ChannelRead

#include <session_bridge_wire.hpp>
#include <contained.hpp>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <utility>

namespace yuzu::agent {

/// The inbox holds at most two whole frames: one the consumer is reading and one waiting.
inline constexpr std::size_t kMaxInboxBytes =
    2 * (yuzu::shared::session_wire::kLengthBytes + yuzu::shared::session_wire::kMaxFrameBody);

namespace mac_detail {

/// condition_variable::wait_until, with "no deadline" spelled as time_point::max() answered by an
/// untimed wait. True when `pred` holds on return.
template <typename Pred>
bool wait_until_or_forever(std::condition_variable& cv, std::unique_lock<std::mutex>& lock,
                           std::chrono::steady_clock::time_point until, Pred pred) {
    if (until == std::chrono::steady_clock::time_point::max()) {
        cv.wait(lock, pred);
        return true;
    }
    return cv.wait_until(lock, until, pred);
}

} // namespace mac_detail

enum class PushResult { pushed, closed, timeout };

/// Whole frames from one peer, in order. The consumer reads them as a byte stream (pop_into), a frame
/// across several reads.
class FrameInbox {
public:
    explicit FrameInbox(std::size_t max_bytes) : max_bytes_{max_bytes} {}

    /// Queue `frame`, first waiting while the inbox is too full to take it (an empty inbox takes any
    /// frame). closed when the inbox is closed, before or during the wait; timeout at `until`.
    [[nodiscard]] PushResult push_wait(std::string frame,
                                       std::chrono::steady_clock::time_point until) {
        std::unique_lock lock{mu_};
        const auto fits = [&] {
            return closed_ || frames_.empty() || queued_ + frame.size() <= max_bytes_;
        };
        if (!mac_detail::wait_until_or_forever(room_, lock, until, fits))
            return PushResult::timeout;
        if (closed_)
            return PushResult::closed;
        queued_ += frame.size();
        frames_.push_back(std::move(frame));
        data_.notify_one();
        return PushResult::pushed;
    }

    /// Copy at least one byte (of the frame at the front only) into `buffer`, waiting for one until
    /// `until`. Bytes queued before close() are returned before `closed`.
    [[nodiscard]] ChannelRead pop_into(std::span<std::byte> buffer,
                                       std::chrono::steady_clock::time_point until) {
        if (buffer.empty())
            return {ChannelStatus::closed, 0}; // a caller bug, and a loop on it must end
        std::unique_lock lock{mu_};
        if (!mac_detail::wait_until_or_forever(data_, lock, until,
                                               [&] { return closed_ || !frames_.empty(); }))
            return {ChannelStatus::timeout, 0};
        if (frames_.empty())
            return {ChannelStatus::closed, 0};
        const std::string& front = frames_.front();
        const std::size_t n = (std::min)(buffer.size(), front.size() - front_offset_);
        std::memcpy(buffer.data(), front.data() + front_offset_, n);
        front_offset_ += n;
        if (front_offset_ == front.size()) {
            queued_ -= front.size();
            frames_.pop_front();
            front_offset_ = 0;
            room_.notify_all();
        }
        return {ChannelStatus::ok, n};
    }

    /// Idempotent and non-blocking: wakes every waiter. Queued frames stay readable.
    void close() noexcept {
        {
            const std::lock_guard lock{mu_};
            closed_ = true;
        }
        data_.notify_all();
        room_.notify_all();
    }

private:
    const std::size_t max_bytes_;
    std::mutex mu_;
    std::condition_variable data_;
    std::condition_variable room_;
    std::deque<std::string> frames_;
    std::size_t front_offset_{0};
    std::size_t queued_{0};
    bool closed_{false};
};

enum class AckResult { ok, closed, timeout };

/// The sender's wait for one frame's acknowledgement. The reply block settles it; the sender waits.
/// The first settle wins; a settle after the wait has returned changes nothing anyone reads.
class AckWaiter {
public:
    /// `outcome` is ok (the receiver has the frame) or closed (an error reply, or the channel closed).
    void settle(AckResult outcome) noexcept {
        {
            const std::lock_guard lock{mu_};
            if (outcome_)
                return;
            outcome_ = outcome;
        }
        cv_.notify_all();
    }

    [[nodiscard]] AckResult wait(std::chrono::steady_clock::time_point until) {
        std::unique_lock lock{mu_};
        if (!mac_detail::wait_until_or_forever(cv_, lock, until, [&] { return outcome_.has_value(); }))
            return AckResult::timeout;
        return *outcome_;
    }

private:
    std::mutex mu_;
    std::condition_variable cv_;
    std::optional<AckResult> outcome_;
};

/// The helpers the daemon expects to dial in, one per user id, each in the audit session the start
/// targeted. A start takes a slot before it asks launchd for the helper, the accept handler delivers the
/// peer to the slot of its user id and audit session id, and the start waits on the slot. A peer nobody
/// expects, or one of the right user in another session, is refused (deliver answers false, and a slot
/// that was waiting keeps waiting) and the caller drops it. The slot, on every path out, takes its entry away, and an undelivered-and-unwanted peer
/// is destroyed with it.
template <typename Peer> class PeerWaiters {
    struct Entry {
        std::uint32_t asid{0};   ///< the audit session id the peer must come from
        std::optional<Peer> peer; ///< arrived
    };
    struct Shared {
        std::mutex mu;
        std::condition_variable cv;
        std::map<std::uint32_t, Entry> expected; ///< present: expected
    };

public:
    class Slot {
    public:
        Slot(const Slot&) = delete;
        Slot& operator=(const Slot&) = delete;
        Slot(Slot&& other) noexcept : shared_{std::move(other.shared_)}, uid_{other.uid_} {}
        Slot& operator=(Slot&&) = delete;
        ~Slot() {
            if (!shared_)
                return;
            std::optional<Peer> unwanted; // destroyed outside the lock
            {
                const std::lock_guard lock{shared_->mu};
                if (const auto it = shared_->expected.find(uid_); it != shared_->expected.end()) {
                    if (it->second.peer)
                        unwanted.emplace(std::move(*it->second.peer));
                    shared_->expected.erase(it);
                }
            }
        }

        /// The peer delivered for this user id, or nullopt at `until`.
        [[nodiscard]] std::optional<Peer> wait(std::chrono::steady_clock::time_point until) {
            std::unique_lock lock{shared_->mu};
            const auto arrived = [&] { return shared_->expected.at(uid_).peer.has_value(); };
            if (!mac_detail::wait_until_or_forever(shared_->cv, lock, until, arrived))
                return std::nullopt;
            auto& entry = shared_->expected.at(uid_).peer;
            std::optional<Peer> taken{std::move(entry)};
            entry.reset();
            return taken;
        }

    private:
        friend class PeerWaiters;
        Slot(std::shared_ptr<Shared> shared, std::uint32_t uid)
            : shared_{std::move(shared)}, uid_{uid} {}
        std::shared_ptr<Shared> shared_;
        std::uint32_t uid_;
    };

    /// Expect a peer of `uid` in audit session `asid`. nullopt when one is already expected: two starts
    /// for one user would each take the other's helper.
    [[nodiscard]] std::optional<Slot> expect(std::uint32_t uid, std::uint32_t asid) {
        const std::lock_guard lock{shared_->mu};
        if (!shared_->expected.try_emplace(uid, Entry{asid, std::nullopt}).second)
            return std::nullopt;
        return Slot{shared_, uid};
    }

    /// Hand `peer` to the slot of `uid`. False (and `peer` untouched) when nobody expects one, the
    /// one expected has it already, or it expects another audit session than `asid`.
    [[nodiscard]] bool deliver(std::uint32_t uid, std::uint32_t asid, Peer& peer) {
        {
            const std::lock_guard lock{shared_->mu};
            const auto it = shared_->expected.find(uid);
            if (it == shared_->expected.end() || it->second.peer.has_value() || it->second.asid != asid)
                return false;
            it->second.peer.emplace(std::move(peer));
        }
        shared_->cv.notify_all();
        return true;
    }

private:
    std::shared_ptr<Shared> shared_{std::make_shared<Shared>()};
};

using shared::contained; // agents/shared/contained.hpp: the body of every XPC block and handler goes through it

} // namespace yuzu::agent
