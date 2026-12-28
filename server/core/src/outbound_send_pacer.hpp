#pragma once

/// @file outbound_send_pacer.hpp
/// A small in-memory spacing of the sends to one connection (PR 1.7). It keeps, per connection,
/// when the last send ended and until when the connection is held (after a refused credential; a
/// throttle holds the quota group, not the connection), and says how long a new send must wait. It
/// reduces load on a vendor; it is not a safety control. The database state is the truth for what
/// was sent; this state is lost on restart or a change of leader, which only means one more early
/// send may reach a vendor that would have asked it to slow down.
///
/// Pure of I/O and of any clock: `now` is passed in. Thread-safe. Bounded: at most
/// kMaxConnections connections are tracked; when the table is full of live entries a connection
/// not yet tracked is not tracked (its sends are not spaced).

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <unordered_map>

namespace yuzu::server::outbound {

/// The least time between the end of one send and the start of the next to one connection.
inline constexpr std::chrono::milliseconds kMinSendInterval{250};

class OutboundSendPacer {
public:
    using Clock = std::chrono::steady_clock;
    static constexpr std::size_t kMaxConnections = 4096;

    explicit OutboundSendPacer(std::chrono::milliseconds min_interval = kMinSendInterval)
        : interval_(min_interval) {}

    /// How long a send to `connection_id` must wait from `now`: zero when it may go now.
    [[nodiscard]] std::chrono::milliseconds wait_needed(std::int64_t connection_id,
                                                        Clock::time_point now);
    /// A send to the connection ended at `now`.
    void note_send_end(std::int64_t connection_id, Clock::time_point now);
    /// Hold the connection for `duration` from `now`. A hold only ever extends: a shorter one than
    /// the one in force changes nothing.
    void hold_for(std::int64_t connection_id, std::chrono::seconds duration, Clock::time_point now);

    /// Connections tracked now (for tests and the bound).
    [[nodiscard]] std::size_t tracked() const;

private:
    struct Entry {
        Clock::time_point last_end{};
        Clock::time_point hold_until{};
        bool has_last = false;
    };
    [[nodiscard]] bool elapsed(const Entry& e, Clock::time_point now) const;
    /// Makes room for one new key; false when the table is still full of live entries.
    bool room_locked(Clock::time_point now);

    std::chrono::milliseconds interval_;
    mutable std::mutex mutex_;
    std::unordered_map<std::int64_t, Entry> entries_;
};

} // namespace yuzu::server::outbound
