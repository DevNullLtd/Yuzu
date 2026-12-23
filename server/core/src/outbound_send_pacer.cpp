#include "outbound_send_pacer.hpp"

#include <algorithm>

namespace yuzu::server::outbound {

bool OutboundSendPacer::elapsed(const Entry& e, Clock::time_point now) const {
    const bool spaced = !e.has_last || e.last_end + interval_ <= now;
    return spaced && e.hold_until <= now;
}

bool OutboundSendPacer::room_locked(Clock::time_point now) {
    if (entries_.size() < kMaxConnections)
        return true;
    // Full: drop what has run out, then see.
    std::erase_if(entries_, [&](const auto& kv) { return elapsed(kv.second, now); });
    return entries_.size() < kMaxConnections;
}

std::chrono::milliseconds OutboundSendPacer::wait_needed(std::int64_t connection_id,
                                                         Clock::time_point now) {
    const std::lock_guard<std::mutex> lock{mutex_};
    const auto found = entries_.find(connection_id);
    if (found == entries_.end())
        return std::chrono::milliseconds{0};
    const Entry& e = found->second;
    if (elapsed(e, now)) {
        entries_.erase(found);
        return std::chrono::milliseconds{0};
    }
    Clock::time_point free_at = e.hold_until;
    if (e.has_last)
        free_at = std::max(free_at, e.last_end + interval_);
    return std::chrono::duration_cast<std::chrono::milliseconds>(free_at - now);
}

void OutboundSendPacer::note_send_end(std::int64_t connection_id, Clock::time_point now) {
    const std::lock_guard<std::mutex> lock{mutex_};
    auto found = entries_.find(connection_id);
    if (found == entries_.end()) {
        if (!room_locked(now))
            return; // not tracked: its sends are not spaced
        found = entries_.emplace(connection_id, Entry{}).first;
    }
    found->second.last_end = now;
    found->second.has_last = true;
}

void OutboundSendPacer::hold_for(std::int64_t connection_id, std::chrono::seconds duration,
                                 Clock::time_point now) {
    if (duration <= std::chrono::seconds{0})
        return;
    const std::lock_guard<std::mutex> lock{mutex_};
    auto found = entries_.find(connection_id);
    if (found == entries_.end()) {
        if (!room_locked(now))
            return;
        found = entries_.emplace(connection_id, Entry{}).first;
    }
    found->second.hold_until = std::max(found->second.hold_until, now + duration);
}

std::size_t OutboundSendPacer::tracked() const {
    const std::lock_guard<std::mutex> lock{mutex_};
    return entries_.size();
}

} // namespace yuzu::server::outbound
