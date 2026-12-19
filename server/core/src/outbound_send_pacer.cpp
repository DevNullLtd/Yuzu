#include "outbound_send_pacer.hpp"

namespace yuzu::server::outbound {

std::chrono::milliseconds OutboundSendPacer::wait_needed(std::int64_t, Clock::time_point) {
    return std::chrono::milliseconds{0}; // red: not implemented
}
void OutboundSendPacer::note_send_end(std::int64_t, Clock::time_point) {}
void OutboundSendPacer::hold_for(std::int64_t, std::chrono::seconds, Clock::time_point) {}
std::size_t OutboundSendPacer::tracked() const {
    return 0;
}
bool OutboundSendPacer::elapsed(const Entry&, Clock::time_point) const {
    return true;
}
bool OutboundSendPacer::room_locked(Clock::time_point) {
    return true;
}

} // namespace yuzu::server::outbound
