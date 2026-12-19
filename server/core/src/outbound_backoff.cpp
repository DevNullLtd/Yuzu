#include "outbound_backoff.hpp"

namespace yuzu::server::outbound {

std::chrono::seconds backoff_ceiling(int) noexcept {
    return std::chrono::seconds{0}; // red: not implemented
}

Delay next_delay(int, const std::optional<RetryAfter>&, const JitterFn&) {
    return Delay{std::chrono::seconds{0}, false}; // red: not implemented
}

bool throttle_ends_request(const std::optional<RetryAfter>&, bool) noexcept {
    return false; // red: not implemented
}

} // namespace yuzu::server::outbound
