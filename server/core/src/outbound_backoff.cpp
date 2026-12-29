#include "outbound_backoff.hpp"

#include <algorithm>

namespace yuzu::server::outbound {

namespace {

/// Past this many doublings the base is far over any cap, so the shift stops (and cannot
/// overflow): 5 s doubled 20 times is 5,242,880 s.
constexpr int kMaxDoublings = 20;

} // namespace

std::chrono::seconds backoff_ceiling(int attempt_no) noexcept {
    // Widened first: attempt_no - 1 would overflow for the smallest int.
    const auto doublings =
        std::clamp<std::int64_t>(static_cast<std::int64_t>(attempt_no) - 1, 0, kMaxDoublings);
    const std::int64_t raw = kBackoffBase.count() << doublings;
    return std::chrono::seconds{std::min<std::int64_t>(raw, kBackoffCap.count())};
}

Delay next_delay(int attempt_no, const std::optional<RetryAfter>& retry_after,
                 const JitterFn& jitter) {
    const std::int64_t ceiling = backoff_ceiling(attempt_no).count();
    const std::int64_t drawn = jitter ? jitter(ceiling) : ceiling;
    Delay out;
    out.seconds = std::chrono::seconds{std::clamp<std::int64_t>(drawn, 1, ceiling)};
    if (retry_after) {
        out.seconds = std::max(out.seconds, retry_after->delay);
        out.beyond_horizon = retry_after->beyond_horizon;
    }
    return out;
}

bool throttle_ends_request(const std::optional<RetryAfter>& retry_after, bool expired) noexcept {
    return expired || (retry_after && retry_after->beyond_horizon);
}

} // namespace yuzu::server::outbound
