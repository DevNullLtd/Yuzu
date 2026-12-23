#pragma once

/// @file outbound_backoff.hpp
/// How long a request waits before its next send attempt (PR 1.7). Pure: no clock, no I/O and no
/// state; the random source is passed in, so a test sees every value exactly.
///
/// The wait is capped exponential backoff with full jitter: attempt n waits a random whole number
/// of seconds from 0 up to min(kBackoffCap, kBackoffBase * 2^(n-1)), and never less than one
/// second. A vendor's Retry-After is a floor, never a ceiling: the wait is the larger of the two.
/// The vendor's delay is not cut down to the request's life; whether it is longer than that life
/// is the `beyond_horizon` fact the Retry-After reader already states, passed through here.
///
/// There is no attempt cap. A request that keeps failing before it is sent is ended by its own
/// expiry (OutboundRequestStore::expire_due), never by a count.

#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>

#include "outbound_retry_after.hpp"

namespace yuzu::server::outbound {

/// The first backoff ceiling, and the longest one.
inline constexpr std::chrono::seconds kBackoffBase{5};
inline constexpr std::chrono::seconds kBackoffCap{15 * 60};
/// How long a request and its connection wait after the vendor refused the credential.
inline constexpr std::chrono::seconds kAuthHold{15 * 60};
static_assert(kBackoffBase >= std::chrono::seconds{1} && kBackoffBase <= kBackoffCap,
              "the backoff base is at least one second and at most the cap");

/// A random whole number from 0 to `ceiling`, both ends included. An empty function means "no
/// jitter": the wait is the ceiling itself.
using JitterFn = std::function<std::int64_t(std::int64_t ceiling)>;

struct Delay {
    std::chrono::seconds seconds{1}; ///< the wait before the next attempt, at least one second
    bool beyond_horizon = false;     ///< the vendor's Retry-After is longer than the request's life
};

/// The backoff ceiling of attempt `attempt_no` (1 is the first attempt): kBackoffBase doubled
/// attempt_no - 1 times, held at kBackoffCap. An attempt number below 1 is read as 1. Never
/// overflows, whatever the number.
[[nodiscard]] std::chrono::seconds backoff_ceiling(int attempt_no) noexcept;

/// The wait before the next attempt: full jitter under backoff_ceiling(attempt_no), at least one
/// second, raised to the Retry-After delay when there is one. A jitter value outside 0..ceiling is
/// held to that range.
[[nodiscard]] Delay next_delay(int attempt_no, const std::optional<RetryAfter>& retry_after,
                               const JitterFn& jitter);

/// A throttled request is ended (`dead`) instead of waited for when the vendor's stated delay is
/// beyond the request's life, or the request is already at or past its own expiry.
[[nodiscard]] bool throttle_ends_request(const std::optional<RetryAfter>& retry_after,
                                         bool expired) noexcept;

} // namespace yuzu::server::outbound
