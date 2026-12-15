#pragma once

/// @file outbound_retry_after.hpp
/// Reading a vendor's request to slow down (PR 1.1c-1). A Retry-After header value is delta-seconds
/// ("120") or an HTTP date in one of the three forms RFC 9110 allows; this file turns one into a
/// delay in whole seconds and states one fact: whether that delay is longer than the life the
/// request has left (the horizon). It reports facts only. It never decides to retry, wait or give
/// up: the delay is what the vendor asked for, saturated at kMaxRetryAfterSaturation, and is not
/// cut down to the horizon.
///
/// Pure: `now` and the request's expiry are passed in (EvalContext); nothing reads a clock, sends
/// anything or keeps state. The declarations are here, the parsing is in outbound_retry_after.cpp.
///
/// Rules for one header value (parse_retry_after):
///   - SP and HTAB are trimmed at both ends. A value that is empty after the trim, or longer than
///     128 bytes after the trim, is unreadable.
///   - Delta-seconds: one or more ASCII digits and nothing else; leading zeros are allowed. A value
///     above kMaxRetryAfterSaturation is held as kMaxRetryAfterSaturation, however many digits it
///     has within the 128-byte limit above (a longer value is unreadable, not held).
///   - Dates: IMF-fixdate "Sun, 06 Nov 1994 08:49:37 GMT", RFC 850 "Sunday, 06-Nov-94 08:49:37
///     GMT" and asctime "Sun Nov  6 08:49:37 1994". Names are case-sensitive and the zone is the
///     literal GMT. The weekday must be a valid name of its form but is not matched to the date.
///     The date must exist, the hour is 0 to 23, the minute and second 0 to 59 (a second of 60 is
///     unreadable). The two-digit year of RFC 850 is the latest year with those two digits that is
///     not more than 50 years after `now`, whichever century that falls in (RFC 9110 section
///     5.6.7); when that year has no 29 Feb, a 29 Feb is unreadable. One exception: when that
///     year is the year 50 years after `now` and `now` + 50 years is before 1 March of it, that
///     29 Feb would be after the limit, so the search moves to the year 100 earlier (and the date
///     is unreadable if that year has no 29 Feb either).
///   - A date at or before `now` is a delay of 0. A later date is the time to it, rounded up to a
///     whole second.
///   - Anything else, including a list of values ("120, 130"), is unreadable. A date holds a comma
///     of its own, so a list is told from a date by whether the whole value parses, not by a comma.
///
/// The horizon is `expires_at - now` cut toward zero to whole seconds, then held between 0 and
/// kRetryAfterHorizonCap. A request at or past its expiry has horizon 0.

#include <chrono>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

#include "outbound_registry.hpp"

namespace yuzu::server::outbound {

/// A borrowed list of response headers, in the order received; the names keep their case. Valid
/// for one call only: read_throttle does not keep it.
using HeaderView = std::span<const std::pair<std::string, std::string>>;

/// What a Retry-After reading is measured against. `now` is passed in, never read from a clock.
struct EvalContext {
    std::chrono::system_clock::time_point now;
    std::chrono::system_clock::time_point
        expires_at; ///< when the request stops being worth sending
};

/// One reading of a Retry-After value.
struct RetryAfter {
    /// What the vendor asked for, in whole seconds, held at kMaxRetryAfterSaturation.
    std::chrono::seconds delay;
    /// `expires_at - now` cut toward zero to whole seconds (never rounded up), then held between 0
    /// and kRetryAfterHorizonCap.
    std::chrono::seconds horizon;
    /// `delay > horizon`. A fact only: the reader does not act on it.
    bool beyond_horizon;
};

/// The horizon of `ctx`: see RetryAfter::horizon. 0 at or past expiry. Never overflows, whatever
/// the two time points are.
[[nodiscard]] std::chrono::seconds retry_horizon(const EvalContext& ctx) noexcept;

/// One header value read under the rules in the file comment; nullopt when it is unreadable.
[[nodiscard]] std::optional<RetryAfter> parse_retry_after(std::string_view value,
                                                          const EvalContext& ctx);

/// Reads the throttle request a vendor made, from `source`. For RetryAfter: every header named
/// Retry-After (any letter case) is read as parse_retry_after reads it, and the readable one with
/// the largest delay is returned; nullopt when none is readable or none is present. nullopt for
/// kCount and for any value outside the enum.
[[nodiscard]] std::optional<RetryAfter> read_throttle(ThrottleSource source, HeaderView headers,
                                                      const EvalContext& ctx);

// --- contract rows ---------------------------------------------------------------------------
// One table per enum that read_throttle dispatches on. rows_complete proves each enumerator has a
// row at compile time; the two tests named in each row exercise every enumerator through
// read_throttle; the seam lexical gate checks each title is a real test case.

inline constexpr ContractRow kRowsThrottleSource[] = {
    {static_cast<std::uint8_t>(ThrottleSource::RetryAfter),
     "T-SWEEP throttle source: every source reads", "T-THR throttle source: unreadable and absent"},
};
static_assert(rows_complete<ThrottleSource>(kRowsThrottleSource));

} // namespace yuzu::server::outbound
