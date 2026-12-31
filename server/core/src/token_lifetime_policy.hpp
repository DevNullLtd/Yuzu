#pragma once

/// @file token_lifetime_policy.hpp
/// Pure decision code for the API-token LINEAGE lifetime: how long a grant was
/// authorised for, counted from the instant the lineage was first granted and
/// carried unchanged across every rotation.
///
/// Why a lineage and not `expires_at - created_at`: a rotation successor inherits
/// the predecessor's absolute `expires_at` verbatim and is inserted with a fresh
/// `created_at`, so a 365-day token rotated on day 300 would read as a 65-day
/// token. `ApiToken::lifetime_origin_at` (schema v5) keeps the instant the
/// lineage was first granted; `ApiToken::lifetime_origin()` is the read accessor
/// (it falls back to `created_at` for a row whose origin was never stamped).
///
/// No I/O, no store types, no clock: callers hand in the two instants. Overflow
/// safe: the difference is only formed for `0 < origin < expires_at`, so it can
/// never exceed INT64_MAX.

#include <cstdint>

namespace yuzu::server::token_lifetime {

/// A lineage lifetime. `kInvalid` is a row whose instants cannot be trusted
/// (a bounded expiry that is not after a positive origin); every comparison
/// below treats it as incomparable and refuses, never as short or long.
struct Lineage {
    enum class Kind { kBounded, kUnbounded, kInvalid };
    Kind kind{Kind::kInvalid};
    std::int64_t secs{0}; ///< meaningful only when kind == kBounded
};

/// `expires_at == 0` is the documented "never expires" -> kUnbounded. A
/// negative expiry, a non-positive origin with a bounded expiry, or a bounded
/// expiry that is not strictly after the origin is kInvalid.
[[nodiscard]] constexpr Lineage lineage_lifetime(std::int64_t origin_at,
                                                 std::int64_t expires_at) noexcept {
    if (expires_at == 0)
        return {Lineage::Kind::kUnbounded, 0};
    if (expires_at < 0 || origin_at <= 0 || expires_at <= origin_at)
        return {Lineage::Kind::kInvalid, 0};
    return {Lineage::Kind::kBounded, expires_at - origin_at};
}

/// True iff `a` is no longer-lived than `b`. Unbounded is the longest; two
/// unbounded lineages are equal; any kInvalid operand yields false (fail
/// closed: a corrupt row is never admitted as "not longer").
[[nodiscard]] constexpr bool lifetime_not_longer(const Lineage& a, const Lineage& b) noexcept {
    if (a.kind == Lineage::Kind::kInvalid || b.kind == Lineage::Kind::kInvalid)
        return false;
    if (b.kind == Lineage::Kind::kUnbounded)
        return true;
    if (a.kind == Lineage::Kind::kUnbounded)
        return false;
    return a.secs <= b.secs;
}

/// True iff `a` is bounded and no longer than `max_secs`. An unbounded or
/// kInvalid lineage is never within a limit; a caller that has no limit decides
/// that itself and must still refuse kInvalid.
[[nodiscard]] constexpr bool lifetime_within(const Lineage& a, std::int64_t max_secs) noexcept {
    return a.kind == Lineage::Kind::kBounded && a.secs <= max_secs;
}

} // namespace yuzu::server::token_lifetime
