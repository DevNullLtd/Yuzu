#pragma once

#include <chrono>
#include <cstddef>
#include <mutex>
#include <string>
#include <unordered_map>

namespace httplib {
struct Response;
}

namespace yuzu::server {

/**
 * Token bucket rate limiter keyed by client IP.
 *
 * Each IP gets a bucket that refills at `rate` tokens/second up to `rate` max.
 * `purge_stale()` drops buckets idle for 60s; the server's 15 s sweep calls it on the login and
 * API limiters (#8307: the login key space is client-chosen, so it must not grow unbounded).
 * Independently, the map is capped at `kMaxBuckets`: a NEW key arriving at the cap first purges
 * stale entries, and if the map is still full it is refused (fail closed), so a flood of
 * distinct keys cannot grow memory without bound between sweeps.
 */
class RateLimiter {
public:
    /// Hard ceiling on tracked keys (~100 bytes each).
    static constexpr std::size_t kMaxBuckets = std::size_t{1} << 20;

    explicit RateLimiter(int rate_per_second = 100, std::size_t max_buckets = kMaxBuckets);

    /// Try to consume a token for the given key. Returns true if allowed.
    bool allow(const std::string& key);

    /// Purge stale entries older than 60 seconds.
    void purge_stale();

    /// Number of tracked keys (for monitoring).
    size_t bucket_count() const;

private:
    struct Bucket {
        double tokens;
        std::chrono::steady_clock::time_point last_refill;
        std::chrono::steady_clock::time_point last_used;
    };

    int rate_;
    std::size_t max_buckets_;
    void purge_stale_locked();
    mutable std::mutex mu_;
    std::unordered_map<std::string, Bucket> buckets_;
};

/// The refusal every pre-routing rate-limit site sends: 429, `Retry-After: 1` and the A4
/// error envelope (`rate limit exceeded`, `correlation_id` matching the `X-Correlation-Id`
/// header, `retry_after_ms` 1000). One definition, so a limited probe path and the general
/// API path cannot drift apart.
void write_rate_limited_response(httplib::Response& res);

} // namespace yuzu::server
