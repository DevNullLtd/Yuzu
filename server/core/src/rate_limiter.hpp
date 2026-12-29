#pragma once

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace httplib {
struct Response;
}

namespace yuzu::server {

/**
 * Token bucket rate limiter keyed by client IP.
 *
 * Each key gets a bucket that refills at `rate` tokens/second up to `rate` max.
 *
 * BOUNDED KEY SPACE (#8307). The key is client-influenced (a spread of source addresses), so the
 * map is bounded in three independent ways, none of which holds the limiter mutex for a scan of
 * the whole map:
 *   - `purge_stale()` (called from the server's 15 s sweep) drops buckets idle for 60 s, in
 *     batches (`kPurgeBatch` entries / `kPurgeBucketWalk` buckets each) with the mutex RELEASED
 *     and a short pause (`kSweepGap`) between them, so a request waits behind at most one
 *     short batch.
 *   - At `max_buckets` keys, a request from a NEW key first triggers at most ONE batch of the
 *     same purge, and at most once per `kInlinePurgeInterval`; it never rescans on every miss.
 *   - If the map is still full, the NEW key is served from ONE shared overflow bucket (this
 *     limiter's own rate and burst): admitted while it has tokens, answered 429 by the caller
 *     once spent. Keys already in the map are unaffected. Rotating keys therefore can neither
 *     stall the limiter nor deny every new client outright on a quiet system; under a flood,
 *     new clients share `rate` requests/second between them (per replica, in memory only).
 *     Each overflow request is counted (`take_overflow_count`, the server publishes
 *     `yuzu_rate_limiter_overflow_total{limiter}`).
 * The clock is injectable so tests age buckets without sleeping.
 */
class RateLimiter {
public:
    using Clock = std::chrono::steady_clock;
    using NowFn = std::function<Clock::time_point()>;

    /// Hard ceiling on tracked keys. Memory: about 130-160 bytes per bucket (an IPv6 /64 key
    /// heap-allocates), so roughly 150 MB per limiter and about 300 MB for the login and API
    /// limiters together at the ceiling.
    static constexpr std::size_t kMaxBuckets = std::size_t{1} << 20;
    /// Per mutex hold, a purge batch starts no new bucket once it has visited `kPurgeBatch`
    /// entries or walked `kPurgeBucketWalk` buckets (the second bound matters for a sparse map).
    /// The bucket it is in is always finished, so a batch visits under `kPurgeBatch` plus the
    /// length of one bucket. A bucket normally holds about one entry, but `std::hash` is not keyed, so keys
    /// chosen to collide would lengthen that hold. Stopping inside a bucket would re-walk its
    /// live entries on every batch and the pass might never end.
    static constexpr std::size_t kPurgeBatch = 4096;
    static constexpr std::size_t kPurgeBucketWalk = 4096;
    /// Pause between sweep batches so request threads can take the (unfair) mutex.
    static constexpr std::chrono::microseconds kSweepGap{150};
    /// A bucket idle this long is dropped by a purge.
    static constexpr std::chrono::seconds kStaleAfter{60};
    /// An at-cap miss runs at most one purge batch per this interval.
    static constexpr std::chrono::seconds kInlinePurgeInterval{1};

    explicit RateLimiter(int rate_per_second = 100, std::size_t max_buckets = kMaxBuckets,
                         NowFn now = nullptr);

    /// Try to consume a token for the given key. Returns true if allowed.
    bool allow(const std::string& key);

    /// Drop buckets idle for `kStaleAfter`: one best-effort pass over the map in short batches,
    /// releasing the mutex and pausing `kSweepGap` between them (a concurrent insert that
    /// rehashes can make a pass skip or revisit entries; the next sweep catches them).
    void purge_stale();

    /// Number of tracked keys (for monitoring).
    size_t bucket_count() const;

    /// The key ceiling this instance was built with.
    std::size_t max_buckets() const noexcept { return max_buckets_; }

    /// Requests served from the shared overflow bucket since the last call (then reset).
    std::uint64_t take_overflow_count() { return overflow_count_.exchange(0); }

    /// Purge batches run so far (inline and sweep). A test hook: it pins that an at-cap miss
    /// does not rescan on every request.
    std::uint64_t purge_batches_run() const { return purge_batches_.load(); }

private:
    friend struct RateLimiterTestAccess; // tests drive single purge batches (test_client_key.cpp)
    struct Bucket {
        double tokens;
        Clock::time_point last_refill;
        Clock::time_point last_used;
    };

    bool consume_locked(Bucket& b, Clock::time_point now);
    /// One bounded batch from `purge_cursor_`; true when the pass reached the end of the map.
    bool purge_batch_locked(Clock::time_point now);

    int rate_;
    std::size_t max_buckets_;
    NowFn now_;
    mutable std::mutex mu_;
    std::unordered_map<std::string, Bucket> buckets_;
    Bucket overflow_;
    Clock::time_point last_inline_purge_;
    std::size_t purge_cursor_{0};
    std::atomic<std::uint64_t> overflow_count_{0};
    std::atomic<std::uint64_t> purge_batches_{0};
};

/// The refusal every pre-routing rate-limit site sends: 429, `Retry-After: 1` and the A4
/// error envelope (`rate limit exceeded`, `correlation_id` matching the `X-Correlation-Id`
/// header, `retry_after_ms` 1000). One definition, so a limited probe path and the general
/// API path cannot drift apart.
void write_rate_limited_response(httplib::Response& res);

} // namespace yuzu::server
