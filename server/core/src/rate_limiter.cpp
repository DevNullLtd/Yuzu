#include "rate_limiter.hpp"

#include "rest_a4_envelope_http.hpp"

#include <httplib.h>

#include <algorithm>
#include <cstdint>
#include <thread>
#include <utility>
#include <vector>

namespace yuzu::server {

RateLimiter::RateLimiter(int rate_per_second, std::size_t max_buckets, NowFn now)
    : rate_(std::max(1, rate_per_second)), max_buckets_(std::max<std::size_t>(1, max_buckets)),
      now_(now ? std::move(now) : NowFn([] { return Clock::now(); })) {
    const auto t = now_();
    overflow_ = Bucket{static_cast<double>(rate_), t, t};
    last_inline_purge_ = t;
}

bool RateLimiter::consume_locked(Bucket& b, Clock::time_point now) {
    // Refill tokens based on elapsed time (a clock that did not advance adds nothing).
    const auto elapsed = std::max(0.0, std::chrono::duration<double>(now - b.last_refill).count());
    b.tokens = std::min(static_cast<double>(rate_), b.tokens + elapsed * rate_);
    b.last_refill = now;
    b.last_used = now;
    if (b.tokens >= 1.0) {
        b.tokens -= 1.0;
        return true;
    }
    return false;
}

bool RateLimiter::allow(const std::string& key) {
    std::lock_guard lock(mu_);
    const auto now = now_();

    if (auto it = buckets_.find(key); it != buckets_.end())
        return consume_locked(it->second, now);

    if (buckets_.size() >= max_buckets_) {
        // At the cap: at most ONE bounded purge batch per interval (never a scan per miss), then
        // a still-full map serves this NEW key from the shared overflow bucket.
        if (now - last_inline_purge_ >= kInlinePurgeInterval) {
            last_inline_purge_ = now;
            purge_batch_locked(now);
        }
        if (buckets_.size() >= max_buckets_) {
            overflow_count_.fetch_add(1, std::memory_order_relaxed);
            return consume_locked(overflow_, now);
        }
    }
    Bucket b{static_cast<double>(rate_) - 1.0, now, now};
    buckets_.emplace(key, b);
    return true;
}

bool RateLimiter::purge_batch_locked(Clock::time_point now) {
    purge_batches_.fetch_add(1, std::memory_order_relaxed);
    const auto cutoff = now - kStaleAfter;
    const std::size_t nb = buckets_.bucket_count();
    // Bounded by BOTH entries visited and buckets walked: a sparse map (after a flood) has far
    // more buckets than entries, and walking empty buckets is work under the mutex too.
    std::size_t visited = 0;
    std::size_t walked = 0;
    std::vector<std::string> stale;
    while (purge_cursor_ < nb && visited < kPurgeBatch && walked < kPurgeBucketWalk) {
        for (auto it = buckets_.begin(purge_cursor_); it != buckets_.end(purge_cursor_); ++it) {
            ++visited;
            if (it->second.last_used < cutoff)
                stale.push_back(it->first);
        }
        ++purge_cursor_;
        ++walked;
    }
    for (const auto& k : stale)
        buckets_.erase(k);
    // The cursor is a bucket index. An insert between batches can rehash and change the bucket
    // count, so a pass is best-effort: it can skip or revisit entries, and what it misses is
    // caught by the next sweep (15 s later) or the next at-cap batch. Nothing depends on a pass
    // being exact; only on every batch being short.
    if (purge_cursor_ >= nb) {
        purge_cursor_ = 0;
        return true;
    }
    return false;
}

void RateLimiter::purge_stale() {
    {
        std::lock_guard lock(mu_);
        purge_cursor_ = 0;
    }
    for (;;) {
        {
            std::lock_guard lock(mu_);
            if (purge_batch_locked(now_()))
                return;
        }
        // std::mutex is not fair: re-taking it at once would starve request threads for the
        // whole pass. Hand it over with a short pause. SWEEP PATH ONLY: the inline at-cap batch
        // (allow()) never sleeps, it holds a request thread.
        std::this_thread::sleep_for(kSweepGap);
    }
}

size_t RateLimiter::bucket_count() const {
    std::lock_guard lock(mu_);
    return buckets_.size();
}

void write_rate_limited_response(httplib::Response& res) {
    res.status = 429;
    res.set_header("Retry-After", "1");
    // The A4 envelope: `correlation_id` is the one carried in `X-Correlation-Id` (minted here
    // when no upstream gate set it), and `retry_after_ms` agrees with the `Retry-After` header.
    res.set_content(detail::error_json_a4(429, "rate limit exceeded",
                                          detail::ensure_correlation_id(res),
                                          std::int64_t{1000}, {}),
                    "application/json");
}

} // namespace yuzu::server
