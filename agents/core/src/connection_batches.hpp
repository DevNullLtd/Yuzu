#pragma once
#include <yuzu/agent/connection_evidence.hpp>
#include <algorithm>
#include <deque>
#include <format>
#include <mutex>
#include <optional>

namespace yuzu::connections {
// Only OS lifecycle events enter this buffer. A snapshot must never increment
// the same counter for a long-lived socket on every pass.
class Batches {
    struct Entry {
        Clock::time_point received;
        Observation row;
    };
    mutable std::mutex mu_;
    std::deque<Entry> rows_;
    std::uint64_t observed_{}, opened_{}, closed_{}, unknown_{}, evicted_{};
    bool online_{}, loss_{}, limited_{};
    std::optional<std::size_t> active_;
    std::optional<Clock::time_point> sampled_;
    static constexpr auto retention = std::chrono::seconds{300};
    void expire(Clock::time_point now) {
        while (!rows_.empty() && now - rows_.front().received >= retention)
            rows_.pop_front();
    }

public:
    static constexpr std::size_t capacity = 10000;
    static constexpr std::size_t page = 1024;
    void source(bool online, bool loss = false, bool limited = false) {
        std::lock_guard lock(mu_);
        online_ = online;
        loss_ |= loss;
        limited_ |= limited;
    }
    void add(Observation row) {
        if (!row.observed_ms)
            row.observed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                  std::chrono::system_clock::now().time_since_epoch())
                                  .count();
        std::lock_guard lock(mu_);
        const auto now = Clock::now();
        expire(now);
        if (rows_.size() == capacity) {
            rows_.pop_front();
            ++evicted_;
        }
        ++observed_;
        opened_ += row.event == "connect" || row.event == "accept" || row.event == "established";
        closed_ += row.event == "close" || row.event == "destroy";
        unknown_ += !row.pid;
        rows_.push_back({now, std::move(row)});
    }
    void sample(std::optional<std::size_t> active) {
        std::lock_guard lock(mu_);
        active_ = active;
        sampled_ = Clock::now();
        expire(*sampled_);
    }
    // Non-consuming, newest page returned in chronological order. Only
    // receipt time controls retention, even when the wall clock jumps.
    Capture history(std::chrono::seconds span, std::uint32_t pid) {
        std::lock_guard lock(mu_);
        Capture out;
        out.status = agent::BoundedStatus::Completed;
        out.coverage = online_ ? "history+partial" : "history+source_unavailable+partial";
        if (limited_)
            out.coverage += "+nstat_limited";
        if (loss_ || evicted_)
            out.coverage += "+loss";
        auto now = Clock::now();
        expire(now);
        for (auto it = rows_.rbegin(); it != rows_.rend() && now - it->received < span; ++it) {
            if (pid && it->row.pid != pid)
                continue;
            if (out.rows.size() == page) {
                out.truncated = true;
                out.coverage += "+page_limit";
                break;
            }
            out.rows.push_back(it->row);
        }
        std::reverse(out.rows.begin(), out.rows.end());
        return out;
    }
    std::string heartbeat() {
        std::lock_guard lock(mu_);
        auto now = Clock::now();
        expire(now);
        const auto age =
            sampled_ ? std::chrono::duration_cast<std::chrono::seconds>(now - *sampled_).count()
                     : 0;
        // v1, online, received, established, closed, no PID, evictions,
        // known source loss, ring size, live established + 1 (0 absent), age,
        // source type (ETW=1, limited nstat=2, other=0).
#ifdef _WIN32
        constexpr int etw = 1;
#else
        constexpr int etw = 0;
#endif
        return std::format("1,{},{},{},{},{},{},{},{},{},{},{}", int(online_), observed_, opened_,
                           closed_, unknown_, evicted_, int(loss_), rows_.size(),
                           active_ ? *active_ + 1 : 0, age, limited_ ? 2 : etw);
    }
};
} // namespace yuzu::connections
