#include "execution_event_bus.hpp"

#include <algorithm>

namespace yuzu::server {

std::shared_ptr<ExecutionEventBus::Channel>
ExecutionEventBus::get_or_create(const std::string& execution_id) {
    {
        std::shared_lock<std::shared_mutex> rl(map_mu_);
        auto it = channels_.find(execution_id);
        if (it != channels_.end()) return it->second;
    }
    std::unique_lock<std::shared_mutex> wl(map_mu_);
    // Re-check after upgrading — another thread may have inserted while
    // we were waiting for the unique lock.
    auto it = channels_.find(execution_id);
    if (it != channels_.end()) return it->second;
    auto ch = std::make_shared<Channel>();
    channels_.emplace(execution_id, ch);
    return ch;
}

std::shared_ptr<ExecutionEventBus::Channel>
ExecutionEventBus::find(const std::string& execution_id) const {
    std::shared_lock<std::shared_mutex> rl(map_mu_);
    auto it = channels_.find(execution_id);
    return it == channels_.end() ? nullptr : it->second;
}

std::size_t ExecutionEventBus::subscribe(const std::string& execution_id, Listener listener) {
    auto ch = get_or_create(execution_id);
    std::lock_guard<std::mutex> g(ch->mu);
    auto id = ++ch->next_sub_id;
    ch->listeners.emplace(id, std::move(listener));
    return id;
}

std::size_t ExecutionEventBus::subscribe_and_replay(const std::string& execution_id,
                                                    std::uint64_t since_id, Listener listener) {
    auto ch = get_or_create(execution_id);
    std::lock_guard<std::mutex> g(ch->mu);
    // Install FIRST - the emplace is the only allocating step, so an insertion failure
    // throws before any replay side effect. Then replay under the SAME lock so no publisher
    // can interleave between the install and the replay (the race replay_since+subscribe
    // leaves open). `it` stays valid for the loop: nothing rehashes the map while we hold mu.
    auto id = ++ch->next_sub_id;
    auto it = ch->listeners.emplace(id, std::move(listener)).first;
    for (const auto& ev : ch->buffer) {
        if (ev.id > since_id) it->second(ev);
    }
    return id;
}

void ExecutionEventBus::unsubscribe(const std::string& execution_id, std::size_t sub_id) {
    auto ch = find(execution_id);
    if (!ch) return;
    std::lock_guard<std::mutex> g(ch->mu);
    ch->listeners.erase(sub_id);
}

void ExecutionEventBus::publish(const std::string& execution_id, const std::string& event_type,
                                const std::string& data, bool is_terminal) {
    auto ch = get_or_create(execution_id);

    ExecutionEvent ev;
    ev.event_type = event_type;
    ev.data = data;
    ev.timestamp_ms = now_ms();

    {
        std::lock_guard<std::mutex> g(ch->mu);
        // HA WS-2a-2 (Option A, self-adversarial K1): the bus id is the
        // per-channel counter, assigned HERE under the channel mutex in PUBLISH
        // order — so buffer order == id order and a `Last-Event-ID` reconnect
        // (`ev.id > since_id`) can never skip an undelivered event. The durable
        // global event_outbox.event_id is NOT used as the live bus id: assigning
        // it at INSERT and publishing post-commit would let two concurrent
        // same-execution transitions invert id vs publish order, stranding a
        // committed event from a cursor-based subscriber on a SINGLE replica. The
        // durable id lives in the outbox for the slice-2 durable failover replay
        // (ORDER BY event_id), where cross-replica cursor stability belongs.
        ev.id = ch->next_id++;
        ch->buffer.push_back(ev);
        while (ch->buffer.size() > kBufferCap) {
            ch->buffer.pop_front();
            // OBS-3: per-channel ring overflow counter, aggregated bus-wide.
            // Operators tune kBufferCap (or upgrade to per-execution sizing
            // — see Deferred-1 / issue #696) when this counter starts moving.
            events_dropped_.fetch_add(1, std::memory_order_relaxed);
        }
        if (is_terminal && !ch->terminal) {
            ch->terminal = true;
            ch->terminal_at_ms = ev.timestamp_ms;
            // C5 (#2409): name the exact terminal event, atomically with the flag.
            ch->first_terminal_id = ev.id;
        }
        // Fan out under the channel mutex — listeners must not block.
        // The intended pattern is queue-and-notify on a per-connection
        // SseSinkState, which is non-blocking.
        for (auto& [_, fn] : ch->listeners) {
            fn(ev);
        }
    }

    // Opportunistic GC. Throttled to at most once per kMinGcIntervalMs
    // (perf-B2) — the previous comment claimed amortised O(1) but no
    // throttle existed; every publish walked the entire channels_ map.
    gc_terminal_channels();
}

void ExecutionEventBus::replay_since(const std::string& execution_id, std::uint64_t since_id,
                                     const Listener& listener) const {
    auto ch = find(execution_id);
    if (!ch) return;
    std::lock_guard<std::mutex> g(ch->mu);
    for (const auto& ev : ch->buffer) {
        if (ev.id > since_id) listener(ev);
    }
}

std::vector<ExecutionEvent>
ExecutionEventBus::snapshot(const std::string& execution_id) const {
    auto ch = find(execution_id);
    if (!ch) return {};
    std::lock_guard<std::mutex> g(ch->mu);
    return std::vector<ExecutionEvent>(ch->buffer.begin(), ch->buffer.end());
}

std::size_t ExecutionEventBus::subscriber_count(const std::string& execution_id) const {
    auto ch = find(execution_id);
    if (!ch) return 0;
    std::lock_guard<std::mutex> g(ch->mu);
    return ch->listeners.size();
}

std::size_t ExecutionEventBus::channel_count() const {
    std::shared_lock<std::shared_mutex> rl(map_mu_);
    return channels_.size();
}

std::size_t ExecutionEventBus::gc_terminal_channels() {
    auto now = now_ms();

    // perf-B2 throttle. The previous comment claimed amortised O(1) but
    // no throttle existed — every publish walked all channels_, took
    // each per-channel lock, and dropped under contention. Now the full
    // sweep runs at most once per kMinGcIntervalMs; the early-return
    // path is a single relaxed atomic load + compare.
    auto last_gc = last_gc_at_ms_.load(std::memory_order_relaxed);
    if (now - last_gc < kMinGcIntervalMs) {
        return 0;
    }

    // Claim the sweep BEFORE doing it, so that exactly one publisher sweeps per interval:
    // a publisher that finds a sweep due while another is running would otherwise start a
    // sweep of its own and queue behind the same channel mutexes. Only the publisher whose
    // exchange wins sweeps; the rest return as if the sweep were not yet due. The stamp
    // is written regardless of whether anything is collected: the O(channels) inspection
    // is paid either way, and the throttle should reflect that. A channel that was busy
    // is looked at again one interval later.
    if (!last_gc_at_ms_.compare_exchange_strong(last_gc, now, std::memory_order_relaxed)) {
        return 0;
    }
    // OBS-3: increment sweeps counter.
    gc_sweeps_.fetch_add(1, std::memory_order_relaxed);

    auto deadline = now - kRetentionAfterTerminalSec * 1000;

    // First pass: collect candidates under the read lock so we never
    // hold the write lock while inspecting per-channel state.
    //
    // A channel whose mutex is busy is skipped, never waited for. Its mutex is held by a
    // publisher that is running listeners, or by a subscriber, and either way the channel
    // is in use and not a victim. Waiting here would put this publisher, and every
    // publisher after it that needs the map lock, behind whatever is running inside that
    // channel's listeners.
    std::vector<std::string> victims;
    {
        std::shared_lock<std::shared_mutex> rl(map_mu_);
        victims.reserve(channels_.size());
        for (const auto& [id, ch] : channels_) {
            std::unique_lock<std::mutex> g(ch->mu, std::try_to_lock);
            if (!g.owns_lock())
                continue;
            if (ch->terminal && ch->terminal_at_ms <= deadline && ch->listeners.empty()) {
                victims.push_back(id);
            }
        }
    }

    if (victims.empty()) return 0;

    std::size_t removed = 0;
    // The map holds the only shared_ptr to each channel collected here
    // (terminal, no listeners), so erase() would destroy the Channel —
    // and the mutex the lock_guard below still holds — synchronously
    // inside the loop. Park victims in `dead` so destruction happens
    // only after every per-channel lock has been released (#1198).
    std::vector<std::shared_ptr<Channel>> dead;
    dead.reserve(victims.size()); // no alloc (throw path) under the write lock
    {
        std::unique_lock<std::shared_mutex> wl(map_mu_);
        for (const auto& id : victims) {
            auto it = channels_.find(id);
            if (it == channels_.end()) continue;
            // `keep` must be declared before `g`: if anything below throws,
            // unwinding unlocks `g` before `keep` can drop the last reference.
            std::shared_ptr<Channel> keep = it->second; // outlives erase()
            // Re-check terminal+empty under the per-channel mutex — a late
            // subscriber may have joined between the two passes. try_lock, because
            // this runs under the map's WRITE lock: waiting here would hold off every
            // publisher that needs the map. A busy channel is in use; the next sweep
            // sees it again.
            std::unique_lock<std::mutex> g(keep->mu, std::try_to_lock);
            if (!g.owns_lock())
                continue;
            if (keep->terminal && keep->terminal_at_ms <= deadline &&
                keep->listeners.empty()) {
                channels_.erase(it);
                dead.push_back(std::move(keep));
                ++removed;
            }
        }
    }
    // `dead` is destroyed at function exit, after all locks are released.
    if (removed > 0) {
        gc_channels_.fetch_add(removed, std::memory_order_relaxed);
    }
    return removed;
}

std::size_t ExecutionEventBus::subscribers_total() const {
    // Copy the channel pointers under the map lock and read each channel with the map lock
    // released: a channel mutex can be held for as long as its listeners run, and waiting
    // for one under the map's read lock would hold off every publisher that must create a
    // channel.
    std::vector<std::shared_ptr<Channel>> snapshot;
    {
        std::shared_lock<std::shared_mutex> rl(map_mu_);
        snapshot.reserve(channels_.size());
        for (const auto& [_, ch] : channels_)
            snapshot.push_back(ch);
    }
    std::size_t total = 0;
    for (const auto& ch : snapshot) {
        std::lock_guard<std::mutex> g(ch->mu);
        total += ch->listeners.size();
    }
    return total;
}

} // namespace yuzu::server
