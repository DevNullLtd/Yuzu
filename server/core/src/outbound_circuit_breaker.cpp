#include "outbound_circuit_breaker.hpp"

#include <yuzu/metrics.hpp>

#include <algorithm>
#include <string>
#include <utility>

namespace yuzu::server::outbound {
namespace {

constexpr const char* kTransitionsMetric = "yuzu_server_outbound_circuit_transitions_total";
constexpr const char* kSignalsMetric = "yuzu_server_outbound_circuit_signals_total";
constexpr const char* kDeferredMetric = "yuzu_server_outbound_circuit_deferred_total";
constexpr const char* kConnectionsMetric = "yuzu_server_outbound_circuit_connections";

/// The open time after `trips` opens in a row: the base, doubled once per earlier failed trial,
/// never more than the cap. The doubling stops after 20 steps and never overflows.
std::chrono::seconds open_duration(const CircuitBreakerConfig& config, std::size_t trips) noexcept {
    constexpr std::size_t kMaxDoublings = 20;
    const std::size_t doublings = std::min(trips > 0 ? trips - 1 : std::size_t{0}, kMaxDoublings);
    std::chrono::seconds d = config.open_base;
    for (std::size_t i = 0; i < doublings; ++i) {
        if (d >= config.open_cap)
            break;
        if (d > config.open_cap - d) // the double would pass the cap
            return config.open_cap;
        d += d;
    }
    return std::min(d, config.open_cap);
}

} // namespace

// ---- CircuitPermit ---------------------------------------------------------------------------

CircuitPermit::CircuitPermit(CircuitPermit&& other) noexcept
    : owner_(std::exchange(other.owner_, nullptr)), connection_id_(other.connection_id_),
      generation_(other.generation_), trial_(other.trial_) {}

CircuitPermit& CircuitPermit::operator=(CircuitPermit&& other) noexcept {
    if (this != &other) {
        release();
        owner_ = std::exchange(other.owner_, nullptr);
        connection_id_ = other.connection_id_;
        generation_ = other.generation_;
        trial_ = other.trial_;
    }
    return *this;
}

CircuitPermit::~CircuitPermit() noexcept {
    release();
}

CircuitTransition CircuitPermit::resolve(BreakerSignal signal,
                                         std::chrono::steady_clock::time_point now) noexcept {
    OutboundCircuitBreaker* const owner = std::exchange(owner_, nullptr);
    if (owner == nullptr)
        return {};
    return owner->resolve_permit(connection_id_, generation_, trial_, signal, now);
}

void CircuitPermit::release() noexcept {
    OutboundCircuitBreaker* const owner = std::exchange(owner_, nullptr);
    if (owner != nullptr)
        owner->release_permit(connection_id_, generation_, trial_);
}

// ---- OutboundCircuitBreaker ------------------------------------------------------------------

OutboundCircuitBreaker::OutboundCircuitBreaker(CircuitBreakerConfig config,
                                               yuzu::MetricsRegistry* /*unused: see the header*/)
    : config_(config) {}

bool OutboundCircuitBreaker::room_locked(Clock::time_point now) {
    if (entries_.size() < kMaxTracked)
        return true;
    // Full: drop the entries nothing has touched for longer than a failure run and an open time
    // can last together, then see.
    const auto idle = config_.failure_window + config_.open_cap;
    std::erase_if(entries_, [&](const auto& kv) { return now - kv.second.last_touch > idle; });
    return entries_.size() < kMaxTracked;
}

bool OutboundCircuitBreaker::start_term_locked(std::int64_t epoch) {
    const bool held = !entries_.empty();
    entries_.clear();
    epoch_ = epoch;
    ++generation_;
    return held;
}

void OutboundCircuitBreaker::grant_trial_locked(Entry& entry, Clock::time_point now) {
    entry.state = CircuitState::HalfOpen;
    entry.trial_out = true;
    entry.trial_id = ++next_trial_;
    entry.lease_until = now + config_.trial_lease;
}

CircuitAdmission OutboundCircuitBreaker::admit(const CircuitKey& key,
                                               Clock::time_point now) noexcept {
    CircuitAdmission out;
    try {
        if (key.epoch <= 0)
            return out; // no fence: not tracked
        const std::lock_guard<std::mutex> lock{mutex_};
        if (key.epoch < epoch_)
            return out; // a late worker of an older term: not tracked
        if (key.epoch > epoch_) {
            out.transition.cleared = start_term_locked(key.epoch);
        }
        const auto found = entries_.find(key.connection_id);
        if (found == entries_.end()) {
            out.kind = CircuitAdmission::Kind::Closed;
            out.permit = CircuitPermit{this, key.connection_id, generation_, 0};
            return out;
        }
        Entry& entry = found->second;
        entry.last_touch = now;
        switch (entry.state) {
        case CircuitState::Closed:
            out.kind = CircuitAdmission::Kind::Closed;
            out.permit = CircuitPermit{this, key.connection_id, generation_, 0};
            break;
        case CircuitState::Open:
            if (now < entry.open_until) {
                out.kind = CircuitAdmission::Kind::Deferred;
                out.wait = std::chrono::ceil<std::chrono::milliseconds>(entry.open_until - now);
                break;
            }
            grant_trial_locked(entry, now);
            out.kind = CircuitAdmission::Kind::Trial;
            out.permit = CircuitPermit{this, key.connection_id, generation_, entry.trial_id};
            out.transition.changed = true;
            out.transition.from = CircuitState::Open;
            out.transition.to = CircuitState::HalfOpen;
            out.transition.failures = entry.failures;
            break;
        case CircuitState::HalfOpen:
            if (entry.trial_out && now < entry.lease_until) {
                out.kind = CircuitAdmission::Kind::Deferred;
                out.wait =
                    std::chrono::duration_cast<std::chrono::milliseconds>(config_.half_open_defer);
                break;
            }
            grant_trial_locked(entry, now);
            out.kind = CircuitAdmission::Kind::Trial;
            out.permit = CircuitPermit{this, key.connection_id, generation_, entry.trial_id};
            break;
        }
        return out;
    } catch (...) {
        return CircuitAdmission{}; // fail open: admitted, untracked
    }
}

CircuitTransition OutboundCircuitBreaker::resolve_permit(std::int64_t connection_id,
                                                         std::uint64_t generation,
                                                         std::uint64_t trial, BreakerSignal signal,
                                                         Clock::time_point now) noexcept {
    CircuitTransition t;
    try {
        const std::lock_guard<std::mutex> lock{mutex_};
        if (generation != generation_)
            return t; // the table was emptied since this permit was issued
        auto found = entries_.find(connection_id);

        if (trial == 0) {
            // A send made while Closed. Only a Closed (or absent) entry takes its result: once the
            // breaker is Open or HalfOpen, only the trial can change it.
            if (found != entries_.end() && found->second.state != CircuitState::Closed)
                return t;
            if (signal == BreakerSignal::Neutral)
                return t;
            if (signal == BreakerSignal::Success) {
                if (found != entries_.end())
                    entries_.erase(found);
                return t;
            }
            if (found == entries_.end()) {
                if (!room_locked(now))
                    return t; // not tracked: its failures are not counted
                found = entries_.emplace(connection_id, Entry{}).first;
            }
            Entry& entry = found->second;
            entry.last_touch = now;
            if (entry.failures == 0 || now - entry.last_failure > config_.failure_window)
                entry.failures = 1;
            else
                ++entry.failures;
            entry.last_failure = now;
            if (entry.failures >= config_.failure_threshold) {
                entry.state = CircuitState::Open;
                entry.trips = 1;
                const auto open_for = open_duration(config_, entry.trips);
                entry.open_until = now + open_for;
                t.changed = true;
                t.from = CircuitState::Closed;
                t.to = CircuitState::Open;
                t.failures = entry.failures;
                t.open_for = open_for;
            }
            return t;
        }

        // The trial. It counts only if it is still the trial in flight.
        if (found == entries_.end())
            return t;
        Entry& entry = found->second;
        if (entry.state != CircuitState::HalfOpen || !entry.trial_out || entry.trial_id != trial)
            return t;
        entry.trial_out = false;
        entry.last_touch = now;
        if (signal == BreakerSignal::Neutral)
            return t; // stays HalfOpen; the next claim is the next trial
        t.changed = true;
        t.from = CircuitState::HalfOpen;
        t.failures = entry.failures;
        if (signal == BreakerSignal::Success) {
            t.to = CircuitState::Closed;
            entries_.erase(found);
            return t;
        }
        ++entry.trips;
        entry.state = CircuitState::Open;
        const auto open_for = open_duration(config_, entry.trips);
        entry.open_until = now + open_for;
        t.to = CircuitState::Open;
        t.open_for = open_for;
        return t;
    } catch (...) {
        return CircuitTransition{}; // the signal is dropped
    }
}

void OutboundCircuitBreaker::release_permit(std::int64_t connection_id, std::uint64_t generation,
                                            std::uint64_t trial) noexcept {
    if (trial == 0)
        return;
    try {
        const std::lock_guard<std::mutex> lock{mutex_};
        if (generation != generation_)
            return;
        const auto found = entries_.find(connection_id);
        if (found == entries_.end())
            return;
        Entry& entry = found->second;
        if (entry.state == CircuitState::HalfOpen && entry.trial_out && entry.trial_id == trial)
            entry.trial_out = false;
    } catch (...) {
        // A lock failure: the lease frees the slot.
    }
}

CircuitTransition OutboundCircuitBreaker::append_open(std::vector<std::int64_t>& out,
                                                      std::int64_t epoch,
                                                      Clock::time_point now) noexcept {
    CircuitTransition t;
    try {
        if (epoch <= 0)
            return t; // no fence: nothing is tracked
        const std::lock_guard<std::mutex> lock{mutex_};
        if (epoch < epoch_)
            return t; // a late worker of an older term: lists nothing
        if (epoch > epoch_) {
            t.cleared = start_term_locked(epoch);
            return t; // a new term starts empty: nothing from the old one is listed
        }
        for (const auto& [id, entry] : entries_) {
            if (entry.state == CircuitState::Open && now < entry.open_until)
                out.push_back(id);
        }
    } catch (...) {
        // Whatever was appended stays; the connections not listed are claimed as before.
    }
    return t;
}

OutboundCircuitBreaker::Counts OutboundCircuitBreaker::counts() const noexcept {
    Counts c;
    try {
        const std::lock_guard<std::mutex> lock{mutex_};
        for (const auto& kv : entries_) {
            if (kv.second.state == CircuitState::Open)
                ++c.open;
            else if (kv.second.state == CircuitState::HalfOpen)
                ++c.half_open;
        }
    } catch (...) {
        return Counts{};
    }
    return c;
}

std::vector<CircuitSnapshotRow> OutboundCircuitBreaker::snapshot(std::int64_t epoch,
                                                                 Clock::time_point now) const {
    std::vector<CircuitSnapshotRow> rows;
    const std::lock_guard<std::mutex> lock{mutex_};
    // A table holds entries only under a term above 0, so epoch 0 and below never match.
    if (epoch != epoch_) {
        return rows;
    }
    rows.reserve(entries_.size());
    for (const auto& [id, entry] : entries_) {
        CircuitSnapshotRow row;
        row.connection_id = id;
        row.state = entry.state;
        row.failures = entry.failures;
        row.trips = entry.trips;
        if (entry.state == CircuitState::Open && entry.open_until > now) {
            row.retry_in = std::chrono::ceil<std::chrono::seconds>(entry.open_until - now);
        }
        rows.push_back(row);
    }
    std::ranges::sort(rows, {}, &CircuitSnapshotRow::connection_id);
    return rows;
}

CircuitTransition OutboundCircuitBreaker::clear() noexcept {
    CircuitTransition t;
    try {
        const std::lock_guard<std::mutex> lock{mutex_};
        t.cleared = !entries_.empty();
        entries_.clear();
        ++generation_;
    } catch (...) {
        return CircuitTransition{};
    }
    return t;
}

std::size_t OutboundCircuitBreaker::tracked() const noexcept {
    try {
        const std::lock_guard<std::mutex> lock{mutex_};
        return entries_.size();
    } catch (...) {
        return 0;
    }
}

void OutboundCircuitBreaker::seed_metrics(yuzu::MetricsRegistry& m) {
    m.describe(kTransitionsMetric, "Outbound circuit breaker transitions, by the state entered",
               "counter");
    m.describe(kSignalsMetric, "Outbound send results counted by the circuit breaker, by signal",
               "counter");
    m.describe(kDeferredMetric,
               "Outbound claims given back unsent because the connection's circuit is open",
               "counter");
    m.describe(kConnectionsMetric,
               "Outbound connections with an open or half-open circuit now, on this replica",
               "gauge");
    for (const char* to : {"open", "half_open", "closed"})
        m.counter(kTransitionsMetric, {{"to", to}});
    for (const char* signal : {"failure", "success", "neutral"})
        m.counter(kSignalsMetric, {{"signal", signal}});
    m.counter(kDeferredMetric);
    for (const char* state : {"open", "half_open"})
        m.gauge(kConnectionsMetric, {{"state", state}});
}

} // namespace yuzu::server::outbound
