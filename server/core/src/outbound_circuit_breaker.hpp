#pragma once

/// @file outbound_circuit_breaker.hpp
/// A per-connection circuit breaker for the outbound sender (PR 2.2). It keeps, per connection, a
/// run of consecutive send failures and, once the run is long enough, stops the sender asking that
/// connection's vendor for a while. It reduces load on a vendor that is down or hanging; it is not
/// a safety control, and an open breaker never changes how an answer is settled.
///
/// States per connection:
///  - Closed: sends go out. An entry exists only while a failure run is going.
///  - Open: no sends until `open_until`. `admit` answers Deferred.
///  - HalfOpen: exactly one trial send at a time. A Success closes the breaker; a Failure opens it
///    again for a longer time (the open time doubles per failed trial up to a cap).
///
/// What counts (`breaker_signal`): a transport failure, a time-out and a 5xx answer are Failures;
/// any other answer is a Success; a throttle (HTTP 429, or any answer the sender read as a request
/// to slow down) and everything that says nothing about the vendor (our own policy, capacity or
/// clock, a protocol anomaly) is Neutral and leaves the failure run alone.
///
/// Usage: `admit` before a send. Closed and Trial admissions carry a `CircuitPermit`; resolve it
/// with the signal of the send, or release it (or let it go out of scope) when nothing was sent. A
/// permit must not outlive the breaker that issued it. The permit's signal is applied only if it
/// still belongs to the same table: a result that arrives after the table was cleared, after the
/// new leader term has started at the breaker (the first `admit` or `append_open` under the new
/// epoch), or after its trial was given up (the lease ran out and another trial was granted) is
/// ignored. A result of the earlier term that arrives before the new term has started is counted;
/// the call that starts the new term empties whatever it counted.
///
/// A new leader term (a higher epoch in the key of `admit`, or in the call of `append_open`)
/// empties the table: the state is rebuilt from new sends on the new leader. State is in memory
/// only and lost on restart.
///
/// Pure of I/O and of any clock: `now` is passed in. No log, metric or audit call is made inside
/// a lock; the calls return small values and the caller reports them. Thread-safe: one mutex
/// guards the table. Bounded: at most `kMaxTracked` connections are tracked; when the table is
/// full of live entries a connection not yet tracked is admitted but its failures are not counted.
/// If the breaker itself fails (a lock or an allocation), `admit` answers Untracked, which is what
/// the sender does without a breaker, and a signal is dropped.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <unordered_map>
#include <vector>

#include "outbound_request.hpp"
#include "outbound_send_outcome.hpp"

namespace yuzu {
class MetricsRegistry;
}

namespace yuzu::server::outbound {

struct CircuitBreakerConfig {
    /// Consecutive Failures that open the breaker.
    std::size_t failure_threshold = 5;
    /// The longest gap between two Failures of one run; a longer gap restarts the count.
    std::chrono::seconds failure_window{300};
    /// The first open time; it doubles per consecutive failed trial.
    std::chrono::seconds open_base{30};
    /// The longest open time. Kept under five minutes so a trial is due at least that often.
    std::chrono::seconds open_cap{240};
    /// How long an unresolved trial holds the trial slot before another trial may be granted.
    std::chrono::seconds trial_lease = kClaimTtl;
    /// The wait given to a send that finds a trial already in flight.
    std::chrono::seconds half_open_defer{5};
};

/// The state names in logs, audit detail and metric labels are closed, lower case: `closed`, `open`
/// and `half_open`.
enum class CircuitState : std::uint8_t { Closed, Open, HalfOpen };

/// The signal names in metric labels are `success`, `failure` and `neutral`.
enum class BreakerSignal : std::uint8_t { Success, Failure, Neutral };

/// What one finished send tells the breaker. A pure function of facts the sender already holds;
/// it never reads a definition's rules. The reason decides (the transport's outcome is implied by
/// it), the status is read only for a complete answer, and `throttled` (the sender read the answer
/// as a request to slow down) wins over everything: a throttle is neither a Failure nor a Success.
///  - Failure: the destination was not reachable or did not answer in time (`PreWriteError`,
///    `DeadlineDuringConnect`, `DestinationUnresolved`, `DeadlineExceeded`,
///    `ErrorAfterHeaderWriter`, `ErrorNotAllowListed`, `ReconnectRefused`, `ExceptionDuringSend`),
///    a 2xx whose body the deadline cut (`SuccessDeadline`), or a complete answer with a status of
///    500 to 599.
///  - Success: a complete answer with a status of 200 to 499 other than 429, and the other
///    effect-assumed reasons (a 2xx status line was read: the vendor is up).
///  - Neutral: everything else, including a status outside 200 to 599, `kCount` and any value
///    outside the enum.
/// Every reason has its own case (no `default`), so a new reason without a signal warns under
/// -Wswitch.
[[nodiscard]] constexpr BreakerSignal breaker_signal(SendOutcome /*implied by the reason*/,
                                                     OutcomeReason reason, int status,
                                                     bool throttled) noexcept {
    using R = OutcomeReason;
    if (throttled)
        return BreakerSignal::Neutral;
    switch (reason) {
    case R::PreWriteError:
    case R::DeadlineDuringConnect:
    case R::DestinationUnresolved:
    case R::DeadlineExceeded:
    case R::ErrorAfterHeaderWriter:
    case R::ErrorNotAllowListed:
    case R::ReconnectRefused:
    case R::ExceptionDuringSend:
    case R::SuccessDeadline:
        return BreakerSignal::Failure;
    case R::SuccessOverCap:
    case R::SuccessTruncated:
    case R::SuccessBodyReadFailed:
    case R::SuccessBodyEncoded:
        return BreakerSignal::Success;
    case R::Complete:
        if (status >= 500 && status <= 599)
            return BreakerSignal::Failure;
        if (status >= 200 && status <= 499 && status != 429)
            return BreakerSignal::Success;
        return BreakerSignal::Neutral;
    case R::InvalidRequest:
    case R::DestinationRefused:
    case R::DestinationResolverBusy:
    case R::DeadlineBeforeConnect:
    case R::LocalResourceUnavailable:
    case R::FinalBeforeBody:
    case R::FinalMidBody:
    case R::FinalAckUnsampled:
    case R::kCount:
        break;
    }
    return BreakerSignal::Neutral;
}

/// Which connection, in which leader term. Epoch 0 (no fence) is not tracked.
struct CircuitKey {
    std::int64_t connection_id = 0;
    std::int64_t epoch = 0;
};

/// What one call changed, for the caller to report (a metric, a log line, an audit row).
struct CircuitTransition {
    bool changed = false;
    CircuitState from = CircuitState::Closed, to = CircuitState::Closed;
    /// The consecutive Failures counted when the breaker opened.
    std::size_t failures = 0;
    /// The open time, set when `to` is Open.
    std::chrono::seconds open_for{0};
    /// A new leader term, or `clear`, emptied a table that held entries.
    bool cleared = false;
};

/// One tracked connection as `snapshot` reports it. `trips` is the number of times it has opened
/// since it last closed. `retry_in` is the time left until an Open breaker is due for a trial,
/// rounded up to whole seconds and never below 0; it is 0 in every other state, and for an Open
/// breaker that is already due.
struct CircuitSnapshotRow {
    std::int64_t connection_id = 0;
    CircuitState state = CircuitState::Closed;
    std::size_t failures = 0;
    std::size_t trips = 0;
    std::chrono::seconds retry_in{0};
};

class OutboundCircuitBreaker;

/// Move-only. Empty by default. Records the result of one admitted send, once. An unresolved
/// permit that holds the trial slot gives the slot up when it is released or destroyed; that is
/// not a Failure.
class CircuitPermit {
public:
    CircuitPermit() noexcept = default;
    CircuitPermit(const CircuitPermit&) = delete;
    CircuitPermit& operator=(const CircuitPermit&) = delete;
    CircuitPermit(CircuitPermit&& other) noexcept;
    CircuitPermit& operator=(CircuitPermit&& other) noexcept;
    ~CircuitPermit() noexcept;

    /// Records the signal of the send. Once: after it the permit is spent and a further call, or
    /// a call on an empty permit, changes nothing.
    CircuitTransition resolve(BreakerSignal signal,
                              std::chrono::steady_clock::time_point now) noexcept;
    /// Gives up the trial slot, if the permit holds it, without a signal. The permit is spent.
    void release() noexcept;

private:
    friend class OutboundCircuitBreaker;
    CircuitPermit(OutboundCircuitBreaker* owner, std::int64_t connection_id,
                  std::uint64_t generation, std::uint64_t trial) noexcept
        : owner_(owner), connection_id_(connection_id), generation_(generation), trial_(trial) {}

    OutboundCircuitBreaker* owner_ = nullptr;
    std::int64_t connection_id_ = 0;
    std::uint64_t generation_ = 0; ///< the table generation the permit was issued in
    std::uint64_t trial_ = 0;      ///< the trial's number; 0 for a send made while Closed
};

struct CircuitAdmission {
    enum class Kind : std::uint8_t {
        Untracked, ///< send; the breaker keeps no record of it (no fence, an older term, an
                   ///< internal failure)
        Closed,    ///< send; carries a permit
        Trial,     ///< send as the one trial; carries a permit
        Deferred   ///< do not send; give the claim back after `wait`
    } kind = Kind::Untracked;
    std::chrono::milliseconds wait{0}; ///< Deferred only
    CircuitTransition transition; ///< Open to HalfOpen when a trial was granted; `cleared` when
                                  ///< the epoch moved
    CircuitPermit permit;         ///< Closed and Trial carry one; Deferred and Untracked do not
};

class OutboundCircuitBreaker {
public:
    using Clock = std::chrono::steady_clock;
    static constexpr std::size_t kMaxTracked = 4096;

    /// The registry is accepted for the sender's wiring and not kept: the breaker makes no metric
    /// call, the sender reports each returned transition after the call (see `seed_metrics`).
    explicit OutboundCircuitBreaker(CircuitBreakerConfig config = {},
                                    yuzu::MetricsRegistry* metrics = nullptr);
    OutboundCircuitBreaker(const OutboundCircuitBreaker&) = delete;
    OutboundCircuitBreaker& operator=(const OutboundCircuitBreaker&) = delete;
    OutboundCircuitBreaker(OutboundCircuitBreaker&&) = delete;
    OutboundCircuitBreaker& operator=(OutboundCircuitBreaker&&) = delete;
    ~OutboundCircuitBreaker() = default;

    /// May a send to the connection go out at `now`? A key with a higher epoch than any seen
    /// empties the table first; a lower epoch, or epoch 0, is Untracked. An Open breaker that is
    /// not yet due answers Deferred with the time left; one that is due grants the trial in the
    /// same call, and so does a HalfOpen breaker with no trial in flight (or one whose lease ran
    /// out). A HalfOpen breaker with a trial in flight answers Deferred.
    [[nodiscard]] CircuitAdmission admit(const CircuitKey& key, Clock::time_point now) noexcept;

    /// Appends the connections that are Open and not yet due, so the claim loop can leave their
    /// work unclaimed. HalfOpen connections are not listed, so the trial can be claimed. `epoch` is
    /// the fence epoch of the claim: a higher one than any seen starts a new term as `admit` does
    /// (the table is emptied, nothing is listed, and the returned transition has `cleared` set
    /// when it held entries); a lower one, or epoch 0, lists nothing.
    CircuitTransition append_open(std::vector<std::int64_t>& out, std::int64_t epoch,
                                  Clock::time_point now) noexcept;

    struct Counts {
        std::size_t open = 0, half_open = 0;
    };
    /// Connections in each state now. A breaker stays Open until a claim finds it due.
    [[nodiscard]] Counts counts() const noexcept;

    /// A read-only copy of the table for the leader term `epoch`, one row per tracked connection,
    /// ordered by connection id. A Closed row is a failure run still short of the threshold. Empty
    /// when `epoch` is 0 or below, or is not the term the table belongs to (a term that has not
    /// made its first `admit` or `append_open` holds nothing yet, so the reader is told nothing
    /// rather than the previous term's entries). It changes nothing: no entry, term or counter
    /// moves, and no transition results. One lock; `now` is passed in. Unlike the other calls it is
    /// not `noexcept`: a lock or allocation failure reaches the caller, who must treat it as "not
    /// known", never as an empty table.
    [[nodiscard]] std::vector<CircuitSnapshotRow> snapshot(std::int64_t epoch,
                                                           Clock::time_point now) const;

    /// Empties the table (leadership lost). Permits issued before are ignored when resolved.
    CircuitTransition clear() noexcept;

    /// Connections tracked now (for tests and the bound).
    [[nodiscard]] std::size_t tracked() const noexcept;

    /// Describes the four breaker metrics and creates every series at 0.
    static void seed_metrics(yuzu::MetricsRegistry& metrics);

private:
    friend class CircuitPermit;

    struct Entry {
        CircuitState state = CircuitState::Closed;
        std::size_t failures = 0;
        std::size_t trips = 0; ///< the number of times it has opened since it last closed
        Clock::time_point last_failure{};
        Clock::time_point open_until{};
        Clock::time_point last_touch{};
        Clock::time_point lease_until{};
        std::uint64_t trial_id = 0;
        bool trial_out = false;
    };

    CircuitTransition resolve_permit(std::int64_t connection_id, std::uint64_t generation,
                                     std::uint64_t trial, BreakerSignal signal,
                                     Clock::time_point now) noexcept;
    void release_permit(std::int64_t connection_id, std::uint64_t generation,
                        std::uint64_t trial) noexcept;
    /// Makes room for one new key; false when the table is still full of live entries.
    bool room_locked(Clock::time_point now);
    /// Starts the leader term `epoch`: empties the table and makes every earlier permit stale.
    /// True when the table held entries.
    bool start_term_locked(std::int64_t epoch);
    void grant_trial_locked(Entry& entry, Clock::time_point now);

    CircuitBreakerConfig config_;
    mutable std::mutex mutex_;
    std::unordered_map<std::int64_t, Entry> entries_;
    std::int64_t epoch_ = 0;
    std::uint64_t generation_ = 0;
    std::uint64_t next_trial_ = 0;
};

} // namespace yuzu::server::outbound
