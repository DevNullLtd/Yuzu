#pragma once

/**
 * guardian_fix_coordinator.hpp - decides WHEN to fix a drifted enforce rule.
 *
 * Input is FixSignal batches from GuardianSparkRuntime's evaluations (observer()).
 * Writes run through IFixActions on one parked thread per watched key. Results
 * and drift alerts go back through IFixPort. Nothing here reads or writes endpoint
 * state itself, and nothing arms or disarms a rule.
 *
 * THREADS. Each watched key has a detached fixer thread. dispatcher() hands it the
 * key's events: it reads, asks the policy and writes FIRST, then runs the runtime's
 * evaluation (for a written value, with what it read before the write), which
 * raises the signals that report it. So a report lags its write, and nothing is written under the
 * evaluation's lock. Signals from any other thread go to an inbox read by one owned
 * policy thread, which queues writes to the same fixer. Per-rule state is guarded by
 * a state mutex. The policy thread makes every IFixPort::report call except for a
 * signal it failed to handle. A second owned thread makes every
 * IFixPort::request_recheck call, because a recheck performs a blocking read. No
 * mutex here is held across a report, a recheck, a read or a write. One that never
 * returns holds its own key, which is not written again until it does. A write past
 * its deadline is counted in stalled_writes() and reported through
 * IFixPort::report_stalled. So is each rule refused a write behind a call that is past its
 * deadline (an edited generation of the same rule, a sibling rule of the key): that rule
 * is not fixed either, and nothing else says why. A call that is back but whose pass is not
 * still holds the key,
 * except that an event on another spelling of the same registry path or service name has its
 * own thread and can still write it, after which new drifts of the key are no longer
 * refused. While a rule is held, its report is made again after
 * any later drift or result record, so "errored" stays the server's last word; a compliant verdict
 * ends it. When the hold ends, a rule whose report was stored has its verdict sent again.
 * Those reports are not counted in stalled_writes(), which counts writes. A key whose
 * thread has been busy 5 s is no longer given its events, and one already waiting
 * goes to the recheck thread. Past max_fixers keys share one overflow thread, which is
 * replaced if a write on it stalls while others wait, with at most 8 stalled
 * threads alive at a time.
 * While any key has a thread the policy thread wakes at least once a second: a
 * job's deadline is seen then, and withdrawn rules are dropped. A rule written within
 * min_write_spacing, or with a write still out, keeps only the time of its write.
 *
 * WHEN IT ACTS. A Drifted signal is acted on when its reason is Event, when the
 * previous verdict for that generation was not Drifted, or when the coordinator
 * asked for it (a timed wake, a finished write that had to recheck, the off switch
 * having refused it). A repeat sweep of an unchanged drift does not reach the
 * ResilienceStrategy, so sweeps cannot reset a Bounded count. A push that
 * re-delivers an unchanged rule restarts its policy. A quiet reset shorter than
 * twice min_write_spacing is read as that, because decide() sees only admitted
 * writes. A write the worker skips costs no attempt.
 *
 * AFTER A WRITE (or a value found already right) the key is re-read once, after the
 * record is stored, so a write that raises no event still settles to Compliant and a
 * later drift counts as new. That re-read asks for no write of its own.
 *
 * ALERTS. Every signal with would_report set ends in a record: the result of a
 * write, or the plain drift when nothing is written for it now. Every attempted
 * write yields a result record. A record the port refuses is kept and retried.
 */

#include "guardian_fix_types.hpp"

#include <yuzu/plugin.h> // YUZU_EXPORT

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace yuzu::agent {

class YUZU_EXPORT GuardianFixCoordinator {
public:
    struct Config {
        std::chrono::milliseconds min_write_spacing{5000}; ///< between writes of one rule
        std::chrono::milliseconds write_deadline{10000};   ///< after it, report without waiting for the pass
        std::chrono::milliseconds retry_delay{1000};       ///< refused record, failed launch
        /// Between starts of a service that is not installed. Nothing signals its
        /// installation, so the rule is re-read on a timer (the legacy guard's cadence).
        std::chrono::milliseconds absent_retry{30000};
        /// A key's fixer busy this long is not given that key's next event.
        std::chrono::milliseconds fixer_stall{5000};
        std::size_t max_fixers{64}; ///< keys beyond it share one overflow thread
        std::chrono::milliseconds prune_interval{30000}; ///< how often withdrawn rules are dropped
        std::size_t max_pending_records{256}; ///< refused drift and result records kept, oldest
                                              ///< dropped beyond it; stall reports not counted
    };
    using Clock = std::function<std::chrono::steady_clock::time_point()>;

    /// `actions` and `port` are shared because a write still running after stop()
    /// keeps using them.
    GuardianFixCoordinator(std::shared_ptr<IFixActions> actions, std::shared_ptr<IFixPort> port);
    GuardianFixCoordinator(std::shared_ptr<IFixActions> actions, std::shared_ptr<IFixPort> port,
                           Config cfg, Clock clock);
    ~GuardianFixCoordinator();
    GuardianFixCoordinator(const GuardianFixCoordinator&) = delete;
    GuardianFixCoordinator& operator=(const GuardianFixCoordinator&) = delete;

    /// For GuardianSparkRuntime::set_fix_observer. Never blocks on a port call. It
    /// shares ownership of the coordinator's state, so calling it after stop() or
    /// after destruction is safe and does nothing.
    [[nodiscard]] std::function<void(const std::vector<FixSignal>&)> observer();

    /// For GuardianSparkRuntime::set_fix_dispatcher: fix the event's key on its fixer
    /// thread, then call `report` there. False = not taken, the caller evaluates the
    /// event itself. Same lifetime safety as observer().
    [[nodiscard]] std::function<bool(const std::string&, std::function<void(const FixPreRead&)>)>
    dispatcher();

    /// The off switch. While false nothing is written; drifts are still reported.
    void set_enabled(bool enabled) noexcept;

    /// Refuse further signals and writes and wake the owned threads. Does not block.
    void request_stop() noexcept;
    /// request_stop() then join the owned threads. A recheck already reading is
    /// waited for; a write already running is not.
    void stop() noexcept;

    /// Fixer threads inside a read or write (every live one once stopping), for GuardianEngine::active_io_workers().
    [[nodiscard]] std::size_t active_workers() const;
    /// Writes not finished past write_deadline and still not back: a current count.
    [[nodiscard]] std::uint64_t stalled_writes() const noexcept;
    /// Records dropped because max_pending_records was exceeded.
    [[nodiscard]] std::uint64_t dropped_records() const noexcept;

    /// Test seam: make every write launch fail until reset.
    void fail_launch_for_test(bool fail);
    /// Test seam: the next job cannot be allocated, on either path.
    void fail_next_job_for_test();
    /// Test seam: the next stall report cannot be queued.
    void fail_next_stall_report_for_test();
    /// Test seam: the next result or drift record cannot be queued.
    void fail_next_record_for_test();
    /// Test seam: count one stalled write.
    void add_stalled_for_test();
    /// Test seam: make the policy thread re-read the clock.
    void wake_for_test();
    /// Test seam: nothing queued and both owned threads waiting.
    [[nodiscard]] bool idle_for_test() const;

private:
    struct Core;
    std::shared_ptr<Core> core_;
    std::thread policy_thread_;
    std::thread recheck_thread_;
};

} // namespace yuzu::agent
