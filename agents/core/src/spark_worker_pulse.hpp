/**
 * spark_worker_pulse.hpp - one definition of "inside a pass" for a Spark mechanism worker
 * (#8985: a dead or wedged mechanism worker must not read healthy).
 *
 * WHAT THIS IS. A worker brackets the stretch of its loop that is NOT a deliberate wait with
 * `begin()` ... `end()`. A reader on any other thread (the mechanism's lock-free `stats()`) asks
 * `stalled(deadline)`: has the worker been inside the current stretch for longer than the
 * deadline? The header is header-only and names no OS type, so it compiles on every platform and
 * its pure half is tested on all three (tests/unit/test_spark_worker_pulse.cpp, [8985][pulse]).
 * Today the Service poll thread (Linux) and SCM thread (Windows) and the File worker use it; the
 * Registry worker adopts it in a later stage.
 *
 * MEANING (read this before quoting "stalled" anywhere). The pulse measures an ACTIVE INTERVAL
 * between two chosen wait boundaries on the stamped worker thread, not all work the thread ever
 * does. "Stalled" means the current active interval has exceeded the deadline. It is NOT proof of
 * a deadlock: a legitimate long batch, a slow callback, scheduling delay or a long message drain
 * can exceed the deadline (the Linux Service worker runs subscribe() and several synchronous bus
 * calls per iteration, and its poll cap bounds the wait, not the work; a bus that connects but
 * never answers can hold one pass past the deadline), and repeated short passes can keep the
 * pulse healthy while one obligation stays unserved. Work executed on other threads (the Registry
 * TP_WAIT on_fire callback, detached lanes, Windows APCs delivered inside the alertable wait) is
 * NOT supervised: the claim is "callbacks on the stamped worker", never "callbacks".
 *
 * REPRESENTATION. ONE packed atomic word: `(steady_ns << 1) | active_bit`. "Active" is the low
 * bit, not a comparison of two stamps, so a `begin()` that lands on the same nanosecond as the
 * `end()` before it still stores a word that differs from the parked one, with no busy-wait on
 * the clock. Each store is a complete state, so there is no began/ended pair to read out of
 * order. The worker is the only writer while it lives; `reset()` runs only when no worker thread
 * exists (before the thread is created, after it is joined).
 *
 * WHAT A READER MAY SEE. `stalled()` reads the clock FIRST and then does ONE acquire load, so it
 * returns true only if a real interval was already over the deadline at the clock read and was
 * still open at the load. A worker that closed its interval before the load reads not stalled; a
 * `begin()` after the clock read leaves a stamp in the reader's future (a negative age, not
 * stalled). A reader delayed between the two steps can only under-report (one beat late). The
 * load can return a word the worker has replaced an instant later, so a stalled read may lag a
 * just-closed interval by one sample; it never reports an interval that was not open at the load.
 * The read is bounded: one clock read, one load, no loop, no retry. The word is
 * lock-free (static_assert below), so a `stats()` that uses it takes no lock and the lock-order
 * argument in spark_mechanism.hpp (stats() runs under the engine lock from the heartbeat) holds
 * with "atomics plus a monotonic clock read".
 *
 * LIFECYCLE. The worker holds a `Scope` as the FIRST statement of the worker function body, so
 * the entry stamp exists by construction and every exit closes the pulse by construction: the
 * end of the loop, each `break`, each exception. In a function-try-block (`run() try { ... }
 * catch`) the Scope is a local of the try body, so it is destroyed during unwinding BEFORE the
 * handler runs (pinned by a test). A dead or stopped worker therefore never reads stalled.
 *
 * LIMITS. Whether the steady clock counts time spent suspended differs by platform and is not
 * measured on Windows; where it does count it, a resume makes one interval look long.
 * `steady_ns << 1` overflows after about 146
 * years of steady-clock time. Concurrent ordering is argued here, not tested.
 */
#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>

namespace yuzu::agent {

/// The shipped stall deadline for every Spark mechanism worker (owner ruling 66): an active
/// interval longer than this reads as stalled. Today the Service poll thread (Linux), the SCM
/// thread (Windows) and the File worker use the pulse; the Registry worker adopts it in a later
/// stage.
inline constexpr std::chrono::seconds kSparkWorkerStallDeadline{180};

/// The pure half: the arithmetic on the packed word, with no clock and no state, so a test can
/// drive it with synthetic values.
namespace spark_pulse {

/// The word of a worker that is not inside an interval (and of a freshly reset pulse).
constexpr std::int64_t kParked = 0;

/// Pack a steady-clock reading (nanoseconds) and the active bit into one word.
constexpr std::int64_t pack(std::int64_t steady_ns, bool active) noexcept {
    return (steady_ns << 1) | (active ? 1 : 0);
}

constexpr bool is_active(std::int64_t w) noexcept {
    return (w & 1) != 0;
}

constexpr std::int64_t stamp_ns(std::int64_t w) noexcept {
    return w >> 1;
}

/// Stalled = the word is active and its interval is STRICTLY older than the deadline. A negative
/// age (the stamp is after `now_ns`) is not stalled.
constexpr bool stalled(std::int64_t w, std::int64_t now_ns, std::int64_t deadline_ns) noexcept {
    return is_active(w) && now_ns - stamp_ns(w) > deadline_ns;
}

} // namespace spark_pulse

class SparkWorkerPulse {
public:
    /// Park the pulse. Call only when no worker thread exists: in start() before the thread is
    /// created, and in stop() after the join (never before it: that would race the worker).
    void reset() noexcept { word_.store(spark_pulse::kParked, std::memory_order_release); }

    /// Open an interval now. Stamped worker thread only.
    void begin() noexcept {
        word_.store(spark_pulse::pack(now_ns(), true), std::memory_order_release);
    }

    /// Close the interval. Stamped worker thread only.
    void end() noexcept { word_.store(spark_pulse::kParked, std::memory_order_release); }

    /// How long the current interval has been open; zero when parked. Stamped worker thread
    /// only (the worker uses it, off every lock, to log a recovery before it closes the interval).
    [[nodiscard]] std::chrono::nanoseconds active_for() const noexcept {
        const std::int64_t w = word_.load(std::memory_order_acquire);
        if (!spark_pulse::is_active(w)) {
            return std::chrono::nanoseconds{0};
        }
        const std::int64_t age = now_ns() - spark_pulse::stamp_ns(w);
        return std::chrono::nanoseconds{age > 0 ? age : 0};
    }

    /// Any thread. Clock first, then one acquire load: see "WHAT A READER MAY SEE".
    [[nodiscard]] bool stalled(std::chrono::nanoseconds deadline) const noexcept {
        const std::int64_t now = now_ns();
        const std::int64_t w = word_.load(std::memory_order_acquire);
        return spark_pulse::stalled(w, now, deadline.count());
    }

    /// RAII interval: begin() on construction, end() on destruction (every exit path).
    class [[nodiscard]] Scope {
    public:
        explicit Scope(SparkWorkerPulse& pulse) noexcept : pulse_(pulse) { pulse_.begin(); }
        ~Scope() { pulse_.end(); }
        Scope(const Scope&) = delete;
        Scope& operator=(const Scope&) = delete;
        Scope(Scope&&) = delete;
        Scope& operator=(Scope&&) = delete;

    private:
        SparkWorkerPulse& pulse_;
    };

private:
    static std::int64_t now_ns() noexcept {
        return std::chrono::duration_cast<std::chrono::nanoseconds>(
                   std::chrono::steady_clock::now().time_since_epoch())
            .count();
    }

    std::atomic<std::int64_t> word_{spark_pulse::kParked};
    static_assert(std::atomic<std::int64_t>::is_always_lock_free);
};

} // namespace yuzu::agent
