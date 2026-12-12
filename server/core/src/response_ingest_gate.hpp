#pragma once

/// @file response_ingest_gate.hpp
/// Admission bound on command-response ingest: how many response frames may be inside their
/// database work (response store, execution tracker, sinks) at one instant.
///
/// WHY. Every frame of every agent stream (the direct Subscribe loop, one gRPC thread per agent)
/// and of every gateway forwarding stream runs its store and tracker writes synchronously on the
/// thread that read it, each a bounded acquire on the ONE shared PostgreSQL pool. A fleet-wide
/// question answered by thousands of agents at once put thousands of acquirers on a pool of 16:
/// most gave up at the ingest acquire bound and the answer was lost (2026-12-12 load test: 641 of
/// 1,000 and 642 of 5,000 stored at --postgres-pool-size=16; `ResponseStore: store failed ...
/// acquire timed out`, and the tracker's finalize/claim/offload writes failing the same way). The
/// gate turns that overload into WAITING on the reading thread instead of failing at the pool:
/// at most `capacity` frames hold or wait for pool connections; the others wait here, holding
/// none, and their streams are read no further meanwhile (backpressure on the agent's or the
/// gateway's stream; gRPC flow control carries it to the sender). Nothing is dropped by the gate.
///
/// The capacity defaults to half the pool (`resolve_response_ingest_capacity`), so ingest can
/// never take the whole pool from authorization, audit and the dashboard. It is a cap, not a
/// reserve. Per-frame ordering is unchanged: a stream's frames are processed in order by the one
/// thread that reads it, and that thread waits here before each.
///
/// Re-entrant per thread: a thread already inside the gate passes straight through (a frame's
/// processing can synchronously reach another ingest, e.g. a dispatch whose gateway forward is
/// resolved inline), so the gate can never deadlock on itself.
///
/// Waits are unbounded by design (never drop): a permit is always released, because every
/// database call under it is bounded (statement timeout, bounded acquires). The wait is counted
/// (`yuzu_server_response_ingest_waited_total`) and the number waiting is a gauge
/// (`yuzu_server_response_ingest_waiting`), so a saturated ingest is visible.

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <functional>
#include <mutex>

namespace yuzu::server {

/// Half the pool, at least one; `pool_size` is the EFFECTIVE `--postgres-pool-size`.
[[nodiscard]] constexpr std::size_t resolve_response_ingest_capacity(int pool_size) noexcept {
    return static_cast<std::size_t>(std::max(1, pool_size / 2));
}

class ResponseIngestGate {
public:
    /// Called after a wait, with how long it took and how many were still waiting. Optional;
    /// called WITHOUT the gate's lock held. Must not throw (a throw is swallowed).
    using WaitObserver =
        std::function<void(std::chrono::steady_clock::duration waited, std::size_t waiting_after)>;

    /// `capacity` 0 means unbounded (the gate admits everyone; the unit-test default).
    explicit ResponseIngestGate(std::size_t capacity = 0) noexcept : capacity_(capacity) {}
    ResponseIngestGate(const ResponseIngestGate&) = delete;
    ResponseIngestGate& operator=(const ResponseIngestGate&) = delete;

    /// Set once at boot, before any stream is served (a later change applies to later entries).
    void set_capacity(std::size_t capacity) {
        {
            std::lock_guard lock(mu_);
            capacity_ = capacity;
        }
        cv_.notify_all();
    }
    void set_wait_observer(WaitObserver obs) {
        std::lock_guard lock(mu_);
        observer_ = std::move(obs);
    }

    /// RAII admission. Move-only; releases exactly once.
    class Permit {
    public:
        Permit() = default;
        Permit(Permit&& o) noexcept : gate_(o.gate_) { o.gate_ = nullptr; }
        Permit& operator=(Permit&& o) noexcept {
            if (this != &o) {
                release();
                gate_ = o.gate_;
                o.gate_ = nullptr;
            }
            return *this;
        }
        Permit(const Permit&) = delete;
        Permit& operator=(const Permit&) = delete;
        ~Permit() { release(); }

    private:
        friend class ResponseIngestGate;
        explicit Permit(ResponseIngestGate* g) noexcept : gate_(g) {}
        void release() noexcept {
            if (gate_ != nullptr) {
                gate_->leave();
                gate_ = nullptr;
            }
        }
        ResponseIngestGate* gate_ = nullptr;
    };

    /// Waits until a permit is free (or passes through if this thread already holds one).
    [[nodiscard]] Permit enter() {
        if (held_by_this_thread_ == this) {
            ++nesting_;
            return Permit{this};
        }
        WaitObserver obs;
        std::chrono::steady_clock::duration waited{};
        std::size_t waiting_after = 0;
        {
            std::unique_lock lock(mu_);
            if (capacity_ != 0 && in_use_ >= capacity_) {
                const auto start = std::chrono::steady_clock::now();
                ++waiting_;
                cv_.wait(lock, [this] { return capacity_ == 0 || in_use_ < capacity_; });
                --waiting_;
                waited = std::chrono::steady_clock::now() - start;
                waiting_after = waiting_;
                obs = observer_;
            }
            ++in_use_;
        }
        held_by_this_thread_ = this;
        nesting_ = 0;
        if (obs) {
            try {
                obs(waited, waiting_after);
            } catch (...) { // NOLINT(bugprone-empty-catch): observability only
            }
        }
        return Permit{this};
    }

    [[nodiscard]] std::size_t capacity() const {
        std::lock_guard lock(mu_);
        return capacity_;
    }
    [[nodiscard]] std::size_t in_use() const {
        std::lock_guard lock(mu_);
        return in_use_;
    }
    [[nodiscard]] std::size_t waiting() const {
        std::lock_guard lock(mu_);
        return waiting_;
    }

private:
    void leave() noexcept {
        if (nesting_ > 0) {
            --nesting_;
            return;
        }
        held_by_this_thread_ = nullptr;
        {
            std::lock_guard lock(mu_);
            --in_use_;
        }
        cv_.notify_one();
    }

    mutable std::mutex mu_;
    std::condition_variable cv_;
    std::size_t capacity_;
    std::size_t in_use_ = 0;
    std::size_t waiting_ = 0;
    WaitObserver observer_;

    // The gate this thread is inside, and how many nested entries it has made on top of the
    // first. A Permit must be released on the thread that took it (every use is a scope).
    static inline thread_local const ResponseIngestGate* held_by_this_thread_ = nullptr;
    static inline thread_local std::size_t nesting_ = 0;
};

} // namespace yuzu::server
