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
/// 1,000 and 642 of 5,000 stored at --postgres-pool-size=16). The gate turns that overload into
/// WAITING on the reading thread: at most `capacity` frames hold or wait for pool connections; the
/// others wait here, holding none, and their streams are read no further meanwhile (backpressure;
/// gRPC flow control carries it to the sender).
///
/// FAIRNESS (the threat model includes a hostile agent inside the estate):
///   - Admission is FIFO per path (direct agent streams; gateway forwarding streams): a waiter is
///     admitted only after every earlier waiter of its path, and a newcomer never barges past a
///     waiter. A freed permit is handed to the head waiter directly (no thundering herd).
///   - Each path may hold at most `capacity - reserve` permits, so `reserve` permits are always
///     left for the OTHER path: flooding direct streams cannot take the gateway forwarders' share,
///     and a flood through a gateway cannot take every direct agent's. Default capacity 8 (half of
///     the default pool of 16): reserve 2, so each path holds at most 6 and is guaranteed 2. With
///     capacity 1 there is no reserve (both paths share the one permit, still FIFO within each).
///   - One stream is read by one thread, which holds at most ONE permit (a nested entry on the
///     same thread passes through without taking another) and must re-queue at the tail of its
///     path for its next frame. So a flooding stream holds at most 1 permit and, with k other
///     streams of its path waiting, is admitted at most once per k+1 admissions of that path.
///   - One gateway forwarding stream carries every agent of its batch, in order, on one thread:
///     a flooding agent inside a batch still delays the other agents of THAT batch (the per-pair
///     row cap bounds what it can store, not how many frames it sends). Not addressed here.
///
/// DEADLINE. A frame waits at most `wait_budget` (default 10 s) in total for its permit,
/// including any re-admission after a store's connection-retry yield (`yield_for_retry`). Past it
/// the frame is NOT processed: the caller takes the counted, operator-visible drop path
/// (`yuzu_server_response_ingest_dropped_total{reason="ingest_gate_timeout"}` plus the in-memory
/// unverified-frame record, which makes the pair read as not fully stored). 10 s is chosen
/// against the gateway's 30 s send-stall (yuzu_grpc_stream send_timeout): the gateway ends a
/// forwarding stream the server has not read for 30 s, and the gap between two reads is this wait
/// plus the frame's own bounded database work (store up to 3 x 500 ms acquires, tracker writes
/// bounded at 2 s each). 10 s of waiting leaves over half of the 30 s for that work, so a
/// saturated server sheds single frames before the gateway ends a whole batch's stream.
///
/// PROTECTIVE ROUTE (governance F2, 2026-12-13). A terminal answer to a PROTECTIVE command (the
/// firewall containment actions and `__guard__.push_rules`, `is_protective_action`) is what
/// confirms a quarantine, a release or a rule push; dropping it in a flood leaves that execution
/// unresolved exactly when containment matters. Such a frame enters on `IngestPath::kProtective`:
/// its own FIFO queue, served before both others, and `kProtectiveIngestPermits` permits of its
/// own beyond `capacity` (so it never waits behind direct or gateway frames, and they never
/// share its permits). The CALLER decides the route from the server's own dispatch record, never
/// from the frame: the gateway forwarder from the batch's command (one terminal frame per agent
/// of a protective batch, and its synthetic outcomes), the direct path from the per-session
/// record of protective command ids written to that stream, consumed by the first terminal
/// answer (`AgentRegistry::take_protective_answer`). An agent can therefore put at most one frame
/// on this route per protective command the server sent it.
///
/// PROTECTIVE BORROWING (Gate 5 D2). Two permits serve about 100 answers a second at 20 ms of
/// database work each, so a quarantine of 1,000 devices answering at once would drop the later
/// answers at the 10 s budget. When both protective permits are held, a protective DEVICE answer
/// takes a free shared permit instead, as long as `reserve` shared permits stay free for the
/// direct and gateway paths (`in_use + reserve < capacity`). It is still served first. A
/// server-made outcome on the protective route holds at most `kProtectiveSyntheticPermits` and
/// never borrows; a device answer may be admitted ahead of a queued server-made outcome that
/// cannot go (FIFO holds within each kind), so the undroppable outcomes never crowd the device
/// answers out. Protective frames are bounded by the protective commands the server sends, so
/// borrowing cannot be driven by an agent beyond that.
///
/// UNDROPPABLE ENTRY (governance F3). `enter_until_admitted` is for SERVER-made frames (the
/// gateway forwarder's synthetic terminal outcomes): no agent stream is being read, so there is
/// no send-stall to beat, and dropping one would leave an execution with no terminal outcome. It
/// keeps its FIFO place and waits until admitted, re-checking `abandon` (the forwarder's stop
/// flag) every `kAbandonPoll`; once `abandon` is set it waits at most one more wait budget. A
/// store's retry yield on such a thread re-queues the same way.
///
/// RETRY YIELD. A store whose connection acquire timed out gives its permit back before trying
/// again (`yield_for_retry`) and re-queues at the tail, so a permit is never held across the
/// retry. If re-admission misses the frame's deadline, the thread has LOST its slot: the store
/// reports `ingest_gate_timeout`, and the frame's tracker work is skipped
/// (`this_thread_lost_slot`), so that work never runs without a permit.

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <functional>
#include <list>
#include <mutex>

namespace yuzu::server {

/// Half the pool, at least one; `pool_size` is the EFFECTIVE `--postgres-pool-size`.
[[nodiscard]] constexpr std::size_t resolve_response_ingest_capacity(int pool_size) noexcept {
    return static_cast<std::size_t>(std::max(1, pool_size / 2));
}

/// Permits each path leaves for the other: a quarter of the capacity, at least one; none at 1.
[[nodiscard]] constexpr std::size_t resolve_response_ingest_reserve(std::size_t capacity) noexcept {
    return capacity >= 2 ? std::max<std::size_t>(1, capacity / 4) : 0;
}

inline constexpr std::chrono::milliseconds kResponseIngestWaitBudget{10'000};

/// Permits of the protective route, beyond `capacity` (PROTECTIVE ROUTE above). Two: protective
/// terminal answers are one per protective command sent, and two keeps the gate's own total at
/// most half the default pool plus two. A burst larger than they can serve (a mass quarantine)
/// BORROWS free shared permits (below).
inline constexpr std::size_t kProtectiveIngestPermits = 2;

/// Of the protective permits, how many SERVER-MADE outcomes (`enter_until_admitted`) may hold at
/// once. They never borrow a shared permit, so at least `kProtectiveIngestPermits - 1` own
/// permits, and every borrowable shared one, are left to the devices' real answers (Gate 5 D2).
inline constexpr std::size_t kProtectiveSyntheticPermits = 1;

/// How often a waiter of `enter_until_admitted` re-checks its abandon flag.
inline constexpr std::chrono::milliseconds kAbandonPoll{100};

enum class IngestPath : std::size_t { kDirect = 0, kGateway = 1, kProtective = 2 };

[[nodiscard]] constexpr const char* ingest_path_label(IngestPath p) noexcept {
    switch (p) {
    case IngestPath::kDirect:
        return "direct";
    case IngestPath::kGateway:
        return "gateway";
    case IngestPath::kProtective:
        return "protective";
    }
    return "direct";
}

namespace detail {
// Per-thread gate state (outside the class: GCC refuses a nested aggregate with default member
// initializers as an in-class static's initializer).
// How a held permit was granted: one of the path's own, or (protective only) a borrowed shared one.
enum class IngestGrant : unsigned char { kOwn = 0, kBorrowed = 1 };

struct IngestGateThreadState {
    const void* gate = nullptr;
    IngestGrant grant = IngestGrant::kOwn;
    std::size_t nesting = 0; // nested entries on top of the first
    IngestPath path = IngestPath::kDirect;
    std::chrono::steady_clock::time_point deadline{};
    bool lost = false; // the slot was given back for a retry and not regained
    const std::atomic<bool>* abandon = nullptr; // set: an enter_until_admitted thread
    bool synthetic = false; // a server-made outcome (enter_until_admitted, enter_server_made)
};
} // namespace detail

class ResponseIngestGate {
public:
    using Clock = std::chrono::steady_clock;
    /// Called after every admission that had to wait (admitted or timed out), WITHOUT the gate's
    /// lock held. Must not throw (a throw is swallowed).
    using WaitObserver = std::function<void(IngestPath path, Clock::duration waited, bool admitted,
                                            std::size_t waiting_after)>;

    /// `capacity` 0 means unbounded (the gate admits everyone; the unit-test default).
    explicit ResponseIngestGate(std::size_t capacity = 0,
                                std::chrono::milliseconds wait_budget = kResponseIngestWaitBudget)
        : capacity_(capacity), reserve_(resolve_response_ingest_reserve(capacity)),
          wait_budget_(wait_budget) {}
    ResponseIngestGate(const ResponseIngestGate&) = delete;
    ResponseIngestGate& operator=(const ResponseIngestGate&) = delete;

    /// Set at boot, before any stream is served.
    void set_capacity(std::size_t capacity) {
        std::lock_guard lock(mu_);
        capacity_ = capacity;
        reserve_ = resolve_response_ingest_reserve(capacity);
        dispatch_locked();
    }
    void set_wait_budget(std::chrono::milliseconds budget) {
        std::lock_guard lock(mu_);
        wait_budget_ = budget;
    }
    void set_wait_observer(WaitObserver obs) {
        std::lock_guard lock(mu_);
        observer_ = std::move(obs);
    }

    /// RAII admission. Move-only; releases exactly once. `admitted()` false = the wait timed out
    /// (or this thread lost its slot): the caller must not run the frame's database work.
    class Permit {
    public:
        Permit() = default;
        Permit(Permit&& o) noexcept : gate_(o.gate_), admitted_(o.admitted_) {
            o.gate_ = nullptr;
            o.admitted_ = false;
        }
        Permit& operator=(Permit&& o) noexcept {
            if (this != &o) {
                release();
                gate_ = o.gate_;
                admitted_ = o.admitted_;
                o.gate_ = nullptr;
                o.admitted_ = false;
            }
            return *this;
        }
        Permit(const Permit&) = delete;
        Permit& operator=(const Permit&) = delete;
        ~Permit() { release(); }
        [[nodiscard]] bool admitted() const noexcept { return admitted_; }

    private:
        friend class ResponseIngestGate;
        Permit(ResponseIngestGate* g, bool admitted) noexcept : gate_(g), admitted_(admitted) {}
        void release() noexcept {
            if (gate_ != nullptr) {
                gate_->leave();
                gate_ = nullptr;
            }
        }
        ResponseIngestGate* gate_ = nullptr;
        bool admitted_ = false;
    };

    /// Waits (FIFO within `path`) until a permit is free or the wait budget runs out. A thread
    /// already inside the gate passes straight through, whatever `path` it names.
    [[nodiscard]] Permit enter(IngestPath path) {
        if (tls_.gate == this) {
            ++tls_.nesting;
            return Permit{this, !tls_.lost};
        }
        if (tls_.gate != nullptr)
            return Permit{nullptr,
                          true}; // inside ANOTHER gate: one gate per thread (production has
                                 // one); not gated here rather than clobbering its state
        Clock::time_point deadline;
        {
            std::lock_guard lock(mu_);
            deadline = Clock::now() + wait_budget_;
        }
        detail::IngestGrant grant{};
        if (!acquire_slot(path, deadline, nullptr, false, grant))
            return Permit{};
        tls_ = Tls{this, grant, 0, path, deadline, false, nullptr, false};
        return Permit{this, true};
    }

    /// A SERVER-MADE outcome that must not hold its caller unbounded (Gate 5 M2: the synthetic
    /// outcomes `forward_gateway_pending` resolves on the dispatching request thread): waits like
    /// `enter`, at most one wait budget, and is then not admitted (the caller counts the drop),
    /// but on the protective route it counts as server-made (PROTECTIVE BORROWING above).
    [[nodiscard]] Permit enter_server_made(IngestPath path) {
        if (tls_.gate == this) {
            ++tls_.nesting;
            return Permit{this, !tls_.lost};
        }
        if (tls_.gate != nullptr)
            return Permit{nullptr, true};
        Clock::time_point deadline;
        {
            std::lock_guard lock(mu_);
            deadline = Clock::now() + wait_budget_;
        }
        detail::IngestGrant grant{};
        if (!acquire_slot(path, deadline, nullptr, true, grant))
            return Permit{};
        tls_ = Tls{this, grant, 0, path, deadline, false, nullptr, true};
        return Permit{this, true};
    }

    /// UNDROPPABLE ENTRY (above): waits, in FIFO order, until admitted, or until one wait budget
    /// after `abandon` is first seen set. `abandon` must outlive the permit. A thread already
    /// inside the gate passes through exactly as `enter` does.
    [[nodiscard]] Permit enter_until_admitted(IngestPath path, const std::atomic<bool>& abandon) {
        if (tls_.gate == this) {
            ++tls_.nesting;
            return Permit{this, !tls_.lost};
        }
        if (tls_.gate != nullptr)
            return Permit{nullptr, true};
        detail::IngestGrant grant{};
        if (!acquire_slot(path, Clock::time_point::max(), &abandon, true, grant))
            return Permit{};
        tls_ = Tls{this, grant, 0, path, Clock::time_point::max(), false, &abandon, true};
        return Permit{this, true};
    }

    /// For a store about to retry a timed-out connection acquire: give this thread's permit back
    /// and re-queue at the tail of its path, within the frame's original deadline. True when the
    /// thread holds a permit again (or never held one: an ungated caller simply retries); false
    /// when re-admission missed the deadline: the thread has LOST its slot, the retry must be
    /// abandoned and the frame dropped.
    bool yield_for_retry() {
        if (tls_.gate != this)
            return true;
        if (tls_.lost)
            return false;
        release_slot(tls_.path, tls_.grant, tls_.synthetic);
        if (acquire_slot(tls_.path, tls_.deadline, tls_.abandon, tls_.synthetic, tls_.grant))
            return true;
        tls_.lost = true;
        return false;
    }

    /// True on a thread whose frame lost its slot in `yield_for_retry`: skip further DB work.
    [[nodiscard]] bool this_thread_lost_slot() const noexcept {
        return tls_.gate == this && tls_.lost;
    }
    /// True on a thread that holds a permit of this gate now: neither outside it (never admitted,
    /// or admission timed out) nor after a lost slot. Database work charged to the frame outside
    /// a permit must be bounded some other way (the registry audit bypass in agent_service_impl).
    [[nodiscard]] bool this_thread_holds_slot() const noexcept {
        return tls_.gate == this && !tls_.lost;
    }

    [[nodiscard]] std::size_t capacity() const {
        std::lock_guard lock(mu_);
        return capacity_;
    }
    [[nodiscard]] std::size_t reserve() const {
        std::lock_guard lock(mu_);
        return reserve_;
    }
    [[nodiscard]] std::size_t in_use() const {
        std::lock_guard lock(mu_);
        return in_use_;
    }
    /// For `kProtective`: its own permits only (a borrowed one counts in `in_use()` and in
    /// `protective_borrowed()`).
    [[nodiscard]] std::size_t in_use(IngestPath p) const {
        std::lock_guard lock(mu_);
        return in_use_path_[idx(p)];
    }
    [[nodiscard]] std::size_t protective_borrowed() const {
        std::lock_guard lock(mu_);
        return borrowed_;
    }
    [[nodiscard]] std::size_t protective_synthetic_in_use() const {
        std::lock_guard lock(mu_);
        return synthetic_in_use_;
    }
    [[nodiscard]] std::size_t waiting() const {
        std::lock_guard lock(mu_);
        return waiting_locked();
    }
    [[nodiscard]] std::size_t waiting(IngestPath p) const {
        std::lock_guard lock(mu_);
        return queue_[idx(p)].size();
    }

private:
    struct Waiter {
        std::condition_variable cv;
        bool admitted = false;
        bool synthetic = false; // a server-made outcome
        detail::IngestGrant grant = detail::IngestGrant::kOwn;
    };
    using Tls = detail::IngestGateThreadState;

    static constexpr std::size_t idx(IngestPath p) noexcept { return static_cast<std::size_t>(p); }

    [[nodiscard]] std::size_t waiting_locked() const noexcept {
        return queue_[0].size() + queue_[1].size() + queue_[2].size();
    }

    // `in_use_` counts the shared permits: the direct and gateway ones and the protective route's
    // borrowed ones. Direct and gateway only.
    [[nodiscard]] bool can_admit_locked(IngestPath p) const noexcept {
        if (capacity_ == 0)
            return true;
        return in_use_ < capacity_ && in_use_path_[idx(p)] < capacity_ - reserve_;
    }
    // The protective route (PROTECTIVE BORROWING above): an own permit, else (a device answer
    // only) a free shared one that leaves `reserve_` free. False: not now.
    [[nodiscard]] bool protective_grant_locked(bool synthetic,
                                               detail::IngestGrant& grant) const noexcept {
        constexpr auto p = idx(IngestPath::kProtective);
        if (capacity_ == 0) {
            grant = detail::IngestGrant::kOwn;
            return true;
        }
        if (synthetic) {
            grant = detail::IngestGrant::kOwn;
            return synthetic_in_use_ < kProtectiveSyntheticPermits &&
                   in_use_path_[p] < kProtectiveIngestPermits;
        }
        if (in_use_path_[p] < kProtectiveIngestPermits) {
            grant = detail::IngestGrant::kOwn;
            return true;
        }
        grant = detail::IngestGrant::kBorrowed;
        return in_use_ + reserve_ < capacity_;
    }
    void admit_locked(IngestPath p) noexcept {
        ++in_use_;
        ++in_use_path_[idx(p)];
    }
    void admit_protective_locked(detail::IngestGrant grant, bool synthetic) noexcept {
        if (grant == detail::IngestGrant::kBorrowed) {
            ++in_use_;
            ++borrowed_;
        } else {
            ++in_use_path_[idx(IngestPath::kProtective)];
        }
        if (synthetic)
            ++synthetic_in_use_;
    }

    // Hand free permits to the head waiters: the protective route first, then alternating
    // between the other two paths when both can go.
    void dispatch_locked() {
        // In order, skipping a waiter that cannot go now (a server-made outcome past its share,
        // or a device answer with nothing to borrow): FIFO holds within each kind.
        auto& pq = queue_[idx(IngestPath::kProtective)];
        for (auto it = pq.begin(); it != pq.end();) {
            Waiter* w = *it;
            detail::IngestGrant grant{};
            if (!protective_grant_locked(w->synthetic, grant)) {
                ++it;
                continue;
            }
            it = pq.erase(it);
            admit_protective_locked(grant, w->synthetic);
            w->grant = grant;
            w->admitted = true;
            w->cv.notify_one();
        }
        for (bool progress = true; progress;) {
            progress = false;
            for (std::size_t n = 0; n < 2; ++n) {
                const auto p = static_cast<IngestPath>((next_path_ + n) % 2);
                auto& q = queue_[idx(p)];
                if (!q.empty() && can_admit_locked(p)) {
                    Waiter* w = q.front();
                    q.pop_front();
                    admit_locked(p);
                    w->admitted = true;
                    w->cv.notify_one(); // under the lock: the waiter cannot return before this
                    next_path_ = (idx(p) + 1) % 2;
                    progress = true;
                }
            }
        }
    }

    // `abandon` null: wait until `deadline`. Set (enter_until_admitted): wait without a deadline,
    // polling `abandon`, until one wait budget after it is first seen set. The waiter keeps its
    // queue place throughout.
    bool acquire_slot(IngestPath path, Clock::time_point deadline, const std::atomic<bool>* abandon,
                      bool synthetic, detail::IngestGrant& grant) {
        WaitObserver obs;
        bool admitted = false;
        Clock::duration waited{};
        std::size_t waiting_after = 0;
        const bool protective = path == IngestPath::kProtective;
        {
            std::unique_lock lock(mu_);
            auto& q = queue_[idx(path)];
            if (protective) {
                // No earlier waiter of the same kind: go at once if a permit can be granted (a
                // device answer may pass a queued server-made outcome that cannot go).
                const bool kind_queued = std::ranges::any_of(
                    q, [synthetic](const Waiter* w) { return w->synthetic == synthetic; });
                if (!kind_queued && protective_grant_locked(synthetic, grant)) {
                    admit_protective_locked(grant, synthetic);
                    return true;
                }
            } else if (q.empty() && can_admit_locked(path)) {
                grant = detail::IngestGrant::kOwn;
                admit_locked(path);
                return true;
            }
            // Copied BEFORE queueing (Gate 3): a std::function copy can throw, and a throw after
            // a dispatcher admitted this waiter would leak its permit. A throw here leaves nothing
            // queued or admitted.
            obs = observer_;
            const auto start = Clock::now();
            Waiter w;
            w.synthetic = synthetic;
            const auto it = q.insert(q.end(), &w);
            if (abandon == nullptr) {
                w.cv.wait_until(lock, deadline, [&w] { return w.admitted; });
            } else {
                bool abandon_seen = false;
                Clock::time_point until = Clock::time_point::max();
                while (!w.admitted) {
                    if (!abandon_seen && abandon->load()) {
                        abandon_seen = true;
                        until = Clock::now() + wait_budget_;
                    }
                    const auto slice = Clock::now() + kAbandonPoll;
                    if (abandon_seen && Clock::now() >= until)
                        break;
                    w.cv.wait_until(lock, abandon_seen ? std::min(until, slice) : slice,
                                    [&w] { return w.admitted; });
                }
            }
            admitted = w.admitted;
            grant = w.grant;
            if (!admitted)
                q.erase(it); // dispatch removes an admitted waiter; a timed-out one removes itself
            waited = Clock::now() - start;
            waiting_after = waiting_locked();
        }
        if (obs) {
            try {
                obs(path, waited, admitted, waiting_after);
            } catch (...) { // NOLINT(bugprone-empty-catch): observability only
            }
        }
        return admitted;
    }

    void release_slot(IngestPath path, detail::IngestGrant grant, bool synthetic) {
        std::lock_guard lock(mu_);
        if (path != IngestPath::kProtective) {
            --in_use_;
            --in_use_path_[idx(path)];
        } else {
            if (grant == detail::IngestGrant::kBorrowed) {
                --in_use_;
                --borrowed_;
            } else {
                --in_use_path_[idx(path)];
            }
            if (synthetic)
                --synthetic_in_use_;
        }
        dispatch_locked();
    }

    void leave() noexcept {
        if (tls_.gate != this)
            return;
        if (tls_.nesting > 0) {
            --tls_.nesting;
            return;
        }
        const bool held = !tls_.lost;
        const IngestPath path = tls_.path;
        const auto grant = tls_.grant;
        const bool synthetic = tls_.synthetic;
        tls_ = Tls{};
        if (held) {
            try {
                release_slot(path, grant, synthetic);
            } catch (
                ...) { // NOLINT(bugprone-empty-catch): std::mutex::lock failing is fatal anyway
            }
        }
    }

    mutable std::mutex mu_;
    std::size_t capacity_;
    std::size_t reserve_;
    std::chrono::milliseconds wait_budget_;
    std::size_t in_use_ = 0;
    std::array<std::size_t, 3> in_use_path_{};
    std::size_t borrowed_ = 0;         // shared permits held by the protective route
    std::size_t synthetic_in_use_ = 0; // protective permits held by server-made outcomes
    std::array<std::list<Waiter*>, 3> queue_;
    std::size_t next_path_ = 0;
    WaitObserver observer_;

    // The gate this thread is inside. A Permit must be released on the thread that took it (every
    // use is a scope).
    static inline thread_local Tls tls_{};
};

} // namespace yuzu::server
