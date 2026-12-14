#pragma once

/// @file guardian_reconcile_gate.hpp
/// Per-agent claim map + admission ordering for the Guardian heartbeat reconcile push
/// (#5513).
///
/// WHY THIS CLASS EXISTS. The reconcile flow (`GuardianReconcileFlow::run`, wired through
/// `set_guardian_reconcile_fn`) must, for an
/// agent reporting a policy generation behind the server's, decide one of four things. The
/// ORDER of the checks inside `decide()` is the safety invariant, and it only holds if the
/// whole sequence runs under ONE mutex:
///
///     0. reset?        the server generation rose above the one last delivered, or the agent's
///                       session changed               -> the claim's back-off is cleared
///                                                       (the stuck mark below is not)
///     1. converged?    agent_gen >= current          -> Converged (a claim older than its
///                                                       interval may be erased, see below; a
///                                                       younger one, or one whose push is
///                                                       in flight, is KEPT)
///     2. peek claim    claim younger than its interval -> RateLimited (budget NOT consulted)
///     2b. push in flight  an earlier push for the agent has not finished
///                                                    -> RateLimited (budget NOT consulted)
///     3. in-flight cap in_flight >= max_in_flight      -> Shed (claim NOT written)
///     4. try_admit()   budget refuses                  -> Shed (claim NOT written)
///     5. write claim   (now)                           -> Admit
///
/// A shed push must never consume the agent's per-agent slot: the agent never receives a
/// push, so no agent-side holdoff is earned, and if the claim had been written first the
/// agent would be rate-limited for `min_interval` after a push that never happened and
/// would lose its turn. Conversely the claim must be written under the same lock as the
/// peek, otherwise two concurrent heartbeats from one agent could both pass the peek and
/// both reconcile (the #1209 hardening this map exists for). The budget is therefore
/// consulted between peek and write, inside the gate's mutex. Lock order is
/// gate mutex -> budget mutex; the budget never calls back into the gate.
///
/// BACK-OFF (#5612). A claim counts the pushes DELIVERED to its agent (`record_delivered`)
/// without the agent catching up. Its interval is `min_interval` for none or one, then doubles
/// per delivered push up to `max_backoff` (25, 50, 100, 200, 300 s by default). Only a delivered
/// push counts: an Admit that sent nothing (unreadable store, no session, over-size rule set,
/// failed send) and a Shed leave the count alone. The interval runs from the last Admit, not
/// from the end of the delivery. "Delivered" means written to the agent's
/// stream or queued for its gateway: a gateway forward that fails afterwards still counts, so a
/// forwarding outage can take gateway agents to the cap.
/// The count is cleared by a server generation higher than the last delivered one, by a changed
/// agent session, or by convergence (below). Clearing it never touches the claim's time, so the
/// `min_interval` floor still holds. A generation that goes DOWN (a restored database) stops
/// bumps clearing it until it passes the last delivered label. The state is per replica and in
/// memory: an agent that moves replicas, or a restarted server, starts again at `min_interval`.
///
/// STUCK MARK. A claim whose count reaches the cap is marked stuck; `persistently_behind()`
/// counts the marks. A generation bump or a new session clears the count but not the mark. An
/// agent whose count is cleared more often than it takes to reach the cap (about 7 minutes at a
/// 30 s heartbeat) is never marked. The mark is removed on the second converged report in a row, or
/// with the claim (sweep).
///
/// NO ADMISSION PRIORITY (#5612 asked for one, or a reason). The back-off already takes a stuck
/// agent from one push per 25 s (30 s at the default heartbeat) to one per 300 s, so it takes
/// about a tenth of the budget it did; a priority queue would add ordering state to this mutex for what is left. The
/// no-starvation case is pinned in test_guardian_reconcile_gate.cpp.
///
/// WHY A CONVERGED HEARTBEAT KEEPS A YOUNG CLAIM. The pre-#5513 map was never erased, so an
/// agent got at most one push per `min_interval`. An agent that alternates between
/// reporting generation 0 (the boot re-arm catch-up report, see the agent's back-off) and
/// the current generation would, if every converged heartbeat erased its claim, be admitted
/// on every second heartbeat: a rate-limit bypass that floods the audit log and starves the
/// budget of honest agents. So a converged heartbeat erases the claim only once it is at
/// least its interval old and no push for the agent is in flight, and a claim younger than that
/// stays so a later regression is still RateLimited. Once a push has been delivered, erasing
/// additionally needs the PREVIOUS report from the agent to have been converged too: otherwise
/// an agent alternating 0 / current at heartbeat cadence would clear its back-off every time.
///
/// BOUNDED MEMORY. The map was never erased (unbounded over agent-id churn). It is now
/// bounded two ways: `decide()` erases an expired claim when the agent reports a
/// generation at or ahead of the server's (one map operation per converged heartbeat; this
/// does the bulk), and `sweep()` erases entries older than twice `min_interval`, or,
/// for a claim carrying a back-off count or stuck mark, not seen behind (or reporting
/// while the generation could not be read) for twice `max_backoff`; it is called from
/// an existing maintenance tick; neither erases a claim whose push is in flight. The sweep is
/// a backstop, not a fast path: one bounded call scans about 16384 units and a full cycle over
/// ~500k claims therefore takes ~90 ticks (~20 minutes at a 15 s tick), so a stale claim can
/// outlive that horizon by a long way. Memory stays bounded by fleet size either way.
/// RETENTION REASONING (recorded because the clock-guarded-retention row may route here):
/// this is an in-memory `steady_clock` cutoff over no store and no durable data. A claim
/// older than its interval with no push in flight no longer rate-limits anything (one with a
/// push in flight is kept). Erasing one that carries a count or mark WOULD change a decision, so
/// those are held until the agent has not been seen behind for twice `max_backoff` (600 s by
/// default; a report that could not be judged because the generation read failed counts):
/// a shed or rate-limited agent that still heartbeats keeps its back-off; one silent
/// for longer starts again. A clock that jumps cannot cause a
/// wrong bulk delete of live state: `steady_clock` is monotonic, an entry that appears older than
/// it is is merely re-claimed on its next heartbeat, and a clock moving backwards yields a negative
/// age which is never swept. Each `sweep()` call is bounded (entries erased AND units scanned) and
/// resumes from a persistent bucket cursor, so one call never holds the mutex for a whole
/// 500k-entry table. The bucket array of `std::unordered_map` does not shrink on erase; the entry
/// nodes (the dominant cost) are freed.
///
/// CLOCK INJECTION. `Clock` is a `std::function<steady_clock::time_point()>`; null selects
/// the real steady clock. The clock is called under the internal mutex (`decide`, `sweep`)
/// and, in `begin_admitted()`/`Scoped`, without it, so it must be thread-safe and must not
/// call back into this object. The rate-limit comparison is `(now - last) < interval`, so a
/// claim exactly its interval old is no longer limiting.
///
/// IN-FLIGHT CAP. `begin_admitted()` counts a push as in flight until its `Scoped` is
/// destroyed; `decide()` sheds while that count is at `max_in_flight` so a slow store or a
/// slow send cannot pin an unbounded number of heartbeat threads inside admitted pushes (the
/// time budget only reacts after pushes FINISH and debit). The count is taken at
/// `begin_admitted()`, not at `decide()`, so a caller that decides but never begins (tests)
/// cannot leak a slot; the cap is therefore soft by the number of threads between the two
/// calls, which is bounded by the heartbeat thread count.
///
/// ONE PUSH IN FLIGHT PER AGENT. `begin_admitted(agent_id)` gives the push a token that its
/// `Scoped` owns, and leaves a weak reference to it in the agent's claim. While the token is
/// alive `decide()` answers RateLimited for that agent, whatever the age of its claim, and
/// neither a converged heartbeat nor `sweep()` erases the claim. The mark ends when the
/// `Scoped` is destroyed, on every exit path; nothing has to be erased for that, so a push
/// that throws or is moved cannot leave one behind. The mark is set at `begin_admitted()`,
/// not at `decide()`, for the reason the in-flight count is: the fresh claim covers the
/// agent between the two calls.
///
/// DEBIT. A push is charged `max(elapsed - excluded, min_cost)`. `Scoped::exclude()` removes
/// ONLY two spans: the time inside the send to its agent, and the time this push spent BLOCKED
/// waiting on a rule-set load that ANOTHER thread was
/// running (that wait is not this push's cost and would otherwise starve the budget when one
/// slow load has many waiters). Everything else is charged: the fresh policy-generation read,
/// the per-agent scope reads, and the push's own rule-set load when it is the thread that
/// runs it (the loader's `list_rules` can take seconds, and that cost is exactly what the
/// budget exists to bound). `min_cost` (1 ms) keeps fast-failing degraded pushes from running
/// at the pure count ceiling and bounds the rate of ABORTED audit rows.
///
/// A CLAIM IS NEVER RELEASED. An Admit writes the claim and nothing here removes it except
/// convergence (once at least its interval old) and the sweep. In particular a push that
/// ends without sending (the session is gone, or a store read failed) keeps its claim: an
/// agent heartbeating generation 0 in a loop would, with a "forget the claim when nothing was
/// sent" API, turn every heartbeat into a fresh admission and let one credential drain the
/// shared budget. With the claim kept that agent costs at most one admission per
/// `min_interval`. (A Registered-but-not-yet-Subscribed agent HAS a session, because
/// `register_agent` installs it at Register: it takes the full push path and the send fails.)
///
/// ALLOCATION FAILURE. `decide()` may throw `std::bad_alloc` while inserting the claim,
/// after `try_admit()` succeeded. Nothing is leaked; the budget has counted one admission
/// whose push never ran and no claim exists, so the agent simply retries on its next
/// heartbeat.
///
/// Thread-safe: one internal mutex guards the map and cursor.

#include "guardian_reconcile_budget.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace yuzu::server {

/// Gate tuning (namespace scope so it can be a default argument).
struct GuardianReconcileGateOptions {
    /// Admitted-but-unfinished pushes at which `decide()` sheds. 256 is far above the
    /// heartbeat thread count of a healthy replica; reaching it means pushes are stuck.
    std::size_t max_in_flight{256};
    /// Floor on the debit of an admitted push.
    std::chrono::nanoseconds min_cost{std::chrono::milliseconds(1)};
    /// Upper bound on the constructor's `claims_.reserve()`; 2^20 entries (about 8 MiB of
    /// buckets). Tests that exercise `sweep()` set 0 so the bucket count tracks the table.
    std::size_t max_reserve{std::size_t{1} << 20};
    /// Longest interval the back-off reaches (#5612); never below `min_interval`. It is also the
    /// longest extra delay before a recovered agent is pushed again.
    std::chrono::seconds max_backoff{300};
};

class GuardianReconcileGate {
public:
    using Options = GuardianReconcileGateOptions;
    enum class Decision { Converged, RateLimited, Shed, Admit };
    /// Why `decide()` returned `Shed` (reported through the optional out-parameter).
    enum class ShedCause { None, Budget, InFlightCap };

    using ClockType = std::chrono::steady_clock;
    /// Null selects `steady_clock::now`.
    using Clock = std::function<ClockType::time_point()>;

    /// Defaults for `sweep()`; one call erases at most `kDefaultSweepMaxErase` entries and
    /// scans at most about `kDefaultSweepMaxScan` units (a unit is one bucket visited or one
    /// entry examined; the last bucket's chain may overshoot by its length).
    static constexpr std::size_t kDefaultSweepMaxErase = 4096;
    static constexpr std::size_t kDefaultSweepMaxScan = 16384;

    /// The stored `min_interval` is clamped to [0, kMaxMinInterval]. The sweep compares a clock
    /// age (nanoseconds) with `2 *` an interval; an unclamped extreme value overflows that
    /// signed arithmetic (and a huge one makes every claim look fresh forever, or, on a
    /// platform where the multiply wraps, makes a fresh claim look stale and lets the next
    /// heartbeat through). One year is far above any realistic interval and keeps both the
    /// doubling and the conversion to nanoseconds inside 64 bits.
    static constexpr std::chrono::seconds kMaxMinInterval{365LL * 24 * 3600};
    [[nodiscard]] static constexpr std::chrono::seconds sanitize_interval(
        std::chrono::seconds v) noexcept {
        return std::clamp(v, std::chrono::seconds{0}, kMaxMinInterval);
    }

    /// `budget` must outlive the gate.
    explicit GuardianReconcileGate(GuardianReconcileBudget& budget, Clock clock = {},
                                   std::chrono::seconds min_interval = std::chrono::seconds(25),
                                   Options opts = {})
        : budget_(budget),
          clock_(clock ? std::move(clock) : Clock{[] { return ClockType::now(); }}),
          min_interval_(sanitize_interval(min_interval)),
          max_interval_(std::max(min_interval_, sanitize_interval(opts.max_backoff))),
          opts_(opts) {
        // Sized for the steady state (admissions per second over two floor intervals, what a
        // claim without a back-off lives) to avoid a rehash under mu_ on the heartbeat path in the ordinary
        // case (backed-off claims live longer, so a very large stuck population can still cause one); a rehash of
        // a 500k-entry table is a ~50 ms stall with the mutex held.
        const auto per_s = static_cast<std::size_t>(budget_.config().max_per_s);
        // `min_interval_` is already clamped, so the doubling cannot overflow.
        const auto horizon = static_cast<std::size_t>(
            std::max<long long>(1, 2 * static_cast<long long>(min_interval_.count())));
        claims_.reserve(std::min<std::size_t>(per_s * horizon, opts_.max_reserve));
    }

    GuardianReconcileGate(const GuardianReconcileGate&) = delete;
    GuardianReconcileGate& operator=(const GuardianReconcileGate&) = delete;

    /// RAII debit of an admitted push. Move-only; the moved-from object is inert. The
    /// destructor charges the wall time elapsed since `begin_admitted()` (same injected
    /// clock) into the budget exactly once, on every exit path including exception unwind.
    /// The gate must outlive it.
    class Scoped {
    public:
        Scoped(const Scoped&) = delete;
        Scoped& operator=(const Scoped&) = delete;
        Scoped(Scoped&& o) noexcept
            : gate_(std::exchange(o.gate_, nullptr)), start_(o.start_), excluded_(o.excluded_),
              push_(std::move(o.push_)) {}
        Scoped& operator=(Scoped&& o) noexcept {
            if (this != &o) {
                finish();
                gate_ = std::exchange(o.gate_, nullptr);
                start_ = o.start_;
                excluded_ = o.excluded_;
                push_ = std::move(o.push_);
            }
            return *this;
        }
        ~Scoped() { finish(); }

        /// Exclude `d` from the debit. `d` must be ONLY time this push spent blocked waiting
        /// on a load another thread was running, or time inside the send to its agent; any
        /// other time (including running a load) is the push's cost and must not be passed.
        /// Negative values are ignored. A no-op on a moved-from object.
        void exclude(std::chrono::nanoseconds d) noexcept {
            if (d.count() > 0)
                excluded_ += d;
        }

    private:
        friend class GuardianReconcileGate;
        Scoped(GuardianReconcileGate* gate, ClockType::time_point start, std::shared_ptr<void> push)
            : gate_(gate), start_(start), push_(std::move(push)) {}

        void finish() noexcept {
            GuardianReconcileGate* g = std::exchange(gate_, nullptr);
            if (g == nullptr)
                return;
            try {
                const auto measured = g->clock_() - start_ - excluded_;
                g->complete(std::max<std::chrono::nanoseconds>(measured, g->opts_.min_cost));
            } catch (...) {
                // A destructor must not throw; a failed debit only makes the budget
                // slightly more permissive for one push.
            }
            g->in_flight_.fetch_sub(1, std::memory_order_relaxed);
            push_.reset();  // from here the agent has no push in flight
        }

        GuardianReconcileGate* gate_;
        ClockType::time_point start_;
        std::chrono::nanoseconds excluded_{0};
        std::shared_ptr<void> push_;  // while held, decide() sees this agent's push as in flight
    };

    /// Decide what to do with a heartbeat from `agent_id` reporting `agent_gen` against the
    /// server's `current`. See the class comment for the ordering invariant.
    /// `session_id` is the agent's current session ("" = not known, which changes nothing).
    ///   Converged   agent_gen >= current: erases the agent's claim IF it is at least its
    ///               interval old, its push is not in flight and, once a push has been
    ///               delivered, the previous report was converged too (see the class comment).
    ///   RateLimited a claim younger than its interval exists, or an earlier push for the
    ///               agent has not finished; budget NOT consulted.
    ///   Shed        the in-flight cap or the budget refused; the claim is NOT written, no
    ///               other state changes. `cause`, when given, is set to which one (it is
    ///               `None` for every other decision).
    ///   Admit       the claim is written (now); the caller must now run the push and debit it
    ///               (`begin_admitted(agent_id)` / `complete()`).
    [[nodiscard]] Decision decide(const std::string& agent_id, std::uint64_t agent_gen,
                                  std::uint64_t current, ShedCause* cause = nullptr,
                                  std::string_view session_id = {}) {
        if (cause != nullptr)
            *cause = ShedCause::None;
        std::lock_guard lk(mu_);
        const auto now = clock_();
        auto it = claims_.find(agent_id);
        if (it != claims_.end()) {
            Claim& c = it->second;
            reset_if_superseded(c, current, session_id);
        }
        const bool limiting =
            it != claims_.end() && (now - it->second.at) < interval_for(it->second.delivered);
        // A push for this agent that has not finished: its Scoped still holds the token.
        const bool pushing = it != claims_.end() && !it->second.push.expired();
        if (agent_gen >= current) {
            if (it != claims_.end()) {
                Claim& c = it->second;
                if (c.converged_last)
                    set_stuck(c, false);  // second converged report in a row: caught up
                if (!limiting && !pushing && ((c.delivered == 0 && !c.stuck) || c.converged_last))
                    erase_claim(it);
                else
                    c.converged_last = true;
            }
            return Decision::Converged;
        }
        if (it != claims_.end()) {
            it->second.converged_last = false;
            it->second.seen = now;  // rate limited or shed: still here, keep its back-off
        }
        if (limiting || pushing)
            return Decision::RateLimited;
        if (in_flight_.load(std::memory_order_relaxed) >= opts_.max_in_flight) {
            in_flight_shed_.fetch_add(1, std::memory_order_relaxed);
            if (cause != nullptr)
                *cause = ShedCause::InFlightCap;
            return Decision::Shed;
        }
        if (!budget_.try_admit()) {
            if (cause != nullptr)
                *cause = ShedCause::Budget;
            return Decision::Shed;
        }
        if (it != claims_.end())
            it->second.at = now;  // find() result is still valid: nothing inserted since
        else
            claims_.emplace(agent_id, Claim{.at = now, .seen = now});
        return Decision::Admit;
    }

    /// The admitted push for `agent_id` reached its agent (or its gateway queue): count it
    /// towards the back-off. `generation` is the label the push carried and `session_id` the
    /// session it was prepared for. A no-op without a claim. Returns true when this push marked
    /// the agent stuck (it reached the cap and was not already marked).
    bool record_delivered(const std::string& agent_id, std::uint64_t generation,
                          std::string_view session_id) {
        std::lock_guard lk(mu_);
        const auto it = claims_.find(agent_id);
        if (it == claims_.end())
            return false;
        Claim& c = it->second;
        // The push can carry a newer generation or session than `decide()` saw.
        reset_if_superseded(c, generation, session_id);
        c.generation = std::max(c.generation, generation);
        c.session = session_key(session_id);
        c.converged_last = false;
        c.delivered = std::min(c.delivered + 1, kMaxDelivered);
        if (c.stuck || !at_cap(c.delivered))
            return false;
        set_stuck(c, true);
        return true;
    }

    /// A heartbeat from `agent_id` that could not be judged (the generation read failed): its
    /// back-off and stuck mark must not age out while it still reports. Changes nothing else.
    void keep_alive(const std::string& agent_id) {
        std::lock_guard lk(mu_);
        if (const auto it = claims_.find(agent_id); it != claims_.end())
            it->second.seen = clock_();
    }

    /// Agents marked stuck (#5612): they reached the capped wait and have not caught up since.
    /// Maintained on every change, so reading it scans nothing. An agent that disconnects leaves
    /// it when the sweep erases its claim.
    [[nodiscard]] std::size_t persistently_behind() const {
        return behind_.load(std::memory_order_relaxed);
    }
    /// The same figure counted from the table (tests only: it scans under the mutex).
    [[nodiscard]] std::size_t persistently_behind_recount_for_test() const {
        std::lock_guard lk(mu_);
        std::size_t n = 0;
        for (const auto& [id, c] : claims_)
            n += c.stuck ? 1 : 0;
        return n;
    }

    /// Debit the admitted push's measured wall time into the budget (exactly as given;
    /// the `min_cost` floor and `exclude()` are applied by `Scoped`).
    void complete(std::chrono::nanoseconds measured) { budget_.debit(measured); }

    /// Start timing an admitted push; the returned object debits on scope exit. Counts the
    /// push as in flight until the returned object is destroyed. With an `agent_id` that has a
    /// claim (the flow, straight after Admit), that agent is also marked as having a push in
    /// flight for exactly as long. Without one (tests) nothing is marked.
    [[nodiscard]] Scoped begin_admitted(const std::string& agent_id = {}) {
        std::shared_ptr<void> push;
        if (!agent_id.empty()) {
            push = std::make_shared<char>();
            std::lock_guard lk(mu_);
            if (const auto it = claims_.find(agent_id); it != claims_.end())
                it->second.push = push;
        }
        in_flight_.fetch_add(1, std::memory_order_relaxed);
        try {
            return Scoped(this, clock_(), std::move(push));
        } catch (...) {
            in_flight_.fetch_sub(1, std::memory_order_relaxed);
            throw;
        }
    }

    /// Pushes between `begin_admitted()` and the destruction of their `Scoped`.
    [[nodiscard]] std::size_t in_flight() const {
        return in_flight_.load(std::memory_order_relaxed);
    }
    /// Sheds caused by the in-flight cap (the budget counts its own in `shed_total()`).
    [[nodiscard]] std::uint64_t in_flight_shed_total() const {
        return in_flight_shed_.load(std::memory_order_relaxed);
    }

    /// Erase claim entries older than `keep_for` (see BOUNDED MEMORY). Bounded per call: at most
    /// `max_erase` entries erased and about `max_scan` units scanned (one per bucket visited
    /// plus one per entry examined; the final bucket's chain may overshoot). Resumes from a
    /// persistent bucket cursor, so repeated calls cover the whole table. Returns the number
    /// erased. An entry whose age is not strictly greater than that (including
    /// a negative age from a backwards clock) is kept, and so is one whose push is in flight.
    std::size_t sweep(std::size_t max_erase = kDefaultSweepMaxErase,
                      std::size_t max_scan = kDefaultSweepMaxScan) {
        if (max_erase == 0 || max_scan == 0)
            return 0;
        std::lock_guard lk(mu_);
        const std::size_t nb = claims_.bucket_count();
        if (claims_.empty() || nb == 0)
            return 0;
        const auto now = clock_();

        std::vector<std::string> stale;
        std::size_t units = 0;
        std::size_t buckets_done = 0;
        std::size_t b = cursor_ % nb;
        while (buckets_done < nb && units < max_scan && stale.size() < max_erase) {
            ++units;
            bool complete_bucket = true;
            for (auto it = claims_.cbegin(b); it != claims_.cend(b); ++it) {
                ++units;
                if ((now - last_active(it->second)) > keep_for(it->second) &&
                    it->second.push.expired()) {
                    if (stale.size() >= max_erase) {
                        complete_bucket = false;  // revisit this bucket on the next call
                        break;
                    }
                    stale.push_back(it->first);
                }
            }
            if (!complete_bucket)
                break;
            b = (b + 1) % nb;
            ++buckets_done;
        }
        cursor_ = b;
        // Erase never rehashes, so the bucket count and the cursor stay meaningful.
        for (const auto& id : stale) {
            if (const auto it = claims_.find(id); it != claims_.end())
                erase_claim(it);
        }
        return stale.size();
    }

    [[nodiscard]] std::size_t claims_size() const {
        std::lock_guard lk(mu_);
        return claims_.size();
    }
    /// Bucket count of the claim table (tests: proves the constructor's reserve).
    [[nodiscard]] std::size_t claims_buckets() const {
        std::lock_guard lk(mu_);
        return claims_.bucket_count();
    }

private:
    struct Claim {
        ClockType::time_point at;  // the last Admit
        ClockType::time_point seen{};  // last Admit, behind or unjudged report (ages back-off)
        // The token of that agent's admitted push; expired once the push's Scoped is gone.
        std::weak_ptr<void> push{};
        std::uint64_t generation{0};  // highest label delivered
        std::size_t session{0};       // key of the session the last delivered push was for
        unsigned delivered{0};        // pushes delivered without the agent catching up
        bool converged_last{false};   // the previous report was converged
        bool stuck{false};            // reached the cap and not caught up since
    };
    /// Saturation point of `Claim::delivered`; far past where any interval reaches the cap.
    static constexpr unsigned kMaxDelivered = 64;

    static std::size_t session_key(std::string_view session_id) {
        return std::hash<std::string_view>{}(session_id);
    }
    std::chrono::seconds interval_for(unsigned delivered) const {
        std::chrono::seconds v = min_interval_;
        for (unsigned i = 1; i < delivered && v.count() > 0 && v < max_interval_; ++i)
            v *= 2;
        return std::min(v, max_interval_);
    }
    bool at_cap(unsigned delivered) const {
        return delivered != 0 && interval_for(delivered) == max_interval_;
    }
    // A back-off belongs to one generation and session; the stuck mark is not cleared here.
    // `>` only: the cached generation can be served older during a refresh.
    static void reset_if_superseded(Claim& c, std::uint64_t generation,
                                    std::string_view session_id) {
        if (c.delivered != 0 &&
            (generation > c.generation ||
             (!session_id.empty() && session_key(session_id) != c.session)))
            c.delivered = 0;
    }
    static bool backed_off(const Claim& c) { return c.delivered != 0 || c.stuck; }
    std::chrono::seconds keep_for(const Claim& c) const {
        return 2 * (backed_off(c) ? max_interval_ : min_interval_);
    }
    static ClockType::time_point last_active(const Claim& c) {
        return backed_off(c) ? c.seen : c.at;
    }
    // Both need mu_ held; every change of a stuck mark goes through one of them.
    void set_stuck(Claim& c, bool v) {
        if (c.stuck == v)
            return;
        c.stuck = v;
        if (v)
            behind_.fetch_add(1, std::memory_order_relaxed);
        else
            behind_.fetch_sub(1, std::memory_order_relaxed);
    }
    template <typename It> void erase_claim(It it) {
        set_stuck(it->second, false);
        claims_.erase(it);
    }

    GuardianReconcileBudget& budget_;
    const Clock clock_;
    const std::chrono::seconds min_interval_;
    const std::chrono::seconds max_interval_;
    const Options opts_;
    std::atomic<std::size_t> in_flight_{0};
    std::atomic<std::uint64_t> in_flight_shed_{0};
    std::atomic<std::size_t> behind_{0};
    mutable std::mutex mu_;
    std::unordered_map<std::string, Claim> claims_;
    std::size_t cursor_{0};
};

}  // namespace yuzu::server
