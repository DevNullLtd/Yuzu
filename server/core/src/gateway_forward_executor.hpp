#pragma once

/// @file gateway_forward_executor.hpp
/// The bounded, joinable worker pool that sends `GatewayForwardBatch`es
/// (gateway_forward_batch.hpp) to the gateway's ManagementService.SendCommand and turns each
/// batch's response stream into exactly one terminal outcome per agent.
///
/// Replaces `forward_gateway_pending`'s one detached `std::thread` per queued per-agent command
/// (19,637 threads at 20,000 agents in the 2026-12-12 load test). At most `max_workers` batches
/// are in flight at once; the rest wait in a FIFO queue.
///
/// INVARIANTS
///   1. No re-send. A batch is sent on exactly ONE RPC. The only retry is the pre-send wait for a
///      READY channel (`channel->WaitForConnected`), before `SendCommand` is called; once it is
///      called, an agent may hold the command, so a failure resolves the agents without an answer
///      instead of sending again (the per-command retry of the old forwarder could execute a
///      command twice when a stream failed after delivery).
///   2. One terminal outcome per agent. Every agent of a batch either gets its own terminal frame
///      applied, or one synthetic FAILURE built by `build_gateway_forward_terminal_failure`
///      (`GatewayBatchTally::finish`), on every exit: a normal end, a stream failure part-way, a
///      never-ready connection, shutdown. A terminal frame handed to `apply` is never followed by
///      a synthetic one, even if `apply` threw (it is not idempotent).
///   3. Frames are refused, never applied, when they name an agent the batch did not target (the
///      cross-cluster forgery check), another command, or an agent that already has its terminal
///      outcome.
///   4. Shutdown joins. `stop()` refuses new batches, cancels every in-flight RPC
///      (`ClientContext::TryCancel`), joins every worker, then resolves each batch still queued
///      as not delivered. After `stop()` returns no worker runs, so the stores `apply` reaches may
///      be released. `submit` after `stop()` returns false and the caller resolves the batch.
///   5. Frame budget. A frame over its agent's budget (response_frame_budget.hpp) is never handed
///      to `apply`, so it costs no ingest-gate wait and no database work; it goes to `capped`
///      instead. One flooding agent therefore cannot hold the batch's single reading thread, and
///      so its batch-mates, behind its own frames.
///   6. Protective lane (ADR-2005's agent-side pattern, applied here). A batch whose command is
///      protective (`is_protective_forward`: the ONE predicate `is_protective_action`, never a
///      second list) waits in a protective queue, which every worker takes before the ordinary
///      one. An ordinary batch starts only while fewer than `max_workers - reserved` ordinary
///      batches are in flight (`ordinary_may_start_locked`, the one admission rule), so
///      `reserved` workers are always free of fleet questions that can hold a worker for up to
///      `timeout_seconds + deadline_slack` (360 s by default). The lane guarantees a worker, not
///      completion: the gateway, the agent's link and the response ingest gate are shared.
///   7. Containment before rule pushes, and unanswered protective batches never starve a new
///      containment action (governance F1 and Gate 3 F2, 2026-12-13). The threats: compromised,
///      quarantined agents that accept every protective command and never answer (the
///      containment reconciler sends each a status read every 300 s and a re-apply after 60 s),
///      and a fleet-wide Guardian rule push, which carries one command id per agent and so
///      queues one ONE-AGENT protective batch per device (40,000 at 40,000 agents). Measures:
///        a. A protective batch is sent with `protective_timeout_seconds` (60 s) and held at most
///           that plus `protective_deadline_slack` (15 s) once sent, not 360 s, plus
///           `protective_read_per_agent` (150 ms) for each agent after the first: the batch's
///           answers are read and stored one after another, and a limit that did not grow with
///           the batch marked agents failed whose answers were waiting to be read (188 of a
///           1,000-agent quarantine, every one contained; load test 2026-12-17).
///        b. At most ONE protective batch is in flight per agent (`protective_agents_`). A later
///           protective batch naming a busy agent waits for that agent only: its other agents
///           are split off and sent at once. So an unanswering device holds at most one worker.
///           An agent is busy until the WHOLE batch that names it ends, also when its own answer
///           is already stored.
///        c. Two protective queues (`gateway_forward_lane`): CONTAINMENT
///           (`is_firewall_control_plugin`, the existing closed four-action set) is taken first
///           by every worker; GUARD (`__guard__.push_rules`, the rest of the protective set) only
///           after it. A containment batch that finds no idle worker starts one more thread, up
///           to `max_workers + protective_overflow` (128 by default); a rule push never does.
///        d. A rule push runs on at most `reserved / 2` of the reserved workers (4 by default)
///           plus at most half of the ordinary bound (28 by default, counted against that bound),
///           so it can occupy neither the whole reserve nor the whole ordinary lane: ordinary
///           batches keep at least half the ordinary bound, and at least `reserved - reserved/2`
///           workers (4) plus the overflow are left to containment alone.
///      What this does and does not promise: a new CONTAINMENT batch for a device with nothing
///      protective in flight is taken by a worker as soon as it is queued, whatever the rule-push
///      backlog, unless at least `reserved - reserved/2 + protective_overflow` (68 by default)
///      OTHER devices each hold an unanswered containment batch at that moment, or no thread
///      could be started. In that case it waits for one of those to end, each held at most 75 s
///      (one device; up to 225 s for a batch of 1,000)
///      once SENT; before sending, a worker can also spend up to `connect_attempts` connection
///      waits and their backoff on an unreachable gateway (about 21 s by default), and after the
///      stream ends it applies the batch's outcomes through the ingest gate. Between the
///      connection wait and the send a protective batch does no database work: the pre-send
///      cancel read (invariant 9) is skipped for it (Gate 5 D1), so a slow or saturated database
///      cannot delay a quarantine, a release or a rule push before it is sent. A device's second
///      protective command waits until the batch of its first one has ended. Rule pushes queue behind each other
///      and behind containment, never the other way round. The overflow threads are ordinary
///      members of the pool (joined by stop(); idle ones wait on `cv_`) and never raise the
///      ordinary bound. An overflow thread idle for `overflow_idle_retire` ends (Gate 4 UP-11);
///      the pool is never shrunk below `max_workers` this way.
///   8. One unreachable cluster never holds the pool (Gate 4 UP-1). Per connection (a cluster's
///      label, and whether the batch uses its protective connection), at most ONE worker waits
///      for a connection that is not READY: it is the probe. Every other batch for that
///      connection stays queued, and every worker takes other clusters' batches meanwhile (each
///      queue is scanned past them). A probe that fails holds the connection's circuit open for
///      `unreachable_hold` (15 s): a batch for it taken in that time is resolved at once as
///      `gateway_unreachable`, not delivered, without waiting. The first batch taken after the
///      hold is the next probe; a probe that connects closes the circuit and releases the queued
///      batches. A batch whose connection is READY is never held back and never failed fast:
///      READY is read first, before the circuit, and a send on a READY connection closes a
///      circuit left open (Gate 5 M1), so the hold applies only while the connection is not
///      READY. So an unreachable cluster costs at most one worker per connection, for one probe
///      at a time, whatever its backlog.
///   9. Checked just before sending (Gate 4 UP-2), after the connection wait: a batch whose
///      command's `expires_at` has passed is resolved as `gateway_forward_expired`, and an
///      ORDINARY batch whose execution was cancelled (`GatewayForwardIo::cancelled`) as
///      `gateway_forward_cancelled`; both not delivered, nothing sent. The cancel read is best
///      effort: if it cannot be read, the batch is sent (as the direct path would have sent it at
///      once), with a warning and a count (`cancel_unreadable`, Gate 6 C6-3). A protective batch
///      is never given the cancel read (invariant 7).
///
/// The I/O is injected (`GatewayForwardIo`), so the unit tests drive a real in-process gRPC
/// ManagementService and record what is applied and counted.

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_set>
#include <utility>
#include <vector>

#include <grpcpp/grpcpp.h>

#include <yuzu/protective_actions.hpp>

#include "gateway_delivery_failure.hpp" // GatewaySyntheticOutcome
#include "gateway_forward_batch.hpp"

namespace yuzu::server {

/// Default worker count. The load test's in-flight need is one RPC per batch (20 batches for a
/// 20,000-agent fleet command), and commands that differ per agent (asset-tag sync, per-device
/// pushes) are short round trips. 64 bounds the thread count three orders of magnitude below the
/// measured figure while leaving room for many slow single-agent RPCs at once.
inline constexpr std::size_t kGatewayForwardDefaultWorkers = 64;

struct GatewayForwardIo {
    /// Applies one agent frame for `agent_id` (`AgentServiceImpl::process_gateway_response` in
    /// production). `protective_terminal` is true only for the one terminal frame of an agent of
    /// a PROTECTIVE batch (decided by the executor from the batch's own command, the server's
    /// dispatch record, never from the frame): production admits it on the ingest gate's
    /// protective route. May throw.
    std::function<void(const std::string& agent_id, const ::yuzu::agent::v1::CommandResponse&,
                       bool protective_terminal)>
        apply;
    /// Applies every synthetic terminal outcome of one batch end, in order (governance F3).
    /// Production (`AgentServiceImpl::process_gateway_synthetic_outcomes`) takes ONE ingest
    /// permit for the whole set, on the protective route when `protective`, and waits for it
    /// until admitted: a server-made outcome is never dropped by the gate's per-frame deadline,
    /// since dropping it would leave the agent's execution with no terminal outcome. Once
    /// `abandon` is set (stop()) it waits at most one wait budget more. Optional: absent, each
    /// outcome goes through `apply`. May throw (contained, logged, not retried).
    std::function<void(const std::vector<GatewaySyntheticOutcome>&, bool protective,
                       const std::atomic<bool>& abandon)>
        apply_synthetic;
    /// Adds `n` to `yuzu_server_gateway_forward_total{cluster_id=label,status=status}`.
    std::function<void(const std::string& label, std::string_view status, double n)> count;
    /// Publishes the queued and in-flight batch counts. Optional.
    std::function<void(std::size_t queued, std::size_t in_flight)> depth;
    /// A frame the agent's frame budget dropped instead of applying it
    /// (`AgentServiceImpl::note_capped_frame` in production: counted, the answer recorded as not
    /// fully stored, owed registry audit rows written past the gate). `budget` is the agent's,
    /// valid for the call. Optional; may throw (contained, logged).
    std::function<void(const std::string& agent_id, const ::yuzu::agent::v1::CommandResponse&,
                       FrameCapVerdict, PairFrameBudget& budget)>
        capped;
    /// Invariant 9: true when the execution of `command_id` was cancelled, false when it was not
    /// (or has no record), nullopt when that could not be read. Called once per ORDINARY batch
    /// just before sending (never for a protective one). Optional; a throw is contained and read
    /// as nullopt. An unreadable answer sends the batch, logs a warning and calls
    /// `cancel_unreadable`.
    std::function<std::optional<bool>(const std::string& command_id)> cancelled;
    /// Gate 6 C6-3: called once per batch sent because `cancelled` could not be read. Optional;
    /// a throw is contained.
    std::function<void()> cancel_unreadable;
};

struct GatewayForwardTiming {
    /// Sent as `timeout_seconds`: the gateway router's per-fan-out time limit.
    int timeout_seconds = 300;
    /// The RPC deadline is `timeout_seconds` plus this, so the router's own timeout (which ends
    /// the stream OK and lets the server resolve the stragglers) fires first.
    std::chrono::seconds deadline_slack{60};
    /// Pre-send connection attempts, each a `WaitForConnected` of `connect_wait`, separated by a
    /// backoff of `backoff_base << attempt`.
    int connect_attempts = 3;
    std::chrono::milliseconds connect_wait{5000};
    std::chrono::milliseconds backoff_base{1000};
    /// Invariant 7a: the router time limit and deadline slack of a PROTECTIVE batch.
    int protective_timeout_seconds = 60;
    std::chrono::seconds protective_deadline_slack{15};
    /// Added to the slack for each agent of a protective batch after the first.
    std::chrono::milliseconds protective_read_per_agent{150};
    /// Invariant 8: how long a failed probe keeps a connection's circuit open.
    std::chrono::milliseconds unreachable_hold{15000};
    /// Invariant 7 (UP-11): an overflow thread idle this long ends.
    std::chrono::milliseconds overflow_idle_retire{30000};
};

/// Invariant 7c: threads a protective batch may start past `max_workers` when no worker is idle.
inline constexpr std::size_t kGatewayForwardProtectiveOverflowWorkers = 64;

/// Workers held back for protective batches (invariant 6) at the default pool size: 8 of 64.
/// A protective batch is usually one device (a quarantine, a release, a containment re-apply, a
/// Guardian rule push), and the containment reconciler can re-apply drift on several devices at
/// once, so the reserve is several workers, not ADR-2005's one; ordinary batches keep 56.
inline constexpr std::size_t kGatewayForwardReservedProtectiveWorkers = 8;

/// The reserve actually held for a pool of `max_workers`: `requested`, clamped so at least one
/// worker is left for ordinary batches (as ADR-2005's agent pool does). Pure.
[[nodiscard]] inline std::size_t gateway_forward_reserved_protective(std::size_t max_workers,
                                                                     std::size_t requested) {
    const std::size_t workers = max_workers == 0 ? 1 : max_workers;
    return requested < workers ? requested : workers - 1;
}

/// True iff the batch's command is protective: ONE predicate, `is_protective_action`
/// (common/include/yuzu/protective_actions.hpp), never a second list.
[[nodiscard]] inline bool is_protective_forward(const ::yuzu::agent::v1::CommandRequest& cmd) {
    return ::yuzu::protective::is_protective_action(cmd.plugin(), cmd.action());
}

/// Invariant 7c: which queue a batch waits in. Containment is `is_firewall_control_plugin` (the
/// closed four-action set), the rest of `is_protective_action` is a rule push; no third list.
enum class GatewayForwardLane { kContainment, kGuard, kOrdinary };
[[nodiscard]] GatewayForwardLane gateway_forward_lane(const ::yuzu::agent::v1::CommandRequest& cmd);

/// What the executor admits. `frame_cap`'s output budget is the response store's
/// `--response-max-rows-per-agent` in production (response_frame_budget.hpp).
/// `reserved_protective` is clamped by `gateway_forward_reserved_protective`.
struct GatewayForwardPolicy {
    FrameCapLimits frame_cap{};
    std::size_t reserved_protective = kGatewayForwardReservedProtectiveWorkers;
    /// Invariant 7c. 0 disables the growth (tests of the fixed pool).
    std::size_t protective_overflow = kGatewayForwardProtectiveOverflowWorkers;
};

class GatewayForwardExecutor {
public:
    GatewayForwardExecutor(std::size_t max_workers, GatewayForwardIo io,
                           GatewayForwardTiming timing = {}, GatewayForwardPolicy policy = {});
    ~GatewayForwardExecutor();
    GatewayForwardExecutor(const GatewayForwardExecutor&) = delete;
    GatewayForwardExecutor& operator=(const GatewayForwardExecutor&) = delete;

    /// Queues one batch (in the queue `gateway_forward_lane(batch.cmd)` names). False
    /// when the executor is stopped, the batch is empty (an empty
    /// `agent_ids` is a gateway-wide broadcast, never sent), or no worker could be started: the
    /// caller then resolves the batch's agents itself. Does not throw on a refused batch; it may
    /// throw `bad_alloc` while queueing, in which case nothing was queued.
    [[nodiscard]] bool submit(GatewayForwardBatch batch);

    /// See invariant 4. Idempotent; safe to call from the destructor. A concurrent second caller
    /// returns only after the first has joined every worker.
    void stop() noexcept;

    /// True once nothing is queued or in flight (tests).
    bool wait_idle(std::chrono::milliseconds timeout);

    /// Batches waiting, both queues.
    [[nodiscard]] std::size_t queued() const;
    [[nodiscard]] std::size_t in_flight() const;
    /// Workers held back for protective batches (after the clamp).
    [[nodiscard]] std::size_t reserved_protective() const noexcept { return reserved_protective_; }
    /// Invariant 7d: reserved workers a rule push may use, and its share of the ordinary bound.
    [[nodiscard]] std::size_t guard_reserve() const noexcept { return guard_reserve_; }
    [[nodiscard]] std::size_t guard_spill_cap() const noexcept { return guard_spill_cap_; }
    [[nodiscard]] std::size_t workers() const;
    /// True once `stop()` has begun.
    [[nodiscard]] bool stopped() const;

    /// Sends one batch on the calling thread and resolves every agent (the worker body; public
    /// for the tests). `cancel_slot` registration lets `stop()` cancel it.
    void run_batch(const GatewayForwardBatch& batch) { run_batch(batch, Ticket::kSend); }

    /// Resolves every agent of `batch` with a synthetic terminal FAILURE for `end`, counting it.
    /// Never throws; a failed apply is logged and not retried.
    void resolve_all(const GatewayForwardBatch& batch, GatewayBatchEnd end, int grpc_code = 0);

    /// Agents with a protective batch in flight (invariant 7b; tests).
    [[nodiscard]] std::size_t protective_agents_in_flight() const;

private:
    /// Invariant 8: how a taken batch treats its connection. kSend: READY (or no channel), send
    /// as usual. kProbe: not READY and nobody else waiting for it: this worker waits. kFailFast:
    /// the circuit is open, resolve without waiting.
    enum class Ticket { kSend, kProbe, kFailFast };
    using ConnKey = std::pair<std::string, bool>; // cluster label, protective connection
    struct ConnGate {
        bool probing = false;
        std::chrono::steady_clock::time_point open_until{};
    };
    void run_batch(const GatewayForwardBatch& batch, Ticket ticket);
    [[nodiscard]] static ConnKey conn_key(const GatewayForwardBatch& b);
    [[nodiscard]] static grpc::Channel* conn_channel(const GatewayForwardBatch& b);
    /// Invariant 8: false when another worker is probing this batch's connection; else sets
    /// `ticket`. Does not mark anything.
    [[nodiscard]] bool conn_admits_locked(const GatewayForwardBatch& b, Ticket& ticket) const;
    /// Records the result of a pre-send wait and re-arms the queue scans.
    void close_circuit(const ConnKey& key);
    void conn_result(const ConnKey& key, Ticket ticket, bool ready, bool stopping);
    /// Overflow threads that ended (UP-11); joined by `submit` and `stop()`.
    void reap_retired();

    void worker_loop();
    void publish_depth_locked();
    /// Invariant 6's one admission rule for an ordinary batch.
    [[nodiscard]] bool ordinary_may_start_locked() const noexcept;
    /// Invariant 7d's admission rule for a rule push.
    [[nodiscard]] bool guard_may_start_locked() const noexcept;
    [[nodiscard]] bool work_ready_locked();
    [[nodiscard]] bool runnable_locked(const std::deque<GatewayForwardBatch>& q, bool& dirty) const;
    /// Invariant 7b: moves the first batch of `q`, or the part of it whose agents have no
    /// protective batch in flight, into `out` and marks those agents busy. False when every
    /// queued batch names only busy agents (then clears `dirty`).
    bool take_protective_locked(std::deque<GatewayForwardBatch>& q, bool& dirty,
                                GatewayForwardBatch& out, Ticket& ticket);
    /// Invariant 8: moves the first ordinary batch whose connection admits it into `out`.
    bool take_ordinary_locked(GatewayForwardBatch& out, Ticket& ticket);
    /// What a running batch counts against (invariants 6 and 7d).
    enum class Slot { kContainment, kGuardReserve, kGuardSpill, kOrdinary };
    bool sleep_unless_stopping(std::chrono::milliseconds d);
    void apply_guarded(const std::string& agent_id, const ::yuzu::agent::v1::CommandResponse& r,
                       const std::string& command_id, bool protective_terminal);
    void count_guarded(const std::string& label, std::string_view status, double n);
    /// Counts `out` and appends its synthetic outcomes to `sink`.
    void collect_outcome(const GatewayForwardBatch& batch, const GatewayBatchTally::Outcome& out,
                         std::vector<GatewaySyntheticOutcome>& sink);
    /// Applies `outcomes` through `apply_synthetic` (one call) or `apply` (one each).
    void apply_synthetic_guarded(const std::vector<GatewaySyntheticOutcome>& outcomes,
                                 bool protective, const std::string& command_id);
    void resolve_outcome(const GatewayForwardBatch& batch, const GatewayBatchTally::Outcome& out);
    void capped_guarded(const std::string& agent_id, const ::yuzu::agent::v1::CommandResponse& r,
                        FrameCapVerdict v, PairFrameBudget& budget);

    const std::size_t max_workers_;
    GatewayForwardIo io_;
    GatewayForwardTiming timing_;
    GatewayForwardPolicy policy_;
    const std::size_t reserved_protective_;
    const std::size_t guard_reserve_;   // invariant 7d
    const std::size_t guard_spill_cap_; // invariant 7d

    std::mutex stop_mu_; // held for the whole of stop(); taken before mu_, never under it
    mutable std::mutex mu_;
    std::condition_variable cv_; // queue / stop / idle
    std::deque<GatewayForwardBatch> queue_;       // ordinary batches
    std::deque<GatewayForwardBatch> containment_; // containment batches, taken first
    std::deque<GatewayForwardBatch> guard_;       // rule pushes, taken after containment
    std::vector<std::thread> threads_;
    std::size_t idle_workers_ = 0;
    std::size_t in_flight_ = 0;          // every batch being sent
    std::size_t ordinary_in_flight_ = 0; // the ordinary ones among them, rule-push spill included
    std::size_t guard_in_flight_ = 0;    // rule pushes on reserved workers (7d)
    std::size_t guard_spill_ = 0;        // rule pushes counted against the ordinary bound (7d)
    bool stopping_ = false;
    std::atomic<bool> stop_requested_{false}; // stopping_, readable without mu_ (apply_synthetic)
    std::unordered_set<grpc::ClientContext*> live_contexts_;
    std::unordered_set<std::string> protective_agents_; // invariant 7b
    bool containment_dirty_ = false; // a queued containment batch may have become runnable
    bool guard_dirty_ = false;       // a queued rule push may have become runnable
    bool ordinary_dirty_ = false;    // a queued ordinary batch may have become runnable (8)
    std::map<ConnKey, ConnGate> conn_gates_; // invariant 8; one entry per cluster connection
    std::vector<std::thread> retired_;       // overflow threads that ended (UP-11)
};

} // namespace yuzu::server
