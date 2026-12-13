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
///      second list) waits in its own queue, which every worker takes first, and may run on any
///      worker. An ordinary batch starts only while fewer than `max_workers - reserved` ordinary
///      batches are in flight (`ordinary_may_start_locked`, the one admission rule), so
///      `reserved` workers are always free of fleet questions that can hold a worker for up to
///      `timeout_seconds + deadline_slack` (360 s by default). The lane guarantees a worker, not
///      completion: the gateway, the agent's link and the response ingest gate are shared.
///   7. Unanswered protective batches never starve a new one (governance F1, 2026-12-13). The
///      threat: compromised, quarantined agents that accept every protective command and never
///      answer. The containment reconciler sends each such device a status read every 300 s and
///      a re-apply after 60 s, so with the router's 360 s hold a few such devices could occupy
///      every reserved worker and queue a new quarantine for another device behind them. Three
///      measures, each closing a different part:
///        a. A protective batch is sent with `protective_timeout_seconds` (60 s) and held at most
///           that plus `protective_deadline_slack` (15 s), not 360 s. A protective action is a
///           local firewall or rule-store change the agent runs on its own reserved worker
///           (ADR-2005); an honest agent answers in seconds.
///        b. At most ONE protective batch is in flight per agent (`protective_agents_`). A later
///           protective batch naming a busy agent waits for that agent only: its other agents
///           are split off and sent at once. So an unanswering device holds at most one worker,
///           whatever the reconciler sends it, and a second command for it queues behind its
///           own first one, never behind another device's.
///        c. A protective batch that finds no idle worker starts one more, up to
///           `max_workers + protective_overflow` threads (128 by default), instead of waiting.
///      Together: a new protective batch for a device with nothing in flight starts at once
///      unless at least `reserved + protective_overflow` OTHER devices (72 by default) each hold
///      an unanswered protective command at that moment, and even then waits at most 75 s.
///      The overflow threads are ordinary members of the pool (joined by stop(); idle ones wait
///      on `cv_`) and never raise the ordinary bound.
///
/// The I/O is injected (`GatewayForwardIo`), so the unit tests drive a real in-process gRPC
/// ManagementService and record what is applied and counted.

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_set>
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

    /// Queues one batch (in the protective queue when `is_protective_forward(batch.cmd)`). False
    /// when the executor is stopped, the batch is empty (an empty
    /// `agent_ids` is a gateway-wide broadcast, never sent), or no worker could be started: the
    /// caller then resolves the batch's agents itself. Does not throw on a refused batch; it may
    /// throw `bad_alloc` while queueing, in which case nothing was queued.
    [[nodiscard]] bool submit(GatewayForwardBatch batch);

    /// See invariant 4. Idempotent; safe to call from the destructor.
    void stop() noexcept;

    /// True once nothing is queued or in flight (tests).
    bool wait_idle(std::chrono::milliseconds timeout);

    /// Batches waiting, both queues.
    [[nodiscard]] std::size_t queued() const;
    [[nodiscard]] std::size_t in_flight() const;
    /// Workers held back for protective batches (after the clamp).
    [[nodiscard]] std::size_t reserved_protective() const noexcept { return reserved_protective_; }
    [[nodiscard]] std::size_t workers() const;
    /// True once `stop()` has begun.
    [[nodiscard]] bool stopped() const;

    /// Sends one batch on the calling thread and resolves every agent (the worker body; public
    /// for the tests). `cancel_slot` registration lets `stop()` cancel it.
    void run_batch(const GatewayForwardBatch& batch);

    /// Resolves every agent of `batch` with a synthetic terminal FAILURE for `end`, counting it.
    /// Never throws; a failed apply is logged and not retried.
    void resolve_all(const GatewayForwardBatch& batch, GatewayBatchEnd end, int grpc_code = 0);

    /// Agents with a protective batch in flight (invariant 7b; tests).
    [[nodiscard]] std::size_t protective_agents_in_flight() const;

private:
    void worker_loop();
    void publish_depth_locked();
    /// Invariant 6's one admission rule for an ordinary batch.
    [[nodiscard]] bool ordinary_may_start_locked() const noexcept;
    [[nodiscard]] bool work_ready_locked();
    /// Invariant 7b: moves the first protective batch, or the part of it whose agents have no
    /// protective batch in flight, into `out` and marks those agents busy. False when every
    /// queued protective batch names only busy agents.
    bool take_protective_locked(GatewayForwardBatch& out);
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

    mutable std::mutex mu_;
    std::condition_variable cv_; // queue / stop / idle
    std::deque<GatewayForwardBatch> queue_;      // ordinary batches
    std::deque<GatewayForwardBatch> protective_; // protective batches, taken first
    std::vector<std::thread> threads_;
    std::size_t idle_workers_ = 0;
    std::size_t in_flight_ = 0;          // every batch being sent
    std::size_t ordinary_in_flight_ = 0; // the ordinary ones among them
    bool stopping_ = false;
    std::atomic<bool> stop_requested_{false}; // stopping_, readable without mu_ (apply_synthetic)
    std::unordered_set<grpc::ClientContext*> live_contexts_;
    std::unordered_set<std::string> protective_agents_; // invariant 7b
    bool protective_dirty_ = false; // a queued protective batch may have become runnable
};

} // namespace yuzu::server
