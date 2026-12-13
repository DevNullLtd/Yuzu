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
///
/// The I/O is injected (`GatewayForwardIo`), so the unit tests drive a real in-process gRPC
/// ManagementService and record what is applied and counted.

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

#include "gateway_forward_batch.hpp"

namespace yuzu::server {

/// Default worker count. The load test's in-flight need is one RPC per batch (20 batches for a
/// 20,000-agent fleet command), and commands that differ per agent (asset-tag sync, per-device
/// pushes) are short round trips. 64 bounds the thread count three orders of magnitude below the
/// measured figure while leaving room for many slow single-agent RPCs at once.
inline constexpr std::size_t kGatewayForwardDefaultWorkers = 64;

struct GatewayForwardIo {
    /// Applies one frame or one synthetic terminal frame for `agent_id`
    /// (`AgentServiceImpl::process_gateway_response` in production). May throw.
    std::function<void(const std::string& agent_id, const ::yuzu::agent::v1::CommandResponse&)>
        apply;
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
};

/// What the executor admits. `frame_cap`'s output budget is the response store's
/// `--response-max-rows-per-agent` in production (response_frame_budget.hpp).
struct GatewayForwardPolicy {
    FrameCapLimits frame_cap{};
};

class GatewayForwardExecutor {
public:
    GatewayForwardExecutor(std::size_t max_workers, GatewayForwardIo io,
                           GatewayForwardTiming timing = {}, GatewayForwardPolicy policy = {});
    ~GatewayForwardExecutor();
    GatewayForwardExecutor(const GatewayForwardExecutor&) = delete;
    GatewayForwardExecutor& operator=(const GatewayForwardExecutor&) = delete;

    /// Queues one batch. False when the executor is stopped, the batch is empty (an empty
    /// `agent_ids` is a gateway-wide broadcast, never sent), or no worker could be started: the
    /// caller then resolves the batch's agents itself. Does not throw on a refused batch; it may
    /// throw `bad_alloc` while queueing, in which case nothing was queued.
    [[nodiscard]] bool submit(GatewayForwardBatch batch);

    /// See invariant 4. Idempotent; safe to call from the destructor.
    void stop() noexcept;

    /// True once nothing is queued or in flight (tests).
    bool wait_idle(std::chrono::milliseconds timeout);

    [[nodiscard]] std::size_t queued() const;
    [[nodiscard]] std::size_t in_flight() const;
    [[nodiscard]] std::size_t workers() const;
    /// True once `stop()` has begun.
    [[nodiscard]] bool stopped() const;

    /// Sends one batch on the calling thread and resolves every agent (the worker body; public
    /// for the tests). `cancel_slot` registration lets `stop()` cancel it.
    void run_batch(const GatewayForwardBatch& batch);

    /// Resolves every agent of `batch` with a synthetic terminal FAILURE for `end`, counting it.
    /// Never throws; a failed apply is logged and not retried.
    void resolve_all(const GatewayForwardBatch& batch, GatewayBatchEnd end, int grpc_code = 0);

private:
    void worker_loop();
    void publish_depth_locked();
    bool sleep_unless_stopping(std::chrono::milliseconds d);
    void apply_guarded(const std::string& agent_id, const ::yuzu::agent::v1::CommandResponse& r,
                       const std::string& command_id);
    void count_guarded(const std::string& label, std::string_view status, double n);
    void resolve_outcome(const GatewayForwardBatch& batch, const GatewayBatchTally::Outcome& out);
    void capped_guarded(const std::string& agent_id, const ::yuzu::agent::v1::CommandResponse& r,
                        FrameCapVerdict v, PairFrameBudget& budget);

    const std::size_t max_workers_;
    GatewayForwardIo io_;
    GatewayForwardTiming timing_;
    GatewayForwardPolicy policy_;

    mutable std::mutex mu_;
    std::condition_variable cv_; // queue / stop / idle
    std::deque<GatewayForwardBatch> queue_;
    std::vector<std::thread> threads_;
    std::size_t idle_workers_ = 0;
    std::size_t in_flight_ = 0;
    bool stopping_ = false;
    std::unordered_set<grpc::ClientContext*> live_contexts_;
};

} // namespace yuzu::server
