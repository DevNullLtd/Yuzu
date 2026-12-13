#include "gateway_forward_executor.hpp"

#include <spdlog/spdlog.h>

#include <yuzu/log_token.hpp>

#include <algorithm>
#include <exception>
#include <utility>

namespace yuzu::server {

namespace pb = ::yuzu::agent::v1;
namespace mgmt = ::yuzu::server::v1;

GatewayForwardExecutor::GatewayForwardExecutor(std::size_t max_workers, GatewayForwardIo io,
                                               GatewayForwardTiming timing,
                                               GatewayForwardPolicy policy)
    : max_workers_(std::max<std::size_t>(1, max_workers)), io_(std::move(io)), timing_(timing),
      policy_(policy),
      reserved_protective_(gateway_forward_reserved_protective(max_workers_,
                                                               policy.reserved_protective)) {}

bool GatewayForwardExecutor::ordinary_may_start_locked() const noexcept {
    return ordinary_in_flight_ < max_workers_ - reserved_protective_;
}

bool GatewayForwardExecutor::work_ready_locked() const noexcept {
    return !protective_.empty() || (!queue_.empty() && ordinary_may_start_locked());
}

GatewayForwardExecutor::~GatewayForwardExecutor() {
    stop();
}

bool GatewayForwardExecutor::submit(GatewayForwardBatch batch) {
    if (batch.agent_ids.empty() || batch.route.stub == nullptr)
        return false; // an empty agent_ids is a broadcast to the whole gateway: never sent
    const bool protective = is_protective_forward(batch.cmd);
    std::unique_lock lock(mu_);
    if (stopping_)
        return false;
    // Start a worker when none is idle and the bound allows one. Workers are started lazily so a
    // server that never forwards holds none. Both queues count: an idle worker held back by the
    // ordinary bound still takes a protective batch.
    if (idle_workers_ <= queue_.size() + protective_.size() && threads_.size() < max_workers_) {
        try {
            threads_.emplace_back([this] { worker_loop(); });
        } catch (const std::exception& e) {
            if (threads_.empty()) {
                spdlog::error("Gateway forwarding: no worker thread could be started ({}); the "
                              "batch is resolved as not delivered",
                              e.what());
                return false;
            }
            // Fewer workers than the bound; the queue is still served.
            spdlog::warn("Gateway forwarding: could not start another worker thread ({}); {} "
                         "running",
                         e.what(), threads_.size());
        }
    }
    (protective ? protective_ : queue_).push_back(std::move(batch));
    publish_depth_locked();
    lock.unlock();
    // notify_all: cv_ is shared with wait_idle and the pre-send backoff sleep, so a single
    // notification could wake one of those instead of an idle worker.
    cv_.notify_all();
    return true;
}

void GatewayForwardExecutor::worker_loop() {
    std::unique_lock lock(mu_);
    for (;;) {
        ++idle_workers_;
        cv_.wait(lock, [this] { return stopping_ || work_ready_locked(); });
        --idle_workers_;
        if (stopping_)
            return; // stop() resolves what is still queued
        // Invariant 6: a protective batch first, on any worker; an ordinary one only under the
        // ordinary bound (work_ready_locked held, so one of the two is available).
        const bool protective = !protective_.empty();
        auto& from = protective ? protective_ : queue_;
        GatewayForwardBatch batch = std::move(from.front());
        from.pop_front();
        ++in_flight_;
        if (!protective)
            ++ordinary_in_flight_;
        publish_depth_locked();
        lock.unlock();
        try {
            run_batch(batch);
        } catch (...) {
            // run_batch resolves every agent on its own exits; an escape here is an allocation
            // failure in its bookkeeping. Logged, not re-resolved (some agents may already be).
            try {
                spdlog::error("Gateway forwarding: batch for command {} ({} agents) ended with "
                              "an exception; agents without an answer may stay running until "
                              "an operator cancels the execution",
                              ::yuzu::log_id_token(batch.cmd.command_id()), batch.agent_ids.size());
            } catch (...) { // NOLINT(bugprone-empty-catch): last resort
            }
        }
        lock.lock();
        --in_flight_;
        if (!protective)
            --ordinary_in_flight_;
        publish_depth_locked();
        cv_.notify_all(); // wait_idle
    }
}

void GatewayForwardExecutor::publish_depth_locked() {
    if (!io_.depth)
        return;
    try {
        io_.depth(queue_.size() + protective_.size(), in_flight_);
    } catch (...) { // NOLINT(bugprone-empty-catch): a lost gauge update only
    }
}

bool GatewayForwardExecutor::sleep_unless_stopping(std::chrono::milliseconds d) {
    std::unique_lock lock(mu_);
    return !cv_.wait_for(lock, d, [this] { return stopping_; });
}

void GatewayForwardExecutor::count_guarded(const std::string& label, std::string_view status,
                                           double n) {
    if (!io_.count || n <= 0)
        return;
    try {
        io_.count(label, status, n);
    } catch (...) { // NOLINT(bugprone-empty-catch): a lost increment only
    }
}

void GatewayForwardExecutor::apply_guarded(const std::string& agent_id,
                                           const pb::CommandResponse& r,
                                           const std::string& command_id) {
    try {
        io_.apply(agent_id, r);
    } catch (const std::exception& e) {
        try {
            spdlog::error("Gateway forwarding: applying the outcome for agent {} command {} "
                          "threw ({}); not retried (process_gateway_response is not "
                          "idempotent), so the execution can stay running until an operator "
                          "cancels it",
                          ::yuzu::log_id_token(agent_id), ::yuzu::log_id_token(command_id),
                          e.what());
        } catch (...) { // NOLINT(bugprone-empty-catch): last resort
        }
    } catch (...) {
        try {
            spdlog::error("Gateway forwarding: applying the outcome for agent {} command {} "
                          "threw; not retried",
                          ::yuzu::log_id_token(agent_id), ::yuzu::log_id_token(command_id));
        } catch (...) { // NOLINT(bugprone-empty-catch): last resort
        }
    }
}

void GatewayForwardExecutor::capped_guarded(const std::string& agent_id,
                                            const pb::CommandResponse& r, FrameCapVerdict v,
                                            PairFrameBudget& budget) {
    if (!io_.capped)
        return;
    try {
        io_.capped(agent_id, r, v, budget);
    } catch (...) {
        try {
            spdlog::error("Gateway forwarding: recording a frame dropped by the frame budget for "
                          "agent {} command {} threw",
                          ::yuzu::log_id_token(agent_id), ::yuzu::log_id_token(r.command_id()));
        } catch (...) { // NOLINT(bugprone-empty-catch): last resort
        }
    }
}

void GatewayForwardExecutor::resolve_outcome(const GatewayForwardBatch& batch,
                                             const GatewayBatchTally::Outcome& out) {
    const std::string& label = batch.route.label;
    count_guarded(label, "ok", static_cast<double>(out.ok_count));
    for (const auto& r : out.resolutions) {
        if (!r.metric_status.empty())
            count_guarded(label, r.metric_status, 1);
        pb::CommandResponse synth;
        try {
            synth = build_gateway_forward_terminal_failure(batch.cmd.command_id(), r.reason_code,
                                                           r.detail);
        } catch (...) {
            try {
                spdlog::error("Gateway forwarding: could not build the terminal outcome for "
                              "agent {} command {}; the execution can stay running until an "
                              "operator cancels it",
                              ::yuzu::log_id_token(r.agent_id),
                              ::yuzu::log_id_token(batch.cmd.command_id()));
            } catch (...) { // NOLINT(bugprone-empty-catch): last resort
            }
            continue;
        }
        apply_guarded(r.agent_id, synth, batch.cmd.command_id());
    }
}

void GatewayForwardExecutor::resolve_all(const GatewayForwardBatch& batch, GatewayBatchEnd end,
                                         int grpc_code) {
    try {
        const GatewayBatchTally tally(batch.cmd.command_id(), batch.agent_ids, policy_.frame_cap);
        resolve_outcome(batch, tally.finish(end, grpc_code));
    } catch (...) {
        try {
            spdlog::error("Gateway forwarding: could not resolve the {} agent(s) of command {} "
                          "(allocation failure); their executions can stay running until an "
                          "operator cancels them",
                          batch.agent_ids.size(), ::yuzu::log_id_token(batch.cmd.command_id()));
        } catch (...) { // NOLINT(bugprone-empty-catch): last resort
        }
    }
}

void GatewayForwardExecutor::run_batch(const GatewayForwardBatch& batch) {
    const std::string& cmd_id = batch.cmd.command_id();
    const std::string& label = batch.route.label;
    if (batch.agent_ids.empty())
        return; // never sent (broadcast), nothing to resolve

    // Pre-send: wait for a READY connection. Nothing has been sent, so this is the one place a
    // retry is safe (invariant 1).
    if (batch.route.channel != nullptr) {
        bool ready = false;
        for (int attempt = 0; attempt < std::max(1, timing_.connect_attempts); ++attempt) {
            {
                std::lock_guard lock(mu_);
                if (stopping_)
                    break;
            }
            if (attempt > 0 && !sleep_unless_stopping(timing_.backoff_base * (1 << attempt)))
                break;
            if (batch.route.channel->WaitForConnected(std::chrono::system_clock::now() +
                                                      timing_.connect_wait)) {
                ready = true;
                break;
            }
            spdlog::warn("Gateway SendCommand for {} ({} agents, cluster '{}'): gateway not "
                         "reachable (attempt {})",
                         ::yuzu::log_id_token(cmd_id), batch.agent_ids.size(), label, attempt + 1);
        }
        if (!ready) {
            bool stopping = false;
            {
                std::lock_guard lock(mu_);
                stopping = stopping_;
            }
            if (!stopping)
                spdlog::error("Gateway SendCommand for {} ({} agents, cluster '{}') failed: the "
                              "gateway was not reachable after {} attempts; nothing was sent",
                              ::yuzu::log_id_token(cmd_id), batch.agent_ids.size(), label,
                              timing_.connect_attempts);
            resolve_all(batch,
                        stopping ? GatewayBatchEnd::kShutdownNotSent : GatewayBatchEnd::kNeverSent);
            return;
        }
    }

    mgmt::SendCommandRequest req;
    for (const auto& id : batch.agent_ids)
        req.add_agent_ids(id);
    *req.mutable_command() = batch.cmd;
    req.set_timeout_seconds(timing_.timeout_seconds);

    GatewayBatchTally tally(cmd_id, batch.agent_ids, policy_.frame_cap);
    grpc::ClientContext ctx;
    ctx.set_deadline(std::chrono::system_clock::now() +
                     std::chrono::seconds(timing_.timeout_seconds) + timing_.deadline_slack);
    // Registered under the same lock stop() takes, so either stop() sees this context and cancels
    // it, or this batch sees `stopping_` and is not sent at all.
    bool registered = false;
    {
        std::lock_guard lock(mu_);
        if (!stopping_) {
            live_contexts_.insert(&ctx);
            registered = true;
        }
    }
    if (!registered) {
        resolve_all(batch, GatewayBatchEnd::kShutdownNotSent);
        return;
    }
    struct Unregister {
        GatewayForwardExecutor* self;
        grpc::ClientContext* ctx;
        ~Unregister() {
            std::lock_guard lock(self->mu_);
            self->live_contexts_.erase(ctx);
        }
    } const unregister{this, &ctx};

    spdlog::debug("Forwarding command {} to gateway (cluster '{}') for {} agent(s)",
                  ::yuzu::log_id_token(cmd_id), label, batch.agent_ids.size());
    auto reader = batch.route.stub->SendCommand(&ctx, req);
    mgmt::SendCommandResponse resp;
    std::size_t frames = 0;
    while (reader->Read(&resp)) {
        ++frames;
        const auto verdict = tally.on_frame(resp);
        switch (verdict.action) {
        case GatewayBatchTally::Action::kRefuseNotInBatch:
            spdlog::error("Gateway SendCommand for {} received a response for agent '{}', which "
                          "this request did not target — REFUSING to apply it (possible "
                          "cross-cluster response forgery)",
                          ::yuzu::log_id_token(cmd_id), ::yuzu::log_id_token(resp.agent_id()));
            count_guarded(label, "agent_mismatch", 1);
            continue;
        case GatewayBatchTally::Action::kRefuseCommandMismatch:
            spdlog::error("Gateway SendCommand for {} received a response for agent '{}' naming "
                          "command '{}' — REFUSING to apply it",
                          ::yuzu::log_id_token(cmd_id), ::yuzu::log_id_token(resp.agent_id()),
                          ::yuzu::log_id_token(resp.response().command_id()));
            count_guarded(label, "command_mismatch", 1);
            continue;
        case GatewayBatchTally::Action::kRefuseAfterTerminal:
            spdlog::warn("Gateway SendCommand for {}: agent '{}' sent a frame after its terminal "
                         "answer — refused",
                         ::yuzu::log_id_token(cmd_id), ::yuzu::log_id_token(resp.agent_id()));
            count_guarded(label, "duplicate", 1);
            continue;
        case GatewayBatchTally::Action::kDropCapped:
            // Over the agent's frame budget: never applied (invariant 5). Its command id is the
            // batch's (checked by the tally), so the bookkeeping keys on the server's command.
            capped_guarded(resp.agent_id(), resp.response(), verdict.cap, *verdict.budget);
            continue;
        case GatewayBatchTally::Action::kApply:
        case GatewayBatchTally::Action::kApplyRepaired:
            break;
        }
        if (verdict.not_connected)
            count_guarded(label, "not_connected", 1);
        if (verdict.action == GatewayBatchTally::Action::kApplyRepaired) {
            // A gateway built before 4.3 sends not_connected with an empty command id; the server
            // knows the command it sent.
            pb::CommandResponse repaired = resp.response();
            repaired.set_command_id(cmd_id);
            apply_guarded(resp.agent_id(), repaired, cmd_id);
        } else {
            apply_guarded(resp.agent_id(), resp.response(), cmd_id);
        }
    }
    const grpc::Status status = reader->Finish();

    GatewayBatchEnd end = GatewayBatchEnd::kOk;
    if (status.ok()) {
        spdlog::debug("Gateway SendCommand for {} completed: {} response(s) for {} agent(s)",
                      ::yuzu::log_id_token(cmd_id), frames, batch.agent_ids.size());
    } else if (status.error_code() == grpc::StatusCode::UNAUTHENTICATED) {
        // #1422: the gateway's mgmt-plane peer pin refused this server. Name the cause and the
        // fix: the message may be empty (a gateway built before the yuzu_grpc listener).
        spdlog::error("Gateway SendCommand for {} REJECTED by the gateway's mgmt-plane peer pin "
                      "(UNAUTHENTICATED): the cert this server presents does not satisfy the "
                      "gateway's mgmt_peer_pins posture (rotated leaf? BYO cert without "
                      "repointing the pin, or without the serverAuth EKU?). The gateway log's "
                      "reason atom names the exact cause. Command forwarding to gateway-connected "
                      "agents is DOWN until the pin and the server leaf agree.",
                      ::yuzu::log_id_token(cmd_id));
        end = GatewayBatchEnd::kUnauthenticated;
    } else if (status.error_code() == grpc::StatusCode::UNAVAILABLE) {
        spdlog::warn("Gateway SendCommand for {} ({} agents) failed after it was sent: {}; NOT "
                     "re-sent (an agent may already hold the command)",
                     ::yuzu::log_id_token(cmd_id), batch.agent_ids.size(),
                     ::yuzu::log_key_token(status.error_message()));
        end = GatewayBatchEnd::kUnavailableSent;
    } else {
        spdlog::warn("Gateway SendCommand RPC for {} failed: {} ({})", ::yuzu::log_id_token(cmd_id),
                     ::yuzu::log_key_token(status.error_message()),
                     static_cast<int>(status.error_code()));
        end = GatewayBatchEnd::kOtherSent;
    }
    resolve_outcome(batch, tally.finish(end, static_cast<int>(status.error_code())));
}

void GatewayForwardExecutor::stop() noexcept {
    std::deque<GatewayForwardBatch> leftover_protective; // swapped out, never copied: no allocation
    std::deque<GatewayForwardBatch> leftover;
    std::vector<std::thread> threads;
    {
        std::lock_guard lock(mu_);
        if (stopping_ && threads_.empty() && queue_.empty() && protective_.empty())
            return;
        stopping_ = true;
        for (auto* ctx : live_contexts_)
            ctx->TryCancel();
        leftover_protective.swap(protective_);
        leftover.swap(queue_);
        threads.swap(threads_);
        publish_depth_locked();
    }
    cv_.notify_all();
    for (auto& t : threads) {
        if (t.joinable())
            t.join();
    }
    for (const auto& batch : leftover_protective)
        resolve_all(batch, GatewayBatchEnd::kShutdownNotSent);
    for (const auto& batch : leftover)
        resolve_all(batch, GatewayBatchEnd::kShutdownNotSent);
}

bool GatewayForwardExecutor::wait_idle(std::chrono::milliseconds timeout) {
    std::unique_lock lock(mu_);
    return cv_.wait_for(lock, timeout, [this] {
        return queue_.empty() && protective_.empty() && in_flight_ == 0;
    });
}

std::size_t GatewayForwardExecutor::queued() const {
    std::lock_guard lock(mu_);
    return queue_.size() + protective_.size();
}

std::size_t GatewayForwardExecutor::in_flight() const {
    std::lock_guard lock(mu_);
    return in_flight_;
}

bool GatewayForwardExecutor::stopped() const {
    std::lock_guard lock(mu_);
    return stopping_;
}

std::size_t GatewayForwardExecutor::workers() const {
    std::lock_guard lock(mu_);
    return threads_.size();
}

} // namespace yuzu::server
