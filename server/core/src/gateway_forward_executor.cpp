#include "gateway_forward_executor.hpp"

#include <spdlog/spdlog.h>

#include <yuzu/log_token.hpp>

#include <algorithm>
#include <cstdint>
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
                                                               policy.reserved_protective)),
      guard_reserve_(reserved_protective_ / 2),
      guard_spill_cap_(std::max<std::size_t>(1, (max_workers_ - reserved_protective_) / 2)) {}

GatewayForwardLane gateway_forward_lane(const ::yuzu::agent::v1::CommandRequest& cmd) {
    if (::yuzu::protective::is_firewall_control_plugin(cmd.plugin(), cmd.action()))
        return GatewayForwardLane::kContainment;
    if (is_protective_forward(cmd))
        return GatewayForwardLane::kGuard;
    return GatewayForwardLane::kOrdinary;
}

bool GatewayForwardExecutor::ordinary_may_start_locked() const noexcept {
    return ordinary_in_flight_ < max_workers_ - reserved_protective_;
}

bool GatewayForwardExecutor::guard_may_start_locked() const noexcept {
    return guard_in_flight_ < guard_reserve_ ||
           (ordinary_may_start_locked() && guard_spill_ < guard_spill_cap_);
}

GatewayForwardExecutor::ConnKey GatewayForwardExecutor::conn_key(const GatewayForwardBatch& b) {
    return {b.route.label, is_protective_forward(b.cmd) && b.route.protective_stub != nullptr};
}

grpc::Channel* GatewayForwardExecutor::conn_channel(const GatewayForwardBatch& b) {
    const bool own = is_protective_forward(b.cmd) && b.route.protective_stub != nullptr;
    return own ? b.route.protective_channel : b.route.channel;
}

bool GatewayForwardExecutor::conn_admits_locked(const GatewayForwardBatch& b,
                                                Ticket& ticket) const {
    grpc::Channel* const ch = conn_channel(b);
    if (ch == nullptr) {
        ticket = Ticket::kSend;
        return true;
    }
    // GetState(false) neither connects nor blocks. A READY connection is sent on whatever its
    // circuit says (Gate 5 M1): the hold is about a connection that failed, and this one has
    // recovered since (the circuit is closed by the send's own connection check).
    if (ch->GetState(false) == GRPC_CHANNEL_READY) {
        ticket = Ticket::kSend;
        return true;
    }
    const auto it = conn_gates_.find(conn_key(b));
    if (it != conn_gates_.end()) {
        if (std::chrono::steady_clock::now() < it->second.open_until) {
            ticket = Ticket::kFailFast;
            return true;
        }
        if (it->second.probing)
            return false; // invariant 8: one worker waits for this connection, the batch stays
    }
    ticket = Ticket::kProbe;
    return true;
}

bool GatewayForwardExecutor::runnable_locked(const std::deque<GatewayForwardBatch>& q,
                                             bool& dirty) const {
    if (q.empty() || !dirty)
        return false;
    // Invariant 7b: runnable only if some queued batch names an agent with nothing protective in
    // flight, and (invariant 8) its connection is not being probed by another worker. Re-checked
    // only after a push, a release or a probe result (`dirty`), so idle workers woken for other
    // reasons do not rescan a queue that cannot have changed. The scan stops at the first
    // runnable batch: with distinct agents (a fleet rule push) that is usually the front.
    for (const auto& b : q) {
        Ticket t{};
        if (!conn_admits_locked(b, t))
            continue;
        for (const auto& id : b.agent_ids) {
            if (!protective_agents_.contains(id))
                return true;
        }
    }
    dirty = false;
    return false;
}

bool GatewayForwardExecutor::work_ready_locked() {
    if (runnable_locked(containment_, containment_dirty_))
        return true;
    if (guard_may_start_locked() && runnable_locked(guard_, guard_dirty_))
        return true;
    if (queue_.empty() || !ordinary_may_start_locked() || !ordinary_dirty_)
        return false;
    for (const auto& b : queue_) {
        Ticket t{};
        if (conn_admits_locked(b, t))
            return true;
    }
    ordinary_dirty_ = false; // every queued ordinary batch waits for a probe (invariant 8)
    return false;
}

bool GatewayForwardExecutor::take_ordinary_locked(GatewayForwardBatch& out, Ticket& ticket) {
    for (auto it = queue_.begin(); it != queue_.end(); ++it) {
        if (!conn_admits_locked(*it, ticket))
            continue;
        if (ticket == Ticket::kProbe)
            conn_gates_[conn_key(*it)].probing = true; // may throw: nothing moved yet
        out = std::move(*it);
        queue_.erase(it);
        return true;
    }
    ordinary_dirty_ = false;
    return false;
}

void GatewayForwardExecutor::conn_result(const ConnKey& key, Ticket ticket, bool ready,
                                         bool stopping) {
    {
        std::lock_guard lock(mu_);
        auto it = conn_gates_.find(key);
        if (ready) {
            if (it != conn_gates_.end()) {
                it->second.probing = false;
                it->second.open_until = {};
            }
        } else {
            try {
                if (it == conn_gates_.end())
                    it = conn_gates_.try_emplace(key).first;
                it->second.probing = false;
                if (!stopping)
                    it->second.open_until =
                        std::chrono::steady_clock::now() + timing_.unreachable_hold;
            } catch (...) {
                // An allocation failure: no circuit for this connection (the next batch probes
                // again), and a probe flag that exists was cleared above or does not exist.
                if (it != conn_gates_.end())
                    it->second.probing = false;
            }
        }
        if (ticket == Ticket::kProbe || !ready) {
            // The batches that waited for this probe, or may now fail fast, are runnable.
            containment_dirty_ = true;
            guard_dirty_ = true;
            ordinary_dirty_ = true;
        }
    }
    cv_.notify_all();
}

void GatewayForwardExecutor::close_circuit(const ConnKey& key) {
    std::lock_guard lock(mu_);
    if (auto it = conn_gates_.find(key);
        it != conn_gates_.end() && it->second.open_until != std::chrono::steady_clock::time_point{})
        it->second.open_until = {};
}

void GatewayForwardExecutor::reap_retired() {
    std::vector<std::thread> done;
    {
        std::lock_guard lock(mu_);
        done.swap(retired_);
    }
    // Each has moved itself here and returns without taking mu_ again, so the join is short.
    for (auto& t : done) {
        if (t.joinable())
            t.join();
    }
}

bool GatewayForwardExecutor::take_protective_locked(std::deque<GatewayForwardBatch>& q,
                                                    bool& dirty, GatewayForwardBatch& out,
                                                    Ticket& ticket) {
    if (q.empty() || !dirty)
        return false;
    for (auto it = q.begin(); it != q.end(); ++it) {
        if (!conn_admits_locked(*it, ticket))
            continue; // invariant 8: another worker probes this batch's connection
        std::vector<std::string> free_ids;
        std::vector<std::string> busy_ids;
        for (const auto& id : it->agent_ids)
            (protective_agents_.contains(id) ? busy_ids : free_ids).push_back(id);
        if (free_ids.empty())
            continue;
        // Everything that can throw (the copies, the inserts) happens before the queue changes;
        // a failed insert is rolled back, so a throw leaves the queue and the busy set as they were.
        const bool split = !busy_ids.empty();
        GatewayForwardBatch part;
        if (split) {
            part.route = it->route;
            part.cmd = it->cmd;
            part.agent_ids = std::move(free_ids);
        }
        const auto& marking = split ? part.agent_ids : it->agent_ids;
        if (ticket == Ticket::kProbe)
            conn_gates_[conn_key(*it)].probing = true; // may throw: nothing marked yet
        std::size_t inserted = 0;
        try {
            for (; inserted < marking.size(); ++inserted)
                protective_agents_.insert(marking[inserted]);
        } catch (...) {
            for (std::size_t i = 0; i < inserted; ++i)
                protective_agents_.erase(marking[i]);
            if (ticket == Ticket::kProbe)
                conn_gates_[conn_key(*it)].probing = false; // the entry exists: no allocation
            throw;
        }
        if (split) {
            // The free agents go now; the busy ones keep the queued batch (same command, same
            // route), each agent still in exactly one batch (invariant 2).
            out = std::move(part);
            it->agent_ids = std::move(busy_ids);
        } else {
            out = std::move(*it);
            q.erase(it);
        }
        return true;
    }
    dirty = false;
    return false;
}

std::size_t GatewayForwardExecutor::protective_agents_in_flight() const {
    std::lock_guard lock(mu_);
    return protective_agents_.size();
}

GatewayForwardExecutor::~GatewayForwardExecutor() {
    stop();
}

bool GatewayForwardExecutor::submit(GatewayForwardBatch batch) {
    if (batch.agent_ids.empty() || batch.route.stub == nullptr)
        return false; // an empty agent_ids is a broadcast to the whole gateway: never sent
    reap_retired();
    const GatewayForwardLane lane = gateway_forward_lane(batch.cmd);
    const bool containment = lane == GatewayForwardLane::kContainment;
    std::unique_lock lock(mu_);
    if (stopping_)
        return false;
    // Start a worker when none is idle and the bound allows one. Workers are started lazily so a
    // server that never forwards holds none. Every queue counts: an idle worker held back by the
    // ordinary bound still takes a containment batch. Only a CONTAINMENT batch may start one past
    // `max_workers`, up to the overflow (invariant 7c), so it never waits for a worker held by an
    // unanswered earlier batch; a Guardian rule push never takes an overflow thread.
    const std::size_t thread_bound =
        containment ? max_workers_ + policy_.protective_overflow : max_workers_;
    const std::size_t waiting_work =
        containment ? containment_.size() : queue_.size() + guard_.size() + containment_.size();
    if (idle_workers_ <= waiting_work && threads_.size() < thread_bound) {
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
    switch (lane) {
    case GatewayForwardLane::kContainment:
        containment_.push_back(std::move(batch));
        containment_dirty_ = true;
        break;
    case GatewayForwardLane::kGuard:
        guard_.push_back(std::move(batch));
        guard_dirty_ = true;
        break;
    case GatewayForwardLane::kOrdinary:
        queue_.push_back(std::move(batch));
        ordinary_dirty_ = true;
        break;
    }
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
        const bool woke = cv_.wait_for(lock, timing_.overflow_idle_retire,
                                       [this] { return stopping_ || work_ready_locked(); });
        --idle_workers_;
        if (stopping_)
            return; // stop() resolves what is still queued
        if (!woke) {
            // UP-11: idle for the whole retire period. An overflow thread (the pool is above
            // max_workers) moves itself to `retired_`, joined by the next submit() or stop().
            if (threads_.size() <= max_workers_)
                continue;
            const auto self = std::this_thread::get_id();
            const auto it = std::ranges::find_if(
                threads_, [&](const std::thread& t) { return t.get_id() == self; });
            if (it == threads_.end())
                continue;
            try {
                retired_.push_back(std::move(*it));
            } catch (...) {
                continue; // stays a member; tried again after the next idle period
            }
            threads_.erase(it);
            return;
        }
        // Invariant 6/7: a containment batch first, on any worker; then a Guardian rule push
        // within its own bound (7d); an ordinary batch only under the ordinary bound
        // (work_ready_locked held, so one of the three is available). Invariant 7b: only the
        // protective agents with nothing protective in flight.
        GatewayForwardBatch batch;
        Slot slot = Slot::kOrdinary;
        Ticket ticket = Ticket::kSend;
        bool taken = false;
        bool* scanning = nullptr; // the dirty flag of the queue being taken from
        try {
            scanning = &containment_dirty_;
            if (take_protective_locked(containment_, containment_dirty_, batch, ticket)) {
                slot = Slot::kContainment;
                taken = true;
            } else if (scanning = &guard_dirty_;
                       guard_may_start_locked() &&
                       take_protective_locked(guard_, guard_dirty_, batch, ticket)) {
                slot = guard_in_flight_ < guard_reserve_ ? Slot::kGuardReserve : Slot::kGuardSpill;
                taken = true;
            } else if (scanning = &ordinary_dirty_;
                       ordinary_may_start_locked() && take_ordinary_locked(batch, ticket)) {
                taken = true;
            }
        } catch (...) {
            // An allocation failure while splitting or marking: nothing was taken from that
            // queue. Only ITS dirty flag is cleared (it waits for the next push, release or probe
            // result, so this worker does not spin on it); the other queues stay as they were, so
            // a failure in a protective take never strands runnable ordinary work (Gate 5 L2).
            if (scanning != nullptr)
                *scanning = false;
        }
        if (!taken)
            continue; // the runnable work was taken by another worker
        ++in_flight_;
        switch (slot) {
        case Slot::kContainment:
            break;
        case Slot::kGuardReserve:
            ++guard_in_flight_;
            break;
        case Slot::kGuardSpill:
            ++guard_spill_;
            ++ordinary_in_flight_;
            break;
        case Slot::kOrdinary:
            ++ordinary_in_flight_;
            break;
        }
        publish_depth_locked();
        lock.unlock();
        try {
            run_batch(batch, ticket);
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
        switch (slot) {
        case Slot::kContainment:
            break;
        case Slot::kGuardReserve:
            --guard_in_flight_;
            break;
        case Slot::kGuardSpill:
            --guard_spill_;
            --ordinary_in_flight_;
            break;
        case Slot::kOrdinary:
            --ordinary_in_flight_;
            break;
        }
        if (slot != Slot::kOrdinary) {
            for (const auto& id : batch.agent_ids)
                protective_agents_.erase(id);
            // A batch waiting for these agents, or for a rule-push slot, may run now.
            containment_dirty_ = true;
            guard_dirty_ = true;
        }
        publish_depth_locked();
        cv_.notify_all(); // wait_idle
    }
}

void GatewayForwardExecutor::publish_depth_locked() {
    if (!io_.depth)
        return;
    try {
        io_.depth(queue_.size() + containment_.size() + guard_.size(), in_flight_);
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
                                           const std::string& command_id,
                                           bool protective_terminal) {
    try {
        io_.apply(agent_id, r, protective_terminal);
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

void GatewayForwardExecutor::collect_outcome(const GatewayForwardBatch& batch,
                                             const GatewayBatchTally::Outcome& out,
                                             std::vector<GatewaySyntheticOutcome>& sink) {
    const std::string& label = batch.route.label;
    count_guarded(label, "ok", static_cast<double>(out.ok_count));
    for (const auto& r : out.resolutions) {
        if (!r.metric_status.empty())
            count_guarded(label, r.metric_status, 1);
        try {
            sink.push_back({r.agent_id, build_gateway_forward_terminal_failure(
                                            batch.cmd.command_id(), r.reason_code, r.detail)});
        } catch (...) {
            try {
                spdlog::error("Gateway forwarding: could not build the terminal outcome for "
                              "agent {} command {}; the execution can stay running until an "
                              "operator cancels it",
                              ::yuzu::log_id_token(r.agent_id),
                              ::yuzu::log_id_token(batch.cmd.command_id()));
            } catch (...) { // NOLINT(bugprone-empty-catch): last resort
            }
        }
    }
}

void GatewayForwardExecutor::apply_synthetic_guarded(
    const std::vector<GatewaySyntheticOutcome>& outcomes, bool protective,
    const std::string& command_id) {
    if (outcomes.empty())
        return;
    if (!io_.apply_synthetic) {
        for (const auto& o : outcomes)
            apply_guarded(o.agent_id, o.response, o.response.command_id(), protective);
        return;
    }
    try {
        io_.apply_synthetic(outcomes, protective, stop_requested_);
    } catch (...) {
        try {
            spdlog::error("Gateway forwarding: applying {} synthetic terminal outcome(s) of "
                          "command {} threw; not retried (not idempotent), so some executions "
                          "can stay running until an operator cancels them",
                          outcomes.size(), ::yuzu::log_id_token(command_id));
        } catch (...) { // NOLINT(bugprone-empty-catch): last resort
        }
    }
}

void GatewayForwardExecutor::resolve_outcome(const GatewayForwardBatch& batch,
                                             const GatewayBatchTally::Outcome& out) {
    std::vector<GatewaySyntheticOutcome> outcomes;
    try {
        outcomes.reserve(out.resolutions.size());
    } catch (...) { // NOLINT(bugprone-empty-catch): push_back below reports what it cannot hold
    }
    collect_outcome(batch, out, outcomes);
    apply_synthetic_guarded(outcomes, is_protective_forward(batch.cmd), batch.cmd.command_id());
}

void GatewayForwardExecutor::resolve_all(const GatewayForwardBatch& batch, GatewayBatchEnd end,
                                         int grpc_code) {
    try {
        const GatewayBatchTally tally(batch.cmd.command_id(), batch.agent_ids, policy_.frame_cap);
        resolve_outcome(batch,
                        tally.finish(end, grpc_code, std::max(1, timing_.connect_attempts)));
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

void GatewayForwardExecutor::run_batch(const GatewayForwardBatch& batch, Ticket ticket) {
    const std::string& cmd_id = batch.cmd.command_id();
    const std::string& label = batch.route.label;
    if (batch.agent_ids.empty())
        return; // never sent (broadcast), nothing to resolve
    // Invariant 7a: a protective batch has the short time limit; its terminal frames take the
    // ingest gate's protective route (decided here from the server's own command, never from a
    // frame).
    const bool protective = is_protective_forward(batch.cmd);
    const int timeout_seconds =
        protective ? timing_.protective_timeout_seconds : timing_.timeout_seconds;
    const std::chrono::milliseconds deadline_slack =
        protective ? std::chrono::milliseconds{timing_.protective_deadline_slack} +
                         timing_.protective_read_per_agent *
                             static_cast<std::int64_t>(batch.agent_ids.size() - 1)
                   : std::chrono::milliseconds{timing_.deadline_slack};
    // Gate 3 F3: a protective batch goes on the cluster's protective channel, its own HTTP/2
    // connection, so slow, large ordinary streams cannot stall it at the gateway's send limit.
    const bool own_connection = protective && batch.route.protective_stub != nullptr;
    auto* const stub = own_connection ? batch.route.protective_stub : batch.route.stub;
    grpc::Channel* const channel =
        own_connection ? batch.route.protective_channel : batch.route.channel;

    if (ticket == Ticket::kFailFast) {
        // Invariant 8: this connection's last probe failed under `unreachable_hold` ago.
        spdlog::debug("Gateway SendCommand for {} ({} agents, cluster '{}'): gateway unreachable "
                      "at the last attempt; not sent",
                      ::yuzu::log_id_token(cmd_id), batch.agent_ids.size(), label);
        resolve_all(batch, GatewayBatchEnd::kUnreachableHeld);
        return;
    }
    // A probe's flag is cleared on every exit (conn_result runs below; this covers a throw).
    struct ProbeGuard {
        GatewayForwardExecutor* self;
        ConnKey key;
        bool armed;
        ~ProbeGuard() {
            if (!armed)
                return;
            std::lock_guard lock(self->mu_);
            if (auto it = self->conn_gates_.find(key); it != self->conn_gates_.end())
                it->second.probing = false;
            self->containment_dirty_ = self->guard_dirty_ = self->ordinary_dirty_ = true;
            self->cv_.notify_all();
        }
    } probe_guard{this, ticket == Ticket::kProbe ? conn_key(batch) : ConnKey{},
                  ticket == Ticket::kProbe};
    // Pre-send: wait for a READY connection. Nothing has been sent, so this is the one place a
    // retry is safe (invariant 1).
    if (channel != nullptr) {
        bool ready = false;
        for (int attempt = 0; attempt < std::max(1, timing_.connect_attempts); ++attempt) {
            {
                std::lock_guard lock(mu_);
                if (stopping_)
                    break;
            }
            if (attempt > 0 && !sleep_unless_stopping(timing_.backoff_base * (1 << attempt)))
                break;
            if (channel->WaitForConnected(std::chrono::system_clock::now() +
                                                      timing_.connect_wait)) {
                ready = true;
                break;
            }
            spdlog::warn("Gateway SendCommand for {} ({} agents, cluster '{}'): gateway not "
                         "reachable (attempt {})",
                         ::yuzu::log_id_token(cmd_id), batch.agent_ids.size(), label, attempt + 1);
        }
        bool stopping = false;
        {
            std::lock_guard lock(mu_);
            stopping = stopping_;
        }
        if (ticket == Ticket::kProbe || !ready) {
            probe_guard.armed = false;
            conn_result(conn_key(batch), ticket, ready, stopping);
        } else {
            close_circuit(conn_key(batch)); // M1: a READY send ends a hold left by a failed probe
        }
        if (!ready) {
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

    probe_guard.armed = false; // no channel: nothing was probed

    // Invariant 9: the last point before sending. Expiry is the command's own field; the
    // cancel read is the server's (best effort: unreadable means send).
    if (batch.cmd.has_expires_at() && batch.cmd.expires_at().millis_epoch() > 0 &&
        std::chrono::system_clock::now() >=
            std::chrono::system_clock::time_point{
                std::chrono::milliseconds{batch.cmd.expires_at().millis_epoch()}}) {
        resolve_all(batch, GatewayBatchEnd::kExpired);
        return;
    }
    // A protective batch is never held for a database read (invariant 7, Gate 5 D1): it is sent.
    if (io_.cancelled && !protective) {
        std::optional<bool> cancelled;
        try {
            cancelled = io_.cancelled(cmd_id);
        } catch (...) { // NOLINT(bugprone-empty-catch): a throw reads as unreadable, below
        }
        if (!cancelled.has_value()) {
            // Gate 6 C6-3: the batch is sent; say so and count it.
            spdlog::warn("Gateway SendCommand for {} ({} agents, cluster '{}'): whether the "
                         "execution was cancelled could not be read; sent anyway",
                         ::yuzu::log_id_token(cmd_id), batch.agent_ids.size(), label);
            if (io_.cancel_unreadable) {
                try {
                    io_.cancel_unreadable();
                } catch (...) { // NOLINT(bugprone-empty-catch): a lost increment only
                }
            }
        }
        if (cancelled.value_or(false)) {
            spdlog::info("Gateway SendCommand for {} ({} agents): the execution was cancelled "
                         "while queued; not sent",
                         ::yuzu::log_id_token(cmd_id), batch.agent_ids.size());
            resolve_all(batch, GatewayBatchEnd::kCancelled);
            return;
        }
    }

    mgmt::SendCommandRequest req;
    for (const auto& id : batch.agent_ids)
        req.add_agent_ids(id);
    *req.mutable_command() = batch.cmd;
    req.set_timeout_seconds(timeout_seconds);

    GatewayBatchTally tally(cmd_id, batch.agent_ids, policy_.frame_cap);
    grpc::ClientContext ctx;
    ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(timeout_seconds) +
                     deadline_slack);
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
    auto reader = stub->SendCommand(&ctx, req);
    mgmt::SendCommandResponse resp;
    std::size_t frames = 0;
    // Refused frames are logged once per kind per batch, then counted (governance F5): a stream
    // the gateway or an agent fills with refused frames costs one line per kind, not one each.
    // Every refusal is still counted on yuzu_server_gateway_forward_total.
    std::size_t refused_not_in_batch = 0;
    std::size_t refused_command = 0;
    std::size_t refused_after_terminal = 0;
    while (reader->Read(&resp)) {
        ++frames;
        const auto verdict = tally.on_frame(resp);
        switch (verdict.action) {
        case GatewayBatchTally::Action::kRefuseNotInBatch:
            if (refused_not_in_batch++ == 0)
                spdlog::error("Gateway SendCommand for {} received a response for agent '{}', "
                              "which this request did not target — REFUSING to apply it "
                              "(possible cross-cluster response forgery; later such frames of "
                              "this batch are counted, not logged)",
                              ::yuzu::log_id_token(cmd_id), ::yuzu::log_id_token(resp.agent_id()));
            count_guarded(label, "agent_mismatch", 1);
            continue;
        case GatewayBatchTally::Action::kRefuseCommandMismatch:
            if (refused_command++ == 0)
                spdlog::error("Gateway SendCommand for {} received a response for agent '{}' "
                              "naming command '{}' — REFUSING to apply it (later such frames of "
                              "this batch are counted, not logged)",
                              ::yuzu::log_id_token(cmd_id), ::yuzu::log_id_token(resp.agent_id()),
                              ::yuzu::log_id_token(resp.response().command_id()));
            count_guarded(label, "command_mismatch", 1);
            continue;
        case GatewayBatchTally::Action::kRefuseAfterTerminal:
            if (refused_after_terminal++ == 0)
                spdlog::warn("Gateway SendCommand for {}: agent '{}' sent a frame after its "
                             "terminal answer — refused (later such frames of this batch are "
                             "counted, not logged)",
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
        const bool protective_terminal =
            protective && resp.response().status() != pb::CommandResponse::RUNNING;
        if (verdict.action == GatewayBatchTally::Action::kApplyRepaired) {
            // A gateway built before 4.3 sends not_connected with an empty command id; the server
            // knows the command it sent.
            pb::CommandResponse repaired = resp.response();
            repaired.set_command_id(cmd_id);
            apply_guarded(resp.agent_id(), repaired, cmd_id, protective_terminal);
        } else {
            apply_guarded(resp.agent_id(), resp.response(), cmd_id, protective_terminal);
        }
    }
    if (refused_not_in_batch + refused_command + refused_after_terminal > 1)
        spdlog::warn("Gateway SendCommand for {}: refused {} frame(s) for agents outside the "
                     "batch, {} naming another command and {} after a terminal answer",
                     ::yuzu::log_id_token(cmd_id), refused_not_in_batch, refused_command,
                     refused_after_terminal);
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
    } else if (status.error_code() == grpc::StatusCode::RESOURCE_EXHAUSTED && frames == 0 &&
               req.ByteSizeLong() > kGatewayMaxRequestBytes) {
        // UP-10: the gateway reads the whole request before it dispatches anything and refuses
        // one over its request limit, so no agent got this command.
        spdlog::error("Gateway SendCommand for {} ({} agents): the gateway refused the {}-byte "
                      "request as too large; nothing was dispatched",
                      ::yuzu::log_id_token(cmd_id), batch.agent_ids.size(), req.ByteSizeLong());
        end = GatewayBatchEnd::kTooLarge;
    } else {
        spdlog::warn("Gateway SendCommand RPC for {} failed: {} ({})", ::yuzu::log_id_token(cmd_id),
                     ::yuzu::log_key_token(status.error_message()),
                     static_cast<int>(status.error_code()));
        end = GatewayBatchEnd::kOtherSent;
    }
    resolve_outcome(batch, tally.finish(end, static_cast<int>(status.error_code())));
}

void GatewayForwardExecutor::stop() noexcept {
    // Gate 3: a second, concurrent stop() caller (the destructor after ServerImpl::stop(), say)
    // waits here until the first has joined every worker and resolved every queued batch, so no
    // caller returns while a worker may still run.
    const std::lock_guard stop_lock(stop_mu_);
    std::deque<GatewayForwardBatch> leftover_protective; // swapped out, never copied: no allocation
    std::deque<GatewayForwardBatch> leftover_guard;
    std::deque<GatewayForwardBatch> leftover;
    std::vector<std::thread> threads;
    {
        std::lock_guard lock(mu_);
        if (stopping_ && threads_.empty() && queue_.empty() && containment_.empty() &&
            guard_.empty())
            return;
        stopping_ = true;
        stop_requested_ = true;
        for (auto* ctx : live_contexts_)
            ctx->TryCancel();
        leftover_protective.swap(containment_);
        leftover_guard.swap(guard_);
        leftover.swap(queue_);
        threads.swap(threads_);
        publish_depth_locked();
    }
    cv_.notify_all();
    for (auto& t : threads) {
        if (t.joinable())
            t.join();
    }
    reap_retired();
    // Governance F3: every queued batch's outcomes are applied in ONE call per lane (three:
    // containment, rule push, ordinary), so stop() waits for at most one ingest admission per
    // lane (`apply_synthetic` waits one wait budget
    // once `stop_requested_` is set), not one per batch or per agent.
    for (const auto* q : {&leftover_protective, &leftover_guard, &leftover}) {
        if (q->empty())
            continue;
        std::vector<GatewaySyntheticOutcome> outcomes;
        try {
            for (const auto& batch : *q) {
                const GatewayBatchTally tally(batch.cmd.command_id(), batch.agent_ids,
                                              policy_.frame_cap);
                collect_outcome(batch, tally.finish(GatewayBatchEnd::kShutdownNotSent), outcomes);
            }
        } catch (...) {
            try {
                spdlog::error("Gateway forwarding: could not resolve every queued batch at "
                              "shutdown (allocation failure); their executions can stay running "
                              "until an operator cancels them");
            } catch (...) { // NOLINT(bugprone-empty-catch): last resort
            }
        }
        apply_synthetic_guarded(outcomes, q != &leftover, "<shutdown>");
    }
}

bool GatewayForwardExecutor::wait_idle(std::chrono::milliseconds timeout) {
    std::unique_lock lock(mu_);
    return cv_.wait_for(lock, timeout, [this] {
        return queue_.empty() && containment_.empty() && guard_.empty() && in_flight_ == 0;
    });
}

std::size_t GatewayForwardExecutor::queued() const {
    std::lock_guard lock(mu_);
    return queue_.size() + containment_.size() + guard_.size();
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
