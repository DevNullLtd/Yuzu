#pragma once

/// @file gateway_forward_batch.hpp
/// Batched forwarding of gateway-queued commands: the two PURE halves.
///
///   - `plan_gateway_forward`: groups the drained `gw_pending_` entries by resolved gateway
///     cluster and by IDENTICAL command bytes, then chunks each group into batches of at most
///     `GatewayForwardLimits::max_agents` distinct agents and about `max_request_bytes` of
///     request. One batch is one `ManagementService.SendCommand` call carrying many
///     `agent_ids` (the field has always been repeated; the gateway's router fans out to every
///     id it is given, `yuzu_gw_router:handle_call/3`).
///   - `GatewayBatchTally`: the per-agent bookkeeping of ONE batch's response stream. It decides
///     what to do with each streamed frame (apply it, or refuse it) and, when the stream ends,
///     which agents still need a synthetic terminal FAILURE so that every agent of the batch gets
///     exactly one terminal outcome.
///
/// No I/O, no threads, no gRPC calls: the executor (`gateway_forward_executor.hpp`) does those.
///
/// What the gateway does with a multi-agent SendCommand (read in yuzu_gw_mgmt_service.erl,
/// yuzu_gw_router.erl and yuzu_gw_agent.erl at the time of writing):
///   - an EMPTY `agent_ids` is a broadcast to EVERY agent the gateway holds
///     (`yuzu_gw_registry:all_agents()`). The planner therefore never emits an empty batch, and
///     the executor refuses one defensively.
///   - an agent the gateway does not hold is answered at once with one FAILURE frame, exit code
///     -1, output `not_connected`, carrying the request's command id.
///   - every dispatched agent's frames are streamed back as they arrive, each naming its agent;
///     an agent's pending entry is cleared on its first non-RUNNING frame, and an agent that
///     disconnects is answered with `agent_disconnected`.
///   - the stream ends with status OK when every dispatched agent has sent a terminal frame OR
///     when the router's timeout (`timeout_seconds`, clamped to 1..3600) fires. A timed-out agent
///     gets NO frame: the stream simply ends OK. Its late answer goes to the finished handler
///     process and is lost, so the server must resolve it itself (`gateway_no_response`).
///   - the request size limit of the management listener is `max_message_bytes` (4 MiB in every
///     shipped config, the gRPC default), so a batch is kept well under it.
///   - in the other direction, each streamed SendCommandResponse wraps ONE agent frame, which
///     the gateway's agent listener accepts up to 4 MiB; with the agent id and field headers it
///     can exceed 4 MiB. The server's management channel therefore receives up to
///     `GatewayMgmtStubPool::kMaxReceiveMessageBytes` (5 MiB), and a gateway with the Gate 3 fix
///     replaces a frame it cannot send within 4 MiB with a per-agent FAILURE (`frame_too_large`)
///     so one agent's oversized answer never ends its batch-mates' stream.
///
/// Delivery is effectively-at-most-once per batch: the executor sends a batch on ONE RPC and
/// never re-sends it once the RPC has been started (an agent may already hold the command). The
/// only retry is of the CONNECTION before anything was sent.

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include <google/protobuf/io/coded_stream.h>
#include <google/protobuf/io/zero_copy_stream_impl_lite.h>

#include "agent.pb.h"
#include "management.grpc.pb.h"

#include "gateway_forward_guard.hpp" // kGatewayForwardSpawnFailed{Reason,Detail}
#include "gateway_mgmt_stub_pool.hpp"
#include "response_frame_budget.hpp"

namespace yuzu::server {

/// The batch bounds. 1000 agents: about 40 KB of agent ids plus the command, far under the
/// gateway's 4 MiB request limit, and a router `handle_call` of 1000 ETS lookups and casts
/// completes in milliseconds against its 5 s call timeout; 20 calls cover a 20,000-agent fleet.
/// 1 MiB of request: a quarter of the gateway limit, so protobuf framing and a large command
/// leave ample headroom. A command that alone exceeds the byte budget still goes, one agent per
/// call, exactly as before batching.
struct GatewayForwardLimits {
    std::size_t max_agents = 1000;
    std::size_t max_request_bytes = std::size_t{1} << 20;
};

/// Where a batch goes. `stub` null means unroutable (no configured address for the cluster).
struct GatewayForwardRoute {
    ::yuzu::server::v1::ManagementService::Stub* stub = nullptr;
    /// The channel under `stub`, for the pre-send connection wait. May be null (tests).
    grpc::Channel* channel = nullptr;
    /// The metric label: the matched config key or "unknown", never a wire value.
    std::string label;
    /// Gate 3 F3: the cluster's protective channel (its own HTTP/2 connection), used for a
    /// protective batch when set; null falls back to `stub`/`channel` (tests).
    ::yuzu::server::v1::ManagementService::Stub* protective_stub = nullptr;
    grpc::Channel* protective_channel = nullptr;
};

/// One SendCommand call: one command, many DISTINCT agents of one cluster.
struct GatewayForwardBatch {
    GatewayForwardRoute route;
    ::yuzu::agent::v1::CommandRequest cmd;
    std::vector<std::string> agent_ids; ///< never empty, no duplicates
};

/// A queued entry whose cluster has no configured address: its index in the planner's input.
struct GatewayForwardUnroutable {
    std::size_t index;
    std::string label;
};

struct GatewayForwardPlan {
    std::vector<GatewayForwardBatch> batches;
    std::vector<GatewayForwardUnroutable> unroutable;
};

/// Deterministic serialisation (map fields sorted), so two copies of one command compare equal
/// byte for byte. Two commands that differ in any field land in different groups; grouping can
/// only miss a batching opportunity, never merge two different commands.
[[nodiscard]] inline std::string
gateway_forward_command_bytes(const ::yuzu::agent::v1::CommandRequest& cmd) {
    std::string out;
    {
        google::protobuf::io::StringOutputStream sos(&out);
        google::protobuf::io::CodedOutputStream cos(&sos);
        cos.SetSerializationDeterministic(true);
        cmd.SerializeToCodedStream(&cos);
    }
    return out;
}

/// Upper bound on what one agent id adds to the request: the id, its field tag and a length
/// varint (at most 5 bytes for any id under 4 GiB).
[[nodiscard]] constexpr std::size_t gateway_forward_agent_cost(std::size_t id_bytes) noexcept {
    return id_bytes + 6;
}

/// Groups and chunks `pending` into `plan` (appended to). `resolve(cluster_id)` maps an entry's
/// cluster id to its route. Order: batches appear in the order their first entry was drained.
/// `pending` is only read (ids and commands are copied), so a throw part-way (an allocation
/// failure) leaves every entry intact for the caller to resolve: nothing has been sent yet.
///
/// An agent appears at most once per batch: a second queued entry for the same agent and the
/// same command goes to another batch, so it is still sent (each queued entry is one delivery,
/// as before batching) but never twice in one request, where the gateway could not tell the two
/// answers apart.
template <class Item, class Resolve>
void plan_gateway_forward(const std::vector<Item>& pending, Resolve&& resolve,
                          const GatewayForwardLimits& limits, GatewayForwardPlan& plan) {
    const std::size_t max_agents = limits.max_agents == 0 ? 1 : limits.max_agents;

    struct Chunk {
        std::size_t batch_index;
        std::size_t bytes;
        std::unordered_set<std::string> members;
    };
    struct Group {
        std::size_t base_bytes;
        std::vector<Chunk> chunks; // open and full ones; only the members matter for duplicates
        // Gate 3 F8: chunks before this index can take no further agent (full by agent count, or
        // by bytes for even an empty id), so they are never scanned again. Without it every entry scanned every earlier chunk of its group:
        // O(N^2 / max_agents) for an N-agent fleet command.
        std::size_t first_open = 0;
    };
    // Key: the route's stub pointer plus the command bytes.
    std::unordered_map<std::string, Group> groups;

    for (std::size_t index = 0; index < pending.size(); ++index) {
        const Item& item = pending[index];
        GatewayForwardRoute route = resolve(item.cluster_id);
        if (route.stub == nullptr) {
            plan.unroutable.push_back({index, std::move(route.label)});
            continue;
        }
        std::string bytes = gateway_forward_command_bytes(item.cmd);
        std::string key;
        key.reserve(sizeof(void*) + bytes.size());
        const auto stub_bits = reinterpret_cast<std::uintptr_t>(route.stub);
        key.append(reinterpret_cast<const char*>(&stub_bits), sizeof(stub_bits));
        key.append(bytes);

        auto [git, inserted] = groups.try_emplace(std::move(key));
        Group& group = git->second;
        if (inserted)
            // The command, its field tag and length, plus timeout_seconds.
            group.base_bytes = bytes.size() + 6 + 6;

        const std::size_t cost = gateway_forward_agent_cost(item.agent_id.size());
        Chunk* target = nullptr;
        const auto closed = [&](const Chunk& c) {
            return c.members.size() >= max_agents ||
                   (!c.members.empty() &&
                    c.bytes + gateway_forward_agent_cost(0) > limits.max_request_bytes);
        };
        while (group.first_open < group.chunks.size() && closed(group.chunks[group.first_open]))
            ++group.first_open;
        for (std::size_t c = group.first_open; c < group.chunks.size(); ++c) {
            Chunk& chunk = group.chunks[c];
            if (chunk.members.contains(item.agent_id))
                continue;
            if (chunk.members.size() >= max_agents)
                continue;
            if (!chunk.members.empty() && chunk.bytes + cost > limits.max_request_bytes)
                continue;
            target = &chunk;
            break;
        }
        if (target == nullptr) {
            GatewayForwardBatch batch;
            batch.route = route;
            batch.cmd = item.cmd;
            plan.batches.push_back(std::move(batch));
            group.chunks.push_back({plan.batches.size() - 1, group.base_bytes, {}});
            target = &group.chunks.back();
        }
        target->members.insert(item.agent_id);
        target->bytes += cost;
        plan.batches[target->batch_index].agent_ids.push_back(item.agent_id);
    }
}

/// How a batch's stream ended, as the executor saw it.
/// The gateway management listener's default request limit (`max_message_bytes`,
/// gateway/config/sys.config and `?YUZU_GRPC_MAX_MESSAGE_BYTES`). Used only to tell a request the
/// gateway refused unread (UP-10) from a response the server could not receive.
inline constexpr std::size_t kGatewayMaxRequestBytes = std::size_t{4} << 20;

enum class GatewayBatchEnd {
    kOk,              ///< Finish() OK: the gateway completed the fan-out (or its timeout fired)
    kUnauthenticated, ///< the gateway's mgmt-plane peer check refused this server
    kUnavailableSent, ///< UNAVAILABLE after the request was handed to gRPC: may have run
    kOtherSent,       ///< any other non-OK status after the request was handed to gRPC
    kNeverSent,       ///< the connection never became ready: nothing was sent
    kShutdownNotSent, ///< the server stopped before the batch was sent
    kNotStarted,      ///< no forwarding worker could take the batch (resource exhaustion)
    /// Gate 4 UP-1: the cluster's connection failed its last pre-send wait less than
    /// `unreachable_hold` ago, so this batch was not made to wait again: nothing was sent.
    kUnreachableHeld,
    /// Gate 4 UP-2: the command's execution was cancelled while the batch was queued.
    kCancelled,
    /// Gate 4 UP-2: the command's `expires_at` passed while the batch was queued.
    kExpired,
    /// Gate 4 UP-10: the gateway refused the request itself as too large (RESOURCE_EXHAUSTED
    /// before any frame, request over the gateway's 4 MiB request limit): nothing was dispatched.
    kTooLarge,
};

/// The per-agent bookkeeping of one batch's response stream.
///
/// Every frame goes through `on_frame` BEFORE it is applied; every agent with no terminal
/// outcome when the stream ends is returned by `finish`. An agent whose terminal frame was
/// handed to the apply step is never resolved again, even if that apply threw: the apply step
/// (`process_gateway_response`) is not idempotent.
class GatewayBatchTally {
public:
    GatewayBatchTally(std::string command_id, const std::vector<std::string>& agent_ids,
                      FrameCapLimits frame_cap = {})
        : command_id_(std::move(command_id)), frame_cap_(frame_cap) {
        for (const auto& id : agent_ids)
            state_.try_emplace(id, AgentState{});
    }

    enum class Action {
        kApply,                 ///< apply `resp.response()` as is
        kApplyRepaired,         ///< apply a copy whose command id is set to the batch's
        kRefuseNotInBatch,      ///< names an agent this request did not target (possible forgery)
        kRefuseCommandMismatch, ///< names another command than this request's
        kRefuseAfterTerminal,   ///< this agent already has its terminal outcome
        kDropCapped,            ///< over the agent's frame budget (response_frame_budget.hpp)
    };

    struct Verdict {
        Action action;
        /// The frame is the gateway's own "agent not connected / disconnected" failure.
        bool not_connected = false;
        /// The frame is terminal (not RUNNING); meaningful for the two apply actions.
        bool terminal = false;
        /// For kDropCapped: what was dropped, and the agent's budget (owned by the tally, valid
        /// until it is destroyed) for the caller's drop bookkeeping.
        FrameCapVerdict cap = FrameCapVerdict::kAdmit;
        PairFrameBudget* budget = nullptr;
    };

    /// Classifies one frame and records it. Mutates state: after a terminal apply verdict the
    /// agent counts as resolved.
    [[nodiscard]] Verdict on_frame(const ::yuzu::server::v1::SendCommandResponse& resp) {
        auto it = state_.find(resp.agent_id());
        if (it == state_.end()) {
            saw_foreign_frame_ = true;
            return {Action::kRefuseNotInBatch};
        }
        AgentState& st = it->second;
        if (st.terminal)
            return {Action::kRefuseAfterTerminal};
        saw_member_frame_ = true;
        // The single-agent classifier decides the not_connected shape; the agent check above is
        // the membership version of its expected-agent comparison.
        const bool not_connected = classify_gateway_forward_response(resp, resp.agent_id()) ==
                                   GatewayForwardOutcome::kNotConnected;
        const std::string& frame_cmd = resp.response().command_id();
        Action action = Action::kApply;
        if (frame_cmd.empty()) {
            // A gateway built before 4.3 sends its not_connected frame with an empty command id;
            // the server knows which command it sent. Any other frame must name its command.
            if (!not_connected)
                return {Action::kRefuseCommandMismatch};
            action = Action::kApplyRepaired;
        } else if (frame_cmd != command_id_) {
            return {Action::kRefuseCommandMismatch};
        }
        const bool terminal = is_terminal_command_status(resp.response().status());
        // The agent's frame budget, BEFORE anything is applied: a frame over it reaches neither
        // the ingest gate nor the database, so a flooding agent cannot hold this stream (and its
        // batch-mates) behind its own frames. The command is the batch's, so a made-up command id
        // never gets here (refused above). A terminal frame is the agent's first (later ones are
        // refused above), which the budget always admits.
        const FrameCapVerdict cap = st.budget.admit(
            terminal ? ResponseFrameKind::kTerminal
                     : classify_response_frame(true, resp.response().output()),
            PairFrameBudget::Clock::now(), frame_cap_);
        if (cap != FrameCapVerdict::kAdmit)
            return {Action::kDropCapped, false, false, cap, &st.budget};
        if (terminal) {
            st.terminal = true;
            st.not_connected = not_connected;
        }
        return {action, not_connected, terminal};
    }

    /// A synthetic terminal outcome for one agent.
    struct Resolution {
        std::string agent_id;
        std::string reason_code;
        std::string detail;
        /// The `yuzu_server_gateway_forward_total` status to count for this agent, or empty to
        /// count nothing (the outcome was already counted per frame).
        std::string_view metric_status;
    };

    struct Outcome {
        std::vector<Resolution> resolutions;
        /// Agents to count as `status="ok"`: their own terminal answer was applied and the
        /// stream completed normally.
        std::size_t ok_count = 0;
    };

    /// Ends the stream. Callable once. `connect_attempts` is the executor's pre-send attempt
    /// count, named in the `gateway_unreachable` detail.
    [[nodiscard]] Outcome finish(GatewayBatchEnd end, int grpc_code = 0,
                                 int connect_attempts = 3) const {
        Outcome out;
        for (const auto& [agent_id, st] : state_) {
            if (st.terminal) {
                if (end == GatewayBatchEnd::kOk && !st.not_connected)
                    ++out.ok_count;
                continue;
            }
            Resolution r;
            r.agent_id = agent_id;
            switch (end) {
            case GatewayBatchEnd::kOk:
                if (saw_foreign_frame_ && !saw_member_frame_) {
                    // Every frame named an agent this request did not target: the batch form of
                    // the single-agent "nothing legitimate answered" case. Counted per refused
                    // frame already (agent_mismatch).
                    r.reason_code = "gateway_agent_mismatch";
                    r.detail = "Gateway forwarding produced no legitimate response for this "
                               "agent (agent mismatch) — command not delivered";
                } else {
                    r.reason_code = "gateway_no_response";
                    r.detail = "The gateway completed the command without a terminal answer from "
                               "this agent (its time limit ran out or it never answered); the "
                               "command may have run on the agent";
                    r.metric_status = "no_response";
                }
                break;
            case GatewayBatchEnd::kUnauthenticated:
                r.reason_code = "gateway_unauthenticated";
                r.detail = "Gateway REJECTED by the gateway's mgmt-plane peer pin "
                           "(UNAUTHENTICATED) — command not delivered";
                r.metric_status = "unauthenticated";
                break;
            case GatewayBatchEnd::kUnavailableSent:
                r.reason_code = "gateway_unavailable";
                r.detail = "The gateway connection failed after the command was sent; it was not "
                           "re-sent, and it may have run on the agent without its result arriving";
                r.metric_status = "unavailable";
                break;
            case GatewayBatchEnd::kOtherSent:
                r.reason_code = "gateway_forward_failed";
                r.detail = "Gateway SendCommand RPC failed with grpc status " +
                           std::to_string(grpc_code) +
                           " after the command was sent; it was not re-sent, and it may have "
                           "run on the agent without its result arriving (see server logs for "
                           "the transport error detail)";
                r.metric_status = "other";
                break;
            case GatewayBatchEnd::kNeverSent:
                r.reason_code = "gateway_unreachable";
                r.detail = "Gateway unreachable after " + std::to_string(connect_attempts) +
                           (connect_attempts == 1 ? " connection attempt" : " connection attempts") +
                           " — command not delivered";
                r.metric_status = "unavailable";
                break;
            case GatewayBatchEnd::kShutdownNotSent:
                r.reason_code = "gateway_forward_shutdown";
                r.detail = "The server stopped before this command was forwarded to the gateway — "
                           "command not delivered";
                r.metric_status = "shutdown";
                break;
            case GatewayBatchEnd::kUnreachableHeld:
                r.reason_code = "gateway_unreachable";
                r.detail = "Gateway unreachable at the last connection attempt, a few seconds "
                           "ago; not attempted again for this command — command not delivered";
                r.metric_status = "unavailable";
                break;
            case GatewayBatchEnd::kCancelled:
                r.reason_code = "gateway_forward_cancelled";
                r.detail = "The execution was cancelled before this command was forwarded to the "
                           "gateway — command not delivered";
                r.metric_status = "cancelled";
                break;
            case GatewayBatchEnd::kExpired:
                r.reason_code = "gateway_forward_expired";
                r.detail = "The command expired before it was forwarded to the gateway — command "
                           "not delivered";
                r.metric_status = "expired";
                break;
            case GatewayBatchEnd::kTooLarge:
                r.reason_code = "gateway_command_too_large";
                r.detail = "The gateway refused the request as larger than its request limit "
                           "before dispatching it — command not delivered";
                r.metric_status = "too_large";
                break;
            case GatewayBatchEnd::kNotStarted:
                // The pre-batching spawn-failure code and text; as before, no forward status is
                // counted for it.
                r.reason_code = std::string(kGatewayForwardSpawnFailedReason);
                r.detail = std::string(kGatewayForwardSpawnFailedDetail);
                break;
            }
            out.resolutions.push_back(std::move(r));
        }
        return out;
    }

    [[nodiscard]] const std::string& command_id() const noexcept { return command_id_; }

private:
    struct AgentState {
        bool terminal = false;
        bool not_connected = false;
        PairFrameBudget budget;
    };
    std::string command_id_;
    FrameCapLimits frame_cap_;
    std::unordered_map<std::string, AgentState> state_;
    bool saw_foreign_frame_ = false;
    bool saw_member_frame_ = false;
};

} // namespace yuzu::server
