#pragma once

// gateway_delivery_failure.hpp -- #2673: recognise a terminal FAILURE frame that the SERVER or
// the GATEWAY made up because a command could not be delivered or awaited, as opposed to a
// device's answer.
// Pure: no I/O.
//
// The two sources: `build_gateway_forward_terminal_failure` (gateway_mgmt_stub_pool.hpp), whose
// error codes are the closed lists below, and the gateway's own `not_connected` /
// `agent_disconnected` / `duplicate_command_id` frame (`yuzu_gw_mgmt_service.erl`). Both carry exit code -1.
//
// Two outcomes. `not_delivered`: the command certainly never reached the device. `undetermined`
// (shown as `unknown`): it may have, for example a forward that ran past its time limit or an
// agent that disconnected while the answer was awaited.
//
// Asked ONLY on the gateway ingest path. A direct agent frame is always the device's answer; an
// agent behind a gateway that copied this shape would only relabel its own failure, and its
// later answer would replace the label.

#include "agent.pb.h"

#include <algorithm>
#include <array>
#include <string>
#include <string_view>

namespace yuzu::server {

/// One server-made terminal outcome of a gateway batch end (`build_gateway_forward_terminal_failure`),
/// applied by `AgentServiceImpl::process_gateway_synthetic_outcomes`.
struct GatewaySyntheticOutcome {
    std::string agent_id;
    ::yuzu::agent::v1::CommandResponse response;
};

// `gateway_unreachable` (no connection was ever ready, nothing sent) and
// `gateway_forward_shutdown` (the server stopped before sending) come from the batched forwarder
// (gateway_forward_batch.hpp), as does `gateway_no_response` (the gateway ended the fan-out with
// no terminal answer from the agent: its time limit ran out).
// Gate 4: `gateway_forward_cancelled` / `gateway_forward_expired` (checked just before sending,
// nothing sent) and `gateway_command_too_large` (the gateway refused the request itself).
inline constexpr std::array<std::string_view, 8> kGatewayNotDeliveredCodes{
    "gateway_forward_spawn_failed", "gateway_unauthenticated", "gateway_unknown_cluster",
    "gateway_unreachable",          "gateway_forward_shutdown", "gateway_forward_cancelled",
    "gateway_forward_expired",      "gateway_command_too_large"};
inline constexpr std::array<std::string_view, 4> kGatewayUndeterminedCodes{
    "gateway_agent_mismatch", "gateway_forward_failed", "gateway_unavailable",
    "gateway_no_response"};

/// The stored outcome of a made-up failure frame: "not_delivered", "undetermined", or empty
/// when the frame is a device's answer.
[[nodiscard]] inline std::string_view
gateway_delivery_outcome(const ::yuzu::agent::v1::CommandResponse& resp) {
    if (resp.status() != ::yuzu::agent::v1::CommandResponse::FAILURE || resp.exit_code() != -1)
        return {};
    if (resp.output() == "not_connected")
        return "not_delivered";
    // `duplicate_command_id`: the gateway already had this command running for the agent and its
    // waiter list was full (`yuzu_gw_agent`'s MAX_WAITERS_PER_COMMAND), so this re-drive is not
    // waiting for the answer. The command may well have run: never the device's answer.
    if (resp.output() == "agent_disconnected" || resp.output() == "duplicate_command_id")
        return "undetermined";
    if (!resp.has_error())
        return {};
    const std::string_view code{resp.error().code()};
    if (std::ranges::find(kGatewayNotDeliveredCodes, code) != kGatewayNotDeliveredCodes.end())
        return "not_delivered";
    if (std::ranges::find(kGatewayUndeterminedCodes, code) != kGatewayUndeterminedCodes.end())
        return "undetermined";
    return {};
}

} // namespace yuzu::server
