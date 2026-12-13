#pragma once

/// @file guardian_online_agents.hpp
/// CORE-ONLY. The online-agent list GuardianApi counts errored rules against (#7553), read from
/// the agent registry.

#include <optional>
#include <string>
#include <vector>

#include "agent_registry.hpp"
#include "guardian_api_local.hpp"

namespace yuzu::server {

/// `online_ids()` merges cross-replica presence and leaves out quiet gateway sessions. A degraded
/// presence read is `nullopt`, never the narrowed local list. `registry` must outlive the returned
/// callable.
[[nodiscard]] inline GuardianOnlineAgentsFn
make_registry_online_agents(const detail::AgentRegistry& registry) {
    return [&registry]() -> std::optional<std::vector<std::string>> {
        bool degraded = false;
        auto ids = registry.online_ids(&degraded);
        if (degraded)
            return std::nullopt;
        return ids;
    };
}

} // namespace yuzu::server
