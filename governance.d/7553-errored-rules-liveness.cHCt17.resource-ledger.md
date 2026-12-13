# Resource Ledger: #7553 (`00d5c4017b..d19bd7c299`)

No new fd, handle, socket, statement, crypto object, thread, subprocess, mapped library or temp path.

| Resource | Owner | Acquired | Released | Notes |
|---|---|---|---|---|
| `GuardianOnlineAgentsFn` (`std::function`, `guardian_online_agents.hpp`) | the `GuardianApi` instance, held by the REST closures, `McpServer` and `DeviceLensRoutes` | `server.cpp` wiring, `make_registry_online_agents(registry_)` | with its holders, all declared after `registry_` and so destroyed first | borrows `const detail::AgentRegistry&`; called only from HTTP handlers, which `stop()` joins before presence is unwired |
| returned `std::vector<std::string>` of agent ids | the caller | per call | scope exit | copies; nothing borrowed escapes |
| `AgentSession::quiet_activity_ms` (`std::atomic<int64_t>`, added in `d581f213d2`) | the session | session construction | with the session | written by the reaper under `stream_mu`, read by `online_ids()` under `mu_`; relaxed, publishes no other data |
