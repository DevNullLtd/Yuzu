- **Agent user-session bridge (agent core).** An agent plugin can declare actions that must run in a
  signed-in user's session. The agent daemon never runs such an action in its own process: it sends
  the call to every active session, or only to the account named by `session_user`, through a helper
  in that session; treats everything the helper returns as untrusted; names each session in `user|`
  and `session|` rows; and answers `status|not_reachable` where no helper can be reached. Bridge
  events are counted in the agent metric `yuzu_agent_session_bridge_events_total{event}`.
