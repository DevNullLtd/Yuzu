- **Agent user-session bridge (agent core).** An agent plugin can declare actions that must run in a
  signed-in user's session. The agent daemon never runs such an action in its own process: it sends
  the call to every active session, or only to the account named by `session_user`, through a helper
  in that session; treats everything the helper returns as untrusted; names each session in `user|`
  and `session|` rows; and answers `status|not_reachable` where no helper can be reached. Bridge
  events are counted in the agent metric `yuzu_agent_session_bridge_events_total{event}`.
- **Answer-later collection through the bridge (agent core).** An action that names a collector
  takes `answer_window_minutes` (1 to 1440): the agent stores one record per request in its KV store
  (at most 16 open, 500 kept and 32 MiB in all, refused rather than evicted), starts the collector in
  each signed-in user's session, shows it again after a sign-out, a helper crash or an agent restart
  until the window ends, and answers by `stream_id` or by the request's command id. The record keeps
  a delivery trail (shown, shown again, closed and why) that is written before a form is shown, and
  is purged 30 days after the window ends behind a clock guard.
