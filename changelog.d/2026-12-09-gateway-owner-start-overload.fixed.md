- **Gateway: agent sessions start at a steady cost during a fleet reconnect,
  and new registrations are refused while the gateway catches up.** Starting
  an agent session cost the agent supervisor time in proportion to the
  requests already queued in front of it, so under a reconnect storm the
  gateway fell behind. The supervisor now starts a session without waiting for
  it to register (the cost of a start no longer depends on the backlog), a
  session whose `Subscribe` stream has already gone is dropped before it
  registers anything (`yuzu_gw_agent_stale_starts_total`), a heartbeat is
  accepted while its session is still being started instead of being refused
  `NOT_FOUND`, and the registry no longer scans its whole mailbox for every
  agent that disconnects or for each idle connection it stops watching. New
  setting `owner_start_backlog_max` (default 4000, 0 = off): while that many
  sessions are being started, a new `Register` is answered `UNAVAILABLE`
  before the server is asked, counted in
  `yuzu_gw_register_refused_total{reason="owner_start_backlog"}`; the agent
  retries. A session stays counted for as long as its `Subscribe` is still
  waiting, and the number is exported as `yuzu_gw_owner_starts_inflight`. The
  refusal carries a retry delay in the trailer field `x-yuzu-retry-after-ms`
  (setting `register_retry_hint_ms`, default 5000 ms, longer the further the
  gateway is behind, 0 = not sent); an agent of this release waits at least that long,
  and an older agent ignores the field. The alert `YuzuGatewayProcessBacklogged` (a
  gateway process with more than 10,000 queued messages, in
  `docs/prometheus/yuzu-alerts.yml`) now fires after 3 minutes, not 10, and a
  new alert, `YuzuGatewayOwnerStartBacklogShedding` (warning), fires when
  `Register` has been refused for the new bound in every 2-minute window for 3
  minutes. See "Bound on agent sessions being started" in
  `docs/user-manual/gateway.md`, and the behaviour-change section of
  `docs/user-manual/upgrading.md`.
