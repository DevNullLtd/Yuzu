- **The agent measures what its status tags would cost under ADR-0073's candidate wire
  policies, without changing the wire.** Each heartbeat is priced as the `StatusTags`
  message it would carry under four policies: the full state set every beat (`full`), a
  delta against the last acknowledged beat (`delta`), the digest alone unless something
  changed (`full_on_change`), and four deltas then the full set on the fifth
  (`delta4_full5`). The D1 caps apply first, interval keys are split off, and
  `yuzu.uptime_s` is left out. Every 120 observed beats (one hour at the default 30 s
  interval) the agent logs one INFO line, `ADR-0073 tag cost (this session): beats=…
  changed=… f=… mean StatusTags bytes full=… delta=… full_on_change=… delta4_full5=…`,
  which holds counts and byte means only, never a tag key or value. `f` is the share of
  beats on which any state tag changed; it is the figure ADR-0073 open point 22 waits on.
  The agent also keeps `yuzu_agent_heartbeat_bytes`,
  `yuzu_agent_heartbeat_would_be_delta_bytes`,
  `yuzu_agent_heartbeat_would_be_tag_bytes{policy}`, `yuzu_agent_heartbeat_tag_upserts` and
  `yuzu_agent_heartbeat_state_changed_total` in its local registry. The agent has no
  `/metrics` endpoint, so for now the log line is the only way these figures leave the
  device. A failed measurement is contained and never costs the heartbeat.
