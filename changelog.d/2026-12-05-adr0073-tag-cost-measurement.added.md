- **The agent measures what its status tags would cost under ADR-0073's candidate wire
  policies, without changing the wire.** Each heartbeat is priced as the tag message it
  would carry under four policies: the full state set every beat (`full`), a delta against
  the last acknowledged beat (`delta`), the digest alone on a quiet beat and the full set
  when something changed (`full_on_change`), and four deltas then the full set on the
  fifth (`delta4_full5`); every policy also carries the interval tags and the digest. The
  D1 caps apply first and `yuzu.uptime_s` is left out. Every 120 observed beats (one hour
  at the default 30 s interval), and once when the heartbeat session ends, each agent logs
  one INFO line beginning `adr0073_tag_cost`, in `key=value` form, with counts and byte
  means only, never a tag key or value. `f` is the share of beats that would carry a state
  change, the figure ADR-0073 open point 22 waits on; the `ex_movers_*` fields repeat the
  figures with `yuzu.dex_observed` and the whole `yuzu.guardian_journal_*` family, which
  hold the tags that move on nearly every beat, priced as interval tags. The agent has no `/metrics`
  endpoint, so the log line is the only way these figures leave the device; the five new
  `yuzu_agent_heartbeat_*` families stay in its local registry. See the user manual,
  metrics, "ADR-0073 tag-cost measurement". A failed measurement is contained and never
  costs the heartbeat.
