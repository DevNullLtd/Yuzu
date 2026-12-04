- **Gateway memory reclaim waits for a reconnect storm to settle.** The follow-up
  garbage-collection pass of `yuzu_gw_mem_reclaim` now runs once the agent count
  has settled (`settle_ticks`, `settle_fraction`, at the latest `followup_max_ms`)
  instead of a fixed `followup_ms` after the first pass, and a storm short enough
  to drop and restore the count between two readings now arms it too, from the
  number of agents that registered since the previous reading. At 5,000 agents
  this lowered memory two minutes after a storm from 9.5%–16.2% above the
  pre-storm level to 7.4%–11.5%; it does not reach the 5% target, because most of
  the remainder is VM allocator carriers that garbage collection cannot move.
  See "Giving memory back after a drop" in `docs/user-manual/gateway.md`.
