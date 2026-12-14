- **Guardian can enforce on the Spark detection path (not active yet).** Windows Registry and
  Service enforce rules detected by the Spark path are fixed by a separate, bounded component with
  the same retry modes as the legacy guards and at least 5 seconds between writes of one rule. New
  agent switch `--spark-fix-disable` / `YUZU_AGENT_SPARK_FIX_DISABLE` keeps the drift reports and
  writes nothing. A fix write that does not finish within 10 seconds is counted by the new fleet
  gauge `yuzu_fleet_guardian_fix_writes_stalled` and sends `guard.unhealthy` once for its rule. No
  release enables the Spark path yet, so behaviour is unchanged.
