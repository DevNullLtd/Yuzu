- **Fewer live execution updates are lost after a lost commit acknowledgement (#3844).** If a
  database write was reported failed but had committed, the server now publishes a run's
  `execution-completed` event, without its run counts, and a device's own final result while it
  still stands and the run is unfinished. The server remembers such writes only until restart, and
  does not re-send their progress or `running` updates. If the database's transaction horizon goes
  backwards (a lossy failover or restore), the server logs and counts it
  (`yuzu_exec_outbox_poll_horizon_rewind_total`) and does not go back for earlier events. After a
  restore into a new database server, events stored before the restore can still be delivered later
  (#9106). Events may arrive twice or late, or be missed, so confirm a run's state with
  `GET /api/v1/executions/{id}`. Reconnecting to a different server replica is still not
  loss-free, and a second replica remains unsupported.
- **An unconfirmed execution cancel or rerun is no longer described as one that changed nothing
  (#3844).** The REST v1 `503` and the MCP error now read "could not be confirmed" and carry
  advice on what to check, and the advice after a thrown rerun points to the original's children.
  The API description and the manual say a write reported failed may be stored, and the manual
  records where an unconfirmed save leaves no audit row.
- **The Instructions drawer shows a finished run (#3844).** The drawer now re-reads a run when it
  completes (the final refresh was cancelled as soon as it was scheduled) and when connecting or
  reconnecting to its live stream is refused, and does so only after its first load has landed. It
  also counts and lists the devices the server gave up on as failed. If those outcomes cannot be
  read it shows the stored device results and says so, and the failure is counted on
  `yuzu_server_execution_tracker_read_degrade_total{method="overlay_server_outcomes"}`. Opening a
  run with Enter or Space now loads its details, as a click does.
- **The Operate cancel dialog no longer says that devices which have not started will not run the
  command (#3844).** Cancel sends nothing to any device.
