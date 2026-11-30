- **Fewer live execution updates are lost after a lost commit acknowledgement or a database
  failover (#3844).** If a database write was reported failed but had committed, the server now
  publishes a run's `execution-completed` event, without its run counts, and a device's own final
  result while it still stands and the run is unfinished. The server remembers such writes only
  until restart, and does not re-send their progress or `running` updates. When the database
  timeline changes, or its transaction horizon goes backwards, the delivery poll re-reads recent
  events written by other server processes
  (`yuzu_exec_outbox_poll_horizon_rewind_total`). Events may arrive twice or late, so
  confirm a run's state with `GET /api/v1/executions/{id}`. Reconnecting to a different server
  replica is still not loss-free, and a second replica remains unsupported.
- **An unconfirmed execution cancel or rerun is no longer described as one that changed nothing
  (#3844).** On REST v1 and MCP, the `503` answer now reads "could not be confirmed" and carries
  advice on what to check, and the advice after a thrown rerun points to the original's children.
  The API description and the manual say a write reported failed may be stored, and the manual
  records where an unconfirmed save leaves no audit row.
- **The execution views show a finished run (#3844).** The Instructions drawer now re-reads a run
  when it completes or its live stream is closed (the final refresh was cancelled as soon as it
  was scheduled), and counts and lists the devices the server gave up on as failed. The Operate
  cancel dialog no longer says that devices which have not started will not run the command:
  cancel sends nothing to any device.
