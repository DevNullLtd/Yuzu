- **Fewer live execution updates are lost after a lost commit acknowledgement or a database
  failover (#3844).** If a database write was reported failed but had committed, the server now
  publishes a run's finish events, with the counts stored when they are sent, and a device's own
  final result while it still stands and the run is unfinished. The server remembers such writes
  only until restart, and does not re-send their progress or `running` updates. When the database
  timeline changes, or its transaction horizon goes backwards, the delivery poll re-reads recent
  events written by other server processes
  (`yuzu_exec_outbox_poll_horizon_rewind_total`). Events may arrive twice or late, so
  confirm a run's state with `GET /api/v1/executions/{id}`. Reconnecting to a different server
  replica is still not loss-free, and a second replica remains unsupported.
- **An unconfirmed execution cancel or rerun is no longer described as one that changed nothing
  (#3844).** The API description, the `503` and `500` bodies, the MCP error advice, and the manual
  now say a write reported failed may be stored, and send a rerun caller to the original's
  children. The rerun `503` message now reads "could not be confirmed". The manual also records
  where an unconfirmed save leaves no audit row.
- **The Instructions drawer refreshes after a run completes (#3844).** The final refresh was
  cancelled as soon as it was scheduled, leaving the pre-completion figures on screen.
