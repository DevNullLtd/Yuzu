- **Fewer live execution updates are lost after a lost commit acknowledgement, a database failover
  or a restore (#3844).** If a database write that finished a run was reported failed but had
  committed, the server now publishes the run's finish events (remembered until restart);
  in-progress updates from that write are not re-sent. When the database timeline changes, or its
  transaction horizon goes backwards, the delivery poll re-reads recent events written by other
  server processes (`yuzu_exec_outbox_poll_horizon_rewind_total`). Events may arrive twice or late,
  so confirm a run's state with `GET /api/v1/executions/{id}`. Reconnecting to a different server
  replica is still not loss-free, and a second replica remains unsupported.
