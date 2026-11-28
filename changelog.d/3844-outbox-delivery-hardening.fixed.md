- **Live execution updates are no longer lost after a database failover or a lost commit
  acknowledgement.** The delivery poll over the durable event outbox now moves back and re-delivers
  recent events when the database timeline changes or its transaction horizon goes backwards
  (`yuzu_exec_outbox_poll_horizon_rewind_total`), and publishes this server's own events when their
  commit succeeded but was reported failed. Some events may arrive twice. Reconnecting to a
  different server replica is still not loss-free, and a second replica remains unsupported.
