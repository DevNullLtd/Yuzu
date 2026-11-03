- **Gateway: an agent's RegisterRequest is stored once.** A supervised agent's
  RegisterRequest was kept twice, in its owner-table row (owner restart) and in
  its registry row (registration replay after an upstream reconnect), about
  27 KB each for an agent with 69 plugins. The registry row now names the
  owner-table row, and the replay reads the request from there. Registration
  replay and owner restart behave as before; a row whose owner has ended is
  skipped by the replay, as an empty request already was. Measured at 3,000
  agents with 69 plugins: live memory 99.5 to 73.3 KiB per agent. This is an
  interim step: the ids-only replay (ADR-0073 slice 7b) removes the stored
  request entirely.
