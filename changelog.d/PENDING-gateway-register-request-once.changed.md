- **Gateway: an agent's RegisterRequest is stored once.** The gateway kept two
  copies of each connected agent's RegisterRequest, about 27 KiB each for an
  agent with 69 plugins. It now keeps one. Registration replay after an
  upstream reconnect, and recovery of a restarted agent owner, behave as
  before; an agent that is already disconnecting is not re-registered by the
  replay. Measured at 3,000 agents with 69 plugins: gateway live memory fell
  from 99.5 to 73.3 KiB per agent. This is an interim step; a later change
  removes the stored request entirely.
