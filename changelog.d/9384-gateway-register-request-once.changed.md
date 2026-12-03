- **Gateway: an agent's RegisterRequest is stored once.** The gateway kept two
  copies of each connected agent's RegisterRequest, about 27 KiB each for an
  agent with 69 plugins (measured before the agent's attested certificate was
  added to the request, which adds about 1 to 2 KB when the agent presents a
  client certificate). It now keeps one. Registration replay after an upstream
  reconnect, and recovery of a restarted agent owner, behave as before; an
  agent that is already disconnecting is not re-registered by the replay. In
  one measurement taken on 2026-10-26 at 3,000 agents with 69 plugins each,
  gateway live memory fell from 99.5 to 73.3 KiB per agent; the saving varies
  with the size of each agent's registration. This is an interim step; a
  planned follow-up is expected to remove the stored request.
