- **Outbound connections panel on the Integrations page, with a health read.** The page gains an
  "Outbound connections" section that shows each connection's authentication scheme, quota group, four
  queue counts and circuit breaker state, and lists the requests held in `needs_resolution` with
  their age. **Pause**, **Resume** and **Resolve** call the existing REST routes, so their permission,
  MFA step-up, same-site check and audit rows apply; resolving with "send again" needs the dialog's
  duplicate-risk choice. The new `GET /api/v1/outbound/connections/health` and the MCP tool
  `list_outbound_connection_health` answer the same figures and need `OutboundConnection:Read` and
  `OutboundRequest:Read`. The circuit state is read from the leader replica's memory: another replica
  shows it as unavailable and the health as `unknown`, never as closed. All figures are a snapshot
  of the moment they are read.
