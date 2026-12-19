# Outbound requests

The server can hold queued outbound requests: calls to a configured
[outbound connection](outbound-connections.md) that the server's sender sends. In this release
there is no way to submit a request, no REST or MCP surface and no dashboard page, so nothing
can be sent. What exists is the store and the rules of the queue, described for developers in
[`docs/outbound-requests.md`](../outbound-requests.md).

## What you will see

- The server creates the Postgres schema `outbound_request_store` at start-up and refuses to start
  if it cannot open it.
- `/metrics` shows `yuzu_server_outbound_requests_total{state}`,
  `yuzu_server_outbound_queue_depth{state}`, `yuzu_server_outbound_queue_bytes` and
  `yuzu_server_outbound_submit_refused_total{reason}` (see [metrics](metrics.md)). All stay at
  zero in this release.
- The audit action `outbound.request.submit` is defined (see [audit log](audit-log.md)); nothing
  writes it yet.

## Data kept

When submitting arrives, a queued request keeps its variable values in Postgres in clear text
until a later retention release removes finished requests. Credentials are never stored in a
request.
