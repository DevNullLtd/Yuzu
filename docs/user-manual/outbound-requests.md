# Outbound requests

An administrator can submit an outbound request over REST or MCP and read the queue back. A request
is a call to a configured [outbound connection](outbound-connections.md) that the server's sender
sends. There is no dashboard page. The rules of the queue are described for developers in
[`docs/outbound-requests.md`](../outbound-requests.md).

## Who can submit

- A **local** administrator: a user who holds `OutboundRequest:Execute` (given to the Administrator
  role only, and `OutboundRequest:Read` for the list and get). Over REST a browser session needs MFA
  step-up for the submit.
- Not a user who signed in through SAML or OIDC, not a token owned by such a user, not an engine
  principal and not a service-scoped token. If your administrators use single sign-on, create a
  separate local administrator account for outbound requests.
- **An API token can submit without MFA and without an approval.** Protect an API token that holds
  `OutboundRequest:Execute` like an administrator credential.
- Over MCP, `submit_outbound_request` needs an approval ticket (supervised tier): a second
  administrator with MFA approves it. The approval covers the submit, not the send. Operator-tier
  tokens cannot submit. A refusal known before the approval is used does not use it up; one the
  submit makes afterwards (for example the queue filled meanwhile) does, and a retry with the same
  caller key answers the stored request if one was made.

- **The send-time check.** The sender repeats the submitter check just before it sends. With RBAC
  enforcement on, the submitter must still hold `OutboundRequest:Execute`. With RBAC enforcement
  off, the account's role must still be admin, the role submit admission reads. Either way
  the account must be active. A submitter who no longer passes ends the queued request `dead`
  (`submitter_not_permitted`), so demoting or deactivating an account stops its queued requests.
  A check that cannot be completed holds the request instead of sending it.

## Submit and read

| Call | MCP twin | Permission |
|---|---|---|
| `POST /api/v1/outbound/requests` | `submit_outbound_request` | `OutboundRequest:Execute` |
| `GET /api/v1/outbound/requests` | `list_outbound_requests` | `OutboundRequest:Read` |
| `GET /api/v1/outbound/requests/{id}` | `get_outbound_request` | `OutboundRequest:Read` |

Fields, states, answers and retry hints are in [REST API](rest-api.md#outbound-requests). The
body is `connection_id`, `pack`, `definition_id`, `variables` (string values) and optionally
`caller_key` and `ttl_seconds`. A caller key makes a repeated submit safe to repeat; it is not a
complete duplicate guard (a fresh key queues a second request). A `429` (queue full) and a `503`
carry `Retry-After`; a queue held by stuck requests needs an operator, not a retry. A `503` with
`outcome_unknown` means the request may be queued: repeat it with the same caller key only.

## What you will see

- The server creates the Postgres schema `outbound_request_store` at start-up and refuses to start
  if it cannot open it.
- `/metrics` shows `yuzu_server_outbound_requests_total{state}`,
  `yuzu_server_outbound_queue_depth{state}`, `yuzu_server_outbound_queue_bytes` and
  `yuzu_server_outbound_submit_refused_total{reason}` (see [metrics](metrics.md)).
- The audit action `outbound.request.submit` is written for each submit (see [audit log](audit-log.md)).
- A read shows `audit_pending`: the audit row for the latest finished attempt is not yet confirmed.
  It is advisory, not a delivery state.

## Limits

- Requests waiting for an operator hold queue slots until a later release adds cancel and resolve.
- Revoking a token does not recall requests it already queued.
- A pack change after a request is queued ends the request `dead`; resubmitting with the same
  caller key then conflicts, so use a new key. A `dead` or `expired` request keeps its caller key.
- No outbound pack ships in this release, so there is nothing to submit until one is installed.

## Data kept

A queued request keeps its variable values in Postgres in clear text until a later retention
release removes finished requests. Credentials are never stored in a request. Reads never return the
variables.
