# Outbound connections

An outbound connection is one HTTPS destination the server may send requests to, with the
authentication it uses and the request definitions that may be sent through it. **Requests are submitted
separately** ([outbound requests](outbound-requests.md)). This page covers administering connections. There is no dashboard page. For a ServiceNow
connection (host, authentication and which definitions to allow), see
[the ServiceNow pack](../outbound-servicenow-pack.md).

## Permissions

The securable is `OutboundConnection`. Only the `Administrator` role holds it by default; a custom
role may be granted it, and there is no further administrator check.

| Operation | Allows |
|---|---|
| `Read` | list and read connections (REST and MCP). With RBAC disabled this read needs an administrator session |
| `Write` | create, replace, pause, resume |
| `Delete` | delete |

A `Write` holder cannot read a stored credential, and cannot move one to another destination without
supplying it again. A `Write` holder can widen the allowed definitions of a connection that already
holds a credential.

A service-scoped API token is refused. An MCP-tier token can read over REST or MCP and is refused
`403` on every write. **Over REST an MCP-tier token gets the fuller view** (path prefix, header name,
`has_credential`, `revision`), not the narrower MCP projection; neither carries a secret or a user
name. This is accepted: the read is gated by the same permission as the MCP tools.

## REST

Base path `/api/v1/outbound/connections`. Errors use the standard A4 envelope; responses are
`Cache-Control: no-store, private`.

| Call | Does |
|---|---|
| `GET /api/v1/outbound/connections` | list all (at most 1000, not paged) |
| `GET /api/v1/outbound/connections/{id}` | one connection |
| `POST /api/v1/outbound/connections` | create (`201`, `Location`) |
| `PUT /api/v1/outbound/connections/{id}` | replace |
| `DELETE /api/v1/outbound/connections/{id}` | delete |
| `POST /api/v1/outbound/connections/{id}/pause` | set the pause flag |
| `POST /api/v1/outbound/connections/{id}/resume` | clear it |

Every write needs MFA step-up for a session with an enrolled factor. **An API token is not asked for
MFA** (as on every step-up route), so an administrator's API token can write a connection and its
credential with no second factor. A cookie session's write must be same-site.

A create or replace body is at most 96 KiB and needs a `Content-Length` (`411` without one). Pause
and resume have no body and must still send `Content-Length: 0`.

### Fields

| Field | Create | Replace |
|---|---|---|
| `slug` | required | required, unchanged |
| `host` | required | required |
| `port` | default 443 | required |
| `path_prefix` | default `""` | required |
| `auth_scheme` (`none`, `basic`, `bearer_static`, `api_key_header`, `oauth2_client_credentials`) | required | required |
| `api_key_header` | required for `api_key_header`, otherwise absent | same |
| `oauth` (object, see below) | required for `oauth2_client_credentials`, otherwise absent | same |
| `allowed_definitions` (list of `{pack, definition_id}`) | default `[]` | required |
| `quota_group` | default `""` | optional; leaving it out sets it to `""` |
| `revision` | not accepted | required |
| `credential` (`{secret, user?}`) | required unless `none`; for `oauth2_client_credentials` `user` is the client id and is required | optional |

Unknown fields and duplicate keys are refused. The rules for each value are in
[outbound-connections.md](../outbound-connections.md). Example:

```json
{
  "slug": "ticketing",
  "host": "api.example.com",
  "path_prefix": "/v1",
  "auth_scheme": "bearer_static",
  "allowed_definitions": [],
  "credential": { "secret": "..." }
}
```

The credential is write-only. A replace that omits it keeps the stored one, which is allowed only
when host, port, path prefix, scheme and key header (and, for `oauth2_client_credentials`, the token
host, token port and token path) are unchanged and, for `oauth2_client_credentials`, `client_auth`
does not move to `basic`; `none` drops it.

### OAuth 2.0 client credentials

With `auth_scheme` `oauth2_client_credentials`, Yuzu fetches an access token from a token endpoint
and sends it as a bearer token ([how it works](../outbound-connections.md#oauth-20-client-credentials)).
The client id is the credential's `user` and the client secret its `secret`. The `oauth` object
names the token endpoint:

| `oauth` key | Rule |
|---|---|
| `token_path` | required; a path that starts with `/`, no query, at most 1024 bytes |
| `token_host` | optional; default the connection's `host`. The stored value is always explicit |
| `token_port` | optional; default 443 |
| `client_auth` | required; `basic` or `form` |
| `scope` | optional; space-separated scope tokens, at most 256 bytes |
| `extra_fields` | optional; at most 8 `{name, value}` pairs of public constants, sent as extra form fields |

Unknown keys inside `oauth` are refused, as is an `oauth` object on any other scheme or a missing
one on this scheme. With `basic`, the client id and secret may hold only `A-Z a-z 0-9 - . _ ~`; use
`form` for any other character. **Extra fields are stored and returned in the clear: never put a
secret in one.** The names the server reserves are listed in
[outbound-connections.md](../outbound-connections.md#oauth-20-client-credentials).

```json
{
  "slug": "ticketing_oauth",
  "host": "api.example.com",
  "auth_scheme": "oauth2_client_credentials",
  "oauth": {
    "token_path": "/oauth/token",
    "client_auth": "basic",
    "scope": "tickets.write"
  },
  "allowed_definitions": [],
  "credential": { "user": "client-id", "secret": "..." }
}
```

A read and a write reply return the same `oauth` object (with explicit `token_host` and
`token_port`) for this scheme. They never return the client id, the client secret or an access
token. Yuzu makes no token call when a connection is created or changed; the first token call is
made when a request for the connection is first sent, so a wrong client id or token path shows as a
held request ([runbook](../outbound-runbook.md#the-token-endpoint-refuses-or-is-down)), not as an
error on the write.

`quota_group` names the vendor account that connections share. It is empty (the connection stands
alone) or a lower-case letter followed by up to 63 lower-case letters, digits or underscores; any
other text is refused `400` (`bad_quota_group`). Connections with the same non-empty text are one
group: a throttle answer on any of them holds all of them, and a request budget that a pack declares
is counted for the group ([quota groups](../outbound-quota-groups.md)). Changing it does not touch the
credential and moves the revision like any other replace. Limits to know when you set a group:

- A hold lasts as long as the larger of the retry backoff and the wait the vendor states, and never
  more than 72 hours. Requests of a held connection stay queued and are tried once the hold ends,
  unless they expire first.
- The holds, and any budget the server has learned, are kept in memory on the leader only. After a
  restart or a change of leader the first answers learn them again, and one more throttle answer can
  come before the group is held again.
- A connection moved to another group (or to none) by a replace stays out of claims until the hold
  of its old group ends, at most 72 hours.
- The ServiceNow pack that ships with the server declares no budget headers, so a group of its
  connections has only the throttle hold and no request budget.

A read and a write reply return `id`, `slug`, `host`, `port`, `path_prefix`, `auth_scheme`,
`api_key_header`, `quota_group` (`""` when none), `oauth` (for `oauth2_client_credentials` only),
`has_credential`, `paused`, `revision`,
`allowed_definitions` (each with
`available`, false once this build no longer ships it), `created_at` and `updated_at` (seconds since
the epoch). No secret, user name or sealed value is returned. If a write was stored but cannot be
read back, `data` holds only `id`.

`revision` moves with each replace. A replace that states a stale one is refused `409`; read the
connection again. Pause and resume do not move it.

### The host check

When a connection is created, or a replace changes its host (or, for `oauth2_client_credentials`, its
token host), the host must be public:

- an IP literal is judged as written;
- a DNS name is looked up once (at most three seconds, at most four such lookups at a time) and is
  refused if any answer is not public, or if it does not resolve. The reply does not say which
  address or class was refused.

A server with no working name resolution cannot create a connection to a named host. A replace that
keeps the host (and the token host), and pause, resume and delete, look nothing up. **The check is advisory**: it catches
mistakes and obvious internal names when a connection is written. A name can resolve differently
later; a sender must judge every address again when it sends.

### Errors

| Status | When |
|---|---|
| `400` | a bad body or value, an unknown definition, a changed slug, a missing credential, a refused destination, `oauth` settings that do not fit the scheme or fail their rules |
| `401` | not authenticated, or MFA step-up required |
| `403` | missing permission, service-scoped or MCP-tier token, cross-site cookie write |
| `404` | no such connection |
| `409` | slug taken, connection limit reached, or a stale `revision` |
| `411` / `413` | no declared body length / body over 96 KiB |
| `503` | store unavailable or failed, a KEK operation running during a credential write, the audit log unavailable, or too many host lookups in progress; retry. After a failed store write, read the connection to see whether it was applied |

## MCP

`list_outbound_connections` and `get_outbound_connection` only. Each returns `id`, `slug`,
`paused`, `auth_scheme` (which may be `oauth2_client_credentials`), `origin` (scheme, host and port),
`quota_group` and `allowed_definitions`. No path prefix, header name, `has_credential`, token
endpoint or credential. MCP has no tool that creates, changes, pauses or deletes
a connection (recorded in the ADR-1005 exception ledger).

## Audit

Writes are audited as `outbound.connection.create`, `.update`, `.delete`, `.pause` and `.resume`
(`target_type` `OutboundConnection`): an `attempted` row first (if it cannot be stored, `503` and no
change), then `success`, `denied` or `failure`. A request refused for its body, values,
destination or id before that writes one `denied` or `failure` row; the permission, same-site and
step-up gates write their own rows, and a `413` or a store that is not open writes none. The detail
of an attempted or success row holds the correlation id, slug, destination origin with a
fingerprint of the full URL, scheme name, whether the credential was set, kept or absent, the number
of definitions, the quota group (`quota_group=<name>`, empty when there is none) and, on a replace, up to eight added and eight removed. For an
`oauth2_client_credentials` connection it also holds the token endpoint's origin with a fingerprint
of its full URL and the client authentication style. It never holds a secret, a user name, the path
prefix in clear, a scope or an extra field. If a success row is lost the reply keeps its status, with
`Sec-Audit-Failed: true` and `audit_persisted: false`. Successful REST reads write no row; each MCP
call writes its `mcp.<tool>` row.

## Known limits

- Public HTTPS destinations only; no private-network approval and no proxy.
- The host check at write time is advisory, as above.
- No MCP create or replace, and API tokens skip MFA.
- No test call. Requests are submitted through [outbound requests](outbound-requests.md). This
  includes the token call of an `oauth2_client_credentials` connection, which is made when a request
  is first sent.
- OAuth access tokens are held in the server's memory only, per connection and per process; a
  restart or a change of leader costs one token call per connection (see
  [OAuth 2.0 client credentials](../outbound-connections.md#oauth-20-client-credentials)).
- **The plaintext credential stays in memory after a write.** A create or replace body arrives as
  the HTTP library's request buffer, which the server does not wipe, and the JSON parser may have
  copied it while reading. The server copies the user name and secret into wiping buffers and zeroes
  the parsed `credential` strings, but cannot wipe the library's buffer. Anyone who can read this
  process's memory can read a credential written recently.
