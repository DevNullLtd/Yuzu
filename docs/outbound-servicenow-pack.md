# ServiceNow outbound pack

The `servicenow_table` pack lets an administrator create an incident or a change request in a
ServiceNow instance through the outbound REST engine. It is a content file, not code:
`content/packs/servicenow-table.json`, format [`outbound-pack-format.md`](outbound-pack-format.md),
embedded in the server at build time. It declares **guarantee class D** (`none`): Yuzu has no way to
look a record up or de-duplicate by key, so every ambiguous send waits for an operator.

Background: [outbound connections](outbound-connections.md), [outbound requests](outbound-requests.md),
[operator runbook](outbound-runbook.md). The pack is at `version` 3 and states registry
version 6, one of the versions the server accepts. It declares no `throttle` key, so no request budget is read from response headers; a
`Retry-After` header on any answer is read, and a throttle answer holds the connection's quota
group ([`outbound-quota-groups.md`](outbound-quota-groups.md)). A request queued
under other pack bytes (another digest) ends `dead`, reason `pack_changed`: the digest covers the whole
pack, the registry version it states included, and `version` alone does not decide. A `dead` request of that kind cannot be
replayed. A repeat of a caller key first used under other bytes answers `key_conflict` until at
least 210 days after the first request ended. Read that request's state before using a new caller key,
or the vendor can get a second record; the answer does not name the request, so find it in the request
list by its connection, definition and creation time. The list holds an ended request for 180 days. If it
is not there, search the ServiceNow table before using a new caller key: by `correlation_id` if you kept the
request id (see [Definitions](#definitions), "Request trace"), otherwise by the field values you submitted.
A `dead` request can follow an earlier attempt that reached ServiceNow: search for the record before you
submit the work again, unless [the request shows that nothing was sent](outbound-runbook.md#when-to-search-the-vendor-first). A `dead` request with an ordering key holds the ordering key until it
is cancelled.

## Definitions

Each definition sends one `POST` to the Table API and asks for a two-field answer
(`sysparm_fields=number,sys_id`, sent percent-encoded as `number%2Csys_id`) with
`Accept: application/json`. The table is fixed in the pack; a variable cannot choose another table or
reach the path. Every variable is required, and a submit gives every value as a string.

| Definition id | Request | Variables |
|---|---|---|
| `create_incident` | `POST /api/now/table/incident` | `short_description`, `description`, `urgency`, `impact` |
| `create_normal_change` | `POST /api/now/table/change_request` | `short_description`, `description`, `risk`, `assignment_group` |

| Variable | Used by | Type and bound | Data class |
|---|---|---|---|
| `short_description` | both | text, at most 160 bytes | personal |
| `description` | both | text, at most 4000 bytes | personal |
| `urgency` | `create_incident` | whole number 1 to 3 | operational |
| `impact` | `create_incident` | whole number 1 to 3 | operational |
| `risk` | `create_normal_change` | whole number 2 to 4 | operational |
| `assignment_group` | `create_normal_change` | text, at most 32 bytes | operational |

The text must be well-formed UTF-8 with no NUL byte, and is sent as submitted. A whole number is
written without a plus sign or leading zeros (`2`, not `02`). The values go into the JSON body only; a pack cannot place a `personal` variable in
the path or query. ServiceNow's usual scale for `urgency` and `impact` is 1 high, 2 medium, 3 low
(expected, to confirm on the target instance; on a ServiceNow developer instance only the value 3 for
both was checked).

**Incident.** The pack sends the short description, the description, the urgency and the impact, and
the two trace fields below. It sends no caller, category, assignment group or contact type, so the
instance applies its own defaults, if any (on a ServiceNow developer instance the category was
set to `inquiry`; the other fields were not checked). It sends no priority: the instance works the priority out from the urgency and
impact (on a ServiceNow developer instance, urgency 3 with impact 3 gave priority 4; the mapping is the
instance's own). On a ServiceNow developer instance the short description, description, urgency and
impact were stored as sent.

**Change request.** `create_normal_change` creates a normal change. The type is fixed by the
definition: a submit cannot choose it, and only normal changes are supported. A normal change was
created on a ServiceNow developer instance. Standard changes are not supported (expected to need a
template; to confirm on the target instance), and an emergency change is not offered.

- `risk` is a whole number 2 to 4. On a ServiceNow developer instance the risk field offered only
  High, Moderate and Low; ServiceNow's out-of-the-box values for these are 2, 3 and 4 (the
  instance's choice list was not read through the API, and no create with 2, 3 or 4 was tried). A
  risk of 1 sent on create was not stored (the field stayed empty) and ServiceNow still answered
  `201`, so the request showed `delivered`. The pack therefore refuses a risk outside 2 to 4 at
  submit. Whether the instance later works the risk out itself is not checked. The pack applies 2 to
  4 to every connection: confirm the risk choices on the target instance.
- `assignment_group` is the group's `sys_id` (expected to be 32 hexadecimal characters, to confirm on the target instance), not its name. Yuzu checks
  only the length and cannot tell whether the group exists. On a ServiceNow developer instance, a
  value that was not a group's `sys_id` was stored as sent with a `201` and no error. Copy the `sys_id` from the group's record in ServiceNow.
- An instance whose rules require more fields than these may refuse the change request (see below).

**Request trace.** Every record the pack creates (incident or change request) carries the Yuzu
request id in its `correlation_id` field and the text `Yuzu` in `correlation_display`. On a
ServiceNow developer instance both were stored as sent, on an incident and on a change request, both
read back. The id is the request id that the request lists and the get call show. To find the record
for a request, search ServiceNow by that field.

An instance whose rules require more fields than these may refuse the record; a `400` answer ends the
request `dead`. A `403` or `404` answer waits for an operator (see [Outcomes](#outcomes)).

## Set up a connection

Create the connection as an administrator ([connection fields](outbound-connections.md#fields)):

| Field | Value |
|---|---|
| `host` | the instance's DNS name, for example `example.service-now.com` |
| `port` | 443 |
| `path_prefix` | empty (the pack's path already starts at `/api/now`) |
| `auth_scheme` | `basic`, with the service account's user name and password as the credential |
| `allowed_definitions` | `{"pack": "servicenow_table", "definition_id": "create_incident"}`, and optionally `{"pack": "servicenow_table", "definition_id": "create_normal_change"}` |

```json
{
  "slug": "servicenow",
  "host": "example.service-now.com",
  "auth_scheme": "basic",
  "allowed_definitions": [
    {"pack": "servicenow_table", "definition_id": "create_incident"},
    {"pack": "servicenow_table", "definition_id": "create_normal_change"}
  ],
  "credential": {"user": "yuzu_svc", "secret": "..."}
}
```

- Use a dedicated service account. The account needs the right to create a record in the table the
  definition targets; what that takes on your instance is set in ServiceNow.
- **The allowed list is the Yuzu-side control over what a connection can send.** The credential has
  whatever rights its ServiceNow account has, and the allowed list decides which definitions may use
  it. A holder of `OutboundConnection:Write` can widen the list. The change request definition is a
  second, optional entry: an administrator who does not want change requests to go through a
  connection does not list it.
- **Submitting is not narrowed per definition.** Any caller allowed to submit (see
  [who may submit](user-manual/outbound-requests.md)) can submit against every definition the
  connection allows, with the
  service account's rights in ServiceNow. Today only the connection's allowed list narrows that; a
  finer submit scope is planned.
- The destination must be a public HTTPS address (see [destination rules](outbound-connections.md#destination-rules)).
  An instance that is only reachable on a private network is refused. This section describes Basic
  authentication; OAuth client credentials follow in the next section.

Then submit a request ([submit surface](user-manual/outbound-requests.md)):

```json
{
  "connection_id": 1,
  "pack": "servicenow_table",
  "definition_id": "create_incident",
  "variables": {
    "short_description": "Disk full on host app01",
    "description": "The data volume reached 98 percent.",
    "urgency": "2",
    "impact": "2"
  }
}
```

The MCP tool `submit_outbound_request` also requires a `caller_key`; submitting again with the same
key (and the same payload) returns the stored request instead of queuing another.

## Use OAuth with ServiceNow

A connection can use `oauth2_client_credentials` instead of Basic ([how it works](outbound-connections.md#oauth-20-client-credentials)).
Yuzu fetches an access token with the client credentials grant, keeps it in memory and sends it as a
bearer token. The pack needs no change: the pack's `401` rule is the same for both.

**Set up in ServiceNow.** On a ServiceNow developer instance this was needed:

1. Create the system property `glide.oauth.inbound.client.credential.grant_type.enabled` set to
   `true`. It did not exist on the instance that was tried, so it was created there.
2. Create the integration in the Machine Identity Console (Inbound integrations, OAuth - Client
   credentials grant). The classic Application Registry form is marked deprecated on the release
   that was tried. Choose the OAuth application user, the account whose rights the token carries.
3. Optionally limit it with an authentication scope. See the limits below: a scope is not by itself a
   restriction.

**The connection.** Create it as an administrator, with the same host and an empty `path_prefix` as
for Basic:

```json
{
  "slug": "servicenow_oauth",
  "host": "example.service-now.com",
  "auth_scheme": "oauth2_client_credentials",
  "oauth": {
    "token_path": "/oauth_token.do",
    "client_auth": "basic"
  },
  "allowed_definitions": [
    {"pack": "servicenow_table", "definition_id": "create_incident"}
  ],
  "credential": {"user": "<client id>", "secret": "<client secret>"}
}
```

The token host is the connection's host unless `token_host` says otherwise. `user` is the OAuth
client id and `secret` the client secret, not the integration user's name and password.

What was observed on a ServiceNow developer instance:

- The token call is `POST /oauth_token.do` with the form body `grant_type=client_credentials` and the
  client id and secret in the body (`client_auth` `form`). It answered `200` with an `access_token`,
  `token_type` `Bearer`, a `scope` and `expires_in` 1799 (the integration's access token lifespan was
  set to 1800 seconds), and no `refresh_token`. Yuzu does not use refresh tokens: the token is simply
  fetched again.
- Client authentication by an HTTP Basic header with the client id and secret (the same call, the
  body holding only `grant_type`) also answered `200`. Either `client_auth` style works there.
- A token the instance does not accept, and a wrong password, both answered `401` with the same
  body. A token call made with the integration user's name and password in place of the client
  credentials answered `401` with the error `server_error` and the description `access_denied`.
  Yuzu decides on the status only and never on that text.
- The token worked as a bearer token on the Table API, acting as the OAuth application user.

Whether your integration's client id and secret use only the characters `basic` allows
(`A-Z a-z 0-9 - . _ ~`) is for you to check; if they do not, use `form`.

**A `401` can be a policy, not a wrong password.** ServiceNow answers `401` for a token or a Basic
password that its access rules refuse, with the same body as for a wrong password. On a ServiceNow
developer instance, turning on "Enforce token restriction" without an API access policy made the
Table API answer `401` to a valid token, and an API access policy that allowed one authentication
profile made Basic authentication answer `401`. Yuzu cannot tell these apart: a `401` from the token
endpoint holds the connection's requests for 15 minutes (`token_refused`), and a `401` from the Table
API follows the pack's rule. When a `401` persists with a credential that is right, check the
instance's access policies and authentication profiles as well as the credential.

**Limits of an authentication scope.** Scopes are opt-in per API. On a ServiceNow developer instance
with default settings, a token whose scope names only the Table API still read another API that had
no scope link. A restriction that holds needs the instance's token restriction and an access policy
with an authentication profile for this client, which is the instance administrator's setting.
The OAuth application user's roles and ACLs are the security boundary: give it only the rights the
pack's definitions need. Per ServiceNow's documentation, scopes never apply to Basic authentication,
where the only limit is the user's roles. Linking an API to an authentication scope changes access
for every OAuth client and API key that uses that API, so do that with the instance's owner.

**Token life.** A token lasted 1799 seconds on that instance, and no refresh token was issued. Yuzu
fetches a new token shortly before the old one expires, and the first request after a restart or a
change of leader makes one extra token call.

## What comes back

On `201` with a record number in `result.number`, the request is `delivered` and the number (for
example an incident or change number) is stored as the request's `external_ref` (at most 256 bytes; a longer
one is not stored). Use it to find the record in ServiceNow. The text you submitted is not echoed back
into Yuzu: the pack asks only for `number` and `sys_id`, and only the number is kept. On a ServiceNow
developer instance a create answered `201` and, with `sysparm_fields=number,sys_id`, the `result`
object held exactly those two keys.

## Outcomes

The first matching rule wins. Anything no rule matches follows the engine's table for a response that
no rule matched ([sender: what a result does](outbound-sender.md#what-a-result-does)).

| Answer | Request ends up | Notes |
|---|---|---|
| `201` with `result.number` | `delivered`, reference stored | |
| `401` | `retry_wait`, reason `auth_failed` | the connection is held for 15 minutes; fix the credential (on a ServiceNow developer instance an unknown user gave `401`, one send, and this outcome). For an OAuth connection, a token that had been accepted before is dropped and the request is tried again after about a second with a new token; a new token's `401` waits the 15 minutes ([outbound sender](outbound-sender.md#a-rejected-token)) |
| `429` | `retry_wait`, reason `throttled` | waits for the larger of the backoff and `Retry-After`; a wait longer than the request's life ends it `dead`, reason `throttle_beyond_horizon` |
| `400` | `dead`, reason `rejected_by_vendor` | Yuzu reads it as "ServiceNow did not act on it", which is not confirmed (see [Known limits](#known-limits)) |
| `403`, `404` | `needs_resolution`, reason `ambiguous_send` | waits for an operator: Yuzu cannot tell whether the record was created (whether a gateway or an access rule can answer this after the record exists is unconfirmed) |
| other `2xx` or `3xx`, or a `201` with no number or an unreadable body | `delivered`, reason `delivered_reference_unknown` | the effect is assumed and flagged; no reference is stored |
| `405`, `406`, `410`, `411`, `412`, `413`, `414`, `415`, `422`, `428`, `431` | `dead`, reason `rejected_by_vendor` | the engine's table for statuses that it reads as "the vendor did not act"; that is not confirmed for ServiceNow (see [Known limits](#known-limits)) |
| any `1xx`, any other `4xx` (such as `408` or `409`), any `5xx`, a timeout or reset after the request was written and before a `2xx` status line was read | `needs_resolution`, reason `ambiguous_send` | waits for an operator; a timeout or reset after a `2xx` status line, with the whole request body written, ends `delivered`, reason `delivered_reference_unknown` |
| not sent (connection refused, name not resolved) | `retry_wait`, reason `not_sent` | sent again after a backoff |

## Class D in plain words

A timeout or reset after the request was written and before a `2xx` status line was read, a `5xx`,
or a `403` or `404`, means Yuzu cannot know whether ServiceNow created the record. (A timeout or reset after a `2xx` status
line, with the whole request body written, is settled as `delivered` instead.) The request goes to
`needs_resolution` and **nothing sends it again until an operator decides**. The operator searches
ServiceNow by hand, then resolves the request as delivered (giving the number), sends it again (`confirm_duplicate_risk: true`) or abandons it. **A "send again"
can create a duplicate record** if the first attempt did arrive. The steps are in the
[runbook](outbound-runbook.md#walk-through-servicenow-guarantee-class-d). No idempotency key is sent
to ServiceNow, because a class D definition carries none.

## Known limits

- Every ambiguous send waits for an operator, and a "send again" may create a duplicate. Mitigation:
  the runbook walk-through and the explicit duplicate confirmation.
- There is no lookup or probe: this pack declares no check request, so the sender has none to send. The operator searches ServiceNow by hand.
- Basic authentication with a static service-account password. The credential is sealed in the
  connection store and exists in a request header only while a send runs. To change the password,
  stage the new one and promote it; an account that accepts one password at a time needs the paused
  procedure ([rotating a credential](user-manual/outbound-connections.md#rotating-a-credential)).
- OAuth client credentials: the access token is held in the server's memory, per connection and per
  process, and sent in a request header only while a send runs. The client secret is sealed in the
  connection store and sent only to the token endpoint named on the connection. The OAuth behaviour
  above was observed on a ServiceNow developer instance only; the token lifespan, the access
  policies and the scope behaviour of the target instance are to be confirmed there.
- The free text is sent to ServiceNow as submitted, and it is kept in Yuzu's database with the
  request (see the known limits in [outbound requests](outbound-requests.md)). Do not submit text
  that must not leave Yuzu or be stored there.
- The instance must have a public address.
- The pack creates incidents and normal changes only, with the fields above. Standard changes are not
  supported (expected to need a template, to confirm on the target instance), and emergency changes are not offered. Every field of the change
  definition is required, and an instance may need more. The group is a `sys_id` that Yuzu checks
  only for length: a value that is not a group's `sys_id` is stored by the instance without an error.
  There is no read definition, so Yuzu cannot show a record's current state.
- The pack sends no caller, category, assignment group or contact type on an incident, and no
  priority. The instance applies its own defaults, if any (seen for the category), and works the priority out
  itself.
- A short description over 160 bytes is refused at submit. On a ServiceNow developer instance, a
  longer one sent directly (not through Yuzu) was stored cut to 160 characters.
- A connection must use an empty `path_prefix`. On a ServiceNow developer instance a wrong API path
  was answered with a redirect to a page. The engine records a redirect as `delivered`, reason
  `delivered_reference_unknown`, with no reference. Check the connection (host and an empty
  `path_prefix`) before you rely on a `delivered` request that has no reference. After you correct
  the connection, search ServiceNow for the record. If it is not there, send such a request again under a
  new caller key: the same key returns the stored
  `delivered` request and sends nothing. This is a known limit of the engine's status table.
- A `403` or `404` waits for an operator. If the cause is permanent (for example the service account
  lacks the right to create in the table), each request sent for that connection ends up
  `needs_resolution` and holds a queue slot until an operator acts. Fix the account or the
  connection, then resolve (send again or abandon) each one.
- Anyone allowed to submit can raise a change request on every connection that lists the change
  definition, with that connection's service account rights. Mitigation: list the change definition
  only on a connection whose service account is meant to create change requests, and use separate
  connections and service accounts for incidents and changes.
- Checked on a ServiceNow developer instance: the `201` answer, `sysparm_fields` being honoured, the
  trace fields, the incident fields, a normal change, that a risk of 1 is not stored, the `401` for
  an unknown user and the redirect for a wrong path (all above). Not checked there, and so expected
  from ServiceNow's documented Table API and to be confirmed on the target instance: that a risk of
  2, 3 or 4 is stored, a `Retry-After` on `429`, a `400` for a refused record, the `403` and `404`
  answers, which account rights are needed, whether an incident needs more fields, standard and
  emergency changes, and the urgency and impact scale beyond the value 3 for both. The pack reads
  `400`, `401` and `429` as "ServiceNow did not act on it". `401` and `429` are sent again after the
  wait (a `429` ends `dead` instead when its `Retry-After` is longer than the request's remaining
  life, at most 72 hours, or when it arrives after the request expired); `400` ends the request
  `dead`. A `403` or `404` is read as ambiguous and waits for an operator. Whether ServiceNow, or a
  gateway in front of it, can send any of these after the record was created is not confirmed
  against a live instance, so search ServiceNow by `correlation_id` before you replay, or submit again,
  a request, unless [the request shows that nothing was sent](outbound-runbook.md#when-to-search-the-vendor-first).
- Restoring a backup or promoting a lagging standby can bring back a request that was already sent
  (see [the sender's operator notes](outbound-sender.md#for-the-operator)); check ServiceNow before
  sending such a request again.
