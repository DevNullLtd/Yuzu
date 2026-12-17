---
status: accepted
date: 2026-12-04
owner: "@Doomgoose (Alex Young)"
deciders: >-
  @Doomgoose (author and product owner for this decision). Ratified by PR approval from the
  engineering colleagues under the dev-branch protection rule.
effective: >-
  Binding on merge for any code that moves an operator-configured secret from the server to an
  agent, and for any plugin that reads one through `yuzu_ctx_get_secret`.
scope: >-
  server and agent: how a configured plugin secret crosses from the server to the one plugin
  call that needs it, what proves the agent and the plugin, what the plane does not defend
  against, and how a second plugin adopts it
builds-on: >-
  ADR-3005 (plugin config store and its write-only secret plane), ADR-0010 (secrets at rest),
  ADR-0033 (access control spine)
related: ["3005-plugin-config-store", "0010-secrets-at-rest-envelope-encryption"]
context-refs: ["#9310", "server/core/src/dispatch_secrets.hpp", "agents/core/src/command_secrets.hpp", "proto/yuzu/agent/v1/agent.proto", "tests/test_secret_delivery_wiring_lexical.py"]
---

# ADR-3011: agent secret delivery

## Context

ADR-3005 stores an operator-configured secret sealed at rest and exposes a write-only REST
surface. Before this decision nothing delivered one to a running plugin: `yuzu_ctx_get_secret`
was a stub that always returned `nullptr`. ADR-3005 forbids closing that gap without a threat model that covers how a
secret crosses the server and agent boundary, what proves the agent and the plugin, and the blast
radius of a compromised agent. This is that threat model, and the contract built on it.

The plane is a generic foundation. It names no plugin and assumes nothing about what a secret is
for. A plugin that needs an operator-supplied string (an API token, a keystore password) reads it
through the SDK call, and the server delivers it through one seam. Every plugin-specific choice
(which parameter names the secret, which action takes one) lives in that plugin's own catalogue
row and README.

## Decision

### D1. Per-command delivery, nothing standing on the agent

A secret travels with the one command that needs it, on the stream that carries that command.
It is in agent memory from the moment the command arrives, through any queue wait and any stagger
or delay (up to 600 seconds), until the plugin call returns, when the agent wipes it. It is
readable by a plugin only during that plugin call, on the execute thread.

- Nothing is pushed at enrolment, at registration, at refresh or at plugin load.
- The agent keeps no store, cache or file of secrets. It never writes one to disk.
- A command that names no secret carries none.

Considered and rejected: delivering all of a plugin's secrets at init (a standing store on every
agent, a bigger blast radius, and a rotation problem); a pull RPC from the agent (a new
unauthenticated-by-default surface and a second place to authorise).

### D2. The compromised-agent residual is accepted

A secret is delivered to an agent that is entitled to receive it and runs the plugin that reads
it. Anyone who controls that agent process, or root on that host, can read the value while the
command runs. The plane does not defend against this and does not claim to. What it bounds:

- The blast radius is the secrets named by commands the agent actually received, not the
  server's whole store. A compromised agent cannot ask for another secret.
- An entitled dispatcher who also controls an agent can read the secret that dispatcher's own
  command names. That is the same trust the dispatcher already has over that agent.
- Cleansing is best effort (see Residuals). It shortens the window; it is not a defence.

### D3. Proof of the agent: an identity-bound stream

A secret is written only to a stream whose TLS peer presented the agent's own verified client
certificate. A direct route is not proof of identity or of TLS: `Subscribe` binds a certificate
only for a session that bound one at `Register` and keeps certificate-less and legacy sessions
on purpose, and its overlap check runs only when `require_client_identity_` is set
(`agent_service_impl.cpp`, the GRADUAL identity enforcement block). It therefore cannot be relied
on, and this ADR does not say it enforces overlap for every certificate-bound session.

So the server computes a fact of its own, from the `ServerContext` of the `Subscribe` call that
opens the stream, by a pure rule `AgentServiceImpl::stream_identity_bound`:

- the TLS peer is authenticated and presented a client certificate;
- one of that certificate's identities equals the session's agent id;
- where a certificate-authority recognizer is wired, it accepted the leaf.

The result is stored on the session as `stream_identity_bound`, in the same critical section
(`stream_mu`) as the stream pointer, defaulting to false and cleared with the connection. The
send path reads the flag together with the stream and refuses a secret-bearing command when it
is false. The flag is never derived from the revocation checker's certificate argument.

### D4. Direct streams only: what is therefore refused

Delivery happens only over a direct, identity-bound agent stream. These are refused, counted,
logged and audited (`yuzu_server_secret_delivery_refused_total`, plus one aggregate
`command.dispatch_withheld` audit row per dispatch, `reason=secret_route_refused agents=N`;
that row is best effort, so a failed audit write is logged and the refusal and the counter stand
without it, where `plugin_secret.deliver` fails closed), never queued and never sent:

- a gateway-routed agent (the gateway terminates TLS and proxies the stream, so the server cannot
  see the agent's certificate): reason `gateway_route`;
- the high-availability directory route to another replica: `gateway_route`;
- a plaintext listener, a certificate-less or legacy session, a certificate naming a different
  agent, and a certificate from a foreign authority: `unbound_stream`.

The gateway's vendored copy of the protocol does not declare the secrets field, and its generator
drops fields it does not know, so a secret cannot leak through a gateway by accident. Carrying a
secret through a gateway is a separate decision with its own threat model; it is a filed
follow-up, not a gap in this one.

### D5. Proof of the plugin, and who may dispatch

- **Plugin.** The agent answers `yuzu_ctx_get_secret` only when the calling context's
  `plugin_name` equals the plugin the command was dispatched to, and only on the thread that is
  executing that command. The plugin name is the loaded plugin's catalogue name, which the
  agent's allowlist and signing policy already gate at load (`agent.cpp`, plugin loading). A
  plugin cannot read another plugin's secret, and the server only opens `(catalogue plugin,
  reference)`, never a caller-supplied plugin string.
- **Action.** An action that takes a secret must declare it on its catalogue row:
  `CommandCapability::secret_param` names the request parameter that carries a secret KEY (a
  reference in the plugin's own namespace, never a value), and `secret_row_well_formed` requires
  the row's gate to be `AdminOrApproval` or `AlwaysApproval`, its parameter escalation to be
  the same parameter under the `PluginSecret` securable, its own operation to be `Read` and its
  base securable not to be `PluginSecret`. A row that fails this is refused at dispatch and at
  compile time.
- **Dispatcher.** A dispatch that names a secret is judged under `PluginSecret:Read` INSTEAD of
  the action's own securable, through the existing parameter-escalation mechanism (the
  escalation replaces the row's securable when the parameter is supplied and non-empty, and the
  chokepoint makes one `has_permission` call). A caller who holds `PluginSecret:Read` therefore
  needs no grant on the row's own securable; the row's approval gate still applies. With RBAC
  on, the seeded `PlatformEngineer` role holds `PluginSecret` Read, Write and Delete
  (`rbac_store.cpp`, the PR1.5/1.6 grants); `Operator` holds none, deliberately.
- **Fan-out.** `PluginSecret:Read` is not device-scoped, because a secret belongs to a plugin,
  not to a device. A dispatch that names a secret delivers it to every identity-bound agent the
  dispatch reaches (an id list, a scope or a broadcast), within the caller's visible set and the
  approval gate. A target the send path refuses is audited on the dispatch's own row set (D4).
  Per-scope secrets are an extension point.
- **Schedules and the outbox.** A schedule or outbox occurrence may name a secret. At arming,
  `schedule_arming_permitted` judges the creator under the same escalated securable
  (`PluginSecret:Read`), and the stored parameters hold only the reference. At each delivery the
  occurrence is dispatched as the stored principal through the same chokepoint, where the gate
  and the opener run again. A transient `secret_unavailable` re-drives the occurrence with
  back-off until the secret can be read. A never-sent occurrence has no time or attempts cap
  (#4167), like the other unreadable-gate causes; the redelivery horizon bounds only a
  re-delivery after a possibly-sent attempt. While the fault lasts each schedule fire adds another
  pending occurrence, and the `YuzuSecretDeliveryUnavailable` alert is the signal. A permanent
  denial is recorded as a missed occurrence that names its reason. Triggers and other system dispatches cannot carry one: a system caller with an
  escalated securable is refused.
- **RBAC off.** The legacy-open binder admits every human for any securable, so the
  `PluginSecret` check is not evaluated there. The floor on such an installation is the row's
  approval gate, which reads the caller's administrator status and approval provenance and never
  RBAC. A non-administrator with no approval provenance is refused; an engine principal is
  refused. This is stated here so nobody assumes the escalation protects an RBAC-off server.

### D6. The contract

Server side, at the dispatch chokepoint, after classification, authorisation and the kill
switch (`finalize_classified_command`):

1. A row with a `secret_param` and a non-empty value in that parameter has the secret opened as
   `(cap.plugin, value)` through an injected opener and attached as one `DeliveredSecret{key,
   value}` on the wire message.
2. An absent or empty parameter attaches nothing and the action runs without a secret.
3. A reference that is not a valid key, that names no secret, or that names a stored secret whose
   value holds a NUL byte (it exists but cannot be delivered as a string, and must be set again as
   text) is refused `secret_not_configured`. A failed read (store closed, lease timeout, statement
   failure, a row with an empty sealed value, a failed decryption) or an evidence row that cannot
   be stored is refused `secret_unavailable`. A failed read is never reported as absent. There is
   no fallback to another key or plugin.
4. The value is never copied into `parameters`, the dispatch-tag hash, the dispatch record, the
   response, the audit row or any log line. The audit row `plugin_secret.deliver` names the key
   only (via the structural redactor), is written before any send, and a dispatch whose audit row
   cannot be stored is refused `secret_unavailable`. Its result `attempted` means the secret was
   opened and the command is about to be sent, not that an agent received it; a target the send
   path then refuses is the aggregate `command.dispatch_withheld` row (D4), joined to this one by
   command id.

Agent side:

1. The read loop moves the secrets out of the message into one owner that wipes each value on
   destruction, wipes and clears the message field on every exit (a throw included), and does so
   before anything else in the iteration, the stop check included. It refuses a malformed secret
   (NUL in a key or value, empty key, more than 16, over 64 KiB each, key over 128 bytes) before
   the command is claimed.
2. The execute task installs them for the plugin call only, in a thread-scoped guard that
   restores the previous value on exit, and wipes the owner the moment the call returns, before
   the output is flushed or any response is written.
3. `yuzu_ctx_get_secret(ctx, key)` returns a NUL-terminated pointer valid until `execute`
   returns, on the execute thread only. It returns `NULL` for a key with nothing delivered under it, outside a command,
   from another thread, and from another plugin's context.
4. A secret holding a NUL byte is not deliverable: the store allows opaque bytes, the C call
   returns a C string. Secrets are strings.

### Wire

`message DeliveredSecret { string key = 1; bytes value = 2; }` and `repeated DeliveredSecret
secrets = 10;` on `CommandRequest`. A message, so a type or version field can be added later at
no cost. The field is repeated, and the agent accepts up to 16,
so a second secret-taking action needs no wire change; the server attaches exactly one per
command today.

## Flow

```
operator --PUT secret--> server store (sealed, write-only, ADR-3005/0010)
operator --dispatch(secret_param=<key>)--> chokepoint
    classify -> authorise (PluginSecret:Read instead of the action's own grant) -> approval gate
    -> kill switch -> open (cap.plugin, key) -> audit row plugin_secret.deliver (key name only)
    -> send ONLY if the stream is direct and identity-bound, else refuse, count and audit
agent: read loop -> bag (queue, stagger, delay) -> execute scope for that plugin
    -> yuzu_ctx_get_secret(ctx, key) -> plugin uses it -> call returns -> scope ends, bag wiped
```

## Residuals

- A compromised agent process or host root reads a delivered secret while the command runs (D2).
- gRPC receive buffers, TLS records and protobuf internals, on both sides, are outside the
  plane's reach and are not cleansed. The server's decrypted copy lives in a `SecureBuffer`
  that is wiped on destruction; the serialised message is not. Memory is not locked and not
  marked non-dumpable.
- The agent holds a delivered secret in memory from the moment the command arrives, through any
  queue wait and any stagger or delay (up to 600 seconds), until the plugin call returns. D1
  as first approved said "only for the duration of `execute()`"; the window really starts at
  receipt, and it is accepted under D2. A secret-bearing command that skipped stagger and delay
  would shorten it; that is operator-visible and is not decided here.
- Identity is judged at `Subscribe` only: the flag is computed once per stream. A leaf that
  expires while its stream stays open keeps that stream bound until the stream ends. The
  revocation sweep covers only streams with a stored certificate (stored when a revocation
  checker is wired, that is, with an active CA), runs about every 15 seconds, and skips a tick
  when the revoked list cannot be read, leaving live streams untouched.
- A rotate or delete racing a dispatch: the value read at dispatch is the value sent. No lock.
- A send-time refusal of every target reads as the generic no-agents answer on the surfaces
  that classify zero reach (the existing `gateway_capability_missing` behaviour); the counter,
  the warning and the upgrade note are the signal until a named cause is added.
- An enrolled agent on a certificate-less session (a first enrolment
  that subscribed before it held its leaf) receives no secret until it reconnects with its
  certificate.
- ADR-3005's REST and MCP plane stays write-only: no route returns a secret. Delivery to a
  plugin is authorised at dispatch by `PluginSecret:Read`; ADR-3005's paragraph on this point is
  corrected to say so.
- No new REST route or MCP tool is added by this ADR; no OpenAPI change.

## Extension points (deliberately not built)

- Carrying a secret through a gateway or the HA directory route.
- A secret-taking action whose own operation is not `Read`: the chokepoint judges one grant, so
  such a row needs a rule that checks both the action's own grant and `PluginSecret:Read`, at
  the chokepoint and at schedule arming, before `secret_row_well_formed` may admit it.
- Binary secrets, through a length-returning SDK call.
- Per-scope secrets (management group or agent).
- Sealing a delivered secret to the agent's enrolled key.
- Rotation and versioning of secrets.
- Standing or init-time delivery for background plugin work.
- Locked, non-dumpable agent memory for the bag.
- A named zero-reach cause for a send-time route refusal.

Filed issues: see "Deferred issues" below.

## Second-plugin checklist

1. Declare `secret_param` on the catalogue row for the action, with an `AdminOrApproval` or
   `AlwaysApproval` gate, the `PluginSecret` parameter escalation on the same parameter, a `Read`
   operation and a base securable other than `PluginSecret` (`secret_row_well_formed` is asserted
   at compile time and swept by the catalogue test).
2. Read the reference parameter, never a value, in the action.
3. Call `get_secret` on the execute thread, inside the action, and use the pointer before
   `execute` returns. Do not keep it.
4. Never log, store, return or put the value in a response, a cursor or a parameter.
5. Document the key names, the action and the parameter in the plugin README
   (`docs/plugin-readme-standard.md`).
6. Add a non-disclosure test: a secret value never appears in the response, the logs or the
   audit row.
7. A secret-taking action that also accepts a destination parameter (a host, a URL, a path) to
   which the secret, or anything derived from it, could be sent must say so in its README and get
   a security review: the dispatch gate judges who runs a stored definition, not who wrote it. A
   derived value (a length, a hash) is itself sensitive; the reference action reports a length
   only because its secrets are test values.

The reference consumer is `example.secret_check`, which reports only `present|<length>` and
whose secrets are scoped to the `example` plugin, so no real secret is reachable through it.

## Update (2026-12-12) -- the reference is validated before any record, and a non-UTF-8 value has its own reason

Two clauses of D6 are made exact. Both are owner-visible wording of this ADR and are listed at the hand-off.

- **The reference is judged before anything stores the call.** The parameter a row declares as its
  secret parameter holds a KEY (D6.1). A value that is not a well-formed key (`parse_plugin_key`) is
  refused `secret_not_configured` BEFORE any record that can carry the call's parameters is written:
  the execution row, the approval subject or ticket, the result-set row, the audit detail and, for a
  schedule, the stored parameters. The one check is `secret_reference_refusal` in
  `dispatch_secrets.hpp`; `attach_dispatch_secrets` calls the same function, so the two cannot
  disagree. It runs on every surface that shares the parameter redactor: `POST /api/v1/commands`, the
  instruction execute path shared by the REST and MCP definition twins, the legacy instruction
  execute (`POST /api/instructions/{id}/execute`), the REST and MCP result-set producers, MCP
  `execute_instruction` and `execute_bundle` (before the approval ticket is minted, because the
  ticket's subject carries the arguments), the REST bundle create and schedule create. The refusal
  names the reason, never the value. The check judges the grammar of the name and not whether a secret
  is stored under it: a value that is a well-formed name is recorded as a reference, and the dispatch
  is refused `secret_not_configured` when no secret is stored under it. A password is never to be
  typed into the field: one that is not a well-formed name is refused and never masked, and one that
  is a well-formed name is recorded as a reference.
- **A stored secret that is not valid UTF-8 is `secret_not_utf8`.** D6.3 names a NUL byte as a value
  that exists but cannot be delivered. A value that is not valid UTF-8 cannot be delivered either: a
  secret is text (D6), the plugin receives it as text and the keystore code converts the password
  from UTF-8, so such a value would be tried as a different password and read as a wrong one. It is
  refused `secret_not_utf8`, in the invalid-parameters class (REST 400, permanent): the operator sets
  the secret again as text. It is a reason of its own so that it is never read as "not configured" or
  as a failed read.

Schedules (D5, "Schedules and the outbox"): the parameters are judged once, at create. A schedule
whose definition names a secret parameter is stored only when that parameter is a well-formed key;
non-empty parameters for a definition that does not exist are refused (the parameters cannot be
checked), and a definition lookup that fails is a retryable 503. The D5 sentence that the stored
parameters hold only the reference therefore holds at create and not afterwards: when a definition
is pointed at another plugin action after create, or when the stored value is itself a well-formed
key with no secret stored under it, each fire copies the stored parameters into the execution row
and the outbox occurrence, and the dispatch is refused.

## Deferred issues

Filed when this ADR was written; each is the home of one extension point above or of a gap this work
found and did not fix.

- #9466 carry a secret-bearing command through a gateway and the HA directory route.
- #9467 name the zero-reach cause of a send-time route refusal (covers the dispatch-tag capability refusal too).
- #9468 binary secrets, through a length-returning SDK call.
- #9469 per-scope secrets (management group or agent).
- #9470 seal a delivered secret to the agent's enrolled key.
- #9471 rotation and versioning of a secret.
- #9472 secrets for init-time and background plugin work.
- #9473 locked, non-dumpable agent memory for the bag.
- #9474 `/api/command` words a kill-switched or anonymous-operator denial as `permission denied` (a defect found beside this work, not fixed by it).
- #9475 the dashboard execute console words every chokepoint denial as `Not permitted`: fixed by this change, which words a secret denial by its class on that console.
- #9476 prove an enrolled agent on a certificate-less session is refused a secret, end to end: covered by this change's integration phase (a second extra agent started without a client certificate; if the listener refuses it, the run logs that and the PR body says so).
