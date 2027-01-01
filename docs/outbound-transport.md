# Outbound HTTP transport: outcome semantics

Developer reference for `OutboundTransport` (namespace `yuzu::server::outbound`), the server's
transport for one outbound HTTP or HTTPS request. It is an internal building block of the
outbound REST engine: the request sender and the OAuth token source send through it. Operators cannot
configure it.

The code lives in `server/core/src/`:

| File | Holds |
|---|---|
| `outbound_send_outcome.hpp` | `SendOutcome`, `OutcomeReason`, `outcome_of`, `reason_name` and the outcome label table. Pure, no I/O |
| `outbound_send_classify.hpp` | `SendFacts`, `classify`, `response_complete`, `pre_write_allow_listed` and `local_failure`. It includes `httplib.h` (for `httplib::Error`), so only `outbound_transport.cpp` and the outcome unit test include it; `outbound_transport.hpp` does not |
| `outbound_close_guard.hpp` | `CloseGuard`, which decides how the socket is released |
| `outbound_transport.hpp`, `outbound_transport.cpp` | `OutboundTransport` and `HttplibOutboundTransport` |
| `outbound_tunnel.hpp`, `outbound_tunnel.cpp` | `ProxyTunnel`: the CONNECT exchange with a forward proxy. No caller (see [The proxy units](#the-proxy-units-no-caller)) |
| `outbound_proxy.hpp`, `outbound_proxy.cpp` | `OutboundProxy`, the checked address and sign-in of one proxy, and `proxy_sign_in_allowed`. No caller |

The header comments restate the rules below at the source. This page collects them in one place
and gives the evidence behind them. The evidence is the PR 0.2 spike of cpp-httplib 0.59.0 on
Linux (verdict GO, 2026-12-13). Requirement numbers below (R1 to R13) are that verdict's.

The server is Linux only (ADR-0035), so the transport is Linux only. The spike tested Linux and
loopback only.

## What the transport reports, and what it does not

The transport reports transport facts. It knows nothing about packs, vendors, retries above its own
address loop, or what a given response status means to a caller. Whether a response counts as
success (for example, "a 201 means delivered") is decided by the caller, from the response it gets
back.

## The four outcomes

Every call to `send` returns exactly one `SendOutcome`, with an `OutcomeReason` that says why. Each
reason maps to exactly one outcome. The metric label and the log value use the snake_case names.

| Outcome | Label | Meaning | What the caller may do |
|---|---|---|---|
| `NotSent` | `not_sent` | No request byte could have left this host | Retry, or try the next address |
| `Ambiguous` | `ambiguous` | Some or all of the request may have reached the server, and no complete answer that settles it came back | Must not retry blindly. Treat the effect as unknown |
| `Definite` | `definite` | A complete response came back: a final status (200 or above), headers, and a body within the cap that was read to its end. For a 2xx answer, the request body was also fully written and acknowledged by the server host (or was empty) and the response body was identity-encoded. A non-2xx answer needs neither: it can come with request bytes still unacknowledged, and a non-identity body is dropped | Read the response and decide |
| `EffectAssumed` | `effect_assumed` | The server answered 2xx and the request body was fully written, but the response could not be used: over the cap, truncated, the read failed, the deadline cut it, or the body was not identity-encoded | Treat the request as having taken effect. The exception is a definition with a `job`, which the sender treats as an unclear send: it waits for an operator |

### `not_sent`: the header-writer rule

`not_sent` is the only outcome after which a resend is safe, so it has the strictest rule. These
are all the reasons the transport reports it for:

- `invalid_request`: the request failed validation (method, URL, headers). No client object is
  built;
- `deadline_before_connect`: the deadline had already been reached on entry, or ran out during
  the destination check, or none was left before the first attempt. No client object is built;
- `destination_refused`, `destination_unresolved`, `destination_resolver_busy`: the destination
  check refused the URL, could not resolve the name, or could not go on: its resolver pool was
  full, or this server's own addresses could not be read. No client object is built;
- `local_resource_unavailable`: the close guard could not reserve its descriptors, the watchdog
  thread could not start, the guard could not adopt the socket before the header writer fired, or
  an exception was caught in an attempt before it began building its client, or at the `send`
  boundary when no attempt of the call had begun a client (see `exception_during_send` below). No
  request byte left;
- `pre_write_error`: the call failed with an allow-listed pre-write error **and** the request's
  header writer never fired (and no status was read, no progress hook ran, no body was handed and
  no acknowledgement was sampled);
- `deadline_during_connect`: the address loop ended on a `pre_write_error` attempt that the
  watchdog had cut, or an attempt's header writer found the deadline reached and wrote nothing
  (see "One total deadline").

The second condition is the rule that matters. The header writer is the httplib hook that runs
when the request starts to be written. The transport sets a flag on entry to it, after the writer's
deadline check (see "One total deadline") and before any byte is written. If the flag is set, some
request bytes may have left, so the outcome cannot be `not_sent`, whatever the error says. The spike
calls this signal C5. Across all three spike stages, C5 never said `not_sent` when the packet capture
showed request bytes.

The allow-list of pre-write errors is closed. A change to it needs review. It is exactly these
`httplib::Error` values: `Connection`, `ConnectionTimeout`, `BindIPAddress`, `SSLConnection`,
`SSLServerVerification`, `SSLServerHostnameVerification`, `SSLLoadingCerts`, `InvalidHeaders`.
An error outside the list never makes a call `not_sent` under this rule; what it becomes depends on
the rest of the call (see the tables below). The deadline refusal is decided outside this rule: when
the header writer finds the deadline reached, httplib reports `Write`, which is not on the list, and
the outcome is `not_sent` (`deadline_during_connect`), because no request byte was written.
`local_resource_unavailable` is also decided outside it, without reading the httplib error. An
allow-listed error that does not meet the `pre_write_error` conditions, for example because the header writer fired, is
`ambiguous` (`error_after_header_writer`) unless an earlier rule in the tables below matches.

A bare `Connection` or `ConnectionTimeout` error is not enough on its own. httplib can reconnect
inside one `send`, and the second connect can fail with a connect-class error after the first
connection already carried request bytes. The close guard stops that resend: the transport tells
the guard on entry to the header writer, before any byte is written (after the writer's deadline
check, see "One total deadline"), and from then on the guard
refuses every socket it is offered (a socket the library opens to retry cannot connect). The
transport has no refusal path of its own. That refused connect reads as `ambiguous`
(`reconnect_refused`), never `not_sent`. The spike calls this mitigation M4. `Expect:
100-continue` (M3) is the tested fallback, not used.

### `ambiguous`

These are all the reasons. The classifier tries its rules in order and the first match wins: the
single `pre_write_error` rule, then the three `final_*` rules below, then the `effect_assumed` rules
(next section), then the remaining rules below. `exception_during_send` is set where an exception
is caught, not by the classifier.

| Reason | When |
|---|---|
| `final_before_body` | A 2xx final answer arrived before the request body was handed to the library, with no progress callback run and no write error (see below) |
| `final_mid_body` | A 2xx final answer arrived while the request body was only partly handed, or handed but not all acknowledged |
| `final_ack_unsampled` | A 2xx final answer arrived with the body handed, but no acknowledgement sample was taken, so "fully written" is unknown |
| `reconnect_refused` | The close guard refused a reconnect after the header writer fired (M4), and no earlier rule (the `effect_assumed` ones included) matched |
| `deadline_exceeded` | The deadline or the watchdog cut the call, the response was not complete, and no earlier rule (the `effect_assumed` ones included) matched |
| `error_after_header_writer` | The response was not complete, no earlier rule (the `effect_assumed` ones included) matched, and the error is on the allow-list (so it did not qualify as `pre_write_error`, for example because the header writer fired) |
| `error_not_allow_listed` | The response was not complete, no earlier rule (the `effect_assumed` ones included) matched, and the error is not on the allow-list: a read, write or cancel error, a `send` that reported success with no usable final status (below 200: an interim 1xx is never final), or a non-2xx response over the cap, truncated or unreadable, or whose framing was not trusted (see `success_body_read_failed`) |
| `exception_during_send` | An exception was caught after a client had been counted: at the attempt boundary for a throw out of the attempt's exchange once the client was begun, or at the `send` boundary for a throw anywhere else when an earlier attempt of the same call had begun a client. Includes a throw from a test hook |

### `effect_assumed`

These are all the reasons. Each applies to a 2xx answer after the request body was fully written
and acknowledged (or was empty), when the response could not be used:

| Reason | When |
|---|---|
| `success_body_encoded` | The response body was not identity-encoded (its bytes are discarded) |
| `success_deadline` | The deadline or the watchdog cut the call before the response was complete |
| `success_over_cap` | The response body was over the cap: a declared length above the cap, or, when no length was declared (chunked or close-delimited), a read that failed within one receive buffer of the cap. A declared length at or under the cap is never over it, so a failure near the cap is `success_truncated` or `success_body_read_failed` |
| `success_truncated` | Fewer body bytes arrived than the framing promised |
| `success_body_read_failed` | The body read failed otherwise, or any other failure came after the 2xx. Also a response whose framing the transport does not trust: a `Transfer-Encoding` whose final coding is not `chunked`, sent with a `Content-Length` header. httplib 0.59.0 refuses such a pair when the length is above 0 (except for a 304), and reads a length of 0 as an empty body although the body runs to the close (RFC 9112 6.3), so the transport never counts that response as complete (except a 204 response or a response to a `HEAD` request: httplib does not run the response handler for those, so the check does not apply, and they have no body). The same pair on a non-2xx answer is `error_not_allow_listed` |

### `definite` does not mean the server acted on the body (R12)

`definite` means "a complete response came back" (reason `complete`). For a 2xx answer it also
means every request byte had been acknowledged by the server host's kernel. It does not mean "the
server read the body" or "the server acted on it".

The reason is a case no client can detect. With `Expect` off and a body that fits the server's TCP
receive window, the server's kernel can acknowledge every byte, and the server application can
answer 2xx without reading the body. The client sees a body that was fully written and
acknowledged, and a complete 2xx. It records `definite`. A TCP acknowledgement only says the server
host's kernel received the bytes.

So do not use `definite` as proof that the server processed the request. Anything stronger must
come from the destination's response, for example a returned record id, read by the caller.

### A 2xx before the body was fully written is `ambiguous` (T9e)

A 2xx final answer that arrives before the request body was fully written and acknowledged gives
`ambiguous`, never `definite`. The reason is `final_before_body` when the body had not been handed to
the library (no progress callback and no write error), `final_ack_unsampled` when it was handed but
no acknowledgement sample was taken, and `final_mid_body` otherwise.

- "Fully written" means the whole body was handed to the library **and** the unacknowledged
  payload was 0 when the final answer arrived.
- A zero-length body counts as fully written.
- A failure after a 2xx with the body fully written stays `effect_assumed`. The transport does not read
  the definition: for a definition with a `job`, the classification of the result
  (`classify_send_result`) turns it into `ambiguous`.
- A non-2xx early answer (for example 413 or 417) is not affected by this rule.

The transport samples the acknowledgement state when the final answer arrives. It does this in
`response_handler`, and through `set_logger` for the responses where `response_handler` does not
run (204, and any answer to `HEAD`). The client is built by the transport and hardened by
`harden_outbound_client`, which installs no logger; the transport installs its own logger on it
and does not chain to another one, because httplib has no logger getter and the transport is the
only installer (R9; the lexical gate checks that the hardening header never calls `set_logger`).

### The outcome is fixed before the socket is released (R7)

The transport builds `SendFacts`, classifies them and records the `SendResult` before the close
guard runs. The close guard only chooses how the socket is closed (an orderly close, or a reset with
`SO_LINGER {1, 0}`) and what is logged. It has no access to the outcome and never changes it. The
guard aborts by default on every path, including exceptions, and only the success path asks for an
orderly close. That request is latched: the first call decides (R5, R6).

Two cases where the guard's own reading would mislead are handled by the transport:

- A socket the peer has already reset (kernel state `TCP_CLOSE`) reads 0 unacknowledged bytes
  whatever was queued, so it is never counted as "all acknowledged". At the acknowledgement sample
  it counts as not acknowledged, so an early 2xx answered and then reset over an unread body stays
  `ambiguous` (`final_mid_body`), never `definite`. If that sample found the socket in `TCP_CLOSE`
  (or in `SYN_SENT`, or not a TCP socket), the socket is not offered to the guard as a clean close:
  the release is abortive with the reason `ABORT_NOT_MARKED`, and the outcome is classified as
  usual from that sample (a complete response with an empty request body, or a non-2xx one, stays
  `definite`; a 2xx over a non-empty request body is `ambiguous`, normally `final_mid_body`, as above). The state used is the one the sample read, before the library closed
  its socket. A reading taken after that close cannot be used: `TCP_CLOSE` is also where an
  orderly close ends once the peer has acknowledged our FIN. A reset that arrives after the sample
  is not seen by this check.
- If the guard cannot put its refusal socket under the library's socket (for example when the
  descriptor limit is lower than the socket's number), it shuts that socket down instead and
  records the failure. The transport treats this as: no request byte can leave, a connection may
  exist. The outcome is classified as usual. The transport only records it: one warning line in
  the log with the errno, and the fields on the last attempt's release record in the result. The
  metric is not labelled by it.

## One total deadline

`send` takes one `Deadline`, a `std::chrono::steady_clock` time point. It covers the whole call:

- the destination check, including its name lookup (bounded by the smaller of 3 s and the time
  left);
- every connect, every address the loop tries, TLS, the write and the read.

httplib is given the vetted IP literal for the host, so it never resolves names itself (R2). The
request's start time is set to the call's entry time, so httplib's own timeout counts from the
start of the call (R3). A watchdog cuts the connection at the deadline, and the close guard's drain wait is cut to the
deadline plus 500 ms. The design is that `send` returns by the deadline plus 500 ms. The tests
assert the deadline plus 750 ms (the 500 ms plus 250 ms of scheduling slack) on the paths they
time, which are the lookup, connect, response, upload and drain cases in
`tests/unit/server/test_outbound_transport.cpp` and `test_outbound_transport_partb.cpp`; the bound
is not asserted for every path. Local work that cutting the socket cannot interrupt, such as
httplib loading the CA bundle during the TLS setup after the connect, is not covered by it.

If the deadline has already passed when `send` is called, the outcome is `not_sent`
(`deadline_before_connect`).

No request byte is written once the deadline has been reached. The watchdog's cut does nothing
before the guard has the socket, so the header writer checks the deadline itself, before it tells
the guard and before it writes anything. If the deadline is reached by then, nothing is written
and the attempt ends `not_sent` with reason `deadline_during_connect`, and no further address is
tried. The check is the last one before the first request byte; a deadline that passes after it
is the watchdog's.

## Addresses and destinations

- The destination is vetted by `vet_delivery_destination`, the server's outbound destination guard,
  with the policy the caller passes. There is no default policy.
- `TransportConfig::address_rules` carries the rules of an outbound connection: the NAT64 prefixes
  declared with `--oidc-nat64-prefix` and one reader of this server's own addresses. With rules,
  every address is judged by its class and by the IPv4 address it holds under each declared
  prefix, and only when all pass is the own-address set read, once for the call, and every address
  compared with it. A declared prefix can refuse an address, never permit one. The set is every
  unicast address of every local network interface plus each numeric listen address; no name is
  looked up for it. A set that cannot be read (the interfaces cannot be read, they give no address,
  or an address does not parse) ends the call `not_sent` with reason `destination_resolver_busy`:
  nothing is sent, the request is tried again, and the circuit breaker does not count it. One
  warning for each such host in five minutes says that this server's network interfaces could not
  be read, with the destination host as the log shows it (for a token request, the token host) and
  no address. A destination refused by the guard (this server's own address included) ends
  `not_sent` with reason `destination_refused` and logs one warning for each host in five minutes
  with the closed class label and no address. The guard's `resolve_timeout` bounds the name lookup
  only; the interface read is a local call outside that bound.
- The transport tries at most `kMaxDeliveryConnectAddresses` (4) vetted addresses.
- It moves to the next address **only** when the outcome is `not_sent` with reason
  `pre_write_error` and the error is not a local failure (`InvalidHeaders`, `SSLLoadingCerts` or
  `BindIPAddress`: these do not depend on the address, or may not repeat on one of another
  family). Any other outcome, and any local failure, ends the loop (R4). The whole loop stays
  inside the deadline.

## Redirects and TLS

- **No redirects.** The client never follows a redirect (`set_follow_location(false)`). A 3xx is a
  complete response like any other, so it is `definite`, and the caller decides what to do with it.
- **TLS.** The server certificate and host name are verified, against the CA bundle of the
  request's TLS settings (`PreparedRequest::tls`) when it holds one, else against the PEM bundle in
  `TransportConfig::ca_cert_path` when that is set, and otherwise against the operating system trust
  store (httplib's default). Nothing in the server sets `ca_cert_path`. A request's settings can also
  hold key pins, checked in addition to the chain and the host name, and a version floor of TLS 1.2
  (the default) or 1.3. A refusal by the bundle, the host name, a pin or the floor is `not_sent`, and
  settings that cannot be applied are `not_sent` with the reason `local_resource_unavailable`: they are
  never dropped. A request whose settings name a client certificate carries a client identity (our
  certificate chain and its key, built by the caller for that one request), and the two go together or not at
  all: an `https` request with only one of them is refused as invalid. The identity is put on the client's
  TLS context, and one that cannot be put there ends the call `not_sent`. The certificate and key are always
  put on the connection; the vendor receives the certificate only when it asks for one and accepts the key
  type and signature type, and otherwise the request goes without it and the transport does not report that.
  When the vendor refuses our certificate in the first handshake, the refusal comes before any request byte;
  a vendor that asks later, by renegotiating under TLS 1.2, or a refusal under TLS 1.3, can come after the
  request was written, and that outcome is not `not_sent`: the transport classifies it by the rules above, as for any failure after a write. The connection rules and what an operator sees are in
  [outbound connections](outbound-connections.md#tls-trust-settings).
- **Hardened client.** Each client is passed to `harden_outbound_client` right after it is built
  (R1), so the response is never decompressed and its body is bounded by a named `OutboundBodyCap`.

## Token requests

The OAuth token call of a connection that uses `oauth2_client_credentials`
([connections](outbound-connections.md#oauth-20-client-credentials)) goes through this same
transport and the same guard: the destination is the connection's token host and port, vetted under
the public-only policy and the same address rules, every resolved address is judged, a redirect is never followed, the answer
is not decompressed and its body is bounded. The token call adds its own total deadline of 10
seconds. The transport's own outcomes are read as follows: a not-sent, ambiguous or effect-assumed
outcome is a transient token fault, and a complete answer is judged by the token rules (only a
`200` with a usable body is a token; a `3xx` is never followed and is an unusable answer). A token call
carries a body (the form fields) but is not a resource send: it has no send intent and no `attempt`
row.

## Metric

`yuzu_server_outbound_send_outcomes_total{outcome}` counts one outcome per `send` call, not per
address tried. The four `outcome` values are created at 0 when a transport is constructed with a
metrics registry. The server constructs one at start-up for the outbound sender, with its metrics
registry, so the four series are exposed (all 0) and count the sender's sends and the token calls of
OAuth connections; the series stay at 0
until an account holding `OutboundConnection:Write` creates a connection that allows a definition and a local account holding
`OutboundRequest:Execute` submits a request for it. The reason is in the log only, not in a label. See [Prometheus Metrics](user-manual/metrics.md#outbound-transport-metrics).

## The proxy units (no caller)

**No outbound REST engine request goes through a proxy, and the engine has no proxy setting.** Two
units exist and nothing calls them. This section says what each does, so that a caller can rely on
it. The error texts of the settings name `--outbound-proxy` and `--outbound-proxy-credential-file`,
the names reserved for the options.

### The CONNECT exchange (`ProxyTunnel`)

A caller makes one tunnel for one TLS client context and arms it on that context. OpenSSL then runs
the exchange at the start of the handshake, before the first TLS byte is written, so the handshake
that follows runs inside the tunnel.

- **What it writes.** Exactly `CONNECT a:p HTTP/1.1`, `Host: a:p`, an optional `Proxy-Authorization`
  line and the blank line. `a` is written from a parsed IP address, an IPv6 one in brackets, in its
  canonical text. The class takes no host name: a name, brackets, a scope id or a port of 0 give no
  tunnel. The authorization value is `0x20` to `0x7e` bytes only and at most 1,024 of them.
- **What it reads.** One byte per `recv`, up to the first CR LF CR LF (a head that ends in bare LF is never
  complete), so nothing after it is taken from the socket. The head may be 8,192 bytes at most: exactly that many are accepted. The status
  line must be `HTTP/1.0` or `HTTP/1.1`, a space, three digits starting 1 to 5, then a space or CR.
  A 2xx opens the tunnel. No header is read for meaning. `status()` is 0 when no status was read or
  the status line was malformed; after a second session it keeps the first answer.
- **Time.** One deadline bounds the whole exchange. Reads and writes never block; they wait with
  `poll` up to the deadline.
- **The request bytes are wiped** once written or failed, the credential included. The buffer that
  holds the proxy's answer is cleansed when the exchange ends. The module logs nothing.
- **When it fails**, every outcome of the exchange other than a 2xx answer is a fault, and the socket
  the exchange ran on is shut down, never closed (the HTTP library owns it). Three faults are the
  exceptions: `already_hooked` from `arm` (it refused and nothing ran) and `no_socket` (there is no
  descriptor) shut nothing, and `second_session` shuts only the second session's socket. A TLS
  failure after the exchange is not a fault here: the tunnel stays open. The state is one of these
  faults:

| Fault | Meaning |
|---|---|
| `none` | The tunnel is open |
| `not_started` | No handshake has started |
| `already_hooked` | The context already has an info callback, or a data slot could not be made or set |
| `no_socket` | The session has no socket descriptor |
| `write_failed` | The CONNECT could not be written. A proxy that refused and reset the connection before the CONNECT was written also reads as this, with status 0 |
| `read_failed` | The answer could not be read |
| `closed` | The proxy closed before the blank line, or the socket was shut down locally |
| `deadline` | The deadline had passed before a send or read, or while waiting; a failed send or read, or a close, noticed after it also reads as this. A service that is not a proxy and stays silent after a banner ends here too |
| `head_too_large` | No blank line within 8,192 bytes |
| `malformed` | The status line is not of the form above |
| `refused` | A status of three digits starting 1 to 5, outside 2xx, other than 407 (a 1xx included) |
| `sign_in` | The proxy answered 407. Basic is the only scheme the setting offers; a proxy that asks for another ends here |
| `second_session` | A second TLS session started on the same context |

Another thread may shut the socket down but never close it. The exchange then reads `write_failed`,
`closed` or `deadline`, or, if the cut lands after the answer, ends as that answer decides (for
a 2xx: `none`, on a dead socket).

**What a caller must do.**

- Write no request unless the handshake succeeded and the tunnel is open. The tunnel speaks only of
  the exchange.
- Verify the certificate against the target's name with the connection's own trust settings. The proxy
  is not trusted.
- Give the connection up if `arm` returns false.
- Ignore SIGPIPE process-wide: after a fault OpenSSL writes with `write()`, which raises it on a
  socket that was shut down.
- Apply `proxy_sign_in_allowed` to the address it connects to before it passes a credential.
- Connect only to an address that was judged, and judge every address a name resolves to. Judge the
  address it asks the proxy for as well as the proxy's own address.
- Use one tunnel per context, one SSL, one connection and one thread at a time. A second handshake
  on the same SSL does not run the exchange. Do not call `SSL_clear` or `SSL_dup` on that SSL, and do
  not set a per-SSL info callback: it replaces the context's.
- Declare the tunnel before the client, so that it outlives the client.
- Treat a fault as no proof that nothing was sent: a second session on the context can set one
  after a request was written. The caller's own record of the write decides.

### The setting (`OutboundProxy`)

`OutboundProxy::make(host_port, credential)` checks one proxy and returns an immutable value, or a
fixed error text that holds no byte of either argument. It judges the shape only; the address is not
judged, so a loopback or link-local proxy parses. A caller must judge every resolved address.

- **`HOST:PORT`** accepts a DNS name, an IPv4 address in canonical form or an IPv6 address in
  brackets, then `:` and a port from 1 to 65535 with no leading zero. A name has labels of 1 to 63
  letters, digits, `-` or `_`, no label starting or ending with `-`, at most 253 bytes, no trailing
  dot, and a last label that is not all digits. The text is lower-cased and at most 300 bytes.
- **The address** is kept as `host:port` or `[v6]:port`, lower case, and is safe to log. An IPv6
  address keeps its brackets there; `proxy_sign_in_allowed` takes it without them. An IPv6 text is
  checked, not normalised, so the kept text is the lower-cased input: do not compare addresses with
  it.
- **It refuses** a scheme, a path, a query, user information, a space, a control byte, a byte above
  `0x7e`, an IPv6 address without brackets or with a zone id, an IPv4 address in brackets, a missing
  or empty port, and any number-like spelling the system resolver would read as an address
  (`0x7f.0x1`, `0xa9fea9fe`, `127.0.0.0x1`, `2130706433`, `127.1`, `010.0.0.1`).
- **No lookup.** The check does no DNS and no file or socket I/O. For a host name it calls
  `getaddrinfo` with `AI_NUMERICHOST`, which reads the text and resolves nothing. An allocation
  failure reads as a bad address.
- **The credential** is empty (no sign-in) or `user:password`. The user is not empty and ends at the
  first colon; the password may hold colons and may be empty. Every byte is `0x20` to `0x7e`, and
  there are at most 762, so that `Basic <base64>` fits the 1,024 bytes of the authorization limit. A
  longer one gets the error "holds a credential longer than 762 bytes".
- **The credential is wiped, within limits.** `make` zeroes the caller's string, its whole capacity,
  and clears it, whether it succeeds or refuses, so the string is empty afterwards: a caller reads
  it again for each call. Copies made before the call, including those a string left behind when it
  grew, are the caller's to wipe. The value keeps only the finished header, in a wiping buffer, and
  `authorization()` gives a fresh copy for each attempt.

### Where a sign-in may go

The proxy reads `Proxy-Authorization` in clear. `proxy_sign_in_allowed(address)` answers true only
for one IP address that is an IPv4 address in 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16, an IPv4-
mapped one of those, or an IPv6 address in fc00::/7, except the cloud metadata addresses the server's
address classifier refuses. It answers false for everything else: a name, a text with a port or
brackets, loopback, link-local, carrier-grade NAT, public addresses, and translated forms of private
addresses (NAT64, 6to4, IPv4-compatible). One limit: an IPv4-embedding (NAT64) prefix chosen inside
fc00::/7 counts as private.

It is not a destination rule: it only narrows. The connect check belongs in a `DestinationPolicy` tier in
`outbound_destination_guard.hpp`. A caller must apply `proxy_sign_in_allowed` to every address the
proxy's name resolves to before it sends a sign-in.

## Known limits

- **Reset on clean TLS successes (R8).** cpp-httplib 0.59.0 shuts down both directions of the socket
  before it closes it. Late data from the peer, such as the server's own TLS `close_notify`, then
  draws a TCP reset from the kernel, even when the close guard chose an orderly close. This affects
  how the connection ends, not the outcome. The transport accepts it and records it as a note on the
  release reason (`rst_after_clean`). The outcome is unchanged. The library is not patched.
- **No real-network measurement (R10).** The spike ran on loopback only. How often the orderly close
  succeeds, and how often the reset above happens, under real network delay (netem) is not measured
  yet. That is deferred hardening work.
- **`definite` is about delivery to the host, not processing.** See R12 above.
- **Two risks are untested against real services (R11).** The empty `Expect:` header that keeps
  `Expect: 100-continue` off was tested only against the spike's test servers, not yet against real
  vendor endpoints. A request with a body can stall for about 40 ms from Nagle and delayed ACK.
  `set_tcp_nodelay` is set from the transport's configuration, and its effect is still to be
  measured.
- **Linux only (ADR-0035).**

Out of scope for this transport: building a client identity (the caller does that), sending through a
proxy (the CONNECT exchange exists as a unit with no caller, see
[The proxy units](#the-proxy-units-no-caller)), retries above the address loop, queueing and
credentials. (The token source above it holds a connection's access token; the transport sees only the
header the caller built.)
