# Outbound HTTP transport: outcome semantics

Developer reference for `OutboundTransport` (namespace `yuzu::server::outbound`), the server's
transport for one outbound HTTP or HTTPS request. It is an internal building block for the later
outbound REST engine. No call site uses it yet, and operators cannot configure it.

The code lives in `server/core/src/`:

| File | Holds |
|---|---|
| `outbound_send_outcome.hpp` | `SendOutcome`, `OutcomeReason`, `SendFacts` and `classify`. Pure, no I/O |
| `outbound_close_guard.hpp` | `CloseGuard`, which decides how the socket is released |
| `outbound_transport.hpp`, `outbound_transport.cpp` | `OutboundTransport` and `HttplibOutboundTransport` |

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
| `Definite` | `definite` | Every request byte reached the server host, and a complete response came back (status line, headers, and a body within the cap). Any status, including a non-2xx early answer | Read the response and decide |
| `EffectAssumed` | `effect_assumed` | The server answered 2xx, but the response body could not be used (over the cap, truncated, or the read failed) | Treat the request as having taken effect |

### `not_sent`: the header-writer rule

`not_sent` is the only outcome after which a resend is safe, so it has the strictest rule. The
transport reports it in only these cases:

- the destination check refused the URL, could not resolve the name, or its resolver pool was
  full (`destination_refused`, `destination_unresolved`, `destination_resolver_busy`). No client
  object is built;
- the deadline ran out during the destination check, before any client object was built
  (`deadline_before_connect`);
- the call failed with an allow-listed pre-write error **and** the request's header writer never
  fired (`pre_write_error`).

The second condition is the rule that matters. The header writer is the httplib hook that runs
when the request starts to be written. The transport sets a flag on entry to it. If the flag is
set, some request bytes may have left, so the outcome cannot be `not_sent`, whatever the error
says. The spike calls this signal C5. Across all three spike stages, C5 never said `not_sent` when
the packet capture showed request bytes.

The allow-list of pre-write errors is closed. A change to it needs review. It is exactly these
`httplib::Error` values: `Connection`, `ConnectionTimeout`, `BindIPAddress`, `SSLConnection`,
`SSLServerVerification`, `SSLServerHostnameVerification`, `SSLLoadingCerts`, `InvalidHeaders`.
Any other error is `ambiguous` (`error_not_allow_listed`), with or without the header writer. An
allow-listed error after the header writer fired is also `ambiguous`
(`error_after_header_writer`).

A bare `Connection` or `ConnectionTimeout` error is not enough on its own. httplib can reconnect
inside one `send`, and the second connect can fail with a connect-class error after the first
connection already carried request bytes. The close guard stops that resend: the transport tells
the guard on entry to the header writer, before any byte is written, and from then on the guard
refuses every socket it is offered (a socket the library opens to retry cannot connect). The
transport has no refusal path of its own. That refused connect reads as `ambiguous`
(`reconnect_refused`), never `not_sent`. The spike calls this mitigation M4. `Expect:
100-continue` (M3) is the tested fallback, not used.

### `ambiguous`

The reasons are:

| Reason | When |
|---|---|
| `error_after_header_writer` | Any error once the header writer fired, allow-listed ones included |
| `reconnect_refused` | The close guard refused a reconnect after the header writer fired (M4) |
| `error_not_allow_listed` | An error outside the allow-list, such as a read, write or cancel error, or a read that returned no final status (below 200: an interim 1xx is never final) |
| `deadline_exceeded` | The deadline ended the call after the first connect began |
| `final_before_body` | A 2xx final answer arrived with 0 body bytes written (see below) |
| `final_mid_body` | A 2xx final answer arrived with some, but not all, body bytes written and acknowledged |

### `definite` does not mean the server acted on the body (R12)

`definite` means "every request byte reached the server host and a complete response came back".
It does not mean "the server read the body" or "the server acted on it".

The reason is a case no client can detect. With `Expect` off and a body that fits the server's TCP
receive window, the server's kernel can acknowledge every byte, and the server application can
answer 2xx without reading the body. The client sees a body that was fully written and
acknowledged, and a complete 2xx. It records `definite`. A TCP acknowledgement only says the server
host's kernel received the bytes.

So do not use `definite` as proof that the server processed the request. Anything stronger must
come from the destination's response, for example a returned record id, read by the caller.

### A 2xx before the body was fully written is `ambiguous` (T9e)

A 2xx final answer that arrives before the request body was fully written and acknowledged gives
`ambiguous`, never `definite`. The reason is `final_before_body` when 0 body bytes had been
written, and `final_mid_body` otherwise.

- "Fully written" means the whole body was handed to the library **and** the unacknowledged
  payload was 0 when the final answer arrived.
- A zero-length body counts as fully written.
- A failure after a 2xx with the body fully written stays `effect_assumed`.
- A non-2xx early answer (for example 413 or 417) is not affected by this rule.

The transport samples the acknowledgement state when the final answer arrives. It does this in
`response_handler`, and through `set_logger` for the responses where `response_handler` does not
run (204, and any answer to `HEAD`). The logger hook chains to any logger already set and never
replaces it (R9).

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
  a complete response on such a socket stays `definite`, and the release is abortive with the
  reason `ABORT_NOT_MARKED`. The state used is the one the sample read, before the library closed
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
start of the call (R3). A watchdog cuts the connection at the deadline. Every path returns by the
deadline plus 500 ms.

If the deadline has already passed when `send` is called, the outcome is `not_sent`
(`deadline_before_connect`).

## Addresses and destinations

- The destination is vetted by `vet_delivery_destination`, the server's outbound destination guard,
  with the policy the caller passes. There is no default policy.
- The transport tries at most `kMaxDeliveryConnectAddresses` (4) vetted addresses.
- It moves to the next address **only** when the outcome is `not_sent` with reason
  `pre_write_error`. Any other outcome ends the loop (R4). The whole loop stays inside the deadline.

## Redirects and TLS

- **No redirects.** The client never follows a redirect (`set_follow_location(false)`). A 3xx is a
  complete response like any other, so it is `definite`, and the caller decides what to do with it.
- **TLS.** The server certificate and host name are verified, with the same CA bundle as the
  server's other outbound clients. TLS 1.2 is the lowest version accepted.
- **Hardened client.** Each client is passed to `harden_outbound_client` right after it is built
  (R1), so the response is never decompressed and its body is bounded by a named `OutboundBodyCap`.

## Metric

`yuzu_server_outbound_send_outcomes_total{outcome}` counts one outcome per `send` call, not per
address tried. The four `outcome` values are created at 0 when a transport is constructed with a
metrics registry; nothing in the server constructs one yet, so a running server does not expose
the metric today. The reason is in the log only, not in a label. See [Prometheus Metrics](user-manual/metrics.md#outbound-transport-metrics).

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

Out of scope for this transport: client certificates, a CONNECT proxy, retries above the address
loop, queueing and credentials.
