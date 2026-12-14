- **An internal outbound HTTP transport for the server, not yet used by any feature (#9380).**
  `OutboundTransport` sends one prepared HTTP or HTTPS request and reports one of four
  outcomes: `not_sent`, `ambiguous`, `definite` or `effect_assumed`. It says `not_sent` only
  when no request byte could have left, so a caller can retry safely on that outcome and on no
  other. `definite` means a complete response came back; for a 2xx answer it also means every
  request byte was acknowledged by the server host, while a non-2xx answer can come with request
  bytes still unacknowledged. It never means the server acted on the body. A 2xx answer that arrives before
  the request body was fully written and acknowledged is `ambiguous`. Each call has one total
  deadline, which includes the destination check and its name lookup; no request head is written
  once it has been reached (a watchdog covers a deadline that passes later). A response whose
  `Transfer-Encoding` has a final coding other than `chunked` and that also carries a
  `Content-Length` is never reported as complete. The transport vets the
  destination with the existing outbound destination guard, connects only to the vetted
  address, never follows a redirect, and verifies the server certificate with TLS 1.2 as the
  lowest version. It is Linux only, like the rest of the server (ADR-0035). No existing
  delivery path uses it yet and operators cannot configure it. A new counter,
  `yuzu_server_outbound_send_outcomes_total{outcome}`, is created at 0 for all four outcomes
  when an `OutboundTransport` is constructed with a metrics registry. Nothing in the server
  constructs one yet, so a running server does not expose this metric today. The design and its
  known limits are in `docs/outbound-transport.md`.
