- **Gateway: kernel TLS on the agent listener (`tls => #{ktls => true}`), off by
  default.** OpenSSL runs the agent listener's TLS 1.2 handshake in a NIF, hands
  the session keys to the Linux kernel (kernel TLS) and frees its own state, so the
  gateway keeps no TLS library state and no `ssl` processes per agent connection
  after the handshake. A witnessing listener (`witness_client_cert`) keeps its
  behaviour: the client certificate is requested, never required or judged, its
  key possession is still checked, and it is forwarded to the server as before.
  The listener refuses to start, never falling back to OTP `ssl`, when the NIF is
  not built, the kernel has no `tls` module, the map is mutual TLS, the listener
  routes the management service, or `ciphers` has no AES-256-GCM suite. The
  gateway images build the NIF (the Alpine builder gains `build-base`,
  `openssl-dev` and `linux-headers`); a host build needs the OpenSSL 3 headers.
  See `docs/user-manual/gateway.md`, "Kernel TLS on the agent listener".
