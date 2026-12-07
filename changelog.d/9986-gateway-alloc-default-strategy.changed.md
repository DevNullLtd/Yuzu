- **Gateway: binary and ETS allocators back on the Erlang VM's default strategy.** The
  gateway's `vm.args` no longer sets `+MBas aobf` and `+MEas aobf` (`+MBlmbcs 512` and
  the idle-memory and busy-wait flags are unchanged). The `aobf` strategy also turned
  off carrier abandoning, the likely reason memory the binary and ETS allocators grew
  during a reconnect storm was kept afterwards. In a three-run comparison at 5,000 TLS
  agents on one host (a development build using the kTLS transport; the release's own
  TLS transport, the Alpine image and command fan-out bursts were not measured), memory
  two minutes after a full drop and reconnect went from about 10% above its pre-storm
  level to level with it; peak memory during the storm, idle memory and reconnect time
  did not change measurably, and idle CPU stayed within run-to-run spread. The
  20,000-agent post-storm figure was not judged. These are single-host figures, not
  sizing figures. A deployment that replaces `vm.args` with its own copy keeps whatever
  that copy sets. See `docs/user-manual/gateway.md`, "What a pass cannot return", and
  `docs/user-manual/upgrading.md`.
