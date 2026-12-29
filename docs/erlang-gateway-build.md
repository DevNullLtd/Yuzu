# Erlang Gateway — Build & Quality

The gateway (`gateway/`) is a standalone rebar3 project. It compiles independently from the C++ codebase.

> Routed out of `CLAUDE.md`. The `gateway-erlang` agent loads this doc on any `gateway/` or `*.erl` change. For routine runs, prefer the `/gateway-eunit` and `/gateway-dialyzer` skills — they bundle the toolchain activation, the `--dir` flag, and result interpretation.

## Build & verify commands
```bash
cd gateway
rebar3 compile                               # compile
rebar3 eunit --dir apps/yuzu_gw/test         # unit tests (count changes often; a clean run's summary line reports it)
rebar3 dialyzer                              # type analysis — must be warning-free
rebar3 xref                                  # calls to undefined or deprecated functions
rebar3 ct --dir apps/yuzu_gw/test/ct --suite <name>  # Common Test (ct does not recurse: --dir apps/yuzu_gw/test finds no suites)
bash scripts/check-proto-codegen.sh          # F-3 (#1243): committed *_pb.erl in sync with priv/proto
```

**Gateway image builder and OTP (WP15).** `deploy/docker/Dockerfile.gateway` builds on `hexpm/erlang:28.5.0.8-alpine-3.23.8`, pinned by its multi-arch index digest, so the image ships Erlang/OTP 28.5.0.8 (the release bundles the builder's ERTS, `include_erts`). The hexpm image carries no rebar3: the deps stage adds rebar3 3.27.3 from its GitHub release asset with BuildKit's `ADD --checksum=sha256:...` (the build fails on a mismatch) and checks `rebar3 version`; the Dockerfile records the provenance check (`cosign verify-blob-attestation` against the release's `rebar3.sigstore`). The runtime stage stays `alpine:3.23` (3.23.8), the builder's Alpine release, which the abi-guard requires (#2150). The CI and release eunit, dialyzer and tarball jobs install OTP and rebar3 separately (setup-beam `otp-version: '28'`, the latest 28.x, and `rebar3-version: '3.24'`; macOS pins OTP 28.5.0.7 and rebar3 3.24.0), so those jobs are not pinned to the image's OTP patch and use another rebar3. Building the image needs github.com (the rebar3 download) as well as Docker Hub and Hex; when that download fails the build fails.

**Gateway image platforms (#6711).** `deploy/docker/Dockerfile.gateway` builds for `linux/amd64` only, the one platform the release builds, publishes and tests; the deps stage refuses any other `TARGETARCH` up front. The upstream `erlang:28-alpine` index it was built on before WP15 was mixed (amd64 on Alpine 3.23, arm64 on 3.24), which first set this restriction; the hexpm index builds every platform on Alpine 3.23.8, so adding a platform now needs a build-and-boot check of that platform rather than a different builder. The supported list is the `# yuzu:gateway-platforms` marker in the Dockerfile; `scripts/ci/check-gateway-base-index.py` (run in `docker-healthcheck-invariants.yml`, fixture-tested by `tests/test_gateway_base_index.py`) fails when a listed platform's entry in the pinned index is not shown as built on the runtime stage's Alpine release, or when the builder tag names another Alpine release. Its evidence is the entry's `org.opencontainers.image.base.name` annotation when the publisher sets one, otherwise the first history entry of the entry's image config (`ADD alpine-minirootfs-<X.Y.Z>-<arch>.tar.gz /`, which the hexpm images record), each body hashed against the digest that names it; the build's abi-guard remains the build-time check. It exits 1 on a mismatch, 2 when the registry is unreadable and 3 on an input it does not understand. The check covers the platforms on the marker line only: the others are reported as notes, not failures.

`apps/yuzu_gw/test/ct` includes `yuzu_gw_scale_SUITE`, which starts the gateway, a fake server and a load generator as separate nodes and runs 500 simulated agents through seven scenarios (about 1 min of the CT run with the PR #5695 fixes); see `docs/testing/gateway-scale-tests.md` for the 5,000 and 25,000 sizes and the `gate` group.

**Memory per idle agent connection.** The same suite's on-demand `idle_memory` case (not in the default run or CI) measures the gateway's marginal bytes per idle connection over TLS and plaintext, with real-shaped registrations, heartbeats and fleet snapshots, at N = 0 / 1k / 5k / 10k: run `scripts/test/gateway-idle-mem.sh` from the repo root (about 45 minutes). Linux is the platform the per-connection budget is judged on. What it reports, its settings and the ceiling file: `docs/testing/gateway-scale-tests.md`, "Idle memory per connection".

**TLS test legs and `YUZU_REQUIRE_TLS_TESTS`.** Gateway TLS fixtures mint
throwaway certificates with the `openssl` CLI in a private `0700` directory.
The shared `yuzu_gw_authz_tests` fixture selects the first nonempty `TMPDIR`,
`TEMP` or `TMP`, falling back to Erlang's user-cache directory for `yuzu_test`.
An unavailable or failing `openssl` makes its consumers call
`yuzu_gw_authz_tests:certs_unavailable/2`: by default they contribute no TLS tests
and print `SKIPPED <module>: openssl certificates unavailable: ...`.
`YUZU_REQUIRE_TLS_TESTS=1` instead produces a failing test. This includes the
management-pin watcher and TLS-file diagnostics as well as the authentication,
identity, CRL-source and wire suites; a successful test count never represents a
missing-certificate test body as executed. Set the variable on machines expected
to provide `openssl`. The `linux` job of `ci.yml` requires it; local users must
opt in explicitly.

**Proto codegen drift (`check-proto-codegen.sh`).** The gateway carries its own gpb-generated `apps/yuzu_gw/src/*_pb.erl` (separate from the server's protoc output). gpb modules are self-contained: change a `.proto` field but forget to regenerate and the gateway silently drops that field in transit (the PR5 enrollment-CSR field-drop bug). The guard regenerates with rebar.config's own pinned `gpb_opts` (read via `file:consult`, so it cannot drift from the build) into a temp dir and byte-diffs against the committed modules. It runs after `rebar3 compile` (needs `_build/gpb`) and is wired into the release workflow's gateway job. gpb is version-pinned (4.21.7) + `target_erlang_version` fixed, so the output is deterministic. To fix a drift failure: regenerate the modules and commit them.

**Always run `rebar3 dialyzer` after any Erlang change.** Compilation succeeding is not enough — dialyzer catches type violations, dead code, and missing dependencies that the compiler silently accepts. The project uses `warnings_as_errors` for compile but dialyzer warnings are separate. `meson test --suite gateway` does **not** run it: the entries `gateway dialyzer` and `gateway xref` are in suite `trial` for now, and CI does not fail on them (`docs/ci-architecture.md`, "Tests on trial"). `meson test --suite gateway --suite trial` runs both analyses beside the EUnit shards and `gateway ct`, and keeps the native EUnit XML and Common Test HTML in `meson-logs/gateway-*`.

**`--dir apps/yuzu_gw/test` is mandatory on `rebar3 eunit`**, not optional. Without it, rebar3 3.27 intersects discovered test modules against the `src/`-derived `modules` list in `yuzu_gw.app` and rejects every orphan test module (`*_tests` without a 1:1 src counterpart, every `*_SUITE` file, helpers) with `Module X not found in project` before running a single test. Tracked as **#337**; `scripts/run-tests.sh erlang-unit` already applies the workaround, but if you invoke rebar3 directly you must pass the flag yourself.

**`rebar3 eunit --module X` does NOT give you test isolation.** It runs the full `--dir` phase first, then the module filter, **in the same BEAM VM**. The second run inherits polluted state — meck mocks, registered names, leaked processes, send_after timers — from the first, so a passing filtered run does not prove the test is order-independent, and a failing filtered run may be failing because of pollution rather than the test itself. For real isolation, `rm -rf gateway/_build/test` between runs (forces a fresh BEAM) or drop into `erl -pa _build/test/lib/yuzu_gw/ebin -pa _build/test/lib/*/ebin` and call test functions directly. This gotcha wasted meaningful debugging time on #336.

## The malloc_trim NIF

The simpler of the gateway's two NIFs is `apps/yuzu_gw/c_src/yuzu_gw_mem_trim_nif.c` (the other is the kTLS NIF below): one function, `malloc_trim(0)`, with no input, no state and no allocation, which `yuzu_gw_mem_reclaim` calls after a memory-reclaim pass (operator description: `docs/user-manual/gateway.md`, "Giving memory back after a drop").

- **Where it is built.** `apps/yuzu_gw/rebar.config` has a `pre_hooks` entry keyed `"-linux-gnu-"`. rebar3 matches that as a regex against the Erlang target (`<otp>-<system_architecture>-<wordsize>`, e.g. `28.5.0.2-x86_64-pc-linux-gnu-64`), so the hook runs on glibc Linux and not on Alpine/musl (`-linux-musl-`), macOS (`-apple-darwin`) or Windows (`win32`). No Docker, Meson or CI change: the glibc builders (`Dockerfile.gateway.chisel`, `Dockerfile.ci-gateway`, the Meson `.gateway_built` target on Linux, `release.yml`'s gateway job) all have a C compiler, and the Alpine builder, macOS and Windows never need one. The `.so` lands in `apps/yuzu_gw/priv/` (gitignored, kept out of Docker contexts by `.dockerignore`) and ships in the release's `lib/yuzu_gw-*/priv`.
- **It fails hard on glibc Linux.** The hook runs `c_src/build_mem_trim_nif.sh`, which fails `rebar3 compile` when no compiler is found (`CC` overrides it): a soft skip would ship a `.deb`, `.rpm` or chiselled image without the trim and nobody would notice. `yuzu_gw_mem_trim_tests:loaded_exactly_on_glibc_linux_test/0` fails on a glibc Linux eunit run whose NIF did not load. The script writes to a temporary name and renames, so the parallel Meson eunit shards (one rebar3 each, one shared `priv/`) never load a half-written file.
- **A hook command runs only its first command.** rebar3 cut `"a && b"` and `"a; b"` to `a` (checked 2026-10-29 on rebar3 3.27.0), which is why the hook calls a script rather than an inline `mkdir ... && cc ...`.
- **Loading is optional.** `yuzu_gw_mem_trim`'s `-on_load` always returns `ok`, so a missing or unloadable `.so` never stops the module (or, in an embedded release, the boot); `malloc_trim/0` then raises `error:nif_not_loaded`, which the reclaim pass turns into "garbage collection only" with one notice line.
- **Why not `port_compiler` or a Makefile.** `pc` would be a new Hex plugin (supply-chain review, a pin, a PLT interaction) for one file; a Makefile adds a `make` requirement. A compiler alone is enough.
- **Memory safety.** The C gets `cpp-safety` review. It was built once with `-fsanitize=address,undefined` and loaded into a BEAM with the sanitizer runtimes preloaded (gcc 14.2, Debian, 2026-10-29: 8,000 calls from four processes while eight others churned the heap, no report). It is not fuzzed: there is no input to fuzz (arity 0). Gateway C that handles peer input would need fuzzing as well; this function handles none.

## The kTLS NIF

`apps/yuzu_gw/c_src/yuzu_gw_ktls_nif.c` runs the server side of the agent listener's TLS handshake in OpenSSL over memory BIOs, derives the traffic keys, programs kernel TLS on the socket and frees OpenSSL, for a listener with `tls => #{ktls => true}` (operator description: `docs/user-manual/gateway.md`, "Kernel TLS on the agent listener"). Erlang (`yuzu_gw_ktls`) does all socket I/O and hands it one TLS record at a time; the NIF never reads or writes the socket and no secret becomes an Erlang term. Unlike the malloc_trim NIF it parses bytes from unauthenticated peers.

- **Where it is built.** A second `pre_hooks` entry keyed `"-linux-"` (glibc AND musl) runs `c_src/build_ktls_nif.sh`. It needs a C compiler, `<linux/tls.h>` and OpenSSL 3 headers, links `-lssl -lcrypto` (`pkg-config openssl` when present) and builds with `-D_FORTIFY_SOURCE=2 -fstack-protector-strong -Wl,-z,relro,-z,now`. The Alpine builder of `Dockerfile.gateway` installs `build-base openssl-dev linux-headers` for it; the Debian `erlang:28` builders (`Dockerfile.gateway.chisel`, `Dockerfile.ci-gateway`) already carry them.
- **Missing headers skip, unless required.** Without the headers the script prints a NOTICE and builds nothing, and a `ktls => true` listener then refuses to start (`ktls_nif_not_loaded`): nothing falls back to OTP ssl, so the absence is loud where it matters. `YUZU_GW_KTLS_NIF=required` (set by both gateway Dockerfiles) turns the skip into a build failure; `YUZU_GW_KTLS_NIF=disabled` (set by the release workflow's package build) builds no NIF whatever the host has; any other value fails the build. With the headers present, a compile error always fails the build. macOS and Windows never run the hook.
- **Loading is optional.** As for the malloc_trim NIF: `-on_load` always returns `ok`, `yuzu_gw_ktls_nif:loaded/0` reports the outcome. `yuzu_gw_ktls_tests:built_nif_loads_test/0` fails when a `.so` is in `priv/` but does not load.
- **The live tests need the kernel.** `yuzu_gw_ktls_tests` runs the witness, one-way and PROXY-protocol listeners over real kernel TLS only when the NIF is loaded and the kernel takes `TCP_ULP "tls"` (the `tls` module loaded; a container needs it loaded on the host, or `--privileged`); otherwise they are skipped with a line on stdout, and `YUZU_REQUIRE_KTLS_TESTS=1` makes the skip a failure. No CI leg is set up to run them yet (nothing sets `YUZU_REQUIRE_KTLS_TESTS`): a real-kernel job on Big Tam is deferred to wave 2 (`docs/ci-architecture.md`, "Gateway kTLS fuzzing").
- **Fuzzing.** `c_src/fuzz/ktls_fuzz.c` is a libFuzzer harness over the handshake core (the NIF built with `-DKTLS_FUZZ`, no erl_nif glue): MODE 1 feeds raw peer bytes cut into records exactly as `yuzu_gw_ktls:recv_record/2` cuts them; MODE 2 drives a real OpenSSL client through memory and mutates its records, reaching key exchange, Finished, key derivation and the witnessing (client certificate) path. `seedgen.c` writes MODE 1 seeds from complete handshakes; `corpus_runner.c` replays a corpus for gcov line coverage. Build lines are in each file's header (clang, `-fsanitize=fuzzer,address,undefined`). `scripts/ci/gateway-ktls-fuzz.sh <seconds> <work-dir>` builds both modes and seedgen under ASan + UBSan (UBSan non-recovering, LSan on), runs the two modes side by side, fails on any crash, leak, sanitizer report or timeout and on a hollow run (no runs, or a client run that completed no handshake), then merge-minimises the corpus. CI runs it from `.github/workflows/gateway-ktls-fuzz.yml` (see `docs/ci-architecture.md`, "Gateway kTLS fuzzing"); by hand it needs clang with libFuzzer, OpenSSL 3 headers and `<linux/tls.h>` (an `ubuntu:24.04` container with `clang-18 llvm-18 libclang-rt-18-dev libssl-dev linux-libc-dev openssl pkg-config` works).

## The gRPC layer and how listeners are started

The gateway contains no grpcbox (nor chatterbox, hpack, acceptor_pool or gproc): its two listeners (agent, management) are its own thin gRPC layer over Cowboy/Ranch, and its connection to the server is its own unary gRPC client over gun, in `gateway/apps/yuzu_gw/src/`:

| Module | Role |
|---|---|
| `yuzu_grpc_listener` | One Ranch listener per `{yuzu_gw, grpc_listeners}` entry; a `gen_server` a supervisor starts. Its header documents every entry key. |
| `yuzu_grpc_stream_h` | The only Cowboy stream handler: runs the `auth_fun`, resolves the caller's address, routes the call, spawns the runner. |
| `yuzu_grpc_origin` | Which address a call is attributed to (`transport` / `proxy_protocol` / `forwarded_for`); pure. |
| `yuzu_grpc_route`, `yuzu_grpc_runner`, `yuzu_grpc_stream`, `yuzu_grpc_frame`, `yuzu_grpc` | Route table from the proto modules, handler runner (unary, server-streaming, bidi; any non-gRPC-error failure is `INTERNAL`), the stream API (`yuzu_grpc_stream:send(Stream, Message)`, stream first), message framing, and the ctx accessors (`peer/1`, `origin/1`, `peer_cert/1`, `conn_pid/1`). |
| `yuzu_grpc_client`, `yuzu_grpc_client_channel`, `yuzu_grpc_client_config` | The upstream (gateway-to-server) client, unary only: `yuzu_grpc_client:unary/5` makes one call over a connection `yuzu_grpc_client_channel:pick/2` hands it; the channel (one `gen_server` per `{yuzu_gw, upstream_client}` channel, a child of `yuzu_gw_sup` ahead of `yuzu_gw_upstream`) owns a pool of gun HTTP/2 connections per endpoint and reopens them with 100 ms to 5 s jittered backoff; `yuzu_grpc_client_config` parses the channels and applies the `upstream_tcp_nodelay` default. |

Listeners are the **last children** of `yuzu_gw_sup`, one `yuzu_grpc_listener` child spec per entry, so nothing is served before the registry, router and agent supervisor exist and a listener that cannot bind stops the tree. `yuzu_gw_app` validates every entry (and refuses a leftover `{grpcbox, [{servers, ...}]}` or `{grpcbox, [{client, ...}]}` block, and a gateway with no `default_channel` in `{yuzu_gw, upstream_client}` unless `{allow_no_upstream, true}`) before the supervisor starts. `YUZU_GW_AGENT_PORT` / `YUZU_GW_MGMT_PORT` rewrite the matching entry's port. The operator-facing description is in `docs/user-manual/gateway.md`, "gRPC listeners".

The upstream client is `yuzu_grpc_client` over gun, configured by `{yuzu_gw, [{upstream_client, ...}]}` (operator description in `docs/user-manual/gateway.md`, "The upstream client"). The vendored, patched grpcbox (`gateway/_checkouts/grpcbox`, `grpcbox.yuzu.patch`), `scripts/verify-vendored-grpcbox.sh`, the CI and release "Verify vendored grpcbox integrity" steps and the `grpcbox_plugin` rebar3 plugin are gone, and `rebar.lock` holds no grpcbox, chatterbox, hpack, acceptor_pool or gproc. The direct dependencies are cowboy (listeners), gun (upstream client), cowlib (pinned explicitly so the lock cannot resolve a cowlib below 2.22.0; see `docs/dependency-updates.md`), ctx (the gRPC layer's request-context type), gpb, telemetry, prometheus, prometheus_httpd and recon. The test clients are `yuzu_gw_test_client` (unary, server-streaming and bidirectional calls over the same channel module; it exists for the wire tests and is not in the release) and `yuzu_gw_test_listener:client_channel/2`.

**Test helpers** (in `apps/yuzu_gw/test/`). Tests start listeners through `yuzu_gw_test_listener:start/1` (a `grpc_listeners` entry on a probed free loopback port, returns `{Port, Pid}`) and talk to them through `yuzu_gw_test_listener:client_channel/2` or `yuzu_grpc_wire_tests:client_chan/4`; do not write another `start_listener`/`probe_free_port`. `yuzu_gw_test_relay` is a plain TCP splice that writes a fixed header first (a PROXY protocol header, as an F5 iRule or HAProxy `send-proxy-v2` would) and then copies bytes both ways, so TLS and the client certificate pass through it untouched; use it for the `proxy_protocol` origin tests (`yuzu_grpc_origin_wire_tests` makes real calls through it and through a `forwarded_for` listener and reads the origin the handler sees, and `yuzu_grpc_origin_tests` covers the pure resolution). A wire test never waits on a sleep: it waits on a message, a monitor, a telemetry event or a stub counter.

**The compose wizard's gateway config is checked from both sides without either toolchain on the other's runner.** The wizard (`tools/compose-wizard/`) embeds a gateway `sys.config` in the compose files it generates, where nothing parses it until a container boots. Two golden files hold exactly that block for the plaintext and operator-TLS modes: `tests/fixtures/compose-wizard/gateway-sys.config.plaintext` and `.operator`. `tests/test_compose_wizard.py` (run by `docs-lint.yml`, which has Node and no Erlang) regenerates the block with the wizard and requires it to equal the golden file byte for byte. `yuzu_gw_config_posture_tests:wizard_golden_configs_test_` (run in the gateway eunit leg, which has Erlang and no Node) feeds the same files through `file:consult`, `yuzu_gw_app:evaluate_listeners/1` and `evaluate_mgmt_posture/3`; a missing golden file fails and does not skip. After an intended wizard change, regenerate the goldens with `python3 tests/test_compose_wizard.py --regenerate-gateway-goldens` (needs `node` on `PATH`) and review the diff. The two goldens are byte-identical today because the wizard does not emit a TLS gateway yet (it refuses a gateway together with TLS, and the gateway block it does emit is plaintext in both cases); the operator golden will diverge from the plaintext one when the wizard does.

## Toolchain activation (Erlang on PATH)

**Meson resolves the gateway's Erlang/OTP itself, at configure time.** No
activation step is needed for a Meson/Ninja build: `meson setup` runs
`scripts/erlang_toolchain.py find-otp`, which searches the `erl` already on
PATH, kerl (its installs are found whether or not the `kerl` command is on
PATH), asdf, mise, Homebrew (`erlang@28` before `erlang`), common Linux
prefixes and the Windows installer directories, and accepts an install only if
the OTP_VERSION of its LIVE release passes the pin (with several `releases/<n>/`
left by installing one major over another, the live one is the release named in
`releases/start_erl.data`). Selection: an explicit `YUZU_OTP_BIN` must itself
match, or configure skips the gateway with the WARNING (an error under
`-Drequire_gateway=true`); otherwise the `erl` already on PATH wins when it
matches (it is your active choice); otherwise the highest matching release
found. `C:\Erlang` is never searched on Windows: any user can create it, and
the CI runners build as SYSTEM. The resolved `bin/` reaches the
gateway build and both gateway tests as `YUZU_OTP_BIN`, which the wrappers put
first on PATH, so `ninja` alone builds with the right OTP even when a newer
one (Homebrew `erlang` 29) is first in the shell. The configure summary names
what it chose: `Erlang gateway: enabled, Erlang/OTP 28.4 (kerl) at ...`, and
the end-of-configure Components summary repeats it (or `SKIPPED (...)`).

**The pin is a floor within the major: OTP 28.4 or any later 28.x.** It is
`DEFAULT_OTP_VERSION` in `scripts/erlang_toolchain.py`, the single source
for Meson, the wrappers and `ensure-erlang.sh`. It accepts every pinned
toolchain today (the Windows runner contract's 28.4.2, the macOS CI download's
28.5.0.7, setup-beam's latest 28.x) and refuses 28.3 and earlier and any 29.x:
moving to a new major is a deliberate migration. There is no Meson option for
it, for the same branch-shared-build-dir reason as `require_gateway`. To see
every install the resolver found and why it chose (or refused) each:

```bash
python3 scripts/erlang_toolchain.py find-otp
```

If `rebar3` is present but no install passes the pin, configure prints
`WARNING: Erlang gateway: SKIPPED.` with that inventory and continues without
the gateway; `-Drequire_gateway=true` turns that into a configure error. A
crash inside the resolver is always a configure error, never a skip. An OTP
installed after configure is picked up on the next reconfigure; if the OTP
Meson resolved is removed or replaced after configure, the gateway build stops
with "...reconfigure the build" rather than falling back to another `erl`.

**Overriding the choice.** Both overrides are read at **configure** time and
baked into the build: configure passes the resolved `YUZU_OTP_BIN` and the pin
it checked (`YUZU_OTP_VERSION`) to the gateway targets, whose environment
replaces any value exported when running `ninja` - so set them on
`meson setup` / `meson setup --reconfigure`, not on `ninja`. Ninja's automatic
regeneration after a `meson.build` change reconfigures with the environment of
THAT `ninja` invocation, so keep an override exported in the shell you build
from, or reconfigure explicitly after changing it.

- `YUZU_OTP_BIN=<install>/bin` picks one install. It must hold a matching
  `erl`; a wrong version or a path with no `erl` is reported, never replaced.
- `YUZU_OTP_VERSION=<digits.and.dots>` changes the floor for that configure
  (same-major rule). Anything that is not digits and dots is rejected.

### Changing the Erlang/OTP pin

The floor is a repository toolchain contract, like the Windows SDK pin in
`docs/windows-build.md`. A change to it is one PR that updates every copy
together:

- `DEFAULT_OTP_VERSION` in `scripts/erlang_toolchain.py` (Meson, the wrappers
  and `ensure-erlang.sh` all read it);
- every OTP the build actually installs: the `setup-beam` `otp-version` in
  `ci.yml`, `release.yml`, `nightly.yml`, `codeql.yml`, `sanitizer-tests.yml`
  and `fork-dynamic-review.yml`; the macOS `OTP_VERSION` + its sha256 in
  `ci.yml`; `deploy/windows/toolchain-contract.json`,
  `deploy/windows/Provision-Windows-Runner.ps1` and
  `Test-ToolchainContract.ps1` (and the runners' maintenance record,
  `deploy/windows/README.md`); `scripts/runner-ops/upgrade-erlang-linux.sh`;
  the gateway image base tags and the `otp_fix_min` guard in
  `Dockerfile.gateway` and its siblings; and Dependabot's Erlang rules
  (`.github/dependabot.yml`, `docs/dependency-updates.md`);
- the scripts that name a version: `scripts/ensure-erlang.sh`'s fallback
  literal (used only if it cannot read the pin), `scripts/ci/assert-gateway-tests.py`'s
  message, and any `source scripts/ensure-erlang.sh <version>` caller
  (`scripts/release-preflight.sh` and `scripts/integration-test.sh` pass `""`,
  which selects the pin);
- the user-facing statements: `docs/user-manual/gateway.md`,
  `docs/build-guide.md`, `README.md`, `docs/darwin-compat.md`,
  `docs/rhel9-build-setup.md`, `docs/testing/integration-tests.md`.

`tests/test_erlang_toolchain_otp.py` fails if the Windows contract's or the
macOS CI download's version stops passing the pin. A move to a new MAJOR also
needs the gateway dependency set (rebar.config) proven on it first, and on the
Windows host the old and new OTP side by side until every active branch carries
the bump, because branches not rebased onto it will refuse the new major.

### Shells: `scripts/ensure-erlang.sh`

For running rebar3 or `erl` by hand, the sourceable helper asks the
same resolver (`find-otp`) and activates what it picks in the current shell -
on MSYS2 through a native Windows Python, converting the path with `cygpath`.
When no suitable Python exists, or the resolver errors or its pick fails to
activate, it falls back to its own narrower search (kerl, asdf, Homebrew, the
Windows installer). After `source scripts/ensure-erlang.sh <version>`, check
with `find-otp --version <version>`; a bare `find-otp` checks the default pin.

```bash
source scripts/ensure-erlang.sh           # the pin above: 28.4 or later 28.x
source scripts/ensure-erlang.sh 28.4.2    # 28.4.2 or later 28.x
python3 scripts/erlang_toolchain.py find-otp >/dev/null   # exit 0 = the erl it reports passes the pin
```

A working `erl` of the wrong version on PATH is not success: the helper
reports it, keeps searching, and if nothing passes the pin it says so and
leaves PATH unchanged - so `command -v erl` alone can pass with the wrong OTP.
It **always returns 0**, including under a caller's `set -euo pipefail`, so it
can't kill the caller; callers verify the version. Source it from bash or zsh
5.3+ (from zsh it re-sources itself under `emulate -R sh` and then restores your
zsh options, so it must be a readable regular file, not `source <(...)`; otherwise
it says so and leaves PATH unchanged), not run it as a subprocess. Native `cmd.exe`/PowerShell is out of scope; the
documented Windows build path is MSYS2 bash.

Erlang/OTP 28.4 or later 28.x is the only supported toolchain for the gateway test gates:
`scripts/test_gateway.py` no longer carries the old OTP-25 CT teardown-race
override (removed in #4800 because it could pass a run with an auto-skipped
suite), so an OTP 25 run that hits that race fails closed.

**Diagnosing a failed Meson gateway test.** The wrapper preserves rebar3's
native nonzero exit status (including 42 when rebar3 itself returns it). It
also rejects cancellation, failed summaries and zero/missing execution even if the child
exits zero. Meson's console error display shows only a tail of large output,
so the wrapper appends a bounded native failure excerpt and the observed test
summary to stderr. The excerpt helps locate the failure; it never decides
the verdict. A cancelled generator can leave test bodies unexecuted even when
EUnit reports zero failures or skips.

Both EUnit and Common Test registrations set `YUZU_GATEWAY_TEST_LOG_DIR` to
`<build dir>/meson-logs`. On failure the wrapper saves the complete captured
output of the final rebar3 attempt in a unique `yuzu_test_gateway_*.log` there
and prints its path. Existing CI failure artifacts include this directory.
Direct wrapper invocations default to `<REBAR_BASE_DIR>/test-logs` (or
`gateway/_build/test-logs`); the environment variable can select another
directory. Files are never overwritten by later attempts. Earlier dependency
fetch retries still appear in the full Meson stdout log. If saving a diagnostic
fails, the wrapper reports that error and retains the original failure status.

**Meson runs the EUnit suite as three shards: `gateway eunit shard A`, `B`
and `C`.** Each is `scripts/test_gateway.py gateway eunit --shard K/3` with its
own `REBAR_BASE_DIR` (`gateway/_build_eunit_1` to `_build_eunit_3`), a 540s
wrapper deadline and a 600s meson timeout. The whole suite had outgrown one
540s run on the Windows leg (PR #5695). The partition is deterministic and
weighted by measured per-module times (`scripts/gateway_eunit_shards.py`). A
new test module lands in a shard without any edit. A shard runs with cover
OFF (the config script below forces the test profile's `cover_enabled` to
false): meck's cover preservation on every mock of a `src/` module made the
suite take 459s instead of 268s, and nothing reads a shard's cover data. A
plain `rebar3 eunit --dir apps/yuzu_gw/test` still runs with cover, so it is
slower than the shards together.

Between them the shards run exactly the module set that `rebar3 eunit --dir
apps/yuzu_gw/test` runs, each module in its own test process, as under `--dir`.
The shard's module list reaches rebar3 through
`gateway/eunit_shard.config.script` (`REBAR_CONFIG`), not through `--module`,
because `--module m1,m2` runs every listed module in one shared process.
`tests/test_gateway_eunit_shards.py` pins this. `python3 scripts/test_gateway.py
gateway eunit` with no `--shard` still runs the whole suite in one go, which is
what you want locally. Two things are different. The modules run in a
different order, sorted within each shard rather than in `--dir`'s order, so a
module that leaks VM state can fail in a shard and pass in the whole run, or the
other way round (see the canonical-name pitfall below). And every shard first
runs one more test, `yuzu_gw_eunit_prelude:warm_up/0` (#10979). It loads the
gRPC stack's modules (gun, cowboy, cowlib, ranch, ssl, public_key, crypto,
yuzu_gw) and makes one TLS handshake, under a 150 s bound of its own, so the
first module in the shard to use that stack no longer pays the one-off cost
inside its own tests. On a loaded runner that cost alone used to outlast
EUnit's 5 s default, and a cancelled case cancels the rest of its fixture.
So a shard's count is its modules' tests plus one, which the wrapper leaves out
of its zero-executed check. A shard also starts with ssl running and those
modules loaded. A module that relies on that without starting ssl itself passes
in every shard and in `scripts/ci/check-gateway-eunit-order.sh`, and can fail only
in the whole-suite run. That run includes the release gate in
`.github/workflows/release.yml`, which runs `rebar3 eunit --dir` without the
prelude.

The per-case budgets in `yuzu_grpc_client_tls_tests` and `yuzu_gw_mtls_tests`
(#10979) trade speed of failure for a named failure. A slow case now fails on
its own bound, with an assertion, instead of being cancelled at 5 s together
with every later case in its fixture. The cost shows when the TLS client really
breaks: on Linux, a channel that never comes up made the client TLS module take
155 s instead of 5 s, and its shard 492 s of the wrapper's 540 s. On a slower
leg such a shard can hit the wrapper deadline. It still fails, never passes,
and the streamed log names every failed case.

## Standing Erlang pitfalls

**Windows IDE builds: invalid handle / no Erlang output.** An IDE-launched
Ninja (CLion) can hand its children stdio handles the Erlang VM cannot use. The
VM then dies on its first write (`Writer crashed ('The handle is invalid.')`,
exit 127; console-mode errors such as `SetConsoleModeInitIn` have also been
reported) before printing anything, so the IDE shows a failed step with no
Erlang output. On Windows both gateway wrappers therefore never give the child
an inherited stdio handle: its stdout+stderr go to a pipe the wrapper owns (the
part that actually fixes this), and its stdin is null on a private hidden
console (`CREATE_NO_WINDOW`) — those two shared through
`scripts/erlang_toolchain.py`'s `windows_stdio_isolation()`.
`build_gateway.py` relays the pipe to its own stdout and tees it to
`<build dir>/meson-logs/yuzu_gateway_build.log`, which every `ci.yml` leg
uploads with the rest of `meson-logs/` on failure. The pipe and the log are
used on **every** platform (they were once Windows-only): the gateway target
runs in Ninja's console pool, so a redirected or IDE build otherwise keeps only
the command line, and `meson-log.txt` is rewritten by every configure, so it
cannot hold build output. The log starts with the time, the command and the
OTP release and `bin/` it ran on. (If that file is held open
by something that blocks deleting it, the run logs to a fresh
`yuzu_gateway_build.<random>.log` beside it instead; the failure message
always names the file actually written.) On a nonzero exit or a timeout
(`YUZU_GATEWAY_BUILD_TIMEOUT`, default 900 s) it names the command, the exit
code and that log. **If a CLion gateway build fails with no Erlang output, read
that log first.**

Two consequences to know. Because the child's console is invisible, git
credential prompts are disabled (`GIT_TERMINAL_PROMPT=0`,
`GCM_INTERACTIVE=never`): a cold `_build` fetching a git dependency behind an
authenticating proxy or with missing credentials fails fast with git's error
instead of prompting — set up credentials or proxy config beforehand. And do
**not** add `-noinput` to `ERL_FLAGS` for these wrappers: `ERL_FLAGS` reaches
every VM rebar3 starts, and `-noinput` breaks the `standard_io` `peer` nodes
the multinode eunit suite uses.

| Area | Issue |
|---|---|
| `ctx` dependency | `ctx` functions (`ctx:get/3` and friends) are called directly: the context is the gRPC layer's request-context type. `ctx` is a direct dependency in `rebar.config` and listed in `yuzu_gw.app.src` `applications`; it used to arrive transitively through grpcbox, which is gone. **Rule: if you call a function from a transitive dependency, add it to the applications list.** |
| `-spec` contracts | If a function spec says `-spec f(map()) -> ok`, passing an atom like `f(some_atom)` compiles fine but dialyzer flags it. Always respect `-spec` contracts, even in catch/fallback paths. |
| Circuit breaker dead code | `on_success/1` and `on_failure/1` only receive states `closed` or `half_open` (never `open`, because `check_circuit/1` rejects before the RPC runs). Don't add catchall clauses for states that are structurally unreachable — dialyzer knows the type is fully covered. |
| `gpb` plugin warning | `Plugin gpb does not export init/1` is a benign warning from rebar3 — gpb is used via `grpc` config, not as a rebar3 plugin. Ignore it. |
| Stray `.beam` / crash dumps | `erl_crash.dump` and loose `.beam` files in the gateway root are artifacts. They should be gitignored or deleted, never committed. |
| Metric HELP strings are ASCII-only (#4707, #5177) | `yuzu_gw_telemetry.erl` is UTF-8, so an em dash or smart quote in a `{help, ...}` string becomes a charlist element > 255; `prometheus_text_format` calls `iolist_to_binary/1` on it and raises `badarg` on **every** scrape, so `:9568/metrics` returns a bare inets HTTP 500 for the whole registry. `yuzu_gw_telemetry_tests:metrics_scrape_renders_test_/0` renders the real registry to catch it in eunit. A HELP string also states what its metrics.md row states: the HELP of `yuzu_gw_guardian_forward_accepted_total` and `..._recovered_total` is pinned by a scrape test (recovery follows a counter repair as well as a restart, and a recovered report may never have been counted accepted), so change the row, the HELP and that test together; the rule across all components is in `docs/observability-conventions.md`. |
| Adding a gateway metric | Declare it as an entry of `yuzu_gw_telemetry:metric_specs/0` (the one list `declare_metrics/0` declares), give it a series at start in `seed_metrics/0` or an entry with a reason in `unseeded_metrics/0`, and give it a row in `docs/user-manual/metrics.md`. `yuzu_gw_metrics_scrape_tests` starts the gateway from `gateway/config/sys.config`, fetches `/metrics` over HTTP, and fails on a declared metric that is not rendered with HELP and TYPE, has no series and no reason, or is not in metrics.md, on a `yuzu_gw_` metric metrics.md names that is not declared, on a family rendered outside the list, and on an alert expression in `docs/prometheus/yuzu-alerts.yml` that reads an undeclared `yuzu_gw_` metric. A periodic sample goes in `yuzu_gw_gauge`: a FIXED list of named processes (`sampled_processes/0`), never a walk of every process or connection. |
| Gauges named `*_seconds` (prometheus library) | `prometheus_gauge:declare/1` reads a `_seconds` suffix as a duration unit and converts every value set from native time units, so a Unix timestamp set on such a gauge read back as about 1.76. Declare a timestamp or plain-seconds gauge with `{duration_unit, false}` (counters ending `_seconds_total` are not affected). `yuzu_gw_telemetry_tests:cert_gauges_test_/0` reads the value back. |
| WSL epmd shadows Windows epmd (dev hosts running both) | With WSL localhost forwarding, `wslrelay` owns `127.0.0.1:4369`/`::1:4369` and forwards to a Linux `epmd` (started by any WSL-side distributed test, e.g. the multinode eunit modules), while Windows `epmd.exe` only holds `0.0.0.0:4369`. Windows nodes then register and resolve through the Linux epmd, and Windows multinode eunit fails with `peer:start_it` timeouts / `System NOT running to use fully qualified hostnames`. Before a Windows-side run: `epmd -names` in WSL, and `epmd -kill` there if nothing is registered. CI is unaffected (the Linux and Windows pools are separate boxes). |
| Shared epmd killed by another job's cleanup (#4853) | On a shared self-hosted box the runner's `Complete job` step logs `Terminate orphan process: ... (epmd)` and kills the box-wide epmd when the job that started it finishes. A concurrent job's origin node then loses its registration and its next `peer:start_link` in the multinode eunit modules times out (`peer:start_it`, `exit:timeout`): a red in a test the job's own change never touched. Seen on two PRs' Windows legs on 2026-10-21, 28-50 s after another job on the box completed. `scripts/test_gateway.py` therefore gives every eunit and ct run its own `ERL_EPMD_PORT` (`scripts/gateway_epmd.py`). It logs which epmd the run uses (read the `[test_gateway.py] ... epmd` line first, then `epmd -port <N> -names`); an `ERL_EPMD_PORT` already set in the environment wins untouched, any non-empty value, so `4369` goes back to the shared epmd. `epmd -port <N> -kill` runs at normal exit; epmd refuses it while a node is still registered, and the wrapper then says the epmd may still be running and prints the command that removes it (on Windows `epmd.exe` is under the OTP install's `erts-<vsn>\bin`, not on PATH). A refused kill or a killed wrapper leaves the epmd to the runner's orphan cleanup; on a workstation with no runner it stays until `epmd -port <N> -kill`. A `rebar3 eunit`/`ct` started outside the wrapper (`release.yml`'s eunit step, `scripts/test/eunit-gate.sh`, `scripts/run-tests.sh`, `gateway/test_runner.sh`, `scripts/test/perf-gate.sh`, `scripts/ci/check-gateway-eunit-order.sh`) still uses the shared 4369. |
| Shutdown flush | During `stop/1`, `flush_sync/0` is the correct way to drain the heartbeat buffer. Do not fall back to `queue_heartbeat/1` with sentinel atoms — it violates the `map()` spec and would corrupt the buffer. If `flush_sync` fails, the process is already dead and the buffer is lost. |
| Canonical-name mock leak (#336 family) | If a test kills a registered gen_server and registers a throwaway mock under the same canonical name, cleanup must compare the pre-test pid with `whereis(Name)` at teardown and kill the replacement when they differ — for not-owned names too. Otherwise a later module's setup adopts the impostor via `{already_started, Pid}` and its first `gen_server:call` times out ("One or more tests were cancelled", platform-dependent via eunit module order). Reference fix: `yuzu_gw_health_nf_tests.erl` cleanup (commit 4375116c); root-cause leak tracked in #1363. |
