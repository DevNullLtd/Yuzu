# #5649: the `converge` pass on a 100-agent rig

Measurement record. **No product code changed. The HA safe-to-scale gate is NOT lifted, and a second server
replica is NOT a supported deployment.** This advances #5649; it does not close it. The rig runs two replicas
so that one question can be measured, and a result here is evidence for this rig only.

Statements are tagged **[measured]** (read from the run data), **[code]** (read from `origin/dev`, not run)
or **[inferred]** (reasoned from the two, not tested). Untagged sentences are method or caveats.

## The question

ADR-2002 §7g (Update 2026-12-10) records a 5-run `converge` pass on a 20-agent rig. This run repeats it on
100 agents. The pass condition is the gate clause's two counters flat on every replica over the window:
`replay_no_delivery_path` and `unknown_session`, with every sampled agent dispatchable through both
replicas at the start, middle and end.

## Setting

- **Rig [measured].** `scripts/ha/ha-gateway-two-replica-probe.sh up --upstream pair --agents 100`: two
  server replicas on one Postgres and one CA, three clustered gateways each dialing both replicas as two
  endpoints of one channel, HAProxy, CoreDNS, 100 real agents over TLS, one host (32 cores, 122 GB).
- **Images [measured].** Gateway built from `origin/dev` at `57f31114f8` (clean tree). Server and agent are
  the earlier `s4-9214` build, retagged. They do not contain C++ changes made to `dev` since, so this
  measures the current gateway against an older server. That gateway commit contains the per-endpoint
  breaker of PR #10090 [code]. The mixed build is a lab artefact: it is not evidence that servers and
  gateways of different builds are supported together.
- **Run [measured].** `converge --runs 5 --settle 1200 --window 600 --sample 20`. **The 5 runs, 1200 s and
  600 s are the script's own lab defaults, not ratified by the project lead, and a single-host result is
  not an SLO or a decided gate criterion.**

## Result

**4 of 5 runs passed. The pass is marked INVALID by the script (1 of 5 failed); the longest consecutive
streak was 4 [measured].**

| Run | Result | replica 1 `replay_noop` | replica 2 `replay_noop` | `replay_no_delivery_path` |
|---|---|---|---|---|
| 1 | **FAIL** | +55 | +0 | replica 2: **+1** (required 0) |
| 2 | pass | +58 | +12 | +0 |
| 3 | pass | +52 | +0 | +0 |
| 4 | pass | +80 | +0 | +0 |
| 5 | pass | +79 | +0 | +0 |

Run 1 was the first run after a fresh `up` [measured]. Whether that matters was not tested. In run 1, `unknown_session`
was +0 on both replicas, delivery probes were 40 of 40 through both replicas at the start, middle and end,
and no accepted-no-result probe became terminal late [measured].

## What the failing run shows

Only a failing run keeps the server and gateway logs (the last 3000 lines of each container,
which here covered the whole run), so the analysis below is of run 1 alone [measured]. Those logs exist only
on the machine that ran the rig, are not in this repository and have no stated retention, so the run 1 counts
below cannot be re-checked from the repository alone.

- The window contained no `ProxyRegister` on either replica.
- It contained 55 heartbeat verdicts that each named one session and queued one replay (gateway-3: 41,
  gateway-1: 9, gateway-2: 5). The same rate held in the ten minutes before the window, about 45 on
  gateway-3, so the rate was about the same. The 55 equals replica 1's `replay_noop` of +55. The count is of the
  gateways' info-level verdict lines, which are logged only when a verdict queued at least one replay (one
  that queued none logs at debug, so repeating the count needs the debug level).
- The 55 came from 7 distinct agents, five of them 9 to 11 times each, about once a minute. The two agents
  whose own logs were read showed no reconnect in the window, so the agents were not flapping.

**[inferred]** A few sessions are named by a heartbeat verdict about once a minute; the gateway replays each
one; the replay lands on a replica that already holds a live session and is a no-op; nothing changes, and
the next verdict names it again. That fits the §7g statement that, with round-robin over two endpoints, the
reconcile converges only probabilistically, and the gateway does not send a replay to the endpoint that named
the session [code]. It was not shown which replica named which session, nor that
the loop ever ends. The `replay_noop` of +52 to +80 on replica 1 in the four passing runs (whose logs were
not kept) is the same figure, so the loop probably ran in them too.

## What this does and does not show

- **[inferred]** The two counters the criterion watches read 0 in four runs while the replay loop above
  probably ran, so the criterion as written does not catch it. `replay_noop` is reported here but is not part of the
  criterion.
- It does not show the loop is harmful: all 20 sampled agents (of 100) stayed dispatchable through both replicas.
- It does not decide whether the #5649 gate item is met; that is the project lead's call.
- Follow-up: #10361.
- This is one pass of five runs on one host and one rig, and run 1 is confounded with being the first run
  after a fresh `up`.
- 100 agents is far below the fleet sizes the HA design targets (thousands of agents behind many gateways),
  and the server and agent were an older build, so the result cannot be assumed to transfer to a shipping
  build.
- Not measured: a fleet larger than 100, more than one host, the current server and agent build, the cause
  of run 1's +1, and a repeat pass.

## Reproducing

Build the gateway from the commit under test with `Dockerfile.gateway`, tag the three
`yuzu-spike-{server,gateway,agent}` images alike, then `up --tag <tag> --agents 100 --upstream pair`,
`converge`, `down`. Prerequisites and the lock rules are in
[ws13-6-two-replica-probe.md](ws13-6-two-replica-probe.md) "Reproducing". The rig binds ports 8080 and
50051, so run it only where no other rig or UAT stack is up. With the defaults the run takes, by estimate from the
settle and window times, two and a half hours or more in the foreground. `down` discards the live counters, so read them before it. Both
outcomes, `replay_noop` and `replay_no_delivery_path`, are described in `docs/user-manual/metrics.md`.
