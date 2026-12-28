# #7051: seeded victim-sample probes, an interleaved finding-10 batch, an in-flight command (H9) and F3 with the features on

Measurement record. **No product code changed. The HA safe-to-scale gate is NOT lifted, and a second server
replica is NOT a supported deployment.** This advances #7051 (follow-up items 2, 3 and 4 of the plan below); it
does not close it, and it does not close slice 13.7 (#7062) or #8247. The rig is the single-replica WS-13 13.0
failover spike, one host, 100 agents, a handful of runs per condition, and a result here is evidence for this rig
only.

Statements are tagged **[measured]** (read from a run directory that is not in this repository), **[code]** (read
from the repository, not run) or **[inferred]** (reasoned from the two, not tested). Untagged sentences are method
or caveats.

## What this record covers

Four measurements and one repair, all on the rig of `ws13-0-f10-lost-command-repeat.md`:

1. **An interleaved repeat of finding 10** (F2, DNS mode): the victim alternates between the gateway holding the
   server's management connection and one that does not, in one seeded order, inside one batch.
2. **H9: a command in flight on an agent when its gateway is partitioned** (F2, DNS mode, two runs).
3. **F3 (the victim gateway loses its path to the server) with the agent features on, in VIP mode**, with probes to
   a seeded sample of the victim's own agents at +10, +120 and +300 s.
4. **A rig repair**: an expired enrollment token, and what it took to bring the fleet back.

Plus the harness change that made 1 to 3 possible.

## Harness change

`scripts/ha/ha-gateway-failover-spike.sh` (a rig script, no product code), two commits plus a hardening round after review (the finding-10 runs ran the first commit, the H9 and F3 runs the second):

1. **A preflight** (`preflight_rig`, read-only, skippable with `SPIKE_SKIP_PREFLIGHT=1`) refuses to start a
   scenario when the server, gateway-1 or HAProxy container was created from a different compose file than the one
   in use, when a `DIRTY` marker is present, when `SPIKE_SERVER_ADDR` is not the mode's address, or when the
   server's connected count is not the agent count. `SPIKE_COMPOSE_FILE` points the harness at the compose file the
   rig was created from; without it a `compose up` could recreate the rig.
2. **Seeded victim-sample probes.** `sample_victim_agents` draws N agents from the fault-time frame
   `victim_agents.txt` with `random.Random(seed).shuffle` and the same agents are probed at +10, +120 and +300 s
   (label `victim-sample`), whatever their lease, session or reconnect state. This replaces "the first two in
   sorted order" for the victim-attached case. The sample is written to `meta.txt` (`sample_seed`, `sample`).
3. **Per-probe evidence** (`sample_evidence.csv`): whether the route row has a lease, whether it still names the
   victim, whether the agent's container has an ESTABLISHED socket to the victim's address (read from
   `/proc/net/tcp` and `tcp6`) and how many reconnect log lines it has written since the fault. The container is
   resolved immediately after the fault is injected and before the first probe (`sample_containers.csv`), because the session in `agent_map.csv` is replaced when an
   agent re-registers.
4. **`mgmt_holder_end`** is read again after the last probe and an `INVALID` marker is written if it differs. This
   is the F2 placement check; it also fires for F3 (see "F3").
5. **`--inflight`** (H9): before the fault, `chargen_start` with `rate_ms=1000` goes to one seeded agent that is
   not in the sample; `inflight.csv` records the command's rows just before the fault (`pre_fault`, about 8 s after dispatch), at the end of the window, after the
   undo and after a `chargen_stop` sent after the undo.

6. **Hardening after review** (not in the runs above). A failed `docker exec` or `docker logs` in `probe_evidence` now
   reads `na`, not 0; an unreadable management holder at the start or the end marks the run INVALID; `cmd_scenario`
   returns 3 for an INVALID run; `--inflight` finds no carrier agent, and the run is marked INVALID, when the victim holds no more agents than the sample size; the
   preflight's DIRTY and addressing refusals can be lifted with `SPIKE_ALLOW_SWITCH=1` so the recreate branch stays
   reachable (the routable-count refusal cannot).

**Two limits of this change, stated.** (a) The 12 finding-10 runs below ran the first commit, whose
`sample_evidence.csv` has `established_to_victim=na` at +120 s (the container lookup read the replaced session);
the second commit fixed that, and the H9 and F3 runs ran it. (b) `established_to_victim` compares each socket's
peer with the **victim gateway's address**. In VIP mode an agent's socket peer is HAProxy, so the column is 0 for
every F3 probe by construction and says nothing there; the F3 evidence is the route row and the reconnect lines.

## 1. Finding 10, interleaved

### Setting

- **The fault [measured].** F2, `--mode dns --window 150`, one host, 100 agents, three gateways. Probes are one
  `os_info` command to one agent via `POST /api/command`, read 6 s after sending.
- **Design [measured].** 12 runs in one batch (2026-12-21, seed `order_seed=20261221`): 6 with victim gateway-3 and 6
  with victim gateway-2, in a seeded interleaved order. **The management connection sat on gateway-3 for all 12**
  (`mgmt_holder=gw3` at the start and `mgmt_holder_end=gw3` at the end of every run). So "management on the victim"
  is the gateway-3 arm and "management elsewhere" is the gateway-2 arm, and **placement was observed, not
  manipulated, and is confounded with which gateway is the victim**. The earlier record's batch design had the
  same confound across batches; this one removes the batch and time confound and keeps the gateway one.
- **Validity [measured].** 12 of 12 valid, none INVALID; every probe returned HTTP 200 and every run settled with
  100 agents. One-minute load average at the fault 0.69 to 2.77.
- **Run names [measured].** Run directory names carry the time of day only. `100935` and `101850`, which fall inside the time range of this batch, are 2026-12-17 runs of the earlier record (script `fdfa178ce268`), not part of it; the 12 runs are the ones listed under "State left".
- **Script [measured].** The 12 runs recorded `script_sha=b3cef8277274`, the blob of the first harness commit.

### Result

| Probe | Victim gateway-3 (management on the victim, 6 runs) | Victim gateway-2 (management elsewhere, 6 runs) |
|---|---|---|
| +120 s re-attached (2 per run) | **0 of 12** delivered | **12 of 12** |
| +120 s other-node (1 per run) | 4 of 6 | 6 of 6 |
| +10 s other-node | 6 of 6 | 6 of 6 |
| +10 s victim-sample (3 per run) | 0 of 18 | 0 of 18 |
| +120 s victim-sample (3 per run) | **0 of 18** | **18 of 18** |

- **[measured]** The re-attached result reproduces `ws13-0-f10-lost-command-repeat.md` inside one randomised
  batch: not delivered at the read in 6 of 6 runs where the partitioned gateway held the management connection,
  delivered in 6 of 6 where it did not.
- **[measured]** The two other-node misses on the management-on-victim arm are at +120 s, in runs `104432` and
  `105334`. In the earlier record the other-node probe was delivered in every run, so this is new: an agent
  routed elsewhere was not reached on 2 of 6 management-on-victim runs. Whether those two agents were once on the
  victim is not recorded (the other-node probe goes to the first agent routed elsewhere).
- **[measured]** The seeded +120 s victim-sample (chosen without regard to which agents re-attached, though at +120 s every sampled agent had in fact re-routed, `route_on_victim=0` in all 36) gives the same
  split as the re-attached probes (0 of 18 against 18 of 18); it is not independent corroboration of them. The +10 s victim-sample is 0 of 36 in both arms; it
  is sent before agents notice the partition and is expected to fail.
- **[measured]** `sample_evidence.csv` at +10 s: all 36 probes had a lease and a route row naming the victim
  (`established_to_victim=1`). At +120 s the same agents all had a lease; `established_to_victim` is `na` (limit (a)
  above).
- **Independent trials are 6 and 6**, not 36 and 36 probes: the probes of one run share a fault and a gateway.

### What this does and does not show

- **It shows, on this rig, that the loss follows the gateway-3 arm inside one interleaved batch.** It does not
  separate "gateway-3 is the victim" from "the victim holds the management connection": the management holder
  never moved, so the two are the same variable. Moving the connection to gateway-1 inside a batch is still not
  done (it is not controllable: HAProxy `leastconn` picks the backend on reconnect, and stopping a gateway to move
  it is a different fault).
- **It does not show the mechanism**, and not the fate of the probes beyond the 6 s read.

## 2. H9: a command in flight on an agent when its gateway is partitioned

### Setting

F2, `--mode dns --window 150`, `--inflight`: `chargen_start` (`rate_ms=1000`) dispatched to one seeded agent before the
fault. **`chargen` is a deliberately non-returning action** [code]: `chargen_start` does not return from `execute()`
until `chargen_stop` or plugin shutdown, so it is the worst case for a task that cannot finish, not a typical
command. It is `AdminOrApproval`; the rig's image contains the plugin. Two runs, `run-F2-dns-120927` (victim
gateway-2) and `run-F2-dns-130350` (victim gateway-3), both with management on gateway-3 at the start and the end.

### Result [measured]

- **2 of 2 runs ended 99 of 100 agents routable after the harness's 900 s recovery wait** ("undo timed out"). The
  missing agent was in both runs the one running `chargen`.
- In each run the agent logged `Server rejected our session (unknown session) — re-registering after 2s (#1894)`
  (about 80 s after the command started) and **never logged `Registered with server` again**. Its log is
  preserved with the run (`inflight-agent-full.log`).
- The command row read `rows=0` just before the fault and at the end of the window and `rows=1 status=2` after the undo (what status 2 means for this command, finished or failed, is not established here), and
  the `chargen_stop` sent after the undo was not delivered (the agent was not registered).
- In `120927` the agent was still unregistered about 45 minutes later, when I restarted it (after saving its log).
  The restarted container tried to re-enroll and was refused (expired token, section 4).
- **Comparison [measured].** The 12 finding-10 runs, which put no command in flight, re-registered every agent
  within the recovery wait.

### What this does and does not show

- **[inferred from code, not tested]** The agent's reconnect path (`agents/core/src/agent.cpp`, the #1894 handler
  that cancels the Subscribe stream and then the teardown that calls `thread_pool_.reset()`) waits for every
  in-flight task before the next register, and a task that never returns would hold it. That is the open #8247
  ("the join on running tasks is bounded"), which #5165 did not fix. I have **not** shown that this is what held
  these two agents.
- **Caveats.** n=2; `chargen` never returns by design (a command that finishes late would not necessarily behave
  this way); one host; and I restarted the stuck agents myself, so how long one stays stuck unaided is bounded
  below by 45 minutes in one run and unknown in the other.
- **Filing.** This is the same root cause as #8247's open criterion, so it was posted there as a comment
  (https://github.com/DevNullLtd/Yuzu/issues/8247#issuecomment-7914423692), not as a new issue.

## 3. F3 with the agent features on, VIP mode

### Setting

- **Rig [measured].** The agents were recreated without the three `--*-disable` flags, with
  `--server=gw-vip.ha.test:50051` (the VIP), 100 of 100 routable, 34, 33 and 33 per gateway. The features-on override
  is a compose override file that is **not in this repository** (it was taken from the archive of the earlier F3
  features run); the gateways, HAProxy, server and Postgres were not touched.
- **The fault [measured].** F3: the victim's path to the server is dropped (`iptables ... -d <server> --dport 50055`),
  window 400 s, churn off, `--mode vip`. Victim chosen by a seeded order (victims 3, 2, 3, 2, 2, 3, 3) (`order_seed=20261224`); hard stop
  at 10 attempts; 3 valid runs wanted per victim. A 1 Hz sampler recorded each gateway's `/readyz` and
  `yuzu_gw_upstream_rpc_errors_total`.
- **Attempts [measured].** 7 attempts, **6 valid (3 per victim, gateway-2 and gateway-3) and 1 INVALID**. The
  invalid one, `run-F3-vip-134125` (victim gateway-3), was marked because the management holder moved from gateway-3 to
  gateway-1 during the run: the F2 placement check fires when the victim is the holder. It is reported here, not
  dropped; its probes were all delivered (victim-sample 3/3 and other-node 1/1 at +10, +120 and +300 s, re-attached 2/2 at +120 and +300 s; recovery 25 s) but it is excluded from every count because placement changed, and I did not change the harness mid-batch to excuse it.
- **Placement [measured].** In all 6 valid runs the management connection was on **gateway-1** at the start and the
  end, so the victim never held it. This F3 data therefore says nothing about management on the victim.

### Result [measured]

| Run | Victim | Management on | Victim `/readyz` 200 after undo | 100/100 routable after | Probes delivered (victim-sample +10 / +120 / +300 s; other-node 3; re-attached +120 / +300 s) |
|---|---|---|---|---|---|
| `135517` | gateway-2 | gateway-1 | 18 s | 18 s | 3/3, 3/3, 3/3; 3/3; 2/2, 2/2 |
| `141538` | gateway-3 | gateway-1 | 32 s | 32 s | 3/3, 3/3, 3/3; 3/3; 2/2, 2/2 |
| `142946` | gateway-2 | gateway-1 | 14 s | 14 s | 3/3, 3/3, 3/3; 3/3; 2/2, 2/2 |
| `144351` | gateway-2 | gateway-1 | 7 s | 7 s | 3/3, 3/3, 3/3; 3/3; 2/2, 2/2 |
| `145753` | gateway-3 | gateway-1 | 1 s | 1 s | 3/3, 3/3, 3/3; 3/3; 2/2, 2/2 |
| `151151` | gateway-3 | gateway-1 | 29 s | 29 s | 3/3, 3/3, 3/3; 3/3; 2/2, 2/2 |

- **Delivery [measured].** **Every probe was delivered at the 6 s read: 18 of 18 victim-sample at each of +10, +120 and
  +300 s, 18 of 18 other-node, 12 of 12 re-attached at each of +120 and +300 s.** Unlike F2 there is no +10 s miss: the
  agent edge is not faulted, so at +10 s the victim's agents were still attached to it and reachable (each had a route row naming it).
- **Routing evidence [measured; the last sentence [inferred]].** At +10 s every sampled agent had a lease and a route row naming the victim; at +120 and
  +300 s all still had a lease but none had a route row naming the victim, and each had 3 to 7 reconnect log lines since the fault (none at +10 s). The agents
  therefore reconnected away from the victim and were still reachable **[inferred: the cause of the reconnects under F3 is not established, and the socket column cannot show it in VIP mode]**. `established_to_victim` is 0 throughout, which
  is expected in VIP mode (limit (b) above) and is not evidence.
- **The victim's breaker [measured]** (the victim's `/readyz` JSON at 1 Hz, relative to the fault: HTTP 200 with `upstream_endpoints[].state` of `closed` or `half_open`, or not-ready while it is open; a 200 therefore does **not** mean the breaker is closed). In all 6 runs the victim
  left `closed` 21 to 57 s after the fault: `/readyz` went not-ready, then cycled `half_open` and not-ready (4 to 5
  `half_open` cycles over the window), and returned to `closed` 428 to 460 s after the fault. **The undo time is not
  recorded** by the harness; from the sampler against `recovery.txt` it followed the 400 s window by roughly 23 to 34 s **[inferred]**,
  so the breaker closed at or shortly after the victim's `/readyz` returned 200. Per-run transition times:

  | Run | Victim | Not-ready after fault | `half_open`/not-ready cycles | `closed` again |
  |---|---|---|---|---|
  | `135517` | gateway-2 | +33 s | 5 | +445 s |
  | `141538` | gateway-3 | +57 s | 4 | +460 s |
  | `142946` | gateway-2 | +29 s | 5 | +440 s |
  | `144351` | gateway-2 | +38 s | 4 | +442 s |
  | `145753` | gateway-3 | +21 s | 4 | +428 s |
  | `151151` | gateway-3 | +21 s | 4 | +457 s |

- **Recovery [measured].** After the undo the victim's `/readyz` returned 200 after 1 to 32 s (this includes `half_open`) and
  100 of 100 agents were routable at the same moment, in every run; the breaker itself was `closed` again at +428 to +460 s
  (table above; its distance from the undo is inferred, see above). The sampler's `yuzu_gw_upstream_rpc_errors_total` values are not reported here.

### What this does and does not show

- **It shows, on this rig and with the features on, that after the victim lost its path to the server every seeded
  sample probe was delivered, and the victim's `/readyz` was 200 and the fleet was routable within 32 s of the undo (its breaker was closed again at +428 to +460 s), in 6 of 6 valid runs.**
  It adds seeded probes of the victim's own agents at +120 and +300 s, the earlier F3 record
  (`ws13-0-f3-dropped-upstream-100-agents.md`) probed one agent whose route row kept a lapsed lease and saw it undelivered
  at +120 and +300 s. These are different agents in a different condition (here every sampled agent had re-routed), so the two
  results do not contradict each other and neither replaces the other.
- **It does not test management on the victim.** All 6 valid runs had it on gateway-1. The one run where the victim was
  the holder moved the holder and was marked INVALID, so the F3-with-management-on-the-victim cell is **empty**.
- **Churn is off** here, so this adds probes and does not replace a run with churn.
- **The breaker timings are per run, six runs, one sampler at 1 Hz**; the `half_open` cycling and the return to `closed` at +428 to +460 s
  are what was read, not a claim about the breaker's design.
- **One host, 100 agents, a single replica.** Nothing here is evidence for the two-replica question (#7082).

## 4. Rig repair: the expired enrollment token

The 2026-12-18 enrollment token had a 72 h lifetime and expired during this work. An agent that had to **re-enroll**
(a `docker restart` of a stuck agent, which keeps its identity, then a fresh enrollment when the registration was
refused) was "permanently rejected: invalid, expired, or exhausted enrollment token" and exited 0. Nothing in the
harness checks the token's age (the earlier record lists this as a known weakness). To bring the fleet back I minted a
new token through the REST API, updated the rig's state `env` (no value printed or recorded here), and recreated all 100
agent containers with `recreate-agents.sh` (never the server, gateways or HAProxy). All 100 agents
were recreated three times: after the first H9 run (plain, DNS), for the features-on VIP agents of section 3 (with the
user's approval), and to restore plain agents in DNS mode after section 3. After the second H9 run only the one stuck
agent was restarted, which re-enrolled with the fresh token. A `DIRTY` marker is written
before each recreate and cleared after 100 of 100 are routable.

## What this does not show, collected

- Not the mechanism of finding 10, of the in-flight agent's stall, or of any run's probe results. All reasoning marked
  **[inferred]** is untested.
- Not a result for management on gateway-1 as a placement in F2, and none for F3 with management on the victim.
- Not a two-replica result. Not a different management front.
- The `established_to_victim` column is invalid in VIP mode and `na` for the section 1 batch.
- The F3 features override lives outside the repository; the finding-10 and H9 batches ran on different harness
  commits (blob `b3cef8277274`, then `9f6c79c73f56`).
- Still open on #7051: the early-harness reruns on the corrected clock (item 5; which cells to rerun is the owner's
  choice), F3 with management on the victim, an F2 run with the management connection moved inside the batch, the
  off-host archive (a location decision and a scrub pass first), and #7062's silent-drop and quarantine/release
  delivery checks (a design call first). The two-replica F3 is #7082.

## State left

**An interrupted run leaves its fault applied.** The harness deliberately does not undo an injected fault on Ctrl-C or
`die` (`scenario_cleanup`): the victim keeps its iptables DROP rules, a `--inflight` chargen may keep running, and the next
scenario's preflight refuses until the fleet is routable again; run the harness's `settle` or `restore` first. The enrollment
token minted for section 4 has a 72 h life and will expire again, and nothing in the harness checks its age. The features-on
compose override used for section 3 is not in the repository.

The rig is up in DNS mode with plain agents (100 of 100 routable; 30, 30 and 40 per gateway) and the shuffled zone, the
management connection on gateway-1 at the end of the last F3 run (not re-read after the restore). These are point-in-time statements. Run directories are under
`~/.local/share/yuzu/ws13-spike/current/` (never the repository): finding 10 `run-F2-dns-100704` to `-114858` (12 runs),
H9 `run-F2-dns-120927` and `-130350`, F3 `run-F3-vip-135517`, `-141538`, `-142946`, `-144351`, `-145753`, `-151151`
(valid) and `-134125` (INVALID). The 1 Hz breaker sampler output (`breaker.csv`) and the attempt log (`attempts.csv`) are in
`~/.local/share/yuzu/ws13-spike/current/f3-sampler/` with a `files.sha256`, and are summarised above. A same-machine copy with checksums, **unscrubbed and not off-host**, of the earlier
runs is described in `ws13-0-run-data-archive.md`; these runs are **not** in it yet.
