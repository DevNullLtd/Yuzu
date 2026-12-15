# #7051: the dropped-upstream fault (F3) with inventory, DEX, Spark and registration churn

Measurement record. **No product code changed. The HA safe-to-scale gate is NOT lifted, and a second server
replica is NOT a supported deployment.** This advances #7051 (its second item); it does not close it. The rig
is the single-replica WS-13 13.0 failover spike, one host, **one run**, and a result here is evidence for this
rig only. It is **not evidence for or against any production configuration**, not evidence for the
two-replica question (#7082), and **its figures cannot be re-derived from this repository**: the raw run data
is on one machine and is not archived (see "Raw data").

Statements are tagged **[measured]** (read from a run directory that is not in this repository), **[code]**
(read from the repository, not run) or **[inferred]** (reasoned from the two, not tested). Untagged sentences
are method or caveats.

## The question

#7051's second item asks for the dropped-upstream fault to be re-run with inventory, DEX and Spark enabled and
some registration churn, recording the victim's circuit-breaker transitions and `/readyz`, with dispatch
probes at +120 s and +300 s to agents still attached to the victim. The 13.0 record
(`ws13-0-gateway-failover.md`) ran F3 with those three features disabled and no churn.

## Setting

- **Rig [measured].** `scripts/ha/ha-gateway-failover-spike.sh up --agents 100 --mgmt vip --dns-order fixed`:
  server, Postgres, three clustered gateways, an HAProxy L4 VIP, CoreDNS and 100 real agents over TLS, on one
  host. Recorded `script_sha` `fdfa178ce268`; image tag `s6-57f31114f8` for server, gateway and agent.
- **Fault [measured].** `F3`: on the node holding the most agents (the victim, gateway-3, 33 agents), DROP the
  node's path to the server (`iptables -I OUTPUT -p tcp -d 10.77.12.4 --dport 50055 -j DROP`
  [code, `ha-gateway-failover-spike.sh`]). The agent edge and the management plane stay intact. Window 400 s,
  then the fault is undone and recovery is timed.
- **Features on [measured].** The rig's compose file starts every agent with `--dex-disable`
  `--inventory-disable` `--spark-disable`. For this run the agents were recreated from a scratchpad override
  that is identical except those three flags are absent (the override is not in the repository; its hash is
  below). One agent's log showed the DEX observer armed, the Spark engine started with **0 sparks armed** (no
  system bus on this container host, so Spark was only started, not exercised), and installed-software
  inventory messages on the server. This run does not measure what the features added to the upstream load.
- **Churn [measured].** A loop outside the script restarted 3 random agents every 20 s for the whole run
  (102 restarts), including during the fault.
- **Sampler [measured].** A loop outside the script, about once per 1.3 s (not once per second): each
  gateway's `/readyz` body (breaker state and per-endpoint state) and its breaker and upstream metrics, written
  to `breaker-sampler.csv`. The script's own `gw.csv` gave `/readyz` status codes (304 samples in the window).
  A `/readyz` body is captured only while it answers 200; a non-200 is recorded as such.
- **Host load [measured].** The run started at load average 1.3, 1.2, 0.9.

## Result: the victim and the healthy nodes

**One run: the victim's breaker opened and its `/readyz` went non-200, and the healthy gateways did not
change [measured].**

| | Victim (gateway-3) | Healthy (gateway-1, gateway-2) |
|---|---|---|
| `/readyz` non-200 in the window | 281 of 304 samples; first at about 13 s | 0 samples |
| Breaker | open at +14 s; 14 `open` and 14 `half_open` transitions in the window | closed throughout |
| Agents held | 33 at the fault, 0 from about +24 s | rose to 50 each |
| Refusals or "busy" in any agent log | none | none |

- The breaker cycled: open, then half-open about 10 s to 30 s later, then open again within 2 to 5 s, repeating
  about every 30 s until the fault was undone. The last half-open was at +423 s [measured].
- The 23 samples where `/readyz` answered 200 fell during half-open states [measured, by timestamp
  agreement with the transition counters].
- The victim's `closed` transition counter was 0 at the sampler's last sample (about 25 s after the fault was
  undone) and 1 at a direct scrape afterwards. **When the breaker closed after the fault was undone was not
  captured.** Recovery as the script times it: victim `/readyz` 200 after 1 s, all 100 agents routable after
  1 s [measured]. The script's first check looks at the route table, which can read live while the breaker is
  still half-open, so these are not a measure of breaker recovery.
- Upstream error counters on the victim at the end (cumulative, the gateway having started shortly before):
  `batch_heartbeat` timeout 195, `notify_stream` timeout 12, `inventory` timeout 7, `guardian` timeout 2,
  `register` timeout 1 [measured]. Inventory calls were attempted and timed out. The register error count is
  small compared with the heartbeat count.
- Reading the VIP: HAProxy marks a gateway down on a failing `/readyz` check and shuts its sessions
  (`fall 3`, `inter 3s`, `on-marked-down shutdown-sessions` [code, `haproxy.cfg`]). The victim's agent count
  reached 0 about 11 s after its first non-200 `/readyz`, which fits that rule [inferred; HAProxy's own state
  was not sampled in this run].

**Unlike F2 (`ws13-0-f2-long-window-100-agents.md`), here the VIP's check could see the fault, because the
gateway reports not-ready when its upstream breaker is open [inferred from the readyz bodies and the shed
sessions].** The two records are not a comparison of two health-check designs: the faults differ as well as the
checks.

## What the script's counts do and do not say

The script reports 38 agents lost the connection (median 29.7 s) and 61 re-registered (median 40.9 s, worst
415.6 s), with 31 agents changing node and a peak of 7 registrations per second. **Do not read these as the
fault's effect.** The churn loop restarted agents throughout, and the script counts every connection loss and
registration in the window. The counts are kept here only so a reader of `summary.json` is not surprised by
them.

## Dispatch probes (single replica)

Probes are one `os_info` command to one agent per side, chosen from the route table at probe time. The
"victim-attached" agent is the first route row naming the victim with a session id.

| Probe | Result |
|---|---|
| +10 s, victim-attached | delivered |
| +10 s, other node | delivered |
| +120 s, victim-attached | not delivered, response status 2 (failure), no error text |
| +120 s, other node | delivered |
| +300 s, victim-attached | not delivered, status 2 (failure), no error text |
| +300 s, other node | delivered |

[measured.] The +120 s and +300 s victim-attached probes went to the **same agent**. Its route row names the
victim with a session id throughout, but the row's lease lapsed at +86 s and was not renewed during the window
[measured, from the route samples]. So the probe at +120 s and +300 s was to an agent whose route row had
lapsed on the victim and which did not re-register during the window (the script counts 31 agents changing node, a count the churn confounds, so how many of the victim's 33 moved is not known). Why
this agent stayed, and whether it was connected at all, was not traced. **This shows undispatchability for one
agent with a lapsed route lease, not for the fleet and not for an agent that is connected through a victim
whose breaker is open.** It is one agent on one single-replica rig, it is not an answer to #7082's
two-replica question, and it does not decide whether slice 13.6 enters the gate, which is not this record's to
decide. At +10 s the same side's agent was still connected and was delivered, as expected with the agent edge
intact.

## What this does not show

- One run, one victim, one host, one image set. **The timings are not production figures and are not a decided
  gate criterion.**
- The effect of the three features on the upstream load, the breaker or the registration rate: they were on,
  not compared against off. Spark was started with nothing armed.
- A fault-only count of lost or re-registered agents (the churn confounds the script's).
- When the breaker closed after the fault was undone, and the shape of the cycle against the breaker's
  configured timers (not read from the code for this record).
- The two-replica run (#7082), the refusal positive control, the H7 control and lost-command repeat, the
  early-harness runs on the corrected clock, and the off-host archive of the CSV inputs: all **not** covered
  here and still open on #7051.

## Raw data

The run directory (`run-F3-vip-170729`, fault injected 2026-12-15T17:07:53, the run started about 17 s
earlier), the sampler file, the churn log, the compose override and the wrapper script that launched the run
are on the machine that ran the rig, are not in this repository, and have no stated retention. Provenance: the
rig script and `haproxy.cfg` were run from repository commit `d164a588b7` on branch
`test/7051-ws13-0-remeasure`, whose script blob (`git hash-object`) is the recorded `fdfa178ce268`;
`haproxy.cfg` was not hash-checked, so it is covered by that commit only by assumption. SHA-256 prefixes:

| File | Prefix |
|---|---|
| `summary.json` | `268204a534601de5` |
| `recovery.txt` | `a4a0d437bc059711` |
| `breaker-sampler.csv` | `ef834fa161d3d93e` |
| `churn.log` | `f1561636eb0c728e` |
| `agents-features.yml` (override) | `427dd24a662ac3c3` |
| `run4.sh` (wrapper) | `8502c29a4cb8cad3` |

A 16-character prefix detects an accidental swap and is not a tamper-evident chain. **No off-host copy of the
CSV inputs is kept or promised by this record**, so the figures above cannot be re-derived from the repository
alone. #7051's archive-with-manifest item stays open.
