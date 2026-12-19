# #7051: the port-only VIP fault (F2) with a window long enough for every victim

Measurement record. **No product code changed. The HA safe-to-scale gate is NOT lifted, and a second server
replica is NOT a supported deployment.** This advances #7051 (its first item); it does not close it. The rig
is the single-replica WS-13 13.0 failover spike, one host, and a result here is evidence for this rig only.
It is **not evidence for or against any production VIP configuration**, it is not evidence for the two-replica
question (#7082), and **its figures cannot be re-derived from this repository**: the raw run data is on one
machine and is not archived (see "Raw data").

Statements are tagged **[measured]** (read from a run directory that is not in this repository), **[code]** (read from the repository, not
run) or **[inferred]** (reasoned from the two, not tested). Untagged sentences are method or caveats.

## The question

The 13.0 record (`ws13-0-gateway-failover.md`) measured the port-only VIP fault with a window that ended
before every victim agent had re-registered: 24 of 34 did, and its rows are right-censored. #7051's first
item asks for a window long enough that every victim re-registers. This record runs that, and asks the
follow-up the answer raises: if some never do, why not.

## Setting

- **Rig [measured].** `scripts/ha/ha-gateway-failover-spike.sh up --agents 100 --mgmt vip --dns-order
  fixed`: server, Postgres, three clustered gateways, an HAProxy L4 VIP (`gw-vip.ha.test:50051`), CoreDNS
  and 100 real agents over TLS, on one host. The run's recorded `script_sha` is `fdfa178ce268`.
- **Images [measured].** `yuzu-spike-{server,gateway,agent}:s6-57f31114f8` (the run's recorded tag). All three
  share one tag; mixed builds were not run and are not supported.
- **Fault [measured].** `F2`: DROP agent-edge traffic (`:50051`) in and out on the node holding the most
  agents (the victim, 34 agents in each run). It blackholes **only the agent port**. The VIP's health
  check is `GET /readyz` on `:8081` (`deploy/docker/ha-gateway-failover/haproxy.cfg`) [code], which the
  fault does not touch, so **the VIP keeps the victim in rotation**. Every row below is for that
  health-check-blind fault. It is not evidence about a fault the VIP's check can see (F1, F2p).
- **Runs [measured].** Three, each preceded by the script's settle step, with windows of 400, 1000 and
  600 s. The fault is undone at the end of the window and recovery is timed.

| Run | Directory | Victim | Window | Valid dispatch probes |
|---|---|---|---|---|
| 1 | `run-F2-vip-203821` | gateway-2 | 400 s | yes |
| 2 | `run-F2-vip-112524` | gateway-1 | 1000 s | **no** (REST login had expired: every probe HTTP 401) |
| 3 | `run-F2-vip-163410` | gateway-3 | 600 s | yes (fresh login) |

Run 3 also carries a 1 Hz sampler of HAProxy's per-server state (`haproxy-sampler.csv`: current sessions,
total sessions, backend connect errors, status), which is not part of the script and was run beside it. Its
method: once a second, `docker exec <gateway-3 container> wget -qO- -T 2 'http://haproxy:8404/stats;csv'`
(the VIP's stats endpoint), keeping the `gw_agent` rows for `gw1`, `gw2` and `gw3` (fields `scur`, `stot`,
`econ`, `status`). The CSV has no header row and does not distinguish the agent backend from the management
backend by name; it keeps only the agent backend's rows.

Run 1 started on a heavily loaded host (1/5/15-minute load average 69.6, 65.2, 37.4 in its `meta`); runs 2 and
3 started under 1. Run 1's results agree with the other two.

## Result

**Ten of the 34 victim agents did not re-register in any run, in a window of up to 1000 s [measured].**

| | Run 1 (400 s) | Run 2 (1000 s) | Run 3 (600 s) |
|---|---|---|---|
| Victim agents | 34 | 34 | 34 |
| Lost the connection, median / max | 117.8 / 129.4 s | 115.3 / 128.2 s | 117.8 / 129.0 s |
| Re-registered in the window, count | 24 | 24 | 24 |
| Re-registered, median / max | 119.8 / 139.1 s | 117.4 / 137.9 s | 121.3 / 134.8 s |
| Never re-registered in the window (victims) | 10 | 10 | 10 |
| Peak registrations per second | 2 | 2 | 3 |
| `busy` / refusal in any agent or gateway log | 0 | 0 | 0 |
| Any gateway `/readyz` non-200 | never | never | never |
| Recovery after undoing the fault: victim `/readyz` 200 (n=2) | not recorded | 1 s | 1 s |
| Recovery: all 100 routable (n=2, not an SLO) | not recorded | 361 s | 264 s |

The script's own `agents_that_never_reregistered_in_window` reads 76 because it counts the whole fleet, not the
victims; the 10 here is 34 minus 24.

The 24 that moved all changed gateway node and none reverted to the first node, in every run [measured].
The count was identical (24 / 10) in three runs on different victims. The identity of the agents in each group
was not captured, and the rig itself (fixed DNS order, all agents started together, a fixed `leastconn`
tie-break) may determine the count, so **do not read 10 of 34 as a fleet fraction** [inferred].

The window length does not change the result: 10 stay down at 400, 600 and 1000 s [measured]. The
re-registration figures here agree [measured, comparing the two records] with the 13.0 record's F2 VIP row (24 of 34, 114.8-116.5 s noticed,
117.6-121.9 s re-registered), so this is a confirmation of that row plus the longer windows, not a new
figure for it.

## Why the ten stay down

Read from run 2's agent logs and run 3's HAProxy sampler [measured, one run each]:

- Each of the ten logs "Connection lost", then 9 to 32 `Failed to register ... UNAVAILABLE ... Handshake
  read failed`, and never `Subscribe stream opened`. Every error names the VIP address
  (`10.77.12.20:50051`): the agent has one address and each retry is a fresh choice by the VIP.
- The reconnect delay grows to a 300 s cap (seven of the ten reached 300 s, three reached 168 to 172 s).
- Run 3's sampler shows the victim `UP` in HAProxy's own state for the whole fault, its backend connect
  errors rising from 0 to 122 during it, and the two healthy gateways taking 12 agents each (33 to 45).
  The strongest figure is total sessions: during the fault HAProxy opened about 488 new sessions to the victim
  (302 to 790, from about 106 s after the fault until about 559 s, then flat) and 12 each to the healthy
  gateways (934 to 946, 715 to 727, flat from about 135 s). A further 22 sessions to the victim (790 to 812)
  were opened after the fault was undone.
  Current sessions to the victim stayed near 34 to 44 and fell to 10 only after the fault was undone, so
  HAProxy held sessions to the victim that no live agent was using (the fault gives no FIN or RST and the
  timeouts are 1 h). That makes current-session counts a weak basis for the leastconn explanation.
- The VIP uses `balance leastconn` [code].
- **[inferred]** Once the victim's agents disconnect it holds the
  fewest connections, so leastconn keeps choosing it for new attempts. The runs do not show why 24
  agents' attempts went elsewhere and ten did not; the sampler gives the aggregate, not each attempt's
  choice.

So the tail was not bounded within the longest window (1000 s): ten agents were still down when the fault was
removed, and then recovered after it.
Recovery after removal took 361 s (run 2) and 264 s (run 3). Run 3 is within a 300 s cap plus an attempt of
about 20 s; run 2 is about 40 s past it, so the cap alone does not explain run 2. Both are consistent with
agents waiting out a backoff, which was not tested [inferred]. **On this rig the ten stayed down while the
VIP's check could not see the fault, which is consistent with the leastconn explanation above but was not
tested against a check that can see it [inferred].** The agent's reconnect rule shapes how long recovery takes
once the cause is gone: it dials only the VIP, and its delay is the previous delay times up to three, capped
at 300 s (`agents/core/include/yuzu/agent/reconnect_backoff.hpp` [code]), which that header says can leave an
agent waiting up to 300 s. This record does not test that rule against a fault the VIP's check does see.

## Dispatch while the fault is on (single replica; not #7082 evidence)

Probes are one `os_info` command to an agent attached to the victim (a route row on the victim with a session id, which can outlive the real
stream until its lease expires) and to an agent on another node
[measured, runs 1 and 3; run 2's are invalid].

| Probe | Run 1 | Run 3 |
|---|---|---|
| +10 s, victim-attached | delivered=0 | delivered=0 |
| +10 s, other node | delivered | delivered |
| +120 s, victim-attached | delivered=0 | delivered=0 |
| +120 s, other node | delivered | delivered |
| +300 s, victim-attached | none sent (reason inferred, below) | none sent (reason inferred, below) |
| +300 s, other node | delivered | delivered |

An agent still attached to the victim was not dispatchable at +10 s or +120 s in either run [measured].
No victim-attached probe was sent at +300 s in either run, because the script sent none, apparently because no agent was listed on the
victim by then [inferred from the missing probe line; the route table was not re-read for that instant]. **So
this run shows undispatchability at 120 s and says nothing about 300 s.** It is one agent per probe on one
single-replica rig, not an answer to #7082's two-replica question, and it does not decide whether slice
13.6 enters the gate, which is not this record's to decide.

## What this does not show

- It does not show agent behaviour against a VIP whose health check fails when the agent port does. The
  13.0 record's F1 and F2p rows cover a check the fault can reach.
- It does not show the cause of the 24 / 10 split per agent, or why the same split recurs.
- Single host, one image set, three runs on three different victims. **The timings are not production
  figures and are not a decided gate criterion.**
- Run 1's recovery was not recorded (no `recovery.txt`). Run 2's probes are invalid and are excluded.
- The remaining #7051 items (the dropped-upstream fault with inventory, DEX and Spark and registration
  churn, the refusal positive control (done once since, `ws13-0-refusal-positive-control.md`), the two-replica run, the H7 control (done once since, `ws13-0-h7-control.md`) and lost-command repeat, the
  early-harness runs on the corrected clock, and the off-host archive of the CSV inputs) are **not**
  covered here.

## Raw data

The run directories and the sampler file are on the machine that ran the rig, are not in this repository,
and have no stated retention. Provenance: the rig script and `haproxy.cfg` were run from repository commit
`5c7b07f0cc` (recorded `script_sha` `fdfa178ce268`), the image tag is `s6-57f31114f8` (the tag name suggests the
commit it was built from; this was not verified; `haproxy.cfg` was not hash-checked, so it is covered by the
repository commit only by assumption), and the faults were injected at 2026-12-14T20:38:56 (run 1),
2026-12-15T11:25:51 (run 2) and 2026-12-15T16:34:37 (run 3), all on one host. SHA-256 prefixes:

| Run | `summary.json` | `recovery.txt` |
|---|---|---|
| 1 | `f6aee8ca63986dfe` | none |
| 2 | `fe48d8e78699b894` | `2093de85871e7f9f` |
| 3 | `9260a3e632e2fc35` | `6f9e4d0838bc1c5a` |

The sampler file's SHA-256 begins `20e805a05b34a2e6`. A 16-character prefix detects an accidental swap and is
not a tamper-evident chain. **No off-host copy of
the CSV inputs is kept or promised by this record**, so the figures above cannot be re-derived from the
repository alone. A same-machine archive with a per-file manifest was made on 2026-12-16 (`ws13-0-run-data-archive.md`); there is still no off-host copy, and #7051's archive item stays open.
