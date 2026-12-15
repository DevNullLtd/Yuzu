# #7051: the port-only VIP fault (F2) with a window long enough for every victim

Measurement record. **No product code changed. The HA safe-to-scale gate is NOT lifted, and a second server
replica is NOT a supported deployment.** This advances #7051 (its first item); it does not close it. The rig
is the single-replica WS-13 13.0 failover spike, one host, and a result here is evidence for this rig only.

Statements are tagged **[measured]** (read from the run data), **[code]** (read from the repository, not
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
- **Images [measured].** `yuzu-spike-{server,gateway,agent}:s6-57f31114f8`, one consistent set. Nothing
  here tests that servers and gateways of different builds work together.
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
total sessions, backend connect errors, status), which is not part of the script and was run beside it.

## Result

**Ten of the 34 victim agents did not re-register in any run, in a window of up to 1000 s [measured].**

| | Run 1 (400 s) | Run 2 (1000 s) | Run 3 (600 s) |
|---|---|---|---|
| Victim agents | 34 | 34 | 34 |
| Lost the connection, median / max | 117.8 / 129.4 s | 115.3 / 128.2 s | 117.8 / 129.0 s |
| Re-registered in the window, count | 24 | 24 | 24 |
| Re-registered, median / max | 119.8 / 139.1 s | 117.4 / 137.9 s | 121.3 / 134.8 s |
| Never re-registered in the window | 10 | 10 | 10 |
| Peak registrations per second | 2 | 2 | 3 |
| `busy` / refusal in any agent or gateway log | 0 | 0 | 0 |
| Any gateway `/readyz` non-200 | never | never | never |
| Recovery after undoing the fault: victim `/readyz` 200 | not recorded | 1 s | 1 s |
| Recovery: all 100 routable | not recorded | 361 s | 264 s |

The 24 that moved all changed gateway node and none reverted to the first node, in every run [measured].
The same 24 / 10 split in three runs on different victims suggests a deterministic cause, not chance
[inferred]; the runs do not show which agents are in which group.

The window length does not change the result: 10 stay down at 400, 600 and 1000 s [measured]. The
re-registration figures here agree with the 13.0 record's F2 VIP row (24 of 34, 114.8-116.5 s noticed,
117.6-121.9 s re-registered), so this is a confirmation of that row plus the longer windows, not a new
figure for it.

## Why the ten stay down

Read from run 2's agent logs and run 3's HAProxy sampler [measured]:

- Each of the ten logs "Connection lost", then 9 to 32 `Failed to register ... UNAVAILABLE ... Handshake
  read failed`, and never `Subscribe stream opened`. Every error names the VIP address
  (`10.77.12.20:50051`): the agent has one address and each retry is a fresh choice by the VIP.
- The reconnect delay grows to a 300 s cap (seven of the ten reached 300 s, three reached 168 to 172 s).
- Run 3's sampler shows the victim `UP` in HAProxy's own state for the whole fault, its backend connect
  errors rising from 0 to 122 during it, and the two healthy gateways taking 12 agents each (33 to 45).
  Sessions HAProxy held to the victim fell only from 44 to 34 over the window.
- The VIP uses `balance leastconn` [code]. **[inferred]** Once the victim's agents disconnect it holds the
  fewest connections, so leastconn keeps choosing it for new attempts. The runs do not show why 24
  agents' attempts went elsewhere and ten did not; the sampler gives the aggregate, not each attempt's
  choice.

So the tail is not a finite worst case: it runs until the fault is removed, then up to the reconnect cap.
Recovery after removal took 361 s and 264 s, both below the 300 s cap plus an attempt of about 20 s, which
fits stuck agents waiting out a backoff [inferred]. **This is a property of a health check that cannot see
the fault, on this rig. It is not a finding about the agent's reconnect logic**, and it says nothing about a
fault the VIP's check does see.

## Dispatch while the fault is on (#7082's trigger, single replica)

Probes are one `os_info` command to an agent attached to the victim and to an agent on another node
[measured, runs 1 and 3; run 2's are invalid].

| Probe | Run 1 | Run 3 |
|---|---|---|
| +10 s, victim-attached | delivered=0 | delivered=0 |
| +10 s, other node | delivered | delivered |
| +120 s, victim-attached | delivered=0 | delivered=0 |
| +120 s, other node | delivered | delivered |
| +300 s, victim-attached | not sent | not sent |
| +300 s, other node | delivered | delivered |

An agent still attached to the victim was not dispatchable at +10 s or +120 s in either run [measured].
No victim-attached probe was sent at +300 s in either run, because the script found no agent listed on the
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
  churn, the refusal positive control, the two-replica run, the H7 control and lost-command repeat, the
  early-harness runs on the corrected clock, and the off-host archive of the CSV inputs) are **not**
  covered here.

## Raw data

The run directories and the sampler file are on the machine that ran the rig, are not in this repository,
and have no stated retention. The sampler file's SHA-256 begins `20e805a05b34a2e6`. **No off-host copy of
the CSV inputs is kept or promised by this record**, so the figures above cannot be re-derived from the
repository alone. #7051's archive-with-manifest item stays open.
