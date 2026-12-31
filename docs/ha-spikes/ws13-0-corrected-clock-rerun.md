# #7051: the early-harness failover cells repeated on the corrected clock

Measurement record. **No product code changed. The HA safe-to-scale gate is NOT lifted, and a second server
replica is NOT a supported deployment.** This advances #7051 (follow-up item 5 of
[ws13-0-gateway-failover.md](ws13-0-gateway-failover.md)); it does not close it. The rig is the single-replica
WS-13 13.0 failover spike on one host, and a result here is evidence for this rig only.

## Why

Most of the 45 runs in the 13.0 record took fault timestamps from a `date` that ran up to 0.9 s ahead in about
one call in ten, so their durations may be optimistic by up to about a second. The harness now reads the clock
from the shell. This repeats the 100-agent and 300-agent cells of its failover table.

## Setting, and how it differs from the 13.0 runs

- **The build differs, so this is not a clock-only comparison.** The 13.0 images (`416cf12d2`) no longer exist on
  the host. These runs use the images tagged `s6-57f31114f8`, as the later follow-up records do. Only the gateway
  image was built from that commit; the server and agent images are the earlier `s4-9214` build under a second tag, as
  [ws5649-converge-100-agents.md](ws5649-converge-100-agents.md) records. Local image IDs: server `49ad7bbfa437`,
  gateway `8840801c0165`, agent `fbf211cb5408`. A difference from a 13.0 figure cannot be put down to the clock.
- One host, one server replica, three clustered gateways, HAProxy, CoreDNS (shuffled zone), 2026-12-30. Harness
  `scripts/ha/ha-gateway-failover-spike.sh` at `origin/dev` `75108ae18f` (blob `e9249998b721`, the `script_sha` in every run).
- **The probes are not comparable with 13.0.** The harness now probes a seeded sample of the agents that were on the
  victim at fault time, at +10 s and +120 s, whatever their state. In the probe tables "on the victim" means on the
  victim at fault time; by +120 s these probes can reach re-attached agents. "+10 s" and "+120 s" name the start of a
  batch: probes go one after another about 6 s apart, so the first batch runs to about +30 s. It also records the response status
  (column F).
- **Some runs were on a busy host.** Three 100-agent DNS runs (`run-F1-dns-133103`, `run-F1g-dns-134534`,
  `run-F2p-dns-140112`) started at a 1-minute load of 34 to 41: the settle step waited its full 300 s for the load to
  fall and went on anyway. They include the only graceful-stop and the only DNS full-partition run. The other fault
  runs started between 1.8 and 11.2. What loaded the host was not established.
- **Victim.** The three single-node runs forced `gateway-1` (`--victim gateway-1`); every other fault run killed or cut
  the node holding the most agents. Under the forced choice the victim held 86 to 124 of 300 agents (107-108 in 13.0).
- **Address switch.** The first VIP run at each size and the 100-agent single-node run were started with
  `SPIKE_ALLOW_SWITCH=1`, which lets the harness recreate the agents for a new address.
- **Settle step.** The 100-agent runs used the harness's own settle. It restarts agents one at a time, about 25
  minutes at 300, so the 300-agent runs restarted them in parallel from an outer script (run `restore`, parallel
  `docker restart`, wait for 300 routable, 20 s, wait for load at or below 12) and passed `--no-settle`; their
  `meta.txt` says `settled=0`.
- **Not repeated:** the 20-agent cells, and the port-only fault (F2), which has a later long-window record
  ([ws13-0-f2-long-window-100-agents.md](ws13-0-f2-long-window-100-agents.md)). F3, F3x and the 13.0 NOFAULT
  controls are also not repeated as cells.

## Runs

24 fault runs, all injected. (Besides the self-check stop below, the batch was stopped once, during the settle before the first 300-agent run and before
any fault, to change the settle step.) 10 carry the harness's `INVALID` marker, every one for management
placement: 6 "management holder changed" (in five, the node killed or cut was the one holding the server's
management connection, so it moved; in `run-F1-dns-163824` it was not, and the end reading named two nodes, `gw1` and
`gw3`, which was not investigated) and 4 "management holder unreadable" (three single-node runs, where the server dials
`gateway-1` directly and HAProxy has no session to read, and the first run after a server recreate). The marker is
about which node held the connection. It does not mean a run's timings were measured wrongly, but placement does matter
for probes. The exporter leaves marked runs out of its tables, so
both are given below. One earlier no-fault run moved no agent and delivered all four probes; the harness reported it failed for the same
first-run "unreadable" reason, which stopped the outer script until it was restarted past that step. It is in neither
table set.

## Result

**No figure here is an SLO, a recovery-time commitment or a capacity limit, and none should set an alert threshold.**
"Peak regs/s" is what this fleet size produced, not what the gateways or server can take. Cells have 1 to 3 runs.

No cell's median re-registration time moved by more than about 2 s from the 13.0 table, in either direction. With a
different build, different host loads and few runs, this neither confirms the 13.0 figures nor bounds the clock error,
which was at most about 1 s. The
worst-case values stayed within about 2 s except one: a 100-agent redispatch kill (`run-F1-vip-151207`, 1-minute
load 2.88) reached 22.3 s, against 15.7-16.3 s in 13.0; the other two runs of that cell reached 15.8 and 16.5 s.
The cause was not investigated. It is the slowest of 34 agents, is kept in the tables, and means 16 s is not an upper
bound for that cell. With the management address on `gateway-1` and that node killed, 0 of 30 probes
were delivered (25 "gateway unavailable", 5 accepted with no result), as 13.0 found (H7). All three of those runs carry
the placement marker. With management behind the VIP, every +120 s probe was delivered; the undelivered ones were all
at +10 s (13 in the kill runs returned a failure status, 21 in the full-partition runs were accepted with no result). This rerun does not test or retire finding 10 (commands accepted and never
delivered): the port-only fault was not repeated, and the only full-partition run that started with management on the
partitioned node was `run-F2p-vip-150234`, where the connection moved during the run.

## Tables: all 24 runs, including the placement-marked ones

The exporter fills the fault table's non-routable and tombstoned columns only for F3 and F3x, so they show "-" here.
`results.csv` does record such agents: all 42 in the graceful-stop run `run-F1g-dns-134534` (non-routable and tombstoned
at +3 s), 3 non-routable at +61 s in `run-F2p-dns-140112`, and 1 and 2 (both) at +8 to +13 s in `run-F1-dns-161652`
and `run-F1-dns-163824`. In every fault run all the victim's agents re-registered.

Derived by exporting from a copy of the run directories with the `INVALID` files removed. The originals keep them.

| Fault | Addressing | Mgmt addr | Agents | Runs | On victim | Re-registered | Noticed p50 (s) | Re-registered p50 (s) | p99 (s) | Worst (s) | Peak regs/s | Peer FIN/RST (ms) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| F1 kill | DNS | VIP | 100 | 3 | 34-38 | all | 6.6-7.7 | 8.8-9.6 | 12.4-13.0 | 12.4-13.0 | 9-12 | 40-61 |
| F1 kill | DNS | single node | 100 | 1 | 29 | all | 7.6 | 9.8 | 13.0 | 13.0 | 8 | 44 |
| F1 kill | DNS | VIP | 300 | 2 | 107-122 | all | 7.2-7.3 | 9.3-9.4 | 12.9 | 13.0 | 21-25 | 36-40 |
| F1 kill | DNS | single node | 300 | 2 | 86-124 | all | 6.7-7.2 | 9.2 | 12.7-13.0 | 12.7-13.0 | 23-24 | 34-40 |
| F1 kill | VIP, default | VIP | 100 | 3 | 34 | all | 6.7-7.5 | 18.3-20.3 | 23.3-26.3 | 23.3-26.3 | 8-11 | 30-38 |
| F1 kill | VIP, redispatch | VIP | 100 | 3 | 34 | all | 7.0-8.4 | 12.8-14.2 | 15.8-22.3 | 15.8-22.3 | 8-11 | 34-38 |
| F1 kill | VIP, default | VIP | 300 | 1 | 101 | all | 7.6 | 19.2 | 25.2 | 25.2 | 22 | 40 |
| F1 kill | VIP, redispatch | VIP | 300 | 1 | 101 | all | 7.4 | 13.2 | 16.0 | 16.1 | 24 | 41 |
| F1g graceful stop | DNS | VIP | 100 | 1 | 42 | all | 7.4 | 10.1 | 15.1 | 15.1 | 12 | 9715 |
| F2p full partition | DNS | VIP | 100 | 1 | 35 | all | 47.4 | 49.4 | 63.1 | 63.1 | 4 | - |
| F2p full partition | VIP, default | VIP | 100 | 3 | 34 | all | 22.6-23.5 | 24.5-25.8 | 27.8-28.9 | 27.8-28.9 | 7-10 | 15738-16013 |
| F2p full partition | VIP, redispatch | VIP | 100 | 2 | 34 | all | 24.1-24.2 | 26.3-26.4 | 28.8-29.3 | 28.8-29.3 | 9-12 | 16396-16471 |
| F2p full partition | VIP, default | VIP | 300 | 1 | 100 | all | 22.4 | 24.5 | 27.9 | 28.0 | 26 | 15364 |

| Run | Fault | Addressing | Agents | On victim | Moved | Victim /readyz non-200 | Breaker opened (s) | Non-routable (k / N, when s) | Tombstoned (k / N, when s) | Undo: ready / all routable (s) |
|---|---|---|---|---|---|---|---|---|---|---|
| F2p-dns-140112 | F2p | DNS | 100 | 35 | 35 | none to +157s | 162 | - | - | 6 / 7 |
| F2p-vip-143930 | F2p | VIP | 100 | 34 | 34 | none to +157s | 160 | - | - | 15 / 15 |
| F2p-vip-144843 | F2p | VIP | 100 | 34 | 34 | none to +156s | 161 | - | - | 16 / 16 |
| F2p-vip-150234 | F2p | VIP | 100 | 34 | 34 | none to +157s | 158 | - | - | 19 / 19 |
| F2p-vip-153906 | F2p | VIP | 100 | 34 | 34 | none to +157s | 158 | - | - | 13 / 13 |
| F2p-vip-154948 | F2p | VIP | 100 | 34 | 34 | none to +156s | 157 | - | - | 12 / 12 |
| F2p-vip-165243 | F2p | VIP | 300 | 100 | 100 | 158 | 158 | - | - | 33 / 33 |

| Fault | Mgmt addr | Probe target | Probes | Delivered (Y) | Server-synthesised failure scored as delivered by the old harness (S) | Gateway unavailable (U) | Failure status (F) | Accepted, no result (T) | Other |
|---|---|---|---|---|---|---|---|---|---|
| F1 | VIP | on the victim | 78 | 65 | 0 | 0 | 13 | 0 | 0 |
| F1 | VIP | other node, had been on the victim | 37 | 37 | 0 | 0 | 0 | 0 | 0 |
| F1 | VIP | unaffected node | 15 | 15 | 0 | 0 | 0 | 0 | 0 |
| F1 | single node | on the victim | 18 | 0 | 0 | 13 | 0 | 5 | 0 |
| F1 | single node | other node, had been on the victim | 6 | 0 | 0 | 6 | 0 | 0 | 0 |
| F1 | single node | unaffected node | 6 | 0 | 0 | 6 | 0 | 0 | 0 |
| F1g | VIP | on the victim | 6 | 6 | 0 | 0 | 0 | 0 | 0 |
| F1g | VIP | other node, had been on the victim | 4 | 4 | 0 | 0 | 0 | 0 | 0 |
| F2p | VIP | on the victim | 42 | 21 | 0 | 0 | 0 | 21 | 0 |
| F2p | VIP | other node, had been on the victim | 23 | 23 | 0 | 0 | 0 | 0 | 0 |
| F2p | VIP | unaffected node | 5 | 5 | 0 | 0 | 0 | 0 | 0 |

## Tables: only the 14 unmarked runs

"Unmarked" refers only to management placement. In all 14 unmarked runs the victim did not hold the management
connection, so these probe results say nothing about that case. The graceful-stop and DNS full-partition rows are single
runs started at a load of 34 to 41, and the DNS kill row in the all-runs table includes one such run.

Four cells have only marked runs and are absent here: the single-node kills at 100 and at 300 agents, the DNS kill at
300 and the default-VIP kill at 300.

| Fault | Addressing | Mgmt addr | Agents | Runs | On victim | Re-registered | Noticed p50 (s) | Re-registered p50 (s) | p99 (s) | Worst (s) | Peak regs/s | Peer FIN/RST (ms) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| F1 kill | DNS | VIP | 100 | 1 | 38 | all | 6.6 | 9.3 | 12.9 | 12.9 | 10 | 40 |
| F1 kill | VIP, default | VIP | 100 | 3 | 34 | all | 6.7-7.5 | 18.3-20.3 | 23.3-26.3 | 23.3-26.3 | 8-11 | 30-38 |
| F1 kill | VIP, redispatch | VIP | 100 | 2 | 34 | all | 7.0-8.0 | 12.8-13.2 | 15.8-22.3 | 15.8-22.3 | 10-11 | 34-37 |
| F1 kill | VIP, redispatch | VIP | 300 | 1 | 101 | all | 7.4 | 13.2 | 16.0 | 16.1 | 24 | 41 |
| F1g graceful stop | DNS | VIP | 100 | 1 | 42 | all | 7.4 | 10.1 | 15.1 | 15.1 | 12 | 9715 |
| F2p full partition | DNS | VIP | 100 | 1 | 35 | all | 47.4 | 49.4 | 63.1 | 63.1 | 4 | - |
| F2p full partition | VIP, default | VIP | 100 | 2 | 34 | all | 22.6-23.5 | 24.5-25.8 | 28.6-28.9 | 28.6-28.9 | 7 | 15933-16013 |
| F2p full partition | VIP, redispatch | VIP | 100 | 2 | 34 | all | 24.1-24.2 | 26.3-26.4 | 28.8-29.3 | 28.8-29.3 | 9-12 | 16396-16471 |
| F2p full partition | VIP, default | VIP | 300 | 1 | 100 | all | 22.4 | 24.5 | 27.9 | 28.0 | 26 | 15364 |

| Fault | Mgmt addr | Probe target | Probes | Delivered (Y) | Server-synthesised failure scored as delivered by the old harness (S) | Gateway unavailable (U) | Failure status (F) | Accepted, no result (T) | Other |
|---|---|---|---|---|---|---|---|---|---|
| F1 | VIP | on the victim | 42 | 34 | 0 | 0 | 8 | 0 | 0 |
| F1 | VIP | other node, had been on the victim | 19 | 19 | 0 | 0 | 0 | 0 | 0 |
| F1 | VIP | unaffected node | 9 | 9 | 0 | 0 | 0 | 0 | 0 |
| F1g | VIP | on the victim | 6 | 6 | 0 | 0 | 0 | 0 | 0 |
| F1g | VIP | other node, had been on the victim | 4 | 4 | 0 | 0 | 0 | 0 | 0 |
| F2p | VIP | on the victim | 36 | 18 | 0 | 0 | 0 | 18 | 0 |
| F2p | VIP | other node, had been on the victim | 19 | 19 | 0 | 0 | 0 | 0 | 0 |
| F2p | VIP | unaffected node | 5 | 5 | 0 | 0 | 0 | 0 | 0 |

## Data

`ws13-0/rerun-2026-12-30/results.csv` and `probes.csv` hold every run, the no-fault run included, with the
`invalid` column as recorded. The `table-*.md` files beside them are the exporter's unmarked-run tables. Raw run directories, and the two outer scripts with their logs (`rerun-driver/rerun-7051.sh`,
`rerun-7051-300.sh`), are on the measuring host only, under `~/.local/share/yuzu/ws13-spike/585146-1033/`. There is no
off-host copy and no retention period is set; if that copy is lost, the figures cannot be re-derived or audited from
raw data.
