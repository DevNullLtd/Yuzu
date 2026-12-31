# #9696 chaos scenarios: cooldown, degraded read, back-to-back restarts

Measurement record. **No product code changed. The HA safe-to-scale gate is NOT lifted, and a second server
replica is NOT a supported deployment.** This advances #9696 and #5649; it does not close either. The rig runs
two replicas so that three questions can be measured, and a result here is evidence for this rig only.

Statements are tagged **[measured]** (read from the run data), **[code]** (read from the tree, not run) or
**[inferred]** (reasoned, not tested). Untagged sentences are method or caveats.

## Which scenarios of #9696 this covers

The original CH-2 and CH-4 to CH-8 definitions are not recoverable from the repository: the only surviving
trace is the ledger row `chaos-1-scenarios-not-run` in `governance.d/9214-replay-trigger.hEkWJ2.jsonl`. So the
scenarios below are named by the fault they inject, not by a number, and this record does not claim which
numbers they are. Mapping onto the old numbering is the project lead's to confirm.

| Scenario (this record) | Run |
|---|---|
| Cooldown: does the 60 s full-replay cooldown hold a second replay? | run |
| Degraded read: Postgres unreachable from both replicas, with and without a route row deleted by the harness | run |
| Back-to-back server restarts at three gaps | run |
| CH-2 at scale (4096 sessions on a gateway; this rig has about 33) | **not run** |
| A stale verdict interleaving with `ProxyRegister` (the verdict-to-pop window is milliseconds [inferred], not measured) | **not run**, not constructed |
| One further scenario implied by the seven in the ledger row | **not identified** |

## Setting

- **Rig [measured].** `up --upstream pair --agents 100`: two server replicas on one Postgres, three clustered
  gateways, HAProxy, CoreDNS, 100 real agents over TLS, one host. Baseline split 33/33/34 across gateways.
- **Images [measured].** `s6-57f31114f8` for server, gateway and agent, reused because no product code changed.
- **Harness.** `scripts/ha/ha-gateway-two-replica-probe.sh chaos cooldown|degraded-read|back-to-back`, run from
  three different versions of the script (below). Each run writes its summary, per-trial files and a SHA-256 manifest
  under the rig's state directory. The citable runs are `chaos-cooldown-152619`, `chaos-degraded-read-112112`
  and `chaos-back-to-back-115406`.
- **The rule under test [code].** `maybe_full_replay/3` in `gateway/apps/yuzu_gw/src/yuzu_gw_upstream.erl`
  starts a full replay when `Unknown>0` and (the list was truncated, or `Batch>0` and `Unknown*2>=Batch` and
  `Unknown>=verdict_floor`) and the 60 s cooldown, measured from the end of the last full replay, has passed.
  The floor is `max(1, min(16, Agents div 64))`, so 1 here.
- **Reading the counter [code].** `yuzu_gw_registration_replay_triggered_total{trigger="server_lost_state"}`
  is a full replay (every agent the node holds). `trigger="heartbeat"` replays only the sessions a verdict
  listed and is NOT a full replay. After a server restart the all-triggers total rose by 147 to 267 per round while
  `server_lost_state` rose by 0, because the increase is almost all `heartbeat`; read the per-label counter,
  never the total.

## Cooldown

Method: delete every live route row of the agents gateway-1 holds, so every session it holds is unknown (this
makes the evidence test pass on purpose, so only the cooldown can hold a replay back), wait for the first full
replay, delete them again at a chosen nominal gap, then record whether a second full replay started. The
harness records `measured_gap`: the time from the first replay's end until it SAW the outcome (the counter rose,
or the rows were back), not the time of the second drop, and it bins on that. It is measured to about 2 s of
polling, and the values are not spread over the four nominal gaps: they cluster at 35 to 52 s (every valid nominal 5
and 20 s trial) and at 60 to 62 s (every 35 s and 50 s trial), consistent
with a replay being decided on the 30 s heartbeat verdict [inferred, not verified]. So the four nominal gaps are
not four test points, and binning fires by the time they were seen makes "fires sit at 60 s or more"
partly circular.

| Result [measured] | Count |
|---|---|
| Trials started | 16 |
| First replay fired (trial valid) | 15 |
| First replay did not fire (trial 13, voided) | 1 |
| Second drop at a measured gap under 60 s: no second full replay | **7 of 7**, 0 fired |
| Second drop at a measured gap of 60 s or more: a second full replay | **8 of 8** fired (trial 12 was recorded "hold" and fired, see below) |

The harness classified trial 12 as a hold; that was wrong. The run's own counters show gateway-1's
`server_lost_state` went 83 to 85 across trial 12 (two full replays, the first and the second), the same as in
every trial recorded as a fire, and the one-per-trial rises of the seven holds (68, 69, 74, 75, 80, 81, 86 at the end of the seven hold trials). The
harness reads the counter, then the rows, and the second replay landed between the two reads. The run's printed
summary (7 held at 60 s or more, 1 hold) is therefore wrong on that point and is corrected here; the run files
are not edited. Trial 13's void follows from it: its first drop came about 10 s after trial 12's unrecorded
second replay, inside the cooldown of that replay, so its first drop started no full replay: a void of the series' own
making, not an unexplained one, and not counted in either row of the table. For the seven true holds the counter at the end of the trial equals the counter at the start of
the next, so a replay deferred past the harness's reading did not occur in them.

0 of 7 is a bound, not a rate. Two earlier, invalid runs each had one fire at a measured 59 s (`chaos-cooldown-090811`
trial 7 and `chaos-cooldown-170443` trial 8); the valid run did not reproduce it, and with this measurement a gap
labelled 59 s may have been 60 s or more.

Rig note: this run was made with the Postgres default `max_connections=100`.

## Degraded read

Method: reject, with a TCP reset, both replicas' connections to Postgres for 40 s, six windows per arm, 70 s
apart. Arm A deletes no route row. Arm B deletes one live route row before the fault. A window counts as
proven degraded only if both `yuzu_server_gateway_route_write_failed_total{op="session_lookup"}` and
`yuzu_server_gateway_batch_heartbeat_duration_seconds_count{outcome="degraded"}` advanced.

| Result [measured] | Arm A | Arm B |
|---|---|---|
| Windows proven degraded | 6 of 6 | 6 of 6 |
| Full replay (`server_lost_state`, gateway-1) inside the window, as the harness recorded it | 0 of 6 | 1 of 6 (window 5) |
| Full replay on gateway-1 from this window's start snapshot to the next window's start snapshot | 0 of 6 | 5 of 5 windows with a next snapshot (B1 to B5); B6's next snapshot is another run's, 97 to 98 |
| Deleted row replayed after the fault was undone | n/a | 6 of 6, in 5 to 27 s |

Per-window failed lookups were 84 to 93 and degraded batches 84 to 93.

**The harness's "1 of 6" is a measurement artefact and is corrected here.** Its per-window snapshot is taken
when the deleted row is back (5 to 27 s after the fault is undone), and in five of the six windows the full
replay had not yet happened. Gateway-1's `server_lost_state` was flat at 92 through all of arm A (and into the
first arm-B snapshot), then rose by one after every arm-B window: 92 to 93, 93 to 94, 94 to 95, 95 to 96 between
windows, 96 to 97 inside window 5 (the one with the slowest restoration, 27 s), and 97 to 98 by the next run's
first snapshot, which also spans that run's closing probe. So a full replay on the holding gateway followed one
deleted route row plus a 40 s degraded window in 5 of 6 windows by these snapshots, and in 6 of 6 by the gateway-1
log (below); gateway-2 and gateway-3 did not move.

**Revised 2026-12-30.** The text here used to say the full replay followed "in 5 of 6 windows for certain and probably
all 6" and that the mechanism was not established; the saved gateway-1 log shows 6 of 6 and the cause below.

**The mechanism (from that log; #11036).** The rule did what its code says. In
`maybe_full_replay/3`, `Batch` is the number of heartbeats in one `BatchHeartbeat` request (`length(Chunk)` in
`yuzu_gw_heartbeat_buffer`; a 1 s flush sends one or more such requests, normally one at this size), not the number of
agents the gateway holds [code]. Each of the six arm B windows was followed by "does not know 1 of the 1 session(s)"
(four windows) or "1 of the 2" (two), then "re-proxying 33 agent(s)" [measured; the log is on the measuring host only].
One unknown session therefore satisfies `Unknown*2>=Batch` in a request of one or two, and `verdict_floor(33)` is 1
[code]. In a request of three or more it does not, so a deleted row does not always start a full replay.

The earlier invalid run `chaos-degraded-read-101744` named a session in B1 and B2 and started no full replay; its B3
did ("1 of the 2"). A larger request would explain B1 and B2, but the size is logged only when a full replay starts.
Other paths that suppress the trigger (the 60 s cooldown, a full replay already pending or running, an open breaker, a skipped cast, a listed session not counted
as directory-unknown) were not excluded [inferred].

**This was already known.** The CH-3 run ([ws9696-ch3-lone-unknown-session.md](ws9696-ch3-lone-unknown-session.md),
PR #10413) deleted one route row with no database fault and saw a full replay in 6 of 10 trials, so the degraded-read
fault is not needed to produce it. The code comments intend a small node to replay everything on little evidence, with
a 60 s cooldown after a full replay ends; **whether a lone unknown session should do so is open (#10414).** The limit
is per gateway node, and repeated full replays for the same node are not explained by one lost row.

Arm A (no row deleted by the harness) had no full replay. It is "no row deleted by the harness", not "no unknown
session": the `heartbeat` label rose in every arm-A window, as it does at rest. This is not a result about what a
production fault does.

Rig note: this run was made after `max_connections` was raised to 300 (see Confounds).

## Back-to-back server restarts

Method: restart both server replicas together (one `docker restart` of both), then both again after a gap of
20, 45 or 75 s, three rounds per gap. This is two whole-tier server outages, not a staggered restart; one
replica was never left serving. Expectation,
written before the run: zero full replays and every agent registered again (the second part is not what the
timed column below measures).

| Gap | Rounds | Rounds with a full replay | Seconds from the first restart until the REST API answers again after the second (`seconds_to_all_registered` in the CSV) |
|---|---|---|---|
| 20 s | 3 | 0 | 31, 30, 31 |
| 45 s | 3 | 0 | 56, 55, 56 |
| 75 s | 3 | 0 | 86, 86, 86 |

The last column is REST login latency after the second restart, not a recovery time and not an agent
re-registration time.

[measured] 0 of 9 rounds had a full replay. 0 of 9 is a bound, not a rate. The all-triggers count per round was
147 to 267 (a floor: the counter kept rising after the snapshot), and the per-label breakdown of round 20-1 shows it is the `heartbeat` label (about 50 per gateway),
with `server_lost_state` flat. The other rounds' breakdowns were not each read; the `server_lost_state` delta
column is 0 in all nine.

## Rerun with the harness fixed (2026-12-31, #11034)

The sections above report the first runs and are kept as they were measured, and so do "Confounds",
"What this does and does not show" and "Evidence kept" below. This section reports a rerun of all
three scenarios after the harness faults that #11034 tracks were fixed. Same images (`s6-57f31114f8`), same
topology on a recreated rig, 100 agents, `max_connections=300` for every run [observed, not kept in the run
directories]. The citable rerun runs are `chaos-cooldown-010117`, `chaos-degraded-read-013044` and
`chaos-back-to-back-023435`. **It does not lift the gate.**

**What changed in the harness [code].** The cooldown watches the counter for 35 s after the rows are back before
it records a hold. Degraded-read and back-to-back count from the end of one window to the end of the next, so a
late replay is counted. A full replay that no trial, window or round counted now fails the run. Back-to-back
fails a round in which the replicas never accept a login again, or in which a replica had exited on its own before a
restart (that last check was added after the runs below). The faults injected are the same.

**Scripts [measured].** The cooldown and degraded-read runs are commit `fa8e99d8f6` (script hash
`cb287fe3f452`, `dirty_paths=0`). Under that commit an uncounted replay was printed but did not fail the cooldown
run; the line read 0. Later commits change pass/fail and reporting only. One further cooldown trial at
`b214929859` (`chaos-cooldown-023143`, script hash `72f8481ad25d`, nominal gap 5 s) held, with 0 harness failures.

### Cooldown (`chaos-cooldown-010117`)

| Result [measured] | Count |
|---|---|
| Trials started, first replay fired | 16, 16 |
| Second drop at a measured gap under 60 s (33 to 36 s and 50 to 51 s): no second full replay | **8 of 8**, 0 fired |
| Second drop at a measured gap of 60 or 61 s: a second full replay | **8 of 8** fired |
| Full replays not counted by any trial | 0 |
| Harness failures | 0 |

[measured] As in the first run, the gap is timed to when the outcome was seen and falls in clusters, so the
nominal gaps are not four test points, and binning the fires this way is partly circular [inferred]. The 60 s edge
is also resolved only to about 2 s (1 s polling, and up to 1 s of jitter before a replay starts [code]). In the
gateway-1 log of this run the eight second replays start 60.1 to 61.7 s after the first ones [measured].

The `server_lost_state` total across the three gateways went from 0 to 24: 16 first replays and 8 second ones. The
`notify_loss`, `manual` and `breaker` labels stayed 0.

### Degraded read (`chaos-degraded-read-013044`)

| Result [measured] | Arm A | Arm B |
|---|---|---|
| Windows proven degraded | 6 of 6 | 6 of 6 |
| Windows with a full replay, start of window to end of its 70 s gap | 0 of 6 | **1 of 6** (B2) |
| Deleted row replayed after the fault was undone | n/a | 6 of 6, in 9 to 26 s |

Failed lookups per window were 55 to 69, lower than in the first run (84 to 93). No full replay went uncounted and
there were 0 harness failures.

**Arm B did not reproduce the first run's proportion** (5 of 6 by snapshots there). The gateway-1 log for this run
has one full-replay line, in window B2: the directory did not know 1 of the 2 sessions of a heartbeat batch, and 33
agents were replayed [measured]. A request holding three or more heartbeats does not meet the rule with one unknown
session [code], which would explain the other five windows [inferred]; the request size is logged only when a full
replay starts, and the other things that suppress the trigger were not excluded. So do not read either run's
proportion as a property of the fault: it depends on something neither run controlled.

### Back-to-back

The first rerun (`chaos-back-to-back-020059`, commit `fa8e99d8f6`) is **not** nine good rounds. In round 45 s, 1, one replica logged
`Failed to start gRPC server` on restart, shut itself down and stayed down (the rig sets no restart policy) until
the next round restarted it about six minutes later [measured from its log; that the process exited is inferred].
The same message is tracked in #5181, there on a first boot. The harness gave up on the login after 240 s, recorded
295 s as that round's time and reported 0 harness failures. That was a second way for this harness to report a clean
run that was not one; it is fixed in `e0983b3cfc`.

The second rerun (`chaos-back-to-back-023435`, commit `e0983b3cfc`, script hash `f4dc9aa1687e`,
`dirty_paths=0`) is the citable one [measured]:

| Gap | Rounds | Rounds with a full replay | Seconds from the first restart until login works again after the second |
|---|---|---|---|
| 20 s | 3 | 0 | 30, 31, 31 |
| 45 s | 3 | 0 | 55, 56, 56 |
| 75 s | 3 | 0 | 85, 85, 86 |

No full replay went uncounted and there were 0 harness failures. As in the first run, the last column is REST login
latency, not agent re-registration.

### Evidence

Run directories as above, under the rig's state directory, each with a SHA-256 manifest. One replica's log (server-1, 02:08 to 02:16) and the three
gateway logs (01:01 to 01:59, so not covering the back-to-back runs) are in `~/.local/share/yuzu/evidence/11034-b2b-hang/` with a `SHA256SUMS`. All of it is on the measuring host
only, with no retention period set.

## Harness limits, stated

Found in review; not fixed unless a bullet says so; this is a lab harness run by hand, one run at a time.

- **No run lock.** Nothing locks the rig state directory; `chaos_begin` undoes any leftover fault, so a second
  run started during the first run's fault window would void it. The output directory is named by time of day
  only.
- **A killed run can leave a fault in place.** SIGINT and SIGTERM undo the fault; a SIGKILL during the
  degraded-read window leaves the Postgres reject rules in the server containers until `restore` or a
  restart of those containers. The undo flushes the whole OUTPUT chain of the two server containers, not one
  rule.
- **A server crash in a window reads as "not proven".** Degraded-read checks only that the gateways did not
  restart; a replica that restarted under the fault resets its counters and the window is voided for the wrong
  cause. No window here had zero deltas, so none was voided.
- **"Held" in the cooldown means the rows came back.** Lease renewal could in principle restore rows without a
  replay, and an absent queue-depth metric reads as idle, which would shorten the measured gap.
- **"Harness failures: 0" was not "every outcome read correctly" in the first runs.** The cooldown read the counter
  and then the rows, so a replay landing between the two was recorded as a hold (trial 12), and the degraded-read
  snapshot was taken when the row was back, before a later full replay. Neither raised a harness failure; the
  corrections above come from reading those runs' own counter snapshots. Both are fixed (#11034, see the rerun
  section). Two limits remain [code]: a replay first seen during the cooldown's 35 s watch is binned by when it
  was seen. `chaos ch3` was not changed: its inside-cooldown trials read the counter once, 40 s after the second
  drop, and it does not check the whole run for uncounted full replays.
- **Order of the end-of-run markers.** The `INVALID` marker is removed before `COMPLETE` is written, so a kill
  in between leaves neither.

## Confounds, stated

- **The rig changed mid-series.** The cooldown run used `max_connections=100`; the degraded-read run and the
  back-to-back run used 300. At 100, the two replicas held about 97 of the slots, and the harness's
  `yuzu`-role reads returned nothing. The harness now reads Postgres as the superuser. Each replica held about
  50 connections against a `--postgres-pool-size` default of 16 [observed during the series; the connection counts and the two `max_connections` values are not kept in the
  citable run directories; not explained]. After the change they held 13 each. The cause is unknown, so
  nothing here supports sizing a production `max_connections`, or assuming N replicas need N times the pool
  size. Tracked in #11035.
- **A rate limit hid failures in earlier runs.** The server REST limiter defaults to 100 requests per second
  per source IP and answers 429. The closing probe's burst of about 400 requests was scored `rig_error` in two
  earlier cooldown runs. The probe client now staggers its sends by 15 ms. Those runs are not used.
- **A harness bug in earlier degraded-read runs.** `wait_for ... test "$(...)"` evaluated its substitution
  once, so "the fleet is registered again" never waited. Fixed in `9fd9e872b4`; the runs before it are not used.
- **The restore wait.** The cooldown run's rows-back loop waits 240 s (earlier runs used 90 s, too short); its
  other `wait_for` waits are 90 s.
- **Fleet imbalance.** After a disturbance the agents stay where they landed (no failback; that is WS-15), so
  the split was restored by restarting the agents before the later runs. The three runs did not all start from
  the same split.
- **The three runs used three versions of the script.** Each run's `meta.txt` records a script hash that
  matches a committed version [measured]: the cooldown run is `4d1e93204981`, which is commit `76754c8087` (it has
  the row-count baseline, the 240 s restore wait and the paced closing probe, and NOT the later `wait_for` fix
  or the superuser Postgres read); the degraded-read and back-to-back runs are `d098cdaf46c0`, which is commit
  `b987e1d7fc` (all fixes). The cooldown run's `meta.txt` records head `dfa05b7b59` and `dirty_paths=2`, and the
  script hash is what identifies what ran. The later fixes do not change what the cooldown run measured
  [inferred]: the one-shot `wait_for` it still carried sat on a path that only waits for the fleet to be
  registered again before the next trial, and the run's restore record shows the rows were back each time. It
  stayed valid at `max_connections=100` because its reads happened to succeed then; the starvation that voided
  the earlier degraded-read runs was seen there and not in this run.
- **HEAD is not any first run's script.** The script has changed since all three first-run versions. The rerun
  section names the commits its own runs used.
- **Small counts, one host, 100 agents.** About 50 times fewer sessions than the 4096 a gateway holds at its
  cap.

## What this does and does not show

- **[measured]** On this rig, a second full replay inside the 60 s cooldown did not start in 7 trials, and
  started in 8 of 8 trials past it. That is consistent with the rule, at a count too small to call a rate.
- **[measured]** Two replicas losing Postgres for 40 s, with no route row deleted by the harness, was followed by
  no full replay in 6 of 6 windows; with one row deleted it was followed by a full replay on the holding gateway
  in 6 of 6 windows by the gateway log (5 of 6 by the counter snapshots), as the rule allows on a node this small
  when the request holds one or two heartbeats (see Degraded read; open as #10414); every window was proven degraded.
- **[measured]** Restarting both replicas together, twice, 20, 45 and 75 s apart started no full replay in 9 of 9 rounds, and
  the REST API answered again after the second restart at 31, 56 and 86 s, each the gap plus about 11 s. That
  column is NOT a measure of agents re-registering: the route directory stays in Postgres across a server
  restart, so the registered-route count is already full when the servers come back, and the timer stops at
  the first successful login [code]. The run's later `fleet_registered` wait passed in every round, but its
  time was not recorded, so how long agents took to re-register is not measured here.
- **Not shown:** the stale-verdict interleaving, CH-2 at scale, any fleet of 128 or more agents (floor 2 or
  more), more than one host, load on Postgres or on dispatch while a replay runs, and the unidentified
  eighth scenario.
- It does not decide whether any #5649 or #5648 gate item is met. That is the project lead's call.

## Evidence kept

The runs' summaries, per-window and per-trial CSVs, per-gateway metric snapshots and SHA-256 manifests are
under the rig's state directory on the machine that ran them. The gateway-1 log behind the mechanism
section is not in that directory or its manifests: it was saved on 2026-12-29 to
`~/.local/share/yuzu/evidence/9696-chaos-2026-12/logs/yuzu-ha-gw-2r-gateway-1-1.log` (listed in the `SHA256SUMS`
beside `logs/`; SHA-256 `c56f6f05a7b13a4736fa5957de06da89accf8105cffcc955df94a8a58f616c53`), on the same machine only, with no retention period set. None of it is in this repository and no
retention period is stated, so the counts above cannot be re-audited from the repository alone.

## Reproducing

`up --tag <tag> --agents 100 --upstream pair`, then `chaos cooldown`, `chaos degraded-read` and
`chaos back-to-back`, then `down`. Prerequisites, ports and lock rules are in
[ws13-6-two-replica-probe.md](ws13-6-two-replica-probe.md) "Reproducing". The rig binds ports 8080 and 50051,
so run it only where no other rig or UAT stack is up. Raise Postgres `max_connections` first, or the replicas'
connections starve the harness.
