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
| Degraded read: Postgres unreachable from both replicas, with and without one unknown session | run |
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
- **Reading the counter [measured].** `yuzu_gw_registration_replay_triggered_total{trigger="server_lost_state"}`
  is a full replay (every agent the node holds). `trigger="heartbeat"` replays only the sessions a verdict
  listed and is NOT a full replay. After a server restart the all-triggers total rose by 147 to 267 per round while
  `server_lost_state` rose by 0, because the increase is almost all `heartbeat`; read the per-label counter,
  never the total.

## Cooldown

Method: delete every live route row of the agents gateway-1 holds, so every session it holds is unknown (this
makes the evidence test pass on purpose, so only the cooldown can hold a replay back), wait for the first full
replay, delete them again at a
chosen nominal gap, then record whether a second full replay started. The gap is measured from the first
replay's end to about 2 s resolution, so the harness records the measured gap and bins on it, not on the
nominal one.

| Result [measured] | Count |
|---|---|
| Trials started | 16 |
| First replay fired (trial valid) | 15 |
| First replay did not fire (trial 13, voided) | 1 |
| Second drop at a measured gap under 60 s: cooldown held | **7 of 7**, 0 fired |
| Second drop at a measured gap of 60 s or more: fired | **7 of 8**; 1 held |

A "held" outcome means the rows came back, and no second full replay had been seen by then; the harness did not
re-read the counter afterwards, so a replay deferred past that point would not show. The seven fires at nominal
gaps of 35 and 50 s all sit at a measured 60 to 62 s, which is consistent with a replay held back until the
cooldown expired [inferred], and 6 of the 8 trials in that bin measured exactly 60 s, so "a measured 60 s" is
weak evidence about the true gap (the measurement can err in either direction). Of the 16 trials, 15 were valid
and 1 void; "harness failures: 0" does not count void trials.

The one hold at a measured 60 s (trial 12) is not a cooldown result: the evidence was that every session was
unknown, so it says nothing about the cooldown. 0 of 7 is a bound, not a rate. An earlier, invalid run had one
fire at a measured 59 s; the valid run did not reproduce it, and the gap's 2 s resolution means a gap labelled
59 s may have been 60 s or more.

Rig note: this run was made with the Postgres default `max_connections=100`.

## Degraded read

Method: reject, with a TCP reset, both replicas' connections to Postgres for 40 s, six windows per arm, 70 s
apart. Arm A has no unknown session. Arm B deletes one live route row before the fault. A window counts as
proven degraded only if both `yuzu_server_gateway_route_write_failed_total{op="session_lookup"}` and
`yuzu_server_gateway_batch_heartbeat_duration_seconds_count{outcome="degraded"}` advanced.

| Result [measured] | Arm A | Arm B |
|---|---|---|
| Windows proven degraded | 6 of 6 | 6 of 6 |
| Windows with a full replay (`server_lost_state`) | 0 of 6 | 1 of 6 (window 5) |
| Deleted row replayed after the fault was undone | n/a | 6 of 6, in 5 to 27 s |

Per-window failed lookups were 84 to 93 and degraded batches 84 to 93.

Window B5: `server_lost_state` rose from 96 to 97 on gateway-1 only (gateway-2 and gateway-3 did not move).
Gateway-1 is the gateway holding the deleted row's agent, and the unknown session was present in that window,
so a full replay there may be the rule working as written. It happened in 1 of 6 arm-B windows and in none of
the other five, and **the reason it fired in this window and not the others is not established**: the logs
were not read for the batch size, and this record does not claim a mechanism. It also had the slowest
restoration of the deleted row (27 s). Arm A, which has no unknown session, had none.

Rig note: this run was made after `max_connections` was raised to 300 (see Confounds).

## Back-to-back server restarts

Method: restart both server replicas together (one `docker restart` of both), then both again after a gap of
20, 45 or 75 s, three rounds per gap. This is two whole-tier server outages, not a staggered restart; one
replica was never left serving. Expectation,
written before the run: zero full replays and every agent registered again (the second part is not what the
timed column below measures).

| Gap | Rounds | Rounds with a full replay | Seconds from the first restart until the REST API answers again after the second (`seconds_to_all_registered` in the CSV) |
|---|---|---|---|
| 20 s | 3 | 0 | 30, 31, 31 |
| 45 s | 3 | 0 | 55, 56, 56 |
| 75 s | 3 | 0 | 86, 86, 86 |

The last column is REST login latency after the second restart, not a recovery time and not an agent
re-registration time.

[measured] 0 of 9 rounds had a full replay. 0 of 9 is a bound, not a rate. The all-triggers count per round was
147 to 267, and the per-label breakdown of round 20-1 shows it is the `heartbeat` label (about 50 per gateway),
with `server_lost_state` flat. The other rounds' breakdowns were not each read; the `server_lost_state` delta
column is 0 in all nine.

## Harness limits, stated

Found in review and not fixed here; this is a lab harness run by hand, one run at a time.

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
- **Order of the end-of-run markers.** The `INVALID` marker is removed before `COMPLETE` is written, so a kill
  in between leaves neither.

## Confounds, stated

- **The rig changed mid-series.** The cooldown run used `max_connections=100`; the degraded-read run and the
  back-to-back run used 300. At 100, the two replicas held about 97 of the slots, and the harness's
  `yuzu`-role reads returned nothing. The harness now reads Postgres as the superuser. Each replica held about
  50 connections against a `--postgres-pool-size` default of 16 [observed during the series; the connection counts and the two `max_connections` values are not kept in the
  citable run directories; not explained]. After the change they held 13 each. The cause is unknown, so
  nothing here supports sizing a production `max_connections`, or assuming N replicas need N times the pool
  size. This is recorded here and not filed as an issue.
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
- **HEAD is not any run's script.** The script at the commit that carries this record differs from all three
  run versions (later commits fix the cooldown void-trial wait, an unbound variable and comments). No run was
  repeated on it.
- **Small counts, one host, 100 agents.** About 50 times fewer sessions than the 4096 a gateway holds at its
  cap.

## What this does and does not show

- **[measured]** On this rig, a second full replay inside the 60 s cooldown did not start in 7 trials, and
  started in 7 of 8 trials past it. That is consistent with the rule, at a count too small to call a rate.
- **[measured]** Two replicas losing Postgres for 40 s did not start a full replay in 6 of 6 windows with no
  unknown session, and did in 1 of 6 with one; every window was proven degraded.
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
under the rig's state directory on the machine that ran them. None of it is in this repository and no
retention period is stated, so the counts above cannot be re-audited from the repository alone.

## Reproducing

`up --tag <tag> --agents 100 --upstream pair`, then `chaos cooldown`, `chaos degraded-read` and
`chaos back-to-back`, then `down`. Prerequisites, ports and lock rules are in
[ws13-6-two-replica-probe.md](ws13-6-two-replica-probe.md) "Reproducing". The rig binds ports 8080 and 50051,
so run it only where no other rig or UAT stack is up. Raise Postgres `max_connections` first, or the replicas'
connections starve the harness.
