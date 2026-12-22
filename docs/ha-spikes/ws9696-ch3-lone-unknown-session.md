# #9696 CH-3: one unknown session and the full-replay trigger

Measurement record. **No product code changed. The HA safe-to-scale gate is NOT lifted, and a second server
replica is NOT a supported deployment.** This advances #5649 (through #9696); it does not close either. The rig
runs two replicas so that one question can be measured, and a result here is evidence for this rig only.

Statements are tagged **[measured]** (read from the run data or the gateway logs), **[code]** (read from
`origin/dev`, not run) or **[inferred]** (reasoned from the two, not tested). Untagged sentences are method or
caveats. CH-3 is the name the #9214 governance run's ledger row `chaos-1-scenarios-not-run` gives its UP-6
scenario (a false `server_lost_state`); the other scenarios of #9696 were not run here.

## The question

The #9214 governance pass ran only CH-1 (both servers restarted). CH-3 was named the first of the rest: can a
heartbeat verdict that names ONE session the route directory does not know start a full replay of every agent
(trigger `server_lost_state`) when no server lost any state?

The rule is `maybe_full_replay/3` in `gateway/apps/yuzu_gw/src/yuzu_gw_upstream.erl` [code]. A full replay starts
when the verdict counts `unknown` directory-unknown sessions and either the list was truncated, or
`unknown * 2 >= batch` and `unknown >= verdict_floor`, and no full replay ended in the last 60 s. The floor is one
per 64 agents the gateway holds, at least 1 and at most 16, so under 128 agents it is 1. The batch is the number of
heartbeats in the `BatchHeartbeat` request.

## Setting

- **Rig [measured].** `up --upstream pair --agents 20`: two server replicas on one Postgres, three clustered
  gateways each dialing both replicas as two endpoints of one channel, 20 real agents over TLS, one host. Gateway-1
  held 7 agents.
- **Images [measured].** Gateway built from `origin/dev` at `57f31114f8`. Server and agent are the earlier
  `s4-9214` build, retagged. The gateway and proto are unchanged on `dev` since that commit, and the server files
  that count directory-unknown ids (`gateway_service_impl.cpp`, `gateway_route_store.*`) differ from that build's
  source only in two comment lines [code]. The mixed build is a lab artefact: it is NOT evidence that servers and
  gateways of different builds are supported together.
- **Run [measured].** `chaos ch3 --trials 10` (defaults: 3 inside-cooldown trials, 3 bursts of 6 agents, 45 s
  wait, 70 s gap), the scenario this change adds to `scripts/ha/ha-gateway-two-replica-probe.sh`, on a clean tree
  (commit `48e897b106`; later commits only make an unreadable counter read after the bursts fail the run, and
  reword). Two earlier runs of a less careful version of the scenario (5 and 10 outside-cooldown trials) started
  a full replay in 2 of 5 and 6 of 10 trials and are not used below. Review of that version found that it could
  read an unreadable counter as "held", could not see a gateway restart and could start its second drop while
  the first replay was still walking.

The induced trials delete one live row of `gateway_route_store.agent_routes` for an agent held by gateway-1, which
makes that session unknown to the directory with every server up and nothing lost. A deployment does not do this.
It stands in for any way a single session could be missing from the directory, and it does not show how often a
real deployment loses one.

## Result

| Phase | Result |
|---|---|
| Induced, outside the cooldown (10 trials, 70 s apart) | a full replay started in **6** of 10 (not a rate); in **4** the session was replayed by id and no full replay started |
| Induced, inside the 60 s cooldown (3 trials) | the cooldown held in **1** (a second unknown, dropped 8 s after the first replay started, was replayed by id and started no second full replay); **2** void (the first drop started no full replay, so there was no cooldown to test) |
| Reconnect bursts: 3 bursts, 18 agent restarts in all, no server restart, nothing injected | **0** full replays on any gateway; this does not construct the heartbeat-races-`ProxyRegister` interleaving, because a restart makes a new session |
| End of run | 0 harness failures; every agent dispatchable through both replicas (40 of 40 probes on each) |

[measured] Gateway-1 logged 7 full replays, which is the 6 outside-cooldown fires and the first drop of the one
inside trial that held. Each named exactly one unknown session, in a batch of 1 id (2 times) or 2 ids (5 times),
and each re-proxied all 7 agents the gateway holds, every one adopted. Gateways 2 and 3 started none.

[inferred] The 4 outside-cooldown trials that did not fire fell in a batch of three or more ids, because the 70 s
gap excludes the cooldown and the floor was 1. A batch that large is more likely here than chance would suggest
because the agents started together and probably heartbeat in phase. This was not read from the logs: a verdict
that starts no full replay does not log its batch size. Other paths in the code can also suppress a trigger (an
open circuit, a walk still running, a verdict never produced) and were not excluded.

## What this does and does not show

- **[measured]** On a 20-agent rig, one directory-unknown session can start a full replay although no server lost
  state: in 6 of 10 induced trials here. This is not a rate and not an SLO. It depends on how many ids share a
  batch, which depends on how in-phase these 20 agents heartbeat, on a floor of 1 at this fleet size, and on an
  induced fault. The code states the intent for small fleets: a full replay costs little more than the targeted
  one [code]. The cost seen was one gateway's own share of the fleet re-proxied (7 agents), with every replay
  adopted and every agent still dispatchable.
- **[measured]** The one trial that could test the 60 s cooldown held it. That is one trial, not a finding that
  the cooldown is sound: about 4 in 10 drops start no full replay even with no cooldown running, so one
  "held" trial cannot be told from one that simply did not fire, and the trial cannot tell a replay by id from
  the agent re-registering itself.
- **Not shown:** the natural race CH-3 is named for (a heartbeat racing an in-flight `ProxyRegister`). The bursts
  did not construct that interleaving, so "0" is the absence of a test and not a clean negative.
- **Not measured:** a fleet of 128 or more agents, where the floor is 2 or more and one unknown session should no
  longer be enough [code]; more than one host; concurrent replays on several gateways; Postgres or server load
  and dispatch latency while a replay runs; how often a real deployment makes a session unknown to the directory;
  and the current server and agent build.
- **Observability [code].** The signals are `yuzu_gw_registration_replay_triggered_total{trigger="server_lost_state"}`
  and the info log "the route directory does not know N of the M session(s) of a heartbeat batch" at
  `yuzu_gw_upstream.erl:4260`. No shipped alert covers `server_lost_state`, and this record proposes no threshold.
- It does not decide whether any #5649 gate item is met; that is the project lead's call.

## Follow-up

The lone-unknown-session full replay was filed after this record as #10414 (which also proposes logging the verdict's batch size and unknown count when no full replay starts), and record and harness gaps found in the review of this run as #10418 (both open at 2026-12-20). The text of this record above is as written on the run date.

## Evidence kept

The scenario writes its summary, per-trial files and a SHA-256 manifest under the rig's state directory on the
machine that ran it, and `down` keeps the non-agent container logs there. None of it is in this repository and no
retention period is stated, so the counts above cannot be re-audited from the repository alone.

## Reproducing

`up --tag <tag> --agents 20 --upstream pair`, then `chaos ch3` (about 40 minutes with `--trials 10`), then `down`.
Prerequisites, ports and lock rules are in [ws13-6-two-replica-probe.md](ws13-6-two-replica-probe.md)
"Reproducing". The rig binds ports 8080 and 50051, so run it only where no other rig or UAT stack is up. `down`
discards the live counters.
