# #9696 CH-3: one unknown session and the full-replay trigger

Measurement record. **No product code changed. The HA safe-to-scale gate is NOT lifted, and a second server
replica is NOT a supported deployment.** This advances #5649 (through #9696); it does not close either. The rig
runs two replicas so that one question can be measured, and a result here is evidence for this rig only.

Statements are tagged **[measured]** (read from the run data or the gateway logs), **[code]** (read from
`origin/dev`, not run) or **[inferred]** (reasoned from the two, not tested). Untagged sentences are method or
caveats.

## The question

The #9214 governance pass ran only CH-1 (both servers restarted). CH-3 was named the first of the rest: can a
heartbeat verdict that names ONE session the route directory does not know start a full replay of every agent
(trigger `server_lost_state`) when no server lost any state?

The rule is `maybe_full_replay/3` in `gateway/apps/yuzu_gw/src/yuzu_gw_upstream.erl` [code]. A full replay starts
when the verdict counts `unknown` directory-unknown sessions and either the list was truncated, or
`unknown * 2 >= batch` and `unknown >= verdict_floor`, and no full replay ended in the last 60 s. The floor is one
per 64 agents the gateway holds, at least 1 and at most 16. Under 128 agents the floor is 1, and a batch holds the
ids of the heartbeats flushed together, usually one or two.

## Setting

- **Rig [measured].** `up --upstream pair --agents 20`: two server replicas on one Postgres, three clustered
  gateways each dialing both replicas as two endpoints of one channel, 20 real agents over TLS, one host. Gateway-1
  held 7 agents.
- **Images [measured].** Gateway built from `origin/dev` at `57f31114f8`. Server and agent are the earlier
  `s4-9214` build, retagged. The gateway and proto are unchanged on `dev` since that commit [code]. The server
  files that count directory-unknown ids (`gateway_service_impl.cpp`, `gateway_route_store.*`) differ from that
  build only in two comment lines [code]. The mixed build is a lab artefact, not evidence that servers and
  gateways of different builds are supported together.
- **Run [measured].** `chaos ch3 --trials 10` (defaults: 3 inside-cooldown trials, 3 bursts of 6 agents, 45 s wait,
  70 s gap), the scenario added by this change to `scripts/ha/ha-gateway-two-replica-probe.sh`. A first run of the
  same scenario with `--trials 5` had a harness fault in its burst phase (container names), so only its induced
  trials are quoted below.

The induced trials delete one live row of `gateway_route_store.agent_routes` for an agent held by gateway-1, which
makes that session unknown to the directory with every server up and nothing lost. A deployment does not do this.
It stands in for any way a single session could be missing from the directory, and it does not show how often a
real deployment loses one.

## Result

| Phase | Result |
|---|---|
| Induced, outside the cooldown (10 trials, 70 s apart) | a full replay started in **6**; in **4** the session was replayed by id and no full replay started |
| Induced, outside the cooldown, first run (5 trials) | a full replay started in **2**; **3** replayed by id |
| Induced, inside the 60 s cooldown (3 trials) | the cooldown held in **1**; **2** void (the first drop started no full replay, so there was no cooldown to test) |
| Induced, inside the cooldown, first run (3 trials) | the cooldown held in **2**; **1** void |
| Natural: 3 bursts of 6 agents restarted together, no server restart, nothing injected | **0** full replays on any gateway |
| End of run | every agent dispatchable through both replicas (40 of 40 probes on each); 0 harness failures |

[measured] All 13 full replays gateway-1 started over the rig's life named exactly one unknown session, in a batch
of 1 id (8 times) or 2 ids (5 times). Each re-proxied all 7 agents the gateway holds. Gateways 2 and 3 started
none.

[inferred] The trials that did not fire fell in a batch of three or more ids, because the 70 s gap excludes the
cooldown and the floor was 1. That was not read from the logs: a verdict that starts no full replay does not log
its batch size.

## What this does and does not show

- **[measured]** On a 20-agent rig, one directory-unknown session can start a full replay although no server lost
  state, about half the time here. The code states the intent for small fleets: a full replay costs little more
  than the targeted one [code]. The cost seen was the gateway's own share of the fleet re-proxied (7 agents), with
  every replay adopted and every agent still dispatchable.
- **[measured]** The cooldown held in every trial that could test it (3 of 3), and no trial showed a second full
  replay inside 60 s. Three more were void, so this is a small sample.
- **Not shown:** the natural race the name CH-3 describes (a heartbeat racing an in-flight `ProxyRegister`).
  Three bursts of six simultaneous agent restarts started no full replay, which is weak evidence and does not rule
  out a rare interleaving.
- **Not measured:** a fleet of 128 or more agents, where the floor is 2 or more and one unknown session should no
  longer be enough [code]; more than one host; how often a real deployment makes a session unknown to the
  directory; and the current server and agent build.
- It does not decide whether any #5649 gate item is met; that is the project lead's call.

## Reproducing

`up --tag <tag> --agents 20 --upstream pair`, then `chaos ch3` (about 35 minutes with `--trials 10`), then `down`.
Prerequisites, ports and lock rules are in [ws13-6-two-replica-probe.md](ws13-6-two-replica-probe.md)
"Reproducing". The rig binds ports 8080 and 50051, so run it only where no other rig or UAT stack is up. The
scenario's summary is written under the rig's state directory, and `down` discards the live counters.
